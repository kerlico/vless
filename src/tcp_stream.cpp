#include "server_stream.hpp"
#include "tcp_relay.hpp"
#include "transport.hpp"
#include "vless.hpp"

namespace kerlico::vless_detail {

namespace {

class VlessServerTcpStream : public InboundStream {
public:
    VlessServerTcpStream(int fd, std::shared_ptr<reality::SessionEngine> engine,
                         const std::array<uint8_t, 16>& user_uuid, bool use_vision,
                         const uint8_t* initial_data, size_t initial_len,
                         void* reactor_owner = nullptr,
                         bool* client_fd_adopted = nullptr,
                         std::function<void(int)> on_client_close = {},
                         std::shared_ptr<enc::SessionEngine> enc_engine = nullptr)
        : fd_(fd),
          engine_(std::move(engine)),
          enc_engine_(std::move(enc_engine)),
          vision_(use_vision ? std::make_unique<vision::VisionCodec>(user_uuid)
                             : nullptr),
          use_vision_(use_vision),
          reactor_owner_(reactor_owner),
          client_fd_adopted_(client_fd_adopted),
          on_client_close_(std::move(on_client_close)) {
        if (initial_data != nullptr && initial_len > 0) {
            if (use_vision_) {
                bool switch_read = false;
                vision_->push_wire(initial_data, initial_len, switch_read);
                if (switch_read) {
                    auto unread = enc_engine_ ? enc_engine_->drain_unread_wire()
                                              : engine_->drain_unread_wire();
                    append_raw_pending(unread.data(), unread.size());
                    refresh_has_pending();
                    if (enc_engine_ && enc_engine_->xor_mode() == enc::XorMode::Random) {
                        outer_read_xor_only_.store(true, std::memory_order_release);
                    } else {
                        outer_read_direct_.store(true, std::memory_order_release);
                    }
                } else {
                    refresh_has_pending();
                }
            } else {
                append_raw_pending(initial_data, initial_len);
                refresh_has_pending();
            }
        }
    }

    bool try_adopt_native_tcp_fd(int target_fd, const TrafficCounters& counters,
                                 int idle_timeout_sec,
                                 const uint8_t* initial_uplink = nullptr,
                                 size_t initial_uplink_len = 0) override {
        if (fd_ < 0 || target_fd < 0 || client_fd_adopted_ == nullptr) {
            return false;
        }
        auto* shard = vl::VlessRelayReactor::instance().next_shard();
        if (!shard) return false;
        // Preserve the order of sniffed data, decoded Vision bytes and unread wire
        // bytes when handing the stream to the shard.
        std::vector<uint8_t> pre_plain;
        if (initial_uplink != nullptr && initial_uplink_len > 0) {
            pre_plain.insert(pre_plain.end(), initial_uplink,
                             initial_uplink + initial_uplink_len);
        }
        if (use_vision_ && vision_ && vision_->has_plain()) {
            uint8_t tmp[16384];
            while (vision_->has_plain()) {
                size_t n = vision_->pop_plain(tmp, sizeof(tmp));
                if (n == 0) break;
                pre_plain.insert(pre_plain.end(), tmp, tmp + n);
            }
        }
        if (raw_pending_pos_ < raw_pending_.size()) {
            pre_plain.insert(pre_plain.end(), raw_pending_.data() + raw_pending_pos_,
                             raw_pending_.data() + raw_pending_.size());
            raw_pending_.clear();
            raw_pending_pos_ = 0;
        }

        auto sess = std::make_shared<VlessTcpReactorSession>(
            fd_, target_fd, std::move(engine_), std::move(vision_), use_vision_,
            outer_read_direct_.load(std::memory_order_acquire),
            outer_write_direct_.load(std::memory_order_acquire),
            response_pending_.load(std::memory_order_acquire),
            counters, idle_timeout_sec, reactor_owner_, std::move(on_client_close_),
            std::move(enc_engine_),
            outer_read_xor_only_.load(std::memory_order_acquire),
            outer_write_xor_only_.load(std::memory_order_acquire));
        if (!pre_plain.empty()) {
            sess->seed_target_tx(pre_plain.data(), pre_plain.size());
        }
        *client_fd_adopted_ = true;
        fd_ = -1;
        shard->post_attach(std::move(sess));
        return true;
    }

    int splice_read_fd() const override {
        if (fd_ >= 0 &&
            outer_read_direct_.load(std::memory_order_acquire) &&
            !has_pending_.load(std::memory_order_acquire)) {
            return fd_;
        }
        return -1;
    }

    int splice_write_fd() const override {
        if (fd_ >= 0 &&
            outer_write_direct_.load(std::memory_order_acquire) &&
            !response_pending_.load(std::memory_order_acquire)) {
            return fd_;
        }
        return -1;
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        if (capacity == 0 || fd_ < 0) return 0;

        for (;;) {
            if (use_vision_ && vision_ && vision_->has_plain()) {
                size_t take = vision_->pop_plain(buffer, capacity);
                refresh_has_pending();
                return take;
            }
            if (raw_pending_pos_ < raw_pending_.size()) {
                size_t take = pop_raw_pending(buffer, capacity);
                refresh_has_pending();
                return take;
            }

            if (outer_read_direct_.load(std::memory_order_acquire)) {
                for (;;) {
                    ssize_t n = ::recv(fd_, buffer, capacity, 0);
                    if (n < 0) {
                        if (errno == EINTR) continue;
                        return 0;
                    }
                    return static_cast<size_t>(n);
                }
            }
            if (outer_read_xor_only_.load(std::memory_order_acquire)) {
                for (;;) {
                    ssize_t n = ::recv(fd_, buffer, capacity, 0);
                    if (n < 0) {
                        if (errno == EINTR) continue;
                        return 0;
                    }
                    if (n > 0 && enc_engine_) {
                        enc_engine_->xor_filter().rx_xor_inplace(
                            buffer, static_cast<size_t>(n));
                    }
                    return static_cast<size_t>(n);
                }
            }

            // Parallel reads can use the destination directly once padding ends.
            if (!use_vision_ || !vision_ || vision_->unpad_finished()) {
                if (!vision_buffers_released_ && vision_ &&
                    !vision_->writer_is_padding()) {
                    vision_->release_buffers();
                    vision_buffers_released_ = true;
                }
                const size_t min_batch_cap =
                    enc_engine_ ? (enc::kMaxWireBodyLen - enc::kRecordTagLen)
                                : size_t(16384);
                if (capacity >= min_batch_cap) {
                    size_t got = 0;
                    const bool ok = enc_engine_
                                        ? enc_engine_->read_client_batch(fd_, buffer, capacity, got)
                                        : engine_->read_client_batch(fd_, buffer, capacity, got);
                    if (!ok) return 0;
                    return got;
                }
                const uint8_t* span_ptr = nullptr;
                size_t span_len = 0;
                const bool ok = enc_engine_
                                    ? enc_engine_->read_client_span(fd_, span_ptr, span_len)
                                    : engine_->read_client_span(fd_, span_ptr, span_len);
                if (!ok) return 0;
                size_t take = std::min(capacity, span_len);
                std::memcpy(buffer, span_ptr, take);
                if (span_len > take) {
                    append_raw_pending(span_ptr + take, span_len - take);
                }
                refresh_has_pending();
                return take;
            }

            const uint8_t* span_ptr = nullptr;
            size_t span_len = 0;
            const bool ok = enc_engine_
                                ? enc_engine_->read_client_span(fd_, span_ptr, span_len)
                                : engine_->read_client_span(fd_, span_ptr, span_len);
            if (!ok) return 0;

            bool switch_read = false;
            vision_->push_wire(span_ptr, span_len, switch_read);
            if (switch_read) {
                auto unread = enc_engine_ ? enc_engine_->drain_unread_wire()
                                          : engine_->drain_unread_wire();
                append_raw_pending(unread.data(), unread.size());
                refresh_has_pending();
                if (enc_engine_ && enc_engine_->xor_mode() == enc::XorMode::Random) {
                    outer_read_xor_only_.store(true, std::memory_order_release);
                } else {
                    outer_read_direct_.store(true, std::memory_order_release);
                }
            } else {
                refresh_has_pending();
            }
        }
    }

    int64_t read_sniff(uint8_t* buffer, size_t capacity, int timeout_ms) override {
        if (capacity == 0 || fd_ < 0) return 0;
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(0, timeout_ms));
        for (;;) {
            if (use_vision_ && vision_ && vision_->has_plain()) {
                size_t take = vision_->pop_plain(buffer, capacity);
                refresh_has_pending();
                return static_cast<int64_t>(take);
            }
            if (raw_pending_pos_ < raw_pending_.size()) {
                size_t take = pop_raw_pending(buffer, capacity);
                refresh_has_pending();
                return static_cast<int64_t>(take);
            }

            auto now = std::chrono::steady_clock::now();
            if (now >= deadline) return -1;
            int rem_ms = std::max(
                1, static_cast<int>(
                       std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now)
                           .count()));

            if (outer_read_direct_.load(std::memory_order_acquire) ||
                outer_read_xor_only_.load(std::memory_order_acquire)) {
                pollfd pfd{fd_, POLLIN, 0};
                int pr = ::poll(&pfd, 1, rem_ms);
                if (pr < 0) {
                    if (errno == EINTR) continue;
                    return 0;
                }
                if (pr == 0) return -1;
                ssize_t n = ::recv(fd_, buffer, capacity, 0);
                if (n < 0) {
                    if (errno == EINTR) continue;
                    return 0;
                }
                if (n > 0 && outer_read_xor_only_.load(std::memory_order_acquire) &&
                    enc_engine_) {
                    enc_engine_->xor_filter().rx_xor_inplace(
                        buffer, static_cast<size_t>(n));
                }
                return static_cast<int64_t>(n);
            }

            const uint8_t* span_ptr = nullptr;
            size_t span_len = 0;
            int rc = enc_engine_
                         ? enc_engine_->read_client_span_timeout(fd_, span_ptr, span_len, rem_ms)
                         : engine_->read_client_span_timeout(fd_, span_ptr, span_len, rem_ms);
            if (rc == -1) return -1;
            if (rc == 0) return 0;

            if (!use_vision_ || !vision_ || vision_->unpad_finished()) {
                size_t take = std::min(capacity, span_len);
                std::memcpy(buffer, span_ptr, take);
                if (span_len > take) {
                    append_raw_pending(span_ptr + take, span_len - take);
                }
                refresh_has_pending();
                return static_cast<int64_t>(take);
            }

            bool switch_read = false;
            vision_->push_wire(span_ptr, span_len, switch_read);
            if (switch_read) {
                auto unread = enc_engine_ ? enc_engine_->drain_unread_wire()
                                          : engine_->drain_unread_wire();
                append_raw_pending(unread.data(), unread.size());
                refresh_has_pending();
                if (enc_engine_ && enc_engine_->xor_mode() == enc::XorMode::Random) {
                    outer_read_xor_only_.store(true, std::memory_order_release);
                } else {
                    outer_read_direct_.store(true, std::memory_order_release);
                }
            } else {
                refresh_has_pending();
            }
        }
    }

    size_t write(const uint8_t* data, size_t length) override {
        if (length == 0 || fd_ < 0) return 0;
        std::lock_guard<std::mutex> lock(write_mutex_);

        if (outer_write_direct_.load(std::memory_order_relaxed)) {
            return write_all_fd(fd_, data, length) ? length : 0;
        }
        if (outer_write_xor_only_.load(std::memory_order_relaxed)) {
            vision_write_scratch_.ensure_capacity(length);
            std::memcpy(vision_write_scratch_.data(), data, length);
            if (enc_engine_) {
                enc_engine_->xor_filter().tx_xor_inplace(
                    vision_write_scratch_.data(), length);
            }
            return write_all_fd(fd_, vision_write_scratch_.data(), length) ? length : 0;
        }

        const bool need_resp = response_pending_.load(std::memory_order_relaxed);
        if (!need_resp && (!use_vision_ || !vision_ || !vision_->writer_is_padding())) {
            const bool ok = enc_engine_ ? enc_engine_->write_client(fd_, data, length)
                                        : engine_->write_client(fd_, data, length);
            return ok ? length : 0;
        }

        const uint8_t kResp[2] = {vl::kVersion, 0};
        if (!use_vision_ || !vision_) {
            const bool ok = enc_engine_
                                ? enc_engine_->write_client_prefix(fd_, kResp, 2, data, length)
                                : engine_->write_client_prefix(fd_, kResp, 2, data, length);
            if (!ok) return 0;
            response_pending_.store(false, std::memory_order_release);
            return length;
        }

        bool switch_write = false;
        size_t framed_len = 0;
        const uint8_t* tail_ptr = nullptr;
        size_t tail_len = 0;
        vision_->seal_write_into(data, length, vision_write_scratch_,
                                 framed_len, tail_ptr, tail_len, switch_write,
                                 need_resp ? kResp : nullptr,
                                 need_resp ? 2 : 0);

        const bool ok = enc_engine_
                            ? enc_engine_->write_client(fd_, vision_write_scratch_.data(), framed_len)
                            : engine_->write_client(fd_, vision_write_scratch_.data(), framed_len);
        if (!ok) return 0;
        if (need_resp) {
            response_pending_.store(false, std::memory_order_release);
        }
        if (switch_write) {
            if (enc_engine_ && enc_engine_->xor_mode() == enc::XorMode::Random) {
                outer_write_xor_only_.store(true, std::memory_order_release);
                if (tail_len > 0) {
                    AlignedRawBuf tail_tmp;
                    tail_tmp.ensure_capacity(tail_len);
                    std::memcpy(tail_tmp.data(), tail_ptr, tail_len);
                    enc_engine_->xor_filter().tx_xor_inplace(tail_tmp.data(), tail_len);
                    if (!write_all_fd(fd_, tail_tmp.data(), tail_len)) return 0;
                }
            } else {
                outer_write_direct_.store(true, std::memory_order_release);
                if (!vision_->writer_is_padding()) {
                    vision_write_scratch_.release();
                }
                if (tail_len > 0 && !write_all_fd(fd_, tail_ptr, tail_len)) {
                    return 0;
                }
            }
        } else if (!vision_->writer_is_padding()) {
            vision_write_scratch_.release();
        }
        return length;
    }

    void close_write() override {
        std::lock_guard<std::mutex> lock(write_mutex_);
        if (write_closed_) return;
        write_closed_ = true;
        if (fd_ >= 0) {
            if (engine_ && !enc_engine_ &&
                !outer_write_direct_.load(std::memory_order_relaxed) &&
                !response_pending_.load(std::memory_order_relaxed)) {
                (void)engine_->send_close_notify(fd_);
            }
            ::shutdown(fd_, SHUT_WR);
        }
    }

    void abort() override {
        if (fd_ >= 0) {
            ::shutdown(fd_, SHUT_RDWR);
        }
    }

private:
    void refresh_has_pending() noexcept {
        const bool pending = (use_vision_ && vision_ && vision_->has_plain()) ||
                             (raw_pending_pos_ < raw_pending_.size());
        has_pending_.store(pending, std::memory_order_release);
    }

    void append_raw_pending(const uint8_t* src, size_t len) {
        if (len == 0 || src == nullptr) return;
        if (raw_pending_pos_ >= raw_pending_.size()) {
            raw_pending_.clear();
            raw_pending_pos_ = 0;
        } else if (raw_pending_pos_ >= 32768 &&
                   raw_pending_pos_ >= (raw_pending_.size() - raw_pending_pos_)) {
            size_t rem = raw_pending_.size() - raw_pending_pos_;
            std::memmove(raw_pending_.data(),
                         raw_pending_.data() + raw_pending_pos_, rem);
            raw_pending_.resize(rem);
            raw_pending_pos_ = 0;
        }
        size_t old = raw_pending_.size();
        raw_pending_.resize(old + len);
        std::memcpy(raw_pending_.data() + old, src, len);
    }

    size_t pop_raw_pending(uint8_t* dst, size_t capacity) {
        size_t avail = raw_pending_.size() - raw_pending_pos_;
        if (avail == 0 || capacity == 0) return 0;
        size_t take = std::min(capacity, avail);
        std::memcpy(dst, raw_pending_.data() + raw_pending_pos_, take);
        raw_pending_pos_ += take;
        if (raw_pending_pos_ >= raw_pending_.size()) {
            raw_pending_.clear();
            raw_pending_pos_ = 0;
            if (raw_pending_.capacity() > 262144) {
                raw_pending_.shrink_to_fit();
            }
        } else if (raw_pending_pos_ >= 65536 &&
                   raw_pending_pos_ >= (raw_pending_.size() - raw_pending_pos_)) {
            size_t rem = raw_pending_.size() - raw_pending_pos_;
            std::memmove(raw_pending_.data(),
                         raw_pending_.data() + raw_pending_pos_, rem);
            raw_pending_.resize(rem);
            raw_pending_pos_ = 0;
        }
        return take;
    }

    int fd_;
    std::shared_ptr<reality::SessionEngine> engine_;
    std::shared_ptr<enc::SessionEngine> enc_engine_;
    std::unique_ptr<vision::VisionCodec> vision_;
    bool use_vision_{true};
    void* reactor_owner_{nullptr};
    bool* client_fd_adopted_{nullptr};
    std::function<void(int)> on_client_close_;

    std::vector<uint8_t> raw_pending_;
    size_t raw_pending_pos_{0};
    bool vision_buffers_released_{false};
    std::atomic<bool> has_pending_{false};
    std::atomic<bool> outer_read_direct_{false};
    std::atomic<bool> outer_read_xor_only_{false};

    std::mutex write_mutex_;
    AlignedRawBuf vision_write_scratch_;
    std::atomic<bool> outer_write_direct_{false};
    std::atomic<bool> outer_write_xor_only_{false};
    std::atomic<bool> response_pending_{true};
    bool write_closed_{false};
};

}  // namespace

std::shared_ptr<InboundStream> make_tcp_stream(
    int fd, std::shared_ptr<reality::SessionEngine> engine,
    const std::array<uint8_t, 16>& user_uuid, bool use_vision,
    const uint8_t* initial_data, size_t initial_len, void* reactor_owner,
    bool* client_fd_adopted, std::function<void(int)> on_client_close,
    std::shared_ptr<enc::SessionEngine> enc_engine) {
    return std::make_shared<VlessServerTcpStream>(
        fd, std::move(engine), user_uuid, use_vision, initial_data, initial_len,
        reactor_owner, client_fd_adopted, std::move(on_client_close), std::move(enc_engine));
}

}  // namespace kerlico::vless_detail
