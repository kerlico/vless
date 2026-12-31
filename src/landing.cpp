#include "inbound.hpp"
#include "pending_bytes.hpp"
#include "reality_engine.hpp"
#include "transport.hpp"
#include "vision.hpp"
#include "vless_enc.hpp"
#include "xhttp_h2.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <functional>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace kerlico {

namespace vl = ::kerlico::vless;
namespace vision = ::kerlico::vless::vision;
namespace reality = ::kerlico::vless::reality;
namespace enc = ::kerlico::vless::enc;
namespace xhttp = ::kerlico::vless::xhttp;

using namespace vless_detail;

namespace {

// The client stream owns its TCP socket and the active REALITY or VLESS record engine.
class VlessClientTcpStream : public InboundStream {
public:
    VlessClientTcpStream(int fd, std::shared_ptr<reality::ClientSessionEngine> engine,
                         const std::array<uint8_t, 16>& user_uuid, bool use_vision,
                         bool is_udp, std::vector<uint8_t> pending_req_header = {},
                         std::shared_ptr<enc::ClientSessionEngine> enc_engine = nullptr)
        : fd_(fd),
          engine_(std::move(engine)),
          enc_engine_(std::move(enc_engine)),
          vision_(use_vision ? std::make_unique<vision::VisionCodec>(user_uuid)
                             : nullptr),
          use_vision_(use_vision),
          is_udp_(is_udp),
          pending_req_header_(std::move(pending_req_header)),
          req_header_pending_(!pending_req_header_.empty()) {}

    ~VlessClientTcpStream() override {
        {
            std::lock_guard<std::mutex> wlock(write_mutex_);
            std::lock_guard<std::mutex> hlock(header_mutex_);
            write_closed_.store(true, std::memory_order_release);
            req_header_pending_.store(false, std::memory_order_release);
        }
        header_cv_.notify_all();
        if (fd_ >= 0) {
            ::shutdown(fd_, SHUT_RDWR);
            ::close(fd_);
            fd_ = -1;
        }
    }

    int splice_read_fd() const override {
        if (!is_udp_ && fd_ >= 0 &&
            response_parsed_.load(std::memory_order_acquire) &&
            outer_read_direct_.load(std::memory_order_acquire) &&
            !has_pending_.load(std::memory_order_acquire)) {
            return fd_;
        }
        return -1;
    }

    int splice_write_fd() const override {
        if (!is_udp_ && fd_ >= 0 &&
            !req_header_pending_.load(std::memory_order_acquire) &&
            outer_write_direct_.load(std::memory_order_acquire)) {
            return fd_;
        }
        return -1;
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        if (capacity == 0 || aborted_.load(std::memory_order_acquire)) return 0;

        // Allow 150 ms for the first write to carry the request header. Wait on
        // header_mutex_ separately so a large blocked write cannot prevent reads.
        // Server-first protocols need the header even if no write arrives.
        if (req_header_pending_.load(std::memory_order_acquire)) {
            bool need_flush = false;
            {
                std::unique_lock<std::mutex> hlock(header_mutex_);
                header_cv_.wait_for(hlock, std::chrono::milliseconds(150), [&]() {
                    return !req_header_pending_.load(std::memory_order_acquire) ||
                           write_closed_.load(std::memory_order_acquire);
                });
                need_flush = req_header_pending_.load(std::memory_order_acquire) &&
                             !write_closed_.load(std::memory_order_acquire);
            }
            if (need_flush) {
                std::lock_guard<std::mutex> wlock(write_mutex_);
                if (!flush_pending_header_locked()) return 0;
            }
        }

        if (is_udp_) {
            return read_udp_datagram(buffer, capacity);
        }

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
                        enc_engine_->rx_xor_inplace(buffer, static_cast<size_t>(n));
                    }
                    return static_cast<size_t>(n);
                }
            }

            // After the response and Vision padding, records can decrypt directly into
            // the caller's buffer. Retain Vision storage until the writer also finishes.
            if (response_parsed_.load(std::memory_order_relaxed) &&
                (!use_vision_ || !vision_ || vision_->unpad_finished())) {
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
                                        ? enc_engine_->read_server_batch(fd_, buffer, capacity, got)
                                        : engine_->read_server_batch(fd_, buffer, capacity, got);
                    if (!ok) return 0;
                    return got;
                }
            }

            const uint8_t* payload = nullptr;
            size_t payload_len = 0;
            const bool ok = enc_engine_
                                ? enc_engine_->read_server_span(fd_, payload, payload_len)
                                : engine_->read_server_span(fd_, payload, payload_len);
            if (!ok) return 0;

            std::vector<uint8_t> stripped;
            if (!response_parsed_.load(std::memory_order_relaxed)) {
                bool parsed_now = false;
                if (!consume_response_header(payload, payload_len, stripped,
                                             parsed_now, payload, payload_len)) {
                    return 0;
                }
                if (!parsed_now) {
                    refresh_has_pending();
                    continue;
                }
                if (payload_len == 0) {
                    refresh_has_pending();
                    response_parsed_.store(true, std::memory_order_release);
                    continue;
                }
            }

            if (!use_vision_ || !vision_ || vision_->unpad_finished()) {
                size_t take = std::min(capacity, payload_len);
                std::memcpy(buffer, payload, take);
                if (payload_len > take) {
                    append_raw_pending(payload + take, payload_len - take);
                }
                refresh_has_pending();
                if (!response_parsed_.load(std::memory_order_relaxed)) {
                    response_parsed_.store(true, std::memory_order_release);
                }
                return take;
            }

            bool switch_read = false;
            vision_->push_wire(payload, payload_len, switch_read);
            if (switch_read) {
                raw_pending_ = enc_engine_ ? enc_engine_->drain_unread_wire()
                                           : engine_->drain_unread_wire();
                raw_pending_pos_ = 0;
            }
            refresh_has_pending();
            if (!response_parsed_.load(std::memory_order_relaxed)) {
                response_parsed_.store(true, std::memory_order_release);
            }
            if (switch_read) {
                if (enc_engine_ && enc_engine_->xor_mode() == enc::XorMode::Random) {
                    outer_read_xor_only_.store(true, std::memory_order_release);
                } else {
                    outer_read_direct_.store(true, std::memory_order_release);
                }
            }
        }
    }

    size_t write(const uint8_t* data, size_t length) override {
        if (aborted_.load(std::memory_order_acquire)) return 0;
        std::lock_guard<std::mutex> lock(write_mutex_);
        if (is_udp_) {
            if (length > vl::kMaxUdpPayload) return length;
            const uint8_t len_hdr[2] = {static_cast<uint8_t>(length >> 8),
                                        static_cast<uint8_t>(length & 0xFF)};
            std::vector<uint8_t> req_hdr = claim_pending_header_locked();
            if (!req_hdr.empty() && enc_engine_) {
                req_hdr.insert(req_hdr.end(), len_hdr, len_hdr + 2);
                return enc_engine_->write_server_prefix(
                           fd_, req_hdr.data(), req_hdr.size(), data, length)
                           ? length
                           : 0;
            }
            const bool ok = enc_engine_
                                ? enc_engine_->write_server_prefix(fd_, len_hdr, 2, data, length)
                                : engine_->write_server_prefix(fd_, len_hdr, 2, data, length);
            return ok ? length : 0;
        }

        if (length == 0) return 0;
        if (outer_write_direct_.load(std::memory_order_relaxed)) {
            return write_all_fd(fd_, data, length) ? length : 0;
        }
        if (outer_write_xor_only_.load(std::memory_order_relaxed)) {
            vision_write_scratch_.ensure_capacity(length);
            std::memcpy(vision_write_scratch_.data(), data, length);
            if (enc_engine_) {
                enc_engine_->tx_xor_inplace(vision_write_scratch_.data(), length);
            }
            return write_all_fd(fd_, vision_write_scratch_.data(), length) ? length : 0;
        }

        if (!use_vision_ || !vision_ || !vision_->writer_is_padding()) {
            std::vector<uint8_t> req_hdr = claim_pending_header_locked();
            if (!req_hdr.empty()) {
                const bool ok = enc_engine_
                                    ? enc_engine_->write_server_prefix(
                                          fd_, req_hdr.data(), req_hdr.size(), data, length)
                                    : engine_->write_server_prefix(
                                          fd_, req_hdr.data(), req_hdr.size(), data, length);
                return ok ? length : 0;
            }
            const bool ok = enc_engine_ ? enc_engine_->write_server(fd_, data, length)
                                        : engine_->write_server(fd_, data, length);
            return ok ? length : 0;
        }

        bool switch_write = false;
        size_t framed_len = 0;
        const uint8_t* tail_ptr = nullptr;
        size_t tail_len = 0;
        std::vector<uint8_t> req_hdr = claim_pending_header_locked();
        const uint8_t* req_ptr = req_hdr.empty() ? nullptr : req_hdr.data();
        const size_t req_len = req_hdr.size();
        vision_->seal_write_into(data, length, vision_write_scratch_,
                                 framed_len, tail_ptr, tail_len, switch_write,
                                 req_ptr, req_len);
        const bool ok = enc_engine_
                            ? enc_engine_->write_server(fd_, vision_write_scratch_.data(), framed_len)
                            : engine_->write_server(fd_, vision_write_scratch_.data(), framed_len);
        if (!ok) return 0;
        if (switch_write) {
            if (enc_engine_ && enc_engine_->xor_mode() == enc::XorMode::Random) {
                outer_write_xor_only_.store(true, std::memory_order_release);
                if (tail_len > 0) {
                    AlignedRawBuf tail_tmp;
                    tail_tmp.ensure_capacity(tail_len);
                    std::memcpy(tail_tmp.data(), tail_ptr, tail_len);
                    enc_engine_->tx_xor_inplace(tail_tmp.data(), tail_len);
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
        if (write_closed_.load(std::memory_order_relaxed)) return;
        if (req_header_pending_.load(std::memory_order_acquire)) {
            (void)flush_pending_header_locked();
        }
        {
            std::lock_guard<std::mutex> hlock(header_mutex_);
            write_closed_.store(true, std::memory_order_release);
        }
        header_cv_.notify_all();
        if (!is_udp_ && fd_ >= 0) {
            ::shutdown(fd_, SHUT_WR);
        }
    }

    void abort() override {
        aborted_.store(true, std::memory_order_release);
        write_closed_.store(true, std::memory_order_release);
        {
            std::lock_guard<std::mutex> hlock(header_mutex_);
            req_header_pending_.store(false, std::memory_order_release);
        }
        header_cv_.notify_all();
        if (fd_ >= 0) {
            ::shutdown(fd_, SHUT_RDWR);
        }
    }

private:
    std::vector<uint8_t> claim_pending_header_locked() {
        std::vector<uint8_t> hdr;
        if (req_header_pending_.load(std::memory_order_acquire)) {
            {
                std::lock_guard<std::mutex> hlock(header_mutex_);
                hdr = std::move(pending_req_header_);
                pending_req_header_.clear();
                req_header_pending_.store(false, std::memory_order_release);
            }
            header_cv_.notify_all();
        }
        return hdr;
    }

    bool flush_pending_header_locked() {
        std::vector<uint8_t> combined = claim_pending_header_locked();
        if (combined.empty()) return true;
        if (use_vision_ && vision_ && vision_->writer_is_padding()) {
            bool sw = false;
            auto pad_blk = vision_->seal_write(nullptr, 0, sw);
            combined.insert(combined.end(), pad_blk.begin(), pad_blk.end());
        }
        return enc_engine_
                   ? enc_engine_->write_server(fd_, combined.data(), combined.size())
                   : engine_->write_server(fd_, combined.data(), combined.size());
    }
    void refresh_has_pending() noexcept {
        const bool pending = (use_vision_ && vision_ && vision_->has_plain()) ||
                             (raw_pending_pos_ < raw_pending_.size()) ||
                             !resp_buf_.empty();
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

    bool consume_response_header(const uint8_t* data, size_t len,
                                 std::vector<uint8_t>& remainder_storage,
                                 bool& parsed_now,
                                 const uint8_t*& out_ptr, size_t& out_len) {
        parsed_now = false;
        if (resp_buf_.empty()) {
            size_t consumed = 0;
            auto st = vl::try_parse_response(data, len, consumed);
            if (st == vl::ParseStatus::Invalid) return false;
            if (st == vl::ParseStatus::NeedMore) {
                if (len > 512) return false;
                resp_buf_.assign(data, data + len);
                return true;
            }
            parsed_now = true;
            out_ptr = data + consumed;
            out_len = len - consumed;
            return true;
        }

        resp_buf_.insert(resp_buf_.end(), data, data + len);
        size_t consumed = 0;
        auto st = vl::try_parse_response(resp_buf_.data(), resp_buf_.size(), consumed);
        if (st == vl::ParseStatus::Invalid) return false;
        if (st == vl::ParseStatus::NeedMore) {
            return resp_buf_.size() <= 512;
        }
        parsed_now = true;
        remainder_storage.assign(resp_buf_.begin() + static_cast<ptrdiff_t>(consumed),
                                 resp_buf_.end());
        resp_buf_.clear();
        resp_buf_.shrink_to_fit();
        out_ptr = remainder_storage.data();
        out_len = remainder_storage.size();
        return true;
    }

    size_t read_udp_datagram(uint8_t* buffer, size_t capacity) {
        for (;;) {
            size_t avail = raw_pending_.size() - raw_pending_pos_;
            if (response_parsed_.load(std::memory_order_relaxed) && avail >= 2) {
                const uint8_t* hdr = raw_pending_.data() + raw_pending_pos_;
                size_t pkt_len = (size_t(hdr[0]) << 8) | hdr[1];
                if (avail >= 2 + pkt_len) {
                    if (pkt_len == 0) {
                        raw_pending_pos_ += 2;
                        continue;
                    }
                    size_t take = std::min(capacity, pkt_len);
                    std::memcpy(buffer, hdr + 2, take);
                    raw_pending_pos_ += 2 + pkt_len;
                    if (raw_pending_pos_ >= raw_pending_.size()) {
                        raw_pending_.clear();
                        raw_pending_pos_ = 0;
                    } else if (raw_pending_pos_ >= 65536 &&
                               raw_pending_pos_ >=
                                   (raw_pending_.size() - raw_pending_pos_)) {
                        size_t rem = raw_pending_.size() - raw_pending_pos_;
                        std::memmove(raw_pending_.data(),
                                     raw_pending_.data() + raw_pending_pos_, rem);
                        raw_pending_.resize(rem);
                        raw_pending_pos_ = 0;
                    }
                    return take;
                }
            }

            const uint8_t* span_ptr = nullptr;
            size_t span_len = 0;
            const bool ok = enc_engine_
                                ? enc_engine_->read_server_span(fd_, span_ptr, span_len)
                                : engine_->read_server_span(fd_, span_ptr, span_len);
            if (!ok) return 0;

            if (!response_parsed_.load(std::memory_order_relaxed)) {
                std::vector<uint8_t> rem_storage;
                bool parsed_now = false;
                const uint8_t* rem_ptr = nullptr;
                size_t rem_len = 0;
                if (!consume_response_header(span_ptr, span_len,
                                             rem_storage, parsed_now,
                                             rem_ptr, rem_len)) {
                    return 0;
                }
                if (parsed_now) {
                    append_raw_pending(rem_ptr, rem_len);
                    response_parsed_.store(true, std::memory_order_release);
                }
            } else {
                append_raw_pending(span_ptr, span_len);
            }
        }
    }

    int fd_{-1};
    std::shared_ptr<reality::ClientSessionEngine> engine_;
    std::shared_ptr<enc::ClientSessionEngine> enc_engine_;
    std::unique_ptr<vision::VisionCodec> vision_;
    bool use_vision_{true};
    bool is_udp_{false};

    std::atomic<bool> response_parsed_{false};
    std::vector<uint8_t> resp_buf_;
    std::vector<uint8_t> raw_pending_;
    size_t raw_pending_pos_{0};
    bool vision_buffers_released_{false};
    std::atomic<bool> has_pending_{false};
    std::atomic<bool> outer_read_direct_{false};
    std::atomic<bool> outer_read_xor_only_{false};

    std::mutex write_mutex_;
    std::mutex header_mutex_;
    std::condition_variable header_cv_;
    std::vector<uint8_t> pending_req_header_;
    std::atomic<bool> req_header_pending_{false};
    AlignedRawBuf vision_write_scratch_;
    std::atomic<bool> outer_write_direct_{false};
    std::atomic<bool> outer_write_xor_only_{false};
    std::atomic<bool> write_closed_{false};
    std::atomic<bool> aborted_{false};
};

// Keep the underlying TCP socket alive until the H2 reader and control worker exit.
struct ClientH2Holder {
    int fd{-1};
    std::shared_ptr<reality::ClientSessionEngine> engine;
    std::shared_ptr<xhttp::H2Connection> h2;

    ~ClientH2Holder() {
        if (h2) {
            h2->shutdown();
            h2.reset();  // Join the H2 threads before the descriptor can be reused.
        }
        if (fd >= 0) {
            ::shutdown(fd, SHUT_RDWR);
            ::close(fd);
            fd = -1;
        }
    }
};

class VlessClientXhttpStream : public InboundStream {
public:
    VlessClientXhttpStream(std::vector<std::shared_ptr<ClientH2Holder>> holders,
                           std::shared_ptr<xhttp::H2Stream> down_stream,
                           std::function<bool(const uint8_t*, size_t)> write_fn,
                           std::function<void()> close_up_fn,
                           bool is_udp)
        : holders_(std::move(holders)),
          down_stream_(std::move(down_stream)),
          write_fn_(std::move(write_fn)),
          close_up_fn_(std::move(close_up_fn)),
          is_udp_(is_udp) {}

    ~VlessClientXhttpStream() override {
        if (close_up_fn_) close_up_fn_();
        if (down_stream_) down_stream_->cancel();
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        if (capacity == 0 || aborted_.load(std::memory_order_acquire)) return 0;

        for (;;) {
            if (response_parsed_) {
                if (!is_udp_) {
                    if (!pending_.empty()) {
                        return pending_.pop(buffer, capacity);
                    }
                    bool failed = false;
                    size_t n = down_stream_->read_body(buffer, capacity, failed);
                    return failed ? 0 : n;
                }
                if (pending_.size() >= 2) {
                    const uint8_t* hdr = pending_.data();
                    size_t pkt_len = (size_t(hdr[0]) << 8) | hdr[1];
                    if (pending_.size() >= 2 + pkt_len) {
                        if (pkt_len == 0) {
                            pending_.consume(2);
                            continue;
                        }
                        size_t take = std::min(capacity, pkt_len);
                        std::memcpy(buffer, hdr + 2, take);
                        pending_.consume(2 + pkt_len);
                        return take;
                    }
                }
            }

            if (!headers_checked_) {
                auto st = down_stream_->wait_response_status();
                if (!st.has_value() || *st != 200) return 0;
                headers_checked_ = true;
            }

            read_scratch_.resize(32768);
            bool failed = false;
            size_t n = down_stream_->read_body(read_scratch_.data(),
                                               read_scratch_.size(), failed);
            if (failed || n == 0) return 0;

            if (!response_parsed_) {
                resp_buf_.insert(resp_buf_.end(), read_scratch_.data(),
                                 read_scratch_.data() + n);
                size_t consumed = 0;
                auto pst =
                    vl::try_parse_response(resp_buf_.data(), resp_buf_.size(), consumed);
                if (pst == vl::ParseStatus::Invalid) return 0;
                if (pst == vl::ParseStatus::NeedMore) {
                    if (resp_buf_.size() > 512) return 0;
                    continue;
                }
                response_parsed_ = true;
                pending_.append(resp_buf_.data() + consumed,
                                resp_buf_.size() - consumed);
                resp_buf_.clear();
                resp_buf_.shrink_to_fit();
                if (!is_udp_) {
                    read_scratch_.clear();
                    read_scratch_.shrink_to_fit();
                }
            } else {
                pending_.append(read_scratch_.data(), n);
            }
        }
    }

    size_t write(const uint8_t* data, size_t length) override {
        if (aborted_.load(std::memory_order_acquire)) return 0;
        std::lock_guard<std::mutex> lock(write_mutex_);
        if (is_udp_) {
            if (length > vl::kMaxUdpPayload) return length;
            udp_write_scratch_.resize(2 + length);
            udp_write_scratch_[0] = static_cast<uint8_t>(length >> 8);
            udp_write_scratch_[1] = static_cast<uint8_t>(length & 0xFF);
            if (data != nullptr && length > 0) {
                std::memcpy(udp_write_scratch_.data() + 2, data, length);
            }
            return (write_fn_ &&
                    write_fn_(udp_write_scratch_.data(), udp_write_scratch_.size()))
                       ? length
                       : 0;
        }
        if (length == 0) return 0;
        return (write_fn_ && write_fn_(data, length)) ? length : 0;
    }

    void close_write() override {
        std::lock_guard<std::mutex> lock(write_mutex_);
        if (close_up_fn_) {
            auto fn = std::move(close_up_fn_);
            fn();
        }
    }

    void abort() override {
        if (aborted_.exchange(true, std::memory_order_acq_rel)) return;
        if (down_stream_) down_stream_->cancel();
        for (auto& h : holders_) {
            if (!h) continue;
            if (h->h2) h->h2->shutdown();
            if (h->fd >= 0) ::shutdown(h->fd, SHUT_RDWR);
        }
    }

private:
    std::vector<std::shared_ptr<ClientH2Holder>> holders_;
    std::shared_ptr<xhttp::H2Stream> down_stream_;
    std::function<bool(const uint8_t*, size_t)> write_fn_;
    std::function<void()> close_up_fn_;
    bool is_udp_{false};
    std::atomic<bool> aborted_{false};

    bool headers_checked_{false};
    bool response_parsed_{false};
    std::vector<uint8_t> resp_buf_;
    std::vector<uint8_t> read_scratch_;
    ContiguousByteBuffer pending_;
    std::mutex write_mutex_;
    std::vector<uint8_t> udp_write_scratch_;
};

// Client-side XUDP (`CommandMux = 0x03`) wrapper over a Vision TCP carrier,
// required when dialing UDP to an Xray VLESS+XTLS-Vision server.
class VlessClientXudpStream : public InboundStream {
public:
    VlessClientXudpStream(std::shared_ptr<InboundStream> carrier, Destination target)
        : carrier_(std::move(carrier)), target_(std::move(target)) {}

    size_t read(uint8_t* buffer, size_t capacity) override {
        if (capacity == 0 || !carrier_) return 0;
        uint8_t tmp[16384];
        for (;;) {
            vl::MuxFrame frame;
            size_t used = 0;
            auto st = vl::try_decode_mux_frame(rx_buf_.data() + rx_pos_,
                                               rx_buf_.size() - rx_pos_, frame, used);
            if (st == vl::ParseStatus::Invalid) return 0;
            if (st == vl::ParseStatus::NeedMore) {
                if (rx_pos_ > 0) {
                    rx_buf_.erase(rx_buf_.begin(),
                                  rx_buf_.begin() + static_cast<ptrdiff_t>(rx_pos_));
                    rx_pos_ = 0;
                }
                if (rx_buf_.size() > (1u << 18)) return 0;
                size_t n = carrier_->read(tmp, sizeof(tmp));
                if (n == 0) return 0;
                rx_buf_.insert(rx_buf_.end(), tmp, tmp + n);
                continue;
            }
            rx_pos_ += used;
            if (frame.status == vl::kMuxStatusKeepAlive) continue;
            if (frame.status == vl::kMuxStatusEnd) return 0;
            if ((frame.option & vl::kMuxOptionData) != 0 && !frame.payload.empty()) {
                size_t take = std::min(capacity, frame.payload.size());
                std::memcpy(buffer, frame.payload.data(), take);
                return take;
            }
        }
    }

    size_t write(const uint8_t* data, size_t length) override {
        if (!carrier_) return 0;
        if (length > 7526) return length;  // Xray XUDP limit: 8192 - 666
        std::lock_guard<std::mutex> lock(tx_mutex_);
        vl::MuxFrame f;
        f.id = 0;
        f.status = sent_new_ ? vl::kMuxStatusKeep : vl::kMuxStatusNew;
        f.option = vl::kMuxOptionData;
        f.network = vl::kMuxNetUdp;
        f.port = target_.port;
        f.host = target_.host;
        f.has_target = true;
        if (data != nullptr && length > 0) {
            f.payload.assign(data, data + length);
        }
        auto wire = vl::encode_mux_frame(f);
        if (!wire.has_value()) return 0;
        if (carrier_->write(wire->data(), wire->size()) != wire->size()) return 0;
        sent_new_ = true;
        return length;
    }

    void close_write() override {
        if (carrier_) carrier_->close_write();
    }

    void abort() override {
        if (carrier_) carrier_->abort();
    }

private:
    std::shared_ptr<InboundStream> carrier_;
    Destination target_;
    std::vector<uint8_t> rx_buf_;
    size_t rx_pos_{0};
    std::mutex tx_mutex_;
    bool sent_new_{false};
};

}  // namespace

LandFn make_vless_landing(VlessLandingConfig config) {
    // The closure shares ticket state across dials to the same landing.
    std::shared_ptr<enc::ClientState> shared_enc_state;
    const bool cfg_has_enc = !config.encryption.empty() && config.encryption != "none";
    const std::string cfg_sec = ascii_lower(config.security);
    const bool cfg_has_reality = (cfg_sec == "reality") ||
                                 (cfg_sec.empty() && !config.public_key.empty());
    if (cfg_has_enc) {
        enc::ParsedEncryption parsed_enc;
        std::string err;
        if (enc::parse_encryption(config.encryption, parsed_enc, err)) {
            shared_enc_state = enc::ClientState::create(parsed_enc, err);
        }
    }

    return [cfg = std::move(config), cfg_has_reality, cfg_has_enc,
            enc_state = std::move(shared_enc_state)](const Destination& destination)
               -> std::shared_ptr<InboundStream> {
        if (cfg.address.empty() || cfg.port == 0 || destination.port == 0 ||
            destination.host.empty()) {
            return nullptr;
        }
        if (!cfg_has_reality && !cfg_has_enc) return nullptr;
        if (cfg_has_enc && !enc_state) return nullptr;

        auto user_uuid = vl::parse_uuid(cfg.uuid);
        if (!user_uuid.has_value()) return nullptr;

        std::array<uint8_t, 32> server_pub{};
        std::array<uint8_t, 8> short_id{};
        if (cfg_has_reality) {
            auto sp = reality::parse_private_key(cfg.public_key);
            auto sid = reality::parse_short_id(cfg.short_id);
            if (!sp.has_value() || !sid.has_value()) return nullptr;
            server_pub = *sp;
            short_id = *sid;
        }

        std::string net = ascii_lower(cfg.network);
        if (net.empty()) net = "tcp";
        bool is_xhttp = (net == "xhttp" || net == "splithttp");
        bool is_tcp = (net == "tcp" || net == "raw");
        if (!is_xhttp && !is_tcp) return nullptr;

        bool cfg_vision = is_vision_flow_name(cfg.flow);
        if (!cfg.flow.empty() && !cfg_vision) return nullptr;
        if (is_xhttp && !cfg.flow.empty()) return nullptr;

        bool is_udp = (destination.transport == Transport::Udp);
        if (is_udp && cfg.flow == "xtls-rprx-vision" && destination.port == 443) {
            return nullptr;  // UDP/443 requires -udp443 suffix under Vision
        }
        // Xray expects UDP over a Vision carrier to use XUDP in CommandMux.
        bool use_xudp_mux = is_tcp && is_udp && cfg_vision;
        bool wire_vision = is_tcp && cfg_vision;

        vl::Request req;
        req.user_id = *user_uuid;
        req.command = use_xudp_mux ? vl::CommandMux : (is_udp ? vl::CommandUdp : vl::CommandTcp);
        req.host = destination.host;
        req.port = destination.port;
        req.flow = wire_vision ? "xtls-rprx-vision" : "";
        auto req_wire = vl::encode_request(req);
        if (!req_wire.has_value()) return nullptr;

        std::string sni = cfg.server_name.empty() ? strip_brackets(cfg.address)
                                                  : cfg.server_name;

        auto open_reality_conn = [&](const std::vector<std::string>& alpn)
            -> std::pair<int, std::shared_ptr<reality::ClientSessionEngine>> {
            int fd = dial_tcp_endpoint(cfg.address, cfg.port, cfg.dns);
            if (fd < 0) return {-1, nullptr};
            auto offer = reality::build_client_offer(server_pub, short_id, sni, alpn,
                                                     unix_now());
            if (!offer.has_value()) {
                ::close(fd);
                return {-1, nullptr};
            }
            auto eng = std::make_shared<reality::ClientSessionEngine>(std::move(*offer));
            if (!eng->handshake(fd)) {
                ::close(fd);
                return {-1, nullptr};
            }
            return {fd, std::move(eng)};
        };

        if (is_tcp && !cfg_has_reality && cfg_has_enc) {
            // Raw TCP + VLESS Post-Quantum Encryption (`1rtt` or `0rtt` cached ticket).
            int fd = dial_tcp_endpoint(cfg.address, cfg.port, cfg.dns);
            if (fd < 0) return nullptr;
            auto enc_eng = std::make_shared<enc::ClientSessionEngine>(enc_state);
            if (!enc_eng->handshake_fd(fd)) {
                ::close(fd);
                return nullptr;
            }
            if (wire_vision) {
                if (use_xudp_mux) {
                    auto carrier = std::make_shared<VlessClientTcpStream>(
                        fd, nullptr, *user_uuid, /*use_vision=*/true,
                        /*is_udp=*/false, std::move(*req_wire), std::move(enc_eng));
                    return std::make_shared<VlessClientXudpStream>(std::move(carrier),
                                                                   destination);
                }
                return std::make_shared<VlessClientTcpStream>(
                    fd, nullptr, *user_uuid, /*use_vision=*/true, is_udp,
                    std::move(*req_wire), std::move(enc_eng));
            }
            // Non-Vision: write request header immediately (coalescing 0-RTT PreWrite if any).
            if (!enc_eng->write_server(fd, req_wire->data(), req_wire->size())) {
                ::close(fd);
                return nullptr;
            }
            return std::make_shared<VlessClientTcpStream>(
                fd, nullptr, *user_uuid, /*use_vision=*/false, is_udp,
                std::vector<uint8_t>{}, std::move(enc_eng));
        }

        if (is_tcp && cfg_has_reality && cfg_has_enc) {
            // Layered REALITY + TCP + VLESS Encryption (`DirectMode::KeepOuter`).
            auto [fd, eng] = open_reality_conn({"h2", "http/1.1"});
            if (fd < 0 || !eng) return nullptr;
            struct LayeredCliPull {
                std::shared_ptr<reality::ClientSessionEngine> eng;
                int fd{-1};
                std::vector<uint8_t> buf;
                size_t pos{0};
                bool read_exact(uint8_t* dst, size_t n) {
                    size_t off = 0;
                    while (off < n) {
                        if (pos < buf.size()) {
                            size_t take = std::min(n - off, buf.size() - pos);
                            std::memcpy(dst + off, buf.data() + pos, take);
                            pos += take;
                            off += take;
                            continue;
                        }
                        buf.clear();
                        pos = 0;
                        if (!eng->read_server_into(fd, buf) || buf.empty()) return false;
                    }
                    return true;
                }
            };
            auto pull = std::make_shared<LayeredCliPull>();
            pull->eng = eng;
            pull->fd = fd;
            auto enc_eng = std::make_shared<enc::ClientSessionEngine>(enc_state);
            auto read_exact = [pull](uint8_t* dst, size_t n) {
                return pull->read_exact(dst, n);
            };
            auto write_all = [eng, fd](const uint8_t* data, size_t n) {
                return eng->write_server(fd, data, n);
            };
            if (!enc_eng->handshake_stream(read_exact, write_all)) {
                ::close(fd);
                return nullptr;
            }
            struct LayeredClientStream final : public InboundStream {
                int fd{-1};
                std::shared_ptr<LayeredCliPull> pull;
                std::shared_ptr<enc::ClientSessionEngine> enc_eng;
                std::unique_ptr<vision::VisionCodec> vision;
                bool use_vision{false};
                bool is_udp{false};
                bool keep_xor{false};
                bool resp_parsed{false};
                std::vector<uint8_t> resp_buf;
                ContiguousByteBuffer pending;
                std::atomic<bool> direct_r{false};
                std::atomic<bool> direct_w{false};
                std::atomic<bool> aborted{false};
                std::mutex w_mu;
                std::vector<uint8_t> pending_req;
                AlignedRawBuf w_scratch;
                ~LayeredClientStream() override {
                    if (fd >= 0) {
                        ::shutdown(fd, SHUT_RDWR);
                        ::close(fd);
                        fd = -1;
                    }
                }
                size_t read(uint8_t* buffer, size_t capacity) override {
                    if (capacity == 0 || aborted.load(std::memory_order_acquire)) return 0;
                    auto rd_ex = [this](uint8_t* d, size_t n) { return pull->read_exact(d, n); };
                    for (;;) {
                        if (use_vision && vision && vision->has_plain()) {
                            return vision->pop_plain(buffer, capacity);
                        }
                        if (!pending.empty() && (!is_udp || resp_parsed)) {
                            if (!is_udp) return pending.pop(buffer, capacity);
                            if (pending.size() >= 2) {
                                size_t plen = (size_t(pending.data()[0]) << 8) | pending.data()[1];
                                if (pending.size() >= 2 + plen) {
                                    if (plen == 0) { pending.consume(2); continue; }
                                    size_t take = std::min(capacity, plen);
                                    std::memcpy(buffer, pending.data() + 2, take);
                                    pending.consume(2 + plen);
                                    return take;
                                }
                            }
                        }
                        std::vector<uint8_t> chunk;
                        if (direct_r.load(std::memory_order_acquire)) {
                            if (pull->pos < pull->buf.size()) {
                                chunk.assign(pull->buf.data() + pull->pos,
                                             pull->buf.data() + pull->buf.size());
                                pull->buf.clear();
                                pull->pos = 0;
                            } else if (!pull->eng->read_server_into(fd, chunk)) {
                                return 0;
                            }
                            if (keep_xor && !chunk.empty()) {
                                enc_eng->rx_xor_inplace(chunk.data(), chunk.size());
                            }
                            pending.append(chunk.data(), chunk.size());
                            continue;
                        }
                        if (!enc_eng->read_stream_into(rd_ex, chunk)) return 0;
                        const uint8_t* p = chunk.data();
                        size_t n = chunk.size();
                        if (!resp_parsed) {
                            resp_buf.insert(resp_buf.end(), p, p + n);
                            size_t used = 0;
                            auto st = vl::try_parse_response(resp_buf.data(), resp_buf.size(), used);
                            if (st == vl::ParseStatus::Invalid) return 0;
                            if (st == vl::ParseStatus::NeedMore) continue;
                            resp_parsed = true;
                            chunk.assign(resp_buf.begin() + static_cast<ptrdiff_t>(used), resp_buf.end());
                            resp_buf.clear();
                            p = chunk.data();
                            n = chunk.size();
                        }
                        if (n == 0) continue;
                        if (use_vision && vision && !vision->unpad_finished()) {
                            bool sw = false;
                            vision->push_wire(p, n, sw);
                            if (sw) direct_r.store(true, std::memory_order_release);
                            continue;
                        }
                        pending.append(p, n);
                    }
                }
                size_t write(const uint8_t* data, size_t len) override {
                    if (aborted.load(std::memory_order_acquire)) return 0;
                    std::lock_guard<std::mutex> lock(w_mu);
                    auto wr_all = [this](const uint8_t* d, size_t n) {
                        return pull->eng->write_server(fd, d, n);
                    };
                    if (is_udp) {
                        if (len > vl::kMaxUdpPayload) return len;
                        uint8_t hdr[2] = {static_cast<uint8_t>(len >> 8), static_cast<uint8_t>(len & 0xFF)};
                        return enc_eng->write_stream_prefix(wr_all, hdr, 2, data, len) ? len : 0;
                    }
                    if (len == 0) return 0;
                    if (direct_w.load(std::memory_order_acquire)) {
                        if (!keep_xor) return wr_all(data, len) ? len : 0;
                        w_scratch.ensure_capacity(len);
                        std::memcpy(w_scratch.data(), data, len);
                        enc_eng->tx_xor_inplace(w_scratch.data(), len);
                        return wr_all(w_scratch.data(), len) ? len : 0;
                    }
                    if (!use_vision || !vision || !vision->writer_is_padding()) {
                        if (!pending_req.empty()) {
                            std::vector<uint8_t> req = std::move(pending_req);
                            pending_req.clear();
                            return enc_eng->write_stream_prefix(wr_all, req.data(), req.size(), data, len) ? len : 0;
                        }
                        return enc_eng->write_stream(wr_all, data, len) ? len : 0;
                    }
                    bool sw = false;
                    size_t flen = 0;
                    const uint8_t* tptr = nullptr;
                    size_t tlen = 0;
                    std::vector<uint8_t> req = std::move(pending_req);
                    pending_req.clear();
                    vision->seal_write_into(data, len, w_scratch, flen, tptr, tlen, sw,
                                            req.empty() ? nullptr : req.data(), req.size());
                    if (!enc_eng->write_stream(wr_all, w_scratch.data(), flen)) return 0;
                    if (sw) {
                        direct_w.store(true, std::memory_order_release);
                        if (tlen > 0) {
                            if (!keep_xor) return wr_all(tptr, tlen) ? len : 0;
                            std::vector<uint8_t> tmp(tptr, tptr + tlen);
                            enc_eng->tx_xor_inplace(tmp.data(), tmp.size());
                            return wr_all(tmp.data(), tmp.size()) ? len : 0;
                        }
                    }
                    return len;
                }
                void close_write() override {
                    std::lock_guard<std::mutex> lock(w_mu);
                    if (!pending_req.empty()) {
                        auto wr_all = [this](const uint8_t* d, size_t n) {
                            return pull->eng->write_server(fd, d, n);
                        };
                        (void)enc_eng->write_stream(wr_all, pending_req.data(), pending_req.size());
                        pending_req.clear();
                    }
                    if (!is_udp && fd >= 0) ::shutdown(fd, SHUT_WR);
                }
                void abort() override {
                    aborted.store(true, std::memory_order_release);
                    if (fd >= 0) ::shutdown(fd, SHUT_RDWR);
                }
            };
            if (!wire_vision) {
                if (!enc_eng->write_stream(write_all, req_wire->data(), req_wire->size())) {
                    ::close(fd);
                    return nullptr;
                }
            }
            auto st = std::make_shared<LayeredClientStream>();
            st->fd = fd;
            st->pull = std::move(pull);
            st->enc_eng = std::move(enc_eng);
            st->keep_xor = (st->enc_eng->xor_mode() == enc::XorMode::Random);
            st->use_vision = wire_vision;
            st->is_udp = is_udp && !use_xudp_mux;
            if (wire_vision) {
                st->vision = std::make_unique<vision::VisionCodec>(*user_uuid);
                st->pending_req = std::move(*req_wire);
            }
            if (use_xudp_mux) {
                return std::make_shared<VlessClientXudpStream>(std::move(st), destination);
            }
            return st;
        }

        if (is_tcp) {
            auto [fd, eng] = open_reality_conn({"h2", "http/1.1"});
            if (fd < 0 || !eng) return nullptr;
            if (wire_vision) {
                // Defer the ~65B VLESS request header to coalesce with the first
                // Vision-padded write() block (900-1400B) in one outer TLS record.
                if (use_xudp_mux) {
                    auto carrier = std::make_shared<VlessClientTcpStream>(
                        fd, std::move(eng), *user_uuid, /*use_vision=*/true,
                        /*is_udp=*/false, std::move(*req_wire));
                    return std::make_shared<VlessClientXudpStream>(std::move(carrier),
                                                                   destination);
                }
                return std::make_shared<VlessClientTcpStream>(
                    fd, std::move(eng), *user_uuid, /*use_vision=*/true, is_udp,
                    std::move(*req_wire));
            }
            if (!eng->write_server(fd, req_wire->data(), req_wire->size())) {
                ::close(fd);
                return nullptr;
            }
            return std::make_shared<VlessClientTcpStream>(fd, std::move(eng), *user_uuid,
                                                          /*use_vision=*/false, is_udp);
        }

        // XHTTP over REALITY or cleartext h2c (`security: "none"`):
        auto open_h2_holder = [&]() -> std::shared_ptr<ClientH2Holder> {
            auto holder = std::make_shared<ClientH2Holder>();
            xhttp::ByteTransport bio;
            if (cfg_has_reality) {
                auto [fd, eng] = open_reality_conn({"h2"});
                if (fd < 0 || !eng) return nullptr;
                if (!eng->negotiated_alpn().empty() && eng->negotiated_alpn() != "h2") {
                    ::close(fd);
                    return nullptr;
                }
                holder->fd = fd;
                holder->engine = eng;
                bio.read_chunk = [eng, fd](std::vector<uint8_t>& out) -> bool {
                    return eng->read_server_into(fd, out);
                };
                bio.read_span = [eng, fd](const uint8_t*& ptr, size_t& len) -> bool {
                    return eng->read_server_span(fd, ptr, len);
                };
                bio.write_all = [eng, fd](const uint8_t* data, size_t len) -> bool {
                    return eng->write_server(fd, data, len);
                };
                bio.write_prefix = [eng, fd](const uint8_t* p1, size_t n1,
                                             const uint8_t* p2, size_t n2) -> bool {
                    return eng->write_server_prefix(fd, p1, n1, p2, n2);
                };
                bio.write_h2_data = [eng, fd](uint32_t sid, uint8_t final_flags,
                                              const uint8_t* data, size_t len,
                                              size_t max_frame) -> bool {
                    return eng->write_server_h2_data(fd, sid, final_flags, data, len,
                                                     max_frame);
                };
                bio.close_transport = [fd]() { ::shutdown(fd, SHUT_RDWR); };
            } else {
                int fd = dial_tcp_endpoint(cfg.address, cfg.port, cfg.dns);
                if (fd < 0) return nullptr;
                holder->fd = fd;
                bio.read_chunk = [fd](std::vector<uint8_t>& out) -> bool {
                    out.resize(32768);
                    for (;;) {
                        ssize_t n = ::recv(fd, out.data(), out.size(), 0);
                        if (n < 0) {
                            if (errno == EINTR) continue;
                            out.clear();
                            return false;
                        }
                        if (n == 0) {
                            out.clear();
                            return false;
                        }
                        out.resize(static_cast<size_t>(n));
                        return true;
                    }
                };
                bio.write_all = [fd](const uint8_t* data, size_t len) -> bool {
                    return write_all_fd(fd, data, len);
                };
                bio.close_transport = [fd]() { ::shutdown(fd, SHUT_RDWR); };
            }

            holder->h2 = xhttp::H2Connection::create_client(std::move(bio));
            if (!holder->h2) return nullptr;
            return holder;
        };

        std::string xmode = ascii_lower(cfg.xhttp_mode);
        if (xmode.empty() || xmode == "auto") xmode = "stream-one";
        const std::string scheme = cfg_has_reality ? "https" : "http";

        std::string base = xhttp::normalize_base_path(cfg.xhttp_path);
        std::string slash_prefix = (base == "/") ? "/" : (base + "/");

        auto finalize_xhttp = [&](std::vector<std::shared_ptr<ClientH2Holder>> holders,
                                  std::shared_ptr<xhttp::H2Stream> down_stream,
                                  std::function<bool(const uint8_t*, size_t)> write_fn,
                                  std::function<void()> close_up_fn)
            -> std::shared_ptr<InboundStream> {
            if (!cfg_has_enc) {
                if (!write_fn(req_wire->data(), req_wire->size())) return nullptr;
                return std::make_shared<VlessClientXhttpStream>(
                    std::move(holders), std::move(down_stream),
                    std::move(write_fn), std::move(close_up_fn), is_udp);
            }
            struct EncXhttpClient final : public InboundStream {
                std::vector<std::shared_ptr<ClientH2Holder>> holders;
                std::shared_ptr<xhttp::H2Stream> down;
                std::function<bool(const uint8_t*, size_t)> raw_write;
                std::function<void()> raw_close_up;
                std::shared_ptr<enc::ClientSessionEngine> enc_eng;
                bool is_udp{false};
                std::vector<uint8_t> rx_buf;
                size_t rx_pos{0};
                bool resp_parsed{false};
                std::vector<uint8_t> resp_buf;
                ContiguousByteBuffer pending;
                std::mutex w_mu;
                std::vector<uint8_t> udp_scratch;
                std::atomic<bool> aborted{false};
                ~EncXhttpClient() override {
                    if (raw_close_up) raw_close_up();
                    if (down) down->cancel();
                }
                bool read_exact(uint8_t* dst, size_t n) {
                    size_t off = 0;
                    while (off < n) {
                        if (rx_pos < rx_buf.size()) {
                            size_t take = std::min(n - off, rx_buf.size() - rx_pos);
                            std::memcpy(dst + off, rx_buf.data() + rx_pos, take);
                            rx_pos += take;
                            off += take;
                            continue;
                        }
                        rx_buf.resize(32768);
                        rx_pos = 0;
                        bool failed = false;
                        size_t got = down->read_body(rx_buf.data(), rx_buf.size(), failed);
                        if (failed || got == 0) {
                            rx_buf.clear();
                            return false;
                        }
                        rx_buf.resize(got);
                    }
                    return true;
                }
                size_t read(uint8_t* buffer, size_t capacity) override {
                    if (capacity == 0 || aborted.load(std::memory_order_acquire)) return 0;
                    auto rd_ex = [this](uint8_t* d, size_t n) { return read_exact(d, n); };
                    for (;;) {
                        if (resp_parsed) {
                            if (!is_udp && !pending.empty()) return pending.pop(buffer, capacity);
                            if (is_udp && pending.size() >= 2) {
                                size_t plen = (size_t(pending.data()[0]) << 8) | pending.data()[1];
                                if (pending.size() >= 2 + plen) {
                                    if (plen == 0) { pending.consume(2); continue; }
                                    size_t take = std::min(capacity, plen);
                                    std::memcpy(buffer, pending.data() + 2, take);
                                    pending.consume(2 + plen);
                                    return take;
                                }
                            }
                        }
                        std::vector<uint8_t> chunk;
                        if (!enc_eng->read_stream_into(rd_ex, chunk)) return 0;
                        if (!resp_parsed) {
                            resp_buf.insert(resp_buf.end(), chunk.begin(), chunk.end());
                            size_t used = 0;
                            auto st = vl::try_parse_response(resp_buf.data(), resp_buf.size(), used);
                            if (st == vl::ParseStatus::Invalid) return 0;
                            if (st == vl::ParseStatus::NeedMore) continue;
                            resp_parsed = true;
                            pending.append(resp_buf.data() + used, resp_buf.size() - used);
                            resp_buf.clear();
                        } else {
                            pending.append(chunk.data(), chunk.size());
                        }
                    }
                }
                size_t write(const uint8_t* data, size_t len) override {
                    if (aborted.load(std::memory_order_acquire)) return 0;
                    std::lock_guard<std::mutex> lock(w_mu);
                    if (is_udp) {
                        if (len > vl::kMaxUdpPayload) return len;
                        uint8_t hdr[2] = {static_cast<uint8_t>(len >> 8), static_cast<uint8_t>(len & 0xFF)};
                        return enc_eng->write_stream_prefix(raw_write, hdr, 2, data, len) ? len : 0;
                    }
                    if (len == 0) return 0;
                    return enc_eng->write_stream(raw_write, data, len) ? len : 0;
                }
                void close_write() override {
                    std::lock_guard<std::mutex> lock(w_mu);
                    if (raw_close_up) {
                        auto fn = std::move(raw_close_up);
                        fn();
                    }
                }
                void abort() override {
                    if (aborted.exchange(true, std::memory_order_acq_rel)) return;
                    if (down) down->cancel();
                    for (auto& h : holders) {
                        if (!h) continue;
                        if (h->h2) h->h2->shutdown();
                        if (h->fd >= 0) ::shutdown(h->fd, SHUT_RDWR);
                    }
                }
            };
            auto obj = std::make_shared<EncXhttpClient>();
            obj->holders = std::move(holders);
            obj->down = std::move(down_stream);
            obj->raw_write = std::move(write_fn);
            obj->raw_close_up = std::move(close_up_fn);
            obj->enc_eng = std::make_shared<enc::ClientSessionEngine>(enc_state);
            obj->is_udp = is_udp;
            auto rd_ex = [obj](uint8_t* d, size_t n) { return obj->read_exact(d, n); };
            if (!obj->enc_eng->handshake_stream(rd_ex, obj->raw_write)) {
                return nullptr;
            }
            if (!obj->enc_eng->write_stream(obj->raw_write, req_wire->data(), req_wire->size())) {
                return nullptr;
            }
            return obj;
        };

        if (xmode == "stream-one") {
            auto holder = open_h2_holder();
            if (!holder) return nullptr;
            std::string path = slash_prefix + "?x_padding=" + xhttp::generate_x_padding();
            xhttp::HeaderList hdrs = {{"content-type", "application/grpc"}};
            auto stream =
                holder->h2->open_stream("POST", scheme, sni, path, hdrs, false);
            if (!stream) return nullptr;
            return finalize_xhttp(
                std::vector<std::shared_ptr<ClientH2Holder>>{holder}, stream,
                [stream](const uint8_t* d, size_t n) {
                    return stream->write_body(d, n, false);
                },
                [stream]() { (void)stream->close_write(); });
        }

        if (xmode == "stream-up") {
            // Xray XMUX pairs the GET and POST across separate H2 connections.
            std::string session_id = xhttp::generate_session_uuid();
            auto down_holder = open_h2_holder();
            auto up_holder = open_h2_holder();
            if (!down_holder || !up_holder) return nullptr;

            std::string down_path =
                slash_prefix + session_id + "?x_padding=" + xhttp::generate_x_padding();
            auto down_stream = down_holder->h2->open_stream("GET", scheme, sni,
                                                            down_path, {}, true);
            if (!down_stream) return nullptr;

            std::string up_path =
                slash_prefix + session_id + "?x_padding=" + xhttp::generate_x_padding();
            xhttp::HeaderList up_hdrs = {{"content-type", "application/grpc"}};
            auto up_stream = up_holder->h2->open_stream("POST", scheme, sni, up_path,
                                                        up_hdrs, false);
            if (!up_stream) return nullptr;
            auto st = down_stream->wait_response_status();
            if (!st.has_value() || *st != 200) return nullptr;

            return finalize_xhttp(
                std::vector<std::shared_ptr<ClientH2Holder>>{down_holder, up_holder},
                down_stream,
                [up_stream](const uint8_t* d, size_t n) {
                    return up_stream->write_body(d, n, false);
                },
                [up_stream]() { (void)up_stream->close_write(); });
        }

        if (xmode == "packet-up") {
            std::string session_id = xhttp::generate_session_uuid();
            auto down_holder = open_h2_holder();
            auto up_holder = open_h2_holder();
            if (!down_holder || !up_holder) return nullptr;

            std::string down_path =
                slash_prefix + session_id + "?x_padding=" + xhttp::generate_x_padding();
            auto down_stream = down_holder->h2->open_stream("GET", scheme, sni,
                                                            down_path, {}, true);
            if (!down_stream) return nullptr;

            auto send_packet_post = [up_holder, slash_prefix, session_id, scheme, sni](
                                        uint64_t seq, const uint8_t* payload,
                                        size_t len) -> bool {
                std::string ppath = slash_prefix + session_id + "/" +
                                    std::to_string(seq) +
                                    "?x_padding=" + xhttp::generate_x_padding();
                xhttp::HeaderList hdrs = {{"content-length", std::to_string(len)}};
                auto ps =
                    up_holder->h2->open_stream("POST", scheme, sni, ppath, hdrs, len == 0);
                if (!ps) return false;
                if (len > 0 && !ps->write_body(payload, len, /*end_stream=*/true)) {
                    return false;
                }
                auto status = ps->wait_response_status();
                return status.has_value() && *status == 200;
            };

            auto next_seq = std::make_shared<uint64_t>(0);
            auto st = down_stream->wait_response_status();
            if (!st.has_value() || *st != 200) return nullptr;

            return finalize_xhttp(
                std::vector<std::shared_ptr<ClientH2Holder>>{down_holder, up_holder},
                down_stream,
                [send_packet_post, next_seq](const uint8_t* d, size_t n) -> bool {
                    constexpr size_t kMaxPostPacket = 1024 * 1024;
                    size_t off = 0;
                    while (off < n) {
                        size_t chunk = std::min(kMaxPostPacket, n - off);
                        if (!send_packet_post(*next_seq, d + off, chunk)) {
                            return false;
                        }
                        *next_seq += 1;
                        off += chunk;
                    }
                    return true;
                },
                []() {});
        }

        return nullptr;
    };
}

}  // namespace kerlico
