#include "server_stream.hpp"
#include "pending_bytes.hpp"
#include "relay_reactor.hpp"
#include "vless.hpp"
#include "xhttp_lane.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <sys/socket.h>
#include <unistd.h>

namespace kerlico::vless_detail {

namespace vl = ::kerlico::vless;

namespace {

// Uplink callbacks run on the H2 reader or a packet-up worker. The shard
// owns target reads and reserves H2 window credit before accepting replies.
class VlessXhttpReactorSession final : public vl::ReactorSession {
public:
    static constexpr size_t kMaxDownBatch = (16384 - 9) * 8;  // 131000B = 8 full TLS 1.3 records
    static constexpr size_t kHighDownOverflow = 256 * 1024;
    static constexpr size_t kLowDownOverflow = 64 * 1024;
    static constexpr size_t kPacketUpSoftCap = 2 * 1024 * 1024;
    static constexpr size_t kHardPendingCap = 8 * 1024 * 1024;

    VlessXhttpReactorSession(int target_fd,
                             std::shared_ptr<xhttp::H2Stream> down_stream,
                             std::shared_ptr<xhttp::H2Stream> up_stream,
                             std::shared_ptr<XhttpSessionLane> lane,
                             bool response_pending,
                             TrafficCounters counters, int idle_timeout_sec,
                             void* owner, std::function<void()> on_teardown);

    ~VlessXhttpReactorSession() override {
        close_target_locked();
    }

    void seed_target_tx(const uint8_t* data, size_t len) {
        if (data != nullptr && len > 0) {
            std::lock_guard<std::mutex> lk(tx_mu_);
            target_tx_pending_.append(data, len);
            pending_initial_uplink_ += len;
        }
    }

    void on_attach(vl::VlessRelayShard& shard, int64_t now_ms) noexcept override;
    void on_timer(vl::VlessRelayShard& shard, int64_t now_ms) noexcept override;
    void force_close(vl::VlessRelayShard& shard) noexcept override {
        teardown(shard, /*clean_eof=*/false);
    }

    // Invoked inline by H2 reader thread (stream-one / stream-up) or packet-up
    // handler when uplink payload bytes arrive.
    int64_t push_uplink_direct(const uint8_t* data, size_t len, bool end_stream,
                               bool from_h2_stream) noexcept;
    bool attach_up_stream_direct(const std::shared_ptr<xhttp::H2Stream>& up_s) noexcept;

private:
    int64_t push_uplink_direct_serial(const uint8_t* data, size_t len,
                                      bool end_stream,
                                      bool from_h2_stream) noexcept;
    static void on_fd_trampoline(void* ctx, int fd, uint32_t events,
                                 int64_t now_ms, vl::VlessRelayShard& shard) noexcept {
        static_cast<VlessXhttpReactorSession*>(ctx)->on_fd_event(fd, events, now_ms, shard);
    }

    void add_uplink(size_t n) noexcept {
        if (n == 0) return;
        if (counters_.uplink[0]) counters_.uplink[0]->fetch_add(n, std::memory_order_relaxed);
        if (counters_.uplink[1]) counters_.uplink[1]->fetch_add(n, std::memory_order_relaxed);
        if (counters_.uplink[2]) counters_.uplink[2]->fetch_add(n, std::memory_order_relaxed);
    }

    void add_downlink(size_t n) noexcept {
        if (n == 0) return;
        if (counters_.downlink[0]) counters_.downlink[0]->fetch_add(n, std::memory_order_relaxed);
        if (counters_.downlink[1]) counters_.downlink[1]->fetch_add(n, std::memory_order_relaxed);
        if (counters_.downlink[2]) counters_.downlink[2]->fetch_add(n, std::memory_order_relaxed);
    }

    void on_fd_event(int fd, uint32_t events, int64_t now_ms,
                     vl::VlessRelayShard& shard) noexcept;
    bool on_proactor_recv(int fd, uint8_t* buf_data, int32_t res, uint16_t bid,
                          int64_t now_ms, vl::VlessRelayShard& shard) noexcept;
    void flush_h2_overflow(vl::VlessRelayShard& shard, int64_t now_ms) noexcept;
    void pump_downlink(vl::VlessRelayShard& shard, int64_t now_ms) noexcept;
    void update_target_mask(vl::VlessRelayShard& shard) noexcept;
    void teardown(vl::VlessRelayShard& shard, bool clean_eof) noexcept;

    static void on_xhttp_tick_flush_trampoline(void* ctx,
                                               vl::VlessRelayShard& shard) noexcept {
        auto* self = static_cast<VlessXhttpReactorSession*>(ctx);
        if (self->closed || self->waiting_h2_window_) return;
        self->flush_h2_overflow(shard, vl::reactor_now_ms());
        if (!self->closed) self->update_target_mask(shard);
    }

    static bool on_proactor_recv_trampoline(void* ctx, int fd, uint8_t* buf_data,
                                            int32_t res, uint16_t bid,
                                            int64_t now_ms,
                                            vl::VlessRelayShard& shard) noexcept {
        return static_cast<VlessXhttpReactorSession*>(ctx)->on_proactor_recv(
            fd, buf_data, res, bid, now_ms, shard);
    }

    void close_target_locked() noexcept {
        if (target_fd_ >= 0) {
            ::shutdown(target_fd_, SHUT_RDWR);
            ::close(target_fd_);
            target_fd_ = -1;
        }
    }

    vl::VlessRelayShard* shard_{nullptr};
    std::shared_ptr<xhttp::H2Stream> down_stream_;
    std::shared_ptr<xhttp::H2Stream> up_stream_;
    std::shared_ptr<XhttpSessionLane> lane_;
    bool response_pending_{true};
    bool target_eof_{false};
    bool waiting_h2_window_{false};
    bool down_read_paused_{false};
    ContiguousByteRing h2_down_overflow_;

    // Serializes initial pre-adoption buffer drain against live `direct_sink`
    // callbacks so uplink bytes never reorder across `set_direct_data_sink`.
    std::mutex uplink_serial_mu_;
    // Protects `target_fd_` uplink writes, backpressure queue, and teardown flag.
    std::mutex tx_mu_;
    std::condition_variable tx_space_cv_;
    int target_fd_{-1};
    bool tx_closed_{false};
    bool h2_eof_{false};
    bool target_shut_wr_{false};
    bool write_armed_posted_{false};
    ContiguousByteRing target_tx_pending_;
    size_t pending_initial_uplink_{0};
    uint32_t unacked_h2_rx_{0};

    TrafficCounters counters_;
    int64_t idle_timeout_ms_{300'000};
    std::atomic<int64_t> last_activity_ms_{0};
    std::function<void()> on_teardown_;
};

// Used for standalone VLESS `CommandUdp` (2-byte BE length-prefixed datagrams)
// and XHTTP TCP streams (coalescing the 2-byte VLESS response on first write).

class VlessServerGenericStream : public InboundStream {
public:
    VlessServerGenericStream(ReadChunkFn reader, WriteBytesFn writer, bool is_udp,
                             const uint8_t* initial_data, size_t initial_len,
                             ReadChunkTimeoutFn reader_timeout = {},
                             std::shared_ptr<xhttp::H2Stream> xhttp_down = nullptr,
                             std::shared_ptr<xhttp::H2Stream> xhttp_up = nullptr,
                             std::shared_ptr<XhttpSessionLane> xhttp_lane = nullptr,
                             void* reactor_owner = nullptr,
                             bool* xhttp_adopted = nullptr,
                             std::function<void()> on_xhttp_teardown = {},
                             std::function<void()> abort_fn = {})
        : reader_(std::move(reader)),
          reader_timeout_(std::move(reader_timeout)),
          writer_(std::move(writer)),
          is_udp_(is_udp),
          xhttp_down_(std::move(xhttp_down)),
          xhttp_up_(std::move(xhttp_up)),
          xhttp_lane_(std::move(xhttp_lane)),
          reactor_owner_(reactor_owner),
          xhttp_adopted_(xhttp_adopted),
          on_xhttp_teardown_(std::move(on_xhttp_teardown)),
          abort_fn_(std::move(abort_fn)) {
        if (initial_data != nullptr && initial_len > 0) {
            pending_.append(initial_data, initial_len);
        }
    }

    bool try_adopt_native_tcp_fd(int target_fd, const TrafficCounters& counters,
                                 int idle_timeout_sec,
                                 const uint8_t* initial_uplink = nullptr,
                                 size_t initial_uplink_len = 0) override {
        if (is_udp_ || target_fd < 0 || !xhttp_down_ || xhttp_adopted_ == nullptr) {
            return false;
        }
        auto* shard = vl::VlessRelayReactor::instance().next_shard();
        if (!shard) return false;
        auto sess = std::make_shared<VlessXhttpReactorSession>(
            target_fd, std::move(xhttp_down_), std::move(xhttp_up_),
            std::move(xhttp_lane_), response_pending_, counters, idle_timeout_sec,
            reactor_owner_, std::move(on_xhttp_teardown_));
        if (initial_uplink != nullptr && initial_uplink_len > 0) {
            sess->seed_target_tx(initial_uplink, initial_uplink_len);
        }
        if (!pending_.empty()) {
            sess->seed_target_tx(pending_.data(), pending_.size());
            pending_.clear();
        }
        *xhttp_adopted_ = true;
        shard->post_attach(std::move(sess));
        return true;
    }

    int64_t read_sniff(uint8_t* buffer, size_t capacity, int timeout_ms) override {
        if (aborted_.load(std::memory_order_acquire)) return 0;
        if (is_udp_) return -2;
        if (capacity == 0) return 0;
        if (!pending_.empty()) {
            return static_cast<int64_t>(pending_.pop(buffer, capacity));
        }
        if (!reader_timeout_) return -2;

        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(0, timeout_ms));
        for (;;) {
            auto now = std::chrono::steady_clock::now();
            if (now >= deadline) return -1;
            int rem_ms = std::max(
                1, static_cast<int>(
                       std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now)
                           .count()));
            chunk_scratch_.clear();
            int rc = reader_timeout_(chunk_scratch_, rem_ms);
            if (rc == -1) return -1;
            if (rc == 0) return 0;
            if (!chunk_scratch_.empty()) {
                size_t take = std::min(capacity, chunk_scratch_.size());
                std::memcpy(buffer, chunk_scratch_.data(), take);
                if (chunk_scratch_.size() > take) {
                    pending_.append(chunk_scratch_.data() + take,
                                    chunk_scratch_.size() - take);
                }
                return static_cast<int64_t>(take);
            }
        }
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        if (capacity == 0 || aborted_.load(std::memory_order_acquire)) return 0;
        if (!is_udp_) {
            if (!pending_.empty()) {
                return pending_.pop(buffer, capacity);
            }
            for (;;) {
                chunk_scratch_.clear();
                if (!reader_ || !reader_(chunk_scratch_)) return 0;
                if (!chunk_scratch_.empty()) break;
            }
            size_t take = std::min(capacity, chunk_scratch_.size());
            std::memcpy(buffer, chunk_scratch_.data(), take);
            if (chunk_scratch_.size() > take) {
                pending_.append(chunk_scratch_.data() + take,
                                chunk_scratch_.size() - take);
            }
            return take;
        }

        // CommandUdp: 2-byte big-endian length prefix per datagram.
        for (;;) {
            while (pending_.size() < 2) {
                chunk_scratch_.clear();
                if (!reader_ || !reader_(chunk_scratch_) || chunk_scratch_.empty()) return 0;
                pending_.append(chunk_scratch_.data(), chunk_scratch_.size());
            }
            const uint8_t* hdr = pending_.data();
            size_t pkt_len = (size_t(hdr[0]) << 8) | hdr[1];
            while (pending_.size() < 2 + pkt_len) {
                chunk_scratch_.clear();
                if (!reader_ || !reader_(chunk_scratch_) || chunk_scratch_.empty()) return 0;
                pending_.append(chunk_scratch_.data(), chunk_scratch_.size());
            }
            if (pkt_len == 0) {
                pending_.consume(2);
                continue;
            }
            size_t take = std::min(capacity, pkt_len);
            std::memcpy(buffer, pending_.data() + 2, take);
            pending_.consume(2 + pkt_len);
            return take;
        }
    }

    size_t write(const uint8_t* data, size_t length) override {
        if (aborted_.load(std::memory_order_acquire)) return 0;
        std::lock_guard<std::mutex> lock(write_mutex_);
        if (is_udp_) {
            if (length > vl::kMaxUdpPayload) {
                return length;  // Xray MultiLengthPacketWriter drops > 8190B datagrams
            }
            const size_t resp_len = response_pending_ ? 2 : 0;
            write_scratch_.resize(resp_len + 2 + length);
            uint8_t* dst = write_scratch_.data();
            if (response_pending_) {
                dst[0] = vl::kVersion;
                dst[1] = 0;
                dst += 2;
                response_pending_ = false;
            }
            dst[0] = static_cast<uint8_t>(length >> 8);
            dst[1] = static_cast<uint8_t>(length & 0xFF);
            if (data != nullptr && length > 0) {
                std::memcpy(dst + 2, data, length);
            }
            return (writer_ && writer_(write_scratch_.data(), write_scratch_.size()))
                       ? length
                       : 0;
        }

        if (length == 0) return 0;
        if (response_pending_) {
            write_scratch_.resize(2 + length);
            write_scratch_[0] = vl::kVersion;
            write_scratch_[1] = 0;
            std::memcpy(write_scratch_.data() + 2, data, length);
            response_pending_ = false;
            bool ok = writer_ && writer_(write_scratch_.data(), write_scratch_.size());
            write_scratch_.clear();
            write_scratch_.shrink_to_fit();
            return ok ? length : 0;
        }
        return (writer_ && writer_(data, length)) ? length : 0;
    }

    void abort() override;

private:
    ReadChunkFn reader_;
    ReadChunkTimeoutFn reader_timeout_;
    WriteBytesFn writer_;
    bool is_udp_{false};
    ContiguousByteBuffer pending_;
    std::vector<uint8_t> chunk_scratch_;
    std::mutex write_mutex_;
    std::vector<uint8_t> write_scratch_;
    bool response_pending_{true};
    std::atomic<bool> aborted_{false};
    std::shared_ptr<xhttp::H2Stream> xhttp_down_;
    std::shared_ptr<xhttp::H2Stream> xhttp_up_;
    std::shared_ptr<XhttpSessionLane> xhttp_lane_;
    void* reactor_owner_{nullptr};
    bool* xhttp_adopted_{nullptr};
    std::function<void()> on_xhttp_teardown_;
    std::function<void()> abort_fn_;
};

void VlessServerGenericStream::abort() {
    if (aborted_.exchange(true, std::memory_order_acq_rel)) return;
    if (xhttp_lane_) xhttp_lane_->close_session();
    if (xhttp_down_) xhttp_down_->cancel();
    if (xhttp_up_ && xhttp_up_ != xhttp_down_) xhttp_up_->cancel();
    if (on_xhttp_teardown_) {
        auto cb = std::move(on_xhttp_teardown_);
        cb();
    }
    if (abort_fn_) {
        auto fn = std::move(abort_fn_);
        fn();
    }
}

VlessXhttpReactorSession::VlessXhttpReactorSession(
    int target_fd, std::shared_ptr<xhttp::H2Stream> down_stream,
    std::shared_ptr<xhttp::H2Stream> up_stream,
    std::shared_ptr<XhttpSessionLane> lane, bool response_pending,
    TrafficCounters counters, int idle_timeout_sec, void* owner,
    std::function<void()> on_teardown)
    : down_stream_(std::move(down_stream)),
      up_stream_(std::move(up_stream)),
      lane_(std::move(lane)),
      response_pending_(response_pending),
      target_fd_(target_fd),
      counters_(std::move(counters)),
      idle_timeout_ms_(std::max<int64_t>(1000, int64_t(idle_timeout_sec) * 1000)),
      on_teardown_(std::move(on_teardown)) {
    owner_tag = owner;
}

void VlessXhttpReactorSession::on_attach(vl::VlessRelayShard& shard,
                                         int64_t now_ms) noexcept {
    shard_ = &shard;
    last_activity_ms_.store(now_ms, std::memory_order_relaxed);
    vl::set_nonblocking_fd(target_fd_);
    shard.add_proactor_fd(target_fd_, /*start_recv=*/true, this,
                          &on_fd_trampoline, &on_proactor_recv_trampoline);

    // Flush any sniffed / pre-buffered initial uplink bytes first.
    {
        std::lock_guard<std::mutex> lk(tx_mu_);
        if (pending_initial_uplink_ > 0) {
            add_uplink(pending_initial_uplink_);
            pending_initial_uplink_ = 0;
        }
        while (!target_tx_pending_.empty()) {
            struct iovec iov[2];
            int niov = target_tx_pending_.readable_iov(iov);
            ssize_t w = ::writev(target_fd_, iov, niov);
            if (w > 0) {
                target_tx_pending_.consume(static_cast<size_t>(w));
                continue;
            }
            if (w < 0 && errno == EINTR) continue;
            if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
            teardown(shard, false);
            return;
        }
    }

    auto weak_self = std::weak_ptr<vl::ReactorSession>(shared_from_this());
    auto trigger_close = [weak_self, &shard]() {
        shard.post_task([weak_self](vl::VlessRelayShard& sh) {
            if (auto sp = weak_self.lock()) {
                sp->force_close(sh);
            }
        });
    };
    down_stream_->set_close_callback(trigger_close);

    // Hold uplink_serial_mu_ across sink installation and the initial drain.
    // Concurrent DATA must follow all bytes received before adoption.
    if (lane_) {
        std::shared_ptr<xhttp::H2Stream> existing_up;
        auto lane_sink = [weak_self](const uint8_t* d, size_t n, bool eof,
                                     bool from_h2) -> int64_t {
            auto sp = weak_self.lock();
            if (!sp) return -1;
            return static_cast<VlessXhttpReactorSession*>(sp.get())
                ->push_uplink_direct(d, n, eof, from_h2);
        };
        auto up_attached_cb =
            [weak_self](const std::shared_ptr<xhttp::H2Stream>& up_s) -> bool {
            auto sp = weak_self.lock();
            if (!sp) return false;
            return static_cast<VlessXhttpReactorSession*>(sp.get())
                ->attach_up_stream_direct(up_s);
        };
        if (!lane_->install_direct_sink(std::move(lane_sink),
                                        std::move(up_attached_cb), existing_up,
                                        trigger_close)) {
            teardown(shard, false);
            return;
        }
        if (existing_up && !attach_up_stream_direct(existing_up)) {
            teardown(shard, false);
            return;
        }
    } else {
        std::shared_ptr<xhttp::H2Stream> up_s;
        {
            std::lock_guard<std::mutex> lk(tx_mu_);
            up_s = up_stream_;
        }
        if (up_s && !attach_up_stream_direct(up_s)) {
            teardown(shard, false);
            return;
        }
    }

    if (!closed) update_target_mask(shard);
}

bool VlessXhttpReactorSession::attach_up_stream_direct(
    const std::shared_ptr<xhttp::H2Stream>& up_s) noexcept {
    if (!up_s) return true;
    {
        std::lock_guard<std::mutex> lk(tx_mu_);
        if (tx_closed_) return false;
        up_stream_ = up_s;
    }
    auto weak_self = std::weak_ptr<vl::ReactorSession>(shared_from_this());
    std::lock_guard<std::mutex> ulk(uplink_serial_mu_);
    bool already_eof = false;
    bool already_reset = false;
    std::vector<uint8_t> buf;
    if (!up_s->set_direct_data_sink(
            [weak_self](const uint8_t* d, size_t n, bool eof) -> int64_t {
                auto sp = weak_self.lock();
                if (!sp) return -1;
                return static_cast<VlessXhttpReactorSession*>(sp.get())
                    ->push_uplink_direct(d, n, eof, /*from_h2_stream=*/true);
            },
            already_eof, already_reset, buf)) {
        return false;
    }
    if (!buf.empty()) {
        if (push_uplink_direct_serial(buf.data(), buf.size(), already_eof, false) < 0) {
            return false;
        }
    } else if (already_eof) {
        (void)push_uplink_direct_serial(nullptr, 0, true, false);
    }
    return true;
}

int64_t VlessXhttpReactorSession::push_uplink_direct(const uint8_t* data, size_t len,
                                                     bool end_stream,
                                                     bool from_h2_stream) noexcept {
    std::lock_guard<std::mutex> ulk(uplink_serial_mu_);
    return push_uplink_direct_serial(data, len, end_stream, from_h2_stream);
}

int64_t VlessXhttpReactorSession::push_uplink_direct_serial(
    const uint8_t* data, size_t len, bool end_stream,
    bool from_h2_stream) noexcept {
    bool need_arm_write = false;
    int64_t accepted = 0;
    {
        std::unique_lock<std::mutex> lk(tx_mu_);
        if (tx_closed_ || target_fd_ < 0) return -1;
        if (!from_h2_stream && len > 0 &&
            target_tx_pending_.size() >= kPacketUpSoftCap) {
            // Delay POST completion when the target lags. The soft cap applies
            // backpressure. A separate hard limit bounds queued bytes.
            tx_space_cv_.wait_for(lk, std::chrono::seconds(30), [&]() {
                return tx_closed_ || target_fd_ < 0 ||
                       target_tx_pending_.size() < kPacketUpSoftCap;
            });
            if (tx_closed_ || target_fd_ < 0) return -1;
        }
        if (len > 0 && target_tx_pending_.size() + len > kHardPendingCap) {
            return -1;
        }
        if (len > 0 && data != nullptr) {
            add_uplink(len);
            if (!target_tx_pending_.empty()) {
                target_tx_pending_.append(data, len);
                if (from_h2_stream) unacked_h2_rx_ += static_cast<uint32_t>(len);
                if (!write_armed_posted_) {
                    write_armed_posted_ = true;
                    need_arm_write = true;
                }
            } else {
                size_t off = 0;
                const int fl = vl::vless_send_flags();
                while (off < len) {
                    ssize_t w = ::send(target_fd_, data + off, len - off, fl);
                    if (w > 0) {
                        off += static_cast<size_t>(w);
                        continue;
                    }
                    if (w == 0) return -1;
                    if (errno == EINTR) continue;
                    if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        const size_t rem = len - off;
                        target_tx_pending_.append(data + off, rem);
                        if (from_h2_stream) unacked_h2_rx_ += static_cast<uint32_t>(rem);
                        if (!write_armed_posted_) {
                            write_armed_posted_ = true;
                            need_arm_write = true;
                        }
                        break;
                    }
                    return -1;
                }
                accepted = static_cast<int64_t>(off);
            }
        }
        if (end_stream) {
            h2_eof_ = true;
            if (target_tx_pending_.empty() && !target_shut_wr_) {
                target_shut_wr_ = true;
                ::shutdown(target_fd_, SHUT_WR);
            }
        }
    }
    last_activity_ms_.store(vl::reactor_now_ms(), std::memory_order_relaxed);
    if (need_arm_write && shard_ != nullptr) {
        auto weak_self = std::weak_ptr<vl::ReactorSession>(shared_from_this());
        shard_->post_task([weak_self](vl::VlessRelayShard& sh) {
            if (auto sp = weak_self.lock()) {
                auto* s = static_cast<VlessXhttpReactorSession*>(sp.get());
                if (!s->closed) s->update_target_mask(sh);
            }
        });
    }
    return accepted;
}

void VlessXhttpReactorSession::on_fd_event(int fd, uint32_t events, int64_t now_ms,
                                           vl::VlessRelayShard& shard) noexcept {
    if (closed || fd != target_fd_) return;

    if (events & vl::kEvWrite) {
        uint32_t to_refund = 0;
        bool write_err = false;
        bool wake_packet_up = false;
        std::shared_ptr<xhttp::H2Stream> up_s;
        {
            std::lock_guard<std::mutex> lk(tx_mu_);
            up_s = up_stream_;
            size_t drained = 0;
            while (!target_tx_pending_.empty()) {
                struct iovec iov[2];
                int niov = target_tx_pending_.readable_iov(iov);
                ssize_t w = ::writev(target_fd_, iov, niov);
                if (w > 0) {
                    target_tx_pending_.consume(static_cast<size_t>(w));
                    drained += static_cast<size_t>(w);
                    continue;
                }
                if (w < 0 && errno == EINTR) continue;
                if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
                write_err = true;
                break;
            }
            if (drained > 0 && target_tx_pending_.size() < kPacketUpSoftCap) {
                wake_packet_up = true;
            }
            if (target_tx_pending_.empty()) {
                write_armed_posted_ = false;
                to_refund = unacked_h2_rx_;
                unacked_h2_rx_ = 0;
                if (h2_eof_ && !target_shut_wr_) {
                    target_shut_wr_ = true;
                    ::shutdown(target_fd_, SHUT_WR);
                }
            } else if (drained > 0 && unacked_h2_rx_ > 0 &&
                       target_tx_pending_.size() <= 512 * 1024) {
                to_refund = static_cast<uint32_t>(
                    std::min<size_t>(drained, unacked_h2_rx_));
                unacked_h2_rx_ -= to_refund;
            }
        }
        if (wake_packet_up) tx_space_cv_.notify_all();
        if (write_err) {
            teardown(shard, false);
            return;
        }
        last_activity_ms_.store(now_ms, std::memory_order_relaxed);
        if (to_refund > 0 && up_s) {
            up_s->refund_recv_window(to_refund);
        }
    }

    if ((events & (vl::kEvRead | vl::kEvErr)) && !target_eof_ && !waiting_h2_window_) {
        pump_downlink(shard, now_ms);
        if (closed) return;
    }

    if (!closed) {
        bool both_done = false;
        {
            std::lock_guard<std::mutex> lk(tx_mu_);
            both_done = target_eof_ && h2_eof_ && target_tx_pending_.empty();
        }
        if (both_done) {
            teardown(shard, /*clean_eof=*/true);
            return;
        }
        update_target_mask(shard);
    }
}

void VlessXhttpReactorSession::flush_h2_overflow(vl::VlessRelayShard& shard,
                                                 int64_t now_ms) noexcept {
    while (!h2_down_overflow_.empty() && !closed) {
        auto weak_self = std::weak_ptr<vl::ReactorSession>(shared_from_this());
        const size_t resp_len = response_pending_ ? 2 : 0;
        const size_t want = std::min<size_t>(kMaxDownBatch,
                                             resp_len + h2_down_overflow_.size());
        const size_t avail = down_stream_->try_reserve_send_window(
            want,
            [weak_self, &shard]() {
                shard.post_task([weak_self](vl::VlessRelayShard& sh) {
                    if (auto sp = weak_self.lock()) {
                        auto* s = static_cast<VlessXhttpReactorSession*>(sp.get());
                        if (!s->closed) {
                            s->waiting_h2_window_ = false;
                            const int64_t t = vl::reactor_now_ms();
                            s->flush_h2_overflow(sh, t);
                            if (!s->closed && !s->waiting_h2_window_ &&
                                !sh.has_proactor()) {
                                s->pump_downlink(sh, t);
                            }
                            if (!s->closed) s->update_target_mask(sh);
                        }
                    }
                });
            },
            resp_len + 1);
        if (avail == SIZE_MAX) {
            teardown(shard, false);
            return;
        }
        if (avail <= resp_len) {
            if (avail > 0) down_stream_->refund_send_window(avail);
            waiting_h2_window_ = true;
            return;
        }
        const size_t take = std::min(avail - resp_len, h2_down_overflow_.size());
        const size_t total = resp_len + take;
        if (avail > total) down_stream_->refund_send_window(avail - total);
        uint8_t* buf = shard.scratch_buf();
        if (response_pending_) {
            buf[0] = vl::kVersion;
            buf[1] = 0;
            response_pending_ = false;
        }
        {
            struct iovec iov[2];
            int niov = h2_down_overflow_.readable_iov(iov);
            size_t copied = 0;
            for (int i = 0; i < niov && copied < take; ++i) {
                const size_t n = std::min(take - copied, iov[i].iov_len);
                std::memcpy(buf + resp_len + copied, iov[i].iov_base, n);
                copied += n;
            }
            h2_down_overflow_.consume(copied);
        }
        last_activity_ms_.store(now_ms, std::memory_order_relaxed);
        if (!down_stream_->write_reserved_data(buf, total, /*end_stream=*/false)) {
            teardown(shard, false);
            return;
        }
    }
    if (!closed && target_eof_ && h2_down_overflow_.empty()) {
        (void)down_stream_->close_write();
        bool both_done = false;
        {
            std::lock_guard<std::mutex> lk(tx_mu_);
            both_done = target_eof_ && h2_eof_ && target_tx_pending_.empty();
        }
        if (both_done) teardown(shard, /*clean_eof=*/true);
    }
}

bool VlessXhttpReactorSession::on_proactor_recv(int fd, uint8_t* buf_data,
                                                int32_t res, uint16_t bid,
                                                int64_t now_ms,
                                                vl::VlessRelayShard& shard) noexcept {
    (void)bid;
    if (closed || fd != target_fd_ || target_eof_) return true;
    if (res == 0) {
        target_eof_ = true;
        if (h2_down_overflow_.empty()) {
            (void)down_stream_->close_write();
        }
        bool both_done = false;
        {
            std::lock_guard<std::mutex> lk(tx_mu_);
            both_done = target_eof_ && h2_down_overflow_.empty() && h2_eof_ &&
                        target_tx_pending_.empty();
        }
        if (both_done) {
            teardown(shard, /*clean_eof=*/true);
        } else {
            update_target_mask(shard);
        }
        return true;
    }
    if (res < 0) {
        teardown(shard, false);
        return true;
    }

    const size_t got = static_cast<size_t>(res);
    last_activity_ms_.store(now_ms, std::memory_order_relaxed);
    add_downlink(got);

    // Flush at the batch limit or at the end of this event-loop iteration.
    // A closed H2 send window must wait for fresh credit.
    h2_down_overflow_.append(buf_data, got);
    if (h2_down_overflow_.size() >= kMaxDownBatch) {
        flush_h2_overflow(shard, now_ms);
        if (!closed) update_target_mask(shard);
    } else if (!waiting_h2_window_) {
        shard.schedule_tick_flush(this, &on_xhttp_tick_flush_trampoline);
    } else if (h2_down_overflow_.size() >= kHighDownOverflow) {
        update_target_mask(shard);
    }
    return true;
}

void VlessXhttpReactorSession::pump_downlink(vl::VlessRelayShard& shard,
                                             int64_t now_ms) noexcept {
    uint8_t* buf = shard.scratch_buf();
    for (int round = 0; round < 4 && !closed && !target_eof_; ++round) {
        auto weak_self = std::weak_ptr<vl::ReactorSession>(shared_from_this());
        const size_t resp_len = response_pending_ ? 2 : 0;
        const size_t avail = down_stream_->try_reserve_send_window(
            kMaxDownBatch,
            [weak_self, &shard]() {
                shard.post_task([weak_self](vl::VlessRelayShard& sh) {
                    if (auto sp = weak_self.lock()) {
                        auto* s = static_cast<VlessXhttpReactorSession*>(sp.get());
                        if (!s->closed) {
                            s->waiting_h2_window_ = false;
                            s->pump_downlink(sh, vl::reactor_now_ms());
                            if (!s->closed) s->update_target_mask(sh);
                        }
                    }
                });
            },
            resp_len + 1);
        if (avail == SIZE_MAX) {
            teardown(shard, false);
            return;
        }
        if (avail <= resp_len) {
            if (avail > 0) down_stream_->refund_send_window(avail);
            waiting_h2_window_ = true;
            break;
        }
        const size_t read_cap = avail - resp_len;
        ssize_t n = ::recv(target_fd_, buf + resp_len, read_cap, MSG_DONTWAIT);
        if (n == 0) {
            down_stream_->refund_send_window(avail);
            target_eof_ = true;
            (void)down_stream_->close_write();
            break;
        }
        if (n < 0) {
            down_stream_->refund_send_window(avail);
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            teardown(shard, false);
            return;
        }

        const size_t got = static_cast<size_t>(n);
        const size_t total = resp_len + got;
        if (avail > total) {
            down_stream_->refund_send_window(avail - total);
        }
        if (response_pending_) {
            buf[0] = vl::kVersion;
            buf[1] = 0;
            response_pending_ = false;
        }
        last_activity_ms_.store(now_ms, std::memory_order_relaxed);
        add_downlink(got);

        if (!down_stream_->write_reserved_data(buf, total, /*end_stream=*/false)) {
            teardown(shard, false);
            return;
        }
        if (got < read_cap) break;
        if (round == 3 && !closed && !target_eof_) {
            shard.requeue_read(target_fd_);
        }
    }
}

void VlessXhttpReactorSession::on_timer(vl::VlessRelayShard& shard,
                                        int64_t now_ms) noexcept {
    if (closed) return;
    const int64_t idle_ms =
        now_ms - last_activity_ms_.load(std::memory_order_relaxed);
    if (idle_ms >= idle_timeout_ms_) {
        teardown(shard, false);
        return;
    }
    if (idle_ms >= 10'000) {
        h2_down_overflow_.trim_if_empty(0);
        std::lock_guard<std::mutex> lk(tx_mu_);
        target_tx_pending_.trim_if_empty(0);
    }
}

void VlessXhttpReactorSession::update_target_mask(vl::VlessRelayShard& shard) noexcept {
    if (h2_down_overflow_.size() >= kHighDownOverflow) {
        down_read_paused_ = true;
    } else if (h2_down_overflow_.size() <= kLowDownOverflow) {
        down_read_paused_ = false;
    }
    uint32_t mask = 0;
    if (!target_eof_ && !waiting_h2_window_ && !down_read_paused_) {
        mask |= vl::kEvRead;
    }
    {
        std::lock_guard<std::mutex> lk(tx_mu_);
        if (!target_tx_pending_.empty()) mask |= vl::kEvWrite;
    }
    shard.mod_fd(target_fd_, mask);
}

void VlessXhttpReactorSession::teardown(vl::VlessRelayShard& shard,
                                        bool clean_eof) noexcept {
    if (closed) return;
    closed = true;
    int fd_to_del = -1;
    std::shared_ptr<xhttp::H2Stream> up_s;
    {
        std::lock_guard<std::mutex> lk(tx_mu_);
        tx_closed_ = true;
        fd_to_del = target_fd_;
        target_tx_pending_.release();
        up_s = std::move(up_stream_);
    }
    tx_space_cv_.notify_all();
    h2_down_overflow_.release();
    if (fd_to_del >= 0) shard.del_fd(fd_to_del);
    if (lane_) {
        lane_->clear_direct_sink();
        lane_->close_session();
    }
    if (up_s) up_s->clear_direct_data_sink();
    if (down_stream_) {
        if (clean_eof) {
            (void)down_stream_->close_write();
        } else {
            down_stream_->cancel();
        }
    }
    {
        std::lock_guard<std::mutex> lk(tx_mu_);
        close_target_locked();
    }
    if (on_teardown_) {
        auto cb = std::move(on_teardown_);
        cb();
    }
    shard.detach_session(this);
}

}  // namespace

std::shared_ptr<InboundStream> make_framed_stream(
    ReadChunkFn reader, WriteBytesFn writer, bool is_udp,
    const uint8_t* initial_data, size_t initial_len, ReadChunkTimeoutFn reader_timeout,
    std::shared_ptr<xhttp::H2Stream> xhttp_down, std::shared_ptr<xhttp::H2Stream> xhttp_up,
    std::shared_ptr<XhttpSessionLane> xhttp_lane, void* reactor_owner, bool* xhttp_adopted,
    std::function<void()> on_xhttp_teardown, std::function<void()> abort_fn) {
    return std::make_shared<VlessServerGenericStream>(
        std::move(reader), std::move(writer), is_udp, initial_data, initial_len,
        std::move(reader_timeout), std::move(xhttp_down), std::move(xhttp_up),
        std::move(xhttp_lane), reactor_owner, xhttp_adopted,
        std::move(on_xhttp_teardown), std::move(abort_fn));
}

}  // namespace kerlico::vless_detail
