#include "inbound_state.hpp"
#include "mux_writer.hpp"
#include "relay_reactor.hpp"
#include "transport.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <sys/socket.h>
#include <unistd.h>

namespace kerlico {

namespace vl = ::kerlico::vless;

namespace vless_detail {

constexpr size_t kMaxMuxUdpLegs = 512;
constexpr size_t kMaxFullConeLegs = 2048;

class MuxSubStream;

// The carrier sends UDP payloads while the owning shard reads replies.
// The substream must survive until the shard detaches its descriptor.
class VlessMuxUdpReactorSession final : public vl::ReactorSession {
public:
    VlessMuxUdpReactorSession(vl::VlessRelayShard* shard, int target_fd,
                              std::weak_ptr<MuxSubStream> sub,
                              std::function<bool(const uint8_t*, size_t)> send_fn,
                              std::function<void()> on_closed,
                              TrafficCounters counters, int idle_timeout_sec,
                              void* owner)
        : shard_(shard),
          sub_(std::move(sub)),
          send_fn_(std::move(send_fn)),
          on_closed_(std::move(on_closed)),
          target_fd_(target_fd),
          counters_(std::move(counters)),
          idle_timeout_ms_(std::max<int64_t>(1000, int64_t(idle_timeout_sec) * 1000)) {
        owner_tag = owner;
    }

    ~VlessMuxUdpReactorSession() override {
        if (target_fd_ >= 0) {
            ::close(target_fd_);
            target_fd_ = -1;
        }
    }

    void on_attach(vl::VlessRelayShard& shard, int64_t now_ms) noexcept override {
        attached_ = true;
        last_activity_ms_ = now_ms;
        last_seen_tx_seq_ = tx_seq_.load(std::memory_order_relaxed);
        if (close_requested_.load(std::memory_order_acquire)) {
            teardown(shard);
            return;
        }
        int fd = -1;
        {
            std::lock_guard<std::mutex> lk(fd_mu_);
            fd = target_fd_;
        }
        if (fd < 0) {
            teardown(shard);
            return;
        }
        vl::set_nonblocking_fd(fd);
        shard.add_proactor_fd(fd, /*start_recv=*/true, this, &on_fd_trampoline,
                              &on_proactor_recv_trampoline);
    }

    bool send_datagram(const uint8_t* data, size_t len) noexcept {
        if (data == nullptr || len == 0 || len > vl::kMaxUdpPayload) return true;
        std::lock_guard<std::mutex> lk(fd_mu_);
        if (target_fd_ < 0) return false;
        ssize_t w = ::send(target_fd_, data, len, vl::vless_send_flags());
        if (w > 0) {
            add_uplink(static_cast<size_t>(w));
            tx_seq_.fetch_add(1, std::memory_order_relaxed);
        }
        return true;
    }

    void close_from_mux_peer() noexcept {
        close_requested_.store(true, std::memory_order_release);
        if (shard_ != nullptr) {
            auto weak_self = std::weak_ptr<vl::ReactorSession>(shared_from_this());
            shard_->post_task([weak_self](vl::VlessRelayShard& sh) {
                if (auto sp = weak_self.lock()) {
                    auto* s = static_cast<VlessMuxUdpReactorSession*>(sp.get());
                    if (s->attached_ && !s->closed) s->teardown(sh);
                }
            });
        }
    }

    void on_timer(vl::VlessRelayShard& shard, int64_t now_ms) noexcept override {
        if (closed) return;
        uint64_t seq = tx_seq_.load(std::memory_order_relaxed);
        if (seq != last_seen_tx_seq_) {
            last_seen_tx_seq_ = seq;
            last_activity_ms_ = now_ms;
            return;
        }
        if (now_ms - last_activity_ms_ >= idle_timeout_ms_) {
            teardown(shard);
        }
    }

    void force_close(vl::VlessRelayShard& shard) noexcept override {
        teardown(shard);
    }

private:
    static void on_fd_trampoline(void* ctx, int fd, uint32_t events,
                                 int64_t now_ms, vl::VlessRelayShard& shard) noexcept {
        static_cast<VlessMuxUdpReactorSession*>(ctx)->on_fd_event(fd, events, now_ms, shard);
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

    static bool on_proactor_recv_trampoline(void* ctx, int fd, uint8_t* buf_data,
                                            int32_t res, uint16_t bid,
                                            int64_t now_ms,
                                            vl::VlessRelayShard& shard) noexcept {
        (void)fd;
        (void)bid;
        auto* self = static_cast<VlessMuxUdpReactorSession*>(ctx);
        if (self->closed) return true;
        if (res < 0) {
            if (res == -ECONNREFUSED) return true;
            self->teardown(shard);
            return true;
        }
        if (res == 0) return true;
        const size_t got = static_cast<size_t>(res);
        self->last_activity_ms_ = now_ms;
        self->add_downlink(got);
        if (got <= vl::kMaxUdpPayload) {
            if (!self->send_fn_ || !self->send_fn_(buf_data, got)) {
                self->teardown(shard);
            }
        }
        return true;
    }

    void on_fd_event(int fd, uint32_t events, int64_t now_ms,
                     vl::VlessRelayShard& shard) noexcept {
        if (closed) return;
        if (!(events & (vl::kEvRead | vl::kEvErr))) return;
        uint8_t* buf = shard.scratch_buf();
        bool hit_round_cap = false;
        for (int i = 0; i < 16 && !closed; ++i) {
            ssize_t n = ::recv(fd, buf, vl::kMaxUdpPayload, MSG_DONTWAIT);
            if (n < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                if (errno == ECONNREFUSED) continue;
                teardown(shard);
                return;
            }
            if (n == 0) break;
            last_activity_ms_ = now_ms;
            add_downlink(static_cast<size_t>(n));
            if (!send_fn_ || !send_fn_(buf, static_cast<size_t>(n))) {
                teardown(shard);
                return;
            }
            if (i == 15) hit_round_cap = true;
        }
        if (hit_round_cap && !closed) shard.requeue_read(fd);
    }

    void teardown(vl::VlessRelayShard& shard) noexcept;

    vl::VlessRelayShard* const shard_{nullptr};
    bool attached_{false};
    std::weak_ptr<MuxSubStream> sub_;
    std::function<bool(const uint8_t*, size_t)> send_fn_;
    std::function<void()> on_closed_;

    std::mutex fd_mu_;
    int target_fd_{-1};
    std::atomic<bool> close_requested_{false};
    std::atomic<uint64_t> tx_seq_{0};
    uint64_t last_seen_tx_seq_{0};

    TrafficCounters counters_;
    int64_t idle_timeout_ms_{300'000};
    int64_t last_activity_ms_{0};
};

// The carrier feeds one TCP substream while its shard drains pending writes.
class VlessMuxTcpReactorSession final : public vl::ReactorSession {
public:
    using WaitCarrierDrainFn = std::function<bool(std::function<void()>)>;

    VlessMuxTcpReactorSession(vl::VlessRelayShard* shard, int target_fd,
                              std::weak_ptr<MuxSubStream> sub,
                              std::function<bool(const uint8_t*, size_t)> send_fn,
                              std::function<void()> end_fn,
                              TrafficCounters counters, int idle_timeout_sec,
                              void* owner,
                              WaitCarrierDrainFn wait_carrier_drain = {})
        : shard_(shard),
          sub_(std::move(sub)),
          send_fn_(std::move(send_fn)),
          end_fn_(std::move(end_fn)),
          wait_carrier_drain_(std::move(wait_carrier_drain)),
          target_fd_(target_fd),
          counters_(std::move(counters)),
          idle_timeout_ms_(std::max<int64_t>(1000, int64_t(idle_timeout_sec) * 1000)) {
        owner_tag = owner;
    }

    ~VlessMuxTcpReactorSession() override {
        if (target_fd_ >= 0) {
            ::close(target_fd_);
            target_fd_ = -1;
        }
    }

    void seed_target_tx(const uint8_t* data, size_t len) {
        if (data != nullptr && len > 0) {
            std::lock_guard<std::mutex> lk(tx_mu_);
            target_tx_pending_.append(data, len);
            pending_initial_uplink_ += len;
        }
    }

    void on_attach(vl::VlessRelayShard& shard, int64_t now_ms) noexcept override {
        attached_ = true;
        last_activity_ms_.store(now_ms, std::memory_order_relaxed);
        int fd = -1;
        bool aborted = false;
        bool sup_end = false;
        {
            std::lock_guard<std::mutex> lk(tx_mu_);
            aborted = abort_requested_ || tx_closed_ || target_fd_ < 0;
            sup_end = suppress_end_;
            fd = target_fd_;
        }
        if (aborted) {
            teardown(shard, sup_end);
            return;
        }
        vl::set_nonblocking_fd(fd);
        shard.add_proactor_fd(fd, /*start_recv=*/true, this,
                              &on_fd_trampoline, &on_proactor_recv_trampoline);

        bool need_write = false;
        bool failed = false;
        {
            std::lock_guard<std::mutex> lk(tx_mu_);
            if (abort_requested_ || tx_closed_) {
                failed = true;
                sup_end = suppress_end_;
            } else {
                if (pending_initial_uplink_ > 0) {
                    add_uplink(pending_initial_uplink_);
                    pending_initial_uplink_ = 0;
                }
                if (!flush_tx_locked()) {
                    failed = true;
                } else {
                    need_write = !target_tx_pending_.empty();
                }
            }
        }
        if (failed) {
            teardown(shard, sup_end);
            return;
        }
        if (need_write) shard.mod_fd(fd, vl::kEvRead | vl::kEvWrite);
    }

    bool push_from_mux(const uint8_t* data, size_t len) noexcept {
        bool need_arm_write = false;
        {
            std::lock_guard<std::mutex> lk(tx_mu_);
            if (tx_closed_ || abort_requested_ || target_fd_ < 0) return false;
            if (len > 0 && data != nullptr) {
                add_uplink(len);
                if (!target_tx_pending_.empty()) {
                    if (target_tx_pending_.size() + len > (2u << 20)) return false;
                    target_tx_pending_.append(data, len);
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
                        if (w == 0) return false;
                        if (errno == EINTR) continue;
                        if (errno == EAGAIN || errno == EWOULDBLOCK) {
                            target_tx_pending_.append(data + off, len - off);
                            if (!write_armed_posted_) {
                                write_armed_posted_ = true;
                                need_arm_write = true;
                            }
                            break;
                        }
                        return false;
                    }
                }
            }
        }
        last_activity_ms_.store(vl::reactor_now_ms(), std::memory_order_relaxed);
        if (need_arm_write && shard_ != nullptr) {
            auto weak_self = std::weak_ptr<vl::ReactorSession>(shared_from_this());
            shard_->post_task([weak_self](vl::VlessRelayShard& sh) {
                if (auto sp = weak_self.lock()) {
                    auto* s = static_cast<VlessMuxTcpReactorSession*>(sp.get());
                    if (s->attached_ && !s->closed) s->update_mask(sh);
                }
            });
        }
        return true;
    }

    void close_from_mux_peer() noexcept {
        {
            std::lock_guard<std::mutex> lk(tx_mu_);
            if (tx_closed_ || mux_peer_eof_) return;
            mux_peer_eof_ = true;
            if (target_tx_pending_.empty() && !target_shut_wr_ && target_fd_ >= 0) {
                target_shut_wr_ = true;
                ::shutdown(target_fd_, SHUT_WR);
            }
        }
        if (shard_ != nullptr) {
            auto weak_self = std::weak_ptr<vl::ReactorSession>(shared_from_this());
            shard_->post_task([weak_self](vl::VlessRelayShard& sh) {
                if (auto sp = weak_self.lock()) {
                    auto* s = static_cast<VlessMuxTcpReactorSession*>(sp.get());
                    if (!s->attached_ || s->closed) return;
                    bool done = false;
                    {
                        std::lock_guard<std::mutex> lk(s->tx_mu_);
                        if (s->target_tx_pending_.empty() &&
                            s->mux_peer_eof_ && !s->target_shut_wr_ &&
                            s->target_fd_ >= 0) {
                            s->target_shut_wr_ = true;
                            ::shutdown(s->target_fd_, SHUT_WR);
                        }
                        done = s->target_eof_ && s->mux_peer_eof_ &&
                               s->target_tx_pending_.empty();
                    }
                    if (done) {
                        s->teardown(sh, true);
                    } else {
                        s->update_mask(sh);
                    }
                }
            });
        }
    }

    void abort_from_mux_peer(bool suppress_end = true) noexcept {
        {
            std::lock_guard<std::mutex> lk(tx_mu_);
            if (tx_closed_) return;
            abort_requested_ = true;
            if (suppress_end) suppress_end_ = true;
            if (target_fd_ >= 0) {
                ::shutdown(target_fd_, SHUT_RDWR);
            }
        }
        if (shard_ != nullptr) {
            auto weak_self = std::weak_ptr<vl::ReactorSession>(shared_from_this());
            shard_->post_task([weak_self](vl::VlessRelayShard& sh) {
                if (auto sp = weak_self.lock()) {
                    auto* s = static_cast<VlessMuxTcpReactorSession*>(sp.get());
                    if (!s->attached_ || s->closed) return;
                    bool sup = false;
                    {
                        std::lock_guard<std::mutex> lk(s->tx_mu_);
                        sup = s->suppress_end_;
                    }
                    s->teardown(sh, sup);
                }
            });
        }
    }

    void on_timer(vl::VlessRelayShard& shard, int64_t now_ms) noexcept override {
        if (closed) return;
        const int64_t idle_ms =
            now_ms - last_activity_ms_.load(std::memory_order_relaxed);
        if (idle_ms >= idle_timeout_ms_) {
            teardown(shard, false);
            return;
        }
        if (idle_ms >= 10'000) {
            std::lock_guard<std::mutex> lk(tx_mu_);
            target_tx_pending_.trim_if_empty(0);
        }
    }

    void force_close(vl::VlessRelayShard& shard) noexcept override {
        teardown(shard, false);
    }

private:
    static void on_fd_trampoline(void* ctx, int fd, uint32_t events,
                                 int64_t now_ms, vl::VlessRelayShard& shard) noexcept {
        static_cast<VlessMuxTcpReactorSession*>(ctx)->on_fd_event(fd, events, now_ms, shard);
    }

    static bool on_proactor_recv_trampoline(void* ctx, int fd, uint8_t* buf_data,
                                            int32_t res, uint16_t bid,
                                            int64_t now_ms,
                                            vl::VlessRelayShard& shard) noexcept {
        (void)fd;
        (void)bid;
        auto* self = static_cast<VlessMuxTcpReactorSession*>(ctx);
        if (self->closed || self->target_eof_) return true;
        if (res == 0) {
            self->target_eof_ = true;
            if (self->end_fn_) {
                auto fn = std::move(self->end_fn_);
                fn();
            }
            bool done = false;
            {
                std::lock_guard<std::mutex> lk(self->tx_mu_);
                done = self->target_eof_ && self->mux_peer_eof_ &&
                       self->target_tx_pending_.empty();
            }
            if (done) self->teardown(shard, true);
            else self->update_mask(shard);
            return true;
        }
        if (res < 0) {
            self->teardown(shard, false);
            return true;
        }
        const size_t got = static_cast<size_t>(res);
        self->last_activity_ms_.store(now_ms, std::memory_order_relaxed);
        self->add_downlink(got);
        if (!self->send_fn_ || !self->send_fn_(buf_data, got)) {
            self->teardown(shard, false);
            return true;
        }
        self->maybe_pause_for_carrier(shard);
        return true;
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

    bool flush_tx_locked() noexcept {
        while (!target_tx_pending_.empty()) {
            struct iovec iov[2];
            int niov = target_tx_pending_.readable_iov(iov);
            ssize_t w = ::writev(target_fd_, iov, niov);
            if (w > 0) {
                target_tx_pending_.consume(static_cast<size_t>(w));
                continue;
            }
            if (w < 0 && errno == EINTR) continue;
            if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return true;
            return false;
        }
        write_armed_posted_ = false;
        if (mux_peer_eof_ && !target_shut_wr_ && target_fd_ >= 0) {
            target_shut_wr_ = true;
            ::shutdown(target_fd_, SHUT_WR);
        }
        return true;
    }

    void on_fd_event(int fd, uint32_t events, int64_t now_ms,
                     vl::VlessRelayShard& shard) noexcept {
        if (closed || fd != target_fd_) return;

        if (events & vl::kEvWrite) {
            bool ok = true;
            {
                std::lock_guard<std::mutex> lk(tx_mu_);
                ok = flush_tx_locked();
            }
            if (!ok) {
                teardown(shard, false);
                return;
            }
            last_activity_ms_.store(now_ms, std::memory_order_relaxed);
        }

        if ((events & (vl::kEvRead | vl::kEvErr)) && !target_eof_ && !carrier_paused_) {
            uint8_t* buf = shard.scratch_buf();
            bool hit_round_cap = false;
            for (int round = 0; round < 4 && !closed && !target_eof_ && !carrier_paused_;
                 ++round) {
                ssize_t n = ::recv(target_fd_, buf, 65535, MSG_DONTWAIT);
                if (n == 0) {
                    target_eof_ = true;
                    if (end_fn_) {
                        auto fn = std::move(end_fn_);
                        fn();
                    }
                    break;
                }
                if (n < 0) {
                    if (errno == EINTR) continue;
                    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                    teardown(shard, false);
                    return;
                }
                const size_t got = static_cast<size_t>(n);
                last_activity_ms_.store(now_ms, std::memory_order_relaxed);
                add_downlink(got);
                if (!send_fn_ || !send_fn_(buf, got)) {
                    teardown(shard, false);
                    return;
                }
                maybe_pause_for_carrier(shard);
                if (got < 65535) break;
                if (round == 3) hit_round_cap = true;
            }
            if (hit_round_cap && !closed && !target_eof_ && !carrier_paused_) {
                shard.requeue_read(target_fd_);
            }
        }

        if (!closed) {
            bool done = false;
            {
                std::lock_guard<std::mutex> lk(tx_mu_);
                done = target_eof_ && mux_peer_eof_ && target_tx_pending_.empty();
            }
            if (done) {
                teardown(shard, true);
                return;
            }
            update_mask(shard);
        }
    }

    void maybe_pause_for_carrier(vl::VlessRelayShard& shard) noexcept {
        if (closed || carrier_paused_ || !wait_carrier_drain_) return;
        auto weak_self = std::weak_ptr<vl::ReactorSession>(shared_from_this());
        auto* shard_ptr = &shard;
        if (wait_carrier_drain_([weak_self, shard_ptr]() {
                shard_ptr->post_task([weak_self](vl::VlessRelayShard& sh) {
                    if (auto sp = weak_self.lock()) {
                        auto* s = static_cast<VlessMuxTcpReactorSession*>(sp.get());
                        if (!s->closed && s->carrier_paused_) {
                            s->carrier_paused_ = false;
                            s->update_mask(sh);
                        }
                    }
                });
            })) {
            carrier_paused_ = true;
            update_mask(shard);
        }
    }

    void update_mask(vl::VlessRelayShard& shard) noexcept {
        uint32_t mask = 0;
        if (!target_eof_ && !carrier_paused_) mask |= vl::kEvRead;
        {
            std::lock_guard<std::mutex> lk(tx_mu_);
            if (!target_tx_pending_.empty()) mask |= vl::kEvWrite;
        }
        shard.mod_fd(target_fd_, mask);
    }

    void teardown(vl::VlessRelayShard& shard, bool clean) noexcept;

    vl::VlessRelayShard* const shard_{nullptr};
    bool attached_{false};
    std::weak_ptr<MuxSubStream> sub_;
    std::function<bool(const uint8_t*, size_t)> send_fn_;
    std::function<void()> end_fn_;
    WaitCarrierDrainFn wait_carrier_drain_;
    bool target_eof_{false};
    bool carrier_paused_{false};

    std::mutex tx_mu_;
    int target_fd_{-1};
    bool tx_closed_{false};
    bool abort_requested_{false};
    bool suppress_end_{false};
    bool mux_peer_eof_{false};
    bool target_shut_wr_{false};
    bool write_armed_posted_{false};
    ContiguousByteRing target_tx_pending_;
    size_t pending_initial_uplink_{0};

    TrafficCounters counters_;
    int64_t idle_timeout_ms_{300'000};
    std::atomic<int64_t> last_activity_ms_{0};
};

class MuxSubStream : public InboundStream,
                     public std::enable_shared_from_this<MuxSubStream> {
public:
    using SendFn = std::function<bool(const uint8_t* data, size_t len)>;
    using EndFn = std::function<void()>;
    using WaitCarrierDrainFn = VlessMuxTcpReactorSession::WaitCarrierDrainFn;

    static constexpr size_t kDefaultMaxQueueBytes = 2u << 20;
    static constexpr int kDefaultPushTimeoutMs = 5000;

    MuxSubStream(bool is_udp, SendFn send_fn, EndFn end_fn = {},
                 size_t max_queue_bytes = kDefaultMaxQueueBytes,
                 int push_timeout_ms = kDefaultPushTimeoutMs,
                 void* reactor_owner = nullptr,
                 std::function<void()> on_adopted_closed = {},
                 WaitCarrierDrainFn wait_carrier_drain = {})
        : is_udp_(is_udp),
          send_fn_(std::move(send_fn)),
          end_fn_(std::move(end_fn)),
          on_adopted_closed_(std::move(on_adopted_closed)),
          wait_carrier_drain_(std::move(wait_carrier_drain)),
          max_queue_bytes_(max_queue_bytes),
          push_timeout_ms_(push_timeout_ms),
          reactor_owner_(reactor_owner) {}

    void set_on_adopted_closed(std::function<void()> cb) {
        std::lock_guard<std::mutex> lock(mutex_);
        on_adopted_closed_ = std::move(cb);
    }

    bool try_adopt_native_udp_fd(int target_fd, const TrafficCounters& counters,
                                 int idle_timeout_sec,
                                 const uint8_t* initial_datagram = nullptr,
                                 size_t initial_datagram_len = 0) override {
        if (!is_udp_ || target_fd < 0 || reactor_owner_ == nullptr) return false;
        auto* shard = vl::VlessRelayReactor::instance().next_shard();
        if (!shard) return false;
        std::shared_ptr<VlessMuxUdpReactorSession> sess;
        bool already_peer_closed = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (local_closed_ || adopted_udp_sess_) return false;
            if (!vl::set_nonblocking_fd(target_fd)) return false;
            sess = std::make_shared<VlessMuxUdpReactorSession>(
                shard, target_fd, weak_from_this(), send_fn_,
                std::move(on_adopted_closed_), counters, idle_timeout_sec,
                reactor_owner_);
            if (initial_datagram != nullptr && initial_datagram_len > 0) {
                (void)sess->send_datagram(initial_datagram, initial_datagram_len);
            }
            if (!ring_.empty()) {
                uint8_t tmp[vl::kMaxUdpPayload];
                while (ring_.size() >= 2) {
                    uint8_t hdr[2];
                    (void)ring_.pop(hdr, 2);
                    const size_t plen = (size_t(hdr[0]) << 8) | hdr[1];
                    if (plen > ring_.size()) {
                        ring_.clear();
                        break;
                    }
                    const size_t take = std::min(plen, sizeof(tmp));
                    if (take > 0) (void)ring_.pop(tmp, take);
                    if (plen > take) ring_.consume(plen - take);
                    if (take > 0) (void)sess->send_datagram(tmp, take);
                }
                ring_.clear();
            }
            adopted_udp_sess_ = sess;
            already_peer_closed = remote_closed_;
        }
        space_cv_.notify_all();
        shard->post_attach(sess);
        if (already_peer_closed) {
            sess->close_from_mux_peer();
        }
        return true;
    }

    bool try_adopt_native_tcp_fd(int target_fd, const TrafficCounters& counters,
                                 int idle_timeout_sec,
                                 const uint8_t* initial_uplink = nullptr,
                                 size_t initial_uplink_len = 0) override {
        if (is_udp_ || target_fd < 0 || reactor_owner_ == nullptr) return false;
        auto* shard = vl::VlessRelayReactor::instance().next_shard();
        if (!shard) return false;
        std::shared_ptr<VlessMuxTcpReactorSession> sess;
        bool already_peer_closed = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (local_closed_ || adopted_sess_) return false;
            if (!vl::set_nonblocking_fd(target_fd)) return false;
            sess = std::make_shared<VlessMuxTcpReactorSession>(
                shard, target_fd, weak_from_this(), send_fn_,
                [weak_self = weak_from_this()]() {
                    if (auto self = weak_self.lock()) self->notify_end_once();
                },
                counters, idle_timeout_sec, reactor_owner_, wait_carrier_drain_);
            if (initial_uplink != nullptr && initial_uplink_len > 0) {
                sess->seed_target_tx(initial_uplink, initial_uplink_len);
            }
            if (!ring_.empty()) {
                uint8_t tmp[16384];
                while (!ring_.empty()) {
                    size_t n = ring_.pop(tmp, sizeof(tmp));
                    if (n == 0) break;
                    sess->seed_target_tx(tmp, n);
                }
            }
            adopted_sess_ = sess;
            already_peer_closed = remote_closed_;
        }
        space_cv_.notify_all();
        shard->post_attach(sess);
        if (already_peer_closed) {
            sess->close_from_mux_peer();
        }
        return true;
    }

    int64_t read_sniff(uint8_t* buffer, size_t capacity, int timeout_ms) override {
        if (capacity == 0) return 0;
        std::unique_lock<std::mutex> lock(mutex_);
        if (ring_.empty() && !remote_closed_ && !local_closed_) {
            parked_dst_ = buffer;
            parked_cap_ = capacity;
            parked_got_ = 0;
            bool ok = cv_.wait_for(
                lock, std::chrono::milliseconds(std::max(0, timeout_ms)), [&] {
                    return parked_got_ > 0 || !ring_.empty() || remote_closed_ || local_closed_;
                });
            parked_dst_ = nullptr;
            parked_cap_ = 0;
            if (parked_got_ > 0) {
                size_t got = parked_got_;
                parked_got_ = 0;
                return static_cast<int64_t>(got);
            }
            if (!ok) return -1;
        }
        if (local_closed_ || ring_.empty()) return 0;
        size_t n = pop_locked(buffer, capacity);
        lock.unlock();
        space_cv_.notify_all();
        return static_cast<int64_t>(n);
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        if (capacity == 0) return 0;
        std::unique_lock<std::mutex> lock(mutex_);
        if (ring_.empty() && !remote_closed_ && !local_closed_) {
            parked_dst_ = buffer;
            parked_cap_ = capacity;
            parked_got_ = 0;
            cv_.wait(lock, [&] {
                return parked_got_ > 0 || !ring_.empty() || remote_closed_ || local_closed_;
            });
            parked_dst_ = nullptr;
            parked_cap_ = 0;
            if (parked_got_ > 0) {
                size_t got = parked_got_;
                parked_got_ = 0;
                return got;
            }
        }
        if (local_closed_ || ring_.empty()) return 0;
        size_t n = pop_locked(buffer, capacity);
        lock.unlock();
        space_cv_.notify_all();
        return n;
    }

    size_t write(const uint8_t* data, size_t length) override {
        if (!is_udp_ && length == 0) return 0;
        if (is_udp_ && length > vl::kMaxUdpPayload) return length;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (local_closed_) return 0;
        }
        if (!send_fn_ || !send_fn_(data, length)) {
            abort_from_peer();
            return 0;
        }
        return length;
    }

    void close_write() override {
        if (!is_udp_) {
            notify_end_once();
        }
    }

    void abort() override {
        close_locally();
    }

    bool is_closed() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return remote_closed_ || local_closed_;
    }

    bool is_local_closed() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return local_closed_;
    }

    bool push(const uint8_t* data, size_t len) {
        if (len == 0) return true;
        std::shared_ptr<VlessMuxTcpReactorSession> adopted;
        std::shared_ptr<VlessMuxUdpReactorSession> adopted_udp;
        bool overflow_abort = false;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            if (remote_closed_ || local_closed_) return false;
            if (adopted_udp_sess_) {
                adopted_udp = adopted_udp_sess_;
            } else if (adopted_sess_) {
                adopted = adopted_sess_;
            } else if (is_udp_) {
                if (len > 0xFFFF) return true;
                if (parked_dst_ != nullptr && ring_.empty()) {
                    size_t take = std::min(parked_cap_, len);
                    std::memcpy(parked_dst_, data, take);
                    parked_got_ = take;
                    parked_dst_ = nullptr;
                    parked_cap_ = 0;
                    lock.unlock();
                    cv_.notify_all();
                    return true;
                }
                if (ring_.size() + 2 + len > max_queue_bytes_) {
                    return true;  // lossy UDP drop never stalls the Mux carrier
                }
                uint8_t hdr[2] = {static_cast<uint8_t>(len >> 8),
                                  static_cast<uint8_t>(len & 0xFF)};
                ring_.append(hdr, 2);
                ring_.append(data, len);
            } else {
                if (parked_dst_ != nullptr && ring_.empty()) {
                    size_t take = std::min(parked_cap_, len);
                    std::memcpy(parked_dst_, data, take);
                    parked_got_ = take;
                    parked_dst_ = nullptr;
                    parked_cap_ = 0;
                    if (len > take) {
                        ring_.append(data + take, len - take);
                    }
                    lock.unlock();
                    cv_.notify_all();
                    return true;
                }
                if (ring_.size() + len > max_queue_bytes_ && !ring_.empty()) {
                    space_cv_.wait_for(
                        lock, std::chrono::milliseconds(push_timeout_ms_), [&] {
                            return remote_closed_ || local_closed_ || adopted_sess_ != nullptr ||
                                   ring_.size() + len <= max_queue_bytes_ || ring_.empty();
                        });
                    if (remote_closed_ || local_closed_) return false;
                    if (adopted_sess_) {
                        adopted = adopted_sess_;
                    } else if (ring_.size() + len > max_queue_bytes_ && !ring_.empty()) {
                        remote_closed_ = true;
                        local_closed_ = true;
                        ring_.clear();
                        overflow_abort = true;
                    }
                }
                if (!adopted && !overflow_abort) {
                    ring_.append(data, len);
                }
            }
        }
        if (adopted_udp) {
            return adopted_udp->send_datagram(data, len);
        }
        if (adopted) {
            return adopted->push_from_mux(data, len);
        }
        if (overflow_abort) {
            cv_.notify_all();
            space_cv_.notify_all();
            notify_end_once();
            return false;
        }
        cv_.notify_all();
        return true;
    }

    void close_from_peer() {
        std::shared_ptr<VlessMuxTcpReactorSession> adopted;
        std::shared_ptr<VlessMuxUdpReactorSession> adopted_udp;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            remote_closed_ = true;
            if (is_udp_) end_sent_ = true;
            adopted = adopted_sess_;
            adopted_udp = adopted_udp_sess_;
        }
        if (adopted) adopted->close_from_mux_peer();
        if (adopted_udp) adopted_udp->close_from_mux_peer();
        cv_.notify_all();
        space_cv_.notify_all();
    }

    void abort_from_peer() {
        std::shared_ptr<VlessMuxTcpReactorSession> adopted;
        std::shared_ptr<VlessMuxUdpReactorSession> adopted_udp;
        std::function<void()> dropped_cb;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            remote_closed_ = true;
            local_closed_ = true;
            end_sent_ = true;
            adopted = std::move(adopted_sess_);
            adopted_udp = std::move(adopted_udp_sess_);
            dropped_cb = std::move(on_adopted_closed_);
            ring_.clear();
        }
        if (adopted) adopted->abort_from_mux_peer(/*suppress_end=*/true);
        if (adopted_udp) adopted_udp->close_from_mux_peer();
        cv_.notify_all();
        space_cv_.notify_all();
    }

    bool is_adopted() const noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        return adopted_sess_ != nullptr || adopted_udp_sess_ != nullptr;
    }

    void on_reactor_closed() noexcept {
        std::shared_ptr<VlessMuxTcpReactorSession> drop;
        std::shared_ptr<VlessMuxUdpReactorSession> drop_udp;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            local_closed_ = true;
            drop = std::move(adopted_sess_);
            drop_udp = std::move(adopted_udp_sess_);
            ring_.clear();
        }
        cv_.notify_all();
        space_cv_.notify_all();
    }

    void close_locally() {
        std::shared_ptr<VlessMuxTcpReactorSession> drop;
        std::shared_ptr<VlessMuxUdpReactorSession> drop_udp;
        std::function<void()> dropped_cb;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            local_closed_ = true;
            drop = std::move(adopted_sess_);
            drop_udp = std::move(adopted_udp_sess_);
            dropped_cb = std::move(on_adopted_closed_);
            ring_.clear();
        }
        if (drop) drop->abort_from_mux_peer(/*suppress_end=*/true);
        if (drop_udp) drop_udp->close_from_mux_peer();
        cv_.notify_all();
        space_cv_.notify_all();
        notify_end_once();
    }

private:
    size_t pop_locked(uint8_t* buffer, size_t capacity) {
        if (is_udp_) {
            uint8_t hdr[2];
            if (ring_.size() < 2) {
                ring_.clear();
                return 0;
            }
            (void)ring_.pop(hdr, 2);
            const size_t pkt_len = (size_t(hdr[0]) << 8) | hdr[1];
            const size_t take = std::min(capacity, pkt_len);
            if (take > 0) (void)ring_.pop(buffer, take);
            if (pkt_len > take) ring_.consume(pkt_len - take);
            return take;
        }
        return ring_.pop(buffer, capacity);
    }

    void notify_end_once() {
        bool do_end = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!end_sent_) {
                end_sent_ = true;
                do_end = true;
            }
        }
        if (do_end && end_fn_) end_fn_();
    }

    bool is_udp_{false};
    SendFn send_fn_;
    EndFn end_fn_;
    std::function<void()> on_adopted_closed_;
    WaitCarrierDrainFn wait_carrier_drain_;
    size_t max_queue_bytes_{kDefaultMaxQueueBytes};
    int push_timeout_ms_{kDefaultPushTimeoutMs};
    void* reactor_owner_{nullptr};
    mutable std::mutex mutex_;
    std::condition_variable cv_;
    std::condition_variable space_cv_;
    ContiguousByteRing ring_;
    uint8_t* parked_dst_{nullptr};
    size_t parked_cap_{0};
    size_t parked_got_{0};
    std::shared_ptr<VlessMuxTcpReactorSession> adopted_sess_;
    std::shared_ptr<VlessMuxUdpReactorSession> adopted_udp_sess_;
    bool remote_closed_{false};
    bool local_closed_{false};
    bool end_sent_{false};
};

inline void VlessMuxUdpReactorSession::teardown(vl::VlessRelayShard& shard) noexcept {
    if (closed) return;
    int fd = -1;
    {
        std::lock_guard<std::mutex> lk(fd_mu_);
        fd = target_fd_;
        target_fd_ = -1;
    }
    closed = true;
    if (fd >= 0) {
        shard.del_fd(fd);
        ::shutdown(fd, SHUT_RDWR);
        ::close(fd);
    }
    if (auto s = sub_.lock()) {
        s->on_reactor_closed();
    }
    sub_.reset();
    if (on_closed_) {
        auto fn = std::move(on_closed_);
        fn();
    }
    shard.detach_session(this);
}

inline void VlessMuxTcpReactorSession::teardown(vl::VlessRelayShard& shard,
                                                bool clean) noexcept {
    if (closed) return;
    int fd = -1;
    {
        std::lock_guard<std::mutex> lk(tx_mu_);
        if (tx_closed_) return;
        tx_closed_ = true;
        fd = target_fd_;
        target_fd_ = -1;
        target_tx_pending_.release();
    }
    closed = true;
    if (fd >= 0) {
        shard.del_fd(fd);
        ::shutdown(fd, SHUT_RDWR);
        ::close(fd);
    }
    if (end_fn_) {
        auto fn = std::move(end_fn_);
        if (!clean) fn();
    }
    if (auto s = sub_.lock()) {
        s->on_reactor_closed();
    }
    sub_.reset();
    shard.detach_session(this);
}

}  // namespace vless_detail

using vless_detail::ascii_lower;
using vless_detail::kMaxFullConeLegs;
using vless_detail::kMaxMuxUdpLegs;

void VlessInbound::Impl::close_mux_sessions() {
    // Closing a substream may call back into the leg table. Release the
    // table lock first and retain each stream until its close completes.
    std::vector<std::shared_ptr<MuxSubStream>> subs;
    {
        std::lock_guard<std::mutex> flock(fullcone_mutex);
        for (auto& [_, leg] : fullcone_legs) {
            if (leg && leg->sub) subs.push_back(leg->sub);
        }
        fullcone_legs.clear();
    }
    for (auto& s : subs) s->close_from_peer();
}

void VlessInbound::Impl::serve_mux_carrier(std::shared_ptr<InboundStream> carrier,
                                           const std::string& email, bool allow_tcp) {
    struct MuxTargetKey {
        uint8_t addr_type{0};
        uint16_t port{0};
        uint8_t ip[16]{};
        std::string domain;  // empty for IPv4/IPv6

        bool operator==(const MuxTargetKey& o) const noexcept {
            if (addr_type != o.addr_type || port != o.port) return false;
            if (addr_type == vl::kAddrTypeIpv4) {
                return std::memcmp(ip, o.ip, 4) == 0;
            }
            if (addr_type == vl::kAddrTypeIpv6) {
                return std::memcmp(ip, o.ip, 16) == 0;
            }
            return domain == o.domain;
        }
    };
    struct MuxTargetKeyHash {
        size_t operator()(const MuxTargetKey& k) const noexcept {
            uint64_t h = (uint64_t(k.addr_type) << 16) | k.port;
            if (k.addr_type == vl::kAddrTypeIpv4) {
                uint32_t v4 = 0;
                std::memcpy(&v4, k.ip, 4);
                h ^= uint64_t(v4) * 0x9e3779b97f4a7c15ULL;
            } else if (k.addr_type == vl::kAddrTypeIpv6) {
                uint64_t a = 0, b = 0;
                std::memcpy(&a, k.ip, 8);
                std::memcpy(&b, k.ip + 8, 8);
                h ^= (a * 0x9e3779b97f4a7c15ULL) ^ (b * 0xbf58476d1ce4e5b9ULL);
            } else {
                h ^= std::hash<std::string>{}(k.domain);
            }
            h ^= h >> 33;
            h *= 0xff51afd7ed558ccdULL;
            h ^= h >> 33;
            return static_cast<size_t>(h);
        }
    };
    auto make_target_key = [](uint8_t atype, const uint8_t* aptr, size_t alen,
                              uint16_t port) -> MuxTargetKey {
        MuxTargetKey k;
        k.addr_type = atype;
        k.port = port;
        if (atype == vl::kAddrTypeIpv4 && alen == 4) {
            std::memcpy(k.ip, aptr, 4);
        } else if (atype == vl::kAddrTypeIpv6 && alen == 16) {
            std::memcpy(k.ip, aptr, 16);
        } else if (aptr != nullptr && alen > 0) {
            k.domain.resize(alen);
            for (size_t i = 0; i < alen; ++i) {
                unsigned char c = aptr[i];
                k.domain[i] = static_cast<char>((c >= 'A' && c <= 'Z') ? (c + 32) : c);
            }
        }
        return k;
    };

    struct AttachedUdpLeg {
        bool is_fullcone{false};
        FullConeKey fc_key{};
        std::shared_ptr<FullConeUdpLeg> fc_leg;
        uint64_t fc_token{0};
        std::shared_ptr<MuxSubStream> sub;
    };
    struct MuxSessionState {
        bool is_udp{false};
        bool has_global_id{false};
        std::array<uint8_t, 8> global_id{};
        MuxTargetKey default_key{};
        std::string default_host;
        uint16_t default_port{0};
        std::shared_ptr<std::atomic<bool>> wire_open{
            std::make_shared<std::atomic<bool>>(true)};
        std::shared_ptr<MuxSubStream> tcp_stream;
        std::mutex legs_mutex;
        bool closed{false};
        FlatHashMap<MuxTargetKey, AttachedUdpLeg, MuxTargetKeyHash> udp_legs;
        // Single-slot MRU cache inside `legs_mutex` for single-target UDP streams.
        bool has_mru_leg{false};
        MuxTargetKey mru_leg_key{};
        std::shared_ptr<MuxSubStream> mru_leg_sub;
    };

    vless_detail::MuxWriter writer(carrier, stopping);
    auto tx_state = writer.queue();
    if (!tx_state) return;

    auto send_mux_raw_payload = [tx_state](const uint8_t* hdr, size_t hdr_len,
                                           const uint8_t* payload,
                                           size_t payload_len,
                                           bool is_lossy_udp) -> bool {
        if (payload_len > 0xFFFF) return false;
        const uint8_t len_be2[2] = {
            static_cast<uint8_t>(payload_len >> 8),
            static_cast<uint8_t>(payload_len & 0xFF),
        };
        return tx_state->enqueue(hdr, hdr_len, len_be2, payload, payload_len,
                                 is_lossy_udp);
    };

    auto send_mux_ctrl = [tx_state](uint16_t sid, uint8_t status,
                                    uint8_t option) -> bool {
        const uint8_t frame[6] = {
            0x00, 0x04,
            static_cast<uint8_t>(sid >> 8),
            static_cast<uint8_t>(sid & 0xFF),
            status,
            option,
        };
        return tx_state->enqueue(frame, sizeof(frame), nullptr, nullptr, 0,
                                 /*is_lossy_udp=*/false);
    };

    auto wait_carrier_drain =
        [tx_state](std::function<void()> on_low_water) -> bool {
        return tx_state->pause_if_high_water(std::move(on_low_water));
    };

    FlatHashMap<uint16_t, std::shared_ptr<MuxSessionState>> sessions;
    bool has_mru_sess = false;
    uint16_t mru_sid = 0;
    std::shared_ptr<MuxSessionState> mru_sess;

    AlignedRawBuf buf(65536);
    size_t head = 0;
    size_t tail = 0;
    auto self = shared_from_this();

    auto detach_fullcone_sink = [&](const AttachedUdpLeg& attached) {
        if (!attached.is_fullcone || !attached.fc_leg) return;
        bool should_close = false;
        {
            std::lock_guard<std::mutex> flock(fullcone_mutex);
            {
                std::lock_guard<std::mutex> slock(attached.fc_leg->sink_mutex);
                auto& sinks = attached.fc_leg->sinks;
                sinks.erase(
                    std::remove_if(sinks.begin(), sinks.end(),
                                   [&](const FullConeUdpLeg::Sink& s) {
                                       return s.token == attached.fc_token;
                                   }),
                    sinks.end());
                should_close = sinks.empty();
            }
            if (should_close) {
                auto fit = fullcone_legs.find(attached.fc_key);
                if (fit != fullcone_legs.end() && fit->second == attached.fc_leg) {
                    fullcone_legs.erase(fit);
                }
            }
        }
        if (should_close && attached.fc_leg->sub) {
            attached.fc_leg->sub->close_from_peer();
        }
    };

    auto close_mux_session = [&](const std::shared_ptr<MuxSessionState>& sess,
                                 bool abort_stream) {
        if (!sess) return;
        if (abort_stream && sess->wire_open) {
            sess->wire_open->store(false, std::memory_order_release);
        }
        if (sess->tcp_stream) {
            if (abort_stream) {
                sess->tcp_stream->abort_from_peer();
            } else {
                sess->tcp_stream->close_from_peer();
            }
        }
        std::vector<AttachedUdpLeg> moved_legs;
        {
            std::lock_guard<std::mutex> llock(sess->legs_mutex);
            sess->closed = true;
            sess->has_mru_leg = false;
            sess->mru_leg_sub.reset();
            sess->udp_legs.for_each([&](const MuxTargetKey&, AttachedUdpLeg& leg) {
                moved_legs.push_back(std::move(leg));
            });
            sess->udp_legs.clear();
        }
        for (auto& attached : moved_legs) {
            if (attached.is_fullcone && attached.fc_leg) {
                detach_fullcone_sink(attached);
            } else if (attached.sub) {
                attached.sub->abort_from_peer();
            }
        }
    };

    auto spawn_udp_leg = [&](uint16_t sid,
                             const std::shared_ptr<MuxSessionState>& sess,
                             const MuxTargetKey& key,
                             const uint8_t* raw_addr_ptr, size_t raw_addr_len,
                             const std::string* preformatted_host)
        -> std::shared_ptr<MuxSubStream> {
        std::vector<AttachedUdpLeg> stale_fcs;
        bool at_cap = false;
        {
            std::lock_guard<std::mutex> llock(sess->legs_mutex);
            if (sess->closed) return nullptr;
            if (sess->has_mru_leg && sess->mru_leg_key == key &&
                sess->mru_leg_sub && !sess->mru_leg_sub->is_closed()) {
                return sess->mru_leg_sub;
            }
            if (auto* found = sess->udp_legs.find(key)) {
                if (found->sub && !found->sub->is_closed()) {
                    sess->has_mru_leg = true;
                    sess->mru_leg_key = key;
                    sess->mru_leg_sub = found->sub;
                    return found->sub;
                }
                if (found->is_fullcone) {
                    stale_fcs.push_back(std::move(*found));
                }
                sess->udp_legs.erase(key);
                if (sess->has_mru_leg && sess->mru_leg_key == key) {
                    sess->has_mru_leg = false;
                    sess->mru_leg_sub.reset();
                }
            }
            if (sess->udp_legs.size() >= kMaxMuxUdpLegs) {
                sess->udp_legs.erase_if(
                    [&](const MuxTargetKey& ek, AttachedUdpLeg& leg) {
                        if (leg.sub && !leg.sub->is_closed()) return false;
                        if (sess->has_mru_leg && sess->mru_leg_key == ek) {
                            sess->has_mru_leg = false;
                            sess->mru_leg_sub.reset();
                        }
                        if (leg.is_fullcone && leg.fc_leg) {
                            stale_fcs.push_back(std::move(leg));
                        }
                        return true;
                    });
                if (sess->udp_legs.size() >= kMaxMuxUdpLegs) {
                    at_cap = true;
                }
            }
        }
        for (const auto& sfc : stale_fcs) {
            detach_fullcone_sink(sfc);
        }
        if (at_cap) return nullptr;

        // Convert the destination to text only when creating a new UDP leg.
        std::string dst_host;
        if (preformatted_host != nullptr && !preformatted_host->empty()) {
            dst_host = *preformatted_host;
        } else if (!vl::format_mux_addr(key.addr_type, raw_addr_ptr, raw_addr_len,
                                        dst_host)) {
            return nullptr;
        }
        const uint16_t dst_port = key.port;

        // The reply address is stable for the lifetime of this leg.
        struct PreencodedHdr {
            uint8_t bytes[280]{};
            size_t len{0};
        };
        auto hdr = std::make_shared<PreencodedHdr>();
        hdr->len = vl::preencode_mux_udp_reply_header(
            sid, dst_port, dst_host, hdr->bytes, sizeof(hdr->bytes));
        if (hdr->len == 0) return nullptr;

        auto make_reply_fn = [send_mux_raw_payload, hdr](
                                 const uint8_t* d, size_t n) -> bool {
            return send_mux_raw_payload(hdr->bytes, hdr->len, d, n,
                                        /*is_lossy_udp=*/true);
        };

        if (sess->has_global_id) {
            FullConeKey fc_key{email, sess->global_id, ascii_lower(dst_host), dst_port};
            uint64_t token =
                next_fullcone_token.fetch_add(1, std::memory_order_relaxed);
            auto on_closed_cb = [wsess = std::weak_ptr<MuxSessionState>(sess), key,
                                 token]() {
                if (auto s = wsess.lock()) {
                    std::lock_guard<std::mutex> llock(s->legs_mutex);
                    if (auto* f = s->udp_legs.find(key)) {
                        if (f->is_fullcone && f->fc_token == token) {
                            s->udp_legs.erase(key);
                            if (s->has_mru_leg && s->mru_leg_key == key) {
                                s->has_mru_leg = false;
                                s->mru_leg_sub.reset();
                            }
                        }
                    }
                }
            };
            std::shared_ptr<FullConeUdpLeg> fc_leg;
            bool newly_created = false;
            {
                std::lock_guard<std::mutex> flock(fullcone_mutex);
                auto fit = fullcone_legs.find(fc_key);
                if (fit != fullcone_legs.end() && fit->second && fit->second->sub &&
                    !fit->second->sub->is_closed()) {
                    fc_leg = fit->second;
                    std::lock_guard<std::mutex> slock(fc_leg->sink_mutex);
                    fc_leg->sinks.push_back(FullConeUdpLeg::Sink{
                        token, std::move(make_reply_fn), std::move(on_closed_cb)});
                } else {
                    if (fit != fullcone_legs.end()) {
                        fullcone_legs.erase(fit);
                    }
                    if (fullcone_legs.size() >= kMaxFullConeLegs) {
                        for (auto it = fullcone_legs.begin();
                             it != fullcone_legs.end();) {
                            if (!it->second || !it->second->sub ||
                                it->second->sub->is_closed()) {
                                it = fullcone_legs.erase(it);
                            } else {
                                ++it;
                            }
                        }
                        if (fullcone_legs.size() >= kMaxFullConeLegs) {
                            return nullptr;
                        }
                    }
                    fc_leg = std::make_shared<FullConeUdpLeg>();
                    fc_leg->sinks.push_back(FullConeUdpLeg::Sink{
                        token, std::move(make_reply_fn), std::move(on_closed_cb)});
                    fc_leg->sub = std::make_shared<MuxSubStream>(
                        /*is_udp=*/true,
                        [wfc = std::weak_ptr<FullConeUdpLeg>(fc_leg)](
                            const uint8_t* d, size_t n) -> bool {
                            auto leg = wfc.lock();
                            if (!leg) return false;
                            std::function<bool(const uint8_t*, size_t)> active_send;
                            {
                                std::lock_guard<std::mutex> slock(leg->sink_mutex);
                                if (leg->sinks.empty()) return false;
                                active_send = leg->sinks.back().send;
                            }
                            return active_send && active_send(d, n);
                        },
                        MuxSubStream::EndFn{},
                        MuxSubStream::kDefaultMaxQueueBytes,
                        MuxSubStream::kDefaultPushTimeoutMs,
                        /*reactor_owner=*/this);
                    fullcone_legs.emplace(fc_key, fc_leg);
                    newly_created = true;
                }
            }
            if (newly_created) {
                auto cleanup_fc = [wself = std::weak_ptr<Impl>(self), fc_key,
                                   wfc = std::weak_ptr<FullConeUdpLeg>(fc_leg)]() {
                    auto s = wself.lock();
                    auto leg = wfc.lock();
                    if (!s || !leg) return;
                    std::vector<std::function<void()>> closed_cbs;
                    {
                        std::lock_guard<std::mutex> flock(s->fullcone_mutex);
                        auto fit = s->fullcone_legs.find(fc_key);
                        if (fit != s->fullcone_legs.end() && fit->second == leg) {
                            s->fullcone_legs.erase(fit);
                        }
                        std::lock_guard<std::mutex> slock(leg->sink_mutex);
                        for (auto& sink : leg->sinks) {
                            if (sink.on_leg_closed) {
                                closed_cbs.push_back(std::move(sink.on_leg_closed));
                            }
                        }
                        leg->sinks.clear();
                    }
                    if (leg->sub) leg->sub->close_locally();
                    for (auto& cb : closed_cbs) cb();
                };
                fc_leg->sub->set_on_adopted_closed(cleanup_fc);
                Handoff flow{tag, email,
                             Destination{dst_host, dst_port, Transport::Udp},
                             fc_leg->sub};
                worker_pool_.submit(
                    [self, fc_leg, cleanup_fc = std::move(cleanup_fc),
                     flow = std::move(flow)]() mutable {
                        (void)self->outbound.dispatch_node(std::move(flow), self->stats);
                        if (!fc_leg->sub || !fc_leg->sub->is_adopted()) {
                            cleanup_fc();
                        }
                    });
            }
            AttachedUdpLeg attached;
            attached.is_fullcone = true;
            attached.fc_key = std::move(fc_key);
            attached.fc_leg = fc_leg;
            attached.fc_token = token;
            attached.sub = fc_leg->sub;
            bool raced_closed = false;
            {
                std::lock_guard<std::mutex> llock(sess->legs_mutex);
                if (sess->closed ||
                    (sess->udp_legs.find(key) == nullptr &&
                     sess->udp_legs.size() >= kMaxMuxUdpLegs)) {
                    raced_closed = true;
                } else {
                    sess->udp_legs.insert_or_assign(key, attached);
                    sess->has_mru_leg = true;
                    sess->mru_leg_key = key;
                    sess->mru_leg_sub = fc_leg->sub;
                }
            }
            if (raced_closed) {
                detach_fullcone_sink(attached);
                return nullptr;
            }
            return fc_leg->sub;
        }

        auto sub = std::make_shared<MuxSubStream>(
            /*is_udp=*/true, std::move(make_reply_fn), MuxSubStream::EndFn{},
            MuxSubStream::kDefaultMaxQueueBytes, MuxSubStream::kDefaultPushTimeoutMs,
            /*reactor_owner=*/this);
        auto cleanup_sub = [wsess = std::weak_ptr<MuxSessionState>(sess), key,
                            wsub = std::weak_ptr<MuxSubStream>(sub)]() {
            auto sub_sp = wsub.lock();
            if (sub_sp) sub_sp->close_locally();
            if (auto s = wsess.lock()) {
                std::lock_guard<std::mutex> llock(s->legs_mutex);
                if (auto* f = s->udp_legs.find(key)) {
                    if (!sub_sp || f->sub == sub_sp) {
                        s->udp_legs.erase(key);
                        if (s->has_mru_leg && s->mru_leg_key == key) {
                            s->has_mru_leg = false;
                            s->mru_leg_sub.reset();
                        }
                    }
                }
            }
        };
        sub->set_on_adopted_closed(cleanup_sub);
        {
            std::lock_guard<std::mutex> llock(sess->legs_mutex);
            if (sess->closed ||
                (sess->udp_legs.find(key) == nullptr &&
                 sess->udp_legs.size() >= kMaxMuxUdpLegs)) {
                return nullptr;
            }
            AttachedUdpLeg attached;
            attached.sub = sub;
            sess->udp_legs.insert_or_assign(key, std::move(attached));
            sess->has_mru_leg = true;
            sess->mru_leg_key = key;
            sess->mru_leg_sub = sub;
        }

        Handoff flow{tag, email, Destination{dst_host, dst_port, Transport::Udp}, sub};
        worker_pool_.submit([self, cleanup_sub = std::move(cleanup_sub),
                             flow = std::move(flow), sub]() mutable {
            (void)self->outbound.dispatch_node(std::move(flow), self->stats);
            if (!sub->is_adopted()) {
                cleanup_sub();
            }
        });
        return sub;
    };

    for (;;) {
        vl::MuxFrameView frame;
        size_t used = 0;
        auto st = vl::try_decode_mux_frame_view(buf.data() + head, tail - head,
                                                frame, used);
        if (st == vl::ParseStatus::Invalid) break;
        if (st == vl::ParseStatus::NeedMore) {
            const size_t avail = tail - head;
            if (head > 0) {
                if (avail > 0) {
                    std::memmove(buf.data(), buf.data() + head, avail);
                }
                head = 0;
                tail = avail;
            }
            if (tail > (1u << 18)) break;
            if (buf.capacity() - tail < 16384) {
                buf.ensure_capacity(tail + 32768, tail);
            }
            size_t n = carrier->read(buf.data() + tail, buf.capacity() - tail);
            if (n == 0) break;
            tail += n;
            continue;
        }
        head += used;
        if (head == tail) {
            head = 0;
            tail = 0;
        }

        if (frame.status == vl::kMuxStatusKeepAlive) continue;

        if (frame.status == vl::kMuxStatusEnd) {
            if (auto* sp = sessions.find(frame.id)) {
                auto sess = *sp;
                const bool abort_stream =
                    sess->is_udp || (frame.option & vl::kMuxOptionError) != 0;
                close_mux_session(sess, abort_stream);
                if (abort_stream || !sess->tcp_stream ||
                    sess->tcp_stream->is_local_closed()) {
                    sessions.erase(frame.id);
                    if (has_mru_sess && mru_sid == frame.id) {
                        has_mru_sess = false;
                        mru_sess.reset();
                    }
                }
            }
            continue;
        }

        if (frame.status == vl::kMuxStatusKeep) [[likely]] {
            std::shared_ptr<MuxSessionState> sess;
            if (has_mru_sess && mru_sid == frame.id) {
                sess = mru_sess;
            } else if (auto* sp = sessions.find(frame.id)) {
                sess = *sp;
                has_mru_sess = true;
                mru_sid = frame.id;
                mru_sess = sess;
            } else {
                continue;
            }
            if (!sess->is_udp) {
                if (sess->tcp_stream && frame.payload_len > 0) {
                    if (!sess->tcp_stream->push(frame.payload_ptr, frame.payload_len)) {
                        sess->tcp_stream->close_locally();
                        sessions.erase(frame.id);
                        if (has_mru_sess && mru_sid == frame.id) {
                            has_mru_sess = false;
                            mru_sess.reset();
                        }
                    }
                }
            } else {
                MuxTargetKey tkey = frame.has_target
                                        ? make_target_key(frame.addr_type, frame.addr_ptr,
                                                          frame.addr_len, frame.port)
                                        : sess->default_key;
                if (tkey.port == 0) continue;
                auto leg = spawn_udp_leg(
                    frame.id, sess, tkey,
                    frame.has_target ? frame.addr_ptr : nullptr,
                    frame.has_target ? frame.addr_len : 0,
                    frame.has_target ? nullptr : &sess->default_host);
                if (leg && (frame.option & vl::kMuxOptionData) != 0 &&
                    frame.payload_len > 0) {
                    (void)leg->push(frame.payload_ptr, frame.payload_len);
                }
            }
            continue;
        }

        if (frame.status == vl::kMuxStatusNew) {
            if (!frame.has_target || frame.port == 0) continue;
            const bool is_udp = (frame.network == vl::kMuxNetUdp);
            if (!is_udp && !allow_tcp) {
                (void)send_mux_ctrl(frame.id, vl::kMuxStatusEnd, vl::kMuxOptionError);
                break;
            }

            if (auto* prev = sessions.find(frame.id)) {
                close_mux_session(*prev, /*abort_stream=*/true);
                sessions.erase(frame.id);
                if (has_mru_sess && mru_sid == frame.id) {
                    has_mru_sess = false;
                    mru_sess.reset();
                }
            }
            if (sessions.size() >= 256) {
                sessions.erase_if(
                    [&](uint16_t sid, std::shared_ptr<MuxSessionState>& s) {
                        if (!s || (!s->is_udp && s->tcp_stream &&
                                   s->tcp_stream->is_local_closed())) {
                            if (has_mru_sess && mru_sid == sid) {
                                has_mru_sess = false;
                                mru_sess.reset();
                            }
                            return true;
                        }
                        return false;
                    });
            }

            std::string host;
            if (!vl::format_mux_addr(frame.addr_type, frame.addr_ptr, frame.addr_len,
                                     host)) {
                continue;
            }
            MuxTargetKey tkey =
                make_target_key(frame.addr_type, frame.addr_ptr, frame.addr_len, frame.port);

            auto sess = std::make_shared<MuxSessionState>();
            sess->is_udp = is_udp;
            sess->has_global_id = frame.has_global_id;
            sess->global_id = frame.global_id;
            sess->default_key = tkey;
            sess->default_host = host;
            sess->default_port = frame.port;
            sessions.insert_or_assign(frame.id, sess);
            has_mru_sess = true;
            mru_sid = frame.id;
            mru_sess = sess;

            if (!sess->is_udp) {
                uint16_t sid = frame.id;
                std::array<uint8_t, 6> tcp_hdr{};
                vl::preencode_mux_tcp_keep_header(sid, tcp_hdr.data());
                auto wire_open = sess->wire_open;
                auto sub = std::make_shared<MuxSubStream>(
                    /*is_udp=*/false,
                    [send_mux_raw_payload, tcp_hdr, wire_open](
                        const uint8_t* d, size_t n) -> bool {
                        if (!wire_open->load(std::memory_order_acquire)) {
                            return false;
                        }
                        size_t off = 0;
                        while (off < n) {
                            if (!wire_open->load(std::memory_order_acquire)) {
                                return false;
                            }
                            size_t chunk = std::min(vl::kMaxMuxFramePayload, n - off);
                            if (!send_mux_raw_payload(tcp_hdr.data(), tcp_hdr.size(),
                                                      d + off, chunk,
                                                      /*is_lossy_udp=*/false)) {
                                return false;
                            }
                            off += chunk;
                        }
                        return true;
                    },
                    [send_mux_ctrl, sid, wire_open]() {
                        if (wire_open->load(std::memory_order_acquire)) {
                            (void)send_mux_ctrl(sid, vl::kMuxStatusEnd, 0);
                        }
                    },
                    MuxSubStream::kDefaultMaxQueueBytes,
                    MuxSubStream::kDefaultPushTimeoutMs,
                    /*reactor_owner=*/this,
                    std::function<void()>{},
                    wait_carrier_drain);
                if (frame.payload_len > 0) {
                    (void)sub->push(frame.payload_ptr, frame.payload_len);
                }
                sess->tcp_stream = sub;
                Handoff flow{tag, email,
                             Destination{host, frame.port, Transport::Tcp}, sub};
                worker_pool_.submit([self, flow = std::move(flow), sub]() mutable {
                    (void)self->outbound.dispatch_node(std::move(flow), self->stats);
                    if (!sub->is_adopted()) {
                        sub->close_locally();
                    }
                });
            } else {
                auto leg = spawn_udp_leg(frame.id, sess, tkey, frame.addr_ptr,
                                         frame.addr_len, &host);
                if (leg && (frame.option & vl::kMuxOptionData) != 0 &&
                    frame.payload_len > 0) {
                    (void)leg->push(frame.payload_ptr, frame.payload_len);
                }
            }
            continue;
        }
    }

    sessions.for_each([&](uint16_t, std::shared_ptr<MuxSessionState>& sess) {
        close_mux_session(sess, /*abort_stream=*/true);
    });
}

}  // namespace kerlico
