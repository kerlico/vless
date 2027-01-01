#pragma once

#include "kerlico/core/fast_containers.hpp"
#include "kerlico/outbound/outbound.hpp"
#include "reality_engine.hpp"
#include "relay_reactor.hpp"
#include "sockmap.hpp"
#include "vision.hpp"
#include "vless_enc.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

namespace kerlico::vless_detail {

namespace vl = ::kerlico::vless;
namespace vision = ::kerlico::vless::vision;
namespace reality = ::kerlico::vless::reality;
namespace enc = ::kerlico::vless::enc;

// After post_attach(), the owning shard serializes all callbacks. A queued
// send retains its buffer slot until completion or teardown. Half-close waits
// for both pending bytes and submitted sends in the corresponding direction.
class VlessTcpReactorSession final : public vl::ReactorSession {
public:
    static constexpr size_t kHighPendingBytes = 256 * 1024;
    static constexpr size_t kLowPendingBytes = 64 * 1024;
    static constexpr size_t kMaxPendingBytes = kHighPendingBytes;
    static constexpr size_t kParallelBatchMinRecords = 6;
    static constexpr size_t kMaxUselessRecords = 32;
    static constexpr uint8_t kRecordAlert = 21;
    static constexpr uint8_t kRecordHandshake = 22;
    static constexpr uint8_t kRecordApplicationData = 23;
    static constexpr uint8_t kHsNewSessionTicket = 0x04;

    VlessTcpReactorSession(int client_fd, int target_fd,
                           std::shared_ptr<reality::SessionEngine> engine,
                           std::unique_ptr<vision::VisionCodec> vision,
                           bool use_vision, bool outer_read_direct,
                           bool outer_write_direct, bool response_pending,
                           TrafficCounters counters, int idle_timeout_sec,
                           void* owner, std::function<void(int)> on_client_close,
                           std::shared_ptr<enc::SessionEngine> enc_engine = nullptr,
                           bool outer_read_xor_only = false,
                           bool outer_write_xor_only = false)
        : client_fd_(client_fd),
          target_fd_(target_fd),
          engine_(std::move(engine)),
          enc_engine_(std::move(enc_engine)),
          vision_(std::move(vision)),
          use_vision_(use_vision),
          outer_read_direct_(outer_read_direct),
          outer_write_direct_(outer_write_direct),
          outer_read_xor_only_(outer_read_xor_only),
          outer_write_xor_only_(outer_write_xor_only),
          response_pending_(response_pending),
          counters_(std::move(counters)),
          idle_timeout_ms_(std::max<int64_t>(1000, int64_t(idle_timeout_sec) * 1000)),
          on_client_close_(std::move(on_client_close)) {
        owner_tag = owner;
    }

    ~VlessTcpReactorSession() override {
        exit_sockmap();
        close_fds_only();
    }

    void seed_target_tx(const uint8_t* data, size_t len) {
        if (data != nullptr && len > 0) {
            target_tx_pending_.append(data, len);
            pending_initial_uplink_ += len;
        }
    }

    void on_attach(vl::VlessRelayShard& shard, int64_t now_ms) noexcept override {
        last_activity_ms_ = now_ms;
        vl::set_nonblocking_fd(client_fd_);
        vl::set_nonblocking_fd(target_fd_);
        if (shard.has_proactor()) {
            // TLS records can straddle fixed-size slots. The client reader keeps
            // partial records in its wire buffer. Target reads have no framing
            // constraint and can use the provided-buffer ring.
            shard.add_fd(client_fd_, vl::kEvRead, this, &on_fd_trampoline);
            shard.add_proactor_fd(target_fd_, !outer_write_direct_, this,
                                  &on_fd_trampoline, &on_proactor_recv_trampoline);
            if (outer_write_direct_) {
                shard.set_proactor_recv_mode(target_fd_, false, true);
            }
        } else {
            shard.add_fd(client_fd_, vl::kEvRead, this, &on_fd_trampoline);
            shard.add_fd(target_fd_, vl::kEvRead, this, &on_fd_trampoline);
        }

        if (pending_initial_uplink_ > 0) {
            add_uplink(pending_initial_uplink_);
            pending_initial_uplink_ = 0;
        }
        if (!target_tx_pending_.empty()) {
            if (!flush_ring(target_fd_, target_tx_pending_)) {
                teardown(shard);
                return;
            }
        }
        // Pump any bytes already buffered in the engine's wire buffer
        // (e.g. inner TLS ClientHello coalesced with VLESS request header).
        if (!closed && !outer_read_direct_ && !outer_read_xor_only_ &&
            wire_head_ref() < wire_tail_ref() &&
            target_tx_pending_.size() < kMaxPendingBytes) {
            pump_uplink(shard, now_ms, /*only_buffered=*/true);
        }
        maybe_finish_or_update(shard);
    }

    void on_timer(vl::VlessRelayShard& shard, int64_t now_ms) noexcept override {
        if (closed) return;
        if (sockmap_active_) {
            const bool progressed = sync_sockmap_stats(now_ms);
            if (progressed) {
                sockmap_stuck_ticks_ = 0;
            } else if (now_ms - sockmap_attached_ms_ >= 1000 &&
                       (fd_has_rx_ready(client_fd_) ||
                        fd_has_rx_ready(target_fd_))) {
                // An already queued byte can miss the redirect hook. Only fall back
                // when the idle check sees readable input and no counter progress.
                if (++sockmap_stuck_ticks_ >= 1) {
                    exit_sockmap();
                    if (!client_eof_) {
                        pump_uplink(shard, now_ms, /*only_buffered=*/false);
                        if (closed) return;
                    }
                    if (!target_eof_) {
                        pump_downlink(shard, now_ms);
                        if (closed) return;
                    }
                    maybe_finish_or_update(shard);
                    return;
                }
            } else {
                sockmap_stuck_ticks_ = 0;
            }
        }
        if (now_ms - last_activity_ms_ >= idle_timeout_ms_) {
            teardown(shard);
            return;
        }
        if (now_ms - last_activity_ms_ >= 10'000) {
            client_tx_pending_.trim_if_empty(0);
            target_tx_pending_.trim_if_empty(0);
            if ((engine_ || enc_engine_) &&
                wire_head_ref() >= wire_tail_ref() &&
                wire_buf_ref().capacity() > 32768) {
                wire_buf_ref().shrink_to(32768);
            }
        }
    }

    void force_close(vl::VlessRelayShard& shard) noexcept override {
        teardown(shard);
    }

private:
    static void on_fd_trampoline(void* ctx, int fd, uint32_t events,
                                 int64_t now_ms, vl::VlessRelayShard& shard) noexcept {
        // Safe without shared_ptr RMW: detach_session() defers destruction until flush_tick().
        static_cast<VlessTcpReactorSession*>(ctx)->on_fd_event(fd, events, now_ms, shard);
    }

    static bool on_proactor_recv_trampoline(void* ctx, int fd, uint8_t* buf_data,
                                            int32_t res, uint16_t bid,
                                            int64_t now_ms,
                                            vl::VlessRelayShard& shard) noexcept {
        return static_cast<VlessTcpReactorSession*>(ctx)->on_proactor_recv(
            fd, buf_data, res, bid, now_ms, shard);
    }

    static void on_proactor_send_trampoline(void* ctx, int fd, int32_t res,
                                            int64_t now_ms,
                                            vl::VlessRelayShard& shard) noexcept {
        static_cast<VlessTcpReactorSession*>(ctx)->on_proactor_send_done(
            fd, res, now_ms, shard);
    }

    template <typename Session, typename Shard>
    friend void vl::flush_tcp_tick(Session&, Shard&) noexcept;

    static void on_tick_flush_trampoline(void* ctx,
                                         vl::VlessRelayShard& shard) noexcept {
        vl::flush_tcp_tick(*static_cast<VlessTcpReactorSession*>(ctx), shard);
    }

    bool is_enc() const noexcept { return enc_engine_ != nullptr; }
    bool is_enc_random() const noexcept {
        return enc_engine_ && enc_engine_->xor_mode() == enc::XorMode::Random;
    }
    void enc_rx_xor(uint8_t* p, size_t n) noexcept {
        if (enc_engine_ && enc_engine_->xor_filter().rx_active()) {
            enc_engine_->xor_filter().rx_xor_inplace(p, n);
        }
    }
    void enc_tx_xor(uint8_t* p, size_t n) noexcept {
        if (enc_engine_ && enc_engine_->xor_filter().tx_active()) {
            enc_engine_->xor_filter().tx_xor_inplace(p, n);
        }
    }
    AlignedRawBuf& wire_buf_ref() noexcept {
        return enc_engine_ ? enc_engine_->client_wire_buf()
                           : engine_->client_wire_buf();
    }
    size_t& wire_head_ref() noexcept {
        return enc_engine_ ? enc_engine_->client_wire_head()
                           : engine_->client_wire_head();
    }
    size_t& wire_tail_ref() noexcept {
        return enc_engine_ ? enc_engine_->client_wire_tail()
                           : engine_->client_wire_tail();
    }
    AlignedRawBuf& write_scratch_ref() noexcept {
        return enc_engine_ ? enc_engine_->write_scratch()
                           : engine_->write_scratch();
    }

    void maybe_retire_vision_buffers() noexcept {
        if (use_vision_ && vision_ && vision_->unpad_finished() &&
            !vision_->has_plain() && !vision_->writer_is_padding()) {
            vision_.reset();
            if (engine_) engine_->write_scratch().release();
            if (enc_engine_) enc_engine_->write_scratch().release();
        }
        if (outer_read_direct_ && outer_write_direct_ && !response_pending_) {
            if (engine_) engine_->release_direct_buffers();
            if (enc_engine_ && !enc_engine_->has_pre_write()) {
                enc_engine_->release_direct_buffers(/*keep_xor=*/false);
            }
        } else if (enc_engine_ && outer_read_xor_only_ && outer_write_xor_only_ &&
                   !response_pending_ && !enc_engine_->has_pre_write()) {
            enc_engine_->release_direct_buffers(/*keep_xor=*/true);
        }
    }

    bool enqueue_client_pbuf_send(vl::VlessRelayShard& shard, uint16_t bid,
                                  uint8_t* ptr, uint32_t len,
                                  bool needs_seal = false) noexcept;

    bool enqueue_target_pbuf_send(vl::VlessRelayShard& shard, uint16_t bid,
                                  uint8_t* ptr, uint32_t len) noexcept;

    void kick_client_tx(vl::VlessRelayShard& shard) noexcept;

    void kick_target_tx(vl::VlessRelayShard& shard) noexcept;

    bool client_tx_idle() const noexcept {
        return !client_send_inflight_ && client_pbuf_q_.empty() &&
               client_tx_pending_.empty();
    }

    bool target_tx_idle() const noexcept {
        return !target_send_inflight_ && target_pbuf_q_.empty() &&
               target_tx_pending_.empty();
    }

    void maybe_finish_or_update(vl::VlessRelayShard& shard) noexcept {
        if (closed) return;
        if (target_eof_ && client_tx_idle() && !splice_down_inflight_ &&
            !client_shut_wr_) {
            if (!close_notify_queued_ && engine_ && !enc_engine_ &&
                !outer_write_direct_ && !response_pending_) {
                close_notify_queued_ = true;
                if (auto* writer = engine_->app_writer()) {
                    const uint8_t alert[2] = {0x01, 0x00};
                    uint8_t rec[24];
                    std::memcpy(rec + 5, alert, 2);
                    const size_t w = writer->seal_inplace(rec, kRecordAlert, 2, 0);
                    if (w > 0 &&
                        !send_or_buffer(client_fd_, client_tx_pending_, rec, w)) {
                        teardown(shard);
                        return;
                    }
                }
            }
            if (client_tx_idle()) {
                client_shut_wr_ = true;
                ::shutdown(client_fd_, SHUT_WR);
            }
        }
        if (client_eof_ && target_tx_idle() && !splice_up_inflight_ &&
            !target_shut_wr_) {
            target_shut_wr_ = true;
            ::shutdown(target_fd_, SHUT_WR);
        }
        if (client_eof_ && target_eof_ && client_tx_idle() && target_tx_idle() &&
            !splice_down_inflight_ && !splice_up_inflight_) {
            teardown(shard);
            return;
        }
        update_masks(shard);
    }

    bool seal_prefix_to_scratch(const uint8_t* prefix, size_t prefix_len,
                                const uint8_t* payload, size_t length,
                                size_t& out_written) noexcept;

    bool seal_prefix_to_client_proactor(vl::VlessRelayShard& shard,
                                        const uint8_t* prefix, size_t prefix_len,
                                        const uint8_t* payload,
                                        size_t length) noexcept;

    void pump_uplink_wire_buf_proactor(vl::VlessRelayShard& shard,
                                       int64_t now_ms) noexcept;

    bool on_proactor_recv(int fd, uint8_t* buf_data, int32_t res, uint16_t bid,
                          int64_t now_ms, vl::VlessRelayShard& shard) noexcept;

    void on_proactor_send_done(int fd, int32_t res, int64_t now_ms,
                               vl::VlessRelayShard& shard) noexcept;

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

    // Drains `ring` into non-blocking `fd` via 2-span ::writev. Returns false on hard error.
    static bool flush_ring(int fd, ContiguousByteRing& ring) noexcept {
        while (!ring.empty()) {
            struct iovec iov[2];
            int niov = ring.readable_iov(iov);
            if (niov == 0) break;
            ssize_t w = ::writev(fd, iov, niov);
            if (w > 0) {
                ring.consume(static_cast<size_t>(w));
                continue;
            }
            if (w == 0) return false;
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) return true;
            return false;
        }
        return true;
    }

    // Sends `data[0..len)` directly to `fd`, spilling any partial/EAGAIN tail into `ring`.
    static bool send_or_buffer(int fd, ContiguousByteRing& ring,
                               const uint8_t* data, size_t len) noexcept {
        if (len == 0) return true;
        if (!ring.empty()) {
            ring.append(data, len);
            return flush_ring(fd, ring);
        }
        size_t off = 0;
        const int fl = vl::vless_send_flags();
        while (off < len) {
            ssize_t w = ::send(fd, data + off, len - off, fl);
            if (w > 0) {
                off += static_cast<size_t>(w);
                continue;
            }
            if (w == 0) return false;
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                ring.append(data + off, len - off);
                return true;
            }
            return false;
        }
        return true;
    }

    // Scatter-writes `iov[0..cnt)` via non-blocking `::sendmsg` (`MSG_NOSIGNAL |
    // MSG_DONTWAIT`), spilling only unwritten tail bytes into `ring`.
    static bool sendmsg_iov_or_buffer(int fd, ContiguousByteRing& ring,
                                      struct iovec* iov, size_t cnt) noexcept {
        if (cnt == 0) return true;
        if (!ring.empty()) {
            for (size_t i = 0; i < cnt; ++i) {
                ring.append(static_cast<const uint8_t*>(iov[i].iov_base),
                            iov[i].iov_len);
            }
            return flush_ring(fd, ring);
        }
        size_t idx = 0;
        const int fl = vl::vless_send_flags();
        while (idx < cnt) {
            struct msghdr mh{};
            mh.msg_iov = iov + idx;
            mh.msg_iovlen = cnt - idx;
            ssize_t w = ::sendmsg(fd, &mh, fl);
            if (w > 0) {
                size_t rem = static_cast<size_t>(w);
                while (idx < cnt && rem > 0) {
                    if (rem >= iov[idx].iov_len) {
                        rem -= iov[idx].iov_len;
                        ++idx;
                    } else {
                        iov[idx].iov_base =
                            static_cast<uint8_t*>(iov[idx].iov_base) + rem;
                        iov[idx].iov_len -= rem;
                        rem = 0;
                    }
                }
                continue;
            }
            if (w == 0) return false;
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                for (size_t i = idx; i < cnt; ++i) {
                    ring.append(static_cast<const uint8_t*>(iov[i].iov_base),
                                iov[i].iov_len);
                }
                return true;
            }
            return false;
        }
        return true;
    }

    // Writes scatter iov[0..cnt) to `fd`, spilling unwritten remainder into `ring`.
    static bool writev_or_buffer(int fd, ContiguousByteRing& ring,
                                 struct iovec* iov, int cnt) noexcept {
        if (cnt <= 0) return true;
        if (!ring.empty()) {
            for (int i = 0; i < cnt; ++i) {
                ring.append(static_cast<const uint8_t*>(iov[i].iov_base), iov[i].iov_len);
            }
            return flush_ring(fd, ring);
        }
        int idx = 0;
        while (idx < cnt) {
            ssize_t w = ::writev(fd, iov + idx, cnt - idx);
            if (w > 0) {
                size_t rem = static_cast<size_t>(w);
                while (idx < cnt && rem > 0) {
                    if (rem >= iov[idx].iov_len) {
                        rem -= iov[idx].iov_len;
                        ++idx;
                    } else {
                        iov[idx].iov_base =
                            static_cast<uint8_t*>(iov[idx].iov_base) + rem;
                        iov[idx].iov_len -= rem;
                        rem = 0;
                    }
                }
                continue;
            }
            if (w == 0) return false;
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                for (int i = idx; i < cnt; ++i) {
                    ring.append(static_cast<const uint8_t*>(iov[i].iov_base), iov[i].iov_len);
                }
                return true;
            }
            return false;
        }
        return true;
    }

    bool seal_prefix_to_client(const uint8_t* prefix, size_t prefix_len,
                               const uint8_t* payload, size_t length) noexcept;

    void on_fd_event(int fd, uint32_t events, int64_t now_ms,
                     vl::VlessRelayShard& shard) noexcept {
        if (closed) return;
        if (sockmap_active_) {
            // Read and write readiness can predate the handoff within one batch.
            // Only a close or error event should interrupt active redirection.
            if ((events & vl::kEvErr) == 0) return;
            // Peer half-closed (POLLRDHUP / POLLHUP) or errored (POLLERR):
            // detach from kernel SOCKHASH and drain via normal ::splice() so
            // residual buffered bytes and TCP half-close complete losslessly.
            exit_sockmap();
            last_activity_ms_ = now_ms;
            if (!client_eof_) {
                pump_uplink(shard, now_ms, /*only_buffered=*/false);
                if (closed) return;
            }
            if (!target_eof_) {
                pump_downlink(shard, now_ms);
                if (closed) return;
            }
            maybe_finish_or_update(shard);
            return;
        }

        if (fd == client_fd_) {
            if (events & vl::kEvWrite) {
                // Pending buffers contain earlier TLS sequence numbers. Flush them
                // before admitting any later downlink writes.
                kick_client_tx(shard);
                if (closed) return;
                last_activity_ms_ = now_ms;
                // A multishot receive must remain the only reader until canceled.
                if (client_tx_idle() && !target_eof_ &&
                    !shard.is_proactor_recv_fd(target_fd_)) {
                    pump_downlink(shard, now_ms);
                    if (closed) return;
                }
            }
            if (((events & (vl::kEvRead | vl::kEvErr)) ||
                 (events == 0u && (outer_read_direct_ || outer_read_xor_only_))) &&
                !client_eof_ && !shard.is_proactor_recv_fd(client_fd_)) {
                pump_uplink(shard, now_ms, /*only_buffered=*/false);
                if (closed) return;
            }
        } else if (fd == target_fd_) {
            if (events & vl::kEvWrite) {
                kick_target_tx(shard);
                if (closed) return;
                last_activity_ms_ = now_ms;
                if (target_tx_idle() && !client_eof_ &&
                    !shard.is_proactor_recv_fd(client_fd_)) {
                    pump_uplink(shard, now_ms, /*only_buffered=*/false);
                    if (closed) return;
                }
            }
            if (((events & (vl::kEvRead | vl::kEvErr)) ||
                 (events == 0u && (outer_write_direct_ || outer_write_xor_only_))) &&
                !target_eof_ && !shard.is_proactor_recv_fd(target_fd_)) {
                pump_downlink(shard, now_ms);
                if (closed) return;
            }
        }

        maybe_finish_or_update(shard);
    }

    // Zero-copy direct splice/copy helper (used when Vision entered kCommandDirect).
    // Returns 1 if progressed, 0 if EAGAIN/paused, -1 on EOF, -2 on hard error.
    int pump_direct_one_round(int src_fd, int dst_fd, ContiguousByteRing& dst_ring,
                              vl::VlessRelayShard& shard, bool is_downlink) noexcept {
#ifdef __linux__
        if (!splice_disabled_ && dst_ring.empty() && shard.splice_pipe_read() >= 0) {
            const int p_rd = shard.splice_pipe_read();
            const int p_wr = shard.splice_pipe_write();
            ssize_t r = ::splice(src_fd, nullptr, p_wr, nullptr, 262144,
                                 SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
            if (r == 0) return -1;
            if (r < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
                if (errno == EINTR) return 1;
                if (errno == EINVAL || errno == ENOSYS) {
                    splice_disabled_ = true;
                } else {
                    return -2;
                }
            } else {
                const size_t pulled = static_cast<size_t>(r);
                if (is_downlink) add_downlink(pulled);
                else add_uplink(pulled);
                size_t rem = pulled;
                while (rem > 0) {
                    ssize_t w = ::splice(p_rd, nullptr, dst_fd, nullptr, rem,
                                         SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
                    if (w > 0) {
                        rem -= static_cast<size_t>(w);
                        continue;
                    }
                    if (w == 0) {
                        // A shared pipe must be empty before the next session uses it.
                        drain_pipe_discard(p_rd, rem, shard.scratch_buf());
                        return -2;
                    }
                    if (errno == EINTR) continue;
                    if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        // The unsent tail belongs to this session, not to the shared pipe.
                        if (!drain_pipe_to_ring(p_rd, rem, dst_ring, shard.scratch_buf())) {
                            return -2;
                        }
                        return 0;
                    }
                    drain_pipe_discard(p_rd, rem, shard.scratch_buf());
                    return -2;
                }
                // A pipe can run out of page slots before the byte limit.
                // Multishot POLLIN may not fire again for the queued suffix.
                // Drain to EAGAIN or carry the read past the four-round budget.
                return (shard.has_uring() || pulled == 262144) ? 1 : 0;
            }
        }
#endif
        uint8_t* buf = shard.scratch_buf();
        ssize_t n = ::recv(src_fd, buf, vl::VlessRelayShard::kScratchSize, MSG_DONTWAIT);
        if (n == 0) return -1;
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
            if (errno == EINTR) return 1;
            return -2;
        }
        const size_t got = static_cast<size_t>(n);
        if (is_downlink) add_downlink(got);
        else add_uplink(got);
        if (!send_or_buffer(dst_fd, dst_ring, buf, got)) return -2;
        return (dst_ring.empty() &&
                (shard.has_uring() || got == vl::VlessRelayShard::kScratchSize)) ? 1 : 0;
    }

#ifdef __linux__
    static void drain_pipe_discard(int p_rd, size_t rem, uint8_t* tmp) noexcept {
        while (rem > 0) {
            ssize_t n = ::read(p_rd, tmp, std::min(rem, vl::VlessRelayShard::kScratchSize));
            if (n <= 0) {
                if (n < 0 && errno == EINTR) continue;
                break;
            }
            rem -= static_cast<size_t>(n);
        }
    }

    static bool drain_pipe_to_ring(int p_rd, size_t rem, ContiguousByteRing& ring,
                                   uint8_t* tmp) noexcept {
        while (rem > 0) {
            ssize_t n = ::read(p_rd, tmp, std::min(rem, vl::VlessRelayShard::kScratchSize));
            if (n <= 0) {
                if (n < 0 && errno == EINTR) continue;
                return false;
            }
            ring.append(tmp, static_cast<size_t>(n));
            rem -= static_cast<size_t>(n);
        }
        return true;
    }
#endif

    void pump_downlink(vl::VlessRelayShard& shard, int64_t now_ms) noexcept;

    void pump_uplink(vl::VlessRelayShard& shard, int64_t now_ms,
                     bool only_buffered) noexcept;

    static bool fd_has_rx_ready(int fd) noexcept {
        if (fd < 0) return false;
        // Check both FIONREAD and readiness. The socket operations change
        // when SOCKHASH attaches and can expose different queues.
        int inq = 0;
        if (::ioctl(fd, FIONREAD, &inq) == 0 && inq > 0) {
            return true;
        }
        pollfd pfd{fd, POLLIN, 0};
        return ::poll(&pfd, 1, 0) > 0 && (pfd.revents & POLLIN) != 0;
    }

    bool try_enter_sockmap(vl::VlessRelayShard& shard) noexcept {
        if (closed || sockmap_active_ || sockmap_attempted_) return false;
        if (outer_read_xor_only_ || outer_write_xor_only_) return false;
        if (!outer_read_direct_ || !outer_write_direct_ || response_pending_) {
            return false;
        }
        if (enc_engine_ && enc_engine_->has_pre_write()) return false;
        if (client_eof_ || target_eof_ || client_shut_wr_ || target_shut_wr_) {
            return false;
        }
        if (!client_tx_idle() || !target_tx_idle()) return false;
        if (splice_down_inflight_ || splice_up_inflight_) return false;
        if (shard.has_proactor_recv_inflight(client_fd_) ||
            shard.has_proactor_recv_inflight(target_fd_)) {
            return false;
        }
        auto& sm = vl::VlessSockmapEngine::instance();
        if (!sm.available()) {
            sockmap_attempted_ = true;
            return false;
        }
        // Receive hooks apply only to new segments. Drain queued data before
        // attaching. Immediate detachment could reorder splice output against
        // redirects still running in the kernel. The timer handles stalls.
        if (fd_has_rx_ready(client_fd_) || fd_has_rx_ready(target_fd_)) {
            return false;
        }
        shard.set_proactor_recv_mode(client_fd_, false, false);
        shard.set_proactor_recv_mode(target_fd_, false, false);
        if (!sm.attach_pair(client_fd_, target_fd_, sockmap_cookie_c_,
                            sockmap_cookie_t_)) {
            sockmap_attempted_ = true;
            return false;
        }
        sockmap_attempted_ = true;
        sockmap_active_ = true;
        sockmap_attached_ms_ = vl::reactor_now_ms();
        sockmap_stuck_ticks_ = 0;
        sockmap_last_up_ = 0;
        sockmap_last_dn_ = 0;
        shard.mod_fd(client_fd_, vl::kEvCloseOnly);
        shard.mod_fd(target_fd_, vl::kEvCloseOnly);
        return true;
    }

    bool sync_sockmap_stats(int64_t now_ms) noexcept {
        if (!sockmap_active_) return false;
        bool progressed = false;
        auto& sm = vl::VlessSockmapEngine::instance();
        const uint64_t cur_up = sm.read_bytes(sockmap_cookie_c_);
        if (cur_up > sockmap_last_up_) {
            add_uplink(static_cast<size_t>(cur_up - sockmap_last_up_));
            sockmap_last_up_ = cur_up;
            last_activity_ms_ = now_ms;
            progressed = true;
        }
        const uint64_t cur_dn = sm.read_bytes(sockmap_cookie_t_);
        if (cur_dn > sockmap_last_dn_) {
            add_downlink(static_cast<size_t>(cur_dn - sockmap_last_dn_));
            sockmap_last_dn_ = cur_dn;
            last_activity_ms_ = now_ms;
            progressed = true;
        }
        return progressed;
    }

    void exit_sockmap() noexcept {
        if (!sockmap_active_) return;
        sockmap_active_ = false;
        uint64_t final_up = 0;
        uint64_t final_dn = 0;
        vl::VlessSockmapEngine::instance().detach_pair(
            sockmap_cookie_c_, sockmap_cookie_t_, final_up, final_dn);
        if (final_up > sockmap_last_up_) {
            add_uplink(static_cast<size_t>(final_up - sockmap_last_up_));
            sockmap_last_up_ = final_up;
        }
        if (final_dn > sockmap_last_dn_) {
            add_downlink(static_cast<size_t>(final_dn - sockmap_last_dn_));
            sockmap_last_dn_ = final_dn;
        }
        sockmap_cookie_c_ = 0;
        sockmap_cookie_t_ = 0;
    }

    void update_masks(vl::VlessRelayShard& shard) noexcept {
        if (sockmap_active_) {
            shard.mod_fd(client_fd_, vl::kEvCloseOnly);
            shard.mod_fd(target_fd_, vl::kEvCloseOnly);
            return;
        }
        if (try_enter_sockmap(shard)) {
            return;
        }
        if (target_tx_pending_.size() >= kHighPendingBytes) {
            client_read_paused_ = true;
        } else if (target_tx_pending_.size() <= kLowPendingBytes) {
            client_read_paused_ = false;
        }
        if (client_tx_pending_.size() >= kHighPendingBytes) {
            target_read_paused_ = true;
        } else if (client_tx_pending_.size() <= kLowPendingBytes) {
            target_read_paused_ = false;
        }

        uint32_t cmask = 0;
        if (!client_eof_ && !splice_up_inflight_ && !client_read_paused_) {
            cmask |= vl::kEvRead;
        }
        if (!client_send_inflight_ && !client_tx_pending_.empty()) {
            cmask |= vl::kEvWrite;
        }
        shard.mod_fd(client_fd_, cmask);

        uint32_t tmask = 0;
        if (!target_eof_ && !splice_down_inflight_ && !target_read_paused_) {
            tmask |= vl::kEvRead;
        }
        if (!target_send_inflight_ && !target_tx_pending_.empty()) {
            tmask |= vl::kEvWrite;
        }
        shard.mod_fd(target_fd_, tmask);
    }

    void close_fds_only() noexcept {
        if (target_fd_ >= 0) {
            ::shutdown(target_fd_, SHUT_RDWR);
            ::close(target_fd_);
            target_fd_ = -1;
        }
        if (client_fd_ >= 0) {
            int cfd = client_fd_;
            client_fd_ = -1;
            if (on_client_close_) {
                auto cb = std::move(on_client_close_);
                cb(cfd);
            }
            ::shutdown(cfd, SHUT_RDWR);
            ::close(cfd);
        }
    }

    void teardown(vl::VlessRelayShard& shard) noexcept {
        if (closed) return;
        closed = true;
        exit_sockmap();
        for (size_t i = 0; i < client_pbuf_q_.size(); ++i) {
            shard.recycle_pbuf(client_pbuf_q_[i].bid);
        }
        client_pbuf_q_.clear();
        for (size_t i = 0; i < target_pbuf_q_.size(); ++i) {
            shard.recycle_pbuf(target_pbuf_q_[i].bid);
        }
        target_pbuf_q_.clear();
        if (client_fd_ >= 0) shard.del_fd(client_fd_);
        if (target_fd_ >= 0) shard.del_fd(target_fd_);
        close_fds_only();
        client_tx_pending_.release();
        target_tx_pending_.release();
        shard.detach_session(this);
    }

    struct QueuedPbufTx {
        uint16_t bid{vl::kNoPbufBid};
        uint8_t* ptr{nullptr};
        uint32_t len{0};
        bool needs_seal{false};
    };

    int client_fd_{-1};
    int target_fd_{-1};
    std::shared_ptr<reality::SessionEngine> engine_;
    std::shared_ptr<enc::SessionEngine> enc_engine_;
    std::unique_ptr<vision::VisionCodec> vision_;
    bool use_vision_{true};
    bool outer_read_direct_{false};
    bool outer_write_direct_{false};
    bool outer_read_xor_only_{false};
    bool outer_write_xor_only_{false};
    bool response_pending_{true};
    bool client_eof_{false};
    bool target_eof_{false};
    bool client_shut_wr_{false};
    bool target_shut_wr_{false};
    bool close_notify_queued_{false};
    bool client_send_inflight_{false};
    bool target_send_inflight_{false};
    bool client_read_paused_{false};
    bool target_read_paused_{false};
    bool splice_down_inflight_{false};
    bool splice_up_inflight_{false};
    bool sockmap_active_{false};
    bool sockmap_attempted_{false};
    int64_t sockmap_attached_ms_{0};
    uint8_t sockmap_stuck_ticks_{0};
    uint64_t sockmap_cookie_c_{0};
    uint64_t sockmap_cookie_t_{0};
    uint64_t sockmap_last_up_{0};
    uint64_t sockmap_last_dn_{0};
    SmallVec<QueuedPbufTx, 16> client_pbuf_q_;
    SmallVec<QueuedPbufTx, 16> target_pbuf_q_;
#ifdef __linux__
    bool splice_disabled_{false};
#endif

    ContiguousByteRing client_tx_pending_;
    ContiguousByteRing target_tx_pending_;
    size_t pending_initial_uplink_{0};

    TrafficCounters counters_;
    int64_t idle_timeout_ms_{300'000};
    int64_t last_activity_ms_{0};
    std::function<void(int)> on_client_close_;
};

}  // namespace kerlico::vless_detail
