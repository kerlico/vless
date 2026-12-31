#include "inbound.hpp"
#include "kerlico/core/fast_containers.hpp"
#include "kerlico/core/parallel_crypto.hpp"
#include "kerlico/core/socket_tune.hpp"

#include "reality.hpp"
#include "reality_engine.hpp"
#include "relay_reactor.hpp"
#include "sockmap.hpp"
#include "vision.hpp"
#include "vless_enc.hpp"
#include "xhttp_h2.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <fcntl.h>
#include <map>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <tuple>
#include <unistd.h>

namespace kerlico {

namespace vl = ::kerlico::vless;
namespace vision = ::kerlico::vless::vision;
namespace reality = ::kerlico::vless::reality;
namespace enc = ::kerlico::vless::enc;
namespace xhttp = ::kerlico::vless::xhttp;

namespace {

constexpr uint32_t kMaxTimeDiffSec = 60 * 60;  // REALITY default window (seconds)
constexpr int kInitialReadTimeoutMs = 5000;
constexpr int kInitialInterChunkTimeoutMs = 2000;
constexpr int kVlessHeaderTimeoutMs = 15000;
constexpr int kDialTimeoutMs = 10000;
constexpr int kProbeTimeoutMs = 3000;
constexpr int kFallbackIdleMs = 15000;
constexpr int kFallbackHalfCloseGraceMs = 5000;
constexpr size_t kMaxConcurrentFallbacks = 16;
constexpr size_t kMaxBufferedPackets = 30;
constexpr size_t kMaxPacketUpPostBytes = 1024 * 1024;              // 1 MiB single POST cap (413)
constexpr size_t kMaxPendingUnauthSessions = 256;
constexpr size_t kMaxPerSessionUnauthBytes = 2 * 1024 * 1024;      // 2 MiB per pre-auth session cap
constexpr size_t kMaxPerSessionBufferedBytes = 8 * 1024 * 1024;    // 8 MiB per-session reorder cap
constexpr size_t kMaxTotalUnauthBufferedBytes = 16 * 1024 * 1024;  // 16 MiB pre-auth cap
constexpr size_t kMaxMuxUdpLegs = 512;
constexpr size_t kMaxFullConeLegs = 2048;

int send_flags() {
#ifdef MSG_NOSIGNAL
    return MSG_NOSIGNAL;
#else
    return 0;
#endif
}

void configure_tcp_socket(int fd) {
    kerlico::tune_tcp_socket(fd);
}

std::string strip_brackets(const std::string& host) {
    if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
        return host.substr(1, host.size() - 2);
    }
    return host;
}

std::string ascii_lower(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

bool is_vision_flow_name(const std::string& flow) {
    return flow == "xtls-rprx-vision" || flow == "xtls-rprx-vision-udp443";
}

uint32_t unix_now() {
    return static_cast<uint32_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());
}

bool write_all_fd(int fd, const uint8_t* data, size_t length) {
    size_t done = 0;
    while (done < length) {
        ssize_t n = ::send(fd, data + done, length - done, send_flags());
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

bool write_all_fd_timeout(int fd, const uint8_t* data, size_t length,
                          int timeout_ms,
                          const std::atomic<bool>* stopping = nullptr) {
    if (length == 0) return true;
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(std::max(1, timeout_ms));
    size_t done = 0;
    while (done < length) {
        if (stopping && stopping->load(std::memory_order_relaxed)) return false;
        ssize_t n = ::send(fd, data + done, length - done, vl::vless_send_flags());
        if (n > 0) {
            done += static_cast<size_t>(n);
            continue;
        }
        if (n == 0) return false;
        if (errno == EINTR) continue;
        if (errno != EAGAIN && errno != EWOULDBLOCK) return false;

        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return false;
        const int rem_ms = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now)
                .count());
        pollfd pfd{fd, POLLOUT, 0};
        int pr = ::poll(&pfd, 1, std::max(1, std::min(rem_ms, 250)));
        if (pr < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (pr == 0 && std::chrono::steady_clock::now() >= deadline) {
            return false;
        }
    }
    return true;
}

int connect_with_timeout(int family, const sockaddr* addr, socklen_t addr_len,
                         int timeout_ms) {
    int fd = ::socket(family, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    configure_tcp_socket(fd);

    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        (void)::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }

    int rc = ::connect(fd, addr, addr_len);
    if (rc < 0 && errno != EINPROGRESS) {
        ::close(fd);
        return -1;
    }
    if (rc < 0) {
        for (;;) {
            pollfd pfd{fd, POLLOUT, 0};
            int pr = ::poll(&pfd, 1, timeout_ms);
            if (pr < 0) {
                if (errno == EINTR) continue;
                ::close(fd);
                return -1;
            }
            if (pr == 0) {
                ::close(fd);
                return -1;
            }
            int so_err = 0;
            socklen_t err_len = sizeof(so_err);
            if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &err_len) < 0 ||
                so_err != 0) {
                ::close(fd);
                return -1;
            }
            break;
        }
    }

    if (flags >= 0) {
        (void)::fcntl(fd, F_SETFL, flags);
    }
    return fd;
}

int dial_tcp_endpoint(const std::string& raw_host, uint16_t port,
                      const std::shared_ptr<DnsResolver>& resolver,
                      int timeout_ms = kDialTimeoutMs) {
    if (port == 0 || raw_host.empty()) return -1;
    std::string host = strip_brackets(raw_host);

    auto try_ip = [&](const std::string& ip) -> int {
        in_addr a4{};
        if (::inet_pton(AF_INET, ip.c_str(), &a4) == 1) {
            sockaddr_in sin{};
            sin.sin_family = AF_INET;
            sin.sin_port = htons(port);
            sin.sin_addr = a4;
            return connect_with_timeout(AF_INET, reinterpret_cast<const sockaddr*>(&sin),
                                        sizeof(sin), timeout_ms);
        }
        in6_addr a6{};
        if (::inet_pton(AF_INET6, ip.c_str(), &a6) == 1) {
            sockaddr_in6 sin6{};
            sin6.sin6_family = AF_INET6;
            sin6.sin6_port = htons(port);
            sin6.sin6_addr = a6;
            return connect_with_timeout(AF_INET6, reinterpret_cast<const sockaddr*>(&sin6),
                                        sizeof(sin6), timeout_ms);
        }
        return -1;
    };

    if (dns_wire::ip_literal_family(host) != 0) {
        return try_ip(host);
    }

    std::shared_ptr<DnsResolver> active = resolver ? resolver : std::make_shared<DnsResolver>();
    ResolvedAddresses resolved = active->resolve(host);
    for (const auto& ip : resolved.v4) {
        int fd = try_ip(ip);
        if (fd >= 0) return fd;
    }
    for (const auto& ip : resolved.v6) {
        int fd = try_ip(ip);
        if (fd >= 0) return fd;
    }
    return -1;
}

// ======================================= Contiguous Byte Queue =============

struct ContiguousByteBuffer {
    std::vector<uint8_t> buf;
    size_t pos{0};

    bool empty() const noexcept { return pos >= buf.size(); }
    size_t size() const noexcept { return buf.size() - pos; }
    const uint8_t* data() const noexcept { return buf.data() + pos; }

    void clear() noexcept {
        buf.clear();
        pos = 0;
    }

    void append(const uint8_t* src, size_t len) {
        if (len == 0 || src == nullptr) return;
        if (pos >= buf.size()) {
            buf.clear();
            pos = 0;
        } else if (pos >= 32768 && pos >= (buf.size() - pos)) {
            size_t rem = buf.size() - pos;
            std::memmove(buf.data(), buf.data() + pos, rem);
            buf.resize(rem);
            pos = 0;
        }
        size_t old = buf.size();
        buf.resize(old + len);
        std::memcpy(buf.data() + old, src, len);
    }

    void consume(size_t n) {
        pos += n;
        if (pos >= buf.size()) {
            buf.clear();
            pos = 0;
            if (buf.capacity() > 262144) {
                buf.shrink_to_fit();
            }
        } else if (pos >= 65536 && pos >= (buf.size() - pos)) {
            size_t rem = buf.size() - pos;
            std::memmove(buf.data(), buf.data() + pos, rem);
            buf.resize(rem);
            pos = 0;
        }
    }

    size_t pop(uint8_t* dst, size_t capacity) {
        size_t avail = size();
        if (avail == 0 || capacity == 0) return 0;
        size_t take = std::min(capacity, avail);
        std::memcpy(dst, buf.data() + pos, take);
        consume(take);
        return take;
    }
};

// ===================================== Threadless TCP/Vision Reactor Pair ==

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
            // Framed TLS 1.3 uplink (`client_fd_`) reads 128 KiB directly into
            // `engine_->client_wire_buf()`, decrypts in-place, and scatter-writes
            // (`::writev`) directly out of `wbuf` (0 memcpy — avoids modular
            // 16406B record phase drift across fixed-size PBUF_RING slots!).
            // Unframed plaintext downlink (`target_fd_`) uses L2-hot 512 KiB
            // PBUF_RING (`16384B`) multishot `IORING_OP_RECV` + in-place TLS
            // 1.3 seal + wave-coalesced non-blocking sendmsg.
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
                // Belt-and-suspenders guard against pre-queued bytes stuck in
                // sk_receive_queue on an idle ping-pong stream after attach.
                // Require >= 1s idle tick with zero SOCKHASH progress AND
                // FIONREAD/POLLIN > 0 so we never race an active redirect.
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
                                  bool needs_seal = false) noexcept {
        if (client_tx_pending_.empty() &&
            client_pbuf_q_.size() < vl::VlessRelayShard::kMaxSendOpIovs) {
            client_pbuf_q_.push_back(QueuedPbufTx{bid, ptr, len, needs_seal});
            if (!client_send_inflight_) {
                if (client_pbuf_q_.size() >= vl::VlessRelayShard::kMaxSendOpIovs) {
                    kick_client_tx(shard);
                } else if (client_pbuf_q_.size() == 1) {
                    // First entry of this CQE wave: flush at wave end so 8..16
                    // PBUF chunks seal in parallel and coalesce into ONE sendmsg.
                    shard.schedule_tick_flush(this, &on_tick_flush_trampoline);
                }
            }
            return false;  // bid held in wave queue
        }
        if (needs_seal) {
            if (enc_engine_) {
                auto* writer = enc_engine_->app_writer();
                if (!writer) {
                    teardown(shard);
                    return true;
                }
                const size_t w = writer->seal_inplace(ptr - 5, len);
                if (w == 0) {
                    teardown(shard);
                    return true;
                }
                enc_tx_xor(ptr - 5, w);
                client_tx_pending_.append(ptr - 5, w);
            } else {
                auto* writer = engine_ ? engine_->app_writer() : nullptr;
                if (!writer) {
                    teardown(shard);
                    return true;
                }
                const size_t w =
                    writer->seal_inplace(ptr - 5, kRecordApplicationData, len, 0);
                if (w == 0) {
                    teardown(shard);
                    return true;
                }
                client_tx_pending_.append(ptr - 5, w);
            }
        } else {
            client_tx_pending_.append(ptr, len);
        }
        // A previous write hit EAGAIN. Let POLLOUT drain the ring instead of
        // retrying the same blocked socket on every remaining CQE.
        return true;  // copied to pending ring, recycle bid now
    }

    bool enqueue_target_pbuf_send(vl::VlessRelayShard& shard, uint16_t bid,
                                  uint8_t* ptr, uint32_t len) noexcept {
        if (target_tx_pending_.empty() &&
            target_pbuf_q_.size() < vl::VlessRelayShard::kMaxSendOpIovs) {
            target_pbuf_q_.push_back(QueuedPbufTx{bid, ptr, len, false});
            if (!target_send_inflight_) {
                if (target_pbuf_q_.size() >= vl::VlessRelayShard::kMaxSendOpIovs) {
                    kick_target_tx(shard);
                } else {
                    shard.schedule_tick_flush(this, &on_tick_flush_trampoline);
                }
            }
            return false;
        }
        target_tx_pending_.append(ptr, len);
        kick_target_tx(shard);
        return true;
    }

    void kick_client_tx(vl::VlessRelayShard& shard) noexcept {
        if (closed || client_send_inflight_) return;
        if (!client_pbuf_q_.empty()) {
            const size_t cnt = client_pbuf_q_.size();
            struct iovec iovs[vl::VlessRelayShard::kMaxSendOpIovs];
            uint16_t bids[vl::VlessRelayShard::kMaxSendOpIovs];
            size_t seal_indices[vl::VlessRelayShard::kMaxSendOpIovs];
            size_t seal_cnt = 0;
            for (size_t i = 0; i < cnt; ++i) {
                bids[i] = client_pbuf_q_[i].bid;
                if (client_pbuf_q_[i].needs_seal) {
                    seal_indices[seal_cnt++] = i;
                } else {
                    iovs[i].iov_base = client_pbuf_q_[i].ptr;
                    iovs[i].iov_len = client_pbuf_q_[i].len;
                }
            }

            bool seal_ok = true;
            if (seal_cnt > 0) {
                if (enc_engine_) {
                    auto* writer = enc_engine_->app_writer();
                    if (!writer) {
                        seal_ok = false;
                    } else if (writer->can_parallel_claim(seal_cnt)) {
                        const uint64_t base_seq =
                            writer->claim_sequences(seal_cnt);
                        std::atomic<bool> ok_flag{true};
                        ParallelCryptoPool::instance().try_parallel_for(
                            seal_cnt, kParallelBatchMinRecords,
                            [&](size_t b, size_t e) noexcept {
                                for (size_t s = b; s < e; ++s) {
                                    const size_t qidx = seal_indices[s];
                                    uint8_t* rec_ptr = client_pbuf_q_[qidx].ptr - 5;
                                    const size_t plen = client_pbuf_q_[qidx].len;
                                    const size_t w = writer->seal_inplace_at_seq(
                                        base_seq + s, rec_ptr, plen);
                                    if (w == 0) {
                                        ok_flag.store(false,
                                                      std::memory_order_relaxed);
                                    } else {
                                        iovs[qidx].iov_base = rec_ptr;
                                        iovs[qidx].iov_len = w;
                                    }
                                }
                            });
                        seal_ok = ok_flag.load(std::memory_order_relaxed);
                        if (seal_ok && is_enc_random()) {
                            for (size_t s = 0; s < seal_cnt; ++s) {
                                const size_t qidx = seal_indices[s];
                                enc_tx_xor(static_cast<uint8_t*>(iovs[qidx].iov_base),
                                           iovs[qidx].iov_len);
                            }
                        }
                    } else {
                        for (size_t s = 0; s < seal_cnt; ++s) {
                            const size_t qidx = seal_indices[s];
                            uint8_t* rec_ptr = client_pbuf_q_[qidx].ptr - 5;
                            const size_t plen = client_pbuf_q_[qidx].len;
                            const size_t w = writer->seal_inplace(rec_ptr, plen);
                            if (w == 0) {
                                seal_ok = false;
                                break;
                            }
                            enc_tx_xor(rec_ptr, w);
                            iovs[qidx].iov_base = rec_ptr;
                            iovs[qidx].iov_len = w;
                        }
                    }
                } else {
                    auto* writer = engine_ ? engine_->app_writer() : nullptr;
                    if (!writer) {
                        seal_ok = false;
                    } else {
                        const uint64_t base_seq =
                            writer->claim_write_sequences(seal_cnt);
                        std::atomic<bool> ok_flag{true};
                        ParallelCryptoPool::instance().try_parallel_for(
                            seal_cnt, kParallelBatchMinRecords,
                            [&](size_t b, size_t e) noexcept {
                                for (size_t s = b; s < e; ++s) {
                                    const size_t qidx = seal_indices[s];
                                    uint8_t* rec_ptr = client_pbuf_q_[qidx].ptr - 5;
                                    const size_t plen = client_pbuf_q_[qidx].len;
                                    const size_t w = writer->seal_inplace_at_seq(
                                        base_seq + s, rec_ptr,
                                        kRecordApplicationData, plen, 0);
                                    if (w == 0) {
                                        ok_flag.store(false,
                                                      std::memory_order_relaxed);
                                    } else {
                                        iovs[qidx].iov_base = rec_ptr;
                                        iovs[qidx].iov_len = w;
                                    }
                                }
                            });
                        seal_ok = ok_flag.load(std::memory_order_relaxed);
                    }
                }
            }
            client_pbuf_q_.clear();
            if (!seal_ok) {
                for (size_t i = 0; i < cnt; ++i) shard.recycle_pbuf(bids[i]);
                teardown(shard);
                return;
            }
            const bool ok = sendmsg_iov_or_buffer(
                client_fd_, client_tx_pending_, iovs, cnt);
            for (size_t i = 0; i < cnt; ++i) {
                shard.recycle_pbuf(bids[i]);
            }
            if (!ok) teardown(shard);
            return;
        }
        if (!client_tx_pending_.empty()) {
            if (!flush_ring(client_fd_, client_tx_pending_)) {
                teardown(shard);
                return;
            }
        }
    }

    void kick_target_tx(vl::VlessRelayShard& shard) noexcept {
        if (closed || target_send_inflight_) return;
        if (!target_pbuf_q_.empty()) {
            const size_t cnt = target_pbuf_q_.size();
            struct iovec iovs[vl::VlessRelayShard::kMaxSendOpIovs];
            uint16_t bids[vl::VlessRelayShard::kMaxSendOpIovs];
            for (size_t i = 0; i < cnt; ++i) {
                iovs[i].iov_base = const_cast<uint8_t*>(target_pbuf_q_[i].ptr);
                iovs[i].iov_len = target_pbuf_q_[i].len;
                bids[i] = target_pbuf_q_[i].bid;
            }
            target_pbuf_q_.clear();
            const bool ok = sendmsg_iov_or_buffer(
                target_fd_, target_tx_pending_, iovs, cnt);
            for (size_t i = 0; i < cnt; ++i) {
                shard.recycle_pbuf(bids[i]);
            }
            if (!ok) {
                teardown(shard);
                return;
            }
        }
        if (!target_tx_pending_.empty()) {
            if (!flush_ring(target_fd_, target_tx_pending_)) {
                teardown(shard);
                return;
            }
        }
    }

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
            client_shut_wr_ = true;
            ::shutdown(client_fd_, SHUT_WR);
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
                                size_t& out_written) noexcept {
        out_written = 0;
        if (enc_engine_) {
            auto* writer = enc_engine_->app_writer();
            if (!writer) return false;
            auto& scratch = enc_engine_->write_scratch();
            const size_t total_plain = prefix_len + length;
            if (total_plain == 0) {
                if (enc_engine_->has_pre_write()) {
                    scratch.ensure_capacity(16);
                    std::memcpy(scratch.data(), enc_engine_->pre_write().data(), 16);
                    enc_engine_->clear_pre_write();
                    enc_tx_xor(scratch.data(), 16);
                    out_written = 16;
                }
                return true;
            }
            const size_t num_recs =
                (total_plain + enc::kMaxPlaintextLen - 1) / enc::kMaxPlaintextLen;
            const size_t pre_len = enc_engine_->has_pre_write() ? 16 : 0;
            const size_t needed =
                pre_len + total_plain + num_recs * enc::kRecordOverhead;
            scratch.ensure_capacity(needed);
            uint8_t* dst = scratch.data();
            size_t written = 0;
            if (pre_len > 0) {
                std::memcpy(dst, enc_engine_->pre_write().data(), 16);
                enc_engine_->clear_pre_write();
                written = 16;
            }
            if (num_recs >= kParallelBatchMinRecords &&
                prefix_len <= enc::kMaxPlaintextLen &&
                writer->can_parallel_claim(num_recs)) {
                constexpr size_t kFullRecWire =
                    enc::kMaxPlaintextLen + enc::kRecordOverhead;
                const uint64_t base_seq = writer->claim_sequences(num_recs);
                std::atomic<bool> all_ok{true};
                ParallelCryptoPool::instance().try_parallel_for(
                    num_recs, kParallelBatchMinRecords,
                    [&](size_t b, size_t e) noexcept {
                        for (size_t r = b; r < e; ++r) {
                            const size_t logical_off = r * enc::kMaxPlaintextLen;
                            const size_t rec_plain = std::min<size_t>(
                                enc::kMaxPlaintextLen, total_plain - logical_off);
                            uint8_t* out_rec = dst + written + r * kFullRecWire;
                            size_t n = 0;
                            if (r == 0 && prefix_len > 0) {
                                if (rec_plain > prefix_len) {
                                    n = writer->seal_two_into_at_seq(
                                        base_seq, out_rec, prefix, prefix_len,
                                        payload, rec_plain - prefix_len);
                                } else {
                                    n = writer->seal_into_at_seq(
                                        base_seq, out_rec, prefix, rec_plain);
                                }
                            } else {
                                n = writer->seal_into_at_seq(
                                    base_seq + r, out_rec,
                                    payload + (logical_off - prefix_len),
                                    rec_plain);
                            }
                            if (n == 0) {
                                all_ok.store(false, std::memory_order_relaxed);
                            }
                        }
                    });
                if (!all_ok.load(std::memory_order_relaxed)) return false;
                written = needed;
            } else {
                size_t p1_off = 0, p2_off = 0;
                while (p1_off < prefix_len || p2_off < length) {
                    const size_t take1 =
                        std::min<size_t>(enc::kMaxPlaintextLen, prefix_len - p1_off);
                    const size_t take2 =
                        std::min<size_t>(enc::kMaxPlaintextLen - take1, length - p2_off);
                    size_t n = 0;
                    if (take1 > 0 && take2 > 0) {
                        n = writer->seal_two_into(dst + written, prefix + p1_off,
                                                  take1, payload + p2_off, take2);
                    } else if (take1 > 0) {
                        n = writer->seal_into(dst + written, prefix + p1_off, take1);
                    } else {
                        n = writer->seal_into(dst + written, payload + p2_off, take2);
                    }
                    if (n == 0) return false;
                    written += n;
                    p1_off += take1;
                    p2_off += take2;
                }
            }
            enc_tx_xor(dst, written);
            out_written = written;
            return true;
        }
        auto* writer = engine_->app_writer();
        if (!writer) return false;
        auto& scratch = engine_->write_scratch();
        const size_t total_plain = prefix_len + length;
        const size_t num_recs = std::max<size_t>(1, (total_plain + 16383) / 16384);
        const size_t needed =
            total_plain + num_recs * vl::tls13::RecordCipher::kRecordOverhead;
        scratch.ensure_capacity(needed);
        uint8_t* dst = scratch.data();

        if (total_plain == 0) {
            out_written =
                writer->seal_into(dst, kRecordApplicationData, nullptr, 0, 0);
            return out_written > 0;
        }

        if (num_recs >= kParallelBatchMinRecords && prefix_len <= 16384) {
            constexpr size_t kFullRecWire =
                16384 + vl::tls13::RecordCipher::kRecordOverhead;
            const uint64_t base_seq = writer->claim_write_sequences(num_recs);
            std::atomic<bool> all_ok{true};
            ParallelCryptoPool::instance().try_parallel_for(
                num_recs, kParallelBatchMinRecords,
                [&](size_t b, size_t e) noexcept {
                    for (size_t r = b; r < e; ++r) {
                        const size_t logical_off = r * 16384;
                        const size_t rec_plain =
                            std::min<size_t>(16384, total_plain - logical_off);
                        uint8_t* out_rec = dst + r * kFullRecWire;
                        size_t n = 0;
                        if (r == 0 && prefix_len > 0) {
                            if (rec_plain > prefix_len) {
                                n = writer->seal_two_into_at_seq(
                                    base_seq, out_rec, kRecordApplicationData,
                                    prefix, prefix_len, payload,
                                    rec_plain - prefix_len);
                            } else {
                                n = writer->seal_into_at_seq(
                                    base_seq, out_rec, kRecordApplicationData,
                                    prefix, rec_plain, 0);
                            }
                        } else {
                            n = writer->seal_into_at_seq(
                                base_seq + r, out_rec, kRecordApplicationData,
                                payload + (logical_off - prefix_len),
                                rec_plain, 0);
                        }
                        if (n == 0) {
                            all_ok.store(false, std::memory_order_relaxed);
                        }
                    }
                });
            if (!all_ok.load(std::memory_order_relaxed)) return false;
            out_written = needed;
            return true;
        }

        size_t written = 0;
        size_t p1_off = 0;
        size_t p2_off = 0;
        while (p1_off < prefix_len || p2_off < length) {
            const size_t take1 = std::min<size_t>(16384, prefix_len - p1_off);
            const size_t take2 = std::min<size_t>(16384 - take1, length - p2_off);
            size_t n = 0;
            if (take1 > 0 && take2 > 0) {
                n = writer->seal_two_into(dst + written, kRecordApplicationData,
                                          prefix + p1_off, take1,
                                          payload + p2_off, take2);
            } else if (take1 > 0) {
                n = writer->seal_into(dst + written, kRecordApplicationData,
                                      prefix + p1_off, take1, 0);
            } else {
                n = writer->seal_into(dst + written, kRecordApplicationData,
                                      payload + p2_off, take2, 0);
            }
            if (n == 0) return false;
            written += n;
            p1_off += take1;
            p2_off += take2;
        }
        out_written = written;
        return true;
    }

    bool seal_prefix_to_client_proactor(vl::VlessRelayShard& shard,
                                        const uint8_t* prefix, size_t prefix_len,
                                        const uint8_t* payload,
                                        size_t length) noexcept {
        if (!client_pbuf_q_.empty()) {
            kick_client_tx(shard);
            if (closed) return false;
        }
        size_t written = 0;
        if (!seal_prefix_to_scratch(prefix, prefix_len, payload, length, written)) {
            return false;
        }
        client_tx_pending_.append(write_scratch_ref().data(), written);
        kick_client_tx(shard);
        return !closed;
    }

    void pump_uplink_wire_buf_proactor(vl::VlessRelayShard& shard,
                                       int64_t now_ms) noexcept {
        if (enc_engine_) {
            auto* reader = enc_engine_->app_reader();
            if (!reader || enc_engine_->peer_closed()) {
                client_eof_ = true;
                return;
            }
            auto& wbuf = enc_engine_->client_wire_buf();
            size_t& head = enc_engine_->client_wire_head();
            size_t& tail = enc_engine_->client_wire_tail();
            if (!use_vision_ || !vision_ || vision_->unpad_finished()) {
                while (head < tail && !closed && !client_eof_) {
                    const size_t avail = tail - head;
                    if (avail < 5) break;
                    uint8_t* rec = wbuf.data() + head;
                    size_t rlen = 0;
                    if (!enc::decode_header_checked(rec, rlen)) {
                        teardown(shard);
                        return;
                    }
                    if (avail < 5 + rlen) break;
                    head += 5 + rlen;
                    size_t plen = 0;
                    if (!reader->open_inplace(rec, 5 + rlen, plen)) {
                        teardown(shard);
                        return;
                    }
                    if (plen > 0) {
                        add_uplink(plen);
                        target_tx_pending_.append(rec + 5, plen);
                    }
                }
                if (head >= tail) {
                    head = 0;
                    tail = 0;
                }
                if (!closed && !target_tx_pending_.empty()) kick_target_tx(shard);
                return;
            }
            while (head < tail && !closed && !client_eof_ && vision_ &&
                   !vision_->unpad_finished()) {
                const size_t avail = tail - head;
                if (avail < 5) break;
                uint8_t* rec = wbuf.data() + head;
                size_t rlen = 0;
                if (!enc::decode_header_checked(rec, rlen)) {
                    teardown(shard);
                    return;
                }
                if (avail < 5 + rlen) break;
                head += 5 + rlen;
                size_t plen = 0;
                if (!reader->open_inplace(rec, 5 + rlen, plen)) {
                    teardown(shard);
                    return;
                }
                if (plen == 0) continue;
                bool switch_read = false;
                vision_->push_wire(rec + 5, plen, switch_read);
                uint8_t* scratch = shard.scratch_buf();
                while (vision_->has_plain()) {
                    size_t n = vision_->pop_plain(scratch, 65536);
                    if (n == 0) break;
                    add_uplink(n);
                    target_tx_pending_.append(scratch, n);
                }
                if (switch_read) {
                    const bool xor_only = is_enc_random();
                    if (xor_only) outer_read_xor_only_ = true;
                    else outer_read_direct_ = true;
                    if (head < tail) {
                        const size_t rem_raw = tail - head;
                        add_uplink(rem_raw);
                        target_tx_pending_.append(wbuf.data() + head, rem_raw);
                    }
                    head = 0;
                    tail = 0;
                    wbuf.release();
                    if (!xor_only) {
                        shard.set_proactor_recv_mode(client_fd_,
                                                     /*enable_proactor=*/false,
                                                     /*want_recv=*/true);
                    }
                    break;
                }
            }
            maybe_retire_vision_buffers();
            if (!closed && head < tail && !outer_read_direct_ &&
                !outer_read_xor_only_ && (!vision_ || vision_->unpad_finished())) {
                pump_uplink_wire_buf_proactor(shard, now_ms);
                return;
            }
            if (head >= tail) {
                head = 0;
                tail = 0;
            }
            if (!closed && !target_tx_pending_.empty()) kick_target_tx(shard);
            return;
        }
        auto* reader = engine_->app_reader();
        if (!reader || engine_->peer_closed()) {
            client_eof_ = true;
            return;
        }
        auto& wbuf = engine_->client_wire_buf();
        size_t& head = engine_->client_wire_head();
        size_t& tail = engine_->client_wire_tail();

        if (!use_vision_ || !vision_ || vision_->unpad_finished()) {
            while (head < tail && !closed && !client_eof_) {
                const size_t avail = tail - head;
                if (avail < 5) break;
                uint8_t* rec = wbuf.data() + head;
                if (rec[0] != kRecordApplicationData || rec[1] != 0x03 ||
                    rec[2] != 0x03) {
                    teardown(shard);
                    return;
                }
                const size_t rlen = (size_t(rec[3]) << 8) | rec[4];
                if (rlen == 0 || rlen > 16640) {
                    teardown(shard);
                    return;
                }
                if (avail < 5 + rlen) break;
                head += 5 + rlen;
                uint8_t ct = 0;
                size_t plen = 0;
                if (!reader->open_inplace(rec, 5 + rlen, ct, plen)) {
                    teardown(shard);
                    return;
                }
                if (ct == kRecordApplicationData) [[likely]] {
                    if (plen == 0) {
                        if (++engine_->useless_records() > kMaxUselessRecords) {
                            teardown(shard);
                            return;
                        }
                        continue;
                    }
                    engine_->useless_records() = 0;
                    add_uplink(plen);
                    target_tx_pending_.append(rec + 5, plen);
                    continue;
                }
                if (ct == kRecordAlert) {
                    engine_->set_peer_closed(true);
                    client_eof_ = true;
                    break;
                }
                if (ct == kRecordHandshake && plen > 0 &&
                    rec[5] == kHsNewSessionTicket) {
                    continue;
                }
                teardown(shard);
                return;
            }
            if (head >= tail) {
                head = 0;
                tail = 0;
            }
            if (!closed && !target_tx_pending_.empty()) {
                kick_target_tx(shard);
            }
            return;
        }

        // Vision unpadding mode on wire buffer.
        while (head < tail && !closed && !client_eof_ && vision_ &&
               !vision_->unpad_finished()) {
            const size_t avail = tail - head;
            if (avail < 5) break;
            uint8_t* rec = wbuf.data() + head;
            if (rec[0] != kRecordApplicationData || rec[1] != 0x03 ||
                rec[2] != 0x03) {
                teardown(shard);
                return;
            }
            const size_t rlen = (size_t(rec[3]) << 8) | rec[4];
            if (rlen == 0 || rlen > 16640) {
                teardown(shard);
                return;
            }
            if (avail < 5 + rlen) break;
            head += 5 + rlen;
            uint8_t ct = 0;
            size_t plen = 0;
            if (!reader->open_inplace(rec, 5 + rlen, ct, plen)) {
                teardown(shard);
                return;
            }
            if (ct == kRecordAlert) {
                engine_->set_peer_closed(true);
                client_eof_ = true;
                break;
            }
            if (ct == kRecordHandshake && plen > 0 &&
                rec[5] == kHsNewSessionTicket) {
                continue;
            }
            if (ct != kRecordApplicationData) {
                teardown(shard);
                return;
            }
            if (plen == 0) {
                if (++engine_->useless_records() > kMaxUselessRecords) {
                    teardown(shard);
                    return;
                }
                continue;
            }
            engine_->useless_records() = 0;
            bool switch_read = false;
            vision_->push_wire(rec + 5, plen, switch_read);
            uint8_t* scratch = shard.scratch_buf();
            while (vision_->has_plain()) {
                size_t n = vision_->pop_plain(scratch, 65536);
                if (n == 0) break;
                add_uplink(n);
                target_tx_pending_.append(scratch, n);
            }
            if (switch_read) {
                outer_read_direct_ = true;
                if (head < tail) {
                    const size_t rem_raw = tail - head;
                    add_uplink(rem_raw);
                    target_tx_pending_.append(wbuf.data() + head, rem_raw);
                }
                head = 0;
                tail = 0;
                wbuf.release();
                shard.set_proactor_recv_mode(client_fd_, /*enable_proactor=*/false,
                                             /*want_recv=*/true);
                break;
            }
        }
        maybe_retire_vision_buffers();
        if (!closed && head < tail && !outer_read_direct_ &&
            (!vision_ || vision_->unpad_finished())) {
            pump_uplink_wire_buf_proactor(shard, now_ms);
            return;
        }
        if (head >= tail) {
            head = 0;
            tail = 0;
        }
        if (!closed && !target_tx_pending_.empty()) {
            kick_target_tx(shard);
        }
        (void)now_ms;
    }

    bool on_proactor_recv(int fd, uint8_t* buf_data, int32_t res, uint16_t bid,
                          int64_t now_ms, vl::VlessRelayShard& shard) noexcept {
        if (closed) return true;
        if (fd == target_fd_) {
            if (res == 0) {
                target_eof_ = true;
                maybe_finish_or_update(shard);
                return true;
            }
            if (res < 0) {
                teardown(shard);
                return true;
            }
            const size_t got = static_cast<size_t>(res);
            last_activity_ms_ = now_ms;
            add_downlink(got);

            if (outer_write_direct_) {
                bool recy = enqueue_client_pbuf_send(shard, bid, buf_data,
                                                     static_cast<uint32_t>(got));
                maybe_finish_or_update(shard);
                return recy;
            }
            if (outer_write_xor_only_) {
                enc_tx_xor(buf_data, got);
                bool recy = enqueue_client_pbuf_send(shard, bid, buf_data,
                                                     static_cast<uint32_t>(got));
                maybe_finish_or_update(shard);
                return recy;
            }

            if (!use_vision_ || !vision_ || !vision_->writer_is_padding()) {
                if (enc_engine_) {
                    auto* writer = enc_engine_->app_writer();
                    if (!writer) {
                        teardown(shard);
                        return true;
                    }
                    if (!response_pending_ && !enc_engine_->has_pre_write()) {
                        if (got <= 16384) {
                            bool recy = enqueue_client_pbuf_send(
                                shard, bid, buf_data, static_cast<uint32_t>(got),
                                /*needs_seal=*/true);
                            maybe_finish_or_update(shard);
                            return recy;
                        }
                        if (!client_pbuf_q_.empty()) {
                            kick_client_tx(shard);
                            if (closed) return true;
                        }
                        uint8_t tail_plain[64];
                        const size_t tail_len = got - 16384;
                        std::memcpy(tail_plain, buf_data + 16384, tail_len);
                        const size_t w1 = writer->seal_inplace(buf_data - 5, 16384);
                        if (w1 == 0) {
                            teardown(shard);
                            return true;
                        }
                        enc_tx_xor(buf_data - 5, w1);
                        bool recy = enqueue_client_pbuf_send(
                            shard, bid, buf_data - 5, static_cast<uint32_t>(w1),
                            /*needs_seal=*/false);
                        if (!closed && !seal_prefix_to_client_proactor(
                                           shard, nullptr, 0, tail_plain, tail_len)) {
                            teardown(shard);
                            return recy;
                        }
                        maybe_finish_or_update(shard);
                        return recy;
                    }
                    if (!client_pbuf_q_.empty()) {
                        kick_client_tx(shard);
                        if (closed) return true;
                    }
                    const uint8_t kResp[2] = {vl::kVersion, 0};
                    const bool need_resp = response_pending_;
                    response_pending_ = false;
                    if (!seal_prefix_to_client_proactor(
                            shard, need_resp ? kResp : nullptr,
                            need_resp ? 2 : 0, buf_data, got)) {
                        teardown(shard);
                        return true;
                    }
                    maybe_finish_or_update(shard);
                    return true;
                }
                auto* writer = engine_->app_writer();
                if (!writer) {
                    teardown(shard);
                    return true;
                }
                if (!response_pending_) {
                    // 100% zero-copy in-place TLS 1.3 wave seal inside PBUF_RING!
                    if (got <= 16384) {
                        bool recy = enqueue_client_pbuf_send(
                            shard, bid, buf_data, static_cast<uint32_t>(got),
                            /*needs_seal=*/true);
                        maybe_finish_or_update(shard);
                        return recy;
                    }
                    if (!client_pbuf_q_.empty()) {
                        kick_client_tx(shard);
                        if (closed) return true;
                    }
                    // Rare 16385..16448B read: save <= 64B tail first so
                    // seal_inplace's 17B tag doesn't clobber buf_data[16384..got).
                    uint8_t tail_plain[64];
                    const size_t tail_len = got - 16384;
                    std::memcpy(tail_plain, buf_data + 16384, tail_len);
                    const size_t w1 = writer->seal_inplace(
                        buf_data - 5, kRecordApplicationData, 16384, 0);
                    if (w1 == 0) {
                        teardown(shard);
                        return true;
                    }
                    bool recy = enqueue_client_pbuf_send(
                        shard, bid, buf_data - 5, static_cast<uint32_t>(w1),
                        /*needs_seal=*/false);
                    if (!closed && !seal_prefix_to_client_proactor(
                                       shard, nullptr, 0, tail_plain, tail_len)) {
                        teardown(shard);
                        return recy;
                    }
                    maybe_finish_or_update(shard);
                    return recy;
                }
                if (!client_pbuf_q_.empty()) {
                    kick_client_tx(shard);
                    if (closed) return true;
                }
                if (got <= 16382) {
                    buf_data[-2] = vl::kVersion;
                    buf_data[-1] = 0;
                    response_pending_ = false;
                    const size_t w = writer->seal_inplace(
                        buf_data - 7, kRecordApplicationData, got + 2, 0);
                    if (w == 0) {
                        teardown(shard);
                        return true;
                    }
                    bool recy = enqueue_client_pbuf_send(
                        shard, bid, buf_data - 7, static_cast<uint32_t>(w),
                        /*needs_seal=*/false);
                    maybe_finish_or_update(shard);
                    return recy;
                }
                const uint8_t kResp[2] = {vl::kVersion, 0};
                response_pending_ = false;
                if (!seal_prefix_to_client_proactor(shard, kResp, 2, buf_data, got)) {
                    teardown(shard);
                    return true;
                }
                maybe_finish_or_update(shard);
                return true;
            }

            // Initial Vision padding write (zero per-write vector allocation).
            bool switch_write = false;
            const uint8_t kResp[2] = {vl::kVersion, 0};
            const bool need_resp = response_pending_;
            response_pending_ = false;
            auto& vscratch = shard.vision_scratch();
            size_t framed_len = 0;
            const uint8_t* tail_ptr = nullptr;
            size_t tail_len = 0;
            vision_->seal_write_into(buf_data, got, vscratch, framed_len,
                                     tail_ptr, tail_len, switch_write,
                                     need_resp ? kResp : nullptr,
                                     need_resp ? 2 : 0);
            if (!seal_prefix_to_client_proactor(shard, nullptr, 0,
                                                vscratch.data(), framed_len)) {
                teardown(shard);
                return true;
            }
            if (switch_write) {
                if (is_enc_random()) {
                    outer_write_xor_only_ = true;
                    if (tail_len > 0) {
                        auto& wscr = write_scratch_ref();
                        wscr.ensure_capacity(tail_len);
                        std::memcpy(wscr.data(), tail_ptr, tail_len);
                        enc_tx_xor(wscr.data(), tail_len);
                        client_tx_pending_.append(wscr.data(), tail_len);
                        kick_client_tx(shard);
                    }
                } else {
                    outer_write_direct_ = true;
                    if (tail_len > 0) {
                        client_tx_pending_.append(tail_ptr, tail_len);
                        kick_client_tx(shard);
                    }
                    shard.set_proactor_recv_mode(target_fd_,
                                                 /*enable_proactor=*/false,
                                                 /*want_recv=*/true);
                }
            }
            maybe_retire_vision_buffers();
            maybe_finish_or_update(shard);
            return true;
        }

        if (fd == client_fd_) {
            if (res == 0) {
                client_eof_ = true;
                maybe_finish_or_update(shard);
                return true;
            }
            if (res < 0) {
                teardown(shard);
                return true;
            }
            const size_t got = static_cast<size_t>(res);
            last_activity_ms_ = now_ms;

            if (outer_read_direct_) {
                add_uplink(got);
                bool recy = enqueue_target_pbuf_send(shard, bid, buf_data,
                                                     static_cast<uint32_t>(got));
                maybe_finish_or_update(shard);
                return recy;
            }
            if (outer_read_xor_only_) {
                enc_rx_xor(buf_data, got);
                add_uplink(got);
                bool recy = enqueue_target_pbuf_send(shard, bid, buf_data,
                                                     static_cast<uint32_t>(got));
                maybe_finish_or_update(shard);
                return recy;
            }

            if (enc_engine_) {
                enc_rx_xor(buf_data, got);
                auto* reader = enc_engine_->app_reader();
                if (!reader || enc_engine_->peer_closed()) {
                    client_eof_ = true;
                    maybe_finish_or_update(shard);
                    return true;
                }
                auto& wbuf = enc_engine_->client_wire_buf();
                size_t& head = enc_engine_->client_wire_head();
                size_t& tail = enc_engine_->client_wire_tail();
                size_t rlen = 0;
                if ((!use_vision_ || !vision_ || vision_->unpad_finished()) &&
                    head == tail && got >= 5 &&
                    enc::decode_header_checked(buf_data, rlen) &&
                    5 + rlen <= got) {
                    const size_t rec_total = 5 + rlen;
                    const size_t leftover = got - rec_total;
                    if (leftover > 0) {
                        if (wbuf.capacity() < std::max<size_t>(32768, leftover)) {
                            wbuf.ensure_capacity(std::max<size_t>(32768, leftover));
                        }
                        std::memcpy(wbuf.data(), buf_data + rec_total, leftover);
                        head = 0;
                        tail = leftover;
                    }
                    size_t plen = 0;
                    if (!reader->open_inplace(buf_data, rec_total, plen)) {
                        teardown(shard);
                        return true;
                    }
                    bool recy = true;
                    if (plen > 0) {
                        add_uplink(plen);
                        recy = enqueue_target_pbuf_send(
                            shard, bid, buf_data + 5, static_cast<uint32_t>(plen));
                    }
                    if (!closed && head < tail) {
                        pump_uplink_wire_buf_proactor(shard, now_ms);
                    }
                    maybe_finish_or_update(shard);
                    return recy;
                }
                if (head >= tail) {
                    head = 0;
                    tail = 0;
                } else if (head > 0 && wbuf.capacity() - tail < got) {
                    const size_t avail = tail - head;
                    std::memmove(wbuf.data(), wbuf.data() + head, avail);
                    head = 0;
                    tail = avail;
                }
                if (wbuf.capacity() < tail + got) {
                    wbuf.ensure_capacity(std::max<size_t>(128 * 1024, tail + got), tail);
                }
                std::memcpy(wbuf.data() + tail, buf_data, got);
                tail += got;
                pump_uplink_wire_buf_proactor(shard, now_ms);
                maybe_finish_or_update(shard);
                return true;
            }

            auto* reader = engine_->app_reader();
            if (!reader || engine_->peer_closed()) {
                client_eof_ = true;
                maybe_finish_or_update(shard);
                return true;
            }

            auto& wbuf = engine_->client_wire_buf();
            size_t& head = engine_->client_wire_head();
            size_t& tail = engine_->client_wire_tail();

            // Zero-copy fast path: peel a complete leading TLS 1.3 record
            // directly in-place inside PBUF_RING (copying ONLY any tiny
            // leftover next-record prefix into wbuf — zero 16 KiB memcpy!).
            if ((!use_vision_ || !vision_ || vision_->unpad_finished()) && head == tail &&
                got >= 5 && buf_data[0] == kRecordApplicationData &&
                buf_data[1] == 0x03 && buf_data[2] == 0x03) {
                const size_t rlen = (size_t(buf_data[3]) << 8) | buf_data[4];
                if (rlen > 0 && rlen <= 16640 && 5 + rlen <= got) {
                    const size_t rec_total = 5 + rlen;
                    const size_t leftover = got - rec_total;
                    if (leftover > 0) {
                        if (wbuf.capacity() < std::max<size_t>(32768, leftover)) {
                            wbuf.ensure_capacity(std::max<size_t>(32768, leftover));
                        }
                        std::memcpy(wbuf.data(), buf_data + rec_total, leftover);
                        head = 0;
                        tail = leftover;
                    }
                    uint8_t ct = 0;
                    size_t plen = 0;
                    if (!reader->open_inplace(buf_data, rec_total, ct, plen)) {
                        teardown(shard);
                        return true;
                    }
                    if (ct == kRecordApplicationData) [[likely]] {
                        bool recy = true;
                        if (plen == 0) {
                            if (++engine_->useless_records() > kMaxUselessRecords) {
                                teardown(shard);
                                return true;
                            }
                        } else {
                            engine_->useless_records() = 0;
                            add_uplink(plen);
                            recy = enqueue_target_pbuf_send(
                                shard, bid, buf_data + 5,
                                static_cast<uint32_t>(plen));
                        }
                        if (!closed && head < tail) {
                            pump_uplink_wire_buf_proactor(shard, now_ms);
                        }
                        maybe_finish_or_update(shard);
                        return recy;
                    }
                    if (ct == kRecordAlert) {
                        engine_->set_peer_closed(true);
                        client_eof_ = true;
                        maybe_finish_or_update(shard);
                        return true;
                    }
                    if (ct == kRecordHandshake && plen > 0 &&
                        buf_data[5] == kHsNewSessionTicket) {
                        if (!closed && head < tail) {
                            pump_uplink_wire_buf_proactor(shard, now_ms);
                        }
                        maybe_finish_or_update(shard);
                        return true;
                    }
                    teardown(shard);
                    return true;
                }
            }

            // General path: append PBUF chunk to wire_buf and decrypt complete records.
            if (head >= tail) {
                head = 0;
                tail = 0;
            } else if (head > 0 && wbuf.capacity() - tail < got) {
                const size_t avail = tail - head;
                std::memmove(wbuf.data(), wbuf.data() + head, avail);
                head = 0;
                tail = avail;
            }
            if (wbuf.capacity() < tail + got) {
                wbuf.ensure_capacity(std::max<size_t>(128 * 1024, tail + got), tail);
            }
            std::memcpy(wbuf.data() + tail, buf_data, got);
            tail += got;
            pump_uplink_wire_buf_proactor(shard, now_ms);
            maybe_finish_or_update(shard);
            return true;
        }
        return true;
    }

    void on_proactor_send_done(int fd, int32_t res, int64_t now_ms,
                               vl::VlessRelayShard& shard) noexcept {
        if (closed) return;
        if (res < 0) {
            teardown(shard);
            return;
        }
        last_activity_ms_ = now_ms;
        if (fd == client_fd_) {
            client_send_inflight_ = false;
            kick_client_tx(shard);
            if (!closed && outer_write_direct_ && client_tx_idle() &&
                !target_eof_ && !splice_down_inflight_) {
                pump_downlink(shard, now_ms);
            }
        } else if (fd == target_fd_) {
            target_send_inflight_ = false;
            kick_target_tx(shard);
            if (!closed && outer_read_direct_ && target_tx_idle() &&
                !client_eof_ && !splice_up_inflight_) {
                pump_uplink(shard, now_ms, /*only_buffered=*/false);
            }
        }
        maybe_finish_or_update(shard);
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
                               const uint8_t* payload, size_t length) noexcept {
        size_t written = 0;
        if (!seal_prefix_to_scratch(prefix, prefix_len, payload, length, written)) {
            return false;
        }
        return send_or_buffer(client_fd_, client_tx_pending_,
                              write_scratch_ref().data(), written);
    }

    void on_fd_event(int fd, uint32_t events, int64_t now_ms,
                     vl::VlessRelayShard& shard) noexcept {
        if (closed) return;
        if (sockmap_active_) {
            // Ignore any stale pre-attach kEvRead/kEvWrite event still in the
            // current `epoll_wait` / `ready_polls` batch! Only detach on genuine
            // peer half-close or error (POLLRDHUP / POLLHUP / POLLERR).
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
                // Flush queued PBUF slots first so TLS 1.3 sequence order can
                // never be overtaken by subsequent downlink writes!
                kick_client_tx(shard);
                if (closed) return;
                last_activity_ms_ = now_ms;
                // Only synchronously pull from target_fd_ when target_fd_ is NOT
                // managed by proactor multishot IORING_OP_RECV!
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
                        // Drain shared pipe cleanly before aborting!
                        drain_pipe_discard(p_rd, rem, shard.scratch_buf());
                        return -2;
                    }
                    if (errno == EINTR) continue;
                    if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        // Keep the shared shard pipe 100% empty by draining `rem`
                        // into this session's lazy ContiguousByteRing!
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

    void pump_downlink(vl::VlessRelayShard& shard, int64_t now_ms) noexcept {
        // POLLOUT may arrive in the same wave as queued, already sealed
        // records. Only the multishot reader may pull more data in this mode,
        // even between -ENOBUFS and rearm. update_masks() resumes it.
        if (shard.has_proactor() && !outer_write_direct_ && !outer_write_xor_only_) return;
        if (!client_pbuf_q_.empty() || shard.has_proactor_recv_inflight(target_fd_)) {
            // Vision has switched to raw TCP. Finish cancellation and flush
            // the last wave before splice, preserving the read notification.
            shard.requeue_read(target_fd_);
            return;
        }
        bool hit_round_cap = false;
        for (int round = 0; round < 4 && !closed && !target_eof_; ++round) {
            if (client_tx_pending_.size() >= kMaxPendingBytes) break;

            // Fast Path A: Vision kCommandDirect raw zero-copy splice/relay.
            // Note: Linux 6.12 `IORING_OP_SPLICE` always punts non-blocking
            // socket splice to `io-wq` kernel threads, so direct 256 KiB
            // `::splice()` under persistent `POLL_ADD_MULTI` is >3x faster!
            if (outer_write_direct_) {
                if (client_send_inflight_) break;
                if (!client_tx_pending_.empty()) {
                    if (!flush_ring(client_fd_, client_tx_pending_)) {
                        teardown(shard);
                        return;
                    }
                    if (!client_tx_pending_.empty()) break;
                }
                int rc = pump_direct_one_round(target_fd_, client_fd_, client_tx_pending_,
                                               shard, /*is_downlink=*/true);
                if (rc == 1) {
                    last_activity_ms_ = now_ms;
                    if (round == 3) hit_round_cap = true;
                    continue;
                }
                if (rc == 0) {
                    last_activity_ms_ = now_ms;
                    break;
                }
                if (rc == -1) {
                    target_eof_ = true;
                    break;
                }
                teardown(shard);
                return;
            }

            if (outer_write_xor_only_) {
                if (client_send_inflight_) break;
                if (!client_tx_pending_.empty()) {
                    if (!flush_ring(client_fd_, client_tx_pending_)) {
                        teardown(shard);
                        return;
                    }
                    if (!client_tx_pending_.empty()) break;
                }
                uint8_t* buf = shard.scratch_buf();
                ssize_t n = ::recv(target_fd_, buf, vl::VlessRelayShard::kScratchSize,
                                   MSG_DONTWAIT);
                if (n == 0) {
                    target_eof_ = true;
                    break;
                }
                if (n < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                    if (errno == EINTR) continue;
                    teardown(shard);
                    return;
                }
                const size_t got = static_cast<size_t>(n);
                last_activity_ms_ = now_ms;
                add_downlink(got);
                enc_tx_xor(buf, got);
                if (!send_or_buffer(client_fd_, client_tx_pending_, buf, got)) {
                    teardown(shard);
                    return;
                }
                if (!client_tx_pending_.empty() ||
                    got < vl::VlessRelayShard::kScratchSize) {
                    break;
                }
                if (round == 3) hit_round_cap = true;
                continue;
            }

            // Fast Path B: Steady-state outer TLS 1.3 or VLESS Enc (kCommandEnd or flow == "").
            // Zero-relocation 8-slot ::readv (128 KiB) + multi-core parallel in-place AEAD!
            if (!response_pending_ && (!use_vision_ || !vision_ || !vision_->writer_is_padding()) &&
                (!enc_engine_ || !enc_engine_->has_pre_write())) {
                if (!client_tx_pending_.empty()) {
                    if (!flush_ring(client_fd_, client_tx_pending_)) {
                        teardown(shard);
                        return;
                    }
                    if (!client_tx_pending_.empty()) break;
                }
                if (enc_engine_) {
                    auto* writer = enc_engine_->app_writer();
                    if (!writer) {
                        teardown(shard);
                        return;
                    }
                    uint8_t* tx = shard.tls_tx_buf();
                    struct iovec iov[vl::VlessRelayShard::kTlsBatchSlots];
                    for (size_t k = 0; k < vl::VlessRelayShard::kTlsBatchSlots; ++k) {
                        iov[k].iov_base = tx + k * vl::VlessRelayShard::kTlsRecordSlotSize + 5;
                        iov[k].iov_len = 16384;
                    }
                    ssize_t n = ::readv(target_fd_, iov, vl::VlessRelayShard::kTlsBatchSlots);
                    if (n == 0) {
                        target_eof_ = true;
                        break;
                    }
                    if (n < 0) {
                        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                        if (errno == EINTR) continue;
                        teardown(shard);
                        return;
                    }
                    const size_t got = static_cast<size_t>(n);
                    last_activity_ms_ = now_ms;
                    add_downlink(got);

                    const size_t num_recs = (got + 16383) / 16384;
                    struct iovec out_iov[vl::VlessRelayShard::kTlsBatchSlots];
                    if (num_recs >= kParallelBatchMinRecords &&
                        writer->can_parallel_claim(num_recs)) {
                        const uint64_t base_seq = writer->claim_sequences(num_recs);
                        std::atomic<bool> seal_ok{true};
                        ParallelCryptoPool::instance().try_parallel_for(
                            num_recs, kParallelBatchMinRecords,
                            [&](size_t b, size_t e) noexcept {
                                for (size_t k = b; k < e; ++k) {
                                    const size_t chunk =
                                        std::min<size_t>(16384, got - k * 16384);
                                    uint8_t* slot =
                                        tx + k * vl::VlessRelayShard::kTlsRecordSlotSize;
                                    const size_t w = writer->seal_inplace_at_seq(
                                        base_seq + k, slot, chunk);
                                    if (w == 0) {
                                        seal_ok.store(false, std::memory_order_relaxed);
                                    } else {
                                        out_iov[k].iov_base = slot;
                                        out_iov[k].iov_len = w;
                                    }
                                }
                            });
                        if (!seal_ok.load(std::memory_order_relaxed)) {
                            teardown(shard);
                            return;
                        }
                    } else {
                        for (size_t k = 0; k < num_recs; ++k) {
                            const size_t chunk =
                                std::min<size_t>(16384, got - k * 16384);
                            uint8_t* slot =
                                tx + k * vl::VlessRelayShard::kTlsRecordSlotSize;
                            const size_t w = writer->seal_inplace(slot, chunk);
                            if (w == 0) {
                                teardown(shard);
                                return;
                            }
                            out_iov[k].iov_base = slot;
                            out_iov[k].iov_len = w;
                        }
                    }
                    if (is_enc_random()) {
                        for (size_t k = 0; k < num_recs; ++k) {
                            enc_tx_xor(static_cast<uint8_t*>(out_iov[k].iov_base),
                                       out_iov[k].iov_len);
                        }
                    }
                    if (!sendmsg_iov_or_buffer(client_fd_, client_tx_pending_,
                                               out_iov, num_recs)) {
                        teardown(shard);
                        return;
                    }
                    if (!client_tx_pending_.empty() ||
                        got < vl::VlessRelayShard::kTlsBatchSlots * 16384) {
                        break;
                    }
                    if (round == 3) hit_round_cap = true;
                    continue;
                }
                auto* writer = engine_->app_writer();
                if (!writer) {
                    teardown(shard);
                    return;
                }
                uint8_t* tx = shard.tls_tx_buf();
                struct iovec iov[vl::VlessRelayShard::kTlsBatchSlots];
                for (size_t k = 0; k < vl::VlessRelayShard::kTlsBatchSlots; ++k) {
                    iov[k].iov_base = tx + k * vl::VlessRelayShard::kTlsRecordSlotSize + 5;
                    iov[k].iov_len = 16384;
                }
                ssize_t n = ::readv(target_fd_, iov, vl::VlessRelayShard::kTlsBatchSlots);
                if (n == 0) {
                    target_eof_ = true;
                    break;
                }
                if (n < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                    if (errno == EINTR) continue;
                    teardown(shard);
                    return;
                }
                const size_t got = static_cast<size_t>(n);
                last_activity_ms_ = now_ms;
                add_downlink(got);

                const size_t num_recs = (got + 16383) / 16384;
                const uint64_t base_seq = writer->claim_write_sequences(num_recs);
                std::atomic<bool> seal_ok{true};
                ParallelCryptoPool::instance().try_parallel_for(
                    num_recs, kParallelBatchMinRecords,
                    [&](size_t b, size_t e) noexcept {
                        for (size_t k = b; k < e; ++k) {
                            const size_t chunk =
                                std::min<size_t>(16384, got - k * 16384);
                            const size_t w = writer->seal_inplace_at_seq(
                                base_seq + k,
                                tx + k * vl::VlessRelayShard::kTlsRecordSlotSize,
                                kRecordApplicationData, chunk, 0);
                            if (w == 0) {
                                seal_ok.store(false, std::memory_order_relaxed);
                            }
                        }
                    });
                if (!seal_ok.load(std::memory_order_relaxed)) {
                    teardown(shard);
                    return;
                }
                const size_t wire_total =
                    got + num_recs * vl::tls13::RecordCipher::kRecordOverhead;
                if (!send_or_buffer(client_fd_, client_tx_pending_, tx, wire_total)) {
                    teardown(shard);
                    return;
                }
                if (!client_tx_pending_.empty() ||
                    got < vl::VlessRelayShard::kTlsBatchSlots * 16384) {
                    break;
                }
                if (round == 3) hit_round_cap = true;
                continue;
            }

            // Path C: Initial Vision padding or first-write VLESS 2B response header.
            uint8_t* buf = shard.scratch_buf();
            ssize_t n = ::recv(target_fd_, buf, 65536, MSG_DONTWAIT);
            if (n == 0) {
                target_eof_ = true;
                break;
            }
            if (n < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                if (errno == EINTR) continue;
                teardown(shard);
                return;
            }
            const size_t got = static_cast<size_t>(n);
            last_activity_ms_ = now_ms;
            add_downlink(got);

            const uint8_t kResp[2] = {vl::kVersion, 0};
            if (!use_vision_ || !vision_) {
                const bool need_resp = response_pending_;
                response_pending_ = false;
                if (!seal_prefix_to_client(need_resp ? kResp : nullptr, need_resp ? 2 : 0,
                                           buf, got)) {
                    teardown(shard);
                    return;
                }
                if (!client_tx_pending_.empty()) break;
                if (round == 3) hit_round_cap = true;
                continue;
            }

            bool switch_write = false;
            const bool need_resp = response_pending_;
            response_pending_ = false;
            auto& vscratch = shard.vision_scratch();
            size_t framed_len = 0;
            const uint8_t* tail_ptr = nullptr;
            size_t tail_len = 0;
            vision_->seal_write_into(buf, got, vscratch, framed_len,
                                     tail_ptr, tail_len, switch_write,
                                     need_resp ? kResp : nullptr,
                                     need_resp ? 2 : 0);
            if (!seal_prefix_to_client(nullptr, 0, vscratch.data(), framed_len)) {
                teardown(shard);
                return;
            }
            if (switch_write) {
                if (is_enc_random()) {
                    outer_write_xor_only_ = true;
                    if (tail_len > 0) {
                        auto& wscr = write_scratch_ref();
                        wscr.ensure_capacity(tail_len);
                        std::memcpy(wscr.data(), tail_ptr, tail_len);
                        enc_tx_xor(wscr.data(), tail_len);
                        if (!send_or_buffer(client_fd_, client_tx_pending_,
                                            wscr.data(), tail_len)) {
                            teardown(shard);
                            return;
                        }
                    }
                } else {
                    outer_write_direct_ = true;
                    if (tail_len > 0 &&
                        !send_or_buffer(client_fd_, client_tx_pending_,
                                        tail_ptr, tail_len)) {
                        teardown(shard);
                        return;
                    }
                }
            }
            maybe_retire_vision_buffers();
            if (!client_tx_pending_.empty()) break;
            if (round == 3) hit_round_cap = true;
        }

        if (hit_round_cap && !closed && !target_eof_ &&
            client_tx_pending_.size() < kMaxPendingBytes) {
            shard.requeue_read(target_fd_);
        }
    }

    void pump_uplink(vl::VlessRelayShard& shard, int64_t now_ms,
                     bool only_buffered) noexcept {
        bool hit_round_cap = false;
        for (int round = 0; round < 4 && !closed && !client_eof_; ++round) {
            if (target_tx_pending_.size() >= kMaxPendingBytes) break;

            // Fast Path A: Vision kCommandDirect raw zero-copy splice/relay.
            if (outer_read_direct_) {
                if (only_buffered) break;
                if (target_send_inflight_ || !target_pbuf_q_.empty()) break;
                if (!target_tx_pending_.empty()) {
                    if (!flush_ring(target_fd_, target_tx_pending_)) {
                        teardown(shard);
                        return;
                    }
                    if (!target_tx_pending_.empty()) break;
                }
                int rc = pump_direct_one_round(client_fd_, target_fd_, target_tx_pending_,
                                               shard, /*is_downlink=*/false);
                if (rc == 1) {
                    last_activity_ms_ = now_ms;
                    if (round == 3) hit_round_cap = true;
                    continue;
                }
                if (rc == 0) {
                    last_activity_ms_ = now_ms;
                    break;
                }
                if (rc == -1) {
                    client_eof_ = true;
                    break;
                }
                teardown(shard);
                return;
            }

            if (outer_read_xor_only_) {
                if (only_buffered) break;
                if (target_send_inflight_ || !target_pbuf_q_.empty()) break;
                if (!target_tx_pending_.empty()) {
                    if (!flush_ring(target_fd_, target_tx_pending_)) {
                        teardown(shard);
                        return;
                    }
                    if (!target_tx_pending_.empty()) break;
                }
                uint8_t* buf = shard.scratch_buf();
                ssize_t n = ::recv(client_fd_, buf, vl::VlessRelayShard::kScratchSize,
                                   MSG_DONTWAIT);
                if (n == 0) {
                    client_eof_ = true;
                    break;
                }
                if (n < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                    if (errno == EINTR) continue;
                    teardown(shard);
                    return;
                }
                const size_t got = static_cast<size_t>(n);
                last_activity_ms_ = now_ms;
                enc_rx_xor(buf, got);
                add_uplink(got);
                if (!send_or_buffer(target_fd_, target_tx_pending_, buf, got)) {
                    teardown(shard);
                    return;
                }
                if (!target_tx_pending_.empty() ||
                    got < vl::VlessRelayShard::kScratchSize) {
                    break;
                }
                if (round == 3) hit_round_cap = true;
                continue;
            }

            if (enc_engine_ ? (!enc_engine_->app_reader() || enc_engine_->peer_closed())
                            : (!engine_->app_reader() || engine_->peer_closed())) {
                client_eof_ = true;
                break;
            }

            auto& wbuf = wire_buf_ref();
            size_t& head = wire_head_ref();
            size_t& tail = wire_tail_ref();
            if (wbuf.capacity() < 128 * 1024) {
                wbuf.ensure_capacity(128 * 1024, tail);
            }

            bool recv_filled_buf = false;
            if (!only_buffered) {
                if (head >= tail) {
                    head = 0;
                    tail = 0;
                } else if (head > 0 && wbuf.capacity() - tail < 16648) {
                    const size_t avail = tail - head;
                    std::memmove(wbuf.data(), wbuf.data() + head, avail);
                    head = 0;
                    tail = avail;
                }
                const size_t room = wbuf.capacity() - tail;
                if (room > 0) {
                    ssize_t r = ::recv(client_fd_, wbuf.data() + tail, room, MSG_DONTWAIT);
                    if (r == 0) {
                        client_eof_ = true;
                    } else if (r < 0) {
                        if (errno == EINTR) continue;
                        if (errno != EAGAIN && errno != EWOULDBLOCK) {
                            teardown(shard);
                            return;
                        }
                        if (head >= tail) break;
                    } else {
                        enc_rx_xor(wbuf.data() + tail, static_cast<size_t>(r));
                        tail += static_cast<size_t>(r);
                        recv_filled_buf = (static_cast<size_t>(r) == room);
                        if (recv_filled_buf && wbuf.capacity() < 256 * 1024) {
                            wbuf.ensure_capacity(256 * 1024, tail);
                        }
                        last_activity_ms_ = now_ms;
                    }
                }
            }

            if (enc_engine_) {
                auto* reader = enc_engine_->app_reader();
                if (!use_vision_ || !vision_ || vision_->unpad_finished()) {
                    bool tried_tail_coalesce = false;
                    for (;;) {
                        uint8_t* rec_ptrs[16];
                        size_t rec_lens[16];
                        size_t batch_cnt = 0;
                        size_t scan = head;
                        while (batch_cnt < 16) {
                            const size_t avail = tail - scan;
                            if (avail < 5) {
                                if (!only_buffered && recv_filled_buf &&
                                    !tried_tail_coalesce && !client_eof_ && avail > 0 &&
                                    (wbuf.capacity() - tail) >= 16648) {
                                    tried_tail_coalesce = true;
                                    ssize_t r = ::recv(client_fd_, wbuf.data() + tail,
                                                       wbuf.capacity() - tail,
                                                       MSG_DONTWAIT);
                                    if (r > 0) {
                                        enc_rx_xor(wbuf.data() + tail, static_cast<size_t>(r));
                                        tail += static_cast<size_t>(r);
                                        continue;
                                    }
                                    if (r == 0) client_eof_ = true;
                                }
                                break;
                            }
                            uint8_t* rec = wbuf.data() + scan;
                            size_t rlen = 0;
                            if (!enc::decode_header_checked(rec, rlen)) {
                                if (batch_cnt == 0) {
                                    teardown(shard);
                                    return;
                                }
                                break;
                            }
                            if (avail < 5 + rlen) {
                                if (!only_buffered && recv_filled_buf &&
                                    !tried_tail_coalesce && !client_eof_ &&
                                    (wbuf.capacity() - tail) >= (5 + rlen - avail)) {
                                    tried_tail_coalesce = true;
                                    ssize_t r = ::recv(client_fd_, wbuf.data() + tail,
                                                       wbuf.capacity() - tail,
                                                       MSG_DONTWAIT);
                                    if (r > 0) {
                                        enc_rx_xor(wbuf.data() + tail, static_cast<size_t>(r));
                                        tail += static_cast<size_t>(r);
                                        continue;
                                    }
                                    if (r == 0) client_eof_ = true;
                                }
                                break;
                            }
                            rec_ptrs[batch_cnt] = rec;
                            rec_lens[batch_cnt] = 5 + rlen;
                            scan += 5 + rlen;
                            ++batch_cnt;
                        }
                        if (batch_cnt == 0) break;
                        head = scan;

                        bool ok_arr[16]{};
                        size_t plen_arr[16]{};
                        if (batch_cnt >= kParallelBatchMinRecords &&
                            reader->can_parallel_claim(batch_cnt)) {
                            const uint64_t base_seq = reader->claim_sequences(batch_cnt);
                            ParallelCryptoPool::instance().try_parallel_for(
                                batch_cnt, kParallelBatchMinRecords,
                                [&](size_t b, size_t e) noexcept {
                                    for (size_t i = b; i < e; ++i) {
                                        ok_arr[i] = reader->open_inplace_at_seq(
                                            base_seq + i, rec_ptrs[i], rec_lens[i],
                                            plen_arr[i]);
                                    }
                                });
                        } else {
                            for (size_t i = 0; i < batch_cnt; ++i) {
                                ok_arr[i] = reader->open_inplace(
                                    rec_ptrs[i], rec_lens[i], plen_arr[i]);
                            }
                        }
                        struct iovec iov[16];
                        int iov_cnt = 0;
                        size_t total_plain = 0;
                        for (size_t i = 0; i < batch_cnt; ++i) {
                            if (!ok_arr[i]) {
                                teardown(shard);
                                return;
                            }
                            if (plen_arr[i] > 0) {
                                iov[iov_cnt].iov_base = rec_ptrs[i] + 5;
                                iov[iov_cnt].iov_len = plen_arr[i];
                                ++iov_cnt;
                                total_plain += plen_arr[i];
                            }
                        }
                        if (iov_cnt > 0) {
                            add_uplink(total_plain);
                            if (!writev_or_buffer(target_fd_, target_tx_pending_,
                                                  iov, iov_cnt)) {
                                teardown(shard);
                                return;
                            }
                        }
                        if (!target_tx_pending_.empty()) break;
                    }
                    if (head >= tail) {
                        head = 0;
                        tail = 0;
                    }
                    if (only_buffered || !recv_filled_buf || !target_tx_pending_.empty()) break;
                    if (round == 3) hit_round_cap = true;
                    continue;
                }

                // Enc Vision unpadding Path C:
                bool made_progress = false;
                while (!closed && !outer_read_direct_ && !outer_read_xor_only_ &&
                       vision_ && !vision_->unpad_finished()) {
                    const size_t avail = tail - head;
                    if (avail < 5) break;
                    uint8_t* rec = wbuf.data() + head;
                    size_t rlen = 0;
                    if (!enc::decode_header_checked(rec, rlen)) {
                        teardown(shard);
                        return;
                    }
                    if (avail < 5 + rlen) break;
                    head += 5 + rlen;
                    made_progress = true;
                    size_t plen = 0;
                    if (!reader->open_inplace(rec, 5 + rlen, plen)) {
                        teardown(shard);
                        return;
                    }
                    if (plen == 0) continue;
                    bool switch_read = false;
                    vision_->push_wire(rec + 5, plen, switch_read);
                    uint8_t* scratch = shard.scratch_buf();
                    while (vision_->has_plain()) {
                        size_t n = vision_->pop_plain(scratch, 65536);
                        if (n == 0) break;
                        add_uplink(n);
                        if (!send_or_buffer(target_fd_, target_tx_pending_, scratch, n)) {
                            teardown(shard);
                            return;
                        }
                    }
                    if (switch_read) {
                        if (is_enc_random()) outer_read_xor_only_ = true;
                        else outer_read_direct_ = true;
                        if (head < tail) {
                            const size_t rem_raw = tail - head;
                            add_uplink(rem_raw);
                            if (!send_or_buffer(target_fd_, target_tx_pending_,
                                                wbuf.data() + head, rem_raw)) {
                                teardown(shard);
                                return;
                            }
                        }
                        head = 0;
                        tail = 0;
                        wbuf.release();
                        break;
                    }
                }
                maybe_retire_vision_buffers();
                if (head < tail && !outer_read_direct_ && !outer_read_xor_only_ &&
                    (!vision_ || vision_->unpad_finished()) &&
                    target_tx_pending_.empty()) {
                    continue;
                }
                if (head >= tail) {
                    head = 0;
                    tail = 0;
                }
                if (only_buffered || !made_progress || !target_tx_pending_.empty()) break;
                if (round == 3) hit_round_cap = true;
                continue;
            }

            auto* reader = engine_->app_reader();

            // Fast Path B: Steady-state outer TLS 1.3 (non-Vision OR Vision unpad finished).
            // Parallel multi-core in-place decrypt of up to 16 records -> single ::writev!
            if (!use_vision_ || !vision_ || vision_->unpad_finished()) {
                bool tried_tail_coalesce = false;
                for (;;) {
                    uint8_t* rec_ptrs[16];
                    size_t rec_lens[16];
                    size_t batch_cnt = 0;
                    size_t scan = head;

                    while (batch_cnt < 16) {
                        const size_t avail = tail - scan;
                        if (avail < 5) {
                            if (!only_buffered && recv_filled_buf &&
                                !tried_tail_coalesce && !client_eof_ && avail > 0 &&
                                (wbuf.capacity() - tail) >= 16648) {
                                tried_tail_coalesce = true;
                                ssize_t r = ::recv(client_fd_, wbuf.data() + tail,
                                                   wbuf.capacity() - tail,
                                                   MSG_DONTWAIT);
                                if (r > 0) {
                                    tail += static_cast<size_t>(r);
                                    continue;
                                }
                                if (r == 0) client_eof_ = true;
                            }
                            break;
                        }
                        uint8_t* rec = wbuf.data() + scan;
                        if (rec[0] != kRecordApplicationData || rec[1] != 0x03 ||
                            rec[2] != 0x03) {
                            if (batch_cnt == 0) {
                                teardown(shard);
                                return;
                            }
                            break;
                        }
                        const size_t rlen = (size_t(rec[3]) << 8) | rec[4];
                        if (rlen == 0 || rlen > 16640) {
                            if (batch_cnt == 0) {
                                teardown(shard);
                                return;
                            }
                            break;
                        }
                        if (avail < 5 + rlen) {
                            if (!only_buffered && recv_filled_buf &&
                                !tried_tail_coalesce && !client_eof_ &&
                                (wbuf.capacity() - tail) >= (5 + rlen - avail)) {
                                tried_tail_coalesce = true;
                                ssize_t r = ::recv(client_fd_, wbuf.data() + tail,
                                                   wbuf.capacity() - tail,
                                                   MSG_DONTWAIT);
                                if (r > 0) {
                                    tail += static_cast<size_t>(r);
                                    continue;
                                }
                                if (r == 0) client_eof_ = true;
                            }
                            break;
                        }
                        rec_ptrs[batch_cnt] = rec;
                        rec_lens[batch_cnt] = 5 + rlen;
                        scan += 5 + rlen;
                        ++batch_cnt;
                    }

                    if (batch_cnt == 0) break;
                    head = scan;

                    const uint64_t base_seq =
                        reader->claim_read_sequences(batch_cnt);
                    bool ok_arr[16]{};
                    uint8_t ct_arr[16]{};
                    size_t plen_arr[16]{};
                    ParallelCryptoPool::instance().try_parallel_for(
                        batch_cnt, kParallelBatchMinRecords,
                        [&](size_t b, size_t e) noexcept {
                            for (size_t i = b; i < e; ++i) {
                                ok_arr[i] = reader->open_inplace_at_seq(
                                    base_seq + i, rec_ptrs[i], rec_lens[i],
                                    ct_arr[i], plen_arr[i]);
                            }
                        });

                    struct iovec iov[16];
                    int iov_cnt = 0;
                    size_t total_plain = 0;
                    bool saw_alert = false;
                    for (size_t i = 0; i < batch_cnt; ++i) {
                        if (!ok_arr[i]) {
                            teardown(shard);
                            return;
                        }
                        const uint8_t ct = ct_arr[i];
                        const size_t plen = plen_arr[i];
                        if (ct == kRecordApplicationData) [[likely]] {
                            if (plen == 0) {
                                if (++engine_->useless_records() >
                                    kMaxUselessRecords) {
                                    teardown(shard);
                                    return;
                                }
                                continue;
                            }
                            engine_->useless_records() = 0;
                            iov[iov_cnt].iov_base = rec_ptrs[i] + 5;
                            iov[iov_cnt].iov_len = plen;
                            ++iov_cnt;
                            total_plain += plen;
                            continue;
                        }
                        if (ct == kRecordAlert) {
                            engine_->set_peer_closed(true);
                            client_eof_ = true;
                            saw_alert = true;
                            break;
                        }
                        if (ct == kRecordHandshake && plen > 0 &&
                            rec_ptrs[i][5] == kHsNewSessionTicket) {
                            continue;
                        }
                        teardown(shard);
                        return;
                    }

                    if (iov_cnt > 0) {
                        add_uplink(total_plain);
                        if (!writev_or_buffer(target_fd_, target_tx_pending_,
                                              iov, iov_cnt)) {
                            teardown(shard);
                            return;
                        }
                    }
                    if (saw_alert || !target_tx_pending_.empty()) break;
                }

                if (head >= tail) {
                    head = 0;
                    tail = 0;
                }
                if (only_buffered || !recv_filled_buf || !target_tx_pending_.empty()) break;
                if (round == 3) hit_round_cap = true;
                continue;
            }

            // Path C: Initial Vision unpadding (processes ONE outer TLS record at a time
            // until unpad_finished() or kCommandDirect, then immediately switches to Path B!).
            bool made_progress = false;
            while (!closed && !outer_read_direct_ && vision_ &&
                   !vision_->unpad_finished()) {
                const size_t avail = tail - head;
                if (avail < 5) break;
                uint8_t* rec = wbuf.data() + head;
                if (rec[0] != kRecordApplicationData || rec[1] != 0x03 || rec[2] != 0x03) {
                    teardown(shard);
                    return;
                }
                const size_t rlen = (size_t(rec[3]) << 8) | rec[4];
                if (rlen == 0 || rlen > 16640) {
                    teardown(shard);
                    return;
                }
                if (avail < 5 + rlen) break;
                head += 5 + rlen;
                made_progress = true;

                uint8_t ct = 0;
                size_t plen = 0;
                if (!reader->open_inplace(rec, 5 + rlen, ct, plen)) {
                    teardown(shard);
                    return;
                }
                if (ct == kRecordAlert) {
                    engine_->set_peer_closed(true);
                    client_eof_ = true;
                    break;
                }
                if (ct == kRecordHandshake && plen > 0 && rec[5] == kHsNewSessionTicket) {
                    continue;
                }
                if (ct != kRecordApplicationData) {
                    teardown(shard);
                    return;
                }
                if (plen == 0) {
                    if (++engine_->useless_records() > kMaxUselessRecords) {
                        teardown(shard);
                        return;
                    }
                    continue;
                }
                engine_->useless_records() = 0;

                bool switch_read = false;
                vision_->push_wire(rec + 5, plen, switch_read);
                uint8_t* scratch = shard.scratch_buf();
                while (vision_->has_plain()) {
                    size_t n = vision_->pop_plain(scratch, 65536);
                    if (n == 0) break;
                    add_uplink(n);
                    if (!send_or_buffer(target_fd_, target_tx_pending_, scratch, n)) {
                        teardown(shard);
                        return;
                    }
                }
                if (switch_read) {
                    outer_read_direct_ = true;
                    // Any remaining bytes in `[head .. tail)` are raw inner TLS!
                    if (head < tail) {
                        const size_t rem_raw = tail - head;
                        add_uplink(rem_raw);
                        if (!send_or_buffer(target_fd_, target_tx_pending_,
                                            wbuf.data() + head, rem_raw)) {
                            teardown(shard);
                            return;
                        }
                    }
                    head = 0;
                    tail = 0;
                    wbuf.release();
                    break;
                }
            }
            maybe_retire_vision_buffers();
            if (head < tail && !outer_read_direct_ &&
                (!vision_ || vision_->unpad_finished()) &&
                target_tx_pending_.empty()) {
                // Vision kCommandEnd just triggered with more outer TLS records
                // already in `wbuf`: immediately drain them via zero-copy Path B!
                continue;
            }
            if (head >= tail) {
                head = 0;
                tail = 0;
            }
            if (only_buffered || !made_progress || !target_tx_pending_.empty()) break;
            if (round == 3) hit_round_cap = true;
        }
        if (hit_round_cap && !closed && !client_eof_ &&
            target_tx_pending_.size() < kMaxPendingBytes) {
            shard.requeue_read(client_fd_);
        }
    }

    static bool fd_has_rx_ready(int fd) noexcept {
        if (fd < 0) return false;
        // Linux 6.12 `tcp_bpf_stream_read` only checks `psock->ingress_msg` on
        // `::poll(POLLIN)` and returns false even when pre-attach bytes remain
        // in `sk->sk_receive_queue` (`Recv-Q > 0`). Query `FIONREAD` (`tcp_inq`)
        // first so pre-queued TCP bytes are always detected on every kernel!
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
        // Linux SOCKHASH `bpf_map_update_elem` attaches `sk_data_ready` ONLY
        // for newly arriving segments — bytes already sitting in kernel
        // `sk_receive_queue` will NOT fire `sk_data_ready` until another packet
        // arrives (deadlocking ping-pong/echo protocols!). Wait until BOTH
        // `sk_receive_queue`s are empty (`poll(POLLIN, 0) == 0`) BEFORE
        // attaching. Never immediately detach right after attach (detaching
        // while `sk_psock_backlog` kworker is mid-redirect reorders TCP bytes
        // against userspace `::splice()`); the rare 1-us race on an idle
        // ping-pong stream is safely recovered by the 1s idle `on_timer` guard.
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

// =========================================== Server TCP/Vision Stream ======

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
        // Drain any already-decoded plain bytes in exact order BEFORE moving vision_.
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

            // Steady-state outer TLS 1.3 or VLESS Enc (empty flow OR Vision kCommandEnd):
            // zero-copy multi-record coalesced + parallel decrypt straight into caller!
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

struct XhttpSessionLane;

// ==================================== Threadless XHTTP H2 Reactor Session ==
// Adopts native `target_fd` for XHTTP TCP streams (`stream-one`, `stream-up`,
// and `packet-up`):
//   - Uplink (`H2 reader / packet-up -> target_fd`): zero-copy direct `::send`
//     inline from decrypted TLS 1.3 span (0 copies, 0 condvar wakeups, 0 threads).
//   - Downlink (`target_fd -> H2Stream`): shard-driven non-blocking H2 window
//     reservation + `::recv` + 4x16375B TLS-aligned `write_h2_data` batching.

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

// ======================================= Generic Framed Server Stream ======
// Used for standalone VLESS `CommandUdp` (2-byte BE length-prefixed datagrams)
// and XHTTP TCP streams (coalescing the 2-byte VLESS response on first write).

using ReadChunkFn = std::function<bool(std::vector<uint8_t>& out)>;
using ReadChunkTimeoutFn = std::function<int(std::vector<uint8_t>& out, int timeout_ms)>;
using WriteBytesFn = std::function<bool(const uint8_t* data, size_t len)>;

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

// ======================================= Mux.Cool / XUDP Sub-Streams =======

class MuxSubStream;

// Threadless reactor session for adopted Mux UDP / XUDP legs:
// eliminates 2 threads + futex wakeups per UDP leg; uplink writes directly to
// `target_fd_` from the Mux carrier thread and downlink arrives via io_uring/kqueue.
class VlessMuxUdpReactorSession final : public vl::ReactorSession {
public:
    VlessMuxUdpReactorSession(int target_fd, std::weak_ptr<MuxSubStream> sub,
                              std::function<bool(const uint8_t*, size_t)> send_fn,
                              std::function<void()> on_closed,
                              TrafficCounters counters, int idle_timeout_sec,
                              void* owner)
        : sub_(std::move(sub)),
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
        shard_ = &shard;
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
                    static_cast<VlessMuxUdpReactorSession*>(sp.get())->teardown(sh);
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

    vl::VlessRelayShard* shard_{nullptr};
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

// Threadless reactor session for adopted Mux TCP substreams (`CommandMux` TCP):
// eliminates 2 forwarding threads per Mux TCP substream!
class VlessMuxTcpReactorSession final : public vl::ReactorSession {
public:
    using WaitCarrierDrainFn = std::function<bool(std::function<void()>)>;

    VlessMuxTcpReactorSession(int target_fd, std::weak_ptr<MuxSubStream> sub,
                              std::function<bool(const uint8_t*, size_t)> send_fn,
                              std::function<void()> end_fn,
                              TrafficCounters counters, int idle_timeout_sec,
                              void* owner,
                              WaitCarrierDrainFn wait_carrier_drain = {})
        : sub_(std::move(sub)),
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
        shard_ = &shard;
        last_activity_ms_.store(now_ms, std::memory_order_relaxed);
        vl::set_nonblocking_fd(target_fd_);
        shard.add_proactor_fd(target_fd_, /*start_recv=*/true, this,
                              &on_fd_trampoline, &on_proactor_recv_trampoline);

        bool need_write = false;
        bool failed = false;
        {
            std::lock_guard<std::mutex> lk(tx_mu_);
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
        if (failed) {
            teardown(shard, false);
            return;
        }
        if (need_write) shard.mod_fd(target_fd_, vl::kEvRead | vl::kEvWrite);
    }

    bool push_from_mux(const uint8_t* data, size_t len) noexcept {
        bool need_arm_write = false;
        {
            std::lock_guard<std::mutex> lk(tx_mu_);
            if (tx_closed_ || target_fd_ < 0) return false;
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
                    if (!s->closed) s->update_mask(sh);
                }
            });
        }
        return true;
    }

    void close_from_mux_peer() noexcept {
        bool post_shut = false;
        {
            std::lock_guard<std::mutex> lk(tx_mu_);
            if (tx_closed_) return;
            mux_peer_eof_ = true;
            if (target_tx_pending_.empty() && !target_shut_wr_ && target_fd_ >= 0) {
                target_shut_wr_ = true;
                ::shutdown(target_fd_, SHUT_WR);
            } else {
                post_shut = true;
            }
        }
        if (post_shut && shard_ != nullptr) {
            auto weak_self = std::weak_ptr<vl::ReactorSession>(shared_from_this());
            shard_->post_task([weak_self](vl::VlessRelayShard& sh) {
                if (auto sp = weak_self.lock()) {
                    auto* s = static_cast<VlessMuxTcpReactorSession*>(sp.get());
                    if (!s->closed) s->update_mask(sh);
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

    vl::VlessRelayShard* shard_{nullptr};
    std::weak_ptr<MuxSubStream> sub_;
    std::function<bool(const uint8_t*, size_t)> send_fn_;
    std::function<void()> end_fn_;
    WaitCarrierDrainFn wait_carrier_drain_;
    bool target_eof_{false};
    bool carrier_paused_{false};

    std::mutex tx_mu_;
    int target_fd_{-1};
    bool tx_closed_{false};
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
        vl::set_nonblocking_fd(target_fd);
        std::shared_ptr<VlessMuxUdpReactorSession> sess;
        bool already_peer_closed = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (local_closed_ || adopted_udp_sess_) return false;
            sess = std::make_shared<VlessMuxUdpReactorSession>(
                target_fd, weak_from_this(), send_fn_, std::move(on_adopted_closed_),
                counters, idle_timeout_sec, reactor_owner_);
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
        vl::set_nonblocking_fd(target_fd);
        std::shared_ptr<VlessMuxTcpReactorSession> sess;
        bool already_peer_closed = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (local_closed_ || adopted_sess_) return false;
            sess = std::make_shared<VlessMuxTcpReactorSession>(
                target_fd, weak_from_this(), send_fn_,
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
            close_from_peer();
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
            end_sent_ = true;
            adopted = adopted_sess_;
            adopted_udp = adopted_udp_sess_;
        }
        if (adopted) adopted->close_from_mux_peer();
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
        {
            std::lock_guard<std::mutex> lock(mutex_);
            local_closed_ = true;
            drop = std::move(adopted_sess_);
            drop_udp = std::move(adopted_udp_sess_);
            on_adopted_closed_ = nullptr;
            ring_.clear();
        }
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
            if (!end_sent_ && !remote_closed_) {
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

// ======================================= XHTTP Split Session Lane ==========

struct XhttpSessionLane {
    explicit XhttpSessionLane(std::shared_ptr<std::atomic<size_t>> budget = nullptr,
                              int pairing_timeout_ms = 30000)
        : pairing_timeout(std::chrono::milliseconds(std::max(1, pairing_timeout_ms))),
          unauth_budget(std::move(budget)) {}

    ~XhttpSessionLane() {
        std::lock_guard<std::mutex> lock(mutex);
        release_unauth_budget_locked();
    }

    mutable std::mutex mutex;
    std::condition_variable cv;

    std::chrono::steady_clock::time_point created_at{std::chrono::steady_clock::now()};
    std::chrono::steady_clock::time_point last_activity{std::chrono::steady_clock::now()};
    std::chrono::milliseconds pairing_timeout{std::chrono::seconds(30)};
    bool download_claimed{false};
    bool vless_authenticated{false};
    bool paired{false};
    bool up_closed{false};
    bool closed{false};

    // Global pre-auth byte budget tracking for buffered packet-up POST chunks.
    std::shared_ptr<std::atomic<size_t>> unauth_budget;
    size_t unauth_accounted_bytes{0};
    size_t buffered_packet_bytes{0};

    // Downlink (`GET /<path>/<session>`)
    std::shared_ptr<xhttp::H2Stream> down_stream;

    // Uplink: either `stream-up` (`up_stream`) OR `packet-up` (`packets` keyed by seq)
    std::shared_ptr<xhttp::H2Stream> up_stream;
    bool packet_mode{false};
    uint64_t next_seq{0};
    FlatHashMap<uint64_t, std::vector<uint8_t>> packets;

    // Optional zero-copy direct uplink sink installed by VlessXhttpReactorSession.
    std::function<int64_t(const uint8_t*, size_t, bool, bool)> direct_sink;
    std::function<bool(const std::shared_ptr<xhttp::H2Stream>&)> on_up_attached;
    std::function<void()> on_up_aborted;
    bool sink_draining{false};

    void mark_authenticated() {
        std::lock_guard<std::mutex> lock(mutex);
        if (!vless_authenticated) {
            vless_authenticated = true;
            release_unauth_budget_locked();
        }
    }

    void release_unauth_budget_locked() {
        if (unauth_budget && unauth_accounted_bytes > 0) {
            unauth_budget->fetch_sub(unauth_accounted_bytes, std::memory_order_relaxed);
            unauth_accounted_bytes = 0;
        }
    }

    bool reserve_unauth_bytes_locked(size_t n) {
        if (!unauth_budget || n == 0) return true;
        size_t cur = unauth_budget->load(std::memory_order_relaxed);
        for (;;) {
            if (cur + n > kMaxTotalUnauthBufferedBytes) return false;
            if (unauth_budget->compare_exchange_weak(
                    cur, cur + n, std::memory_order_relaxed)) {
                unauth_accounted_bytes += n;
                return true;
            }
        }
    }

    void release_unauth_bytes_locked(size_t n) {
        if (!unauth_budget || n == 0 || unauth_accounted_bytes == 0) return;
        size_t dec = std::min(n, unauth_accounted_bytes);
        unauth_accounted_bytes -= dec;
        unauth_budget->fetch_sub(dec, std::memory_order_relaxed);
    }

    bool attach_stream_up(std::shared_ptr<xhttp::H2Stream> s) {
        std::function<bool(const std::shared_ptr<xhttp::H2Stream>&)> up_cb;
        std::shared_ptr<xhttp::H2Stream> attached;
        {
            std::lock_guard<std::mutex> lock(mutex);
            if (closed || up_stream != nullptr || packet_mode) return false;
            up_stream = std::move(s);
            attached = up_stream;
            paired = true;
            last_activity = std::chrono::steady_clock::now();
            up_cb = on_up_attached;
        }
        cv.notify_all();
        if (up_cb && attached) {
            if (!up_cb(attached)) {
                close_session();
                return false;
            }
        }
        return true;
    }

    bool drain_queued_packets_as_active_drainer(
        const std::function<int64_t(const uint8_t*, size_t, bool, bool)>& initial_sink,
        const uint8_t* first_data, size_t first_len) {
        if (first_len > 0 && initial_sink(first_data, first_len, false, false) < 0) {
            {
                std::lock_guard<std::mutex> lock(mutex);
                sink_draining = false;
            }
            close_session();
            return false;
        }
        for (;;) {
            std::function<int64_t(const uint8_t*, size_t, bool, bool)> cur_sink;
            std::vector<uint8_t> pkt;
            {
                std::lock_guard<std::mutex> lock(mutex);
                if (closed || !direct_sink) {
                    sink_draining = false;
                    return !closed;
                }
                auto* nxt = packets.find(next_seq);
                if (!nxt) {
                    sink_draining = false;
                    return true;
                }
                pkt = std::move(*nxt);
                packets.erase(next_seq);
                if (buffered_packet_bytes >= pkt.size()) {
                    buffered_packet_bytes -= pkt.size();
                } else {
                    buffered_packet_bytes = 0;
                }
                release_unauth_bytes_locked(pkt.size());
                next_seq += 1;
                paired = true;
                cur_sink = direct_sink;
            }
            if (!pkt.empty() && cur_sink(pkt.data(), pkt.size(), false, false) < 0) {
                {
                    std::lock_guard<std::mutex> lock(mutex);
                    sink_draining = false;
                }
                close_session();
                return false;
            }
        }
    }

    bool push_packet_raw(uint64_t seq, const uint8_t* data, size_t len) {
        std::function<int64_t(const uint8_t*, size_t, bool, bool)> sink;
        bool become_drainer = false;
        {
            std::lock_guard<std::mutex> lock(mutex);
            if (closed || up_stream != nullptr) return false;
            packet_mode = true;
            if (seq < next_seq || packets.find(seq) != nullptr) {
                return true;
            }
            if (seq == 0) {
                paired = true;
            }
            last_activity = std::chrono::steady_clock::now();
            if (direct_sink && !sink_draining && seq == next_seq) {
                sink = direct_sink;
                sink_draining = true;
                become_drainer = true;
                next_seq += 1;
            } else {
                if (packets.size() >= kMaxBufferedPackets) {
                    return false;
                }
                if (len > kMaxPerSessionBufferedBytes - buffered_packet_bytes) {
                    return false;
                }
                if (!vless_authenticated) {
                    if (len > kMaxPerSessionUnauthBytes - unauth_accounted_bytes) {
                        return false;
                    }
                    if (!reserve_unauth_bytes_locked(len)) {
                        return false;
                    }
                }
                std::vector<uint8_t> copy(data, data + len);
                packets.insert_or_assign(seq, std::move(copy));
                buffered_packet_bytes += len;
            }
        }
        if (become_drainer) {
            return drain_queued_packets_as_active_drainer(sink, data, len);
        }
        cv.notify_all();
        return true;
    }

    bool push_packet(uint64_t seq, std::vector<uint8_t> payload) {
        return push_packet_raw(seq, payload.data(), payload.size());
    }

    bool install_direct_sink(
        std::function<int64_t(const uint8_t*, size_t, bool, bool)> sink,
        std::function<bool(const std::shared_ptr<xhttp::H2Stream>&)> up_cb,
        std::shared_ptr<xhttp::H2Stream>& existing_up_out,
        std::function<void()> up_abort_cb = {}) {
        std::function<int64_t(const uint8_t*, size_t, bool, bool)> drain_sink;
        bool become_drainer = false;
        {
            std::lock_guard<std::mutex> lock(mutex);
            if (closed) return false;
            direct_sink = std::move(sink);
            on_up_attached = std::move(up_cb);
            on_up_aborted = std::move(up_abort_cb);
            existing_up_out = up_stream;
            if (!sink_draining && packets.find(next_seq) != nullptr) {
                sink_draining = true;
                become_drainer = true;
                drain_sink = direct_sink;
            }
        }
        if (become_drainer) {
            return drain_queued_packets_as_active_drainer(drain_sink, nullptr, 0);
        }
        return true;
    }

    void clear_direct_sink() {
        std::shared_ptr<xhttp::H2Stream> up;
        {
            std::lock_guard<std::mutex> lock(mutex);
            direct_sink = nullptr;
            on_up_attached = nullptr;
            on_up_aborted = nullptr;
            up = up_stream;
        }
        if (up) up->clear_direct_data_sink();
    }

    // Returns 1 on data, 0 on EOF/closed/pairing-timeout, -1 on sniff timeout.
    int read_uplink_chunk_timeout(std::vector<uint8_t>& out, int timeout_ms) {
        out.clear();
        const bool has_sniff_timeout = (timeout_ms >= 0);
        const auto sniff_deadline =
            has_sniff_timeout
                ? (std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms))
                : std::chrono::steady_clock::time_point{};

        std::shared_ptr<xhttp::H2Stream> stream_reader;
        {
            std::unique_lock<std::mutex> lock(mutex);
            for (;;) {
                if (closed) return 0;
                if (up_stream != nullptr) {
                    paired = true;
                    stream_reader = up_stream;
                    break;
                }
                if (auto* p = packets.find(next_seq)) {
                    out = std::move(*p);
                    packets.erase(next_seq);
                    if (buffered_packet_bytes >= out.size()) {
                        buffered_packet_bytes -= out.size();
                    } else {
                        buffered_packet_bytes = 0;
                    }
                    release_unauth_bytes_locked(out.size());
                    next_seq += 1;
                    paired = true;
                    last_activity = std::chrono::steady_clock::now();
                    if (!out.empty()) return 1;
                    continue;
                }
                auto ready = [&]() {
                    return closed || up_stream != nullptr ||
                           packets.find(next_seq) != nullptr;
                };
                if (has_sniff_timeout) {
                    if (!cv.wait_until(lock, sniff_deadline, ready)) {
                        return -1;
                    }
                } else if (!paired) {
                    if (!cv.wait_for(lock, pairing_timeout, ready)) {
                        return 0;
                    }
                } else {
                    cv.wait(lock, ready);
                }
            }
        }

        if (stream_reader != nullptr) {
            out.resize(32768);
            bool failed = false;
            int64_t n = 0;
            if (has_sniff_timeout) {
                auto now = std::chrono::steady_clock::now();
                if (now >= sniff_deadline) {
                    out.clear();
                    return -1;
                }
                int rem_ms = std::max(
                    1, static_cast<int>(
                           std::chrono::duration_cast<std::chrono::milliseconds>(
                               sniff_deadline - now)
                               .count()));
                n = stream_reader->read_body_timeout(out.data(), out.size(), rem_ms, failed);
                if (n == -1) {
                    out.clear();
                    return -1;
                }
            } else {
                n = static_cast<int64_t>(
                    stream_reader->read_body(out.data(), out.size(), failed));
            }
            if (failed || n <= 0) {
                out.clear();
                return 0;
            }
            out.resize(static_cast<size_t>(n));
            {
                std::lock_guard<std::mutex> lock(mutex);
                last_activity = std::chrono::steady_clock::now();
            }
            return 1;
        }
        return 0;
    }

    bool read_uplink_chunk(std::vector<uint8_t>& out) {
        return read_uplink_chunk_timeout(out, -1) == 1;
    }

    bool write_downlink(const uint8_t* data, size_t len) {
        std::shared_ptr<xhttp::H2Stream> ds;
        {
            std::lock_guard<std::mutex> lock(mutex);
            if (closed || !down_stream) return false;
            last_activity = std::chrono::steady_clock::now();
            ds = down_stream;
        }
        return ds->write_body(data, len, /*end_stream=*/false);
    }

    void close_session() {
        std::shared_ptr<xhttp::H2Stream> ds;
        std::shared_ptr<xhttp::H2Stream> us;
        {
            std::lock_guard<std::mutex> lock(mutex);
            if (closed) return;
            closed = true;
            direct_sink = nullptr;
            on_up_attached = nullptr;
            on_up_aborted = nullptr;
            packets.clear();
            buffered_packet_bytes = 0;
            release_unauth_budget_locked();
            ds = std::move(down_stream);
            us = std::move(up_stream);
        }
        cv.notify_all();
        if (us) us->clear_direct_data_sink();
        if (ds) (void)ds->close_write();
    }

    // Invoked when the `stream-up` H2Stream resets or its H2 connection drops.
    // Returns true if `lane` should be removed from `xhttp_sessions`.
    bool on_up_stream_closed(bool clean_eof) {
        bool kill_session = false;
        std::function<void()> abort_cb;
        {
            std::lock_guard<std::mutex> lock(mutex);
            up_closed = true;
            kill_session = !download_claimed || !clean_eof;
            if (kill_session) {
                abort_cb = std::move(on_up_aborted);
            }
        }
        cv.notify_all();
        if (kill_session) {
            close_session();
            if (abort_cb) abort_cb();
            return true;
        }
        return false;
    }

    // Waits for the `stream-up` POST response lifetime: enforces `pairing_timeout`
    // while unpaired (`!download_claimed`), and wakes immediately if `up_stream`
    // resets/closes (`up_closed`) or the session finishes (`closed`).
    bool wait_stream_up_until_closed(bool& timed_out_unpaired) {
        timed_out_unpaired = false;
        std::unique_lock<std::mutex> lock(mutex);
        if (!download_claimed && !closed && !up_closed) {
            const auto deadline = created_at + pairing_timeout;
            if (!cv.wait_until(lock, deadline, [&]() {
                    return closed || up_closed || download_claimed;
                })) {
                if (!download_claimed) {
                    timed_out_unpaired = true;
                    lock.unlock();
                    close_session();
                    return false;
                }
            }
        }
        cv.wait(lock, [&]() { return closed || up_closed; });
        return !up_closed;
    }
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

// --- VlessXhttpReactorSession method definitions ---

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

    // Install direct zero-copy uplink sink while holding `uplink_serial_mu_`
    // across `set_direct_data_sink` + initial `buf` drain so incoming H2 DATA
    // frames can never overtake pre-adoption buffered bytes!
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
            // Apply natural HTTP backpressure to PacketUp POST workers when
            // `target_fd_` drains slower than incoming POSTs so `target_tx_pending_`
            // never grows past ~2 MiB to OOM!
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

    // Coalesce wave PBUF_RING chunks up to `kMaxDownBatch` (65500B = 4 full
    // 16375B H2 DATA frames = 4 aligned TLS 1.3 records in ONE ::send!).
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

struct TargetProbeCache {
    std::mutex mutex;
    reality::TargetPostHsProfile profile;
    std::atomic<bool> stop{false};
    int active_probe_fd{-1};
};

struct FullConeUdpLeg {
    struct Sink {
        uint64_t token{0};
        std::function<bool(const uint8_t*, size_t)> send;
        std::function<void()> on_leg_closed;
    };
    std::mutex sink_mutex;
    std::vector<Sink> sinks;  // back() is the active reply sink
    std::shared_ptr<MuxSubStream> sub;
};

struct FullConeKey {
    std::string email;
    std::array<uint8_t, 8> global_id{};
    std::string host;
    uint16_t port{0};

    bool operator<(const FullConeKey& o) const {
        return std::tie(email, global_id, host, port) <
               std::tie(o.email, o.global_id, o.host, o.port);
    }
};

}  // namespace

// ======================================================= VlessInbound::Impl ==

struct AuthUuidHash {
    size_t operator()(const std::array<uint8_t, 16>& k) const noexcept {
        uint64_t a = 0, b = 0;
        std::memcpy(&a, k.data(), 8);
        std::memcpy(&b, k.data() + 8, 8);
        uint64_t h = a ^ (b * 0x9e3779b97f4a7c15ULL);
        h ^= h >> 33;
        h *= 0xff51afd7ed558ccdULL;
        h ^= h >> 33;
        return static_cast<size_t>(h);
    }
};

struct UserSnapshot {
    FlatHashMap<std::array<uint8_t, 16>, VlessAccount, AuthUuidHash> by_key;
};

struct VlessInbound::Impl : public std::enable_shared_from_this<Impl> {
    Impl(std::string tag_, Outbound& outbound_, Stats& stats_)
        : tag(std::move(tag_)),
          outbound(outbound_),
          stats(stats_),
          user_snapshot(std::make_shared<UserSnapshot>()),
          probe_cache(std::make_shared<TargetProbeCache>()),
          xhttp_unauth_bytes(std::make_shared<std::atomic<size_t>>(0)) {}

    std::string tag;
    Outbound& outbound;
    Stats& stats;

    std::atomic<int> listen_fd{-1};
    uint16_t bound_port{0};
    std::thread accept_thread;
    std::atomic<bool> stopping{false};
    CompactWorkerPool worker_pool_{128};
    std::atomic<size_t> active_fallbacks{0};

    std::mutex active_fds_mutex;
    FlatHashMap<int, uint8_t> active_fds;
    std::vector<std::weak_ptr<xhttp::H2Connection>> active_h2_conns;

    // Writer-locked, reader-lock-free immutable user directory snapshot.
    std::mutex users_mutex;
    std::map<std::array<uint8_t, 16>, VlessAccount> accounts;
    std::shared_ptr<const UserSnapshot> user_snapshot;

    void publish_user_snapshot_locked() {
        auto snap = std::make_shared<UserSnapshot>();
        for (const auto& [k, v] : accounts) {
            snap->by_key.insert_or_assign(k, v);
        }
        std::atomic_store_explicit(&user_snapshot,
                                   std::shared_ptr<const UserSnapshot>(std::move(snap)),
                                   std::memory_order_release);
    }

    // REALITY & transport settings.
    std::array<uint8_t, 32> private_key{};
    std::set<std::string> server_names;
    std::set<std::array<uint8_t, 8>> short_ids;
    std::string dest_host;
    uint16_t dest_port{};
    VlessListenOptions options;
    bool is_xhttp{false};
    bool has_reality{true};
    std::shared_ptr<enc::ServerState> enc_state;

    // Cached startup post-handshake profile (CCS + NewSessionTicket lengths).
    std::shared_ptr<TargetProbeCache> probe_cache;
    // Time-windowed ClientHello session_id anti-replay cache (replays fall back to dest).
    reality::RealityReplayFilter replay_filter{2 * kMaxTimeDiffSec + 60};

    // Shared XHTTP split-session table across connections (`session_uuid` -> lane).
    std::mutex sessions_mutex;
    FlatHashMap<std::string, std::shared_ptr<XhttpSessionLane>> xhttp_sessions;
    int64_t last_xhttp_sweep_ms{0};
    std::shared_ptr<std::atomic<size_t>> xhttp_unauth_bytes;

    // Shared XUDP FullCone UDP legs keyed by (user, GlobalID, dst_host, dst_port).
    std::mutex fullcone_mutex;
    std::map<FullConeKey, std::shared_ptr<FullConeUdpLeg>> fullcone_legs;
    std::atomic<uint64_t> next_fullcone_token{1};

    void register_fd(int fd) {
        std::lock_guard<std::mutex> lock(active_fds_mutex);
        active_fds.insert_or_assign(fd, 1);
    }

    void unregister_fd(int fd) {
        std::lock_guard<std::mutex> lock(active_fds_mutex);
        active_fds.erase(fd);
    }

    std::shared_ptr<DnsResolver> node_resolver() const {
        if (auto route = outbound.get_node_route(tag)) {
            if (route->dns) return route->dns;
        }
        return outbound.dns();
    }

    bool lookup_account(const vl::Request& req, std::string& out_email,
                        bool& out_use_vision, bool& out_allow_mux_tcp) {
        auto snap = std::atomic_load_explicit(&user_snapshot, std::memory_order_acquire);
        if (!snap) return false;
        const VlessAccount* acc_ptr = snap->by_key.find(vl::auth_uuid_key(req.user_id));
        if (!acc_ptr) return false;
        const VlessAccount& acc = *acc_ptr;

        bool acc_vision = is_vision_flow_name(acc.flow);
        bool req_vision = (req.flow == "xtls-rprx-vision");
        if (!req.flow.empty() && !req_vision) return false;

        if (is_xhttp) {
            // XHTTP requires empty flow on the wire.
            if (!req.flow.empty() || acc_vision) return false;
            out_email = acc.email;
            out_use_vision = false;
            out_allow_mux_tcp = true;
            return true;
        }

        // TCP/RAW inbound:
        if (req.command == vl::CommandUdp) {
            // Standalone VLESS UDP never uses Vision framing; Vision users
            // accept empty-flow CommandUdp per Xray vless/inbound.
            if (!req.flow.empty()) return false;
            out_email = acc.email;
            out_use_vision = false;
            out_allow_mux_tcp = false;
            return true;
        }

        if (req.command == vl::CommandMux) {
            if (acc_vision) {
                // Vision + CommandMux: accept both Vision-framed XUDP and
                // empty-flow XUDP (id=0), while rejecting smuggled TCP over Mux
                // (upstream Xray-core b33b0bc89d).
                out_email = acc.email;
                out_use_vision = req_vision;
                out_allow_mux_tcp = false;
                return true;
            }
            if (!req.flow.empty()) return false;
            out_email = acc.email;
            out_use_vision = false;
            out_allow_mux_tcp = true;
            return true;
        }

        // CommandTcp:
        if (acc_vision) {
            if (!req_vision) return false;
            out_email = acc.email;
            out_use_vision = true;
            out_allow_mux_tcp = false;
            return true;
        }
        if (!req.flow.empty()) return false;
        out_email = acc.email;
        out_use_vision = false;
        out_allow_mux_tcp = false;
        return true;
    }

    std::shared_ptr<XhttpSessionLane> get_xhttp_lane(const std::string& session_id,
                                                     bool claiming_download) {
        if (session_id.empty() || session_id.size() > 128) return nullptr;
        std::lock_guard<std::mutex> lock(sessions_mutex);

        // Fast-path lookup first: avoid O(N) expiry sweep on every packet-up POST!
        const int64_t now_ms = vl::reactor_now_ms();
        if (now_ms - last_xhttp_sweep_ms >= 5000 && !xhttp_sessions.empty()) {
            last_xhttp_sweep_ms = now_ms;
            auto now = std::chrono::steady_clock::now();
            SmallVec<std::shared_ptr<XhttpSessionLane>, 8> expired_lanes;
            xhttp_sessions.erase_if([&](const std::string&,
                                        std::shared_ptr<XhttpSessionLane>& lane) {
                bool is_closed = false;
                bool expired = false;
                {
                    std::lock_guard<std::mutex> llock(lane->mutex);
                    is_closed = lane->closed;
                    expired = !lane->download_claimed &&
                              (now - lane->created_at > lane->pairing_timeout);
                }
                if (is_closed || expired) {
                    expired_lanes.push_back(lane);
                    return true;
                }
                return false;
            });
            for (size_t i = 0; i < expired_lanes.size(); ++i) {
                expired_lanes[i]->close_session();
            }
        }

        std::shared_ptr<XhttpSessionLane> slot;
        if (auto* found = xhttp_sessions.find(session_id)) {
            slot = *found;
        } else {
            if (xhttp_sessions.size() >= kMaxPendingUnauthSessions) {
                size_t pending_unauth = 0;
                xhttp_sessions.for_each(
                    [&](const std::string&, const std::shared_ptr<XhttpSessionLane>& l) {
                        std::lock_guard<std::mutex> llock(l->mutex);
                        if (!l->vless_authenticated && !l->closed) ++pending_unauth;
                    });
                if (pending_unauth >= kMaxPendingUnauthSessions) {
                    return nullptr;
                }
            }
            slot = std::make_shared<XhttpSessionLane>(xhttp_unauth_bytes,
                                                      options.xhttp_pairing_timeout_ms);
            xhttp_sessions.insert_or_assign(session_id, slot);
        }
        if (claiming_download) {
            {
                std::lock_guard<std::mutex> llock(slot->mutex);
                if (slot->download_claimed || slot->closed) return nullptr;
                slot->download_claimed = true;
            }
            slot->cv.notify_all();
        }
        return slot;
    }

    void remove_xhttp_lane(const std::string& session_id,
                           const std::shared_ptr<XhttpSessionLane>& lane) {
        std::lock_guard<std::mutex> lock(sessions_mutex);
        if (auto* found = xhttp_sessions.find(session_id)) {
            if (*found == lane) {
                xhttp_sessions.erase(session_id);
            }
        }
    }

    void serve() {
        auto self = shared_from_this();
        const int lfd = listen_fd.load(std::memory_order_acquire);
        if (lfd < 0) return;
        while (!stopping.load(std::memory_order_acquire)) {
            pollfd pfd{lfd, POLLIN, 0};
            int pr = ::poll(&pfd, 1, 200);
            if (pr < 0) {
                if (errno == EINTR) continue;
                if (stopping.load(std::memory_order_acquire)) break;
                continue;
            }
            if (pr == 0) continue;

            int fd = ::accept(lfd, nullptr, nullptr);
            if (fd < 0) {
                if (stopping.load(std::memory_order_acquire)) break;
                continue;
            }
            static constexpr size_t kMaxInflightHandshakes = 2048;
            if (worker_pool_.inflight_tasks() >= kMaxInflightHandshakes) {
                ::close(fd);
                continue;
            }
            configure_tcp_socket(fd);
            register_fd(fd);
            worker_pool_.submit([self, fd]() {
                bool fd_adopted = false;
                self->handle_connection(fd, fd_adopted);
                if (!fd_adopted) {
                    self->unregister_fd(fd);
                    ::close(fd);
                }
            });
        }
    }

    int effective_fallback_idle_ms() const noexcept {
        return options.fallback_idle_timeout_ms > 0 ? options.fallback_idle_timeout_ms
                                                    : kFallbackIdleMs;
    }

    void fallback_relay(int client_fd, int dest_fd) {
        const size_t max_fb = options.max_concurrent_fallbacks > 0
                                  ? options.max_concurrent_fallbacks
                                  : kMaxConcurrentFallbacks;
        size_t cur_fb = active_fallbacks.load(std::memory_order_relaxed);
        for (;;) {
            if (cur_fb >= max_fb) return;
            if (active_fallbacks.compare_exchange_weak(
                    cur_fb, cur_fb + 1, std::memory_order_acq_rel,
                    std::memory_order_relaxed)) {
                break;
            }
        }
        struct FallbackSlotGuard {
            std::atomic<size_t>& cnt;
            ~FallbackSlotGuard() { cnt.fetch_sub(1, std::memory_order_acq_rel); }
        } fb_guard{active_fallbacks};

        const int idle_limit_ms = effective_fallback_idle_ms();
        uint8_t buf[32 * 1024];
        bool client_eof = false;
        bool dest_eof = false;
        auto now = std::chrono::steady_clock::now();
        auto last_activity = now;
        auto last_client_activity = now;
        auto dest_eof_time = now;

        while (!stopping.load(std::memory_order_relaxed) && !(client_eof && dest_eof)) {
            now = std::chrono::steady_clock::now();
            auto idle_rem =
                std::chrono::milliseconds(idle_limit_ms) -
                std::chrono::duration_cast<std::chrono::milliseconds>(now - last_activity);
            if (idle_rem.count() <= 0) break;

            int wait_ms = static_cast<int>(std::min<int64_t>(idle_rem.count(), 1000));
            if (dest_eof) {
                auto ref_time = std::max(dest_eof_time, last_client_activity);
                auto grace_rem =
                    std::chrono::milliseconds(kFallbackHalfCloseGraceMs) -
                    std::chrono::duration_cast<std::chrono::milliseconds>(now - ref_time);
                if (grace_rem.count() <= 0) break;
                wait_ms = static_cast<int>(std::min<int64_t>(wait_ms, grace_rem.count()));
            }

            pollfd pfds[2];
            nfds_t nfds = 0;
            int cli_idx = -1;
            int dst_idx = -1;
            if (!client_eof) {
                cli_idx = static_cast<int>(nfds);
                pfds[nfds++] = pollfd{client_fd, POLLIN, 0};
            }
            if (!dest_eof) {
                dst_idx = static_cast<int>(nfds);
                pfds[nfds++] = pollfd{dest_fd, POLLIN, 0};
            }
            if (nfds == 0) break;

            int pr = ::poll(pfds, nfds, std::max(1, wait_ms));
            if (pr < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (pr == 0) continue;

            if (cli_idx >= 0 && (pfds[cli_idx].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
                ssize_t n = ::recv(client_fd, buf, sizeof(buf), 0);
                if (n <= 0) {
                    if (n < 0 && errno == EINTR) continue;
                    client_eof = true;
                    ::shutdown(dest_fd, SHUT_WR);
                } else {
                    if (!write_all_fd_timeout(dest_fd, buf, static_cast<size_t>(n),
                                              idle_limit_ms, &stopping)) {
                        break;
                    }
                    last_activity = std::chrono::steady_clock::now();
                    last_client_activity = last_activity;
                }
            }
            if (dst_idx >= 0 && (pfds[dst_idx].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
                ssize_t n = ::recv(dest_fd, buf, sizeof(buf), 0);
                if (n <= 0) {
                    if (n < 0 && errno == EINTR) continue;
                    dest_eof = true;
                    dest_eof_time = std::chrono::steady_clock::now();
                    ::shutdown(client_fd, SHUT_WR);
                } else {
                    if (!write_all_fd_timeout(client_fd, buf, static_cast<size_t>(n),
                                              idle_limit_ms, &stopping)) {
                        break;
                    }
                    last_activity = std::chrono::steady_clock::now();
                }
            }
        }
    }

    bool authenticate_reality(const reality::ClientHello& hello,
                              std::array<uint8_t, reality::kAuthKeyLength>& out_auth_key) {
        if (server_names.count(hello.server_name) == 0) return false;
        if (hello.session_id.size() != 32) return false;
        // Strict single-preferred-share validation (XTLS/REALITY 8cdf7bf9c7).
        if (hello.x25519_share.size() != 32) return false;
        std::array<uint8_t, 32> peer{};
        std::memcpy(peer.data(), hello.x25519_share.data(), 32);
        auto shared = reality::x25519_shared(private_key, peer);
        if (!shared.has_value()) return false;
        auto candidate_key = reality::derive_auth_key(*shared, hello.random.data());
        auto decoded = reality::open_session_auth(candidate_key, hello.random,
                                                  hello.session_id, hello.raw);
        if (!decoded.has_value()) return false;
        uint32_t now = unix_now();
        uint32_t diff = (now >= decoded->unix_time) ? (now - decoded->unix_time)
                                                    : (decoded->unix_time - now);
        if (diff > kMaxTimeDiffSec) return false;
        if (short_ids.count(decoded->short_id) == 0) return false;
        if (!replay_filter.check_and_record(hello.session_id.data(), now)) {
            return false;
        }
        out_auth_key = candidate_key;
        return true;
    }

    void dispatch_generic_vless(ReadChunkFn reader, WriteBytesFn writer,
                                ReadChunkTimeoutFn reader_timeout = {},
                                std::shared_ptr<xhttp::H2Stream> xhttp_down = nullptr,
                                std::shared_ptr<xhttp::H2Stream> xhttp_up = nullptr,
                                std::shared_ptr<XhttpSessionLane> xhttp_lane = nullptr,
                                bool* xhttp_adopted = nullptr,
                                std::function<void()> on_xhttp_teardown = {}) {
        auto auth_lane = xhttp_lane;
        std::function<void()> generic_abort_fn =
            [xdown = xhttp_down, xup = xhttp_up, xlane = xhttp_lane]() {
                if (xlane) xlane->close_session();
                if (xdown) xdown->cancel();
                if (xup && xup != xdown) xup->cancel();
            };
        if (enc_state) {
            // Layered VLESS Encryption inside XHTTP (REALITY or h2c): run
            // server handshake on the logical stream and wrap reader/writer.
            struct StreamPullState {
                ReadChunkFn reader;
                ReadChunkTimeoutFn reader_timeout;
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
                        if (!reader || !reader(buf) || buf.empty()) return false;
                    }
                    return true;
                }
            };
            auto pull = std::make_shared<StreamPullState>();
            pull->reader = reader;
            pull->reader_timeout = reader_timeout;
            auto enc_eng = std::make_shared<enc::SessionEngine>(enc_state);
            auto read_exact = [pull](uint8_t* dst, size_t n) {
                return pull->read_exact(dst, n);
            };
            auto write_all = [writer](const uint8_t* data, size_t n) {
                return writer && writer(data, n);
            };
            if (!enc_eng->handshake_stream(read_exact, write_all, &stopping)) {
                return;
            }
            reader = [enc_eng, read_exact](std::vector<uint8_t>& out) -> bool {
                return enc_eng->read_stream_into(read_exact, out);
            };
            writer = [enc_eng, write_all](const uint8_t* data, size_t len) -> bool {
                return enc_eng->write_stream(write_all, data, len);
            };
            reader_timeout = {};
            xhttp_down = nullptr;
            xhttp_up = nullptr;
            xhttp_lane = nullptr;
            xhttp_adopted = nullptr;
            on_xhttp_teardown = {};
        }

        std::vector<uint8_t> req_buf;
        vl::Request request;
        size_t consumed = 0;
        const auto hdr_deadline =
            std::chrono::steady_clock::now() +
            std::chrono::milliseconds(kVlessHeaderTimeoutMs);
        for (;;) {
            auto st = vl::try_parse_request(req_buf.data(), req_buf.size(),
                                            request, consumed);
            if (st == vl::ParseStatus::Ok) break;
            if (st == vl::ParseStatus::Invalid || req_buf.size() > 1024) return;
            std::vector<uint8_t> chunk;
            if (reader_timeout) {
                auto now = std::chrono::steady_clock::now();
                if (now >= hdr_deadline) return;
                int rem_ms = std::max(
                    1, static_cast<int>(
                           std::chrono::duration_cast<std::chrono::milliseconds>(
                               hdr_deadline - now)
                               .count()));
                if (reader_timeout(chunk, rem_ms) != 1 || chunk.empty()) return;
            } else {
                if (!reader(chunk) || chunk.empty()) return;
            }
            req_buf.insert(req_buf.end(), chunk.begin(), chunk.end());
        }

        std::string email;
        bool use_vision = false;
        bool allow_mux_tcp = false;
        if (!lookup_account(request, email, use_vision, allow_mux_tcp)) {
            return;
        }
        if (auth_lane) {
            auth_lane->mark_authenticated();
        }

        const uint8_t* tail = req_buf.data() + consumed;
        size_t tail_len = req_buf.size() - consumed;

        if (request.command == vl::CommandMux) {
            auto carrier = std::make_shared<VlessServerGenericStream>(
                std::move(reader), std::move(writer), /*is_udp=*/false, tail, tail_len,
                std::move(reader_timeout), nullptr, nullptr, nullptr, nullptr, nullptr,
                std::move(on_xhttp_teardown), std::move(generic_abort_fn));
            serve_mux_carrier(std::move(carrier), email, allow_mux_tcp);
            return;
        }

        bool is_udp = (request.command == vl::CommandUdp);
        auto stream = std::make_shared<VlessServerGenericStream>(
            std::move(reader), std::move(writer), is_udp, tail, tail_len,
            std::move(reader_timeout),
            is_udp ? nullptr : std::move(xhttp_down),
            is_udp ? nullptr : std::move(xhttp_up),
            is_udp ? nullptr : std::move(xhttp_lane),
            /*reactor_owner=*/this, xhttp_adopted, std::move(on_xhttp_teardown),
            std::move(generic_abort_fn));

        Handoff flow{
            tag,
            email,
            Destination{request.host, request.port,
                        is_udp ? Transport::Udp : Transport::Tcp},
            stream,
        };
        (void)outbound.dispatch_node(std::move(flow), stats);
    }

    void serve_mux_carrier(std::shared_ptr<InboundStream> carrier,
                           const std::string& email, bool allow_tcp) {
        struct MuxTargetKey {
            uint8_t addr_type{0};
            uint16_t port{0};
            uint8_t ip[16]{};
            std::string domain;  // empty for IPv4/IPv6 (zero heap alloc!)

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
            std::shared_ptr<MuxSubStream> tcp_stream;
            std::mutex legs_mutex;
            bool closed{false};
            FlatHashMap<MuxTargetKey, AttachedUdpLeg, MuxTargetKeyHash> udp_legs;
            // Single-slot MRU cache inside `legs_mutex` for single-target UDP streams.
            bool has_mru_leg{false};
            MuxTargetKey mru_leg_key{};
            std::shared_ptr<MuxSubStream> mru_leg_sub;
        };

        // Non-blocking per-carrier write queue + dedicated 256 KiB flusher thread:
        // prevents a single stalled Mux/XUDP client socket from ever blocking a
        // shared `VlessRelayShard` reactor loop while propagating TCP backpressure.
        static constexpr size_t kMuxTxHighWaterBytes = 1024 * 1024;
        static constexpr size_t kMuxTxLowWaterBytes = 256 * 1024;
        static constexpr size_t kMuxTxUdpDropWaterBytes = 2 * 1024 * 1024;
        static constexpr size_t kMuxTxHardCapBytes = 8 * 1024 * 1024;
        struct MuxCarrierTx {
            explicit MuxCarrierTx(std::shared_ptr<InboundStream> c,
                                  const std::atomic<bool>* stop_flag)
                : carrier(std::move(c)), inbound_stopping(stop_flag) {}

            std::shared_ptr<InboundStream> carrier;
            const std::atomic<bool>* inbound_stopping{nullptr};
            std::mutex mtx;
            std::condition_variable cv;
            std::condition_variable done_cv;
            ContiguousByteRing ring;
            std::vector<std::function<void()>> drain_waiters;
            bool stopping{false};
            bool failed{false};
            bool writer_done{false};
            CompactThread writer_thread;

            bool start(const std::shared_ptr<MuxCarrierTx>& self) {
                try {
                    writer_thread = CompactThread(
                        [self]() { self->writer_loop(); }, 256 * 1024);
                    return true;
                } catch (const std::system_error&) {
                    return false;
                }
            }

            bool enqueue(const uint8_t* hdr, size_t hdr_len,
                         const uint8_t* len_be2,
                         const uint8_t* payload, size_t payload_len,
                         bool is_lossy_udp) {
                const size_t total =
                    hdr_len + (len_be2 != nullptr ? 2 : 0) + payload_len;
                bool abort_carrier = false;
                std::vector<std::function<void()>> fail_waiters;
                {
                    std::lock_guard<std::mutex> lock(mtx);
                    if (stopping || failed) return false;
                    if (is_lossy_udp && ring.size() + total > kMuxTxUdpDropWaterBytes) {
                        return true;
                    }
                    if (ring.size() + total > kMuxTxHardCapBytes) {
                        failed = true;
                        ring.release();
                        fail_waiters.swap(drain_waiters);
                        abort_carrier = true;
                    } else {
                        const bool was_empty = ring.empty();
                        if (hdr_len > 0 && hdr != nullptr) ring.append(hdr, hdr_len);
                        if (len_be2 != nullptr) ring.append(len_be2, 2);
                        if (payload_len > 0 && payload != nullptr) {
                            ring.append(payload, payload_len);
                        }
                        if (was_empty) cv.notify_one();
                        return true;
                    }
                }
                cv.notify_all();
                if (abort_carrier && carrier) carrier->abort();
                for (auto& cb : fail_waiters) {
                    if (cb) cb();
                }
                return false;
            }

            bool pause_if_high_water(std::function<void()> on_low_water) {
                std::lock_guard<std::mutex> lock(mtx);
                if (stopping || failed || ring.size() < kMuxTxHighWaterBytes) {
                    return false;
                }
                drain_waiters.push_back(std::move(on_low_water));
                return true;
            }

            void finish_writer() {
                std::vector<std::function<void()>> rem_waiters;
                {
                    std::lock_guard<std::mutex> lock(mtx);
                    writer_done = true;
                    rem_waiters.swap(drain_waiters);
                }
                done_cv.notify_all();
                for (auto& cb : rem_waiters) {
                    if (cb) cb();
                }
            }

            void writer_loop() {
                AlignedRawBuf batch(65536);
                for (;;) {
                    size_t take = 0;
                    std::vector<std::function<void()>> to_resume;
                    {
                        std::unique_lock<std::mutex> lock(mtx);
                        cv.wait(lock, [&]() {
                            return stopping || failed || !ring.empty();
                        });
                        if (failed || (stopping && ring.empty())) break;
                        take = ring.pop(batch.data(), 65536);
                        if (ring.size() <= kMuxTxLowWaterBytes && !drain_waiters.empty()) {
                            to_resume.swap(drain_waiters);
                        }
                    }
                    for (auto& cb : to_resume) {
                        if (cb) cb();
                    }
                    if (take > 0) {
                        if (!carrier || carrier->write(batch.data(), take) != take) {
                            std::vector<std::function<void()>> fail_waiters;
                            {
                                std::lock_guard<std::mutex> lock(mtx);
                                failed = true;
                                ring.release();
                                fail_waiters.swap(drain_waiters);
                            }
                            if (carrier) carrier->abort();
                            for (auto& cb : fail_waiters) {
                                if (cb) cb();
                            }
                            finish_writer();
                            return;
                        }
                    }
                }
                finish_writer();
            }

            void shutdown_and_join() {
                const bool fast_abort =
                    inbound_stopping &&
                    inbound_stopping->load(std::memory_order_acquire);
                bool need_abort = fast_abort;
                std::vector<std::function<void()>> rem_waiters;
                {
                    std::unique_lock<std::mutex> lock(mtx);
                    stopping = true;
                    if (fast_abort) {
                        failed = true;
                        ring.release();
                    }
                    cv.notify_all();
                    if (!fast_abort && !writer_done) {
                        if (!done_cv.wait_for(lock, std::chrono::milliseconds(250),
                                              [&]() { return writer_done; })) {
                            failed = true;
                            ring.release();
                            need_abort = true;
                        }
                    }
                    rem_waiters.swap(drain_waiters);
                }
                if (need_abort && carrier) carrier->abort();
                for (auto& cb : rem_waiters) {
                    if (cb) cb();
                }
                if (writer_thread.is_current_thread()) {
                    writer_thread.detach();
                } else if (writer_thread.joinable()) {
                    writer_thread.join();
                }
            }
        };
        auto tx_state = std::make_shared<MuxCarrierTx>(carrier, &stopping);
        if (!tx_state->start(tx_state)) return;
        struct MuxTxGuard {
            std::shared_ptr<MuxCarrierTx> tx;
            ~MuxTxGuard() {
                if (tx) tx->shutdown_and_join();
            }
        } tx_guard{tx_state};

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

        auto close_mux_session = [&](const std::shared_ptr<MuxSessionState>& sess) {
            if (!sess) return;
            if (sess->tcp_stream) sess->tcp_stream->close_from_peer();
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
                    attached.sub->close_from_peer();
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

            // Format string host ONLY on new leg creation (never per packet!).
            std::string dst_host;
            if (preformatted_host != nullptr && !preformatted_host->empty()) {
                dst_host = *preformatted_host;
            } else if (!vl::format_mux_addr(key.addr_type, raw_addr_ptr, raw_addr_len,
                                            dst_host)) {
                return nullptr;
            }
            const uint16_t dst_port = key.port;

            // Pre-encode invariant binary reply header ONCE for this UDP leg!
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
                    close_mux_session(*sp);
                    sessions.erase(frame.id);
                    if (has_mru_sess && mru_sid == frame.id) {
                        has_mru_sess = false;
                        mru_sess.reset();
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
                    close_mux_session(*prev);
                    sessions.erase(frame.id);
                    if (has_mru_sess && mru_sid == frame.id) {
                        has_mru_sess = false;
                        mru_sess.reset();
                    }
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
                    auto sub = std::make_shared<MuxSubStream>(
                        /*is_udp=*/false,
                        [send_mux_raw_payload, tcp_hdr](const uint8_t* d, size_t n) -> bool {
                            size_t off = 0;
                            while (off < n) {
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
                        [send_mux_ctrl, sid]() {
                            (void)send_mux_ctrl(sid, vl::kMuxStatusEnd, 0);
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
            close_mux_session(sess);
        });
    }

    void serve_xhttp_stream(std::shared_ptr<xhttp::H2Stream> stream) {
        std::string method = stream->header(":method").value_or("");
        std::string path = stream->header(":path").value_or("");
        auto cls = xhttp::classify_request(options.xhttp_path, options.xhttp_mode,
                                           method, path);
        if (!cls.ok) {
            (void)stream->send_response_headers(cls.http_error_status, {}, true);
            return;
        }

        auto resp_headers = xhttp::build_response_headers(
            cls.classified.kind, method,
            stream->header("origin").value_or(""),
            method == "OPTIONS" ? stream->header("access-control-request-method").value_or("")
                                : std::string{},
            method == "OPTIONS" ? stream->header("access-control-request-headers").value_or("")
                                : std::string{});

        switch (cls.classified.kind) {
            case xhttp::RequestKindTag::Preflight: {
                (void)stream->send_response_headers(200, resp_headers, true);
                return;
            }
            case xhttp::RequestKindTag::StreamOne: {
                if (!stream->send_response_headers(200, resp_headers, false)) return;
                auto reader = [stream](std::vector<uint8_t>& out) -> bool {
                    out.resize(32768);
                    bool failed = false;
                    size_t n = stream->read_body(out.data(), out.size(), failed);
                    if (failed || n == 0) {
                        out.clear();
                        return false;
                    }
                    out.resize(n);
                    return true;
                };
                auto reader_timeout = [stream](std::vector<uint8_t>& out,
                                               int timeout_ms) -> int {
                    out.resize(32768);
                    bool failed = false;
                    int64_t n =
                        stream->read_body_timeout(out.data(), out.size(), timeout_ms, failed);
                    if (n == -1) {
                        out.clear();
                        return -1;
                    }
                    if (failed || n == 0) {
                        out.clear();
                        return 0;
                    }
                    out.resize(static_cast<size_t>(n));
                    return 1;
                };
                auto writer = [stream](const uint8_t* data, size_t len) -> bool {
                    return stream->write_body(data, len, false);
                };
                bool adopted = false;
                dispatch_generic_vless(std::move(reader), std::move(writer),
                                       std::move(reader_timeout),
                                       enc_state ? nullptr : stream,
                                       enc_state ? nullptr : stream,
                                       nullptr,
                                       enc_state ? nullptr : &adopted);
                if (!adopted) {
                    (void)stream->close_write();
                }
                return;
            }
            case xhttp::RequestKindTag::Download: {
                const std::string& sid = cls.classified.session_id;
                auto lane = get_xhttp_lane(sid, /*claiming_download=*/true);
                if (!lane) {
                    (void)stream->send_response_headers(409, resp_headers, true);
                    return;
                }
                if (!stream->send_response_headers(200, resp_headers, false)) {
                    lane->close_session();
                    remove_xhttp_lane(sid, lane);
                    return;
                }
                {
                    std::lock_guard<std::mutex> lock(lane->mutex);
                    lane->down_stream = stream;
                }
                stream->set_close_callback([wlane = std::weak_ptr<XhttpSessionLane>(lane)]() {
                    if (auto l = wlane.lock()) {
                        l->close_session();
                    }
                });
                auto reader = [lane](std::vector<uint8_t>& out) -> bool {
                    return lane->read_uplink_chunk(out);
                };
                auto reader_timeout = [lane](std::vector<uint8_t>& out,
                                             int timeout_ms) -> int {
                    return lane->read_uplink_chunk_timeout(out, timeout_ms);
                };
                auto writer = [lane](const uint8_t* data, size_t len) -> bool {
                    return lane->write_downlink(data, len);
                };
                bool adopted = false;
                auto self = shared_from_this();
                dispatch_generic_vless(
                    std::move(reader), std::move(writer), std::move(reader_timeout),
                    enc_state ? nullptr : stream, nullptr,
                    enc_state ? nullptr : lane,
                    enc_state ? nullptr : &adopted,
                    [wself = std::weak_ptr<Impl>(self), sid, lane]() {
                        if (auto s = wself.lock()) {
                            s->remove_xhttp_lane(sid, lane);
                        }
                    });
                if (!adopted) {
                    lane->close_session();
                    remove_xhttp_lane(sid, lane);
                }
                return;
            }
            case xhttp::RequestKindTag::StreamUp: {
                const std::string& sid = cls.classified.session_id;
                auto lane = get_xhttp_lane(sid, /*claiming_download=*/false);
                if (!lane || !lane->attach_stream_up(stream)) {
                    (void)stream->send_response_headers(409, resp_headers, true);
                    return;
                }
                auto self = shared_from_this();
                std::weak_ptr<xhttp::H2Stream> wstream = stream;
                stream->set_close_callback(
                    [wself = std::weak_ptr<Impl>(self), sid,
                     wlane = std::weak_ptr<XhttpSessionLane>(lane), wstream]() {
                        bool clean_eof = false;
                        if (auto sp = wstream.lock()) {
                            clean_eof = sp->is_recv_eof();
                        }
                        if (auto l = wlane.lock()) {
                            if (l->on_up_stream_closed(clean_eof)) {
                                if (auto s = wself.lock()) {
                                    s->remove_xhttp_lane(sid, l);
                                }
                            }
                        }
                    });
                if (!stream->send_response_headers(200, resp_headers, false)) {
                    lane->close_session();
                    remove_xhttp_lane(sid, lane);
                    return;
                }
                bool timed_out_unpaired = false;
                if (lane->wait_stream_up_until_closed(timed_out_unpaired)) {
                    (void)stream->close_write();
                } else if (timed_out_unpaired) {
                    remove_xhttp_lane(sid, lane);
                    stream->cancel();
                }
                return;
            }
            case xhttp::RequestKindTag::PacketUp: {
                const std::string& sid = cls.classified.session_id;
                thread_local AlignedRawBuf tl_post_buf;
                size_t body_len = 0;
                auto bstat = stream->read_all_body_raw(kMaxPacketUpPostBytes,
                                                       tl_post_buf, body_len);
                if (bstat == xhttp::ReadBodyStatus::TooLarge) {
                    (void)stream->send_response_headers(413, resp_headers, true);
                    return;
                }
                if (bstat != xhttp::ReadBodyStatus::Ok) {
                    (void)stream->send_response_headers(400, resp_headers, true);
                    return;
                }
                auto lane = get_xhttp_lane(sid, /*claiming_download=*/false);
                if (!lane || !lane->push_packet_raw(cls.classified.seq,
                                                    tl_post_buf.data(), body_len)) {
                    (void)stream->send_response_headers(409, resp_headers, true);
                    return;
                }
                if (tl_post_buf.capacity() > 262144) {
                    tl_post_buf.shrink_to(65536);
                }
                (void)stream->send_response_headers(200, resp_headers, true);
                return;
            }
        }
    }

    void handle_connection(int fd, bool& fd_adopted) {
        if (!has_reality && is_xhttp) {
            // Raw TCP XHTTP (h2c): skip REALITY and serve prior-knowledge HTTP/2.
            auto self = shared_from_this();
            struct OwnedH2Fd {
                int fd{-1};
                std::weak_ptr<Impl> owner;
                ~OwnedH2Fd() {
                    if (fd >= 0) {
                        if (auto s = owner.lock()) s->unregister_fd(fd);
                        ::close(fd);
                        fd = -1;
                    }
                }
            };
            auto owned_fd = std::make_shared<OwnedH2Fd>();
            owned_fd->fd = fd;
            owned_fd->owner = self;
            fd_adopted = true;

            xhttp::ByteTransport h2_io;
            h2_io.read_chunk = [owned_fd](std::vector<uint8_t>& out) -> bool {
                out.resize(32768);
                for (;;) {
                    ssize_t n = ::recv(owned_fd->fd, out.data(), out.size(), 0);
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
            h2_io.write_all = [owned_fd](const uint8_t* data, size_t len) -> bool {
                return write_all_fd(owned_fd->fd, data, len);
            };
            h2_io.close_transport = [owned_fd]() {
                if (owned_fd->fd >= 0) ::shutdown(owned_fd->fd, SHUT_RDWR);
            };
            auto h2_conn = xhttp::H2Connection::create_server(std::move(h2_io));
            if (!h2_conn) return;
            {
                std::lock_guard<std::mutex> lock(active_fds_mutex);
                if (active_h2_conns.size() >= 64) {
                    std::erase_if(active_h2_conns, [](const auto& w) { return w.expired(); });
                }
                active_h2_conns.push_back(h2_conn);
            }
            while (!stopping.load(std::memory_order_relaxed)) {
                auto stream = h2_conn->accept_stream();
                if (!stream) break;
                worker_pool_.submit([self, stream = std::move(stream)]() {
                    self->serve_xhttp_stream(stream);
                });
            }
            h2_conn->shutdown();
            return;
        }

        if (!has_reality && enc_state) {
            // Raw TCP + VLESS Post-Quantum Encryption (`mlkem768x25519plus`):
            // zero-copy reactor + parallel AEAD + SOCKHASH/splice or header-only XOR.
            auto enc_eng = std::make_shared<enc::SessionEngine>(enc_state);
            if (!enc_eng->handshake_fd(fd, &stopping, kInitialReadTimeoutMs,
                                       kInitialInterChunkTimeoutMs)) {
                return;
            }
            std::vector<uint8_t> req_buf;
            std::vector<uint8_t> rec_scratch;
            vl::Request request;
            size_t consumed = 0;
            const auto vless_hdr_deadline =
                std::chrono::steady_clock::now() +
                std::chrono::milliseconds(kVlessHeaderTimeoutMs);
            for (;;) {
                auto st = vl::try_parse_request(req_buf.data(), req_buf.size(),
                                                request, consumed);
                if (st == vl::ParseStatus::Ok) break;
                if (st == vl::ParseStatus::Invalid || req_buf.size() > 1024) return;
                auto now = std::chrono::steady_clock::now();
                if (now >= vless_hdr_deadline) return;
                int rem_ms = std::max(
                    1, static_cast<int>(
                           std::chrono::duration_cast<std::chrono::milliseconds>(
                               vless_hdr_deadline - now)
                               .count()));
                if (enc_eng->read_client_into_timeout(fd, rec_scratch, rem_ms) != 1) return;
                req_buf.insert(req_buf.end(), rec_scratch.begin(), rec_scratch.end());
            }

            std::string email;
            bool use_vision = false;
            bool allow_mux_tcp = false;
            if (!lookup_account(request, email, use_vision, allow_mux_tcp)) {
                return;
            }
            const uint8_t* tail = req_buf.data() + consumed;
            size_t tail_len = req_buf.size() - consumed;

            if (request.command == vl::CommandUdp) {
                auto reader = [enc_eng, fd](std::vector<uint8_t>& out) -> bool {
                    return enc_eng->read_client_into(fd, out);
                };
                auto writer = [enc_eng, fd](const uint8_t* data, size_t len) -> bool {
                    return enc_eng->write_client(fd, data, len);
                };
                auto stream = std::make_shared<VlessServerGenericStream>(
                    std::move(reader), std::move(writer), /*is_udp=*/true, tail, tail_len,
                    ReadChunkTimeoutFn{}, nullptr, nullptr, nullptr, nullptr, nullptr,
                    std::function<void()>{},
                    [fd]() { if (fd >= 0) ::shutdown(fd, SHUT_RDWR); });
                Handoff flow{tag, email,
                             Destination{request.host, request.port, Transport::Udp},
                             stream};
                (void)outbound.dispatch_node(std::move(flow), stats);
                return;
            }

            if (request.command == vl::CommandMux) {
                auto carrier = std::make_shared<VlessServerTcpStream>(
                    fd, nullptr, request.user_id, use_vision, tail, tail_len,
                    nullptr, nullptr, std::function<void(int)>{}, enc_eng);
                serve_mux_carrier(std::move(carrier), email, allow_mux_tcp);
                return;
            }

            auto self = shared_from_this();
            auto stream = std::make_shared<VlessServerTcpStream>(
                fd, nullptr, request.user_id, use_vision, tail, tail_len,
                /*reactor_owner=*/this, &fd_adopted,
                [wself = std::weak_ptr<Impl>(self)](int closed_fd) {
                    if (auto s = wself.lock()) s->unregister_fd(closed_fd);
                },
                enc_eng);
            Handoff flow{tag, email,
                         Destination{request.host, request.port, Transport::Tcp},
                         stream};
            (void)outbound.dispatch_node(std::move(flow), stats);
            return;
        }

        int dest = dial_tcp_endpoint(dest_host, dest_port, node_resolver());
        if (dest < 0) return;
        struct FdCloser {
            int fd{-1};
            ~FdCloser() {
                if (fd >= 0) ::close(fd);
            }
            void close_now() {
                if (fd >= 0) {
                    ::close(fd);
                    fd = -1;
                }
            }
        } dest_guard{dest};

        // 1. Read client's initial bytes, checking for a REALITY ClientHello
        //    and falling back immediately to `dest` on non-TLS active probes.
        //    Bound total ClientHello read tightly (5s total, 2s inter-chunk once
        //    partial bytes arrive) so partial probes forward promptly to `dest`.
        std::vector<uint8_t> first_flight;
        reality::ClientHello hello;
        reality::HelloParseStatus parse_status = reality::HelloParseStatus::NeedMore;

        auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::milliseconds(kInitialReadTimeoutMs);
        while (parse_status == reality::HelloParseStatus::NeedMore) {
            auto now = std::chrono::steady_clock::now();
            if (now >= deadline) break;
            int rem_ms = static_cast<int>(
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
            int wait_ms = first_flight.empty()
                              ? std::max(1, rem_ms)
                              : std::max(1, std::min(rem_ms, kInitialInterChunkTimeoutMs));
            pollfd pfd{fd, POLLIN, 0};
            int pr = ::poll(&pfd, 1, wait_ms);
            if (pr < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (pr == 0) break;

            uint8_t chunk[16 * 1024];
            ssize_t n = ::recv(fd, chunk, sizeof(chunk), 0);
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (n == 0) break;
            first_flight.insert(first_flight.end(), chunk, chunk + n);
            if (first_flight.size() > 64 * 1024) {
                parse_status = reality::HelloParseStatus::Invalid;
                break;
            }
            parse_status = reality::try_parse_client_hello(
                first_flight.data(), first_flight.size(), hello);
        }

        if (first_flight.empty()) return;

        if (parse_status != reality::HelloParseStatus::Ok) {
            if (write_all_fd_timeout(dest, first_flight.data(), first_flight.size(),
                                     effective_fallback_idle_ms(), &stopping)) {
                fallback_relay(fd, dest);
            }
            return;
        }

        // Tee the ClientHello record(s) to `dest`.
        if (!write_all_fd_timeout(dest, first_flight.data(), hello.wire_consumed,
                                  effective_fallback_idle_ms(), &stopping)) {
            return;
        }

        std::array<uint8_t, reality::kAuthKeyLength> auth_key{};
        if (!authenticate_reality(hello, auth_key)) {
            if (hello.wire_consumed < first_flight.size()) {
                if (!write_all_fd_timeout(dest, first_flight.data() + hello.wire_consumed,
                                          first_flight.size() - hello.wire_consumed,
                                          effective_fallback_idle_ms(), &stopping)) {
                    return;
                }
            }
            fallback_relay(fd, dest);
            return;
        }

        // 2. Authenticated REALITY TLS 1.3 handshake.
        size_t wire_consumed = hello.wire_consumed;
        auto engine =
            std::make_shared<reality::SessionEngine>(private_key, std::move(hello), auth_key);
        if (is_xhttp) {
            engine->set_alpn({"h2"}, /*require_if_offered=*/true);
        } else {
            engine->set_alpn({"h2", "http/1.1"}, /*require_if_offered=*/false);
        }
        {
            std::lock_guard<std::mutex> plock(probe_cache->mutex);
            if (probe_cache->profile.probed) {
                engine->set_target_post_hs(probe_cache->profile);
            }
        }
        if (wire_consumed < first_flight.size()) {
            engine->seed_client_wire(first_flight.data() + wire_consumed,
                                     first_flight.size() - wire_consumed);
        }

        std::vector<uint8_t> captured_dest;
        auto outcome = engine->run_ex(fd, dest, captured_dest);
        if (outcome == reality::HandshakeOutcome::ForwardDest) {
            const int fb_timeout = effective_fallback_idle_ms();
            if (!captured_dest.empty() &&
                !write_all_fd_timeout(fd, captured_dest.data(), captured_dest.size(),
                                      fb_timeout, &stopping)) {
                return;
            }
            if (wire_consumed < first_flight.size() &&
                !write_all_fd_timeout(dest, first_flight.data() + wire_consumed,
                                      first_flight.size() - wire_consumed,
                                      fb_timeout, &stopping)) {
                return;
            }
            fallback_relay(fd, dest);
            return;
        }
        if (outcome != reality::HandshakeOutcome::Ok) {
            return;
        }
        dest_guard.close_now();

        // 3. Transport dispatch: XHTTP (H2) vs TCP (XTLS-Vision / UDP).
        if (is_xhttp) {
            auto self = shared_from_this();
            struct OwnedH2Fd {
                int fd{-1};
                std::weak_ptr<Impl> owner;
                ~OwnedH2Fd() {
                    if (fd >= 0) {
                        if (auto s = owner.lock()) s->unregister_fd(fd);
                        ::close(fd);
                        fd = -1;
                    }
                }
            };
            auto owned_fd = std::make_shared<OwnedH2Fd>();
            owned_fd->fd = fd;
            owned_fd->owner = self;
            fd_adopted = true;

            xhttp::ByteTransport h2_io;
            h2_io.read_chunk = [engine, owned_fd](std::vector<uint8_t>& out) -> bool {
                return engine->read_client_into(owned_fd->fd, out);
            };
            h2_io.read_span = [engine, owned_fd](const uint8_t*& ptr, size_t& len) -> bool {
                return engine->read_client_span(owned_fd->fd, ptr, len);
            };
            h2_io.write_all = [engine, owned_fd](const uint8_t* data, size_t len) -> bool {
                return engine->write_client(owned_fd->fd, data, len);
            };
            h2_io.write_prefix = [engine, owned_fd](const uint8_t* p1, size_t n1,
                                                    const uint8_t* p2, size_t n2) -> bool {
                return engine->write_client_prefix(owned_fd->fd, p1, n1, p2, n2);
            };
            h2_io.write_h2_data = [engine, owned_fd](uint32_t sid, uint8_t final_flags,
                                                     const uint8_t* data, size_t len,
                                                     size_t max_frame) -> bool {
                return engine->write_client_h2_data(owned_fd->fd, sid, final_flags,
                                                    data, len, max_frame);
            };
            h2_io.close_transport = [owned_fd]() {
                if (owned_fd->fd >= 0) ::shutdown(owned_fd->fd, SHUT_RDWR);
            };

            auto h2_conn = xhttp::H2Connection::create_server(std::move(h2_io));
            if (!h2_conn) return;
            {
                std::lock_guard<std::mutex> lock(active_fds_mutex);
                if (active_h2_conns.size() >= 64) {
                    std::erase_if(active_h2_conns, [](const auto& w) {
                        return w.expired();
                    });
                }
                active_h2_conns.push_back(h2_conn);
            }

            // Dispatch H2 streams through the reusable CompactWorkerPool (ZERO
            // per-stream pthread_create/join), and run already-complete packet-up
            // POSTs inline on this loop thread for zero wakeup latency!
            while (!stopping.load(std::memory_order_relaxed)) {
                auto stream = h2_conn->accept_stream();
                if (!stream) break;
                if (stream->is_recv_eof()) {
                    // Check if it's a one-shot packet-up POST or preflight so we
                    // process it inline with zero thread handoff!
                    std::string method = stream->header(":method").value_or("");
                    if (method == "POST" || method == "OPTIONS") {
                        std::string path = stream->header(":path").value_or("");
                        auto cls = xhttp::classify_request(options.xhttp_path,
                                                           options.xhttp_mode, method, path);
                        if (!cls.ok ||
                            cls.classified.kind == xhttp::RequestKindTag::PacketUp ||
                            cls.classified.kind == xhttp::RequestKindTag::Preflight) {
                            serve_xhttp_stream(std::move(stream));
                            continue;
                        }
                    }
                }
                worker_pool_.submit([self, stream = std::move(stream)]() {
                    self->serve_xhttp_stream(stream);
                });
            }
            h2_conn->shutdown();
            return;
        }

        // Layered REALITY + TCP + VLESS Encryption (`DirectMode::KeepOuter`):
        // strip inner AEAD on Vision kCommandDirect while keeping outer REALITY active.
        if (enc_state) {
            struct LayeredPull {
                std::shared_ptr<reality::SessionEngine> eng;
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
                        if (!eng->read_client_into(fd, buf) || buf.empty()) return false;
                    }
                    return true;
                }
            };
            auto pull = std::make_shared<LayeredPull>();
            pull->eng = engine;
            pull->fd = fd;
            auto enc_eng = std::make_shared<enc::SessionEngine>(enc_state);
            auto read_exact = [pull](uint8_t* dst, size_t n) {
                return pull->read_exact(dst, n);
            };
            auto write_all = [engine, fd](const uint8_t* data, size_t n) {
                return engine->write_client(fd, data, n);
            };
            if (!enc_eng->handshake_stream(read_exact, write_all, &stopping)) {
                return;
            }
            std::vector<uint8_t> req_buf;
            std::vector<uint8_t> rec_scratch;
            vl::Request request;
            size_t consumed = 0;
            for (;;) {
                auto st = vl::try_parse_request(req_buf.data(), req_buf.size(),
                                                request, consumed);
                if (st == vl::ParseStatus::Ok) break;
                if (st == vl::ParseStatus::Invalid || req_buf.size() > 1024) return;
                if (!enc_eng->read_stream_into(read_exact, rec_scratch) || rec_scratch.empty()) return;
                req_buf.insert(req_buf.end(), rec_scratch.begin(), rec_scratch.end());
            }
            std::string email;
            bool use_vision = false;
            bool allow_mux_tcp = false;
            if (!lookup_account(request, email, use_vision, allow_mux_tcp)) return;
            const uint8_t* tail = req_buf.data() + consumed;
            size_t tail_len = req_buf.size() - consumed;
            const bool keep_xor = (enc_eng->xor_mode() == enc::XorMode::Random);
            auto direct_read = std::make_shared<std::atomic<bool>>(false);
            auto direct_write = std::make_shared<std::atomic<bool>>(false);
            auto vision = use_vision ? std::make_unique<vision::VisionCodec>(request.user_id)
                                     : nullptr;
            auto v_ptr = std::shared_ptr<vision::VisionCodec>(std::move(vision));
            auto enc_w_mu = std::make_shared<std::mutex>();
            auto resp_pending = std::make_shared<bool>(true);
            if (v_ptr && tail_len > 0) {
                bool sw = false;
                v_ptr->push_wire(tail, tail_len, sw);
                if (sw) direct_read->store(true, std::memory_order_release);
                tail = nullptr;
                tail_len = 0;
            }
            auto inner_reader = [enc_eng, read_exact, pull, direct_read, keep_xor, v_ptr](
                                    std::vector<uint8_t>& out) -> bool {
                if (v_ptr && v_ptr->has_plain()) {
                    out.resize(16384);
                    size_t n = v_ptr->pop_plain(out.data(), out.size());
                    out.resize(n);
                    return n > 0;
                }
                if (direct_read->load(std::memory_order_acquire)) {
                    if (pull->pos < pull->buf.size()) {
                        out.assign(pull->buf.data() + pull->pos, pull->buf.data() + pull->buf.size());
                        pull->buf.clear();
                        pull->pos = 0;
                    } else if (!pull->eng->read_client_into(pull->fd, out)) {
                        return false;
                    }
                    if (keep_xor && !out.empty()) {
                        enc_eng->xor_filter().rx_xor_inplace(out.data(), out.size());
                    }
                    return true;
                }
                if (!v_ptr || v_ptr->unpad_finished()) {
                    return enc_eng->read_stream_into(read_exact, out);
                }
                for (;;) {
                    if (v_ptr->has_plain()) {
                        out.resize(16384);
                        size_t n = v_ptr->pop_plain(out.data(), out.size());
                        out.resize(n);
                        return n > 0;
                    }
                    std::vector<uint8_t> tmp;
                    if (!enc_eng->read_stream_into(read_exact, tmp)) return false;
                    bool sw = false;
                    v_ptr->push_wire(tmp.data(), tmp.size(), sw);
                    if (sw) direct_read->store(true, std::memory_order_release);
                    if (v_ptr->has_plain()) {
                        out.resize(16384);
                        size_t n = v_ptr->pop_plain(out.data(), out.size());
                        out.resize(n);
                        return n > 0;
                    }
                    if (sw) {
                        out.clear();
                        return true;
                    }
                }
            };
            auto inner_writer = [enc_eng, write_all, direct_write, keep_xor, v_ptr,
                                 enc_w_mu, resp_pending](
                                    const uint8_t* data, size_t len) -> bool {
                std::lock_guard<std::mutex> lock(*enc_w_mu);
                const uint8_t* pfx = nullptr;
                size_t pfx_len = 0;
                if (*resp_pending) {
                    *resp_pending = false;
                    if (v_ptr && len >= 2 && data[0] == vl::kVersion && data[1] == 0) {
                        pfx = data;
                        pfx_len = 2;
                        data += 2;
                        len -= 2;
                    }
                }
                if (direct_write->load(std::memory_order_acquire)) {
                    if (!keep_xor) return write_all(data, len);
                    std::vector<uint8_t> tmp(data, data + len);
                    enc_eng->xor_filter().tx_xor_inplace(tmp.data(), tmp.size());
                    return write_all(tmp.data(), tmp.size());
                }
                if (!v_ptr || !v_ptr->writer_is_padding()) {
                    return pfx_len > 0
                               ? enc_eng->write_stream_prefix(write_all, pfx, pfx_len, data, len)
                               : enc_eng->write_stream(write_all, data, len);
                }
                bool sw = false;
                AlignedRawBuf scratch;
                size_t framed_len = 0;
                const uint8_t* tail_ptr = nullptr;
                size_t tail_len = 0;
                v_ptr->seal_write_into(data, len, scratch, framed_len, tail_ptr,
                                       tail_len, sw, pfx, pfx_len);
                if (!enc_eng->write_stream(write_all, scratch.data(), framed_len)) return false;
                if (sw) {
                    direct_write->store(true, std::memory_order_release);
                    if (tail_len > 0) {
                        if (!keep_xor) return write_all(tail_ptr, tail_len);
                        std::vector<uint8_t> tmp(tail_ptr, tail_ptr + tail_len);
                        enc_eng->xor_filter().tx_xor_inplace(tmp.data(), tmp.size());
                        return write_all(tmp.data(), tmp.size());
                    }
                }
                return true;
            };
            auto fd_abort_fn = [fd]() {
                if (fd >= 0) ::shutdown(fd, SHUT_RDWR);
            };
            if (request.command == vl::CommandMux) {
                auto carrier = std::make_shared<VlessServerGenericStream>(
                    std::move(inner_reader), std::move(inner_writer),
                    /*is_udp=*/false, tail, tail_len, ReadChunkTimeoutFn{},
                    nullptr, nullptr, nullptr, nullptr, nullptr,
                    std::function<void()>{}, std::move(fd_abort_fn));
                serve_mux_carrier(std::move(carrier), email, allow_mux_tcp);
                return;
            }
            bool is_udp = (request.command == vl::CommandUdp);
            auto stream = std::make_shared<VlessServerGenericStream>(
                std::move(inner_reader), std::move(inner_writer),
                is_udp, tail, tail_len, ReadChunkTimeoutFn{},
                nullptr, nullptr, nullptr, nullptr, nullptr,
                std::function<void()>{}, std::move(fd_abort_fn));
            Handoff flow{tag, email,
                         Destination{request.host, request.port,
                                     is_udp ? Transport::Udp : Transport::Tcp},
                         stream};
            (void)outbound.dispatch_node(std::move(flow), stats);
            return;
        }

        // TCP / RAW carrier: read VLESS request header over outer TLS 1.3 (15s deadline).
        std::vector<uint8_t> req_buf;
        std::vector<uint8_t> rec_scratch;
        vl::Request request;
        size_t consumed = 0;
        const auto vless_hdr_deadline =
            std::chrono::steady_clock::now() +
            std::chrono::milliseconds(kVlessHeaderTimeoutMs);
        for (;;) {
            auto st = vl::try_parse_request(req_buf.data(), req_buf.size(),
                                            request, consumed);
            if (st == vl::ParseStatus::Ok) break;
            if (st == vl::ParseStatus::Invalid || req_buf.size() > 1024) return;
            auto now = std::chrono::steady_clock::now();
            if (now >= vless_hdr_deadline) return;
            int rem_ms = std::max(
                1, static_cast<int>(
                       std::chrono::duration_cast<std::chrono::milliseconds>(
                           vless_hdr_deadline - now)
                           .count()));
            if (engine->read_client_into_timeout(fd, rec_scratch, rem_ms) != 1) return;
            req_buf.insert(req_buf.end(), rec_scratch.begin(), rec_scratch.end());
        }

        std::string email;
        bool use_vision = false;
        bool allow_mux_tcp = false;
        if (!lookup_account(request, email, use_vision, allow_mux_tcp)) {
            return;
        }

        const uint8_t* tail = req_buf.data() + consumed;
        size_t tail_len = req_buf.size() - consumed;

        if (request.command == vl::CommandUdp) {
            auto reader = [engine, fd](std::vector<uint8_t>& out) -> bool {
                return engine->read_client_into(fd, out);
            };
            auto writer = [engine, fd](const uint8_t* data, size_t len) -> bool {
                return engine->write_client(fd, data, len);
            };
            auto stream = std::make_shared<VlessServerGenericStream>(
                std::move(reader), std::move(writer), /*is_udp=*/true, tail, tail_len,
                ReadChunkTimeoutFn{}, nullptr, nullptr, nullptr, nullptr, nullptr,
                std::function<void()>{},
                [fd]() { if (fd >= 0) ::shutdown(fd, SHUT_RDWR); });
            Handoff flow{tag, email,
                         Destination{request.host, request.port, Transport::Udp},
                         stream};
            (void)outbound.dispatch_node(std::move(flow), stats);
            return;
        }

        if (request.command == vl::CommandMux) {
            auto carrier = std::make_shared<VlessServerTcpStream>(
                fd, engine, request.user_id, use_vision, tail, tail_len);
            serve_mux_carrier(std::move(carrier), email, allow_mux_tcp);
            return;
        }

        auto self = shared_from_this();
        auto stream = std::make_shared<VlessServerTcpStream>(
            fd, engine, request.user_id, use_vision, tail, tail_len,
            /*reactor_owner=*/this, &fd_adopted,
            [wself = std::weak_ptr<Impl>(self)](int closed_fd) {
                if (auto s = wself.lock()) {
                    s->unregister_fd(closed_fd);
                }
            });
        Handoff flow{tag, email,
                     Destination{request.host, request.port, Transport::Tcp},
                     stream};
        (void)outbound.dispatch_node(std::move(flow), stats);
    }
};

// ============================================================ VlessInbound ==

VlessInbound::VlessInbound(std::string tag, Outbound& outbound, Stats& stats)
    : impl_(std::make_shared<Impl>(std::move(tag), outbound, stats)) {}

VlessInbound::~VlessInbound() {
    impl_->stopping.store(true, std::memory_order_release);
    if (impl_->probe_cache) {
        impl_->probe_cache->stop.store(true, std::memory_order_release);
        std::lock_guard<std::mutex> plock(impl_->probe_cache->mutex);
        if (impl_->probe_cache->active_probe_fd >= 0) {
            ::shutdown(impl_->probe_cache->active_probe_fd, SHUT_RDWR);
        }
    }
    const int lfd = impl_->listen_fd.load(std::memory_order_acquire);
    if (lfd >= 0) {
        (void)::shutdown(lfd, SHUT_RDWR);
    }
    if (impl_->accept_thread.joinable()) {
        impl_->accept_thread.join();
    }
    if (lfd >= 0) {
        ::close(lfd);
        impl_->listen_fd.store(-1, std::memory_order_release);
    }
    // Synchronously close all threadless reactor sessions owned by this inbound
    // BEFORE shutting down remaining handshake/fallback fds & worker pool!
    vl::VlessRelayReactor::instance().close_owner_sync(impl_.get());
    std::vector<std::shared_ptr<xhttp::H2Connection>> h2s;
    {
        std::lock_guard<std::mutex> lock(impl_->active_fds_mutex);
        impl_->active_fds.for_each([](int fd, uint8_t&) {
            ::shutdown(fd, SHUT_RDWR);
        });
        for (auto& w : impl_->active_h2_conns) {
            if (auto sp = w.lock()) h2s.push_back(std::move(sp));
        }
    }
    for (auto& h2 : h2s) h2->shutdown();
    {
        std::lock_guard<std::mutex> lock(impl_->sessions_mutex);
        impl_->xhttp_sessions.for_each(
            [](const std::string&, std::shared_ptr<XhttpSessionLane>& lane) {
                lane->close_session();
            });
        impl_->xhttp_sessions.clear();
    }
    {
        std::vector<std::shared_ptr<MuxSubStream>> subs;
        {
            std::lock_guard<std::mutex> flock(impl_->fullcone_mutex);
            for (auto& [_, leg] : impl_->fullcone_legs) {
                if (leg && leg->sub) subs.push_back(leg->sub);
            }
            impl_->fullcone_legs.clear();
        }
        for (auto& s : subs) s->close_from_peer();
    }
    impl_->worker_pool_.shutdown();
}

uint16_t VlessInbound::bound_port() const { return impl_->bound_port; }

bool VlessInbound::add_user(const VlessAccount& account) {
    auto uuid = vl::parse_uuid(account.id);
    if (!uuid.has_value() || account.email.empty()) return false;
    if (!account.flow.empty() && !is_vision_flow_name(account.flow)) {
        return false;
    }
    auto key = vl::auth_uuid_key(*uuid);
    std::lock_guard<std::mutex> lock(impl_->users_mutex);
    auto existing = impl_->accounts.find(key);
    if (existing != impl_->accounts.end() && existing->second.email != account.email) {
        return false;  // distinct emails cannot share the same auth UUID
    }
    for (auto it = impl_->accounts.begin(); it != impl_->accounts.end();) {
        it = (it->second.email == account.email) ? impl_->accounts.erase(it)
                                                 : std::next(it);
    }
    impl_->accounts[key] = account;
    impl_->publish_user_snapshot_locked();
    return true;
}

bool VlessInbound::remove_user(const std::string& email) {
    std::lock_guard<std::mutex> lock(impl_->users_mutex);
    bool removed = false;
    for (auto it = impl_->accounts.begin(); it != impl_->accounts.end();) {
        if (it->second.email == email) {
            it = impl_->accounts.erase(it);
            removed = true;
        } else {
            ++it;
        }
    }
    if (removed) impl_->publish_user_snapshot_locked();
    return removed;
}

bool VlessInbound::listen(const std::string& address, uint16_t port,
                          const std::string& private_key_b64,
                          const std::set<std::string>& server_names,
                          const std::set<std::array<uint8_t, 8>>& short_ids,
                          const std::string& dest_host, uint16_t dest_port) {
    return listen_ex(address, port, private_key_b64, server_names, short_ids,
                     dest_host, dest_port, VlessListenOptions{});
}

bool VlessInbound::listen_ex(const std::string& address, uint16_t port,
                             const std::string& private_key_b64,
                             const std::set<std::string>& server_names,
                             const std::set<std::array<uint8_t, 8>>& short_ids,
                             const std::string& dest_host, uint16_t dest_port,
                             const VlessListenOptions& options) {
    if (impl_->listen_fd.load(std::memory_order_acquire) >= 0) return false;
    const std::string sec = ascii_lower(options.security);
    if (!sec.empty() && sec != "reality" && sec != "none") return false;
    const bool has_dec = !options.decryption.empty() && options.decryption != "none";
    const bool has_real = (sec == "reality") ||
                          (sec.empty() && !private_key_b64.empty());
    if (!has_real && !has_dec) return false;

    std::shared_ptr<enc::ServerState> enc_state;
    if (has_dec) {
        enc::ParsedDecryption parsed_dec;
        std::string err;
        if (!enc::parse_decryption(options.decryption, parsed_dec, err)) return false;
        enc_state = enc::ServerState::create(parsed_dec, err);
        if (!enc_state) return false;
    }

    std::array<uint8_t, 32> key{};
    if (has_real) {
        auto parsed_key = reality::parse_private_key(private_key_b64);
        if (!parsed_key.has_value()) return false;
        if (server_names.empty() || dest_host.empty() || dest_port == 0) return false;
        key = *parsed_key;
    }

    std::string net = ascii_lower(options.network);
    if (net.empty()) net = "tcp";
    bool xhttp_mode = false;
    if (net == "tcp" || net == "raw") {
        xhttp_mode = false;
    } else if (net == "xhttp" || net == "splithttp") {
        xhttp_mode = true;
    } else {
        return false;
    }

    std::string xmode = ascii_lower(options.xhttp_mode);
    if (xmode.empty()) xmode = "auto";
    if (xhttp_mode && xmode != "auto" && xmode != "stream-one" &&
        xmode != "stream-up" && xmode != "packet-up") {
        return false;
    }

    impl_->has_reality = has_real;
    impl_->enc_state = std::move(enc_state);
    impl_->private_key = key;
    impl_->server_names = server_names;
    impl_->short_ids = short_ids.empty()
                           ? std::set<std::array<uint8_t, 8>>{std::array<uint8_t, 8>{}}
                           : short_ids;
    impl_->dest_host = dest_host;
    impl_->dest_port = dest_port;
    impl_->options = options;
    impl_->options.network = net;
    impl_->options.security = has_real ? "reality" : "none";
    impl_->options.xhttp_path = xhttp::normalize_base_path(options.xhttp_path);
    impl_->options.xhttp_mode = xmode;
    impl_->is_xhttp = xhttp_mode;

    std::string bind_ip = strip_brackets(address);
    sockaddr_storage ss{};
    socklen_t ss_len = 0;
    int family = 0;

    in_addr a4{};
    in6_addr a6{};
    if (::inet_pton(AF_INET, bind_ip.c_str(), &a4) == 1) {
        family = AF_INET;
        auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
        sin->sin_family = AF_INET;
        sin->sin_port = htons(port);
        sin->sin_addr = a4;
        ss_len = sizeof(sockaddr_in);
    } else if (::inet_pton(AF_INET6, bind_ip.c_str(), &a6) == 1) {
        family = AF_INET6;
        auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(port);
        sin6->sin6_addr = a6;
        ss_len = sizeof(sockaddr_in6);
    } else {
        return false;
    }

    int lfd = ::socket(family, SOCK_STREAM, 0);
    if (lfd < 0) return false;
    int yes = 1;
    (void)::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    if (family == AF_INET6) {
        (void)::setsockopt(lfd, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof(yes));
    }
    if (::bind(lfd, reinterpret_cast<const sockaddr*>(&ss), ss_len) < 0 ||
        ::listen(lfd, 128) < 0) {
        ::close(lfd);
        return false;
    }

    sockaddr_storage bound{};
    socklen_t blen = sizeof(bound);
    if (::getsockname(lfd, reinterpret_cast<sockaddr*>(&bound), &blen) == 0) {
        impl_->bound_port = ntohs(
            family == AF_INET ? reinterpret_cast<sockaddr_in*>(&bound)->sin_port
                              : reinterpret_cast<sockaddr_in6*>(&bound)->sin6_port);
    }

    impl_->listen_fd.store(lfd, std::memory_order_release);
    impl_->stopping.store(false, std::memory_order_release);
    auto self = impl_;
    impl_->accept_thread = std::thread([self]() { self->serve(); });

    // Lightweight best-effort startup probe of target post-handshake records
    // (CCS + NewSessionTicket lengths, XTLS/REALITY#17/#29/#43). Never blocks
    // or fails startup if offline or using a mock target.
    if (impl_->has_reality) {
        std::string probe_host = impl_->dest_host;
        uint16_t probe_port = impl_->dest_port;
        std::string probe_sni = *impl_->server_names.begin();
        auto probe_dns = impl_->node_resolver();
        auto cache = impl_->probe_cache;
        std::thread([probe_host = std::move(probe_host), probe_port,
                     probe_sni = std::move(probe_sni), probe_dns = std::move(probe_dns),
                     cache = std::move(cache)]() {
            if (cache->stop.load(std::memory_order_acquire)) return;
            int pfd = dial_tcp_endpoint(probe_host, probe_port, probe_dns, kProbeTimeoutMs);
            if (pfd < 0) return;
            {
                std::lock_guard<std::mutex> plock(cache->mutex);
                if (cache->stop.load(std::memory_order_acquire)) {
                    ::close(pfd);
                    return;
                }
                cache->active_probe_fd = pfd;
            }
            auto profile = reality::probe_target_post_hs(pfd, probe_sni, kProbeTimeoutMs);
            {
                std::lock_guard<std::mutex> plock(cache->mutex);
                cache->active_probe_fd = -1;
                if (profile.probed && !cache->stop.load(std::memory_order_acquire)) {
                    cache->profile = std::move(profile);
                }
            }
            ::close(pfd);
        }).detach();
    }

    return true;
}

// ====================================================== make_vless_landing ==

namespace {

// Client-side TCP/Vision/UDP stream over REALITY TLS 1.3 (`ClientSessionEngine`).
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

        // If the VLESS request header was deferred to coalesce with the first
        // client write, give client-first protocols a brief 150ms window on
        // `header_mutex_` (decoupled from `write_mutex_` so concurrent >SO_SNDBUF
        // first writes never block `read()`!), then flush for server-first banners.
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

            // Steady-state outer TLS 1.3 or VLESS Enc (response header parsed AND either empty
            // flow or Vision kCommandEnd): multi-record coalesced + parallel
            // decrypt directly into caller's `buffer` (0 intermediate copies!).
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

// Holds one client REALITY + H2 connection and its underlying TCP fd.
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
    // Pre-expand client state ONCE per landing endpoint so 0-RTT tickets are
    // cached and reused across consecutive dials!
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
        // Under TCP Vision, Xray requires XUDP (`CommandMux = 0x03`) with Vision framing for UDP!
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
            // Split download (GET) and upload (POST) across two separate H2
            // connections, matching Xray XMUX split behavior!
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
