#include "inbound_state.hpp"
#include "relay_reactor.hpp"
#include "server_stream.hpp"
#include "transport.hpp"
#include "vision.hpp"
#include "xhttp_lane.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <cstring>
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

constexpr int kInitialReadTimeoutMs = 5000;
constexpr int kInitialInterChunkTimeoutMs = 2000;
constexpr int kProbeTimeoutMs = 3000;
constexpr int kFallbackIdleMs = 15000;
constexpr int kFallbackHalfCloseGraceMs = 5000;
constexpr size_t kMaxConcurrentFallbacks = 16;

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

}  // namespace

bool VlessInbound::Impl::lookup_account(const vl::Request& req, std::string& out_email,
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

void VlessInbound::Impl::serve() {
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

int VlessInbound::Impl::effective_fallback_idle_ms() const noexcept {
    return options.fallback_idle_timeout_ms > 0 ? options.fallback_idle_timeout_ms
                                                : kFallbackIdleMs;
}

void VlessInbound::Impl::fallback_relay(int client_fd, int dest_fd) {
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

bool VlessInbound::Impl::authenticate_reality(const reality::ClientHello& hello,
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

void VlessInbound::Impl::handle_connection(int fd, bool& fd_adopted) {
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
            auto stream = make_framed_stream(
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
            auto carrier = make_tcp_stream(
                fd, nullptr, request.user_id, use_vision, tail, tail_len,
                nullptr, nullptr, std::function<void(int)>{}, enc_eng);
            serve_mux_carrier(std::move(carrier), email, allow_mux_tcp);
            return;
        }

        auto self = shared_from_this();
        auto stream = make_tcp_stream(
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

    // Limit the first flight to 5 s overall and 2 s between reads once bytes
    // arrive. Preserve the original bytes for fallback to the REALITY target.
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

        // Completed packet-up requests need no worker. A stream waiting on a
        // peer must leave this loop free to accept its matching request.
        while (!stopping.load(std::memory_order_relaxed)) {
            auto stream = h2_conn->accept_stream();
            if (!stream) break;
            if (stream->is_recv_eof()) {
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
            auto carrier = make_framed_stream(
                std::move(inner_reader), std::move(inner_writer),
                /*is_udp=*/false, tail, tail_len, ReadChunkTimeoutFn{},
                nullptr, nullptr, nullptr, nullptr, nullptr,
                std::function<void()>{}, std::move(fd_abort_fn));
            serve_mux_carrier(std::move(carrier), email, allow_mux_tcp);
            return;
        }
        bool is_udp = (request.command == vl::CommandUdp);
        auto stream = make_framed_stream(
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
        auto stream = make_framed_stream(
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
        auto carrier = make_tcp_stream(
            fd, engine, request.user_id, use_vision, tail, tail_len);
        serve_mux_carrier(std::move(carrier), email, allow_mux_tcp);
        return;
    }

    auto self = shared_from_this();
    auto stream = make_tcp_stream(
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
    // Close adopted sessions before interrupting workers. Their close callbacks
    // remove descriptors from the set used by the shutdown loop.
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
    impl_->close_mux_sessions();
    impl_->worker_pool_.shutdown();
    vl::VlessRelayReactor::instance().close_owner_sync(impl_.get());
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

}  // namespace kerlico
