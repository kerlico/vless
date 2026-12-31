// Comprehensive end-to-end interoperability tests for Kerlico VLESS:
//   1. `VlessInbound` (tcp + xtls-rprx-vision + REALITY, backed by a real
//      local BoringSSL TLS 1.3 dest server) <-> `make_vless_landing`:
//      - Plain HTTP inner payload (Vision kCommandEnd, outer TLS 1.3 stays on)
//      - Real BoringSSL TLS 1.3 inner handshake + 128 KiB payload (triggers
//        Vision kCommandDirect raw TCP splice in both directions)
//      - Unauthenticated TLS client & wrong-shortId client transparently fall
//        back to the real TLS 1.3 dest server, while `make_vless_landing`
//        detects unauthenticated fallback and fails over cleanly.
//      - Standalone `CommandUdp` (`Transport::Udp`), Xray custom string UUIDv5
//        ("我爱🍉老师1314"), hostname `dest_host` resolved via `Outbound::dns()`,
//        and IPv6 (`[::1]`, `IPV6_V6ONLY=1`) listener.
//   2. `VlessInbound` (xhttp + REALITY) <-> `make_vless_landing` (xhttp):
//      - `stream-one` (single H2 POST stream, 128 KiB bidirectional payload)
//      - `stream-up` (split GET + streaming POST across two REALITY TCP conns)
//      - `packet-up` (split GET + sequenced POSTs across two REALITY TCP conns)
//      - Out-of-order `packet-up` (`seq = 2, 1, 0`) reassembly verification.

#include "inbound.hpp"
#include "reality.hpp"
#include "reality_engine.hpp"
#include "vless_enc.hpp"
#include "xhttp_h2.hpp"

#include <openssl/bn.h>
#include <openssl/curve25519.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/mlkem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <arpa/inet.h>
#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <functional>
#include <memory>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace kerlico;
namespace vl = kerlico::vless;
namespace reality = kerlico::vless::reality;
namespace xhttp = kerlico::vless::xhttp;

namespace {

struct SelfSignedTlsContext {
    SSL_CTX* server_ctx{nullptr};
    SSL_CTX* client_ctx{nullptr};

    SelfSignedTlsContext() {
        EVP_PKEY* pkey = EVP_PKEY_new();
        EC_KEY* ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
        assert(ec != nullptr && EC_KEY_generate_key(ec) == 1);
        assert(EVP_PKEY_assign_EC_KEY(pkey, ec) == 1);

        X509* x509 = X509_new();
        X509_set_version(x509, 2);
        ASN1_INTEGER_set(X509_get_serialNumber(x509), 1);
        X509_gmtime_adj(X509_get_notBefore(x509), -3600);
        X509_gmtime_adj(X509_get_notAfter(x509), 86400 * 365);
        X509_set_pubkey(x509, pkey);
        X509_NAME* name = X509_get_subject_name(x509);
        X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                   reinterpret_cast<const unsigned char*>("www.example.com"),
                                   -1, -1, 0);
        X509_set_issuer_name(x509, name);
        assert(X509_sign(x509, pkey, EVP_sha256()) > 0);

        server_ctx = SSL_CTX_new(TLS_server_method());
        assert(server_ctx != nullptr);
        SSL_CTX_set_min_proto_version(server_ctx, TLS1_3_VERSION);
        SSL_CTX_set_max_proto_version(server_ctx, TLS1_3_VERSION);
        // Enable X25519MLKEM768 + X25519 on our real TLS 1.3 server.
        static const int kGroups[] = {NID_X25519MLKEM768, NID_X25519,
                                      NID_X9_62_prime256v1};
        assert(SSL_CTX_set1_groups(server_ctx, kGroups, 3) == 1);
        assert(SSL_CTX_use_certificate(server_ctx, x509) == 1);
        assert(SSL_CTX_use_PrivateKey(server_ctx, pkey) == 1);

        // Configure ALPN callback supporting h2 and http/1.1.
        SSL_CTX_set_alpn_select_cb(
            server_ctx,
            [](SSL*, const uint8_t** out, uint8_t* out_len, const uint8_t* in,
               unsigned in_len, void*) -> int {
                unsigned pos = 0;
                while (pos < in_len) {
                    uint8_t plen = in[pos];
                    if (pos + 1 + plen > in_len) break;
                    std::string_view p(reinterpret_cast<const char*>(in + pos + 1), plen);
                    if (p == "http/1.1" || p == "h2") {
                        *out = in + pos + 1;
                        *out_len = plen;
                        return SSL_TLSEXT_ERR_OK;
                    }
                    pos += 1 + plen;
                }
                return SSL_TLSEXT_ERR_NOACK;
            },
            nullptr);

        client_ctx = SSL_CTX_new(TLS_client_method());
        assert(client_ctx != nullptr);
        SSL_CTX_set_min_proto_version(client_ctx, TLS1_3_VERSION);
        SSL_CTX_set_max_proto_version(client_ctx, TLS1_3_VERSION);
        SSL_CTX_set_verify(client_ctx, SSL_VERIFY_NONE, nullptr);

        X509_free(x509);
        EVP_PKEY_free(pkey);
    }

    ~SelfSignedTlsContext() {
        if (server_ctx) SSL_CTX_free(server_ctx);
        if (client_ctx) SSL_CTX_free(client_ctx);
    }
};

// Local TCP server running a custom per-connection handler.
class LocalTcpServer {
public:
    explicit LocalTcpServer(std::function<void(int)> handler)
        : handler_(std::move(handler)) {
        fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        assert(fd_ >= 0);
        int yes = 1;
        ::setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        assert(::bind(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
        assert(::listen(fd_, 64) == 0);
        socklen_t len = sizeof(addr);
        assert(::getsockname(fd_, reinterpret_cast<sockaddr*>(&addr), &len) == 0);
        port_ = ntohs(addr.sin_port);
        thread_ = std::thread([this]() { loop(); });
    }

    ~LocalTcpServer() {
        stopping_.store(true, std::memory_order_release);
        if (fd_ >= 0) {
            (void)::shutdown(fd_, SHUT_RDWR);
        }
        if (thread_.joinable()) thread_.join();
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
        for (auto& w : workers_) {
            if (w.joinable()) w.join();
        }
    }

    uint16_t port() const { return port_; }

private:
    void loop() {
        while (!stopping_.load()) {
            pollfd pfd{fd_, POLLIN, 0};
            if (::poll(&pfd, 1, 100) <= 0) continue;
            int c = ::accept(fd_, nullptr, nullptr);
            if (c < 0) continue;
#ifdef SO_NOSIGPIPE
            int one = 1;
            ::setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
            int nodelay = 1;
            ::setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
            workers_.emplace_back([this, c]() {
                handler_(c);
                ::close(c);
            });
        }
    }

    int fd_{-1};
    uint16_t port_{0};
    std::atomic<bool> stopping_{false};
    std::function<void(int)> handler_;
    std::thread thread_;
    std::vector<std::thread> workers_;
};

// Local UDP echo server prefixing `"UDP_ECHO:"` to every datagram.
class LocalUdpEchoServer {
public:
    LocalUdpEchoServer() {
        fd_ = ::socket(AF_INET, SOCK_DGRAM, 0);
        assert(fd_ >= 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        assert(::bind(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
        socklen_t len = sizeof(addr);
        assert(::getsockname(fd_, reinterpret_cast<sockaddr*>(&addr), &len) == 0);
        port_ = ntohs(addr.sin_port);
        thread_ = std::thread([this]() {
            uint8_t buf[4096];
            while (!stopping_.load()) {
                pollfd pfd{fd_, POLLIN, 0};
                if (::poll(&pfd, 1, 100) <= 0) continue;
                sockaddr_in peer{};
                socklen_t plen = sizeof(peer);
                ssize_t n = ::recvfrom(fd_, buf, sizeof(buf), 0,
                                       reinterpret_cast<sockaddr*>(&peer), &plen);
                if (n <= 0) continue;
                std::string reply = "UDP_ECHO:";
                reply.append(reinterpret_cast<const char*>(buf), static_cast<size_t>(n));
                (void)::sendto(fd_, reply.data(), reply.size(), 0,
                               reinterpret_cast<const sockaddr*>(&peer), plen);
            }
        });
    }

    ~LocalUdpEchoServer() {
        stopping_.store(true, std::memory_order_release);
        if (thread_.joinable()) thread_.join();
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
    }

    uint16_t port() const { return port_; }

private:
    int fd_{-1};
    uint16_t port_{0};
    std::atomic<bool> stopping_{false};
    std::thread thread_;
};

// Custom BIO adapter backed by an `InboundStream` so BoringSSL `SSL` can run a
// genuine inner TLS 1.3 handshake + bulk data transfer over `make_vless_landing`.
BIO_METHOD* make_stream_bio_method() {
    static BIO_METHOD* method = []() {
        BIO_METHOD* m = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "InboundStreamBio");
        BIO_meth_set_read(m, [](BIO* bio, char* out, int outl) -> int {
            if (out == nullptr || outl <= 0) return 0;
            auto* s = static_cast<InboundStream*>(BIO_get_data(bio));
            BIO_clear_retry_flags(bio);
            size_t n = s->read(reinterpret_cast<uint8_t*>(out),
                               static_cast<size_t>(outl));
            return static_cast<int>(n);
        });
        BIO_meth_set_write(m, [](BIO* bio, const char* in, int inl) -> int {
            if (in == nullptr || inl <= 0) return 0;
            auto* s = static_cast<InboundStream*>(BIO_get_data(bio));
            BIO_clear_retry_flags(bio);
            size_t n = s->write(reinterpret_cast<const uint8_t*>(in),
                                static_cast<size_t>(inl));
            return n == 0 ? -1 : static_cast<int>(n);
        });
        BIO_meth_set_ctrl(m, [](BIO*, int cmd, long, void*) -> long {
            return cmd == BIO_CTRL_FLUSH ? 1 : 0;
        });
        BIO_meth_set_create(m, [](BIO* bio) -> int {
            BIO_set_init(bio, 1);
            return 1;
        });
        BIO_meth_set_destroy(m, [](BIO*) -> int { return 1; });
        return m;
    }();
    return method;
}

void read_exact_stream(InboundStream& s, uint8_t* dst, size_t len) {
    size_t got = 0;
    while (got < len) {
        size_t n = s.read(dst + got, len - got);
        assert(n > 0);
        got += n;
    }
}

void write_all_stream(InboundStream& s, const uint8_t* src, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        size_t n = s.write(src + sent, len - sent);
        assert(n > 0);
        sent += n;
    }
}

// Local pipe InboundStream pair to exercise `Outbound::dispatch` failover.
class PipeEndStream : public InboundStream {
public:
    PipeEndStream(int rfd, int wfd) : rfd_(rfd), wfd_(wfd) {}
    ~PipeEndStream() override {
        if (rfd_ >= 0) ::close(rfd_);
        if (wfd_ >= 0) ::close(wfd_);
    }
    size_t read(uint8_t* buf, size_t cap) override {
        ssize_t n = ::read(rfd_, buf, cap);
        return n > 0 ? static_cast<size_t>(n) : 0;
    }
    size_t write(const uint8_t* data, size_t len) override {
        size_t done = 0;
        while (done < len) {
            ssize_t n = ::write(wfd_, data + done, len - done);
            if (n <= 0) return 0;
            done += static_cast<size_t>(n);
        }
        return done;
    }
    void report_connect(bool ok) override { connected.store(ok); }
    std::atomic<bool> connected{false};

private:
    int rfd_{-1};
    int wfd_{-1};
};

}  // namespace

int main() {
    SelfSignedTlsContext tls_ctx;

    // 1. Real BoringSSL TLS 1.3 decoy (`dest`) server.
    std::atomic<size_t> decoy_tls_handshakes{0};
    LocalTcpServer decoy_server([&](int cfd) {
        SSL* ssl = SSL_new(tls_ctx.server_ctx);
        SSL_set_fd(ssl, cfd);
        if (SSL_accept(ssl) == 1) {
            decoy_tls_handshakes.fetch_add(1, std::memory_order_relaxed);
            char req[512];
            int r = SSL_read(ssl, req, sizeof(req));
            if (r > 0) {
                const char* resp =
                    "HTTP/1.1 200 OK\r\nContent-Length: 17\r\n\r\nDECOY_DEST_SERVER";
                (void)SSL_write(ssl, resp, static_cast<int>(std::strlen(resp)));
            }
            SSL_shutdown(ssl);
        }
        SSL_free(ssl);
    });

    // 2. Plain HTTP/TCP echo origin server (echoes exact bytes back).
    LocalTcpServer plain_echo_server([](int cfd) {
        uint8_t buf[16384];
        for (;;) {
            ssize_t n = ::recv(cfd, buf, sizeof(buf), 0);
            if (n <= 0) break;
            size_t sent = 0;
            while (sent < static_cast<size_t>(n)) {
                ssize_t w = ::send(cfd, buf + sent, static_cast<size_t>(n) - sent, 0);
                if (w <= 0) return;
                sent += static_cast<size_t>(w);
            }
        }
    });

    // 3. Real BoringSSL TLS 1.3 HTTPS echo origin server (triggers Vision kCommandDirect).
    LocalTcpServer tls13_origin_server([&](int cfd) {
        SSL* ssl = SSL_new(tls_ctx.server_ctx);
        SSL_set_fd(ssl, cfd);
        if (SSL_accept(ssl) == 1) {
            uint8_t buf[16384];
            for (;;) {
                int n = SSL_read(ssl, buf, sizeof(buf));
                if (n <= 0) break;
                int sent = 0;
                while (sent < n) {
                    int w = SSL_write(ssl, buf + sent, n - sent);
                    if (w <= 0) break;
                    sent += w;
                }
            }
            SSL_shutdown(ssl);
        }
        SSL_free(ssl);
    });

    // 4. Local UDP echo server.
    LocalUdpEchoServer udp_origin_server;

    // 5. Server-first banner origin server (sends banner immediately without waiting
    //    for client bytes, testing InboundStream::read_sniff + deferred Vision header).
    LocalTcpServer banner_origin_server([](int cfd) {
        const char* banner = "220 SERVER_FIRST_BANNER\r\n";
        (void)::send(cfd, banner, std::strlen(banner), 0);
        uint8_t sink[64];
        (void)::recv(cfd, sink, sizeof(sink), 0);
    });

    // REALITY server X25519 keypair.
    std::array<uint8_t, 32> reality_priv{}, reality_pub{};
    X25519_keypair(reality_pub.data(), reality_priv.data());
    std::string priv_b64 = reality::encode_base64url(reality_priv.data(), 32);
    std::string pub_b64 = reality::encode_base64url(reality_pub.data(), 32);

    // Configure Outbound DNS with a hostname entry for `dest_host` to verify Bug #2 fix.
    DnsConfig dns_cfg;
    dns_cfg.hosts["decoy.internal.test"] = {"127.0.0.1"};
    auto resolver = std::make_shared<DnsResolver>(dns_cfg);

    Outbound outbound;
    outbound.set_dns(resolver);
    Stats stats;

    // =========================================================================
    // TEST SUITE A: VLESS + TCP + XTLS-Vision + REALITY
    // =========================================================================
    {
        NodeRoute sniff_route;
        sniff_route.sniff = true;
        outbound.set_node_route("vless-tcp-node", sniff_route);

        VlessInbound inbound("vless-tcp-node", outbound, stats);
        // Test BOTH standard UUID and Xray custom string UUIDv5.
        assert(inbound.add_user({"alice@example.com",
                                 "b831381d-6324-4d53-ad4f-8cda48b30811",
                                 "xtls-rprx-vision"}));
        assert(inbound.add_user({"watermelon@example.com", "我爱🍉老师1314",
                                 "xtls-rprx-vision"}));
        assert(inbound.add_user({"emptyflow@example.com",
                                 "11223344-5566-7788-99aa-bbccddeeff00",
                                 ""}));

        auto sid = reality::parse_short_id("12ab34cd").value();
        assert(inbound.listen("127.0.0.1", 0, priv_b64, {"www.example.com"}, {sid},
                              "decoy.internal.test", decoy_server.port()));
        uint16_t vless_port = inbound.bound_port();
        assert(vless_port > 0);

        VlessLandingConfig lcfg;
        lcfg.address = "127.0.0.1";
        lcfg.port = vless_port;
        lcfg.uuid = "我爱🍉老师1314";
        lcfg.flow = "xtls-rprx-vision";
        lcfg.network = "tcp";
        lcfg.server_name = "www.example.com";
        lcfg.public_key = pub_b64;
        lcfg.short_id = "12ab34cd";
        lcfg.dns = resolver;
        auto land = make_vless_landing(lcfg);

        std::fprintf(stderr, "vless_e2e A1 plain TCP\n");
        // A1. Plain HTTP inner payload across 12 rounds + 96 KiB bulk transfer
        //     (Vision transitions to kCommandEnd while staying inside outer TLS 1.3).
        {
            auto stream = land(Destination{"127.0.0.1", plain_echo_server.port(),
                                           Transport::Tcp});
            assert(stream != nullptr);
            for (int i = 0; i < 12; ++i) {
                std::string msg =
                    "GET /round-" + std::to_string(i) + " HTTP/1.1\r\nHost: test\r\n\r\n";
                write_all_stream(*stream, reinterpret_cast<const uint8_t*>(msg.data()),
                                 msg.size());
                std::string got(msg.size(), '\0');
                read_exact_stream(*stream, reinterpret_cast<uint8_t*>(got.data()),
                                  got.size());
                assert(got == msg);
            }
            std::vector<uint8_t> bulk(96 * 1024);
            for (size_t i = 0; i < bulk.size(); ++i) {
                bulk[i] = static_cast<uint8_t>((i * 131 + 17) & 0xFF);
            }
            write_all_stream(*stream, bulk.data(), bulk.size());
            std::vector<uint8_t> echoed(bulk.size());
            read_exact_stream(*stream, echoed.data(), echoed.size());
            assert(echoed == bulk);
            // Non-TLS kCommandEnd stays inside outer TLS 1.3; must NOT expose raw fd for splice.
            assert(stream->splice_read_fd() == -1);
            assert(stream->splice_write_fd() == -1);
        }

        std::fprintf(stderr, "vless_e2e A1b bulk TCP\n");
        // A1b. 4 MiB high-throughput bulk transfer over BOTH `REALITY + VLESS Vision, 普通明文`
        //      and `REALITY + VLESS 空 flow` (`flow == ""`), exercising ParallelCryptoPool
        //      multi-record batch AEAD, reactor Path C -> Path B transition, VisionCodec
        //      retirement, and fast-producer / slow-consumer backpressure hysteresis.
        {
            static constexpr size_t kBulk4M = 4 * 1024 * 1024;
            std::vector<uint8_t> payload4m(kBulk4M);
            for (size_t i = 0; i < payload4m.size(); ++i) {
                payload4m[i] = static_cast<uint8_t>((i * 137 + (i >> 11) + 29) & 0xFF);
            }

            VlessLandingConfig empty_lcfg = lcfg;
            empty_lcfg.uuid = "11223344-5566-7788-99aa-bbccddeeff00";
            empty_lcfg.flow = "";
            auto empty_land = make_vless_landing(empty_lcfg);

            for (const auto& dial_fn : {land, empty_land}) {
                auto stream = dial_fn(Destination{"127.0.0.1", plain_echo_server.port(),
                                                  Transport::Tcp});
                assert(stream != nullptr);
                std::vector<uint8_t> echoed(kBulk4M);
                std::thread reader_thr([&]() {
                    size_t off = 0;
                    while (off < echoed.size()) {
                        size_t step = std::min<size_t>(131072, echoed.size() - off);
                        size_t n = stream->read(echoed.data() + off, step);
                        assert(n > 0);
                        off += n;
                    }
                });
                size_t woff = 0;
                while (woff < payload4m.size()) {
                    size_t step = std::min<size_t>(262144, payload4m.size() - woff);
                    write_all_stream(*stream, payload4m.data() + woff, step);
                    woff += step;
                }
                reader_thr.join();
                assert(echoed == payload4m);
            }

            // Slow-consumer backpressure test (2 MiB blasted into an echo origin
            // that pauses 8ms per 64 KiB read, forcing VlessTcpReactorSession's
            // 256 KiB / 64 KiB pending watermarks to pause/resume cleanly).
            LocalTcpServer slow_echo_server([](int cfd) {
                uint8_t buf[65536];
                for (;;) {
                    ssize_t n = ::recv(cfd, buf, sizeof(buf), 0);
                    if (n <= 0) break;
                    std::this_thread::sleep_for(std::chrono::milliseconds(8));
                    size_t sent = 0;
                    while (sent < static_cast<size_t>(n)) {
                        ssize_t w = ::send(cfd, buf + sent,
                                           static_cast<size_t>(n) - sent, 0);
                        if (w <= 0) return;
                        sent += static_cast<size_t>(w);
                    }
                }
            });
            static constexpr size_t kBackpressureBytes = 2 * 1024 * 1024;
            auto bp_stream = land(Destination{"127.0.0.1", slow_echo_server.port(),
                                              Transport::Tcp});
            assert(bp_stream != nullptr);
            std::vector<uint8_t> bp_echoed(kBackpressureBytes);
            std::thread bp_reader([&]() {
                read_exact_stream(*bp_stream, bp_echoed.data(), bp_echoed.size());
            });
            write_all_stream(*bp_stream, payload4m.data(), kBackpressureBytes);
            bp_reader.join();
            assert(std::memcmp(bp_echoed.data(), payload4m.data(),
                               kBackpressureBytes) == 0);
        }

        std::fprintf(stderr, "vless_e2e A1c backpressure\n");
        // A1c. Force downlink backpressure across multiple provided-buffer
        // waves. A writable event must not overtake queued TLS records or FIN.
        {
            std::vector<uint8_t> block(65'264);
            for (size_t i = 0; i < block.size(); ++i) {
                block[i] = static_cast<uint8_t>(i ^ (i >> 8));
            }
            constexpr int rounds = 128;
            LocalTcpServer origin([&](int fd) {
                uint8_t control;
                assert(::recv(fd, &control, 1, 0) == 1 && control == 1);
                for (int i = 0; i < rounds; ++i) {
                    for (size_t pos = 0; pos < block.size();) {
                        ssize_t n = ::send(fd, block.data() + pos, block.size() - pos, 0);
                        assert(n > 0);
                        pos += static_cast<size_t>(n);
                    }
                }
                assert(::shutdown(fd, SHUT_WR) == 0);
                assert(::recv(fd, &control, 1, 0) == 1 && control == 2);
                assert(::recv(fd, &control, 1, 0) == 0);
            });
            auto stream = land(Destination{"127.0.0.1", origin.port(), Transport::Tcp});
            assert(stream);
            uint8_t control = 1;
            write_all_stream(*stream, &control, 1);
            std::vector<uint8_t> received(block.size());
            for (int i = 0; i < rounds; ++i) {
                if (i % 16 == 0) std::this_thread::sleep_for(std::chrono::milliseconds(3));
                read_exact_stream(*stream, received.data(), received.size());
                assert(received == block);
            }
            assert(stream->read(&control, 1) == 0);
            control = 2;
            write_all_stream(*stream, &control, 1);
            stream->close_write();
        }

        std::fprintf(stderr, "vless_e2e A2 inner TLS\n");
        // A2. Real inner TLS 1.3 handshake + 128 KiB payload over Vision + REALITY.
        //     Exercise the direct transition and short splice drain on each shard.
        for (int round = 0; round < 4; ++round) {
            auto stream = land(Destination{"127.0.0.1", tls13_origin_server.port(),
                                           Transport::Tcp});
            assert(stream != nullptr);
            assert(stream->splice_read_fd() == -1);
            assert(stream->splice_write_fd() == -1);

            SSL* inner_ssl = SSL_new(tls_ctx.client_ctx);
            BIO* bio = BIO_new(make_stream_bio_method());
            BIO_set_data(bio, stream.get());
            SSL_set_bio(inner_ssl, bio, bio);
            SSL_set_tlsext_host_name(inner_ssl, "inner.origin.test");

            assert(SSL_connect(inner_ssl) == 1);
            assert(SSL_version(inner_ssl) == TLS1_3_VERSION);

            // Transfer 128 KiB of random-patterned data across spliced raw TCP.
            std::vector<uint8_t> payload(128 * 1024);
            for (size_t i = 0; i < payload.size(); ++i) {
                payload[i] = static_cast<uint8_t>((i * 73 + 9) & 0xFF);
            }
            size_t written = 0;
            while (written < payload.size()) {
                int chunk = static_cast<int>(
                    std::min<size_t>(20000, payload.size() - written));
                int w = SSL_write(inner_ssl, payload.data() + written, chunk);
                assert(w > 0);
                written += static_cast<size_t>(w);
            }
            std::vector<uint8_t> received(payload.size());
            size_t got = 0;
            while (got < received.size()) {
                int r = SSL_read(inner_ssl, received.data() + got,
                                 static_cast<int>(received.size() - got));
                assert(r > 0);
                got += static_cast<size_t>(r);
            }
            assert(received == payload);
            assert(stream->splice_read_fd() >= 0);
            assert(stream->splice_write_fd() >= 0);
            SSL_free(inner_ssl);
        }

        std::fprintf(stderr, "vless_e2e A2b outbound dispatch\n");
        // A2b. Full Outbound::dispatch <-> make_vless_landing <-> VlessInbound <-> TLS 1.3 origin
        //      (exercises splice_read_fd()/splice_write_fd() + coalesced drain_unread_wire()
        //      inside Outbound's copy loop on BOTH client and server Vision TCP streams).
        {
            Outbound client_ob;
            Stats client_stats;
            client_ob.add_landing_endpoint({"vision-direct", land});

            int sp[2];
            assert(::socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
#ifdef SO_NOSIGPIPE
            int one = 1;
            ::setsockopt(sp[0], SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
            ::setsockopt(sp[1], SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif

            class SocketEndStream : public InboundStream {
            public:
                explicit SocketEndStream(int fd) : fd_(fd) {}
                ~SocketEndStream() override {
                    if (fd_ >= 0) ::close(fd_);
                }
                int splice_read_fd() const override { return fd_; }
                int splice_write_fd() const override { return fd_; }
                size_t read(uint8_t* buf, size_t cap) override {
                    ssize_t n = ::recv(fd_, buf, cap, 0);
                    return n > 0 ? static_cast<size_t>(n) : 0;
                }
                size_t write(const uint8_t* data, size_t len) override {
                    size_t done = 0;
                    while (done < len) {
                        ssize_t n = ::send(fd_, data + done, len - done, 0);
                        if (n <= 0) return 0;
                        done += static_cast<size_t>(n);
                    }
                    return done;
                }
                void close_write() override {
                    if (fd_ >= 0) ::shutdown(fd_, SHUT_WR);
                }

            private:
                int fd_{-1};
            };

            auto local_stream = std::make_shared<SocketEndStream>(sp[0]);
            std::thread relay_thr([&]() {
                Handoff h{"client-node",
                          "u1",
                          Destination{"127.0.0.1", tls13_origin_server.port(),
                                      Transport::Tcp},
                          local_stream};
                bool ok = client_ob.dispatch(std::move(h), {}, OutboundChoice::Landing,
                                             client_stats,
                                             std::optional<std::string>{"vision-direct"});
                assert(ok);
            });

            SSL* ssl = SSL_new(tls_ctx.client_ctx);
            SSL_set_fd(ssl, sp[1]);
            SSL_set_tlsext_host_name(ssl, "inner.splice.test");
            assert(SSL_connect(ssl) == 1);

            std::vector<uint8_t> big(256 * 1024);
            for (size_t i = 0; i < big.size(); ++i) {
                big[i] = static_cast<uint8_t>((i * 97 + 31) & 0xFF);
            }
            std::vector<uint8_t> echoed(big.size());
            for (size_t round = 0; round < 4; ++round) {
                const size_t base = round * 65536;
                size_t woff = 0;
                while (woff < 65536) {
                    int w = SSL_write(ssl, big.data() + base + woff,
                                      static_cast<int>(65536 - woff));
                    assert(w > 0);
                    woff += static_cast<size_t>(w);
                }
                size_t roff = 0;
                while (roff < 65536) {
                    int r = SSL_read(ssl, echoed.data() + base + roff,
                                     static_cast<int>(65536 - roff));
                    assert(r > 0);
                    roff += static_cast<size_t>(r);
                }
            }
            assert(echoed == big);
            SSL_shutdown(ssl);
            SSL_free(ssl);
            ::close(sp[1]);
            relay_thr.join();
        }

        std::fprintf(stderr, "vless_e2e A3 fallback\n");
        // A3. Unauthenticated plain TLS 1.3 client connecting to VlessInbound
        //     transparently reaches the real decoy `dest` server.
        {
            int cfd = ::socket(AF_INET, SOCK_STREAM, 0);
            assert(cfd >= 0);
            sockaddr_in sin{};
            sin.sin_family = AF_INET;
            sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            sin.sin_port = htons(vless_port);
            assert(::connect(cfd, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)) == 0);

            SSL* ssl = SSL_new(tls_ctx.client_ctx);
            SSL_set_fd(ssl, cfd);
            SSL_set_tlsext_host_name(ssl, "www.example.com");
            assert(SSL_connect(ssl) == 1);
            const char* req = "GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n";
            assert(SSL_write(ssl, req, static_cast<int>(std::strlen(req))) > 0);
            char resp[256] = {0};
            int total = 0;
            while (total < 40) {
                int r = SSL_read(ssl, resp + total, sizeof(resp) - 1 - total);
                if (r <= 0) break;
                total += r;
            }
            assert(std::string(resp, static_cast<size_t>(total))
                       .find("DECOY_DEST_SERVER") != std::string::npos);
            SSL_free(ssl);
            ::close(cfd);
        }

        std::fprintf(stderr, "vless_e2e A4 short ID\n");
        // A4. Wrong shortId on `make_vless_landing`: VlessInbound falls back to
        //     decoy dest, `make_vless_landing` rejects unauthenticated decoy cert,
        //     and `Outbound` multi-landing policy fails over to the good endpoint.
        {
            VlessLandingConfig bad_cfg = lcfg;
            bad_cfg.short_id = "deadbeef";
            auto bad_land = make_vless_landing(bad_cfg);
            assert(bad_land(Destination{"127.0.0.1", plain_echo_server.port(),
                                        Transport::Tcp}) == nullptr);

            Outbound client_ob;
            Stats client_stats;
            client_ob.add_landing_endpoint({"bad-vless", bad_land});
            client_ob.add_landing_endpoint({"good-vless", land});
            client_ob.add_landing_policy({"failover-pool", {"bad-vless", "good-vless"}});

            int p_in[2], p_out[2];
            assert(::pipe(p_in) == 0 && ::pipe(p_out) == 0);
            auto user_side = std::make_shared<PipeEndStream>(p_in[0], p_out[1]);

            std::thread dispatch_thr([&]() {
                Handoff h{"local-node",
                          "u1",
                          Destination{"127.0.0.1", plain_echo_server.port(),
                                      Transport::Tcp},
                          user_side};
                bool ok = client_ob.dispatch(std::move(h), {}, OutboundChoice::Landing,
                                             client_stats,
                                             std::optional<std::string>{"failover-pool"});
                assert(ok);
            });

            const char* ping = "failover-payload-ok";
            assert(::write(p_in[1], ping, std::strlen(ping)) ==
                   static_cast<ssize_t>(std::strlen(ping)));
            char pong[64] = {0};
            size_t got = 0;
            while (got < std::strlen(ping)) {
                ssize_t r = ::read(p_out[0], pong + got, std::strlen(ping) - got);
                assert(r > 0);
                got += static_cast<size_t>(r);
            }
            assert(std::memcmp(pong, ping, std::strlen(ping)) == 0);
            ::close(p_in[1]);
            ::close(p_out[0]);
            dispatch_thr.join();
            assert(user_side->connected.load());
        }

        std::fprintf(stderr, "vless_e2e A5 UDP\n");
        // A5. Standalone `CommandUdp` (Transport::Udp) over VLESS + REALITY.
        {
            auto udp_stream = land(Destination{"127.0.0.1", udp_origin_server.port(),
                                               Transport::Udp});
            assert(udp_stream != nullptr);
            for (int i = 0; i < 5; ++i) {
                std::string dgram = "dns-query-packet-" + std::to_string(i);
                assert(udp_stream->write(reinterpret_cast<const uint8_t*>(dgram.data()),
                                         dgram.size()) == dgram.size());
                uint8_t rbuf[512];
                size_t rn = udp_stream->read(rbuf, sizeof(rbuf));
                std::string expected = "UDP_ECHO:" + dgram;
                assert(rn == expected.size());
                assert(std::memcmp(rbuf, expected.data(), rn) == 0);
            }
        }

        std::fprintf(stderr, "vless_e2e A6 server first\n");
        // A6. Server-first protocol over TCP+Vision with `sniff: true`.
        //     Exercises BOTH `VlessServerTcpStream::read_sniff` AND deferred
        //     Vision header flush on `VlessClientTcpStream::read()`.
        {
            auto s = land(Destination{"127.0.0.1", banner_origin_server.port(),
                                      Transport::Tcp});
            assert(s != nullptr);
            const char* expected = "220 SERVER_FIRST_BANNER\r\n";
            char got[64] = {0};
            read_exact_stream(*s, reinterpret_cast<uint8_t*>(got), std::strlen(expected));
            assert(std::memcmp(got, expected, std::strlen(expected)) == 0);
        }

        std::fprintf(stderr, "vless_e2e A7 multiplexing\n");
        // A7. Vision + CommandMux: allow empty-flow id=0 XUDP with GlobalID,
        //     and reject smuggled TCP over Vision + CommandMux.
        {
            auto dial_raw_reality = [&]()
                -> std::pair<int, std::shared_ptr<reality::ClientSessionEngine>> {
                int fd = ::socket(AF_INET, SOCK_STREAM, 0);
                assert(fd >= 0);
                sockaddr_in sin{};
                sin.sin_family = AF_INET;
                sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                sin.sin_port = htons(vless_port);
                assert(::connect(fd, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)) == 0);
                uint32_t now = static_cast<uint32_t>(
                    std::chrono::duration_cast<std::chrono::seconds>(
                        std::chrono::system_clock::now().time_since_epoch())
                        .count());
                auto offer = reality::build_client_offer(
                    reality_pub, sid, "www.example.com", {"h2", "http/1.1"}, now);
                assert(offer.has_value());
                auto eng = std::make_shared<reality::ClientSessionEngine>(std::move(*offer));
                assert(eng->handshake(fd));
                return {fd, eng};
            };

            // 7a. Empty-flow XUDP with non-zero 8-byte GlobalID across two SessionIDs.
            {
                auto [fd, eng] = dial_raw_reality();
                vl::Request req;
                req.user_id =
                    vl::parse_uuid("b831381d-6324-4d53-ad4f-8cda48b30811").value();
                req.command = vl::CommandMux;
                req.flow = "";  // empty flow XUDP for a Vision account!
                auto req_wire = vl::encode_request(req).value();

                vl::MuxFrame mf1;
                mf1.id = 0;
                mf1.status = vl::kMuxStatusNew;
                mf1.option = vl::kMuxOptionData;
                mf1.network = vl::kMuxNetUdp;
                mf1.host = "127.0.0.1";
                mf1.port = udp_origin_server.port();
                mf1.has_target = true;
                mf1.has_global_id = true;
                mf1.global_id = {1, 2, 3, 4, 5, 6, 7, 8};
                const char* p1 = "xudp-gid-1";
                mf1.payload.assign(p1, p1 + std::strlen(p1));
                auto mf1_wire = vl::encode_mux_frame(mf1).value();

                std::vector<uint8_t> first = req_wire;
                first.insert(first.end(), mf1_wire.begin(), mf1_wire.end());
                assert(eng->write_server(fd, first.data(), first.size()));

                std::vector<uint8_t> rx;
                bool resp_stripped = false;
                auto pull_mux = [&]() -> vl::MuxFrame {
                    for (;;) {
                        if (resp_stripped) {
                            vl::MuxFrame f;
                            size_t used = 0;
                            auto st = vl::try_decode_mux_frame(rx.data(), rx.size(), f, used);
                            if (st == vl::ParseStatus::Ok) {
                                rx.erase(rx.begin(), rx.begin() + static_cast<ptrdiff_t>(used));
                                return f;
                            }
                            assert(st == vl::ParseStatus::NeedMore);
                        }
                        auto chunk = eng->read_server(fd);
                        assert(chunk.has_value());
                        rx.insert(rx.end(), chunk->begin(), chunk->end());
                        if (!resp_stripped && rx.size() >= 2) {
                            assert(rx[0] == 0x00 && rx[1] == 0x00);
                            rx.erase(rx.begin(), rx.begin() + 2);
                            resp_stripped = true;
                        }
                    }
                };

                auto r1 = pull_mux();
                std::string got1(reinterpret_cast<const char*>(r1.payload.data()),
                                 r1.payload.size());
                assert(r1.id == 0 && got1 == "UDP_ECHO:xudp-gid-1");

                // Reuse the same GlobalID on a second SessionID=2.
                vl::MuxFrame mf2 = mf1;
                mf2.id = 2;
                const char* p2 = "xudp-gid-2";
                mf2.payload.assign(p2, p2 + std::strlen(p2));
                auto mf2_wire = vl::encode_mux_frame(mf2).value();
                assert(eng->write_server(fd, mf2_wire.data(), mf2_wire.size()));

                auto r2 = pull_mux();
                std::string got2(reinterpret_cast<const char*>(r2.payload.data()),
                                 r2.payload.size());
                assert(r2.id == 2 && got2 == "UDP_ECHO:xudp-gid-2");
                ::close(fd);
            }

            // 7a-bis. XUDP `udp_legs` cleanup & re-creation regression test:
            //         When a target UDP leg finishes (e.g. idle timeout / remote close),
            //         the entry in `sess->udp_legs` is pruned and a subsequent UDP packet
            //         to the same (host, port) on the same XUDP session spawns a fresh leg.
            {
                class OneShotUdpEchoStream : public InboundStream {
                public:
                    explicit OneShotUdpEchoStream(int id) : id_(id) {}
                    size_t read(uint8_t* buffer, size_t capacity) override {
                        std::unique_lock<std::mutex> lock(m_);
                        cv_.wait_for(lock, std::chrono::milliseconds(500),
                                     [&] { return has_reply_ || done_; });
                        if (!has_reply_) return 0;
                        has_reply_ = false;
                        done_ = true;  // Next read() returns 0 immediately to exit worker.
                        size_t n = std::min(capacity, reply_.size());
                        std::memcpy(buffer, reply_.data(), n);
                        return n;
                    }
                    size_t write(const uint8_t* data, size_t length) override {
                        {
                            std::lock_guard<std::mutex> lock(m_);
                            std::string s(reinterpret_cast<const char*>(data), length);
                            reply_ = "LEG" + std::to_string(id_) + ":" + s;
                            has_reply_ = true;
                        }
                        cv_.notify_all();
                        return length;
                    }
                private:
                    int id_;
                    std::mutex m_;
                    std::condition_variable cv_;
                    std::string reply_;
                    bool has_reply_{false};
                    bool done_{false};
                };

                std::atomic<int> leg_spawns{0};
                outbound.add_landing_endpoint(
                    {"oneshot-udp", [&](const Destination&) -> std::shared_ptr<InboundStream> {
                         int idx = ++leg_spawns;
                         return std::make_shared<OneShotUdpEchoStream>(idx);
                     }});
                NodeRoute prev_route =
                    outbound.get_node_route("vless-tcp-node").value_or(NodeRoute{});
                NodeRoute test_route = prev_route;
                test_route.rules.push_back(
                    Rule{{"full:oneshot.udp.test"}, OutboundChoice::Landing, "oneshot-udp"});
                outbound.set_node_route("vless-tcp-node", test_route);

                for (bool with_gid : {false, true}) {
                    int base = leg_spawns.load();
                    auto [fd, eng] = dial_raw_reality();
                    vl::Request req;
                    req.user_id =
                        vl::parse_uuid("b831381d-6324-4d53-ad4f-8cda48b30811").value();
                    req.command = vl::CommandMux;
                    req.flow = "";
                    auto req_wire = vl::encode_request(req).value();

                    vl::MuxFrame mf1;
                    mf1.id = 9;
                    mf1.status = vl::kMuxStatusNew;
                    mf1.option = vl::kMuxOptionData;
                    mf1.network = vl::kMuxNetUdp;
                    mf1.host = "oneshot.udp.test";
                    mf1.port = 5353;
                    mf1.has_target = true;
                    mf1.has_global_id = with_gid;
                    if (with_gid) mf1.global_id = {9, 8, 7, 6, 5, 4, 3, 2};
                    mf1.payload = {'p', 'k', 't', '1'};
                    auto mf1_wire = vl::encode_mux_frame(mf1).value();

                    std::vector<uint8_t> first = req_wire;
                    first.insert(first.end(), mf1_wire.begin(), mf1_wire.end());
                    assert(eng->write_server(fd, first.data(), first.size()));

                    std::vector<uint8_t> rx;
                    bool resp_stripped = false;
                    auto pull_mux = [&]() -> vl::MuxFrame {
                        for (;;) {
                            if (resp_stripped) {
                                vl::MuxFrame f;
                                size_t used = 0;
                                auto st = vl::try_decode_mux_frame(rx.data(), rx.size(), f, used);
                                if (st == vl::ParseStatus::Ok) {
                                    rx.erase(rx.begin(), rx.begin() + static_cast<ptrdiff_t>(used));
                                    return f;
                                }
                                assert(st == vl::ParseStatus::NeedMore);
                            }
                            auto chunk = eng->read_server(fd);
                            assert(chunk.has_value());
                            rx.insert(rx.end(), chunk->begin(), chunk->end());
                            if (!resp_stripped && rx.size() >= 2) {
                                assert(rx[0] == 0x00 && rx[1] == 0x00);
                                rx.erase(rx.begin(), rx.begin() + 2);
                                resp_stripped = true;
                            }
                        }
                    };

                    auto r1 = pull_mux();
                    std::string g1(reinterpret_cast<const char*>(r1.payload.data()),
                                   r1.payload.size());
                    assert(r1.id == 9 && g1 == "LEG" + std::to_string(base + 1) + ":pkt1");

                    // Wait briefly so the one-shot UDP leg worker finishes and erases `udp_legs`.
                    std::this_thread::sleep_for(std::chrono::milliseconds(40));

                    // Send a second packet on the SAME SessionID=9 to the SAME destination:
                    // must cleanly spawn leg #(base + 2) instead of hitting a dead leg.
                    vl::MuxFrame mf2;
                    mf2.id = 9;
                    mf2.status = vl::kMuxStatusKeep;
                    mf2.option = vl::kMuxOptionData;
                    mf2.network = vl::kMuxNetUdp;
                    mf2.host = "oneshot.udp.test";
                    mf2.port = 5353;
                    mf2.has_target = true;
                    mf2.payload = {'p', 'k', 't', '2'};
                    auto mf2_wire = vl::encode_mux_frame(mf2).value();
                    assert(eng->write_server(fd, mf2_wire.data(), mf2_wire.size()));

                    auto r2 = pull_mux();
                    std::string g2(reinterpret_cast<const char*>(r2.payload.data()),
                                   r2.payload.size());
                    assert(r2.id == 9 && g2 == "LEG" + std::to_string(base + 2) + ":pkt2");
                    ::close(fd);
                }
                outbound.set_node_route("vless-tcp-node", prev_route);
            }

            // 7a-ter. XUDP per-session `udp_legs` cap regression test:
            //         560 distinct UDP destinations on one Mux session must be
            //         capped at kMaxMuxUdpLegs (512) without unbounded growth.
            {
                std::mutex hold_m;
                std::condition_variable hold_cv;
                bool release_legs = false;
                std::atomic<int> cap_spawns{0};

                class HoldUdpStream : public InboundStream {
                public:
                    HoldUdpStream(std::mutex& m, std::condition_variable& cv, bool& rel)
                        : m_(m), cv_(cv), rel_(rel) {}
                    size_t read(uint8_t*, size_t) override {
                        std::unique_lock<std::mutex> lock(m_);
                        cv_.wait_for(lock, std::chrono::seconds(5), [&] { return rel_; });
                        return 0;
                    }
                    size_t write(const uint8_t*, size_t len) override { return len; }
                private:
                    std::mutex& m_;
                    std::condition_variable& cv_;
                    bool& rel_;
                };

                outbound.add_landing_endpoint(
                    {"cap-udp", [&](const Destination&) -> std::shared_ptr<InboundStream> {
                         ++cap_spawns;
                         return std::make_shared<HoldUdpStream>(hold_m, hold_cv, release_legs);
                     }});
                NodeRoute prev_route =
                    outbound.get_node_route("vless-tcp-node").value_or(NodeRoute{});
                NodeRoute test_route = prev_route;
                test_route.rules.push_back(
                    Rule{{"full:cap.udp.test"}, OutboundChoice::Landing, "cap-udp"});
                outbound.set_node_route("vless-tcp-node", test_route);

                auto [fd, eng] = dial_raw_reality();
                vl::Request req;
                req.user_id =
                    vl::parse_uuid("b831381d-6324-4d53-ad4f-8cda48b30811").value();
                req.command = vl::CommandMux;
                req.flow = "";
                std::vector<uint8_t> burst = vl::encode_request(req).value();
                constexpr int kBurstTargets = 560;
                for (int i = 0; i < kBurstTargets; ++i) {
                    vl::MuxFrame mf;
                    mf.id = 12;
                    mf.status = (i == 0) ? vl::kMuxStatusNew : vl::kMuxStatusKeep;
                    mf.option = vl::kMuxOptionData;
                    mf.network = vl::kMuxNetUdp;
                    mf.host = "cap.udp.test";
                    mf.port = static_cast<uint16_t>(20000 + i);
                    mf.has_target = true;
                    mf.payload = {'x'};
                    auto w = vl::encode_mux_frame(mf).value();
                    burst.insert(burst.end(), w.begin(), w.end());
                }
                assert(eng->write_server(fd, burst.data(), burst.size()));

                // Wait until the worker pool saturates at 128 concurrent dials
                // and the mux reader finishes enforcing the 512-leg cap.
                auto wait_sat = std::chrono::steady_clock::now() + std::chrono::seconds(5);
                while (cap_spawns.load() < 128 &&
                       std::chrono::steady_clock::now() < wait_sat) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(10));
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
                {
                    std::lock_guard<std::mutex> lock(hold_m);
                    release_legs = true;
                }
                hold_cv.notify_all();
                // Wait for the capped 512 legs to drain before restoring route.
                auto wait_drain = std::chrono::steady_clock::now() + std::chrono::seconds(5);
                while (cap_spawns.load() < 512 &&
                       std::chrono::steady_clock::now() < wait_drain) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(10));
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
                ::close(fd);
                const int spawns = cap_spawns.load();
                assert(spawns == 512);
                (void)spawns;
                outbound.set_node_route("vless-tcp-node", prev_route);
            }

            // 7b. Smuggled TCP over Vision + CommandMux must be rejected.
            {
                auto [fd, eng] = dial_raw_reality();
                vl::Request req;
                req.user_id =
                    vl::parse_uuid("b831381d-6324-4d53-ad4f-8cda48b30811").value();
                req.command = vl::CommandMux;
                req.flow = "";
                auto req_wire = vl::encode_request(req).value();

                vl::MuxFrame bad_tcp;
                bad_tcp.id = 5;
                bad_tcp.status = vl::kMuxStatusNew;
                bad_tcp.option = vl::kMuxOptionData;
                bad_tcp.network = vl::kMuxNetTcp;
                bad_tcp.host = "127.0.0.1";
                bad_tcp.port = plain_echo_server.port();
                bad_tcp.has_target = true;
                bad_tcp.payload = {'s', 'm', 'u', 'g', 'g', 'l', 'e'};
                auto bad_wire = vl::encode_mux_frame(bad_tcp).value();

                std::vector<uint8_t> out = req_wire;
                out.insert(out.end(), bad_wire.begin(), bad_wire.end());
                assert(eng->write_server(fd, out.data(), out.size()));

                std::vector<uint8_t> rx;
                while (auto chunk = eng->read_server(fd)) {
                    rx.insert(rx.end(), chunk->begin(), chunk->end());
                }
                // Either closed cleanly or returned [0x00, 0x00] + MuxStatusEnd|Error.
                if (rx.size() > 2) {
                    assert(rx[0] == 0x00 && rx[1] == 0x00);
                    vl::MuxFrame ef;
                    size_t used = 0;
                    assert(vl::try_decode_mux_frame(rx.data() + 2, rx.size() - 2, ef, used) ==
                           vl::ParseStatus::Ok);
                    assert(ef.id == 5 && ef.status == vl::kMuxStatusEnd &&
                           (ef.option & vl::kMuxOptionError) != 0);
                }
                ::close(fd);
            }

            // 7c. REALITY ClientHello anti-replay: sequential and concurrent replays of
            //     an authenticated ClientHello MUST never receive a REALITY certificate
            //     a second time and must fall back transparently to `decoy_server`.
            {
                uint32_t now = static_cast<uint32_t>(
                    std::chrono::duration_cast<std::chrono::seconds>(
                        std::chrono::system_clock::now().time_since_epoch())
                        .count());
                auto shared_offer = reality::build_client_offer(
                    reality_pub, sid, "www.example.com", {"h2", "http/1.1"}, now);
                assert(shared_offer.has_value());

                static constexpr size_t kConcurrentAttempts = 6;
                std::atomic<size_t> auth_wins{0};
                std::atomic<size_t> decoy_fallbacks{0};
                std::vector<std::thread> racers;
                racers.reserve(kConcurrentAttempts);
                for (size_t i = 0; i < kConcurrentAttempts; ++i) {
                    racers.emplace_back([&]() {
                        int cfd = ::socket(AF_INET, SOCK_STREAM, 0);
                        assert(cfd >= 0);
                        sockaddr_in sin{};
                        sin.sin_family = AF_INET;
                        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                        sin.sin_port = htons(vless_port);
                        assert(::connect(cfd, reinterpret_cast<sockaddr*>(&sin),
                                         sizeof(sin)) == 0);
                        reality::ClientSessionEngine eng(*shared_offer);
                        if (eng.handshake(cfd)) {
                            auth_wins.fetch_add(1, std::memory_order_relaxed);
                        } else {
                            decoy_fallbacks.fetch_add(1, std::memory_order_relaxed);
                        }
                        ::close(cfd);
                    });
                }
                for (auto& t : racers) t.join();
                // Exactly 1 attempt wins authentication; all 5 concurrent replays
                // fall back transparently to `decoy_server`.
                assert(auth_wins.load() == 1);
                assert(decoy_fallbacks.load() == kConcurrentAttempts - 1);

                // Subsequent sequential replay with a real TLS 1.3 client reading
                // from `vless_port` must reach `decoy_server` directly if it uses
                // its own matching TLS state, and `ClientSessionEngine` must also
                // observe decoy fallback (`handshake == false`).
                int rfd = ::socket(AF_INET, SOCK_STREAM, 0);
                assert(rfd >= 0);
                sockaddr_in sin{};
                sin.sin_family = AF_INET;
                sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                sin.sin_port = htons(vless_port);
                assert(::connect(rfd, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)) == 0);
                reality::ClientSessionEngine replay_eng(*shared_offer);
                assert(!replay_eng.handshake(rfd));
                ::close(rfd);
            }
        }
        std::fprintf(stderr, "vless_e2e A shutdown\n");
    }

    // =========================================================================
    // TEST SUITE B: IPv6 Listener (`[::1]`, `IPV6_V6ONLY=1`)
    // =========================================================================
    {
        std::fprintf(stderr, "vless_e2e B IPv6\n");
        int probe6 = ::socket(AF_INET6, SOCK_STREAM, 0);
        if (probe6 >= 0) {
            ::close(probe6);
            VlessInbound v6_inbound("vless-v6-node", outbound, stats);
            assert(v6_inbound.add_user({"v6@example.com",
                                        "b831381d-6324-4d53-ad4f-8cda48b30811",
                                        "xtls-rprx-vision"}));
            auto sid = reality::parse_short_id("abcd").value();
            if (v6_inbound.listen("::1", 0, priv_b64, {"www.example.com"}, {sid},
                                  "127.0.0.1", decoy_server.port())) {
                VlessLandingConfig v6_cfg;
                v6_cfg.address = "::1";
                v6_cfg.port = v6_inbound.bound_port();
                v6_cfg.uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
                v6_cfg.flow = "xtls-rprx-vision";
                v6_cfg.network = "tcp";
                v6_cfg.server_name = "www.example.com";
                v6_cfg.public_key = pub_b64;
                v6_cfg.short_id = "abcd";
                auto v6_land = make_vless_landing(v6_cfg);
                auto s = v6_land(Destination{"127.0.0.1", plain_echo_server.port(),
                                             Transport::Tcp});
                assert(s != nullptr);
                const char* msg = "ipv6-vless-reality-ok";
                write_all_stream(*s, reinterpret_cast<const uint8_t*>(msg),
                                 std::strlen(msg));
                char reply[64] = {0};
                read_exact_stream(*s, reinterpret_cast<uint8_t*>(reply),
                                  std::strlen(msg));
                assert(std::memcmp(reply, msg, std::strlen(msg)) == 0);
            }
            std::fprintf(stderr, "vless_e2e B shutdown\n");
        }
    }

    // =========================================================================
    // TEST SUITE C: VLESS + XHTTP (H2) + REALITY (`stream-one`, `stream-up`, `packet-up`)
    // =========================================================================
    {
        NodeRoute xsniff_route;
        xsniff_route.sniff = true;
        outbound.set_node_route("vless-xhttp-node", xsniff_route);

        VlessInbound xhttp_inbound("vless-xhttp-node", outbound, stats);
        assert(xhttp_inbound.add_user({"xhttp@example.com",
                                       "b831381d-6324-4d53-ad4f-8cda48b30811", ""}));
        auto sid = reality::parse_short_id("0011223344556677").value();
        VlessListenOptions xopts;
        xopts.network = "xhttp";
        xopts.xhttp_path = "/xhttp-api";
        xopts.xhttp_mode = "auto";
        xopts.xhttp_pairing_timeout_ms = 200;  // fast deterministic test timeout
        assert(xhttp_inbound.listen_ex("127.0.0.1", 0, priv_b64, {"www.example.com"},
                                       {sid}, "127.0.0.1", decoy_server.port(), xopts));
        uint16_t xport = xhttp_inbound.bound_port();
        assert(xport > 0);

        for (const char* mode : {"stream-one", "stream-up", "packet-up"}) {
            std::fprintf(stderr, "vless_e2e C1 %s\n", mode);
            VlessLandingConfig xcfg;
            xcfg.address = "127.0.0.1";
            xcfg.port = xport;
            xcfg.uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
            xcfg.flow = "";
            xcfg.network = "xhttp";
            xcfg.xhttp_path = "/xhttp-api";
            xcfg.xhttp_mode = mode;
            xcfg.server_name = "www.example.com";
            xcfg.public_key = pub_b64;
            xcfg.short_id = "0011223344556677";

            auto xland = make_vless_landing(xcfg);
            auto xs = xland(Destination{"127.0.0.1", plain_echo_server.port(),
                                        Transport::Tcp});
            assert(xs != nullptr);

            // Multi-chunk + 128 KiB payload across H2 flow-control windows.
            std::vector<uint8_t> data(128 * 1024);
            for (size_t i = 0; i < data.size(); ++i) {
                data[i] = static_cast<uint8_t>((i * 41 + 3) & 0xFF);
            }
            write_all_stream(*xs, data.data(), 4096);
            write_all_stream(*xs, data.data() + 4096, data.size() - 4096);

            std::vector<uint8_t> out(data.size());
            read_exact_stream(*xs, out.data(), out.size());
            assert(out == data);

            // Also verify UDP (`CommandUdp`) over XHTTP.
            auto xudp = xland(Destination{"127.0.0.1", udp_origin_server.port(),
                                          Transport::Udp});
            assert(xudp != nullptr);
            std::string pkt = std::string("xhttp-udp-") + mode;
            assert(xudp->write(reinterpret_cast<const uint8_t*>(pkt.data()),
                               pkt.size()) == pkt.size());
            uint8_t ubuf[256];
            size_t un = xudp->read(ubuf, sizeof(ubuf));
            std::string exp = "UDP_ECHO:" + pkt;
            assert(un == exp.size() && std::memcmp(ubuf, exp.data(), un) == 0);
        }

        std::fprintf(stderr, "vless_e2e C2 packet ordering\n");
        // C2. Out-of-order `packet-up` (`seq = 2`, then `seq = 1`, then `seq = 0`)
        //     across two separate REALITY TCP connections.
        {
            auto open_raw_h2 = [&]() -> std::pair<int, std::shared_ptr<xhttp::H2Connection>> {
                int fd = ::socket(AF_INET, SOCK_STREAM, 0);
                assert(fd >= 0);
                sockaddr_in sin{};
                sin.sin_family = AF_INET;
                sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                sin.sin_port = htons(xport);
                assert(::connect(fd, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)) == 0);

                uint32_t now = static_cast<uint32_t>(
                    std::chrono::duration_cast<std::chrono::seconds>(
                        std::chrono::system_clock::now().time_since_epoch())
                        .count());
                auto offer = reality::build_client_offer(reality_pub, sid,
                                                         "www.example.com", {"h2"}, now);
                assert(offer.has_value());
                auto eng = std::make_shared<reality::ClientSessionEngine>(std::move(*offer));
                assert(eng->handshake(fd));
                assert(eng->negotiated_alpn() == "h2");

                xhttp::ByteTransport bio;
                bio.read_chunk = [eng, fd](std::vector<uint8_t>& out) -> bool {
                    auto p = eng->read_server(fd);
                    if (!p.has_value()) return false;
                    out = std::move(*p);
                    return true;
                };
                bio.write_all = [eng, fd](const uint8_t* d, size_t n) -> bool {
                    return eng->write_server(fd, d, n);
                };
                bio.close_transport = [fd]() { ::shutdown(fd, SHUT_RDWR); };
                auto h2 = xhttp::H2Connection::create_client(std::move(bio));
                assert(h2 != nullptr);
                return {fd, h2};
            };

            auto [down_fd, down_h2] = open_raw_h2();
            auto [up_fd, up_h2] = open_raw_h2();
            std::string sess = xhttp::generate_session_uuid();

            // Send POST seq=2 and seq=1 BEFORE GET and BEFORE seq=0.
            auto post_seq = [&](uint64_t seq, const uint8_t* bytes, size_t len) {
                std::string p = "/xhttp-api/" + sess + "/" + std::to_string(seq);
                auto s = up_h2->open_stream("POST", "https", "www.example.com", p,
                                            {{"content-length", std::to_string(len)}},
                                            false);
                assert(s != nullptr);
                assert(s->write_body(bytes, len, true));
                assert(s->wait_response_status() == 200);
            };

            const char* part1 = "FIRST_CHUNK|";
            const char* part2 = "SECOND_CHUNK";
            post_seq(2, reinterpret_cast<const uint8_t*>(part2), std::strlen(part2));
            post_seq(1, reinterpret_cast<const uint8_t*>(part1), std::strlen(part1));

            auto down_s = down_h2->open_stream(
                "GET", "https", "www.example.com", "/xhttp-api/" + sess, {}, true);
            assert(down_s != nullptr && down_s->wait_response_status() == 200);

            // Now send seq=0 with the VLESS request header.
            vl::Request vreq;
            vreq.user_id = vl::parse_uuid("b831381d-6324-4d53-ad4f-8cda48b30811").value();
            vreq.command = vl::CommandTcp;
            vreq.host = "127.0.0.1";
            vreq.port = plain_echo_server.port();
            auto vreq_bytes = vl::encode_request(vreq).value();
            post_seq(0, vreq_bytes.data(), vreq_bytes.size());

            // Read 2-byte VLESS response [0x00, 0x00] + "FIRST_CHUNK|SECOND_CHUNK".
            std::string expected = std::string(part1) + std::string(part2);
            std::vector<uint8_t> got;
            while (got.size() < 2 + expected.size()) {
                uint8_t tmp[256];
                bool failed = false;
                size_t n = down_s->read_body(tmp, sizeof(tmp), failed);
                assert(!failed && n > 0);
                got.insert(got.end(), tmp, tmp + n);
            }
            assert(got[0] == 0x00 && got[1] == 0x00);
            std::string actual(reinterpret_cast<const char*>(got.data() + 2),
                               expected.size());
            assert(actual == expected);

            std::fprintf(stderr, "vless_e2e C3 stream cleanup\n");
            // C3. XHTTP H2 stream erasure on close + OPTIONS CORS preflight +
            //     413 oversized packet-up POST rejection.
            for (int i = 0; i < 8; ++i) {
                auto opt_s = up_h2->open_stream(
                    "OPTIONS", "https", "www.example.com",
                    "/xhttp-api/" + sess,
                    {{"origin", "https://app.example.com"},
                     {"access-control-request-method", "POST"}},
                    /*end_stream=*/true);
                assert(opt_s != nullptr);
                assert(opt_s->wait_response_status() == 200);
                assert(opt_s->header("access-control-allow-methods").has_value());
            }
            // All completed POST + OPTIONS streams on `up_h2` must be erased.
            assert(up_h2->active_stream_count() == 0);

            // Oversized (> 1 MiB) packet-up POST must be rejected with HTTP 413.
            {
                std::vector<uint8_t> huge(1024 * 1024 + 1024, 0x77);
                std::string p = "/xhttp-api/" + xhttp::generate_session_uuid() + "/0";
                auto big_s = up_h2->open_stream(
                    "POST", "https", "www.example.com", p,
                    {{"content-length", std::to_string(huge.size())}}, false);
                assert(big_s != nullptr);
                (void)big_s->write_body(huge.data(), huge.size(), true);
                assert(big_s->wait_response_status() == 413);
            }
            assert(up_h2->active_stream_count() == 0);

            std::fprintf(stderr, "vless_e2e C4 unpaired GET\n");
            // C4. P0-7: Unpaired GET times out at pairing_timeout (200ms), while
            //     a PAIRED packet-up session survives > 2x pairing_timeout (450ms)
            //     with no uplink activity.
            {
                std::string unpaired = xhttp::generate_session_uuid();
                auto u_get = down_h2->open_stream(
                    "GET", "https", "www.example.com", "/xhttp-api/" + unpaired, {}, true);
                assert(u_get != nullptr && u_get->wait_response_status() == 200);
                uint8_t u_tmp[64];
                bool u_failed = false;
                size_t u_n = u_get->read_body(u_tmp, sizeof(u_tmp), u_failed);
                assert(u_n == 0);  // closed cleanly after pairing timeout.
            }
            std::fprintf(stderr, "vless_e2e C4 paired GET\n");
            {
                std::string paired_sess = xhttp::generate_session_uuid();
                auto p_get = down_h2->open_stream(
                    "GET", "https", "www.example.com", "/xhttp-api/" + paired_sess, {}, true);
                assert(p_get != nullptr && p_get->wait_response_status() == 200);

                // Pair via POST seq=0 (VLESS header).
                auto p0 = up_h2->open_stream(
                    "POST", "https", "www.example.com",
                    "/xhttp-api/" + paired_sess + "/0",
                    {{"content-length", std::to_string(vreq_bytes.size())}}, false);
                assert(p0 != nullptr &&
                       p0->write_body(vreq_bytes.data(), vreq_bytes.size(), true) &&
                       p0->wait_response_status() == 200);

                // Stay idle on uplink for 450ms (> 2x the 200ms pairing timeout).
                std::this_thread::sleep_for(std::chrono::milliseconds(450));

                const char* msg = "SURVIVED_IDLE_UPLINK";
                auto p1 = up_h2->open_stream(
                    "POST", "https", "www.example.com",
                    "/xhttp-api/" + paired_sess + "/1",
                    {{"content-length", std::to_string(std::strlen(msg))}}, false);
                assert(p1 != nullptr &&
                       p1->write_body(reinterpret_cast<const uint8_t*>(msg),
                                      std::strlen(msg), true) &&
                       p1->wait_response_status() == 200);

                std::vector<uint8_t> pgot;
                while (pgot.size() < 2 + std::strlen(msg)) {
                    uint8_t buf[128];
                    bool failed = false;
                    size_t n = p_get->read_body(buf, sizeof(buf), failed);
                    assert(!failed && n > 0);
                    pgot.insert(pgot.end(), buf, buf + n);
                }
                assert(pgot[0] == 0x00 && pgot[1] == 0x00);
                assert(std::memcmp(pgot.data() + 2, msg, std::strlen(msg)) == 0);
                p_get->cancel();
            }

            std::fprintf(stderr, "vless_e2e C5 server first\n");
            // C5. Server-first banner over XHTTP stream-one with `sniff: true`.
            {
                VlessLandingConfig bcfg;
                bcfg.address = "127.0.0.1";
                bcfg.port = xport;
                bcfg.uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
                bcfg.network = "xhttp";
                bcfg.xhttp_path = "/xhttp-api";
                bcfg.xhttp_mode = "stream-one";
                bcfg.server_name = "www.example.com";
                bcfg.public_key = pub_b64;
                bcfg.short_id = "0011223344556677";
                auto bs = make_vless_landing(bcfg)(
                    Destination{"127.0.0.1", banner_origin_server.port(), Transport::Tcp});
                assert(bs != nullptr);
                const char* exp = "220 SERVER_FIRST_BANNER\r\n";
                char bgot[64] = {0};
                read_exact_stream(*bs, reinterpret_cast<uint8_t*>(bgot), std::strlen(exp));
                assert(std::memcmp(bgot, exp, std::strlen(exp)) == 0);
            }

            std::fprintf(stderr, "vless_e2e C6 multiplexing\n");
            // C6. Mux TCP >65535B write chunking + duplicate SessionID cleanup.
            {
                auto mux_s = up_h2->open_stream(
                    "POST", "https", "www.example.com", "/xhttp-api/",
                    {{"content-type", "application/grpc"}}, false);
                assert(mux_s != nullptr && mux_s->wait_response_status() == 200);

                vl::Request mreq;
                mreq.user_id =
                    vl::parse_uuid("b831381d-6324-4d53-ad4f-8cda48b30811").value();
                mreq.command = vl::CommandMux;
                auto mreq_wire = vl::encode_request(mreq).value();
                assert(mux_s->write_body(mreq_wire.data(), mreq_wire.size(), false));

                vl::MuxFrame mnew;
                mnew.id = 42;
                mnew.status = vl::kMuxStatusNew;
                mnew.network = vl::kMuxNetTcp;
                mnew.host = "127.0.0.1";
                mnew.port = plain_echo_server.port();
                mnew.has_target = true;
                auto mnew_wire = vl::encode_mux_frame(mnew).value();
                assert(mux_s->write_body(mnew_wire.data(), mnew_wire.size(), false));

                // Send 96 KiB (> 65535B) in chunked Mux TCP frames and verify exact echo.
                std::vector<uint8_t> big_mux(96 * 1024);
                for (size_t i = 0; i < big_mux.size(); ++i) {
                    big_mux[i] = static_cast<uint8_t>((i * 53 + 11) & 0xFF);
                }
                auto big_wire =
                    vl::encode_mux_tcp_chunks(42, big_mux.data(), big_mux.size()).value();
                assert(mux_s->write_body(big_wire.data(), big_wire.size(), false));

                std::vector<uint8_t> rx;
                bool resp_done = false;
                auto pull_h2_mux = [&]() -> vl::MuxFrame {
                    for (;;) {
                        if (resp_done) {
                            vl::MuxFrame f;
                            size_t used = 0;
                            auto st = vl::try_decode_mux_frame(rx.data(), rx.size(), f, used);
                            if (st == vl::ParseStatus::Ok) {
                                rx.erase(rx.begin(), rx.begin() + static_cast<ptrdiff_t>(used));
                                return f;
                            }
                            assert(st == vl::ParseStatus::NeedMore);
                        }
                        uint8_t tmp[16384];
                        bool failed = false;
                        size_t n = mux_s->read_body(tmp, sizeof(tmp), failed);
                        assert(!failed && n > 0);
                        rx.insert(rx.end(), tmp, tmp + n);
                        if (!resp_done && rx.size() >= 2) {
                            assert(rx[0] == 0x00 && rx[1] == 0x00);
                            rx.erase(rx.begin(), rx.begin() + 2);
                            resp_done = true;
                        }
                    }
                };

                std::vector<uint8_t> echoed;
                while (echoed.size() < big_mux.size()) {
                    auto f = pull_h2_mux();
                    assert(f.id == 42 && f.status == vl::kMuxStatusKeep);
                    echoed.insert(echoed.end(), f.payload.begin(), f.payload.end());
                }
                assert(echoed == big_mux);

                // Duplicate SessionID=42 (Xray#5110) without closing old id=42 first.
                vl::MuxFrame dup_new = mnew;
                dup_new.option = vl::kMuxOptionData;
                const char* dup_msg = "DUP_SESSION_REPLACED";
                dup_new.payload.assign(dup_msg, dup_msg + std::strlen(dup_msg));
                auto dup_wire = vl::encode_mux_frame(dup_new).value();
                assert(mux_s->write_body(dup_wire.data(), dup_wire.size(), false));

                std::string dup_got;
                while (dup_got.size() < std::strlen(dup_msg)) {
                    auto f = pull_h2_mux();
                    if (f.id == 42 && (f.option & vl::kMuxOptionData) != 0) {
                        dup_got.append(reinterpret_cast<const char*>(f.payload.data()),
                                       f.payload.size());
                    }
                }
                assert(dup_got == dup_msg);
                mux_s->cancel();
            }

            down_h2->shutdown();
            up_h2->shutdown();
            ::close(down_fd);
            ::close(up_fd);

            std::fprintf(stderr, "vless_e2e C7 flow control\n");
            // C7. H2 strict receive flow-control enforcement: a malicious peer
            //     that ignores the advertised 1.5 MiB window and blasts > 1.5 MiB
            //     of DATA frames into an unread stream receives GOAWAY with
            //     FLOW_CONTROL_ERROR (0x03) and is disconnected immediately.
            {
                int h2_sp[2];
                assert(::socketpair(AF_UNIX, SOCK_STREAM, 0, h2_sp) == 0);
                int fl1 = ::fcntl(h2_sp[1], F_GETFL, 0);
                assert(fl1 >= 0 && ::fcntl(h2_sp[1], F_SETFL, fl1 | O_NONBLOCK) == 0);
#ifdef SO_NOSIGPIPE
                int one = 1;
                ::setsockopt(h2_sp[0], SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
                ::setsockopt(h2_sp[1], SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
                xhttp::ByteTransport srv_io;
                srv_io.read_chunk = [sfd = h2_sp[0]](std::vector<uint8_t>& out) -> bool {
                    out.resize(32768);
                    ssize_t n = ::recv(sfd, out.data(), out.size(), 0);
                    if (n <= 0) return false;
                    out.resize(static_cast<size_t>(n));
                    return true;
                };
                srv_io.write_all = [sfd = h2_sp[0]](const uint8_t* d, size_t len) -> bool {
                    size_t off = 0;
                    while (off < len) {
                        ssize_t w = ::send(sfd, d + off, len - off, 0);
                        if (w <= 0) return false;
                        off += static_cast<size_t>(w);
                    }
                    return true;
                };
                srv_io.close_transport = [sfd = h2_sp[0]]() {
                    ::shutdown(sfd, SHUT_RDWR);
                };

                // Queue raw H2 client preface + empty SETTINGS + HEADERS(stream 1, POST https /)
                // BEFORE `create_server()` synchronously reads the 24-byte client preface.
                const uint8_t init_wire[] = {
                    'P',  'R',  'I',  ' ',  '*',  ' ',  'H',  'T',  'T',  'P',  '/',  '2',
                    '.',  '0',  '\r', '\n', '\r', '\n', 'S',  'M',  '\r', '\n', '\r', '\n',
                    0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,  // SETTINGS
                    0x00, 0x00, 0x03, 0x01, 0x04, 0x00, 0x00, 0x00, 0x01,  // HEADERS sid=1
                    0x83, 0x87, 0x84                                       // POST, https, /
                };
                assert(::send(h2_sp[1], init_wire, sizeof(init_wire), 0) ==
                       static_cast<ssize_t>(sizeof(init_wire)));

                auto srv_h2 = xhttp::H2Connection::create_server(std::move(srv_io));
                assert(srv_h2 != nullptr);

                auto held_stream = srv_h2->accept_stream();
                assert(held_stream != nullptr);

                // Drain any initial server preface frames while blasting 104 * 16384B
                // (~1.625 MiB > 1.5 MiB window) DATA frames on stream 1 without reading
                // on `held_stream`.
                std::atomic<bool> saw_flow_ctrl_goaway{false};
                std::thread rx_thr([&]() {
                    std::vector<uint8_t> rbuf;
                    uint8_t tmp[4096];
                    for (;;) {
                        pollfd rpfd{h2_sp[1], POLLIN, 0};
                        int pr = ::poll(&rpfd, 1, 2000);
                        if (pr <= 0) break;
                        ssize_t n = ::recv(h2_sp[1], tmp, sizeof(tmp), 0);
                        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                            continue;
                        }
                        if (n <= 0) break;
                        rbuf.insert(rbuf.end(), tmp, tmp + n);
                        while (rbuf.size() >= 9) {
                            size_t flen = (size_t(rbuf[0]) << 16) |
                                          (size_t(rbuf[1]) << 8) | rbuf[2];
                            if (rbuf.size() < 9 + flen) break;
                            if (rbuf[3] == 0x07 && flen >= 8) {  // GOAWAY
                                uint32_t err = (uint32_t(rbuf[9 + 4]) << 24) |
                                               (uint32_t(rbuf[9 + 5]) << 16) |
                                               (uint32_t(rbuf[9 + 6]) << 8) |
                                               uint32_t(rbuf[9 + 7]);
                                if (err == 0x03) {  // FLOW_CONTROL_ERROR
                                    saw_flow_ctrl_goaway.store(true);
                                }
                            }
                            rbuf.erase(rbuf.begin(),
                                       rbuf.begin() + static_cast<ptrdiff_t>(9 + flen));
                        }
                        if (saw_flow_ctrl_goaway.load()) break;
                    }
                });

                std::vector<uint8_t> data_frame(9 + 16384, 0x42);
                data_frame[0] = 0x00;
                data_frame[1] = 0x40;
                data_frame[2] = 0x00;  // length = 16384
                data_frame[3] = 0x00;  // DATA
                data_frame[4] = 0x00;
                data_frame[5] = 0x00;
                data_frame[6] = 0x00;
                data_frame[7] = 0x00;
                data_frame[8] = 0x01;  // stream 1
                for (int i = 0; i < 104 && !saw_flow_ctrl_goaway.load(); ++i) {
                    size_t off = 0;
                    bool send_failed = false;
                    while (off < data_frame.size() && !saw_flow_ctrl_goaway.load()) {
                        pollfd wpfd{h2_sp[1], POLLOUT, 0};
                        int pr = ::poll(&wpfd, 1, 50);
                        if (pr < 0) {
                            send_failed = true;
                            break;
                        }
                        if (pr == 0) continue;
                        ssize_t w = ::send(h2_sp[1], data_frame.data() + off,
                                           data_frame.size() - off, MSG_DONTWAIT);
                        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                            continue;
                        }
                        if (w <= 0) {
                            send_failed = true;
                            break;
                        }
                        off += static_cast<size_t>(w);
                    }
                    if (send_failed) break;
                }
                ::shutdown(h2_sp[1], SHUT_WR);
                rx_thr.join();
                assert(saw_flow_ctrl_goaway.load());
                assert(!srv_h2->is_open());
                srv_h2->shutdown();
                ::close(h2_sp[0]);
                ::close(h2_sp[1]);
            }

            // C8. Multi-MiB (> 1.5 MiB H2 flow-control window) concurrent
            //     bidirectional stress across all 3 XHTTP modes (`stream-one`,
            //     `stream-up`, `packet-up`) with non-aligned 98,317B prime writes
            //     and immediate `close_write()` (guards against `direct_sink`
            //     handoff byte reordering at 32,742B and premature EOF truncation
            //     when `sent_eof && recv_eof` fires while `recv_buf` is non-empty).
            for (const char* xmode : {"stream-one", "stream-up", "packet-up"}) {
                std::fprintf(stderr, "vless_e2e C8 %s\n", xmode);
                VlessLandingConfig mcfg;
                mcfg.address = "127.0.0.1";
                mcfg.port = xport;
                mcfg.uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
                mcfg.network = "xhttp";
                mcfg.xhttp_path = "/xhttp-api";
                mcfg.xhttp_mode = xmode;
                mcfg.server_name = "www.example.com";
                mcfg.public_key = pub_b64;
                mcfg.short_id = "0011223344556677";
                auto mland = make_vless_landing(mcfg);

                constexpr size_t kStreams = 4;
                constexpr size_t kBytesPerStream = 3 * 1024 * 1024;  // 3 MiB > 1.5 MiB
                std::vector<std::thread> workers;
                workers.reserve(kStreams);
                for (size_t sid = 0; sid < kStreams; ++sid) {
                    workers.emplace_back([&, sid]() {
                        auto pat = [](size_t s, size_t off) noexcept -> uint8_t {
                            uint64_t x = (uint64_t(s) * 0x9e3779b97f4a7c15ULL) ^
                                         (uint64_t(off) * 0xbf58476d1ce4e5b9ULL);
                            return static_cast<uint8_t>((x ^ (x >> 29)) & 0xFF);
                        };
                        auto s = mland(Destination{
                            "127.0.0.1", plain_echo_server.port(), Transport::Tcp});
                        assert(s != nullptr);
                        std::thread rth([&]() {
                            std::vector<uint8_t> rbuf(65536);
                            size_t roff = 0;
                            while (roff < kBytesPerStream) {
                                size_t n = s->read(
                                    rbuf.data(),
                                    std::min(rbuf.size(), kBytesPerStream - roff));
                                assert(n > 0);
                                for (size_t i = 0; i < n; ++i) {
                                    assert(rbuf[i] == pat(sid, roff + i));
                                }
                                roff += n;
                            }
                        });
                        std::vector<uint8_t> wbuf(98317);
                        size_t woff = 0;
                        while (woff < kBytesPerStream) {
                            size_t step = std::min(wbuf.size(), kBytesPerStream - woff);
                            for (size_t i = 0; i < step; ++i) {
                                wbuf[i] = pat(sid, woff + i);
                            }
                            assert(s->write(wbuf.data(), step) == step);
                            woff += step;
                        }
                        s->close_write();
                        rth.join();
                    });
                }
                for (auto& w : workers) w.join();
            }
        }
        std::fprintf(stderr, "vless_e2e C shutdown\n");
    }

    // D. VLESS Post-Quantum Encryption (`mlkem768x25519plus`):
    //    - D1: raw TCP (`security: "none"`) across `native`, `xorpub`, `random`
    //          x `1rtt` & `0rtt` with dual-key ML-KEM-768 + X25519 relay chain,
    //          `flow: ""`, `flow: "xtls-rprx-vision"` (plain + inner TLS 1.3
    //          checking 3-mode kCommandDirect), `CommandUdp`, `Outbound::dispatch`,
    //          and `CommandMux` / XUDP.
    //    - D2: layered `REALITY + TCP + VLESS Encryption` (`DirectMode::KeepOuter`).
    //    - D3: `XHTTP + REALITY + VLESS Encryption` (`stream-one`, `stream-up`,
    //          `packet-up`) and raw `h2c` `XHTTP + VLESS Encryption`.
    {
        namespace venc = kerlico::vless::enc;
        auto b64url = [](const uint8_t* data, size_t len) {
            static constexpr char kTbl[] =
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
            std::string out;
            out.reserve((len * 4 + 2) / 3);
            uint32_t acc = 0;
            int bits = 0;
            for (size_t i = 0; i < len; ++i) {
                acc = (acc << 8) | data[i];
                bits += 8;
                while (bits >= 6) {
                    bits -= 6;
                    out.push_back(kTbl[(acc >> bits) & 0x3Fu]);
                }
            }
            if (bits > 0) out.push_back(kTbl[(acc << (6 - bits)) & 0x3Fu]);
            return out;
        };
        uint8_t xpriv[32]{}, xpub[32]{};
        X25519_keypair(xpub, xpriv);
        uint8_t ml_seed[MLKEM_SEED_BYTES]{}, ml_ek[MLKEM768_PUBLIC_KEY_BYTES]{};
        {
            MLKEM768_private_key dk{};
            MLKEM768_generate_key(ml_ek, ml_seed, &dk);
        }
        const std::string srv_keys =
            b64url(ml_seed, sizeof(ml_seed)) + "." + b64url(xpriv, sizeof(xpriv));
        const std::string cli_keys =
            b64url(ml_ek, sizeof(ml_ek)) + "." + b64url(xpub, sizeof(xpub));

        // D1. Raw TCP across native, xorpub, random x 1rtt & 0rtt.
        for (const char* mode : {"native", "xorpub", "random"}) {
            std::fprintf(stderr, "vless_e2e D1 %s\n", mode);
            Outbound ob;
            Stats st;
            VlessInbound inbound("vless-enc-" + std::string(mode), ob, st);
            assert(inbound.add_user({"alice", "b831381d-6324-4d53-ad4f-8cda48b30811",
                                     "xtls-rprx-vision"}));
            assert(inbound.add_user({"plain", "11223344-5566-7788-99aa-bbccddeeff00",
                                     ""}));
            VlessListenOptions opts;
            opts.network = "tcp";
            opts.security = "none";
            opts.decryption = std::string("mlkem768x25519plus.") + mode + ".600s." +
                              srv_keys;
            assert(inbound.listen_ex("127.0.0.1", 0, "", {}, {}, "", 0, opts));
            const uint16_t eport = inbound.bound_port();
            assert(eport > 0);
            const bool expect_raw_splice = (std::strcmp(mode, "random") != 0);

            for (const char* rtt : {"1rtt", "0rtt"}) {
                const std::string enc_str = std::string("mlkem768x25519plus.") + mode +
                                            "." + rtt + "." + cli_keys;
                // D1a. flow: "" bulk 256 KiB echo (2 rounds on 0rtt to exercise ticket cache).
                VlessLandingConfig pcfg;
                pcfg.address = "127.0.0.1";
                pcfg.port = eport;
                pcfg.uuid = "11223344-5566-7788-99aa-bbccddeeff00";
                pcfg.flow = "";
                pcfg.network = "tcp";
                pcfg.security = "none";
                pcfg.encryption = enc_str;
                auto pland = make_vless_landing(pcfg);
                const int rounds = (std::strcmp(rtt, "0rtt") == 0) ? 2 : 1;
                for (int r = 0; r < rounds; ++r) {
                    auto s = pland(Destination{"127.0.0.1", plain_echo_server.port(),
                                               Transport::Tcp});
                    assert(s != nullptr);
                    std::vector<uint8_t> bulk(256 * 1024);
                    for (size_t i = 0; i < bulk.size(); ++i) {
                        bulk[i] = static_cast<uint8_t>((i * 131 + r * 17 + 3) & 0xFF);
                    }
                    std::vector<uint8_t> got(bulk.size());
                    std::thread rthr([&]() {
                        read_exact_stream(*s, got.data(), got.size());
                    });
                    write_all_stream(*s, bulk.data(), bulk.size());
                    rthr.join();
                    assert(got == bulk);
                }

                // D1b. Vision plain (kCommandEnd) + inner TLS 1.3 (kCommandDirect).
                VlessLandingConfig vcfg = pcfg;
                vcfg.uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
                vcfg.flow = "xtls-rprx-vision";
                auto vland = make_vless_landing(vcfg);
                for (int r = 0; r < rounds; ++r) {
                    auto ps = vland(Destination{"127.0.0.1", plain_echo_server.port(),
                                                Transport::Tcp});
                    assert(ps != nullptr);
                    std::string ping = "GET /enc HTTP/1.1\r\nHost: test\r\n\r\n";
                    write_all_stream(*ps,
                                     reinterpret_cast<const uint8_t*>(ping.data()),
                                     ping.size());
                    std::string pong(ping.size(), '\0');
                    read_exact_stream(*ps,
                                      reinterpret_cast<uint8_t*>(pong.data()),
                                      pong.size());
                    assert(pong == ping);
                    assert(ps->splice_read_fd() == -1);

                    auto ts = vland(Destination{"127.0.0.1", tls13_origin_server.port(),
                                                Transport::Tcp});
                    assert(ts != nullptr);
                    SSL* inner_ssl = SSL_new(tls_ctx.client_ctx);
                    BIO* bio = BIO_new(make_stream_bio_method());
                    BIO_set_data(bio, ts.get());
                    SSL_set_bio(inner_ssl, bio, bio);
                    SSL_set_tlsext_host_name(inner_ssl, "enc.origin.test");
                    assert(SSL_connect(inner_ssl) == 1);
                    std::vector<uint8_t> payload(128 * 1024);
                    for (size_t i = 0; i < payload.size(); ++i) {
                        payload[i] = static_cast<uint8_t>((i * 73 + r * 11 + 9) & 0xFF);
                    }
                    std::vector<uint8_t> recv(payload.size());
                    size_t woff = 0;
                    while (woff < payload.size()) {
                        int n = SSL_write(inner_ssl, payload.data() + woff,
                                          static_cast<int>(std::min<size_t>(
                                              20000, payload.size() - woff)));
                        assert(n > 0);
                        woff += static_cast<size_t>(n);
                    }
                    size_t roff = 0;
                    while (roff < recv.size()) {
                        int n = SSL_read(inner_ssl, recv.data() + roff,
                                         static_cast<int>(recv.size() - roff));
                        assert(n > 0);
                        roff += static_cast<size_t>(n);
                    }
                    assert(recv == payload);
                    if (expect_raw_splice) {
                        assert(ts->splice_read_fd() >= 0);
                        assert(ts->splice_write_fd() >= 0);
                    } else {
                        assert(ts->splice_read_fd() == -1);
                        assert(ts->splice_write_fd() == -1);
                    }
                    SSL_free(inner_ssl);
                }

                // D1c. CommandUdp over VLESS Encryption.
                {
                    auto us = pland(Destination{"127.0.0.1", udp_origin_server.port(),
                                                Transport::Udp});
                    assert(us != nullptr);
                    for (int i = 0; i < 4; ++i) {
                        std::string dg = std::string("enc-udp-") + mode + "-" +
                                         std::to_string(i);
                        assert(us->write(reinterpret_cast<const uint8_t*>(dg.data()),
                                         dg.size()) == dg.size());
                        uint8_t rbuf[512];
                        size_t rn = us->read(rbuf, sizeof(rbuf));
                        std::string exp = "UDP_ECHO:" + dg;
                        assert(rn == exp.size());
                        assert(std::memcmp(rbuf, exp.data(), rn) == 0);
                    }
                }
            }

            // D1d. Outbound::dispatch + Vision + inner TLS 1.3 (exercises both
            //      RawSocket splice and XorHeadersOnly fallback inside Outbound).
            if (std::strcmp(mode, "native") == 0 || std::strcmp(mode, "random") == 0) {
                VlessLandingConfig dcfg;
                dcfg.address = "127.0.0.1";
                dcfg.port = eport;
                dcfg.uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
                dcfg.flow = "xtls-rprx-vision";
                dcfg.network = "tcp";
                dcfg.security = "none";
                dcfg.encryption = std::string("mlkem768x25519plus.") + mode +
                                  ".0rtt." + cli_keys;
                auto dland = make_vless_landing(dcfg);
                Outbound client_ob;
                Stats client_stats;
                client_ob.add_landing_endpoint({"enc-ep", dland});
                int sp[2];
                assert(::socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
#ifdef SO_NOSIGPIPE
                int one = 1;
                ::setsockopt(sp[0], SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
                ::setsockopt(sp[1], SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
                class PairStream : public InboundStream {
                public:
                    explicit PairStream(int fd) : fd_(fd) {}
                    ~PairStream() override { if (fd_ >= 0) ::close(fd_); }
                    int splice_read_fd() const override { return fd_; }
                    int splice_write_fd() const override { return fd_; }
                    size_t read(uint8_t* buf, size_t cap) override {
                        ssize_t n = ::recv(fd_, buf, cap, 0);
                        return n > 0 ? static_cast<size_t>(n) : 0;
                    }
                    size_t write(const uint8_t* data, size_t len) override {
                        size_t d = 0;
                        while (d < len) {
                            ssize_t n = ::send(fd_, data + d, len - d, 0);
                            if (n <= 0) return 0;
                            d += static_cast<size_t>(n);
                        }
                        return d;
                    }
                    void close_write() override {
                        if (fd_ >= 0) ::shutdown(fd_, SHUT_WR);
                    }
                private:
                    int fd_{-1};
                };
                auto local_st = std::make_shared<PairStream>(sp[0]);
                std::thread rthr([&]() {
                    Handoff h{"cli", "u1",
                              Destination{"127.0.0.1", tls13_origin_server.port(),
                                          Transport::Tcp},
                              local_st};
                    assert(client_ob.dispatch(std::move(h), {}, OutboundChoice::Landing,
                                              client_stats,
                                              std::optional<std::string>{"enc-ep"}));
                });
                SSL* ssl = SSL_new(tls_ctx.client_ctx);
                SSL_set_fd(ssl, sp[1]);
                SSL_set_tlsext_host_name(ssl, "enc.dispatch.test");
                assert(SSL_connect(ssl) == 1);
                std::vector<uint8_t> big(256 * 1024);
                for (size_t i = 0; i < big.size(); ++i) {
                    big[i] = static_cast<uint8_t>((i * 97 + 31) & 0xFF);
                }
                std::vector<uint8_t> echoed(big.size());
                for (size_t r = 0; r < 4; ++r) {
                    size_t base = r * 65536, woff = 0, roff = 0;
                    while (woff < 65536) {
                        int n = SSL_write(ssl, big.data() + base + woff,
                                          static_cast<int>(65536 - woff));
                        assert(n > 0);
                        woff += static_cast<size_t>(n);
                    }
                    while (roff < 65536) {
                        int n = SSL_read(ssl, echoed.data() + base + roff,
                                         static_cast<int>(65536 - roff));
                        assert(n > 0);
                        roff += static_cast<size_t>(n);
                    }
                }
                assert(echoed == big);
                SSL_shutdown(ssl);
                SSL_free(ssl);
                ::close(sp[1]);
                rthr.join();
            }

            // D1e. CommandMux / XUDP over raw TCP VLESS Encryption.
            if (std::strcmp(mode, "native") == 0) {
                venc::ParsedEncryption pe;
                std::string perr;
                assert(venc::parse_encryption(
                    "mlkem768x25519plus.native.1rtt." + cli_keys, pe, perr));
                auto cstate = venc::ClientState::create(pe, perr);
                assert(cstate != nullptr);
                int fd = ::socket(AF_INET, SOCK_STREAM, 0);
                assert(fd >= 0);
                sockaddr_in sin{};
                sin.sin_family = AF_INET;
                sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                sin.sin_port = htons(eport);
                assert(::connect(fd, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)) == 0);
                venc::ClientSessionEngine ceng(cstate);
                assert(ceng.handshake_fd(fd));
                vl::Request req;
                req.user_id =
                    vl::parse_uuid("11223344-5566-7788-99aa-bbccddeeff00").value();
                req.command = vl::CommandMux;
                auto req_wire = vl::encode_request(req).value();
                vl::MuxFrame mf;
                mf.id = 0;
                mf.status = vl::kMuxStatusNew;
                mf.option = vl::kMuxOptionData;
                mf.network = vl::kMuxNetUdp;
                mf.host = "127.0.0.1";
                mf.port = udp_origin_server.port();
                mf.has_target = true;
                mf.has_global_id = true;
                mf.global_id = {9, 8, 7, 6, 5, 4, 3, 2};
                const char* msg = "enc-xudp-ok";
                mf.payload.assign(msg, msg + std::strlen(msg));
                auto mf_wire = vl::encode_mux_frame(mf).value();
                std::vector<uint8_t> first = req_wire;
                first.insert(first.end(), mf_wire.begin(), mf_wire.end());
                assert(ceng.write_server(fd, first.data(), first.size()));
                std::vector<uint8_t> rx;
                bool resp_stripped = false;
                for (;;) {
                    std::vector<uint8_t> chunk;
                    assert(ceng.read_server_into(fd, chunk));
                    rx.insert(rx.end(), chunk.begin(), chunk.end());
                    if (!resp_stripped) {
                        size_t used = 0;
                        auto st2 = vl::try_parse_response(rx.data(), rx.size(), used);
                        assert(st2 != vl::ParseStatus::Invalid);
                        if (st2 == vl::ParseStatus::Ok) {
                            rx.erase(rx.begin(), rx.begin() + static_cast<std::ptrdiff_t>(used));
                            resp_stripped = true;
                        }
                    }
                    if (resp_stripped) {
                        vl::MuxFrame rf;
                        size_t used = 0;
                        auto st2 = vl::try_decode_mux_frame(rx.data(), rx.size(), rf, used);
                        assert(st2 != vl::ParseStatus::Invalid);
                        if (st2 == vl::ParseStatus::Ok) {
                            std::string got_s(rf.payload.begin(), rf.payload.end());
                            assert(got_s == "UDP_ECHO:enc-xudp-ok");
                            break;
                        }
                    }
                }
                ::close(fd);
            }
        }

        // D2. Layered REALITY + TCP + VLESS Encryption (`DirectMode::KeepOuter`).
        {
            std::fprintf(stderr, "vless_e2e D2 layered reality+enc\n");
            Outbound ob;
            ob.set_dns(resolver);
            Stats st;
            VlessInbound inbound("vless-layered", ob, st);
            assert(inbound.add_user({"alice", "b831381d-6324-4d53-ad4f-8cda48b30811",
                                     "xtls-rprx-vision"}));
            auto sid = reality::parse_short_id("22334455").value();
            VlessListenOptions opts;
            opts.network = "tcp";
            opts.security = "reality";
            opts.decryption = "mlkem768x25519plus.native.600s." + srv_keys;
            assert(inbound.listen_ex("127.0.0.1", 0, priv_b64, {"www.example.com"},
                                     {sid}, "decoy.internal.test", decoy_server.port(),
                                     opts));
            VlessLandingConfig lcfg;
            lcfg.address = "127.0.0.1";
            lcfg.port = inbound.bound_port();
            lcfg.uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
            lcfg.flow = "xtls-rprx-vision";
            lcfg.network = "tcp";
            lcfg.security = "reality";
            lcfg.encryption = "mlkem768x25519plus.native.0rtt." + cli_keys;
            lcfg.server_name = "www.example.com";
            lcfg.public_key = pub_b64;
            lcfg.short_id = "22334455";
            lcfg.dns = resolver;
            auto land = make_vless_landing(lcfg);
            auto ts = land(Destination{"127.0.0.1", tls13_origin_server.port(),
                                       Transport::Tcp});
            assert(ts != nullptr);
            SSL* inner_ssl = SSL_new(tls_ctx.client_ctx);
            BIO* bio = BIO_new(make_stream_bio_method());
            BIO_set_data(bio, ts.get());
            SSL_set_bio(inner_ssl, bio, bio);
            SSL_set_tlsext_host_name(inner_ssl, "layered.origin.test");
            assert(SSL_connect(inner_ssl) == 1);
            std::vector<uint8_t> payload(128 * 1024);
            for (size_t i = 0; i < payload.size(); ++i) {
                payload[i] = static_cast<uint8_t>((i * 41 + 7) & 0xFF);
            }
            size_t woff = 0, roff = 0;
            std::vector<uint8_t> recv(payload.size());
            while (woff < payload.size()) {
                int n = SSL_write(inner_ssl, payload.data() + woff,
                                  static_cast<int>(std::min<size_t>(
                                      20000, payload.size() - woff)));
                assert(n > 0);
                woff += static_cast<size_t>(n);
            }
            while (roff < recv.size()) {
                int n = SSL_read(inner_ssl, recv.data() + roff,
                                 static_cast<int>(recv.size() - roff));
                assert(n > 0);
                roff += static_cast<size_t>(n);
            }
            assert(recv == payload);
            assert(ts->splice_read_fd() == -1);
            assert(ts->splice_write_fd() == -1);
            SSL_free(inner_ssl);
        }

        // D3. XHTTP + REALITY + VLESS Encryption (`stream-one`, `stream-up`,
        //     `packet-up`) and raw `h2c` XHTTP + VLESS Encryption (`stream-one`).
        {
            std::fprintf(stderr, "vless_e2e D3 xhttp reality+enc\n");
            Outbound ob;
            ob.set_dns(resolver);
            Stats st;
            VlessInbound inbound("vless-xhttp-enc", ob, st);
            assert(inbound.add_user({"alice", "b831381d-6324-4d53-ad4f-8cda48b30811",
                                     ""}));
            auto sid = reality::parse_short_id("66778899").value();
            VlessListenOptions opts;
            opts.network = "xhttp";
            opts.security = "reality";
            opts.decryption = "mlkem768x25519plus.native.600s." + srv_keys;
            opts.xhttp_path = "/enc-xhttp";
            opts.xhttp_mode = "auto";
            assert(inbound.listen_ex("127.0.0.1", 0, priv_b64, {"www.example.com"},
                                     {sid}, "decoy.internal.test", decoy_server.port(),
                                     opts));
            for (const char* xmode : {"stream-one", "stream-up", "packet-up"}) {
                VlessLandingConfig xcfg;
                xcfg.address = "127.0.0.1";
                xcfg.port = inbound.bound_port();
                xcfg.uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
                xcfg.network = "xhttp";
                xcfg.security = "reality";
                xcfg.encryption = "mlkem768x25519plus.native.1rtt." + cli_keys;
                xcfg.xhttp_path = "/enc-xhttp";
                xcfg.xhttp_mode = xmode;
                xcfg.server_name = "www.example.com";
                xcfg.public_key = pub_b64;
                xcfg.short_id = "66778899";
                xcfg.dns = resolver;
                auto xland = make_vless_landing(xcfg);
                auto s = xland(Destination{"127.0.0.1", plain_echo_server.port(),
                                           Transport::Tcp});
                assert(s != nullptr);
                std::vector<uint8_t> bulk(256 * 1024);
                for (size_t i = 0; i < bulk.size(); ++i) {
                    bulk[i] = static_cast<uint8_t>((i * 53 + 19) & 0xFF);
                }
                std::vector<uint8_t> got(bulk.size());
                std::thread rthr([&]() {
                    read_exact_stream(*s, got.data(), got.size());
                });
                write_all_stream(*s, bulk.data(), bulk.size());
                s->close_write();
                rthr.join();
                assert(got == bulk);
            }

            std::fprintf(stderr, "vless_e2e D3b xhttp h2c+enc\n");
            Outbound hob;
            Stats hst;
            VlessInbound hinbound("vless-h2c-enc", hob, hst);
            assert(hinbound.add_user({"alice", "b831381d-6324-4d53-ad4f-8cda48b30811",
                                      ""}));
            VlessListenOptions hopts;
            hopts.network = "xhttp";
            hopts.security = "none";
            hopts.decryption = "mlkem768x25519plus.random.600s." + srv_keys;
            hopts.xhttp_path = "/h2c-enc";
            hopts.xhttp_mode = "auto";
            assert(hinbound.listen_ex("127.0.0.1", 0, "", {}, {}, "", 0, hopts));
            VlessLandingConfig hcfg;
            hcfg.address = "127.0.0.1";
            hcfg.port = hinbound.bound_port();
            hcfg.uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
            hcfg.network = "xhttp";
            hcfg.security = "none";
            hcfg.encryption = "mlkem768x25519plus.random.1rtt." + cli_keys;
            hcfg.xhttp_path = "/h2c-enc";
            hcfg.xhttp_mode = "stream-one";
            auto hland = make_vless_landing(hcfg);
            auto hs = hland(Destination{"127.0.0.1", plain_echo_server.port(),
                                        Transport::Tcp});
            assert(hs != nullptr);
            std::vector<uint8_t> bulk(256 * 1024);
            for (size_t i = 0; i < bulk.size(); ++i) {
                bulk[i] = static_cast<uint8_t>((i * 61 + 23) & 0xFF);
            }
            std::vector<uint8_t> got(bulk.size());
            std::thread rthr([&]() {
                read_exact_stream(*hs, got.data(), got.size());
            });
            write_all_stream(*hs, bulk.data(), bulk.size());
            hs->close_write();
            rthr.join();
            assert(got == bulk);
        }
    }

    // E. Session limits, isolation and cancellation.
    //    - E1: XHTTP `StreamUp` client reset (> 128 worker pool size) & unpaired
    //          pairing timeout wake workers immediately without wedging `worker_pool_`.
    //    - E2: Pre-auth XHTTP `PacketUp` pending queue stays bounded (`<= 2 MiB`
    //          per session / `<= 16 MiB` global) even after `GET` claims downlink.
    //    - E3: Stalled `CommandMux` client socket never blocks `VlessRelayShard`
    //          threads for sibling sessions.
    //    - E4: `InboundStream::abort()` immediately interrupts blocked `read()`
    //          on landing streams, and REALITY `fallback_relay` concurrency cap
    //          prevents worker-pool starvation under unauthenticated floods.
    {
        std::fprintf(stderr, "vless_e2e E1 xhttp stream-up reset & pairing timeout\n");
        auto b64url_e = [](const uint8_t* data, size_t len) {
            static constexpr char kTbl[] =
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
            std::string out;
            out.reserve((len * 4 + 2) / 3);
            uint32_t acc = 0;
            int bits = 0;
            for (size_t i = 0; i < len; ++i) {
                acc = (acc << 8) | data[i];
                bits += 8;
                while (bits >= 6) {
                    bits -= 6;
                    out.push_back(kTbl[(acc >> bits) & 0x3Fu]);
                }
            }
            if (bits > 0) out.push_back(kTbl[(acc << (6 - bits)) & 0x3Fu]);
            return out;
        };
        uint8_t xpriv_e[32]{}, xpub_e[32]{};
        X25519_keypair(xpub_e, xpriv_e);
        const std::string srv_key_e = b64url_e(xpriv_e, sizeof(xpriv_e));
        const std::string cli_key_e = b64url_e(xpub_e, sizeof(xpub_e));

        // E1 & E2 over h2c XHTTP inbound (`xhttp_pairing_timeout_ms = 200`).
        {
            Outbound xob;
            Stats xst;
            VlessInbound xinbound("vless-e-xhttp", xob, xst);
            assert(xinbound.add_user({"alice", "b831381d-6324-4d53-ad4f-8cda48b30811", ""}));
            VlessListenOptions xopts;
            xopts.network = "xhttp";
            xopts.security = "none";
            xopts.decryption = "mlkem768x25519plus.native.600s." + srv_key_e;
            xopts.xhttp_path = "/hardening";
            xopts.xhttp_mode = "auto";
            xopts.xhttp_pairing_timeout_ms = 200;
            assert(xinbound.listen_ex("127.0.0.1", 0, "", {}, {}, "", 0, xopts));
            const uint16_t hport = xinbound.bound_port();

            auto dial_raw_h2c = [hport]() -> std::pair<int, std::shared_ptr<xhttp::H2Connection>> {
                int fd = ::socket(AF_INET, SOCK_STREAM, 0);
                assert(fd >= 0);
                sockaddr_in sin{};
                sin.sin_family = AF_INET;
                sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                sin.sin_port = htons(hport);
                assert(::connect(fd, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)) == 0);
                xhttp::ByteTransport bio;
                bio.read_chunk = [fd](std::vector<uint8_t>& out) -> bool {
                    out.resize(32768);
                    for (;;) {
                        ssize_t n = ::recv(fd, out.data(), out.size(), 0);
                        if (n < 0 && errno == EINTR) continue;
                        if (n <= 0) {
                            out.clear();
                            return false;
                        }
                        out.resize(static_cast<size_t>(n));
                        return true;
                    }
                };
                bio.write_all = [fd](const uint8_t* d, size_t len) -> bool {
                    size_t off = 0;
                    while (off < len) {
                        ssize_t w = ::send(fd, d + off, len - off, 0);
                        if (w <= 0) return false;
                        off += static_cast<size_t>(w);
                    }
                    return true;
                };
                bio.close_transport = [fd]() { ::shutdown(fd, SHUT_RDWR); };
                auto h2 = xhttp::H2Connection::create_client(std::move(bio));
                assert(h2 != nullptr);
                return {fd, std::move(h2)};
            };

            // E1a. Open 160 (> 128 worker_pool_ threads) unpaired StreamUp POSTs,
            //      wait for `:status 200`, and immediately `cancel()` (`RST_STREAM`).
            //      Every worker must wake immediately on `set_close_callback`.
            const auto t0 = std::chrono::steady_clock::now();
            {
                auto [fd, h2] = dial_raw_h2c();
                for (int i = 0; i < 160; ++i) {
                    std::string p = "/hardening/rst-sess-" + std::to_string(i);
                    auto s = h2->open_stream("POST", "http", "localhost", p, {}, false);
                    assert(s != nullptr);
                    auto status = s->wait_response_status();
                    assert(status.has_value() && *status == 200);
                    s->cancel();
                }
                // Also leave 8 unpaired StreamUp streams open without RST_STREAM;
                // `xhttp_pairing_timeout_ms = 200` must expire and cancel them promptly.
                std::vector<std::shared_ptr<xhttp::H2Stream>> idle_ups;
                for (int i = 0; i < 8; ++i) {
                    std::string p = "/hardening/timeout-sess-" + std::to_string(i);
                    auto s = h2->open_stream("POST", "http", "localhost", p, {}, false);
                    assert(s != nullptr);
                    auto status = s->wait_response_status();
                    assert(status.has_value() && *status == 200);
                    idle_ups.push_back(std::move(s));
                }
                uint8_t dummy = 0;
                bool failed = false;
                // Server cancels the unpaired stream after ~200ms pairing timeout.
                assert(idle_ups[0]->read_body(&dummy, 1, failed) == 0);
                h2->shutdown();
                ::close(fd);
            }

            // E1b. Verify `worker_pool_` is completely healthy by running a real
            //      `stream-up` VLESS echo immediately afterward.
            {
                VlessLandingConfig lcfg;
                lcfg.address = "127.0.0.1";
                lcfg.port = hport;
                lcfg.uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
                lcfg.network = "xhttp";
                lcfg.security = "none";
                lcfg.encryption = "mlkem768x25519plus.native.1rtt." + cli_key_e;
                lcfg.xhttp_path = "/hardening";
                lcfg.xhttp_mode = "stream-up";
                auto land = make_vless_landing(lcfg);
                auto s = land(Destination{"127.0.0.1", plain_echo_server.port(),
                                          Transport::Tcp});
                assert(s != nullptr);
                const std::string msg = "stream-up-healthy-after-160-resets";
                write_all_stream(*s, reinterpret_cast<const uint8_t*>(msg.data()), msg.size());
                std::string echoed(msg.size(), '\0');
                read_exact_stream(*s, reinterpret_cast<uint8_t*>(echoed.data()), echoed.size());
                assert(echoed == msg);
                s->close_write();
            }
            const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                        std::chrono::steady_clock::now() - t0)
                                        .count();
            assert(elapsed_ms < 5000);

            // E2. Pre-auth PacketUp GET-first memory cap:
            //     Even when `GET /hardening/<sid>` claims `download_claimed = true`,
            //     out-of-order `seq >= 1` POSTs before VLESS auth (`seq = 0` omitted)
            //     must enforce the 2 MiB per-session cap (returning 409 on the 3rd 900 KiB POST).
            std::fprintf(stderr, "vless_e2e E2 xhttp pre-auth packet-up cap\n");
            {
                auto [dfd, dh2] = dial_raw_h2c();
                auto [ufd, uh2] = dial_raw_h2c();
                auto down_s = dh2->open_stream("GET", "http", "localhost",
                                               "/hardening/preauth-cap-sid", {}, true);
                assert(down_s != nullptr);
                auto dst = down_s->wait_response_status();
                assert(dst.has_value() && *dst == 200);

                std::vector<uint8_t> chunk900k(900 * 1024, 0x33);
                auto post_seq = [&](int seq) -> int {
                    std::string p = "/hardening/preauth-cap-sid/" + std::to_string(seq);
                    auto ps = uh2->open_stream(
                        "POST", "http", "localhost", p,
                        {{"content-length", std::to_string(chunk900k.size())}}, false);
                    assert(ps != nullptr);
                    assert(ps->write_body(chunk900k.data(), chunk900k.size(), true));
                    auto st = ps->wait_response_status();
                    assert(st.has_value());
                    return *st;
                };
                assert(post_seq(1) == 200);  // 900 KiB <= 2 MiB
                assert(post_seq(2) == 200);  // 1800 KiB <= 2 MiB
                assert(post_seq(3) == 409);  // 2700 KiB > 2 MiB per-session pre-auth cap.

                down_s->cancel();
                dh2->shutdown();
                uh2->shutdown();
                ::close(dfd);
                ::close(ufd);
            }
        }

        // E3. Stalled CommandMux client socket must NOT block `VlessRelayShard`
        //     threads for sibling sessions sharing the 4 reactor shards.
        std::fprintf(stderr, "vless_e2e E3 stalled mux carrier shard isolation\n");
        {
            std::atomic<bool> stop_blast{false};
            LocalTcpServer blast_server([&](int cfd) {
                std::vector<uint8_t> chunk(65536, 0x55);
                for (int i = 0; i < 96 && !stop_blast.load(std::memory_order_relaxed); ++i) {
                    pollfd wpfd{cfd, POLLOUT, 0};
                    int pr = ::poll(&wpfd, 1, 50);
                    if (pr < 0) break;
                    if (pr == 0) continue;
                    ssize_t w = ::send(cfd, chunk.data(), chunk.size(), MSG_DONTWAIT);
                    if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) continue;
                    if (w <= 0) break;
                }
                while (!stop_blast.load(std::memory_order_relaxed)) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(20));
                }
            });

            Outbound mob;
            Stats mst;
            VlessInbound minbound("vless-e-mux", mob, mst);
            assert(minbound.add_user({"plain", "11223344-5566-7788-99aa-bbccddeeff00", ""}));
            VlessListenOptions mopts;
            mopts.network = "tcp";
            mopts.security = "none";
            mopts.decryption = "mlkem768x25519plus.native.600s." + srv_key_e;
            assert(minbound.listen_ex("127.0.0.1", 0, "", {}, {}, "", 0, mopts));
            const uint16_t mport = minbound.bound_port();

            namespace venc = kerlico::vless::enc;
            venc::ParsedEncryption pe;
            std::string perr;
            assert(venc::parse_encryption("mlkem768x25519plus.native.1rtt." + cli_key_e,
                                          pe, perr));
            auto cstate = venc::ClientState::create(pe, perr);
            assert(cstate != nullptr);

            // Connect a Mux client with tiny SO_RCVBUF that opens 4 TCP substreams
            // to `blast_server` (spanning reactor shards) and never calls `recv()`.
            int stalled_fd = ::socket(AF_INET, SOCK_STREAM, 0);
            assert(stalled_fd >= 0);
            int tiny_rcv = 8192;
            (void)::setsockopt(stalled_fd, SOL_SOCKET, SO_RCVBUF, &tiny_rcv, sizeof(tiny_rcv));
            sockaddr_in sin{};
            sin.sin_family = AF_INET;
            sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            sin.sin_port = htons(mport);
            assert(::connect(stalled_fd, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)) == 0);
            venc::ClientSessionEngine stalled_eng(cstate);
            assert(stalled_eng.handshake_fd(stalled_fd));

            vl::Request mreq;
            mreq.user_id = vl::parse_uuid("11223344-5566-7788-99aa-bbccddeeff00").value();
            mreq.command = vl::CommandMux;
            std::vector<uint8_t> init_mux = vl::encode_request(mreq).value();
            for (uint16_t sid = 1; sid <= 4; ++sid) {
                vl::MuxFrame nf;
                nf.id = sid;
                nf.status = vl::kMuxStatusNew;
                nf.option = vl::kMuxOptionData;
                nf.network = vl::kMuxNetTcp;
                nf.host = "127.0.0.1";
                nf.port = blast_server.port();
                nf.has_target = true;
                nf.payload = {'g', 'o'};
                auto fw = vl::encode_mux_frame(nf).value();
                init_mux.insert(init_mux.end(), fw.begin(), fw.end());
            }
            assert(stalled_eng.write_server(stalled_fd, init_mux.data(), init_mux.size()));
            // Let `blast_server` fill `stalled_fd`'s receive window + `MuxCarrierTx` queue.
            std::this_thread::sleep_for(std::chrono::milliseconds(150));

            // Now run 8 concurrent normal VLESS TCP echo streams (hitting all 4 shards)
            // while `stalled_fd` remains completely unread.
            VlessLandingConfig lcfg;
            lcfg.address = "127.0.0.1";
            lcfg.port = mport;
            lcfg.uuid = "11223344-5566-7788-99aa-bbccddeeff00";
            lcfg.network = "tcp";
            lcfg.security = "none";
            lcfg.encryption = "mlkem768x25519plus.native.1rtt." + cli_key_e;
            auto land = make_vless_landing(lcfg);

            const auto mux_t0 = std::chrono::steady_clock::now();
            std::vector<std::thread> siblings;
            for (int i = 0; i < 8; ++i) {
                siblings.emplace_back([&, i]() {
                    auto s = land(Destination{"127.0.0.1", plain_echo_server.port(),
                                              Transport::Tcp});
                    assert(s != nullptr);
                    std::vector<uint8_t> payload(65536, static_cast<uint8_t>(0x40 + i));
                    std::vector<uint8_t> got(payload.size());
                    std::thread rt([&]() { read_exact_stream(*s, got.data(), got.size()); });
                    write_all_stream(*s, payload.data(), payload.size());
                    rt.join();
                    assert(got == payload);
                });
            }
            for (auto& t : siblings) t.join();
            const auto sibling_ms =
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - mux_t0)
                    .count();
            assert(sibling_ms < 4000);

            stop_blast.store(true, std::memory_order_release);
            ::close(stalled_fd);
        }

        // E4. Landing stream `abort()` immediately wakes blocked `read()`, and
        //     bounded REALITY `fallback_relay` concurrency preserves worker availability.
        std::fprintf(stderr, "vless_e2e E4 stream abort & fallback concurrency bound\n");
        {
            std::atomic<bool> release_hold{false};
            LocalTcpServer silent_hold_server([&](int cfd) {
                pollfd pp{cfd, POLLIN, 0};
                if (::poll(&pp, 1, 1000) > 0) {
                    uint8_t b0 = 0;
                    if (::recv(cfd, &b0, 1, MSG_PEEK) == 1 && b0 == 0x16) {
                        SSL* ssl = SSL_new(tls_ctx.server_ctx);
                        SSL_set_fd(ssl, cfd);
                        (void)SSL_accept(ssl);
                        SSL_free(ssl);
                        return;
                    }
                }
                while (!release_hold.load(std::memory_order_acquire)) {
                    pollfd rpfd{cfd, POLLIN, 0};
                    if (::poll(&rpfd, 1, 50) > 0) {
                        uint8_t sink[1024];
                        if (::recv(cfd, sink, sizeof(sink), 0) <= 0) break;
                    }
                }
            });

            Outbound rob;
            rob.set_dns(resolver);
            Stats rst;
            VlessInbound rinbound("vless-e-reality", rob, rst);
            assert(rinbound.add_user({"alice", "b831381d-6324-4d53-ad4f-8cda48b30811",
                                      "xtls-rprx-vision"}));
            auto rsid = reality::parse_short_id("aabbccdd").value();
            VlessListenOptions ropts;
            ropts.network = "tcp";
            ropts.security = "reality";
            ropts.fallback_idle_timeout_ms = 300;
            ropts.max_concurrent_fallbacks = 4;
            assert(rinbound.listen_ex("127.0.0.1", 0, priv_b64, {"www.example.com"},
                                      {rsid}, "127.0.0.1", silent_hold_server.port(),
                                      ropts));
            const uint16_t rport = rinbound.bound_port();

            // E4a. 20 concurrent unauthenticated probes hit `fallback_relay` against
            //      `silent_hold_server`; `max_concurrent_fallbacks = 4` keeps workers free
            //      and `fallback_idle_timeout_ms = 300` closes the 4 active fallbacks.
            std::vector<int> probe_fds;
            for (int i = 0; i < 20; ++i) {
                int pfd = ::socket(AF_INET, SOCK_STREAM, 0);
                assert(pfd >= 0);
                sockaddr_in sin{};
                sin.sin_family = AF_INET;
                sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                sin.sin_port = htons(rport);
                assert(::connect(pfd, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)) == 0);
                const char* probe = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
                (void)::send(pfd, probe, std::strlen(probe), 0);
                probe_fds.push_back(pfd);
            }

            VlessLandingConfig tcfg;
            tcfg.address = "127.0.0.1";
            tcfg.port = rport;
            tcfg.uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
            tcfg.flow = "xtls-rprx-vision";
            tcfg.network = "tcp";
            tcfg.server_name = "www.example.com";
            tcfg.public_key = pub_b64;
            tcfg.short_id = "aabbccdd";
            auto tland = make_vless_landing(tcfg);

            // Authenticated VLESS stream succeeds promptly despite the 20 probes.
            {
                auto ok_s = tland(Destination{"127.0.0.1", plain_echo_server.port(),
                                              Transport::Tcp});
                assert(ok_s != nullptr);
                const char* hi = "auth-under-fallback-flood";
                write_all_stream(*ok_s, reinterpret_cast<const uint8_t*>(hi), std::strlen(hi));
                std::string got_hi(std::strlen(hi), '\0');
                read_exact_stream(*ok_s, reinterpret_cast<uint8_t*>(got_hi.data()),
                                  got_hi.size());
                assert(got_hi == hi);
            }

            // E4b. `abort()` on a blocked `VlessClientTcpStream::read()` returns 0 promptly.
            {
                auto blocked_tcp = tland(Destination{"127.0.0.1", silent_hold_server.port(),
                                                     Transport::Tcp});
                assert(blocked_tcp != nullptr);
                const uint8_t b = 'x';
                assert(blocked_tcp->write(&b, 1) == 1);
                const auto ab_t0 = std::chrono::steady_clock::now();
                std::thread aborter([&]() {
                    std::this_thread::sleep_for(std::chrono::milliseconds(40));
                    blocked_tcp->abort();
                });
                uint8_t rbuf[64];
                assert(blocked_tcp->read(rbuf, sizeof(rbuf)) == 0);
                aborter.join();
                const auto ab_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                       std::chrono::steady_clock::now() - ab_t0)
                                       .count();
                assert(ab_ms < 1500);
            }

            // E4c. `abort()` on a blocked `VlessClientXhttpStream::read()` returns 0 promptly.
            {
                Outbound xob2;
                Stats xst2;
                VlessInbound xin2("vless-e-xabort", xob2, xst2);
                assert(xin2.add_user({"alice", "b831381d-6324-4d53-ad4f-8cda48b30811", ""}));
                VlessListenOptions xopts2;
                xopts2.network = "xhttp";
                xopts2.security = "none";
                xopts2.decryption = "mlkem768x25519plus.native.600s." + srv_key_e;
                assert(xin2.listen_ex("127.0.0.1", 0, "", {}, {}, "", 0, xopts2));

                VlessLandingConfig xcfg2;
                xcfg2.address = "127.0.0.1";
                xcfg2.port = xin2.bound_port();
                xcfg2.uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
                xcfg2.network = "xhttp";
                xcfg2.security = "none";
                xcfg2.encryption = "mlkem768x25519plus.native.1rtt." + cli_key_e;
                xcfg2.xhttp_mode = "stream-one";
                auto xland2 = make_vless_landing(xcfg2);
                auto blocked_xh = xland2(Destination{"127.0.0.1", silent_hold_server.port(),
                                                     Transport::Tcp});
                assert(blocked_xh != nullptr);
                const auto ab_t0 = std::chrono::steady_clock::now();
                std::thread aborter([&]() {
                    std::this_thread::sleep_for(std::chrono::milliseconds(40));
                    blocked_xh->abort();
                });
                uint8_t rbuf[64];
                assert(blocked_xh->read(rbuf, sizeof(rbuf)) == 0);
                aborter.join();
                const auto ab_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                       std::chrono::steady_clock::now() - ab_t0)
                                       .count();
                assert(ab_ms < 1500);
            }

            // All 20 unauthenticated fallback probes close within fallback_idle_timeout_ms.
            for (int pfd : probe_fds) {
                pollfd rpfd{pfd, POLLIN, 0};
                assert(::poll(&rpfd, 1, 1500) > 0);
                uint8_t sink[64];
                assert(::recv(pfd, sink, sizeof(sink), 0) <= 0);
                ::close(pfd);
            }
            release_hold.store(true, std::memory_order_release);
        }
    }

    std::fprintf(stderr, "vless_e2e origin shutdown\n");
    std::printf("vless e2e tests (tcp+vision+reality, fallback, udp, ipv6, xhttp, vless-enc) ok\n");
    return 0;
}
