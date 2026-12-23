#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "outbound.hpp"
#include "../core/socket_tune.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <optional>
#include <poll.h>
#include <regex>
#include <shared_mutex>
#include <string_view>
#include <sys/socket.h>
#include <unistd.h>

#ifdef __linux__
#ifndef F_SETPIPE_SZ
#define F_SETPIPE_SZ 1031
#endif
#endif

namespace kerlico {

namespace {

#ifdef SIGPIPE
struct IgnoreSigpipeInit {
    IgnoreSigpipeInit() noexcept { std::signal(SIGPIPE, SIG_IGN); }
} const g_ignore_sigpipe_init{};
#endif

thread_local bool g_in_landing_dial = false;

struct LandingRecursionGuard {
    bool active{false};
    LandingRecursionGuard() {
        if (!g_in_landing_dial) {
            g_in_landing_dial = true;
            active = true;
        }
    }
    ~LandingRecursionGuard() {
        if (active) g_in_landing_dial = false;
    }
};

constexpr int kConnectTimeoutMs = 10'000;
constexpr int kSniffTimeoutMs = 200;
constexpr int64_t kRelayIdleTimeoutSec = 300;
constexpr int kUdpPollSliceMs = 100;
constexpr int kTcpPollSliceMs = 250;
constexpr size_t kMaxUdpSessions = 8192;

int64_t now_steady_sec() noexcept {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

void set_socket_defaults(int fd, Transport transport) {
    if (transport == Transport::Tcp) {
        tune_tcp_socket(fd);
    } else {
#ifdef SO_NOSIGPIPE
        int one = 1;
        ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    }
}

bool connect_tcp_nonblocking(int fd, const sockaddr* addr, socklen_t addr_len, int timeout_ms) {
    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        return false;
    }

    int rc = ::connect(fd, addr, addr_len);
    if (rc < 0) {
        if (errno != EINPROGRESS) {
            return false;
        }
        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        for (;;) {
            auto now = std::chrono::steady_clock::now();
            if (now >= deadline) return false;
            int rem_ms = static_cast<int>(
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
            if (rem_ms <= 0) rem_ms = 1;
            pollfd pfd{fd, POLLOUT, 0};
            int pr = ::poll(&pfd, 1, rem_ms);
            if (pr < 0) {
                if (errno == EINTR) continue;
                return false;
            }
            if (pr == 0) return false;
            break;
        }
        int so_err = 0;
        socklen_t err_len = sizeof(so_err);
        if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &err_len) < 0 || so_err != 0) {
            return false;
        }
    }

    return ::fcntl(fd, F_SETFL, flags) == 0;
}

// Polls `fd` for readability in slices until ready, stopped, or idle timeout expires.
// Returns 1 when ready to read, 0 on stop/idle-timeout, -1 on poll error.
int wait_fd_readable(int fd, int slice_ms, const std::atomic<bool>* stop_flag,
                     const std::atomic<int64_t>& last_activity_sec, int64_t idle_timeout_sec) {
    for (;;) {
        if (stop_flag && stop_flag->load(std::memory_order_relaxed)) return 0;
        if (now_steady_sec() - last_activity_sec.load(std::memory_order_relaxed) >=
            idle_timeout_sec) {
            return 0;
        }
        pollfd pfd{fd, POLLIN, 0};
        int pr = ::poll(&pfd, 1, slice_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (pr == 0) continue;
        if ((pfd.revents & POLLNVAL) != 0) return -1;
        return 1;
    }
}

int send_flags() {
#ifdef MSG_NOSIGNAL
    return MSG_NOSIGNAL;
#else
    return 0;
#endif
}

// Reusable 128 KiB user-space relay buffer: halves user/kernel copy & stream
// call transitions on high-throughput flows while staying TLS-pooled (1 slab
// per active worker thread; touches zero memory on Linux zero-copy splice()).
constexpr size_t kRelayBufferSize = 128 * 1024;
thread_local std::unique_ptr<uint8_t[]> g_tls_relay_slab;
thread_local bool g_tls_relay_busy = false;

struct RelayBuffer {
    uint8_t* data{nullptr};
    std::unique_ptr<uint8_t[]> fallback;
    bool borrowed_tls{false};

    RelayBuffer() {
        if (!g_tls_relay_busy) {
            if (!g_tls_relay_slab) {
                g_tls_relay_slab.reset(new uint8_t[kRelayBufferSize]);
            }
            g_tls_relay_busy = true;
            borrowed_tls = true;
            data = g_tls_relay_slab.get();
        } else {
            fallback.reset(new uint8_t[kRelayBufferSize]);
            data = fallback.get();
        }
    }

    ~RelayBuffer() {
        if (borrowed_tls) {
            g_tls_relay_busy = false;
        }
    }

    RelayBuffer(const RelayBuffer&) = delete;
    RelayBuffer& operator=(const RelayBuffer&) = delete;
};

#ifdef __linux__
enum class SpliceResult {
    Eof,
    Unsupported,
    Error,
};

bool write_fd_all_blocking(int dst_fd, const uint8_t* buf, size_t len, size_t& written_out) {
    written_out = 0;
    while (written_out < len) {
        ssize_t w = ::send(dst_fd, buf + written_out, len - written_out, send_flags());
        if (w < 0 && errno == ENOTSOCK) {
            w = ::write(dst_fd, buf + written_out, len - written_out);
        }
        if (w < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                pollfd pfd{dst_fd, POLLOUT, 0};
                int pr = ::poll(&pfd, 1, -1);
                if (pr < 0) {
                    if (errno == EINTR) continue;
                    return false;
                }
                if ((pfd.revents & POLLNVAL) != 0) return false;
                continue;
            }
            return false;
        }
        if (w == 0) return false;
        written_out += static_cast<size_t>(w);
    }
    return true;
}

SpliceResult splice_stream_loop(
    int src_fd, int dst_fd,
    const std::shared_ptr<std::atomic<uint64_t>> (&dir_counters)[3],
    const std::shared_ptr<std::atomic<uint64_t>>& endpoint_counter,
    const std::atomic<bool>* stop_flag,
    std::atomic<int64_t>* last_activity_sec,
    int64_t idle_timeout_sec) {
    int p[2] = {-1, -1};
    if (::pipe2(p, O_CLOEXEC) != 0) {
        return SpliceResult::Unsupported;
    }
    (void)::fcntl(p[0], F_SETPIPE_SZ, 262144);

    struct PipeGuard {
        int fds[2];
        ~PipeGuard() {
            if (fds[0] >= 0) ::close(fds[0]);
            if (fds[1] >= 0) ::close(fds[1]);
        }
    } guard{{p[0], p[1]}};

    auto add_traffic = [&](size_t bytes) {
        if (bytes == 0) return;
        dir_counters[0]->fetch_add(bytes, std::memory_order_relaxed);
        dir_counters[1]->fetch_add(bytes, std::memory_order_relaxed);
        dir_counters[2]->fetch_add(bytes, std::memory_order_relaxed);
        if (endpoint_counter) {
            endpoint_counter->fetch_add(bytes, std::memory_order_relaxed);
        }
    };

    auto sub_traffic = [&](size_t bytes) {
        if (bytes == 0) return;
        dir_counters[0]->fetch_sub(bytes, std::memory_order_relaxed);
        dir_counters[1]->fetch_sub(bytes, std::memory_order_relaxed);
        dir_counters[2]->fetch_sub(bytes, std::memory_order_relaxed);
        if (endpoint_counter) {
            endpoint_counter->fetch_sub(bytes, std::memory_order_relaxed);
        }
    };

    constexpr size_t kSpliceChunk = 65536;
    bool any_read_spliced = false;
    bool any_write_spliced = false;

    while (!stop_flag || !stop_flag->load(std::memory_order_relaxed)) {
        if (last_activity_sec) {
            int ready = wait_fd_readable(src_fd, stop_flag ? 200 : kTcpPollSliceMs, stop_flag,
                                         *last_activity_sec, idle_timeout_sec);
            if (ready == 0) {
                return (stop_flag && stop_flag->load(std::memory_order_relaxed))
                           ? SpliceResult::Eof
                           : SpliceResult::Error;
            }
            if (ready < 0) return SpliceResult::Error;
        }
        ssize_t r = ::splice(src_fd, nullptr, p[1], nullptr, kSpliceChunk,
                             SPLICE_F_MOVE | SPLICE_F_MORE);
        if (r < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                pollfd pfd{src_fd, POLLIN, 0};
                int pr = ::poll(&pfd, 1, stop_flag ? 200 : kTcpPollSliceMs);
                if (pr < 0) {
                    if (errno == EINTR) continue;
                    return SpliceResult::Error;
                }
                if (pr == 0) continue;
                if ((pfd.revents & POLLNVAL) != 0) return SpliceResult::Error;
                continue;
            }
            if (!any_read_spliced && (errno == EINVAL || errno == ENOSYS)) {
                return SpliceResult::Unsupported;
            }
            return SpliceResult::Error;
        }
        if (r == 0) {
            return SpliceResult::Eof;
        }
        any_read_spliced = true;
        if (last_activity_sec) {
            last_activity_sec->store(now_steady_sec(), std::memory_order_relaxed);
        }

        const size_t total_chunk = static_cast<size_t>(r);
        add_traffic(total_chunk);

        size_t remaining = total_chunk;
        size_t sent = 0;
        bool write_err = false;
        while (remaining > 0) {
            ssize_t w = ::splice(p[0], nullptr, dst_fd, nullptr, remaining, SPLICE_F_MOVE);
            if (w < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    pollfd pfd{dst_fd, POLLOUT, 0};
                    int pr = ::poll(&pfd, 1, kTcpPollSliceMs);
                    if (pr < 0) {
                        if (errno == EINTR) continue;
                        write_err = true;
                        break;
                    }
                    if (pr == 0) {
                        if (last_activity_sec &&
                            now_steady_sec() - last_activity_sec->load(std::memory_order_relaxed) >=
                                idle_timeout_sec) {
                            write_err = true;
                            break;
                        }
                        continue;
                    }
                    if ((pfd.revents & POLLNVAL) != 0) {
                        write_err = true;
                        break;
                    }
                    continue;
                }
                if (!any_write_spliced && (errno == EINVAL || errno == ENOSYS)) {
                    // Drain bytes already pulled into p[0] via user-space fallback
                    // so no data is lost before switching back to portable relay.
                    RelayBuffer fallback_buf;
                    while (remaining > 0) {
                        ssize_t pr = ::read(
                            p[0], fallback_buf.data,
                            std::min(remaining, kRelayBufferSize));
                        if (pr < 0) {
                            if (errno == EINTR) continue;
                            write_err = true;
                            break;
                        }
                        if (pr == 0) {
                            write_err = true;
                            break;
                        }
                        size_t fw = 0;
                        bool ok = write_fd_all_blocking(dst_fd, fallback_buf.data,
                                                        static_cast<size_t>(pr), fw);
                        sent += fw;
                        remaining -= static_cast<size_t>(pr);
                        if (!ok) {
                            write_err = true;
                            break;
                        }
                    }
                    if (sent < total_chunk) sub_traffic(total_chunk - sent);
                    return write_err ? SpliceResult::Error : SpliceResult::Unsupported;
                }
                write_err = true;
                break;
            }
            if (w == 0) {
                write_err = true;
                break;
            }
            any_write_spliced = true;
            sent += static_cast<size_t>(w);
            remaining -= static_cast<size_t>(w);
            if (last_activity_sec) {
                last_activity_sec->store(now_steady_sec(), std::memory_order_relaxed);
            }
        }

        if (sent < total_chunk) {
            sub_traffic(total_chunk - sent);
        }
        if (write_err) {
            return SpliceResult::Error;
        }
    }
    return SpliceResult::Eof;
}
#endif

struct TransparentStringHash {
    using is_transparent = void;
    size_t operator()(std::string_view sv) const noexcept {
        return std::hash<std::string_view>{}(sv);
    }
    size_t operator()(const std::string& s) const noexcept {
        return std::hash<std::string_view>{}(s);
    }
    size_t operator()(const char* s) const noexcept {
        return std::hash<std::string_view>{}(s);
    }
};

struct TransparentStringEq {
    using is_transparent = void;
    bool operator()(std::string_view a, std::string_view b) const noexcept {
        return a == b;
    }
};

std::string to_lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

bool starts_with(std::string_view s, std::string_view prefix) {
    return s.size() >= prefix.size() && s.compare(0, prefix.size(), prefix) == 0;
}

bool is_private_v4(uint32_t h) {
    if ((h & 0xFF000000u) == 0x00000000u) return true;  // 0.0.0.0/8
    if ((h & 0xFF000000u) == 0x0A000000u) return true;  // 10.0.0.0/8
    if ((h & 0xFFF00000u) == 0xAC100000u) return true;  // 172.16.0.0/12
    if ((h & 0xFFFF0000u) == 0xC0A80000u) return true;  // 192.168.0.0/16
    if ((h & 0xFF000000u) == 0x7F000000u) return true;  // 127.0.0.0/8
    if ((h & 0xFFFF0000u) == 0xA9FE0000u) return true;  // 169.254.0.0/16
    return false;
}

bool is_private_v6(const in6_addr& v6) {
    bool all_zero_prefix = true;
    for (int i = 0; i < 15; ++i) all_zero_prefix &= (v6.s6_addr[i] == 0);
    if (all_zero_prefix && (v6.s6_addr[15] == 1 || v6.s6_addr[15] == 0)) return true;
    // IPv4-mapped IPv6 ::ffff:0:0/96
    bool is_v4_mapped = true;
    for (int i = 0; i < 10; ++i) is_v4_mapped &= (v6.s6_addr[i] == 0);
    if (is_v4_mapped && v6.s6_addr[10] == 0xFF && v6.s6_addr[11] == 0xFF) {
        uint32_t v4 = (uint32_t(v6.s6_addr[12]) << 24) |
                      (uint32_t(v6.s6_addr[13]) << 16) |
                      (uint32_t(v6.s6_addr[14]) << 8) |
                      uint32_t(v6.s6_addr[15]);
        return is_private_v4(v4);
    }
    // fc00::/7 (ULA) or fe80::/10 (link-local)
    if ((v6.s6_addr[0] & 0xFE) == 0xFC) return true;
    if (v6.s6_addr[0] == 0xFE && (v6.s6_addr[1] & 0xC0) == 0x80) return true;
    return false;
}

// Post-rule private/loopback/link-local override (docs/project.md §2.3 & §4.2).
// Does NOT trigger any new local DNS query so `Landing` no-local-DNS semantics hold.
std::optional<Exit> private_ip_native_override(
    const Destination& destination, const std::optional<ResolvedAddresses>& resolved_cache) {
    in_addr a4{};
    if (::inet_pton(AF_INET, destination.host.c_str(), &a4) == 1) {
        if (is_private_v4(ntohl(a4.s_addr))) return Exit::NativeV4;
        return std::nullopt;
    }
    in6_addr a6{};
    if (::inet_pton(AF_INET6, destination.host.c_str(), &a6) == 1) {
        if (is_private_v6(a6)) return Exit::NativeV6;
        return std::nullopt;
    }
    if (dns_wire::normalize_host(destination.host) == "localhost") {
        return Exit::NativeV4;
    }
    if (resolved_cache.has_value()) {
        for (const auto& ip : resolved_cache->v4) {
            if (::inet_pton(AF_INET, ip.c_str(), &a4) == 1 && is_private_v4(ntohl(a4.s_addr))) {
                return Exit::NativeV4;
            }
        }
        for (const auto& ip : resolved_cache->v6) {
            if (::inet_pton(AF_INET6, ip.c_str(), &a6) == 1 && is_private_v6(a6)) {
                return Exit::NativeV6;
            }
        }
    }
    return std::nullopt;
}

std::string make_udp_session_key(const Handoff& flow) {
    std::string key;
    key.reserve(flow.node.size() + flow.user.size() + flow.destination.host.size() + 12);
    key.append(flow.node);
    key.push_back('\0');
    key.append(flow.user);
    key.push_back('\0');
    key.append(flow.destination.host);
    key.push_back(':');
    key.append(std::to_string(flow.destination.port));
    return key;
}

bool domain_suffix_hit_sv(std::string_view lower_host, std::string_view lower_domain) {
    if (lower_domain.empty()) return false;
    if (lower_host == lower_domain) return true;
    if (lower_host.size() > lower_domain.size() &&
        lower_host[lower_host.size() - lower_domain.size() - 1] == '.' &&
        lower_host.compare(lower_host.size() - lower_domain.size(), lower_domain.size(),
                           lower_domain) == 0) {
        return true;
    }
    return false;
}

// Extracts TLS ClientHello SNI or HTTP Host header from the first payload bytes.
std::optional<std::string> sniff_hostname(const uint8_t* data, size_t len) {
    if (data == nullptr || len < 5) return std::nullopt;
    // TLS record: ContentType=22 (Handshake), Version 0x0301..0x0304
    if (data[0] == 0x16 && data[1] == 0x03 && data[2] <= 0x04) {
        size_t rec_len = (size_t(data[3]) << 8) | size_t(data[4]);
        size_t limit = std::min(len, 5 + rec_len);
        if (limit > 43 && data[5] == 0x01) {  // ClientHello
            size_t pos = 5 + 4 + 2 + 32;      // type(1)+len(3)+ver(2)+random(32)
            if (pos < limit) {
                size_t sid_len = data[pos];
                pos += 1 + sid_len;
                if (pos + 2 <= limit) {
                    size_t cs_len = (size_t(data[pos]) << 8) | size_t(data[pos + 1]);
                    pos += 2 + cs_len;
                    if (pos + 1 <= limit) {
                        size_t comp_len = data[pos];
                        pos += 1 + comp_len;
                        if (pos + 2 <= limit) {
                            size_t ext_total = (size_t(data[pos]) << 8) | size_t(data[pos + 1]);
                            pos += 2;
                            size_t ext_end = std::min(limit, pos + ext_total);
                            while (pos + 4 <= ext_end) {
                                uint16_t etype =
                                    static_cast<uint16_t>((uint16_t(data[pos]) << 8) | data[pos + 1]);
                                uint16_t elen = static_cast<uint16_t>(
                                    (uint16_t(data[pos + 2]) << 8) | data[pos + 3]);
                                pos += 4;
                                if (pos + elen > ext_end) break;
                                if (etype == 0 && elen >= 5) {  // server_name
                                    size_t sni_pos = pos + 2;
                                    while (sni_pos + 3 <= pos + elen) {
                                        uint8_t ntype = data[sni_pos];
                                        uint16_t nlen = static_cast<uint16_t>(
                                            (uint16_t(data[sni_pos + 1]) << 8) | data[sni_pos + 2]);
                                        sni_pos += 3;
                                        if (sni_pos + nlen > pos + elen) break;
                                        if (ntype == 0 && nlen > 0) {
                                            std::string sni(
                                                reinterpret_cast<const char*>(data + sni_pos),
                                                nlen);
                                            if (dns_wire::ip_literal_family(sni) == 0) {
                                                return dns_wire::normalize_host(sni);
                                            }
                                        }
                                        sni_pos += nlen;
                                    }
                                }
                                pos += elen;
                            }
                        }
                    }
                }
            }
        }
    }

    // Plain HTTP method check: GET/POST/HEAD/PUT/DELETE/OPTIONS/PATCH
    std::string_view sv(reinterpret_cast<const char*>(data), std::min<size_t>(len, 4096));
    if (sv.rfind("GET ", 0) == 0 || sv.rfind("POST ", 0) == 0 || sv.rfind("HEAD ", 0) == 0 ||
        sv.rfind("PUT ", 0) == 0 || sv.rfind("OPTIONS ", 0) == 0 || sv.rfind("DELETE ", 0) == 0 ||
        sv.rfind("PATCH ", 0) == 0) {
        size_t pos = 0;
        while (pos < sv.size()) {
            size_t eol = sv.find('\n', pos);
            std::string_view line =
                (eol == std::string_view::npos) ? sv.substr(pos) : sv.substr(pos, eol - pos);
            if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
            if (line.empty() && pos > 0) break;
            if (line.size() > 5 &&
                (line[0] == 'H' || line[0] == 'h') &&
                (line[1] == 'O' || line[1] == 'o') &&
                (line[2] == 'S' || line[2] == 's') &&
                (line[3] == 'T' || line[3] == 't') && line[4] == ':') {
                std::string_view val = line.substr(5);
                while (!val.empty() && (val.front() == ' ' || val.front() == '\t')) {
                    val.remove_prefix(1);
                }
                if (!val.empty() && val.front() != '[') {
                    auto colon = val.find(':');
                    if (colon != std::string_view::npos) val = val.substr(0, colon);
                    std::string host(val);
                    if (!host.empty() && dns_wire::ip_literal_family(host) == 0) {
                        return dns_wire::normalize_host(host);
                    }
                }
                break;
            }
            if (eol == std::string_view::npos) break;
            pos = eol + 1;
        }
    }
    return std::nullopt;
}

class PrebufferedStream : public InboundStream {
public:
    PrebufferedStream(std::shared_ptr<InboundStream> inner, std::vector<uint8_t> head)
        : inner_(std::move(inner)), head_(std::move(head)) {}

    size_t read(uint8_t* buffer, size_t capacity) override {
        if (head_pos_ < head_.size()) {
            size_t n = std::min(capacity, head_.size() - head_pos_);
            std::memcpy(buffer, head_.data() + head_pos_, n);
            head_pos_ += n;
            if (head_pos_ >= head_.size()) {
                head_.clear();
                head_.shrink_to_fit();
                head_pos_ = 0;
            }
            return n;
        }
        return inner_->read(buffer, capacity);
    }

    size_t write(const uint8_t* data, size_t length) override {
        return inner_->write(data, length);
    }

    void close_write() override { inner_->close_write(); }

    int splice_read_fd() const override {
        return (head_pos_ >= head_.size()) ? inner_->splice_read_fd() : -1;
    }

    int splice_write_fd() const override {
        return inner_->splice_write_fd();
    }

    void report_connect(bool ok) override { inner_->report_connect(ok); }

    bool needs_connect_reply_before_sniff() const override {
        return inner_->needs_connect_reply_before_sniff();
    }

    int64_t read_sniff(uint8_t* buffer, size_t capacity, int timeout_ms) override {
        if (head_pos_ < head_.size()) {
            return static_cast<int64_t>(read(buffer, capacity));
        }
        return inner_->read_sniff(buffer, capacity, timeout_ms);
    }

    bool try_adopt_native_tcp_fd(int target_fd, const TrafficCounters& counters,
                                 int idle_timeout_sec,
                                 const uint8_t* initial_uplink = nullptr,
                                 size_t initial_uplink_len = 0) override {
        if (head_pos_ < head_.size()) {
            const size_t rem = head_.size() - head_pos_;
            if (initial_uplink != nullptr && initial_uplink_len > 0) {
                std::vector<uint8_t> merged;
                merged.reserve(rem + initial_uplink_len);
                merged.insert(merged.end(), head_.data() + head_pos_,
                              head_.data() + head_.size());
                merged.insert(merged.end(), initial_uplink,
                              initial_uplink + initial_uplink_len);
                if (inner_->try_adopt_native_tcp_fd(target_fd, counters, idle_timeout_sec,
                                                    merged.data(), merged.size())) {
                    head_.clear();
                    head_pos_ = 0;
                    return true;
                }
                return false;
            }
            if (inner_->try_adopt_native_tcp_fd(target_fd, counters, idle_timeout_sec,
                                                head_.data() + head_pos_, rem)) {
                head_.clear();
                head_pos_ = 0;
                return true;
            }
            return false;
        }
        return inner_->try_adopt_native_tcp_fd(target_fd, counters, idle_timeout_sec,
                                               initial_uplink, initial_uplink_len);
    }

    bool try_adopt_native_udp_fd(int target_fd, const TrafficCounters& counters,
                                 int idle_timeout_sec,
                                 const uint8_t* initial_datagram = nullptr,
                                 size_t initial_datagram_len = 0) override {
        if (head_pos_ < head_.size()) {
            const size_t rem = head_.size() - head_pos_;
            if (initial_datagram == nullptr || initial_datagram_len == 0) {
                if (inner_->try_adopt_native_udp_fd(target_fd, counters, idle_timeout_sec,
                                                    head_.data() + head_pos_, rem)) {
                    head_.clear();
                    head_pos_ = 0;
                    return true;
                }
            }
            return false;
        }
        return inner_->try_adopt_native_udp_fd(target_fd, counters, idle_timeout_sec,
                                               initial_datagram, initial_datagram_len);
    }

private:
    std::shared_ptr<InboundStream> inner_;
    std::vector<uint8_t> head_;
    size_t head_pos_{0};
};

// ================================================== Fast Stats Table ========

constexpr std::string_view kStatsMetaKey("\0__kerlico_stats_meta__", 23);

struct StatsFastTable {
    uint64_t id{0};
    std::atomic<uint64_t> dummy_zero{0};
    mutable std::shared_mutex rw;
    std::unordered_map<std::string, std::shared_ptr<std::atomic<uint64_t>>,
                       TransparentStringHash, TransparentStringEq>
        by_name;
};

std::atomic<uint64_t> g_next_stats_table_id{1};
std::shared_mutex g_stats_reg_mu;
std::unordered_map<const Stats*, std::weak_ptr<StatsFastTable>> g_stats_reg;

struct TlsStatsInstanceSlot {
    const Stats* ptr{nullptr};
    std::weak_ptr<StatsFastTable> wp;
};

struct TlsStatsBindSlot {
    uint64_t table_id{0};
    std::weak_ptr<StatsFastTable> wp;
    std::string user;
    std::string node;
    std::string exit_name;
    TrafficCounters counters;
};

thread_local std::array<TlsStatsInstanceSlot, 4> g_tls_stats_instances;
thread_local size_t g_tls_stats_inst_rr = 0;

thread_local std::array<TlsStatsBindSlot, 8> g_tls_stats_binds;
thread_local size_t g_tls_stats_bind_rr = 0;
thread_local size_t g_tls_stats_bind_last = 0;

std::shared_ptr<StatsFastTable> lookup_fast_stats_cached(const Stats* self) {
    for (const auto& slot : g_tls_stats_instances) {
        if (slot.ptr == self) {
            if (auto sp = slot.wp.lock()) return sp;
        }
    }
    std::shared_lock<std::shared_mutex> rlock(g_stats_reg_mu);
    auto it = g_stats_reg.find(self);
    if (it != g_stats_reg.end()) {
        if (auto sp = it->second.lock()) {
            auto& slot = g_tls_stats_instances[g_tls_stats_inst_rr++ & 3];
            slot.ptr = self;
            slot.wp = sp;
            return sp;
        }
    }
    return nullptr;
}

void remember_fast_stats_tls(const Stats* self, const std::shared_ptr<StatsFastTable>& sp) {
    for (auto& slot : g_tls_stats_instances) {
        if (slot.ptr == self) {
            slot.wp = sp;
            return;
        }
    }
    auto& slot = g_tls_stats_instances[g_tls_stats_inst_rr++ & 3];
    slot.ptr = self;
    slot.wp = sp;
}

// Formats "<prefix><mid><suffix>" into a stack buffer when <= 384 bytes,
// avoiding any heap allocation on steady-state counter lookups.
struct StackCounterKey {
    char buf[384];
    std::string heap_fallback;
    std::string_view view;

    StackCounterKey(std::string_view prefix, std::string_view mid, std::string_view suffix) {
        size_t total = prefix.size() + mid.size() + suffix.size();
        if (total <= sizeof(buf)) {
            std::memcpy(buf, prefix.data(), prefix.size());
            std::memcpy(buf + prefix.size(), mid.data(), mid.size());
            std::memcpy(buf + prefix.size() + mid.size(), suffix.data(), suffix.size());
            view = std::string_view(buf, total);
        } else {
            heap_fallback.reserve(total);
            heap_fallback.append(prefix);
            heap_fallback.append(mid);
            heap_fallback.append(suffix);
            view = heap_fallback;
        }
    }
};

// =========================================== Pre-Compiled Rule Engine =======

constexpr std::string_view kInternalRouteKey("\0__kerlico_compiled_routes__", 28);

enum class MatcherKind : uint8_t {
    Full,
    Domain,
    Keyword,
    Regexp,
    GeositePrivate,
    GeositeCn,
    GeositeGeneric,
    IpPrivate,
    IpCidrV4,
    IpCidrV6,
    IpExact,
    IpNever,
};

struct CompiledMatcher {
    MatcherKind kind{MatcherKind::Domain};
    bool negate{false};
    uint8_t v6_full_bytes{0};
    uint8_t v6_rem_mask{0};
    uint32_t v4_net{0};
    uint32_t v4_mask{0};
    in6_addr v6_net{};
    std::string pattern;
    std::shared_ptr<const std::regex> regex;
};

struct CompiledRule {
    std::vector<CompiledMatcher> matchers;
    OutboundChoice choice{OutboundChoice::Default};
    std::optional<std::string> landing_name;
};

struct CompiledNodeRoute {
    std::shared_ptr<const std::vector<CompiledRule>> rules;
    OutboundChoice default_choice{OutboundChoice::Default};
    std::optional<std::string> landing_policy;
    bool sniff{false};
    std::shared_ptr<DnsResolver> dns;
};

struct AdhocCompiledEntry {
    std::vector<Rule> raw_rules;
    std::shared_ptr<const std::vector<CompiledRule>> compiled;
};

struct OutboundCompiledTable {
    uint64_t id{0};
    mutable std::shared_mutex rw;
    std::shared_ptr<DnsResolver> default_dns;
    std::unordered_map<std::string, std::shared_ptr<const CompiledNodeRoute>,
                       TransparentStringHash, TransparentStringEq>
        nodes;
    std::unordered_multimap<uint64_t, std::shared_ptr<const AdhocCompiledEntry>> adhoc_cache;
};

std::atomic<uint64_t> g_next_outbound_table_id{1};
std::shared_mutex g_outbound_reg_mu;
std::unordered_map<const Outbound*, std::weak_ptr<OutboundCompiledTable>> g_outbound_reg;

struct TlsOutboundSlot {
    const Outbound* ptr{nullptr};
    std::weak_ptr<OutboundCompiledTable> wp;
};
thread_local std::array<TlsOutboundSlot, 4> g_tls_outbound_slots;
thread_local size_t g_tls_outbound_rr = 0;

std::shared_ptr<OutboundCompiledTable> lookup_outbound_table(const Outbound* self) {
    for (const auto& slot : g_tls_outbound_slots) {
        if (slot.ptr == self) {
            if (auto sp = slot.wp.lock()) return sp;
        }
    }
    std::shared_lock<std::shared_mutex> rlock(g_outbound_reg_mu);
    auto it = g_outbound_reg.find(self);
    if (it != g_outbound_reg.end()) {
        if (auto sp = it->second.lock()) {
            auto& slot = g_tls_outbound_slots[g_tls_outbound_rr++ & 3];
            slot.ptr = self;
            slot.wp = sp;
            return sp;
        }
    }
    return nullptr;
}

CompiledMatcher compile_ip_or_cidr(std::string_view spec, bool negate) {
    auto slash = spec.find('/');
    if (slash == std::string_view::npos) {
        CompiledMatcher m;
        m.kind = MatcherKind::IpExact;
        m.negate = negate;
        m.pattern = std::string(spec);
        return m;
    }

    std::string net(spec.substr(0, slash));
    int prefix = -1;
    try {
        prefix = std::stoi(std::string(spec.substr(slash + 1)));
    } catch (...) {
        CompiledMatcher m;
        m.kind = MatcherKind::IpNever;
        m.negate = negate;
        return m;
    }

    in_addr net4{};
    if (::inet_pton(AF_INET, net.c_str(), &net4) == 1) {
        if (prefix < 0 || prefix > 32) {
            CompiledMatcher m;
            m.kind = MatcherKind::IpNever;
            m.negate = negate;
            return m;
        }
        uint32_t mask = (prefix == 0) ? 0u : ((~uint32_t(0)) << (32 - prefix));
        CompiledMatcher m;
        m.kind = MatcherKind::IpCidrV4;
        m.negate = negate;
        m.v4_mask = mask;
        m.v4_net = ntohl(net4.s_addr) & mask;
        return m;
    }

    in6_addr net6{};
    if (::inet_pton(AF_INET6, net.c_str(), &net6) == 1) {
        if (prefix < 0 || prefix > 128) {
            CompiledMatcher m;
            m.kind = MatcherKind::IpNever;
            m.negate = negate;
            return m;
        }
        uint8_t full_bytes = static_cast<uint8_t>(prefix / 8);
        int rem_bits = prefix % 8;
        uint8_t rem_mask = rem_bits > 0 ? static_cast<uint8_t>(0xFFu << (8 - rem_bits)) : 0u;
        if (rem_bits > 0) {
            net6.s6_addr[full_bytes] = static_cast<uint8_t>(net6.s6_addr[full_bytes] & rem_mask);
        }
        CompiledMatcher m;
        m.kind = MatcherKind::IpCidrV6;
        m.negate = negate;
        m.v6_full_bytes = full_bytes;
        m.v6_rem_mask = rem_mask;
        m.v6_net = net6;
        return m;
    }

    CompiledMatcher m;
    m.kind = MatcherKind::IpNever;
    m.negate = negate;
    return m;
}

void compile_rule_line(std::string_view raw_line, std::vector<CompiledMatcher>& out) {
    size_t start = raw_line.find_first_not_of(" \t");
    if (start == std::string_view::npos || raw_line[start] == '#') return;
    size_t end = raw_line.find_last_not_of(" \t\r\n");
    std::string_view trimmed = raw_line.substr(start, end - start + 1);

    if (starts_with(trimmed, "full:")) {
        CompiledMatcher m;
        m.kind = MatcherKind::Full;
        m.pattern = dns_wire::normalize_host(std::string(trimmed.substr(5)));
        out.push_back(std::move(m));
    } else if (starts_with(trimmed, "domain:")) {
        CompiledMatcher m;
        m.kind = MatcherKind::Domain;
        m.pattern = dns_wire::normalize_host(std::string(trimmed.substr(7)));
        out.push_back(std::move(m));
    } else if (starts_with(trimmed, "keyword:")) {
        CompiledMatcher m;
        m.kind = MatcherKind::Keyword;
        m.pattern = to_lower(std::string(trimmed.substr(8)));
        out.push_back(std::move(m));
    } else if (starts_with(trimmed, "regexp:")) {
        try {
            auto re = std::make_shared<const std::regex>(
                std::string(trimmed.substr(7)),
                std::regex::ECMAScript | std::regex::icase | std::regex::optimize);
            CompiledMatcher m;
            m.kind = MatcherKind::Regexp;
            m.regex = std::move(re);
            out.push_back(std::move(m));
        } catch (...) {
            // Malformed regex never matches.
        }
    } else if (starts_with(trimmed, "geosite:")) {
        std::string cat = to_lower(std::string(trimmed.substr(8)));
        CompiledMatcher m;
        if (cat == "private" || cat == "localhost") {
            m.kind = MatcherKind::GeositePrivate;
        } else if (cat == "cn") {
            m.kind = MatcherKind::GeositeCn;
        } else {
            m.kind = MatcherKind::GeositeGeneric;
            m.pattern = std::move(cat);
        }
        out.push_back(std::move(m));
    } else if (starts_with(trimmed, "geoip:") || starts_with(trimmed, "ip:")) {
        std::string_view spec = trimmed.substr(starts_with(trimmed, "geoip:") ? 6 : 3);
        bool negate = false;
        if (!spec.empty() && spec.front() == '!') {
            negate = true;
            spec.remove_prefix(1);
        }
        std::string lower_spec = to_lower(std::string(spec));
        if (lower_spec == "private") {
            CompiledMatcher m;
            m.kind = MatcherKind::IpPrivate;
            m.negate = negate;
            out.push_back(std::move(m));
        } else {
            out.push_back(compile_ip_or_cidr(spec, negate));
        }
    } else if (auto slash = trimmed.find('/');
               slash != std::string_view::npos &&
               dns_wire::ip_literal_family(std::string(trimmed.substr(0, slash))) != 0) {
        out.push_back(compile_ip_or_cidr(trimmed, /*negate=*/false));
    } else {
        CompiledMatcher m;
        m.kind = MatcherKind::Domain;
        m.pattern = dns_wire::normalize_host(std::string(trimmed));
        out.push_back(std::move(m));
    }
}

std::shared_ptr<const std::vector<CompiledRule>> compile_rules_vector(
    const std::vector<Rule>& rules) {
    auto out = std::make_shared<std::vector<CompiledRule>>();
    out->reserve(rules.size());
    for (const auto& r : rules) {
        CompiledRule cr;
        cr.choice = r.choice;
        cr.landing_name = r.landing_name;
        cr.matchers.reserve(r.lines.size());
        for (const auto& line : r.lines) {
            compile_rule_line(line, cr.matchers);
        }
        if (!cr.matchers.empty()) {
            out->push_back(std::move(cr));
        }
    }
    return out;
}

uint64_t hash_rules(const std::vector<Rule>& rules) noexcept {
    constexpr uint64_t kFnvOffset = 14695981039346656037ull;
    constexpr uint64_t kFnvPrime = 1099511628211ull;
    uint64_t h = kFnvOffset;
    auto mix_byte = [&](uint8_t b) {
        h ^= b;
        h *= kFnvPrime;
    };
    auto mix_sv = [&](std::string_view sv) {
        for (unsigned char c : sv) mix_byte(c);
        mix_byte(0xFF);
    };
    for (const auto& r : rules) {
        mix_byte(static_cast<uint8_t>(r.choice));
        if (r.landing_name.has_value()) {
            mix_byte(1);
            mix_sv(*r.landing_name);
        } else {
            mix_byte(0);
        }
        for (const auto& line : r.lines) {
            mix_sv(line);
        }
        mix_byte(0xFE);
    }
    return h;
}

bool rules_equal(const std::vector<Rule>& a, const std::vector<Rule>& b) noexcept {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (a[i].choice != b[i].choice || a[i].landing_name != b[i].landing_name ||
            a[i].lines != b[i].lines) {
            return false;
        }
    }
    return true;
}

struct TlsAdhocRuleSlot {
    uint64_t hash{0};
    std::shared_ptr<const AdhocCompiledEntry> entry;
};
thread_local std::array<TlsAdhocRuleSlot, 4> g_tls_adhoc_rules;
thread_local size_t g_tls_adhoc_rr = 0;

std::shared_ptr<const std::vector<CompiledRule>> get_or_compile_adhoc_rules(
    OutboundCompiledTable* tbl, const std::vector<Rule>& rules) {
    static const auto kEmptyCompiled = std::make_shared<const std::vector<CompiledRule>>();
    if (rules.empty()) return kEmptyCompiled;

    uint64_t h = hash_rules(rules);
    for (const auto& slot : g_tls_adhoc_rules) {
        if (slot.hash == h && slot.entry && rules_equal(slot.entry->raw_rules, rules)) {
            return slot.entry->compiled;
        }
    }

    if (tbl != nullptr) {
        std::shared_lock<std::shared_mutex> rlock(tbl->rw);
        auto range = tbl->adhoc_cache.equal_range(h);
        for (auto it = range.first; it != range.second; ++it) {
            if (rules_equal(it->second->raw_rules, rules)) {
                auto& slot = g_tls_adhoc_rules[g_tls_adhoc_rr++ & 3];
                slot.hash = h;
                slot.entry = it->second;
                return it->second->compiled;
            }
        }
    }

    auto entry = std::make_shared<AdhocCompiledEntry>();
    entry->raw_rules = rules;
    entry->compiled = compile_rules_vector(rules);

    if (tbl != nullptr) {
        std::unique_lock<std::shared_mutex> wlock(tbl->rw);
        auto range = tbl->adhoc_cache.equal_range(h);
        for (auto it = range.first; it != range.second; ++it) {
            if (rules_equal(it->second->raw_rules, rules)) {
                auto& slot = g_tls_adhoc_rules[g_tls_adhoc_rr++ & 3];
                slot.hash = h;
                slot.entry = it->second;
                return it->second->compiled;
            }
        }
        if (tbl->adhoc_cache.size() >= 256) {
            tbl->adhoc_cache.clear();
        }
        tbl->adhoc_cache.emplace(h, entry);
    }

    auto& slot = g_tls_adhoc_rules[g_tls_adhoc_rr++ & 3];
    slot.hash = h;
    slot.entry = entry;
    return entry->compiled;
}

// Inline stack storage for parsed binary destination IPs (zero heap allocations
// for up to 4 IPv4 and 4 IPv6 resolved addresses per flow).
struct ParsedDestinationIps {
    std::array<uint32_t, 4> v4_inline{};
    size_t v4_count{0};
    std::vector<uint32_t> v4_extra;

    std::array<in6_addr, 4> v6_inline{};
    size_t v6_count{0};
    std::vector<in6_addr> v6_extra;

    bool has_any_raw{false};

    void add_v4(uint32_t h) {
        if (v4_count < v4_inline.size()) {
            v4_inline[v4_count++] = h;
        } else {
            v4_extra.push_back(h);
            ++v4_count;
        }
    }

    void add_v6(const in6_addr& a6) {
        if (v6_count < v6_inline.size()) {
            v6_inline[v6_count++] = a6;
        } else {
            v6_extra.push_back(a6);
            ++v6_count;
        }
    }

    template <typename Fn>
    bool any_v4(Fn&& fn) const {
        size_t inline_n = std::min(v4_count, v4_inline.size());
        for (size_t i = 0; i < inline_n; ++i) {
            if (fn(v4_inline[i])) return true;
        }
        for (uint32_t h : v4_extra) {
            if (fn(h)) return true;
        }
        return false;
    }

    template <typename Fn>
    bool any_v6(Fn&& fn) const {
        size_t inline_n = std::min(v6_count, v6_inline.size());
        for (size_t i = 0; i < inline_n; ++i) {
            if (fn(v6_inline[i])) return true;
        }
        for (const auto& a6 : v6_extra) {
            if (fn(a6)) return true;
        }
        return false;
    }
};

Exit evaluate_compiled_rules(const std::optional<std::string>& rule_host,
                             const std::vector<CompiledRule>& rules,
                             OutboundChoice node_default,
                             const Destination& destination,
                             const DnsResolver& resolver,
                             std::optional<ResolvedAddresses>& resolved_cache,
                             std::optional<std::string>& landing_name) {
    auto ensure_ips = [&]() -> const ResolvedAddresses& {
        if (!resolved_cache.has_value()) {
            resolved_cache = resolver.resolve(destination.host);
        }
        return *resolved_cache;
    };

    auto apply_choice = [&](OutboundChoice choice,
                            const std::optional<std::string>& lname) -> Exit {
        switch (choice) {
            case OutboundChoice::Default: {
                const auto& res = ensure_ips();
                if (!res.v4.empty()) return Exit::NativeV4;
                if (!res.v6.empty()) return Exit::NativeV6;
                return Exit::NativeV4;
            }
            case OutboundChoice::NativeV4: return Exit::NativeV4;
            case OutboundChoice::NativeV6: return Exit::NativeV6;
            case OutboundChoice::WarpV4: return Exit::WarpV4;
            case OutboundChoice::WarpV6: return Exit::WarpV6;
            case OutboundChoice::Landing:
                landing_name = lname;
                return Exit::Landing;
        }
        return Exit::NativeV4;
    };

    if (rules.empty()) {
        return apply_choice(node_default, std::nullopt);
    }

    const std::string& host = rule_host ? *rule_host : destination.host;
    // Stack-normalize hostname for <= 256-char hosts (zero heap allocation).
    char lower_buf[256];
    std::string lower_heap;
    std::string_view host_trimmed(host);
    while (!host_trimmed.empty() && host_trimmed.back() == '.') {
        host_trimmed.remove_suffix(1);
    }
    std::string_view lower_host;
    if (host_trimmed.size() <= sizeof(lower_buf)) {
        for (size_t i = 0; i < host_trimmed.size(); ++i) {
            lower_buf[i] =
                static_cast<char>(std::tolower(static_cast<unsigned char>(host_trimmed[i])));
        }
        lower_host = std::string_view(lower_buf, host_trimmed.size());
    } else {
        lower_heap.assign(host_trimmed.data(), host_trimmed.size());
        for (char& c : lower_heap) {
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        }
        lower_host = lower_heap;
    }

    std::optional<ParsedDestinationIps> parsed_ips;
    auto ensure_parsed_ips = [&]() -> const ParsedDestinationIps& {
        if (!parsed_ips.has_value()) {
            const ResolvedAddresses& res = ensure_ips();
            ParsedDestinationIps p;
            p.has_any_raw = !res.empty();
            for (const auto& ip : res.v4) {
                in_addr a4{};
                if (::inet_pton(AF_INET, ip.c_str(), &a4) == 1) {
                    p.add_v4(ntohl(a4.s_addr));
                }
            }
            for (const auto& ip : res.v6) {
                in6_addr a6{};
                if (::inet_pton(AF_INET6, ip.c_str(), &a6) == 1) {
                    p.add_v6(a6);
                }
            }
            parsed_ips.emplace(std::move(p));
        }
        return *parsed_ips;
    };

    for (const auto& rule : rules) {
        for (const auto& m : rule.matchers) {
            bool hit = false;
            switch (m.kind) {
                case MatcherKind::Full:
                    hit = (lower_host == m.pattern);
                    break;
                case MatcherKind::Domain:
                    hit = domain_suffix_hit_sv(lower_host, m.pattern);
                    break;
                case MatcherKind::Keyword:
                    hit = (lower_host.find(m.pattern) != std::string_view::npos);
                    break;
                case MatcherKind::Regexp:
                    hit = m.regex && std::regex_search(host.begin(), host.end(), *m.regex);
                    break;
                case MatcherKind::GeositePrivate:
                    hit = (lower_host == "localhost" ||
                           domain_suffix_hit_sv(lower_host, "local") ||
                           domain_suffix_hit_sv(lower_host, "lan"));
                    break;
                case MatcherKind::GeositeCn:
                    hit = domain_suffix_hit_sv(lower_host, "cn") ||
                          domain_suffix_hit_sv(lower_host, "baidu.com") ||
                          domain_suffix_hit_sv(lower_host, "qq.com") ||
                          domain_suffix_hit_sv(lower_host, "bilibili.com");
                    break;
                case MatcherKind::GeositeGeneric:
                    hit = domain_suffix_hit_sv(lower_host, m.pattern) ||
                          (lower_host.find(m.pattern) != std::string_view::npos);
                    break;
                case MatcherKind::IpPrivate: {
                    const auto& pips = ensure_parsed_ips();
                    bool any_ip = pips.any_v4(is_private_v4) || pips.any_v6(is_private_v6);
                    hit = m.negate ? (pips.has_any_raw && !any_ip) : any_ip;
                    break;
                }
                case MatcherKind::IpCidrV4: {
                    const auto& pips = ensure_parsed_ips();
                    bool any_ip =
                        pips.any_v4([&](uint32_t ip4) { return (ip4 & m.v4_mask) == m.v4_net; });
                    hit = m.negate ? (pips.has_any_raw && !any_ip) : any_ip;
                    break;
                }
                case MatcherKind::IpCidrV6: {
                    const auto& pips = ensure_parsed_ips();
                    bool any_ip = pips.any_v6([&](const in6_addr& ip6) {
                        if (m.v6_full_bytes > 0 &&
                            std::memcmp(ip6.s6_addr, m.v6_net.s6_addr, m.v6_full_bytes) != 0) {
                            return false;
                        }
                        if (m.v6_rem_mask != 0 &&
                            (ip6.s6_addr[m.v6_full_bytes] & m.v6_rem_mask) !=
                                m.v6_net.s6_addr[m.v6_full_bytes]) {
                            return false;
                        }
                        return true;
                    });
                    hit = m.negate ? (pips.has_any_raw && !any_ip) : any_ip;
                    break;
                }
                case MatcherKind::IpExact: {
                    const auto& pips = ensure_parsed_ips();
                    const auto& res = ensure_ips();
                    bool any_ip = false;
                    for (const auto& ip : res.v4) {
                        if (ip == m.pattern) {
                            any_ip = true;
                            break;
                        }
                    }
                    if (!any_ip) {
                        for (const auto& ip : res.v6) {
                            if (ip == m.pattern) {
                                any_ip = true;
                                break;
                            }
                        }
                    }
                    hit = m.negate ? (pips.has_any_raw && !any_ip) : any_ip;
                    break;
                }
                case MatcherKind::IpNever: {
                    const auto& pips = ensure_parsed_ips();
                    hit = (m.negate && pips.has_any_raw);
                    break;
                }
            }
            if (hit) {
                return apply_choice(rule.choice, rule.landing_name);
            }
        }
    }

    return apply_choice(node_default, std::nullopt);
}

}  // namespace

// ---------------------------------------------------------------- Stats ----

std::shared_ptr<std::atomic<uint64_t>> Stats::counter_handle(const std::string& name) {
    auto tbl = lookup_fast_stats_cached(this);
    if (tbl) {
        std::shared_lock<std::shared_mutex> rlock(tbl->rw);
        auto it = tbl->by_name.find(std::string_view(name));
        if (it != tbl->by_name.end()) {
            return it->second;
        }
    }

    std::lock_guard<std::mutex> lock(mutex_);
    if (!tbl) {
        tbl = lookup_fast_stats_cached(this);
    }
    if (!tbl) {
        const Stats* self_key = this;
        tbl = std::shared_ptr<StatsFastTable>(
            new StatsFastTable(), [self_key](StatsFastTable* raw) {
                {
                    std::unique_lock<std::shared_mutex> wlock(g_stats_reg_mu);
                    auto it = g_stats_reg.find(self_key);
                    if (it != g_stats_reg.end() && it->second.expired()) {
                        g_stats_reg.erase(it);
                    }
                }
                delete raw;
            });
        tbl->id = g_next_stats_table_id.fetch_add(1, std::memory_order_relaxed);
        for (const auto& [k, v] : counts_) {
            if (k != kStatsMetaKey && v) {
                tbl->by_name.emplace(k, v);
            }
        }
        counts_[std::string(kStatsMetaKey)] =
            std::shared_ptr<std::atomic<uint64_t>>(tbl, &tbl->dummy_zero);
        {
            std::unique_lock<std::shared_mutex> wlock(g_stats_reg_mu);
            g_stats_reg[self_key] = tbl;
        }
        remember_fast_stats_tls(this, tbl);
    }

    std::unique_lock<std::shared_mutex> wlock(tbl->rw);
    auto& slot = counts_[name];
    if (!slot) slot = std::make_shared<std::atomic<uint64_t>>(0);
    tbl->by_name[name] = slot;
    return slot;
}

void Stats::add(const std::string& name, uint64_t bytes) {
    counter_handle(name)->fetch_add(bytes, std::memory_order_relaxed);
}

uint64_t Stats::get(const std::string& name) const {
    if (name == kStatsMetaKey) return 0;
    if (auto tbl = lookup_fast_stats_cached(this)) {
        std::shared_lock<std::shared_mutex> rlock(tbl->rw);
        auto it = tbl->by_name.find(std::string_view(name));
        return it == tbl->by_name.end() ? 0 : it->second->load(std::memory_order_relaxed);
    }
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = counts_.find(name);
    return it == counts_.end() ? 0 : it->second->load(std::memory_order_relaxed);
}

std::map<std::string, uint64_t> Stats::snapshot(const std::string& pattern) const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::map<std::string, uint64_t> out;
    for (const auto& [name, val] : counts_) {
        if (name == kStatsMetaKey) continue;
        if (!pattern.empty() && name.find(pattern) == std::string::npos) continue;
        out[name] = val->load(std::memory_order_relaxed);
    }
    return out;
}

TrafficCounters Stats::bind(const std::string& user, const std::string& node,
                            const std::string& exit_name) {
    auto tbl = lookup_fast_stats_cached(this);
    if (tbl) {
        // 1. Thread-local lock-free, allocation-free MRU lookup.
        for (size_t step = 0; step < g_tls_stats_binds.size(); ++step) {
            size_t idx = (g_tls_stats_bind_last + step) & (g_tls_stats_binds.size() - 1);
            const auto& entry = g_tls_stats_binds[idx];
            if (entry.table_id == tbl->id && entry.user == user && entry.node == node &&
                entry.exit_name == exit_name && !entry.wp.expired()) {
                g_tls_stats_bind_last = idx;
                return entry.counters;
            }
        }

        // 2. Shared reader lock with stack-formatted string_view keys (zero heap allocations).
        StackCounterKey k_u_up("user>>>", user, ">>>traffic>>>uplink");
        StackCounterKey k_n_up("inbound>>>", node, ">>>traffic>>>uplink");
        StackCounterKey k_o_up("outbound>>>", exit_name, ">>>traffic>>>uplink");
        StackCounterKey k_u_dn("user>>>", user, ">>>traffic>>>downlink");
        StackCounterKey k_n_dn("inbound>>>", node, ">>>traffic>>>downlink");
        StackCounterKey k_o_dn("outbound>>>", exit_name, ">>>traffic>>>downlink");

        bool all_found = false;
        TrafficCounters counters;
        {
            std::shared_lock<std::shared_mutex> rlock(tbl->rw);
            auto i0 = tbl->by_name.find(k_u_up.view);
            auto i1 = tbl->by_name.find(k_n_up.view);
            auto i2 = tbl->by_name.find(k_o_up.view);
            auto i3 = tbl->by_name.find(k_u_dn.view);
            auto i4 = tbl->by_name.find(k_n_dn.view);
            auto i5 = tbl->by_name.find(k_o_dn.view);
            if (i0 != tbl->by_name.end() && i1 != tbl->by_name.end() &&
                i2 != tbl->by_name.end() && i3 != tbl->by_name.end() &&
                i4 != tbl->by_name.end() && i5 != tbl->by_name.end()) {
                counters.uplink[0] = i0->second;
                counters.uplink[1] = i1->second;
                counters.uplink[2] = i2->second;
                counters.downlink[0] = i3->second;
                counters.downlink[1] = i4->second;
                counters.downlink[2] = i5->second;
                all_found = true;
            }
        }
        if (all_found) {
            size_t slot_idx = g_tls_stats_bind_rr++ & (g_tls_stats_binds.size() - 1);
            auto& slot = g_tls_stats_binds[slot_idx];
            slot.table_id = tbl->id;
            slot.wp = tbl;
            slot.user = user;
            slot.node = node;
            slot.exit_name = exit_name;
            slot.counters = counters;
            g_tls_stats_bind_last = slot_idx;
            return counters;
        }
    }

    // 3. Cold miss: populate via counter_handle and seed thread-local bind cache.
    TrafficCounters counters;
    counters.uplink[0] = counter_handle("user>>>" + user + ">>>traffic>>>uplink");
    counters.uplink[1] = counter_handle("inbound>>>" + node + ">>>traffic>>>uplink");
    counters.uplink[2] = counter_handle("outbound>>>" + exit_name + ">>>traffic>>>uplink");
    counters.downlink[0] = counter_handle("user>>>" + user + ">>>traffic>>>downlink");
    counters.downlink[1] = counter_handle("inbound>>>" + node + ">>>traffic>>>downlink");
    counters.downlink[2] = counter_handle("outbound>>>" + exit_name + ">>>traffic>>>downlink");

    if (!tbl) tbl = lookup_fast_stats_cached(this);
    if (tbl) {
        size_t slot_idx = g_tls_stats_bind_rr++ & (g_tls_stats_binds.size() - 1);
        auto& slot = g_tls_stats_binds[slot_idx];
        slot.table_id = tbl->id;
        slot.wp = tbl;
        slot.user = user;
        slot.node = node;
        slot.exit_name = exit_name;
        slot.counters = counters;
        g_tls_stats_bind_last = slot_idx;
    }
    return counters;
}

// ------------------------------------------------------------- Outbound ----

Outbound::Outbound() : dns_(std::make_shared<DnsResolver>()) {
    attach_dns_hook(dns_);

    const Outbound* self_key = this;
    auto tbl = std::shared_ptr<OutboundCompiledTable>(
        new OutboundCompiledTable(), [self_key](OutboundCompiledTable* raw) {
            {
                std::unique_lock<std::shared_mutex> wlock(g_outbound_reg_mu);
                auto it = g_outbound_reg.find(self_key);
                if (it != g_outbound_reg.end() && it->second.expired()) {
                    g_outbound_reg.erase(it);
                }
            }
            delete raw;
        });
    tbl->id = g_next_outbound_table_id.fetch_add(1, std::memory_order_relaxed);
    tbl->default_dns = dns_;

    NodeRoute sentinel;
    sentinel.dns = std::shared_ptr<DnsResolver>(tbl, static_cast<DnsResolver*>(nullptr));
    node_routes_[std::string(kInternalRouteKey)] = std::move(sentinel);
    {
        std::unique_lock<std::shared_mutex> wlock(g_outbound_reg_mu);
        g_outbound_reg[self_key] = tbl;
    }
}

void Outbound::set_dns(std::shared_ptr<DnsResolver> resolver) {
    if (!resolver) resolver = std::make_shared<DnsResolver>();
    attach_dns_hook(resolver);
    {
        std::lock_guard<std::mutex> lock(dns_mutex_);
        dns_ = resolver;
    }
    if (auto tbl = lookup_outbound_table(this)) {
        std::unique_lock<std::shared_mutex> wlock(tbl->rw);
        tbl->default_dns = std::move(resolver);
    }
}

std::shared_ptr<DnsResolver> Outbound::dns() const {
    if (auto tbl = lookup_outbound_table(this)) {
        std::shared_lock<std::shared_mutex> rlock(tbl->rw);
        if (tbl->default_dns) return tbl->default_dns;
    }
    std::lock_guard<std::mutex> lock(dns_mutex_);
    return dns_;
}

void Outbound::attach_dns_hook(const std::shared_ptr<DnsResolver>& resolver) {
    if (!resolver) return;
    // Outbound owns the server lifecycle; bind exchange_dns_upstream.
    resolver->set_exchange_fn(
        [this](const DnsUpstream& upstream, Transport transport, const uint8_t* query,
               size_t length) {
            return this->exchange_dns_upstream(upstream, transport, query, length);
        });
}

std::optional<std::vector<uint8_t>> Outbound::exchange_dns_upstream(
    const DnsUpstream& upstream, Transport transport, const uint8_t* query, size_t length) const {
    if (upstream.outbound == "default" || upstream.outbound == "native-v4" ||
        upstream.outbound == "native-v6") {
        int fam = dns_wire::ip_literal_family(upstream.address);
        if (upstream.outbound == "native-v4" && fam != 4) return std::nullopt;
        if (upstream.outbound == "native-v6" && fam != 6) return std::nullopt;
        return dns_wire::native_exchange(upstream.address, upstream.port, transport, query, length);
    }

    if (upstream.outbound == "landing" || upstream.outbound.rfind("landing:", 0) == 0) {
        if (g_in_landing_dial) return std::nullopt;
        LandingRecursionGuard guard;
        std::optional<std::string> lname;
        if (upstream.outbound.size() > 8) lname = upstream.outbound.substr(8);
        auto sel = resolve_landing(lname);
        if (!sel.has_value()) return std::nullopt;

        Destination dst{upstream.address, upstream.port, transport};
        for (const LandingEndpoint* endpoint : sel->endpoints) {
            std::shared_ptr<InboundStream> remote;
            try {
                remote = endpoint->dial(dst);
            } catch (...) {
                continue;
            }
            if (!remote) continue;

            try {
                if (transport == Transport::Udp) {
                    if (remote->write(query, length) != length) continue;
                    std::vector<uint8_t> resp(4096);
                    size_t n = remote->read(resp.data(), resp.size());
                    if (n < 12) continue;
                    resp.resize(n);
                    return resp;
                } else {
                    std::vector<uint8_t> framed(2 + length);
                    framed[0] = static_cast<uint8_t>((length >> 8) & 0xFF);
                    framed[1] = static_cast<uint8_t>(length & 0xFF);
                    std::memcpy(framed.data() + 2, query, length);
                    size_t sent = 0;
                    while (sent < framed.size()) {
                        size_t w = remote->write(framed.data() + sent, framed.size() - sent);
                        if (w == 0) break;
                        sent += w;
                    }
                    if (sent != framed.size()) continue;
                    uint8_t hdr[2];
                    size_t hgot = 0;
                    while (hgot < 2) {
                        size_t r = remote->read(hdr + hgot, 2 - hgot);
                        if (r == 0) break;
                        hgot += r;
                    }
                    if (hgot < 2) continue;
                    uint16_t rlen =
                        static_cast<uint16_t>((uint16_t(hdr[0]) << 8) | uint16_t(hdr[1]));
                    if (rlen < 12) continue;
                    std::vector<uint8_t> resp(rlen);
                    size_t rgot = 0;
                    while (rgot < rlen) {
                        size_t r = remote->read(resp.data() + rgot, rlen - rgot);
                        if (r == 0) break;
                        rgot += r;
                    }
                    if (rgot == rlen) return resp;
                }
            } catch (...) {
                continue;
            }
        }
        return std::nullopt;
    }

    // warp-v4 / warp-v6 not yet active.
    return std::nullopt;
}

// ------------------------------------------------------------ node route ---

void Outbound::set_node_route(const std::string& node_tag, NodeRoute route) {
    if (node_tag == kInternalRouteKey) return;
    if (route.dns) attach_dns_hook(route.dns);

    auto compiled = std::make_shared<CompiledNodeRoute>();
    compiled->rules = compile_rules_vector(route.rules);
    compiled->default_choice = route.default_choice;
    compiled->landing_policy = route.landing_policy;
    compiled->sniff = route.sniff;
    compiled->dns = route.dns;

    {
        std::lock_guard<std::mutex> lock(route_mutex_);
        node_routes_[node_tag] = std::move(route);
    }
    if (auto tbl = lookup_outbound_table(this)) {
        std::unique_lock<std::shared_mutex> wlock(tbl->rw);
        tbl->nodes[node_tag] = std::move(compiled);
    }
}

std::optional<NodeRoute> Outbound::get_node_route(const std::string& node_tag) const {
    if (node_tag == kInternalRouteKey) return std::nullopt;
    std::lock_guard<std::mutex> lock(route_mutex_);
    auto it = node_routes_.find(node_tag);
    if (it == node_routes_.end()) return std::nullopt;
    return it->second;
}

// -------------------------------------------------------- landing model ----

void Outbound::add_landing_endpoint(LandingEndpoint endpoint) {
    std::lock_guard<std::mutex> lock(landing_mutex_);
    endpoints_[endpoint.name] = std::move(endpoint);
}

void Outbound::add_landing_policy(LandingPolicy policy) {
    std::lock_guard<std::mutex> lock(landing_mutex_);
    policies_[policy.name] = std::move(policy);
}

void Outbound::set_default_landing_policy(const std::string& name) {
    std::lock_guard<std::mutex> lock(landing_mutex_);
    default_policy_ = name;
}

std::optional<LandingSelection> Outbound::resolve_landing(
    const std::optional<std::string>& name) const {
    std::lock_guard<std::mutex> lock(landing_mutex_);
    LandingSelection selection;
    if (name.has_value()) {
        if (auto policy = policies_.find(*name); policy != policies_.end()) {
            for (const auto& endpoint : policy->second.endpoints) {
                auto it = endpoints_.find(endpoint);
                if (it == endpoints_.end()) return std::nullopt;
                selection.endpoints.push_back(&it->second);
            }
            return selection.endpoints.empty() ? std::nullopt
                                               : std::optional{std::move(selection)};
        }
        if (auto endpoint = endpoints_.find(*name); endpoint != endpoints_.end()) {
            selection.endpoints.push_back(&endpoint->second);
            return selection;
        }
        return std::nullopt;
    }
    if (!default_policy_.has_value()) return std::nullopt;
    auto policy = policies_.find(*default_policy_);
    if (policy == policies_.end()) return std::nullopt;
    for (const auto& endpoint : policy->second.endpoints) {
        auto it = endpoints_.find(endpoint);
        if (it == endpoints_.end()) return std::nullopt;
        selection.endpoints.push_back(&it->second);
    }
    return selection.endpoints.empty() ? std::nullopt : std::optional{std::move(selection)};
}

void Outbound::set_bypass_private_ip(bool enabled) {
    bypass_private_ip_.store(enabled, std::memory_order_relaxed);
}

bool Outbound::bypass_private_ip() const {
    return bypass_private_ip_.load(std::memory_order_relaxed);
}

void Outbound::set_udp_session_ttl(std::chrono::milliseconds ttl) {
    int64_t ms = ttl.count();
    if (ms < 1) ms = 1;
    udp_session_ttl_ms_.store(ms, std::memory_order_relaxed);
}

// ------------------------------------------------------------- dispatch ----

bool Outbound::try_sniff_flow(Handoff& flow, bool& connect_already_reported,
                              std::optional<std::string>& rule_host) const {
    if (flow.stream->needs_connect_reply_before_sniff()) {
        flow.stream->report_connect(true);
        connect_already_reported = true;
    }

    std::vector<uint8_t> peek(2048);
    int64_t r = -2;
    try {
        r = flow.stream->read_sniff(peek.data(), peek.size(), kSniffTimeoutMs);
    } catch (...) {
        if (!connect_already_reported) flow.stream->report_connect(false);
        return false;
    }

    if (r > 0) {
        peek.resize(static_cast<size_t>(r));
        rule_host = sniff_hostname(peek.data(), peek.size());
        flow.stream = std::make_shared<PrebufferedStream>(std::move(flow.stream), std::move(peek));
        return true;
    }
    if (r == 0 || r == -1) {
        return true;
    }

    int rfd = flow.stream->splice_read_fd();
    if (rfd >= 0) {
        auto deadline =
            std::chrono::steady_clock::now() + std::chrono::milliseconds(kSniffTimeoutMs);
        bool ready = false;
        for (;;) {
            auto now = std::chrono::steady_clock::now();
            if (now >= deadline) break;
            int rem_ms = static_cast<int>(
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
            if (rem_ms <= 0) rem_ms = 1;
            pollfd pfd{rfd, POLLIN, 0};
            int pr = ::poll(&pfd, 1, rem_ms);
            if (pr < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (pr == 0) break;
            if ((pfd.revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
                ready = true;
            }
            break;
        }
        if (!ready) {
            return true;
        }
    }

    size_t got = 0;
    try {
        got = flow.stream->read(peek.data(), peek.size());
    } catch (...) {
        if (!connect_already_reported) flow.stream->report_connect(false);
        return false;
    }
    if (got > 0) {
        peek.resize(got);
        rule_host = sniff_hostname(peek.data(), peek.size());
        flow.stream = std::make_shared<PrebufferedStream>(std::move(flow.stream), std::move(peek));
    }
    return true;
}

bool Outbound::dispatch_node(Handoff flow, Stats& stats) {
    static const std::vector<Rule> kNoRules;
    if (auto tbl = lookup_outbound_table(this)) {
        std::shared_ptr<const CompiledNodeRoute> croute;
        std::shared_ptr<DnsResolver> default_resolver;
        {
            std::shared_lock<std::shared_mutex> rlock(tbl->rw);
            auto it = tbl->nodes.find(std::string_view(flow.node));
            if (it != tbl->nodes.end()) {
                croute = it->second;
            }
            default_resolver = tbl->default_dns;
        }
        if (croute) {
            const auto& resolver = croute->dns ? croute->dns : default_resolver;
            const DnsResolver& active_dns = resolver ? *resolver : *dns();

            // 1. FakeDNS restoration + unmapped FakeIP rejection.
            if (active_dns.fake_enabled() && FakeDnsPool::is_in_fake_pool(flow.destination.host)) {
                if (auto restored = active_dns.restore_fake_ip(flow.destination.host)) {
                    flow.destination.host = *restored;
                } else {
                    flow.stream->report_connect(false);
                    return false;
                }
            }

            // 2. Optional sniffing (P0-1 deadlock-safe).
            bool connect_already_reported = false;
            std::optional<std::string> rule_host;
            if (croute->sniff && croute->rules && !croute->rules->empty() &&
                flow.destination.transport == Transport::Tcp &&
                dns_wire::ip_literal_family(flow.destination.host) != 0) {
                if (!try_sniff_flow(flow, connect_already_reported, rule_host)) {
                    return false;
                }
            }

            // 3. UDP 300s sticky session lookup (docs/project.md §3.3 & §4.3).
            const bool is_udp = (flow.destination.transport == Transport::Udp);
            std::string udp_key;
            std::optional<Exit> sticky_exit;
            std::optional<std::string> sticky_landing_ep;
            if (is_udp) {
                udp_key = make_udp_session_key(flow);
                auto now = std::chrono::steady_clock::now();
                auto ttl = std::chrono::milliseconds(
                    udp_session_ttl_ms_.load(std::memory_order_relaxed));
                std::lock_guard<std::mutex> lock(udp_sessions_mutex_);
                auto it = udp_sessions_.find(udp_key);
                if (it != udp_sessions_.end()) {
                    if (now - it->second.last_used < ttl) {
                        it->second.last_used = now;
                        sticky_exit = it->second.exit;
                        sticky_landing_ep = it->second.pinned_landing_endpoint;
                    } else {
                        udp_sessions_.erase(it);
                    }
                }
            }

            static const std::vector<CompiledRule> kEmptyCompiled;
            const auto& compiled_rules = croute->rules ? *croute->rules : kEmptyCompiled;
            std::optional<ResolvedAddresses> resolved_cache;
            std::optional<std::string> landing_name;
            Exit exit = sticky_exit.has_value()
                            ? *sticky_exit
                            : evaluate_compiled_rules(rule_host, compiled_rules,
                                                      croute->default_choice, flow.destination,
                                                      active_dns, resolved_cache, landing_name);

            // 4. Optional post-rule private-IP guard (docs/project.md §2.3 & §4.2).
            if (bypass_private_ip_.load(std::memory_order_relaxed) &&
                (exit == Exit::Landing || exit == Exit::WarpV4 || exit == Exit::WarpV6)) {
                if (auto native_exit =
                        private_ip_native_override(flow.destination, resolved_cache)) {
                    exit = *native_exit;
                    landing_name.reset();
                    sticky_landing_ep.reset();
                }
            }

            if (exit == Exit::Landing && g_in_landing_dial) {
                if (!connect_already_reported) flow.stream->report_connect(false);
                return false;
            }
            std::optional<std::string> requested = landing_name;
            if (!requested.has_value() && exit == Exit::Landing) {
                requested = croute->landing_policy;
            }
            std::optional<LandingSelection> selection;
            if (exit == Exit::Landing) {
                if (sticky_landing_ep.has_value()) {
                    selection = resolve_landing(sticky_landing_ep);
                }
                if (!selection.has_value()) {
                    selection = resolve_landing(requested);
                }
                if (!selection.has_value()) {
                    if (!connect_already_reported) flow.stream->report_connect(false);
                    return false;
                }
            }

            auto record_udp_session = [&](Exit chosen_exit,
                                          std::optional<std::string> pinned_ep) {
                if (!is_udp) return;
                auto now = std::chrono::steady_clock::now();
                auto ttl = std::chrono::milliseconds(
                    udp_session_ttl_ms_.load(std::memory_order_relaxed));
                std::lock_guard<std::mutex> lock(udp_sessions_mutex_);
                if (udp_sessions_.size() >= kMaxUdpSessions) {
                    for (auto it = udp_sessions_.begin(); it != udp_sessions_.end();) {
                        if (now - it->second.last_used >= ttl) {
                            it = udp_sessions_.erase(it);
                        } else {
                            ++it;
                        }
                    }
                    if (udp_sessions_.size() >= kMaxUdpSessions) {
                        udp_sessions_.erase(udp_sessions_.begin());
                    }
                }
                udp_sessions_[udp_key] = UdpSessionEntry{chosen_exit, std::move(pinned_ep), now};
            };

            std::string tag = exit_tag(exit);
            TrafficCounters counters = stats.bind(flow.user, flow.node, tag);
            switch (exit) {
                case Exit::NativeV4:
                case Exit::NativeV6: {
                    bool ok = dial_native(flow.destination, flow, exit, counters, active_dns,
                                          resolved_cache, connect_already_reported);
                    if (ok) record_udp_session(exit, std::nullopt);
                    return ok;
                }
                case Exit::WarpV4:
                case Exit::WarpV6:
                    if (!connect_already_reported) flow.stream->report_connect(false);
                    return false;
                case Exit::Landing: {
                    std::string chosen_ep;
                    bool ok = dial_landing(*selection, flow, counters, stats, flow.destination,
                                           connect_already_reported, &chosen_ep);
                    if (ok && !chosen_ep.empty()) {
                        record_udp_session(Exit::Landing, std::move(chosen_ep));
                    }
                    return ok;
                }
            }
            return false;
        }
        return dispatch_with_dns(std::move(flow), kNoRules, OutboundChoice::Default, stats,
                                 std::nullopt, false, default_resolver ? default_resolver : dns());
    }
    return dispatch_with_dns(std::move(flow), kNoRules, OutboundChoice::Default, stats,
                             std::nullopt, false, dns());
}

bool Outbound::dispatch(Handoff flow, const std::vector<Rule>& rules,
                        OutboundChoice node_default, Stats& stats,
                        const std::optional<std::string>& node_landing_policy) {
    // When an inbound passes unconfigured placeholder defaults, automatically
    // apply any registered NodeRoute for `flow.node` via the compiled fast path.
    if (rules.empty() && node_default == OutboundChoice::Default &&
        !node_landing_policy.has_value()) {
        return dispatch_node(std::move(flow), stats);
    }
    return dispatch_with_dns(std::move(flow), rules, node_default, stats, node_landing_policy,
                             false, dns());
}

bool Outbound::dispatch_with_dns(Handoff flow, const std::vector<Rule>& rules,
                                 OutboundChoice node_default, Stats& stats,
                                 const std::optional<std::string>& node_landing_policy,
                                 bool sniff, const std::shared_ptr<DnsResolver>& resolver) {
    const DnsResolver& active_dns = resolver ? *resolver : *dns();

    // 1. FakeDNS restoration + unmapped FakeIP rejection before rule matching.
    if (active_dns.fake_enabled() && FakeDnsPool::is_in_fake_pool(flow.destination.host)) {
        if (auto restored = active_dns.restore_fake_ip(flow.destination.host)) {
            flow.destination.host = *restored;
        } else {
            flow.stream->report_connect(false);
            return false;
        }
    }

    // 2. Optional protocol sniffing when target is an IP literal and node has rules.
    bool connect_already_reported = false;
    std::optional<std::string> rule_host;
    if (sniff && !rules.empty() && flow.destination.transport == Transport::Tcp &&
        dns_wire::ip_literal_family(flow.destination.host) != 0) {
        if (!try_sniff_flow(flow, connect_already_reported, rule_host)) {
            return false;
        }
    }

    // 3. UDP 300s sticky session lookup.
    const bool is_udp = (flow.destination.transport == Transport::Udp);
    std::string udp_key;
    std::optional<Exit> sticky_exit;
    std::optional<std::string> sticky_landing_ep;
    if (is_udp) {
        udp_key = make_udp_session_key(flow);
        auto now = std::chrono::steady_clock::now();
        auto ttl =
            std::chrono::milliseconds(udp_session_ttl_ms_.load(std::memory_order_relaxed));
        std::lock_guard<std::mutex> lock(udp_sessions_mutex_);
        auto it = udp_sessions_.find(udp_key);
        if (it != udp_sessions_.end()) {
            if (now - it->second.last_used < ttl) {
                it->second.last_used = now;
                sticky_exit = it->second.exit;
                sticky_landing_ep = it->second.pinned_landing_endpoint;
            } else {
                udp_sessions_.erase(it);
            }
        }
    }

    // 4. Rule evaluation and exit selection, sharing one DNS lookup per flow.
    std::optional<ResolvedAddresses> resolved_cache;
    std::optional<std::string> landing_name;
    Exit exit = sticky_exit.has_value()
                    ? *sticky_exit
                    : choose_exit(rule_host, rules, node_default, flow.destination, active_dns,
                                  resolved_cache, landing_name);

    // 5. Optional post-rule private-IP guard.
    if (bypass_private_ip_.load(std::memory_order_relaxed) &&
        (exit == Exit::Landing || exit == Exit::WarpV4 || exit == Exit::WarpV6)) {
        if (auto native_exit = private_ip_native_override(flow.destination, resolved_cache)) {
            exit = *native_exit;
            landing_name.reset();
            sticky_landing_ep.reset();
        }
    }

    // Recursion guard: a landing dialer's carrier stream must never pick Landing.
    if (exit == Exit::Landing && g_in_landing_dial) {
        if (!connect_already_reported) flow.stream->report_connect(false);
        return false;
    }

    std::optional<std::string> requested = landing_name;
    if (!requested.has_value() && exit == Exit::Landing) {
        requested = node_landing_policy;
    }
    std::optional<LandingSelection> selection;
    if (exit == Exit::Landing) {
        if (sticky_landing_ep.has_value()) {
            selection = resolve_landing(sticky_landing_ep);
        }
        if (!selection.has_value()) {
            selection = resolve_landing(requested);
        }
        if (!selection.has_value()) {
            if (!connect_already_reported) flow.stream->report_connect(false);
            return false;
        }
    }

    auto record_udp_session = [&](Exit chosen_exit, std::optional<std::string> pinned_ep) {
        if (!is_udp) return;
        auto now = std::chrono::steady_clock::now();
        auto ttl =
            std::chrono::milliseconds(udp_session_ttl_ms_.load(std::memory_order_relaxed));
        std::lock_guard<std::mutex> lock(udp_sessions_mutex_);
        if (udp_sessions_.size() >= kMaxUdpSessions) {
            for (auto it = udp_sessions_.begin(); it != udp_sessions_.end();) {
                if (now - it->second.last_used >= ttl) {
                    it = udp_sessions_.erase(it);
                } else {
                    ++it;
                }
            }
            if (udp_sessions_.size() >= kMaxUdpSessions) {
                udp_sessions_.erase(udp_sessions_.begin());
            }
        }
        udp_sessions_[udp_key] = UdpSessionEntry{chosen_exit, std::move(pinned_ep), now};
    };

    std::string tag = exit_tag(exit);
    TrafficCounters counters = stats.bind(flow.user, flow.node, tag);

    switch (exit) {
        case Exit::NativeV4:
        case Exit::NativeV6: {
            bool ok = dial_native(flow.destination, flow, exit, counters, active_dns,
                                  resolved_cache, connect_already_reported);
            if (ok) record_udp_session(exit, std::nullopt);
            return ok;
        }
        case Exit::WarpV4:
        case Exit::WarpV6:
            if (!connect_already_reported) flow.stream->report_connect(false);
            return false;
        case Exit::Landing: {
            std::string chosen_ep;
            bool ok = dial_landing(*selection, flow, counters, stats, flow.destination,
                                   connect_already_reported, &chosen_ep);
            if (ok && !chosen_ep.empty()) {
                record_udp_session(Exit::Landing, std::move(chosen_ep));
            }
            return ok;
        }
    }
    return false;
}

std::optional<Exit> Outbound::default_exit_for(const ResolvedAddresses& resolved) {
    if (!resolved.v4.empty()) return Exit::NativeV4;
    if (!resolved.v6.empty()) return Exit::NativeV6;
    return std::nullopt;
}

Exit Outbound::choose_exit(const std::optional<std::string>& rule_host,
                           const std::vector<Rule>& rules, OutboundChoice node_default,
                           const Destination& destination, const DnsResolver& resolver,
                           std::optional<ResolvedAddresses>& resolved_cache,
                           std::optional<std::string>& landing_name) const {
    auto tbl = lookup_outbound_table(this);
    auto compiled = get_or_compile_adhoc_rules(tbl.get(), rules);
    return evaluate_compiled_rules(rule_host, *compiled, node_default, destination, resolver,
                                   resolved_cache, landing_name);
}

bool Outbound::dial_native(const Destination& destination, Handoff& flow, Exit exit,
                           TrafficCounters& counters, const DnsResolver& resolver,
                           std::optional<ResolvedAddresses>& resolved_cache,
                           bool connect_already_reported) const {
    if (!resolved_cache.has_value()) {
        QueryStrategy strat =
            (exit == Exit::NativeV4) ? QueryStrategy::UseIPv4 : QueryStrategy::UseIPv6;
        resolved_cache = resolver.resolve(destination.host, strat);
    }
    const auto& candidates =
        (exit == Exit::NativeV4) ? resolved_cache->v4 : resolved_cache->v6;
    if (candidates.empty()) {
        if (!connect_already_reported) flow.stream->report_connect(false);
        return false;
    }

    int family = (exit == Exit::NativeV4) ? AF_INET : AF_INET6;
    int socktype = (destination.transport == Transport::Tcp) ? SOCK_STREAM : SOCK_DGRAM;
    int fd = -1;

    for (const auto& ip : candidates) {
        sockaddr_storage ss{};
        socklen_t ss_len = 0;
        if (family == AF_INET) {
            auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
            sin->sin_family = AF_INET;
            sin->sin_port = htons(destination.port);
            if (::inet_pton(AF_INET, ip.c_str(), &sin->sin_addr) != 1) continue;
            ss_len = sizeof(sockaddr_in);
        } else {
            auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
            sin6->sin6_family = AF_INET6;
            sin6->sin6_port = htons(destination.port);
            if (::inet_pton(AF_INET6, ip.c_str(), &sin6->sin6_addr) != 1) continue;
            ss_len = sizeof(sockaddr_in6);
        }

        int candidate_fd = ::socket(family, socktype, 0);
        if (candidate_fd < 0) continue;
        set_socket_defaults(candidate_fd, destination.transport);
        bool connected = false;
        if (destination.transport == Transport::Tcp) {
            connected = connect_tcp_nonblocking(candidate_fd,
                                                reinterpret_cast<const sockaddr*>(&ss), ss_len,
                                                kConnectTimeoutMs);
        } else {
            connected =
                (::connect(candidate_fd, reinterpret_cast<const sockaddr*>(&ss), ss_len) == 0);
        }
        if (connected) {
            fd = candidate_fd;
            break;
        }
        ::close(candidate_fd);
    }

    if (fd < 0) {
        if (!connect_already_reported) flow.stream->report_connect(false);
        return false;
    }

    if (!connect_already_reported) {
        flow.stream->report_connect(true);
    }

    if (destination.transport == Transport::Tcp &&
        flow.stream->splice_read_fd() < 0 &&
        flow.stream->splice_write_fd() < 0) {
        if (flow.stream->try_adopt_native_tcp_fd(fd, counters, kRelayIdleTimeoutSec)) {
            return true;
        }
    } else if (destination.transport == Transport::Udp) {
        if (flow.stream->try_adopt_native_udp_fd(fd, counters, kRelayIdleTimeoutSec)) {
            return true;
        }
    }

    std::atomic<bool> down_done{false};
    std::atomic<bool> down_clean_eof{false};
    std::atomic<int64_t> last_activity_sec{now_steady_sec()};
    const int down_poll_slice =
        (destination.transport == Transport::Udp) ? kUdpPollSliceMs : kTcpPollSliceMs;

    CompactThread down([&]() {
        std::optional<RelayBuffer> down_buf;
#ifdef __linux__
        bool splice_disabled = false;
#endif
        for (;;) {
#ifdef __linux__
            if (!splice_disabled && destination.transport == Transport::Tcp) {
                int dst_fd = flow.stream->splice_write_fd();
                if (dst_fd >= 0) {
                    SpliceResult sr = splice_stream_loop(
                        fd, dst_fd, counters.downlink, counters.endpoint_downlink, &down_done,
                        &last_activity_sec, kRelayIdleTimeoutSec);
                    if (sr == SpliceResult::Unsupported) {
                        splice_disabled = true;
                        continue;
                    }
                    if (sr == SpliceResult::Eof) {
                        down_clean_eof.store(true, std::memory_order_relaxed);
                    }
                    break;
                }
            }
#endif
            // Poll with slice timeout + 300s idle check so macOS/BSD UDP wakes
            // promptly on teardown and idle half-open TCP sockets never leak.
            int ready = wait_fd_readable(fd, down_poll_slice, &down_done, last_activity_sec,
                                         kRelayIdleTimeoutSec);
            if (ready <= 0) break;

            if (!down_buf.has_value()) down_buf.emplace();
            ssize_t n = ::recv(fd, down_buf->data, kRelayBufferSize, 0);
            if (n < 0 && errno == EINTR) continue;
            if (n == 0) {
                down_clean_eof.store(true, std::memory_order_relaxed);
                break;
            }
            if (n < 0) break;
            last_activity_sec.store(now_steady_sec(), std::memory_order_relaxed);
            size_t written = 0;
            try {
                written = flow.stream->write(down_buf->data, static_cast<size_t>(n));
            } catch (...) {
                break;
            }
            counters.downlink[0]->fetch_add(written, std::memory_order_relaxed);
            counters.downlink[1]->fetch_add(written, std::memory_order_relaxed);
            counters.downlink[2]->fetch_add(written, std::memory_order_relaxed);
            if (written < static_cast<size_t>(n)) break;
            if (down_done.load(std::memory_order_relaxed)) break;
        }
        down_done.store(true, std::memory_order_relaxed);
        if (destination.transport == Transport::Tcp) {
            if (down_clean_eof.load(std::memory_order_relaxed)) {
                flow.stream->close_write();
            } else {
                flow.stream->abort();
            }
        } else {
            flow.stream->abort();
        }
    });

    std::optional<RelayBuffer> up_buf;
    bool up_error = false;
#ifdef __linux__
    bool up_splice_disabled = false;
#endif
    while (!down_done.load(std::memory_order_relaxed)) {
#ifdef __linux__
        if (!up_splice_disabled && destination.transport == Transport::Tcp) {
            int src_fd = flow.stream->splice_read_fd();
            if (src_fd >= 0) {
                SpliceResult sr = splice_stream_loop(
                    src_fd, fd, counters.uplink, counters.endpoint_uplink, &down_done,
                    &last_activity_sec, kRelayIdleTimeoutSec);
                if (sr == SpliceResult::Unsupported) {
                    up_splice_disabled = true;
                    continue;
                }
                if (sr == SpliceResult::Error) {
                    up_error = true;
                }
                break;
            }
        }
#endif
        if (destination.transport == Transport::Tcp) {
            int src_fd = flow.stream->splice_read_fd();
            if (src_fd >= 0) {
                int ready = wait_fd_readable(src_fd, kTcpPollSliceMs, &down_done,
                                             last_activity_sec, kRelayIdleTimeoutSec);
                if (ready <= 0) {
                    if (!down_done.load(std::memory_order_relaxed)) {
                        up_error = true;
                        down_done.store(true, std::memory_order_relaxed);
                    }
                    break;
                }
            }
        }
        if (!up_buf.has_value()) up_buf.emplace();
        size_t n = 0;
        try {
            n = flow.stream->read(up_buf->data, kRelayBufferSize);
        } catch (...) {
            up_error = true;
            break;
        }
        if (n == 0) break;
        last_activity_sec.store(now_steady_sec(), std::memory_order_relaxed);
        counters.uplink[0]->fetch_add(n, std::memory_order_relaxed);
        counters.uplink[1]->fetch_add(n, std::memory_order_relaxed);
        counters.uplink[2]->fetch_add(n, std::memory_order_relaxed);
        size_t sent = 0;
        while (sent < n) {
            ssize_t w = ::send(fd, up_buf->data + sent, n - sent, send_flags());
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) {
                up_error = true;
                down_done.store(true, std::memory_order_relaxed);
                break;
            }
            sent += static_cast<size_t>(w);
        }
        if (sent < n) {
            const size_t unsent = n - sent;
            counters.uplink[0]->fetch_sub(unsent, std::memory_order_relaxed);
            counters.uplink[1]->fetch_sub(unsent, std::memory_order_relaxed);
            counters.uplink[2]->fetch_sub(unsent, std::memory_order_relaxed);
        }
        if (up_error) break;
    }
    if (destination.transport == Transport::Tcp && !up_error) {
        ::shutdown(fd, SHUT_WR);
    } else {
        down_done.store(true, std::memory_order_relaxed);
        ::shutdown(fd, SHUT_RDWR);
    }
    down.join();
    ::close(fd);
    return true;
}

bool Outbound::dial_landing(const LandingSelection& selection, Handoff& flow,
                            TrafficCounters& counters, Stats& stats,
                            const Destination& destination, bool connect_already_reported,
                            std::string* chosen_endpoint_out) const {
    LandingRecursionGuard guard;
    if (!guard.active) {
        if (!connect_already_reported) flow.stream->report_connect(false);
        return false;
    }

    for (const LandingEndpoint* endpoint : selection.endpoints) {
        std::shared_ptr<InboundStream> remote;
        try {
            remote = endpoint->dial(destination);
        } catch (...) {
            continue;
        }
        if (!remote) continue;

        if (chosen_endpoint_out != nullptr) {
            *chosen_endpoint_out = endpoint->name;
        }

        {
            StackCounterKey ep_up("outbound>>>landing>>>endpoint>>>", endpoint->name,
                                  ">>>traffic>>>uplink");
            StackCounterKey ep_dn("outbound>>>landing>>>endpoint>>>", endpoint->name,
                                  ">>>traffic>>>downlink");
            auto tbl = lookup_fast_stats_cached(&stats);
            bool hit = false;
            if (tbl) {
                std::shared_lock<std::shared_mutex> rlock(tbl->rw);
                auto iu = tbl->by_name.find(ep_up.view);
                auto id = tbl->by_name.find(ep_dn.view);
                if (iu != tbl->by_name.end() && id != tbl->by_name.end()) {
                    counters.endpoint_uplink = iu->second;
                    counters.endpoint_downlink = id->second;
                    hit = true;
                }
            }
            if (!hit) {
                counters.endpoint_uplink = stats.counter_handle(std::string(ep_up.view));
                counters.endpoint_downlink = stats.counter_handle(std::string(ep_dn.view));
            }
        }

        if (!connect_already_reported) {
            flow.stream->report_connect(true);
        }

        std::atomic<bool> down_done{false};
        std::atomic<bool> down_clean_eof{false};
        std::atomic<int64_t> last_activity_sec{now_steady_sec()};
        CompactThread down([&]() {
            std::optional<RelayBuffer> down_buf;
#ifdef __linux__
            bool splice_disabled = false;
#endif
            for (;;) {
#ifdef __linux__
                if (!splice_disabled && destination.transport == Transport::Tcp) {
                    int src_fd = remote->splice_read_fd();
                    int dst_fd = flow.stream->splice_write_fd();
                    if (src_fd >= 0 && dst_fd >= 0) {
                        SpliceResult sr = splice_stream_loop(
                            src_fd, dst_fd, counters.downlink, counters.endpoint_downlink,
                            &down_done, &last_activity_sec, kRelayIdleTimeoutSec);
                        if (sr == SpliceResult::Unsupported) {
                            splice_disabled = true;
                            continue;
                        }
                        if (sr == SpliceResult::Eof) {
                            down_clean_eof.store(true, std::memory_order_relaxed);
                        }
                        break;
                    }
                }
#endif
                if (destination.transport == Transport::Tcp) {
                    int src_fd = remote->splice_read_fd();
                    if (src_fd >= 0) {
                        int ready = wait_fd_readable(src_fd, kTcpPollSliceMs, &down_done,
                                                     last_activity_sec, kRelayIdleTimeoutSec);
                        if (ready <= 0) break;
                    }
                }
                if (!down_buf.has_value()) down_buf.emplace();
                size_t n = 0;
                try {
                    n = remote->read(down_buf->data, kRelayBufferSize);
                } catch (...) {
                    break;
                }
                if (n == 0) {
                    down_clean_eof.store(true, std::memory_order_relaxed);
                    break;
                }
                last_activity_sec.store(now_steady_sec(), std::memory_order_relaxed);
                size_t written = 0;
                try {
                    written = flow.stream->write(down_buf->data, n);
                } catch (...) {
                    break;
                }
                counters.downlink[0]->fetch_add(written, std::memory_order_relaxed);
                counters.downlink[1]->fetch_add(written, std::memory_order_relaxed);
                counters.downlink[2]->fetch_add(written, std::memory_order_relaxed);
                if (counters.endpoint_downlink) {
                    counters.endpoint_downlink->fetch_add(written, std::memory_order_relaxed);
                }
                if (written < n) break;
                if (down_done.load(std::memory_order_relaxed)) break;
            }
            down_done.store(true, std::memory_order_relaxed);
            if (destination.transport == Transport::Tcp) {
                if (down_clean_eof.load(std::memory_order_relaxed)) {
                    flow.stream->close_write();
                } else {
                    flow.stream->abort();
                }
            } else {
                flow.stream->abort();
            }
        });

        std::optional<RelayBuffer> up_buf;
        bool up_error = false;
#ifdef __linux__
        bool up_splice_disabled = false;
#endif
        while (!down_done.load(std::memory_order_relaxed)) {
#ifdef __linux__
            if (!up_splice_disabled && destination.transport == Transport::Tcp) {
                int src_fd = flow.stream->splice_read_fd();
                int dst_fd = remote->splice_write_fd();
                if (src_fd >= 0 && dst_fd >= 0) {
                    SpliceResult sr = splice_stream_loop(
                        src_fd, dst_fd, counters.uplink, counters.endpoint_uplink, &down_done,
                        &last_activity_sec, kRelayIdleTimeoutSec);
                    if (sr == SpliceResult::Unsupported) {
                        up_splice_disabled = true;
                        continue;
                    }
                    break;
                }
            }
#endif
            if (destination.transport == Transport::Tcp) {
                int src_fd = flow.stream->splice_read_fd();
                if (src_fd >= 0) {
                    int ready = wait_fd_readable(src_fd, kTcpPollSliceMs, &down_done,
                                                 last_activity_sec, kRelayIdleTimeoutSec);
                    if (ready <= 0) {
                        if (!down_done.load(std::memory_order_relaxed)) {
                            up_error = true;
                            down_done.store(true, std::memory_order_relaxed);
                        }
                        break;
                    }
                }
            }
            if (!up_buf.has_value()) up_buf.emplace();
            size_t n = 0;
            try {
                n = flow.stream->read(up_buf->data, kRelayBufferSize);
            } catch (...) {
                break;
            }
            if (n == 0) break;
            last_activity_sec.store(now_steady_sec(), std::memory_order_relaxed);
            counters.uplink[0]->fetch_add(n, std::memory_order_relaxed);
            counters.uplink[1]->fetch_add(n, std::memory_order_relaxed);
            counters.uplink[2]->fetch_add(n, std::memory_order_relaxed);
            if (counters.endpoint_uplink) {
                counters.endpoint_uplink->fetch_add(n, std::memory_order_relaxed);
            }
            size_t sent = 0;
            while (sent < n) {
                size_t w = 0;
                try {
                    w = remote->write(up_buf->data + sent, n - sent);
                } catch (...) {
                    up_error = true;
                    down_done.store(true, std::memory_order_relaxed);
                    break;
                }
                if (w == 0) {
                    up_error = true;
                    down_done.store(true, std::memory_order_relaxed);
                    break;
                }
                sent += w;
            }
            if (sent < n) {
                const size_t unsent = n - sent;
                counters.uplink[0]->fetch_sub(unsent, std::memory_order_relaxed);
                counters.uplink[1]->fetch_sub(unsent, std::memory_order_relaxed);
                counters.uplink[2]->fetch_sub(unsent, std::memory_order_relaxed);
                if (counters.endpoint_uplink) {
                    counters.endpoint_uplink->fetch_sub(unsent, std::memory_order_relaxed);
                }
            }
            if (up_error) break;
        }
        if (destination.transport == Transport::Tcp) {
            if (up_error || (down_done.load(std::memory_order_relaxed) &&
                             !down_clean_eof.load(std::memory_order_relaxed))) {
                down_done.store(true, std::memory_order_relaxed);
                remote->abort();
            } else {
                remote->close_write();
            }
        } else {
            down_done.store(true, std::memory_order_relaxed);
            remote->abort();
        }
        down.join();
        return true;
    }
    if (!connect_already_reported) {
        flow.stream->report_connect(false);
    }
    return false;
}

size_t Outbound::prune_expired() {
    size_t pruned = 0;
    const auto now = std::chrono::steady_clock::now();
    const auto ttl =
        std::chrono::milliseconds(udp_session_ttl_ms_.load(std::memory_order_relaxed));
    {
        std::lock_guard<std::mutex> lock(udp_sessions_mutex_);
        for (auto it = udp_sessions_.begin(); it != udp_sessions_.end();) {
            if (now - it->second.last_used >= ttl) {
                it = udp_sessions_.erase(it);
                ++pruned;
            } else {
                ++it;
            }
        }
    }

    std::vector<std::shared_ptr<DnsResolver>> resolvers;
    if (auto d = dns()) resolvers.push_back(std::move(d));
    {
        std::lock_guard<std::mutex> lock(route_mutex_);
        for (const auto& [_, route] : node_routes_) {
            if (route.dns &&
                std::find(resolvers.begin(), resolvers.end(), route.dns) == resolvers.end()) {
                resolvers.push_back(route.dns);
            }
        }
    }
    for (const auto& r : resolvers) {
        pruned += r->prune_expired();
    }
    return pruned;
}

}  // namespace kerlico
