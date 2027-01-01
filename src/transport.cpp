#include "transport.hpp"
#include "kerlico/core/socket_tune.hpp"

#include <arpa/inet.h>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace kerlico::vless_detail {

namespace {

int send_flags() {
#ifdef MSG_NOSIGNAL
    return MSG_NOSIGNAL;
#else
    return 0;
#endif
}

int connect_with_timeout(int family, const sockaddr* addr, socklen_t addr_len,
                         int timeout_ms) {
    int fd = ::socket(family, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    configure_tcp_socket(fd);

    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
        ::close(fd);
        return -1;
    }

    int rc = ::connect(fd, addr, addr_len);
    if (rc < 0 && errno != EINPROGRESS) {
        ::close(fd);
        return -1;
    }
    if (rc < 0) {
        const auto deadline =
            std::chrono::steady_clock::now() +
            std::chrono::milliseconds(timeout_ms > 0 ? timeout_ms : 0);
        for (;;) {
            int wait_ms = timeout_ms;
            if (timeout_ms >= 0) {
                const auto now = std::chrono::steady_clock::now();
                if (now >= deadline) {
                    ::close(fd);
                    return -1;
                }
                wait_ms = static_cast<int>(
                    std::chrono::duration_cast<std::chrono::milliseconds>(
                        deadline - now)
                        .count());
                if (wait_ms <= 0) wait_ms = 1;
            }
            pollfd pfd{fd, POLLOUT, 0};
            int pr = ::poll(&pfd, 1, wait_ms);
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

    if (::fcntl(fd, F_SETFL, flags) != 0) {
        ::close(fd);
        return -1;
    }
    return fd;
}

}  // namespace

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

int dial_tcp_endpoint(const std::string& raw_host, uint16_t port,
                      const std::shared_ptr<DnsResolver>& resolver,
                      int timeout_ms) {
    if (port == 0 || raw_host.empty()) return -1;
    std::string host = strip_brackets(raw_host);
    if (host.empty() || host.find('\0') != std::string::npos) return -1;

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

}  // namespace kerlico::vless_detail
