// The Default table: IPv4-capable targets use NativeV4, IPv6-only targets
// use NativeV6, and unreachable names fail the flow.

#include "../outbound.hpp"

#include <arpa/inet.h>
#include <cassert>
#include <csignal>
#include <cstdio>
#include <netinet/in.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

using namespace kerlico;

namespace {

class ReportingStream : public InboundStream {
public:
    void report_connect(bool ok) override { connected = ok; reported = true; }
    size_t read(uint8_t*, size_t) override { return 0; }
    size_t write(const uint8_t*, size_t) override { return 0; }
    bool connected{false};
    bool reported{false};
};

uint16_t start_v6_echo() {
    int fd = ::socket(AF_INET6, SOCK_STREAM, 0);
    int yes = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    int only6 = 1;
    ::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &only6, sizeof(only6));
    sockaddr_in6 addr{};
    addr.sin6_family = AF_INET6;
    addr.sin6_addr = in6addr_loopback;
    addr.sin6_port = 0;
    ::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    ::listen(fd, 1);
    sockaddr_in6 bound{};
    socklen_t length = sizeof(bound);
    ::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &length);
    uint16_t port = ntohs(bound.sin6_port);

    std::thread([fd]() {
        int client = ::accept(fd, nullptr, nullptr);
        if (client < 0) {
            ::close(fd);
            return;
        }
        uint8_t buffer[256];
        for (;;) {
            ssize_t n = ::recv(client, buffer, sizeof(buffer), 0);
            if (n <= 0) break;
            ::send(client, buffer, n, 0);
        }
        ::close(client);
        ::close(fd);
    }).detach();
    return port;
}

}  // namespace

int main() {
    Stats stats;
    Outbound outbound;

    // IPv6-only target (v6 loopback): the Default choice must dial NativeV6.
    uint16_t v6_port = start_v6_echo();
    {
        auto stream = std::make_shared<ReportingStream>();
        Handoff flow{"node", "alice", Destination{"::1", v6_port, Transport::Tcp}, stream};
        std::vector<Rule> no_rules;
        assert(outbound.dispatch(std::move(flow), no_rules, OutboundChoice::Default, stats,
                                 std::nullopt));
        assert(stream->reported && stream->connected);
    }

    // IPv4 target: Default dials NativeV4 (the loopback echo).
    {
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        int yes = 1;
        ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        ::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
        ::listen(fd, 1);
        sockaddr_in bound{};
        socklen_t length = sizeof(bound);
        ::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &length);
        uint16_t port = ntohs(bound.sin_port);

        std::thread([fd]() {
            int client = ::accept(fd, nullptr, nullptr);
            if (client >= 0) {
                uint8_t buffer[256];
                for (;;) {
                    ssize_t n = ::recv(client, buffer, sizeof(buffer), 0);
                    if (n <= 0) break;
                    ::send(client, buffer, n, 0);
                }
                ::close(client);
            }
            ::close(fd);
        }).detach();

        auto stream = std::make_shared<ReportingStream>();
        Handoff flow{"node", "alice", Destination{"127.0.0.1", port, Transport::Tcp}, stream};
        std::vector<Rule> no_rules;
        assert(outbound.dispatch(std::move(flow), no_rules, OutboundChoice::Default, stats,
                                 std::nullopt));
        assert(stream->reported && stream->connected);
    }

    // A dial to a closed port fails the flow before any user data moves.
    {
        // Grab a free port and drop the listener so the dial is refused.
        int probe = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        ::bind(probe, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
        sockaddr_in bound{};
        socklen_t length = sizeof(bound);
        ::getsockname(probe, reinterpret_cast<sockaddr*>(&bound), &length);
        uint16_t dead_port = ntohs(bound.sin_port);
        ::close(probe);

        auto stream = std::make_shared<ReportingStream>();
        Handoff flow{"node", "alice", Destination{"127.0.0.1", dead_port, Transport::Tcp},
                     stream};
        std::vector<Rule> no_rules;
        assert(!outbound.dispatch(std::move(flow), no_rules, OutboundChoice::Default, stats,
                                  std::nullopt));
        assert(stream->reported && !stream->connected);
    }

    std::printf("default exit selection tests ok\n");
    return 0;
}
