#include "../domain.hpp"
#include "../socket_tune.hpp"
#include <cassert>
#include <cstdio>
#include <optional>
#include <unistd.h>

using namespace kerlico;

int main() {
    assert(parse_outbound("default") == OutboundChoice::Default);
    assert(parse_outbound("native-v4") == OutboundChoice::NativeV4);
    assert(parse_outbound("native-v6") == OutboundChoice::NativeV6);
    assert(parse_outbound("warp-v4") == OutboundChoice::WarpV4);
    assert(parse_outbound("warp-v6") == OutboundChoice::WarpV6);
    assert(parse_outbound("landing") == OutboundChoice::Landing);
    assert(!parse_outbound("bogus").has_value());

    assert(std::string(exit_tag(Exit::Landing)) == "landing");
    assert(std::string(exit_tag(Exit::NativeV4)) == "native-v4");

    Destination d{"example.test", 443, Transport::Tcp};
    assert(d.host == "example.test" && d.port == 443 && d.transport == Transport::Tcp);

    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    tune_tcp_socket(fd);
    int nodelay = 0;
    socklen_t len = sizeof(nodelay);
    assert(::getsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, &len) == 0 && nodelay != 0);
#ifdef TCP_NOTSENT_LOWAT
    int lowat = 0;
    len = sizeof(lowat);
    assert(::getsockopt(fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, &lowat, &len) == 0 &&
           lowat == 131072);
#endif
    ::close(fd);

    std::printf("core tests ok\n");
    return 0;
}
