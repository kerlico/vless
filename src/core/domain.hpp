#pragma once

/// Domain types shared by every module: settings, destinations, exits and
/// outbound choices. Protocol inbounds hand off flows; only the outbound
/// module dials. See docs/project.md.

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace kerlico {

enum class Transport { Tcp, Udp };

enum class Exit { NativeV4, NativeV6, WarpV4, WarpV6, Landing };

enum class OutboundChoice { Default, NativeV4, NativeV6, WarpV4, WarpV6, Landing };

inline const char* exit_tag(Exit exit) {
    switch (exit) {
        case Exit::NativeV4: return "native-v4";
        case Exit::NativeV6: return "native-v6";
        case Exit::WarpV4: return "warp-v4";
        case Exit::WarpV6: return "warp-v6";
        case Exit::Landing: return "landing";
    }
    return "";
}

/// Parses the textual outbound of a rule or node. `landing:<name>` names a
/// landing policy or endpoint; those resolve inside the server, not here.
std::optional<OutboundChoice> parse_outbound(const std::string& text);

struct OpenError : std::runtime_error {
    enum class Kind { Again, Settings, Transport };
    Kind kind;
    explicit OpenError(Kind k) : std::runtime_error("open error"), kind(k) {}
};

using Settings = std::map<std::string, std::string>;

/// A resolved or unresolved target handed from an inbound to the outbound.
struct Destination {
    std::string host;
    uint16_t port{};
    Transport transport{Transport::Tcp};

    Destination() = default;
    Destination(std::string host, uint16_t port, Transport transport)
        : host(std::move(host)), port(port), transport(transport) {}
};

}  // namespace kerlico
