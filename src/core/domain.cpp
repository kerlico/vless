#include "domain.hpp"

#include <cctype>

namespace kerlico {

std::optional<OutboundChoice> parse_outbound(const std::string& text) {
    if (text == "default") return OutboundChoice::Default;
    if (text == "native-v4") return OutboundChoice::NativeV4;
    if (text == "native-v6") return OutboundChoice::NativeV6;
    if (text == "warp-v4") return OutboundChoice::WarpV4;
    if (text == "warp-v6") return OutboundChoice::WarpV6;
    if (text == "landing") return OutboundChoice::Landing;
    return std::nullopt;
}

}  // namespace kerlico
