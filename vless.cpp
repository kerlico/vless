#include "vless.hpp"

#include <array>
#include <cstdio>

namespace kerlico::vless {

std::optional<std::array<uint8_t, 16>> parse_uuid(const std::string& text) {
    std::array<uint8_t, 16> out{};
    size_t hex = 0;
    for (char c : text) {
        if (c == '-') continue;
        if (hex >= 32) return std::nullopt;
        int nibble;
        if (c >= '0' && c <= '9') nibble = c - '0';
        else if (c >= 'a' && c <= 'f') nibble = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') nibble = c - 'A' + 10;
        else return std::nullopt;
        if (hex % 2 == 0) out[hex / 2] = uint8_t(nibble << 4);
        else out[hex / 2] |= uint8_t(nibble);
        ++hex;
    }
    if (hex != 32) return std::nullopt;
    return out;
}

std::optional<Request> parse_request(const uint8_t* data, size_t length,
                                     size_t& consumed) {
    if (length < 1 + 16 + 1 + 1 + 2 + 1) return std::nullopt;
    size_t at = 0;
    Request request;

    uint8_t version = data[at++];
    if (version != kVersion) return std::nullopt;

    std::memcpy(request.user_id.data(), data + at, 16);
    at += 16;

    // Addons: length byte, then that many protobuf bytes (flow etc.). We
    // accept and skip them; the only supported flow (Vision) is validated
    // by the inbound layer against its accounts.
    uint8_t addons_length = data[at++];
    if (addons_length > 0) {
        if (length < at + addons_length) return std::nullopt;
        at += addons_length;
    }

    request.command = data[at++];
    if (request.command == CommandMux || request.command == CommandRvs) {
        // Pseudo-addresses; not supported in this baseline.
        return std::nullopt;
    }
    if (request.command != CommandTcp && request.command != CommandUdp) {
        return std::nullopt;
    }

    // PortThenAddress: 2-byte big-endian port, then the typed address.
    if (length < at + 2 + 1) return std::nullopt;
    request.port = (uint16_t(data[at]) << 8) | data[at + 1];
    at += 2;

    switch (data[at]) {
        case kAddrTypeIpv4: {
            if (length < at + 1 + 4) return std::nullopt;
            char text[16];
            std::snprintf(text, sizeof text, "%u.%u.%u.%u", data[at + 1],
                          data[at + 2], data[at + 3], data[at + 4]);
            request.host = text;
            at += 5;
            break;
        }
        case kAddrTypeDomain: {
            uint8_t name_length = data[at + 1];
            if (length < at + 2 + name_length) return std::nullopt;
            request.host.assign(reinterpret_cast<const char*>(data) + at + 2,
                                name_length);
            at += size_t(2) + name_length;
            break;
        }
        case kAddrTypeIpv6: {
            if (length < at + 1 + 16) return std::nullopt;
            char text[46];
            std::snprintf(text, sizeof text,
                          "%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
                          data[at + 1], data[at + 2], data[at + 3],
                          data[at + 4], data[at + 5], data[at + 6],
                          data[at + 7], data[at + 8], data[at + 9],
                          data[at + 10], data[at + 11], data[at + 12],
                          data[at + 13], data[at + 14], data[at + 15],
                          data[at + 16]);
            request.host = text;
            at += 17;
            break;
        }
        default:
            return std::nullopt;
    }

    if (request.port == 0) return std::nullopt;
    consumed = at;
    return request;
}

std::vector<uint8_t> encode_response() {
    // version(0) + empty addons (length 0)
    return {kVersion, 0};
}

}  // namespace kerlico::vless
