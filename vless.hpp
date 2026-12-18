#pragma once

/// VLESS protocol core, following Xray-core's implementation
/// (proxy/vless/encoding/encoding.go + common/protocol/payload.go):
///
///   request:  version(0) | uuid(16) | addons_len | addons protobuf
///             | command | port(2 BE) | addr
///   addr:     type(1=IPv4, 2=Domain, 3=IPv6) | body
///             IPv4: 4 bytes; Domain: len(1) | name; IPv6: 16 bytes
///             (PortThenAddress: port precedes the address on the wire)
///   response: version(0) | addons_len(0) | addons protobuf
///
///   commands: TCP=1, UDP=2, Mux=3 (v1.mux.cool), Rvs=4 (v1.rvs.cool)

#include <cstdint>
#include <cstring>
#include <optional>
#include <string>
#include <vector>

namespace kerlico::vless {

constexpr uint8_t kVersion = 0;

enum Command : uint8_t {
    CommandTcp = 0x01,
    CommandUdp = 0x02,
    CommandMux = 0x03,
    CommandRvs = 0x04,
};

constexpr uint8_t kAddrTypeIpv4 = 1;
constexpr uint8_t kAddrTypeDomain = 2;
constexpr uint8_t kAddrTypeIpv6 = 3;

struct Request {
    std::array<uint8_t, 16> user_id{};
    uint8_t command{};
    std::string host;
    uint16_t port{};
};

// Parses a full request header (version .. address). Returns nullopt and
// sets `consumed` to the bytes taken when the header is malformed.
std::optional<Request> parse_request(const uint8_t* data, size_t length,
                                     size_t& consumed);

// Builds the response header: version(0) + empty addons.
std::vector<uint8_t> encode_response();

// Parses a 16-byte UUID in the standard dashed or plain hex form.
std::optional<std::array<uint8_t, 16>> parse_uuid(const std::string& text);

}  // namespace kerlico::vless
