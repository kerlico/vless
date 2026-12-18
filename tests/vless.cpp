// VLESS encoding tests against the official Xray-core wire format:
// version, uuid, addons, command, port-then-address, and UUID parsing.

#include "../vless.hpp"

#include <cassert>
#include <cstdio>
#include <cstring>

using namespace kerlico::vless;

int main() {
    // UUID parsing: dashed, plain, and invalid forms.
    auto dashed = parse_uuid("b831381d-6324-4d53-ad4f-8cda48b30811");
    assert(dashed.has_value());
    auto plain = parse_uuid("b831381d63244d53ad4f8cda48b30811");
    assert(plain.has_value() && *plain == *dashed);
    assert(!parse_uuid("b831381d-6324-4d53-ad4f-8cda48b3081x").has_value());
    assert(!parse_uuid("b831381d").has_value());

    // A minimal TCP request: version, uuid, empty addons, TCP, port, IPv4.
    std::array<uint8_t, 16> uuid{};
    for (size_t i = 0; i < 16; ++i) uuid[i] = uint8_t(i);
    std::vector<uint8_t> wire = {kVersion};
    wire.insert(wire.end(), uuid.begin(), uuid.end());
    wire.push_back(0);              // addons length
    wire.push_back(CommandTcp);     // command
    wire.push_back(0x01);           // port hi
    wire.push_back(0xbb);           // port lo (443)
    wire.push_back(kAddrTypeIpv4);
    wire.push_back(10); wire.push_back(0); wire.push_back(0); wire.push_back(1);
    wire.push_back('p'); wire.push_back('a'); wire.push_back('y');  // payload after

    size_t consumed = 0;
    auto request = parse_request(wire.data(), wire.size(), consumed);
    assert(request.has_value());
    assert(request->user_id == uuid);
    assert(request->command == CommandTcp);
    assert(request->port == 443);
    assert(request->host == "10.0.0.1");
    assert(consumed == wire.size() - 3);

    // Domain address.
    std::vector<uint8_t> dom = {kVersion};
    dom.insert(dom.end(), uuid.begin(), uuid.end());
    dom.push_back(0);
    dom.push_back(CommandUdp);
    dom.push_back(0x00); dom.push_back(0x35);  // 53
    dom.push_back(kAddrTypeDomain);
    dom.push_back(11);
    const char* name = "example.com";
    dom.insert(dom.end(), name, name + 11);
    consumed = 0;
    request = parse_request(dom.data(), dom.size(), consumed);
    assert(request.has_value());
    assert(request->command == CommandUdp);
    assert(request->host == "example.com");
    assert(request->port == 53);

    // Addons with a non-zero protobuf block are skipped.
    std::vector<uint8_t> with_addons = {kVersion};
    with_addons.insert(with_addons.end(), uuid.begin(), uuid.end());
    with_addons.push_back(4);  // addons length
    with_addons.push_back(0x0a); with_addons.push_back(0x02);
    with_addons.push_back('x'); with_addons.push_back('y');
    with_addons.push_back(CommandTcp);
    with_addons.push_back(0x01); with_addons.push_back(0xbb);
    with_addons.push_back(kAddrTypeIpv4);
    with_addons.insert(with_addons.end(), {127, 0, 0, 1});
    consumed = 0;
    request = parse_request(with_addons.data(), with_addons.size(), consumed);
    assert(request.has_value() && request->host == "127.0.0.1");

    // IPv6 address.
    std::vector<uint8_t> v6 = {kVersion};
    v6.insert(v6.end(), uuid.begin(), uuid.end());
    v6.push_back(0);
    v6.push_back(CommandTcp);
    v6.push_back(0x1f); v6.push_back(0x90);
    v6.push_back(kAddrTypeIpv6);
    v6.push_back(0x20); v6.push_back(0x01); v6.push_back(0x0d); v6.push_back(0xb8);
    v6.insert(v6.end(), 11, 0);
    v6.push_back(0x01);
    consumed = 0;
    request = parse_request(v6.data(), v6.size(), consumed);
    assert(request.has_value());
    assert(request->host.rfind("2001:0db8", 0) == 0);
    assert(request->port == 8080);

    // Malformed: bad version, truncated header, port 0, unknown addr type.
    std::vector<uint8_t> bad_version = wire;
    bad_version[0] = 1;
    assert(!parse_request(bad_version.data(), bad_version.size(), consumed).has_value());
    std::vector<uint8_t> truncated(wire.begin(), wire.begin() + 18);
    assert(!parse_request(truncated.data(), truncated.size(), consumed).has_value());
    std::vector<uint8_t> zero_port = wire;
    zero_port[19] = 0; zero_port[20] = 0;
    assert(!parse_request(zero_port.data(), zero_port.size(), consumed).has_value());
    std::vector<uint8_t> bad_type = wire;
    bad_type[21] = 9;
    assert(!parse_request(bad_type.data(), bad_type.size(), consumed).has_value());

    // Response encoding: version 0 + empty addons.
    auto response = encode_response();
    assert(response.size() == 2 && response[0] == 0 && response[1] == 0);

    std::printf("vless encoding tests ok\n");
    return 0;
}
