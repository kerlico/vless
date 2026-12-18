// Vision protocol tests against Xray-core's proxy/proxy.go semantics:
// pad/unpad roundtrip, UUID-stripping first block, continue/end/direct
// commands, TLS 1.3 detection, and complete-record checks.

#include "../vision.hpp"

#include <cassert>
#include <cstdio>
#include <cstring>

using namespace kerlico::vless::vision;

int main() {
    std::array<uint8_t, 16> uuid{};
    for (size_t i = 0; i < 16; ++i) uuid[i] = uint8_t(i + 1);
    TrafficState state(uuid);

    // Pad one block with UUID + content; unpad it back.
    DirectionState up{};
    bool uuid_pending = true;
    const char* payload = "hello vision";
    auto block = pad(kCommandContinue, reinterpret_cast<const uint8_t*>(payload),
                     std::strlen(payload), true, uuid, true);
    assert(block.size() >= 21 + std::strlen(payload));
    assert(std::memcmp(block.data(), uuid.data(), 16) == 0);
    assert(block[16] == kCommandContinue);

    std::vector<uint8_t> out;
    uint8_t cmd = unpad(block.data(), block.size(), up, uuid, uuid_pending, out);
    assert(out.size() == std::strlen(payload));
    assert(std::memcmp(out.data(), payload, std::strlen(payload)) == 0);
    assert(cmd == kCommandContinue);
    // A continue block leaves the parser mid-stream for the next header.
    assert(up.remaining_command == 5);

    // A second block without UUID, ending the padding phase.
    const char* second = "raw follows";
    auto block2 = pad(kCommandEnd, reinterpret_cast<const uint8_t*>(second),
                      std::strlen(second), false, uuid, false);
    out.clear();
    cmd = unpad(block2.data(), block2.size(), up, uuid, uuid_pending, out);
    assert(cmd == kCommandEnd);
    assert(out.size() == std::strlen(second));
    assert(std::memcmp(out.data(), second, std::strlen(second)) == 0);
    assert(up.remaining_content == -1);

    // After end, subsequent bytes are raw.
    const char* raw = "RAWRAWRAW";
    out.clear();
    cmd = unpad(reinterpret_cast<const uint8_t*>(raw), std::strlen(raw), up, uuid,
                uuid_pending, out);
    assert(out.size() == std::strlen(raw));
    assert(std::memcmp(out.data(), raw, std::strlen(raw)) == 0);

    // Direct command marks the reader for direct copy.
    DirectionState down{};
    bool down_uuid_pending = true;
    auto block3 = pad(kCommandDirect, nullptr, 0, true, uuid, true);
    out.clear();
    cmd = unpad(block3.data(), block3.size(), down, uuid, down_uuid_pending, out);
    assert(cmd == kCommandDirect);
    assert(out.empty());

    // Unrelated data before any padding block passes through untouched.
    DirectionState fresh{};
    bool fresh_uuid = true;
    out.clear();
    cmd = unpad(reinterpret_cast<const uint8_t*>(raw), std::strlen(raw), fresh,
                uuid, fresh_uuid, out);
    assert(out.size() == std::strlen(raw));

    // TLS 1.3 detection via a synthetic ServerHello containing the marker.
    std::vector<uint8_t> server_hello = {0x16, 0x03, 0x03, 0x00, 0x50, 0x02};
    server_hello.insert(server_hello.end(), 40, 0);
    server_hello.insert(server_hello.end(), {0x00, 0x2b, 0x00, 0x02, 0x03, 0x04});
    filter_tls(server_hello.data(), server_hello.size(), state);
    assert(state.is_tls);
    assert(state.is_tls12_or_above);
    assert(state.enable_xtls);
    assert(state.packets_to_filter == 0);

    // TLS 1.2-only hello: no marker, no xtls.
    TrafficState st2(uuid);
    std::vector<uint8_t> hello12 = {0x16, 0x03, 0x03, 0x00, 0x10, 0x02};
    hello12.insert(hello12.end(), 20, 0);
    filter_tls(hello12.data(), hello12.size(), st2);
    assert(st2.is_tls12_or_above && !st2.enable_xtls);

    // Complete application-data record sequence.
    const uint8_t good[] = {0x17, 0x03, 0x03, 0x00, 0x05, 'a', 'b', 'c', 'd', 'e',
                            0x17, 0x03, 0x03, 0x00, 0x01, 'z'};
    assert(is_complete_record(good, sizeof good));
    const uint8_t short_rec[] = {0x17, 0x03, 0x03, 0x00, 0x09, 'a', 'b', 'c', 'd', 'e'};
    assert(!is_complete_record(short_rec, sizeof short_rec));
    const uint8_t wrong_type[] = {0x16, 0x03, 0x03, 0x00, 0x05, 'a', 'b', 'c', 'd', 'e'};
    assert(!is_complete_record(wrong_type, sizeof wrong_type));

    std::printf("vision protocol tests ok\n");
    return 0;
}
