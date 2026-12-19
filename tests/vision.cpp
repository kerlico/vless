// Vision protocol tests against Xray-core's proxy/proxy.go semantics:
// pad/unpad roundtrip, UUID-stripping first block, continue/end/direct
// commands, TLS 1.3 detection, complete-record checks, and VisionCodec
// byte-by-byte defragmentation + multi-chunk large TLS record handling.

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

    // VisionCodec: byte-by-byte defragmentation across record boundaries & non-TLS END
    // (must NOT trigger outer direct splice!).
    {
        VisionCodec writer(uuid);
        VisionCodec reader(uuid);
        bool sw_write = false;
        bool sw_read = false;
        for (int i = 0; i < 8; ++i) {
            std::string msg = "http-chunk-" + std::to_string(i);
            auto wire = writer.seal_write(reinterpret_cast<const uint8_t*>(msg.data()),
                                          msg.size(), sw_write);
            assert(!sw_write);  // non-TLS uses kCommandEnd, never kCommandDirect!
            for (uint8_t b : wire) {
                bool s = false;
                reader.push_wire(&b, 1, s);
                sw_read = sw_read || s;
            }
            assert(!sw_read);
            std::vector<uint8_t> got(msg.size());
            assert(reader.pop_plain(got.data(), got.size()) == msg.size());
            assert(std::memcmp(got.data(), msg.data(), msg.size()) == 0);
        }
        assert(reader.unpad_finished());
    }

    // VisionCodec: large 16389-byte inner TLS 1.3 ApplicationData record splits
    // into multiple blocks with kCommandContinue and switches to kCommandDirect
    // ONLY on the final block!
    {
        VisionCodec writer(uuid);
        VisionCodec reader(uuid);
        std::vector<uint8_t> sh = {0x16, 0x03, 0x03, 0x00, 0x4a, 0x02};
        sh.resize(79, 0);
        sh[44] = 0x13; sh[45] = 0x01;
        const uint8_t marker[] = {0x00, 0x2b, 0x00, 0x02, 0x03, 0x04};
        std::memcpy(sh.data() + 60, marker, sizeof(marker));

        bool sw_w = false, sw_r = false;
        auto w0 = writer.seal_write(sh.data(), sh.size(), sw_w);
        assert(!sw_w);
        reader.push_wire(w0.data(), w0.size(), sw_r);
        assert(!sw_r);
        std::vector<uint8_t> sink(sh.size());
        assert(reader.pop_plain(sink.data(), sink.size()) == sh.size());

        std::vector<uint8_t> big_app(5 + 16384, 0x42);
        big_app[0] = 0x17; big_app[1] = 0x03; big_app[2] = 0x03;
        big_app[3] = 0x40; big_app[4] = 0x00;
        auto w1 = writer.seal_write(big_app.data(), big_app.size(), sw_w);
        assert(sw_w);

        // Feed in 37-byte fragments to test multi-record defragmentation.
        bool saw_direct = false;
        for (size_t pos = 0; pos < w1.size(); pos += 37) {
            size_t chunk = std::min<size_t>(37, w1.size() - pos);
            bool s = false;
            reader.push_wire(w1.data() + pos, chunk, s);
            if (pos + chunk < w1.size()) assert(!s);
            saw_direct = saw_direct || s;
        }
        assert(saw_direct);
        std::vector<uint8_t> recovered(big_app.size());
        assert(reader.pop_plain(recovered.data(), recovered.size()) == big_app.size());
        assert(recovered == big_app);
    }

    std::printf("vision protocol tests ok\n");
    return 0;
}
