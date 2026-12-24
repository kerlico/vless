// Vision protocol tests against Xray-core's proxy/proxy.go semantics:
// pad/unpad roundtrip, UUID-stripping first block, continue/end/direct
// commands, TLS 1.3 detection, complete-record checks, and VisionCodec
// byte-by-byte defragmentation + multi-chunk large TLS record handling.

#include "../vision.hpp"

#include <cassert>
#include <cstdio>
#include <cstring>
#include <string>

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

    // P1: Inner TLS 1.2 >8 KiB ApplicationData record MUST emit kCommandEnd on
    // its final chunk (not kCommandContinue forever!) without triggering direct splice.
    {
        VisionCodec writer(uuid);
        VisionCodec reader(uuid);
        std::vector<uint8_t> sh12 = {0x16, 0x03, 0x03, 0x00, 0x4a, 0x02};
        sh12.resize(79, 0);
        sh12[44] = 0xc0; sh12[45] = 0x2f;  // TLS 1.2 cipher, no 0x002b TLS 1.3 ext

        bool sw_w = false, sw_r = false;
        auto w0 = writer.seal_write(sh12.data(), sh12.size(), sw_w);
        assert(!sw_w && writer.writer_is_padding());
        reader.push_wire(w0.data(), w0.size(), sw_r);
        assert(!sw_r);
        std::vector<uint8_t> sink(sh12.size());
        assert(reader.pop_plain(sink.data(), sink.size()) == sh12.size());

        // 12 KiB inner TLS 1.2 ApplicationData record (> kMaxChunkContent = 8171)
        std::vector<uint8_t> big_tls12(5 + 12288, 0x5A);
        big_tls12[0] = 0x17; big_tls12[1] = 0x03; big_tls12[2] = 0x03;
        big_tls12[3] = 0x30; big_tls12[4] = 0x00;
        auto w1 = writer.seal_write(big_tls12.data(), big_tls12.size(), sw_w);
        assert(!sw_w);                   // TLS 1.2 uses kCommandEnd, NOT kCommandDirect!
        assert(!writer.writer_is_padding());
        reader.push_wire(w1.data(), w1.size(), sw_r);
        assert(!sw_r);
        assert(reader.unpad_finished());
        std::vector<uint8_t> rec12(big_tls12.size());
        assert(reader.pop_plain(rec12.data(), rec12.size()) == big_tls12.size());
        assert(rec12 == big_tls12);
    }

    // P1: Back-to-back 16 KiB inner TLS 1.3 ApplicationData records split across
    // non-aligned 16384B chunks MUST trigger kCommandDirect + direct_tail!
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
        reader.push_wire(w0.data(), w0.size(), sw_r);
        std::vector<uint8_t> sink(sh.size());
        assert(reader.pop_plain(sink.data(), sink.size()) == sh.size());

        // Two back-to-back 16406-byte records (5 + 16401 each = 32812 bytes total)
        std::vector<uint8_t> stream_app;
        stream_app.reserve(32812);
        for (int r = 0; r < 2; ++r) {
            uint16_t rlen = 16401;
            stream_app.insert(stream_app.end(),
                              {0x17, 0x03, 0x03, static_cast<uint8_t>(rlen >> 8),
                               static_cast<uint8_t>(rlen & 0xFF)});
            stream_app.insert(stream_app.end(), rlen, static_cast<uint8_t>(0x30 + r));
        }

        // Feed in 16384B + 16384B + 44B non-aligned chunks (simulating socket recv!).
        std::vector<uint8_t> direct_tail;
        auto w1 = writer.seal_write(stream_app.data(), 16384, sw_w, &direct_tail);
        assert(!sw_w && writer.writer_is_padding() && direct_tail.empty());

        auto w2 = writer.seal_write(stream_app.data() + 16384, 16384, sw_w, &direct_tail);
        assert(sw_w);                        // switched to kCommandDirect at Rec1 boundary!
        assert(!writer.writer_is_padding());
        assert(direct_tail.size() == 16362); // Rec2 bytes ready for raw TCP send!

        bool saw_direct = false;
        reader.push_wire(w1.data(), w1.size(), sw_r);
        assert(!sw_r);
        reader.push_wire(w2.data(), w2.size(), sw_r);
        saw_direct = sw_r;
        assert(saw_direct);
        assert(reader.unpad_finished());

        std::vector<uint8_t> recovered;
        uint8_t tmp[4096];
        while (reader.has_plain()) {
            size_t n = reader.pop_plain(tmp, sizeof(tmp));
            recovered.insert(recovered.end(), tmp, tmp + n);
        }
        // Append raw direct_tail + final 44B chunk (sent directly over raw TCP).
        recovered.insert(recovered.end(), direct_tail.begin(), direct_tail.end());
        recovered.insert(recovered.end(), stream_app.begin() + 32768, stream_app.end());
        assert(recovered == stream_app);
    }

    // P1: Fragmented ServerHello split across two chunks (including splitting
    // the 6-byte supported_versions marker and splitting the 5-byte TLS header).
    {
        std::vector<uint8_t> sh = {0x16, 0x03, 0x03, 0x00, 0x4a, 0x02};
        sh.resize(79, 0);
        sh[44] = 0x13; sh[45] = 0x02;
        const uint8_t marker[] = {0x00, 0x2b, 0x00, 0x02, 0x03, 0x04};
        std::memcpy(sh.data() + 60, marker, sizeof(marker));

        // Split right in the middle of the 6-byte marker (offset 63).
        TrafficState st_split(uuid);
        filter_tls(sh.data(), 63, st_split);
        assert(st_split.is_tls12_or_above && !st_split.enable_xtls);
        filter_tls(sh.data() + 63, sh.size() - 63, st_split);
        assert(st_split.enable_xtls && st_split.cipher == 0x1302 &&
               st_split.packets_to_filter == 0);

        // Split inside the 5-byte TLS record header (3B + rest).
        TrafficState st_hdr_split(uuid);
        filter_tls(sh.data(), 3, st_hdr_split);
        filter_tls(sh.data() + 3, sh.size() - 3, st_hdr_split);
        assert(st_hdr_split.is_tls && st_hdr_split.is_tls12_or_above &&
               st_hdr_split.enable_xtls && st_hdr_split.cipher == 0x1302);

        // Split TLS 1.2 ServerHello (no 0x0304 marker).
        std::vector<uint8_t> sh12 = {0x16, 0x03, 0x03, 0x00, 0x4a, 0x02};
        sh12.resize(79, 0);
        TrafficState st12_split(uuid);
        filter_tls(sh12.data(), 40, st12_split);
        filter_tls(sh12.data() + 40, sh12.size() - 40, st12_split);
        assert(st12_split.is_tls12_or_above && !st12_split.enable_xtls &&
               st12_split.packets_to_filter == 0);
    }

    // Single-call 128 KiB plain non-TLS bulk write (`普通明文`) via zero-alloc
    // `seal_write_into` with 2-byte VLESS response prefix:
    // MUST filter per 8171B chunk (matching Xray ReshapeMultiBuffer + XtlsFilterTls)
    // and emit `kCommandEnd` on chunk 8 within that single call instead of staying
    // stuck in Vision padding across 8 full 128 KiB writes!
    {
        VisionCodec writer(uuid);
        VisionCodec reader(uuid);

        std::vector<uint8_t> plain_bulk(128 * 1024);
        for (size_t i = 0; i < plain_bulk.size(); ++i) {
            plain_bulk[i] = static_cast<uint8_t>((i * 59 + 23) & 0xFF);
        }
        const uint8_t vless_resp[2] = {0x00, 0x00};
        kerlico::AlignedRawBuf scratch;
        size_t framed_len = 0;
        const uint8_t* tail_ptr = nullptr;
        size_t tail_len = 0;
        bool sw_write = false;
        writer.seal_write_into(plain_bulk.data(), plain_bulk.size(), scratch,
                               framed_len, tail_ptr, tail_len, sw_write,
                               vless_resp, 2);
        assert(!sw_write);
        assert(!writer.writer_is_padding());  // transitioned to kCommandEnd on chunk 8!
        assert(tail_ptr == nullptr && tail_len == 0);
        assert(framed_len > 2 + plain_bulk.size());
        assert(scratch.data()[0] == 0x00 && scratch.data()[1] == 0x00);

        // Feed past the 2B VLESS response prefix in fragmented TLS-record slices.
        bool sw_read = false;
        size_t pos = 2;
        while (pos < framed_len) {
            size_t step = std::min<size_t>(4099, framed_len - pos);
            reader.push_wire(scratch.data() + pos, step, sw_read);
            assert(!sw_read);
            pos += step;
        }
        assert(reader.unpad_finished());

        std::vector<uint8_t> recovered;
        recovered.reserve(plain_bulk.size());
        uint8_t out_buf[8192];
        while (reader.has_plain()) {
            size_t n = reader.pop_plain(out_buf, sizeof(out_buf));
            recovered.insert(recovered.end(), out_buf, out_buf + n);
        }
        assert(recovered == plain_bulk);
        writer.release_buffers();
        reader.release_buffers();
    }

    std::printf("vision protocol tests ok\n");
    return 0;
}
