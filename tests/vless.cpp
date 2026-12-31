// Check VLESS wire encoding and mux writer shutdown.

#include "vless.hpp"
#include "mux_writer.hpp"
#include "pending_bytes.hpp"

#include <atomic>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <memory>
#include <vector>

using namespace kerlico::vless;

static void test_landing_datagram_reads() {
    kerlico::vless_detail::ContiguousByteBuffer pending;
    const uint8_t input[] = {0, 0, 0, 3, 4, 5, 6, 0, 1, 7};
    uint8_t out[2]{};
    for (size_t split = 0; split < 7; ++split) {
        pending.append(input, split);
        assert(pending.pop_datagram(out, sizeof(out)) == 0);
        pending.append(input + split, sizeof(input) - split);
        assert(pending.pop_datagram(out, sizeof(out)) == 2);
        assert(out[0] == 4 && out[1] == 5);
        // Truncating one datagram cannot consume the next length prefix.
        assert(pending.pop_datagram(out, sizeof(out)) == 1 && out[0] == 7);
        assert(pending.empty());
    }

    pending.append(input, sizeof(input));
    assert(pending.pop(out, sizeof(out)) == 2);
    pending.replace({0, 1, 8});
    assert(pending.pop_datagram(out, sizeof(out)) == 1 && out[0] == 8);
    assert(pending.empty());
}

static void test_mux_writer_lifetime() {
    struct Sink final : kerlico::InboundStream {
        size_t read(uint8_t*, size_t) override { return 0; }
        size_t write(const uint8_t* data, size_t length) override {
            bytes.insert(bytes.end(), data, data + length);
            return length;
        }
        void abort() override { aborted = true; }

        std::vector<uint8_t> bytes;
        bool aborted = false;
    };

    auto sink = std::make_shared<Sink>();
    std::atomic<bool> stopping{false};
    std::shared_ptr<kerlico::vless_detail::MuxCarrierTx> queue;
    const uint8_t header[] = {1, 2};
    const uint8_t length[] = {0, 1};
    const uint8_t payload[] = {3};
    {
        kerlico::vless_detail::MuxWriter writer(sink, stopping);
        queue = writer.queue();
        assert(queue);
        assert(queue->enqueue(header, 2, length, payload, 1, false));
        assert(queue->enqueue(header, 2, nullptr, nullptr, 0, false));
    }
    // A late callback can hold the queue after the writer has drained it.
    assert(!queue->enqueue(header, 2, nullptr, nullptr, 0, false));
    assert(!sink->aborted);
    const std::vector<uint8_t> expected{1, 2, 0, 1, 3, 1, 2};
    assert(sink->bytes == expected);

    {
        kerlico::vless_detail::MuxWriter writer(sink, stopping);
        assert(writer.queue());
        stopping.store(true);
    }
    assert(sink->aborted);
}

int main() {
    test_landing_datagram_reads();
    test_mux_writer_lifetime();
    // UUID parsing: dashed, plain, Xray custom string UUIDv5, and invalid forms.
    auto dashed = parse_uuid("b831381d-6324-4d53-ad4f-8cda48b30811");
    assert(dashed.has_value());
    auto plain = parse_uuid("b831381d63244d53ad4f8cda48b30811");
    assert(plain.has_value() && *plain == *dashed);
    assert(!parse_uuid("b831381d-6324-4d53-ad4f-8cda48b3081x").has_value());
    assert(!parse_uuid("").has_value());
    assert(!parse_uuid(std::string(31, 'a')).has_value());

    // Official Xray UUIDv5 custom string test vector:
    // "我爱🍉老师1314" -> 5783a3e7-e373-51cd-8642-c83782b807c5
    auto custom = parse_uuid("我爱🍉老师1314");
    auto expected_custom = parse_uuid("5783a3e7-e373-51cd-8642-c83782b807c5");
    assert(custom.has_value() && expected_custom.has_value());
    assert(*custom == *expected_custom);

    // Auth key masks out bytes 6 and 7 while keeping remaining bytes.
    auto masked = auth_uuid_key(*custom);
    assert(masked[6] == 0 && masked[7] == 0);
    assert(masked[0] == (*custom)[0] && masked[15] == (*custom)[15]);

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
    assert(request->flow.empty());
    assert(consumed == wire.size() - 3);

    // Domain address with UDP command.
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

    // Addons protobuf block extracts field 1 (flow).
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
    assert(request.has_value() && request->host == "127.0.0.1" && request->flow == "xy");

    // encode_request -> parse_request roundtrip with Vision flow and domain/IPv6.
    Request to_encode;
    to_encode.user_id = *custom;
    to_encode.command = CommandTcp;
    to_encode.host = "www.microsoft.com";
    to_encode.port = 443;
    to_encode.flow = "xtls-rprx-vision";
    auto encoded = encode_request(to_encode);
    assert(encoded.has_value());
    consumed = 0;
    auto decoded = parse_request(encoded->data(), encoded->size(), consumed);
    assert(decoded.has_value());
    assert(consumed == encoded->size());
    assert(decoded->user_id == to_encode.user_id);
    assert(decoded->flow == "xtls-rprx-vision");
    assert(decoded->host == "www.microsoft.com");
    assert(decoded->port == 443);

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
    Request partial;
    assert(try_parse_request(truncated.data(), truncated.size(), partial, consumed) ==
           ParseStatus::NeedMore);
    std::vector<uint8_t> zero_port = wire;
    zero_port[19] = 0; zero_port[20] = 0;
    assert(!parse_request(zero_port.data(), zero_port.size(), consumed).has_value());
    std::vector<uint8_t> bad_type = wire;
    bad_type[21] = 9;
    assert(!parse_request(bad_type.data(), bad_type.size(), consumed).has_value());

    // Response encoding & streaming decode.
    auto response = encode_response();
    assert(response.size() == 2 && response[0] == 0 && response[1] == 0);
    size_t resp_used = 0;
    assert(try_parse_response(response.data(), 1, resp_used) == ParseStatus::NeedMore);
    assert(try_parse_response(response.data(), 2, resp_used) == ParseStatus::Ok &&
           resp_used == 2);

    // CommandMux (XUDP) request + MuxFrame NEW/KEEP roundtrip.
    Request mux_req;
    mux_req.user_id = *dashed;
    mux_req.command = CommandMux;
    mux_req.flow = "xtls-rprx-vision";
    auto mux_wire = encode_request(mux_req);
    assert(mux_wire.has_value());
    consumed = 0;
    auto mux_dec = parse_request(mux_wire->data(), mux_wire->size(), consumed);
    assert(mux_dec.has_value() && mux_dec->command == CommandMux &&
           mux_dec->flow == "xtls-rprx-vision" && consumed == mux_wire->size());

    MuxFrame mf;
    mf.id = 0;
    mf.status = kMuxStatusNew;
    mf.option = kMuxOptionData;
    mf.network = kMuxNetUdp;
    mf.port = 59181;
    mf.host = "100.96.0.13";
    mf.has_target = true;
    mf.payload = {'x', 'u', 'd', 'p'};
    auto mf_wire = encode_mux_frame(mf);
    assert(mf_wire.has_value());
    MuxFrame mf_out;
    size_t mf_used = 0;
    assert(try_decode_mux_frame(mf_wire->data(), mf_wire->size(), mf_out, mf_used) ==
           ParseStatus::Ok);
    assert(mf_used == mf_wire->size() && mf_out.id == 0 && mf_out.status == kMuxStatusNew &&
           mf_out.network == kMuxNetUdp && mf_out.host == "100.96.0.13" &&
           mf_out.port == 59181 && mf_out.payload == mf.payload &&
           !mf_out.has_global_id);

    // P1: XUDP 8-byte GlobalID encode/decode roundtrip.
    MuxFrame xudp_gid = mf;
    xudp_gid.has_global_id = true;
    xudp_gid.global_id = {0xde, 0xad, 0xbe, 0xef, 0x01, 0x23, 0x45, 0x67};
    auto gid_wire = encode_mux_frame(xudp_gid);
    assert(gid_wire.has_value());
    MuxFrame gid_out;
    size_t gid_used = 0;
    assert(try_decode_mux_frame(gid_wire->data(), gid_wire->size(), gid_out, gid_used) ==
           ParseStatus::Ok);
    assert(gid_used == gid_wire->size() && gid_out.has_global_id &&
           gid_out.global_id == xudp_gid.global_id && gid_out.payload == xudp_gid.payload);

    // P1: Mux TCP write > 65535B chunked into multiple <= 65535B frames.
    std::vector<uint8_t> big_tcp(150000);
    for (size_t i = 0; i < big_tcp.size(); ++i) {
        big_tcp[i] = static_cast<uint8_t>((i * 29 + 7) & 0xFF);
    }
    auto chunked = encode_mux_tcp_chunks(7, big_tcp.data(), big_tcp.size());
    assert(chunked.has_value());
    std::vector<uint8_t> reassembled;
    size_t pos = 0;
    size_t frame_count = 0;
    while (pos < chunked->size()) {
        MuxFrame f;
        size_t u = 0;
        assert(try_decode_mux_frame(chunked->data() + pos, chunked->size() - pos, f, u) ==
               ParseStatus::Ok);
        assert(f.id == 7 && f.status == kMuxStatusKeep && f.option == kMuxOptionData);
        assert(f.payload.size() <= kMaxMuxFramePayload);
        reassembled.insert(reassembled.end(), f.payload.begin(), f.payload.end());
        pos += u;
        ++frame_count;
    }
    assert(frame_count == 3);
    assert(reassembled == big_tcp);

    // Zero-copy try_decode_mux_frame_view + preencode_mux_*_header parity.
    {
        MuxFrameView v;
        size_t vu = 0;
        assert(try_decode_mux_frame_view(gid_wire->data(), gid_wire->size() - 1, v, vu) ==
               ParseStatus::NeedMore);
        assert(try_decode_mux_frame_view(gid_wire->data(), gid_wire->size(), v, vu) ==
               ParseStatus::Ok);
        assert(vu == gid_wire->size() && v.id == 0 && v.status == kMuxStatusNew &&
               v.network == kMuxNetUdp && v.has_target && v.port == 59181 &&
               v.addr_type == kAddrTypeIpv4 && v.addr_len == 4 &&
               v.has_global_id && v.global_id == xudp_gid.global_id &&
               v.payload_len == 4 && std::memcmp(v.payload_ptr, "xudp", 4) == 0);
        std::string fmt_host;
        assert(format_mux_addr(v.addr_type, v.addr_ptr, v.addr_len, fmt_host));
        assert(fmt_host == "100.96.0.13");

        // Preencoded UDP reply header + 2B len + payload matches encode_mux_frame byte-for-byte.
        uint8_t pre_hdr[280];
        size_t pre_len = preencode_mux_udp_reply_header(
            42, 5353, "example.com", pre_hdr, sizeof(pre_hdr));
        assert(pre_len > 0);
        std::vector<uint8_t> fast_wire(pre_hdr, pre_hdr + pre_len);
        const char* body = "dns-reply";
        const size_t body_len = std::strlen(body);
        fast_wire.push_back(static_cast<uint8_t>(body_len >> 8));
        fast_wire.push_back(static_cast<uint8_t>(body_len & 0xFF));
        fast_wire.insert(fast_wire.end(), body, body + body_len);

        MuxFrame expected_reply;
        expected_reply.id = 42;
        expected_reply.status = kMuxStatusKeep;
        expected_reply.option = kMuxOptionData;
        expected_reply.network = kMuxNetUdp;
        expected_reply.has_target = true;
        expected_reply.port = 5353;
        expected_reply.host = "example.com";
        expected_reply.payload.assign(body, body + body_len);
        auto ref_wire = encode_mux_frame(expected_reply);
        assert(ref_wire.has_value() && fast_wire == *ref_wire);

        // Preencoded TCP keep header + 2B len + payload matches encode_mux_frame byte-for-byte.
        uint8_t tcp_hdr[6];
        preencode_mux_tcp_keep_header(7, tcp_hdr);
        std::vector<uint8_t> tcp_fast(tcp_hdr, tcp_hdr + 6);
        tcp_fast.push_back(0x00);
        tcp_fast.push_back(0x03);
        tcp_fast.push_back('a'); tcp_fast.push_back('b'); tcp_fast.push_back('c');
        MuxFrame tcp_ref;
        tcp_ref.id = 7;
        tcp_ref.status = kMuxStatusKeep;
        tcp_ref.option = kMuxOptionData;
        tcp_ref.payload = {'a', 'b', 'c'};
        auto tcp_ref_wire = encode_mux_frame(tcp_ref);
        assert(tcp_ref_wire.has_value() && tcp_fast == *tcp_ref_wire);
    }

    std::printf("vless encoding and mux writer tests ok\n");
    return 0;
}
