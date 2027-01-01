// REALITY auth core tests: RFC 8446 ClientHello parsing (both X25519MLKEM768
// hybrid 0x11ec and classical 0x001d shares), X25519+HKDF derivation,
// AES-256-GCM sealed session_id roundtrip, shortId padding, and REALITY
// X.509 Ed25519 HMAC-SHA512 certificate generation/verification.

#include "reality.hpp"
#include "reality_engine.hpp"
#include "tls13.hpp"

#include <openssl/curve25519.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <set>
#include <sys/random.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

using namespace kerlico::vless::reality;

namespace {

std::vector<uint8_t> build_classical_client_hello(
    const std::array<uint8_t, 32>& random,
    const std::vector<uint8_t>& session_id,
    const std::string& server_name,
    const std::array<uint8_t, 32>& x25519_pub,
    bool include_tls13_ver = true,
    bool tls12_only_ver = false,
    bool duplicate_x25519_group = false) {
    // Handshake body: legacy_version(0x0303), random(32), session_id, suites,
    // compression, extensions.
    std::vector<uint8_t> body = {0x03, 0x03};
    body.insert(body.end(), random.begin(), random.end());
    body.push_back(uint8_t(session_id.size()));
    body.insert(body.end(), session_id.begin(), session_id.end());
    body.push_back(0); body.push_back(2);
    body.push_back(0x13); body.push_back(0x01);
    body.push_back(1);
    body.push_back(0);

    std::vector<uint8_t> extensions;
    auto add_ext = [&](uint16_t type, const std::vector<uint8_t>& data) {
        extensions.push_back(uint8_t(type >> 8));
        extensions.push_back(uint8_t(type));
        extensions.push_back(uint8_t(data.size() >> 8));
        extensions.push_back(uint8_t(data.size()));
        extensions.insert(extensions.end(), data.begin(), data.end());
    };
    std::vector<uint8_t> sni = {0, uint8_t(server_name.size() + 3), 0,
                                uint8_t(server_name.size() >> 8),
                                uint8_t(server_name.size())};
    sni.insert(sni.end(), server_name.begin(), server_name.end());
    add_ext(0, sni);

    std::vector<uint8_t> entry = {0x00, 0x1d, 0x00, 0x20};
    entry.insert(entry.end(), x25519_pub.begin(), x25519_pub.end());
    if (duplicate_x25519_group) {
        entry.insert(entry.end(), {0x00, 0x1d, 0x00, 0x20});
        entry.insert(entry.end(), x25519_pub.begin(), x25519_pub.end());
    }
    std::vector<uint8_t> shares = {uint8_t(entry.size() >> 8), uint8_t(entry.size())};
    shares.insert(shares.end(), entry.begin(), entry.end());
    add_ext(51, shares);

    if (include_tls13_ver) {
        add_ext(0x002b, {0x02, 0x03, 0x04});
    } else if (tls12_only_ver) {
        add_ext(0x002b, {0x02, 0x03, 0x03});
    }

    body.push_back(uint8_t(extensions.size() >> 8));
    body.push_back(uint8_t(extensions.size()));
    body.insert(body.end(), extensions.begin(), extensions.end());

    std::vector<uint8_t> message = {0x01, uint8_t(body.size() >> 16),
                                    uint8_t(body.size() >> 8), uint8_t(body.size())};
    message.insert(message.end(), body.begin(), body.end());

    std::vector<uint8_t> record = {0x16, 0x03, 0x01,
                                   uint8_t(message.size() >> 8),
                                   uint8_t(message.size())};
    record.insert(record.end(), message.begin(), message.end());
    return record;
}

bool read_exact_fd(int fd, uint8_t* dst, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = ::recv(fd, dst + got, n - got, 0);
        if (r <= 0) return false;
        got += static_cast<size_t>(r);
    }
    return true;
}

bool write_all_fd_test(int fd, const uint8_t* src, size_t n) {
    size_t sent = 0;
    while (sent < n) {
        ssize_t w = ::send(fd, src + sent, n - sent, 0);
        if (w <= 0) return false;
        sent += static_cast<size_t>(w);
    }
    return true;
}

std::vector<uint8_t> build_mock_dest_flight(const std::vector<uint8_t>& sid) {
    std::array<uint8_t, 32> dummy_pub{};
    dummy_pub[0] = 0x55;
    std::vector<uint8_t> exts = {
        0x00, 0x2b, 0x00, 0x02, 0x03, 0x04,        // supported_versions: TLS 1.3
        0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20,  // key_share: X25519 (32B)
    };
    exts.insert(exts.end(), dummy_pub.begin(), dummy_pub.end());

    std::vector<uint8_t> sh_body = {0x03, 0x03};
    sh_body.insert(sh_body.end(), 32, 0x11);  // random
    sh_body.push_back(static_cast<uint8_t>(sid.size()));
    sh_body.insert(sh_body.end(), sid.begin(), sid.end());
    sh_body.insert(sh_body.end(), {0x13, 0x01, 0x00});  // AES_128_GCM_SHA256 + null comp
    sh_body.push_back(static_cast<uint8_t>(exts.size() >> 8));
    sh_body.push_back(static_cast<uint8_t>(exts.size()));
    sh_body.insert(sh_body.end(), exts.begin(), exts.end());

    std::vector<uint8_t> sh_msg = {
        0x02,
        static_cast<uint8_t>((sh_body.size() >> 16) & 0xFF),
        static_cast<uint8_t>((sh_body.size() >> 8) & 0xFF),
        static_cast<uint8_t>(sh_body.size() & 0xFF),
    };
    sh_msg.insert(sh_msg.end(), sh_body.begin(), sh_body.end());

    std::vector<uint8_t> flight;
    flight.insert(flight.end(),
                  {0x16, 0x03, 0x03, static_cast<uint8_t>(sh_msg.size() >> 8),
                   static_cast<uint8_t>(sh_msg.size())});
    flight.insert(flight.end(), sh_msg.begin(), sh_msg.end());
    // CCS
    flight.insert(flight.end(), {0x14, 0x03, 0x03, 0x00, 0x01, 0x01});
    // Coalesced encrypted handshake record (>512B so SessionEngine detects shape immediately)
    flight.insert(flight.end(), {0x17, 0x03, 0x03, 0x02, 0x58});
    flight.insert(flight.end(), 600, 0xAA);
    return flight;
}

void verify_bad_finished_alert(const std::array<uint8_t, 32>& server_priv,
                               const std::array<uint8_t, 32>& server_pub,
                               const std::array<uint8_t, 8>& short_id,
                               uint32_t now, bool corrupt_aead) {
    auto offer = build_client_offer(server_pub, short_id, "www.example.com", {"h2"}, now);
    assert(offer.has_value());
    auto parsed = parse_client_hello(offer->record.data(), offer->record.size());
    assert(parsed.has_value());

    int cli_sp[2], dst_sp[2];
    assert(::socketpair(AF_UNIX, SOCK_STREAM, 0, cli_sp) == 0);
    assert(::socketpair(AF_UNIX, SOCK_STREAM, 0, dst_sp) == 0);

    auto dest_flight = build_mock_dest_flight(parsed->session_id);
    assert(write_all_fd_test(dst_sp[1], dest_flight.data(), dest_flight.size()));

    HandshakeOutcome outcome = HandshakeOutcome::Ok;
    std::thread srv([&]() {
        SessionEngine eng(server_priv, *parsed, offer->auth_key);
        eng.set_alpn({"h2"}, false);
        // A split CCS after a consumed prefix. Exercise both a short tail
        // that still fits a record and a tail that requires compaction.
        // 17 KiB of room still fits one maximal record (5 + 16640 B) after
        // the seeded byte, so the first case keeps a non-empty consumed
        // prefix in the 32 KiB initial buffer.
        const size_t capacity = eng.client_wire_buf().capacity();
        assert(capacity > 17 * 1024);
        eng.client_wire_head() = eng.client_wire_tail() =
            capacity - (corrupt_aead ? 17 * 1024 : 1);
        const uint8_t ccs_type = 0x14;
        eng.seed_client_wire(&ccs_type, 1);
        std::vector<uint8_t> cap;
        outcome = eng.run_ex(cli_sp[0], dst_sp[0], cap);
        assert(eng.client_wire_buf().capacity() == capacity);
        ::shutdown(cli_sp[0], SHUT_RDWR);
    });

    // Read server flight: ServerHello + CCS + 1 coalesced encrypted handshake record.
    uint8_t hdr[5];
    assert(read_exact_fd(cli_sp[1], hdr, 5) && hdr[0] == 0x16);
    size_t sh_len = (size_t(hdr[3]) << 8) | hdr[4];
    std::vector<uint8_t> sh(sh_len);
    assert(read_exact_fd(cli_sp[1], sh.data(), sh_len));

    // Extract rewritten server X25519 share (last 32 bytes of our mock ServerHello).
    assert(sh.size() >= 32);
    std::array<uint8_t, 32> srv_eph_pub{};
    std::memcpy(srv_eph_pub.data(), sh.data() + sh.size() - 32, 32);

    // Read CCS
    uint8_t ccs[6];
    assert(read_exact_fd(cli_sp[1], ccs, 6) && ccs[0] == 0x14);

    // Read coalesced encrypted handshake record
    assert(read_exact_fd(cli_sp[1], hdr, 5) && hdr[0] == 0x17);
    size_t enc_len = (size_t(hdr[3]) << 8) | hdr[4];
    std::vector<uint8_t> enc_rec(5 + enc_len);
    std::memcpy(enc_rec.data(), hdr, 5);
    assert(read_exact_fd(cli_sp[1], enc_rec.data() + 5, enc_len));

    // Derive server & client handshake traffic secrets.
    auto tls_ss = x25519_shared(offer->x25519_private, srv_eph_pub);
    assert(tls_ss.has_value());
    kerlico::vless::tls13::Transcript tr(kerlico::vless::tls13::Hash::Sha256);
    tr.update(offer->handshake.data(), offer->handshake.size());
    tr.update(sh.data(), sh.size());
    auto th_sh = tr.sum();
    auto ks = kerlico::vless::tls13::KeySchedule::build(
        kerlico::vless::tls13::Hash::Sha256, tls_ss->data(), tls_ss->size(), th_sh, th_sh);

    // Open server handshake record (seq 0) so `srv_hs_reader` advances to seq 1.
    kerlico::vless::tls13::RecordCipher srv_hs_reader(
        kerlico::vless::tls13::CipherSuite::Aes128GcmSha256, ks.server_handshake_traffic);
    uint8_t hs_ctype = 0;
    auto hs_plain = srv_hs_reader.open(enc_rec.data(), enc_rec.size(), hs_ctype);
    assert(hs_plain.has_value() && hs_ctype == 0x16);

    // Complete the split CCS before sending the bad client Finished.
    const uint8_t ccs_tail[] = {0x03, 0x03, 0x00, 0x01, 0x01};
    assert(write_all_fd_test(cli_sp[1], ccs_tail, sizeof(ccs_tail)));
    if (corrupt_aead) {
        std::vector<uint8_t> bad_rec(5 + 36 + 1 + 16, 0xCC);
        bad_rec[0] = 0x17;
        bad_rec[1] = 0x03;
        bad_rec[2] = 0x03;
        bad_rec[3] = 0x00;
        bad_rec[4] = 53;
        assert(write_all_fd_test(cli_sp[1], bad_rec.data(), bad_rec.size()));
    } else {
        kerlico::vless::tls13::RecordCipher cli_hs_writer(
            kerlico::vless::tls13::CipherSuite::Aes128GcmSha256, ks.client_handshake_traffic);
        std::vector<uint8_t> bad_fin(36, 0xEE);
        bad_fin[0] = 0x14;
        bad_fin[1] = 0x00;
        bad_fin[2] = 0x00;
        bad_fin[3] = 0x20;
        auto sealed_bad_fin = cli_hs_writer.seal(0x16, bad_fin.data(), bad_fin.size());
        assert(sealed_bad_fin.has_value());
        assert(write_all_fd_test(cli_sp[1], sealed_bad_fin->data(), sealed_bad_fin->size()));
    }

    // Server MUST emit a 24-byte encrypted TLS 1.3 Fatal Alert before closing.
    uint8_t alert_wire[24];
    assert(read_exact_fd(cli_sp[1], alert_wire, sizeof(alert_wire)));
    assert(alert_wire[0] == 0x17 && alert_wire[1] == 0x03 && alert_wire[2] == 0x03 &&
           alert_wire[3] == 0x00 && alert_wire[4] == 0x13);

    uint8_t alert_ctype = 0;
    auto alert_plain = srv_hs_reader.open(alert_wire, sizeof(alert_wire), alert_ctype);
    assert(alert_plain.has_value());
    assert(alert_ctype == 0x15);  // Alert
    assert(alert_plain->size() == 2);
    assert((*alert_plain)[0] == 0x02);  // fatal
    assert((*alert_plain)[1] == (corrupt_aead ? 20 : 51));  // bad_record_mac / decrypt_error

    srv.join();
    assert(outcome == HandshakeOutcome::Failed);
    ::close(cli_sp[0]);
    ::close(cli_sp[1]);
    ::close(dst_sp[0]);
    ::close(dst_sp[1]);
}

}  // namespace

int main() {
    std::array<uint8_t, 32> server_priv{}, server_pub{}, client_priv{}, client_pub{};
    X25519_keypair(server_pub.data(), server_priv.data());
    X25519_keypair(client_pub.data(), client_priv.data());

    // Base64url private key roundtrip.
    std::string encoded = encode_base64url(server_priv.data(), server_priv.size());
    auto parsed = parse_private_key(encoded);
    assert(parsed.has_value() && *parsed == server_priv);
    assert(!parse_private_key("not-a-key!!").has_value());

    // shortId hex parsing & zero-padding.
    auto empty_sid = parse_short_id("");
    assert(empty_sid.has_value() && *empty_sid == (std::array<uint8_t, 8>{}));
    auto short_sid = parse_short_id("12ab");
    assert(short_sid.has_value());
    assert((*short_sid)[0] == 0x12 && (*short_sid)[1] == 0xab && (*short_sid)[2] == 0);
    assert(!parse_short_id("12a").has_value());
    assert(!parse_short_id("010203040506070809").has_value());

    // Classical 0x001d ClientHello seal/open roundtrip.
    auto shared = x25519_shared(server_priv, client_pub);
    assert(shared.has_value());
    std::array<uint8_t, 32> random{};
    (void)::getentropy(random.data(), random.size());
    uint32_t now = static_cast<uint32_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());

    DecodedAuth auth;
    auth.client_ver = {26, 1, 0};
    auth.unix_time = now;
    auth.short_id = {0x12, 0xab, 0x34, 0xcd, 0, 0, 0, 1};

    auto auth_key = derive_auth_key(*shared, random.data());
    auto zero_rec = build_classical_client_hello(random, std::vector<uint8_t>(32, 0),
                                                 "www.example.com", client_pub);
    auto zero_hello = parse_client_hello(zero_rec.data(), zero_rec.size());
    assert(zero_hello.has_value());

    auto sealed = seal_session_auth(auth_key, random, auth, zero_hello->raw);
    assert(sealed.has_value());

    auto record = build_classical_client_hello(
        random, std::vector<uint8_t>(sealed->begin(), sealed->end()),
        "www.example.com", client_pub);
    auto hello = parse_client_hello(record.data(), record.size());
    assert(hello.has_value());
    assert(hello->server_name == "www.example.com");
    assert(hello->x25519_share.size() == 32);

    auto decoded = open_session_auth(auth_key, hello->random, hello->session_id, hello->raw);
    assert(decoded.has_value());
    assert(decoded->client_ver == auth.client_ver);
    assert(decoded->unix_time == now);
    assert(decoded->short_id == auth.short_id);

    // Hybrid X25519MLKEM768 (0x11ec) + X25519 (0x001d) Chrome ClientHello offer.
    auto offer = build_client_offer(server_pub, auth.short_id, "www.microsoft.com",
                                    {"h2", "http/1.1"}, now);
    assert(offer.has_value());
    assert(offer->record.size() >= 512);
    auto parsed_offer = parse_client_hello(offer->record.data(), offer->record.size());
    assert(parsed_offer.has_value());
    assert(parsed_offer->server_name == "www.microsoft.com");
    assert(parsed_offer->mlkem768_share.size() == 1216);
    assert(parsed_offer->standalone_x25519_share.size() == 32);
    assert(parsed_offer->x25519_share.size() == 32);
    assert(parsed_offer->alpn_protocols.size() == 2 &&
           parsed_offer->alpn_protocols[0] == "h2");

    std::array<uint8_t, 32> peer_pub{};
    std::memcpy(peer_pub.data(), parsed_offer->x25519_share.data(), 32);
    auto srv_shared = x25519_shared(server_priv, peer_pub);
    assert(srv_shared.has_value());
    auto srv_auth_key = derive_auth_key(*srv_shared, parsed_offer->random.data());
    assert(srv_auth_key == offer->auth_key);
    auto srv_decoded = open_session_auth(srv_auth_key, parsed_offer->random,
                                         parsed_offer->session_id, parsed_offer->raw);
    assert(srv_decoded.has_value() && srv_decoded->short_id == auth.short_id);

    // REALITY X.509 v3 Ed25519 HMAC-SHA512 certificate validation (and BoringSSL d2i_X509 parse).
    std::array<uint8_t, 32> ed_pub{};
    std::array<uint8_t, 64> ed_priv{};
    ED25519_keypair(ed_pub.data(), ed_priv.data());
    auto cert_der = build_reality_ed25519_cert(ed_pub, srv_auth_key);
    assert(!cert_der.empty());
    const uint8_t* p = cert_der.data();
    X509* x509 = d2i_X509(nullptr, &p, static_cast<long>(cert_der.size()));
    assert(x509 != nullptr && p == cert_der.data() + cert_der.size());
    X509_free(x509);

    auto verified_ed =
        verify_reality_ed25519_cert(cert_der.data(), cert_der.size(), srv_auth_key);
    assert(verified_ed.has_value() && *verified_ed == ed_pub);

    std::array<uint8_t, 32> wrong_auth_key = srv_auth_key;
    wrong_auth_key[0] ^= 0xFF;
    assert(!verify_reality_ed25519_cert(cert_der.data(), cert_der.size(), wrong_auth_key)
                .has_value());

    // Non-TLS probe immediately returns Invalid, truncated returns NeedMore.
    ClientHello probe_out;
    const char* http_probe = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    assert(try_parse_client_hello(reinterpret_cast<const uint8_t*>(http_probe),
                                  std::strlen(http_probe), probe_out) ==
           HelloParseStatus::Invalid);
    assert(try_parse_client_hello(offer->record.data(), offer->record.size() - 10,
                                  probe_out) == HelloParseStatus::NeedMore);

    // P1: Distinct ephemeral X25519 keys in 0x11ec vs 0x001d + strict single share.
    assert(offer->x25519_private != offer->mlkem768_x25519_private);
    assert(parsed_offer->alt_x25519_share.empty());
    assert(parsed_offer->x25519_share == parsed_offer->standalone_x25519_share);
    std::vector<uint8_t> hybrid_x25519(parsed_offer->mlkem768_share.begin() + 1184,
                                       parsed_offer->mlkem768_share.end());
    assert(hybrid_x25519 != parsed_offer->standalone_x25519_share);

    // P1: Randomized RFC 8701 GREASE values across offers (not static 0x0a0a).
    std::set<uint16_t> seen_grease_ciphers;
    for (int i = 0; i < 16; ++i) {
        auto o = build_client_offer(server_pub, auth.short_id, "www.microsoft.com",
                                    {"h2"}, now);
        assert(o.has_value());
        auto po = parse_client_hello(o->record.data(), o->record.size());
        assert(po.has_value() && !po->cipher_suites.empty());
        uint16_t g = po->cipher_suites[0];
        assert((g & 0x0f0fu) == 0x0a0au && ((g >> 8) == (g & 0xFFu)));
        seen_grease_ciphers.insert(g);
    }
    assert(seen_grease_ciphers.size() > 1);

    // P1: Strict server ClientHello validation: reject missing supported_versions,
    // TLS 1.2-only supported_versions, and duplicate key_share groups.
    auto no_sv = build_classical_client_hello(random, std::vector<uint8_t>(32, 0),
                                              "www.example.com", client_pub,
                                              /*include_tls13_ver=*/false,
                                              /*tls12_only_ver=*/false);
    assert(!parse_client_hello(no_sv.data(), no_sv.size()).has_value());

    auto tls12_sv = build_classical_client_hello(random, std::vector<uint8_t>(32, 0),
                                                 "www.example.com", client_pub,
                                                 /*include_tls13_ver=*/false,
                                                 /*tls12_only_ver=*/true);
    assert(!parse_client_hello(tls12_sv.data(), tls12_sv.size()).has_value());

    auto dup_ks = build_classical_client_hello(random, std::vector<uint8_t>(32, 0),
                                               "www.example.com", client_pub,
                                               /*include_tls13_ver=*/true,
                                               /*tls12_only_ver=*/false,
                                               /*duplicate_x25519_group=*/true);
    assert(!parse_client_hello(dup_ks.data(), dup_ks.size()).has_value());

    // P0-5: 24-byte encrypted TLS 1.3 Fatal Alert on bad client Finished record
    // (both AEAD bad_record_mac=20 and verify_data decrypt_error=51).
    verify_bad_finished_alert(server_priv, server_pub, auth.short_id, now,
                              /*corrupt_aead=*/true);
    verify_bad_finished_alert(server_priv, server_pub, auth.short_id, now,
                              /*corrupt_aead=*/false);

    // P0-6: RealityReplayFilter exact duplicate rejection, window expiry,
    // backward clock step resilience, and per-shard bounded FIFO eviction.
    {
        RealityReplayFilter rf(120);
        std::array<uint8_t, 32> sid1{};
        sid1[0] = 0x03;
        sid1[9] = 0xAA;
        assert(rf.check_and_record(sid1.data(), 1000));
        // Duplicate inside [1000, 1120) must be rejected.
        assert(!rf.check_and_record(sid1.data(), 1000));
        assert(!rf.check_and_record(sid1.data(), 1119));
        // Backward clock step must still reject active entry.
        assert(!rf.check_and_record(sid1.data(), 995));
        // Distinct session_id on same shard passes.
        std::array<uint8_t, 32> sid2 = sid1;
        sid2[31] ^= 0x01;
        assert(rf.check_and_record(sid2.data(), 1050));
        // At t = 1120, sid1 expires (`expire_sec == 1120 <= now`) while sid2 (`1170`) stays active.
        assert(rf.check_and_record(sid1.data(), 1120));
        assert(!rf.check_and_record(sid2.data(), 1120));

        // Fill a single shard past kMaxPerShard (4096) and verify FIFO eviction + idle shrink.
        for (uint32_t i = 0; i < RealityReplayFilter::kMaxPerShard + 64; ++i) {
            std::array<uint8_t, 32> s{};
            s[0] = 0x07;  // pin all to shard 7
            std::memcpy(s.data() + 8, &i, sizeof(i));
            assert(rf.check_and_record(s.data(), 2000));
        }
        std::array<uint8_t, 32> evicted_first{};
        evicted_first[0] = 0x07;
        uint32_t zero_idx = 0;
        std::memcpy(evicted_first.data() + 8, &zero_idx, sizeof(zero_idx));
        // Entry 0 was evicted by entries 4096..4159; latest entry 4159 is still tracked.
        assert(rf.check_and_record(evicted_first.data(), 2000));
        std::array<uint8_t, 32> recent{};
        recent[0] = 0x07;
        uint32_t last_idx = static_cast<uint32_t>(RealityReplayFilter::kMaxPerShard + 63);
        std::memcpy(recent.data() + 8, &last_idx, sizeof(last_idx));
        assert(!rf.check_and_record(recent.data(), 2000));
        // Advance past window -> entire shard drains and shrinks cleanly.
        assert(rf.check_and_record(recent.data(), 2200));
    }

    // Chrome ClientHello extension parity: compress_certificate (0x001b Brotli),
    // ALPS (0x44cd when "h2" offered), GREASE ECH (0xfe0d), psk_dhe_ke (0x002d),
    // and non-GREASE extension shuffling between leading/trailing GREASE anchors.
    {
        auto extract_ext_types = [](const std::vector<uint8_t>& hs,
                                    std::vector<uint16_t>& types,
                                    std::vector<uint8_t>& cert_comp,
                                    size_t& ech_len) {
            types.clear();
            cert_comp.clear();
            ech_len = 0;
            size_t pos = 4 + 2 + 32;
            uint8_t sid_len = hs[pos];
            pos += 1 + sid_len;
            uint16_t cs_len = static_cast<uint16_t>((uint16_t(hs[pos]) << 8) | hs[pos + 1]);
            pos += 2 + cs_len;
            uint8_t cm_len = hs[pos];
            pos += 1 + cm_len;
            uint16_t ext_len = static_cast<uint16_t>((uint16_t(hs[pos]) << 8) | hs[pos + 1]);
            pos += 2;
            const size_t end = pos + ext_len;
            while (pos + 4 <= end) {
                uint16_t et = static_cast<uint16_t>((uint16_t(hs[pos]) << 8) | hs[pos + 1]);
                uint16_t el = static_cast<uint16_t>((uint16_t(hs[pos + 2]) << 8) | hs[pos + 3]);
                pos += 4;
                types.push_back(et);
                if (et == 0x001b) {
                    cert_comp.assign(hs.begin() + static_cast<ptrdiff_t>(pos),
                                     hs.begin() + static_cast<ptrdiff_t>(pos + el));
                } else if (et == 0xfe0d) {
                    ech_len = el;
                }
                pos += el;
            }
            assert(pos == end);
        };

        std::set<std::vector<uint16_t>> distinct_orders;
        for (int i = 0; i < 12; ++i) {
            auto o = build_client_offer(server_pub, auth.short_id, "www.cloudflare.com",
                                        {"h2", "http/1.1"}, now);
            assert(o.has_value());
            auto po = parse_client_hello(o->record.data(), o->record.size());
            assert(po.has_value() && po->offers_psk_dhe_ke);

            std::vector<uint16_t> types;
            std::vector<uint8_t> cert_comp;
            size_t ech_len = 0;
            extract_ext_types(o->handshake, types, cert_comp, ech_len);
            assert(types.size() == 18);
            // Leading and trailing GREASE anchors.
            assert((types.front() & 0x0f0fu) == 0x0a0au);
            assert((types.back() & 0x0f0fu) == 0x0a0au);
            assert(types.front() != types.back());
            assert((cert_comp == std::vector<uint8_t>{0x02, 0x00, 0x02}));
            assert(ech_len == 186 || ech_len == 218 || ech_len == 250 || ech_len == 282);
            assert(std::find(types.begin(), types.end(), 0x44cd) != types.end());
            std::vector<uint16_t> mid(types.begin() + 1, types.end() - 1);
            distinct_orders.insert(std::move(mid));
        }
        assert(distinct_orders.size() > 1);

        // HTTP/1.1-only offer omits HTTP/2 ALPS (0x44cd).
        auto h1_only = build_client_offer(server_pub, auth.short_id, "www.cloudflare.com",
                                          {"http/1.1"}, now);
        assert(h1_only.has_value());
        std::vector<uint16_t> h1_types;
        std::vector<uint8_t> h1_cc;
        size_t h1_ech = 0;
        extract_ext_types(h1_only->handshake, h1_types, h1_cc, h1_ech);
        assert(std::find(h1_types.begin(), h1_types.end(), 0x44cd) == h1_types.end());
    }

    // Post-handshake NewSessionTicket probing (SSL_SESS_CACHE_CLIENT -> 0x002d),
    // RFC 8446 §4.6.1 post-ClientFinished emission order, and 24B close_notify.
    {
        // Build an in-memory BoringSSL TLS 1.3 server with an ephemeral ECDSA P-256 cert.
        EVP_PKEY* pkey = EVP_PKEY_new();
        assert(pkey != nullptr);
        EC_KEY* ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
        assert(ec != nullptr && EC_KEY_generate_key(ec) == 1);
        assert(EVP_PKEY_assign_EC_KEY(pkey, ec) == 1);

        X509* cert = X509_new();
        assert(cert != nullptr);
        X509_set_version(cert, 2);
        ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
        X509_gmtime_adj(X509_get_notBefore(cert), -60);
        X509_gmtime_adj(X509_get_notAfter(cert), 3600);
        X509_set_pubkey(cert, pkey);
        X509_NAME* name = X509_get_subject_name(cert);
        X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                   reinterpret_cast<const unsigned char*>("www.example.com"),
                                   -1, -1, 0);
        X509_set_issuer_name(cert, name);
        assert(X509_sign(cert, pkey, EVP_sha256()) > 0);

        SSL_CTX* srv_ctx = SSL_CTX_new(TLS_server_method());
        assert(srv_ctx != nullptr);
        SSL_CTX_set_min_proto_version(srv_ctx, TLS1_3_VERSION);
        SSL_CTX_set_max_proto_version(srv_ctx, TLS1_3_VERSION);
        assert(SSL_CTX_use_certificate(srv_ctx, cert) == 1);
        assert(SSL_CTX_use_PrivateKey(srv_ctx, pkey) == 1);

        int probe_sp[2];
        assert(::socketpair(AF_UNIX, SOCK_STREAM, 0, probe_sp) == 0);
        std::thread probe_srv([srv_ctx, fd = probe_sp[1]]() {
            SSL* s = SSL_new(srv_ctx);
            SSL_set_fd(s, fd);
            if (SSL_accept(s) == 1) {
                char req_buf[128];
                (void)SSL_read(s, req_buf, sizeof(req_buf));
                static const char kResp[] = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
                (void)SSL_write(s, kResp, sizeof(kResp) - 1);
            }
            SSL_free(s);
            ::close(fd);
        });
        TargetPostHsProfile prof = probe_target_post_hs(probe_sp[0], "www.example.com", 2000);
        ::close(probe_sp[0]);
        probe_srv.join();
        SSL_CTX_free(srv_ctx);
        X509_free(cert);
        EVP_PKEY_free(pkey);

        assert(prof.probed);
        assert(prof.saw_ccs);
        assert(!prof.post_hs_record_lens.empty());

        // Verify SessionEngine sends Flight 1 WITHOUT post-handshake NST, and
        // emits NST only AFTER receiving ClientFinished, followed by 24B close_notify.
        auto cli_offer = build_client_offer(server_pub, auth.short_id, "www.example.com",
                                            {"h2"}, now);
        assert(cli_offer.has_value());
        auto parsed_ch = parse_client_hello(cli_offer->record.data(), cli_offer->record.size());
        assert(parsed_ch.has_value() && parsed_ch->offers_psk_dhe_ke);

        int cli_sp[2], dst_sp[2];
        assert(::socketpair(AF_UNIX, SOCK_STREAM, 0, cli_sp) == 0);
        assert(::socketpair(AF_UNIX, SOCK_STREAM, 0, dst_sp) == 0);

        auto mock_flight = build_mock_dest_flight(parsed_ch->session_id);
        assert(write_all_fd_test(dst_sp[1], mock_flight.data(), mock_flight.size()));

        SessionEngine srv_eng(server_priv, *parsed_ch, cli_offer->auth_key);
        srv_eng.set_alpn({"h2"}, false);
        srv_eng.set_target_post_hs(prof);

        std::atomic<bool> srv_hs_ok{false};
        std::thread srv_thr([&]() {
            std::vector<uint8_t> cap;
            srv_hs_ok.store(srv_eng.run_ex(cli_sp[1], dst_sp[0], cap) == HandshakeOutcome::Ok);
        });

        // Establish a proxy tap between ClientSessionEngine and cli_sp[0] to inspect
        // exact Flight 1 vs Flight 2 record counts on the wire.
        int tap_sp[2];
        assert(::socketpair(AF_UNIX, SOCK_STREAM, 0, tap_sp) == 0);
        std::vector<size_t> pre_cf_srv_recs;
        std::vector<size_t> post_cf_srv_recs;
        std::thread tap_thr([&]() {
            // 1) Drain ClientHello from tap_sp[1] (discard; srv_eng already has parsed_ch).
            uint8_t hdr[5];
            assert(read_exact_fd(tap_sp[1], hdr, 5));
            size_t ch_len = (size_t(hdr[3]) << 8) | hdr[4];
            std::vector<uint8_t> ch_body(ch_len);
            assert(read_exact_fd(tap_sp[1], ch_body.data(), ch_len));

            // 2) Forward Server Flight 1 (SH + CCS + coalesced EncHS = 3 records) to client,
            //    and verify NO 4th NST record is sitting on cli_sp[0] before ClientFinished!
            for (int r = 0; r < 3; ++r) {
                assert(read_exact_fd(cli_sp[0], hdr, 5));
                size_t rl = (size_t(hdr[3]) << 8) | hdr[4];
                std::vector<uint8_t> rec(5 + rl);
                std::memcpy(rec.data(), hdr, 5);
                assert(read_exact_fd(cli_sp[0], rec.data() + 5, rl));
                pre_cf_srv_recs.push_back(rec.size());
                assert(write_all_fd_test(tap_sp[1], rec.data(), rec.size()));
            }
            uint8_t peek_b = 0;
            ssize_t pk = ::recv(cli_sp[0], &peek_b, 1, MSG_PEEK | MSG_DONTWAIT);
            assert(pk < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));

            // 3) Forward Client CCS + ClientFinished (2 records) from tap_sp[1] -> cli_sp[0].
            for (int r = 0; r < 2; ++r) {
                assert(read_exact_fd(tap_sp[1], hdr, 5));
                size_t rl = (size_t(hdr[3]) << 8) | hdr[4];
                std::vector<uint8_t> rec(5 + rl);
                std::memcpy(rec.data(), hdr, 5);
                assert(read_exact_fd(tap_sp[1], rec.data() + 5, rl));
                assert(write_all_fd_test(cli_sp[0], rec.data(), rec.size()));
            }

            // 4) Now read post-handshake NST record(s) + app record + 24B close_notify from srv!
            const size_t expected_post = std::min<size_t>(4, prof.post_hs_record_lens.size());
            for (size_t r = 0; r < expected_post + 2; ++r) {
                assert(read_exact_fd(cli_sp[0], hdr, 5));
                size_t rl = (size_t(hdr[3]) << 8) | hdr[4];
                std::vector<uint8_t> rec(5 + rl);
                std::memcpy(rec.data(), hdr, 5);
                assert(read_exact_fd(cli_sp[0], rec.data() + 5, rl));
                post_cf_srv_recs.push_back(rec.size());
                assert(write_all_fd_test(tap_sp[1], rec.data(), rec.size()));
            }
            ::shutdown(tap_sp[1], SHUT_WR);
        });

        ClientSessionEngine cli_eng(std::move(*cli_offer));
        assert(cli_eng.handshake(tap_sp[0]));
        srv_thr.join();
        assert(srv_hs_ok.load());

        const char* kMsg = "hello-post-hs";
        assert(srv_eng.write_client(cli_sp[1], reinterpret_cast<const uint8_t*>(kMsg),
                                    std::strlen(kMsg)));
        assert(srv_eng.send_close_notify(cli_sp[1]));
        ::shutdown(cli_sp[1], SHUT_WR);

        auto got = cli_eng.read_server(tap_sp[0]);
        assert(got.has_value() && got->size() == std::strlen(kMsg) &&
               std::memcmp(got->data(), kMsg, std::strlen(kMsg)) == 0);
        // Next read sees close_notify and returns clean EOF (nullopt).
        assert(!cli_eng.read_server(tap_sp[0]).has_value());

        tap_thr.join();
        assert(pre_cf_srv_recs.size() == 3);
        const size_t expected_post = std::min<size_t>(4, prof.post_hs_record_lens.size());
        assert(post_cf_srv_recs.size() == expected_post + 2);
        for (size_t i = 0; i < expected_post; ++i) {
            assert(post_cf_srv_recs[i] == prof.post_hs_record_lens[i]);
        }
        // Final record is the 24-byte (5B header + 19B body) encrypted close_notify alert.
        assert(post_cf_srv_recs.back() == 24);

        ::close(tap_sp[0]);
        ::close(tap_sp[1]);
        ::close(cli_sp[0]);
        ::close(cli_sp[1]);
        ::close(dst_sp[0]);
        ::close(dst_sp[1]);
    }

    std::printf("reality auth core tests ok\n");
    return 0;
}
