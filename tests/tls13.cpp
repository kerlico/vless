// TLS 1.3 key schedule tests against RFC 8446 §5.3, §7.1, §7.3:
// expand_label HKDF label layout, secret hierarchy with Hash("") derived
// context, transcript hashing, Finished verify_data, and RecordCipher AEAD
// across 0x1301 (AES-128-GCM), 0x1302 (AES-256-GCM-SHA384), and 0x1303
// (ChaCha20-Poly1305) including inner record zero-padding stripping.

#include "../tls13.hpp"

#include <openssl/digest.h>
#include <openssl/hkdf.h>
#include <openssl/sha.h>

#include <cassert>
#include <cstdio>
#include <cstring>

using namespace kerlico::vless::tls13;

int main() {
    const Hash sha256 = Hash::Sha256;

    // Transcript hashing matches a one-shot SHA-256.
    Transcript transcript(sha256);
    transcript.update(reinterpret_cast<const uint8_t*>("abc"), 3);
    auto sum = transcript.sum();
    std::vector<uint8_t> expected(32);
    SHA256(reinterpret_cast<const uint8_t*>("abc"), 3, expected.data());
    assert(sum == expected);

    // expand_label produces the documented hkdf_label layout.
    std::vector<uint8_t> secret(32, 7);
    auto derived = expand_label(sha256, secret.data(), secret.size(),
                                "derived", nullptr, 0, 32);
    std::string full = "tls13 derived";
    std::vector<uint8_t> label = {0x00, 0x20, uint8_t(full.size())};
    label.insert(label.end(), full.begin(), full.end());
    label.push_back(0);
    std::vector<uint8_t> manual(32);
    HKDF_expand(manual.data(), manual.size(), EVP_sha256(), secret.data(),
                secret.size(), label.data(), label.size());
    assert(derived == manual);

    // Full key schedule from a shared secret.
    std::vector<uint8_t> shared(32, 0xAB);
    std::vector<uint8_t> th_sh = transcript.sum();
    Transcript t2(sha256);
    std::vector<uint8_t> th_sf = t2.sum();
    auto ks = KeySchedule::build(sha256, shared.data(), shared.size(), th_sh, th_sf);
    assert(ks.early_secret.size() == 32);
    assert(ks.handshake_secret.size() == 32);
    assert(ks.client_handshake_traffic.size() == 32);
    assert(ks.server_handshake_traffic != ks.client_handshake_traffic);
    assert(ks.master_secret.size() == 32);
    assert(ks.client_application_traffic != ks.server_application_traffic);

    // Determinism.
    auto ks2 = KeySchedule::build(sha256, shared.data(), shared.size(), th_sh, th_sf);
    assert(ks2.handshake_secret == ks.handshake_secret);
    assert(ks2.client_application_traffic == ks.client_application_traffic);

    // Finished verify_data.
    auto verify = finished_verify(sha256, ks.server_handshake_traffic, th_sf);
    assert(verify.size() == 32);

    // Raw-key RecordCipher roundtrip.
    RecordCipher writer(sha256, ks.server_application_traffic);
    RecordCipher reader(sha256, ks.server_application_traffic);
    const char* payload = "application data";
    auto sealed = writer.seal(23, reinterpret_cast<const uint8_t*>(payload),
                              std::strlen(payload));
    assert(sealed.has_value());
    assert(sealed->size() == 5 + std::strlen(payload) + 1 + 16);
    uint8_t content_type = 0;
    auto opened = reader.open(sealed->data(), sealed->size(), content_type);
    assert(opened.has_value());
    assert(content_type == 23);
    assert(*opened == std::vector<uint8_t>(payload, payload + std::strlen(payload)));

    auto bad = *sealed;
    bad[bad.size() - 1] ^= 1;
    assert(!reader.open(bad.data(), bad.size(), content_type));

    // RFC 8446 §7.3 CipherSuite RecordCipher roundtrip across all 3 TLS 1.3 suites + padding.
    for (CipherSuite suite : {CipherSuite::Aes128GcmSha256,
                              CipherSuite::Aes256GcmSha384,
                              CipherSuite::Chacha20Poly1305Sha256}) {
        Hash h = suite_hash(suite);
        Transcript th(h);
        th.update(reinterpret_cast<const uint8_t*>("hello"), 5);
        auto snap = th.sum();
        auto sched = KeySchedule::build(h, shared.data(), shared.size(), snap, snap);
        RecordCipher sw(suite, sched.server_application_traffic);
        RecordCipher sr(suite, sched.server_application_traffic);

        auto padded = sw.seal_padded(22, reinterpret_cast<const uint8_t*>("hs"), 2, 77);
        assert(padded.has_value() && padded->size() == 5 + 2 + 1 + 77 + 16);
        uint8_t ct = 0;
        auto dec = sr.open(padded->data(), padded->size(), ct);
        assert(dec.has_value() && ct == 22 && dec->size() == 2 &&
               (*dec)[0] == 'h' && (*dec)[1] == 's');
    }

    std::printf("tls13 key schedule tests ok\n");
    return 0;
}
