// TLS 1.3 key schedule tests against RFC 8446 §5.3, §7.1, §7.3:
// expand_label HKDF label layout, secret hierarchy with Hash("") derived
// context, transcript hashing, Finished verify_data, and RecordCipher AEAD
// across 0x1301 (AES-128-GCM), 0x1302 (AES-256-GCM-SHA384), and 0x1303
// (ChaCha20-Poly1305) including inner record zero-padding stripping.

#include "tls13.hpp"
#include "kerlico/core/parallel_crypto.hpp"

#include <openssl/aead.h>
#include <openssl/digest.h>
#include <openssl/hkdf.h>
#include <openssl/sha.h>

#include <cassert>
#include <cstdio>
#include <cstring>
#include <limits>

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

        // Zero-copy seal_inplace + open_inplace roundtrip (16384B max record).
        std::vector<uint8_t> rec_buf(5 + 16384 + 1 + 16);
        for (size_t i = 0; i < 16384; ++i) {
            rec_buf[5 + i] = static_cast<uint8_t>((i * 31 + 13) & 0xFF);
        }
        std::vector<uint8_t> expected_plain(rec_buf.begin() + 5, rec_buf.begin() + 5 + 16384);
        size_t sealed_len = sw.seal_inplace(rec_buf.data(), 23, 16384);
        assert(sealed_len == 5 + 16384 + 1 + 16);
        uint8_t in_ct = 0;
        size_t plain_len = 0;
        assert(sr.open_inplace(rec_buf.data(), sealed_len, in_ct, plain_len));
        assert(in_ct == 23 && plain_len == 16384);
        assert(std::memcmp(rec_buf.data() + 5, expected_plain.data(), 16384) == 0);

        // Zero-copy seal_into + tamper rejection in open_inplace.
        std::vector<uint8_t> dst_buf(5 + 128 + 1 + 16);
        size_t n2 = sw.seal_into(dst_buf.data(), 23, expected_plain.data(), 128);
        assert(n2 == 5 + 128 + 1 + 16);
        auto tampered = dst_buf;
        tampered[n2 - 1] ^= 0x80;
        assert(!sr.open_inplace(tampered.data(), n2, in_ct, plain_len));
        assert(sr.open_inplace(dst_buf.data(), n2, in_ct, plain_len));
        assert(in_ct == 23 && plain_len == 128 &&
               std::memcmp(dst_buf.data() + 5, expected_plain.data(), 128) == 0);

        // Zero-copy seal_two_into (H2 9B header + 16375B payload = 16384B exact TLS record).
        const uint8_t h2_hdr[9] = {0x00, 0x3f, 0xf7, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01};
        std::vector<uint8_t> two_buf(5 + 16384 + 1 + 16);
        size_t n3 = sw.seal_two_into(two_buf.data(), 23, h2_hdr, 9, expected_plain.data(), 16375);
        assert(n3 == 5 + 16384 + 1 + 16);
        assert(sr.open_inplace(two_buf.data(), n3, in_ct, plain_len));
        assert(in_ct == 23 && plain_len == 16384);
        assert(std::memcmp(two_buf.data() + 5, h2_hdr, 9) == 0);
        assert(std::memcmp(two_buf.data() + 5 + 9, expected_plain.data(), 16375) == 0);

        // Key material export matches suite + sequence advancement.
        auto kw = sw.export_write_material();
        auto kr = sr.export_read_material();
        assert(kw.key_len > 0 && kw.suite == suite && kw.seq == 4);
        assert(kr.key_len > 0 && kr.suite == suite && kr.seq == 4);

        // Multi-core parallel batch seal_inplace_at_seq + open_inplace_at_seq +
        // rollback_read_sequences verification across 16 consecutive TLS 1.3 records.
        static constexpr size_t kBatchRecs = 16;
        static constexpr size_t kSlotStride = 5 + 16384 + 1 + 16;
        std::vector<uint8_t> batch_wire(kBatchRecs * kSlotStride);
        std::vector<std::vector<uint8_t>> batch_orig(kBatchRecs);
        for (size_t k = 0; k < kBatchRecs; ++k) {
            const size_t plen = (k + 1 == kBatchRecs) ? 7777 : 16384;
            batch_orig[k].resize(plen);
            for (size_t i = 0; i < plen; ++i) {
                uint8_t b = static_cast<uint8_t>((i * 47 + k * 13 + 5) & 0xFF);
                batch_orig[k][i] = b;
                batch_wire[k * kSlotStride + 5 + i] = b;
            }
        }
        const uint64_t w_base = sw.claim_write_sequences(kBatchRecs);
        assert(w_base == 4);
        size_t wire_lens[kBatchRecs]{};
        kerlico::ParallelCryptoPool::instance().try_parallel_for(
            kBatchRecs, 4, [&](size_t b, size_t e) noexcept {
                for (size_t k = b; k < e; ++k) {
                    wire_lens[k] = sw.seal_inplace_at_seq(
                        w_base + k, batch_wire.data() + k * kSlotStride,
                        23, batch_orig[k].size(), 0);
                }
            });
        for (size_t k = 0; k < kBatchRecs; ++k) {
            assert(wire_lens[k] == 5 + batch_orig[k].size() + 1 + 16);
        }

        // Verify rollback_read_sequences restores exact sequence state.
        const uint64_t r_probe = sr.claim_read_sequences(5);
        assert(r_probe == 4);
        sr.rollback_read_sequences(r_probe);

        const uint64_t r_base = sr.claim_read_sequences(kBatchRecs);
        assert(r_base == 4);
        bool open_ok[kBatchRecs]{};
        uint8_t open_ct[kBatchRecs]{};
        size_t open_plen[kBatchRecs]{};
        kerlico::ParallelCryptoPool::instance().try_parallel_for(
            kBatchRecs, 4, [&](size_t b, size_t e) noexcept {
                for (size_t k = b; k < e; ++k) {
                    open_ok[k] = sr.open_inplace_at_seq(
                        r_base + k, batch_wire.data() + k * kSlotStride,
                        wire_lens[k], open_ct[k], open_plen[k]);
                }
            });
        for (size_t k = 0; k < kBatchRecs; ++k) {
            assert(open_ok[k] && open_ct[k] == 23 &&
                   open_plen[k] == batch_orig[k].size());
            assert(std::memcmp(batch_wire.data() + k * kSlotStride + 5,
                               batch_orig[k].data(), batch_orig[k].size()) == 0);
        }
        assert(sw.export_write_material().seq == 4 + kBatchRecs);
        assert(sr.export_read_material().seq == 4 + kBatchRecs);

        // RFC 8446 §5.2 & §5.4 framing bounds:
        //   - Max plaintext (16384B) + max padding (239B) = 16640B ciphertext body
        //     (16645B wire) succeeds; 16385B plaintext or SIZE_MAX overflow fails.
        assert(!sw.seal(23, expected_plain.data(), 16385).has_value());
        assert(!sw.seal_padded(23, expected_plain.data(), 16384, 240).has_value());
        assert(!sw.seal_padded(23, expected_plain.data(), 16,
                               std::numeric_limits<size_t>::max() - 8)
                    .has_value());
        assert(sw.seal_two_into(two_buf.data(), 23, h2_hdr, 10,
                                expected_plain.data(), 16375) == 0);
        assert(sw.seal_two_into(two_buf.data(), 23, h2_hdr, 9,
                                expected_plain.data(),
                                std::numeric_limits<size_t>::max() - 4) == 0);

        auto max_padded = sw.seal_padded(23, expected_plain.data(), 16384, 239);
        assert(max_padded.has_value() && max_padded->size() == 5 + 16640);
        auto max_opened = sr.open(max_padded->data(), max_padded->size(), ct);
        assert(max_opened.has_value() && ct == 23 &&
               *max_opened == expected_plain);

        // Craft raw valid-AEAD records at the next sequence number to verify
        // rejection of (a) all-zero inner plaintext (missing content_type) and
        // (b) > 16384B inner plaintext (record_overflow).
        const auto mat = sr.export_read_material();
        const EVP_AEAD* raw_aead =
            suite == CipherSuite::Aes128GcmSha256
                ? EVP_aead_aes_128_gcm()
                : (suite == CipherSuite::Aes256GcmSha384
                       ? EVP_aead_aes_256_gcm()
                       : EVP_aead_chacha20_poly1305());
        EVP_AEAD_CTX raw_ctx;
        assert(EVP_AEAD_CTX_init(&raw_ctx, raw_aead, mat.key.data(),
                                 mat.key_len, 16, nullptr) == 1);
        auto make_raw_record = [&](uint64_t seq, const std::vector<uint8_t>& inner) {
            std::array<uint8_t, 12> nonce = mat.iv;
            for (int i = 0; i < 8; ++i) {
                nonce[4 + i] ^= static_cast<uint8_t>(seq >> (56 - i * 8));
            }
            const size_t body_len = inner.size() + 16;
            std::vector<uint8_t> wire(5 + body_len);
            wire[0] = 23;
            wire[1] = 0x03;
            wire[2] = 0x03;
            wire[3] = static_cast<uint8_t>(body_len >> 8);
            wire[4] = static_cast<uint8_t>(body_len & 0xFF);
            size_t out_len = 0;
            assert(EVP_AEAD_CTX_seal(&raw_ctx, wire.data() + 5, &out_len,
                                     body_len, nonce.data(), nonce.size(),
                                     inner.data(), inner.size(),
                                     wire.data(), 5) == 1);
            return wire;
        };

        // (a) All-zero inner plaintext (content_type == 0): rejected without advancing seq.
        auto all_zero_wire = make_raw_record(mat.seq, std::vector<uint8_t>(32, 0));
        assert(!sr.open(all_zero_wire.data(), all_zero_wire.size(), ct).has_value());
        auto all_zero_copy = all_zero_wire;
        assert(!sr.open_inplace(all_zero_copy.data(), all_zero_copy.size(), in_ct, plain_len));
        assert(sr.read_sequence() == mat.seq);

        // (b) 16385B plaintext + 1B content_type (23): rejected as record_overflow.
        std::vector<uint8_t> over_inner(16385, 0x41);
        over_inner.push_back(23);
        auto overflow_wire = make_raw_record(mat.seq, over_inner);
        assert(!sr.open(overflow_wire.data(), overflow_wire.size(), ct).has_value());
        auto overflow_copy = overflow_wire;
        assert(!sr.open_inplace(overflow_copy.data(), overflow_copy.size(), in_ct, plain_len));
        assert(sr.read_sequence() == mat.seq);
        EVP_AEAD_CTX_cleanup(&raw_ctx);

        // RFC 8446 §5.3 sequence exhaustion: records at UINT64_MAX - 2 and
        // UINT64_MAX - 1 succeed, after which sequence exhaustion refuses to
        // wrap to 0 on both single-record and parallel batch reservation paths.
        {
            RecordCipher near_w(suite, sched.server_application_traffic, UINT64_MAX - 2);
            RecordCipher near_r(suite, sched.server_application_traffic, UINT64_MAX - 2);
            const uint8_t m1[3] = {'o', 'n', 'e'};
            const uint8_t m2[3] = {'t', 'w', 'o'};
            auto s1 = near_w.seal(23, m1, sizeof(m1));
            auto s2 = near_w.seal(23, m2, sizeof(m2));
            assert(s1.has_value() && s2.has_value());
            assert(near_w.write_sequence() == UINT64_MAX);
            assert(!near_w.seal(23, m1, sizeof(m1)).has_value());
            assert(near_w.write_sequence() == UINT64_MAX);

            auto o1 = near_r.open(s1->data(), s1->size(), ct);
            auto o2 = near_r.open(s2->data(), s2->size(), ct);
            assert(o1.has_value() && o2.has_value());
            assert(near_r.read_sequence() == UINT64_MAX);
            assert(!near_r.open(s1->data(), s1->size(), ct).has_value());

            RecordCipher batch_overflow_w(suite, sched.server_application_traffic,
                                          UINT64_MAX - 2);
            uint64_t bad_base = batch_overflow_w.claim_write_sequences(4);
            assert(bad_base == RecordCipher::kExhaustedSequence);
            uint8_t slot[64]{};
            assert(batch_overflow_w.seal_inplace_at_seq(bad_base, slot, 23, 4, 0) == 0);
            assert(batch_overflow_w.seal_inplace_at_seq(0, slot, 23, 4, 0) == 0);
        }
    }

    std::printf("tls13 key schedule tests ok\n");
    return 0;
}
