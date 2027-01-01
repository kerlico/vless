#pragma once

/// TLS 1.3 key schedule and zero-copy in-place record AEAD for the REALITY
/// session engine, following RFC 8446 §5.3, §7.1, §7.3 and xtls/reality:
///   EarlySecret = Extract(0^L, 0^L)
///   HandshakeSecret = Extract(DeriveSecret(EarlySecret, "derived", ""), shared)
///   MasterSecret = Extract(DeriveSecret(HandshakeSecret, "derived", ""), 0^L)
///   secret(X, label) = ExpandLabel(secret, label, Hash(transcript))
///   Finished: key = ExpandLabel(traffic, "finished", {}); verify =
///             HMAC-SHA256/384(key, Hash(transcript))
///   Traffic keys:
///     key = ExpandLabel(traffic_secret, "key", "", key_len)
///     iv  = ExpandLabel(traffic_secret, "iv", "", 12)
///     nonce = iv XOR (00000000 || sequence_be64)

#include <openssl/aead.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <vector>

namespace kerlico::vless::tls13 {

enum class Hash : uint8_t { Sha256, Sha384 };

enum class CipherSuite : uint16_t {
    Aes128GcmSha256 = 0x1301,
    Aes256GcmSha384 = 0x1302,
    Chacha20Poly1305Sha256 = 0x1303,
};

size_t hash_size(Hash hash);
Hash suite_hash(CipherSuite suite);
size_t suite_key_size(CipherSuite suite);
std::optional<CipherSuite> parse_cipher_suite(uint16_t id);

// HKDF-Expand-Label from RFC 8446 §7.1.
std::vector<uint8_t> expand_label(Hash hash, const uint8_t* secret,
                                  size_t secret_len, const char* label,
                                  const uint8_t* context, size_t context_len,
                                  size_t length);

// HKDF-Extract.
std::vector<uint8_t> extract(Hash hash, const uint8_t* new_secret,
                             size_t new_secret_len, const uint8_t* salt,
                             size_t salt_len);

// Running transcript hash.
class Transcript {
public:
    explicit Transcript(Hash hash);
    ~Transcript();
    Transcript(const Transcript&) = delete;
    Transcript& operator=(const Transcript&) = delete;
    void update(const uint8_t* data, size_t length);
    std::vector<uint8_t> sum() const;
    Hash kind() const { return hash_; }

private:
    Hash hash_;
    void* internal_{nullptr};
};

struct KeySchedule {
    Hash hash{Hash::Sha256};
    std::vector<uint8_t> early_secret;
    std::vector<uint8_t> handshake_secret;
    std::vector<uint8_t> client_handshake_traffic;
    std::vector<uint8_t> server_handshake_traffic;
    std::vector<uint8_t> master_secret;
    std::vector<uint8_t> client_application_traffic;
    std::vector<uint8_t> server_application_traffic;

    KeySchedule() = default;
    ~KeySchedule();
    KeySchedule(const KeySchedule&) = default;
    KeySchedule& operator=(const KeySchedule&) = default;
    KeySchedule(KeySchedule&&) noexcept = default;
    KeySchedule& operator=(KeySchedule&&) noexcept = default;

    // Build the full schedule from the ECDH/KEM shared secret and the
    // transcript snapshots at each stage (RFC 8446 §7.1 ordering).
    static KeySchedule build(Hash hash, const uint8_t* shared, size_t shared_len,
                             const std::vector<uint8_t>& transcript_at_server_hello,
                             const std::vector<uint8_t>& transcript_at_server_finished);
};

// Finished verify_data (RFC 8446 §4.4.4).
std::vector<uint8_t> finished_verify(Hash hash,
                                     const std::vector<uint8_t>& traffic_secret,
                                     const std::vector<uint8_t>& transcript_hash);

// Exported raw traffic key material (for Linux kTLS offload).
struct TrafficKeyMaterial {
    CipherSuite suite{CipherSuite::Aes128GcmSha256};
    std::array<uint8_t, 32> key{};
    size_t key_len{0};
    std::array<uint8_t, 12> iv{};
    uint64_t seq{0};

    TrafficKeyMaterial() = default;
    ~TrafficKeyMaterial();
    TrafficKeyMaterial(const TrafficKeyMaterial&) = default;
    TrafficKeyMaterial& operator=(const TrafficKeyMaterial&) = default;
    TrafficKeyMaterial(TrafficKeyMaterial&&) noexcept = default;
    TrafficKeyMaterial& operator=(TrafficKeyMaterial&&) noexcept = default;
};

// Full TLS 1.3 record AEAD with inline EVP_AEAD_CTX (zero heap indirection)
// and zero-copy in-place / scatter-gather BoringSSL fast paths:
//   record = type(1)=23 | version(2)=0x0303 | length(2) | AEAD(inner)
//   inner  = payload || content_type(1) || 0^padding
//   nonce  = iv XOR (4 zero bytes || sequence(8 BE)); AAD = 5-byte record header.
class RecordCipher {
public:
    static constexpr size_t kRecordHeaderLen = 5;
    static constexpr size_t kRecordTrailerLen = 1 + 16;  // content_type + AEAD tag
    static constexpr size_t kRecordOverhead = kRecordHeaderLen + kRecordTrailerLen;
    static constexpr size_t kMaxPlaintextLen = 16384;
    static constexpr size_t kMaxCiphertextBodyLen = 16640;
    static constexpr size_t kMaxInnerContentAndPad =
        kMaxCiphertextBodyLen - kRecordTrailerLen;
    static constexpr size_t kMaxRecordWireLen =
        kRecordHeaderLen + kMaxCiphertextBodyLen;
    static constexpr uint64_t kExhaustedSequence = UINT64_MAX;

    // RFC 8446 §7.3 traffic-secret constructor: derives `key` and `iv` via
    // HKDF-Expand-Label for the negotiated TLS 1.3 cipher suite.
    RecordCipher(CipherSuite suite, const std::vector<uint8_t>& traffic_secret,
                 uint64_t initial_seq = 0);

    // Raw-key constructor with an all-zero IV for low-level unit test vectors.
    RecordCipher(Hash hash, const std::vector<uint8_t>& raw_key);

    ~RecordCipher();
    RecordCipher(const RecordCipher&) = delete;
    RecordCipher& operator=(const RecordCipher&) = delete;

    bool ok() const noexcept { return ok_; }
    CipherSuite suite() const noexcept { return suite_; }

    // Zero-copy in-place seal: caller has ALREADY placed `payload_len` plaintext
    // bytes at `rec + 5` (e.g. directly via `::readv` from target_fd). Writes
    // the 5-byte TLS record header at `rec[0..5)`, encrypts `rec[5..5+payload_len)`
    // in place via BoringSSL `EVP_AEAD_CTX_seal_scatter`, and appends encrypted
    // `content_type || 0^zero_padding` + 16-byte tag at `rec + 5 + payload_len`.
    // Returns total wire record bytes (`5 + payload_len + 1 + zero_padding + 16`)
    // or 0 on error.
    size_t seal_inplace(uint8_t* __restrict rec, uint8_t content_type,
                        size_t payload_len, size_t zero_padding = 0) noexcept;

    // Seal directly from payload into rec with EVP_AEAD_CTX_seal_scatter.
    // Reserve at least 5 + payload_len + 1 + zero_padding + 16 writable bytes.
    size_t seal_into(uint8_t* __restrict rec, uint8_t content_type,
                     const uint8_t* __restrict payload, size_t payload_len,
                     size_t zero_padding = 0) noexcept;

    // Zero-copy 2-segment gather seal: encrypts `p1[0..n1) || p2[0..n2) || ct`
    // directly into `rec` in ONE BoringSSL `EVP_AEAD_CTX_sealv` pass (ideal for
    // `[9B H2 header + payload]` or `[2B VLESS header + payload]` with 0 copies).
    size_t seal_two_into(uint8_t* __restrict rec, uint8_t content_type,
                         const uint8_t* __restrict p1, size_t n1,
                         const uint8_t* __restrict p2, size_t n2) noexcept;

    // Zero-copy in-place open: decrypts `record[5..length-16)` IN-PLACE directly
    // into `record + 5`, validates tag, strips inner trailing zero padding, sets
    // `content_type` and `out_plain_len`, and advances `read_sequence`.
    // Plaintext resides at `record + 5` of length `out_plain_len`.
    bool open_inplace(uint8_t* __restrict record, size_t length,
                      uint8_t& content_type, size_t& out_plain_len) noexcept;

    // Sequence-explicit thread-safe batch AEAD primitives: BoringSSL's
    // `const EVP_AEAD_CTX` is immutable after `EVP_AEAD_CTX_init`, so claiming
    // `count` contiguous sequence numbers up front lets multiple cores seal or
    // open records of one TLS 1.3 direction concurrently without contention.
    // Exhausting `[0, UINT64_MAX)` poisons the direction and fails subsequent
    // seal/open operations rather than wrapping the 64-bit sequence counter.
    uint64_t claim_write_sequences(size_t count) noexcept {
        if (write_poisoned_ || count > kExhaustedSequence - write_sequence_) [[unlikely]] {
            write_poisoned_ = true;
            write_sequence_ = kExhaustedSequence;
            return kExhaustedSequence;
        }
        uint64_t base = write_sequence_;
        write_sequence_ += count;
        return base;
    }
    uint64_t claim_read_sequences(size_t count) noexcept {
        if (read_poisoned_ || count > kExhaustedSequence - read_sequence_) [[unlikely]] {
            read_poisoned_ = true;
            read_sequence_ = kExhaustedSequence;
            return kExhaustedSequence;
        }
        uint64_t base = read_sequence_;
        read_sequence_ += count;
        return base;
    }
    void rollback_read_sequences(uint64_t to_seq) noexcept {
        if (to_seq < kExhaustedSequence) {
            read_sequence_ = to_seq;
            read_poisoned_ = false;
        } else {
            read_sequence_ = kExhaustedSequence;
            read_poisoned_ = true;
        }
    }

    size_t seal_inplace_at_seq(uint64_t seq, uint8_t* __restrict rec,
                               uint8_t content_type, size_t payload_len,
                               size_t zero_padding = 0) const noexcept;

    size_t seal_into_at_seq(uint64_t seq, uint8_t* __restrict rec,
                            uint8_t content_type,
                            const uint8_t* __restrict payload,
                            size_t payload_len,
                            size_t zero_padding = 0) const noexcept;

    size_t seal_two_into_at_seq(uint64_t seq, uint8_t* __restrict rec,
                                uint8_t content_type,
                                const uint8_t* __restrict p1, size_t n1,
                                const uint8_t* __restrict p2,
                                size_t n2) const noexcept;

    bool open_inplace_at_seq(uint64_t seq, uint8_t* __restrict record,
                             size_t length, uint8_t& content_type,
                             size_t& out_plain_len) const noexcept;

    // Compatibility helpers (used by handshake & unit tests).
    std::optional<std::vector<uint8_t>> seal(uint8_t content_type,
                                             const uint8_t* payload, size_t length);

    std::optional<std::vector<uint8_t>> seal_padded(uint8_t content_type,
                                                    const uint8_t* payload,
                                                    size_t length,
                                                    size_t zero_padding);

    bool seal_append(uint8_t content_type, const uint8_t* payload,
                     size_t length, size_t zero_padding,
                     std::vector<uint8_t>& out);

    std::optional<std::vector<uint8_t>> open(const uint8_t* record, size_t length,
                                             uint8_t& content_type);

    bool open_into(const uint8_t* record, size_t length, uint8_t& content_type,
                   std::vector<uint8_t>& out);

    uint64_t write_sequence() const noexcept { return write_sequence_; }
    uint64_t read_sequence() const noexcept { return read_sequence_; }

    TrafficKeyMaterial export_write_material() const noexcept;
    TrafficKeyMaterial export_read_material() const noexcept;

private:
    inline void make_nonce(uint64_t seq, uint8_t out[12]) const noexcept {
        std::memcpy(out, &iv_lo_raw_, 4);
#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
        const uint64_t hi = iv_hi_raw_ ^ __builtin_bswap64(seq);
        std::memcpy(out + 4, &hi, 8);
#else
        std::memcpy(out + 4, iv_.data() + 4, 8);
        for (int i = 0; i < 8; ++i) {
            out[4 + i] ^= static_cast<uint8_t>(seq >> (56 - i * 8));
        }
#endif
    }

    EVP_AEAD_CTX ctx_{};
    CipherSuite suite_{CipherSuite::Aes128GcmSha256};
    std::array<uint8_t, 32> key_{};
    size_t key_len_{0};
    std::array<uint8_t, 12> iv_{};
    uint32_t iv_lo_raw_{0};
    uint64_t iv_hi_raw_{0};
    uint64_t read_sequence_{0};
    uint64_t write_sequence_{0};
    bool ok_{false};
    bool write_poisoned_{false};
    bool read_poisoned_{false};
};

}  // namespace kerlico::vless::tls13
