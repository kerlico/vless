#pragma once

/// TLS 1.3 key schedule and record AEAD for the REALITY session engine,
/// following RFC 8446 §5.3, §7.1, §7.3 and xtls/reality:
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
    Hash hash;
    std::vector<uint8_t> early_secret;
    std::vector<uint8_t> handshake_secret;
    std::vector<uint8_t> client_handshake_traffic;
    std::vector<uint8_t> server_handshake_traffic;
    std::vector<uint8_t> master_secret;
    std::vector<uint8_t> client_application_traffic;
    std::vector<uint8_t> server_application_traffic;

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

// Full TLS 1.3 record AEAD:
//   record = type(1)=23 | version(2)=0x0303 | length(2) | AEAD(inner)
//   inner  = payload || content_type(1) || 0^padding
//   nonce  = iv XOR (4 zero bytes || sequence(8 BE)); AAD = 5-byte record header.
class RecordCipher {
public:
    // RFC 8446 §7.3 traffic-secret constructor: derives `key` and `iv` via
    // HKDF-Expand-Label for the negotiated TLS 1.3 cipher suite.
    RecordCipher(CipherSuite suite, const std::vector<uint8_t>& traffic_secret,
                 uint64_t initial_seq = 0);

    // Raw-key constructor (zero IV) retained for low-level unit test vectors.
    RecordCipher(Hash hash, const std::vector<uint8_t>& raw_key);

    ~RecordCipher();
    RecordCipher(const RecordCipher&) = delete;
    RecordCipher& operator=(const RecordCipher&) = delete;

    // Builds one complete record (5-byte header + ciphertext + 16-byte tag);
    // advances `write_sequence` internally.
    std::optional<std::vector<uint8_t>> seal(uint8_t content_type,
                                             const uint8_t* payload, size_t length);

    // Builds one complete record with `zero_padding` trailing zero bytes after
    // `content_type` inside the encrypted inner plaintext.
    std::optional<std::vector<uint8_t>> seal_padded(uint8_t content_type,
                                                    const uint8_t* payload,
                                                    size_t length,
                                                    size_t zero_padding);

    // Appends one complete sealed record directly onto `out`, reusing internal
    // scratch space to avoid per-record heap allocations.
    bool seal_append(uint8_t content_type, const uint8_t* payload,
                     size_t length, size_t zero_padding,
                     std::vector<uint8_t>& out);

    // Parses one complete record (including its 5-byte header); strips inner
    // trailing zero padding, sets `content_type`, and advances `read_sequence`.
    std::optional<std::vector<uint8_t>> open(const uint8_t* record, size_t length,
                                             uint8_t& content_type);

    // Decrypts one complete record directly into `out` (reusing `out`'s capacity).
    bool open_into(const uint8_t* record, size_t length, uint8_t& content_type,
                   std::vector<uint8_t>& out);

    uint64_t write_sequence() const;
    uint64_t read_sequence() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace kerlico::vless::tls13
