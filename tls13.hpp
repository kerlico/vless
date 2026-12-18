#pragma once

/// TLS 1.3 key schedule for the REALITY session engine, following RFC 8446
/// §7.1 and xtls/reality tls13/tls13.go:
///   EarlySecret = Extract(nil)
///   HandshakeSecret = Extract(shared, DeriveSecret(EarlySecret, "derived"))
///   MasterSecret = Extract(nil, DeriveSecret(HandshakeSecret, "derived"))
///   secret(X, label) = ExpandLabel(secret, "tls13 " + label, Hash(transcript))
///   Finished: key = ExpandLabel(traffic, "finished", {}); verify =
///             HMAC-SHA256/384(key, Hash(transcript))
///
/// AEAD: the suite's cipher with the traffic secret as key and the record
/// sequence number as nonce (left-padded 4 bytes).

#include <array>
#include <cstdint>
#include <cstring>
#include <optional>
#include <vector>

namespace kerlico::vless::tls13 {

enum class Hash : uint8_t { Sha256, Sha384 };

size_t hash_size(Hash hash);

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
    // SHA-256 state is 8+8 words; SHA-384 differs; store opaque contexts.
    std::vector<uint8_t> state_;
    void* internal_{nullptr};
    std::vector<uint8_t> buffered_;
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

    // Build the full schedule from the ECDH shared secret and the transcript
    // snapshots at each stage (RFC 8446 §7.1 ordering).
    static KeySchedule build(Hash hash, const uint8_t* shared, size_t shared_len,
                             const std::vector<uint8_t>& transcript_at_server_hello,
                             const std::vector<uint8_t>& transcript_at_server_finished);
};

// Finished verify_data (RFC 8446 §4.4.4).
std::vector<uint8_t> finished_verify(Hash hash,
                                     const std::vector<uint8_t>& traffic_secret,
                                     const std::vector<uint8_t>& transcript_hash);

// Full TLS record AEAD with the TLS 1.3 scheme:
//   record = type(1) version(2)=0x0303 length(2) || AEAD(inner)
//   inner  = payload || content_type(1)
//   nonce  = 4 zero bytes || sequence(8 BE); AAD = the 5-byte record header.
class RecordCipher {
public:
    // key_len is derived from the suite: 16 (AES-128) or 32 (AES-256).
    RecordCipher(Hash hash, const std::vector<uint8_t>& key);
    ~RecordCipher();
    RecordCipher(const RecordCipher&) = delete;
    RecordCipher& operator=(const RecordCipher&) = delete;

    // Builds one complete record (header + ciphertext + tag); the record
    // sequence number advances internally.
    std::optional<std::vector<uint8_t>> seal(uint8_t content_type,
                                             const uint8_t* payload, size_t length);
    // Parses one complete record; returns the inner payload and sets
    // `content_type`.
    std::optional<std::vector<uint8_t>> open(const uint8_t* record, size_t length,
                                             uint8_t& content_type);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace kerlico::vless::tls13
