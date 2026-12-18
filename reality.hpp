#pragma once

/// REALITY server-side authentication core, following XTLS/REALITY-go
/// (tls.go Server()) and Xray-core (transport/internet/reality):
///
/// 1. The client hides its authentication inside the ClientHello:
///    - key share (X25519, or the X25519 tail of X25519MLKEM768)
///    - session_id = AEAD(AuthKey, nonce=random[20:], plaintext)
///      where plaintext = [ver(3)][unix time(4 BE)][short_id(8)]
///    - AuthKey = HKDF-SHA256(secret = X25519(server_priv, peer_pub),
///                            salt = random[:20], info = "REALITY", 32)
///    - AEAD = AES-128-GCM, AAD = the full ClientHello message bytes
/// 2. The server validates server name, time window, and short id.
/// 3. Failure → forward everything to the real dest (fallback/mirror).

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace kerlico::vless::reality {

constexpr size_t kShortIdLength = 8;
constexpr size_t kAuthKeyLength = 32;

struct DecodedAuth {
    std::array<uint8_t, 3> client_ver{};
    uint32_t unix_time{};
    std::array<uint8_t, kShortIdLength> short_id{};
};

// A parsed ClientHello with the fields REALITY needs.
struct ClientHello {
    std::vector<uint8_t> raw;          // full handshake message (type+len+body)
    std::array<uint8_t, 32> random{};  // client random
    std::vector<uint8_t> session_id;   // 0..32 bytes
    std::string server_name;           // SNI
    std::vector<uint8_t> x25519_share; // X25519 key share (32 bytes) or empty
};

// Parses a TLS record stream's first ClientHello. `data` holds the bytes
// read so far; returns nullopt when more data is needed (call again with a
// bigger buffer) or the message is malformed.
std::optional<ClientHello> parse_client_hello(const uint8_t* data, size_t length);

// X25519 scalar multiplication with a 32-byte private key.
std::optional<std::array<uint8_t, 32>> x25519_shared(
    const std::array<uint8_t, 32>& private_key,
    const std::array<uint8_t, 32>& peer_public);

// HKDF-SHA256(secret, salt, "REALITY", 32) — the REALITY AuthKey.
std::array<uint8_t, kAuthKeyLength> derive_auth_key(
    const std::array<uint8_t, 32>& shared_secret,
    const uint8_t* client_random_20);

// Opens the sealed session_id: AES-128-GCM with nonce=random[20:32] and
// AAD=the raw ClientHello message. Returns the decoded auth fields or
// nullopt on authentication failure.
std::optional<DecodedAuth> open_session_auth(
    const std::array<uint8_t, kAuthKeyLength>& auth_key,
    const std::array<uint8_t, 32>& client_random,
    const std::vector<uint8_t>& sealed_session_id,
    const std::vector<uint8_t>& client_hello_raw);

// Parses a base64url/b64 X25519 private key (Xray's PrivateKey setting
// accepts the base64url of 32 raw bytes).
std::optional<std::array<uint8_t, 32>> parse_private_key(const std::string& text);

}  // namespace kerlico::vless::reality
