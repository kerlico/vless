#pragma once

/// REALITY client & server authentication core, following XTLS/REALITY
/// (tls.go) and Xray-core v25/v26 (transport/internet/reality):
///
/// 1. The client hides its authentication inside the ClientHello:
///    - key_share: X25519MLKEM768 (0x11ec, 1216 bytes = 1184B ML-KEM-768 +
///      32B X25519 at [1184..1216]) and/or X25519 (0x001d, 32 bytes)
///    - AuthKey = HKDF-SHA256(secret = X25519(priv, peer_pub),
///                            salt = random[0..20], info = "REALITY", 32)
///    - Plaintext (16 bytes) = [ver(3)][0x00(1)][unix_time(4 BE)][short_id(8)]
///    - session_id (32 bytes) = AES-256-GCM(AuthKey, nonce = random[20..32],
///                              plaintext, AAD = ClientHello_with_zero_sid)
/// 2. The server validates SNI, time window, and short_id; on any mismatch,
///    all wire bytes fall back transparently to the real target (`dest`).

#include "kerlico/core/fast_containers.hpp"

#include <array>
#include <cstdint>
#include <mutex>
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

// A parsed ClientHello with all fields REALITY needs.
struct ClientHello {
    std::vector<uint8_t> raw;                       // full handshake message (type+len+body)
    std::array<uint8_t, 32> random{};               // client random (raw[6..38])
    std::vector<uint8_t> session_id;                // 0..32 bytes (raw[39..71] when len==32)
    std::string server_name;                        // SNI host_name
    std::vector<uint8_t> x25519_share;              // primary 32-byte X25519 share for auth
    std::vector<uint8_t> alt_x25519_share;          // secondary 32-byte X25519 share if distinct
    std::vector<uint8_t> mlkem768_share;            // 1216-byte 0x11ec share (1184 KEM + 32 X25519)
    std::vector<uint8_t> standalone_x25519_share;   // 32-byte 0x001d share
    std::vector<uint16_t> cipher_suites;
    std::vector<std::string> alpn_protocols;
    bool offers_psk_dhe_ke{false};                  // RFC 8446 §4.2.9 psk_dhe_ke (0x01)
    size_t wire_consumed{0};                        // total TLS record bytes consumed from wire
};

enum class HelloParseStatus : uint8_t {
    Ok,
    NeedMore,
    Invalid,
};

// Streaming ClientHello record parser distinguishing incomplete records
// (`NeedMore`) from non-TLS / malformed bytes (`Invalid`, for immediate
// active-probe fallback to `dest`). Supports ClientHello spanning multiple
// TLS Handshake records.
HelloParseStatus try_parse_client_hello(const uint8_t* data, size_t length,
                                        ClientHello& out);

// Convenience wrapper returning nullopt when incomplete or malformed.
std::optional<ClientHello> parse_client_hello(const uint8_t* data, size_t length);

// X25519 scalar multiplication with a 32-byte private key (rejects all-zero
// low-order outputs).
std::optional<std::array<uint8_t, 32>> x25519_shared(
    const std::array<uint8_t, 32>& private_key,
    const std::array<uint8_t, 32>& peer_public);

// HKDF-SHA256(secret, salt=client_random[0..20], "REALITY", 32).
std::array<uint8_t, kAuthKeyLength> derive_auth_key(
    const std::array<uint8_t, 32>& shared_secret,
    const uint8_t* client_random_20);

// Opens the 32-byte sealed session_id: AES-256-GCM with nonce=random[20..32]
// and AAD=ClientHello handshake message with session_id (bytes 39..71) zeroed.
std::optional<DecodedAuth> open_session_auth(
    const std::array<uint8_t, kAuthKeyLength>& auth_key,
    const std::array<uint8_t, 32>& client_random,
    const std::vector<uint8_t>& sealed_session_id,
    const std::vector<uint8_t>& client_hello_raw);

// Seals DecodedAuth into a 32-byte session_id using AES-256-GCM.
// `client_hello_zero_sid` must have bytes [39..71] zeroed.
std::optional<std::array<uint8_t, 32>> seal_session_auth(
    const std::array<uint8_t, kAuthKeyLength>& auth_key,
    const std::array<uint8_t, 32>& client_random,
    const DecodedAuth& auth,
    const std::vector<uint8_t>& client_hello_zero_sid);

// Parses a base64url/base64 X25519 key (32 raw bytes).
std::optional<std::array<uint8_t, 32>> parse_private_key(const std::string& text);
std::string encode_base64url(const uint8_t* data, size_t length);

// Parses a REALITY shortId (0..16 hex chars, even length, right-padded with
// trailing 0x00 bytes to 8 bytes).
std::optional<std::array<uint8_t, kShortIdLength>> parse_short_id(const std::string& hex_text);

// Ephemeral state and wire record for a client REALITY ClientHello.
struct ClientHelloOffer {
    std::vector<uint8_t> record;                    // full TLS record to write on wire
    std::vector<uint8_t> handshake;                 // ClientHello message (for transcript)
    std::array<uint8_t, kAuthKeyLength> auth_key{};
    std::array<uint8_t, 32> x25519_private{};           // ephemeral private key for 0x001d & auth
    std::array<uint8_t, 32> mlkem768_x25519_private{};  // independent X25519 key for 0x11ec
    std::array<uint8_t, 64> mlkem768_seed{};
    std::vector<std::string> alpn_protocols;

    ClientHelloOffer() = default;
    ~ClientHelloOffer();
    ClientHelloOffer(const ClientHelloOffer&) = default;
    ClientHelloOffer& operator=(const ClientHelloOffer&) = default;
    ClientHelloOffer(ClientHelloOffer&&) noexcept = default;
    ClientHelloOffer& operator=(ClientHelloOffer&&) noexcept = default;
};

// Builds an authenticated modern Chrome-fingerprint REALITY ClientHello offering
// both X25519MLKEM768 (0x11ec) and X25519 (0x001d) key shares, padded to >= 512B.
std::optional<ClientHelloOffer> build_client_offer(
    const std::array<uint8_t, 32>& server_public_key,
    const std::array<uint8_t, kShortIdLength>& short_id,
    const std::string& server_name,
    const std::vector<std::string>& alpn_protocols,
    uint32_t unix_time,
    std::array<uint8_t, 3> client_ver = {26, 1, 0});

// Sharded, zero-false-positive, time-windowed anti-replay filter for
// authenticated REALITY ClientHello 32-byte `session_id` values.
// Only consulted AFTER cryptographic AES-256-GCM `open_session_auth`, timestamp,
// and shortId checks succeed, so unauthenticated probes cannot insert or evict
// entries. Replayed `session_id`s return false so the server transparently falls
// back to `dest` (matching XTLS/REALITY GlobalSessionIdCache behavior).
class RealityReplayFilter {
public:
    static constexpr size_t kNumShards = 16;
    static constexpr size_t kMaxPerShard = 4096;  // 65,536 total bounded entries

    explicit RealityReplayFilter(uint32_t window_sec = 2 * 3600 + 60) noexcept
        : window_sec_(window_sec) {}

    bool check_and_record(const uint8_t session_id[32], uint32_t now_sec);

private:
    using SidKey = std::array<uint8_t, 32>;

    struct SidKeyHash {
        size_t operator()(const SidKey& k) const noexcept;
    };

    struct Entry {
        SidKey sid{};
        uint64_t expire_sec{0};
    };

    struct alignas(64) Shard {
        std::mutex mu;
        FlatHashMap<SidKey, uint64_t, SidKeyHash> seen;
        std::vector<Entry> ring;
        size_t ring_head{0};
        size_t ring_size{0};
    };

    uint32_t window_sec_;
    std::array<Shard, kNumShards> shards_{};
};

}  // namespace kerlico::vless::reality
