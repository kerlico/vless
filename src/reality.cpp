#include "reality.hpp"

#include <openssl/aead.h>
#include <openssl/crypto.h>
#include <openssl/curve25519.h>
#include <openssl/digest.h>
#include <openssl/hkdf.h>
#include <openssl/mlkem.h>
#include <openssl/sha.h>

#include <algorithm>
#include <arpa/inet.h>
#include <cstring>
#include <sys/random.h>

namespace kerlico::vless::reality {

namespace {

int b64_value(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-' || c == '+') return 62;
    if (c == '_' || c == '/') return 63;
    return -1;
}

std::optional<std::vector<uint8_t>> b64_decode(const std::string& text) {
    std::vector<uint8_t> out;
    int buffer = 0;
    int bits = 0;
    for (char c : text) {
        if (c == '=' || c == '\n' || c == '\r' || c == ' ' || c == '\t') continue;
        int value = b64_value(c);
        if (value < 0) return std::nullopt;
        buffer = (buffer << 6) | value;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<uint8_t>((buffer >> bits) & 0xFF));
        }
    }
    return out;
}

int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool is_ip_literal(const std::string& host) {
    if (host.empty()) return false;
    in_addr v4{};
    if (::inet_pton(AF_INET, host.c_str(), &v4) == 1) return true;
    in6_addr v6{};
    if (::inet_pton(AF_INET6, host.c_str(), &v6) == 1) return true;
    return false;
}

// Walks the ClientHello handshake body (starting right after the 4-byte
// handshake header: legacy_version(2) | random(32) | session_id | suites |
// compression | extensions).
bool walk_hello_body(const uint8_t* body, size_t body_length, ClientHello& out) {
    size_t at = 0;
    auto need = [&](size_t n) { return at + n <= body_length; };

    // legacy_version (2 bytes: 0x03 0x03 for TLS 1.2/1.3, 0x03 0x01..0x03)
    if (!need(2 + 32 + 1)) return false;
    if (body[0] != 0x03 || body[1] < 0x01 || body[1] > 0x04) return false;
    at += 2;

    std::memcpy(out.random.data(), body + at, 32);
    at += 32;

    uint8_t session_length = body[at++];
    if (session_length > 32 || !need(session_length)) return false;
    out.session_id.assign(body + at, body + at + session_length);
    at += session_length;

    // cipher_suites
    if (!need(2)) return false;
    size_t cipher_length = (size_t(body[at]) << 8) | body[at + 1];
    at += 2;
    if (cipher_length == 0 || (cipher_length & 1) != 0 || !need(cipher_length)) {
        return false;
    }
    out.cipher_suites.reserve(cipher_length / 2);
    for (size_t i = 0; i < cipher_length; i += 2) {
        out.cipher_suites.push_back(
            static_cast<uint16_t>((uint16_t(body[at + i]) << 8) | body[at + i + 1]));
    }
    at += cipher_length;

    // legacy_compression_methods
    if (!need(1)) return false;
    uint8_t compression_length = body[at++];
    if (compression_length == 0 || !need(compression_length)) return false;
    at += compression_length;

    if (at == body_length) return false;  // TLS 1.3 requires extensions (supported_versions)
    if (!need(2)) return false;
    size_t ext_total = (size_t(body[at]) << 8) | body[at + 1];
    at += 2;
    if (at + ext_total != body_length) return false;

    std::vector<uint8_t> first_x25519;
    std::vector<uint16_t> seen_ext_types;
    seen_ext_types.reserve(24);
    bool has_tls13_version = false;

    size_t extensions_end = at + ext_total;
    while (at < extensions_end) {
        if (at + 4 > extensions_end) return false;
        uint16_t type = static_cast<uint16_t>((uint16_t(body[at]) << 8) | body[at + 1]);
        uint16_t length = static_cast<uint16_t>((uint16_t(body[at + 2]) << 8) | body[at + 3]);
        at += 4;
        if (at + length > extensions_end) return false;
        // RFC 8446 §4.2: at most one extension of each type per extension block.
        if (std::find(seen_ext_types.begin(), seen_ext_types.end(), type) !=
            seen_ext_types.end()) {
            return false;
        }
        seen_ext_types.push_back(type);
        const uint8_t* ext = body + at;
        size_t ext_length = length;

        if (type == 0x0000) {  // server_name (RFC 6066 §3)
            if (ext_length < 2) return false;
            size_t list_len = (size_t(ext[0]) << 8) | ext[1];
            if (list_len == 0 || list_len + 2 != ext_length) return false;
            bool seen_host_name = false;
            size_t pos = 2;
            while (pos < ext_length) {
                if (pos + 3 > ext_length) return false;
                uint8_t name_type = ext[pos];
                size_t name_len = (size_t(ext[pos + 1]) << 8) | ext[pos + 2];
                pos += 3;
                if (name_len == 0 || pos + name_len > ext_length) return false;
                if (name_type == 0) {
                    if (seen_host_name) return false;
                    seen_host_name = true;
                    out.server_name.assign(reinterpret_cast<const char*>(ext + pos), name_len);
                }
                pos += name_len;
            }
        } else if (type == 0x0010) {  // ALPN
            if (ext_length < 2) return false;
            size_t list_len = (size_t(ext[0]) << 8) | ext[1];
            if (list_len == 0 || list_len + 2 != ext_length) return false;
            size_t pos = 2;
            while (pos < ext_length) {
                uint8_t plen = ext[pos++];
                if (plen == 0 || pos + plen > ext_length) return false;
                out.alpn_protocols.emplace_back(reinterpret_cast<const char*>(ext + pos), plen);
                pos += plen;
            }
        } else if (type == 0x002b) {  // supported_versions (RFC 8446 §4.2.1)
            if (ext_length < 3) return false;
            uint8_t versions_len = ext[0];
            if (versions_len < 2 || (versions_len & 1) != 0 ||
                size_t(1) + versions_len != ext_length) {
                return false;
            }
            for (size_t pos = 1; pos < ext_length; pos += 2) {
                if (ext[pos] == 0x03 && ext[pos + 1] == 0x04) {
                    has_tls13_version = true;
                }
            }
        } else if (type == 0x002d) {  // psk_key_exchange_modes (RFC 8446 §4.2.9)
            if (ext_length < 2) return false;
            uint8_t modes_len = ext[0];
            if (modes_len == 0 || size_t(1) + modes_len != ext_length) return false;
            for (size_t pos = 1; pos < ext_length; ++pos) {
                if (ext[pos] == 0x01) {
                    out.offers_psk_dhe_ke = true;
                }
            }
        } else if (type == 0x0033) {  // key_share (RFC 8446 §4.2.8)
            if (ext_length < 2) return false;
            size_t shares_len = (size_t(ext[0]) << 8) | ext[1];
            if (2 + shares_len != ext_length) return false;
            std::vector<uint16_t> seen_groups;
            size_t inner = 2;
            while (inner < ext_length) {
                if (inner + 4 > ext_length) return false;
                uint16_t group =
                    static_cast<uint16_t>((uint16_t(ext[inner]) << 8) | ext[inner + 1]);
                uint16_t key_len =
                    static_cast<uint16_t>((uint16_t(ext[inner + 2]) << 8) | ext[inner + 3]);
                inner += 4;
                if (inner + key_len > ext_length) return false;
                // RFC 8446 §4.2.8: clients must not offer multiple KeyShareEntry
                // values for the same group.
                if (std::find(seen_groups.begin(), seen_groups.end(), group) !=
                    seen_groups.end()) {
                    return false;
                }
                seen_groups.push_back(group);
                if (group == 0x11ec) {
                    if (key_len != 1216) return false;
                    // X25519MLKEM768: [0..1184] = ML-KEM-768 pub, [1184..1216] = X25519 pub.
                    out.mlkem768_share.assign(ext + inner, ext + inner + 1216);
                } else if (group == 0x001d) {
                    if (key_len != 32) return false;
                    first_x25519.assign(ext + inner, ext + inner + 32);
                }
                inner += key_len;
            }
        }
        at += length;
    }

    if (!has_tls13_version) return false;

    out.standalone_x25519_share = first_x25519;
    out.alt_x25519_share.clear();

    // Strict single-preferred-share selection (XTLS/REALITY 8cdf7bf9c7):
    //   1. If X25519 (0x001d) is offered (alone or alongside 0x11ec), use ONLY
    //      the 0x001d share for REALITY authentication.
    //   2. Otherwise, if X25519MLKEM768 (0x11ec) is offered alone, use its
    //      trailing 32-byte X25519 component ([1184..1216]).
    if (!first_x25519.empty()) {
        out.x25519_share = first_x25519;
    } else if (!out.mlkem768_share.empty()) {
        out.x25519_share.assign(out.mlkem768_share.begin() + 1184,
                                out.mlkem768_share.end());
    }

    return true;
}

void push_ext(std::vector<uint8_t>& exts, uint16_t type, const uint8_t* data, size_t len) {
    exts.push_back(static_cast<uint8_t>(type >> 8));
    exts.push_back(static_cast<uint8_t>(type));
    exts.push_back(static_cast<uint8_t>(len >> 8));
    exts.push_back(static_cast<uint8_t>(len));
    if (data != nullptr && len > 0) {
        exts.insert(exts.end(), data, data + len);
    }
}

}  // namespace

HelloParseStatus try_parse_client_hello(const uint8_t* data, size_t length,
                                        ClientHello& out) {
    out = ClientHello{};
    if (length == 0) return HelloParseStatus::NeedMore;
    if (data == nullptr) return HelloParseStatus::Invalid;
    if (data[0] != 0x16) return HelloParseStatus::Invalid;
    if (length >= 2 && data[1] != 0x03) return HelloParseStatus::Invalid;
    if (length >= 3 && (data[2] < 0x01 || data[2] > 0x03)) return HelloParseStatus::Invalid;

    std::vector<uint8_t> hs;
    size_t wire_pos = 0;
    while (wire_pos < length) {
        if (length - wire_pos < 5) return HelloParseStatus::NeedMore;
        if (data[wire_pos] != 0x16 || data[wire_pos + 1] != 0x03 ||
            data[wire_pos + 2] < 0x01 || data[wire_pos + 2] > 0x03) {
            return HelloParseStatus::Invalid;
        }
        size_t rec_len = (size_t(data[wire_pos + 3]) << 8) | data[wire_pos + 4];
        if (rec_len == 0 || rec_len > 16384) return HelloParseStatus::Invalid;
        if (length - wire_pos < 5 + rec_len) return HelloParseStatus::NeedMore;

        hs.insert(hs.end(), data + wire_pos + 5, data + wire_pos + 5 + rec_len);
        wire_pos += 5 + rec_len;
        if (hs.size() > 65535) return HelloParseStatus::Invalid;

        if (!hs.empty() && hs[0] != 0x01) return HelloParseStatus::Invalid;
        if (hs.size() >= 4) {
            size_t body_len = (size_t(hs[1]) << 16) | (size_t(hs[2]) << 8) | hs[3];
            if (body_len > 65531) return HelloParseStatus::Invalid;
            if (hs.size() > 4 + body_len) return HelloParseStatus::Invalid;
            if (hs.size() == 4 + body_len) {
                if (!walk_hello_body(hs.data() + 4, body_len, out)) {
                    return HelloParseStatus::Invalid;
                }
                out.raw = std::move(hs);
                out.wire_consumed = wire_pos;
                return HelloParseStatus::Ok;
            }
        }
    }
    return HelloParseStatus::NeedMore;
}

std::optional<ClientHello> parse_client_hello(const uint8_t* data, size_t length) {
    ClientHello hello;
    if (try_parse_client_hello(data, length, hello) != HelloParseStatus::Ok) {
        return std::nullopt;
    }
    return hello;
}

std::optional<std::array<uint8_t, 32>> x25519_shared(
    const std::array<uint8_t, 32>& private_key,
    const std::array<uint8_t, 32>& peer_public) {
    std::array<uint8_t, 32> out{};
    // BoringSSL X25519 returns 0 when the shared secret is all-zero (low-order point).
    if (X25519(out.data(), private_key.data(), peer_public.data()) != 1) {
        return std::nullopt;
    }
    return out;
}

std::array<uint8_t, kAuthKeyLength> derive_auth_key(
    const std::array<uint8_t, 32>& shared_secret,
    const uint8_t* client_random_20) {
    std::array<uint8_t, kAuthKeyLength> out{};
    static const uint8_t kInfo[] = "REALITY";
    HKDF(out.data(), out.size(), EVP_sha256(), shared_secret.data(),
         shared_secret.size(), client_random_20, 20, kInfo, sizeof(kInfo) - 1);
    return out;
}

std::optional<DecodedAuth> open_session_auth(
    const std::array<uint8_t, kAuthKeyLength>& auth_key,
    const std::array<uint8_t, 32>& client_random,
    const std::vector<uint8_t>& sealed_session_id,
    const std::vector<uint8_t>& client_hello_raw) {
    // ClientHello layout:
    //   [0]      handshake type (0x01)
    //   [1..4]   u24 body length
    //   [4..6]   legacy_version (0x03, 0x03)
    //   [6..38]  random (32 bytes)
    //   [38]     session_id length (32)
    //   [39..71] session_id (32 bytes = 16B ciphertext + 16B tag)
    //
    // Plaintext layout (16 bytes, matching xtls/reality):
    //   [0..3]   client version (3 bytes)
    //   [3]      reserved / zero (1 byte)
    //   [4..8]   unix timestamp (uint32 big-endian)
    //   [8..16]  short_id (8 bytes)
    if (sealed_session_id.size() != 32) return std::nullopt;
    if (client_hello_raw.size() < 71 || client_hello_raw[38] != 32) {
        return std::nullopt;
    }

    std::vector<uint8_t> aad = client_hello_raw;
    std::fill(aad.begin() + 39, aad.begin() + 39 + 32, 0);

    uint8_t plain[16]{};
    EVP_AEAD_CTX ctx;
    if (EVP_AEAD_CTX_init(&ctx, EVP_aead_aes_256_gcm(), auth_key.data(),
                          kAuthKeyLength, 0, nullptr) != 1) {
        return std::nullopt;
    }
    size_t out_length = 0;
    int ok = EVP_AEAD_CTX_open(&ctx, plain, &out_length, sizeof(plain),
                               client_random.data() + 20, 12,
                               sealed_session_id.data(), sealed_session_id.size(),
                               aad.data(), aad.size());
    EVP_AEAD_CTX_cleanup(&ctx);
    if (ok != 1 || out_length != 16) {
        OPENSSL_cleanse(plain, sizeof(plain));
        return std::nullopt;
    }

    DecodedAuth decoded;
    std::memcpy(decoded.client_ver.data(), plain, 3);
    decoded.unix_time = (uint32_t(plain[4]) << 24) | (uint32_t(plain[5]) << 16) |
                        (uint32_t(plain[6]) << 8) | uint32_t(plain[7]);
    std::memcpy(decoded.short_id.data(), plain + 8, kShortIdLength);
    OPENSSL_cleanse(plain, sizeof(plain));
    return decoded;
}

std::optional<std::array<uint8_t, 32>> seal_session_auth(
    const std::array<uint8_t, kAuthKeyLength>& auth_key,
    const std::array<uint8_t, 32>& client_random,
    const DecodedAuth& auth,
    const std::vector<uint8_t>& client_hello_zero_sid) {
    if (client_hello_zero_sid.size() < 71 || client_hello_zero_sid[38] != 32) {
        return std::nullopt;
    }
    uint8_t plain[16] = {0};
    std::memcpy(plain, auth.client_ver.data(), 3);
    plain[3] = 0;
    plain[4] = static_cast<uint8_t>(auth.unix_time >> 24);
    plain[5] = static_cast<uint8_t>(auth.unix_time >> 16);
    plain[6] = static_cast<uint8_t>(auth.unix_time >> 8);
    plain[7] = static_cast<uint8_t>(auth.unix_time);
    std::memcpy(plain + 8, auth.short_id.data(), kShortIdLength);

    std::array<uint8_t, 32> sealed{};
    EVP_AEAD_CTX ctx;
    if (EVP_AEAD_CTX_init(&ctx, EVP_aead_aes_256_gcm(), auth_key.data(),
                          kAuthKeyLength, 0, nullptr) != 1) {
        return std::nullopt;
    }
    size_t out_length = 0;
    int ok = EVP_AEAD_CTX_seal(&ctx, sealed.data(), &out_length, sealed.size(),
                               client_random.data() + 20, 12, plain, sizeof(plain),
                               client_hello_zero_sid.data(),
                               client_hello_zero_sid.size());
    EVP_AEAD_CTX_cleanup(&ctx);
    OPENSSL_cleanse(plain, sizeof(plain));
    if (ok != 1 || out_length != 32) return std::nullopt;
    return sealed;
}

std::optional<std::array<uint8_t, 32>> parse_private_key(const std::string& text) {
    auto bytes = b64_decode(text);
    if (!bytes.has_value()) return std::nullopt;
    if (bytes->size() != 32) {
        if (!bytes->empty()) OPENSSL_cleanse(bytes->data(), bytes->size());
        return std::nullopt;
    }
    std::array<uint8_t, 32> out{};
    std::memcpy(out.data(), bytes->data(), 32);
    OPENSSL_cleanse(bytes->data(), bytes->size());
    return out;
}

std::string encode_base64url(const uint8_t* data, size_t length) {
    static const char* kAlphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    uint32_t acc = 0;
    int bits = 0;
    for (size_t i = 0; i < length; ++i) {
        acc = (acc << 8) | data[i];
        bits += 8;
        while (bits >= 6) {
            bits -= 6;
            out.push_back(kAlphabet[(acc >> bits) & 0x3Fu]);
        }
    }
    if (bits > 0) {
        out.push_back(kAlphabet[(acc << (6 - bits)) & 0x3Fu]);
    }
    return out;
}

std::optional<std::array<uint8_t, kShortIdLength>> parse_short_id(
    const std::string& hex_text) {
    if (hex_text.size() > 16 || (hex_text.size() & 1) != 0) {
        return std::nullopt;
    }
    std::array<uint8_t, kShortIdLength> out{};
    size_t nbytes = hex_text.size() / 2;
    for (size_t i = 0; i < nbytes; ++i) {
        int hi = hex_nibble(hex_text[2 * i]);
        int lo = hex_nibble(hex_text[2 * i + 1]);
        if (hi < 0 || lo < 0) return std::nullopt;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return out;
}

ClientHelloOffer::~ClientHelloOffer() {
    OPENSSL_cleanse(auth_key.data(), auth_key.size());
    OPENSSL_cleanse(x25519_private.data(), x25519_private.size());
    OPENSSL_cleanse(mlkem768_x25519_private.data(),
                    mlkem768_x25519_private.size());
    OPENSSL_cleanse(mlkem768_seed.data(), mlkem768_seed.size());
}

std::optional<ClientHelloOffer> build_client_offer(
    const std::array<uint8_t, 32>& server_public_key,
    const std::array<uint8_t, kShortIdLength>& short_id,
    const std::string& server_name,
    const std::vector<std::string>& alpn_protocols,
    uint32_t unix_time,
    std::array<uint8_t, 3> client_ver) {
    if (server_name.size() > 255) return std::nullopt;
    ClientHelloOffer offer;
    offer.alpn_protocols = alpn_protocols;

    std::array<uint8_t, 32> x25519_pub{};
    X25519_keypair(x25519_pub.data(), offer.x25519_private.data());

    // Independent ephemeral X25519 keypair for the 0x11ec hybrid share so
    // 0x11ec[1184..1216] never duplicates the 0x001d public key on the wire.
    std::array<uint8_t, 32> hybrid_x25519_pub{};
    X25519_keypair(hybrid_x25519_pub.data(), offer.mlkem768_x25519_private.data());

    uint8_t mlkem_pub[MLKEM768_PUBLIC_KEY_BYTES];
    MLKEM768_private_key mlkem_priv;
    MLKEM768_generate_key(mlkem_pub, offer.mlkem768_seed.data(), &mlkem_priv);
    OPENSSL_cleanse(&mlkem_priv, sizeof(mlkem_priv));

    auto shared = x25519_shared(offer.x25519_private, server_public_key);
    if (!shared.has_value()) return std::nullopt;

    std::array<uint8_t, 32> random{};
    if (::getentropy(random.data(), random.size()) != 0) {
        OPENSSL_cleanse(shared->data(), shared->size());
        return std::nullopt;
    }
    offer.auth_key = derive_auth_key(*shared, random.data());
    OPENSSL_cleanse(shared->data(), shared->size());

    // Randomize RFC 8701 GREASE values (0x?a?a) per connection.
    uint8_t grease_rng[5]{};
    if (::getentropy(grease_rng, sizeof(grease_rng)) != 0) return std::nullopt;
    auto make_grease = [](uint8_t r) -> uint16_t {
        uint8_t hi = static_cast<uint8_t>((r & 0xF0u) | 0x0Au);
        return static_cast<uint16_t>((uint16_t(hi) << 8) | hi);
    };
    const uint16_t grease_cipher = make_grease(grease_rng[0]);
    const uint16_t grease_ext1 = make_grease(grease_rng[1]);
    uint16_t grease_ext2 = make_grease(grease_rng[2]);
    if (grease_ext2 == grease_ext1) {
        grease_ext2 = make_grease(static_cast<uint8_t>(grease_rng[2] + 0x10u));
    }
    const uint16_t grease_group = make_grease(grease_rng[3]);
    const uint16_t grease_version = make_grease(grease_rng[4]);

    std::vector<uint8_t>& hs = offer.handshake;
    hs.reserve(1600);
    // Handshake header placeholder (0x01 + u24 len) + legacy_version (0x0303)
    hs.insert(hs.end(), {0x01, 0x00, 0x00, 0x00, 0x03, 0x03});
    hs.insert(hs.end(), random.begin(), random.end());
    hs.push_back(32);
    hs.insert(hs.end(), 32, 0);  // zeroed session_id placeholder at [39..71]

    // Modern Chrome cipher suites list with randomized RFC 8701 GREASE
    const uint16_t kSuites[] = {
        grease_cipher, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030,
        0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
    };
    uint16_t suites_bytes = static_cast<uint16_t>(sizeof(kSuites));
    hs.push_back(static_cast<uint8_t>(suites_bytes >> 8));
    hs.push_back(static_cast<uint8_t>(suites_bytes));
    for (uint16_t s : kSuites) {
        hs.push_back(static_cast<uint8_t>(s >> 8));
        hs.push_back(static_cast<uint8_t>(s));
    }
    // legacy_compression_methods = {null}
    hs.push_back(0x01);
    hs.push_back(0x00);

    std::vector<uint8_t> exts;
    exts.reserve(1800);
    const uint8_t kZeroByte[] = {0x00};
    push_ext(exts, grease_ext1, nullptr, 0);

    std::vector<std::vector<uint8_t>> mid_exts;
    mid_exts.reserve(17);
    auto add_mid_ext = [&](uint16_t type, const uint8_t* data, size_t len) {
        std::vector<uint8_t> buf;
        buf.reserve(4 + len);
        push_ext(buf, type, data, len);
        mid_exts.push_back(std::move(buf));
    };

    if (!server_name.empty() && !is_ip_literal(server_name)) {
        std::vector<uint8_t> sni;
        uint16_t list_len = static_cast<uint16_t>(3 + server_name.size());
        sni.push_back(static_cast<uint8_t>(list_len >> 8));
        sni.push_back(static_cast<uint8_t>(list_len));
        sni.push_back(0x00);
        sni.push_back(static_cast<uint8_t>(server_name.size() >> 8));
        sni.push_back(static_cast<uint8_t>(server_name.size()));
        sni.insert(sni.end(), server_name.begin(), server_name.end());
        add_mid_ext(0x0000, sni.data(), sni.size());
    }

    add_mid_ext(0x0017, nullptr, 0);    // extended_master_secret
    add_mid_ext(0xff01, kZeroByte, 1);  // renegotiation_info

    const uint8_t kGroups[] = {0x00, 0x0a,
                               static_cast<uint8_t>(grease_group >> 8),
                               static_cast<uint8_t>(grease_group & 0xFF),
                               0x11, 0xec, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18};
    add_mid_ext(0x000a, kGroups, sizeof(kGroups));

    const uint8_t kEcFormats[] = {0x01, 0x00};
    add_mid_ext(0x000b, kEcFormats, sizeof(kEcFormats));
    add_mid_ext(0x0023, nullptr, 0);  // session_ticket

    bool offers_h2 = false;
    if (!alpn_protocols.empty()) {
        std::vector<uint8_t> alpn_body = {0x00, 0x00};
        for (const auto& proto : alpn_protocols) {
            if (proto.empty() || proto.size() > 255) return std::nullopt;
            if (alpn_body.size() - 2 + 1 + proto.size() > 65535) {
                return std::nullopt;
            }
            if (proto == "h2") offers_h2 = true;
            alpn_body.push_back(static_cast<uint8_t>(proto.size()));
            alpn_body.insert(alpn_body.end(), proto.begin(), proto.end());
        }
        uint16_t list_len = static_cast<uint16_t>(alpn_body.size() - 2);
        alpn_body[0] = static_cast<uint8_t>(list_len >> 8);
        alpn_body[1] = static_cast<uint8_t>(list_len);
        add_mid_ext(0x0010, alpn_body.data(), alpn_body.size());
    }

    const uint8_t kStatusReq[] = {0x01, 0x00, 0x00, 0x00, 0x00};
    add_mid_ext(0x0005, kStatusReq, sizeof(kStatusReq));

    const uint8_t kSigAlgs[] = {0x00, 0x12, 0x04, 0x03, 0x08, 0x04, 0x04,
                                0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01,
                                0x08, 0x06, 0x06, 0x01, 0x08, 0x07};
    add_mid_ext(0x000d, kSigAlgs, sizeof(kSigAlgs));
    add_mid_ext(0x0012, nullptr, 0);  // signed_certificate_timestamp

    // key_share: GREASE(grease_group, 1B) + X25519MLKEM768(0x11ec, 1216B) + X25519(0x001d, 32B)
    {
        std::vector<uint8_t> shares;
        shares.reserve(2 + 5 + 4 + 1216 + 4 + 32);
        shares.push_back(0);
        shares.push_back(0);
        shares.insert(shares.end(),
                      {static_cast<uint8_t>(grease_group >> 8),
                       static_cast<uint8_t>(grease_group & 0xFF), 0x00, 0x01, 0x00});
        uint16_t hlen = 1216;
        shares.insert(shares.end(),
                      {0x11, 0xec, static_cast<uint8_t>(hlen >> 8),
                       static_cast<uint8_t>(hlen)});
        shares.insert(shares.end(), mlkem_pub, mlkem_pub + MLKEM768_PUBLIC_KEY_BYTES);
        shares.insert(shares.end(), hybrid_x25519_pub.begin(), hybrid_x25519_pub.end());
        shares.insert(shares.end(), {0x00, 0x1d, 0x00, 0x20});
        shares.insert(shares.end(), x25519_pub.begin(), x25519_pub.end());

        uint16_t list_len = static_cast<uint16_t>(shares.size() - 2);
        shares[0] = static_cast<uint8_t>(list_len >> 8);
        shares[1] = static_cast<uint8_t>(list_len);
        add_mid_ext(0x0033, shares.data(), shares.size());
    }

    const uint8_t kPskModes[] = {0x01, 0x01};
    add_mid_ext(0x002d, kPskModes, sizeof(kPskModes));

    const uint8_t kSupVers[] = {0x06,
                                static_cast<uint8_t>(grease_version >> 8),
                                static_cast<uint8_t>(grease_version & 0xFF),
                                0x03, 0x04, 0x03, 0x03};
    add_mid_ext(0x002b, kSupVers, sizeof(kSupVers));

    // RFC 8879 compress_certificate: Brotli (0x0002), matching Chrome / uTLS so
    // Brotli-capable targets emit compressed certificate flight sizes.
    const uint8_t kCompressCert[] = {0x02, 0x00, 0x02};
    add_mid_ext(0x001b, kCompressCert, sizeof(kCompressCert));

    // Chrome application_settings (ALPS, 0x44cd) for HTTP/2.
    if (offers_h2) {
        const uint8_t kAlpsH2[] = {0x00, 0x03, 0x02, 'h', '2'};
        add_mid_ext(0x44cd, kAlpsH2, sizeof(kAlpsH2));
    }

    // RFC 9849 §6.2 GREASE Outer ECHClientHello (0xfe0d) with Chrome payload sizing.
    {
        uint8_t ech_hdr_rng[2]{};
        if (::getentropy(ech_hdr_rng, sizeof(ech_hdr_rng)) != 0) return std::nullopt;
        const size_t ech_payload_len = 144 + 32 * (ech_hdr_rng[0] & 0x03u);
        std::vector<uint8_t> ech(10 + 32 + ech_payload_len);
        ech[0] = 0x00;  // outer ECHClientHello
        ech[1] = 0x00;
        ech[2] = 0x01;  // HKDF-SHA256
        ech[3] = 0x00;
        ech[4] = 0x01;  // AES-128-GCM
        ech[5] = ech_hdr_rng[1];  // config_id
        ech[6] = 0x00;
        ech[7] = 0x20;  // 32-byte DHKEM(X25519) enc
        if (::getentropy(ech.data() + 8, 32) != 0) return std::nullopt;
        ech[40] = static_cast<uint8_t>((ech_payload_len >> 8) & 0xFF);
        ech[41] = static_cast<uint8_t>(ech_payload_len & 0xFF);
        size_t off = 0;
        while (off < ech_payload_len) {
            size_t chunk = std::min<size_t>(256, ech_payload_len - off);
            if (::getentropy(ech.data() + 42 + off, chunk) != 0) return std::nullopt;
            off += chunk;
        }
        add_mid_ext(0xfe0d, ech.data(), ech.size());
    }

    // Chrome 106+ randomizes non-GREASE extension order per ClientHello.
    if (mid_exts.size() > 1) {
        uint8_t shuf_rng[32]{};
        if (::getentropy(shuf_rng, mid_exts.size()) != 0) return std::nullopt;
        for (size_t i = mid_exts.size() - 1; i > 0; --i) {
            size_t j = shuf_rng[i] % (i + 1);
            if (i != j) mid_exts[i].swap(mid_exts[j]);
        }
    }
    for (const auto& e : mid_exts) {
        exts.insert(exts.end(), e.begin(), e.end());
    }

    push_ext(exts, grease_ext2, kZeroByte, 1);

    size_t projected_rec_len = 5 + hs.size() + 2 + exts.size();
    if (projected_rec_len < 512) {
        size_t need = 512 - projected_rec_len;
        size_t pad_body = need > 4 ? (need - 4) : 0;
        std::vector<uint8_t> pad(pad_body, 0);
        push_ext(exts, 0x0015, pad.data(), pad.size());
    }

    if (exts.size() > 65535) return std::nullopt;
    uint16_t exts_len = static_cast<uint16_t>(exts.size());
    hs.push_back(static_cast<uint8_t>(exts_len >> 8));
    hs.push_back(static_cast<uint8_t>(exts_len));
    hs.insert(hs.end(), exts.begin(), exts.end());
    if (hs.size() > 16384) return std::nullopt;

    uint32_t body_len = static_cast<uint32_t>(hs.size() - 4);
    hs[1] = static_cast<uint8_t>((body_len >> 16) & 0xFF);
    hs[2] = static_cast<uint8_t>((body_len >> 8) & 0xFF);
    hs[3] = static_cast<uint8_t>(body_len & 0xFF);

    DecodedAuth auth;
    auth.client_ver = client_ver;
    auth.unix_time = unix_time;
    auth.short_id = short_id;
    auto sealed_sid = seal_session_auth(offer.auth_key, random, auth, hs);
    if (!sealed_sid.has_value()) return std::nullopt;
    std::memcpy(hs.data() + 39, sealed_sid->data(), 32);

    offer.record.reserve(5 + hs.size());
    offer.record.push_back(0x16);
    offer.record.push_back(0x03);
    offer.record.push_back(0x01);
    offer.record.push_back(static_cast<uint8_t>(hs.size() >> 8));
    offer.record.push_back(static_cast<uint8_t>(hs.size()));
    offer.record.insert(offer.record.end(), hs.begin(), hs.end());
    return offer;
}

size_t RealityReplayFilter::SidKeyHash::operator()(const SidKey& k) const noexcept {
    uint64_t w0 = 0, w1 = 0, w2 = 0, w3 = 0;
    std::memcpy(&w0, k.data(), 8);
    std::memcpy(&w1, k.data() + 8, 8);
    std::memcpy(&w2, k.data() + 16, 8);
    std::memcpy(&w3, k.data() + 24, 8);
    uint64_t h = w1 ^ (w2 * 0x9e3779b97f4a7c15ULL) ^
                 (w3 * 0xbf58476d1ce4e5b9ULL) ^ (w0 >> 7);
    h ^= h >> 30;
    h *= 0xbf58476d1ce4e5b9ULL;
    h ^= h >> 27;
    return static_cast<size_t>(h);
}

bool RealityReplayFilter::check_and_record(const uint8_t session_id[32],
                                           uint32_t now_sec) {
    uint64_t shard_word = 0;
    std::memcpy(&shard_word, session_id, sizeof(shard_word));
    Shard& sh = shards_[shard_word & (kNumShards - 1)];

    SidKey key;
    std::memcpy(key.data(), session_id, 32);
    const uint64_t now64 = static_cast<uint64_t>(now_sec);
    const uint64_t new_expire = now64 + static_cast<uint64_t>(window_sec_);

    std::lock_guard<std::mutex> lock(sh.mu);

    // 1. Reclaim expired entries from the FIFO ring head.
    while (sh.ring_size > 0) {
        const Entry& oldest = sh.ring[sh.ring_head];
        if (oldest.expire_sec > now64) break;
        if (uint64_t* cur = sh.seen.find(oldest.sid);
            cur != nullptr && *cur == oldest.expire_sec) {
            sh.seen.erase(oldest.sid);
        }
        sh.ring_head = (sh.ring_head + 1) & (sh.ring.size() - 1);
        --sh.ring_size;
    }
    if (sh.ring_size == 0 && sh.ring.size() > 256) {
        sh.ring.clear();
        sh.ring.shrink_to_fit();
        sh.ring_head = 0;
        sh.seen = FlatHashMap<SidKey, uint64_t, SidKeyHash>();
    }

    // 2. Reject active replay within window.
    if (uint64_t* existing = sh.seen.find(key)) {
        if (*existing > now64) {
            return false;
        }
    }

    // 3. Enforce hard per-shard capacity cap before appending.
    if (sh.ring_size >= kMaxPerShard) {
        const Entry& oldest = sh.ring[sh.ring_head];
        if (uint64_t* cur = sh.seen.find(oldest.sid);
            cur != nullptr && *cur == oldest.expire_sec) {
            sh.seen.erase(oldest.sid);
        }
        sh.ring_head = (sh.ring_head + 1) & (sh.ring.size() - 1);
        --sh.ring_size;
    }

    sh.seen.insert_or_assign(key, new_expire);

    // 4. Append to power-of-2 circular buffer.
    if (sh.ring_size == sh.ring.size()) {
        const size_t new_cap = sh.ring.empty() ? 64 : (sh.ring.size() * 2);
        std::vector<Entry> next(new_cap);
        const size_t mask = sh.ring.empty() ? 0 : (sh.ring.size() - 1);
        for (size_t i = 0; i < sh.ring_size; ++i) {
            next[i] = sh.ring[(sh.ring_head + i) & mask];
        }
        sh.ring.swap(next);
        sh.ring_head = 0;
    }
    const size_t tail = (sh.ring_head + sh.ring_size) & (sh.ring.size() - 1);
    sh.ring[tail] = Entry{key, new_expire};
    ++sh.ring_size;
    return true;
}

}  // namespace kerlico::vless::reality
