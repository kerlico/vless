#include "reality.hpp"

#include <openssl/aead.h>
#include <openssl/curve25519.h>
#include <openssl/hkdf.h>
#include <openssl/digest.h>
#include <openssl/sha.h>

#include <cstring>

namespace kerlico::vless::reality {

namespace {

// Base64url/base64 decode (Xray keys use URL-safe alphabet without padding;
// accept standard too).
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
    int buffer = 0, bits = 0;
    for (char c : text) {
        if (c == '=' || c == '\n' || c == '\r') continue;
        int value = b64_value(c);
        if (value < 0) return std::nullopt;
        buffer = (buffer << 6) | value;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(uint8_t(buffer >> bits));
        }
    }
    return out;
}

// TLS extension walking on the ClientHello body (after the 4-byte handshake
// header): random(32) + session_id + cipher_suites + compression + exts.
struct HelloParts {
    std::array<uint8_t, 32> random{};
    std::vector<uint8_t> session_id;
    std::string server_name;
    std::vector<uint8_t> x25519_share;
};

std::optional<HelloParts> walk_hello(const uint8_t* body, size_t body_length) {
    HelloParts parts;
    size_t at = 0;
    auto need = [&](size_t n) { return at + n <= body_length; };
    if (!need(32 + 1)) return std::nullopt;
    std::memcpy(parts.random.data(), body + at, 32);
    at += 32;
    uint8_t session_length = body[at++];
    if (!need(session_length)) return std::nullopt;
    parts.session_id.assign(body + at, body + at + session_length);
    at += session_length;

    // cipher suites
    if (!need(2)) return std::nullopt;
    size_t cipher_length = (size_t(body[at]) << 8) | body[at + 1];
    at += 2 + cipher_length;
    if (!need(1)) return std::nullopt;
    uint8_t compression_length = body[at++];
    if (!need(compression_length)) return std::nullopt;
    at += compression_length;

    // extensions
    if (!need(2)) return std::nullopt;
    size_t extensions_end = at + 2 + ((size_t(body[at]) << 8) | body[at + 1]);
    at += 2;
    while (at + 4 <= extensions_end) {
        uint16_t type = uint16_t((body[at] << 8) | body[at + 1]);
        uint16_t length = uint16_t((body[at + 2] << 8) | body[at + 3]);
        at += 4;
        if (at + length > extensions_end) return std::nullopt;
        const uint8_t* ext = body + at;
        size_t ext_length = length;
        if (type == 0) {  // server_name
            if (ext_length >= 5) {
                size_t list_len = (size_t(ext[0]) << 8) | ext[1];
                if (list_len + 2 == ext_length && ext[2] == 0) {
                    size_t name_len = (size_t(ext[3]) << 8) | ext[4];
                    if (5 + name_len <= ext_length) {
                        parts.server_name.assign(reinterpret_cast<const char*>(ext) + 5,
                                                 name_len);
                    }
                }
            }
        } else if (type == 51) {  // key_share (RFC 8446)
            size_t inner = 2;  // client shares list length
            if (ext_length >= 2) {
                size_t list_end = 2 + ((size_t(ext[0]) << 8) | ext[1]);
                while (inner + 4 <= list_end && inner + 4 <= ext_length) {
                    uint16_t group = uint16_t((ext[inner] << 8) | ext[inner + 1]);
                    uint16_t key_len = uint16_t((ext[inner + 2] << 8) | ext[inner + 3]);
                    inner += 4;
                    if (inner + key_len > ext_length) break;
                    if (group == 0x001d && key_len == 32) {  // x25519
                        parts.x25519_share.assign(ext + inner, ext + inner + key_len);
                    }
                    inner += key_len;
                }
            }
        }
        at += length;
    }
    return parts;
}

}  // namespace

std::optional<ClientHello> parse_client_hello(const uint8_t* data, size_t length) {
    // A TLS record: type(1)=0x16, version(2), length(2), then the handshake.
    if (length < 5) return std::nullopt;
    if (data[0] != 0x16) return std::nullopt;
    size_t record_length = (size_t(data[3]) << 8) | data[4];
    if (length < 5 + record_length) return std::nullopt;  // need more data

    const uint8_t* record = data + 5;
    if (record_length < 4) return std::nullopt;
    if (record[0] != 0x01) return std::nullopt;  // ClientHello
    size_t body_length = (size_t(record[1]) << 16) | (size_t(record[2]) << 8) | record[3];
    if (body_length + 4 > record_length) return std::nullopt;

    auto parts = walk_hello(record + 4, body_length);
    if (!parts.has_value()) return std::nullopt;

    ClientHello hello;
    hello.raw.assign(record, record + 4 + body_length);
    hello.random = parts->random;
    hello.session_id = std::move(parts->session_id);
    hello.server_name = std::move(parts->server_name);
    hello.x25519_share = std::move(parts->x25519_share);
    return hello;
}

std::optional<std::array<uint8_t, 32>> x25519_shared(
    const std::array<uint8_t, 32>& private_key,
    const std::array<uint8_t, 32>& peer_public) {
    std::array<uint8_t, 32> out{};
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
         shared_secret.size(), client_random_20, 20, kInfo, sizeof kInfo - 1);
    return out;
}

std::optional<DecodedAuth> open_session_auth(
    const std::array<uint8_t, kAuthKeyLength>& auth_key,
    const std::array<uint8_t, 32>& client_random,
    const std::vector<uint8_t>& sealed_session_id,
    const std::vector<uint8_t>& client_hello_raw) {
    // The client seals a 16-byte plaintext (ver 3 + reserved 1 + time 4 +
    // short_id 8) into the 32-byte session_id (16 ciphertext + 16 tag)
    // with AES-256-GCM (the full 32-byte AuthKey), nonce = random[20:32].
    // The AAD is the ClientHello message with the session-id area ZEROED:
    // the client builds the raw with a zero session before sealing (its
    // copy into Raw precedes the auth fields), so the server reproduces
    // the same AAD by zeroing the sealed bytes out of the received raw.
    if (sealed_session_id.size() != 32) return std::nullopt;
    if (client_hello_raw.size() < 4 + 32 + 1 + 32) return std::nullopt;

    std::vector<uint8_t> aad = client_hello_raw;
    std::fill(aad.begin() + 37, aad.begin() + 37 + 32, 0);

    std::vector<uint8_t> plain(16);
    EVP_AEAD_CTX ctx;
    if (EVP_AEAD_CTX_init(&ctx, EVP_aead_aes_256_gcm(), auth_key.data(),
                          kAuthKeyLength, 0, nullptr) != 1) {
        return std::nullopt;
    }
    size_t out_length = 0;
    int ok = EVP_AEAD_CTX_open(&ctx, plain.data(), &out_length, plain.size(),
                               client_random.data() + 20, 12,
                               sealed_session_id.data(), sealed_session_id.size(),
                               aad.data(), aad.size());
    EVP_AEAD_CTX_cleanup(&ctx);
    if (ok != 1 || out_length != 16) return std::nullopt;

    DecodedAuth decoded;
    std::memcpy(decoded.client_ver.data(), plain.data(), 3);
    decoded.unix_time = (uint32_t(plain[3]) << 24) | (uint32_t(plain[4]) << 16) |
                        (uint32_t(plain[5]) << 8) | plain[6];
    std::memcpy(decoded.short_id.data(), plain.data() + 7, kShortIdLength);
    return decoded;
}

std::optional<std::array<uint8_t, 32>> parse_private_key(const std::string& text) {
    auto bytes = b64_decode(text);
    if (!bytes.has_value() || bytes->size() != 32) return std::nullopt;
    std::array<uint8_t, 32> out{};
    std::memcpy(out.data(), bytes->data(), 32);
    return out;
}

}  // namespace kerlico::vless::reality
