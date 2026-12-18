// REALITY auth core tests: ClientHello parsing, X25519+HKDF derivation,
// the sealed session_id roundtrip (seal with the client's algorithm, open
// with ours), and bad-key rejection.

#include "../reality.hpp"

#include <openssl/aead.h>
#include <openssl/curve25519.h>
#include <openssl/hkdf.h>

#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <sys/random.h>

using namespace kerlico::vless::reality;

namespace {

std::vector<uint8_t> build_client_hello(
    const std::array<uint8_t, 32>& random,
    const std::vector<uint8_t>& session_id,
    const std::string& server_name,
    const std::array<uint8_t, 32>& x25519_pub) {
    // handshake body: random, session, ciphers, compression, extensions
    std::vector<uint8_t> body;
    body.insert(body.end(), random.begin(), random.end());
    body.push_back(uint8_t(session_id.size()));
    body.insert(body.end(), session_id.begin(), session_id.end());
    body.push_back(0); body.push_back(2);           // cipher suites len
    body.push_back(0x13); body.push_back(0x01);     // TLS_AES_128_GCM_SHA256
    body.push_back(1);                              // compression methods
    body.push_back(0);                              // null compression

    std::vector<uint8_t> extensions;
    auto add_ext = [&](uint16_t type, const std::vector<uint8_t>& data) {
        extensions.push_back(uint8_t(type >> 8));
        extensions.push_back(uint8_t(type));
        extensions.push_back(uint8_t(data.size() >> 8));
        extensions.push_back(uint8_t(data.size()));
        extensions.insert(extensions.end(), data.begin(), data.end());
    };
    // server_name
    std::vector<uint8_t> sni;
    sni.push_back(0); sni.push_back(uint8_t(server_name.size() + 3));
    sni.push_back(0);
    sni.push_back(uint8_t(server_name.size() >> 8));
    sni.push_back(uint8_t(server_name.size()));
    sni.insert(sni.end(), server_name.begin(), server_name.end());
    add_ext(0, sni);
    // key_share: list(len) + entry(x25519, 32)
    std::vector<uint8_t> shares;
    std::vector<uint8_t> entry = {0x00, 0x1d, 0x00, 0x20};
    entry.insert(entry.end(), x25519_pub.begin(), x25519_pub.end());
    shares.push_back(uint8_t(entry.size() >> 8));
    shares.push_back(uint8_t(entry.size()));
    shares.insert(shares.end(), entry.begin(), entry.end());
    add_ext(51, shares);

    body.push_back(uint8_t(extensions.size() >> 8));
    body.push_back(uint8_t(extensions.size()));
    body.insert(body.end(), extensions.begin(), extensions.end());

    // handshake message
    std::vector<uint8_t> message = {0x01, uint8_t(body.size() >> 16),
                                    uint8_t(body.size() >> 8), uint8_t(body.size())};
    message.insert(message.end(), body.begin(), body.end());

    // record
    std::vector<uint8_t> record = {0x16, 0x03, 0x01,
                                   uint8_t(message.size() >> 8), uint8_t(message.size())};
    record.insert(record.end(), message.begin(), message.end());
    return record;
}

}  // namespace

int main() {
    // Key pair generation.
    std::array<uint8_t, 32> server_priv{}, server_pub{}, client_priv{}, client_pub{};
    X25519_keypair(server_pub.data(), server_priv.data());
    X25519_keypair(client_pub.data(), client_priv.data());

    // Private key parsing: base64 of the raw 32 bytes.
    static const char* alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string encoded;
    {
        std::vector<uint8_t> raw(server_priv.begin(), server_priv.end());
        int buffer = 0, bits = 0;
        for (uint8_t b : raw) {
            buffer = (buffer << 8) | b;
            bits += 8;
            while (bits >= 6) {
                bits -= 6;
                encoded.push_back(alphabet[(buffer >> bits) & 0x3F]);
            }
        }
        if (bits > 0) {
            encoded.push_back(alphabet[(buffer << (6 - bits)) & 0x3F]);
        }
    }
    auto parsed = parse_private_key(encoded);
    assert(parsed.has_value() && *parsed == server_priv);
    assert(!parse_private_key("not-a-key!!").has_value());

    // Shared secrets agree on both sides.
    auto shared = x25519_shared(server_priv, client_pub);
    assert(shared.has_value());
    auto shared_client = x25519_shared(client_priv, server_pub);
    assert(*shared == *shared_client);

    // Build a ClientHello with a sealed session id.
    std::array<uint8_t, 32> random{};
    ::getentropy(random.data(), random.size());
    uint32_t now = uint32_t(std::chrono::duration_cast<std::chrono::seconds>(
                                std::chrono::system_clock::now().time_since_epoch())
                                .count());
    std::array<uint8_t, 3> client_ver = {0, 0, 0};
    std::array<uint8_t, kShortIdLength> short_id = {0x12, 0xab, 0x34, 0xcd, 0, 0, 0, 1};
    std::vector<uint8_t> plain(16, 0);
    std::memcpy(plain.data(), client_ver.data(), 3);
    plain[3] = uint8_t(now >> 24); plain[4] = uint8_t(now >> 16);
    plain[5] = uint8_t(now >> 8);  plain[6] = uint8_t(now);
    std::memcpy(plain.data() + 7, short_id.data(), kShortIdLength);

    auto auth_key = derive_auth_key(*shared, random.data());
    std::vector<uint8_t> sealed(16 + 16);
    {
        EVP_AEAD_CTX ctx;
        assert(EVP_AEAD_CTX_init(&ctx, EVP_aead_aes_256_gcm(), auth_key.data(),
                                 kAuthKeyLength, 0, nullptr) == 1);
        size_t out_length = 0;
        // First build the hello with the plain session to have the raw AAD,
        // then re-seal with that AAD (the client does the same).
        std::vector<uint8_t> session(32, 0);
        auto record = build_client_hello(random, session, "www.example.com", client_pub);
        auto hello = parse_client_hello(record.data(), record.size());
        assert(hello.has_value());
        // The AAD is the message before the session id was finalized — same
        // bytes since the length is identical.
        assert(EVP_AEAD_CTX_seal(&ctx, sealed.data(), &out_length, sealed.size(),
                                 random.data() + 20, 12, plain.data(), plain.size(),
                                 hello->raw.data(), hello->raw.size()) == 1);
        EVP_AEAD_CTX_cleanup(&ctx);
    }

    auto record = build_client_hello(random, sealed, "www.example.com", client_pub);
    auto hello = parse_client_hello(record.data(), record.size());
    assert(hello.has_value());
    assert(hello->server_name == "www.example.com");
    assert(hello->random == random);
    assert(hello->session_id == sealed);
    assert(hello->x25519_share.size() == 32);

    // Full open path: open_session_auth zeroes the session area itself.
    auto server_shared = x25519_shared(server_priv, *reinterpret_cast<std::array<uint8_t, 32>*>(hello->x25519_share.data()));
    assert(server_shared.has_value() && *server_shared == *shared);
    auto server_auth_key = derive_auth_key(*server_shared, hello->random.data());
    assert(server_auth_key == auth_key);
    auto decoded = open_session_auth(server_auth_key, hello->random, hello->session_id,
                                     hello->raw);
    assert(decoded.has_value());
    assert(decoded->client_ver == client_ver);
    assert(decoded->unix_time == now);
    assert(decoded->short_id == short_id);

    // A wrong private key fails to open.
    std::array<uint8_t, 32> other_priv{}, other_pub{};
    X25519_keypair(other_pub.data(), other_priv.data());
    auto wrong = x25519_shared(other_priv, client_pub);
    auto wrong_key = derive_auth_key(*wrong, random.data());
    assert(!open_session_auth(wrong_key, hello->random, hello->session_id,
                              hello->raw).has_value());

    // Tampered session id fails.
    auto tampered = sealed;
    tampered[0] ^= 1;
    assert(!open_session_auth(auth_key, hello->random, tampered, hello->raw).has_value());

    // Truncated input asks for more data.
    assert(!parse_client_hello(record.data(), record.size() - 1).has_value());
    assert(!parse_client_hello(record.data(), 3).has_value());

    std::printf("reality auth core tests ok\n");
    return 0;
}
