// REALITY auth core tests: RFC 8446 ClientHello parsing (both X25519MLKEM768
// hybrid 0x11ec and classical 0x001d shares), X25519+HKDF derivation,
// AES-256-GCM sealed session_id roundtrip, shortId padding, and REALITY
// X.509 Ed25519 HMAC-SHA512 certificate generation/verification.

#include "../reality.hpp"
#include "../reality_engine.hpp"

#include <openssl/curve25519.h>
#include <openssl/x509.h>

#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <sys/random.h>

using namespace kerlico::vless::reality;

namespace {

std::vector<uint8_t> build_classical_client_hello(
    const std::array<uint8_t, 32>& random,
    const std::vector<uint8_t>& session_id,
    const std::string& server_name,
    const std::array<uint8_t, 32>& x25519_pub) {
    // Handshake body: legacy_version(0x0303), random(32), session_id, suites,
    // compression, extensions.
    std::vector<uint8_t> body = {0x03, 0x03};
    body.insert(body.end(), random.begin(), random.end());
    body.push_back(uint8_t(session_id.size()));
    body.insert(body.end(), session_id.begin(), session_id.end());
    body.push_back(0); body.push_back(2);
    body.push_back(0x13); body.push_back(0x01);
    body.push_back(1);
    body.push_back(0);

    std::vector<uint8_t> extensions;
    auto add_ext = [&](uint16_t type, const std::vector<uint8_t>& data) {
        extensions.push_back(uint8_t(type >> 8));
        extensions.push_back(uint8_t(type));
        extensions.push_back(uint8_t(data.size() >> 8));
        extensions.push_back(uint8_t(data.size()));
        extensions.insert(extensions.end(), data.begin(), data.end());
    };
    std::vector<uint8_t> sni = {0, uint8_t(server_name.size() + 3), 0,
                                uint8_t(server_name.size() >> 8),
                                uint8_t(server_name.size())};
    sni.insert(sni.end(), server_name.begin(), server_name.end());
    add_ext(0, sni);

    std::vector<uint8_t> entry = {0x00, 0x1d, 0x00, 0x20};
    entry.insert(entry.end(), x25519_pub.begin(), x25519_pub.end());
    std::vector<uint8_t> shares = {uint8_t(entry.size() >> 8), uint8_t(entry.size())};
    shares.insert(shares.end(), entry.begin(), entry.end());
    add_ext(51, shares);

    body.push_back(uint8_t(extensions.size() >> 8));
    body.push_back(uint8_t(extensions.size()));
    body.insert(body.end(), extensions.begin(), extensions.end());

    std::vector<uint8_t> message = {0x01, uint8_t(body.size() >> 16),
                                    uint8_t(body.size() >> 8), uint8_t(body.size())};
    message.insert(message.end(), body.begin(), body.end());

    std::vector<uint8_t> record = {0x16, 0x03, 0x01,
                                   uint8_t(message.size() >> 8),
                                   uint8_t(message.size())};
    record.insert(record.end(), message.begin(), message.end());
    return record;
}

}  // namespace

int main() {
    std::array<uint8_t, 32> server_priv{}, server_pub{}, client_priv{}, client_pub{};
    X25519_keypair(server_pub.data(), server_priv.data());
    X25519_keypair(client_pub.data(), client_priv.data());

    // Base64url private key roundtrip.
    std::string encoded = encode_base64url(server_priv.data(), server_priv.size());
    auto parsed = parse_private_key(encoded);
    assert(parsed.has_value() && *parsed == server_priv);
    assert(!parse_private_key("not-a-key!!").has_value());

    // shortId hex parsing & zero-padding.
    auto empty_sid = parse_short_id("");
    assert(empty_sid.has_value() && *empty_sid == (std::array<uint8_t, 8>{}));
    auto short_sid = parse_short_id("12ab");
    assert(short_sid.has_value());
    assert((*short_sid)[0] == 0x12 && (*short_sid)[1] == 0xab && (*short_sid)[2] == 0);
    assert(!parse_short_id("12a").has_value());
    assert(!parse_short_id("010203040506070809").has_value());

    // Classical 0x001d ClientHello seal/open roundtrip.
    auto shared = x25519_shared(server_priv, client_pub);
    assert(shared.has_value());
    std::array<uint8_t, 32> random{};
    (void)::getentropy(random.data(), random.size());
    uint32_t now = static_cast<uint32_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());

    DecodedAuth auth;
    auth.client_ver = {26, 1, 0};
    auth.unix_time = now;
    auth.short_id = {0x12, 0xab, 0x34, 0xcd, 0, 0, 0, 1};

    auto auth_key = derive_auth_key(*shared, random.data());
    auto zero_rec = build_classical_client_hello(random, std::vector<uint8_t>(32, 0),
                                                 "www.example.com", client_pub);
    auto zero_hello = parse_client_hello(zero_rec.data(), zero_rec.size());
    assert(zero_hello.has_value());

    auto sealed = seal_session_auth(auth_key, random, auth, zero_hello->raw);
    assert(sealed.has_value());

    auto record = build_classical_client_hello(
        random, std::vector<uint8_t>(sealed->begin(), sealed->end()),
        "www.example.com", client_pub);
    auto hello = parse_client_hello(record.data(), record.size());
    assert(hello.has_value());
    assert(hello->server_name == "www.example.com");
    assert(hello->x25519_share.size() == 32);

    auto decoded = open_session_auth(auth_key, hello->random, hello->session_id, hello->raw);
    assert(decoded.has_value());
    assert(decoded->client_ver == auth.client_ver);
    assert(decoded->unix_time == now);
    assert(decoded->short_id == auth.short_id);

    // Hybrid X25519MLKEM768 (0x11ec) + X25519 (0x001d) Chrome ClientHello offer.
    auto offer = build_client_offer(server_pub, auth.short_id, "www.microsoft.com",
                                    {"h2", "http/1.1"}, now);
    assert(offer.has_value());
    assert(offer->record.size() >= 512);
    auto parsed_offer = parse_client_hello(offer->record.data(), offer->record.size());
    assert(parsed_offer.has_value());
    assert(parsed_offer->server_name == "www.microsoft.com");
    assert(parsed_offer->mlkem768_share.size() == 1216);
    assert(parsed_offer->standalone_x25519_share.size() == 32);
    assert(parsed_offer->x25519_share.size() == 32);
    assert(parsed_offer->alpn_protocols.size() == 2 &&
           parsed_offer->alpn_protocols[0] == "h2");

    std::array<uint8_t, 32> peer_pub{};
    std::memcpy(peer_pub.data(), parsed_offer->x25519_share.data(), 32);
    auto srv_shared = x25519_shared(server_priv, peer_pub);
    assert(srv_shared.has_value());
    auto srv_auth_key = derive_auth_key(*srv_shared, parsed_offer->random.data());
    assert(srv_auth_key == offer->auth_key);
    auto srv_decoded = open_session_auth(srv_auth_key, parsed_offer->random,
                                         parsed_offer->session_id, parsed_offer->raw);
    assert(srv_decoded.has_value() && srv_decoded->short_id == auth.short_id);

    // REALITY X.509 v3 Ed25519 HMAC-SHA512 certificate validation (and BoringSSL d2i_X509 parse!).
    std::array<uint8_t, 32> ed_pub{};
    std::array<uint8_t, 64> ed_priv{};
    ED25519_keypair(ed_pub.data(), ed_priv.data());
    auto cert_der = build_reality_ed25519_cert(ed_pub, srv_auth_key);
    assert(!cert_der.empty());
    const uint8_t* p = cert_der.data();
    X509* x509 = d2i_X509(nullptr, &p, static_cast<long>(cert_der.size()));
    assert(x509 != nullptr && p == cert_der.data() + cert_der.size());
    X509_free(x509);

    auto verified_ed =
        verify_reality_ed25519_cert(cert_der.data(), cert_der.size(), srv_auth_key);
    assert(verified_ed.has_value() && *verified_ed == ed_pub);

    std::array<uint8_t, 32> wrong_auth_key = srv_auth_key;
    wrong_auth_key[0] ^= 0xFF;
    assert(!verify_reality_ed25519_cert(cert_der.data(), cert_der.size(), wrong_auth_key)
                .has_value());

    // Non-TLS probe immediately returns Invalid, truncated returns NeedMore.
    ClientHello probe_out;
    const char* http_probe = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    assert(try_parse_client_hello(reinterpret_cast<const uint8_t*>(http_probe),
                                  std::strlen(http_probe), probe_out) ==
           HelloParseStatus::Invalid);
    assert(try_parse_client_hello(offer->record.data(), offer->record.size() - 10,
                                  probe_out) == HelloParseStatus::NeedMore);

    std::printf("reality auth core tests ok\n");
    return 0;
}
