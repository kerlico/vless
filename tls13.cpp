#include "tls13.hpp"

#include <openssl/aead.h>
#include <openssl/digest.h>
#include <openssl/hkdf.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>

#include <memory>

namespace kerlico::vless::tls13 {

size_t hash_size(Hash hash) {
    return hash == Hash::Sha256 ? SHA256_DIGEST_LENGTH : SHA384_DIGEST_LENGTH;
}

std::vector<uint8_t> extract(Hash hash, const uint8_t* new_secret,
                             size_t new_secret_len, const uint8_t* salt,
                             size_t salt_len) {
    // RFC 5869 HKDF-Extract: PRK = HMAC(salt, ikm). An empty salt means a
    // block of zero bytes of the hash size; an empty ikm likewise.
    size_t digest = hash_size(hash);
    std::vector<uint8_t> ikm(new_secret, new_secret + new_secret_len);
    std::vector<uint8_t> salt_copy(salt ? salt : nullptr,
                                   salt ? salt + salt_len : nullptr);
    if (ikm.empty()) ikm.assign(digest, 0);
    if (salt_copy.empty()) salt_copy.assign(digest, 0);
    std::vector<uint8_t> out(digest);
    unsigned out_length = 0;
    if (hash == Hash::Sha256) {
        HMAC(EVP_sha256(), salt_copy.data(), int(salt_copy.size()), ikm.data(),
              ikm.size(), out.data(), &out_length);
    } else {
        HMAC(EVP_sha384(), salt_copy.data(), int(salt_copy.size()), ikm.data(),
              ikm.size(), out.data(), &out_length);
    }
    return out;
}

std::vector<uint8_t> expand_label(Hash hash, const uint8_t* secret,
                                  size_t secret_len, const char* label,
                                  const uint8_t* context, size_t context_len,
                                  size_t length) {
    // hkdf_label: uint16 length | uint8 label_len | "tls13 " + label |
    //             uint8 context_len | context
    std::string full_label = std::string("tls13 ") + label;
    std::vector<uint8_t> hkdf_label;
    hkdf_label.push_back(uint8_t(length >> 8));
    hkdf_label.push_back(uint8_t(length));
    hkdf_label.push_back(uint8_t(full_label.size()));
    hkdf_label.insert(hkdf_label.end(), full_label.begin(), full_label.end());
    hkdf_label.push_back(uint8_t(context_len));
    hkdf_label.insert(hkdf_label.end(), context, context + context_len);

    const EVP_MD* md = hash == Hash::Sha256 ? EVP_sha256() : EVP_sha384();
    std::vector<uint8_t> out(length);
    HKDF_expand(out.data(), out.size(), md, secret, secret_len,
                hkdf_label.data(), hkdf_label.size());
    return out;
}

namespace {

struct ShaCtx {
    SHA256_CTX sha256;
    SHA512_CTX sha384;  // SHA-384 uses the SHA-512 state
};

}  // namespace

Transcript::Transcript(Hash hash) : hash_(hash) {
    auto* ctx = new ShaCtx();
    if (hash == Hash::Sha256) {
        SHA256_Init(&ctx->sha256);
    } else {
        SHA384_Init(&ctx->sha384);
    }
    internal_ = ctx;
}

Transcript::~Transcript() { delete static_cast<ShaCtx*>(internal_); }

void Transcript::update(const uint8_t* data, size_t length) {
    auto* ctx = static_cast<ShaCtx*>(internal_);
    if (hash_ == Hash::Sha256) {
        SHA256_Update(&ctx->sha256, data, length);
    } else {
        SHA384_Update(&ctx->sha384, data, length);
    }
}

std::vector<uint8_t> Transcript::sum() const {
    auto* ctx = static_cast<ShaCtx*>(internal_);
    std::vector<uint8_t> out(hash_size(hash_));
    if (hash_ == Hash::Sha256) {
        SHA256_CTX copy = ctx->sha256;
        SHA256_Final(out.data(), &copy);
    } else {
        SHA512_CTX copy = ctx->sha384;
        SHA384_Final(out.data(), &copy);
    }
    return out;
}

KeySchedule KeySchedule::build(
    Hash hash, const uint8_t* shared, size_t shared_len,
    const std::vector<uint8_t>& transcript_at_server_hello,
    const std::vector<uint8_t>& transcript_at_server_finished) {
    KeySchedule out;
    out.hash = hash;
    size_t digest = hash_size(hash);

    // EarlySecret = Extract(salt="", ikm="")
    std::vector<uint8_t> zero(digest, 0);
    out.early_secret = extract(hash, zero.data(), zero.size(), nullptr, 0);

    // derived = DeriveSecret(EarlySecret, "derived") with empty transcript
    std::vector<uint8_t> derived =
        expand_label(hash, out.early_secret.data(), out.early_secret.size(),
                      "derived", zero.data(), zero.size(), digest);
    // HandshakeSecret = Extract(derived, shared)
    out.handshake_secret = extract(hash, shared, shared_len, derived.data(),
                                   derived.size());

    // Traffic secrets at the ServerHello snapshot.
    out.client_handshake_traffic =
        expand_label(hash, out.handshake_secret.data(),
                     out.handshake_secret.size(), "c hs traffic",
                     transcript_at_server_hello.data(),
                     transcript_at_server_hello.size(), digest);
    out.server_handshake_traffic =
        expand_label(hash, out.handshake_secret.data(),
                     out.handshake_secret.size(), "s hs traffic",
                     transcript_at_server_hello.data(),
                     transcript_at_server_hello.size(), digest);

    // MasterSecret = Extract(DeriveSecret(HandshakeSecret, "derived"), nil)
    std::vector<uint8_t> derived2 =
        expand_label(hash, out.handshake_secret.data(),
                     out.handshake_secret.size(), "derived", zero.data(),
                     zero.size(), digest);
    out.master_secret =
        extract(hash, zero.data(), zero.size(), derived2.data(), derived2.size());

    // Application traffic at the server-Finished snapshot.
    out.client_application_traffic =
        expand_label(hash, out.master_secret.data(), out.master_secret.size(),
                      "c ap traffic", transcript_at_server_finished.data(),
                      transcript_at_server_finished.size(), digest);
    out.server_application_traffic =
        expand_label(hash, out.master_secret.data(), out.master_secret.size(),
                      "s ap traffic", transcript_at_server_finished.data(),
                      transcript_at_server_finished.size(), digest);
    return out;
}

std::vector<uint8_t> finished_verify(
    Hash hash, const std::vector<uint8_t>& traffic_secret,
    const std::vector<uint8_t>& transcript_hash) {
    size_t digest = hash_size(hash);
    std::vector<uint8_t> finished_key =
        expand_label(hash, traffic_secret.data(), traffic_secret.size(),
                     "finished", nullptr, 0, digest);
    // HMAC-SHA256/384(finished_key, transcript_hash)
    std::vector<uint8_t> out(digest);
    unsigned mac_length = 0;
    if (hash == Hash::Sha256) {
        HMAC(EVP_sha256(), finished_key.data(), int(finished_key.size()),
             transcript_hash.data(), transcript_hash.size(), out.data(),
             &mac_length);
    } else {
        HMAC(EVP_sha384(), finished_key.data(), int(finished_key.size()),
             transcript_hash.data(), transcript_hash.size(), out.data(),
             &mac_length);
    }
    return out;
}

struct RecordCipher::Impl {
    EVP_AEAD_CTX ctx{};
    bool ok{false};
    uint64_t read_sequence{0};
    uint64_t write_sequence{0};
    ~Impl() {
        if (ok) EVP_AEAD_CTX_cleanup(&ctx);
    }
};

RecordCipher::RecordCipher(Hash hash, const std::vector<uint8_t>& key)
    : impl_(std::make_unique<Impl>()) {
    // Suite key sizes: AES-128-GCM (0x1301) = 16; AES-256-GCM (0x1302) = 32.
    const EVP_AEAD* aead =
        key.size() == 32 ? EVP_aead_aes_256_gcm() : EVP_aead_aes_128_gcm();
    impl_->ok = key.size() == 16 || key.size() == 32;
    if (impl_->ok) {
        impl_->ok =
            EVP_AEAD_CTX_init(&impl_->ctx, aead, key.data(), key.size(), 16, nullptr) == 1;
    }
}

RecordCipher::~RecordCipher() = default;

namespace {

void nonce_of(uint64_t sequence, uint8_t* out) {
    std::memset(out, 0, 4);
    for (int i = 0; i < 8; ++i) out[4 + i] = uint8_t(sequence >> (56 - i * 8));
}

}  // namespace

std::optional<std::vector<uint8_t>> RecordCipher::seal(
    uint8_t content_type, const uint8_t* payload, size_t length) {
    if (!impl_->ok) return std::nullopt;
    // inner plaintext: payload || content_type
    std::vector<uint8_t> inner(payload, payload + length);
    inner.push_back(content_type);
    size_t sealed_length = inner.size() + 16;
    // record header: type 23 (application data) + 0x0303 + length
    std::vector<uint8_t> out(5 + sealed_length);
    out[0] = 23;
    out[1] = 0x03;
    out[2] = 0x03;
    out[3] = uint8_t(sealed_length >> 8);
    out[4] = uint8_t(sealed_length);
    uint8_t nonce[12];
    nonce_of(impl_->write_sequence, nonce);
    impl_->write_sequence += 1;
    size_t out_length = 0;
    if (EVP_AEAD_CTX_seal(&impl_->ctx, out.data() + 5, &out_length,
                          sealed_length, nonce, sizeof nonce, inner.data(),
                          inner.size(), out.data(), 5) != 1) {
        return std::nullopt;
    }
    if (out_length != sealed_length) return std::nullopt;
    return out;
}

std::optional<std::vector<uint8_t>> RecordCipher::open(
    const uint8_t* record, size_t length, uint8_t& content_type) {
    if (!impl_->ok || length < 5 + 17) return std::nullopt;
    size_t sealed_length = (size_t(record[3]) << 8) | record[4];
    if (5 + sealed_length != length) return std::nullopt;
    uint8_t nonce[12];
    nonce_of(impl_->read_sequence, nonce);
    impl_->read_sequence += 1;
    std::vector<uint8_t> inner(sealed_length - 16);
    size_t out_length = 0;
    if (EVP_AEAD_CTX_open(&impl_->ctx, inner.data(), &out_length, inner.size(),
                          nonce, sizeof nonce, record + 5, sealed_length,
                          record, 5) != 1) {
        return std::nullopt;
    }
    if (out_length == 0) return std::nullopt;
    content_type = inner[out_length - 1];
    inner.resize(out_length - 1);
    return inner;
}

}  // namespace kerlico::vless::tls13
