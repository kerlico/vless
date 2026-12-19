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

Hash suite_hash(CipherSuite suite) {
    return suite == CipherSuite::Aes256GcmSha384 ? Hash::Sha384 : Hash::Sha256;
}

size_t suite_key_size(CipherSuite suite) {
    return suite == CipherSuite::Aes128GcmSha256 ? 16 : 32;
}

std::optional<CipherSuite> parse_cipher_suite(uint16_t id) {
    switch (id) {
        case 0x1301: return CipherSuite::Aes128GcmSha256;
        case 0x1302: return CipherSuite::Aes256GcmSha384;
        case 0x1303: return CipherSuite::Chacha20Poly1305Sha256;
        default: return std::nullopt;
    }
}

std::vector<uint8_t> extract(Hash hash, const uint8_t* new_secret,
                             size_t new_secret_len, const uint8_t* salt,
                             size_t salt_len) {
    size_t digest = hash_size(hash);
    std::vector<uint8_t> ikm;
    if (new_secret != nullptr && new_secret_len > 0) {
        ikm.assign(new_secret, new_secret + new_secret_len);
    } else {
        ikm.assign(digest, 0);
    }
    std::vector<uint8_t> salt_copy;
    if (salt != nullptr && salt_len > 0) {
        salt_copy.assign(salt, salt + salt_len);
    } else {
        salt_copy.assign(digest, 0);
    }
    std::vector<uint8_t> out(digest);
    unsigned out_length = 0;
    const EVP_MD* md = (hash == Hash::Sha256) ? EVP_sha256() : EVP_sha384();
    HMAC(md, salt_copy.data(), static_cast<int>(salt_copy.size()), ikm.data(),
         ikm.size(), out.data(), &out_length);
    return out;
}

std::vector<uint8_t> expand_label(Hash hash, const uint8_t* secret,
                                  size_t secret_len, const char* label,
                                  const uint8_t* context, size_t context_len,
                                  size_t length) {
    std::string full_label = std::string("tls13 ") + label;
    std::vector<uint8_t> hkdf_label;
    hkdf_label.reserve(4 + full_label.size() + context_len);
    hkdf_label.push_back(static_cast<uint8_t>(length >> 8));
    hkdf_label.push_back(static_cast<uint8_t>(length));
    hkdf_label.push_back(static_cast<uint8_t>(full_label.size()));
    hkdf_label.insert(hkdf_label.end(), full_label.begin(), full_label.end());
    hkdf_label.push_back(static_cast<uint8_t>(context_len));
    if (context != nullptr && context_len > 0) {
        hkdf_label.insert(hkdf_label.end(), context, context + context_len);
    }

    const EVP_MD* md = (hash == Hash::Sha256) ? EVP_sha256() : EVP_sha384();
    std::vector<uint8_t> out(length);
    HKDF_expand(out.data(), out.size(), md, secret, secret_len,
                hkdf_label.data(), hkdf_label.size());
    return out;
}

namespace {

struct ShaCtx {
    SHA256_CTX sha256;
    SHA512_CTX sha384;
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
    if (length == 0 || data == nullptr) return;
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

    std::vector<uint8_t> zero(digest, 0);
    std::vector<uint8_t> empty_hash = Transcript(hash).sum();

    // EarlySecret = HKDF-Extract(salt=0^L, ikm=0^L)
    out.early_secret = extract(hash, zero.data(), zero.size(), zero.data(), zero.size());

    // derived = Derive-Secret(EarlySecret, "derived", "") -> uses Hash("")!
    std::vector<uint8_t> derived =
        expand_label(hash, out.early_secret.data(), out.early_secret.size(),
                     "derived", empty_hash.data(), empty_hash.size(), digest);

    // HandshakeSecret = HKDF-Extract(salt=derived, ikm=shared)
    out.handshake_secret =
        extract(hash, shared, shared_len, derived.data(), derived.size());

    // Handshake traffic secrets at ServerHello transcript hash.
    out.client_handshake_traffic =
        expand_label(hash, out.handshake_secret.data(), out.handshake_secret.size(),
                     "c hs traffic", transcript_at_server_hello.data(),
                     transcript_at_server_hello.size(), digest);
    out.server_handshake_traffic =
        expand_label(hash, out.handshake_secret.data(), out.handshake_secret.size(),
                     "s hs traffic", transcript_at_server_hello.data(),
                     transcript_at_server_hello.size(), digest);

    // MasterSecret = HKDF-Extract(salt=Derive-Secret(HandshakeSecret, "derived", ""), ikm=0^L)
    std::vector<uint8_t> derived2 =
        expand_label(hash, out.handshake_secret.data(), out.handshake_secret.size(),
                     "derived", empty_hash.data(), empty_hash.size(), digest);
    out.master_secret =
        extract(hash, zero.data(), zero.size(), derived2.data(), derived2.size());

    // Application traffic secrets at server-Finished transcript hash.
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
    std::vector<uint8_t> out(digest);
    unsigned mac_length = 0;
    const EVP_MD* md = (hash == Hash::Sha256) ? EVP_sha256() : EVP_sha384();
    HMAC(md, finished_key.data(), static_cast<int>(finished_key.size()),
         transcript_hash.data(), transcript_hash.size(), out.data(),
         &mac_length);
    return out;
}

struct RecordCipher::Impl {
    EVP_AEAD_CTX ctx{};
    std::array<uint8_t, 12> iv{};
    bool ok{false};
    uint64_t read_sequence{0};
    uint64_t write_sequence{0};
    std::vector<uint8_t> inner_scratch;

    ~Impl() {
        if (ok) EVP_AEAD_CTX_cleanup(&ctx);
    }

    void make_nonce(uint64_t sequence, uint8_t out[12]) const {
        std::memcpy(out, iv.data(), 12);
        for (int i = 0; i < 8; ++i) {
            out[4 + i] ^= static_cast<uint8_t>(sequence >> (56 - i * 8));
        }
    }
};

RecordCipher::RecordCipher(CipherSuite suite,
                           const std::vector<uint8_t>& traffic_secret,
                           uint64_t initial_seq)
    : impl_(std::make_unique<Impl>()) {
    Hash h = suite_hash(suite);
    size_t key_len = suite_key_size(suite);
    if (traffic_secret.size() != hash_size(h)) return;

    std::vector<uint8_t> key =
        expand_label(h, traffic_secret.data(), traffic_secret.size(), "key",
                     nullptr, 0, key_len);
    std::vector<uint8_t> iv =
        expand_label(h, traffic_secret.data(), traffic_secret.size(), "iv",
                     nullptr, 0, 12);
    std::memcpy(impl_->iv.data(), iv.data(), 12);
    impl_->read_sequence = initial_seq;
    impl_->write_sequence = initial_seq;

    const EVP_AEAD* aead = nullptr;
    switch (suite) {
        case CipherSuite::Aes128GcmSha256:
            aead = EVP_aead_aes_128_gcm();
            break;
        case CipherSuite::Aes256GcmSha384:
            aead = EVP_aead_aes_256_gcm();
            break;
        case CipherSuite::Chacha20Poly1305Sha256:
            aead = EVP_aead_chacha20_poly1305();
            break;
    }
    if (aead != nullptr) {
        impl_->ok = EVP_AEAD_CTX_init(&impl_->ctx, aead, key.data(), key.size(),
                                      16, nullptr) == 1;
    }
}

RecordCipher::RecordCipher(Hash /*hash*/, const std::vector<uint8_t>& raw_key)
    : impl_(std::make_unique<Impl>()) {
    const EVP_AEAD* aead =
        raw_key.size() == 32 ? EVP_aead_aes_256_gcm() : EVP_aead_aes_128_gcm();
    if (raw_key.size() == 16 || raw_key.size() == 32) {
        impl_->ok = EVP_AEAD_CTX_init(&impl_->ctx, aead, raw_key.data(),
                                      raw_key.size(), 16, nullptr) == 1;
    }
}

RecordCipher::~RecordCipher() = default;

uint64_t RecordCipher::write_sequence() const { return impl_->write_sequence; }
uint64_t RecordCipher::read_sequence() const { return impl_->read_sequence; }

std::optional<std::vector<uint8_t>> RecordCipher::seal(
    uint8_t content_type, const uint8_t* payload, size_t length) {
    return seal_padded(content_type, payload, length, 0);
}

bool RecordCipher::seal_append(uint8_t content_type, const uint8_t* payload,
                               size_t length, size_t zero_padding,
                               std::vector<uint8_t>& out) {
    if (!impl_->ok) return false;
    size_t inner_len = length + 1 + zero_padding;
    if (inner_len + 16 > 16640) return false;

    if (impl_->inner_scratch.size() < inner_len) {
        impl_->inner_scratch.resize(inner_len);
    }
    if (payload != nullptr && length > 0) {
        std::memcpy(impl_->inner_scratch.data(), payload, length);
    }
    impl_->inner_scratch[length] = content_type;
    if (zero_padding > 0) {
        std::memset(impl_->inner_scratch.data() + length + 1, 0, zero_padding);
    }

    size_t sealed_length = inner_len + 16;
    size_t base = out.size();
    out.resize(base + 5 + sealed_length);
    uint8_t* rec = out.data() + base;
    rec[0] = 23;
    rec[1] = 0x03;
    rec[2] = 0x03;
    rec[3] = static_cast<uint8_t>(sealed_length >> 8);
    rec[4] = static_cast<uint8_t>(sealed_length);

    uint8_t nonce[12];
    impl_->make_nonce(impl_->write_sequence, nonce);
    impl_->write_sequence += 1;

    size_t out_length = 0;
    if (EVP_AEAD_CTX_seal(&impl_->ctx, rec + 5, &out_length, sealed_length,
                          nonce, sizeof(nonce), impl_->inner_scratch.data(),
                          inner_len, rec, 5) != 1 ||
        out_length != sealed_length) {
        out.resize(base);
        return false;
    }
    return true;
}

std::optional<std::vector<uint8_t>> RecordCipher::seal_padded(
    uint8_t content_type, const uint8_t* payload, size_t length,
    size_t zero_padding) {
    std::vector<uint8_t> out;
    out.reserve(5 + length + 1 + zero_padding + 16);
    if (!seal_append(content_type, payload, length, zero_padding, out)) {
        return std::nullopt;
    }
    return out;
}

bool RecordCipher::open_into(const uint8_t* record, size_t length,
                             uint8_t& content_type, std::vector<uint8_t>& out) {
    if (!impl_->ok || record == nullptr || length < 5 + 17) return false;
    if (record[0] != 23 || record[1] != 0x03 || record[2] != 0x03) {
        return false;
    }
    size_t sealed_length = (size_t(record[3]) << 8) | record[4];
    if (sealed_length > 16640 || 5 + sealed_length != length) return false;

    uint8_t nonce[12];
    impl_->make_nonce(impl_->read_sequence, nonce);
    impl_->read_sequence += 1;

    size_t max_plain = sealed_length - 16;
    out.resize(max_plain);
    size_t out_length = 0;
    if (EVP_AEAD_CTX_open(&impl_->ctx, out.data(), &out_length, max_plain,
                          nonce, sizeof(nonce), record + 5, sealed_length,
                          record, 5) != 1) {
        out.clear();
        return false;
    }
    size_t pos = out_length;
    while (pos > 0 && out[pos - 1] == 0) {
        --pos;
    }
    if (pos == 0) {
        out.clear();
        return false;
    }
    content_type = out[pos - 1];
    out.resize(pos - 1);
    return true;
}

std::optional<std::vector<uint8_t>> RecordCipher::open(
    const uint8_t* record, size_t length, uint8_t& content_type) {
    std::vector<uint8_t> out;
    if (!open_into(record, length, content_type, out)) return std::nullopt;
    return out;
}

}  // namespace kerlico::vless::tls13
