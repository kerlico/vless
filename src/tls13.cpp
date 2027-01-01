#include "tls13.hpp"

#include <openssl/crypto.h>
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
    const size_t digest = hash_size(hash);
    uint8_t zero_buf[SHA384_DIGEST_LENGTH]{};
    const uint8_t* ikm = (new_secret != nullptr && new_secret_len > 0) ? new_secret : zero_buf;
    const size_t ikm_len = (new_secret != nullptr && new_secret_len > 0) ? new_secret_len : digest;
    const uint8_t* salt_p = (salt != nullptr && salt_len > 0) ? salt : zero_buf;
    const size_t salt_l = (salt != nullptr && salt_len > 0) ? salt_len : digest;

    std::vector<uint8_t> out(digest);
    unsigned out_length = 0;
    const EVP_MD* md = (hash == Hash::Sha256) ? EVP_sha256() : EVP_sha384();
    HMAC(md, salt_p, static_cast<int>(salt_l), ikm, ikm_len, out.data(), &out_length);
    return out;
}

std::vector<uint8_t> expand_label(Hash hash, const uint8_t* secret,
                                  size_t secret_len, const char* label,
                                  const uint8_t* context, size_t context_len,
                                  size_t length) {
    if (label == nullptr || length > 65535 || context_len > 255) return {};
    const size_t label_len = std::strlen(label);
    if (label_len > 255 - 6) return {};
    const size_t full_label_len = 6 + label_len;  // "tls13 " + label
    uint8_t stack_label[256];
    std::vector<uint8_t> heap_label;
    const size_t total = 4 + full_label_len + context_len;
    uint8_t* dst = stack_label;
    if (total > sizeof(stack_label)) {
        heap_label.resize(total);
        dst = heap_label.data();
    }
    dst[0] = static_cast<uint8_t>(length >> 8);
    dst[1] = static_cast<uint8_t>(length);
    dst[2] = static_cast<uint8_t>(full_label_len);
    std::memcpy(dst + 3, "tls13 ", 6);
    std::memcpy(dst + 9, label, label_len);
    dst[3 + full_label_len] = static_cast<uint8_t>(context_len);
    if (context != nullptr && context_len > 0) {
        std::memcpy(dst + 4 + full_label_len, context, context_len);
    }

    const EVP_MD* md = (hash == Hash::Sha256) ? EVP_sha256() : EVP_sha384();
    std::vector<uint8_t> out(length);
    HKDF_expand(out.data(), out.size(), md, secret, secret_len, dst, total);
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

Transcript::~Transcript() {
    auto* ctx = static_cast<ShaCtx*>(internal_);
    if (ctx != nullptr) {
        OPENSSL_cleanse(ctx, sizeof(*ctx));
        delete ctx;
    }
}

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

KeySchedule::~KeySchedule() {
    auto wipe = [](std::vector<uint8_t>& v) noexcept {
        if (!v.empty()) OPENSSL_cleanse(v.data(), v.size());
    };
    wipe(early_secret);
    wipe(handshake_secret);
    wipe(client_handshake_traffic);
    wipe(server_handshake_traffic);
    wipe(master_secret);
    wipe(client_application_traffic);
    wipe(server_application_traffic);
}

KeySchedule KeySchedule::build(
    Hash hash, const uint8_t* shared, size_t shared_len,
    const std::vector<uint8_t>& transcript_at_server_hello,
    const std::vector<uint8_t>& transcript_at_server_finished) {
    KeySchedule out;
    out.hash = hash;
    size_t digest = hash_size(hash);

    uint8_t zero[SHA384_DIGEST_LENGTH]{};
    std::vector<uint8_t> empty_hash = Transcript(hash).sum();

    out.early_secret = extract(hash, zero, digest, zero, digest);

    std::vector<uint8_t> derived =
        expand_label(hash, out.early_secret.data(), out.early_secret.size(),
                     "derived", empty_hash.data(), empty_hash.size(), digest);

    out.handshake_secret =
        extract(hash, shared, shared_len, derived.data(), derived.size());
    if (!derived.empty()) OPENSSL_cleanse(derived.data(), derived.size());

    out.client_handshake_traffic =
        expand_label(hash, out.handshake_secret.data(), out.handshake_secret.size(),
                     "c hs traffic", transcript_at_server_hello.data(),
                     transcript_at_server_hello.size(), digest);
    out.server_handshake_traffic =
        expand_label(hash, out.handshake_secret.data(), out.handshake_secret.size(),
                     "s hs traffic", transcript_at_server_hello.data(),
                     transcript_at_server_hello.size(), digest);

    std::vector<uint8_t> derived2 =
        expand_label(hash, out.handshake_secret.data(), out.handshake_secret.size(),
                     "derived", empty_hash.data(), empty_hash.size(), digest);
    out.master_secret =
        extract(hash, zero, digest, derived2.data(), derived2.size());
    if (!derived2.empty()) OPENSSL_cleanse(derived2.data(), derived2.size());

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
    if (!finished_key.empty()) {
        OPENSSL_cleanse(finished_key.data(), finished_key.size());
    }
    return out;
}

TrafficKeyMaterial::~TrafficKeyMaterial() {
    OPENSSL_cleanse(key.data(), key.size());
    OPENSSL_cleanse(iv.data(), iv.size());
}

// =========================================================== RecordCipher ==

RecordCipher::RecordCipher(CipherSuite suite,
                           const std::vector<uint8_t>& traffic_secret,
                           uint64_t initial_seq)
    : suite_(suite),
      read_sequence_(initial_seq),
      write_sequence_(initial_seq),
      write_poisoned_(initial_seq == kExhaustedSequence),
      read_poisoned_(initial_seq == kExhaustedSequence) {
    EVP_AEAD_CTX_zero(&ctx_);
    const Hash h = suite_hash(suite);
    const size_t key_len = suite_key_size(suite);
    if (traffic_secret.size() != hash_size(h)) return;

    std::vector<uint8_t> key =
        expand_label(h, traffic_secret.data(), traffic_secret.size(), "key",
                     nullptr, 0, key_len);
    std::vector<uint8_t> iv =
        expand_label(h, traffic_secret.data(), traffic_secret.size(), "iv",
                     nullptr, 0, 12);
    if (key.size() != key_len || iv.size() != 12) {
        if (!key.empty()) OPENSSL_cleanse(key.data(), key.size());
        if (!iv.empty()) OPENSSL_cleanse(iv.data(), iv.size());
        return;
    }
    std::memcpy(key_.data(), key.data(), key_len);
    key_len_ = key_len;
    std::memcpy(iv_.data(), iv.data(), 12);
    OPENSSL_cleanse(key.data(), key.size());
    OPENSSL_cleanse(iv.data(), iv.size());
    std::memcpy(&iv_lo_raw_, iv_.data(), 4);
    std::memcpy(&iv_hi_raw_, iv_.data() + 4, 8);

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
        ok_ = EVP_AEAD_CTX_init(&ctx_, aead, key_.data(), key_len_, 16, nullptr) == 1;
    }
}

RecordCipher::RecordCipher(Hash /*hash*/, const std::vector<uint8_t>& raw_key) {
    EVP_AEAD_CTX_zero(&ctx_);
    const EVP_AEAD* aead =
        raw_key.size() == 32 ? EVP_aead_aes_256_gcm() : EVP_aead_aes_128_gcm();
    suite_ = raw_key.size() == 32 ? CipherSuite::Aes256GcmSha384
                                  : CipherSuite::Aes128GcmSha256;
    if (raw_key.size() == 16 || raw_key.size() == 32) {
        std::memcpy(key_.data(), raw_key.data(), raw_key.size());
        key_len_ = raw_key.size();
        ok_ = EVP_AEAD_CTX_init(&ctx_, aead, key_.data(), key_len_, 16, nullptr) == 1;
    }
}

RecordCipher::~RecordCipher() {
    if (ok_) {
        EVP_AEAD_CTX_cleanup(&ctx_);
    }
    OPENSSL_cleanse(key_.data(), key_.size());
    OPENSSL_cleanse(iv_.data(), iv_.size());
    OPENSSL_cleanse(&iv_lo_raw_, sizeof(iv_lo_raw_));
    OPENSSL_cleanse(&iv_hi_raw_, sizeof(iv_hi_raw_));
}

TrafficKeyMaterial RecordCipher::export_write_material() const noexcept {
    TrafficKeyMaterial m;
    m.suite = suite_;
    m.key = key_;
    m.key_len = key_len_;
    m.iv = iv_;
    m.seq = write_sequence_;
    return m;
}

TrafficKeyMaterial RecordCipher::export_read_material() const noexcept {
    TrafficKeyMaterial m;
    m.suite = suite_;
    m.key = key_;
    m.key_len = key_len_;
    m.iv = iv_;
    m.seq = read_sequence_;
    return m;
}

size_t RecordCipher::seal_into_at_seq(uint64_t seq, uint8_t* __restrict rec,
                                      uint8_t content_type,
                                      const uint8_t* __restrict payload,
                                      size_t payload_len,
                                      size_t zero_padding) const noexcept {
    if (!ok_ || write_poisoned_ || seq == kExhaustedSequence || rec == nullptr) [[unlikely]] {
        return 0;
    }
    if (payload_len > kMaxPlaintextLen ||
        zero_padding > kMaxInnerContentAndPad - payload_len ||
        (payload_len > 0 && payload == nullptr)) [[unlikely]] {
        return 0;
    }
    const size_t extra_len = 1 + zero_padding;
    const size_t inner_len = payload_len + extra_len;
    const size_t sealed_len = inner_len + 16;

    rec[0] = 23;
    rec[1] = 0x03;
    rec[2] = 0x03;
    rec[3] = static_cast<uint8_t>(sealed_len >> 8);
    rec[4] = static_cast<uint8_t>(sealed_len);

    uint8_t nonce[12];
    make_nonce(seq, nonce);

    if (zero_padding == 0) [[likely]] {
        size_t out_tag_len = 0;
        if (EVP_AEAD_CTX_seal_scatter(&ctx_, rec + 5, rec + 5 + payload_len,
                                      &out_tag_len, 17, nonce, 12,
                                      payload, payload_len, &content_type, 1,
                                      rec, 5) != 1 ||
            out_tag_len != 17) {
            return 0;
        }
        return 5 + sealed_len;
    }

    uint8_t stack_extra[256];
    const uint8_t* extra_ptr = stack_extra;
    std::vector<uint8_t> heap_extra;
    if (extra_len <= sizeof(stack_extra)) {
        stack_extra[0] = content_type;
        std::memset(stack_extra + 1, 0, zero_padding);
    } else {
        heap_extra.assign(extra_len, 0);
        heap_extra[0] = content_type;
        extra_ptr = heap_extra.data();
    }

    size_t out_tag_len = 0;
    if (EVP_AEAD_CTX_seal_scatter(&ctx_, rec + 5, rec + 5 + payload_len,
                                  &out_tag_len, extra_len + 16, nonce, 12,
                                  payload, payload_len, extra_ptr, extra_len,
                                  rec, 5) != 1 ||
        out_tag_len != extra_len + 16) {
        return 0;
    }
    return 5 + sealed_len;
}

size_t RecordCipher::seal_into(uint8_t* __restrict rec, uint8_t content_type,
                               const uint8_t* __restrict payload,
                               size_t payload_len,
                               size_t zero_padding) noexcept {
    const size_t n = seal_into_at_seq(write_sequence_, rec, content_type,
                                      payload, payload_len, zero_padding);
    if (n > 0) {
        write_sequence_ += 1;
        if (write_sequence_ == kExhaustedSequence) [[unlikely]] {
            write_poisoned_ = true;
        }
    }
    return n;
}

size_t RecordCipher::seal_inplace_at_seq(uint64_t seq, uint8_t* __restrict rec,
                                         uint8_t content_type,
                                         size_t payload_len,
                                         size_t zero_padding) const noexcept {
    if (!ok_ || write_poisoned_ || seq == kExhaustedSequence || rec == nullptr) [[unlikely]] {
        return 0;
    }
    if (payload_len > kMaxPlaintextLen ||
        zero_padding > kMaxInnerContentAndPad - payload_len) [[unlikely]] {
        return 0;
    }
    const size_t extra_len = 1 + zero_padding;
    const size_t inner_len = payload_len + extra_len;
    const size_t sealed_len = inner_len + 16;

    rec[0] = 23;
    rec[1] = 0x03;
    rec[2] = 0x03;
    rec[3] = static_cast<uint8_t>(sealed_len >> 8);
    rec[4] = static_cast<uint8_t>(sealed_len);

    uint8_t nonce[12];
    make_nonce(seq, nonce);

    if (zero_padding == 0) [[likely]] {
        // Ultra-hot steady-state path: 1 byte content_type, zero heap/memset.
        size_t out_tag_len = 0;
        if (EVP_AEAD_CTX_seal_scatter(&ctx_, rec + 5, rec + 5 + payload_len,
                                      &out_tag_len, 17, nonce, 12, rec + 5,
                                      payload_len, &content_type, 1, rec, 5) != 1 ||
            out_tag_len != 17) {
            return 0;
        }
        return 5 + sealed_len;
    }

    uint8_t stack_extra[256];
    const uint8_t* extra_ptr = stack_extra;
    std::vector<uint8_t> heap_extra;
    if (extra_len <= sizeof(stack_extra)) {
        stack_extra[0] = content_type;
        std::memset(stack_extra + 1, 0, zero_padding);
    } else {
        heap_extra.assign(extra_len, 0);
        heap_extra[0] = content_type;
        extra_ptr = heap_extra.data();
    }

    size_t out_tag_len = 0;
    if (EVP_AEAD_CTX_seal_scatter(&ctx_, rec + 5, rec + 5 + payload_len,
                                  &out_tag_len, extra_len + 16, nonce, 12,
                                  rec + 5, payload_len, extra_ptr, extra_len,
                                  rec, 5) != 1 ||
        out_tag_len != extra_len + 16) {
        return 0;
    }
    return 5 + sealed_len;
}

size_t RecordCipher::seal_inplace(uint8_t* __restrict rec, uint8_t content_type,
                                  size_t payload_len,
                                  size_t zero_padding) noexcept {
    const size_t n = seal_inplace_at_seq(write_sequence_, rec, content_type,
                                         payload_len, zero_padding);
    if (n > 0) {
        write_sequence_ += 1;
        if (write_sequence_ == kExhaustedSequence) [[unlikely]] {
            write_poisoned_ = true;
        }
    }
    return n;
}

size_t RecordCipher::seal_two_into_at_seq(uint64_t seq, uint8_t* __restrict rec,
                                          uint8_t content_type,
                                          const uint8_t* __restrict p1, size_t n1,
                                          const uint8_t* __restrict p2,
                                          size_t n2) const noexcept {
    if (!ok_ || write_poisoned_ || seq == kExhaustedSequence || rec == nullptr) [[unlikely]] {
        return 0;
    }
    if (n1 > kMaxPlaintextLen || n2 > kMaxPlaintextLen - n1 ||
        (n1 > 0 && p1 == nullptr) || (n2 > 0 && p2 == nullptr)) [[unlikely]] {
        return 0;
    }
    const size_t payload_len = n1 + n2;
    const size_t inner_len = payload_len + 1;
    const size_t sealed_len = inner_len + 16;

    rec[0] = 23;
    rec[1] = 0x03;
    rec[2] = 0x03;
    rec[3] = static_cast<uint8_t>(sealed_len >> 8);
    rec[4] = static_cast<uint8_t>(sealed_len);

    uint8_t nonce[12];
    make_nonce(seq, nonce);

    CRYPTO_IOVEC iov[3];
    size_t niov = 0;
    size_t off = 5;
    if (n1 > 0) {
        iov[niov++] = CRYPTO_IOVEC{rec + off, p1, n1};
        off += n1;
    }
    if (n2 > 0) {
        iov[niov++] = CRYPTO_IOVEC{rec + off, p2, n2};
        off += n2;
    }
    iov[niov++] = CRYPTO_IOVEC{rec + off, &content_type, 1};
    off += 1;

    CRYPTO_IVEC aad{rec, 5};
    size_t out_tag_len = 0;
    if (EVP_AEAD_CTX_sealv(&ctx_, iov, niov, rec + off, &out_tag_len, 16,
                           nonce, 12, &aad, 1) != 1 ||
        out_tag_len != 16) {
        return 0;
    }
    return 5 + sealed_len;
}

size_t RecordCipher::seal_two_into(uint8_t* __restrict rec, uint8_t content_type,
                                   const uint8_t* __restrict p1, size_t n1,
                                   const uint8_t* __restrict p2,
                                   size_t n2) noexcept {
    const size_t n =
        seal_two_into_at_seq(write_sequence_, rec, content_type, p1, n1, p2, n2);
    if (n > 0) {
        write_sequence_ += 1;
        if (write_sequence_ == kExhaustedSequence) [[unlikely]] {
            write_poisoned_ = true;
        }
    }
    return n;
}

bool RecordCipher::open_inplace_at_seq(uint64_t seq, uint8_t* __restrict record,
                                       size_t length, uint8_t& content_type,
                                       size_t& out_plain_len) const noexcept {
    if (!ok_ || read_poisoned_ || seq == kExhaustedSequence ||
        record == nullptr || length < 5 + 17) [[unlikely]] {
        return false;
    }
    if (record[0] != 23 || record[1] != 0x03 || record[2] != 0x03) {
        return false;
    }
    const size_t sealed_len = (size_t(record[3]) << 8) | record[4];
    if (sealed_len > kMaxCiphertextBodyLen || 5 + sealed_len != length) {
        return false;
    }

    uint8_t nonce[12];
    make_nonce(seq, nonce);

    const size_t inner_len = sealed_len - 16;
    uint8_t* ct_ptr = record + 5;
    if (EVP_AEAD_CTX_open_gather(&ctx_, ct_ptr, nonce, 12, ct_ptr, inner_len,
                                 ct_ptr + inner_len, 16, record, 5) != 1) {
        return false;
    }

    size_t pos = inner_len;
    // Fast path: 99.99% of TLS 1.3 app records carry 0 trailing zero padding.
    if (ct_ptr[pos - 1] != 0) [[likely]] {
        if (pos - 1 > kMaxPlaintextLen) [[unlikely]] {
            OPENSSL_cleanse(ct_ptr, inner_len);
            return false;
        }
        content_type = ct_ptr[pos - 1];
        out_plain_len = pos - 1;
        return true;
    }
    while (pos > 0 && ct_ptr[pos - 1] == 0) {
        --pos;
    }
    if (pos == 0 || pos - 1 > kMaxPlaintextLen) {
        OPENSSL_cleanse(ct_ptr, inner_len);
        return false;
    }
    content_type = ct_ptr[pos - 1];
    out_plain_len = pos - 1;
    return true;
}

bool RecordCipher::open_inplace(uint8_t* __restrict record, size_t length,
                                uint8_t& content_type,
                                size_t& out_plain_len) noexcept {
    if (!open_inplace_at_seq(read_sequence_, record, length, content_type,
                             out_plain_len)) {
        return false;
    }
    read_sequence_ += 1;
    if (read_sequence_ == kExhaustedSequence) [[unlikely]] {
        read_poisoned_ = true;
    }
    return true;
}

std::optional<std::vector<uint8_t>> RecordCipher::seal(
    uint8_t content_type, const uint8_t* payload, size_t length) {
    return seal_padded(content_type, payload, length, 0);
}

bool RecordCipher::seal_append(uint8_t content_type, const uint8_t* payload,
                               size_t length, size_t zero_padding,
                               std::vector<uint8_t>& out) {
    if (!ok_ || write_poisoned_ || write_sequence_ == kExhaustedSequence ||
        length > kMaxPlaintextLen ||
        zero_padding > kMaxInnerContentAndPad - length ||
        (length > 0 && payload == nullptr)) {
        return false;
    }
    const size_t total = 5 + length + 1 + zero_padding + 16;
    const size_t base = out.size();
    out.resize(base + total);
    if (seal_into(out.data() + base, content_type, payload, length, zero_padding) != total) {
        out.resize(base);
        return false;
    }
    return true;
}

std::optional<std::vector<uint8_t>> RecordCipher::seal_padded(
    uint8_t content_type, const uint8_t* payload, size_t length,
    size_t zero_padding) {
    if (!ok_ || write_poisoned_ || write_sequence_ == kExhaustedSequence ||
        length > kMaxPlaintextLen ||
        zero_padding > kMaxInnerContentAndPad - length ||
        (length > 0 && payload == nullptr)) {
        return std::nullopt;
    }
    std::vector<uint8_t> out;
    out.reserve(5 + length + 1 + zero_padding + 16);
    if (!seal_append(content_type, payload, length, zero_padding, out)) {
        return std::nullopt;
    }
    return out;
}

bool RecordCipher::open_into(const uint8_t* record, size_t length,
                             uint8_t& content_type, std::vector<uint8_t>& out) {
    if (!ok_ || read_poisoned_ || read_sequence_ == kExhaustedSequence ||
        record == nullptr || length < 5 + 17) {
        return false;
    }
    if (record[0] != 23 || record[1] != 0x03 || record[2] != 0x03) {
        return false;
    }
    const size_t sealed_len = (size_t(record[3]) << 8) | record[4];
    if (sealed_len > kMaxCiphertextBodyLen || 5 + sealed_len != length) {
        return false;
    }

    uint8_t nonce[12];
    make_nonce(read_sequence_, nonce);

    const size_t inner_len = sealed_len - 16;
    out.resize(inner_len);
    if (EVP_AEAD_CTX_open_gather(&ctx_, out.data(), nonce, 12, record + 5,
                                 inner_len, record + 5 + inner_len, 16,
                                 record, 5) != 1) {
        out.clear();
        return false;
    }
    size_t pos = inner_len;
    if (out[pos - 1] != 0) [[likely]] {
        if (pos - 1 > kMaxPlaintextLen) [[unlikely]] {
            OPENSSL_cleanse(out.data(), out.size());
            out.clear();
            return false;
        }
        read_sequence_ += 1;
        if (read_sequence_ == kExhaustedSequence) [[unlikely]] {
            read_poisoned_ = true;
        }
        content_type = out[pos - 1];
        out.resize(pos - 1);
        return true;
    }
    while (pos > 0 && out[pos - 1] == 0) {
        --pos;
    }
    if (pos == 0 || pos - 1 > kMaxPlaintextLen) {
        OPENSSL_cleanse(out.data(), out.size());
        out.clear();
        return false;
    }
    read_sequence_ += 1;
    if (read_sequence_ == kExhaustedSequence) [[unlikely]] {
        read_poisoned_ = true;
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
