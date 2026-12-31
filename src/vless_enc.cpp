#include "vless_enc.hpp"

#include "kerlico/core/parallel_crypto.hpp"

#include <blake3.h>
#include <openssl/bytestring.h>
#include <openssl/chacha.h>
#include <openssl/cpu.h>
#include <openssl/curve25519.h>
#include <openssl/mem.h>
#include <openssl/rand.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <limits>
#include <poll.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

namespace kerlico::vless::enc {

namespace {

constexpr size_t kCsprngPoolSize = 16384;
constexpr size_t kCsprngReseedBytes = 256 * 1024;
constexpr size_t kParallelBatchMinRecords = 6;

struct ThreadChaChaPool {
    alignas(64) uint8_t buf[kCsprngPoolSize]{};
    uint8_t key[32]{};
    uint32_t counter{0};
    size_t pos{kCsprngPoolSize};
    size_t since_reseed{kCsprngReseedBytes};

    void reseed() noexcept {
        (void)RAND_bytes(key, sizeof(key));
        counter = 0;
        since_reseed = 0;
        pos = kCsprngPoolSize;
    }

    void refill() noexcept {
        if (since_reseed >= kCsprngReseedBytes) reseed();
        static const uint8_t kZero[kCsprngPoolSize]{};
        uint8_t nonce[12]{};
        std::memcpy(nonce, &counter, 4);
        ++counter;
        CRYPTO_chacha_20(buf, kZero, kCsprngPoolSize, key, nonce, 0);
        since_reseed += kCsprngPoolSize;
        pos = 0;
    }

    void fill(uint8_t* out, size_t len) noexcept {
        if (len >= kCsprngPoolSize) {
            (void)RAND_bytes(out, len);
            return;
        }
        while (len > 0) {
            if (pos >= kCsprngPoolSize) refill();
            const size_t take = std::min(len, kCsprngPoolSize - pos);
            std::memcpy(out, buf + pos, take);
            pos += take;
            out += take;
            len -= take;
        }
    }

    uint64_t next_u64() noexcept {
        uint64_t v = 0;
        if (pos + 8 > kCsprngPoolSize) refill();
        std::memcpy(&v, buf + pos, 8);
        pos += 8;
        return v;
    }
};

thread_local ThreadChaChaPool tl_rng;

int64_t wall_now_unix() noexcept {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

int b64url_value(char c) noexcept {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}

// Strict unpadded RFC 4648 base64url decoder (matches Go RawURLEncoding).
bool decode_raw_base64url(const std::string& in, std::vector<uint8_t>& out) {
    out.clear();
    if (in.empty() || (in.size() % 4) == 1) return false;
    out.reserve((in.size() * 3) / 4);
    uint32_t acc = 0;
    int bits = 0;
    for (char c : in) {
        int v = b64url_value(c);
        if (v < 0) return false;
        acc = (acc << 6) | static_cast<uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<uint8_t>((acc >> bits) & 0xFFu));
        }
    }
    // Reject non-zero trailing padding bits.
    if (bits > 0 && (acc & ((1u << bits) - 1u)) != 0) return false;
    return true;
}

std::vector<std::string> split_char(const std::string& s, char sep) {
    std::vector<std::string> parts;
    size_t start = 0;
    for (;;) {
        size_t pos = s.find(sep, start);
        if (pos == std::string::npos) {
            parts.push_back(s.substr(start));
            break;
        }
        parts.push_back(s.substr(start, pos - start));
        start = pos + 1;
    }
    return parts;
}

bool parse_nonneg_int64(const std::string& s, int64_t& out) noexcept {
    if (s.empty()) return false;
    uint64_t acc = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        const uint64_t d = static_cast<uint64_t>(c - '0');
        if (acc > (static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) - d) / 10) {
            return false;
        }
        acc = acc * 10 + d;
    }
    out = static_cast<int64_t>(acc);
    return true;
}

bool parse_nonneg_int(const std::string& s, int& out) noexcept {
    int64_t v = 0;
    if (!parse_nonneg_int64(s, v) || v > std::numeric_limits<int>::max()) return false;
    out = static_cast<int>(v);
    return true;
}

bool write_all_fd_raw(int fd, const uint8_t* data, size_t len) noexcept {
    size_t off = 0;
#ifdef MSG_NOSIGNAL
    constexpr int kFlags = MSG_NOSIGNAL;
#else
    constexpr int kFlags = 0;
#endif
    while (off < len) {
        ssize_t n = ::send(fd, data + off, len - off, kFlags);
        if (n > 0) {
            off += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        return false;
    }
    return true;
}

bool read_exact_fd_deadline(int fd, uint8_t* dst, size_t len,
                            std::chrono::steady_clock::time_point deadline,
                            int inter_chunk_ms,
                            const std::atomic<bool>* stopping) noexcept {
    size_t off = 0;
    while (off < len) {
        if (stopping && stopping->load(std::memory_order_acquire)) return false;
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return false;
        int rem_ms = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
        int wait_ms = std::max(1, std::min(rem_ms, inter_chunk_ms > 0 ? inter_chunk_ms : rem_ms));
        pollfd pfd{fd, POLLIN, 0};
        int pr = ::poll(&pfd, 1, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (pr == 0) continue;
        ssize_t n = ::recv(fd, dst + off, len - off, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        off += static_cast<size_t>(n);
    }
    return true;
}

bool read_exact_fd_blocking(int fd, uint8_t* dst, size_t len) noexcept {
    size_t off = 0;
    while (off < len) {
        ssize_t n = ::recv(fd, dst + off, len - off, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        off += static_cast<size_t>(n);
    }
    return true;
}

bool sleep_interruptible_ms(int ms, const std::atomic<bool>* stopping) noexcept {
    if (ms <= 0) return !(stopping && stopping->load(std::memory_order_acquire));
    auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
    for (;;) {
        if (stopping && stopping->load(std::memory_order_acquire)) return false;
        auto now = std::chrono::steady_clock::now();
        if (now >= end) return true;
        auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(end - now);
        std::this_thread::sleep_for(std::min(rem, std::chrono::milliseconds(10)));
    }
}

bool marshal_mlkem768_pub(const MLKEM768_public_key& pub, uint8_t out[1184]) noexcept {
    CBB cbb;
    if (!CBB_init_fixed(&cbb, out, MLKEM768_PUBLIC_KEY_BYTES)) return false;
    if (!MLKEM768_marshal_public_key(&cbb, &pub)) return false;
    return CBB_len(&cbb) == MLKEM768_PUBLIC_KEY_BYTES;
}

bool parse_mlkem768_pub(const uint8_t* raw, size_t len, MLKEM768_public_key& out) noexcept {
    if (len != MLKEM768_PUBLIC_KEY_BYTES) return false;
    CBS cbs;
    CBS_init(&cbs, raw, len);
    return MLKEM768_parse_public_key(&out, &cbs) == 1 && CBS_len(&cbs) == 0;
}

}  // namespace

// =========================================================== Random / KDF ==

void fill_random(uint8_t* out, size_t len) noexcept {
    if (out != nullptr && len > 0) tl_rng.fill(out, len);
}

int64_t rand_between(int64_t from, int64_t to) noexcept {
    if (from > to) std::swap(from, to);
    const uint64_t span = static_cast<uint64_t>(to - from);
    if (span <= 1) return from;
    const uint64_t limit = std::numeric_limits<uint64_t>::max() -
                           (std::numeric_limits<uint64_t>::max() % span);
    uint64_t r = 0;
    do {
        r = tl_rng.next_u64();
    } while (r >= limit);
    return from + static_cast<int64_t>(r % span);
}

void create_padding(const std::vector<PaddingRule>& lens_rules,
                    const std::vector<PaddingRule>& gaps_rules,
                    size_t& total_len_out,
                    std::vector<size_t>& lens_out,
                    std::vector<int>& gaps_ms_out) {
    static const std::vector<PaddingRule> kDefaultLens = {
        {100, 111, 1111},
        {50, 0, 3333},
    };
    static const std::vector<PaddingRule> kDefaultGaps = {
        {75, 0, 111},
    };
    const auto& lrules = lens_rules.empty() ? kDefaultLens : lens_rules;
    const auto& grules = lens_rules.empty() ? kDefaultGaps : gaps_rules;

    total_len_out = 0;
    lens_out.clear();
    lens_out.reserve(lrules.size());
    for (const auto& y : lrules) {
        size_t l = 0;
        if (y.prob >= rand_between(0, 100)) {
            l = static_cast<size_t>(rand_between(y.lo, y.hi));
        }
        lens_out.push_back(l);
        total_len_out += l;
    }

    gaps_ms_out.clear();
    gaps_ms_out.reserve(grules.size());
    for (const auto& y : grules) {
        int g = 0;
        if (y.prob >= rand_between(0, 100)) {
            g = static_cast<int>(rand_between(y.lo, y.hi));
        }
        gaps_ms_out.push_back(g);
    }
}

void derive_aead_key(const uint8_t* ctx, size_t ctx_len,
                     const uint8_t* key, size_t key_len,
                     uint8_t out32[32]) noexcept {
    blake3_hasher h;
    blake3_hasher_init_derive_key_raw(&h, ctx, ctx_len);
    blake3_hasher_update(&h, key, key_len);
    blake3_hasher_finalize(&h, out32, 32);
}

void derive_vless_ctr_key(const uint8_t* key, size_t key_len,
                          uint8_t out32[32]) noexcept {
    static const blake3_hasher kVlessProto = []() {
        blake3_hasher h;
        blake3_hasher_init_derive_key_raw(&h, "VLESS", 5);
        return h;
    }();
    blake3_hasher h = kVlessProto;
    blake3_hasher_update(&h, key, key_len);
    blake3_hasher_finalize(&h, out32, 32);
}

void blake3_sum256(const uint8_t* data, size_t len, uint8_t out32[32]) noexcept {
    blake3_hasher h;
    blake3_hasher_init(&h);
    blake3_hasher_update(&h, data, len);
    blake3_hasher_finalize(&h, out32, 32);
}

// ========================================================= Config parsers ==

bool parse_padding(const std::string& spec,
                   std::vector<PaddingRule>& lens_out,
                   std::vector<PaddingRule>& gaps_out,
                   std::string& error) {
    lens_out.clear();
    gaps_out.clear();
    if (spec.empty()) return true;
    const auto parts = split_char(spec, '.');
    int64_t max_len = 0;
    for (size_t i = 0; i < parts.size(); ++i) {
        const auto x = split_char(parts[i], '-');
        if (x.size() != 3) {
            error = "invalid VLESS padding rule";
            return false;
        }
        PaddingRule r;
        if (!parse_nonneg_int(x[0], r.prob) ||
            !parse_nonneg_int(x[1], r.lo) ||
            !parse_nonneg_int(x[2], r.hi)) {
            error = "invalid VLESS padding rule";
            return false;
        }
        if (i == 0 && (r.prob < 100 || r.lo < 35 || r.hi < 35)) {
            error = "first VLESS padding length must be at least 35 bytes with 100% probability";
            return false;
        }
        if ((i % 2) == 0) {
            lens_out.push_back(r);
            max_len += std::max(r.lo, r.hi);
        } else {
            gaps_out.push_back(r);
        }
    }
    if (max_len > static_cast<int64_t>(kMaxPaddingTotal)) {
        error = "total VLESS padding length exceeds 65553 bytes";
        return false;
    }
    return true;
}

namespace {

bool parse_mode(const std::string& s, XorMode& out) noexcept {
    if (s == "native") {
        out = XorMode::Native;
        return true;
    }
    if (s == "xorpub") {
        out = XorMode::XorPub;
        return true;
    }
    if (s == "random") {
        out = XorMode::Random;
        return true;
    }
    return false;
}

bool parse_padding_and_keys(const std::vector<std::string>& parts,
                            size_t alt_key_len,
                            std::vector<PaddingRule>& lens_out,
                            std::vector<PaddingRule>& gaps_out,
                            std::vector<std::vector<uint8_t>>& keys_out,
                            std::string& error) {
    size_t key_idx = 3;
    std::string pad_spec;
    while (key_idx < parts.size() && parts[key_idx].size() < 20) {
        if (!pad_spec.empty()) pad_spec.push_back('.');
        pad_spec += parts[key_idx];
        ++key_idx;
    }
    if (key_idx >= parts.size()) {
        error = "missing VLESS encryption key segment";
        return false;
    }
    if (!parse_padding(pad_spec, lens_out, gaps_out, error)) {
        return false;
    }
    keys_out.clear();
    for (size_t i = key_idx; i < parts.size(); ++i) {
        std::vector<uint8_t> decoded;
        if (!decode_raw_base64url(parts[i], decoded) ||
            (decoded.size() != 32 && decoded.size() != alt_key_len)) {
            error = "invalid VLESS encryption key segment";
            return false;
        }
        keys_out.push_back(std::move(decoded));
    }
    return !keys_out.empty();
}

}  // namespace

bool parse_decryption(const std::string& raw, ParsedDecryption& out,
                      std::string& error) {
    out = ParsedDecryption{};
    if (raw.empty() || raw == "none") return true;
    const auto parts = split_char(raw, '.');
    if (parts.size() < 4 || parts[0] != "mlkem768x25519plus") {
        error = "unsupported VLESS decryption configuration";
        return false;
    }
    if (!parse_mode(parts[1], out.xor_mode)) {
        error = "unsupported VLESS decryption mode";
        return false;
    }
    std::string ttl = parts[2];
    if (!ttl.empty() && ttl.back() == 's') ttl.pop_back();
    const auto range = split_char(ttl, '-');
    if (range.empty() || range.size() > 2 ||
        !parse_nonneg_int64(range[0], out.seconds_from)) {
        error = "invalid VLESS decryption ticket duration";
        return false;
    }
    if (range.size() == 2) {
        if (!parse_nonneg_int64(range[1], out.seconds_to)) {
            error = "invalid VLESS decryption ticket duration";
            return false;
        }
    }
    if (!parse_padding_and_keys(parts, MLKEM_SEED_BYTES,
                                out.padding_lens, out.padding_gaps,
                                out.keys, error)) {
        return false;
    }
    out.enabled = true;
    return true;
}

bool parse_encryption(const std::string& raw, ParsedEncryption& out,
                      std::string& error) {
    out = ParsedEncryption{};
    if (raw.empty() || raw == "none") return true;
    const auto parts = split_char(raw, '.');
    if (parts.size() < 4 || parts[0] != "mlkem768x25519plus") {
        error = "unsupported VLESS encryption configuration";
        return false;
    }
    if (!parse_mode(parts[1], out.xor_mode)) {
        error = "unsupported VLESS encryption mode";
        return false;
    }
    if (parts[2] == "1rtt") {
        out.use_0rtt = false;
    } else if (parts[2] == "0rtt") {
        out.use_0rtt = true;
    } else {
        error = "unsupported VLESS encryption rtt mode";
        return false;
    }
    if (!parse_padding_and_keys(parts, MLKEM768_PUBLIC_KEY_BYTES,
                                out.padding_lens, out.padding_gaps,
                                out.keys, error)) {
        return false;
    }
    out.enabled = true;
    return true;
}

// =========================================================== HeaderCtr / Xor ==

bool HeaderCtr::init(const uint8_t* key, size_t key_len,
                     const uint8_t iv[16]) noexcept {
    uint8_t ctr_key[32];
    derive_vless_ctr_key(key, key_len, ctr_key);
    AES_KEY k{};
    if (AES_set_encrypt_key(ctr_key, 256, &k) != 0) {
        OPENSSL_cleanse(ctr_key, sizeof(ctr_key));
        return false;
    }
    OPENSSL_cleanse(ctr_key, sizeof(ctr_key));
    init_with_aes_key(k, iv);
    return true;
}

void HeaderCtr::init_with_aes_key(const AES_KEY& aes_key,
                                  const uint8_t iv[16]) noexcept {
    aes_key_ = aes_key;
    std::memcpy(ivec_, iv, 16);
    std::memset(ecount_, 0, 16);
    num_ = 0;
    pos_ = kBufSize;
    active_ = true;
}

void HeaderCtr::refill() noexcept {
    std::memset(buf_, 0, kBufSize);
    AES_ctr128_encrypt(buf_, buf_, kBufSize, &aes_key_, ivec_, ecount_, &num_);
    pos_ = 0;
}

void HeaderCtr::xor_inplace(uint8_t* data, size_t len) noexcept {
    if (!active_ || len == 0) return;
    while (len > 0) {
        if (pos_ < kBufSize) {
            const size_t take = std::min(len, kBufSize - pos_);
            for (size_t i = 0; i < take; ++i) data[i] ^= buf_[pos_ + i];
            pos_ += take;
            data += take;
            len -= take;
            continue;
        }
        if (len >= kBufSize) {
            const size_t bulk = len & ~(kBufSize - 1);
            AES_ctr128_encrypt(data, data, bulk, &aes_key_, ivec_, ecount_, &num_);
            data += bulk;
            len -= bulk;
            continue;
        }
        refill();
    }
}

void HeaderXorFilter::init_tx(const uint8_t* key, size_t key_len,
                              const uint8_t iv[16], size_t skip) noexcept {
    (void)tx_ctr_.init(key, key_len, iv);
    tx_skip_ = skip;
    tx_hdr_len_ = 0;
}

void HeaderXorFilter::init_rx(const uint8_t* key, size_t key_len,
                              const uint8_t iv[16], size_t skip) noexcept {
    (void)rx_ctr_.init(key, key_len, iv);
    rx_skip_ = skip;
    rx_hdr_len_ = 0;
}

void HeaderXorFilter::tx_xor_inplace(uint8_t* data, size_t len) noexcept {
    if (!tx_ctr_.active() || len == 0) return;
    while (len > 0) {
        if (len <= tx_skip_) {
            tx_skip_ -= len;
            return;
        }
        data += tx_skip_;
        len -= tx_skip_;
        tx_skip_ = 0;
        if (tx_hdr_len_ == 0 && len >= 5) [[likely]] {
            tx_skip_ = decode_header_skip(data);
            tx_ctr_.xor_5_fast(data);
            data += 5;
            len -= 5;
            continue;
        }
        const size_t need = 5 - tx_hdr_len_;
        if (len < need) {
            std::memcpy(tx_hdr_ + tx_hdr_len_, data, len);
            tx_hdr_len_ += len;
            tx_ctr_.xor_inplace(data, len);
            return;
        }
        std::memcpy(tx_hdr_ + tx_hdr_len_, data, need);
        tx_skip_ = decode_header_skip(tx_hdr_);
        tx_hdr_len_ = 0;
        tx_ctr_.xor_inplace(data, need);
        data += need;
        len -= need;
    }
}

void HeaderXorFilter::rx_xor_inplace(uint8_t* data, size_t len) noexcept {
    if (!rx_ctr_.active() || len == 0) return;
    while (len > 0) {
        if (len <= rx_skip_) {
            rx_skip_ -= len;
            return;
        }
        data += rx_skip_;
        len -= rx_skip_;
        rx_skip_ = 0;
        if (rx_hdr_len_ == 0 && len >= 5) [[likely]] {
            rx_ctr_.xor_5_fast(data);
            rx_skip_ = decode_header_skip(data);
            data += 5;
            len -= 5;
            continue;
        }
        const size_t need = 5 - rx_hdr_len_;
        if (len < need) {
            rx_ctr_.xor_inplace(data, len);
            std::memcpy(rx_hdr_ + rx_hdr_len_, data, len);
            rx_hdr_len_ += len;
            return;
        }
        rx_ctr_.xor_inplace(data, need);
        std::memcpy(rx_hdr_ + rx_hdr_len_, data, need);
        rx_skip_ = decode_header_skip(rx_hdr_);
        rx_hdr_len_ = 0;
        data += need;
        len -= need;
    }
}

// ================================================================= EncAead ==

bool EncAead::init(const uint8_t* ctx, size_t ctx_len,
                   const uint8_t* united_key, size_t united_key_len,
                   bool use_aes) noexcept {
    reset();
    if (united_key_len > united_key_.size()) return false;
    uint8_t subkey[32];
    derive_aead_key(ctx, ctx_len, united_key, united_key_len, subkey);
    const EVP_AEAD* aead = use_aes ? EVP_aead_aes_256_gcm()
                                   : EVP_aead_chacha20_poly1305();
    const int ok = EVP_AEAD_CTX_init(&ctx_, aead, subkey, 32, kRecordTagLen, nullptr);
    OPENSSL_cleanse(subkey, sizeof(subkey));
    if (ok != 1) return false;
    std::memcpy(united_key_.data(), united_key, united_key_len);
    united_key_len_ = united_key_len;
    use_aes_ = use_aes;
    nonce_hi_ = 0;
    nonce_lo_ = 0;
    ok_ = true;
    return true;
}

void EncAead::reset() noexcept {
    if (ok_) {
        EVP_AEAD_CTX_cleanup(&ctx_);
        ok_ = false;
    }
    if (united_key_len_ > 0) {
        OPENSSL_cleanse(united_key_.data(), united_key_len_);
        united_key_len_ = 0;
    }
    nonce_hi_ = 0;
    nonce_lo_ = 0;
}

bool EncAead::rekey_from_wire(const uint8_t* wire, size_t wire_len,
                              const uint8_t* united_key,
                              size_t united_key_len) noexcept {
    std::array<uint8_t, 96> key_copy{};
    if (united_key_len > key_copy.size()) return false;
    std::memcpy(key_copy.data(), united_key, united_key_len);
    const bool aes = use_aes_;
    const bool ok = init(wire, wire_len, key_copy.data(), united_key_len, aes);
    OPENSSL_cleanse(key_copy.data(), united_key_len);
    return ok;
}

bool EncAead::seal_raw(uint8_t* dst_ct_and_tag, const uint8_t* plain,
                       size_t plain_len, const uint8_t* aad, size_t aad_len,
                       const uint8_t* explicit_nonce) noexcept {
    if (!ok_) return false;
    uint8_t nonce[12];
    if (explicit_nonce != nullptr) {
        std::memcpy(nonce, explicit_nonce, 12);
    } else {
        if (++nonce_lo_ == 0) ++nonce_hi_;
        write_nonce(nonce_hi_, nonce_lo_, nonce);
    }
    uint8_t tag[kRecordTagLen];
    size_t tag_len = 0;
    const int ok = EVP_AEAD_CTX_seal_scatter(
        &ctx_, dst_ct_and_tag, tag, &tag_len, sizeof(tag), nonce, sizeof(nonce),
        plain, plain_len, nullptr, 0, aad, aad_len);
    if (ok != 1 || tag_len != kRecordTagLen) return false;
    std::memcpy(dst_ct_and_tag + plain_len, tag, kRecordTagLen);
    return true;
}

bool EncAead::open_raw(uint8_t* dst_plain, const uint8_t* ct_and_tag,
                       size_t ct_and_tag_len, const uint8_t* aad, size_t aad_len,
                       const uint8_t* explicit_nonce) noexcept {
    if (!ok_ || ct_and_tag_len < kRecordTagLen) return false;
    uint8_t nonce[12];
    if (explicit_nonce != nullptr) {
        std::memcpy(nonce, explicit_nonce, 12);
    } else {
        if (++nonce_lo_ == 0) ++nonce_hi_;
        write_nonce(nonce_hi_, nonce_lo_, nonce);
    }
    const size_t plain_len = ct_and_tag_len - kRecordTagLen;
    return EVP_AEAD_CTX_open_gather(
               &ctx_, dst_plain, nonce, sizeof(nonce),
               ct_and_tag, plain_len, ct_and_tag + plain_len, kRecordTagLen,
               aad, aad_len) == 1;
}

size_t EncAead::seal_inplace(uint8_t* __restrict rec, size_t payload_len) noexcept {
    if (!ok_ || payload_len == 0 || payload_len > kMaxPlaintextLen) return 0;
    if (++nonce_lo_ == 0) ++nonce_hi_;
    const bool hit_max = (nonce_hi_ == 0xFFFFFFFFu && nonce_lo_ == 0xFFFFFFFFFFFFFFFFULL);
    uint8_t nonce[12];
    write_nonce(nonce_hi_, nonce_lo_, nonce);
    encode_header(rec, payload_len + kRecordTagLen);
    size_t tag_len = 0;
    const int ok = EVP_AEAD_CTX_seal_scatter(
        &ctx_, rec + kRecordHeaderLen, rec + kRecordHeaderLen + payload_len,
        &tag_len, kRecordTagLen, nonce, sizeof(nonce),
        rec + kRecordHeaderLen, payload_len, nullptr, 0, rec, kRecordHeaderLen);
    if (ok != 1 || tag_len != kRecordTagLen) return 0;
    const size_t wire_len = kRecordHeaderLen + payload_len + kRecordTagLen;
    if (hit_max && !rekey_from_wire(rec, wire_len, united_key_.data(), united_key_len_)) {
        return 0;
    }
    return wire_len;
}

size_t EncAead::seal_into(uint8_t* __restrict rec,
                          const uint8_t* __restrict payload,
                          size_t payload_len) noexcept {
    if (!ok_ || payload_len == 0 || payload_len > kMaxPlaintextLen) return 0;
    if (++nonce_lo_ == 0) ++nonce_hi_;
    const bool hit_max = (nonce_hi_ == 0xFFFFFFFFu && nonce_lo_ == 0xFFFFFFFFFFFFFFFFULL);
    uint8_t nonce[12];
    write_nonce(nonce_hi_, nonce_lo_, nonce);
    encode_header(rec, payload_len + kRecordTagLen);
    size_t tag_len = 0;
    const int ok = EVP_AEAD_CTX_seal_scatter(
        &ctx_, rec + kRecordHeaderLen, rec + kRecordHeaderLen + payload_len,
        &tag_len, kRecordTagLen, nonce, sizeof(nonce),
        payload, payload_len, nullptr, 0, rec, kRecordHeaderLen);
    if (ok != 1 || tag_len != kRecordTagLen) return 0;
    const size_t wire_len = kRecordHeaderLen + payload_len + kRecordTagLen;
    if (hit_max && !rekey_from_wire(rec, wire_len, united_key_.data(), united_key_len_)) {
        return 0;
    }
    return wire_len;
}

size_t EncAead::seal_two_into(uint8_t* __restrict rec,
                              const uint8_t* __restrict p1, size_t n1,
                              const uint8_t* __restrict p2, size_t n2) noexcept {
    const size_t total = n1 + n2;
    if (!ok_ || total == 0 || total > kMaxPlaintextLen) return 0;
    if (++nonce_lo_ == 0) ++nonce_hi_;
    const bool hit_max = (nonce_hi_ == 0xFFFFFFFFu && nonce_lo_ == 0xFFFFFFFFFFFFFFFFULL);
    uint8_t nonce[12];
    write_nonce(nonce_hi_, nonce_lo_, nonce);
    encode_header(rec, total + kRecordTagLen);
    CRYPTO_IOVEC iov[2];
    size_t niov = 0;
    if (n1 > 0) {
        iov[niov].in = p1;
        iov[niov].out = rec + kRecordHeaderLen;
        iov[niov].len = n1;
        ++niov;
    }
    if (n2 > 0) {
        iov[niov].in = p2;
        iov[niov].out = rec + kRecordHeaderLen + n1;
        iov[niov].len = n2;
        ++niov;
    }
    CRYPTO_IVEC aad[1] = {{rec, kRecordHeaderLen}};
    size_t tag_len = 0;
    const int ok = EVP_AEAD_CTX_sealv(
        &ctx_, iov, niov, rec + kRecordHeaderLen + total, &tag_len, kRecordTagLen,
        nonce, sizeof(nonce), aad, 1);
    if (ok != 1 || tag_len != kRecordTagLen) return 0;
    const size_t wire_len = kRecordHeaderLen + total + kRecordTagLen;
    if (hit_max && !rekey_from_wire(rec, wire_len, united_key_.data(), united_key_len_)) {
        return 0;
    }
    return wire_len;
}

bool EncAead::open_inplace(uint8_t* __restrict rec, size_t wire_len,
                           size_t& out_plain_len) noexcept {
    out_plain_len = 0;
    if (!ok_ || wire_len < kRecordHeaderLen + kMinWireBodyLen) return false;
    const size_t body_len = wire_len - kRecordHeaderLen;
    const size_t plain_len = body_len - kRecordTagLen;
    if (++nonce_lo_ == 0) ++nonce_hi_;
    const bool hit_max = (nonce_hi_ == 0xFFFFFFFFu && nonce_lo_ == 0xFFFFFFFFFFFFFFFFULL);
    uint8_t nonce[12];
    write_nonce(nonce_hi_, nonce_lo_, nonce);
    // Save wire bytes only in the 1-in-2^96 MaxNonce rollover case.
    std::vector<uint8_t> rekey_wire;
    if (hit_max) [[unlikely]] {
        rekey_wire.assign(rec, rec + wire_len);
    }
    const int ok = EVP_AEAD_CTX_open_gather(
        &ctx_, rec + kRecordHeaderLen, nonce, sizeof(nonce),
        rec + kRecordHeaderLen, plain_len,
        rec + kRecordHeaderLen + plain_len, kRecordTagLen,
        rec, kRecordHeaderLen);
    if (ok != 1) return false;
    if (hit_max && !rekey_from_wire(rekey_wire.data(), rekey_wire.size(),
                                    united_key_.data(), united_key_len_)) {
        return false;
    }
    out_plain_len = plain_len;
    return true;
}

size_t EncAead::seal_inplace_at_seq(uint64_t seq_lo, uint8_t* __restrict rec,
                                    size_t payload_len) const noexcept {
    if (!ok_ || payload_len == 0 || payload_len > kMaxPlaintextLen) return 0;
    uint8_t nonce[12];
    write_nonce(nonce_hi_, seq_lo, nonce);
    encode_header(rec, payload_len + kRecordTagLen);
    size_t tag_len = 0;
    const int ok = EVP_AEAD_CTX_seal_scatter(
        &ctx_, rec + kRecordHeaderLen, rec + kRecordHeaderLen + payload_len,
        &tag_len, kRecordTagLen, nonce, sizeof(nonce),
        rec + kRecordHeaderLen, payload_len, nullptr, 0, rec, kRecordHeaderLen);
    if (ok != 1 || tag_len != kRecordTagLen) return 0;
    return kRecordHeaderLen + payload_len + kRecordTagLen;
}

size_t EncAead::seal_into_at_seq(uint64_t seq_lo, uint8_t* __restrict rec,
                                 const uint8_t* __restrict payload,
                                 size_t payload_len) const noexcept {
    if (!ok_ || payload_len == 0 || payload_len > kMaxPlaintextLen) return 0;
    uint8_t nonce[12];
    write_nonce(nonce_hi_, seq_lo, nonce);
    encode_header(rec, payload_len + kRecordTagLen);
    size_t tag_len = 0;
    const int ok = EVP_AEAD_CTX_seal_scatter(
        &ctx_, rec + kRecordHeaderLen, rec + kRecordHeaderLen + payload_len,
        &tag_len, kRecordTagLen, nonce, sizeof(nonce),
        payload, payload_len, nullptr, 0, rec, kRecordHeaderLen);
    if (ok != 1 || tag_len != kRecordTagLen) return 0;
    return kRecordHeaderLen + payload_len + kRecordTagLen;
}

size_t EncAead::seal_two_into_at_seq(uint64_t seq_lo, uint8_t* __restrict rec,
                                     const uint8_t* __restrict p1, size_t n1,
                                     const uint8_t* __restrict p2,
                                     size_t n2) const noexcept {
    const size_t total = n1 + n2;
    if (!ok_ || total == 0 || total > kMaxPlaintextLen) return 0;
    uint8_t nonce[12];
    write_nonce(nonce_hi_, seq_lo, nonce);
    encode_header(rec, total + kRecordTagLen);
    CRYPTO_IOVEC iov[2];
    size_t niov = 0;
    if (n1 > 0) {
        iov[niov].in = p1;
        iov[niov].out = rec + kRecordHeaderLen;
        iov[niov].len = n1;
        ++niov;
    }
    if (n2 > 0) {
        iov[niov].in = p2;
        iov[niov].out = rec + kRecordHeaderLen + n1;
        iov[niov].len = n2;
        ++niov;
    }
    CRYPTO_IVEC aad[1] = {{rec, kRecordHeaderLen}};
    size_t tag_len = 0;
    const int ok = EVP_AEAD_CTX_sealv(
        &ctx_, iov, niov, rec + kRecordHeaderLen + total, &tag_len, kRecordTagLen,
        nonce, sizeof(nonce), aad, 1);
    if (ok != 1 || tag_len != kRecordTagLen) return 0;
    return kRecordHeaderLen + total + kRecordTagLen;
}

bool EncAead::open_inplace_at_seq(uint64_t seq_lo, uint8_t* __restrict rec,
                                  size_t wire_len,
                                  size_t& out_plain_len) const noexcept {
    out_plain_len = 0;
    if (!ok_ || wire_len < kRecordHeaderLen + kMinWireBodyLen) return false;
    const size_t body_len = wire_len - kRecordHeaderLen;
    const size_t plain_len = body_len - kRecordTagLen;
    uint8_t nonce[12];
    write_nonce(nonce_hi_, seq_lo, nonce);
    if (EVP_AEAD_CTX_open_gather(
            &ctx_, rec + kRecordHeaderLen, nonce, sizeof(nonce),
            rec + kRecordHeaderLen, plain_len,
            rec + kRecordHeaderLen + plain_len, kRecordTagLen,
            rec, kRecordHeaderLen) != 1) {
        return false;
    }
    out_plain_len = plain_len;
    return true;
}

// ====================================================== Server/ClientState ==

std::shared_ptr<ServerState> ServerState::create(const ParsedDecryption& cfg,
                                                 std::string& error) {
    if (!cfg.enabled || cfg.keys.empty()) {
        error = "invalid VLESS decryption configuration";
        return nullptr;
    }
    auto st = std::make_shared<ServerState>();
    st->xor_mode_ = cfg.xor_mode;
    st->seconds_from_ = cfg.seconds_from;
    st->seconds_to_ = cfg.seconds_to;
    st->padding_lens_ = cfg.padding_lens;
    st->padding_gaps_ = cfg.padding_gaps;
    st->keys_.reserve(cfg.keys.size());

    size_t relays_len = 0;
    for (const auto& k : cfg.keys) {
        RelayKey rk;
        std::vector<uint8_t> pub;
        if (k.size() == 32) {
            rk.is_mlkem = false;
            rk.share_len = 32;
            std::memcpy(rk.x25519_priv.data(), k.data(), 32);
            pub.resize(32);
            X25519_public_from_private(pub.data(), rk.x25519_priv.data());
            relays_len += 32 + 32;
        } else if (k.size() == MLKEM_SEED_BYTES) {
            rk.is_mlkem = true;
            rk.share_len = MLKEM768_CIPHERTEXT_BYTES;
            if (MLKEM768_private_key_from_seed(&rk.mlkem_priv, k.data(), k.size()) != 1) {
                error = "invalid VLESS decryption ML-KEM-768 key";
                return nullptr;
            }
            MLKEM768_public_key ek{};
            MLKEM768_public_from_private(&ek, &rk.mlkem_priv);
            pub.resize(MLKEM768_PUBLIC_KEY_BYTES);
            if (!marshal_mlkem768_pub(ek, pub.data())) {
                error = "invalid VLESS decryption ML-KEM-768 key";
                return nullptr;
            }
            relays_len += MLKEM768_CIPHERTEXT_BYTES + 32;
        } else {
            error = "invalid VLESS decryption key length";
            return nullptr;
        }
        blake3_sum256(pub.data(), pub.size(), rk.hash32.data());
        uint8_t ctr_key[32];
        derive_vless_ctr_key(pub.data(), pub.size(), ctr_key);
        const int rc = AES_set_encrypt_key(ctr_key, 256, &rk.pub_ctr_key);
        OPENSSL_cleanse(ctr_key, sizeof(ctr_key));
        if (rc != 0) {
            error = "failed to expand VLESS decryption relay key";
            return nullptr;
        }
        st->keys_.push_back(std::move(rk));
    }
    st->relays_len_ = relays_len - 32;
    return st;
}

void ServerState::store_ticket(const uint8_t ticket[16],
                               const uint8_t pfs_key[64],
                               int64_t now_unix) noexcept {
    if (seconds_from_ == 0 && seconds_to_ == 0) return;
    const size_t sidx = static_cast<size_t>(ticket[2]) & (kNumTicketShards - 1);
    auto& shard = shards_[sidx];
    std::array<uint8_t, 16> tkey{};
    std::memcpy(tkey.data(), ticket, 16);
    const int64_t ttl_max = std::max(seconds_from_, seconds_to_);
    const int64_t expire = now_unix + ttl_max + 120;

    std::lock_guard<std::mutex> lock(shard.mu);
    // Lazy expiry sweep every 60s (zero background threads).
    if (now_unix - shard.last_sweep_unix >= 60) {
        shard.last_sweep_unix = now_unix;
        shard.map.erase_if([&](const std::array<uint8_t, 16>&, const TicketEntry& e) {
            return e.expire_unix <= now_unix;
        });
    }
    while (shard.fifo_count >= TicketShard::kMaxTicketsPerShard) {
        const auto& oldest = shard.fifo[shard.fifo_head];
        shard.map.erase(oldest);
        shard.fifo_head = (shard.fifo_head + 1) % TicketShard::kMaxTicketsPerShard;
        --shard.fifo_count;
    }
    const size_t ins = (shard.fifo_head + shard.fifo_count) % TicketShard::kMaxTicketsPerShard;
    shard.fifo[ins] = tkey;
    ++shard.fifo_count;

    TicketEntry entry;
    std::memcpy(entry.pfs_key.data(), pfs_key, 64);
    entry.expire_unix = expire;
    shard.map.insert_or_assign(tkey, std::move(entry));
}

ServerState::TicketResult ServerState::consume_ticket(
    const uint8_t ticket[16], const uint8_t nfs_key[32],
    int64_t now_unix, uint8_t pfs_key_out[64]) noexcept {
    if (seconds_from_ == 0 && seconds_to_ == 0) {
        return TicketResult::NotFoundOrExpired;
    }
    const size_t sidx = static_cast<size_t>(ticket[2]) & (kNumTicketShards - 1);
    auto& shard = shards_[sidx];
    std::array<uint8_t, 16> tkey{};
    std::memcpy(tkey.data(), ticket, 16);
    std::array<uint8_t, 32> nkey{};
    std::memcpy(nkey.data(), nfs_key, 32);

    std::lock_guard<std::mutex> lock(shard.mu);
    auto* entry = shard.map.find(tkey);
    if (!entry) return TicketResult::NotFoundOrExpired;
    if (entry->expire_unix <= now_unix) {
        shard.map.erase(tkey);
        return TicketResult::NotFoundOrExpired;
    }
    for (uint8_t i = 0; i < entry->inline_count; ++i) {
        if (CRYPTO_memcmp(entry->inline_nfs[i].data(), nkey.data(), 32) == 0) {
            return TicketResult::Replay;
        }
    }
    if (entry->spill_nfs) {
        if (entry->spill_nfs->find(nkey) != nullptr) {
            return TicketResult::Replay;
        }
        if (entry->spill_nfs->size() >= TicketShard::kMaxNfsPerTicket) {
            // Bounded replay set: retire ticket so client refreshes cleanly via 1-RTT.
            shard.map.erase(tkey);
            return TicketResult::NotFoundOrExpired;
        }
        entry->spill_nfs->insert_or_assign(nkey, uint8_t(1));
    } else if (entry->inline_count < entry->inline_nfs.size()) {
        entry->inline_nfs[entry->inline_count++] = nkey;
    } else {
        entry->spill_nfs = std::make_unique<
            FlatHashMap<std::array<uint8_t, 32>, uint8_t, NfsKeyHash>>();
        entry->spill_nfs->insert_or_assign(nkey, uint8_t(1));
    }
    std::memcpy(pfs_key_out, entry->pfs_key.data(), 64);
    return TicketResult::Ok;
}

std::shared_ptr<ClientState> ClientState::create(const ParsedEncryption& cfg,
                                                 std::string& error) {
    if (!cfg.enabled || cfg.keys.empty()) {
        error = "invalid VLESS encryption configuration";
        return nullptr;
    }
    auto st = std::make_shared<ClientState>();
    st->xor_mode_ = cfg.xor_mode;
    st->use_0rtt_ = cfg.use_0rtt;
    st->padding_lens_ = cfg.padding_lens;
    st->padding_gaps_ = cfg.padding_gaps;
    st->keys_.reserve(cfg.keys.size());

    size_t relays_len = 0;
    for (const auto& k : cfg.keys) {
        RelayKey rk;
        if (k.size() == 32) {
            rk.is_mlkem = false;
            rk.share_len = 32;
            std::memcpy(rk.x25519_pub.data(), k.data(), 32);
            relays_len += 32 + 32;
        } else if (k.size() == MLKEM768_PUBLIC_KEY_BYTES) {
            rk.is_mlkem = true;
            rk.share_len = MLKEM768_CIPHERTEXT_BYTES;
            if (!parse_mlkem768_pub(k.data(), k.size(), rk.mlkem_pub)) {
                error = "invalid VLESS encryption ML-KEM-768 key";
                return nullptr;
            }
            relays_len += MLKEM768_CIPHERTEXT_BYTES + 32;
        } else {
            error = "invalid VLESS encryption key length";
            return nullptr;
        }
        blake3_sum256(k.data(), k.size(), rk.hash32.data());
        uint8_t ctr_key[32];
        derive_vless_ctr_key(k.data(), k.size(), ctr_key);
        const int rc = AES_set_encrypt_key(ctr_key, 256, &rk.pub_ctr_key);
        OPENSSL_cleanse(ctr_key, sizeof(ctr_key));
        if (rc != 0) {
            error = "failed to expand VLESS encryption relay key";
            return nullptr;
        }
        st->keys_.push_back(std::move(rk));
    }
    st->relays_len_ = relays_len - 32;
    return st;
}

bool ClientState::load_ticket(int64_t now_unix, uint8_t pfs_key_out[64],
                              uint8_t ticket_out[16]) const noexcept {
    if (!use_0rtt_) return false;
    std::lock_guard<std::mutex> lock(ticket_mu_);
    if (now_unix >= expire_unix_) return false;
    std::memcpy(pfs_key_out, pfs_key_.data(), 64);
    std::memcpy(ticket_out, ticket_.data(), 16);
    return true;
}

void ClientState::save_ticket(int64_t expire_unix, const uint8_t pfs_key[64],
                              const uint8_t ticket[16]) noexcept {
    if (!use_0rtt_) return;
    std::lock_guard<std::mutex> lock(ticket_mu_);
    expire_unix_ = expire_unix;
    std::memcpy(pfs_key_.data(), pfs_key, 64);
    std::memcpy(ticket_.data(), ticket, 16);
}

void ClientState::invalidate_ticket_if_matches(const uint8_t pfs_key[64]) noexcept {
    std::lock_guard<std::mutex> lock(ticket_mu_);
    if (expire_unix_ > 0 &&
        CRYPTO_memcmp(pfs_key_.data(), pfs_key, 64) == 0) {
        expire_unix_ = 0;
    }
}

// =========================================================== SessionEngine ==

namespace {

const uint8_t kMaxNonce[12] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                               0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

}  // namespace

SessionEngine::SessionEngine(std::shared_ptr<ServerState> state)
    : state_(std::move(state)) {}

bool SessionEngine::handshake_fd(int fd, const std::atomic<bool>* stopping,
                                 int total_timeout_ms,
                                 int inter_chunk_timeout_ms) {
    auto deadline = std::chrono::steady_clock::now() +
                    std::chrono::milliseconds(std::max(1000, total_timeout_ms));
    const ReadFn read_exact = [fd, deadline, inter_chunk_timeout_ms, stopping](
                                  uint8_t* dst, size_t n) {
        return read_exact_fd_deadline(fd, dst, n, deadline,
                                      inter_chunk_timeout_ms, stopping);
    };
    const WriteFn write_all = [fd](const uint8_t* data, size_t n) {
        return write_all_fd_raw(fd, data, n);
    };
    return complete_handshake(read_exact, write_all, stopping, nullptr, 0);
}

bool SessionEngine::handshake_stream(const ReadFn& read_exact,
                                     const WriteFn& write_all,
                                     const std::atomic<bool>* stopping) {
    return complete_handshake(read_exact, write_all, stopping, nullptr, 0);
}

bool SessionEngine::complete_handshake(const ReadFn& read_exact,
                                       const WriteFn& write_all,
                                       const std::atomic<bool>* stopping,
                                       const uint8_t*, size_t) {
    if (!state_) return false;
    const size_t iv_and_relays_len = 16 + state_->relays_len_;
    AlignedRawBuf iv_and_relays;
    iv_and_relays.ensure_capacity(iv_and_relays_len);
    if (!read_exact(iv_and_relays.data(), iv_and_relays_len)) return false;

    const uint8_t* iv = iv_and_relays.data();
    uint8_t* relays = iv_and_relays.data() + 16;
    size_t rem = state_->relays_len_;
    uint8_t nfs_key[32]{};
    HeaderCtr last_ctr;

    for (size_t j = 0; j < state_->keys_.size(); ++j) {
        const auto& rk = state_->keys_[j];
        if (rem < rk.share_len) return false;
        if (j > 0) {
            last_ctr.xor_inplace(relays, 32);
        }
        if (state_->xor_mode_ != XorMode::Native) {
            HeaderCtr pub_ctr;
            pub_ctr.init_with_aes_key(rk.pub_ctr_key, iv);
            pub_ctr.xor_inplace(relays, rk.share_len);
        }
        if (rk.is_mlkem) {
            if (MLKEM768_decap(nfs_key, relays, MLKEM768_CIPHERTEXT_BYTES,
                               &rk.mlkem_priv) != 1) {
                return false;
            }
        } else {
            // Reject peer X25519 share with high bit set (matches Xray server.go:154).
            if ((relays[31] & 0x80u) != 0) return false;
            if (X25519(nfs_key, rk.x25519_priv.data(), relays) != 1) return false;
        }
        if (j + 1 == state_->keys_.size()) break;
        relays += rk.share_len;
        rem -= rk.share_len;
        if (rem < 32) return false;
        if (!last_ctr.init(nfs_key, 32, iv)) return false;
        last_ctr.xor_inplace(relays, 32);
        if (CRYPTO_memcmp(relays, state_->keys_[j + 1].hash32.data(), 32) != 0) return false;
        relays += 32;
        rem -= 32;
    }

    uint8_t enc_len[18];
    if (!read_exact(enc_len, sizeof(enc_len))) return false;

    use_aes_ = true;
    EncAead nfs_aead;
    uint8_t dec_len_buf[2]{};
    if (!nfs_aead.init(iv, 16, nfs_key, 32, true) ||
        !nfs_aead.open_raw(dec_len_buf, enc_len, sizeof(enc_len), nullptr, 0)) {
        use_aes_ = false;
        if (!nfs_aead.init(iv, 16, nfs_key, 32, false) ||
            !nfs_aead.open_raw(dec_len_buf, enc_len, sizeof(enc_len), nullptr, 0)) {
            return false;
        }
    }
    const size_t decoded_len = (static_cast<size_t>(dec_len_buf[0]) << 8) | dec_len_buf[1];

    // ---- 0-RTT path (decoded_len == 32) ----
    if (decoded_len == 32) {
        if (state_->seconds_from_ == 0 && state_->seconds_to_ == 0) return false;
        uint8_t enc_ticket[32];
        if (!read_exact(enc_ticket, sizeof(enc_ticket))) return false;
        uint8_t ticket[16];
        if (!nfs_aead.open_raw(ticket, enc_ticket, sizeof(enc_ticket), nullptr, 0)) {
            return false;
        }
        uint8_t pfs_key[64];
        auto tres = state_->consume_ticket(ticket, nfs_key, wall_now_unix(), pfs_key);
        if (tres == ServerState::TicketResult::NotFoundOrExpired) {
            const size_t noise_len = static_cast<size_t>(rand_between(1279, 2279));
            AlignedRawBuf noise;
            noise.ensure_capacity(noise_len);
            size_t dummy = 0;
            do {
                fill_random(noise.data(), noise_len);
            } while (decode_header_checked(noise.data(), dummy) ||
                     (noise_len >= 21 && decode_header_checked(noise.data() + 16, dummy)));
            (void)write_all(noise.data(), noise_len);
            return false;
        }
        if (tres != ServerState::TicketResult::Ok) return false;

        std::memcpy(united_key_.data(), pfs_key, 64);
        std::memcpy(united_key_.data() + 64, nfs_key, 32);
        OPENSSL_cleanse(pfs_key, sizeof(pfs_key));
        OPENSSL_cleanse(nfs_key, sizeof(nfs_key));

        fill_random(pre_write_.data(), 16);
        has_pre_write_ = true;
        is_0rtt_ = true;

        if (!app_writer_.init(pre_write_.data(), 16, united_key_.data(), 96, use_aes_) ||
            !app_reader_.init(enc_ticket, 32, united_key_.data(), 96, use_aes_)) {
            return false;
        }
        if (state_->xor_mode_ == XorMode::Random) {
            xor_filter_.init_tx(united_key_.data(), 96, pre_write_.data(), 16);
            xor_filter_.init_rx(united_key_.data(), 96, iv, 0);
        }
        return true;
    }

    // ---- 1-RTT path (decoded_len >= 1184 + 32 + 16 = 1232) ----
    if (decoded_len < MLKEM768_PUBLIC_KEY_BYTES + 32 + kRecordTagLen) return false;
    AlignedRawBuf enc_pfs;
    enc_pfs.ensure_capacity(decoded_len);
    if (!read_exact(enc_pfs.data(), decoded_len)) return false;
    if (!nfs_aead.open_raw(enc_pfs.data(), enc_pfs.data(), decoded_len, nullptr, 0)) {
        return false;
    }

    MLKEM768_public_key client_mlkem_pub{};
    if (!parse_mlkem768_pub(enc_pfs.data(), MLKEM768_PUBLIC_KEY_BYTES, client_mlkem_pub)) {
        return false;
    }
    uint8_t mlkem_ct[MLKEM768_CIPHERTEXT_BYTES];
    uint8_t mlkem_ss[MLKEM_SHARED_SECRET_BYTES];
    MLKEM768_encap(mlkem_ct, mlkem_ss, &client_mlkem_pub);

    uint8_t x25519_priv[32];
    uint8_t x25519_pub[32];
    uint8_t x25519_ss[32];
    X25519_keypair(x25519_pub, x25519_priv);
    const int xok = X25519(x25519_ss, x25519_priv,
                           enc_pfs.data() + MLKEM768_PUBLIC_KEY_BYTES);
    OPENSSL_cleanse(x25519_priv, sizeof(x25519_priv));
    if (xok != 1) return false;

    uint8_t pfs_key[64];
    std::memcpy(pfs_key, mlkem_ss, 32);
    std::memcpy(pfs_key + 32, x25519_ss, 32);
    OPENSSL_cleanse(mlkem_ss, sizeof(mlkem_ss));
    OPENSSL_cleanse(x25519_ss, sizeof(x25519_ss));

    uint8_t server_pfs_pub[MLKEM768_CIPHERTEXT_BYTES + 32];
    std::memcpy(server_pfs_pub, mlkem_ct, MLKEM768_CIPHERTEXT_BYTES);
    std::memcpy(server_pfs_pub + MLKEM768_CIPHERTEXT_BYTES, x25519_pub, 32);

    std::memcpy(united_key_.data(), pfs_key, 64);
    std::memcpy(united_key_.data() + 64, nfs_key, 32);
    OPENSSL_cleanse(nfs_key, sizeof(nfs_key));

    if (!app_writer_.init(server_pfs_pub, sizeof(server_pfs_pub),
                          united_key_.data(), 96, use_aes_) ||
        !app_reader_.init(enc_pfs.data(), MLKEM768_PUBLIC_KEY_BYTES + 32,
                          united_key_.data(), 96, use_aes_)) {
        OPENSSL_cleanse(pfs_key, sizeof(pfs_key));
        return false;
    }

    uint8_t ticket[16];
    fill_random(ticket, sizeof(ticket));
    int64_t seconds = 0;
    if (state_->seconds_to_ == 0) {
        seconds = state_->seconds_from_ * rand_between(50, 100) / 100;
    } else {
        seconds = rand_between(state_->seconds_from_, state_->seconds_to_);
    }
    seconds = std::clamp<int64_t>(seconds, 0, 65535);
    ticket[0] = static_cast<uint8_t>((seconds >> 8) & 0xFF);
    ticket[1] = static_cast<uint8_t>(seconds & 0xFF);
    if (seconds > 0) {
        state_->store_ticket(ticket, pfs_key, wall_now_unix());
    }
    OPENSSL_cleanse(pfs_key, sizeof(pfs_key));

    size_t pad_len = 0;
    std::vector<size_t> pad_lens;
    std::vector<int> pad_gaps;
    create_padding(state_->padding_lens_, state_->padding_gaps_,
                   pad_len, pad_lens, pad_gaps);
    if (pad_len < 34) return false;

    constexpr size_t kPfsExLen = MLKEM768_CIPHERTEXT_BYTES + 32 + kRecordTagLen;  // 1136
    constexpr size_t kTicketExLen = 32;
    const size_t hello_len = kPfsExLen + kTicketExLen + pad_len;
    AlignedRawBuf server_hello;
    server_hello.ensure_capacity(hello_len);
    uint8_t* sh = server_hello.data();
    std::memset(sh + kPfsExLen + kTicketExLen + 18, 0, pad_len - 34);

    if (!nfs_aead.seal_raw(sh, server_pfs_pub, sizeof(server_pfs_pub),
                           nullptr, 0, kMaxNonce)) {
        return false;
    }
    if (!app_writer_.seal_raw(sh + kPfsExLen, ticket, sizeof(ticket), nullptr, 0)) {
        return false;
    }
    uint8_t* pad = sh + kPfsExLen + kTicketExLen;
    const uint8_t pad_body_len_be[2] = {
        static_cast<uint8_t>(((pad_len - 18) >> 8) & 0xFF),
        static_cast<uint8_t>((pad_len - 18) & 0xFF),
    };
    if (!app_writer_.seal_raw(pad, pad_body_len_be, 2, nullptr, 0) ||
        !app_writer_.seal_raw(pad + 18, pad + 18, pad_len - 34, nullptr, 0)) {
        return false;
    }

    pad_lens[0] += kPfsExLen + kTicketExLen;
    size_t sent_off = 0;
    for (size_t i = 0; i < pad_lens.size(); ++i) {
        if (pad_lens[i] > 0) {
            if (!write_all(sh + sent_off, pad_lens[i])) return false;
            sent_off += pad_lens[i];
        }
        if (i < pad_gaps.size() && pad_gaps[i] > 0) {
            if (!sleep_interruptible_ms(pad_gaps[i], stopping)) return false;
        }
    }

    // Consume and authenticate client's trailing padding (nfs_aead nonces 3 & 4).
    if (!read_exact(enc_len, sizeof(enc_len))) return false;
    if (!nfs_aead.open_raw(dec_len_buf, enc_len, sizeof(enc_len), nullptr, 0)) {
        return false;
    }
    const size_t cpad_len = (static_cast<size_t>(dec_len_buf[0]) << 8) | dec_len_buf[1];
    if (cpad_len < kRecordTagLen) return false;
    AlignedRawBuf cpad;
    cpad.ensure_capacity(cpad_len);
    if (!read_exact(cpad.data(), cpad_len)) return false;
    if (!nfs_aead.open_raw(cpad.data(), cpad.data(), cpad_len, nullptr, 0)) {
        return false;
    }

    if (state_->xor_mode_ == XorMode::Random) {
        xor_filter_.init_tx(united_key_.data(), 96, ticket, 0);
        xor_filter_.init_rx(united_key_.data(), 96, iv, 0);
    }
    is_0rtt_ = false;
    return true;
}

bool SessionEngine::fill_wire_fd(int fd, int timeout_ms, bool& timed_out,
                                 size_t min_cap) {
    timed_out = false;
    if (wire_head_ >= wire_tail_) {
        wire_head_ = 0;
        wire_tail_ = 0;
    } else if (wire_head_ > 0 &&
               (client_wire_.capacity() <= wire_tail_ ||
                client_wire_.capacity() - wire_tail_ < kMaxRecordWireLen + 8)) {
        const size_t avail = wire_tail_ - wire_head_;
        std::memmove(client_wire_.data(), client_wire_.data() + wire_head_, avail);
        wire_head_ = 0;
        wire_tail_ = avail;
    }
    const size_t target_min = std::max<size_t>(min_cap, kMaxRecordWireLen + 8);
    if (client_wire_.capacity() < target_min) {
        client_wire_.ensure_capacity(target_min, wire_tail_);
    }
    if (client_wire_.capacity() <= wire_tail_ ||
        client_wire_.capacity() - wire_tail_ < kMaxRecordWireLen + 8) {
        client_wire_.ensure_capacity(wire_tail_ + kMaxRecordWireLen + 8, wire_tail_);
    }
    const size_t room = client_wire_.capacity() - wire_tail_;
    if (room == 0) return false;
    if (timeout_ms >= 0) {
        pollfd pfd{fd, POLLIN, 0};
        for (;;) {
            int pr = ::poll(&pfd, 1, std::max(1, timeout_ms));
            if (pr < 0) {
                if (errno == EINTR) continue;
                return false;
            }
            if (pr == 0) {
                timed_out = true;
                return false;
            }
            break;
        }
    }
    for (;;) {
        ssize_t r = ::recv(fd, client_wire_.data() + wire_tail_, room, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (r == 0) {
            peer_closed_ = true;
            return false;
        }
        const size_t got = static_cast<size_t>(r);
        if (xor_filter_.rx_active()) {
            xor_filter_.rx_xor_inplace(client_wire_.data() + wire_tail_, got);
        }
        wire_tail_ += got;
        return true;
    }
}

int SessionEngine::read_client_span_timeout(int fd, const uint8_t*& out_ptr,
                                            size_t& out_len, int timeout_ms) {
    out_ptr = nullptr;
    out_len = 0;
    if (!app_reader_.ok()) return 0;
    if (plain_spill_pos_ < plain_spill_.size()) {
        out_ptr = plain_spill_.data() + plain_spill_pos_;
        out_len = plain_spill_.size() - plain_spill_pos_;
        plain_spill_pos_ = plain_spill_.size();
        return 1;
    }
    for (;;) {
        const size_t avail = wire_tail_ - wire_head_;
        if (avail >= kRecordHeaderLen) {
            uint8_t* rec = client_wire_.data() + wire_head_;
            size_t body_len = 0;
            if (!decode_header_checked(rec, body_len)) return 0;
            const size_t total = kRecordHeaderLen + body_len;
            if (avail >= total) {
                wire_head_ += total;
                size_t plen = 0;
                if (!app_reader_.open_inplace(rec, total, plen)) return 0;
                out_ptr = rec + kRecordHeaderLen;
                out_len = plen;
                return 1;
            }
        }
        if (peer_closed_) return 0;
        bool timed_out = false;
        if (!fill_wire_fd(fd, timeout_ms, timed_out, 32768)) {
            return timed_out ? -1 : 0;
        }
    }
}

bool SessionEngine::read_client_span(int fd, const uint8_t*& out_ptr, size_t& out_len) {
    return read_client_span_timeout(fd, out_ptr, out_len, -1) == 1;
}

bool SessionEngine::read_client_into(int fd, std::vector<uint8_t>& out) {
    const uint8_t* ptr = nullptr;
    size_t len = 0;
    if (!read_client_span(fd, ptr, len)) return false;
    out.assign(ptr, ptr + len);
    return true;
}

int SessionEngine::read_client_into_timeout(int fd, std::vector<uint8_t>& out,
                                            int timeout_ms) {
    const uint8_t* ptr = nullptr;
    size_t len = 0;
    int rc = read_client_span_timeout(fd, ptr, len, timeout_ms);
    if (rc == 1) out.assign(ptr, ptr + len);
    return rc;
}

bool SessionEngine::read_client_batch(int fd, uint8_t* dst, size_t cap,
                                      size_t& out_got) {
    out_got = 0;
    if (dst == nullptr || cap == 0 || !app_reader_.ok()) return false;
    if (plain_spill_pos_ < plain_spill_.size()) {
        const size_t take = std::min(cap, plain_spill_.size() - plain_spill_pos_);
        std::memcpy(dst, plain_spill_.data() + plain_spill_pos_, take);
        plain_spill_pos_ += take;
        if (plain_spill_pos_ >= plain_spill_.size()) {
            plain_spill_.clear();
            plain_spill_pos_ = 0;
        }
        out_got = take;
        return true;
    }
    for (;;) {
        size_t avail = wire_tail_ - wire_head_;
        if (avail < kRecordHeaderLen) {
            if (peer_closed_) return false;
            bool timed_out = false;
            if (!fill_wire_fd(fd, -1, timed_out, 128 * 1024)) return false;
            continue;
        }
        uint8_t* rec0 = client_wire_.data() + wire_head_;
        size_t body0 = 0;
        if (!decode_header_checked(rec0, body0)) return false;
        const size_t total0 = kRecordHeaderLen + body0;
        if (avail < total0) {
            if (peer_closed_) return false;
            bool timed_out = false;
            if (!fill_wire_fd(fd, -1, timed_out, 128 * 1024)) return false;
            continue;
        }
        const size_t plen0 = body0 - kRecordTagLen;
        if (plen0 > cap) {
            wire_head_ += total0;
            size_t dec_plen = 0;
            if (!app_reader_.open_inplace(rec0, total0, dec_plen)) return false;
            const size_t take = std::min(cap, dec_plen);
            std::memcpy(dst, rec0 + kRecordHeaderLen, take);
            if (dec_plen > take) {
                plain_spill_.assign(rec0 + kRecordHeaderLen + take,
                                    rec0 + kRecordHeaderLen + dec_plen);
                plain_spill_pos_ = 0;
            }
            out_got = take;
            return true;
        }
        uint8_t* rec_ptrs[16];
        size_t rec_lens[16];
        size_t batch_cnt = 0;
        size_t scan = wire_head_;
        size_t est_plain = 0;
        while (batch_cnt < 16) {
            const size_t left = wire_tail_ - scan;
            if (left < kRecordHeaderLen) break;
            uint8_t* rec = client_wire_.data() + scan;
            size_t body_len = 0;
            if (!decode_header_checked(rec, body_len)) {
                if (batch_cnt == 0) return false;
                break;
            }
            const size_t total = kRecordHeaderLen + body_len;
            if (left < total) break;
            const size_t plen = body_len - kRecordTagLen;
            if (est_plain + plen > cap) break;
            rec_ptrs[batch_cnt] = rec;
            rec_lens[batch_cnt] = total;
            est_plain += plen;
            scan += total;
            ++batch_cnt;
        }
        wire_head_ = scan;
        if (batch_cnt >= kParallelBatchMinRecords &&
            app_reader_.can_parallel_claim(batch_cnt)) {
            const uint64_t base_seq = app_reader_.claim_sequences(batch_cnt);
            bool ok_arr[16]{};
            size_t plen_arr[16]{};
            ParallelCryptoPool::instance().try_parallel_for(
                batch_cnt, kParallelBatchMinRecords,
                [&](size_t b, size_t e) noexcept {
                    for (size_t i = b; i < e; ++i) {
                        ok_arr[i] = app_reader_.open_inplace_at_seq(
                            base_seq + i, rec_ptrs[i], rec_lens[i], plen_arr[i]);
                    }
                });
            size_t off = 0;
            for (size_t i = 0; i < batch_cnt; ++i) {
                if (!ok_arr[i]) return false;
                std::memcpy(dst + off, rec_ptrs[i] + kRecordHeaderLen, plen_arr[i]);
                off += plen_arr[i];
            }
            out_got = off;
            return true;
        }
        size_t off = 0;
        for (size_t i = 0; i < batch_cnt; ++i) {
            size_t plen = 0;
            if (!app_reader_.open_inplace(rec_ptrs[i], rec_lens[i], plen)) return false;
            std::memcpy(dst + off, rec_ptrs[i] + kRecordHeaderLen, plen);
            off += plen;
        }
        out_got = off;
        return true;
    }
}

bool SessionEngine::write_client_prefix(int fd, const uint8_t* prefix,
                                        size_t prefix_len,
                                        const uint8_t* payload, size_t length) {
    std::lock_guard<std::mutex> lock(write_mutex_);
    if (!app_writer_.ok()) return false;
    const size_t total_plain = prefix_len + length;
    if (total_plain == 0) {
        if (has_pre_write_) {
            has_pre_write_ = false;
            if (xor_filter_.tx_active()) {
                xor_filter_.tx_xor_inplace(pre_write_.data(), 16);
            }
            return write_all_fd_raw(fd, pre_write_.data(), 16);
        }
        return true;
    }
    const size_t num_recs = (total_plain + kMaxPlaintextLen - 1) / kMaxPlaintextLen;
    const size_t pre_len = has_pre_write_ ? 16 : 0;
    const size_t needed = pre_len + total_plain + num_recs * kRecordOverhead;
    write_scratch_.ensure_capacity(needed);
    uint8_t* dst = write_scratch_.data();
    size_t written = 0;
    if (has_pre_write_) {
        std::memcpy(dst, pre_write_.data(), 16);
        has_pre_write_ = false;
        written = 16;
    }
    size_t p1_off = 0, p2_off = 0;
    while (p1_off < prefix_len || p2_off < length) {
        const size_t take1 = std::min<size_t>(kMaxPlaintextLen, prefix_len - p1_off);
        const size_t take2 = std::min<size_t>(kMaxPlaintextLen - take1, length - p2_off);
        size_t w = 0;
        if (take1 > 0 && take2 > 0) {
            w = app_writer_.seal_two_into(dst + written, prefix + p1_off, take1,
                                          payload + p2_off, take2);
        } else if (take1 > 0) {
            w = app_writer_.seal_into(dst + written, prefix + p1_off, take1);
        } else {
            w = app_writer_.seal_into(dst + written, payload + p2_off, take2);
        }
        if (w == 0) return false;
        written += w;
        p1_off += take1;
        p2_off += take2;
    }
    if (xor_filter_.tx_active()) {
        xor_filter_.tx_xor_inplace(dst, written);
    }
    return write_all_fd_raw(fd, dst, written);
}

bool SessionEngine::write_client(int fd, const uint8_t* payload, size_t length) {
    return write_client_prefix(fd, nullptr, 0, payload, length);
}

bool SessionEngine::read_stream_into(const ReadFn& read_exact,
                                     std::vector<uint8_t>& out) {
    out.clear();
    if (!app_reader_.ok() || peer_closed_) return false;
    uint8_t hdr[kRecordHeaderLen];
    if (!read_exact(hdr, kRecordHeaderLen)) {
        peer_closed_ = true;
        return false;
    }
    if (xor_filter_.rx_active()) {
        xor_filter_.rx_xor_inplace(hdr, kRecordHeaderLen);
    }
    size_t body_len = 0;
    if (!decode_header_checked(hdr, body_len)) return false;
    stream_rx_buf_.resize(kRecordHeaderLen + body_len);
    std::memcpy(stream_rx_buf_.data(), hdr, kRecordHeaderLen);
    if (!read_exact(stream_rx_buf_.data() + kRecordHeaderLen, body_len)) {
        peer_closed_ = true;
        return false;
    }
    if (xor_filter_.rx_active()) {
        xor_filter_.rx_xor_inplace(stream_rx_buf_.data() + kRecordHeaderLen, body_len);
    }
    size_t plen = 0;
    if (!app_reader_.open_inplace(stream_rx_buf_.data(),
                                  kRecordHeaderLen + body_len, plen)) {
        return false;
    }
    out.assign(stream_rx_buf_.data() + kRecordHeaderLen,
               stream_rx_buf_.data() + kRecordHeaderLen + plen);
    return true;
}

bool SessionEngine::write_stream_prefix(const WriteFn& write_all,
                                        const uint8_t* prefix, size_t prefix_len,
                                        const uint8_t* payload, size_t length) {
    std::lock_guard<std::mutex> lock(write_mutex_);
    if (!app_writer_.ok()) return false;
    const size_t total_plain = prefix_len + length;
    if (total_plain == 0) {
        if (has_pre_write_) {
            has_pre_write_ = false;
            if (xor_filter_.tx_active()) {
                xor_filter_.tx_xor_inplace(pre_write_.data(), 16);
            }
            return write_all(pre_write_.data(), 16);
        }
        return true;
    }
    const size_t num_recs = (total_plain + kMaxPlaintextLen - 1) / kMaxPlaintextLen;
    const size_t pre_len = has_pre_write_ ? 16 : 0;
    write_scratch_.ensure_capacity(pre_len + total_plain + num_recs * kRecordOverhead);
    uint8_t* dst = write_scratch_.data();
    size_t written = 0;
    if (has_pre_write_) {
        std::memcpy(dst, pre_write_.data(), 16);
        has_pre_write_ = false;
        written = 16;
    }
    size_t p1_off = 0, p2_off = 0;
    while (p1_off < prefix_len || p2_off < length) {
        const size_t take1 = std::min<size_t>(kMaxPlaintextLen, prefix_len - p1_off);
        const size_t take2 = std::min<size_t>(kMaxPlaintextLen - take1, length - p2_off);
        size_t w = 0;
        if (take1 > 0 && take2 > 0) {
            w = app_writer_.seal_two_into(dst + written, prefix + p1_off, take1,
                                          payload + p2_off, take2);
        } else if (take1 > 0) {
            w = app_writer_.seal_into(dst + written, prefix + p1_off, take1);
        } else {
            w = app_writer_.seal_into(dst + written, payload + p2_off, take2);
        }
        if (w == 0) return false;
        written += w;
        p1_off += take1;
        p2_off += take2;
    }
    if (xor_filter_.tx_active()) {
        xor_filter_.tx_xor_inplace(dst, written);
    }
    return write_all(dst, written);
}

bool SessionEngine::write_stream(const WriteFn& write_all,
                                 const uint8_t* payload, size_t length) {
    return write_stream_prefix(write_all, nullptr, 0, payload, length);
}

std::vector<uint8_t> SessionEngine::drain_unread_wire() {
    std::vector<uint8_t> out;
    if (wire_head_ < wire_tail_) {
        out.assign(client_wire_.data() + wire_head_,
                   client_wire_.data() + wire_tail_);
        wire_head_ = 0;
        wire_tail_ = 0;
    }
    return out;
}

void SessionEngine::release_direct_buffers(bool keep_xor) noexcept {
    app_reader_.reset();
    app_writer_.reset();
    OPENSSL_cleanse(united_key_.data(), united_key_.size());
    client_wire_.release();
    wire_head_ = 0;
    wire_tail_ = 0;
    std::vector<uint8_t>().swap(plain_spill_);
    plain_spill_pos_ = 0;
    write_scratch_.release();
    std::vector<uint8_t>().swap(stream_rx_buf_);
    if (!keep_xor) {
        xor_filter_ = HeaderXorFilter{};
    }
}

// ===================================================== ClientSessionEngine ==

ClientSessionEngine::ClientSessionEngine(std::shared_ptr<ClientState> state)
    : state_(std::move(state)) {}

bool ClientSessionEngine::handshake_fd(int fd) {
    const ReadFn read_exact = [fd](uint8_t* dst, size_t n) {
        return read_exact_fd_blocking(fd, dst, n);
    };
    const WriteFn write_all = [fd](const uint8_t* data, size_t n) {
        return write_all_fd_raw(fd, data, n);
    };
    return handshake_stream(read_exact, write_all);
}

bool ClientSessionEngine::handshake_stream(const ReadFn& read_exact,
                                           const WriteFn& write_all) {
    if (!state_) return false;
    use_aes_ = (EVP_has_aes_hardware() != 0);

    const size_t iv_and_relays_len = 16 + state_->relays_len_;
    constexpr size_t kPfsExLen = 18 + MLKEM768_PUBLIC_KEY_BYTES + 32 + kRecordTagLen;  // 1250

    uint8_t cached_pfs[64]{};
    uint8_t cached_ticket[16]{};
    const bool try_0rtt = state_->load_ticket(wall_now_unix(), cached_pfs, cached_ticket);

    size_t pad_len = 0;
    std::vector<size_t> pad_lens;
    std::vector<int> pad_gaps;
    if (!try_0rtt) {
        create_padding(state_->padding_lens_, state_->padding_gaps_,
                       pad_len, pad_lens, pad_gaps);
        if (pad_len < 34) return false;
    }

    const size_t hello_len = try_0rtt ? (iv_and_relays_len + 18 + 32)
                                      : (iv_and_relays_len + kPfsExLen + pad_len);
    AlignedRawBuf hello;
    hello.ensure_capacity(hello_len);
    uint8_t* ch = hello.data();

    fill_random(ch, 16);
    std::memcpy(client_iv_.data(), ch, 16);
    uint8_t* relays = ch + 16;
    uint8_t nfs_key[32]{};
    HeaderCtr last_ctr;

    for (size_t j = 0; j < state_->keys_.size(); ++j) {
        const auto& rk = state_->keys_[j];
        if (rk.is_mlkem) {
            MLKEM768_encap(relays, nfs_key, &rk.mlkem_pub);
        } else {
            uint8_t priv[32];
            X25519_keypair(relays, priv);
            const int xok = X25519(nfs_key, priv, rk.x25519_pub.data());
            OPENSSL_cleanse(priv, sizeof(priv));
            if (xok != 1) return false;
        }
        if (state_->xor_mode_ != XorMode::Native) {
            HeaderCtr pub_ctr;
            pub_ctr.init_with_aes_key(rk.pub_ctr_key, ch);
            pub_ctr.xor_inplace(relays, rk.share_len);
        }
        if (j > 0) {
            last_ctr.xor_inplace(relays, 32);
        }
        if (j + 1 == state_->keys_.size()) break;
        if (!last_ctr.init(nfs_key, 32, ch)) return false;
        std::memcpy(relays + rk.share_len, state_->keys_[j + 1].hash32.data(), 32);
        last_ctr.xor_inplace(relays + rk.share_len, 32);
        relays += rk.share_len + 32;
    }

    EncAead nfs_aead;
    if (!nfs_aead.init(ch, 16, nfs_key, 32, use_aes_)) return false;

    // ---- 0-RTT path ----
    if (try_0rtt) {
        std::memcpy(united_key_.data(), cached_pfs, 64);
        std::memcpy(united_key_.data() + 64, nfs_key, 32);
        OPENSSL_cleanse(cached_pfs, sizeof(cached_pfs));
        OPENSSL_cleanse(nfs_key, sizeof(nfs_key));

        const uint8_t len32_be[2] = {0x00, 0x20};
        if (!nfs_aead.seal_raw(ch + iv_and_relays_len, len32_be, 2, nullptr, 0) ||
            !nfs_aead.seal_raw(ch + iv_and_relays_len + 18, cached_ticket, 16, nullptr, 0)) {
            return false;
        }
        pre_write_.assign(ch, ch + hello_len);
        if (!app_writer_.init(ch + iv_and_relays_len + 18, 32,
                              united_key_.data(), 96, use_aes_)) {
            return false;
        }
        if (state_->xor_mode_ == XorMode::Random) {
            xor_filter_.init_tx(united_key_.data(), 96, client_iv_.data(),
                                pre_write_.size());
        }
        need_peer_aead_ = true;
        is_0rtt_ = true;
        check_0rtt_first_hdr_ = true;
        return true;
    }

    // ---- 1-RTT path ----
    uint8_t* pfs_ex = ch + iv_and_relays_len;
    const uint8_t pfs_body_len_be[2] = {
        static_cast<uint8_t>(((kPfsExLen - 18) >> 8) & 0xFF),
        static_cast<uint8_t>((kPfsExLen - 18) & 0xFF),
    };
    MLKEM768_private_key mlkem_priv{};
    uint8_t client_pfs_pub[MLKEM768_PUBLIC_KEY_BYTES + 32];
    MLKEM768_generate_key(client_pfs_pub, nullptr, &mlkem_priv);
    uint8_t x25519_priv[32];
    X25519_keypair(client_pfs_pub + MLKEM768_PUBLIC_KEY_BYTES, x25519_priv);

    if (!nfs_aead.seal_raw(pfs_ex, pfs_body_len_be, 2, nullptr, 0) ||
        !nfs_aead.seal_raw(pfs_ex + 18, client_pfs_pub, sizeof(client_pfs_pub),
                           nullptr, 0)) {
        OPENSSL_cleanse(x25519_priv, sizeof(x25519_priv));
        return false;
    }

    uint8_t* pad = ch + iv_and_relays_len + kPfsExLen;
    std::memset(pad + 18, 0, pad_len - 34);
    const uint8_t pad_body_len_be[2] = {
        static_cast<uint8_t>(((pad_len - 18) >> 8) & 0xFF),
        static_cast<uint8_t>((pad_len - 18) & 0xFF),
    };
    if (!nfs_aead.seal_raw(pad, pad_body_len_be, 2, nullptr, 0) ||
        !nfs_aead.seal_raw(pad + 18, pad + 18, pad_len - 34, nullptr, 0)) {
        OPENSSL_cleanse(x25519_priv, sizeof(x25519_priv));
        return false;
    }

    pad_lens[0] += iv_and_relays_len + kPfsExLen;
    size_t sent_off = 0;
    for (size_t i = 0; i < pad_lens.size(); ++i) {
        if (pad_lens[i] > 0) {
            if (!write_all(ch + sent_off, pad_lens[i])) {
                OPENSSL_cleanse(x25519_priv, sizeof(x25519_priv));
                return false;
            }
            sent_off += pad_lens[i];
        }
        if (i < pad_gaps.size() && pad_gaps[i] > 0) {
            std::this_thread::sleep_for(std::chrono::milliseconds(pad_gaps[i]));
        }
    }

    uint8_t enc_srv_pfs[MLKEM768_CIPHERTEXT_BYTES + 32 + kRecordTagLen];
    if (!read_exact(enc_srv_pfs, sizeof(enc_srv_pfs)) ||
        !nfs_aead.open_raw(enc_srv_pfs, enc_srv_pfs, sizeof(enc_srv_pfs),
                           nullptr, 0, kMaxNonce)) {
        OPENSSL_cleanse(x25519_priv, sizeof(x25519_priv));
        return false;
    }

    uint8_t mlkem_ss[MLKEM_SHARED_SECRET_BYTES];
    uint8_t x25519_ss[32];
    const int mok = MLKEM768_decap(mlkem_ss, enc_srv_pfs,
                                   MLKEM768_CIPHERTEXT_BYTES, &mlkem_priv);
    const int xok = X25519(x25519_ss, x25519_priv,
                           enc_srv_pfs + MLKEM768_CIPHERTEXT_BYTES);
    OPENSSL_cleanse(x25519_priv, sizeof(x25519_priv));
    if (mok != 1 || xok != 1) return false;

    uint8_t pfs_key[64];
    std::memcpy(pfs_key, mlkem_ss, 32);
    std::memcpy(pfs_key + 32, x25519_ss, 32);
    OPENSSL_cleanse(mlkem_ss, sizeof(mlkem_ss));
    OPENSSL_cleanse(x25519_ss, sizeof(x25519_ss));

    std::memcpy(united_key_.data(), pfs_key, 64);
    std::memcpy(united_key_.data() + 64, nfs_key, 32);
    OPENSSL_cleanse(nfs_key, sizeof(nfs_key));

    if (!app_writer_.init(client_pfs_pub, sizeof(client_pfs_pub),
                          united_key_.data(), 96, use_aes_) ||
        !app_reader_.init(enc_srv_pfs, MLKEM768_CIPHERTEXT_BYTES + 32,
                          united_key_.data(), 96, use_aes_)) {
        OPENSSL_cleanse(pfs_key, sizeof(pfs_key));
        return false;
    }

    uint8_t enc_ticket[32];
    if (!read_exact(enc_ticket, sizeof(enc_ticket)) ||
        !app_reader_.open_raw(enc_ticket, enc_ticket, sizeof(enc_ticket), nullptr, 0)) {
        OPENSSL_cleanse(pfs_key, sizeof(pfs_key));
        return false;
    }
    const int64_t seconds = (static_cast<int64_t>(enc_ticket[0]) << 8) | enc_ticket[1];
    if (state_->use_0rtt_ && seconds > 0) {
        state_->save_ticket(wall_now_unix() + seconds, pfs_key, enc_ticket);
    }
    OPENSSL_cleanse(pfs_key, sizeof(pfs_key));

    uint8_t enc_pad_len[18];
    uint8_t dec_pad_len[2];
    if (!read_exact(enc_pad_len, sizeof(enc_pad_len)) ||
        !app_reader_.open_raw(dec_pad_len, enc_pad_len, sizeof(enc_pad_len), nullptr, 0)) {
        return false;
    }
    peer_padding_remaining_ = (static_cast<size_t>(dec_pad_len[0]) << 8) | dec_pad_len[1];
    if (peer_padding_remaining_ < kRecordTagLen) return false;

    if (state_->xor_mode_ == XorMode::Random) {
        xor_filter_.init_tx(united_key_.data(), 96, client_iv_.data(), 0);
        xor_filter_.init_rx(united_key_.data(), 96, enc_ticket, 0);
    }
    need_peer_aead_ = false;
    is_0rtt_ = false;
    return true;
}

void ClientSessionEngine::invalidate_0rtt_ticket() noexcept {
    if (state_ && is_0rtt_) {
        state_->invalidate_ticket_if_matches(united_key_.data());
    }
}

bool ClientSessionEngine::ensure_peer_ready_fd(int fd) {
    if (need_peer_aead_) {
        uint8_t srv_rand[16];
        if (!read_exact_fd_blocking(fd, srv_rand, 16)) return false;
        if (!app_reader_.init(srv_rand, 16, united_key_.data(), 96, use_aes_)) {
            return false;
        }
        if (state_->xor_mode_ == XorMode::Random) {
            xor_filter_.init_rx(united_key_.data(), 96, srv_rand, 0);
        }
        need_peer_aead_ = false;
    }
    if (peer_padding_remaining_ > 0) {
        AlignedRawBuf pad;
        pad.ensure_capacity(peer_padding_remaining_);
        if (!read_exact_fd_blocking(fd, pad.data(), peer_padding_remaining_)) return false;
        const bool ok = app_reader_.open_raw(pad.data(), pad.data(),
                                             peer_padding_remaining_, nullptr, 0);
        peer_padding_remaining_ = 0;
        if (!ok) return false;
    }
    return true;
}

bool ClientSessionEngine::ensure_peer_ready_stream(const ReadFn& read_exact) {
    if (need_peer_aead_) {
        uint8_t srv_rand[16];
        if (!read_exact(srv_rand, 16)) return false;
        if (!app_reader_.init(srv_rand, 16, united_key_.data(), 96, use_aes_)) {
            return false;
        }
        if (state_->xor_mode_ == XorMode::Random) {
            xor_filter_.init_rx(united_key_.data(), 96, srv_rand, 0);
        }
        need_peer_aead_ = false;
    }
    if (peer_padding_remaining_ > 0) {
        AlignedRawBuf pad;
        pad.ensure_capacity(peer_padding_remaining_);
        if (!read_exact(pad.data(), peer_padding_remaining_)) return false;
        const bool ok = app_reader_.open_raw(pad.data(), pad.data(),
                                             peer_padding_remaining_, nullptr, 0);
        peer_padding_remaining_ = 0;
        if (!ok) return false;
    }
    return true;
}

bool ClientSessionEngine::fill_wire_fd(int fd, size_t min_cap) {
    if (wire_head_ >= wire_tail_) {
        wire_head_ = 0;
        wire_tail_ = 0;
    } else if (wire_head_ > 0 &&
               (wire_.capacity() <= wire_tail_ ||
                wire_.capacity() - wire_tail_ < kMaxRecordWireLen + 8)) {
        const size_t left = wire_tail_ - wire_head_;
        std::memmove(wire_.data(), wire_.data() + wire_head_, left);
        wire_head_ = 0;
        wire_tail_ = left;
    }
    const size_t target_min = std::max<size_t>(min_cap, kMaxRecordWireLen + 8);
    if (wire_.capacity() < target_min) {
        wire_.ensure_capacity(target_min, wire_tail_);
    }
    if (wire_.capacity() <= wire_tail_ ||
        wire_.capacity() - wire_tail_ < kMaxRecordWireLen + 8) {
        wire_.ensure_capacity(wire_tail_ + kMaxRecordWireLen + 8, wire_tail_);
    }
    const size_t room = wire_.capacity() - wire_tail_;
    if (room == 0) return false;
    for (;;) {
        ssize_t r = ::recv(fd, wire_.data() + wire_tail_, room, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (r == 0) return false;
        const size_t got = static_cast<size_t>(r);
        if (xor_filter_.rx_active()) {
            xor_filter_.rx_xor_inplace(wire_.data() + wire_tail_, got);
        }
        wire_tail_ += got;
        return true;
    }
}

bool ClientSessionEngine::read_server_span(int fd, const uint8_t*& out_ptr,
                                           size_t& out_len) {
    out_ptr = nullptr;
    out_len = 0;
    if (!ensure_peer_ready_fd(fd) || !app_reader_.ok()) return false;
    if (plain_spill_pos_ < plain_spill_.size()) {
        out_ptr = plain_spill_.data() + plain_spill_pos_;
        out_len = plain_spill_.size() - plain_spill_pos_;
        plain_spill_pos_ = plain_spill_.size();
        return true;
    }
    for (;;) {
        const size_t avail = wire_tail_ - wire_head_;
        if (avail >= kRecordHeaderLen) {
            uint8_t* rec = wire_.data() + wire_head_;
            size_t body_len = 0;
            if (!decode_header_checked(rec, body_len)) {
                if (check_0rtt_first_hdr_) invalidate_0rtt_ticket();
                return false;
            }
            check_0rtt_first_hdr_ = false;
            const size_t total = kRecordHeaderLen + body_len;
            if (avail >= total) {
                wire_head_ += total;
                size_t plen = 0;
                if (!app_reader_.open_inplace(rec, total, plen)) return false;
                out_ptr = rec + kRecordHeaderLen;
                out_len = plen;
                return true;
            }
        }
        if (!fill_wire_fd(fd, 32768)) return false;
    }
}

bool ClientSessionEngine::read_server_into(int fd, std::vector<uint8_t>& out) {
    const uint8_t* ptr = nullptr;
    size_t len = 0;
    if (!read_server_span(fd, ptr, len)) return false;
    out.assign(ptr, ptr + len);
    return true;
}

bool ClientSessionEngine::read_server_batch(int fd, uint8_t* dst, size_t cap,
                                            size_t& out_got) {
    out_got = 0;
    if (dst == nullptr || cap == 0 || !ensure_peer_ready_fd(fd) || !app_reader_.ok()) {
        return false;
    }
    if (plain_spill_pos_ < plain_spill_.size()) {
        const size_t take = std::min(cap, plain_spill_.size() - plain_spill_pos_);
        std::memcpy(dst, plain_spill_.data() + plain_spill_pos_, take);
        plain_spill_pos_ += take;
        if (plain_spill_pos_ >= plain_spill_.size()) {
            plain_spill_.clear();
            plain_spill_pos_ = 0;
        }
        out_got = take;
        return true;
    }
    for (;;) {
        const size_t avail = wire_tail_ - wire_head_;
        if (avail < kRecordHeaderLen) {
            if (!fill_wire_fd(fd, 128 * 1024)) return false;
            continue;
        }
        uint8_t* rec0 = wire_.data() + wire_head_;
        size_t body0 = 0;
        if (!decode_header_checked(rec0, body0)) {
            if (check_0rtt_first_hdr_) invalidate_0rtt_ticket();
            return false;
        }
        check_0rtt_first_hdr_ = false;
        const size_t total0 = kRecordHeaderLen + body0;
        if (avail < total0) {
            if (!fill_wire_fd(fd, 128 * 1024)) return false;
            continue;
        }
        const size_t plen0 = body0 - kRecordTagLen;
        if (plen0 > cap) {
            wire_head_ += total0;
            size_t dec_plen = 0;
            if (!app_reader_.open_inplace(rec0, total0, dec_plen)) return false;
            const size_t take = std::min(cap, dec_plen);
            std::memcpy(dst, rec0 + kRecordHeaderLen, take);
            if (dec_plen > take) {
                plain_spill_.assign(rec0 + kRecordHeaderLen + take,
                                    rec0 + kRecordHeaderLen + dec_plen);
                plain_spill_pos_ = 0;
            }
            out_got = take;
            return true;
        }
        uint8_t* rec_ptrs[16];
        size_t rec_lens[16];
        size_t batch_cnt = 0;
        size_t scan = wire_head_;
        size_t est_plain = 0;
        while (batch_cnt < 16) {
            const size_t left = wire_tail_ - scan;
            if (left < kRecordHeaderLen) break;
            uint8_t* rec = wire_.data() + scan;
            size_t body_len = 0;
            if (!decode_header_checked(rec, body_len)) {
                if (batch_cnt == 0) return false;
                break;
            }
            const size_t total = kRecordHeaderLen + body_len;
            if (left < total) break;
            const size_t plen = body_len - kRecordTagLen;
            if (est_plain + plen > cap) break;
            rec_ptrs[batch_cnt] = rec;
            rec_lens[batch_cnt] = total;
            est_plain += plen;
            scan += total;
            ++batch_cnt;
        }
        wire_head_ = scan;
        if (batch_cnt >= kParallelBatchMinRecords &&
            app_reader_.can_parallel_claim(batch_cnt)) {
            const uint64_t base_seq = app_reader_.claim_sequences(batch_cnt);
            bool ok_arr[16]{};
            size_t plen_arr[16]{};
            ParallelCryptoPool::instance().try_parallel_for(
                batch_cnt, kParallelBatchMinRecords,
                [&](size_t b, size_t e) noexcept {
                    for (size_t i = b; i < e; ++i) {
                        ok_arr[i] = app_reader_.open_inplace_at_seq(
                            base_seq + i, rec_ptrs[i], rec_lens[i], plen_arr[i]);
                    }
                });
            size_t off = 0;
            for (size_t i = 0; i < batch_cnt; ++i) {
                if (!ok_arr[i]) return false;
                std::memcpy(dst + off, rec_ptrs[i] + kRecordHeaderLen, plen_arr[i]);
                off += plen_arr[i];
            }
            out_got = off;
            return true;
        }
        size_t off = 0;
        for (size_t i = 0; i < batch_cnt; ++i) {
            size_t plen = 0;
            if (!app_reader_.open_inplace(rec_ptrs[i], rec_lens[i], plen)) return false;
            std::memcpy(dst + off, rec_ptrs[i] + kRecordHeaderLen, plen);
            off += plen;
        }
        out_got = off;
        return true;
    }
}

bool ClientSessionEngine::write_records_locked(const WriteFn& write_all,
                                               const uint8_t* p1, size_t n1,
                                               const uint8_t* p2, size_t n2) {
    if (!app_writer_.ok()) return false;
    const size_t total_plain = n1 + n2;
    if (total_plain == 0) {
        if (!pre_write_.empty()) {
            if (xor_filter_.tx_active()) {
                xor_filter_.tx_xor_inplace(pre_write_.data(), pre_write_.size());
            }
            const bool ok = write_all(pre_write_.data(), pre_write_.size());
            pre_write_.clear();
            return ok;
        }
        return true;
    }
    const size_t num_recs = (total_plain + kMaxPlaintextLen - 1) / kMaxPlaintextLen;
    const size_t pre_len = pre_write_.size();
    write_scratch_.ensure_capacity(pre_len + total_plain + num_recs * kRecordOverhead);
    uint8_t* dst = write_scratch_.data();
    size_t written = 0;
    if (pre_len > 0) {
        std::memcpy(dst, pre_write_.data(), pre_len);
        pre_write_.clear();
        written = pre_len;
    }
    size_t o1 = 0, o2 = 0;
    while (o1 < n1 || o2 < n2) {
        const size_t t1 = std::min<size_t>(kMaxPlaintextLen, n1 - o1);
        const size_t t2 = std::min<size_t>(kMaxPlaintextLen - t1, n2 - o2);
        size_t w = 0;
        if (t1 > 0 && t2 > 0) {
            w = app_writer_.seal_two_into(dst + written, p1 + o1, t1, p2 + o2, t2);
        } else if (t1 > 0) {
            w = app_writer_.seal_into(dst + written, p1 + o1, t1);
        } else {
            w = app_writer_.seal_into(dst + written, p2 + o2, t2);
        }
        if (w == 0) return false;
        written += w;
        o1 += t1;
        o2 += t2;
    }
    if (xor_filter_.tx_active()) {
        xor_filter_.tx_xor_inplace(dst, written);
    }
    return write_all(dst, written);
}

bool ClientSessionEngine::write_server_prefix(int fd, const uint8_t* prefix,
                                              size_t prefix_len,
                                              const uint8_t* payload,
                                              size_t length) {
    std::lock_guard<std::mutex> lock(write_mutex_);
    return write_records_locked(
        [fd](const uint8_t* d, size_t n) { return write_all_fd_raw(fd, d, n); },
        prefix, prefix_len, payload, length);
}

bool ClientSessionEngine::write_server(int fd, const uint8_t* payload, size_t length) {
    return write_server_prefix(fd, nullptr, 0, payload, length);
}

bool ClientSessionEngine::read_stream_into(const ReadFn& read_exact,
                                           std::vector<uint8_t>& out) {
    out.clear();
    if (!ensure_peer_ready_stream(read_exact) || !app_reader_.ok()) return false;
    uint8_t hdr[kRecordHeaderLen];
    if (!read_exact(hdr, kRecordHeaderLen)) return false;
    if (xor_filter_.rx_active()) {
        xor_filter_.rx_xor_inplace(hdr, kRecordHeaderLen);
    }
    size_t body_len = 0;
    if (!decode_header_checked(hdr, body_len)) {
        if (check_0rtt_first_hdr_) invalidate_0rtt_ticket();
        return false;
    }
    check_0rtt_first_hdr_ = false;
    stream_rx_buf_.resize(kRecordHeaderLen + body_len);
    std::memcpy(stream_rx_buf_.data(), hdr, kRecordHeaderLen);
    if (!read_exact(stream_rx_buf_.data() + kRecordHeaderLen, body_len)) return false;
    if (xor_filter_.rx_active()) {
        xor_filter_.rx_xor_inplace(stream_rx_buf_.data() + kRecordHeaderLen, body_len);
    }
    size_t plen = 0;
    if (!app_reader_.open_inplace(stream_rx_buf_.data(),
                                  kRecordHeaderLen + body_len, plen)) {
        return false;
    }
    out.assign(stream_rx_buf_.data() + kRecordHeaderLen,
               stream_rx_buf_.data() + kRecordHeaderLen + plen);
    return true;
}

bool ClientSessionEngine::write_stream_prefix(const WriteFn& write_all,
                                              const uint8_t* prefix,
                                              size_t prefix_len,
                                              const uint8_t* payload,
                                              size_t length) {
    std::lock_guard<std::mutex> lock(write_mutex_);
    return write_records_locked(write_all, prefix, prefix_len, payload, length);
}

bool ClientSessionEngine::write_stream(const WriteFn& write_all,
                                       const uint8_t* payload, size_t length) {
    return write_stream_prefix(write_all, nullptr, 0, payload, length);
}

std::vector<uint8_t> ClientSessionEngine::drain_unread_wire() {
    std::vector<uint8_t> out;
    if (wire_head_ < wire_tail_) {
        out.assign(wire_.data() + wire_head_, wire_.data() + wire_tail_);
        wire_head_ = 0;
        wire_tail_ = 0;
    }
    return out;
}

void ClientSessionEngine::release_direct_buffers(bool keep_xor) noexcept {
    app_reader_.reset();
    app_writer_.reset();
    OPENSSL_cleanse(united_key_.data(), united_key_.size());
    wire_.release();
    wire_head_ = 0;
    wire_tail_ = 0;
    std::vector<uint8_t>().swap(plain_spill_);
    plain_spill_pos_ = 0;
    write_scratch_.release();
    std::vector<uint8_t>().swap(stream_rx_buf_);
    if (!keep_xor) {
        xor_filter_ = HeaderXorFilter{};
    }
}

}  // namespace kerlico::vless::enc
