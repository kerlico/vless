#pragma once

/// VLESS post-quantum encryption (`mlkem768x25519plus`), aligned byte-for-byte
/// with XTLS/Xray-core v25/v26 (`proxy/vless/encryption/{common,xor,server,client}.go`):
///   - Config syntax:
///       server: `mlkem768x25519plus.<native|xorpub|random>.<ttl_s>.[<padding>.]<keys...>`
///       client: `mlkem768x25519plus.<native|xorpub|random>.<1rtt|0rtt>.[<padding>.]<keys...>`
///   - Static relay chain (X25519 32B and/or ML-KEM-768 64B seed / 1184B ek)
///     with pre-expanded `AES-256-CTR` relay keys and BLAKE3-256 hop hashes.
///   - 1-RTT ephemeral hybrid X25519 + ML-KEM-768 PFS handshake and 0-RTT
///     ticket resumption backed by a 16-shard cache-line-aligned ticket table
///     (zero background threads, bounded memory, per-ticket `nfsKey` replay set).
///   - Steady-state AEAD (`AES-256-GCM` or `ChaCha20-Poly1305`) with 5-byte
///     TLS-shaped header `[23, 3, 3, BE16(len + 16)]` (`kRecordOverhead = 21`,
///     no inner content-type byte), inline `EVP_AEAD_CTX`, and lock-free
///     multi-core sequence claiming for `ParallelCryptoPool`.
///   - Block-buffered 64B `HeaderCtr` + `HeaderXorFilter` for `random` mode
///     (`xor_mode == 2`), enabling `DirectMode::XorHeadersOnly` on Vision
///     `kCommandDirect` without AEAD overhead.

#include "kerlico/core/fast_containers.hpp"

#include <openssl/aead.h>
#include <openssl/aes.h>
#include <openssl/mlkem.h>

#include <array>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace kerlico::vless::enc {

inline constexpr size_t kRecordHeaderLen = 5;
inline constexpr size_t kRecordTagLen = 16;
inline constexpr size_t kRecordOverhead = kRecordHeaderLen + kRecordTagLen;  // 21 B
inline constexpr size_t kMaxPlaintextLen = 16384;
inline constexpr size_t kMinWireBodyLen = 17;     // 1 B plaintext + 16 B tag
inline constexpr size_t kMaxWireBodyLen = 16640;  // RFC 8446 §5.2 max record body
inline constexpr size_t kMaxRecordWireLen = kRecordHeaderLen + kMaxWireBodyLen;
inline constexpr size_t kMaxPaddingTotal = 18 + 65535;  // 65553 B

enum class XorMode : uint8_t {
    Native = 0,
    XorPub = 1,
    Random = 2,
};

enum class DirectMode : uint8_t {
    None = 0,
    RawSocket = 1,       // native/xorpub over raw TCP: eBPF SOCKHASH / splice()
    XorHeadersOnly = 2,  // random over raw TCP: strip AEAD, run HeaderXorFilter only
    KeepOuter = 3,       // nested inside REALITY: strip inner AEAD, keep outer TLS 1.3
};

struct PaddingRule {
    int prob{0};  // 0..100 (fires when prob >= rand_between(0, 100))
    int lo{0};    // min bytes or ms
    int hi{0};    // max bytes or ms
};

struct ParsedDecryption {
    bool enabled{false};
    XorMode xor_mode{XorMode::Native};
    int64_t seconds_from{0};
    int64_t seconds_to{0};
    std::vector<PaddingRule> padding_lens;
    std::vector<PaddingRule> padding_gaps;
    std::vector<std::vector<uint8_t>> keys;  // each 32 B (X25519 priv) or 64 B (ML-KEM-768 seed)
};

struct ParsedEncryption {
    bool enabled{false};
    XorMode xor_mode{XorMode::Native};
    bool use_0rtt{false};
    std::vector<PaddingRule> padding_lens;
    std::vector<PaddingRule> padding_gaps;
    std::vector<std::vector<uint8_t>> keys;  // each 32 B (X25519 pub) or 1184 B (ML-KEM-768 ek)
};

// Strict config parsers. Error strings never echo raw key material.
bool parse_padding(const std::string& spec,
                   std::vector<PaddingRule>& lens_out,
                   std::vector<PaddingRule>& gaps_out,
                   std::string& error);
bool parse_decryption(const std::string& raw, ParsedDecryption& out,
                      std::string& error);
bool parse_encryption(const std::string& raw, ParsedEncryption& out,
                      std::string& error);

// Uniform integer in [from, to) backed by a thread_local 16 KiB ChaCha20 pool.
int64_t rand_between(int64_t from, int64_t to) noexcept;
void fill_random(uint8_t* out, size_t len) noexcept;

// Generates padding lengths and inter-chunk gaps (ms) matching Xray CreatPadding.
void create_padding(const std::vector<PaddingRule>& lens_rules,
                    const std::vector<PaddingRule>& gaps_rules,
                    size_t& total_len_out,
                    std::vector<size_t>& lens_out,
                    std::vector<int>& gaps_ms_out);

// Raw-context BLAKE3 KDF matching lukechampine.com/blake3 DeriveKey (handles 0x00 bytes in ctx).
void derive_aead_key(const uint8_t* ctx, size_t ctx_len,
                     const uint8_t* key, size_t key_len,
                     uint8_t out32[32]) noexcept;
void derive_vless_ctr_key(const uint8_t* key, size_t key_len,
                          uint8_t out32[32]) noexcept;
void blake3_sum256(const uint8_t* data, size_t len, uint8_t out32[32]) noexcept;

// Header length helpers matching Xray `common.go` `DecodeHeader`.
// `decode_header_skip` returns BE16(h[3..4]) if h[0..2] == {23,3,3}, else 0.
inline size_t decode_header_skip(const uint8_t h[5]) noexcept {
    if (h[0] != 23 || h[1] != 3 || h[2] != 3) return 0;
    return (static_cast<size_t>(h[3]) << 8) | h[4];
}

// Validates both magic bytes and 17..16640 length range.
inline bool decode_header_checked(const uint8_t h[5], size_t& body_len_out) noexcept {
    if (h[0] != 23 || h[1] != 3 || h[2] != 3) return false;
    const size_t l = (static_cast<size_t>(h[3]) << 8) | h[4];
    if (l < kMinWireBodyLen || l > kMaxWireBodyLen) return false;
    body_len_out = l;
    return true;
}

inline void encode_header(uint8_t h[5], size_t body_len) noexcept {
    h[0] = 23;
    h[1] = 3;
    h[2] = 3;
    h[3] = static_cast<uint8_t>((body_len >> 8) & 0xFFu);
    h[4] = static_cast<uint8_t>(body_len & 0xFFu);
}

// 64-byte block-buffered AES-256-CTR stream cipher matching Go `cipher.NewCTR`.
class HeaderCtr {
public:
    HeaderCtr() noexcept = default;

    bool init(const uint8_t* key, size_t key_len, const uint8_t iv[16]) noexcept;
    void init_with_aes_key(const AES_KEY& aes_key, const uint8_t iv[16]) noexcept;

    bool active() const noexcept { return active_; }
    void xor_inplace(uint8_t* data, size_t len) noexcept;

    // Fast path for steady-state 5-byte TLS-shaped headers (~4 instructions on hit).
    inline void xor_5_fast(uint8_t data[5]) noexcept {
        if (pos_ + 5 <= kBufSize) [[likely]] {
            data[0] ^= buf_[pos_];
            data[1] ^= buf_[pos_ + 1];
            data[2] ^= buf_[pos_ + 2];
            data[3] ^= buf_[pos_ + 3];
            data[4] ^= buf_[pos_ + 4];
            pos_ += 5;
            return;
        }
        xor_inplace(data, 5);
    }

private:
    static constexpr size_t kBufSize = 64;
    void refill() noexcept;

    AES_KEY aes_key_{};
    uint8_t ivec_[16]{};
    uint8_t ecount_[16]{};
    unsigned int num_{0};
    alignas(16) uint8_t buf_[kBufSize]{};
    size_t pos_{kBufSize};
    bool active_{false};
};

// Bidirectional header-only AES-256-CTR obfuscator matching Xray `XorConn`.
class HeaderXorFilter {
public:
    void init_tx(const uint8_t* key, size_t key_len, const uint8_t iv[16],
                 size_t skip) noexcept;
    void init_rx(const uint8_t* key, size_t key_len, const uint8_t iv[16],
                 size_t skip) noexcept;
    bool tx_active() const noexcept { return tx_ctr_.active(); }
    bool rx_active() const noexcept { return rx_ctr_.active(); }

    void tx_xor_inplace(uint8_t* data, size_t len) noexcept;
    void rx_xor_inplace(uint8_t* data, size_t len) noexcept;

private:
    HeaderCtr tx_ctr_;
    size_t tx_skip_{0};
    uint8_t tx_hdr_[5]{};
    size_t tx_hdr_len_{0};

    HeaderCtr rx_ctr_;
    size_t rx_skip_{0};
    uint8_t rx_hdr_[5]{};
    size_t rx_hdr_len_{0};
};

// Inline EVP_AEAD_CTX cipher matching Xray `encryption.AEAD`.
// Nonce is 12-byte big-endian counter initialized to 0, pre-incremented on each
// sequential seal/open. Supports lock-free batch sequence claiming for
// `ParallelCryptoPool` and automatic `MaxNonce` (12 x 0xFF) rekeying.
class EncAead {
public:
    EncAead() noexcept = default;
    ~EncAead() noexcept { reset(); }
    EncAead(const EncAead&) = delete;
    EncAead& operator=(const EncAead&) = delete;

    bool init(const uint8_t* ctx, size_t ctx_len,
              const uint8_t* united_key, size_t united_key_len,
              bool use_aes) noexcept;
    void reset() noexcept;

    bool ok() const noexcept { return ok_; }
    bool use_aes() const noexcept { return use_aes_; }
    uint32_t nonce_hi() const noexcept { return nonce_hi_; }
    uint64_t nonce_lo() const noexcept { return nonce_lo_; }

    // Raw handshake seal/open (no 5-byte TLS header / AAD).
    // `explicit_nonce`: if non-null, uses that 12-byte nonce without advancing counter.
    // `rekey_on_max`: if true and sequential counter hits MaxNonce, rekeys from wire bytes.
    bool seal_raw(uint8_t* dst_ct_and_tag, const uint8_t* plain, size_t plain_len,
                  const uint8_t* aad, size_t aad_len,
                  const uint8_t* explicit_nonce = nullptr) noexcept;
    bool open_raw(uint8_t* dst_plain, const uint8_t* ct_and_tag, size_t ct_and_tag_len,
                  const uint8_t* aad, size_t aad_len,
                  const uint8_t* explicit_nonce = nullptr) noexcept;

    // Steady-state 5-byte TLS-shaped record seal/open (handles MaxNonce rekey automatically).
    size_t seal_inplace(uint8_t* __restrict rec, size_t payload_len) noexcept;
    size_t seal_into(uint8_t* __restrict rec, const uint8_t* __restrict payload,
                     size_t payload_len) noexcept;
    size_t seal_two_into(uint8_t* __restrict rec,
                         const uint8_t* __restrict p1, size_t n1,
                         const uint8_t* __restrict p2, size_t n2) noexcept;
    bool open_inplace(uint8_t* __restrict rec, size_t wire_len,
                      size_t& out_plain_len) noexcept;

    // Lock-free multi-core batch sequence reservation (safe while counter stays
    // strictly below UINT64_MAX carry / MaxNonce rekey).
    bool can_parallel_claim(size_t count) const noexcept {
        if (!ok_ || count == 0) return false;
        if (nonce_lo_ > UINT64_MAX - count) return false;
        if (nonce_hi_ == 0xFFFFFFFFu && nonce_lo_ + count == UINT64_MAX) return false;
        return true;
    }
    uint64_t claim_sequences(size_t count) noexcept {
        const uint64_t first_seq = nonce_lo_ + 1;
        nonce_lo_ += count;
        return first_seq;
    }

    size_t seal_inplace_at_seq(uint64_t seq_lo, uint8_t* __restrict rec,
                               size_t payload_len) const noexcept;
    size_t seal_into_at_seq(uint64_t seq_lo, uint8_t* __restrict rec,
                            const uint8_t* __restrict payload,
                            size_t payload_len) const noexcept;
    size_t seal_two_into_at_seq(uint64_t seq_lo, uint8_t* __restrict rec,
                                const uint8_t* __restrict p1, size_t n1,
                                const uint8_t* __restrict p2,
                                size_t n2) const noexcept;
    bool open_inplace_at_seq(uint64_t seq_lo, uint8_t* __restrict rec,
                             size_t wire_len, size_t& out_plain_len) const noexcept;

private:
    static inline void write_nonce(uint32_t hi, uint64_t lo,
                                   uint8_t out[12]) noexcept {
#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
        const uint32_t be_hi = __builtin_bswap32(hi);
        const uint64_t be_lo = __builtin_bswap64(lo);
        std::memcpy(out, &be_hi, 4);
        std::memcpy(out + 4, &be_lo, 8);
#else
        out[0] = static_cast<uint8_t>(hi >> 24);
        out[1] = static_cast<uint8_t>(hi >> 16);
        out[2] = static_cast<uint8_t>(hi >> 8);
        out[3] = static_cast<uint8_t>(hi);
        for (int i = 0; i < 8; ++i) {
            out[4 + i] = static_cast<uint8_t>(lo >> (56 - i * 8));
        }
#endif
    }

    bool rekey_from_wire(const uint8_t* wire, size_t wire_len,
                         const uint8_t* united_key, size_t united_key_len) noexcept;

    EVP_AEAD_CTX ctx_{};
    uint32_t nonce_hi_{0};
    uint64_t nonce_lo_{0};
    bool use_aes_{true};
    bool ok_{false};
    // Retained only so MaxNonce rollover can re-derive without external caller state.
    std::array<uint8_t, 96> united_key_{};
    size_t united_key_len_{0};
    friend class SessionEngine;
    friend class ClientSessionEngine;
};

// Pre-expanded server state shared across all connections on an inbound node.
// Holds pre-expanded X25519 / ML-KEM-768 keys, pre-expanded AES-256 relay keys,
// and the 16-shard lock-striped 0-RTT ticket & replay cache.
class ServerState {
public:
    static std::shared_ptr<ServerState> create(const ParsedDecryption& cfg,
                                               std::string& error);
    ~ServerState() = default;

    XorMode xor_mode() const noexcept { return xor_mode_; }
    int64_t seconds_from() const noexcept { return seconds_from_; }
    int64_t seconds_to() const noexcept { return seconds_to_; }
    size_t relays_length() const noexcept { return relays_len_; }
    const std::vector<PaddingRule>& padding_lens() const noexcept { return padding_lens_; }
    const std::vector<PaddingRule>& padding_gaps() const noexcept { return padding_gaps_; }

    enum class TicketResult : uint8_t {
        Ok,
        NotFoundOrExpired,
        Replay,
    };

    void store_ticket(const uint8_t ticket[16], const uint8_t pfs_key[64],
                      int64_t now_unix) noexcept;
    TicketResult consume_ticket(const uint8_t ticket[16], const uint8_t nfs_key[32],
                                int64_t now_unix, uint8_t pfs_key_out[64]) noexcept;

private:
    struct RelayKey {
        bool is_mlkem{false};
        size_t share_len{32};  // 32 (X25519) or 1088 (ML-KEM-768 ct)
        std::array<uint8_t, 32> x25519_priv{};
        MLKEM768_private_key mlkem_priv{};
        std::array<uint8_t, 32> hash32{};
        AES_KEY pub_ctr_key{};  // pre-expanded DeriveKey("VLESS", pub_j)
    };

    struct TicketKeyHash {
        size_t operator()(const std::array<uint8_t, 16>& k) const noexcept {
            uint64_t a = 0, b = 0;
            std::memcpy(&a, k.data(), 8);
            std::memcpy(&b, k.data() + 8, 8);
            uint64_t h = a ^ (b * 0x9E3779B97F4A7C15ULL + 0x517CC1B727220A95ULL);
            h ^= h >> 30;
            h *= 0xBF58476D1CE4E5B9ULL;
            h ^= h >> 27;
            h *= 0x94D049BB133111EBULL;
            return static_cast<size_t>(h ^ (h >> 31));
        }
    };

    struct NfsKeyHash {
        size_t operator()(const std::array<uint8_t, 32>& k) const noexcept {
            uint64_t a = 0, b = 0;
            std::memcpy(&a, k.data(), 8);
            std::memcpy(&b, k.data() + 8, 8);
            uint64_t h = a ^ (b * 0x9E3779B97F4A7C15ULL + 0x517CC1B727220A95ULL);
            h ^= h >> 30;
            h *= 0xBF58476D1CE4E5B9ULL;
            h ^= h >> 27;
            h *= 0x94D049BB133111EBULL;
            return static_cast<size_t>(h ^ (h >> 31));
        }
    };

    struct TicketEntry {
        std::array<uint8_t, 64> pfs_key{};
        int64_t expire_unix{0};
        std::array<std::array<uint8_t, 32>, 8> inline_nfs{};
        uint8_t inline_count{0};
        std::unique_ptr<FlatHashMap<std::array<uint8_t, 32>, uint8_t, NfsKeyHash>> spill_nfs;
    };

    struct alignas(64) TicketShard {
        static constexpr size_t kMaxTicketsPerShard = 1024;
        static constexpr size_t kMaxNfsPerTicket = 4096;
        std::mutex mu;
        std::array<std::array<uint8_t, 16>, kMaxTicketsPerShard> fifo{};
        size_t fifo_head{0};
        size_t fifo_count{0};
        FlatHashMap<std::array<uint8_t, 16>, TicketEntry, TicketKeyHash> map;
        int64_t last_sweep_unix{0};
    };

    static constexpr size_t kNumTicketShards = 16;

    std::vector<RelayKey> keys_;
    size_t relays_len_{0};
    XorMode xor_mode_{XorMode::Native};
    int64_t seconds_from_{0};
    int64_t seconds_to_{0};
    std::vector<PaddingRule> padding_lens_;
    std::vector<PaddingRule> padding_gaps_;
    std::array<TicketShard, kNumTicketShards> shards_;

    friend class SessionEngine;
};

// Pre-expanded client state shared across consecutive landing dials so 0-RTT
// tickets are cached and reused across connections.
class ClientState {
public:
    static std::shared_ptr<ClientState> create(const ParsedEncryption& cfg,
                                               std::string& error);
    ~ClientState() = default;

    XorMode xor_mode() const noexcept { return xor_mode_; }
    bool use_0rtt() const noexcept { return use_0rtt_; }
    size_t relays_length() const noexcept { return relays_len_; }
    const std::vector<PaddingRule>& padding_lens() const noexcept { return padding_lens_; }
    const std::vector<PaddingRule>& padding_gaps() const noexcept { return padding_gaps_; }

    bool load_ticket(int64_t now_unix, uint8_t pfs_key_out[64],
                     uint8_t ticket_out[16]) const noexcept;
    void save_ticket(int64_t expire_unix, const uint8_t pfs_key[64],
                     const uint8_t ticket[16]) noexcept;
    void invalidate_ticket_if_matches(const uint8_t pfs_key[64]) noexcept;

private:
    struct RelayKey {
        bool is_mlkem{false};
        size_t share_len{32};
        std::array<uint8_t, 32> x25519_pub{};
        MLKEM768_public_key mlkem_pub{};
        std::array<uint8_t, 32> hash32{};
        AES_KEY pub_ctr_key{};
    };

    std::vector<RelayKey> keys_;
    size_t relays_len_{0};
    XorMode xor_mode_{XorMode::Native};
    bool use_0rtt_{false};
    std::vector<PaddingRule> padding_lens_;
    std::vector<PaddingRule> padding_gaps_;

    mutable std::mutex ticket_mu_;
    int64_t expire_unix_{0};
    std::array<uint8_t, 64> pfs_key_{};
    std::array<uint8_t, 16> ticket_{};

    friend class ClientSessionEngine;
};

// Server-side VLESS Encryption handshake and application record engine.
// Supports both raw TCP fds and generic byte transports (e.g. XHTTP / REALITY).
class SessionEngine {
public:
    explicit SessionEngine(std::shared_ptr<ServerState> state);
    ~SessionEngine() = default;

    // Runs the server handshake over a blocking TCP fd (bounded deadlines + stop flag).
    bool handshake_fd(int fd, const std::atomic<bool>* stopping,
                      int total_timeout_ms, int inter_chunk_timeout_ms);

    // Runs the server handshake over generic stream callbacks (e.g. REALITY / XHTTP).
    using ReadFn = std::function<bool(uint8_t* dst, size_t n)>;
    using WriteFn = std::function<bool(const uint8_t* data, size_t n)>;
    bool handshake_stream(const ReadFn& read_exact, const WriteFn& write_all,
                          const std::atomic<bool>* stopping = nullptr);

    XorMode xor_mode() const noexcept { return state_->xor_mode(); }
    bool is_0rtt() const noexcept { return is_0rtt_; }
    bool use_aes() const noexcept { return use_aes_; }

    // For 0-RTT: returns the 16-byte serverRandom to prepend ONCE before the first
    // encrypted downlink record (un-XORed; tx_xor starts with skip=16).
    const std::array<uint8_t, 16>& pre_write() const noexcept { return pre_write_; }
    bool has_pre_write() const noexcept { return has_pre_write_; }
    void clear_pre_write() noexcept { has_pre_write_ = false; }

    // Blocking application-phase helpers (mirrors reality::SessionEngine API).
    int read_client_span_timeout(int fd, const uint8_t*& out_ptr, size_t& out_len,
                                 int timeout_ms);
    bool read_client_span(int fd, const uint8_t*& out_ptr, size_t& out_len);
    bool read_client_into(int fd, std::vector<uint8_t>& out);
    int read_client_into_timeout(int fd, std::vector<uint8_t>& out, int timeout_ms);
    bool read_client_batch(int fd, uint8_t* dst, size_t cap, size_t& out_got);

    bool write_client(int fd, const uint8_t* payload, size_t length);
    bool write_client_prefix(int fd, const uint8_t* prefix, size_t prefix_len,
                             const uint8_t* payload, size_t length);

    // Generic-stream application helpers (layered REALITY / XHTTP).
    bool read_stream_into(const ReadFn& read_exact, std::vector<uint8_t>& out);
    bool write_stream(const WriteFn& write_all, const uint8_t* payload, size_t length);
    bool write_stream_prefix(const WriteFn& write_all, const uint8_t* prefix,
                             size_t prefix_len, const uint8_t* payload, size_t length);

    // Vision kCommandDirect support:
    //   - RawSocket: drains unread raw wire tail, releases AEAD + xor + scratch.
    //   - XorHeadersOnly: drains already-unmasked unread bytes, releases AEAD only,
    //     keeps `xor_filter_` active for in-place 5-byte header XOR on raw inner TLS.
    std::vector<uint8_t> drain_unread_wire();
    void release_direct_buffers(bool keep_xor) noexcept;

    // Reactor zero-copy accessors (used by VlessTcpReactorSession).
    EncAead* app_reader() noexcept { return app_reader_.ok() ? &app_reader_ : nullptr; }
    EncAead* app_writer() noexcept { return app_writer_.ok() ? &app_writer_ : nullptr; }
    HeaderXorFilter& xor_filter() noexcept { return xor_filter_; }
    AlignedRawBuf& client_wire_buf() noexcept { return client_wire_; }
    size_t& client_wire_head() noexcept { return wire_head_; }
    size_t& client_wire_tail() noexcept { return wire_tail_; }
    AlignedRawBuf& write_scratch() noexcept { return write_scratch_; }
    bool peer_closed() const noexcept { return peer_closed_; }
    void set_peer_closed(bool v) noexcept { peer_closed_ = v; }
    void touch_io_ms(int64_t ms) noexcept { last_io_ms_ = ms; }
    int64_t last_io_ms() const noexcept { return last_io_ms_; }

private:
    bool complete_handshake(const ReadFn& read_exact, const WriteFn& write_all,
                            const std::atomic<bool>* stopping,
                            const uint8_t* pre_read_hdr, size_t pre_read_len);
    bool fill_wire_fd(int fd, int timeout_ms, bool& timed_out,
                      size_t min_cap = 32768);

    std::shared_ptr<ServerState> state_;
    EncAead app_reader_;
    EncAead app_writer_;
    HeaderXorFilter xor_filter_;
    std::array<uint8_t, 96> united_key_{};
    std::array<uint8_t, 16> pre_write_{};
    bool has_pre_write_{false};
    bool is_0rtt_{false};
    bool use_aes_{true};
    bool peer_closed_{false};
    int64_t last_io_ms_{0};

    AlignedRawBuf client_wire_;
    size_t wire_head_{0};
    size_t wire_tail_{0};
    std::vector<uint8_t> plain_spill_;
    size_t plain_spill_pos_{0};
    std::mutex write_mutex_;
    AlignedRawBuf write_scratch_;
    std::vector<uint8_t> stream_rx_buf_;
};

// Client-side VLESS Encryption handshake and application record engine (landings).
class ClientSessionEngine {
public:
    explicit ClientSessionEngine(std::shared_ptr<ClientState> state);
    ~ClientSessionEngine() = default;

    bool handshake_fd(int fd);
    using ReadFn = std::function<bool(uint8_t* dst, size_t n)>;
    using WriteFn = std::function<bool(const uint8_t* data, size_t n)>;
    bool handshake_stream(const ReadFn& read_exact, const WriteFn& write_all);

    XorMode xor_mode() const noexcept { return state_->xor_mode(); }
    bool is_0rtt() const noexcept { return is_0rtt_; }

    // For 0-RTT: bytes to prepend to the very first write (iv + relays + ticket).
    bool has_pre_write() const noexcept { return !pre_write_.empty(); }
    std::vector<uint8_t> take_pre_write() noexcept {
        std::vector<uint8_t> out = std::move(pre_write_);
        pre_write_.clear();
        return out;
    }

    // Blocking application-phase helpers (mirrors reality::ClientSessionEngine API).
    bool read_server_span(int fd, const uint8_t*& out_ptr, size_t& out_len);
    bool read_server_into(int fd, std::vector<uint8_t>& out);
    bool read_server_batch(int fd, uint8_t* dst, size_t cap, size_t& out_got);

    bool write_server(int fd, const uint8_t* payload, size_t length);
    bool write_server_prefix(int fd, const uint8_t* prefix, size_t prefix_len,
                             const uint8_t* payload, size_t length);

    // Generic-stream helpers (layered REALITY / XHTTP landing).
    bool read_stream_into(const ReadFn& read_exact, std::vector<uint8_t>& out);
    bool write_stream(const WriteFn& write_all, const uint8_t* payload, size_t length);
    bool write_stream_prefix(const WriteFn& write_all, const uint8_t* prefix,
                             size_t prefix_len, const uint8_t* payload, size_t length);

    // Raw socket helpers for DirectMode::XorHeadersOnly on landing client.
    EncAead* app_writer() noexcept { return app_writer_.ok() ? &app_writer_ : nullptr; }
    void tx_xor_inplace(uint8_t* data, size_t len) noexcept {
        if (xor_filter_.tx_active()) xor_filter_.tx_xor_inplace(data, len);
    }
    void rx_xor_inplace(uint8_t* data, size_t len) noexcept {
        if (xor_filter_.rx_active()) xor_filter_.rx_xor_inplace(data, len);
    }

    std::vector<uint8_t> drain_unread_wire();
    void release_direct_buffers(bool keep_xor) noexcept;

private:
    bool ensure_peer_ready_fd(int fd);
    bool ensure_peer_ready_stream(const ReadFn& read_exact);
    bool fill_wire_fd(int fd, size_t min_cap);
    bool write_records_locked(const WriteFn& write_all,
                              const uint8_t* p1, size_t n1,
                              const uint8_t* p2, size_t n2);
    void invalidate_0rtt_ticket() noexcept;

    std::shared_ptr<ClientState> state_;
    EncAead app_reader_;
    EncAead app_writer_;
    HeaderXorFilter xor_filter_;
    std::array<uint8_t, 96> united_key_{};
    std::array<uint8_t, 16> client_iv_{};
    std::vector<uint8_t> pre_write_;
    size_t peer_padding_remaining_{0};
    bool need_peer_aead_{false};
    bool is_0rtt_{false};
    bool check_0rtt_first_hdr_{false};
    bool use_aes_{true};

    AlignedRawBuf wire_;
    size_t wire_head_{0};
    size_t wire_tail_{0};
    std::vector<uint8_t> plain_spill_;
    size_t plain_spill_pos_{0};
    std::mutex write_mutex_;
    AlignedRawBuf write_scratch_;
    std::vector<uint8_t> stream_rx_buf_;
};

}  // namespace kerlico::vless::enc
