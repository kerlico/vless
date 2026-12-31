#pragma once

/// XTLS Vision protocol, following Xray-core's proxy/proxy.go:
///
/// Padding block: [uuid (first block only, 16)] [command(1)] [content_len(2 BE)]
///                [padding_len(2 BE)] [content] [padding]
/// Commands:
///   0 = continue (next Vision block header follows inside outer TLS 1.3)
///   1 = end      (Vision framing stops; subsequent bytes still stay inside
///                 outer TLS 1.3 ApplicationData records!)
///   2 = direct   (inner TLS 1.3 ApplicationData detected; after this block's
///                 outer TLS 1.3 record drains, bypass outer TLS 1.3 framing
///                 and splice raw TCP records directly!)

#include "kerlico/core/fast_containers.hpp"

#include <array>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <optional>
#include <vector>

namespace kerlico::vless::vision {

constexpr uint8_t kCommandContinue = 0x00;
constexpr uint8_t kCommandEnd = 0x01;
constexpr uint8_t kCommandDirect = 0x02;

// Defaults from Xray-core NewVisionWriter (testseed = [900, 500, 900, 256]).
constexpr int kSeedLongMax = 500;    // long padding: rand(0..500)
constexpr int kSeedLongBase = 900;   // long padding: +900 - contentLen
constexpr int kSeedShortMax = 256;   // short padding: rand(0..256)
constexpr size_t kMaxChunkContent = 8192 - 21;  // 8171 bytes per Vision block

constexpr int kInitialPacketsToFilter = 8;

// One direction's Vision state (inbound/uplink or outbound/downlink).
struct DirectionState {
    bool within_padding{true};
    bool direct_copy{false};
    int remaining_command{-1};
    int remaining_content{-1};
    int remaining_padding{-1};
    int current_command{0};
    bool writer_padding{true};
};

struct TrafficState {
    std::array<uint8_t, 16> user_uuid{};
    int packets_to_filter{kInitialPacketsToFilter};
    bool enable_xtls{false};
    bool is_tls12_or_above{false};
    bool is_tls{false};
    int remaining_server_hello{-1};
    uint16_t cipher{0};
    std::vector<uint8_t> server_hello_buf;  // reassembles fragmented ServerHello records
    std::vector<uint8_t> header_peek_buf;   // buffers < 6B split initial TLS record headers
    DirectionState uplink;    // client -> server direction
    DirectionState downlink;  // server -> client direction

    explicit TrafficState(const std::array<uint8_t, 16>& uuid) : user_uuid(uuid) {}
};

// Unpadding helper (single buffer): strips framing from `data`, appends raw
// content to `out`.
uint8_t unpad(const uint8_t* data, size_t length, DirectionState& state,
              const std::array<uint8_t, 16>& user_uuid, bool& uuid_pending,
              std::vector<uint8_t>& out);

// Padding helper: builds one framed block. `uuid` is written once when
// `include_uuid` is set (first writer block).
std::vector<uint8_t> pad(uint8_t command, const uint8_t* content, size_t length,
                         bool include_uuid, const std::array<uint8_t, 16>& uuid,
                         bool long_padding);

// TLS filter over a content buffer (post-unpadding); updates the shared
// TrafficState TLS bookkeeping.
void filter_tls(const uint8_t* data, size_t length, TrafficState& state);

// Checks that `data[0..length]` is one or more complete inner TLS 1.3
// ApplicationData records (`0x17 0x03 0x03 <len>`).
bool is_complete_record(const uint8_t* data, size_t length);

// Thread-safe bidirectional Vision state machine supporting arbitrary
// TLS-record fragmentation on read and multi-chunk splitting on write.
class VisionCodec {
public:
    explicit VisionCodec(const std::array<uint8_t, 16>& user_uuid);

    // Feeds decrypted outer-TLS plaintext bytes into the Vision defragmenter.
    // Sets `switch_outer_read_direct = true` at the exact moment a block with
    // `kCommandDirect` finishes (including its padding bytes).
    void push_wire(const uint8_t* data, size_t length, bool& switch_outer_read_direct);

    // Pops decoded inner payload bytes.
    size_t pop_plain(uint8_t* buffer, size_t capacity);
    bool has_plain() const;

    // True once the peer has ended Vision padding (`kCommandEnd` or `kCommandDirect`).
    bool unpad_finished() const noexcept {
        return unpad_done_.load(std::memory_order_acquire);
    }

    // True while the write direction is still emitting Vision padding blocks.
    bool writer_is_padding() const noexcept {
        return writer_padding_.load(std::memory_order_acquire);
    }

    // Thread-safe directional TLS detection queries.
    bool is_tls() const noexcept;
    bool is_xtls_enabled() const noexcept;

    // Seals an outbound payload buffer into one or more Vision blocks (or raw
    // bytes once Vision padding has ended in the write direction).
    // Note: ALL returned bytes MUST be sent through the outer TLS 1.3 layer;
    // when `switch_outer_write_direct` is set to true, subsequent writes
    // AFTER this buffer bypass outer TLS 1.3 record framing!
    // If `direct_tail` is non-null and `kCommandDirect` triggers at an interior
    // inner-TLS-record boundary, the remaining raw bytes after that boundary are
    // placed in `*direct_tail` so the caller sends them directly over raw TCP
    // right after switching `outer_write_direct`.
    std::vector<uint8_t> seal_write(const uint8_t* plain, size_t length,
                                    bool& switch_outer_write_direct,
                                    std::vector<uint8_t>* direct_tail = nullptr);

    // Zero-allocation hot-path Vision writer: writes optional `prefix` followed
    // by Vision-framed `plain[0..length)` directly into reusable `out_framed`
    // (`[0..out_len)`), and sets `(out_direct_tail, out_direct_tail_len)` as a
    // zero-copy slice into `plain` if `kCommandDirect` splits at an interior
    // inner-TLS-record boundary.
    void seal_write_into(const uint8_t* plain, size_t length,
                         AlignedRawBuf& out_framed, size_t& out_len,
                         const uint8_t*& out_direct_tail,
                         size_t& out_direct_tail_len,
                         bool& switch_outer_write_direct,
                         const uint8_t* prefix = nullptr,
                         size_t prefix_len = 0);

    // Releases all internal reassembly/unpad heap vectors once Vision framing
    // has finished in both directions.
    void release_buffers() noexcept;

private:
    void pump(bool& switch_outer_read_direct);

    mutable std::mutex filter_mutex_;
    TrafficState read_state_;   // incoming direction (uplink on server, downlink on client)
    TrafficState write_state_;  // outgoing direction (downlink on server, uplink on client)

    // Reader state (accessed only by the uplink/read thread).
    std::vector<uint8_t> inbox_;
    size_t inbox_cursor_{0};
    std::vector<uint8_t> plain_;
    size_t plain_cursor_{0};
    std::atomic<bool> unpad_done_{false};
    int rem_cmd_{-1};
    int rem_content_{-1};
    int rem_pad_{-1};
    int cur_cmd_{0};

    // Writer state (accessed only by the downlink/write thread; `writer_padding_`
    // is atomic so the reader thread can safely query `writer_is_padding()`).
    std::atomic<bool> writer_padding_{true};
    bool uuid_written_{false};
    bool writer_tls_desynced_{false};
    bool writer_in_app_data_{false};
    uint8_t writer_rec_hdr_[5]{};
    size_t writer_rec_hdr_len_{0};
    size_t writer_rec_rem_{0};
};

}  // namespace kerlico::vless::vision
