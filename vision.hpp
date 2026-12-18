#pragma once

/// XTLS Vision protocol, following Xray-core's proxy/proxy.go:
///
/// Padding block: [uuid (first block only, 16)] [command(1)] [content_len(2 BE)]
///                [padding_len(2 BE)] [content] [padding]
/// Commands: 0=continue (next block header follows), 1=end (raw data after),
///           2=direct (raw TLS records pass through unchanged).
///
/// The stream starts padded; once the TLS 1.3 flow is recognized and the
/// peer signals direct (or 8 packets pass without TLS detection), raw
/// bytes flow without further framing.

#include <array>
#include <cstdint>
#include <cstring>
#include <optional>
#include <vector>

namespace kerlico::vless::vision {

constexpr uint8_t kCommandContinue = 0x00;
constexpr uint8_t kCommandEnd = 0x01;
constexpr uint8_t kCommandDirect = 0x02;

// Defaults from Xray-core NewVisionWriter (testseed < 4 → these values).
constexpr int kSeedLongMax = 500;    // long padding: rand(0..500)
constexpr int kSeedLongBase = 900;   // long padding: +900 - contentLen
constexpr int kSeedShortMax = 256;   // short padding: rand(0..256)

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
    DirectionState uplink;    // client -> server direction
    DirectionState downlink;  // server -> client direction

    explicit TrafficState(const std::array<uint8_t, 16>& uuid) : user_uuid(uuid) {}
};

// Unpadding: strips framing from `input`, appends raw content to `out`.
// `state` is the direction's state; `uuid_pending` true until the first
// block's leading UUID is consumed. Returns the last seen command.
uint8_t unpad(const uint8_t* data, size_t length, DirectionState& state,
              const std::array<uint8_t, 16>& user_uuid, bool& uuid_pending,
              std::vector<uint8_t>& out);

// Padding: builds one framed block. `uuid` is written once when
// `include_uuid` is set (first writer block).
std::vector<uint8_t> pad(uint8_t command, const uint8_t* content, size_t length,
                         bool include_uuid, const std::array<uint8_t, 16>& uuid,
                         bool long_padding);

// TLS filter over a content buffer (post-unpadding); updates the shared
// TrafficState TLS bookkeeping.
void filter_tls(const uint8_t* data, size_t length, TrafficState& state);

// A complete application-data record sequence check (0x17 0x03 0x03 ...).
bool is_complete_record(const uint8_t* data, size_t length);

}  // namespace kerlico::vless::vision
