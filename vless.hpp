#pragma once

/// VLESS protocol core, following Xray-core's implementation
/// (proxy/vless/encoding/encoding.go + common/protocol/payload.go):
///
///   request:  version(0) | uuid(16) | addons_len | addons protobuf
///             | command | port(2 BE) | addr
///   addr:     type(1=IPv4, 2=Domain, 3=IPv6) | body
///             IPv4: 4 bytes; Domain: len(1) | name; IPv6: 16 bytes
///             (PortThenAddress: port precedes the address on the wire)
///   response: version(0) | addons_len(0) | addons protobuf
///
///   commands: TCP=1, UDP=2, Mux=3 (v1.mux.cool), Rvs=4 (v1.rvs.cool)

#include <array>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>
#include <vector>

namespace kerlico::vless {

constexpr uint8_t kVersion = 0;

// Maximum payload of a standalone VLESS UDP frame (Xray buf.Size 8192 - 2).
constexpr size_t kMaxUdpPayload = 8190;

enum Command : uint8_t {
    CommandTcp = 0x01,
    CommandUdp = 0x02,
    CommandMux = 0x03,
    CommandRvs = 0x04,
};

constexpr uint8_t kAddrTypeIpv4 = 1;
constexpr uint8_t kAddrTypeDomain = 2;
constexpr uint8_t kAddrTypeIpv6 = 3;

struct Request {
    std::array<uint8_t, 16> user_id{};
    uint8_t command{};
    std::string host;
    uint16_t port{};
    std::string flow;
    std::vector<uint8_t> seed;
};

enum class ParseStatus : uint8_t {
    Ok,
    NeedMore,
    Invalid,
};

// Streaming parser distinguishing incomplete headers (`NeedMore`) from
// malformed headers (`Invalid`).
ParseStatus try_parse_request(const uint8_t* data, size_t length,
                              Request& out, size_t& consumed);

// Parses a full request header (version .. address). Returns nullopt when
// incomplete or malformed; sets `consumed` to the header byte length on success.
std::optional<Request> parse_request(const uint8_t* data, size_t length,
                                     size_t& consumed);

// Encodes a VLESS request header (version .. address, including addons protobuf).
std::optional<std::vector<uint8_t>> encode_request(const Request& request);

// Builds the response header: version(0) + empty addons.
std::vector<uint8_t> encode_response();

// Streaming response header parser (version(0) | addons_len | addons).
ParseStatus try_parse_response(const uint8_t* data, size_t length,
                               size_t& consumed);

// Parses a 16-byte UUID in standard dashed/plain hex form, OR maps a 1..30 byte
// custom string to an Xray-compatible UUIDv5 (`SHA1(0^16 || text)`).
std::optional<std::array<uint8_t, 16>> parse_uuid(const std::string& text);

// Normalizes a UUID for account lookup by clearing bytes 6 and 7 (Xray's
// authentication comparison masks out bytes 6..8 while keeping the wire UUID
// intact for XTLS-Vision).
std::array<uint8_t, 16> auth_uuid_key(std::array<uint8_t, 16> uuid);

// --- Mux.Cool / XUDP (`CommandMux = 0x03`) frame helpers ---

constexpr uint8_t kMuxStatusNew = 0x01;
constexpr uint8_t kMuxStatusKeep = 0x02;
constexpr uint8_t kMuxStatusEnd = 0x03;
constexpr uint8_t kMuxStatusKeepAlive = 0x04;

constexpr uint8_t kMuxOptionData = 0x01;
constexpr uint8_t kMuxOptionError = 0x02;

constexpr uint8_t kMuxNetTcp = 0x01;
constexpr uint8_t kMuxNetUdp = 0x02;
constexpr size_t kMaxMuxFramePayload = 0xFFFF;

struct MuxFrame {
    uint16_t id{0};
    uint8_t status{0};
    uint8_t option{0};
    uint8_t network{0};  // 1=TCP, 2=UDP (when has_target is true)
    uint16_t port{0};
    std::string host;
    bool has_target{false};
    std::array<uint8_t, 8> global_id{};  // XUDP 8-byte FullCone GlobalID
    bool has_global_id{false};
    std::vector<uint8_t> payload;
};

struct MuxFrameView {
    uint16_t id{0};
    uint8_t status{0};
    uint8_t option{0};
    uint8_t network{0};    // 1=TCP, 2=UDP (when has_target is true)
    uint16_t port{0};
    uint8_t addr_type{0};  // kAddrTypeIpv4 / kAddrTypeDomain / kAddrTypeIpv6
    const uint8_t* addr_ptr{nullptr};
    size_t addr_len{0};    // 4 for IPv4, 16 for IPv6, name_len for Domain
    bool has_target{false};
    std::array<uint8_t, 8> global_id{};
    bool has_global_id{false};
    const uint8_t* payload_ptr{nullptr};
    size_t payload_len{0};
};

// Zero-copy, zero-allocation Mux frame decoder: returns non-owning views into
// `data[0..length)` without calling `inet_ntop` or allocating std::string/vector.
ParseStatus try_decode_mux_frame_view(const uint8_t* data, size_t length,
                                      MuxFrameView& out, size_t& consumed) noexcept;

// Formats a `MuxFrameView` address (`addr_type`/`addr_ptr`/`addr_len`) into a
// host string (called only on first sight of a new destination/session!).
bool format_mux_addr(uint8_t addr_type, const uint8_t* addr_ptr, size_t addr_len,
                     std::string& host_out);

// Pre-encodes the invariant Mux reply frame header (`[meta_len(2) | meta...]`)
// for a UDP leg (KEEP+DATA+UDP+port+addr) into `out_hdr` (must have >= 280B).
// Returns header length in bytes, or 0 on error.
size_t preencode_mux_udp_reply_header(uint16_t sid, uint16_t port,
                                      const std::string& host,
                                      uint8_t* out_hdr, size_t cap) noexcept;

// Pre-encodes the 6-byte Mux TCP KEEP+DATA header `[0x00, 0x04, sid_hi, sid_lo,
// KEEP, DATA]` into `out_hdr[6]`.
inline void preencode_mux_tcp_keep_header(uint16_t sid, uint8_t out_hdr[6]) noexcept {
    out_hdr[0] = 0x00;
    out_hdr[1] = 0x04;
    out_hdr[2] = static_cast<uint8_t>(sid >> 8);
    out_hdr[3] = static_cast<uint8_t>(sid & 0xFF);
    out_hdr[4] = kMuxStatusKeep;
    out_hdr[5] = kMuxOptionData;
}

ParseStatus try_decode_mux_frame(const uint8_t* data, size_t length,
                                 MuxFrame& out, size_t& consumed);

std::optional<std::vector<uint8_t>> encode_mux_frame(const MuxFrame& frame);

// Encodes an arbitrary-length Mux TCP KEEP+DATA payload by chunking into
// multiple <= 65535B Mux frames.
std::optional<std::vector<uint8_t>> encode_mux_tcp_chunks(uint16_t id,
                                                          const uint8_t* data,
                                                          size_t length);

}  // namespace kerlico::vless
