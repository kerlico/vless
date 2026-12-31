#pragma once

#include "kerlico/outbound/outbound.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <vector>

namespace kerlico::vless {
namespace reality { class SessionEngine; }
namespace enc { class SessionEngine; }
namespace xhttp { class H2Stream; }
}  // namespace kerlico::vless

namespace kerlico::vless_detail {

struct XhttpSessionLane;

using ReadChunkFn = std::function<bool(std::vector<uint8_t>& out)>;
using ReadChunkTimeoutFn = std::function<int(std::vector<uint8_t>& out, int timeout_ms)>;
using WriteBytesFn = std::function<bool(const uint8_t* data, size_t len)>;

// Both factories consume initial_data synchronously. Close callbacks can
// outlive dispatch and must not borrow the worker's stack. For TCP, the
// worker owns fd until the relay sets client_fd_adopted.
std::shared_ptr<InboundStream> make_tcp_stream(
    int fd, std::shared_ptr<vless::reality::SessionEngine> engine,
    const std::array<uint8_t, 16>& user_uuid, bool use_vision,
    const uint8_t* initial_data, size_t initial_len, void* reactor_owner = nullptr,
    bool* client_fd_adopted = nullptr, std::function<void(int)> on_client_close = {},
    std::shared_ptr<vless::enc::SessionEngine> enc_engine = nullptr);

// XHTTP adoption moves stream state to a relay and sets xhttp_adopted.
// The H2 connection retains its socket across multiplexed streams.
std::shared_ptr<InboundStream> make_framed_stream(
    ReadChunkFn reader, WriteBytesFn writer, bool is_udp,
    const uint8_t* initial_data, size_t initial_len, ReadChunkTimeoutFn reader_timeout,
    std::shared_ptr<vless::xhttp::H2Stream> xhttp_down,
    std::shared_ptr<vless::xhttp::H2Stream> xhttp_up,
    std::shared_ptr<XhttpSessionLane> xhttp_lane, void* reactor_owner, bool* xhttp_adopted,
    std::function<void()> on_xhttp_teardown, std::function<void()> abort_fn);

}  // namespace kerlico::vless_detail
