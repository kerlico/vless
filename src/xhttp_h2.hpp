#pragma once

/// Multiplexed HTTP/2 (RFC 9113) + HPACK (`lshpack`, RFC 7541) engine and
/// Xray XHTTP (`splithttp`) request/response framing over REALITY TLS 1.3.
///
/// Supports Xray's XHTTP modes:
///   - `stream-one`: single bidirectional POST `<path>` H2 stream
///   - `stream-up`:  GET `<path>/<session_uuid>` for downlink + streaming
///                   POST `<path>/<session_uuid>` for uplink (same or separate H2 conn)
///   - `packet-up`:  GET `<path>/<session_uuid>` for downlink + sequenced
///                   POST `<path>/<session_uuid>/<seq>` (seq = 0, 1, ...) for uplink

#include "kerlico/core/fast_containers.hpp"
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace kerlico::vless::xhttp {

struct ByteTransport {
    std::function<bool(std::vector<uint8_t>& out)> read_chunk;
    std::function<bool(const uint8_t* data, size_t len)> write_all;
    std::function<void()> close_transport;

    // Optional zero-copy fast-path hooks (used by REALITY SessionEngine & ClientSessionEngine):
    // `read_span` returns a pointer/length valid until the next `read_span` call.
    std::function<bool(const uint8_t*& ptr, size_t& len)> read_span;
    // `write_prefix` encrypts `p1[0..n1) || p2[0..n2)` in a single AEAD pass.
    std::function<bool(const uint8_t* p1, size_t n1, const uint8_t* p2, size_t n2)> write_prefix;
    // `write_h2_data` frames `data[0..len)` into TLS-aligned (<=16375B) H2 DATA
    // records and writes them in one coalesced send syscall.
    std::function<bool(uint32_t sid, uint8_t final_flags, const uint8_t* data,
                       size_t len, size_t max_frame)>
        write_h2_data;
};

using HeaderList = std::vector<std::pair<std::string, std::string>>;

class H2Connection;

enum class ReadBodyStatus : uint8_t {
    Ok,
    TooLarge,
    Failed,
};

struct H2StreamState;

class H2Stream {
public:
    H2Stream(std::shared_ptr<H2Connection> conn, uint32_t stream_id);
    H2Stream(std::shared_ptr<H2Connection> conn, uint32_t stream_id,
             std::shared_ptr<H2StreamState> state);
    ~H2Stream();

    uint32_t id() const { return stream_id_; }

    // Request/response header access (case-insensitive lowercase lookup).
    std::optional<std::string> header(const std::string& lower_name) const;

    // Client-side: waits until response HEADERS arrive and returns `:status` (e.g. 200),
    // or nullopt on reset/connection error.
    std::optional<int> wait_response_status();

    // Server-side: sends response HEADERS (`:status` + extra headers).
    bool send_response_headers(int status_code, const HeaderList& extra, bool end_stream);

    // Reads body bytes. Returns 0 on clean END_STREAM; sets `failed = true` and
    // returns 0 on RST_STREAM or sudden connection drop before END_STREAM.
    size_t read_body(uint8_t* buffer, size_t capacity, bool& failed);

    // Timed body read for protocol sniffing: returns >0 bytes read, 0 on EOF/error
    // (sets `failed` on error), or -1 on timeout (`timeout_ms >= 0`).
    int64_t read_body_timeout(uint8_t* buffer, size_t capacity, int timeout_ms,
                              bool& failed);

    // Reads the complete body up to `max_bytes` until END_STREAM.
    std::optional<std::vector<uint8_t>> read_all_body(size_t max_bytes);

    // Reads the complete body up to `max_bytes`, distinguishing TooLarge (413)
    // from stream/connection errors (400).
    ReadBodyStatus read_all_body_ex(size_t max_bytes, std::vector<uint8_t>& out);

    // Zero-init-free variant: reads complete body directly into a reusable
    // `AlignedRawBuf` (eliminates 64 KiB `std::vector::resize` memset(0) per POST).
    ReadBodyStatus read_all_body_raw(size_t max_bytes, AlignedRawBuf& out,
                                     size_t& out_len);

    // Writes `DATA` frame(s), respecting connection & stream flow-control windows.
    bool write_body(const uint8_t* data, size_t length, bool end_stream = false);

    // Sends an empty DATA frame with END_STREAM if not already sent.
    bool close_write();

    // Resets the stream (`RST_STREAM` CANCEL) if still open.
    void cancel();

    // Registers a callback invoked once if the peer resets this stream or the
    // underlying H2 connection closes.
    void set_close_callback(std::function<void()> cb);

    // --- Zero-copy event-driven adoption hooks (used by VlessXhttpReactorSession) ---

    // Installs a direct uplink sink invoked inline from the H2 reader thread
    // whenever DATA bytes or END_STREAM arrive (eliminating ContiguousByteRing
    // copy and condvar wakeups). Any already-buffered bytes are drained into
    // `buffered_out`. Returns false if the stream is already reset/closed.
    // The sink returns the number of bytes accepted immediately for flow-control
    // window refund (or < 0 to signal fatal target error and cancel the stream).
    using DirectDataSink =
        std::function<int64_t(const uint8_t* data, size_t len, bool end_stream)>;
    bool set_direct_data_sink(DirectDataSink sink, bool& already_eof,
                              bool& already_reset,
                              std::vector<uint8_t>& buffered_out);
    void clear_direct_data_sink();

    // Manually refunds H2 receive flow-control window for bytes accepted via
    // `DirectDataSink` after downstream backpressure clears.
    void refund_recv_window(uint32_t bytes);

    // Non-blocking send flow-control reservation: reserves up to `want` bytes
    // (at least `min_want`) from `min(conn_send_window, stream_send_window)`.
    // Returns 0 if blocked (registering one-shot `on_window_avail`), or
    // `SIZE_MAX` if closed/reset.
    size_t try_reserve_send_window(size_t want, std::function<void()> on_window_avail,
                                   size_t min_want = 1);
    void refund_send_window(size_t unused);
    bool write_reserved_data(const uint8_t* data, size_t length, bool end_stream);
    bool is_recv_eof() const;

private:
    bool send_data_batch(const uint8_t* data, size_t length, uint8_t flags);
    std::shared_ptr<H2Connection> conn_;
    uint32_t stream_id_;
    std::shared_ptr<H2StreamState> state_;
};

class H2Connection : public std::enable_shared_from_this<H2Connection> {
public:
    ~H2Connection();

    static std::shared_ptr<H2Connection> create_server(ByteTransport transport);
    static std::shared_ptr<H2Connection> create_client(ByteTransport transport);

    // Server-side: blocks for the next client-initiated H2Stream, or returns
    // nullptr when the connection closes.
    std::shared_ptr<H2Stream> accept_stream();

    // Client-side: opens a new odd-numbered stream and sends its HEADERS frame.
    std::shared_ptr<H2Stream> open_stream(const std::string& method,
                                          const std::string& scheme,
                                          const std::string& authority,
                                          const std::string& path,
                                          const HeaderList& extra_headers,
                                          bool end_stream);

    bool is_open() const;
    size_t active_stream_count() const;
    void shutdown();

private:
    friend class H2Stream;
    struct Impl;
    explicit H2Connection(ByteTransport transport, bool is_server);
    bool start();

    std::shared_ptr<Impl> impl_;
};

// ------------------------------------------------------- XHTTP metadata ---

enum class RequestKindTag : uint8_t {
    Preflight,
    StreamOne,
    Download,
    StreamUp,
    PacketUp,
};

struct ClassifiedRequest {
    RequestKindTag kind{RequestKindTag::StreamOne};
    std::string session_id;
    uint64_t seq{0};
};

struct ClassifyResult {
    bool ok{false};
    int http_error_status{400};  // 404 on path mismatch, 400 on bad request/mode
    ClassifiedRequest classified;
};

// Normalizes an `xhttp_path` setting (ensures leading '/', strips query/trailing '/'
// except root "/"). E.g. "" -> "/", "xhttp" -> "/xhttp", "/api/" -> "/api".
std::string normalize_base_path(const std::string& raw_path);

// Classifies an incoming HTTP/2 request against `normalized_base_path` and
// allowed `xhttp_mode` ("auto", "stream-one", "stream-up", "packet-up").
ClassifyResult classify_request(const std::string& normalized_base_path,
                                const std::string& allowed_mode,
                                const std::string& method,
                                const std::string& target_path);

// Generates a random RFC 4122 UUIDv4 string (`xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx`)
// used by Xray XHTTP as `<session_uuid>`.
std::string generate_session_uuid();

// Generates Xray-compatible `X` padding (`100..1000` `'X'` characters).
std::string generate_x_padding();

// Builds Xray-compatible response headers for an XHTTP stream.
HeaderList build_response_headers(RequestKindTag kind, const std::string& method,
                                  const std::string& origin,
                                  const std::string& ac_req_method,
                                  const std::string& ac_req_headers);

}  // namespace kerlico::vless::xhttp
