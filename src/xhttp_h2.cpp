#include "xhttp_h2.hpp"
#include "kerlico/core/fast_containers.hpp"

#include "lshpack.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <deque>
#include <mutex>
#include <sys/random.h>
#include <system_error>
#include <thread>

namespace kerlico::vless::xhttp {

namespace {

constexpr char kH2Preface[24] = {'P',  'R', 'I',  ' ', '*',  ' ', 'H',  'T',
                                 'T',  'P', '/',  '2', '.',  '0', '\r', '\n',
                                 '\r', '\n', 'S', 'M', '\r', '\n', '\r', '\n'};

constexpr uint8_t kFrameData = 0;
constexpr uint8_t kFrameHeaders = 1;
constexpr uint8_t kFramePriority = 2;
constexpr uint8_t kFrameRstStream = 3;
constexpr uint8_t kFrameSettings = 4;
constexpr uint8_t kFramePing = 6;
constexpr uint8_t kFrameGoaway = 7;
constexpr uint8_t kFrameWindowUpdate = 8;
constexpr uint8_t kFrameContinuation = 9;

constexpr uint8_t kFlagEndStream = 0x01;
constexpr uint8_t kFlagAck = 0x01;
constexpr uint8_t kFlagEndHeaders = 0x04;
constexpr uint8_t kFlagPadded = 0x08;
constexpr uint8_t kFlagPriority = 0x20;

constexpr int64_t kDefaultH2Window = 65535;
constexpr uint32_t kAdvertiseWindow = 1536 * 1024;       // 1.5 MiB (stays <= 2 MiB pow2 ring slab while sustaining 1+ Gbps)
constexpr uint32_t kWindowUpdateThreshold = 256 * 1024;  // 256 KiB
constexpr size_t kDefaultMaxFrameSize = 16384;
// 16375B H2 payload + 9B H2 frame header == 16384B == exact max TLS 1.3 record
// (eliminates the 9-byte runt TLS record on every 16 KiB H2 DATA frame!).
constexpr size_t kAlignedH2DataChunk = 16384 - 9;
constexpr size_t kMaxAcceptFrameSize = 1024 * 1024;
constexpr size_t kMaxHeaderBlockSize = 128 * 1024;
constexpr size_t kMaxDecodedHeaderListSize = 128 * 1024;
constexpr size_t kMaxDecodedHeaderFields = 256;
constexpr uint32_t kMaxConcurrentStreams = 128;
constexpr size_t kMaxAcceptQueueSize = 128;
constexpr uint32_t kMaxRapidResetBurst = 256;

std::string ascii_lower(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

inline void write_frame_header(uint8_t* __restrict dst, uint8_t type, uint8_t flags,
                               uint32_t stream_id, size_t length) noexcept {
    dst[0] = static_cast<uint8_t>((length >> 16) & 0xFF);
    dst[1] = static_cast<uint8_t>((length >> 8) & 0xFF);
    dst[2] = static_cast<uint8_t>(length & 0xFF);
    dst[3] = type;
    dst[4] = flags;
    const uint32_t sid = stream_id & 0x7FFFFFFFu;
    dst[5] = static_cast<uint8_t>((sid >> 24) & 0xFF);
    dst[6] = static_cast<uint8_t>((sid >> 16) & 0xFF);
    dst[7] = static_cast<uint8_t>((sid >> 8) & 0xFF);
    dst[8] = static_cast<uint8_t>(sid & 0xFF);
}

inline void write_window_update_frame(uint8_t* __restrict dst, uint32_t sid,
                                      uint32_t inc) noexcept {
    write_frame_header(dst, kFrameWindowUpdate, 0, sid, 4);
    dst[9] = static_cast<uint8_t>((inc >> 24) & 0x7F);
    dst[10] = static_cast<uint8_t>((inc >> 16) & 0xFF);
    dst[11] = static_cast<uint8_t>((inc >> 8) & 0xFF);
    dst[12] = static_cast<uint8_t>(inc & 0xFF);
}

std::vector<uint8_t> make_frame(uint8_t type, uint8_t flags, uint32_t stream_id,
                                const uint8_t* payload, size_t length) {
    std::vector<uint8_t> out(9 + length);
    write_frame_header(out.data(), type, flags, stream_id, length);
    if (payload != nullptr && length > 0) {
        std::memcpy(out.data() + 9, payload, length);
    }
    return out;
}

void hpack_encode_field(lshpack_enc& enc, std::vector<uint8_t>& out,
                        std::string_view name, std::string_view value) {
    const size_t kv_len = name.size() + value.size();
    char stack_kv[1024];
    unsigned char stack_enc[1152];

    std::string heap_kv;
    char* kv_ptr = stack_kv;
    if (kv_len > sizeof(stack_kv)) {
        heap_kv.resize(kv_len);
        kv_ptr = heap_kv.data();
    }
    if (!name.empty()) std::memcpy(kv_ptr, name.data(), name.size());
    if (!value.empty()) std::memcpy(kv_ptr + name.size(), value.data(), value.size());

    lsxpack_header_t xhdr;
    lsxpack_header_set_offset2(&xhdr, kv_ptr, 0, name.size(), name.size(),
                               value.size());

    std::vector<uint8_t> heap_enc;
    unsigned char* enc_ptr = stack_enc;
    size_t enc_cap = sizeof(stack_enc);
    if (kv_len + 64 > sizeof(stack_enc)) {
        heap_enc.resize(kv_len + 64);
        enc_ptr = heap_enc.data();
        enc_cap = heap_enc.size();
    }
    unsigned char* end =
        lshpack_enc_encode(&enc, enc_ptr, enc_ptr + enc_cap, &xhdr);
    if (end > enc_ptr) {
        out.insert(out.end(), enc_ptr, end);
    }
}

int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

std::optional<std::string> percent_decode(std::string_view text) {
    // Fast path: no '%' in URL (99.9% of XHTTP paths).
    if (text.find('%') == std::string_view::npos) {
        return std::string(text);
    }
    std::string out;
    out.reserve(text.size());
    for (size_t i = 0; i < text.size(); ++i) {
        if (text[i] == '%') {
            if (i + 2 >= text.size()) return std::nullopt;
            int hi = hex_val(text[i + 1]);
            int lo = hex_val(text[i + 2]);
            if (hi < 0 || lo < 0) return std::nullopt;
            out.push_back(static_cast<char>((hi << 4) | lo));
            i += 2;
        } else {
            out.push_back(text[i]);
        }
    }
    return out;
}

struct FastThreadRng {
    uint64_t s[4]{};

    static uint64_t splitmix64(uint64_t& x) noexcept {
        uint64_t z = (x += 0x9e3779b97f4a7c15ULL);
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        return z ^ (z >> 31);
    }

    static uint64_t rotl(uint64_t x, int k) noexcept {
        return (x << k) | (x >> (64 - k));
    }

    FastThreadRng() noexcept {
        if (::getentropy(s, sizeof(s)) != 0 || (s[0] | s[1] | s[2] | s[3]) == 0) {
            uint64_t seed = 0;
            (void)::getentropy(&seed, sizeof(seed));
            seed ^= static_cast<uint64_t>(
                        std::chrono::steady_clock::now().time_since_epoch().count()) ^
                    static_cast<uint64_t>(reinterpret_cast<uintptr_t>(this));
            for (uint64_t& word : s) {
                word = splitmix64(seed);
            }
        }
    }

    uint64_t next_u64() noexcept {
        const uint64_t result = rotl(s[1] * 5, 7) * 9;
        const uint64_t t = s[1] << 17;
        s[2] ^= s[0];
        s[3] ^= s[1];
        s[1] ^= s[2];
        s[0] ^= s[3];
        s[2] ^= t;
        s[3] = rotl(s[3], 45);
        return result;
    }

    uint32_t next_u32() noexcept {
        return static_cast<uint32_t>(next_u64() >> 32);
    }
};

int random_range(int min_val, int max_val) {
    if (max_val <= min_val) return min_val;
    thread_local FastThreadRng rng;
    uint64_t span = static_cast<uint64_t>(static_cast<uint32_t>(max_val - min_val + 1));
    return min_val + static_cast<int>((static_cast<uint64_t>(rng.next_u32()) * span) >> 32);
}

struct FrameView {
    uint8_t type{};
    uint8_t flags{};
    uint32_t stream_id{};
    const uint8_t* payload{nullptr};
    size_t length{0};
};

}  // namespace

struct H2StreamState {
    uint32_t id{0};
    HeaderList headers;
    bool headers_ready{false};
    int response_status{0};

    ContiguousByteRing recv_buf;
    // Parked-reader zero-copy bypass (when a blocking reader is waiting on empty recv_buf).
    uint8_t* parked_dst{nullptr};
    size_t parked_cap{0};
    size_t parked_got{0};

    // Direct zero-copy uplink sink (for threadless VlessXhttpReactorSession).
    H2Stream::DirectDataSink direct_sink;

    // One-shot window-availability wakeup callback for threadless downlink reactor.
    std::function<void()> on_window_avail;

    bool recv_eof{false};
    bool sent_headers{false};
    bool sent_eof{false};
    bool reset{false};
    bool accepted{false};

    int64_t send_window{kDefaultH2Window};
    int64_t recv_window{kAdvertiseWindow};
    uint32_t consumed_unacked{0};
    uint32_t direct_unacked_bytes{0};
    std::condition_variable cv;
    std::function<void()> on_close;
    bool close_notified{false};

    bool is_closed() const noexcept { return reset || (sent_eof && recv_eof); }
};

struct H2Connection::Impl {
    ByteTransport transport;
    bool is_server{true};

    mutable std::mutex mutex;
    std::mutex write_io_mutex;  // serializes HPACK encoding + wire writes
    std::condition_variable conn_cv;

    bool closed{false};
    bool hpack_inited{false};
    lshpack_enc enc{};
    lshpack_dec dec{};

    int64_t conn_send_window{kDefaultH2Window};
    int64_t conn_recv_window{kAdvertiseWindow};
    int64_t peer_initial_stream_window{kDefaultH2Window};
    size_t peer_max_frame_size{kDefaultMaxFrameSize};
    uint32_t peer_max_concurrent_streams{100};
    uint32_t conn_recv_unacked{0};

    uint32_t next_client_stream_id{1};
    uint32_t last_peer_stream_id{0};
    size_t pending_client_opens{0};
    uint32_t rapid_reset_streak{0};

    FlatHashMap<uint32_t, std::shared_ptr<H2StreamState>> streams;
    // Single-slot MRU cache inside `mutex` (95%+ hit rate on bulk single/few-stream H2).
    uint32_t mru_sid{0};
    H2StreamState* mru_st{nullptr};

    std::deque<std::shared_ptr<H2StreamState>> accept_queue;

    // Zero-copy span view into `transport.read_span` (or `chunk_scratch_`).
    const uint8_t* span_ptr{nullptr};
    size_t span_pos{0};
    size_t span_len{0};
    std::vector<uint8_t> chunk_scratch_;

    // Residual byte buffer used ONLY when an H2 frame straddles TLS record boundaries.
    AlignedRawBuf raw_in;
    size_t raw_head{0};
    size_t raw_tail{0};

    // Frame assembly buffer used ONLY when a frame payload straddles span boundaries.
    AlignedRawBuf frame_scratch_;
    AlignedRawBuf write_frame_scratch_;
    CompactThread reader_thread;
    CompactThread control_thread;
    std::condition_variable control_cv;
    // mutex protects pending controls. Only the wire owner touches the batch.
    static constexpr size_t kControlLimit = 16 * 1024;
    bool terminating{false};
    std::vector<uint8_t> pending_controls;
    std::vector<uint8_t> control_batch;

    Impl(ByteTransport t, bool srv) : transport(std::move(t)), is_server(srv) {}

    ~Impl() {
        if (hpack_inited) {
            lshpack_enc_cleanup(&enc);
            lshpack_dec_cleanup(&dec);
        }
    }

    H2StreamState* find_stream_raw_locked(uint32_t sid) noexcept {
        if (mru_sid == sid && mru_st != nullptr) return mru_st;
        auto* sp = streams.find(sid);
        if (!sp || !*sp) return nullptr;
        mru_sid = sid;
        mru_st = sp->get();
        return mru_st;
    }

    std::shared_ptr<H2StreamState> find_stream_locked(uint32_t sid) noexcept {
        auto* sp = streams.find(sid);
        if (!sp || !*sp) return nullptr;
        mru_sid = sid;
        mru_st = sp->get();
        return *sp;
    }

    void claim_conn_wu_locked(uint32_t& conn_wu_out) noexcept {
        if (!closed && conn_recv_unacked >= kWindowUpdateThreshold) {
            const uint32_t inc = conn_recv_unacked;
            conn_recv_unacked = 0;
            conn_wu_out += inc;
        }
    }

    void claim_stream_wu_locked(H2StreamState& st, uint32_t& stream_wu_out) noexcept {
        if (!st.recv_eof && !st.reset && !closed &&
            st.consumed_unacked >= kWindowUpdateThreshold) {
            const uint32_t inc = st.consumed_unacked;
            st.consumed_unacked = 0;
            stream_wu_out += inc;
        }
    }

    void discard_unread_recv_buf_locked(H2StreamState& st,
                                        uint32_t& conn_wu_out) noexcept {
        uint32_t reclaim = 0;
        if (!st.recv_buf.empty()) {
            reclaim += static_cast<uint32_t>(st.recv_buf.size());
            st.recv_buf.clear();
        }
        if (st.direct_unacked_bytes > 0) {
            reclaim += st.direct_unacked_bytes;
            st.direct_unacked_bytes = 0;
        }
        if (reclaim > 0) {
            conn_recv_unacked += reclaim;
            claim_conn_wu_locked(conn_wu_out);
        }
    }

    void prune_reset_accept_queue_locked() noexcept {
        while (!accept_queue.empty() && accept_queue.front()->reset) {
            accept_queue.pop_front();
        }
    }

    void send_goaway_and_wait(uint32_t last_sid, uint8_t err_code) {
        const uint8_t goaway[8] = {
            static_cast<uint8_t>((last_sid >> 24) & 0x7F),
            static_cast<uint8_t>((last_sid >> 16) & 0xFF),
            static_cast<uint8_t>((last_sid >> 8) & 0xFF),
            static_cast<uint8_t>(last_sid & 0xFF),
            0x00, 0x00, 0x00, err_code,
        };
        if (queue_control_frame(kFrameGoaway, 0, 0, goaway, 8)) {
            std::unique_lock lock(mutex);
            control_cv.wait_for(lock, std::chrono::milliseconds(100),
                                [&] { return closed; });
        }
    }

    // Erases `sid` from `streams` if both ends are closed or reset. On reset,
    // immediately refunds any unread buffered bytes back to the connection
    // flow-control window; on clean `sent_eof && recv_eof`, preserves `recv_buf`
    // so the `H2Stream` consumer drains every last byte before seeing EOF.
    // Must be called with `mutex` held.
    bool maybe_erase_stream_locked(uint32_t sid, uint32_t& conn_wu_out) {
        auto* sp = streams.find(sid);
        if (!sp || !*sp) return false;
        auto& st = *sp;
        if (!st->is_closed()) return false;
        if (st->reset) {
            discard_unread_recv_buf_locked(*st, conn_wu_out);
        }
        if (mru_sid == sid) {
            mru_sid = 0;
            mru_st = nullptr;
        }
        streams.erase(sid);
        return true;
    }

    bool refill_span() {
        if (transport.read_span) {
            const uint8_t* p = nullptr;
            size_t n = 0;
            if (!transport.read_span(p, n) || n == 0) return false;
            span_ptr = p;
            span_pos = 0;
            span_len = n;
            return true;
        }
        chunk_scratch_.clear();
        if (!transport.read_chunk || !transport.read_chunk(chunk_scratch_) ||
            chunk_scratch_.empty()) {
            return false;
        }
        span_ptr = chunk_scratch_.data();
        span_pos = 0;
        span_len = chunk_scratch_.size();
        return true;
    }

    bool read_exact_wire(uint8_t* dst, size_t n) {
        size_t done = 0;
        while (done < n) {
            const size_t raw_avail = raw_tail - raw_head;
            if (raw_avail > 0) {
                const size_t take = std::min(raw_avail, n - done);
                std::memcpy(dst + done, raw_in.data() + raw_head, take);
                raw_head += take;
                done += take;
                if (raw_head == raw_tail) {
                    raw_head = 0;
                    raw_tail = 0;
                }
                continue;
            }
            const size_t span_avail = span_len - span_pos;
            if (span_avail > 0) {
                const size_t take = std::min(span_avail, n - done);
                std::memcpy(dst + done, span_ptr + span_pos, take);
                span_pos += take;
                done += take;
                continue;
            }
            if (!refill_span()) return false;
        }
        return true;
    }

    // Zero-copy H2 frame reader: when the entire next frame lies inside the
    // current decrypted TLS 1.3 span, returns a direct pointer into `span_ptr`
    // with ZERO copy and ZERO memset!
    bool read_frame_view(FrameView& f) {
        // Fast path: no residual in `raw_in`, check `span_ptr` directly!
        if (raw_head == raw_tail) {
            if (span_pos == span_len) {
                if (!refill_span()) return false;
            }
            const size_t span_avail = span_len - span_pos;
            if (span_avail >= 9) {
                const uint8_t* hdr = span_ptr + span_pos;
                const uint32_t len = (uint32_t(hdr[0]) << 16) |
                                     (uint32_t(hdr[1]) << 8) | uint32_t(hdr[2]);
                if (len > kMaxAcceptFrameSize) return false;
                if (span_avail >= 9 + size_t(len)) [[likely]] {
                    f.type = hdr[3];
                    f.flags = hdr[4];
                    f.stream_id = ((uint32_t(hdr[5]) << 24) |
                                   (uint32_t(hdr[6]) << 16) |
                                   (uint32_t(hdr[7]) << 8) | uint32_t(hdr[8])) &
                                  0x7FFFFFFFu;
                    f.payload = hdr + 9;
                    f.length = len;
                    span_pos += 9 + size_t(len);
                    return true;
                }
            }
        }

        // Cross-record boundary fallback: assemble into `frame_scratch_` (AlignedRawBuf).
        uint8_t hdr[9];
        if (!read_exact_wire(hdr, 9)) return false;
        const uint32_t len =
            (uint32_t(hdr[0]) << 16) | (uint32_t(hdr[1]) << 8) | uint32_t(hdr[2]);
        if (len > kMaxAcceptFrameSize) return false;
        f.type = hdr[3];
        f.flags = hdr[4];
        f.stream_id = ((uint32_t(hdr[5]) << 24) | (uint32_t(hdr[6]) << 16) |
                       (uint32_t(hdr[7]) << 8) | uint32_t(hdr[8])) &
                      0x7FFFFFFFu;
        f.length = len;
        if (len == 0) {
            f.payload = nullptr;
            return true;
        }
        // Check if the entire payload sits contiguously in `span_ptr`!
        if (raw_head == raw_tail && (span_len - span_pos) >= len) {
            f.payload = span_ptr + span_pos;
            span_pos += len;
            return true;
        }
        frame_scratch_.ensure_capacity(len);
        if (!read_exact_wire(frame_scratch_.data(), len)) return false;
        f.payload = frame_scratch_.data();
        return true;
    }

    bool send_raw(const uint8_t* data, size_t len) {
        std::lock_guard<std::mutex> io_lock(write_io_mutex);
        return transport.write_all && transport.write_all(data, len);
    }

    bool send_frame_io_locked(uint8_t type, uint8_t flags, uint32_t stream_id,
                              const uint8_t* payload, size_t length) {
        uint8_t hdr[9];
        write_frame_header(hdr, type, flags, stream_id, length);
        if (transport.write_prefix) {
            return transport.write_prefix(hdr, 9, payload, length);
        }
        const size_t total = 9 + length;
        write_frame_scratch_.ensure_capacity(total);
        std::memcpy(write_frame_scratch_.data(), hdr, 9);
        if (payload != nullptr && length > 0) {
            std::memcpy(write_frame_scratch_.data() + 9, payload, length);
        }
        bool ok = transport.write_all &&
                  transport.write_all(write_frame_scratch_.data(), total);
        if (write_frame_scratch_.capacity() > 262144) {
            write_frame_scratch_.shrink_to(65664);
        }
        return ok;
    }

    // Keep draining the peer even if both send buffers are full. Copy replies
    // before the input span expires. A stalled peer cannot grow this queue
    // indefinitely, and dropping an ACK or window credit would desync H2.
    bool queue_control(const uint8_t* data, size_t len, bool terminal = false) {
        {
            std::lock_guard lock(mutex);
            if (closed || terminating) return false;
            terminating = terminal;
            if (len <= kControlLimit - pending_controls.size()) {
                if (pending_controls.empty()) control_cv.notify_one();
                pending_controls.insert(pending_controls.end(), data, data + len);
                return true;
            }
        }
        mark_all_closed();
        return false;
    }

    bool queue_control_frame(uint8_t type, uint8_t flags, uint32_t stream_id,
                             const uint8_t* payload, size_t length) {
        uint8_t frame[17];  // PING, SETTINGS ACK, GOAWAY or RST_STREAM
        if (length > 8) return false;
        write_frame_header(frame, type, flags, stream_id, length);
        if (length) std::memcpy(frame + 9, payload, length);
        return queue_control(frame, 9 + length, type == kFrameGoaway);
    }

    // Only credit WINDOW_UPDATEs once the wire writer owns the batch. A peer
    // cannot spend credit queued behind a blocked DATA send. Our own control
    // frames have payload lengths of 0, 4 or 8 bytes.
    void apply_control_credit_locked() {
        auto read32 = [](const uint8_t* p) {
            return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
                   (uint32_t(p[2]) << 8) | uint32_t(p[3]);
        };
        for (size_t i = 0; i < control_batch.size(); i += 9 + control_batch[i + 2]) {
            const auto* frame = control_batch.data() + i;
            if (frame[3] != kFrameWindowUpdate) continue;
            const auto sid = read32(frame + 5);
            const auto credit = read32(frame + 9);
            if (!sid) conn_recv_window += credit;
            else if (auto* st = find_stream_raw_locked(sid)) st->recv_window += credit;
        }
    }

    bool flush_controls_io_locked() {
        bool terminal;
        {
            std::lock_guard lock(mutex);
            if (closed) return false;
            terminal = terminating;
            if (pending_controls.empty()) return true;
            control_batch.swap(pending_controls);
            apply_control_credit_locked();
        }
        bool ok = transport.write_all &&
                  transport.write_all(control_batch.data(), control_batch.size());
        control_batch.clear();
        return ok && !terminal;
    }

    void control_loop() {
        for (;;) {
            {
                std::unique_lock lock(mutex);
                control_cv.wait(lock, [&] { return closed || !pending_controls.empty(); });
                if (closed) return;
            }
            {
                std::lock_guard io_lock(write_io_mutex);
                if (flush_controls_io_locked()) continue;
            }
            mark_all_closed();
            return;
        }
    }

    // Zero-copy batched H2 DATA sender: uses TLS-aligned 16375B chunks in ONE
    // `write_h2_data` call when available (zero copies, zero 9B runt TLS records).
    bool send_data_io_locked(uint32_t sid, uint8_t final_flags, const uint8_t* data,
                             size_t length, size_t max_frame) {
        if (transport.write_h2_data) {
            return transport.write_h2_data(sid, final_flags, data, length,
                                           max_frame);
        }
        const size_t chunk_cap = std::min(max_frame, kAlignedH2DataChunk);
        if (length == 0) {
            return send_frame_io_locked(kFrameData, final_flags, sid, nullptr, 0);
        }
        size_t off = 0;
        while (off < length) {
            const size_t take = std::min(chunk_cap, length - off);
            const uint8_t fl = (off + take == length) ? final_flags : 0;
            if (!send_frame_io_locked(kFrameData, fl, sid, data + off, take)) {
                return false;
            }
            off += take;
        }
        return true;
    }

    // Coalesces connection + stream WINDOW_UPDATE frames into ONE TLS record!
    bool send_window_updates_unlocked(uint32_t conn_inc, uint32_t sid,
                                      uint32_t stream_inc) {
        if (conn_inc == 0 && stream_inc == 0) return true;
        uint8_t buf[26];
        size_t len = 0;
        if (conn_inc > 0) {
            write_window_update_frame(buf + len, 0, conn_inc);
            len += 13;
        }
        if (stream_inc > 0) {
            write_window_update_frame(buf + len, sid, stream_inc);
            len += 13;
        }
        return queue_control(buf, len);
    }

    bool send_window_update_unlocked(uint32_t sid, uint32_t inc) {
        if (inc == 0) return true;
        uint8_t buf[13];
        write_window_update_frame(buf, sid, inc);
        return queue_control(buf, 13);
    }

    void mark_all_closed() {
        std::vector<std::shared_ptr<H2StreamState>> all;
        std::vector<std::function<void()>> callbacks;
        std::vector<std::function<void()>> win_cbs;
        {
            std::lock_guard<std::mutex> lock(mutex);
            if (closed) return;
            closed = true;
            streams.for_each([&](uint32_t, std::shared_ptr<H2StreamState>& st) {
                all.push_back(st);
                if (st->on_close && !st->close_notified) {
                    st->close_notified = true;
                    callbacks.push_back(std::move(st->on_close));
                }
                if (st->on_window_avail) {
                    win_cbs.push_back(std::move(st->on_window_avail));
                }
            });
            streams.clear();
            accept_queue.clear();
            mru_sid = 0;
            mru_st = nullptr;
        }
        control_cv.notify_all();
        if (transport.close_transport) transport.close_transport();
        conn_cv.notify_all();
        for (auto& st : all) {
            st->cv.notify_all();
        }
        for (auto& cb : win_cbs) cb();
        for (auto& cb : callbacks) cb();
    }

    void reader_loop() {
        AlignedRawBuf dec_scratch(65536);
        FrameView frame;
        FrameView cont_frame;
        while (true) {
            if (!read_frame_view(frame)) break;

            if (frame.type == kFrameData) [[likely]] {
                if (frame.stream_id == 0) break;
                const bool end_stream = (frame.flags & kFlagEndStream) != 0;
                const uint32_t raw_data_len = static_cast<uint32_t>(frame.length);

                size_t start = 0;
                size_t end = frame.length;
                if ((frame.flags & kFlagPadded) != 0) [[unlikely]] {
                    if (end < 1) break;
                    uint8_t pad = frame.payload[0];
                    start += 1;
                    if (start + pad > end) break;
                    end -= pad;
                }
                const uint8_t* data_ptr = frame.payload + start;
                const size_t data_len = end - start;
                const uint32_t pad_overhead =
                    raw_data_len - static_cast<uint32_t>(data_len);

                H2Stream::DirectDataSink direct_sink;
                std::shared_ptr<H2StreamState> st;
                uint32_t conn_wu = 0;
                uint32_t stream_wu = 0;
                bool erased = false;
                bool wake_reader = false;
                bool flow_error = false;
                uint32_t goaway_last_sid = 0;
                {
                    std::lock_guard<std::mutex> lock(mutex);
                    st = find_stream_locked(frame.stream_id);
                    if (static_cast<int64_t>(raw_data_len) > conn_recv_window ||
                        (st && static_cast<int64_t>(raw_data_len) > st->recv_window)) {
                        flow_error = true;
                        goaway_last_sid = last_peer_stream_id;
                    } else {
                        conn_recv_window -= static_cast<int64_t>(raw_data_len);
                        if (st) {
                            st->recv_window -= static_cast<int64_t>(raw_data_len);
                            if (st->direct_sink) {
                                // Zero-copy direct uplink fast path: run sink outside lock!
                                direct_sink = st->direct_sink;
                                st->direct_unacked_bytes += static_cast<uint32_t>(data_len);
                                st->consumed_unacked += pad_overhead;
                                conn_recv_unacked += pad_overhead;
                                if (end_stream) {
                                    st->recv_eof = true;
                                    erased = maybe_erase_stream_locked(frame.stream_id, conn_wu);
                                }
                            } else {
                                size_t copied_to_parked = 0;
                                if (data_len > 0 && st->parked_dst != nullptr &&
                                    st->recv_buf.empty()) {
                                    // Parked-Reader Direct Copy: write straight into consumer buffer!
                                    copied_to_parked = std::min(st->parked_cap, data_len);
                                    std::memcpy(st->parked_dst, data_ptr, copied_to_parked);
                                    st->parked_got = copied_to_parked;
                                    st->parked_dst = nullptr;
                                    st->parked_cap = 0;
                                    st->consumed_unacked += static_cast<uint32_t>(copied_to_parked);
                                    conn_recv_unacked += static_cast<uint32_t>(copied_to_parked);
                                }
                                if (data_len > copied_to_parked) {
                                    st->recv_buf.append(data_ptr + copied_to_parked,
                                                        data_len - copied_to_parked);
                                }
                                st->consumed_unacked += pad_overhead;
                                conn_recv_unacked += pad_overhead;
                                if (end_stream) {
                                    st->recv_eof = true;
                                    erased = maybe_erase_stream_locked(frame.stream_id, conn_wu);
                                }
                                claim_stream_wu_locked(*st, stream_wu);
                                wake_reader = true;
                            }
                        } else {
                            conn_recv_unacked += raw_data_len;
                        }
                        claim_conn_wu_locked(conn_wu);
                    }
                }
                if (flow_error) {
                    send_goaway_and_wait(goaway_last_sid, 0x03);  // FLOW_CONTROL_ERROR
                    break;
                }

                if (direct_sink) {
                    int64_t accepted = direct_sink(data_ptr, data_len, end_stream);
                    if (accepted < 0) {
                        // Target error -> refund any unacked bytes, send RST_STREAM CANCEL.
                        bool send_rst = false;
                        {
                            std::lock_guard<std::mutex> lock(mutex);
                            if (!st->reset) {
                                st->reset = true;
                                send_rst = true;
                            }
                            discard_unread_recv_buf_locked(*st, conn_wu);
                            if (maybe_erase_stream_locked(frame.stream_id, conn_wu)) {
                                erased = true;
                            }
                        }
                        if (send_rst) {
                            const uint8_t kCancelCode[4] = {0, 0, 0, 8};
                            (void)queue_control_frame(kFrameRstStream, 0, frame.stream_id, kCancelCode, 4);
                        }
                    } else if (accepted > 0) {
                        std::lock_guard<std::mutex> lock(mutex);
                        const uint32_t credit = std::min<uint32_t>(
                            st->direct_unacked_bytes, static_cast<uint32_t>(accepted));
                        if (credit > 0) {
                            st->direct_unacked_bytes -= credit;
                            st->consumed_unacked += credit;
                            conn_recv_unacked += credit;
                            claim_conn_wu_locked(conn_wu);
                            claim_stream_wu_locked(*st, stream_wu);
                        }
                    }
                }

                if (erased) conn_cv.notify_all();
                if (wake_reader && st) st->cv.notify_all();
                if ((conn_wu > 0 || stream_wu > 0) &&
                    !send_window_updates_unlocked(conn_wu, frame.stream_id, stream_wu)) {
                    break;
                }
                continue;
            }

            if (frame.type == kFrameWindowUpdate) {
                if (frame.length != 4) break;
                uint32_t inc = ((uint32_t(frame.payload[0]) << 24) |
                                (uint32_t(frame.payload[1]) << 16) |
                                (uint32_t(frame.payload[2]) << 8) |
                                uint32_t(frame.payload[3])) &
                               0x7FFFFFFFu;
                if (inc == 0) {
                    if (frame.stream_id == 0) break;
                    continue;
                }
                std::shared_ptr<H2StreamState> wake_st;
                SmallVec<std::function<void()>, 8> win_cbs;
                {
                    std::lock_guard<std::mutex> lock(mutex);
                    if (frame.stream_id == 0) {
                        conn_send_window += static_cast<int64_t>(inc);
                        if (conn_send_window > 0) {
                            streams.for_each([&](uint32_t, std::shared_ptr<H2StreamState>& s) {
                                if (s->on_window_avail && s->send_window > 0) {
                                    win_cbs.push_back(std::move(s->on_window_avail));
                                }
                            });
                        }
                    } else if (auto st = find_stream_locked(frame.stream_id)) {
                        st->send_window += static_cast<int64_t>(inc);
                        wake_st = st;
                        if (st->on_window_avail && st->send_window > 0 && conn_send_window > 0) {
                            win_cbs.push_back(std::move(st->on_window_avail));
                        }
                    }
                }
                conn_cv.notify_all();
                if (wake_st) wake_st->cv.notify_all();
                for (size_t i = 0; i < win_cbs.size(); ++i) win_cbs[i]();
                continue;
            }

            if (frame.type == kFrameHeaders) {
                if (frame.stream_id == 0) break;
                const bool end_stream = (frame.flags & kFlagEndStream) != 0;

                size_t start = 0;
                size_t end = frame.length;
                if ((frame.flags & kFlagPadded) != 0) {
                    if (end < 1) break;
                    uint8_t pad = frame.payload[0];
                    start += 1;
                    if (start + pad > end) break;
                    end -= pad;
                }
                if ((frame.flags & kFlagPriority) != 0) {
                    if (start + 5 > end) break;
                    start += 5;
                }

                const uint8_t* hblock_ptr = frame.payload + start;
                size_t hblock_len = end - start;
                if (hblock_len > kMaxHeaderBlockSize) {
                    uint32_t last_sid = 0;
                    {
                        std::lock_guard<std::mutex> lock(mutex);
                        last_sid = last_peer_stream_id;
                    }
                    send_goaway_and_wait(last_sid, 0x0b);  // ENHANCE_YOUR_CALM
                    break;
                }
                std::vector<uint8_t> hblock_heap;
                if ((frame.flags & kFlagEndHeaders) == 0) {
                    hblock_heap.assign(hblock_ptr, hblock_ptr + hblock_len);
                    uint8_t cur_flags = frame.flags;
                    bool cont_ok = true;
                    bool cont_too_large = false;
                    while ((cur_flags & kFlagEndHeaders) == 0) {
                        if (!read_frame_view(cont_frame) ||
                            cont_frame.type != kFrameContinuation ||
                            cont_frame.stream_id != frame.stream_id) {
                            cont_ok = false;
                            break;
                        }
                        if (hblock_heap.size() + cont_frame.length > kMaxHeaderBlockSize) {
                            cont_ok = false;
                            cont_too_large = true;
                            break;
                        }
                        if (cont_frame.length > 0) {
                            hblock_heap.insert(hblock_heap.end(), cont_frame.payload,
                                               cont_frame.payload + cont_frame.length);
                        }
                        cur_flags = cont_frame.flags;
                    }
                    if (!cont_ok) {
                        if (cont_too_large) {
                            uint32_t last_sid = 0;
                            {
                                std::lock_guard<std::mutex> lock(mutex);
                                last_sid = last_peer_stream_id;
                            }
                            send_goaway_and_wait(last_sid, 0x0b);  // ENHANCE_YOUR_CALM
                        }
                        break;
                    }
                    hblock_ptr = hblock_heap.data();
                    hblock_len = hblock_heap.size();
                }

                HeaderList decoded;
                decoded.reserve(8);
                if (hblock_len > 0) {
                    const unsigned char* src = hblock_ptr;
                    const unsigned char* src_end = src + hblock_len;
                    bool hpack_ok = true;
                    bool header_limit_exceeded = false;
                    size_t decoded_list_bytes = 0;
                    size_t decoded_fields = 0;
                    while (src < src_end) {
                        lsxpack_header_t xhdr;
                        lsxpack_header_prepare_decode(
                            &xhdr, reinterpret_cast<char*>(dec_scratch.data()), 0,
                            dec_scratch.capacity());
                        if (lshpack_dec_decode(&dec, &src, src_end, &xhdr) != 0) {
                            hpack_ok = false;
                            break;
                        }
                        // Enforce RFC 9113 header list size (name + value + 32B) and
                        // field count DURING HPACK decode to defeat single-frame
                        // END_HEADERS HPACK decompression bombs.
                        const size_t entry_bytes =
                            static_cast<size_t>(xhdr.name_len) +
                            static_cast<size_t>(xhdr.val_len) + 32u;
                        if (entry_bytes > kMaxDecodedHeaderListSize - decoded_list_bytes ||
                            ++decoded_fields > kMaxDecodedHeaderFields) {
                            header_limit_exceeded = true;
                            hpack_ok = false;
                            break;
                        }
                        decoded_list_bytes += entry_bytes;
                        std::string hname(lsxpack_header_get_name(&xhdr), xhdr.name_len);
                        std::string hval(lsxpack_header_get_value(&xhdr), xhdr.val_len);
                        // HTTP/2 header names are already lowercase per RFC 9113;
                        // only convert if an uppercase char is actually present.
                        for (char& c : hname) {
                            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
                        }
                        decoded.emplace_back(std::move(hname), std::move(hval));
                    }
                    if (!hpack_ok) {
                        uint32_t last_sid = 0;
                        {
                            std::lock_guard<std::mutex> lock(mutex);
                            last_sid = last_peer_stream_id;
                        }
                        send_goaway_and_wait(last_sid,
                                             header_limit_exceeded ? 0x0b : 0x09);
                        break;
                    }
                }

                std::shared_ptr<H2StreamState> target_st;
                H2Stream::DirectDataSink eof_sink;
                bool notify_conn = false;
                bool refuse_stream = false;
                bool protocol_error = false;
                bool enhance_calm_error = false;
                uint32_t goaway_last_sid = 0;
                uint32_t conn_wu = 0;
                {
                    std::lock_guard<std::mutex> lock(mutex);
                    if (is_server) {
                        auto existing = find_stream_locked(frame.stream_id);
                        if (!existing) {
                            if ((frame.stream_id & 1u) == 0 ||
                                frame.stream_id <= last_peer_stream_id) {
                                protocol_error = true;
                            } else {
                                last_peer_stream_id = frame.stream_id;
                                prune_reset_accept_queue_locked();
                                if (streams.size() >= kMaxConcurrentStreams ||
                                    accept_queue.size() >= kMaxAcceptQueueSize) {
                                    if (++rapid_reset_streak > kMaxRapidResetBurst * 2) {
                                        enhance_calm_error = true;
                                        goaway_last_sid = last_peer_stream_id;
                                    } else {
                                        refuse_stream = true;
                                    }
                                } else {
                                    auto st = std::make_shared<H2StreamState>();
                                    st->id = frame.stream_id;
                                    st->headers = std::move(decoded);
                                    st->headers_ready = true;
                                    st->recv_eof = end_stream;
                                    st->send_window = peer_initial_stream_window;
                                    streams.insert_or_assign(frame.stream_id, st);
                                    mru_sid = frame.stream_id;
                                    mru_st = st.get();
                                    accept_queue.push_back(st);
                                    target_st = st;
                                    notify_conn = true;
                                }
                            }
                        } else {
                            target_st = existing;
                            if (end_stream) {
                                target_st->recv_eof = true;
                                eof_sink = target_st->direct_sink;
                                if (maybe_erase_stream_locked(frame.stream_id, conn_wu)) {
                                    notify_conn = true;
                                }
                            }
                        }
                    } else {
                        auto existing = find_stream_locked(frame.stream_id);
                        if (existing) {
                            target_st = existing;
                            if (!target_st->headers_ready) {
                                for (const auto& [k, v] : decoded) {
                                    if (k == ":status") {
                                        try {
                                            target_st->response_status = std::stoi(v);
                                        } catch (...) {
                                            target_st->response_status = 0;
                                        }
                                    }
                                }
                                target_st->headers = std::move(decoded);
                                target_st->headers_ready = true;
                            }
                            if (end_stream) {
                                target_st->recv_eof = true;
                                eof_sink = target_st->direct_sink;
                                if (maybe_erase_stream_locked(frame.stream_id, conn_wu)) {
                                    notify_conn = true;
                                }
                            }
                        }
                    }
                }
                if (protocol_error) break;
                if (enhance_calm_error) {
                    send_goaway_and_wait(goaway_last_sid, 0x0b);  // ENHANCE_YOUR_CALM
                    break;
                }
                if (refuse_stream) {
                    const uint8_t kRefusedCode[4] = {0x00, 0x00, 0x00, 0x07};
                    if (!queue_control_frame(kFrameRstStream, 0, frame.stream_id, kRefusedCode, 4)) {
                        break;
                    }
                    continue;
                }
                if (eof_sink) {
                    (void)eof_sink(nullptr, 0, /*end_stream=*/true);
                }
                if (notify_conn) conn_cv.notify_all();
                if (target_st) target_st->cv.notify_all();
                if (conn_wu > 0 && !send_window_update_unlocked(0, conn_wu)) {
                    break;
                }
                continue;
            }

            if (frame.type == kFrameSettings) {
                if (frame.stream_id != 0) break;
                if ((frame.flags & kFlagAck) != 0) {
                    if (frame.length != 0) break;
                    continue;
                }
                if ((frame.length % 6) != 0) break;

                bool bad = false;
                std::vector<std::shared_ptr<H2StreamState>> to_wake;
                SmallVec<std::function<void()>, 8> win_cbs;
                {
                    std::lock_guard<std::mutex> lock(mutex);
                    for (size_t off = 0; off < frame.length; off += 6) {
                        uint16_t key = static_cast<uint16_t>(
                            (uint16_t(frame.payload[off]) << 8) | frame.payload[off + 1]);
                        uint32_t val = (uint32_t(frame.payload[off + 2]) << 24) |
                                       (uint32_t(frame.payload[off + 3]) << 16) |
                                       (uint32_t(frame.payload[off + 4]) << 8) |
                                       uint32_t(frame.payload[off + 5]);
                        if (key == 3) {
                            peer_max_concurrent_streams = val;
                        } else if (key == 4) {
                            if (val > 0x7FFFFFFFu) {
                                bad = true;
                                break;
                            }
                            int64_t delta =
                                static_cast<int64_t>(val) - peer_initial_stream_window;
                            peer_initial_stream_window = static_cast<int64_t>(val);
                            streams.for_each([&](uint32_t, std::shared_ptr<H2StreamState>& st) {
                                st->send_window += delta;
                                if (delta > 0) {
                                    to_wake.push_back(st);
                                    if (st->on_window_avail && st->send_window > 0 &&
                                        conn_send_window > 0) {
                                        win_cbs.push_back(std::move(st->on_window_avail));
                                    }
                                }
                            });
                        } else if (key == 5) {
                            if (val < 16384 || val > 16777215) {
                                bad = true;
                                break;
                            }
                            peer_max_frame_size = std::min<size_t>(val, 65536);
                        }
                    }
                }
                if (bad) break;
                bool queued = queue_control_frame(kFrameSettings, kFlagAck, 0, nullptr, 0);
                conn_cv.notify_all();
                for (auto& st : to_wake) st->cv.notify_all();
                for (size_t i = 0; i < win_cbs.size(); ++i) win_cbs[i]();
                if (!queued) break;
                continue;
            }

            if (frame.type == kFramePing) {
                if (frame.stream_id != 0 || frame.length != 8) break;
                if ((frame.flags & kFlagAck) == 0) {
                    if (!queue_control_frame(kFramePing, kFlagAck, 0, frame.payload, 8)) {
                        break;
                    }
                }
                continue;
            }

            if (frame.type == kFrameRstStream) {
                if (frame.stream_id == 0 || frame.length != 4) break;
                std::shared_ptr<H2StreamState> st;
                std::function<void()> close_cb;
                std::function<void()> win_cb;
                uint32_t conn_wu = 0;
                bool rapid_reset_flood = false;
                uint32_t goaway_last_sid = 0;
                {
                    std::lock_guard<std::mutex> lock(mutex);
                    st = find_stream_locked(frame.stream_id);
                    if (st) {
                        const bool unaccepted = is_server && !st->accepted;
                        const bool unanswered = is_server && !st->sent_headers;
                        st->reset = true;
                        if (unaccepted) {
                            HeaderList().swap(st->headers);
                            auto it = std::find(accept_queue.begin(), accept_queue.end(), st);
                            if (it != accept_queue.end()) {
                                accept_queue.erase(it);
                            }
                        }
                        if (unanswered && ++rapid_reset_streak > kMaxRapidResetBurst) {
                            rapid_reset_flood = true;
                            goaway_last_sid = last_peer_stream_id;
                        }
                        if (st->on_close && !st->close_notified) {
                            st->close_notified = true;
                            close_cb = std::move(st->on_close);
                        }
                        if (st->on_window_avail) {
                            win_cb = std::move(st->on_window_avail);
                        }
                        maybe_erase_stream_locked(frame.stream_id, conn_wu);
                    }
                }
                conn_cv.notify_all();
                if (st) st->cv.notify_all();
                if (win_cb) win_cb();
                if (close_cb) close_cb();
                if (conn_wu > 0 && !send_window_update_unlocked(0, conn_wu)) {
                    break;
                }
                if (rapid_reset_flood) {
                    send_goaway_and_wait(goaway_last_sid, 0x0b);  // ENHANCE_YOUR_CALM
                    break;
                }
                continue;
            }

            if (frame.type == kFrameGoaway) {
                break;
            }
            if (frame.type == kFramePriority) {
                if (frame.stream_id == 0 || frame.length != 5) break;
            }
        }

        mark_all_closed();
    }
};

// ============================================================= H2Connection ==

H2Connection::H2Connection(ByteTransport transport, bool is_server)
    : impl_(std::make_shared<Impl>(std::move(transport), is_server)) {}

H2Connection::~H2Connection() {
    shutdown();
    // A close callback can release the last stream on either worker. Its
    // capture keeps Impl alive until the loop exits, including this case.
    for (auto* thread : {&impl_->control_thread, &impl_->reader_thread}) {
        if (thread->is_current_thread()) thread->detach();
        else if (thread->joinable()) thread->join();
    }
}

bool H2Connection::start() {
    lshpack_dec_init(&impl_->dec);
    if (lshpack_enc_init(&impl_->enc) != 0) {
        lshpack_dec_cleanup(&impl_->dec);
        return false;
    }
    lshpack_enc_set_max_capacity(&impl_->enc, 0);
    impl_->hpack_inited = true;

    if (impl_->is_server) {
        uint8_t preface[24];
        if (!impl_->read_exact_wire(preface, 24) ||
            std::memcmp(preface, kH2Preface, 24) != 0) {
            return false;
        }
        const uint8_t settings_payload[12] = {
            0x00, 0x03,
            static_cast<uint8_t>((kMaxConcurrentStreams >> 24) & 0xFF),
            static_cast<uint8_t>((kMaxConcurrentStreams >> 16) & 0xFF),
            static_cast<uint8_t>((kMaxConcurrentStreams >> 8) & 0xFF),
            static_cast<uint8_t>(kMaxConcurrentStreams & 0xFF),
            0x00, 0x04,
            static_cast<uint8_t>((kAdvertiseWindow >> 24) & 0xFF),
            static_cast<uint8_t>((kAdvertiseWindow >> 16) & 0xFF),
            static_cast<uint8_t>((kAdvertiseWindow >> 8) & 0xFF),
            static_cast<uint8_t>(kAdvertiseWindow & 0xFF),
        };
        auto sf = make_frame(kFrameSettings, 0, 0, settings_payload,
                             sizeof(settings_payload));
        uint32_t conn_inc = kAdvertiseWindow - static_cast<uint32_t>(kDefaultH2Window);
        uint8_t wu_frame[13];
        write_window_update_frame(wu_frame, 0, conn_inc);
        std::vector<uint8_t> init_flight = std::move(sf);
        init_flight.insert(init_flight.end(), wu_frame, wu_frame + 13);
        if (!impl_->send_raw(init_flight.data(), init_flight.size())) {
            return false;
        }
    } else {
        const uint8_t settings_payload[12] = {
            0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x04,
            static_cast<uint8_t>((kAdvertiseWindow >> 24) & 0xFF),
            static_cast<uint8_t>((kAdvertiseWindow >> 16) & 0xFF),
            static_cast<uint8_t>((kAdvertiseWindow >> 8) & 0xFF),
            static_cast<uint8_t>(kAdvertiseWindow & 0xFF),
        };
        auto sf = make_frame(kFrameSettings, 0, 0, settings_payload,
                             sizeof(settings_payload));
        uint32_t conn_inc = kAdvertiseWindow - static_cast<uint32_t>(kDefaultH2Window);
        uint8_t wu_frame[13];
        write_window_update_frame(wu_frame, 0, conn_inc);
        std::vector<uint8_t> init_flight(
            reinterpret_cast<const uint8_t*>(kH2Preface),
            reinterpret_cast<const uint8_t*>(kH2Preface) + 24);
        init_flight.insert(init_flight.end(), sf.begin(), sf.end());
        init_flight.insert(init_flight.end(), wu_frame, wu_frame + 13);
        if (!impl_->send_raw(init_flight.data(), init_flight.size())) {
            return false;
        }
    }

    try {
        impl_->control_thread = CompactThread(
            [impl = impl_] { impl->control_loop(); }, 256 * 1024);
        impl_->reader_thread = CompactThread([impl = impl_] { impl->reader_loop(); });
    } catch (const std::system_error&) {
        shutdown();
        return false;
    }
    return true;
}

std::shared_ptr<H2Connection> H2Connection::create_server(ByteTransport transport) {
    auto conn = std::shared_ptr<H2Connection>(
        new H2Connection(std::move(transport), /*is_server=*/true));
    if (!conn->start()) return nullptr;
    return conn;
}

std::shared_ptr<H2Connection> H2Connection::create_client(ByteTransport transport) {
    auto conn = std::shared_ptr<H2Connection>(
        new H2Connection(std::move(transport), /*is_server=*/false));
    if (!conn->start()) return nullptr;
    return conn;
}

bool H2Connection::is_open() const {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return !impl_->closed;
}

size_t H2Connection::active_stream_count() const {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return impl_->streams.size();
}

void H2Connection::shutdown() {
    impl_->mark_all_closed();
}

std::shared_ptr<H2Stream> H2Connection::accept_stream() {
    std::unique_lock<std::mutex> lock(impl_->mutex);
    for (;;) {
        impl_->prune_reset_accept_queue_locked();
        if (!impl_->accept_queue.empty() || impl_->closed) break;
        impl_->conn_cv.wait(lock);
    }
    if (impl_->accept_queue.empty()) return nullptr;
    auto st = std::move(impl_->accept_queue.front());
    impl_->accept_queue.pop_front();
    st->accepted = true;
    return std::make_shared<H2Stream>(shared_from_this(), st->id, std::move(st));
}

std::shared_ptr<H2Stream> H2Connection::open_stream(
    const std::string& method, const std::string& scheme,
    const std::string& authority, const std::string& path,
    const HeaderList& extra_headers, bool end_stream) {
    {
        std::unique_lock<std::mutex> lock(impl_->mutex);
        impl_->conn_cv.wait(lock, [&]() {
            return impl_->closed || impl_->is_server ||
                   (impl_->streams.size() + impl_->pending_client_opens <
                    impl_->peer_max_concurrent_streams);
        });
        if (impl_->closed || impl_->terminating || impl_->is_server) return nullptr;
        impl_->pending_client_opens += 1;
    }

    uint32_t sid = 0;
    std::shared_ptr<H2StreamState> st;
    {
        std::lock_guard<std::mutex> io_lock(impl_->write_io_mutex);
        {
            std::lock_guard<std::mutex> lock(impl_->mutex);
            impl_->pending_client_opens -= 1;
            if (impl_->closed || impl_->terminating || impl_->is_server) {
                impl_->conn_cv.notify_all();
                return nullptr;
            }
            sid = impl_->next_client_stream_id;
            impl_->next_client_stream_id += 2;
            st = std::make_shared<H2StreamState>();
            st->id = sid;
            st->sent_headers = true;
            st->sent_eof = end_stream;
            st->send_window = impl_->peer_initial_stream_window;
            impl_->streams.insert_or_assign(sid, st);
            impl_->mru_sid = sid;
            impl_->mru_st = st.get();
        }

        std::vector<uint8_t> hblock;
        hblock.reserve(512);
        hpack_encode_field(impl_->enc, hblock, ":method", method);
        hpack_encode_field(impl_->enc, hblock, ":path", path);
        hpack_encode_field(impl_->enc, hblock, ":scheme", scheme);
        if (!authority.empty()) {
            hpack_encode_field(impl_->enc, hblock, ":authority", authority);
        }
        for (const auto& [k, v] : extra_headers) {
            std::string lk = ascii_lower(k);
            if (lk.empty() || lk[0] == ':') continue;
            hpack_encode_field(impl_->enc, hblock, lk, v);
        }

        uint8_t flags = kFlagEndHeaders | (end_stream ? kFlagEndStream : 0);
        if (!impl_->send_frame_io_locked(kFrameHeaders, flags, sid,
                                         hblock.data(), hblock.size())) {
            impl_->mark_all_closed();
            return nullptr;
        }
    }
    return std::make_shared<H2Stream>(shared_from_this(), sid, std::move(st));
}

// ================================================================ H2Stream ==

H2Stream::H2Stream(std::shared_ptr<H2Connection> conn, uint32_t stream_id)
    : conn_(std::move(conn)), stream_id_(stream_id) {
    if (conn_) {
        std::lock_guard<std::mutex> lock(conn_->impl_->mutex);
        state_ = conn_->impl_->find_stream_locked(stream_id_);
    }
}

H2Stream::H2Stream(std::shared_ptr<H2Connection> conn, uint32_t stream_id,
                   std::shared_ptr<H2StreamState> state)
    : conn_(std::move(conn)), stream_id_(stream_id), state_(std::move(state)) {}

H2Stream::~H2Stream() {
    if (!conn_ || !state_) return;
    bool still_open = false;
    uint32_t conn_wu = 0;
    {
        std::lock_guard<std::mutex> lock(conn_->impl_->mutex);
        still_open = !state_->is_closed();
        if (!still_open) {
            conn_->impl_->discard_unread_recv_buf_locked(*state_, conn_wu);
        }
    }
    if (still_open) {
        cancel();
    } else if (conn_wu > 0) {
        (void)conn_->impl_->send_window_update_unlocked(0, conn_wu);
    }
}

std::optional<std::string> H2Stream::header(const std::string& lower_name) const {
    if (!conn_ || !state_) return std::nullopt;
    std::lock_guard<std::mutex> lock(conn_->impl_->mutex);
    for (const auto& [k, v] : state_->headers) {
        if (k == lower_name) return v;
    }
    return std::nullopt;
}

bool H2Stream::is_recv_eof() const {
    if (!conn_ || !state_) return true;
    std::lock_guard<std::mutex> lock(conn_->impl_->mutex);
    return state_->recv_eof || state_->reset || conn_->impl_->closed;
}

std::optional<int> H2Stream::wait_response_status() {
    if (!conn_ || !state_) return std::nullopt;
    auto& st = state_;
    std::unique_lock<std::mutex> lock(conn_->impl_->mutex);
    st->cv.wait(lock, [&]() {
        return st->headers_ready || st->reset || conn_->impl_->closed;
    });
    if (!st->headers_ready) return std::nullopt;
    return st->response_status;
}

bool H2Stream::send_response_headers(int status_code, const HeaderList& extra,
                                     bool end_stream) {
    if (!conn_ || !state_) return false;
    bool erased = false;
    uint32_t conn_wu = 0;
    {
        std::lock_guard<std::mutex> io_lock(conn_->impl_->write_io_mutex);
        {
            std::lock_guard<std::mutex> lock(conn_->impl_->mutex);
            if (conn_->impl_->closed || conn_->impl_->terminating || state_->reset ||
                state_->sent_headers) {
                return false;
            }
            state_->sent_headers = true;
            conn_->impl_->rapid_reset_streak = 0;
            if (end_stream) {
                state_->sent_eof = true;
                erased = conn_->impl_->maybe_erase_stream_locked(stream_id_, conn_wu);
            }
        }

        std::vector<uint8_t> hblock;
        hblock.reserve(640);
        char status_buf[16];
        int slen = std::snprintf(status_buf, sizeof(status_buf), "%d", status_code);
        hpack_encode_field(conn_->impl_->enc, hblock, ":status",
                           std::string_view(status_buf, static_cast<size_t>(slen)));
        for (const auto& [k, v] : extra) {
            if (k.empty() || k[0] == ':') continue;
            hpack_encode_field(conn_->impl_->enc, hblock, k, v);
        }

        uint8_t flags = kFlagEndHeaders | (end_stream ? kFlagEndStream : 0);
        if (!conn_->impl_->send_frame_io_locked(kFrameHeaders, flags, stream_id_,
                                                hblock.data(), hblock.size())) {
            return false;
        }
    }
    if (conn_wu > 0) {
        (void)conn_->impl_->send_window_update_unlocked(0, conn_wu);
    }
    if (erased) conn_->impl_->conn_cv.notify_all();
    return true;
}

int64_t H2Stream::read_body_timeout(uint8_t* buffer, size_t capacity,
                                    int timeout_ms, bool& failed) {
    failed = false;
    if (capacity == 0) return 0;
    if (!conn_ || !state_) {
        failed = true;
        return 0;
    }

    auto& st = state_;
    uint32_t stream_wu = 0;
    uint32_t conn_wu = 0;
    size_t taken = 0;
    {
        std::unique_lock<std::mutex> lock(conn_->impl_->mutex);
        if (st->recv_buf.empty() && !st->recv_eof && !st->reset && !conn_->impl_->closed) {
            // Register parked-reader zero-copy destination!
            st->parked_dst = buffer;
            st->parked_cap = capacity;
            st->parked_got = 0;
            auto ready = [&]() {
                return st->parked_got > 0 || !st->recv_buf.empty() || st->recv_eof ||
                       st->reset || conn_->impl_->closed;
            };
            bool ok = true;
            if (timeout_ms >= 0) {
                ok = st->cv.wait_for(lock, std::chrono::milliseconds(timeout_ms), ready);
            } else {
                st->cv.wait(lock, ready);
            }
            st->parked_dst = nullptr;
            st->parked_cap = 0;
            if (st->parked_got > 0) {
                taken = st->parked_got;
                st->parked_got = 0;
                // Window accounting already updated by reader_loop on parked direct copy!
                return static_cast<int64_t>(taken);
            }
            if (!ok) return -1;
        }

        if (!st->recv_buf.empty()) {
            taken = st->recv_buf.pop(buffer, capacity);
            st->consumed_unacked += static_cast<uint32_t>(taken);
            conn_->impl_->conn_recv_unacked += static_cast<uint32_t>(taken);
            conn_->impl_->claim_conn_wu_locked(conn_wu);
            conn_->impl_->claim_stream_wu_locked(*st, stream_wu);
        } else {
            if (st->reset || (!st->recv_eof && conn_->impl_->closed)) {
                failed = true;
            }
            return 0;
        }
    }

    if (conn_wu > 0 || stream_wu > 0) {
        (void)conn_->impl_->send_window_updates_unlocked(conn_wu, stream_id_, stream_wu);
    }
    return static_cast<int64_t>(taken);
}

size_t H2Stream::read_body(uint8_t* buffer, size_t capacity, bool& failed) {
    int64_t r = read_body_timeout(buffer, capacity, -1, failed);
    return r > 0 ? static_cast<size_t>(r) : 0;
}

ReadBodyStatus H2Stream::read_all_body_ex(size_t max_bytes, std::vector<uint8_t>& out) {
    out.clear();
    if (!conn_ || !state_) return ReadBodyStatus::Failed;
    if (auto cl = header("content-length")) {
        uint64_t declared = 0;
        bool valid_cl = !cl->empty();
        for (char c : *cl) {
            if (c < '0' || c > '9') {
                valid_cl = false;
                break;
            }
            uint64_t next = declared * 10 + static_cast<uint64_t>(c - '0');
            if (next < declared) return ReadBodyStatus::TooLarge;
            declared = next;
        }
        if (valid_cl) {
            if (declared > max_bytes) return ReadBodyStatus::TooLarge;
            if (declared > 0) out.reserve(static_cast<size_t>(declared));
        }
    }

    auto& st = state_;
    for (;;) {
        uint32_t conn_wu = 0;
        uint32_t stream_wu = 0;
        bool done = false;
        ReadBodyStatus status = ReadBodyStatus::Ok;
        {
            std::unique_lock<std::mutex> lock(conn_->impl_->mutex);
            st->cv.wait(lock, [&]() {
                return !st->recv_buf.empty() || st->recv_eof || st->reset ||
                       conn_->impl_->closed;
            });
            const size_t avail = st->recv_buf.size();
            if (avail > 0) {
                if (out.size() + avail > max_bytes) {
                    status = ReadBodyStatus::TooLarge;
                    done = true;
                } else {
                    const size_t base = out.size();
                    out.resize(base + avail);
                    (void)st->recv_buf.pop(out.data() + base, avail);
                    st->consumed_unacked += static_cast<uint32_t>(avail);
                    conn_->impl_->conn_recv_unacked += static_cast<uint32_t>(avail);
                    conn_->impl_->claim_conn_wu_locked(conn_wu);
                    conn_->impl_->claim_stream_wu_locked(*st, stream_wu);
                }
            }
            if (!done && st->recv_buf.empty()) {
                if (st->reset || (!st->recv_eof && conn_->impl_->closed)) {
                    status = ReadBodyStatus::Failed;
                    done = true;
                } else if (st->recv_eof) {
                    status = ReadBodyStatus::Ok;
                    done = true;
                }
            }
        }
        if (conn_wu > 0 || stream_wu > 0) {
            (void)conn_->impl_->send_window_updates_unlocked(conn_wu, stream_id_, stream_wu);
        }
        if (done) return status;
    }
}

ReadBodyStatus H2Stream::read_all_body_raw(size_t max_bytes, AlignedRawBuf& out,
                                           size_t& out_len) {
    out_len = 0;
    if (!conn_ || !state_) return ReadBodyStatus::Failed;
    if (auto cl = header("content-length")) {
        uint64_t declared = 0;
        bool valid_cl = !cl->empty();
        for (char c : *cl) {
            if (c < '0' || c > '9') {
                valid_cl = false;
                break;
            }
            uint64_t next = declared * 10 + static_cast<uint64_t>(c - '0');
            if (next < declared) return ReadBodyStatus::TooLarge;
            declared = next;
        }
        if (valid_cl) {
            if (declared > max_bytes) return ReadBodyStatus::TooLarge;
            if (declared > 0) out.ensure_capacity(static_cast<size_t>(declared));
        }
    }

    auto& st = state_;
    for (;;) {
        uint32_t conn_wu = 0;
        uint32_t stream_wu = 0;
        bool done = false;
        ReadBodyStatus status = ReadBodyStatus::Ok;
        {
            std::unique_lock<std::mutex> lock(conn_->impl_->mutex);
            st->cv.wait(lock, [&]() {
                return !st->recv_buf.empty() || st->recv_eof || st->reset ||
                       conn_->impl_->closed;
            });
            const size_t avail = st->recv_buf.size();
            if (avail > 0) {
                if (out_len + avail > max_bytes) {
                    status = ReadBodyStatus::TooLarge;
                    done = true;
                } else {
                    out.ensure_capacity(out_len + avail, out_len);
                    (void)st->recv_buf.pop(out.data() + out_len, avail);
                    out_len += avail;
                    st->consumed_unacked += static_cast<uint32_t>(avail);
                    conn_->impl_->conn_recv_unacked += static_cast<uint32_t>(avail);
                    conn_->impl_->claim_conn_wu_locked(conn_wu);
                    conn_->impl_->claim_stream_wu_locked(*st, stream_wu);
                }
            }
            if (!done && st->recv_buf.empty()) {
                if (st->reset || (!st->recv_eof && conn_->impl_->closed)) {
                    status = ReadBodyStatus::Failed;
                    done = true;
                } else if (st->recv_eof) {
                    status = ReadBodyStatus::Ok;
                    done = true;
                }
            }
        }
        if (conn_wu > 0 || stream_wu > 0) {
            (void)conn_->impl_->send_window_updates_unlocked(conn_wu, stream_id_, stream_wu);
        }
        if (done) return status;
    }
}

std::optional<std::vector<uint8_t>> H2Stream::read_all_body(size_t max_bytes) {
    std::vector<uint8_t> out;
    if (read_all_body_ex(max_bytes, out) != ReadBodyStatus::Ok) {
        return std::nullopt;
    }
    return out;
}

bool H2Stream::send_data_batch(const uint8_t* data, size_t length, uint8_t flags) {
    auto& impl = *conn_->impl_;
    {
        std::unique_lock io_lock(impl.write_io_mutex);
        // Prioritize queued replies even if a bulk sender reacquires the wire
        // before the control thread. Recheck cancellation after any queued RST.
        if (impl.flush_controls_io_locked()) {
            size_t max_frame;
            {
                std::unique_lock lock(impl.mutex);
                if (impl.closed || impl.terminating) return false;
                if (state_->reset) {
                    lock.unlock();
                    io_lock.unlock();
                    refund_send_window(length);
                    return false;
                }
                max_frame = impl.peer_max_frame_size;
            }
            if (impl.send_data_io_locked(stream_id_, flags, data, length, max_frame)) {
                return true;
            }
        }
    }
    impl.mark_all_closed();
    return false;
}

bool H2Stream::write_body(const uint8_t* data, size_t length, bool end_stream) {
    if (!conn_ || !state_) return false;
    auto& st = state_;

    if (length == 0) {
        if (!end_stream) return true;
        bool erased = false;
        uint32_t conn_wu = 0;
        {
            std::lock_guard<std::mutex> lock(conn_->impl_->mutex);
            if (conn_->impl_->closed || st->reset) return false;
            if (st->sent_eof) return true;
            st->sent_eof = true;
            erased = conn_->impl_->maybe_erase_stream_locked(stream_id_, conn_wu);
        }
        bool ok = send_data_batch(nullptr, 0, kFlagEndStream);
        if (conn_wu > 0) {
            (void)conn_->impl_->send_window_update_unlocked(0, conn_wu);
        }
        if (erased) conn_->impl_->conn_cv.notify_all();
        return ok;
    }

    size_t sent = 0;
    while (sent < length) {
        size_t batch = 0;
        bool last_chunk = false;
        bool erased = false;
        uint32_t conn_wu = 0;
        {
            std::unique_lock<std::mutex> lock(conn_->impl_->mutex);
            for (;;) {
                if (conn_->impl_->closed || st->reset || st->sent_eof) {
                    return false;
                }
                if (conn_->impl_->conn_send_window > 0 && st->send_window > 0) {
                    break;
                }
                if (conn_->impl_->conn_send_window <= 0) {
                    conn_->impl_->conn_cv.wait(lock);
                } else {
                    st->cv.wait(lock);
                }
            }
            size_t credit = static_cast<size_t>(
                std::min(conn_->impl_->conn_send_window, st->send_window));
            // Batch up to 4 × 16375B = 65500B into ONE coalesced send syscall!
            constexpr size_t kMaxBatch = kAlignedH2DataChunk * 4;
            batch = std::min({kMaxBatch, credit, length - sent});
            conn_->impl_->conn_send_window -= static_cast<int64_t>(batch);
            st->send_window -= static_cast<int64_t>(batch);
            last_chunk = (sent + batch == length) && end_stream;
            if (last_chunk) {
                st->sent_eof = true;
                erased = conn_->impl_->maybe_erase_stream_locked(stream_id_, conn_wu);
            }
        }

        uint8_t flags = last_chunk ? kFlagEndStream : 0;
        if (!send_data_batch(data + sent, batch, flags)) {
            return false;
        }
        if (conn_wu > 0) {
            (void)conn_->impl_->send_window_update_unlocked(0, conn_wu);
        }
        if (erased) conn_->impl_->conn_cv.notify_all();
        sent += batch;
    }
    return true;
}

bool H2Stream::close_write() {
    return write_body(nullptr, 0, /*end_stream=*/true);
}

void H2Stream::cancel() {
    if (!conn_ || !state_) return;
    bool send_rst = false;
    uint32_t conn_wu = 0;
    std::function<void()> close_cb;
    std::function<void()> win_cb;
    {
        std::lock_guard<std::mutex> lock(conn_->impl_->mutex);
        state_->direct_sink = nullptr;
        if (!state_->reset && !(state_->sent_eof && state_->recv_eof) &&
            !conn_->impl_->closed) {
            state_->reset = true;
            send_rst = true;
        } else if (!state_->is_closed()) {
            state_->reset = true;
        }
        if (state_->on_close && !state_->close_notified) {
            state_->close_notified = true;
            close_cb = std::move(state_->on_close);
        }
        if (state_->on_window_avail) {
            win_cb = std::move(state_->on_window_avail);
        }
        conn_->impl_->discard_unread_recv_buf_locked(*state_, conn_wu);
        conn_->impl_->maybe_erase_stream_locked(stream_id_, conn_wu);
    }
    conn_->impl_->conn_cv.notify_all();
    state_->cv.notify_all();
    if (conn_wu > 0) {
        (void)conn_->impl_->send_window_update_unlocked(0, conn_wu);
    }
    if (send_rst) {
        const uint8_t kCancelCode[4] = {0x00, 0x00, 0x00, 0x08};
        (void)conn_->impl_->queue_control_frame(kFrameRstStream, 0, stream_id_, kCancelCode, 4);
    }
    if (win_cb) win_cb();
    if (close_cb) close_cb();
}

void H2Stream::set_close_callback(std::function<void()> cb) {
    if (!conn_ || !state_) return;
    bool fire_now = false;
    {
        std::lock_guard<std::mutex> lock(conn_->impl_->mutex);
        if (state_->reset || conn_->impl_->closed) {
            if (!state_->close_notified) {
                state_->close_notified = true;
                fire_now = true;
            }
        } else {
            state_->on_close = std::move(cb);
        }
    }
    if (fire_now && cb) cb();
}

bool H2Stream::set_direct_data_sink(DirectDataSink sink, bool& already_eof,
                                    bool& already_reset,
                                    std::vector<uint8_t>& buffered_out) {
    already_eof = false;
    already_reset = false;
    buffered_out.clear();
    if (!conn_ || !state_) {
        already_reset = true;
        return false;
    }
    uint32_t conn_wu = 0;
    uint32_t stream_wu = 0;
    {
        std::lock_guard<std::mutex> lock(conn_->impl_->mutex);
        const size_t avail = state_->recv_buf.size();
        if (avail > 0) {
            buffered_out.resize(avail);
            (void)state_->recv_buf.pop(buffered_out.data(), avail);
            state_->consumed_unacked += static_cast<uint32_t>(avail);
            conn_->impl_->conn_recv_unacked += static_cast<uint32_t>(avail);
            conn_->impl_->claim_conn_wu_locked(conn_wu);
            conn_->impl_->claim_stream_wu_locked(*state_, stream_wu);
        }
        already_eof = state_->recv_eof;
        already_reset = state_->reset || (!state_->recv_eof && conn_->impl_->closed);
        if (!already_reset && !already_eof) {
            state_->direct_sink = std::move(sink);
        }
    }
    if (conn_wu > 0 || stream_wu > 0) {
        (void)conn_->impl_->send_window_updates_unlocked(conn_wu, stream_id_, stream_wu);
    }
    return !already_reset;
}

void H2Stream::clear_direct_data_sink() {
    if (!conn_ || !state_) return;
    uint32_t conn_wu = 0;
    {
        std::lock_guard<std::mutex> lock(conn_->impl_->mutex);
        state_->direct_sink = nullptr;
        if (state_->direct_unacked_bytes > 0) {
            conn_->impl_->conn_recv_unacked += state_->direct_unacked_bytes;
            state_->direct_unacked_bytes = 0;
            conn_->impl_->claim_conn_wu_locked(conn_wu);
        }
    }
    if (conn_wu > 0) {
        (void)conn_->impl_->send_window_update_unlocked(0, conn_wu);
    }
}

void H2Stream::refund_recv_window(uint32_t bytes) {
    if (!conn_ || !state_ || bytes == 0) return;
    uint32_t conn_wu = 0;
    uint32_t stream_wu = 0;
    {
        std::lock_guard<std::mutex> lock(conn_->impl_->mutex);
        if (conn_->impl_->closed) return;
        const uint32_t credit =
            std::min<uint32_t>(state_->direct_unacked_bytes, bytes);
        if (credit > 0) {
            state_->direct_unacked_bytes -= credit;
            state_->consumed_unacked += credit;
            conn_->impl_->conn_recv_unacked += credit;
            conn_->impl_->claim_conn_wu_locked(conn_wu);
            conn_->impl_->claim_stream_wu_locked(*state_, stream_wu);
        }
    }
    if (conn_wu > 0 || stream_wu > 0) {
        (void)conn_->impl_->send_window_updates_unlocked(conn_wu, stream_id_, stream_wu);
    }
}

size_t H2Stream::try_reserve_send_window(size_t want,
                                         std::function<void()> on_window_avail,
                                         size_t min_want) {
    if (!conn_ || !state_) return SIZE_MAX;
    const size_t floor_want = std::max<size_t>(1, min_want);
    std::lock_guard<std::mutex> lock(conn_->impl_->mutex);
    if (conn_->impl_->closed || state_->reset || state_->sent_eof) {
        return SIZE_MAX;
    }
    if (conn_->impl_->conn_send_window <= 0 || state_->send_window <= 0) {
        state_->on_window_avail = std::move(on_window_avail);
        return 0;
    }
    const size_t credit = static_cast<size_t>(
        std::min(conn_->impl_->conn_send_window, state_->send_window));
    if (credit < floor_want) {
        state_->on_window_avail = std::move(on_window_avail);
        return 0;
    }
    const size_t take = std::min(want, credit);
    conn_->impl_->conn_send_window -= static_cast<int64_t>(take);
    state_->send_window -= static_cast<int64_t>(take);
    return take;
}

void H2Stream::refund_send_window(size_t unused) {
    if (!conn_ || !state_ || unused == 0) return;
    SmallVec<std::function<void()>, 8> win_cbs;
    {
        std::lock_guard<std::mutex> lock(conn_->impl_->mutex);
        conn_->impl_->conn_send_window += static_cast<int64_t>(unused);
        state_->send_window += static_cast<int64_t>(unused);
        if (!conn_->impl_->closed && conn_->impl_->conn_send_window > 0) {
            conn_->impl_->streams.for_each(
                [&](uint32_t, std::shared_ptr<H2StreamState>& s) {
                    if (s->on_window_avail && s->send_window > 0) {
                        win_cbs.push_back(std::move(s->on_window_avail));
                    }
                });
        }
    }
    conn_->impl_->conn_cv.notify_all();
    state_->cv.notify_all();
    for (size_t i = 0; i < win_cbs.size(); ++i) win_cbs[i]();
}

bool H2Stream::write_reserved_data(const uint8_t* data, size_t length, bool end_stream) {
    if (!conn_ || !state_) return false;
    bool erased = false;
    uint32_t conn_wu = 0;
    if (end_stream) {
        std::lock_guard<std::mutex> lock(conn_->impl_->mutex);
        if (conn_->impl_->closed || state_->reset) return false;
        state_->sent_eof = true;
        erased = conn_->impl_->maybe_erase_stream_locked(stream_id_, conn_wu);
    }
    const uint8_t flags = end_stream ? kFlagEndStream : 0;
    if (!send_data_batch(data, length, flags)) {
        return false;
    }
    if (conn_wu > 0) {
        (void)conn_->impl_->send_window_update_unlocked(0, conn_wu);
    }
    if (erased) conn_->impl_->conn_cv.notify_all();
    return true;
}

// ========================================================= XHTTP metadata ==

std::string normalize_base_path(const std::string& raw_path) {
    auto qpos = raw_path.find('?');
    std::string p = (qpos == std::string::npos) ? raw_path : raw_path.substr(0, qpos);
    if (p.empty()) return "/";
    if (p.front() != '/') p.insert(p.begin(), '/');
    while (p.size() > 1 && p.back() == '/') {
        p.pop_back();
    }
    return p;
}

ClassifyResult classify_request(const std::string& normalized_base_path,
                                const std::string& allowed_mode,
                                const std::string& method,
                                const std::string& target_path) {
    ClassifyResult res;
    if (target_path.empty()) return res;

    auto qpos = target_path.find('?');
    std::string_view raw_path =
        (qpos == std::string_view::npos)
            ? std::string_view(target_path)
            : std::string_view(target_path.data(), qpos);

    std::string decoded_storage;
    std::string_view path = raw_path;
    if (raw_path.find('%') != std::string_view::npos) {
        auto decoded_opt = percent_decode(raw_path);
        if (!decoded_opt.has_value()) return res;
        decoded_storage = std::move(*decoded_opt);
        path = decoded_storage;
    }

    // Normalize base path in-place via string_view without heap allocation in the common case.
    std::string_view base_sv(normalized_base_path);
    if (auto bq = base_sv.find('?'); bq != std::string_view::npos) {
        base_sv = base_sv.substr(0, bq);
    }
    std::string base_storage;
    if (base_sv.empty()) {
        base_sv = "/";
    } else {
        if (base_sv.front() != '/') {
            base_storage.reserve(base_sv.size() + 1);
            base_storage.push_back('/');
            base_storage.append(base_sv.data(), base_sv.size());
            base_sv = base_storage;
        }
        while (base_sv.size() > 1 && base_sv.back() == '/') {
            base_sv.remove_suffix(1);
        }
    }

    std::string_view suffix;
    if (base_sv == "/") {
        if (path.empty() || path[0] != '/') {
            res.http_error_status = 404;
            return res;
        }
        suffix = path.substr(1);
    } else {
        if (path == base_sv) {
            suffix = {};
        } else if (path.size() > base_sv.size() &&
                   path.compare(0, base_sv.size(), base_sv) == 0 &&
                   path[base_sv.size()] == '/') {
            suffix = path.substr(base_sv.size() + 1);
        } else {
            res.http_error_status = 404;
            return res;
        }
    }

    if (method == "OPTIONS") {
        res.ok = true;
        res.classified.kind = RequestKindTag::Preflight;
        return res;
    }

    while (!suffix.empty() && suffix.back() == '/') {
        suffix.remove_suffix(1);
    }

    auto ieq = [](std::string_view a, std::string_view b) noexcept -> bool {
        if (a.size() != b.size()) return false;
        for (size_t i = 0; i < a.size(); ++i) {
            unsigned char ca = static_cast<unsigned char>(a[i]);
            if (ca >= 'A' && ca <= 'Z') ca = static_cast<unsigned char>(ca + 32);
            if (ca != static_cast<unsigned char>(b[i])) return false;
        }
        return true;
    };

    const bool mode_stream_one = ieq(allowed_mode, "stream-one");
    const bool mode_stream_up = ieq(allowed_mode, "stream-up");
    const bool mode_packet_up = ieq(allowed_mode, "packet-up");

    if (suffix.empty()) {
        if (method != "POST") return res;
        if (mode_packet_up || mode_stream_up) return res;
        res.ok = true;
        res.classified.kind = RequestKindTag::StreamOne;
        return res;
    }

    const size_t first_slash = suffix.find('/');
    if (first_slash == std::string_view::npos) {
        if (mode_stream_one) return res;
        if (method == "GET") {
            res.ok = true;
            res.classified.kind = RequestKindTag::Download;
            res.classified.session_id.assign(suffix.data(), suffix.size());
            return res;
        }
        if (method != "POST" || mode_packet_up) return res;
        res.ok = true;
        res.classified.kind = RequestKindTag::StreamUp;
        res.classified.session_id.assign(suffix.data(), suffix.size());
        return res;
    }

    std::string_view part0 = suffix.substr(0, first_slash);
    std::string_view rest = suffix.substr(first_slash + 1);
    if (part0.empty() || rest.empty() || rest.find('/') != std::string_view::npos) {
        return res;
    }

    if (method != "POST") return res;
    if (mode_stream_one || mode_stream_up) return res;
    uint64_t seq = 0;
    for (char c : rest) {
        if (c < '0' || c > '9') return res;
        uint64_t next = seq * 10 + static_cast<uint64_t>(c - '0');
        if (next < seq) return res;
        seq = next;
    }
    res.ok = true;
    res.classified.kind = RequestKindTag::PacketUp;
    res.classified.session_id.assign(part0.data(), part0.size());
    res.classified.seq = seq;
    return res;
}

std::string generate_session_uuid() {
    thread_local FastThreadRng rng;
    uint64_t w0 = rng.next_u64();
    uint64_t w1 = rng.next_u64();
    uint8_t b[16];
    std::memcpy(b, &w0, 8);
    std::memcpy(b + 8, &w1, 8);
    b[6] = static_cast<uint8_t>((b[6] & 0x0Fu) | 0x40u);
    b[8] = static_cast<uint8_t>((b[8] & 0x3Fu) | 0x80u);
    char out[37];
    std::snprintf(
        out, sizeof(out),
        "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10],
        b[11], b[12], b[13], b[14], b[15]);
    return std::string(out);
}

std::string generate_x_padding() {
    int count = random_range(100, 500);
    return std::string(static_cast<size_t>(count), 'X');
}

HeaderList build_response_headers(RequestKindTag kind, const std::string& method,
                                  const std::string& origin,
                                  const std::string& ac_req_method,
                                  const std::string& ac_req_headers) {
    HeaderList headers;
    headers.reserve(6);
    headers.emplace_back("access-control-allow-origin",
                         origin.empty() ? "*" : origin);
    if (method == "OPTIONS") {
        headers.emplace_back("access-control-allow-methods",
                             ac_req_method.empty() ? "*" : ac_req_method);
        headers.emplace_back("access-control-allow-headers",
                             ac_req_headers.empty() ? "*" : ac_req_headers);
    }
    if (kind == RequestKindTag::Download || kind == RequestKindTag::StreamOne ||
        kind == RequestKindTag::StreamUp) {
        headers.emplace_back("x-accel-buffering", "no");
        headers.emplace_back("cache-control", "no-store");
        if (kind != RequestKindTag::StreamUp) {
            headers.emplace_back("content-type", "text/event-stream");
        }
    }
    headers.emplace_back("x-padding", generate_x_padding());
    return headers;
}

}  // namespace kerlico::vless::xhttp
