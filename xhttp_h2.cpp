#include "xhttp_h2.hpp"

#include "lshpack.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <deque>
#include <map>
#include <mutex>
#include <sys/random.h>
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
constexpr uint32_t kAdvertiseWindow = 16 * 1024 * 1024;  // 16 MiB
constexpr uint32_t kWindowUpdateThreshold = 1024 * 1024; // 1 MiB
constexpr size_t kDefaultMaxFrameSize = 16384;
constexpr size_t kMaxAcceptFrameSize = 1024 * 1024;
constexpr size_t kMaxHeaderBlockSize = 128 * 1024;
constexpr uint32_t kMaxConcurrentStreams = 128;

std::string ascii_lower(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

void write_frame_header(uint8_t* dst, uint8_t type, uint8_t flags,
                        uint32_t stream_id, size_t length) {
    dst[0] = static_cast<uint8_t>((length >> 16) & 0xFF);
    dst[1] = static_cast<uint8_t>((length >> 8) & 0xFF);
    dst[2] = static_cast<uint8_t>(length & 0xFF);
    dst[3] = type;
    dst[4] = flags;
    uint32_t sid = stream_id & 0x7FFFFFFFu;
    dst[5] = static_cast<uint8_t>((sid >> 24) & 0xFF);
    dst[6] = static_cast<uint8_t>((sid >> 16) & 0xFF);
    dst[7] = static_cast<uint8_t>((sid >> 8) & 0xFF);
    dst[8] = static_cast<uint8_t>(sid & 0xFF);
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

struct RecvByteBuffer {
    std::vector<uint8_t> buf;
    size_t head{0};

    bool empty() const noexcept { return head >= buf.size(); }
    size_t size() const noexcept { return buf.size() - head; }

    void append(const uint8_t* src, size_t len) {
        if (len == 0) return;
        if (head >= buf.size()) {
            buf.clear();
            head = 0;
        } else if (head >= 32768 && head >= (buf.size() - head)) {
            size_t rem = buf.size() - head;
            std::memmove(buf.data(), buf.data() + head, rem);
            buf.resize(rem);
            head = 0;
        }
        size_t old = buf.size();
        buf.resize(old + len);
        std::memcpy(buf.data() + old, src, len);
    }

    size_t pop(uint8_t* dst, size_t capacity) {
        size_t avail = size();
        if (avail == 0 || capacity == 0) return 0;
        size_t take = std::min(capacity, avail);
        std::memcpy(dst, buf.data() + head, take);
        head += take;
        if (head >= buf.size()) {
            buf.clear();
            head = 0;
            if (buf.capacity() > 262144) {
                buf.shrink_to_fit();
            }
        } else if (head >= 65536 && head >= (buf.size() - head)) {
            size_t rem = buf.size() - head;
            std::memmove(buf.data(), buf.data() + head, rem);
            buf.resize(rem);
            head = 0;
        }
        return take;
    }
};

struct RawFrame {
    uint8_t type{};
    uint8_t flags{};
    uint32_t stream_id{};
    std::vector<uint8_t> payload;
};

}  // namespace

struct H2StreamState {
    uint32_t id{0};
    HeaderList headers;
    bool headers_ready{false};
    int response_status{0};

    RecvByteBuffer recv_buf;
    bool recv_eof{false};
    bool sent_headers{false};
    bool sent_eof{false};
    bool reset{false};

    int64_t send_window{kDefaultH2Window};
    uint32_t consumed_unacked{0};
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
    int64_t peer_initial_stream_window{kDefaultH2Window};
    size_t peer_max_frame_size{kDefaultMaxFrameSize};
    uint32_t peer_max_concurrent_streams{100};
    uint32_t conn_recv_unacked{0};

    uint32_t next_client_stream_id{1};
    uint32_t last_peer_stream_id{0};
    size_t pending_client_opens{0};

    std::map<uint32_t, std::shared_ptr<H2StreamState>> streams;
    std::deque<std::shared_ptr<H2StreamState>> accept_queue;

    std::vector<uint8_t> raw_in;
    size_t raw_head{0};
    std::vector<uint8_t> chunk_scratch_;
    std::vector<uint8_t> write_frame_scratch_;
    std::thread reader_thread;

    Impl(ByteTransport t, bool srv) : transport(std::move(t)), is_server(srv) {}

    ~Impl() {
        if (hpack_inited) {
            lshpack_enc_cleanup(&enc);
            lshpack_dec_cleanup(&dec);
        }
    }

    // Erases `sid` from `streams` if both ends are closed or reset, refunding
    // any discarded buffered unread bytes on reset streams back to the
    // connection flow-control window. Must be called with `mutex` held.
    bool maybe_erase_stream_locked(uint32_t sid, uint32_t& conn_wu_out) {
        auto it = streams.find(sid);
        if (it == streams.end()) return false;
        auto& st = it->second;
        if (!st->is_closed()) return false;
        if (st->reset && !st->recv_buf.empty()) {
            uint32_t discarded = static_cast<uint32_t>(st->recv_buf.size());
            st->recv_buf.buf.clear();
            st->recv_buf.head = 0;
            conn_recv_unacked += discarded;
            if (!closed && conn_recv_unacked >= kWindowUpdateThreshold) {
                conn_wu_out += conn_recv_unacked;
                conn_recv_unacked = 0;
            }
        }
        streams.erase(it);
        return true;
    }

    bool read_exact_wire(uint8_t* dst, size_t n) {
        size_t done = 0;
        while (done < n) {
            size_t avail = raw_in.size() - raw_head;
            if (avail > 0) {
                size_t take = std::min(avail, n - done);
                std::memcpy(dst + done, raw_in.data() + raw_head, take);
                raw_head += take;
                done += take;
                if (raw_head == raw_in.size()) {
                    raw_in.clear();
                    raw_head = 0;
                } else if (raw_head >= 65536 && raw_head >= (raw_in.size() - raw_head)) {
                    size_t rem = raw_in.size() - raw_head;
                    std::memmove(raw_in.data(), raw_in.data() + raw_head, rem);
                    raw_in.resize(rem);
                    raw_head = 0;
                }
                continue;
            }
            chunk_scratch_.clear();
            if (!transport.read_chunk || !transport.read_chunk(chunk_scratch_) ||
                chunk_scratch_.empty()) {
                return false;
            }
            size_t direct_take = std::min(chunk_scratch_.size(), n - done);
            std::memcpy(dst + done, chunk_scratch_.data(), direct_take);
            done += direct_take;
            if (direct_take < chunk_scratch_.size()) {
                std::swap(raw_in, chunk_scratch_);
                raw_head = direct_take;
            }
        }
        return true;
    }

    bool read_frame_into(RawFrame& f) {
        uint8_t hdr[9];
        if (!read_exact_wire(hdr, 9)) return false;
        uint32_t len =
            (uint32_t(hdr[0]) << 16) | (uint32_t(hdr[1]) << 8) | uint32_t(hdr[2]);
        if (len > kMaxAcceptFrameSize) return false;
        f.type = hdr[3];
        f.flags = hdr[4];
        f.stream_id = ((uint32_t(hdr[5]) << 24) | (uint32_t(hdr[6]) << 16) |
                       (uint32_t(hdr[7]) << 8) | uint32_t(hdr[8])) &
                      0x7FFFFFFFu;
        f.payload.resize(len);
        if (len > 0 && !read_exact_wire(f.payload.data(), len)) {
            return false;
        }
        return true;
    }

    bool send_raw(const uint8_t* data, size_t len) {
        std::lock_guard<std::mutex> io_lock(write_io_mutex);
        return transport.write_all && transport.write_all(data, len);
    }

    bool send_frame_io_locked(uint8_t type, uint8_t flags, uint32_t stream_id,
                              const uint8_t* payload, size_t length) {
        const size_t total = 9 + length;
        if (write_frame_scratch_.size() < total) {
            write_frame_scratch_.resize(total);
        }
        write_frame_header(write_frame_scratch_.data(), type, flags, stream_id, length);
        if (payload != nullptr && length > 0) {
            std::memcpy(write_frame_scratch_.data() + 9, payload, length);
        }
        bool ok = transport.write_all &&
                  transport.write_all(write_frame_scratch_.data(), total);
        if (write_frame_scratch_.capacity() > 262144) {
            write_frame_scratch_.clear();
            write_frame_scratch_.shrink_to_fit();
        }
        return ok;
    }

    bool send_frame(uint8_t type, uint8_t flags, uint32_t stream_id,
                    const uint8_t* payload, size_t length) {
        std::lock_guard<std::mutex> io_lock(write_io_mutex);
        return send_frame_io_locked(type, flags, stream_id, payload, length);
    }

    bool send_window_update_unlocked(uint32_t sid, uint32_t inc) {
        if (inc == 0) return true;
        uint8_t body[4] = {
            static_cast<uint8_t>((inc >> 24) & 0x7F),
            static_cast<uint8_t>((inc >> 16) & 0xFF),
            static_cast<uint8_t>((inc >> 8) & 0xFF),
            static_cast<uint8_t>(inc & 0xFF),
        };
        return send_frame(kFrameWindowUpdate, 0, sid, body, 4);
    }

    void mark_all_closed() {
        std::vector<std::shared_ptr<H2StreamState>> all;
        std::vector<std::function<void()>> callbacks;
        {
            std::lock_guard<std::mutex> lock(mutex);
            if (closed) return;
            closed = true;
            for (auto& [_, st] : streams) {
                all.push_back(st);
                if (st->on_close && !st->close_notified) {
                    st->close_notified = true;
                    callbacks.push_back(std::move(st->on_close));
                }
            }
            streams.clear();
        }
        conn_cv.notify_all();
        for (auto& st : all) {
            st->cv.notify_all();
        }
        for (auto& cb : callbacks) {
            cb();
        }
    }

    void reader_loop() {
        std::vector<char> dec_scratch(65536);
        RawFrame frame;
        RawFrame cont_frame;
        while (true) {
            if (!read_frame_into(frame)) break;

            if (frame.type == kFrameSettings) {
                if (frame.stream_id != 0) break;
                if ((frame.flags & kFlagAck) != 0) {
                    if (!frame.payload.empty()) break;
                    continue;
                }
                if ((frame.payload.size() % 6) != 0) break;

                bool bad = false;
                std::vector<std::shared_ptr<H2StreamState>> to_wake;
                {
                    std::lock_guard<std::mutex> lock(mutex);
                    for (size_t off = 0; off < frame.payload.size(); off += 6) {
                        uint16_t key = static_cast<uint16_t>(
                            (uint16_t(frame.payload[off]) << 8) | frame.payload[off + 1]);
                        uint32_t val = (uint32_t(frame.payload[off + 2]) << 24) |
                                       (uint32_t(frame.payload[off + 3]) << 16) |
                                       (uint32_t(frame.payload[off + 4]) << 8) |
                                       uint32_t(frame.payload[off + 5]);
                        if (key == 3) {  // MAX_CONCURRENT_STREAMS
                            peer_max_concurrent_streams = val;
                        } else if (key == 4) {  // INITIAL_WINDOW_SIZE
                            if (val > 0x7FFFFFFFu) {
                                bad = true;
                                break;
                            }
                            int64_t delta =
                                static_cast<int64_t>(val) - peer_initial_stream_window;
                            peer_initial_stream_window = static_cast<int64_t>(val);
                            for (auto& [_, st] : streams) {
                                st->send_window += delta;
                                if (delta > 0) to_wake.push_back(st);
                            }
                        } else if (key == 5) {  // MAX_FRAME_SIZE
                            if (val < 16384 || val > 16777215) {
                                bad = true;
                                break;
                            }
                            peer_max_frame_size = std::min<size_t>(val, 65536);
                        }
                    }
                }
                if (bad) break;
                if (!send_frame(kFrameSettings, kFlagAck, 0, nullptr, 0)) break;
                conn_cv.notify_all();
                for (auto& st : to_wake) st->cv.notify_all();
            } else if (frame.type == kFramePing) {
                if (frame.stream_id != 0 || frame.payload.size() != 8) break;
                if ((frame.flags & kFlagAck) == 0) {
                    if (!send_frame(kFramePing, kFlagAck, 0,
                                    frame.payload.data(), 8)) {
                        break;
                    }
                }
            } else if (frame.type == kFrameWindowUpdate) {
                if (frame.payload.size() != 4) break;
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
                {
                    std::lock_guard<std::mutex> lock(mutex);
                    if (frame.stream_id == 0) {
                        conn_send_window += static_cast<int64_t>(inc);
                    } else if (auto it = streams.find(frame.stream_id);
                               it != streams.end()) {
                        it->second->send_window += static_cast<int64_t>(inc);
                        wake_st = it->second;
                    }
                }
                conn_cv.notify_all();
                if (wake_st) wake_st->cv.notify_all();
            } else if (frame.type == kFrameRstStream) {
                if (frame.stream_id == 0 || frame.payload.size() != 4) break;
                std::shared_ptr<H2StreamState> st;
                std::function<void()> close_cb;
                uint32_t conn_wu = 0;
                {
                    std::lock_guard<std::mutex> lock(mutex);
                    auto it = streams.find(frame.stream_id);
                    if (it != streams.end()) {
                        st = it->second;
                        st->reset = true;
                        if (st->on_close && !st->close_notified) {
                            st->close_notified = true;
                            close_cb = std::move(st->on_close);
                        }
                        maybe_erase_stream_locked(frame.stream_id, conn_wu);
                    }
                }
                if (conn_wu > 0 && !send_window_update_unlocked(0, conn_wu)) {
                    break;
                }
                conn_cv.notify_all();
                if (st) st->cv.notify_all();
                if (close_cb) close_cb();
            } else if (frame.type == kFrameGoaway) {
                break;
            } else if (frame.type == kFramePriority) {
                if (frame.stream_id == 0 || frame.payload.size() != 5) break;
            } else if (frame.type == kFrameHeaders) {
                if (frame.stream_id == 0) break;
                bool end_stream = (frame.flags & kFlagEndStream) != 0;

                size_t start = 0;
                size_t end = frame.payload.size();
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

                std::vector<uint8_t> hblock(
                    frame.payload.begin() + static_cast<ptrdiff_t>(start),
                    frame.payload.begin() + static_cast<ptrdiff_t>(end));
                uint8_t cur_flags = frame.flags;
                bool cont_ok = true;
                while ((cur_flags & kFlagEndHeaders) == 0) {
                    if (!read_frame_into(cont_frame) ||
                        cont_frame.type != kFrameContinuation ||
                        cont_frame.stream_id != frame.stream_id ||
                        hblock.size() + cont_frame.payload.size() > kMaxHeaderBlockSize) {
                        cont_ok = false;
                        break;
                    }
                    hblock.insert(hblock.end(), cont_frame.payload.begin(),
                                  cont_frame.payload.end());
                    cur_flags = cont_frame.flags;
                }
                if (!cont_ok) break;

                // Always decode HPACK sequentially in arrival order to keep
                // dynamic table synchronized.
                HeaderList decoded;
                if (!hblock.empty()) {
                    const unsigned char* src = hblock.data();
                    const unsigned char* src_end = src + hblock.size();
                    bool hpack_ok = true;
                    while (src < src_end) {
                        lsxpack_header_t xhdr;
                        lsxpack_header_prepare_decode(&xhdr, dec_scratch.data(), 0,
                                                      dec_scratch.size());
                        if (lshpack_dec_decode(&dec, &src, src_end, &xhdr) != 0) {
                            hpack_ok = false;
                            break;
                        }
                        std::string hname(lsxpack_header_get_name(&xhdr), xhdr.name_len);
                        std::string hval(lsxpack_header_get_value(&xhdr), xhdr.val_len);
                        hname = ascii_lower(std::move(hname));
                        decoded.emplace_back(std::move(hname), std::move(hval));
                    }
                    if (!hpack_ok) break;
                }

                std::shared_ptr<H2StreamState> target_st;
                bool notify_conn = false;
                bool refuse_stream = false;
                bool protocol_error = false;
                uint32_t conn_wu = 0;
                {
                    std::lock_guard<std::mutex> lock(mutex);
                    if (is_server) {
                        auto it = streams.find(frame.stream_id);
                        if (it == streams.end()) {
                            if ((frame.stream_id & 1u) == 0 ||
                                frame.stream_id <= last_peer_stream_id) {
                                protocol_error = true;
                            } else {
                                last_peer_stream_id = frame.stream_id;
                                if (streams.size() >= kMaxConcurrentStreams) {
                                    refuse_stream = true;
                                } else {
                                    auto st = std::make_shared<H2StreamState>();
                                    st->id = frame.stream_id;
                                    st->headers = std::move(decoded);
                                    st->headers_ready = true;
                                    st->recv_eof = end_stream;
                                    st->send_window = peer_initial_stream_window;
                                    streams[frame.stream_id] = st;
                                    accept_queue.push_back(st);
                                    target_st = st;
                                    notify_conn = true;
                                }
                            }
                        } else {
                            // Trailing headers on an existing stream.
                            target_st = it->second;
                            if (end_stream) {
                                target_st->recv_eof = true;
                                if (maybe_erase_stream_locked(frame.stream_id, conn_wu)) {
                                    notify_conn = true;
                                }
                            }
                        }
                    } else {
                        auto it = streams.find(frame.stream_id);
                        if (it != streams.end()) {
                            target_st = it->second;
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
                                if (maybe_erase_stream_locked(frame.stream_id, conn_wu)) {
                                    notify_conn = true;
                                }
                            }
                        }
                    }
                }
                if (protocol_error) break;
                if (refuse_stream) {
                    const uint8_t kRefusedCode[4] = {0x00, 0x00, 0x00, 0x07};  // REFUSED_STREAM = 7
                    if (!send_frame(kFrameRstStream, 0, frame.stream_id, kRefusedCode, 4)) {
                        break;
                    }
                    continue;
                }
                if (conn_wu > 0 && !send_window_update_unlocked(0, conn_wu)) {
                    break;
                }
                if (notify_conn) conn_cv.notify_all();
                if (target_st) target_st->cv.notify_all();
            } else if (frame.type == kFrameData) {
                if (frame.stream_id == 0) break;
                bool end_stream = (frame.flags & kFlagEndStream) != 0;
                uint32_t raw_data_len = static_cast<uint32_t>(frame.payload.size());

                size_t start = 0;
                size_t end = frame.payload.size();
                if ((frame.flags & kFlagPadded) != 0) {
                    if (end < 1) break;
                    uint8_t pad = frame.payload[0];
                    start += 1;
                    if (start + pad > end) break;
                    end -= pad;
                }

                std::shared_ptr<H2StreamState> st;
                uint32_t conn_wu = 0;
                bool erased = false;
                {
                    std::lock_guard<std::mutex> lock(mutex);
                    auto it = streams.find(frame.stream_id);
                    if (it != streams.end()) {
                        st = it->second;
                        if (end > start) {
                            st->recv_buf.append(frame.payload.data() + start,
                                                end - start);
                        }
                        // Only refund padding overhead immediately; payload bytes
                        // refund connection & stream flow-control windows when
                        // actually consumed by `read_body()`.
                        uint32_t pad_overhead =
                            raw_data_len - static_cast<uint32_t>(end - start);
                        st->consumed_unacked += pad_overhead;
                        conn_recv_unacked += pad_overhead;
                        if (end_stream) {
                            st->recv_eof = true;
                            erased = maybe_erase_stream_locked(frame.stream_id, conn_wu);
                        }
                    } else {
                        // Data for an already-closed stream is discarded immediately,
                        // so refund its connection-level window right away.
                        conn_recv_unacked += raw_data_len;
                    }
                    if (!closed && conn_recv_unacked >= kWindowUpdateThreshold) {
                        conn_wu += conn_recv_unacked;
                        conn_recv_unacked = 0;
                    }
                }
                if (conn_wu > 0 && !send_window_update_unlocked(0, conn_wu)) {
                    break;
                }
                if (erased) conn_cv.notify_all();
                if (st) st->cv.notify_all();
            }
            // Unknown extension frame types are ignored per RFC 9113 §5.5.
        }

        mark_all_closed();
    }
};

// ============================================================= H2Connection ==

H2Connection::H2Connection(ByteTransport transport, bool is_server)
    : impl_(std::make_unique<Impl>(std::move(transport), is_server)) {}

H2Connection::~H2Connection() {
    shutdown();
    if (impl_->reader_thread.joinable()) {
        if (impl_->reader_thread.get_id() == std::this_thread::get_id()) {
            impl_->reader_thread.detach();
        } else {
            impl_->reader_thread.join();
        }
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
        // Server SETTINGS: MAX_CONCURRENT_STREAMS=250, INITIAL_WINDOW_SIZE=16MiB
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
        uint8_t wu_body[4] = {
            static_cast<uint8_t>((conn_inc >> 24) & 0x7F),
            static_cast<uint8_t>((conn_inc >> 16) & 0xFF),
            static_cast<uint8_t>((conn_inc >> 8) & 0xFF),
            static_cast<uint8_t>(conn_inc & 0xFF),
        };
        auto wf = make_frame(kFrameWindowUpdate, 0, 0, wu_body, 4);
        std::vector<uint8_t> init_flight = std::move(sf);
        init_flight.insert(init_flight.end(), wf.begin(), wf.end());
        if (!impl_->send_raw(init_flight.data(), init_flight.size())) {
            return false;
        }
    } else {
        // Client preface + SETTINGS (ENABLE_PUSH=0, INITIAL_WINDOW_SIZE=16MiB) + WINDOW_UPDATE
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
        uint8_t wu_body[4] = {
            static_cast<uint8_t>((conn_inc >> 24) & 0x7F),
            static_cast<uint8_t>((conn_inc >> 16) & 0xFF),
            static_cast<uint8_t>((conn_inc >> 8) & 0xFF),
            static_cast<uint8_t>(conn_inc & 0xFF),
        };
        auto wf = make_frame(kFrameWindowUpdate, 0, 0, wu_body, 4);
        std::vector<uint8_t> init_flight(
            reinterpret_cast<const uint8_t*>(kH2Preface),
            reinterpret_cast<const uint8_t*>(kH2Preface) + 24);
        init_flight.insert(init_flight.end(), sf.begin(), sf.end());
        init_flight.insert(init_flight.end(), wf.begin(), wf.end());
        if (!impl_->send_raw(init_flight.data(), init_flight.size())) {
            return false;
        }
    }

    impl_->reader_thread = std::thread([this]() { impl_->reader_loop(); });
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
    bool do_close = false;
    {
        std::lock_guard<std::mutex> lock(impl_->mutex);
        if (!impl_->closed) {
            do_close = true;
        }
    }
    if (do_close) {
        impl_->mark_all_closed();
        if (impl_->transport.close_transport) {
            impl_->transport.close_transport();
        }
    }
}

std::shared_ptr<H2Stream> H2Connection::accept_stream() {
    std::unique_lock<std::mutex> lock(impl_->mutex);
    impl_->conn_cv.wait(lock, [&]() {
        return !impl_->accept_queue.empty() || impl_->closed;
    });
    if (impl_->accept_queue.empty()) return nullptr;
    auto st = std::move(impl_->accept_queue.front());
    impl_->accept_queue.pop_front();
    return std::make_shared<H2Stream>(shared_from_this(), st->id, std::move(st));
}

std::shared_ptr<H2Stream> H2Connection::open_stream(
    const std::string& method, const std::string& scheme,
    const std::string& authority, const std::string& path,
    const HeaderList& extra_headers, bool end_stream) {
    // Honor peer's SETTINGS_MAX_CONCURRENT_STREAMS before allocating a stream ID.
    {
        std::unique_lock<std::mutex> lock(impl_->mutex);
        impl_->conn_cv.wait(lock, [&]() {
            return impl_->closed || impl_->is_server ||
                   (impl_->streams.size() + impl_->pending_client_opens <
                    impl_->peer_max_concurrent_streams);
        });
        if (impl_->closed || impl_->is_server) return nullptr;
        impl_->pending_client_opens += 1;
    }

    uint32_t sid = 0;
    std::shared_ptr<H2StreamState> st;
    {
        std::lock_guard<std::mutex> io_lock(impl_->write_io_mutex);
        {
            std::lock_guard<std::mutex> lock(impl_->mutex);
            impl_->pending_client_opens -= 1;
            if (impl_->closed || impl_->is_server) {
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
            impl_->streams[sid] = st;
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
        auto it = conn_->impl_->streams.find(stream_id_);
        if (it != conn_->impl_->streams.end()) {
            state_ = it->second;
        }
    }
}

H2Stream::H2Stream(std::shared_ptr<H2Connection> conn, uint32_t stream_id,
                   std::shared_ptr<H2StreamState> state)
    : conn_(std::move(conn)), stream_id_(stream_id), state_(std::move(state)) {}

H2Stream::~H2Stream() {
    if (!conn_ || !state_) return;
    bool still_open = false;
    {
        std::lock_guard<std::mutex> lock(conn_->impl_->mutex);
        still_open = !state_->is_closed();
    }
    if (still_open) {
        cancel();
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

std::optional<int> H2Stream::wait_response_status() {
    if (!conn_ || !state_) return std::nullopt;
    auto& st = state_;
    std::unique_lock<std::mutex> lock(conn_->impl_->mutex);
    st->cv.wait(lock, [&]() {
        return st->headers_ready || st->reset || conn_->impl_->closed;
    });
    // If the peer already delivered response headers (e.g. HTTP 413 + END_STREAM)
    // before sending RST_STREAM to abort an oversized request body, still return
    // the received status code!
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
            if (conn_->impl_->closed || state_->reset || state_->sent_headers) {
                return false;
            }
            state_->sent_headers = true;
            if (end_stream) {
                state_->sent_eof = true;
                erased = conn_->impl_->maybe_erase_stream_locked(stream_id_, conn_wu);
            }
        }

        std::vector<uint8_t> hblock;
        hblock.reserve(512);
        std::string status_str = std::to_string(status_code);
        hpack_encode_field(conn_->impl_->enc, hblock, ":status", status_str);
        for (const auto& [k, v] : extra) {
            std::string lk = ascii_lower(k);
            if (lk.empty() || lk[0] == ':') continue;
            hpack_encode_field(conn_->impl_->enc, hblock, lk, v);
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
        auto ready = [&]() {
            return !st->recv_buf.empty() || st->recv_eof || st->reset ||
                   conn_->impl_->closed;
        };
        if (timeout_ms >= 0) {
            if (!st->cv.wait_for(lock, std::chrono::milliseconds(timeout_ms), ready)) {
                return -1;
            }
        } else {
            st->cv.wait(lock, ready);
        }

        if (!st->recv_buf.empty()) {
            taken = st->recv_buf.pop(buffer, capacity);
            st->consumed_unacked += static_cast<uint32_t>(taken);
            conn_->impl_->conn_recv_unacked += static_cast<uint32_t>(taken);
            if (!conn_->impl_->closed &&
                conn_->impl_->conn_recv_unacked >= kWindowUpdateThreshold) {
                conn_wu = conn_->impl_->conn_recv_unacked;
                conn_->impl_->conn_recv_unacked = 0;
            }
            if (!st->recv_eof && !st->reset && !conn_->impl_->closed &&
                st->consumed_unacked >= kWindowUpdateThreshold) {
                stream_wu = st->consumed_unacked;
                st->consumed_unacked = 0;
            }
        } else {
            if (st->reset || (!st->recv_eof && conn_->impl_->closed)) {
                failed = true;
            }
            return 0;
        }
    }

    if (conn_wu > 0) {
        (void)conn_->impl_->send_window_update_unlocked(0, conn_wu);
    }
    if (stream_wu > 0) {
        (void)conn_->impl_->send_window_update_unlocked(stream_id_, stream_wu);
    }
    return static_cast<int64_t>(taken);
}

size_t H2Stream::read_body(uint8_t* buffer, size_t capacity, bool& failed) {
    int64_t r = read_body_timeout(buffer, capacity, -1, failed);
    return r > 0 ? static_cast<size_t>(r) : 0;
}

ReadBodyStatus H2Stream::read_all_body_ex(size_t max_bytes, std::vector<uint8_t>& out) {
    out.clear();
    if (auto cl = header("content-length")) {
        uint64_t declared = 0;
        bool valid_cl = !cl->empty();
        for (char c : *cl) {
            if (c < '0' || c > '9') {
                valid_cl = false;
                break;
            }
            uint64_t next = declared * 10 + static_cast<uint64_t>(c - '0');
            if (next < declared) {
                return ReadBodyStatus::TooLarge;
            }
            declared = next;
        }
        if (valid_cl && declared > max_bytes) {
            return ReadBodyStatus::TooLarge;
        }
    }
    uint8_t scratch[16384];
    for (;;) {
        bool failed = false;
        size_t n = read_body(scratch, sizeof(scratch), failed);
        if (failed) return ReadBodyStatus::Failed;
        if (n == 0) return ReadBodyStatus::Ok;
        if (out.size() + n > max_bytes) return ReadBodyStatus::TooLarge;
        out.insert(out.end(), scratch, scratch + n);
    }
}

std::optional<std::vector<uint8_t>> H2Stream::read_all_body(size_t max_bytes) {
    std::vector<uint8_t> out;
    if (read_all_body_ex(max_bytes, out) != ReadBodyStatus::Ok) {
        return std::nullopt;
    }
    return out;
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
        bool ok = conn_->impl_->send_frame(kFrameData, kFlagEndStream, stream_id_,
                                           nullptr, 0);
        if (conn_wu > 0) {
            (void)conn_->impl_->send_window_update_unlocked(0, conn_wu);
        }
        if (erased) conn_->impl_->conn_cv.notify_all();
        return ok;
    }

    size_t sent = 0;
    while (sent < length) {
        size_t chunk = 0;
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
                // Wait on the exact condition variable whose window is blocked
                // (eliminating 50ms polling stalls on connection WINDOW_UPDATE(0)).
                if (conn_->impl_->conn_send_window <= 0) {
                    conn_->impl_->conn_cv.wait(lock);
                } else {
                    st->cv.wait(lock);
                }
            }
            size_t credit = static_cast<size_t>(
                std::min(conn_->impl_->conn_send_window, st->send_window));
            chunk = std::min({conn_->impl_->peer_max_frame_size, credit, length - sent});
            conn_->impl_->conn_send_window -= static_cast<int64_t>(chunk);
            st->send_window -= static_cast<int64_t>(chunk);
            last_chunk = (sent + chunk == length) && end_stream;
            if (last_chunk) {
                st->sent_eof = true;
                erased = conn_->impl_->maybe_erase_stream_locked(stream_id_, conn_wu);
            }
        }

        uint8_t flags = last_chunk ? kFlagEndStream : 0;
        if (!conn_->impl_->send_frame(kFrameData, flags, stream_id_,
                                      data + sent, chunk)) {
            conn_->impl_->mark_all_closed();
            return false;
        }
        if (conn_wu > 0) {
            (void)conn_->impl_->send_window_update_unlocked(0, conn_wu);
        }
        if (erased) conn_->impl_->conn_cv.notify_all();
        sent += chunk;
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
    {
        std::lock_guard<std::mutex> lock(conn_->impl_->mutex);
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
        conn_->impl_->maybe_erase_stream_locked(stream_id_, conn_wu);
    }
    conn_->impl_->conn_cv.notify_all();
    state_->cv.notify_all();
    if (conn_wu > 0) {
        (void)conn_->impl_->send_window_update_unlocked(0, conn_wu);
    }
    if (send_rst) {
        const uint8_t kCancelCode[4] = {0x00, 0x00, 0x00, 0x08};  // CANCEL = 8
        (void)conn_->impl_->send_frame(kFrameRstStream, 0, stream_id_, kCancelCode, 4);
    }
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
        (qpos == std::string::npos)
            ? std::string_view(target_path)
            : std::string_view(target_path.data(), qpos);
    auto decoded_opt = percent_decode(raw_path);
    if (!decoded_opt.has_value()) return res;
    const std::string& path = *decoded_opt;

    std::string base = normalize_base_path(normalized_base_path);
    std::string suffix;
    if (base == "/") {
        if (path.empty() || path[0] != '/') {
            res.http_error_status = 404;
            return res;
        }
        suffix = path.substr(1);
    } else {
        if (path == base) {
            suffix.clear();
        } else if (path.size() > base.size() &&
                   path.compare(0, base.size(), base) == 0 &&
                   path[base.size()] == '/') {
            suffix = path.substr(base.size() + 1);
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
        suffix.pop_back();
    }

    std::vector<std::string> parts;
    if (!suffix.empty()) {
        size_t start = 0;
        while (start <= suffix.size()) {
            size_t slash = suffix.find('/', start);
            if (slash == std::string::npos) {
                parts.push_back(suffix.substr(start));
                break;
            }
            parts.push_back(suffix.substr(start, slash - start));
            start = slash + 1;
        }
    }

    std::string mode = ascii_lower(allowed_mode);
    if (mode.empty()) mode = "auto";

    if (parts.empty() || parts[0].empty()) {
        // stream-one: POST <base_path>[/]
        if (method != "POST") return res;
        if (mode == "packet-up" || mode == "stream-up") return res;
        res.ok = true;
        res.classified.kind = RequestKindTag::StreamOne;
        return res;
    }

    if (parts.size() == 1) {
        if (mode == "stream-one") return res;
        if (method == "GET") {
            res.ok = true;
            res.classified.kind = RequestKindTag::Download;
            res.classified.session_id = std::move(parts[0]);
            return res;
        }
        if (method != "POST" || mode == "packet-up") return res;
        res.ok = true;
        res.classified.kind = RequestKindTag::StreamUp;
        res.classified.session_id = std::move(parts[0]);
        return res;
    }

    if (parts.size() == 2 && !parts[0].empty() && !parts[1].empty()) {
        if (method != "POST") return res;
        if (mode == "stream-one" || mode == "stream-up") return res;
        uint64_t seq = 0;
        for (char c : parts[1]) {
            if (c < '0' || c > '9') return res;
            uint64_t next = seq * 10 + static_cast<uint64_t>(c - '0');
            if (next < seq) return res;
            seq = next;
        }
        res.ok = true;
        res.classified.kind = RequestKindTag::PacketUp;
        res.classified.session_id = std::move(parts[0]);
        res.classified.seq = seq;
        return res;
    }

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
