#include "xhttp_h2.hpp"

#include "lshpack.h"

#include <algorithm>
#include <cctype>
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
constexpr uint32_t kMaxConcurrentStreams = 250;

std::string ascii_lower(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

std::vector<uint8_t> make_frame(uint8_t type, uint8_t flags, uint32_t stream_id,
                                const uint8_t* payload, size_t length) {
    std::vector<uint8_t> out(9 + length);
    out[0] = static_cast<uint8_t>((length >> 16) & 0xFF);
    out[1] = static_cast<uint8_t>((length >> 8) & 0xFF);
    out[2] = static_cast<uint8_t>(length & 0xFF);
    out[3] = type;
    out[4] = flags;
    uint32_t sid = stream_id & 0x7FFFFFFFu;
    out[5] = static_cast<uint8_t>((sid >> 24) & 0xFF);
    out[6] = static_cast<uint8_t>((sid >> 16) & 0xFF);
    out[7] = static_cast<uint8_t>((sid >> 8) & 0xFF);
    out[8] = static_cast<uint8_t>(sid & 0xFF);
    if (payload != nullptr && length > 0) {
        std::memcpy(out.data() + 9, payload, length);
    }
    return out;
}

void hpack_encode_field(lshpack_enc& enc, std::vector<uint8_t>& out,
                        std::string_view name, std::string_view value) {
    std::string scratch;
    scratch.reserve(name.size() + value.size());
    scratch.append(name);
    scratch.append(value);
    lsxpack_header_t xhdr;
    lsxpack_header_set_offset2(&xhdr, scratch.data(), 0, name.size(), name.size(),
                               value.size());
    std::vector<uint8_t> tmp(name.size() + value.size() + 64);
    unsigned char* end =
        lshpack_enc_encode(&enc, tmp.data(), tmp.data() + tmp.size(), &xhdr);
    if (end > tmp.data()) {
        out.insert(out.end(), tmp.data(), end);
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

int random_range(int min_val, int max_val) {
    if (max_val <= min_val) return min_val;
    uint32_t v = 0;
    (void)::getentropy(&v, sizeof(v));
    return min_val + static_cast<int>(v % static_cast<uint32_t>(max_val - min_val + 1));
}

struct StreamState {
    uint32_t id{0};
    HeaderList headers;
    bool headers_ready{false};
    int response_status{0};

    std::deque<uint8_t> recv_buf;
    bool recv_eof{false};
    bool sent_headers{false};
    bool sent_eof{false};
    bool reset{false};

    int64_t send_window{kDefaultH2Window};
    uint32_t consumed_unacked{0};
    std::condition_variable cv;
};

struct RawFrame {
    uint8_t type{};
    uint8_t flags{};
    uint32_t stream_id{};
    std::vector<uint8_t> payload;
};

}  // namespace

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
    uint32_t conn_recv_unacked{0};

    uint32_t next_client_stream_id{1};
    uint32_t last_peer_stream_id{0};

    std::map<uint32_t, std::shared_ptr<StreamState>> streams;
    std::deque<uint32_t> accept_queue;

    std::vector<uint8_t> raw_in;
    size_t raw_head{0};
    std::thread reader_thread;

    Impl(ByteTransport t, bool srv) : transport(std::move(t)), is_server(srv) {}

    ~Impl() {
        if (hpack_inited) {
            lshpack_enc_cleanup(&enc);
            lshpack_dec_cleanup(&dec);
        }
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
                } else if (raw_head >= 65536) {
                    raw_in.erase(raw_in.begin(),
                                 raw_in.begin() + static_cast<ptrdiff_t>(raw_head));
                    raw_head = 0;
                }
                continue;
            }
            std::vector<uint8_t> chunk;
            if (!transport.read_chunk || !transport.read_chunk(chunk) || chunk.empty()) {
                return false;
            }
            raw_in.insert(raw_in.end(), chunk.begin(), chunk.end());
        }
        return true;
    }

    std::optional<RawFrame> read_frame() {
        uint8_t hdr[9];
        if (!read_exact_wire(hdr, 9)) return std::nullopt;
        uint32_t len =
            (uint32_t(hdr[0]) << 16) | (uint32_t(hdr[1]) << 8) | uint32_t(hdr[2]);
        if (len > kMaxAcceptFrameSize) return std::nullopt;
        RawFrame f;
        f.type = hdr[3];
        f.flags = hdr[4];
        f.stream_id = ((uint32_t(hdr[5]) << 24) | (uint32_t(hdr[6]) << 16) |
                       (uint32_t(hdr[7]) << 8) | uint32_t(hdr[8])) &
                      0x7FFFFFFFu;
        if (len > 0) {
            f.payload.resize(len);
            if (!read_exact_wire(f.payload.data(), len)) return std::nullopt;
        }
        return f;
    }

    bool send_raw(const uint8_t* data, size_t len) {
        std::lock_guard<std::mutex> io_lock(write_io_mutex);
        return transport.write_all && transport.write_all(data, len);
    }

    bool send_window_update_unlocked(uint32_t sid, uint32_t inc) {
        if (inc == 0) return true;
        uint8_t body[4] = {
            static_cast<uint8_t>((inc >> 24) & 0x7F),
            static_cast<uint8_t>((inc >> 16) & 0xFF),
            static_cast<uint8_t>((inc >> 8) & 0xFF),
            static_cast<uint8_t>(inc & 0xFF),
        };
        auto frame = make_frame(kFrameWindowUpdate, 0, sid, body, 4);
        return send_raw(frame.data(), frame.size());
    }

    void mark_all_closed() {
        std::vector<std::shared_ptr<StreamState>> all;
        {
            std::lock_guard<std::mutex> lock(mutex);
            if (closed) return;
            closed = true;
            for (auto& [_, st] : streams) {
                all.push_back(st);
            }
        }
        conn_cv.notify_all();
        for (auto& st : all) {
            st->cv.notify_all();
        }
    }

    void reader_loop() {
        std::vector<char> dec_scratch(65536);
        while (true) {
            auto f_opt = read_frame();
            if (!f_opt.has_value()) break;
            RawFrame frame = std::move(*f_opt);

            if (frame.type == kFrameSettings) {
                if (frame.stream_id != 0) break;
                if ((frame.flags & kFlagAck) != 0) {
                    if (!frame.payload.empty()) break;
                    continue;
                }
                if ((frame.payload.size() % 6) != 0) break;

                bool bad = false;
                std::vector<std::shared_ptr<StreamState>> to_wake;
                {
                    std::lock_guard<std::mutex> lock(mutex);
                    for (size_t off = 0; off < frame.payload.size(); off += 6) {
                        uint16_t key = static_cast<uint16_t>(
                            (uint16_t(frame.payload[off]) << 8) | frame.payload[off + 1]);
                        uint32_t val = (uint32_t(frame.payload[off + 2]) << 24) |
                                       (uint32_t(frame.payload[off + 3]) << 16) |
                                       (uint32_t(frame.payload[off + 4]) << 8) |
                                       uint32_t(frame.payload[off + 5]);
                        if (key == 4) {  // INITIAL_WINDOW_SIZE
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
                auto ack = make_frame(kFrameSettings, kFlagAck, 0, nullptr, 0);
                if (!send_raw(ack.data(), ack.size())) break;
                conn_cv.notify_all();
                for (auto& st : to_wake) st->cv.notify_all();
            } else if (frame.type == kFramePing) {
                if (frame.stream_id != 0 || frame.payload.size() != 8) break;
                if ((frame.flags & kFlagAck) == 0) {
                    auto pong = make_frame(kFramePing, kFlagAck, 0,
                                           frame.payload.data(), 8);
                    if (!send_raw(pong.data(), pong.size())) break;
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
                std::shared_ptr<StreamState> wake_st;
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
                std::shared_ptr<StreamState> st;
                {
                    std::lock_guard<std::mutex> lock(mutex);
                    auto it = streams.find(frame.stream_id);
                    if (it != streams.end()) {
                        st = it->second;
                        st->reset = true;
                    }
                }
                conn_cv.notify_all();
                if (st) st->cv.notify_all();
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
                    auto next = read_frame();
                    if (!next.has_value() || next->type != kFrameContinuation ||
                        next->stream_id != frame.stream_id ||
                        hblock.size() + next->payload.size() > kMaxHeaderBlockSize) {
                        cont_ok = false;
                        break;
                    }
                    hblock.insert(hblock.end(), next->payload.begin(),
                                  next->payload.end());
                    cur_flags = next->flags;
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

                std::shared_ptr<StreamState> target_st;
                bool notify_accept = false;
                {
                    std::lock_guard<std::mutex> lock(mutex);
                    if (is_server) {
                        auto it = streams.find(frame.stream_id);
                        if (it == streams.end()) {
                            if ((frame.stream_id & 1u) == 0 ||
                                frame.stream_id <= last_peer_stream_id) {
                                break;
                            }
                            last_peer_stream_id = frame.stream_id;
                            auto st = std::make_shared<StreamState>();
                            st->id = frame.stream_id;
                            st->headers = std::move(decoded);
                            st->headers_ready = true;
                            st->recv_eof = end_stream;
                            st->send_window = peer_initial_stream_window;
                            streams[frame.stream_id] = st;
                            accept_queue.push_back(frame.stream_id);
                            target_st = st;
                            notify_accept = true;
                        } else {
                            // Trailing headers on an existing stream.
                            target_st = it->second;
                            if (end_stream) target_st->recv_eof = true;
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
                            if (end_stream) target_st->recv_eof = true;
                        }
                    }
                }
                if (notify_accept) conn_cv.notify_all();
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

                std::shared_ptr<StreamState> st;
                uint32_t conn_wu = 0;
                {
                    std::lock_guard<std::mutex> lock(mutex);
                    conn_recv_unacked += raw_data_len;
                    if (conn_recv_unacked >= kWindowUpdateThreshold) {
                        conn_wu = conn_recv_unacked;
                        conn_recv_unacked = 0;
                    }
                    auto it = streams.find(frame.stream_id);
                    if (it != streams.end()) {
                        st = it->second;
                        if (end > start) {
                            st->recv_buf.insert(
                                st->recv_buf.end(),
                                frame.payload.begin() + static_cast<ptrdiff_t>(start),
                                frame.payload.begin() + static_cast<ptrdiff_t>(end));
                        }
                        uint32_t pad_overhead =
                            raw_data_len - static_cast<uint32_t>(end - start);
                        st->consumed_unacked += pad_overhead;
                        if (end_stream) st->recv_eof = true;
                    }
                }
                if (conn_wu > 0 && !send_window_update_unlocked(0, conn_wu)) {
                    break;
                }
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
    uint32_t sid = impl_->accept_queue.front();
    impl_->accept_queue.pop_front();
    return std::make_shared<H2Stream>(shared_from_this(), sid);
}

std::shared_ptr<H2Stream> H2Connection::open_stream(
    const std::string& method, const std::string& scheme,
    const std::string& authority, const std::string& path,
    const HeaderList& extra_headers, bool end_stream) {
    uint32_t sid = 0;
    std::shared_ptr<StreamState> st;
    {
        std::lock_guard<std::mutex> io_lock(impl_->write_io_mutex);
        {
            std::lock_guard<std::mutex> lock(impl_->mutex);
            if (impl_->closed || impl_->is_server) return nullptr;
            sid = impl_->next_client_stream_id;
            impl_->next_client_stream_id += 2;
            st = std::make_shared<StreamState>();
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
        auto frame = make_frame(kFrameHeaders, flags, sid, hblock.data(), hblock.size());
        if (!impl_->transport.write_all ||
            !impl_->transport.write_all(frame.data(), frame.size())) {
            impl_->mark_all_closed();
            return nullptr;
        }
    }
    return std::make_shared<H2Stream>(shared_from_this(), sid);
}

// ================================================================ H2Stream ==

H2Stream::H2Stream(std::shared_ptr<H2Connection> conn, uint32_t stream_id)
    : conn_(std::move(conn)), stream_id_(stream_id) {}

H2Stream::~H2Stream() = default;

std::optional<std::string> H2Stream::header(const std::string& lower_name) const {
    std::lock_guard<std::mutex> lock(conn_->impl_->mutex);
    auto it = conn_->impl_->streams.find(stream_id_);
    if (it == conn_->impl_->streams.end()) return std::nullopt;
    for (const auto& [k, v] : it->second->headers) {
        if (k == lower_name) return v;
    }
    return std::nullopt;
}

std::optional<int> H2Stream::wait_response_status() {
    std::shared_ptr<StreamState> st;
    {
        std::lock_guard<std::mutex> lock(conn_->impl_->mutex);
        auto it = conn_->impl_->streams.find(stream_id_);
        if (it == conn_->impl_->streams.end()) return std::nullopt;
        st = it->second;
    }
    std::unique_lock<std::mutex> lock(conn_->impl_->mutex);
    st->cv.wait(lock, [&]() {
        return st->headers_ready || st->reset || conn_->impl_->closed;
    });
    if (!st->headers_ready || st->reset) return std::nullopt;
    return st->response_status;
}

bool H2Stream::send_response_headers(int status_code, const HeaderList& extra,
                                     bool end_stream) {
    std::lock_guard<std::mutex> io_lock(conn_->impl_->write_io_mutex);
    {
        std::lock_guard<std::mutex> lock(conn_->impl_->mutex);
        if (conn_->impl_->closed) return false;
        auto it = conn_->impl_->streams.find(stream_id_);
        if (it == conn_->impl_->streams.end() || it->second->reset ||
            it->second->sent_headers) {
            return false;
        }
        it->second->sent_headers = true;
        if (end_stream) it->second->sent_eof = true;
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
    auto frame =
        make_frame(kFrameHeaders, flags, stream_id_, hblock.data(), hblock.size());
    return conn_->impl_->transport.write_all &&
           conn_->impl_->transport.write_all(frame.data(), frame.size());
}

size_t H2Stream::read_body(uint8_t* buffer, size_t capacity, bool& failed) {
    failed = false;
    if (capacity == 0) return 0;

    std::shared_ptr<StreamState> st;
    {
        std::lock_guard<std::mutex> lock(conn_->impl_->mutex);
        auto it = conn_->impl_->streams.find(stream_id_);
        if (it == conn_->impl_->streams.end()) {
            failed = true;
            return 0;
        }
        st = it->second;
    }

    uint32_t stream_wu = 0;
    size_t taken = 0;
    {
        std::unique_lock<std::mutex> lock(conn_->impl_->mutex);
        st->cv.wait(lock, [&]() {
            return !st->recv_buf.empty() || st->recv_eof || st->reset ||
                   conn_->impl_->closed;
        });

        if (!st->recv_buf.empty()) {
            taken = std::min(capacity, st->recv_buf.size());
            for (size_t i = 0; i < taken; ++i) {
                buffer[i] = st->recv_buf[i];
            }
            st->recv_buf.erase(st->recv_buf.begin(),
                               st->recv_buf.begin() + static_cast<ptrdiff_t>(taken));
            st->consumed_unacked += static_cast<uint32_t>(taken);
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

    if (stream_wu > 0) {
        (void)conn_->impl_->send_window_update_unlocked(stream_id_, stream_wu);
    }
    return taken;
}

std::optional<std::vector<uint8_t>> H2Stream::read_all_body(size_t max_bytes) {
    std::vector<uint8_t> out;
    uint8_t scratch[16384];
    for (;;) {
        bool failed = false;
        size_t n = read_body(scratch, sizeof(scratch), failed);
        if (failed) return std::nullopt;
        if (n == 0) return out;
        if (out.size() + n > max_bytes) return std::nullopt;
        out.insert(out.end(), scratch, scratch + n);
    }
}

bool H2Stream::write_body(const uint8_t* data, size_t length, bool end_stream) {
    std::shared_ptr<StreamState> st;
    {
        std::lock_guard<std::mutex> lock(conn_->impl_->mutex);
        auto it = conn_->impl_->streams.find(stream_id_);
        if (it == conn_->impl_->streams.end()) return false;
        st = it->second;
    }

    if (length == 0) {
        if (!end_stream) return true;
        {
            std::lock_guard<std::mutex> lock(conn_->impl_->mutex);
            if (conn_->impl_->closed || st->reset) return false;
            if (st->sent_eof) return true;
            st->sent_eof = true;
        }
        auto frame = make_frame(kFrameData, kFlagEndStream, stream_id_, nullptr, 0);
        return conn_->impl_->send_raw(frame.data(), frame.size());
    }

    size_t sent = 0;
    while (sent < length) {
        size_t chunk = 0;
        bool last_chunk = false;
        {
            std::unique_lock<std::mutex> lock(conn_->impl_->mutex);
            for (;;) {
                if (conn_->impl_->closed || st->reset || st->sent_eof) {
                    return false;
                }
                if (conn_->impl_->conn_send_window > 0 && st->send_window > 0) {
                    break;
                }
                // Wait on stream cv or connection cv; reader_loop wakes both on WINDOW_UPDATE!
                st->cv.wait_for(lock, std::chrono::milliseconds(50));
            }
            size_t credit = static_cast<size_t>(
                std::min(conn_->impl_->conn_send_window, st->send_window));
            chunk = std::min({conn_->impl_->peer_max_frame_size, credit, length - sent});
            conn_->impl_->conn_send_window -= static_cast<int64_t>(chunk);
            st->send_window -= static_cast<int64_t>(chunk);
            last_chunk = (sent + chunk == length) && end_stream;
            if (last_chunk) st->sent_eof = true;
        }

        uint8_t flags = last_chunk ? kFlagEndStream : 0;
        auto frame = make_frame(kFrameData, flags, stream_id_, data + sent, chunk);
        if (!conn_->impl_->send_raw(frame.data(), frame.size())) {
            conn_->impl_->mark_all_closed();
            return false;
        }
        sent += chunk;
    }
    return true;
}

bool H2Stream::close_write() {
    return write_body(nullptr, 0, /*end_stream=*/true);
}

void H2Stream::cancel() {
    bool send_rst = false;
    std::shared_ptr<StreamState> st;
    {
        std::lock_guard<std::mutex> lock(conn_->impl_->mutex);
        auto it = conn_->impl_->streams.find(stream_id_);
        if (it != conn_->impl_->streams.end()) {
            st = it->second;
            if (!st->reset && !(st->sent_eof && st->recv_eof) && !conn_->impl_->closed) {
                st->reset = true;
                send_rst = true;
            }
        }
    }
    if (st) st->cv.notify_all();
    if (send_rst) {
        const uint8_t kCancelCode[4] = {0x00, 0x00, 0x00, 0x08};  // CANCEL = 8
        auto frame = make_frame(kFrameRstStream, 0, stream_id_, kCancelCode, 4);
        (void)conn_->impl_->send_raw(frame.data(), frame.size());
    }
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
        if (method == "GET") return res;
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
        if (mode == "packet-up") return res;
        res.ok = true;
        res.classified.kind = RequestKindTag::StreamUp;
        res.classified.session_id = std::move(parts[0]);
        return res;
    }

    if (parts.size() == 2 && !parts[0].empty() && !parts[1].empty()) {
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
    uint8_t b[16] = {0};
    (void)::getentropy(b, sizeof(b));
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
