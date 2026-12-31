#include "inbound_state.hpp"
#include "relay_reactor.hpp"
#include "xhttp_lane.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <utility>

namespace kerlico {

namespace vl = ::kerlico::vless;
namespace xhttp = ::kerlico::vless::xhttp;
namespace enc = ::kerlico::vless::enc;
using vless_detail::XhttpSessionLane;
using vless_detail::make_framed_stream;

namespace {

constexpr size_t kMaxPacketUpPostBytes = 1024 * 1024;              // 1 MiB single POST cap (413)
constexpr size_t kMaxPendingUnauthSessions = 256;

}  // namespace

std::shared_ptr<XhttpSessionLane> VlessInbound::Impl::get_xhttp_lane(const std::string& session_id,
                                                                     bool claiming_download) {
    if (session_id.empty() || session_id.size() > 128) return nullptr;
    std::lock_guard<std::mutex> lock(sessions_mutex);

    // Amortize the expiry sweep across packet-up POSTs for the same inbound.
    const int64_t now_ms = vl::reactor_now_ms();
    if (now_ms - last_xhttp_sweep_ms >= 5000 && !xhttp_sessions.empty()) {
        last_xhttp_sweep_ms = now_ms;
        auto now = std::chrono::steady_clock::now();
        SmallVec<std::shared_ptr<XhttpSessionLane>, 8> expired_lanes;
        xhttp_sessions.erase_if([&](const std::string&,
                                    std::shared_ptr<XhttpSessionLane>& lane) {
            bool is_closed = false;
            bool expired = false;
            {
                std::lock_guard<std::mutex> llock(lane->mutex);
                is_closed = lane->closed;
                expired = !lane->download_claimed &&
                          (now - lane->created_at > lane->pairing_timeout);
            }
            if (is_closed || expired) {
                expired_lanes.push_back(lane);
                return true;
            }
            return false;
        });
        for (size_t i = 0; i < expired_lanes.size(); ++i) {
            expired_lanes[i]->close_session();
        }
    }

    std::shared_ptr<XhttpSessionLane> slot;
    if (auto* found = xhttp_sessions.find(session_id)) {
        slot = *found;
    } else {
        if (xhttp_sessions.size() >= kMaxPendingUnauthSessions) {
            size_t pending_unauth = 0;
            xhttp_sessions.for_each(
                [&](const std::string&, const std::shared_ptr<XhttpSessionLane>& l) {
                    std::lock_guard<std::mutex> llock(l->mutex);
                    if (!l->vless_authenticated && !l->closed) ++pending_unauth;
                });
            if (pending_unauth >= kMaxPendingUnauthSessions) {
                return nullptr;
            }
        }
        slot = std::make_shared<XhttpSessionLane>(xhttp_unauth_bytes,
                                                  options.xhttp_pairing_timeout_ms);
        xhttp_sessions.insert_or_assign(session_id, slot);
    }
    if (claiming_download) {
        {
            std::lock_guard<std::mutex> llock(slot->mutex);
            if (slot->download_claimed || slot->closed) return nullptr;
            slot->download_claimed = true;
        }
        slot->cv.notify_all();
    }
    return slot;
}

void VlessInbound::Impl::remove_xhttp_lane(const std::string& session_id,
                                           const std::shared_ptr<XhttpSessionLane>& lane) {
    std::lock_guard<std::mutex> lock(sessions_mutex);
    if (auto* found = xhttp_sessions.find(session_id)) {
        if (*found == lane) {
            xhttp_sessions.erase(session_id);
        }
    }
}

void VlessInbound::Impl::dispatch_generic_vless(ReadChunkFn reader, WriteBytesFn writer,
                                                ReadChunkTimeoutFn reader_timeout,
                                                std::shared_ptr<xhttp::H2Stream> xhttp_down,
                                                std::shared_ptr<xhttp::H2Stream> xhttp_up,
                                                std::shared_ptr<XhttpSessionLane> xhttp_lane,
                                                bool* xhttp_adopted,
                                                std::function<void()> on_xhttp_teardown) {
    auto auth_lane = xhttp_lane;
    std::function<void()> generic_abort_fn =
        [xdown = xhttp_down, xup = xhttp_up, xlane = xhttp_lane]() {
            if (xlane) xlane->close_session();
            if (xdown) xdown->cancel();
            if (xup && xup != xdown) xup->cancel();
        };
    if (enc_state) {
        // Layered VLESS Encryption inside XHTTP (REALITY or h2c): run
        // server handshake on the logical stream and wrap reader/writer.
        struct StreamPullState {
            ReadChunkFn reader;
            ReadChunkTimeoutFn reader_timeout;
            std::vector<uint8_t> buf;
            size_t pos{0};
            bool read_exact(uint8_t* dst, size_t n) {
                size_t off = 0;
                while (off < n) {
                    if (pos < buf.size()) {
                        size_t take = std::min(n - off, buf.size() - pos);
                        std::memcpy(dst + off, buf.data() + pos, take);
                        pos += take;
                        off += take;
                        continue;
                    }
                    buf.clear();
                    pos = 0;
                    if (!reader || !reader(buf) || buf.empty()) return false;
                }
                return true;
            }
        };
        auto pull = std::make_shared<StreamPullState>();
        pull->reader = reader;
        pull->reader_timeout = reader_timeout;
        auto enc_eng = std::make_shared<enc::SessionEngine>(enc_state);
        auto read_exact = [pull](uint8_t* dst, size_t n) {
            return pull->read_exact(dst, n);
        };
        auto write_all = [writer](const uint8_t* data, size_t n) {
            return writer && writer(data, n);
        };
        if (!enc_eng->handshake_stream(read_exact, write_all, &stopping)) {
            return;
        }
        reader = [enc_eng, read_exact](std::vector<uint8_t>& out) -> bool {
            return enc_eng->read_stream_into(read_exact, out);
        };
        writer = [enc_eng, write_all](const uint8_t* data, size_t len) -> bool {
            return enc_eng->write_stream(write_all, data, len);
        };
        reader_timeout = {};
        xhttp_down = nullptr;
        xhttp_up = nullptr;
        xhttp_lane = nullptr;
        xhttp_adopted = nullptr;
        on_xhttp_teardown = {};
    }

    std::vector<uint8_t> req_buf;
    vl::Request request;
    size_t consumed = 0;
    const auto hdr_deadline =
        std::chrono::steady_clock::now() +
        std::chrono::milliseconds(kVlessHeaderTimeoutMs);
    for (;;) {
        auto st = vl::try_parse_request(req_buf.data(), req_buf.size(),
                                        request, consumed);
        if (st == vl::ParseStatus::Ok) break;
        if (st == vl::ParseStatus::Invalid || req_buf.size() > 1024) return;
        std::vector<uint8_t> chunk;
        if (reader_timeout) {
            auto now = std::chrono::steady_clock::now();
            if (now >= hdr_deadline) return;
            int rem_ms = std::max(
                1, static_cast<int>(
                       std::chrono::duration_cast<std::chrono::milliseconds>(
                           hdr_deadline - now)
                           .count()));
            if (reader_timeout(chunk, rem_ms) != 1 || chunk.empty()) return;
        } else {
            if (!reader(chunk) || chunk.empty()) return;
        }
        req_buf.insert(req_buf.end(), chunk.begin(), chunk.end());
    }

    std::string email;
    bool use_vision = false;
    bool allow_mux_tcp = false;
    if (!lookup_account(request, email, use_vision, allow_mux_tcp)) {
        return;
    }
    if (auth_lane) {
        auth_lane->mark_authenticated();
    }

    const uint8_t* tail = req_buf.data() + consumed;
    size_t tail_len = req_buf.size() - consumed;

    if (request.command == vl::CommandMux) {
        auto carrier = make_framed_stream(
            std::move(reader), std::move(writer), /*is_udp=*/false, tail, tail_len,
            std::move(reader_timeout), nullptr, nullptr, nullptr, nullptr, nullptr,
            std::move(on_xhttp_teardown), std::move(generic_abort_fn));
        serve_mux_carrier(std::move(carrier), email, allow_mux_tcp);
        return;
    }

    bool is_udp = (request.command == vl::CommandUdp);
    auto stream = make_framed_stream(
        std::move(reader), std::move(writer), is_udp, tail, tail_len,
        std::move(reader_timeout),
        is_udp ? nullptr : std::move(xhttp_down),
        is_udp ? nullptr : std::move(xhttp_up),
        is_udp ? nullptr : std::move(xhttp_lane),
        /*reactor_owner=*/this, xhttp_adopted, std::move(on_xhttp_teardown),
        std::move(generic_abort_fn));

    Handoff flow{
        tag,
        email,
        Destination{request.host, request.port,
                    is_udp ? Transport::Udp : Transport::Tcp},
        stream,
    };
    (void)outbound.dispatch_node(std::move(flow), stats);
}

void VlessInbound::Impl::serve_xhttp_stream(std::shared_ptr<xhttp::H2Stream> stream) {
    std::string method = stream->header(":method").value_or("");
    std::string path = stream->header(":path").value_or("");
    auto cls = xhttp::classify_request(options.xhttp_path, options.xhttp_mode,
                                       method, path);
    if (!cls.ok) {
        (void)stream->send_response_headers(cls.http_error_status, {}, true);
        return;
    }

    auto resp_headers = xhttp::build_response_headers(
        cls.classified.kind, method,
        stream->header("origin").value_or(""),
        method == "OPTIONS" ? stream->header("access-control-request-method").value_or("")
                            : std::string{},
        method == "OPTIONS" ? stream->header("access-control-request-headers").value_or("")
                            : std::string{});

    switch (cls.classified.kind) {
        case xhttp::RequestKindTag::Preflight: {
            (void)stream->send_response_headers(200, resp_headers, true);
            return;
        }
        case xhttp::RequestKindTag::StreamOne: {
            if (!stream->send_response_headers(200, resp_headers, false)) return;
            auto reader = [stream](std::vector<uint8_t>& out) -> bool {
                out.resize(32768);
                bool failed = false;
                size_t n = stream->read_body(out.data(), out.size(), failed);
                if (failed || n == 0) {
                    out.clear();
                    return false;
                }
                out.resize(n);
                return true;
            };
            auto reader_timeout = [stream](std::vector<uint8_t>& out,
                                           int timeout_ms) -> int {
                out.resize(32768);
                bool failed = false;
                int64_t n =
                    stream->read_body_timeout(out.data(), out.size(), timeout_ms, failed);
                if (n == -1) {
                    out.clear();
                    return -1;
                }
                if (failed || n == 0) {
                    out.clear();
                    return 0;
                }
                out.resize(static_cast<size_t>(n));
                return 1;
            };
            auto writer = [stream](const uint8_t* data, size_t len) -> bool {
                return stream->write_body(data, len, false);
            };
            bool adopted = false;
            dispatch_generic_vless(std::move(reader), std::move(writer),
                                   std::move(reader_timeout),
                                   enc_state ? nullptr : stream,
                                   enc_state ? nullptr : stream,
                                   nullptr,
                                   enc_state ? nullptr : &adopted);
            if (!adopted) {
                (void)stream->close_write();
            }
            return;
        }
        case xhttp::RequestKindTag::Download: {
            const std::string& sid = cls.classified.session_id;
            auto lane = get_xhttp_lane(sid, /*claiming_download=*/true);
            if (!lane) {
                (void)stream->send_response_headers(409, resp_headers, true);
                return;
            }
            if (!stream->send_response_headers(200, resp_headers, false)) {
                lane->close_session();
                remove_xhttp_lane(sid, lane);
                return;
            }
            {
                std::lock_guard<std::mutex> lock(lane->mutex);
                lane->down_stream = stream;
            }
            stream->set_close_callback([wlane = std::weak_ptr<XhttpSessionLane>(lane)]() {
                if (auto l = wlane.lock()) {
                    l->close_session();
                }
            });
            auto reader = [lane](std::vector<uint8_t>& out) -> bool {
                return lane->read_uplink_chunk(out);
            };
            auto reader_timeout = [lane](std::vector<uint8_t>& out,
                                         int timeout_ms) -> int {
                return lane->read_uplink_chunk_timeout(out, timeout_ms);
            };
            auto writer = [lane](const uint8_t* data, size_t len) -> bool {
                return lane->write_downlink(data, len);
            };
            bool adopted = false;
            auto self = shared_from_this();
            dispatch_generic_vless(
                std::move(reader), std::move(writer), std::move(reader_timeout),
                enc_state ? nullptr : stream, nullptr,
                enc_state ? nullptr : lane,
                enc_state ? nullptr : &adopted,
                [wself = std::weak_ptr<Impl>(self), sid, lane]() {
                    if (auto s = wself.lock()) {
                        s->remove_xhttp_lane(sid, lane);
                    }
                });
            if (!adopted) {
                lane->close_session();
                remove_xhttp_lane(sid, lane);
            }
            return;
        }
        case xhttp::RequestKindTag::StreamUp: {
            const std::string& sid = cls.classified.session_id;
            auto lane = get_xhttp_lane(sid, /*claiming_download=*/false);
            if (!lane || !lane->attach_stream_up(stream)) {
                (void)stream->send_response_headers(409, resp_headers, true);
                return;
            }
            auto self = shared_from_this();
            std::weak_ptr<xhttp::H2Stream> wstream = stream;
            stream->set_close_callback(
                [wself = std::weak_ptr<Impl>(self), sid,
                 wlane = std::weak_ptr<XhttpSessionLane>(lane), wstream]() {
                    bool clean_eof = false;
                    if (auto sp = wstream.lock()) {
                        clean_eof = sp->is_recv_eof();
                    }
                    if (auto l = wlane.lock()) {
                        if (l->on_up_stream_closed(clean_eof)) {
                            if (auto s = wself.lock()) {
                                s->remove_xhttp_lane(sid, l);
                            }
                        }
                    }
                });
            if (!stream->send_response_headers(200, resp_headers, false)) {
                lane->close_session();
                remove_xhttp_lane(sid, lane);
                return;
            }
            bool timed_out_unpaired = false;
            if (lane->wait_stream_up_until_closed(timed_out_unpaired)) {
                (void)stream->close_write();
            } else if (timed_out_unpaired) {
                remove_xhttp_lane(sid, lane);
                stream->cancel();
            }
            return;
        }
        case xhttp::RequestKindTag::PacketUp: {
            const std::string& sid = cls.classified.session_id;
            thread_local AlignedRawBuf tl_post_buf;
            size_t body_len = 0;
            auto bstat = stream->read_all_body_raw(kMaxPacketUpPostBytes,
                                                   tl_post_buf, body_len);
            if (bstat == xhttp::ReadBodyStatus::TooLarge) {
                (void)stream->send_response_headers(413, resp_headers, true);
                return;
            }
            if (bstat != xhttp::ReadBodyStatus::Ok) {
                (void)stream->send_response_headers(400, resp_headers, true);
                return;
            }
            auto lane = get_xhttp_lane(sid, /*claiming_download=*/false);
            if (!lane || !lane->push_packet_raw(cls.classified.seq,
                                                tl_post_buf.data(), body_len)) {
                (void)stream->send_response_headers(409, resp_headers, true);
                return;
            }
            if (tl_post_buf.capacity() > 262144) {
                tl_post_buf.shrink_to(65536);
            }
            (void)stream->send_response_headers(200, resp_headers, true);
            return;
        }
    }
}

}  // namespace kerlico
