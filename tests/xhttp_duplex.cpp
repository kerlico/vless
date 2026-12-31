#include "xhttp_h2.hpp"

#include <atomic>
#include <cassert>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <vector>

using namespace kerlico::vless::xhttp;
using namespace std::chrono_literals;

// A DATA send cannot finish until the reader drains the next peer flight.
// With synchronous WINDOW_UPDATEs the reader waits for that very send.
enum class Scenario { Resume, PeerEof, ExceedWindow, ResetAtLimit, ControlFailure };

static void duplex(Scenario scenario) {
    const bool interrupt = scenario != Scenario::Resume && scenario != Scenario::ControlFailure;
    std::atomic<int> accepted{0}, callbacks{0};
    std::mutex mutex;
    std::condition_variable cv;
    bool writing = false, drained = false, closed = false;
    std::vector<uint8_t> replies;
    const std::vector<uint8_t> expected = {
        0,0,4,8,0,0,0,0,0, 0,4,0,0,  // connection credit
        0,0,4,8,0,0,0,0,1, 0,4,0,0,  // stream credit
        0,0,8,6,1,0,0,0,0, 1,2,3,4,5,6,7,8,  // PING ACK
        0,0,0,4,1,0,0,0,0,  // SETTINGS ACK
    };
    ByteTransport io;
    io.read_chunk = [&, first = true](std::vector<uint8_t>& out) mutable {
        std::unique_lock lock(mutex);
        if (first) {
            first = false;
            cv.wait(lock, [&] { return writing || closed; });
            if (closed) return false;
            out = {0,0,1,1,4,0,0,0,1, 0x88};  // :status 200
            if (scenario == Scenario::ResetAtLimit) {
                // Leave four bytes in the 16 KiB control queue. Discarding
                // unread DATA on reset then needs a 13-byte credit update.
                for (int i = 0; i < 963; ++i) {
                    out.insert(out.end(), {0,0,8,6,0,0,0,0,0, 1,2,3,4,5,6,7,8});
                }
                out.insert(out.end(), {0,0,0,4,0,0,0,0,0});
            }
            int frames = scenario == Scenario::ExceedWindow ? 97 : 16;
            for (int i = 0; i < frames; ++i) {
                out.insert(out.end(), {0,64,0,0,0,0,0,0,1});
                out.insert(out.end(), 16384, 0x42);
            }
            if (scenario == Scenario::ResetAtLimit) {
                out.insert(out.end(), {0,0,4,3,0,0,0,0,1, 0,0,0,8});
                return true;
            }
            out.insert(out.end(), {0,0,8,6,0,0,0,0,0, 1,2,3,4,5,6,7,8,
                                   0,0,0,4,0,0,0,0,0});
            return true;
        }
        drained = true;
        cv.notify_all();
        if (scenario != Scenario::PeerEof) cv.wait(lock, [&] { return closed; });
        return false;
    };
    io.write_h2_data = [&](uint32_t, uint8_t, const uint8_t*, size_t, size_t) {
        std::unique_lock lock(mutex);
        writing = true;
        cv.notify_all();
        assert(cv.wait_for(lock, 3s, [&] { return interrupt ? closed : drained; }));
        writing = false;
        return !closed;
    };
    io.write_all = [&](const uint8_t* data, size_t len) {
        std::lock_guard lock(mutex);
        assert(!writing);
        if (drained && !closed) {
            if (scenario == Scenario::ControlFailure) return false;
            replies.insert(replies.end(), data, data + len);
            cv.notify_all();
        }
        return !closed;
    };
    io.close_transport = [&] {
        std::lock_guard lock(mutex);
        assert(!closed);
        closed = true;
        cv.notify_all();
    };
    auto conn = H2Connection::create_client(std::move(io));
    assert(conn);
    auto stream = conn->open_stream("POST", "https", "localhost", "/", {}, false);
    assert(stream);
    bool eof, reset;
    std::vector<uint8_t> buffered;
    stream->set_close_callback([&] { ++callbacks; });
    if (scenario != Scenario::ResetAtLimit) {
        assert(stream->set_direct_data_sink([&](const uint8_t*, size_t len, bool) {
            ++accepted;
            return static_cast<int64_t>(len);
        }, eof, reset, buffered));
    }
    uint8_t byte = 42;
    assert(stream->write_body(&byte, 1) == !interrupt);
    if (scenario == Scenario::Resume) {
        std::unique_lock lock(mutex);
        assert(cv.wait_for(lock, 3s, [&] { return replies.size() >= expected.size(); }));
        assert(replies == expected);
    }
    if (scenario == Scenario::Resume) {
        auto sibling = conn->open_stream("POST", "https", "localhost", "/", {}, false);
        assert(sibling && stream->try_reserve_send_window(1, {}) == 1);
        stream->cancel();
        assert(!stream->write_reserved_data(&byte, 1, false));
        assert(conn->is_open() && sibling->try_reserve_send_window(65535, {}) == 65534);
    } else {
        std::unique_lock lock(mutex);
        assert(cv.wait_for(lock, 3s, [&] { return closed; }));
    }
    conn->shutdown();
    stream.reset();
    conn.reset();
    assert(callbacks == 1);
    if (scenario == Scenario::ExceedWindow) assert(accepted == 96);
}

int main() {
    duplex(Scenario::Resume);
    duplex(Scenario::PeerEof);
    duplex(Scenario::ExceedWindow);
    duplex(Scenario::ResetAtLimit);
    duplex(Scenario::ControlFailure);

    // 1. Oversized single-frame HEADERS (END_HEADERS set, > 128 KiB) and
    //    single-frame HPACK decompression bomb (< 5 KiB wire -> > 160 KiB decoded)
    //    must both be rejected immediately with GOAWAY(ENHANCE_YOUR_CALM = 0x0b).
    auto run_bad_headers_case = [](std::vector<uint8_t> hblock) {
        std::mutex mu;
        std::condition_variable cv;
        bool sent_wire = false;
        bool closed = false;
        std::vector<uint8_t> srv_out;

        static constexpr char kPreface[24] = {
            'P', 'R', 'I', ' ', '*', ' ', 'H', 'T', 'T', 'P', '/', '2',
            '.', '0', '\r', '\n', '\r', '\n', 'S', 'M', '\r', '\n', '\r', '\n'};
        std::vector<uint8_t> wire(kPreface, kPreface + 24);
        wire.insert(wire.end(), {0, 0, 0, 4, 0, 0, 0, 0, 0});  // empty SETTINGS
        const uint32_t flen = static_cast<uint32_t>(hblock.size());
        wire.push_back(static_cast<uint8_t>((flen >> 16) & 0xFF));
        wire.push_back(static_cast<uint8_t>((flen >> 8) & 0xFF));
        wire.push_back(static_cast<uint8_t>(flen & 0xFF));
        wire.push_back(1);     // HEADERS
        wire.push_back(0x05);  // END_STREAM | END_HEADERS (single frame!)
        wire.insert(wire.end(), {0, 0, 0, 1});  // stream 1
        wire.insert(wire.end(), hblock.begin(), hblock.end());

        ByteTransport io;
        io.read_chunk = [&, pos = size_t(0)](std::vector<uint8_t>& out) mutable {
            std::unique_lock lock(mu);
            if (pos < wire.size()) {
                const size_t step = (pos == 0) ? 24 : (wire.size() - pos);
                out.assign(wire.data() + pos, wire.data() + pos + step);
                pos += step;
                if (pos == wire.size()) sent_wire = true;
                return true;
            }
            cv.wait_for(lock, 3s, [&] { return closed; });
            return false;
        };
        io.write_all = [&](const uint8_t* data, size_t len) {
            std::lock_guard lock(mu);
            srv_out.insert(srv_out.end(), data, data + len);
            return !closed;
        };
        io.close_transport = [&] {
            std::lock_guard lock(mu);
            closed = true;
            cv.notify_all();
        };

        auto srv = H2Connection::create_server(std::move(io));
        assert(srv != nullptr);
        assert(srv->accept_stream() == nullptr);
        {
            std::unique_lock lock(mu);
            assert(cv.wait_for(lock, 3s, [&] { return closed; }));
            assert(sent_wire);
        }
        bool saw_goaway = false;
        size_t off = 0;
        while (off + 9 <= srv_out.size()) {
            const size_t l = (size_t(srv_out[off]) << 16) |
                             (size_t(srv_out[off + 1]) << 8) | srv_out[off + 2];
            if (off + 9 + l > srv_out.size()) break;
            if (srv_out[off + 3] == 7 && l >= 8) {
                const uint32_t err = (uint32_t(srv_out[off + 13]) << 24) |
                                     (uint32_t(srv_out[off + 14]) << 16) |
                                     (uint32_t(srv_out[off + 15]) << 8) |
                                     uint32_t(srv_out[off + 16]);
                assert(err == 0x0b);  // ENHANCE_YOUR_CALM
                saw_goaway = true;
            }
            off += 9 + l;
        }
        assert(saw_goaway);
        srv->shutdown();
    };

    // 1a. Single-frame END_HEADERS with 140 KiB raw block (> 128 KiB limit).
    run_bad_headers_case(std::vector<uint8_t>(140 * 1024, 0x82));

    // 1b. Single-frame END_HEADERS HPACK decompression bomb:
    //     index a 3800-byte literal header into dynamic table index 62 (0xbe),
    //     then repeat 0xbe 45 times (~3.86 KiB wire -> > 172 KiB decoded > 128 KiB).
    {
        std::vector<uint8_t> bomb = {0x83, 0x87, 0x84};  // :method POST, :scheme https, :path /
        bomb.push_back(0x40);                            // literal with incremental indexing, new name
        bomb.push_back(6);                               // name length = 6
        bomb.insert(bomb.end(), {'x', '-', 'b', 'o', 'm', 'b'});
        // HPACK 7-bit prefix integer for 3800: 127 + 3673; 3673 = 0x0e59 -> 0xd9, 0x1c
        bomb.push_back(0x7f);
        bomb.push_back(static_cast<uint8_t>((3673 & 0x7F) | 0x80));
        bomb.push_back(static_cast<uint8_t>(3673 >> 7));
        bomb.insert(bomb.end(), 3800, 'A');
        bomb.insert(bomb.end(), 45, 0xbe);  // 45 * (6 + 3800 + 32) > 172 KiB > 128 KiB
        assert(bomb.size() < 4096);
        run_bad_headers_case(std::move(bomb));
    }

    // 2. Rapid-Reset flood (HEADERS + immediate RST_STREAM before accept_stream):
    //    must prune unaccepted streams and terminate with GOAWAY(ENHANCE_YOUR_CALM).
    {
        std::mutex mu;
        std::condition_variable cv;
        bool closed = false;
        std::vector<uint8_t> srv_out;
        static constexpr char kPreface[24] = {
            'P', 'R', 'I', ' ', '*', ' ', 'H', 'T', 'T', 'P', '/', '2',
            '.', '0', '\r', '\n', '\r', '\n', 'S', 'M', '\r', '\n', '\r', '\n'};
        std::vector<uint8_t> flight(kPreface, kPreface + 24);
        flight.insert(flight.end(), {0, 0, 0, 4, 0, 0, 0, 0, 0});
        for (uint32_t i = 0; i < 300; ++i) {
            const uint32_t sid = 1 + i * 2;
            const uint8_t s0 = static_cast<uint8_t>((sid >> 24) & 0x7F);
            const uint8_t s1 = static_cast<uint8_t>((sid >> 16) & 0xFF);
            const uint8_t s2 = static_cast<uint8_t>((sid >> 8) & 0xFF);
            const uint8_t s3 = static_cast<uint8_t>(sid & 0xFF);
            flight.insert(flight.end(), {0, 0, 3, 1, 4, s0, s1, s2, s3, 0x83, 0x87, 0x84});
            flight.insert(flight.end(), {0, 0, 4, 3, 0, s0, s1, s2, s3, 0, 0, 0, 8});
        }
        ByteTransport io;
        io.read_chunk = [&, step = 0](std::vector<uint8_t>& out) mutable {
            std::unique_lock lock(mu);
            if (step == 0) {
                step = 1;
                out.assign(flight.data(), flight.data() + 24);
                return true;
            }
            if (step == 1) {
                step = 2;
                out.assign(flight.data() + 24, flight.data() + flight.size());
                return true;
            }
            cv.wait_for(lock, 3s, [&] { return closed; });
            return false;
        };
        io.write_all = [&](const uint8_t* data, size_t len) {
            std::lock_guard lock(mu);
            srv_out.insert(srv_out.end(), data, data + len);
            return !closed;
        };
        io.close_transport = [&] {
            std::lock_guard lock(mu);
            closed = true;
            cv.notify_all();
        };
        auto srv = H2Connection::create_server(std::move(io));
        assert(srv != nullptr);
        {
            std::unique_lock lock(mu);
            assert(cv.wait_for(lock, 3s, [&] { return closed; }));
        }
        assert(srv->accept_stream() == nullptr);
        assert(!srv->is_open());
        srv->shutdown();
    }

    // 3. Aborted DirectDataSink streams (local cancel, peer RST_STREAM, and
    //    clear_direct_data_sink before downstream consumption) MUST replenish
    //    `conn_recv_window` on stream 0 so subsequent streams can transfer past
    //    the full 1.5 MiB initial connection window.
    {
        std::mutex mu;
        std::condition_variable cv;
        bool closed = false;
        std::deque<std::vector<uint8_t>> in_chunks;
        uint64_t stream0_wu_total = 0;
        std::vector<uint8_t> out_wire;

        auto push_in = [&](std::vector<uint8_t> bytes) {
            std::lock_guard lock(mu);
            in_chunks.push_back(std::move(bytes));
            cv.notify_all();
        };
        auto make_headers = [](uint32_t sid) {
            return std::vector<uint8_t>{
                0, 0, 3, 1, 4,
                static_cast<uint8_t>((sid >> 24) & 0x7F),
                static_cast<uint8_t>((sid >> 16) & 0xFF),
                static_cast<uint8_t>((sid >> 8) & 0xFF),
                static_cast<uint8_t>(sid & 0xFF),
                0x83, 0x87, 0x84};
        };
        auto append_data_frames = [](std::vector<uint8_t>& dst, uint32_t sid,
                                     int count, bool final_eos = false) {
            for (int i = 0; i < count; ++i) {
                const uint8_t flags = (final_eos && i + 1 == count) ? 0x01 : 0x00;
                dst.insert(dst.end(), {
                    0, 64, 0, 0, flags,
                    static_cast<uint8_t>((sid >> 24) & 0x7F),
                    static_cast<uint8_t>((sid >> 16) & 0xFF),
                    static_cast<uint8_t>((sid >> 8) & 0xFF),
                    static_cast<uint8_t>(sid & 0xFF)});
                dst.insert(dst.end(), 16384, 0x5A);
            }
        };

        static constexpr char kPreface[24] = {
            'P', 'R', 'I', ' ', '*', ' ', 'H', 'T', 'T', 'P', '/', '2',
            '.', '0', '\r', '\n', '\r', '\n', 'S', 'M', '\r', '\n', '\r', '\n'};
        std::vector<uint8_t> init(kPreface, kPreface + 24);
        init.insert(init.end(), {0, 0, 0, 4, 0, 0, 0, 0, 0});
        push_in(std::move(init));

        ByteTransport io;
        io.read_chunk = [&](std::vector<uint8_t>& out) {
            std::unique_lock lock(mu);
            cv.wait(lock, [&] { return closed || !in_chunks.empty(); });
            if (closed && in_chunks.empty()) return false;
            out = std::move(in_chunks.front());
            in_chunks.pop_front();
            return true;
        };
        io.write_all = [&](const uint8_t* data, size_t len) {
            std::lock_guard lock(mu);
            out_wire.insert(out_wire.end(), data, data + len);
            while (out_wire.size() >= 9) {
                const size_t flen = (size_t(out_wire[0]) << 16) |
                                    (size_t(out_wire[1]) << 8) | out_wire[2];
                if (out_wire.size() < 9 + flen) break;
                const uint8_t ftype = out_wire[3];
                const uint32_t fsid = ((uint32_t(out_wire[5]) << 24) |
                                       (uint32_t(out_wire[6]) << 16) |
                                       (uint32_t(out_wire[7]) << 8) |
                                       uint32_t(out_wire[8])) & 0x7FFFFFFFu;
                if (ftype == 8 && flen == 4 && fsid == 0) {
                    const uint32_t inc = ((uint32_t(out_wire[9]) << 24) |
                                          (uint32_t(out_wire[10]) << 16) |
                                          (uint32_t(out_wire[11]) << 8) |
                                          uint32_t(out_wire[12])) & 0x7FFFFFFFu;
                    stream0_wu_total += inc;
                }
                out_wire.erase(out_wire.begin(),
                               out_wire.begin() + static_cast<ptrdiff_t>(9 + flen));
            }
            cv.notify_all();
            return !closed;
        };
        io.close_transport = [&] {
            std::lock_guard lock(mu);
            closed = true;
            cv.notify_all();
        };

        auto srv = H2Connection::create_server(std::move(io));
        assert(srv != nullptr);
        const uint64_t init_wu = [&] {
            std::lock_guard lock(mu);
            return stream0_wu_total;
        }();

        // Aborted streams 1, 3, 5 each buffer 512 KiB with DirectDataSink returning 0.
        for (int mode = 0; mode < 3; ++mode) {
            const uint32_t sid = static_cast<uint32_t>(1 + mode * 2);
            push_in(make_headers(sid));
            auto st = srv->accept_stream();
            assert(st != nullptr);
            std::atomic<size_t> seen{0};
            bool eof = false, rst = false;
            std::vector<uint8_t> pre;
            assert(st->set_direct_data_sink(
                [&](const uint8_t*, size_t len, bool) -> int64_t {
                    seen.fetch_add(len);
                    std::lock_guard lock(mu);
                    cv.notify_all();
                    return 0;  // 0 bytes acknowledged before abort!
                },
                eof, rst, pre));

            std::vector<uint8_t> burst;
            append_data_frames(burst, sid, 32);  // 512 KiB
            push_in(std::move(burst));
            {
                std::unique_lock lock(mu);
                assert(cv.wait_for(lock, 3s, [&] { return seen.load() == 512 * 1024; }));
            }

            if (mode == 0) {
                st->cancel();  // local cancel
            } else if (mode == 1) {
                push_in({0, 0, 4, 3, 0, 0, 0, 0, static_cast<uint8_t>(sid), 0, 0, 0, 8});
            } else {
                st->clear_direct_data_sink();
                st->cancel();
            }
            const uint64_t want_wu = init_wu + static_cast<uint64_t>(mode + 1) * 512 * 1024;
            {
                std::unique_lock lock(mu);
                assert(cv.wait_for(lock, 3s, [&] { return stream0_wu_total >= want_wu; }));
                assert(stream0_wu_total == want_wu);
            }
        }

        // Stream 7 must now cleanly receive a full 1.5 MiB flight without FLOW_CONTROL_ERROR.
        push_in(make_headers(7));
        auto s7 = srv->accept_stream();
        assert(s7 != nullptr);
        std::atomic<size_t> s7_got{0};
        bool eof7 = false, rst7 = false;
        std::vector<uint8_t> pre7;
        assert(s7->set_direct_data_sink(
            [&](const uint8_t*, size_t len, bool) -> int64_t {
                s7_got.fetch_add(len);
                std::lock_guard lock(mu);
                cv.notify_all();
                return static_cast<int64_t>(len);
            },
            eof7, rst7, pre7));
        std::vector<uint8_t> full_win;
        append_data_frames(full_win, 7, 96, /*final_eos=*/true);  // 1.5 MiB
        push_in(std::move(full_win));
        {
            std::unique_lock lock(mu);
            assert(cv.wait_for(lock, 3s, [&] { return s7_got.load() == 96 * 16384; }));
        }
        assert(srv->is_open());
        srv->shutdown();
    }
}
