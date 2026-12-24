#include "xhttp_h2.hpp"

#include <cassert>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <atomic>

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
}
