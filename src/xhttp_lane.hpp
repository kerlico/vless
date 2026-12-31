#pragma once

#include "kerlico/core/fast_containers.hpp"
#include "xhttp_h2.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <memory>
#include <mutex>
#include <vector>

namespace kerlico::vless_detail {

namespace xhttp = ::kerlico::vless::xhttp;

inline constexpr size_t kMaxBufferedPackets = 30;
inline constexpr size_t kMaxPerSessionUnauthBytes = 2 * 1024 * 1024;      // 2 MiB per pre-auth session cap
inline constexpr size_t kMaxPerSessionBufferedBytes = 8 * 1024 * 1024;    // 8 MiB per-session reorder cap
inline constexpr size_t kMaxTotalUnauthBufferedBytes = 16 * 1024 * 1024;  // 16 MiB pre-auth cap

// Upload and download can arrive on different H2 connections. The lane owns
// pairing and packet ordering until both streams finish. A single drainer
// delivers queued packets to the direct sink outside the lane mutex.
struct XhttpSessionLane {
    explicit XhttpSessionLane(std::shared_ptr<std::atomic<size_t>> budget = nullptr,
                              int pairing_timeout_ms = 30000)
        : pairing_timeout(std::chrono::milliseconds(std::max(1, pairing_timeout_ms))),
          unauth_budget(std::move(budget)) {}

    ~XhttpSessionLane() {
        std::lock_guard<std::mutex> lock(mutex);
        release_unauth_budget_locked();
    }

    mutable std::mutex mutex;
    std::condition_variable cv;

    std::chrono::steady_clock::time_point created_at{std::chrono::steady_clock::now()};
    std::chrono::steady_clock::time_point last_activity{std::chrono::steady_clock::now()};
    std::chrono::milliseconds pairing_timeout{std::chrono::seconds(30)};
    bool download_claimed{false};
    bool vless_authenticated{false};
    bool paired{false};
    bool up_closed{false};
    bool closed{false};

    // Global pre-auth byte budget tracking for buffered packet-up POST chunks.
    std::shared_ptr<std::atomic<size_t>> unauth_budget;
    size_t unauth_accounted_bytes{0};
    size_t buffered_packet_bytes{0};

    // Downlink (`GET /<path>/<session>`)
    std::shared_ptr<xhttp::H2Stream> down_stream;

    // Uplink: either `stream-up` (`up_stream`) OR `packet-up` (`packets` keyed by seq)
    std::shared_ptr<xhttp::H2Stream> up_stream;
    bool packet_mode{false};
    uint64_t next_seq{0};
    FlatHashMap<uint64_t, std::vector<uint8_t>> packets;

    // Optional zero-copy direct uplink sink installed by VlessXhttpReactorSession.
    std::function<int64_t(const uint8_t*, size_t, bool, bool)> direct_sink;
    std::function<bool(const std::shared_ptr<xhttp::H2Stream>&)> on_up_attached;
    std::function<void()> on_up_aborted;
    bool sink_draining{false};

    void mark_authenticated() {
        std::lock_guard<std::mutex> lock(mutex);
        if (!vless_authenticated) {
            vless_authenticated = true;
            release_unauth_budget_locked();
        }
    }

    void release_unauth_budget_locked() {
        if (unauth_budget && unauth_accounted_bytes > 0) {
            unauth_budget->fetch_sub(unauth_accounted_bytes, std::memory_order_relaxed);
            unauth_accounted_bytes = 0;
        }
    }

    bool reserve_unauth_bytes_locked(size_t n) {
        if (!unauth_budget || n == 0) return true;
        size_t cur = unauth_budget->load(std::memory_order_relaxed);
        for (;;) {
            if (cur + n > kMaxTotalUnauthBufferedBytes) return false;
            if (unauth_budget->compare_exchange_weak(
                    cur, cur + n, std::memory_order_relaxed)) {
                unauth_accounted_bytes += n;
                return true;
            }
        }
    }

    void release_unauth_bytes_locked(size_t n) {
        if (!unauth_budget || n == 0 || unauth_accounted_bytes == 0) return;
        size_t dec = std::min(n, unauth_accounted_bytes);
        unauth_accounted_bytes -= dec;
        unauth_budget->fetch_sub(dec, std::memory_order_relaxed);
    }

    bool attach_stream_up(std::shared_ptr<xhttp::H2Stream> s) {
        std::function<bool(const std::shared_ptr<xhttp::H2Stream>&)> up_cb;
        std::shared_ptr<xhttp::H2Stream> attached;
        {
            std::lock_guard<std::mutex> lock(mutex);
            if (closed || up_stream != nullptr || packet_mode) return false;
            up_stream = std::move(s);
            attached = up_stream;
            paired = true;
            last_activity = std::chrono::steady_clock::now();
            up_cb = on_up_attached;
        }
        cv.notify_all();
        if (up_cb && attached) {
            if (!up_cb(attached)) {
                close_session();
                return false;
            }
        }
        return true;
    }

    bool drain_queued_packets_as_active_drainer(
        const std::function<int64_t(const uint8_t*, size_t, bool, bool)>& initial_sink,
        const uint8_t* first_data, size_t first_len) {
        if (first_len > 0 && initial_sink(first_data, first_len, false, false) < 0) {
            {
                std::lock_guard<std::mutex> lock(mutex);
                sink_draining = false;
            }
            close_session();
            return false;
        }
        for (;;) {
            std::function<int64_t(const uint8_t*, size_t, bool, bool)> cur_sink;
            std::vector<uint8_t> pkt;
            {
                std::lock_guard<std::mutex> lock(mutex);
                if (closed || !direct_sink) {
                    sink_draining = false;
                    return !closed;
                }
                auto* nxt = packets.find(next_seq);
                if (!nxt) {
                    sink_draining = false;
                    return true;
                }
                pkt = std::move(*nxt);
                packets.erase(next_seq);
                if (buffered_packet_bytes >= pkt.size()) {
                    buffered_packet_bytes -= pkt.size();
                } else {
                    buffered_packet_bytes = 0;
                }
                release_unauth_bytes_locked(pkt.size());
                next_seq += 1;
                paired = true;
                cur_sink = direct_sink;
            }
            if (!pkt.empty() && cur_sink(pkt.data(), pkt.size(), false, false) < 0) {
                {
                    std::lock_guard<std::mutex> lock(mutex);
                    sink_draining = false;
                }
                close_session();
                return false;
            }
        }
    }

    bool push_packet_raw(uint64_t seq, const uint8_t* data, size_t len) {
        std::function<int64_t(const uint8_t*, size_t, bool, bool)> sink;
        bool become_drainer = false;
        {
            std::lock_guard<std::mutex> lock(mutex);
            if (closed || up_stream != nullptr) return false;
            packet_mode = true;
            if (seq < next_seq || packets.find(seq) != nullptr) {
                return true;
            }
            if (seq == 0) {
                paired = true;
            }
            last_activity = std::chrono::steady_clock::now();
            if (direct_sink && !sink_draining && seq == next_seq) {
                sink = direct_sink;
                sink_draining = true;
                become_drainer = true;
                next_seq += 1;
            } else {
                if (packets.size() >= kMaxBufferedPackets) {
                    return false;
                }
                if (len > kMaxPerSessionBufferedBytes - buffered_packet_bytes) {
                    return false;
                }
                if (!vless_authenticated) {
                    if (len > kMaxPerSessionUnauthBytes - unauth_accounted_bytes) {
                        return false;
                    }
                    if (!reserve_unauth_bytes_locked(len)) {
                        return false;
                    }
                }
                std::vector<uint8_t> copy(data, data + len);
                packets.insert_or_assign(seq, std::move(copy));
                buffered_packet_bytes += len;
            }
        }
        if (become_drainer) {
            return drain_queued_packets_as_active_drainer(sink, data, len);
        }
        cv.notify_all();
        return true;
    }

    bool push_packet(uint64_t seq, std::vector<uint8_t> payload) {
        return push_packet_raw(seq, payload.data(), payload.size());
    }

    bool install_direct_sink(
        std::function<int64_t(const uint8_t*, size_t, bool, bool)> sink,
        std::function<bool(const std::shared_ptr<xhttp::H2Stream>&)> up_cb,
        std::shared_ptr<xhttp::H2Stream>& existing_up_out,
        std::function<void()> up_abort_cb = {}) {
        std::function<int64_t(const uint8_t*, size_t, bool, bool)> drain_sink;
        bool become_drainer = false;
        {
            std::lock_guard<std::mutex> lock(mutex);
            if (closed) return false;
            direct_sink = std::move(sink);
            on_up_attached = std::move(up_cb);
            on_up_aborted = std::move(up_abort_cb);
            existing_up_out = up_stream;
            if (!sink_draining && packets.find(next_seq) != nullptr) {
                sink_draining = true;
                become_drainer = true;
                drain_sink = direct_sink;
            }
        }
        if (become_drainer) {
            return drain_queued_packets_as_active_drainer(drain_sink, nullptr, 0);
        }
        return true;
    }

    void clear_direct_sink() {
        std::shared_ptr<xhttp::H2Stream> up;
        {
            std::lock_guard<std::mutex> lock(mutex);
            direct_sink = nullptr;
            on_up_attached = nullptr;
            on_up_aborted = nullptr;
            up = up_stream;
        }
        if (up) up->clear_direct_data_sink();
    }

    // Returns 1 on data, 0 on EOF/closed/pairing-timeout, -1 on sniff timeout.
    int read_uplink_chunk_timeout(std::vector<uint8_t>& out, int timeout_ms) {
        out.clear();
        const bool has_sniff_timeout = (timeout_ms >= 0);
        const auto sniff_deadline =
            has_sniff_timeout
                ? (std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms))
                : std::chrono::steady_clock::time_point{};

        std::shared_ptr<xhttp::H2Stream> stream_reader;
        {
            std::unique_lock<std::mutex> lock(mutex);
            for (;;) {
                if (closed) return 0;
                if (up_stream != nullptr) {
                    paired = true;
                    stream_reader = up_stream;
                    break;
                }
                if (auto* p = packets.find(next_seq)) {
                    out = std::move(*p);
                    packets.erase(next_seq);
                    if (buffered_packet_bytes >= out.size()) {
                        buffered_packet_bytes -= out.size();
                    } else {
                        buffered_packet_bytes = 0;
                    }
                    release_unauth_bytes_locked(out.size());
                    next_seq += 1;
                    paired = true;
                    last_activity = std::chrono::steady_clock::now();
                    if (!out.empty()) return 1;
                    continue;
                }
                auto ready = [&]() {
                    return closed || up_stream != nullptr ||
                           packets.find(next_seq) != nullptr;
                };
                if (has_sniff_timeout) {
                    if (!cv.wait_until(lock, sniff_deadline, ready)) {
                        return -1;
                    }
                } else if (!paired) {
                    if (!cv.wait_for(lock, pairing_timeout, ready)) {
                        return 0;
                    }
                } else {
                    cv.wait(lock, ready);
                }
            }
        }

        if (stream_reader != nullptr) {
            out.resize(32768);
            bool failed = false;
            int64_t n = 0;
            if (has_sniff_timeout) {
                auto now = std::chrono::steady_clock::now();
                if (now >= sniff_deadline) {
                    out.clear();
                    return -1;
                }
                int rem_ms = std::max(
                    1, static_cast<int>(
                           std::chrono::duration_cast<std::chrono::milliseconds>(
                               sniff_deadline - now)
                               .count()));
                n = stream_reader->read_body_timeout(out.data(), out.size(), rem_ms, failed);
                if (n == -1) {
                    out.clear();
                    return -1;
                }
            } else {
                n = static_cast<int64_t>(
                    stream_reader->read_body(out.data(), out.size(), failed));
            }
            if (failed || n <= 0) {
                out.clear();
                return 0;
            }
            out.resize(static_cast<size_t>(n));
            {
                std::lock_guard<std::mutex> lock(mutex);
                last_activity = std::chrono::steady_clock::now();
            }
            return 1;
        }
        return 0;
    }

    bool read_uplink_chunk(std::vector<uint8_t>& out) {
        return read_uplink_chunk_timeout(out, -1) == 1;
    }

    bool write_downlink(const uint8_t* data, size_t len) {
        std::shared_ptr<xhttp::H2Stream> ds;
        {
            std::lock_guard<std::mutex> lock(mutex);
            if (closed || !down_stream) return false;
            last_activity = std::chrono::steady_clock::now();
            ds = down_stream;
        }
        return ds->write_body(data, len, /*end_stream=*/false);
    }

    void close_session() {
        std::shared_ptr<xhttp::H2Stream> ds;
        std::shared_ptr<xhttp::H2Stream> us;
        {
            std::lock_guard<std::mutex> lock(mutex);
            if (closed) return;
            closed = true;
            direct_sink = nullptr;
            on_up_attached = nullptr;
            on_up_aborted = nullptr;
            packets.clear();
            buffered_packet_bytes = 0;
            release_unauth_budget_locked();
            ds = std::move(down_stream);
            us = std::move(up_stream);
        }
        cv.notify_all();
        if (us) us->clear_direct_data_sink();
        if (ds) (void)ds->close_write();
    }

    // Invoked when the `stream-up` H2Stream resets or its H2 connection drops.
    // Returns true if `lane` should be removed from `xhttp_sessions`.
    bool on_up_stream_closed(bool clean_eof) {
        bool kill_session = false;
        std::function<void()> abort_cb;
        {
            std::lock_guard<std::mutex> lock(mutex);
            up_closed = true;
            kill_session = !download_claimed || !clean_eof;
            if (kill_session) {
                abort_cb = std::move(on_up_aborted);
            }
        }
        cv.notify_all();
        if (kill_session) {
            close_session();
            if (abort_cb) abort_cb();
            return true;
        }
        return false;
    }

    // Waits for the `stream-up` POST response lifetime: enforces `pairing_timeout`
    // while unpaired (`!download_claimed`), and wakes immediately if `up_stream`
    // resets/closes (`up_closed`) or the session finishes (`closed`).
    bool wait_stream_up_until_closed(bool& timed_out_unpaired) {
        timed_out_unpaired = false;
        std::unique_lock<std::mutex> lock(mutex);
        if (!download_claimed && !closed && !up_closed) {
            const auto deadline = created_at + pairing_timeout;
            if (!cv.wait_until(lock, deadline, [&]() {
                    return closed || up_closed || download_claimed;
                })) {
                if (!download_claimed) {
                    timed_out_unpaired = true;
                    lock.unlock();
                    close_session();
                    return false;
                }
            }
        }
        cv.wait(lock, [&]() { return closed || up_closed; });
        return !up_closed;
    }
};

}  // namespace kerlico::vless_detail
