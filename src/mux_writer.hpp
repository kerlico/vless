#pragma once

#include "kerlico/core/fast_containers.hpp"
#include "kerlico/core/socket_tune.hpp"
#include "kerlico/outbound/outbound.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <system_error>
#include <utility>
#include <vector>

namespace kerlico::vless_detail {

// Shard callbacks may retain the queue after the carrier handler exits.
// Only the writer thread performs blocking writes.
class MuxCarrierTx {
    friend class MuxWriter;
    using Waiters = std::vector<std::function<void()>>;

public:
    explicit MuxCarrierTx(std::shared_ptr<InboundStream> stream) : carrier(std::move(stream)) {}

    bool enqueue(const uint8_t* hdr, size_t hdr_len,
                 const uint8_t* len_be2,
                 const uint8_t* payload, size_t payload_len,
                 bool is_lossy_udp) {
        if ((hdr_len > 0 && hdr == nullptr) ||
            (payload_len > 0 && payload == nullptr)) {
            return false;
        }
        const size_t extra = (len_be2 != nullptr) ? 2 : 0;
        const bool over_cap =
            hdr_len > kMuxTxHardCapBytes ||
            payload_len > kMuxTxHardCapBytes - hdr_len ||
            extra > kMuxTxHardCapBytes - hdr_len - payload_len;
        const size_t total =
            over_cap ? (kMuxTxHardCapBytes + 1) : (hdr_len + extra + payload_len);
        Waiters fail_waiters;
        {
            std::lock_guard<std::mutex> lock(mtx);
            if (stopping || failed) return false;
            if (is_lossy_udp && ring.size() + total > kMuxTxUdpDropWaterBytes) {
                return true;
            }
            if (ring.size() + total > kMuxTxHardCapBytes) {
                fail_locked(fail_waiters);
            } else {
                const bool was_empty = ring.empty();
                if (hdr_len > 0 && hdr != nullptr) ring.append(hdr, hdr_len);
                if (len_be2 != nullptr) ring.append(len_be2, 2);
                if (payload_len > 0 && payload != nullptr) {
                    ring.append(payload, payload_len);
                }
                if (was_empty) cv.notify_one();
                return true;
            }
        }
        cv.notify_all();
        if (carrier) carrier->abort();
        resume(fail_waiters);
        return false;
    }

    bool pause_if_high_water(std::function<void()> on_low_water) {
        std::lock_guard<std::mutex> lock(mtx);
        if (stopping || failed || ring.size() < kMuxTxHighWaterBytes) {
            return false;
        }
        drain_waiters.push_back(std::move(on_low_water));
        return true;
    }

private:
    static constexpr size_t kMuxTxHighWaterBytes = 1024 * 1024;
    static constexpr size_t kMuxTxLowWaterBytes = 256 * 1024;
    static constexpr size_t kMuxTxUdpDropWaterBytes = 2 * 1024 * 1024;
    static constexpr size_t kMuxTxHardCapBytes = 8 * 1024 * 1024;

    std::shared_ptr<InboundStream> carrier;
    std::mutex mtx;
    std::condition_variable cv;
    std::condition_variable done_cv;
    ContiguousByteRing ring;
    Waiters drain_waiters;
    bool stopping{false};
    bool failed{false};
    bool writer_done{false};

    // Callbacks can reenter the queue. Move them out under the mutex and
    // invoke them only after unlocking.
    static void resume(Waiters& waiters) {
        for (auto& callback : waiters) {
            if (callback) callback();
        }
    }

    void fail_locked(Waiters& waiters) {
        failed = true;
        ring.release();
        waiters.swap(drain_waiters);
    }

    void finish_writer() {
        Waiters rem_waiters;
        {
            std::lock_guard<std::mutex> lock(mtx);
            writer_done = true;
            rem_waiters.swap(drain_waiters);
        }
        done_cv.notify_all();
        resume(rem_waiters);
    }

    void writer_loop() {
        AlignedRawBuf batch(65536);
        for (;;) {
            size_t take = 0;
            Waiters to_resume;
            {
                std::unique_lock<std::mutex> lock(mtx);
                cv.wait(lock, [&]() {
                    return stopping || failed || !ring.empty();
                });
                if (failed || (stopping && ring.empty())) break;
                take = ring.pop(batch.data(), batch.capacity());
                if (ring.size() <= kMuxTxLowWaterBytes && !drain_waiters.empty()) {
                    to_resume.swap(drain_waiters);
                }
            }
            resume(to_resume);
            if (take == 0 || (carrier && carrier->write(batch.data(), take) == take)) continue;

            Waiters pending;
            {
                std::lock_guard<std::mutex> lock(mtx);
                fail_locked(pending);
            }
            if (carrier) carrier->abort();
            resume(pending);
            break;
        }
        finish_writer();
    }

    void shutdown(bool fast_abort) {
        bool need_abort = fast_abort;
        Waiters rem_waiters;
        {
            std::unique_lock<std::mutex> lock(mtx);
            stopping = true;
            if (fast_abort) {
                failed = true;
                ring.release();
            }
            cv.notify_all();
            if (!fast_abort && !writer_done) {
                if (!done_cv.wait_for(lock, std::chrono::milliseconds(250),
                                      [&]() { return writer_done; })) {
                    failed = true;
                    ring.release();
                    need_abort = true;
                }
            }
            rem_waiters.swap(drain_waiters);
        }
        if (need_abort && carrier) carrier->abort();
        resume(rem_waiters);
    }
};

// The carrier handler owns the join handle. Pending shard callbacks share
// only the queue, so they cannot keep the writer thread running at shutdown.
class MuxWriter {
public:
    MuxWriter(std::shared_ptr<InboundStream> carrier, std::atomic<bool>& stopping)
        : stopping_(stopping), queue_(std::make_shared<MuxCarrierTx>(std::move(carrier))) {
        try {
            thread_ = CompactThread([queue = queue_] { queue->writer_loop(); }, 256 * 1024);
        } catch (const std::system_error&) {
            queue_.reset();
        }
    }

    ~MuxWriter() {
        if (!queue_) return;
        queue_->shutdown(stopping_.load(std::memory_order_acquire));
        if (thread_.is_current_thread()) {
            thread_.detach();
        } else if (thread_.joinable()) {
            thread_.join();
        }
    }

    std::shared_ptr<MuxCarrierTx> queue() const { return queue_; }

private:
    const std::atomic<bool>& stopping_;
    std::shared_ptr<MuxCarrierTx> queue_;
    CompactThread thread_;
};

}  // namespace kerlico::vless_detail
