#pragma once

/// Opportunistic zero-idle-CPU multi-core batch AEAD helper pool ("auto-fork").
///
/// Design invariants:
///   1. Zero idle overhead: helper threads are spawned lazily (1 MiB stack via
///      CompactThread) only when a bulk crypto batch (>= min_items) arrives AND
///      spare CPU cores exist. After ~100 us without bursts, helpers sleep on
///      a condition variable at 0.00% CPU.
///   2. 1 ns saturation bypass: when all helpers are busy (multi-connection
///      core saturation) or effective_cpu_count() <= 1, `try_parallel_for`
///      checks one relaxed atomic (`idle_count_ == 0`) and runs inline on the
///      caller core with zero locks, zero queueing, and zero oversubscription.
///   3. Cgroup / CPU-quota safe: uses `sched_getaffinity` on Linux so pinned
///      containers never spawn more helpers than allowed vCPUs, and bounded
///      spin falls back to condition-variable wait if the OS preempts a worker.

#include "socket_tune.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <thread>

#if defined(__linux__)
#include <sched.h>
#endif

namespace kerlico {

inline size_t effective_cpu_count() noexcept {
    static const size_t cached = []() noexcept -> size_t {
#if defined(__linux__)
        cpu_set_t set;
        CPU_ZERO(&set);
        if (::sched_getaffinity(0, sizeof(set), &set) == 0) {
            int n = CPU_COUNT(&set);
            if (n > 0) return static_cast<size_t>(n);
        }
#endif
        unsigned int hw = std::thread::hardware_concurrency();
        return hw > 0 ? static_cast<size_t>(hw) : 4;
    }();
    return cached;
}

inline void cpu_relax_pause() noexcept {
#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__)
    __builtin_ia32_pause();
#elif defined(__aarch64__) || defined(_M_ARM64)
    asm volatile("yield" ::: "memory");
#else
    std::atomic_signal_fence(std::memory_order_seq_cst);
#endif
}

class ParallelCryptoPool {
public:
    static constexpr size_t kMaxHelpers = 8;

    static ParallelCryptoPool& instance() noexcept {
        static ParallelCryptoPool pool;
        return pool;
    }

    ParallelCryptoPool(const ParallelCryptoPool&) = delete;
    ParallelCryptoPool& operator=(const ParallelCryptoPool&) = delete;

    size_t max_helpers() const noexcept { return num_slots_; }

    /// Splits `[0, total_items)` across the caller thread and up to 2 already-idle
    /// helper threads when `total_items >= min_items`. Runs 100% inline when no
    /// helper is immediately free.
    template <typename Fn>
    void try_parallel_for(size_t total_items, size_t min_items, Fn&& fn) noexcept {
        if (total_items == 0) return;
        if (total_items < min_items || num_slots_ == 0 ||
            idle_count_.load(std::memory_order_relaxed) == 0 ||
            stopping_.load(std::memory_order_relaxed)) {
            fn(0, total_items);
            return;
        }

        // Claim up to 1 helper for 6..11 items, or up to 2 helpers for >= 12 items.
        const size_t want_helpers = (total_items >= 12 && num_slots_ >= 2) ? 2 : 1;
        size_t claimed[2]{};
        size_t n_claimed = 0;

        const size_t start_hint =
            rr_hint_.fetch_add(1, std::memory_order_relaxed) % num_slots_;
        for (size_t probe = 0; probe < num_slots_ && n_claimed < want_helpers; ++probe) {
            const size_t idx = (start_hint + probe) % num_slots_;
            WorkerSlot& slot = slots_[idx];
            if (slot.free.load(std::memory_order_relaxed) &&
                slot.free.exchange(false, std::memory_order_acquire)) {
                idle_count_.fetch_sub(1, std::memory_order_relaxed);
                claimed[n_claimed++] = idx;
            }
        }

        if (n_claimed == 0) {
            fn(0, total_items);
            return;
        }

        const size_t parts = n_claimed + 1;
        const size_t base_chunk = total_items / parts;
        const size_t rem = total_items % parts;
        // Caller takes partition 0 (gets +1 if rem > 0 so helpers never get more
        // items than caller).
        const size_t caller_end = base_chunk + (rem > 0 ? 1 : 0);
        size_t cursor = caller_end;

        using FnRef = std::remove_reference_t<Fn>;
        FnRef* fn_ptr = &fn;

        size_t dispatched = 0;
        for (size_t h = 0; h < n_claimed; ++h) {
            const size_t idx = claimed[h];
            WorkerSlot& slot = slots_[idx];
            const size_t chunk = base_chunk + ((h + 1) < rem ? 1 : 0);
            if (!ensure_started(idx, slot) || chunk == 0) {
                // Fallback if thread creation failed or shutting down: release slot
                // and fold remaining range into caller after dispatching prior slots.
                slot.free.store(true, std::memory_order_release);
                idle_count_.fetch_add(1, std::memory_order_relaxed);
                continue;
            }
            slot.fn_ctx = static_cast<void*>(fn_ptr);
            slot.fn_call = &invoke_range<FnRef>;
            slot.begin = cursor;
            slot.end = cursor + chunk;
            cursor += chunk;
            slot.done.store(false, std::memory_order_relaxed);
            slot.caller_waiting.store(false, std::memory_order_relaxed);

            slot.has_work.store(true, std::memory_order_seq_cst);
            std::atomic_thread_fence(std::memory_order_seq_cst);
            if (slot.sleeping.load(std::memory_order_seq_cst)) {
                std::lock_guard<std::mutex> lk(slot.mu);
                slot.cv.notify_all();
            }
            claimed[dispatched++] = idx;
        }

        // Execute caller's primary slice (and any undispatched tail if thread spawn failed).
        fn(0, caller_end);
        if (cursor < total_items) {
            fn(cursor, total_items);
        }

        // Join dispatched helpers: brief pause-spin, then condition-variable fallback
        // so cgroup CPU throttling never wastes quota busy-spinning.
        for (size_t h = 0; h < dispatched; ++h) {
            WorkerSlot& slot = slots_[claimed[h]];
            bool finished = slot.done.load(std::memory_order_acquire);
            if (!finished) {
                for (uint32_t spin = 0; spin < 2048; ++spin) {
                    if (slot.done.load(std::memory_order_acquire)) {
                        finished = true;
                        break;
                    }
                    cpu_relax_pause();
                }
            }
            if (!finished) {
                std::unique_lock<std::mutex> lk(slot.mu);
                slot.caller_waiting.store(true, std::memory_order_seq_cst);
                std::atomic_thread_fence(std::memory_order_seq_cst);
                if (!slot.done.load(std::memory_order_seq_cst)) {
                    slot.done_cv.wait(lk, [&]() {
                        return slot.done.load(std::memory_order_seq_cst);
                    });
                }
                slot.caller_waiting.store(false, std::memory_order_relaxed);
            }
            slot.free.store(true, std::memory_order_release);
            idle_count_.fetch_add(1, std::memory_order_relaxed);
        }
    }

private:
    struct alignas(64) WorkerSlot {
        std::atomic<bool> free{true};
        std::atomic<bool> has_work{false};
        std::atomic<bool> sleeping{false};
        std::atomic<bool> done{true};
        std::atomic<bool> caller_waiting{false};

        void* fn_ctx{nullptr};
        void (*fn_call)(void*, size_t, size_t) noexcept {nullptr};
        size_t begin{0};
        size_t end{0};

        bool started{false};
        std::mutex mu;
        std::condition_variable cv;
        std::condition_variable done_cv;
        CompactThread thread;
    };

    template <typename FnRef>
    static void invoke_range(void* ctx, size_t b, size_t e) noexcept {
        (*static_cast<FnRef*>(ctx))(b, e);
    }

    ParallelCryptoPool() noexcept {
        const size_t cpus = effective_cpu_count();
        num_slots_ = (cpus > 1) ? std::min<size_t>(cpus - 1, kMaxHelpers) : 0;
        idle_count_.store(num_slots_, std::memory_order_relaxed);
    }

    ~ParallelCryptoPool() {
        stopping_.store(true, std::memory_order_seq_cst);
        for (size_t i = 0; i < num_slots_; ++i) {
            WorkerSlot& slot = slots_[i];
            std::lock_guard<std::mutex> lk(slot.mu);
            slot.cv.notify_all();
        }
        for (size_t i = 0; i < num_slots_; ++i) {
            WorkerSlot& slot = slots_[i];
            if (slot.thread.joinable()) {
                slot.thread.join();
            }
        }
    }

    bool ensure_started(size_t idx, WorkerSlot& slot) noexcept {
        if (slot.started) return !stopping_.load(std::memory_order_relaxed);
        if (stopping_.load(std::memory_order_relaxed)) return false;
        try {
            slot.thread = CompactThread([this, idx]() { worker_loop(idx); });
            slot.started = true;
            return true;
        } catch (...) {
            return false;
        }
    }

    void worker_loop(size_t idx) noexcept {
        WorkerSlot& slot = slots_[idx];
        for (;;) {
            bool got = false;
            // ~100 us hot spin keeps back-to-back burst latency at ~25 ns without syscalls.
            for (uint32_t spin = 0; spin < 4096; ++spin) {
                if (slot.has_work.exchange(false, std::memory_order_acquire)) {
                    got = true;
                    break;
                }
                if (stopping_.load(std::memory_order_relaxed)) break;
                cpu_relax_pause();
            }

            if (!got) {
                std::unique_lock<std::mutex> lk(slot.mu);
                slot.sleeping.store(true, std::memory_order_seq_cst);
                std::atomic_thread_fence(std::memory_order_seq_cst);
                if (!slot.has_work.exchange(false, std::memory_order_seq_cst)) {
                    slot.cv.wait(lk, [&]() {
                        return slot.has_work.load(std::memory_order_seq_cst) ||
                               stopping_.load(std::memory_order_seq_cst);
                    });
                    slot.sleeping.store(false, std::memory_order_relaxed);
                    if (!slot.has_work.exchange(false, std::memory_order_acquire)) {
                        if (stopping_.load(std::memory_order_relaxed)) return;
                        continue;
                    }
                } else {
                    slot.sleeping.store(false, std::memory_order_relaxed);
                }
            }

            slot.fn_call(slot.fn_ctx, slot.begin, slot.end);
            slot.done.store(true, std::memory_order_seq_cst);
            std::atomic_thread_fence(std::memory_order_seq_cst);
            if (slot.caller_waiting.load(std::memory_order_seq_cst)) {
                std::lock_guard<std::mutex> lk(slot.mu);
                slot.done_cv.notify_all();
            }
        }
    }

    size_t num_slots_{0};
    alignas(64) std::atomic<size_t> idle_count_{0};
    alignas(64) std::atomic<size_t> rr_hint_{0};
    std::atomic<bool> stopping_{false};
    std::array<WorkerSlot, kMaxHelpers> slots_{};
};

}  // namespace kerlico
