#pragma once

/// Reusable high-performance, zero-tree, low-residency C++20 data-plane
/// containers shared across Kerlico protocol engines:
///   - AlignedRawBuf: 64B-aligned byte buffer without std::vector's memset(0)
///     zero-initialization tax.
///   - SmallVec<T, InlineN>: Stack-inline uninitialized storage with rare heap
///     spill (constructing empty executes a single `size_ = 0` store).
///   - FlatHashMap<K, V, Hash, Eq>: Power-of-2 open-addressing flat hash map
///     with automatic tombstone compaction (zero per-node malloc/free).
///   - ContiguousByteRing: Power-of-2 byte ring exposing 2-span iovec views
///     for zero-copy scatter/gather I/O and hysteresis shrink.
///   - CompactWorkerPool: Bounded LIFO reusable 1 MiB-stack worker pool with
///     deterministic shutdown join.

#include "socket_tune.hpp"

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <new>
#include <sys/uio.h>
#include <type_traits>
#include <utility>
#include <vector>
#include <condition_variable>

namespace kerlico {

// ----------- 1. 64B-Aligned Uninitialized Slab ------------------------------

class AlignedRawBuf {
public:
    AlignedRawBuf() noexcept = default;
    explicit AlignedRawBuf(size_t initial_cap) { ensure_capacity(initial_cap); }

    ~AlignedRawBuf() noexcept { release(); }

    AlignedRawBuf(const AlignedRawBuf&) = delete;
    AlignedRawBuf& operator=(const AlignedRawBuf&) = delete;

    AlignedRawBuf(AlignedRawBuf&& o) noexcept : ptr_(o.ptr_), cap_(o.cap_) {
        o.ptr_ = nullptr;
        o.cap_ = 0;
    }

    AlignedRawBuf& operator=(AlignedRawBuf&& o) noexcept {
        if (this != &o) {
            release();
            ptr_ = o.ptr_;
            cap_ = o.cap_;
            o.ptr_ = nullptr;
            o.cap_ = 0;
        }
        return *this;
    }

    uint8_t* data() noexcept { return ptr_; }
    const uint8_t* data() const noexcept { return ptr_; }
    size_t capacity() const noexcept { return cap_; }
    bool empty() const noexcept { return cap_ == 0; }

    uint8_t& operator[](size_t i) noexcept { return ptr_[i]; }
    const uint8_t& operator[](size_t i) const noexcept { return ptr_[i]; }

    void ensure_capacity(size_t min_cap, size_t preserve_bytes = 0) {
        if (min_cap <= cap_) return;
        const size_t grown = (cap_ > 0) ? std::max(min_cap, cap_ * 2) : min_cap;
        const size_t aligned_cap = (grown + 63u) & ~size_t(63u);
        auto* next = static_cast<uint8_t*>(
            ::operator new[](aligned_cap, std::align_val_t{64}));
        if (preserve_bytes > 0 && ptr_ != nullptr) {
            std::memcpy(next, ptr_, std::min(preserve_bytes, cap_));
        }
        release();
        ptr_ = next;
        cap_ = aligned_cap;
    }

    void shrink_to(size_t target_cap) {
        if (cap_ <= target_cap) return;
        if (target_cap == 0) {
            release();
            return;
        }
        const size_t aligned_cap = (target_cap + 63u) & ~size_t(63u);
        if (aligned_cap >= cap_) return;
        auto* next = static_cast<uint8_t*>(
            ::operator new[](aligned_cap, std::align_val_t{64}));
        release();
        ptr_ = next;
        cap_ = aligned_cap;
    }

    void release() noexcept {
        if (ptr_ != nullptr) {
            ::operator delete[](ptr_, std::align_val_t{64});
            ptr_ = nullptr;
            cap_ = 0;
        }
    }

private:
    uint8_t* ptr_{nullptr};
    size_t cap_{0};
};

// ----------- 2. Uninitialized Stack-Inline SmallVec -------------------------

template <typename T, size_t InlineN>
class SmallVec {
public:
    static_assert(InlineN > 0, "InlineN must be > 0");

    SmallVec() noexcept = default;
    ~SmallVec() { destroy_all(); }

    SmallVec(const SmallVec&) = delete;
    SmallVec& operator=(const SmallVec&) = delete;

    T* data() noexcept {
        return heap_ != nullptr ? heap_ : reinterpret_cast<T*>(storage_);
    }
    const T* data() const noexcept {
        return heap_ != nullptr ? heap_ : reinterpret_cast<const T*>(storage_);
    }
    size_t size() const noexcept { return size_; }
    size_t capacity() const noexcept { return cap_; }
    bool empty() const noexcept { return size_ == 0; }

    T& operator[](size_t i) noexcept { return data()[i]; }
    const T& operator[](size_t i) const noexcept { return data()[i]; }
    T& back() noexcept { return data()[size_ - 1]; }
    const T& back() const noexcept { return data()[size_ - 1]; }

    T* begin() noexcept { return data(); }
    T* end() noexcept { return data() + size_; }
    const T* begin() const noexcept { return data(); }
    const T* end() const noexcept { return data() + size_; }

    void clear() noexcept {
        if constexpr (!std::is_trivially_destructible_v<T>) {
            T* p = data();
            for (size_t i = 0; i < size_; ++i) p[i].~T();
        }
        size_ = 0;
    }

    void reserve(size_t need) {
        if (need <= cap_) return;
        size_t next_cap = cap_ * 2;
        while (next_cap < need) next_cap *= 2;
        auto* next_buf = static_cast<T*>(
            ::operator new[](next_cap * sizeof(T), std::align_val_t{alignof(T)}));
        T* cur = data();
        if constexpr (std::is_trivially_copyable_v<T>) {
            if (size_ > 0) std::memcpy(next_buf, cur, size_ * sizeof(T));
        } else {
            for (size_t i = 0; i < size_; ++i) {
                new (next_buf + i) T(std::move(cur[i]));
                cur[i].~T();
            }
        }
        if (heap_ != nullptr) {
            ::operator delete[](heap_, std::align_val_t{alignof(T)});
        }
        heap_ = next_buf;
        cap_ = next_cap;
    }

    template <typename... Args>
    T& emplace_back(Args&&... args) {
        if (size_ == cap_) reserve(cap_ + 1);
        T* slot = data() + size_;
        new (slot) T(std::forward<Args>(args)...);
        ++size_;
        return *slot;
    }

    void push_back(const T& v) { emplace_back(v); }
    void push_back(T&& v) { emplace_back(std::move(v)); }

    void pop_back() noexcept {
        if (size_ == 0) return;
        --size_;
        if constexpr (!std::is_trivially_destructible_v<T>) {
            data()[size_].~T();
        }
    }

private:
    void destroy_all() noexcept {
        clear();
        if (heap_ != nullptr) {
            ::operator delete[](heap_, std::align_val_t{alignof(T)});
            heap_ = nullptr;
            cap_ = InlineN;
        }
    }

    alignas(T) unsigned char storage_[InlineN * sizeof(T)];
    T* heap_{nullptr};
    size_t size_{0};
    size_t cap_{InlineN};
};

// ----------- 3. Open-Addressing FlatHashMap ---------------------------------

template <typename K, typename V, typename Hash = std::hash<K>,
          typename Eq = std::equal_to<K>>
class FlatHashMap {
    enum class State : uint8_t { Empty = 0, Full = 1, Tomb = 2 };

    struct Slot {
        State state{State::Empty};
        alignas(std::pair<K, V>) unsigned char storage[sizeof(std::pair<K, V>)];

        std::pair<K, V>* ptr() noexcept {
            return std::launder(reinterpret_cast<std::pair<K, V>*>(storage));
        }
        const std::pair<K, V>* ptr() const noexcept {
            return std::launder(reinterpret_cast<const std::pair<K, V>*>(storage));
        }
        void destroy() noexcept {
            if (state == State::Full) {
                ptr()->~pair();
                state = State::Tomb;
            }
        }
    };

public:
    FlatHashMap() = default;
    explicit FlatHashMap(size_t initial_cap) {
        if (initial_cap > 0) rehash(next_pow2(std::max<size_t>(8, initial_cap * 2)));
    }
    ~FlatHashMap() { clear_and_free(); }

    FlatHashMap(const FlatHashMap&) = delete;
    FlatHashMap& operator=(const FlatHashMap&) = delete;

    FlatHashMap(FlatHashMap&& o) noexcept
        : slots_(o.slots_), cap_(o.cap_), size_(o.size_), tombs_(o.tombs_) {
        o.slots_ = nullptr;
        o.cap_ = 0;
        o.size_ = 0;
        o.tombs_ = 0;
    }

    FlatHashMap& operator=(FlatHashMap&& o) noexcept {
        if (this != &o) {
            clear_and_free();
            slots_ = o.slots_;
            cap_ = o.cap_;
            size_ = o.size_;
            tombs_ = o.tombs_;
            o.slots_ = nullptr;
            o.cap_ = 0;
            o.size_ = 0;
            o.tombs_ = 0;
        }
        return *this;
    }

    size_t size() const noexcept { return size_; }
    bool empty() const noexcept { return size_ == 0; }

    V* find(const K& key) noexcept {
        if (size_ == 0) return nullptr;
        const size_t mask = cap_ - 1;
        size_t idx = hash_(key) & mask;
        for (;;) {
            Slot& s = slots_[idx];
            if (s.state == State::Empty) return nullptr;
            if (s.state == State::Full && eq_(s.ptr()->first, key)) {
                return &s.ptr()->second;
            }
            idx = (idx + 1) & mask;
        }
    }

    const V* find(const K& key) const noexcept {
        if (size_ == 0) return nullptr;
        const size_t mask = cap_ - 1;
        size_t idx = hash_(key) & mask;
        for (;;) {
            const Slot& s = slots_[idx];
            if (s.state == State::Empty) return nullptr;
            if (s.state == State::Full && eq_(s.ptr()->first, key)) {
                return &s.ptr()->second;
            }
            idx = (idx + 1) & mask;
        }
    }

    template <typename... Args>
    std::pair<V*, bool> try_emplace(const K& key, Args&&... args) {
        ensure_space();
        const size_t mask = cap_ - 1;
        size_t idx = hash_(key) & mask;
        size_t first_tomb = cap_;
        for (;;) {
            Slot& s = slots_[idx];
            if (s.state == State::Empty) {
                size_t dst = (first_tomb < cap_) ? first_tomb : idx;
                if (first_tomb < cap_) --tombs_;
                new (slots_[dst].storage) std::pair<K, V>(
                    std::piecewise_construct, std::forward_as_tuple(key),
                    std::forward_as_tuple(std::forward<Args>(args)...));
                slots_[dst].state = State::Full;
                ++size_;
                return {&slots_[dst].ptr()->second, true};
            }
            if (s.state == State::Full && eq_(s.ptr()->first, key)) {
                return {&s.ptr()->second, false};
            }
            if (s.state == State::Tomb && first_tomb == cap_) {
                first_tomb = idx;
            }
            idx = (idx + 1) & mask;
        }
    }

    V& insert_or_assign(const K& key, V val) {
        auto [ptr, inserted] = try_emplace(key, std::move(val));
        if (!inserted) *ptr = std::move(val);
        return *ptr;
    }

    bool erase(const K& key) noexcept {
        if (size_ == 0) return false;
        const size_t mask = cap_ - 1;
        size_t idx = hash_(key) & mask;
        for (;;) {
            Slot& s = slots_[idx];
            if (s.state == State::Empty) return false;
            if (s.state == State::Full && eq_(s.ptr()->first, key)) {
                s.destroy();
                --size_;
                ++tombs_;
                if (cap_ >= 64 && size_ == 0) {
                    clear();
                } else if (tombs_ * 4 > cap_) {
                    rehash(cap_);
                }
                return true;
            }
            idx = (idx + 1) & mask;
        }
    }

    void clear() noexcept {
        if (!slots_) return;
        for (size_t i = 0; i < cap_; ++i) {
            if (slots_[i].state == State::Full) {
                slots_[i].ptr()->~pair();
            }
            slots_[i].state = State::Empty;
        }
        size_ = 0;
        tombs_ = 0;
    }

    template <typename Fn>
    void for_each(Fn&& fn) {
        if (!slots_ || size_ == 0) return;
        for (size_t i = 0; i < cap_; ++i) {
            if (slots_[i].state == State::Full) {
                auto* kv = slots_[i].ptr();
                fn(kv->first, kv->second);
            }
        }
    }

    template <typename Fn>
    void for_each(Fn&& fn) const {
        if (!slots_ || size_ == 0) return;
        for (size_t i = 0; i < cap_; ++i) {
            if (slots_[i].state == State::Full) {
                const auto* kv = slots_[i].ptr();
                fn(kv->first, kv->second);
            }
        }
    }

    template <typename Pred>
    void erase_if(Pred&& pred) {
        if (!slots_ || size_ == 0) return;
        for (size_t i = 0; i < cap_; ++i) {
            if (slots_[i].state == State::Full) {
                auto* kv = slots_[i].ptr();
                if (pred(kv->first, kv->second)) {
                    slots_[i].destroy();
                    --size_;
                    ++tombs_;
                }
            }
        }
        if (size_ == 0) {
            clear();
        } else if (tombs_ * 4 > cap_) {
            rehash(cap_);
        }
    }

private:
    static size_t next_pow2(size_t n) noexcept {
        size_t p = 8;
        while (p < n) p <<= 1;
        return p;
    }

    void ensure_space() {
        if (cap_ == 0) {
            rehash(16);
        } else if ((size_ + tombs_ + 1) * 10 >= cap_ * 7) {
            size_t target = (size_ * 2 >= cap_) ? (cap_ * 2) : cap_;
            rehash(std::max<size_t>(16, target));
        }
    }

    void rehash(size_t new_cap) {
        auto* next = new Slot[new_cap];
        const size_t mask = new_cap - 1;
        if (slots_ != nullptr) {
            for (size_t i = 0; i < cap_; ++i) {
                if (slots_[i].state == State::Full) {
                    auto* kv = slots_[i].ptr();
                    size_t idx = hash_(kv->first) & mask;
                    while (next[idx].state == State::Full) idx = (idx + 1) & mask;
                    new (next[idx].storage) std::pair<K, V>(std::move(*kv));
                    next[idx].state = State::Full;
                    kv->~pair();
                }
            }
            delete[] slots_;
        }
        slots_ = next;
        cap_ = new_cap;
        tombs_ = 0;
    }

    void clear_and_free() noexcept {
        if (slots_ != nullptr) {
            for (size_t i = 0; i < cap_; ++i) {
                if (slots_[i].state == State::Full) slots_[i].ptr()->~pair();
            }
            delete[] slots_;
            slots_ = nullptr;
            cap_ = 0;
            size_ = 0;
            tombs_ = 0;
        }
    }

    Slot* slots_{nullptr};
    size_t cap_{0};
    size_t size_{0};
    size_t tombs_{0};
    [[no_unique_address]] Hash hash_{};
    [[no_unique_address]] Eq eq_{};
};

// ----------- 4. Power-of-2 Zero-Init ContiguousByteRing ---------------------

class ContiguousByteRing {
public:
    ContiguousByteRing() noexcept = default;
    ~ContiguousByteRing() noexcept { release(); }

    ContiguousByteRing(const ContiguousByteRing&) = delete;
    ContiguousByteRing& operator=(const ContiguousByteRing&) = delete;

    size_t size() const noexcept { return size_; }
    size_t capacity() const noexcept { return cap_; }
    bool empty() const noexcept { return size_ == 0; }

    void append(const uint8_t* src, size_t len) {
        if (len == 0 || src == nullptr) return;
        ensure_free(len);
        const size_t mask = cap_ - 1;
        const size_t tail = (head_ + size_) & mask;
        const size_t first = std::min(len, cap_ - tail);
        std::memcpy(buf_ + tail, src, first);
        if (len > first) {
            std::memcpy(buf_, src + first, len - first);
        }
        size_ += len;
    }

    int readable_iov(struct iovec iov[2]) const noexcept {
        if (size_ == 0) return 0;
        const size_t first = std::min(size_, cap_ - head_);
        iov[0].iov_base = buf_ + head_;
        iov[0].iov_len = first;
        if (size_ > first) {
            iov[1].iov_base = buf_;
            iov[1].iov_len = size_ - first;
            return 2;
        }
        return 1;
    }

    size_t pop(uint8_t* dst, size_t cap) noexcept {
        const size_t take = std::min(cap, size_);
        if (take == 0) return 0;
        const size_t first = std::min(take, cap_ - head_);
        std::memcpy(dst, buf_ + head_, first);
        if (take > first) {
            std::memcpy(dst + first, buf_, take - first);
        }
        consume(take);
        return take;
    }

    void consume(size_t n) noexcept {
        if (n >= size_) {
            head_ = 0;
            size_ = 0;
            if (cap_ > 262144) {
                // Oversized backpressure spike (> 256 KiB): reclaim immediately
                // on empty drain so transient bursts never pin multi-MB slabs.
                shrink_to(32768);
                idle_drains_ = 0;
            } else if (cap_ > 65536 && ++idle_drains_ >= 8) {
                shrink_to(16384);
                idle_drains_ = 0;
            }
            return;
        }
        head_ = (head_ + n) & (cap_ - 1);
        size_ -= n;
    }

    void trim_if_empty(size_t max_keep_cap = 0) noexcept {
        if (size_ > 0) return;
        if (max_keep_cap == 0) {
            release();
        } else if (cap_ > max_keep_cap) {
            shrink_to(max_keep_cap);
            idle_drains_ = 0;
        }
    }

    void clear() noexcept {
        head_ = 0;
        size_ = 0;
    }

    void release() noexcept {
        if (buf_ != nullptr) {
            ::operator delete[](buf_, std::align_val_t{64});
            buf_ = nullptr;
            cap_ = 0;
            head_ = 0;
            size_ = 0;
            idle_drains_ = 0;
        }
    }

private:
    void ensure_free(size_t extra) {
        if (cap_ - size_ >= extra) return;
        size_t need = size_ + extra;
        size_t next_cap = std::max<size_t>(16384, cap_ == 0 ? 16384 : cap_ * 2);
        while (next_cap < need) next_cap <<= 1;
        auto* next = static_cast<uint8_t*>(
            ::operator new[](next_cap, std::align_val_t{64}));
        if (size_ > 0 && buf_ != nullptr) {
            const size_t first = std::min(size_, cap_ - head_);
            std::memcpy(next, buf_ + head_, first);
            if (size_ > first) {
                std::memcpy(next + first, buf_, size_ - first);
            }
        }
        if (buf_ != nullptr) {
            ::operator delete[](buf_, std::align_val_t{64});
        }
        buf_ = next;
        cap_ = next_cap;
        head_ = 0;
        idle_drains_ = 0;
    }

    void shrink_to(size_t target_cap) noexcept {
        if (cap_ <= target_cap || size_ > 0) return;
        auto* next = static_cast<uint8_t*>(
            ::operator new[](target_cap, std::align_val_t{64}));
        ::operator delete[](buf_, std::align_val_t{64});
        buf_ = next;
        cap_ = target_cap;
        head_ = 0;
    }

    uint8_t* buf_{nullptr};
    size_t cap_{0};
    size_t head_{0};
    size_t size_{0};
    uint32_t idle_drains_{0};
};

// ----------- 5. Bounded LIFO Reusable 1 MiB-Stack Worker Pool ---------------

class CompactWorkerPool {
public:
    explicit CompactWorkerPool(size_t max_workers = 64) : max_workers_(max_workers) {}

    ~CompactWorkerPool() { shutdown(); }

    CompactWorkerPool(const CompactWorkerPool&) = delete;
    CompactWorkerPool& operator=(const CompactWorkerPool&) = delete;

    size_t inflight_tasks() const noexcept {
        return inflight_.load(std::memory_order_relaxed);
    }

    void submit(std::function<void()> task) {
        if (!task) return;
        bool spawn = false;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (stopping_) return;
            inflight_.fetch_add(1, std::memory_order_relaxed);
            queue_.push_back(std::move(task));
            if (queue_.size() > idle_workers_ && total_workers_ < max_workers_) {
                ++total_workers_;
                spawn = true;
            }
        }
        if (spawn) {
            CompactThread t([this]() { worker_loop(); });
            std::lock_guard<std::mutex> lock(mu_);
            threads_.push_back(std::move(t));
        } else {
            // Use notify_all() (`pthread_cond_broadcast`) to avoid glibc 2.25..2.35
            // (RHEL 8/9, Ubuntu 20.04/22.04) `pthread_cond_signal` G1/G2 lost wakeup
            // (glibc BZ #25847) under rapid LIFO worker reuse.
            cv_.notify_all();
        }
    }

    void shutdown() {
        std::vector<CompactThread> to_join;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (stopping_) return;
            stopping_ = true;
            inflight_.fetch_sub(queue_.size(), std::memory_order_relaxed);
            queue_.clear();
            to_join.swap(threads_);
        }
        cv_.notify_all();
        for (auto& t : to_join) {
            if (t.joinable()) t.join();
        }
    }

private:
    void worker_loop() {
        for (;;) {
            std::function<void()> task;
            {
                std::unique_lock<std::mutex> lock(mu_);
                ++idle_workers_;
                cv_.wait(lock, [&]() { return stopping_ || !queue_.empty(); });
                --idle_workers_;
                if (stopping_ && queue_.empty()) return;
                // LIFO pop keeps hot stack/L1 cache on the most recently woken worker.
                task = std::move(queue_.back());
                queue_.pop_back();
            }
            if (task) task();
            inflight_.fetch_sub(1, std::memory_order_relaxed);
        }
    }

    size_t max_workers_;
    std::atomic<size_t> inflight_{0};
    std::mutex mu_;
    std::condition_variable cv_;
    bool stopping_{false};
    size_t total_workers_{0};
    size_t idle_workers_{0};
    std::vector<std::function<void()>> queue_;
    std::vector<CompactThread> threads_;
};

}  // namespace kerlico
