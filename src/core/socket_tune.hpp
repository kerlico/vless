#pragma once

#include <algorithm>
#include <climits>
#include <cstddef>
#include <memory>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <thread>
#include <type_traits>
#include <utility>

namespace kerlico {

// Uniform low-latency, high-throughput, leak-resistant TCP socket tuning applied
// to all inbound-accepted and outbound-connected TCP sockets:
//   - SO_NOSIGPIPE = 1 (macOS/BSD)
//   - TCP_NODELAY = 1
//   - SO_KEEPALIVE = 1 (45s idle / 15s interval / 4 probes = ~105s dead-peer reaping)
//   - TCP_CONGESTION = "bbr" (Linux: enables kernel BBR per socket whenever
//     tcp_bbr is available, even if sysctl defaults to cubic; silently falls
//     back to kernel default if unsupported)
//   - TCP_NOTSENT_LOWAT = 128 KiB (caps kernel unsent queue bufferbloat while
//     keeping high-BDP / splice() pipelines fed)
inline void tune_tcp_socket(int fd) noexcept {
    if (fd < 0) return;
#ifdef SO_NOSIGPIPE
    int nosig = 1;
    (void)::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &nosig, sizeof(nosig));
#endif
    int nodelay = 1;
    (void)::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));

    int keepalive = 1;
    (void)::setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &keepalive, sizeof(keepalive));
#if defined(TCP_KEEPIDLE)
    int keepidle = 45;
    (void)::setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &keepidle, sizeof(keepidle));
#elif defined(TCP_KEEPALIVE)
    int keepidle = 45;
    (void)::setsockopt(fd, IPPROTO_TCP, TCP_KEEPALIVE, &keepidle, sizeof(keepidle));
#endif
#if defined(TCP_KEEPINTVL)
    int keepintvl = 15;
    (void)::setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &keepintvl, sizeof(keepintvl));
#endif
#if defined(TCP_KEEPCNT)
    int keepcnt = 4;
    (void)::setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &keepcnt, sizeof(keepcnt));
#endif

#ifdef TCP_CONGESTION
    static constexpr char kBbr[] = "bbr";
    (void)::setsockopt(fd, IPPROTO_TCP, TCP_CONGESTION, kBbr, sizeof(kBbr) - 1);
#endif
#ifdef TCP_NOTSENT_LOWAT
    int lowat = 131072;  // 128 KiB
    (void)::setsockopt(fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, &lowat, sizeof(lowat));
#endif
}

inline void set_tcp_socket_timeouts(int fd, int rcv_ms, int snd_ms) noexcept {
    if (fd < 0) return;
    struct timeval rtv{};
    if (rcv_ms > 0) {
        rtv.tv_sec = rcv_ms / 1000;
        rtv.tv_usec = static_cast<decltype(rtv.tv_usec)>((rcv_ms % 1000) * 1000);
    }
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));

    struct timeval stv{};
    if (snd_ms > 0) {
        stv.tv_sec = snd_ms / 1000;
        stv.tv_usec = static_cast<decltype(stv.tv_usec)>((snd_ms % 1000) * 1000);
    }
    (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &stv, sizeof(stv));
}

// Default 1 MiB stack for short-lived connection/relay worker threads (instead
// of Linux glibc's 8 MiB RLIMIT_STACK default), cutting virtual memory and
// Committed_AS by 8x under high concurrency while leaving >900 KiB headroom.
inline constexpr size_t kDefaultWorkerStackBytes = 1024 * 1024;

inline size_t clamp_worker_stack_bytes(size_t requested) noexcept {
    size_t min_bytes = 65536;
#ifdef PTHREAD_STACK_MIN
    const size_t sys_min = static_cast<size_t>(PTHREAD_STACK_MIN);
    if (sys_min > min_bytes) min_bytes = sys_min;
#endif
    return std::max(requested, min_bytes);
}

template <typename Fn>
inline void spawn_detached_worker(Fn&& fn,
                                  size_t stack_bytes = kDefaultWorkerStackBytes) {
    using Task = std::decay_t<Fn>;
    auto* task = new Task(std::forward<Fn>(fn));
    auto entry = +[](void* raw) -> void* {
        std::unique_ptr<Task> owned(static_cast<Task*>(raw));
        (*owned)();
        return nullptr;
    };

    pthread_attr_t attr;
    if (::pthread_attr_init(&attr) == 0) {
        (void)::pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        (void)::pthread_attr_setstacksize(&attr, clamp_worker_stack_bytes(stack_bytes));
        pthread_t tid{};
        int rc = ::pthread_create(&tid, &attr, entry, task);
        ::pthread_attr_destroy(&attr);
        if (rc == 0) return;
    }

    // Fallback if pthread_create with custom stack ever fails.
    std::unique_ptr<Task> fallback_owned(task);
    std::thread(std::move(*fallback_owned)).detach();
}

class CompactThread {
public:
    CompactThread() noexcept = default;

    template <typename Fn>
    explicit CompactThread(Fn&& fn, size_t stack_bytes = kDefaultWorkerStackBytes) {
        using Task = std::decay_t<Fn>;
        auto* task = new Task(std::forward<Fn>(fn));
        auto entry = +[](void* raw) -> void* {
            std::unique_ptr<Task> owned(static_cast<Task*>(raw));
            (*owned)();
            return nullptr;
        };

        pthread_attr_t attr;
        if (::pthread_attr_init(&attr) == 0) {
            (void)::pthread_attr_setstacksize(&attr, clamp_worker_stack_bytes(stack_bytes));
            int rc = ::pthread_create(&tid_, &attr, entry, task);
            ::pthread_attr_destroy(&attr);
            if (rc == 0) {
                has_pthread_ = true;
                return;
            }
        }
        std::unique_ptr<Task> fallback_owned(task);
        fallback_ = std::thread(std::move(*fallback_owned));
    }

    CompactThread(const CompactThread&) = delete;
    CompactThread& operator=(const CompactThread&) = delete;

    CompactThread(CompactThread&& other) noexcept
        : tid_(other.tid_),
          has_pthread_(other.has_pthread_),
          fallback_(std::move(other.fallback_)) {
        other.has_pthread_ = false;
    }

    CompactThread& operator=(CompactThread&& other) noexcept {
        if (this != &other) {
            if (joinable()) std::terminate();
            tid_ = other.tid_;
            has_pthread_ = other.has_pthread_;
            fallback_ = std::move(other.fallback_);
            other.has_pthread_ = false;
        }
        return *this;
    }

    ~CompactThread() {
        if (joinable()) std::terminate();
    }

    bool joinable() const noexcept { return has_pthread_ || fallback_.joinable(); }

    bool is_current_thread() const noexcept {
        if (has_pthread_) return ::pthread_equal(tid_, ::pthread_self()) != 0;
        return fallback_.joinable() && fallback_.get_id() == std::this_thread::get_id();
    }

    void join() {
        if (has_pthread_) {
            has_pthread_ = false;
            (void)::pthread_join(tid_, nullptr);
            return;
        }
        if (fallback_.joinable()) fallback_.join();
    }

    void detach() {
        if (has_pthread_) {
            has_pthread_ = false;
            (void)::pthread_detach(tid_);
            return;
        }
        if (fallback_.joinable()) fallback_.detach();
    }

private:
    pthread_t tid_{};
    bool has_pthread_{false};
    std::thread fallback_;
};

}  // namespace kerlico
