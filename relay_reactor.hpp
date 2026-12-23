#pragma once

/// Event-driven, threadless 4-shard I/O reactor for Kerlico VLESS data plane
/// (TCP/Vision + REALITY, XHTTP H2 + REALITY, and CommandMux TCP substreams):
///   - macOS / BSD: `kqueue` edge/level event dispatch with 256 KiB per-shard
///     reusable `AlignedRawBuf` scratch + 64 KiB 4-slot TLS 1.3 `readv` slab.
///   - Linux: Zero-dependency native `<linux/io_uring.h>` backend (`SINGLE_ISSUER
///     | COOP_TASKRUN` initialized inside each shard thread, zero `epoll_ctl`
///     syscalls) with automatic seamless fallback to `epoll` (`KERLICO_NO_URING=1`
///     or older kernels / container `seccomp`), PLUS a per-shard reusable 256 KiB
///     non-blocking `::splice()` pipe for Vision `kCommandDirect` zero-copy
///     forwarding with ZERO per-connection pipes and ZERO per-connection threads!

#include "../../core/fast_containers.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <functional>
#include <memory>
#include <mutex>
#include <poll.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>
#include <vector>

#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__)
#define KERLICO_VLESS_USE_KQUEUE 1
#include <sys/event.h>
#elif defined(__linux__)
#define KERLICO_VLESS_USE_KQUEUE 0
#include <sys/epoll.h>
#if __has_include(<linux/io_uring.h>)
#define KERLICO_VLESS_HAS_URING 1
#include <linux/io_uring.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#ifndef MAP_POPULATE
#define MAP_POPULATE 0
#endif
#else
#define KERLICO_VLESS_HAS_URING 0
#endif
#else
#define KERLICO_VLESS_USE_KQUEUE 0
#define KERLICO_VLESS_HAS_URING 0
#endif

namespace kerlico::vless {

inline constexpr uint32_t kEvRead = 1u << 0;
inline constexpr uint32_t kEvWrite = 1u << 1;
inline constexpr uint32_t kEvErr = 1u << 2;

inline int64_t reactor_now_ms() noexcept {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

inline int vless_send_flags() noexcept {
#ifdef MSG_NOSIGNAL
    return MSG_NOSIGNAL | MSG_DONTWAIT;
#else
    return MSG_DONTWAIT;
#endif
}

inline void set_nonblocking_fd(int fd) noexcept {
    if (fd < 0) return;
    int fl = ::fcntl(fd, F_GETFL, 0);
    if (fl >= 0 && (fl & O_NONBLOCK) == 0) {
        (void)::fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    }
}

class VlessRelayShard;

// Base class for any session hosted on a `VlessRelayShard` (TCP/Vision pair,
// XHTTP H2 connection, Mux carrier, etc.). All callbacks execute strictly on
// the owning shard thread — zero cross-thread locks needed on the data path!
struct ReactorSession : public std::enable_shared_from_this<ReactorSession> {
    virtual ~ReactorSession() = default;
    virtual void on_attach(VlessRelayShard& shard, int64_t now_ms) noexcept = 0;
    virtual void on_timer(VlessRelayShard& shard, int64_t now_ms) noexcept = 0;
    virtual void force_close(VlessRelayShard& shard) noexcept = 0;

    void* owner_tag{nullptr};
    size_t shard_session_idx{SIZE_MAX};
    bool closed{false};
};

using FdEventFn = void (*)(void* ctx, int fd, uint32_t events, int64_t now_ms,
                           VlessRelayShard& shard) noexcept;

#if defined(__linux__) && KERLICO_VLESS_HAS_URING
// Minimal zero-dependency Linux io_uring poller (SINGLE_ISSUER | COOP_TASKRUN).
// Strictly adheres to docs/optimization.md §6.4:
//   - init() MUST be called on the shard worker thread.
//   - wake_pipe_[0] MUST use IORING_OP_POLL_ADD(POLLIN), never IORING_OP_READ.
class VlessPollUring {
public:
    static constexpr uint32_t kSetupCoopTaskrun = (1u << 8);
    static constexpr uint32_t kSetupSingleIssuer = (1u << 12);
    static constexpr uint32_t kSetupDeferTaskrun = (1u << 13);
    static constexpr uint32_t kPollAddMulti = (1u << 0);
    static constexpr uint32_t kCqeFMore = (1u << 1);
    static constexpr uint32_t kFeatSingleMmap = (1u << 0);
    static constexpr uint32_t kFeatExtArg = (1u << 8);
    static constexpr uint32_t kEnterGetevents = (1u << 0);
    static constexpr uint32_t kEnterExtArg = (1u << 3);

    VlessPollUring() noexcept = default;
    ~VlessPollUring() noexcept { close(); }

    VlessPollUring(const VlessPollUring&) = delete;
    VlessPollUring& operator=(const VlessPollUring&) = delete;

    bool available() const noexcept { return ring_fd_ >= 0; }
    bool poll_multi_supported() const noexcept { return poll_multi_supported_; }
    void disable_poll_multi() noexcept { poll_multi_supported_ = false; }
    uint32_t pending_sqes() const noexcept { return pending_sqes_; }
    bool cqe_ready() const noexcept {
        return ring_fd_ >= 0 &&
               cq_head_->load(std::memory_order_relaxed) !=
                   cq_tail_->load(std::memory_order_acquire);
    }

    bool init(uint32_t entries = 512) noexcept {
        if (const char* no = std::getenv("KERLICO_NO_URING");
            no != nullptr && no[0] != '\0' && no[0] != '0') {
            return false;
        }
        const uint32_t flag_sets[] = {
            kSetupSingleIssuer | kSetupDeferTaskrun,
            kSetupSingleIssuer | kSetupCoopTaskrun,
            kSetupCoopTaskrun,
            0u,
        };
        const uint32_t sizes[] = {entries, 256u, 64u};
        io_uring_params p{};
        int fd = -1;
        for (uint32_t sz : sizes) {
            for (uint32_t fl : flag_sets) {
                std::memset(&p, 0, sizeof(p));
                p.flags = fl;
                fd = static_cast<int>(::syscall(__NR_io_uring_setup, sz, &p));
                if (fd >= 0) break;
                if (errno == ENOSYS || errno == EPERM) return false;
            }
            if (fd >= 0) break;
        }
        if (fd < 0) return false;

        sq_ring_sz_ = p.sq_off.array + p.sq_entries * sizeof(uint32_t);
        cq_ring_sz_ = p.cq_off.cqes + p.cq_entries * sizeof(io_uring_cqe);
        single_mmap_ = (p.features & kFeatSingleMmap) != 0;
        ext_arg_ = (p.features & kFeatExtArg) != 0;
        if (single_mmap_) {
            const size_t max_sz = std::max(sq_ring_sz_, cq_ring_sz_);
            sq_ring_sz_ = max_sz;
            cq_ring_sz_ = max_sz;
        }
        sq_ptr_ = ::mmap(nullptr, sq_ring_sz_, PROT_READ | PROT_WRITE,
                         MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_SQ_RING);
        if (sq_ptr_ == MAP_FAILED) {
            sq_ptr_ = nullptr;
            ::close(fd);
            return false;
        }
        if (single_mmap_) {
            cq_ptr_ = sq_ptr_;
        } else {
            cq_ptr_ = ::mmap(nullptr, cq_ring_sz_, PROT_READ | PROT_WRITE,
                             MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_CQ_RING);
            if (cq_ptr_ == MAP_FAILED) {
                cq_ptr_ = nullptr;
                ::munmap(sq_ptr_, sq_ring_sz_);
                sq_ptr_ = nullptr;
                ::close(fd);
                return false;
            }
        }
        sqes_sz_ = p.sq_entries * sizeof(io_uring_sqe);
        sqes_ = static_cast<io_uring_sqe*>(
            ::mmap(nullptr, sqes_sz_, PROT_READ | PROT_WRITE,
                   MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_SQES));
        if (sqes_ == MAP_FAILED) {
            sqes_ = nullptr;
            if (!single_mmap_ && cq_ptr_) ::munmap(cq_ptr_, cq_ring_sz_);
            ::munmap(sq_ptr_, sq_ring_sz_);
            sq_ptr_ = cq_ptr_ = nullptr;
            ::close(fd);
            return false;
        }

        ring_fd_ = fd;
        auto* sqb = static_cast<uint8_t*>(sq_ptr_);
        auto* cqb = static_cast<uint8_t*>(cq_ptr_);
        sq_head_ = reinterpret_cast<std::atomic<uint32_t>*>(sqb + p.sq_off.head);
        sq_tail_ = reinterpret_cast<std::atomic<uint32_t>*>(sqb + p.sq_off.tail);
        sq_mask_ = *reinterpret_cast<uint32_t*>(sqb + p.sq_off.ring_mask);
        sq_entries_ = *reinterpret_cast<uint32_t*>(sqb + p.sq_off.ring_entries);
        sq_array_ = reinterpret_cast<uint32_t*>(sqb + p.sq_off.array);

        cq_head_ = reinterpret_cast<std::atomic<uint32_t>*>(cqb + p.cq_off.head);
        cq_tail_ = reinterpret_cast<std::atomic<uint32_t>*>(cqb + p.cq_off.tail);
        cq_mask_ = *reinterpret_cast<uint32_t*>(cqb + p.cq_off.ring_mask);
        cqes_ = reinterpret_cast<io_uring_cqe*>(cqb + p.cq_off.cqes);
        local_sq_tail_ = sq_tail_->load(std::memory_order_relaxed);
        return true;
    }

    void close() noexcept {
        if (sqes_ != nullptr) {
            ::munmap(sqes_, sqes_sz_);
            sqes_ = nullptr;
        }
        if (!single_mmap_ && cq_ptr_ != nullptr) {
            ::munmap(cq_ptr_, cq_ring_sz_);
        }
        if (sq_ptr_ != nullptr) {
            ::munmap(sq_ptr_, sq_ring_sz_);
        }
        sq_ptr_ = cq_ptr_ = nullptr;
        if (ring_fd_ >= 0) {
            ::close(ring_fd_);
            ring_fd_ = -1;
        }
    }

    io_uring_sqe* get_sqe() noexcept {
        uint32_t head = sq_head_->load(std::memory_order_acquire);
        if (local_sq_tail_ - head >= sq_entries_) {
            submit_now();
            head = sq_head_->load(std::memory_order_acquire);
            if (local_sq_tail_ - head >= sq_entries_) return nullptr;
        }
        const uint32_t idx = local_sq_tail_ & sq_mask_;
        sq_array_[idx] = idx;
        ++local_sq_tail_;
        ++pending_sqes_;
        io_uring_sqe* sqe = &sqes_[idx];
        std::memset(sqe, 0, sizeof(*sqe));
        return sqe;
    }

    bool prep_poll_add(int fd, uint32_t poll_mask, uint64_t user_data,
                       bool multishot = false) noexcept {
        io_uring_sqe* sqe = get_sqe();
        if (!sqe) return false;
        sqe->opcode = IORING_OP_POLL_ADD;
        sqe->fd = fd;
        sqe->poll32_events = poll_mask;
        sqe->len = (multishot && poll_multi_supported_) ? kPollAddMulti : 0u;
        sqe->user_data = user_data;
        return true;
    }

    bool prep_poll_remove(uint64_t target_user_data) noexcept {
        io_uring_sqe* sqe = get_sqe();
        if (!sqe) return false;
        sqe->opcode = IORING_OP_POLL_REMOVE;
        sqe->addr = target_user_data;
        sqe->user_data = kIgnoreUserData;
        return true;
    }

    void submit_now() noexcept {
        if (pending_sqes_ == 0) return;
        sq_tail_->store(local_sq_tail_, std::memory_order_release);
        const uint32_t to_submit = pending_sqes_;
        pending_sqes_ = 0;
        for (;;) {
            long r = ::syscall(__NR_io_uring_enter, ring_fd_, to_submit, 0u, 0u,
                               nullptr, 0u);
            if (r >= 0 || errno != EINTR) break;
        }
    }

    // Submits pending SQEs and waits for at least 1 CQE (or `timeout_ms` timeout;
    // `timeout_ms == 0` performs a non-blocking submit + reap of deferred task_work).
    template <typename Fn>
    size_t submit_and_wait(int timeout_ms, Fn&& on_cqe) noexcept {
        uint32_t c_head = cq_head_->load(std::memory_order_relaxed);
        uint32_t c_tail = cq_tail_->load(std::memory_order_acquire);
        if (timeout_ms == 0) {
            if (pending_sqes_ > 0 || c_head == c_tail) {
                sq_tail_->store(local_sq_tail_, std::memory_order_release);
                const uint32_t to_submit = pending_sqes_;
                pending_sqes_ = 0;
                for (;;) {
                    long r = ::syscall(__NR_io_uring_enter, ring_fd_, to_submit, 0u,
                                       kEnterGetevents, nullptr, 0u);
                    if (r >= 0 || errno != EINTR) break;
                }
                c_tail = cq_tail_->load(std::memory_order_acquire);
            }
        } else if (c_head == c_tail) {
            if (ext_arg_) {
                sq_tail_->store(local_sq_tail_, std::memory_order_release);
                const uint32_t to_submit = pending_sqes_;
                pending_sqes_ = 0;
                struct {
                    int64_t tv_sec;
                    long long tv_nsec;
                } ts{timeout_ms / 1000, static_cast<long long>(timeout_ms % 1000) * 1000000LL};
                struct {
                    uint64_t sigmask;
                    uint32_t sigmask_sz;
                    uint32_t pad;
                    uint64_t ts;
                } arg{0, 0, 0, reinterpret_cast<uint64_t>(&ts)};
                for (;;) {
                    long r = ::syscall(__NR_io_uring_enter, ring_fd_, to_submit, 1u,
                                       kEnterGetevents | kEnterExtArg, &arg,
                                       static_cast<size_t>(sizeof(arg)));
                    if (r >= 0 || (errno != EINTR && errno != ETIME)) break;
                    if (errno == ETIME) break;
                }
            } else {
                struct {
                    int64_t tv_sec;
                    long long tv_nsec;
                } ts{timeout_ms / 1000, static_cast<long long>(timeout_ms % 1000) * 1000000LL};
                if (io_uring_sqe* tsqe = get_sqe()) {
                    tsqe->opcode = IORING_OP_TIMEOUT;
                    tsqe->addr = reinterpret_cast<uint64_t>(&ts);
                    tsqe->len = 1;
                    tsqe->user_data = kIgnoreUserData;
                }
                sq_tail_->store(local_sq_tail_, std::memory_order_release);
                const uint32_t to_submit = pending_sqes_;
                pending_sqes_ = 0;
                for (;;) {
                    long r = ::syscall(__NR_io_uring_enter, ring_fd_, to_submit, 1u,
                                       kEnterGetevents, nullptr, 0u);
                    if (r >= 0 || errno != EINTR) break;
                }
            }
            c_tail = cq_tail_->load(std::memory_order_acquire);
        } else if (pending_sqes_ > 0) {
            submit_now();
            c_tail = cq_tail_->load(std::memory_order_acquire);
        }

        // Batch-advance cq_head ONCE per drained wave (eliminates per-CQE atomic store).
        size_t count = 0;
        while (c_head != c_tail) {
            const uint32_t batch_end = c_tail;
            while (c_head != batch_end) {
                const io_uring_cqe cqe = cqes_[c_head & cq_mask_];
                ++c_head;
                ++count;
                if (cqe.user_data != kIgnoreUserData) {
                    on_cqe(cqe.user_data, cqe.res, cqe.flags);
                }
            }
            cq_head_->store(c_head, std::memory_order_release);
            c_tail = cq_tail_->load(std::memory_order_acquire);
        }
        return count;
    }

    static constexpr uint64_t kIgnoreUserData = UINT64_MAX;
    static constexpr uint64_t kWakeUserData = UINT64_MAX - 1;

private:
    int ring_fd_{-1};
    bool single_mmap_{false};
    bool ext_arg_{false};
    bool poll_multi_supported_{true};
    void* sq_ptr_{nullptr};
    void* cq_ptr_{nullptr};
    size_t sq_ring_sz_{0};
    size_t cq_ring_sz_{0};
    io_uring_sqe* sqes_{nullptr};
    size_t sqes_sz_{0};
    std::atomic<uint32_t>* sq_head_{nullptr};
    std::atomic<uint32_t>* sq_tail_{nullptr};
    uint32_t sq_mask_{0};
    uint32_t sq_entries_{0};
    uint32_t* sq_array_{nullptr};
    std::atomic<uint32_t>* cq_head_{nullptr};
    std::atomic<uint32_t>* cq_tail_{nullptr};
    uint32_t cq_mask_{0};
    io_uring_cqe* cqes_{nullptr};
    uint32_t local_sq_tail_{0};
    uint32_t pending_sqes_{0};
};
#endif

class VlessRelayShard {
public:
    static constexpr size_t kScratchSize = 256 * 1024;
    // 4 × (5B TLS hdr + 16384B payload + 17B ct+tag) = 4 × 16406 = 65624B
    static constexpr size_t kTlsRecordSlotSize = 5 + 16384 + 17;
    static constexpr size_t kTlsBatchSlots = 4;
    static constexpr size_t kTlsTxBufSize = kTlsRecordSlotSize * kTlsBatchSlots;

    VlessRelayShard() = default;
    ~VlessRelayShard() { stop(); }

    VlessRelayShard(const VlessRelayShard&) = delete;
    VlessRelayShard& operator=(const VlessRelayShard&) = delete;

    bool start() {
        if (started_.exchange(true)) return true;
        if (::pipe(wake_pipe_) != 0) {
            started_.store(false);
            return false;
        }
        set_nonblocking_fd(wake_pipe_[0]);
        set_nonblocking_fd(wake_pipe_[1]);
#if KERLICO_VLESS_USE_KQUEUE
        kq_fd_ = ::kqueue();
        if (kq_fd_ < 0) {
            ::close(wake_pipe_[0]);
            ::close(wake_pipe_[1]);
            wake_pipe_[0] = wake_pipe_[1] = -1;
            started_.store(false);
            return false;
        }
        struct kevent kev;
        EV_SET(&kev, wake_pipe_[0], EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, nullptr);
        (void)::kevent(kq_fd_, &kev, 1, nullptr, 0, nullptr);
#elif defined(__linux__)
        ep_fd_ = ::epoll_create1(EPOLL_CLOEXEC);
        if (ep_fd_ < 0) {
            ::close(wake_pipe_[0]);
            ::close(wake_pipe_[1]);
            wake_pipe_[0] = wake_pipe_[1] = -1;
            started_.store(false);
            return false;
        }
        epoll_event ev{};
        ev.events = EPOLLIN;
        ev.data.fd = wake_pipe_[0];
        (void)::epoll_ctl(ep_fd_, EPOLL_CTL_ADD, wake_pipe_[0], &ev);
        if (::pipe2(splice_pipe_, O_CLOEXEC | O_NONBLOCK) == 0) {
            (void)::fcntl(splice_pipe_[0], F_SETPIPE_SZ, 262144);
        } else {
            splice_pipe_[0] = splice_pipe_[1] = -1;
        }
#endif
        thread_ = CompactThread([this]() { run_loop(); });
        return true;
    }

    void stop() {
        if (!started_.exchange(false)) return;
        stopping_.store(true, std::memory_order_release);
        wake();
        if (thread_.joinable()) {
            thread_.join();
        }
#if KERLICO_VLESS_USE_KQUEUE
        if (kq_fd_ >= 0) {
            ::close(kq_fd_);
            kq_fd_ = -1;
        }
#elif defined(__linux__)
        if (ep_fd_ >= 0) {
            ::close(ep_fd_);
            ep_fd_ = -1;
        }
        if (splice_pipe_[0] >= 0) {
            ::close(splice_pipe_[0]);
            splice_pipe_[0] = -1;
        }
        if (splice_pipe_[1] >= 0) {
            ::close(splice_pipe_[1]);
            splice_pipe_[1] = -1;
        }
#endif
        if (wake_pipe_[0] >= 0) {
            ::close(wake_pipe_[0]);
            wake_pipe_[0] = -1;
        }
        if (wake_pipe_[1] >= 0) {
            ::close(wake_pipe_[1]);
            wake_pipe_[1] = -1;
        }
    }

    // Thread-safe: posts a new session to this shard.
    void post_attach(std::shared_ptr<ReactorSession> sess) {
        if (!sess || stopping_.load(std::memory_order_acquire)) return;
        {
            std::lock_guard<std::mutex> lock(ops_mu_);
            pending_attaches_.push_back(std::move(sess));
        }
        wake();
    }

    // Thread-safe: posts an arbitrary closure to execute on this shard thread.
    void post_task(std::function<void(VlessRelayShard&)> fn) {
        if (!fn || stopping_.load(std::memory_order_acquire)) return;
        {
            std::lock_guard<std::mutex> lock(ops_mu_);
            pending_tasks_.push_back(std::move(fn));
        }
        wake();
    }

    // Thread-safe synchronous barrier: forces closure of every session whose
    // `owner_tag == owner` and blocks until all fds & destructors have completed.
    void close_owner_sync(void* owner) {
        if (!started_.load(std::memory_order_acquire) ||
            stopping_.load(std::memory_order_acquire)) {
            return;
        }
        std::mutex done_mu;
        std::condition_variable done_cv;
        bool done = false;
        post_task([owner, &done_mu, &done_cv, &done](VlessRelayShard& sh) {
            sh.close_owner_on_shard(owner);
            {
                std::lock_guard<std::mutex> lk(done_mu);
                done = true;
            }
            done_cv.notify_one();
        });
        std::unique_lock<std::mutex> lk(done_mu);
        done_cv.wait(lk, [&]() { return done || stopping_.load(std::memory_order_acquire); });
    }

    // --- Shard-thread-only API ---

    uint8_t* scratch_buf() noexcept {
        if (scratch_.empty()) scratch_.ensure_capacity(kScratchSize);
        return scratch_.data();
    }

    uint8_t* tls_tx_buf() noexcept {
        if (tls_tx_.empty()) tls_tx_.ensure_capacity(kTlsTxBufSize);
        return tls_tx_.data();
    }

#ifdef __linux__
    int splice_pipe_read() const noexcept { return splice_pipe_[0]; }
    int splice_pipe_write() const noexcept { return splice_pipe_[1]; }
#endif

    void add_fd(int fd, uint32_t mask, void* ctx, FdEventFn fn) {
        if (fd < 0) return;
        FdSlot slot;
        slot.fd = fd;
        slot.desired_mask = mask;
        slot.ctx = ctx;
        slot.fn = fn;
        fd_map_.insert_or_assign(fd, slot);
        apply_fd_mask(*fd_map_.find(fd), /*is_new=*/true);
    }

    void mod_fd(int fd, uint32_t mask) {
        FdSlot* slot = fd_map_.find(fd);
        if (!slot) return;
        if (slot->desired_mask == mask) return;
        slot->desired_mask = mask;
        apply_fd_mask(*slot, /*is_new=*/false);
    }

    void del_fd(int fd) {
        FdSlot* slot = fd_map_.find(fd);
        if (!slot) return;
#if KERLICO_VLESS_USE_KQUEUE
        struct kevent kevs[2];
        int n = 0;
        if (slot->kqueue_mask & kEvRead) {
            EV_SET(&kevs[n++], fd, EVFILT_READ, EV_DELETE, 0, 0, nullptr);
        }
        if (slot->kqueue_mask & kEvWrite) {
            EV_SET(&kevs[n++], fd, EVFILT_WRITE, EV_DELETE, 0, 0, nullptr);
        }
        if (n > 0) (void)::kevent(kq_fd_, kevs, n, nullptr, 0, nullptr);
#elif defined(__linux__)
#if KERLICO_VLESS_HAS_URING
        if (use_uring_) {
            if (slot->uring_read_armed) {
                (void)uring_.prep_poll_remove(make_ud(slot->read_gen, false, fd));
                slot->uring_read_armed = false;
            }
            if (slot->uring_write_armed) {
                (void)uring_.prep_poll_remove(make_ud(slot->write_gen, true, fd));
                slot->uring_write_armed = false;
            }
        } else
#endif
        {
            (void)::epoll_ctl(ep_fd_, EPOLL_CTL_DEL, fd, nullptr);
        }
#endif
        fd_map_.erase(fd);
    }

    void detach_session(ReactorSession* sess) noexcept {
        if (!sess) return;
        sess->closed = true;
        const size_t idx = sess->shard_session_idx;
        if (idx < sessions_.size() && sessions_[idx].get() == sess) {
            dead_sessions_.push_back(std::move(sessions_[idx]));
            if (idx + 1 < sessions_.size()) {
                sessions_[idx] = std::move(sessions_.back());
                sessions_[idx]->shard_session_idx = idx;
            }
            sessions_.pop_back();
        }
        sess->shard_session_idx = SIZE_MAX;
    }

    // Shard-thread-only: requeues an fd whose bounded read loop hit its round cap
    // so persistent edge-triggered IORING_POLL_ADD_MULTI never stalls on residual
    // kernel socket bytes.
    void requeue_read(int fd) noexcept {
#if defined(__linux__) && KERLICO_VLESS_HAS_URING
        if (!use_uring_ || fd < 0) return;
        for (size_t i = 0; i < carry_reads_.size(); ++i) {
            if (carry_reads_[i] == fd) return;
        }
        carry_reads_.push_back(fd);
#else
        (void)fd;
#endif
    }

    // Registers a session for post-tick deferred flush (e.g. H2 multi-stream cork).
    void schedule_tick_flush(void* ctx, void (*fn)(void*, VlessRelayShard&) noexcept) {
        for (size_t i = 0; i < tick_flushes_.size(); ++i) {
            if (tick_flushes_[i].ctx == ctx && tick_flushes_[i].fn == fn) return;
        }
        tick_flushes_.push_back(TickFlush{ctx, fn});
    }

private:
    struct FdSlot {
        int fd{-1};
        uint32_t desired_mask{0};
        uint32_t kqueue_mask{0};
        uint32_t read_gen{0};
        uint32_t write_gen{0};
        bool uring_read_armed{false};
        bool uring_write_armed{false};
        void* ctx{nullptr};
        FdEventFn fn{nullptr};
    };

    struct TickFlush {
        void* ctx{nullptr};
        void (*fn)(void*, VlessRelayShard&) noexcept {nullptr};
    };

    uint32_t alloc_gen() noexcept {
        uint32_t g = (++next_gen_) & 0x7FFFFFFFu;
        if (g == 0 || g == 0x7FFFFFFFu) {
            next_gen_ = 1;
            g = 1;
        }
        return g;
    }

    static uint64_t make_ud(uint32_t gen, bool is_write, int fd) noexcept {
        return (static_cast<uint64_t>(gen) << 33) |
               (is_write ? (1ULL << 32) : 0ULL) |
               static_cast<uint32_t>(fd);
    }

    void wake() noexcept {
        if (wake_pending_.exchange(true, std::memory_order_acq_rel)) return;
        const uint8_t b = 1;
        ssize_t r = ::write(wake_pipe_[1], &b, 1);
        (void)r;
    }

    void drain_wake_pipe() noexcept {
        wake_pending_.store(false, std::memory_order_release);
        uint8_t buf[64];
        while (::read(wake_pipe_[0], buf, sizeof(buf)) > 0) {}
    }

    void apply_fd_mask(FdSlot& slot, bool is_new) noexcept {
#if KERLICO_VLESS_USE_KQUEUE
        (void)is_new;
        struct kevent kevs[2];
        int n = 0;
        const bool want_r = (slot.desired_mask & kEvRead) != 0;
        const bool has_r = (slot.kqueue_mask & kEvRead) != 0;
        if (want_r && !has_r) {
            EV_SET(&kevs[n++], slot.fd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, nullptr);
        } else if (!want_r && has_r) {
            EV_SET(&kevs[n++], slot.fd, EVFILT_READ, EV_DELETE, 0, 0, nullptr);
        }
        const bool want_w = (slot.desired_mask & kEvWrite) != 0;
        const bool has_w = (slot.kqueue_mask & kEvWrite) != 0;
        if (want_w && !has_w) {
            EV_SET(&kevs[n++], slot.fd, EVFILT_WRITE, EV_ADD | EV_ENABLE, 0, 0, nullptr);
        } else if (!want_w && has_w) {
            EV_SET(&kevs[n++], slot.fd, EVFILT_WRITE, EV_DELETE, 0, 0, nullptr);
        }
        if (n > 0) {
            (void)::kevent(kq_fd_, kevs, n, nullptr, 0, nullptr);
            slot.kqueue_mask = slot.desired_mask;
        }
#elif defined(__linux__)
#if KERLICO_VLESS_HAS_URING
        if (use_uring_) {
            (void)is_new;
            // Keep read (persistent POLL_ADD_MULTI) and write (one-shot POLLOUT)
            // completely independent so toggling kEvWrite during backpressure
            // never cancels and recreates the persistent read poll.
            const bool want_r = (slot.desired_mask & kEvRead) != 0;
            const bool want_w = (slot.desired_mask & kEvWrite) != 0;
            if (want_r && !slot.uring_read_armed) {
                slot.read_gen = alloc_gen();
                if (uring_.prep_poll_add(slot.fd, POLLIN,
                                         make_ud(slot.read_gen, false, slot.fd),
                                         /*multishot=*/true)) {
                    slot.uring_read_armed = true;
                }
            } else if (!want_r && slot.uring_read_armed) {
                (void)uring_.prep_poll_remove(
                    make_ud(slot.read_gen, false, slot.fd));
                slot.uring_read_armed = false;
            }
            if (want_w && !slot.uring_write_armed) {
                slot.write_gen = alloc_gen();
                if (uring_.prep_poll_add(slot.fd, POLLOUT,
                                         make_ud(slot.write_gen, true, slot.fd),
                                         /*multishot=*/false)) {
                    slot.uring_write_armed = true;
                }
            } else if (!want_w && slot.uring_write_armed) {
                (void)uring_.prep_poll_remove(
                    make_ud(slot.write_gen, true, slot.fd));
                slot.uring_write_armed = false;
            }
            return;
        }
#endif
        epoll_event ev{};
        ev.data.fd = slot.fd;
        if (slot.desired_mask & kEvRead) ev.events |= EPOLLIN;
        if (slot.desired_mask & kEvWrite) ev.events |= EPOLLOUT;
        int op = is_new ? EPOLL_CTL_ADD : EPOLL_CTL_MOD;
        if (::epoll_ctl(ep_fd_, op, slot.fd, &ev) != 0 && !is_new && errno == ENOENT) {
            (void)::epoll_ctl(ep_fd_, EPOLL_CTL_ADD, slot.fd, &ev);
        }
#endif
    }

    void close_owner_on_shard(void* owner) noexcept {
        // Iterate backwards because force_close() calls detach_session().
        for (size_t i = sessions_.size(); i > 0; --i) {
            auto s = sessions_[i - 1];
            if (s && s->owner_tag == owner) {
                s->force_close(*this);
            }
        }
    }

    void drain_pending_ops(int64_t now_ms) {
        std::vector<std::shared_ptr<ReactorSession>> attaches;
        std::vector<std::function<void(VlessRelayShard&)>> tasks;
        {
            std::lock_guard<std::mutex> lock(ops_mu_);
            attaches.swap(pending_attaches_);
            tasks.swap(pending_tasks_);
        }
        for (auto& s : attaches) {
            if (!s) continue;
            s->shard_session_idx = sessions_.size();
            sessions_.push_back(s);
            s->on_attach(*this, now_ms);
        }
        for (auto& t : tasks) {
            if (t) t(*this);
        }
    }

    void flush_tick() noexcept {
        if (!tick_flushes_.empty()) {
            for (size_t i = 0; i < tick_flushes_.size(); ++i) {
                tick_flushes_[i].fn(tick_flushes_[i].ctx, *this);
            }
            tick_flushes_.clear();
        }
        if (!dead_sessions_.empty()) {
            dead_sessions_.clear();
        }
    }

    void sweep_timers(int64_t now_ms) noexcept {
        if (now_ms - last_timer_ms_ < 1000) return;
        last_timer_ms_ = now_ms;
        for (size_t i = sessions_.size(); i > 0; --i) {
            if (i - 1 >= sessions_.size()) continue;
            auto s = sessions_[i - 1];
            if (s && !s->closed) {
                s->on_timer(*this, now_ms);
            }
        }
    }

    void run_loop() {
#if defined(__linux__) && KERLICO_VLESS_HAS_URING
        // Rule #1 (docs/optimization.md §6.4): SINGLE_ISSUER MUST be initialized
        // inside the exact shard worker thread that calls io_uring_enter!
        use_uring_ = uring_.init(512);
        if (use_uring_) {
            (void)uring_.prep_poll_add(wake_pipe_[0], POLLIN,
                                       VlessPollUring::kWakeUserData,
                                       /*multishot=*/true);
        }
#endif
        last_timer_ms_ = reactor_now_ms();

#if KERLICO_VLESS_USE_KQUEUE
        struct kevent events[64];
        while (!stopping_.load(std::memory_order_acquire)) {
            struct timespec ts{1, 0};
            int n = ::kevent(kq_fd_, nullptr, 0, events, 64, &ts);
            const int64_t now_ms = reactor_now_ms();
            if (n > 0) {
                bool woke = false;
                for (int i = 0; i < n; ++i) {
                    const int fd = static_cast<int>(events[i].ident);
                    if (fd == wake_pipe_[0]) {
                        woke = true;
                        continue;
                    }
                    FdSlot* slot = fd_map_.find(fd);
                    if (!slot || !slot->fn) continue;
                    uint32_t ev_mask = 0;
                    if (events[i].filter == EVFILT_READ) ev_mask |= kEvRead;
                    if (events[i].filter == EVFILT_WRITE) ev_mask |= kEvWrite;
                    if (events[i].flags & (EV_EOF | EV_ERROR)) ev_mask |= kEvErr;
                    slot->fn(slot->ctx, fd, ev_mask, now_ms, *this);
                }
                if (woke) {
                    drain_wake_pipe();
                    drain_pending_ops(now_ms);
                }
                flush_tick();
            }
            sweep_timers(now_ms);
        }
#elif defined(__linux__)
#if KERLICO_VLESS_HAS_URING
        if (use_uring_) {
            uint32_t carry_streak = 0;
            while (!stopping_.load(std::memory_order_acquire)) {
                bool woke = false;
                bool wake_needs_rearm = false;
                int64_t now_ms = 0;
                SmallVec<int, 32> serviced_reads;

                auto on_cqe = [&](uint64_t ud, int32_t res, uint32_t flags) noexcept {
                    if (now_ms == 0) now_ms = reactor_now_ms();
                    const bool has_more = (flags & VlessPollUring::kCqeFMore) != 0;
                    if (ud == VlessPollUring::kWakeUserData) {
                        if (res == -EINVAL && uring_.poll_multi_supported()) {
                            uring_.disable_poll_multi();
                            wake_needs_rearm = true;
                            return;
                        }
                        woke = true;
                        if (!has_more) wake_needs_rearm = true;
                        return;
                    }
                    const int fd = static_cast<int>(ud & 0xFFFFFFFFu);
                    const bool is_write = ((ud >> 32) & 1ULL) != 0;
                    const uint32_t gen = static_cast<uint32_t>(ud >> 33);
                    FdSlot* slot = fd_map_.find(fd);
                    if (!slot) return;
                    if (is_write) {
                        if (slot->write_gen != gen) return;
                        if (!has_more) slot->uring_write_armed = false;
                    } else {
                        if (slot->read_gen != gen) return;
                        if (res == -EINVAL && uring_.poll_multi_supported()) {
                            uring_.disable_poll_multi();
                            slot->uring_read_armed = false;
                            if (slot->desired_mask & kEvRead) {
                                slot->read_gen = alloc_gen();
                                if (uring_.prep_poll_add(
                                        fd, POLLIN,
                                        make_ud(slot->read_gen, false, fd),
                                        false)) {
                                    slot->uring_read_armed = true;
                                }
                            }
                            return;
                        }
                        if (!has_more) slot->uring_read_armed = false;
                    }
                    if (res < 0) {
                        if (res == -ECANCELED) return;
                        if (slot->fn) slot->fn(slot->ctx, fd, kEvErr, now_ms, *this);
                    } else {
                        uint32_t ev_mask = 0;
                        if (res & POLLIN) {
                            ev_mask |= kEvRead;
                            serviced_reads.push_back(fd);
                        }
                        if (res & POLLOUT) ev_mask |= kEvWrite;
                        if (res & (POLLERR | POLLHUP | POLLNVAL)) ev_mask |= kEvErr;
                        if (slot->fn) slot->fn(slot->ctx, fd, ev_mask, now_ms, *this);
                    }
                    if (!has_more) {
                        if (FdSlot* live = fd_map_.find(fd); live) {
                            apply_fd_mask(*live, /*is_new=*/false);
                        }
                    }
                };

                if (!carry_reads_.empty()) {
                    SmallVec<int, 32> batch;
                    for (size_t i = 0; i < carry_reads_.size(); ++i) {
                        batch.push_back(carry_reads_[i]);
                    }
                    carry_reads_.clear();
                    ++carry_streak;
                    if (carry_streak >= 4u || uring_.pending_sqes() > 0 ||
                        uring_.cqe_ready()) {
                        carry_streak = 0;
                        uring_.submit_and_wait(0, on_cqe);
                    }
                    if (now_ms == 0) now_ms = reactor_now_ms();
                    for (size_t i = 0; i < batch.size(); ++i) {
                        const int cfd = batch[i];
                        bool already_serviced = false;
                        for (size_t j = 0; j < serviced_reads.size(); ++j) {
                            if (serviced_reads[j] == cfd) {
                                already_serviced = true;
                                break;
                            }
                        }
                        if (already_serviced) continue;
                        FdSlot* slot = fd_map_.find(cfd);
                        if (slot && (slot->desired_mask & kEvRead) != 0 && slot->fn) {
                            slot->fn(slot->ctx, cfd, kEvRead, now_ms, *this);
                        }
                    }
                } else {
                    carry_streak = 0;
                    uring_.submit_and_wait(1000, on_cqe);
                }

                if (now_ms == 0) now_ms = reactor_now_ms();
                if (woke) {
                    drain_wake_pipe();
                    drain_pending_ops(now_ms);
                }
                if (wake_needs_rearm) {
                    (void)uring_.prep_poll_add(wake_pipe_[0], POLLIN,
                                               VlessPollUring::kWakeUserData,
                                               /*multishot=*/true);
                }
                flush_tick();
                sweep_timers(now_ms);
            }
            // Close all remaining sessions before closing io_uring on this thread.
            while (!sessions_.empty()) {
                auto s = sessions_.back();
                s->force_close(*this);
            }
            uring_.close();
            return;
        }
#endif
        epoll_event events[64];
        while (!stopping_.load(std::memory_order_acquire)) {
            int n = ::epoll_wait(ep_fd_, events, 64, 1000);
            const int64_t now_ms = reactor_now_ms();
            if (n > 0) {
                bool woke = false;
                for (int i = 0; i < n; ++i) {
                    const int fd = events[i].data.fd;
                    if (fd == wake_pipe_[0]) {
                        woke = true;
                        continue;
                    }
                    FdSlot* slot = fd_map_.find(fd);
                    if (!slot || !slot->fn) continue;
                    uint32_t ev_mask = 0;
                    if (events[i].events & EPOLLIN) ev_mask |= kEvRead;
                    if (events[i].events & EPOLLOUT) ev_mask |= kEvWrite;
                    if (events[i].events & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) ev_mask |= kEvErr;
                    slot->fn(slot->ctx, fd, ev_mask, now_ms, *this);
                }
                if (woke) {
                    drain_wake_pipe();
                    drain_pending_ops(now_ms);
                }
                flush_tick();
            }
            sweep_timers(now_ms);
        }
#endif
        while (!sessions_.empty()) {
            auto s = sessions_.back();
            s->force_close(*this);
        }
    }

    std::atomic<bool> started_{false};
    std::atomic<bool> stopping_{false};
    std::atomic<bool> wake_pending_{false};
    int wake_pipe_[2]{-1, -1};
#if KERLICO_VLESS_USE_KQUEUE
    int kq_fd_{-1};
#elif defined(__linux__)
    int ep_fd_{-1};
    int splice_pipe_[2]{-1, -1};
#if KERLICO_VLESS_HAS_URING
    VlessPollUring uring_;
    bool use_uring_{false};
    SmallVec<int, 32> carry_reads_;
#endif
#endif
    CompactThread thread_;
    std::mutex ops_mu_;
    std::vector<std::shared_ptr<ReactorSession>> pending_attaches_;
    std::vector<std::function<void(VlessRelayShard&)>> pending_tasks_;

    FlatHashMap<int, FdSlot> fd_map_;
    std::vector<std::shared_ptr<ReactorSession>> sessions_;
    std::vector<std::shared_ptr<ReactorSession>> dead_sessions_;
    SmallVec<TickFlush, 16> tick_flushes_;
    AlignedRawBuf scratch_;
    AlignedRawBuf tls_tx_;
    uint32_t next_gen_{0};
    int64_t last_timer_ms_{0};
};

// Process-wide lazily-started 4-shard event-driven reactor shared across all
// VlessInbound instances.
class VlessRelayReactor {
public:
    static constexpr size_t kNumShards = 4;

    static VlessRelayReactor& instance() {
        static VlessRelayReactor reactor;
        return reactor;
    }

    VlessRelayShard& shard_for(uintptr_t key) {
        ensure_started();
        // Mix key bits for uniform shard distribution.
        key ^= key >> 16;
        key *= 0x45d9f3bu;
        key ^= key >> 16;
        return shards_[key % kNumShards];
    }

    VlessRelayShard& next_shard() {
        ensure_started();
        const size_t idx = rr_.fetch_add(1, std::memory_order_relaxed) % kNumShards;
        return shards_[idx];
    }

    void close_owner_sync(void* owner) {
        if (!started_.load(std::memory_order_acquire)) return;
        for (size_t i = 0; i < kNumShards; ++i) {
            shards_[i].close_owner_sync(owner);
        }
    }

private:
    VlessRelayReactor() = default;
    ~VlessRelayReactor() {
        for (size_t i = 0; i < kNumShards; ++i) {
            shards_[i].stop();
        }
    }

    void ensure_started() {
        if (started_.load(std::memory_order_acquire)) return;
        std::lock_guard<std::mutex> lock(init_mu_);
        if (started_.load(std::memory_order_relaxed)) return;
        for (size_t i = 0; i < kNumShards; ++i) {
            (void)shards_[i].start();
        }
        started_.store(true, std::memory_order_release);
    }

    std::mutex init_mu_;
    std::atomic<bool> started_{false};
    std::atomic<size_t> rr_{0};
    VlessRelayShard shards_[kNumShards];
};

}  // namespace kerlico::vless
