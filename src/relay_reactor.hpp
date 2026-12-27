#pragma once

/// Event-driven, threadless 4-shard I/O reactor for Kerlico VLESS data plane
/// (TCP/Vision + REALITY, XHTTP H2 + REALITY, and CommandMux TCP/UDP substreams):
///   - macOS / BSD: `kqueue` event dispatch with 256 KiB per-shard reusable
///     `AlignedRawBuf` scratch + 64 KiB 4-slot TLS 1.3 `readv` slab.
///   - Linux: Zero-dependency native `<linux/io_uring.h>` **True Proactor**
///     engine (`SINGLE_ISSUER | DEFER_TASKRUN` initialized inside each shard
///     thread):
///       * `IORING_REGISTER_FILES` (Fixed Files / Direct Descriptors, zero
///         per-I/O atomic `fget`/`fput`)
///       * `IORING_REGISTER_PBUF_RING` + `IORING_OP_RECV | IORING_RECV_MULTISHOT`
///         with 64B headroom + 16384B payload + 64B tailroom for 100% in-place
///         TLS 1.3 sealing & zero `::recv()` syscalls
///       * Asynchronous `IORING_OP_SEND` directly out of owned PBUF_RING slots
///         (zero `::send()`, zero `memcpy`, auto-recycled on CQE completion)
///       * `IOSQE_IO_LINK` chained `IORING_OP_SPLICE` pairs for Vision
///         `kCommandDirect` zero-copy forwarding inside the kernel
///     with 100% seamless automatic fallback to `POLL_ADD_MULTI` / `epoll` on
///     `KERLICO_NO_URING=1`, older kernels (`< 6.0`), or container `seccomp`.

#include "kerlico/core/fast_containers.hpp"
#include "kerlico/core/parallel_crypto.hpp"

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
#include <system_error>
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
inline constexpr uint32_t kEvCloseOnly = 1u << 3;
inline constexpr uint16_t kNoPbufBid = 0xFFFFu;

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

inline int vless_async_send_flags() noexcept {
#ifdef MSG_NOSIGNAL
    return MSG_NOSIGNAL;
#else
    return 0;
#endif
}

inline bool set_nonblocking_fd(int fd) noexcept {
    if (fd < 0) return false;
    int fl = ::fcntl(fd, F_GETFL, 0);
    return fl >= 0 && ((fl & O_NONBLOCK) != 0 || ::fcntl(fd, F_SETFL, fl | O_NONBLOCK) == 0);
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
    bool closing_owner{false};
};

template <typename Session, typename Shard>
inline void flush_tcp_tick(Session& session, Shard& shard) noexcept {
    if (session.closed) return;
    session.kick_client_tx(shard);
    const bool had_target_work = !session.target_tx_idle();
    session.kick_target_tx(shard);
    session.maybe_finish_or_update(shard);
    // Draining here removes the target POLLOUT that would resume the uplink.
    // A multishot POLLIN need not fire again for bytes already in the socket.
    if (had_target_work && !session.closed && session.target_tx_idle() &&
        !session.client_eof_ && !shard.is_proactor_recv_fd(session.client_fd_)) {
        shard.requeue_read(session.client_fd_);
    }
}

using FdEventFn = void (*)(void* ctx, int fd, uint32_t events, int64_t now_ms,
                           VlessRelayShard& shard) noexcept;

// Proactor multishot-recv callback:
//   - `buf_data` points to `pbuf[bid] + kPbufHeadroom` (64B headroom before,
//     64B tailroom after `buf_data + 16384`).
//   - `res > 0`: received bytes; `res == 0`: EOF; `res < 0`: `-errno`.
//   - Return `true` to immediately recycle `bid` back to PBUF_RING;
//     return `false` if ownership of `bid` was retained/transferred (session
//     MUST either pass `bid` to `submit_proactor_send_pbuf` or call
//     `recycle_pbuf(bid)` on teardown).
using ProactorRecvFn = bool (*)(void* ctx, int fd, uint8_t* buf_data,
                                int32_t res, uint16_t bid, int64_t now_ms,
                                VlessRelayShard& shard) noexcept;

// Proactor async-send completion callback (`res >= 0` total bytes written,
// or `< 0` on fatal send error). Owned PBUF `bid` (if any) is already recycled.
using ProactorSendFn = void (*)(void* ctx, int fd, int32_t res, int64_t now_ms,
                                VlessRelayShard& shard) noexcept;

// Proactor linked-splice completion callback:
//   - `pulled`: bytes spliced from `src_fd` into the pipe (0 on EOF or EAGAIN).
//   - `pipe_rem`: residual bytes still in `pipe_rd` if `dst_fd` returned EAGAIN
//     or partial write (session MUST drain `pipe_rem` from `pipe_rd` inside
//     this callback before returning so the pipe is returned empty to the pool!).
using ProactorSpliceFn = void (*)(void* ctx, int src_fd, int dst_fd,
                                  int32_t pulled, int pipe_rd, uint32_t pipe_rem,
                                  bool eof, bool err, int64_t now_ms,
                                  VlessRelayShard& shard) noexcept;

#if defined(__linux__) && KERLICO_VLESS_HAS_URING
// Zero-dependency Linux 6.x True Proactor io_uring engine:
//   - SINGLE_ISSUER | DEFER_TASKRUN (init() MUST run on the shard thread!)
//   - Sparse Fixed File table (IORING_REGISTER_FILES + FILES_UPDATE)
//   - Provided Buffer Ring (IORING_REGISTER_PBUF_RING) for zero-syscall
//     multishot IORING_OP_RECV + in-place TLS 1.3 sealing + async IORING_OP_SEND
//   - Linked IORING_OP_SPLICE pairs for Vision kCommandDirect zero-copy relay
class VlessProactorUring {
public:
    static constexpr uint32_t kSetupCoopTaskrun = (1u << 8);
    static constexpr uint32_t kSetupSingleIssuer = (1u << 12);
    static constexpr uint32_t kSetupDeferTaskrun = (1u << 13);

    static constexpr uint8_t kSqeFixedFile = (1u << 0);
    static constexpr uint8_t kSqeIoLink = (1u << 2);
    static constexpr uint8_t kSqeIoHardlink = (1u << 3);
    static constexpr uint8_t kSqeBufferSelect = (1u << 5);

    static constexpr uint32_t kPollAddMulti = (1u << 0);
    static constexpr uint16_t kRecvSendPollFirst = (1u << 0);
    static constexpr uint16_t kRecvMultishot = (1u << 1);

    static constexpr uint32_t kCqeFBuffer = (1u << 0);
    static constexpr uint32_t kCqeFMore = (1u << 1);
    static constexpr uint32_t kCqeFNotif = (1u << 3);
    static constexpr uint32_t kCqeBufferShift = 16u;

    static constexpr uint32_t kFeatSingleMmap = (1u << 0);
    static constexpr uint32_t kFeatExtArg = (1u << 8);
    static constexpr uint32_t kEnterGetevents = (1u << 0);
    static constexpr uint32_t kEnterExtArg = (1u << 3);

    static constexpr uint32_t kRegFiles = 2u;
    static constexpr uint32_t kRegFilesUpdate = 6u;
    static constexpr uint32_t kRegPbufRing = 22u;
    static constexpr uint32_t kUnregPbufRing = 23u;

    static constexpr uint8_t kOpPollAdd = 6u;
    static constexpr uint8_t kOpPollRemove = 7u;
    static constexpr uint8_t kOpSendmsg = 9u;
    static constexpr uint8_t kOpTimeout = 11u;
    static constexpr uint8_t kOpAsyncCancel = 14u;
    static constexpr uint8_t kOpSend = 26u;
    static constexpr uint8_t kOpRecv = 27u;

    static constexpr uint32_t kMaxFixedFiles = 1024u;
    // Single 1 MiB provided buffer ring per shard:
    // 64 × 16512B = 1032 KiB (exact 16384B TLS 1.3 plaintext record, 0 split
    // records, supports 16-slot 256 KiB parallel-AEAD waves!).
    static constexpr uint16_t kBufGroupMain = 0u;
    static constexpr uint32_t kPbufCount = 64u;
    static constexpr uint32_t kPbufMask = kPbufCount - 1u;
    static constexpr uint32_t kPbufHeadroom = 64u;
    static constexpr uint32_t kPbufDataLen = 16384u;
    static constexpr uint32_t kPbufTailroom = 64u;
    static constexpr uint32_t kPbufStride = kPbufHeadroom + kPbufDataLen + kPbufTailroom;

    static constexpr uint64_t kIgnoreUserData = UINT64_MAX;
    static constexpr uint64_t kWakeUserData = UINT64_MAX - 1;

    struct UringBuf {
        uint64_t addr;
        uint32_t len;
        uint16_t bid;
        uint16_t resv;
    };
    struct UringBufRing {
        union {
            struct {
                uint64_t resv1;
                uint32_t resv2;
                uint16_t resv3;
                uint16_t tail;
            };
            UringBuf bufs[1];
        };
    };
    struct UringBufReg {
        uint64_t ring_addr;
        uint32_t ring_entries;
        uint16_t bgid;
        uint16_t flags;
        uint64_t resv[3];
    };
    struct UringFilesUpdate {
        uint32_t offset;
        uint32_t resv;
        uint64_t fds;
    };

    VlessProactorUring() noexcept = default;
    ~VlessProactorUring() noexcept { close(); }

    VlessProactorUring(const VlessProactorUring&) = delete;
    VlessProactorUring& operator=(const VlessProactorUring&) = delete;

    bool available() const noexcept { return ring_fd_ >= 0; }
    bool poll_multi_supported() const noexcept { return poll_multi_supported_; }
    void disable_poll_multi() noexcept { poll_multi_supported_ = false; }
    bool pbuf_ready() const noexcept { return pbuf_ready_ && recv_multi_supported_; }
    void disable_recv_multi() noexcept { recv_multi_supported_ = false; }
    bool fixed_files_ready() const noexcept { return fixed_files_ready_; }
    uint32_t pending_sqes() const noexcept { return pending_sqes_; }

    bool cqe_ready() const noexcept {
        return ring_fd_ >= 0 &&
               cq_head_->load(std::memory_order_relaxed) !=
                   cq_tail_->load(std::memory_order_acquire);
    }

    uint8_t* pbuf_data(uint16_t bid) noexcept {
        return pbuf_slab_ + static_cast<size_t>(bid) * kPbufStride + kPbufHeadroom;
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

        // Do not register fixed files (`IORING_REGISTER_FILES`). On Linux 6.x,
        // `IORING_REGISTER_FILES_UPDATE` rotates `io_rsrc_node` onto
        // `ctx->rsrc_ref_list` and drains `fput()` in strict FIFO order; any
        // long-lived multishot POLL_ADD (such as `wake_pipe_[0]`) or RECV pins
        // the head node forever and leaks every closed socket in kernel slab.
        init_pbuf_ring();
        return true;
    }

    void close() noexcept {
        if (ring_fd_ >= 0 && pbuf_ready_) {
            UringBufReg reg{};
            reg.bgid = kBufGroupMain;
            (void)::syscall(__NR_io_uring_register, ring_fd_, kUnregPbufRing,
                            &reg, 1u);
            pbuf_ready_ = false;
        }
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
        if (pbuf_ring_ != nullptr) {
            ::munmap(pbuf_ring_, pbuf_ring_sz_);
            pbuf_ring_ = nullptr;
        }
        if (pbuf_slab_ != nullptr) {
            ::munmap(pbuf_slab_, pbuf_slab_sz_);
            pbuf_slab_ = nullptr;
        }
        fixed_files_ready_ = false;
        fixed_free_top_ = 0;
    }

    int register_fixed_fd(int raw_fd) noexcept {
        if (!fixed_files_ready_ || raw_fd < 0 || fixed_free_top_ == 0) return -1;
        const uint32_t idx = fixed_free_[--fixed_free_top_];
        int fds[1] = {raw_fd};
        UringFilesUpdate upd{idx, 0u, reinterpret_cast<uint64_t>(fds)};
        long r = ::syscall(__NR_io_uring_register, ring_fd_, kRegFilesUpdate,
                           &upd, 1u);
        if (r < 0) {
            fixed_free_[fixed_free_top_++] = idx;
            return -1;
        }
        return static_cast<int>(idx);
    }

    void unregister_fixed_fd(int fixed_idx) noexcept {
        if (!fixed_files_ready_ || fixed_idx < 0 ||
            static_cast<uint32_t>(fixed_idx) >= kMaxFixedFiles) {
            return;
        }
        int fds[1] = {-1};
        UringFilesUpdate upd{static_cast<uint32_t>(fixed_idx), 0u,
                             reinterpret_cast<uint64_t>(fds)};
        (void)::syscall(__NR_io_uring_register, ring_fd_, kRegFilesUpdate,
                        &upd, 1u);
        fixed_free_[fixed_free_top_++] = static_cast<uint32_t>(fixed_idx);
    }

    void recycle_pbuf(uint16_t bid) noexcept {
        if (!pbuf_ready_ || bid >= kPbufCount) return;
        UringBuf& b = pbuf_ring_->bufs[pbuf_tail_ & kPbufMask];
        // NEVER overwrite `b.resv` because `bufs[0].resv` overlays `ring->tail`!
        b.addr = reinterpret_cast<uint64_t>(pbuf_data(bid));
        b.len = kPbufDataLen;
        b.bid = bid;
        ++pbuf_tail_;
        pbuf_dirty_ = true;
    }

    void commit_pbuf_tail() noexcept {
        if (!pbuf_dirty_ || !pbuf_ready_) return;
        __atomic_store_n(&pbuf_ring_->tail, pbuf_tail_, __ATOMIC_RELEASE);
        pbuf_dirty_ = false;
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

    bool prep_poll_add(int fd, int fixed_idx, uint32_t poll_mask,
                       uint64_t user_data, bool multishot = false) noexcept {
        io_uring_sqe* sqe = get_sqe();
        if (!sqe) return false;
        sqe->opcode = kOpPollAdd;
        sqe->flags = (fixed_idx >= 0) ? kSqeFixedFile : 0u;
        sqe->fd = (fixed_idx >= 0) ? fixed_idx : fd;
        sqe->poll32_events = poll_mask;
        sqe->len = (multishot && poll_multi_supported_) ? kPollAddMulti : 0u;
        sqe->user_data = user_data;
        return true;
    }

    bool prep_poll_remove(uint64_t target_user_data) noexcept {
        io_uring_sqe* sqe = get_sqe();
        if (!sqe) return false;
        sqe->opcode = kOpPollRemove;
        sqe->addr = target_user_data;
        sqe->user_data = kIgnoreUserData;
        return true;
    }

    bool prep_cancel_ud(uint64_t target_user_data) noexcept {
        io_uring_sqe* sqe = get_sqe();
        if (!sqe) return false;
        sqe->opcode = kOpAsyncCancel;
        sqe->addr = target_user_data;
        sqe->user_data = kIgnoreUserData;
        return true;
    }

    bool prep_recv_multishot(int fd, int fixed_idx, uint16_t bgid,
                             uint64_t user_data) noexcept {
        if (!pbuf_ready()) return false;
        io_uring_sqe* sqe = get_sqe();
        if (!sqe) return false;
        sqe->opcode = kOpRecv;
        sqe->flags = static_cast<uint8_t>(
            kSqeBufferSelect | ((fixed_idx >= 0) ? kSqeFixedFile : 0u));
        sqe->ioprio = static_cast<uint16_t>(kRecvMultishot | kRecvSendPollFirst);
        sqe->fd = (fixed_idx >= 0) ? fixed_idx : fd;
        sqe->addr = 0;
        sqe->len = 0;
        sqe->buf_group = bgid;
        sqe->user_data = user_data;
        return true;
    }

    bool prep_send(int fd, int fixed_idx, const void* buf, uint32_t len,
                   int msg_flags, uint64_t user_data) noexcept {
        io_uring_sqe* sqe = get_sqe();
        if (!sqe) return false;
        sqe->opcode = kOpSend;
        sqe->flags = (fixed_idx >= 0) ? kSqeFixedFile : 0u;
        sqe->fd = (fixed_idx >= 0) ? fixed_idx : fd;
        sqe->addr = reinterpret_cast<uint64_t>(buf);
        sqe->len = len;
        sqe->msg_flags = static_cast<uint32_t>(msg_flags);
        sqe->user_data = user_data;
        return true;
    }

    bool prep_sendmsg(int fd, int fixed_idx, const struct msghdr* msg,
                      int msg_flags, uint64_t user_data) noexcept {
        io_uring_sqe* sqe = get_sqe();
        if (!sqe) return false;
        sqe->opcode = kOpSendmsg;
        sqe->flags = (fixed_idx >= 0) ? kSqeFixedFile : 0u;
        sqe->fd = (fixed_idx >= 0) ? fixed_idx : fd;
        sqe->addr = reinterpret_cast<uint64_t>(msg);
        sqe->len = 1;
        sqe->msg_flags = static_cast<uint32_t>(msg_flags);
        sqe->user_data = user_data;
        return true;
    }

    void submit_now() noexcept {
        if (pending_sqes_ == 0) {
            commit_pbuf_tail();
            return;
        }
        sq_tail_->store(local_sq_tail_, std::memory_order_release);
        const uint32_t to_submit = pending_sqes_;
        pending_sqes_ = 0;
        for (;;) {
            long r = ::syscall(__NR_io_uring_enter, ring_fd_, to_submit, 0u, 0u,
                               nullptr, 0u);
            if (r >= 0 || errno != EINTR) break;
        }
        commit_pbuf_tail();
    }

    template <typename Fn>
    size_t submit_and_wait(int timeout_ms, Fn&& on_cqe) noexcept {
        commit_pbuf_tail();
        uint32_t c_head = cq_head_->load(std::memory_order_relaxed);
        uint32_t c_tail = cq_tail_->load(std::memory_order_acquire);
        if (timeout_ms == 0) {
            if (pending_sqes_ > 0 || c_head == c_tail) {
                sq_tail_->store(local_sq_tail_, std::memory_order_release);
                const uint32_t to_submit = pending_sqes_;
                pending_sqes_ = 0;
                for (;;) {
                    long r = ::syscall(__NR_io_uring_enter, ring_fd_, to_submit,
                                       0u, kEnterGetevents, nullptr, 0u);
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
                } ts{timeout_ms / 1000,
                     static_cast<long long>(timeout_ms % 1000) * 1000000LL};
                struct {
                    uint64_t sigmask;
                    uint32_t sigmask_sz;
                    uint32_t pad;
                    uint64_t ts;
                } arg{0, 0, 0, reinterpret_cast<uint64_t>(&ts)};
                for (;;) {
                    long r = ::syscall(__NR_io_uring_enter, ring_fd_, to_submit,
                                       1u, kEnterGetevents | kEnterExtArg, &arg,
                                       static_cast<size_t>(sizeof(arg)));
                    if (r >= 0 || (errno != EINTR && errno != ETIME)) break;
                    if (errno == ETIME) break;
                }
            } else {
                struct {
                    int64_t tv_sec;
                    long long tv_nsec;
                } ts{timeout_ms / 1000,
                     static_cast<long long>(timeout_ms % 1000) * 1000000LL};
                if (io_uring_sqe* tsqe = get_sqe()) {
                    tsqe->opcode = kOpTimeout;
                    tsqe->addr = reinterpret_cast<uint64_t>(&ts);
                    tsqe->len = 1;
                    tsqe->user_data = kIgnoreUserData;
                }
                sq_tail_->store(local_sq_tail_, std::memory_order_release);
                const uint32_t to_submit = pending_sqes_;
                pending_sqes_ = 0;
                for (;;) {
                    long r = ::syscall(__NR_io_uring_enter, ring_fd_, to_submit,
                                       1u, kEnterGetevents, nullptr, 0u);
                    if (r >= 0 || errno != EINTR) break;
                }
            }
            c_tail = cq_tail_->load(std::memory_order_acquire);
        } else if (pending_sqes_ > 0) {
            submit_now();
            c_tail = cq_tail_->load(std::memory_order_acquire);
        }

        size_t count = 0;
        if (c_head != c_tail) {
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
            // Submit any newly queued SQEs (crucially `IORING_OP_ASYNC_CANCEL`
            // from backpressure `mod_fd(fd, 0)`) BEFORE publishing recycled
            // PBUF_RING slots so non-DEFER_TASKRUN kernels cannot immediately
            // refill paused multishot RECVs in softirq and trap the loop to OOM!
            if (pending_sqes_ > 0) {
                submit_now();
            }
            commit_pbuf_tail();
        }
        return count;
    }

private:
    void init_fixed_files() noexcept {
        std::vector<int> sparse(kMaxFixedFiles, -1);
        long r = ::syscall(__NR_io_uring_register, ring_fd_, kRegFiles,
                           sparse.data(), kMaxFixedFiles);
        if (r < 0) return;
        fixed_free_top_ = kMaxFixedFiles;
        for (uint32_t i = 0; i < kMaxFixedFiles; ++i) {
            fixed_free_[i] = kMaxFixedFiles - 1u - i;
        }
        fixed_files_ready_ = true;
    }

    void init_pbuf_ring() noexcept {
        const size_t page_sz = static_cast<size_t>(::sysconf(_SC_PAGESIZE));
        const size_t raw_ring_sz = kPbufCount * sizeof(UringBuf);
        pbuf_ring_sz_ = ((raw_ring_sz + page_sz - 1u) / page_sz) * page_sz;
        void* rmem = ::mmap(nullptr, pbuf_ring_sz_, PROT_READ | PROT_WRITE,
                            MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
        if (rmem == MAP_FAILED) return;

        const size_t raw_slab_sz = static_cast<size_t>(kPbufCount) * kPbufStride;
        pbuf_slab_sz_ = ((raw_slab_sz + page_sz - 1u) / page_sz) * page_sz;
        void* smem = ::mmap(nullptr, pbuf_slab_sz_, PROT_READ | PROT_WRITE,
                            MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
        if (smem == MAP_FAILED) {
            ::munmap(rmem, pbuf_ring_sz_);
            return;
        }

        UringBufReg reg{};
        reg.ring_addr = reinterpret_cast<uint64_t>(rmem);
        reg.ring_entries = kPbufCount;
        reg.bgid = kBufGroupMain;
        reg.flags = 0;
        long r = ::syscall(__NR_io_uring_register, ring_fd_, kRegPbufRing,
                           &reg, 1u);
        if (r < 0) {
            ::munmap(smem, pbuf_slab_sz_);
            ::munmap(rmem, pbuf_ring_sz_);
            return;
        }

        pbuf_ring_ = static_cast<UringBufRing*>(rmem);
        pbuf_slab_ = static_cast<uint8_t*>(smem);
        pbuf_tail_ = 0;
        pbuf_ready_ = true;
        for (uint16_t bid = 0; bid < static_cast<uint16_t>(kPbufCount); ++bid) {
            recycle_pbuf(bid);
        }
        commit_pbuf_tail();
    }

    int ring_fd_{-1};
    bool single_mmap_{false};
    bool ext_arg_{false};
    bool poll_multi_supported_{true};
    bool recv_multi_supported_{true};
    bool fixed_files_ready_{false};
    bool pbuf_ready_{false};
    bool pbuf_dirty_{false};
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

    uint32_t fixed_free_[kMaxFixedFiles]{};
    uint32_t fixed_free_top_{0};

    UringBufRing* pbuf_ring_{nullptr};
    size_t pbuf_ring_sz_{0};
    uint8_t* pbuf_slab_{nullptr};
    size_t pbuf_slab_sz_{0};
    uint16_t pbuf_tail_{0};
};
#endif

class VlessRelayShard {
public:
    static constexpr size_t kScratchSize = 256 * 1024;
    // 8 × (5B TLS hdr + 16384B payload + 17B ct+tag) = 8 × 16406 = 131248B
    static constexpr size_t kTlsRecordSlotSize = 5 + 16384 + 17;
    static constexpr size_t kTlsBatchSlots = 8;
    static constexpr size_t kTlsTxBufSize = kTlsRecordSlotSize * kTlsBatchSlots;

    VlessRelayShard() = default;
    ~VlessRelayShard() { stop(); }

    VlessRelayShard(const VlessRelayShard&) = delete;
    VlessRelayShard& operator=(const VlessRelayShard&) = delete;

    bool start() {
        if (started_.load(std::memory_order_acquire)) return true;
        std::lock_guard lock(lifecycle_mu_);
        if (started_.load(std::memory_order_relaxed)) return true;
        if (stopping_.load(std::memory_order_acquire)) return false;
        if (::pipe(wake_pipe_) != 0) return false;
        auto fail = [this] {
            close_descriptors();
            return false;
        };
        if (!set_nonblocking_fd(wake_pipe_[0]) || !set_nonblocking_fd(wake_pipe_[1])) {
            return fail();
        }
#if KERLICO_VLESS_USE_KQUEUE
        kq_fd_ = ::kqueue();
        if (kq_fd_ < 0) return fail();
        struct kevent kev;
        EV_SET(&kev, wake_pipe_[0], EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, nullptr);
        if (::kevent(kq_fd_, &kev, 1, nullptr, 0, nullptr) < 0) return fail();
#elif defined(__linux__)
        ep_fd_ = ::epoll_create1(EPOLL_CLOEXEC);
        if (ep_fd_ < 0) return fail();
        epoll_event ev{};
        ev.events = EPOLLIN;
        ev.data.fd = wake_pipe_[0];
        if (::epoll_ctl(ep_fd_, EPOLL_CTL_ADD, wake_pipe_[0], &ev) < 0) return fail();
        if (::pipe2(splice_pipe_, O_CLOEXEC | O_NONBLOCK) == 0) {
            (void)::fcntl(splice_pipe_[0], F_SETPIPE_SZ, 262144);
        } else {
            splice_pipe_[0] = splice_pipe_[1] = -1;
        }
#endif
        try {
            thread_ = CompactThread([this] {
                current_shard_ = this;
                run_loop();
                current_shard_ = nullptr;
            });
        } catch (const std::system_error&) {
            return fail();
        } catch (...) {
            close_descriptors();
            throw;
        }
        // Concurrent callers may post as soon as start returns.
        started_.store(true, std::memory_order_release);
        return true;
    }

    void stop() {
        {
            std::lock_guard lifecycle(lifecycle_mu_);
            std::lock_guard lock(ops_mu_);
            if (!started_.exchange(false)) return;
            stopping_.store(true, std::memory_order_release);
            wake();
        }
        if (thread_.joinable()) {
            thread_.join();
        }
        close_descriptors();
    }

    void post_attach(std::shared_ptr<ReactorSession> sess) {
        if (!sess) return;
        std::lock_guard lock(ops_mu_);
        if (!started_.load(std::memory_order_acquire)) return;
        const bool first = pending_attaches_.empty() && pending_tasks_.empty();
        pending_attaches_.push_back(std::move(sess));
        if (first) wake();
    }

    void post_task(std::function<void(VlessRelayShard&)> fn) {
        if (!fn) return;
        std::lock_guard lock(ops_mu_);
        if (!started_.load(std::memory_order_acquire)) return;
        const bool first = pending_attaches_.empty() && pending_tasks_.empty();
        pending_tasks_.push_back(std::move(fn));
        if (first) wake();
    }

    void close_owner_sync(void* owner) {
        // A shard callback must not queue a task and then wait on itself.
        if (current_shard_ == this) {
            close_owner_on_shard(owner);
            return;
        }
        // stop must not retire the worker with a synchronous task outstanding.
        std::lock_guard lifecycle(lifecycle_mu_);
        if (!started_.load(std::memory_order_acquire) ||
            stopping_.load(std::memory_order_acquire)) {
            return;
        }
        std::mutex done_mu;
        std::condition_variable done_cv;
        bool done = false;
        post_task([owner, &done_mu, &done_cv, &done](VlessRelayShard& sh) {
            sh.close_owner_on_shard(owner);
            // The waiting caller owns the condition variable on its stack.
            std::lock_guard<std::mutex> lk(done_mu);
            done = true;
            done_cv.notify_all();
        });
        std::unique_lock<std::mutex> lk(done_mu);
        done_cv.wait(lk, [&]() { return done; });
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

    AlignedRawBuf& vision_scratch() noexcept { return vision_scratch_; }

#ifdef __linux__
    int splice_pipe_read() const noexcept { return splice_pipe_[0]; }
    int splice_pipe_write() const noexcept { return splice_pipe_[1]; }
#endif

    // True when Linux 6.x Proactor io_uring (PBUF_RING + multishot RECV + async
    // SEND/SPLICE) is active on this shard.
    bool has_proactor() const noexcept {
#if defined(__linux__) && KERLICO_VLESS_HAS_URING
        return use_uring_ && uring_.pbuf_ready();
#else
        return false;
#endif
    }

    bool has_uring() const noexcept {
#if defined(__linux__) && KERLICO_VLESS_HAS_URING
        return use_uring_;
#else
        return false;
#endif
    }

    void add_fd(int fd, uint32_t mask, void* ctx, FdEventFn fn) {
        if (fd < 0) return;
        FdSlot slot;
        slot.fd = fd;
        slot.desired_mask = mask;
        slot.ctx = ctx;
        slot.fn = fn;
#if defined(__linux__) && KERLICO_VLESS_HAS_URING
        if (use_uring_) {
            slot.fixed_idx = uring_.register_fixed_fd(fd);
        }
#endif
        fd_map_.insert_or_assign(fd, slot);
        apply_fd_mask(*fd_map_.find(fd), /*is_new=*/true);
    }

    // Registers an fd in True Proactor multishot-RECV mode (zero `::recv()`
    // syscalls; falls back to normal `add_fd` on macOS/epoll/older kernels).
    // `use_wire_group = true` selects 16448B buffers (exact TLS 1.3 wire record);
    // `false` selects 16384B buffers (exact TLS 1.3 plaintext record).
    void add_proactor_fd(int fd, bool start_recv, void* ctx, FdEventFn fallback_fn,
                         ProactorRecvFn recv_fn, bool use_wire_group = false) {
        if (fd < 0) return;
        FdSlot slot;
        slot.fd = fd;
        slot.desired_mask = start_recv ? kEvRead : 0u;
        slot.ctx = ctx;
        slot.fn = fallback_fn;
        slot.recv_fn = recv_fn;
        slot.pbuf_bgid = 0u;
        (void)use_wire_group;
#if defined(__linux__) && KERLICO_VLESS_HAS_URING
        if (use_uring_) {
            slot.fixed_idx = uring_.register_fixed_fd(fd);
            if (uring_.pbuf_ready() && recv_fn != nullptr) {
                slot.proactor_recv_mode = true;
                slot.want_proactor_recv = start_recv;
            }
        }
#endif
        fd_map_.insert_or_assign(fd, slot);
        apply_fd_mask(*fd_map_.find(fd), /*is_new=*/true);
    }

    // Returns true if `fd` is currently managed by proactor multishot RECV
    // (callers must NOT issue synchronous `::recv`/`::readv` on `fd`).
    bool is_proactor_recv_fd(int fd) const noexcept {
#if defined(__linux__) && KERLICO_VLESS_HAS_URING
        if (!use_uring_) return false;
        const FdSlot* slot = fd_map_.find(fd);
        return slot != nullptr && slot->proactor_recv_mode;
#else
        (void)fd;
        return false;
#endif
    }

    // Returns true if an async multishot `IORING_OP_RECV` is still active or
    // awaiting cancellation completion in the kernel for `fd`.
    bool has_proactor_recv_inflight(int fd) const noexcept {
#if defined(__linux__) && KERLICO_VLESS_HAS_URING
        if (!use_uring_) return false;
        const FdSlot* slot = fd_map_.find(fd);
        return slot != nullptr && slot->active_recv_gen != 0;
#else
        (void)fd;
        return false;
#endif
    }

    // Dynamically switches an already-added fd between Proactor multishot-RECV
    // mode and Poll mode (e.g. when Vision enters `kCommandDirect` splice mode).
    void set_proactor_recv_mode(int fd, bool enable_proactor, bool want_recv) {
        FdSlot* slot = fd_map_.find(fd);
        if (!slot) return;
#if defined(__linux__) && KERLICO_VLESS_HAS_URING
        if (use_uring_ && uring_.pbuf_ready() && slot->recv_fn != nullptr) {
            if (enable_proactor) {
                if (!slot->proactor_recv_mode) {
                    if (slot->uring_read_armed) {
                        (void)uring_.prep_poll_remove(
                            make_ud(kTagPollRead, slot->read_gen, fd));
                        slot->uring_read_armed = false;
                    }
                    slot->proactor_recv_mode = true;
                }
                slot->want_proactor_recv = want_recv;
                slot->desired_mask = (slot->desired_mask & ~kEvRead) |
                                     (want_recv ? kEvRead : 0u);
                apply_fd_mask(*slot, /*is_new=*/false);
                return;
            }
            if (slot->proactor_recv_mode) {
                if (slot->uring_recv_armed) {
                    (void)uring_.prep_cancel_ud(
                        make_ud(kTagRecvMulti, slot->recv_gen, fd));
                    slot->uring_recv_armed = false;
                    slot->recv_needs_rearm = false;
                }
                slot->proactor_recv_mode = false;
                slot->want_proactor_recv = false;
            }
        }
#endif
        (void)enable_proactor;
        slot->desired_mask =
            (slot->desired_mask & ~kEvRead) | (want_recv ? kEvRead : 0u);
        apply_fd_mask(*slot, /*is_new=*/false);
    }

    void mod_fd(int fd, uint32_t mask) {
        FdSlot* slot = fd_map_.find(fd);
        if (!slot) return;
#if defined(__linux__) && KERLICO_VLESS_HAS_URING
        if (use_uring_ && slot->proactor_recv_mode) {
            const bool want_r = (mask & kEvRead) != 0;
            if (slot->desired_mask == mask && slot->want_proactor_recv == want_r) return;
            slot->desired_mask = mask;
            slot->want_proactor_recv = want_r;
            apply_fd_mask(*slot, /*is_new=*/false);
            return;
        }
#endif
        if (slot->desired_mask == mask) return;
        slot->desired_mask = mask;
        apply_fd_mask(*slot, /*is_new=*/false);
    }

    // Submits a wave-coalesced scatter `IORING_OP_SENDMSG` directly out of
    // 1..16 owned PBUF_RING slots (1 `tcp_sendmsg` for up to 256 KiB, zero
    // `::send()`, zero `memcpy`!). All `bids[0..count)` are auto-recycled on
    // completion or cancellation.
    static constexpr size_t kMaxSendOpIovs = 16u;

    bool submit_proactor_send_pbuf_batch(int fd, const struct iovec* iovs,
                                         const uint16_t* bids, size_t count,
                                         void* ctx, ProactorSendFn fn) noexcept {
#if defined(__linux__) && KERLICO_VLESS_HAS_URING
        if (!use_uring_ || fd < 0 || count == 0 || count > kMaxSendOpIovs ||
            send_free_top_ == 0) {
            return false;
        }
        FdSlot* slot = fd_map_.find(fd);
        const int fixed_idx = slot ? slot->fixed_idx : -1;
        const uint32_t sidx = send_free_[--send_free_top_];
        SendOp& op = send_ops_[sidx];
        op.active = true;
        op.canceled = false;
        op.gen = alloc_gen();
        op.fd = fd;
        op.fixed_idx = fixed_idx;
        op.total_len = 0;
        op.sent = 0;
        op.iov_cnt = static_cast<uint8_t>(count);
        op.iov_idx = 0;
        for (size_t i = 0; i < count; ++i) {
            op.iovs[i] = iovs[i];
            op.bids[i] = bids[i];
            op.total_len += static_cast<uint32_t>(iovs[i].iov_len);
        }
        op.ctx = ctx;
        op.fn = fn;
        const uint64_t ud = make_ud(kTagSendOp, op.gen, static_cast<int>(sidx));
        bool ok = false;
        if (count == 1) {
            op.use_sendmsg = false;
            ok = uring_.prep_send(fd, fixed_idx, op.iovs[0].iov_base,
                                  static_cast<uint32_t>(op.iovs[0].iov_len),
                                  vless_async_send_flags(), ud);
        } else {
            op.use_sendmsg = true;
            std::memset(&op.msg, 0, sizeof(op.msg));
            op.msg.msg_iov = op.iovs;
            op.msg.msg_iovlen = count;
            ok = uring_.prep_sendmsg(fd, fixed_idx, &op.msg,
                                     vless_async_send_flags(), ud);
        }
        if (!ok) {
            op.active = false;
            send_free_[send_free_top_++] = sidx;
            return false;
        }
        return true;
#else
        (void)fd; (void)iovs; (void)bids; (void)count; (void)ctx; (void)fn;
        return false;
#endif
    }

    bool submit_proactor_send_pbuf(int fd, const uint8_t* ptr, uint32_t len,
                                   uint16_t bid, void* ctx,
                                   ProactorSendFn fn) noexcept {
        struct iovec iov{const_cast<uint8_t*>(ptr), len};
        return submit_proactor_send_pbuf_batch(fd, &iov, &bid, 1, ctx, fn);
    }

    bool submit_proactor_send_copy(int fd, const uint8_t* data, uint32_t len,
                                   void* ctx, ProactorSendFn fn) noexcept {
#if defined(__linux__) && KERLICO_VLESS_HAS_URING
        if (!use_uring_ || fd < 0 || len == 0 || send_free_top_ == 0) return false;
        FdSlot* slot = fd_map_.find(fd);
        const int fixed_idx = slot ? slot->fixed_idx : -1;
        const uint32_t sidx = send_free_[--send_free_top_];
        SendOp& op = send_ops_[sidx];
        op.owned_copy.ensure_capacity(len);
        std::memcpy(op.owned_copy.data(), data, len);
        op.active = true;
        op.canceled = false;
        op.use_sendmsg = false;
        op.gen = alloc_gen();
        op.fd = fd;
        op.fixed_idx = fixed_idx;
        op.iov_cnt = 1;
        op.iov_idx = 0;
        op.iovs[0].iov_base = op.owned_copy.data();
        op.iovs[0].iov_len = len;
        op.bids[0] = kNoPbufBid;
        op.total_len = len;
        op.sent = 0;
        op.ctx = ctx;
        op.fn = fn;
        if (!uring_.prep_send(fd, fixed_idx, op.owned_copy.data(), len,
                              vless_async_send_flags(),
                              make_ud(kTagSendOp, op.gen, static_cast<int>(sidx)))) {
            op.active = false;
            send_free_[send_free_top_++] = sidx;
            return false;
        }
        return true;
#else
        (void)fd; (void)data; (void)len; (void)ctx; (void)fn;
        return false;
#endif
    }

    void recycle_pbuf(uint16_t bid) noexcept {
#if defined(__linux__) && KERLICO_VLESS_HAS_URING
        if (use_uring_ && bid != kNoPbufBid) {
            uring_.recycle_pbuf(bid);
        }
#else
        (void)bid;
#endif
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
            bool queued_cancel = false;
            if (slot->uring_read_armed) {
                queued_cancel |= uring_.prep_poll_remove(
                    make_ud(kTagPollRead, slot->read_gen, fd));
                slot->uring_read_armed = false;
            }
            if (slot->uring_write_armed) {
                queued_cancel |= uring_.prep_poll_remove(
                    make_ud(kTagPollWrite, slot->write_gen, fd));
                slot->uring_write_armed = false;
            }
            if (slot->uring_recv_armed || slot->active_recv_gen != 0) {
                const uint32_t cancel_gen =
                    slot->active_recv_gen != 0 ? slot->active_recv_gen : slot->recv_gen;
                queued_cancel |= uring_.prep_cancel_ud(
                    make_ud(kTagRecvMulti, cancel_gen, fd));
                slot->uring_recv_armed = false;
                slot->active_recv_gen = 0;
            }
            // Cancel any in-flight SendOps / SpliceOps referencing this fd so
            // their CQEs never touch the destroyed session and cleanly recycle
            // their owned PBUF_RING bids / pipes.
            for (uint32_t i = 0; i < kMaxSendOps; ++i) {
                SendOp& op = send_ops_[i];
                if (op.active && !op.canceled && op.fd == fd) {
                    op.canceled = true;
                    op.ctx = nullptr;
                    op.fn = nullptr;
                    queued_cancel |= uring_.prep_cancel_ud(
                        make_ud(kTagSendOp, op.gen, static_cast<int>(i)));
                }
            }
            if (slot->fixed_idx >= 0) {
                uring_.unregister_fixed_fd(slot->fixed_idx);
                slot->fixed_idx = -1;
            }
            if (queued_cancel) {
                uring_.submit_now();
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

    void schedule_tick_flush(void* ctx, void (*fn)(void*, VlessRelayShard&) noexcept) {
        for (size_t i = 0; i < tick_flushes_.size(); ++i) {
            if (tick_flushes_[i].ctx == ctx && tick_flushes_[i].fn == fn) return;
        }
        tick_flushes_.push_back(TickFlush{ctx, fn});
    }

private:
    static constexpr uint64_t kTagShift = 61u;
    static constexpr uint64_t kTagMask = 7ULL << kTagShift;
    static constexpr uint64_t kTagPollRead = 1ULL << kTagShift;
    static constexpr uint64_t kTagPollWrite = 2ULL << kTagShift;
    static constexpr uint64_t kTagRecvMulti = 3ULL << kTagShift;
    static constexpr uint64_t kTagSendOp = 4ULL << kTagShift;

    static constexpr uint32_t kMaxSendOps = 256u;

    struct FdSlot {
        int fd{-1};
        int fixed_idx{-1};
        uint32_t desired_mask{0};
        uint32_t kqueue_mask{0};
        uint32_t read_gen{0};
        uint32_t write_gen{0};
        uint32_t recv_gen{0};
        uint32_t active_recv_gen{0};
        uint32_t uring_read_events{0};
        uint32_t pending_poll_ev{0};
        bool uring_read_armed{false};
        bool uring_write_armed{false};
        bool proactor_recv_mode{false};
        bool want_proactor_recv{false};
        bool uring_recv_armed{false};
        bool recv_needs_rearm{false};
        uint16_t pbuf_bgid{0};
        void* ctx{nullptr};
        FdEventFn fn{nullptr};
        ProactorRecvFn recv_fn{nullptr};
    };

    struct SendOp {
        bool active{false};
        bool canceled{false};
        bool use_sendmsg{false};
        uint8_t iov_cnt{0};
        uint8_t iov_idx{0};
        uint32_t gen{0};
        int fd{-1};
        int fixed_idx{-1};
        uint32_t total_len{0};
        uint32_t sent{0};
        struct iovec iovs[kMaxSendOpIovs]{};
        uint16_t bids[kMaxSendOpIovs]{};
        struct msghdr msg{};
        void* ctx{nullptr};
        ProactorSendFn fn{nullptr};
        AlignedRawBuf owned_copy;
    };

    struct TickFlush {
        void* ctx{nullptr};
        void (*fn)(void*, VlessRelayShard&) noexcept {nullptr};
    };

    uint32_t alloc_gen() noexcept {
        uint32_t g = (++next_gen_) & 0x1FFFFFFFu;
        if (g == 0) {
            next_gen_ = 1;
            g = 1;
        }
        return g;
    }

    static uint64_t make_ud(uint64_t tag, uint32_t gen, int id) noexcept {
        return tag | (static_cast<uint64_t>(gen & 0x1FFFFFFFu) << 32) |
               static_cast<uint32_t>(id);
    }

    void close_descriptors() noexcept {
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

    // Under ops_mu_, the first pending operation signals the nonblocking pipe.
    // Posts during the drain join this batch. After the queue swap the next
    // post writes a fresh byte, so no separate wake flag can get out of sync.
    void wake() noexcept {
        const uint8_t b = 1;
        while (::write(wake_pipe_[1], &b, 1) < 0 && errno == EINTR) {}
    }

    void drain_wake_pipe() noexcept {
        uint8_t buf[64];
        ssize_t n;
        do {
            n = ::read(wake_pipe_[0], buf, sizeof(buf));
        } while (n > 0 || (n < 0 && errno == EINTR));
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
            if (slot.proactor_recv_mode && uring_.pbuf_ready()) {
                if (slot.want_proactor_recv && !slot.uring_recv_armed &&
                    slot.active_recv_gen == 0) {
                    slot.recv_gen = alloc_gen();
                    if (uring_.prep_recv_multishot(
                            slot.fd, slot.fixed_idx, slot.pbuf_bgid,
                            make_ud(kTagRecvMulti, slot.recv_gen, slot.fd))) {
                        slot.uring_recv_armed = true;
                        slot.active_recv_gen = slot.recv_gen;
                        slot.recv_needs_rearm = false;
                    }
                } else if (!slot.want_proactor_recv && slot.uring_recv_armed) {
                    (void)uring_.prep_cancel_ud(
                        make_ud(kTagRecvMulti, slot.recv_gen, slot.fd));
                    slot.uring_recv_armed = false;
                    slot.recv_needs_rearm = false;
                }
            } else {
                const bool want_r = (slot.desired_mask & kEvRead) != 0;
                const bool want_close = !want_r && (slot.desired_mask & kEvCloseOnly) != 0;
                uint32_t want_poll = 0;
                if (want_r) {
                    want_poll = POLLIN;
                } else if (want_close) {
#ifdef POLLRDHUP
                    want_poll = POLLRDHUP | POLLHUP | POLLERR;
#else
                    want_poll = POLLHUP | POLLERR;
#endif
                }
                if (slot.uring_read_armed && slot.uring_read_events != want_poll) {
                    (void)uring_.prep_poll_remove(
                        make_ud(kTagPollRead, slot.read_gen, slot.fd));
                    slot.uring_read_armed = false;
                    slot.uring_read_events = 0;
                }
                if (want_poll != 0 && !slot.uring_read_armed) {
                    slot.read_gen = alloc_gen();
                    if (uring_.prep_poll_add(
                            slot.fd, slot.fixed_idx, want_poll,
                            make_ud(kTagPollRead, slot.read_gen, slot.fd),
                            /*multishot=*/want_r)) {
                        slot.uring_read_armed = true;
                        slot.uring_read_events = want_poll;
                    }
                }
            }
            const bool want_w = (slot.desired_mask & kEvWrite) != 0;
            if (want_w && !slot.uring_write_armed) {
                slot.write_gen = alloc_gen();
                // NEVER use `IORING_POLL_ADD_MULTI` for `POLLOUT` on TCP sockets:
                // Linux `tcp_write_space()` only wakes `sk_wq` when `SOCK_NOSPACE`
                // is set by `tcp_poll()`; one-shot `POLLOUT` guarantees `tcp_poll()`
                // runs on re-arm after `EAGAIN`, whereas multishot skips `tcp_poll()`
                // and permanently deadlocks under `::splice()` / non-blocking TX!
                if (uring_.prep_poll_add(
                        slot.fd, slot.fixed_idx, POLLOUT,
                        make_ud(kTagPollWrite, slot.write_gen, slot.fd),
                        /*multishot=*/false)) {
                    slot.uring_write_armed = true;
                }
            } else if (!want_w && slot.uring_write_armed) {
                (void)uring_.prep_poll_remove(
                    make_ud(kTagPollWrite, slot.write_gen, slot.fd));
                slot.uring_write_armed = false;
            }
            return;
        }
#endif
        epoll_event ev{};
        ev.data.fd = slot.fd;
        if (slot.desired_mask & kEvRead) ev.events |= EPOLLIN;
        if (slot.desired_mask & kEvWrite) ev.events |= EPOLLOUT;
#ifdef EPOLLRDHUP
        if (slot.desired_mask & kEvCloseOnly) ev.events |= EPOLLRDHUP;
#endif
        int op = is_new ? EPOLL_CTL_ADD : EPOLL_CTL_MOD;
        if (::epoll_ctl(ep_fd_, op, slot.fd, &ev) != 0 && !is_new && errno == ENOENT) {
            (void)::epoll_ctl(ep_fd_, EPOLL_CTL_ADD, slot.fd, &ev);
        }
#endif
    }

    void close_owner_on_shard(void* owner) noexcept {
        for (size_t i = sessions_.size(); i > 0; --i) {
            if (i > sessions_.size()) continue;  // A nested close can remove other sessions.
            auto s = sessions_[i - 1];
            if (s && s->owner_tag == owner && !s->closing_owner) {
                s->closing_owner = true;
                s->force_close(*this);
            }
        }
#if defined(__linux__) && KERLICO_VLESS_HAS_URING
        if (use_uring_ && uring_.pending_sqes() > 0) {
            uring_.submit_now();
        }
#endif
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
        // Rule #1 (docs/optimization.md §6.4): SINGLE_ISSUER | DEFER_TASKRUN
        // MUST be initialized on the exact shard worker thread!
        use_uring_ = uring_.init(512);
        if (use_uring_) {
            send_free_top_ = kMaxSendOps;
            for (uint32_t i = 0; i < kMaxSendOps; ++i) {
                send_free_[i] = kMaxSendOps - 1u - i;
            }
            wake_fixed_idx_ = uring_.register_fixed_fd(wake_pipe_[0]);
            (void)uring_.prep_poll_add(wake_pipe_[0], wake_fixed_idx_, POLLIN,
                                       VlessProactorUring::kWakeUserData,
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
            }
            sweep_timers(now_ms);
            flush_tick();
        }
#elif defined(__linux__)
#if KERLICO_VLESS_HAS_URING
        if (use_uring_) {
            uint32_t carry_streak = 0;
            SmallVec<int, 32> enobufs_rearm;
            SmallVec<int, 32> ready_polls;
            while (!stopping_.load(std::memory_order_acquire)) {
                bool woke = false;
                bool wake_needs_rearm = false;
                int64_t now_ms = 0;
                SmallVec<int, 32> serviced_reads;
                enobufs_rearm.clear();
                ready_polls.clear();

                auto on_cqe = [&](uint64_t ud, int32_t res, uint32_t flags) noexcept {
                    if (now_ms == 0) now_ms = reactor_now_ms();
                    const bool has_more =
                        (flags & VlessProactorUring::kCqeFMore) != 0;
                    const bool has_buf =
                        (flags & VlessProactorUring::kCqeFBuffer) != 0;
                    const uint16_t bid = has_buf
                        ? static_cast<uint16_t>(
                              flags >> VlessProactorUring::kCqeBufferShift)
                        : kNoPbufBid;

                    if (ud == VlessProactorUring::kWakeUserData) {
                        if (res == -EINVAL && uring_.poll_multi_supported()) {
                            uring_.disable_poll_multi();
                            wake_needs_rearm = true;
                            return;
                        }
                        woke = true;
                        if (!has_more) wake_needs_rearm = true;
                        return;
                    }

                    const uint64_t tag = ud & kTagMask;
                    const uint32_t gen = static_cast<uint32_t>((ud >> 32) & 0x1FFFFFFFu);
                    const int id = static_cast<int>(ud & 0xFFFFFFFFu);

                    if (tag == kTagRecvMulti) {
                        FdSlot* slot = fd_map_.find(id);
                        if (!slot || slot->active_recv_gen != gen) {
                            if (has_buf) uring_.recycle_pbuf(bid);
                            return;
                        }
                        if (!has_more) {
                            slot->active_recv_gen = 0;
                            slot->uring_recv_armed = false;
                        }

                        if (res == -EINVAL && uring_.pbuf_ready()) {
                            if (has_buf) uring_.recycle_pbuf(bid);
                            uring_.disable_recv_multi();
                            slot->proactor_recv_mode = false;
                            slot->want_proactor_recv = false;
                            apply_fd_mask(*slot, /*is_new=*/false);
                            return;
                        }
                        if (res == -ECANCELED) {
                            if (has_buf) uring_.recycle_pbuf(bid);
                            if (FdSlot* live = fd_map_.find(id); live) {
                                if (live->proactor_recv_mode &&
                                    live->want_proactor_recv) {
                                    apply_fd_mask(*live, /*is_new=*/false);
                                } else if (!live->proactor_recv_mode &&
                                           live->fn != nullptr) {
                                    // Notify session that async RECV cancel finished
                                    // (e.g. unlocks immediate SOCKHASH handoff!).
                                    live->fn(live->ctx, id, 0u, now_ms, *this);
                                }
                            }
                            return;
                        }
                        if (res == -ENOBUFS) {
                            if (has_buf) uring_.recycle_pbuf(bid);
                            if (slot->proactor_recv_mode &&
                                slot->want_proactor_recv) {
                                slot->recv_needs_rearm = true;
                                enobufs_rearm.push_back(id);
                            }
                            return;
                        }
                        uint8_t* data_ptr = has_buf ? uring_.pbuf_data(bid) : nullptr;
                        bool recycle_now = true;
                        if (slot->recv_fn) {
                            recycle_now = slot->recv_fn(slot->ctx, id, data_ptr,
                                                        res, bid, now_ms, *this);
                        }
                        if (has_buf && recycle_now) {
                            uring_.recycle_pbuf(bid);
                        }
                        if (!has_more) {
                            if (FdSlot* live = fd_map_.find(id); live) {
                                if (live->proactor_recv_mode &&
                                    live->want_proactor_recv &&
                                    !live->uring_recv_armed && res > 0) {
                                    apply_fd_mask(*live, /*is_new=*/false);
                                } else if (!live->proactor_recv_mode &&
                                           live->fn != nullptr) {
                                    live->fn(live->ctx, id, 0u, now_ms, *this);
                                }
                            }
                        }
                        return;
                    }

                    if (tag == kTagSendOp) {
                        const uint32_t sidx = static_cast<uint32_t>(id);
                        if (sidx >= kMaxSendOps) return;
                        SendOp& op = send_ops_[sidx];
                        if (!op.active || op.gen != gen) return;
                        auto recycle_all = [&]() noexcept {
                            for (uint8_t i = 0; i < op.iov_cnt; ++i) {
                                if (op.bids[i] != kNoPbufBid) {
                                    uring_.recycle_pbuf(op.bids[i]);
                                    op.bids[i] = kNoPbufBid;
                                }
                            }
                        };
                        if (op.canceled) {
                            recycle_all();
                            op.active = false;
                            send_free_[send_free_top_++] = sidx;
                            return;
                        }
                        auto resubmit_tail = [&]() noexcept -> bool {
                            const size_t rem_iovs = op.iov_cnt - op.iov_idx;
                            if (rem_iovs == 0) return false;
                            if (rem_iovs == 1) {
                                return uring_.prep_send(
                                    op.fd, op.fixed_idx,
                                    op.iovs[op.iov_idx].iov_base,
                                    static_cast<uint32_t>(
                                        op.iovs[op.iov_idx].iov_len),
                                    vless_async_send_flags(), ud);
                            }
                            std::memset(&op.msg, 0, sizeof(op.msg));
                            op.msg.msg_iov = op.iovs + op.iov_idx;
                            op.msg.msg_iovlen = rem_iovs;
                            return uring_.prep_sendmsg(
                                op.fd, op.fixed_idx, &op.msg,
                                vless_async_send_flags(), ud);
                        };
                        if (res > 0) {
                            op.sent += static_cast<uint32_t>(res);
                            size_t adv = static_cast<size_t>(res);
                            while (op.iov_idx < op.iov_cnt &&
                                   adv >= op.iovs[op.iov_idx].iov_len) {
                                adv -= op.iovs[op.iov_idx].iov_len;
                                ++op.iov_idx;
                            }
                            if (adv > 0 && op.iov_idx < op.iov_cnt) {
                                op.iovs[op.iov_idx].iov_base =
                                    static_cast<uint8_t*>(
                                        op.iovs[op.iov_idx].iov_base) +
                                    adv;
                                op.iovs[op.iov_idx].iov_len -= adv;
                            }
                            if (op.sent < op.total_len) {
                                if (resubmit_tail()) return;
                                res = -EIO;
                            }
                        } else if (res == -EINTR || res == -EAGAIN ||
                                   res == -EWOULDBLOCK) {
                            if (resubmit_tail()) return;
                            res = -EIO;
                        }

                        const int32_t final_res =
                            (res > 0 && op.sent >= op.total_len)
                                ? static_cast<int32_t>(op.sent)
                                : ((res == 0) ? -EPIPE : res);
                        const int sfd = op.fd;
                        void* ctx = op.ctx;
                        ProactorSendFn fn = op.fn;
                        recycle_all();
                        op.active = false;
                        send_free_[send_free_top_++] = sidx;
                        if (fn) fn(ctx, sfd, final_res, now_ms, *this);
                        return;
                    }

                    if (tag == kTagPollRead || tag == kTagPollWrite) {
                        const bool is_write = (tag == kTagPollWrite);
                        FdSlot* slot = fd_map_.find(id);
                        if (!slot) return;
                        if (is_write) {
                            if (slot->write_gen != gen) return;
                            if (res == -EINVAL && uring_.poll_multi_supported()) {
                                uring_.disable_poll_multi();
                                slot->uring_write_armed = false;
                                if (slot->desired_mask & kEvWrite) {
                                    slot->write_gen = alloc_gen();
                                    if (uring_.prep_poll_add(
                                            id, slot->fixed_idx, POLLOUT,
                                            make_ud(kTagPollWrite, slot->write_gen, id),
                                            false)) {
                                        slot->uring_write_armed = true;
                                    }
                                }
                                return;
                            }
                            if (!has_more) slot->uring_write_armed = false;
                        } else {
                            if (slot->read_gen != gen) return;
                            if (res == -EINVAL && uring_.poll_multi_supported()) {
                                uring_.disable_poll_multi();
                                slot->uring_read_armed = false;
                                if (slot->desired_mask & kEvRead) {
                                    slot->read_gen = alloc_gen();
                                    if (uring_.prep_poll_add(
                                            id, slot->fixed_idx, POLLIN,
                                            make_ud(kTagPollRead, slot->read_gen, id),
                                            false)) {
                                        slot->uring_read_armed = true;
                                        slot->uring_read_events = POLLIN;
                                    }
                                }
                                return;
                            }
                            if (!has_more) {
                                slot->uring_read_armed = false;
                                slot->uring_read_events = 0;
                            }
                        }
                        uint32_t ev_mask = 0;
                        if (res < 0) {
                            if (res == -ECANCELED) return;
                            ev_mask = kEvErr;
                        } else {
                            if (res & POLLIN) ev_mask |= kEvRead;
                            if (res & POLLOUT) ev_mask |= kEvWrite;
#ifdef POLLRDHUP
                            if (res & (POLLERR | POLLHUP | POLLNVAL | POLLRDHUP)) ev_mask |= kEvErr;
#else
                            if (res & (POLLERR | POLLHUP | POLLNVAL)) ev_mask |= kEvErr;
#endif
                        }
                        if (ev_mask != 0) {
                            if (slot->pending_poll_ev == 0) {
                                ready_polls.push_back(id);
                            }
                            slot->pending_poll_ev |= ev_mask;
                        } else if (!has_more) {
                            apply_fd_mask(*slot, /*is_new=*/false);
                        }
                    }
                };

                auto dispatch_ready_polls = [&]() noexcept {
                    if (ready_polls.empty()) return;
                    if (now_ms == 0) now_ms = reactor_now_ms();
                    for (size_t i = 0; i < ready_polls.size(); ++i) {
                        const int pfd = ready_polls[i];
                        FdSlot* slot = fd_map_.find(pfd);
                        if (!slot) continue;
                        const uint32_t ev_mask = slot->pending_poll_ev;
                        slot->pending_poll_ev = 0;
                        if (ev_mask == 0) continue;
                        if (ev_mask & kEvRead) {
                            serviced_reads.push_back(pfd);
                        }
                        if (slot->fn) {
                            slot->fn(slot->ctx, pfd, ev_mask, now_ms, *this);
                        }
                        if (FdSlot* live = fd_map_.find(pfd); live) {
                            apply_fd_mask(*live, /*is_new=*/false);
                        }
                    }
                    ready_polls.clear();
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
                        dispatch_ready_polls();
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
                    dispatch_ready_polls();
                }

                // Re-arm any multishot RECV slots that hit -ENOBUFS now that
                // buffers recycled during the CQE wave have been committed.
                if (!enobufs_rearm.empty()) {
                    uring_.commit_pbuf_tail();
                    for (size_t i = 0; i < enobufs_rearm.size(); ++i) {
                        if (FdSlot* slot = fd_map_.find(enobufs_rearm[i]);
                            slot && slot->recv_needs_rearm &&
                            slot->proactor_recv_mode && slot->want_proactor_recv &&
                            !slot->uring_recv_armed) {
                            slot->recv_needs_rearm = false;
                            apply_fd_mask(*slot, /*is_new=*/false);
                        }
                    }
                }

                if (now_ms == 0) now_ms = reactor_now_ms();
                if (woke) {
                    drain_wake_pipe();
                    drain_pending_ops(now_ms);
                }
                if (wake_needs_rearm) {
                    (void)uring_.prep_poll_add(wake_pipe_[0], wake_fixed_idx_, POLLIN,
                                               VlessProactorUring::kWakeUserData,
                                               /*multishot=*/true);
                }
                flush_tick();
                sweep_timers(now_ms);
                if (!dead_sessions_.empty() || !tick_flushes_.empty()) {
                    flush_tick();
                }
            }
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
            }
            sweep_timers(now_ms);
            flush_tick();
        }
#endif
        while (!sessions_.empty()) {
            auto s = sessions_.back();
            s->force_close(*this);
        }
    }

    std::atomic<bool> started_{false};
    std::atomic<bool> stopping_{false};
    inline static thread_local VlessRelayShard* current_shard_{nullptr};
    std::mutex lifecycle_mu_;
    int wake_pipe_[2]{-1, -1};
#if KERLICO_VLESS_USE_KQUEUE
    int kq_fd_{-1};
#elif defined(__linux__)
    int ep_fd_{-1};
    int splice_pipe_[2]{-1, -1};
#if KERLICO_VLESS_HAS_URING
    VlessProactorUring uring_;
    bool use_uring_{false};
    int wake_fixed_idx_{-1};
    SmallVec<int, 32> carry_reads_;
    SendOp send_ops_[kMaxSendOps]{};
    uint32_t send_free_[kMaxSendOps]{};
    uint32_t send_free_top_{0};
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
    AlignedRawBuf vision_scratch_;
    uint32_t next_gen_{0};
    int64_t last_timer_ms_{0};
};

// Process-wide lazily-started dynamic-shard (4..16) event-driven reactor shared
// across all VlessInbound instances. Each shard thread starts only when first
// selected, scaling across multi-core servers with zero idle threads unused.
class VlessRelayReactor {
public:
    static constexpr size_t kMaxShards = 16;

    static VlessRelayReactor& instance() {
        static VlessRelayReactor reactor;
        return reactor;
    }

    size_t shard_count() const noexcept { return num_shards_; }

    VlessRelayShard* shard_for(uintptr_t key) {
        key ^= key >> 16;
        key *= 0x45d9f3bu;
        key ^= key >> 16;
        const size_t idx = key % num_shards_;
        return shards_[idx].start() ? &shards_[idx] : nullptr;
    }

    VlessRelayShard* next_shard() {
        const size_t idx =
            rr_.fetch_add(1, std::memory_order_relaxed) % num_shards_;
        return shards_[idx].start() ? &shards_[idx] : nullptr;
    }

    void close_owner_sync(void* owner) {
        for (size_t i = 0; i < num_shards_; ++i) {
            shards_[i].close_owner_sync(owner);
        }
    }

private:
    VlessRelayReactor() noexcept
        : num_shards_(std::clamp<size_t>(effective_cpu_count(), 4, kMaxShards)) {}

    ~VlessRelayReactor() {
        for (size_t i = 0; i < num_shards_; ++i) {
            shards_[i].stop();
        }
    }

    size_t num_shards_{4};
    std::atomic<size_t> rr_{0};
    VlessRelayShard shards_[kMaxShards];
};

}  // namespace kerlico::vless
