#pragma once

/// Zero-dependency Linux eBPF SOCKHASH (`BPF_PROG_TYPE_SK_SKB` +
/// `BPF_SK_SKB_STREAM_VERDICT`) in-kernel TCP-to-TCP direct forwarder for
/// VLESS XTLS-Vision `kCommandDirect` connections:
///   - Embeds a 19-instruction raw eBPF bytecode program (`struct bpf_insn[]`)
///     loaded directly via `syscall(__NR_bpf, ...)` — zero `libbpf` or runtime
///     compiler dependency.
///   - Keys `BPF_MAP_TYPE_SOCKHASH` by the kernel-wide unique 64-bit socket
///     cookie (`getsockopt(fd, SOL_SOCKET, SO_COOKIE)`), eliminating 4-tuple
///     collisions and avoiding a secondary peer-lookup map.
///   - Atomically accumulates redirected byte counts per direction in a
///     companion `BPF_MAP_TYPE_HASH` (`stats_fd_`) using `BPF_STX | BPF_XADD`
///     so live `TrafficCounters` and idle timeout stay 100% accurate while
///     userspace sleeps with 0 wakeups and 0 syscalls.
///   - Cleanly degrades to `::splice()` when `KERLICO_NO_SOCKMAP=1`, lacking
///     `CAP_BPF`/`CAP_NET_ADMIN`, or on unsupported kernels/platforms.

#include <cstdint>
#include <cstdlib>
#include <cstring>

#if defined(__linux__) && __has_include(<linux/bpf.h>)
#define KERLICO_VLESS_HAS_SOCKMAP 1
#include <cerrno>
#include <linux/bpf.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>
#ifndef SO_COOKIE
#define SO_COOKIE 57
#endif
#ifndef BPF_XADD
#define BPF_XADD 0xc0
#endif
#else
#define KERLICO_VLESS_HAS_SOCKMAP 0
#endif

namespace kerlico::vless {

class VlessSockmapEngine {
public:
    static VlessSockmapEngine& instance() noexcept {
        static VlessSockmapEngine engine;
        return engine;
    }

    bool available() const noexcept { return available_; }

    // Registers a bidirectional TCP pair `(client_fd, target_fd)` into the
    // kernel SOCKHASH. On success, sets `cookie_c` and `cookie_t` (used for
    // stats polling and removal) and returns true.
    bool attach_pair(int client_fd, int target_fd, uint64_t& cookie_c,
                     uint64_t& cookie_t) noexcept {
        cookie_c = 0;
        cookie_t = 0;
#if KERLICO_VLESS_HAS_SOCKMAP
        if (!available_ || client_fd < 0 || target_fd < 0) return false;
        const uint64_t kc = query_cookie(client_fd);
        const uint64_t kt = query_cookie(target_fd);
        if (kc == 0 || kt == 0 || kc == kt) return false;

        // Pre-seed per-direction byte counters to 0 before packets flow.
        if (stats_fd_ >= 0) {
            (void)update_stats_u64(kc, 0);
            (void)update_stats_u64(kt, 0);
        }

        // Insert BOTH sockets into SOCKHASH:
        //   sockhash[cookie(client_fd)] = target_fd
        //   sockhash[cookie(target_fd)] = client_fd
        // Each update attaches the `sk_skb` stream verdict to the value socket,
        // and when data arrives on socket X, `bpf_get_socket_cookie(skb)` looks
        // up `sockhash[cookie(X)]` and redirects directly to peer Y's TX queue.
        if (update_sockhash(kc, target_fd) != 0) {
            if (stats_fd_ >= 0) {
                delete_elem(stats_fd_, kc);
                delete_elem(stats_fd_, kt);
            }
            return false;
        }
        if (update_sockhash(kt, client_fd) != 0) {
            delete_elem(map_fd_, kc);
            if (stats_fd_ >= 0) {
                delete_elem(stats_fd_, kc);
                delete_elem(stats_fd_, kt);
            }
            return false;
        }
        cookie_c = kc;
        cookie_t = kt;
        return true;
#else
        (void)client_fd;
        (void)target_fd;
        return false;
#endif
    }

    // Reads cumulative redirected byte count for `cookie` (returns 0 on miss).
    uint64_t read_bytes(uint64_t cookie) const noexcept {
#if KERLICO_VLESS_HAS_SOCKMAP
        if (!available_ || stats_fd_ < 0 || cookie == 0) return 0;
        uint64_t val = 0;
        union bpf_attr attr;
        std::memset(&attr, 0, sizeof(attr));
        attr.map_fd = static_cast<uint32_t>(stats_fd_);
        attr.key = reinterpret_cast<uint64_t>(&cookie);
        attr.value = reinterpret_cast<uint64_t>(&val);
        if (sys_bpf(BPF_MAP_LOOKUP_ELEM, &attr, sizeof(attr)) != 0) return 0;
        return val;
#else
        (void)cookie;
        return 0;
#endif
    }

    // Detaches a previously attached pair from SOCKHASH, returns final byte
    // counts via `out_up` / `out_dn`, and removes the stats map entries.
    void detach_pair(uint64_t cookie_c, uint64_t cookie_t, uint64_t& out_up,
                     uint64_t& out_dn) noexcept {
        out_up = 0;
        out_dn = 0;
#if KERLICO_VLESS_HAS_SOCKMAP
        if (!available_) return;
        if (cookie_c != 0) delete_elem(map_fd_, cookie_c);
        if (cookie_t != 0) delete_elem(map_fd_, cookie_t);
        if (stats_fd_ >= 0) {
            if (cookie_c != 0) {
                out_up = read_bytes(cookie_c);
                delete_elem(stats_fd_, cookie_c);
            }
            if (cookie_t != 0) {
                out_dn = read_bytes(cookie_t);
                delete_elem(stats_fd_, cookie_t);
            }
        }
#else
        (void)cookie_c;
        (void)cookie_t;
#endif
    }

private:
    VlessSockmapEngine() noexcept { init(); }

    ~VlessSockmapEngine() noexcept {
#if KERLICO_VLESS_HAS_SOCKMAP
        if (prog_fd_ >= 0) {
            ::close(prog_fd_);
            prog_fd_ = -1;
        }
        if (map_fd_ >= 0) {
            ::close(map_fd_);
            map_fd_ = -1;
        }
        if (stats_fd_ >= 0) {
            ::close(stats_fd_);
            stats_fd_ = -1;
        }
#endif
        available_ = false;
    }

    VlessSockmapEngine(const VlessSockmapEngine&) = delete;
    VlessSockmapEngine& operator=(const VlessSockmapEngine&) = delete;

#if KERLICO_VLESS_HAS_SOCKMAP
    static int sys_bpf(enum bpf_cmd cmd, union bpf_attr* attr,
                       unsigned int size) noexcept {
        return static_cast<int>(::syscall(__NR_bpf, cmd, attr, size));
    }

    static uint64_t query_cookie(int fd) noexcept {
        uint64_t c = 0;
        socklen_t len = sizeof(c);
        if (::getsockopt(fd, SOL_SOCKET, SO_COOKIE, &c, &len) != 0) return 0;
        return c;
    }

    int update_sockhash(uint64_t key, int fd) noexcept {
        uint32_t v = static_cast<uint32_t>(fd);
        union bpf_attr attr;
        std::memset(&attr, 0, sizeof(attr));
        attr.map_fd = static_cast<uint32_t>(map_fd_);
        attr.key = reinterpret_cast<uint64_t>(&key);
        attr.value = reinterpret_cast<uint64_t>(&v);
        attr.flags = BPF_ANY;
        return sys_bpf(BPF_MAP_UPDATE_ELEM, &attr, sizeof(attr));
    }

    int update_stats_u64(uint64_t key, uint64_t val) noexcept {
        union bpf_attr attr;
        std::memset(&attr, 0, sizeof(attr));
        attr.map_fd = static_cast<uint32_t>(stats_fd_);
        attr.key = reinterpret_cast<uint64_t>(&key);
        attr.value = reinterpret_cast<uint64_t>(&val);
        attr.flags = BPF_ANY;
        return sys_bpf(BPF_MAP_UPDATE_ELEM, &attr, sizeof(attr));
    }

    static void delete_elem(int fd, uint64_t key) noexcept {
        if (fd < 0) return;
        union bpf_attr attr;
        std::memset(&attr, 0, sizeof(attr));
        attr.map_fd = static_cast<uint32_t>(fd);
        attr.key = reinterpret_cast<uint64_t>(&key);
        (void)sys_bpf(BPF_MAP_DELETE_ELEM, &attr, sizeof(attr));
    }

    static int create_map(enum bpf_map_type type, uint32_t key_sz,
                          uint32_t val_sz, uint32_t max_entries) noexcept {
        union bpf_attr attr;
        std::memset(&attr, 0, sizeof(attr));
        attr.map_type = type;
        attr.key_size = key_sz;
        attr.value_size = val_sz;
        attr.max_entries = max_entries;
        int fd = sys_bpf(BPF_MAP_CREATE, &attr, sizeof(attr));
        if (fd < 0 && max_entries > 8192u) {
            attr.max_entries = 8192u;
            fd = sys_bpf(BPF_MAP_CREATE, &attr, sizeof(attr));
        }
        return fd;
    }

    void init() noexcept {
        if (const char* env = std::getenv("KERLICO_NO_SOCKMAP");
            env != nullptr && env[0] == '1') {
            return;
        }
        map_fd_ = create_map(BPF_MAP_TYPE_SOCKHASH, sizeof(uint64_t),
                             sizeof(uint32_t), 65536u);
        if (map_fd_ < 0) return;

        stats_fd_ = create_map(BPF_MAP_TYPE_HASH, sizeof(uint64_t),
                               sizeof(uint64_t), 65536u);
        if (stats_fd_ < 0) {
            ::close(map_fd_);
            map_fd_ = -1;
            return;
        }

        // eBPF BPF_PROG_TYPE_SK_SKB (attached as BPF_SK_SKB_STREAM_VERDICT):
        //   r6 = r1                                 ; save struct __sk_buff *skb
        //   r0 = bpf_get_socket_cookie(r1)          ; helper 46
        //   *(u64 *)(r10 - 8) = r0                  ; stack key = cookie
        //   r1 = stats_fd (BPF_PSEUDO_MAP_FD)
        //   r2 = r10 - 8
        //   r0 = bpf_map_lookup_elem(r1, r2)        ; helper 1
        //   if (r0 == 0) goto redirect
        //   r3 = *(u32 *)(r6 + 0)                   ; skb->len (offset 0)
        //   lock *(u64 *)(r0 + 0) += r3             ; atomic u64 byte counter
        // redirect:
        //   r1 = r6                                 ; skb
        //   r2 = map_fd (BPF_PSEUDO_MAP_FD)
        //   r3 = r10 - 8                            ; &cookie
        //   r4 = 0                                  ; flags = 0 (TX egress)
        //   r0 = bpf_sk_redirect_hash(r1, r2, r3, r4) ; helper 72
        //   r0 = SK_PASS (1)                        ; never drop TCP bytes on map miss
        //   exit
        struct bpf_insn insns[] = {
            {BPF_ALU64 | BPF_MOV | BPF_X, BPF_REG_6, BPF_REG_1, 0, 0},
            {BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_get_socket_cookie},
            {BPF_STX | BPF_MEM | BPF_DW, BPF_REG_10, BPF_REG_0, -8, 0},
            {BPF_LD | BPF_DW | BPF_IMM, BPF_REG_1, BPF_PSEUDO_MAP_FD, 0, stats_fd_},
            {0, 0, 0, 0, 0},
            {BPF_ALU64 | BPF_MOV | BPF_X, BPF_REG_2, BPF_REG_10, 0, 0},
            {BPF_ALU64 | BPF_ADD | BPF_K, BPF_REG_2, 0, 0, -8},
            {BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_map_lookup_elem},
            {BPF_JMP | BPF_JEQ | BPF_K, BPF_REG_0, 0, 2, 0},
            {BPF_LDX | BPF_MEM | BPF_W, BPF_REG_3, BPF_REG_6, 0, 0},
            {BPF_STX | BPF_XADD | BPF_DW, BPF_REG_0, BPF_REG_3, 0, 0},
            {BPF_ALU64 | BPF_MOV | BPF_X, BPF_REG_1, BPF_REG_6, 0, 0},
            {BPF_LD | BPF_DW | BPF_IMM, BPF_REG_2, BPF_PSEUDO_MAP_FD, 0, map_fd_},
            {0, 0, 0, 0, 0},
            {BPF_ALU64 | BPF_MOV | BPF_X, BPF_REG_3, BPF_REG_10, 0, 0},
            {BPF_ALU64 | BPF_ADD | BPF_K, BPF_REG_3, 0, 0, -8},
            {BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_4, 0, 0, 0},
            {BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_sk_redirect_hash},
            {BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, SK_PASS},
            {BPF_JMP | BPF_EXIT, 0, 0, 0, 0},
        };

        static constexpr char kLicense[] = "GPL";
        union bpf_attr attr;
        std::memset(&attr, 0, sizeof(attr));
        attr.prog_type = BPF_PROG_TYPE_SK_SKB;
        attr.insn_cnt = static_cast<uint32_t>(sizeof(insns) / sizeof(insns[0]));
        attr.insns = reinterpret_cast<uint64_t>(insns);
        attr.license = reinterpret_cast<uint64_t>(kLicense);
        prog_fd_ = sys_bpf(BPF_PROG_LOAD, &attr, sizeof(attr));
        if (prog_fd_ < 0) {
            ::close(stats_fd_);
            ::close(map_fd_);
            stats_fd_ = -1;
            map_fd_ = -1;
            return;
        }

        std::memset(&attr, 0, sizeof(attr));
        attr.target_fd = static_cast<uint32_t>(map_fd_);
        attr.attach_bpf_fd = static_cast<uint32_t>(prog_fd_);
        attr.attach_type = BPF_SK_SKB_STREAM_VERDICT;
        if (sys_bpf(BPF_PROG_ATTACH, &attr, sizeof(attr)) != 0) {
            ::close(prog_fd_);
            ::close(stats_fd_);
            ::close(map_fd_);
            prog_fd_ = -1;
            stats_fd_ = -1;
            map_fd_ = -1;
            return;
        }

        available_ = true;
    }

    int map_fd_{-1};
    int stats_fd_{-1};
    int prog_fd_{-1};
#else
    void init() noexcept {}
#endif
    bool available_{false};
};

}  // namespace kerlico::vless
