#pragma once

#include "inbound.hpp"
#include "kerlico/core/fast_containers.hpp"
#include "kerlico/core/socket_tune.hpp"
#include "reality.hpp"
#include "reality_engine.hpp"
#include "server_stream.hpp"
#include "vless_enc.hpp"
#include "xhttp_h2.hpp"

#include <atomic>
#include <cstring>
#include <functional>
#include <mutex>
#include <tuple>

namespace kerlico {

namespace vless_detail {
class MuxSubStream;
}  // namespace vless_detail

// The address of Impl identifies reactor sessions owned by this inbound.
// Cleanup can outlive a worker, so callbacks that unregister descriptors
// lock a weak reference to Impl before accessing the active set.
struct VlessInbound::Impl : public std::enable_shared_from_this<Impl> {
    using XhttpSessionLane = vless_detail::XhttpSessionLane;
    using ReadChunkFn = vless_detail::ReadChunkFn;
    using ReadChunkTimeoutFn = vless_detail::ReadChunkTimeoutFn;
    using WriteBytesFn = vless_detail::WriteBytesFn;
    using MuxSubStream = vless_detail::MuxSubStream;

    static constexpr uint32_t kMaxTimeDiffSec = 60 * 60;  // REALITY default window (seconds)
    static constexpr int kVlessHeaderTimeoutMs = 15000;

    struct TargetProbeCache {
        std::mutex mutex;
        vless::reality::TargetPostHsProfile profile;
        std::atomic<bool> stop{false};
        int active_probe_fd{-1};
    };

    struct FullConeUdpLeg {
        struct Sink {
            uint64_t token{0};
            std::function<bool(const uint8_t*, size_t)> send;
            std::function<void()> on_leg_closed;
        };
        std::mutex sink_mutex;
        std::vector<Sink> sinks;  // back() is the active reply sink
        std::shared_ptr<MuxSubStream> sub;
    };

    struct FullConeKey {
        std::string email;
        std::array<uint8_t, 8> global_id{};
        std::string host;
        uint16_t port{0};

        bool operator<(const FullConeKey& o) const {
            return std::tie(email, global_id, host, port) <
                   std::tie(o.email, o.global_id, o.host, o.port);
        }
    };

    struct AuthUuidHash {
        size_t operator()(const std::array<uint8_t, 16>& k) const noexcept {
            uint64_t a = 0, b = 0;
            std::memcpy(&a, k.data(), 8);
            std::memcpy(&b, k.data() + 8, 8);
            uint64_t h = a ^ (b * 0x9e3779b97f4a7c15ULL);
            h ^= h >> 33;
            h *= 0xff51afd7ed558ccdULL;
            h ^= h >> 33;
            return static_cast<size_t>(h);
        }
    };

    struct UserSnapshot {
        FlatHashMap<std::array<uint8_t, 16>, VlessAccount, AuthUuidHash> by_key;
    };

    Impl(std::string tag_, Outbound& outbound_, Stats& stats_)
        : tag(std::move(tag_)),
          outbound(outbound_),
          stats(stats_),
          user_snapshot(std::make_shared<UserSnapshot>()),
          probe_cache(std::make_shared<TargetProbeCache>()),
          xhttp_unauth_bytes(std::make_shared<std::atomic<size_t>>(0)) {}

    std::string tag;
    Outbound& outbound;
    Stats& stats;

    std::atomic<int> listen_fd{-1};
    uint16_t bound_port{0};
    std::thread accept_thread;
    std::atomic<bool> stopping{false};
    CompactWorkerPool worker_pool_{128};
    std::atomic<size_t> active_fallbacks{0};

    std::mutex active_fds_mutex;
    FlatHashMap<int, uint8_t> active_fds;
    std::vector<std::weak_ptr<vless::xhttp::H2Connection>> active_h2_conns;

    // Writer-locked, reader-lock-free immutable user directory snapshot.
    std::mutex users_mutex;
    std::map<std::array<uint8_t, 16>, VlessAccount> accounts;
    std::shared_ptr<const UserSnapshot> user_snapshot;

    void publish_user_snapshot_locked() {
        auto snap = std::make_shared<UserSnapshot>();
        for (const auto& [k, v] : accounts) {
            snap->by_key.insert_or_assign(k, v);
        }
        std::atomic_store_explicit(&user_snapshot,
                                   std::shared_ptr<const UserSnapshot>(std::move(snap)),
                                   std::memory_order_release);
    }

    // REALITY & transport settings.
    std::array<uint8_t, 32> private_key{};
    std::set<std::string> server_names;
    std::set<std::array<uint8_t, 8>> short_ids;
    std::string dest_host;
    uint16_t dest_port{};
    VlessListenOptions options;
    bool is_xhttp{false};
    bool has_reality{true};
    std::shared_ptr<vless::enc::ServerState> enc_state;

    // Cached startup post-handshake profile (CCS + NewSessionTicket lengths).
    std::shared_ptr<TargetProbeCache> probe_cache;
    // Time-windowed ClientHello session_id anti-replay cache (replays fall back to dest).
    vless::reality::RealityReplayFilter replay_filter{2 * kMaxTimeDiffSec + 60};

    // Shared XHTTP split-session table across connections (`session_uuid` -> lane).
    std::mutex sessions_mutex;
    FlatHashMap<std::string, std::shared_ptr<XhttpSessionLane>> xhttp_sessions;
    int64_t last_xhttp_sweep_ms{0};
    std::shared_ptr<std::atomic<size_t>> xhttp_unauth_bytes;

    // Shared XUDP FullCone UDP legs keyed by (user, GlobalID, dst_host, dst_port).
    std::mutex fullcone_mutex;
    std::map<FullConeKey, std::shared_ptr<FullConeUdpLeg>> fullcone_legs;
    std::atomic<uint64_t> next_fullcone_token{1};

    void register_fd(int fd) {
        std::lock_guard<std::mutex> lock(active_fds_mutex);
        active_fds.insert_or_assign(fd, 1);
    }

    void unregister_fd(int fd) {
        std::lock_guard<std::mutex> lock(active_fds_mutex);
        active_fds.erase(fd);
    }

    std::shared_ptr<DnsResolver> node_resolver() const {
        if (auto route = outbound.get_node_route(tag)) {
            if (route->dns) return route->dns;
        }
        return outbound.dns();
    }

    bool lookup_account(const vless::Request& req, std::string& out_email,
                        bool& out_use_vision, bool& out_allow_mux_tcp);

    std::shared_ptr<XhttpSessionLane> get_xhttp_lane(const std::string& session_id,
                                                     bool claiming_download);
    void remove_xhttp_lane(const std::string& session_id,
                           const std::shared_ptr<XhttpSessionLane>& lane);
    void dispatch_generic_vless(ReadChunkFn reader, WriteBytesFn writer,
                                ReadChunkTimeoutFn reader_timeout = {},
                                std::shared_ptr<vless::xhttp::H2Stream> xhttp_down = nullptr,
                                std::shared_ptr<vless::xhttp::H2Stream> xhttp_up = nullptr,
                                std::shared_ptr<XhttpSessionLane> xhttp_lane = nullptr,
                                bool* xhttp_adopted = nullptr,
                                std::function<void()> on_xhttp_teardown = {});
    void serve_xhttp_stream(std::shared_ptr<vless::xhttp::H2Stream> stream);

    void serve_mux_carrier(std::shared_ptr<InboundStream> carrier,
                           const std::string& email, bool allow_tcp);
    void close_mux_sessions();

    void serve();
    int effective_fallback_idle_ms() const noexcept;
    void fallback_relay(int client_fd, int dest_fd);
    bool authenticate_reality(const vless::reality::ClientHello& hello,
                              std::array<uint8_t, vless::reality::kAuthKeyLength>& out_auth_key);
    void handle_connection(int fd, bool& fd_adopted);
};

}  // namespace kerlico
