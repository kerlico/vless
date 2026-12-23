#pragma once

/// The single dialing module. Inbounds hand off flows; only this module picks
/// an exit, resolves domains via the standalone DNS module (`libkerlico-dns`),
/// and dials. Supports the five exits, node rules, sniffing/FakeDNS restore,
/// and the multi-landing failover model from docs/project.md §3.

#include "../core/domain.hpp"
#include "../dns/dns.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace kerlico {

struct TrafficCounters {
    std::shared_ptr<std::atomic<uint64_t>> uplink[3];
    std::shared_ptr<std::atomic<uint64_t>> downlink[3];
    // Optional 4th counter for `outbound>>>landing>>>endpoint>>><name>>>>...`
    std::shared_ptr<std::atomic<uint64_t>> endpoint_uplink;
    std::shared_ptr<std::atomic<uint64_t>> endpoint_downlink;
};

class Stats {
public:
    void add(const std::string& name, uint64_t bytes);
    uint64_t get(const std::string& name) const;
    std::map<std::string, uint64_t> snapshot(const std::string& pattern = "") const;
    TrafficCounters bind(const std::string& user, const std::string& node,
                         const std::string& exit_tag);
    std::shared_ptr<std::atomic<uint64_t>> counter_handle(const std::string& name);

private:
    mutable std::mutex mutex_;
    std::map<std::string, std::shared_ptr<std::atomic<uint64_t>>> counts_;
};

/// The byte stream an inbound hands to the outbound. Blocking reads/writes;
/// UDP semantics are one read/write per datagram.
class InboundStream {
public:
    virtual ~InboundStream() = default;
    // Reads from the user connection. Returns 0 on EOF (TCP), throws
    // OpenError on failure.
    virtual size_t read(uint8_t* buffer, size_t capacity) = 0;
    // Writes to the user connection. Returns bytes accepted.
    virtual size_t write(const uint8_t* data, size_t length) = 0;
    // Signals TCP write half-close (EOF on outgoing direction) while keeping reads open.
    virtual void close_write() {}
    // Aborts both directions on idle timeout or transport error, waking any blocked read().
    virtual void abort() { close_write(); }
    // Optional zero-copy kernel splice hooks: when a TCP direction is in raw
    // unencrypted passthrough with zero buffered user-space bytes (e.g. SOCKS5 TCP,
    // XTLS-Vision after kCommandDirect, ShadowTLS v1 post-handshake), returning
    // fd >= 0 lets Outbound splice() directly in kernel space on Linux.
    virtual int splice_read_fd() const { return -1; }
    virtual int splice_write_fd() const { return -1; }
    // Reports the dial result to the client protocol before copying starts.
    virtual void report_connect(bool ok) { (void)ok; }
    // Returns true if the protocol requires a connect-accepted reply before
    // the client will send initial payload bytes (e.g. SOCKS5 CONNECT).
    virtual bool needs_connect_reply_before_sniff() const { return false; }
    // Timed read used by protocol sniffing (timeout_ms > 0).
    // Returns >0 bytes read, 0 on EOF, -1 on timeout (no data available yet),
    // or -2 when unimplemented (caller falls back to fd poll or mock read).
    virtual int64_t read_sniff(uint8_t* buffer, size_t capacity, int timeout_ms) {
        (void)buffer;
        (void)capacity;
        (void)timeout_ms;
        return -2;
    }
    // Optional zero-thread native TCP socket adoption hook: called by
    // `Outbound::dial_native` AFTER dialing `target_fd` and reporting connect
    // when `splice_*_fd() < 0`. Returning true transfers ownership of
    // `target_fd` (closing it on completion/error and crediting `counters`) to
    // an event-driven kqueue/epoll relay reactor without per-stream threads.
    virtual bool try_adopt_native_tcp_fd(int target_fd,
                                         const TrafficCounters& counters,
                                         int idle_timeout_sec,
                                         const uint8_t* initial_uplink = nullptr,
                                         size_t initial_uplink_len = 0) {
        (void)target_fd;
        (void)counters;
        (void)idle_timeout_sec;
        (void)initial_uplink;
        (void)initial_uplink_len;
        return false;
    }
    // Optional zero-thread native connected UDP socket adoption hook: called by
    // `Outbound::dial_native` for Transport::Udp AFTER connect() and report_connect.
    // Returning true transfers ownership of `target_fd` to an event-driven reactor
    // so uplink datagrams write directly to `target_fd` without per-leg threads or
    // futex wakeups.
    virtual bool try_adopt_native_udp_fd(int target_fd,
                                         const TrafficCounters& counters,
                                         int idle_timeout_sec,
                                         const uint8_t* initial_datagram = nullptr,
                                         size_t initial_datagram_len = 0) {
        (void)target_fd;
        (void)counters;
        (void)idle_timeout_sec;
        (void)initial_datagram;
        (void)initial_datagram_len;
        return false;
    }
};

/// One flow handed from an inbound node to the outbound module.
struct Handoff {
    std::string node;
    std::string user;
    Destination destination;
    std::shared_ptr<InboundStream> stream;
};

/// A landing endpoint: a remote proxy the outbound dials with this callback.
using LandFn = std::function<std::shared_ptr<InboundStream>(const Destination&)>;

struct LandingEndpoint {
    std::string name;
    LandFn dial;
};

/// An ordered landing policy: try endpoints in order until one lands.
struct LandingPolicy {
    std::string name;
    std::vector<std::string> endpoints;  // endpoint names, fixed order
};

/// The resolved target of a landing reference (bare `landing` or
/// `landing:<name>`): an ordered endpoint list to fail over.
struct LandingSelection {
    std::vector<const LandingEndpoint*> endpoints;
};

struct Rule {
    std::vector<std::string> lines;
    OutboundChoice choice{OutboundChoice::Default};
    // For `landing:<name>` rules: the named policy or endpoint.
    std::optional<std::string> landing_name;
};

/// Per-node routing and DNS configuration registered by Server at startup.
struct NodeRoute {
    std::vector<Rule> rules;
    OutboundChoice default_choice{OutboundChoice::Default};
    std::optional<std::string> landing_policy;
    bool sniff{false};
    // Optional node-specific DNS resolver; defaults to Outbound::dns().
    std::shared_ptr<DnsResolver> dns;
};

class Outbound {
public:
    Outbound();

    // --- standalone DNS module integration (invoked by default for nodes) ---
    void set_dns(std::shared_ptr<DnsResolver> resolver);
    std::shared_ptr<DnsResolver> dns() const;

    // --- post-rule private-IP guard (docs/project.md §2.3 & §4.2) ---
    // When enabled, private/loopback/link-local destinations routed to Landing
    // or Warp are overridden to the matching Native exit. Defaults to false on
    // bare Outbound instances so loopback landing unit tests remain unaffected.
    void set_bypass_private_ip(bool enabled);
    bool bypass_private_ip() const;

    // --- UDP session stickiness TTL (docs/project.md §3.3 & §4.3, default 300s) ---
    void set_udp_session_ttl(std::chrono::milliseconds ttl);

    // Sweeps expired UDP sticky sessions and expired DNS cache entries.
    size_t prune_expired();

    // --- per-node routing registration ---
    void set_node_route(const std::string& node_tag, NodeRoute route);
    std::optional<NodeRoute> get_node_route(const std::string& node_tag) const;

    // --- landing registry ---
    void add_landing_endpoint(LandingEndpoint endpoint);
    void add_landing_policy(LandingPolicy policy);
    void set_default_landing_policy(const std::string& name);
    // Resolves `landing` (default policy) or `landing:<name>`.
    // Returns nullopt when the name is unknown or the default is unset.
    std::optional<LandingSelection> resolve_landing(const std::optional<std::string>& name) const;

    // --- dispatch ---
    // Dispatches using the registered NodeRoute for `flow.node` (or defaults).
    bool dispatch_node(Handoff flow, Stats& stats);

    // Picks the exit via rules (then node default), dials once, and copies
    // until the flow ends. Returns false when the dial failed.
    bool dispatch(Handoff flow, const std::vector<Rule>& rules, OutboundChoice node_default,
                  Stats& stats, const std::optional<std::string>& node_landing_policy);

private:
    bool dispatch_with_dns(Handoff flow, const std::vector<Rule>& rules,
                           OutboundChoice node_default, Stats& stats,
                           const std::optional<std::string>& node_landing_policy,
                           bool sniff, const std::shared_ptr<DnsResolver>& resolver);

    void attach_dns_hook(const std::shared_ptr<DnsResolver>& resolver);
    std::optional<std::vector<uint8_t>> exchange_dns_upstream(const DnsUpstream& upstream,
                                                              Transport transport,
                                                              const uint8_t* query,
                                                              size_t length) const;

    static std::optional<Exit> default_exit_for(const ResolvedAddresses& resolved);
    Exit choose_exit(const std::optional<std::string>& rule_host, const std::vector<Rule>& rules,
                     OutboundChoice node_default, const Destination& destination,
                     const DnsResolver& resolver,
                     std::optional<ResolvedAddresses>& resolved_cache,
                     std::optional<std::string>& landing_name) const;
    bool try_sniff_flow(Handoff& flow, bool& connect_already_reported,
                        std::optional<std::string>& rule_host) const;
    bool dial_native(const Destination& destination, Handoff& flow, Exit exit,
                     TrafficCounters& counters, const DnsResolver& resolver,
                     std::optional<ResolvedAddresses>& resolved_cache,
                     bool connect_already_reported) const;
    bool dial_landing(const LandingSelection& selection, Handoff& flow, TrafficCounters& counters,
                      Stats& stats, const Destination& destination,
                      bool connect_already_reported,
                      std::string* chosen_endpoint_out = nullptr) const;

    struct UdpSessionEntry {
        Exit exit{Exit::NativeV4};
        std::optional<std::string> pinned_landing_endpoint;
        std::chrono::steady_clock::time_point last_used;
    };

    mutable std::mutex dns_mutex_;
    std::shared_ptr<DnsResolver> dns_;

    mutable std::mutex route_mutex_;
    std::unordered_map<std::string, NodeRoute> node_routes_;

    mutable std::mutex landing_mutex_;
    std::map<std::string, LandingEndpoint> endpoints_;
    std::map<std::string, LandingPolicy> policies_;
    std::optional<std::string> default_policy_;

    std::atomic<bool> bypass_private_ip_{false};
    std::atomic<int64_t> udp_session_ttl_ms_{300'000};
    mutable std::mutex udp_sessions_mutex_;
    mutable std::unordered_map<std::string, UdpSessionEntry> udp_sessions_;
};

}  // namespace kerlico
