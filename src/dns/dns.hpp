#pragma once

/// Standalone DNS module (libkerlico-dns).
///
/// Features (docs/project.md §4.4):
///   - `hosts` exact matching first (case-insensitive, trailing-dot normalized)
///   - `queryStrategy`: UseIP (A+AAAA), UseIPv4 (A), UseIPv6 (AAAA)
///   - RFC 1035 wire-format UDP/TCP queries with EDNS0, CNAME chain following,
///     compression-pointer safety checks, and automatic TCP retry on TC=1
///   - Custom upstream exchange hook so `Outbound` can route DNS queries over
///     Native exits or ordered `Landing` failover policies
///   - Bounded TTL cache
///   - FakeDNS bidirectional pool (198.18.0.0/15 and fc00::/18)
///   - Optional UDP + TCP DNS listener
///   - Built-in default instance invoked by every node's outbound by default.

#include "../core/domain.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace kerlico {

enum class QueryStrategy { UseIP, UseIPv4, UseIPv6 };

struct DnsUpstream {
    std::string address;                 // IPv4 or IPv6 literal
    uint16_t port{53};
    Transport transport{Transport::Udp}; // udp (default) or tcp
    std::string outbound{"default"};     // OutboundChoice or "landing:<name>"
};

struct ResolvedAddresses {
    std::vector<std::string> v4;
    std::vector<std::string> v6;

    bool empty() const { return v4.empty() && v6.empty(); }
    std::vector<std::string> all() const {
        std::vector<std::string> out;
        out.reserve(v4.size() + v6.size());
        out.insert(out.end(), v4.begin(), v4.end());
        out.insert(out.end(), v6.begin(), v6.end());
        return out;
    }
};

struct DnsParsedAnswer {
    bool truncated{false};
    uint8_t rcode{0};
    uint32_t min_ttl{60};
    std::vector<std::string> addresses;
};

namespace dns_wire {

constexpr uint16_t kTypeA = 1;
constexpr uint16_t kTypeCname = 5;
constexpr uint16_t kTypeAAAA = 28;
constexpr uint16_t kTypeOpt = 41;
constexpr uint16_t kClassIn = 1;

// Builds a standard recursive DNS query packet (with optional EDNS0 4096).
std::optional<std::vector<uint8_t>> build_query(uint16_t id, const std::string& qname,
                                                uint16_t qtype, bool edns = true);

// Parses and validates a DNS response against expected id/qname/qtype.
// Follows CNAME chains and rejects malformed compression pointers or bounds.
std::optional<DnsParsedAnswer> parse_response(const uint8_t* packet, size_t length,
                                              uint16_t expected_id,
                                              const std::string& expected_qname,
                                              uint16_t expected_qtype);

// Performs a direct native UDP or 2-byte-prefixed TCP DNS exchange to ip:port.
std::optional<std::vector<uint8_t>> native_exchange(const std::string& ip, uint16_t port,
                                                    Transport transport, const uint8_t* query,
                                                    size_t length, int timeout_ms = 3000);

// Normalizes a hostname (lowercase, strips trailing dot).
std::string normalize_host(const std::string& host);

// Classifies an IP literal: 4 for IPv4, 6 for IPv6, 0 if not an IP literal.
int ip_literal_family(const std::string& text);

}  // namespace dns_wire

/// Hook supplied by Outbound to route an upstream DNS packet over a specific
/// exit (including `landing` / `landing:<name>` sequential failover).
using DnsExchangeFn = std::function<std::optional<std::vector<uint8_t>>(
    const DnsUpstream& upstream, Transport transport, const uint8_t* query, size_t length)>;

struct DnsConfig {
    QueryStrategy strategy{QueryStrategy::UseIP};
    std::map<std::string, std::vector<std::string>> hosts;  // normalized name -> IPs
    std::vector<DnsUpstream> servers;
    bool fakedns{false};
    std::optional<std::string> listen;
    std::optional<uint16_t> listen_port;

    static std::optional<DnsConfig> parse(const std::string& json_text, std::string& error);

    // Convenience one-shot lookup using this config.
    std::vector<std::string> lookup(const std::string& host) const;
};

/// Bidirectional FakeDNS pool (198.18.0.0/15 for IPv4, fc00::/18 for IPv6)
/// with LRU eviction so active connections' FakeIPs are not overwritten.
class FakeDnsPool {
public:
    explicit FakeDnsPool(uint32_t max_entries = 16384);

    std::string allocate_v4(const std::string& domain);
    std::string allocate_v6(const std::string& domain);
    std::optional<std::string> restore(const std::string& ip_literal) const;

    // Returns true iff `ip_literal` is a valid IPv4 in 198.18.0.0/15 or IPv6 in fc00::/18.
    static bool is_in_fake_pool(const std::string& ip_literal);

private:
    struct Entry {
        std::string domain;
        std::string ip;
    };
    struct FamilyPool {
        uint32_t next_offset{1};
        std::list<Entry> lru;  // front = most recently used, back = least recently used
        std::unordered_map<std::string, std::list<Entry>::iterator> by_domain;
        std::unordered_map<std::string, std::list<Entry>::iterator> by_ip;
    };

    mutable std::mutex mutex_;
    uint32_t max_entries_{16384};
    mutable FamilyPool v4_pool_;
    mutable FamilyPool v6_pool_;
};

/// Thread-safe DNS resolver shared across nodes via Outbound (and DNS listener).
class DnsResolver {
public:
    struct ListenerAnswer {
        std::vector<std::string> addresses;
        uint8_t rcode{0};  // 0=NOERROR, 2=SERVFAIL, 3=NXDOMAIN
    };

    explicit DnsResolver(DnsConfig config = {});

    const DnsConfig& config() const { return config_; }
    bool fake_enabled() const { return config_.fakedns; }

    void set_exchange_fn(DnsExchangeFn fn);

    // Resolves `host` according to hosts -> cache -> upstreams -> fallback,
    // filtered by `strategy_override` (or config_.strategy when nullopt).
    ResolvedAddresses resolve(const std::string& host,
                              std::optional<QueryStrategy> strategy_override = std::nullopt) const;

    // Resolves a single DNS listener question (honoring `hosts` before FakeDNS
    // and reporting SERVFAIL/NXDOMAIN accurately).
    ListenerAnswer resolve_for_listener(const std::string& qname, uint16_t qtype) const;

    // Flat address list (IPv4 first, then IPv6).
    std::vector<std::string> lookup(const std::string& host) const;

    // Restores a FakeDNS IP back to its original hostname when FakeDNS is active.
    std::optional<std::string> restore_fake_ip(const std::string& host_or_ip) const;

    // Sweeps expired TTL entries from the DNS cache; returns number of entries removed.
    size_t prune_expired() const;

    FakeDnsPool& fake_pool() { return fake_pool_; }
    const FakeDnsPool& fake_pool() const { return fake_pool_; }

private:
    std::optional<DnsParsedAnswer> query_type(const std::string& norm_host, uint16_t qtype) const;
    std::optional<std::vector<uint8_t>> exchange_once(const DnsUpstream& upstream,
                                                      Transport transport,
                                                      const std::vector<uint8_t>& packet) const;

    DnsConfig config_;
    mutable std::mutex hook_mutex_;
    DnsExchangeFn exchange_fn_;

    struct CacheEntry {
        std::vector<std::string> addresses;
        uint8_t rcode{0};
        std::chrono::steady_clock::time_point expires_at;
    };
    mutable std::mutex cache_mutex_;
    mutable std::unordered_map<std::string, CacheEntry> cache_;

    mutable FakeDnsPool fake_pool_;
};

/// UDP + TCP DNS server listener answering A/AAAA from FakeDNS or DnsResolver.
class DnsListener {
public:
    explicit DnsListener(std::shared_ptr<DnsResolver> resolver);
    ~DnsListener();

    bool start(const std::string& address, uint16_t port);
    void stop();
    uint16_t bound_udp_port() const { return udp_port_; }
    uint16_t bound_tcp_port() const { return tcp_port_; }

private:
    void udp_loop();
    void tcp_accept_loop();
    void handle_tcp_client(int client_fd);
    std::optional<std::vector<uint8_t>> answer_packet(const uint8_t* query, size_t length,
                                                      size_t max_payload);

    std::shared_ptr<DnsResolver> resolver_;
    int udp_fd_{-1};
    int tcp_fd_{-1};
    uint16_t udp_port_{0};
    uint16_t tcp_port_{0};
    std::atomic<bool> stopping_{false};
    std::thread udp_thread_;
    std::thread tcp_thread_;
};

}  // namespace kerlico
