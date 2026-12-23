#include "../outbound.hpp"

#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <thread>
#include <unordered_map>

using namespace kerlico;

namespace {

class EchoStream : public InboundStream {
public:
    explicit EchoStream(bool alive) : alive_(alive) {}

    size_t read(uint8_t* buffer, size_t capacity) override {
        std::unique_lock<std::mutex> lock(mutex_);
        ready_.wait(lock, [&] { return !pending_.empty() || !more_; });
        if (pending_.empty() && !more_) return 0;
        size_t n = std::min(capacity, pending_.size());
        std::memcpy(buffer, pending_.data(), n);
        pending_.erase(0, n);
        return n;
    }

    size_t write(const uint8_t* data, size_t length) override {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!alive_) throw OpenError(OpenError::Kind::Transport);
        received_.insert(received_.end(), data, data + length);
        pending_.insert(pending_.end(), data, data + length);
        ready_.notify_all();
        return length;
    }

    std::string received() {
        std::lock_guard<std::mutex> lock(mutex_);
        return received_;
    }

    void close_write() override {
        std::lock_guard<std::mutex> lock(mutex_);
        more_ = false;
        ready_.notify_all();
    }

    void finish() {
        close_write();
    }

private:
    std::mutex mutex_;
    std::condition_variable ready_;
    std::string pending_;
    std::string received_;
    bool more_{true};
    bool alive_;
};

class UserStream : public InboundStream {
public:
    size_t read(uint8_t* buffer, size_t capacity) override {
        std::lock_guard<std::mutex> lock(mutex_);
        if (at_end_) return 0;
        std::string payload = "ping";
        size_t n = std::min(capacity, payload.size());
        std::memcpy(buffer, payload.data(), n);
        at_end_ = true;
        return n;
    }

    size_t write(const uint8_t* data, size_t length) override {
        std::lock_guard<std::mutex> lock(mutex_);
        received_.insert(received_.end(), data, data + length);
        return length;
    }

    std::string received() {
        std::lock_guard<std::mutex> lock(mutex_);
        return received_;
    }

    bool connected{false};

    void report_connect(bool ok) override { connected = ok; }

private:
    std::mutex mutex_;
    std::string received_;
    bool at_end_{false};
};

int g_dial_attempts = 0;

}  // namespace

int main() {
    // Policy [bad, good]: the first dial throws, failover reaches the second.
    {
        g_dial_attempts = 0;
        Outbound outbound;
        outbound.add_landing_endpoint({"bad", [](const Destination&) -> std::shared_ptr<InboundStream> {
            ++g_dial_attempts;
            throw OpenError(OpenError::Kind::Transport);
        }});
        outbound.add_landing_endpoint({"good", [&](const Destination&) -> std::shared_ptr<InboundStream> {
            ++g_dial_attempts;
            return std::make_shared<EchoStream>(true);
        }});
        outbound.add_landing_policy({"pool", {"bad", "good"}});
        outbound.set_default_landing_policy("pool");

        auto user = std::make_shared<UserStream>();
        Handoff flow{"node", "alice", Destination{"example.test", 443, Transport::Tcp}, user};
        Rule landing_rule;
        landing_rule.lines = {"keyword:example"};
        landing_rule.choice = OutboundChoice::Landing;
        std::vector<Rule> rules{landing_rule};

        Stats stats;
        assert(outbound.dispatch(std::move(flow), rules, OutboundChoice::Default, stats, std::nullopt));
        assert(g_dial_attempts == 2);
        assert(user->connected);
        assert(user->received() == "ping");
    }

    // All endpoints fail: the dial fails once per endpoint, then the flow ends.
    {
        g_dial_attempts = 0;
        Outbound outbound;
        outbound.add_landing_endpoint({"a", [](const Destination&) -> std::shared_ptr<InboundStream> {
            ++g_dial_attempts;
            return nullptr;
        }});
        outbound.add_landing_endpoint({"b", [](const Destination&) -> std::shared_ptr<InboundStream> {
            ++g_dial_attempts;
            throw OpenError(OpenError::Kind::Transport);
        }});
        outbound.add_landing_policy({"pool", {"a", "b"}});
        outbound.set_default_landing_policy("pool");

        auto user = std::make_shared<UserStream>();
        Handoff flow{"node", "alice", Destination{"example.test", 443, Transport::Tcp}, user};
        Rule landing_rule;
        landing_rule.lines = {"keyword:example"};
        landing_rule.choice = OutboundChoice::Landing;
        std::vector<Rule> rules{landing_rule};

        Stats stats;
        assert(!outbound.dispatch(std::move(flow), rules, OutboundChoice::Default, stats, std::nullopt));
        assert(g_dial_attempts == 2);
        assert(!user->connected);
    }

    // A named endpoint rule picks that endpoint exactly, not the whole policy.
    {
        Outbound outbound;
        int dialed_a = 0, dialed_b = 0;
        outbound.add_landing_endpoint({"a", [&](const Destination&) -> std::shared_ptr<InboundStream> {
            ++dialed_a;
            return std::make_shared<EchoStream>(true);
        }});
        outbound.add_landing_endpoint({"b", [&](const Destination&) -> std::shared_ptr<InboundStream> {
            ++dialed_b;
            return std::make_shared<EchoStream>(true);
        }});
        outbound.add_landing_policy({"pool", {"a", "b"}});
        outbound.set_default_landing_policy("pool");

        auto user = std::make_shared<UserStream>();
        Handoff flow{"node", "alice", Destination{"example.test", 443, Transport::Tcp}, user};
        Rule rule;
        rule.lines = {"keyword:example"};
        rule.choice = OutboundChoice::Landing;
        rule.landing_name = "b";
        std::vector<Rule> rules{rule};

        Stats stats;
        assert(outbound.dispatch(std::move(flow), rules, OutboundChoice::Default, stats, std::nullopt));
        assert(dialed_a == 0 && dialed_b == 1);
    }

    // The node default landing uses the node's own policy before the global one.
    {
        Outbound outbound;
        int global_dials = 0, node_dials = 0;
        outbound.add_landing_endpoint({"g", [&](const Destination&) -> std::shared_ptr<InboundStream> {
            ++global_dials;
            return std::make_shared<EchoStream>(true);
        }});
        outbound.add_landing_endpoint({"n", [&](const Destination&) -> std::shared_ptr<InboundStream> {
            ++node_dials;
            return std::make_shared<EchoStream>(true);
        }});
        outbound.add_landing_policy({"global-pool", {"g"}});
        outbound.add_landing_policy({"node-pool", {"n"}});
        outbound.set_default_landing_policy("global-pool");

        auto user = std::make_shared<UserStream>();
        Handoff flow{"node", "alice", Destination{"example.test", 443, Transport::Tcp}, user};
        std::vector<Rule> no_rules;

        Stats stats;
        assert(outbound.dispatch(std::move(flow), no_rules, OutboundChoice::Landing, stats,
                                 std::string("node-pool")));
        assert(global_dials == 0 && node_dials == 1);
    }

    // Sniffing deadlock prevention: needs_connect_reply_before_sniff() reports
    // connect(true) once BEFORE read_sniff(), and server-first timeout (-1)
    // falls through cleanly to dialing without deadlock.
    {
        class SniffMockStream : public InboundStream {
        public:
            explicit SniffMockStream(int64_t sniff_result, std::string payload = "")
                : sniff_result_(sniff_result), payload_(std::move(payload)) {}

            bool needs_connect_reply_before_sniff() const override { return true; }

            void report_connect(bool ok) override {
                ++connect_reports;
                last_ok = ok;
            }

            int64_t read_sniff(uint8_t* buffer, size_t capacity, int timeout_ms) override {
                assert(connect_reports == 1 && last_ok);  // MUST be reported before sniffing!
                assert(timeout_ms > 0);
                if (sniff_result_ > 0) {
                    size_t n = std::min(capacity, payload_.size());
                    std::memcpy(buffer, payload_.data(), n);
                    payload_consumed_ = true;
                    return static_cast<int64_t>(n);
                }
                return sniff_result_;
            }

            size_t read(uint8_t* buffer, size_t capacity) override {
                if (payload_consumed_ || payload_.empty()) return 0;
                payload_consumed_ = true;
                size_t n = std::min(capacity, payload_.size());
                std::memcpy(buffer, payload_.data(), n);
                return n;
            }

            size_t write(const uint8_t* data, size_t length) override {
                received.append(reinterpret_cast<const char*>(data), length);
                return length;
            }

            int connect_reports{0};
            bool last_ok{false};
            std::string received;

        private:
            int64_t sniff_result_;
            std::string payload_;
            bool payload_consumed_{false};
        };

        Outbound outbound;
        std::string hit_ep;
        outbound.add_landing_endpoint({"ep-http", [&](const Destination&) {
            hit_ep = "ep-http";
            return std::make_shared<EchoStream>(true);
        }});
        outbound.add_landing_endpoint({"ep-default", [&](const Destination&) {
            hit_ep = "ep-default";
            return std::make_shared<EchoStream>(true);
        }});
        NodeRoute nr;
        nr.sniff = true;
        nr.default_choice = OutboundChoice::Landing;
        nr.landing_policy = "ep-default";
        nr.rules = {Rule{{"full:sniffed.example.test"}, OutboundChoice::Landing, "ep-http"}};
        outbound.set_node_route("sniff-node", nr);

        Stats stats;
        // 1) Client-first HTTP over IP literal: connects reported once before sniff, routes by Host.
        {
            const std::string req = "GET / HTTP/1.1\r\nHost: sniffed.example.test\r\n\r\n";
            auto st = std::make_shared<SniffMockStream>(static_cast<int64_t>(req.size()), req);
            Handoff flow{"sniff-node", "alice", Destination{"203.0.113.5", 80, Transport::Tcp}, st};
            assert(outbound.dispatch_node(std::move(flow), stats));
            assert(hit_ep == "ep-http");
            assert(st->connect_reports == 1 && st->last_ok);
            assert(st->received == req);
        }

        // 2) Server-first protocol (read_sniff returns -1 timeout): no deadlock, falls back to default.
        {
            hit_ep.clear();
            auto st = std::make_shared<SniffMockStream>(-1, "ssh-client-after-banner");
            Handoff flow{"sniff-node", "alice", Destination{"203.0.113.5", 22, Transport::Tcp}, st};
            assert(outbound.dispatch_node(std::move(flow), stats));
            assert(hit_ep == "ep-default");
            assert(st->connect_reports == 1 && st->last_ok);
            assert(st->received == "ssh-client-after-banner");
        }
    }

    // FakeDNS unmapped FakeIP rejection: stale 198.18.x.y / fc00::x must be rejected, not dialed.
    {
        std::string err;
        auto dns_cfg = DnsConfig::parse(R"({ "fakedns": true })", err);
        assert(dns_cfg.has_value());
        auto resolver = std::make_shared<DnsResolver>(*dns_cfg);

        int land_dials = 0;
        Outbound outbound;
        outbound.set_dns(resolver);
        outbound.add_landing_endpoint({"ep", [&](const Destination&) {
            ++land_dials;
            return std::make_shared<EchoStream>(true);
        }});
        NodeRoute nr;
        nr.default_choice = OutboundChoice::Landing;
        nr.landing_policy = "ep";
        outbound.set_node_route("fake-node", nr);

        Stats stats;
        // Unmapped IPv4 FakeIP -> rejected before landing dial.
        {
            auto user = std::make_shared<UserStream>();
            Handoff flow{"fake-node", "alice", Destination{"198.18.12.34", 443, Transport::Tcp},
                         user};
            assert(!outbound.dispatch_node(std::move(flow), stats));
            assert(land_dials == 0 && !user->connected);
        }
        // Unmapped IPv6 FakeIP -> rejected before landing dial.
        {
            auto user = std::make_shared<UserStream>();
            Handoff flow{"fake-node", "alice", Destination{"fc00::99", 443, Transport::Tcp}, user};
            assert(!outbound.dispatch_node(std::move(flow), stats));
            assert(land_dials == 0 && !user->connected);
        }
        // Mapped FakeIP -> restored to real domain and dialed through landing.
        {
            std::string mapped_ip = resolver->fake_pool().allocate_v4("real.fake.test");
            auto user = std::make_shared<UserStream>();
            Handoff flow{"fake-node", "alice", Destination{mapped_ip, 443, Transport::Tcp}, user};
            assert(outbound.dispatch_node(std::move(flow), stats));
            assert(land_dials == 1 && user->connected);
        }
    }

    // Post-rule private-IP guard when enabled: private IP routed to Landing is overridden to Native.
    {
        int land_dials = 0;
        Outbound outbound;
        outbound.set_bypass_private_ip(true);
        outbound.add_landing_endpoint({"ep", [&](const Destination&) {
            ++land_dials;
            return std::make_shared<EchoStream>(true);
        }});
        outbound.add_landing_policy({"pool", {"ep"}});
        outbound.set_default_landing_policy("pool");

        // Destination 127.0.0.1:1 (closed port) would have succeeded via mock landing `ep`,
        // so failing native dial with land_dials == 0 proves it bypassed Landing!
        auto user = std::make_shared<UserStream>();
        Handoff flow{"node", "alice", Destination{"127.0.0.1", 1, Transport::Tcp}, user};
        Stats stats;
        assert(!outbound.dispatch(std::move(flow), {}, OutboundChoice::Landing, stats,
                                  std::nullopt));
        assert(land_dials == 0);
    }

    // UDP sticky session table: pins working landing endpoint until idle TTL resets.
    {
        int bad_dials = 0, good_dials = 0;
        Outbound outbound;
        outbound.set_udp_session_ttl(std::chrono::milliseconds(60));
        outbound.add_landing_endpoint({"bad", [&](const Destination&) -> std::shared_ptr<InboundStream> {
            ++bad_dials;
            return nullptr;
        }});
        outbound.add_landing_endpoint({"good", [&](const Destination&) -> std::shared_ptr<InboundStream> {
            ++good_dials;
            return std::make_shared<EchoStream>(true);
        }});
        outbound.add_landing_policy({"udp-pool", {"bad", "good"}});
        outbound.set_default_landing_policy("udp-pool");

        Stats stats;
        // 1st UDP flow: tries bad (fail), then good (succeed), pins good.
        {
            auto user = std::make_shared<UserStream>();
            Handoff flow{"u-node", "alice", Destination{"dns.example.test", 53, Transport::Udp},
                         user};
            assert(outbound.dispatch(std::move(flow), {}, OutboundChoice::Landing, stats,
                                     std::nullopt));
            assert(bad_dials == 1 && good_dials == 1);
        }
        // 2nd UDP flow within TTL: skips bad, sticks directly to good!
        {
            auto user = std::make_shared<UserStream>();
            Handoff flow{"u-node", "alice", Destination{"dns.example.test", 53, Transport::Udp},
                         user};
            assert(outbound.dispatch(std::move(flow), {}, OutboundChoice::Landing, stats,
                                     std::nullopt));
            assert(bad_dials == 1 && good_dials == 2);
        }
        // After TTL expires: `prune_expired()` actively reaps the stale UDP session entry!
        std::this_thread::sleep_for(std::chrono::milliseconds(80));
        assert(outbound.prune_expired() >= 1);
        assert(outbound.prune_expired() == 0);
        {
            auto user = std::make_shared<UserStream>();
            Handoff flow{"u-node", "alice", Destination{"dns.example.test", 53, Transport::Udp},
                         user};
            assert(outbound.dispatch(std::move(flow), {}, OutboundChoice::Landing, stats,
                                     std::nullopt));
            assert(bad_dials == 2 && good_dials == 3);
        }
    }

    std::printf("landing failover tests ok\n");
    return 0;
}
