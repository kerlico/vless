#include "../outbound.hpp"
#include <cassert>
#include <cstdio>
#include <cstring>

using namespace kerlico;

// A stream pair used in-memory for tests.
class LoopStream : public InboundStream {
public:
    explicit LoopStream(std::string initial = "") : pending_(std::move(initial)) {}

    size_t read(uint8_t* buffer, size_t capacity) override {
        std::unique_lock<std::mutex> lock(mutex_);
        ready_.wait(lock, [&] { return !pending_.empty() || closed_; });
        if (pending_.empty() && closed_) return 0;
        size_t n = std::min(capacity, pending_.size());
        std::memcpy(buffer, pending_.data(), n);
        pending_.erase(0, n);
        return n;
    }

    size_t write(const uint8_t* data, size_t length) override {
        std::lock_guard<std::mutex> lock(mutex_);
        written_.insert(written_.end(), data, data + length);
        return length;
    }

    void push(std::string data) {
        std::lock_guard<std::mutex> lock(mutex_);
        pending_.insert(pending_.end(), data.begin(), data.end());
        ready_.notify_all();
    }

    void close_input() {
        std::lock_guard<std::mutex> lock(mutex_);
        closed_ = true;
        ready_.notify_all();
    }

    std::string take_written() {
        std::lock_guard<std::mutex> lock(mutex_);
        return std::move(written_);
    }

private:
    std::mutex mutex_;
    std::condition_variable ready_;
    std::string pending_;
    bool closed_{false};
    std::string written_;
};

int main() {
    Stats stats;
    stats.add("user>>>alice>>>traffic>>>uplink", 12);
    stats.add("user>>>alice>>>traffic>>>uplink", 7);
    assert(stats.get("user>>>alice>>>traffic>>>uplink") == 19);
    assert(stats.get("user>>>bob>>>traffic>>>uplink") == 0);

    auto counters = stats.bind("alice", "node-a", "native-v4");
    counters.uplink[0]->fetch_add(5);
    counters.uplink[2]->fetch_add(5);
    assert(stats.get("user>>>alice>>>traffic>>>uplink") == 24);
    assert(stats.get("outbound>>>native-v4>>>traffic>>>uplink") == 5);
    assert(stats.get("inbound>>>node-a>>>traffic>>>uplink") == 0);

    // The landing registry resolves default and named policies.
    Outbound outbound;
    outbound.add_landing_endpoint({"e1", [](const Destination&) { return nullptr; }});
    outbound.add_landing_endpoint({"e2", [](const Destination&) { return nullptr; }});
    outbound.add_landing_policy({"pool", {"e1", "e2"}});
    outbound.set_default_landing_policy("pool");

    auto bare = outbound.resolve_landing(std::nullopt);
    assert(bare.has_value() && bare->endpoints.size() == 2);
    assert(bare->endpoints[0]->name == "e1" && bare->endpoints[1]->name == "e2");

    auto named = outbound.resolve_landing(std::string("e2"));
    assert(named.has_value() && named->endpoints.size() == 1 && named->endpoints[0]->name == "e2");

    auto missing = outbound.resolve_landing(std::string("nope"));
    assert(!missing.has_value());

    // Snapshot never leaks internal metadata keys, and scoped Stats reuse works cleanly.
    auto snap = stats.snapshot();
    assert(snap.size() == 6);
    assert(snap["user>>>alice>>>traffic>>>uplink"] == 24);
    assert(snap["outbound>>>native-v4>>>traffic>>>uplink"] == 5);
    assert(snap["inbound>>>node-a>>>traffic>>>uplink"] == 0);

    for (int round = 0; round < 3; ++round) {
        Stats scoped;
        auto c1 = scoped.bind("u1", "n1", "native-v4");
        c1.uplink[0]->fetch_add(10);
        auto c2 = scoped.bind("u1", "n1", "native-v4");  // hits TLS MRU bind cache
        c2.uplink[0]->fetch_add(15);
        assert(scoped.get("user>>>u1>>>traffic>>>uplink") == 25);
        assert(scoped.snapshot().size() == 6);
    }

    // Pre-compiled NodeRoute evaluation: full/domain/keyword/regexp/geosite/geoip/CIDR + sniffing.
    {
        Outbound routed;
        std::string hit_endpoint;
        auto make_ep = [&](const std::string& name) {
            routed.add_landing_endpoint(
                {name, [&, name](const Destination&) -> std::shared_ptr<InboundStream> {
                     hit_endpoint = name;
                     auto s = std::make_shared<LoopStream>();
                     s->close_input();
                     return s;
                 }});
        };
        make_ep("ep-full");
        make_ep("ep-domain");
        make_ep("ep-kw");
        make_ep("ep-re");
        make_ep("ep-gs-cn");
        make_ep("ep-cidr4");
        make_ep("ep-cidr6");
        make_ep("ep-priv");
        make_ep("ep-default");

        std::string dns_err;
        auto dns_cfg = DnsConfig::parse(R"({
          "hosts": {
            "v4cidr.test": "198.51.100.77",
            "v6cidr.test": "2001:db8:abcd::9",
            "lanbox.test": "192.168.10.20"
          }
        })", dns_err);
        assert(dns_cfg.has_value());

        NodeRoute nr;
        nr.dns = std::make_shared<DnsResolver>(*dns_cfg);
        nr.sniff = true;
        nr.default_choice = OutboundChoice::Landing;
        nr.landing_policy = "ep-default";
        nr.rules = {
            Rule{{"  # comment line  ", "full:Exact.Example.com."}, OutboundChoice::Landing, "ep-full"},
            Rule{{"domain:sub.example.org"}, OutboundChoice::Landing, "ep-domain"},
            Rule{{"keyword:STREAM"}, OutboundChoice::Landing, "ep-kw"},
            Rule{{"regexp:[invalid(", "regexp:^api-[0-9]+\\.svc\\.test$"}, OutboundChoice::Landing, "ep-re"},
            Rule{{"geosite:cn"}, OutboundChoice::Landing, "ep-gs-cn"},
            Rule{{"198.51.100.0/24"}, OutboundChoice::Landing, "ep-cidr4"},
            Rule{{"ip:2001:db8::/32"}, OutboundChoice::Landing, "ep-cidr6"},
            Rule{{"geoip:private"}, OutboundChoice::Landing, "ep-priv"},
        };
        routed.set_node_route("n-fast", nr);

        auto check_route = [&](const std::string& host, const std::string& expected_ep,
                               const std::string& initial_payload = "") {
            hit_endpoint.clear();
            auto client = std::make_shared<LoopStream>(initial_payload);
            client->close_input();
            Handoff h{"n-fast", "alice", Destination{host, 443, Transport::Tcp}, client};
            assert(routed.dispatch_node(std::move(h), stats));
            assert(hit_endpoint == expected_ep);
        };

        check_route("exact.example.com", "ep-full");
        check_route("a.b.sub.example.org", "ep-domain");
        check_route("cdn.my-stream-node.net", "ep-kw");
        check_route("API-42.svc.test", "ep-re");
        check_route("news.baidu.com", "ep-gs-cn");
        check_route("v4cidr.test", "ep-cidr4");
        check_route("v6cidr.test", "ep-cidr6");
        check_route("lanbox.test", "ep-priv");
        check_route("unmatched.invalid.test", "ep-default");
        // HTTP Host sniffing when destination is an IP literal:
        check_route("203.0.113.1", "ep-full",
                    "GET / HTTP/1.1\r\nHost: exact.example.com:8080\r\n\r\n");
    }

    std::printf("stats and landing registry tests ok\n");
    return 0;
}
