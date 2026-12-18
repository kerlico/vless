#include "inbound.hpp"

#include "vision.hpp"
#include "reality.hpp"
#include "reality_engine.hpp"

#include <openssl/curve25519.h>
#include <openssl/err.h>
#include <openssl/x509.h>

#include <arpa/inet.h>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

namespace kerlico {

namespace vl = ::kerlico::vless;
namespace vision = ::kerlico::vless::vision;
namespace reality = ::kerlico::vless::reality;

namespace {

constexpr int kMaxTimeDiff = 60 * 60;  // REALITY's default window (seconds)

bool write_all(int fd, const uint8_t* data, size_t length) {
    size_t done = 0;
    while (done < length) {
        ssize_t n = ::send(fd, data + done, length - done, 0);
        if (n <= 0) return false;
        done += size_t(n);
    }
    return true;
}

uint32_t unix_now() {
    return uint32_t(std::chrono::duration_cast<std::chrono::seconds>(
                        std::chrono::system_clock::now().time_since_epoch())
                        .count());
}

/// The authenticated user flow handed to the outbound module. Uplink reads
/// carry Vision-unpadded bytes; downlink writes carry Vision padding until
/// the TLS 1.3 flow switches to raw.
class VlessStream : public InboundStream {
public:
    VlessStream(int fd, std::array<uint8_t, 16> uuid)
        : fd_(fd), traffic_(uuid) {}

    size_t read(uint8_t* buffer, size_t capacity) override {
        if (!pending_.empty()) {
            size_t n = std::min(capacity, pending_.front().size());
            std::memcpy(buffer, pending_.front().data(), n);
            pending_.pop_front();
            return n;
        }
        uint8_t wire[64 * 1024];
        ssize_t n = ::recv(fd_, wire, sizeof wire, 0);
        if (n <= 0) return 0;

        if (traffic_.uplink.direct_copy) {
            size_t take = std::min(capacity, size_t(n));
            std::memcpy(buffer, wire, take);
            if (size_t(n) > take) {
                pending_.emplace_back(wire + take, wire + n);
            }
            return take;
        }

        std::vector<uint8_t> plain;
        uint8_t command = vision::unpad(wire, size_t(n), traffic_.uplink,
                                        traffic_.user_uuid, uuid_pending_, plain);
        if (command == vision::kCommandEnd) {
            traffic_.uplink.within_padding = false;
        } else if (command == vision::kCommandDirect) {
            traffic_.uplink.within_padding = false;
            traffic_.uplink.direct_copy = true;
        }
        if (traffic_.uplink.within_padding && traffic_.packets_to_filter > 0) {
            vision::filter_tls(plain.data(), plain.size(), traffic_);
        }
        if (plain.empty()) return read(buffer, capacity);  // padding-only block
        size_t take = std::min(capacity, plain.size());
        std::memcpy(buffer, plain.data(), take);
        if (plain.size() > take) {
            pending_.emplace_back(plain.begin() + take, plain.end());
        }
        return take;
    }

    size_t write(const uint8_t* data, size_t length) override {
        if (traffic_.downlink.direct_copy) {
            return write_all(fd_, data, length) ? length : 0;
        }
        // Downlink: pad each write; after TLS 1.3 is detected and a
        // complete application-data record flows, switch to raw.
        if (traffic_.packets_to_filter > 0) {
            vision::filter_tls(data, length, traffic_);
        }
        bool long_padding = traffic_.is_tls;
        uint8_t command = vision::kCommandContinue;
        bool switch_now = false;
        if (traffic_.is_tls && traffic_.enable_xtls &&
            vision::is_complete_record(data, length)) {
            command = vision::kCommandDirect;
            switch_now = true;
            long_padding = false;
        }
        bool first = !uuid_written_;
        auto block = vision::pad(command, data, length, first, traffic_.user_uuid,
                                 long_padding);
        uuid_written_ = true;
        if (!write_all(fd_, block.data(), block.size())) return 0;
        if (switch_now) {
            traffic_.downlink.within_padding = false;
            traffic_.downlink.direct_copy = true;
        }
        return length;
    }

    void seed(const std::vector<uint8_t>& initial) {
        if (!initial.empty()) pending_.push_back(initial);
    }

    void report_connect(bool) override {}

private:
    int fd_;
    vision::TrafficState traffic_;
    bool uuid_pending_{true};
    bool uuid_written_{false};
    std::deque<std::vector<uint8_t>> pending_;
};

}  // namespace

struct VlessInbound::Impl {
    explicit Impl(std::string tag_, Outbound& outbound_, Stats& stats_)
        : tag(std::move(tag_)), outbound(outbound_), stats(stats_) {}

    std::string tag;
    Outbound& outbound;
    Stats& stats;
    int listen_fd{-1};
    std::thread accept_thread;
    std::atomic<bool> stopping{false};

    std::mutex users_mutex;
    std::map<std::array<uint8_t, 16>, VlessAccount> accounts;  // uuid bytes -> account

    // REALITY settings.
    std::array<uint8_t, 32> private_key{};
    std::set<std::string> server_names;
    std::set<std::array<uint8_t, 8>> short_ids;
    std::string dest_host;
    uint16_t dest_port{};

    void serve();
    void handle(int fd);
    // Returns the dialed dest socket when auth succeeds (proxy path).
    int reality_handshake(int fd);
    void fallback_relay(int fd, int dest);
};

VlessInbound::VlessInbound(std::string tag, Outbound& outbound, Stats& stats)
    : impl_(std::make_unique<Impl>(std::move(tag), outbound, stats)) {}

VlessInbound::~VlessInbound() {
    impl_->stopping.store(true);
    if (impl_->listen_fd >= 0) {
        ::shutdown(impl_->listen_fd, SHUT_RDWR);
        ::close(impl_->listen_fd);
    }
    if (impl_->accept_thread.joinable()) impl_->accept_thread.join();
}

bool VlessInbound::add_user(const VlessAccount& account) {
    auto uuid = vl::parse_uuid(account.id);
    if (!uuid.has_value() || account.email.empty()) return false;
    std::lock_guard<std::mutex> lock(impl_->users_mutex);
    for (auto it = impl_->accounts.begin(); it != impl_->accounts.end();) {
        it = (it->second.email == account.email) ? impl_->accounts.erase(it) : std::next(it);
    }
    impl_->accounts[*uuid] = account;
    return true;
}

bool VlessInbound::remove_user(const std::string& email) {
    std::lock_guard<std::mutex> lock(impl_->users_mutex);
    bool removed = false;
    for (auto it = impl_->accounts.begin(); it != impl_->accounts.end();) {
        if (it->second.email == email) {
            it = impl_->accounts.erase(it);
            removed = true;
        } else {
            ++it;
        }
    }
    return removed;
}

bool VlessInbound::listen(const std::string& address, uint16_t port,
                          const std::string& private_key_b64,
                          const std::set<std::string>& server_names,
                          const std::set<std::array<uint8_t, 8>>& short_ids,
                          const std::string& dest_host, uint16_t dest_port) {
    auto key = reality::parse_private_key(private_key_b64);
    if (!key.has_value()) return false;
    impl_->private_key = *key;
    impl_->server_names = server_names;
    impl_->short_ids = short_ids;
    impl_->dest_host = dest_host;
    impl_->dest_port = dest_port;
    if (impl_->server_names.empty() || impl_->dest_port == 0) return false;

    impl_->listen_fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (impl_->listen_fd < 0) return false;
    int yes = 1;
    ::setsockopt(impl_->listen_fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (::inet_pton(AF_INET, address.c_str(), &addr.sin_addr) != 1 ||
        ::bind(impl_->listen_fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) < 0 ||
        ::listen(impl_->listen_fd, 64) < 0) {
        return false;
    }
    impl_->accept_thread = std::thread([this]() { impl_->serve(); });
    return true;
}

void VlessInbound::Impl::serve() {
    while (!stopping.load()) {
        int fd = ::accept(listen_fd, nullptr, nullptr);
        if (fd < 0) {
            if (stopping.load()) break;
            continue;
        }
        std::thread([this, fd]() { handle(fd); }).detach();
    }
}

int VlessInbound::Impl::reality_handshake(int fd) {
    // Read the ClientHello record (possibly coalesced with more records).
    std::vector<uint8_t> buffer;
    uint8_t chunk[16 * 1024];
    for (;;) {
        auto hello = reality::parse_client_hello(buffer.data(), buffer.size());
        if (hello.has_value()) {
            // Validate SNI.
            if (!server_names.count(hello->server_name)) return -1;
            // Key share + ECDH.
            if (hello->x25519_share.size() != 32) return -1;
            std::array<uint8_t, 32> peer{};
            std::memcpy(peer.data(), hello->x25519_share.data(), 32);
            auto shared = reality::x25519_shared(private_key, peer);
            if (!shared.has_value()) return -1;
            auto auth_key = reality::derive_auth_key(*shared, hello->random.data());
            auto decoded = reality::open_session_auth(
                auth_key, hello->random, hello->session_id, hello->raw);
            if (!decoded.has_value()) return -1;
            // Time window.
            uint32_t now = unix_now();
            uint32_t stamp = decoded->unix_time;
            uint32_t diff = now > stamp ? now - stamp : stamp - now;
            if (diff > kMaxTimeDiff) return -1;
            // Short id allowlist.
            if (!short_ids.count(decoded->short_id)) return -1;
            return fd;
        }
        // Need more bytes for the ClientHello.
        ssize_t n = ::recv(fd, chunk, sizeof chunk, 0);
        if (n <= 0) return -1;
        buffer.insert(buffer.end(), chunk, chunk + n);
        if (buffer.size() > 64 * 1024) return -1;
    }
}

void VlessInbound::Impl::fallback_relay(int fd, int dest) {
    // Mirror: forward client bytes to dest and back (the plain TLS proxy
    // fallback for unauthenticated peers).
    std::atomic<bool> done{false};
    std::thread up([fd, dest, &done]() {
        uint8_t buffer[64 * 1024];
        while (!done.load()) {
            ssize_t n = ::recv(fd, buffer, sizeof buffer, 0);
            if (n <= 0) break;
            if (!write_all(dest, buffer, size_t(n))) break;
        }
        done.store(true);
        ::shutdown(dest, SHUT_WR);
    });
    uint8_t buffer[64 * 1024];
    while (!done.load()) {
        ssize_t n = ::recv(dest, buffer, sizeof buffer, 0);
        if (n <= 0) break;
        if (!write_all(fd, buffer, size_t(n))) break;
    }
    done.store(true);
    ::shutdown(fd, SHUT_WR);
    up.join();
}



void VlessInbound::Impl::handle(int fd) {
    // Dial the real dest first (REALITY mirrors its handshake).
    sockaddr_in dest_addr{};
    dest_addr.sin_family = AF_INET;
    dest_addr.sin_port = htons(dest_port);
    if (::inet_pton(AF_INET, dest_host.c_str(), &dest_addr.sin_addr) != 1) {
        ::close(fd);
        return;
    }
    int dest = ::socket(AF_INET, SOCK_STREAM, 0);
    if (dest < 0 || ::connect(dest, reinterpret_cast<sockaddr*>(&dest_addr),
                              sizeof dest_addr) < 0) {
        if (dest >= 0) ::close(dest);
        ::close(fd);
        return;
    }

    // Peek the ClientHello from the client while teeing it to dest (the
    // REALITY mirror), then decide auth.
    // We implement a simplified single-shot decision: read the full first
    // flight from the client, forward it to dest, evaluate auth; then
    // either relay the mirrored handshake back and proxy (auth ok), or run
    // the pure fallback relay (auth failed).
    std::vector<uint8_t> first_flight;
    uint8_t chunk[16 * 1024];
    std::optional<reality::ClientHello> hello;
    for (;;) {
        hello = reality::parse_client_hello(first_flight.data(),
                                                first_flight.size());
        if (hello.has_value()) break;
        ssize_t n = ::recv(fd, chunk, sizeof chunk, 0);
        if (n <= 0) break;
        first_flight.insert(first_flight.end(), chunk, chunk + n);
        if (first_flight.size() > 64 * 1024) break;
    }
    if (!hello.has_value() || !write_all(dest, first_flight.data(), first_flight.size())) {
        ::close(fd);
        ::close(dest);
        return;
    }

    bool authenticated = false;
    std::array<uint8_t, reality::kAuthKeyLength> auth_key{};
    if (server_names.count(hello->server_name) && hello->x25519_share.size() == 32) {
        std::array<uint8_t, 32> peer{};
        std::memcpy(peer.data(), hello->x25519_share.data(), 32);
        auto shared = reality::x25519_shared(private_key, peer);
        if (shared.has_value()) {
            auth_key = reality::derive_auth_key(*shared, hello->random.data());
            auto decoded = reality::open_session_auth(
                auth_key, hello->random, hello->session_id, hello->raw);
            if (decoded.has_value()) {
                uint32_t now = unix_now();
                uint32_t diff = now > decoded->unix_time
                                    ? now - decoded->unix_time
                                    : decoded->unix_time - now;
                authenticated =
                    diff <= kMaxTimeDiff && short_ids.count(decoded->short_id) > 0;
            }
        }
    }

    if (!authenticated) {
        // The REALITY mirror: bidirectional forwarding to the real dest.
        fallback_relay(fd, dest);
        ::close(fd);
        ::close(dest);
        return;
    }

    // Authenticated: drive the full REALITY session engine — the local
    // handshake runs over our own traffic secrets while mirroring the
    // dest's record lengths, then the application phase speaks VLESS.
    reality::SessionEngine engine(private_key, std::move(*hello), auth_key);
    if (!engine.run(fd, dest)) {
        ::close(fd);
        ::close(dest);
        return;
    }
    ::close(dest);  // the engine consumed the dest's flight; the rest is local

    // Read the client's first application record: the VLESS request.
    auto inner = engine.read_client(fd);
    if (!inner.has_value()) {
        ::close(fd);
        return;
    }
    size_t consumed = 0;
    auto request = vl::parse_request(inner->data(), inner->size(), consumed);
    if (!request.has_value() || request->command != vl::CommandTcp) {
        engine.write_client(fd, nullptr, 0);  // reply byte + addons
        ::close(fd);
        return;
    }

    // Look up the account by UUID. Only Vision-flow accounts are served;
    // the REALITY+Vision inbound requires the Vision framing (plain flows
    // are the separate raw REALITY combination, out of scope here).
    std::string email;
    {
        std::lock_guard<std::mutex> lock(users_mutex);
        auto it = accounts.find(request->user_id);
        if (it != accounts.end() && it->second.flow == "xtls-rprx-vision") {
            email = it->second.email;
        }
    }
    if (email.empty()) {
        // Unknown UUID: fail inside the established channel.
        auto response = vl::encode_response();
        engine.write_client(fd, response.data(), response.size());
        ::close(fd);
        return;
    }

    // VLESS response: version + empty addons.
    auto response = vl::encode_response();
    if (!engine.write_client(fd, response.data(), response.size())) {
        ::close(fd);
        return;
    }

    // The VLESS payload after the request header rides Vision framing.
    auto stream = std::make_shared<VlessStream>(fd, request->user_id);
    if (consumed < inner->size()) {
        stream->seed(std::vector<uint8_t>(inner->begin() + consumed, inner->end()));
    }

    Handoff flow{tag, email,
                 Destination{request->host, request->port, Transport::Tcp}, stream};
    std::vector<Rule> no_rules;
    outbound.dispatch(std::move(flow), no_rules, OutboundChoice::Default, stats,
                      std::nullopt);
    ::close(fd);
}

}  // namespace kerlico
