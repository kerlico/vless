#include "dns.hpp"
#include "../core/socket_tune.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cctype>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <netdb.h>
#include <netinet/in.h>
#include <nlohmann/json.hpp>
#include <poll.h>
#include <random>
#include <string_view>
#include <sys/random.h>
#include <sys/socket.h>
#include <unistd.h>

namespace kerlico {

using json = nlohmann::json;

namespace {

constexpr size_t kMaxDnsCacheEntries = 4096;
constexpr size_t kMaxCachedAddressesPerEntry = 16;

uint16_t random_txid() {
    uint16_t id = 0;
    if (::getentropy(&id, sizeof(id)) == 0) {
        return id;
    }
    thread_local std::random_device rd;
    return static_cast<uint16_t>(rd());
}

void set_nosigpipe(int fd) {
#ifdef SO_NOSIGPIPE
    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#else
    (void)fd;
#endif
}

int send_flags() {
#ifdef MSG_NOSIGNAL
    return MSG_NOSIGNAL;
#else
    return 0;
#endif
}

bool is_already_normalized_host(std::string_view s) noexcept {
    if (s.empty() || s.back() == '.') return false;
    for (unsigned char c : s) {
        if (c >= 'A' && c <= 'Z') return false;
    }
    return true;
}

// O(1) prefix filter for FakeDNS ranges (198.18.0.0/15 and fc00::/18) so
// ordinary domain names and public IPs reject in a few byte comparisons
// without invoking inet_pton.
bool might_be_fake_ip(std::string_view s) noexcept {
    const size_t n = s.size();
    if (n >= 10 && n <= 15 &&
        s[0] == '1' && s[1] == '9' && s[2] == '8' && s[3] == '.' &&
        s[4] == '1' && (s[5] == '8' || s[5] == '9') && s[6] == '.') {
        return true;
    }
    if (n >= 6 && n <= 45 &&
        (s[0] == 'f' || s[0] == 'F') &&
        (s[1] == 'c' || s[1] == 'C' || s[1] == 'd' || s[1] == 'D') &&
        s[4] == ':') {
        return true;
    }
    return false;
}

inline char qtype_cache_tag(uint16_t qtype) noexcept {
    return qtype == dns_wire::kTypeA ? '\x01' : '\x1c';
}

bool send_all_timeout(int fd, const uint8_t* data, size_t length, int timeout_ms) {
    size_t sent = 0;
    while (sent < length) {
        pollfd pfd{fd, POLLOUT, 0};
        int r = ::poll(&pfd, 1, timeout_ms);
        if (r <= 0) return false;
        ssize_t n = ::send(fd, data + sent, length - sent, send_flags());
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

bool recv_exact_timeout(int fd, uint8_t* data, size_t length, int timeout_ms) {
    size_t done = 0;
    while (done < length) {
        pollfd pfd{fd, POLLIN, 0};
        int r = ::poll(&pfd, 1, timeout_ms);
        if (r <= 0) return false;
        ssize_t n = ::recv(fd, data + done, length - done, 0);
        if (n <= 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

bool valid_outbound_spec(const std::string& text) {
    if (parse_outbound(text).has_value()) return true;
    if (text.rfind("landing:", 0) == 0 && text.size() > 8) return true;
    return false;
}

std::vector<DnsUpstream> load_system_nameservers() {
    std::vector<DnsUpstream> out;
    std::ifstream in("/etc/resolv.conf");
    std::string line;
    while (std::getline(in, line)) {
        size_t pos = line.find_first_not_of(" \t");
        if (pos == std::string::npos || line[pos] == '#' || line[pos] == ';') continue;
        if (line.compare(pos, 10, "nameserver") != 0) continue;
        pos += 10;
        if (pos >= line.size() || (line[pos] != ' ' && line[pos] != '\t')) continue;
        size_t ip_start = line.find_first_not_of(" \t", pos);
        if (ip_start == std::string::npos) continue;
        size_t ip_end = line.find_first_of(" \t\r\n#;", ip_start);
        std::string ip = line.substr(ip_start, ip_end == std::string::npos ? std::string::npos
                                                                           : ip_end - ip_start);
        if (dns_wire::ip_literal_family(ip) != 0) {
            DnsUpstream u;
            u.address = std::move(ip);
            u.port = 53;
            u.transport = Transport::Udp;
            u.outbound = "default";
            out.push_back(std::move(u));
        }
    }
    return out;
}

}  // namespace

// --------------------------------------------------------------- dns_wire ---

namespace dns_wire {

std::string normalize_host(const std::string& host) {
    std::string_view sv(host);
    while (!sv.empty() && sv.back() == '.') sv.remove_suffix(1);
    std::string out(sv.data(), sv.size());
    for (char& c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

int ip_literal_family(const std::string& text) {
    const size_t n = text.size();
    if (n < 2 || n > 45) return 0;
    const unsigned char first = static_cast<unsigned char>(text[0]);
    if (n >= 7 && n <= 15 && first >= '0' && first <= '9') {
        const unsigned char last = static_cast<unsigned char>(text[n - 1]);
        if (last >= '0' && last <= '9' && text.find('.') != std::string::npos) {
            in_addr v4{};
            if (::inet_pton(AF_INET, text.c_str(), &v4) == 1) return 4;
        }
    }
    const size_t colon_scan = std::min<size_t>(n, 5);
    bool has_early_colon = false;
    for (size_t i = 0; i < colon_scan; ++i) {
        if (text[i] == ':') {
            has_early_colon = true;
            break;
        }
    }
    if (has_early_colon) {
        in6_addr v6{};
        if (::inet_pton(AF_INET6, text.c_str(), &v6) == 1) return 6;
    }
    return 0;
}

namespace {

bool encode_qname(std::string_view host, std::vector<uint8_t>& out) {
    while (!host.empty() && host.back() == '.') host.remove_suffix(1);
    if (host.empty() || host.size() > 253) return false;
    for (unsigned char c : host) {
        if (c <= 0x20 || c >= 0x7F) return false;
    }
    size_t start = 0;
    while (start <= host.size()) {
        size_t dot = host.find('.', start);
        size_t end = (dot == std::string_view::npos) ? host.size() : dot;
        size_t len = end - start;
        if (len == 0 || len > 63) return false;
        out.push_back(static_cast<uint8_t>(len));
        for (size_t i = start; i < end; ++i) {
            out.push_back(
                static_cast<uint8_t>(std::tolower(static_cast<unsigned char>(host[i]))));
        }
        if (dot == std::string_view::npos) break;
        start = dot + 1;
    }
    out.push_back(0);
    return true;
}

bool skip_wire_name(const uint8_t* packet, size_t length, size_t& offset) {
    if (offset >= length) return false;
    size_t cur = offset;
    bool jumped = false;
    size_t jumps = 0;
    size_t total = 0;
    bool has_label = false;

    for (;;) {
        if (cur >= length) return false;
        uint8_t b = packet[cur];
        if (b == 0) {
            if (!jumped) offset = cur + 1;
            return true;
        }
        if ((b & 0xC0) == 0xC0) {
            if (cur + 1 >= length) return false;
            uint16_t ptr = static_cast<uint16_t>(((b & 0x3F) << 8) | packet[cur + 1]);
            if (ptr >= cur) return false;
            if (!jumped) {
                offset = cur + 2;
                jumped = true;
            }
            cur = ptr;
            if (++jumps > 32) return false;
            continue;
        }
        if ((b & 0xC0) != 0) return false;
        size_t label_len = b;
        if (cur + 1 + label_len > length) return false;
        total += label_len + (has_label ? 1 : 0);
        if (total > 253) return false;
        has_label = true;
        cur += 1 + label_len;
    }
}

std::optional<std::string> decode_name(const uint8_t* packet, size_t length, size_t& offset) {
    if (offset >= length) return std::nullopt;
    std::string name;
    size_t cur = offset;
    bool jumped = false;
    size_t jumps = 0;
    size_t total = 0;

    for (;;) {
        if (cur >= length) return std::nullopt;
        uint8_t b = packet[cur];
        if (b == 0) {
            if (!jumped) offset = cur + 1;
            return name;
        }
        if ((b & 0xC0) == 0xC0) {
            if (cur + 1 >= length) return std::nullopt;
            uint16_t ptr = static_cast<uint16_t>(((b & 0x3F) << 8) | packet[cur + 1]);
            // Compression pointers must strictly reference an earlier offset.
            if (ptr >= cur) return std::nullopt;
            if (!jumped) {
                offset = cur + 2;
                jumped = true;
            }
            cur = ptr;
            if (++jumps > 32) return std::nullopt;
            continue;
        }
        if ((b & 0xC0) != 0) {
            return std::nullopt;
        }
        size_t label_len = b;
        if (cur + 1 + label_len > length) return std::nullopt;
        total += label_len + (name.empty() ? 0 : 1);
        if (total > 253) return std::nullopt;
        if (!name.empty()) name.push_back('.');
        for (size_t i = 0; i < label_len; ++i) {
            char c = static_cast<char>(packet[cur + 1 + i]);
            name.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        }
        cur += 1 + label_len;
    }
}

uint16_t read_be16(const uint8_t* p) {
    return static_cast<uint16_t>((uint16_t(p[0]) << 8) | uint16_t(p[1]));
}

uint32_t read_be32(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) |
           uint32_t(p[3]);
}

void push_be16(std::vector<uint8_t>& out, uint16_t v) {
    out.push_back(static_cast<uint8_t>(v >> 8));
    out.push_back(static_cast<uint8_t>(v & 0xFF));
}

void push_be32(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>(v & 0xFF));
}

}  // namespace

std::optional<std::vector<uint8_t>> build_query(uint16_t id, const std::string& qname,
                                                uint16_t qtype, bool edns) {
    std::vector<uint8_t> pkt;
    pkt.reserve(32 + qname.size());
    push_be16(pkt, id);
    push_be16(pkt, 0x0100);  // RD = 1
    push_be16(pkt, 1);       // QDCOUNT = 1
    push_be16(pkt, 0);       // ANCOUNT
    push_be16(pkt, 0);       // NSCOUNT
    push_be16(pkt, edns ? 1 : 0);
    if (!encode_qname(qname, pkt)) return std::nullopt;
    push_be16(pkt, qtype);
    push_be16(pkt, kClassIn);
    if (edns) {
        pkt.push_back(0);             // root owner
        push_be16(pkt, kTypeOpt);     // OPT
        push_be16(pkt, 4096);         // UDP payload size
        push_be32(pkt, 0);            // ext RCODE / EDNS version 0 / flags
        push_be16(pkt, 0);            // RDLENGTH = 0
    }
    return pkt;
}

std::optional<DnsParsedAnswer> parse_response(const uint8_t* packet, size_t length,
                                              uint16_t expected_id,
                                              const std::string& expected_qname,
                                              uint16_t expected_qtype) {
    if (packet == nullptr || length < 12) return std::nullopt;
    uint16_t id = read_be16(packet);
    uint16_t flags = read_be16(packet + 2);
    if (id != expected_id) return std::nullopt;
    if ((flags & 0x8000) == 0) return std::nullopt;  // must be a response

    bool tc = (flags & 0x0200) != 0;
    uint8_t rcode = static_cast<uint8_t>(flags & 0x0F);
    uint16_t qdcount = read_be16(packet + 4);
    uint16_t ancount = read_be16(packet + 6);
    uint16_t nscount = read_be16(packet + 8);
    uint16_t arcount = read_be16(packet + 10);
    if (qdcount == 0) return std::nullopt;

    std::string norm_buf;
    const bool already_norm = is_already_normalized_host(expected_qname);
    if (!already_norm) norm_buf = normalize_host(expected_qname);
    const std::string& want_name = already_norm ? expected_qname : norm_buf;

    size_t offset = 12;
    for (uint16_t i = 0; i < qdcount; ++i) {
        if (i == 0) {
            auto qname = decode_name(packet, length, offset);
            if (!qname.has_value() || offset + 4 > length) return std::nullopt;
            uint16_t qtype = read_be16(packet + offset);
            uint16_t qclass = read_be16(packet + offset + 2);
            offset += 4;
            if (*qname != want_name || qtype != expected_qtype || qclass != kClassIn) {
                return std::nullopt;
            }
        } else {
            if (!skip_wire_name(packet, length, offset) || offset + 4 > length) return std::nullopt;
            offset += 4;
        }
    }

    DnsParsedAnswer out;
    out.truncated = tc;
    out.rcode = rcode;
    if (tc) {
        return out;
    }

    struct RawRecord {
        std::string owner;
        uint16_t rtype{};
        uint16_t rclass{};
        uint32_t ttl{};
        size_t rdata_offset{};
        uint16_t rdlength{};
    };
    std::vector<RawRecord> answers;
    answers.reserve(ancount);

    uint32_t total_rr = uint32_t(ancount) + uint32_t(nscount) + uint32_t(arcount);
    for (uint32_t i = 0; i < total_rr; ++i) {
        if (i < ancount) {
            auto owner = decode_name(packet, length, offset);
            if (!owner.has_value() || offset + 10 > length) return std::nullopt;
            uint16_t rtype = read_be16(packet + offset);
            uint16_t rclass = read_be16(packet + offset + 2);
            uint32_t ttl = read_be32(packet + offset + 4);
            uint16_t rdlen = read_be16(packet + offset + 8);
            offset += 10;
            if (offset + rdlen > length) return std::nullopt;
            answers.push_back(RawRecord{std::move(*owner), rtype, rclass, ttl, offset, rdlen});
            offset += rdlen;
        } else {
            if (!skip_wire_name(packet, length, offset) || offset + 10 > length) return std::nullopt;
            uint16_t rdlen = read_be16(packet + offset + 8);
            offset += 10;
            if (offset + rdlen > length) return std::nullopt;
            offset += rdlen;
        }
    }

    if (rcode != 0) {
        return out;
    }

    std::string target = want_name;
    uint32_t min_ttl = 300;
    bool have_ttl = false;
    std::vector<std::string> seen_cnames;
    seen_cnames.push_back(target);
    for (int depth = 0; depth < 8; ++depth) {
        bool followed = false;
        for (const auto& rr : answers) {
            if (rr.rtype == kTypeCname && rr.rclass == kClassIn && rr.owner == target) {
                size_t rdata_pos = rr.rdata_offset;
                auto cname = decode_name(packet, rr.rdata_offset + rr.rdlength, rdata_pos);
                if (!cname.has_value() || cname->empty() ||
                    rdata_pos != rr.rdata_offset + rr.rdlength) {
                    return std::nullopt;
                }
                // Reject CNAME self-loops and multi-hop cycles so they fail over
                // instead of being cached as valid NODATA.
                if (std::find(seen_cnames.begin(), seen_cnames.end(), *cname) !=
                    seen_cnames.end()) {
                    return std::nullopt;
                }
                seen_cnames.push_back(*cname);
                target = std::move(*cname);
                min_ttl = have_ttl ? std::min(min_ttl, rr.ttl) : rr.ttl;
                have_ttl = true;
                followed = true;
                break;
            }
        }
        if (!followed) break;
        if (depth == 7) {
            for (const auto& rr : answers) {
                if (rr.rtype == kTypeCname && rr.rclass == kClassIn && rr.owner == target) {
                    return std::nullopt;
                }
            }
        }
    }

    for (const auto& rr : answers) {
        if (rr.rclass != kClassIn || rr.rtype != expected_qtype || rr.owner != target) continue;
        char buf[INET6_ADDRSTRLEN]{};
        if (expected_qtype == kTypeA) {
            if (rr.rdlength != 4) return std::nullopt;
            if (::inet_ntop(AF_INET, packet + rr.rdata_offset, buf, sizeof(buf)) == nullptr) {
                return std::nullopt;
            }
        } else if (expected_qtype == kTypeAAAA) {
            if (rr.rdlength != 16) return std::nullopt;
            if (::inet_ntop(AF_INET6, packet + rr.rdata_offset, buf, sizeof(buf)) == nullptr) {
                return std::nullopt;
            }
        } else {
            continue;
        }
        out.addresses.emplace_back(buf);
        min_ttl = have_ttl ? std::min(min_ttl, rr.ttl) : rr.ttl;
        have_ttl = true;
    }
    if (have_ttl) {
        if (min_ttl < 5) min_ttl = 5;
        if (min_ttl > 300) min_ttl = 300;
        out.min_ttl = min_ttl;
    }
    return out;
}

std::optional<std::vector<uint8_t>> native_exchange(const std::string& ip, uint16_t port,
                                                    Transport transport, const uint8_t* query,
                                                    size_t length, int timeout_ms) {
    if (query == nullptr || length == 0 || length > 65535 || port == 0) return std::nullopt;

    sockaddr_storage ss{};
    socklen_t ss_len = 0;
    int family = 0;
    in_addr a4{};
    in6_addr a6{};
    if (::inet_pton(AF_INET, ip.c_str(), &a4) == 1) {
        family = AF_INET;
        auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
        sin->sin_family = AF_INET;
        sin->sin_addr = a4;
        sin->sin_port = htons(port);
        ss_len = sizeof(sockaddr_in);
    } else if (::inet_pton(AF_INET6, ip.c_str(), &a6) == 1) {
        family = AF_INET6;
        auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_addr = a6;
        sin6->sin6_port = htons(port);
        ss_len = sizeof(sockaddr_in6);
    } else {
        return std::nullopt;
    }

    int socktype = (transport == Transport::Udp) ? SOCK_DGRAM : SOCK_STREAM;
    int fd = ::socket(family, socktype, 0);
    if (fd < 0) return std::nullopt;
    set_nosigpipe(fd);

    if (transport == Transport::Udp) {
        if (::connect(fd, reinterpret_cast<const sockaddr*>(&ss), ss_len) < 0) {
            ::close(fd);
            return std::nullopt;
        }
        if (!send_all_timeout(fd, query, length, timeout_ms)) {
            ::close(fd);
            return std::nullopt;
        }
        pollfd pfd{fd, POLLIN, 0};
        if (::poll(&pfd, 1, timeout_ms) <= 0) {
            ::close(fd);
            return std::nullopt;
        }
        std::vector<uint8_t> resp(4096);
        ssize_t n = ::recv(fd, resp.data(), resp.size(), 0);
        ::close(fd);
        if (n <= 0) return std::nullopt;
        resp.resize(static_cast<size_t>(n));
        return resp;
    }

    // Non-blocking TCP connect with timeout.
    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0) ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    int rc = ::connect(fd, reinterpret_cast<const sockaddr*>(&ss), ss_len);
    if (rc < 0 && errno != EINPROGRESS) {
        ::close(fd);
        return std::nullopt;
    }
    if (rc < 0) {
        pollfd pfd{fd, POLLOUT, 0};
        if (::poll(&pfd, 1, timeout_ms) <= 0) {
            ::close(fd);
            return std::nullopt;
        }
        int err = 0;
        socklen_t err_len = sizeof(err);
        if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &err_len) < 0 || err != 0) {
            ::close(fd);
            return std::nullopt;
        }
    }
    if (flags >= 0) ::fcntl(fd, F_SETFL, flags);

    std::vector<uint8_t> framed(2 + length);
    framed[0] = static_cast<uint8_t>((length >> 8) & 0xFF);
    framed[1] = static_cast<uint8_t>(length & 0xFF);
    std::memcpy(framed.data() + 2, query, length);
    if (!send_all_timeout(fd, framed.data(), framed.size(), timeout_ms)) {
        ::close(fd);
        return std::nullopt;
    }
    uint8_t len_hdr[2];
    if (!recv_exact_timeout(fd, len_hdr, 2, timeout_ms)) {
        ::close(fd);
        return std::nullopt;
    }
    uint16_t resp_len = static_cast<uint16_t>((uint16_t(len_hdr[0]) << 8) | uint16_t(len_hdr[1]));
    if (resp_len == 0) {
        ::close(fd);
        return std::nullopt;
    }
    std::vector<uint8_t> resp(resp_len);
    if (!recv_exact_timeout(fd, resp.data(), resp_len, timeout_ms)) {
        ::close(fd);
        return std::nullopt;
    }
    ::close(fd);
    return resp;
}

}  // namespace dns_wire

// ------------------------------------------------------------- DnsConfig ---

std::optional<DnsConfig> DnsConfig::parse(const std::string& json_text, std::string& error) {
    json root = json::parse(json_text, nullptr, false, true);
    if (root.is_discarded() || !root.is_object()) {
        error = "dns is not a JSON object";
        return std::nullopt;
    }
    DnsConfig config;

    if (root.contains("queryStrategy")) {
        if (!root["queryStrategy"].is_string()) {
            error = "bad dns queryStrategy";
            return std::nullopt;
        }
        std::string s = root["queryStrategy"].get<std::string>();
        if (s == "UseIP") {
            config.strategy = QueryStrategy::UseIP;
        } else if (s == "UseIPv4") {
            config.strategy = QueryStrategy::UseIPv4;
        } else if (s == "UseIPv6") {
            config.strategy = QueryStrategy::UseIPv6;
        } else {
            error = "bad dns queryStrategy " + s;
            return std::nullopt;
        }
    }

    if (root.contains("fakedns")) {
        if (!root["fakedns"].is_boolean()) {
            error = "bad dns fakedns";
            return std::nullopt;
        }
        config.fakedns = root["fakedns"].get<bool>();
    }

    if (root.contains("hosts")) {
        if (!root["hosts"].is_object()) {
            error = "bad dns hosts";
            return std::nullopt;
        }
        for (auto it = root["hosts"].begin(); it != root["hosts"].end(); ++it) {
            std::vector<std::string> addresses;
            if (it.value().is_string()) {
                addresses.push_back(it.value().get<std::string>());
            } else if (it.value().is_array()) {
                for (const auto& address : it.value()) {
                    if (!address.is_string()) {
                        error = "bad host entry " + it.key();
                        return std::nullopt;
                    }
                    addresses.push_back(address.get<std::string>());
                }
            } else {
                error = "bad host entry " + it.key();
                return std::nullopt;
            }
            if (addresses.empty()) {
                error = "empty host entry " + it.key();
                return std::nullopt;
            }
            for (const auto& address : addresses) {
                if (dns_wire::ip_literal_family(address) == 0) {
                    error = "bad host address " + address;
                    return std::nullopt;
                }
            }
            std::string key = dns_wire::normalize_host(it.key());
            if (key.empty()) {
                error = "empty host key";
                return std::nullopt;
            }
            config.hosts[key] = std::move(addresses);
        }
    }

    if (root.contains("servers")) {
        if (!root["servers"].is_array()) {
            error = "bad dns servers";
            return std::nullopt;
        }
        for (const auto& item : root["servers"]) {
            if (!item.is_object()) {
                error = "bad dns server entry";
                return std::nullopt;
            }
            DnsUpstream upstream;
            upstream.address = item.value("address", std::string());
            if (item.contains("port")) {
                if (!item["port"].is_number_unsigned()) {
                    error = "bad dns server port";
                    return std::nullopt;
                }
                uint64_t p = item["port"].get<uint64_t>();
                if (p == 0 || p > 65535) {
                    error = "bad dns server port";
                    return std::nullopt;
                }
                upstream.port = static_cast<uint16_t>(p);
            }
            if (item.contains("transport")) {
                if (!item["transport"].is_string()) {
                    error = "bad dns server transport";
                    return std::nullopt;
                }
                std::string tr = item["transport"].get<std::string>();
                if (tr == "udp") {
                    upstream.transport = Transport::Udp;
                } else if (tr == "tcp") {
                    upstream.transport = Transport::Tcp;
                } else {
                    error = "bad dns server transport " + tr;
                    return std::nullopt;
                }
            }
            upstream.outbound = item.value("outbound", std::string("default"));
            if (upstream.address.empty() || dns_wire::ip_literal_family(upstream.address) == 0) {
                error = "bad dns server " + upstream.address;
                return std::nullopt;
            }
            if (!valid_outbound_spec(upstream.outbound)) {
                error = "bad dns outbound " + upstream.outbound;
                return std::nullopt;
            }
            config.servers.push_back(std::move(upstream));
        }
    }

    if (root.contains("listen")) {
        if (!root["listen"].is_string()) {
            error = "bad dns listen";
            return std::nullopt;
        }
        std::string listen_addr = root["listen"].get<std::string>();
        if (dns_wire::ip_literal_family(listen_addr) == 0) {
            error = "bad dns listen address";
            return std::nullopt;
        }
        uint16_t port = 53;
        if (root.contains("port")) {
            if (!root["port"].is_number_unsigned()) {
                error = "bad dns listen";
                return std::nullopt;
            }
            uint64_t p = root["port"].get<uint64_t>();
            if (p == 0 || p > 65535) {
                error = "bad dns listen";
                return std::nullopt;
            }
            port = static_cast<uint16_t>(p);
        }
        config.listen = std::move(listen_addr);
        config.listen_port = port;
    }

    return config;
}

std::vector<std::string> DnsConfig::lookup(const std::string& host) const {
    DnsResolver resolver(*this);
    return resolver.lookup(host);
}

// ----------------------------------------------------------- FakeDnsPool ---

FakeDnsPool::FakeDnsPool(uint32_t max_entries)
    : max_entries_(std::max<uint32_t>(1, std::min<uint32_t>(max_entries, 131070u))) {}

bool FakeDnsPool::is_in_fake_pool(const std::string& ip_literal) {
    if (!might_be_fake_ip(ip_literal)) return false;
    if (ip_literal[0] == '1') {
        in_addr a4{};
        if (::inet_pton(AF_INET, ip_literal.c_str(), &a4) != 1) return false;
        return (ntohl(a4.s_addr) & 0xFFFE0000u) == 0xC6120000u;
    }
    in6_addr a6{};
    if (::inet_pton(AF_INET6, ip_literal.c_str(), &a6) != 1) return false;
    return a6.s6_addr[0] == 0xFC && a6.s6_addr[1] == 0x00 && (a6.s6_addr[2] & 0xC0) == 0x00;
}

std::string FakeDnsPool::allocate_v4(const std::string& domain) {
    std::string norm_buf;
    const bool already_norm = is_already_normalized_host(domain);
    if (!already_norm) norm_buf = dns_wire::normalize_host(domain);
    const std::string& norm = already_norm ? domain : norm_buf;

    std::lock_guard<std::mutex> lock(mutex_);
    if (auto it = v4_pool_.by_domain.find(norm); it != v4_pool_.by_domain.end()) {
        v4_pool_.lru.splice(v4_pool_.lru.begin(), v4_pool_.lru, it->second);
        return it->second->ip;
    }

    if (v4_pool_.lru.size() < max_entries_) {
        constexpr uint32_t kBase = 0xC6120000u;
        uint32_t offset = v4_pool_.next_offset++;
        uint32_t raw = htonl(kBase + offset);
        char buf[INET_ADDRSTRLEN]{};
        ::inet_ntop(AF_INET, &raw, buf, sizeof(buf));
        std::string ip(buf);
        v4_pool_.lru.push_front(Entry{norm, ip});
        auto node_it = v4_pool_.lru.begin();
        v4_pool_.by_domain[node_it->domain] = node_it;
        v4_pool_.by_ip[node_it->ip] = node_it;
        return ip;
    }

    // Pool full: LRU eviction — reuse the least recently used entry's FakeIP.
    auto victim = std::prev(v4_pool_.lru.end());
    v4_pool_.by_domain.erase(victim->domain);
    victim->domain = norm;
    v4_pool_.lru.splice(v4_pool_.lru.begin(), v4_pool_.lru, victim);
    v4_pool_.by_domain[victim->domain] = victim;
    return victim->ip;
}

std::string FakeDnsPool::allocate_v6(const std::string& domain) {
    std::string norm_buf;
    const bool already_norm = is_already_normalized_host(domain);
    if (!already_norm) norm_buf = dns_wire::normalize_host(domain);
    const std::string& norm = already_norm ? domain : norm_buf;

    std::lock_guard<std::mutex> lock(mutex_);
    if (auto it = v6_pool_.by_domain.find(norm); it != v6_pool_.by_domain.end()) {
        v6_pool_.lru.splice(v6_pool_.lru.begin(), v6_pool_.lru, it->second);
        return it->second->ip;
    }

    if (v6_pool_.lru.size() < max_entries_) {
        uint32_t offset = v6_pool_.next_offset++;
        in6_addr addr{};
        addr.s6_addr[0] = 0xFC;
        addr.s6_addr[1] = 0x00;
        addr.s6_addr[12] = static_cast<uint8_t>((offset >> 24) & 0xFF);
        addr.s6_addr[13] = static_cast<uint8_t>((offset >> 16) & 0xFF);
        addr.s6_addr[14] = static_cast<uint8_t>((offset >> 8) & 0xFF);
        addr.s6_addr[15] = static_cast<uint8_t>(offset & 0xFF);
        char buf[INET6_ADDRSTRLEN]{};
        ::inet_ntop(AF_INET6, &addr, buf, sizeof(buf));
        std::string ip(buf);
        v6_pool_.lru.push_front(Entry{norm, ip});
        auto node_it = v6_pool_.lru.begin();
        v6_pool_.by_domain[node_it->domain] = node_it;
        v6_pool_.by_ip[node_it->ip] = node_it;
        return ip;
    }

    // Pool full: LRU eviction — reuse the least recently used entry's FakeIP.
    auto victim = std::prev(v6_pool_.lru.end());
    v6_pool_.by_domain.erase(victim->domain);
    victim->domain = norm;
    v6_pool_.lru.splice(v6_pool_.lru.begin(), v6_pool_.lru, victim);
    v6_pool_.by_domain[victim->domain] = victim;
    return victim->ip;
}

std::optional<std::string> FakeDnsPool::restore(const std::string& ip_literal) const {
    if (!might_be_fake_ip(ip_literal)) return std::nullopt;

    char buf[INET6_ADDRSTRLEN]{};
    bool is_v4 = false;
    if (ip_literal[0] == '1') {
        in_addr a4{};
        if (::inet_pton(AF_INET, ip_literal.c_str(), &a4) != 1) return std::nullopt;
        // Must lie inside 198.18.0.0/15 (0xC6120000 .. 0xC613FFFF).
        if ((ntohl(a4.s_addr) & 0xFFFE0000u) != 0xC6120000u) return std::nullopt;
        if (::inet_ntop(AF_INET, &a4, buf, sizeof(buf)) == nullptr) return std::nullopt;
        is_v4 = true;
    } else {
        in6_addr a6{};
        if (::inet_pton(AF_INET6, ip_literal.c_str(), &a6) != 1) return std::nullopt;
        // Must lie inside fc00::/18.
        if (a6.s6_addr[0] != 0xFC || a6.s6_addr[1] != 0x00 || (a6.s6_addr[2] & 0xC0) != 0x00) {
            return std::nullopt;
        }
        if (::inet_ntop(AF_INET6, &a6, buf, sizeof(buf)) == nullptr) return std::nullopt;
    }

    const bool already_canonical = (std::string_view(buf) == ip_literal);
    std::string canonical_buf;
    if (!already_canonical) canonical_buf.assign(buf);
    const std::string& lookup_key = already_canonical ? ip_literal : canonical_buf;

    std::lock_guard<std::mutex> lock(mutex_);
    FamilyPool& pool = is_v4 ? v4_pool_ : v6_pool_;
    auto it = pool.by_ip.find(lookup_key);
    if (it == pool.by_ip.end()) return std::nullopt;
    // Touch LRU on lookup so active connections' FakeIPs are preserved.
    pool.lru.splice(pool.lru.begin(), pool.lru, it->second);
    return it->second->domain;
}

// ----------------------------------------------------------- DnsResolver ---

DnsResolver::DnsResolver(DnsConfig config) : config_(std::move(config)) {}

void DnsResolver::set_exchange_fn(DnsExchangeFn fn) {
    std::lock_guard<std::mutex> lock(hook_mutex_);
    exchange_fn_ = std::move(fn);
}

std::optional<std::string> DnsResolver::restore_fake_ip(const std::string& host_or_ip) const {
    if (!config_.fakedns || !might_be_fake_ip(host_or_ip)) return std::nullopt;
    return fake_pool_.restore(host_or_ip);
}

size_t DnsResolver::prune_expired() const {
    const auto now = std::chrono::steady_clock::now();
    size_t removed = 0;
    std::lock_guard<std::mutex> lock(cache_mutex_);
    for (auto it = cache_.begin(); it != cache_.end();) {
        if (it->second.expires_at <= now) {
            it = cache_.erase(it);
            ++removed;
        } else {
            ++it;
        }
    }
    return removed;
}

std::optional<std::vector<uint8_t>> DnsResolver::exchange_once(
    const DnsUpstream& upstream, Transport transport, const std::vector<uint8_t>& packet) const {
    DnsExchangeFn hook;
    {
        std::lock_guard<std::mutex> lock(hook_mutex_);
        hook = exchange_fn_;
    }
    if (hook) {
        return hook(upstream, transport, packet.data(), packet.size());
    }
    if (upstream.outbound != "default" && upstream.outbound != "native-v4" &&
        upstream.outbound != "native-v6") {
        // Non-native upstream without an Outbound hook cannot dial directly.
        return std::nullopt;
    }
    int fam = dns_wire::ip_literal_family(upstream.address);
    if (upstream.outbound == "native-v4" && fam != 4) return std::nullopt;
    if (upstream.outbound == "native-v6" && fam != 6) return std::nullopt;
    return dns_wire::native_exchange(upstream.address, upstream.port, transport, packet.data(),
                                     packet.size());
}

std::optional<DnsParsedAnswer> DnsResolver::query_type(const std::string& norm_host,
                                                       uint16_t qtype) const {
    std::string cache_key;
    cache_key.reserve(norm_host.size() + 1);
    cache_key.append(norm_host);
    cache_key.push_back(qtype_cache_tag(qtype));

    auto now = std::chrono::steady_clock::now();
    {
        std::lock_guard<std::mutex> lock(cache_mutex_);
        auto it = cache_.find(cache_key);
        if (it != cache_.end()) {
            if (it->second.expires_at > now) {
                DnsParsedAnswer cached;
                cached.addresses = it->second.addresses;
                cached.rcode = it->second.rcode;
                return cached;
            }
            cache_.erase(it);
        }
    }

    const std::vector<DnsUpstream>* upstreams = &config_.servers;
    if (upstreams->empty()) {
        static const std::vector<DnsUpstream> kSystemServers = load_system_nameservers();
        upstreams = &kSystemServers;
    }

    for (const auto& upstream : *upstreams) {
        uint16_t id = random_txid();
        auto pkt = dns_wire::build_query(id, norm_host, qtype, /*edns=*/true);
        if (!pkt.has_value()) return std::nullopt;

        auto raw = exchange_once(upstream, upstream.transport, *pkt);
        std::optional<DnsParsedAnswer> parsed;
        if (raw.has_value()) {
            parsed = dns_wire::parse_response(raw->data(), raw->size(), id, norm_host, qtype);
        }
        if (parsed.has_value() && parsed->truncated && upstream.transport == Transport::Udp) {
            uint16_t tcp_id = random_txid();
            auto tcp_pkt = dns_wire::build_query(tcp_id, norm_host, qtype, /*edns=*/true);
            if (tcp_pkt.has_value()) {
                auto tcp_raw = exchange_once(upstream, Transport::Tcp, *tcp_pkt);
                if (tcp_raw.has_value()) {
                    parsed = dns_wire::parse_response(tcp_raw->data(), tcp_raw->size(), tcp_id,
                                                      norm_host, qtype);
                } else {
                    parsed.reset();
                }
            }
        }
        if (!parsed.has_value() || parsed->truncated) {
            continue;
        }
        if (parsed->rcode == 0 || parsed->rcode == 3) {
            std::lock_guard<std::mutex> lock(cache_mutex_);
            if (cache_.size() >= kMaxDnsCacheEntries) {
                for (auto it = cache_.begin(); it != cache_.end();) {
                    if (it->second.expires_at <= now) {
                        it = cache_.erase(it);
                    } else {
                        ++it;
                    }
                }
                if (cache_.size() >= kMaxDnsCacheEntries) {
                    size_t to_evict = kMaxDnsCacheEntries / 4;
                    for (auto it = cache_.begin(); it != cache_.end() && to_evict > 0; --to_evict) {
                        it = cache_.erase(it);
                    }
                }
            }
            uint32_t ttl = parsed->addresses.empty() ? 10 : parsed->min_ttl;
            CacheEntry entry;
            if (parsed->addresses.size() <= kMaxCachedAddressesPerEntry) {
                entry.addresses = parsed->addresses;
            } else {
                entry.addresses.assign(
                    parsed->addresses.begin(),
                    parsed->addresses.begin() +
                        static_cast<std::ptrdiff_t>(kMaxCachedAddressesPerEntry));
            }
            entry.rcode = parsed->rcode;
            entry.expires_at = now + std::chrono::seconds(ttl);
            cache_[std::move(cache_key)] = std::move(entry);
            return parsed;
        }
    }

    return std::nullopt;
}

ResolvedAddresses DnsResolver::resolve(const std::string& host,
                                       std::optional<QueryStrategy> strategy_override) const {
    ResolvedAddresses result;
    QueryStrategy strat = strategy_override.value_or(config_.strategy);

    const std::string* target_host = &host;
    std::optional<std::string> restored_host;
    if (config_.fakedns && might_be_fake_ip(host)) {
        restored_host = fake_pool_.restore(host);
        if (restored_host.has_value()) {
            target_host = &*restored_host;
        }
    }

    int literal_fam = dns_wire::ip_literal_family(*target_host);
    if (literal_fam == 4) {
        result.v4.push_back(*target_host);
        return result;
    }
    if (literal_fam == 6) {
        result.v6.push_back(*target_host);
        return result;
    }

    std::string norm_buf;
    const bool already_norm = is_already_normalized_host(*target_host);
    if (!already_norm) {
        norm_buf = dns_wire::normalize_host(*target_host);
    }
    const std::string& norm = already_norm ? *target_host : norm_buf;
    if (norm.empty()) return result;

    if (!config_.hosts.empty()) {
        if (auto it = config_.hosts.find(norm); it != config_.hosts.end()) {
            for (const auto& ip : it->second) {
                int fam = dns_wire::ip_literal_family(ip);
                if (fam == 4 && strat != QueryStrategy::UseIPv6) result.v4.push_back(ip);
                if (fam == 6 && strat != QueryStrategy::UseIPv4) result.v6.push_back(ip);
            }
            return result;
        }
    }

    if (norm == "localhost") {
        if (strat != QueryStrategy::UseIPv6) result.v4.push_back("127.0.0.1");
        if (strat != QueryStrategy::UseIPv4) result.v6.push_back("::1");
        return result;
    }

    const bool want_v4 = (strat != QueryStrategy::UseIPv6);
    const bool want_v6 = (strat != QueryStrategy::UseIPv4);
    bool hit_v4 = !want_v4;
    bool hit_v6 = !want_v6;
    bool got_any_wire_response = false;

    // Combined single-lock cache probe for A and/or AAAA using one reusable key buffer.
    {
        std::string cache_key;
        cache_key.reserve(norm.size() + 1);
        cache_key.append(norm);
        cache_key.push_back('\x01');

        const auto now = std::chrono::steady_clock::now();
        std::lock_guard<std::mutex> lock(cache_mutex_);
        if (want_v4) {
            auto it = cache_.find(cache_key);
            if (it != cache_.end()) {
                if (it->second.expires_at > now) {
                    result.v4 = it->second.addresses;
                    hit_v4 = true;
                    got_any_wire_response = true;
                } else {
                    cache_.erase(it);
                }
            }
        }
        if (want_v6) {
            cache_key.back() = '\x1c';
            auto it = cache_.find(cache_key);
            if (it != cache_.end()) {
                if (it->second.expires_at > now) {
                    result.v6 = it->second.addresses;
                    hit_v6 = true;
                    got_any_wire_response = true;
                } else {
                    cache_.erase(it);
                }
            }
        }
    }

    if (!hit_v4) {
        if (auto ans = query_type(norm, dns_wire::kTypeA)) {
            got_any_wire_response = true;
            result.v4 = std::move(ans->addresses);
        }
    }
    if (!hit_v6) {
        if (auto ans = query_type(norm, dns_wire::kTypeAAAA)) {
            got_any_wire_response = true;
            result.v6 = std::move(ans->addresses);
        }
    }

    // Fallback to OS resolver only when no explicit upstream servers were
    // configured and direct wire queries produced no answer (e.g. /etc/hosts
    // custom entries or sandboxed offline hosts).
    if (!got_any_wire_response && config_.servers.empty()) {
        addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        addrinfo* res = nullptr;
        if (::getaddrinfo(norm.c_str(), nullptr, &hints, &res) == 0 && res != nullptr) {
            for (addrinfo* item = res; item != nullptr; item = item->ai_next) {
                char text[INET6_ADDRSTRLEN]{};
                if (item->ai_family == AF_INET && want_v4) {
                    ::inet_ntop(AF_INET,
                                &reinterpret_cast<sockaddr_in*>(item->ai_addr)->sin_addr, text,
                                sizeof(text));
                    if (std::find(result.v4.begin(), result.v4.end(), text) == result.v4.end()) {
                        result.v4.emplace_back(text);
                    }
                } else if (item->ai_family == AF_INET6 && want_v6) {
                    ::inet_ntop(AF_INET6,
                                &reinterpret_cast<sockaddr_in6*>(item->ai_addr)->sin6_addr, text,
                                sizeof(text));
                    if (std::find(result.v6.begin(), result.v6.end(), text) == result.v6.end()) {
                        result.v6.emplace_back(text);
                    }
                }
            }
            ::freeaddrinfo(res);
        }
    }

    return result;
}

std::vector<std::string> DnsResolver::lookup(const std::string& host) const {
    return resolve(host).all();
}

DnsResolver::ListenerAnswer DnsResolver::resolve_for_listener(const std::string& qname,
                                                              uint16_t qtype) const {
    ListenerAnswer out;
    if (qtype != dns_wire::kTypeA && qtype != dns_wire::kTypeAAAA) {
        return out;
    }

    std::string norm_buf;
    const bool already_norm = is_already_normalized_host(qname);
    if (!already_norm) norm_buf = dns_wire::normalize_host(qname);
    const std::string& norm = already_norm ? qname : norm_buf;
    if (norm.empty()) return out;

    // 1. Static `hosts` ALWAYS takes precedence, even when FakeDNS is enabled.
    if (!config_.hosts.empty()) {
        if (auto it = config_.hosts.find(norm); it != config_.hosts.end()) {
            const int want_fam = (qtype == dns_wire::kTypeA) ? 4 : 6;
            for (const auto& ip : it->second) {
                if (dns_wire::ip_literal_family(ip) == want_fam) {
                    out.addresses.push_back(ip);
                }
            }
            out.rcode = 0;
            return out;
        }
    }

    if (norm == "localhost") {
        out.addresses.push_back(qtype == dns_wire::kTypeA ? "127.0.0.1" : "::1");
        out.rcode = 0;
        return out;
    }

    // 2. FakeDNS allocates deterministic LRU-managed FakeIPs.
    if (config_.fakedns) {
        if (qtype == dns_wire::kTypeA) {
            out.addresses.push_back(fake_pool_.allocate_v4(norm));
        } else {
            out.addresses.push_back(fake_pool_.allocate_v6(norm));
        }
        out.rcode = 0;
        return out;
    }

    // 3. Upstream DNS query (with cache).
    if (auto ans = query_type(norm, qtype)) {
        out.addresses = std::move(ans->addresses);
        out.rcode = ans->rcode;
        return out;
    }

    // 4. OS fallback only when no explicit upstream servers were configured.
    if (config_.servers.empty()) {
        addrinfo hints{};
        hints.ai_family = (qtype == dns_wire::kTypeA) ? AF_INET : AF_INET6;
        hints.ai_socktype = SOCK_STREAM;
        addrinfo* res = nullptr;
        int rc = ::getaddrinfo(norm.c_str(), nullptr, &hints, &res);
        if (rc == 0 && res != nullptr) {
            for (addrinfo* item = res; item != nullptr; item = item->ai_next) {
                char text[INET6_ADDRSTRLEN]{};
                if (item->ai_family == AF_INET && qtype == dns_wire::kTypeA) {
                    ::inet_ntop(AF_INET,
                                &reinterpret_cast<sockaddr_in*>(item->ai_addr)->sin_addr, text,
                                sizeof(text));
                    if (std::find(out.addresses.begin(), out.addresses.end(), text) ==
                        out.addresses.end()) {
                        out.addresses.emplace_back(text);
                    }
                } else if (item->ai_family == AF_INET6 && qtype == dns_wire::kTypeAAAA) {
                    ::inet_ntop(AF_INET6,
                                &reinterpret_cast<sockaddr_in6*>(item->ai_addr)->sin6_addr, text,
                                sizeof(text));
                    if (std::find(out.addresses.begin(), out.addresses.end(), text) ==
                        out.addresses.end()) {
                        out.addresses.emplace_back(text);
                    }
                }
            }
            ::freeaddrinfo(res);
            out.rcode = 0;
            return out;
        }
        if (rc == EAI_NONAME
#ifdef EAI_NODATA
            || rc == EAI_NODATA
#endif
        ) {
            out.rcode = 3;  // NXDOMAIN
            return out;
        }
    }

    // All upstreams failed: return SERVFAIL (RCODE = 2).
    out.rcode = 2;
    return out;
}

// ----------------------------------------------------------- DnsListener ---

DnsListener::DnsListener(std::shared_ptr<DnsResolver> resolver)
    : resolver_(std::move(resolver)) {}

DnsListener::~DnsListener() { stop(); }

bool DnsListener::start(const std::string& address, uint16_t port) {
    stop();
    if (!resolver_) return false;

    sockaddr_storage ss{};
    socklen_t ss_len = 0;
    int family = 0;
    in_addr a4{};
    in6_addr a6{};
    if (::inet_pton(AF_INET, address.c_str(), &a4) == 1) {
        family = AF_INET;
        auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
        sin->sin_family = AF_INET;
        sin->sin_addr = a4;
        sin->sin_port = htons(port);
        ss_len = sizeof(sockaddr_in);
    } else if (::inet_pton(AF_INET6, address.c_str(), &a6) == 1) {
        family = AF_INET6;
        auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_addr = a6;
        sin6->sin6_port = htons(port);
        ss_len = sizeof(sockaddr_in6);
    } else {
        return false;
    }

    udp_fd_ = ::socket(family, SOCK_DGRAM, 0);
    tcp_fd_ = ::socket(family, SOCK_STREAM, 0);
    if (udp_fd_ < 0 || tcp_fd_ < 0) {
        stop();
        return false;
    }
    int yes = 1;
    ::setsockopt(udp_fd_, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    ::setsockopt(tcp_fd_, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    if (family == AF_INET6) {
        ::setsockopt(udp_fd_, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof(yes));
        ::setsockopt(tcp_fd_, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof(yes));
    }

    if (::bind(udp_fd_, reinterpret_cast<const sockaddr*>(&ss), ss_len) < 0) {
        stop();
        return false;
    }
    sockaddr_storage bound_udp{};
    socklen_t blen = sizeof(bound_udp);
    if (::getsockname(udp_fd_, reinterpret_cast<sockaddr*>(&bound_udp), &blen) == 0) {
        udp_port_ = ntohs(family == AF_INET
                              ? reinterpret_cast<sockaddr_in*>(&bound_udp)->sin_port
                              : reinterpret_cast<sockaddr_in6*>(&bound_udp)->sin6_port);
    }
    if (port == 0) {
        if (family == AF_INET) {
            reinterpret_cast<sockaddr_in*>(&ss)->sin_port = htons(udp_port_);
        } else {
            reinterpret_cast<sockaddr_in6*>(&ss)->sin6_port = htons(udp_port_);
        }
    }
    if (::bind(tcp_fd_, reinterpret_cast<const sockaddr*>(&ss), ss_len) < 0 ||
        ::listen(tcp_fd_, 32) < 0) {
        stop();
        return false;
    }
    sockaddr_storage bound_tcp{};
    blen = sizeof(bound_tcp);
    if (::getsockname(tcp_fd_, reinterpret_cast<sockaddr*>(&bound_tcp), &blen) == 0) {
        tcp_port_ = ntohs(family == AF_INET
                              ? reinterpret_cast<sockaddr_in*>(&bound_tcp)->sin_port
                              : reinterpret_cast<sockaddr_in6*>(&bound_tcp)->sin6_port);
    }

    stopping_.store(false);
    udp_thread_ = std::thread(&DnsListener::udp_loop, this);
    tcp_thread_ = std::thread(&DnsListener::tcp_accept_loop, this);
    return true;
}

void DnsListener::stop() {
    stopping_.store(true);
    if (udp_fd_ >= 0) {
        ::shutdown(udp_fd_, SHUT_RDWR);
        ::close(udp_fd_);
        udp_fd_ = -1;
    }
    if (tcp_fd_ >= 0) {
        ::shutdown(tcp_fd_, SHUT_RDWR);
        ::close(tcp_fd_);
        tcp_fd_ = -1;
    }
    if (udp_thread_.joinable()) udp_thread_.join();
    if (tcp_thread_.joinable()) tcp_thread_.join();
}

std::optional<std::vector<uint8_t>> DnsListener::answer_packet(const uint8_t* query,
                                                               size_t length,
                                                               size_t max_payload) {
    if (query == nullptr || length < 12) return std::nullopt;
    uint16_t id = static_cast<uint16_t>((uint16_t(query[0]) << 8) | uint16_t(query[1]));
    uint16_t qflags = static_cast<uint16_t>((uint16_t(query[2]) << 8) | uint16_t(query[3]));
    if ((qflags & 0x8000) != 0) return std::nullopt;  // ignore incoming responses
    uint16_t qdcount = static_cast<uint16_t>((uint16_t(query[4]) << 8) | uint16_t(query[5]));
    uint16_t ancount = static_cast<uint16_t>((uint16_t(query[6]) << 8) | uint16_t(query[7]));
    uint16_t nscount = static_cast<uint16_t>((uint16_t(query[8]) << 8) | uint16_t(query[9]));
    uint16_t arcount = static_cast<uint16_t>((uint16_t(query[10]) << 8) | uint16_t(query[11]));
    if (qdcount == 0) return std::nullopt;

    // Decode first question.
    size_t offset = 12;
    std::string qname;
    for (;;) {
        if (offset >= length) return std::nullopt;
        uint8_t b = query[offset++];
        if (b == 0) break;
        if ((b & 0xC0) != 0 || offset + b > length) return std::nullopt;
        if (!qname.empty()) qname.push_back('.');
        for (uint8_t i = 0; i < b; ++i) {
            qname.push_back(
                static_cast<char>(std::tolower(static_cast<unsigned char>(query[offset + i]))));
        }
        offset += b;
    }
    if (offset + 4 > length) return std::nullopt;
    uint16_t qtype = static_cast<uint16_t>((uint16_t(query[offset]) << 8) | query[offset + 1]);
    uint16_t qclass = static_cast<uint16_t>((uint16_t(query[offset + 2]) << 8) | query[offset + 3]);
    size_t first_question_end = offset + 4;

    // Inspect EDNS OPT in additional section for UDP size limit and RFC 6891 echo.
    size_t limit = max_payload;
    const bool is_udp = (limit == 0);
    if (is_udp) limit = 512;
    bool client_edns = false;
    if (arcount > 0) {
        size_t scan = first_question_end;
        bool ok = true;
        auto skip_name = [&](size_t& pos) {
            for (int jumps = 0; jumps < 32; ++jumps) {
                if (pos >= length) return false;
                uint8_t b = query[pos];
                if (b == 0) {
                    ++pos;
                    return true;
                }
                if ((b & 0xC0) == 0xC0) {
                    if (pos + 1 >= length) return false;
                    pos += 2;
                    return true;
                }
                if ((b & 0xC0) != 0 || pos + 1 + b > length) return false;
                pos += 1 + b;
            }
            return false;
        };
        for (uint16_t i = 1; i < qdcount && ok; ++i) {
            ok = skip_name(scan) && (scan + 4 <= length);
            scan += 4;
        }
        uint32_t pre_rr = uint32_t(ancount) + uint32_t(nscount);
        for (uint32_t i = 0; i < pre_rr && ok; ++i) {
            ok = skip_name(scan) && (scan + 10 <= length);
            if (ok) {
                uint16_t rd = static_cast<uint16_t>((uint16_t(query[scan + 8]) << 8) |
                                                    query[scan + 9]);
                scan += 10 + rd;
                ok = (scan <= length);
            }
        }
        for (uint16_t i = 0; i < arcount && ok; ++i) {
            if (!skip_name(scan) || scan + 10 > length) break;
            uint16_t rt = static_cast<uint16_t>((uint16_t(query[scan]) << 8) | query[scan + 1]);
            uint16_t udp_sz =
                static_cast<uint16_t>((uint16_t(query[scan + 2]) << 8) | query[scan + 3]);
            uint16_t rd =
                static_cast<uint16_t>((uint16_t(query[scan + 8]) << 8) | query[scan + 9]);
            scan += 10 + rd;
            if (scan > length) break;
            if (rt == dns_wire::kTypeOpt) {
                client_edns = true;
                if (is_udp) {
                    limit = std::max<size_t>(512, std::min<size_t>(4096, udp_sz));
                }
            }
        }
    }

    DnsResolver::ListenerAnswer outcome;
    if (qclass == dns_wire::kClassIn && !qname.empty()) {
        outcome = resolver_->resolve_for_listener(qname, qtype);
    }
    const auto& ips = outcome.addresses;

    auto append_opt_rr = [](std::vector<uint8_t>& out) {
        out.push_back(0x00);        // root owner
        out.push_back(0x00);
        out.push_back(0x29);        // TYPE = OPT (41)
        out.push_back(0x10);
        out.push_back(0x00);        // CLASS = UDP payload size 4096
        out.push_back(0x00);
        out.push_back(0x00);
        out.push_back(0x00);
        out.push_back(0x00);        // TTL = 0 (ext RCODE=0, EDNS version=0, flags=0)
        out.push_back(0x00);
        out.push_back(0x00);        // RDLENGTH = 0
    };

    std::vector<uint8_t> resp;
    resp.reserve(first_question_end + ips.size() * 28 + (client_edns ? 11 : 0));
    uint16_t rd_bit = qflags & 0x0100;
    uint16_t rflags =
        static_cast<uint16_t>(0x8000 | rd_bit | 0x0080 | (outcome.rcode & 0x0F));  // QR=1, RA=1
    resp.push_back(static_cast<uint8_t>(id >> 8));
    resp.push_back(static_cast<uint8_t>(id & 0xFF));
    resp.push_back(static_cast<uint8_t>(rflags >> 8));
    resp.push_back(static_cast<uint8_t>(rflags & 0xFF));
    resp.push_back(0);
    resp.push_back(1);  // QDCOUNT = 1
    resp.push_back(static_cast<uint8_t>((ips.size() >> 8) & 0xFF));
    resp.push_back(static_cast<uint8_t>(ips.size() & 0xFF));
    resp.push_back(0);
    resp.push_back(0);
    resp.push_back(0);
    resp.push_back(client_edns ? 1 : 0);  // ARCOUNT
    // Copy first question bytes verbatim from offset 12 .. first_question_end.
    resp.insert(resp.end(), query + 12, query + first_question_end);

    for (const auto& ip : ips) {
        // Compressed owner pointer to offset 12 (0xC00C).
        resp.push_back(0xC0);
        resp.push_back(0x0C);
        resp.push_back(static_cast<uint8_t>(qtype >> 8));
        resp.push_back(static_cast<uint8_t>(qtype & 0xFF));
        resp.push_back(0);
        resp.push_back(1);  // IN
        // TTL = 60s
        resp.push_back(0);
        resp.push_back(0);
        resp.push_back(0);
        resp.push_back(60);
        if (qtype == dns_wire::kTypeA) {
            in_addr a4{};
            ::inet_pton(AF_INET, ip.c_str(), &a4);
            resp.push_back(0);
            resp.push_back(4);
            const auto* raw = reinterpret_cast<const uint8_t*>(&a4);
            resp.insert(resp.end(), raw, raw + 4);
        } else {
            in6_addr a6{};
            ::inet_pton(AF_INET6, ip.c_str(), &a6);
            resp.push_back(0);
            resp.push_back(16);
            resp.insert(resp.end(), a6.s6_addr, a6.s6_addr + 16);
        }
    }

    if (client_edns) {
        append_opt_rr(resp);
    }

    if (resp.size() > limit) {
        // Truncate to question-only with TC=1 so client retries over TCP.
        resp.resize(first_question_end);
        uint16_t tc_flags = static_cast<uint16_t>(rflags | 0x0200);
        resp[2] = static_cast<uint8_t>(tc_flags >> 8);
        resp[3] = static_cast<uint8_t>(tc_flags & 0xFF);
        resp[6] = 0;
        resp[7] = 0;
        if (client_edns && first_question_end + 11 <= limit) {
            append_opt_rr(resp);
            resp[10] = 0;
            resp[11] = 1;
        } else {
            resp[10] = 0;
            resp[11] = 0;
        }
    }
    return resp;
}

void DnsListener::udp_loop() {
    std::vector<uint8_t> buf(4096);
    while (!stopping_.load()) {
        pollfd pfd{udp_fd_, POLLIN, 0};
        int r = ::poll(&pfd, 1, 200);
        if (r <= 0) continue;
        sockaddr_storage peer{};
        socklen_t peer_len = sizeof(peer);
        ssize_t n = ::recvfrom(udp_fd_, buf.data(), buf.size(), 0,
                               reinterpret_cast<sockaddr*>(&peer), &peer_len);
        if (n <= 0) {
            if (stopping_.load()) break;
            continue;
        }
        auto resp = answer_packet(buf.data(), static_cast<size_t>(n), /*max_payload=*/0);
        if (resp.has_value()) {
            ::sendto(udp_fd_, resp->data(), resp->size(), send_flags(),
                     reinterpret_cast<const sockaddr*>(&peer), peer_len);
        }
    }
}

void DnsListener::tcp_accept_loop() {
    while (!stopping_.load()) {
        pollfd pfd{tcp_fd_, POLLIN, 0};
        int r = ::poll(&pfd, 1, 200);
        if (r <= 0) continue;
        int client = ::accept(tcp_fd_, nullptr, nullptr);
        if (client < 0) {
            if (stopping_.load()) break;
            continue;
        }
        tune_tcp_socket(client);
        spawn_detached_worker([this, client]() { handle_tcp_client(client); });
    }
}

void DnsListener::handle_tcp_client(int client_fd) {
    std::vector<uint8_t> qbuf;
    std::vector<uint8_t> framed;
    for (;;) {
        uint8_t hdr[2];
        if (!recv_exact_timeout(client_fd, hdr, 2, 3000)) break;
        uint16_t qlen = static_cast<uint16_t>((uint16_t(hdr[0]) << 8) | uint16_t(hdr[1]));
        if (qlen == 0) break;
        qbuf.resize(qlen);
        if (!recv_exact_timeout(client_fd, qbuf.data(), qlen, 3000)) break;
        auto resp = answer_packet(qbuf.data(), qbuf.size(), 65535);
        if (!resp.has_value()) continue;
        framed.resize(2 + resp->size());
        framed[0] = static_cast<uint8_t>((resp->size() >> 8) & 0xFF);
        framed[1] = static_cast<uint8_t>(resp->size() & 0xFF);
        std::memcpy(framed.data() + 2, resp->data(), resp->size());
        if (!send_all_timeout(client_fd, framed.data(), framed.size(), 3000)) break;
    }
    ::close(client_fd);
}

}  // namespace kerlico
