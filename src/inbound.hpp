#pragma once

/// VLESS inbound (`vless + tcp + XTLS-Vision + REALITY`,
/// `vless + xhttp + REALITY`, and `VLESS Encryption` `mlkem768x25519plus` over
/// raw TCP, `h2c` XHTTP, or layered inside REALITY) and VLESS landing client
/// dialer (`make_vless_landing`), aligned byte-for-byte with Xray-core v25/v26:
///   - REALITY TLS 1.3 transport (X25519MLKEM768 + X25519, HMAC-SHA512 Ed25519
///     cert authentication, transparent fallback to real `dest` on failure).
///   - VLESS post-quantum encryption (`mlkem768x25519plus`, `native`/`xorpub`/
///     `random`, 1-RTT & 0-RTT ticket resumption, multi-key relay chains).
///   - VLESS wire framing (UUID + UUIDv5 custom strings, addons protobuf,
///     TCP & length-prefixed UDP commands, coalesced 2-byte response header).
///   - XTLS-Vision (outer TLS 1.3 ApplicationData records until `kCommandDirect`
///     triggers raw TCP splicing / SOCKHASH or header-only XOR passthrough;
///     `kCommandEnd` keeps outer encryption active).
///   - XHTTP over HTTP/2 + HPACK (`stream-one`, `stream-up`, `packet-up` with
///     cross-connection `session_uuid` pairing and `seq` packet reordering).

#include "kerlico/core/domain.hpp"
#include "kerlico/outbound/outbound.hpp"
#include "vless.hpp"

#include <openssl/ssl.h>

#include <array>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace kerlico {

struct VlessAccount {
    std::string email;
    std::string id;         // UUID text (dashed/hex UUID or 1..30B custom string)
    std::string flow;       // "" or "xtls-rprx-vision"
};

struct VlessListenOptions {
    std::string network{"tcp"};     // "tcp", "raw", "xhttp", "splithttp"
    std::string security;           // "", "reality", or "none"
    std::string decryption;         // "", "none", or "mlkem768x25519plus..."
    std::string xhttp_path{"/"};    // path prefix for xhttp
    std::string xhttp_mode{"auto"}; // "auto", "stream-one", "stream-up", "packet-up"
    int xhttp_pairing_timeout_ms{30000};  // initial GET/POST pairing timeout (ms)
    int fallback_idle_timeout_ms{15000};  // unauthenticated REALITY fallback idle timeout (ms)
    size_t max_concurrent_fallbacks{16};  // max concurrent unauthenticated REALITY fallback relays
};

using VlessServerOptions = VlessListenOptions;

class VlessInbound {
public:
    VlessInbound(std::string tag, Outbound& outbound, Stats& stats);
    ~VlessInbound();

    // REALITY settings: the private key (base64url/base64 X25519), allowed
    // server names (SNI), short ids (8 raw bytes), and the fallback dest
    // ("host:port") to mirror when authentication fails.
    bool listen(const std::string& address, uint16_t port,
                const std::string& private_key_b64,
                const std::set<std::string>& server_names,
                const std::set<std::array<uint8_t, 8>>& short_ids,
                const std::string& dest_host, uint16_t dest_port);

    bool listen_ex(const std::string& address, uint16_t port,
                   const std::string& private_key_b64,
                   const std::set<std::string>& server_names,
                   const std::set<std::array<uint8_t, 8>>& short_ids,
                   const std::string& dest_host, uint16_t dest_port,
                   const VlessListenOptions& options);

    bool add_user(const VlessAccount& account);
    bool remove_user(const std::string& email);

    uint16_t bound_port() const;

private:
    struct Impl;
    std::shared_ptr<Impl> impl_;
};

struct VlessLandingConfig {
    std::string address;
    uint16_t port{};
    std::string uuid;                      // user id
    std::string flow;                      // "xtls-rprx-vision" (for tcp) or "" (for xhttp)
    std::string network{"tcp"};            // "tcp" or "xhttp"
    std::string security;                  // "", "reality", or "none"
    std::string encryption;                // "", "none", or "mlkem768x25519plus..."
    std::string xhttp_path{"/"};
    std::string xhttp_mode{"stream-one"};  // "stream-one", "stream-up", "packet-up", or "auto"
    // REALITY client settings:
    std::string server_name;               // SNI
    std::string public_key;                // server X25519 public key (base64url/base64)
    std::string short_id;                  // 0..16 hex chars (padded with trailing 0 bytes to 8B)
    std::shared_ptr<DnsResolver> dns;
};

LandFn make_vless_landing(VlessLandingConfig config);

}  // namespace kerlico
