#pragma once

/// VLESS + REALITY + Vision inbound, following Xray-core:
///   REALITY transport (transport/internet/reality): the server dials the
///   real dest, mirrors its TLS handshake; an authenticated client (sealed
///   session id) gets proxied, everything else falls through to dest.
///   VLESS protocol (proxy/vless/encoding): version/uuid/addons/command/
///   port/address; response version+addons.
///   Vision (proxy/proxy.go): padding framing until TLS 1.3 is detected,
///   then raw copy.

#include "../../core/domain.hpp"
#include "../../outbound/outbound.hpp"
#include "vless.hpp"

#include <openssl/ssl.h>

#include <array>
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
    std::string id;         // UUID text
    std::string flow;       // "" or "xtls-rprx-vision"
};

class VlessInbound {
public:
    VlessInbound(std::string tag, Outbound& outbound, Stats& stats);
    ~VlessInbound();

    // REALITY settings: the private key (base64url X25519), allowed
    // server names (SNI), short ids (hex), and the fallback dest
    // ("host:port") to mirror when authentication fails.
    bool listen(const std::string& address, uint16_t port,
                const std::string& private_key_b64,
                const std::set<std::string>& server_names,
                const std::set<std::array<uint8_t, 8>>& short_ids,
                const std::string& dest_host, uint16_t dest_port);
    bool add_user(const VlessAccount& account);
    bool remove_user(const std::string& email);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace kerlico
