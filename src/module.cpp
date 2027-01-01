// Only this entry point translates node and landing JSON into protocol options.

#include "kerlico/module/module.hpp"
#include "inbound.hpp"
#include "reality.hpp"
#include "vless_enc.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <set>

namespace kerlico::modules {

namespace {

using namespace kerlico::modjson;

std::string lower_ascii(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::unique_ptr<InboundNode> make_inbound(const InboundSpec& spec, Outbound& outbound,
                                          Stats& stats, std::string& error) {
    const json& s = spec.settings;
    auto private_key = str(s, "privateKey");
    auto target = str(s, "target", "dest");
    auto security = lower_ascii(str(s, "security"));
    auto decryption = str(s, "decryption");

    if (!security.empty() && security != "reality" && security != "none") {
        error = "unsupported VLESS security";
        return nullptr;
    }

    const bool has_reality = (security == "reality") ||
                             (security.empty() && !private_key.empty());
    const bool has_decryption = !decryption.empty() && decryption != "none";

    if (!has_reality && !has_decryption) {
        error = "REALITY settings or VLESS decryption are required";
        return nullptr;
    }

    vless::enc::ParsedDecryption parsed_dec;
    if (has_decryption &&
        (!vless::enc::parse_decryption(decryption, parsed_dec, error) ||
         !vless::enc::ServerState::create(parsed_dec, error))) {
        return nullptr;
    }

    std::set<std::string> server_names;
    std::set<std::array<uint8_t, 8>> short_ids;
    std::string dest_host;
    uint16_t dest_port = 0;

    if (has_reality) {
        if (private_key.empty() || target.empty()) {
            error = "privateKey and target are required";
            return nullptr;
        }
        if (!vless::reality::parse_private_key(private_key).has_value()) {
            error = "invalid privateKey";
            return nullptr;
        }
        for (auto& name : str_list(s, "serverNames", "serverName")) {
            if (!name.empty()) server_names.insert(std::move(name));
        }
        auto sid_list = str_list(s, "shortIds", "shortId");
        if (sid_list.empty()) {
            short_ids.insert(std::array<uint8_t, 8>{});
        } else {
            for (const auto& sid_txt : sid_list) {
                auto parsed = vless::reality::parse_short_id(sid_txt);
                if (!parsed.has_value()) {
                    error = "invalid shortId";
                    return nullptr;
                }
                short_ids.insert(*parsed);
            }
        }
        if (!split_host_port(target, dest_host, dest_port) || server_names.empty()) {
            error = "invalid target or empty serverNames";
            return nullptr;
        }
    }

    VlessListenOptions opts;
    opts.network = lower_ascii(str(s, "network", "transport"));
    if (opts.network.empty()) opts.network = "tcp";
    const bool is_tcp = opts.network == "tcp" || opts.network == "raw";
    const bool is_xhttp = opts.network == "xhttp" || opts.network == "splithttp";
    if (!is_tcp && !is_xhttp) {
        error = "unsupported VLESS network";
        return nullptr;
    }
    opts.security = has_reality ? "reality" : "none";
    opts.decryption = has_decryption ? decryption : "";
    opts.xhttp_path = str(s, "path", "xhttpPath");
    if (opts.xhttp_path.empty()) opts.xhttp_path = "/";
    opts.xhttp_mode = lower_ascii(str(s, "mode", "xhttpMode"));
    if (opts.xhttp_mode.empty()) opts.xhttp_mode = "auto";
    if (is_xhttp && opts.xhttp_mode != "auto" && opts.xhttp_mode != "stream-one" &&
        opts.xhttp_mode != "stream-up" && opts.xhttp_mode != "packet-up") {
        error = "unsupported VLESS XHTTP mode";
        return nullptr;
    }

    std::string node_flow = str(s, "flow");
    if (!has_str(s, "flow") && !is_xhttp && has_reality && !has_decryption) {
        node_flow = "xtls-rprx-vision";
    }
    if (!node_flow.empty() && node_flow != "xtls-rprx-vision" &&
        node_flow != "xtls-rprx-vision-udp443") {
        error = "unsupported VLESS flow";
        return nullptr;
    }
    if (is_xhttp && !node_flow.empty()) {
        error = "VLESS XHTTP requires an empty flow";
        return nullptr;
    }

    auto inbound = std::make_unique<VlessInbound>(spec.tag, outbound, stats);
    for (const auto& account : spec.accounts) {
        std::string flow =
            has_str(account.fields, "flow") ? str(account.fields, "flow") : node_flow;
        if (is_xhttp && !flow.empty()) {
            error = "VLESS XHTTP requires an empty flow";
            return nullptr;
        }
        if (!inbound->add_user({account.email, str(account.fields, "id", "uuid"), flow})) {
            error = "invalid user id";
            return nullptr;
        }
    }
    if (!inbound->listen_ex(spec.listen, spec.port, private_key, server_names, short_ids,
                            dest_host, dest_port, opts)) {
        error = "listen failed";
        return nullptr;
    }
    VlessInbound* ptr = inbound.get();
    UserOps ops;
    ops.add = [ptr, node_flow, is_xhttp](const std::string& email, const Settings& us) {
        std::string flow = us.count("flow") != 0 ? setting(us, "flow") : node_flow;
        if (is_xhttp && !flow.empty()) return false;
        return ptr->add_user({email, setting(us, "id", "uuid"), flow});
    };
    ops.remove = [ptr](const std::string& email) { return ptr->remove_user(email); };
    return std::make_unique<OwnedInboundNode<VlessInbound>>(std::move(inbound), std::move(ops));
}

LandFn make_landing(const LandingSpec& spec, std::string& error) {
    const json& s = spec.settings;
    VlessLandingConfig cfg;
    cfg.address = spec.address;
    cfg.port = spec.port;
    cfg.uuid = str(s, "id", "uuid");
    cfg.network = lower_ascii(str(s, "network", "transport"));
    if (cfg.network.empty()) cfg.network = "tcp";
    const bool is_tcp = (cfg.network == "tcp" || cfg.network == "raw");
    const bool is_xhttp = (cfg.network == "xhttp" || cfg.network == "splithttp");
    if (!is_tcp && !is_xhttp) {
        error = "unsupported VLESS network";
        return {};
    }
    cfg.security = lower_ascii(str(s, "security"));
    cfg.encryption = str(s, "encryption");
    cfg.xhttp_path = str(s, "path", "xhttpPath");
    if (cfg.xhttp_path.empty()) cfg.xhttp_path = "/";
    cfg.xhttp_mode = lower_ascii(str(s, "mode", "xhttpMode"));
    if (cfg.xhttp_mode.empty()) cfg.xhttp_mode = "stream-one";
    if (is_xhttp && cfg.xhttp_mode != "auto" && cfg.xhttp_mode != "stream-one" &&
        cfg.xhttp_mode != "stream-up" && cfg.xhttp_mode != "packet-up") {
        error = "unsupported VLESS XHTTP mode";
        return {};
    }
    cfg.server_name = str(s, "serverName", "sni");
    cfg.public_key = str(s, "publicKey");
    cfg.short_id = str(s, "shortId");
    cfg.dns = spec.dns;

    if (!cfg.security.empty() && cfg.security != "reality" && cfg.security != "none") {
        error = "unsupported VLESS security";
        return {};
    }
    const bool has_reality = (cfg.security == "reality") ||
                             (cfg.security.empty() && !cfg.public_key.empty());
    const bool has_encryption = !cfg.encryption.empty() && cfg.encryption != "none";
    if (!has_reality && !has_encryption) {
        error = "publicKey or encryption is required";
        return {};
    }
    if (cfg.uuid.empty()) {
        error = "id is required";
        return {};
    }
    if (!vless::parse_uuid(cfg.uuid).has_value()) {
        error = "invalid user id";
        return {};
    }
    if (has_reality) {
        if (cfg.public_key.empty()) {
            error = "publicKey is required for REALITY";
            return {};
        }
        if (!vless::reality::parse_private_key(cfg.public_key).has_value()) {
            error = "invalid publicKey";
            return {};
        }
        if (!vless::reality::parse_short_id(cfg.short_id).has_value()) {
            error = "invalid shortId";
            return {};
        }
    }
    vless::enc::ParsedEncryption parsed_enc;
    if (has_encryption &&
        (!vless::enc::parse_encryption(cfg.encryption, parsed_enc, error) ||
         !vless::enc::ClientState::create(parsed_enc, error))) {
        return {};
    }
    cfg.security = has_reality ? "reality" : "none";
    cfg.encryption = has_encryption ? cfg.encryption : "";

    cfg.flow = str(s, "flow");
    if (!has_str(s, "flow") && is_tcp && has_reality && !has_encryption) {
        cfg.flow = "xtls-rprx-vision";
    }
    if (!cfg.flow.empty() && cfg.flow != "xtls-rprx-vision" &&
        cfg.flow != "xtls-rprx-vision-udp443") {
        error = "unsupported VLESS flow";
        return {};
    }
    if (is_xhttp && !cfg.flow.empty()) {
        error = "VLESS XHTTP requires an empty flow";
        return {};
    }
    return make_vless_landing(std::move(cfg));
}

}  // namespace

const ProtocolModule& vless() {
    static const ProtocolModule module{"vless", {"vless"}, make_inbound, make_landing};
    return module;
}

}  // namespace kerlico::modules
