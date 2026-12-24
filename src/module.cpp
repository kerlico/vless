// VLESS module entry point: `vless + tcp + XTLS-Vision + REALITY` and
// `vless + xhttp + REALITY` inbounds plus the VLESS landing. See docs/architecture.md.

#include "kerlico/module/module.hpp"
#include "inbound.hpp"
#include "reality.hpp"

#include <array>
#include <set>

namespace kerlico::modules {

namespace {

using namespace kerlico::modjson;

std::unique_ptr<InboundNode> make_inbound(const InboundSpec& spec, Outbound& outbound,
                                          Stats& stats, std::string& error) {
    const json& s = spec.settings;
    auto private_key = str(s, "privateKey");
    auto target = str(s, "target", "dest");
    if (private_key.empty() || target.empty()) {
        error = "privateKey and target are required";
        return nullptr;
    }
    std::set<std::string> server_names;
    for (auto& name : str_list(s, "serverNames", "serverName")) {
        if (!name.empty()) server_names.insert(std::move(name));
    }
    std::set<std::array<uint8_t, 8>> short_ids;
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
    std::string dest_host;
    uint16_t dest_port = 0;
    if (!split_host_port(target, dest_host, dest_port) || server_names.empty()) {
        error = "invalid target or empty serverNames";
        return nullptr;
    }

    VlessListenOptions opts;
    opts.network = str(s, "network", "transport");
    if (opts.network.empty()) opts.network = "tcp";
    opts.xhttp_path = str(s, "path", "xhttpPath");
    if (opts.xhttp_path.empty()) opts.xhttp_path = "/";
    opts.xhttp_mode = str(s, "mode", "xhttpMode");
    if (opts.xhttp_mode.empty()) opts.xhttp_mode = "auto";

    const bool is_xhttp = opts.network == "xhttp" || opts.network == "splithttp";
    std::string node_flow = str(s, "flow");
    if (!has_str(s, "flow") && !is_xhttp) node_flow = "xtls-rprx-vision";

    auto inbound = std::make_unique<VlessInbound>(spec.tag, outbound, stats);
    for (const auto& account : spec.accounts) {
        std::string flow =
            has_str(account.fields, "flow") ? str(account.fields, "flow") : node_flow;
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
    ops.add = [ptr, node_flow](const std::string& email, const Settings& us) {
        std::string flow = us.count("flow") != 0 ? setting(us, "flow") : node_flow;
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
    cfg.network = str(s, "network", "transport");
    if (cfg.network.empty()) cfg.network = "tcp";
    cfg.flow = str(s, "flow");
    if (!has_str(s, "flow") && (cfg.network == "tcp" || cfg.network == "raw")) {
        cfg.flow = "xtls-rprx-vision";
    }
    cfg.xhttp_path = str(s, "path", "xhttpPath");
    if (cfg.xhttp_path.empty()) cfg.xhttp_path = "/";
    cfg.xhttp_mode = str(s, "mode", "xhttpMode");
    if (cfg.xhttp_mode.empty()) cfg.xhttp_mode = "stream-one";
    cfg.server_name = str(s, "serverName", "sni");
    cfg.public_key = str(s, "publicKey");
    cfg.short_id = str(s, "shortId");
    cfg.dns = spec.dns;
    if (cfg.uuid.empty() || cfg.public_key.empty()) {
        error = "id and publicKey are required";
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
