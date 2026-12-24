#include "protocols/vless/inbound.hpp"
#include "protocols/vless/reality.hpp"
#include "nlohmann/json.hpp"

#include <openssl/base64.h>
#include <openssl/curve25519.h>

#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <fstream>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#if defined(__linux__)
#include <sys/prctl.h>
#ifndef PR_SET_THP_DISABLE
#define PR_SET_THP_DISABLE 41
#endif
#endif

#if defined(__linux__) && defined(__GLIBC__)
#include <malloc.h>
#endif

namespace {

constexpr const char* kVersion = "1.1.0";
std::atomic<bool> g_stop_requested{false};

void on_signal(int) {
    g_stop_requested.store(true);
}

std::optional<std::string> read_file_text(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return std::nullopt;
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

std::string to_lower(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

std::string b64url_nopad(const uint8_t* data, size_t len) {
    size_t enc_len = 0;
    EVP_EncodedLength(&enc_len, len);
    std::string out(enc_len, '\0');
    size_t actual = EVP_EncodeBlock(reinterpret_cast<uint8_t*>(out.data()), data, len);
    out.resize(actual);
    for (char& c : out) {
        if (c == '+') c = '-';
        else if (c == '/') c = '_';
    }
    while (!out.empty() && out.back() == '=') out.pop_back();
    return out;
}

bool split_host_port(const std::string& input, std::string& host, uint16_t& port) {
    if (input.empty()) return false;
    std::string port_str;
    if (input.front() == '[') {
        auto rb = input.find(']');
        if (rb == std::string::npos || rb + 2 > input.size() || input[rb + 1] != ':') {
            return false;
        }
        host = input.substr(1, rb - 1);
        port_str = input.substr(rb + 2);
    } else {
        auto colon = input.rfind(':');
        if (colon == std::string::npos) return false;
        host = input.substr(0, colon);
        port_str = input.substr(colon + 1);
    }
    if (host.empty() || port_str.empty()) return false;
    try {
        int p = std::stoi(port_str);
        if (p <= 0 || p > 65535) return false;
        port = static_cast<uint16_t>(p);
        return true;
    } catch (...) {
        return false;
    }
}

bool parse_outbound_choice(const std::string& raw, kerlico::OutboundChoice& out) {
    const std::string s = to_lower(raw);
    if (s.empty() || s == "auto" || s == "default") {
        out = kerlico::OutboundChoice::Default;
        return true;
    }
    if (s == "native-v4" || s == "ipv4") {
        out = kerlico::OutboundChoice::NativeV4;
        return true;
    }
    if (s == "native-v6" || s == "ipv6") {
        out = kerlico::OutboundChoice::NativeV6;
        return true;
    }
    return false;
}

struct ListenerSpec {
    std::string tag;
    std::string listen{"0.0.0.0"};
    uint16_t port{443};
    std::string private_key;
    std::set<std::string> server_names;
    std::set<std::array<uint8_t, 8>> short_ids;
    std::string dest_host;
    uint16_t dest_port{443};
    kerlico::VlessListenOptions opts;
    std::vector<kerlico::VlessAccount> users;
    kerlico::OutboundChoice outbound_choice{kerlico::OutboundChoice::Default};
};

bool parse_one_listener(const nlohmann::json& j, size_t idx,
                        ListenerSpec& spec, std::string& err) {
    if (!j.is_object()) {
        err = "listener entry must be a JSON object";
        return false;
    }
    spec.tag = (j.contains("tag") && j["tag"].is_string())
                   ? j["tag"].get<std::string>()
                   : ("vless-" + std::to_string(idx));
    if (j.contains("listen") && j["listen"].is_string()) {
        spec.listen = j["listen"].get<std::string>();
    }
    if (!j.contains("port") || !j["port"].is_number_integer()) {
        err = spec.tag + ": missing integer port";
        return false;
    }
    int p = j["port"].get<int>();
    if (p <= 0 || p > 65535) {
        err = spec.tag + ": port out of range";
        return false;
    }
    spec.port = static_cast<uint16_t>(p);

    if (j.contains("outbound") && j["outbound"].is_string()) {
        if (!parse_outbound_choice(j["outbound"].get<std::string>(), spec.outbound_choice)) {
            err = spec.tag + ": outbound must be auto, native-v4, or native-v6";
            return false;
        }
    }

    const nlohmann::json& s = (j.contains("settings") && j["settings"].is_object()) ? j["settings"] : j;

    if (!s.contains("privateKey") || !s["privateKey"].is_string() ||
        s["privateKey"].get<std::string>().empty()) {
        err = spec.tag + ": missing privateKey";
        return false;
    }
    spec.private_key = s["privateKey"].get<std::string>();

    std::string dest;
    if (s.contains("dest") && s["dest"].is_string()) {
        dest = s["dest"].get<std::string>();
    } else if (s.contains("target") && s["target"].is_string()) {
        dest = s["target"].get<std::string>();
    }
    if (!split_host_port(dest, spec.dest_host, spec.dest_port)) {
        err = spec.tag + ": invalid dest/target (expected host:port)";
        return false;
    }

    if (!s.contains("serverNames") || !s["serverNames"].is_array() || s["serverNames"].empty()) {
        err = spec.tag + ": serverNames must be a non-empty array";
        return false;
    }
    for (const auto& sn : s["serverNames"]) {
        if (!sn.is_string() || sn.get<std::string>().empty()) {
            err = spec.tag + ": invalid serverNames entry";
            return false;
        }
        spec.server_names.insert(sn.get<std::string>());
    }

    if (s.contains("shortIds") && s["shortIds"].is_array()) {
        for (const auto& sid : s["shortIds"]) {
            if (!sid.is_string()) {
                err = spec.tag + ": shortIds entries must be hex strings";
                return false;
            }
            auto parsed = kerlico::vless::reality::parse_short_id(sid.get<std::string>());
            if (!parsed.has_value()) {
                err = spec.tag + ": invalid shortId hex: " + sid.get<std::string>();
                return false;
            }
            spec.short_ids.insert(*parsed);
        }
    }
    if (spec.short_ids.empty()) {
        spec.short_ids.insert(std::array<uint8_t, 8>{});
    }

    if (s.contains("network") && s["network"].is_string()) {
        spec.opts.network = to_lower(s["network"].get<std::string>());
    } else if (s.contains("transport") && s["transport"].is_string()) {
        spec.opts.network = to_lower(s["transport"].get<std::string>());
    }
    if (s.contains("path") && s["path"].is_string()) {
        spec.opts.xhttp_path = s["path"].get<std::string>();
    }
    if (s.contains("mode") && s["mode"].is_string()) {
        spec.opts.xhttp_mode = to_lower(s["mode"].get<std::string>());
    }

    const bool is_xhttp = (spec.opts.network == "xhttp" || spec.opts.network == "splithttp");
    std::string default_flow = is_xhttp ? "" : "xtls-rprx-vision";
    if (s.contains("flow") && s["flow"].is_string()) {
        default_flow = s["flow"].get<std::string>();
    }

    const nlohmann::json* uarr = nullptr;
    if (s.contains("users") && s["users"].is_array()) uarr = &s["users"];
    else if (s.contains("clients") && s["clients"].is_array()) uarr = &s["clients"];
    if (!uarr || uarr->empty()) {
        err = spec.tag + ": users/clients must be a non-empty array";
        return false;
    }
    size_t ui = 0;
    for (const auto& u : *uarr) {
        if (!u.is_object()) {
            err = spec.tag + ": each user must be an object";
            return false;
        }
        kerlico::VlessAccount acc;
        if (u.contains("id") && u["id"].is_string()) {
            acc.id = u["id"].get<std::string>();
        } else if (u.contains("uuid") && u["uuid"].is_string()) {
            acc.id = u["uuid"].get<std::string>();
        }
        if (acc.id.empty()) {
            err = spec.tag + ": each user requires id/uuid";
            return false;
        }
        acc.email = (u.contains("email") && u["email"].is_string() && !u["email"].get<std::string>().empty())
                        ? u["email"].get<std::string>()
                        : ("user-" + std::to_string(ui));
        acc.flow = (u.contains("flow") && u["flow"].is_string())
                       ? u["flow"].get<std::string>()
                       : default_flow;
        spec.users.push_back(std::move(acc));
        ++ui;
    }
    return true;
}

bool parse_config(const std::string& text, std::vector<ListenerSpec>& out, std::string& err) {
    nlohmann::json j;
    try {
        j = nlohmann::json::parse(text);
    } catch (const std::exception& e) {
        err = std::string("invalid JSON: ") + e.what();
        return false;
    }
    if (!j.is_object()) {
        err = "root JSON must be an object";
        return false;
    }
    if (j.contains("inbounds") && j["inbounds"].is_array()) {
        if (j["inbounds"].empty()) {
            err = "inbounds array is empty";
            return false;
        }
        size_t idx = 0;
        for (const auto& item : j["inbounds"]) {
            ListenerSpec spec;
            if (!parse_one_listener(item, idx++, spec, err)) return false;
            out.push_back(std::move(spec));
        }
        return true;
    }
    ListenerSpec spec;
    if (!parse_one_listener(j, 0, spec, err)) return false;
    out.push_back(std::move(spec));
    return true;
}

void print_usage(const char* argv0) {
    std::fprintf(stderr,
                 "Usage: %s [-c|--config <config.json>] [-t|--check] [--x25519] [-v|--version]\n",
                 argv0);
}

}  // namespace

int main(int argc, char** argv) {
#if defined(__linux__)
    (void)::prctl(PR_SET_THP_DISABLE, 1, 0, 0, 0);
#endif
#if defined(__linux__) && defined(__GLIBC__)
    ::mallopt(M_ARENA_MAX, 4);
    ::mallopt(M_TRIM_THRESHOLD, 256 * 1024);
    ::mallopt(M_MMAP_THRESHOLD, 512 * 1024);
#endif
#ifdef SIGPIPE
    std::signal(SIGPIPE, SIG_IGN);
#endif
    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);

    std::string config_path;
    bool check_only = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "-v" || arg == "--version") {
            std::printf("kerlico-vless-server %s\n", kVersion);
            return 0;
        }
        if (arg == "-h" || arg == "--help") {
            print_usage(argv[0]);
            return 0;
        }
        if (arg == "--x25519" || arg == "x25519") {
            uint8_t pub[32], priv[32];
            X25519_keypair(pub, priv);
            std::printf("Private key: %s\nPublic key:  %s\n",
                        b64url_nopad(priv, sizeof(priv)).c_str(),
                        b64url_nopad(pub, sizeof(pub)).c_str());
            return 0;
        }
        if (arg == "-t" || arg == "--test" || arg == "--check") {
            check_only = true;
            continue;
        }
        if (arg == "-c" || arg == "--config") {
            if (i + 1 >= argc) {
                print_usage(argv[0]);
                return 2;
            }
            config_path = argv[++i];
            continue;
        }
        if (!arg.empty() && arg[0] != '-' && config_path.empty()) {
            config_path = std::move(arg);
            continue;
        }
        print_usage(argv[0]);
        return 2;
    }

    if (config_path.empty()) {
        print_usage(argv[0]);
        return 2;
    }

    auto text = read_file_text(config_path);
    if (!text.has_value()) {
        std::fprintf(stderr, "failed to read config file: %s\n", config_path.c_str());
        return 1;
    }

    std::vector<ListenerSpec> specs;
    std::string error;
    if (!parse_config(*text, specs, error)) {
        std::fprintf(stderr, "config invalid: %s\n", error.c_str());
        return 1;
    }
    if (check_only) {
        std::printf("config ok (%zu listener(s))\n", specs.size());
        return 0;
    }

    kerlico::Stats stats;
    kerlico::Outbound outbound;
    std::vector<std::unique_ptr<kerlico::VlessInbound>> inbounds;
    inbounds.reserve(specs.size());

    for (const auto& sp : specs) {
        kerlico::NodeRoute route;
        route.default_choice = sp.outbound_choice;
        outbound.set_node_route(sp.tag, std::move(route));

        auto inb = std::make_unique<kerlico::VlessInbound>(sp.tag, outbound, stats);
        for (const auto& u : sp.users) {
            if (!inb->add_user(u)) {
                std::fprintf(stderr, "%s: failed to add user %s\n",
                             sp.tag.c_str(), u.email.c_str());
                return 1;
            }
        }
        if (!inb->listen_ex(sp.listen, sp.port, sp.private_key, sp.server_names,
                            sp.short_ids, sp.dest_host, sp.dest_port, sp.opts)) {
            std::fprintf(stderr, "%s: failed to listen on %s:%u (%s)\n",
                         sp.tag.c_str(), sp.listen.c_str(), sp.port,
                         sp.opts.network.c_str());
            return 1;
        }
        inbounds.push_back(std::move(inb));
    }

    std::fprintf(stderr, "kerlico-vless-server %s listening (%zu listener(s))\n",
                 kVersion, inbounds.size());

    uint32_t ticks = 0;
    while (!g_stop_requested.load()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        if (++ticks >= 300) {
            ticks = 0;
            (void)outbound.prune_expired();
#if defined(__linux__) && defined(__GLIBC__)
            (void)::malloc_trim(0);
#endif
        }
    }
    return 0;
}
