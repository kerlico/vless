#include "vless.hpp"

#include <openssl/sha.h>

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <cstdio>

namespace kerlico::vless {

namespace {

int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

std::optional<std::array<uint8_t, 16>> parse_hex_uuid(const std::string& text) {
    // Standard forms: 32 plain hex chars, or 36 chars with 8-4-4-4-12 dashes.
    if (text.size() == 32) {
        std::array<uint8_t, 16> out{};
        for (size_t i = 0; i < 16; ++i) {
            int hi = hex_nibble(text[2 * i]);
            int lo = hex_nibble(text[2 * i + 1]);
            if (hi < 0 || lo < 0) return std::nullopt;
            out[i] = static_cast<uint8_t>((hi << 4) | lo);
        }
        return out;
    }
    if (text.size() == 36) {
        if (text[8] != '-' || text[13] != '-' || text[18] != '-' || text[23] != '-') {
            return std::nullopt;
        }
        std::array<uint8_t, 16> out{};
        size_t hex = 0;
        for (size_t i = 0; i < text.size(); ++i) {
            if (i == 8 || i == 13 || i == 18 || i == 23) continue;
            int nib = hex_nibble(text[i]);
            if (nib < 0) return std::nullopt;
            if ((hex & 1) == 0) {
                out[hex / 2] = static_cast<uint8_t>(nib << 4);
            } else {
                out[hex / 2] |= static_cast<uint8_t>(nib);
            }
            ++hex;
        }
        if (hex == 32) return out;
    }
    return std::nullopt;
}

bool read_varint(const uint8_t* data, size_t len, size_t& cursor, uint64_t& value) {
    value = 0;
    for (unsigned shift = 0; shift < 70; shift += 7) {
        if (cursor >= len) return false;
        uint8_t b = data[cursor++];
        if (shift == 63 && b > 1) return false;
        value |= static_cast<uint64_t>(b & 0x7Fu) << shift;
        if ((b & 0x80u) == 0) return true;
    }
    return false;
}

void push_varint(std::vector<uint8_t>& out, uint64_t v) {
    do {
        uint8_t b = static_cast<uint8_t>(v & 0x7Fu);
        v >>= 7;
        if (v != 0) b |= 0x80u;
        out.push_back(b);
    } while (v != 0);
}

bool decode_addons(const uint8_t* data, size_t len, std::string& flow,
                   std::vector<uint8_t>& seed) {
    flow.clear();
    seed.clear();
    size_t cursor = 0;
    while (cursor < len) {
        uint64_t key = 0;
        if (!read_varint(data, len, cursor, key)) return false;
        uint64_t wire = key & 0x07u;
        uint64_t field = key >> 3;
        if (field == 0) return false;
        if ((field == 1 || field == 2) && wire != 2) return false;
        size_t field_len = 0;
        if (wire == 0) {
            uint64_t dummy = 0;
            if (!read_varint(data, len, cursor, dummy)) return false;
            continue;
        } else if (wire == 1) {
            field_len = 8;
        } else if (wire == 2) {
            uint64_t vlen = 0;
            if (!read_varint(data, len, cursor, vlen) || vlen > len - cursor) return false;
            field_len = static_cast<size_t>(vlen);
        } else if (wire == 5) {
            field_len = 4;
        } else {
            return false;
        }
        if (cursor + field_len > len) return false;
        if (field == 1) {
            flow.assign(reinterpret_cast<const char*>(data + cursor), field_len);
        } else if (field == 2) {
            seed.assign(data + cursor, data + cursor + field_len);
        }
        cursor += field_len;
    }
    return true;
}

std::optional<std::vector<uint8_t>> encode_addons(const std::string& flow,
                                                  const std::vector<uint8_t>& seed) {
    std::vector<uint8_t> body;
    if (!flow.empty()) {
        push_varint(body, (1u << 3) | 2u);
        push_varint(body, flow.size());
        body.insert(body.end(), flow.begin(), flow.end());
    }
    if (!seed.empty()) {
        push_varint(body, (2u << 3) | 2u);
        push_varint(body, seed.size());
        body.insert(body.end(), seed.begin(), seed.end());
    }
    if (body.size() > 255) return std::nullopt;
    return body;
}

}  // namespace

std::optional<std::array<uint8_t, 16>> parse_uuid(const std::string& text) {
    if (text.size() >= 32 && text.size() <= 36) {
        return parse_hex_uuid(text);
    }
    if (text.empty() || text.size() > 30) {
        return std::nullopt;
    }
    // Xray custom string UUIDv5 mapping: SHA-1(16 zero bytes || text), version 5 + RFC 4122 variant.
    SHA_CTX ctx;
    SHA1_Init(&ctx);
    const uint8_t zero_ns[16] = {0};
    SHA1_Update(&ctx, zero_ns, sizeof(zero_ns));
    SHA1_Update(&ctx, text.data(), text.size());
    uint8_t digest[SHA_DIGEST_LENGTH];
    SHA1_Final(digest, &ctx);

    std::array<uint8_t, 16> out{};
    std::memcpy(out.data(), digest, 16);
    out[6] = static_cast<uint8_t>((out[6] & 0x0Fu) | 0x50u);
    out[8] = static_cast<uint8_t>((out[8] & 0x3Fu) | 0x80u);
    return out;
}

std::array<uint8_t, 16> auth_uuid_key(std::array<uint8_t, 16> uuid) {
    uuid[6] = 0;
    uuid[7] = 0;
    return uuid;
}

ParseStatus try_parse_request(const uint8_t* data, size_t length,
                              Request& request, size_t& consumed) {
    if (length == 0) return ParseStatus::NeedMore;
    if (data == nullptr || data[0] != kVersion) return ParseStatus::Invalid;
    if (length < 1 + 16 + 1) return ParseStatus::NeedMore;

    size_t at = 1;
    std::memcpy(request.user_id.data(), data + at, 16);
    at += 16;

    uint8_t addons_length = data[at++];
    if (length < at + addons_length + 1) return ParseStatus::NeedMore;
    if (!decode_addons(data + at, addons_length, request.flow, request.seed)) {
        return ParseStatus::Invalid;
    }
    at += addons_length;

    request.command = data[at++];
    if (request.command == CommandMux) {
        request.port = 0;
        request.host.clear();
        consumed = at;
        return ParseStatus::Ok;
    }
    if (request.command != CommandTcp && request.command != CommandUdp) {
        return ParseStatus::Invalid;
    }

    // PortThenAddress: 2-byte big-endian port, then the typed address.
    if (length < at + 2 + 1) return ParseStatus::NeedMore;
    request.port = static_cast<uint16_t>((uint16_t(data[at]) << 8) | data[at + 1]);
    at += 2;

    switch (data[at]) {
        case kAddrTypeIpv4: {
            if (length < at + 1 + 4) return ParseStatus::NeedMore;
            char text[16];
            std::snprintf(text, sizeof text, "%u.%u.%u.%u", data[at + 1],
                          data[at + 2], data[at + 3], data[at + 4]);
            request.host = text;
            at += 5;
            break;
        }
        case kAddrTypeDomain: {
            if (length < at + 2) return ParseStatus::NeedMore;
            uint8_t name_length = data[at + 1];
            if (name_length == 0) return ParseStatus::Invalid;
            if (length < at + 2 + name_length) return ParseStatus::NeedMore;
            if (std::memchr(data + at + 2, '\0', name_length) != nullptr) {
                return ParseStatus::Invalid;
            }
            request.host.assign(reinterpret_cast<const char*>(data) + at + 2,
                                name_length);
            at += size_t(2) + name_length;
            break;
        }
        case kAddrTypeIpv6: {
            if (length < at + 1 + 16) return ParseStatus::NeedMore;
            char text[46];
            std::snprintf(
                text, sizeof(text),
                "%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
                data[at + 1], data[at + 2], data[at + 3], data[at + 4], data[at + 5],
                data[at + 6], data[at + 7], data[at + 8], data[at + 9], data[at + 10],
                data[at + 11], data[at + 12], data[at + 13], data[at + 14], data[at + 15],
                data[at + 16]);
            request.host = text;
            at += 17;
            break;
        }
        default:
            return ParseStatus::Invalid;
    }

    if (request.port == 0) return ParseStatus::Invalid;
    consumed = at;
    return ParseStatus::Ok;
}

std::optional<Request> parse_request(const uint8_t* data, size_t length,
                                     size_t& consumed) {
    Request req;
    if (try_parse_request(data, length, req, consumed) != ParseStatus::Ok) {
        return std::nullopt;
    }
    return req;
}

std::optional<std::vector<uint8_t>> encode_request(const Request& request) {
    if (request.command != CommandTcp && request.command != CommandUdp &&
        request.command != CommandMux) {
        return std::nullopt;
    }
    if (request.command != CommandMux && (request.port == 0 || request.host.empty())) {
        return std::nullopt;
    }
    auto addons = encode_addons(request.flow, request.seed);
    if (!addons.has_value()) return std::nullopt;

    std::vector<uint8_t> out;
    out.reserve(32 + addons->size() + request.host.size());
    out.push_back(kVersion);
    out.insert(out.end(), request.user_id.begin(), request.user_id.end());
    out.push_back(static_cast<uint8_t>(addons->size()));
    out.insert(out.end(), addons->begin(), addons->end());
    out.push_back(request.command);
    if (request.command == CommandMux) {
        return out;
    }
    out.push_back(static_cast<uint8_t>(request.port >> 8));
    out.push_back(static_cast<uint8_t>(request.port & 0xFF));

    std::string clean_host = request.host;
    if (clean_host.size() >= 2 && clean_host.front() == '[' && clean_host.back() == ']') {
        clean_host = clean_host.substr(1, clean_host.size() - 2);
    }
    if (clean_host.empty() || clean_host.find('\0') != std::string::npos) {
        return std::nullopt;
    }

    in_addr v4{};
    in6_addr v6{};
    if (::inet_pton(AF_INET, clean_host.c_str(), &v4) == 1) {
        out.push_back(kAddrTypeIpv4);
        const auto* bytes = reinterpret_cast<const uint8_t*>(&v4);
        out.insert(out.end(), bytes, bytes + 4);
    } else if (::inet_pton(AF_INET6, clean_host.c_str(), &v6) == 1) {
        out.push_back(kAddrTypeIpv6);
        const auto* bytes = reinterpret_cast<const uint8_t*>(&v6);
        out.insert(out.end(), bytes, bytes + 16);
    } else {
        if (clean_host.size() > 255) return std::nullopt;
        out.push_back(kAddrTypeDomain);
        out.push_back(static_cast<uint8_t>(clean_host.size()));
        out.insert(out.end(), clean_host.begin(), clean_host.end());
    }
    return out;
}

std::vector<uint8_t> encode_response() {
    // version(0) + empty addons (length 0)
    return {kVersion, 0};
}

ParseStatus try_parse_response(const uint8_t* data, size_t length,
                               size_t& consumed) {
    if (length == 0) return ParseStatus::NeedMore;
    if (data == nullptr || data[0] != kVersion) return ParseStatus::Invalid;
    if (length < 2) return ParseStatus::NeedMore;
    uint8_t addons_len = data[1];
    if (length < 2 + size_t(addons_len)) return ParseStatus::NeedMore;
    std::string flow;
    std::vector<uint8_t> seed;
    if (addons_len > 0 && !decode_addons(data + 2, addons_len, flow, seed)) {
        return ParseStatus::Invalid;
    }
    consumed = 2 + size_t(addons_len);
    return ParseStatus::Ok;
}

ParseStatus try_decode_mux_frame_view(const uint8_t* data, size_t length,
                                      MuxFrameView& out, size_t& consumed) noexcept {
    if (data == nullptr) {
        return length == 0 ? ParseStatus::NeedMore : ParseStatus::Invalid;
    }
    if (length < 2) return ParseStatus::NeedMore;
    const size_t meta_len = (size_t(data[0]) << 8) | data[1];
    if (meta_len < 4 || meta_len > 512) return ParseStatus::Invalid;
    if (length < 2 + meta_len) return ParseStatus::NeedMore;

    const uint8_t* meta = data + 2;
    MuxFrameView frame;
    frame.id = static_cast<uint16_t>((uint16_t(meta[0]) << 8) | meta[1]);
    frame.status = meta[2];
    frame.option = meta[3];

    if (frame.status < kMuxStatusNew || frame.status > kMuxStatusKeepAlive) {
        return ParseStatus::Invalid;
    }

    if (frame.status == kMuxStatusNew ||
        (frame.status == kMuxStatusKeep && meta_len > 4)) {
        if (meta_len < 8) return ParseStatus::Invalid;
        frame.network = meta[4];
        if (frame.network != kMuxNetTcp && frame.network != kMuxNetUdp) {
            return ParseStatus::Invalid;
        }
        if (frame.status == kMuxStatusKeep && frame.network != kMuxNetUdp) {
            return ParseStatus::Invalid;
        }
        frame.port = static_cast<uint16_t>((uint16_t(meta[5]) << 8) | meta[6]);
        size_t at = 7;
        frame.addr_type = meta[at];
        switch (frame.addr_type) {
            case kAddrTypeIpv4:
                if (meta_len < at + 1 + 4) return ParseStatus::Invalid;
                frame.addr_ptr = meta + at + 1;
                frame.addr_len = 4;
                at += 5;
                break;
            case kAddrTypeDomain: {
                if (meta_len < at + 2) return ParseStatus::Invalid;
                uint8_t nlen = meta[at + 1];
                if (nlen == 0 || meta_len < at + 2 + nlen) return ParseStatus::Invalid;
                if (std::memchr(meta + at + 2, '\0', nlen) != nullptr) {
                    return ParseStatus::Invalid;
                }
                frame.addr_ptr = meta + at + 2;
                frame.addr_len = nlen;
                at += 2 + size_t(nlen);
                break;
            }
            case kAddrTypeIpv6:
                if (meta_len < at + 1 + 16) return ParseStatus::Invalid;
                frame.addr_ptr = meta + at + 1;
                frame.addr_len = 16;
                at += 17;
                break;
            default:
                return ParseStatus::Invalid;
        }
        const size_t extra = meta_len - at;
        if (extra == 8 && frame.status == kMuxStatusNew && frame.network == kMuxNetUdp) {
            std::memcpy(frame.global_id.data(), meta + at, 8);
            uint64_t gid_bits = 0;
            std::memcpy(&gid_bits, meta + at, 8);
            frame.has_global_id = (gid_bits != 0);
        } else if (extra != 0) {
            return ParseStatus::Invalid;
        }
        frame.has_target = true;
    }

    size_t pos = 2 + meta_len;
    if ((frame.option & kMuxOptionData) != 0) {
        if (length < pos + 2) return ParseStatus::NeedMore;
        const size_t plen = (size_t(data[pos]) << 8) | data[pos + 1];
        pos += 2;
        if (length < pos + plen) return ParseStatus::NeedMore;
        frame.payload_ptr = data + pos;
        frame.payload_len = plen;
        pos += plen;
    }

    out = frame;
    consumed = pos;
    return ParseStatus::Ok;
}

bool format_mux_addr(uint8_t addr_type, const uint8_t* addr_ptr, size_t addr_len,
                     std::string& host_out) {
    if (addr_ptr == nullptr) return false;
    switch (addr_type) {
        case kAddrTypeIpv4: {
            if (addr_len != 4) return false;
            char text[INET_ADDRSTRLEN];
            if (::inet_ntop(AF_INET, addr_ptr, text, sizeof(text)) == nullptr) {
                return false;
            }
            host_out = text;
            return true;
        }
        case kAddrTypeDomain:
            if (addr_len == 0 || std::memchr(addr_ptr, '\0', addr_len) != nullptr) {
                return false;
            }
            host_out.assign(reinterpret_cast<const char*>(addr_ptr), addr_len);
            return true;
        case kAddrTypeIpv6: {
            if (addr_len != 16) return false;
            char text[INET6_ADDRSTRLEN];
            if (::inet_ntop(AF_INET6, addr_ptr, text, sizeof(text)) == nullptr) {
                return false;
            }
            host_out = text;
            return true;
        }
        default:
            return false;
    }
}

size_t preencode_mux_udp_reply_header(uint16_t sid, uint16_t port,
                                      const std::string& host,
                                      uint8_t* out_hdr, size_t cap) noexcept {
    if (host.empty() || out_hdr == nullptr || cap < 32) return 0;
    std::string_view clean(host);
    if (clean.size() >= 2 && clean.front() == '[' && clean.back() == ']') {
        clean = clean.substr(1, clean.size() - 2);
    }
    if (clean.empty() || clean.find('\0') != std::string_view::npos) return 0;
    char host_cstr[260];
    if (clean.size() >= sizeof(host_cstr)) return 0;
    std::memcpy(host_cstr, clean.data(), clean.size());
    host_cstr[clean.size()] = '\0';

    uint8_t* meta = out_hdr + 2;
    size_t mlen = 0;
    meta[mlen++] = static_cast<uint8_t>(sid >> 8);
    meta[mlen++] = static_cast<uint8_t>(sid & 0xFF);
    meta[mlen++] = kMuxStatusKeep;
    meta[mlen++] = kMuxOptionData;
    meta[mlen++] = kMuxNetUdp;
    meta[mlen++] = static_cast<uint8_t>(port >> 8);
    meta[mlen++] = static_cast<uint8_t>(port & 0xFF);

    in_addr v4{};
    in6_addr v6{};
    if (::inet_pton(AF_INET, host_cstr, &v4) == 1) {
        if (2 + mlen + 5 > cap) return 0;
        meta[mlen++] = kAddrTypeIpv4;
        std::memcpy(meta + mlen, &v4, 4);
        mlen += 4;
    } else if (::inet_pton(AF_INET6, host_cstr, &v6) == 1) {
        if (2 + mlen + 17 > cap) return 0;
        meta[mlen++] = kAddrTypeIpv6;
        std::memcpy(meta + mlen, &v6, 16);
        mlen += 16;
    } else {
        if (clean.size() > 255 || 2 + mlen + 2 + clean.size() > cap) return 0;
        meta[mlen++] = kAddrTypeDomain;
        meta[mlen++] = static_cast<uint8_t>(clean.size());
        std::memcpy(meta + mlen, clean.data(), clean.size());
        mlen += clean.size();
    }
    if (mlen > 512) return 0;
    out_hdr[0] = static_cast<uint8_t>(mlen >> 8);
    out_hdr[1] = static_cast<uint8_t>(mlen & 0xFF);
    return 2 + mlen;
}

ParseStatus try_decode_mux_frame(const uint8_t* data, size_t length,
                                 MuxFrame& out, size_t& consumed) {
    MuxFrameView view;
    ParseStatus st = try_decode_mux_frame_view(data, length, view, consumed);
    if (st != ParseStatus::Ok) return st;

    MuxFrame frame;
    frame.id = view.id;
    frame.status = view.status;
    frame.option = view.option;
    frame.network = view.network;
    frame.port = view.port;
    frame.has_target = view.has_target;
    frame.global_id = view.global_id;
    frame.has_global_id = view.has_global_id;
    if (view.has_target) {
        if (!format_mux_addr(view.addr_type, view.addr_ptr, view.addr_len, frame.host)) {
            return ParseStatus::Invalid;
        }
    }
    if (view.payload_ptr != nullptr && view.payload_len > 0) {
        frame.payload.assign(view.payload_ptr, view.payload_ptr + view.payload_len);
    }
    out = std::move(frame);
    return ParseStatus::Ok;
}

std::optional<std::vector<uint8_t>> encode_mux_frame(const MuxFrame& frame) {
    if (frame.payload.size() > 0xFFFF) return std::nullopt;
    std::vector<uint8_t> meta;
    meta.reserve(32 + frame.host.size());
    meta.push_back(static_cast<uint8_t>(frame.id >> 8));
    meta.push_back(static_cast<uint8_t>(frame.id & 0xFF));
    meta.push_back(frame.status);
    meta.push_back(frame.option);

    if (frame.has_target &&
        (frame.status == kMuxStatusNew ||
         (frame.status == kMuxStatusKeep && frame.network == kMuxNetUdp))) {
        if (frame.host.empty()) return std::nullopt;
        meta.push_back(frame.network);
        meta.push_back(static_cast<uint8_t>(frame.port >> 8));
        meta.push_back(static_cast<uint8_t>(frame.port & 0xFF));

        std::string clean = frame.host;
        if (clean.size() >= 2 && clean.front() == '[' && clean.back() == ']') {
            clean = clean.substr(1, clean.size() - 2);
        }
        if (clean.empty() || clean.find('\0') != std::string::npos) {
            return std::nullopt;
        }
        in_addr v4{};
        in6_addr v6{};
        if (::inet_pton(AF_INET, clean.c_str(), &v4) == 1) {
            meta.push_back(kAddrTypeIpv4);
            const auto* b = reinterpret_cast<const uint8_t*>(&v4);
            meta.insert(meta.end(), b, b + 4);
        } else if (::inet_pton(AF_INET6, clean.c_str(), &v6) == 1) {
            meta.push_back(kAddrTypeIpv6);
            const auto* b = reinterpret_cast<const uint8_t*>(&v6);
            meta.insert(meta.end(), b, b + 16);
        } else {
            if (clean.size() > 255) return std::nullopt;
            meta.push_back(kAddrTypeDomain);
            meta.push_back(static_cast<uint8_t>(clean.size()));
            meta.insert(meta.end(), clean.begin(), clean.end());
        }
        if (frame.status == kMuxStatusNew && frame.network == kMuxNetUdp &&
            (frame.has_global_id || (frame.option & kMuxOptionData) != 0)) {
            if (frame.has_global_id) {
                meta.insert(meta.end(), frame.global_id.begin(), frame.global_id.end());
            } else {
                // 8 zero bytes = no GlobalID (matches Xray xudp.PacketWriter).
                meta.insert(meta.end(), 8, 0);
            }
        }
    }

    if (meta.size() > 512) return std::nullopt;
    std::vector<uint8_t> out;
    out.reserve(2 + meta.size() + 2 + frame.payload.size());
    out.push_back(static_cast<uint8_t>(meta.size() >> 8));
    out.push_back(static_cast<uint8_t>(meta.size() & 0xFF));
    out.insert(out.end(), meta.begin(), meta.end());
    if ((frame.option & kMuxOptionData) != 0) {
        out.push_back(static_cast<uint8_t>(frame.payload.size() >> 8));
        out.push_back(static_cast<uint8_t>(frame.payload.size() & 0xFF));
        out.insert(out.end(), frame.payload.begin(), frame.payload.end());
    }
    return out;
}

std::optional<std::vector<uint8_t>> encode_mux_tcp_chunks(uint16_t id,
                                                          const uint8_t* data,
                                                          size_t length) {
    std::vector<uint8_t> out;
    if (length == 0) return out;
    if (data == nullptr) return std::nullopt;
    size_t num_frames = (length + kMaxMuxFramePayload - 1) / kMaxMuxFramePayload;
    out.reserve(length + num_frames * 8);
    size_t off = 0;
    while (off < length) {
        size_t chunk = std::min(kMaxMuxFramePayload, length - off);
        MuxFrame f;
        f.id = id;
        f.status = kMuxStatusKeep;
        f.option = kMuxOptionData;
        f.payload.assign(data + off, data + off + chunk);
        auto enc = encode_mux_frame(f);
        if (!enc.has_value()) return std::nullopt;
        out.insert(out.end(), enc->begin(), enc->end());
        off += chunk;
    }
    return out;
}

}  // namespace kerlico::vless
