#include "vision.hpp"

#include <sys/random.h>

namespace kerlico::vless::vision {

namespace {

const uint8_t kTlsClientHandshakeStart[] = {0x16, 0x03};
const uint8_t kTlsServerHandshakeStart[] = {0x16, 0x03, 0x03};
// supported_versions(0x002b) ext with 0x0304 (TLS 1.3)
const uint8_t kTls13SupportedVersions[] = {0x00, 0x2b, 0x00, 0x02, 0x03, 0x04};

int random_below(int max) {
    if (max <= 0) return 0;
    uint32_t value = 0;
    ::getentropy(&value, sizeof value);
    return int(value % uint32_t(max));
}

}  // namespace

uint8_t unpad(const uint8_t* data, size_t length, DirectionState& state,
              const std::array<uint8_t, 16>& user_uuid, bool& uuid_pending,
              std::vector<uint8_t>& out) {
    size_t at = 0;

    // Initial state: the first writer block starts with the user UUID.
    if (state.remaining_command == -1 && state.remaining_content == -1 &&
        state.remaining_padding == -1) {
        if (length >= 21 && uuid_pending &&
            std::memcmp(user_uuid.data(), data, 16) == 0) {
            at = 16;
            state.remaining_command = 5;
        } else {
            // Not a padded block: raw data.
            out.insert(out.end(), data, data + length);
            return kCommandContinue;
        }
    }

    while (at < length) {
        if (state.remaining_command > 0) {
            uint8_t byte = data[at++];
            switch (state.remaining_command) {
                case 5: state.current_command = byte; break;
                case 4: state.remaining_content = int(byte) << 8; break;
                case 3: state.remaining_content |= int(byte); break;
                case 2: state.remaining_padding = int(byte) << 8; break;
                case 1:
                    state.remaining_padding |= int(byte);
                    break;
            }
            state.remaining_command -= 1;
        } else if (state.remaining_content > 0) {
            size_t take = std::min(size_t(state.remaining_content), length - at);
            out.insert(out.end(), data + at, data + at + take);
            at += take;
            state.remaining_content -= int(take);
        } else {  // remaining_padding > 0
            size_t take = std::min(size_t(state.remaining_padding), length - at);
            at += take;
            state.remaining_padding -= int(take);
        }
        if (state.remaining_command <= 0 && state.remaining_content <= 0 &&
            state.remaining_padding <= 0) {
            if (state.current_command == kCommandContinue) {
                state.remaining_command = 5;
            } else {
                // End/direct: any trailing bytes are raw content.
                if (at < length) {
                    out.insert(out.end(), data + at, data + length);
                }
                state.remaining_command = -1;
                state.remaining_content = -1;
                state.remaining_padding = -1;
                uuid_pending = false;
                return state.current_command;
            }
        }
    }
    return state.current_command;
}

std::vector<uint8_t> pad(uint8_t command, const uint8_t* content, size_t length,
                         bool include_uuid, const std::array<uint8_t, 16>& uuid,
                         bool long_padding) {
    int padding_len;
    if (long_padding && length < 900) {
        padding_len = random_below(kSeedLongMax) + kSeedLongBase - int(length);
    } else {
        padding_len = random_below(kSeedShortMax);
    }
    // Cap like Xray: buf.Size(8192) - 21 - contentLen.
    const int cap = 8192 - 21 - int(length);
    if (padding_len > cap) padding_len = cap;
    if (padding_len < 0) padding_len = 0;

    std::vector<uint8_t> out;
    out.reserve(21 + length + size_t(padding_len));
    if (include_uuid) {
        out.insert(out.end(), uuid.begin(), uuid.end());
    }
    out.push_back(command);
    out.push_back(uint8_t(length >> 8));
    out.push_back(uint8_t(length));
    out.push_back(uint8_t(padding_len >> 8));
    out.push_back(uint8_t(padding_len));
    if (content && length) out.insert(out.end(), content, content + length);
    out.resize(out.size() + size_t(padding_len), 0);
    return out;
}

void filter_tls(const uint8_t* data, size_t length, TrafficState& state) {
    if (state.packets_to_filter <= 0) return;
    state.packets_to_filter -= 1;
    if (length >= 6) {
        if (std::memcmp(data, kTlsServerHandshakeStart, 3) == 0 &&
            data[5] == 0x02) {  // ServerHello
            state.remaining_server_hello = (int(data[3]) << 8 | int(data[4])) + 5;
            state.is_tls12_or_above = true;
            state.is_tls = true;
        } else if (std::memcmp(data, kTlsClientHandshakeStart, 2) == 0 &&
                   data[5] == 0x01) {  // ClientHello
            state.is_tls = true;
        }
    }
    if (state.remaining_server_hello > 0) {
        size_t end = std::min(size_t(state.remaining_server_hello), length);
        state.remaining_server_hello -= int(length);
        // Look for the TLS 1.3 supported_versions marker in this segment.
        for (size_t i = 0; i + sizeof kTls13SupportedVersions <= end; ++i) {
            if (std::memcmp(data + i, kTls13SupportedVersions,
                            sizeof kTls13SupportedVersions) == 0) {
                state.enable_xtls = true;
                state.packets_to_filter = 0;
                return;
            }
        }
        if (state.remaining_server_hello <= 0) {
            state.packets_to_filter = 0;
            return;
        }
    }
    if (state.packets_to_filter <= 0) return;
}

bool is_complete_record(const uint8_t* data, size_t length) {
    size_t i = 0;
    while (i < length) {
        if (length - i < 5) return false;
        if (data[i] != 0x17 || data[i + 1] != 0x03 || data[i + 2] != 0x03) {
            return false;
        }
        size_t record_len = (size_t(data[i + 3]) << 8) | data[i + 4];
        i += 5;
        if (length - i < record_len) return false;
        i += record_len;
    }
    return true;
}

}  // namespace kerlico::vless::vision
