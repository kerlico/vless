#include "vision.hpp"

#include <algorithm>
#include <chrono>
#include <sys/random.h>

namespace kerlico::vless::vision {

namespace {

const uint8_t kTlsClientHandshakeStart[] = {0x16, 0x03};
const uint8_t kTlsServerHandshakeStart[] = {0x16, 0x03, 0x03};
// supported_versions(0x002b) ext in ServerHello with 0x0304 (TLS 1.3)
const uint8_t kTls13SupportedVersions[] = {0x00, 0x2b, 0x00, 0x02, 0x03, 0x04};

struct FastThreadRng {
    uint64_t s[4]{};

    static uint64_t splitmix64(uint64_t& x) noexcept {
        uint64_t z = (x += 0x9e3779b97f4a7c15ULL);
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        return z ^ (z >> 31);
    }

    static uint64_t rotl(uint64_t x, int k) noexcept {
        return (x << k) | (x >> (64 - k));
    }

    FastThreadRng() noexcept {
        if (::getentropy(s, sizeof(s)) != 0 || (s[0] | s[1] | s[2] | s[3]) == 0) {
            uint64_t seed = 0;
            (void)::getentropy(&seed, sizeof(seed));
            seed ^= static_cast<uint64_t>(
                        std::chrono::steady_clock::now().time_since_epoch().count()) ^
                    static_cast<uint64_t>(reinterpret_cast<uintptr_t>(this));
            for (uint64_t& word : s) {
                word = splitmix64(seed);
            }
        }
    }

    uint64_t next_u64() noexcept {
        const uint64_t result = rotl(s[1] * 5, 7) * 9;
        const uint64_t t = s[1] << 17;
        s[2] ^= s[0];
        s[3] ^= s[1];
        s[1] ^= s[2];
        s[0] ^= s[3];
        s[2] ^= t;
        s[3] = rotl(s[3], 45);
        return result;
    }

    uint32_t next_u32() noexcept {
        return static_cast<uint32_t>(next_u64() >> 32);
    }
};

int random_below(int max) {
    if (max <= 0) return 0;
    thread_local FastThreadRng rng;
    return static_cast<int>((static_cast<uint64_t>(rng.next_u32()) *
                             static_cast<uint64_t>(static_cast<uint32_t>(max))) >>
                            32);
}

void pad_append(std::vector<uint8_t>& out, uint8_t command, const uint8_t* content,
                size_t length, bool include_uuid,
                const std::array<uint8_t, 16>& uuid, bool long_padding) {
    int padding_len = 0;
    if (long_padding && length < 900) {
        padding_len = random_below(kSeedLongMax) + kSeedLongBase - static_cast<int>(length);
    } else {
        padding_len = random_below(kSeedShortMax);
    }
    const int cap = 8192 - 21 - static_cast<int>(length);
    if (padding_len > cap) padding_len = cap;
    if (padding_len < 0) padding_len = 0;

    const size_t uuid_len = include_uuid ? 16 : 0;
    const size_t pad_bytes = static_cast<size_t>(padding_len);
    const size_t base = out.size();
    out.resize(base + uuid_len + 5 + length + pad_bytes);
    uint8_t* dst = out.data() + base;
    if (include_uuid) {
        std::memcpy(dst, uuid.data(), 16);
        dst += 16;
    }
    dst[0] = command;
    dst[1] = static_cast<uint8_t>(length >> 8);
    dst[2] = static_cast<uint8_t>(length);
    dst[3] = static_cast<uint8_t>(padding_len >> 8);
    dst[4] = static_cast<uint8_t>(padding_len);
    dst += 5;
    if (content != nullptr && length > 0) {
        std::memcpy(dst, content, length);
        dst += length;
    }
    if (pad_bytes > 0) {
        std::memset(dst, 0, pad_bytes);
    }
}

}  // namespace

uint8_t unpad(const uint8_t* data, size_t length, DirectionState& state,
              const std::array<uint8_t, 16>& user_uuid, bool& uuid_pending,
              std::vector<uint8_t>& out) {
    size_t at = 0;

    if (state.remaining_command == -1 && state.remaining_content == -1 &&
        state.remaining_padding == -1) {
        if (length >= 21 && uuid_pending &&
            std::memcmp(user_uuid.data(), data, 16) == 0) {
            at = 16;
            uuid_pending = false;
            state.remaining_command = 5;
        } else {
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
                case 1: state.remaining_padding |= int(byte); break;
            }
            state.remaining_command -= 1;
        } else if (state.remaining_content > 0) {
            size_t take = std::min(size_t(state.remaining_content), length - at);
            out.insert(out.end(), data + at, data + at + take);
            at += take;
            state.remaining_content -= int(take);
        } else if (state.remaining_padding > 0) {
            size_t take = std::min(size_t(state.remaining_padding), length - at);
            at += take;
            state.remaining_padding -= int(take);
        }
        if (state.remaining_command <= 0 && state.remaining_content <= 0 &&
            state.remaining_padding <= 0) {
            if (state.current_command == kCommandContinue) {
                state.remaining_command = 5;
            } else {
                if (at < length) {
                    out.insert(out.end(), data + at, data + length);
                }
                state.remaining_command = -1;
                state.remaining_content = -1;
                state.remaining_padding = -1;
                uuid_pending = false;
                return static_cast<uint8_t>(state.current_command);
            }
        }
    }
    return static_cast<uint8_t>(state.current_command);
}

std::vector<uint8_t> pad(uint8_t command, const uint8_t* content, size_t length,
                         bool include_uuid, const std::array<uint8_t, 16>& uuid,
                         bool long_padding) {
    std::vector<uint8_t> out;
    pad_append(out, command, content, length, include_uuid, uuid, long_padding);
    return out;
}

void filter_tls(const uint8_t* data, size_t length, TrafficState& state) {
    if (state.packets_to_filter <= 0 || data == nullptr || length == 0) return;
    state.packets_to_filter -= 1;
    if (length >= 6) {
        if (std::memcmp(data, kTlsServerHandshakeStart, 3) == 0 &&
            data[5] == 0x02) {  // ServerHello
            int record_total = ((int(data[3]) << 8) | int(data[4])) + 5;
            state.remaining_server_hello = record_total;
            state.is_tls12_or_above = true;
            state.is_tls = true;
            if (length >= 79 && record_total >= 79) {
                size_t sid_len = data[43];
                size_t cipher_at = 43 + 1 + sid_len;
                if (cipher_at + 2 <= length) {
                    state.cipher = static_cast<uint16_t>((uint16_t(data[cipher_at]) << 8) |
                                                         data[cipher_at + 1]);
                }
            }
        } else if (std::memcmp(data, kTlsClientHandshakeStart, 2) == 0 &&
                   data[5] == 0x01) {  // ClientHello
            state.is_tls = true;
        }
    }
    if (state.remaining_server_hello > 0) {
        size_t end = std::min(static_cast<size_t>(state.remaining_server_hello), length);
        state.remaining_server_hello -= static_cast<int>(length);
        for (size_t i = 0; i + sizeof(kTls13SupportedVersions) <= end; ++i) {
            if (std::memcmp(data + i, kTls13SupportedVersions,
                            sizeof(kTls13SupportedVersions)) == 0) {
                // Xray proxy/proxy.go: enable XTLS for all TLS 1.3 suites except
                // TLS_AES_128_CCM_8_SHA256 (0x1305) which has an 8-byte tag.
                if (state.cipher != 0x1305) {
                    state.enable_xtls = true;
                }
                state.packets_to_filter = 0;
                return;
            }
        }
        if (state.remaining_server_hello <= 0) {
            state.packets_to_filter = 0;
            return;
        }
    }
}

bool is_complete_record(const uint8_t* data, size_t length) {
    if (length < 6) return false;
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

// ------------------------------------------------------------ VisionCodec ---

VisionCodec::VisionCodec(const std::array<uint8_t, 16>& user_uuid)
    : state_(user_uuid) {}

bool VisionCodec::has_plain() const {
    return plain_cursor_ < plain_.size();
}

size_t VisionCodec::pop_plain(uint8_t* buffer, size_t capacity) {
    if (plain_cursor_ >= plain_.size() || capacity == 0) return 0;
    size_t n = std::min(capacity, plain_.size() - plain_cursor_);
    std::memcpy(buffer, plain_.data() + plain_cursor_, n);
    plain_cursor_ += n;
    if (plain_cursor_ == plain_.size()) {
        plain_.clear();
        plain_cursor_ = 0;
    } else if (plain_cursor_ >= 16384) {
        plain_.erase(plain_.begin(), plain_.begin() + static_cast<ptrdiff_t>(plain_cursor_));
        plain_cursor_ = 0;
    }
    return n;
}

void VisionCodec::push_wire(const uint8_t* data, size_t length,
                            bool& switch_outer_read_direct) {
    switch_outer_read_direct = false;
    if (length == 0 || data == nullptr) return;
    if (unpad_done_) {
        plain_.insert(plain_.end(), data, data + length);
        return;
    }
    inbox_.insert(inbox_.end(), data, data + length);
    pump(switch_outer_read_direct);
}

void VisionCodec::pump(bool& switch_outer_read_direct) {
    auto avail = [&]() -> size_t { return inbox_.size() - inbox_cursor_; };
    auto ptr = [&]() -> const uint8_t* { return inbox_.data() + inbox_cursor_; };
    auto advance = [&](size_t n) {
        inbox_cursor_ += n;
        if (inbox_cursor_ == inbox_.size()) {
            inbox_.clear();
            inbox_cursor_ = 0;
        } else if (inbox_cursor_ >= 16384) {
            inbox_.erase(inbox_.begin(),
                         inbox_.begin() + static_cast<ptrdiff_t>(inbox_cursor_));
            inbox_cursor_ = 0;
        }
    };

    for (;;) {
        if (unpad_done_) {
            if (avail() > 0) {
                plain_.insert(plain_.end(), ptr(), ptr() + avail());
                advance(avail());
            }
            return;
        }
        if (rem_cmd_ < 0 && rem_content_ < 0 && rem_pad_ < 0) {
            // First Vision block starts with 16-byte UUID + 5-byte block header.
            if (avail() < 21) return;
            if (std::memcmp(ptr(), state_.user_uuid.data(), 16) == 0) {
                advance(16);
                rem_cmd_ = 5;
            } else {
                // Unpadded stream fallback (matches Xray XtlsUnpadding).
                unpad_done_ = true;
                plain_.insert(plain_.end(), ptr(), ptr() + avail());
                advance(avail());
                return;
            }
        }
        if (rem_cmd_ > 0) {
            if (avail() == 0) return;
            uint8_t b = *ptr();
            advance(1);
            switch (rem_cmd_) {
                case 5: cur_cmd_ = b; break;
                case 4: rem_content_ = int(b) << 8; break;
                case 3: rem_content_ |= int(b); break;
                case 2: rem_pad_ = int(b) << 8; break;
                case 1: rem_pad_ |= int(b); break;
            }
            rem_cmd_ -= 1;
            continue;
        }
        if (rem_content_ > 0) {
            if (avail() == 0) return;
            size_t take = std::min(avail(), static_cast<size_t>(rem_content_));
            {
                std::lock_guard<std::mutex> lock(filter_mutex_);
                if (state_.packets_to_filter > 0) {
                    filter_tls(ptr(), take, state_);
                }
            }
            plain_.insert(plain_.end(), ptr(), ptr() + take);
            advance(take);
            rem_content_ -= static_cast<int>(take);
            continue;
        }
        if (rem_pad_ > 0) {
            if (avail() == 0) return;
            size_t take = std::min(avail(), static_cast<size_t>(rem_pad_));
            advance(take);
            rem_pad_ -= static_cast<int>(take);
            continue;
        }

        // Block complete (command + content + padding all consumed).
        if (cur_cmd_ == kCommandContinue) {
            rem_cmd_ = 5;
            continue;
        }
        rem_cmd_ = -1;
        rem_content_ = -1;
        rem_pad_ = -1;
        unpad_done_ = true;
        if (cur_cmd_ == kCommandDirect) {
            switch_outer_read_direct = true;
        }
        if (avail() > 0) {
            plain_.insert(plain_.end(), ptr(), ptr() + avail());
            advance(avail());
        }
        return;
    }
}

std::vector<uint8_t> VisionCodec::seal_write(const uint8_t* plain, size_t length,
                                             bool& switch_outer_write_direct) {
    switch_outer_write_direct = false;
    if (!writer_padding_) {
        return std::vector<uint8_t>(plain, plain + length);
    }

    if (length == 0) {
        bool is_tls = false;
        {
            std::lock_guard<std::mutex> lock(filter_mutex_);
            is_tls = state_.is_tls;
        }
        bool include_uuid = !uuid_written_;
        uuid_written_ = true;
        return pad(kCommandContinue, nullptr, 0, include_uuid, state_.user_uuid, is_tls);
    }

    const size_t num_chunks = (length + kMaxChunkContent - 1) / kMaxChunkContent;

    bool is_tls = false;
    bool is_tls12 = false;
    bool enable_xtls = false;
    int packets_left = 0;
    {
        std::lock_guard<std::mutex> lock(filter_mutex_);
        for (size_t idx = 0; idx < num_chunks; ++idx) {
            if (state_.packets_to_filter <= 0) break;
            size_t off = idx * kMaxChunkContent;
            size_t take = std::min(kMaxChunkContent, length - off);
            filter_tls(plain + off, take, state_);
        }
        is_tls = state_.is_tls;
        is_tls12 = state_.is_tls12_or_above;
        enable_xtls = state_.enable_xtls;
        packets_left = state_.packets_to_filter;
    }

    auto command_for = [&](const uint8_t* buf, size_t len) -> uint8_t {
        bool app = len >= 6 && buf[0] == 0x17 && buf[1] == 0x03 && buf[2] == 0x03 &&
                   is_complete_record(buf, len);
        if (is_tls && app) {
            return enable_xtls ? kCommandDirect : kCommandEnd;
        }
        if (!is_tls12 && packets_left <= 0) {
            return kCommandEnd;
        }
        return kCommandContinue;
    };

    uint8_t whole_cmd = command_for(plain, length);
    std::vector<uint8_t> out;
    out.reserve(length + num_chunks * 280 + 16);

    for (size_t idx = 0; idx < num_chunks; ++idx) {
        size_t off = idx * kMaxChunkContent;
        size_t take = std::min(kMaxChunkContent, length - off);
        const uint8_t* cdata = plain + off;

        uint8_t cmd = kCommandContinue;
        if (whole_cmd == kCommandDirect) {
            cmd = (idx + 1 == num_chunks) ? kCommandDirect : kCommandContinue;
        } else {
            cmd = command_for(cdata, take);
        }

        bool include_uuid = !uuid_written_;
        uuid_written_ = true;
        bool long_pad = is_tls && (cmd == kCommandContinue);
        pad_append(out, cmd, cdata, take, include_uuid, state_.user_uuid, long_pad);

        if (cmd != kCommandContinue) {
            writer_padding_ = false;
            switch_outer_write_direct = (cmd == kCommandDirect);
            size_t rest_off = off + take;
            if (rest_off < length) {
                out.insert(out.end(), plain + rest_off, plain + length);
            }
            break;
        }
    }
    return out;
}

}  // namespace kerlico::vless::vision
