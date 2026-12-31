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

size_t pad_write_to(uint8_t* dst, uint8_t command, const uint8_t* content,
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

    const size_t pad_bytes = static_cast<size_t>(padding_len);
    uint8_t* p = dst;
    if (include_uuid) {
        std::memcpy(p, uuid.data(), 16);
        p += 16;
    }
    p[0] = command;
    p[1] = static_cast<uint8_t>(length >> 8);
    p[2] = static_cast<uint8_t>(length);
    p[3] = static_cast<uint8_t>(padding_len >> 8);
    p[4] = static_cast<uint8_t>(padding_len);
    p += 5;
    if (content != nullptr && length > 0) {
        std::memcpy(p, content, length);
        p += length;
    }
    if (pad_bytes > 0) {
        std::memset(p, 0, pad_bytes);
        p += pad_bytes;
    }
    return static_cast<size_t>(p - dst);
}

void pad_append(std::vector<uint8_t>& out, uint8_t command, const uint8_t* content,
                size_t length, bool include_uuid,
                const std::array<uint8_t, 16>& uuid, bool long_padding) {
    const size_t max_pad = (long_padding && length < 900) ? 1400 : 256;
    const size_t base = out.size();
    out.resize(base + (include_uuid ? 16 : 0) + 5 + length + max_pad);
    const size_t written = pad_write_to(out.data() + base, command, content,
                                        length, include_uuid, uuid, long_padding);
    out.resize(base + written);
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

    auto inspect_server_hello = [&]() {
        const auto& buf = state.server_hello_buf;
        if (state.cipher == 0 && buf.size() >= 46) {
            size_t sid_len = buf[43];
            size_t cipher_at = 43 + 1 + sid_len;
            if (cipher_at + 2 <= buf.size()) {
                state.cipher = static_cast<uint16_t>((uint16_t(buf[cipher_at]) << 8) |
                                                     buf[cipher_at + 1]);
            }
        }
        // Only decide TLS 1.3 once the ServerHello cipher field is in hand
        // (or the full ServerHello record has arrived).
        bool cipher_parsed = (buf.size() >= 46 && (44 + size_t(buf[43]) + 2 <= buf.size()));
        if (cipher_parsed || state.remaining_server_hello <= 0) {
            for (size_t i = 6; i + sizeof(kTls13SupportedVersions) <= buf.size(); ++i) {
                if (std::memcmp(buf.data() + i, kTls13SupportedVersions,
                                sizeof(kTls13SupportedVersions)) == 0) {
                    // Xray proxy/proxy.go: enable XTLS for all TLS 1.3 suites except
                    // TLS_AES_128_CCM_8_SHA256 (0x1305) which has an 8-byte tag.
                    if (state.cipher != 0x1305) {
                        state.enable_xtls = true;
                    }
                    state.packets_to_filter = 0;
                    state.remaining_server_hello = 0;
                    state.server_hello_buf.clear();
                    state.server_hello_buf.shrink_to_fit();
                    return;
                }
            }
        }
        if (state.remaining_server_hello <= 0) {
            state.packets_to_filter = 0;
            state.remaining_server_hello = 0;
            state.server_hello_buf.clear();
            state.server_hello_buf.shrink_to_fit();
        }
    };

    // Continuing a ServerHello split across multiple chunks.
    if (state.remaining_server_hello > 0) {
        size_t take = std::min(static_cast<size_t>(state.remaining_server_hello), length);
        if (state.server_hello_buf.size() < 16389) {
            size_t cap_take = std::min(take, 16389 - state.server_hello_buf.size());
            state.server_hello_buf.insert(state.server_hello_buf.end(), data, data + cap_take);
        }
        state.remaining_server_hello -= static_cast<int>(take);
        inspect_server_hello();
        return;
    }

    // Handle < 6B fragments that could be a split TLS record header.
    const uint8_t* ptr = data;
    size_t len = length;
    std::vector<uint8_t> combined;
    if (!state.header_peek_buf.empty()) {
        if (state.header_peek_buf.size() + length < 6) {
            state.header_peek_buf.insert(state.header_peek_buf.end(), data, data + length);
            return;
        }
        combined = std::move(state.header_peek_buf);
        state.header_peek_buf.clear();
        combined.insert(combined.end(), data, data + length);
        ptr = combined.data();
        len = combined.size();
    } else if (length < 6) {
        if (data[0] == 0x16) {
            state.header_peek_buf.assign(data, data + length);
            return;
        }
        state.packets_to_filter -= 1;
        return;
    }

    state.packets_to_filter -= 1;
    if (std::memcmp(ptr, kTlsServerHandshakeStart, 3) == 0 && ptr[5] == 0x02) {
        int record_total = ((int(ptr[3]) << 8) | int(ptr[4])) + 5;
        state.is_tls12_or_above = true;
        state.is_tls = true;
        size_t take = std::min<size_t>(static_cast<size_t>(record_total), len);
        size_t cap_take = std::min<size_t>(take, 16389);
        state.server_hello_buf.assign(ptr, ptr + cap_take);
        state.remaining_server_hello = record_total - static_cast<int>(take);
        inspect_server_hello();
    } else if (std::memcmp(ptr, kTlsClientHandshakeStart, 2) == 0 && ptr[5] == 0x01) {
        state.is_tls = true;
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
    : read_state_(user_uuid), write_state_(user_uuid) {}

bool VisionCodec::is_tls() const noexcept {
    std::lock_guard<std::mutex> lock(filter_mutex_);
    return read_state_.is_tls || write_state_.is_tls;
}

bool VisionCodec::is_xtls_enabled() const noexcept {
    std::lock_guard<std::mutex> lock(filter_mutex_);
    return read_state_.enable_xtls || write_state_.enable_xtls;
}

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
        if (unpad_done_.load(std::memory_order_relaxed)) {
            plain_.shrink_to_fit();
        }
    } else if (plain_cursor_ >= 16384) {
        plain_.erase(plain_.begin(), plain_.begin() + static_cast<ptrdiff_t>(plain_cursor_));
        plain_cursor_ = 0;
    }
    return n;
}

void VisionCodec::release_buffers() noexcept {
    inbox_.clear();
    inbox_.shrink_to_fit();
    inbox_cursor_ = 0;
    if (plain_cursor_ >= plain_.size()) {
        plain_.clear();
        plain_.shrink_to_fit();
        plain_cursor_ = 0;
    }
    std::lock_guard<std::mutex> lock(filter_mutex_);
    read_state_.server_hello_buf.clear();
    read_state_.server_hello_buf.shrink_to_fit();
    read_state_.header_peek_buf.clear();
    read_state_.header_peek_buf.shrink_to_fit();
    write_state_.server_hello_buf.clear();
    write_state_.server_hello_buf.shrink_to_fit();
    write_state_.header_peek_buf.clear();
    write_state_.header_peek_buf.shrink_to_fit();
}

void VisionCodec::push_wire(const uint8_t* data, size_t length,
                            bool& switch_outer_read_direct) {
    switch_outer_read_direct = false;
    if (length == 0 || data == nullptr) return;
    if (unpad_done_.load(std::memory_order_relaxed)) {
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
        if (unpad_done_.load(std::memory_order_relaxed)) {
            if (avail() > 0) {
                plain_.insert(plain_.end(), ptr(), ptr() + avail());
                advance(avail());
            }
            return;
        }
        if (rem_cmd_ < 0 && rem_content_ < 0 && rem_pad_ < 0) {
            // First Vision block starts with 16-byte UUID + 5-byte block header.
            if (avail() < 21) return;
            if (std::memcmp(ptr(), read_state_.user_uuid.data(), 16) == 0) {
                advance(16);
                rem_cmd_ = 5;
            } else {
                // Unpadded stream fallback (matches Xray XtlsUnpadding).
                unpad_done_.store(true, std::memory_order_release);
                plain_.insert(plain_.end(), ptr(), ptr() + avail());
                inbox_.clear();
                inbox_.shrink_to_fit();
                inbox_cursor_ = 0;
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
                if (read_state_.packets_to_filter > 0) {
                    filter_tls(ptr(), take, read_state_);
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
        unpad_done_.store(true, std::memory_order_release);
        if (cur_cmd_ == kCommandDirect) {
            switch_outer_read_direct = true;
        }
        if (avail() > 0) {
            plain_.insert(plain_.end(), ptr(), ptr() + avail());
        }
        inbox_.clear();
        inbox_.shrink_to_fit();
        inbox_cursor_ = 0;
        return;
    }
}

void VisionCodec::seal_write_into(const uint8_t* plain, size_t length,
                                  AlignedRawBuf& out_framed, size_t& out_len,
                                  const uint8_t*& out_direct_tail,
                                  size_t& out_direct_tail_len,
                                  bool& switch_outer_write_direct,
                                  const uint8_t* prefix,
                                  size_t prefix_len) {
    switch_outer_write_direct = false;
    out_direct_tail = nullptr;
    out_direct_tail_len = 0;
    out_len = 0;

    if (!writer_padding_.load(std::memory_order_relaxed)) {
        out_framed.ensure_capacity(prefix_len + length);
        if (prefix_len > 0 && prefix != nullptr) {
            std::memcpy(out_framed.data(), prefix, prefix_len);
        }
        if (length > 0 && plain != nullptr) {
            std::memcpy(out_framed.data() + prefix_len, plain, length);
        }
        out_len = prefix_len + length;
        return;
    }

    if (length == 0) {
        bool is_tls = false;
        {
            std::lock_guard<std::mutex> lock(filter_mutex_);
            is_tls = write_state_.is_tls || read_state_.is_tls;
        }
        bool include_uuid = !uuid_written_;
        uuid_written_ = true;
        out_framed.ensure_capacity(prefix_len + 16 + 5 + 1400);
        uint8_t* dst = out_framed.data();
        if (prefix_len > 0 && prefix != nullptr) {
            std::memcpy(dst, prefix, prefix_len);
        }
        out_len = prefix_len + pad_write_to(dst + prefix_len, kCommandContinue,
                                            nullptr, 0, include_uuid,
                                            write_state_.user_uuid, is_tls);
        return;
    }

    const size_t num_chunks = (length + kMaxChunkContent - 1) / kMaxChunkContent;
    const size_t max_framed =
        prefix_len + length + num_chunks * 1410 + 32;
    out_framed.ensure_capacity(max_framed);
    uint8_t* dst = out_framed.data();
    if (prefix_len > 0 && prefix != nullptr) {
        std::memcpy(dst, prefix, prefix_len);
        out_len = prefix_len;
    }

    bool is_tls = false;
    bool is_tls12 = false;
    bool enable_xtls = false;
    int packets_left = 0;
    {
        // Filter chunk 0 first (matching Xray ReshapeMultiBuffer(8171) +
        // XtlsFilterTls) on `write_state_` so concurrent `push_wire()` calls
        // on `read_state_` never corrupt fragmented ServerHello or <6B peek
        // headers. Monotonic session TLS capabilities (`is_tls`,
        // `is_tls12_or_above`, `enable_xtls`) combine across both directions.
        std::lock_guard<std::mutex> lock(filter_mutex_);
        const bool was_is_tls = write_state_.is_tls || read_state_.is_tls;
        uint8_t saved_peek[6]{};
        size_t saved_peek_len = 0;
        if (!was_is_tls && !write_state_.header_peek_buf.empty() &&
            write_state_.header_peek_buf.size() <= 5) {
            saved_peek_len = write_state_.header_peek_buf.size();
            std::memcpy(saved_peek, write_state_.header_peek_buf.data(),
                        saved_peek_len);
        }
        if (write_state_.packets_to_filter > 0) {
            const size_t take0 = std::min(kMaxChunkContent, length);
            filter_tls(plain, take0, write_state_);
            if (write_state_.is_tls || read_state_.is_tls) {
                for (size_t idx = 1; idx < num_chunks && write_state_.packets_to_filter > 0; ++idx) {
                    const size_t off = idx * kMaxChunkContent;
                    const size_t take = std::min(kMaxChunkContent, length - off);
                    filter_tls(plain + off, take, write_state_);
                }
            }
        }
        is_tls = write_state_.is_tls || read_state_.is_tls;
        is_tls12 = write_state_.is_tls12_or_above || read_state_.is_tls12_or_above;
        enable_xtls = write_state_.enable_xtls || read_state_.enable_xtls;
        packets_left = write_state_.packets_to_filter;
        if (!was_is_tls && is_tls && saved_peek_len > 0 &&
            writer_rec_hdr_len_ == 0 && writer_rec_rem_ == 0 &&
            !writer_tls_desynced_) {
            std::memcpy(writer_rec_hdr_, saved_peek, saved_peek_len);
            writer_rec_hdr_len_ = saved_peek_len;
        }
    }

    auto emit_range = [&](size_t seal_len, uint8_t final_cmd) {
        const size_t chunks = (seal_len + kMaxChunkContent - 1) / kMaxChunkContent;
        for (size_t idx = 0; idx < chunks; ++idx) {
            const size_t off = idx * kMaxChunkContent;
            const size_t take = std::min(kMaxChunkContent, seal_len - off);
            const uint8_t cmd = (idx + 1 == chunks) ? final_cmd : kCommandContinue;
            const bool include_uuid = !uuid_written_;
            uuid_written_ = true;
            const bool long_pad = is_tls && (cmd == kCommandContinue);
            out_len += pad_write_to(dst + out_len, cmd, plain + off, take,
                                    include_uuid, write_state_.user_uuid, long_pad);
        }
        if (final_cmd != kCommandContinue) {
            writer_padding_.store(false, std::memory_order_release);
            switch_outer_write_direct = (final_cmd == kCommandDirect);
            if (seal_len < length) {
                if (final_cmd == kCommandDirect) {
                    out_direct_tail = plain + seal_len;
                    out_direct_tail_len = length - seal_len;
                } else {
                    std::memcpy(dst + out_len, plain + seal_len, length - seal_len);
                    out_len += (length - seal_len);
                }
            }
        }
    };

    // Stateful inner TLS record boundary tracking across chunks (fixes back-to-back
    // 16 KiB TLS 1.3 ApplicationData records split across non-aligned buffers!).
    if (is_tls && !writer_tls_desynced_) {
        const bool entered_in_app =
            writer_in_app_data_ ||
            (writer_rec_hdr_len_ > 0 && writer_rec_hdr_[0] == 0x17);
        const bool started_with_app =
            entered_in_app ||
            (writer_rec_rem_ == 0 && writer_rec_hdr_len_ == 0 && plain[0] == 0x17);

        size_t pos = 0;
        size_t last_app_boundary = 0;
        while (pos < length) {
            if (writer_rec_rem_ > 0) {
                size_t take = std::min(writer_rec_rem_, length - pos);
                writer_rec_rem_ -= take;
                pos += take;
                if (writer_rec_rem_ == 0) {
                    if (writer_in_app_data_ && started_with_app) {
                        last_app_boundary = pos;
                    }
                    writer_in_app_data_ = false;
                }
                continue;
            }
            while (writer_rec_hdr_len_ < 5 && pos < length) {
                writer_rec_hdr_[writer_rec_hdr_len_++] = plain[pos++];
            }
            if (writer_rec_hdr_len_ < 5) {
                break;
            }
            const uint8_t rtype = writer_rec_hdr_[0];
            const uint8_t ver_hi = writer_rec_hdr_[1];
            const uint8_t ver_lo = writer_rec_hdr_[2];
            const size_t rlen =
                (size_t(writer_rec_hdr_[3]) << 8) | writer_rec_hdr_[4];
            writer_rec_hdr_len_ = 0;

            bool valid_rec =
                (rtype == 0x14 || rtype == 0x15 || rtype == 0x16 || rtype == 0x17) &&
                ver_hi == 0x03 && (ver_lo >= 0x01 && ver_lo <= 0x03) &&
                rlen <= 16640;
            if (!valid_rec) {
                writer_tls_desynced_ = true;
                break;
            }
            writer_in_app_data_ = (rtype == 0x17 && ver_hi == 0x03 && ver_lo == 0x03);
            writer_rec_rem_ = rlen;
            if (writer_rec_rem_ == 0) {
                if (writer_in_app_data_ && started_with_app) {
                    last_app_boundary = pos;
                }
                writer_in_app_data_ = false;
            }
        }

        if (last_app_boundary > 0) {
            uint8_t term_cmd = enable_xtls ? kCommandDirect : kCommandEnd;
            emit_range(last_app_boundary, term_cmd);
            return;
        }
        if (!writer_tls_desynced_) {
            if (!is_tls12 && packets_left <= 0) {
                emit_range(length, kCommandEnd);
                return;
            }
            emit_range(length, kCommandContinue);
            return;
        }
    }

    // Non-TLS or desynced inner stream: filter per <= 8171B chunk (chunk 0 was
    // already filtered above) so bulk plain writes switch to kCommandEnd after
    // 8 chunks (~64 KiB) exactly like Xray-core.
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

    if (num_chunks == 1) {
        uint8_t whole_cmd = command_for(plain, length);
        emit_range(length, whole_cmd);
        return;
    }

    for (size_t idx = 0; idx < num_chunks; ++idx) {
        const size_t off = idx * kMaxChunkContent;
        const size_t take = std::min(kMaxChunkContent, length - off);
        const uint8_t* cdata = plain + off;
        if (idx > 0 && packets_left > 0) {
            std::lock_guard<std::mutex> lock(filter_mutex_);
            if (write_state_.packets_to_filter > 0) {
                filter_tls(cdata, take, write_state_);
            }
            is_tls = write_state_.is_tls || read_state_.is_tls;
            is_tls12 = write_state_.is_tls12_or_above || read_state_.is_tls12_or_above;
            enable_xtls = write_state_.enable_xtls || read_state_.enable_xtls;
            packets_left = write_state_.packets_to_filter;
        }
        const uint8_t cmd = command_for(cdata, take);
        const bool include_uuid = !uuid_written_;
        uuid_written_ = true;
        const bool long_pad = is_tls && (cmd == kCommandContinue);
        out_len += pad_write_to(dst + out_len, cmd, cdata, take,
                                include_uuid, write_state_.user_uuid, long_pad);

        if (cmd != kCommandContinue) {
            writer_padding_.store(false, std::memory_order_release);
            switch_outer_write_direct = (cmd == kCommandDirect);
            const size_t rest_off = off + take;
            if (rest_off < length) {
                if (cmd == kCommandDirect) {
                    out_direct_tail = plain + rest_off;
                    out_direct_tail_len = length - rest_off;
                } else {
                    std::memcpy(dst + out_len, plain + rest_off, length - rest_off);
                    out_len += (length - rest_off);
                }
            }
            break;
        }
    }
}

std::vector<uint8_t> VisionCodec::seal_write(const uint8_t* plain, size_t length,
                                             bool& switch_outer_write_direct,
                                             std::vector<uint8_t>* direct_tail) {
    if (direct_tail != nullptr) direct_tail->clear();
    AlignedRawBuf scratch;
    size_t out_len = 0;
    const uint8_t* tail_ptr = nullptr;
    size_t tail_len = 0;
    seal_write_into(plain, length, scratch, out_len, tail_ptr, tail_len,
                    switch_outer_write_direct);
    if (tail_len > 0) {
        if (direct_tail != nullptr) {
            direct_tail->assign(tail_ptr, tail_ptr + tail_len);
        } else {
            // Backward-compatible fallback if caller omitted direct_tail.
            std::vector<uint8_t> out(out_len + tail_len);
            std::memcpy(out.data(), scratch.data(), out_len);
            std::memcpy(out.data() + out_len, tail_ptr, tail_len);
            return out;
        }
    }
    return std::vector<uint8_t>(scratch.data(), scratch.data() + out_len);
}

}  // namespace kerlico::vless::vision
