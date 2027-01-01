#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <utility>
#include <vector>

namespace kerlico::vless_detail {

// Retain unread bytes across stream reads. A view returned by data() expires
// on the next mutation, which may compact or release the allocation.
struct ContiguousByteBuffer {
    std::vector<uint8_t> buf;
    size_t pos{0};

    bool empty() const noexcept { return pos >= buf.size(); }
    size_t size() const noexcept { return pos >= buf.size() ? 0 : (buf.size() - pos); }
    const uint8_t* data() const noexcept { return buf.data() + pos; }

    void clear() noexcept {
        buf.clear();
        pos = 0;
    }

    void replace(std::vector<uint8_t> bytes) noexcept {
        buf = std::move(bytes);
        pos = 0;
    }

    // A short read discards the rest of that datagram. Keep an incomplete
    // frame intact and skip empty frames so zero means more input is needed.
    size_t pop_datagram(uint8_t* dst, size_t capacity) {
        if (capacity == 0 || dst == nullptr) return 0;
        while (size() >= 2) {
            const auto* header = data();
            const size_t length = (size_t(header[0]) << 8) | header[1];
            if (size() < 2 + length) break;
            if (length == 0) {
                consume(2);
                continue;
            }
            const size_t take = std::min(length, capacity);
            std::memcpy(dst, header + 2, take);
            consume(2 + length);
            return take;
        }
        return 0;
    }

    void append(const uint8_t* src, size_t len) {
        if (len == 0 || src == nullptr) return;
        if (pos >= buf.size()) {
            buf.clear();
            pos = 0;
        } else if (pos >= 32768 && pos >= (buf.size() - pos)) {
            size_t rem = buf.size() - pos;
            std::memmove(buf.data(), buf.data() + pos, rem);
            buf.resize(rem);
            pos = 0;
        }
        size_t old = buf.size();
        buf.resize(old + len);
        std::memcpy(buf.data() + old, src, len);
    }

    void consume(size_t n) {
        if (n >= size()) {
            buf.clear();
            pos = 0;
            if (buf.capacity() > 262144) {
                buf.shrink_to_fit();
            }
            return;
        }
        pos += n;
        if (pos >= 65536 && pos >= (buf.size() - pos)) {
            size_t rem = buf.size() - pos;
            std::memmove(buf.data(), buf.data() + pos, rem);
            buf.resize(rem);
            pos = 0;
        }
    }

    size_t pop(uint8_t* dst, size_t capacity) {
        size_t avail = size();
        if (avail == 0 || capacity == 0 || dst == nullptr) return 0;
        size_t take = std::min(capacity, avail);
        std::memcpy(dst, buf.data() + pos, take);
        consume(take);
        return take;
    }
};

}  // namespace kerlico::vless_detail
