#include "reality_engine.hpp"

#include "kerlico/core/parallel_crypto.hpp"

#include <openssl/bytestring.h>
#include <openssl/crypto.h>
#include <openssl/curve25519.h>
#include <openssl/digest.h>
#include <openssl/hmac.h>
#include <openssl/mlkem.h>
#include <openssl/ssl.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <poll.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

namespace kerlico::vless::reality {

namespace {

constexpr uint8_t kHsServerHello = 0x02;
constexpr uint8_t kHsNewSessionTicket = 0x04;
constexpr uint8_t kHsEncryptedExtensions = 0x08;
constexpr uint8_t kHsCertificate = 0x0b;
constexpr uint8_t kHsCertificateVerify = 0x0f;
constexpr uint8_t kHsFinished = 0x14;

constexpr uint8_t kRecordChangeCipherSpec = 20;
constexpr uint8_t kRecordAlert = 21;
constexpr uint8_t kRecordHandshake = 22;
constexpr uint8_t kRecordApplicationData = 23;

constexpr size_t kMaxUselessRecords = 32;
constexpr int kHandshakeTimeoutMs = 12000;
constexpr int64_t kSteadyIdleTimeoutMs = 300'000;
constexpr int kSteadyPollSliceMs = 5000;
constexpr size_t kInitialWireBufCap = 32 * 1024;
constexpr size_t kBulkWireBufCap = 256 * 1024;
constexpr size_t kMaxRecordBody = 16640;
constexpr size_t kParallelSealMinRecords = 6; // >= 96 KiB forks onto idle helper core

int64_t steady_now_ms() noexcept {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

struct RawRecordSpan {
    uint8_t* data{nullptr};
    size_t length{0};
};

// RFC 8446 §4.1.3 HelloRetryRequest magic random.
const uint8_t kHelloRetryRequestRandom[32] = {
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C,
    0x02, 0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB,
    0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
};

int send_flags() {
#ifdef MSG_NOSIGNAL
    return MSG_NOSIGNAL;
#else
    return 0;
#endif
}

enum class RecvStatus : uint8_t {
    Ok,
    Timeout,
    Closed,
    Malformed,
};

RecvStatus fd_recv_append_raw(int fd, AlignedRawBuf& out, size_t& head,
                              size_t& tail, int timeout_ms,
                              bool use_so_rcvtimeo = false,
                              bool allow_bulk_grow = false) {
    // Callers have already consumed every complete record, so at most one
    // partial record remains. Move it to the front instead of growing the
    // buffer to keep a consumed prefix; the only growth is the bounded bulk
    // step to kBulkWireBufCap below.
    if (head > 0 && out.capacity() - tail < 5 + kMaxRecordBody) {
        tail -= head;
        std::memmove(out.data(), out.data() + head, tail);
        head = 0;
    }
    const size_t want = out.capacity() - tail;
    if (want == 0) return RecvStatus::Closed;
    bool tried_nonblock = false;
    for (;;) {
        if (timeout_ms >= 0 && !use_so_rcvtimeo) {
            if (!tried_nonblock) {
                tried_nonblock = true;
                ssize_t nb = ::recv(fd, out.data() + tail, want, MSG_DONTWAIT);
                if (nb > 0) {
                    tail += static_cast<size_t>(nb);
                    if (allow_bulk_grow && static_cast<size_t>(nb) >= 24 * 1024 &&
                        out.capacity() < kBulkWireBufCap) {
                        out.ensure_capacity(kBulkWireBufCap, tail);
                    }
                    return RecvStatus::Ok;
                }
                if (nb == 0) return RecvStatus::Closed;
                if (errno == EINTR) {
                    tried_nonblock = false;
                    continue;
                }
                if (errno != EAGAIN && errno != EWOULDBLOCK) {
                    return RecvStatus::Closed;
                }
            }
            pollfd pfd{fd, POLLIN, 0};
            int r = ::poll(&pfd, 1, timeout_ms);
            if (r < 0) {
                if (errno == EINTR) continue;
                return RecvStatus::Closed;
            }
            if (r == 0) return RecvStatus::Timeout;
        }
        ssize_t n = ::recv(fd, out.data() + tail, want, 0);
        if (n > 0) {
            tail += static_cast<size_t>(n);
            if (allow_bulk_grow && static_cast<size_t>(n) >= 24 * 1024 &&
                out.capacity() < kBulkWireBufCap) {
                out.ensure_capacity(kBulkWireBufCap, tail);
            }
            return RecvStatus::Ok;
        }
        if (n == 0) return RecvStatus::Closed;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            if (use_so_rcvtimeo) return RecvStatus::Timeout;
            continue;
        }
        return RecvStatus::Closed;
    }
}

size_t seal_prefix_payload_batch(tls13::RecordCipher& cipher,
                                 AlignedRawBuf& write_scratch,
                                 const uint8_t* prefix, size_t prefix_len,
                                 const uint8_t* payload, size_t length) {
    const size_t total_plain = prefix_len + length;
    if (total_plain == 0) {
        write_scratch.ensure_capacity(tls13::RecordCipher::kRecordOverhead);
        return cipher.seal_into(write_scratch.data(), kRecordApplicationData,
                                nullptr, 0, 0);
    }
    const size_t num_recs = (total_plain + 16383) / 16384;
    const size_t needed =
        total_plain + num_recs * tls13::RecordCipher::kRecordOverhead;
    write_scratch.ensure_capacity(needed);
    uint8_t* dst = write_scratch.data();

    if (num_recs >= kParallelSealMinRecords && prefix_len <= 16384) {
        constexpr size_t kFullRecWire =
            16384 + tls13::RecordCipher::kRecordOverhead;
        const uint64_t base_seq = cipher.claim_write_sequences(num_recs);
        std::atomic<bool> all_ok{true};
        ParallelCryptoPool::instance().try_parallel_for(
            num_recs, kParallelSealMinRecords,
            [&](size_t b, size_t e) noexcept {
                for (size_t r = b; r < e; ++r) {
                    const size_t logical_off = r * 16384;
                    const size_t rec_plain =
                        std::min<size_t>(16384, total_plain - logical_off);
                    uint8_t* out_rec = dst + r * kFullRecWire;
                    size_t n = 0;
                    if (r == 0 && prefix_len > 0) {
                        if (rec_plain > prefix_len) {
                            n = cipher.seal_two_into_at_seq(
                                base_seq, out_rec, kRecordApplicationData,
                                prefix, prefix_len, payload,
                                rec_plain - prefix_len);
                        } else {
                            n = cipher.seal_into_at_seq(
                                base_seq, out_rec, kRecordApplicationData,
                                prefix, rec_plain, 0);
                        }
                    } else {
                        n = cipher.seal_into_at_seq(
                            base_seq + r, out_rec, kRecordApplicationData,
                            payload + (logical_off - prefix_len), rec_plain, 0);
                    }
                    if (n == 0) {
                        all_ok.store(false, std::memory_order_relaxed);
                    }
                }
            });
        return all_ok.load(std::memory_order_relaxed) ? needed : 0;
    }

    size_t written = 0;
    size_t p1_off = 0;
    size_t p2_off = 0;
    while (p1_off < prefix_len || p2_off < length) {
        const size_t r1 = prefix_len - p1_off;
        const size_t r2 = length - p2_off;
        const size_t take1 = std::min<size_t>(16384, r1);
        const size_t take2 = std::min<size_t>(16384 - take1, r2);
        size_t n = 0;
        if (take1 > 0 && take2 > 0) {
            n = cipher.seal_two_into(dst + written, kRecordApplicationData,
                                     prefix + p1_off, take1,
                                     payload + p2_off, take2);
        } else if (take1 > 0) {
            n = cipher.seal_into(dst + written, kRecordApplicationData,
                                 prefix + p1_off, take1, 0);
        } else {
            n = cipher.seal_into(dst + written, kRecordApplicationData,
                                 payload + p2_off, take2, 0);
        }
        if (n == 0) return 0;
        written += n;
        p1_off += take1;
        p2_off += take2;
    }
    return written;
}

size_t seal_h2_data_batch(tls13::RecordCipher& cipher,
                          AlignedRawBuf& write_scratch,
                          uint32_t stream_id, uint8_t final_flags,
                          const uint8_t* payload, size_t length,
                          size_t chunk_cap) {
    const uint32_t sid = stream_id & 0x7FFFFFFFu;
    auto make_h2_hdr = [sid](uint8_t hdr[9], uint8_t flags, size_t len) noexcept {
        hdr[0] = static_cast<uint8_t>((len >> 16) & 0xFF);
        hdr[1] = static_cast<uint8_t>((len >> 8) & 0xFF);
        hdr[2] = static_cast<uint8_t>(len & 0xFF);
        hdr[3] = 0;  // DATA
        hdr[4] = flags;
        hdr[5] = static_cast<uint8_t>((sid >> 24) & 0xFF);
        hdr[6] = static_cast<uint8_t>((sid >> 16) & 0xFF);
        hdr[7] = static_cast<uint8_t>((sid >> 8) & 0xFF);
        hdr[8] = static_cast<uint8_t>(sid & 0xFF);
    };

    if (length == 0) {
        uint8_t hdr[9];
        make_h2_hdr(hdr, final_flags, 0);
        write_scratch.ensure_capacity(9 + tls13::RecordCipher::kRecordOverhead);
        return cipher.seal_into(write_scratch.data(), kRecordApplicationData,
                                hdr, 9, 0);
    }

    const size_t num_frames = (length + chunk_cap - 1) / chunk_cap;
    const size_t needed =
        length + num_frames * (9 + tls13::RecordCipher::kRecordOverhead);
    write_scratch.ensure_capacity(needed);
    uint8_t* dst = write_scratch.data();

    if (num_frames >= kParallelSealMinRecords) {
        const size_t full_frame_wire =
            chunk_cap + 9 + tls13::RecordCipher::kRecordOverhead;
        const uint64_t base_seq = cipher.claim_write_sequences(num_frames);
        std::atomic<bool> all_ok{true};
        ParallelCryptoPool::instance().try_parallel_for(
            num_frames, kParallelSealMinRecords,
            [&](size_t b, size_t e) noexcept {
                for (size_t r = b; r < e; ++r) {
                    const size_t off = r * chunk_cap;
                    const size_t take = std::min(chunk_cap, length - off);
                    const uint8_t flags =
                        (r + 1 == num_frames) ? final_flags : 0;
                    uint8_t hdr[9];
                    make_h2_hdr(hdr, flags, take);
                    const size_t n = cipher.seal_two_into_at_seq(
                        base_seq + r, dst + r * full_frame_wire,
                        kRecordApplicationData, hdr, 9, payload + off, take);
                    if (n == 0) {
                        all_ok.store(false, std::memory_order_relaxed);
                    }
                }
            });
        return all_ok.load(std::memory_order_relaxed) ? needed : 0;
    }

    size_t written = 0;
    size_t off = 0;
    while (off < length) {
        const size_t take = std::min(chunk_cap, length - off);
        const uint8_t flags = (off + take == length) ? final_flags : 0;
        uint8_t hdr[9];
        make_h2_hdr(hdr, flags, take);
        const size_t n = cipher.seal_two_into(
            dst + written, kRecordApplicationData, hdr, 9, payload + off, take);
        if (n == 0) return 0;
        written += n;
        off += take;
    }
    return written;
}

RecvStatus fd_recv_append_ex(int fd, std::vector<uint8_t>& out, size_t max_read,
                             int timeout_ms) {
    if (out.capacity() < out.size() + max_read) {
        out.reserve(std::max(out.capacity() * 2, out.size() + max_read));
    }
    const size_t old_size = out.size();
    out.resize(old_size + max_read);
    bool tried_nonblock = false;
    for (;;) {
        if (!tried_nonblock) {
            tried_nonblock = true;
            ssize_t n = ::recv(fd, out.data() + old_size, max_read, MSG_DONTWAIT);
            if (n > 0) {
                out.resize(old_size + static_cast<size_t>(n));
                return RecvStatus::Ok;
            }
            if (n == 0) {
                out.resize(old_size);
                return RecvStatus::Closed;
            }
            if (errno == EINTR) {
                tried_nonblock = false;
                continue;
            }
            if (errno != EAGAIN && errno != EWOULDBLOCK) {
                out.resize(old_size);
                return RecvStatus::Closed;
            }
        }
        if (timeout_ms >= 0) {
            pollfd pfd{fd, POLLIN, 0};
            int r = ::poll(&pfd, 1, timeout_ms);
            if (r < 0) {
                if (errno == EINTR) continue;
                out.resize(old_size);
                return RecvStatus::Closed;
            }
            if (r == 0) {
                out.resize(old_size);
                return RecvStatus::Timeout;
            }
        }
        ssize_t n = ::recv(fd, out.data() + old_size, max_read, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) continue;
            out.resize(old_size);
            return RecvStatus::Closed;
        }
        if (n == 0) {
            out.resize(old_size);
            return RecvStatus::Closed;
        }
        out.resize(old_size + static_cast<size_t>(n));
        return RecvStatus::Ok;
    }
}

bool fd_recv_append(int fd, std::vector<uint8_t>& out, size_t max_read, int timeout_ms) {
    return fd_recv_append_ex(fd, out, max_read, timeout_ms) == RecvStatus::Ok;
}

bool fd_write_all_timeout(int fd, const uint8_t* data, size_t length, int timeout_ms) {
    size_t done = 0;
    const int base_flags = send_flags();
    while (done < length) {
        ssize_t n = ::send(fd, data + done, length - done, base_flags | MSG_DONTWAIT);
        if (n > 0) {
            done += static_cast<size_t>(n);
            continue;
        }
        if (n == 0) return false;
        if (errno == EINTR) continue;
        if (errno != EAGAIN && errno != EWOULDBLOCK) return false;

        pollfd pfd{fd, POLLOUT, 0};
        int r = ::poll(&pfd, 1, timeout_ms);
        if (r < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (r == 0) return false;
    }
    return true;
}

std::vector<uint8_t> make_hs_msg(uint8_t type, const uint8_t* body, size_t len) {
    std::vector<uint8_t> out;
    out.reserve(4 + len);
    out.push_back(type);
    out.push_back(static_cast<uint8_t>((len >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((len >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>(len & 0xFF));
    if (body != nullptr && len > 0) {
        out.insert(out.end(), body, body + len);
    }
    return out;
}

std::vector<uint8_t> build_encrypted_extensions(const std::string& alpn) {
    std::vector<uint8_t> body;
    body.reserve(2 + (alpn.empty() ? 0 : (7 + alpn.size())));
    body.push_back(0x00);
    body.push_back(0x00);
    if (!alpn.empty()) {
        uint16_t proto_len = static_cast<uint16_t>(alpn.size());
        uint16_t list_len = static_cast<uint16_t>(1 + proto_len);
        uint16_t ext_len = static_cast<uint16_t>(2 + list_len);
        uint16_t total_len = static_cast<uint16_t>(4 + ext_len);
        body[0] = static_cast<uint8_t>(total_len >> 8);
        body[1] = static_cast<uint8_t>(total_len);
        body.push_back(0x00);
        body.push_back(0x10);
        body.push_back(static_cast<uint8_t>(ext_len >> 8));
        body.push_back(static_cast<uint8_t>(ext_len));
        body.push_back(static_cast<uint8_t>(list_len >> 8));
        body.push_back(static_cast<uint8_t>(list_len));
        body.push_back(static_cast<uint8_t>(proto_len));
        body.insert(body.end(), alpn.begin(), alpn.end());
    }
    return make_hs_msg(kHsEncryptedExtensions, body.data(), body.size());
}

std::vector<uint8_t> build_certificate_msg(const std::vector<uint8_t>& der) {
    // RFC 8446 §4.4.2:
    //   opaque certificate_request_context<0..2^8-1> (0)
    //   CertificateEntry certificate_list<0..2^24-1>:
    //     opaque cert_data<1..2^24-1> (der)
    //     Extension extensions<0..2^16-1> (0x00, 0x00)
    std::vector<uint8_t> body;
    uint32_t der_len = static_cast<uint32_t>(der.size());
    uint32_t list_len = 3 + der_len + 2;
    body.reserve(1 + 3 + list_len);
    body.push_back(0x00);
    body.push_back(static_cast<uint8_t>((list_len >> 16) & 0xFF));
    body.push_back(static_cast<uint8_t>((list_len >> 8) & 0xFF));
    body.push_back(static_cast<uint8_t>(list_len & 0xFF));
    body.push_back(static_cast<uint8_t>((der_len >> 16) & 0xFF));
    body.push_back(static_cast<uint8_t>((der_len >> 8) & 0xFF));
    body.push_back(static_cast<uint8_t>(der_len & 0xFF));
    body.insert(body.end(), der.begin(), der.end());
    body.push_back(0x00);
    body.push_back(0x00);
    return make_hs_msg(kHsCertificate, body.data(), body.size());
}

std::vector<uint8_t> build_cert_verify_input(const std::vector<uint8_t>& transcript_hash) {
    static const char kContext[] = "TLS 1.3, server CertificateVerify";
    std::vector<uint8_t> input;
    input.reserve(64 + sizeof(kContext) + transcript_hash.size());
    input.resize(64, 0x20);
    // Include the trailing NUL separator (34 bytes total).
    input.insert(input.end(), reinterpret_cast<const uint8_t*>(kContext),
                 reinterpret_cast<const uint8_t*>(kContext) + sizeof(kContext));
    input.insert(input.end(), transcript_hash.begin(), transcript_hash.end());
    return input;
}

struct ParsedServerHello {
    tls13::CipherSuite suite{tls13::CipherSuite::Aes128GcmSha256};
    uint16_t group{0};
    size_t share_offset{0};  // offset inside the ServerHello handshake message
    size_t share_length{0};
};

// Validates a TLS 1.3 ServerHello handshake message (`hs[0] == 0x02`) and
// locates its single KeyShareEntry (`KeyShareServerHello` has no list length).
std::optional<ParsedServerHello> parse_server_hello(
    const std::vector<uint8_t>& hs,
    const std::vector<uint8_t>& expected_session_id) {
    if (hs.size() < 4 + 2 + 32 + 1) return std::nullopt;
    if (hs[0] != kHsServerHello) return std::nullopt;
    size_t body_len = (size_t(hs[1]) << 16) | (size_t(hs[2]) << 8) | hs[3];
    if (4 + body_len != hs.size()) return std::nullopt;
    if (hs[4] != 0x03 || hs[5] != 0x03) return std::nullopt;
    // Reject HelloRetryRequest.
    if (std::memcmp(hs.data() + 6, kHelloRetryRequestRandom, 32) == 0) {
        return std::nullopt;
    }

    size_t at = 4 + 2 + 32;
    uint8_t sid_len = hs[at++];
    if (sid_len != expected_session_id.size() || at + sid_len + 3 + 2 > hs.size()) {
        return std::nullopt;
    }
    if (sid_len > 0 &&
        std::memcmp(hs.data() + at, expected_session_id.data(), sid_len) != 0) {
        return std::nullopt;
    }
    at += sid_len;

    uint16_t suite_id = static_cast<uint16_t>((uint16_t(hs[at]) << 8) | hs[at + 1]);
    auto suite = tls13::parse_cipher_suite(suite_id);
    if (!suite.has_value()) return std::nullopt;
    at += 2;

    if (hs[at++] != 0x00) return std::nullopt;  // legacy_compression_method == 0

    size_t ext_len = (size_t(hs[at]) << 8) | hs[at + 1];
    at += 2;
    if (at + ext_len != hs.size()) return std::nullopt;

    ParsedServerHello parsed;
    parsed.suite = *suite;
    bool has_tls13_version = false;
    bool has_share = false;

    while (at < hs.size()) {
        if (at + 4 > hs.size()) return std::nullopt;
        uint16_t etype = static_cast<uint16_t>((uint16_t(hs[at]) << 8) | hs[at + 1]);
        uint16_t elen = static_cast<uint16_t>((uint16_t(hs[at + 2]) << 8) | hs[at + 3]);
        at += 4;
        if (at + elen > hs.size()) return std::nullopt;
        if (etype == 0x002b) {  // supported_versions
            if (elen != 2 || hs[at] != 0x03 || hs[at + 1] != 0x04) {
                return std::nullopt;
            }
            has_tls13_version = true;
        } else if (etype == 0x0033) {  // key_share (KeyShareServerHello: group(2) + len(2) + key)
            if (has_share || elen < 4) return std::nullopt;
            uint16_t group = static_cast<uint16_t>((uint16_t(hs[at]) << 8) | hs[at + 1]);
            uint16_t klen = static_cast<uint16_t>((uint16_t(hs[at + 2]) << 8) | hs[at + 3]);
            if (size_t(4) + klen != elen) return std::nullopt;
            if (!((group == 0x001d && klen == 32) ||
                  (group == 0x11ec && klen == 1120))) {
                return std::nullopt;
            }
            parsed.group = group;
            parsed.share_offset = at + 4;
            parsed.share_length = klen;
            has_share = true;
        }
        at += elen;
    }

    if (!has_tls13_version || !has_share) return std::nullopt;
    return parsed;
}

std::array<uint8_t, 64> compute_cert_hmac(
    const std::array<uint8_t, kAuthKeyLength>& auth_key,
    const std::array<uint8_t, 32>& ed25519_pub) {
    std::array<uint8_t, 64> out{};
    unsigned len = 0;
    HMAC(EVP_sha512(), auth_key.data(), static_cast<int>(auth_key.size()),
         ed25519_pub.data(), ed25519_pub.size(), out.data(), &len);
    return out;
}

bool read_der_tlv(CBS& cbs, unsigned tag, CBS& out) {
    return CBS_get_asn1(&cbs, &out, tag) == 1;
}

// Appends a syntactically valid encrypted TLS 1.3 NewSessionTicket handshake
// record (or empty padded ApplicationData record when target_wire_len < 48)
// whose exact wire length equals `target_wire_len`.
void append_dummy_post_hs_record(tls13::RecordCipher& app_writer,
                                 size_t target_wire_len,
                                 std::vector<uint8_t>& out) {
    if (target_wire_len < 22 || target_wire_len > 16645) return;
    if (target_wire_len >= 48 && target_wire_len <= 16406) {
        // RFC 8446 §4.6.1 NewSessionTicket:
        //   0x04 | body_len(3) | lifetime(4) | age_add(4) |
        //   nonce_len(1)=8 | nonce(8) | ticket_len(2) | ticket(tlen) | ext_len(2)=0
        // Wire length = 5 + (25 + tlen) + 1 (0x16) + 16 (tag) = 47 + tlen.
        const size_t tlen = target_wire_len - 47;
        const size_t body_len = 21 + tlen;
        std::vector<uint8_t> msg(4 + body_len, 0);
        msg[0] = kHsNewSessionTicket;
        msg[1] = static_cast<uint8_t>((body_len >> 16) & 0xFF);
        msg[2] = static_cast<uint8_t>((body_len >> 8) & 0xFF);
        msg[3] = static_cast<uint8_t>(body_len & 0xFF);
        // ticket_lifetime = 7200s
        msg[4] = 0x00;
        msg[5] = 0x00;
        msg[6] = 0x1c;
        msg[7] = 0x20;
        // ticket_age_add (4 random bytes)
        (void)::getentropy(msg.data() + 8, 4);
        // ticket_nonce (length 8 + 8 random bytes)
        msg[12] = 8;
        (void)::getentropy(msg.data() + 13, 8);
        // ticket (u16 length + random ticket bytes)
        msg[21] = static_cast<uint8_t>((tlen >> 8) & 0xFF);
        msg[22] = static_cast<uint8_t>(tlen & 0xFF);
        size_t filled = 0;
        while (filled < tlen) {
            size_t chunk = std::min<size_t>(256, tlen - filled);
            if (::getentropy(msg.data() + 23 + filled, chunk) != 0) break;
            filled += chunk;
        }
        // extensions length = 0x0000 (already zeroed at tail)
        (void)app_writer.seal_append(kRecordHandshake, msg.data(), msg.size(), 0, out);
        return;
    }
    (void)app_writer.seal_append(kRecordApplicationData, nullptr, 0,
                                 target_wire_len - 22, out);
}

struct ProbeBioState {
    int fd{-1};
    std::chrono::steady_clock::time_point deadline;
    bool client_sent_finished{false};
    bool saw_ccs{false};
    std::vector<size_t> pending_outer_app_lens;
    std::vector<size_t> post_hs_lens;

    uint8_t rec_hdr[5]{};
    size_t rec_hdr_pos{0};
    size_t rec_body_rem{0};

    void feed_server_bytes(const uint8_t* data, size_t len) {
        size_t i = 0;
        while (i < len) {
            if (rec_body_rem > 0) {
                size_t take = std::min(rec_body_rem, len - i);
                rec_body_rem -= take;
                i += take;
                continue;
            }
            rec_hdr[rec_hdr_pos++] = data[i++];
            if (rec_hdr_pos == 5) {
                rec_hdr_pos = 0;
                uint8_t cur_rec_type = rec_hdr[0];
                size_t rlen = (size_t(rec_hdr[3]) << 8) | rec_hdr[4];
                rec_body_rem = rlen;
                if (cur_rec_type == kRecordChangeCipherSpec) {
                    saw_ccs = true;
                } else if (client_sent_finished &&
                           cur_rec_type == kRecordApplicationData &&
                           pending_outer_app_lens.size() < 8) {
                    size_t wire_len = 5 + rlen;
                    if (wire_len >= 22 && wire_len <= 16645) {
                        pending_outer_app_lens.push_back(wire_len);
                    }
                }
            }
        }
    }
};

BIO_METHOD* probe_bio_method() {
    static BIO_METHOD* method = []() {
        BIO_METHOD* m = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "RealityProbeBio");
        BIO_meth_set_read(m, [](BIO* bio, char* out, int outl) -> int {
            if (out == nullptr || outl <= 0) return 0;
            auto* st = static_cast<ProbeBioState*>(BIO_get_data(bio));
            BIO_clear_retry_flags(bio);
            for (;;) {
                auto now = std::chrono::steady_clock::now();
                if (now >= st->deadline) return -1;
                int rem_ms = static_cast<int>(
                    std::chrono::duration_cast<std::chrono::milliseconds>(st->deadline - now)
                        .count());
                pollfd pfd{st->fd, POLLIN, 0};
                int pr = ::poll(&pfd, 1, std::max(1, rem_ms));
                if (pr < 0) {
                    if (errno == EINTR) continue;
                    return -1;
                }
                if (pr == 0) return -1;
                ssize_t n = ::recv(st->fd, out, static_cast<size_t>(outl), 0);
                if (n < 0) {
                    if (errno == EINTR) continue;
                    return -1;
                }
                if (n == 0) return 0;
                st->feed_server_bytes(reinterpret_cast<const uint8_t*>(out),
                                      static_cast<size_t>(n));
                return static_cast<int>(n);
            }
        });
        BIO_meth_set_write(m, [](BIO* bio, const char* in, int inl) -> int {
            if (in == nullptr || inl <= 0) return 0;
            auto* st = static_cast<ProbeBioState*>(BIO_get_data(bio));
            BIO_clear_retry_flags(bio);
            auto now = std::chrono::steady_clock::now();
            if (now >= st->deadline) return -1;
            int rem_ms = static_cast<int>(
                std::chrono::duration_cast<std::chrono::milliseconds>(st->deadline - now)
                    .count());
            return fd_write_all_timeout(st->fd, reinterpret_cast<const uint8_t*>(in),
                                        static_cast<size_t>(inl), std::max(1, rem_ms))
                       ? inl
                       : -1;
        });
        BIO_meth_set_ctrl(m, [](BIO*, int cmd, long, void*) -> long {
            return cmd == BIO_CTRL_FLUSH ? 1 : 0;
        });
        BIO_meth_set_create(m, [](BIO* bio) -> int {
            BIO_set_init(bio, 1);
            return 1;
        });
        BIO_meth_set_destroy(m, [](BIO*) -> int { return 1; });
        return m;
    }();
    return method;
}

}  // namespace

TargetPostHsProfile probe_target_post_hs(int dest_fd, const std::string& server_name,
                                         int timeout_ms) {
    TargetPostHsProfile profile;
    if (dest_fd < 0 || timeout_ms <= 0) return profile;

    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == nullptr) return profile;
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
    // Enable client session caching so BoringSSL advertises psk_key_exchange_modes
    // (0x002d); RFC 8446 §4.2.9 forbids servers from sending NewSessionTicket without it.
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT);
    static const uint8_t kProbeAlpn[] = "\x02h2\x08http/1.1";
    (void)SSL_CTX_set_alpn_protos(ctx, kProbeAlpn, sizeof(kProbeAlpn) - 1);

    ProbeBioState state;
    state.fd = dest_fd;
    state.deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);

    SSL_CTX_set_msg_callback(
        ctx, [](int write_p, int /*version*/, int content_type, const void* buf,
                size_t len, SSL* ssl_obj, void* /*arg*/) {
            auto* st = static_cast<ProbeBioState*>(SSL_get_app_data(ssl_obj));
            if (st == nullptr || content_type != SSL3_RT_HANDSHAKE || len < 4) return;
            const auto* bytes = static_cast<const uint8_t*>(buf);
            if (write_p != 0) {
                if (bytes[0] == kHsFinished) {
                    st->client_sent_finished = true;
                }
                return;
            }
            if (bytes[0] == kHsNewSessionTicket && st->post_hs_lens.size() < 4) {
                const size_t min_wire = 22 + len;
                size_t wire_len = min_wire;
                if (!st->pending_outer_app_lens.empty()) {
                    const size_t outer = st->pending_outer_app_lens.front();
                    st->pending_outer_app_lens.erase(st->pending_outer_app_lens.begin());
                    if (outer >= min_wire && outer <= min_wire + 256) {
                        wire_len = outer;
                    }
                }
                if (wire_len >= 22 && wire_len <= 16645) {
                    st->post_hs_lens.push_back(wire_len);
                }
            }
        });

    SSL* ssl = SSL_new(ctx);
    if (ssl == nullptr) {
        SSL_CTX_free(ctx);
        return profile;
    }
    SSL_set_app_data(ssl, &state);

    BIO* bio = BIO_new(probe_bio_method());
    if (bio == nullptr) {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return profile;
    }
    BIO_set_data(bio, &state);
    SSL_set_bio(ssl, bio, bio);
    if (!server_name.empty()) {
        SSL_set_tlsext_host_name(ssl, server_name.c_str());
    }

    if (SSL_connect(ssl) == 1) {
        profile.probed = true;
        // BoringSSL and Go TLS 1.3 servers defer flushing post-handshake
        // NewSessionTicket records over TCP until the server's first write
        // (HTTP/2 server SETTINGS preface or HTTP/1.1 response).
        const uint8_t* alpn_ptr = nullptr;
        unsigned alpn_len = 0;
        SSL_get0_alpn_selected(ssl, &alpn_ptr, &alpn_len);
        if (alpn_len == 2 && alpn_ptr != nullptr &&
            alpn_ptr[0] == 'h' && alpn_ptr[1] == '2') {
            static const uint8_t kH2PrefaceAndSettings[] =
                "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
                "\x00\x00\x00\x04\x00\x00\x00\x00\x00";
            (void)SSL_write(ssl, kH2PrefaceAndSettings,
                            sizeof(kH2PrefaceAndSettings) - 1);
        } else {
            const std::string host = server_name.empty() ? "localhost" : server_name;
            const std::string req =
                "HEAD / HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n";
            (void)SSL_write(ssl, req.data(), static_cast<int>(req.size()));
        }
        auto post_deadline =
            std::chrono::steady_clock::now() + std::chrono::milliseconds(250);
        if (post_deadline < state.deadline) {
            state.deadline = post_deadline;
        }
        uint8_t dummy[256];
        (void)SSL_read(ssl, dummy, sizeof(dummy));
        profile.saw_ccs = state.saw_ccs;
        profile.post_hs_record_lens = std::move(state.post_hs_lens);
    }

    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return profile;
}

std::vector<uint8_t> build_reality_ed25519_cert(
    const std::array<uint8_t, 32>& ed25519_pub,
    const std::array<uint8_t, kAuthKeyLength>& auth_key) {
    // OID 1.3.101.112 (id-Ed25519): 06 03 2b 65 70
    static const uint8_t kEd25519Oid[] = {0x2b, 0x65, 0x70};
    static const char kNotBefore[] = "200101000000Z";
    static const char kNotAfter[] = "491231235959Z";

    auto sig = compute_cert_hmac(auth_key, ed25519_pub);

    bssl::ScopedCBB cbb;
    CBB cert, tbs, ver_tag, ver_int, serial, sig_alg, oid, issuer, validity,
        nb, na, subject, spki, spki_alg, spki_oid, spki_bits, outer_alg,
        outer_oid, outer_sig;
    if (!CBB_init(cbb.get(), 256) ||
        !CBB_add_asn1(cbb.get(), &cert, CBS_ASN1_SEQUENCE) ||
        !CBB_add_asn1(&cert, &tbs, CBS_ASN1_SEQUENCE) ||
        // version [0] EXPLICIT INTEGER 2 (v3)
        !CBB_add_asn1(&tbs, &ver_tag,
                      CBS_ASN1_CONTEXT_SPECIFIC | CBS_ASN1_CONSTRUCTED | 0) ||
        !CBB_add_asn1(&ver_tag, &ver_int, CBS_ASN1_INTEGER) ||
        !CBB_add_u8(&ver_int, 2) ||
        // serialNumber INTEGER 1
        !CBB_add_asn1(&tbs, &serial, CBS_ASN1_INTEGER) ||
        !CBB_add_u8(&serial, 1) ||
        // signature AlgorithmIdentifier (Ed25519, no NULL params per RFC 8410)
        !CBB_add_asn1(&tbs, &sig_alg, CBS_ASN1_SEQUENCE) ||
        !CBB_add_asn1(&sig_alg, &oid, CBS_ASN1_OBJECT) ||
        !CBB_add_bytes(&oid, kEd25519Oid, sizeof(kEd25519Oid)) ||
        // issuer Name (empty RDNSequence, matching xtls/reality x509.Certificate{})
        !CBB_add_asn1(&tbs, &issuer, CBS_ASN1_SEQUENCE) ||
        // validity
        !CBB_add_asn1(&tbs, &validity, CBS_ASN1_SEQUENCE) ||
        !CBB_add_asn1(&validity, &nb, CBS_ASN1_UTCTIME) ||
        !CBB_add_bytes(&nb, reinterpret_cast<const uint8_t*>(kNotBefore),
                       sizeof(kNotBefore) - 1) ||
        !CBB_add_asn1(&validity, &na, CBS_ASN1_UTCTIME) ||
        !CBB_add_bytes(&na, reinterpret_cast<const uint8_t*>(kNotAfter),
                       sizeof(kNotAfter) - 1) ||
        // subject Name (empty RDNSequence)
        !CBB_add_asn1(&tbs, &subject, CBS_ASN1_SEQUENCE) ||
        // subjectPublicKeyInfo
        !CBB_add_asn1(&tbs, &spki, CBS_ASN1_SEQUENCE) ||
        !CBB_add_asn1(&spki, &spki_alg, CBS_ASN1_SEQUENCE) ||
        !CBB_add_asn1(&spki_alg, &spki_oid, CBS_ASN1_OBJECT) ||
        !CBB_add_bytes(&spki_oid, kEd25519Oid, sizeof(kEd25519Oid)) ||
        !CBB_add_asn1(&spki, &spki_bits, CBS_ASN1_BITSTRING) ||
        !CBB_add_u8(&spki_bits, 0x00) ||
        !CBB_add_bytes(&spki_bits, ed25519_pub.data(), ed25519_pub.size()) ||
        // outer signatureAlgorithm
        !CBB_add_asn1(&cert, &outer_alg, CBS_ASN1_SEQUENCE) ||
        !CBB_add_asn1(&outer_alg, &outer_oid, CBS_ASN1_OBJECT) ||
        !CBB_add_bytes(&outer_oid, kEd25519Oid, sizeof(kEd25519Oid)) ||
        // outer signatureValue BIT STRING = 0x00 || HMAC-SHA512(auth_key, ed25519_pub)
        !CBB_add_asn1(&cert, &outer_sig, CBS_ASN1_BITSTRING) ||
        !CBB_add_u8(&outer_sig, 0x00) ||
        !CBB_add_bytes(&outer_sig, sig.data(), sig.size()) ||
        !CBB_flush(cbb.get())) {
        return {};
    }
    return std::vector<uint8_t>(CBB_data(cbb.get()),
                                CBB_data(cbb.get()) + CBB_len(cbb.get()));
}

std::optional<std::array<uint8_t, 32>> verify_reality_ed25519_cert(
    const uint8_t* der, size_t der_len,
    const std::array<uint8_t, kAuthKeyLength>& auth_key) {
    static const uint8_t kEd25519Alg[] = {0x06, 0x03, 0x2b, 0x65, 0x70};
    static const uint8_t kEd25519SpkiPrefix[] = {
        0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00};

    CBS root, cert, tbs, outer_alg, outer_sig;
    CBS_init(&root, der, der_len);
    if (!read_der_tlv(root, CBS_ASN1_SEQUENCE, cert) || CBS_len(&root) != 0) {
        return std::nullopt;
    }
    if (!read_der_tlv(cert, CBS_ASN1_SEQUENCE, tbs) ||
        !read_der_tlv(cert, CBS_ASN1_SEQUENCE, outer_alg) ||
        !read_der_tlv(cert, CBS_ASN1_BITSTRING, outer_sig) ||
        CBS_len(&cert) != 0) {
        return std::nullopt;
    }
    if (CBS_len(&outer_alg) != sizeof(kEd25519Alg) ||
        std::memcmp(CBS_data(&outer_alg), kEd25519Alg, sizeof(kEd25519Alg)) != 0) {
        return std::nullopt;
    }
    if (CBS_len(&outer_sig) != 65 || CBS_data(&outer_sig)[0] != 0x00) {
        return std::nullopt;
    }
    const uint8_t* cert_sig = CBS_data(&outer_sig) + 1;

    // Walk TBSCertificate: optional [0] version, serial, sigAlg, issuer, validity, subject, SPKI
    if (CBS_peek_asn1_tag(&tbs, CBS_ASN1_CONTEXT_SPECIFIC | CBS_ASN1_CONSTRUCTED | 0)) {
        CBS ver;
        if (!read_der_tlv(tbs, CBS_ASN1_CONTEXT_SPECIFIC | CBS_ASN1_CONSTRUCTED | 0, ver)) {
            return std::nullopt;
        }
    }
    CBS serial, tbs_alg, issuer, validity, subject, spki;
    if (!read_der_tlv(tbs, CBS_ASN1_INTEGER, serial) ||
        !read_der_tlv(tbs, CBS_ASN1_SEQUENCE, tbs_alg) ||
        !read_der_tlv(tbs, CBS_ASN1_SEQUENCE, issuer) ||
        !read_der_tlv(tbs, CBS_ASN1_SEQUENCE, validity) ||
        !read_der_tlv(tbs, CBS_ASN1_SEQUENCE, subject) ||
        !read_der_tlv(tbs, CBS_ASN1_SEQUENCE, spki)) {
        return std::nullopt;
    }
    if (CBS_len(&spki) != sizeof(kEd25519SpkiPrefix) + 32 ||
        std::memcmp(CBS_data(&spki), kEd25519SpkiPrefix, sizeof(kEd25519SpkiPrefix)) != 0) {
        return std::nullopt;
    }

    std::array<uint8_t, 32> ed_pub{};
    std::memcpy(ed_pub.data(), CBS_data(&spki) + sizeof(kEd25519SpkiPrefix), 32);

    auto expected_hmac = compute_cert_hmac(auth_key, ed_pub);
    if (CRYPTO_memcmp(cert_sig, expected_hmac.data(), 64) != 0) {
        return std::nullopt;
    }
    return ed_pub;
}

std::optional<std::vector<Record>> split_records(const uint8_t* data, size_t length,
                                                 size_t& offset) {
    std::vector<Record> out;
    while (offset + 5 <= length) {
        size_t record_length = (size_t(data[offset + 3]) << 8) | data[offset + 4];
        if (record_length > kMaxRecordBody) return std::nullopt;
        if (offset + 5 + record_length > length) break;
        Record record;
        record.type = data[offset];
        record.payload.assign(data + offset + 5, data + offset + 5 + record_length);
        offset += 5 + record_length;
        out.push_back(std::move(record));
    }
    return out;
}

// ============================================================ SessionEngine ==

struct SessionEngine::Impl {
    std::array<uint8_t, 32> private_key{};
    ClientHello hello;
    std::array<uint8_t, kAuthKeyLength> auth_key{};

    std::vector<std::string> preferred_alpn;
    bool require_alpn{false};
    std::string negotiated_alpn;
    TargetPostHsProfile target_post_hs;

    std::unique_ptr<tls13::RecordCipher> app_writer;
    std::unique_ptr<tls13::RecordCipher> app_reader;
    std::mutex write_mutex;
    AlignedRawBuf write_scratch_;

    AlignedRawBuf client_wire_;
    size_t wire_head_{0};
    size_t wire_tail_{0};
    bool peer_closed{false};
    bool close_notify_sent{false};
    size_t useless_records{0};
    bool steady_rcvtimeo_armed{false};
    bool steady_rcvtimeo_checked{false};
    std::atomic<uint64_t> io_seq{0};
    uint64_t seen_io_seq{0};
    std::atomic<int64_t> last_io_ms{steady_now_ms()};

    Impl() : client_wire_(kInitialWireBufCap) {}

    // Slices exactly ONE complete outer TLS record (5-byte header + body) in
    // place from `client_wire_` / `fd`, keeping any subsequent wire bytes
    // untouched at `[wire_head_ .. wire_tail_)`.
    RecvStatus next_raw_record_ex(int fd, int timeout_ms, RawRecordSpan& out,
                                  bool use_so_rcvtimeo = false) {
        if (wire_head_ >= wire_tail_) {
            wire_head_ = 0;
            wire_tail_ = 0;
        }
        const bool has_deadline = (timeout_ms >= 0 && !use_so_rcvtimeo);
        auto deadline = std::chrono::steady_clock::time_point{};
        bool deadline_inited = false;
        for (;;) {
            const size_t avail = wire_tail_ - wire_head_;
            if (avail >= 5) {
                uint8_t* hdr = client_wire_.data() + wire_head_;
                if (hdr[0] == 0x80 || hdr[1] != 0x03 || hdr[2] != 0x03) {
                    return RecvStatus::Malformed;
                }
                const size_t rlen = (size_t(hdr[3]) << 8) | hdr[4];
                if (rlen == 0 || rlen > kMaxRecordBody) return RecvStatus::Malformed;
                if (avail >= 5 + rlen) {
                    out.data = hdr;
                    out.length = 5 + rlen;
                    wire_head_ += 5 + rlen;
                    return RecvStatus::Ok;
                }
            }
            int slice_ms = timeout_ms;
            if (has_deadline) {
                auto now = std::chrono::steady_clock::now();
                if (!deadline_inited) {
                    deadline = now + std::chrono::milliseconds(timeout_ms);
                    deadline_inited = true;
                    slice_ms = std::max(1, timeout_ms);
                } else {
                    if (now >= deadline) return RecvStatus::Timeout;
                    slice_ms = std::max(
                        1, static_cast<int>(
                               std::chrono::duration_cast<std::chrono::milliseconds>(
                                   deadline - now)
                                   .count()));
                }
            }
            RecvStatus st = fd_recv_append_raw(fd, client_wire_, wire_head_, wire_tail_,
                                               slice_ms, use_so_rcvtimeo,
                                               /*allow_bulk_grow=*/app_reader != nullptr);
            if (st != RecvStatus::Ok) {
                return st;
            }
            io_seq.fetch_add(1, std::memory_order_relaxed);
        }
    }

    bool next_raw_record(int fd, int timeout_ms, RawRecordSpan& out) {
        return next_raw_record_ex(fd, timeout_ms, out) == RecvStatus::Ok;
    }

    // Encrypts `prefix || payload` into `write_scratch_` without copying
    // plaintext into any intermediate buffer, and returns total wire length.
    size_t seal_prefix_payload_locked(const uint8_t* prefix, size_t prefix_len,
                                      const uint8_t* payload, size_t length) {
        return seal_prefix_payload_batch(*app_writer, write_scratch_,
                                         prefix, prefix_len, payload, length);
    }
};

SessionEngine::SessionEngine(std::array<uint8_t, 32> private_key, ClientHello hello,
                             std::array<uint8_t, kAuthKeyLength> auth_key)
    : impl_(std::make_unique<Impl>()) {
    impl_->private_key = private_key;
    impl_->hello = std::move(hello);
    impl_->auth_key = auth_key;
}

SessionEngine::~SessionEngine() = default;

void SessionEngine::set_alpn(std::vector<std::string> preferred, bool require_if_offered) {
    impl_->preferred_alpn = std::move(preferred);
    impl_->require_alpn = require_if_offered;
}

void SessionEngine::seed_client_wire(const uint8_t* data, size_t length) {
    if (data != nullptr && length > 0) {
        impl_->client_wire_.ensure_capacity(impl_->wire_tail_ + length, impl_->wire_tail_);
        std::memcpy(impl_->client_wire_.data() + impl_->wire_tail_, data, length);
        impl_->wire_tail_ += length;
    }
}

void SessionEngine::set_target_post_hs(const TargetPostHsProfile& profile) {
    impl_->target_post_hs = profile;
}

const std::string& SessionEngine::negotiated_alpn() const {
    return impl_->negotiated_alpn;
}

std::vector<uint8_t> SessionEngine::drain_unread_wire() {
    std::vector<uint8_t> rest;
    if (impl_->wire_head_ < impl_->wire_tail_) {
        rest.assign(impl_->client_wire_.data() + impl_->wire_head_,
                    impl_->client_wire_.data() + impl_->wire_tail_);
    }
    impl_->client_wire_.release();
    impl_->wire_head_ = 0;
    impl_->wire_tail_ = 0;
    return rest;
}

tls13::RecordCipher* SessionEngine::app_reader() noexcept { return impl_->app_reader.get(); }
tls13::RecordCipher* SessionEngine::app_writer() noexcept { return impl_->app_writer.get(); }
AlignedRawBuf& SessionEngine::client_wire_buf() noexcept { return impl_->client_wire_; }
size_t& SessionEngine::client_wire_head() noexcept { return impl_->wire_head_; }
size_t& SessionEngine::client_wire_tail() noexcept { return impl_->wire_tail_; }
bool SessionEngine::peer_closed() const noexcept { return impl_->peer_closed; }
void SessionEngine::set_peer_closed(bool v) noexcept { impl_->peer_closed = v; }
size_t& SessionEngine::useless_records() noexcept { return impl_->useless_records; }
std::mutex& SessionEngine::write_mutex() noexcept { return impl_->write_mutex; }
AlignedRawBuf& SessionEngine::write_scratch() noexcept { return impl_->write_scratch_; }
void SessionEngine::touch_io_ms(int64_t ms) noexcept {
    impl_->last_io_ms.store(ms, std::memory_order_relaxed);
}
int64_t SessionEngine::last_io_ms() const noexcept {
    return impl_->last_io_ms.load(std::memory_order_relaxed);
}

bool SessionEngine::run(int client_fd, int dest_fd) {
    std::vector<uint8_t> captured;
    return run_ex(client_fd, dest_fd, captured) == HandshakeOutcome::Ok;
}

HandshakeOutcome SessionEngine::run_ex(int client_fd, int dest_fd,
                                       std::vector<uint8_t>& captured_dest) {
    captured_dest.clear();

    // 1. Read dest's first TLS 1.3 flight, capturing ServerHello, optional CCS,
    //    encrypted handshake record length(s) (1 coalesced >512B OR 4 separate),
    //    and optional trailing NewSessionTicket length.
    std::vector<uint8_t> server_hello;
    std::optional<ParsedServerHello> parsed_sh;
    bool saw_ccs = false;
    std::vector<size_t> enc_hs_lengths;
    size_t ticket_length = 0;

    size_t taken = 0;
    size_t pending_rec_len = 0;
    auto deadline = std::chrono::steady_clock::now() +
                    std::chrono::milliseconds(kHandshakeTimeoutMs);

    bool shape_ready = false;
    while (!shape_ready) {
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return HandshakeOutcome::Failed;
        int rem_ms = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());

        int poll_ms = std::max(1, rem_ms);
        // Immediate coalesced detection (>512B) runs below in the record loop.
        // Only treat a single record <=512B as a compact coalesced flight (e.g.
        // self-signed ECDSA BoringSSL test server ~450B) if it is >= 384B (well
        // above any standalone EncryptedExtensions record) and no 2nd record
        // arrives within a 50ms coalesce window.
        bool compact_coalesced_candidate =
            !server_hello.empty() && enc_hs_lengths.size() == 1 &&
            enc_hs_lengths[0] >= 384 && pending_rec_len == 0 &&
            captured_dest.size() == taken;
        if (compact_coalesced_candidate) {
            poll_ms = std::min(poll_ms, 50);
        }

        if (!fd_recv_append(dest_fd, captured_dest, 16 * 1024, poll_ms)) {
            if (compact_coalesced_candidate) {
                shape_ready = true;
                break;
            }
            return HandshakeOutcome::Failed;
        }
        if (captured_dest.size() - taken > 32 * 1024) {
            return server_hello.empty() ? HandshakeOutcome::ForwardDest
                                        : HandshakeOutcome::Failed;
        }

        for (;;) {
            const uint8_t* rest = captured_dest.data() + taken;
            size_t rest_len = captured_dest.size() - taken;

            if (!server_hello.empty() && enc_hs_lengths.size() == 4 && rest_len == 0) {
                shape_ready = true;
                break;
            }
            if (pending_rec_len == 0) {
                size_t min_hdr = (server_hello.empty() || (!saw_ccs && enc_hs_lengths.empty())) ? 6 : 5;
                if (rest_len < min_hdr) break;
                if (rest[1] != 0x03 || rest[2] != 0x03) {
                    return server_hello.empty() ? HandshakeOutcome::ForwardDest
                                                : HandshakeOutcome::Failed;
                }
                size_t rlen = 5 + ((size_t(rest[3]) << 8) | rest[4]);
                if (rlen > 16645) {
                    return server_hello.empty() ? HandshakeOutcome::ForwardDest
                                                : HandshakeOutcome::Failed;
                }
                if (server_hello.empty()) {
                    if (rest[0] != kRecordHandshake || rest[5] != kHsServerHello) {
                        return HandshakeOutcome::ForwardDest;
                    }
                } else if (!saw_ccs && enc_hs_lengths.empty() &&
                           rest[0] == kRecordChangeCipherSpec) {
                    if (rlen != 6 || rest[5] != 0x01) return HandshakeOutcome::Failed;
                } else if (rest[0] != kRecordApplicationData) {
                    return HandshakeOutcome::Failed;
                }
                pending_rec_len = rlen;
            }

            // In xtls/reality: if the first encrypted handshake record is > 512B,
            // the target coalesced EE+Cert+CertVerify+Finished into one record.
            if (!server_hello.empty() && enc_hs_lengths.empty() &&
                rest[0] == kRecordApplicationData && pending_rec_len > 512) {
                enc_hs_lengths.push_back(pending_rec_len);
                shape_ready = true;
                break;
            }
            // If 4 separate handshake records were already captured and a 5th
            // record header (NewSessionTicket) arrived in the same flight, record its length.
            if (!server_hello.empty() && enc_hs_lengths.size() == 4 && pending_rec_len > 0) {
                ticket_length = pending_rec_len;
                shape_ready = true;
                break;
            }

            if (rest_len < pending_rec_len) break;

            if (server_hello.empty()) {
                server_hello.assign(rest + 5, rest + pending_rec_len);
                parsed_sh = parse_server_hello(server_hello, impl_->hello.session_id);
                if (!parsed_sh.has_value()) {
                    return HandshakeOutcome::ForwardDest;
                }
            } else if (rest[0] == kRecordChangeCipherSpec) {
                saw_ccs = true;
            } else {
                enc_hs_lengths.push_back(pending_rec_len);
            }

            taken += pending_rec_len;
            pending_rec_len = 0;

            if (enc_hs_lengths.size() == 4 && captured_dest.size() == taken) {
                shape_ready = true;
                break;
            }
        }
    }

    if (!parsed_sh.has_value() || enc_hs_lengths.empty()) {
        return HandshakeOutcome::Failed;
    }

    // Check that our client actually offered the suite & key_share group dest picked.
    bool suite_offered = std::find(impl_->hello.cipher_suites.begin(),
                                   impl_->hello.cipher_suites.end(),
                                   static_cast<uint16_t>(parsed_sh->suite)) !=
                         impl_->hello.cipher_suites.end();
    if (!suite_offered) return HandshakeOutcome::Failed;

    // 2. Compute TLS 1.3 ECDH / ML-KEM-768+X25519 shared secret and rewrite
    //    ServerHello's key_share in place.
    std::vector<uint8_t> tls_shared;
    if (parsed_sh->group == 0x001d) {
        const auto& cshare = !impl_->hello.standalone_x25519_share.empty()
                                 ? impl_->hello.standalone_x25519_share
                                 : impl_->hello.x25519_share;
        if (cshare.size() != 32) return HandshakeOutcome::Failed;
        std::array<uint8_t, 32> eph_priv{}, eph_pub{}, peer_pub{};
        X25519_keypair(eph_pub.data(), eph_priv.data());
        std::memcpy(peer_pub.data(), cshare.data(), 32);
        auto xshared = x25519_shared(eph_priv, peer_pub);
        if (!xshared.has_value()) return HandshakeOutcome::Failed;
        tls_shared.assign(xshared->begin(), xshared->end());
        std::memcpy(server_hello.data() + parsed_sh->share_offset, eph_pub.data(), 32);
    } else if (parsed_sh->group == 0x11ec) {
        if (impl_->hello.mlkem768_share.size() != 1216) return HandshakeOutcome::Failed;
        CBS cbs;
        CBS_init(&cbs, impl_->hello.mlkem768_share.data(), MLKEM768_PUBLIC_KEY_BYTES);
        MLKEM768_public_key client_kem_pub;
        if (MLKEM768_parse_public_key(&client_kem_pub, &cbs) != 1) {
            return HandshakeOutcome::Failed;
        }
        uint8_t kem_ct[MLKEM768_CIPHERTEXT_BYTES];
        uint8_t kem_ss[MLKEM_SHARED_SECRET_BYTES];
        MLKEM768_encap(kem_ct, kem_ss, &client_kem_pub);

        std::array<uint8_t, 32> eph_priv{}, eph_pub{}, peer_pub{};
        X25519_keypair(eph_pub.data(), eph_priv.data());
        std::memcpy(peer_pub.data(), impl_->hello.mlkem768_share.data() + 1184, 32);
        auto xshared = x25519_shared(eph_priv, peer_pub);
        if (!xshared.has_value()) return HandshakeOutcome::Failed;

        tls_shared.reserve(64);
        tls_shared.insert(tls_shared.end(), kem_ss, kem_ss + sizeof(kem_ss));
        tls_shared.insert(tls_shared.end(), xshared->begin(), xshared->end());

        std::memcpy(server_hello.data() + parsed_sh->share_offset, kem_ct, sizeof(kem_ct));
        std::memcpy(server_hello.data() + parsed_sh->share_offset + sizeof(kem_ct),
                    eph_pub.data(), 32);
    } else {
        return HandshakeOutcome::Failed;
    }

    // 3. Negotiate ALPN for EncryptedExtensions.
    impl_->negotiated_alpn.clear();
    if (!impl_->preferred_alpn.empty() && !impl_->hello.alpn_protocols.empty()) {
        for (const auto& pref : impl_->preferred_alpn) {
            if (std::find(impl_->hello.alpn_protocols.begin(),
                          impl_->hello.alpn_protocols.end(),
                          pref) != impl_->hello.alpn_protocols.end()) {
                impl_->negotiated_alpn = pref;
                break;
            }
        }
        if (impl_->require_alpn && impl_->negotiated_alpn.empty()) {
            return HandshakeOutcome::Failed;
        }
    }

    // 4. Transcript & handshake key schedule.
    tls13::Hash hash = tls13::suite_hash(parsed_sh->suite);
    tls13::Transcript transcript(hash);
    transcript.update(impl_->hello.raw.data(), impl_->hello.raw.size());
    transcript.update(server_hello.data(), server_hello.size());
    auto th_at_sh = transcript.sum();

    auto ks_hs = tls13::KeySchedule::build(hash, tls_shared.data(), tls_shared.size(),
                                           th_at_sh, th_at_sh);

    // 5. Build EE, REALITY Ed25519 Certificate, CertificateVerify, and Finished.
    std::array<uint8_t, 32> ed_pub{};
    std::array<uint8_t, 64> ed_priv{};
    ED25519_keypair(ed_pub.data(), ed_priv.data());
    auto cert_der = build_reality_ed25519_cert(ed_pub, impl_->auth_key);
    if (cert_der.empty()) return HandshakeOutcome::Failed;

    auto msg_ee = build_encrypted_extensions(impl_->negotiated_alpn);
    auto msg_cert = build_certificate_msg(cert_der);
    transcript.update(msg_ee.data(), msg_ee.size());
    transcript.update(msg_cert.data(), msg_cert.size());

    auto cv_input = build_cert_verify_input(transcript.sum());
    uint8_t ed_sig[64];
    if (ED25519_sign(ed_sig, cv_input.data(), cv_input.size(), ed_priv.data()) != 1) {
        return HandshakeOutcome::Failed;
    }
    std::vector<uint8_t> cv_body;
    cv_body.reserve(68);
    cv_body.push_back(0x08);
    cv_body.push_back(0x07);
    cv_body.push_back(0x00);
    cv_body.push_back(0x40);
    cv_body.insert(cv_body.end(), ed_sig, ed_sig + 64);
    auto msg_cv = make_hs_msg(kHsCertificateVerify, cv_body.data(), cv_body.size());
    transcript.update(msg_cv.data(), msg_cv.size());

    auto srv_fin_verify =
        tls13::finished_verify(hash, ks_hs.server_handshake_traffic, transcript.sum());
    auto msg_fin = make_hs_msg(kHsFinished, srv_fin_verify.data(), srv_fin_verify.size());
    transcript.update(msg_fin.data(), msg_fin.size());

    auto th_at_sf = transcript.sum();
    auto ks_full = tls13::KeySchedule::build(hash, tls_shared.data(), tls_shared.size(),
                                             th_at_sh, th_at_sf);

    // 6. Seal and send the full server flight (ServerHello + CCS + encrypted
    //    handshake record(s) + optional empty NST stand-in).
    std::vector<uint8_t> flight;
    flight.reserve(2048);
    flight.push_back(kRecordHandshake);
    flight.push_back(0x03);
    flight.push_back(0x03);
    flight.push_back(static_cast<uint8_t>(server_hello.size() >> 8));
    flight.push_back(static_cast<uint8_t>(server_hello.size()));
    flight.insert(flight.end(), server_hello.begin(), server_hello.end());

    if (saw_ccs || impl_->target_post_hs.saw_ccs || !impl_->hello.session_id.empty()) {
        const uint8_t kCcs[] = {kRecordChangeCipherSpec, 0x03, 0x03, 0x00, 0x01, 0x01};
        flight.insert(flight.end(), kCcs, kCcs + sizeof(kCcs));
    }

    tls13::RecordCipher hs_writer(parsed_sh->suite, ks_full.server_handshake_traffic);
    auto append_sealed_hs = [&](const std::vector<uint8_t>& msg, size_t target_total) -> bool {
        size_t min_total = 5 + msg.size() + 1 + 16;
        size_t pad = 0;
        if (target_total > min_total && target_total <= 16645) {
            pad = target_total - min_total;
        }
        auto rec = hs_writer.seal_padded(kRecordHandshake, msg.data(), msg.size(), pad);
        if (!rec.has_value()) return false;
        flight.insert(flight.end(), rec->begin(), rec->end());
        return true;
    };

    if (enc_hs_lengths.size() == 1) {
        std::vector<uint8_t> combined;
        combined.reserve(msg_ee.size() + msg_cert.size() + msg_cv.size() + msg_fin.size());
        combined.insert(combined.end(), msg_ee.begin(), msg_ee.end());
        combined.insert(combined.end(), msg_cert.begin(), msg_cert.end());
        combined.insert(combined.end(), msg_cv.begin(), msg_cv.end());
        combined.insert(combined.end(), msg_fin.begin(), msg_fin.end());
        if (!append_sealed_hs(combined, enc_hs_lengths[0])) {
            return HandshakeOutcome::Failed;
        }
    } else {
        const std::vector<uint8_t>* msgs[4] = {&msg_ee, &msg_cert, &msg_cv, &msg_fin};
        for (size_t i = 0; i < 4; ++i) {
            size_t target_len = (i < enc_hs_lengths.size()) ? enc_hs_lengths[i] : 0;
            if (!append_sealed_hs(*msgs[i], target_len)) {
                return HandshakeOutcome::Failed;
            }
        }
    }

    impl_->app_writer = std::make_unique<tls13::RecordCipher>(
        parsed_sh->suite, ks_full.server_application_traffic);
    impl_->app_reader = std::make_unique<tls13::RecordCipher>(
        parsed_sh->suite, ks_full.client_application_traffic);

    if (ticket_length >= 22 && ticket_length <= 16645) {
        append_dummy_post_hs_record(*impl_->app_writer, ticket_length, flight);
    }

    if (!fd_write_all_timeout(client_fd, flight.data(), flight.size(),
                              kHandshakeTimeoutMs)) {
        return HandshakeOutcome::Failed;
    }

    // 7. Read client's Finished (encrypted with `client_handshake_traffic`),
    //    skipping up to 32 compatibility ChangeCipherSpec records.
    //    On decryption/verification/framing errors, emit a 24-byte encrypted
    //    TLS 1.3 Fatal Alert using `server_handshake_traffic` before closing
    //    (XTLS/Xray-core#6121, XTLS/REALITY#47).
    auto send_hs_fatal_alert = [&](uint8_t desc) {
        const uint8_t alert[2] = {0x02, desc};  // level=fatal(2), description
        auto rec = hs_writer.seal(kRecordAlert, alert, sizeof(alert));
        if (rec.has_value()) {
            (void)fd_write_all_timeout(client_fd, rec->data(), rec->size(), 2000);
        }
    };

    tls13::RecordCipher hs_reader(parsed_sh->suite, ks_full.client_handshake_traffic);
    auto expected_client_fin =
        tls13::finished_verify(hash, ks_full.client_handshake_traffic, th_at_sf);

    size_t ccs_seen = 0;
    std::vector<uint8_t> hs_pending;
    std::vector<uint8_t> plain_scratch;
    for (;;) {
        RawRecordSpan raw_rec;
        RecvStatus rst = impl_->next_raw_record_ex(client_fd, kHandshakeTimeoutMs, raw_rec);
        if (rst != RecvStatus::Ok) {
            if (rst == RecvStatus::Malformed) {
                send_hs_fatal_alert(10);  // unexpected_message
            }
            return HandshakeOutcome::Failed;
        }

        if (raw_rec.data[0] == kRecordChangeCipherSpec) {
            if (!hs_pending.empty() || raw_rec.length != 6 || raw_rec.data[5] != 0x01) {
                send_hs_fatal_alert(10);  // unexpected_message
                return HandshakeOutcome::Failed;
            }
            if (++ccs_seen > kMaxUselessRecords) {
                send_hs_fatal_alert(10);  // unexpected_message
                return HandshakeOutcome::Failed;
            }
            continue;
        }
        if (raw_rec.data[0] != kRecordApplicationData) {
            if (raw_rec.data[0] != kRecordAlert) {
                send_hs_fatal_alert(10);  // unexpected_message
            }
            return HandshakeOutcome::Failed;
        }
        uint8_t inner_type = 0;
        if (!hs_reader.open_into(raw_rec.data, raw_rec.length, inner_type, plain_scratch)) {
            send_hs_fatal_alert(20);  // bad_record_mac
            return HandshakeOutcome::Failed;
        }
        if (inner_type == kRecordChangeCipherSpec) {
            if (!hs_pending.empty() || plain_scratch.size() != 1 || plain_scratch[0] != 0x01) {
                send_hs_fatal_alert(10);  // unexpected_message
                return HandshakeOutcome::Failed;
            }
            if (++ccs_seen > kMaxUselessRecords) {
                send_hs_fatal_alert(10);  // unexpected_message
                return HandshakeOutcome::Failed;
            }
            continue;
        }
        if (inner_type == kRecordAlert) {
            return HandshakeOutcome::Failed;
        }
        if (inner_type != kRecordHandshake || plain_scratch.empty()) {
            send_hs_fatal_alert(10);  // unexpected_message
            return HandshakeOutcome::Failed;
        }
        hs_pending.insert(hs_pending.end(), plain_scratch.begin(), plain_scratch.end());
        if (hs_pending.size() > 65540 || hs_pending[0] != kHsFinished) {
            send_hs_fatal_alert(10);  // unexpected_message
            return HandshakeOutcome::Failed;
        }
        if (hs_pending.size() >= 4) {
            size_t fin_len =
                (size_t(hs_pending[1]) << 16) | (size_t(hs_pending[2]) << 8) | hs_pending[3];
            if (fin_len != expected_client_fin.size() || hs_pending.size() > 4 + fin_len) {
                send_hs_fatal_alert(50);  // decode_error
                return HandshakeOutcome::Failed;
            }
            if (hs_pending.size() == 4 + fin_len) {
                if (CRYPTO_memcmp(hs_pending.data() + 4, expected_client_fin.data(),
                                  fin_len) != 0) {
                    send_hs_fatal_alert(51);  // decrypt_error
                    return HandshakeOutcome::Failed;
                }
                if (impl_->wire_head_ >= impl_->wire_tail_) {
                    impl_->wire_head_ = 0;
                    impl_->wire_tail_ = 0;
                }
                break;
            }
        }
    }

    // RFC 8446 §4.6.1 & §4.2.9: emit post-handshake NewSessionTicket stand-in
    // record(s) only after verifying ClientFinished and only when the client
    // advertised psk_dhe_ke (0x01) in psk_key_exchange_modes (0x002d).
    if (ticket_length == 0 && impl_->hello.offers_psk_dhe_ke &&
        !impl_->target_post_hs.post_hs_record_lens.empty()) {
        std::vector<uint8_t> post_hs_flight;
        size_t count = 0;
        for (size_t post_len : impl_->target_post_hs.post_hs_record_lens) {
            if (++count > 4) break;
            append_dummy_post_hs_record(*impl_->app_writer, post_len, post_hs_flight);
        }
        if (!post_hs_flight.empty() &&
            !fd_write_all_timeout(client_fd, post_hs_flight.data(),
                                  post_hs_flight.size(), kHandshakeTimeoutMs)) {
            return HandshakeOutcome::Failed;
        }
    }

    // Release ~3.5 KiB of ClientHello / ML-KEM768 key-share / probe heap vectors
    // that are never accessed again after handshake completion.
    impl_->hello = ClientHello{};
    impl_->preferred_alpn.clear();
    impl_->preferred_alpn.shrink_to_fit();
    impl_->target_post_hs.post_hs_record_lens.clear();
    impl_->target_post_hs.post_hs_record_lens.shrink_to_fit();

    return HandshakeOutcome::Ok;
}

void SessionEngine::release_direct_buffers() noexcept {
    {
        std::lock_guard<std::mutex> lock(impl_->write_mutex);
        impl_->write_scratch_.release();
        impl_->app_writer.reset();
    }
    if (impl_->wire_head_ >= impl_->wire_tail_) {
        impl_->client_wire_.release();
        impl_->wire_head_ = 0;
        impl_->wire_tail_ = 0;
    }
    impl_->app_reader.reset();
}

int SessionEngine::read_client_span_timeout(int client_fd, const uint8_t*& out_ptr,
                                            size_t& out_len, int timeout_ms) {
    out_ptr = nullptr;
    out_len = 0;
    if (!impl_->app_reader || impl_->peer_closed) return 0;
    const bool has_deadline = (timeout_ms >= 0);
    auto deadline = std::chrono::steady_clock::time_point{};
    bool deadline_inited = false;
    for (;;) {
        int rem_ms = -1;
        if (has_deadline) {
            if (!deadline_inited) {
                deadline_inited = true;
                rem_ms = timeout_ms;
                // Only pay steady_clock::now() if we actually have to wait on socket.
                if (impl_->wire_tail_ - impl_->wire_head_ < 5) {
                    deadline = std::chrono::steady_clock::now() +
                               std::chrono::milliseconds(timeout_ms);
                }
            } else {
                auto now = std::chrono::steady_clock::now();
                if (deadline == std::chrono::steady_clock::time_point{}) {
                    deadline = now + std::chrono::milliseconds(timeout_ms);
                }
                if (now >= deadline) return -1;
                rem_ms = std::max(
                    1, static_cast<int>(
                           std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now)
                               .count()));
            }
        }
        RawRecordSpan raw_rec;
        RecvStatus rst = impl_->next_raw_record_ex(client_fd, rem_ms, raw_rec);
        if (rst == RecvStatus::Timeout) return -1;
        if (rst != RecvStatus::Ok) return 0;
        if (raw_rec.data[0] != kRecordApplicationData) return 0;

        uint8_t content_type = 0;
        size_t plain_len = 0;
        if (!impl_->app_reader->open_inplace(raw_rec.data, raw_rec.length,
                                             content_type, plain_len)) {
            return 0;
        }
        const uint8_t* plain = raw_rec.data + 5;

        if (content_type == kRecordApplicationData) [[likely]] {
            if (plain_len == 0) {
                if (++impl_->useless_records > kMaxUselessRecords) {
                    return 0;
                }
                continue;
            }
            impl_->useless_records = 0;
            out_ptr = plain;
            out_len = plain_len;
            return 1;
        }
        if (content_type == kRecordAlert) {
            impl_->peer_closed = true;
            return 0;
        }
        if (content_type == kRecordHandshake && plain_len > 0 &&
            plain[0] == kHsNewSessionTicket) {
            continue;
        }
        return 0;
    }
}

bool SessionEngine::read_client_span(int client_fd, const uint8_t*& out_ptr,
                                     size_t& out_len) {
    if (!impl_->app_reader || impl_->peer_closed) return false;
    if (!impl_->steady_rcvtimeo_checked) {
        impl_->steady_rcvtimeo_checked = true;
        int fl = ::fcntl(client_fd, F_GETFL, 0);
        if (fl >= 0 && (fl & O_NONBLOCK) == 0) {
            struct timeval tv{};
            tv.tv_sec = kSteadyPollSliceMs / 1000;
            tv.tv_usec = (kSteadyPollSliceMs % 1000) * 1000;
            if (::setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0) {
                impl_->steady_rcvtimeo_armed = true;
            }
        }
    }
    if (!impl_->steady_rcvtimeo_armed) {
        for (;;) {
            int rc = read_client_span_timeout(client_fd, out_ptr, out_len, kSteadyPollSliceMs);
            if (rc == 1) return true;
            if (rc == 0) return false;
            const int64_t now = steady_now_ms();
            const uint64_t cur_seq = impl_->io_seq.load(std::memory_order_relaxed);
            if (cur_seq != impl_->seen_io_seq) {
                impl_->seen_io_seq = cur_seq;
                impl_->last_io_ms.store(now, std::memory_order_relaxed);
                continue;
            }
            if (now - impl_->last_io_ms.load(std::memory_order_relaxed) >=
                kSteadyIdleTimeoutMs) {
                return false;
            }
        }
    }

    // SO_RCVTIMEO lets blocking reads recheck bidirectional idle time.
    for (;;) {
        RawRecordSpan raw_rec;
        RecvStatus rst = impl_->next_raw_record_ex(client_fd, kSteadyPollSliceMs, raw_rec,
                                                   /*use_so_rcvtimeo=*/true);
        if (rst == RecvStatus::Timeout) {
            const int64_t now = steady_now_ms();
            const uint64_t cur_seq = impl_->io_seq.load(std::memory_order_relaxed);
            if (cur_seq != impl_->seen_io_seq) {
                impl_->seen_io_seq = cur_seq;
                impl_->last_io_ms.store(now, std::memory_order_relaxed);
                continue;
            }
            if (now - impl_->last_io_ms.load(std::memory_order_relaxed) >=
                kSteadyIdleTimeoutMs) {
                return false;
            }
            continue;
        }
        if (rst != RecvStatus::Ok || raw_rec.data[0] != kRecordApplicationData) return false;

        uint8_t content_type = 0;
        size_t plain_len = 0;
        if (!impl_->app_reader->open_inplace(raw_rec.data, raw_rec.length,
                                             content_type, plain_len)) {
            return false;
        }
        const uint8_t* plain = raw_rec.data + 5;
        if (content_type == kRecordApplicationData) [[likely]] {
            if (plain_len == 0) {
                if (++impl_->useless_records > kMaxUselessRecords) return false;
                continue;
            }
            impl_->useless_records = 0;
            out_ptr = plain;
            out_len = plain_len;
            return true;
        }
        if (content_type == kRecordAlert) {
            impl_->peer_closed = true;
            return false;
        }
        if (content_type == kRecordHandshake && plain_len > 0 &&
            plain[0] == kHsNewSessionTicket) {
            continue;
        }
        return false;
    }
}

bool SessionEngine::read_client_batch(int client_fd, uint8_t* dst, size_t cap,
                                      size_t& out_got) {
    out_got = 0;
    if (dst == nullptr || cap == 0) return false;
    if (cap < 16384) {
        const uint8_t* ptr = nullptr;
        size_t len = 0;
        if (!read_client_span(client_fd, ptr, len)) return false;
        if (len > cap) return false;
        std::memcpy(dst, ptr, len);
        out_got = len;
        return true;
    }
    if (!impl_->app_reader || impl_->peer_closed) return false;

    if (!impl_->steady_rcvtimeo_checked) {
        impl_->steady_rcvtimeo_checked = true;
        int fl = ::fcntl(client_fd, F_GETFL, 0);
        if (fl >= 0 && (fl & O_NONBLOCK) == 0) {
            struct timeval tv{};
            tv.tv_sec = kSteadyPollSliceMs / 1000;
            tv.tv_usec = (kSteadyPollSliceMs % 1000) * 1000;
            if (::setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0) {
                impl_->steady_rcvtimeo_armed = true;
            }
        }
    }

    constexpr size_t kMaxBatch = 16;
    for (;;) {
        if (impl_->wire_head_ >= impl_->wire_tail_) {
            impl_->wire_head_ = 0;
            impl_->wire_tail_ = 0;
        }
        size_t avail = impl_->wire_tail_ - impl_->wire_head_;
        bool have_complete = false;
        if (avail >= 5) {
            const uint8_t* h = impl_->client_wire_.data() + impl_->wire_head_;
            if (h[0] == 0x80 || h[1] != 0x03 || h[2] != 0x03) return false;
            const size_t rlen = (size_t(h[3]) << 8) | h[4];
            if (rlen == 0 || rlen > kMaxRecordBody) return false;
            have_complete = (avail >= 5 + rlen);
        }

        if (!have_complete) {
            RecvStatus st = fd_recv_append_raw(
                client_fd, impl_->client_wire_, impl_->wire_head_, impl_->wire_tail_,
                kSteadyPollSliceMs, impl_->steady_rcvtimeo_armed,
                /*allow_bulk_grow=*/true);
            if (st == RecvStatus::Timeout) {
                const int64_t now = steady_now_ms();
                const uint64_t cur_seq = impl_->io_seq.load(std::memory_order_relaxed);
                if (cur_seq != impl_->seen_io_seq) {
                    impl_->seen_io_seq = cur_seq;
                    impl_->last_io_ms.store(now, std::memory_order_relaxed);
                    continue;
                }
                if (now - impl_->last_io_ms.load(std::memory_order_relaxed) >=
                    kSteadyIdleTimeoutMs) {
                    return false;
                }
                continue;
            }
            if (st != RecvStatus::Ok) return false;
            impl_->io_seq.fetch_add(1, std::memory_order_relaxed);
            continue;
        }

        if (cap >= 65536 && avail < 65536) {
            if (impl_->wire_head_ > 0 &&
                impl_->client_wire_.capacity() - impl_->wire_tail_ < 65536) {
                std::memmove(impl_->client_wire_.data(),
                             impl_->client_wire_.data() + impl_->wire_head_, avail);
                impl_->wire_head_ = 0;
                impl_->wire_tail_ = avail;
            }
            if (impl_->client_wire_.capacity() > impl_->wire_tail_) {
                ssize_t nb = ::recv(
                    client_fd, impl_->client_wire_.data() + impl_->wire_tail_,
                    impl_->client_wire_.capacity() - impl_->wire_tail_,
                    MSG_DONTWAIT);
                if (nb > 0) {
                    impl_->wire_tail_ += static_cast<size_t>(nb);
                    impl_->io_seq.fetch_add(1, std::memory_order_relaxed);
                    if (static_cast<size_t>(nb) >= 24 * 1024 &&
                        impl_->client_wire_.capacity() < kBulkWireBufCap) {
                        impl_->client_wire_.ensure_capacity(kBulkWireBufCap,
                                                            impl_->wire_tail_);
                    }
                    avail = impl_->wire_tail_ - impl_->wire_head_;
                }
            }
        }

        uint8_t* rec_ptrs[kMaxBatch];
        size_t rec_lens[kMaxBatch];
        size_t count = 0;
        size_t scan = impl_->wire_head_;
        size_t max_plain_sum = 0;
        while (count < kMaxBatch && impl_->wire_tail_ - scan >= 5) {
            uint8_t* h = impl_->client_wire_.data() + scan;
            if (h[0] != kRecordApplicationData || h[1] != 0x03 || h[2] != 0x03) {
                if (count == 0) return false;
                break;
            }
            const size_t rlen = (size_t(h[3]) << 8) | h[4];
            if (rlen < 17 || rlen > kMaxRecordBody) {
                if (count == 0) return false;
                break;
            }
            if (impl_->wire_tail_ - scan < 5 + rlen) break;
            const size_t max_plain = rlen - 17;
            if (count > 0 && max_plain_sum + max_plain > cap) break;
            if (count == 0 && max_plain > cap) break;
            rec_ptrs[count] = h;
            rec_lens[count] = 5 + rlen;
            max_plain_sum += max_plain;
            scan += 5 + rlen;
            ++count;
        }

        if (count == 0) {
            const uint8_t* ptr = nullptr;
            size_t len = 0;
            if (!read_client_span(client_fd, ptr, len)) return false;
            if (len > cap) return false;
            std::memcpy(dst, ptr, len);
            out_got = len;
            return true;
        }

        impl_->wire_head_ = scan;
        if (impl_->wire_head_ >= impl_->wire_tail_) {
            impl_->wire_head_ = 0;
            impl_->wire_tail_ = 0;
        }

        const uint64_t base_seq = impl_->app_reader->claim_read_sequences(count);
        bool ok_arr[kMaxBatch]{};
        uint8_t ct_arr[kMaxBatch]{};
        size_t plen_arr[kMaxBatch]{};
        ParallelCryptoPool::instance().try_parallel_for(
            count, kParallelSealMinRecords,
            [&](size_t b, size_t e) noexcept {
                for (size_t i = b; i < e; ++i) {
                    ok_arr[i] = impl_->app_reader->open_inplace_at_seq(
                        base_seq + i, rec_ptrs[i], rec_lens[i], ct_arr[i],
                        plen_arr[i]);
                }
            });

        for (size_t i = 0; i < count; ++i) {
            if (!ok_arr[i]) return false;
            if (ct_arr[i] == kRecordApplicationData) [[likely]] {
                if (plen_arr[i] == 0) {
                    if (++impl_->useless_records > kMaxUselessRecords) return false;
                    continue;
                }
                impl_->useless_records = 0;
                std::memcpy(dst + out_got, rec_ptrs[i] + 5, plen_arr[i]);
                out_got += plen_arr[i];
                continue;
            }
            if (ct_arr[i] == kRecordHandshake && plen_arr[i] > 0 &&
                rec_ptrs[i][5] == kHsNewSessionTicket) {
                continue;
            }
            if (ct_arr[i] == kRecordAlert) {
                impl_->peer_closed = true;
                return out_got > 0;
            }
            return false;
        }
        if (out_got > 0) return true;
    }
}

int SessionEngine::read_client_into_timeout(int client_fd, std::vector<uint8_t>& out,
                                            int timeout_ms) {
    out.clear();
    const uint8_t* ptr = nullptr;
    size_t len = 0;
    int rc = read_client_span_timeout(client_fd, ptr, len, timeout_ms);
    if (rc == 1) {
        out.assign(ptr, ptr + len);
    }
    return rc;
}

bool SessionEngine::read_client_into(int client_fd, std::vector<uint8_t>& out) {
    out.clear();
    const uint8_t* ptr = nullptr;
    size_t len = 0;
    if (!read_client_span(client_fd, ptr, len)) return false;
    out.assign(ptr, ptr + len);
    return true;
}

std::optional<std::vector<uint8_t>> SessionEngine::read_client(int client_fd) {
    std::vector<uint8_t> out;
    if (!read_client_into(client_fd, out)) return std::nullopt;
    return out;
}

bool SessionEngine::write_client_prefix(int client_fd, const uint8_t* prefix,
                                        size_t prefix_len, const uint8_t* payload,
                                        size_t length) {
    if (!impl_->app_writer) return false;
    std::lock_guard<std::mutex> lock(impl_->write_mutex);
    const size_t wire_len =
        impl_->seal_prefix_payload_locked(prefix, prefix_len, payload, length);
    if (wire_len == 0) return false;
    const bool ok =
        fd_write_all_timeout(client_fd, impl_->write_scratch_.data(), wire_len, 60'000);
    if (ok) impl_->io_seq.fetch_add(1, std::memory_order_relaxed);
    if (impl_->write_scratch_.capacity() > 262144) {
        impl_->write_scratch_.shrink_to(65664);
    }
    return ok;
}

bool SessionEngine::write_client(int client_fd, const uint8_t* payload, size_t length) {
    return write_client_prefix(client_fd, nullptr, 0, payload, length);
}

bool SessionEngine::write_client_h2_data(int client_fd, uint32_t stream_id,
                                         uint8_t final_flags,
                                         const uint8_t* payload, size_t length,
                                         size_t max_frame_payload) {
    if (!impl_->app_writer) return false;
    const size_t chunk_cap = std::min<size_t>(
        std::max<size_t>(1, max_frame_payload), 16384 - 9);
    std::lock_guard<std::mutex> lock(impl_->write_mutex);

    const size_t written =
        seal_h2_data_batch(*impl_->app_writer, impl_->write_scratch_,
                           stream_id, final_flags, payload, length, chunk_cap);
    if (written == 0) return false;
    const bool ok = fd_write_all_timeout(
        client_fd, impl_->write_scratch_.data(), written, 60'000);
    if (ok) impl_->io_seq.fetch_add(1, std::memory_order_relaxed);
    if (impl_->write_scratch_.capacity() > 262144) {
        impl_->write_scratch_.shrink_to(65664);
    }
    return ok;
}

bool SessionEngine::send_close_notify(int client_fd, int timeout_ms) {
    if (client_fd < 0 || !impl_->app_writer) return false;
    std::lock_guard<std::mutex> lock(impl_->write_mutex);
    if (!impl_->app_writer || impl_->close_notify_sent) return true;
    impl_->close_notify_sent = true;
    const uint8_t alert[2] = {0x01, 0x00};  // warning(1), close_notify(0)
    uint8_t rec[24];
    std::memcpy(rec + 5, alert, 2);
    const size_t w = impl_->app_writer->seal_inplace(rec, kRecordAlert, 2, 0);
    if (w == 0) return false;
    return fd_write_all_timeout(client_fd, rec, w, std::max(1, timeout_ms));
}

// ====================================================== ClientSessionEngine ==

struct ClientSessionEngine::Impl {
    ClientHelloOffer offer;
    std::string negotiated_alpn;

    std::unique_ptr<tls13::RecordCipher> app_writer;
    std::unique_ptr<tls13::RecordCipher> app_reader;
    std::mutex write_mutex;
    AlignedRawBuf write_scratch_;

    AlignedRawBuf server_wire_;
    size_t wire_head_{0};
    size_t wire_tail_{0};
    bool peer_closed{false};
    bool close_notify_sent{false};
    size_t useless_records{0};

    Impl() : server_wire_(kInitialWireBufCap) {}

    bool next_raw_record(int fd, int timeout_ms, RawRecordSpan& out) {
        if (wire_head_ >= wire_tail_) {
            wire_head_ = 0;
            wire_tail_ = 0;
        }
        for (;;) {
            const size_t avail = wire_tail_ - wire_head_;
            if (avail >= 5) {
                uint8_t* hdr = server_wire_.data() + wire_head_;
                if (hdr[0] == 0x80 || hdr[1] != 0x03 || (hdr[2] < 0x01 || hdr[2] > 0x03)) {
                    return false;
                }
                const size_t rlen = (size_t(hdr[3]) << 8) | hdr[4];
                if (rlen == 0 || rlen > kMaxRecordBody) return false;
                if (avail >= 5 + rlen) {
                    out.data = hdr;
                    out.length = 5 + rlen;
                    wire_head_ += 5 + rlen;
                    return true;
                }
            }
            if (fd_recv_append_raw(fd, server_wire_, wire_head_, wire_tail_,
                                   timeout_ms, /*use_so_rcvtimeo=*/false,
                                   /*allow_bulk_grow=*/app_reader != nullptr) !=
                RecvStatus::Ok) {
                return false;
            }
        }
    }

    size_t seal_prefix_payload_locked(const uint8_t* prefix, size_t prefix_len,
                                      const uint8_t* payload, size_t length) {
        return seal_prefix_payload_batch(*app_writer, write_scratch_,
                                         prefix, prefix_len, payload, length);
    }
};

ClientSessionEngine::ClientSessionEngine(ClientHelloOffer offer)
    : impl_(std::make_unique<Impl>()) {
    impl_->offer = std::move(offer);
}

ClientSessionEngine::~ClientSessionEngine() = default;

const std::string& ClientSessionEngine::negotiated_alpn() const {
    return impl_->negotiated_alpn;
}

std::vector<uint8_t> ClientSessionEngine::drain_unread_wire() {
    std::vector<uint8_t> rest;
    if (impl_->wire_head_ < impl_->wire_tail_) {
        rest.assign(impl_->server_wire_.data() + impl_->wire_head_,
                    impl_->server_wire_.data() + impl_->wire_tail_);
    }
    impl_->server_wire_.release();
    impl_->wire_head_ = 0;
    impl_->wire_tail_ = 0;
    return rest;
}

bool ClientSessionEngine::handshake(int fd) {
    if (impl_->offer.handshake.size() < 71) return false;
    if (!fd_write_all_timeout(fd, impl_->offer.record.data(), impl_->offer.record.size(),
                              kHandshakeTimeoutMs)) {
        return false;
    }

    // 1. Read ServerHello (may span one or more plaintext Handshake records).
    std::vector<uint8_t> sh_buf;
    for (;;) {
        RawRecordSpan rec;
        if (!impl_->next_raw_record(fd, kHandshakeTimeoutMs, rec) ||
            rec.data[0] != kRecordHandshake) {
            return false;
        }
        sh_buf.insert(sh_buf.end(), rec.data + 5, rec.data + rec.length);
        if (sh_buf.size() > 65535) return false;
        if (sh_buf[0] != kHsServerHello) return false;
        if (sh_buf.size() >= 4) {
            size_t body_len =
                (size_t(sh_buf[1]) << 16) | (size_t(sh_buf[2]) << 8) | sh_buf[3];
            if (sh_buf.size() > 4 + body_len) return false;
            if (sh_buf.size() == 4 + body_len) break;
        }
    }

    std::vector<uint8_t> sent_sid(impl_->offer.handshake.begin() + 39,
                                  impl_->offer.handshake.begin() + 71);
    auto parsed_sh = parse_server_hello(sh_buf, sent_sid);
    if (!parsed_sh.has_value()) return false;

    // 2. Compute TLS 1.3 shared secret (X25519 or X25519MLKEM768).
    std::vector<uint8_t> tls_shared;
    if (parsed_sh->group == 0x001d && parsed_sh->share_length == 32) {
        std::array<uint8_t, 32> srv_pub{};
        std::memcpy(srv_pub.data(), sh_buf.data() + parsed_sh->share_offset, 32);
        auto xss = x25519_shared(impl_->offer.x25519_private, srv_pub);
        if (!xss.has_value()) return false;
        tls_shared.assign(xss->begin(), xss->end());
    } else if (parsed_sh->group == 0x11ec && parsed_sh->share_length == 1120) {
        MLKEM768_private_key kem_priv;
        if (MLKEM768_private_key_from_seed(&kem_priv, impl_->offer.mlkem768_seed.data(),
                                           impl_->offer.mlkem768_seed.size()) != 1) {
            return false;
        }
        uint8_t kem_ss[MLKEM_SHARED_SECRET_BYTES];
        if (MLKEM768_decap(kem_ss, sh_buf.data() + parsed_sh->share_offset,
                           MLKEM768_CIPHERTEXT_BYTES, &kem_priv) != 1) {
            return false;
        }
        std::array<uint8_t, 32> srv_pub{};
        std::memcpy(srv_pub.data(),
                    sh_buf.data() + parsed_sh->share_offset + MLKEM768_CIPHERTEXT_BYTES,
                    32);
        auto xss = x25519_shared(impl_->offer.mlkem768_x25519_private, srv_pub);
        if (!xss.has_value()) return false;
        tls_shared.reserve(64);
        tls_shared.insert(tls_shared.end(), kem_ss, kem_ss + sizeof(kem_ss));
        tls_shared.insert(tls_shared.end(), xss->begin(), xss->end());
    } else {
        return false;
    }

    tls13::Hash hash = tls13::suite_hash(parsed_sh->suite);
    tls13::Transcript transcript(hash);
    transcript.update(impl_->offer.handshake.data(), impl_->offer.handshake.size());
    transcript.update(sh_buf.data(), sh_buf.size());
    auto th_at_sh = transcript.sum();

    auto ks_hs = tls13::KeySchedule::build(hash, tls_shared.data(), tls_shared.size(),
                                           th_at_sh, th_at_sh);
    tls13::RecordCipher hs_reader(parsed_sh->suite, ks_hs.server_handshake_traffic);

    // 3. Read server encrypted handshake messages: EE, Certificate,
    //    CertificateVerify, Finished.
    std::vector<uint8_t> hs_stream;
    std::vector<uint8_t> plain_scratch;
    size_t ccs_seen = 0;
    auto pull_hs_msg = [&](uint8_t expected_type) -> std::optional<std::vector<uint8_t>> {
        for (;;) {
            if (!hs_stream.empty() && hs_stream[0] != expected_type) {
                return std::nullopt;
            }
            if (hs_stream.size() >= 4) {
                size_t mlen = (size_t(hs_stream[1]) << 16) |
                              (size_t(hs_stream[2]) << 8) | hs_stream[3];
                if (mlen > 262144) return std::nullopt;
                if (hs_stream.size() >= 4 + mlen) {
                    std::vector<uint8_t> msg(hs_stream.begin(),
                                             hs_stream.begin() + static_cast<ptrdiff_t>(4 + mlen));
                    hs_stream.erase(hs_stream.begin(),
                                    hs_stream.begin() + static_cast<ptrdiff_t>(4 + mlen));
                    return msg;
                }
            }
            RawRecordSpan rec;
            if (!impl_->next_raw_record(fd, kHandshakeTimeoutMs, rec)) {
                return std::nullopt;
            }
            if (rec.data[0] == kRecordChangeCipherSpec) {
                if (!hs_stream.empty() || rec.length != 6 || rec.data[5] != 0x01) {
                    return std::nullopt;
                }
                if (++ccs_seen > kMaxUselessRecords) return std::nullopt;
                continue;
            }
            if (rec.data[0] != kRecordApplicationData) return std::nullopt;
            uint8_t ctype = 0;
            if (!hs_reader.open_into(rec.data, rec.length, ctype, plain_scratch)) {
                return std::nullopt;
            }
            if (ctype == kRecordChangeCipherSpec) {
                if (++ccs_seen > kMaxUselessRecords) return std::nullopt;
                continue;
            }
            if (ctype != kRecordHandshake || plain_scratch.empty()) return std::nullopt;
            hs_stream.insert(hs_stream.end(), plain_scratch.begin(), plain_scratch.end());
        }
    };

    // 3a. EncryptedExtensions (parse optional ALPN).
    auto msg_ee = pull_hs_msg(kHsEncryptedExtensions);
    if (!msg_ee.has_value() || msg_ee->size() < 6) return false;
    {
        size_t ext_total = (size_t((*msg_ee)[4]) << 8) | (*msg_ee)[5];
        if (6 + ext_total != msg_ee->size()) return false;
        size_t pos = 6;
        while (pos < msg_ee->size()) {
            if (pos + 4 > msg_ee->size()) return false;
            uint16_t etype =
                static_cast<uint16_t>((uint16_t((*msg_ee)[pos]) << 8) | (*msg_ee)[pos + 1]);
            uint16_t elen =
                static_cast<uint16_t>((uint16_t((*msg_ee)[pos + 2]) << 8) | (*msg_ee)[pos + 3]);
            pos += 4;
            if (pos + elen > msg_ee->size()) return false;
            if (etype == 0x0010) {
                if (elen < 4) return false;
                size_t list_len = (size_t((*msg_ee)[pos]) << 8) | (*msg_ee)[pos + 1];
                uint8_t plen = (*msg_ee)[pos + 2];
                if (list_len + 2 != elen || size_t(1) + plen != list_len) return false;
                std::string sel(reinterpret_cast<const char*>(msg_ee->data() + pos + 3), plen);
                if (std::find(impl_->offer.alpn_protocols.begin(),
                              impl_->offer.alpn_protocols.end(),
                              sel) == impl_->offer.alpn_protocols.end()) {
                    return false;
                }
                impl_->negotiated_alpn = std::move(sel);
            }
            pos += elen;
        }
    }
    transcript.update(msg_ee->data(), msg_ee->size());

    // 3b. Certificate -> verify REALITY Ed25519 HMAC-SHA512 signature.
    auto msg_cert = pull_hs_msg(kHsCertificate);
    if (!msg_cert.has_value() || msg_cert->size() < 4 + 1 + 3 + 3 + 2) return false;
    if ((*msg_cert)[4] != 0x00) return false;
    size_t cert_list_len =
        (size_t((*msg_cert)[5]) << 16) | (size_t((*msg_cert)[6]) << 8) | (*msg_cert)[7];
    if (8 + cert_list_len != msg_cert->size() || cert_list_len < 5) return false;
    size_t first_der_len =
        (size_t((*msg_cert)[8]) << 16) | (size_t((*msg_cert)[9]) << 8) | (*msg_cert)[10];
    if (11 + first_der_len + 2 > msg_cert->size()) return false;

    auto server_ed_pub = verify_reality_ed25519_cert(msg_cert->data() + 11, first_der_len,
                                                     impl_->offer.auth_key);
    if (!server_ed_pub.has_value()) {
        // The fallback target can present a valid TLS certificate without REALITY authentication.
        return false;
    }
    transcript.update(msg_cert->data(), msg_cert->size());

    // 3c. CertificateVerify -> verify Ed25519 signature over server transcript.
    auto th_at_cert = transcript.sum();
    auto msg_cv = pull_hs_msg(kHsCertificateVerify);
    if (!msg_cv.has_value() || msg_cv->size() != 4 + 4 + 64) return false;
    if ((*msg_cv)[4] != 0x08 || (*msg_cv)[5] != 0x07 ||
        (*msg_cv)[6] != 0x00 || (*msg_cv)[7] != 0x40) {
        return false;
    }
    auto cv_input = build_cert_verify_input(th_at_cert);
    if (ED25519_verify(cv_input.data(), cv_input.size(), msg_cv->data() + 8,
                       server_ed_pub->data()) != 1) {
        return false;
    }
    transcript.update(msg_cv->data(), msg_cv->size());

    // 3d. Server Finished.
    auto expected_srv_fin =
        tls13::finished_verify(hash, ks_hs.server_handshake_traffic, transcript.sum());
    auto msg_fin = pull_hs_msg(kHsFinished);
    if (!msg_fin.has_value() || !hs_stream.empty() ||
        msg_fin->size() != 4 + expected_srv_fin.size() ||
        CRYPTO_memcmp(msg_fin->data() + 4, expected_srv_fin.data(),
                      expected_srv_fin.size()) != 0) {
        return false;
    }
    transcript.update(msg_fin->data(), msg_fin->size());
    auto th_at_sf = transcript.sum();

    // 4. Derive application traffic keys & send client CCS + Finished.
    auto ks_full = tls13::KeySchedule::build(hash, tls_shared.data(), tls_shared.size(),
                                             th_at_sh, th_at_sf);
    impl_->app_reader = std::make_unique<tls13::RecordCipher>(
        parsed_sh->suite, ks_full.server_application_traffic);
    impl_->app_writer = std::make_unique<tls13::RecordCipher>(
        parsed_sh->suite, ks_full.client_application_traffic);

    if (impl_->wire_head_ >= impl_->wire_tail_) {
        impl_->wire_head_ = 0;
        impl_->wire_tail_ = 0;
    }

    tls13::RecordCipher hs_writer(parsed_sh->suite, ks_full.client_handshake_traffic);
    auto cli_fin_verify =
        tls13::finished_verify(hash, ks_full.client_handshake_traffic, th_at_sf);
    auto cli_fin_msg =
        make_hs_msg(kHsFinished, cli_fin_verify.data(), cli_fin_verify.size());

    std::vector<uint8_t> client_flight;
    client_flight.reserve(6 + 5 + cli_fin_msg.size() + 17);
    const uint8_t kCcs[6] = {kRecordChangeCipherSpec, 0x03, 0x03, 0x00, 0x01, 0x01};
    client_flight.insert(client_flight.end(), kCcs, kCcs + 6);
    if (!hs_writer.seal_append(kRecordHandshake, cli_fin_msg.data(),
                               cli_fin_msg.size(), 0, client_flight)) {
        return false;
    }
    const bool hs_ok = fd_write_all_timeout(
        fd, client_flight.data(), client_flight.size(), kHandshakeTimeoutMs);
    OPENSSL_cleanse(impl_->offer.x25519_private.data(),
                    impl_->offer.x25519_private.size());
    OPENSSL_cleanse(impl_->offer.mlkem768_x25519_private.data(),
                    impl_->offer.mlkem768_x25519_private.size());
    OPENSSL_cleanse(impl_->offer.mlkem768_seed.data(),
                    impl_->offer.mlkem768_seed.size());
    impl_->offer.record.clear();
    impl_->offer.record.shrink_to_fit();
    impl_->offer.handshake.clear();
    impl_->offer.handshake.shrink_to_fit();
    impl_->offer.alpn_protocols.clear();
    impl_->offer.alpn_protocols.shrink_to_fit();
    return hs_ok;
}

void ClientSessionEngine::release_direct_buffers() noexcept {
    {
        std::lock_guard<std::mutex> lock(impl_->write_mutex);
        impl_->write_scratch_.release();
        impl_->app_writer.reset();
    }
    if (impl_->wire_head_ >= impl_->wire_tail_) {
        impl_->server_wire_.release();
        impl_->wire_head_ = 0;
        impl_->wire_tail_ = 0;
    }
    impl_->app_reader.reset();
}

bool ClientSessionEngine::read_server_batch(int fd, uint8_t* dst, size_t cap,
                                            size_t& out_got) {
    out_got = 0;
    if (dst == nullptr || cap == 0) return false;
    if (cap < 16384) {
        const uint8_t* ptr = nullptr;
        size_t len = 0;
        if (!read_server_span(fd, ptr, len)) return false;
        if (len > cap) return false;
        std::memcpy(dst, ptr, len);
        out_got = len;
        return true;
    }
    if (!impl_->app_reader || impl_->peer_closed) return false;

    constexpr size_t kMaxBatch = 16;
    for (;;) {
        if (impl_->wire_head_ >= impl_->wire_tail_) {
            impl_->wire_head_ = 0;
            impl_->wire_tail_ = 0;
        }
        size_t avail = impl_->wire_tail_ - impl_->wire_head_;
        bool have_complete = false;
        if (avail >= 5) {
            const uint8_t* h = impl_->server_wire_.data() + impl_->wire_head_;
            if (h[0] == 0x80 || h[1] != 0x03 || (h[2] < 0x01 || h[2] > 0x03)) {
                return false;
            }
            const size_t rlen = (size_t(h[3]) << 8) | h[4];
            if (rlen == 0 || rlen > kMaxRecordBody) return false;
            have_complete = (avail >= 5 + rlen);
        }

        if (!have_complete) {
            if (fd_recv_append_raw(fd, impl_->server_wire_, impl_->wire_head_,
                                   impl_->wire_tail_, -1, /*use_so_rcvtimeo=*/false,
                                   /*allow_bulk_grow=*/true) != RecvStatus::Ok) {
                return false;
            }
            continue;
        }

        if (cap >= 65536 && avail < 65536) {
            if (impl_->wire_head_ > 0 &&
                impl_->server_wire_.capacity() - impl_->wire_tail_ < 65536) {
                std::memmove(impl_->server_wire_.data(),
                             impl_->server_wire_.data() + impl_->wire_head_, avail);
                impl_->wire_head_ = 0;
                impl_->wire_tail_ = avail;
            }
            if (impl_->server_wire_.capacity() > impl_->wire_tail_) {
                ssize_t nb = ::recv(
                    fd, impl_->server_wire_.data() + impl_->wire_tail_,
                    impl_->server_wire_.capacity() - impl_->wire_tail_,
                    MSG_DONTWAIT);
                if (nb > 0) {
                    impl_->wire_tail_ += static_cast<size_t>(nb);
                    if (static_cast<size_t>(nb) >= 24 * 1024 &&
                        impl_->server_wire_.capacity() < kBulkWireBufCap) {
                        impl_->server_wire_.ensure_capacity(kBulkWireBufCap,
                                                            impl_->wire_tail_);
                    }
                    avail = impl_->wire_tail_ - impl_->wire_head_;
                }
            }
        }

        uint8_t* rec_ptrs[kMaxBatch];
        size_t rec_lens[kMaxBatch];
        size_t count = 0;
        size_t scan = impl_->wire_head_;
        size_t max_plain_sum = 0;
        while (count < kMaxBatch && impl_->wire_tail_ - scan >= 5) {
            uint8_t* h = impl_->server_wire_.data() + scan;
            if (h[0] != kRecordApplicationData || h[1] != 0x03 || h[2] != 0x03) {
                if (count == 0) return false;
                break;
            }
            const size_t rlen = (size_t(h[3]) << 8) | h[4];
            if (rlen < 17 || rlen > kMaxRecordBody) {
                if (count == 0) return false;
                break;
            }
            if (impl_->wire_tail_ - scan < 5 + rlen) break;
            const size_t max_plain = rlen - 17;
            if (count > 0 && max_plain_sum + max_plain > cap) break;
            if (count == 0 && max_plain > cap) break;
            rec_ptrs[count] = h;
            rec_lens[count] = 5 + rlen;
            max_plain_sum += max_plain;
            scan += 5 + rlen;
            ++count;
        }

        if (count == 0) {
            const uint8_t* ptr = nullptr;
            size_t len = 0;
            if (!read_server_span(fd, ptr, len)) return false;
            if (len > cap) return false;
            std::memcpy(dst, ptr, len);
            out_got = len;
            return true;
        }

        impl_->wire_head_ = scan;
        if (impl_->wire_head_ >= impl_->wire_tail_) {
            impl_->wire_head_ = 0;
            impl_->wire_tail_ = 0;
        }

        const uint64_t base_seq = impl_->app_reader->claim_read_sequences(count);
        bool ok_arr[kMaxBatch]{};
        uint8_t ct_arr[kMaxBatch]{};
        size_t plen_arr[kMaxBatch]{};
        ParallelCryptoPool::instance().try_parallel_for(
            count, kParallelSealMinRecords,
            [&](size_t b, size_t e) noexcept {
                for (size_t i = b; i < e; ++i) {
                    ok_arr[i] = impl_->app_reader->open_inplace_at_seq(
                        base_seq + i, rec_ptrs[i], rec_lens[i], ct_arr[i],
                        plen_arr[i]);
                }
            });

        for (size_t i = 0; i < count; ++i) {
            if (!ok_arr[i]) return false;
            if (ct_arr[i] == kRecordApplicationData) [[likely]] {
                if (plen_arr[i] == 0) {
                    if (++impl_->useless_records > kMaxUselessRecords) return false;
                    continue;
                }
                impl_->useless_records = 0;
                std::memcpy(dst + out_got, rec_ptrs[i] + 5, plen_arr[i]);
                out_got += plen_arr[i];
                continue;
            }
            if (ct_arr[i] == kRecordHandshake && plen_arr[i] > 0 &&
                rec_ptrs[i][5] == kHsNewSessionTicket) {
                continue;
            }
            if (ct_arr[i] == kRecordAlert) {
                impl_->peer_closed = true;
                return out_got > 0;
            }
            return false;
        }
        if (out_got > 0) return true;
    }
}

bool ClientSessionEngine::read_server_span(int fd, const uint8_t*& out_ptr,
                                           size_t& out_len) {
    out_ptr = nullptr;
    out_len = 0;
    if (!impl_->app_reader || impl_->peer_closed) return false;
    for (;;) {
        RawRecordSpan raw_rec;
        if (!impl_->next_raw_record(fd, -1, raw_rec)) return false;
        if (raw_rec.data[0] != kRecordApplicationData) return false;

        uint8_t content_type = 0;
        size_t plain_len = 0;
        if (!impl_->app_reader->open_inplace(raw_rec.data, raw_rec.length,
                                             content_type, plain_len)) {
            return false;
        }
        const uint8_t* plain = raw_rec.data + 5;

        if (content_type == kRecordApplicationData) [[likely]] {
            if (plain_len == 0) {
                if (++impl_->useless_records > kMaxUselessRecords) {
                    return false;
                }
                continue;
            }
            impl_->useless_records = 0;
            out_ptr = plain;
            out_len = plain_len;
            return true;
        }
        if (content_type == kRecordHandshake && plain_len > 0 &&
            plain[0] == kHsNewSessionTicket) {
            continue;
        }
        if (content_type == kRecordAlert) {
            impl_->peer_closed = true;
            return false;
        }
        return false;
    }
}

bool ClientSessionEngine::read_server_into(int fd, std::vector<uint8_t>& out) {
    out.clear();
    const uint8_t* ptr = nullptr;
    size_t len = 0;
    if (!read_server_span(fd, ptr, len)) return false;
    out.assign(ptr, ptr + len);
    return true;
}

std::optional<std::vector<uint8_t>> ClientSessionEngine::read_server(int fd) {
    std::vector<uint8_t> out;
    if (!read_server_into(fd, out)) return std::nullopt;
    return out;
}

bool ClientSessionEngine::write_server_prefix(int fd, const uint8_t* prefix,
                                              size_t prefix_len,
                                              const uint8_t* payload,
                                              size_t length) {
    if (!impl_->app_writer) return false;
    std::lock_guard<std::mutex> lock(impl_->write_mutex);
    const size_t wire_len =
        impl_->seal_prefix_payload_locked(prefix, prefix_len, payload, length);
    if (wire_len == 0) return false;
    const bool ok =
        fd_write_all_timeout(fd, impl_->write_scratch_.data(), wire_len, -1);
    if (impl_->write_scratch_.capacity() > 262144) {
        impl_->write_scratch_.shrink_to(65664);
    }
    return ok;
}

bool ClientSessionEngine::write_server(int fd, const uint8_t* payload, size_t length) {
    return write_server_prefix(fd, nullptr, 0, payload, length);
}

bool ClientSessionEngine::write_server_h2_data(int fd, uint32_t stream_id,
                                               uint8_t final_flags,
                                               const uint8_t* payload,
                                               size_t length,
                                               size_t max_frame_payload) {
    if (!impl_->app_writer) return false;
    const size_t chunk_cap = std::min<size_t>(
        std::max<size_t>(1, max_frame_payload), 16384 - 9);
    std::lock_guard<std::mutex> lock(impl_->write_mutex);

    const size_t written =
        seal_h2_data_batch(*impl_->app_writer, impl_->write_scratch_,
                           stream_id, final_flags, payload, length, chunk_cap);
    if (written == 0) return false;
    const bool ok =
        fd_write_all_timeout(fd, impl_->write_scratch_.data(), written, -1);
    if (impl_->write_scratch_.capacity() > 262144) {
        impl_->write_scratch_.shrink_to(65664);
    }
    return ok;
}

bool ClientSessionEngine::send_close_notify(int fd, int timeout_ms) {
    if (fd < 0 || !impl_->app_writer) return false;
    std::lock_guard<std::mutex> lock(impl_->write_mutex);
    if (!impl_->app_writer || impl_->close_notify_sent) return true;
    impl_->close_notify_sent = true;
    const uint8_t alert[2] = {0x01, 0x00};  // warning(1), close_notify(0)
    uint8_t rec[24];
    std::memcpy(rec + 5, alert, 2);
    const size_t w = impl_->app_writer->seal_inplace(rec, kRecordAlert, 2, 0);
    if (w == 0) return false;
    return fd_write_all_timeout(fd, rec, w, std::max(1, timeout_ms));
}

}  // namespace kerlico::vless::reality
