#include "inbound.hpp"

#include "reality.hpp"
#include "reality_engine.hpp"
#include "vision.hpp"
#include "xhttp_h2.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <fcntl.h>
#include <map>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace kerlico {

namespace vl = ::kerlico::vless;
namespace vision = ::kerlico::vless::vision;
namespace reality = ::kerlico::vless::reality;
namespace xhttp = ::kerlico::vless::xhttp;

namespace {

constexpr uint32_t kMaxTimeDiffSec = 60 * 60;  // REALITY default window (seconds)
constexpr int kInitialReadTimeoutMs = 12000;
constexpr int kDialTimeoutMs = 10000;
constexpr int kFallbackIdleMs = 300000;
constexpr size_t kMaxBufferedPackets = 64;

int send_flags() {
#ifdef MSG_NOSIGNAL
    return MSG_NOSIGNAL;
#else
    return 0;
#endif
}

void configure_tcp_socket(int fd) {
#ifdef SO_NOSIGPIPE
    int one = 1;
    (void)::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    int nodelay = 1;
    (void)::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
}

std::string strip_brackets(const std::string& host) {
    if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
        return host.substr(1, host.size() - 2);
    }
    return host;
}

std::string ascii_lower(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

bool is_vision_flow_name(const std::string& flow) {
    return flow == "xtls-rprx-vision" || flow == "xtls-rprx-vision-udp443";
}

uint32_t unix_now() {
    return static_cast<uint32_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());
}

bool write_all_fd(int fd, const uint8_t* data, size_t length) {
    size_t done = 0;
    while (done < length) {
        ssize_t n = ::send(fd, data + done, length - done, send_flags());
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

int connect_with_timeout(int family, const sockaddr* addr, socklen_t addr_len,
                         int timeout_ms) {
    int fd = ::socket(family, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    configure_tcp_socket(fd);

    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        (void)::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }

    int rc = ::connect(fd, addr, addr_len);
    if (rc < 0 && errno != EINPROGRESS) {
        ::close(fd);
        return -1;
    }
    if (rc < 0) {
        for (;;) {
            pollfd pfd{fd, POLLOUT, 0};
            int pr = ::poll(&pfd, 1, timeout_ms);
            if (pr < 0) {
                if (errno == EINTR) continue;
                ::close(fd);
                return -1;
            }
            if (pr == 0) {
                ::close(fd);
                return -1;
            }
            int so_err = 0;
            socklen_t err_len = sizeof(so_err);
            if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &err_len) < 0 ||
                so_err != 0) {
                ::close(fd);
                return -1;
            }
            break;
        }
    }

    if (flags >= 0) {
        (void)::fcntl(fd, F_SETFL, flags);
    }
    return fd;
}

int dial_tcp_endpoint(const std::string& raw_host, uint16_t port,
                      const std::shared_ptr<DnsResolver>& resolver) {
    if (port == 0 || raw_host.empty()) return -1;
    std::string host = strip_brackets(raw_host);

    auto try_ip = [&](const std::string& ip) -> int {
        in_addr a4{};
        if (::inet_pton(AF_INET, ip.c_str(), &a4) == 1) {
            sockaddr_in sin{};
            sin.sin_family = AF_INET;
            sin.sin_port = htons(port);
            sin.sin_addr = a4;
            return connect_with_timeout(AF_INET, reinterpret_cast<const sockaddr*>(&sin),
                                        sizeof(sin), kDialTimeoutMs);
        }
        in6_addr a6{};
        if (::inet_pton(AF_INET6, ip.c_str(), &a6) == 1) {
            sockaddr_in6 sin6{};
            sin6.sin6_family = AF_INET6;
            sin6.sin6_port = htons(port);
            sin6.sin6_addr = a6;
            return connect_with_timeout(AF_INET6, reinterpret_cast<const sockaddr*>(&sin6),
                                        sizeof(sin6), kDialTimeoutMs);
        }
        return -1;
    };

    if (dns_wire::ip_literal_family(host) != 0) {
        return try_ip(host);
    }

    std::shared_ptr<DnsResolver> active = resolver ? resolver : std::make_shared<DnsResolver>();
    ResolvedAddresses resolved = active->resolve(host);
    for (const auto& ip : resolved.v4) {
        int fd = try_ip(ip);
        if (fd >= 0) return fd;
    }
    for (const auto& ip : resolved.v6) {
        int fd = try_ip(ip);
        if (fd >= 0) return fd;
    }
    return -1;
}

// ======================================= Contiguous Byte Queue =============

struct ContiguousByteBuffer {
    std::vector<uint8_t> buf;
    size_t pos{0};

    bool empty() const noexcept { return pos >= buf.size(); }
    size_t size() const noexcept { return buf.size() - pos; }
    const uint8_t* data() const noexcept { return buf.data() + pos; }

    void clear() noexcept {
        buf.clear();
        pos = 0;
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
        pos += n;
        if (pos >= buf.size()) {
            buf.clear();
            pos = 0;
            if (buf.capacity() > 262144) {
                buf.shrink_to_fit();
            }
        } else if (pos >= 65536 && pos >= (buf.size() - pos)) {
            size_t rem = buf.size() - pos;
            std::memmove(buf.data(), buf.data() + pos, rem);
            buf.resize(rem);
            pos = 0;
        }
    }

    size_t pop(uint8_t* dst, size_t capacity) {
        size_t avail = size();
        if (avail == 0 || capacity == 0) return 0;
        size_t take = std::min(capacity, avail);
        std::memcpy(dst, buf.data() + pos, take);
        consume(take);
        return take;
    }
};

// =========================================== Server TCP/Vision Stream ======

class VlessServerTcpStream : public InboundStream {
public:
    VlessServerTcpStream(int fd, std::shared_ptr<reality::SessionEngine> engine,
                         const std::array<uint8_t, 16>& user_uuid, bool use_vision,
                         const uint8_t* initial_data, size_t initial_len)
        : fd_(fd),
          engine_(std::move(engine)),
          vision_(user_uuid),
          use_vision_(use_vision) {
        if (initial_data != nullptr && initial_len > 0) {
            if (use_vision_) {
                bool switch_read = false;
                vision_.push_wire(initial_data, initial_len, switch_read);
                if (switch_read) {
                    auto unread = engine_->drain_unread_wire();
                    append_raw_pending(unread.data(), unread.size());
                    refresh_has_pending();
                    outer_read_direct_.store(true, std::memory_order_release);
                } else {
                    refresh_has_pending();
                }
            } else {
                append_raw_pending(initial_data, initial_len);
                refresh_has_pending();
            }
        }
    }

    int splice_read_fd() const override {
        if (fd_ >= 0 &&
            outer_read_direct_.load(std::memory_order_acquire) &&
            !has_pending_.load(std::memory_order_acquire)) {
            return fd_;
        }
        return -1;
    }

    int splice_write_fd() const override {
        if (fd_ >= 0 &&
            outer_write_direct_.load(std::memory_order_acquire) &&
            !response_pending_.load(std::memory_order_acquire)) {
            return fd_;
        }
        return -1;
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        if (capacity == 0) return 0;

        for (;;) {
            if (use_vision_ && vision_.has_plain()) {
                size_t take = vision_.pop_plain(buffer, capacity);
                refresh_has_pending();
                return take;
            }
            if (raw_pending_pos_ < raw_pending_.size()) {
                size_t take = pop_raw_pending(buffer, capacity);
                refresh_has_pending();
                return take;
            }

            if (outer_read_direct_.load(std::memory_order_acquire)) {
                for (;;) {
                    ssize_t n = ::recv(fd_, buffer, capacity, 0);
                    if (n < 0) {
                        if (errno == EINTR) continue;
                        return 0;
                    }
                    return static_cast<size_t>(n);
                }
            }

            if (!engine_->read_client_into(fd_, read_record_scratch_)) {
                return 0;
            }
            if (!use_vision_) {
                size_t take = std::min(capacity, read_record_scratch_.size());
                std::memcpy(buffer, read_record_scratch_.data(), take);
                if (read_record_scratch_.size() > take) {
                    append_raw_pending(read_record_scratch_.data() + take,
                                       read_record_scratch_.size() - take);
                }
                refresh_has_pending();
                return take;
            }

            bool switch_read = false;
            vision_.push_wire(read_record_scratch_.data(), read_record_scratch_.size(),
                              switch_read);
            if (switch_read) {
                auto unread = engine_->drain_unread_wire();
                append_raw_pending(unread.data(), unread.size());
                read_record_scratch_.clear();
                read_record_scratch_.shrink_to_fit();
                refresh_has_pending();
                outer_read_direct_.store(true, std::memory_order_release);
            } else {
                refresh_has_pending();
            }
        }
    }

    size_t write(const uint8_t* data, size_t length) override {
        if (length == 0) return 0;
        std::lock_guard<std::mutex> lock(write_mutex_);

        if (outer_write_direct_.load(std::memory_order_relaxed)) {
            return write_all_fd(fd_, data, length) ? length : 0;
        }

        const bool need_resp = response_pending_.load(std::memory_order_relaxed);
        if (!need_resp && (!use_vision_ || !vision_.writer_is_padding())) {
            return engine_->write_client(fd_, data, length) ? length : 0;
        }

        bool switch_write = false;
        std::vector<uint8_t> framed;
        if (use_vision_) {
            framed = vision_.seal_write(data, length, switch_write);
        } else {
            framed.reserve(2 + length);
        }

        if (need_resp) {
            // Coalesce VLESS 2-byte response header [0x00, 0x00] with first downlink write!
            const uint8_t kResp[2] = {vl::kVersion, 0};
            if (use_vision_) {
                framed.insert(framed.begin(), kResp, kResp + 2);
            } else {
                framed.insert(framed.end(), kResp, kResp + 2);
                framed.insert(framed.end(), data, data + length);
            }
        }

        if (!engine_->write_client(fd_, framed.data(), framed.size())) {
            return 0;
        }
        if (need_resp) {
            response_pending_.store(false, std::memory_order_release);
        }
        if (switch_write) {
            outer_write_direct_.store(true, std::memory_order_release);
        }
        return length;
    }

    void close_write() override {
        std::lock_guard<std::mutex> lock(write_mutex_);
        if (write_closed_) return;
        write_closed_ = true;
        if (fd_ >= 0) {
            ::shutdown(fd_, SHUT_WR);
        }
    }

private:
    void refresh_has_pending() noexcept {
        const bool pending = (use_vision_ && vision_.has_plain()) ||
                             (raw_pending_pos_ < raw_pending_.size());
        has_pending_.store(pending, std::memory_order_release);
    }

    void append_raw_pending(const uint8_t* src, size_t len) {
        if (len == 0 || src == nullptr) return;
        if (raw_pending_pos_ >= raw_pending_.size()) {
            raw_pending_.clear();
            raw_pending_pos_ = 0;
        } else if (raw_pending_pos_ >= 32768 &&
                   raw_pending_pos_ >= (raw_pending_.size() - raw_pending_pos_)) {
            size_t rem = raw_pending_.size() - raw_pending_pos_;
            std::memmove(raw_pending_.data(),
                         raw_pending_.data() + raw_pending_pos_, rem);
            raw_pending_.resize(rem);
            raw_pending_pos_ = 0;
        }
        size_t old = raw_pending_.size();
        raw_pending_.resize(old + len);
        std::memcpy(raw_pending_.data() + old, src, len);
    }

    size_t pop_raw_pending(uint8_t* dst, size_t capacity) {
        size_t avail = raw_pending_.size() - raw_pending_pos_;
        if (avail == 0 || capacity == 0) return 0;
        size_t take = std::min(capacity, avail);
        std::memcpy(dst, raw_pending_.data() + raw_pending_pos_, take);
        raw_pending_pos_ += take;
        if (raw_pending_pos_ >= raw_pending_.size()) {
            raw_pending_.clear();
            raw_pending_pos_ = 0;
            if (raw_pending_.capacity() > 262144) {
                raw_pending_.shrink_to_fit();
            }
        } else if (raw_pending_pos_ >= 65536 &&
                   raw_pending_pos_ >= (raw_pending_.size() - raw_pending_pos_)) {
            size_t rem = raw_pending_.size() - raw_pending_pos_;
            std::memmove(raw_pending_.data(),
                         raw_pending_.data() + raw_pending_pos_, rem);
            raw_pending_.resize(rem);
            raw_pending_pos_ = 0;
        }
        return take;
    }

    int fd_;
    std::shared_ptr<reality::SessionEngine> engine_;
    vision::VisionCodec vision_;
    bool use_vision_{true};

    std::vector<uint8_t> raw_pending_;
    size_t raw_pending_pos_{0};
    std::vector<uint8_t> read_record_scratch_;
    std::atomic<bool> has_pending_{false};
    std::atomic<bool> outer_read_direct_{false};

    std::mutex write_mutex_;
    std::atomic<bool> outer_write_direct_{false};
    std::atomic<bool> response_pending_{true};
    bool write_closed_{false};
};

// ======================================= Generic Framed Server Stream ======
// Used for standalone VLESS `CommandUdp` (2-byte BE length-prefixed datagrams)
// and XHTTP TCP streams (coalescing the 2-byte VLESS response on first write).

using ReadChunkFn = std::function<bool(std::vector<uint8_t>& out)>;
using WriteBytesFn = std::function<bool(const uint8_t* data, size_t len)>;

class VlessServerGenericStream : public InboundStream {
public:
    VlessServerGenericStream(ReadChunkFn reader, WriteBytesFn writer, bool is_udp,
                             const uint8_t* initial_data, size_t initial_len)
        : reader_(std::move(reader)),
          writer_(std::move(writer)),
          is_udp_(is_udp) {
        if (initial_data != nullptr && initial_len > 0) {
            pending_.append(initial_data, initial_len);
        }
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        if (capacity == 0) return 0;
        if (!is_udp_) {
            if (!pending_.empty()) {
                return pending_.pop(buffer, capacity);
            }
            for (;;) {
                chunk_scratch_.clear();
                if (!reader_ || !reader_(chunk_scratch_)) return 0;
                if (!chunk_scratch_.empty()) break;
            }
            size_t take = std::min(capacity, chunk_scratch_.size());
            std::memcpy(buffer, chunk_scratch_.data(), take);
            if (chunk_scratch_.size() > take) {
                pending_.append(chunk_scratch_.data() + take,
                                chunk_scratch_.size() - take);
            }
            return take;
        }

        // CommandUdp: 2-byte big-endian length prefix per datagram.
        for (;;) {
            while (pending_.size() < 2) {
                chunk_scratch_.clear();
                if (!reader_ || !reader_(chunk_scratch_) || chunk_scratch_.empty()) return 0;
                pending_.append(chunk_scratch_.data(), chunk_scratch_.size());
            }
            const uint8_t* hdr = pending_.data();
            size_t pkt_len = (size_t(hdr[0]) << 8) | hdr[1];
            while (pending_.size() < 2 + pkt_len) {
                chunk_scratch_.clear();
                if (!reader_ || !reader_(chunk_scratch_) || chunk_scratch_.empty()) return 0;
                pending_.append(chunk_scratch_.data(), chunk_scratch_.size());
            }
            if (pkt_len == 0) {
                pending_.consume(2);
                continue;
            }
            size_t take = std::min(capacity, pkt_len);
            std::memcpy(buffer, pending_.data() + 2, take);
            pending_.consume(2 + pkt_len);
            return take;
        }
    }

    size_t write(const uint8_t* data, size_t length) override {
        std::lock_guard<std::mutex> lock(write_mutex_);
        if (is_udp_) {
            if (length > vl::kMaxUdpPayload) {
                return length;  // Xray MultiLengthPacketWriter drops > 8190B datagrams
            }
            const size_t resp_len = response_pending_ ? 2 : 0;
            write_scratch_.resize(resp_len + 2 + length);
            uint8_t* dst = write_scratch_.data();
            if (response_pending_) {
                dst[0] = vl::kVersion;
                dst[1] = 0;
                dst += 2;
                response_pending_ = false;
            }
            dst[0] = static_cast<uint8_t>(length >> 8);
            dst[1] = static_cast<uint8_t>(length & 0xFF);
            if (data != nullptr && length > 0) {
                std::memcpy(dst + 2, data, length);
            }
            return (writer_ && writer_(write_scratch_.data(), write_scratch_.size()))
                       ? length
                       : 0;
        }

        if (length == 0) return 0;
        if (response_pending_) {
            write_scratch_.resize(2 + length);
            write_scratch_[0] = vl::kVersion;
            write_scratch_[1] = 0;
            std::memcpy(write_scratch_.data() + 2, data, length);
            response_pending_ = false;
            bool ok = writer_ && writer_(write_scratch_.data(), write_scratch_.size());
            write_scratch_.clear();
            write_scratch_.shrink_to_fit();
            return ok ? length : 0;
        }
        return (writer_ && writer_(data, length)) ? length : 0;
    }

private:
    ReadChunkFn reader_;
    WriteBytesFn writer_;
    bool is_udp_{false};
    ContiguousByteBuffer pending_;
    std::vector<uint8_t> chunk_scratch_;
    std::mutex write_mutex_;
    std::vector<uint8_t> write_scratch_;
    bool response_pending_{true};
};

// ======================================= Mux.Cool / XUDP Sub-Streams =======

class MuxSubStream : public InboundStream {
public:
    using SendFn = std::function<bool(const uint8_t* data, size_t len)>;
    using EndFn = std::function<void()>;

    MuxSubStream(bool is_udp, SendFn send_fn, EndFn end_fn = {})
        : is_udp_(is_udp), send_fn_(std::move(send_fn)), end_fn_(std::move(end_fn)) {}

    size_t read(uint8_t* buffer, size_t capacity) override {
        if (capacity == 0) return 0;
        std::unique_lock<std::mutex> lock(mutex_);
        cv_.wait(lock, [&] { return !queue_.empty() || remote_closed_ || local_closed_; });
        if (local_closed_ || queue_.empty()) return 0;

        if (is_udp_) {
            auto pkt = std::move(queue_.front());
            queue_.pop_front();
            queued_bytes_ -= pkt.size();
            size_t n = std::min(capacity, pkt.size());
            if (n > 0) std::memcpy(buffer, pkt.data(), n);
            return n;
        }

        auto& front = queue_.front();
        size_t avail = front.size() - front_off_;
        size_t n = std::min(capacity, avail);
        std::memcpy(buffer, front.data() + front_off_, n);
        front_off_ += n;
        queued_bytes_ -= n;
        if (front_off_ == front.size()) {
            queue_.pop_front();
            front_off_ = 0;
        }
        return n;
    }

    size_t write(const uint8_t* data, size_t length) override {
        if (!is_udp_ && length == 0) return 0;
        if (is_udp_ && length > vl::kMaxUdpPayload) return length;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (local_closed_) return 0;
        }
        if (!send_fn_ || !send_fn_(data, length)) {
            close_from_peer();
            return 0;
        }
        return length;
    }

    void close_write() override {
        if (!is_udp_) {
            notify_end_once();
        }
    }

    void push(const uint8_t* data, size_t len) {
        if (len == 0) return;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (remote_closed_ || local_closed_ || queued_bytes_ + len > (2u << 20)) return;
            queue_.emplace_back(data, data + len);
            queued_bytes_ += len;
        }
        cv_.notify_one();
    }

    void close_from_peer() {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            remote_closed_ = true;
            end_sent_ = true;
        }
        cv_.notify_all();
    }

    void close_locally() {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            local_closed_ = true;
            queue_.clear();
            front_off_ = 0;
            queued_bytes_ = 0;
        }
        cv_.notify_all();
        notify_end_once();
    }

private:
    void notify_end_once() {
        bool do_end = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!end_sent_ && !remote_closed_) {
                end_sent_ = true;
                do_end = true;
            }
        }
        if (do_end && end_fn_) end_fn_();
    }

    bool is_udp_{false};
    SendFn send_fn_;
    EndFn end_fn_;
    std::mutex mutex_;
    std::condition_variable cv_;
    std::deque<std::vector<uint8_t>> queue_;
    size_t front_off_{0};
    size_t queued_bytes_{0};
    bool remote_closed_{false};
    bool local_closed_{false};
    bool end_sent_{false};
};

// ======================================= XHTTP Split Session Lane ==========

struct XhttpSessionLane {
    mutable std::mutex mutex;
    std::condition_variable cv;

    std::chrono::steady_clock::time_point created_at{std::chrono::steady_clock::now()};
    bool download_claimed{false};
    bool closed{false};

    // Downlink (`GET /<path>/<session>`)
    std::shared_ptr<xhttp::H2Stream> down_stream;

    // Uplink: either `stream-up` (`up_stream`) OR `packet-up` (`packets` keyed by seq)
    std::shared_ptr<xhttp::H2Stream> up_stream;
    bool packet_mode{false};
    uint64_t next_seq{0};
    std::map<uint64_t, std::vector<uint8_t>> packets;

    bool attach_stream_up(std::shared_ptr<xhttp::H2Stream> s) {
        std::lock_guard<std::mutex> lock(mutex);
        if (closed || up_stream != nullptr || packet_mode) return false;
        up_stream = std::move(s);
        cv.notify_all();
        return true;
    }

    bool push_packet(uint64_t seq, std::vector<uint8_t> payload) {
        std::lock_guard<std::mutex> lock(mutex);
        if (closed || up_stream != nullptr) return false;
        packet_mode = true;
        if (seq < next_seq || packets.count(seq) > 0) {
            return true;
        }
        if (seq != next_seq && packets.size() >= kMaxBufferedPackets) {
            return false;
        }
        packets.emplace(seq, std::move(payload));
        cv.notify_all();
        return true;
    }

    bool read_uplink_chunk(std::vector<uint8_t>& out) {
        out.clear();
        std::shared_ptr<xhttp::H2Stream> stream_reader;
        {
            std::unique_lock<std::mutex> lock(mutex);
            for (;;) {
                if (closed) return false;
                if (up_stream != nullptr) {
                    stream_reader = up_stream;
                    break;
                }
                auto it = packets.find(next_seq);
                if (it != packets.end()) {
                    out = std::move(it->second);
                    packets.erase(it);
                    next_seq += 1;
                    if (!out.empty()) return true;
                    continue;
                }
                if (!cv.wait_for(lock, std::chrono::seconds(30), [&]() {
                        return closed || up_stream != nullptr ||
                               packets.count(next_seq) > 0;
                    })) {
                    return false;
                }
            }
        }

        if (stream_reader != nullptr) {
            out.resize(32768);
            bool failed = false;
            size_t n = stream_reader->read_body(out.data(), out.size(), failed);
            if (failed || n == 0) {
                out.clear();
                return false;
            }
            out.resize(n);
            return true;
        }
        return false;
    }

    bool write_downlink(const uint8_t* data, size_t len) {
        std::shared_ptr<xhttp::H2Stream> ds;
        {
            std::lock_guard<std::mutex> lock(mutex);
            if (closed || !down_stream) return false;
            ds = down_stream;
        }
        return ds->write_body(data, len, /*end_stream=*/false);
    }

    void close_session() {
        std::shared_ptr<xhttp::H2Stream> ds;
        {
            std::lock_guard<std::mutex> lock(mutex);
            if (closed) return;
            closed = true;
            ds = down_stream;
        }
        cv.notify_all();
        if (ds) {
            (void)ds->close_write();
        }
    }

    void wait_until_closed() {
        std::unique_lock<std::mutex> lock(mutex);
        cv.wait(lock, [&]() { return closed; });
    }
};

}  // namespace

// ======================================================= VlessInbound::Impl ==

struct VlessInbound::Impl : public std::enable_shared_from_this<Impl> {
    Impl(std::string tag_, Outbound& outbound_, Stats& stats_)
        : tag(std::move(tag_)), outbound(outbound_), stats(stats_) {}

    std::string tag;
    Outbound& outbound;
    Stats& stats;

    int listen_fd{-1};
    uint16_t bound_port{0};
    std::thread accept_thread;
    std::atomic<bool> stopping{false};

    std::mutex active_fds_mutex;
    std::set<int> active_fds;
    std::vector<std::weak_ptr<xhttp::H2Connection>> active_h2_conns;

    std::mutex users_mutex;
    // Keyed by auth_uuid_key(uuid) (bytes 6 & 7 zeroed per Xray auth semantics).
    std::map<std::array<uint8_t, 16>, VlessAccount> accounts;

    // REALITY & transport settings.
    std::array<uint8_t, 32> private_key{};
    std::set<std::string> server_names;
    std::set<std::array<uint8_t, 8>> short_ids;
    std::string dest_host;
    uint16_t dest_port{};
    VlessListenOptions options;
    bool is_xhttp{false};

    // Shared XHTTP split-session table across connections (`session_uuid` -> lane).
    std::mutex sessions_mutex;
    std::map<std::string, std::shared_ptr<XhttpSessionLane>> xhttp_sessions;

    void register_fd(int fd) {
        std::lock_guard<std::mutex> lock(active_fds_mutex);
        active_fds.insert(fd);
    }

    void unregister_fd(int fd) {
        std::lock_guard<std::mutex> lock(active_fds_mutex);
        active_fds.erase(fd);
    }

    std::shared_ptr<DnsResolver> node_resolver() const {
        if (auto route = outbound.get_node_route(tag)) {
            if (route->dns) return route->dns;
        }
        return outbound.dns();
    }

    bool lookup_account(const vl::Request& req, std::string& out_email,
                        bool& out_use_vision) {
        std::lock_guard<std::mutex> lock(users_mutex);
        auto it = accounts.find(vl::auth_uuid_key(req.user_id));
        if (it == accounts.end()) return false;
        const VlessAccount& acc = it->second;

        bool acc_vision = is_vision_flow_name(acc.flow);
        bool req_vision = (req.flow == "xtls-rprx-vision");
        if (!req.flow.empty() && !req_vision) return false;

        if (is_xhttp) {
            // XHTTP requires empty flow on the wire.
            if (!req.flow.empty() || acc_vision) return false;
            out_email = acc.email;
            out_use_vision = false;
            return true;
        }

        // TCP/RAW inbound:
        if (req.command == vl::CommandUdp) {
            // Standalone VLESS UDP never uses Vision framing; Vision users
            // accept empty-flow CommandUdp per Xray vless/inbound.
            if (!req.flow.empty()) return false;
            out_email = acc.email;
            out_use_vision = false;
            return true;
        }

        // CommandTcp:
        if (acc_vision) {
            if (!req_vision) return false;
            out_email = acc.email;
            out_use_vision = true;
            return true;
        }
        if (!req.flow.empty()) return false;
        out_email = acc.email;
        out_use_vision = false;
        return true;
    }

    std::shared_ptr<XhttpSessionLane> get_xhttp_lane(const std::string& session_id,
                                                     bool claiming_download) {
        if (session_id.empty() || session_id.size() > 128) return nullptr;
        std::lock_guard<std::mutex> lock(sessions_mutex);

        auto now = std::chrono::steady_clock::now();
        for (auto it = xhttp_sessions.begin(); it != xhttp_sessions.end();) {
            bool expired = !it->second->download_claimed &&
                           (now - it->second->created_at > std::chrono::seconds(30));
            if (it->second->closed || expired) {
                it = xhttp_sessions.erase(it);
            } else {
                ++it;
            }
        }

        auto& slot = xhttp_sessions[session_id];
        if (!slot) {
            slot = std::make_shared<XhttpSessionLane>();
        }
        if (claiming_download) {
            std::lock_guard<std::mutex> llock(slot->mutex);
            if (slot->download_claimed || slot->closed) return nullptr;
            slot->download_claimed = true;
        }
        return slot;
    }

    void remove_xhttp_lane(const std::string& session_id,
                           const std::shared_ptr<XhttpSessionLane>& lane) {
        std::lock_guard<std::mutex> lock(sessions_mutex);
        auto it = xhttp_sessions.find(session_id);
        if (it != xhttp_sessions.end() && it->second == lane) {
            xhttp_sessions.erase(it);
        }
    }

    void serve() {
        auto self = shared_from_this();
        while (!stopping.load(std::memory_order_relaxed)) {
            pollfd pfd{listen_fd, POLLIN, 0};
            int pr = ::poll(&pfd, 1, 200);
            if (pr < 0) {
                if (errno == EINTR) continue;
                if (stopping.load()) break;
                continue;
            }
            if (pr == 0) continue;

            int fd = ::accept(listen_fd, nullptr, nullptr);
            if (fd < 0) {
                if (stopping.load()) break;
                continue;
            }
            configure_tcp_socket(fd);
            register_fd(fd);
            std::thread([self, fd]() {
                self->handle_connection(fd);
                self->unregister_fd(fd);
                ::close(fd);
            }).detach();
        }
    }

    void fallback_relay(int client_fd, int dest_fd) {
        std::atomic<bool> done{false};
        std::thread up([this, client_fd, dest_fd, &done]() {
            uint8_t buf[32 * 1024];
            while (!done.load(std::memory_order_relaxed) &&
                   !stopping.load(std::memory_order_relaxed)) {
                pollfd pfd{client_fd, POLLIN, 0};
                int r = ::poll(&pfd, 1, kFallbackIdleMs);
                if (r <= 0) break;
                ssize_t n = ::recv(client_fd, buf, sizeof(buf), 0);
                if (n <= 0) break;
                if (!write_all_fd(dest_fd, buf, static_cast<size_t>(n))) break;
            }
            done.store(true, std::memory_order_relaxed);
            ::shutdown(dest_fd, SHUT_WR);
        });

        uint8_t buf[32 * 1024];
        while (!done.load(std::memory_order_relaxed) &&
               !stopping.load(std::memory_order_relaxed)) {
            pollfd pfd{dest_fd, POLLIN, 0};
            int r = ::poll(&pfd, 1, kFallbackIdleMs);
            if (r <= 0) break;
            ssize_t n = ::recv(dest_fd, buf, sizeof(buf), 0);
            if (n <= 0) break;
            if (!write_all_fd(client_fd, buf, static_cast<size_t>(n))) break;
        }
        done.store(true, std::memory_order_relaxed);
        ::shutdown(client_fd, SHUT_WR);
        up.join();
    }

    bool authenticate_reality(const reality::ClientHello& hello,
                              std::array<uint8_t, reality::kAuthKeyLength>& out_auth_key) {
        if (server_names.count(hello.server_name) == 0) return false;
        if (hello.session_id.size() != 32) return false;

        auto try_share = [&](const std::vector<uint8_t>& share) -> bool {
            if (share.size() != 32) return false;
            std::array<uint8_t, 32> peer{};
            std::memcpy(peer.data(), share.data(), 32);
            auto shared = reality::x25519_shared(private_key, peer);
            if (!shared.has_value()) return false;
            auto candidate_key = reality::derive_auth_key(*shared, hello.random.data());
            auto decoded = reality::open_session_auth(candidate_key, hello.random,
                                                      hello.session_id, hello.raw);
            if (!decoded.has_value()) return false;
            uint32_t now = unix_now();
            uint32_t diff = (now >= decoded->unix_time) ? (now - decoded->unix_time)
                                                        : (decoded->unix_time - now);
            if (diff > kMaxTimeDiffSec) return false;
            if (short_ids.count(decoded->short_id) == 0) return false;
            out_auth_key = candidate_key;
            return true;
        };

        if (try_share(hello.x25519_share)) return true;
        if (!hello.alt_x25519_share.empty() && try_share(hello.alt_x25519_share)) {
            return true;
        }
        return false;
    }

    void dispatch_generic_vless(ReadChunkFn reader, WriteBytesFn writer) {
        std::vector<uint8_t> req_buf;
        vl::Request request;
        size_t consumed = 0;
        for (;;) {
            auto st = vl::try_parse_request(req_buf.data(), req_buf.size(),
                                            request, consumed);
            if (st == vl::ParseStatus::Ok) break;
            if (st == vl::ParseStatus::Invalid || req_buf.size() > 1024) return;
            std::vector<uint8_t> chunk;
            if (!reader(chunk) || chunk.empty()) return;
            req_buf.insert(req_buf.end(), chunk.begin(), chunk.end());
        }

        std::string email;
        bool use_vision = false;
        if (!lookup_account(request, email, use_vision)) {
            return;
        }

        const uint8_t* tail = req_buf.data() + consumed;
        size_t tail_len = req_buf.size() - consumed;

        if (request.command == vl::CommandMux) {
            auto carrier = std::make_shared<VlessServerGenericStream>(
                std::move(reader), std::move(writer), /*is_udp=*/false, tail, tail_len);
            serve_mux_carrier(std::move(carrier), email);
            return;
        }

        bool is_udp = (request.command == vl::CommandUdp);
        auto stream = std::make_shared<VlessServerGenericStream>(
            std::move(reader), std::move(writer), is_udp, tail, tail_len);

        Handoff flow{
            tag,
            email,
            Destination{request.host, request.port,
                        is_udp ? Transport::Udp : Transport::Tcp},
            stream,
        };
        (void)outbound.dispatch_node(std::move(flow), stats);
    }

    void serve_mux_carrier(std::shared_ptr<InboundStream> carrier,
                           const std::string& email) {
        struct MuxSessionState {
            bool is_udp{false};
            std::string default_host;
            uint16_t default_port{0};
            std::shared_ptr<MuxSubStream> tcp_stream;
            std::map<std::pair<std::string, uint16_t>, std::shared_ptr<MuxSubStream>> udp_legs;
        };

        auto write_mtx = std::make_shared<std::mutex>();
        auto send_mux = [carrier, write_mtx](const vl::MuxFrame& f) -> bool {
            auto wire = vl::encode_mux_frame(f);
            if (!wire.has_value()) return false;
            std::lock_guard<std::mutex> lock(*write_mtx);
            return carrier->write(wire->data(), wire->size()) == wire->size();
        };

        std::map<uint16_t, std::shared_ptr<MuxSessionState>> sessions;
        std::vector<uint8_t> buf;
        buf.reserve(16384);
        size_t cursor = 0;
        auto self = shared_from_this();

        auto spawn_udp_leg = [&](uint16_t sid,
                                 const std::shared_ptr<MuxSessionState>& sess,
                                 const std::string& dst_host, uint16_t dst_port)
            -> std::shared_ptr<MuxSubStream> {
            auto key = std::make_pair(ascii_lower(dst_host), dst_port);
            auto it = sess->udp_legs.find(key);
            if (it != sess->udp_legs.end()) return it->second;

            auto sub = std::make_shared<MuxSubStream>(
                /*is_udp=*/true,
                [send_mux, sid, dst_host, dst_port](const uint8_t* d, size_t n) -> bool {
                    vl::MuxFrame reply;
                    reply.id = sid;
                    reply.status = vl::kMuxStatusKeep;
                    reply.option = vl::kMuxOptionData;
                    reply.network = vl::kMuxNetUdp;
                    reply.port = dst_port;
                    reply.host = dst_host;
                    reply.has_target = true;
                    if (d != nullptr && n > 0) reply.payload.assign(d, d + n);
                    return send_mux(reply);
                });
            sess->udp_legs[key] = sub;

            Handoff flow{tag, email, Destination{dst_host, dst_port, Transport::Udp}, sub};
            std::thread([self, flow = std::move(flow), sub]() mutable {
                (void)self->outbound.dispatch_node(std::move(flow), self->stats);
                sub->close_locally();
            }).detach();
            return sub;
        };

        uint8_t tmp[16384];
        for (;;) {
            vl::MuxFrame frame;
            size_t used = 0;
            auto st = vl::try_decode_mux_frame(buf.data() + cursor, buf.size() - cursor,
                                               frame, used);
            if (st == vl::ParseStatus::Invalid) break;
            if (st == vl::ParseStatus::NeedMore) {
                if (cursor > 0) {
                    buf.erase(buf.begin(), buf.begin() + static_cast<ptrdiff_t>(cursor));
                    cursor = 0;
                }
                if (buf.size() > (1u << 18)) break;
                size_t n = carrier->read(tmp, sizeof(tmp));
                if (n == 0) break;
                buf.insert(buf.end(), tmp, tmp + n);
                continue;
            }
            cursor += used;

            if (frame.status == vl::kMuxStatusKeepAlive) continue;

            if (frame.status == vl::kMuxStatusEnd) {
                auto it = sessions.find(frame.id);
                if (it != sessions.end()) {
                    if (it->second->tcp_stream) it->second->tcp_stream->close_from_peer();
                    for (auto& [_, leg] : it->second->udp_legs) leg->close_from_peer();
                    sessions.erase(it);
                }
                continue;
            }

            if (frame.status == vl::kMuxStatusNew) {
                if (!frame.has_target || frame.port == 0) continue;
                auto sess = std::make_shared<MuxSessionState>();
                sess->is_udp = (frame.network == vl::kMuxNetUdp);
                sess->default_host = frame.host;
                sess->default_port = frame.port;
                sessions[frame.id] = sess;

                if (!sess->is_udp) {
                    uint16_t sid = frame.id;
                    auto sub = std::make_shared<MuxSubStream>(
                        /*is_udp=*/false,
                        [send_mux, sid](const uint8_t* d, size_t n) -> bool {
                            vl::MuxFrame reply;
                            reply.id = sid;
                            reply.status = vl::kMuxStatusKeep;
                            reply.option = vl::kMuxOptionData;
                            reply.payload.assign(d, d + n);
                            return send_mux(reply);
                        },
                        [send_mux, sid]() {
                            vl::MuxFrame fin;
                            fin.id = sid;
                            fin.status = vl::kMuxStatusEnd;
                            (void)send_mux(fin);
                        });
                    if (!frame.payload.empty()) {
                        sub->push(frame.payload.data(), frame.payload.size());
                    }
                    sess->tcp_stream = sub;
                    Handoff flow{tag, email,
                                 Destination{frame.host, frame.port, Transport::Tcp}, sub};
                    std::thread([self, flow = std::move(flow), sub]() mutable {
                        (void)self->outbound.dispatch_node(std::move(flow), self->stats);
                        sub->close_locally();
                    }).detach();
                } else {
                    auto leg = spawn_udp_leg(frame.id, sess, frame.host, frame.port);
                    if ((frame.option & vl::kMuxOptionData) != 0 && !frame.payload.empty()) {
                        leg->push(frame.payload.data(), frame.payload.size());
                    }
                }
                continue;
            }

            if (frame.status == vl::kMuxStatusKeep) {
                auto it = sessions.find(frame.id);
                if (it == sessions.end()) continue;
                auto& sess = it->second;
                if (!sess->is_udp) {
                    if (sess->tcp_stream && !frame.payload.empty()) {
                        sess->tcp_stream->push(frame.payload.data(), frame.payload.size());
                    }
                } else {
                    std::string dhost = frame.has_target ? frame.host : sess->default_host;
                    uint16_t dport = frame.has_target ? frame.port : sess->default_port;
                    if (dport == 0 || dhost.empty()) continue;
                    auto leg = spawn_udp_leg(frame.id, sess, dhost, dport);
                    if ((frame.option & vl::kMuxOptionData) != 0 && !frame.payload.empty()) {
                        leg->push(frame.payload.data(), frame.payload.size());
                    }
                }
            }
        }

        for (auto& [_, sess] : sessions) {
            if (sess->tcp_stream) sess->tcp_stream->close_from_peer();
            for (auto& [__, leg] : sess->udp_legs) leg->close_from_peer();
        }
    }

    void serve_xhttp_stream(std::shared_ptr<xhttp::H2Stream> stream) {
        std::string method = stream->header(":method").value_or("");
        std::string path = stream->header(":path").value_or("");
        auto cls = xhttp::classify_request(options.xhttp_path, options.xhttp_mode,
                                           method, path);
        if (!cls.ok) {
            (void)stream->send_response_headers(cls.http_error_status, {}, true);
            return;
        }

        auto resp_headers = xhttp::build_response_headers(
            cls.classified.kind, method,
            stream->header("origin").value_or(""),
            stream->header("access-control-request-method").value_or(""),
            stream->header("access-control-request-headers").value_or(""));

        switch (cls.classified.kind) {
            case xhttp::RequestKindTag::Preflight: {
                (void)stream->send_response_headers(200, resp_headers, true);
                return;
            }
            case xhttp::RequestKindTag::StreamOne: {
                if (!stream->send_response_headers(200, resp_headers, false)) return;
                auto reader = [stream](std::vector<uint8_t>& out) -> bool {
                    out.resize(32768);
                    bool failed = false;
                    size_t n = stream->read_body(out.data(), out.size(), failed);
                    if (failed || n == 0) {
                        out.clear();
                        return false;
                    }
                    out.resize(n);
                    return true;
                };
                auto writer = [stream](const uint8_t* data, size_t len) -> bool {
                    return stream->write_body(data, len, false);
                };
                dispatch_generic_vless(std::move(reader), std::move(writer));
                (void)stream->close_write();
                return;
            }
            case xhttp::RequestKindTag::Download: {
                const std::string& sid = cls.classified.session_id;
                auto lane = get_xhttp_lane(sid, /*claiming_download=*/true);
                if (!lane) {
                    (void)stream->send_response_headers(409, resp_headers, true);
                    return;
                }
                if (!stream->send_response_headers(200, resp_headers, false)) {
                    lane->close_session();
                    remove_xhttp_lane(sid, lane);
                    return;
                }
                {
                    std::lock_guard<std::mutex> lock(lane->mutex);
                    lane->down_stream = stream;
                }
                auto reader = [lane](std::vector<uint8_t>& out) -> bool {
                    return lane->read_uplink_chunk(out);
                };
                auto writer = [lane](const uint8_t* data, size_t len) -> bool {
                    return lane->write_downlink(data, len);
                };
                dispatch_generic_vless(std::move(reader), std::move(writer));
                lane->close_session();
                remove_xhttp_lane(sid, lane);
                return;
            }
            case xhttp::RequestKindTag::StreamUp: {
                const std::string& sid = cls.classified.session_id;
                auto lane = get_xhttp_lane(sid, /*claiming_download=*/false);
                if (!lane || !lane->attach_stream_up(stream)) {
                    (void)stream->send_response_headers(409, resp_headers, true);
                    return;
                }
                if (!stream->send_response_headers(200, resp_headers, false)) {
                    lane->close_session();
                    return;
                }
                lane->wait_until_closed();
                (void)stream->close_write();
                return;
            }
            case xhttp::RequestKindTag::PacketUp: {
                const std::string& sid = cls.classified.session_id;
                auto body = stream->read_all_body(16 * 1024 * 1024);
                if (!body.has_value()) {
                    (void)stream->send_response_headers(400, resp_headers, true);
                    return;
                }
                auto lane = get_xhttp_lane(sid, /*claiming_download=*/false);
                if (!lane || !lane->push_packet(cls.classified.seq, std::move(*body))) {
                    (void)stream->send_response_headers(409, resp_headers, true);
                    return;
                }
                (void)stream->send_response_headers(200, resp_headers, true);
                return;
            }
        }
    }

    void handle_connection(int fd) {
        int dest = dial_tcp_endpoint(dest_host, dest_port, node_resolver());
        if (dest < 0) return;
        struct FdCloser {
            int fd{-1};
            ~FdCloser() {
                if (fd >= 0) ::close(fd);
            }
            void close_now() {
                if (fd >= 0) {
                    ::close(fd);
                    fd = -1;
                }
            }
        } dest_guard{dest};

        // 1. Read client's initial bytes, checking for a REALITY ClientHello
        //    and falling back immediately to `dest` on non-TLS active probes.
        std::vector<uint8_t> first_flight;
        reality::ClientHello hello;
        reality::HelloParseStatus parse_status = reality::HelloParseStatus::NeedMore;

        auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::milliseconds(kInitialReadTimeoutMs);
        while (parse_status == reality::HelloParseStatus::NeedMore) {
            auto now = std::chrono::steady_clock::now();
            if (now >= deadline) break;
            int rem_ms = static_cast<int>(
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
            pollfd pfd{fd, POLLIN, 0};
            int pr = ::poll(&pfd, 1, std::max(1, rem_ms));
            if (pr < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (pr == 0) break;

            uint8_t chunk[16 * 1024];
            ssize_t n = ::recv(fd, chunk, sizeof(chunk), 0);
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (n == 0) break;
            first_flight.insert(first_flight.end(), chunk, chunk + n);
            if (first_flight.size() > 64 * 1024) {
                parse_status = reality::HelloParseStatus::Invalid;
                break;
            }
            parse_status = reality::try_parse_client_hello(
                first_flight.data(), first_flight.size(), hello);
        }

        if (first_flight.empty()) return;

        if (parse_status != reality::HelloParseStatus::Ok) {
            if (write_all_fd(dest, first_flight.data(), first_flight.size())) {
                fallback_relay(fd, dest);
            }
            return;
        }

        // Tee the ClientHello record(s) to `dest`.
        if (!write_all_fd(dest, first_flight.data(), hello.wire_consumed)) {
            return;
        }

        std::array<uint8_t, reality::kAuthKeyLength> auth_key{};
        if (!authenticate_reality(hello, auth_key)) {
            if (hello.wire_consumed < first_flight.size()) {
                if (!write_all_fd(dest, first_flight.data() + hello.wire_consumed,
                                  first_flight.size() - hello.wire_consumed)) {
                    return;
                }
            }
            fallback_relay(fd, dest);
            return;
        }

        // 2. Authenticated REALITY TLS 1.3 handshake.
        size_t wire_consumed = hello.wire_consumed;
        auto engine =
            std::make_shared<reality::SessionEngine>(private_key, std::move(hello), auth_key);
        if (is_xhttp) {
            engine->set_alpn({"h2"}, /*require_if_offered=*/true);
        } else {
            engine->set_alpn({"h2", "http/1.1"}, /*require_if_offered=*/false);
        }
        if (wire_consumed < first_flight.size()) {
            engine->seed_client_wire(first_flight.data() + wire_consumed,
                                     first_flight.size() - wire_consumed);
        }

        std::vector<uint8_t> captured_dest;
        auto outcome = engine->run_ex(fd, dest, captured_dest);
        if (outcome == reality::HandshakeOutcome::ForwardDest) {
            if (!captured_dest.empty() &&
                !write_all_fd(fd, captured_dest.data(), captured_dest.size())) {
                return;
            }
            if (wire_consumed < first_flight.size() &&
                !write_all_fd(dest, first_flight.data() + wire_consumed,
                              first_flight.size() - wire_consumed)) {
                return;
            }
            fallback_relay(fd, dest);
            return;
        }
        if (outcome != reality::HandshakeOutcome::Ok) {
            return;
        }
        dest_guard.close_now();

        // 3. Transport dispatch: XHTTP (H2) vs TCP (XTLS-Vision / UDP).
        if (is_xhttp) {
            xhttp::ByteTransport h2_io;
            h2_io.read_chunk = [engine, fd](std::vector<uint8_t>& out) -> bool {
                return engine->read_client_into(fd, out);
            };
            h2_io.write_all = [engine, fd](const uint8_t* data, size_t len) -> bool {
                return engine->write_client(fd, data, len);
            };
            h2_io.close_transport = [fd]() { ::shutdown(fd, SHUT_RDWR); };

            auto h2_conn = xhttp::H2Connection::create_server(std::move(h2_io));
            if (!h2_conn) return;
            {
                std::lock_guard<std::mutex> lock(active_fds_mutex);
                active_h2_conns.push_back(h2_conn);
            }

            auto self = shared_from_this();
            std::vector<std::thread> workers;
            while (!stopping.load(std::memory_order_relaxed)) {
                auto stream = h2_conn->accept_stream();
                if (!stream) break;
                workers.emplace_back([self, stream]() { self->serve_xhttp_stream(stream); });
            }
            h2_conn->shutdown();
            for (auto& t : workers) {
                if (t.joinable()) t.join();
            }
            return;
        }

        // TCP / RAW carrier: read VLESS request header over outer TLS 1.3.
        std::vector<uint8_t> req_buf;
        std::vector<uint8_t> rec_scratch;
        vl::Request request;
        size_t consumed = 0;
        for (;;) {
            auto st = vl::try_parse_request(req_buf.data(), req_buf.size(),
                                            request, consumed);
            if (st == vl::ParseStatus::Ok) break;
            if (st == vl::ParseStatus::Invalid || req_buf.size() > 1024) return;
            if (!engine->read_client_into(fd, rec_scratch)) return;
            req_buf.insert(req_buf.end(), rec_scratch.begin(), rec_scratch.end());
        }

        std::string email;
        bool use_vision = false;
        if (!lookup_account(request, email, use_vision)) {
            return;
        }

        const uint8_t* tail = req_buf.data() + consumed;
        size_t tail_len = req_buf.size() - consumed;

        if (request.command == vl::CommandUdp) {
            auto reader = [engine, fd](std::vector<uint8_t>& out) -> bool {
                return engine->read_client_into(fd, out);
            };
            auto writer = [engine, fd](const uint8_t* data, size_t len) -> bool {
                return engine->write_client(fd, data, len);
            };
            auto stream = std::make_shared<VlessServerGenericStream>(
                std::move(reader), std::move(writer), /*is_udp=*/true, tail, tail_len);
            Handoff flow{tag, email,
                         Destination{request.host, request.port, Transport::Udp},
                         stream};
            (void)outbound.dispatch_node(std::move(flow), stats);
            return;
        }

        if (request.command == vl::CommandMux) {
            auto carrier = std::make_shared<VlessServerTcpStream>(
                fd, engine, request.user_id, use_vision, tail, tail_len);
            serve_mux_carrier(std::move(carrier), email);
            return;
        }

        auto stream = std::make_shared<VlessServerTcpStream>(
            fd, engine, request.user_id, use_vision, tail, tail_len);
        Handoff flow{tag, email,
                     Destination{request.host, request.port, Transport::Tcp},
                     stream};
        (void)outbound.dispatch_node(std::move(flow), stats);
    }
};

// ============================================================ VlessInbound ==

VlessInbound::VlessInbound(std::string tag, Outbound& outbound, Stats& stats)
    : impl_(std::make_shared<Impl>(std::move(tag), outbound, stats)) {}

VlessInbound::~VlessInbound() {
    impl_->stopping.store(true);
    if (impl_->listen_fd >= 0) {
        ::shutdown(impl_->listen_fd, SHUT_RDWR);
        ::close(impl_->listen_fd);
        impl_->listen_fd = -1;
    }
    std::vector<std::shared_ptr<xhttp::H2Connection>> h2s;
    {
        std::lock_guard<std::mutex> lock(impl_->active_fds_mutex);
        for (int fd : impl_->active_fds) {
            ::shutdown(fd, SHUT_RDWR);
        }
        for (auto& w : impl_->active_h2_conns) {
            if (auto sp = w.lock()) h2s.push_back(std::move(sp));
        }
    }
    for (auto& h2 : h2s) h2->shutdown();
    {
        std::lock_guard<std::mutex> lock(impl_->sessions_mutex);
        for (auto& [_, lane] : impl_->xhttp_sessions) {
            lane->close_session();
        }
        impl_->xhttp_sessions.clear();
    }
    if (impl_->accept_thread.joinable()) {
        impl_->accept_thread.join();
    }
}

uint16_t VlessInbound::bound_port() const { return impl_->bound_port; }

bool VlessInbound::add_user(const VlessAccount& account) {
    auto uuid = vl::parse_uuid(account.id);
    if (!uuid.has_value() || account.email.empty()) return false;
    if (!account.flow.empty() && !is_vision_flow_name(account.flow)) {
        return false;
    }
    auto key = vl::auth_uuid_key(*uuid);
    std::lock_guard<std::mutex> lock(impl_->users_mutex);
    auto existing = impl_->accounts.find(key);
    if (existing != impl_->accounts.end() && existing->second.email != account.email) {
        return false;  // distinct emails cannot share the same auth UUID
    }
    for (auto it = impl_->accounts.begin(); it != impl_->accounts.end();) {
        it = (it->second.email == account.email) ? impl_->accounts.erase(it)
                                                 : std::next(it);
    }
    impl_->accounts[key] = account;
    return true;
}

bool VlessInbound::remove_user(const std::string& email) {
    std::lock_guard<std::mutex> lock(impl_->users_mutex);
    bool removed = false;
    for (auto it = impl_->accounts.begin(); it != impl_->accounts.end();) {
        if (it->second.email == email) {
            it = impl_->accounts.erase(it);
            removed = true;
        } else {
            ++it;
        }
    }
    return removed;
}

bool VlessInbound::listen(const std::string& address, uint16_t port,
                          const std::string& private_key_b64,
                          const std::set<std::string>& server_names,
                          const std::set<std::array<uint8_t, 8>>& short_ids,
                          const std::string& dest_host, uint16_t dest_port) {
    return listen_ex(address, port, private_key_b64, server_names, short_ids,
                     dest_host, dest_port, VlessListenOptions{});
}

bool VlessInbound::listen_ex(const std::string& address, uint16_t port,
                             const std::string& private_key_b64,
                             const std::set<std::string>& server_names,
                             const std::set<std::array<uint8_t, 8>>& short_ids,
                             const std::string& dest_host, uint16_t dest_port,
                             const VlessListenOptions& options) {
    if (impl_->listen_fd >= 0) return false;
    auto key = reality::parse_private_key(private_key_b64);
    if (!key.has_value()) return false;
    if (server_names.empty() || dest_host.empty() || dest_port == 0) return false;

    std::string net = ascii_lower(options.network);
    if (net.empty()) net = "tcp";
    bool xhttp_mode = false;
    if (net == "tcp" || net == "raw") {
        xhttp_mode = false;
    } else if (net == "xhttp" || net == "splithttp") {
        xhttp_mode = true;
    } else {
        return false;
    }

    std::string xmode = ascii_lower(options.xhttp_mode);
    if (xmode.empty()) xmode = "auto";
    if (xhttp_mode && xmode != "auto" && xmode != "stream-one" &&
        xmode != "stream-up" && xmode != "packet-up") {
        return false;
    }

    impl_->private_key = *key;
    impl_->server_names = server_names;
    impl_->short_ids = short_ids.empty()
                           ? std::set<std::array<uint8_t, 8>>{std::array<uint8_t, 8>{}}
                           : short_ids;
    impl_->dest_host = dest_host;
    impl_->dest_port = dest_port;
    impl_->options = options;
    impl_->options.network = net;
    impl_->options.xhttp_path = xhttp::normalize_base_path(options.xhttp_path);
    impl_->options.xhttp_mode = xmode;
    impl_->is_xhttp = xhttp_mode;

    std::string bind_ip = strip_brackets(address);
    sockaddr_storage ss{};
    socklen_t ss_len = 0;
    int family = 0;

    in_addr a4{};
    in6_addr a6{};
    if (::inet_pton(AF_INET, bind_ip.c_str(), &a4) == 1) {
        family = AF_INET;
        auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
        sin->sin_family = AF_INET;
        sin->sin_port = htons(port);
        sin->sin_addr = a4;
        ss_len = sizeof(sockaddr_in);
    } else if (::inet_pton(AF_INET6, bind_ip.c_str(), &a6) == 1) {
        family = AF_INET6;
        auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(port);
        sin6->sin6_addr = a6;
        ss_len = sizeof(sockaddr_in6);
    } else {
        return false;
    }

    int lfd = ::socket(family, SOCK_STREAM, 0);
    if (lfd < 0) return false;
    int yes = 1;
    (void)::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    if (family == AF_INET6) {
        (void)::setsockopt(lfd, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof(yes));
    }
    if (::bind(lfd, reinterpret_cast<const sockaddr*>(&ss), ss_len) < 0 ||
        ::listen(lfd, 128) < 0) {
        ::close(lfd);
        return false;
    }

    sockaddr_storage bound{};
    socklen_t blen = sizeof(bound);
    if (::getsockname(lfd, reinterpret_cast<sockaddr*>(&bound), &blen) == 0) {
        impl_->bound_port = ntohs(
            family == AF_INET ? reinterpret_cast<sockaddr_in*>(&bound)->sin_port
                              : reinterpret_cast<sockaddr_in6*>(&bound)->sin6_port);
    }

    impl_->listen_fd = lfd;
    impl_->stopping.store(false);
    auto self = impl_;
    impl_->accept_thread = std::thread([self]() { self->serve(); });
    return true;
}

// ====================================================== make_vless_landing ==

namespace {

// Client-side TCP/Vision/UDP stream over REALITY TLS 1.3 (`ClientSessionEngine`).
class VlessClientTcpStream : public InboundStream {
public:
    VlessClientTcpStream(int fd, std::shared_ptr<reality::ClientSessionEngine> engine,
                         const std::array<uint8_t, 16>& user_uuid, bool use_vision,
                         bool is_udp)
        : fd_(fd),
          engine_(std::move(engine)),
          vision_(user_uuid),
          use_vision_(use_vision),
          is_udp_(is_udp) {}

    ~VlessClientTcpStream() override {
        if (fd_ >= 0) {
            ::shutdown(fd_, SHUT_RDWR);
            ::close(fd_);
            fd_ = -1;
        }
    }

    int splice_read_fd() const override {
        if (!is_udp_ && fd_ >= 0 &&
            response_parsed_.load(std::memory_order_acquire) &&
            outer_read_direct_.load(std::memory_order_acquire) &&
            !has_pending_.load(std::memory_order_acquire)) {
            return fd_;
        }
        return -1;
    }

    int splice_write_fd() const override {
        if (!is_udp_ && fd_ >= 0 &&
            outer_write_direct_.load(std::memory_order_acquire)) {
            return fd_;
        }
        return -1;
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        if (capacity == 0) return 0;

        if (is_udp_) {
            return read_udp_datagram(buffer, capacity);
        }

        for (;;) {
            if (use_vision_ && vision_.has_plain()) {
                size_t take = vision_.pop_plain(buffer, capacity);
                refresh_has_pending();
                return take;
            }
            if (raw_pending_pos_ < raw_pending_.size()) {
                size_t take = pop_raw_pending(buffer, capacity);
                refresh_has_pending();
                return take;
            }

            if (outer_read_direct_.load(std::memory_order_acquire)) {
                for (;;) {
                    ssize_t n = ::recv(fd_, buffer, capacity, 0);
                    if (n < 0) {
                        if (errno == EINTR) continue;
                        return 0;
                    }
                    return static_cast<size_t>(n);
                }
            }

            if (!engine_->read_server_into(fd_, read_record_scratch_)) return 0;

            const uint8_t* payload = read_record_scratch_.data();
            size_t payload_len = read_record_scratch_.size();
            std::vector<uint8_t> stripped;
            if (!response_parsed_.load(std::memory_order_relaxed)) {
                bool parsed_now = false;
                if (!consume_response_header(payload, payload_len, stripped,
                                             parsed_now, payload, payload_len)) {
                    return 0;
                }
                if (!parsed_now) {
                    refresh_has_pending();
                    continue;
                }
                if (payload_len == 0) {
                    refresh_has_pending();
                    response_parsed_.store(true, std::memory_order_release);
                    continue;
                }
            }

            if (!use_vision_) {
                size_t take = std::min(capacity, payload_len);
                std::memcpy(buffer, payload, take);
                if (payload_len > take) {
                    append_raw_pending(payload + take, payload_len - take);
                }
                refresh_has_pending();
                if (!response_parsed_.load(std::memory_order_relaxed)) {
                    response_parsed_.store(true, std::memory_order_release);
                }
                return take;
            }

            bool switch_read = false;
            vision_.push_wire(payload, payload_len, switch_read);
            if (switch_read) {
                auto unread = engine_->drain_unread_wire();
                append_raw_pending(unread.data(), unread.size());
                read_record_scratch_.clear();
                read_record_scratch_.shrink_to_fit();
                refresh_has_pending();
                if (!response_parsed_.load(std::memory_order_relaxed)) {
                    response_parsed_.store(true, std::memory_order_release);
                }
                outer_read_direct_.store(true, std::memory_order_release);
            } else {
                refresh_has_pending();
                if (!response_parsed_.load(std::memory_order_relaxed)) {
                    response_parsed_.store(true, std::memory_order_release);
                }
            }
        }
    }

    size_t write(const uint8_t* data, size_t length) override {
        std::lock_guard<std::mutex> lock(write_mutex_);
        if (is_udp_) {
            if (length > vl::kMaxUdpPayload) return length;
            udp_write_scratch_.resize(2 + length);
            udp_write_scratch_[0] = static_cast<uint8_t>(length >> 8);
            udp_write_scratch_[1] = static_cast<uint8_t>(length & 0xFF);
            if (data != nullptr && length > 0) {
                std::memcpy(udp_write_scratch_.data() + 2, data, length);
            }
            return engine_->write_server(fd_, udp_write_scratch_.data(),
                                         udp_write_scratch_.size())
                       ? length
                       : 0;
        }

        if (length == 0) return 0;
        if (outer_write_direct_.load(std::memory_order_relaxed)) {
            return write_all_fd(fd_, data, length) ? length : 0;
        }

        if (!use_vision_ || !vision_.writer_is_padding()) {
            return engine_->write_server(fd_, data, length) ? length : 0;
        }

        bool switch_write = false;
        std::vector<uint8_t> framed = vision_.seal_write(data, length, switch_write);
        if (!engine_->write_server(fd_, framed.data(), framed.size())) {
            return 0;
        }
        if (switch_write) {
            outer_write_direct_.store(true, std::memory_order_release);
        }
        return length;
    }

    void close_write() override {
        std::lock_guard<std::mutex> lock(write_mutex_);
        if (write_closed_) return;
        write_closed_ = true;
        if (!is_udp_ && fd_ >= 0) {
            ::shutdown(fd_, SHUT_WR);
        }
    }

private:
    void refresh_has_pending() noexcept {
        const bool pending = (use_vision_ && vision_.has_plain()) ||
                             (raw_pending_pos_ < raw_pending_.size()) ||
                             !resp_buf_.empty();
        has_pending_.store(pending, std::memory_order_release);
    }

    void append_raw_pending(const uint8_t* src, size_t len) {
        if (len == 0 || src == nullptr) return;
        if (raw_pending_pos_ >= raw_pending_.size()) {
            raw_pending_.clear();
            raw_pending_pos_ = 0;
        } else if (raw_pending_pos_ >= 32768 &&
                   raw_pending_pos_ >= (raw_pending_.size() - raw_pending_pos_)) {
            size_t rem = raw_pending_.size() - raw_pending_pos_;
            std::memmove(raw_pending_.data(),
                         raw_pending_.data() + raw_pending_pos_, rem);
            raw_pending_.resize(rem);
            raw_pending_pos_ = 0;
        }
        size_t old = raw_pending_.size();
        raw_pending_.resize(old + len);
        std::memcpy(raw_pending_.data() + old, src, len);
    }

    size_t pop_raw_pending(uint8_t* dst, size_t capacity) {
        size_t avail = raw_pending_.size() - raw_pending_pos_;
        if (avail == 0 || capacity == 0) return 0;
        size_t take = std::min(capacity, avail);
        std::memcpy(dst, raw_pending_.data() + raw_pending_pos_, take);
        raw_pending_pos_ += take;
        if (raw_pending_pos_ >= raw_pending_.size()) {
            raw_pending_.clear();
            raw_pending_pos_ = 0;
            if (raw_pending_.capacity() > 262144) {
                raw_pending_.shrink_to_fit();
            }
        } else if (raw_pending_pos_ >= 65536 &&
                   raw_pending_pos_ >= (raw_pending_.size() - raw_pending_pos_)) {
            size_t rem = raw_pending_.size() - raw_pending_pos_;
            std::memmove(raw_pending_.data(),
                         raw_pending_.data() + raw_pending_pos_, rem);
            raw_pending_.resize(rem);
            raw_pending_pos_ = 0;
        }
        return take;
    }

    bool consume_response_header(const uint8_t* data, size_t len,
                                 std::vector<uint8_t>& remainder_storage,
                                 bool& parsed_now,
                                 const uint8_t*& out_ptr, size_t& out_len) {
        parsed_now = false;
        if (resp_buf_.empty()) {
            size_t consumed = 0;
            auto st = vl::try_parse_response(data, len, consumed);
            if (st == vl::ParseStatus::Invalid) return false;
            if (st == vl::ParseStatus::NeedMore) {
                if (len > 512) return false;
                resp_buf_.assign(data, data + len);
                return true;
            }
            parsed_now = true;
            out_ptr = data + consumed;
            out_len = len - consumed;
            return true;
        }

        resp_buf_.insert(resp_buf_.end(), data, data + len);
        size_t consumed = 0;
        auto st = vl::try_parse_response(resp_buf_.data(), resp_buf_.size(), consumed);
        if (st == vl::ParseStatus::Invalid) return false;
        if (st == vl::ParseStatus::NeedMore) {
            return resp_buf_.size() <= 512;
        }
        parsed_now = true;
        remainder_storage.assign(resp_buf_.begin() + static_cast<ptrdiff_t>(consumed),
                                 resp_buf_.end());
        resp_buf_.clear();
        resp_buf_.shrink_to_fit();
        out_ptr = remainder_storage.data();
        out_len = remainder_storage.size();
        return true;
    }

    size_t read_udp_datagram(uint8_t* buffer, size_t capacity) {
        for (;;) {
            size_t avail = raw_pending_.size() - raw_pending_pos_;
            if (response_parsed_.load(std::memory_order_relaxed) && avail >= 2) {
                const uint8_t* hdr = raw_pending_.data() + raw_pending_pos_;
                size_t pkt_len = (size_t(hdr[0]) << 8) | hdr[1];
                if (avail >= 2 + pkt_len) {
                    if (pkt_len == 0) {
                        raw_pending_pos_ += 2;
                        continue;
                    }
                    size_t take = std::min(capacity, pkt_len);
                    std::memcpy(buffer, hdr + 2, take);
                    raw_pending_pos_ += 2 + pkt_len;
                    if (raw_pending_pos_ >= raw_pending_.size()) {
                        raw_pending_.clear();
                        raw_pending_pos_ = 0;
                    } else if (raw_pending_pos_ >= 65536 &&
                               raw_pending_pos_ >=
                                   (raw_pending_.size() - raw_pending_pos_)) {
                        size_t rem = raw_pending_.size() - raw_pending_pos_;
                        std::memmove(raw_pending_.data(),
                                     raw_pending_.data() + raw_pending_pos_, rem);
                        raw_pending_.resize(rem);
                        raw_pending_pos_ = 0;
                    }
                    return take;
                }
            }

            if (!engine_->read_server_into(fd_, read_record_scratch_)) return 0;

            if (!response_parsed_.load(std::memory_order_relaxed)) {
                std::vector<uint8_t> rem_storage;
                bool parsed_now = false;
                const uint8_t* rem_ptr = nullptr;
                size_t rem_len = 0;
                if (!consume_response_header(read_record_scratch_.data(),
                                             read_record_scratch_.size(),
                                             rem_storage, parsed_now,
                                             rem_ptr, rem_len)) {
                    return 0;
                }
                if (parsed_now) {
                    append_raw_pending(rem_ptr, rem_len);
                    response_parsed_.store(true, std::memory_order_release);
                }
            } else {
                append_raw_pending(read_record_scratch_.data(),
                                   read_record_scratch_.size());
            }
        }
    }

    int fd_{-1};
    std::shared_ptr<reality::ClientSessionEngine> engine_;
    vision::VisionCodec vision_;
    bool use_vision_{true};
    bool is_udp_{false};

    std::atomic<bool> response_parsed_{false};
    std::vector<uint8_t> resp_buf_;
    std::vector<uint8_t> raw_pending_;
    size_t raw_pending_pos_{0};
    std::vector<uint8_t> read_record_scratch_;
    std::atomic<bool> has_pending_{false};
    std::atomic<bool> outer_read_direct_{false};

    std::mutex write_mutex_;
    std::vector<uint8_t> udp_write_scratch_;
    std::atomic<bool> outer_write_direct_{false};
    bool write_closed_{false};
};

// Holds one client REALITY + H2 connection and its underlying TCP fd.
struct ClientH2Holder {
    int fd{-1};
    std::shared_ptr<reality::ClientSessionEngine> engine;
    std::shared_ptr<xhttp::H2Connection> h2;

    ~ClientH2Holder() {
        if (h2) h2->shutdown();
        if (fd >= 0) {
            ::shutdown(fd, SHUT_RDWR);
            ::close(fd);
            fd = -1;
        }
    }
};

class VlessClientXhttpStream : public InboundStream {
public:
    VlessClientXhttpStream(std::vector<std::shared_ptr<ClientH2Holder>> holders,
                           std::shared_ptr<xhttp::H2Stream> down_stream,
                           std::function<bool(const uint8_t*, size_t)> write_fn,
                           std::function<void()> close_up_fn,
                           bool is_udp)
        : holders_(std::move(holders)),
          down_stream_(std::move(down_stream)),
          write_fn_(std::move(write_fn)),
          close_up_fn_(std::move(close_up_fn)),
          is_udp_(is_udp) {}

    ~VlessClientXhttpStream() override {
        if (close_up_fn_) close_up_fn_();
        if (down_stream_) down_stream_->cancel();
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        if (capacity == 0) return 0;

        for (;;) {
            if (response_parsed_) {
                if (!is_udp_) {
                    if (!pending_.empty()) {
                        return pending_.pop(buffer, capacity);
                    }
                    bool failed = false;
                    size_t n = down_stream_->read_body(buffer, capacity, failed);
                    return failed ? 0 : n;
                }
                if (pending_.size() >= 2) {
                    const uint8_t* hdr = pending_.data();
                    size_t pkt_len = (size_t(hdr[0]) << 8) | hdr[1];
                    if (pending_.size() >= 2 + pkt_len) {
                        if (pkt_len == 0) {
                            pending_.consume(2);
                            continue;
                        }
                        size_t take = std::min(capacity, pkt_len);
                        std::memcpy(buffer, hdr + 2, take);
                        pending_.consume(2 + pkt_len);
                        return take;
                    }
                }
            }

            if (!headers_checked_) {
                auto st = down_stream_->wait_response_status();
                if (!st.has_value() || *st != 200) return 0;
                headers_checked_ = true;
            }

            read_scratch_.resize(32768);
            bool failed = false;
            size_t n = down_stream_->read_body(read_scratch_.data(),
                                               read_scratch_.size(), failed);
            if (failed || n == 0) return 0;

            if (!response_parsed_) {
                resp_buf_.insert(resp_buf_.end(), read_scratch_.data(),
                                 read_scratch_.data() + n);
                size_t consumed = 0;
                auto pst =
                    vl::try_parse_response(resp_buf_.data(), resp_buf_.size(), consumed);
                if (pst == vl::ParseStatus::Invalid) return 0;
                if (pst == vl::ParseStatus::NeedMore) {
                    if (resp_buf_.size() > 512) return 0;
                    continue;
                }
                response_parsed_ = true;
                pending_.append(resp_buf_.data() + consumed,
                                resp_buf_.size() - consumed);
                resp_buf_.clear();
                resp_buf_.shrink_to_fit();
                if (!is_udp_) {
                    read_scratch_.clear();
                    read_scratch_.shrink_to_fit();
                }
            } else {
                pending_.append(read_scratch_.data(), n);
            }
        }
    }

    size_t write(const uint8_t* data, size_t length) override {
        std::lock_guard<std::mutex> lock(write_mutex_);
        if (is_udp_) {
            if (length > vl::kMaxUdpPayload) return length;
            udp_write_scratch_.resize(2 + length);
            udp_write_scratch_[0] = static_cast<uint8_t>(length >> 8);
            udp_write_scratch_[1] = static_cast<uint8_t>(length & 0xFF);
            if (data != nullptr && length > 0) {
                std::memcpy(udp_write_scratch_.data() + 2, data, length);
            }
            return (write_fn_ &&
                    write_fn_(udp_write_scratch_.data(), udp_write_scratch_.size()))
                       ? length
                       : 0;
        }
        if (length == 0) return 0;
        return (write_fn_ && write_fn_(data, length)) ? length : 0;
    }

    void close_write() override {
        std::lock_guard<std::mutex> lock(write_mutex_);
        if (close_up_fn_) {
            auto fn = std::move(close_up_fn_);
            fn();
        }
    }

private:
    std::vector<std::shared_ptr<ClientH2Holder>> holders_;
    std::shared_ptr<xhttp::H2Stream> down_stream_;
    std::function<bool(const uint8_t*, size_t)> write_fn_;
    std::function<void()> close_up_fn_;
    bool is_udp_{false};

    bool headers_checked_{false};
    bool response_parsed_{false};
    std::vector<uint8_t> resp_buf_;
    std::vector<uint8_t> read_scratch_;
    ContiguousByteBuffer pending_;
    std::mutex write_mutex_;
    std::vector<uint8_t> udp_write_scratch_;
};

// Client-side XUDP (`CommandMux = 0x03`) wrapper over a Vision TCP carrier,
// required when dialing UDP to an Xray VLESS+XTLS-Vision server.
class VlessClientXudpStream : public InboundStream {
public:
    VlessClientXudpStream(std::shared_ptr<InboundStream> carrier, Destination target)
        : carrier_(std::move(carrier)), target_(std::move(target)) {}

    size_t read(uint8_t* buffer, size_t capacity) override {
        if (capacity == 0 || !carrier_) return 0;
        uint8_t tmp[16384];
        for (;;) {
            vl::MuxFrame frame;
            size_t used = 0;
            auto st = vl::try_decode_mux_frame(rx_buf_.data() + rx_pos_,
                                               rx_buf_.size() - rx_pos_, frame, used);
            if (st == vl::ParseStatus::Invalid) return 0;
            if (st == vl::ParseStatus::NeedMore) {
                if (rx_pos_ > 0) {
                    rx_buf_.erase(rx_buf_.begin(),
                                  rx_buf_.begin() + static_cast<ptrdiff_t>(rx_pos_));
                    rx_pos_ = 0;
                }
                if (rx_buf_.size() > (1u << 18)) return 0;
                size_t n = carrier_->read(tmp, sizeof(tmp));
                if (n == 0) return 0;
                rx_buf_.insert(rx_buf_.end(), tmp, tmp + n);
                continue;
            }
            rx_pos_ += used;
            if (frame.status == vl::kMuxStatusKeepAlive) continue;
            if (frame.status == vl::kMuxStatusEnd) return 0;
            if ((frame.option & vl::kMuxOptionData) != 0 && !frame.payload.empty()) {
                size_t take = std::min(capacity, frame.payload.size());
                std::memcpy(buffer, frame.payload.data(), take);
                return take;
            }
        }
    }

    size_t write(const uint8_t* data, size_t length) override {
        if (!carrier_) return 0;
        if (length > 7526) return length;  // Xray XUDP limit: 8192 - 666
        std::lock_guard<std::mutex> lock(tx_mutex_);
        vl::MuxFrame f;
        f.id = 0;
        f.status = sent_new_ ? vl::kMuxStatusKeep : vl::kMuxStatusNew;
        f.option = vl::kMuxOptionData;
        f.network = vl::kMuxNetUdp;
        f.port = target_.port;
        f.host = target_.host;
        f.has_target = true;
        if (data != nullptr && length > 0) {
            f.payload.assign(data, data + length);
        }
        auto wire = vl::encode_mux_frame(f);
        if (!wire.has_value()) return 0;
        if (carrier_->write(wire->data(), wire->size()) != wire->size()) return 0;
        sent_new_ = true;
        return length;
    }

private:
    std::shared_ptr<InboundStream> carrier_;
    Destination target_;
    std::vector<uint8_t> rx_buf_;
    size_t rx_pos_{0};
    std::mutex tx_mutex_;
    bool sent_new_{false};
};

}  // namespace

LandFn make_vless_landing(VlessLandingConfig config) {
    return [cfg = std::move(config)](const Destination& destination)
               -> std::shared_ptr<InboundStream> {
        if (cfg.address.empty() || cfg.port == 0 || destination.port == 0 ||
            destination.host.empty()) {
            return nullptr;
        }

        auto user_uuid = vl::parse_uuid(cfg.uuid);
        auto server_pub = reality::parse_private_key(cfg.public_key);
        auto short_id = reality::parse_short_id(cfg.short_id);
        if (!user_uuid.has_value() || !server_pub.has_value() || !short_id.has_value()) {
            return nullptr;
        }

        std::string net = ascii_lower(cfg.network);
        if (net.empty()) net = "tcp";
        bool is_xhttp = (net == "xhttp" || net == "splithttp");
        bool is_tcp = (net == "tcp" || net == "raw");
        if (!is_xhttp && !is_tcp) return nullptr;

        bool cfg_vision = is_vision_flow_name(cfg.flow);
        if (!cfg.flow.empty() && !cfg_vision) return nullptr;
        if (is_xhttp && !cfg.flow.empty()) return nullptr;

        bool is_udp = (destination.transport == Transport::Udp);
        if (is_udp && cfg.flow == "xtls-rprx-vision" && destination.port == 443) {
            return nullptr;  // UDP/443 requires -udp443 suffix under Vision
        }
        // Under TCP Vision, Xray requires XUDP (`CommandMux = 0x03`) with Vision framing for UDP!
        bool use_xudp_mux = is_tcp && is_udp && cfg_vision;
        bool wire_vision = is_tcp && cfg_vision;

        vl::Request req;
        req.user_id = *user_uuid;
        req.command = use_xudp_mux ? vl::CommandMux : (is_udp ? vl::CommandUdp : vl::CommandTcp);
        req.host = destination.host;
        req.port = destination.port;
        req.flow = wire_vision ? "xtls-rprx-vision" : "";
        auto req_wire = vl::encode_request(req);
        if (!req_wire.has_value()) return nullptr;

        std::string sni = cfg.server_name.empty() ? strip_brackets(cfg.address)
                                                  : cfg.server_name;

        auto open_reality_conn = [&](const std::vector<std::string>& alpn)
            -> std::pair<int, std::shared_ptr<reality::ClientSessionEngine>> {
            int fd = dial_tcp_endpoint(cfg.address, cfg.port, cfg.dns);
            if (fd < 0) return {-1, nullptr};
            auto offer = reality::build_client_offer(*server_pub, *short_id, sni, alpn,
                                                     unix_now());
            if (!offer.has_value()) {
                ::close(fd);
                return {-1, nullptr};
            }
            auto eng = std::make_shared<reality::ClientSessionEngine>(std::move(*offer));
            if (!eng->handshake(fd)) {
                ::close(fd);
                return {-1, nullptr};
            }
            return {fd, std::move(eng)};
        };

        if (is_tcp) {
            auto [fd, eng] = open_reality_conn({"h2", "http/1.1"});
            if (fd < 0 || !eng) return nullptr;
            if (!eng->write_server(fd, req_wire->data(), req_wire->size())) {
                ::close(fd);
                return nullptr;
            }
            if (use_xudp_mux) {
                auto carrier = std::make_shared<VlessClientTcpStream>(
                    fd, std::move(eng), *user_uuid, /*use_vision=*/true, /*is_udp=*/false);
                return std::make_shared<VlessClientXudpStream>(std::move(carrier), destination);
            }
            return std::make_shared<VlessClientTcpStream>(fd, std::move(eng), *user_uuid,
                                                          wire_vision, is_udp);
        }

        // XHTTP over REALITY + HTTP/2:
        auto open_h2_holder = [&]() -> std::shared_ptr<ClientH2Holder> {
            auto [fd, eng] = open_reality_conn({"h2"});
            if (fd < 0 || !eng) return nullptr;
            if (!eng->negotiated_alpn().empty() && eng->negotiated_alpn() != "h2") {
                ::close(fd);
                return nullptr;
            }
            auto holder = std::make_shared<ClientH2Holder>();
            holder->fd = fd;
            holder->engine = eng;

            xhttp::ByteTransport bio;
            bio.read_chunk = [eng, fd](std::vector<uint8_t>& out) -> bool {
                return eng->read_server_into(fd, out);
            };
            bio.write_all = [eng, fd](const uint8_t* data, size_t len) -> bool {
                return eng->write_server(fd, data, len);
            };
            bio.close_transport = [fd]() { ::shutdown(fd, SHUT_RDWR); };

            holder->h2 = xhttp::H2Connection::create_client(std::move(bio));
            if (!holder->h2) return nullptr;
            return holder;
        };

        std::string xmode = ascii_lower(cfg.xhttp_mode);
        if (xmode.empty() || xmode == "auto") xmode = "stream-one";

        std::string base = xhttp::normalize_base_path(cfg.xhttp_path);
        std::string slash_prefix = (base == "/") ? "/" : (base + "/");

        if (xmode == "stream-one") {
            auto holder = open_h2_holder();
            if (!holder) return nullptr;
            std::string path = slash_prefix + "?x_padding=" + xhttp::generate_x_padding();
            xhttp::HeaderList hdrs = {{"content-type", "application/grpc"}};
            auto stream =
                holder->h2->open_stream("POST", "https", sni, path, hdrs, false);
            if (!stream || !stream->write_body(req_wire->data(), req_wire->size(), false)) {
                return nullptr;
            }
            return std::make_shared<VlessClientXhttpStream>(
                std::vector<std::shared_ptr<ClientH2Holder>>{holder}, stream,
                [stream](const uint8_t* d, size_t n) {
                    return stream->write_body(d, n, false);
                },
                [stream]() { (void)stream->close_write(); }, is_udp);
        }

        if (xmode == "stream-up") {
            // Split download (GET) and upload (POST) across two separate REALITY H2
            // connections, matching Xray XMUX split behavior!
            std::string session_id = xhttp::generate_session_uuid();
            auto down_holder = open_h2_holder();
            auto up_holder = open_h2_holder();
            if (!down_holder || !up_holder) return nullptr;

            std::string down_path =
                slash_prefix + session_id + "?x_padding=" + xhttp::generate_x_padding();
            auto down_stream = down_holder->h2->open_stream("GET", "https", sni,
                                                            down_path, {}, true);
            if (!down_stream) return nullptr;

            std::string up_path =
                slash_prefix + session_id + "?x_padding=" + xhttp::generate_x_padding();
            xhttp::HeaderList up_hdrs = {{"content-type", "application/grpc"}};
            auto up_stream = up_holder->h2->open_stream("POST", "https", sni, up_path,
                                                        up_hdrs, false);
            if (!up_stream ||
                !up_stream->write_body(req_wire->data(), req_wire->size(), false)) {
                return nullptr;
            }
            auto st = down_stream->wait_response_status();
            if (!st.has_value() || *st != 200) return nullptr;

            return std::make_shared<VlessClientXhttpStream>(
                std::vector<std::shared_ptr<ClientH2Holder>>{down_holder, up_holder},
                down_stream,
                [up_stream](const uint8_t* d, size_t n) {
                    return up_stream->write_body(d, n, false);
                },
                [up_stream]() { (void)up_stream->close_write(); }, is_udp);
        }

        if (xmode == "packet-up") {
            std::string session_id = xhttp::generate_session_uuid();
            auto down_holder = open_h2_holder();
            auto up_holder = open_h2_holder();
            if (!down_holder || !up_holder) return nullptr;

            std::string down_path =
                slash_prefix + session_id + "?x_padding=" + xhttp::generate_x_padding();
            auto down_stream = down_holder->h2->open_stream("GET", "https", sni,
                                                            down_path, {}, true);
            if (!down_stream) return nullptr;

            auto send_packet_post = [up_holder, slash_prefix, session_id, sni](
                                        uint64_t seq, const uint8_t* payload,
                                        size_t len) -> bool {
                std::string ppath = slash_prefix + session_id + "/" +
                                    std::to_string(seq) +
                                    "?x_padding=" + xhttp::generate_x_padding();
                xhttp::HeaderList hdrs = {{"content-length", std::to_string(len)}};
                auto ps =
                    up_holder->h2->open_stream("POST", "https", sni, ppath, hdrs, len == 0);
                if (!ps) return false;
                if (len > 0 && !ps->write_body(payload, len, /*end_stream=*/true)) {
                    return false;
                }
                auto status = ps->wait_response_status();
                return status.has_value() && *status == 200;
            };

            if (!send_packet_post(0, req_wire->data(), req_wire->size())) {
                return nullptr;
            }
            auto st = down_stream->wait_response_status();
            if (!st.has_value() || *st != 200) return nullptr;

            auto next_seq = std::make_shared<uint64_t>(1);
            return std::make_shared<VlessClientXhttpStream>(
                std::vector<std::shared_ptr<ClientH2Holder>>{down_holder, up_holder},
                down_stream,
                [send_packet_post, next_seq](const uint8_t* d, size_t n) -> bool {
                    // Chunk large writes into <= 1 MiB POST packets (Xray scMaxEachPostBytes).
                    constexpr size_t kMaxPostPacket = 1024 * 1024;
                    size_t off = 0;
                    while (off < n) {
                        size_t chunk = std::min(kMaxPostPacket, n - off);
                        if (!send_packet_post(*next_seq, d + off, chunk)) {
                            return false;
                        }
                        *next_seq += 1;
                        off += chunk;
                    }
                    return true;
                },
                []() {}, is_udp);
        }

        return nullptr;
    };
}

}  // namespace kerlico
