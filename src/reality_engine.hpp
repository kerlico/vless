#pragma once

/// REALITY TLS 1.3 session engines (Server & Client), following xtls/reality
/// (tls.go, handshake_server_tls13.go, handshake_client_tls13.go):
///
/// Server (`SessionEngine`):
///   1. Reads the real target (`dest`) first TLS flight (ServerHello, CCS,
///      encrypted handshake records, and any coalesced NewSessionTicket).
///      Supports both X25519 (0x001d) and X25519MLKEM768 (0x11ec), and all
///      three TLS 1.3 cipher suites (0x1301, 0x1302, 0x1303).
///   2. Rewrites `dest`'s ServerHello key_share in place with our ephemeral
///      share, constructs a valid X.509 v3 Ed25519 certificate stamped with
///      HMAC-SHA512(auth_key, ed25519_pub), signs CertificateVerify, negotiates
///      ALPN in EncryptedExtensions, pads records to mirror `dest`'s shape,
///      and verifies client Finished (skipping compatibility CCS records).
///   3. Application phase: encrypts/decrypts outer TLS 1.3 ApplicationData
///      records, and provides `drain_unread_wire()` when XTLS-Vision switches
///      to `kCommandDirect` raw TCP splicing.
///
/// Client (`ClientSessionEngine`):
///   1. Sends `ClientHelloOffer`, reads server TLS 1.3 flight, verifies the
///      REALITY Ed25519 HMAC-SHA512 certificate signature against `auth_key`,
///      CertificateVerify, and server Finished, and sends client CCS + Finished.
///   2. Application phase: outer TLS 1.3 ApplicationData read/write +
///      `drain_unread_wire()` for XTLS-Vision `kCommandDirect`.

#include "kerlico/core/fast_containers.hpp"
#include "reality.hpp"
#include "tls13.hpp"
#include "vless.hpp"

#include <array>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace kerlico::vless::reality {

struct Record {
    uint8_t type{};
    std::vector<uint8_t> payload;  // without the 5-byte header
};

std::optional<std::vector<Record>> split_records(const uint8_t* data, size_t length,
                                                 size_t& offset);

enum class HandshakeOutcome : uint8_t {
    Ok,
    ForwardDest,  // dest did not return a usable TLS 1.3 ServerHello; relay captured bytes
    Failed,
};

// Builds a self-signed X.509 v3 Ed25519 DER certificate whose 64-byte
// signatureValue BIT STRING holds `HMAC-SHA512(auth_key, ed25519_pub)`.
std::vector<uint8_t> build_reality_ed25519_cert(
    const std::array<uint8_t, 32>& ed25519_pub,
    const std::array<uint8_t, kAuthKeyLength>& auth_key);

// Verifies a REALITY X.509 DER certificate against `auth_key` and returns the
// server's ephemeral 32-byte Ed25519 public key on match, or nullopt if decoy/invalid.
std::optional<std::array<uint8_t, 32>> verify_reality_ed25519_cert(
    const uint8_t* der, size_t der_len,
    const std::array<uint8_t, kAuthKeyLength>& auth_key);

struct TargetPostHsProfile {
    bool probed{false};
    bool saw_ccs{false};
    std::vector<size_t> post_hs_record_lens;  // wire lengths (5 + payload) of post-handshake NSTs
};

// Best-effort TLS 1.3 probe over an already-connected target socket (does not
// close `dest_fd`) to detect target CCS presence and post-handshake
// NewSessionTicket record lengths within `timeout_ms`.
TargetPostHsProfile probe_target_post_hs(int dest_fd, const std::string& server_name,
                                         int timeout_ms = 3000);

class SessionEngine {
public:
    SessionEngine(std::array<uint8_t, 32> private_key, ClientHello hello,
                  std::array<uint8_t, kAuthKeyLength> auth_key);
    ~SessionEngine();

    // Sets preferred server ALPN list (e.g. {"h2"} for xhttp, {"h2", "http/1.1"} for tcp).
    // When `require_if_offered` is true, fails if client sent ALPNs and none match.
    void set_alpn(std::vector<std::string> preferred, bool require_if_offered);

    // Pre-seeds any wire bytes already read behind the ClientHello record.
    void seed_client_wire(const uint8_t* data, size_t length);

    // Supplies cached post-handshake target profile (CCS + NST record lengths)
    // so dummy post-handshake records mirror the real target after server Finished.
    void set_target_post_hs(const TargetPostHsProfile& profile);

    // Drives the REALITY server handshake against `client_fd` and `dest_fd`.
    HandshakeOutcome run_ex(int client_fd, int dest_fd,
                            std::vector<uint8_t>& captured_dest);
    bool run(int client_fd, int dest_fd);

    const std::string& negotiated_alpn() const;

    // Return one nonempty ApplicationData record or nullopt on EOF,
    // close_notify or error. Retain trailing wire bytes for a Vision switch.
    std::optional<std::vector<uint8_t>> read_client(int client_fd);
    bool read_client_into(int client_fd, std::vector<uint8_t>& out);
    // Zero-copy in-place read: decrypts inside `client_wire_` and returns a
    // view `(out_ptr, out_len)` valid until the next read/drain call on this
    // engine. Returns 1 on data, 0 on EOF/error, -1 on timeout (`timeout_ms >= 0`).
    int read_client_span_timeout(int client_fd, const uint8_t*& out_ptr,
                                 size_t& out_len, int timeout_ms);
    bool read_client_span(int client_fd, const uint8_t*& out_ptr, size_t& out_len);
    // Multi-record coalesced + parallel batch read into `dst[0..cap)` (requires
    // `cap >= 16384` and steady outer-TLS mode where Vision unpad is not pending).
    bool read_client_batch(int client_fd, uint8_t* dst, size_t cap, size_t& out_got);
    // Timed read for protocol sniffing: returns 1 on data, 0 on EOF/error,
    // or -1 on timeout (preserving any unread/partial wire bytes).
    int read_client_into_timeout(int client_fd, std::vector<uint8_t>& out, int timeout_ms);

    // Encrypts `payload` into TLS 1.3 ApplicationData record(s) (<= 16384B each)
    // and writes them atomically to `client_fd`. Thread-safe with `read_client`.
    bool write_client(int client_fd, const uint8_t* payload, size_t length);

    // Zero-copy scatter write: encrypts `prefix[0..prefix_len) || payload[0..length)`
    // directly into TLS 1.3 record(s) via BoringSSL `EVP_AEAD_CTX_sealv` without
    // concatenating them into an intermediate plaintext buffer.
    bool write_client_prefix(int client_fd, const uint8_t* prefix, size_t prefix_len,
                             const uint8_t* payload, size_t length);

    // Zero-copy HTTP/2 DATA batch write: frames `payload[0..length)` into
    // TLS-aligned (<= 16375B payload + 9B H2 header = 16384B) H2 DATA frames
    // and encrypts all records via `EVP_AEAD_CTX_sealv` into a single `::send()`.
    bool write_client_h2_data(int client_fd, uint32_t stream_id,
                              uint8_t final_flags, const uint8_t* payload,
                              size_t length, size_t max_frame_payload);

    // Emits a single encrypted TLS 1.3 warning close_notify alert (24 wire bytes)
    // when outer TLS record framing is active. Idempotent across calls.
    bool send_close_notify(int client_fd, int timeout_ms = 2000);

    // Extracts and clears any raw unread wire bytes buffered after the last
    // decrypted TLS record (called when uplink switches to Vision `kCommandDirect`).
    std::vector<uint8_t> drain_unread_wire();

    // Releases outer TLS AEAD contexts and scratch slabs once both directions
    // have switched to Vision `kCommandDirect` raw TCP splicing.
    void release_direct_buffers() noexcept;

    // Non-blocking event-driven reactor accessors (zero-copy direct pipelines).
    tls13::RecordCipher* app_reader() noexcept;
    tls13::RecordCipher* app_writer() noexcept;
    AlignedRawBuf& client_wire_buf() noexcept;
    size_t& client_wire_head() noexcept;
    size_t& client_wire_tail() noexcept;
    bool peer_closed() const noexcept;
    void set_peer_closed(bool v) noexcept;
    size_t& useless_records() noexcept;
    std::mutex& write_mutex() noexcept;
    AlignedRawBuf& write_scratch() noexcept;
    void touch_io_ms(int64_t ms) noexcept;
    int64_t last_io_ms() const noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

class ClientSessionEngine {
public:
    explicit ClientSessionEngine(ClientHelloOffer offer);
    ~ClientSessionEngine();

    // Verify the REALITY certificate, CertificateVerify and Finished before
    // sending CCS and Finished. A connection to the fallback target fails authentication.
    bool handshake(int fd);

    const std::string& negotiated_alpn() const;

    // Application phase: decrypts one non-empty ApplicationData record from `fd`.
    std::optional<std::vector<uint8_t>> read_server(int fd);
    bool read_server_into(int fd, std::vector<uint8_t>& out);
    bool read_server_span(int fd, const uint8_t*& out_ptr, size_t& out_len);
    bool read_server_batch(int fd, uint8_t* dst, size_t cap, size_t& out_got);

    // Encrypts `payload` into TLS 1.3 ApplicationData record(s) and writes to `fd`.
    // Thread-safe with `read_server`.
    bool write_server(int fd, const uint8_t* payload, size_t length);
    bool write_server_prefix(int fd, const uint8_t* prefix, size_t prefix_len,
                             const uint8_t* payload, size_t length);
    bool write_server_h2_data(int fd, uint32_t stream_id, uint8_t final_flags,
                              const uint8_t* payload, size_t length,
                              size_t max_frame_payload);

    // Emits a single encrypted TLS 1.3 warning close_notify alert (24 wire bytes)
    // when outer TLS record framing is active. Idempotent across calls.
    bool send_close_notify(int fd, int timeout_ms = 2000);

    // Drains unread wire bytes when downlink switches to Vision `kCommandDirect`.
    std::vector<uint8_t> drain_unread_wire();
    void release_direct_buffers() noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace kerlico::vless::reality
