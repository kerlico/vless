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

#include "reality.hpp"
#include "tls13.hpp"
#include "vless.hpp"

#include <array>
#include <cstdint>
#include <memory>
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

    // Drives the REALITY server handshake against `client_fd` and `dest_fd`.
    HandshakeOutcome run_ex(int client_fd, int dest_fd,
                            std::vector<uint8_t>& captured_dest);
    bool run(int client_fd, int dest_fd);

    const std::string& negotiated_alpn() const;

    // Application phase: decrypts one non-empty ApplicationData record from
    // `client_fd` (leaving any bytes after that record buffered for Vision
    // `kCommandDirect` transition!). Returns nullopt on EOF/close_notify/error.
    std::optional<std::vector<uint8_t>> read_client(int client_fd);
    bool read_client_into(int client_fd, std::vector<uint8_t>& out);

    // Encrypts `payload` into TLS 1.3 ApplicationData record(s) (<= 16384B each)
    // and writes them atomically to `client_fd`. Thread-safe with `read_client`.
    bool write_client(int client_fd, const uint8_t* payload, size_t length);

    // Extracts and clears any raw unread wire bytes buffered after the last
    // decrypted TLS record (called when uplink switches to Vision `kCommandDirect`).
    std::vector<uint8_t> drain_unread_wire();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

class ClientSessionEngine {
public:
    explicit ClientSessionEngine(ClientHelloOffer offer);
    ~ClientSessionEngine();

    // Sends ClientHello, verifies server REALITY TLS 1.3 flight + HMAC-SHA512
    // Ed25519 certificate + CertificateVerify + Finished, and sends client
    // CCS + Finished. Returns false cleanly if server fell back to decoy!
    bool handshake(int fd);

    const std::string& negotiated_alpn() const;

    // Application phase: decrypts one non-empty ApplicationData record from `fd`.
    std::optional<std::vector<uint8_t>> read_server(int fd);
    bool read_server_into(int fd, std::vector<uint8_t>& out);

    // Encrypts `payload` into TLS 1.3 ApplicationData record(s) and writes to `fd`.
    // Thread-safe with `read_server`.
    bool write_server(int fd, const uint8_t* payload, size_t length);

    // Drains unread wire bytes when downlink switches to Vision `kCommandDirect`.
    std::vector<uint8_t> drain_unread_wire();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace kerlico::vless::reality
