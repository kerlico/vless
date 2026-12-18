#pragma once

/// REALITY session engine, following xtls/reality's tls.go Server() and
/// handshake_server_tls13.go for the authenticated path:
///
///   1. Dial the real dest and tee the client's ClientHello to it.
///   2. Read the dest's flight, one record at a time, capturing record
///      lengths for EE/Cert/CertVerify/Finished (handshakeLen[2..5]) and
///      the ServerHello (handshakeLen[0]).
///   3. Run the local TLS 1.3 handshake toward the client:
///      - ServerHello: the dest's bytes with the X25519 share replaced by
///        our ephemeral key (the transcript uses the rewritten bytes, since
///        the Go code copies into hello.original via the aliased slice).
///      - EncryptedExtensions/Certificate/CertificateVerify/Finished:
///        our own messages with the REALITY certificate, encrypted under
///        the locally derived handshake traffic secrets, with padding so
///        each record's ciphertext length matches the dest's record.
///      - Finished verification against the client's Finished.
///   4. Application phase: the conn speaks VLESS (Vision) over the
///      application traffic secrets.
///
/// Fallback (unauthenticated) mirrors everything to the dest.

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

// One parsed TLS record from the dest flight.
struct Record {
    uint8_t type{};
    std::vector<uint8_t> payload;  // without the 5-byte header
};

// Splits a byte stream into records; `offset` advances.
std::optional<std::vector<Record>> split_records(const uint8_t* data, size_t length,
                                                  size_t& offset);

// The full REALITY session engine over an authenticated fd.
class SessionEngine {
public:
    // `auth_key` comes from the ClientHello check; `hello` is the parsed
    // ClientHello. The engine owns the client fd; the dest fd is dialed
    // by the caller and stays open for fallback mirroring.
    SessionEngine(std::array<uint8_t, 32> private_key, ClientHello hello,
                 std::array<uint8_t, kAuthKeyLength> auth_key);
    ~SessionEngine();

    // Reads the dest flight (up to Finished), then drives the local
    // handshake to completion. On success, application data flows via
    // `read_client` / `write_client`.
    bool run(int client_fd, int dest_fd);

    // Application phase (after run): decrypt one client record and return
    // its inner plaintext, or nullopt on error/EOF.
    std::optional<std::vector<uint8_t>> read_client(int client_fd);
    // Encrypt one application-data record to the client.
    bool write_client(int client_fd, const uint8_t* payload, size_t length);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace kerlico::vless::reality
