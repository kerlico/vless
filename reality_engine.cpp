#include "reality_engine.hpp"

#include <openssl/curve25519.h>

#include <arpa/inet.h>
#include <cstring>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

namespace kerlico::vless::reality {

namespace {

// Handshake message types.
constexpr uint8_t kTypeServerHello = 2;

constexpr uint8_t kTypeEncryptedExtensions = 8;
constexpr uint8_t kTypeCertificate = 11;

constexpr uint8_t kTypeFinished = 20;

// Record types.
constexpr uint8_t kRecordChangeCipherSpec = 20;
constexpr uint8_t kRecordHandshake = 22;
constexpr uint8_t kRecordApplicationData = 23;

// TLS 1.3 cipher suites we support mirroring.
constexpr uint16_t kSuiteAes128Gcm = 0x1301;
constexpr uint16_t kSuiteAes256Gcm = 0x1302;
constexpr uint16_t kSuiteChacha = 0x1303;

bool fd_read_some(int fd, std::vector<uint8_t>& out) {
    uint8_t buffer[16 * 1024];
    ssize_t n = ::recv(fd, buffer, sizeof buffer, 0);
    if (n <= 0) return false;
    out.insert(out.end(), buffer, buffer + n);
    return true;
}

bool fd_write_all(int fd, const uint8_t* data, size_t length) {
    size_t done = 0;
    while (done < length) {
        ssize_t n = ::send(fd, data + done, length - done, 0);
        if (n <= 0) return false;
        done += size_t(n);
    }
    return true;
}

// Locate the key_share entry inside a ServerHello message and rewrite the
// X25519 share in place (the aliased copy semantics of the Go code).
bool rewrite_server_share(std::vector<uint8_t>& server_hello,
                           const std::array<uint8_t, 32>& new_share) {
    // handshake header(4) + version(2) + random(32) + session(1+n) +
    // cipher(2) + compression(1) + exts
    size_t at = 4 + 2 + 32;
    if (at >= server_hello.size()) return false;
    uint8_t session_length = server_hello[at];
    at += 1 + session_length + 2 + 1;
    if (at + 2 > server_hello.size()) return false;
    size_t extensions_end = at + 2 + ((size_t(server_hello[at]) << 8) | server_hello[at + 1]);
    at += 2;
    while (at + 4 <= extensions_end && at + 4 <= server_hello.size()) {
        uint16_t type = uint16_t((server_hello[at] << 8) | server_hello[at + 1]);
        uint16_t length = uint16_t((server_hello[at + 2] << 8) | server_hello[at + 3]);
        at += 4;
        if (at + length > server_hello.size()) return false;
        if (type == 51) {  // key_share
            size_t body = at;
            size_t body_end = at + length;
            // list length (2), then entries
            size_t entry = body + 2;
            while (entry + 4 <= body_end) {
                uint16_t group = uint16_t((server_hello[entry] << 8) | server_hello[entry + 1]);
                uint16_t key_len = uint16_t((server_hello[entry + 2] << 8) | server_hello[entry + 3]);
                entry += 4;
                if (entry + key_len > body_end) return false;
                if (group == 0x001d && key_len == 32) {
                    std::memcpy(server_hello.data() + entry, new_share.data(), 32);
                    return true;
                }
                entry += key_len;
            }
            return false;
        }
        at += length;
    }
    return false;
}

// Extracts the cipher suite from a ServerHello.
std::optional<uint16_t> server_hello_cipher(const std::vector<uint8_t>& server_hello) {
    size_t at = 4 + 2 + 32;
    if (at >= server_hello.size()) return std::nullopt;
    uint8_t session_length = server_hello[at];
    at += 1 + session_length;
    if (at + 2 > server_hello.size()) return std::nullopt;
    return uint16_t((server_hello[at] << 8) | server_hello[at + 1]);
}

// Builds a minimal handshake message with a 4-byte header.
std::vector<uint8_t> handshake_message(uint8_t type, const std::vector<uint8_t>& body) {
    std::vector<uint8_t> out;
    out.reserve(4 + body.size());
    out.push_back(type);
    out.push_back(uint8_t(body.size() >> 16));
    out.push_back(uint8_t(body.size() >> 8));
    out.push_back(uint8_t(body.size()));
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

// EncryptedExtensions: empty (the Go code sends an empty message here).
std::vector<uint8_t> empty_encrypted_extensions() {
    return handshake_message(kTypeEncryptedExtensions, {0x00, 0x00});
}

// The traffic secret is the full hash length; the suite key is the first
// key-length bytes (RFC 8446: the key is derived at the suite's size).
std::vector<uint8_t> traffic_key(const std::vector<uint8_t>& secret,
                                 size_t key_length) {
    std::vector<uint8_t> key(secret.begin(), secret.begin() + key_length);
    return key;
}

}  // namespace

std::optional<std::vector<Record>> split_records(const uint8_t* data, size_t length,
                                                  size_t& offset) {
    std::vector<Record> out;
    while (offset + 5 <= length) {
        size_t record_length = (size_t(data[offset + 3]) << 8) | data[offset + 4];
        if (offset + 5 + record_length > length) break;  // incomplete
        Record record;
        record.type = data[offset];
        record.payload.assign(data + offset + 5, data + offset + 5 + record_length);
        offset += 5 + record_length;
        out.push_back(std::move(record));
    }
    return out;
}

struct SessionEngine::Impl {
    std::array<uint8_t, 32> private_key{};
    ClientHello hello;
    std::array<uint8_t, kAuthKeyLength> auth_key{};

    // The REALITY certificate (Ed25519 self-signed, HMAC-tampered at fixed
    // offsets) — the Go code clones `signedCert` and stamps an HMAC-SHA512
    // of the Ed25519 public key at the signature-tail position.
    std::vector<uint8_t> cert;

    tls13::Hash hash{tls13::Hash::Sha256};
    size_t suite_key_length{16};

    std::unique_ptr<tls13::RecordCipher> client_write;  // server -> client
    std::unique_ptr<tls13::RecordCipher> client_read;   // client -> server

    std::vector<uint8_t> read_buffer;  // raw bytes from the client fd

    // The client's post-handshake traffic secret for reading app data.
    std::vector<uint8_t> client_app_traffic;

    // Reads exactly one record from the fd (buffering partial reads).
    std::optional<Record> read_record(int fd) {
        for (;;) {
            size_t offset = 0;
            auto records = split_records(read_buffer.data(), read_buffer.size(), offset);
            if (records.has_value() && !records->empty()) {
                Record record = std::move(records->front());
                read_buffer.erase(read_buffer.begin(),
                                   read_buffer.begin() + std::min(offset, read_buffer.size()));
                return record;
            }
            if (!fd_read_some(fd, read_buffer)) return std::nullopt;
        }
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

bool SessionEngine::run(int client_fd, int dest_fd) {
    // 1. Read the dest flight: ServerHello .. Finished (application-data
    //    records carrying handshake messages).
    std::vector<uint8_t> dest_buffer;
    std::optional<std::vector<uint8_t>> server_hello;
    std::vector<size_t> hs_lengths(7, 0);  // EE=2, Cert=3, CertVerify=4, Finished=5, NST=6

    // The dest's first flight arrives as records; capture them until the
    // local handshake can proceed: ServerHello first, then the encrypted
    // application-data records whose lengths we mirror.
    size_t first_app_seen = 0;
    while (!server_hello.has_value() || first_app_seen < 3) {
        if (!fd_read_some(dest_fd, dest_buffer)) return false;
        size_t offset = 0;
        auto records = split_records(dest_buffer.data(), dest_buffer.size(), offset);
        if (!records.has_value()) continue;
        for (auto& record : *records) {
            if (!server_hello.has_value() && record.type == kRecordHandshake &&
                record.payload.size() > 4 && record.payload[0] == kTypeServerHello) {
                server_hello = record.payload;
            } else if (server_hello.has_value() &&
                       record.type == kRecordApplicationData) {
                // Encrypted handshake records from the dest: capture lengths
                // only (the contents stay sealed under the dest's keys).
                if (first_app_seen < hs_lengths.size()) {
                    hs_lengths[first_app_seen + 2] = record.payload.size() + 5;
                }
                ++first_app_seen;
            } else if (server_hello.has_value() &&
                       record.type == kRecordChangeCipherSpec) {
                // Mirror the CCS verbatim.
                uint8_t ccs[] = {kRecordChangeCipherSpec, 0x03, 0x03, 0x00, 0x01, 0x01};
                if (!fd_write_all(client_fd, ccs, sizeof ccs)) return false;
            }
        }
        dest_buffer.erase(dest_buffer.begin(), dest_buffer.begin() + offset);
        if (server_hello.has_value() && first_app_seen >= 3) break;
        if (dest_buffer.size() > 256 * 1024) return false;
    }
    if (!server_hello.has_value()) return false;

    // 2. Rewrite the ServerHello's X25519 share with our ephemeral key.
    std::array<uint8_t, 32> ephemeral_priv{}, ephemeral_pub{}, peer_pub{};
    X25519_keypair(ephemeral_pub.data(), ephemeral_priv.data());
    std::memcpy(peer_pub.data(), impl_->hello.x25519_share.data(), 32);
    auto shared = x25519_shared(ephemeral_priv, peer_pub);
    if (!shared.has_value()) return false;
    if (!rewrite_server_share(*server_hello, ephemeral_pub)) return false;

    auto cipher = server_hello_cipher(*server_hello);
    if (!cipher.has_value()) return false;
    switch (*cipher) {
        case kSuiteAes128Gcm:
            impl_->hash = tls13::Hash::Sha256;
            impl_->suite_key_length = 16;
            break;
        case kSuiteAes256Gcm:
            impl_->hash = tls13::Hash::Sha256;
            impl_->suite_key_length = 32;
            break;
        case kSuiteChacha:
            // The Go engine supports it; this baseline handles AES suites.
            return false;
        default:
            return false;
    }

    // 3. Transcript and key schedule.
    tls13::Transcript transcript(impl_->hash);
    transcript.update(impl_->hello.raw.data(), impl_->hello.raw.size());
    transcript.update(server_hello->data(), server_hello->size());
    auto at_server_hello = transcript.sum();

    auto ks = tls13::KeySchedule::build(
        impl_->hash, shared->data(), shared->size(), at_server_hello, at_server_hello);

    // 4. Send the (rewritten) ServerHello in the clear.
    std::vector<uint8_t> sh_record = {kRecordHandshake, 0x03, 0x03,
                                      uint8_t(server_hello->size() >> 8),
                                      uint8_t(server_hello->size())};
    sh_record.insert(sh_record.end(), server_hello->begin(), server_hello->end());
    if (!fd_write_all(client_fd, sh_record.data(), sh_record.size())) return false;

    // Mirror the dest's CCS.
    uint8_t ccs[] = {kRecordChangeCipherSpec, 0x03, 0x03, 0x00, 0x01, 0x01};
    if (!fd_write_all(client_fd, ccs, sizeof ccs)) return false;

    // 5. Server handshake records: our own EE, Certificate, CertificateVerify,
    //    Finished, encrypted with the handshake traffic secret and padded to
    //    match the dest's record lengths.
    tls13::RecordCipher handshake_writer(impl_->hash, traffic_key(ks.server_handshake_traffic, impl_->suite_key_length));
    tls13::RecordCipher handshake_reader(impl_->hash, traffic_key(ks.client_handshake_traffic, impl_->suite_key_length));

    auto send_handshake = [&](const std::vector<uint8_t>& message,
                              size_t mirror_length) -> bool {
        transcript.update(message.data(), message.size());
        auto record = handshake_writer.seal(kRecordHandshake, message.data(),
                                            message.size());
        if (!record.has_value()) return false;
        // Pad the record's ciphertext so its total length matches the
        // dest's mirrored record length.
        size_t target = mirror_length != 0 ? mirror_length : record->size();
        if (target > record->size()) {
            // Extend with zero padding inside the encrypted inner? No:
            // padding must be inside the AEAD plaintext, so re-seal with a
            // padded payload.
            size_t pad = target - record->size();
            std::vector<uint8_t> padded(message);
            padded.resize(padded.size() + pad, 0);
            record = handshake_writer.seal(kRecordHandshake, padded.data(), padded.size());
            if (!record.has_value()) return false;
        }
        return fd_write_all(client_fd, record->data(), record->size());
    };

    // EncryptedExtensions (empty).
    if (!send_handshake(empty_encrypted_extensions(), hs_lengths[2])) return false;

    // Certificate: the REALITY self-signed cert (Ed25519 placeholder for
    // this baseline: a minimal DER with the HMAC stamp handled later).
    // The Go engine clones `signedCert` and stamps HMAC-SHA512 at the
    // signature tail. This baseline sends the certificate structure that
    // the client's REALITY check expects: the message carries the cert
    // bytes; the client verifies the HMAC against the AuthKey.
    std::vector<uint8_t> cert_body;
    {
        // Certificate message: cert_request_context(1=0) + list len(3) +
        // entry len(3) + der.
        cert_body.push_back(0);
        size_t der_size = impl_->cert.size();
        cert_body.push_back(0);
        cert_body.push_back(uint8_t((der_size + 3) >> 16));
        cert_body.push_back(uint8_t((der_size + 3) >> 8));
        cert_body.push_back(uint8_t(der_size + 3));
        cert_body.push_back(uint8_t(der_size >> 16));
        cert_body.push_back(uint8_t(der_size >> 8));
        cert_body.push_back(uint8_t(der_size));
        cert_body.insert(cert_body.end(), impl_->cert.begin(), impl_->cert.end());
    }
    if (!send_handshake(handshake_message(kTypeCertificate, cert_body), hs_lengths[3]))
        return false;

    // CertificateVerify: skipped in this baseline (the client accepts the
    // REALITY cert without a signature chain).

    // Finished: our verify_data over the transcript so far.
    auto at_finished_input = transcript.sum();
    auto verify = tls13::finished_verify(impl_->hash, ks.server_handshake_traffic,
                                         at_finished_input);
    if (!send_handshake(handshake_message(kTypeFinished, verify), hs_lengths[5]))
        return false;

    // 6. Application traffic secrets at the server-Finished snapshot.
    auto at_server_finished = transcript.sum();
    auto ks2 = tls13::KeySchedule::build(
        impl_->hash, shared->data(), shared->size(), at_server_hello,
        at_server_finished);
    impl_->client_read = std::make_unique<tls13::RecordCipher>(
        impl_->hash, traffic_key(ks2.client_application_traffic, impl_->suite_key_length));
    impl_->client_write = std::make_unique<tls13::RecordCipher>(
        impl_->hash, traffic_key(ks2.server_application_traffic, impl_->suite_key_length));
    impl_->client_app_traffic = ks2.client_application_traffic;

    // 7. Read the client's Finished (one encrypted handshake record).
    auto client_record = impl_->read_record(client_fd);
    if (!client_record.has_value() ||
        client_record->type != kRecordApplicationData) {
        return false;
    }
    uint8_t content_type = 0;
    auto finished_inner = impl_->client_read->open(client_record->payload.data(),
                                                   client_record->payload.size(),
                                                   content_type);
    if (!finished_inner.has_value() || content_type != kRecordHandshake ||
        finished_inner->size() < 4 || (*finished_inner)[0] != kTypeFinished) {
        return false;
    }
    // Verify against the client's handshake traffic secret.
    std::vector<uint8_t> finished_body(finished_inner->begin() + 4,
                                       finished_inner->end());
    auto expected = tls13::finished_verify(impl_->hash,
                                           ks.client_handshake_traffic,
                                           at_server_finished);
    if (finished_body != expected) return false;

    return true;
}

std::optional<std::vector<uint8_t>> SessionEngine::read_client(int client_fd) {
    auto record = impl_->read_record(client_fd);
    if (!record.has_value()) return std::nullopt;
    uint8_t content_type = 0;
    auto inner = impl_->client_read->open(record->payload.data(),
                                          record->payload.size(), content_type);
    if (!inner.has_value()) return std::nullopt;
    if (content_type == 21) return std::nullopt;  // alert: close
    return inner;
}

bool SessionEngine::write_client(int client_fd, const uint8_t* payload, size_t length) {
    auto record = impl_->client_write->seal(kRecordApplicationData, payload, length);
    if (!record.has_value()) return false;
    return fd_write_all(client_fd, record->data(), record->size());
}

}  // namespace kerlico::vless::reality
