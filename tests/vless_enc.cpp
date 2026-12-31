#include "vless_enc.hpp"

#include <openssl/bytestring.h>
#include <openssl/curve25519.h>
#include <openssl/mem.h>
#include <openssl/mlkem.h>

#include <atomic>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <deque>
#include <mutex>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace enc = kerlico::vless::enc;

namespace {

std::string b64url_encode(const uint8_t* data, size_t len) {
    static constexpr char kTbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    out.reserve((len * 4 + 2) / 3);
    uint32_t acc = 0;
    int bits = 0;
    for (size_t i = 0; i < len; ++i) {
        acc = (acc << 8) | data[i];
        bits += 8;
        while (bits >= 6) {
            bits -= 6;
            out.push_back(kTbl[(acc >> bits) & 0x3Fu]);
        }
    }
    if (bits > 0) {
        out.push_back(kTbl[(acc << (6 - bits)) & 0x3Fu]);
    }
    return out;
}

struct X25519Pair {
    uint8_t priv[32]{};
    uint8_t pub[32]{};
    X25519Pair() { X25519_keypair(pub, priv); }
    std::string priv_b64() const { return b64url_encode(priv, 32); }
    std::string pub_b64() const { return b64url_encode(pub, 32); }
};

struct MlKemPair {
    uint8_t seed[MLKEM_SEED_BYTES]{};
    uint8_t ek[MLKEM768_PUBLIC_KEY_BYTES]{};
    MlKemPair() {
        MLKEM768_private_key dk{};
        MLKEM768_generate_key(ek, seed, &dk);
    }
    std::string seed_b64() const { return b64url_encode(seed, sizeof(seed)); }
    std::string ek_b64() const { return b64url_encode(ek, sizeof(ek)); }
};

void test_parsers() {
    X25519Pair xp;
    MlKemPair mp;
    std::string err;

    enc::ParsedDecryption dec;
    assert(enc::parse_decryption("", dec, err) && !dec.enabled);
    assert(enc::parse_decryption("none", dec, err) && !dec.enabled);

    assert(enc::parse_decryption("mlkem768x25519plus.native.600s." + xp.priv_b64(), dec, err));
    assert(dec.enabled && dec.xor_mode == enc::XorMode::Native);
    assert(dec.seconds_from == 600 && dec.seconds_to == 0 && dec.keys.size() == 1);
    assert(dec.keys[0].size() == 32);

    assert(enc::parse_decryption("mlkem768x25519plus.xorpub.100-500s.100-40-80.50-0-10." +
                                     mp.seed_b64() + "." + xp.priv_b64(),
                                 dec, err));
    assert(dec.xor_mode == enc::XorMode::XorPub);
    assert(dec.seconds_from == 100 && dec.seconds_to == 500);
    assert(dec.padding_lens.size() == 1 && dec.padding_gaps.size() == 1);
    assert(dec.keys.size() == 2 && dec.keys[0].size() == 64 && dec.keys[1].size() == 32);

    assert(enc::parse_decryption("mlkem768x25519plus.random.0s." + mp.seed_b64(), dec, err));
    assert(dec.xor_mode == enc::XorMode::Random && dec.seconds_from == 0);

    enc::ParsedEncryption en;
    assert(enc::parse_encryption("", en, err) && !en.enabled);
    assert(enc::parse_encryption("none", en, err) && !en.enabled);
    assert(enc::parse_encryption("mlkem768x25519plus.native.1rtt." + xp.pub_b64(), en, err));
    assert(en.enabled && !en.use_0rtt && en.keys.size() == 1 && en.keys[0].size() == 32);
    assert(enc::parse_encryption("mlkem768x25519plus.random.0rtt.100-35-35." +
                                     mp.ek_b64() + "." + xp.pub_b64(),
                                 en, err));
    assert(en.use_0rtt && en.xor_mode == enc::XorMode::Random && en.keys.size() == 2);
    assert(en.keys[0].size() == MLKEM768_PUBLIC_KEY_BYTES && en.keys[1].size() == 32);

    // Rejections + secret hygiene (error string must never echo key material).
    assert(!enc::parse_decryption("aes-128-gcm", dec, err));
    assert(!enc::parse_decryption("mlkem768x25519plus.bogus.600s." + xp.priv_b64(), dec, err));
    assert(err.find(xp.priv_b64()) == std::string::npos);
    assert(!enc::parse_decryption("mlkem768x25519plus.native.600s.100-34-35." + xp.priv_b64(), dec, err));
    assert(!enc::parse_decryption("mlkem768x25519plus.native.600s.99-40-40." + xp.priv_b64(), dec, err));
    assert(!enc::parse_decryption("mlkem768x25519plus.native.600s.100-65554-65554." + xp.priv_b64(), dec, err));
    assert(!enc::parse_decryption("mlkem768x25519plus.native.-1s." + xp.priv_b64(), dec, err));
    assert(!enc::parse_decryption("mlkem768x25519plus.native.600s." + xp.priv_b64() + "=", dec, err));
    assert(!enc::parse_encryption("mlkem768x25519plus.native.2rtt." + xp.pub_b64(), en, err));
    assert(!enc::parse_encryption("mlkem768x25519plus.native.0rtt." + mp.seed_b64(), en, err));
    assert(err.find(mp.seed_b64()) == std::string::npos);
    assert(!enc::parse_encryption("mlkem768x25519plus.native.0rtt", en, err));

    // Default padding bounds.
    size_t total = 0;
    std::vector<size_t> lens;
    std::vector<int> gaps;
    enc::create_padding({}, {}, total, lens, gaps);
    assert(lens.size() == 2 && gaps.size() == 1);
    assert(lens[0] >= 111 && lens[0] < 1111);
    assert(total == lens[0] + lens[1] && total >= 34);
}

void test_blake3_raw_ctx_and_ctr() {
    // Embedded NUL bytes must distinguish contexts (unlike C-string DeriveKey).
    const uint8_t ctx_a[6] = {'a', 0x00, 'b', 0x00, 'c', '1'};
    const uint8_t ctx_b[6] = {'a', 0x00, 'b', 0x00, 'c', '2'};
    const uint8_t key[32] = {1, 2, 3, 4, 5};
    uint8_t out_a[32]{}, out_b[32]{};
    enc::derive_aead_key(ctx_a, sizeof(ctx_a), key, sizeof(key), out_a);
    enc::derive_aead_key(ctx_b, sizeof(ctx_b), key, sizeof(key), out_b);
    assert(std::memcmp(out_a, out_b, 32) != 0);

    // HeaderCtr bulk vs 1-byte / 5-byte / arbitrary split equivalence.
    uint8_t iv[16]{};
    for (int i = 0; i < 16; ++i) iv[i] = static_cast<uint8_t>(i * 13 + 7);
    std::vector<uint8_t> bulk(1500), split(1500);
    for (size_t i = 0; i < bulk.size(); ++i) {
        bulk[i] = static_cast<uint8_t>(i * 31 + 3);
        split[i] = bulk[i];
    }
    enc::HeaderCtr c1, c2;
    assert(c1.init(key, sizeof(key), iv));
    assert(c2.init(key, sizeof(key), iv));
    c1.xor_inplace(bulk.data(), bulk.size());
    size_t off = 0;
    const size_t steps[] = {1, 2, 5, 3, 5, 64, 5, 11, 5, 128, 7, 5};
    size_t si = 0;
    while (off < split.size()) {
        size_t take = std::min(steps[si % 12], split.size() - off);
        ++si;
        if (take == 5) {
            c2.xor_5_fast(split.data() + off);
        } else {
            c2.xor_inplace(split.data() + off, take);
        }
        off += take;
    }
    assert(bulk == split);

    // HeaderXorFilter round-trip across arbitrary fragmentation (1-byte reads).
    enc::HeaderXorFilter f_tx, f_rx;
    f_tx.init_tx(key, sizeof(key), iv, 16);
    f_rx.init_rx(key, sizeof(key), iv, 16);
    std::vector<uint8_t> stream(16, 0xAA);
    for (int r = 0; r < 6; ++r) {
        const size_t body_len = static_cast<size_t>(17 + r * 500);
        uint8_t hdr[5];
        enc::encode_header(hdr, body_len);
        stream.insert(stream.end(), hdr, hdr + 5);
        stream.insert(stream.end(), body_len, static_cast<uint8_t>(0x10 + r));
    }
    const std::vector<uint8_t> orig = stream;
    f_tx.tx_xor_inplace(stream.data(), stream.size());
    assert(stream != orig);
    // First 16 skipped bytes untouched.
    assert(std::memcmp(stream.data(), orig.data(), 16) == 0);
    // Unmask 1 byte at a time.
    for (size_t i = 0; i < stream.size(); ++i) {
        f_rx.rx_xor_inplace(stream.data() + i, 1);
    }
    assert(stream == orig);
}

void test_enc_aead_and_parallel() {
    const uint8_t ctx[16] = {9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 11, 12, 13, 14, 15, 16};
    const uint8_t uk[96]{};
    for (int use_aes = 0; use_aes <= 1; ++use_aes) {
        enc::EncAead w, r;
        assert(w.init(ctx, sizeof(ctx), uk, sizeof(uk), use_aes != 0));
        assert(r.init(ctx, sizeof(ctx), uk, sizeof(uk), use_aes != 0));

        // Sequential seal_two_into -> open_inplace
        std::vector<uint8_t> p1 = {'h', 'e', 'l', 'l', 'o'};
        std::vector<uint8_t> p2(1200, 0x42);
        std::vector<uint8_t> rec(enc::kRecordOverhead + p1.size() + p2.size());
        size_t wl = w.seal_two_into(rec.data(), p1.data(), p1.size(), p2.data(), p2.size());
        assert(wl == rec.size());
        size_t plen = 0;
        assert(r.open_inplace(rec.data(), wl, plen));
        assert(plen == p1.size() + p2.size());
        assert(std::memcmp(rec.data() + 5, p1.data(), p1.size()) == 0);
        assert(std::memcmp(rec.data() + 5 + p1.size(), p2.data(), p2.size()) == 0);

        // Parallel batch claim & open
        assert(w.can_parallel_claim(8) && r.can_parallel_claim(8));
        const uint64_t wseq = w.claim_sequences(8);
        const uint64_t rseq = r.claim_sequences(8);
        assert(wseq == rseq && wseq == 2);
        std::vector<std::vector<uint8_t>> recs(8);
        for (size_t i = 0; i < 8; ++i) {
            std::vector<uint8_t> pay(1024 + i * 7, static_cast<uint8_t>(i + 1));
            recs[i].resize(enc::kRecordOverhead + pay.size());
            size_t n = w.seal_into_at_seq(wseq + i, recs[i].data(), pay.data(), pay.size());
            assert(n == recs[i].size());
        }
        for (size_t i = 0; i < 8; ++i) {
            size_t got = 0;
            assert(r.open_inplace_at_seq(rseq + i, recs[i].data(), recs[i].size(), got));
            assert(got == 1024 + i * 7);
            assert(recs[i][5] == static_cast<uint8_t>(i + 1));
        }

        // Tampered header rejected.
        std::vector<uint8_t> bad(enc::kRecordOverhead + 10);
        const uint8_t msg[10] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
        assert(w.seal_into(bad.data(), msg, 10) == bad.size());
        bad[4] ^= 0x00;  // keep length
        bad[6] ^= 0x01;  // flip ciphertext
        assert(!r.open_inplace(bad.data(), bad.size(), plen));
    }
}

bool run_fd_handshake(std::shared_ptr<enc::ServerState> srv_state,
                      std::shared_ptr<enc::ClientState> cli_state,
                      std::unique_ptr<enc::SessionEngine>& srv_out,
                      std::unique_ptr<enc::ClientSessionEngine>& cli_out,
                      int& srv_fd_out, int& cli_fd_out) {
    int sp[2]{-1, -1};
    assert(::socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
    srv_fd_out = sp[0];
    cli_fd_out = sp[1];
    srv_out = std::make_unique<enc::SessionEngine>(srv_state);
    cli_out = std::make_unique<enc::ClientSessionEngine>(cli_state);
    std::atomic<bool> stop{false};
    bool srv_ok = false, cli_ok = false;
    std::thread st([&]() {
        srv_ok = srv_out->handshake_fd(sp[0], &stop, 5000, 2000);
        if (!srv_ok) ::shutdown(sp[0], SHUT_RDWR);
    });
    std::thread ct([&]() {
        cli_ok = cli_out->handshake_fd(sp[1]);
        if (!cli_ok) ::shutdown(sp[1], SHUT_RDWR);
    });
    st.join();
    ct.join();
    return srv_ok && cli_ok;
}

void test_handshakes_and_chains() {
    X25519Pair x1, x2;
    MlKemPair m1;
    const struct {
        const char* mode;
        std::string srv_keys;
        std::string cli_keys;
    } cases[] = {
        {"native", x1.priv_b64(), x1.pub_b64()},
        {"xorpub", m1.seed_b64(), m1.ek_b64()},
        {"random", x1.priv_b64() + "." + m1.seed_b64(), x1.pub_b64() + "." + m1.ek_b64()},
        {"random", m1.seed_b64() + "." + x2.priv_b64(), m1.ek_b64() + "." + x2.pub_b64()},
    };

    for (const auto& tc : cases) {
        std::string err;
        enc::ParsedDecryption dec;
        enc::ParsedEncryption en;
        assert(enc::parse_decryption(
            std::string("mlkem768x25519plus.") + tc.mode + ".600s.100-40-60." + tc.srv_keys,
            dec, err));
        assert(enc::parse_encryption(
            std::string("mlkem768x25519plus.") + tc.mode + ".0rtt.100-40-60." + tc.cli_keys,
            en, err));
        auto srv_st = enc::ServerState::create(dec, err);
        auto cli_st = enc::ClientState::create(en, err);
        assert(srv_st && cli_st);

        // 1. First connection must use 1-RTT.
        std::unique_ptr<enc::SessionEngine> s1;
        std::unique_ptr<enc::ClientSessionEngine> c1;
        int sf1 = -1, cf1 = -1;
        assert(run_fd_handshake(srv_st, cli_st, s1, c1, sf1, cf1));
        assert(!s1->is_0rtt() && !c1->is_0rtt());
        std::vector<uint8_t> ping = {'p', 'i', 'n', 'g', '-', '1', 'r', 't', 't'};
        std::vector<uint8_t> pong(20000, 0x5A);
        std::vector<uint8_t> got_srv, got_cli;
        std::thread sr([&]() {
            assert(s1->read_client_into(sf1, got_srv));
            assert(s1->write_client(sf1, pong.data(), pong.size()));
        });
        assert(c1->write_server(cf1, ping.data(), ping.size()));
        size_t total_cli = 0;
        while (total_cli < pong.size()) {
            std::vector<uint8_t> chunk;
            assert(c1->read_server_into(cf1, chunk));
            got_cli.insert(got_cli.end(), chunk.begin(), chunk.end());
            total_cli += chunk.size();
        }
        sr.join();
        assert(got_srv == ping && got_cli == pong);
        ::close(sf1);
        ::close(cf1);

        // 2. Second connection must resume via 0-RTT and coalesce pre_write.
        int sp2[2]{-1, -1};
        assert(::socketpair(AF_UNIX, SOCK_STREAM, 0, sp2) == 0);
        enc::SessionEngine s2(srv_st);
        enc::ClientSessionEngine c2(cli_st);
        assert(c2.handshake_fd(sp2[1]));
        assert(c2.is_0rtt() && c2.has_pre_write());

        std::vector<uint8_t> msg2(18000, 0x7E);
        std::vector<uint8_t> reply2 = {'o', 'k', '-', '0', 'r', 't', 't'};
        got_srv.clear();
        got_cli.clear();
        std::atomic<bool> stop{false};
        std::thread st2([&]() {
            assert(s2.handshake_fd(sp2[0], &stop, 5000, 2000));
            assert(s2.is_0rtt() && s2.has_pre_write());
            size_t tot = 0;
            while (tot < msg2.size()) {
                std::vector<uint8_t> ch;
                assert(s2.read_client_into(sp2[0], ch));
                got_srv.insert(got_srv.end(), ch.begin(), ch.end());
                tot += ch.size();
            }
            assert(s2.write_client(sp2[0], reply2.data(), reply2.size()));
        });
        assert(c2.write_server(sp2[1], msg2.data(), msg2.size()));
        assert(c2.read_server_into(sp2[1], got_cli));
        st2.join();
        assert(got_srv == msg2 && got_cli == reply2);
        ::close(sp2[0]);
        ::close(sp2[1]);
    }
}

void test_replay_and_expired_ticket() {
    X25519Pair xp;
    std::string err;
    enc::ParsedDecryption dec;
    enc::ParsedEncryption en;
    assert(enc::parse_decryption(
        "mlkem768x25519plus.random.600s.100-40-40." + xp.priv_b64(), dec, err));
    assert(enc::parse_encryption(
        "mlkem768x25519plus.random.0rtt.100-40-40." + xp.pub_b64(), en, err));
    auto srv_st = enc::ServerState::create(dec, err);
    auto cli_st = enc::ClientState::create(en, err);

    // Seed ticket via 1-RTT.
    std::unique_ptr<enc::SessionEngine> s1;
    std::unique_ptr<enc::ClientSessionEngine> c1;
    int sf = -1, cf = -1;
    assert(run_fd_handshake(srv_st, cli_st, s1, c1, sf, cf));
    ::close(sf);
    ::close(cf);

    // Direct ticket replay rejection check.
    uint8_t ticket[16]{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    uint8_t pfs[64]{};
    uint8_t pfs_out[64]{};
    uint8_t nfs[32]{0x55};
    pfs[0] = 0xAB;
    srv_st->store_ticket(ticket, pfs, 10000);
    assert(srv_st->consume_ticket(ticket, nfs, 10001, pfs_out) ==
           enc::ServerState::TicketResult::Ok);
    assert(pfs_out[0] == 0xAB);
    assert(srv_st->consume_ticket(ticket, nfs, 10002, pfs_out) ==
           enc::ServerState::TicketResult::Replay);
    assert(srv_st->consume_ticket(ticket, nfs, 20000, pfs_out) ==
           enc::ServerState::TicketResult::NotFoundOrExpired);

    // Expired ticket on a fresh server instance triggers random noise and
    // invalidates the client's cached ticket so the next connection falls back to 1-RTT.
    auto fresh_srv = enc::ServerState::create(dec, err);
    int sp[2]{-1, -1};
    assert(::socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
    enc::SessionEngine sx(fresh_srv);
    enc::ClientSessionEngine cx(cli_st);
    assert(cx.handshake_fd(sp[1]) && cx.is_0rtt());
    std::atomic<bool> stop{false};
    bool s_ok = true;
    std::thread st([&]() {
        s_ok = sx.handshake_fd(sp[0], &stop, 5000, 2000);
        if (!s_ok) ::shutdown(sp[0], SHUT_RDWR);
    });
    const uint8_t req[4] = {'t', 'e', 's', 't'};
    (void)cx.write_server(sp[1], req, sizeof(req));
    std::vector<uint8_t> resp;
    assert(!cx.read_server_into(sp[1], resp));
    st.join();
    assert(!s_ok);
    ::close(sp[0]);
    ::close(sp[1]);

    // Next attempt against fresh_srv must cleanly use 1-RTT!
    std::unique_ptr<enc::SessionEngine> s_rec;
    std::unique_ptr<enc::ClientSessionEngine> c_rec;
    assert(run_fd_handshake(fresh_srv, cli_st, s_rec, c_rec, sf, cf));
    assert(!s_rec->is_0rtt() && !c_rec->is_0rtt());
    ::close(sf);
    ::close(cf);

    // X25519 share high-bit (> 127) must be rejected by server.
    uint8_t bad_hello[16 + 32 + 18]{};
    bad_hello[16 + 31] = 0x80;
    int sp3[2]{-1, -1};
    assert(::socketpair(AF_UNIX, SOCK_STREAM, 0, sp3) == 0);
    assert(::send(sp3[1], bad_hello, sizeof(bad_hello), 0) == static_cast<ssize_t>(sizeof(bad_hello)));
    enc::SessionEngine sb(fresh_srv);
    assert(!sb.handshake_fd(sp3[0], &stop, 2000, 1000));
    ::close(sp3[0]);
    ::close(sp3[1]);
}

void test_max_frame_batch_read_and_zero_room_boundary() {
    X25519Pair xp;
    for (const char* mode : {"native", "random"}) {
        std::string err;
        enc::ParsedDecryption dec;
        enc::ParsedEncryption en;
        assert(enc::parse_decryption(
            std::string("mlkem768x25519plus.") + mode + ".600s.100-35-35." + xp.priv_b64(),
            dec, err));
        assert(enc::parse_encryption(
            std::string("mlkem768x25519plus.") + mode + ".1rtt.100-35-35." + xp.pub_b64(),
            en, err));
        auto srv_st = enc::ServerState::create(dec, err);
        auto cli_st = enc::ClientState::create(en, err);
        assert(srv_st && cli_st);

        std::unique_ptr<enc::SessionEngine> srv;
        std::unique_ptr<enc::ClientSessionEngine> cli;
        int sfd = -1, cfd = -1;
        assert(run_fd_handshake(srv_st, cli_st, srv, cli, sfd, cfd));

        auto send_all_raw = [](int fd, const uint8_t* data, size_t len) {
            size_t off = 0;
            while (off < len) {
                ssize_t w = ::send(fd, data + off, len - off, 0);
                assert(w > 0);
                off += static_cast<size_t>(w);
            }
        };

        // 1. Max-size VLESS Encryption record: plen = 16624 (wire = 16645 > 16384)
        //    read via `read_client_batch` and `read_server_batch` with `cap = 16384`
        //    must NOT enter a buffer-doubling OOM loop or drop trailing spill bytes.
        static constexpr size_t kMaxPlen = enc::kMaxWireBodyLen - enc::kRecordTagLen;  // 16624
        std::vector<uint8_t> max_up(kMaxPlen), max_down(kMaxPlen);
        for (size_t i = 0; i < kMaxPlen; ++i) {
            max_up[i] = static_cast<uint8_t>((i * 37 + 11) & 0xFF);
            max_down[i] = static_cast<uint8_t>((i * 53 + 29) & 0xFF);
        }

        // Client -> Server: 2 back-to-back 16645-byte wire frames read with cap = 16384.
        std::thread up_writer([&]() {
            assert(cli->app_writer() != nullptr);
            for (int r = 0; r < 2; ++r) {
                std::vector<uint8_t> wire(enc::kMaxRecordWireLen);
                enc::encode_header(wire.data(), max_up.size() + enc::kRecordTagLen);
                assert(cli->app_writer()->seal_raw(
                    wire.data() + enc::kRecordHeaderLen, max_up.data(),
                    max_up.size(), wire.data(), enc::kRecordHeaderLen));
                cli->tx_xor_inplace(wire.data(), wire.size());
                send_all_raw(cfd, wire.data(), wire.size());
            }
        });
        std::vector<uint8_t> got_up;
        got_up.reserve(kMaxPlen * 2);
        uint8_t cap16k[16384];
        while (got_up.size() < kMaxPlen * 2) {
            size_t got = 0;
            assert(srv->read_client_batch(sfd, cap16k, sizeof(cap16k), got));
            assert(got > 0 && got <= sizeof(cap16k));
            got_up.insert(got_up.end(), cap16k, cap16k + got);
        }
        up_writer.join();
        assert(got_up.size() == kMaxPlen * 2);
        assert(std::memcmp(got_up.data(), max_up.data(), kMaxPlen) == 0);
        assert(std::memcmp(got_up.data() + kMaxPlen, max_up.data(), kMaxPlen) == 0);
        assert(srv->client_wire_buf().capacity() <= 128 * 1024 + 64);

        // Server -> Client: 2 back-to-back 16645-byte wire frames read with cap = 16384.
        std::thread down_writer([&]() {
            assert(srv->app_writer() != nullptr);
            for (int r = 0; r < 2; ++r) {
                std::vector<uint8_t> wire(enc::kMaxRecordWireLen);
                enc::encode_header(wire.data(), max_down.size() + enc::kRecordTagLen);
                assert(srv->app_writer()->seal_raw(
                    wire.data() + enc::kRecordHeaderLen, max_down.data(),
                    max_down.size(), wire.data(), enc::kRecordHeaderLen));
                if (srv->xor_filter().tx_active()) {
                    srv->xor_filter().tx_xor_inplace(wire.data(), wire.size());
                }
                send_all_raw(sfd, wire.data(), wire.size());
            }
        });
        std::vector<uint8_t> got_down;
        got_down.reserve(kMaxPlen * 2);
        while (got_down.size() < kMaxPlen * 2) {
            size_t got = 0;
            assert(cli->read_server_batch(cfd, cap16k, sizeof(cap16k), got));
            assert(got > 0 && got <= sizeof(cap16k));
            got_down.insert(got_down.end(), cap16k, cap16k + got);
        }
        down_writer.join();
        assert(got_down.size() == kMaxPlen * 2);
        assert(std::memcmp(got_down.data(), max_down.data(), kMaxPlen) == 0);
        assert(std::memcmp(got_down.data() + kMaxPlen, max_down.data(), kMaxPlen) == 0);
        ::close(sfd);
        ::close(cfd);

        // 2. Exact 128 KiB slab tail boundary (`0 < avail < 5` with `wire_tail_ == 131072`):
        //    guards against calling `::recv(fd, ..., len=0)` and misinterpreting 0 as EOF!
        assert(run_fd_handshake(srv_st, cli_st, srv, cli, sfd, cfd));
        // Warm up ensure_peer_ready_fd and reset wire_head_/wire_tail_ to 0 via one record.
        {
            const uint8_t warm[8] = {1, 2, 3, 4, 5, 6, 7, 8};
            assert(srv->write_client(sfd, warm, sizeof(warm)));
            uint8_t wdst[64];
            size_t wgot = 0;
            assert(cli->read_server_batch(cfd, wdst, sizeof(wdst), wgot));
            assert(wgot == sizeof(warm) && std::memcmp(wdst, warm, 8) == 0);
        }
        // Now `wire_` has capacity 131072 (128 KiB) and wire_head_ == wire_tail_ == 0.
        // Seal 7 records of wire len 16384 (plen 16363) + 1 record of wire len 16381
        // (plen 16360) = 131069 wire bytes, plus 3 bytes of record 9 = 131072 bytes!
        std::vector<uint8_t> flight1;
        flight1.reserve(131072);
        size_t expected_f1_plain = 0;
        for (int i = 0; i < 8; ++i) {
            const size_t plen = (i < 7) ? 16363 : 16360;
            std::vector<uint8_t> p(plen, static_cast<uint8_t>(0x20 + i));
            std::vector<uint8_t> w(plen + enc::kRecordOverhead);
            assert(srv->app_writer()->seal_into(w.data(), p.data(), p.size()) == w.size());
            if (srv->xor_filter().tx_active()) {
                srv->xor_filter().tx_xor_inplace(w.data(), w.size());
            }
            flight1.insert(flight1.end(), w.begin(), w.end());
            expected_f1_plain += plen;
        }
        assert(flight1.size() == 131069);

        std::vector<uint8_t> rec9_plain(1024, 0xEE);
        std::vector<uint8_t> rec9_wire(1024 + enc::kRecordOverhead);
        assert(srv->app_writer()->seal_into(rec9_wire.data(), rec9_plain.data(),
                                            rec9_plain.size()) == rec9_wire.size());
        if (srv->xor_filter().tx_active()) {
            srv->xor_filter().tx_xor_inplace(rec9_wire.data(), rec9_wire.size());
        }
        flight1.insert(flight1.end(), rec9_wire.begin(), rec9_wire.begin() + 3);
        assert(flight1.size() == 131072);

        std::atomic<bool> drained_f1{false};
        std::thread boundary_sender([&]() {
            send_all_raw(sfd, flight1.data(), flight1.size());
            while (!drained_f1.load(std::memory_order_acquire)) {
                std::this_thread::yield();
            }
            send_all_raw(sfd, rec9_wire.data() + 3, rec9_wire.size() - 3);
        });

        std::vector<uint8_t> big_out(256 * 1024);
        size_t f1_done = 0;
        while (f1_done < expected_f1_plain) {
            size_t got = 0;
            assert(cli->read_server_batch(cfd, big_out.data() + f1_done,
                                          big_out.size() - f1_done, got));
            f1_done += got;
        }
        assert(f1_done == expected_f1_plain);
        drained_f1.store(true, std::memory_order_release);

        size_t rec9_got = 0;
        assert(cli->read_server_batch(cfd, big_out.data(), big_out.size(), rec9_got));
        assert(rec9_got == rec9_plain.size());
        assert(std::memcmp(big_out.data(), rec9_plain.data(), rec9_plain.size()) == 0);
        boundary_sender.join();
        ::close(sfd);
        ::close(cfd);
    }
}

}  // namespace

int main() {
    test_parsers();
    test_blake3_raw_ctx_and_ctr();
    test_enc_aead_and_parallel();
    test_handshakes_and_chains();
    test_replay_and_expired_ticket();
    test_max_frame_batch_read_and_zero_room_boundary();
    std::printf("vless_enc tests ok\n");
    return 0;
}
