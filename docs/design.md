# VLESS Design

[English](design.md) · [简体中文](zh/design.md)

The `vless` module in `kerlico/vless` provides an inbound and a landing dialer. See the [Kerlico architecture](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md) for routing and landing selection.

## 1. Scope

The `vless` alias selects both roles. The inbound accepts the combinations below, and `make_vless_landing` uses the same combinations as a VLESS client.

| Combination | Carrier | Notes |
|---|---|---|
| `vless + tcp + XTLS-Vision + REALITY` | TLS 1.3 (in-house record engine) | `flow: xtls-rprx-vision`, CommandMux, XUDP |
| `vless + xhttp + REALITY` | HTTP/2 (ls-hpack from the SDK) | modes `stream-one`, `stream-up`, `packet-up`, `auto` |
| `vless + mlkem768x25519plus` (`VLESS Encryption`) | raw TCP (`security: "none"`), `h2c` XHTTP, or layered inside `REALITY` | `native`/`xorpub`/`random`, `1rtt`/`0rtt`, multi-key relay chains, optional `xtls-rprx-vision` on TCP only |

All XHTTP modes require an empty `flow`. Unsupported combinations include unencrypted raw VLESS (`security: "none"` without `decryption`/`encryption`), a certificate-based TLS carrier (`security: "tls"`), WebSocket and gRPC.

## 2. Interoperability

The reference is Xray-core v25/v26. The tests check the VLESS request/response encoding (`tests/vless.cpp`), the `mlkem768x25519plus` wire protocol (`tests/vless_enc.cpp`), the Vision pad/unpad semantics from `proxy/proxy.go` (`tests/vision.cpp`), the REALITY auth core (`tests/reality.cpp`), and the full TLS 1.3 key schedule per RFC 8446 (`tests/tls13.cpp`). End-to-end, `tests/e2e.cpp` runs a real BoringSSL TLS 1.3 dest server and the landing dialer against the inbound across REALITY, `VLESS Encryption`, layered REALITY+Enc, and XHTTP.

Bidirectional two-hop wire interoperability (`Xray client -> Kerlico inbound -> Kerlico landing -> Xray server -> origin`, routing `198.51.100.1` via Xray `freedom` `redirect: 127.0.0.1:0` with `firewall: allow`) is verified directly against official `Xray 26.12.22` (`13/13` cases covering `X25519`, `ML-KEM-768`, two-key chain, `native`/`xorpub`/`random`, `1rtt`/`0rtt`, empty flow, Vision plain and real TLS 1.3, UDP/XUDP, `XHTTP + REALITY + VLESS Encryption`, and `XHTTP + h2c + VLESS Encryption` landing into Xray's `h2c` server).

## 3. Architecture

```mermaid
flowchart TB
    MOD["module.cpp"] --> IN["VlessInbound<br/>inbound.cpp"]
    MOD --> LAND["Landing dialer<br/>landing.cpp"]
    IN --> OUT["kerlico-outbound"] --> LAND
    IN & LAND --> CODEC["Shared codecs"]
    CODEC --> CORE["VLESS / Vision<br/>CommandMux / XUDP"]
    CODEC --> CARRIER["REALITY / XHTTP<br/>VLESS Encryption"]
    CARRIER --> TLS["TLS 1.3"]
    IN --> TCP["tcp_stream.cpp"] & MUX["mux.cpp"] & H2["xhttp_inbound.cpp"]
    H2 --> XH["xhttp_relay.cpp"]
    MUX & TCP & XH --> RR["Relay reactor"]
```

The inbound and landing share codecs. REALITY handles fallback during the outer handshake. A failed VLESS account check terminates the request.

| File | Role |
|---|---|
| `src/vless.cpp/.hpp` | VLESS request / response codec (UUID, addons, port-then-address) |
| `src/vless_enc.cpp/.hpp` | `VLESS Encryption` (`mlkem768x25519plus`) relay chain, 1-RTT/0-RTT, ticket cache, `HeaderCtr` / `HeaderXorFilter`, `EncAead` |
| `src/reality.cpp/.hpp` | REALITY authentication with X25519MLKEM768 / X25519, shortId, X.509 Ed25519 HMAC-SHA512, anti-replay filter |
| `src/reality_engine.cpp/.hpp` | TLS 1.3 record read/write engine used for the REALITY carrier |
| `src/tls13.cpp/.hpp` | RFC 8446 key schedule and record cipher (both server and client roles) |
| `src/vision.cpp/.hpp` | XTLS-Vision padding codec, `kCommandEnd/Direct` handling |
| `src/xhttp_h2.cpp/.hpp` | XHTTP over HTTP/2 with ls-hpack, framing and flow control |
| `src/relay_reactor.hpp` | `io_uring` proactor relay (`VlessRelayReactor`) with `epoll` / `kqueue` fallback |
| `src/sockmap.hpp` | zero-dependency eBPF `SOCKHASH` kernel splice path |
| `src/inbound.cpp/.hpp` | `VlessInbound` listener, connection and worker lifetime, REALITY fallback and transport selection |
| `src/inbound_state.hpp` | Private `VlessInbound::Impl` state shared across workers, including account snapshots, XHTTP lanes and full-cone UDP legs |
| `src/transport.cpp/.hpp` | Socket setup, endpoint resolution and connection helpers for landings and the REALITY target |
| `src/landing.cpp` | `make_vless_landing` and client TCP, XHTTP and XUDP streams. Consecutive dials to one landing share ticket state. |
| `src/pending_bytes.hpp` | `ContiguousByteBuffer` holds unread bytes for TCP and XHTTP, including layered streams. `pop_datagram` retains incomplete frames, skips empty ones and consumes the entire datagram even when the destination buffer is short. |
| `src/server_stream.hpp` | Factories for TCP and framed inbound streams, including ownership transfer on adoption |
| `src/tcp_stream.cpp` | `VlessServerTcpStream` adapts a connection to the SDK stream interface and transfers buffered data to the shard in order. |
| `src/tcp_relay.hpp` | `VlessTcpReactorSession` owns the socket pair, pending writes, event interests and half-close state. |
| `src/tcp_pump.cpp` | Readiness-driven uplink and downlink, including the record encoder shared with the proactor |
| `src/tcp_proactor.cpp` | Completion-driven I/O, provided-buffer ownership and batched sends |
| `src/mux.cpp` | CommandMux and XUDP substreams, per-target adoption and full-cone cleanup |
| `src/mux_writer.hpp` | `MuxWriter` owns the carrier writer thread. Relay callbacks share only the `MuxCarrierTx` queue. |
| `src/xhttp_inbound.cpp` | HTTP/2 request classification, session lookup, VLESS account validation and dispatch |
| `src/xhttp_lane.hpp` | `XhttpSessionLane` pairs split requests and orders packet-up fragments under the pre-authentication budget. |
| `src/xhttp_relay.cpp` | Framed streams for UDP and XHTTP, direct uplink delivery and flow-controlled downlink |
| `src/module.cpp` | `kerlico::modules::vless()` parses JSON for inbounds and landings |

## 4. Wire format

| Message | Fields in wire order |
|---|---|
| VLESS request after carrier setup | `[version][uuid 16B][addonsLen][addons protobuf][command]` |
| TCP (`0x01`) or UDP (`0x02`) destination | `[port BE u16][address]` follows the command. Mux (`0x03`) puts destinations in substream frames instead. |
| VLESS response | `[version][addonsLen][addons]` |

The UUID accepts standard form and Xray custom UUIDv5 strings.

The REALITY TLS 1.3 ClientHello carries the sealed authentication data in `session_id` and advertises Brotli `compress_certificate` (`0x001b`), HTTP/2 `application_settings` (`0x44cd`), GREASE `encrypted_client_hello` (`0xfe0d`), and `psk_key_exchange_modes` (`0x002d`) with randomized non-GREASE extension order between leading and trailing GREASE extensions. The X25519 key share (standalone or part of X25519MLKEM768) contributes to authentication key derivation. AES-256-GCM protects the data, including the padded `shortId`. The X.509 Ed25519 certificate carries an HMAC-SHA512 in its signature. Startup target probing (`probe_target_post_hs`) enables client session caching (`0x002d`) and triggers the target's initial application write to capture post-handshake `NewSessionTicket` record lengths; `SessionEngine` emits matching `NewSessionTicket` stand-in records only after verifying `ClientFinished` when the client offered `psk_dhe_ke`, and clean outer-TLS write shutdowns emit a 24-byte encrypted `close_notify` alert before `SHUT_WR`. The server uses `tls13.cpp` for TLS 1.3 and can forward the original bytes to `dest` on REALITY authentication failure.

Vision follows Xray `proxy/proxy.go`. The sender pads the first block and the receiver strips the UUID. Inner TLS 1.3 detection switches that direction to `kCommandDirect`. Large plaintext blocks use `kCommandEnd` to finish padding and release the codec. `VisionCodec` keeps independent `TrafficState` reassembly buffers for read and write so concurrent bidirectional TLS handshakes cannot mix split `< 6 B` headers or fragmented `ServerHello` records across directions, while sharing the monotonic `is_tls`, `is_tls12_or_above` and `enable_xtls` capability latches once detected.

`VLESS Encryption` (`mlkem768x25519plus`) wraps streams in TLS-shaped records `[23, 3, 3, BE16(len + 16)][ciphertext][tag 16B]` (`21 B` overhead, no inner content-type byte, up to `16,384 B` plaintext per record). Key derivation uses raw-context BLAKE3 (`blake3_hasher_init_derive_key_raw`) with `AES-256-GCM` when hardware AES is present (client) or `ChaCha20-Poly1305` fallback (server flips on the first `18 B` encrypted length). In `random` mode (`xor_mode == 2`), `HeaderXorFilter` applies AES-256-CTR (`DeriveKey("VLESS", key)`) across 5-byte record headers.

```mermaid
sequenceDiagram
    participant C as client
    participant S as VlessInbound (ServerState)
    C->>S: iv(16B) + relay shares (X25519 / ML-KEM-768, chained hash32)
    alt 0-RTT (valid ticket in 16-shard cache, fresh nfsKey)
        C->>S: encLen(32) + encTicket(32) + coalesced first records
        S-->>C: serverRandom(16B, skip=16) + encrypted response
    else 0-RTT ticket expired or missing
        S-->>C: 1279..2278B random noise failing DecodeHeader
        Note over C: invalidate cached ticket on rejection, use 1-RTT on next dial
    else 1-RTT
        C->>S: encLen + enc(ephem ML-KEM-768 ek + X25519 pub) + padded chunks
        S-->>C: enc(srv ct + X25519 pub) + encTicket(32B) + padded chunks
        C->>S: client trailing padding
    end
```

A rejected 0-RTT ticket is invalidated so the next dial uses 1-RTT.

When Vision detects inner TLS 1.3 (`kCommandDirect`) on a `VLESS Encryption` session, the reactor chooses one of three direct modes.

```mermaid
flowchart LR
    D["Vision kCommandDirect"] -->|"layered in REALITY"| KO["DirectMode::KeepOuter<br/>drop inner AEAD, retain TLS 1.3"]
    D -->|"raw TCP, random mode"| XO["DirectMode::XorHeadersOnly<br/>drop AEAD, keep HeaderXorFilter"]
    D -->|"raw TCP, native / xorpub"| RS["DirectMode::RawSocket<br/>eBPF SOCKHASH / splice()"]
```

Only `RawSocket` permits direct kernel forwarding. The other modes retain header processing or outer TLS.

## 5. Handshake and session lifecycle

```mermaid
sequenceDiagram
    participant C as client
    participant I as VlessInbound
    participant D as dest (real TLS)
    participant O as Outbound
    C->>I: TLS ClientHello with sealed session_id
    I->>D: Forward original ClientHello
    alt REALITY authentication succeeds
        I->>I: TLS 1.3 server handshake
        C->>I: VLESS request (uuid, command, target)
        I->>I: Validate account and flow
        I->>O: Handoff(tag, user, target, stream)
        O-->>I: Connected stream or native adoption
        I-->>C: VLESS response and relayed data
    else REALITY authentication fails or hello is replayed
        I->>D: Forward remaining original bytes
        D-->>C: Real TLS handshake through inbound
    end
```

On this REALITY TCP path, the VLESS request follows the TLS handshake. The Vision state below applies to an accepted account.

```mermaid
stateDiagram-v2
    [*] --> Handshake
    Handshake --> AuthOk : REALITY verified
    Handshake --> Fallback : auth failed / replay
    AuthOk --> VisionPadded : first block pad/unpad
    VisionPadded --> Direct : inner TLS 1.3 detected
    VisionPadded --> End : plain payload, kCommandEnd
    Direct --> Relay : selected direct mode
    End --> Relay
    Relay --> [*] : either side closes
    Fallback --> [*] : proxied to dest
```

`kCommandEnd` ends padding. `kCommandDirect` can also change which record layers remain active.

## 6. Data plane

The relay selects the event backend at runtime. Raw TCP pairs can also use kernel forwarding.

```mermaid
flowchart LR
    OS["Relay platform"] -->|"Linux"| UR
    OS -->|"macOS / BSD"| KQ
    RAW["Linux raw TCP pair"] --> SM
    subgraph LINUX["Linux"]
        UR["io_uring reactor<br/>relay_reactor.hpp<br/>KERLICO_NO_URING=1 disables"]
        SM["eBPF SOCKHASH<br/>sockmap.hpp<br/>KERLICO_NO_SOCKMAP=1 disables"]
        SP["splice() 256 KiB"]
    end
    EP["epoll reactor"]
    KQ["kqueue (macOS / BSD)"]
    UR --> EP
    SM --> SP
```

Linux falls back from `io_uring` to `epoll` and from `SOCKHASH` to `splice`. See [optimization.md §6](https://github.com/kerlico/kerlico/blob/main/docs/optimization.md) (`io_uring` dual backend §6.4, `SOCKHASH` §6.6, socket baselines §6.5) and §7.4–§7.5 for the measured baselines.

On Linux 6.x, `VlessProactorUring` uses raw descriptors rather than `IORING_REGISTER_FILES` so long-lived multishot `POLL_ADD`/`RECV` operations never pin `io_rsrc_node` epochs on `ctx->rsrc_ref_list`, and `del_fd()` submits queued cancellations immediately. CommandMux/XUDP caps per-session `udp_legs` at `512` and shared `fullcone_legs` at `2048` (sweeping closed entries before rejecting new targets).

CommandMux/XUDP callbacks on a `VlessRelayShard` enqueue frames in a bounded `ContiguousByteRing` for each carrier. A dedicated thread with a 256 KiB stack writes the frames. At `1 MiB` of queued data, the shard pauses reads from `target_fd_`. Reads resume at or below `256 KiB`. The queue drops lossy UDP frames that would exceed `2 MiB` and aborts the carrier if any other frame would exceed `8 MiB`.

On normal exit the handler allows up to `250 ms` for the writer to drain before aborting the carrier. Inbound shutdown skips this wait. The queue rejects further writes and runs pending callbacks outside its mutex.

### Relay worker notifications

```mermaid
sequenceDiagram
    participant P as Producer
    participant Q as Pending sessions and tasks
    participant R as Relay shard
    P->>Q: Append under the queue lock
    P->>R: Write one byte if both queues were empty
    R->>R: Drain the nonblocking pipe
    R->>Q: Take both queues under the same lock
    R->>R: Attach sessions and run tasks outside the lock
```

A post while the pipe drains joins the current batch. The first post after the swap writes a fresh byte. With a separate wake flag, a drain can consume a new byte while the flag remains set. Later posts can then skip a required wake and leave shutdown waiting indefinitely for its owner-close task.

A shard accepts work only after registering its nonblocking pipe and starting its worker. If setup fails, the shard releases its descriptors and the inbound declines socket adoption before moving any buffered data. The outbound can use its normal relay path.

Shard shutdown waits for synchronous owner cleanup to finish. The worker signals completion under the caller's mutex so the caller can safely destroy its condition variable after waking. A callback on the same shard closes sessions directly and skips sessions already closing.

### Resuming a TCP uplink after backpressure

```mermaid
flowchart TB
    Pause["Target write leaves pending bytes"] --> Wait["Wait for target POLLOUT"]
    Wait --> Event["POLLOUT drains the queue"]
    Wait --> Tick["End-of-batch flush drains the queue first"]
    Event --> Read["Resume client reads"]
    Tick --> Carry["Queue client read for the next io_uring iteration"]
    Carry --> Read
```

A batch flush can remove target write interest before the writable callback runs. The client's multishot `POLLIN` may have already reported the remaining bytes. When the target changes from busy to idle, the flush schedules a continuation for a live, polled client. The shard checks read interest again before dispatch and skips the continuation if a read event already serviced the socket. Partial writes keep their normal write interest. Empty ticks schedule nothing.

### XHTTP full-duplex writes

```mermaid
flowchart TB
    Reader["H2 reader"] -->|"WINDOW_UPDATE, ACK, RST_STREAM, GOAWAY"| Queue["16 KiB control FIFO"]
    Queue --> Control["Control worker"]
    Queue -->|"before each DATA batch"| Data["DATA sender"]
    Control & Data & Headers["HEADERS sender"] --> Wire["One wire lock"]
    Wire --> TLS["REALITY or h2c transport"]
```

When both peers fill their send buffers, each reader must keep consuming DATA for the other writer to make progress. The reader copies control replies into the FIFO under the connection state lock. The control worker waits for that queue to become nonempty and takes the wire lock before swapping out a batch. A DATA sender also drains pending replies before each batch so a busy connection cannot starve control output. Neither holds the state lock during transport I/O. Credit counts toward the 1.5 MiB receive window when the wire writer takes the batch. After a reset, a pending sender returns unused credit without sending DATA on the canceled stream.

Each H2 connection adds one control worker to its reader, regardless of stream count. It requests a 256 KiB pthread stack and holds at most 16 KiB of pending control bytes plus 16 KiB in flight. At 1,000 connections this adds 1,000 threads, 250 MiB of requested stack space and at most 31.25 MiB of control payload, excluding allocator and thread overhead. Stack reservations do not measure resident memory.

Queue overflow, failed output, peer EOF and shutdown interrupt the transport and wake waiters. A receive window violation allows up to 100 ms for the terminal `GOAWAY(FLOW_CONTROL_ERROR)` to flush before interrupting a blocked writer. `HEADERS` blocks (including single-frame `END_HEADERS`) are capped at `128 KiB` compressed and `128 KiB` decoded RFC 9113 header list size (`256` fields) during HPACK decoding. Pre-accept `RST_STREAM` frames are pruned from `accept_queue` with a `256`-stream Rapid-Reset cutoff (`GOAWAY(ENHANCE_YOUR_CALM)`), and unacknowledged `DirectDataSink` bytes are tracked per stream so canceling, resetting or clearing an aborted stream replenishes `conn_recv_window` on stream `0`.

In split XHTTP modes, `stream-up` registers a stream close callback and enforces `xhttp_pairing_timeout_ms` while unpaired, and `packet-up` bounds pre-auth buffered bytes (`<= 2 MiB` per session, `<= 16 MiB` global, `<= 256` unauthenticated lanes) until VLESS account lookup succeeds even if `GET` has already claimed downlink. The workers retain the connection state until they exit, including when a close callback releases the last stream.

## 7. Configuration

[The module entry point](../src/module.cpp) reads inbound and landing `settings`. Use an empty `flow` for XHTTP and for TCP without Vision.

| Inbound key | Type | Default | Alias and behavior |
|---|---|---|---|
| `security` | string | `"reality"` with `privateKey`, otherwise `"none"` | `none` requires enabled `decryption`. |
| `decryption` | string | `""` | `mlkem768x25519plus.<native\|xorpub\|random>.<ttl_s>.[<padding>.]<keys...>`. The duration accepts seconds or a range with an optional `s` suffix. `"none"` disables this layer. |
| `privateKey` | string | required for REALITY | Base64url X25519 private key. |
| `target` | string | required for REALITY | `dest`. REALITY target and fallback in `host:port` form. |
| `serverNames` | string array or comma-separated string | required for REALITY | `serverName`. Nonempty SNI allowlist. |
| `shortIds` | string array or comma-separated string | `[""]` | `shortId`. Each value has 0–16 hex digits in pairs, right-padded with zeros to 8 bytes. |
| `network` | string | `"tcp"` | `transport`. Accepts `tcp` / `raw` and `xhttp` / `splithttp`. |
| `path` | string | `"/"` | `xhttpPath`. XHTTP only. |
| `mode` | string | `"auto"` | `xhttpMode`. Accepts `stream-one`, `stream-up`, `packet-up` and `auto`. |
| `flow` | string | `"xtls-rprx-vision"` on TCP with REALITY alone, otherwise `""` | User settings override this default. |
| `users` | object array | `[]` | `clients` or `peers`. Node-level `users` takes precedence over all three. |
| Account `email` | string | required | Nonempty account identifier. |
| Account `id` | string | required | `uuid`. Standard UUID or Xray custom ID. |
| Account `flow` | string | node `flow` | An explicit empty string disables Vision. |

| Landing key | Type | Default | Alias and behavior |
|---|---|---|---|
| `id` | string | required | `uuid`. Remote account ID. |
| `security` | string | `"reality"` with `publicKey`, otherwise `"none"` | `none` requires enabled `encryption`. |
| `encryption` | string | `""` | `mlkem768x25519plus.<native\|xorpub\|random>.<1rtt\|0rtt>.[<padding>.]<keys...>`. `"none"` disables this layer. |
| `publicKey` | string | required for REALITY | Base64url REALITY public key. |
| `shortId` | string | `""` | Same hex format as the inbound. |
| `serverName` | string | `""` | `sni`. An empty value uses the landing address without brackets. |
| `network` | string | `"tcp"` | `transport`. Same networks as the inbound. |
| `path` | string | `"/"` | `xhttpPath`. XHTTP only. |
| `mode` | string | `"stream-one"` | `xhttpMode`. Same choices as the inbound. `auto` selects `stream-one`. |
| `flow` | string | `"xtls-rprx-vision"` on TCP with REALITY alone, otherwise `""` | With Vision the landing uses XUDP over `CommandMux`. UDP port 443 requires `xtls-rprx-vision-udp443`. |

Both roles recognize `xtls-rprx-vision` and `xtls-rprx-vision-udp443` in configuration. Both use `xtls-rprx-vision` on the wire for Vision. On TCP, Vision accounts accept empty-flow standalone UDP and XUDP with or without Vision framing. They reject TCP substreams over Mux.

## 8. Security notes

- REALITY checks SNI and the ClientHello fields, opens `session_id` with AES-256-GCM, checks the timestamp (`kMaxTimeDiffSec`, 3,600 s) and `shortId`, then consults `RealityReplayFilter` (16 shards × 4,096 entries, FIFO ring and flat hash).
- REALITY authentication failure or replay triggers fallback to `dest`. It does not authenticate the user. The default cap is 16 concurrent fallback relays with a 15 s idle and socket-write deadline. A failed destination connection or a full fallback pool can close the connection.
- `VLESS Encryption` rejects X25519 peer shares with the high bit set (`> 127`), stores 0-RTT tickets in 16 `alignas(64)` shards (FIFO `1024/shard`, lazy `60 s` expiry sweeps, inline 8-slot `nfsKey` replay sets spilling to a `FlatHashMap` capped at `4096`), and returns `1279..2278 B` random noise failing `DecodeHeader` on expired/unknown tickets so clients automatically invalidate their ticket and fall back to 1-RTT.
- Landing credentials (`uuid`, `publicKey`, `shortId`, `encryption`) and inbound `decryption` keys must never appear in logs, the API or error messages.

## 9. Testing

| Test | Covers |
|---|---|
| `vless` | request / response codec vs Xray-core wire format, standard and custom UUIDv5, split and coalesced UDP frames, short reads, mux writer drain and shutdown |
| `vless_enc` | `mlkem768x25519plus` parsers and secret hygiene, raw-context BLAKE3 KDF, `HeaderCtr` / `HeaderXorFilter` single-byte fragmentation, `EncAead` parallel `*_at_seq`, 1-RTT/0-RTT & dual-key chains, replay rejection, expired-ticket noise recovery, X25519 high-bit rejection, max-size (`16,645 B` wire) batch read spill and `128 KiB` slab-tail compaction |
| `vision` | pad/unpad roundtrip, UUID stripping, command semantics, TLS 1.3 detection, defragmentation, concurrent bidirectional TLS handshake parsing |
| `reality` | ClientHello parsing (X25519MLKEM768 0x11ec and X25519 0x001d), Chrome extension parity and shuffling (`0x001b`, `0x44cd`, `0xfe0d`, `0x002d`), key derivation, sealed session_id, shortId, X.509 Ed25519 HMAC cert, `probe_target_post_hs` ticket capture, post-`ClientFinished` `NewSessionTicket` ordering, and `close_notify` |
| `tls13` | RFC 8446 §5.3/§7.1/§7.3 key schedule, Finished, RecordCipher across 0x1301/0x1302/0x1303 |
| `xhttp_duplex` | In-memory blocked DATA writes, FIFO credit and ACK delivery, peer EOF, queue overflow on reset, write failure, stream cancellation, receive window limit, single-frame `END_HEADERS` / HPACK bomb rejection, Rapid-Reset flood cutoff, and aborted `DirectDataSink` `conn_recv_window` replenishment |
| `vless_relay_wake` | TCP uplink resumption after a batch flush, a post during the pipe drain, a subsequent independent wake, mixed task and session bursts, reentrant owner shutdown and startup retry after descriptor exhaustion |
| `vless_e2e` | inbound ↔ landing over a real TLS 1.3 dest, Vision `kCommandDirect` splice, fallback, UDP/XUDP, custom UUID, IPv6, replay, backpressure, 4 MiB bulk, `VLESS Encryption` `native`/`xorpub`/`random` × `1rtt`/`0rtt` + `Outbound::dispatch` + `CommandMux`, layered `REALITY + TCP + VLESS Encryption`, `XHTTP + REALITY/h2c + VLESS Encryption`, and regressions (`StreamUp` reset/timeout, pre-auth `PacketUp` cap, stalled Mux shard isolation, landing `abort()`, fallback concurrency cap) |

## 10. Performance

Measured baselines (Tokyo three-host real public-network 1 Gbps, MTU 1500, 4 streams, vs official Xray 26.12.22) are in [optimization.md §7.5](https://github.com/kerlico/kerlico/blob/main/docs/optimization.md). Section 7.4 analyzes each technique. With SOCKHASH, inner-TLS downlink proxy CPU was 0.00–0.8% of official Xray at equal bandwidth. Vision rawTCP and XHTTP paths show 50–70% and 27–32% proxy CPU respectively, with RSS 18–30% of official.

For `VLESS Encryption` (`mlkem768x25519plus`), an isolated `nice -n 15` `2x ABBA` loopback benchmark on macOS arm64 (`1,000 Mbit/s`, 4 streams, `0.2 s` warmup + `3.0 s` window, both servers driven by official `Xray 26.12.22` client) measured `1.65x–3.14x` lower total CPU (`user` CPU up to `9.8x` lower on Vision `innerTLS`), `2.8x–4.7x` fewer Unix syscalls/MiB, and `3.81x–5.10x` lower physical memory (`3.08–3.87 MiB` vs `14.66–15.71 MiB`).

| Workload (`1,000 Mbit/s`, 4 streams, ML-KEM-768 `0rtt`) | Official `Xray 26.12.22` (`ns/B` / `MiB`) | `kerlico-vless-server` (`ns/B` / `MiB`) | CPU / Memory ratio |
|---|---:|---:|---:|
| `native`, `flow=""` Down | `2.826` (`35.3%`) / `15.71` | `1.341` (`16.8%`) / `3.08` | `2.11x` / `5.10x` |
| `native`, `flow=""` Up | `3.070` (`38.4%`) / `14.66` | `1.768` (`22.1%`) / `3.56` | `1.74x` / `4.12x` |
| `random`, `flow=""` Down | `2.790` (`34.9%`) / `15.46` | `1.374` (`17.2%`) / `3.08` | `2.03x` / `5.01x` |
| `random`, `flow=""` Up | `3.149` (`39.4%`) / `14.73` | `1.906` (`23.8%`) / `3.87` | `1.65x` / `3.81x` |
| `native` + Vision (`innerTLS`) Down | `2.232` (`27.9%`) / `15.14` | `1.062` (`13.3%`) / `3.18` | `2.10x` / `4.76x` |
| `native` + Vision (`innerTLS`) Up | `2.155` (`26.9%`) / `15.34` | `1.147` (`14.3%`) / `3.08` | `1.88x` / `4.98x` |
| `random` + Vision (`innerTLS`, `XorHeadersOnly`) Down | `2.177` (`27.0%`) / `15.35` | `0.693` (`8.6%`) / `3.44` | `3.14x` / `4.46x` |
| `random` + Vision (`innerTLS`, `XorHeadersOnly`) Up | `1.103` (`13.8%`) / `14.71` | `0.540` (`6.7%`) / `3.60` | `2.04x` / `4.09x` |

The full table including `syscalls/MiB` and context switches is in [optimization.md §7.6](https://github.com/kerlico/kerlico/blob/main/docs/optimization.md).
