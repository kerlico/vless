# VLESS Design

- Repository: `kerlico/vless` (module `vless`, config alias `vless`)
- Role: server inbound (`vless + tcp + XTLS-Vision + REALITY`, `vless + xhttp + REALITY`) and landing dialer
- Interoperability: byte-level wire compatibility with Xray-core v25/v26
- Upstream design: [kerlico/kerlico docs/architecture.md](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md)

## 1. Scope

**Supported inbound combinations**

| Combination | Carrier | Notes |
|---|---|---|
| `vless + tcp + XTLS-Vision + REALITY` | TLS 1.3 (in-house record engine) | `flow: xtls-rprx-vision`, CommandMux, XUDP |
| `vless + xhttp + REALITY` | HTTP/2 (ls-hpack from the SDK) | modes `stream-one`, `stream-up`, `packet-up`, `auto` |

**Supported landing combinations**: the same two, dialed as a VLESS client (`make_vless_landing`).

**Not supported**: VLESS without REALITY (`tls`, `none` security), WebSocket / gRPC carriers, and `xtls-rprx-vision` with `packet-up`/`stream-up` XHTTP modes.

## 2. Interoperability

The reference is Xray-core v25/v26. Verified in `tests/` against the official sources: the VLESS request/response encoding (`tests/vless.cpp`), the Vision pad/unpad semantics from `proxy/proxy.go` (`tests/vision.cpp`), the REALITY auth core (`tests/reality.cpp`), and the full TLS 1.3 key schedule per RFC 8446 (`tests/tls13.cpp`). End-to-end, `tests/e2e.cpp` runs a real BoringSSL TLS 1.3 dest server and the landing dialer against the inbound.

## 3. Architecture

```mermaid
flowchart TB
    CLI["external VLESS client"]
    subgraph IN["src/inbound.cpp · VlessInbound"]
        HS["REALITY handshake<br/>reality.cpp + reality_engine.cpp + tls13.cpp"]
        VS["Vision codec<br/>vision.cpp"]
        XH["XHTTP / HTTP2<br/>xhttp_h2.cpp"]
        RR["relay: reactor / splice / SOCKHASH"]
    end
    CORE["vless.cpp<br/>request/response codec"]
    DEST["dest (camouflage / fallback)"]
    OUT["kerlico-outbound (SDK)"]
    LAND["make_vless_landing<br/>(landing half of inbound.cpp)"]
    RMT["remote VLESS server"]
    CLI --> HS --> CORE
    CORE -- "auth ok" --> OUT
    CORE -->|"auth fails / replay"| DEST
    OUT --> LAND --> RMT
```

| File | Role |
|---|---|
| `src/vless.cpp/.hpp` | VLESS request / response codec (UUID, addons, port-then-address) |
| `src/reality.cpp/.hpp` | REALITY auth: X25519MLKEM768 / X25519, shortId, X.509 Ed25519 HMAC-SHA512, anti-replay filter |
| `src/reality_engine.cpp/.hpp` | TLS 1.3 record read/write engine used for the REALITY carrier |
| `src/tls13.cpp/.hpp` | RFC 8446 key schedule and record cipher (both server and client roles) |
| `src/vision.cpp/.hpp` | XTLS-Vision padding codec, `kCommandEnd/Direct` handling |
| `src/xhttp_h2.cpp/.hpp` | XHTTP over HTTP/2 with ls-hpack: framing, flow control, packet-up reassembly |
| `src/relay_reactor.hpp` | io_uring Proactor relay (`VlessRelayReactor`), with epoll / kqueue fallback |
| `src/sockmap.hpp` | zero-dependency eBPF `SOCKHASH` kernel splice path |
| `src/inbound.cpp/.hpp` | `VlessInbound` assembly and `make_vless_landing` |
| `src/module.cpp` | `kerlico::modules::vless()`: JSON → inbound / landing |

## 4. Wire format

VLESS request (after the outer carrier is established): `[version][uuid 16B][addonsLen][addons protobuf][command][port BE u16][address]`. Response: `[version][addonsLen][addons]`. Command `0x01` TCP, `0x02` UDP, `0x03` Mux. The UUID accepts standard form and Xray custom UUIDv5 strings.

REALITY rides on a genuine TLS 1.3 ClientHello: the client's X25519(X25519MLKEM768) share carries the sealed auth (`session_id` = AES-256-GCM over the auth data), shortId padding rides the session id field, and the certificate is an X.509 Ed25519 whose signature bytes carry an HMAC-SHA512. The server answers with a real TLS 1.3 handshake driven by `tls13.cpp`; on auth failure it proxies the whole connection to `dest` unchanged.

Vision framing (Xray `proxy/proxy.go` semantics): the first payload block is padded and UUID-stripped; after inner TLS 1.3 is detected the direction switches to `kCommandDirect` (raw passthrough), otherwise large plain blocks are sent with `kCommandEnd` padding and the codec is released immediately.

## 5. Handshake and session lifecycle

```mermaid
sequenceDiagram
    participant C as client
    participant I as VlessInbound
    participant D as dest (real TLS)
    participant O as Outbound
    C->>I: TLS ClientHello (REALITY auth sealed in key share)
    alt auth ok (after AES-GCM + time window + shortId + anti-replay)
        I->>I: tls13 server handshake
        I->>C: VLESS response
        C->>I: VLESS request (uuid, command, target)
        I->>O: Handoff(tag, user, target, stream)
        O-->>I: connected stream
        I->>I: Vision / XHTTP codec per direction
        I-->>C: relay both directions
    else auth fails or replayed hello
        I->>D: proxy untouched bytes
        D-->>C: real TLS handshake with dest
    end
```

State per connection (Vision path):

```mermaid
stateDiagram-v2
    [*] --> Handshake
    Handshake --> AuthOk : REALITY verified
    Handshake --> Fallback : auth failed / replay
    AuthOk --> VisionPadded : first block pad/unpad
    VisionPadded --> Direct : inner TLS 1.3 detected
    VisionPadded --> End : plain payload, kCommandEnd
    Direct --> Relay : zero-copy passthrough
    End --> Relay
    Relay --> [*] : either side closes
    Fallback --> [*] : proxied to dest
```

## 6. Data plane

Three backends, chosen at runtime per connection, all falling back automatically:

```mermaid
flowchart LR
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

Details and measured effects: [optimization.md §6](https://github.com/kerlico/kerlico/blob/main/docs/optimization.md) (io_uring dual backend §6.4, SOCKHASH §6.6, socket baselines §6.5) and §7.4–§7.5 for the measured baselines. On Linux 6.x, `VlessProactorUring` uses raw descriptors rather than `IORING_REGISTER_FILES` so long-lived multishot `POLL_ADD`/`RECV` operations never pin `io_rsrc_node` epochs on `ctx->rsrc_ref_list`, and `del_fd()` submits queued cancellations immediately. CommandMux/XUDP caps per-session `udp_legs` at `512` and shared `fullcone_legs` at `2048` (sweeping closed entries before rejecting new targets).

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

A post while the pipe drains joins the current batch. The first post after the swap writes a fresh byte. Clearing a separate wake flag before the drain allowed a new byte to be consumed while the flag stayed set. Later posts then skipped the wake, which could leave inbound shutdown waiting forever for its owner-close task.

A shard accepts work only after registering its nonblocking pipe and starting its worker. If setup fails, the shard releases its descriptors and the inbound declines socket adoption before moving any buffered data. The outbound can use its normal relay path.

Shard shutdown waits for synchronous owner cleanup to finish. The worker signals completion under the caller's mutex so the caller can safely destroy its condition variable after waking. A callback on the same shard closes sessions directly and skips sessions already closing.

### Resuming a TCP uplink after backpressure

```mermaid
flowchart LR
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
flowchart LR
    Reader["H2 reader"] -->|"WINDOW_UPDATE, ACK, RST_STREAM, GOAWAY"| Queue["16 KiB control FIFO"]
    Queue --> Control["Control worker"]
    Queue -->|"before each DATA batch"| Data["DATA sender"]
    Control & Data & Headers["HEADERS sender"] --> Wire["One wire lock"]
    Wire --> TLS["REALITY transport"]
```

When both peers fill their send buffers, each reader must keep consuming DATA for the other writer to make progress. The reader copies control replies into the FIFO under the connection state lock. The control worker waits for that queue to become nonempty and takes the wire lock before swapping out a batch. A DATA sender also drains pending replies before each batch so a busy connection cannot starve control output. Neither holds the state lock during transport I/O. Credit counts toward the 1.5 MiB receive window when the wire writer takes the batch. After a reset, a pending sender returns unused credit without sending DATA on the canceled stream.

Each H2 connection adds one control worker to its reader, regardless of stream count. It requests a 256 KiB pthread stack and holds at most 16 KiB of pending control bytes plus 16 KiB in flight. At 1,000 connections this adds 1,000 threads, 250 MiB of requested stack space and at most 31.25 MiB of control payload, excluding allocator and thread overhead. Stack reservations do not measure resident memory.

Queue overflow, failed output, peer EOF and shutdown interrupt the transport and wake waiters. A receive window violation allows up to 100 ms for the terminal `GOAWAY(FLOW_CONTROL_ERROR)` to flush before interrupting a blocked writer. The workers retain the connection state until they exit, including when a close callback releases the last stream.

## 7. Configuration

Inbound `settings` (`src/module.cpp`):

| Key | Type | Default | Alias | Notes |
|---|---|---|---|---|
| `privateKey` | string | required | — | REALITY X25519 private key, base64url |
| `target` | string | required | `dest` | `host:port` of the fallback / camouflaged dest |
| `serverNames` | string[] | required | `serverName` | SNI allow-list |
| `shortIds` | string[] | `[""]` | `shortId` | hex, 0–16 bytes, padded to 8 |
| `network` | string | `"tcp"` | `transport` | `tcp` / `raw` or `xhttp` / `splithttp` |
| `path` | string | `"/"` | `xhttpPath` | XHTTP only |
| `mode` | string | `"auto"` | `xhttpMode` | `stream-one` / `stream-up` / `packet-up` / `auto` |
| `flow` | string | `"xtls-rprx-vision"` when tcp | — | node-level default flow; users override |

Per-user fields: `email`, `id` (UUID, alias `uuid`), `flow`.

Landing `settings`:

| Key | Type | Default | Alias | Notes |
|---|---|---|---|---|
| `id` | string | required | `uuid` | user UUID on the remote server |
| `publicKey` | string | required | — | REALITY public key, base64url |
| `shortId` | string | `""` | — | hex |
| `serverName` | string | `""` | `sni` | SNI |
| `network` / `path` / `mode` / `flow` | as inbound | as inbound | | landing flow defaults to `xtls-rprx-vision` on tcp |

## 8. Security notes

- Auth order: AES-256-GCM unseal, time window (`kMaxTimeDiffSec`), shortId set membership, then the anti-replay filter (`RealityReplayFilter`, 16 shards × 4096 entries, FIFO ring + flat hash). Any failure routes the connection to `dest` — indistinguishable from a real TLS handshake with dest, never a reset.
- The replay filter is checked only after all cheaper checks pass, and a replay falls back to dest (it does not count as an auth win).
- Landing credentials (`uuid`, `publicKey`, `shortId`) never appear in logs, the API or error messages.

## 9. Testing

| Test | Covers |
|---|---|
| `vless` | request / response codec vs Xray-core wire format, standard and custom UUIDv5 |
| `vision` | pad/unpad roundtrip, UUID stripping, command semantics, TLS 1.3 detection, defragmentation |
| `reality` | ClientHello parsing (X25519MLKEM768 0x11ec and X25519 0x001d), key derivation, sealed session_id, shortId, X.509 Ed25519 HMAC cert |
| `tls13` | RFC 8446 §5.3/§7.1/§7.3 key schedule, Finished, RecordCipher across 0x1301/0x1302/0x1303 |
| `xhttp_duplex` | In-memory blocked DATA writes, FIFO credit and ACK delivery, peer EOF, queue overflow on reset, write failure, stream cancellation and the receive window limit |
| `vless_relay_wake` | TCP uplink resumption after a batch flush, a post during the pipe drain, a subsequent independent wake, mixed task and session bursts, reentrant owner shutdown and startup retry after descriptor exhaustion |
| `vless_e2e` | inbound ↔ landing over a real TLS 1.3 dest: Vision `kCommandDirect` splice, fallback, UDP/XUDP, custom UUID, IPv6, replay, backpressure (A1c), 4 MiB bulk (A1b) |

## 10. Performance

Measured baselines (Tokyo three-host real public-network 1 Gbps, MTU 1500, 4 streams, vs official Xray 26.12.22) are in [optimization.md §7.5](https://github.com/kerlico/kerlico/blob/main/docs/optimization.md); per-technique analysis in §7.4. Highlights: with SOCKHASH, inner-TLS downlink proxy CPU 0.00–0.8% of official Xray at equal bandwidth; Vision rawTCP and XHTTP paths show 50–70% and 27–32% proxy CPU respectively, with RSS 18–30% of official.
