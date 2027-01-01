# VLESS 设计

[English](../design.md) · [简体中文](design.md)

`kerlico/vless` 中的 `vless` 模块提供入站和落地拨号器。路由和落地选择见 [Kerlico 系统架构](https://github.com/kerlico/kerlico/blob/main/docs/zh/architecture.md)。

## 1. 支持范围

两种角色均使用 `vless` 协议名。入站接受下列组合，`make_vless_landing` 以 VLESS 客户端身份使用相同组合。

| 组合 | 承载协议 | 说明 |
|---|---|---|
| `vless + tcp + XTLS-Vision + REALITY` | TLS 1.3（自研记录引擎） | `flow: xtls-rprx-vision`、CommandMux、XUDP |
| `vless + xhttp + REALITY` | HTTP/2（SDK 提供 ls-hpack） | `stream-one`、`stream-up`、`packet-up`、`auto` 模式 |
| `vless + mlkem768x25519plus`（`VLESS Encryption`） | 裸 TCP（`security: "none"`）、`h2c` XHTTP 或 `REALITY` 内层 | `native`/`xorpub`/`random`、`1rtt`/`0rtt`、多密钥中继链，仅 TCP 可选 `xtls-rprx-vision` |

所有 XHTTP 模式都要求 `flow` 为空。不支持未加密的裸 VLESS（`security: "none"` 且未配置 `decryption`/`encryption`）、基于证书的 TLS 承载（`security: "tls"`）、WebSocket 和 gRPC。

## 2. 互操作性

参考实现为 Xray-core v25/v26。测试覆盖 VLESS 请求与响应编码（`tests/vless.cpp`）、`mlkem768x25519plus` 报文格式（`tests/vless_enc.cpp`）、`proxy/proxy.go` 中的 Vision 填充与去填充语义（`tests/vision.cpp`）、REALITY 认证核心（`tests/reality.cpp`）和 RFC 8446 规定的完整 TLS 1.3 密钥调度（`tests/tls13.cpp`）。端到端测试 `tests/e2e.cpp` 运行真实的 BoringSSL TLS 1.3 目标服务器，让落地拨号器连接入站，覆盖 REALITY、`VLESS Encryption`、两者叠加和 XHTTP。

双向双跳链路为 `Xray client -> Kerlico inbound -> Kerlico landing -> Xray server -> origin`。测试通过 Xray `freedom` 的 `redirect: 127.0.0.1:0` 路由 `198.51.100.1`，并设置 `firewall: allow`。与官方 `Xray 26.12.22` 的互通测试通过 `13/13` 项，覆盖 `X25519`、`ML-KEM-768`、双密钥链、`native`/`xorpub`/`random`、`1rtt`/`0rtt`、空 flow、Vision 明文及真实 TLS 1.3、UDP/XUDP、`XHTTP + REALITY + VLESS Encryption`，以及落地到 Xray `h2c` 服务器的 `XHTTP + h2c + VLESS Encryption`。

## 3. 架构

```mermaid
flowchart TB
    MOD["module.cpp"] --> IN["VlessInbound<br/>inbound.cpp"]
    MOD --> LAND["落地拨号器<br/>landing.cpp"]
    IN --> OUT["kerlico-outbound"] --> LAND
    IN & LAND --> CODEC["共享编解码器"]
    CODEC --> CORE["VLESS / Vision<br/>CommandMux / XUDP"]
    CODEC --> CARRIER["REALITY / XHTTP<br/>VLESS Encryption"]
    CARRIER --> TLS["TLS 1.3"]
    IN --> TCP["tcp_stream.cpp"] & MUX["mux.cpp"] & H2["xhttp_inbound.cpp"]
    H2 --> XH["xhttp_relay.cpp"]
    MUX & TCP & XH --> RR["中继事件循环"]
```

入站和落地共享编解码器。REALITY 在外层握手期间处理回落。VLESS 账户校验失败时终止请求。

| 文件 | 职责 |
|---|---|
| `src/vless.cpp/.hpp` | VLESS 请求和响应编解码（UUID、附加字段、端口在地址之前） |
| `src/vless_enc.cpp/.hpp` | `VLESS Encryption`（`mlkem768x25519plus`）的中继链、1-RTT/0-RTT、票据缓存、`HeaderCtr` / `HeaderXorFilter` 和 `EncAead` |
| `src/reality.cpp/.hpp` | REALITY 认证，包括 X25519MLKEM768 / X25519、shortId、X.509 Ed25519 HMAC-SHA512 和重放过滤器 |
| `src/reality_engine.cpp/.hpp` | REALITY 使用的 TLS 1.3 记录读写引擎 |
| `src/tls13.cpp/.hpp` | 服务端和客户端的 RFC 8446 密钥调度与记录加密 |
| `src/vision.cpp/.hpp` | XTLS-Vision 填充编解码和 `kCommandEnd/Direct` 处理 |
| `src/xhttp_h2.cpp/.hpp` | 基于 HTTP/2 和 ls-hpack 的 XHTTP，负责分帧和流量控制 |
| `src/relay_reactor.hpp` | 基于 `io_uring` 的 Proactor 中继（`VlessRelayReactor`）及 `epoll` / `kqueue` 回退路径 |
| `src/sockmap.hpp` | 无外部依赖的 eBPF `SOCKHASH` 内核转发路径 |
| `src/inbound.cpp/.hpp` | 管理 `VlessInbound` 监听器、连接和工作线程的生命周期，处理 REALITY 回落和传输层选择 |
| `src/inbound_state.hpp` | 工作线程共享的 `VlessInbound::Impl` 私有状态，包括账户快照、XHTTP 通道和全锥形 UDP 转发路径 |
| `src/transport.cpp/.hpp` | 落地和 REALITY 目标共用的套接字设置、端点解析及连接函数 |
| `src/landing.cpp` | `make_vless_landing` 和客户端 TCP、XHTTP、XUDP 流。同一落地的连续拨号共享票据状态。 |
| `src/pending_bytes.hpp` | `ContiguousByteBuffer` 为 TCP 与 XHTTP 保存未读字节，分层流也使用该缓冲区。`pop_datagram` 保留不完整的帧、跳过空帧。即使目标缓冲区较小，也会消费整个数据报。 |
| `src/server_stream.hpp` | TCP 和分帧入站流的工厂接口，定义接管时的所有权转移 |
| `src/tcp_stream.cpp` | `VlessServerTcpStream` 将连接适配为 SDK 流，并按顺序把缓冲数据转交分片。 |
| `src/tcp_relay.hpp` | `VlessTcpReactorSession` 管理套接字对、待写数据、监听事件和半关闭状态。 |
| `src/tcp_pump.cpp` | 由就绪事件驱动的上下行传输，含与 Proactor 共用的记录编码器 |
| `src/tcp_proactor.cpp` | 由完成事件驱动的 I/O、预供缓冲区所有权和批量发送 |
| `src/mux.cpp` | CommandMux 和 XUDP 子流、逐目标接管与全锥形转发清理 |
| `src/mux_writer.hpp` | `MuxWriter` 管理承载连接的写线程。中继回调只共享 `MuxCarrierTx` 队列。 |
| `src/xhttp_inbound.cpp` | HTTP/2 请求分类、会话查找、VLESS 账户校验和分发 |
| `src/xhttp_lane.hpp` | `XhttpSessionLane` 完成分离请求配对，在认证前的缓冲额度内按序交付 packet-up 分片。 |
| `src/xhttp_relay.cpp` | UDP 和 XHTTP 分帧流、上行直接交付及受流量控制的下行中继 |
| `src/module.cpp` | `kerlico::modules::vless()` 解析 JSON 并创建入站或落地拨号器 |

## 4. 报文格式

| 消息 | 字段顺序 |
|---|---|
| 承载层建立后的 VLESS 请求 | `[version][uuid 16B][addonsLen][addons protobuf][command]` |
| TCP（`0x01`）或 UDP（`0x02`）目标 | 命令后紧跟 `[port BE u16][address]`。Mux（`0x03`）在子流帧中指定目标。 |
| VLESS 响应 | `[version][addonsLen][addons]` |

UUID 支持标准格式及 Xray 自定义 UUIDv5 字符串。

REALITY 的 TLS 1.3 ClientHello 在 `session_id` 中携带加密的认证数据，并在首尾 GREASE 扩展之间随机化非 GREASE 扩展顺序，包含 Brotli `compress_certificate`（`0x001b`）、HTTP/2 `application_settings`（`0x44cd`）、GREASE `encrypted_client_hello`（`0xfe0d`）与 `psk_key_exchange_modes`（`0x002d`）。X25519 密钥份额（独立或作为 X25519MLKEM768 的一部分）参与认证密钥派生。AES-256-GCM 保护包括补齐后的 `shortId` 在内的数据。X.509 Ed25519 证书在签名字段携带 HMAC-SHA512。启动探测（`probe_target_post_hs`）启用客户端会话缓存（`0x002d`）并触发目标首次应用层写入以采集握手后 `NewSessionTicket` 记录长度；`SessionEngine` 仅在客户端声明 `psk_dhe_ke` 且服务端校验通过 `ClientFinished` 后才发送对应长度的 `NewSessionTicket` 记录，外层 TLS 正常半关闭写方向时在 `SHUT_WR` 前发送 24 字节加密 `close_notify` 告警。服务端通过 `tls13.cpp` 处理 TLS 1.3，REALITY 认证失败时可将原始字节转发至 `dest`。

Vision 遵循 Xray 的 `proxy/proxy.go`。发送端填充首块，接收端去掉 UUID。检测到内层 TLS 1.3 后，该方向切换到 `kCommandDirect`。大块明文通过 `kCommandEnd` 结束填充并释放编解码器。`VisionCodec` 为读写分别维护独立的 `TrafficState` 重组缓冲区，避免并发双向 TLS 握手中拆分头部（`< 6 B`）或分片的 `ServerHello` 记录互相混入。`is_tls`、`is_tls12_or_above`、`enable_xtls` 一旦置位即由两个方向共享且不再清除。

`VLESS Encryption`（`mlkem768x25519plus`）把字节流封装成形似 TLS 的记录 `[23, 3, 3, BE16(len + 16)][ciphertext][tag 16B]`。每条记录开销 `21 B`，不含内层内容类型字节，明文上限 `16,384 B`。密钥派生使用原始上下文 BLAKE3（`blake3_hasher_init_derive_key_raw`）。客户端有 AES 硬件支持时用 `AES-256-GCM`，否则用 `ChaCha20-Poly1305`。服务端在处理首个 `18 B` 加密长度字段时切换算法。`random` 模式（`xor_mode == 2`）下，`HeaderXorFilter` 对 5 字节记录头应用 AES-256-CTR（`DeriveKey("VLESS", key)`）。

```mermaid
sequenceDiagram
    participant C as 客户端
    participant S as VlessInbound (ServerState)
    C->>S: iv(16B) + 中继密钥份额（X25519 / ML-KEM-768，链式 hash32）
    alt 0-RTT（16 分片缓存中票据有效，nfsKey 未用过）
        C->>S: encLen(32) + encTicket(32) + 合并发送的首批记录
        S-->>C: serverRandom(16B, skip=16) + 加密响应
    else 0-RTT 票据过期或缺失
        S-->>C: 1279..2278B 随机数据，DecodeHeader 失败
        Note over C: 清除被拒绝的缓存票据，下次拨号使用 1-RTT
    else 1-RTT
        C->>S: encLen + enc(临时 ML-KEM-768 ek + X25519 pub) + 已填充的分块
        S-->>C: enc(服务端 ct + X25519 pub) + encTicket(32B) + 已填充的分块
        C->>S: 客户端尾部填充
    end
```

客户端会清除被拒绝的 0-RTT 票据，下次拨号时使用 1-RTT。

Vision 在 `VLESS Encryption` 会话中检测到内层 TLS 1.3（`kCommandDirect`）时，事件循环会选择以下三种直连模式之一。

```mermaid
flowchart LR
    D["Vision kCommandDirect"] -->|"嵌套在 REALITY 内"| KO["DirectMode::KeepOuter<br/>移除内层 AEAD，保留 TLS 1.3"]
    D -->|"裸 TCP，random 模式"| XO["DirectMode::XorHeadersOnly<br/>移除 AEAD，保留 HeaderXorFilter"]
    D -->|"裸 TCP，native / xorpub"| RS["DirectMode::RawSocket<br/>eBPF SOCKHASH / splice()"]
```

只有 `RawSocket` 允许直接在内核中转发。其他两种模式保留记录头处理或外层 TLS。

## 5. 握手与会话生命周期

```mermaid
sequenceDiagram
    participant C as 客户端
    participant I as VlessInbound
    participant D as dest（真实 TLS 服务器）
    participant O as Outbound
    C->>I: 携带加密 session_id 的 TLS ClientHello
    I->>D: 转发原始 ClientHello
    alt REALITY 认证通过
        I->>I: 执行 TLS 1.3 服务端握手
        C->>I: VLESS 请求（uuid, command, target）
        I->>I: 校验账户和 flow
        I->>O: Handoff(tag, user, target, stream)
        O-->>I: 返回已连接的流或接管原生套接字
        I-->>C: VLESS 响应和中继数据
    else REALITY 认证失败或 ClientHello 重放
        I->>D: 转发剩余原始字节
        D-->>C: 经入站完成真实 TLS 握手
    end
```

在图示的 REALITY TCP 路径上，TLS 握手完成后才传输 VLESS 请求。以下 Vision 状态适用于通过校验的账户。

```mermaid
stateDiagram-v2
    [*] --> Handshake
    Handshake --> AuthOk : REALITY 校验通过
    Handshake --> Fallback : 认证失败或重放
    AuthOk --> VisionPadded : 首块填充或去填充
    VisionPadded --> Direct : 检测到内层 TLS 1.3
    VisionPadded --> End : 明文载荷，kCommandEnd
    Direct --> Relay : 使用选定的直连模式
    End --> Relay
    Relay --> [*] : 任一端关闭
    Fallback --> [*] : 转发至 dest
```

`kCommandEnd` 结束填充，`kCommandDirect` 还可能改变继续工作的记录层。

## 6. 数据面

中继在运行时选择事件后端。裸 TCP 连接对还可使用内核转发。

```mermaid
flowchart LR
    OS["中继运行平台"] -->|"Linux"| UR
    OS -->|"macOS / BSD"| KQ
    RAW["Linux 裸 TCP 连接对"] --> SM
    subgraph LINUX["Linux"]
        UR["io_uring 事件循环<br/>relay_reactor.hpp<br/>设置 KERLICO_NO_URING=1 禁用"]
        SM["eBPF SOCKHASH<br/>sockmap.hpp<br/>设置 KERLICO_NO_SOCKMAP=1 禁用"]
        SP["splice() 256 KiB"]
    end
    EP["epoll 事件循环"]
    KQ["kqueue (macOS / BSD)"]
    UR --> EP
    SM --> SP
```

Linux 上，`io_uring` 可回退到 `epoll`，`SOCKHASH` 可回退到 `splice`。[优化指南第 6 节](https://github.com/kerlico/kerlico/blob/main/docs/zh/optimization.md)介绍 `io_uring` 双后端（第 6.4 节）、`SOCKHASH`（第 6.6 节）和套接字基线（第 6.5 节）。实测基线见第 7.4–7.5 节。

在 Linux 6.x 上，`VlessProactorUring` 使用原始描述符，避免 `IORING_REGISTER_FILES` 使长期运行的多次触发 `POLL_ADD`/`RECV` 操作持续占用 `ctx->rsrc_ref_list` 上的 `io_rsrc_node` 世代。`del_fd()` 立即提交排队的取消操作。CommandMux/XUDP 每个会话最多保留 `512` 条 `udp_legs`，共享的 `fullcone_legs` 最多 `2048` 条，拒绝新目标前会先清理已关闭条目。

`VlessRelayShard` 上的 CommandMux/XUDP 回调把帧放入每条承载连接的有界 `ContiguousByteRing`，由栈大小为 256 KiB 的专用线程写出。积压数据达到 `1 MiB` 时，分片暂停读取 `target_fd_`，降至 `256 KiB` 或以下时恢复。若入队后会超过 `2 MiB`，队列就丢弃允许丢包的 UDP 帧。其他帧若令队列超过 `8 MiB`，则中止承载连接。

正常退出时，处理函数最多等待 `250 ms` 让写线程排空队列，超时后中止承载连接。入站停止时直接中止连接。队列拒绝后续写入，并在释放互斥锁后执行待处理的回调。

### 中继工作线程通知

```mermaid
sequenceDiagram
    participant P as 生产者
    participant Q as 待处理会话和任务队列
    participant R as 中继分片
    P->>Q: 持有队列锁时入队
    P->>R: 若两个队列原先都为空，写入一个唤醒字节
    R->>R: 排空非阻塞管道
    R->>Q: 持有同一把锁取出两个队列
    R->>R: 释放锁后接管会话并执行任务
```

排空管道期间提交的任务加入当前批次。交换队列后首次提交会写入新的唤醒字节。若单独维护唤醒标志，排空操作可能读走新字节而标志仍然置位，后续提交可能跳过必要的唤醒，使关闭流程一直等待按所有者清理的任务。

分片只在注册非阻塞管道并启动工作线程后才接受任务。若初始化失败，分片释放描述符，入站在移动任何缓冲数据之前拒绝接管套接字，出站可使用常规中继路径。

分片关闭时等待所有者同步清理完成。工作线程持有调用者的互斥锁时发出完成通知，确保调用者唤醒后可安全销毁条件变量。同一分片内的回调直接关闭会话，并跳过已经在关闭的会话。

### 背压解除后恢复 TCP 上行

```mermaid
flowchart TB
    Pause["向目标写入后仍有待发字节"] --> Wait["等待目标的 POLLOUT"]
    Wait --> Event["POLLOUT 回调排空队列"]
    Wait --> Tick["批次结束时先行排空队列"]
    Event --> Read["恢复读取客户端数据"]
    Tick --> Carry["将客户端读取排到下一轮 io_uring"]
    Carry --> Read
```

批次结束时的写出可能在可写回调运行前取消对目标可写事件的监听，而客户端多次触发的 `POLLIN` 可能已经报告过剩余字节。目标从忙转为空闲时，写出逻辑为仍在监听的活动客户端安排后续读取。分片在分发前重新检查读取意愿，如果已有读取事件处理了该套接字，就跳过这次读取。部分写入保留原有的可写监听。没有数据的轮次不安排任何任务。

### XHTTP 全双工写入

```mermaid
flowchart TB
    Reader["H2 读取线程"] -->|"WINDOW_UPDATE, ACK, RST_STREAM, GOAWAY"| Queue["16 KiB 控制帧 FIFO"]
    Queue --> Control["控制帧工作线程"]
    Queue -->|"每批 DATA 发送前"| Data["DATA 发送方"]
    Control & Data & Headers["HEADERS 发送方"] --> Wire["共用一把写锁"]
    Wire --> TLS["REALITY 或 h2c 传输"]
```

当双方的发送缓冲区都满时，各自的读取线程必须继续接收 DATA，才能让对端写入。读取线程在连接状态锁内把控制应答复制到 FIFO。控制工作线程等待队列非空，取得线路写锁后换出一批应答。DATA 发送方每批发送前也会排空待发应答，避免繁忙连接使控制输出长期等待。两者都不会在传输层 I/O 期间持有状态锁。写线程取走批次时，额度才计入 1.5 MiB 的接收窗口。流重置后，等待发送的线程会归还未用额度，不再向已取消的流发送 DATA。

每条 H2 连接除读取线程外另有一个控制工作线程，与流数量无关。它申请 256 KiB 的 pthread 栈，最多保留 16 KiB 待发和 16 KiB 在途控制数据。1,000 条连接对应 1,000 个额外线程、250 MiB 申请的栈空间和最多 31.25 MiB 控制载荷，未计分配器和线程开销。预留栈空间不代表常驻内存用量。

队列溢出、输出失败、对端 EOF 和关闭都会中断传输并唤醒等待者。违反接收窗口限制时，最多留出 100 ms 发送最终的 `GOAWAY(FLOW_CONTROL_ERROR)`，之后中断被阻塞的写线程。HPACK 解码期间，`HEADERS` 块（含单帧 `END_HEADERS`）的压缩数据上限为 `128 KiB`、按 RFC 9113 计算的解码头列表上限 `128 KiB` 和 `256` 个字段。接收前已收到 `RST_STREAM` 的流会从 `accept_queue` 移除。Rapid Reset 达到 `256` 条流的阈值时，发送 `GOAWAY(ENHANCE_YOUR_CALM)`。按流跟踪 `DirectDataSink` 未确认字节，使取消、重置或清理已中止的流时能在流 `0` 补回 `conn_recv_window`。

在分离式 XHTTP 模式中，`stream-up` 注册流关闭回调，尚未配对时执行 `xhttp_pairing_timeout_ms` 超时限制。`packet-up` 在 VLESS 账户查找成功前限制缓冲量，每个会话 `<= 2 MiB`，全局 `<= 16 MiB`，未认证通道数 `<= 256`。即使 `GET` 已占用下行，这些限制仍然生效。工作线程退出前一直持有连接状态，即使关闭回调释放了最后一条流也是如此。

## 7. 配置

[模块入口](../../src/module.cpp)读取入站和落地 `settings`。XHTTP 和未使用 Vision 的 TCP 均应使用空 `flow`。

| 入站键 | 类型 | 默认值 | 别名与行为 |
|---|---|---|---|
| `security` | 字符串 | 有 `privateKey` 时为 `"reality"`，否则为 `"none"` | `none` 要求启用 `decryption`。 |
| `decryption` | 字符串 | `""` | `mlkem768x25519plus.<native\|xorpub\|random>.<ttl_s>.[<padding>.]<keys...>`。时长可填秒数或范围，可带 `s` 后缀。`"none"` 禁用该层。 |
| `privateKey` | 字符串 | REALITY 必填 | Base64url 编码的 X25519 私钥。 |
| `target` | 字符串 | REALITY 必填 | 别名为 `dest`。以 `host:port` 指定 REALITY 目标和回落地址。 |
| `serverNames` | 字符串数组或逗号分隔的字符串 | REALITY 必填 | 别名为 `serverName`。SNI 允许列表不能为空。 |
| `shortIds` | 字符串数组或逗号分隔的字符串 | `[""]` | 别名为 `shortId`。每项为 0–16 个十六进制字符，长度须为偶数，向右补零至 8 字节。 |
| `network` | 字符串 | `"tcp"` | 别名为 `transport`。可选 `tcp` / `raw` 和 `xhttp` / `splithttp`。 |
| `path` | 字符串 | `"/"` | 别名为 `xhttpPath`。仅用于 XHTTP。 |
| `mode` | 字符串 | `"auto"` | 别名为 `xhttpMode`。可选 `stream-one`、`stream-up`、`packet-up` 和 `auto`。 |
| `flow` | 字符串 | 仅使用 REALITY 的 TCP 默认值为 `"xtls-rprx-vision"`，其余为 `""` | 用户可覆盖此默认值。 |
| `users` | 对象数组 | `[]` | 别名为 `clients` 或 `peers`。节点顶层的 `users` 优先于这三项。 |
| 账户 `email` | 字符串 | 必填 | 账户标识不能为空。 |
| 账户 `id` | 字符串 | 必填 | 别名为 `uuid`。可使用标准 UUID 或 Xray 自定义 ID。 |
| 账户 `flow` | 字符串 | 节点 `flow` | 显式填写空字符串禁用 Vision。 |

| 落地键 | 类型 | 默认值 | 别名与行为 |
|---|---|---|---|
| `id` | 字符串 | 必填 | 别名为 `uuid`。远端账户 ID。 |
| `security` | 字符串 | 有 `publicKey` 时为 `"reality"`，否则为 `"none"` | `none` 要求启用 `encryption`。 |
| `encryption` | 字符串 | `""` | `mlkem768x25519plus.<native\|xorpub\|random>.<1rtt\|0rtt>.[<padding>.]<keys...>`。`"none"` 禁用该层。 |
| `publicKey` | 字符串 | REALITY 必填 | Base64url 编码的 REALITY 公钥。 |
| `shortId` | 字符串 | `""` | 十六进制格式同入站。 |
| `serverName` | 字符串 | `""` | 别名为 `sni`。空值使用去掉方括号的落地地址。 |
| `network` | 字符串 | `"tcp"` | 别名为 `transport`。支持的网络同入站。 |
| `path` | 字符串 | `"/"` | 别名为 `xhttpPath`。仅用于 XHTTP。 |
| `mode` | 字符串 | `"stream-one"` | 别名为 `xhttpMode`。选项同入站，`auto` 选择 `stream-one`。 |
| `flow` | 字符串 | 仅使用 REALITY 的 TCP 默认值为 `"xtls-rprx-vision"`，其余为 `""` | Vision 落地通过 `CommandMux` 传送 XUDP。UDP 端口 443 要求 `xtls-rprx-vision-udp443`。 |

两种角色的配置都接受 `xtls-rprx-vision` 和 `xtls-rprx-vision-udp443`，启用 Vision 时在报文中均使用 `xtls-rprx-vision`。在 TCP 上，Vision 账户接受空 flow 的独立 UDP，也接受带或不带 Vision 封装的 XUDP，但会拒绝 Mux 上的 TCP 子流。

## 8. 安全注意事项

- REALITY 先检查 SNI 和 ClientHello 字段，用 AES-256-GCM 解密并认证 `session_id`，检查时间戳（`kMaxTimeDiffSec`，3,600 s）和 `shortId`，最后查询 `RealityReplayFilter`（16 个分片，每片 4,096 项，使用 FIFO 环和扁平哈希表）。
- REALITY 认证失败或检测到重放时会尝试回落到 `dest`，不视为用户认证成功。默认最多并发 16 个回落中继，空闲和套接字写入期限均为 15 s。目标连接失败或回落并发数已满时，连接可能关闭。
- `VLESS Encryption` 拒绝最高位置位（`> 127`）的 X25519 对端份额。0-RTT 票据分布在 16 个 `alignas(64)` 分片中，按分片先进先出淘汰（`1024/shard`），每 `60 s` 按需清理过期项。`nfsKey` 重放集合内联 8 项，超出后转入最多 `4096` 项的 `FlatHashMap`。票据过期或未知时，返回 `1279..2278 B` 无法通过 `DecodeHeader` 的随机数据，使客户端清除票据并在后续连接中改用 1-RTT。
- 日志、API 和错误消息中不得出现落地凭据（`uuid`、`publicKey`、`shortId`、`encryption`）或入站 `decryption` 密钥。

## 9. 测试

| 测试 | 覆盖范围 |
|---|---|
| `vless` | 与 Xray-core 报文格式对照请求及响应编解码，标准 UUID 和自定义 UUIDv5，分段与合并到达的 UDP 帧、短读、复用写队列排空与线程退出 |
| `vless_enc` | `mlkem768x25519plus` 解析和密钥保密、原始上下文 BLAKE3 KDF、`HeaderCtr` / `HeaderXorFilter` 单字节分片、`EncAead` 并行 `*_at_seq`、1-RTT/0-RTT 与双密钥链、重放拒绝、过期票据噪声恢复、X25519 最高位检查、最大报文（`16,645 B`）批量读取溢出和 `128 KiB` 缓冲区尾部整理 |
| `vision` | 填充与去填充往返、移除 UUID、命令语义、TLS 1.3 检测、分片重组和并发双向 TLS 握手解析 |
| `reality` | ClientHello 解析（X25519MLKEM768 0x11ec 和 X25519 0x001d）、Chrome 扩展集合与随机排序（`0x001b`、`0x44cd`、`0xfe0d`、`0x002d`）、密钥派生、加密的 session_id、shortId、X.509 Ed25519 HMAC 证书、`probe_target_post_hs` 票据探测、`ClientFinished` 之后的 `NewSessionTicket` 时序与 `close_notify` |
| `tls13` | RFC 8446 §5.3/§7.1/§7.3 密钥调度、Finished、0x1301/0x1302/0x1303 的 RecordCipher |
| `xhttp_duplex` | 内存中阻塞 DATA 写入、FIFO 额度和 ACK 交付、对端 EOF、重置时队列溢出、写失败、流取消、接收窗口限制、单帧 `END_HEADERS` / HPACK 解压膨胀拒绝、Rapid Reset 洪峰限制、中止 `DirectDataSink` 后补回 `conn_recv_window` |
| `vless_relay_wake` | 批次写出后恢复 TCP 上行、排空管道期间提交、后续独立唤醒、混合任务与会话突发、可重入的所有者关闭和描述符耗尽后重试启动 |
| `vless_e2e` | 真实 TLS 1.3 目标上的入站与落地互通、Vision `kCommandDirect` 内核转发、回落、UDP/XUDP、自定义 UUID、IPv6、重放、背压、4 MiB 大块传输、`VLESS Encryption` 的 `native`/`xorpub`/`random` × `1rtt`/`0rtt` + `Outbound::dispatch` + `CommandMux`、分层 `REALITY + TCP + VLESS Encryption`、`XHTTP + REALITY/h2c + VLESS Encryption`，以及回归测试（`StreamUp` 重置与超时、认证前 `PacketUp` 上限、停滞的 Mux 分片隔离、落地 `abort()`、回落并发上限） |

## 10. 性能

[优化指南第 7.5 节](https://github.com/kerlico/kerlico/blob/main/docs/zh/optimization.md)记录东京三台主机通过真实公网测得的基线（1 Gbps、MTU 1500、4 条流，对照官方 Xray 26.12.22），第 7.4 节按技术分析结果。在相同带宽下，启用 SOCKHASH 后，内层 TLS 下行代理 CPU 用量为官方 Xray 的 0.00–0.8%。Vision 裸 TCP 和 XHTTP 路径的代理 CPU 用量分别为官方的 50–70% 和 27–32%，RSS 为官方的 18–30%。

`VLESS Encryption`（`mlkem768x25519plus`）在 macOS arm64 上以 `nice -n 15` 进行独立的 `2x ABBA` 回环测试。负载为 `1,000 Mbit/s`、4 条流，预热 `0.2 s` 后测量 `3.0 s`，两台服务器均由官方 `Xray 26.12.22` 客户端驱动。按官方服务器与 Kerlico 的比值计算，总 CPU 为 `1.65x–3.14x`（Vision `innerTLS` 的用户态（`user`）CPU 最高达 `9.8x`），每 MiB 的 Unix 系统调用次数为 `2.8x–4.7x`，物理内存为 `3.81x–5.10x`（Kerlico 为 `3.08–3.87 MiB`，官方为 `14.66–15.71 MiB`）。

| 负载 (`1,000 Mbit/s`, 4 条流, ML-KEM-768 `0rtt`) | 官方 `Xray 26.12.22` (`ns/B` / `MiB`) | `kerlico-vless-server` (`ns/B` / `MiB`) | CPU 比 / 内存比 |
|---|---:|---:|---:|
| `native`, `flow=""` 下行 | `2.826` (`35.3%`) / `15.71` | `1.341` (`16.8%`) / `3.08` | `2.11x` / `5.10x` |
| `native`, `flow=""` 上行 | `3.070` (`38.4%`) / `14.66` | `1.768` (`22.1%`) / `3.56` | `1.74x` / `4.12x` |
| `random`, `flow=""` 下行 | `2.790` (`34.9%`) / `15.46` | `1.374` (`17.2%`) / `3.08` | `2.03x` / `5.01x` |
| `random`, `flow=""` 上行 | `3.149` (`39.4%`) / `14.73` | `1.906` (`23.8%`) / `3.87` | `1.65x` / `3.81x` |
| `native` + Vision (`innerTLS`) 下行 | `2.232` (`27.9%`) / `15.14` | `1.062` (`13.3%`) / `3.18` | `2.10x` / `4.76x` |
| `native` + Vision (`innerTLS`) 上行 | `2.155` (`26.9%`) / `15.34` | `1.147` (`14.3%`) / `3.08` | `1.88x` / `4.98x` |
| `random` + Vision (`innerTLS`, `XorHeadersOnly`) 下行 | `2.177` (`27.0%`) / `15.35` | `0.693` (`8.6%`) / `3.44` | `3.14x` / `4.46x` |
| `random` + Vision (`innerTLS`, `XorHeadersOnly`) 上行 | `1.103` (`13.8%`) / `14.71` | `0.540` (`6.7%`) / `3.60` | `2.04x` / `4.09x` |

含 `syscalls/MiB` 和上下文切换次数的完整表格见[优化指南第 7.6 节](https://github.com/kerlico/kerlico/blob/main/docs/zh/optimization.md)。
