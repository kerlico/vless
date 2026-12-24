# kerlico-vless

高性能 **C++20 VLESS + REALITY + XTLS-Vision + XHTTP + XUDP 服务端** 与静态协议库（`libkerlico-vless` + 独立可执行服务端 `kerlico-vless-server`），抽离自 [kerlico/kerlico](https://github.com/kerlico/kerlico)，与官方 `Xray-core v25/v26` 实现字节级线格式互通。

## 核心特性

- **完整 REALITY / XTLS-Vision / XHTTP / XUDP 支持**：
  - **REALITY TLS 1.3**：支持 `X25519MLKEM768` 抗量子混合密钥交换与 `X25519`、HMAC-SHA512 Ed25519 证书鉴权、鉴权失败透明回落真实 `dest`。
  - **XTLS-Vision**：外层 TLS 1.3 内联零拷贝 AEAD + 序号批申领无锁多核并行 `ParallelCryptoPool`（`seal_inplace_at_seq` / `seal_two_into_at_seq` / `open_inplace_at_seq`），零分配 `VisionCodec::seal_write_into` + 按 `<= 8171B` 分块 `filter_tls`（大块普通明文首次写入即速切 `kCommandEnd` 并当场释放 `VisionCodec` 缓冲），识别内层 TLS 1.3 后切换 `kCommandDirect` 零拷贝直通；支持节点/用户级显式 `"flow": ""` 覆盖。
  - **XHTTP（HTTP/2 + HPACK）**：完整支持 `stream-one` / `stream-up` / `packet-up` / `auto`，`16375B` 对齐分片彻底消灭 9 字节碎 TLS 记录倍增，多核并行合包单次 `::send`、`DirectDataSink` 原子按序直写、严格强校验 `1.5 MiB` H2 接收流控窗口（超窗即回 `GOAWAY(FLOW_CONTROL_ERROR)` 断连）与 `PacketUp` `2 MiB / 8 MiB` 背压上限。
  - **CommandMux / XUDP**：零拷贝 `MuxFrameView` + 预编码二进制头 + 原生 UDP fd 零线程接管。
- **Linux 内核级数据面加速**：
  - **零依赖原生 eBPF `SOCKHASH`**（`src/protocols/vless/sockmap.hpp`）：内嵌 20 条原生 `struct bpf_insn` 字节码，经 `syscall(__NR_bpf)` 直接加载 `BPF_MAP_TYPE_SOCKHASH` + `BPF_SK_SKB_STREAM_VERDICT`（零 `libbpf` / 编译依赖），在 Vision `kCommandDirect` 态将 TCP 字节流留在内核直导，用户态 **0 唤醒、0 系统调用**；无权限或设 `KERLICO_NO_SOCKMAP=1` 自动无感回落 256 KiB `::splice()`。
  - **Linux 6.x Proactor `io_uring`**：`4..16` 自适应分片无线程 `VlessRelayReactor`、`SINGLE_ISSUER | DEFER_TASKRUN`、`IORING_REGISTER_FILES`、L2 驻留 `PBUF_RING` + 多发 `IORING_OP_RECV` + 取消优先刷出与 `256 KiB / 64 KiB` 高低水位背压滞回 + 原地多核并行 TLS 1.3 封包直发，老内核或设 `KERLICO_NO_URING=1` 自动回落 `epoll`（macOS / BSD 原生 `kqueue`）。

## 实测性能（东京三机真实公网 1 Gbps，MTU 1500，零回环）

测试拓扑：`aws-tyo`（官方 `Xray 26.12.22` 客户端）↔ 2.29 ms 公网 ↔ `gomami-tyo`（2C AMD EPYC 7K62, Linux 7.1.6，被测服务端）↔ 1.15 ms 公网 ↔ `nobrand-tyo`（远端源站），4 并发流：

| 1G 公网场景 | 官方 `Xray 26.12.22` | `kerlico-vless`（`io_uring` / `epoll`） | 代理 CPU 占官方（同带宽） | 整机 CPU 占官方 | 内存 RSS 占官方 |
|---|---|---|---:|---:|---:|
| **Vision innerTLS 下行**（`SOCKHASH`） | `941.1M` · 代理 `14.22%` · 整机 `43.40%` · `36.9M` | **`943.7M` · 代理 `0.00%` · 整机 `38.73~43.5%` · `7.7M`** | **0.0% ~ 0.8%** | **90.8% ~ 99.9%** | **18.2% ~ 20.9%** |
| **Vision innerTLS 上行**（`SOCKHASH`） | `956.6M` · 代理 `14.50%` · 整机 `41.13%` · `37.0M` | **`985.3M` · 代理 `0.13~1.00%` · 整机 `28.86~30.87%` · `7.1M`** | **0.9% ~ 6.7%** | **68.1% ~ 73.2%** | **19.2% ~ 21.4%** |
| **Vision rawTCP 下行** | `919.1M` · 代理 `29.50%` · 整机 `62.88%` · `37.4M` | **`920.3M` · 代理 `15.13%` · 整机 `40.39%` · `10.1M`** | **50.2% ~ 51.2%** | **64.2% ~ 66.2%** | **20.6% ~ 27.0%** |
| **Vision rawTCP 上行** | `878.6M` · 代理 `23.88%` · 整机 `62.76%` · `36.5M` | **`980.3M` · 代理 `16.38%` · 整机 `44.25%`（`epoll` `38.75%`）· `10.2M`** | **56.0% ~ 61.5%** | **56.9% ~ 63.2%** | **26.8% ~ 27.9%** |
| **XHTTP `stream-one` 下行** | `944.4M` · 代理 `60.37%` · 整机 `94.86%` · `39.6M` | **`951.3M` · 代理 `19.25%` · 整机 `44.25%` · `11.2M`** | **31.7%** | **46.3%** | **28.3%** |
| **XHTTP `stream-one` 上行** | `902.3M` · 代理 `55.13%` · 整机 `97.26%` · `45.0M` | **`914.2M` · 代理 `15.13%` · 整机 `50.63%` · `29.1M`** | **27.1%** | **51.4%** | **64.7%** |
| **Vision XUDP 上行** | `1000.4M` · 代理 `88.11%` · 整机 `121.98%` · `41.2M` | **`1000.0M` · 代理 `61.37~63.38%` · 整机 `104.13%` · `8.4M`** | **69.7% ~ 72.0%** | **85.4% ~ 86.6%** | **19.4% ~ 20.4%** |

## 构建与运行

仓库内已内置 `third_party/boringssl`、精简版 `third_party/lshpack` 与 `third_party/nlohmann`，无需外部网络依赖即可一键构建：

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j8
ctest --test-dir build --output-on-failure
```

生成 REALITY X25519 密钥对、校验配置并启动服务端：

```bash
./build/kerlico-vless-server --x25519
./build/kerlico-vless-server -t -c examples/config.json
./build/kerlico-vless-server -c examples/config.json
```

### 环境变量

- `KERLICO_NO_URING=1`：在 Linux 上强制回落 `epoll` 后端。
- `KERLICO_NO_SOCKMAP=1`：在 Linux 上禁用 eBPF `SOCKHASH` 内核直通，回落 256 KiB `::splice()`。

## License

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`)
