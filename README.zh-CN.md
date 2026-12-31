# kerlico/vless

[English](README.md) · [简体中文](README.zh-CN.md)

本模块使用 C++20 实现 [Kerlico](https://github.com/kerlico/kerlico) 的 `vless` 入站和落地拨号器，采用 Xray-core v25/v26 的报文格式。

- REALITY TLS 1.3 支持混合密钥交换 X25519MLKEM768 和 X25519、基于 HMAC-SHA512 的 Ed25519 证书认证及重放检查。REALITY 认证失败时会尝试回落到 `dest`。
- VLESS Encryption（`mlkem768x25519plus`）支持 `native`、`xorpub`、`random` 三种模式、`1rtt` 握手、`0rtt` 票据恢复及多密钥中继链，可运行在裸 TCP（`security: "none"`）、`h2c` XHTTP 或 REALITY 内层。
- XTLS-Vision 支持原地 AEAD、无锁多核并行加密（`seal_inplace_at_seq`）和三种 `kCommandDirect` 模式。`RawSocket` 直接透传字节，`XorHeadersOnly` 保留 `random` 模式的记录头处理，`KeepOuter` 保留外层 REALITY。
- 基于 HTTP/2 的 XHTTP 支持 `stream-one`、`stream-up`、`packet-up` 和 `auto`，按 16,375 B 对齐分片并执行接收流量控制。所有 XHTTP 模式都要求 `flow` 为空。
- CommandMux 和 XUDP 支持零拷贝复用帧和原生 UDP 描述符接管。
- Linux 可使用无需 libbpf 的 eBPF `SOCKHASH` 和基于 `io_uring` 的 Proactor 中继。两者均支持自动回退，可分别用 `KERLICO_NO_SOCKMAP=1` 和 `KERLICO_NO_URING=1` 禁用。

## 构建和测试

需要 CMake 3.22 或更高版本和支持 C++20 的编译器。在仓库根目录执行以下命令，假设 Kerlico 源码位于 `../kerlico`。如需自动获取 SDK，请使用全新的构建目录并省略 `-DKERLICO_SDK_DIR`。可通过 `-DKERLICO_SDK_REF` 指定分支或标签，默认值为 `main`。

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DKERLICO_SDK_DIR="$PWD/../kerlico"
cmake --build build -j8
ctest --test-dir build --output-on-failure --no-tests=error
./build/kerlico-vless-server --version
```

## 检查配置并运行

构建会生成协议库和单协议服务器。服务器使用与 `kerlico-server` 相同的配置格式。请先编辑[示例配置](examples/config.json)。

启动前请替换示例密钥和 UUID。用 `xray x25519` 生成 REALITY 密钥对，将 `privateKey` 填入入站设置，将 `publicKey` 填入客户端或落地设置。使用 VLESS Encryption 时，运行 `xray vlessenc`，入站使用 `decryption`，客户端或落地使用 `encryption`。

```bash
./build/kerlico-vless-server -t -c examples/config.json
./build/kerlico-vless-server -c examples/config.json
```

## 文档

- [协议设计](docs/zh/design.md)介绍报文格式、握手、会话生命周期、数据面和配置。
- [Kerlico 系统架构](https://github.com/kerlico/kerlico/blob/main/docs/zh/architecture.md)介绍各模块如何协作。
- [优化指南](https://github.com/kerlico/kerlico/blob/main/docs/zh/optimization.md)第 6.4、6.6、7.4 和 7.5 节介绍 `io_uring`、`SOCKHASH` 以及与官方 Xray 的性能对比。

## 许可证

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`)
