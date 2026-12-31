# kerlico/vless

[English](README.md) · [简体中文](README.zh-CN.md)

This C++20 module provides the `vless` inbound and landing dialer for [Kerlico](https://github.com/kerlico/kerlico). It implements the Xray-core v25/v26 wire format.

- REALITY TLS 1.3 supports hybrid X25519MLKEM768 and X25519 key exchange, HMAC-SHA512 authentication of Ed25519 certificates, replay checks and fallback to `dest` on REALITY authentication failure.
- VLESS Encryption (`mlkem768x25519plus`) supports `native`, `xorpub` and `random`, `1rtt` and `0rtt` ticket resumption, and multi-key relay chains over raw TCP (`security: "none"`), `h2c` XHTTP or inside REALITY.
- XTLS-Vision supports in-place AEAD, lock-free parallel sealing (`seal_inplace_at_seq`) and three `kCommandDirect` modes. `RawSocket` passes bytes through, `XorHeadersOnly` preserves `random` header processing and `KeepOuter` retains the outer REALITY layer.
- XHTTP over HTTP/2 supports `stream-one`, `stream-up`, `packet-up` and `auto` with 16,375 B aligned fragmentation and receive flow control. All XHTTP modes require an empty `flow`.
- CommandMux and XUDP support zero-copy mux frames and native UDP descriptor adoption.
- Linux can use eBPF `SOCKHASH` without libbpf and an `io_uring` proactor relay. Both fall back automatically. Set `KERLICO_NO_SOCKMAP=1` or `KERLICO_NO_URING=1` to disable the respective backend.

## Build and test

Use CMake 3.22 or later and a C++20 compiler. Run these commands from the repository root with Kerlico checked out at `../kerlico`. To fetch the SDK, use a fresh build directory and omit `-DKERLICO_SDK_DIR`. Select a branch or tag with `-DKERLICO_SDK_REF` (default `main`).

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DKERLICO_SDK_DIR="$PWD/../kerlico"
cmake --build build -j8
ctest --test-dir build --output-on-failure --no-tests=error
./build/kerlico-vless-server --version
```

## Check the configuration and run

The build produces the protocol library and a single-protocol server that reads the same configuration format as `kerlico-server`. Edit the [example configuration](examples/config.json) first.

Replace the example keys and UUIDs before starting the server. Generate a REALITY key pair with `xray x25519`. Put `privateKey` in the inbound settings and `publicKey` in client or landing settings. For VLESS Encryption, run `xray vlessenc` and use `decryption` on the inbound and `encryption` on the client or landing.

```bash
./build/kerlico-vless-server -t -c examples/config.json
./build/kerlico-vless-server -c examples/config.json
```

## Documentation

- The [protocol design](docs/design.md) covers the wire format, handshake, session lifecycle, data plane and configuration.
- The [Kerlico architecture](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md) explains how modules work together.
- The [optimization guide](https://github.com/kerlico/kerlico/blob/main/docs/optimization.md) covers `io_uring`, `SOCKHASH` and measured comparisons with official Xray in §§6.4, 6.6, 7.4 and 7.5.

## License

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`)
