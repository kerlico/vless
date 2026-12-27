# kerlico/vless

VLESS server inbound and landing dialer for [Kerlico](https://github.com/kerlico/kerlico), written in C++20 and byte-level compatible with Xray-core v25/v26:

- **REALITY TLS 1.3**: X25519MLKEM768 (post-quantum hybrid) and X25519 key exchange, HMAC-SHA512 Ed25519 certificate auth, an anti-replay filter, and transparent fallback to the camouflage `dest` on any auth failure.
- **VLESS Encryption (`mlkem768x25519plus`)**: Xray-core v25/v26 compatible post-quantum handshake (`native` / `xorpub` / `random`, `1rtt` / `0rtt` ticket resumption, multi-key relay chains) over raw TCP (`security: "none"`), `h2c` XHTTP, or layered inside REALITY.
- **XTLS-Vision**: inline zero-copy AEAD with lock-free multi-core parallel sealing (`seal_inplace_at_seq`), 3-mode `kCommandDirect` (`RawSocket` passthrough, `XorHeadersOnly` for `random`, `KeepOuter` when nested in REALITY).
- **XHTTP over HTTP/2**: `stream-one` / `stream-up` / `packet-up` / `auto` modes, 16375 B aligned fragmentation, strict receive flow control.
- **CommandMux / XUDP**: zero-copy mux frames plus native UDP fd takeover.
- **Linux data-plane acceleration**: eBPF `SOCKHASH` kernel passthrough (zero libbpf dependency) and an `io_uring` Proactor relay, both with automatic fallback (`KERLICO_NO_SOCKMAP=1` / `KERLICO_NO_URING=1`).

Server inbound aliases: `vless`. Landing role: yes (`vless` landing endpoints).

## Build and test

```bash
cmake -S . -B build -DKERLICO_SDK_DIR=<path to a kerlico checkout>   # omit to fetch kerlico/kerlico
cmake --build build -j8
ctest --test-dir build --output-on-failure
```

This builds the protocol library and the single-protocol server `kerlico-vless-server`, which reads the same config format as `kerlico-server`:

```bash
./build/kerlico-vless-server -t -c examples/config.json   # check a config
./build/kerlico-vless-server -c examples/config.json
```

Generate a REALITY key pair with `xray x25519` (put `privateKey` in the node settings and `publicKey` in client / landing configs). Generate `VLESS Encryption` keys with `xray vlessenc` (put `decryption` in the inbound node settings and `encryption` in client / landing configs).

## Documentation

- [docs/design.md](docs/design.md): wire format, handshake, data plane, configuration.
- [kerlico/kerlico docs/architecture.md](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md): overall design.
- [kerlico/kerlico docs/optimization.md](https://github.com/kerlico/kerlico/blob/main/docs/optimization.md) §6.4, §6.6, §7.4, §7.5: io_uring and SOCKHASH techniques and the measured baselines vs official Xray.

## License

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`)
