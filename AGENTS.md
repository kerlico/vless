# kerlico/vless

VLESS inbound (`tcp` + XTLS-Vision + REALITY, `xhttp` + REALITY, `VLESS Encryption` `mlkem768x25519plus` over raw TCP / `h2c` XHTTP / layered REALITY, CommandMux / XUDP) and landing dialer. Part of the Kerlico proxy server; see https://github.com/kerlico/kerlico. This repository owns exactly one protocol: everything under `src/` and `tests/` plus its private `third_party/`.

## Read first

| Before you change… | Read |
|---|---|
| anything | the main repo's [docs/standards.md](https://github.com/kerlico/kerlico/blob/main/docs/standards.md) |
| this protocol's design | `docs/design.md` here |
| module boundaries, exits, landings | [docs/architecture.md](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md) |
| data-plane hot paths | [docs/optimization.md](https://github.com/kerlico/kerlico/blob/main/docs/optimization.md) |

## Change rules

- `src/module.cpp` is the only entry point: it defines `kerlico::modules::vless()` and owns all JSON config parsing. The server reaches this protocol in no other way.
- The inbound only authenticates and hands off flows; only the SDK's `kerlico-outbound` dials.
- Landing credentials never appear in logs, the API or error messages.
- A design change updates `docs/design.md` in the same change. All docs, comments and commit messages are in English, with mermaid diagrams for structure and flow.
- `cmake/KerlicoSdk.cmake` is a byte-identical copy of the main repo's `sdk/cmake/KerlicoSdk.cmake`; do not edit it here.

## Verify

```bash
cmake -S . -B build -DKERLICO_SDK_DIR=<path to a kerlico checkout>
cmake --build build -j8 && ctest --test-dir build --output-on-failure
```

Omit `-DKERLICO_SDK_DIR` to fetch the SDK from `kerlico/kerlico` at `KERLICO_SDK_REF` (default `main`). The result is a single-protocol `kerlico-vless-server` reading the same config format as `kerlico-server` (check one with `-t -c <file>`).

The main repository consumes this repository as the submodule `protocols/vless`; a merged change there is followed by a submodule bump in kerlico/kerlico.
