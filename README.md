# `kuku-proto` — KuKu Remote Protocol (`KRP v1`)

[![CI](https://github.com/kukuvm/kuku-proto/actions/workflows/ci.yml/badge.svg)](https://github.com/kukuvm/kuku-proto/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-green.svg)](./LICENSE)

**English** | [简体中文](./README.zh-CN.md)

**`kuku-proto`** defines the wire-level binary codecs and capability contracts for **KuKu Remote Protocol (`KRP v1`)**:

<p align="center">
  <img src="./assets/krp-wire-layout.svg" alt="kuku-proto Wire Codec and Contracts Map" width="840" />
</p>

- **`wire`**: Zero-JSON binary frames for `ch-input` (`0x01..=0x0A`: 16-byte Little-Endian multi-touch batches, HID key chords, pointer/wheel events, cursor shape sync, input ACKs) and `ch-video` / `ch-audio` (`0x10..`: H.264/HEVC Annex-B NALUs, PCM/Opus audio, adaptive IDR/bitrate feedback).
- **`policy` & `cloud`**: Capability negotiation (`TargetCapabilities`), Ed25519 entitlement token verification, `kukuremote://` URI launch contracts, and signaling DTOs.
- **`key_chord` & `crash` & `diag`**: Cross-OS shortcut normalization and PII-redacted diagnostic report schemas.

## Usage

```toml
[dependencies]
kuku-proto = { git = "https://github.com/kukuvm/kuku-proto.git", branch = "main" }
```

```bash
cargo clippy --all-targets -- -D warnings
cargo test --locked
```

## Acknowledgements

Thanks to **[LINUX DO](https://linux.do/)** .

## License

Licensed exclusively under the **[Apache License, Version 2.0](./LICENSE)** (`SPDX-License-Identifier: Apache-2.0`).
