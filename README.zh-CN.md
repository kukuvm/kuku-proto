# `kuku-proto` — KuKu 远控二进制帧编解码与协议契约库 (`KRP v1`)

[![CI](https://github.com/kukuvm/kuku-proto/actions/workflows/ci.yml/badge.svg)](https://github.com/kukuvm/kuku-proto/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-green.svg)](./LICENSE)

[English](./README.md) | **简体中文**

**`kuku-proto`** 定义 **KuKu Remote Protocol (`KRP v1`)** 的实时二进制帧编解码器（`ch-input` 低延迟键鼠/多指触控二进制包、`ch-video` H.264/HEVC 帧头）、设备能力协商模型、`kukuremote://` 唤起契约与脱敏诊断数据结构，依赖同为 `Apache-2.0` 许可的 [`kukuvm/kuku-core`](https://github.com/kukuvm/kuku-core)。

<p align="center">
  <img src="./assets/krp-wire-layout.svg" alt="kuku-proto KRP v1 二进制帧与协议架构" width="840" />
</p>

## 社区致谢

感谢 **[LINUX DO](https://linux.do/)** 。

## 许可证

本仓库全部代码遵循单一 **[Apache License 2.0](./LICENSE)** (`SPDX-License-Identifier: Apache-2.0`) 开源协议。
