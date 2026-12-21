# VexelOS 文档许可声明 (Documentation License)

Copyright (c) 2026 VexelOS Team (`T2026102699913644`).

## 适用范围划分（代码 vs 文档）

为确保源代码再分发与文档署名共享的法律边界清晰，本仓库采用**代码与文档分协议许可**策略：

1. **文档内容 — CC BY-SA 4.0**（本文件适用范围）：
   - 包括仓库 `docs/` 目录下的全部系统设计文档、教学实验指导书、性能评测报告、AI 辅助开发合规披露台账（`AI_USAGE.md`）、VMware 验收手册、离线矢量架构图与实机截图（`docs/images/`、`docs/assets/`），各实验指导说明（`labs/*/README.md`），以及根目录 `README.md` 中的说明性正文。
   - 均采用 **Creative Commons Attribution-ShareAlike 4.0 International (CC BY-SA 4.0)** 许可协议发布。
2. **源代码与构建工程 — MIT License**：
   - 包括 `kernel/` 与 `user/` 下的全部 Rust 源码、链接脚本与构建脚本，`labs/*/exercise.patch` 教学补丁，`boot/` 引导配置，`scripts/` 自动化脚本，以及 `Makefile`、`Dockerfile`、`Cargo.toml`、`.cargo/config.toml`、`rust-toolchain.toml` 等工程配置文件。
   - 均遵循仓库根目录标准 [LICENSE](../LICENSE)（MIT License）。
3. **第三方组件与字体资源**：
   - 内核静态嵌入的点阵字库（`kernel/src/font.rs` 源自 Spleen 8x16，BSD-2-Clause）、打包进 ISO 的 Limine 引导器（BSD-2-Clause）以及 Rust 依赖 Crate（MIT OR Apache-2.0）分别保留其原有许可证条款，完整文本详见 [THIRD_PARTY.md](./THIRD_PARTY.md)（并随生产 ISO 打包至 `/notices/`）。

## CC BY-SA 4.0 协议摘要

您可以自由地：

- **共享** — 在任何媒介以任何形式复制、发行本作品。
- **演绎** — 修改、转换或以本作品为基础进行创作，且可用于任何目的，甚至商业性目的。

惟须遵守下列条件：

- **署名 (Attribution)** — 您必须给出适当的署名（`VexelOS Team, T2026102699913644`），提供指向本许可协议的链接，同时标明是否对原始作品作了修改。
- **相同方式共享 (ShareAlike)** — 如果您再混合、转换或者基于本作品进行创作，您必须基于与原先许可协议相同的许可协议分发您贡献的作品。
- **没有附加限制** — 您不得适用法律术语或者技术措施从而限制其他人做许可协议允许的事情。

完整法律文本请参阅：
<https://creativecommons.org/licenses/by-sa/4.0/legalcode>
