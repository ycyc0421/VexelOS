# 第三方组件与借鉴来源台账 (Third-Party Notice & Attribution)

本文件登记 **VexelOS** 项目中直接集成、打包、依赖或转换引用的全部第三方开源组件、引导器、Crate 与字体资源，确保来源清晰、许可证与本项目 MIT / CC-BY-SA 4.0 协议完全兼容。

| 组件名称 | 版本 / 分支 | 上游仓库 / 来源 | 开源协议 | 在本项目中的用途 |
| :--- | :--- | :--- | :--- | :--- |
| **Limine Bootloader** | `v9.x-binary` (`v9.6.7`, commit `ee5d29cd0a80`) | <https://github.com/limine-bootloader/limine> | BSD-2-Clause | UEFI (`BOOTX64.EFI` / `BOOTIA32.EFI`) 与 BIOS (`limine-bios.sys` / `limine-bios-cd.bin` / `limine-uefi-cd.bin`) 混合 ISO 引导器及 `bios-install` 工具 |
| **`limine` (Rust Crate)** | `0.5.0` | <https://crates.io/crates/limine> | MIT OR Apache-2.0 | Limine 启动协议（Base Revision 3）Rust `no_std` 请求/响应结构体绑定 |
| **`bitflags` (Rust Crate)** | `2.13.2` | <https://crates.io/crates/bitflags> | MIT OR Apache-2.0 | `limine 0.5.0` 的传递依赖，用于类型安全的位标志宏（纯 `no_std`） |
| **Spleen 8x16 Font** | `2.3.0` (`spleen-8x16.bdf`) | <https://github.com/fcambus/spleen> | BSD-2-Clause | 提取 ASCII `0x20..=0x7E`（95 个 8x16 点阵字形）静态嵌入 `kernel/src/font.rs` 用于 GOP Framebuffer 文本绘制 |

---

## 工程参考说明

- **链接脚本与 Limine 请求段布局**：参考了 Limine 官方模板 [limine-rust-template](https://github.com/limine-bootloader/limine-rust-template)（BSD-0-Clause / Public Domain 模板示例），并针对 VexelOS 独立定制了 Higher-Half 入口 `_start` 与 `.limine_requests` 独立段保留规则。
- **构建与测试环境工具**（仅存在于 `Dockerfile` 构建/测试镜像中，不静态链接进内核镜像）：
  - Rust Nightly 工具链（`nightly-2026-12-08`，MIT / Apache-2.0）
  - GNU Make / NASM / `xorriso` / `mtools` / `dosfstools`
  - QEMU (`qemu-system-x86`) 与 EDK2 OVMF 固件（仅用于开发期自动化冒烟测试与截图验证）

---

## 第三方完整版权声明保留

### Limine Bootloader & Spleen 8x16 (BSD-2-Clause)

- Limine Bootloader: Copyright (c) 2019-2026 Mintsuki and contributors. Released under the BSD 2-Clause License.
- Spleen 8x16: Copyright (c) 2018-2026, Frederic Cambus. Released under the BSD 2-Clause License.
