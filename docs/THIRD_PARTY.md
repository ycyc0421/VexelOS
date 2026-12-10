# 第三方组件与借鉴来源台账 (Third-Party Notice & Attribution)

本文件登记 **VexelOS** 项目中直接集成、打包、依赖或转换引用的全部第三方开源组件、引导器、Crate 与字体资源，并完整保留上游要求的版权声明与许可证条款（随生产 ISO 镜像一同打包至 `/notices/` 目录），确保来源清晰、许可证与本项目 MIT（源代码）/ CC-BY-SA 4.0（文档）协议完全兼容。

## 一、第三方组件清单

| 组件名称 | 锁定版本 / 标签 / Commit | 上游仓库 / 来源 | 开源协议 | 在本项目中的用途 |
| :--- | :--- | :--- | :--- | :--- |
| **Limine Bootloader** | `v9.6.7-binary` (`ee5d29cd0a8034612dcd1df3f00052480db785c5`) | <https://github.com/limine-bootloader/limine> | BSD-2-Clause | UEFI (`BOOTX64.EFI` / `BOOTIA32.EFI`) 与 BIOS (`limine-bios.sys` / `limine-bios-cd.bin` / `limine-uefi-cd.bin`) 混合 ISO 引导器及 `bios-install` 工具 |
| **Spleen 8x16 Font** | `2.3.0` (`spleen-8x16.bdf`) | <https://github.com/fcambus/spleen> | BSD-2-Clause | 提取 ASCII `0x20..=0x7E`（95 个 8x16 点阵字形）静态嵌入 `kernel/src/font.rs` 用于 GOP Framebuffer 文本绘制 |
| **`limine` (Rust Crate)** | `0.5.0` | <https://crates.io/crates/limine> | MIT OR Apache-2.0 | Limine 启动协议（Base Revision 3）Rust `no_std` 请求/响应结构体绑定 |
| **`bitflags` (Rust Crate)** | `2.13.2` | <https://crates.io/crates/bitflags> | MIT OR Apache-2.0 | `limine 0.5.0` 的传递依赖，用于类型安全的位标志宏（纯 `no_std`） |
| **`mini-pi` (Companion Coding Agent)** | `b7af7e18ee1a3eea28dd50a946396b537e665c15` | <https://github.com/ycyc0421/mini-pi> | MIT | 伴生独立开源仓库的锁定源码快照（`third_party/mini-pi/`，零外部 Crate 依赖，内置纯整数 RFC 8446 TLS 1.3 客户端：`X25519` + `ChaCha20-Poly1305` + `SHA-256`/`SHA-512`/`HKDF` + 纯整数 ECDSA P-256 / Ed25519 / RSA-PSS-SHA256 `CertificateVerify` 验签 + X.509 SPKI SHA-256 指纹钉扎），用于 100% 离线复现构建 `/bin/mini_pi.elf` 与运行零依赖 HTTP/TLS 1.3 Mock/Proxy LLM 桥接器 |

---

## 二、`Cargo.lock` 依赖 Crate 许可证与校验和汇总

以下清单与仓库根目录 `Cargo.lock`（构建强制启用 `--locked`）保持严格一致：

| Crate | 版本 | 许可证 | 类型 | `Cargo.lock` SHA-256 校验和 |
| :--- | :--- | :--- | :--- | :--- |
| `limine` | `0.5.0` | `MIT OR Apache-2.0` | 直接依赖 | `af6d2ee42712e7bd2c787365cd1dab06ef59a61becbf87bec7b32b970bd2594b` |
| `bitflags` | `2.13.2` | `MIT OR Apache-2.0` | 传递依赖（由 `limine` 引入） | `3ded4057c258ba199e2d26386d3af3780957ecaee6c4ef4041c6b4b8b97c0b06` |

> 说明：上述 Rust Crate 均以 `MIT OR Apache-2.0` 双协议发布，本项目选择与根仓库源代码一致的 MIT 协议条款进行合规集成。

---

## 三、工程参考与构建环境工具说明

- **链接脚本与 Limine 请求段布局**：参考了 Limine 官方模板 [limine-rust-template](https://github.com/limine-bootloader/limine-rust-template)（BSD-0-Clause / Public Domain 模板示例），并针对 VexelOS 独立定制了 Higher-Half 入口 `_start` 与 `.limine_requests` 独立段保留规则。
- **AI-Native Checkout 引擎架构理念启发致谢**：VexelOS 内核原生 `/wt` Checkout 引擎（`kernel/src/fs/checkout.rs`）在路径分类（`Source` / `Cache` / `Local` / `Hidden`）、`Change-Time Fence` 变更围栏及工作树隔离语义方面，受到开源项目 [**`stencil-hq/ovnfs`**](https://github.com/stencil-hq/ovnfs)（MIT License）架构理念的启发；本项目的全部实现均为 **100% 独立原生 `no_std` Rust 原创代码（零代码复制）**，并在内核态与 VexelOS 进程隔离（Capsicum `cap_enter` + 血缘绑定）、统一内存硬配额（`SandboxMemAccount`）及多级 QoS 调度（`AgentRole` + 公平带 `PIP` + `IDLE_GC`）深度融合。
- **构建与测试环境工具**（仅存在于 `Dockerfile` 构建/测试镜像中，不静态链接或打包进内核镜像）：
  - Rust Nightly 工具链（`nightly-2026-12-08`，MIT / Apache-2.0）
  - GNU Make / NASM / `xorriso` / `mtools` / `dosfstools` / `e2fsprogs`（`mkfs.ext4`、`e2fsck`、`debugfs`）/ `btrfs-progs`（`mkfs.btrfs`、`btrfs check`）
  - QEMU (`qemu-system-x86`) 与 EDK2 OVMF 固件（仅用于开发期自动化冒烟测试与截图验证）

---

## 四、上游完整版权声明与许可证全文（BSD-2-Clause / MIT）

### 1. Limine Bootloader (`v9.6.7-binary`, commit `ee5d29cd0a8034612dcd1df3f00052480db785c5`)

```text
Copyright (C) 2019-2025 Mintsuki and contributors.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### 2. Spleen 8x16 Bitmap Font (`v2.3.0`)

```text
Copyright (c) 2018-2026, Frederic Cambus
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

  * Redistributions of source code must retain the above copyright
    notice, this list of conditions and the following disclaimer.

  * Redistributions in binary form must reproduce the above copyright
    notice, this list of conditions and the following disclaimer in the
    documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS
BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
POSSIBILITY OF SUCH DAMAGE.
```

### 3. `limine` Rust Crate (`0.5.0`, MIT License)

```text
MIT License

Copyright (c) 2021 Anhad Singh, 2024 Lysander Mealy

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### 4. `bitflags` Rust Crate (`2.13.2`, MIT License)

```text
Copyright (c) 2014 The Rust Project Developers

Permission is hereby granted, free of charge, to any
person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the
Software without restriction, including without
limitation the rights to use, copy, modify, merge,
publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software
is furnished to do so, subject to the following
conditions:

The above copyright notice and this permission notice
shall be included in all copies or substantial portions
of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF
ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED
TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT
SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR
IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
DEALINGS IN THE SOFTWARE.
```

### 5. `mini-pi` Companion Coding Agent (`b7af7e18ee1a3eea28dd50a946396b537e665c15`, MIT License)

```text
MIT License

Copyright (c) 2026 ycyc0421 & VexelOS Contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
