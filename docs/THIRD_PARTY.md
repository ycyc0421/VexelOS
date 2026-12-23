# 第三方组件与借鉴来源台账 (Third-Party Notice & Attribution)

本文件登记 **VexelOS** 项目中直接集成、打包、依赖或转换引用的全部第三方开源组件、引导器、Crate 与字体资源，并完整保留上游要求的版权声明与许可证条款（随生产 ISO 镜像一同打包至 `/notices/` 目录），确保来源清晰、许可证与本项目 MIT（源代码）/ CC-BY-SA 4.0（文档）协议完全兼容。

## 一、第三方组件清单

| 组件名称 | 锁定版本 / 标签 / Commit | 上游仓库 / 来源 | 开源协议 | 在本项目中的用途 |
| :--- | :--- | :--- | :--- | :--- |
| **Limine Bootloader** | `v9.6.7-binary` (`ee5d29cd0a8034612dcd1df3f00052480db785c5`) | <https://github.com/limine-bootloader/limine> | BSD-2-Clause | UEFI (`BOOTX64.EFI` / `BOOTIA32.EFI` / `BOOTRISCV64.EFI`) 与 BIOS (`limine-bios.sys` / `limine-bios-cd.bin` / `limine-uefi-cd.bin`) 混合 ISO 引导器及 `bios-install` 工具 |
| **Spleen 8x16 Font** | `2.3.0` (`spleen-8x16.bdf`) | <https://github.com/fcambus/spleen> | BSD-2-Clause | 提取 ASCII `0x20..=0x7E`（95 个 8x16 点阵字形）静态嵌入 `kernel/src/font.rs` 用于 GOP Framebuffer 文本绘制 |
| **`limine` (Rust Crate)** | `0.5.0` | <https://crates.io/crates/limine> | MIT OR Apache-2.0 | Limine 启动协议（Base Revision 3）Rust `no_std` 请求/响应结构体绑定 |
| **`bitflags` (Rust Crate)** | `2.13.2` | <https://crates.io/crates/bitflags> | MIT OR Apache-2.0 | `limine 0.5.0` 的传递依赖，用于类型安全的位标志宏（纯 `no_std`） |
| **UW SyFi TraceLab** *(仅聚合分布统计)* | `v0.0.2` (`syfi_coding_trace.jsonl.gz`, SHA-256 `11ce51ec0a25e3d1d95b025bca2f7d1647e47571eb7cc968acd5fc64d4b4fb65`) | <https://github.com/uw-syfi/TraceLab/releases/tag/v0.0.2> | CC BY 4.0（数据集）/ Apache-2.0（脚本） | 仅提取脱敏聚合后的 `n=1..15` 纯读批宽直方图用于 Exp E2 真实分布合成负载（原始大文件不入仓），由 `scripts/extract_tracelab_dist.py` 验真 |
| **`suckless sbase`** *(独立仓外验证目录)* | `0.1` (`cmp.c` SHA-256 `c4bc7b70cd4e61e9fdb48807458cba74e29cda7730bfba42819d8c2669d15f24`、`arg.h` SHA-256 `5f4ecca1bb057a6d6301aff8f2b403e723af5dc86a5e00e8c7e5c2f56cdb9c79`) | <https://dl.suckless.org/sbase/sbase-0.1.tar.gz> | MIT License | 以 **0 行改动**置于独立仓外验证目录 `examples/external-c-cmp/`（不进内核与 InitRD），验证 VexelOS 38 项 ABI 与 `AgentDomain` 运行未修改标准 C 程序的双架构通用性 |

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

- **链接脚本与 Limine 请求段布局**：参考了 Limine 官方模板 [limine-rust-template](https://github.com/limine-bootloader/limine-rust-template)（BSD-0-Clause / Public Domain 模板示例），并针对 VexelOS 独立定制了 `x86_64` 与 `riscv64` 双架构 Higher-Half 入口 `_start` 与 `.limine_requests` 独立段保留规则。
- **内置用户态静态 ELF 产物**：内核镜像打包的 `/boot/initrd.tar` 包含 9 个由仓库 `user/` 目录独立编译的纯 `no_std` 静态页级 `W^X` Ring 3 ELF（`hello.elf`、`bench_syscall.elf`、`bench_concurrent.elf`、`agent_demo.elf`、`net_demo.elf`、`swarm_demo.elf`、`mmap_demo.elf`、`contract_demo.elf`、`sh.elf`），零第三方运行时库依赖。
- **内核原生工作空间引擎架构理念启发致谢**：VexelOS 内核原生 4 层内存态工作空间引擎（`kernel/src/fs/workspace/`）在路径分类（`Source` / `Cache` / `Local` / `Hidden`）、`Change-Time Fence` 变更围栏及工作树隔离语义方面，受到开源项目 [**`stencil-hq/ovnfs`**](https://github.com/stencil-hq/ovnfs)（MIT License）与 [**`Ephemeral-AI-Lab/layerfs`**](https://github.com/Ephemeral-AI-Lab/layerfs) 架构理念的启发；本项目的全部实现均为 **100% 独立原生 `no_std` Rust 原创代码（零代码复制）**，在内核态重构为整文件 blob 内容寻址（SHA-256，以 4 KiB 物理页承载）、不可变扁平 `Manifest`（结合历史唯一页数缓存）、单一 `WorkspaceQuotaLedger` 总账与文件级 SHA-256 三路冲突预检，并与 VexelOS 执行域（`AgentDomain`）、受 Capsicum 启发的能力隔离、层次化资源账本（`SandboxMemAccount`）及两层确定性公平调度（Stride + EEVDF + 跨域 PIP）深度融合。
- **构建、测试与离线排版环境工具**（仅用于容器化构建、验证与 PDF 编译，不静态链接或打包进内核镜像）：
  - Rust Nightly 工具链（`nightly-2026-12-08`，含 `x86_64-unknown-none` 与 `riscv64imac-unknown-none-elf` 目标，MIT / Apache-2.0）
  - GNU Make / NASM / `binutils-riscv64-linux-gnu` / `xorriso` / `mtools` / `dosfstools` / `e2fsprogs`（`mkfs.ext4`、`e2fsck`、`debugfs`）
  - QEMU（`qemu-system-x86_64` 与 `qemu-system-riscv64`）、EDK2 UEFI 固件（`ovmf` 与 `qemu-efi-riscv64`，BSD-2-Clause-Patent）与 OpenSBI 固件（`opensbi`，BSD-2-Clause，用于双架构多核自动化冒烟测试、量化评测、HUD 截图与 5 题实验自动判分）
  - Pandoc、TeX Live 2026 `XeLaTeX`（`ctex`、`xeCJK`、`unicode-math`、`booktabs`、`tcolorbox`）、`rsvg-convert` 与纯开源嵌入字体族（`Source Han Serif SC` / `Source Han Sans SC` [SIL OFL 1.1]、`TeX Gyre Termes` / `Latin Modern Math` / `TeX Gyre Termes Math` [GUST Font License]、`Noto Sans` [SIL OFL 1.1]、`DejaVu Sans Mono` [Bitstream Vera / Public Domain]，用于 100% 离线编译出版级《VexelOS 系统设计文档》PDF，0 Type 3 对象、0 专有字体）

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
the Software, and to permit persons to whom the
Software is furnished to do so, subject to the
following conditions:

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

### 5. `suckless sbase` (`0.1`, MIT License — `examples/external-c-cmp/LICENSE.sbase`)

```text
MIT License

© 2011 Connor Lane Smith <cls@lubutu.com>
© 2011-2016 Dimitris Papastamos <sin@2f30.org>
© 2014-2016 Laslo Hunhold <dev@frign.de>

Permission is hereby granted, free of charge, to any person obtaining a
copy of this software and associated documentation files (the "Software"),
to deal in the Software without restriction, including without limitation
the rights to use, copy, modify, merge, publish, distribute, sublicense,
and/or sell copies of the Software, and to permit persons to whom the
Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.  IN NO EVENT SHALL
THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
DEALINGS IN THE SOFTWARE.
```

### 6. UW SyFi TraceLab Dataset (`v0.0.2`, CC BY 4.0 Attribution)

```text
Dataset: UW SyFi TraceLab v0.0.2 (syfi_coding_trace.jsonl.gz, 100,939,722 bytes)
SHA-256: 11ce51ec0a25e3d1d95b025bca2f7d1647e47571eb7cc968acd5fc64d4b4fb65
Source:  https://github.com/uw-syfi/TraceLab/releases/tag/v0.0.2
License: Creative Commons Attribution 4.0 International (CC BY 4.0)
         https://creativecommons.org/licenses/by/4.0/
Usage:   Filtered to non-empty successful pure-Read turns with valid timestamps and
         aggregated into n=1..15 batch-width histograms (45,850 batches / 55,347 reads)
         for Real-Distribution-Driven Synthetic Workload evaluation in VexelOS Exp E2.
```
