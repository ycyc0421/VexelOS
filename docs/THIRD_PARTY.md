# 第三方组件与致谢

本文件列出 **VexelOS** 直接集成、打包、依赖或引用的第三方开源组件、引导器、Crate 与字体，并保留上游要求的版权声明与许可证全文（Third-Party Notice & Attribution）。这些声明也随生产 ISO 打包在 `/notices/` 目录中。所列许可证均与本项目的 MIT（源代码）和 CC BY-SA 4.0（文档）协议兼容。

## 一、第三方组件清单

| 组件名称 | 锁定版本 / 标签 / Commit | 上游仓库 / 来源 | 开源协议 | 在本项目中的用途 |
| :--- | :--- | :--- | :--- | :--- |
| **Limine Bootloader** | `v9.6.7-binary` (`ee5d29cd0a8034612dcd1df3f00052480db785c5`) | <https://github.com/limine-bootloader/limine> | BSD-2-Clause | UEFI (`BOOTX64.EFI` / `BOOTIA32.EFI` / `BOOTRISCV64.EFI`) 与 BIOS (`limine-bios.sys` / `limine-bios-cd.bin` / `limine-uefi-cd.bin`) 混合 ISO 引导器及 `bios-install` 工具 |
| **Spleen 8x16 Font** | `2.3.0` (`spleen-8x16.bdf`) | <https://github.com/fcambus/spleen> | BSD-2-Clause | 提取 ASCII `0x20..=0x7E`（95 个 8x16 点阵字形）静态嵌入 `kernel/src/font.rs` 用于 GOP Framebuffer 文本绘制 |
| **`limine` (Rust Crate)** | `0.5.0` | <https://crates.io/crates/limine> | MIT OR Apache-2.0 | Limine 启动协议（Base Revision 3）Rust `no_std` 请求/响应结构体绑定 |
| **`bitflags` (Rust Crate)** | `2.13.2` | <https://crates.io/crates/bitflags> | MIT OR Apache-2.0 | `limine 0.5.0` 的传递依赖，用于类型安全的位标志宏（纯 `no_std`） |
| **UW SyFi TraceLab** *(仅聚合分布统计)* | `v0.0.2` (`syfi_coding_trace.jsonl.gz`, SHA-256 `11ce51ec0a25e3d1d95b025bca2f7d1647e47571eb7cc968acd5fc64d4b4fb65`) | <https://github.com/uw-syfi/TraceLab/releases/tag/v0.0.2> | CC BY 4.0（数据集）/ Apache-2.0（脚本） | 从纯读批次中统计每批有几次读取（`n=1..15`），仅保留脱敏汇总后的直方图，供 Exp E2 的 TraceLab 负载使用。原始数据文件不入仓，直方图由 `scripts/extract_tracelab_dist.py` 校验。 |
| **`suckless sbase`** *(独立于内核的验证目录)* | `0.1` (`cmp.c` SHA-256 `c4bc7b70cd4e61e9fdb48807458cba74e29cda7730bfba42819d8c2669d15f24`、`arg.h` SHA-256 `5f4ecca1bb057a6d6301aff8f2b403e723af5dc86a5e00e8c7e5c2f56cdb9c79`) | <https://dl.suckless.org/sbase/sbase-0.1.tar.gz> | MIT License | 原样（0 行改动）放在独立于内核的验证目录 `examples/external-c-cmp/`，不进入内核与 InitRD，用于检验 VexelOS 的 38 个系统调用和执行域能否在两种架构上运行未修改的标准 C 程序 |
| **TinyCC (`tcc`)** | `release_0_9_27` (`d348a9a51d32cece842b7885d27a411436d7887b`) | <https://repo.or.cz/tinycc.git> | LGPL-2.1-or-later | 由 `scripts/build-tcc-musl.sh` 在构建镜像中以静态 musl 构建，随 x86_64 InitRD 打包到只读 `/usr/bin/tcc`，供 Execution Domain 内的真实 C 编译闭环使用；完整上游许可证随 ISO 置于 `/notices/TCC-COPYING.txt` |
| **musl C 运行库与头文件** | Ubuntu 24.04 `musl` / `musl-dev` `1.2.4-2` | <https://musl.libc.org/releases/musl-1.2.4.tar.gz> | MIT License | 随 InitRD 打包最小头文件、`crt1.o`/`crti.o`/`crtn.o`、`libc.a`、`libc.so` 与 `/lib/ld-musl-x86_64.so.1`；支撑静态 Harness/工具及 guest 内生成的动态 musl 程序 |

---

## 二、Cargo 依赖与校验和

以下清单与仓库根目录的 `Cargo.lock` 一致（构建时启用 `--locked`）：

| Crate | 版本 | 许可证 | 类型 | `Cargo.lock` 中记录的包校验和（SHA-256） |
| :--- | :--- | :--- | :--- | :--- |
| `limine` | `0.5.0` | `MIT OR Apache-2.0` | 直接依赖 | `af6d2ee42712e7bd2c787365cd1dab06ef59a61becbf87bec7b32b970bd2594b` |
| `bitflags` | `2.13.2` | `MIT OR Apache-2.0` | 传递依赖（由 `limine` 引入） | `3ded4057c258ba199e2d26386d3af3780957ecaee6c4ef4041c6b4b8b97c0b06` |

> 说明：上述 Rust Crate 均以 `MIT OR Apache-2.0` 双协议发布，本项目按与根仓库源代码一致的 MIT 条款使用。

---

## 三、工程参考与构建环境工具说明

- **链接脚本与 Limine 请求段布局**：参考了 Limine 上游模板 [limine-rust-template](https://github.com/limine-bootloader/limine-rust-template)（0BSD / Public Domain 模板示例），并针对 VexelOS 定制了 `x86_64` 与 `riscv64` 双架构 Higher-Half 入口 `_start` 与 `.limine_requests` 独立段保留规则。
- **内置用户态程序**：`/boot/initrd.tar` 中的 9 个静态 ELF（`hello.elf`、`bench_syscall.elf`、`bench_concurrent.elf`、`agent_demo.elf`、`net_demo.elf`、`swarm_demo.elf`、`mmap_demo.elf`、`contract_demo.elf`、`sh.elf`）都由仓库 `user/` 目录编译，`no_std`、页级 `W^X`，运行在用户态，不依赖第三方运行时库。
- **工作空间的设计思路**：内存工作空间（`kernel/src/fs/workspace/`）的路径分类（`Source`、`Cache`、`Local` 和 `Hidden`，其中敏感路径 `Secret` 用 `Local { is_secret: true }` 表示）、变更围栏和工作树隔离语义，受 [`stencil-hq/ovnfs`](https://github.com/stencil-hq/ovnfs)（MIT）与 [`Ephemeral-AI-Lab/layerfs`](https://github.com/Ephemeral-AI-Lab/layerfs) 启发，实现由本项目独立编写。
- **M4 运行时分发的编译器与 C 环境**：TinyCC 上游源代码以 `musl-gcc -static` 编译为只读 `/usr/bin/tcc`，其搜索路径固定为 `/usr/include`、`/usr/lib`、`/usr/lib/tcc/libtcc1.a` 与 `/lib/ld-musl-x86_64.so.1`；没有修改 TCC 功能逻辑。`musl-dev` 提供的头文件与 `crt`/`libc` 原样复制进只读 `/usr/include` 与 `/usr/lib`。TinyCC 与 musl 都不是内核代码的一部分，只在执行域按路径白名单读取。
- **构建、测试与离线排版工具**（只用于容器化构建、验证与 PDF 编译，不链接或打包进内核镜像）：
  - Rust Nightly 工具链（`nightly-2026-12-08`，含 `x86_64-unknown-none` 与 `riscv64imac-unknown-none-elf` 目标，MIT / Apache-2.0）
  - GNU Make / NASM / `binutils-riscv64-linux-gnu` / `xorriso` / `mtools` / `dosfstools` / `e2fsprogs`（`mkfs.ext4`、`e2fsck`、`debugfs`）
  - QEMU（`qemu-system-x86_64` 与 `qemu-system-riscv64`）、EDK2 UEFI 固件（`ovmf` 与 `qemu-efi-riscv64`，BSD-2-Clause-Patent）与 OpenSBI 固件（`opensbi`，BSD-2-Clause），用于双架构多核自动化冒烟测试、量化评测、HUD 截图与 5 题实验自动判分
  - Pandoc、TeX Live 2026 `XeLaTeX`（`ctex`、`xeCJK`、`unicode-math`、`booktabs`、`tcolorbox`、`fvextra`）与 `rsvg-convert`，用于离线编译《VexelOS 系统设计文档》PDF
  - PDF 嵌入的开源字体：`Source Han Sans SC`（SIL OFL 1.1）、`Noto Sans`（SIL OFL 1.1）、`Hack`（MIT License & Bitstream Vera License）、`TeX Gyre Termes` / `TeX Gyre Termes Math`（GUST Font License）、`DejaVu Sans Mono`（Bitstream Vera License / Public Domain）；PDF 中没有 Type 3 字体对象，也没有专有字体

---

## 四、上游许可证全文

### 1. Limine Bootloader

版本 `v9.6.7-binary`，commit `ee5d29cd0a8034612dcd1df3f00052480db785c5`，BSD-2-Clause。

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

### 2. Spleen 8x16 字体

版本 `v2.3.0`，BSD-2-Clause。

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

### 3. `limine` Crate

版本 `0.5.0`，MIT License。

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

### 4. `bitflags` Crate

版本 `2.13.2`，MIT License。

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

### 5. `suckless sbase` 0.1

MIT License，全文另见 `examples/external-c-cmp/LICENSE.sbase`。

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

### 6. UW SyFi TraceLab 数据集

版本 `v0.0.2`，CC BY 4.0（署名）。

```text
Dataset: UW SyFi TraceLab v0.0.2 (syfi_coding_trace.jsonl.gz, 100,939,722 bytes)
SHA-256: 11ce51ec0a25e3d1d95b025bca2f7d1647e47571eb7cc968acd5fc64d4b4fb65
Source:  https://github.com/uw-syfi/TraceLab/releases/tag/v0.0.2
License: Creative Commons Attribution 4.0 International (CC BY 4.0)
         https://creativecommons.org/licenses/by/4.0/
Usage:   Filtered to non-empty successful pure-Read turns with valid timestamps and
         aggregated into n=1..15 batch-width histograms (45,850 batches / 55,347 reads)
         for synthetic workloads driven by the real distribution in VexelOS Exp E2.
```

### 7. Hack 与 DejaVu 字体

`docs/VexelOS-系统设计文档.pdf` 中嵌入了 `Hack` 与 `DejaVu Sans Mono` 开源等宽字体子集，以下按上游要求保留完整版权声明与许可证全文（MIT License 与 Bitstream Vera License，源自上游 `Hack` 字体发行包 `LICENSE`）：

```text
The work in the Hack project is Copyright 2018 Source Foundry Authors and licensed under the MIT License

The work in the DejaVu project was committed to the public domain.

Bitstream Vera Sans Mono Copyright 2003 Bitstream Inc. and licensed under the Bitstream Vera License with Reserved Font Names "Bitstream" and "Vera"

### MIT License

Copyright (c) 2018 Source Foundry Authors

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

### BITSTREAM VERA LICENSE

Copyright (c) 2003 by Bitstream, Inc. All Rights Reserved. Bitstream Vera is a trademark of Bitstream, Inc.

Permission is hereby granted, free of charge, to any person obtaining a copy of the fonts accompanying this license ("Fonts") and associated documentation files (the "Font Software"), to reproduce and distribute the Font Software, including without limitation the rights to use, copy, merge, publish, distribute, and/or sell copies of the Font Software, and to permit persons to whom the Font Software is furnished to do so, subject to the following conditions:

The above copyright and trademark notices and this permission notice shall be included in all copies of one or more of the Font Software typefaces.

The Font Software may be modified, altered, or added to, and in particular the designs of glyphs or characters in the Fonts may be modified and additional glyphs or characters may be added to the Fonts, only if the fonts are renamed to names not containing either the words "Bitstream" or the word "Vera".

This License becomes null and void to the extent applicable to Fonts or Font Software that has been modified and is distributed under the "Bitstream Vera" names.

The Font Software may be sold as part of a larger software package but no copy of one or more of the Font Software typefaces may be sold by itself.

THE FONT SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT OF COPYRIGHT, PATENT, TRADEMARK, OR OTHER RIGHT. IN NO EVENT SHALL BITSTREAM OR THE GNOME FOUNDATION BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, INCLUDING ANY GENERAL, SPECIAL, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL DAMAGES, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF THE USE OR INABILITY TO USE THE FONT SOFTWARE OR FROM OTHER DEALINGS IN THE FONT SOFTWARE.

Except as contained in this notice, the names of Gnome, the Gnome Foundation, and Bitstream Inc., shall not be used in advertising or otherwise to promote the sale, use or other dealings in this Font Software without prior written authorization from the Gnome Foundation or Bitstream Inc., respectively. For further information, contact: fonts at gnome dot org.
```

### 8. musl 1.2.4

版本 `1.2.4-2`（Ubuntu 24.04 `musl` / `musl-dev` 包），MIT License。

```text
Copyright © 2005-2020 Rich Felker, et al.

Permission is hereby granted, free of charge, to any person obtaining
a copy of this software and associated documentation files (the
"Software"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish,
distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so, subject to
the following conditions:

The above copyright notice and this permission notice shall be
included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
```

TinyCC 的 LGPL-2.1-or-later 完整许可证原文由固定提交
`d348a9a51d32cece842b7885d27a411436d7887b` 的 `COPYING` 提供，并随 x86_64
ISO 原样打入 `/notices/TCC-COPYING.txt`；源码可通过
<https://repo.or.cz/tinycc.git> 在该提交处取得。
