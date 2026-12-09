# VexelOS

> **工业标准 `x86_64` Rust (`no_std + alloc`) 教学与原型操作系统内核**  
> **An Industry-Standard `x86_64` Rust (`no_std + alloc`) OS Kernel & Teaching Telemetry Platform**

**VexelOS**（`v0.6.0-m4` 架构基线 + M5 VMware 实机专项加固）面向 **2026 全国大学生计算机系统能力大赛 · 操作系统设计赛 · 华东区域赛 · OS 原理赛道（`26OS_HDK` · 方向 1：操作系统内核实现）** 自主设计与实现：

- **参赛队伍 ID / Team ID**：`T2026102699913644`
- **架构与语言 / Arch & Lang**：`x86_64` Higher-Half 内核（`0xffffffff80000000`） · Rust `no_std + alloc`（Edition 2024，`nightly-2026-12-08`，共 59 个源码文件 / 35,376 行代码）
- **极简依赖 / Minimal Deps**：强制 `cargo build --locked`，全仓仅 1 个直接外部 Crate（`limine 0.5.0`），零第三方堆/FS/ELF 库；内核与全部 5 个用户态 ELF 经自动化扫描与 `CR0.TS/EM` 验证**零 XMM/AVX、零 x87、零硬件 `crc32`**
- **双模混合引导与 VMware 硬件兼容设计**：Limine `v9.6.7-binary` UEFI + Legacy BIOS 混合 ISO（`build/vexel-os.iso`，默认 `1280×800×32` 提示并支持高达 `16 MiB` 分片双缓冲 `1920×1080`/`2560×1440`），**零 VirtIO 依赖**，标量 64-bit MMIO 批处理 GOP 帧缓冲 + COM1 浮空总线/TX 超时熔断安全降级 + 加固 `i8042` PS/2 + ATA PIO / Limine RAMDisk 自动回退；已完成 QEMU（UEFI/OVMF + BIOS + ATA + PS/2 + GOP + 1920×1080 高分辨率 + `-serial none`）全模式自动化验证，围绕 VMware Workstation / Intel x86_64 宿主 Fusion 规范设计，待按 [docs/VMWARE_CHECKLIST.md](./docs/VMWARE_CHECKLIST.md) 完成 8 项实机点验

---

## 核心架构特性矩阵 / Core Architecture Matrix

| 子系统 Subsystem | 工业标准实现与核心特性 Key Capabilities | 核心模块 Key Modules |
| :--- | :--- | :--- |
| **引导与 HAL** | Limine v9.6.7 UEFI+BIOS 混合 ISO、HHDM、CPUID/NXE/WP/PGE/SMEP/PCIDE、7 槽位 `SYSRET` 序 GDT + `IST1` Guard Page、256 项 `naked_asm` IDT、100 Hz PIT + 双 PIC、COM1 降级、VMware `i8042` PS/2 | `boot.rs`, `arch/*`, `serial.rs`, `fb.rs`, `drivers/ps2.rs` |
| **内存管理 (MM)** | Linux Buddy (Order `0..=10`, 20B `PageMeta`)、Linux SLUB `#[global_allocator]` (`kmalloc-16..2048`)、4K/2M 混合四级分页 + 在线 `split_2m_page`、12-bit PCID 自适应回落、VMA `BTreeMap` 与按需调页 `#PF` | `mm/{buddy,slub,vmm,vma,address_space}.rs` |
| **调度与同步** | 20 KiB `GuardedStack` + `switch_context`、**Linux 6.6+ EEVDF**（全整数定点 + `vlag` + 余数无漂移）/ **MLFQ** / **RR** 运行时无损热切换、1024 条 `RDTSC` 轨迹环、`Semaphore`、传递性 `RtMutex` **PIP**（死锁检测）与有界 20-tick 火星探路者试验 | `sched/*`, `sync/{spinlock,semaphore,rt_mutex}.rs` |
| **存储与文件系统** | ATA PIO LBA28/48 + 页叠加 RAMDisk 回退、统一 VFS + 动态 `/proc` + USTAR InitRD、4 KiB 页缓存（`LRU`/`Clock` 热切 + WAL 钉扎）、标准 **`ext4`** RW（Extent Tree 0..2、JBD2 WAL、锁内原子 `unlink_bound`，`e2fsck -fn = 0`）、原生 **`Btrfs`** RO 检查器（标量 CRC32C、多级 B-Tree、真实 `ROOT_REF` RW/RO 子卷，`btrfs check --readonly = 0`） | `drivers/{ata,block}.rs`, `fs/{vfs,page_cache,ext4,btrfs,procfs,initrd,crc32c}.rs` |
| **Ring 3 & Capsicum** | 每进程独立 PML4/PCID/配额（64 VMA / 8 MiB）、`SYSCALL`/`SYSRET` + 对称 `swapgs` + 统一 `sanitize_user_frame`、15 系统调用、静态 `W^X` ELF64 加载器、零快照 CoW `fork()`、FreeBSD **Capsicum** 有界能力派生/级联吊销（512 节点 / 16 深度）+ 64 条静态审计环、5 个真实 `no_std` 用户 ELF | `arch/syscall.rs`, `user/*`, `user/src/bin/*.rs` |
| **可视化与评测** | 开中断 (`IF=1`) 分片双缓冲（`<=1 MiB`/片、上限 `16 MiB`）**4 面板 GOP HUD (`F1–F4`)**、512B `_kprint` 聚合 + `with_batch` 批处理 + 标量 64-bit MMIO、统一单调 TSC 甘特图、`640×480` 窄屏 72 列封顶、退出 PS/2 清队防回流、4 大套件全序列化 `RDTSC` 微基准 (`bench-all`) 与 5 模式全栈自动化冒烟 | `console.rs`, `hud.rs`, `shell.rs`, `bench.rs`, `scripts/*` |

---

## 4 面板 GOP 实时遥测 HUD 实机预览 / Real-Machine HUD Captures

以下 4 张截图均为生产镜像 `build/vexel-os.iso` 在 UEFI/OVMF (`1280×800 @ 32bpp`) 下通过 `make screenshot` 实机自动抓取：

| `F1:Memory` — Buddy Order `0..10` & SLUB `kmalloc-16..2048` | `F2:VMM/PT` — 4/3 级 `walk_va` 页表流水图 & VMA 表 |
| :---: | :---: |
| ![F1 Memory HUD](./docs/assets/m4-hud-mem.png) | ![F2 VMM/PT HUD](./docs/assets/m4-hud-vmm.png) |
| **`F3:Sched/PIP` — 统一 TSC 甘特图 & 火星探路者 PIP (`11.0x`)** | **`F4:FS/Audit` — Page Cache、Btrfs 子卷 & Capsicum 审计环** |
| ![F3 Sched/PIP HUD](./docs/assets/m4-hud-sched.png) | ![F4 FS/Audit HUD](./docs/assets/m4-hud-fs-sec.png) |

---

## 定量微基准总览 / Quantitative Benchmark Summary

数据严格对齐最新 [`docs/BENCHMARKS.md`](./docs/BENCHMARKS.md)（由 `make bench` 驱动生产 ISO `sha256=327d2117015e48ad5a523a09c8b751d5abcdd5ec5e5bbfdb6ce34ffff8b7d85c` 于 UEFI/OVMF + KVM `-cpu host` `AuthenticAMD 2495 MHz` 实测，全程 `lfence; rdtsc; lfence` 硬件序列化）：

| 评测套件 Suite | 关键指标 Metric | 实测结果 Measured Result | 核验状态 Verification |
| :--- | :--- | :--- | :--- |
| **Suite 1 · 内存** | 4 KiB vs 2 MiB 16 轮指针追逐（512 页冷 TLB） | 中位数 `21,450` (`41 cyc/op`, IQR `25`) vs `18,550` (`36 cyc/op`, IQR `50`) → **1.15×** | `buddy_leaked = 0`（最长单轮追逐 `~17.9 us`） |
| **Suite 1 · 分配器** | Buddy `O0`/`O9` & SLUB `64B`/`512B` | Buddy `59` / `75 cyc/op`；SLUB `124` / `124 cyc/op` | 精确合并无泄漏 |
| **Suite 2 · 调度** | `RR` / `MLFQ` / `EEVDF` 切换 & `Wake2Dispatch` | 切换 `353` / `301` / `362 cyc/sw`；3 样本唤醒等待 **`合计 18t / 均值 6t (149.7M cyc)`** vs **`0t (600 cyc)`** vs **`0t (1,041 cyc)`** | 3 策略均 `200 sw` / `3 wake` |
| **Suite 2 · PIP** | 有界 20-Tick 火星探路者 `PIP OFF` vs `PIP ON` | `22 ticks (220 ms)` → `2 ticks (20 ms)`（`548.9M` → `49.9M cyc`）→ **11.0×** | `PipInherit=1 / PipRestore=1` |
| **Suite 3 · 存储** | 隔离 Page Cache (`cap=16, 160 ops`) & `ext4` 128 KiB | **LRU `60.0%`** (`96/64`) vs **Clock `45.0%`** (`72/88`)；`ext4` 写 `25 KiB/s` / 缓存读 **`1,308,245 KiB/s`** | `verified=true`, `e2fsck -fn = 0`, `btrfs check = 0` |
| **Suite 4 · Ring 3** | `/bin/bench_syscall.elf`（`SYS_GETPID` + CoW `fork`） | `SYS_GETPID` **`107 cyc/call`**（1000 次）；`fork()` `17,450 cyc`；4 页 CoW `#PF` **`1,743 cyc/page`** | `buddy_leaked=0`, `pc_delta=0`, `slub_leaked=0` |

---

## 快速开始 / Quick Start

### 1. Docker 一键可复现构建与验证（宿主机仅需 `docker` 与 `make`）

```bash
# 构建固定 Rust Nightly + Limine v9.6.7 + QEMU/OVMF + e2fsprogs/btrfs-progs 镜像
make docker-image

# 编译 Ring 3 用户程序与生产内核，打包混合 ISO -> build/vexel-os.iso
make build

# 校验 El Torito BIOS+UEFI、/notices/ 与全 ELF 零 XMM/x87/crc32/0xf4 门禁
make verify-iso

# 运行 5 模式全栈自动化冒烟（BIOS+ATA / UEFI+ATA / UEFI ISO-Only / 双 -serial none + e2fsck/btrfs）
make test-smoke

# 运行生产 ISO 定量微基准（UEFI/OVMF + KVM）并刷新 docs/BENCHMARKS.md
make bench

# 重新导出离线排版设计文档 PDF -> docs/VexelOS-系统设计文档.pdf（需宿主机 pandoc + chromium）
bash scripts/build-docs-pdf.sh
```

### 2. 在 QEMU 中交互运行

```bash
make run        # 默认 UEFI (OVMF) 模式启动（自动检测宿主机 KVM 与 OVMF）
make run-bios   # Legacy BIOS 模式启动
```

### 3. 在 VMware Workstation / Intel x86_64 宿主 Fusion 中实机启动（待 8 项实机点验）

> 注：Apple Silicon / ARM 宿主 VMware Fusion 不适用于直接运行 x86_64 客户机；当前单 ISO 已在 QEMU 全模式完成验证，以下为 VMware 实机点验步骤：

1. 新建虚拟机 -> **稍后安装操作系统** -> **Other / Other 64-bit**，内存 **512 MB**（256~1024 MB 均可），固件选择 **UEFI（请关闭 Secure Boot）** 或 **Legacy BIOS**。
2. CD/DVD 挂载 `build/vexel-os.iso` 并勾选「启动时连接」，无需添加 VirtIO 网卡/硬盘或串口。
3. 开机后 Limine 菜单回车进入 `vexel>` 控制台：输入 `help` 查看全部 25+ 内核命令，或直接按 **`F1`–`F4`** 打开 4 面板实时遥测 HUD（**`Esc`/`F5`/`q`** 返回）。完整 8 项实机验收步骤见 [docs/VMWARE_CHECKLIST.md](./docs/VMWARE_CHECKLIST.md)。

---

## 文档导航 / Documentation Index

| 文档 Document | 说明 Description |
| :--- | :--- |
| [docs/DESIGN.md](./docs/DESIGN.md) | **《VexelOS 系统设计文档》**（完整 10 章参赛设计文档，含离线矢量架构图、4 张 HUD 实机截图与基准深度剖析） |
| [docs/VexelOS-系统设计文档.pdf](./docs/VexelOS-系统设计文档.pdf) | **《VexelOS 系统设计文档》正式排版 PDF 版**（由 `scripts/build-docs-pdf.sh` 离线生成并经逐页视觉核验） |
| [docs/TEACHING_MANUAL.md](./docs/TEACHING_MANUAL.md) | **《VexelOS 操作系统原理教学实验指导书》**（6 个可直接用于本科 OS 课程的实验单元、命令与思考题） |
| [docs/BENCHMARKS.md](./docs/BENCHMARKS.md) | **M4 全栈定量微基准自动评测报告**（生产 ISO 实测数据与原始机器可读串口日志） |
| [docs/VMWARE_CHECKLIST.md](./docs/VMWARE_CHECKLIST.md) | **VMware 实机验收与希冀 GitLab 交付手册**（标准虚拟机配置、8 项验收清单、录屏动线与提交自检） |
| [docs/DEVLOG.md](./docs/DEVLOG.md) | **分阶段里程碑开发日志（M0–M5）**（架构决策、排障实录与多轮 Astra 交叉审查收口记录） |
| [docs/AI_USAGE.md](./docs/AI_USAGE.md) | **AI 辅助开发披露台账**（严格依据赛事章程第八条逐阶段如实披露工具、审查与验证记录） |
| [docs/THIRD_PARTY.md](./docs/THIRD_PARTY.md) | **第三方组件台账与完整 BSD-2-Clause / MIT 条款**（Limine v9.6.7、Spleen 8×16、`Cargo.lock` 校验和） |

---

## 开源协议与合规声明 / License & Compliance

本仓库实行**源代码与文档分协议许可**，同时在生产 ISO `/notices/` 目录随镜像打包完整许可与第三方声明：

- **源代码与构建工程**：[MIT License](./LICENSE)（覆盖 `kernel/`、`user/`、`boot/`、`scripts/`、`Makefile`、`Dockerfile`、`Cargo.toml` 等）
- **文档与配图**：[CC BY-SA 4.0](./docs/LICENSE-DOCS.md)（覆盖 `docs/` 全部文档、PDF、配图及 `README.md` 正文）
- **AI 辅助开发合规披露**：依据赛事章程第八条全过程记录于 [docs/AI_USAGE.md](./docs/AI_USAGE.md)，所有提交强制携带 `AI-Assisted` / `AI-Tool` / `AI-Scope` 三个标准合规 Trailer。
