# VexelOS

> **面向资源受限（256–512 MiB）单核虚拟机的「可审计混合工作负载白盒教学内核」**  
> **An Auditable Mixed-Workload Whitebox Teaching OS Kernel for Resource-Constrained Single-Core x86_64 VMs**

**VexelOS `v0.7.0`**（冻结内核基线 `ea2d812`）面向 **2026 全国大学生计算机系统能力大赛 · 操作系统设计赛 · 华东区域赛 · OS 原理赛道（`26OS_HDK` · 方向 1：操作系统内核实现）** 自主设计与实现：

- **核心命题（Kernel Thesis）**：传统教学内核常采用玩具文件系统与黑盒日志，学生难以观察真实分页、调度抢占、日志恢复与能力隔离如何协同工作。VexelOS 在 **60 个 Rust 源文件 / 37,166 行**零第三方算法依赖的 `no_std + alloc` 内核中，将四大子系统沿一条统一端到端因果链（**`demo workload`**）贯穿收口：
  > **不可变校验快照输入（`Btrfs RO` CRC32C） $\rightarrow$ 能力沙箱受限计算（`Capsicum SYS_CAP_ENTER` + CoW `fork()`） $\rightarrow$ 混合负载抢占与防反转（`EEVDF/MLFQ` 同步唤醒抢占 + `PIP`） $\rightarrow$ 崩溃一致持久化输出与校验（`ext4 JBD2 WAL` + inode-bound 清理） $\rightarrow$ 开中断 (`IF=1`) 按需双缓冲采样 `F1–F4` 遥测闭环**
- **参赛队伍 ID / Team ID**：`T2026102699913644`
- **架构与极简依赖**：`x86_64` Higher-Half 内核（`0xffffffff80000000`） · Rust `no_std + alloc`（Edition 2024，`nightly-2026-12-08`），强制 `cargo build --locked`，全仓仅 1 个直接外部 Crate（`limine 0.5.0` 及其传递依赖 `bitflags 2.13.2`）；生产内核与全部 **6 个**静态 `W^X` Ring 3 ELF 经自动化反汇编门禁与 `CR0.TS/EM` 硬件陷阱验证**零 XMM/AVX、零 x87、零硬件 `crc32`、零 `0xf4` 调试退出指令**
- **双模混合引导与 VMware 兼容边界**：Limine `v9.6.7-binary` UEFI + Legacy BIOS 单一混合 ISO（`build/vexel-os.iso`，默认 `1280×800×32` 提示并支持高达 `16 MiB` 分片双缓冲 `1920×1080`/`2560×1440`），零 VirtIO 依赖，具备 GOP `PAT WC` 探测启用、标量 64-bit MMIO 批处理、COM1 浮空总线/TX 熔断、加固 `i8042` PS/2（含辅口鼠标字节过滤）、PIT 失灵诊断兜底与 ATA PIO / Limine RAMDisk 自动回退；已完成 **QEMU（UEFI/OVMF + BIOS + ATA + PS/2 + GOP + `-serial none`）5 模式全量自动化验证**，VMware Workstation / Intel x86_64 宿主 Fusion **待按 [docs/VMWARE_CHECKLIST.md](./docs/VMWARE_CHECKLIST.md) 完成 8 项实机点验**。

---

## 核心闭环与子系统对照矩阵 / Core Closure & Subsystem Matrix

| 闭环阶段 / 子系统 | 遵循规范子集与核心机制（均支持运行时对照与白盒观测） | 核心模块 |
| :--- | :--- | :--- |
| **端到端旗舰闭环 (`demo workload`)** | `/bin/sandbox_pipeline.elf` 串接 `Btrfs RO` 快照读、2 页 CoW `fork()`、`SYS_CAP_ENTER` (`ECAPMODE`) + `CAP_DERIVE`/`CAP_REVOKE`、`RR+PIP OFF` vs `EEVDF+PIP ON` 对照、`ext4 JBD2 WAL` 逐字节回读校验、inode-bound 清理与 Buddy/SLUB 零泄漏验证，现场数据直通 `F1–F4` HUD | `bench.rs`, `user/src/bin/sandbox_pipeline.rs`, `shell.rs` |
| **引导与 HAL** | Limine v9.6.7 UEFI+BIOS 混合 ISO、HHDM、CPUID/NXE/WP/PGE/SMEP/PCIDE（无硬件 PCID 时自动回退全刷 `CR3`）、`IA32_PAT` GOP `WC` 探测重映射、7 槽位 `SYSRET` 序 GDT + `IST1` Guard、256 项 `naked_asm` IDT、100 Hz PIT + 双 PIC、COM1 阻塞锁与 TX 熔断、`i8042` PS/2 鼠标字节过滤 | `boot.rs`, `arch/*`, `serial.rs`, `fb.rs`, `drivers/ps2.rs` |
| **内存管理 (MM)** | Linux Buddy (Order `0..=10`, 20B `PageMeta`)、Linux SLUB `#[global_allocator]` (`kmalloc-16..2048`)、4K/2M 混合四级分页 + 在线 `split_2m_page`、12-bit PCID 自适应回退、VMA `BTreeMap` 与按需调页 `#PF` | `mm/{buddy,slub,vmm,vma,address_space}.rs` |
| **调度与同步** | 20 KiB `GuardedStack` + `switch_context`、**EEVDF**（全整数定点 + `vlag` + 余数无漂移）/ **MLFQ** / **RR** 热切换与策略感知同步唤醒抢占（`should_preempt_for_wakeup`）、1024 条 `RDTSC` 轨迹环、`Semaphore`、传递性 `RtMutex` **PIP**（死锁检测）与有界 20-tick 优先级反转对照试验 | `sched/*`, `sync/{spinlock,semaphore,rt_mutex}.rs` |
| **存储与文件系统** | ATA PIO LBA28/48 + 页叠加 RAMDisk 回退、统一 VFS + 动态 `/proc` + USTAR InitRD、4 KiB 页缓存（`LRU`/`Clock` 热切 + WAL 钉扎）、受控特性子集 **`ext4`** RW（Extent 0..2、RAII `Ext4TxGuard`、JBD2 WAL + Checkpoint 失败冻结只读、单锁原子 `unlink_bound`，经宿主机 `e2fsck -fn == 0` 互验）、受控只读 **`Btrfs`** 检查器（标量 CRC32C、多级 B-Tree、真实 `ROOT_REF` RW/RO 子卷，经宿主机 `btrfs check --readonly == 0` 互验） | `drivers/{ata,block}.rs`, `fs/{vfs,page_cache,ext4,btrfs,procfs,initrd,crc32c}.rs` |
| **Ring 3 & Capsicum** | 每进程独立 PML4/PCID/配额（64 VMA / 8 MiB）、`SYSCALL`/`SYSRET` + 对称 `swapgs` + 统一 `sanitize_user_frame`、**17 个**受控系统调用（含 `SYS_CAP_ENTER=203` 不可逆能力模式与 `fork()` 继承、`SYS_UNLINK=87` inode-bound 清理、`O_EXCL`）、静态 `W^X` ELF64 加载器、CoW `fork()`、Capsicum 有界能力树（512/16）+ 64 条审计环、**6 个**真实 `no_std` 用户 ELF | `arch/syscall.rs`, `user/*`, `user/src/bin/*.rs` |
| **白盒遥测 HUD** | 开中断 (`IF=1`) 按需分片双缓冲采样 **4 面板 GOP HUD (`F1–F4`)**、512B `_kprint` 聚合 + `with_batch` 批处理 + 标量 64-bit MMIO、统一单调 TSC 甘特图、`640×480` 窄屏 72 列封顶、退出 PS/2 清队防回流 | `console.rs`, `hud.rs`, `shell.rs` |

---

## 4 面板 GOP 实时遥测 HUD 截图（QEMU + OVMF/KVM 虚拟机实测）

以下 4 张截图均由 `make screenshot` 驱动冻结生产镜像 `build/vexel-os.iso`（`sha256=f2d994aaafc433829eb56b3db04fe94663cce90c9b5fb4c5e03fbbd337a9c233`）在 **QEMU + UEFI/OVMF + KVM (`1280×800 @ 32bpp`)** 中执行 `test-hugepage`、`demo fault` 与 **`demo workload`** 后自动采集（VMware 实机点验截图将在完成 [VMWARE_CHECKLIST.md](./docs/VMWARE_CHECKLIST.md) 8 项验收后独立归档）：

| `F1:Memory` — Buddy Order `0..10` & SLUB `kmalloc-16..2048` | `F2:VMM/PT` — 4/3 级 `walk_va` 页表流水图 & VMA 表 |
| :---: | :---: |
| ![F1 Memory HUD](./docs/assets/m4-hud-mem.png) | ![F2 VMM/PT HUD](./docs/assets/m4-hud-vmm.png) |
| **`F3:Sched/PIP` — 统一 TSC 甘特图 & 20t PIP 对照 (`11.0x`)** | **`F4:FS/Audit` — Page Cache、Btrfs 子卷 & `CAP_ENTER`/`CAPMODE_OPEN` 审计环** |
| ![F3 Sched/PIP HUD](./docs/assets/m4-hud-sched.png) | ![F4 FS/Audit HUD](./docs/assets/m4-hud-fs-sec.png) |

---

## 定量微基准与端到端闭环实测总览 / Quantitative Benchmark Summary

数据严格对齐最新 [`docs/BENCHMARKS.md`](./docs/BENCHMARKS.md)（由 `make bench` 驱动同一生产 ISO `sha256=f2d994aaafc433829eb56b3db04fe94663cce90c9b5fb4c5e03fbbd337a9c233` 于 QEMU + UEFI/OVMF + KVM `-cpu host` `AuthenticAMD 2494 MHz` 实测，全程 `lfence; rdtsc; lfence` 硬件序列化）：

| 评测套件 Suite | 关键指标 Metric | 实测结果 Measured Result | 核验状态与口径说明 |
| :--- | :--- | :--- | :--- |
| **Suite 1 · 内存** | 4 KiB vs 2 MiB 16 轮指针追逐（512 页冷 TLB） | 中位数 `19,075` (`37 cyc/op`, IQR `75`) vs `16,187` (`31 cyc/op`, IQR `50`) → **1.17×** | `buddy_leaked = 0`（最长单轮追逐 `~17.0 us`） |
| **Suite 1 · 分配器** | Buddy `O0`/`O9` & SLUB `64B`/`512B` | Buddy `69` / `72 cyc/op`；SLUB `125` / `124 cyc/op` | 精确合并无泄漏 |
| **Suite 2 · 调度** | `RR` / `MLFQ` / `EEVDF` 切换、IRQ0 唤醒与**跨任务同步 `SemWake2Dispatch`（非 IRQ0）** | 切换 `358` / `270` / `327 cyc/sw`；`SemWake2Dispatch` **`64.87M cyc (13t)`** (RR) vs **`2,485 cyc (0t)`** (MLFQ) vs **`4.995M cyc (1t)`** (EEVDF) | 实证非 IRQ0 同步信号量抢占生效 |
| **Suite 2 · PIP** | 有界 20-Tick 优先级反转模型 `PIP OFF` vs `PIP ON` | `22 ticks (220 ms)` → `2 ticks (20 ms)`（`548.9M` → `49.9M cyc`）→ **11.0×** | `PipInherit=1 / PipRestore=1` |
| **Suite 3 · 存储** | 隔离 Page Cache (`cap=16, 160 ops`) & `ext4` 128 KiB 顺序 I/O | **LRU `60.0%`** vs **Clock `45.0%`**（单一人为轨迹）；`ext4` WAL+刷盘写 **`24 KiB/s`**；**warm-cache read+verify（页缓存全命中，非磁盘介质吞吐）** `1,281,412 KiB/s` | `verified=true`, `cleaned=true`, `e2fsck -fn == 0`, `btrfs check == 0` |
| **Suite 4 · Ring 3** | `/bin/bench_syscall.elf`（`SYS_GETPID` + CoW `fork`） | `SYS_GETPID` **`106 cyc/call`**（1000 次）；`fork()` `17,250 cyc`；4 页 CoW `#PF` **`1,281 cyc/page`** | `buddy_leaked=0`, `pc_delta=0`, `slub_leaked=0` |
| **Suite 5 · 端到端闭环** | **`demo workload`**（`/bin/sandbox_pipeline.elf` + `RR+PIP OFF` vs `EEVDF+PIP ON`） | `SemWake` `64.87M (13t) -> 4.99M (1t)`；`PIP` `22t -> 2t`；`cow_pf=+4`, `cap_enter=+1`, `ECAPMODE=+1`, `EACCES=+1`, `revokes=+2`；Btrfs `84B` -> ext4 WAL 逐字节一致 | **`WORKLOAD PASS`**（`buddy_leaked=0`, `slub_leaked=0`, `scratch_clean=true`） |

---

## 快速开始 / Quick Start

### 1. 锁定 Rust / Cargo / Limine 源版本的容器化构建与验证（宿主机仅需 `docker` 与 `make`）

```bash
# 构建容器化工具链环境（锁定 nightly-2026-12-08、Cargo.lock 与 Limine v9.6.7 提交号）
make docker-image

# 编译 6 个 Ring 3 用户 ELF 与生产内核，打包 UEFI+BIOS 混合 ISO -> build/vexel-os.iso
make all

# 校验 El Torito BIOS+UEFI、/notices/、生产/冒烟内核及全部 6 个用户 ELF 零 SIMD/FP/0xf4 门禁
make verify-iso

# 运行 5 模式全栈自动化冒烟（BIOS+ATA / UEFI+ATA / UEFI ISO-Only: 70/70 标记 + 双 -serial none + e2fsck/btrfs）
make test-smoke

# 运行生产 ISO 全栈定量微基准与 demo workload（UEFI/OVMF + KVM）并刷新 docs/BENCHMARKS.md
make bench

# 重新导出离线排版设计文档 PDF -> docs/VexelOS-系统设计文档.pdf（需宿主机 pandoc + chromium）
bash scripts/build-docs-pdf.sh
```

### 2. 在 QEMU 中交互运行与 60 秒主线演示

```bash
make run        # 默认 UEFI (OVMF) 模式启动（自动检测宿主机 KVM 与 OVMF）
make run-bios   # Legacy BIOS 模式启动
```

进入 `vexel> ` 提示符后，直接输入 **`demo workload`** 即可一键运行全栈端到端闭环并输出 `WORKLOAD PASS`，随后立即按 **`F1`–`F4`** 钻取本次运行的实时内存、页表、调度/PIP 与 `CAP_ENTER`/`CAPMODE_OPEN` 安全审计证据（**`Esc`/`F5`/`q`** 返回）。

### 3. 在 VMware Workstation / Intel x86_64 宿主 Fusion 中实机启动（待 8 项实机点验）

> 注：Apple Silicon / ARM 宿主 VMware Fusion 不适用于直接运行 x86_64 客户机；当前单 ISO 已在 QEMU 5 模式完成自动化验证，VMware 实机兼容状态为**待验收**，请按以下步骤点验：

1. 新建虚拟机 -> **稍后安装操作系统** -> **Other / Other 64-bit**，内存 **512 MB**（256~1024 MB 均可），固件选择 **UEFI（关闭 Secure Boot）** 或 **Legacy BIOS**。
2. CD/DVD 挂载 `build/vexel-os.iso` 并勾选「启动时连接」，无需添加 VirtIO 网卡/硬盘或串口。
3. 开机后 Limine 菜单回车进入 `vexel>` 控制台：先键入 `sysinfo` 核验 `FB Cache: WC (PAT ...)` 与 `MEM` 统计，再运行 `demo workload` 与 `F1`–`F4` HUD。完整 8 项实机点验步骤见 [docs/VMWARE_CHECKLIST.md](./docs/VMWARE_CHECKLIST.md)。

---

## 文档导航 / Documentation Index

| 文档 Document | 说明 Description |
| :--- | :--- |
| [docs/DESIGN.md](./docs/DESIGN.md) | **《VexelOS 系统设计文档》**（完整 10 章参赛设计文档，围绕 Kernel Thesis 与 `demo workload` 闭环组织，含离线矢量图与 4 张 QEMU 实测 HUD 截图） |
| [docs/VexelOS-系统设计文档.pdf](./docs/VexelOS-系统设计文档.pdf) | **《VexelOS 系统设计文档》正式排版 PDF 版**（由 `scripts/build-docs-pdf.sh` 使用纯开源字体离线生成并经逐页核验） |
| [docs/TEACHING_MANUAL.md](./docs/TEACHING_MANUAL.md) | **《VexelOS 操作系统原理教学实验指导书》**（含 7 个完整实验单元，新增**实验七：跨子系统端到端能力沙箱与混合负载综合实验 `demo workload`**） |
| [docs/BENCHMARKS.md](./docs/BENCHMARKS.md) | **全栈定量微基准与端到端闭环自动评测报告**（生产 ISO 实测数据、口径说明与原始机器可读串口日志） |
| [docs/VMWARE_CHECKLIST.md](./docs/VMWARE_CHECKLIST.md) | **VMware 实机验收与希冀 GitLab 交付手册**（标准虚拟机配置、待验收 8 项点验清单、录屏动线与提交自检） |
| [docs/DEVLOG.md](./docs/DEVLOG.md) | **分阶段里程碑开发日志（M0–M6）**（架构决策、排障实录与 Carbon / Astra 独立交叉审查闭环记录） |
| [docs/AI_USAGE.md](./docs/AI_USAGE.md) | **AI 辅助开发披露台账**（严格依据赛事章程第八条逐阶段如实披露参与工具、模型与人工验收记录） |
| [docs/THIRD_PARTY.md](./docs/THIRD_PARTY.md) | **第三方组件台账与完整 BSD-2-Clause / MIT 条款**（Limine v9.6.7、Spleen 8×16、`Cargo.lock` 校验和） |

---

## 开源协议与合规声明 / License & Compliance

本仓库实行**源代码与文档分协议许可**，同时在生产 ISO `/notices/` 目录随镜像打包完整许可与第三方声明：

- **源代码与构建工程**：[MIT License](./LICENSE)（覆盖 `kernel/`、`user/`、`boot/`、`scripts/`、`Makefile`、`Dockerfile`、`Cargo.toml` 等）
- **文档与配图**：[CC BY-SA 4.0](./docs/LICENSE-DOCS.md)（覆盖 `docs/` 全部文档、PDF、配图及 `README.md` 正文）
- **AI 辅助开发合规披露**：依据赛事章程第八条全过程记录于 [docs/AI_USAGE.md](./docs/AI_USAGE.md)，仓库通过 [`.gitmessage`](./.gitmessage) 提交模板提醒并经逐提交人工/脚本核验携带 `AI-Assisted` / `AI-Tool` / `AI-Scope` 三个标准合规 Trailer。
