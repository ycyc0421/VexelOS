# VexelOS

基于 `no_std` Rust 的 `x86_64` & `RISC-V 64` 双架构多核白盒教学操作系统内核（v0.7.0）——以**执行域**（Execution Domain）为统一资源管理抽象

`no_std Rust` · `x86_64 & RISC-V 64 Dual-Arch` · `4-Core SMP` · `Execution Domain` · `Zero-VirtIO Hardware` · `ext4 + JBD2 WAL` · `500-Pt Auto-Graded Labs`

VexelOS 是一套从零构建的双架构（`x86_64` 与 `RISC-V 64`）多核通用白盒教学操作系统内核。系统以**执行域**（Execution Domain）作为 CPU、内存、工作空间与进程树的统一资源管理对象，在同一套源树上完整覆盖双架构 HAL（`x86_64` 四级 PML4+PCID / APIC 与 `RISC-V 64` 三级 Sv39+ASID+软件 A/D / OpenSBI / PLIC）、跨双架构复用的零 VirtIO 真实硬件驱动栈（PCI/PCIe ECAM `ich9-ahci` SATA DMA、Intel `e1000`、PAT WC / `ramfb` 2D 脏矩形双缓冲 GOP）、真实 on-CPU 执行域记账与两层公平调度（外层 Stride + 内层 EEVDF + 跨域 PIP）、事务化域归属状态机与逻辑/物理双口径内存分账（含不可变 InitRD ELF 只读页共享 `mm::elf_cache`）、与宿主机 `e2fsck -fn` 互认的 `ext4` Extent + `JBD2` 预写日志底座、内存态工作空间引擎（`fs/workspace`）及受 Capsicum 启发的能力隔离原语，并配套开中断四面板实时教学 HUD 与 5 套 100 分制双架构自动判分实验。

![VexelOS 双架构四层模块化多核内核总体架构图](./docs/images/vexelos-arch.svg)

## 30 秒快速上手与双架构一键命令

VexelOS 通过容器化锁定工具链（Rust `nightly-2026-12-08`，含 `x86_64-unknown-none` 与 `riscv64imac-unknown-none-elf`）实现全离线编译、双架构运行、自动化冒烟与 5 题自动判分：

```bash
make docker-image        # 首次构建锁定双架构 Rust / Limine / QEMU / EDK2 / OpenSBI 容器

# x86_64 主线（BIOS/UEFI 双模 + VMware 实机兼容 + KVM 高精度实测）
make iso                 # 离线编译 9 个静态 W^X Ring 3 ELF 与 BIOS/UEFI 双模 ISO
make verify-iso          # 静态审计 El Torito、/notices/、9/9 W^X 与零 FP/SIMD 指令
make run                 # 以 4 核 SMP + UEFI/OVMF + Intel e1000 启动（按 F1–F4 打开 HUD）
make test-smoke          # 运行 8 模式全栈冒烟测试与 65 场景掉电恢复（含外层 e2fsck -fn == 0）

# RISC-V 64 双架构对等验证（QEMU virt + UEFI BOOTRISCV64.EFI + OpenSBI + Sv39 + PCIe ECAM）
make iso-rv64            # 同源编译 9 个 EM_RISCV 静态 W^X ELF 与 RV64 UEFI ISO
make verify-iso-rv64     # 静态审计 BOOTRISCV64.EFI、9/9 EM_RISCV W^X 与零 F/D/Q/V 指令
make test-smoke-rv64     # 运行 RV64 1 核 RAMDisk + 4 核 PCIe AHCI/e1000/ramfb 冒烟与 e2fsck

# 5 套 100 分细粒度教学实验（500 分制）与正反双向防假绿校验
make grade               # 运行 4 核无头 500 分制细粒度自动判分器（支持 --arch riscv64）
make check-solutions     # 隔离校验：参考解 500/500 PASS + 5 份挖空补丁 5/5 确定性 FAIL
```

启动进入 `vexel>` 后键入 `sh`，即可在 Ring 3 `/bin/sh.elf` 中体验内存态工作空间分支提交、72 字节执行回执叠加 56 字节真实 `on_cpu_cyc` CPU 统计、敏感凭据拦截与快速回退：

```text
vexel-sh> wt create fix_bug /mnt/ext4/var
[wt] created fix_bug id=65537
vexel-sh> echo fn_fix_v1 > /wt/fix_bug/patch.rs
vexel-sh> wt commit fix_bug
[wt] commit #1 parent=#0 changed=1 pages=1 hash=6ae91716
vexel-sh> domrun fix_bug 256 cat patch.rs
fn_fix_v1
[receipt] branch=fix_bug domain=1 exit=0 oom=0 reaped=0 peak_pages=1 sec_denies=0 created=1 modified=0 deleted=0 diff_entries=1 gen=103 cycles=412850 on_cpu_cyc=184220 ctx_sw=4 weight=100
vexel-sh> domrun fix_bug 256 cat .env
cat: cannot open .env (rc=-13)
[receipt] branch=fix_bug domain=2 exit=1 oom=0 reaped=0 peak_pages=1 sec_denies=1 created=1 modified=0 deleted=0 diff_entries=1 gen=103 cycles=318400 on_cpu_cyc=129510 ctx_sw=3 weight=100
vexel-sh> wt rewind fix_bug 1
[wt] rewound fix_bug to #1
vexel-sh> wt discard fix_bug
[wt] discarded fix_bug
```

在 `vexel>` 内核交互台中还可直接运行以下命令完成全栈体验：

1. **硬件与存储巡检**：输入 `sysinfo`、`smp`、`disk`、`mem`、`net info` 查看 4 核 SMP、PCI AHCI SATA DMA、Intel e1000、PAT WC 双缓冲帧缓冲与四大 VFS 挂载点。
2. **Ring 3 交互式 Shell**：输入 `sh` 进入 `/bin/sh.elf`，体验多级管道、重定向、4 KiB 普通文件读取、`wt` 时间线与 `domrun` 执行域沙箱。
3. **内核隔离与并发实测**：依次执行 `demo contracts`、`demo agent`、`demo mmap`、`demo swarm`、`demo net`、`exec /bin/bench_concurrent.elf smoke`、`bench-exp-c` 与 `bench-crash`。
4. **白盒实时教学 HUD**：任意时刻按 `F1`–`F4` 切入开中断（提交边界 `IF=1`）四面板图形遥测界面，按 `Esc`、`F5` 或 `q` 瞬时返回控制台并释放全部临时缓冲。

## 四大核心架构设计

### 1. `x86_64` & `RISC-V 64` 双架构 HAL 与跨架构零 VirtIO 驱动栈

同一份内核源树经编译期窄接口 HAL（`arch/{x86_64,riscv64}`、`mm/vmm/{x86_64,sv39}`）正式支持双架构：`x86_64` 覆盖 Limine BIOS/UEFI 双模引导、4 核 APIC/IOAPIC、4 级 PML4+PCID 与 `SYSCALL/SYSRET`；`RISC-V 64` 覆盖 UEFI `BOOTRISCV64.EFI`、OpenSBI HSM/Timer/RFENCE、PLIC、`tp/sscratch`、3 级 Sv39+ASID+软件 A/D 与 `ecall/sret`。借助 PCIe ECAM，两套架构直接复用同一套零 VirtIO 真实硬件驱动栈（`ich9-ahci` SATA DMA、Intel `e1000`、GOP/`ramfb` 2D 脏矩形双缓冲）以及 9 个同源静态 `W^X` Ring 3 ELF。

### 2. 以执行域为轴的真实 CPU 记账、两层公平调度与事务化归属

针对平铺调度中多 `fork` 域抢占 CPU 及墙钟计时失真问题，内核保留 72 字节 `ExecutionReceipt`（`elapsed_cycles` 向后兼容）并新增 56 字节版本化 `DomainCpuStats` 采集真实 on-CPU 运行周期（同刻零重复计费、时钟倒退容错不负扣）；调度器实现**外层确定性 Stride（固定权重 + 多核在途预留防震荡）+ 内层 EEVDF + 跨域传递性 PIP**，确保 `fork()` 不增加外层份额、休眠域唤醒夹紧不囤积信用、跨域锁链提权期间仍按实际持锁域记账。域生命周期由 `Creating -> Active -> Closing -> Draining -> Closed` 状态机与 RAII 逆序回滚守卫 `DomainCreateTx` 护航，配合分支独占写租约（同分支第二写域返回 `EBUSY`）与跨 4 核 `IPI_RESCHED` 进程组孤儿强制收割。

### 3. 混合分页、双口径资源账本与不可变 ELF 只读页共享

内存子系统基于 Buddy、SLUB 与 `PG_ZERO_ON_FREE` 标量清零底座，支持双架构 4K/2M 混合分页、`2M→4K` 在线写时裂变、VMM ↔ Page Cache 共享文件 `mmap`（含可睡眠缺页读盘与二次校验）以及 `Session -> ToolCall` 两级统一资源账本 `SandboxMemAccount`（严格 `child -> parent` 扣费、父级拒付原子回滚与两级延迟退费零断档不变量 $I_{\text{pending}}$）。针对并发启动同一外部工具的内存放大，内核新增不可变 InitRD ELF 只读页共享缓存 `mm::elf_cache`：物理层按 `(image_generation, object_id, page_offset, permissions)` 共享对齐完整只读 `RX`/`R` 整页（$N$ 实例并发净省 $(N-1)H$ 物理帧），逻辑配额层仍独立计费以保持拒绝点严格一致。

### 4. `ext4 + JBD2` 持久底座、内存态工作空间（`fs/workspace`）与能力隔离

持久层实现与宿主机 `e2fsck -fn` 互认的 `ext4` Extent 与 `JBD2` 物理块 WAL 核心读写子集，并通过两笔特制事务的 65 场景 RAM 覆盖盘软件块层故障注入矩阵（零损坏）。架于持久层之上的内存态工作空间引擎 `fs/workspace`（8 文件、4,160 Raw / 3,757 SLOC，无独立磁盘格式，重启清空）提供五级单调路径分类、**整文件 blob 内容寻址（SHA-256，以 4 KiB 物理页承载）**、有界工程上限（64 提交 / 512 差异）内结合**历史唯一页数缓存**（稳态全量重扫 `= 0`）的快速版本历史操作、文件级三路冲突预检后逐操作经 `ext4/JBD2` 持久化（运行时失败以 4 MiB 内存前像尽力补偿），以及 256 槽保守单调纪元乐观并发控制（OCC）、受 Capsicum 启发的能力模式 `SYS_CAP_ENTER` 与 `CAP_NET` 单端点隔离。

## 核心实测对比速览（KVM 实测与精确口径）

以下均为 `x86_64` KVM 硬件虚拟化环境下的真实硬件周期实测（30 对交错 ABBA 均来自 512 MiB 配置；微基准与 G1–G5 来自 256 MiB 4 核 AHCI DMA 配置；`RISC-V 64` 4 核 TCG 功能对等验证单列不混比），完整分布、异常值与原始串口日志见 [docs/BENCHMARKS.md](./docs/BENCHMARKS.md)。

| 评测维度 | 基线对照 | VexelOS 机制 | 实测核心收益与精确边界 |
| :--- | :--- | :--- | :--- |
| **Exp A** 普通文件读缓冲（`1 MiB`，30 对 ABBA） | `/bin/sh.elf` `256 B` 读块（4,096 数据读） | `4 KiB` 普通文件读块（256 数据读） | `SYS_READ` 精确降 **16.0×**，中位降延 **-23.1%～-23.7%**、P95 **-32.4%～-36.6%** |
| **Exp B** 工作空间历史页数缓存（30 对 ABBA） | 每次写入全量重扫历史（2,048 扫/轮） | `cached_history_unique_pages` 缓存 | 稳态全量重扫 **`2,048 -> 0`**（30 轮零全扫），中位提速 **4.78×～4.81×**（-79.1%） |
| **Exp C1** 执行域真实 on-CPU 记账开销（30 对） | Flat EEVDF + Accounting OFF | Flat EEVDF + Accounting ON | 1 核中位开销 **`+0.6%`**，4 核 **`+0.8%`**（均远低于 ≤3% 目标） |
| **Exp C2** 执行域两层公平调度（30 对） | Flat EEVDF：`1C A1/B8` 仅占 11.0% | 外层 Stride + 内层 EEVDF | `1C A1/B8` **49.9%**、`1:3` **25.0%**、`4C A1/B8` **24.9%**、`4C A2/B8` **48.7%**，吞吐 **0.0%** 损耗 |
| **Exp C3** 跨域 2 锁链 PIP 尾延迟（120 样本） | Flat EEVDF + PIP ON（P95 6,500/6,825） | Hier Stride+EEVDF + PIP ON | 1 核 P95 **`-33.0%`**（4,350 cyc），4 核 P95 **`-29.3%`**（4,825 cyc），零泄漏 |
| **Exp D** InitRD ELF 只读页共享（`H=4`，30 对） | `elf_cache = off`（$N=4$ 峰值 +126p） | `elf_cache = on`（元数据 192 B） | $N=2$ 净省 **4 帧**、$N=4$ 净省 **12 帧**，逻辑配额拒绝点严格一致（`18==18`） |
| **G1–G5 & 65 场景掉电**（4 核 256 MiB） | `ext4` 全拷贝 / 内核队列对照 / CPU 0 锁链基线 | `fs/workspace` + `BranchContext` + `AgentDomain` + JBD2 | 建分支快 **400×**、特定重复负载全局 CAS 活跃页省 **21×**、直查快 **3.03×**、65 场景掉电 **0 损坏**（外层 `e2fsck -fn == 0`） |

## 白盒教学 HUD 与五套 500 分双架构自动判分实验

在 4 核 SMP 1280×800 环境下按 `F1`–`F4` 可实时透视内核内部状态，所有遥测快照均在获取显示锁前按子系统分别锁外采集，双缓冲提交边界保持开中断（`IF=1`）：

| `F1:Memory` — Buddy 阶分布、SLUB、逻辑/物理分账与 `ELF-ROCache` | `F2:VMM/PT` — 4K/2M 页表遍历（x86 四级 / RV64 Sv39）与 VMA |
| :---: | :---: |
| ![F1 Memory HUD](./docs/images/hud-f1-memory.png) | ![F2 VMM/PT HUD](./docs/images/hud-f2-vmm.png) |
| `F3:Sched/PIP` — 4 核负载、执行域 CPU 份额表与 PIP 甘特图 | `F4:FS/Audit` — 挂载点、工作空间 CAS 去重与安全审计环 |
| ![F3 Sched/PIP HUD](./docs/images/hud-f3-sched-pip.png) | ![F4 FS/Audit HUD](./docs/images/hud-f4-fs-audit.png) |

项目内置 **5 套零核心侵入、每题 100 分（总分 500 分）** 的细粒度原理实验，全部支持 `x86_64` 与 `RISC-V 64` 双架构判分及 `make check-solutions` 参考解 PASS + 挖空反例 FAIL 双向校验：

| 实验目录 | 分值 | 核心内核原理与源码锚点 | 观测界面 |
| :--- | :---: | :--- | :--- |
| [labs/lab1_dual_arch_hugepage_cow](./labs/lab1_dual_arch_hugepage_cow/README.md) | 100 | 跨架构（x86_64 四级 vs RV64 Sv39 三级）2M→4K 写时裂变与配额回滚（`mm/address_space.rs`） | `F1` / `F2` |
| [labs/lab2_domain_cpu_sched](./labs/lab2_domain_cpu_sched/README.md) | 100 | 执行域真实 on-CPU 记账、外层 Stride 选域与跨域 `RtMutex` PIP（`sched/eevdf.rs`、`sync/rt_mutex.rs`） | `F3` / `bench-exp-c` |
| [labs/lab3_ext4_jbd2_recovery](./labs/lab3_ext4_jbd2_recovery/README.md) | 100 | `ext4` JBD2 WAL 两趟崩溃恢复、撤销支配、魔数反转义与 65 场景掉电（`fs/ext4/jbd2.rs`） | `F4` / `bench-crash` |
| [labs/lab4_workspace_cache](./labs/lab4_workspace_cache/README.md) | 100 | 整文件 SHA-256 去重、Secret 零信任围栏与历史唯一页数缓存零全扫（`fs/workspace/{cas,policy,history}.rs`） | `F4` / `bench_concurrent` |
| [labs/lab5_domain_mem_quota](./labs/lab5_domain_mem_quota/README.md) | 100 | 层级内存配额父拒原子回滚（`Session=8/A=6/B=6`）与事务化执行域逆序回滚（`mm/address_space.rs`、`agent/domain.rs`） | `F1` / `bench_concurrent` |

## 文档导航、透明代码规模与许可

| 文档 | 内容说明 |
| :--- | :--- |
| [docs/DESIGN.md](./docs/DESIGN.md) | 《VexelOS 系统设计文档》，涵盖双架构 HAL、执行域资源管理、数据结构、并发协议、实证性能与教学体系 |
| [docs/VexelOS-系统设计文档.pdf](./docs/VexelOS-系统设计文档.pdf) | 《VexelOS 系统设计文档》离线开源字体排版 A4 正式交付版 |
| [docs/BENCHMARKS.md](./docs/BENCHMARKS.md) | Exp A/B/C/D 30 对 ABBA KVM 实测、核心微基准、G1–G5 消融、65 场景掉电与 RV64 功能对等报告 |
| [docs/EVOLUTION.md](./docs/EVOLUTION.md) | 《VexelOS 架构演进与关键工程决策记录》，梳理五阶段演进、主动做减法依据与高危缺陷攻关案例 |
| [docs/TEACHING_MANUAL.md](./docs/TEACHING_MANUAL.md) | 《VexelOS 操作系统原理教学实验指导书》，涵盖 5 套 100 分细粒度实验评分细则、双架构对照与排障阶梯 |
| [docs/VMWARE_CHECKLIST.md](./docs/VMWARE_CHECKLIST.md) | VMware Workstation 4 vCPU / 512 MiB 8 项实机复验清单、空白实录登记表与 4–5 分钟 1080p 演示分镜脚本 |
| [docs/AI_USAGE.md](./docs/AI_USAGE.md) | AI 辅助开发合规披露台账、人工否决决策与跨模型独立对抗审查记录 |
| [docs/THIRD_PARTY.md](./docs/THIRD_PARTY.md) | 第三方组件台账、`Cargo.lock` 校验和、架构理念启发致谢（`ovnfs`/`LayerFS`）与上游许可证全文 |

- **透明分层代码规模与极简依赖（基线 `3323558`）**：全仓受跟踪 Rust 源码共 **161 个文件、98,143 Raw 行 / 84,355 SLOC**，分层透明统计如下：
  - **非验证内核源码**（`kernel/src/` 除 `verify/`）：**119 文件、69,535 Raw 行 / 59,388 SLOC**（含双架构 `arch/` 8,978 Raw、`mm/` 11,333 Raw、`sched/`+`sync/` 8,576 Raw、`fs/` 13,235 Raw、`drivers/`+`net/` 8,802 Raw、`user/`+`agent/` 10,346 Raw、`hud/`+终端交互 6,882 Raw）；
  - **内核验证与评测套件**（`kernel/src/verify/`）：**27 文件、20,809 Raw 行 / 18,031 SLOC**；
  - **Ring 3 用户态工程**（`user/src/`）：**13 文件、7,767 Raw 行 / 6,908 SLOC**（编译产出 9 个同源双架构静态 `W^X` ELF）；
  - **宿主构建脚本**（`kernel/build.rs`、`user/build.rs`）：**2 文件、32 Raw 行 / 28 SLOC**（调用标准库读取链接脚本路径，目标侧纯 `no_std` 共 159 文件 / 98,111 Raw / 84,327 SLOC）；
  - 全仓仅保留单一直接外部 Crate 依赖 **`limine 0.5.0`**（传递依赖 `bitflags 2.13.2`），双架构内核与全部 9/9 用户 ELF 均通过 `make verify-iso` 与 `make verify-iso-rv64` 页级 `W^X` 及零浮点/向量指令审计。
- **赛事归属与开源许可**：面向 2026 全国大学生计算机系统能力大赛操作系统设计赛华东区域赛 OS 原理赛道（`26OS_HDK`，队伍 ID：`T2026102699913644`）。源代码与构建脚本采用 [MIT License](./LICENSE)，全部文档与插图采用 [CC BY-SA 4.0](./docs/LICENSE-DOCS.md)。
