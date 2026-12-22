# VexelOS

> **VexelOS：面向 AI Agent 并发沙箱执行的 `no_std` Rust x86_64 多核白盒教学操作系统内核**  
> **A Multicore Whitebox Teaching OS Kernel in `no_std` Rust for Concurrent AI Agent Sandboxed Execution (`v0.7.0`)**

传统方案借助用户态 `git worktree`、`fuse-overlayfs` 或容器胶水拼接 AI Agent 沙箱，无法在单一内核边界内统一解决**工作区快照去重与零写放大隔离、虚拟内存与工作区叠加层统一硬配额防 OOM 连坐、多核并发下低尾延迟调度与跨核孤儿进程收割，以及不可逆能力安全审计**。**VexelOS `v0.7.0`** 面向 **2026 全国大学生计算机系统能力大赛 · 操作系统设计赛 · 华东区域赛 · OS 原理赛道（`26OS_HDK` · 方向 1：操作系统内核实现，队伍 ID：`T2026102699913644`）**，基于 **142 个 Rust 源文件 / 84,268 行**零第三方算法依赖的 `no_std + alloc` 内核与用户态代码（仅 **1 个直接外部 Crate：`limine 0.5.0`** 及其传递依赖 `bitflags 2.13.2`），完整构建起可实测、可消融、可教学的多核内核执行闭环。

![VexelOS v0.7.0 四层模块化多核内核总体架构图](./docs/images/vexelos-arch.svg)

---

## 核心架构亮点

- **4 核 SMP 硬件底座与零 VirtIO 双模引导**：采用 Limine `v9.6.7` UEFI + Legacy BIOS 混合单 ISO（`15,165,440` 字节，~14.46 MiB），实现 Per-CPU `GS_BASE`、ACPI MADT/xAPIC/IOAPIC、100 Hz LAPIC Timer、无死锁 IPI TLB Shootdown、Ticket `IrqSpinLock`、PCI AHCI SATA DMA、Intel `e1000` 硬件中断驱动以及 PAT WC + 最高 16 MiB 分片 `ScanlineBuffer` 双缓冲 GOP 控制台；面向 VMware Workstation / Intel x86_64 宿主 Fusion 硬件规范设计，零 VirtIO 依赖，生产镜像零 `0xf4` 调试退出指令。
- **4 层内核原生 `LayerFS` 工作区文件系统（`kernel/src/fs/layerfs/`）**：严格向下无环 4 层结构——`cas`/`policy`（纯 32 位整数 FIPS 180-4 SHA-256 页级内容寻址去重、释放清零与 `Source`/`Cache`/`Local(Secret)`/`Hidden` 四类路径分流）、`history`（不可变扁平 `Manifest` 与 $O(1)$ `branch`/`commit`/`rewind`/`log`）、`overlay`/`fence`（单一 `WorkspaceQuotaLedger` 总账、`Change-Time Fence` 变更围栏与 53-bit `Slot+Gen` `ESTALE` 防陈旧）与 `merge`/`vfs_adapter`（SHA-256 三路合并与异步低优 `IDLE_GC`）。会话期工作树驻留内存态 CAS 零磁盘写放大，经审阅三路 `merge` 原子落盘 `ext4` JBD2 WAL 持久化。
- **持久化存储与 65 点掉电一致性保障**：1024 桶零堆开放寻址 Page Cache（`LRU` / `Clock` 热切换）、统一 `VMM↔PageCache` 文件映射 `mmap`（`SYS_MMAP_FILE=206`）与可睡眠 `#PF`、标准 `ext4` Extent + JBD2 WAL 事务守护（`Ext4TxGuard`），并通过 65 点整块掉电与 4 KiB 跨扇区撕裂故障注入（`bench-crash`）及宿主机 `e2fsck -fn == 0` 严格互验。
- **统一层次硬配额、`2M→4K` 写时裂变与多核实时同步**：Linux Buddy（Order `0..10`）+ SLUB（`kmalloc-16..2048`）+ `PG_ZERO_ON_FREE` 释放清零；`Session→ToolCall` 层次 `SandboxMemAccount` 统一记账用户态 VM 与 LayerFS 内存页，防止单个失控 Worker 触发 OOM 连坐；共享 2 MiB 大页模板写时在线裂变为 4 KiB CoW 页；4 核 SMP 支持 `EEVDF`/`MLFQ`/`RR` 在线热切换、只降不升 `AgentRole` QoS 与跨核传递式 `RtMutex` 优先级继承（PIP）。
- **四大 AI Agent 执行契约、38 项受控系统调用与 8 个静态 `W^X` ELF**：内置 `BranchContext` 透明路径路由、`AgentDomain` 4 核双层 `fork` 孤儿进程树原子收割、72 字节不可伪造 `ExecutionReceipt` 回执与 `Concord` 单调文件版本代数；完整实现 **38 项受控系统调用**（涵盖 `execve`/`fexecve`、Capsicum `SYS_CAP_ENTER` 不可逆能力模式、能力描述符 IPC、`EventPoll(epoll)`、纯整数 ChaCha20 `SYS_GETRANDOM` 与 `CAP_NET` 单端点白名单网络栈）及 **8 个静态 `ET_EXEC` 页级 `W^X` Ring 3 ELF**（含支持管道 `|`、`<`/`>`/`>>` 重定向、文件操作、`wt` 时间线与 `domrun` 72B 回执沙箱的交互式 `/bin/sh.elf`）。
- **开中断 (`IF=1`) 4 面板白盒教学 HUD 与零侵入四实验自动判分**：按 `F1`–`F4` 实时观察 Buddy/SLUB/配额、4K/2M 页表遍历、4 核 SMP 甘特图/PIP 与 LayerFS CAS/安全审计环；内置 4 套零核心侵入补丁教学实验（`labs/lab1..lab4`）与 `make grade` 4 核无头 100 分制一键自动判分器。

---

## 4 核 5 组单因素消融与全栈量化实测核心指标

> **实测口径声明**：以下全部数据由 `make bench`（`scripts/run-bench.sh`）驱动冻结生产镜像 `build/vexel-os.iso`（`15,165,440` 字节，SHA-256 `e97b163074741b857525011a85ba1405f875f50072cb1ce4a656d30c3945ddb0`）在 **QEMU 8.2.2 + UEFI/OVMF + KVM (`-M q35 -smp 4 -cpu host`, `AuthenticAMD 2494 MHz`, `256 MiB RAM`, `ext4=RW(ahci-dma)`)** 下通过全序列化 `lfence; rdtsc; lfence` 纯整型实测采集，与 [`docs/BENCHMARKS.md`](./docs/BENCHMARKS.md) 逐字一致。

| 评测维度 | 实验设计 / 对照组 | 4 核 AHCI DMA 冻结 ISO 实测结果 | 核心结论 |
| :--- | :--- | :--- | :--- |
| **消融组 1 · 工作区存储 4 级递进** (`N=9`, 32 层提交深度) | `ext4_full_copy` → `naive_file_cow` → `ovnfs_class_memtier` → **`layerfs_cas_manifest`** | Create：`625.08M` → **`1.56M cyc`**（**400×** 加速）；物理 4K 页：`546p` / `542p` → **`26p`**（**21×** 物理页节省，CAS 去重省 **`36p`**）；`ext4` 盘回写：`741` → **`0`**；Rewind 中位数 **`30,275 cyc`**（P95 `32,525`） | 会话期内存态 CAS + 扁平 `Manifest` 消除深层遍历与磁盘写放大，显式 `merge` 才经 JBD2 WAL 落盘 |
| **消融组 2 · 路径路由机制** (`288` ops) | 跨任务 IPC 文件服务 vs **Ring 0 `PCB BranchContext` 直接 VFS 路由** | Med / P95：`17,659 / 19,403` vs **`5,814 / 7,253 cyc/op`**（**3.03×** 加速） | 消除跨地址空间消息拷贝与上下文往返开销，同时保持进程树级不可逃逸隔离 |
| **消融组 3 · 4 Worker 大页裂变与层次配额** (`N=9`) | 独立 4 KiB 私有拷贝 vs **共享 `2 MiB` 模板 (`2M→4K` CoW 裂变)** | 准备 + 单页写 Med / P95：`662,375 / 713,025` vs **`452,550 / 455,775 cyc`**；物理 4K 页：`2,048p` → **`516p`**（近 **4×** 节省） | `unified_quota_ok=true`、`parent_alive=true`、`leaked_pages=0`，失控子域零连坐 |
| **消融组 4 · 4 核 SMP 协调者尾延迟 2×2 消融** (`N=15`) | 1. `RR` → 2. `EEVDF` → 3. `EEVDF + QoS` → 4. **`EEVDF + QoS + 传递性 RtMutex PIP`** | Med / P95：`299.41M / 598.83M` → `74.88M / 149.71M` → `74.89M / 124.78M` → **`36,700 / 25.01M cyc`**（中位数降延 **8,158×**，`pip_inherits=23`） | 传递性跨核 PIP 根治多锁链优先级反转，显著压低 4 核并发下协调者唤醒延迟 |
| **消融组 5 · 4 核双层 `fork` 孤儿收割与分层安全开销** (`N=9`) | 无域基线 vs **`AgentDomain` 原子收割**；4 层叠加安全路径开销 | 孤儿存活数：`1` → **`0`**（总计收割 `9` 个，回执 **`72 B`**，收割中位数 **`242,400 cyc`**）；`bare` `14,249` → `+cap` `13,889` → `+fence` `40,885` → `+occ` **`43,143 cyc`** | 跨核 `IPI_RESCHED` 彻底清除脱管孤儿进程，如实量化每层安全检查成本 |
| **65 点块层掉电恢复与基础底座** (`bench-crash` + 核心基准) | 41 整块掉电 + 24 跨扇区 4K 撕裂；核心分页/调度/Ring 3 微基准 | 65 点掉电：`jbd2_replays=26`、`torn_rollbacks=4`、平均恢复 `3.34M cyc`、**`corruptions=0`**、`e2fsck -fn == 0`；4K vs 2M 指针追逐 **1.16×**；PIP 20t 试验 **`22t → 2t`（11.0×）**；`SYS_GETPID` **`118 cyc/call`** | 全流程 `buddy_leaked=0`、`slub_leaked=0`、`cas_leaked=0`、`domains_leaked=0` |

---

## 4 面板 GOP 实时教学 HUD 截图（4 核 SMP `1280×800` 实机采集）

以下 4 张 `1280×800 @ 32bpp` 截图由 `make screenshot`（`scripts/capture-screenshot.sh`）驱动冻结生产镜像 `build/vexel-os.iso` 在 **4 核 SMP + UEFI/OVMF + KVM + PCI AHCI SATA DMA + Intel `e1000`** 环境下依次执行 `demo contracts`、`demo agent`、`net info`、`demo net` 与 `/bin/sh.elf` `wt` 工作流后实时采集：

| `F1:Memory` — Buddy / SLUB 与配额 / Zero-on-Free / 2M→4K 遥测 | `F2:VMM/PT` — 3 级 `2M HugeDemo` 页表遍历与 AHCI/APIC/`e1000` VMA |
| :---: | :---: |
| ![F1 Memory HUD](./docs/images/hud-f1-memory.png) | ![F2 VMM/PT HUD](./docs/images/hud-f2-vmm.png) |
| **`F3:Sched/PIP` — 4 核 SMP 负载条、TSC 甘特图与 11.0× PIP 实测** | **`F4:FS/Audit` — 4 大挂载点、LayerFS CAS 去重与安全审计环** |
| ![F3 Sched/PIP HUD](./docs/images/hud-f3-sched-pip.png) | ![F4 FS/Audit HUD](./docs/images/hud-f4-fs-audit.png) |

---

## 四实验零核心侵入教学体系与自动判分（`make grade`）

VexelOS 内置 **4 套完全独立于内核主线的零侵入补丁教学实验**（每个实验 25 分，合计 **100 分**），学生无需手工配置复杂环境即可完成从题目下发、源码填空、4 核自动重编判分到一键还原的完整实验闭环（详见 [`docs/TEACHING_MANUAL.md`](./docs/TEACHING_MANUAL.md)）：

| 实验目录 | 分值 | 核心内核原理与源码锚点 | HUD 对照观测 |
| :--- | :---: | :--- | :--- |
| [`labs/lab1_hugepage_cow`](./labs/lab1_hugepage_cow/README.md) | 25 | `2 MiB → 4 KiB` 共享模板写时在线 CoW 裂变与 `SandboxMemAccount` 配额守恒（`kernel/src/mm/address_space.rs`） | `F1` / `F2` |
| [`labs/lab2_smp_pip`](./labs/lab2_smp_pip/README.md) | 25 | 4 核 SMP 优先级反转复现与传递性 `RtMutex` 优先级继承 PIP（`kernel/src/sync/rt_mutex.rs`） | `F3` |
| [`labs/lab3_ext4_jbd2_recovery`](./labs/lab3_ext4_jbd2_recovery/README.md) | 25 | `ext4` JBD2 WAL 两趟崩溃恢复、`REVOKE` 支配与 65 点掉电一致性（`kernel/src/fs/ext4/jbd2.rs`） | `F4` + `bench-crash` |
| [`labs/lab4_layerfs_cas_sandbox`](./labs/lab4_layerfs_cas_sandbox/README.md) | 25 | 4 层 `LayerFS` 页级 SHA-256 CAS 去重与 `local(secret)` 零信任拦截（`kernel/src/fs/layerfs/{cas,policy}.rs`） | `F4` + `sh` `wt` |

```bash
python3 scripts/grade-labs.py --verify-exercises  # 校验 4 份 exercise.patch 均可干净应用
python3 scripts/grade-labs.py --prepare lab1      # 注入 Lab 1 题目 TODO 桩代码
make iso-smoke && make grade                      # 4 核无头 QEMU 自动判分（100 分制）
python3 scripts/grade-labs.py --restore lab1      # 还原参考实现（或 git checkout -- <file>）
```

---

## 快速构建、运行与全栈验证命令

```bash
make docker-image               # 首次构建锁定工具链 (nightly-2026-12-08 / Limine v9.6.7) 与 QEMU/OVMF 容器
make all                        # 100% 离线编译 8 个静态 W^X Ring 3 ELF 与生产内核 -> build/vexel-os.iso
make verify-iso                 # 校验 BIOS+UEFI El Torito、/notices/ 及内核与 8/8 ELF 页级 W^X / 零 SIMD 洁净度
make test-smoke                 # 8 模式全栈冒烟（含 4 核 SMP、双口 AHCI DMA、e1000 IRQ、65 点掉电与 e2fsck -fn == 0）
make bench                      # 驱动生产 ISO 在 4 核 AHCI DMA 下重跑微基准 + 5 组消融 + 65 点掉电 -> docs/BENCHMARKS.md
make screenshot                 # 采集 4 核 1280×800 F1–F4 实机 HUD 截图 -> docs/assets/ & docs/images/
make grade                      # 运行四实验 4 核无头 100 分制自动判分器（别名 make check-labs）
make run                        # 默认 UEFI/OVMF + 4 核 + e1000 启动（make run-bios 走 Legacy BIOS，NET=0 关闭网卡）
bash scripts/build-docs-pdf.sh  # 离线生成纯开源嵌入字体设计文档 PDF -> docs/VexelOS-系统设计文档.pdf
```

### 交互式快速体验路径（进入 `vexel>` 后）

1. **`sysinfo` / `smp` / `disk` / `mem`** — 查看 4 核 SMP 上线状态、PCI AHCI SATA DMA 与 4 大 VFS 挂载点（`/`、`/proc`、`/mnt/ext4`、`/wt`）、Buddy/SLUB 与 PAT WC 帧缓冲状态。
2. **`sh`** — 进入 Ring 3 `/bin/sh.elf`，体验管道（`cat /etc/motd | grep VexelOS | wc`）、`<`/`>`/`>>` 重定向、文件变更（`cp`/`mv`/`rm`/`touch`）、原生 `wt` 时间线（`wt create` / `write` / `commit` / `log` / `rewind` / `branch` / `merge` / `discard`）以及 `domrun` 72 字节回执隔离执行。
3. **`demo contracts` / `demo agent` / `demo mmap` / `demo swarm` / `demo net`** — 逐一验证四大 AI Agent 内核契约、统一文件 `mmap`、多进程 Cap-FD IPC/`epoll` 与 `CAP_NET` 单端点隔离。
4. **`bench-all` / `bench-agent` / `bench-crash`** — 复现序列化 `RDTSC` 全套微基准、5 组单因素消融与 65 点掉电故障注入恢复。
5. **按 `F1`–`F4`** — 实时进入开中断 (`IF=1`) 4 面板白盒教学 HUD（`Esc`/`F5`/`q` 瞬时返回 `vexel>`）。

---

## 工程约束、跨平台兼容与文档导航

- **源码与依赖洁净度**：`kernel/`（129 文件 / `78,067` 行）+ `user/`（13 文件 / `6,201` 行）合计 **142 个 `.rs` 文件 / 84,268 行**（`kernel/src/` + `user/src/` 共 140 源码文件 `84,252` 行 + 2 个 `build.rs` 16 行），强制 `cargo build --locked` 零警告通过；**仅 1 个直接外部 Crate（`limine 0.5.0`，传递依赖 `bitflags 2.13.2`）**；全部内核与 8/8 用户态 ELF 经 `make verify-iso` 核验满足**零 XMM/AVX、零 x87、零硬件 `crc32`、生产核零 `0xf4` 与 4 KiB 页级 `W^X`**。
- **验证与 VMware 兼容状态**：已在 QEMU 完成全套 8 模式自动化冒烟（BIOS/UEFI、4 核 SMP、PCI AHCI SATA DMA、`e1000` 硬件中断、无串口安全降级、65 点掉电恢复与 `e2fsck -fn == 0`）、4 核 KVM 量化评测与 4 实验 100/100 判分；默认生产 ISO 已针对 VMware Workstation / Intel x86_64 宿主 Fusion 完成零 VirtIO 硬件兼容设计，提供 [`docs/VMWARE_CHECKLIST.md`](./docs/VMWARE_CHECKLIST.md) 8 项实机验收清单供实机点验。

| 文档 | 说明 |
| :--- | :--- |
| [`docs/DESIGN.md`](./docs/DESIGN.md) | **《VexelOS 系统设计文档》**（完整架构设计、4 层 `LayerFS`、四大 Agent 执行契约、5 组消融分析、四实验教学体系与 AI 合规披露专章） |
| [`docs/VexelOS-系统设计文档.pdf`](./docs/VexelOS-系统设计文档.pdf) | **《VexelOS 系统设计文档》正式排版 A4 PDF**（100% 纯开源字体嵌入、零 Poppler 告警、零 `file://` URI） |
| [`docs/BENCHMARKS.md`](./docs/BENCHMARKS.md) | **4 核 AHCI DMA 量化微基准、5 组单因素消融与 65 点掉电恢复实测报告**（机器可读原始串口输出原样归档） |
| [`docs/TEACHING_MANUAL.md`](./docs/TEACHING_MANUAL.md) | **《VexelOS 操作系统原理教学实验指导书》**（4 套零侵入补丁实验原理、HUD 观测指南与 `make grade` 100 分判分工作流） |
| [`docs/VMWARE_CHECKLIST.md`](./docs/VMWARE_CHECKLIST.md) | **VMware Workstation / Intel x86_64 宿主 Fusion 8 项实机验收清单与希冀 GitLab 交付核查手册** |
| [`docs/AI_USAGE.md`](./docs/AI_USAGE.md) | **AI 辅助开发合规披露台账**（严格遵循大赛章程第八条，按内核子系统与验证维度完整披露协作边界与验证记录） |
| [`docs/THIRD_PARTY.md`](./docs/THIRD_PARTY.md) | **第三方组件台账与完整许可证全文**（Limine `v9.6.7`、Spleen `8×16`、`Cargo.lock` 校验和、理念启发致谢与 PDF 纯开源字体清单） |

- **开源许可协议**：源代码与构建工程采用 [MIT License](./LICENSE)；全部文档、矢量架构图、截图与 PDF 采用 [CC BY-SA 4.0](./docs/LICENSE-DOCS.md)；提交历史遵循 [`.gitmessage`](./.gitmessage) 三行标准 AI 合规 Trailer。
