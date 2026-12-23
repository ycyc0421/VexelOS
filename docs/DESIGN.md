# VexelOS 系统设计文档

> **项目名称**：VexelOS v0.7.0 — 基于 `no_std` Rust 的 `x86_64` & `RISC-V 64` 双架构多核白盒教学操作系统内核  
> **参赛信息**：2026 全国大学生计算机系统能力大赛 · 操作系统设计赛 · 华东区域赛 · OS 原理赛道（26OS_HDK · 队伍 ID：T2026102699913644）  
> **构建基线**：Rust Edition 2024（`nightly-2026-12-08`，强制 `cargo build --locked`，单一直接外部依赖 `limine 0.5.0`）  
> **生产镜像**：`x86_64` `build/vexel-os.iso`（`16,939,008` 字节，SHA-256 `96ee441b29928b6ebe53c43bcd96dea85f01b9a72cb26ef1b2afa0d076510c42`）；`RISC-V 64` `build/vexel-os-riscv64.iso`（`15,869,952` 字节，SHA-256 `3389433f54261383cc44258082bb3a8bf1a9c0c8b7e861608602fc8fdd6a8732`）  
> **开源协议**：文档与插图采用 [CC BY-SA 4.0](./LICENSE-DOCS.md) · 源代码采用 [MIT License](../LICENSE) · 第三方声明见 [THIRD_PARTY.md](./THIRD_PARTY.md)

## 目录

- [第 1 章 总体定位、威胁模型、双架构分层与透明代码统计](#第-1-章-总体定位威胁模型双架构分层与透明代码统计)
- [第 2 章 双架构 HAL、多核启动与零 VirtIO 驱动栈复用](#第-2-章-双架构-hal多核启动与零-virtio-驱动栈复用)
- [第 3 章 物理与虚拟内存管理、资源账本与只读 ELF 共享](#第-3-章-物理与虚拟内存管理资源账本与只读-elf-共享)
- [第 4 章 执行域真实 CPU 记账、两层公平调度与传递性同步](#第-4-章-执行域真实-cpu-记账两层公平调度与传递性同步)
- [第 5 章 持久化存储底座与内存态工作空间引擎（fs/workspace）](#第-5-章-持久化存储底座与内存态工作空间引擎fsworkspace)
- [第 6 章 执行域事务化资源治理、能力控制与精简网络栈](#第-6-章-执行域事务化资源治理能力控制与精简网络栈)
- [第 7 章 Ring 3 执行环境、9 个同源静态 ELF 与白盒教学 HUD](#第-7-章-ring-3-执行环境9-个同源静态-elf-与白盒教学-hud)
- [第 8 章 实证性能评测：Exp A/B/C/D 与 G1–G5 精确边界剖析](#第-8-章-实证性能评测exp-abcd-与-g1g5-精确边界剖析)
- [第 9 章 零核心侵入五实验双架构教学与正反双向判分体系](#第-9-章-零核心侵入五实验双架构教学与正反双向判分体系)
- [第 10 章 系统局限、演进路线、合规治理与参考文献](#第-10-章-系统局限演进路线合规治理与参考文献)

## 第 1 章 总体定位、威胁模型、双架构分层与透明代码统计

### 1.1 问题背景、核心架构命题与工程权衡

VexelOS 是一套从零自主实现的 **`x86_64` 与 `RISC-V 64` 双架构多核白盒教学操作系统内核**（全仓 161 个受跟踪 Rust 源文件、98,526 Raw 行 / 84,682 净 SLOC，单一直接外部依赖为 `limine 0.5.0`）。其主体工程量立足于扎实的通用多核操作系统底座：其一，BIOS/UEFI 双模及 RV64 UEFI 引导、4 核 SMP、两阶段跨核栈交接与跨双架构复用的零 VirtIO 真实硬件驱动栈（PCI/PCIe ECAM `ich9-ahci` SATA DMA、Intel `e1000`、PAT WC / `ramfb` 2D 脏矩形双缓冲 GOP 与外设加固）；其二，Buddy/SLUB 物理内存管理、双架构 4K/2M 混合分页、`2M→4K` 在线写时裂变、每核私有 PCID/ASID 世代管理、Sv39 软件 `A/D` 与陈旧 TLB 刷新，以及 VMM ↔ Page Cache 零拷贝共享文件 `mmap`；其三，多核抢占调度、真实 on-CPU 记账与跨核传递性 `RtMutex` 优先级继承；其四，与宿主机 `e2fsck -fn` 互认的 `ext4` Extent 与 `JBD2` 物理块预写日志及 65 场景掉电撕裂恢复。

在此扎实底座之上，VexelOS 确立了两条贯穿全系统的核心架构主线：

1. **一套源码、两个正式支持架构（`x86_64` & `RISC-V 64`）**：保留 `x86_64` 的 VMware 实机、BIOS/UEFI 双模与 KVM 高精度评测优势，同时正式纳入 `RISC-V 64`（`Sv39` + OpenSBI + PLIC + PCIe ECAM）以无缝衔接 MIT xv6 与清华 rCore 的课程教学语境。上层 86%+ 内核代码、9 个用户态静态 `W^X` ELF 与 5 套自动判分实验实现双端同源复用，使学生得以固定上层并发算法、直观对照两套硬件架构在页表、陷阱与跨核同步上的深层差异。
2. **以执行域（Execution Domain）作为 CPU、内存、工作空间与进程树的统一资源管理抽象**：针对多工具并发沙箱负载高频派生并行子进程、反复试错提交与回滚时在通用 OS 拼接方案（`git worktree` + `fuse-overlayfs` + `cgroups` + 容器脚本）中暴露的五类结构性痛点——**目录全量拷贝与 FUSE 切换放大**、**平铺调度 `fork` 洪泛抢占 CPU**、**虚拟内存与工作空间脏页分账诱发连坐 OOM**、**多锁链控制面尾延迟与跨核双层 `fork` 孤儿逃逸**，以及**并发启动同一外部工具映像导致的只读物理页重复占帧**——内核以 `AgentDomain` 将真实 CPU 记账与两层公平调度、事务化归属状态机与写租约、两级统一资源账本与 `mm::elf_cache` 只读共享直接下沉至 Ring 0。

在架构定型阶段，我们在两条工程路线间做了明确权衡：路线 A 是构建重型 Linux ABI 兼容层并在用户态运行 FUSE 文件服务，虽便于复用外部工具链，却会将文件系统视图、资源配额、调度份额与进程收割治理重新切碎在用户态胶水层并大幅膨胀内核攻击面；路线 B 则是收敛出 **38 项精简正交受控系统调用**，将进程级工作空间挂载视图、层次化内存与脏页统一账本、两层确定性公平调度、跨核进程组强制孤儿收割与单调纪元乐观并发控制直接内建于 Ring 0。消融实测表明，Ring 0 分支直达路由比跨任务内核服务队列快 **3.03×**，且全部核心锁序与并发不变量均可人工审阅并由自动化门禁闭环核验。

### 1.2 多租户并发沙箱威胁模型与信任边界

VexelOS 明确界定系统信任边界：底层硬件平台、UEFI/BIOS 或 OpenSBI 固件、Limine 引导器以及 Ring 0 内核代码共同构成可信计算基（TCB）；协调者（Coordinator）负责创建工作空间、分配执行域权重与配额并审查合并；任意被派发至 Ring 3 工具执行域的代码及其动态派生的全部子孙进程，均视为**不可信或潜在失控实体**。

| 威胁向量 | 攻击或失控行为模型 | 内核级防线与确定性响应 |
| :--- | :--- | :--- |
| 凭据读取与路径逃逸 | 沙箱进程尝试读取 `.env`、`.ssh`、`*.key`，或利用 `..` 穿越访问宿主机主树与其他分支 | Layer 0 五级全分量单调路径分类硬拦截返回 `EACCES`；`BranchContext` 路径规范化阻断越界并递增 `sec_denies` |
| CPU 进程洪泛抢占 | 恶意子域通过高频 `fork()` 派生大量计算线程，在平铺调度器下挤占单线程兄弟域的 CPU 份额 | 外层确定性 Stride 按执行域固定权重调度、内层 EEVDF 调度域内线程，`fork()` 零增外层份额 |
| 内存与工作空间连坐 OOM | 失控 Worker 通过匿名页、CoW 写入或工作空间文件耗尽物理页，连累父会话或污染兄弟域账本 | `SandboxMemAccount` 按 `child -> parent` 原子扣费，父拒精确回滚子级（`Session=8/A=6/B=6` 零漂移），超限返 `ENOMEM` |
| 并发竞写与孤儿逃逸 | 双执行域竞写同一工作空间分支；子进程经双层 `fork` 遗留脱管孙进程滞留远端核心 | 事务化建域获取分支独占写租约（第二写者返 `EBUSY`）；`AgentDomain` 封锁入域并经 `IPI_RESCHED` 跨 4 核围剿收割 |
| 权限提升与全局路径逃逸 | 工具子进程试图自我提权至 Coordinator 调度等级，或进入能力模式后继续打开全局路径 | `AgentRole` 强制单调只降不升；`SYS_CAP_ENTER` 不可逆锁死全局路径返回 `ECAPMODE`，入域自动剥离前台 TTY |
| 侧信道残留与越权外泄 | 释放页明文残留被复用读取；能力模式进程经 DNS 隧道或未授权端点外泄数据 | `PG_ZERO_ON_FREE` 归还前标量清零、双架构永久禁用 FP/SIMD；`CAP_NET` 禁 DNS 仅放单端点，吊销 20 ticks 内熔断 |

### 1.3 四层模块化架构与核心跨子系统 14 级人工约定锁序

VexelOS 自底向上划分为严格无环的四层模块化架构。上层模块仅通过清晰窄接口调用下层服务，绝不产生跨层循环依赖。跨双架构硬件抽象、执行域资源治理与数据控制流如下图所示：

![VexelOS 双架构四层模块化多核内核总体架构与跨层控制数据流](./images/vexelos-arch.svg)

多核操作系统中最棘手的缺陷往往源于隐蔽的 ABBA 锁序环与持关中断自旋锁睡眠。为此，VexelOS 为**核心跨子系统锁**建立了严格的 **14 级人工约定单向偏序**（注：本表覆盖跨子系统协作的关键核心锁，并非对全仓全部独立静态锁的机械穷举，当前内核亦不含运行时 lockdep 检查器；所有并发边界通过人工锁序审查、跨模型只读对抗审计及多核压力回归共同守护）。任意跨子系统路径仅允许由较小层级向较大层级嵌套获取；确需逆向协作时一律采用“短锁拷贝快照 → 释放当前锁 → 开中断任务态阻塞 I/O 或入队单向延迟排空队列”的解耦模式。

| 层级 | 锁标识符与源码位置 | 锁原语类型 | 保护对象 | 持锁禁令与跨层约束 |
| :---: | :--- | :--- | :--- | :--- |
| L1 | `APPLY_LOCK`（`fs/workspace/merge.rs`） | `TaskMutex` | 串行化工作空间合并预检与 `ext4` 落盘 | 仅任务上下文可获取；全核最外层合并门禁 |
| L2 | `REGISTRY`（`fs/workspace/mod.rs`） | `TaskMutex` | 64 槽工作空间 `CheckoutRegistry` | 可向下调用 VFS 与 `ext4` 锁；严禁在任何自旋锁内获取 |
| L3 | `Ext4Fs::inner` / `PAGE_CACHE_IO`（`fs/ext4/`、`fs/page_cache.rs`） | `TaskMutex` | `ext4` 元数据事务与磁盘块 I/O 串行化 | 可睡眠等待磁盘 DMA；严禁持此锁反向申请 L1/L2 |
| L4 | `CONSOLE`（`console.rs`） | `TaskMutex` | GOP 双缓冲帧缓冲与字符终端状态 | 所有 HUD 遥测快照必须在获 `CONSOLE` 前锁外采集 |
| L5 | `NET_POLL_LOCK`（`net/mod.rs`） | `RtMutex` | 4 核网络收发轮询与协议栈串行化 | 支持传递性 PIP；仅向下调用 `TCP_TABLE` 与 `E1000` |
| L6 | `CHANNEL_LOCKS`（`drivers/ata.rs`）与 AHCI 端口锁 | `TaskMutex` | 块设备底层通道 DMA / PIO 命令提交 | 仅向下访问寄存器与底层物理帧分配 |
| L7 | `AddressSpace` / `UserProcess` 锁（`mm/address_space.rs`、`user/`） | `IrqSpinLock` | 单进程 VMA、页表根、FD 表与配额指针 | 文件缺页阻塞读盘前必须先释锁；禁止持锁调用 VFS |
| L8 | `PAGE_CACHE` / `MOUNTS`（`fs/page_cache.rs`、`fs/vfs.rs`） | `IrqSpinLock` | 1024 桶缓存索引表与全局挂载表 | 磁盘读写在锁外执行；解钉单向入 `DEFERRED_MMAP_UNPINS` |
| L9 | `CAP_TREE`（`user/cap.rs`） | `IrqSpinLock` | 全局能力派生树与级联吊销索引 | 绝不持锁调阻塞 I/O 或 `REGISTRY`；摘除条目释锁后析构 |
| L10 | `SCHED`（`sched/mod.rs`） | `IrqSpinLock` | 4 核运行队列、执行域调度槽、任务表与 PI 图 | 锁内零堆扩容；仅向下获取 `DOMAIN_REGISTRY`、`TRACE_RING`、`SEM_INNER`、`EXIT_TABLE` |
| L11 | `VMM_LOCK` / `PCID_ALLOC` / `KERNEL_VMAS`（`mm/vmm/`、`mm/vma.rs`） | `IrqSpinLock` | 内核页表修改、PCID/ASID 分配与内核 VMA 表 | 仅向下调用 `BUDDY` 分配中间页表帧 |
| L12 | `CAS_STORE` / `HOST_CHANGE_LOG` / `HOST_GEN_TABLE` / `TRASH_QUEUE` / `ELF_CACHE` | `IrqSpinLock` | 工作空间 CAS、围栏日志、纪元表与只读 ELF 缓存 | `CAS_STORE` 内严禁算 SHA-256 或调用 `buddy::free_frame`；`ELF_CACHE` 严守 `AddressSpace -> ELF_CACHE -> BUDDY` 无环 |
| L13 | `SLUB` → `BUDDY` → `DEFERRED_REF_RELEASES`（`mm/slub.rs`、`mm/buddy.rs`） | `IrqSpinLock` | Slab 缓存、伙伴帧池与一阶延迟释放队列 | 严格单向获取，绝不允许 Buddy 反向调用 SLUB |
| L14 | 叶级终端与诊断锁：`DOMAIN_REGISTRY`、`DEFERRED_VM_REFUNDS`、`ACCOUNT_REGISTRY`、`TRACE_RING`、`AUDIT_RING`、`TCP_TABLE`、`E1000`、`PS2`、`TTY_STATE`、`IOAPIC/PLIC`、`PCI_LOCK`、`PCI_IRQ_CHAIN`、`CSPRNG`、`SERIAL_LOCK` | `IrqSpinLock` | 64 域/256 PID 映射、二阶延迟退费、共享 INTx 链、审计/轨迹环与硬件寄存器 | 纯叶级锁，互相不嵌套且绝不反向获取 `SCHED` 或 `REGISTRY`，持锁期间零堆分配 |

### 1.4 透明分层源码规模与极简依赖统计

为避免将验证套件、交互 UI 或用户态工具笼统混算为“纯内核算法行数”，下表对仓库全部受跟踪 `.rs` 文件执行可复算的互斥分层统计（空行与以 `//` 开头的整行注释独立剔除计为净 SLOC，单一直接外部依赖为 `limine 0.5.0` 及其传递依赖 `bitflags 2.13.2`）：

| 分层区域（互斥明细） | 文件数 | 物理行 (Raw) | 净代码 (SLOC) | 核心职责 |
| :--- | ---: | ---: | ---: | :--- |
| `kernel/src/arch/`（含 `x86_64` + `riscv64`） | 23 | 9,031 | 7,249 | 双架构 Per-CPU、APIC/PLIC、OpenSBI、中断陷阱、SMP 同步与系统调用入口 |
| `kernel/src/mm/`（含 `vmm/{x86_64,sv39}` + `elf_cache`） | 14 | 11,503 | 9,824 | Buddy/SLUB、双架构 4K/2M VMM、每核 PCID/ASID、2M→4K 裂变、统一配额、只读 ELF 缓存与文件 `mmap` |
| `kernel/src/sched/` 与 `sync/` | 15 | 8,581 | 7,237 | 4 核两阶段切换、真实 on-CPU 域记账、外层 Stride + 内层 EEVDF + 跨域 PIP、Ticket 锁 |
| `kernel/src/fs/ext4/` 与 `fs/page_cache.rs` | 7 | 7,041 | 6,186 | 1024 桶零堆 Page Cache（LRU/Clock）、`ext4` Extent + JBD2 物理块 WAL 与 65 场景掉电夹具 |
| `kernel/src/fs/workspace/` 与 `fs/` 其余 | 13 | 6,217 | 5,538 | 内存态工作空间引擎（4,183 Raw / 3,777 SLOC）、统一 VFS、InitRD、`/proc` 与故障注入设备 |
| `kernel/src/drivers/` 与 `net/` | 17 | 8,860 | 7,421 | PCI/PCIe ECAM、共享 INTx 链、AHCI SATA DMA、ATA PIO、Intel e1000、PS/2、TTY 与零依赖 L2–L4 TCP/IP |
| `kernel/src/agent/` 与 `kernel/src/user/` | 18 | 10,346 | 9,056 | 事务化执行域、72B 回执 + 56B CPU 统计、38 项系统调用、静态 W^X ELF 加载器与能力沙箱 |
| `kernel/src/hud/`、`console`、`shell`、`fb`、`font`、`main`、`boot`、`serial` | 12 | 8,265 | 7,139 | IF=1 四面板双架构 HUD、GOP 2D 脏矩形双缓冲、引导初始化、串口与内核运维命令台 |
| **非验证内核源码小计** | **119** | **69,844** | **59,650** | **面向双架构运行的生产内核主体** |
| `kernel/src/verify/`（内核自检、微基准与消融） | 27 | 20,809 | 18,031 | 全栈内核回归自检、Exp C 套件、RDTSC 核心微基准、G1–G5 消融与教学检查点 |
| `user/src/`（Ring 3 用户态库与 9 个 ELF） | 13 | 7,841 | 6,973 | 零依赖双架构系统调用库、`/bin/sh.elf`、`/bin/bench_concurrent.elf` 等 9 个静态 W^X ELF |
| `kernel/build.rs` 与 `user/build.rs`（宿主构建脚本） | 2 | 32 | 28 | 仅调用 `std::env` 传递架构链接脚本路径（目标侧纯 `no_std` 共 159 文件 / 98,494 Raw / 84,654 SLOC） |
| **全仓受跟踪 Rust 合计** | **161** | **98,526** | **84,682** | **单一直接外部依赖 `limine 0.5.0`，双架构 9/9 静态 `W^X` ELF 零 FP/SIMD** |

## 第 2 章 双架构 HAL、多核启动与零 VirtIO 驱动栈复用

### 2.1 `x86_64` 与 `RISC-V 64` 双架构 HAL 抽象边界

VexelOS 通过编译期条件编译窄接口将 ISA 与板级平台差异严格收口在 `kernel/src/arch/{x86_64,riscv64}/` 与 `kernel/src/mm/vmm/{x86_64,sv39}/` 两个目录内，向架构无关上层暴露统一的 `PerCpu`、单调时钟与跨核同步时钟（`read_cycles` / `read_sync_time`）、中断/陷阱帧、跨核 IPI/TLB Shootdown、页表操作与系统调用寄存器帧抽象。引导层方面，`scripts/build-iso.sh` 使用锁定版本 Limine v9.6.7 与 `xorriso` 生成内置 Legacy BIOS 与 UEFI 双 El Torito 引导项的 `x86_64` 混合 ISO，`scripts/build-iso-rv64.sh` 生成基于 `BOOTRISCV64.EFI` 的 `RISC-V 64` UEFI ISO；两套内核统一基于 Limine Base Revision 3 解析 HHDM 映射偏移、高半核加载基址、全量物理内存图与 GOP/`ramfb` 帧缓冲描述符。

| 硬件抽象维度 | `x86_64` 实现（`arch/x86_64` + `vmm/x86_64`） | `RISC-V 64` 实现（`arch/riscv64` + `vmm/sv39`） | 架构无关上层统一契约 |
| :--- | :--- | :--- | :--- |
| **引导与固件** | Limine v9.6.7 BIOS + UEFI 双模单 ISO（`BOOTX64.EFI`） | Limine v9.6.7 UEFI ISO（`BOOTRISCV64.EFI`）+ EDK2 + OpenSBI | Limine Base Revision 3 统一内存图、HHDM 与帧缓冲 |
| **Per-CPU 指针** | `IA32_GS_BASE` + `swapgs` | `tp`（S 模式）+ `sscratch`（U↔S 陷阱交换，入口立即清零） | `arch::percpu::current()` 64B 缓存行对齐结构 |
| **中断与多核控制器** | ACPI MADT + xAPIC + IOAPIC + 100 Hz LAPIC Timer | OpenSBI HSM（核启动）+ SBI Timer (100 Hz) + PLIC（`ctx=2*hart+1`） | 统一 `online=4/4` 上线、`IPI_RESCHED` 与外设 IRQ 注册 |
| **时钟与跨核同步** | 不变频率 `rdtsc` / `rdtsc_ordered` | 每核 `rdcycle`（本核记账）+ 全核统一 `rdtime`（跨核等待与并发重叠） | `arch::read_cycles()` + `arch::read_sync_time()` |
| **虚拟内存与分页** | 4 级分页 `PML4->PDPT->PD(2M)->PT(4K)` + 每核 PCID + 硬件 `A/D` + `CR2` | 3 级 `Sv39` `L2->L1(2M)->L0(4K)` + 每核硬件 ASID + 软件 `A/D` 与陈旧 TLB 刷新 + `stval/scause` | `mm::vmm::{walk,map,split_user_2m,invalidate_page}` |
| **跨核刷页同步** | APIC `IPI_TLB_SHOOTDOWN`（向量 `0xF0`）+ `invlpg` | OpenSBI `RFENCE` (`remote_sfence_vma`) + `sfence.vma va, asid` | 自旋锁内嵌刷页轮询与 `SeqCst` 序列号屏障 |
| **系统调用与特权隔离** | `SYSCALL/SYSRET` + `CR4.SMEP` + `EFER.NXE` + 禁 x87/SSE | `ecall/sret` + `sstatus.SUM=0` 隔离 + `scounteren=7` + 禁 F/D/Q/V | 38 项统一正交 ABI 与 `uaccess` 规范地址校验 |
| **PCI 与硬件外设** | Legacy PCI IO 端口（`0xCF8/0xCFC`）+ MSI/IOAPIC + COM1 + i8042 | QEMU `virt` PCIe ECAM（`0x3000_0000`）+ PLIC INTx + `ns16550a` UART | 零分叉复用 `ich9-ahci`、`e1000` 与 GOP/`ramfb` 帧缓冲 |

### 2.2 双架构功能对等矩阵与诚实差异说明

| 子系统 / 能力项 | `x86_64`（QEMU KVM & VMware） | `RISC-V 64`（QEMU `virt` EDK2+OpenSBI） | 差异与边界说明 |
| :--- | :---: | :---: | :--- |
| 4 核 SMP 抢占调度、两层 Stride+EEVDF+PIP | 完整支持 | 完整支持 | RV64 每核 `rdcycle` 仅作单核本地记账，跨核就绪等待与并发重叠统一走 `rdtime` |
| 4K/2M 分页、2M→4K 写时裂变、文件 `mmap` | 完整支持 | 完整支持 | RV64 Sv39 在陷阱路径主动维护软件 `A/D` 位、陈旧 TLB 刷新守卫与 `SUM=0` |
| `ext4 + JBD2`（AHCI DMA + `e2fsck -fn == 0`） | 完整支持 | 完整支持 | 两端共用同一套 `drivers/ahci.rs` 与 `fs/ext4/` 代码 |
| Intel `e1000` TCP/IP、`CAP_NET` 单端点隔离 | 完整支持 | 完整支持 | 两端均通过 DHCP + 本地 HTTP `/health` 与 `net_demo.elf` |
| 9 个同源静态 `W^X` ELF 与 `/bin/sh.elf` | 完整支持 | 完整支持 | 均通过 `verify-iso` / `verify-iso-rv64` 零 FP/SIMD 审计 |
| 开中断四面板 HUD 与 5 套 100 分教学实验 | 完整支持 | 完整支持 | x86 使用 PAT WC GOP；RV64 使用 `-device ramfb` 1280×800 双缓冲 |
| Legacy BIOS 引导 / VMware 实机 / KVM 性能评测 | **原生支持** | 仅 UEFI + TCG | 绝对性能周期仅在 `x86_64` KVM 采集，不与 RV64 TCG 混比 |

### 2.3 Per-CPU 布局、AP 启动握手与防活锁 Ticket 自旋锁

为了使中断处理、系统调用入口与自旋锁嵌套计数完全脱离全局锁竞争，每颗逻辑核心绑定到静态数组 `PER_CPU[MAX_CPUS]` 中 64 字节缓存行对齐的 `PerCpu` 实例，彻底消除跨核缓存行伪共享。其前 4 个字段偏移通过编译期 `const` 断言与裸汇编严格对齐（`x86_64` 为 `gs:[0x00]` / `gs:[0x08]`，`riscv64` 为 `0x00(tp)` / `0x08(tp)`）。在 `RISC-V 64` 陷阱入口 `.Lfrom_user` 中，保存 `t0`/`t1` 后立即执行 `csrrw t1, sscratch, zero` 将 `sscratch` 清零并落栈用户 `tp`，消除后续压栈窗口期非零 `sscratch` 可能引发嵌套故障误判的风险：

```rust
#[repr(C, align(64))]
pub struct PerCpu {
    pub kernel_rsp0: u64,                  // +0x00: 活跃任务内核栈顶（x86 同步 TSS.rsp0）
    pub user_rsp_tmp: u64,                 // +0x08: 陷阱/系统调用入口用户态栈指针暂存槽
    pub self_ptr: u64,                     // +0x10: 指向本 PerCpu 的自引用虚拟地址
    pub cpu_id: u32,                       // +0x18: 逻辑核号（BSP = 0, AP = 1..MAX_CPUS）
    pub lapic_id: u32,                     // +0x1c: 硬件 Local APIC ID / RISC-V Hart ID
    pub irq_disable_depth: AtomicUsize,    // +0x20: 本核关中断嵌套深度
    pub outermost_irq_enabled: AtomicBool, // +0x28: 最外层入锁前的中断使能状态
    pub online: AtomicBool,                // +0x29: AP 上线完成标志（SeqCst 发布）
    pub in_irq: AtomicBool,                // +0x2a: 中断上下文标记
    pub need_resched: AtomicBool,          // +0x2b: 跨核重调度 IPI 请求标志
    _pad0: u32,                            // +0x2c: 显式 4B 对齐填充
    pub current_tid: AtomicU32,            // +0x30: 当前运行任务 TID
    _pad1: u32,                            // +0x34: 显式 4B 对齐填充
    pub lapic_ticks: AtomicU64,            // +0x38: 100 Hz 定时器滴答
    pub ipi_tlb_count: AtomicU64,          // +0x40: 跨核 TLB Shootdown 计数
    pub ipi_resched_count: AtomicU64,      // +0x48: 重调度 IPI 计数
    pub tlb_ack_seq: AtomicU64,            // +0x50: 最近确认的刷页序列号
    pub active_pml4_phys: AtomicU64,       // +0x58: 当前激活页表根物理基址缓存
    pub current_user_proc_ptr: AtomicUsize,// +0x60: UserProcess 裸指针镜像（#PF 零锁读）
    pub idle_tid: AtomicU32,               // +0x68: 本核专属空闲任务 TID
    pub pending_prev_tid: AtomicU32,       // +0x6c: 两阶段切换待提交前任 TID
    pub pending_prev_action: AtomicU8,     // +0x70: 0=None, 1=Requeue, 2=Exited, 3=Idle
    pub sched_ready: AtomicBool,           // +0x71: 多核调度器就绪标志
    pub pending_ipi_mask: AtomicU8,        // +0x72: RV64 单一 SSIP 多路复用软件 IPI 位图
    _pad2: [u8; 5],                        // +0x73: 显式 5B 对齐填充
    pub busy_ticks: AtomicU64,             // +0x78: 非空闲滴答（供 F3 HUD 负载计算）
    pub idle_ticks: AtomicU64,             // +0x80: 空闲滴答
    pub switches: AtomicU64,               // +0x88: 本核累计上下文切换次数
    #[cfg(target_arch = "riscv64")]
    pub last_tlb_refresh_sepc: AtomicU64,  // +0x90: Sv39 陈旧 TLB 刷新防死循环守卫 (sepc)
    #[cfg(target_arch = "riscv64")]
    pub last_tlb_refresh_va: AtomicU64,    // +0x98: Sv39 陈旧 TLB 刷新防死循环守卫 (va)
    #[cfg(target_arch = "riscv64")]
    pub last_tlb_refresh_scause: AtomicU64,// +0xa0: Sv39 陈旧 TLB 刷新防死循环守卫 (scause)
}
```

引导处理器（BSP）枚举全部逻辑处理器后，`x86_64` 为每核分配独立 GDT、TSS 与 IST1–IST3 硬件异常栈（均带 4 KiB 未映射 Guard Page 与 16 KiB 不可执行栈），并统一开启 `IA32_EFER.NXE`、`CR0.WP`、`CR4.PGE`、`CR4.SMEP` 同时置位 `CR0.MP/EM/TS` 永久禁绝浮点与向量寄存器；`RISC-V 64` 经 OpenSBI HSM 拉起全部从核，全核配置 `sstatus.FS = 0`（关闭 FPU）、`sstatus.SUM = 0`（禁止 S 态越权直访用户页）与 `scounteren = 7`（放行 U 态 `rdcycle`/`rdtime`/`rdinstret`）。各 AP 上线前先以 `SeqCst` 同步全局 `tlb_ack_seq` 并登记当前页表根，再发布 `online = true`，闭合慢核漏收刷页 IPI 的竞态空窗。

在多核自旋锁设计上，普通测试并置位锁在高竞争下会导致核间饥饿，而关中断自旋锁更潜藏经典的 ABBA 跨核活锁：核 A 持有 `VMM_LOCK` 修改页表后发起跨核 TLB Shootdown 并忙等核 B 确认，同一瞬间核 B 处于关中断状态自旋等待核 A 释放锁，因本地屏蔽中断无法响应刷页 IPI 而双核永久僵死。`kernel/src/sync/spinlock.rs` 将内核自旋锁统一实现为 FIFO 公平 Ticket `IrqSpinLock<T>`，并在自旋循环中主动轮询消费跨核刷页请求：

```rust
pub struct IrqSpinLock<T> {
    next_ticket: AtomicU32,
    serving_ticket: AtomicU32,
    data: UnsafeCell<T>,
}

#[inline]
fn acquire_ticket(&self) {
    let my_ticket = self.next_ticket.fetch_add(1, Ordering::Relaxed);
    while self.serving_ticket.load(Ordering::Acquire) != my_ticket {
        // 即使本地处于关中断自旋等锁状态，仍主动消费待处理跨核刷页请求，根除 ABBA 活锁
        arch::smp::poll_pending_tlb_shootdown();
        core::hint::spin_loop();
    }
}
```

每核的关中断嵌套深度 `irq_disable_depth` 与最外层中断状态 `outermost_irq_enabled` 独立保存在 `PerCpu` 中，仅在嵌套深度归零时恢复中断使能；守卫类型 `IrqSpinLockGuard` 显式标记为 `!Send + !Sync`，在编译期禁止锁守卫跨线程转移。

### 2.4 跨双架构复用的零 VirtIO 驱动栈与 2D 脏矩形显示

为在不依赖 QEMU 专有 VirtIO 设备的前提下获得真实硬件吞吐并兼顾 VMware 实机与双架构零分叉复用，VexelOS 全栈采用标准 PCI 原生硬件驱动：

1. **PCI / PCIe ECAM 统一枚举与共享 INTx 卸载护栏（`drivers/pci.rs`）**：`x86_64` 使用标准 `0xCF8/0xCFC` 配置端口，`RISC-V 64` 映射 QEMU `virt` 物理基址 `0x3000_0000` 的 PCIe ECAM 窗口（8 个 2 MiB 大页覆盖 Bus 0..15）并在 `0x4000_0000..0x8000_0000` 为固件未分配的 32 位 BAR 兜底赋址。针对 QEMU `virt` 多 PCIe 设备共享 PLIC `IRQ 32..=35` INTx 线与 x86 IOAPIC 共享 GSI 的场景，`pci.rs` 维护静态 32 槽零堆 `PCI_IRQ_CHAIN` 活跃设备表；任意设备调用 `teardown_device_irq` 卸载时，仅关闭自身 PCI Command `INTx Disable` 位，只有在持锁移除后确认同线已无其他存活设备（`removed && !still_in_use`）时才在 PLIC/IOAPIC 侧屏蔽该中断线，彻底杜绝某控制器回退卸载误断同线共租设备（如 `e1000` 网卡）中断。
2. **PCI AHCI SATA DMA（`drivers/ahci.rs`）**：枚举 Class `0x01` / Subclass `0x06` 主机总线适配器，映射 ABAR 前向 Buddy 物理图校验无 RAM 重叠并以非缓存强序属性映射；支持至多 4 端口、32 KiB 静态对齐回弹缓冲与单槽 PRDT DMA 提交，配合 `arch::mmio_fence()`（RV64 `fence iorw, iorw`）保证 RVWMO 弱内存序下 DMA 描述符与门铃寄存器严格有序；中断优先 MSI（x86_64），回落 IOAPIC INTx 或 PLIC INTx，无 SATA 盘时平滑回退 ATA PIO 或 Limine RAMDisk。
3. **Intel `e1000` 网卡（`drivers/e1000.rs`）**：原生兼容 QEMU 82540EM（`8086:100E`）与 VMware 82545EM（`8086:100F`），分配 32×2048 B 收发 DMA 描述符环，采用静态 1536 B `.bss` 租借缓冲中转收包帧，将驱动中断处理栈帧压缩在 200 B 以内。
4. **PAT WC / `ramfb` 2D 脏矩形双缓冲与外设加固**：`x86_64` 启动期探测 CPU PAT 并将 GOP 线性帧缓冲重映射为 Write-Combining 属性；`fb.rs` 与 `console.rs` 将离屏双缓冲切分为单片不超过 1 MiB、总上限 16 MiB 的 `ScanlineBuffer`，提交时仅对最小包围脏矩形执行 8 字节对齐标量 MMIO 写入，将单字符回显的 MMIO 写入量从整行 92 KiB 降至 576 B（**160× 降幅**）且全程零 SIMD。`drivers/ps2.rs` 主动禁用辅口鼠标并注册 IRQ12 兜底排空防 i8042 卡死；串口驱动遇 `0xFF` 浮空总线静默跳过、连续 8 次超时自动熔断，确保无串口实机环境零阻塞。

## 第 3 章 物理与虚拟内存管理、资源账本与只读 ELF 共享

### 3.1 Buddy、SLUB、`PageMeta` 布局与确定性释放清零

物理页帧伙伴分配器 `kernel/src/mm/buddy.rs` 管理 Order 0–10（4 KiB–4 MiB）连续物理块，为每页常规 RAM 维护紧凑的 20 字节 `PageMeta` 描述符。通过合理复用状态字段，该结构同时支撑 Buddy 侵入式空闲双向链、SLUB 对象分配、CoW/共享 ELF 引用计数以及跨进程 VM 配额归还：

```rust
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct PageMeta {
    pub prev: u32,          // Free/Slab 时为前驱 PFN；PG_VM_QUOTA_CHARGED 时记录归属 account_id
    pub next: u32,          // 侵入式双向链表后继 PFN（PFN_NONE = u32::MAX）
    pub refcount: u32,      // 物理帧引用计数（支撑 fork CoW、共享 2M 模板、elf_cache 与 PageCache 钉扎）
    pub slab_freelist: u16, // SLUB 页内首个空闲对象字节偏移（0..4096）
    pub slab_inuse: u16,    // SLUB 页内活跃已分配对象计数
    pub state: PageState,   // Reserved=0, Free=1, Tail=2, Allocated=3, Slab=4
    pub order: u8,          // 伙伴块阶数（0..=10）
    pub slab_cache: u8,     // SLUB 缓存档位（0..8，对应 kmalloc-16..2048）
    pub flags: u8,          // bit0=PG_USABLE, bit1=PG_ZERO_ON_FREE, bit2=PG_VM_QUOTA_CHARGED
}
```

SLUB 内核堆（`mm/slub.rs`）提供 `kmalloc-16..2048` 共 8 档固定尺寸缓存，大于 2 KiB 的请求直通 Buddy，空 Slab 立即归还 Buddy 以降低长期内存碎片。全部用户私有页、CoW 敏感页、`/wt` 私有映射页与工作空间 CAS 数据页均置位 `PG_ZERO_ON_FREE`，引用计数归零归还空闲链前强制执行 4096 字节标量清零（实测单页增量 325 周期），杜绝跨沙箱内存明文残留。

### 3.2 双架构混合分页、每核 PCID/ASID 与 `2 MiB → 512 × 4 KiB` 在线写时裂变

虚拟内存层通过 `mm/vmm/{x86_64,sv39}` 为两端提供一致的 4 KiB / 2 MiB 混合分页与地址空间隔离，并落实三项底层安全与并发加固：

1. **纯每核私有 PCID/ASID 状态表与硬件位宽收敛**：废除跨核共享三数组可能引发的多核撕裂与缓存行乒乓，双架构 `switch_cr3` 均采用按 `cpu_id` 分片的纯每核私有静态状态表 `PER_CPU_TLB_SLOTS[MAX_CPUS]`（仅在关中断下由本核独占读写，记录 `(owner_root, global_gen, slot_gen)`），配合仅由 `invalidate_pcid` 递增、`switch_cr3` 只读的槽位失效代际 `INVAL_GEN[4096]` 与全局代际 `GLOBAL_TLB_GEN`，实现零数据竞争。在 `RISC-V 64` Sv39 侧，统一以硬件截断后的 `hw_asid = (asid & hw_mask & 0x0FFF)` 作为本核表下标，当 `hw_mask == 0 || hw_asid == 0` 时强制 `can_noflush = false` 并全刷 TLB；同时 `PcidAllocator::alloc` 将分配模数动态收敛至 `1..=vmm::max_hw_pcid()`，彻底杜绝 `< 12-bit` ASID 硬件（如 9-bit `0x1FF`）发生截断别名越权或退化撞上内核 `ASID 0`。
2. **Sv39 软件 `A/D` 与跨核陈旧 TLB 刷新守卫**：Sv39 可写用户页默认编码 `PTE_D = 0` 以支持 `msync` 脏页收割。多核迁移场景下，若远端核已将内存 PTE 原地置 `PTE_D = 1` 而本核硬件 TLB 仍缓存 `D = 0` 旧条目，进程迁回本核写入时会再次陷出 `scause = 15`。`try_handle_sv39_ad_fault` 在校验 `PTE_V`、叶子 `R|W|X`、`U` 特权级与访存权限全部合法后，若内存 PTE 已满足 `(pte & need) == need`，立即执行本核 `sfence.vma va` 并返回 `AdFaultOutcome::Fixed` 避免误杀健康进程；同时借助 `PerCpu` 单槽 `(last_tlb_refresh_sepc, last_tlb_refresh_va, last_tlb_refresh_scause)` 防死循环守卫（`switch_cr3` 时清零），若同一核连续两次在完全相同三元组命中则转交异常路径，杜绝硬件异常死循环。
3. **唯一 `2 MiB → 512 × 4 KiB` 在线写时裂变协议（`AddressSpace::split_cow_2m_with_quota`）**：当并发沙箱共享的只读 2 MiB 大页模板遭遇首次写入触发写保护缺页（`#PF`）或内核 `uaccess` 写入时，两条路径统一经唯一私有辅助方法 `split_cow_2m_with_quota(template_vma, page_va, nonblocking)` 按 5 步原子协议完成在线裂变：

```text
Step 1 [配额预扣]: 在分配任何页表帧之前，先核验 template_vma 常驻页上限并预扣 1 页 VM 配额
                   （#PF 路径调用 try_charge_vm_from_pf(1)，延迟队列非空返 Retry；uaccess 路径阻塞预扣）。
Step 2 [属性迁移]: 申请 VMM_LOCK 与 1 个 Buddy 零页帧作为新 4 KiB 叶子页表（x86 PT / Sv39 L0）。
                   无损提取原 2 MiB 叶项物理基址与权限位（x86 含 USER/NX 与 PDE bit 12 -> PTE bit 7 PAT；
                   Sv39 含 R/X/U/A），强制剥离 WRITABLE 与 GLOBAL。
Step 3 [填充 512 项]: 向新叶子页表连续写入 512 个指向原 2 MiB 连续物理帧的只读 4 KiB PTE，
                   保证裂变完成瞬间其余未修改的 511 页仍零拷贝只读共享。
Step 4 [原子发布]: 执行 Release 栅栏并原子替换原 2 MiB 目录项，无损完成 2M 大页向 512×4K 切换；
                   同时向全核广播 512 页范围 TLB Shootdown（APIC IPI / SBI RFENCE）。
Step 5 [回滚与私有化]: Step 2-4 或重遍历遇 LockContended/OOM 时立即调用 release_vm(1) 撤销预扣配额；
                   成功后落入标准 4 KiB CoW 分支，仅拷贝触发写入的 1 个 4 KiB 页（单页写入 512× 节省）。
```

### 3.3 两级统一资源账本、父拒原子回滚与延迟退费不变量 $I_{\text{pending}}$

为防止失控沙箱利用虚拟内存或工作空间脏页任一通道绕过限额连累父会话，`mm/address_space.rs` 与 `agent/quota.rs` 设计了无锁层次账本 `SandboxMemAccount`，严格限定为 `Session -> ToolCall` 两级结构（子限额不得超过父限额，用户态仅允许单调收紧）：

```rust
pub struct SandboxMemAccount {
    account_id: u32,
    parent: Option<Arc<SandboxMemAccount>>, // None = Session 父账本, Some = ToolCall 子账本
    quota_pages: AtomicU32,                 // 硬上限页数（用户态仅允许单调收紧，禁止放宽）
    used_pages: AtomicU32,                  // 统一总占用 = vm_pages + wt_mem_pages
    peak_pages: AtomicU32,                  // 生命周期峰值占用（供 72B ExecutionReceipt 采集）
    vm_pages: AtomicU32,                    // 匿名页、CoW 私有页、裂变页与 mmap 页计数
    wt_mem_pages: AtomicU32,                // 工作空间脏写缓冲与历史提交去重页计数
    quota_hits: AtomicU64,                  // 真实触顶拦截次数（写入安全审计环）
}
```

记账采用无锁原子 CAS 严格按 **`child -> parent`** 顺序推进，一旦父级拒付立即原子回滚子级：

```rust
fn try_charge_common_inner(&self, pages: u32, record_hit: bool) -> Result<(), ()> {
    // 1. 先在子账本原子预扣并更新 peak_pages
    if !self.try_reserve_used_self(pages) {
        if record_hit { self.quota_hits.fetch_add(1, Ordering::Relaxed); }
        return Err(());
    }
    // 2. 再向父 Session 账本申请；父拒时必须立即原子回滚子级，确保 Session=8/A=6/B=6 零漂移
    if let Some(parent) = &self.parent {
        if parent.try_charge_common_inner(pages, record_hit).is_err() {
            self.rollback_used_self_only(pages);
            if record_hit { self.quota_hits.fetch_add(1, Ordering::Relaxed); }
            return Err(());
        }
    }
    Ok(())
}
```

以典型竞争边界 `Session=8 / A=6 / B=6` 为例：当 `A` 占 5 页（VM 3 + Workspace 2）、`B` 占 3 页（合计父级 8 页满额）时，`B` 再申请 1 页工作空间会在子级通过后遭父拒，上述回滚逻辑确保 `B` 精确退回 3 页、`Session` 维持 8 页；一旦 `A` 释放 1 页，`B` 重试立即成功。

在 4 核并发环境下，持 `VMM_LOCK` 或 `AddressSpace` 自旋锁拆解页表释放物理页时，按第 1 章 14 级锁序禁止反向获取 `ACCOUNT_REGISTRY` 锁。因此内核在页帧释放至配额归还之间引入两级延迟退费队列——一阶 `buddy::DEFERRED_REF_RELEASES`（在途计数 $R_1$）与二阶 512 槽 `DEFERRED_VM_REFUNDS`（在途计数 $R_2$），并严格维护**零断档在途退费不变量 $I_{\text{pending}}$**：

$$
I_{\text{pending}}: \quad \forall t \in [t_{\text{enqueue}},\, t_{\text{refund\_committed}}),\quad R_1(t) + R_2(t) \ge 1
$$

排空一阶队列交接至二阶队列时必须**先原子递增 $R_2$ 并入队、后递减 $R_1$**；排空二阶队列时须在全部 `release_vm` 落地至 `used_pages` 后才递减 $R_2$。缺页路径 `try_charge_vm_from_pf` 扣费遇顶时，只要观察到 $R_1 + R_2 > 0$ 即返回 `RetryDeferredDrain`（不记 `quota_hits`）并在开中断任务态协助排空后重试，根治 4 核紧配额幻象 `ENOMEM`。

### 3.4 逻辑/物理双口径分账与不可变 InitRD ELF 只读页共享（`mm::elf_cache`）

显式 2 MiB 模板需要程序主动映射，而真实多工具并发启动往往通过 `execve`/`fexecve` 反复加载同一份不可变静态 ELF 镜像（如 `/bin/sh.elf`、`/bin/contract_demo.elf`、`/bin/bench_concurrent.elf`）。参考 VMware ESX 页面共享与 SOCK 复用边界分析，VexelOS 在 `kernel/src/mm/elf_cache.rs` 实现了架构无关的**不可变 InitRD ELF 只读页共享缓存**：

- **安全收窄边界**：以 `ImagePageKey = (image_generation, object_id, page_offset, permissions)` 为键索引有界缓存（上限 `MAX_ELF_CACHE_FRAMES = 512` 帧 = 2 MiB，LRU 优先淘汰无活跃映射条目）；**仅接受**来自不可变只读 InitRD（`fs_type == "initrd" && ino != 0`）、页对齐、完整覆盖 4 KiB 且权限严格为只读（`PF_W == 0`，仅 `R` 或 `RX`）的整页。栈、参数、可写数据、BSS、非完整尾页以及可变工作空间内程序均保持进程私有。
- **引用计数与锁序守恒**：严格遵守 `AddressSpace -> ELF_CACHE -> BUDDY` 单向无环锁序；物理帧保持“缓存基数 `1` + 活跃进程映射数 `N`”与 `SharedElfChargeLease` 守恒，覆盖 `exec` 中途失败、`fork`、进程退出与 `evict_unused` 全路径。
- **逻辑配额独立、物理帧共享分账**：每个执行域的 `SandboxMemAccount` 仍按单进程逻辑视图独立计费，保证 `elf_cache=off` 与 `elf_cache=on` 的**配额拒绝阈值完全一致**（例如 `/bin/bench_concurrent.elf` 实测 `min_quota_off == min_quota_on == 18` 页），杜绝侧信道探测他域是否已加载同一镜像；在物理内存层面，$N$ 个并发实例共享 $H$ 个对齐只读整页时，净节约 $(N - 1)H$ 个物理帧，并在 `F1:Memory` HUD 实时双口径展示。

### 3.5 统一 VMM 与 Page Cache 文件映射及可睡眠 `#PF` 状态机

通过 `SYS_MMAP_FILE (206)`、`SYS_MUNMAP (11)` 与 `SYS_MSYNC (26)`，`MAP_SHARED` 文件映射直接将 `PageCache` 物理帧钉扎并装入进程 PTE（cache → PTE 零拷贝；磁盘 DMA 仍经 32 KiB 回弹缓冲）。单锁 `open_and_pin_mmap_info` 完成 Inode 预钉扎并跨同 Inode 全部 VMA 强制校验 `W^X` 反别名，阻断双别名绕过不可执行防护。为界定工程边界，单 ext4 文件映射上限为 2 MiB、全局不同 mmap 钉扎上限为 256 块（1 MiB），只读稀疏洞映射独立只读零页，工作空间内文件仅允许私有映射。

由于文件映射缺页可能需要经 PCI AHCI DMA 从磁盘读入数据块，绝不能在持有 `AddressSpace` 自旋锁时阻塞睡眠。`handle_file_page_in` 实现严格的三步放锁阻塞读盘与唤醒二次校验状态机：

```rust
// 第一步：短锁 AddressSpace 快照 VMA 与文件元数据，已映射则直接返回，满配额先止损
let snap = {
    let g = as_lock.lock();
    let area = g.vmas.find(page_va).ok_or(Denied)?;
    if vmm::walk_va_in(g.pml4_phys, page_va).mapped { return Ok(()); }
    if g.mem_account.is_at_or_over_quota_blocking() { return Err(QuotaExceeded); }
    snapshot_vma_and_file_meta(&g, area, page_va)?
}; // 立即释放 AddressSpace 自旋锁，恢复开中断任务上下文

// 第二步：开中断阻塞解析 ext4 Extent 物理块号并经 AHCI DMA 填充并钉扎 PageCache 页帧
let phys_blk = snap.ext4.resolve_mmap_block(snap.ino, snap.logical_blk, for_write)?;
let frame_pa = page_cache::pin_block_frame(snap.dev_id, &snap.dev, phys_blk)?;

// 第三步：重获 AddressSpace 锁执行完整二次校验，闭环并发 munmap/remap 与多核抢先填表竞态
let mut g = as_lock.lock();
if !meta_matches(&g, &snap) {
    drop(g);
    page_cache::unpin_mmap_block(snap.dev_id, phys_blk, false); // 锁外归还钉扎计数防泄漏
    return Err(Denied);
}
if vmm::walk_va_in(g.pml4_phys, page_va).mapped {
    drop(g);
    page_cache::unpin_mmap_block(snap.dev_id, phys_blk, false);
    return Ok(());
}
install_shared_pte_and_charge_quota(&mut g, page_va, frame_pa, snap)?;
```

## 第 4 章 执行域真实 CPU 记账、两层公平调度与传递性同步

### 4.1 4 核 SMP 两阶段跨核栈交接协议

在多核抢占式调度中，如果核 0 在上下文切换尚未切离旧任务栈之前就把切出任务放回全局就绪队列，核 1 可能瞬间将其取出并恢复执行，导致双核同时压栈踩踏同一块 16 KiB 内核栈。VexelOS 借鉴 Linux `finish_task_switch` 锁交接思路，在 `kernel/src/sched/` 实现两阶段跨核栈交接协议：

```text
切出侧（持有 SCHED 锁，本地关中断）：
  1. 将 prev 任务状态置为 TaskState::Switching 并移出就绪队列，确保他核完全不可见；
  2. 将 (prev_tid, action) 登记至当前核 PerCpu 的 pending_prev_tid 与 pending_prev_action
     （action 取值为 RequeueReady、MarkExited 或 MarkIdleReady）；
  3. 保持 SCHED 锁不释放，调用汇编 switch_context(&mut prev.ctx, &next.ctx) 原子切换内核栈与页表根。

切入侧（已运行在新任务内核栈上，承接 SCHED 锁）：
  4. 从本核 PerCpu 读取并清空 pending_prev_tid 与 pending_prev_action；
  5. 此时 prev 的内核栈已彻底脱离 CPU，安全按 action 将 prev 放回就绪队列或标记 Exited；
  6. 释放 SCHED 锁并按最外层状态恢复本地中断，在锁外向目标核发送 IPI_RESCHED。
```

通过 `TaskState::Switching` 隔离窗口，任意内核栈在任何时刻至多被一颗核心独占；全部多核空闲任务、64 槽执行域数组与就绪队列容量均在 `.bss` 或锁外预分配，确保调度临界区内零堆扩容。

### 4.2 执行域真实 on-CPU 运行时间记账（72B 回执 + 56B `DomainCpuStats`）

早期 `ExecutionReceipt::cpu_cycles` 采用域创建至关闭的首尾时钟差值（墙钟 `elapsed_cycles`），会将阻塞睡眠时间误算作 CPU 消耗。为保持既有 72 字节二进制 ABI 100% 向后兼容，VexelOS 保留 `ExecutionReceipt` 原布局并明确标注其 `elapsed_cycles` 语义，同时通过 `DOMAIN_OP_STATS_V1 (11)` 新增严格 56 字节零填充的版本化结构 `DomainCpuStats`：

```rust
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DomainCpuStats {
    pub version: u32,             // +0x00 (4B): 结构体版本号（当前 = 1）
    pub reserved: u32,            // +0x04 (4B): 显式对齐保留
    pub runtime_cycles: u64,      // +0x08 (8B): 真实 on-CPU 运行硬件周期累计
    pub runnable_wait_cycles: u64,// +0x10 (8B): 就绪队列等待时间累计（跨核同步时钟）
    pub context_switches: u64,    // +0x18 (8B): 域内累计上下文切换次数
    pub migrations: u64,          // +0x20 (8B): 跨核迁移次数
    pub cpu_weight: u32,          // +0x28 (4B): 执行域固定权重 w ∈ [10, 1000]（默认 100）
    pub pip_boost_events: u32,    // +0x2c (4B): 参与跨域 PIP 提权次数
    pub active_tasks_peak: u32,   // +0x30 (4B): 域内并发活跃任务数峰值
    pub flags: u32,               // +0x34 (4B): FROZEN | ACCOUNTING_ON | HIER_SCHED | CLOCK_ANOMALY
}
const _: () = assert!(core::mem::size_of::<DomainCpuStats>() == 56);
```

核心结算函数 `sched::eevdf::settle_domain_runtime_ex` 在时钟滴答、上下文切换、角色变更（先结算再修改 `agent_role`）、入域与退出路径共用同一套无堆纯整数逻辑：
- **同刻防重计**：结算开始即计算 `delta = now_tsc - *last_tsc` 并立即更新 `*last_tsc = now_tsc`，确保同一时间戳下先 Tick 后 Switch 时第二次 `delta == 0`；
- **非单调时钟容错与跨核时钟分离**：若出现 `now_tsc < *last_tsc`，仅置位 `CLOCK_ANOMALY` 标志并刷新游标、返回 `delta = 0`，绝不对 `runtime_cycles` 或 `pass` 做负扣减。在 `RISC-V 64` SMP 上，由于硬件 `rdcycle` 属每核非同步计数器，热切开关时对远端核写入 `last_account_tsc[c] = 0` 令其下次用本核时钟原地锚定，而跨核 `runnable_wait_cycles` 与 `bench_concurrent` 多核重叠判定则统一采用全核同步的 `arch::read_sync_time()`（x86_64 `rdtsc_ordered` / RV64 `rdtime`），彻底杜绝核间时钟偏移失真；
- **代次防污染**：`SCHED` 内预分配带 `generation` 代次的执行域记账槽位，`close` 瞬间冻结 `frozen_cpu_stats` 供 `destroy` 前精确读取，槽位复用递增代次杜绝历史串账。实测 60 ms 纯睡眠域的 `runtime_cycles / wall_cycles` 仅 `0.006%–0.007%`。

### 4.3 外层确定性 Stride + 内层 EEVDF + 跨域传递性 PIP

在传统平铺调度（Flat EEVDF）下，若执行域 A 运行 1 个线程而执行域 B 通过 `fork()` 派生 8 个线程，等权配置时 A 会被压制至约 $1/9 \approx 11.1\%$ 的 CPU。借鉴 *Resource Containers*（OSDI'99）、*Lottery/Stride Scheduling*（OSDI'94 / MIT'95）与 *EEVDF*（ODU'95），VexelOS 实现了**两层确定性公平调度器**（支持运行时无堆热切换 RR / MLFQ / EEVDF 及平铺/分层对照）：

1. **外层执行域确定性 Stride 调度**：每个执行域维护固定权重 $w \in [10, 1000]$（经 `DOMAIN_OP_SET_CPU_WEIGHT` 设置）、累计虚拟行程 `pass` 与跨切片余数 `pass_rem`（比例常数 $K = 6000$，消除高频小切片整数截断漂移）：
   $$\Delta \text{pass} = \left\lfloor \frac{\Delta \text{cycles} \cdot K + \text{pass\_rem}}{w} \right\rfloor$$
   多核并行选域时，正在某核运行的域预先累加当前切片的 `reserved_pass_delta`，`pick_next_domain` 比较 `effective_pass = pass + reserved_pass_delta` 并按 `(effective_pass, pass, idx)` 确定性打破平局，切走时按实际消耗冲销剩余预留；域阻塞重唤醒时调用 `clamp_domain_wakeup_pass` 将其 `pass` 向上夹紧至其余活跃域的最小 `pass` 防囤积信用；某域并行度不足时（如 4 核 `A1/B8`），空闲核心自动工作守恒地借给有可运行线程的域（实测 `A = 24.9%` 满 1 核、`B = 75.1%` 满 3 核）。
2. **内层定长槽位 EEVDF 与单调 `AgentRole` QoS**：被选中的执行域内部运行纯整型定长槽位 EEVDF（`VTIME_SCALE = 1024`，基准权重 `NICE_0_WEIGHT = 1024`，配合每任务余数累加器 `vtime_rem` 消除多权重切片截断误差，不含 Linux 6.6 红黑树与 PELT）：
   - **加权平均虚拟时钟**（仅对公平可运行集合 $\mathcal{R}$ 实时计算）：
     $$V = v_0 + \left\lfloor \frac{\sum_{i \in \mathcal{R}} w_i (v_i - v_0)}{\sum_{i \in \mathcal{R}} w_i} \right\rfloor, \qquad v_0 = \min_{i \in \mathcal{R}} v_i$$
   - **有界滞后与资格判定**：任务阻塞休眠时保留有界滞后 $\text{lag}_i = \text{clamp}(V - v_i,\, [-\text{vslice}_i, +\text{vslice}_i])$，唤醒时据此恢复合格起始时间 $ve_i$；任务具备调度资格当且仅当 $ve_i \le V$。
   - **虚拟截止期选择**：在全部具备资格的可运行任务中选择虚拟截止期最小者：
     $$vd_i = ve_i + \left\lfloor \frac{\text{slice}_i \cdot 1024 \cdot 1024}{w_i} \right\rfloor$$
   面向混合沙箱负载，系统定义三级单调 `AgentRole` QoS：Coordinator（`base_prio = 12`，nice -10，权重 9548）、Worker（`base_prio = 10`，nice 0，权重 1024）与 IdleGc（`base_prio = 8`，nice +19，权重 15，MLFQ 锁定 Q3），用户态仅允许单调降级角色，自我提权立即拒绝并写入审计环 `ROLE_DENY`。
3. **跨域传递性 `RtMutex` PIP 与死锁环检测**：`kernel/src/sched/pip.rs` 在插入等待边前沿 `owner -> waiting_on` 执行有界环路检测（步数上限 `MAX_TASKS + 1`，闭环立即返回 `Deadlock`）。遇跨优先级或跨执行域阻塞时，启用 `pip_domain_bypass`（在正常解锁与异常退出 `release_all_owned_mutexes_locked` 双路径均传递性维护）与单次 `pip_handoff_pending`，允许持锁者临时越组提权并钳制其 EEVDF 虚拟时钟防失格饥饿；**真实消耗周期仍严格计入持锁者原归属域**保留服务债，解锁与热切开关均执行零堆不动点重算，保证全局 `pip_inherits == pip_restores`：

```rust
fn sync_pip_fair_boost_locked(&mut self, tid: Tid) {
    let avg_v = self.update_avg_vruntime_locked();
    let t = self.tasks.get_mut(&tid)?;
    if t.effective_prio > t.base_prio {
        // 捐赠期：临时抬升 EEVDF 权重至 Coordinator(9548) 或 Worker(1024)，并钳制虚拟时钟保资格
        let donor_w = if t.effective_prio >= PRIO_COORDINATOR { 9548 } else { 1024 };
        t.weight = t.base_weight.max(donor_w);
        t.vruntime = t.vruntime.min(avg_v);
        t.eligible_time = t.vruntime;
        let boost_slice = t.slice_ticks.min(AgentRole::Coordinator.slice_ticks());
        t.vdeadline = t.eligible_time.saturating_add(calc_vslice(boost_slice, t.weight));
    } else {
        // 解锁恢复期：精确还原 base_weight、常规 vdeadline 与原 MLFQ 队列（IdleGc 还原至 Q3）
        t.weight = t.base_weight;
        t.vdeadline = t.eligible_time.saturating_add(calc_vslice(t.slice_ticks, t.weight));
    }
}
```

### 4.4 `sleep_for_input_if` 严格 `SeqCst` Dekker 等待唤醒协议

在 4 核 SMP 上，交互式控制台线程检查输入缓冲为空准备休眠与输入中断（PS/2 IRQ1 / UART IRQ10）入队字节之间存在丢失唤醒竞态。`kernel/src/sched/wait.rs` 通过严格 **Dekker `SeqCst` 全序内存屏障**彻底闭合该窗口：

```rust
// 消费者侧（持有 SCHED 锁，关中断）
INPUT_WAITER_TID.store(cur_tid, Ordering::SeqCst); // 1. 先以 SeqCst 发布等待者 TID
if has_input() {                                   // 2. 再复核输入环形缓冲
    let _ = INPUT_WAITER_TID.compare_exchange(
        cur_tid, NO_TID_SENTINEL, Ordering::SeqCst, Ordering::Relaxed,
    );
    SCHED.unlock_raw();                            // 已有新输入，直接取消休眠返回
} else {
    t.state = TaskState::Sleeping { wake_tick };
    switch_locked(sched_ptr, SchedReason::Block, false, false, 0);
}
// 生产者侧（输入中断，先向环形缓冲入队并 Release，再以 SeqCst 读取 INPUT_WAITER_TID 并唤醒）
```

## 第 5 章 持久化存储底座与内存态工作空间引擎（`fs/workspace`）

### 5.1 统一 VFS、零堆 Page Cache 与 `ext4 + JBD2` 崩溃恢复

统一 VFS 维护四大挂载点：`/`（只读 InitRD）、`/proc`（实时内核遥测）、`/mnt/ext4`（可读写 `ext4` 核心子集）与 `/wt`（内存态工作空间引擎）。`fs/page_cache.rs` 采用静态 1024 桶开放寻址零堆哈希表，通过 `io_pinned`、`wal_pinned`、`mmap_pinned` 三类计数保护在途块并支持 LRU / Clock 在线热切；`mmap` 解映射通过 `PAGE_CACHE -> DEFERRED_MMAP_UNPINS` 单向延迟队列安全解钉，避免反向锁序冲突。

`fs/ext4/` 实现与宿主机 `e2fsck -fn` 互认的 `ext4` Extent 树（支持深度 5、满叶分裂与稀疏块）与 `JBD2` 物理块 WAL 核心读写子集（受控子集显式关闭 `metadata_csum`/`64bit`/`dir_index`/`orphan_file`/`flex_bg`，不含 `delalloc`/`htree`/`xattr`）。所有元数据事务包裹在 RAII `Ext4TxGuard` 中遵循 `data=ordered` 顺序，挂载恢复采用严格两趟算法（`fs/ext4/jbd2.rs`）：Pass 1 扫描完整提交事务并收集 `JBD2_REVOKE_BLOCK` 撤销表；Pass 2 按序列号重放时严格执行撤销支配判定与魔数反转义：

```rust
// Pass 2: 重放全部 Pass 1 验证通过的已提交事务至目标 ext4 磁盘块
for txn in &committed_txns {
    for &(data_jblk, target_blk, escaped) in &txn.writes {
        // 撤销支配：若 target_blk 在不早于 txn.seq 的后续事务中被撤销，绝不用旧日志覆盖
        if let Some(&rev_seq) = revoke_map.get(&target_blk) && seq_le(txn.seq, rev_seq) {
            continue;
        }
        let src_phys = self.jbd2.journal_blocks[data_jblk as usize];
        let mut payload = vec![0u8; BLOCK_SIZE_4K];
        self.read_block(src_phys, &mut payload)?;
        if escaped {
            // 魔数反转义：入志时与 JBD2_MAGIC (0xC03B3998) 冲突而被清零的首 4 字节精准还原
            put_be32(&mut payload, 0, JBD2_MAGIC);
        }
        page_cache::write_block(self.dev_id, &self.dev, target_blk, &payload)?;
    }
}
// 先刷盘全部重放主页，再清零日志 s_start 与盘上 EXT4_INCOMPAT_RECOVER 并重新加载超级块
```

为定量验证崩溃一致性，内置 `FaultInjectBlockDevice` 在 RAM 覆盖盘上针对两笔特制 `ext4` 事务的真实块层写流（40 次写、12 次硬件刷盘）穷举注入 **65 个软件块层故障场景**（41 个整块写前/写后掉电点 + 24 个 4 KiB 跨 512 B 扇区部分落盘撕裂切面）。每次截断重启后丢弃缓存重新挂载校验，文件系统必须精确收敛至三个合法原子状态之一：

| 一致性状态切面 | 文件系统精确语义定义 | 65 场景掉电实测命中数 |
| :---: | :--- | ---: |
| **S0（基线前像）** | Txn 1 尚未提交或遭撕裂回滚：仅存 `/tx_alpha.txt`（`ALPHA-V0`），`/tx_beta.txt` 与 `/tx_gamma.txt` 均不存在 | 24 |
| **S1（Txn 1 提交态）** | Txn 1 已完整提交（经重放或已落盘），Txn 2 未提交或遭撕裂回滚：`/tx_alpha.txt`=`ALPHA-V1`、`/tx_beta.txt`=`BETA-V1` | 32 |
| **S2（Txn 2 提交态）** | Txn 2 完整提交：`/tx_alpha.txt`=`ALPHA-V2`、`/tx_beta.txt` 已原子删除且空间归还、`/tx_gamma.txt`=`GAMMA-V2` | 9 |

实测触发 `jbd2_replays=26`、`torn_rollbacks=4`、**`corruptions=0`**，且外层实盘工作镜像经宿主机 `e2fsck -fn` 校验退出码严格为 0。

### 5.2 内存态工作空间引擎（`fs/workspace`）定位与四项精确工程边界

架设于 `ext4 + JBD2` 持久底座之上的 `kernel/src/fs/workspace/`（8 个文件，4,183 Raw / 3,777 SLOC，挂载点 `/wt`）是纯内存态（RAM-backed）工作空间覆盖层，不定义独立磁盘格式，系统重启即清空。其路径分类与变更围栏设计思想受 `stencil-hq/ovnfs` 启发，扁平清单与内容寻址版本历史思路受 `Ephemeral-AI-Lab/layerfs` 启发，全部为 100% 自主原创 `no_std` Rust 实现。为确保技术口径严谨无夸大，本节明确声明以下**四项精确工程边界**：

1. **整文件 blob 去重粒度**：采用 **整文件 blob 内容寻址（纯 32 位整型 FIPS 180-4 SHA-256），以 4 KiB 物理页承载**（两个不同大文件即使恰有单页相同也不会跨文件单页去重）。
2. **有界工程上限与历史唯一页数缓存**：`history.rs` 在 **64 提交 / 512 差异 / 2,048 页内存预算** 的有界上限内结合 `cached_history_unique_pages` 提供快速操作；结构不变的稳态写入期间 `unique_cas_pages()` 直接 $O(1)$ 读取缓存（稳态全量重扫 `2,048 -> 0`），而 `commit`/`branch`/`rewind`/`trim` 执行有界浅拷贝与缓存同步，不夸大为无条件全操作 $O(1)$。
3. **53-bit 句柄失效区分**：**`rewind` 更新分支与文件逻辑纪元（`branch_gen` / `file_gen_floor` 并清空 `file_gens`）**，而 **`discard` 递增 14 位槽位代数 `generation`** 使该槽位陈旧句柄触发 `ESTALE`。
4. **文件级三路预检与逐操作持久化边界**：`merge.rs` 在 `APPLY_LOCK` 下先完成文件级三路冲突预检，通过后**逐操作经 `ext4/JBD2` 持久化**（每操作对应各自 `Ext4TxGuard` 事务）；若中途遭遇运行时 I/O 错误或回读校验失配，以阶段一在 4 MiB 预算内采集的 RAM `BeforeImage` 执行**尽力补偿回退**（不声称跨多文件具备单一物理掉电原子事务）。

![内存态工作空间引擎（fs/workspace）与双路统一资源账本拓扑](./images/workspace-isolation-arch.svg)

### 5.3 Layer 0：五级全序单调路径分类与纯整型 SHA-256 整文件 CAS

- **五级全序单调路径策略（`policy.rs`）**：路径规范化先折叠 `.` 与连续 `/` 并硬拒绝 `..` 与 NUL 字节，随后逐级扫描全部目录分量与文件名，按严格全序 **`Hidden > Secret > Cache > Local > Source`** 单调求值。任意分量命中 `.venv`/`.DS_Store` 归为 Hidden；否则只要命中 `.ssh`/`.gnupg`/`.aws`/`.kube`/`.docker`/`.env`（放行 `.env.example`/`.sample`/`.template`/`.dist` 公开模板）/`*.pem`/`*.key`/`credentials*` 即归为 `PathClass::Local { is_secret: true }`，读取硬返 `EACCES` 并写入安全审计环，从根源封堵 `cache/.env` 嵌套绕过。
- **纯 32 位标量整型 SHA-256 与锁外释放 CAS（`cas.rs`）**：`put_write_buffer` 严格在获取 `CAS_STORE` 叶锁之前完成整文件流式哈希，短锁查重递增引用计数，并在**释放 `CAS_STORE` 叶锁之后**才将重复页帧归还 Buddy 并执行 `PG_ZERO_ON_FREE`：

```rust
pub(super) fn put_write_buffer(mut wb: WriteBuffer) -> Result<CasBlobRef, CheckoutError> {
    let hash = wb.sha256(); // 锁外执行纯 32 位整型 FIPS 180-4 SHA-256（零 FP/SSE）
    let (size, page_count) = (wb.size, wb.pages.len());
    let pages = core::mem::take(&mut wb.pages);
    wb.size = 0;

    let dup_pages = {
        let mut store = CAS_STORE.lock(); // 仅短持叶锁查表与更新引用计数
        if let Some(existing) = store.get_mut(&hash) {
            existing.refcount = existing.refcount.saturating_add(1);
            CAS_DEDUP_HITS.fetch_add(1, Ordering::AcqRel);
            CAS_DEDUP_SAVED_PAGES.fetch_add(page_count as u64, Ordering::AcqRel);
            Some(pages)
        } else {
            CAS_ACTIVE_PAGES.fetch_add(page_count, Ordering::AcqRel);
            store.insert(hash, CasBlob { pages, size, refcount: 1 });
            CAS_ACTIVE_BLOBS.store(store.len(), Ordering::Release);
            None
        }
    };
    if let Some(dups) = dup_pages {
        free_pages_outside_lock(dups); // 严格在叶锁外归还 Buddy 并执行 Zero-on-Free
    }
    Ok(CasBlobRef { hash, size, page_count })
}
```

### 5.4 Layer 1：不可变扁平 `Manifest`、单层目录重定向与历史页数缓存

传统链式 OverlayFS 将 $D$ 次提交串联成深链，路径查找最坏退化为 $O(D \cdot \log N)$。`history.rs` 采用不可变扁平 `Manifest` 与单层函数复合目录重定向将运行期视图解析坍缩为恒定两层（`dirty` + `head_manifest`）：

```rust
#[derive(Clone)]
pub(super) enum TreeEntry {
    File { blob: CasBlobRef, mode: u16, stable_ino: u64 },
    Dir  { mode: u16, stable_ino: u64, opaque: bool },
    Whiteout,
}

#[derive(Clone)]
pub(super) struct Manifest {
    pub(super) entries: BTreeMap<String, TreeEntry>, // 相对路径 -> 不可变条目（克隆仅增 CasBlobRef refcount）
    pub(super) redirects: BTreeMap<String, String>,  // 单层复合目录重命名映射 (new_dir -> base_origin)
}
```

针对高频稳态写入每次调账都要重算历史去重总页数的热点，`CommitHistory` 维护 `cached_history_unique_pages` 字段并在 `new` / `commit` / `trim_oldest` / `fork_prefix` / `rewind` / `take_all` 全部时间线变更点同步刷新，使稳态写入期间 `unique_cas_pages()` 直接返回缓存值（全量重扫 `2,048 -> 0`，Exp B 实测提速 **4.8×**）。

### 5.5 Layer 2：53-bit `Slot+Gen` 位域、`Change-Time Fence` 与单一总账

Layer 2（`fence.rs`、`overlay.rs`）为工作空间条目合成 53 位无符号文件标识：

```text
 63       53 52      46 45           32 31  30 29                          0
+-----------+----------+---------------+------+-----------------------------+
|  0 (11b)  | Slot(7b) |   Gen (14b)   |Sp(2b)|       Entry Value (30b)     |
+-----------+----------+---------------+------+-----------------------------+
  • Slot (7 bits, 1..=64, 0 保留) : 索引 CheckoutRegistry 64 槽工作区表（槽 0 为无效哨兵）
  • Gen  (14 bits, 1..16383): 槽位单调代数（create/discard 时递增防陈旧句柄复用，绕回跳过 0）
  • Sp   (2 bits, IdSpace) : 0=Base 宿主机基线, 1=Upper 脏层, 2=Frozen 历史提交层
  • Value(30 bits)         : 层内合成 Inode 编号
```

- **`SeqCst` `Change-Time Fence` 变更围栏**：Cache 类构建产物默认零拷贝透传宿主机基线；一旦宿主机在分支创建（记录 `fence_epoch`）后修改了某缓存文件，`note_host_path_change` 以 `SeqCst` 递增全局 `CHANGE_EPOCH` 并写入 1024 项有界日志 `HOST_CHANGE_LOG`（满时淘汰最旧 256 项并推进保守下界 `HOST_CHANGE_EVICTED_FLOOR`）。分支读取命中 `host_path_epoch(abs) >= wt.fence_epoch` 时立即掩蔽返回 `NotFound`，迫使沙箱在隔离层重建缓存。
- **单一总账 `WorkspaceQuotaLedger` 与归还扣费保护**：单一总账严格维持 `charged_pages == history.unique_cas_pages() + dirty.dirty_pages()`；在域销毁或关闭调用 `restore_or_transfer_from` 归还账本所有权时，严格先核验 `target.try_charge_wt(...)` 返回结果——若扩容或非父子转移时目标账本已满，绝不把未扣成功的页数写入 `self.charged_pages`，彻底根绝后续释放欠扣引发的配额逃逸。

### 5.6 Layer 3：文件级 SHA-256 三路合并矩阵与 4 MiB 前像尽力补偿

协调者调用 `wt_apply`（`merge.rs`）时，阶段一在 `APPLY_LOCK` 保护下检查目标宿主文件是否存在活跃 `mmap` 映射（存在返 `EBUSY`），并依据分支基线 **Base**、分支变更 **Ours** 与宿主现态 **Theirs** 的 `(size, mode, SHA-256)` 三元组执行严格文件级三路预检：

| Base（分支起点） | Ours（分支变更） | Theirs（宿主现态） | 裁决语义 | 执行动作 |
| :---: | :---: | :---: | :--- | :--- |
| $B$ | $O$（修改） | $T = B$ | 宿主未变动，分支单方安全修改 | 写入 $O$ 至 ext4 并流式回读校验 SHA-256 |
| $\varnothing$ | $O$（新增） | $\varnothing$ | 双方均无冲突文件，分支安全新建 | 创建父目录并写入 $O$ 至 ext4 |
| $B$ | $\varnothing$（删除） | $T = B$ | 宿主未变动，分支安全删除 | 调用 `vfs::unlink` 删除宿主文件 |
| $B$ 或 $\varnothing$ | $O$（修改或新增） | $T = O$ | **同内容幂等收敛**（Theirs == Ours） | 标记 `already_converged`，跳过重复落盘 |
| $B$ | $\varnothing$（删除） | $\varnothing$ | **双删幂等收敛**（Theirs == Ours） | 标记 `already_converged`，直接计入已应用 |
| $B$ | $O$（修改） | $T \neq B \land T \neq O$ | 宿主与分支并发修改产生分歧 | 拒绝落盘，返回 **`ECONFLICT (-117)`** 并记审计环 |
| $\varnothing$ | $O$（新增） | $T \neq \varnothing \land T \neq O$ | 同名并发新增且内容不同 | 拒绝落盘，返回 **`ECONFLICT (-117)`** |
| $B$ | $\varnothing$（删除） | $T \neq B \land T \neq \varnothing$ | 删除与并发修改冲突 | 拒绝落盘，返回 **`ECONFLICT (-117)`** |

预检通过后，阶段一在 **4 MiB 有界预算（`MAX_APPLY_SNAPSHOT_BYTES`）** 内采集待覆写宿主文件旧内容至 `BeforeImage`；阶段二逐操作经 `ext4/JBD2` 持久化，若中途遭遇运行时 I/O 错误或回读校验失配，则逆序删除新建项并写回全部 `BeforeImage` 尽力补偿。若分支属于 `First-Commit-Wins` 兄弟探索组，胜出后立即作废落败兄弟并交由低优后台线程 `wt-trash-gc`（`IdleGc` 角色）异步回收。

## 第 6 章 执行域事务化资源治理、能力控制与精简网络栈

### 6.1 执行域事务化状态机、进程级路由、跨核围剿与 72B 回执

执行域（`kernel/src/agent/domain.rs`）是 VexelOS 串联 CPU、内存、工作空间与进程树的核心对象，全局 `DOMAIN_REGISTRY` 以纯静态零堆槽位管理最多 64 个执行域（单域 64 成员槽 + 256 收割槽）。其端到端派发、事务建域、两层调度与跨核围剿闭环如下图所示：

![以执行域为核心的统一资源治理、两层公平调度与跨核收割闭环](./images/execution-domain-arch.svg)

1. **五态事务状态机与 `DomainCreateTx` 严格逆序回滚**：域生命周期严格遵循 `Creating -> Active -> Closing -> Draining -> Closed`。建域通过 RAII 守卫 `DomainCreateTx` 按序执行 ① 预留带代次 `Creating` 域槽 → ② 申请分支独占写租约（`checkout::acquire_write_lease`，同分支第二写域确定性返 **`EBUSY`**，并行探索须显式 `wt branch`）→ ③ 派生 `ToolCall` 子账本并按**共同父级净额语义**改绑存量工作空间页（避免先扣子再退父触发假 OOM）→ ④ 预分配 `SCHED` 执行域 CPU 记账槽。任一步失败（含 64 域槽满）触发 `DomainCreateTx::drop` 在 `DOMAIN_REGISTRY` 锁外按 **4 → 3 → 2 → 1** 严格逆序撤销。
2. **进程级工作区挂载视图（`agent/branch.rs`）**：进程入域后绑定不可脱离的 `BranchContext`，跨 `fork`/`execve`/`fexecve` 强制继承。`route_posix_path` 将分支域内 POSIX 路径在 Ring 0 透明重定向至绑定工作区，仅放行只读系统 `/bin/*.elf`，越界访问主树或兄弟分支一律判 `EscapeDenied` 并递增 `sec_denies`：

```rust
pub fn route_posix_path(ctx: &BranchContext, raw_path: &str, allow_ro_sys_bin: bool) -> BranchRoute {
    // 1. 相对路径：逐分量折叠 '.' 与 '..'，一旦栈空仍遇 '..' 立即判 EscapeDenied
    // 2. 绝对路径：规范化后仅允许落入 ctx.base_root/... 或 /wt/<ctx.wt_name>/...
    // 3. 当 allow_ro_sys_bin 为真且路径严格匹配 /bin/<name>.elf：返回 ReadOnlySysBin
    // 4. 其余一切宿主机路径（/mnt/ext4 主树、/wt/<other>、/etc 等）：一律 EscapeDenied
}
```

3. **跨 4 核进程组孤儿强制围剿（`close_and_reap_domain`）**：针对工具进程双层 `fork` 后脱管孙进程滞留远端核心的逃逸难题，关域执行严格四步封闭围剿：

```text
Step 1 [封闭入口]: 短持 DOMAIN_REGISTRY 将域状态由 Active 置为 Closing。
                   此后任何并发 sys_fork 的 register_forked_member 钩子检测到 Closing 后，
                   直接将新子进程写入 reaping_pids[256] 并递增 orphans_reaped、标记 killed(-9)。
Step 2 [锁外围剿]: 释放 DOMAIN_REGISTRY，循环快照全部 members 与 reaping_pids，
                   调用 sched::kill_user_task(pid, -9) 置终止标记并广播 IPI_RESCHED 唤醒 4 核。
Step 3 [离核屏障]: 对所有目标 PID 调用 sched::join(pid) 阻塞等待其完成两阶段切换并彻底离核，
                   由 UserProcess 末尾析构守卫清除 reaping_pids 条目。
Step 4 [排空冻结]: 进入 Draining，排空延迟引用与退费队列、冻结 DomainCpuStats 与 72B ExecutionReceipt、
                   按净额将保留工作空间归还 Session 父账本并释放写租约，最终跃迁 Closed。
```

4. **72 字节内核态不可伪造执行回执 `ExecutionReceipt`（`agent/receipt.rs`）**：所有计数均由内核独占维护，子域进程无法伪造或清零（与 56B `DomainCpuStats` 互补，保持二进制 ABI 100% 向后兼容）：

```rust
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExecutionReceipt {
    pub domain_id: u64,      // +0x00 (8B): 执行域唯一标识
    pub branch_id: u64,      // +0x08 (8B): 绑定的工作空间 ID（0 表示无分支）
    pub exit_code: i64,      // +0x10 (8B): 域根进程退出码（强杀默认 -9，OOM 为 -12）
    pub flags: u32,          // +0x18 (4B): OOM|ABORT|CONFLICT_LOST|COMMIT|REAPED|EXITED
    pub files_created: u32,  // +0x1c (4B): 源码层新增文件数（提交或销毁前自动冻结快照）
    pub files_modified: u32, // +0x20 (4B): 源码层修改文件数
    pub files_deleted: u32,  // +0x24 (4B): 源码层删除文件数
    pub peak_pages: u64,     // +0x28 (8B): ToolCall 账本记录的 VM + Workspace 峰值页数
    pub cpu_cycles: u64,     // +0x30 (8B): 域生命周期墙钟 elapsed_cycles（真实 on-CPU 见 DomainCpuStats）
    pub sec_denies: u32,     // +0x38 (4B): 越权、凭据与能力拦截总次数
    pub orphans_reaped: u32, // +0x3c (4B): 关域强杀回收的残留子孙与孤儿总数
    pub branch_gen: u64,     // +0x40 (8B): 关联分支最终单调版本纪元
}
const _: () = assert!(core::mem::size_of::<ExecutionReceipt>() == 72);
```

### 6.2 单调纪元 OCC、受 Capsicum 启发能力模式与安全审计环

- **单调纪元乐观并发控制（OCC）**：通过 `DOMAIN_OP_GET_GEN`、`DOMAIN_OP_WRITE_IF_GEN` 与 `DOMAIN_OP_APPLY_IF_GEN` 及零堆 256 槽 `HostGenTable`（满槽淘汰同步抬升保守下界 `evicted_floor`），在纪元漂移时确定性拒绝盲写并返回 `ECONFLICT (-117)`；支持 `First-Commit-Wins` 兄弟分支裁决，落败兄弟置位 `RECEIPT_FLAG_CONFLICT_LOST` 并异步回收。
- **受 Capsicum 启发的能力子集（`user/cap.rs`）**：涵盖不可逆能力模式 `SYS_CAP_ENTER (203)`（永久封禁全局路径返回 `ECAPMODE (-94)`，入域或入能力模式自动剥离前台 TTY）、句柄权限单调收窄派生 `SYS_CAP_DERIVE (200)`、跨进程能力 FD 传递 IPC（`SYS_IPC_SEND/RECV`）与 `epoll` 多路复用，以及沿 `CAP_TREE` 级联作废全部后代令牌的 `SYS_CAP_REVOKE (201)`（摘除条目释锁后析构以遵守 14 级锁序）。与完整 FreeBSD Capsicum 不同，子进程树生命周期由 `AgentDomain` 管辖，未实现 `openat(dirfd)` 与 `pdfork`。
- **64 槽零堆安全审计环**：全部 `SECRET_DENY`、`CAPMODE_DENY`、`ROLE_DENY`、`QUOTA_DENY`、`WT_CONFLICT` 与 `NET_DENY` 事件实时写入静态 64 槽环形缓冲，释锁后再递增所属域 `sec_denies`，供 `audit` 命令与 `F4` HUD 实时检索。

### 6.3 精简零依赖裸机 TCP/IP 协议栈与 `CAP_NET` 单端点白名单

`kernel/src/net/` 在零第三方库条件下自主实现精简 L2–L4 协议栈（Ethernet、ARP、IPv4、ICMP、UDP/DHCP、DNS 客户端与 16 槽主动连接 TCP 状态机，不含拥塞控制与 IP 分片重组），落实四项安全与多核并发机制：
- **密码学安全初始序列号**：每次建连前在获取 `TCP_TABLE` 锁之前从内核纯整数 ChaCha20 CSPRNG（`arch/random.rs`，对外同步提供 `SYS_GETRANDOM = 223`）采样 32 位 TCP ISN（RFC 6528）。
- **4 核 PIP 串行化轮询**：多核并发收发受支持传递性 PIP 的 `NET_POLL_LOCK` 保护，防止低优后台连接任务持锁拖累高优协调者网络响应。
- **能力模式单端点白名单与 DNS 封锁**：进入能力模式后永久封禁 `SYS_NET_RESOLVE` 阻断 DNS 隧道外泄，仅放行授权单一 `IP:Port` 端点，未授权外连即刻拒绝并写入审计环。
- **即时吊销熔断**：调用 `SYS_CAP_REVOKE` 吊销网络能力令牌后，内核标记对应 TCP 控制块失效并唤醒等待队列，实测可在 **20 个时钟滴答（200 ms）以内**强制熔断阻塞中的 TCP 连接。

## 第 7 章 Ring 3 执行环境、9 个同源静态 ELF 与白盒教学 HUD

### 7.1 38 项正交受控系统调用 ABI

双架构通过 `SYSCALL/SYSRET`（`x86_64`）与 `ecall/sret`（`RISC-V 64`）共享精确 **38 项正交系统调用**，全部用户指针经 `uaccess` 严格校验范围与权限，读写采用流式 4 KiB 栈中转兼顾吞吐与 16 KiB 内核栈安全：

| 功能分组 | 系统调用号与名称 | 数量 | 核心职责 |
| :--- | :--- | :---: | :--- |
| 基础文件与 I/O | `SYS_READ (0)`、`WRITE (1)`、`OPEN (2)`、`CLOSE (3)`、`STAT (4)`、`PIPE (22)`、`DUP2 (33)`、`UNLINK (87)` | 8 | 流式读写、创建截断、管道与文件描述符重定向 |
| 内存与文件映射 | `SYS_MMAP_ANON (9)`、`MUNMAP (11)`、`MSYNC (26)`、`MMAP_FILE (206)` | 4 | 匿名映射、VMM↔PageCache 共享/私有文件映射与同步 |
| 进程、调度与随机 | `YIELD (24)`、`SLEEP (35)`、`GETPID (39)`、`FORK (57)`、`EXECVE (59)`、`EXIT (60)`、`WAITPID (61)`、`FEXECVE (205)`、`GETRANDOM (223)` | 9 | 进程生命周期、能力 FD 执行与纯整数 ChaCha20 随机源 |
| 能力与沙箱控制 | `CAP_DERIVE (200)`、`CAP_REVOKE (201)`、`CAP_RIGHTS (202)`、`CAP_ENTER (203)`、`SANDBOX_CTL (204)` | 5 | 能力派生吊销、不可逆 `ECAPMODE`、配额、2M 模板与性能/内存账本查询（12 子操作） |
| 工作空间与执行域 | `SYS_WT_CREATE (210)`、`SYS_WT_CTL (211)`、`SYS_AGENT_DOMAIN (212)` | 3 | 14 项工作空间原语与 13 项执行域原语（含 `STATS_V1`、`SET_CPU_WEIGHT`、`SCHED_CTL`） |
| 裸机网络与隔离 | `NET_CONNECT (220)`、`NET_RESOLVE (221)`、`NET_INFO (222)` | 3 | 主动 TCP 连接、DNS 解析与接口遥测，受 `CAP_NET` 约束 |
| 能力 IPC 与事件 | `IPC_PAIR (230)`、`IPC_SEND (231)`、`IPC_RECV (232)`、`EPOLL_CREATE (233)`、`EPOLL_CTL (234)`、`EPOLL_WAIT (235)` | 6 | 跨进程能力 FD 传递消息对与 `epoll` 多路复用 |

### 7.2 9 个双架构同源静态 `W^X` ELF 与零堆交互式 `/bin/sh.elf`

`user/src/` 同时交叉编译产出 `x86_64` 与 `riscv64imac` 两套各 **9 个静态 `ET_EXEC` ELF64** 并打包至 `/boot/initrd.tar`，链接脚本按 4 KiB 边界隔离代码段、只读数据段与可读写数据段，经 `make verify-iso` 与 `make verify-iso-rv64` 全部 9/9 满足页级 `W^X` 与零 FP/SIMD 洁净度：

| 二进制路径 | 定位与覆盖子系统 |
| :--- | :--- |
| `/bin/sh.elf` | 零堆交互式 Shell：前台 TTY 控制、多级管道、重定向、13 个内建命令、普通文件 **4 KiB 读缓冲优化**、`wt` 时间线与输出真实 `on_cpu_cyc` 的 `domrun` |
| `/bin/bench_concurrent.elf` | 并发执行域协调器：真实多进程管道屏障与 `read_sync_time()` 重叠校验，执行 Exp A/B/D 30 对 ABBA 实测 |
| `/bin/contract_demo.elf` | 执行域与隔离原语端到端验证：透明路由、竞争裁决、层次配额、4 核孤儿收割、72B 回执与 OCC 冲突 |
| `/bin/agent_demo.elf` | 工作空间、能力模式、`.env` 凭据拦截、角色禁提权、2M→4K 裂变与统一配额综合演练 |
| `/bin/swarm_demo.elf` | 多进程 `execve`/`fexecve`、能力 FD 传递 IPC 与 `epoll` 多路复用协同验证 |
| `/bin/mmap_demo.elf` | VMM↔PageCache 共享/私有文件映射、可睡眠缺页读盘、`msync` 落盘与同 Inode `W^X` 反别名 |
| `/bin/net_demo.elf` | Intel `e1000`、`CAP_NET` 单端点白名单、DNS 拦截、HTTP/1.1 通信与 `CAP_REVOKE` 连接熔断 |
| `/bin/bench_syscall.elf` | Ring 3 序列化周期微基准：1000 次 `SYS_GETPID`、`fork` 与 4 页 CoW 缺页 |
| `/bin/hello.elf` | 最小静态页级 `W^X` 双架构启动与退出基线程序 |

交互式 `/bin/sh.elf` 是零堆分配的纯静态 Ring 3 解释器：全部行缓冲、参数指针表、重定向状态、4 KiB 普通文件读缓冲（`SH_IO_BUF`）与 8 KiB 长行缓冲（`SH_GREP_LINE_BUF`）均驻留于定长栈帧与 `.bss` 静态区（不占 16 KiB 用户栈，且由 `AtomicBool` RAII 借用守卫杜绝潜在重入可变别名 UB）。通过 `sys_stat` 检查 `file_type == 1`，`cat`/`grep`/`wc`/`cp` 仅对普通文件自动启用 4 KiB 读块，而管道与 TTY 维持 `256 B / 512 B` 低延迟流式交互；核心命令 `domrun <branch> <mem_kb> <cmd> [args...]` 一行串联“建分支 → 建域绑定紧配额与独占写租约 → 派生子进程执行 → 关域跨 4 核围剿收割 → 打印 72B 回执与 56B 真实 `on_cpu_cyc` → 销毁归零”完整闭环。

### 7.3 开中断四面板白盒教学 HUD

`kernel/src/hud/` 提供按 `F1`–`F4` 切入的实时双架构 GOP 图形遥测界面（刷新率约 5 Hz，按 `Esc`/`F5`/`q` 瞬时退出并全量归还临时双缓冲与演示页）。HUD 恪守**锁外分步采样、开中断绘制**原则：每帧刷新前按第 1 章锁序依次从各子系统拷贝纯值快照（各子系统独立采集，非同一原子瞬间），释放全部子系统锁后再获取 `CONSOLE` 锁在开中断（提交前后实测 `IF=1`）任务态完成离屏渲染与脏矩形提交，并自适应 1280×800 标准屏与 640×480 窄屏紧凑布局（如 F4 安全审计表按可用高度动态裁切 19–20 条或 5–6 条紧凑摘要行）：

- **`F1:Memory`**：展示 Buddy Order 0–10 阶柱状分布、SLUB 8 档对象占用、**逻辑配额（VM + Workspace）vs 物理唯一帧分账**（`Logical` vs `Phys: Priv/SharedMap/Unique`）以及 **`ELF-ROCache` 不可变只读页共享帧数、节约帧数与元数据字节数**、`PG_ZERO_ON_FREE` 与 `2M->4K` 裂变累计指标；
- **`F2:VMM/PT`**：支持按空格键切换 2 MiB 大页演示，实时展示 `x86_64` 四级（`PML4->PDPT->PD->PT`）或 `RISC-V 64` Sv39 三级（`L2->L1->L0`）页表遍历与内核 VMA 映射；
- **`F3:Sched/PIP`**：展示 4 核 SMP 负载条、核间 IPI 计数、**执行域 CPU 份额实时面板（`Domain CPU Share`，含调度模式、记账开关、各域权重与实时占比）**、统一单调时钟甘特图，支持 `1/2/3` 热切 RR/MLFQ/EEVDF 与 `P` 键触发 20-tick 火星探路者 PIP 试验；
- **`F4:FS/Audit`**：展示四大 VFS 挂载点、Page Cache 命中率（`C` 键热切 LRU/Clock）、`/wt` 工作空间分支/提交/CAS 去重计数与 64 条安全审计环。

以下 4 张 1280×800 实机画面由 `make screenshot` 在 4 核 SMP + UEFI/OVMF + KVM + PCI AHCI SATA DMA + Intel e1000 环境下实时采集：

![F1 Memory HUD：Buddy 阶分布、SLUB、逻辑/物理分账与 ELF 只读页共享缓存](./images/hud-f1-memory.png)

![F2 VMM/PT HUD：4K 与 2M 混合页表遍历及内核 VMA 全览](./images/hud-f2-vmm.png)

![F3 Sched/PIP HUD：4 核负载、执行域 CPU 份额表、TSC 甘特图与 11.0 倍 PIP](./images/hud-f3-sched-pip.png)

![F4 FS/Audit HUD：Page Cache、四大挂载点、工作空间 CAS 去重与安全审计环](./images/hud-f4-fs-audit.png)

## 第 8 章 实证性能评测：Exp A/B/C/D 与 G1–G5 精确边界剖析

### 8.1 评测方法学、跨架构口径纪律与负载规模定义

本章全部绝对性能周期均采自 **`x86_64` QEMU 8.2.2 + UEFI/OVMF + KVM（`-cpu host`，AuthenticAMD ~2.494 GHz，TSC `2,494,941,900 Hz`）**：其中 **Exp A/B/C/D** 采用 `-m 512M` 1 核与 4 核拓扑下的 **30 对交错 ABBA 单因素实验**（`bench-exp-c` 与 `/bin/bench_concurrent.elf`）；核心微基准与 **G1–G5 / 65 场景掉电** 采自 `-m 256M -smp 4` PCI AHCI SATA DMA 配置（`make bench`）。所有计时均采用全序列化 `lfence; rdtsc; lfence` 纯整数计算，测试后实盘 `ext4` 镜像经宿主机 `e2fsck -fn` 校验退出码严格为 0。`RISC-V 64` 4 核运行于 TCG 软件模拟，单独汇报功能对等结果，**绝不与 `x86_64` KVM 绝对周期混比**。原始串口日志完整归档于 [docs/BENCHMARKS.md](./BENCHMARKS.md)。

| 评测套件 | 输入规模与并发拓扑参数 | 核心观测指标 |
| :--- | :--- | :--- |
| **Exp A** 读缓冲优化 | 1 核 & 4 核 512 MiB KVM，30 对 ABBA，`/bin/sh.elf` 读取 `1 MiB` 普通文件及 `512 B` 小文件与管道反向核验 | `SYS_READ` 次数、中位/P95 周期、逐字节一致 |
| **Exp B** 历史页数缓存 | 1 核 & 4 核 512 MiB KVM，30 对 ABBA，32 层提交历史 × 64 稳态连续写入 | 全量 `BTreeSet` 重扫次数、中位/P95 周期、黄金差 |
| **Exp C1–C3** 执行域调度 | 1 核 & 4 核 512 MiB KVM，30 对 ABBA（C1/C2）与 120 样本跨域 2 锁链（C3），覆盖 `A1/B8`、`1:3`、`A2/B8` | 记账开销、域份额偏差、总吞吐变化、锁链 P95 |
| **Exp D** ELF 只读页共享 | 1 核 & 4 核 512 MiB KVM，30 对 ABBA 冷/暖对照，并发 $N \in \{1,2,4\}$ 启动 `/bin/bench_concurrent.elf`（$H=4$） | 净省物理帧、工作集增量、延迟分布与配额拒绝点 |
| 内存与调度微基准 | 16 轮配对 × 512 页指针追逐；Buddy O0/O9；SLUB；200 次切换；5 轮 `SemWake2Dispatch`；20-tick 火星探路者 | 中位周期、加速比、PIP 节拍与零泄漏 |
| 存储与 65 场景掉电 | Page Cache 16 页/64 块/160 轨迹；`ext4` 128 KiB 写刷盘与热读；两笔事务 41 整块 + 24 撕裂切面 | 命中率、AHCI 吞吐、S0/S1/S2 收敛与 `corruptions` |
| 消融组 G1–G5 | G1: N=9 × 32 层；G2: 288 次直查 vs 队列；G3: 4 Worker 2M 模板；G4: 4 核 N=15 锁链；G5: N=9 孤儿 + N=15 分层安全 | 单因素加速比、物理页节省、尾延迟与各层开销 |

### 8.2 Exp A 与 Exp B：普通文件读缓冲与工作空间历史页数缓存（30 对 ABBA）

| 实验项与拓扑（KVM 512 MiB） | 对照指标 | 基线（OFF / 256 B） | 优化后（ON / 4 KiB） | 实测收益与反向核验 |
| :--- | :--- | ---: | ---: | :--- |
| **Exp A** `1 MiB` 1 核 | 中位 / P95 (cyc) | `100.97M / 126.14M` | **`77.07M / 79.92M`** | 中位 **`-23.66%`**、P95 **`-36.64%`**；数据 `SYS_READ` **`4,096 -> 256`（16.0×）** |
| **Exp A** `1 MiB` 4 核 | 中位 / P95 (cyc) | `100.03M / 124.64M` | **`76.93M / 84.21M`** | 中位 **`-23.09%`**、P95 **`-32.44%`**；跨 4 KiB 长行与管道逐字节一致 |
| **Exp B** 历史缓存 1 核 | 32×64 写中位 / P95 | `44.92M / 45.12M` | **`9.34M / 9.49M`** | 稳态全量重扫 **`2,048 -> 0`**，中位 **`-79.22%`（4.81×）**，黄金差 `0` |
| **Exp B** 历史缓存 4 核 | 32×64 写中位 / P95 | `45.08M / 45.45M` | **`9.43M / 9.59M`** | 稳态全量重扫 **`2,048 -> 0`**，中位 **`-79.08%`（4.78×）**，黄金差 `0` |

*小文件反向检查披露*：Exp A 的 `512 B` 小文件在 1 核与 4 核上中位耗时分别下降 `-11.41%` 与 `-23.23%`；1 核 `512 B` 出现单次采样撞上 100 Hz PIT 抢占致 P95 升至 `697k`（约 0.25 ms），管道与 TTY 经 `file_type == 1` 门控保持原小块交互行为。

### 8.3 Exp C1–C3：执行域真实记账、两层公平调度与跨域 PIP（KVM 512 MiB）

| 子实验与拓扑 | 对比模式 / 场景 | 基线实测 | 启用后实测 | 核心结论 |
| :--- | :--- | :--- | :--- | :--- |
| **Exp C1** 记账开销（1 核 / 4 核，30 对） | Flat EEVDF：`OFF` vs `ON` | `891k` / `1,241k` cyc | `897k` / `1,252k` cyc | 中位开销 **`+0.6%`** / **`+0.8%`**（远优于 ≤3% 目标） |
| **Exp C2** `1C A1/B8` `100:100`（1 核） | 平铺 vs 分层（理论 50.0%） | A 占 `11.0%` | A 占 **`49.9%`**（偏差 0.1 pp） | 吞吐变化 **`0.0%`**，彻底消除 `fork` 抢占 |
| **Exp C2** `1C A1/B8` `100:300`（1 核） | 平铺 vs 分层（理论 25.0%） | A 占 `11.0%` | A 占 **`25.0%`**（偏差 0.0 pp） | 吞吐变化 **`0.0%`**，权重精确收敛 |
| **Exp C2** `4C A1/B8` `100:100`（4 核） | 平铺 vs 分层（理论 25.0%） | A 占 `10.4%` | A 占 **`24.9%`**（范围 `24.9..24.9%`） | 工作守恒借用 1:3 核，吞吐变化 **`0.0%`** |
| **Exp C2** `4C A2/B8` `100:100`（4 核） | 平铺 vs 分层（理论 50.0%） | A 占 `19.0%` | A 占 **`48.7%`**（偏差 1.3 pp） | 2:2 核均衡收敛，吞吐变化 **`0.0%`** |
| **Exp C3** 跨域 2 锁链 PIP（1 核 / 4 核，120 样本） | Flat+PIP vs Hier+PIP | P95 `6,500` / `6,825` | P95 **`4,350`** / **`4,825`** | P95 降延 **`-33.0%`** / **`-29.3%`**，`240/240` 继承，零泄漏 |

### 8.4 Exp D：不可变 InitRD ELF 只读页共享与超订负结果诚实披露

在 `/bin/bench_concurrent.elf`（$H = 4$ 个对齐可共享只读 `.text` 页，缓存元数据 `192 B`，向上保守计 1 页）上开展 30 对 ABBA 冷暖实测：

| 拓扑 | 并发数 $N$ | 冷/暖 | 净省物理帧（实际 / 扣 1 页元数据） | 工作集增量 (`off -> on`) | 中位延迟变化 | P95 延迟变化 | 配额拒绝点 |
| :--- | :---: | :---: | :---: | :---: | ---: | ---: | :---: |
| 1 核 | 2 | Cold | **`-4p` / `-3p`** | `66 -> 62` (`-6.06%`) | `-0.08%` | `+2.14%` | `18 == 18` |
| 1 核 | 4 | Cold / Warm | **`-12p` / `-11p`** | `126 -> 114` / `110` | `-0.47%` / `-0.87%` | `-8.18%` / `+3.70%` | `18 == 18` |
| 4 核 | 2 | Cold / Warm | **`-4p` / `-3p`** | `64 -> 60` / `56` | `-0.20%` / `+1.02%` | `-11.04%` / `-0.47%` | `18 == 18` |
| 4 核 | 4 | Cold | **`-12p` / `-11p`** | `124 -> 112` (`-9.68%`) | `-1.15%` | `+0.93%` | `18 == 18` |
| 4 核 | 4 | Warm | **`-12p` / `-11p`** | `124 -> 108` (`-12.90%`) | **`+82.04%`** *(注)* | **`+7.82%`** *(注)* | `18 == 18` |

*负结果诚实剖析*：4 核 $N=4$ 存在 5 个并发用户任务（1 协调者 + 4 工作进程）超订 4 颗 vCPU，`off` 与 `on` 均从非超订的 `~0.8M` 周期跃升至 100 Hz PIT 离散节拍桶（`~12.5M / 25M / 49M` 周期）；Warm 组中较多 `on` 样本落入 2-tick 桶（`23.0M` 中位）而 `off` 落入 1-tick 桶（`12.6M`），表现为 `+82.04%` 量化抖动。全部非超订场景（1 核全 6 组与 4 核 $N=1,2$ 全 4 组）延迟变化均在 `-0.95%..+3.00%` 中位与 `≤ +3.70%` P95 内，且完全逐出后零泄漏。

### 8.5 核心子系统微基准与调度异常机理剖析

| 子系统 | 测试项 | 4 核 AHCI DMA 实测结果 | 关键核验状态 |
| :--- | :--- | :--- | :--- |
| 内存管理 | 4 KiB 对比 2 MiB 指针追逐；Buddy O0/O9；SLUB 64B/512B | 17,937 cyc（35 cyc/op）对比 **15,425 cyc**（30 cyc/op，**1.16×**）；Buddy 63 / 67 cyc；SLUB 124 / 124 cyc | `buddy_leaked=0` |
| 调度与 PIP | 切换延迟与 `SemWake2Dispatch`；20-tick 火星探路者 PIP | RR 446 cyc / 64.87M（13t）；MLFQ 355 cyc / **2,620（0t）**；EEVDF 403 cyc / **4.99M（1t）**；PIP **22t → 2t（11.0×）** | `inherits=1, restores=1` |
| 存储与掉电 | Page Cache 命中率；AHCI 128 KiB 写与热读；65 场景掉电 | LRU **60.0%** 对比 Clock 45.0%；写刷盘 364 KiB/s（351,742 us）；热读校验 1,662,862 KiB/s（77 us）；平均恢复 3.34M cyc | `corruptions=0`, `e2fsck=0` |
| Ring 3 隔离 | 1000 次 `SYS_GETPID`、fork 与 4 页 CoW 缺页 | `SYS_GETPID` **118 cyc/call**；fork 146,275 cyc；CoW 缺页 **51,118 cyc/page** | `isolated=ok`, 零泄漏 |

**机理剖析——为何 EEVDF 的 `SemWake2Dispatch` 均值高于 MLFQ**：在 5 轮同步信号量唤醒测试中，MLFQ 取得 2,620 cyc（累计 0 tick），而 EEVDF 均值为 4,989,505 cyc（累计 1 tick）。结合 2.495 GHz 100 Hz 参数可知单 tick 恰好为 24,949,419 cyc，$24{,}949{,}419 / 5 = 4{,}989{,}884$ cyc 与实测 5 样本均值严丝合缝。这表明 5 轮中有 **4 轮在 `Semaphore::up()` 内完成了微秒级即时抢占（0 tick）**，仅有 **1 轮**因运行中的 `sem-hog` 仍满足调度资格且虚拟截止期尚未落后于 `sem-inter`，按 EEVDF 严格公平判据推迟至下个 10 ms 滴答才切换；相比之下 MLFQ 只要唤醒任务在更高队列即无条件抢占，牺牲长期比例公平换取零等待，而 RR 不触发唤醒抢占累计等待 13 ticks。

### 8.6 五组单因素消融（G1–G5）实测与机理剖析

#### 消融组 1：工作空间存储 4 级递进（N=9，32 层提交深度）

| 存储层级 | 创建中位数（cyc） | 32 层提交（med / p95 cyc） | 回滚中位数（cyc） | 物理 4K 页 | CAS 省页 | ext4 盘回写 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1. `ext4_full_copy` | 625,082,712 | 593,158,566（单快照） | 82,096,673 | — | 0 | 741 |
| 2. `naive_file_cow` | 144,850 | 199,775 / 273,275 | 10,350 | 546 | 0 | 0 |
| 3. `mem_snapshot_copy` | 1,562,125 | 1,859,125 / 1,918,925 | 82,575 | 542 | 0 | 0 |
| 4. `workspace_cas_manifest` | **1,560,875** | **4,314,550 / 4,376,225** | **30,275** | **26** | **36** | **0** |

*时空权衡剖析*：相比 `ext4` 全拷贝，内存态工作空间建分支快 **400×**（显式 `wt_apply` 持久化另耗 33.4 ms）且探索期零盘写。第 4 级 32 层提交耗时（4.31M cyc ≈ 1.73 ms）高于无去重拷贝的第 2/3 级，系严格恪守零 SIMD 纪律执行纯 32 位整型 SHA-256 所致；付出这 1.73 ms 算力换来重复标签负载下全局 CAS 活跃页数从 542–546 页降至 **26 页（21× 内存压缩）**，且回滚较第 3 级快 **2.7×**。

#### 消融组 2：Ring 0 `BranchContext` 直查对比内核服务线程队列（288 次操作）

| 路径路由方式 | 中位数（cyc/op） | P95（cyc/op） | 加速比 |
| :--- | ---: | ---: | :--- |
| 内核服务线程队列（双信号量往返对照） | 17,659 | 19,403 | 1.00×（基线） |
| **Ring 0 `PCB BranchContext` 直接 VFS 路由** | **5,814** | **7,253** | **3.03×** |

#### 消融组 3：4 Worker 共享 2 MiB 模板裂变与双路统一配额（N=9）

| 内存配置（4 Workers，顺序构造对照） | 初始化与单页写（med / p95 cyc） | 物理 4K 页 | 配额与零连坐核验 |
| :--- | ---: | ---: | :--- |
| 独立 4 KiB 私有拷贝 | 662,375 / 713,025 | 2,048 | 4 份全量副本 |
| **共享 2 MiB 模板（2M→4K 写时裂变）** | **452,550 / 455,775** | **516** | `unified_quota_ok=true`, `parent_alive=true`, `leaked_pages=0` |

#### 消融组 4：4 核 SMP CPU 0 锁链唤醒尾延迟 2×2 消融（N=15）

| 调度与同步配置（CPU 0 两级锁链 + CPU 1–3 背景干扰） | 中位数（cyc） | P95（cyc） | PIP 继承次数 |
| :--- | ---: | ---: | ---: |
| 1. RR（等权，PIP 关闭） | 299,411,975 | 598,831,925 | 0 |
| 2. EEVDF（等权，PIP 关闭） | 74,876,275 | 149,705,800 | 0 |
| 3. EEVDF + AgentRole QoS（PIP 关闭） | 74,892,200 | 124,777,125 | 0 |
| **4. EEVDF + AgentRole QoS + 传递性 RtMutex PIP** | **36,700** | **25,014,900** | **23** |

*1-tick P95 尾边界剖析*：启用传递性 PIP 后中位数暴降至 **36,700 cyc（约 14.7 µs，较配置 3 降延 2,040×）**；P95 为 25.01M cyc 恰好对应 100 Hz 时钟的 **1 个 tick（24.95M cyc）**，当 15 次采样中最差 1–2 次唤醒恰撞上非抢占临界区或相邻核节拍边界时跨过 1 tick（仍较 RR 24 ticks P95 压低 **23.9×**）。

#### 消融组 5：4 核双层 `fork` 孤儿收割与分层安全开销（N=9 / N=15）

| 评测项与安全叠加层 | 中位数（cyc） | P95（cyc） | 实测核验结论 |
| :--- | ---: | ---: | :--- |
| **4 核双层 `fork` 孤儿原子收割（N=9）** | **242,400** | **20,606,409** | 无域残留 1 个 → 执行域残留 **0** 个，回执 72 B，总计收割 9 个 |
| Layer 0：`bare_lookup`（直查基线） | 14,249 | 14,408 | VFS 基础 `stat` |
| Layer 1：`+capsicum_cap_mode` | 13,889 | 14,422 | 落入 `<2.5%` 测量噪声带，能力位核验近似零开销 |
| Layer 2：`+path_class_fence` | 40,885 | 41,586 | 增加 26.6k cyc（~10.7 µs）：分支路径规范化、分类与围栏校验 |
| Layer 3：`+occ_epoch_check` | 43,143 | 44,588 | 仅增 2.3k cyc（~0.9 µs）：256 槽零堆单调纪元查询 |

### 8.7 端到端辅助基准、全栈零泄漏与 `RISC-V 64` 功能对等摘要

端到端微基准中：`wt_create` 耗时 139 µs（对比全拷贝 289,542 µs），显式 JBD2 落盘 `wt_apply` 耗时 33,365 µs（34 次盘写），异步 `wt_gc_drain` 耗时 4,900 cyc，`PG_ZERO_ON_FREE` 单页清零开销 325 cyc。全部测试结束后严格通过 **`buddy_leaked=0`、`slub_leaked=0`、`slub_large_leaked=0`、`cas_leaked=0`、`domains_leaked=0`** 五项零泄漏门禁。

**`RISC-V 64` 4 核 TCG 功能对等验证**：`make test-smoke-rv64` 在 QEMU `virt` 512 MiB 下全部通过 1 核 RAMDisk 与 4 核 SMP + PCIe ECAM `ich9-ahci`（测后 `e2fsck -fn == 0`）+ PCIe `e1000`（DHCP+HTTP）+ `ramfb` 双缓冲 HUD 全栈测试，9/9 `EM_RISCV` ELF、执行域 CPU 调度与 `Mem & Perf Audit` 均零泄漏通过。

## 第 9 章 零核心侵入五实验双架构教学与正反双向判分体系

### 9.1 零侵入外置补丁与 500 分细粒度设计

借鉴 Pintos 的真实机制实现题与 Nachos 的可重复轨迹验证理念，VexelOS 保持主干代码 100% 完整可运行，将 **5 套每题 100 分（总分 500 分）** 的原理实验以可逆 `exercise.patch` 存放于 `labs/` 目录。每份补丁均为“零编译警告的最小语义缺失桩”，每题拆分 5–6 个独立检查点并原生支持 `x86_64` 与 `RISC-V 64` 双架构判分：

| 实验编号与目录 | 分值 | 目标源码与靶点函数 | 细粒度核心检查点与原理覆盖 |
| :--- | :---: | :--- | :--- |
| **Lab 1** · `lab1_dual_arch_hugepage_cow` | 100 | `mm/address_space.rs`：`split_cow_2m_with_quota` | 2M→4K 裂变基元、写保护裂变、兄弟隔离省页、先扣后裂与失败退款、零泄漏；对比 x86 四级与 RV64 Sv39 三级页表 |
| **Lab 2** · `lab2_domain_cpu_sched` | 100 | `sched/eevdf.rs`：`settle_domain_runtime_ex`、`pick_next_domain`；`sync/rt_mutex.rs`：`pip_enabled`/`set_pip_enabled` | 真实 on-CPU 记账、单核 `A1/B8` 等权与 `1:3` 权重、`fork` 份额不变、防囤积/同刻/倒退容错、跨域 PIP 与零泄漏 |
| **Lab 3** · `lab3_ext4_jbd2_recovery` | 100 | `fs/ext4/jbd2.rs`：`Ext4Inner::replay_journal`（Pass 2） | 日志识别、TxGuard 安全、65 场景掉电零损坏（撤销支配 `seq_le` + 魔数反转义）、外层 `e2fsck -fn == 0` |
| **Lab 4** · `lab4_workspace_cache` | 100 | `fs/workspace/{cas,policy,history}.rs`：`put_write_buffer`、`is_secret_segment`、`unique_cas_pages` | 整文件 SHA-256 锁外释页去重、Secret 零信任围栏、历史唯一页数缓存黄金零误差、稳态全扫 `== 0` 定量门禁与零泄漏 |
| **Lab 5** · `lab5_domain_mem_quota` | 100 | `mm/address_space.rs`：`try_charge_common_inner`；`agent/domain.rs`：`DomainCreateTx::drop` | 子/父配额约束、统一计费与独占写租约、父拒原子回滚（`Session=8/A=6/B=6`）、槽满 4→3→2→1 逆序撤销与 ELF 共享观测 |

### 9.2 源码新鲜度防假绿、防叠加护栏与 `make check-solutions` 双向门禁

零外部依赖的 Python 3 双架构判分器 `scripts/grade-labs.py` 贯通 `--list / --prepare / --lab / --arch / --restore` 闭环，内置四项防误判工程护栏：
1. **源码新鲜度自动检测（`iso_needs_rebuild`）**：比对 `kernel/`、`user/`、`boot/` 及构建脚本修改时间与冒烟 ISO 时间戳，防止修改源码忘记重编造成“旧镜像假绿”；
2. **跨 Lab 残留挖空桩检测**：`--prepare` 前扫描 `kernel/src` 是否已残留其他实验的 `TODO(Lab ...)` 标记并拒绝叠加，避免多套补丁交叉污染；
3. **`PASS / FAIL / BLOCKED` 三态归因**：结合各实验 `panic_markers` 与 QEMU 退出码准确区分崩溃失败题与被阻断题，打印精确源码锚点排障提示；
4. **`make check-solutions` 正反双向自动化门禁**：在 `/tmp/vexel-check-solutions-*` 隔离副本中先验证完整参考解达成 **5/5 题 500/500 PASS**，随后逐一应用 5 份 `exercise.patch` 编译并运行验证 **5/5 题确定性 FAIL**（含 Lab 1 唯一裂变入口收敛，挖空态严格 `<= 20/100`），彻底杜绝假绿门禁。详细实验指导书与排障阶梯见 [docs/TEACHING_MANUAL.md](./TEACHING_MANUAL.md)。

## 第 10 章 系统局限、演进路线、合规治理与参考文献

### 10.1 客观工程边界与后续演进方向

1. **存储与工作空间持久化边界**：`ext4` 实现与 `e2fsck -fn` 互认的 Extent + JBD2 物理块 WAL 核心读写子集（不含 `delalloc`、`htree` 分裂与 `xattr`）；工作空间 `fs/workspace` 定位为内存态覆盖层，重启即清空，合并为文件级三路冲突预检后逐操作落盘并辅以 4 MiB RAM 前像尽力补偿。后续可引入跨文件提交日志提升多文件掉电原子性。
2. **调度器与多核扩展边界**：核心锁序表为人工约定而非运行时 lockdep；全局 `SCHED` 锁与 100 Hz 固定节拍在超订短任务场景下（如 Exp D 4 核 $N=4$）会产生节拍量化抖动，且 G4 锁链 P95 存在 1-tick 边界。后续可演进至每核就绪队列、Tickless 高精度单次定时器与硬 CPU 带宽配额（Q/P）。
3. **能力子集与双架构验证边界**：能力模式为受 Capsicum 启发的实用子集（不含 `openat(dirfd)` 与 `pdfork`）；TCP/IP 聚焦主动连接单端点白名单（不含拥塞控制与 IP 分片重组）；`RISC-V 64` 已在 QEMU 4 核 TCG 上通过全栈功能与 5 题判分验证，后续可在真实 RV64 开发板硬件上开展 RVWMO 弱内存序压力实测。
4. **VMware 实机验收包**：`x86_64` 生产混合 ISO 零 VirtIO 依赖且不含调试退出指令，完整的 4 vCPU / 512 MiB 8 项实机复验清单、空白实录登记表与 4–5 分钟演示分镜脚本见 [docs/VMWARE_CHECKLIST.md](./VMWARE_CHECKLIST.md)，完整架构演进与攻关案例见 [docs/EVOLUTION.md](./EVOLUTION.md)。

### 10.2 开源许可、启发致谢与 AI 合规治理摘要

- **许可与第三方洁净度**：源代码与构建脚本采用 [MIT License](../LICENSE)，文档与插图采用 [CC BY-SA 4.0](./LICENSE-DOCS.md)。全部第三方组件（Limine v9.6.7、Spleen 8×16、`limine 0.5.0`、`bitflags 2.13.2`）校验和与上游许可证全文见 [docs/THIRD_PARTY.md](./THIRD_PARTY.md) 并逐字节打包至双架构 ISO `/notices/` 目录。
- **架构理念启发致谢**：内存态工作空间引擎（`fs/workspace`）在路径分类与变更围栏方面受 `stencil-hq/ovnfs`（MIT）启发，在内容寻址快照与扁平清单方面受 `Ephemeral-AI-Lab/layerfs` 启发；能力模式受 FreeBSD Capsicum 论文启发。全部内核与用户态实现均为 100% 自主原创 `no_std` Rust 代码（零代码复制）。
- **AI 辅助研发治理摘要**：依据大赛章程第八条，本项目由参赛团队人工主导架构命题、双架构边界、锁序与发布决策，使用 `Antigravity Agent (Gemini)` 辅助编码与文档编排，并引入跨模型独立只读对抗审查（`Carbon`、`Astra`）查堵并发缺陷与校准文档口径，全部产出经四重 fail-closed 自动化门禁闭环验证，完整台账见 [docs/AI_USAGE.md](./AI_USAGE.md)。

### 10.3 参考文献

1. Banga, G., Druschel, P., & Mogul, J. C. *Resource Containers: A New Facility for Resource Management in Server Systems*. Proc. of the 3rd USENIX Symposium on Operating Systems Design and Implementation (OSDI '99), 1999, pp. 45–58.
2. Waldspurger, C. A., & Weihl, W. E. *Lottery Scheduling: Flexible Proportional-Share Resource Management*. Proc. of the 1st USENIX OSDI, 1994, pp. 1–11.
3. Waldspurger, C. A., & Weihl, W. E. *Stride Scheduling: Deterministic Proportional-Share Resource Management*. MIT Laboratory for Computer Science Technical Memo MIT/LCS/TM-528, 1995.
4. Stoica, I., & Abdel-Wahab, H. *Earliest Eligible Virtual Deadline First: A Flexible and Accurate Mechanism for Proportional Share Resource Allocation*. Old Dominion University Technical Report TR-95-22, 1995.
5. Waldspurger, C. A. *Memory Resource Management in VMware ESX Server*. Proc. of the 5th USENIX OSDI, 2002, pp. 181–194.
6. Oakes, E., Yang, L., Zhou, D., Houck, K., Harter, T., Arpaci-Dusseau, A. C., & Arpaci-Dusseau, R. H. *SOCK: Rapid Task Provisioning with Serverless-Optimized Containers*. Proc. of the 2018 USENIX Annual Technical Conference (ATC '18), 2018, pp. 57–70.
7. Pfaff, B., Romano, A., & Back, G. *The Pintos Instructional Operating System Kernel*. Proc. of the 40th ACM Technical Symposium on Computer Science Education (SIGCSE '09), 2009, pp. 453–457.
8. Christopher, W. A., Procter, S. J., & Anderson, T. E. *The Nachos Instructional Operating System*. UC Berkeley Technical Report UCB/CSD-93-739, 1993.
9. The Linux Kernel Development Community. *Control Group v2 (cgroup v2) Documentation*. Linux Kernel Administration Guide (`Documentation/admin-guide/cgroup-v2.rst`).
10. Sha, L., Rajkumar, R., & Lehoczky, J. P. *Priority Inheritance Protocols: An Approach to Real-Time Synchronization*. IEEE Transactions on Computers, 1990, 39(9): 1175–1185.
11. Watson, R. N. M., Anderson, J., Laurie, B., & Kennaway, K. *Capsicum: Practical Capabilities for UNIX*. Proc. of the 19th USENIX Security Symposium, 2010, pp. 29–46.
12. Kung, H. T., & Robinson, J. T. *On Optimistic Methods for Concurrency Control*. ACM Transactions on Database Systems (TODS), 1981, 6(2): 213–226.
13. Nightingale, E. B., Chen, P. M., & Flinn, J. *Speculative Execution in a Distributed File System (Speculator)*. Proc. of the 20th ACM SOSP, 2005, pp. 191–205.
14. Quinlan, S., & Dorward, S. *Venti: A New Approach to Archival Storage*. Proc. of the 1st USENIX FAST, 2002.
15. Pillai, T. S., Chidambaram, V., Alagappan, R., Al-Kiswany, S., Arpaci-Dusseau, A. C., & Arpaci-Dusseau, R. H. *All File Systems Are Not Created Equal: On the Complexity of Crafting Crash-Consistent Applications (ALICE)*. Proc. of the 11th USENIX OSDI, 2014, pp. 433–448.
16. `stencil-hq/ovnfs` (*Overlay Workspace Filesystem with Path Classification and Change-Time Fences*, MIT License) & `Ephemeral-AI-Lab/layerfs` (*Content-Addressed Layered Workspace Concepts*).
17. Intel Corporation. *Intel 64 and IA-32 Architectures Software Developer's Manual, Volumes 1–3*; RISC-V International. *The RISC-V Instruction Set Manual, Volume II: Privileged Architecture (Sv39 & RVWMO)*.
18. Serial ATA International Organization / Intel Corporation. *AHCI 1.3.1 Specification* & *8254x Gigabit Ethernet Controller SDM*; NIST *FIPS PUB 180-4 (SHA-256)*; IETF *RFC 9293 (TCP)*, *RFC 6528*, *RFC 8439 (ChaCha20)*.

---

*本文档依据 [CC BY-SA 4.0](./LICENSE-DOCS.md) 协议发布 · Copyright © 2026 VexelOS Team (T2026102699913644).*
