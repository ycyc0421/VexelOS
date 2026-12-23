# VexelOS 系统设计文档

> **项目名称**：VexelOS v0.7.0 — 基于 `no_std` Rust 的 `x86_64` & `RISC-V 64` 双架构多核白盒教学操作系统内核  
> **参赛信息**：2026 全国大学生计算机系统能力大赛 · 操作系统设计赛 · 华东区域赛 · OS 原理赛道（26OS_HDK · 队伍 ID：T2026102699913644）  
> **构建基线**：Rust Edition 2024（`nightly-2026-12-08`，强制 `cargo build --locked`，单一直接外部依赖 `limine 0.5.0`）  
> **生产镜像**：`x86_64` `build/vexel-os.iso`（`15,407,104` 字节，SHA-256 `e5af0f1cc5bcf4a24aada3b5605176b48844658abc8c0fe4c5a6ff2509ea952c`）；`RISC-V 64` `build/vexel-os-riscv64.iso`（`15,831,040` 字节，SHA-256 `47987474f70cf92d8059620853a6a1e26fe6ac87e4d25e8739c8d78be3b91514`）  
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

### 1.1 问题背景与核心架构命题

VexelOS 是一套从零自主实现的 **`x86_64` 与 `RISC-V 64` 双架构多核白盒教学操作系统内核**，全仓单一直接外部依赖为 `limine 0.5.0`。系统在保留扎实通用多核 OS 底座（双模/UEFI 引导、4 核 SMP、零 VirtIO 硬件驱动栈、双架构 4K/2M 混合分页与 `2M→4K` 在线裂变、VMM ↔ Page Cache 零拷贝文件 `mmap`、与宿主机 `e2fsck -fn` 互认的 `ext4` Extent + `JBD2` 预写日志）之上，确立了两条贯穿全系统的架构主线：

1. **一套源码、两个正式支持架构（`x86_64` & `RISC-V 64`）**：保留 `x86_64` 的 VMware 实机、BIOS/UEFI 双模与 KVM 高精度评测优势，同时正式纳入 `RISC-V 64`（`Sv39` + OpenSBI + PLIC + PCIe ECAM）以无缝衔接 MIT xv6 与清华 rCore 的教学语境。上层 86%+ 内核代码、9 个用户态静态 `W^X` ELF 与 5 套自动判分实验实现双端同源复用，使学生能够固定上层算法、直观对比两套硬件架构的页表、陷阱与跨核同步差异。
2. **以执行域（Execution Domain）作为 CPU、内存、工作空间与进程树的统一资源管理抽象**：针对多工具并发沙箱负载下“目录拷贝放大、平铺调度 `fork` 抢占、虚拟内存与工作空间脏页分账失控、跨核孤儿逃逸与工具映像重复占帧”五类痛点，内核以执行域（`AgentDomain`）串联真实 on-CPU 记账、外层 Stride + 内层 EEVDF + 跨域 PIP 两层公平调度、事务化域归属状态机与分支独占写租约、层次资源账本与不可变 InitRD ELF 只读页共享缓存（`mm::elf_cache`），形成可实测、可消融、可白盒观测的完整内核闭环。

在工程路线选择上，系统拒绝构建庞大的用户态 FUSE / 容器胶水或重型 Linux ABI 兼容层，而是收敛出 **38 项精简正交系统调用**，将进程级工作空间视图、层次资源账本、执行域两层调度、跨核孤儿收割与单调纪元乐观并发控制（OCC）直接下沉至 Ring 0，既缩小了可信计算基（TCB），又使全部核心并发不变量可人工审阅并接受自动化门禁核验。

### 1.2 多租户并发沙箱威胁模型与信任边界

VexelOS 明确界定信任边界：硬件平台、UEFI/BIOS 或 OpenSBI 固件、Limine 引导器与内核代码共同构成可信计算基（TCB）；协调者（Coordinator）负责创建工作空间、分配执行域权重与配额并审查合并；派发至用户态执行域的工具进程及其动态派生的全部子孙均视为**不可信或潜在失控实体**。

| 威胁向量 | 攻击或失控行为模型 | 内核级防线与确定性响应 |
| :--- | :--- | :--- |
| 凭据读取与路径逃逸 | 沙箱进程尝试读取 `.env`、`.ssh`、`*.key`，或利用 `..` 穿越访问宿主机主树与其他分支 | Layer 0 五级全分量单调路径分类硬拦截返回 `EACCES`；`BranchContext` 路径规范化阻断越界并递增 `sec_denies` |
| CPU 进程洪泛抢占 | 恶意子域通过高频 `fork()` 派生大量计算线程，在平铺调度器下挤占单线程兄弟域的 CPU 份额 | 外层确定性 Stride 按执行域固定权重调度、内层 EEVDF 调度域内线程，`fork()` 零增外层份额 |
| 内存与工作空间连坐 OOM | 失控 Worker 通过匿名页、CoW 写入或工作空间文件耗尽物理页，连累父会话或污染兄弟域账本 | `SandboxMemAccount` 按 `child -> parent` 原子扣费，父拒精确回滚子级（`Session=8/A=6/B=6` 零漂移），超限返 `ENOMEM` |
| 并发竞写与孤儿逃逸 | 双执行域竞写同一工作空间分支；子进程经双层 `fork` 遗留脱管孙进程滞留远端核心 | 事务化建域获取分支独占写租约（第二写者返 `EBUSY`）；`AgentDomain` 封锁入域并经 `IPI_RESCHED` 跨 4 核围剿收割 |
| 侧信道残留与越权外泄 | 释放页明文残留被复用读取；能力模式进程经全局路径、DNS 隧道或未授权端点外泄数据 | `PG_ZERO_ON_FREE` 归还前标量清零、双架构永久禁用 FP/SIMD；`SYS_CAP_ENTER` 不可逆锁死路径，`CAP_NET` 禁 DNS 仅放单端点 |

### 1.3 四层模块化架构与核心跨子系统 14 级人工约定锁序

VexelOS 自底向上划分为严格无环的四层模块化架构，跨双架构硬件抽象、执行域资源治理与数据控制流如下图所示：

![VexelOS 双架构四层模块化多核内核总体架构与跨层控制数据流](./images/vexelos-arch.svg)

为防范多核环境下隐蔽的 ABBA 死锁与持关中断自旋锁睡眠，VexelOS 为**核心跨子系统锁**建立了严格的 **14 级人工约定单向锁序**（注：本表覆盖跨子系统协作的关键核心锁，并非对全仓全部 46+ 个独立静态锁的机械穷举，当前内核亦不含运行时 lockdep 检查器；所有并发边界通过人工锁序审查、跨模型只读对抗审计及多核压力回归共同守护）。任意跨子系统路径仅允许由较小层级向较大层级嵌套获取；确需逆向协作时一律采用“短锁快照 → 释锁 → 开中断任务态阻塞或单向延迟队列排空”解耦模式。

| 层级 | 锁标识符与源码位置 | 锁原语类型 | 保护对象 | 持锁禁令与跨层约束 |
| :---: | :--- | :--- | :--- | :--- |
| L1 | `APPLY_LOCK`（`fs/workspace/merge.rs`） | `TaskMutex` | 串行化工作空间合并预检与 `ext4` 落盘 | 仅任务上下文可获取；合并最外层门禁 |
| L2 | `REGISTRY`（`fs/workspace/mod.rs`） | `TaskMutex` | 64 槽工作空间 `CheckoutRegistry` | 可向下调用 VFS 与 `ext4` 锁；严禁在任何自旋锁内获取 |
| L3 | `Ext4Fs::inner` / `PAGE_CACHE_IO`（`fs/ext4/`、`fs/page_cache.rs`） | `TaskMutex` | `ext4` 元数据事务与磁盘块 I/O 串行化 | 可睡眠等待磁盘 DMA；严禁反向申请 L1/L2 |
| L4 | `CONSOLE`（`console.rs`） | `TaskMutex` | GOP 双缓冲帧缓冲与字符终端状态 | 所有 HUD 遥测快照必须在获 `CONSOLE` 前锁外采集 |
| L5 | `NET_POLL_LOCK`（`net/mod.rs`） | `RtMutex` | 4 核网络收发轮询与协议栈串行化 | 支持传递性 PIP；仅向下调用 `TCP_TABLE` 与 `E1000` |
| L6 | `CHANNEL_LOCKS`（`drivers/ata.rs`）与 AHCI 端口锁 | `TaskMutex` | 块设备底层通道 DMA / PIO 命令提交 | 仅向下访问寄存器与底层物理帧分配 |
| L7 | `AddressSpace` / `UserProcess` 锁（`mm/address_space.rs`、`user/`） | `IrqSpinLock` | 单进程 VMA、页表根、FD 表与配额指针 | 文件缺页阻塞读盘前必须先释锁；禁止持锁调用 VFS |
| L8 | `PAGE_CACHE` / `MOUNTS`（`fs/page_cache.rs`、`fs/vfs.rs`） | `IrqSpinLock` | 1024 桶缓存索引表与全局挂载表 | 磁盘读写在锁外执行；解钉单向入 `DEFERRED_MMAP_UNPINS` |
| L9 | `CAP_TREE`（`user/cap.rs`） | `IrqSpinLock` | 全局能力派生树与级联吊销索引 | 绝不持锁调阻塞 I/O 或 `REGISTRY`；摘除条目释锁后析构 |
| L10 | `SCHED`（`sched/mod.rs`） | `IrqSpinLock` | 4 核运行队列、执行域调度槽、任务表与 PI 图 | 锁内零堆扩容；仅向下获取 `DOMAIN_REGISTRY`、`TRACE_RING`、`SEM_INNER`、`EXIT_TABLE` |
| L11 | `VMM_LOCK` / `PCID_ALLOC` / `KERNEL_VMAS`（`mm/vmm/`、`mm/vma.rs`） | `IrqSpinLock` | 内核页表修改、PCID/ASID 世代与内核 VMA 表 | 仅向下调用 `BUDDY` 分配中间页表帧 |
| L12 | `CAS_STORE` / `HOST_CHANGE_LOG` / `HOST_GEN_TABLE` / `TRASH_QUEUE` / `ELF_CACHE` | `IrqSpinLock` | 工作空间 CAS、围栏日志、纪元表与只读 ELF 缓存 | `CAS_STORE` 内严禁算 SHA-256 或释放 Buddy 帧；`ELF_CACHE` 不与 `AddressSpace`/`SCHED` 嵌套 |
| L13 | `SLUB` → `BUDDY` → `DEFERRED_REF_RELEASES`（`mm/slub.rs`、`mm/buddy.rs`） | `IrqSpinLock` | Slab 缓存、伙伴帧池与一阶延迟释放队列 | 严格单向获取，绝不允许 Buddy 反向调用 SLUB |
| L14 | 叶级终端与诊断锁：`DOMAIN_REGISTRY`、`DEFERRED_VM_REFUNDS`、`ACCOUNT_REGISTRY`、`TRACE_RING`、`AUDIT_RING`、`TCP_TABLE`、`E1000`、`PS2`、`TTY_STATE`、`IOAPIC/PLIC`、`PCI_LOCK`、`CSPRNG`、`SERIAL_LOCK` | `IrqSpinLock` | 64 域/256 PID 映射、二阶延迟退费、审计/轨迹环与硬件寄存器 | 纯叶级锁，互相不嵌套且绝不反向获取 `SCHED` 或 `REGISTRY`，持锁期间零堆分配 |

### 1.4 透明分层源码规模与极简依赖统计

为避免将验证套件、交互 UI 或用户态工具笼统混算为“纯内核算法行数”，下表基于基线 `3323558` 对仓库全部受跟踪 `.rs` 文件执行可复算分层统计（空行与以 `//` 开头的整行注释独立剔除计为净 SLOC，单一直接外部依赖为 `limine 0.5.0` 及其传递依赖 `bitflags 2.13.2`）：

| 分层区域（互斥明细） | 文件数 | 物理行 (Raw) | 净代码 (SLOC) | 核心职责 |
| :--- | ---: | ---: | ---: | :--- |
| `kernel/src/arch/`（含 `x86_64` + `riscv64`） | 23 | 8,978 | 7,206 | 双架构 Per-CPU、APIC/PLIC、OpenSBI、中断陷阱、SMP 同步与系统调用入口 |
| `kernel/src/mm/`（含 `vmm/{x86_64,sv39}` + `elf_cache`） | 14 | 11,333 | 9,679 | Buddy/SLUB、双架构 4K/2M VMM、2M→4K 裂变、统一配额、只读 ELF 缓存与文件 `mmap` |
| `kernel/src/sched/` 与 `sync/` | 15 | 8,576 | 7,236 | 4 核两阶段切换、真实 on-CPU 域记账、外层 Stride + 内层 EEVDF + 跨域 PIP、Ticket 锁 |
| `kernel/src/fs/ext4/` 与 `fs/page_cache.rs` | 7 | 7,041 | 6,186 | 1024 桶零堆 Page Cache（LRU/Clock）、`ext4` Extent + JBD2 物理块 WAL 与 65 场景掉电夹具 |
| `kernel/src/fs/workspace/` 与 `fs/` 其余 | 13 | 6,194 | 5,518 | 内存态工作空间引擎（4,160 Raw / 3,757 SLOC）、统一 VFS、InitRD、`/proc` 与故障注入设备 |
| `kernel/src/drivers/` 与 `net/` | 17 | 8,802 | 7,368 | PCI/PCIe ECAM、AHCI SATA DMA、ATA PIO、Intel e1000、PS/2、TTY 与零依赖 L2–L4 TCP/IP |
| `kernel/src/agent/` 与 `kernel/src/user/` | 18 | 10,346 | 9,056 | 事务化执行域、72B 回执 + 56B CPU 统计、38 项系统调用、静态 W^X ELF 加载器与能力沙箱 |
| `kernel/src/hud/`、`console`、`shell`、`fb`、`font`、`main`、`boot`、`serial` | 12 | 8,265 | 7,139 | IF=1 四面板双架构 HUD、GOP 2D 脏矩形双缓冲、引导初始化、串口与内核运维命令台 |
| **非验证内核源码小计** | **119** | **69,535** | **59,388** | **面向双架构运行的生产内核主体** |
| `kernel/src/verify/`（内核自检、微基准与消融） | 27 | 20,809 | 18,031 | 全栈内核回归自检、Exp C 套件、RDTSC 核心微基准、G1–G5 消融与教学检查点 |
| `user/src/`（Ring 3 用户态库与 9 个 ELF） | 13 | 7,767 | 6,908 | 零依赖双架构系统调用库、`/bin/sh.elf`、`/bin/bench_concurrent.elf` 等 9 个静态 W^X ELF |
| `kernel/build.rs` 与 `user/build.rs`（宿主构建脚本） | 2 | 32 | 28 | 仅调用 `std::env` 传递架构链接脚本路径（目标侧纯 `no_std` 共 159 文件 / 98,111 Raw / 84,327 SLOC） |
| **全仓受跟踪 Rust 合计** | **161** | **98,143** | **84,355** | **单一直接外部依赖 `limine 0.5.0`，双架构 9/9 静态 `W^X` ELF 零 FP/SIMD** |

## 第 2 章 双架构 HAL、多核启动与零 VirtIO 驱动栈复用

### 2.1 `x86_64` 与 `RISC-V 64` 双架构 HAL 抽象边界

VexelOS 通过编译期条件编译窄接口将 ISA 与板级平台差异严格收口在 `kernel/src/arch/{x86_64,riscv64}/` 与 `kernel/src/mm/vmm/{x86_64,sv39}/` 两个目录内，向架构无关上层暴露统一的 `PerCpu`、单调时钟、中断/陷阱帧、跨核 IPI/TLB Shootdown、页表操作与系统调用寄存器帧抽象：

| 硬件抽象维度 | `x86_64` 实现（`arch/x86_64` + `vmm/x86_64`） | `RISC-V 64` 实现（`arch/riscv64` + `vmm/sv39`） | 架构无关上层统一契约 |
| :--- | :--- | :--- | :--- |
| **引导与固件** | Limine v9.6.7 BIOS + UEFI 双模单 ISO（`BOOTX64.EFI`） | Limine v9.6.7 UEFI ISO（`BOOTRISCV64.EFI`）+ EDK2 + OpenSBI | Limine Base Revision 3 统一内存图、HHDM 与帧缓冲 |
| **Per-CPU 指针** | `IA32_GS_BASE` + `swapgs` | `tp`（S 模式）+ `sscratch`（U↔S 陷阱交换） | `arch::percpu::current()` 64B 缓存行对齐结构 |
| **中断与多核控制器** | ACPI MADT + xAPIC + IOAPIC + 100 Hz LAPIC Timer | OpenSBI HSM（核启动）+ SBI Timer (100 Hz) + PLIC（`ctx=2*hart+1`） | 统一 `online=4/4` 上线、`IPI_RESCHED` 与外设 IRQ 注册 |
| **虚拟内存与分页** | 4 级分页 `PML4->PDPT->PD(2M)->PT(4K)` + PCID + 硬件 `A/D` + `CR2` | 3 级 `Sv39` `L2->L1(2M)->L0(4K)` + 硬件 ASID + 软件 `A/D` + `stval/scause` | `mm::vmm::{walk,map,split_user_2m,invalidate_page}` |
| **跨核刷页同步** | APIC `IPI_TLB_SHOOTDOWN`（向量 `0xF0`）+ `invlpg` | OpenSBI `RFENCE` (`remote_sfence_vma`) + `sfence.vma va, asid` | 自旋锁内嵌刷页轮询与 `SeqCst` 序列号屏障 |
| **系统调用与特权隔离** | `SYSCALL/SYSRET` + `CR4.SMEP` + `EFER.NXE` + 禁 x87/SSE | `ecall/sret` + `sstatus.SUM=0` 隔离 + `riscv64imac` 禁 F/D/Q/V | 38 项统一正交 ABI 与 `uaccess` 规范地址校验 |
| **PCI 与硬件外设** | Legacy PCI IO 端口（`0xCF8/0xCFC`）+ MSI/IOAPIC + COM1 + i8042 | QEMU `virt` PCIe ECAM（`0x3000_0000`）+ PLIC INTx + `ns16550a` UART | 零分叉复用 `ich9-ahci`、`e1000` 与 GOP/`ramfb` 帧缓冲 |

### 2.2 双架构功能对等矩阵与诚实差异说明

| 子系统 / 能力项 | `x86_64`（QEMU KVM & VMware） | `RISC-V 64`（QEMU `virt` EDK2+OpenSBI） | 差异与边界说明 |
| :--- | :---: | :---: | :--- |
| 4 核 SMP 抢占调度、两层 Stride+EEVDF+PIP | 完整支持 | 完整支持 | RV64 跨核时钟偏斜已通过非单调容错与统一单调基准处理 |
| 4K/2M 分页、2M→4K 写时裂变、文件 `mmap` | 完整支持 | 完整支持 | RV64 Sv39 在陷阱与映射路径主动维护软件 `A/D` 位与 `SUM=0` |
| `ext4 + JBD2`（AHCI DMA + `e2fsck -fn == 0`） | 完整支持 | 完整支持 | 两端共用同一套 `drivers/ahci.rs` 与 `fs/ext4/` 代码 |
| Intel `e1000` TCP/IP、`CAP_NET` 单端点隔离 | 完整支持 | 完整支持 | 两端均通过 DHCP + 本地 HTTP `/health` 与 `net_demo.elf` |
| 9 个同源静态 `W^X` ELF 与 `/bin/sh.elf` | 完整支持 | 完整支持 | 均通过 `verify-iso` / `verify-iso-rv64` 零 FP/SIMD 审计 |
| 开中断四面板 HUD 与 5 套 100 分教学实验 | 完整支持 | 完整支持 | x86 使用 PAT WC GOP；RV64 使用 `-device ramfb` 1280×800 双缓冲 |
| Legacy BIOS 引导 / VMware 实机 / KVM 性能评测 | **原生支持** | 仅 UEFI + TCG | 绝对性能周期仅在 `x86_64` KVM 采集，不与 RV64 TCG 混比 |

### 2.3 Per-CPU 布局、AP 上线握手与防活锁 Ticket 自旋锁

为了使中断、系统调用与自旋锁嵌套计数完全脱离全局锁竞争，每颗逻辑核绑定到静态 64 字节对齐数组 `PER_CPU[MAX_CPUS]` 中的独立实例，消除跨核缓存行伪共享。AP 上线时先以 `SeqCst` 同步全局 `tlb_ack_seq` 并加载最新页表根，再发布 `online = true`，闭合慢核漏收刷页 IPI 的竞态空窗；同时 `kernel/src/sync/spinlock.rs` 将内核自旋锁实现为 FIFO 公平 Ticket `IrqSpinLock<T>`，并在自旋循环内主动调用 `arch::smp::poll_pending_tlb_shootdown()`，令关中断等锁核心亦可即时消费跨核刷页请求，从机制上根除关中断自旋锁与刷页屏障间的 ABBA 跨核活锁。

`PerCpu` 前 4 个字段偏移经编译期 `const` 断言与裸汇编严格对齐（`x86_64` 为 `gs:[0x00]`/`gs:[0x08]`，`riscv64` 为 `tp` 偏移）：

```rust
#[repr(C, align(64))]
pub struct PerCpu {
    pub kernel_rsp0: u64,                  // +0x00: 活跃任务内核栈顶（x86 同步 TSS.rsp0）
    pub user_rsp_tmp: u64,                 // +0x08: 系统调用入口用户态栈指针暂存槽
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
    _pad2: [u8; 6],                        // +0x72: 显式 6B 对齐填充
    pub busy_ticks: AtomicU64,             // +0x78: 非空闲滴答（供 F3 HUD 负载计算）
    pub idle_ticks: AtomicU64,             // +0x80: 空闲滴答
    pub switches: AtomicU64,               // +0x88: 本核累计上下文切换次数
}
```

### 2.4 跨双架构复用的零 VirtIO 驱动栈与 2D 脏矩形显示

- **PCI / PCIe ECAM 统一枚举（`drivers/pci.rs`）**：`x86_64` 使用标准 `0xCF8/0xCFC` 配置端口，`RISC-V 64` 映射 QEMU `virt` 物理基址 `0x3000_0000` 的 PCIe ECAM 窗口并在 `0x4000_0000..0x8000_0000` 为未分配的 32 位 BAR 兜底赋址。上层设备驱动不感知总线访问方式差异。
- **PCI AHCI SATA DMA（`drivers/ahci.rs`）**：支持至多 4 端口、32 KiB 静态对齐回弹缓冲与单槽 PRDT DMA 提交，MMIO 映射前向 Buddy 物理图校验无 RAM 重叠；中断优先 MSI、自动回落 IOAPIC INTx 或 RV64 PLIC，无 SATA 盘时平滑回退 ATA PIO 或 Limine RAMDisk。
- **Intel `e1000` 网卡（`drivers/e1000.rs`）**：原生兼容 QEMU 82540EM（`8086:100E`）与 VMware 82545EM（`8086:100F`），分配 32 项 RX/TX 描述符环，采用静态 1536 B `.bss` 租借缓冲收包以将 16 KiB 内核栈开销压至 200 B 以内。
- **PAT WC / `ramfb` 2D 脏矩形双缓冲与外设加固**：`fb.rs` 与 `console.rs` 将离屏双缓冲切分为单片不超过 1 MiB、总上限 16 MiB 的 `ScanlineBuffer`，提交时仅对最小包围脏矩形执行 8 字节标量写入，将单字符回显的 MMIO 写入量从整行 92 KiB 降至 576 B（**160× 降幅**）且全程零 SIMD。`drivers/ps2.rs` 主动禁用辅口鼠标并注册 IRQ12 兜底排空；串口驱动遇 `0xFF` 浮空总线静默跳过、连续 8 次超时自动熔断，保障无串口实机环境零阻塞。

## 第 3 章 物理与虚拟内存管理、资源账本与只读 ELF 共享

### 3.1 Buddy、SLUB、`PageMeta` 与确定性释放清零

伙伴分配器 `kernel/src/mm/buddy.rs` 管理 Order 0–10（4 KiB–4 MiB）连续物理块，每页维护 20 字节 `PageMeta` 描述符（含侵入式空闲链 `prev/next`、引用计数 `refcount`、SLUB 页内空闲链与 `PG_USABLE` / `PG_ZERO_ON_FREE` / `PG_VM_QUOTA_CHARGED` 标志位）。SLUB 内核堆提供 `kmalloc-16..2048` 共 8 档对象缓存，空 Slab 即时归还 Buddy。全部用户私有页、CoW 页、工作空间数据页与敏感缓冲均置位 `PG_ZERO_ON_FREE`，归还 Buddy 前执行 4 KiB 标量清零（实测单页增量 325 周期），防止跨沙箱内存残留。

### 3.2 双架构混合分页与 `2 MiB → 512 × 4 KiB` 在线写时裂变

虚拟内存层通过 `mm/vmm/{x86_64,sv39}` 为两端提供一致的 4 KiB / 2 MiB 混合分页与地址空间隔离：`x86_64` 在硬件支持时启用 12 位 PCID（否则回退 CR3 切换）；`RISC-V 64` 启用 3 级 `Sv39`（非叶目录项严格 `V=1, R=W=X=U=G=A=D=0`，软件维护 `A/D` 位并探测硬件 ASID 位数接入 `satp`）。

当并发沙箱共享的只读 2 MiB 大页模板遭遇首次写入触发写保护缺页时，`AddressSpace::try_handle_user_page_fault` 按 5 步非阻塞协议完成在线裂变：
1. **配额前置守卫**：先核验 `resident_pages` 上限并调用 `mem_account.try_charge_vm_from_pf(1)`；若遇延迟退费队列非空返回 `Retry` 交由外层开中断排空，若真实超限返回 `QuotaExceeded`；
2. **属性无损迁移**：非阻塞申请 `VMM_LOCK` 与 1 个 4 KiB 零页帧作为新叶子页表，将原 2 MiB 叶项物理基址与权限位（`x86_64` 含 `USER/NX` 及 PDE bit 12 → PTE bit 7 的 `PAT` 迁移；`Sv39` 含 `R/X/U/A`）剥离写权限后展开至 512 项；
3. **原子发布与跨核刷页**：经 `Release` 栅栏原子替换原 2 MiB 页表项，向全核广播 512 页范围 TLB Shootdown（`IPI` / `SBI RFENCE`）；
4. **失败精确回滚**：裂变或重遍历遇 `LockContended`/`OutOfMemory` 时立即调用 `release_vm(1)` 撤销预扣费，保证零配额漂移；
5. **单页私有化**：刷新 `walk` 后落入标准 4 KiB CoW 分支，仅复制触发写入的 1 个 4 KiB 页，其余 511 页继续只读共享。

### 3.3 两级统一资源账本、父拒原子回滚与延迟退费不变量 $I_{\text{pending}}$

`SandboxMemAccount` 将用户态虚拟内存（VM）与内存态工作空间（Workspace）物理页汇入同一笔硬配额，严格限定为 `Session -> ToolCall` 两级结构（子限额不得超过父限额，用户态仅可单调收紧）。记账采用无锁原子 CAS 严格按 **`child -> parent`** 顺序推进：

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

在多核受限锁临界区（如持有 `VMM_LOCK` 或 `AddressSpace` 锁）拆解页表释放物理页时，因第 1 章 14 级锁序禁止反向获取 `ACCOUNT_REGISTRY`，内核采用两级延迟退费队列（一阶 `buddy::DEFERRED_REF_RELEASES`，在途计数 $R_1$；二阶 512 槽 `DEFERRED_VM_REFUNDS`，在途计数 $R_2$），并严格维护**零断档在途退费不变量**：

$$
I_{\text{pending}}: \quad \forall t \in [t_{\text{enqueue}},\, t_{\text{refund\_committed}}),\quad R_1(t) + R_2(t) \ge 1
$$

排空一阶队列交接至二阶队列时必须**先原子递增 $R_2$ 并入队、后递减 $R_1$**；缺页路径扣费遇顶只要观察到 $R_1 + R_2 > 0$ 即返回 `RetryDeferredDrain` 在开中断任务态协助排空后重试，根治 4 核紧配额幻象 `ENOMEM`。

### 3.4 逻辑/物理双口径分账与不可变 InitRD ELF 只读页共享（`mm::elf_cache`）

显式 2 MiB 模板需要程序主动映射，而真实多工具并发启动往往通过 `execve`/`fexecve` 反复加载同一份不可变静态 ELF 镜像（如 `/bin/sh.elf`、`/bin/contract_demo.elf`、`/bin/bench_concurrent.elf`）。参考 VMware ESX 页面共享与 SOCK 复用边界分析，VexelOS 在 `kernel/src/mm/elf_cache.rs` 实现了架构无关的**不可变 InitRD ELF 只读页共享缓存**：

- **安全收窄边界**：以 `ImagePageKey = (image_generation, object_id, page_offset, permissions)` 为键索引有界缓存（上限 `MAX_ELF_CACHE_FRAMES = 512` 帧 = 2 MiB，LRU 优先淘汰无活跃映射条目）；**仅接受**来自不可变只读 InitRD、页对齐、完整覆盖 4 KiB 且权限严格为只读（`R` 或 `RX`，严禁 `W`）的整页。栈、参数、可写数据、BSS、非完整尾页以及可变工作空间内程序均保持进程私有。
- **逻辑配额独立、物理帧共享分账**：每个执行域的 `SandboxMemAccount` 仍按单进程逻辑视图独立计费，保证 `elf_cache=off` 与 `elf_cache=on` 的**配额拒绝阈值完全一致**（例如 `/bin/bench_concurrent.elf` 实测 `min_quota_off == min_quota_on == 18` 页），杜绝侧信道探测其他域是否已加载同一镜像；在物理内存层面，$N$ 个并发实例共享 $H$ 个对齐只读整页时，净节约 $(N - 1)H$ 个物理帧，所有统计均在 `F1:Memory` HUD 实时双口径展示。

### 3.5 统一 VMM 与 Page Cache 文件映射及可睡眠 `#PF`

通过 `SYS_MMAP_FILE (206)`、`SYS_MUNMAP (11)` 与 `SYS_MSYNC (26)`，`MAP_SHARED` 文件映射直接将 `PageCache` 物理帧钉扎并装入进程 PTE（cache → PTE 零拷贝；磁盘 DMA 仍经 32 KiB 回弹缓冲）。单锁 `open_and_pin_mmap_info` 完成 Inode 预钉扎并跨同 Inode 全部 VMA 强制校验 `W^X` 反别名。缺页路径采用“**短锁快照 VMA → 放锁开中断解析 Extent 并经 AHCI 钉扎 PageCache 帧 → 重锁完整比对 VMA/Inode/偏移/权限后装表**”三步状态机，任何并发 `munmap`/`remap` 或多核抢先填表均安全释放钉扎计数。为界定工程边界，单 ext4 文件映射上限为 2 MiB、全局不同 mmap 钉扎上限为 256 块（1 MiB），只读稀疏洞映射独立只读零页，工作空间内文件仅允许私有映射。

## 第 4 章 执行域真实 CPU 记账、两层公平调度与传递性同步

### 4.1 4 核 SMP 两阶段跨核栈交接协议

为防止切出任务尚未离开旧内核栈就被另一颗核心从全局就绪队列取出并行踩踏同一块 16 KiB 栈，`kernel/src/sched/` 实现两阶段跨核栈交接协议：切出侧持有 `SCHED` 锁将前任状态置为 `TaskState::Switching`（他核不可见）并把 `(prev_tid, action)` 暂存于本核 `PerCpu`，保持持锁状态完成汇编 `switch_context`；切入侧已运行在新任务内核栈上承接 `SCHED` 锁，再从 `PerCpu` 取出前任安全放回就绪队列或标记 `Exited`，最后释锁并按需发送 `IPI_RESCHED`。调度临界区内严格零堆扩容。

### 4.2 执行域真实 on-CPU 运行时间记账（72B 回执 + 56B `DomainCpuStats`）

早期 `ExecutionReceipt::cpu_cycles` 采用域创建至关闭的首尾时钟差值（墙钟 `elapsed_cycles`），会将阻塞睡眠时间误算作 CPU 消耗。为保持既有 72 字节二进制 ABI 100% 向后兼容，VexelOS 保留 `ExecutionReceipt` 原布局并明确标注其 `elapsed_cycles` 语义，同时通过 `DOMAIN_OP_STATS_V1 (11)` 新增严格 56 字节零填充的版本化结构 `DomainCpuStats`：

```rust
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DomainCpuStats {
    pub version: u32,             // +0x00 (4B): 结构体版本号（当前 = 1）
    pub reserved: u32,            // +0x04 (4B): 显式对齐保留
    pub runtime_cycles: u64,      // +0x08 (8B): 真实 on-CPU 运行硬件周期累计
    pub runnable_wait_cycles: u64,// +0x10 (8B): 就绪队列等待周期累计
    pub context_switches: u64,    // +0x18 (8B): 域内累计上下文切换次数
    pub migrations: u64,          // +0x20 (8B): 跨核迁移次数
    pub cpu_weight: u32,          // +0x28 (4B): 执行域固定权重 w ∈ [10, 1000]（默认 100）
    pub pip_boost_events: u32,    // +0x2c (4B): 参与跨域 PIP 提权次数
    pub active_tasks_peak: u32,   // +0x30 (4B): 域内并发活跃任务数峰值
    pub flags: u32,               // +0x34 (4B): FROZEN | ACCOUNTING_ON | HIER_SCHED | CLOCK_ANOMALY
}
const _: () = assert!(core::mem::size_of::<DomainCpuStats>() == 56);
```

核心结算函数 `sched::eevdf::settle_domain_runtime_ex` 在时钟滴答、上下文切换、入域与退出路径共用同一套无堆纯整数结算逻辑：
- **同刻防重计**：结算开始即计算 `delta = now_tsc - *last_tsc` 并立即更新 `*last_tsc = now_tsc`，确保同一时间戳下先 Tick 后 Switch 时第二次 `delta == 0`；
- **非单调时钟容错**：若跨核或模拟后端出现 `now_tsc < *last_tsc`，仅置位 `CLOCK_ANOMALY` 标志并刷新游标，返回 `delta = 0` 绝不对 `runtime_cycles` 或 `pass` 做负扣减；
- **代次防污染**：`SCHED` 内预分配带 `generation` 代次的执行域记账槽位，`close` 瞬间冻结 `frozen_cpu_stats` 供 `destroy` 前精确读取，槽位复用递增代次杜绝历史串账。实测 60 ms 纯睡眠域的 `runtime_cycles / wall_cycles` 仅 `0.006%–0.007%`。

### 4.3 外层确定性 Stride + 内层 EEVDF + 跨域 PIP 两层公平调度

在传统平铺调度（Flat EEVDF）下，若执行域 A 运行 1 个线程而执行域 B 通过 `fork()` 派生 8 个线程，等权配置时 A 会被压制至约 $1/9 \approx 11.1\%$ 的 CPU。借鉴 *Resource Containers*（OSDI'99）、*Lottery/Stride Scheduling*（OSDI'94 / MIT'95）与 *EEVDF*（ODU'95），VexelOS 实现了**两层确定性公平调度器**：

1. **外层执行域 Stride 调度**：每个执行域维护固定权重 $w \in [10, 1000]$（经 `DOMAIN_OP_SET_CPU_WEIGHT` 设置）、累计虚拟行程 `pass` 与跨切片余数 `pass_rem`（比例常数 $K = 6000$，消除高频小切片整数截断漂移）：
   $$\Delta \text{pass} = \left\lfloor \frac{\Delta \text{cycles} \cdot K + \text{pass\_rem}}{w} \right\rfloor$$
   - **多核在途预留防震荡**：多核并行选域时，正在某核运行的域预先累加当前切片的 `reserved_pass_delta`，`pick_next_domain` 比较 `effective_pass = pass + reserved_pass_delta`，切走时按实际消耗冲销剩余预留（例如提前让出 25% 切片仅推进 25% 行程并全额退还剩余 75% 预留）；
   - **休眠防囤积与空闲借用**：域阻塞后重唤醒时，调用 `clamp_domain_wakeup_pass` 将其 `pass` 向上夹紧至其余活跃域的最小 `pass`，防止长期阻塞囤积信用；某域并行度不足时（如 4 核 `A1/B8`），空闲核心自动工作守恒地借给有可运行线程的域（实测 `A = 24.9%` 满 1 核、`B = 75.1%` 满 3 核）。
2. **内层定长槽位 EEVDF 调度**：被选中的执行域内部独立运行纯整型定长槽位 EEVDF（`VTIME_SCALE = 1024`，基准权重 1024，支持 RR / MLFQ / EEVDF 在线热切换），在具备调度资格（$ve_i \le V$）的任务中选取最小虚拟截止期 $vd_i$，实现域内多线程公平与延迟可控。
3. **跨域传递性 `RtMutex` PIP 与死锁环检测**：当高优或不同域的任务阻塞于 `RtMutex` 等待链时，`sched/pip.rs` 先沿 `owner -> waiting_on` 执行有界环检测（步数上限 `MAX_TASKS + 1`，闭环立即返回 `Deadlock`），再启用 `pip_domain_bypass` 与单次 `pip_handoff_pending` 允许持锁者临时越组提权运行并钳制其 EEVDF `vruntime <= avg_v`；**真实消耗周期仍严格计入持锁者原归属执行域**以保留服务债，解锁时精确撤回优先级并保证全局 `pip_inherits == pip_restores`。

### 4.4 `sleep_for_input_if` 严格 `SeqCst` Dekker 等待唤醒协议

为消除 4 核下控制台休眠检查与键盘中断入队之间的丢失唤醒窗口，`sched/wait.rs` 在消费者侧先以 `Ordering::SeqCst` 写入 `INPUT_WAITER_TID` 再复核输入缓冲，中断生产者侧先入队并 `Release` 再以 `SeqCst` 读取 `INPUT_WAITER_TID` 唤醒，借助全序修改顺序保证零丢键唤醒。

## 第 5 章 持久化存储底座与内存态工作空间引擎（`fs/workspace`）

### 5.1 统一 VFS、零堆 Page Cache 与 `ext4 + JBD2` 崩溃恢复

统一 VFS 维护四大挂载点：`/`（只读 InitRD）、`/proc`（实时内核遥测）、`/mnt/ext4`（可读写 `ext4` 核心子集）与 `/wt`（内存态工作空间引擎）。`fs/page_cache.rs` 采用静态 1024 桶开放寻址零堆哈希表，通过 `io_pinned`、`wal_pinned`、`mmap_pinned` 保护在途块并支持 LRU / Clock 在线热切。

`fs/ext4/` 实现与宿主机 `e2fsck -fn` 互认的 `ext4` Extent 树（支持深度 5、满叶分裂与裁剪）与 `JBD2` 物理块 WAL 核心读写子集（受控子集显式关闭 `metadata_csum`/`64bit`/`dir_index`/`orphan_file`/`flex_bg`，不含 `delalloc`/`htree`/`xattr`）。所有元数据事务包裹在 RAII `Ext4TxGuard` 中遵循 `data=ordered` 顺序，挂载恢复采用严格两趟算法：Pass 1 扫描完整提交事务并收集 `JBD2_REVOKE_BLOCK` 撤销表；Pass 2 按序号重放时严格执行撤销支配判定（`seq_le(txn.seq, rev_seq)` 跳过已撤销旧块）与 `JBD2_FLAG_ESCAPE` 魔数（`0xC03B3998`）反转义。

为定量检验崩溃恢复路径，`fs/ext4/crash_bench.rs` 与 `fs/crash_inject.rs` 在 RAM 覆盖盘上针对两笔特制 `ext4` 事务的真实块写流（40 次写、12 次刷盘）穷举注入 **65 个软件块层故障场景**（41 个整块写切面 `0..=40` + 24 个 4 KiB 跨 512 B 扇区撕裂切面）。每次截断后丢弃缓存并重新挂载校验文件系统必须精确收敛至原子状态 **S0（24 次）**、**S1（32 次）** 或 **S2（9 次）**，实测 `jbd2_replays=26`、`torn_rollbacks=4`、**`corruptions=0`**，且外层实盘工作镜像经宿主机 `e2fsck -fn` 校验退出码严格为 0。

### 5.2 内存态工作空间引擎（`fs/workspace`）精确语义与四项边界声明

架设于 `ext4 + JBD2` 持久底座之上的 `kernel/src/fs/workspace/`（8 个文件，4,160 Raw / 3,757 SLOC，挂载点 `/wt`）是纯内存态（RAM-backed）工作空间覆盖层，不定义独立磁盘格式，系统重启即清空。其路径分类与变更围栏设计思想受 `stencil-hq/ovnfs` 启发，扁平清单与内容寻址版本历史思路受 `Ephemeral-AI-Lab/layerfs` 启发，全部为 100% 自主原创 `no_std` Rust 实现。为确保技术口径严谨无夸大，本节明确声明以下**四项精确工程边界**：

1. **去重粒度**：采用 **整文件 blob 内容寻址（纯 32 位整型 FIPS 180-4 SHA-256），以 4 KiB 物理页承载**（`cas.rs` 对整份 `WriteBuffer` 一次性流式哈希并索引页列表；两个不同大文件即使恰有单页相同也不会跨文件单页去重）。`put_write_buffer` 严格在 `CAS_STORE` 叶锁外算哈希、短锁查重、释锁后将重复页归还 Buddy 并执行 `PG_ZERO_ON_FREE`。
2. **版本历史复杂度与唯一页数缓存**：`history.rs` 采用不可变扁平 `Manifest` 与单层复合目录重定向消除深层 `lowerdir` 链爬升，并在**有界工程上限（64 提交 / 512 差异 / 2,048 页内存预算）内结合历史唯一页数缓存 `cached_history_unique_pages` 提供快速操作**。结构不变的稳态连续写入期间，`unique_cas_pages()` 直接 $O(1)$ 读取缓存，将全量 `BTreeSet` 扫描从每轮 2,048 次降至严格 **`0` 次**（实测提速 4.8×）；而 `commit` / `branch` / `rewind` / `trim` 按有界条目表与历史前缀执行浅拷贝与缓存同步，不将所有版本操作夸大为无条件 $O(1)$。
3. **53-bit 句柄与回退/丢弃失效机制**：工作空间合成 53 位句柄（7 位槽号 `1..=64` + 14 位槽代数 `1..16383` + 2 位空间 + 30 位槽内编号）。**`rewind` 更新分支与文件逻辑纪元（`branch_gen` / `file_gen_floor` 并清空 `file_gens`）**，而 **`discard` 递增 14 位槽位代数 `generation`** 使该槽位陈旧句柄触发 `ESTALE`。
4. **三路合并持久化与补偿边界**：`merge.rs` 在 `APPLY_LOCK` 下执行 **文件级三路冲突预检**（比较 Base / Ours / Theirs 的 `(size, mode, SHA-256)`，检查活跃 `mmap` 返 `EBUSY`，冲突返 `ECONFLICT`，同内容幂等跳过），预检通过后 **逐操作经 `ext4/JBD2` 持久化**，每个文件操作对应各自 `Ext4TxGuard` 事务；若合并中途遭遇运行时 I/O 错误或回读校验失配，内核利用阶段一在 4 MiB 有界预算内采集的内存态 `BeforeImage` 执行**尽力补偿回退**（不声称跨多文件在任意物理掉电瞬间具备单一跨文件原子事务）。

![内存态工作空间引擎（fs/workspace）与双路统一资源账本拓扑](./images/workspace-isolation-arch.svg)

## 第 6 章 执行域事务化资源治理、能力控制与精简网络栈

### 6.1 事务化域归属状态机、分支写租约与跨核孤儿收割

执行域（`kernel/src/agent/domain.rs`）是 VexelOS 串联 CPU、内存、工作空间与进程树的核心对象，全局 `DOMAIN_REGISTRY` 以静态零堆槽位管理最多 64 个执行域（单域 64 成员槽 + 256 收割槽）。为根治建域失败残留与并发竞写分支问题，系统引入严格的**五态事务状态机**（`Creating -> Active -> Closing -> Draining -> Closed`）与 RAII 回滚守卫 `DomainCreateTx`：

1. **四步事务建域与严格逆序回滚**：创建绑定工作空间的执行域按序执行 ① 预留带代次 `Creating` 域槽 → ② 申请分支独占写租约（`checkout::acquire_write_lease`，同一分支第二个写域确定性返回 **`EBUSY`**，并行探索须显式 `wt branch` 分叉）→ ③ 派生 `ToolCall` 子账本并按**共同父级净额语义**改绑存量工作空间页（避免先扣子再退父诱发假 OOM）→ ④ 预分配 `SCHED` 执行域 CPU 记账槽。任一步失败（含 64 域槽满）触发 `DomainCreateTx::drop` 严格按 **4 → 3 → 2 → 1** 逆序撤销，并将 `Arc<SandboxMemAccount>` 析构推迟至 `DOMAIN_REGISTRY` 锁外。
2. **封闭围剿与排空关闭**：`DOMAIN_OP_CLOSE` 先将状态由 `Active` 置为 `Closing` 封锁并发 `sys_fork` 入域（在途新子进程直接落入 `reaping_pids[256]` 标记 `killed(-9)`），随后释锁向 4 核广播 `IPI_RESCHED` 强杀全部成员（含双层 `fork` 脱管孙进程）并 `join` 等待离核；进入 `Draining` 排空延迟引用与退费、冻结 `DomainCpuStats` 与 72B `ExecutionReceipt`（内核独占维护的域统计快照，用户副本可独立读取）、将保留工作空间按净额归还 `Session` 父账本并释放写租约，最终跃迁 `Closed`。

![以执行域为核心的统一资源治理、两层公平调度与跨核收割闭环](./images/execution-domain-arch.svg)

### 6.2 单调纪元 OCC、受 Capsicum 启发能力模式与精简网络栈

- **单调纪元乐观并发控制（OCC）**：通过 `DOMAIN_OP_GET_GEN`、`DOMAIN_OP_WRITE_IF_GEN` 与 `DOMAIN_OP_APPLY_IF_GEN` 及 256 槽零堆 `HostGenTable`（满槽淘汰抬升保守下界 `evicted_floor`），在纪元漂移时确定性拒绝盲写并返回 `ECONFLICT (-117)`；支持 `First-Commit-Wins` 兄弟分支裁决，落败兄弟置位 `RECEIPT_FLAG_CONFLICT_LOST` 并由后台 `wt-trash-gc` 异步回收。
- **受 Capsicum 启发的能力子集（`user/cap.rs`）**：提供不可逆能力模式 `SYS_CAP_ENTER (203)`（永久封禁全局路径返回 `ECAPMODE`，入域或入能力模式自动剥离前台 TTY）、句柄权限单调收窄派生 `SYS_CAP_DERIVE (200)`、跨进程能力 FD 传递 IPC（`SYS_IPC_SEND/RECV`）与 `epoll` 多路复用、以及沿 `CAP_TREE` 级联作废全部后代令牌的 `SYS_CAP_REVOKE (201)`。全部拦截事件写入静态 64 槽零堆安全审计环。
- **精简裸机 TCP/IP 与 `CAP_NET` 单端点白名单（`net/`）**：自主实现零第三方依赖 L2–L4 协议栈（Ethernet、ARP、IPv4、ICMP、UDP/DHCP、DNS 客户端与 16 槽主动连接 TCP 状态机），以纯整数 ChaCha20 CSPRNG 生成 TCP ISN（RFC 6528），全栈收发受支持 PIP 的 `NET_POLL_LOCK` 保护。能力模式下永久封禁 DNS 解析并仅放行授权单一 `IP:Port` 端点，吊销令牌后在 20 ticks 内熔断阻塞中的 TCP 连接。

## 第 7 章 Ring 3 执行环境、9 个同源静态 ELF 与白盒教学 HUD

### 7.1 38 项正交受控系统调用 ABI

双架构通过 `SYSCALL/SYSRET`（`x86_64`）与 `ecall/sret`（`RISC-V 64`）共享精确 **38 项正交系统调用**，全部用户指针经 `uaccess` 严格校验范围与权限：

| 功能分组 | 系统调用号与名称 | 数量 | 核心职责 |
| :--- | :--- | :---: | :--- |
| 基础文件与 I/O | `SYS_READ (0)`、`WRITE (1)`、`OPEN (2)`、`CLOSE (3)`、`STAT (4)`、`PIPE (22)`、`DUP2 (33)`、`UNLINK (87)` | 8 | 流式读写、创建截断、管道与文件描述符重定向 |
| 内存与文件映射 | `SYS_MMAP_ANON (9)`、`MUNMAP (11)`、`MSYNC (26)`、`MMAP_FILE (206)` | 4 | 匿名映射、VMM↔PageCache 共享/私有文件映射与同步 |
| 进程、调度与随机 | `YIELD (24)`、`SLEEP (35)`、`GETPID (39)`、`FORK (57)`、`EXECVE (59)`、`EXIT (60)`、`WAITPID (61)`、`FEXECVE (205)`、`GETRANDOM (223)` | 9 | 进程生命周期、能力 FD 执行与纯整数 ChaCha20 随机源 |
| 能力与沙箱控制 | `CAP_DERIVE (200)`、`CAP_REVOKE (201)`、`CAP_RIGHTS (202)`、`CAP_ENTER (203)`、`SANDBOX_CTL (204)` | 5 | 能力派生吊销、不可逆 `ECAPMODE`、配额、2M 模板与性能/内存账本查询（12 子操作） |
| 工作空间与执行域 | `SYS_WT_CREATE (210)`、`SYS_WT_CTL (211)`、`SYS_AGENT_DOMAIN (212)` | 3 | 14 项工作空间原语与 13 项执行域原语（含 `STATS_V1`、`SET_CPU_WEIGHT`、`SCHED_CTL`） |
| 裸机网络与隔离 | `NET_CONNECT (220)`、`NET_RESOLVE (221)`、`NET_INFO (222)` | 3 | 主动 TCP 连接、DNS 解析与接口遥测，受 `CAP_NET` 约束 |
| 能力 IPC 与事件 | `IPC_PAIR (230)`、`IPC_SEND (231)`、`IPC_RECV (232)`、`EPOLL_CREATE (233)`、`EPOLL_CTL (234)`、`EPOLL_WAIT (235)` | 6 | 跨进程能力 FD 传递消息对与 `epoll` 多路复用 |

### 7.2 9 个双架构同源静态 `W^X` ELF 与 `/bin/sh.elf`

`user/src/` 同时交叉编译产出 `x86_64` 与 `riscv64imac` 两套各 **9 个静态 `ET_EXEC` ELF64** 并打包至 `/boot/initrd.tar`，全部通过 4 KiB 页级 `W^X` 与零 FP/SIMD 审计：

| 二进制路径 | 定位与覆盖子系统 |
| :--- | :--- |
| `/bin/sh.elf` | 零堆交互式 Shell：前台 TTY 控制、多级管道、重定向、普通文件 **4 KiB 读缓冲优化**、`wt` 时间线与输出真实 `on_cpu_cyc` 的 `domrun` |
| `/bin/bench_concurrent.elf` | 并发执行域协调器：真实多进程管道屏障，执行 Exp A（读缓冲）、Exp B（历史缓存）与 Exp D（ELF 只读页共享与配额一致）30 对 ABBA 实测 |
| `/bin/contract_demo.elf` | 执行域与隔离原语端到端验证：透明路由、竞争裁决、层次配额、4 核孤儿收割、72B 回执与 OCC 冲突 |
| `/bin/agent_demo.elf` | 工作空间、能力模式、`.env` 凭据拦截、角色禁提权、2M→4K 裂变与统一配额综合演练 |
| `/bin/swarm_demo.elf` | 多进程 `execve`/`fexecve`、能力 FD 传递 IPC 与 `epoll` 多路复用协同验证 |
| `/bin/mmap_demo.elf` | VMM↔PageCache 共享/私有文件映射、可睡眠缺页读盘、`msync` 落盘与同 Inode `W^X` 反别名 |
| `/bin/net_demo.elf` | Intel `e1000`、`CAP_NET` 单端点白名单、DNS 拦截、HTTP/1.1 通信与 `CAP_REVOKE` 连接熔断 |
| `/bin/bench_syscall.elf` | Ring 3 序列化周期微基准：1000 次 `SYS_GETPID`、`fork` 与 4 页 CoW 缺页 |
| `/bin/hello.elf` | 最小静态页级 `W^X` 双架构启动与退出基线程序 |

### 7.3 开中断四面板白盒教学 HUD

`kernel/src/hud/` 提供按 `F1`–`F4` 切入的实时双架构 GOP 图形遥测界面（刷新率约 5 Hz，支持 1280×800 与 640×480 自适应布局，按 `Esc`/`F5`/`q` 瞬时退出并全量归还临时双缓冲与演示页）。所有遥测数据在获取 `CONSOLE` 锁前按子系统分别锁外采样（各子系统快照独立采集，非同一原子瞬间），渲染与脏矩形提交边界严格保持开中断（提交前后实测 `IF=1`）：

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

### 8.1 评测方法学与跨架构口径纪律

本章全部绝对性能周期均采自 **`x86_64` QEMU 8.2.2 + UEFI/OVMF + KVM（`-cpu host`，AuthenticAMD ~2.494 GHz）**：其中 **Exp A/B/C/D** 采用 `-m 512M` 1 核与 4 核拓扑下的 **30 对交错 ABBA 单因素实验**（`bench-exp-c` 与 `/bin/bench_concurrent.elf`）；核心微基准与 **G1–G5 / 65 场景掉电** 采自 `-m 256M -smp 4` PCI AHCI SATA DMA 配置（`make bench`）。`RISC-V 64` 4 核运行于 TCG 软件模拟，单独汇报功能对等结果，**不与 `x86_64` KVM 绝对周期混比**。原始串口日志完整归档于 [docs/BENCHMARKS.md](./BENCHMARKS.md)。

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

### 8.5 核心微基准、G1–G5 消融与 `RISC-V 64` 功能对等摘要

在 4 核 KVM 256 MiB AHCI DMA 基准套件中：2 MiB 指针追逐较 4 KiB 快 **1.16×**（30 vs 35 cyc/op）；Page Cache 命中率 LRU **60.0%** vs Clock 45.0%；Ring 3 `SYS_GETPID` **118 cyc/call**、CoW 缺页 **51,118 cyc/page**；20-tick 火星探路者 PIP 将等待从 22 ticks 降至 **2 ticks（11.0×）**。五组消融实验精确边界如下：

| 消融组 | 实测核心数值 | 精确口径与边界限定 |
| :--- | :--- | :--- |
| **G1 存储 4 级** | 创建 `625.08M -> 1.56M` cyc（**400×**）；32 层物理页 `542 -> 26`（**21×**，回滚 `30.3k` cyc，盘写 `0`） | 400× 为 `ext4` 全拷贝 vs 内存工作空间创建（显式 `wt_apply` 另耗 33.4 ms）；21× 为重复标签负载下全局 CAS 活跃页口径（整文件 blob 去重） |
| **G2 路径路由** | 内核服务线程队列 `17,659` vs `BranchContext` 直查 **`5,814` cyc/op（3.03×）** | 对照基线为内核服务线程队列 + 双信号量同步往返（非用户态 FUSE 守护进程） |
| **G3 模板与配额** | 4 Worker 独立拷贝 `2,048` 页 vs 共享 2 MiB 模板裂变 **`516` 页** | 顺序构造对照且验证 8 页子账本统一撞限、父账本存活与零泄漏（并发实时物理省帧另见 Exp D） |
| **G4 SMP 锁链** | RR `299.41M` → EEVDF+QoS `74.89M` → +PIP **`36,700` cyc**（P95 `25.01M` ≈ 1 tick） | 两级锁链固定部署于 CPU 0、CPU 1–3 运行背景干扰（跨执行域锁链另见 Exp C3） |
| **G5 孤儿与安全** | 双层 `fork` 孤儿残留 `1 -> 0`（中位 `242.4k` cyc）；Capsicum `<2.5%` 噪声带；`path_class_fence` +26.6k；OCC +2.3k | 4 层叠加完整核验后单次元数据查询维持在 17.3 µs 以内，五项零泄漏全过 |

**`RISC-V 64` 4 核 TCG 功能对等验证**：`make test-smoke-rv64` 在 QEMU `virt` 512 MiB 下全部通过 1 核 RAMDisk 与 4 核 SMP + PCIe ECAM `ich9-ahci`（测后 `e2fsck -fn == 0`）+ PCIe `e1000`（DHCP+HTTP）+ `ramfb` 双缓冲 HUD 全栈测试，9/9 `EM_RISCV` ELF、执行域 CPU 调度与 `Mem & Perf Audit` 均零泄漏通过。

## 第 9 章 零核心侵入五实验双架构教学与正反双向判分体系

### 9.1 零侵入外置补丁与 500 分细粒度设计

借鉴 Pintos 的真实机制实现题与 Nachos 的可重复轨迹验证理念，VexelOS 保持主干代码 100% 完整可运行，将 **5 套每题 100 分（总分 500 分）** 的原理实验以可逆 `exercise.patch` 存放于 `labs/` 目录，每题拆分 5–6 个独立检查点并原生支持 `x86_64` 与 `RISC-V 64` 双架构判分：

| 实验编号与目录 | 分值 | 目标源码与靶点函数 | 细粒度核心检查点与原理覆盖 |
| :--- | :---: | :--- | :--- |
| **Lab 1** · `lab1_dual_arch_hugepage_cow` | 100 | `mm/address_space.rs`：`try_handle_user_page_fault` | 2M→4K 裂变基元、写保护裂变、兄弟隔离省页、先扣后裂与失败退款、零泄漏；对比 x86 四级与 RV64 Sv39 三级页表 |
| **Lab 2** · `lab2_domain_cpu_sched` | 100 | `sched/eevdf.rs`：`settle_domain_runtime_ex`、`pick_next_domain`；`sync/rt_mutex.rs`：`pip_enabled`/`set_pip_enabled` | 真实 on-CPU 记账、单核 `A1/B8` 等权与 `1:3` 权重、`fork` 份额不变、防囤积/同刻/倒退容错、跨域 PIP 与零泄漏 |
| **Lab 3** · `lab3_ext4_jbd2_recovery` | 100 | `fs/ext4/jbd2.rs`：`Ext4Inner::replay_journal`（Pass 2） | 日志识别、TxGuard 安全、65 场景掉电零损坏（撤销支配 `seq_le` + 魔数反转义）、外层 `e2fsck -fn == 0` |
| **Lab 4** · `lab4_workspace_cache` | 100 | `fs/workspace/{cas,policy,history}.rs`：`put_write_buffer`、`is_secret_segment`、`unique_cas_pages` | 整文件 SHA-256 锁外释页去重、Secret 零信任围栏、历史唯一页数缓存黄金零误差、稳态全扫 `== 0` 定量门禁与零泄漏 |
| **Lab 5** · `lab5_domain_mem_quota` | 100 | `mm/address_space.rs`：`try_charge_common_inner`；`agent/domain.rs`：`DomainCreateTx::drop` | 子/父配额约束、统一计费与独占写租约、父拒原子回滚（`Session=8/A=6/B=6`）、槽满 4→3→2→1 逆序撤销与 ELF 共享观测 |

### 9.2 源码新鲜度防假绿与 `make check-solutions` 正反双向验证

零外部依赖的 Python 3 双架构判分器 `scripts/grade-labs.py` 贯通 `--list / --prepare / --lab / --arch / --restore` 闭环，内置源码新鲜度检测（`iso_needs_rebuild`）与 `PASS / FAIL / BLOCKED` 三态归因。进一步通过 **`make check-solutions`** 在隔离临时工作副本中自动执行双向门禁：首先验证完整参考实现达成 **5/5 题 500/500 PASS**，随后逐一注入 5 份 `exercise.patch` 挖空桩代码并重编验证 **5/5 题确定性 FAIL**，从工程流程上杜绝“无论改不改都通过”的假绿判分漏洞。详细实验指导书与排障阶梯见 [docs/TEACHING_MANUAL.md](./TEACHING_MANUAL.md)。

## 第 10 章 系统局限、演进路线、合规治理与参考文献

### 10.1 客观工程边界与后续演进方向

1. **存储与工作空间持久化边界**：`ext4` 实现与 `e2fsck -fn` 互认的 Extent + JBD2 物理块 WAL 核心读写子集（不含 `delalloc`、`htree` 分裂与 `xattr`）；工作空间 `fs/workspace` 定位为内存态覆盖层，重启即清空，合并为文件级三路冲突预检后逐操作落盘并辅以 4 MiB RAM 前像尽力补偿。后续可引入跨文件提交日志提升多文件掉电原子性。
2. **调度器与多核扩展边界**：核心锁序表为人工约定而非运行时 lockdep；全局 `SCHED` 锁与 100 Hz 固定节拍在超订短任务场景下（如 Exp D 4 核 $N=4$）会产生节拍量化抖动。后续可演进至每核就绪队列、Tickless 高精度单次定时器与硬 CPU 带宽配额（Q/P）。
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
