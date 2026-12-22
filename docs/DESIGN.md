# VexelOS 系统设计文档

> **项目名称**：VexelOS v0.7.0 — 基于 `no_std` Rust 的 x86_64 多核白盒教学操作系统内核  
> **参赛信息**：2026 全国大学生计算机系统能力大赛 · 操作系统设计赛 · 华东区域赛 · OS 原理赛道（26OS_HDK · 队伍 ID：T2026102699913644）  
> **构建基线**：Rust Edition 2024（nightly-2026-12-08，强制 `cargo build --locked`，单一直接外部依赖 `limine 0.5.0`）  
> **生产镜像**：`build/vexel-os.iso`（15,165,440 字节，SHA-256 e97b163074741b857525011a85ba1405f875f50072cb1ce4a656d30c3945ddb0）  
> **开源协议**：文档与插图采用 [CC BY-SA 4.0](./LICENSE-DOCS.md) · 源代码采用 [MIT License](../LICENSE) · 第三方声明见 [THIRD_PARTY.md](./THIRD_PARTY.md)

## 目录

- [第 1 章 总体定位、威胁模型与分层架构](#第-1-章-总体定位威胁模型与分层架构)
- [第 2 章 多核启动、硬件抽象与零 VirtIO 驱动栈](#第-2-章-多核启动硬件抽象与零-virtio-驱动栈)
- [第 3 章 物理与虚拟内存管理、大页裂变与统一文件映射](#第-3-章-物理与虚拟内存管理大页裂变与统一文件映射)
- [第 4 章 多核并发调度与跨核传递性实时同步](#第-4-章-多核并发调度与跨核传递性实时同步)
- [第 5 章 持久化存储底座与内存态页级 CAS 事务工作区（fs/layerfs）](#第-5-章-持久化存储底座与内存态页级-cas-事务工作区fslayerfs)
- [第 6 章 并发沙箱内核隔离原语、能力控制与精简网络栈](#第-6-章-并发沙箱内核隔离原语能力控制与精简网络栈)
- [第 7 章 Ring 3 用户态执行环境与白盒教学 HUD](#第-7-章-ring-3-用户态执行环境与白盒教学-hud)
- [第 8 章 定量性能评测与 5 组单因素消融深度剖析](#第-8-章-定量性能评测与-5-组单因素消融深度剖析)
- [第 9 章 零侵入四实验教学与自动判分体系](#第-9-章-零侵入四实验教学与自动判分体系)
- [第 10 章 系统局限、演进路线、合规治理与参考文献](#第-10-章-系统局限演进路线合规治理与参考文献)

## 第 1 章 总体定位、威胁模型与分层架构

### 1.1 问题背景与设计权衡

VexelOS 首先是一套从零自主实现的 x86_64 多核通用教学操作系统内核（全仓 142 个 Rust 源文件、84,268 行 `no_std` 代码，单一直接外部依赖 `limine 0.5.0`），其主体工程量立足于扎实的操作系统核心底座：其一，BIOS/UEFI 双模引导、4 核 APIC SMP、两阶段跨核栈切换与零 VirtIO 真实硬件栈（PCI AHCI SATA DMA、Intel e1000、PAT WC 2D 脏矩形 GOP、加固 i8042）；其二，Buddy/SLUB 物理内存管理、4K/2M 混合分页、`2M→4K` 在线写时裂变、PCID 以及 VMM ↔ Page Cache 零拷贝共享文件 `mmap`；其三，多核抢占调度与跨核传递性 `RtMutex` 优先级继承；其四，与宿主机 `e2fsck -fn` 互认的 ext4 Extent 与 JBD2 物理块预写日志及 65 点掉电撕裂恢复。

在此扎实的多核 OS 底座之上，VexelOS 选择并发 AI Agent 沙箱执行作为核心系统负载场景。现代 Agent 工作流在数秒内高频派生并行探索子进程，反复执行代码修改、编译试错、快照回滚与差异合并。通用系统上借助 git worktree、fuse-overlayfs、cgroups 与容器脚本在外围拼接的方案，在内核边界上暴露出四类结构性开销与治理痛点：

1. **目录全量拷贝放大与用户态 FUSE 切换开销**：基于目录拷贝的工作区在高频建分支与回滚时引发严重磁盘写放大；用户态 FUSE 叠加层则为每次元数据查找与读写付出多次跨地址空间切换，且难以在单一强制边界内区分源码、可共享编译缓存与敏感凭据。
2. **虚拟内存与文件写缓冲分账诱发连坐 OOM**：受限内存虚拟机内并行运行多个工具进程时，若用户态虚拟内存与工作区写缓冲各自独立记账，单个失控子进程可通过任一通道挤爆物理页帧并连累父会话崩溃。
3. **多核控制面尾延迟与跨核孤儿进程逃逸**：交互型控制面、计算型 Worker 与后台回收线程共享多核与内核锁。缺乏跨核传递性优先级继承时，多锁链反转会令控制面停顿数十个时钟节拍；而工具子进程经双层 fork 派生的脱管孙进程会脱离直系父进程监管长期滞留远端核心。
4. **内核教学的黑盒与脱节困境**：传统课程内核多停留在单核内存盘与串口日志阶段，学生难以在真实多核平台上直观观察大页裂变、JBD2 崩溃恢复与能力隔离的动态协同。

在架构定型阶段，我们在两条工程路线间做了明确权衡：路线 A 是实现重型 Linux ABI 兼容层并在用户态运行 FUSE 文件服务，虽便于复用既有工具链，却会把文件系统视图、资源配额与进程收割治理重新切碎在用户态胶水层并大幅膨胀内核攻击面；路线 B 则是定义 38 项精简正交受控系统调用，在既有 x86_64 多核底座之上将四项经典操作系统机制——**进程级工作区挂载视图、层次化内存与脏页联合资源容器、跨核进程组强制孤儿收割与审计回执、单调纪元乐观并发控制**——直接内建于 Ring 0。消融实测表明，Ring 0 分支直达路由比跨任务 IPC 文件服务快 3.03 倍，且全部并发锁序与安全不变量均可人工审阅并由自动化门禁闭环核验。

### 1.2 多租户 Agent 沙箱威胁模型与信任边界

VexelOS 明确界定系统信任边界：底层硬件平台、UEFI/BIOS 固件、Limine 引导器以及 Ring 0 内核代码共同构成可信计算基（TCB）；协调者（Coordinator）负责创建工作区、设置配额与审查合并；而任意被派发至 Ring 3 工具子域执行的代码及其动态派生的子孙进程，均被视为**不可信或潜在失控实体**。

针对 AI Agent 并发沙箱的五类典型威胁，内核提供不可绕过的确定性防线：

| 威胁向量 | 攻击或失控行为模型 | 内核级防线与确定性响应 |
| :--- | :--- | :--- |
| 凭据读取与路径逃逸 | 沙箱进程尝试读取 `.env`、`.ssh`、`*.key`，或利用 `..` 穿越访问宿主机主树与其他分支 | Layer 0 五级单调路径分类硬拦截返回 EACCES；`BranchContext` 路径规范化阻断越界并递增 `sec_denies` |
| 内存与临时文件耗尽 | 恶意或死循环 Worker 通过匿名映射、CoW 写入或疯狂创建工作区文件挤爆宿主机物理内存 | `SandboxMemAccount` 双路统一硬配额按子账本至父账本原子扣费，超限返回 ENOMEM，父会话零连坐 |
| 权限提升与全局路径逃逸 | 工具子进程试图自我提权至 Coordinator 调度等级，或进入能力模式后继续打开全局路径 | `AgentRole` 强制单调只降不升；`SYS_CAP_ENTER` 不可逆锁死全局路径返回 ECAPMODE，入域自动剥离前台 TTY |
| 孤儿进程驻留与盲写覆盖 | 子进程通过双层 fork 遗留常驻后台孙进程；多个并发分支在不知情的情况下相互覆盖源码 | `AgentDomain` 封锁新入域并经 `IPI_RESCHED` 跨 4 核围剿收割；单调纪元 OCC 与三路合并返回 ECONFLICT |
| 侧信道残留与非法网络外泄 | 释放后的敏感页明文残留被相邻沙箱复用读取；沙箱进程经 DNS 隧道或非授权 IP 外传数据 | `PG_ZERO_ON_FREE` 归还前标量清零，永久禁用 x87/SSE/AVX；`CAP_NET` 禁 DNS 并仅放行单端点，吊销即时熔断 |

### 1.3 四层模块化架构与全内核 14 级无环锁序

VexelOS 自底向上划分为严格无环的四层模块化架构。上层模块仅通过清晰接口调用下层服务，绝不产生跨层循环依赖。跨层控制流、数据流与硬件中断路由如下图所示：

![VexelOS 四层模块化多核内核总体架构与跨层控制数据流](./images/vexelos-arch.svg)

多核操作系统中最棘手的缺陷往往源于隐蔽的 ABBA 锁序环与持关中断自旋锁睡眠。为此，VexelOS 对全内核所有静态锁建立了严格的 **14 级单向偏序**。任意代码路径只允许从较小层级向较大层级嵌套持锁，严禁反向获取；遇到确需逆向通知的场景，一律采用“短锁拷贝快照 → 释放当前锁 → 在开中断任务态执行阻塞 I/O 或入队单向延迟排空队列”的解耦模式。

| 层级 | 锁标识符与源码位置 | 锁原语类型 | 保护对象 | 持锁禁令与跨层约束 |
| :---: | :--- | :--- | :--- | :--- |
| L1 | `APPLY_LOCK`（`fs/layerfs/merge.rs`） | `TaskMutex` | 串行化三路合并与 ext4 落盘 | 仅任务上下文可获取；全核最外层合并门禁 |
| L2 | `REGISTRY`（`fs/layerfs/mod.rs`） | `TaskMutex` | 64 槽工作区 `CheckoutRegistry` | 可向下调用 VFS 与 ext4 锁；严禁在任何自旋锁内获取 |
| L3 | `Ext4Fs::inner` / `PAGE_CACHE_IO`（`fs/ext4/`、`fs/page_cache.rs`） | `TaskMutex` | ext4 元数据事务与磁盘块 I/O 串行化 | 可睡眠等待磁盘 DMA；严禁持此锁反向申请 L1/L2 |
| L4 | `CONSOLE`（`console.rs`） | `TaskMutex` | GOP 双缓冲帧缓冲与字符终端状态 | 所有 HUD 遥测快照必须在获 `CONSOLE` 前锁外采集 |
| L5 | `NET_POLL_LOCK`（`net/mod.rs`） | `RtMutex` | 4 核网络收发轮询与协议栈串行化 | 支持传递性 PIP；仅向下调用 `TCP_TABLE` 与 `E1000` |
| L6 | `CHANNEL_LOCKS`（`drivers/ata.rs`）与 AHCI 端口锁 | `TaskMutex` | 块设备底层通道 DMA / PIO 命令提交 | 仅向下访问寄存器与底层物理帧分配 |
| L7 | `AddressSpace` / `UserProcess` 锁（`mm/address_space.rs`、`user/`） | `IrqSpinLock` | 单进程 VMA、PML4、FD 表与配额指针 | 文件缺页阻塞读盘前必须先释锁；禁止持锁调用 VFS |
| L8 | `PAGE_CACHE` / `MOUNTS`（`fs/page_cache.rs`、`fs/vfs.rs`） | `IrqSpinLock` | 1024 桶缓存索引表与全局挂载表 | 磁盘读写在锁外执行；解钉单向入 `DEFERRED_MMAP_UNPINS` |
| L9 | `CAP_TREE`（`user/cap.rs`） | `IrqSpinLock` | 全局能力派生树与级联吊销索引 | 绝不持锁调阻塞 I/O 或 `REGISTRY`；摘除条目在释锁后析构 |
| L10 | `SCHED`（`sched/mod.rs`） | `IrqSpinLock` | 4 核运行队列、任务表与 PI 等待图 | 锁内零堆扩容；仅向下获取 `DOMAIN_REGISTRY`、`TRACE_RING`、`SEM_INNER`、`EXIT_TABLE` |
| L11 | `VMM_LOCK` / `PCID_ALLOC` / `KERNEL_VMAS`（`mm/vmm/`、`mm/vma.rs`） | `IrqSpinLock` | 内核页表修改、PCID 世代与内核 VMA 表 | 仅向下调用 `BUDDY` 分配中间页表帧 |
| L12 | `CAS_STORE` / `HOST_CHANGE_LOG` / `HOST_GEN_TABLE` / `TRASH_QUEUE`（`fs/layerfs/`） | `IrqSpinLock` | CAS 哈希表、围栏日志与 256 槽纪元表 | `CAS_STORE` 内严禁算 SHA-256 或调用 `buddy::free_frame` |
| L13 | `SLUB` → `BUDDY` → `DEFERRED_REF_RELEASES`（`mm/slub.rs`、`mm/buddy.rs`） | `IrqSpinLock` | Slab 缓存、伙伴帧池与一阶延迟释放队列 | 严格单向获取，绝不允许 Buddy 反向调用 SLUB |
| L14 | 叶级终端与诊断锁：`DOMAIN_REGISTRY`、`DEFERRED_VM_REFUNDS`、`ACCOUNT_REGISTRY`、`TRACE_RING`、`AUDIT_RING`、`TCP_TABLE`、`E1000`、`PS2`、`TTY_STATE`、`IOAPIC_LOCK`、`PCI_LOCK`、`CSPRNG`、`SERIAL_LOCK` | `IrqSpinLock` | 64 域/256 PID 映射、二阶延迟退费、审计/轨迹环与硬件寄存器 | 纯叶级锁，互相不嵌套且绝不反向获取 `SCHED` 或 `REGISTRY`，持锁期间零堆分配 |

### 1.4 源码规模与极简依赖分布

全仓采用 `cargo build --locked` 离线构建，零编译警告，总计 **142 个 Rust 源文件、84,268 行代码**（`kernel/` 129 文件 78,067 行，`user/` 13 文件 6,201 行，含 2 个 `build.rs` 共 16 行），全仓仅保留单一直接外部依赖 `limine 0.5.0` 及其传递依赖 `bitflags 2.13.2`：

| 子系统目录 | 文件数 | 代码行数 | 核心职责 |
| :--- | ---: | ---: | :--- |
| `kernel/src/arch/` | 12 | 5,272 | Per-CPU、ACPI MADT、xAPIC/IOAPIC、IPI Shootdown、GDT/TSS/IST1-3、256 项 IDT、SYSCALL |
| `kernel/src/mm/` | 9 | 8,774 | Buddy、SLUB、`PG_ZERO_ON_FREE`、4K/2M VMM、VMA、`AddressSpace`、统一配额与文件 mmap |
| `kernel/src/sched/` 与 `sync/` | 15 | 6,694 | 4 核两阶段切换、EEVDF/MLFQ/RR、三级 `AgentRole` QoS、Ticket `IrqSpinLock`、传递性 PIP |
| `kernel/src/drivers/` | 8 | 5,342 | PCI、AHCI SATA DMA、ATA PIO、块设备层、Intel e1000、加固 i8042 PS/2、交互式 TTY |
| `kernel/src/fs/` | 20 | 12,953 | 统一 VFS、1024 桶零堆 Page Cache、InitRD、`/proc`、ext4+JBD2 核心子集（5,166 行）、内存态工作区层 `fs/layerfs`（3,877 行） |
| `kernel/src/agent/` 与 `user/` | 18 | 9,672 | 沙箱隔离原语、38 项系统调用、静态 W^X ELF64 加载器、受 Capsicum 启发能力控制、Cap-FD IPC 与 epoll |
| `kernel/src/net/` | 9 | 3,202 | 精简零依赖 L2–L4 TCP/IP、ChaCha20 ISN、`NET_POLL_LOCK` PIP 与 `CAP_NET` 单端点隔离 |
| `kernel/src/hud/` 与顶层 | 12 | 7,760 | IF=1 四面板 GOP 教学 HUD（2,812 行）、引导入口、GOP 双缓冲控制台、串口与内核运维命令台 |
| `kernel/src/verify/` | 25 | 18,390 | 全栈内核自检回归、序列化 RDTSC 核心微基准、5 组单因素消融与子系统演示驱动 |
| `user/src/` 与 `build.rs` | 14 | 6,209 | 零依赖 Ring 3 系统调用库（1,207 行）、8 个静态 W^X ELF（含 `/bin/sh.elf` 2,330 行）与构建脚本 |
| **全仓 Rust 合计** | **142** | **84,268** | **单一直接外部依赖 `limine 0.5.0`，零第三方算法库** |

## 第 2 章 多核启动、硬件抽象与零 VirtIO 驱动栈

### 2.1 双模引导、Per-CPU 布局与 AP 启动握手

为兼顾传统 PC 固件、现代 UEFI 主板与主流虚拟化平台，`scripts/build-iso.sh` 使用锁定版本 Limine v9.6.7 与 xorriso 生成内置 Legacy BIOS 与 UEFI 双 El Torito 引导项的单一混合 ISO。内核入口基于 Limine Base Revision 3 解析 HHDM 映射偏移（0xffff_8000_0000_0000）、高半核加载基址（0xffff_ffff_8000_0000）、全量物理内存图与 GOP 帧缓冲描述符。

在 SMP 架构中，为了使中断处理、系统调用入口与自旋锁嵌套计数完全脱离全局锁竞争，每颗逻辑处理器通过 IA32_GS_BASE 绑定到静态数组 `PER_CPU[MAX_CPUS]` 中 64 字节缓存行对齐的 `PerCpu` 实例，彻底消除跨核伪共享。其前 4 个字段的偏移通过编译期 `const` 断言与 `arch/syscall.rs` 裸汇编中的 `gs:[0x00]` / `gs:[0x08]` 严格对齐：

```rust
#[repr(C, align(64))]
pub struct PerCpu {
    pub kernel_rsp0: u64,                  // +0x00: 活跃任务内核栈顶（同步 TSS.rsp0）
    pub user_rsp_tmp: u64,                 // +0x08: SYSCALL 入口用户态 RSP 暂存槽
    pub self_ptr: u64,                     // +0x10: 指向本 PerCpu 的自引用虚拟地址
    pub cpu_id: u32,                       // +0x18: 逻辑核号（BSP = 0, AP = 1..MAX_CPUS）
    pub lapic_id: u32,                     // +0x1c: 硬件 Local APIC ID
    pub irq_disable_depth: AtomicUsize,    // +0x20: 本核关中断嵌套深度
    pub outermost_irq_enabled: AtomicBool, // +0x28: 最外层入锁前的 RFLAGS.IF
    pub online: AtomicBool,                // +0x29: AP 上线完成标志（SeqCst 发布）
    pub in_irq: AtomicBool,                // +0x2a: 中断上下文标记
    pub need_resched: AtomicBool,          // +0x2b: IPI_RESCHED 置位重调度请求
    _pad0: u32,                            // +0x2c: 显式 4B 对齐填充
    pub current_tid: AtomicU32,            // +0x30: 当前运行任务 TID
    _pad1: u32,                            // +0x34: 显式 4B 对齐填充
    pub lapic_ticks: AtomicU64,            // +0x38: 100 Hz LAPIC 定时器滴答
    pub ipi_tlb_count: AtomicU64,          // +0x40: 跨核 TLB Shootdown IPI 计数
    pub ipi_resched_count: AtomicU64,      // +0x48: 重调度 IPI 计数
    pub tlb_ack_seq: AtomicU64,            // +0x50: 最近确认的 TLB Shootdown 序列号
    pub active_pml4_phys: AtomicU64,       // +0x58: 当前激活的 PML4 物理基址缓存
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

引导处理器（BSP）解析 ACPI MADT 表枚举全部逻辑处理器与 IOAPIC 后，为每颗核心独立分配 GDT、TSS 以及三个硬件异常专用栈：双重故障绑定 IST1、不可屏蔽中断绑定 IST2、机器检查异常绑定 IST3，每条异常栈均配置 4 KiB 未映射 Guard Page 与 16 KiB 不可执行读写栈，避免内核栈溢出引发静默内存踩踏。应用处理器（AP）进入 `ap_rust_main` 后，先以 SeqCst 内存序同步全局 `tlb_ack_seq` 并登记本地页表基址，再发布 `online = true`，消除 AP 刚上线尚未开中断时漏收 BSP 页表失效 IPI 的竞态空窗。全核统一开启 IA32_EFER.NXE、CR0.WP、CR4.PGE 与 CR4.SMEP，同时永久置位 CR0.MP/EM/TS 禁止内核与未授权用户态触碰 x87/SSE/AVX 寄存器，从硬件层面杜绝浮点与向量状态侧信道。

### 2.2 公平 Ticket 自旋锁与防死锁 IPI TLB Shootdown

在多核内核中，普通测试并置位自旋锁在高竞争下会导致核间饥饿，而关中断自旋锁更潜藏经典的 ABBA 跨核活锁风险：核 A 持有 `VMM_LOCK` 修改页表后发起跨核 TLB Shootdown IPI 并忙等核 B 确认；同一瞬间核 B 处于关中断状态正在自旋等待核 A 释放 `VMM_LOCK` 或下游锁，因 IF=0 无法响应向量 0xF0 中断，双核永久僵死。

VexelOS 在 `kernel/src/sync/spinlock.rs` 中将全部内核自旋锁实现为 FIFO 公平 Ticket `IrqSpinLock<T>`，并在自旋等待循环内嵌入跨核 TLB Shootdown 轮询函数 `arch::smp::poll_pending_tlb_shootdown()`：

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
        // 即使本地 IF=0 自旋等锁，仍主动消费待处理的跨核刷页请求，根除 ABBA 活锁
        arch::smp::poll_pending_tlb_shootdown();
        core::hint::spin_loop();
    }
}
```

该机制的工作原理十分清晰：当核 B 在关中断状态下自旋等待任何锁时，每次循环都会检查全局 Shootdown 请求序列号是否领先于本核 `tlb_ack_seq`。若发现未消费的刷页请求，核 B 立即在本地执行 `invlpg` 或按需重载 CR3 并原子递增 `tlb_ack_seq`，令核 A 的同步屏障瞬间解除；随后核 A 释放锁，核 B 按 FIFO 票据顺序公平进入临界区。每核的关中断嵌套深度与最外层中断状态独立保存在 `PerCpu` 中，仅在嵌套深度归零时恢复 RFLAGS.IF；守卫类型 `IrqSpinLockGuard` 显式标记为 `!Send + !Sync`，在编译期防止锁守卫跨线程转移。

### 2.3 零 VirtIO 存储与网络硬件驱动栈

为了在不依赖 QEMU 专有 VirtIO 设备的前提下获得真实硬件吞吐并直接兼容 VMware 与标准 x86_64 PC，VexelOS 全栈采用标准 PCI 原生硬件驱动：

1. **PCI AHCI SATA DMA（`drivers/ahci.rs`）**：内核扫描 PCI 配置空间枚举 Class 0x01 / Subclass 0x06 的 AHCI 主机总线适配器，映射 ABAR 寄存器前先向 Buddy 物理内存图校验是否存在常规 RAM 重叠，若发现启动内存图曾发生截断则按 fail-closed 原则拒绝映射，随后以强序非缓存 UC 属性建立 MMIO 映射。每个活跃端口初始化命令列表、接收 FIS 区与命令表，通过 PRDT 物理散射聚集列表直接将 4 KiB 对齐物理帧提交给 HBA 执行零拷贝 DMA 读写。中断路由优先配置 32/64 位 MSI，硬件不支持时平滑回落至 IOAPIC INTx；当平台未挂载 SATA 控制器时，统一块设备抽象自动降级至 ATA PIO 或 Limine 模块 RAMDisk，保证任意虚拟化或裸机环境均可平稳启动。
2. **Intel e1000 硬件中断网卡（`drivers/e1000.rs`）**：原生同时匹配 QEMU 82540EM（PCI 8086:100E）与 VMware 82545EM（PCI 8086:100F），分配 32×2048 B 收发 DMA 描述符环并接入 IOAPIC 硬件中断。网卡初始化阶段解析 MAC 地址并使能链路状态与收包中断；针对内核 16 KiB 固定栈空间约束，收包路径通过静态 `.bss` 1536 B 租借缓冲中转以太网帧，将驱动中断处理栈帧严格压缩在 200 字节以内；无网卡环境则静默降级跳过初始化，不影响内核其他子系统运行。

### 2.4 GOP PAT WC 双缓冲、2D 脏矩形刷屏与外设加固

高分辨率 GOP 线性帧缓冲（例如 1280×800×32bpp，单帧约 4 MiB）若按默认 UC 属性逐像素写入 MMIO，不仅滚屏延迟极高，还会产生明显的撕裂闪烁。VexelOS 在显示与外设路径实施了三项针对性工程加固：

- **IA32_PAT Write-Combining 重映射**：启动期探测 CPU PAT 能力并将帧缓冲物理页重映射为 WC 写合并属性，使连续像素写入由 CPU 写合并缓冲聚合成突发总线事务。
- **最高 16 MiB 分片 `ScanlineBuffer` 与 2D 脏矩形局部刷屏**：考虑到 256–512 MiB 内存下连续申请数兆字节大块易受碎片制约，`fb.rs` 与 `console.rs` 将离屏双缓冲按扫描行切分为单片不超过 1 MiB、总上限 16 MiB 的物理页片，同时维护当前批次的最小包围脏矩形。提交阶段仅对脏矩形区间内的扫描行执行 8 字节对齐标量 64-bit MMIO 写入，将单字符终端回显的 MMIO 传输量从整行 92 KiB 压缩至 576 B（**160× 降幅**），且全程保持零 SIMD 指令。
- **i8042 键鼠隔离与 COM1 浮空熔断**：`drivers/ps2.rs` 初始化阶段向辅口发送 `0xD4 -> 0xF5` 禁止 PS/2 鼠标主动上报，并注册 IOAPIC IRQ12（向量 0x2C）兜底排空状态寄存器 bit 5 标记的辅口字节，配合 100 Hz 轮询防控制器状态机卡死。串口驱动 `serial.rs` 探测 COM1（0x3F8）线路状态，遇到 0xFF 浮空总线直接跳过，运行期连续 8 次发送超时自动熔断，确保无串口虚拟机绝不阻塞启动。

## 第 3 章 物理与虚拟内存管理、大页裂变与统一文件映射

### 3.1 Buddy、SLUB、`PageMeta` 布局与确定性释放清零

物理页帧伙伴系统 `kernel/src/mm/buddy.rs` 管理 Order 0 至 10（4 KiB 至 4 MiB）连续物理块，为每页常规 RAM 维护紧凑的 20 字节 `PageMeta` 描述符。通过合理复用状态字段，该结构同时支撑 Buddy 侵入式空闲双向链、SLUB 对象分配、CoW 页引用计数以及跨进程 VM 配额归还：

```rust
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct PageMeta {
    pub prev: u32,          // Free/Slab 时为前驱 PFN；PG_VM_QUOTA_CHARGED 时记录归属 account_id
    pub next: u32,          // 侵入式双向链表后继 PFN（PFN_NONE = u32::MAX）
    pub refcount: u32,      // 物理帧引用计数（支撑 fork CoW、共享 2M 模板与 PageCache 钉扎）
    pub slab_freelist: u16, // SLUB 页内首个空闲对象字节偏移（0..4096）
    pub slab_inuse: u16,    // SLUB 页内活跃已分配对象计数
    pub state: PageState,   // Reserved=0, Free=1, Tail=2, Allocated=3, Slab=4
    pub order: u8,          // 伙伴块阶数（0..=10）
    pub slab_cache: u8,     // SLUB 缓存档位（0..8，对应 kmalloc-16..2048）
    pub flags: u8,          // bit0=PG_USABLE, bit1=PG_ZERO_ON_FREE, bit2=PG_VM_QUOTA_CHARGED
}
```

Linux 风格 SLUB 内核堆（`mm/slub.rs`）提供 `kmalloc-16` 至 `kmalloc-2048` 共 8 档固定尺寸缓存，大于 2 KiB 的请求直通 Buddy，空 Slab 立即归还 Buddy 以降低长期内存占用。面向多租户沙箱安全需求，所有用户私有页、CoW 敏感页、`/wt` 私有映射页以及 LayerFS CAS 数据页均标记 `PG_ZERO_ON_FREE`：页引用计数归零归还 Buddy 空闲链前强制执行 4096 字节标量清零，实测单页增量仅 325 周期，彻底杜绝跨沙箱内存明文残留。

### 3.2 PCID 世代管理与 2 MiB 至 4 KiB 在线写时裂变协议

虚拟内存子系统支持 4 KiB 四级分页与 2 MiB 三级大页（PD.PS=1）混合映射，并在 CPU 支持 PCID 时启用 12 位地址空间标识符分配器，在未暴露 PCID 的虚拟化环境中则自动回落至标准 CR3 全刷切换。

多个并发 AI Agent Worker 常共享相同的只读运行时依赖镜像。若为每个 Worker 复制独立 4 KiB 副本，4 个 Worker 仅映射单个 2 MiB 模板就需要 2,048 页。VexelOS 允许多个沙箱共享同一只读 2 MiB 大页享受大页 TLB 覆盖；当任意 Worker 首次写入该区域触发写保护缺页异常（#PF）时，`mm/address_space.rs` 与 `mm/vmm/fault.rs` 按严格 5 步原子协议完成在线裂变：

```text
Step 1 [配额预扣]: 在分配任何页表帧之前，先核验 resident_pages 上限并调用
                   mem_account.try_charge_vm_from_pf(1)。若延迟退费队列非空则返回 Retry；
                   若真实超限则计入 quota_hits 并返回 QuotaExceeded(-12)。
Step 2 [属性迁移]: 非阻塞尝试获取 VMM_LOCK 与 1 个 Buddy 零页帧作为新 4 KiB PT 页表。
                   从旧 2 MiB PDE 提取物理基址及 PRESENT|USER|WT|NC|ACCESSED|DIRTY|NX 属性，
                   强制剥离 WRITABLE 与 GLOBAL，并将 PDE bit 12 (PAT) 精确迁移至 PTE bit 7。
Step 3 [填充 512 项]: 向新 PT 连续写入 512 个指向原 2 MiB 连续物理页的只读 4 KiB PTE，
                   保证裂变完成瞬间其余未修改的 511 页仍零拷贝只读共享。
Step 4 [原子发布]: 执行 fence(Ordering::Release)，再通过 AtomicU64::store(..., Release)
                   将新 PT 物理地址写入原 PDE，清除 PS 位完成 3 级向 4 级页表的无损切换。
Step 5 [跨核同步]: 失效受影响 PCID 与本地 TLB，随后向全核广播 tlb_shootdown_range(pml4, base, 512)；
                   若 Step 2-4 任一环节失败（LockContended 或 OOM），立即调用 release_vm(1) 回滚预扣配额。
                   裂变成功后转入标准 4 KiB CoW 路径，仅私有化拷贝触发写入的 1 个 4 KiB 故障页。
```

通过这一协议，单页写入的物理内存扩展量从整块 2,048 KiB 压缩至 4 KiB（**512× 节省**），同时保证 4 核并发读取同一大页的其他线程不会观察到撕裂的页表项或丢失 NX/PAT 内存属性。

### 3.3 两级统一硬配额与两级延迟退费不变量 $I_{\text{pending}}$

如果虚拟内存与工作区文件写缓冲分账管理，失控沙箱就能绕过单一限制拖垮整机。VexelOS 在 `mm/address_space.rs` 与 `agent/quota.rs` 中设计了无锁层次账本 `SandboxMemAccount`，将用户态虚拟内存页与 LayerFS 工作区物理页统一汇入同一笔硬配额，并严格限定为 Session 至 ToolCall 两级层次结构（强制要求子账本上限不超过父账本上限，且禁止第三级嵌套）：

```rust
pub struct SandboxMemAccount {
    account_id: u32,
    parent: Option<Arc<SandboxMemAccount>>, // None = Session 父账本, Some = ToolCall 子账本
    quota_pages: AtomicU32,                 // 硬上限页数（用户态仅允许单调收紧，禁止放宽）
    used_pages: AtomicU32,                  // 统一总占用 = vm_pages + wt_mem_pages
    peak_pages: AtomicU32,                  // 生命周期峰值占用（供 72B ExecutionReceipt 采集）
    vm_pages: AtomicU32,                    // 匿名页、CoW 私有页、裂变页与 mmap 页计数
    wt_mem_pages: AtomicU32,                // LayerFS 脏写缓冲与历史提交去重页计数
    quota_hits: AtomicU64,                  // 真实触顶拦截次数（写入安全审计环）
}
```

每次内存扣费均严格沿 `child -> parent` 顺序执行无锁原子 CAS 递增：只要子账本或父账本任一越界，立即回滚已扣减层并返回 ENOMEM，确保失控子域自我熔断而父会话 100% 存活。

在 4 核并发环境下，CoW 页表拆解与进程析构释放物理页帧往往处于 `VMM_LOCK` 或 `AddressSpace` 自旋锁临界区内。按照第 1 章 14 级锁序，此时绝不允许反向获取 `ACCOUNT_REGISTRY` 锁去退还跨进程共享页的 VM 配额，因此内核在页帧释放至配额归还之间引入了两级延迟退费队列：
- **一阶队列**：`buddy::DEFERRED_REF_RELEASES`，缓存在受限锁内待递减引用计数并释放的物理帧，由原子计数 $R_1 = \text{DEFERRED\_REF\_RESERVED}$ 追踪在途与排队总数；
- **二阶队列**：`address_space::DEFERRED_VM_REFUNDS`（512 槽定长数组），缓存物理帧已归零但因锁争用暂未退还目标账本的 `(account_id, pages)` 记录，由原子计数 $R_2 = \text{DEFERRED\_VM\_REFUND\_RESERVED}$ 追踪已预留与排队总数。

在紧配额场景（例如子域限额 8 页、已用 8 页）下，若核 A 将某笔退费从一阶队列移交至二阶队列时先减 $R_1$ 再增 $R_2$，核 B 恰好在两步之间的纳秒级窗口内检查配额，就会同时看到 $R_1 = 0$ 且 $R_2 = 0$，从而触发假阳性 ENOMEM 误杀。VexelOS 通过严格维护**零断档在途退费不变量 $I_{\text{pending}}$** 彻底消除了这一窗口：

$$
I_{\text{pending}}: \quad \forall t \in [t_{\text{enqueue}},\, t_{\text{refund\_committed}}),\quad R_1(t) + R_2(t) \ge 1
$$

实现上采用**先接力预留、后撤回前级**的交接纪律：排空一阶队列时，要么直接完成目标账本的 `release_vm` 扣减，要么先调用 `try_reserve_deferred_vm_refund()` 原子递增 $R_2$ 并入队二阶队列，随后才允许递减 $R_1$；排空二阶队列时，必须在全部 `release_vm` 彻底落地至 `used_pages` 之后才递减 $R_2$。当缺页路径 `try_charge_vm_from_pf` 首次扣费超限时，只要观察到 $R_1 + R_2 > 0$，便返回 `RetryDeferredDrain`（不记入 `quota_hits`）并在开中断任务上下文协助排空后重试，彻底根治 4 核紧配额幻象 OOM。

### 3.4 统一 VMM 与 Page Cache 文件映射及可睡眠 #PF 状态机

通过 `SYS_MMAP_FILE (206)`、`SYS_MUNMAP (11)` 与 `SYS_MSYNC (26)`，VexelOS 实现了虚拟内存与块缓存的物理帧零拷贝融合。`MAP_SHARED` 文件映射直接将 `PageCache` 中对应磁盘块的物理帧钉扎后映射进进程页表，避免数据在块缓存与用户页之间双份冗余；`MAP_PRIVATE` 则在首次写保护缺页时分离私有页并保持 `PG_ZERO_ON_FREE` 清零保护。为封堵并发 `unlink` 释放 Inode 导致的悬垂引用风险，内核在 `open_and_pin_mmap_info` 单锁内完成元数据打开与 `mmap_active_inodes` 预钉扎，并跨同一 Inode 的全部 VMA 强制校验 W^X 互斥，阻断双别名绕过不可执行防护。

由于文件映射缺页可能需要经 PCI AHCI DMA 从磁盘读入数据块，异常处理绝不能在持有 `AddressSpace` 自旋锁时阻塞睡眠。`handle_file_page_in` 实现了严格的三步放锁阻塞读盘与唤醒二次校验状态机：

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

即便在第二步阻塞读盘期间，同进程另一线程并发执行了 `munmap`、在同一虚拟地址重新映射了不同文件，或者另一核心已抢先安装同一页表项，第三步的 `meta_matches` 核验都能逐项比对 VMA 边界、设备号、Inode 号、文件偏移、权限位与路径，并在释锁后无损归还钉扎计数，杜绝 UAF 与页帧泄漏。

## 第 4 章 多核并发调度与跨核传递性实时同步

### 4.1 4 核 SMP 两阶段跨核栈交接协议

在多核抢占式调度中，如果核 0 在上下文切换尚未切离旧任务栈之前就把切出任务放回全局就绪队列，核 1 可能瞬间将其取出并在另一颗处理器上恢复执行，导致两颗核心同时压栈踩踏同一块 16 KiB 内核栈，引发极难定位的随机内存损坏。

VexelOS 借鉴 Linux `finish_task_switch` 锁交接思路，在 `kernel/src/sched/` 中实现两阶段跨核栈交接协议：

```text
切出侧（持有 SCHED 锁，IF=0）：
  1. 将 prev 任务状态置为 TaskState::Switching 并移出就绪队列，确保他核完全不可见；
  2. 将 (prev_tid, action) 登记至当前核 PerCpu 的 pending_prev_tid 与 pending_prev_action
     （action 取值为 RequeueReady、MarkExited 或 MarkIdleReady）；
  3. 保持 SCHED 锁不释放，调用汇编 switch_context(&mut prev.ctx, &next.ctx) 原子切换 RSP 与 CR3。

切入侧（已运行在新任务内核栈上，承接 SCHED 锁）：
  4. 从本核 PerCpu 读取并清空 pending_prev_tid 与 pending_prev_action；
  5. 此时 prev 的内核栈已彻底脱离 CPU，安全按 action 将 prev 放回就绪队列或标记 Exited；
  6. 释放 SCHED 锁并按最外层状态恢复 RFLAGS.IF，在锁外向目标核发送 IPI_RESCHED。
```

通过 `TaskState::Switching` 隔离窗口，任意内核栈在任何时刻至多被一颗核心独占；同时所有多核空闲任务与就绪队列容量均在进入 `SCHED` 锁前完成预分配，确保调度临界区内零堆扩容。

### 4.2 EEVDF / MLFQ / RR 在线热切换与单调 `AgentRole` QoS

调度器支持运行时无堆分配热切换三种策略：时间片轮转（RR）、4 级多级反馈队列（MLFQ，含周期防饥饿 Boost）与**基于定长任务槽位的最早合格虚拟截止时间优先（EEVDF）虚拟截止期调度实现**。该实现忠实落实 Stoica & Abdel-Wahab 1995 论文的 `vruntime`/`vlag` 资格判定、最早虚拟截止期 $vd$ 选取与 `RtMutex` 权重继承，并采用零锁内堆分配的定长槽位扫描（而非 Linux 6.6 的增强红黑树与 PELT 负载衰减）。为严守内核零浮点约束，EEVDF 全程基于 u64 与 u128 定点整数实现（虚拟时间比例尺 `VTIME_SCALE = 1024`，基准权重 `NICE_0_WEIGHT = 1024`），并借助每任务余数累加器 `vtime_rem` 消除多权重切片截断误差：

- **加权平均虚拟时钟**：仅由公平（非 RT/PIP、非 idle）可运行任务集合 $\mathcal{R}$ 实时计算
  $$V = v_0 + \left\lfloor \frac{\sum_{i \in \mathcal{R}} w_i (v_i - v_0)}{\sum_{i \in \mathcal{R}} w_i} \right\rfloor, \qquad v_0 = \min_{i \in \mathcal{R}} v_i$$
- **有界滞后与资格判定**：任务阻塞休眠时保留有界滞后 $\text{lag}_i = \text{clamp}(V - v_i,\, [-\text{vslice}_i, +\text{vslice}_i])$，唤醒时据此恢复合格起始时间 $ve_i$；任务具备调度资格当且仅当 $ve_i \le V$。
- **虚拟截止期选择**：在全部具备资格的可运行任务中选择虚拟截止期最小者：
  $$vd_i = ve_i + \left\lfloor \frac{\text{slice}_i \cdot 1024 \cdot 1024}{w_i} \right\rfloor$$

针对并发 AI Agent 混合负载，系统定义了三级单调 `AgentRole` QoS：Coordinator（`base_prio = 12`，nice -10，权重 9548）、Worker（`base_prio = 10`，nice 0，权重 1024）与 IdleGc（`base_prio = 8`，nice +19，权重 15，MLFQ 锁定最低队列 Q3）。用户态进程只允许经 `SYS_SANDBOX_CTL` 单调降级角色，任何自我提权请求均立即拒绝并写入审计环 `ROLE_DENY`。

### 4.3 跨核传递性 `RtMutex` PIP 与死锁环检测

仅提高协调者静态权重无法穿透多锁链优先级反转：当 Coordinator 阻塞在 Worker A 持有的锁 A 上，而 Worker A 又阻塞在低优先级持锁者 B 持有的锁 B 上时，中优先级计算密集型任务仍会持续抢占持锁者 B，令控制面陷入长尾停顿。

`kernel/src/sched/pip.rs` 与 `kernel/src/sched/mod.rs` 实现了支持任意无环深度的**跨核传递性优先级继承协议**：

1. **有界死锁环路检测**：在插入等待边 `waiter -> target_mutex` 之前，沿 `owner -> waiting_on -> owner` 路径遍历等待图，步数上限严格受 `MAX_TASKS + 1` 约束；一旦闭环回到自身立即返回 `RtMutexError::Deadlock`。
2. **多锁链捐赠与 EEVDF 权重截止期联动**：实时带任务直接提升有效优先级并重排实时队列；对于运行于 EEVDF 公平带的持锁者，`sync_pip_fair_boost_locked` 将其调度权重临时提升至捐赠方等级，并**同步钳制其 `vruntime` 与 `eligible_time` 不超过当前平均虚拟时钟 `avg_v`**，防止低权重任务（如 IdleGc）因历史累积的高虚拟运行时间在受赠后 1 tick 内失格饥饿：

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
        // 若当前策略为 MLFQ，暂存原队列层级并提至 Q0 立即抢占
    } else {
        // 解锁恢复期：精确还原 base_weight、常规 vdeadline 与原 MLFQ 队列（IdleGc 还原至 Q3）
        t.weight = t.base_weight;
        t.vdeadline = t.eligible_time.saturating_add(calc_vslice(t.slice_ticks, t.weight));
    }
}
```

释放 `RtMutex` 时，持锁者的有效优先级按其基础优先级与剩余全部已持锁最大等待者优先级之最大值精确重算；运行时调用 `set_pip_enabled` 动态切换开关时，调度器在锁内执行零堆不动点传播重算，严格保证全局 `pip_inherits == pip_restores`。

### 4.4 `sleep_for_input_if` 严格 SeqCst Dekker 等待唤醒协议

在 4 核 SMP 上，交互式控制台线程可能在核 1 上检查键盘缓冲为空准备休眠，同一时刻 PS/2 键盘中断 IRQ1 被 IOAPIC 投递至核 0 入队字节并检查等待者为空。若缺乏全序同步，两核将陷入经典的丢失唤醒竞态，导致输入响应停滞。

`kernel/src/sched/wait.rs` 通过严格 **Dekker SeqCst 全序内存屏障**彻底闭合该窗口：

```rust
// 消费者侧（持有 SCHED 锁，IF=0）
INPUT_WAITER_TID.store(cur_tid, Ordering::SeqCst); // 1. 先以 SeqCst 发布等待者 TID
if has_input() {                                   // 2. 再复核 PS/2 环形缓冲
    let _ = INPUT_WAITER_TID.compare_exchange(
        cur_tid, NO_TID_SENTINEL, Ordering::SeqCst, Ordering::Relaxed,
    );
    SCHED.unlock_raw();                            // 已有新输入，直接取消休眠返回
} else {
    t.state = TaskState::Sleeping { wake_tick };
    switch_locked(sched_ptr, SchedReason::Block, false, false, 0);
}
// 生产者侧（IRQ1 中断，先向 PS2 环形缓冲入队并 Release，再以 SeqCst 读取 INPUT_WAITER_TID 并唤醒）
```

借助 SeqCst 全局修改顺序，生产者与消费者之间至少有一方必然观察到另一方的写操作：要么消费者看到新字节取消休眠，要么中断处理程序看到有效 `INPUT_WAITER_TID` 并经 `IPI_RESCHED` 即时唤醒消费者。

## 第 5 章 持久化存储底座与内存态页级 CAS 事务工作区（`fs/layerfs`）

### 5.1 统一 VFS、零堆 Page Cache 与 ext4 JBD2 WAL 掉电恢复

VexelOS 统一 VFS 维护四大挂载点：`/` 挂载只读 InitRD，`/proc` 提供实时内核遥测伪文件系统，`/mnt/ext4` 挂载可读写 Linux ext4 核心子集，`/wt` 挂载内存态页级 CAS 事务工作区覆盖层（模块 `fs/layerfs`，挂载类型 `layerfs`）。

- **1024 桶开放寻址零堆 Page Cache（`fs/page_cache.rs`）**：相比基于红黑树或动态链式桶的通用块缓存，VexelOS 采用静态 1024 桶开放寻址线性探测哈希表定位 4 KiB 块缓存槽位，结合 `dev_id + block_no` 复合键彻底消除高频读写路径上的堆分配与指针追踪缓存缺失。缓存条目内置 `io_pinned`、`wal_pinned` 与 `mmap_pinned` 三类引用钉扎计数，任何处于 DMA 在途读写、未提交日志事务或活跃文件映射中的物理页均禁止被淘汰。系统支持 LRU 与 Clock 两种替换算法在线热切换，当 `mmap` 映射区解除映射时通过 `PAGE_CACHE -> DEFERRED_MMAP_UNPINS` 单向延迟队列安全解钉，避免反向嵌套锁序冲突。
- **ext4 Extent + JBD2 物理块 WAL 核心读写子集与 RAII `Ext4TxGuard`（`fs/ext4/`）**：实现与宿主机 `e2fsck -fn` 互认的 ext4 Extent 与 JBD2 物理块预写日志核心读写子集，涵盖超级块、块组描述符、块与 Inode 位图、目录项、多级 Extent 树（支持满叶分裂与稀疏块解析）及物理块日志重放；作为教学与沙箱持久底座的明确取舍，不包含延迟分配 `delalloc`、哈希目录树 `htree` 分裂与 `xattr` 扩展属性。所有磁盘元数据修改均包裹在 RAII 守卫 `Ext4TxGuard` 事务中，遵循 `data=ordered` 一致性顺序：先将新分配的数据块落盘刷出，再将受影响的元数据块副本顺序写入 JBD2 日志并刷写提交块，最后执行主区 checkpoint 并推进日志序列号；若事务中途遭遇错误需要回滚，内核先通过堆中转缓冲还原受污染缓存块，避免半写全零块落盘破坏盘上镜像。
- **JBD2 两趟崩溃恢复核心逻辑（`fs/ext4/jbd2.rs`）**：挂载时若发现盘上超级块 `EXT4_INCOMPAT_RECOVER` 置位或日志 `s_start != 0`，内核立即执行严格两趟日志重放。Pass 1 顺序扫描日志，仅将同时具备完整描述符块与匹配提交块的事务记入已提交列表，并收集 `JBD2_REVOKE_BLOCK` 撤销映射表；Pass 2 按序列号重放已提交块，严格遵守撤销支配与魔数反转义两条核心不变量：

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
            // 魔数反转义：入志时与 JBD2_MAGIC 冲突而被清零的首 4 字节必须精准还原
            put_be32(&mut payload, 0, JBD2_MAGIC);
        }
        page_cache::write_block(self.dev_id, &self.dev, target_blk, &payload)?;
    }
}
// 先刷盘全部重放主页，再清零日志 s_start 与盘上 EXT4_INCOMPAT_RECOVER 并重新加载超级块
```

为系统化验证掉电崩溃一致性，内置 `FaultInjectBlockDevice` 在两笔连续原子写时分配事务的真实块层写流（40 次写、12 次硬件刷盘）上穷举注入 **65 个掉电切面**，包括 41 个整块写前/写后掉电点与 24 个 4 KiB 跨 512B 扇区部分落盘撕裂写点。每次截断重启后，内核重新挂载恢复并逐字节校验整个文件系统必须**精确落入以下三个合法原子状态之一**，不允许出现任何部分更新或位图泄漏：

| 一致性状态切面 | 文件系统精确语义定义 | 65 点掉电实测命中数 |
| :---: | :--- | ---: |
| **S0（基线前像）** | Txn 1 尚未提交或遭遇撕裂回滚：仅存 `/tx_alpha.txt`（内容 `ALPHA-V0`），`/tx_beta.txt` 与 `/tx_gamma.txt` 均不存在 | 24 |
| **S1（Txn 1 提交态）** | Txn 1 已完整提交（经重放或已落盘），Txn 2 未提交或遭撕裂回滚：`/tx_alpha.txt` 为 `ALPHA-V1`、`/tx_beta.txt` 为 `BETA-V1`，`/tx_gamma.txt` 不存在 | 32 |
| **S2（Txn 2 提交态）** | Txn 2 完整提交：`/tx_alpha.txt` 为 `ALPHA-V2`、`/tx_beta.txt` 已原子删除且空间归还、`/tx_gamma.txt` 为 `GAMMA-V2` | 9 |

在 24 个跨扇区撕裂点中，一旦撕裂落在未提交事务的日志描述符块、载荷块或提交块上，Pass 1 会因魔数或序列号校验失败截断该未提交事务，触发 `torn_rollbacks = 4` 次撕裂回滚；而此前已提交的事务则经 `jbd2_replays = 26` 次日志重放无损恢复，实现 65/65 掉电点 **`corruptions = 0`** 且宿主机 `e2fsck -fn` 退出码严格为 0。

### 5.2 内存态页级 CAS 事务工作区（`fs/layerfs`）定位与边界声明

并发 AI Agent 工作区同时面临空间与时间两个正交维度的治理挑战：在**空间维度**上，项目目录混杂源码、可共享编译缓存、本地敏感凭据与宿主隐藏环境，必须按语义施以差异化读写与掩蔽策略；在**时间维度**上，Agent 高频执行建分支、试错提交与瞬时回滚，必须以极低内存与时间开销维护数十层快照历史。

在展开具体分层协议之前，有必要对工作区模块 `kernel/src/fs/layerfs/`（挂载类型 `layerfs`，挂载点 `/wt`）作出两项清晰的技术界定：

1. **纯内存态（RAM-backed）事务覆盖层定位**：`fs/layerfs` 共 8 个源文件、3,877 行代码，约占全仓代码量的 4.6%。它并非独立的磁盘文件系统，也不定义自定义盘上格式，而是架设在底层 `ext4 + JBD2` 持久底座之上的纯内存态事务暂存覆盖层——会话探索期的全部脏写缓冲、CAS 去重页池与提交历史均驻留物理内存并受 `SandboxMemAccount` 配额约束，系统重启即清空，持久化严格经由显式三路合并原子落盘至底层 ext4。
2. **双源设计思想独立融合**：该层在 `no_std` Rust 中零代码复制地融合了两项开源项目的设计思路——空间维度的四类路径分流与 `Change-Time Fence` 借鉴自 `stencil-hq/ovnfs`，时间维度的 4 KiB 页帧 SHA-256 CAS 去重与扁平不可变 `Manifest`（支持常量级 `branch`/`commit`/`rewind`）借鉴自 `Ephemeral-AI-Lab/layerfs`。

![内存态页级 CAS 事务工作区层（fs/layerfs）与 SandboxMemAccount 双路统一硬配额拓扑](./images/ai-native-checkout-arch.svg)

### 5.3 Layer 0：五级单调路径分类与纯整型 SHA-256 CAS

- **五级全序单调路径策略（`policy.rs`）**：路径规范化先折叠 `.` 与连续 `/` 并硬拒绝 `..` 与 NUL 字节，随后逐级扫描规范路径的全部目录分量与文件名，按严格全序优先级 **`Hidden > Secret > Cache > Local > Source`** 单调求值。任意分量命中 `.venv`、`.DS_Store` 等归为 Hidden（沙箱不可见）；否则只要任意分量命中 `.ssh`、`.gnupg`、`.aws`、`.kube`、`.docker`、`.env`（排除 `.env.example`/`.sample`/`.template`/`.dist` 公开模板）、`*.pem`、`*.key` 或 `credentials*` 即归为 `PathClass::Local { is_secret: true }`，在沙箱读取时确定性返回 EACCES 并计入安全审计环；命中 `target`、`build`、`node_modules`、`*.o`、`*.rlib` 等归为 Cache；其余项目文件归为可参与三路合并的 Source。全分量单调求值从根本上堵住了利用 `cache/.env` 嵌套路径绕过敏感拦截的漏洞。
- **纯 32 位标量整型 FIPS 180-4 SHA-256 与锁外释放 CAS（`cas.rs`）**：脏写缓冲 `WriteBuffer` 由 4 KiB 敏感 Buddy 物理页列表支撑。提交时，`put_write_buffer` 严格在获取 `CAS_STORE` 叶锁之前完成纯整型 SHA-256 摘要计算，短锁查重命中后递增引用计数与去重统计，并在**释放 `CAS_STORE` 锁之后**才将重复页帧交由 Buddy 清零归还，严守第 1 章锁序纪律：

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

### 5.4 Layer 1：不可变扁平 Manifest 与单层目录重定向复合

传统叠加文件系统（例如 Linux OverlayFS 或链式 Delta 快照）将每次提交串联成一条深度为 $D$ 的只读 `lowerdir` 链，单次路径查找与目录重命名在最坏情况下必须线性爬升 $O(D)$ 层；当 AI Agent 在一次会话中连续提交 32 至 64 个试错节点后，查找、差异计算与回滚延迟均会随链深恶化。

LayerFS 在 Layer 1（`history.rs`）采用**不可变扁平 `Manifest` 与单层函数复合目录重定向**根治深链爬升：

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

每次执行 `commit` 时，`Manifest::compose_from_dirty` 将当前薄脏层 `DirtyOverlay` 与上一提交的扁平 `Manifest` 执行单层函数复合：未修改条目直接浅拷贝 `CasBlobRef`（仅递增 CAS 引用计数，零物理页复制），多级目录重命名通过重定向映射复合坍缩为单跳 `new_dir -> base_origin`。由此带来两项理论与工程优势：
1. **查找深度恒定两层**：无论提交深度 $D$ 达到 32 还是 64 层，运行期视图解析仅需顺序查询 `dirty` 与 `head_manifest` 两层，查找复杂度从链式 OverlayFS 的 $O(D \cdot \log N)$ 坍缩为与深度无关的 $O(\log N)$；
2. **常量级建分支与瞬时回滚**：`branch` 与 `rewind` 仅需克隆目标提交的扁平 `Manifest` 并重置薄脏层，无需复制数据页或逆向重放历史 Delta。

### 5.5 Layer 2：53-bit `Slot+Gen` 文件句柄、`Change-Time Fence` 与单一总账

Layer 2（`fence.rs`、`overlay.rs`）将不可变历史与脏写层编织为对外一致的 POSIX 工作区视图，包含三项核心原语：

1. **53-bit `Slot+Gen` 文件句柄与确定性 ESTALE**：内核为工作区内的每个条目合成唯一 53 位无符号文件标识，精确切分四个位域：

```text
 63       53 52      46 45           32 31  30 29                          0
+-----------+----------+---------------+------+-----------------------------+
|  0 (11b)  | Slot(7b) |   Gen (14b)   |Sp(2b)|       Entry Value (30b)     |
+-----------+----------+---------------+------+-----------------------------+
  • Slot (7 bits, 1..=64, 0 保留) : 索引 CheckoutRegistry 64 槽工作区表（槽 0 为无效哨兵）
  • Gen  (14 bits, 1..16383): 工作区单调世代号（创建、rewind 或 discard 时递增，绕回跳过 0）
  • Sp   (2 bits, IdSpace) : 0=Base 宿主机基线, 1=Upper 脏层, 2=Frozen 历史提交层
  • Value(30 bits)         : 层内合成 Inode 编号
```

每当工作区执行 `rewind` 或 `discard` 时，内核立即递增该槽位的 14 位 `generation`。此前进程已打开的陈旧文件句柄在后续操作中，VFS 适配器一旦比对 `(slot, gen)` 失配即确定性返回 ESTALE，彻底杜绝回滚后继续误读旧版本数据的幽灵句柄隐患。

2. **SeqCst `Change-Time Fence` 变更围栏**：Cache 类构建产物默认零拷贝透传宿主机基线；一旦宿主机在分支创建（记录 `fence_epoch`）之后修改了某缓存文件，`note_host_path_change` 以 SeqCst 递增全局 `CHANGE_EPOCH` 并写入有界日志 `HOST_CHANGE_LOG`（满 1024 项时淘汰最旧 256 项并推进保守下界 `HOST_CHANGE_EVICTED_FLOOR`）。分支读取该路径若检测到 `host_path_epoch(abs) >= wt.fence_epoch`，立即将其掩蔽返回 NotFound 并递增 `STAT_FENCE_MASKS`，迫使沙箱在隔离层重建缓存而不受宿主机并发构建污染。
3. **单一总账 `WorkspaceQuotaLedger`**：废弃脏层与历史层分立记账，通过单一总账严格维持守恒等式 `charged_pages == history.unique_cas_pages() + dirty.dirty_pages()`，随写入、提交、回滚与销毁自动向绑定的 `SandboxMemAccount` 差量调账，保证对象析构时 100% 归零。

### 5.6 Layer 3：SHA-256 三路合并矩阵、单调纪元 OCC 与有界前像回滚

协调者审阅分支差异后调用 `wt_apply`（`merge.rs`），Layer 3 在 `APPLY_LOCK` 保护下执行两阶段原子合并。第一阶段不修改磁盘，先检查目标宿主文件是否存在活跃 `mmap` 映射（存在则返回 EBUSY 保护运行中进程内存），再依据分支基线 **Base**、分支变更 **Ours** 与宿主当前磁盘态 **Theirs** 的 `(size, mode, SHA-256)` 三元组执行严格三路裁决：

| Base（分支起点） | Ours（分支变更） | Theirs（宿主现态） | 裁决语义 | 执行动作 |
| :---: | :---: | :---: | :--- | :--- |
| $B$ | $O$（修改） | $T = B$ | 宿主未变动，分支单方安全修改 | 写入 $O$ 至 ext4 并流式回读校验 SHA-256 |
| $\varnothing$ | $O$（新增） | $\varnothing$ | 双方均无冲突文件，分支安全新建 | 创建父目录并写入 $O$ 至 ext4 |
| $B$ | $\varnothing$（删除） | $T = B$ | 宿主未变动，分支安全删除 | 调用 `vfs::unlink` 删除宿主文件 |
| $B$ 或 $\varnothing$ | $O$（修改或新增） | $T = O$ | **同内容幂等收敛**（Theirs == Ours） | 标记 `already_converged`，跳过重复落盘 |
| $B$ | $\varnothing$（删除） | $\varnothing$ | **双删幂等收敛**（Theirs == Ours） | 标记 `already_converged`，直接计入已应用 |
| $B$ | $O$（修改） | $T \neq B \land T \neq O$ | 宿主与分支并发修改产生分歧 | 拒绝落盘，返回 **ECONFLICT (-117)** 并记审计环 |
| $\varnothing$ | $O$（新增） | $T \neq \varnothing \land T \neq O$ | 同名并发新增且内容不同 | 拒绝落盘，返回 **ECONFLICT (-117)** |
| $B$ | $\varnothing$（删除） | $T \neq B \land T \neq \varnothing$ | 删除与并发修改冲突 | 拒绝落盘，返回 **ECONFLICT (-117)** |

乐观并发控制方面，LayerFS 基于 Kung & Robinson 经典模型为分支与宿主机路径维护单调递增纪元（内核内部沿用 `concord_*` 函数命名，仅作实现标识符）。宿主机侧通过零堆 256 槽 `HostGenTable` 记录规范路径的 FNV-1a 哈希与最新变更纪元，满槽淘汰时同步抬升保守下界 `evicted_floor`，保证只可能保守报错而绝不漏放盲写覆盖。

落盘容错方面，阶段一在 **4 MiB 有界预算（`MAX_APPLY_SNAPSHOT_BYTES`）** 内读取所有待覆写宿主文件旧内容至 `BeforeImage`；若阶段二多文件写入或 `vfs::sync_all()` 中途因 I/O 错误或回读哈希失配失败，内核逆序删除新建文件与目录、重建被替换目录并写回全部 `BeforeImage` 后再次刷盘，保证宿主机 ext4 原子回退至合并前一致状态。若当前分支属于 `First-Commit-Wins` 兄弟探索组，合并成功后系统立即作废所有落败兄弟并交由低优后台线程 `wt-trash-gc`（运行于 IdleGc 角色）异步释放页帧。

## 第 6 章 并发沙箱内核隔离原语、能力控制与精简网络栈

### 6.1 面向并发沙箱的四项内核隔离原语

VexelOS 通过系统调用 `SYS_AGENT_DOMAIN (212)` 为并发工具调用提供四项可组合的内核隔离与审计原语（在验证命令中也称四大执行契约）。从经典操作系统原理视角，这四项原语本质上对应四类成熟的内核抽象：其一为**进程级工作区挂载视图**（`PCB BranchContext`）；其二为**层次化内存与脏页联合资源容器**（`SandboxMemAccount`，源承 *Resource Containers*）叠加跨核进程组强制孤儿收割（`AgentDomain`，机制类似内核 Job Object 或 `cgroup.kill`）；其三为 **72 字节内核态不可伪造资源审计回执**（`ExecutionReceipt`，类似原子化的 `getrusage` 与文件系统变更统计快照）；其四为**基于 256 槽保守单调纪元摘要的乐观并发控制**与 `ESTALE` 代数句柄（源承 Kung & Robinson *OCC*，内核内部 `concord_*` 仅作函数命名前缀）。其端到端派发、围剿收割与回执闭环如下图所示：

![并发沙箱四项内核隔离原语、跨核孤儿收割与 72B 回执闭环](./images/layerfs-contracts-arch.svg)

1. **原语一：进程级工作区挂载视图与竞争裁决（`agent/branch.rs`）**：进程入域后绑定不可脱离的 `BranchContext`，跨 `fork`、`execve` 与 `fexecve` 强制由全部子孙继承。`route_posix_path` 将分支域内普通 POSIX 程序发起的相对路径、`base_root/...` 与 `/wt/<self>/...` 请求在 Ring 0 透明重定向至绑定工作区，并仅允许只读执行系统 `/bin/*.elf` 镜像；任何企图用 `..` 弹出分支根、探测宿主机主树或其他 `/wt/<other>` 分支的请求一律判为 `EscapeDenied`，返回权限错误并递增 `sec_denies`：

```rust
pub fn route_posix_path(ctx: &BranchContext, raw_path: &str, allow_ro_sys_bin: bool) -> BranchRoute {
    // 1. 相对路径：逐分量折叠 '.' 与 '..'，一旦栈空仍遇 '..' 立即判 EscapeDenied
    // 2. 绝对路径：规范化后仅允许落入 ctx.base_root/... 或 /wt/<ctx.wt_name>/...
    // 3. 当 allow_ro_sys_bin 为真且路径严格匹配 /bin/<name>.elf：返回 ReadOnlySysBin
    // 4. 其余一切宿主机路径（/mnt/ext4 主树、/wt/<other>、/etc 等）：一律 EscapeDenied
}
```

多路并发探索分支可通过 `alloc_branch_group` 加入同一兄弟组，遵循 `First-Commit-Wins` 语义：首个通过三路合并提交的分支胜出，其余落败分支自动置位 `RECEIPT_FLAG_CONFLICT_LOST` 并触发关联自治域收割。

2. **原语二：联合资源容器配额与跨 4 核进程组孤儿强制收割（`agent/domain.rs`、`quota.rs`）**：全局 `DOMAIN_REGISTRY` 采用纯静态零堆槽位管理最多 64 个自治域，单域内联维护 64 槽活跃成员数组 `members` 与 256 槽析构收割数组 `reaping_pids`。针对工具进程执行双层 fork 后直系子进程立即退出、脱管孙进程迁移至远端核心继续运行的逃逸难题，`close_and_reap_domain` 执行严格的四步封闭围剿状态机：

```text
Step 1 [封闭入口]: 短持 DOMAIN_REGISTRY，将域状态由 Active 置为 Closing。
                   此后任何并发 sys_fork 的 register_forked_member 钩子检测到 Closing 后，
                   拒绝加入 members，直接将新子进程写入 reaping_pids[256] 并递增 orphans_reaped，
                   返回 false 通知 fork 侧立即标记 killed(-9)，彻底封堵边杀边 fork 逃逸窗口。
Step 2 [锁外围剿]: 释放 DOMAIN_REGISTRY，循环快照当前全部 members 与 reaping_pids；
                   逐一调用 sched::kill_user_task(pid, -9) 置终止标记并广播 IPI_RESCHED 唤醒 4 核。
Step 3 [离核屏障]: 对所有目标 PID 调用 sched::join(pid) 阻塞等待其完成两阶段切换并彻底离开 CPU，
                   随后由 UserProcess 末尾析构守卫 DomainProcDropGuard::drop 清除 reaping_pids 条目。
Step 4 [零残排空]: 调用 sched::reap_exited()、buddy::drain_deferred_refcount_releases() 与
                   SandboxMemAccount::drain_deferred_vm_refunds()，确保地址空间、FD、管道写端与
                   双层配额账本在关域返回瞬间 100% 归零。
```

3. **原语三：72 字节内核态不可伪造资源审计回执 `ExecutionReceipt`（`agent/receipt.rs`）**：工具子域退出或收割完毕后，协调者通过 `DOMAIN_OP_CLOSE` 或 `DOMAIN_OP_RECEIPT` 直接从内核拉取固定 72 字节、零隐式填充的 `#[repr(C)]` 回执结构。所有计数均由内核独占维护，子域进程无法伪造或清零自身副作用统计：

```rust
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExecutionReceipt {
    pub domain_id: u64,      // +0x00 (8B): 自治域唯一标识
    pub branch_id: u64,      // +0x08 (8B): 绑定的 LayerFS 工作区 ID（0 表示无分支）
    pub exit_code: i64,      // +0x10 (8B): 域根进程退出码（强杀中止默认 -9，OOM 为 -12）
    pub flags: u32,          // +0x18 (4B): OOM|ABORT|CONFLICT_LOST|COMMIT|REAPED|EXITED
    pub files_created: u32,  // +0x1c (4B): 源码层新增文件数（分支提交或销毁前自动冻结快照）
    pub files_modified: u32, // +0x20 (4B): 源码层修改文件数
    pub files_deleted: u32,  // +0x24 (4B): 源码层删除文件数
    pub peak_pages: u64,     // +0x28 (8B): ToolCall 账本记录的 VM + LayerFS 峰值页数
    pub cpu_cycles: u64,     // +0x30 (8B): 域生命周期序列化 RDTSC 消耗周期
    pub sec_denies: u32,     // +0x38 (4B): 越权、凭据与能力拦截总次数
    pub orphans_reaped: u32, // +0x3c (4B): 关域强杀回收的残留子孙与孤儿总数
    pub branch_gen: u64,     // +0x40 (8B): 关联分支最终单调版本纪元
}
const _: () = assert!(core::mem::size_of::<ExecutionReceipt>() == 72);
```

4. **原语四：单调纪元乐观并发控制防盲写**：内核向上层暴露 `DOMAIN_OP_GET_GEN`、`DOMAIN_OP_WRITE_IF_GEN` 与 `DOMAIN_OP_APPLY_IF_GEN` 三个原子原语。协调者读取分支或宿主路径当前纪元后发起条件写或条件合并，若期间发生并发修改导致纪元漂移则立即拒绝并返回 ECONFLICT，防止多 Agent 覆盖彼此刚通过测试的补丁。

### 6.2 受 Capsicum 启发的不可逆能力模式与安全审计环

受 FreeBSD Capsicum 论文启发，`kernel/src/user/cap.rs` 实现了面向沙箱隔离的核心能力子集——涵盖不可逆能力模式 `SYS_CAP_ENTER`、文件/工作区/网络句柄权限位单调收窄 `SYS_CAP_DERIVE`、显式级联吊销 `SYS_CAP_REVOKE` 与单端点网络白名单 `CAP_NET`。与完整 FreeBSD Capsicum 不同，VexelOS 的子进程树生命周期由 `AgentDomain` 统一管辖，未实现 `openat(dirfd)` 目录能力树与 `pdfork` 进程描述符。具体核心机制如下：
- **不可逆能力模式**：进程调用 `SYS_CAP_ENTER (203)` 后，自身及通过 fork/execve 派生的全部后代永久进入能力模式，任何依赖全局路径命名空间的打开、创建或删除请求一律拒绝并返回 ECAPMODE (-94)。为防止沙箱子进程通过残留的终端控制权伪造用户输入或窃听交互会话，内核在进程进入能力模式或加入 `AgentDomain` 时自动剥离其前台 TTY 控制权。
- **句柄权限单调派生、跨进程传递与级联吊销**：进程可通过 `SYS_CAP_DERIVE (200)` 将既有文件、工作区或网络描述符派生为权限更窄的子集令牌（严格遵循只减不增单调性），并通过能力描述符 IPC 管道 `SYS_IPC_SEND (231)` 与 `SYS_IPC_RECV (232)` 安全传递至兄弟沙箱进程，配合 `epoll` 事件多路复用构建低延迟多进程协作流。全局 `CAP_TREE` 维护令牌父子派生树；一旦父进程调用 `SYS_CAP_REVOKE (201)` 吊销上游令牌，内核立即沿派生树级联作废其全部后代令牌，并在释锁后完成底层资源析构以严格遵守第 1 章锁序。
- **64 条零堆安全审计环**：所有 `SECRET_DENY`、`CAPMODE_DENY`、`ROLE_DENY`、`QUOTA_DENY`、`WT_CONFLICT` 与 `NET_DENY` 拦截事件均实时写入静态 64 槽环形审计缓冲，记录触发进程 TID、事件类别、目标描述符与原因摘要；为避免与 `DOMAIN_REGISTRY` 产生锁序冲突，审计函数严格在释放 `AUDIT_RING` 叶锁之后再递增所属域的 `sec_denies`，供 `audit` 命令与 F4 HUD 实时审计。

### 6.3 精简零依赖裸机 TCP/IP 协议栈与 `CAP_NET` 单端点白名单

`kernel/src/net/`（3,202 行）面向受控沙箱的单连接流式通信场景，在零第三方库条件下自主实现精简 L2–L4 网络协议栈，覆盖 Ethernet 帧收发、ARP 地址解析缓存、IPv4 单包收发、ICMP 回显探测、UDP 与 DHCP 自动地址配置、DNS 递归查询客户端以及符合 RFC 9293 核心状态迁移的 16 槽 TCP 状态机（不含滑动窗口拥塞控制算法与 IP 分片重组）。在安全与多核并发方面，协议栈落实了四项关键机制：
- **密码学安全初始序列号**：为抵御 TCP 序列号预测与会话劫持攻击，每次发起连接前严格在获取 `TCP_TABLE` 锁之前从内核纯整数 ChaCha20 CSPRNG（`arch/random.rs`，对外同步提供 `SYS_GETRANDOM = 223`）采样 32 位初始序列号（遵循 RFC 6528 原则）。
- **4 核 PIP 串行化轮询**：多核并发收发统一受支持传递性优先级继承的 `NET_POLL_LOCK` 保护，防止低优先级后台连接任务持锁期间被高负载 Worker 抢占，进而拖累高优先级协调者网络响应。
- **能力模式单端点白名单与 DNS 封锁**：进程进入 Capsicum 能力模式后，网络栈永久封禁 `SYS_NET_RESOLVE` 彻底阻断 DNS 隧道外泄通道，并强制校验目标连接对应的 `CAP_NET` 能力令牌，仅放行授权的单一目标 IP 与端口端点，任何未授权外连立即返回权限拒绝并写入安全审计环。
- **即时吊销熔断**：当协调者调用 `SYS_CAP_REVOKE` 吊销某网络能力令牌时，内核同步标记对应 TCP 控制块失效并唤醒阻塞等待队列，实测可在 **20 个时钟滴答（200 ms）以内**强制熔断正在阻塞读写中的 TCP 连接，避免孤立外连长期滞留。

## 第 7 章 Ring 3 用户态执行环境与白盒教学 HUD

### 7.1 精确 38 项受控系统调用 ABI

VexelOS 通过 SYSCALL/SYSRET 快速入口（配合 `swapgs` 切换 `PerCpu` 基址）向 Ring 3 暴露精确 38 项正交受控系统调用。所有用户指针均经 `uaccess` 严格检查规范低半地址范围与页表用户读写权限，读写系统调用采用流式 4 KiB 栈中转以兼顾吞吐与内核栈安全：

| 功能分组 | 系统调用号与名称 | 数量 | 核心职责 |
| :--- | :--- | :---: | :--- |
| 基础文件与 I/O | `SYS_READ (0)`、`SYS_WRITE (1)`、`SYS_OPEN (2)`、`SYS_CLOSE (3)`、`SYS_STAT (4)`、`SYS_PIPE (22)`、`SYS_DUP2 (33)`、`SYS_UNLINK (87)` | 8 | 流式读写、创建截断、管道与文件描述符重定向 |
| 内存与文件映射 | `SYS_MMAP_ANON (9)`、`SYS_MUNMAP (11)`、`SYS_MSYNC (26)`、`SYS_MMAP_FILE (206)` | 4 | 匿名映射、统一 VMM 与 Page Cache 文件映射、刷盘与解映射 |
| 进程、调度与随机 | `SYS_YIELD (24)`、`SYS_SLEEP (35)`、`SYS_GETPID (39)`、`SYS_FORK (57)`、`SYS_EXECVE (59)`、`SYS_EXIT (60)`、`SYS_WAITPID (61)`、`SYS_FEXECVE (205)`、`SYS_GETRANDOM (223)` | 9 | 进程生命周期、基于能力 FD 的 `fexecve` 与纯整数 ChaCha20 随机源 |
| 能力与沙箱控制 | `SYS_CAP_DERIVE (200)`、`SYS_CAP_REVOKE (201)`、`SYS_CAP_RIGHTS (202)`、`SYS_CAP_ENTER (203)`、`SYS_SANDBOX_CTL (204)` | 5 | 能力派生吊销、不可逆 ECAPMODE、QoS、配额与 2M 模板控制 |
| LayerFS 与 Agent 契约 | `SYS_WT_CREATE (210)`、`SYS_WT_CTL (211)`、`SYS_AGENT_DOMAIN (212)` | 3 | 14 项工作区原语与 10 项自治域原语 |
| 裸机网络与隔离 | `SYS_NET_CONNECT (220)`、`SYS_NET_RESOLVE (221)`、`SYS_NET_INFO (222)` | 3 | TCP 连接、DNS 解析与接口遥测，受 `CAP_NET` 单端点约束 |
| 能力 IPC 与事件驱动 | `SYS_IPC_PAIR (230)`、`SYS_IPC_SEND (231)`、`SYS_IPC_RECV (232)`、`SYS_EPOLL_CREATE (233)`、`SYS_EPOLL_CTL (234)`、`SYS_EPOLL_WAIT (235)` | 6 | 跨进程能力 FD 传递消息对与 epoll 多路复用 |

### 7.2 8 个静态页级 W^X ELF64 与交互式 `/bin/sh.elf`

所有用户态工具均由 `user/src/` 静态编译为 `ET_EXEC` ELF64 并打包于 `/boot/initrd.tar` 的 `/bin/` 目录，链接脚本强制将代码段、只读数据段与可读写数据段按 4 KiB 边界隔离，经 `make verify-iso` 全部 8/8 满足页级 W^X 与零 XMM/x87/CRC32 指令洁净度：

| 二进制路径 | 定位与覆盖子系统 |
| :--- | :--- |
| `/bin/sh.elf` | 零堆交互式 POSIX Shell（4 文件 2,330 行）：前台 TTY 进程组控制、多级管道、重定向、13 个内建命令、`wt` 时间线命令集与 `domrun` 72B 回执沙箱执行器 |
| `/bin/contract_demo.elf` | 四大 Agent 契约端到端验证：透明路由、`First-Commit-Wins`、层次配额、4 核双层 fork 孤儿收割、72B 回执与单调纪元冲突 |
| `/bin/agent_demo.elf` | LayerFS、Capsicum 不可逆模式、`.env` 防外泄、`AgentRole` 禁提权、2M 至 4K 裂变与统一配额综合演练 |
| `/bin/swarm_demo.elf` | 多进程 `execve`/`fexecve`、能力 FD 传递 IPC 与 epoll 事件多路复用协同验证 |
| `/bin/mmap_demo.elf` | 统一 VMM 与 Page Cache 共享/私有文件映射、可睡眠缺页读盘、`msync` 落盘与同 Inode W^X 反别名验证 |
| `/bin/net_demo.elf` | Intel e1000、`CAP_NET` 单端点白名单、DNS 拦截、授权 HTTP/1.1 通信与 `CAP_REVOKE` 即时连接熔断 |
| `/bin/bench_syscall.elf` | Ring 3 序列化 RDTSC 微基准：1000 次 `SYS_GETPID`、fork 地址空间克隆与 4 页 CoW 写保护缺页 |
| `/bin/hello.elf` | 最小静态页级 W^X Ring 3 启动与退出基线程序 |

交互式 `/bin/sh.elf` 是零堆分配设计的纯静态 Ring 3 解释器，内部全部行缓冲、参数指针表、重定向状态与 8 槽工作区名称表均驻留于定长栈帧与静态存储区，避免用户态堆管理器本身引入额外攻击面。解析器支持多级管道串联（通过 `SYS_PIPE`、`SYS_DUP2` 与并发子进程组同步执行）、输入输出追加重定向、前台 TTY 进程组切换（`Ctrl-C` 仅向当前前台子进程组发终止信号而不杀死 Shell 本身、`Ctrl-D` 平滑退出返回内核台）、13 个内建命令（`help`、`clear`、`echo`、`cat`、`grep`、`wc`、`ls`、`pwd`、`rm`、`cp`、`mv`、`touch`、`exit`）以及完整的 `wt create/write/commit/log/rewind/diff/branch/merge/discard` 工作区时间线命令集。

其核心亮点命令 `domrun <branch> <mem_kb> <cmd> [args...]` 将 VexelOS 的四大契约浓缩为一行交互体验：首先按 4 KiB 页向上取整换算 `mem_kb` 并自动钳位至当前会话配额上限；若目标分支尚未建立则自动在 `/mnt/ext4/var` 之上创建内存态工作区；随后创建绑定该分支与紧子配额的 `AgentDomain` 并派生子进程入域执行（既支持 `cat`/`grep`/`wc` 等流式内建命令也支持外部 `/bin/*.elf` 二进制）；父进程等待根进程结束后调用 `DOMAIN_OP_CLOSE` 原子围剿全部残留子孙并立即打印内核签发的 72 字节 `[receipt]` 全字段摘要，最后销毁域句柄保持系统零残留。

### 7.3 开中断四面板白盒教学 HUD

为让教学与评审能够直接透视内核运行细节，`kernel/src/hud/` 构建了四面板实时 GOP 图形遥测界面（按 F1–F4 切入，刷新率约 5 Hz，按 Esc/F5/q 瞬时退出并全量归还临时双缓冲与演示大页）。HUD 设计恪守**锁外采集、开中断绘制**的实时原则：每帧刷新前按第 1 章锁序依次从 Buddy/SLUB、页表、4 核调度轨迹环与 LayerFS/审计环拷贝轻量纯值快照至局部结构体，释放全部内核子系统锁后再获取 `CONSOLE` 锁在开中断（IF=1）任务态完成离屏画布渲染与脏矩形提交，既彻底消除与底层子系统形成锁序环的隐患，又保证 100 Hz 时钟与键盘中断零丢失。视图同时兼容 1280×800 标准屏与 640×480 窄屏紧凑布局：例如 F4 安全审计表随屏幕可用高度动态调整最大展示条数（1280×800 显示 19–20 条，640×480 自动切换紧凑摘要行显示 5–6 条），F3 任务表则以定宽整数格式化防止窄屏越界。

四个面板各司其职并支持现场交互操作：
- **F1:Memory**：展示 Buddy Order 0–10 柱状分布、物理帧位图概览、SLUB 8 档对象占用以及沙箱统一配额命中、2M 至 4K 裂变与释放清零累计指标；
- **F2:VMM/PT**：支持按空格键在常规 4 KiB 映射与 2 MiB 大页演示之间切换，实时展示 PML4 至 PT 多级页表项标志位拆解与内核 VMA 区间列表（含 APIC、AHCI 与 e1000 MMIO 映射）；
- **F3:Sched/PIP**：展示 4 核 SMP 实时负载条、核间 TLB 与重调度 IPI 计数、统一单调 TSC 多核甘特图，支持按 1/2/3 热切 RR/MLFQ/EEVDF 并按 P 键现场触发 20-tick 火星探路者 PIP 对比试验；
- **F4:FS/Audit**：展示四大 VFS 挂载点、Page Cache 命中率（按 C 键热切 LRU 与 Clock）、LayerFS 分支/提交/CAS 去重省页计数以及 64 条安全审计环实时高亮记录。

以下 4 张 1280×800 实机截图均由 `make screenshot` 在 4 核 SMP + UEFI/OVMF + KVM + PCI AHCI SATA DMA + Intel e1000 环境下实时采集：

![F1 Memory HUD：物理内存 Buddy、SLUB 与沙箱统一配额遥测](./images/hud-f1-memory.png)

![F2 VMM/PT HUD：4K 与 2M 混合页表遍历及内核 VMA 全览](./images/hud-f2-vmm.png)

![F3 Sched/PIP HUD：4 核 SMP 负载条、统一单调 TSC 甘特图与 11.0 倍 PIP 实测](./images/hud-f3-sched-pip.png)

![F4 FS/Audit HUD：Page Cache、四大挂载点、LayerFS CAS 去重与安全审计环](./images/hud-f4-fs-audit.png)

## 第 8 章 定量性能评测与 5 组单因素消融深度剖析

### 8.1 测试平台、测量方法与负载规模定义

本节全部数据均由 `make bench`（`scripts/run-bench.sh`）自动驱动冻结生产镜像 `build/vexel-os.iso` 在 QEMU 8.2.2 + UEFI/OVMF + KVM 环境下实测采集（配置为 `-M q35 -smp 4 -cpu host`，AuthenticAMD 2494 MHz，TSC 2,494,941,900 Hz，256 MiB RAM，PCI AHCI SATA DMA 读写 ext4），与 [docs/BENCHMARKS.md](./BENCHMARKS.md) 及原始串口日志逐字一致。所有计时均通过全序列化 `lfence; rdtsc; lfence` 纯整数计算，测试后突变 ext4 镜像经宿主机 `e2fsck -fn` 校验退出码为 0。

各评测套件的精确负载规模与并发拓扑定义如下：

| 评测套件 | 输入规模与并发拓扑参数 | 核心观测指标 |
| :--- | :--- | :--- |
| 内存与分页微基准 | 16 轮交替配对 × 512 页指针追逐（4 KiB 对比 2 MiB）；Buddy O0 512 次与 O9 64 次；SLUB 64B/512B 各 1024 次 | 中位数与 IQR 周期、加速比、零泄漏 |
| 调度与 PIP 微基准 | 200 次稳态切换；CPU 0 上 `sem-hog`（nice 0、slice 8）与 `sem-inter`（nice -2、slice 2）5 轮同步唤醒；20-tick 火星探路者试验 | 切换周期、`SemWake2Dispatch`、PIP 节拍加速 |
| 存储与 65 点掉电 | Page Cache 容量 16 页、64 块空间、160 次隔离轨迹访问；ext4 128 KiB 写刷盘、热读与删除；两笔事务 65 点掉电注入 | 命中率、AHCI 吞吐、恢复周期与 `corruptions` |
| 消融组 1（G1 存储） | N=9 轮外加 1 轮预热；基线含 4 个 2 KiB 源码、1 个 64 KiB 大源码 `big.rs` 与 4 个 4 KiB 缓存，深度 32 层提交后回滚至首提交 | 创建、32 层提交、回滚周期、物理页数、盘回写 |
| 消融组 2（G2 路由） | N=9 轮 × 32 次开读共 288 次操作，对比 Ring 0 `BranchContext` 直查与跨任务双信号量 IPC 文件服务 | 中位数与 P95 单次周期、加速比 |
| 消融组 3（G3 大页配额） | N=9 轮 × 4 Worker 共享 2 MiB 模板各写 1 页；另建 Session 32 页派生 ToolCall 8 页账本验证 4 页 VM 加写 `/wt` 统一撞限 | 准备写入周期、物理 4K 页数、`parent_alive` |
| 消融组 4（G4 SMP PIP） | 4 核在线、N=15 次采样；CPU 0 上两级嵌套锁持有者 `hold-b`/`hold-a`、竞争者 `hog-0` 与协调者，CPU 1–3 各 1 个背景负载 | 协调者唤醒拿锁中位数、P95 与 `pip_inherits` |
| 消融组 5（G5 孤儿安全） | 4 核 N=9 轮动态 ELF 双层 fork 孤儿收割；分层安全开销 N=15 轮 × 64 次路径核验 | 孤儿存活数、收割周期、各安全层叠加周期 |

### 8.2 核心子系统微基准与调度同步机理剖析

| 子系统 | 测试项 | 4 核 AHCI DMA 实测结果 | 关键核验状态 |
| :--- | :--- | :--- | :--- |
| 内存管理 | 4 KiB 对比 2 MiB 指针追逐；Buddy O0/O9；SLUB 64B/512B | 17,937 cyc（35 cyc/op）对比 **15,425 cyc**（30 cyc/op，**1.16×**）；Buddy 63 / 67 cyc；SLUB 124 / 124 cyc | `buddy_leaked=0` |
| 调度与 PIP | 切换延迟与 `SemWake2Dispatch`；20-tick 火星探路者 PIP | RR 446 cyc / 64.87M（13t）；MLFQ 355 cyc / **2,620（0t）**；EEVDF 403 cyc / **4.99M（1t）**；PIP **22t → 2t（11.0×）** | `inherits=1, restores=1` |
| 存储与掉电 | Page Cache 命中率；AHCI 128 KiB 写与热读；65 点掉电 | LRU **60.0%** 对比 Clock 45.0%；写加刷盘 364 KiB/s（351,742 us）；热读校验 1,662,862 KiB/s（77 us）；平均恢复 3.34M cyc | `corruptions=0`, `e2fsck=0` |
| Ring 3 隔离 | 1000 次 `SYS_GETPID`、fork 与 4 页 CoW 缺页 | `SYS_GETPID` **118 cyc/call**；fork 146,275 cyc；CoW 缺页 **51,118 cyc/page** | `isolated=ok`, 零泄漏 |

**调度微基准异常现象剖析——为何 EEVDF 的 `SemWake2Dispatch` 高于 MLFQ**：在 5 轮同步信号量唤醒测试中，MLFQ 取得 2,620 cyc（累计 0 tick）的极低延迟，而 EEVDF 均值为 4,989,505 cyc（累计 1 tick）。结合 `sched/mod.rs` 中的 `should_preempt_for_wakeup_on_cpu` 实现与本机 2.495 GHz 100 Hz 时钟参数可以精准还原底层机理：单 tick 长度恰好为 24,949,419 周期，而 $24{,}949{,}419 / 5 = 4{,}989{,}884$ 周期与实测 5 样本均值严丝合缝。这证明 5 轮采样中有 **4 轮在 `Semaphore::up()` 内完成了微秒级即时抢占（0 tick）**，仅有 **1 轮**因为运行中的 `sem-hog` 此时仍满足调度资格且虚拟截止期尚未落后于刚唤醒的 `sem-inter`，按 EEVDF 严格公平判据拒绝立即抢占，推迟至下一个 10 ms 时钟滴答才切换，从而拉高了 5 样本算术均值。相比之下，MLFQ 只要唤醒任务处于更高队列级别即无条件抢占，故 5 轮全部零等待，代价是长期比例公平性弱于 EEVDF；而 RR 完全不触发唤醒抢占，5 轮累计等待 13 ticks（均值 64.87M cyc）。这组对比真实呈现了 EEVDF 在公平性约束与即时抢占之间的算法权衡。

### 8.3 五组单因素消融实测与机理剖析

#### 消融组 1：工作区存储 4 级递进（N=9，32 层提交深度）

| 存储层级 | 创建中位数（cyc） | 32 层提交（med / p95 cyc） | 回滚中位数（cyc） | 物理 4K 页 | CAS 省页 | ext4 盘回写 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1. `ext4_full_copy` | 625,082,712 | 593,158,566（单快照） | 82,096,673 | — | 0 | 741 |
| 2. `naive_file_cow` | 144,850 | 199,775 / 273,275 | 10,350 | 546 | 0 | 0 |
| 3. `ovnfs_class_memtier` | 1,562,125 | 1,859,125 / 1,918,925 | 82,575 | 542 | 0 | 0 |
| 4. `layerfs_cas_manifest` | **1,560,875** | **4,314,550 / 4,376,225** | **30,275** | **26** | **36** | **0** |

**时空权衡剖析——为何第 4 级 32 层提交慢于第 2/3 级**：相比全盘拷贝，LayerFS 将建分支加速 **400×** 并把探索期 ext4 盘回写彻底清零，回滚 P95 稳定在 32,525 cyc。同时应当正面看到，第 4 级的 32 层提交耗时（4.31M cyc，约 1.73 ms）高于无去重拷贝的 `naive_file_cow`（0.20M cyc）与无 CAS 的 `ovnfs_class_memtier`（1.86M cyc），且单次回滚（30,275 cyc）高于无元数据账本的 `naive_file_cow`（10,350 cyc）。究其根源，LayerFS 恪守内核零 SIMD 纪律，全程以纯 32 位标量整型执行 FIPS 180-4 SHA-256：32 轮提交包含 2 次 64 KiB 大文件（16 页）写入与 30 次小文件写入，叠加每层扁平 `Manifest` 哈希计算与 `BTreeMap` 复合，等效纯整型 SHA-256 吞吐约 5–6 万周期每 4 KiB 页。付出这 **1.73 ms 的确定性哈希算力**，换来常驻物理页数从 542–546 页骤降至 **26 页（21× 物理内存压缩，CAS 去重净省 36 页）**，且回滚速度较无扁平 Manifest 的第 3 级快 **2.7×**；在 256–512 MiB 多并发沙箱环境中，这一时空权衡是防止多 Worker 深层历史诱发全局 OOM 的关键设计。

#### 消融组 2：Ring 0 `BranchContext` 直接路由对比跨任务 IPC 文件服务（288 次操作）

| 路径路由方式 | 中位数（cyc/op） | P95（cyc/op） | 加速比 |
| :--- | ---: | ---: | :--- |
| 跨任务 IPC 文件服务守护进程 | 17,659 | 19,403 | 1.00×（基线） |
| **Ring 0 `PCB BranchContext` 直接 VFS 路由** | **5,814** | **7,253** | **3.03×** |

将分支路径绑定在进程控制块内直通内核 VFS 解析，省去了每次开读往返的两次信号量上下文切换、队列自旋争用与跨任务缓冲拷贝，在保持进程树级不可逃逸边界的同时带来稳定 3.03 倍路径访问加速。

#### 消融组 3：4 Worker 共享 2 MiB 模板裂变与双路统一配额（N=9）

| 内存配置（4 Workers） | 初始化与单页写（med / p95 cyc） | 物理 4K 页 | 配额与零连坐核验 |
| :--- | ---: | ---: | :--- |
| 独立 4 KiB 私有拷贝 | 662,375 / 713,025 | 2,048 | 4 份全量副本 |
| **共享 2 MiB 模板（2M→4K 写时裂变）** | **452,550 / 455,775** | **516** | `unified_quota_ok=true`, `parent_alive=true`, `leaked_pages=0` |

4 个并发 Worker 共享 1 份只读 2 MiB 模板（512 页）并各自修改 1 个 4 KiB 私有页，总物理占用仅 516 页，较独立拷贝节省近 4 倍物理内存且准备与写入速度快 1.46 倍；同时 8 页子账本在预占 4 页 VM 后，继续写 `/wt` 触及硬上限即刻被拦且 32 页父会话账本保持存活无损。

#### 消融组 4：4 核 SMP 协调者唤醒尾延迟 2×2 消融（N=15）

| 调度与同步配置 | 中位数（cyc） | P95（cyc） | PIP 继承次数 |
| :--- | ---: | ---: | ---: |
| 1. RR（等权，PIP 关闭） | 299,411,975 | 598,831,925 | 0 |
| 2. EEVDF（等权，PIP 关闭） | 74,876,275 | 149,705,800 | 0 |
| 3. EEVDF + AgentRole QoS（PIP 关闭） | 74,892,200 | 124,777,125 | 0 |
| **4. EEVDF + AgentRole QoS + 传递性 RtMutex PIP** | **36,700** | **25,014,900** | **23** |

**尾延迟跨核节拍边界剖析——为何配置 4 的 P95 仍约为 25.01M cyc**：对比配置 3 与配置 4 可知，仅将协调者权重升至 9548 仍无法打破两级嵌套锁反转，中位数滞留在 74.89M cyc（3 ticks）；启用跨核传递性 PIP 后，中位数暴降至 **36,700 cyc（约 14.7 微秒，较配置 3 降延 2,040×、较 RR 降延 8,158×）**。同时我们也诚实观察到，配置 4 的 P95 为 25,014,900 cyc，恰好等于 2.495 GHz 100 Hz 时钟下 **1 个 tick（24.95M cyc）** 的时长。原因在于样本量 N=15 时 P95 反映最差 1 至 2 次采样，当协调者唤醒瞬间恰好与锁持有者处于短暂非抢占临界区或相邻核调度节拍边界重叠时，该次采样会跨过 1 个时钟节拍（即便如此，仍较 RR 的 24 ticks P95 压低 **23.9×**，较关闭 PIP 的 5 ticks P95 压低 **5.0×**）。后续引入 Tickless 单次触发高精度 LAPIC 定时器可进一步消除这一 1-tick 尾边界。

#### 消融组 5：4 核双层 fork 孤儿收割与分层安全开销（N=9 / N=15）

| 评测项与安全叠加层 | 中位数（cyc） | P95（cyc） | 实测核验结论 |
| :--- | ---: | ---: | :--- |
| **4 核双层 fork 孤儿原子收割（N=9）** | **242,400** | **20,606,409** | 无域残留 1 个 → 自治域残留 **0** 个，回执 72 B，总计收割 9 个 |
| Layer 0：`bare_lookup`（直查基线） | 14,249 | 14,408 | VFS 基础 `stat` |
| Layer 1：`+capsicum_cap_mode` | 13,889 | 14,422 | 处于小于 2.5% 的测量噪声带内，能力位核验近似零开销 |
| Layer 2：`+ovnfs_class_fence` | 40,885 | 41,586 | 增加 26.6k cyc（约 10.7 us）：分支路径规范化、分类与围栏校验 |
| Layer 3：`+occ_epoch_check` | 43,143 | 44,588 | 仅增 2.3k cyc（约 0.9 us）：256 槽零堆单调纪元查询 |

**安全分层开销诚实剖析**：Layer 1 开启 Capsicum 后中位数比 Layer 0 略低 360 cyc，但两者 P95 几乎完全一致（14,422 对比 14,408 cyc）。这一不足 2.5% 的负差完全落入 CPU 缓存预热与微基准测量方差带内，直接证明基于进程标志位与权限位掩码的能力核验几乎不引入额外运行时延迟。安全检查的主要开销集中在 Layer 2 的字符串规范化与围栏表查询（约 10.7 微秒），即便叠加四层完整防护，单次文件元数据查询仍稳定维持在 17.3 微秒以内。

### 8.4 端到端辅助基准与全栈零泄漏核验

在端到端工作区微基准（`AGENT_B1..B4`）中，`wt_create` 仅耗时 139 us（对比全量拷贝 289,542 us），显式 JBD2 落盘 `wt_apply` 耗时 33,365 us（34 次盘回写），后台异步回收 `wt_gc_drain` 仅耗时 4,900 cyc，`PG_ZERO_ON_FREE` 释放清零诚实开销为每页 325 周期（125 增至 450 cyc）。全部微基准、5 组消融与 65 点掉电矩阵结束后，系统严格通过 **`buddy_leaked=0`、`slub_leaked=0`、`slub_large_leaked=0`、`cas_leaked=0`、`domains_leaked=0`** 五项零泄漏门禁。

## 第 9 章 零侵入四实验教学与自动判分体系

### 9.1 零核心侵入补丁解耦设计

传统课程内核常通过维护独立的“作业阉割分支”发布学生题目，极易造成教学代码与主干演进长期割裂。VexelOS 采用**零核心侵入补丁解耦架构**：仓库主干始终保持 100% 完整可运行的参考实现，4 套实验的题目桩代码以可逆标准统一补丁（`labs/lab{1..4}_*/exercise.patch`）独立存放。每份补丁均构造为“零编译警告的最小语义缺失桩”——应用补丁后内核可干净编译并正常启动，但会在对应验证点精准暴露缺失的内核不变量，让学生在真实 4 核系统上定位现象并亲手补齐实现。

### 9.2 四大核心原理实验不变量对照

| 实验编号与目录 | 分值 | 目标源码与函数锚点 | 核心不变量与 4 核自动判分断言 |
| :--- | :---: | :--- | :--- |
| **Lab 1** · `labs/lab1_hugepage_cow` | 25 | `kernel/src/mm/address_space.rs`：`try_handle_user_page_fault` | 先预扣配额再裂变、失败精确回滚、属性无损继承；断言 `HugePage 2M->4K Split`、`cow_2m_splits >= 1`、`ABLATION_G3` 省页与零泄漏 |
| **Lab 2** · `labs/lab2_smp_pip` | 25 | `kernel/src/sync/rt_mutex.rs`：`pip_enabled`、`set_pip_enabled` | 传递性多锁链捐赠、动态开关不动点重算、精确恢复；断言 `Mars Pathfinder PIP`、`Dynamic PIP Rebuild` 与 4 核 `ABLATION_G4` `pip_inherits >= 1` |
| **Lab 3** · `labs/lab3_ext4_jbd2_recovery` | 25 | `kernel/src/fs/ext4/jbd2.rs`：`Ext4Inner::replay_journal` | 两趟恢复、撤销支配 `seq_le(txn.seq, rev_seq)` 与 `JBD2_FLAG_ESCAPE` 还原；断言 JBD2 恢复与 65 点 `bench-crash` 零损坏 |
| **Lab 4** · `labs/lab4_layerfs_cas_sandbox` | 25 | `kernel/src/fs/layerfs/{cas,policy}.rs`：`put_write_buffer`、`is_secret_segment` | 锁外释放重复页防死锁、零残留引用计数与 Secret 零信任拦截；断言去重命中、`cas_pages=0`、`lfs_wb=0`、`secret_deny >= 1` 与 `CONTRACT_DEMO PASS` |

### 9.3 `grade-labs.py` 源码新鲜度防假绿与判分状态机

零外部依赖的 Python 3 自动判分器 `scripts/grade-labs.py` 贯通 `list -> prepare -> grade -> restore` 教学闭环，内置三项防误判机制：第一，**源码新鲜度自动检测（`iso_needs_rebuild`）**，扫描 `kernel/`、`user/`、`boot/` 与核心构建脚本的最新修改时间并与 `build/vexel-os-smoke.iso` 比对，一旦源码更新即强制重编，杜绝学生改完代码忘记重打镜像造成的“旧镜像假绿”；第二，**独立断言解耦**，例如 Lab 1 不依赖聚合状态，即使同时应用多个实验补丁也不会串扰评分；第三，**PASS / FAIL / BLOCKED 三态精准归因**，结合各实验 `panic_markers` 与 QEMU 退出码（正常退出 33）准确区分引发崩溃的失败实验与尚未执行到的被阻断实验，并打印指向精确源码锚点的排障建议。完整函数走读、可用内核辅助 API 速查与排障手册见 [docs/TEACHING_MANUAL.md](./TEACHING_MANUAL.md)。

## 第 10 章 系统局限、演进路线、合规治理与参考文献

### 10.1 客观工程边界、VMware 兼容状态与演进路线

VexelOS 坚持高内聚、可验证与零外部算法依赖的内核原则，以下边界属于明确的工程取舍并指向后续演进方向：

1. **存储与工作区层实现边界**：持久底座实现与 `e2fsck -fn` 互认的 ext4 Extent 与 JBD2 物理块 WAL 核心读写子集（不含 `delalloc`、`htree` 分裂与 `xattr`）；工作区层 `fs/layerfs` 定位为架于 ext4 之上的纯内存态事务覆盖层，无自定义磁盘格式，重启即清空，仅显式 `merge` 经 ext4 JBD2 WAL 落盘。后续可扩展 WAL 支撑的持久化 CAS 引用计数日志，使未合并分支历史支持跨重启恢复。
2. **调度、多核规模与双 ABI 边界**：EEVDF 采用零锁内堆分配的定长任务槽位实现（不含 Linux 6.6 增强红黑树与 PELT 负载衰减）；当前以 4 核 SMP 与 38 项精简正交 ABI 为主验证基线，硬件不支持 PCID 时自动回落标准 CR3 切换。未来可在现有 `PerCpu` 预留 16 核容量基础上扩展 x2APIC、Tickless 单次触发高精度 LAPIC 定时器（进一步消除消融组 4 的 1-tick P95 尾边界）以及面向标准静态 Linux musl 二进制的双 ABI Personality 兼容层。
3. **能力子集与精简网络安全边界**：能力隔离实现了受 Capsicum 启发的不可逆 `cap_enter`、FD 权限单调收窄吊销与单端点 `CAP_NET`（子进程树由 `AgentDomain` 管辖，未实现 `openat(dirfd)` 目录能力树与 `pdfork`）；精简零依赖 TCP/IP 协议栈聚焦受控沙箱单连接明文流式通信，不包含拥塞控制、IP 分片重组与重型外部加密库以维持纯整型零依赖基线。
4. **VMware 实机兼容性状态**：默认生产混合 ISO 全程零 VirtIO 依赖且不含调试退出指令，已面向 VMware Workstation 与 Intel x86_64 宿主 Fusion 完成双模引导、4 核 APIC、PCI AHCI SATA DMA、Intel e1000（82545EM）、PAT WC 分片双缓冲与无串口降级设计，并在 QEMU 8 模式自动化冒烟与 4 核 KVM 评测中全部通过；8 项实机复验步骤归档于 [docs/VMWARE_CHECKLIST.md](./VMWARE_CHECKLIST.md)。

### 10.2 开源许可、架构启发致谢与 AI 合规治理摘要

- **许可与第三方洁净度**：源代码与构建脚本采用 [MIT License](../LICENSE)，文档与插图采用 [CC BY-SA 4.0](./LICENSE-DOCS.md)。全部第三方组件（Limine v9.6.7、Spleen 8×16 点阵字库、`limine 0.5.0` 与 `bitflags 2.13.2`）的校验和与上游完整版权声明均登记于 [docs/THIRD_PARTY.md](./THIRD_PARTY.md) 并随生产 ISO 打包至 `/notices/` 目录。
- **架构理念启发致谢**：内存态页级 CAS 事务工作区层（`fs/layerfs`）的空间四类路径分流与变更围栏语义借鉴自 `stencil-hq/ovnfs`（MIT License），时间维度的 4 KiB 页帧内容寻址去重与不可变扁平快照模型借鉴自 `Ephemeral-AI-Lab/layerfs`；能力模式借鉴自 FreeBSD Capsicum 论文。全部内核实现均为 100% 自主原创 `no_std` Rust 代码（零代码复制），并与统一层次资源容器配额、跨核进程组孤儿收割及多核实时调度深度融合。
- **AI 辅助研发四重门禁摘要**：遵循大赛章程第八条，本项目由参赛团队人工主导核心命题、架构分层、14 级锁序与安全边界定型，使用 `Antigravity Agent (Gemini)` 辅助编码与文档编排，并引入跨模型独立只读对抗审查（Carbon、Astra）查堵并发与安全缺陷。全部产出均经由静态洁净审计（`make verify-iso`）、8 模式动态冒烟（`make test-smoke`）、4 核定量消融（`make bench`）与四实验自动判分（`make grade`）四重自动化门禁核验，完整协作与人工否决记录见 [docs/AI_USAGE.md](./AI_USAGE.md)。正式排版 PDF 由离线 Pandoc 与无头 Chromium 仅嵌入开源字体构建。

### 10.3 参考文献

1. Nightingale, E. B., Chen, P. M., & Flinn, J. *Speculative Execution in a Distributed File System (Speculator)*. Proc. of the 20th ACM Symposium on Operating Systems Principles (SOSP '05), 2005, pp. 191–205.
2. Quinlan, S., & Dorward, S. *Venti: A New Approach to Archival Storage*. Proc. of the 1st USENIX Conference on File and Storage Technologies (FAST '02), 2002.
3. Banga, G., Druschel, P., & Mogul, J. C. *Resource Containers: A New Facility for Resource Management in Server Systems*. Proc. of the 3rd USENIX Symposium on Operating Systems Design and Implementation (OSDI '99), 1999, pp. 45–58.
4. Watson, R. N. M., Anderson, J., Laurie, B., & Kennaway, K. *Capsicum: Practical Capabilities for UNIX*. Proc. of the 19th USENIX Security Symposium, 2010, pp. 29–46.
5. Kung, H. T., & Robinson, J. T. *On Optimistic Methods for Concurrency Control*. ACM Transactions on Database Systems (TODS), 1981, 6(2): 213–226.
6. Stoica, I., & Abdel-Wahab, H. *Earliest Eligible Virtual Deadline First: A Flexible and Accurate Mechanism for Proportional Share Resource Allocation*. Old Dominion University Technical Report TR-95-22, 1995.
7. Sha, L., Rajkumar, R., & Lehoczky, J. P. *Priority Inheritance Protocols: An Approach to Real-Time Synchronization*. IEEE Transactions on Computers, 1990, 39(9): 1175–1185.
8. Pillai, T. S., Chidambaram, V., Alagappan, R., Al-Kiswany, S., Arpaci-Dusseau, A. C., & Arpaci-Dusseau, R. H. *All File Systems Are Not Created Equal: On the Complexity of Crafting Crash-Consistent Applications (ALICE)*. Proc. of the 11th USENIX OSDI, 2014, pp. 433–448.
9. Mei, K., Li, Z., Xu, S., Ye, R., Ge, Y., & Zhang, Y. *AIOS: LLM Agent Operating System*. Conference on Language Modeling (COLM '24), 2024.
10. Wu, Y., Roesner, F., Kohno, T., Zhang, N., & Iqbal, U. *IsolateGPT: An Execution Isolation Architecture for LLM-Based Agentic Systems*. Network and Distributed System Security Symposium (NDSS '25), 2025.
11. *BunshinFork: Fast Memory-Efficient Sandbox Forking for Concurrent Serverless and Agent Workloads*. Systems Research Preprint, 2025.
12. *TideSand: Dynamic Resource-Bounded Sandboxing for Ephemeral AI Tool Execution*. Systems Research Preprint, 2025.
13. *ACRFence: Access-Control and Change-Fencing Primitives for Multi-Agent Workspace Isolation*. Systems Research Preprint, 2025.
14. `stencil-hq/ovnfs`. *Overlay Workspace Filesystem with Path Classification and Change-Time Fences* (MIT License).
15. `Ephemeral-AI-Lab/layerfs`. *Content-Addressed Layered Workspace Filesystem Concepts for Ephemeral Agent Environments*.
16. Intel Corporation. *Intel 64 and IA-32 Architectures Software Developer's Manual, Volumes 1–3*.
17. Serial ATA International Organization / Intel Corporation. *Serial ATA Advanced Host Controller Interface (AHCI) 1.3.1 Specification* & *PCI/PCI-X Family of Gigabit Ethernet Controllers Software Developer's Manual (8254x)*.
18. National Institute of Standards and Technology (NIST). *FIPS PUB 180-4: Secure Hash Standard (SHA-256)*; IETF *RFC 9293 (TCP)*, *RFC 6528*, *RFC 8439 (ChaCha20)*.

---

*本文档依据 [CC BY-SA 4.0](./LICENSE-DOCS.md) 协议发布 · Copyright © 2026 VexelOS Team (T2026102699913644).*
