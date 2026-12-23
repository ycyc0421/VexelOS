# VexelOS 系统设计文档

> **项目名称**：VexelOS v0.7.0 — 面向 AI Agent 并行工具调用的双架构多核白盒教学操作系统内核（`x86_64` & `RISC-V 64`）  
> **参赛信息**：2026 全国大学生计算机系统能力大赛 · 操作系统设计赛 · 华东区域赛 · OS 原理赛道（26OS_HDK · 队伍 ID：T2026102699913644）  
> **构建基线**：Rust Edition 2024（`nightly-2026-12-08`，强制 `cargo build --locked`，单一直接外部依赖 `limine 0.5.0`；源码基线 `f19300c9`，空载官方 KVM 评测合流基线 `520a1dae`）  
> **生产镜像**：`x86_64` `build/vexel-os.iso`（`17,031,168` 字节，SHA-256 `8240639e8c6b4362ab8c94e52cc51f5e7111b354cf50ddae0728742d08a17f6f`）；`RISC-V 64` `build/vexel-os-riscv64.iso`（`16,033,792` 字节，SHA-256 `7f419e60be8700beff4317a4c201bf1a55f2550acfc04cc87e4dc4a64fc7dc63`）  
> **开源协议**：文档与插图采用 [CC BY-SA 4.0](./LICENSE-DOCS.md) · 源代码采用 [MIT License](../LICENSE) · 第三方声明见 [THIRD_PARTY.md](./THIRD_PARTY.md)

## 目录

- [第 1 章 总体定位、威胁模型、双架构分层与透明代码统计](#第-1-章-总体定位威胁模型双架构分层与透明代码统计)
- [第 2 章 双架构 HAL、多核启动与零 VirtIO 驱动栈复用](#第-2-章-双架构-hal多核启动与零-virtio-驱动栈复用)
- [第 3 章 物理与虚拟内存管理、资源账本与只读 ELF 共享](#第-3-章-物理与虚拟内存管理资源账本与只读-elf-共享)
- [第 4 章 执行域真实 CPU 记账、两层公平调度与传递性同步](#第-4-章-执行域真实-cpu-记账两层公平调度与传递性同步)
- [第 5 章 持久化存储底座与内存态工作空间引擎（fs/workspace）](#第-5-章-持久化存储底座与内存态工作空间引擎fsworkspace)
- [第 6 章 执行域事务化资源治理、能力控制与全栈命令走查](#第-6-章-执行域事务化资源治理能力控制与全栈命令走查)
- [第 7 章 Ring 3 执行环境、外部标准 C 验证与白盒教学 HUD](#第-7-章-ring-3-执行环境外部标准-c-验证与白盒教学-hud)
- [第 8 章 实证性能评测：核心单因素、真实分布干扰与长期稳定性](#第-8-章-实证性能评测核心单因素真实分布干扰与长期稳定性)
- [第 9 章 零核心侵入五实验与 Exp E4 双架构教学闭环体系](#第-9-章-零核心侵入五实验与-exp-e4-双架构教学闭环体系)
- [第 10 章 高危并发缺陷攻关实录、工程边界、合规治理与参考文献](#第-10-章-高危并发缺陷攻关实录工程边界合规治理与参考文献)

## 第 1 章 总体定位、威胁模型、双架构分层与透明代码统计

### 1.1 问题背景：面向 AI Agent 并行工具调用的操作系统核心命题

当现代代码助手或自主 AI Agent 在同一代码仓上并行发起多路试错修复、构建、静态分析与批量文件检索时，底层操作系统面临的不再是传统单租户交互式进程，而是**短命、高并发、不可信、反复分支试错与快速丢弃的工具执行子图**。围绕这一真实负载，三个直击操作系统核心原理的根本问题随之浮现：

1. **CPU 公平性问题**：当候选执行域 A 仅运行 1 个前台交互/构建进程，而候选执行域 B 通过 `fork()` 派生 8 个并行扫描子进程时，后者理应拿到前者 8 倍的 CPU 时间吗？
2. **内存与存储账本割裂问题**：当工具向工作区写入临时代码、触发写时复制（CoW）或重复拉起同一只读工具二进制时，虚拟内存与文件系统脏页分别由谁付账？失控子分支为何会连累父会话甚至兄弟分支一同 OOM？
3. **进程树与文件系统残留问题**：当协调者放弃一个失败候选分支时，谁来保证它经双层 `fork()` 逃逸至远端核心的孙进程被 100% 彻底收割，且其修改的文件不会污染主代码树？

在通用 Linux 生态中，开发者通常只能通过用户态胶水层拼接 `git worktree`、`fuse-overlayfs`、`cgroups v2`、Linux Namespaces 与守护脚本来勉强拼装隔离环境。这种“多套割裂子系统事后打补丁”的路径在高频并行工具调用下暴露出五类结构性瓶颈：**目录拷贝与 FUSE 上下文切换放大**、**平铺线程调度下的 `fork` 洪泛抢占**、**匿名页与工作区缓存分账诱发连坐 OOM**、**多锁链控制面尾延迟与跨核孤儿逃逸**，以及**并发加载同一不可变工具镜像导致的物理页重复占帧**。

下表对比了传统用户态拼接方案与 VexelOS 将**执行域（Execution Domain）**直接下沉至 Ring 0 的端到端路径差异：

| 并发沙箱核心路径 | 传统用户态拼接方案（`worktree` + FUSE + `cgroups`） | VexelOS Ring 0 执行域原生路径（`AgentDomain`） | 关键机制与 KVM 实测量化收益 |
| :--- | :--- | :--- | :--- |
| **工作区隔离与路径路由** | 全量目录拷贝或 FUSE 每次系统调用穿越内核↔用户态守护进程双切换 | 内存态 4 层工作空间引擎（`fs/workspace`）+ Ring 0 `PCB BranchContext` 直接 VFS 路由 | 建分支快 **400×**；直查较内核队列对照快 **3.03×**；探索期 `ext4` 盘写 `= 0` |
| **多域并发 CPU 公平** | 线程级平铺调度下，`fork` 8 进程即可抢占单进程兄弟约 88.9% 算力 | 外层确定性 Stride（按域固定权重 + 多核预留）+ 内层 EEVDF + 跨域 `RtMutex` PIP | `1C A1/B8` 份额从 **11.0% → 49.9%**；真实分布 1C 前台总耗降 **64.0%–74.8%** |
| **内存与工作区配额** | 匿名页、CoW 与 Overlay 脏页分账核算，缺乏原子父拒回滚，易连坐 OOM | `Session -> ToolCall` 统一无锁层次账本 `SandboxMemAccount` + 两级延迟退费 $I_{\text{pending}}$ | `Session=8/A=6/B=6` 父拒精确回滚零漂移，100 轮 84,100 ops 零泄漏 |
| **并发工具镜像占帧** | 跨沙箱独立映射或依赖高延迟后台页扫描（KSM），难以保障配额无侧信道 | `mm::elf_cache` 共享不可变 InitRD 只读整页 + 逻辑配额按域独立计费 | `N=4`（$H=25$）精确净省 **100 物理帧**，逻辑配额拒绝点 `39==39` 严格一致 |
| **放弃分支与孤儿回收** | 用户态 `kill -9` 存在竞态空窗，双层 `fork` 脱管孙进程易滞留远端核心 | 五态事务机置 `Closing` 封锁入域 + `reaping_pids[256]` + `IPI_RESCHED` + `join` 离核屏障 | 4 核双层 `fork` 残留由 `1 → 0`，不可伪造 `72B + 56B` 双回执冻结归零 |

VexelOS 是一套从零自主实现的 **`x86_64` 与 `RISC-V 64` 双架构多核白盒教学操作系统内核**（源码基线 `f19300c9` 共 166 个受跟踪 Rust 源文件、103,055 Raw 行 / 88,660 净 SLOC，单一直接外部依赖为 `limine 0.5.0`）。在架构定型阶段，团队明确拒绝“重型 Linux ABI 兼容层 + 用户态 FUSE 胶水”路线，收敛出 **38 项精简正交受控系统调用**，在同一套源树上同时落地两大支柱：

1. **扎实的双架构通用多核 OS 底座**：BIOS/UEFI 双模及 RV64 UEFI 引导、4 核 SMP、两阶段跨核栈交接与跨双架构复用的零 VirtIO 真实硬件驱动栈（PCI/PCIe ECAM `ich9-ahci` SATA DMA、Intel `e1000`、PAT WC / `ramfb` 2D 脏矩形双缓冲 GOP）；Buddy/SLUB、双架构 4K/2M 混合分页、`2M→4K` 在线写时裂变、每核私有 PCID/ASID 世代管理、Sv39 软件 `A/D` 与 VMM ↔ Page Cache 零拷贝共享文件 `mmap`；以及与宿主机 `e2fsck -fn` 互认的 `ext4` Extent + `JBD2` 物理块预写日志及 65 场景掉电撕裂恢复。
2. **以执行域为轴的一等内核资源治理与白盒教学闭环**：上层 86%+ 内核源码、9 个同源静态 `W^X` Ring 3 ELF、独立仓外标准 C 验证工程（零修改 MIT `suckless sbase 0.1 cmp.c`）、开中断四面板实时教学 HUD 以及 5 套 100 分制双架构自动判分实验（叠加 Exp E4 最小离线教学 Harness）贯通全栈，使操作系统原理课程与 AI Agent 并发沙箱前沿命题在同一个白盒内核中统一落地。

### 1.2 多租户并发沙箱威胁模型与信任边界

VexelOS 明确界定系统信任边界：底层硬件平台、UEFI/BIOS 或 OpenSBI 固件、Limine 引导器以及 Ring 0 内核代码共同构成可信计算基（TCB）；协调者（Coordinator）负责创建工作空间、分配执行域权重与内存配额并审查合并结果；任意被派发至 Ring 3 工具执行域的二进制及其动态派生的全部子孙进程，均视为**不可信或潜在失控实体**。

| 威胁向量 | 攻击或失控行为模型 | 内核级防线与确定性响应 |
| :--- | :--- | :--- |
| 凭据读取与路径逃逸 | 沙箱进程尝试读取 `.env`、`.ssh`、`*.key`，或利用 `..` 穿越访问宿主机主树与其他分支 | Layer 0 五级全分量单调路径分类硬拦截返回 `EACCES`；`BranchContext` 路径规范化阻断越界并递增 `sec_denies`；Contract 1 拦截未委托的域内外部路径 `SYS_EXECVE` |
| CPU 进程洪泛抢占 | 恶意子域通过高频 `fork()` 派生大量计算线程，在平铺调度器下挤占单线程兄弟域 CPU | 外层确定性 Stride 按执行域固定权重调度、内层 EEVDF 调度域内线程，`fork()` 零增外层份额 |
| 内存与工作空间连坐 OOM | 失控 Worker 通过匿名页、CoW 写入或工作空间文件耗尽物理页，连累父会话或污染兄弟域 | `SandboxMemAccount` 按 `child -> parent` 原子扣费，父拒精确回滚子级（`Session=8/A=6/B=6` 零漂移），超限返 `ENOMEM` |
| 并发竞写与孤儿逃逸 | 双执行域竞写同一工作空间分支；子进程经双层 `fork` 遗留脱管孙进程滞留远端核心 | 事务化建域获取分支独占写租约（第二写者返 `EBUSY`）；`AgentDomain` 置 `Closing` 封锁入域并经 `IPI_RESCHED` 跨 4 核围剿收割 |
| 权限提升与全局路径逃逸 | 工具子进程试图自我提权至 Coordinator 调度等级，或进入能力模式后继续打开全局路径 | `AgentRole` 强制单调只降不升；`SYS_CAP_ENTER` 不可逆锁死全局路径返回 `ECAPMODE`，入域自动剥离前台 TTY |
| 侧信道残留与越权外泄 | 释放页明文残留被复用读取；通过共享缓存探测他域是否加载某 ELF；经 DNS 隧道外泄数据 | `PG_ZERO_ON_FREE` 归还前标量清零、双架构禁 FP/SIMD；`mm::elf_cache` 逻辑配额独立计费；`CAP_NET` 禁 DNS 仅放单端点，吊销 20 ticks 内熔断 |

### 1.3 四层模块化架构与核心跨子系统 14 级人工约定锁序

VexelOS 自底向上划分为严格无环的四层模块化架构。上层模块仅通过编译期窄接口调用下层服务，绝不产生跨层循环依赖。跨双架构硬件抽象、执行域资源治理与数据控制流如下图所示：

![VexelOS 双架构四层模块化多核内核总体架构与跨层控制数据流](./images/vexelos-arch.svg)

多核操作系统中最棘手的缺陷往往源于隐蔽的 ABBA 锁序环与持关中断自旋锁睡眠。为此，VexelOS 为**核心跨子系统锁**建立了严格的 **14 级人工约定单向偏序**（注：本表覆盖跨子系统协作的关键核心锁，当前内核不含运行时 lockdep 检查器；所有并发边界通过人工锁序审查、跨模型只读对抗审计与 4 核压力回归共同守护）。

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

**跨层锁序反例与“三步解耦模式”**：在真实内核开发中，有四条高频路径天然倾向逆序加锁——① 持 L7 `AddressSpace` 处理文件缺页需调 L3 `Ext4Fs` 阻塞读盘；② 持 L11 `VMM_LOCK` 拆解页表释放帧需向 L14 `ACCOUNT_REGISTRY` 归还配额；③ 持 L12 `CAS_STORE` 查重淘汰重复页需调 L13 `BUDDY` 清零归还；④ 持 L14 `DOMAIN_REGISTRY` 撤销失败域需调 L10 `SCHED` 与 L2 `REGISTRY`。VexelOS 在全部四处统一采用**“短锁拷贝/摘除快照 → 释放当前锁恢复并发与中断 → 锁外阻塞执行或入队单向延迟排空队列”**的三步解耦范式，确保任何执行路径上均不存在违背 L1→L14 偏序的嵌套锁链。

### 1.4 透明分层源码规模与极简依赖统计（基线 `f19300c9`）

为避免将验证套件、交互 UI 或用户态评测工具笼统混算为“纯内核算法行数”，下表对当前源码基线 `f19300c9` 全部受跟踪 `.rs` 文件执行可复算的 **13 项互斥分层统计**（空行与以 `//` 开头的整行注释独立剔除计为净 SLOC，单一直接外部依赖为 `limine 0.5.0` 及其传递依赖 `bitflags 2.13.2`），并独立单列仓外标准 C 验证工程与自动化脚本规模：

| 分层区域（13 项互斥 Rust 明细） | 文件数 | 物理行 (Raw) | 净代码 (SLOC) | 核心职责 |
| :--- | ---: | ---: | ---: | :--- |
| 1. `kernel/src/arch/`（`x86_64` + `riscv64` + 公共） | 23 | 9,031 | 7,249 | 双架构 Per-CPU、APIC/PLIC、OpenSBI、中断陷阱、SMP 同步与系统调用入口 |
| 2. `kernel/src/mm/`（含 `vmm/{x86_64,sv39}` + `elf_cache`） | 14 | 11,503 | 9,824 | Buddy/SLUB、双架构 4K/2M VMM、每核 PCID/ASID、2M→4K 裂变、统一配额与只读 ELF 缓存 |
| 3. `kernel/src/sched/` 与 `kernel/src/sync/` | 15 | 8,581 | 7,237 | 4 核两阶段切换、真实 on-CPU 域记账、外层 Stride + 内层 EEVDF + 跨域 PIP、Ticket 锁 |
| 4. `kernel/src/fs/ext4/` 与 `fs/page_cache.rs` | 7 | 7,041 | 6,186 | 1024 桶零堆 Page Cache（LRU/Clock）、`ext4` Extent + JBD2 物理块 WAL 与 65 场景掉电夹具 |
| 5. `kernel/src/fs/workspace/` | 8 | 4,183 | 3,777 | 4 层内存态工作空间引擎（整文件 SHA-256 CAS、路径围栏、扁平 Manifest、历史页数缓存与三路合并） |
| 6. `kernel/src/fs/`（其余 VFS/InitRD/`/proc`/故障注入） | 5 | 2,034 | 1,761 | 统一 VFS 路由、只读 InitRD、`/proc` 内核遥测与 RAM 覆盖盘故障注入块设备 |
| 7. `kernel/src/drivers/` 与 `kernel/src/net/` | 17 | 8,860 | 7,421 | PCI/PCIe ECAM、共享 INTx 链、AHCI SATA DMA、ATA PIO、Intel e1000、PS/2、TTY 与零依赖 TCP/IP |
| 8. `kernel/src/agent/` 与 `kernel/src/user/` | 18 | 10,346 | 9,056 | 事务化执行域、72B 回执 + 56B CPU 统计、38 项系统调用、静态 W^X ELF 加载器与能力沙箱 |
| 9. `kernel/src/hud/`、`console`、`shell`、`fb`、`font`、`main`、`boot`、`serial` | 12 | 8,265 | 7,139 | IF=1 四面板双架构 HUD、GOP 2D 脏矩形双缓冲、引导初始化、串口与内核运维命令台 |
| **非验证内核源码小计（第 1–9 项）** | **119** | **69,844** | **59,650** | **面向双架构运行的生产内核主体** |
| 10. `kernel/src/verify/`（内核自检、微基准与消融） | 27 | 20,809 | 18,031 | 全栈内核回归自检、Exp C 套件、RDTSC 核心微基准、G1–G5 消融与教学检查点 |
| 11. `user/src/`（不含 `exp_e/`：核心库、`/bin/sh.elf` 与 8 ELF 主体） | 13 | 8,130 | 7,232 | 零依赖双架构系统调用库、`/bin/sh.elf`（含 4 KiB/SLUB 快路径）与 8 个静态 W^X ELF |
| 12. `user/src/exp_e/`（真实分布干扰、长期回收与教学 Harness） | 5 | 4,240 | 3,719 | Exp E2 真实分布合成干扰、Exp E3 100 轮零漂移回收、Exp E4 最小离线双架构教学 Harness |
| 13. `kernel/build.rs` 与 `user/build.rs`（宿主构建脚本） | 2 | 32 | 28 | 仅调用 `std::env` 传递架构链接脚本路径（目标侧纯 `no_std` 共 164 文件 / 103,023 Raw / 88,632 SLOC） |
| **全仓受跟踪 Rust 合计（13 项严格互斥）** | **166** | **103,055** | **88,660** | **单一直接外部依赖 `limine 0.5.0`，双架构 9/9 静态 `W^X` ELF 零 FP/SIMD** |

**仓外独立语言验证工程与自动化脚本（不计入上方 Rust 统计）**：
- **`examples/external-c-cmp/`（独立仓外标准 C 双架构验证工程）**：16 个 C / 头文件 / 汇编 / 链接脚本文件（**1,224 Raw / 1,080 SLOC**，含零修改 MIT 上游 `suckless sbase 0.1` `cmp.c` 82 行与 `arg.h` 65 行，外加 `crt0_{x86_64,riscv64}.S`、`vexel_sys.h`、`vexel_libc_min.c` 与 `domain_runner.c`）+ 双架构自动化测试脚本 `test_dual_arch.sh`（605 Raw / 547 SLOC）。
- **`scripts/`（构建、验证、评测与双架构教学判分脚本）**：13 个 `.sh`/`.py` 脚本文件（`extract_tracelab_dist.py`、`run-exp-e.sh`、`grade-labs.py`、`smoke-test*.sh`、`verify-iso*.sh`、`run-bench.sh`、`build-docs-pdf.sh` 等）。

## 第 2 章 双架构 HAL、多核启动与零 VirtIO 驱动栈复用

### 2.1 `x86_64` 与 `RISC-V 64` 双架构 HAL 对称抽象边界

VexelOS 通过编译期窄接口将 ISA 与板级平台差异严格收口于 `kernel/src/arch/{x86_64,riscv64}/` 与 `kernel/src/mm/vmm/{x86_64,sv39}/` 两个目录内，向架构无关上层暴露统一的 `PerCpu`、单调时钟与跨核同步时钟（`read_cycles` / `read_sync_time`）、中断/陷阱帧、跨核 IPI/TLB Shootdown、页表操作与系统调用寄存器帧抽象。引导层方面，`scripts/build-iso.sh` 使用锁定版本 Limine v9.6.7 与 `xorriso` 生成内置 Legacy BIOS 与 UEFI 双 El Torito 引导项的 `x86_64` 混合 ISO，`scripts/build-iso-rv64.sh` 生成基于 `BOOTRISCV64.EFI` 的 `RISC-V 64` UEFI ISO；两套内核统一基于 Limine Base Revision 3 解析 HHDM 映射偏移、高半核加载基址、全量物理内存图与 GOP/`ramfb` 帧缓冲描述符。

![x86_64 与 RISC-V 64 (Sv39) 双架构对称 HAL 与驱动复用拓扑](./images/dual-arch-hal-symmetry.svg)

| 硬件抽象维度 | `x86_64` 实现（`arch/x86_64` + `vmm/x86_64`） | `RISC-V 64` 实现（`arch/riscv64` + `vmm/sv39`） | 架构无关上层统一契约 |
| :--- | :--- | :--- | :--- |
| **引导与固件** | Limine v9.6.7 BIOS + UEFI 双模单 ISO（`BOOTX64.EFI`） | Limine v9.6.7 UEFI ISO（`BOOTRISCV64.EFI`）+ EDK2 + OpenSBI | Limine Base Revision 3 统一内存图、HHDM 与帧缓冲 |
| **Per-CPU 指针** | `IA32_GS_BASE` + `swapgs` | `tp`（S 模式）+ `sscratch`（U↔S 陷阱交换，入口立即清零） | `arch::percpu::current()` 64B 缓存行对齐结构 |
| **中断与多核控制器** | ACPI MADT + xAPIC + IOAPIC + 100 Hz LAPIC Timer | OpenSBI HSM（核启动）+ SBI Timer (100 Hz) + PLIC（`ctx=2*hart+1`） | 统一 `online=4/4` 上线、`IPI_RESCHED` 与外设 IRQ 注册 |
| **时钟与跨核同步** | 不变频率 `rdtsc` / `rdtsc_ordered`（`lfence;rdtsc;lfence`） | 每核 `rdcycle`（本核记账）+ 全核统一 `rdtime`（跨核等待与并发重叠） | `arch::read_cycles()` + `arch::read_sync_time()` |
| **虚拟内存与分页** | 4 级分页 `PML4->PDPT->PD(2M)->PT(4K)` + 每核 PCID + 硬件 `A/D` + `CR2` | 3 级 `Sv39` `L2->L1(2M)->L0(4K)` + 每核硬件 ASID + 软件 `A/D` 与陈旧 TLB 刷新 + `stval/scause` | `mm::vmm::{walk,map,split_user_2m,invalidate_page}` |
| **跨核刷页同步** | APIC `IPI_TLB_SHOOTDOWN`（向量 `0xF0`）+ `invlpg` | OpenSBI `RFENCE` (`remote_sfence_vma`) + `sfence.vma va, asid` | 自旋锁内嵌刷页轮询与 `SeqCst` 序列号屏障 |
| **系统调用与特权隔离** | `SYSCALL/SYSRET` + `CR4.SMEP` + `EFER.NXE` + 禁 x87/SSE | `ecall/sret` + `sstatus.SUM=0` 隔离 + `scounteren=7` + 禁 F/D/Q/V | 38 项统一正交 ABI 与 `uaccess` 规范地址校验 |
| **PCI 与硬件外设** | Legacy PCI IO 端口（`0xCF8/0xCFC`）+ MSI/IOAPIC + COM1 + i8042 | QEMU `virt` PCIe ECAM（`0x3000_0000`）+ PLIC INTx + `ns16550a` UART | 零分叉复用 `ich9-ahci`、`e1000` 与 GOP/`ramfb` 帧缓冲 |

### 2.2 双架构功能对等矩阵与诚实差异说明

下表汇总同一套内核源树在 `x86_64` 与 `RISC-V 64` 双架构下的子系统功能对等范围与客观边界差异：

| 子系统 / 能力项 | `x86_64`（QEMU KVM & VMware） | `RISC-V 64`（QEMU `virt` EDK2+OpenSBI） | 差异与边界说明 |
| :--- | :---: | :---: | :--- |
| 4 核 SMP 抢占调度、两层 Stride+EEVDF+PIP | 完整支持 | 完整支持 | RV64 每核 `rdcycle` 仅作单核本地记账，跨核就绪等待与并发重叠统一走 `rdtime` |
| 4K/2M 分页、2M→4K 写时裂变、文件 `mmap` | 完整支持 | 完整支持 | RV64 Sv39 在陷阱路径主动维护软件 `A/D` 位、陈旧 TLB 刷新守卫与 `SUM=0` |
| `ext4 + JBD2`（AHCI DMA + `e2fsck -fn == 0`） | 完整支持 | 完整支持 | 两端共用同一套 `drivers/ahci.rs` 与 `fs/ext4/` 代码 |
| Intel `e1000` TCP/IP、`CAP_NET` 单端点隔离 | 完整支持 | 完整支持 | 两端均通过 DHCP + 本地 HTTP `/health` 与 `net_demo.elf` |
| 9 个同源静态 `W^X` ELF + 仓外 `sbase cmp` | 完整支持 | 完整支持 | 均通过 `verify-iso` / `verify-iso-rv64` 与外部 C 静态 `W^X`/零 FP 审计 |
| 开中断四面板 HUD、500 分 5 实验与 Exp E4 | 完整支持 | 完整支持 | x86 使用 PAT WC GOP；RV64 使用 `-device ramfb` 1280×800 双缓冲 |
| Legacy BIOS 引导 / VMware 实机 / KVM 性能评测 | **原生支持** | 仅 UEFI + TCG | 绝对性能周期仅在 `x86_64` KVM 采集，绝不与 RV64 TCG 混比 |

### 2.3 Per-CPU 布局、4 核 SMP 上线握手与防活锁 Ticket 自旋锁

为了使中断处理、系统调用入口与自旋锁嵌套计数完全脱离全局锁竞争，每颗逻辑核心绑定到静态数组 `PER_CPU[MAX_CPUS]` 中 64 字节缓存行对齐的 `PerCpu` 实例，彻底消除跨核缓存行伪共享。其前 4 个字段偏移通过编译期 `const` 断言与裸汇编严格对齐（`x86_64` 为 `gs:[0x00]` / `gs:[0x08]`，`riscv64` 为 `0x00(tp)` / `0x08(tp)`）。在 `RISC-V 64` 陷阱入口 `.Lfrom_user` 中，保存 `t0`/`t1` 后立即执行 `csrrw t1, sscratch, zero` 将 `sscratch` 清零并落栈用户 `tp`，彻底消除后续压栈窗口期非零 `sscratch` 可能引发嵌套故障误判的风险：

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

引导处理器（BSP）枚举全部逻辑处理器后，`x86_64` 为每核分配独立 GDT、TSS 与 IST1–IST3 硬件异常栈（均带 4 KiB 未映射 Guard Page 与 16 KiB 不可执行栈），并统一开启 `IA32_EFER.NXE`、`CR0.WP`、`CR4.PGE`、`CR4.SMEP` 同时置位 `CR0.MP/EM/TS` 永久禁绝浮点与向量寄存器；`RISC-V 64` 经 OpenSBI HSM 拉起全部从核，全核配置 `sstatus.FS = 0`（关闭 FPU）、`sstatus.SUM = 0`（禁止 S 态越权直访用户页）与 `scounteren = 7`（放行 U 态 `rdcycle`/`rdtime`/`rdinstret`）。各 AP 上线前先以 `SeqCst` 同步全局 `tlb_ack_seq` 并登记当前页表根，再发布 `online = true`，闭合慢核漏收刷页 IPI 的竞态空窗，如下图所示：

![4 核 SMP 上线同步、防活锁 TLB Shootdown 与每核私有 ASID/PCID 架构](./images/smp-boot-tlb-shootdown.svg)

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

### 2.4 跨双架构复用的零 VirtIO 驱动栈、共享 INTx 防误断与 RVWMO 序边界

为在不依赖 QEMU 专有 VirtIO 设备的前提下获得真实硬件吞吐并兼顾 VMware 实机与双架构零分叉复用，VexelOS 全栈采用标准 PCI 原生硬件驱动：

1. **PCI / PCIe ECAM 统一枚举与 `PCI_IRQ_CHAIN` 共享 INTx 卸载护栏（`drivers/pci.rs`）**：`x86_64` 使用标准 `0xCF8/0xCFC` 配置端口，`RISC-V 64` 映射 QEMU `virt` 物理基址 `0x3000_0000` 的 PCIe ECAM 窗口（8 个 2 MiB 大页覆盖 Bus 0..15）并在 `0x4000_0000..0x8000_0000` 为固件未分配的 32 位 BAR 兜底赋址。针对 QEMU `virt` 多 PCIe 设备共享 PLIC `IRQ 32..=35` INTx 线与 x86 IOAPIC 共享 GSI 的场景，`pci.rs` 维护静态 32 槽零堆 `PCI_IRQ_CHAIN` 活跃设备表；任意设备调用 `teardown_device_irq` 卸载时，仅置位自身 PCI Command 寄存器 `INTx Disable` 位（bit 10），只有在持 `PCI_IRQ_CHAIN` 锁移除自身并确认同线已无其他存活设备（`removed && !still_in_use`）时才在 PLIC/IOAPIC 侧屏蔽该中断线，彻底杜绝某控制器探测回退误断同线共租设备（如 Intel `e1000` 网卡）中断。
2. **PCI AHCI SATA DMA 与 RVWMO `fence iorw,iorw` 序屏障（`drivers/ahci.rs`）**：枚举 Class `0x01` / Subclass `0x06` 主机总线适配器，映射 ABAR 前向 Buddy 物理图校验无 RAM 重叠并以非缓存强序属性映射；支持至多 4 端口、32 KiB 静态对齐回弹缓冲与单槽 PRDT DMA 提交。在 `RISC-V 64` RVWMO 弱内存序模型下，普通访存与设备 MMIO 写可能被微架构重排，因此每次向 `PxCI` 门铃寄存器写入命令槽位前及 DMA 完成后读回回弹缓冲前，均插入精确的 `arch::mmio_fence()`（对应 RV64 `fence iorw, iorw`），保证 DMA 描述符、数据缓冲与 MMIO 寄存器严格按硬件因果序生效；中断优先 MSI（`x86_64`），回落 IOAPIC INTx 或 PLIC INTx，无 SATA 盘时平滑回退 ATA PIO 或 Limine RAMDisk。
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

SLUB 内核堆（`mm/slub.rs`）提供 `kmalloc-16..2048` 共 8 档固定尺寸缓存，大于 2 KiB 的请求直通 Buddy，空 Slab 立即归还 Buddy 以降低长期内存碎片。这一分层策略在 Exp A 小文件读取优化中发挥了直接作用：对于 `< 4 KiB` 普通文件，将用户态读缓冲按尺寸归档至 `256/512/1024/2048 B` 即可命中内核 SLUB 热缓存，避免为每次短读分配并清零整页 4 KiB Buddy 帧。全部用户私有页、CoW 敏感页、`/wt` 私有映射页与工作空间 CAS 数据页均置位 `PG_ZERO_ON_FREE`，引用计数归零归还空闲链前强制执行 4096 字节标量清零（实测单页增量 325 周期），杜绝跨沙箱内存明文残留。

### 3.2 双架构混合分页、每核 PCID/ASID 与 2 MiB → 512 × 4 KiB 在线写时裂变

虚拟内存层通过 `mm/vmm/{x86_64,sv39}` 为两端提供一致的 4 KiB / 2 MiB 混合分页与地址空间隔离，并落实三项底层安全与并发加固：

1. **纯每核私有 PCID/ASID 状态表与硬件位宽收敛**：废除跨核共享三数组可能引发的多核撕裂与缓存行乒乓，双架构 `switch_cr3` 均采用按 `cpu_id` 分片的纯每核私有静态状态表 `PER_CPU_TLB_SLOTS[MAX_CPUS]`（仅在关中断下由本核独占读写，记录 `(owner_root, global_gen, slot_gen)`），配合仅由 `invalidate_pcid` 递增、`switch_cr3` 只读的槽位失效代际 `INVAL_GEN[4096]` 与全局代际 `GLOBAL_TLB_GEN`，实现零数据竞争。在 `RISC-V 64` Sv39 侧，统一以硬件截断后的 `hw_asid = (asid & hw_mask & 0x0FFF)` 作为本核表下标，当 `hw_mask == 0 || hw_asid == 0` 时强制 `can_noflush = false` 并全刷 TLB；同时 `PcidAllocator::alloc` 将分配模数动态收敛至 `1..=vmm::max_hw_pcid()`，彻底杜绝 `< 12-bit` ASID 硬件（如 9-bit `0x1FF`）发生截断别名越权或退化撞上内核 `ASID 0`。
2. **Sv39 软件 `A/D` 与跨核陈旧 TLB 刷新守卫**：Sv39 可写用户页默认编码 `PTE_D = 0` 以支持 `msync` 脏页收割。多核迁移场景下，若远端核已将内存 PTE 原地置 `PTE_D = 1` 而本核硬件 TLB 仍缓存 `D = 0` 旧条目，进程迁回本核写入时会再次陷出 `scause = 15`。`try_handle_sv39_ad_fault` 在校验 `PTE_V`、叶子 `R|W|X`、`U` 特权级与访存权限全部合法后，若内存 PTE 已满足 `(pte & need) == need`，立即执行本核 `sfence.vma va` 并返回 `AdFaultOutcome::Fixed` 避免误杀健康进程；同时借助 `PerCpu` 单槽 `(last_tlb_refresh_sepc, last_tlb_refresh_va, last_tlb_refresh_scause)` 防死循环守卫（`switch_cr3` 时清零），若同一核连续两次在完全相同三元组命中则转交异常路径，杜绝硬件异常死循环。
3. **唯一 `2 MiB → 512 × 4 KiB` 在线写时裂变协议（`AddressSpace::split_cow_2m_with_quota`）**：当并发沙箱共享的只读 2 MiB 大页模板遭遇首次写入触发写保护缺页（`#PF`）或内核 `uaccess` 写入时，两条路径统一经唯一私有辅助方法 `split_cow_2m_with_quota(template_vma, page_va, nonblocking)` 按 5 步原子协议完成在线裂变，其与 `mm::elf_cache` 双口径分账的完整关系如下图所示：

![2 MiB → 512 × 4 KiB 五步在线写时裂变与 mm::elf_cache 逻辑/物理双口径分账](./images/hugepage-cow-split.svg)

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
I_{\text{pending}}\,: \quad \forall t \in [t_{\text{enqueue}},\, t_{\text{refund\_committed}}),\quad R_1(t) + R_2(t) \ge 1
$$

**形式化交接证明与反例边界**：设某带 `PG_VM_QUOTA_CHARGED` 标记的物理页帧在时刻 $t_1$ 进入一阶队列（`R1.fetch_add(1, SeqCst)`），在时刻 $t_2$ 由一阶排空器搬移至二阶队列，并在时刻 $t_4$ 经 `account.release_vm(n)` 完成配额归还。交接规程强制要求在 $t_2$ **先执行 `R2.fetch_add(1, SeqCst)` 并将退费记录写入 512 槽二阶队列，再在 $t_3 > t_2$ 执行 `R1.fetch_sub(1, SeqCst)`**；二阶排空器则必须在 `release_vm` 已对 `used_pages` 执行原子减法之后（$t_4$），才执行 `R2.fetch_sub(1, SeqCst)`。由此可证：
- 在 $[t_1, t_2)$ 上，$R_1(t) \ge 1 \implies R_1(t) + R_2(t) \ge 1$；
- 在 $[t_2, t_3)$ 上，$R_1(t) \ge 1 \land R_2(t) \ge 1 \implies R_1(t) + R_2(t) \ge 2$；
- 在 $[t_3, t_4)$ 上，$R_2(t) \ge 1 \implies R_1(t) + R_2(t) \ge 1$；
- 在 $t \ge t_4$ 时，`used_pages` 的释放结果已经通过全序屏障对所有核心可见。

因此任意并发核在缺页路径 `try_charge_vm_from_pf` 遇顶时，只要观察到 $R_1 + R_2 > 0$ 即返回 `RetryDeferredDrain`（不记 `quota_hits`）并在开中断任务态协助排空后重试，彻底根除 4 核紧配额幻象 `ENOMEM`（如下图所示）。

![两级延迟退费不变量 I_pending (R1 → R2 先增后减) 无断档交接时序](./images/deferred-refund-ipending.svg)

### 3.4 逻辑/物理双口径分账与不可变 InitRD ELF 只读页共享（`mm::elf_cache`）

显式 2 MiB 模板需要程序主动映射，而真实多工具并发启动往往通过 `execve`/`fexecve` 反复加载同一份不可变静态 ELF 镜像（如 `/bin/sh.elf`、`/bin/contract_demo.elf`、`/bin/bench_concurrent.elf`）。参考 VMware ESX 页面共享与 SOCK 复用边界分析，VexelOS 在 `kernel/src/mm/elf_cache.rs` 实现了架构无关的**不可变 InitRD ELF 只读页共享缓存**：

- **安全收窄边界**：以 `ImagePageKey = (image_generation, object_id, page_offset, permissions)` 为键索引有界缓存（上限 `MAX_ELF_CACHE_FRAMES = 512` 帧 = 2 MiB，LRU 优先淘汰无活跃映射条目）；**仅接受**来自不可变只读 InitRD（`fs_type == "initrd" && ino != 0`）、页对齐、完整覆盖 4 KiB 且权限严格为只读（`PF_W == 0`，仅 `R` 或 `RX`）的整页。栈、参数、可写数据、BSS、非完整尾页以及可变工作空间内程序均保持进程私有。
- **引用计数与锁序守恒**：严格遵守 `AddressSpace -> ELF_CACHE -> BUDDY` 单向无环锁序；物理帧保持“缓存基数 `1` + 活跃进程映射数 `N`”与 `SharedElfChargeLease` 守恒，覆盖 `exec` 中途失败、`fork`、进程退出与 `evict_unused` 全路径。
- **逻辑配额独立、物理帧共享分账**：每个执行域的 `SandboxMemAccount` 仍按单进程逻辑视图独立计费，保证 `elf_cache=off` 与 `elf_cache=on` 的**配额拒绝阈值 100% 确定性一致**，杜绝侧信道探测他域是否已加载同一镜像。以承载全套基准套件的 `/bin/bench_concurrent.elf` 为例：
  - **`x86_64`**：`.text` 24 页（23 整页）+ `.rodata` 3 页（2 整页）共 **$H = 25$** 个可共享只读整页，最小配额拒绝阈值 **`min_quota_off == min_quota_on == 39` 页**；
  - **`RISC-V 64`**：`.text` 16 页（15 整页）+ `.rodata` 3 页（2 整页）共 **$H = 17$** 个可共享只读整页，最小配额拒绝阈值 **`min_quota_off == min_quota_on == 31` 页**；
  - 为根治 SMP 并发下 `fork()` 之后、`execve()` 之前子进程写栈触发 CoW 多扣 1 页的微竞态，用户态配额探针 `fork_enter_exec_probe` 采用双架构 `options(nostack)` 汇编序列，保证子进程跨越 `DOMAIN_OP_ENTER -> SYS_EXECVE -> SYS_EXIT` 全程 **0 条用户栈写指令**。
  - 在物理内存层面，内核冷启动场景下 $N$ 个并发实例净省 $(N - 1)H$ 个物理帧（$N=4$ 省 `75` 帧）；在交互式 Shell 会话下，协调者与 $N$ 个并发 worker 共同复用同一组 $H = 25$ 帧，净省 $N \times H$ 个物理帧（$N=4$ 精确净省 **`100` 帧 / 400 KiB**，元数据仅 `3,072 B` 即保守 1 页），并在 `F1:Memory` HUD 实时双口径展示。

### 3.5 统一 VMM 与 Page Cache 文件映射及可睡眠 `#PF` 并发边界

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

上述状态机系统性闭合了三类高危并发竞态：**① 阻塞读盘期并发 `munmap`/`remap`**：第三步重获锁后核验 VMA 起始地址、长度、文件 `(dev_id, ino)`、文件偏移与权限五元组，任一不匹配立即释锁调用 `unpin_mmap_block` 防止页帧泄漏或 UAF；**② 同地址空间多线程同时缺页同一页**：后完成读盘的线程在第三步 `walk_va_in` 发现 `mapped == true`，立即释锁解钉返回 `Ok(())` 避免重复扣费与覆盖 PTE；**③ 同 Inode `W^X` 反别名**：建 VMA 阶段在单锁内扫描同 Inode 既有映射，若已存在 `PROT_EXEC` 则拒绝 `PROT_WRITE`，反之亦然，从源头切断只读执行段被他处写别名篡改的攻击面。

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

通过 `TaskState::Switching` 隔离窗口，任意内核栈在任何时刻至多被一颗核心独占；全部多核空闲任务、64 槽执行域数组与就绪队列容量均在 `.bss` 或锁外预分配，确保调度临界区内零堆扩容。两阶段栈交接、外层 Stride、内层 EEVDF 与跨域传递性 PIP 的协同关系如下图所示：

![两阶段跨核栈交接、外层 Stride + 内层 EEVDF 与跨域传递性 RtMutex PIP](./images/sched-two-phase-stride-eevdf-pip.svg)

### 4.2 执行域真实 on-CPU 运行时间记账（72B 回执 + 56B `DomainCpuStats`）

早期 `ExecutionReceipt::cpu_cycles` 采用域创建至关闭的首尾时钟差值（墙钟 `elapsed_cycles`），会将阻塞睡眠时间误算作 CPU 消耗。为保持既有 72 字节二进制 ABI 100% 向后兼容，VexelOS 保留 `ExecutionReceipt` 原布局并明确标注其 `elapsed_cycles` 语义，同时通过 `DOMAIN_OP_STATS_V1 (11)` 新增严格 56 字节零填充的版本化结构 `DomainCpuStats`：

```rust
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DomainCpuStats {
    pub version: u32,               // +0x00 (4B): 结构体版本号（当前 = 1）
    pub reserved: u32,              // +0x04 (4B): 显式对齐保留
    pub runtime_cycles: u64,        // +0x08 (8B): 真实 on-CPU 运行硬件周期累计
    pub runnable_wait_cycles: u64,  // +0x10 (8B): 就绪队列等待时间累计（跨核同步时钟）
    pub context_switches: u64,      // +0x18 (8B): 域内累计上下文切换次数
    pub migrations: u64,            // +0x20 (8B): 跨核迁移次数
    pub cpu_weight: u32,            // +0x28 (4B): 执行域固定权重 w ∈ [10, 1000]（默认 100）
    pub pip_boost_events: u32,      // +0x2c (4B): 参与跨域 PIP 提权次数
    pub active_tasks_peak: u32,     // +0x30 (4B): 域内并发活跃任务数峰值
    pub flags: u32,                 // +0x34 (4B): FROZEN | ACCOUNTING_ON | HIER_SCHED | CLOCK_ANOMALY
}
const _: () = assert!(core::mem::size_of::<DomainCpuStats>() == 56);
```

核心结算函数 `sched::eevdf::settle_domain_runtime_ex` 在时钟滴答、上下文切换、角色变更（先结算再修改 `agent_role`）、入域与退出路径共用同一套无堆纯整数逻辑：
- **同刻防重计**：结算开始即计算 `delta = now_tsc - *last_tsc` 并立即更新 `*last_tsc = now_tsc`，确保同一时间戳下先 Tick 后 Switch 时第二次 `delta == 0`；
- **非单调时钟容错与跨核时钟分离机理**：若出现 `now_tsc < *last_tsc`，仅置位 `CLOCK_ANOMALY` 标志并刷新游标、返回 `delta = 0`，绝不对 `runtime_cycles` 或 `pass` 做负扣减。在 `RISC-V 64` SMP 上，由于硬件 `rdcycle` 属每核非同步计数器（不同 hart 的指令周期计数起点与速率在 TCG/异构核上存在天然偏斜），绝不可将核 A 的 `rdcycle` 与核 B 的 `rdcycle` 直接相减。为此 VexelOS 严格分离双时钟语义：**本核 on-CPU 记账**使用 `arch::read_cycles()`（热切开关或任务迁移时对远端核写入 `last_account_tsc[c] = 0` 令其下次用本核时钟原地锚定）；而**跨核 `runnable_wait_cycles`**（任务在核 A 入队、在核 B 出队）以及多核并发重叠判定则统一采用全核共享同步时钟 `arch::read_sync_time()`（`x86_64` 序列化 `lfence; rdtsc; lfence` / `riscv64` 全核共享 CLINT `rdtime`），彻底根治跨核时钟倒挂与负等待失真；
- **代次防污染**：`SCHED` 内预分配带 `generation` 代次的执行域记账槽位，`close` 瞬间冻结 `frozen_cpu_stats` 供 `destroy` 前精确读取，槽位复用递增代次杜绝历史串账。实测 60 ms 纯睡眠域的 `runtime_cycles / wall_cycles` 仅 `0.006%–0.007%`。

### 4.3 外层确定性 Stride + 内层 EEVDF + 跨域传递性 PIP

在传统平铺调度（Flat EEVDF）下，若执行域 A 运行 1 个线程而执行域 B 通过 `fork()` 派生 8 个线程，等权配置时 A 会被压制至约 $1/9 \approx 11.1\%$ 的 CPU。借鉴 *Resource Containers*（OSDI'99）、*Lottery/Stride Scheduling*（OSDI'94 / MIT'95）与 *EEVDF*（ODU'95），VexelOS 实现了**两层确定性公平调度器**（支持运行时无堆热切换 RR / MLFQ / EEVDF 及平铺/分层对照）：

1. **外层执行域确定性 Stride 调度与三大核心不变量**：每个执行域维护固定权重 $w \in [10, 1000]$（经 `DOMAIN_OP_SET_CPU_WEIGHT` 设置）、累计虚拟行程 `pass` 与跨切片余数 `pass_rem`（比例常数 $K = 6000$，消除高频小切片整数截断漂移）：
   $$
   \Delta\,\text{pass} = \left\lfloor \frac{\Delta\,\text{cycles} \cdot K + \text{pass\_rem}}{w} \right\rfloor
   $$
   外层调度器严格守护三条不变式：
   - **`fork()` 零增外层份额证明**：任意执行域的步长系数仅取决于域级常量 $K / w$，与域内活跃任务数 $m$ 完全无关。当域 B 派生 $m$ 个子线程并发运行时，所有子线程消耗的真实 `Δcycles` 均叠加至同一个域槽的 `pass` 上，因此无论 $m=1$ 还是 $m=8$，域 B 的虚拟行程推进速率恒等于 $\text{CPU}_B \cdot K / w_B$；稳态下两活跃域始终满足 $\text{CPU}_A / w_A \approx \text{CPU}_B / w_B$，从而彻底免疫 `fork` 洪泛抢占。
   - **睡眠唤醒防囤积反例与夹紧机制**：若域 A 阻塞休眠 10 个时间片期间域 B 持续推进 `pass` 至 $P_B$，当域 A 唤醒时若保留其陈旧的低 `pass` $P_A \ll P_B$，则域 A 将在接下来 10 个时间片内独占 CPU“饿死”域 B（信用囤积攻击）。因此唤醒时调用 `clamp_domain_wakeup_pass` 将休眠域的 `pass` 向上夹紧至其余活跃域的最小 `pass`（`pass = pass.max(min_active_pass)`），确保唤醒后立即与兄弟域按既定权重平分后续切片（Exp C 确定性轨迹实测唤醒后精确 `10/10`）。
   - **多核在途预留与工作守恒**：多核并行选域时，正在某核运行的域预先累加当前切片的 `reserved_pass_delta`，`pick_next_domain` 比较 `effective_pass = pass + reserved_pass_delta` 并按 `(effective_pass, pass, idx)` 确定性打破平局，切走时按实际消耗冲销剩余预留；某域并行度不足时（如 4 核 `A1/B8`），空闲核心自动工作守恒地借给有可运行线程的域（实测 `A = 24.9%` 满 1 核、`B = 75.1%` 满 3 核）。

2. **内层定长槽位 EEVDF 与单调 `AgentRole` QoS**：被选中的执行域内部运行纯整型定长槽位 EEVDF（`VTIME_SCALE = 1024`，基准权重 `NICE_0_WEIGHT = 1024`，配合每任务余数累加器 `vtime_rem` 消除多权重切片截断误差，不含 Linux 6.6 红黑树与 PELT）：
   - **加权平均虚拟时钟**（仅对公平可运行集合 $\mathcal{R}$ 实时计算）：
     $$
     V = v_0 + \left\lfloor \frac{\sum_{i \in \mathcal{R}} w_i (v_i - v_0)}{\sum_{i \in \mathcal{R}} w_i} \right\rfloor, \qquad v_0 = \min_{i \in \mathcal{R}}\, v_i
     $$
   - **有界滞后与资格判定**：任务阻塞休眠时保留有界滞后 $\text{lag}_i = \text{clamp}(V - v_i,\, [-\text{vslice}_i, +\text{vslice}_i])$，唤醒时据此恢复合格起始时间 $\mathit{ve}_i$；任务具备调度资格当且仅当 $\mathit{ve}_i \le V$。
   - **虚拟截止期选择**：在全部具备资格的可运行任务中选择虚拟截止期最小者：
     $$
     \mathit{vd}_i = \mathit{ve}_i + \left\lfloor \frac{\text{slice}_i \cdot 1024 \cdot 1024}{w_i} \right\rfloor
     $$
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

### 5.1 统一 VFS、零堆 Page Cache 与 `ext4 + JBD2` 两趟撤销支配恢复

统一 VFS 维护四大挂载点：`/`（只读 InitRD）、`/proc`（实时内核遥测）、`/mnt/ext4`（可读写 `ext4` 核心子集）与 `/wt`（内存态工作空间引擎）。`fs/page_cache.rs` 采用静态 1024 桶开放寻址零堆哈希表，通过 `io_pinned`、`wal_pinned`、`mmap_pinned` 三类计数保护在途块并支持 LRU / Clock 在线热切；`mmap` 解映射通过 `PAGE_CACHE -> DEFERRED_MMAP_UNPINS` 单向延迟队列安全解钉，避免反向锁序冲突。

`fs/ext4/` 实现与宿主机 `e2fsck -fn` 互认的 `ext4` Extent 树（支持深度 5、满叶分裂与稀疏块）与 `JBD2` 物理块 WAL 核心读写子集（受控子集显式关闭 `metadata_csum`/`64bit`/`dir_index`/`orphan_file`/`flex_bg`，不含 `delalloc`/`htree`/`xattr`）。所有元数据事务包裹在 RAII `Ext4TxGuard` 中遵循 `data=ordered` 顺序，挂载恢复采用严格两趟算法（`fs/ext4/jbd2.rs`）：Pass 1 扫描完整提交事务并收集 `JBD2_REVOKE_BLOCK` 撤销表；Pass 2 按序列号重放时严格执行撤销支配判定（`seq_le(txn.seq, rev_seq)`，采用有符号差值 `(a.wrapping_sub(b) as i32) <= 0` 正确抵御 32 位事务序号回绕）与魔数反转义（若业务数据块首 4 字节恰巧撞上 `JBD2_MAGIC = 0xC03B3998`，入志时置 `JBD2_FLAG_ESCAPE` 清零首 4 字节，重放时精准还原）：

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

为定量验证崩溃一致性，内置 `FaultInjectBlockDevice` 在 RAM 覆盖盘上针对两笔特制 `ext4` 事务的真实块层写流（40 次写、12 次硬件刷盘）穷举注入 **65 个软件块层故障场景**（41 个整块写前/写后掉电点 + 24 个 4 KiB 跨 512 B 扇区部分落盘撕裂切面）。每次截断重启后丢弃缓存重新挂载校验，文件系统必须精确收敛至三个合法原子状态之一（完整流程与工作空间 53-bit `Slot+Gen` 位域布局见图 5-1）：

| 一致性状态切面 | 文件系统精确语义定义 | 65 场景掉电实测命中数 |
| :---: | :--- | ---: |
| **S0（基线前像）** | Txn 1 尚未提交或遭撕裂回滚：仅存 `/tx_alpha.txt`（`ALPHA-V0`），`/tx_beta.txt` 与 `/tx_gamma.txt` 均不存在 | 24 |
| **S1（Txn 1 提交态）** | Txn 1 已完整提交（经重放或已落盘），Txn 2 未提交或遭撕裂回滚：`/tx_alpha.txt`=`ALPHA-V1`、`/tx_beta.txt`=`BETA-V1` | 32 |
| **S2（Txn 2 提交态）** | Txn 2 完整提交：`/tx_alpha.txt`=`ALPHA-V2`、`/tx_beta.txt` 已原子删除且空间归还、`/tx_gamma.txt`=`GAMMA-V2` | 9 |

实测触发 `jbd2_replays=26`、`torn_rollbacks=4`、**`corruptions=0`**，且外层实盘工作镜像经宿主机 `e2fsck -fn` 校验退出码严格为 0。

![ext4 + JBD2 两趟撤销支配恢复与工作空间 53-bit Slot+Gen 矢量位域](./images/jbd2-recovery-and-slotgen.svg)

### 5.2 内存态工作空间引擎（`fs/workspace`）定位与四项精确工程边界

架设于 `ext4 + JBD2` 持久底座之上的 `kernel/src/fs/workspace/`（8 个文件，4,183 Raw / 3,777 SLOC，挂载点 `/wt`）是纯内存态（RAM-backed）工作空间覆盖层，不定义独立磁盘格式，系统重启即清空。其路径分类与变更围栏设计思想受 `stencil-hq/ovnfs` 启发，扁平清单与内容寻址版本历史思路受 `Ephemeral-AI-Lab/layerfs` 启发，全部为 100% 自主原创 `no_std` Rust 实现。为确保技术口径严谨无夸大，本节明确声明以下**四项精确工程边界**：

1. **整文件 blob 去重粒度**：采用**整文件 blob 内容寻址（纯 32 位整型 FIPS 180-4 SHA-256），以 4 KiB 物理页承载**（两个不同大文件即使恰有单页相同也不会跨文件单页去重）。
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

### 5.5 Layer 2：53-bit `Slot+Gen` 句柄、`Change-Time Fence` 与单一总账

Layer 2（`fence.rs`、`overlay.rs`）为工作空间条目合成 53 位无符号文件标识（详细矢量位域结构见图 5-1 下半面板）：低 30 位为层内合成 Inode 编号，第 30–31 位 `IdSpace` 区分 `0=Base`（宿主基线）、`1=Upper`（活跃脏层）与 `2=Frozen`（历史提交层），第 32–45 位 14 位 `Generation` 在 `create`/`discard` 时单调递增（绕回跳过 0）使旧句柄精准返回 `ESTALE`，第 46–52 位 7 位 `Slot` 索引 64 槽 `CheckoutRegistry`（槽 0 为无效哨兵），高 11 位恒为 0 以确保全 53-bit 兼容 POSIX `stat` 与无损整型表示。

- **`SeqCst` `Change-Time Fence` 变更围栏**：Cache 类构建产物默认零拷贝透传宿主机基线；一旦宿主机在分支创建（记录 `fence_epoch`）后修改了某缓存文件，`note_host_path_change` 以 `SeqCst` 递增全局 `CHANGE_EPOCH` 并写入 1024 项有界日志 `HOST_CHANGE_LOG`（满时淘汰最旧 256 项并推进保守下界 `HOST_CHANGE_EVICTED_FLOOR`）。分支读取命中 `host_path_epoch(abs) >= wt.fence_epoch` 时立即掩蔽返回 `NotFound`，迫使沙箱在隔离层重建缓存。
- **单一总账 `WorkspaceQuotaLedger` 与归还扣费保护**：单一总账严格维持 `charged_pages == history.unique_cas_pages() + dirty.dirty_pages()`；在域销毁或关闭调用 `restore_or_transfer_from` 归还账本所有权时，严格先核验 `target.try_charge_wt(...)` 返回结果——若扩容或非父子转移时目标账本已满，绝不把未扣成功的页数写入 `self.charged_pages`，彻底根绝后续释放欠扣引发的配额逃逸。

### 5.6 Layer 3：文件级 SHA-256 三路合并矩阵与 4 MiB 前像故障边界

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

预检通过后，阶段一在 **4 MiB 有界预算（`MAX_APPLY_SNAPSHOT_BYTES`）** 内采集待覆写宿主文件旧内容至 `BeforeImage`；阶段二逐操作经 `ext4/JBD2` 持久化。为避免将“运行时尽力补偿”与“跨多文件掉电原子事务”混为一谈，下表清晰界定两类故障场景下的真实边界与恢复语义：

| 故障类型 | 触发条件 | 系统实际行为与数据一致性保障 | 后续恢复路径 |
| :--- | :--- | :--- | :--- |
| **运行时 I/O 错误 / 校验失配** | 阶段二写入第 $k$ 个文件时磁盘返回错误或回读 SHA-256 不一致 | 立即中止后续写入；逆序删除前 $k-1$ 个新建文件并逐一写回 RAM 中的 4 MiB `BeforeImage`；向调用方返回错误码 | 宿主目录恢复至合并前逻辑一致态（若待改写总量超 4 MiB，阶段一即拒绝启动以保边界明确） |
| **合并中途宿主机突然掉电** | 第 $k$ 个文件尚未落盘或仅部分提交时物理断电 | 内存态 `BeforeImage` 随断电丢失；底层 `ext4` 由 `JBD2` 保证**单文件级元数据与目录项 100% 不损坏**（`e2fsck -fn == 0`），前 $k-1$ 个文件处于新态、第 $k$ 个文件处于完整旧态或完整新态 | 重启后 `JBD2` 自动重放/回滚至单文件一致切面，不出现孤立块或目录环；跨文件原子性须通过后续跨文件 WAL 演进获得 |

若分支属于 `First-Commit-Wins` 兄弟探索组，胜出后立即作废落败兄弟并交由低优后台线程 `wt-trash-gc`（`IdleGc` 角色）异步回收。

## 第 6 章 执行域事务化资源治理、能力控制与全栈命令走查

### 6.1 执行域事务化状态机、进程级路由、跨核围剿与 72B 回执

执行域（`kernel/src/agent/domain.rs`）是 VexelOS 串联 CPU、内存、工作空间与进程树的核心对象，全局 `DOMAIN_REGISTRY` 以纯静态零堆槽位管理最多 64 个执行域（单域 64 成员槽 + 256 收割槽）。其端到端派发、事务建域、两层调度与跨核围剿闭环如下图所示：

![以执行域为核心的统一资源治理、两层公平调度与跨核收割闭环](./images/execution-domain-arch.svg)

1. **五态事务状态机与 `DomainCreateTx` 严格逆序回滚**：域生命周期严格遵循 `Creating -> Active -> Closing -> Draining -> Closed`。建域通过 RAII 守卫 `DomainCreateTx` 按序执行 ① 预留带代次 `Creating` 域槽 → ② 申请分支独占写租约（`checkout::acquire_write_lease`，同分支第二写域确定性返 **`EBUSY`**，并行探索须显式 `wt branch`）→ ③ 派生 `ToolCall` 子账本并按**共同父级净额语义**改绑存量工作空间页（避免先扣子再退父触发假 OOM）→ ④ 预分配 `SCHED` 执行域 CPU 记账槽。任一步失败（含 64 域槽满）触发 `DomainCreateTx::drop` 在 `DOMAIN_REGISTRY` 锁外按 **4 → 3 → 2 → 1** 严格逆序撤销，完整状态迁移与跨核孤儿围剿时序如下图所示。

![AgentDomain 五态事务机、DomainCreateTx 逆序回滚与跨 4 核孤儿围剿时序](./images/domain-lifecycle-orphan-reap.svg)

2. **进程级工作区挂载视图（`agent/branch.rs`）**：进程入域后绑定不可脱离的 `BranchContext`，跨 `fork`/`execve`/`fexecve` 强制继承。`route_posix_path` 将分支域内 POSIX 路径在 Ring 0 透明重定向至绑定工作区，仅放行只读系统 `/bin/*.elf`（未委托的域内外部路径 `SYS_EXECVE` 触发 Contract 1 返回 `EACCES (-13)`），越界访问主树或兄弟分支一律判 `EscapeDenied` 并递增 `sec_denies`：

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

### 6.3 精简零依赖裸机 TCP/IP 协议栈与 `CAP_NET` 单端点熔断

`kernel/src/net/` 在零第三方库条件下自主实现精简 L2–L4 协议栈（Ethernet、ARP、IPv4、ICMP、UDP/DHCP、DNS 客户端与 16 槽主动连接 TCP 状态机，不含拥塞控制与 IP 分片重组），落实四项安全与多核并发机制：
- **密码学安全初始序列号**：每次建连前在获取 `TCP_TABLE` 锁之前从内核纯整数 ChaCha20 CSPRNG（`arch/random.rs`，对外同步提供 `SYS_GETRANDOM = 223`）采样 32 位 TCP ISN（RFC 6528）。
- **4 核 PIP 串行化轮询**：多核并发收发受支持传递性 PIP 的 `NET_POLL_LOCK` 保护，防止低优后台连接任务持锁拖累高优协调者网络响应。
- **能力模式单端点白名单与 DNS 封锁**：进入能力模式后永久封禁 `SYS_NET_RESOLVE` 阻断 DNS 隧道外泄，仅放行授权单一 `IP:Port` 端点，未授权外连即刻拒绝并写入审计环。
- **即时吊销熔断状态跃迁**：

| 阶段 | 内核触发动作 | TCP 控制块与等待队列状态 | 实测时间边界 |
| :--- | :--- | :--- | :--- |
| 1. 授权建连 | 协调者签发限定 `(dst_ip, dst_port)` 的 `CAP_NET` 令牌并交由沙箱调用 `SYS_NET_CONNECT` | 创建 TCP 槽并绑定 `cap_token_id`，状态 `ESTABLISHED` | 常规 TCP 3 次握手 |
| 2. 越权阻断 | 沙箱尝试解析任意域名（`SYS_NET_RESOLVE`）或连接未授权端点 | 直接拒绝返回 `EACCES`/`ECAPMODE`，写入 `AUDIT_RING` (`NET_DENY`) | 零发包即时拦截 |
| 3. 令牌吊销 | 协调者调用 `SYS_CAP_REVOKE(token)` 沿 `CAP_TREE` 级联作废后代令牌 | `net::revoke_cap_connections` 置 `revoked = true` 并唤醒全部阻塞读写线程 | 释锁后即时唤醒 |
| 4. 熔断回收 | 被唤醒线程在 `SYS_READ`/`SYS_WRITE` 返回 `-EACCES`，驱动发送 `RST` 并释放槽位 | 活跃 TCP 槽归零，无内存与描述符残留 | **≤ 20 ticks（200 ms）** |

### 6.4 端到端全栈命令走查：`domrun` 穿越 Ring 3 至 Ring 0 全子系统

为了将第 2–7 章的各子系统串联为一条可直观追踪的全栈数据与控制流，本节以用户在 `/bin/sh.elf` 中依次键入的两条真实命令为例，逐跳剖析内核内部执行轨迹：

```text
vexel-sh> domrun fix_bug 256 cat patch.rs   # 场景 A：合法读取工作空间修改文件
vexel-sh> domrun fix_bug 256 cat .env       # 场景 B：尝试窃取凭据被零信任围栏硬拦截
```

1. **Ring 3 解释器解析与事务建域（`user/src/bin/sh/wt_dom.rs` → `SYS_AGENT_DOMAIN`）**：`/bin/sh.elf` 不分配任何堆内存，直接在定长栈帧解析分支名 `fix_bug`、内存上限 `256 KiB`（64 页）与命令 `cat`，通过 `SYSCALL`（`x86_64`）或 `ecall`（`RISC-V 64`）陷入 Ring 0 调用 `SYS_AGENT_DOMAIN(DOMAIN_OP_CREATE)`。内核在 `DomainCreateTx` 保护下按序完成四步装配：① 在 64 槽 `DOMAIN_REGISTRY` 预留带代次的 `Creating` 槽位；② 获取 L2 `REGISTRY` 锁验证 `fix_bug` 存在并授予独占写租约（若并发第二个 `domrun` 指向同一 `fix_bug` 立即返回 `EBUSY`）；③ 从当前 `Session` 父账本派生上限为 64 页的 `ToolCall` 子账本，并以共同父级净额语义改绑 `fix_bug` 存量工作空间页；④ 在 L10 `SCHED` 锁内分配带 `generation` 的执行域 CPU 调度槽（默认权重 `w = 100`），随后将状态跃迁至 `Active`。
2. **子进程派生、入域与只读页共享加载（`SYS_FORK` → `DOMAIN_OP_ENTER` → `SYS_EXECVE`）**：父 Shell 调用 `SYS_FORK` 克隆地址空间（此时所有只读用户页及 2 MiB 模板保持 CoW 共享，物理帧引用计数加 1）。子进程调用 `DOMAIN_OP_ENTER(domain_id)` 永久绑定 `BranchContext(fix_bug)`、自动剥离前台 TTY 并切入 `ToolCall` 子账本与外层 Stride 域槽。若执行外部静态工具，子进程发起 `SYS_EXECVE` 时，`mm::elf_cache` 在 `AddressSpace -> ELF_CACHE -> BUDDY` 锁序下命中不可变 InitRD 只读整页，物理层零新增 Buddy 帧复用，逻辑配额层仍向该 `ToolCall` 账本如实扣减。
3. **两层公平调度与真实 on-CPU 记账（`sched/eevdf.rs`）**：在 4 核 SMP 上，子进程与系统中其他并发执行域由外层 `pick_next_domain` 按 `effective_pass = pass + reserved_pass_delta` 确定性仲裁，内层由定长槽位 EEVDF 按 `vd_i` 选出执行线程；每次时钟滴答与两阶段 `Switching` 上下文切换均调用 `settle_domain_runtime_ex` 将真实硬件运行周期累加至 `DomainCpuStats::runtime_cycles`，并在核间迁移时通过 `read_sync_time()` 精确结算 `runnable_wait_cycles`。
4. **Ring 0 透明路径路由与五级策略裁决（`agent/branch.rs` → `fs/workspace/policy.rs`）**：
   - 在**场景 A（`cat patch.rs`）**中，子进程调用 `SYS_OPEN("patch.rs")`，内核经 `route_posix_path` 将相对路径规范化并直接路由至 `/wt/fix_bug/patch.rs`（跳过用户态 FUSE 往返）；`policy::classify` 判定其为 `PathClass::Source`，由 `overlay.rs` 在恒定两层视图（`dirty` + 扁平 `head_manifest`）命中已提交的 SHA-256 CAS 物理页并经 4 KiB 流式栈中转返回 `fn_fix_v1`。
   - 在**场景 B（`cat .env`）**中，`policy::classify` 逐分量扫描命中 `is_secret_basename(".env")`，按 `Hidden > Secret > Cache > Local > Source` 全序单调归类为 `PathClass::Local { is_secret: true }`，立即拒绝打开并在叶锁写入 64 槽 `AUDIT_RING` (`SECRET_DENY`)，释锁后递增所属执行域 `sec_denies` 计数，向 Ring 3 返回 `-13 (EACCES)`。
5. **关域围剿、退费排空与双回执归档（`DOMAIN_OP_CLOSE` → `STATS_V1` → `DESTROY`）**：父 Shell 等待子进程退出后调用 `DOMAIN_OP_CLOSE`，内核将域状态置为 `Closing` 封锁并发 `fork` 入域，向全部残留成员与 `reaping_pids[256]` 广播 `IPI_RESCHED` 并执行 `join` 离核屏障；进入 `Draining` 排空 $R_1 \to R_2$ 延迟退费队列，冻结不可伪造的 **72 字节 `ExecutionReceipt`**（含 `exit=0/1`、`peak_pages`、`sec_denies=0/1`、`created/modified/deleted`、`branch_gen`、`elapsed_cycles`）与 **56 字节 `DomainCpuStats`**（含真实 `on_cpu_cyc`、`ctx_sw`、`weight`），最后按净额将保留工作空间归还 `Session` 父账本并释放写租约，系统各项物理帧与对象泄漏严格归零。

## 第 7 章 Ring 3 执行环境、外部标准 C 验证与白盒教学 HUD

### 7.1 38 项正交受控系统调用 ABI 与双架构陷阱帧对照

双架构通过 `SYSCALL/SYSRET`（`x86_64`）与 `ecall/sret`（`RISC-V 64`）共享精确 **38 项正交系统调用**，全部用户指针经 `uaccess` 严格校验规范地址边界（`x86_64` 拦截非规范高位地址与内核空间 `>= 0x0000_8000_0000_0000`；`RISC-V 64` 仅在 `uaccess` 拷贝窗口短暂置位 `sstatus.SUM=1` 并随即清零防内核误触用户页）。读写路径统一采用 4 KiB 分块流式栈中转而非在内核栈分配整文件大缓冲，将系统调用峰值内核栈消耗严格控制在 16 KiB 安全预算以内。

| ABI 约定维度 | `x86_64`（`SYSCALL / SYSRET`） | `RISC-V 64`（`ecall / sret`） |
| :--- | :--- | :--- |
| 系统调用号寄存器 | `rax` | `a7` (`x17`) |
| 6 个参数寄存器 | `rdi`, `rsi`, `rdx`, `r10`, `r8`, `r9` | `a0`–`a5` (`x10`–`x15`) |
| 返回值寄存器 | `rax`（负值为 `-errno`） | `a0`（负值为 `-errno`） |
| 硬件保存返回 PC / 标志 | `rcx` (RIP), `r11` (RFLAGS), `IA32_FMASK` 自动清 `IF` | `sepc`（内核显式 `+4` 跳过 `ecall`）, `sstatus.SPIE/SPP` |
| 内核栈与 Per-CPU 切换 | `swapgs` → 暂存用户 `rsp` 至 `gs:[0x08]` → 载入 `gs:[0x00]` | `csrrw tp, sscratch, tp` → 暂存 `sp` 至 `0x08(tp)` → 入口即清 `sscratch=0` |
| 用户态 FP/SIMD 防护 | `CR0.EM/TS` 禁 x87/SSE，`verify-iso` 审计 `0` XMM/x87/CRC32 | `sstatus.FS=0` 禁 FPU，`verify-iso-rv64` 审计 `0` F/D/Q/V |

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
| `/bin/sh.elf` | 零堆交互式 Shell：前台 TTY 控制、多级管道、重定向、13 个内建命令、普通文件 **4 KiB / 自适应 SLUB 读缓冲优化**、`wt` 时间线与输出真实 `on_cpu_cyc` 的 `domrun` |
| `/bin/bench_concurrent.elf` | 并发执行域综合基准协调器：承载 Exp A/B/D（5 段细粒度计时与 `N=1..4`）及 `exp_e/` 真实分布干扰（Exp E2）、100 轮长期回收（Exp E3）与教学 Harness（Exp E4） |
| `/bin/contract_demo.elf` | 执行域与隔离原语端到端验证：透明路由、竞争裁决、层次配额、4 核孤儿收割、72B 回执与 OCC 冲突 |
| `/bin/agent_demo.elf` | 工作空间、能力模式、`.env` 凭据拦截、角色禁提权、2M→4K 裂变与统一配额综合演练 |
| `/bin/swarm_demo.elf` | 多进程 `execve`/`fexecve`、能力 FD 传递 IPC 与 `epoll` 多路复用协同验证 |
| `/bin/mmap_demo.elf` | VMM↔PageCache 共享/私有文件映射、可睡眠缺页读盘、`msync` 落盘与同 Inode `W^X` 反别名 |
| `/bin/net_demo.elf` | Intel `e1000`、`CAP_NET` 单端点白名单、DNS 拦截、HTTP/1.1 通信与 `CAP_REVOKE` 连接熔断 |
| `/bin/bench_syscall.elf` | Ring 3 序列化周期微基准：1000 次 `SYS_GETPID`、`fork` 与 4 页 CoW 缺页 |
| `/bin/hello.elf` | 最小静态页级 `W^X` 双架构启动与退出基线程序 |

交互式 `/bin/sh.elf` 是零堆分配的纯静态 Ring 3 解释器：全部行缓冲、参数指针表、重定向状态、4 KiB 普通文件读缓冲（`SH_IO_BUF`）与 8 KiB 长行缓冲（`SH_GREP_LINE_BUF`）均驻留于定长栈帧与 `.bss` 静态区（由 `AtomicBool` RAII 借用守卫 `StaticBufGuard` 提升至循环外以消除高频迭代原子开销并杜绝重入别名 UB）。在 `sh/builtins.rs` 中，对普通文件（`sys_stat` `file_type == 1`）按尺寸自适应分档：`< 4 KiB` 文件归档至 `256/512/1024/2048 B` 命中内核 SLUB 缓存避免整页 Buddy 分配清零，`>= 4 KiB` 文件启用完整 `4 KiB` 读块配合 `wc_fd` 批量 `BufOut` 输出，一举同时实现小文件与大文件的双赢加速。

### 7.3 独立仓外标准 C 工具链验证（零修改 MIT `suckless sbase 0.1 cmp.c`）

为客观检验 VexelOS 38 项正交系统调用 ABI、ELF64 加载器与 `AgentDomain` 安全隔离的通用性——而非仅能运行仓内自编 Rust 程序——仓库在 `examples/external-c-cmp/` 构建了一套**完全脱离 `user/` Rust 工程、零内核改动、零 InitRD 改动**的独立外部标准 C 双架构验证工程：

- **零修改真实上游源码**：原样引入 MIT 许可的 **`suckless sbase 0.1`** 上游文件 `cmp.c`（82 行，SHA-256 `c4bc7b70cd4e61e9fdb48807458cba74e29cda7730bfba42819d8c2669d15f24`）与 `arg.h`（65 行，SHA-256 `5f4ecca1bb057a6d6301aff8f2b403e723af5dc86a5e00e8c7e5c2f56cdb9c79`），**修改行数严格为 0**。
- **最小独立运行时与标准工具链**：在外部独立编写 21/22 行双架构汇编入口 `crt0_{x86_64,riscv64}.S`、原生系统调用头 `vexel_sys.h`（编译期 `_Static_assert` 核验 `ExecutionReceipt == 72 B` 与 `UserMmAccountingStat == 128 B`）、零堆零 FP 极简 C 适配层 `vexel_libc_min.c`（仅真实包装 `SYS_OPEN`/`READ`/`WRITE`/`CLOSE`/`EXIT`，对 `-EINTR` 自动重试，拒绝不支持的打开模式返回 `EINVAL`，**零虚假成功桩**）以及 `AgentDomain` 隔离调度驱动 `domain_runner.c`。分别由标准 **`gcc + ld`**（`-mno-sse -mno-80387 -msoft-float -mgeneral-regs-only`）与 **`riscv64-elf-gcc + ld`**（`-march=rv64imac -mabi=lp64 -mno-relax`）编译产出严格页级 `W^X` 静态 ELF64。
- **Contract 1 安全边界与 `SYS_FEXECVE` 能力委托**：直接放入 `/mnt/ext4/cmp.elf`（`0755`）后，既可在 `/bin/sh.elf` 直接经 `SYS_EXECVE (59)` 执行，也可检验分支执行域下的安全隔离语义——未经协调者委托的域内 `SYS_EXECVE(/mnt/ext4/cmp.elf)` 被 Contract 1 确定性拦截返回 `EACCES (-13)`；而协调者在入域前以 `O_RDONLY | O_EXEC` 预打开文件描述符并经能力校验的 **`SYS_FEXECVE (205)`** 委托执行，即可在 256 KiB `ToolCall` 配额的 `AgentDomain` 内受控运行。

| 架构 | 工具链与静态 ELF 卫生审计 | 直接执行（5 静默 + 4 诊断，逐字节比对宿主 `cmp`） | `AgentDomain` 能力委托执行（`SYS_FEXECVE`） | 稳态零泄漏与安全门禁 |
| :--- | :--- | :---: | :---: | :--- |
| **`x86_64`** | `gcc + ld`，`cmp-x86_64.elf` (`18,328 B`)，`W^X=ok`，`0` XMM/x87/CRC32 | **9/9 PASS**（退出码 `0/1/2` 与输出字节 100% 匹配宿主） | **5/5 PASS**（`peak=15p`，`rcpt_exit == rc`） | `free_delta=0f, slub_delta=0objs, log_delta=0p`，Contract 1 `EACCES (-13)`、`e2fsck -fn == 0` |
| **`riscv64`** | `riscv64-elf-gcc + ld`，`cmp-riscv64.elf` (`14,648 B`)，`rv64imac`，`W^X=ok`，`0` FP/V | **9/9 PASS**（退出码 `0/1/2` 与输出字节 100% 匹配宿主） | **5/5 PASS**（`peak=14p`，`rcpt_exit == rc`） | `free_delta=0f, slub_delta=0objs, log_delta=0p`，Contract 1 `EACCES (-13)`、`e2fsck -fn == 0` |

### 7.4 开中断四面板白盒教学 HUD

`kernel/src/hud/` 提供按 `F1`–`F4` 切入的实时双架构 GOP 图形遥测界面（刷新率约 5 Hz，按 `Esc`/`F5`/`q` 瞬时退出并全量归还临时双缓冲与演示页）。HUD 恪守**锁外分步采样、开中断绘制**原则：每帧刷新前按第 1 章锁序依次从各子系统拷贝纯值快照，释放全部子系统锁后再获取 `CONSOLE` 锁在开中断（提交前后实测 `IF=1`）任务态完成离屏渲染与脏矩形提交，并自适应 1280×800 标准屏与 640×480 窄屏紧凑布局：

- **`F1:Memory`**：展示 Buddy Order 0–10 阶柱状分布、SLUB 8 档对象占用、**逻辑配额（VM + Workspace）vs 物理唯一帧分账**（`Logical` vs `Phys: Priv/SharedMap/Unique`）以及 **`ELF-ROCache` 不可变只读页共享帧数、节约帧数与元数据字节数**、`PG_ZERO_ON_FREE` 与 `2M->4K` 裂变累计指标；
- **`F2:VMM/PT`**：支持按空格键切换 2 MiB 大页演示，实时展示 `x86_64` 四级（`PML4->PDPT->PD->PT`）或 `RISC-V 64` Sv39 三级（`L2->L1->L0`）页表遍历与内核 VMA 映射；
- **`F3:Sched/PIP`**：展示 4 核 SMP 负载条、核间 IPI 计数、**执行域 CPU 份额实时面板（`Domain CPU Share`，含调度模式、记账开关、各域权重与实时占比）**、统一单调时钟甘特图，支持 `1/2/3` 热切 RR/MLFQ/EEVDF 与 `P` 键触发 20-tick 火星探路者 PIP 试验；
- **`F4:FS/Audit`**：展示四大 VFS 挂载点、Page Cache 命中率（`C` 键热切 LRU/Clock）、`/wt` 工作空间分支/提交/CAS 去重计数与 64 条安全审计环。

以下 4 张 1280×800 实机画面由 `make screenshot` 在 4 核 SMP + UEFI/OVMF + KVM + PCI AHCI SATA DMA + Intel e1000 环境下实时采集：

![F1 Memory HUD：Buddy 阶分布、SLUB、逻辑/物理分账与 ELF 只读页共享缓存](./images/hud-f1-memory.png)

![F2 VMM/PT HUD：4K 与 2M 混合页表遍历及内核 VMA 全览](./images/hud-f2-vmm.png)

![F3 Sched/PIP HUD：4 核负载、执行域 CPU 份额表、TSC 甘特图与 11.0 倍 PIP](./images/hud-f3-sched-pip.png)

![F4 FS/Audit HUD：Page Cache、四大挂载点、工作空间 CAS 去重与安全审计环](./images/hud-f4-fs-audit.png)

## 第 8 章 实证性能评测：核心单因素、真实分布干扰与长期稳定性

### 8.1 评测方法学、诚实科研口径与实验矩阵总览

本章全部绝对性能周期均在**静默空载 32 核 Linux 宿主机**下严格串行采集自 **`x86_64` QEMU 8.2.2 + UEFI/OVMF + `/dev/kvm` 硬件虚拟化（`-M q35 -enable-kvm -cpu host`）**，统一基于合流固定提交 **`520a1dae`**（除基线核心微基准与 G1–G5 采自 `-m 256M -smp 4` 配置外，Exp A / B / C / D / E2 / E3 / E4 均采自 `-m 512M` 1 核与 4 核 PCI AHCI SATA DMA `ext4.img` 配置），所有测前测后外层磁盘均经宿主机 `e2fsck -fn == 0` 核验。

为严守系统科研诚实原则，本章严格声明三条边界纪律：
1. **工作负载诚实标注**：Exp E2 与 Exp E3 采用的是**基于真实工具调用分布的合成负载（Real-Distribution-Driven Synthetic Workload）**——其并发批宽直方图与重复读分布严格采自开源 **UW SyFi TraceLab v0.0.2（CC BY 4.0，45,850 批 / 55,347 读）** 与本机编程助手真实会话聚合直方图（**Pi 分布，160 批 / 841 读 / 68 重复批 / 132 重复读**），并映射到匿名测试文件上执行真实 `open/read/verify/close` 与建域/关域/丢弃全栈系统调用，而非声称在裸机内核内直接运行上游大模型推理。
2. **跨架构不混比原则**：`RISC-V 64` 在宿主机运行于 QEMU TCG 软件模拟后端，仅用于功能一致性、安全边界、双架构判分与零泄漏核验，**绝不与 `x86_64` KVM 硬件周期横向混比绝对耗时**。
3. **保留并剖析边界与负结果**：全部 A/B 对比均采用偶数轮 `A->B`、奇数轮 `B->A` 的交错 ABBA 配对消除宿主热漂移，完整披露 4 核 VFS 锁主导区间与 100 Hz PIT 节拍桶离散量化现象。

| 评测套件 | 硬件拓扑与配对规模 | 核心观测指标与验证门禁 |
| :--- | :--- | :--- |
| **Exp A** 普通文件读缓冲 | 1C & 4C 512 MiB KVM，各 30 对 ABBA（`1 MiB` + `512 B`） | `SYS_READ` 次数、中位/P95 周期、跨 4 KiB 长行与管道逐字节一致 |
| **Exp B** 历史唯一页数缓存 | 1C & 4C 512 MiB KVM，各 30 对 ABBA（32×64 连续写） | 稳态全量 `BTreeSet` 重扫次数、中位/P95 周期、黄金差 `= 0` |
| **Exp C1–C3** 执行域调度与 PIP | 1C & 4C 512 MiB KVM，30 对 ABBA（C1/C2）+ 120 样本（C3） | 真实记账开销、域份额偏差、总吞吐变化、跨域 2 锁链 P95 |
| **Exp D** InitRD ELF 只读页共享 | 1C & 4C 512 MiB KVM，各 30 对 ABBA，$N \in \{1..4\}$ 5 段计时（共 960 批） | 净省物理帧（$H=25$）、5 段耗时与尖刺归因、PIT 桶、`min_quota` 一致 |
| **Exp E2** 真实分布跨执行域干扰 | 1C Pi 30 对 + 4C Pi 15 对 + 1C TraceLab 10 对 + `--neg-corrupt` + RV64 TCG | 前台 `a_elapsed` / `a_p95` / `a_runnable_wait`、`both_elapsed` 与反例捕获 |
| **Exp E3** 100 轮长期回收稳定性 | 1C KVM 100 轮（84,100 ops）+ RV64 TCG 3 轮（528 ops） | 10 窗口 `batch_p50`/`batch_p95` 稳态漂移与 4 项零泄漏 delta |
| **Exp E4** 离线教学 Harness | x86_64 KVM + RV64 TCG（2 正例 + 3 反例门禁） | 候选隔离试错、自动归并校验、反例必败与零孤儿零泄漏 |
| **微基准 + G1–G5 + 65 掉电** | 4C 256 MiB KVM AHCI DMA（`make bench`） | 2M 页加速、PIP 11×、G1–G5 单因素消融与 65 场景 `corruptions=0` |

### 8.2 Exp A 与 Exp B：读缓冲 512 B P95 根治反转与历史页数缓存零全扫

针对早期版本 1 核 `512 B` 小文件在 `4 KiB` 缓冲下曾出现的 P95 回退（`+58.90%` / `697,047` cyc），经剖析其根因在于每次小读触发 4 KiB Buddy 整页分配与清零叠加循环内守卫原子操作。通过 `sh/builtins.rs` 尺寸自适应 SLUB 快路径（`< 4 KiB` 归档至 `256/512/1024/2048 B`）、循环外提升 `StaticBufGuard`、`wc_fd` 批量 `BufOut` 及 `bench_concurrent.rs` 冷暖解耦，`520a1dae` 官方空载 30 对 ABBA 实测实现全面反转（全部 240 行通过 `long_line_4k_cross=ok`、`pipe_byte_eq=ok`、`wc_byte_eq=ok`）：

| 实验项与拓扑（KVM 512 MiB） | `SYS_READ` / 全扫变化 | 基线（256 B / OFF）中位 / P95 | 优化（4 KiB / ON）中位 / P95 | 中位变化 | **P95 变化** |
| :--- | :--- | ---: | ---: | ---: | ---: |
| **Exp A** 1C `1 MiB` | `4,096 -> 256`（`-93.75%`） | `107.16M / 132.38M` | **`77.80M / 79.27M`** | **`-27.39%`** | **`-40.12%`** |
| **Exp A** 1C `512 B` | 数据 `3 -> 2`（SLUB 快路径） | `80,325 / 102,550` | **`79,425 / 90,525`** | **`-1.12%`** | **`-11.73%`** *(绝对 P95 降 7.70×)* |
| **Exp A** 4C `1 MiB` | `4,096 -> 256`（`-93.75%`） | `98.77M / 109.22M` | **`74.25M / 79.16M`** | **`-24.83%`** | **`-27.52%`** |
| **Exp A** 4C `512 B` | 数据 `3 -> 2`（PIT 节拍主导） | `903,164 / 24.85M` | `915,448 / 24.81M` | `+1.36%` | **`-0.18%`** *(min `-3.42%`)* |
| **Exp B** 1C 历史缓存 | 稳态全扫 `2,048 -> 0` | `44.92M / 45.12M` | **`9.34M / 9.49M`** | **`-79.22%`（4.81×）** | **`-78.96%`（4.75×）** |
| **Exp B** 4C 历史缓存 | 稳态全扫 `2,048 -> 0` | `45.08M / 45.45M` | **`9.43M / 9.59M`** | **`-79.08%`（4.78×）** | **`-78.89%`（4.74×）** |

### 8.3 Exp C1–C3：执行域真实记账、两层公平调度与跨域 PIP

| 子实验与拓扑 | 对比模式 / 场景 | 基线实测 | 启用后实测 | 核心结论 |
| :--- | :--- | :--- | :--- | :--- |
| **Exp C1** 记账开销（1C / 4C，30 对） | Flat EEVDF：`OFF` vs `ON` | `891k` / `1,241k` cyc | `897k` / `1,252k` cyc | 中位开销 **`+0.6%`** / **`+0.8%`**（远优于 ≤3% 目标） |
| **Exp C2** `1C A1/B8` `100:100`（1C） | 平铺 vs 分层（理论 50.0%） | A 占 `11.0%` | A 占 **`49.9%`**（偏差 0.1 pp） | 吞吐变化 **`0.0%`**，彻底消除 `fork` 抢占 |
| **Exp C2** `1C A1/B8` `100:300`（1C） | 平铺 vs 分层（理论 25.0%） | A 占 `11.0%` | A 占 **`25.0%`**（偏差 0.0 pp） | 吞吐变化 **`0.0%`**，权重精确收敛 |
| **Exp C2** `4C A1/B8` `100:100`（4C） | 平铺 vs 分层（理论 25.0%） | A 占 `10.4%` | A 占 **`24.9%`**（范围 `24.9..24.9%`） | 工作守恒借用 1:3 核，吞吐变化 **`0.0%`** |
| **Exp C2** `4C A2/B8` `100:100`（4C） | 平铺 vs 分层（理论 50.0%） | A 占 `19.0%` | A 占 **`48.7%`**（偏差 1.3 pp） | 2:2 核均衡收敛，吞吐变化 **`0.0%`** |
| **Exp C3** 跨域 2 锁链 PIP（1C / 4C，120 样本） | Flat+PIP vs Hier+PIP | P95 `6,500` / `6,825` | P95 **`4,350`** / **`4,825`** | P95 降延 **`-33.0%`** / **`-29.3%`**，`240/240` 继承，零泄漏 |

### 8.4 Exp E2：基于真实工具调用分布的跨执行域并发干扰实测

在 `x86_64` KVM 512 MiB 上，前景执行域 A（单进程顺序延迟敏感型读取）与背景执行域 B（按真实工具批宽直方图并发执行 $W \in \{0, 1, 2, 4\}$ 个工作进程）在 1 核与 4 核上并行运行（`520a1dae` 共 456 条洁净 35 列数据行，全部满足 `failures=0, timeouts=0, receipt_ok=1, content_ok=1, reclaim_ok=1, flags_restored=1`）。Exp C2 与 Exp E2 的实测收益对比见图 8-1：

![Exp C2 域间公平调度与 Exp E2 真实工具调用分布合成负载干扰实测](./images/bench-exp-c-e2-interference.svg)

| 负载分布与拓扑 | 背景并发 `W` | 配对数 | Flat `a_elapsed` 中位（干扰倍数） | Hier `a_elapsed` 中位（干扰倍数） | **配对中位 (`a_elapsed`)** | `a_p95` (Flat → Hier，配对中位) | `a_runnable_wait` (Flat → Hier) | `both_elapsed` 配对中位 |
| :--- | :---: | :-: | ---: | ---: | ---: | :--- | :--- | ---: |
| **Pi 1C**（160 批 / 841 读） | `W=0` | 30 | 55.87M (1.00×) | 55.86M (1.00×) | `-0.2%` | 5.90M → 5.91M (`+0.0%`) | 24.1k → 23.0k | `-0.2%` |
| **Pi 1C**（160 批 / 841 读） | **`W=1`** | **30** | **455.29M (8.15×)** | **114.00M (2.04×)** | **`-74.8%`** | **12.67M → 7.45M (`-40.0%`)** | **64.08M → 42.44M** | **`-8.0%`** |
| **Pi 1C**（160 批 / 841 读） | **`W=2`** | **30** | **290.44M (5.20×)** | **105.21M (1.88×)** | **`-64.0%`** | **29.86M → 11.33M (`-59.1%`)** | **148.30M → 35.15M** | **`-4.0%`** |
| **Pi 1C**（160 批 / 841 读） | **`W=4`** | **30** | **447.92M (8.02×)** | **115.60M (2.07×)** | **`-71.9%`** | **34.06M → 9.89M (`-64.0%`)** | **246.43M → 42.17M** | **`-10.9%`** |
| **TraceLab 1C**（CC BY 4.0） | `W=0` | 10 | 37.66M (1.00×) | 37.70M (1.00×) | `+0.5%` | 5.85M → 5.86M (`+1.6%`) | 22.7k → 20.4k | `+0.5%` |
| **TraceLab 1C**（CC BY 4.0） | **`W=1`** | **10** | **210.02M (5.58×)** | **82.95M (2.20×)** | **`-61.0%`** | **19.69M → 13.64M (`-38.1%`)** | **84.79M → 38.82M** | **`-15.2%`** |
| **TraceLab 1C**（CC BY 4.0） | **`W=2`** | **10** | **212.81M (5.65×)** | **79.14M (2.10×)** | **`-56.2%`** | **27.45M → 15.88M (`-17.8%`)** | **108.81M → 46.28M** | **`-8.9%`** |
| **TraceLab 1C**（CC BY 4.0） | **`W=4`** | **10** | **195.95M (5.20×)** | **99.60M (2.64×)** | **`-47.6%`** | **26.10M → 14.25M (`-10.8%`)** | **84.17M → 39.55M** | **`-9.7%`** |
| **Pi 4C**（VFS 锁主导对照） | `W=1` | 15 | 450.93M (8.52×) | 440.05M (8.22×) | **`-2.9%`** | 12.26M → 11.46M (**`-6.4%`**) | 22.06M → 21.57M | `-0.9%` |
| **Pi 4C**（VFS 锁主导对照） | `W=2` | 15 | 591.88M (11.18×) | 582.93M (10.89×) | **`-1.9%`** | 18.63M → 16.94M (**`-9.5%`**) | 20.62M → 20.94M | `+0.5%` |
| **Pi 4C**（VFS 锁主导对照） | `W=4` | 15 | 793.10M (14.98×) | 769.01M (14.36×) | **`-2.9%`** | 30.04M → 27.34M (**`-9.3%`**) | 20.12M → 20.24M | `-1.2%` |

- **深层物理洞察**：① 在 1 核 CPU 瓶颈场景下，分层 Stride+EEVDF 在 Pi 分布上将前台干扰倍数从 **5.20×–8.15×** 压回接近理论公平极限的 **1.88×–2.07×**（总耗时降 **`64.0%–74.8%`**，P95 降 **`40.0%–64.0%`**，`A1/B4` 的 `a_runnable_wait` 由 `246.4M` 压降至 `42.2M` 即 **`-82.9%`**），同时双域总完成时间 `both_elapsed` 反降 **`4.0%–10.9%`**（零吞吐惩罚）；在 UW SyFi TraceLab v0.0.2 分布上呈现完全一致的压降趋势（总耗 **`-47.6%..-61.0%`**，P95 **`-10.8%..-38.1%`**）。② 在 4 核对照中，CPU 充裕使 `a_runnable_wait` 仅占 `a_elapsed` 的 `2.5%–4.9%`，实测直接揭示出多核剩余干扰来自共享 `Ext4Fs::inner` 与 `PAGE_CACHE` 锁而非 CPU 就绪队列，即便如此分层调度仍带来 `1.9%–2.9%` 总耗时与 `6.4%–9.5%` P95 改善。③ 双端 `--neg-corrupt` 必败门禁均确定性检出篡改（`content_ok=0, expected_fail_exit=1`），RV64 TCG 1C 16 行全绿零泄漏。

### 8.5 Exp D（5 段归因）与 Exp E3（100 轮 84,100 ops 零漂移回收）

在合流后的 `/bin/bench_concurrent.elf`（`x86_64` $H = 25$，`min_quota_off == min_quota_on == 39`；`riscv64` $H = 17$，`31 == 31`）上，通过 `create + exec + barrier + work + reclaim == e2e` 五段精确计时（全 960 批零误差）彻底拆解了 4 核 $N=1..4$ 并发加载的每一毫秒来源；同时在 Exp E3 中连续执行 **100 轮 × 160 批 = 84,100 次**真实可核验读写与 100 轮建域/关域/丢弃工作区 GC。Exp A 反转、Exp D 五段归因与 Exp E3 稳定性曲线汇总见图 8-2：

![Exp A 根治反转、Exp D 4C 五段归因与 Exp E3 100 轮零漂移长期稳定性](./images/bench-exp-ad-e3-stability.svg)

| Exp D 拓扑与并发数（30 对 ABBA） | 净省物理帧 (`peak_delta off→on`) | `exec` 中位 (`off→on`) | `e2e` 中位 (`off→on`) | **`e2e` 中位变化** | `e2e` P95 变化 | 4C 节拍桶 `(0t/1t/2t+)` | `exec/barrier` ≥5M 尖刺 |
| :--- | :---: | :---: | :---: | ---: | ---: | :---: | :---: |
| 1C Cold/Warm $N=1$ | 25 (`56→30`) | `75.9k→71.2k` / `72.6k→68.1k` | `117.2k→112.0k` / `113.8k→108.7k` | **`-4.45%` / `-4.45%`** | `-7.99%` / `+9.67%` | `30/0/0` | `0` |
| 1C Cold/Warm $N=2$ | 50 (`108→58`) | `88.0k→83.2k` / `87.9k→83.6k` | `229.6k→218.5k` / `229.6k→218.9k` | **`-4.86%` / `-4.69%`** | `-14.62%` / `+1.89%` | `30/0/0` | `0` |
| 1C Cold/Warm $N=3$ | 75 (`158→82`) | `103.3k→98.2k` / `103.0k→97.9k` | `342.3k→323.7k` / `341.2k→323.2k` | **`-5.45%` / `-5.28%`** | `-4.38%` / `-6.48%` | `30/0/0` | `0` |
| 1C Cold/Warm $N=4$ | **100** (`208→108`) | `118.3k→113.1k` / `118.1k→112.8k` | `450.1k→426.4k` / `451.7k→425.5k` | **`-5.27%` / `-5.79%`** | `-5.51%` / `-5.39%` | `30/0/0` | `0` |
| 4C Warm $N=1$ | 25 (`56→30`) | `319.5k→309.0k` | `592.8k→541.7k` | **`-8.63%`** | `+5.98%` | `27/3/0` vs `27/3/0` | **`0 / 60`** |
| 4C Warm $N=2$ | 50 (`108→58`) | `372.5k→372.2k` | `781.8k→776.1k` | **`-0.73%`** | `+0.21%` | `29/1/0` vs `30/0/0` | **`0 / 60`** |
| **4C Warm $N=3$（满 4 核零超订）** | **75** (`158→82`) | `485.5k→486.5k` | **`1,099.9k→1,091.1k`** | **`-0.80%`** | `+2.02%` | **`29/1/0` vs `30/0/0`** | **`0 / 60`** |
| **4C Warm $N=4$（5 任务超订）** | **100** (`208→108`) | `633.5k→642.0k` | **`1,449.8k→1,442.0k`** | **`-0.53%`** | **`-1.69%`** | `24/5/1` vs `23/7/0` | **`0 / 60`** |
| **4C Cold $N=4$（5 任务超订）** | **100** (`208→108`) | `781.3k→848.6k` | `23.73M→23.30M` | **`-1.81%`** | **`-3.59%`** | `9/18/3` vs `10/18/2` | **`0 / 60`** |

- **Exp D 彻底定论**：全部 480 轮 4C 实测中，`mm::elf_cache::get_or_load` 所在的 `exec` 与 `barrier` 段 **`>= 5M` 尖刺严格为 `0 / 480`（0.00%）**，证伪了 `elf_cache` 锁竞争假说；零超订 `N=3`（4 任务满载 4 核）下 `119/120` 轮（99.2%）落入 `0-tick` 桶，超订 `N=4` 的全部 1–2 tick 偶发尖刺均集中在 `work`/`reclaim` 的 PIT 唤醒等待，且在静默空载宿主上 Warm/Cold 中位与 P95 均实现负向改善（Warm `-0.53% / -1.69%`，Cold `-1.81% / -3.59%`），同时 $N=4$ 稳定净省 **100 物理帧**（400 KiB，元数据 3,072 B 仅占 1 页，扣保守元数据净省 99 页）。
- **Exp E3 100 轮长期回收定论**：100 轮（84,100 ops）墙钟总耗时仅 ~10 s，全部 100 轮的 `buddy_free_delta`、`slub_objs_delta`、`logical_charged_delta` 与 `logical_wt_delta` 严格保持 **`[0 .. 0]`**；除窗口 `00–09` 冷态宿主睿频爬坡（`batch_p50 = 690.5k`）外，稳态窗口 `20–29` 至 `90–99` 的 `batch_p50` 从 `458,224` 变动至 `457,656` cyc（**`-0.12%` 零漂移**），`round_elapsed` 从 `78.73M` 变动至 `78.66M`（`-0.08%`），测后 `e2fsck -fn == 0`；RV64 TCG 3 轮（528 ops）四项泄漏 delta 同为 `0`。

### 8.6 核心子系统微基准与五组单因素消融（G1–G5）

| 子系统与微基准（4C 256 MiB KVM） | 测试负载 | 4 核 AHCI DMA 实测结果 | 核验结论 |
| :--- | :--- | :--- | :--- |
| 内存与分页 | 16×512 页指针追逐；Buddy O0/O9；SLUB | 4K 17,937 cyc（35/op）vs 2M **15,425 cyc**（30/op，**1.16×**）；Buddy 63/67；SLUB 124/124 | `buddy_leaked=0` |
| 调度与 PIP | 200 次切换；5 轮 `SemWake2Dispatch`；火星探路者 | RR 446 / 64.87M（13t）；MLFQ 355 / **2,620（0t）**；EEVDF 403 / **4.99M（1t）**；PIP **22t → 2t（11.0×）** | `inherits=1, restores=1` |
| 存储与 65 掉电 | Page Cache 16 页/160 轨迹；128 KiB 写读；65 掉电 | LRU **60.0%** vs Clock 45.0%；写 364 KiB/s；热读 1,662,862 KiB/s；掉电均恢复 3.34M cyc | `corruptions=0`, `e2fsck=0` |
| Ring 3 隔离 | 1000 次 `SYS_GETPID`、fork 与 4 页 CoW | `SYS_GETPID` **118 cyc/call**；fork 146,275 cyc；CoW 缺页 **51,118 cyc/page** | `isolated=ok`, 零泄漏 |

**机理剖析——EEVDF `SemWake2Dispatch` 均值高于 MLFQ**：单 tick 在 2.495 GHz 100 Hz 下为 `24,949,419` cyc，$24{,}949{,}419 / 5 = 4{,}989{,}884$ cyc 与 5 样本均值 `4,989,505` cyc 严丝合缝，表明 5 轮中 **4 轮在 `Semaphore::up()` 内微秒级即时抢占（0 tick）**，仅 **1 轮**因运行任务仍具调度资格按 EEVDF 公平判据延至下个 10 ms 滴答；MLFQ 以无条件抢占牺牲长期比例公平换取零等待，而 RR 无唤醒抢占累计 13 ticks。

| 消融组 | 对照基线 | VexelOS 机制 | 核心实测对比与精确边界 |
| :--- | :--- | :--- | :--- |
| **G1** 工作空间存储（N=9，32 层） | `ext4_full_copy`（625.1M 建分支 / 741 盘写）与 `mem_snapshot_copy`（542 页 / 82.6k 回滚） | `workspace_cas_manifest`（纯整型 SHA-256 整文件 CAS + 扁平 Manifest） | 建分支 **1.56M cyc（快 400×）**，探索期 `0` 盘写；重复标签负载活跃页 **542 → 26 页（21× 压缩）**；回滚 **30.3k cyc（快 2.7×）**；显式 `wt_apply` 另耗 33.4 ms |
| **G2** 路径路由（288 次） | 内核服务线程队列 + 双信号量（17,659 cyc/op） | Ring 0 `PCB BranchContext` 直接 VFS 路由 | **5,814 cyc/op**（P95 7,253），相对加速 **3.03×** |
| **G3** 4 Worker 内存共享（N=9） | 独立 4 KiB 私有拷贝（2,048 页，662.4k cyc） | 共享 2 MiB 模板 `2M→4K` 写时裂变 + 统一配额 | **516 页（省 75%）**，耗时 **452.6k cyc**，`unified_quota_ok=true`, `parent_alive=true` |
| **G4** 4 核锁链唤醒（N=15，CPU 0 链） | RR（299.4M）→ EEVDF（74.9M）→ EEVDF+QoS（74.9M） | EEVDF + `AgentRole` QoS + 传递性 `RtMutex` PIP | 中位数暴降至 **36,700 cyc（降延 2,040× / 较 RR 8,158×）**，P95 **25.01M（1-tick 边界，较 RR 压低 23.9×）** |
| **G5** 孤儿收割与分层安全（N=9/15） | 无域残留 1 个；`bare_lookup`（14,249 cyc） | `AgentDomain` 4 核围剿；`+cap_mode` / `+path_fence` / `+occ` | 孤儿残留 **1 → 0**（242.4k cyc）；能力模式近似 0 开销（13.9k），路径围栏 +26.6k，OCC +2.3k |

### 8.7 Exp E4 双架构教学 Harness 实证核验

Exp E4 将“双分支隔离试错 → 独立验收校验 → 仅合并正确候选、抛弃失败分支并验证零残留”浓缩为单条可复现离线命令，在 `x86_64` KVM 与 `riscv64` TCG 双架构上全部通过 2 项正例与 3 项反例门禁：

| 用例与参数 | 设计检验目标 | 预期审计结果 | `x86_64` KVM | `riscv64` TCG |
| :--- | :--- | :--- | :---: | :---: |
| `exp-e4`（默认） | 候选 A 失败、候选 B 通过，仅归并 B 且验证父拒/孤儿/账本 | `merged=B parent_reject_ok=1 orphans_zero=1 mem_reconciled=1 VERDICT=PASS` | **PASS (`rc=0`)** | **PASS (`rc=0`)** |
| `exp-e4 --input alt_seed_99` | 动态改变输入种子，验证非硬编码摘要驱动 | 预期摘要同步更新并准确归并 B，`VERDICT=PASS` | **PASS (`rc=0`)** | **PASS (`rc=0`)** |
| `exp-e4 --neg-swap` | 交换 A/B 身份与起跑顺序，消除槽位偏置 | 准确切换为归并 A，`merged=A VERDICT=PASS` | **PASS (`rc=0`)** | **PASS (`rc=0`)** |
| `exp-e4 --neg-both-wrong` | 双候选均未通过校验时严禁污染宿主基线 | 零合并且宿主与基线逐字节一致，`merged=NONE host_eq_baseline=1` | **PASS (`rc=0`)** | **PASS (`rc=0`)** |
| `exp-e4 --neg-fault-skip-check` | 注入“跳过校验强合失败分支”故障，验证独立后置检测器 | 确定性捕获并拒绝通过，`fault_detected=1 VERDICT=FAIL` | **PASS 捕获 (`rc=1`)** | **PASS 捕获 (`rc=1`)** |

### 8.8 测量误差、噪声隔离与可复现实验协议

为确保评委与读者在任意具备 `/dev/kvm` 的 Linux 宿主机上复现本章结论，VexelOS 沉淀了四条严格的实验方法学纪律：
1. **静默空载与 ABBA 交错消除漂移**：全部串行实验前记录宿主机 32 核 `uptime` 负载（如 Exp A/D 前 `0.50`、Exp E2 1C 前 `0.27`），避免并行编译或后台任务污染宿主 CPU 睿频与 LLC 缓存；每组对照均按偶数轮 `A→B`、奇数轮 `B→A` 执行 10–30 对交错采样，使时间维度的冷态爬坡与温控漂移在成对差值中一阶抵消。
2. **序列化周期采样与跨核时钟解耦**：单核微计时使用 `lfence; rdtsc; lfence` 防止乱序执行越界提前读取时间戳；多核跨核等待与 Exp D 5 段时间戳统一使用 `read_sync_time()`（`x86_64` 序列化 `rdtsc` / `riscv64` 全核共享 `rdtime`），消除跨核指令计数偏移。
3. **100 Hz 节拍量化边界识别**：由于内核采用 100 Hz 周期节拍（单 tick ≈ 10 ms ≈ 24.95M cyc），任何 5 任务超订 4 核或临界区边缘唤醒都会将尾延迟离散量化为 `10 ms` 的整数倍（如 Exp D 4C $N=4$ 与 G4 P95）。本报告始终同步报告 `med`、`P95`、节拍桶分布 `(0t/1t/2t+)` 与逐段拆解，拒绝仅挑“最好看的中位数”隐匿尾延迟。
4. **一键离线复现协议**：
   - `python3 scripts/extract_tracelab_dist.py --verify-static`：零网络自检 TraceLab v0.0.2（`45,850` 批 / `55,347` 读）与 Pi（`160` 批 / `841` 读）静态直方图与理论波数（支持传入原始 `.jsonl.gz` 重算并核验 SHA-256 `11ce51ec...`）；
   - `bash scripts/run-exp-e.sh --arch x86_64 --exp all`（及 `--arch riscv64`）：自动复用锁定容器与生产 ISO 跑通 Exp E2/E3/E4 正反例并导出洁净 CSV 与 `e2fsck -fn == 0` 核验；
   - `make -C examples/external-c-cmp test`：在未修改双架构生产 ISO 上完成仓外 `sbase 0.1 cmp` 全套编译、静态卫生与双端实机验收。

## 第 9 章 零核心侵入五实验与 Exp E4 双架构教学闭环体系

### 9.1 零侵入外置补丁、500 分细粒度设计与闭环映射

借鉴 Pintos 的真实机制实现题与 Nachos 的可重复轨迹验证理念，VexelOS 保持主干代码 100% 完整可运行，将 **5 套每题 100 分（总分 500 分）** 的原理实验以可逆 `exercise.patch` 存放于 `labs/` 目录，并与 **Exp E4 最小离线双架构教学 Harness** 共同构成“原理章节 → 内核靶点 → 动手实现 → F1–F4 HUD 实时观测 → 双架构双向防假绿门禁”的完整教学闭环（见图 9-1）：

![VexelOS 零核心侵入五实验与 Exp E4 双架构教学闭环体系](./images/labs-teaching-closed-loop.svg)

| 实验编号与目录 | 分值 | 目标源码与靶点函数 | 细粒度核心检查点与原理覆盖 |
| :--- | :---: | :--- | :--- |
| **Lab 1** · `lab1_dual_arch_hugepage_cow` | 100 | `mm/address_space.rs`：`split_cow_2m_with_quota` | 2M→4K 裂变基元、写保护裂变、兄弟隔离省页、先扣后裂与失败退款、零泄漏；对比 x86 四级与 RV64 Sv39 三级页表 |
| **Lab 2** · `lab2_domain_cpu_sched` | 100 | `sched/eevdf.rs`：`settle_domain_runtime_ex`、`pick_next_domain`；`sync/rt_mutex.rs`：`pip_enabled`/`set_pip_enabled` | 真实 on-CPU 记账、单核 `A1/B8` 等权与 `1:3` 权重、`fork` 份额不变、防囤积/同刻/倒退容错、跨域 PIP 与零泄漏 |
| **Lab 3** · `lab3_ext4_jbd2_recovery` | 100 | `fs/ext4/jbd2.rs`：`Ext4Inner::replay_journal`（Pass 2） | 日志识别、TxGuard 安全、65 场景掉电零损坏（撤销支配 `seq_le` + 魔数反转义）、外层 `e2fsck -fn == 0` |
| **Lab 4** · `lab4_workspace_cache` | 100 | `fs/workspace/{cas,policy,history}.rs`：`put_write_buffer`、`is_secret_segment`、`unique_cas_pages` | 整文件 SHA-256 锁外释页去重、Secret 零信任围栏、历史唯一页数缓存黄金零误差、稳态全扫 `== 0` 定量门禁与零泄漏 |
| **Lab 5** · `lab5_domain_mem_quota` | 100 | `mm/address_space.rs`：`try_charge_common_inner`；`agent/domain.rs`：`DomainCreateTx::drop` | 子/父配额约束、统一计费与独占写租约、父拒原子回滚（`Session=8/A=6/B=6`）、槽满 4→3→2→1 逆序撤销与 ELF 共享观测 |

### 9.2 五套实验双架构对照教学价值、典型错因与排障阶梯

为帮助学生在实验中真正掌握内核并发与硬件交互的本质而非机械填空，下表凝练各实验的双架构对照价值、高频错因与三步排障阶梯（完整细则见 [docs/TEACHING_MANUAL.md](./TEACHING_MANUAL.md)）：

| 实验 | 双架构教学对照核心 | 高频学生错误表现 | 对应内核机制与排障阶梯 |
| :--- | :--- | :--- | :--- |
| **Lab 1** | 同一 `split_cow_2m_with_quota` 在 `x86_64`（4 级 PML4 + 硬件 A/D + PAT）与 `RV64`（3 级 Sv39 + 软件 A/D + `SUM=0`）完全复用 | ① 裂变后忘记重新 `try_walk_va_in` 落入非 4K 拒绝；② 先裂变后扣配额，超限时漏退页帧；③ `LockContended` 分支忘调 `release_vm(1)` | ① 切入 `F2` HUD 观察 2M→4K 转换；② 核验“先预扣 1 页 → 再分配裂变 → 任一错误退款”；③ 对照 `F1` 确认 `leaked_pages=0` |
| **Lab 2** | `x86_64` 单调 `rdtsc` vs `RV64` 每核 `rdcycle` + 全核 `rdtime` 时钟分离与非单调倒退容错 | ① 结算时未立即刷新 `*last_tsc = now_tsc` 致同刻 Tick+Switch 双倍计费；② `pick_next_domain` 漏加 `reserved_pass_delta`；③ `set_pip_enabled` 直接写原子量绕过锁链不动点重建 | ① 用 `L2_DET` 200-Slice 轨迹定位 `pass_rem` 与平局顺序；② 用 `F3` HUD 观察域份额条与 `P` 键 PIP 甘特图；③ 核验 `clock_anomalies` 零负扣 |
| **Lab 3** | 双架构经同一 `drivers/ahci.rs` 驱动执行 65 场景故障注入与宿主机 `e2fsck -fn` 客观互验 | ① 忽略 `revoke_map` 或直接用 `<=` 比较 32 位序号在回绕时误覆写已释放块；② 漏掉 `escaped` 块首 4 字节 `JBD2_MAGIC` 反转义致元数据校验失败 | ① 运行 `bench-crash` 检查 `S0/S1/S2` 与 `corruptions`；② 查 `seq_le` 与 `put_be32(..., JBD2_MAGIC)`；③ 用宿主机 `e2fsck -fn` 验盘 |
| **Lab 4** | 架构无关工作空间引擎在双端严格遵守 L12 `CAS_STORE -> BUDDY` 锁序与纯整型零 SIMD 约束 | ① 在 `CAS_STORE` 锁内调 `free_pages_outside_lock` 破坏锁序；② 缓存开启时仍回落慢路径致 `steady_full_scans > 0`；③ `is_secret_segment` 漏检目录段致 `cache/.env` 绕过 | ① 检查叶锁作用域确保哈希与释页均在锁外；② 核验 `L4_HIST_CACHE` 的 `golden_diff=0` 与 `steady_full_scans=0`；③ 在 `F4` HUD 查审计环 |
| **Lab 5** | 双端验证统一层次账本与 `mm::elf_cache`（x86 $H=25$ / RV64 $H=17$）物理共享但逻辑配额一致 | ① 父拒后忘记调用 `rollback_used_self_only` 导致 `B` 永久虚占 1 页；② `DomainCreateTx::drop` 持 `DOMAIN_REGISTRY` 锁调用 `sched::*` 违反 L14→L10 锁序 | ① 核验 `Session=8/A=6/B=6` 的 `b_after_reject=3`；② 按 `4→3→2→1` 严格逆序在锁外撤销；③ 在 `F1` HUD 核对双口径分账 |

### 9.3 源码新鲜度防假绿、Exp E4 课堂演示与 `make check-solutions` 双向门禁

零外部依赖的 Python 3 双架构判分器 `scripts/grade-labs.py` 贯通 `--list / --prepare / --lab / --arch / --restore` 闭环，内置四项防误判工程护栏：① **源码新鲜度自动检测（`iso_needs_rebuild`）**，防止修改源码忘记重编造成“旧镜像假绿”；② **跨 Lab 残留挖空桩检测**，禁止多套补丁交叉叠加；③ **`PASS / FAIL / BLOCKED` 三态归因**，结合 `panic_markers` 与退出码打印精确源码锚点排障提示；④ **`make check-solutions` 正反双向自动化门禁**（支持 `--arch riscv64` 转发），在宿主机隔离临时副本中先验证完整参考解达成 **5/5 题 500/500 PASS**，再逐一应用 5 份 `exercise.patch` 验证 **5/5 题确定性 FAIL**（x86_64 实测挖空得分：Lab 1 = 20、Lab 2 = 0、Lab 3 = 0、Lab 4 = 0、Lab 5 = 15；RV64 Lab 1 挖空同为 `20/100 EXPECTED-FAIL`）。

在此基础上，**Exp E4 最小离线教学 Harness** 可作为 3 分钟课堂开篇演示：教师无需任何外网或大模型 API，仅需一条 `bash scripts/run-exp-e.sh --exp e4` 即可在 `x86_64` 与 `RISC-V 64` 双端现场演示双候选沙箱并发试错、独立检验器自动放行/拒合以及 `--neg-fault-skip-check` 故意跳过检查被立刻抓包的完整闭环，把抽象的进程、内存、文件隔离串成一个生动的系统故事。

## 第 10 章 高危并发缺陷攻关实录、工程边界、合规治理与参考文献

### 10.1 五大高危并发与正确性内核缺陷攻关实录与架构减法复盘

多核操作系统最真实的含金量往往隐藏在肉眼难以察觉的并发尾窗与硬件微架构边界中。以下五起高危缺陷均在 VexelOS 4 核压力测试、双架构迁移或跨模型独立只读对抗审计中真实触发并彻底根治，全部已固化为自动化回归门禁：

| 攻关案例 | 触发表象与故障现象 | 深层硬件/并发根因 | 修复方案与守护不变量 |
| :--- | :--- | :--- | :--- |
| **1. 关中断自旋锁刷页 ABBA 活锁与慢核漏刷** | 4 核高并发执行 `mmap`/`split_cow_2m` 期间偶发整机硬死锁，两颗核分别卡死在刷页等待与等锁自旋 | 核 A 持 `VMM_LOCK` 发起 `IPI_TLB_SHOOTDOWN` 并忙等核 B 确认；核 B 正处于关中断状态自旋等 `VMM_LOCK`，因屏蔽中断无法响应 IPI 形成跨核 ABBA 活锁；另慢核 AP 尚未开中断时 BSP 已发布页表修改 | 在 FIFO Ticket `IrqSpinLock::acquire_ticket` 自旋循环内主动调用 `poll_pending_tlb_shootdown()` 消费挂起刷页请求；AP 上线前先以 `SeqCst` 对齐 `tlb_ack_seq` 再发布 `online=true` |
| **2. Sv39 跨核陈旧 `PTE_D` 误杀与 ASID 截断别名** | `RISC-V 64` 4 核 SMP 下健康进程迁移核后偶发 `scause=15` 被误杀；9-bit ASID 硬件下多进程切换存在跨进程 TLB 别名风险 | 远端核已将内存 PTE 原地置 `PTE_D=1`，但本核硬件 TLB 缓存着旧 `D=0` 条目；此外跨核共享三数组存在竞态撕裂，且 12-bit 分配器在 9-bit ASID 硬件上截断会撞上内核 `ASID 0` | 实现 `try_handle_sv39_ad_fault` 合法复核后本核 `sfence.vma va` 刷新 + `(sepc,va,scause)` 单槽防死循环守卫；废除共享三数组改用纯每核 `PER_CPU_TLB_SLOTS`，并将 ASID 分配模数动态收敛至 `1..=max_hw_pcid()` |
| **3. 4 核紧配额 $I_{\text{pending}}$ 幻象 `ENOMEM` 尾窗** | 4 核紧配额下进程刚释放页帧，另一核立即缺页申请竟偶发虚假 `ENOMEM` 杀死健康沙箱 | 一阶 Buddy 延迟释放队列向二阶 512 槽 VM 退费队列交接时，若先减 $R_1$ 再增 $R_2$，纳秒间隙内 $R_1 + R_2 = 0$，并发 `#PF` 误判无在途退费直接拒付 | 建立零断档不变量 $I_{\text{pending}}: \forall t, R_1(t)+R_2(t) \ge 1$——交接严格先原子增 $R_2$ 并入队、后减 $R_1$，二阶排空在 `release_vm` 落地后才减 $R_2$；缺页见 $R_1+R_2>0$ 返 `RetryDeferredDrain` |
| **4. 共享 PCIe INTx 误断 `e1000` 中断** | `RISC-V 64` QEMU `virt` 4 核 PCIe 探测中，某未命中设备回退卸载后，同线共租 PLIC `IRQ 32..35` 的 Intel `e1000` 网卡彻底失联 | 多台 PCIe 设备共享同一条 PLIC INTx 中断线，卸载流程直接屏蔽 PLIC 中断使能位导致同线存活设备中断被误杀 | 引入静态 32 槽零堆 `PCI_IRQ_CHAIN` 活跃设备表；卸载时仅置位自身 PCI Command `INTx Disable`，仅当持锁移除后确认 `removed && !still_in_use` 才屏蔽 PLIC/IOAPIC 中断线 |
| **5. SMP `fork` 后用户栈 CoW 探针竞态** | 测量 `mm::elf_cache` 最小配额拒绝点时，偶现 `min_quota_off=31` 而 `min_quota_on=32` 差 1 页偏差 | `probe_elf_quota_threshold` 在 `sys_fork()` 与 `sys_execve()` 之间存在栈上参数写入，当子进程早于父进程写栈触发 CoW 分配时向子域多扣 1 页 | 编写双架构 `options(nostack)` 汇编探针 `fork_enter_exec_probe`，在 `SYS_FORK` 前备齐参数，保证子进程跨越 `DOMAIN_OP_ENTER -> SYS_EXECVE -> SYS_EXIT` 全程 **0 条用户栈写指令**，双架构拒绝点 100% 确定性一致 |

**架构减法复盘**：在系统演进中期，团队曾果断移除割裂的只读 Btrfs 子系统、外挂模型客户端与 4 个历史测试二进制，将内核交互台瘦身至 ~1,000 行以内，并把工作空间与基准命名全面收束为标准操作系统术语（`fs/workspace`、`mem_snapshot_copy`、OCC）。这一系列主动“做减法”使工程精力完全聚焦于双架构多核内核、执行域统一资源治理、65 场景掉电恢复与 500 分教学闭环，完整演进记录见 [docs/EVOLUTION.md](./EVOLUTION.md)。

### 10.2 客观工程边界与后续演进方向

1. **存储与工作空间持久化边界**：`ext4` 实现与 `e2fsck -fn` 互认的 Extent + JBD2 物理块 WAL 核心读写子集（不含 `delalloc`、`htree` 分裂与 `xattr`）；工作空间 `fs/workspace` 定位为内存态覆盖层，重启即清空，合并为文件级三路冲突预检后逐操作落盘并辅以 4 MiB RAM 前像尽力补偿。后续可引入跨文件提交日志提升多文件掉电原子性。
2. **调度器与多核扩展边界**：核心锁序表为人工约定而非运行时 lockdep；全局 `SCHED` 锁、共享 `Ext4Fs::inner`/`PAGE_CACHE` 锁与 100 Hz 固定节拍在多核 I/O 密集负载（如 Exp E2 4C）及超订短任务场景（Exp D 4C $N=4$）中构成主要瓶颈。后续可演进至每核就绪队列、细粒度 Inode/PageCache 分区锁、Tickless 高精度单次定时器与硬 CPU 带宽配额（Q/P）。
3. **能力子集与双架构硬件验证边界**：能力模式为受 Capsicum 启发的实用子集（不含 `openat(dirfd)` 与 `pdfork`）；TCP/IP 聚焦主动连接单端点白名单（不含拥塞控制与 IP 分片重组）；`RISC-V 64` 已在 QEMU 4 核 TCG 上通过全栈功能、外部标准 C 工具与 5 题判分验证，后续可在真实 RV64 开发板硬件上开展 RVWMO 弱内存序压力实测。
4. **VMware 实机验收包**：`x86_64` 生产混合 ISO 零 VirtIO 依赖且不含调试退出指令，完整的 4 vCPU / 512 MiB 8 项实机复验清单、空白实录登记表与 4–5 分钟演示分镜脚本见 [docs/VMWARE_CHECKLIST.md](./VMWARE_CHECKLIST.md)。

### 10.3 开源许可、数据集/外部组件致谢与 AI 合规治理摘要

- **许可与第三方洁净度**：源代码与构建脚本采用 [MIT License](../LICENSE)，文档与插图采用 [CC BY-SA 4.0](./LICENSE-DOCS.md)。全部第三方组件（Limine v9.6.7、Spleen 8×16、`limine 0.5.0`、`bitflags 2.13.2`）校验和与上游许可证全文见 [docs/THIRD_PARTY.md](./THIRD_PARTY.md) 并逐字节打包至双架构 ISO `/notices/` 目录。
- **外部数据集与标准 C 工具来源合规声明**：
  - **UW SyFi TraceLab v0.0.2**（`syfi_coding_trace.jsonl.gz`，100,939,722 B，SHA-256 `11ce51ec0a25e3d1d95b025bca2f7d1647e47571eb7cc968acd5fc64d4b4fb65`）：数据集遵循 **CC BY 4.0** 协议，配套工具遵循 Apache-2.0；VexelOS 仅提取脱敏聚合后的纯读批宽直方图用于 Exp E2 真实分布合成负载，原始大文件不入仓。
  - **`suckless sbase 0.1`**（`cmp.c` SHA-256 `c4bc7b70...`、`arg.h` SHA-256 `5f4ecca1...`）：遵循 **MIT License**，完整保留 `LICENSE.sbase`，以 0 行改动置于独立仓外验证目录 `examples/external-c-cmp/`，不进入内核与 InitRD。
- **架构理念启发致谢**：内存态工作空间引擎（`fs/workspace`）在路径分类与变更围栏方面受 `stencil-hq/ovnfs`（MIT）启发，在内容寻址快照与扁平清单方面受 `Ephemeral-AI-Lab/layerfs` 启发；能力模式受 FreeBSD Capsicum 论文启发。全部内核与用户态实现均为 100% 自主原创 `no_std` Rust 代码（零代码复制）。
- **AI 辅助研发治理摘要**：依据大赛章程第八条，本项目由参赛团队人工主导架构命题、双架构边界、锁序与发布决策，使用 `Antigravity Agent (Gemini)` 辅助编码与文档编排，并引入跨模型独立只读对抗审查（`Carbon`、`Astra`）查堵并发缺陷与校准文档口径，全部产出经四重 fail-closed 自动化门禁闭环验证，完整台账见 [docs/AI_USAGE.md](./AI_USAGE.md)。

### 10.4 参考文献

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
16. UW SyFi Lab. *TraceLab v0.0.2: Coding Agent Tool-Call Trace Dataset* (`syfi_coding_trace.jsonl.gz`, CC BY 4.0 License). https://github.com/uw-syfi/TraceLab/releases/tag/v0.0.2.
17. suckless.org. *sbase 0.1: Portable UNIX Tools (`cmp.c`, `arg.h`)* (MIT License). https://dl.suckless.org/sbase/sbase-0.1.tar.gz.
18. `stencil-hq/ovnfs` (*Overlay Workspace Filesystem with Path Classification and Change-Time Fences*, MIT License) & `Ephemeral-AI-Lab/layerfs` (*Content-Addressed Layered Workspace Concepts*).
19. Intel Corporation. *Intel 64 and IA-32 Architectures Software Developer's Manual, Volumes 1–3*; RISC-V International. *The RISC-V Instruction Set Manual, Volume II: Privileged Architecture (Sv39 & RVWMO)*.
20. Serial ATA International Organization / Intel Corporation. *AHCI 1.3.1 Specification* & *8254x Gigabit Ethernet Controller SDM*; NIST *FIPS PUB 180-4 (SHA-256)*; IETF *RFC 9293 (TCP)*, *RFC 6528*, *RFC 8439 (ChaCha20)*.

---

*本文档依据 [CC BY-SA 4.0](./LICENSE-DOCS.md) 协议发布 · Copyright © 2026 VexelOS Team (T2026102699913644).*
