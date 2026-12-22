# VexelOS 系统设计文档

> **项目名称**：VexelOS `v0.7.0`  
> **核心定位**：面向 AI Agent 并发沙箱执行的 `no_std` Rust x86_64 多核白盒教学操作系统内核  
> **赛事与赛道**：2026 全国大学生计算机系统能力大赛 · 操作系统设计赛 · 华东区域赛 · OS 原理赛道（`26OS_HDK` · 方向 1：操作系统内核实现）  
> **参赛队伍 ID**：`T2026102699913644` · **工具链**：Rust Edition 2024（`nightly-2026-12-08`，强制 `cargo build --locked`）  
> **生产 ISO 指纹**：`build/vexel-os.iso`（`15,165,440` 字节，~14.46 MiB，SHA-256 `e97b163074741b857525011a85ba1405f875f50072cb1ce4a656d30c3945ddb0`）  
> **许可协议**：文档与配图采用 [CC BY-SA 4.0](./LICENSE-DOCS.md) · 源代码采用 [MIT License](../LICENSE) · 第三方声明见 [THIRD_PARTY.md](./THIRD_PARTY.md)

---

## 目录

1. [第 1 章 系统总体定位与分层架构](#第-1-章-系统总体定位与分层架构)
2. [第 2 章 多核启动与零 VirtIO 硬件抽象层](#第-2-章-多核启动与零-virtio-硬件抽象层)
3. [第 3 章 内存管理与统一文件映射](#第-3-章-内存管理与统一文件映射)
4. [第 4 章 多核并发调度与实时同步](#第-4-章-多核并发调度与实时同步)
5. [第 5 章 持久化存储底座与 4 层内核 LayerFS](#第-5-章-持久化存储底座与-4-层内核-layerfs)
6. [第 6 章 AI Agent 内核执行契约与能力沙箱](#第-6-章-ai-agent-内核执行契约与能力沙箱)
7. [第 7 章 Ring 3 用户态生态与 F1 到 F4 白盒 HUD](#第-7-章-ring-3-用户态生态与-f1-到-f4-白盒-hud)
8. [第 8 章 定量性能评测与 5 组单因素消融分析](#第-8-章-定量性能评测与-5-组单因素消融分析)
9. [第 9 章 零侵入四实验教学体系与自动判分](#第-9-章-零侵入四实验教学体系与自动判分)
10. [第 10 章 工程边界、VMware 兼容性与 AI 合规披露](#第-10-章-工程边界vmware-兼容性与-ai-合规披露)

---

## 第 1 章 系统总体定位与分层架构

### 1.1 问题定义与核心命题

现代 AI Agent 工作流（并行代码探索、工具子进程派发、高频快照回滚与多租户沙箱执行）对底层操作系统提出了与传统批处理/Web 负载截然不同的结构性需求：

1. **文件视图隔离与进程安全边界割裂**：用户态 `git worktree`、`cp -r` 或 `fuse-overlayfs` 方案不仅在频繁创建/回滚分支时引发严重的磁盘写放大，且无法在统一内核边界内对源码（可合并）、缓存（受控共享）与凭据（禁止读取）施加强制语义隔离；一旦沙箱进程通过路径穿越或脱管子进程绕过用户态目录约束，即可造成越权读取或资源逃逸。
2. **虚拟内存与临时文件层分账引发 OOM 连坐**：在受限内存虚拟机内并行运行多个探索型 Worker 时，用户态虚拟内存（Demand Paging / CoW）与工作树叠加层分属不同子系统记账，单个失控任务极易耗尽全局物理页帧导致协调者与兄弟沙箱连坐崩溃，且未清零的物理页释放存在跨沙箱残留风险。
3. **多核混合负载下的控制面尾延迟与孤儿进程泄露**：低延迟交互型控制面（Coordinator）、计算密集型探索任务（Worker）与后台垃圾回收（IdleGc）共享多核处理器与内核锁；缺少跨核传递性优先级继承（PIP）时极易发生多锁链优先级反转，而工具调用产生的双层 `fork()` 孤儿孙进程在传统 POSIX 模型下往往脱离父进程管控成为长存残留。
4. **传统教学内核的黑盒与脱节困境**：多数教学内核停留在单核玩具文件系统与纯串口日志阶段，学生难以直观看见真实 4 核 SMP 调度、4K/2M 页表裂变、JBD2 日志崩溃恢复与能力沙箱如何协同工作。

为此，**VexelOS `v0.7.0`** 确立了清晰统一的内核命题：**面向 AI Agent 并发沙箱执行的 `no_std` Rust x86_64 多核白盒教学操作系统内核**。系统在 **142 个 Rust 源文件 / 84,268 行**零第三方算法依赖的源码内，将 **4 核 SMP 硬件底座**、**统一 `VMM↔PageCache` 内存子系统与层次配额**、**`ext4` JBD2 WAL + 4 层内核原生 `LayerFS`**、**四大 AI Agent 执行契约 + Capsicum 能力沙箱 + 裸机 `e1000` 网络栈**、**开中断 (`IF=1`) 4 面板 GOP 教学 HUD** 与 **4 套零侵入自动判分实验**融合为完整自洽的工程闭环。

### 1.2 四层模块化总体架构

VexelOS 自底向上划分为严格无环的四层模块化架构，跨层调用遵循统一 14 级单向锁序，杜绝关中断持锁睡眠与跨核死锁：

![VexelOS v0.7.0 四层模块化多核内核总体架构图](./images/vexelos-arch.svg)

| 架构层次 | 核心模块 | 关键设计特性 |
| :--- | :--- | :--- |
| **L4 · 用户态、白盒 HUD 与教学层** | `user/src/`（8 个静态 `W^X` ELF）、`kernel/src/hud/`、`kernel/src/shell.rs`、`labs/` | 交互式 `/bin/sh.elf`（管道、重定向、`wt`、`domrun`）；`IF=1` 4 面板 GOP HUD；4 套零侵入补丁实验与 100 分制判分器 |
| **L3 · 存储、LayerFS、契约与网络层** | `kernel/src/fs/`（`ext4/`、`layerfs/`）、`kernel/src/agent/`、`kernel/src/user/`、`kernel/src/net/` | 1024 桶零堆 Page Cache；`ext4` Extent + JBD2 WAL；4 层 `LayerFS`；38 项受控系统调用；Capsicum + `CAP_NET`；四大 Agent 执行契约 |
| **L2 · 内存管理与 4 核实时同步层** | `kernel/src/mm/`、`kernel/src/sched/`、`kernel/src/sync/` | Linux Buddy + SLUB + `PG_ZERO_ON_FREE`；`2M→4K` CoW 裂变；`VMM↔PageCache` `mmap`；EEVDF/MLFQ/RR + 传递性 `RtMutex` PIP |
| **L1 · 双模引导与零 VirtIO HAL 层** | `kernel/src/boot.rs`、`kernel/src/arch/`、`kernel/src/drivers/`、`kernel/src/fb.rs`、`kernel/src/console.rs` | Limine `v9.6.7` BIOS/UEFI 单 ISO；4 核 xAPIC/IOAPIC + IPI TLB Shootdown；PCI AHCI SATA DMA；Intel `e1000`；PAT WC 双缓冲控制台 |

### 1.3 源码规模与极简依赖统计

全仓强制采用 `cargo build --locked` 离线构建，**仅依赖 1 个直接外部 Crate（`limine 0.5.0` 及其传递依赖 `bitflags 2.13.2`）**，零第三方内存分配器、文件系统、密码学、网络协议栈或 ELF 加载库。精确源码分布统计如下（共计 **142 个 `.rs` 文件 / 84,268 行**，其中核心源码目录 `kernel/src/` + `user/src/` 为 140 文件 84,252 行，另含 2 个 `build.rs` 共 16 行）：

| 子系统目录 | `.rs` 文件数 | 代码行数 (LoC) | 核心职责 |
| :--- | ---: | ---: | :--- |
| `kernel/src/arch/` | 12 | 5,272 | CPUID/PAT/NXE/SMEP/PCID、Per-CPU `GS_BASE`、ACPI MADT、xAPIC/IOAPIC/LAPIC Timer、IPI Shootdown、GDT/TSS/IST1-3、256 项 `naked_asm!` IDT、`SYSCALL`/`swapgs` |
| `kernel/src/mm/` | 9 | 8,774 | Buddy (Order `0..10`) + `PG_ZERO_ON_FREE`、SLUB (`kmalloc-16..2048`)、4K/2M VMM + PAT WC + UC MMIO、VMA、`AddressSpace` + 层次配额 + 统一文件 `mmap` |
| `kernel/src/sched/` | 11 | 6,044 | 4 核 SMP 两阶段切换、`IPI_RESCHED`、EEVDF / MLFQ / RR、三级 `AgentRole` QoS、传递性 PIP、1024 槽零堆调度轨迹环 |
| `kernel/src/sync/` | 4 | 650 | 公平 Ticket `IrqSpinLock`（自旋期轮询 TLB Shootdown）、阻塞 `Semaphore`、传递性 `RtMutex` 与 `TaskMutex` |
| `kernel/src/drivers/` | 8 | 5,342 | PCI 枚举、PCI AHCI SATA DMA（MSI/IOAPIC）、ATA PIO、统一块设备抽象、Intel `e1000` 硬件中断网卡、加固 `i8042` PS/2、交互式 TTY |
| `kernel/src/fs/` | 20 | 12,953 | 统一 VFS、1024 桶零堆 `PageCache`、InitRD、`/proc`、`ext4/`（6 文件 5,166 行，含 JBD2 与 65 点掉电注入）、`layerfs/`（8 文件 3,877 行） |
| `kernel/src/agent/` | 5 | 1,200 | `BranchContext` 透明路由、`AgentDomain` 4 核孤儿收割、层次配额桥接、72B `ExecutionReceipt`、`Concord` 版本代数 |
| `kernel/src/user/` | 13 | 8,472 | 38 项受控系统调用（`syscall/` 7 文件）、静态 `W^X` ELF64 加载器、Capsicum + 64 条审计环、能力传递 IPC、`EventPoll(epoll)`、`uaccess` |
| `kernel/src/net/` | 9 | 3,202 | 零依赖 L2–L4 TCP/IP（Eth/ARP/IPv4/ICMP/UDP/DHCP/DNS/16 槽 TCP）、`NET_POLL_LOCK` PIP 串行化与纯整数 ChaCha20 CSPRNG |
| `kernel/src/hud/` | 5 | 2,812 | 开中断 (`IF=1`) 4 面板 GOP 实时教学遥测 HUD（`f1_mm`/`f2_pt`/`f3_sched`/`f4_agent`/`mod`） |
| `kernel/src/verify/` | 25 | 18,390 | 内核全栈自检回归套件、序列化 `RDTSC` 核心微基准、5 组单因素消融评测与子系统演示驱动 |
| `kernel/src/` 顶层 | 7 | 4,948 | `main.rs`、`boot.rs`、`serial.rs`、`font.rs`、`fb.rs`、`console.rs`、`shell.rs`（1,053 行精简内核运维命令台） |
| `user/src/` | 12 | 6,193 | 零依赖 Ring 3 系统调用库 `lib.rs`（1,207 行）与 **8 个静态 `W^X` ELF**（其中 `sh/` 4 文件 2,330 行） |
| `kernel/build.rs` & `user/build.rs` | 2 | 16 | 链接脚本变更重编声明 |
| **全仓 Rust 合计** | **142** | **84,268** | **仅 1 直接外部 Crate (`limine 0.5.0`)，`--locked` 零编译警告** |

---

## 第 2 章 多核启动与零 VirtIO 硬件抽象层

### 2.1 Limine 双模混合 ISO 与 Per-CPU SMP 启动

`scripts/build-iso.sh` 使用锁定版本 Limine `v9.6.7-binary` 与 `xorriso` 生成同时内置 Legacy BIOS 与 UEFI El Torito 引导项的单一混合 ISO `build/vexel-os.iso`（`15,165,440` 字节），打包 `/boot/{vexel-os,initrd.tar,ext4.img}` 与 `/notices/{LICENSE,LICENSE-DOCS.md,THIRD_PARTY.md}`。内核引导阶段基于 Limine Base Revision 3 校验 HHDM（`0xffff_8000_0000_0000`）、高半核加载基址（`0xffff_ffff_8000_0000`）、256 项全量物理内存图与 GOP 帧缓冲描述符。

在多核初始化阶段，BSP 解析 ACPI MADT 发现处理器本地 APIC ID 与 IOAPIC 拓扑，完成 Per-CPU `GS_BASE` 结构体初始化、独立 GDT/TSS/IST1-3 栈分配与 256 项 `naked_asm!` IDT 安装后，唤醒全部应用处理器（AP）至多 4 核在线（`online=4/4`）：

- **无空窗 AP 启动握手**：AP 进入 `ap_rust_main` 时以 `SeqCst` 内存序完成在线标志登记与 TLB Shootdown 队列挂载，消除上线瞬间漏收页表失效 IPI 的竞态窗口。
- **公平 Ticket `IrqSpinLock` 与防死锁 IPI TLB Shootdown**：每核关中断自旋等待锁期间主动调用 `poll_pending_tlb_shootdown()` 消费挂起的跨核刷页请求，彻底消除「A 核持锁等待 B 核响应 IPI、B 核关中断自旋等待 A 核释放锁」的经典多核活锁。
- **独立 IST 保护栈与硬件防线**：每核为 `#DF`（IST1）、`#NMI`（IST2）、`#MC`（IST3）配置带 **4 KiB 未映射 Guard Page + 16 KiB `RW+NX` 栈** 的独立异常栈；全核开启 `IA32_EFER.NXE`、`CR0.WP`、`CR4.PGE`、`CR4.SMEP`（硬件支持时激活 `CR4.PCIDE`），并永久置位 `CR0.MP/EM/TS` 禁止内核与未授权用户态使用 x87/SSE/AVX 寄存器，根除浮点/向量侧信道。

### 2.2 零 VirtIO 硬件驱动与双缓冲 GOP 控制台

为确保在标准 x86_64 PC、QEMU `-M q35` 与 VMware 虚拟机上的原生硬件兼容性，VexelOS 坚持零 VirtIO 策略：

1. **PCI AHCI SATA DMA 与块设备分层（`drivers/ahci.rs`、`ata.rs`、`block.rs`）**：通过 PCI 配置空间枚举 AHCI HBA（`Class 0x01 / Subclass 0x06`），对 ABAR 寄存器执行全物理内存图防重叠校验并以 `UC` 强序映射；支持 32/64-bit MSI 中断优先绑定与 IOAPIC INTx 自动回退，通过 PRDT 物理散射/聚集列表完成零拷贝 DMA 读写；未检测到 AHCI 控制器时自动平滑回退至 ATA PIO 或 Limine 模块 Buddy RAMDisk。
2. **Intel `e1000` 裸机硬件中断网卡（`drivers/e1000.rs`）**：原生兼容 QEMU `82540EM (0x100E)` 与 VMware `82545EM (0x100F)`，配置 32×2048 B DMA 收发描述符环与 IOAPIC 硬件中断；接收路径采用静态 1536 B `.bss` 租借缓冲将驱动栈帧压缩至 `< 200 B`，无网卡环境静默降级。
3. **GOP PAT WC、最高 16 MiB 分片 `ScanlineBuffer` 与外设加固**：探测 `IA32_PAT` 并将 GOP 帧缓冲重映射为 `Write-Combining (WC)` 缓存属性；控制台与 HUD 均采用按扫描行分片（单片 `<= 1 MiB`、上限 `16 MiB`、8 字节对齐标量 64-bit MMIO 写入与 2D 脏矩形局部刷屏合并提交）的双缓冲引擎，突破连续物理内存上限以支持 `1280×800` 及 `1920×1080` 高分辨率零闪烁 `2xBUF`；`i8042` PS/2 驱动关闭辅口上报并通过 IOAPIC `IRQ12` (`0x2C`) 兜底排空辅口鼠标缓冲、辅以 100 Hz 轮询防失锁；COM1 (`0x3F8`) 具备浮空总线检测与连续 8 次 TX 超时自动熔断，确保无串口或阻塞串口环境下绝不卡死。

---

## 第 3 章 内存管理与统一文件映射

### 3.1 Linux Buddy、SLUB 与 `PG_ZERO_ON_FREE` 零残留擦除

- **物理页帧伙伴系统（`mm/buddy.rs`）**：管理 Order `0..=10`（`4 KiB ~ 4 MiB`）连续物理块，采用 `core::ptr::write` 显式初始化 `PageMeta` 数组追踪引用计数、页阶与标志位；支持全物理内存图 BAR 冲突核验，杜绝将 MMIO 区间误纳入可用物理帧池。
- **Linux SLUB 内核堆（`mm/slub.rs`）**：提供 `kmalloc-16..2048` 8 档固定对象尺寸高速缓存（超 2 KiB 大块直通 Buddy），空 Slab 立即归还 Buddy，保持极低元数据开销与快速路径分配延迟（实测 `124 cyc/op`）。
- **确定性释放清零（`PG_ZERO_ON_FREE`）**：面向沙箱安全需求，开启后覆盖用户私有页、`fork()` CoW 共享敏感页、只读 `/wt` `MAP_PRIVATE` 映射页与 LayerFS CAS 物理页；页引用归零归还 Buddy 前强制整页标量清零（实测仅增 `+325 cyc/page`），消除跨租户内存明文残留。

### 3.2 4K/2M 混合分页、`2M→4K` 写时裂变与层次硬配额

- **4K/2M 混合分页与在线 CoW 裂变（`mm/vmm/`、`mm/address_space.rs`）**：支持 4 级（4 KiB）与 3 级（2 MiB, `PD.PS=1`）混合映射及 PCID 上下文隔离。多个并发 Agent Worker 可共享同一只读 `2 MiB` 运行时大页模板，享受大页 TLB 加速；当任意 Worker 首次写入该模板内某页触发 `#PF` 时，内核先向配额账本预扣 1 页，再将 `2 MiB` `PDE` 在线裂变为 512 个保留 `USER | NO_EXECUTE` 的只读 `4 KiB` `PTE`，仅私有化拷贝触发写入的 1 个 4 KiB 页（单页写扩展 `4 KiB` vs 整块拷贝 `2048 KiB`，节省 **512×** 物理页），任何失败路径立即释放预扣配额实现零泄漏回滚。
- **`Session → ToolCall` 层次统一硬配额（`SandboxMemAccount`）**：将进程虚拟内存（匿名页、CoW 私有页、`2M→4K` 裂变页）与 LayerFS 工作区内存页统一挂接在同一层次原子账本下，支持 `Session` 父账本向 `ToolCall` 子域单调收紧上限（严禁用户态调大，越权返回 `EPERM`）；引入两级延迟退费队列维护 $I_{\text{pending}}$ 零断档不变量，超限时直接返回 `-12 ENOMEM` 并写入安全审计环，防止单个失控 Worker 拖垮协调者与兄弟沙箱。

### 3.3 统一 `VMM↔PageCache` 文件映射 `mmap` 与可睡眠 `#PF`

通过 `SYS_MMAP_FILE (206)`、`SYS_MUNMAP (11)` 与 `SYS_MSYNC (26)` 实现页级物理帧融合的文件映射：

1. **零副本物理页共享**：`MAP_SHARED` 文件映射直接将 `PageCache` 中对应偏移的物理帧映射至进程页表，通过单锁预钉扎（`open_and_pin_mmap_info`）闭环 Inode 并发释放与 UAF 风险；`MAP_PRIVATE` 在写保护 `#PF` 时分离私有页并保持 `PG_ZERO_ON_FREE` 保护。
2. **可睡眠 `#PF` 与同 Inode 跨 VMA `W^X` 反别名**：文件映射缺页需要触发 PCI AHCI DMA 磁盘读入时，异常处理路径先释放地址空间自旋锁，在开中断任务上下文完成阻塞 I/O 与页缓存填充后重试映射，杜绝持锁睡眠死锁；同时跨同一 Inode 的全部 VMA 强制校验 `W^X` 互斥，阻断经由双别名映射绕过不可执行防护。

---

## 第 4 章 多核并发调度与实时同步

### 4.1 4 核 SMP 两阶段上下文切换与三种调度策略热切

`kernel/src/sched/` 在 4 核 SMP 上实现抢占式多线程调度：

- **两阶段跨核栈交接（`TaskState::Switching`）**：上下文切换时，先在 `SCHED` 锁保护下将离核任务标记为 `Switching` 并移出运行队列，待汇编层 `switch_context` 完成寄存器与内核栈切换、旧栈彻底脱离 CPU 后，由新核回调将旧任务安全放回就绪队列或阻塞队列，杜绝同一内核栈同时在两颗核心上并发执行的灾难性竞态；跨核唤醒通过 `IPI_RESCHED` 即时触发目标核重调度。
- **EEVDF / MLFQ / RR 在线热切换**：系统运行时可通过 Shell 命令 `sched <rr|mlfq|eevdf>` 或 `F3` HUD 快捷键 `[1/2/3]` 实时切换三种经典调度策略——时间片轮转（RR）、4 级多级反馈队列（MLFQ，含周期防饿死 Boost）与 Linux 风格最早合格虚拟截止时间优先（EEVDF，含 `vlag` 维护与同步唤醒抢占）。
- **只降不升三级 `AgentRole` QoS**：内置 **Coordinator**（`prio=12`, 权重 `9548`）、**Worker**（`prio=10`, 权重 `1024`）与 **IdleGc**（`prio=8`, 权重 `110`, MLFQ 锁定最低队列 Q3）三级角色；Ring 3 进程仅允许单调降级，任何自我提权请求均被拒绝（`ROLE_DENY`）并记入安全审计环。

### 4.2 跨核传递性 `RtMutex` PIP 与 14 级无环锁序

- **跨核传递性优先级继承（`sync/rt_mutex.rs`、`sched/pip.rs`）**：当高优先级协调者阻塞在已被持有的 `RtMutex` 上时，内核沿 `owner -> waiting_on -> owner` 锁链执行死锁环检测，并向整条链上的所有间接持锁者传递有效优先级（兼容实时优先级带与 EEVDF 权重/截止时间继承）；解锁时精确重算剩余持锁集合的最高等待者优先级，保证 `pip_inherits == pip_restores`。在 20-tick 火星探路者试验中，等待延迟由 `22 ticks` 压缩至 `2 ticks`（**11.0×**）；在 4 核 2×2 消融组 4 中，协调者唤醒中位数延迟从 `74.89M cyc` 降至 `36,700 cyc`。
- **全内核 14 级无环单向锁序**：全系统严格约定从顶层 I/O 互斥锁（`TaskMutex`）到中间子系统锁（`PAGE_CACHE`、`DOMAIN_REGISTRY`、`SCHED`）再到叶级关中断自旋锁（`CAS_STORE`、`SLUB`、`BUDDY`、`TRACE`、`NET_POLL_LOCK`）的 14 级单向获取顺序；多核 `idle` 任务全部在 `SCHED` 锁外预先分配构造，任何叶级自旋锁内均禁止触发阻塞 I/O 或递归分配。

---

## 第 5 章 持久化存储底座与 4 层内核 LayerFS

### 5.1 统一 VFS、零堆 Page Cache 与 `ext4` JBD2 WAL 掉电恢复

VexelOS 统一 VFS 维护 **4 大挂载点**：`/`（只读 `initrd`）、`/proc`（实时内核统计伪文件系统）、`/mnt/ext4`（标准可读写 `ext4`）与 `/wt`（4 层内核 `LayerFS` 工作区）。

1. **1024 桶开放寻址零堆 Page Cache（`fs/page_cache.rs`）**：使用定长静态索引结构管理 4 KiB 缓存页，消除热点查表路径堆分配；支持 `LRU` 与 `Clock` 替换算法在线热切换（隔离工作负载下实测命中率 `60.0%` vs `45.0%`），通过 `PAGE_CACHE -> DEFERRED_MMAP_UNPINS` 单向排空机制安全协同文件 `mmap` 回收。
2. **`ext4` Extent + RAII `Ext4TxGuard` + JBD2 WAL（`fs/ext4/`）**：完整实现标准 Linux `ext4` 超级块、组描述符、Bitmap、目录项、Extent 树（支持满叶分裂）及 JBD2 日志子系统；所有元数据变更包裹在 `Ext4TxGuard` 事务中，写入前执行单锁原子刷脏，异常失败时通过堆中转安全回滚避免全零污染。
3. **65 点块层掉电与 4K 跨扇区撕裂故障注入（`fs/ext4/crash_bench.rs`）**：内置 `FaultInjectBlockDevice` 跟踪真实写序列与刷盘屏障，在 **65 个掉电点**（41 个整块写掉电 + 24 个 4 KiB 跨 512B 扇区撕裂写）逐一截断磁盘并重启两趟 JBD2 恢复（校验描述符/提交块配对、`JBD2_REVOKE_BLOCK` 撤销支配与 `JBD2_FLAG_ESCAPE` 魔数还原），实测产生 26 次有效日志重放与 4 次撕裂回滚，**`corruptions=0`**，且突变磁盘在宿主机通过 `e2fsck -fn == 0` 检验。

### 5.2 4 层内核原生 `LayerFS` 工作区引擎（`kernel/src/fs/layerfs/`）

针对并发 AI Agent 高频分支、编辑、提交与回滚场景，VexelOS 在内核态独立实现严格向下单向依赖的 **4 层 `LayerFS`**（8 个源文件共 3,877 行，单文件均 `<= 695` 行）：

![VexelOS 四层内核原生 LayerFS 与统一内存配额架构图](./images/ai-native-checkout-arch.svg)

| 层次与模块 | 行数 | 核心数据结构与机制 |
| :--- | ---: | :--- |
| **Layer 0 · 策略与纯整型 CAS**（`policy.rs`、`cas.rs`） | 211 / 535 | 4 类 `PathClass`（`Source` / `Cache` / `Local(is_secret)` / `Hidden`）五级单调路径分量分类，硬拦截 `.env`/`.ssh`/`*.key`/`credentials*`；**100% 纯 32 位整型 FIPS 180-4 SHA-256**（零 FP/SSE）；全局 `CAS_STORE` 去重与 RAII `CasBlobRef`（锁外哈希计算、引用归零后锁外 `PG_ZERO_ON_FREE` 归还 Buddy） |
| **Layer 1 · 扁平不可变历史**（`history.rs`） | 401 | **扁平不可变 `Manifest`** 与单层复合目录重定向（彻底消除深层 Delta 链式爬升）；支持原生时间线原语：`commit(trim_oldest)`、$O(1)$ `branch(from_commit_id)`、$O(1)$ `rewind(target_commit_id)` 与 `log` |
| **Layer 2 · 叠加视图与围栏**（`fence.rs`、`overlay.rs`） | 437 / 695 | **单一配额总账 `WorkspaceQuotaLedger`** 统一记账 `DirtyOverlay` 与历史提交页；`SeqCst` `Change-Time Fence` 变更围栏；53-bit `Slot+Gen` `file_id`（过期句柄确定性返回 `ESTALE`）；`Whiteout`/`Opaque` 删除语义与 `Concord` 单调版本代数 |
| **Layer 3 · 三路合并与 VFS 适配**（`merge.rs`、`vfs_adapter.rs`、`mod.rs`） | 662 / 351 / 585 | **SHA-256 三路合并**（支持 `Theirs == Ours` 幂等收敛）、冲突返回 `ECONFLICT (-117)`、文件 `mmap` 活跃时 `EBUSY` 预检、JBD2 WAL 4 MiB 有界前像回滚、`First-Commit-Wins` 兄弟分支自动作废、`/wt` VFS 挂载以及后台低优 `wt-trash-gc` (`IDLE_GC`) 异步回收 |

> **持久化边界声明**：`LayerFS` 中的 CAS 内容库、分支 `DirtyOverlay` 与 `Commit` 历史均为**会话期内存态（Session-Volatile）**，由此换取探索期零磁盘写放大（消融组 1 实测 32 层提交 `ext4` 回写为 `0`、物理页压缩至 `26` 页）；当且仅当协调者审阅通过并执行显式三路 `merge`（`wt_apply`）时，接受的补丁才会经由 `ext4` JBD2 WAL 原子落盘至持久化存储介质。

---

## 第 6 章 AI Agent 内核执行契约与能力沙箱

### 6.1 四大内核原生 AI Agent 执行契约（`kernel/src/agent/`）

VexelOS 通过 `SYS_AGENT_DOMAIN (212)` 将并发 AI Agent 治理的四大核心不变式下沉为不可绕过的内核契约：

![VexelOS 四大 AI-Native 内核执行契约与能力沙箱架构图](./images/layerfs-contracts-arch.svg)

1. **契约一 · `BranchContext` 透明路径路由与 `First-Commit-Wins`（`agent/branch.rs`）**：进入绑定分支的 `AgentDomain` 后，`UserProcess` 获得不可脱离且跨 `fork()`/`execve()`/`fexecve()` 强制继承的 `BranchContext`；普通 POSIX 程序发起的 `open`/`unlink` 等相对路径与分支内路径自动透明路由至绑定 `/wt` 工作区，任何 `..` 越界、宿主机主树访问或其他分支探测均被拦截并计入 `sec_denies`；多个并发探索分支可加入同一兄弟组，首个成功提交者胜出，其余落败分支自动标记 `RECEIPT_FLAG_CONFLICT_LOST`。
2. **契约二 · 层次配额防连坐与 4 核双层 `fork` 孤儿原子收割（`agent/domain.rs`、`quota.rs`）**：每个 `AgentDomain` 绑定可选的 `ToolCall` 紧子账本（严格不宽于父 `Session` 账本）并追踪全部成员进程（64 成员槽 + 256 收割槽，零堆分配）。当域关闭、显式中止（`DOMAIN_CLOSE_ABORT`）或启用 `DOMAIN_FLAG_AUTO_REAP` 且根进程退出时，内核原子封锁新成员入域，向所有存活子孙（含双层 `fork()` 脱管孤儿进程）下发不可忽略终止信号并广播 `IPI_RESCHED` 唤醒全部 4 核，等待所有成员安全离核后彻底回收地址空间、FD 与页帧（消融组 5 实测孤儿存活数从 `1` 归 `0`）。
3. **契约三 · 72 字节不可伪造 `ExecutionReceipt`（`agent/receipt.rs`）**：内核直接维护固定 `#[repr(C)]` 72 字节回执结构（`domain_id`、`branch_id`、`exit_code`、`flags`、`files_created/modified/deleted`、`peak_pages`、`cpu_cycles`、`sec_denies`、`orphans_reaped`、`branch_gen`），由协调者经 `DOMAIN_OP_RECEIPT` 拉取，子域进程无法伪造或篡改自身副作用统计。
4. **契约四 · `Concord` 单调文件版本代数**：为分支与宿主路径维护单调递增版本号，提供 `DOMAIN_OP_GET_GEN`、`DOMAIN_OP_WRITE_IF_GEN` 与 `DOMAIN_OP_APPLY_IF_GEN` 条件操作，一旦发现并发修改导致的版本偏移即返回 `ECONFLICT (-117)`，彻底消除多 Agent 并发盲写覆盖。

### 6.2 精确 38 项受控系统调用、Capsicum 能力模式与裸机网络隔离

VexelOS 通过 `SYSCALL`/`SYSRET` 暴露 **精确 38 项受控系统调用**（`kernel/src/user/syscall/`）：

| 类别 | 系统调用号与名称 | 数量 | 核心职责 |
| :--- | :--- | :---: | :--- |
| **基础文件与 I/O** | `SYS_READ (0)`、`SYS_WRITE (1)`、`SYS_OPEN (2)`、`SYS_CLOSE (3)`、`SYS_STAT (4)`、`SYS_PIPE (22)`、`SYS_DUP2 (33)`、`SYS_UNLINK (87)` | 8 | 流式 4 KiB 栈中转读写、`O_CREAT`/`O_EXCL`/`O_TRUNC`/`O_EXEC`、管道与重定向 |
| **内存与文件映射** | `SYS_MMAP_ANON (9)`、`SYS_MUNMAP (11)`、`SYS_MSYNC (26)`、`SYS_MMAP_FILE (206)` | 4 | 匿名映射、统一 `VMM↔PageCache` 文件映射、同步回写与解映射 |
| **进程、调度与随机** | `SYS_YIELD (24)`、`SYS_SLEEP (35)`、`SYS_GETPID (39)`、`SYS_FORK (57)`、`SYS_EXECVE (59)`、`SYS_EXIT (60)`、`SYS_WAITPID (61)`、`SYS_FEXECVE (205)`、`SYS_GETRANDOM (223)` | 9 | 完整 POSIX 进程树生命周期、基于能力 FD 的 `fexecve`、纯整数 ChaCha20 CSPRNG |
| **能力与沙箱控制** | `SYS_CAP_DERIVE (200)`、`SYS_CAP_REVOKE (201)`、`SYS_CAP_RIGHTS (202)`、`SYS_CAP_ENTER (203)`、`SYS_SANDBOX_CTL (204)` | 5 | Capsicum 权限子集派生、跨进程级联吊销、不可逆 `ECAPMODE (-94)`、QoS/配额/2M 模板/TTY 控制 |
| **LayerFS 与 Agent 契约** | `SYS_WT_CREATE (210)`、`SYS_WT_CTL (211)`、`SYS_AGENT_DOMAIN (212)` | 3 | 14 项 `WT_OP_*`（`open`/`commit`/`fork`/`diff`/`apply`/`discard`/`rewind`/`log` 等）与 10 项 `DOMAIN_OP_*` |
| **裸机网络与 `CAP_NET`** | `SYS_NET_CONNECT (220)`、`SYS_NET_RESOLVE (221)`、`SYS_NET_INFO (222)` | 3 | `e1000` L2–L4 TCP/IP 连接、DNS 解析与接口遥测，受 `CAP_NET` 单端点白名单约束 |
| **能力 IPC 与事件驱动** | `SYS_IPC_PAIR (230)`、`SYS_IPC_SEND (231)`、`SYS_IPC_RECV (232)`、`SYS_EPOLL_CREATE (233)`、`SYS_EPOLL_CTL (234)`、`SYS_EPOLL_WAIT (235)` | 6 | 跨进程能力 FD 传递消息对与 `EventPoll(epoll)` 多路复用 |

- **Capsicum 不可逆能力模式与安全审计环（`user/cap.rs`）**：一旦调用 `SYS_CAP_ENTER (203)`，进程及其全部后代永久失去全局路径命名空间访问权（返回 `ECAPMODE = -94`），进入能力模式或自治域时内核自动剥离其前台 TTY 控制权；所有能力派生、吊销与越权拦截实时写入 64 条零堆环形审计缓冲。
- **裸机 L2–L4 TCP/IP 与 `CAP_NET` 单端点隔离（`net/`）**：自主实现 Ethernet / ARP / IPv4 / ICMP / UDP / DHCP / DNS / RFC 9293 16 槽 TCP 协议栈，结合纯整数 ChaCha20 CSPRNG 生成 RFC 6528 TCP 初始序列号，并采用叶级 `NET_POLL_LOCK (RtMutex PIP)` 消除 4 核网络竞态；在能力模式下永久封禁 DNS 外泄、仅放行授权单一 `IP:Port` 端点，且 `CAP_REVOKE` 可在 `< 20 ticks` 内强制熔断阻塞中的 TCP 连接。

---

## 第 7 章 Ring 3 用户态生态与 F1 到 F4 白盒 HUD

### 7.1 精确 8 个静态 `W^X` Ring 3 ELF64 生态

所有用户态程序均以 `no_std` Rust 静态编译为 `ET_EXEC` ELF64 并打包于 `/boot/initrd.tar` 的 `/bin/` 目录下，经 `make verify-iso` 严格校验 **4 KiB 页级 `W^X`** 与 **零 XMM/AVX/x87/CRC32 指令**：

| ELF 二进制 | 职责与覆盖子系统 |
| :--- | :--- |
| `/bin/sh.elf` | 零堆交互式 POSIX Shell（4 文件 2,330 行）：前台 TTY 控制（`Ctrl-C`/`Ctrl-D`）、多级管道 `\|`、`<`/`>`/`>>` 重定向、13 个内建命令（`help`/`clear`/`echo`/`cat`/`grep`/`wc`/`ls`/`pwd`/`rm`/`cp`/`mv`/`touch`/`exit`）、原生 `wt` 时间线命令集（`create`/`write`/`commit`/`log`/`rewind`/`diff`/`branch`/`merge`/`discard`）与 `domrun` 72B 回执隔离执行器 |
| `/bin/contract_demo.elf` | 四大 AI Agent 内核执行契约端到端验证（透明 POSIX 路由、`First-Commit-Wins`、层次配额、4 核双层 `fork` 孤儿收割、72B `ExecutionReceipt`、`Concord` 版本冲突检测） |
| `/bin/agent_demo.elf` | `LayerFS` + Capsicum `cap_enter` + `Secret` 防外泄 + `AgentRole` 禁提权 + `2M→4K` 裂变 + 统一硬配额综合沙箱演练 |
| `/bin/swarm_demo.elf` | 多进程 `execve`/`fexecve` + 能力 FD 传递 IPC（`SYS_IPC_*`）+ `EventPoll`（`SYS_EPOLL_*`）协同验证 |
| `/bin/mmap_demo.elf` | `SYS_MMAP_FILE (206)` 统一 `VMM↔PageCache` 共享/私有文件映射、可睡眠 `#PF`、`msync` 落盘与 `W^X` 隔离验证 |
| `/bin/net_demo.elf` | Intel `e1000` + `CAP_NET` 单端点白名单、DNS 隧道拦截、非法外连拦截、授权 HTTP/1.1 通信与 `CAP_REVOKE` 即时熔断验证 |
| `/bin/bench_syscall.elf` | Ring 3 序列化 `RDTSC` 微基准（1000× `SYS_GETPID`、`fork()` 地址空间克隆与 4 页 CoW 写保护 `#PF`） |
| `/bin/hello.elf` | 最小静态 Ring 3 `W^X` ELF64 启动与退出基线程序 |

### 7.2 开中断 (`IF=1`) 4 面板 GOP 白盒教学 HUD

按下 `F1`–`F4`（或执行 `hud 1..4`）可随时切入白盒遥测 HUD（`~5 Hz` 刷新、`2xBUF` 零闪烁、按 `Esc`/`F5`/`q` 瞬时恢复 `vexel>` 且释放全部临时缓冲）。设计上遵循一条核心实时原则：**所有内核子系统快照均在获取 `CONSOLE` 锁之前采集完毕，帧缓冲渲染全程在开中断（`IF=1`）任务态执行**，保障 100 Hz 时钟与键盘中断零丢失。视图同时兼容 `1280×800` 标准模式与 `640×480` 窄屏紧凑模式（例如 `F4` 安全审计表随可用高度动态适配，`1280×800` 下最多显示 19–20 条审计记录，`640×480` 下自动切换紧凑摘要行并最多显示 5–6 条；`F3` 窄屏任务表采用严格 72 列定宽紧凑整数格式化确保零溢出）。

以下 4 张 `1280×800` 实机截图均采集自当前冻结生产 ISO（4 核 SMP + PCI AHCI SATA DMA + Intel `e1000`）：

#### F1：物理内存 Buddy、SLUB 与沙箱内存配额遥测

![F1 Memory HUD](./images/hud-f1-memory.png)

#### F2：4K/2M 混合页表遍历 (`2M HugeDemo PS=1`) 与内核 VMA 全览

![F2 VMM/PT HUD](./images/hud-f2-vmm.png)

#### F3：4 核 SMP 负载条、统一单调 TSC 甘特图与 11.0× Mars Pathfinder PIP 实测

![F3 Sched/PIP HUD](./images/hud-f3-sched-pip.png)

#### F4：Page Cache、4 大 VFS 挂载点、LayerFS CAS 去重与安全审计环

![F4 FS/Audit HUD](./images/hud-f4-fs-audit.png)

---

## 第 8 章 定量性能评测与 5 组单因素消融分析

本节全部数据由 `make bench`（`scripts/run-bench.sh`）自动驱动冻结生产镜像 `build/vexel-os.iso`（`sha256=e97b163074741b857525011a85ba1405f875f50072cb1ce4a656d30c3945ddb0`），在 **QEMU 8.2.2 + UEFI/OVMF + KVM (`-M q35 -smp 4 -cpu host`, `AuthenticAMD 2494 MHz`, `256 MiB RAM`, `ext4=RW(ahci-dma)`)** 环境下通过全序列化 `lfence; rdtsc; lfence` 纯整型实测采集，与 [`docs/BENCHMARKS.md`](./BENCHMARKS.md) 逐字一致，测试结束后突变磁盘经 `e2fsck -fn` 验证退出码为 `0`。

### 8.1 核心内核子系统微基准实测

| 子系统 | 测试项 | 4 核 AHCI DMA 实测结果 | 关键验证结论 |
| :--- | :--- | :--- | :--- |
| **内存管理** | 4 KiB vs 2 MiB 指针追逐（16 轮 × 512 页） | `17,937 cyc` (`35 cyc/op`, IQR 25) vs **`15,425 cyc`** (`30 cyc/op`, IQR 25) = **1.16×** | 大页显著压缩 TLB 缺失；Buddy O0/O9 `63`/`67 cyc/op`，SLUB 64B/512B `124`/`124 cyc/op`，`buddy_leaked=0` |
| **调度器** | 上下文切换 & `SemWake2Dispatch`（200 次稳态切换） | `RR`: `446 cyc/sw` / `64.87M (13t)`；`MLFQ`: `355 cyc/sw` / **`2,620 (0t)`**；`EEVDF`: `403 cyc/sw` / **`4.99M (1t)`** | 同步唤醒抢占显著改善交互响应；20-tick 火星探路者 PIP `22t (548.54M)` → **`2t (49.52M)`**（**11.0×** 节拍 / **11.07×** 周期加速） |
| **存储与掉电** | Page Cache / AHCI `ext4` 128 KiB / 65 点掉电注入 | `LRU 60.0%` vs `Clock 45.0%`；AHCI 写+`sync_all` `364 KiB/s`（`351,742 us`），热缓存读校验 `1,662,862 KiB/s`（`77 us`）；65 点掉电 `jbd2_replays=26`、`torn_rollbacks=4`、平均恢复 `3,340,515 cyc` | **`corruptions=0`**、`e2fsck -fn == 0`、`buddy_leaked=0`、`slub_leaked=0` |
| **Ring 3 隔离** | `SYS_GETPID` (1000×) / `fork()` / 4 页 CoW `#PF` | `SYS_GETPID` **`118 cyc/call`**；`fork()` `146,275 cyc`；CoW `#PF` `51,118 cyc/page` | `isolated=ok`、`syscalls=+1086`、`buddy_leaked=0`、`slub_leaked=0` |

### 8.2 五组单因素消融实验深度分析（`ABLATION_G1..G5`）

#### 消融组 1：工作区存储 4 级递进对比（`N=9`, 32 层提交深度）

| 存储层级 | 创建中位数 (`cyc`) | 32 层提交 (`med / p95 cyc`) | 回滚中位数 (`cyc`) | 物理 4K 页 | CAS 去重省页 | `ext4` 盘回写 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **1. `ext4_full_copy`** | 625,082,712 | 593,158,566 (单快照) | 82,096,673 | — | 0 | 741 |
| **2. `naive_file_cow`** | 144,850 | 199,775 / 273,275 | 10,350 | 546 | 0 | 0 |
| **3. `ovnfs_class_memtier`** | 1,562,125 | 1,859,125 / 1,918,925 | 82,575 | 542 | 0 | 0 |
| **4. `layerfs_cas_manifest`** | **1,560,875** | **4,314,550 / 4,376,225** | **30,275** (P95 32,525) | **26** | **36** | **0** |

**分析**：相比全盘拷贝，4 层 `LayerFS` 将分支创建加速 **400×**、会话期磁盘回写清零；相比无去重的叠加层方案，纯整型 SHA-256 CAS 虽然在 32 层提交时引入合理哈希计算成本，却将常驻物理页数从 `542–546` 页锐减至 **`26` 页（节省 21×，CAS 去重省 36 页）**，并借助扁平 `Manifest` 将回滚延迟从 `82,575 cyc` 压低至 **`30,275 cyc`（2.7× 提速）**。

#### 消融组 2：Ring 0 `PCB BranchContext` 直接路由 vs 跨任务 IPC 文件服务（`288` ops）

| 路径路由方式 | 中位数 (`cyc/op`) | P95 (`cyc/op`) | 加速比 |
| :--- | ---: | ---: | :--- |
| 跨任务 IPC 文件服务守护进程 | 17,659 | 19,403 | 1.00×（基线） |
| **Ring 0 `PCB BranchContext` 直接 VFS 路由** | **5,814** | **7,253** | **3.03×** |

**分析**：将分支路径路由下沉至进程控制块 `BranchContext` 后，省去跨地址空间消息往返与上下文切换，在保持进程树不可逃逸安全性的同时带来 **3.03×** 稳定吞吐提升。

#### 消融组 3：4 Worker 共享 `2 MiB` 模板 `2M→4K` 裂变与层次配额（`N=9`）

| 内存配置（4 Workers） | 初始化 + 单页写 (`med / p95 cyc`) | 物理 4K 页 | 配额与零连坐验证 |
| :--- | ---: | ---: | :--- |
| 独立 4 KiB 私有拷贝 | 662,375 / 713,025 | 2,048 | 4 份全量副本 |
| **共享 `2 MiB` 模板（`2M→4K` CoW 裂变）** | **452,550 / 455,775** | **516** | `unified_quota_ok=true`, `parent_alive=true`, `leaked_pages=0` |

**分析**：4 个并发 Worker 共享 1 份 2 MiB 只读模板（512 页）且各自仅写 1 页时，仅新增 4 个私有 4 KiB 页（共 `516` 页 vs `2,048` 页，节省近 **4×** 物理内存，且准备+写入延迟快 **1.46×**），同时 `Session → ToolCall` 统一配额精准拦截失控子域且父进程零受影响。

#### 消融组 4：4 核 SMP 协调者唤醒尾延迟 2×2 消融（`N=15`）

| 调度与同步配置 | 中位数 (`cyc`) | P95 (`cyc`) | `PIP` 继承次数 |
| :--- | ---: | ---: | ---: |
| 1. `RR`（等权，PIP OFF） | 299,411,975 | 598,831,925 | 0 |
| 2. `EEVDF`（等权，PIP OFF） | 74,876,275 | 149,705,800 | 0 |
| 3. `EEVDF + AgentRole QoS`（PIP OFF） | 74,892,200 | 124,777,125 | 0 |
| **4. `EEVDF + AgentRole QoS + 传递性 RtMutex PIP`** | **36,700** | **25,014,900** | **23** |

**分析**：单靠提升 Coordinator 权重（配置 3）仍无法打破低优先级锁持有者被中优先级 Worker 抢占的反转僵局；开启跨核传递性 `RtMutex` PIP（配置 4）后，中位数唤醒延迟从 `74.89M cyc` 暴降至 **`36,700 cyc`（压缩 2,040×；较 `RR` 压缩 8,158×）**，P95 尾延迟较 `RR` 压缩 **23.9×**。

#### 消融组 5：4 核 `AgentDomain` 孤儿收割与分层安全诚实开销（`N=9`）

| 指标 / 安全叠加层 | 中位数 (`cyc`) | P95 (`cyc`) | 实测验证 |
| :--- | ---: | ---: | :--- |
| **4 核双层 `fork` 孤儿原子收割** | **242,400** | **20,606,409** | `naive_survivors=1` → **`domain_survivors=0`**，`receipt=72 B`，`orphans_reaped_total=9` |
| Layer 0：`bare_lookup`（直查基线） | 14,249 | 14,408 | VFS 基础 `stat` |
| Layer 1：`+capsicum_cap_mode` | 13,889 | 14,422 | Capsicum 能力位核验几乎零开销 |
| Layer 2：`+ovnfs_class_fence` | 40,885 | 41,586 | `+BranchContext + PathClass + Fence` |
| Layer 3：`+occ_epoch_check` | 43,143 | 44,588 | `+Concord` 单调版本号核验 |

- **辅助端到端基准（`AGENT_B1..B4`）**：`wt_create` `139 us` vs 全量拷贝 `289,542 us`；`wt_apply`（显式 JBD2 落盘）`33,365 us`（34 盘回写）；后台 `wt_gc_drain` 仅 `4,900 cyc`；`Zero-on-Free` 释放清零诚实开销 `+325 cyc/page`（`125` → `450 cyc`）；全套测试结束满足 **`buddy_leaked=0`、`slub_leaked=0`、`slub_large_leaked=0`、`cas_leaked=0`、`domains_leaked=0`**。

---

## 第 9 章 零侵入四实验教学体系与自动判分

为将多核操作系统的底层原理转化为可动手、可观测、可量化评分的课程实践，VexelOS 设计了 **4 套零核心侵入补丁实验**（每题 25 分，满分 100 分），全部配套详细实验手册 [`docs/TEACHING_MANUAL.md`](./TEACHING_MANUAL.md) 与离线自动化判分器 [`scripts/grade-labs.py`](../scripts/grade-labs.py)：

| 实验模块 | 分值 | 源码锚点与学生填空目标 | 4 核无头判分核验点 |
| :--- | :---: | :--- | :--- |
| **Lab 1 · 大页 CoW 裂变**（`lab1_hugepage_cow`） | 25 | `kernel/src/mm/address_space.rs`：实现 `2M→4K` 写时在线裂变与 `SandboxMemAccount` 配额预扣/回滚 | `HugePage 2M->4K Split`、`cow_2m_splits >= 1`、`ABLATION_G3` 省页与零泄漏 |
| **Lab 2 · 多核传递性 PIP**（`lab2_smp_pip`） | 25 | `kernel/src/sync/rt_mutex.rs`：实现 `pip_enabled()` / `set_pip_enabled()` 与多锁链优先级继承联动 | `Mars Pathfinder PIP`、`Dynamic PIP Rebuild`、4 核 `ABLATION_G4` `pip_inherits >= 1` |
| **Lab 3 · `ext4` JBD2 恢复**（`lab3_ext4_jbd2_recovery`） | 25 | `kernel/src/fs/ext4/jbd2.rs`：实现 `replay_journal` Pass 2 重放、`REVOKE` 支配与 `ESCAPE` 还原 | `ext4 JBD2 Recovery`、`TxGuard`、65 点 `bench-crash` `corruptions=0` |
| **Lab 4 · `LayerFS` CAS 与防外泄**（`lab4_layerfs_cas_sandbox`） | 25 | `kernel/src/fs/layerfs/{cas,policy}.rs`：实现锁外释放页的 SHA-256 CAS 去重与 `Secret` 路径拦截 | `LayerFS` `dedup_hits >= +1` 与零泄漏、`ABLATION_G1` `lfs_wb=0`、`secret_deny >= 1`、`CONTRACT_DEMO PASS` |

学生通过 `python3 scripts/grade-labs.py --prepare labN` 下发题目补丁，阅读源码 `TODO(Lab N)` 并结合 `F1–F4` HUD 观测运行现象，执行 `make iso-smoke && make grade` 即可在 4 核无头 QEMU 中自动产出 `100` 分制成绩单与精准排障提示，完成后通过 `--restore labN` 一键还原，实现了「主干内核 0 教学侵入」与「课程实验 100% 可复现」的统一。

---

## 第 10 章 工程边界、VMware 兼容性与 AI 合规披露

### 10.1 客观工程边界与 VMware 兼容性说明

1. **存储与网络边界**：`LayerFS` 探索期工作树与提交历史为会话内存态，仅显式 `merge`（`wt_apply`）经 `ext4` JBD2 WAL 落盘持久化；裸机网络协议栈面向受控沙箱场景实现标准 L2–L4 明文 TCP/IP 与 `CAP_NET` 单端点隔离，不内建重型外部加密库，保持内核纯整型与零第三方依赖的洁净度。
2. **SMP 与分页边界**：当前面向主流教学与桌面虚拟机场景支持最高 4 核 SMP（xAPIC/IOAPIC）与 4K/2M 混合分页；若宿主机虚拟 CPU 未暴露 `CPUID.PCID`（如部分 KVM/AMD 配置），内核自动优雅回落标准全刷 `CR3`，不损功能正确性。
3. **VMware 实机兼容性状态**：默认生产混合 ISO `build/vexel-os.iso` 全程零 VirtIO 依赖、生产内核零 `0xf4` 调试退出指令，已针对 VMware Workstation / Intel x86_64 宿主 Fusion 硬件规范完成 PAT WC 分片双缓冲、4 核 APIC、PCI AHCI SATA DMA、Intel `e1000` (`82545EM`) 与无串口安全降级设计，并在 QEMU 全模式冒烟、4 核 KVM 评测与四实验自动判分中 100% 通过；详细 8 项 VMware 实机点验步骤归档于 [`docs/VMWARE_CHECKLIST.md`](./VMWARE_CHECKLIST.md)，供在 VMware 宿主环境实机复核。

### 10.2 大赛章程第八条 AI 辅助开发合规披露摘要

本项目严格遵守 **2026 全国大学生计算机系统能力大赛操作系统设计赛章程第八条**，全部协作记录、人工架构决策边界与自动化验证闭环均完整归档于 [`docs/AI_USAGE.md`](./AI_USAGE.md)：

- **协作方式与干净模型披露**：参赛团队人工主导核心命题、4 层 `LayerFS` 架构、38 项系统调用契约、14 级无环锁序与四实验教学体系设计；使用 `Antigravity Agent (Gemini)` 辅助编码实现、测试脚本构建与文档编排，并引入独立跨模型视角（`Carbon`、`Astra`）开展只读对抗安全审查与缺陷闭环。
- **全周期验证与提交规范**：全部 AI 辅助产出均经过人工审查、`make verify-iso` 静态与指令洁净门禁、`make test-smoke` 8 模式动态冒烟、`make bench` 4 核量化评测及 `make grade` 100/100 判分验证；Git 提交报文遵循 [`.gitmessage`](../.gitmessage) 规范携带 `AI-Assisted` / `AI-Tool` / `AI-Scope` 三行标准 Trailer。
- **纯开源嵌入字体与离线 PDF 声明**：本设计文档对应的正式排版 PDF [`docs/VexelOS-系统设计文档.pdf`](./VexelOS-系统设计文档.pdf) 由 [`scripts/build-docs-pdf.sh`](../scripts/build-docs-pdf.sh) 通过 Pandoc 与沙箱化无头 Chromium（DNS sinkhole 断网隔离）全离线编译生成，脚本强制执行原始字节与全部 zlib 解压流 **0 本地文件协议（`file` scheme）URI** 扫描、Poppler **0 告警**校验及纯开源嵌入字体白名单审计（仅嵌入 `Source Han Sans SC`、`Noto Sans` / `Noto Sans Math` 与 `DejaVu Sans Mono` 三款开源字体，零专有字体）。因 Chromium/Skia PDF 渲染器包含构建时间戳与内部对象元数据，不同编译环境或重复编译产出的 PDF 文件不保证跨编译字节级完全一致。

### 10.3 主要技术参考文献

1. Intel Corporation. *Intel 64 and IA-32 Architectures Software Developer's Manual, Volumes 1–3*.
2. Limine Bootloader Project. *Limine Boot Protocol Specification (Base Revision 3, v9.6.7)*.
3. Intel Corporation. *Serial ATA Advanced Host Controller Interface (AHCI) 1.3.1 Specification* & *PCI/PCI-X Family of Gigabit Ethernet Controllers Software Developer's Manual (8254x)*.
4. Linux Kernel Documentation. *Ext4 Disk Layout, Extent Tree & JBD2 Journaling Specification*; *EEVDF Scheduler Design*.
5. NIST. *FIPS PUB 180-4: Secure Hash Standard (SHA-256)*; IETF. *RFC 9293 (TCP)*, *RFC 6528 (Defending Against Sequence Number Attacks)*, *RFC 8439 (ChaCha20)*.
6. Watson, R. N. M. et al. *Capsicum: Practical Capabilities for UNIX*. USENIX Security Symposium, 2010.
7. `stencil-hq/ovnfs` (MIT License) — *Workspace Path Classification & Change-Time Fence Architecture Concepts*.

---

*本文档依据 [CC BY-SA 4.0](./LICENSE-DOCS.md) 协议发布 · Copyright © 2026 VexelOS Team (`T2026102699913644`).*
