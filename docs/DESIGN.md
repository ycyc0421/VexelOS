# VexelOS 系统设计文档

> **项目名称**：VexelOS `v0.7.0`（冻结内核基线 `ea2d812`）  
> **赛事与赛道**：2026 全国大学生计算机系统能力大赛 · 操作系统设计赛 · 华东区域赛 · OS 原理赛道（`26OS_HDK` · 方向 1：操作系统内核实现）  
> **参赛队伍 ID**：`T2026102699913644`  
> **目标架构与实现**：`x86_64` Higher-Half 内核 · Rust `no_std + alloc`（Edition 2024，固定工具链 `nightly-2026-12-08`）  
> **文档许可协议**：[Creative Commons Attribution-ShareAlike 4.0 International (CC BY-SA 4.0)](./LICENSE-DOCS.md)  
> **源码许可协议**：[MIT License](../LICENSE)（第三方组件声明见 [THIRD_PARTY.md](./THIRD_PARTY.md)）

---

## 目录

1. [第 1 章 综述、核心命题与总体架构](#第-1-章-综述核心命题与总体架构)
2. [第 2 章 引导协议与硬件抽象层 (Boot & HAL)](#第-2-章-引导协议与硬件抽象层-boot--hal)
3. [第 3 章 内存管理子系统 (MM)](#第-3-章-内存管理子系统-mm)
4. [第 4 章 进程调度与实时同步 (Scheduler & PIP)](#第-4-章-进程调度与实时同步-scheduler--pip)
5. [第 5 章 多文件系统受控子集与页缓存 (Storage & VFS)](#第-5-章-多文件系统受控子集与页缓存-storage--vfs)
6. [第 6 章 用户态隔离、系统调用与能力安全 (Ring 3 & Capsicum)](#第-6-章-用户态隔离系统调用与能力安全-ring-3--capsicum)
7. [第 7 章 教学可视化与开中断按需采样 HUD 设计](#第-7-章-教学可视化与开中断按需采样-hud-设计)
8. [第 8 章 全栈测试验证、量化评测分析与工程收敛边界](#第-8-章-全栈测试验证量化评测分析与工程收敛边界)
9. [第 9 章 构建复现、VMware 部署与教学应用](#第-9-章-构建复现vmware-部署与教学应用)
10. [第 10 章 AI 辅助开发合规声明、开源协议与参考文献](#第-10-章-ai-辅助开发合规声明开源协议与参考文献)

---

## 第 1 章 综述、核心命题与总体架构

### 1.1 核心命题（Kernel Thesis）与端到端因果链

**VexelOS** 面向 2026 全国大学生计算机系统能力大赛操作系统设计赛华东区域赛 OS 原理赛道（`26OS_HDK` 方向 1：操作系统内核实现），定位为**面向资源受限（256–512 MiB）单核虚拟机的「可审计混合工作负载白盒教学内核」**。

传统本科教学内核常面临两难：简化版玩具内核采用自造磁盘格式与黑盒日志，学生难以建立与 Linux/FreeBSD 真实机制的对应关系；而完整通用内核动辄千万行代码，无法在单学期课程中逐行剖析。VexelOS 并不追求堆砌 SMP、网络栈或通用桌面，而是在 **60 个 Rust 源文件 / 37,166 行**零第三方算法依赖的 `no_std + alloc` 代码基线内，用一条统一的端到端旗舰场景（**`demo workload`** / `/bin/sandbox_pipeline.elf`）将内存、调度、存储与能力安全焊为可观察、可回归的因果链：

> **不可变校验快照输入（`Btrfs RO` CRC32C） $\rightarrow$ 能力沙箱受限计算（`Capsicum SYS_CAP_ENTER` + CoW `fork()`） $\rightarrow$ 混合负载抢占与防反转（`EEVDF/MLFQ` 同步唤醒抢占 + `PIP`） $\rightarrow$ 崩溃一致持久化与回读校验（`ext4 JBD2 WAL` + inode-bound 清理） $\rightarrow$ 开中断 (`IF=1`) 按需双缓冲采样 `F1–F4` 遥测闭环**

围绕该主命题，VexelOS 确立了四项可核验工程准则：

1. **受控真实格式子集与同源热切对照**：遵循 Linux / FreeBSD 磁盘与算法规范的受控特性子集——`ext4` RW（Extent Tree + RAII `Ext4TxGuard` + JBD2 WAL，经宿主机 `e2fsck -fn == 0` 双向互验）与 `Btrfs` RO 检查器（标量 Castagnoli CRC32C + 多级 B-Tree + `ROOT_REF` 子卷，经宿主机 `btrfs check --readonly == 0` 互验）并存以对照“原地预写日志 vs CoW 校验树”；`EEVDF / MLFQ / RR`、`PIP OFF / ON`、`LRU / Clock` 与 `4K / 2M` 均支持运行时对照与定量实测。
2. **极简依赖与硬件级洁净约束**：整个工作区（`kernel/` + `user/`，共 60 个 Rust 源文件、37,166 行代码）在构建期强制启用 `cargo build --locked`，**全内核仅引入 1 个直接外部 Crate（`limine 0.5.0` 及其传递依赖 `bitflags 2.13.2`）**；通过编译目标属性、`CR0.TS/EM` 硬件陷阱与反汇编门禁确保生产内核及全部 **6 个**静态 `W^X` Ring 3 ELF 满足**零 XMM/AVX、零 x87、零硬件 `crc32` 指令**。
3. **开中断 (`IF=1`) 按需双缓冲采样 HUD 与序列化微基准**：`F1–F4` HUD 与 Ring 0 诊断 Shell 充当内核内置示波器而非桌面系统；渲染期间保持开中断（`IF=1`）不屏蔽时钟与键盘中断，`demo workload` 运行完毕后可直接按 `F1–F4` 现场钻取内存、页表、调度/PIP 与 `CAP_ENTER`/`CAPMODE_OPEN` 安全审计证据。
4. **零 VirtIO 依赖与分平台如实验证边界**：内核仅依赖 Limine GOP Framebuffer（自动探测并配置 `IA32_PAT WC`）、16550 COM1（含阻塞锁与 TX 超时熔断）、加固 `i8042` PS/2（含辅口鼠标字节过滤）与 ATA PIO / Limine RAMDisk 回退；已完成 **QEMU（UEFI/OVMF + BIOS + ATA + PS/2 + GOP + `-serial none`）5 模式全量自动化验证**，VMware Workstation / Intel x86_64 宿主 Fusion **待按《VMWARE_CHECKLIST.md》完成 8 项实机点验**。

### 1.2 四层模块化总体架构

VexelOS 严格按照自底向上、无循环依赖的四层架构组织内核代码，并在全系统坚持单向锁序（如 `SLUB -> BUDDY`、`SCHED -> TRACE`、I/O 层使用开中断 `TaskMutex` 而叶级数据结构使用 `IrqSpinLock`）。

<div class="diagram-box">
<svg viewBox="0 0 920 430" width="100%" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="VexelOS 四层模块化总体架构图">
  <defs>
    <linearGradient id="bgGrad" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#0f172a"/>
      <stop offset="100%" stop-color="#111c33"/>
    </linearGradient>
    <marker id="arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#64748b"/>
    </marker>
  </defs>
  <rect x="0" y="0" width="920" height="430" rx="10" fill="url(#bgGrad)" stroke="#334155" stroke-width="1.5"/>
  <text x="460" y="28" text-anchor="middle" fill="#f8fafc" font-size="15" font-weight="700" font-family="Source Han Sans SC, Noto Sans, DejaVu Sans">VexelOS 四层模块化内核与用户态总体架构 (x86_64 Rust no_std + alloc)</text>
  <!-- Layer 4: Userland & Interactive Teaching Layer -->
  <rect x="24" y="46" width="872" height="78" rx="8" fill="#172554" stroke="#38bdf8" stroke-width="1.4"/>
  <text x="38" y="66" fill="#38bdf8" font-size="12" font-weight="700" font-family="Source Han Sans SC, Noto Sans, DejaVu Sans">L4 · 教学交互、可视化遥测与 Ring 3 用户态 (user/ · hud.rs · shell.rs · bench.rs)</text>
  <rect x="38" y="75" width="202" height="38" rx="5" fill="#0f172a" stroke="#0ea5e9"/>
  <text x="139" y="92" text-anchor="middle" fill="#e2e8f0" font-size="11" font-weight="600">4 面板 GOP 遥测 HUD</text>
  <text x="139" y="106" text-anchor="middle" fill="#94a3b8" font-size="9.5">F1 Mem | F2 VMM | F3 Sched | F4 FS</text>
  <rect x="252" y="75" width="196" height="38" rx="5" fill="#0f172a" stroke="#0ea5e9"/>
  <text x="350" y="92" text-anchor="middle" fill="#e2e8f0" font-size="11" font-weight="600">交互式内核 Shell (vexel&gt;)</text>
  <text x="350" y="106" text-anchor="middle" fill="#94a3b8" font-size="9.5">25+ 原理诊断/演示命令 · PS/2+COM1</text>
  <rect x="460" y="75" width="204" height="38" rx="5" fill="#0f172a" stroke="#0ea5e9"/>
  <text x="562" y="92" text-anchor="middle" fill="#e2e8f0" font-size="11" font-weight="600">5 套件 RDTSC 微基准 &amp; 闭环</text>
  <text x="562" y="106" text-anchor="middle" fill="#94a3b8" font-size="9.5">demo workload · bench-all</text>
  <rect x="676" y="75" width="206" height="38" rx="5" fill="#0f172a" stroke="#34d399"/>
  <text x="779" y="92" text-anchor="middle" fill="#d1fae5" font-size="11" font-weight="600">6 个 Ring 3 no_std ELF64</text>
  <text x="779" y="106" text-anchor="middle" fill="#6ee7b7" font-size="9.5">sandbox_pipeline / cap / cow / hello</text>
  <!-- Layer 3: Storage/VFS & User Isolation -->
  <rect x="24" y="138" width="872" height="82" rx="8" fill="#1e293b" stroke="#34d399" stroke-width="1.4"/>
  <text x="38" y="158" fill="#34d399" font-size="12" font-weight="700" font-family="Source Han Sans SC, Noto Sans, DejaVu Sans">L3 · 存储文件系统栈与特权安全子系统 (fs/ · user/)</text>
  <rect x="38" y="167" width="166" height="42" rx="5" fill="#0f172a" stroke="#10b981"/>
  <text x="121" y="185" text-anchor="middle" fill="#e2e8f0" font-size="11" font-weight="600">统一 VFS &amp; /proc</text>
  <text x="121" y="199" text-anchor="middle" fill="#94a3b8" font-size="9.5">InitRD · 最长前缀挂载</text>
  <rect x="214" y="167" width="168" height="42" rx="5" fill="#0f172a" stroke="#10b981"/>
  <text x="298" y="185" text-anchor="middle" fill="#e2e8f0" font-size="11" font-weight="600">4 KiB 页缓存 PageCache</text>
  <text x="298" y="199" text-anchor="middle" fill="#94a3b8" font-size="9.5">LRU/Clock · WAL Pin</text>
  <rect x="392" y="167" width="164" height="42" rx="5" fill="#0f172a" stroke="#10b981"/>
  <text x="474" y="185" text-anchor="middle" fill="#e2e8f0" font-size="11" font-weight="600">标准 ext4 (RW/JBD2)</text>
  <text x="474" y="199" text-anchor="middle" fill="#94a3b8" font-size="9.5">Extent 0..2 · unlink_bound</text>
  <rect x="566" y="167" width="150" height="42" rx="5" fill="#0f172a" stroke="#10b981"/>
  <text x="641" y="185" text-anchor="middle" fill="#e2e8f0" font-size="11" font-weight="600">原生 Btrfs (RO)</text>
  <text x="641" y="199" text-anchor="middle" fill="#94a3b8" font-size="9.5">CRC32C · ROOT_REF 子卷</text>
  <rect x="726" y="167" width="156" height="42" rx="5" fill="#0f172a" stroke="#a78bfa"/>
  <text x="804" y="185" text-anchor="middle" fill="#ede9fe" font-size="11" font-weight="600">Ring 3 &amp; Capsicum</text>
  <text x="804" y="199" text-anchor="middle" fill="#c4b5fd" font-size="9.5">17 Syscall · cap_enter · 审计环</text>
  <!-- Layer 2: Core Kernel Services (MM & Sched/Sync) -->
  <rect x="24" y="234" width="872" height="82" rx="8" fill="#1e293b" stroke="#fbbf24" stroke-width="1.4"/>
  <text x="38" y="254" fill="#fbbf24" font-size="12" font-weight="700" font-family="Source Han Sans SC, Noto Sans, DejaVu Sans">L2 · 内存管理、抢占调度与同步原语 (mm/ · sched/ · sync/)</text>
  <rect x="38" y="263" width="200" height="42" rx="5" fill="#0f172a" stroke="#f59e0b"/>
  <text x="138" y="281" text-anchor="middle" fill="#e2e8f0" font-size="11" font-weight="600">Linux Buddy + SLUB</text>
  <text x="138" y="295" text-anchor="middle" fill="#94a3b8" font-size="9.5">Ord 0..10 · kmalloc-16..2048</text>
  <rect x="248" y="263" width="214" height="42" rx="5" fill="#0f172a" stroke="#f59e0b"/>
  <text x="355" y="281" text-anchor="middle" fill="#e2e8f0" font-size="11" font-weight="600">4K/2M VMM · PCID · VMA</text>
  <text x="355" y="295" text-anchor="middle" fill="#94a3b8" font-size="9.5">split_2m · CoW AddressSpace</text>
  <rect x="472" y="263" width="216" height="42" rx="5" fill="#0f172a" stroke="#f59e0b"/>
  <text x="580" y="281" text-anchor="middle" fill="#e2e8f0" font-size="11" font-weight="600">EEVDF / MLFQ / RR 调度器</text>
  <text x="580" y="295" text-anchor="middle" fill="#94a3b8" font-size="9.5">20 KiB GuardedStack · 1024 轨迹环</text>
  <rect x="698" y="263" width="184" height="42" rx="5" fill="#0f172a" stroke="#f59e0b"/>
  <text x="790" y="281" text-anchor="middle" fill="#e2e8f0" font-size="11" font-weight="600">IrqSpinLock · RtMutex(PIP)</text>
  <text x="790" y="295" text-anchor="middle" fill="#94a3b8" font-size="9.5">Semaphore · TaskMutex · 防死锁</text>
  <!-- Layer 1: Boot & Hardware Abstraction Layer -->
  <rect x="24" y="330" width="872" height="82" rx="8" fill="#1e293b" stroke="#f87171" stroke-width="1.4"/>
  <text x="38" y="350" fill="#f87171" font-size="12" font-weight="700" font-family="Source Han Sans SC, Noto Sans, DejaVu Sans">L1 · 引导协议、架构陷阱与基础外设驱动 (boot.rs · arch/ · drivers/ · fb.rs · serial.rs)</text>
  <rect x="38" y="359" width="166" height="42" rx="5" fill="#0f172a" stroke="#ef4444"/>
  <text x="121" y="377" text-anchor="middle" fill="#e2e8f0" font-size="11" font-weight="600">Limine v9.6.7 混合 ISO</text>
  <text x="121" y="391" text-anchor="middle" fill="#94a3b8" font-size="9.5">UEFI + BIOS · BaseRev 3 · HHDM</text>
  <rect x="214" y="359" width="166" height="42" rx="5" fill="#0f172a" stroke="#ef4444"/>
  <text x="297" y="377" text-anchor="middle" fill="#e2e8f0" font-size="11" font-weight="600">GDT/TSS · IDT · SYSCALL</text>
  <text x="297" y="391" text-anchor="middle" fill="#94a3b8" font-size="9.5">IST1-3 · naked_asm · swapgs</text>
  <rect x="390" y="359" width="156" height="42" rx="5" fill="#0f172a" stroke="#ef4444"/>
  <text x="468" y="377" text-anchor="middle" fill="#e2e8f0" font-size="11" font-weight="600">CPUID · PIC · 100Hz PIT</text>
  <text x="468" y="391" text-anchor="middle" fill="#94a3b8" font-size="9.5">NX/SMEP/PCID/CR0.TS · TSC</text>
  <rect x="556" y="359" width="156" height="42" rx="5" fill="#0f172a" stroke="#ef4444"/>
  <text x="634" y="377" text-anchor="middle" fill="#e2e8f0" font-size="11" font-weight="600">GOP 双缓冲 · COM1</text>
  <text x="634" y="391" text-anchor="middle" fill="#94a3b8" font-size="9.5">Spleen 8x16 · 0x3F8 安全降级</text>
  <rect x="722" y="359" width="160" height="42" rx="5" fill="#0f172a" stroke="#ef4444"/>
  <text x="802" y="377" text-anchor="middle" fill="#e2e8f0" font-size="11" font-weight="600">i8042 PS/2 · ATA PIO</text>
  <text x="802" y="391" text-anchor="middle" fill="#94a3b8" font-size="9.5">IRQ1+100Hz 轮询 · RAMDisk 回退</text>
</svg>
</div>

### 1.3 代码规模与模块分布统计

当前冻结代码基线（`ea2d812`）包含 **60 个 Rust 源文件，合计 37,166 行**，零编译警告（`--locked`）：

| 子系统目录 | 文件数 | 代码行数 | 核心职责与代表模块 |
| :--- | ---: | ---: | :--- |
| `kernel/src/arch/` | 7 | 2,407 | CPUID/PAT/控制寄存器 (`cpu.rs`)、GDT/TSS/IST (`gdt.rs`)、256 项 IDT (`idt.rs`)、双 PIC/100Hz PIT (`pic.rs`/`pit.rs`)、`SYSCALL`/`swapgs` (`syscall.rs`) |
| `kernel/src/mm/` | 7 | 4,593 | 地址与布局 (`addr.rs`)、Linux Buddy (`buddy.rs`)、Linux SLUB (`slub.rs`)、4K/2M VMM + GOP `PAT WC` (`vmm.rs`)、VMA 树 (`vma.rs`)、每进程 `AddressSpace` (`address_space.rs`) |
| `kernel/src/sched/` | 8 | 4,668 | TCB/受保护栈 (`task.rs`)、裸汇编切换 (`switch.rs`)、EEVDF (`eevdf.rs`)、MLFQ (`mlfq.rs`)、RR (`rr.rs`)、1024 轨迹环 (`trace.rs`)、唤醒抢占调度核心 (`mod.rs`)、同步唤醒与 PIP 演示 (`demo.rs`) |
| `kernel/src/sync/` | 4 | 638 | 嵌套关中断自旋锁 (`spinlock.rs`)、阻塞信号量 (`semaphore.rs`)、`RtMutex<T>`(PIP) 与 `TaskMutex<T>` (`rt_mutex.rs`) |
| `kernel/src/drivers/` | 4 | 1,736 | `i8042` PS/2 键盘含 AUX 鼠标字节过滤 (`ps2.rs`)、ATA PIO LBA28/48 (`ata.rs`)、块设备/页叠加 RAMDisk/Overlay (`block.rs`) |
| `kernel/src/fs/` | 8 | 7,539 | 统一 VFS (`vfs.rs`)、4 KiB 页缓存 (`page_cache.rs`)、USTAR InitRD (`initrd.rs`)、动态 `/proc` (`procfs.rs`)、`ext4`+RAII `Ext4TxGuard`+JBD2 (`ext4.rs`)、`Btrfs` RO (`btrfs.rs`)、标量 `CRC32C` (`crc32c.rs`) |
| `kernel/src/user/` | 5 | 2,456 | 进程控制含 `cap_mode` (`mod.rs`)、17 系统调用 (`syscall.rs`)、静态 `W^X` ELF64 (`elf.rs`)、Capsicum 能力树与 64 条审计环 (`cap.rs`)、跨态安全拷贝 (`uaccess.rs`) |
| `kernel/src/` 顶层 | 10 | 11,833 | 启动入口 (`main.rs`/`boot.rs`)、COM1 阻塞锁与熔断 (`serial.rs`)、Spleen 字库/64-bit GOP (`font.rs`/`fb.rs`)、分片双缓冲控制台 (`console.rs`)、4 面板 HUD (`hud.rs`)、Shell (`shell.rs`)、微基准与 `demo workload` (`bench.rs`)、全栈自检 (`selftest.rs`) |
| `user/src/` | 7 | 1,296 | 零依赖 Ring 3 系统调用封装 (`lib.rs`) 与 6 个用户态 ELF64（`hello`、`cow_demo`、`cap_demo`、`fault_demo`、`bench_syscall`、`sandbox_pipeline`） |
| **合计** | **60** | **37,166** | 零外部堆/FS/ELF 依赖，全量 `--locked` 零警告通过 |

### 1.4 里程碑演进概览（M0–M6）

VexelOS 采用“里程碑递进 + 独立只读交叉审查（Astra / Carbon）+ 全量自动化回归验证”的工程迭代模型：

| 里程碑 | 核心交付内容 | 交叉审查与安全加固成果 | 验证规模 |
| :--- | :--- | :--- | :--- |
| **M0** | 合规脚手架、容器化构建环境、Limine v9.6.7 UEFI+BIOS 混合 ISO、GOP 看板与 COM1 驱动 | 修复 GOP 格式校验/对齐写、COM1 浮空总线/Loopback 探测、256 项全量内存图与 prod/smoke 构建隔离 | 9/9 串口标记（BIOS + UEFI） |
| **M1** | GDT/TSS/IST1 Guard、256 项 `naked_asm` IDT、100 Hz PIT、Linux Buddy/SLUB、4K/2M 分页 + PCID、VMA 按需调页、`i8042` PS/2 与双缓冲 Shell | 落地 3 P0 + 多项 P1/P2（消除 `PageMeta` 未初始化 UB、有界 PIT/TSC 标定、`IrqSpinLock` 嵌套深度计数、PS/2 键入加固） | 18/18 串口标记 + `-serial none` 双启 |
| **M2** | 20 KiB 受保护任务栈、`switch_context`、EEVDF / MLFQ / RR 热切换、1024 轨迹环、`Semaphore`、`RtMutex` 传递性 PIP 与有界 20-tick 优先级反转试验 | 落地 5 P0 + 6 P1 + 3 P2（防死锁环检测、授信唤醒免疫伪唤醒、EEVDF `vlag`/余数无漂移、`TSS.RSP0` 追踪、确定性原子屏障 `demo pip`） | 28/28 串口标记 + 零泄漏验证 |
| **M3a** | ATA PIO + 页叠加 RAMDisk、统一 VFS、`/proc`、4 KiB 页缓存（LRU/Clock）、受控子集 `ext4` (Extent + JBD2 WAL)、只读 `Btrfs` (CRC32C + `ROOT_REF` 子卷) | 落地 10 P0 + 6 P1 + 3 P2（严格 RW 白名单与损坏盘安全回退、JBD2 WAL 钉扎与双阶段重放、未写入区间与 340->341 满叶分裂、`TaskMutex` 开中断磁盘 I/O） | 38/38 标记 + `e2fsck -fn=0` + `btrfs check=0` |
| **M3b** | 每进程 PML4/PCID/CoW `AddressSpace`、`SYSCALL/SYSRET` + `swapgs`、静态 `W^X` ELF64、Capsicum 能力派生/级联吊销与用户态二进制 | 落地 4 P0 + 9 P1 + 5 P2（统一 `sanitize_user_frame`、进程内存与 Capsicum 512/16 配额、`CR0.TS/EM` 硬件 FP 陷阱、独立 IST 诊断桩、零堆分配地址空间销毁） | 50/50 标记 + SLUB/Buddy 双零泄漏 |
| **M4 / M5** | `IF=1` 分片双缓冲 4 面板 GOP HUD (`F1–F4`，支持高达 16 MiB / 1920×1080)、512B `_kprint` 聚合 + `with_batch` 批处理 + 标量 64-bit MMIO + COM1 TX 熔断、序列化 `RDTSC` 微基准与文档/PDF 流水线 | 三轮 Astra M4 审阅闭环 + M5 VMware 实机专项加固（`MEM used/total` 口径统一、`ScanlineBuffer` 突破 4 MiB 上限、消除 `ls` MMIO 刷新风暴与虚拟串口卡顿） | 5 模式冒烟（66/66）+ 1920×1080 实测 + 4 张 HUD 截图 |
| **M6 (`v0.7.0`)** | 响应 Carbon & Astra 双独立评审：补齐不可逆 `SYS_CAP_ENTER (203)` / `ECAPMODE`、`O_EXCL` + `SYS_UNLINK (87)`、`Ext4TxGuard` + Checkpoint 失败冻结只读、`EEVDF/MLFQ` 同步唤醒抢占与 `SemWake2Dispatch`、GOP `PAT WC` 与旗舰 **`demo workload`** (`/bin/sandbox_pipeline.elf`)、实验七与去噱头化收口 | 闭环修复双审全部 P0/P1/P2 高危项（关闭全局 `SYS_OPEN` 环境权限后门、修复 `cap_demo` 固定路径 `O_TRUNC`、消除 `wal_pinned` 早退泄漏与非 IRQ0 唤醒不抢占），全栈统一至 `demo workload` 因果主线 | 5 模式冒烟（**70/70 标记** + `WORKLOAD PASS` + 0 临时残留）+ **6/6** 用户 ELF 洁净 + 最新基准与 PDF |

---

## 第 2 章 引导协议与硬件抽象层 (Boot & HAL)

### 2.1 Limine v9.6.7 UEFI+BIOS 混合 ISO 与 HHDM 映射

VexelOS 在 `Dockerfile` 中将引导器精确锁定于 `limine v9.6.7-binary`（commit `ee5d29cd0a8034612dcd1df3f00052480db785c5`），通过 `scripts/build-iso.sh` 调用 `xorriso -as mkisofs` 同时写入 Legacy BIOS El Torito 引导项（`boot/limine/limine-bios-cd.bin`）与 UEFI El Torito 引导项（`boot/limine/limine-uefi-cd.bin` + `/EFI/BOOT/BOOTX64.EFI`），并执行 `limine bios-install` 安装 MBR 混合引导扇区，使单一 `build/vexel-os.iso` 同时兼容 UEFI、Legacy BIOS、光盘与混合启动介质。同时，`/notices/` 目录随 ISO 打包 `LICENSE`、`LICENSE-DOCS.md` 与 `THIRD_PARTY.md` 以履行上游 BSD-2-Clause / MIT 再分发义务。

在 `kernel/src/boot.rs` 中，内核基于 Limine Base Revision 3（`limine = "0.5.0"`）发出以下请求并执行严格边界核验：

- **`HhdmRequest`**：获取 Higher-Half Direct Map 物理直映基址（典型值 `0xffff_8000_0000_0000`），使内核在任意四级页表操作中均可通过 `PhysAddr::to_virt()` 以 $O(1)$ 访问任意物理页帧。
- **`KernelAddressRequest`**：核验内核链接虚拟基址严格等于 `kernel/linker.ld` 设定的 `0xffff_ffff_8000_0000`（Higher-Half `code-model=kernel`）。
- **`MemoryMapRequest`**：在定长 `MAX_MEMORY_REGIONS = 256` 表中无损保留 Limine 全部 8 种物理区域类型，显式记录 `total_entries` 与 `truncated` 状态供 Buddy 初始化与冒烟断言检查。
- **`ModuleRequest`**：在可信协议边界对 `/boot/initrd.tar`、`/boot/ext4.img`、`/boot/btrfs.img` 三个启动模块校验非空、HHDM 落界与无地址回绕，支撑无外挂硬盘时的零配置单 ISO 启动。
- **`FramebufferRequest`**：在 `kernel/src/fb.rs` 中强制校验非空基址、`MemoryModel::RGB`、非零宽高、`bpp ∈ {16, 24, 32}`、`width * bytes_per_pixel <= pitch`、`pitch * height <= isize::MAX` 与 RGB 掩码位宽合法性；按 64-bit 精确线性公式兼容 RGB/BGR/RGB565/10-bit 通道，严格按对齐分派 `u32`/`u16`/`u8` `write_volatile`，畸形或缺失 GOP 时输出串口告警并优雅降级为纯串口模式。

### 2.2 CPUID 硬件探测与控制寄存器安全激活

`kernel/src/arch/cpu.rs` 通过 `__cpuid_count` 完整探测 `nx`、`wp`、`pge`、`pcid`、`invpcid`、`smep`、`smap`、`pdpe1gb`、`apic`、`tsc` 与 `invariant_tsc`，并严格按安全次序写入硬件控制寄存器：

1. **`IA32_EFER.NXE` (bit 11)**：开启页表项不可执行（NX）位，构成内核数据段、任务栈与用户态 `W^X` 的硬件根基（若硬件不支持 NXE，M3b Ring 3 进程创建将 fail-closed 拒绝）。
2. **`CR0.WP` (bit 16)**：开启内核态写保护，强制 CPL0 也遵守只读页表项（防止内核误写 `.rodata` 或 CoW 共享页）。
3. **`CR4.PGE` (bit 7)**：启用全局页（仅限内核高半区共享映射使用，严禁用于低半用户空间）。
4. **`CR4.SMEP` (bit 20)**：若硬件支持则启用管理模式执行保护，阻止内核态误跳转执行用户态页面。
5. **`CR4.PCIDE` (bit 17)**：若 `CPUID.01H:ECX.PCID[bit 17] == 1`，先显式清零 `CR3[11:0]` 再置位 `CR4.PCIDE`（防止触发 `#GP`）；若宿主机/vCPU 未暴露 PCID（例如部分 AMD/KVM 配置），VMM 自动透明回落至标准 `CR3` 写入刷新模式。
6. **强制零 XMM/x87 硬件隔离策略**：永久置位 `CR0.MP=1, CR0.EM=1, CR0.TS=1` 且清零 `CR4.OSFXSR=0, CR4.OSXMMEXCPT=0, CR4.OSXSAVE=0`（全程零 `clts`），确保任意 Ring 3 x87 (`#NM`) 或 SSE/AVX (`#UD`) 指令均被确定性拦截并终止违规进程（`-4 SIGILL`），彻底杜绝跨进程浮点状态侧信道泄露。
7. **`IA32_PAT` 探测与 GOP 帧缓冲 `WC (Write-Combining)` 重映射**：启动期探测 `CPUID.01H:EDX.PAT[16]` 并读取 `IA32_PAT (0x277)`；若固件已含 `WC (0x01)` 槽位（如 Limine `PA5`）则直接复用，否则在不破坏 `PA0..PA3 (WB/WT/UC-/UC)` 默认语义的前提下将 `PA4` 设为 `WC`；随后在 `vmm::configure_framebuffer_pat_wc()` 中遍历 GOP 帧缓冲虚拟区间（妥善处理 4K `PTE.PAT(bit 7)`、2M `PDE.PAT(bit 12)` 与部分重叠边界的 `split_2m_page` 并逐页 `invlpg`），在启动横幅与 `sysinfo` 中实打实打印 `FB cache: WC (PAT PA...)` 或不支持时的 `inherited`。

同时，`cpu::rdtsc_ordered()` 与 `rdtsc_start()` / `rdtsc_end()` 统一采用无 `nomem` 修饰的 `lfence; rdtsc; lfence` 全序列化屏障，防止乱序执行或编译器重排干扰微基准计时。

### 2.3 GDT/TSS/IST1 Guard Page 与统一 `TrapFrame` IDT

`kernel/src/arch/gdt.rs` 严格按 x86_64 `SYSCALL`/`SYSRET` 硬件规范定义精确 7 槽位（56 字节，`GDTR.limit = 55`）64-bit GDT：

```text
Offset | Selector | Entry Type           | Attributes              | Role
-------+----------+----------------------+-------------------------+-------------------------------
0x00   | 0x00     | Null Descriptor      | 0x0000_0000_0000_0000   | x86 架构保留
0x08   | 0x08     | Kernel Code64        | DPL=0, L=1, P=1, RX     | SYSCALL CS / 内核代码段
0x10   | 0x10     | Kernel Data          | DPL=0, P=1, RW          | SYSCALL SS / 内核数据段
0x18   | 0x18|3   | User Data (DPL 3)    | DPL=3, P=1, RW          | SYSRETQ SS (STAR[63:48]+8 | 3)
0x20   | 0x20|3   | User Code64 (DPL 3)  | DPL=3, L=1, P=1, RX     | SYSRETQ CS (STAR[63:48]+16| 3)
0x28   | 0x28     | 64-bit TSS (16 Byte) | Type=0x9, P=1, DPL=0    | RSP0 + IST1(#DF)/IST2(#NMI)/IST3(#MC)
```

- **IST1 Guard Page 动态迁移**：早期引导期间 `TSS.ist[0..3]` 指向静态 16 KiB 栈；VMM 就绪后，内核在 `PML4[480]` 经核验完全未映射的高半核窗口（`0xffff_f000_0000_0000` 起 2 MiB 候选区）为 `#DF` 分配 **1 页未映射 Guard Page + 4 页 Buddy `RW+NX` 栈页（20 KiB）**，并将 `TSS.ist[0]` 切换至新栈顶，同时将 `ist1.guard` / `ist1.stack` 登记进 VMA 表。
- **256 项 `naked_asm!` IDT（`kernel/src/arch/idt.rs`）**：
  - 常规异常与外部中断经统一 `trap_common_stub` 保存 16 字节对齐的完整 `TrapFrame`，对来自 CPL3（`(cs & 3) == 3`）的入口与出口对称执行 `swapgs`，返回前复用 `sanitize_user_frame()` 校验 `RIP`/`RSP`/`RFLAGS`。
  - `#NMI`（向量 2, IST2）、`#DF`（向量 8, IST1）与 `#MC`（向量 18, IST3）绑定独立非调度 `ist_diag_stub`，**不执行 `swapgs`、不获取常规自旋锁、不触发调度切换**，通过无锁 `serial::write_diag_raw` 输出寄存器诊断，避免在 `SYSCALL` `swapgs` 临界窗口被打断时破坏 `GS_BASE`。

### 2.4 Dual PIC、100 Hz PIT、COM1 降级与 VMware PS/2 加固

- **双 8259A PIC + 100 Hz PIT（`arch/pic.rs`、`arch/pit.rs`）**：将主从 PIC 重映射至中断向量 `0x20..0x2F`，正确识别并过滤 IRQ7/IRQ15 伪中断，仅解屏蔽 IRQ0（时钟）与 IRQ1（PS/2 键盘）。PIT Channel 0 以除数 `11932` 产生稳定 100 Hz（10 ms/tick）节拍；启动标定 `calibrate_tsc` 与滴答等待引入 `RDTSC` + 迭代双重有界预算，若生产环境遭遇 PIT IRQ0 失灵，Shell 立即打印一次性 `[WARN] PIT IRQ0 inactive` 提示，并在无 COM1 轮询需求时通过原子 `cli + check + sti;hlt` 节能避免 100% 空转烤机（有 COM1 时使用有界退避自旋 + 协作让出）。
- **COM1 (`0x3F8`) 浮空总线、阻塞锁与 TX 超时熔断（`serial.rs`）**：初始化依次执行 `LSR (0x3FD) == 0xFF` 浮空总线检测、Scratch 寄存器 (`0x3FF`) `0xA5`/`0x5A` 读写验证以及 16550 Loopback (`MCR=0x1E`, `0xAE` 回环) 自检；常规镜像路径 `write_str_plain` 严格持有阻塞 `SERIAL_LOCK.lock()` 消除并发写端口穿透（仅 Panic/IST 紧急路径使用无锁 `write_diag_raw` 或 `try_lock`）；连续 8 字节发送超时自动触发熔断器置 `SERIAL_AVAILABLE = false`，防止未接后端的虚拟串口拖慢控制台。
- **`i8042` PS/2 键盘加固与辅口鼠标过滤（`drivers/ps2.rs`）**：针对虚拟机 UEFI/PIC 环境下易发键盘失灵或辅口鼠标字节阻塞问题，驱动采取 5 重防护：（1）仅 `0x64 == 0xFF` 判缺失，所有等待采用 `WAIT_LIMIT = 100_000` + `inb(0x80)` 端口延迟；（2）显式发送 `0xAD` / `0xA7` 禁主/辅口并清空输出缓冲，**读取 `CMD_READ_CONFIG (0x20)` 响应时经 `read_controller_non_aux_byte()` 显式过滤 `STATUS_AUX_DATA (0x20)`** 防止吞入在途鼠标字节，写回并核验配置字节；（3）重开 Port 1 (`0xAE`) 并向键盘发送 `0xF4` Enable Scanning；（4）在 PIC 解屏蔽 IRQ1 后执行 `drain_after_pic_unmask()` 防止 8259A 边沿触发锁死；（5）IRQ1 中断与 Shell 100 Hz `ps2::poll()` 兜底共享 `DRAIN_BUDGET = 32` 有界排空逻辑，自动丢弃辅口鼠标包并区分硬件 typematic 自动重复键码。

---

## 第 3 章 内存管理子系统 (MM)

### 3.1 虚拟地址空间布局

VexelOS 在 `kernel/src/mm/addr.rs` 中将 x86_64 48-bit 规范虚拟地址空间划分为严格互斥的功能区：

<div class="diagram-box">
<svg viewBox="0 0 920 345" width="100%" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="VexelOS x86_64 虚拟地址空间与内存管理联动图">
  <rect x="0" y="0" width="920" height="345" rx="10" fill="#0f172a" stroke="#334155" stroke-width="1.5"/>
  <text x="460" y="26" text-anchor="middle" fill="#f8fafc" font-size="14" font-weight="700" font-family="Source Han Sans SC, Noto Sans, DejaVu Sans">x86_64 虚拟地址空间分区 (PML4[0..511]) 与 Buddy / SLUB / VMM 联动架构</text>
  <text x="225" y="50" text-anchor="middle" fill="#38bdf8" font-size="12" font-weight="700">48-bit Canonical 虚拟地址空间</text>
  <rect x="28" y="60" width="394" height="34" rx="4" fill="#1e3a5f" stroke="#38bdf8"/>
  <text x="38" y="76" fill="#f8fafc" font-size="10.5" font-weight="600">0xffff_ffff_8000_0000+  [PML4 511] 内核 ELF 镜像</text>
  <text x="38" y="89" fill="#94a3b8" font-size="9.5">.text (RX) · .rodata (RO+NX) · .data+.bss (RW+NX) · Global</text>
  <rect x="28" y="100" width="394" height="58" rx="4" fill="#1e293b" stroke="#fbbf24"/>
  <text x="38" y="116" fill="#fde68a" font-size="10.5" font-weight="600">0xffff_f000_0000_0000+  [PML4 480] 内核动态区 &amp; 受保护栈</text>
  <text x="38" y="131" fill="#cbd5e1" font-size="8.8">+0x0000_0000: IST1 Guard(4K)+Stack(16K) · +0x0020_0000: HugePage</text>
  <text x="38" y="143" fill="#cbd5e1" font-size="8.8">+0x0100_0000: Demand · +0x0200/0220_0000: Bench 4K/2M · +0x0300_0000: HUD</text>
  <text x="38" y="155" fill="#94a3b8" font-size="8.8">+0x1000_0000: 256 槽位 Task GuardedStack 池 (32 KiB 步长 = 1G + 4S)</text>
  <rect x="28" y="164" width="394" height="34" rx="4" fill="#1e293b" stroke="#34d399"/>
  <text x="38" y="180" fill="#a7f3d0" font-size="10.5" font-weight="600">0xffff_8000_0000_0000+  [PML4 256..] HHDM 物理直映 &amp; GOP FB</text>
  <text x="38" y="193" fill="#94a3b8" font-size="9.5">任意物理帧 O(1) 访问 · Buddy PageMeta · SLUB 堆 · Page Cache 4K 帧</text>
  <rect x="28" y="204" width="394" height="22" rx="3" fill="#0b1120" stroke="#475569" stroke-dasharray="4 3"/>
  <text x="225" y="219" text-anchor="middle" fill="#64748b" font-size="9.5">Non-Canonical Hole (硬件强制 #GP，CVE-2012-0217 拦截界)</text>
  <rect x="28" y="232" width="394" height="96" rx="4" fill="#172554" stroke="#a78bfa"/>
  <text x="38" y="248" fill="#ddd6fe" font-size="9.5" font-weight="700">0x0000_0000_0000_1000..0x0000_8000_0000_0000 [PML4 0..255] 用户区</text>
  <text x="38" y="264" fill="#cbd5e1" font-size="8.9">• 0x0000_7FFF_F000_0000 向下: 16 KiB 用户栈 (RW+NX) + 4 KiB Guard</text>
  <text x="38" y="279" fill="#cbd5e1" font-size="8.9">• 0x0000_0000_4000_0000 起: SYS_MMAP_ANON 按需/CoW (64 VMA / 8 MiB)</text>
  <text x="38" y="294" fill="#cbd5e1" font-size="8.9">• 0x0000_0000_0040_0000 起: 静态 W^X ELF64 (.text RX / .rodata / .data)</text>
  <text x="38" y="309" fill="#f87171" font-size="8.9">• 0x0000_0000_0000_0000..0xFFF: 0 号页永久未映射 (NULL 解引用捕获)</text>
  <text x="678" y="50" text-anchor="middle" fill="#fbbf24" font-size="12" font-weight="700">三级内存管理与缺页协作链</text>
  <rect x="456" y="60" width="436" height="74" rx="6" fill="#1e293b" stroke="#f59e0b"/>
  <text x="468" y="78" fill="#fde68a" font-size="11" font-weight="700">1. Linux Buddy 物理页帧分配器 (mm/buddy.rs)</text>
  <text x="468" y="94" fill="#cbd5e1" font-size="9.8">• Order 0 (4 KiB) .. Order 10 (4 MiB)，侵入式双向链 O(1) 分裂/合并 (pfn ^ (1&lt;&lt;ord))</text>
  <text x="468" y="109" fill="#cbd5e1" font-size="9.8">• 每帧 20B PageMeta: prev/next, refcount(u32 CoW), slab_freelist/inuse, state, order</text>
  <text x="468" y="124" fill="#94a3b8" font-size="9.5">• 保留 KERNEL_BUDDY_HEADROOM_FRAMES = 256 帧 (1 MiB) 防用户进程耗尽内核页帧</text>
  <rect x="456" y="148" width="436" height="72" rx="6" fill="#1e293b" stroke="#34d399"/>
  <text x="468" y="166" fill="#a7f3d0" font-size="11" font-weight="700">2. Linux SLUB 内核堆 #[global_allocator] (mm/slub.rs)</text>
  <text x="468" y="182" fill="#cbd5e1" font-size="9.8">• 8 档通用缓存 kmalloc-16..2048，元数据完全叠加于 PageMeta，Slab 页内零头部开销</text>
  <text x="468" y="197" fill="#cbd5e1" font-size="9.8">• 页内嵌入式 u16 偏移空闲链；空 Slab 即刻归还 Buddy 合并；&gt;2048B 直通 Buddy 阶分配</text>
  <text x="468" y="211" fill="#94a3b8" font-size="9.5">• 锁序单向严格遵守 SLUB -&gt; BUDDY，全栈零第三方堆分配器 Crate</text>
  <rect x="456" y="234" width="436" height="94" rx="6" fill="#1e293b" stroke="#38bdf8"/>
  <text x="468" y="252" fill="#bae6fd" font-size="11" font-weight="700">3. 4K/2M 混合四级 VMM + VMA + 按需/CoW #PF</text>
  <text x="468" y="268" fill="#cbd5e1" font-size="9.8">• 4 级页表 (4 KiB) 与 3 级大页 (2 MiB, PD.PS=1) 混合映射；在线 split_2m_page 无损拆分</text>
  <text x="468" y="283" fill="#cbd5e1" font-size="9.8">• 12-bit PCID (0=内核, 1..4095=用户) 代际追踪，无 PCID 硬件时自动回落全 CR3 刷新</text>
  <text x="468" y="298" fill="#cbd5e1" font-size="9.8">• #PF 路径全程 PF_DEPTH 防递归 + 非阻塞 try_lock()，按 VMA 权限处理 Demand 与 CoW</text>
  <text x="468" y="313" fill="#94a3b8" font-size="9.5">• unmap / reclaim_empty_pt 严格“先刷 TLB/PCID，再归还页表帧至 Buddy”</text>
</svg>
</div>

### 3.2 Linux Buddy 物理页帧分配器（`mm/buddy.rs`）

Buddy 分配器管理全部来自 `BootInfo::memory_regions()` 的常规可用 RAM（自动避开 PFN 0、内核镜像与自身元数据表，且受限于 `PFN < u32::MAX` 防截断，遇极端物理空洞时自动选址以最大化净可用内存）：

- **11 阶伙伴数组（Order `0..=10`，4 KiB ~ 4 MiB）**：采用基于 `u32` PFN 的侵入式双向空闲链表，分配与释放均为 $O(1)$ 摘链/插链；合并时按 `buddy_pfn = pfn ^ (1 << order)` 核验伙伴状态（`PageState::Free`）与阶数一致后递归向上合并，完整维护 `alloc_count`、`free_count`、`split_count` 与 `coalesce_count` 统计。
- **20 字节紧凑 `PageMeta`（类比 Linux `struct page` / `struct slab` 叠加布局）**：初始化时先用 `core::ptr::write` 逐槽初始化全部元数据，消除未初始化枚举 `PageState` 的 Rust UB。`PageMeta` 同时承载 Buddy 双向链（`prev`/`next`）、CoW 引用计数（`refcount: u32`，运行时强制校验对齐/范围/状态并拒绝释放 `refcount > 1` 的帧）以及 SLUB 状态（`slab_freelist: u16`、`slab_inuse: u16`、`slab_cache: u8`）。

### 3.3 Linux SLUB 内核堆（`mm/slub.rs`）

VexelOS 零外部依赖实现了 Christoph Lameter SLUB 核心思想并注册为 Rust `#[global_allocator]`：

- **8 档通用小对象缓存**：`kmalloc-16, 32, 64, 128, 256, 512, 1024, 2048`，每档管理一个 4 KiB Buddy 页构成的 Slab，所有元数据叠加于 `PageMeta`，页内零对象头部，天然满足 2 的幂次对齐；空闲对象首部直接内嵌 2 字节 `u16` 页内偏移形成空闲链。
- **空页即刻回收与大块直通**：当某 Slab 的 `slab_inuse` 归零时立即从 `partial_head` 摘除并归还 Buddy 参与高阶合并，避免内核长期内存滞留；超过 2048 B 或对齐需求大于 2048 B 的分配直通 Buddy 阶分配器（并校验 HHDM 虚拟地址对齐）。
- **泄漏清零检测**：通过 `slub::snapshot()` 暴露 `total_active_objects`、`total_slab_pages` 与 `large_active_pages`，在 `bench-all` 与 `smoke-test` 中与 Buddy 净帧数联合构成双零泄漏硬断言。

### 3.4 4K/2M 混合分页、在线 `split_2m_page`、PCID 与 VMA

- **混合分页与在线大页分裂（`mm/vmm.rs`）**：支持 `map_4k`、`unmap_4k`、`protect_4k`、`map_2m`、`unmap_2m` 与 `split_2m_page`。当需要对 2 MiB 大页内的某个 4 KiB 子页单独修改权限或解除映射时，`split_2m_page` 分配新的 4 KiB PT 页表，按 512 个 4 KiB 连续子页精确搬迁物理地址、权限、`NX` 位并将 PD 的 `PAT (bit 12)` 正确转换至 PTE 的 `PAT (bit 7)`，原子替换 PD 表项并执行 `invlpg`（同时递增 `SPLIT_2M_COUNT` 供 F2 HUD 展示）。`map_2m` 显式拒绝 `PageFlags::USER`，确保用户态页表全部以 4 KiB 粒度精细受控。
- **页表空页回收与 TLB 顺序**：`unmap_4k` / `reclaim_empty_pt` 仅回收 Buddy 分配的页表帧（绝不触碰 Limine 早期静态引导页表），且严格遵循“清除表项 -> 刷新 TLB / 失效 PCID -> 归还物理帧至 Buddy”的硬件安全顺序。
- **PCID 硬件能力自适应回落**：12-bit PCID 分配器保留 `0` 给内核线程、`1..=4095` 分配给用户 `AddressSpace`；每次分配或释放均调用 `vmm::invalidate_pcid()` 标记代际失效以强制下次 `switch_cr3` 执行 `NOFLUSH=0` 刷新。当 CPU 不支持 PCID（`CR4.PCIDE == false`）时，`switch_cr3` 自动退回标准 64-bit `mov cr3, rax` 刷新低半区 TLB。
- **VMA 区间管理与按需调页 `#PF`（`mm/vma.rs`、`arch/idt.rs`）**：基于 `BTreeMap` 维护非重叠虚拟内存区域（`VmaArea`），启动期依据 `kernel/linker.ld` 导出符号登记 `kernel.text`、`kernel.rodata`、`kernel.data+bss`、`gop.framebuffer` 与 `ist1.guard`/`ist1.stack`。发生 `#PF` 时先经 `PF_DEPTH` 防重入守卫，全程采用非阻塞 `try_lock()` 查询 VMA 与权限（含 SMEP 校验），合法 `DEMAND` 缺页自动分配清零 4 KiB 帧并补页恢复。

---

## 第 4 章 进程调度与实时同步 (Scheduler & PIP)

### 4.1 20 KiB 受保护任务栈与 `switch_context` 锁交接

VexelOS 多任务调度器（`kernel/src/sched/`）默认以 TID `0` 运行 `idle`（采用原子 `sti; hlt` 防止唤醒丢失）并以 TID `1` 运行交互式 `shell`（或 `smoke-init`），全部核心数据结构均在 `start_multitasking()` 中按 `MAX_TASKS = 256` 预分配容量，避免调度热路径堆扩容。经 Astra Review 2 加固后，调度器任务表升级为可失败预分配 `TaskTable`、`try_box`、`RawTaskSlot` 与运行队列 `try_reserve(1)`，调度器自身数据结构及受保护物理页分配遇 OOM 时可安全清理栈/槽位并返回 `Err(VmmError::OutOfMemory)`；**但需如实指出既有 M1 边界**：派生任务期间向全局内核 VMA 管理器 `KERNEL_VMAS`（`VmaMap`，底层为 `alloc::collections::BTreeMap`）插入 `"task.guard"` / `"task.stack"` 区间仍调用不可失败的 `BTreeMap::insert`，在极端堆 OOM 下属于既有的不可恢复边界（详见第 8.4 节收敛边界声明）。

- **20 KiB `GuardedStack`（`sched/task.rs`）**：位于独立高半核虚拟池 `TASK_STACK_REGION_BASE = 0xffff_f000_1000_0000`（256 槽位，每槽 32 KiB 步长），每任务映射底端 1 页原生未映射 Guard Page + 4 页 Buddy `RW+NX` 可用栈（16 KiB）并登记 VMA。任务退出时经 `finish_task_switch_locked` 在切入任务侧将其移入 `reap_queue`（用户态地址空间单独入 `user_reap_queue`），于开中断、无调度锁的安全点解除映射并归还 Buddy，彻底避免“在自身栈上释放自身栈”的悬垂故障（若 `unmap_4k` 异常失败则永久隔离该 VA 槽位）。
- **`naked_asm!` `switch_context` 与跨栈锁守恒（`sched/switch.rs`、`sched/mod.rs`）**：`CpuContext`（`rbx, rbp, r12..r15, rsp, rip`）经编译期 `offset_of!` 断言锁定偏移；切换前同步更新 `CR3`/PCID、`TSS.RSP0`（`gdt::set_kernel_stack`）、`PER_CPU.kernel_rsp0` 与 `CURRENT_USER_PROC_PTR`；切出任务在自身栈保存进入 `SCHED.lock_raw()` 前的 `OUTERMOST_IRQ_ENABLED` 标志，由切入任务对称 `finish_task_switch_locked` 并 `SCHED.unlock_raw()`，精确守恒 `IRQ_DISABLE_DEPTH`。在 PIT IRQ0 中严格先 `pit::on_tick()` + `pic::send_eoi(0)` 再调用 `sched::on_timer_tick()`，外层已持其他 `IrqSpinLock` 时经 `NEED_RESCHED` 延迟重调度而不 Panic。

### 4.2 三策略运行时热切换（EEVDF / MLFQ / RR）与 1024 轨迹环

系统支持在运行中通过 `sched <rr|mlfq|eevdf>` 或 HUD `[1/2/3]` 快捷键无损热切换三种调度策略（原地 `.drain(..)` 经栈上定长数组零堆分配迁移全部就绪任务）：

| 调度策略 | 核心算法与关键参数 | 工程防漂移与教学亮点 |
| :--- | :--- | :--- |
| **Linux 6.6+ EEVDF**（默认） | 全整数定点 `u64`/`u128`/`i128`（`VTIME_SCALE = 1024`，零 FP/SSE），完整 40 项 `SCHED_PRIO_TO_WEIGHT` 表（`nice 0 => 1024`），计算公平集合加权平均虚拟时钟 $V = \text{avg\_vruntime}$，仅选择具备资格（$ve_i \le V$）任务中最早虚拟截止时间 $vd_i = ve_i + \frac{\text{slice}_i \cdot 1024^2}{w_i}$ | 跨 tick 保留余数 `vtime_rem` 消除混合权重漂移；跨休眠保留有界符号 `vlag`；当前任务失格（$ve > V$）立即被合格对端抢占；实现 `on_yield`（对照 Linux `yield_task_fair`） |
| **Unix MLFQ** | 4 级优先级队列 `Q0..Q3`，时间片逐级翻倍 `2 / 4 / 8 / 16` ticks；时间片耗尽降级，自愿阻塞保持原级；每 `100` ticks 触发全局 Priority Boost | 记录 `SchedReason::Boost` 事件至轨迹环，交互任务（短阻塞）享有极低唤醒派发延迟 |
| **Round-Robin (RR)** | FIFO 就绪队列，固定 `4` ticks（40 ms）时间片轮转 | 作为基准对照组，直观展现 CPU 密集型背景任务下对交互唤醒造成的队头阻塞效应 |

- **策略感知同步/外设唤醒抢占（`sched/mod.rs` `should_preempt_for_wakeup`）**：在 `on_input_irq`、`wake_for_semaphore`、`rt_mutex_unlock`、`wake_parent_for_child_exit` 与 `spawn_*` 全部唤醒路径接入统一的策略感知抢占判定——除保留 `RT` 抢占外，`MLFQ` 在被唤醒任务队列严格高于当前任务（`woken.mlfq_level < cur.mlfq_level`）时、`EEVDF` 在被唤醒任务具备资格（`woken.eligible_time <= avg_v`）且当前任务失格或 `woken.vdeadline < cur.vdeadline` 时立即同步抢占（或安全置位 `NEED_RESCHED`），避免非 `IRQ0` 同步唤醒被迫等待下一个 10 ms 时钟滴答。
- **1024 条全序列化调度轨迹环（`sched/trace.rs`）**：固定容量 `TRACE_CAPACITY = 1024` 零堆分配环形缓冲，由叶级 `IrqSpinLock` 保护，每条 `SchedEvent` 使用 `cpu::rdtsc_ordered()` 记录单调精确 `tsc`、`tick`、`from_tid`、`to_tid`、`policy` 与 `reason`（`TickPreempt | Yield | Block | Wake | Boost | PipInherit | PipRestore`），直接驱动 `sched trace`、`bench-sched` 唤醒延迟测量与 F3 HUD 甘特图。

### 4.3 `Semaphore`、传递性 `RtMutex` PIP 与有界 20-Tick 火星探路者试验

<div class="diagram-box">
<svg viewBox="0 0 920 265" width="100%" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="火星探路者优先级反转与 PIP 优先级继承对比图">
  <rect x="0" y="0" width="920" height="265" rx="10" fill="#0f172a" stroke="#334155" stroke-width="1.5"/>
  <text x="460" y="25" text-anchor="middle" fill="#f8fafc" font-size="14" font-weight="700" font-family="Source Han Sans SC, Noto Sans, DejaVu Sans">有界 20-Tick「火星探路者」优先级反转 (PIP OFF) vs 优先级继承 (PIP ON) 实测时序对比</text>
  <text x="26" y="54" fill="#f87171" font-size="11.5" font-weight="700">A. PIP OFF（无优先级继承：mpf-high 被中等优先级 mpf-mid 阻塞 22 ticks / 220 ms）</text>
  <text x="26" y="76" fill="#cbd5e1" font-size="10">mpf-high (P60)</text>
  <rect x="135" y="64" width="750" height="16" rx="2" fill="#1e293b"/>
  <rect x="195" y="64" width="540" height="16" rx="2" fill="#7f1d1d" stroke="#f87171" stroke-dasharray="3 2"/>
  <text x="465" y="76" text-anchor="middle" fill="#fecaca" font-size="9.5">Blocked on bus_mutex (22 ticks / 548.85M cycles 等待饥饿!)</text>
  <rect x="735" y="64" width="60" height="16" rx="2" fill="#34d399"/>
  <text x="765" y="76" text-anchor="middle" fill="#064e3b" font-size="9" font-weight="700">RUN</text>
  <text x="26" y="100" fill="#cbd5e1" font-size="10">mpf-mid  (P40)</text>
  <rect x="135" y="88" width="750" height="16" rx="2" fill="#1e293b"/>
  <rect x="210" y="88" width="490" height="16" rx="2" fill="#f59e0b"/>
  <text x="455" y="100" text-anchor="middle" fill="#451a03" font-size="9.5" font-weight="700">抢占 mpf-low 持续忙等 20 ticks (P40 &gt; P25)</text>
  <text x="26" y="124" fill="#cbd5e1" font-size="10">mpf-low  (P25)</text>
  <rect x="135" y="112" width="750" height="16" rx="2" fill="#1e293b"/>
  <rect x="135" y="112" width="65" height="16" rx="2" fill="#38bdf8"/>
  <text x="167" y="124" text-anchor="middle" fill="#082f49" font-size="9" font-weight="700">持锁</text>
  <rect x="700" y="112" width="35" height="16" rx="2" fill="#38bdf8"/>
  <text x="717" y="124" text-anchor="middle" fill="#082f49" font-size="8.5" font-weight="700">释放</text>
  <line x1="26" y1="142" x2="894" y2="142" stroke="#334155" stroke-width="1"/>
  <text x="26" y="164" fill="#34d399" font-size="11.5" font-weight="700">B. PIP ON（RT-Mutex 优先级继承：mpf-low 瞬时继承 P60，mpf-high 仅等待 2 ticks / 20 ms — 11.0x 加速）</text>
  <text x="26" y="186" fill="#cbd5e1" font-size="10">mpf-high (P60)</text>
  <rect x="135" y="174" width="750" height="16" rx="2" fill="#1e293b"/>
  <rect x="195" y="174" width="52" height="16" rx="2" fill="#1e3a5f" stroke="#38bdf8"/>
  <text x="221" y="186" text-anchor="middle" fill="#bae6fd" font-size="9">2t</text>
  <rect x="247" y="174" width="60" height="16" rx="2" fill="#34d399"/>
  <text x="277" y="186" text-anchor="middle" fill="#064e3b" font-size="9" font-weight="700">RUN</text>
  <text x="26" y="210" fill="#cbd5e1" font-size="10">mpf-mid  (P40)</text>
  <rect x="135" y="198" width="750" height="16" rx="2" fill="#1e293b"/>
  <rect x="307" y="198" width="490" height="16" rx="2" fill="#f59e0b" opacity="0.85"/>
  <text x="552" y="210" text-anchor="middle" fill="#451a03" font-size="9.5" font-weight="700">在 mpf-high 完成后才执行 20 ticks（无法抢占 P60 继承态的 mpf-low）</text>
  <text x="26" y="234" fill="#cbd5e1" font-size="10">mpf-low  (25→60)</text>
  <rect x="135" y="222" width="750" height="16" rx="2" fill="#1e293b"/>
  <rect x="135" y="222" width="60" height="16" rx="2" fill="#38bdf8"/>
  <rect x="195" y="222" width="52" height="16" rx="2" fill="#c084fc"/>
  <text x="221" y="234" text-anchor="middle" fill="#3b0764" font-size="8.5" font-weight="700">PIP=60</text>
  <line x1="195" y1="170" x2="195" y2="246" stroke="#fbbf24" stroke-width="1.6"/>
  <line x1="247" y1="170" x2="247" y2="246" stroke="#34d399" stroke-width="1.6"/>
  <text x="195" y="258" text-anchor="middle" fill="#fbbf24" font-size="9">PipInherit (1)</text>
  <text x="268" y="258" text-anchor="middle" fill="#34d399" font-size="9">PipRestore (1)</text>
</svg>
</div>

- **`Semaphore`（`sync/semaphore.rs`）与 `RtMutex<T>`（`sync/rt_mutex.rs`）**：两者均在 `SCHED` 锁保护下实现显式令牌授信（`SemInner::granted`）与显式所有权移交，免疫任意伪唤醒；`RtMutexGuard<'a, T>` 显式标记 `!Send + !Sync`；`RtMutex::lock` 在插入等待边前遍历 `owner -> waiting_on -> owner` 等待图（有界上限 `MAX_TASKS`）检测自锁与 AB-BA 死锁环路，遇环立即返回 `Err(RtMutexError::Deadlock)`。
- **独立 RT/PIP 优先级带与传递性继承**：凡 `effective_prio > PRIO_NORMAL (10)` 的任务归属独立 RT/PIP 调度带，立即按最高有效优先级抢占普通任务；`RtMutex` 阻塞时沿无环等待链（上限 `MAX_PI_CHAIN_DEPTH = MAX_TASKS = 256` 跳）传递性提升持锁者有效优先级并记录 `PipInherit`，解锁时综合 `base_prio` 与剩余持锁的最大等待者优先级精确恢复并记录 `PipRestore`。动态切换 `set_pip_enabled` 在 `SCHED` 锁内零分配不动点重算全部活跃互斥锁的捐赠状态。
- **确定性有界 20-Tick 试验（`sched/demo.rs`）**：采用原子相位屏障（`low_locked`/`high_waiting`/`contenders_ready`）与 `low_release_gate` 信号量精准对齐相位（`mpf-low` P25、`mpf-mid` P40 忙等 20 ticks、`mpf-high` P60），消除脆弱休眠对齐带来的宿主机抖动，稳定复现 `22 ticks (220 ms) -> 2 ticks (20 ms)`（**11.0x** 加速）。

---

## 第 5 章 多文件系统受控子集与页缓存 (Storage & VFS)

### 5.1 块设备层、ATA PIO 与零配置 RAMDisk 回退

- **ATA PIO 驱动（`drivers/ata.rs`）**：支持 Primary (`0x1F0`/`0x3F6`) 与 Secondary (`0x170`/`0x376`) 共 4 槽位 LBA28/LBA48 读写、`IDENTIFY` 与 `CACHE FLUSH`。严格执行浮空总线（`0xFF`）快速跳过、`nIEN=1` 屏蔽 IRQ14/15、校验 `IDENTIFY` word 0/49/106/117..118（LBA 与 512B 逻辑扇区）、发命令前等待 `DRDY` 且在 `BSY=1` 期间绝不误检 `ERR`/`DF`，所有 I/O 经开中断 `TaskMutex` 序列化。
- **零配置单 ISO 启动与损坏盘防误改（`drivers/block.rs`、`fs/mod.rs`）**：系统启动时按超级块魔数探测物理 ATA 硬盘（`ext4` `0xEF53` @ `1024+56`、`btrfs` `_BHRfS_M` @ `0x10040`）。若物理盘缺失，或物理 `ext4` 含未支持特性（如 `64bit`/`metadata_csum`），内核**绝不篡改宿主磁盘**，而是自动回退至零拷贝读取 Limine 模块切片 + 按 4 KiB 页懒分配写叠加的 `RamDisk`（避免撞击 Buddy 4 MiB 单块上限）。`OverlayBlockDevice` 则提供沙箱写叠加层用于 JBD2 崩溃重放演练。

### 5.2 统一 VFS、`/proc`、USTAR InitRD 与 4 KiB 页缓存

- **统一 VFS（`fs/vfs.rs`）**：抽象统一 `Filesystem` trait 与最长前缀挂载表（`/` InitRD RO、`/proc` ProcFs RO、`/mnt/ext4` ext4 RW、`/mnt/btrfs` Btrfs RO），提供 POSIX 路径规范化、逐分量中间目录校验、显式隔离根解析 `resolve_from` 以及绑定稳定 Inode 的 `stat_bound`/`read_bound`/`write_bound`/`unlink_bound` 原语；所有文件系统回调均在释放 `MOUNTS` 锁后执行。
- **动态 `/proc`（`fs/procfs.rs`）**：实时渲染 6 个 Linux 风格遥测文件：`/proc/meminfo`、`/proc/buddyinfo`、`/proc/slabinfo`、`/proc/schedstat`、`/proc/mounts`、`/proc/cacheinfo`。
- **POSIX USTAR InitRD（`fs/initrd.rs`）**：原始字节零拷贝解析标准 USTAR 归档（含 `prefix+name`、八进制校验、512B 对齐/EOF 核验与 `..` 路径穿越拒绝），承载 `/README.txt`、`/etc/*` 与 `/bin/*.elf` 全部 **6 个** Ring 3 二进制。
- **4 KiB 页缓存（`fs/page_cache.rs`）**：每槽由 Buddy 分配真实 4 KiB 物理帧（默认上限 `128` 页 = `512 KiB`），支持运行时热切换 **`LRU`** 与 **`Clock (Second-Chance)`** 淘汰策略。`PAGE_CACHE` 自旋锁仅覆盖纳秒级查表与内存拷贝，所有磁盘读写与刷盘均对目标帧钉扎并在锁外开中断（`TaskMutex`）执行；跨淘汰持久追踪每设备 `pending_flush` 直至 `dev.flush()` 成功；提供 `wal_pinned` 机制防止脏元数据主页在 JBD2 事务提交前被提前淘汰写回。

### 5.3 受控特性子集 Linux `ext4` 读写驱动（Extent Tree + RAII `Ext4TxGuard` + JBD2 WAL）

`kernel/src/fs/ext4.rs` 实现了遵循 Linux `ext4` 受控特性子集、经宿主机 `mkfs.ext4` 与 `e2fsck -fn` 双向零错误互验的读写驱动：

- **严格 RW 特性白名单与受检几何**：仅对 `block_size == 4096`、`first_data_block == 0`、`inode_size ∈ {128, 256}`、32-bit BGDT、`EXTENTS + FILETYPE`、允许的 `ro_compat` 子集、线性目录及已初始化位图开放 RW；含未支持 `incompat` 或脏日志不支持卷直接拒绝挂载且绝不修改 `s_start`。64-bit 物理块释放校验边界与元数据保护区。
- **Extent Tree（inode flag `EXT4_EXTENTS_FL = 0x0008_0000`，extent header magic `EXT4_EXT_MAGIC = 0xF30A`）**：约束 `eh_max <= phys_max`（Inode 4 / 外部块 340）、`child.depth == parent.depth - 1`、键有序无重叠与 1024 节点访问预算；完整支持相邻 Extent 合并、未写入区间（`ee_len > 32768`，读零/写零转已初始化）、满叶 340 条内部逻辑空洞对称分裂（支持 depth `0 -> 1 -> 2` 升级）与原地 `truncate` 回收。
- **严格 JBD2 WAL 持久化顺序与双阶段重放（`inode 8`，魔数 `0xC03B3998`）**：

```text
[1. data=ordered 数据块写盘+flush] ──► [2. 钉扎脏元数据主页(wal_pinned)]
      ──► [3. 写 JBD2 Descriptor(含 ESCAPE) + 日志块 + flush]
      ──► [4. 写 JBD2 Commit 块 + flush] ──► [5. 更新日志超级块 s_start + flush]
      ──► [6. 解钉并 Checkpoint 主页 + flush] ──► [7. 推进 s_sequence, 清零 s_start + flush]
```

挂载时执行双阶段崩溃重放：阶段一全量扫描校验多描述符块、`REVOKE` 撤销块与目标块边界（丢弃任何无 Commit 块的撕裂事务）；阶段二校验通过后才安装重放并清理 `s_start`。

- **RAII 事务守卫与 Checkpoint 失败只读冻结**：全部 7 处写/删/截断事务均通过 `Ext4TxGuard` 包装，任意 `?` 错误早退自动在 `Drop` 中执行 `abort_tx()` 解除全部 `wal_pinned` 钉扎页帧，杜绝页缓存耗尽；`free_block()` 释放物理块时同步调用 `page_cache::discard_block()` 清除脏/钉扎状态；一旦日志提交块与 `s_start` 已持久化落盘，若后续 Checkpoint 写回或超级块清理发生 I/O 错误，卷立即切为 `read_only = true`，阻断后续事务以相同 sequence 覆写尚未完成 Checkpoint 的已提交日志（已通过故障注入自检 `ext4 TxGuard & Checkpoint Safety` 验证）。
- **单锁内原子 `unlink_bound` 与合成 `i_dtime`**：经独立交叉审查加固，在 `Ext4Inner` 同一把锁内原子校验 `target_ino == expected_ino && target.is_reg()` 再执行删除，彻底消除 `stat -> unlink` TOCTOU 竞态；因尚无 CMOS/RTC 墙钟驱动，`unlink` 写入确定性合成非零删除时间戳 `EXT4_SYNTHETIC_DELETE_DTIME = 1_765_200_000`（高于当前教学/实验镜像 `s_inodes_count`），避免 `e2fsck` 将被释放 inode 误判为损坏孤儿链表，全部冒烟与跑分盘经 `e2fsck -fn` 退出码严格为 `0`。

### 5.4 原生 Linux `Btrfs` 只读检查器与标量 CRC32C

`kernel/src/fs/btrfs.rs` 与 `kernel/src/fs/crc32c.rs` 实现零 SSE4.2（纯标量 256 项查表 Castagnoli CRC32C）的真实 Linux `Btrfs` 只读驱动与 B-Tree 检查器：

- **Superblock & Chunk Tree**：校验 `0x10000` 偏移处 `_BHRfS_M` 魔数、单盘约束与 CRC32C；解析 `sys_chunk_array` 与 Chunk Tree，严格白名单仅允许本地单盘 `SINGLE` / `DUP` Profile，并校验全部 stripe 与 `[logical, logical + len)` 物理落盘范围。
- **安全 B-Tree 遍历**：对每个访问节点先验 `header(101B) + nritems * item_size <= nodesize` 与叶子载荷严格位于 item table 之外，强校验 `child_level == parent_level - 1`、环路唯一性、`fsid`、`bytenr`、`CRC32C` 及 `512` 节点访问预算。
- **真实子卷与 Extent 剖析**：遍历 Root Tree 排除内部元数据树，真实解析 `FS_TREE (5)` 与由 `scripts/gen-disk-images.sh` 生成的 `subvol_rw (id=256, RW)`、`snap_ro (id=257, BTRFS_ROOT_SUBVOL_RDONLY)` `ROOT_ITEM` + `ROOT_REF` + 跨子卷目录跳转，完整读取 `INODE_ITEM`、`DIR_INDEX`/`DIR_ITEM` 与 `INLINE`/`REG`/`SPARSE` `EXTENT_DATA`，经宿主机 `btrfs check --readonly` 退出码严格为 `0`。

---

## 第 6 章 用户态隔离、系统调用与能力安全 (Ring 3 & Capsicum)

### 6.1 每进程 `AddressSpace`、`SYSCALL/SYSRET` 与对称 `swapgs`

<div class="diagram-box">
<svg viewBox="0 0 920 300" width="100%" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Ring 3 SYSCALL/SYSRET、CoW fork 与 Capsicum 能力安全模型图">
  <rect x="0" y="0" width="920" height="300" rx="10" fill="#0f172a" stroke="#334155" stroke-width="1.5"/>
  <text x="460" y="25" text-anchor="middle" fill="#f8fafc" font-size="14" font-weight="700" font-family="Source Han Sans SC, Noto Sans, DejaVu Sans">Ring 3 特权切换 (SYSCALL/SYSRET + swapgs)、CoW fork() 与 Capsicum 能力派生/吊销架构</text>
  <rect x="24" y="44" width="424" height="238" rx="7" fill="#1e293b" stroke="#38bdf8" stroke-width="1.3"/>
  <text x="38" y="64" fill="#38bdf8" font-size="11.5" font-weight="700">1. SYSCALL/SYSRET 特权边界与安全返回校验</text>
  <rect x="38" y="75" width="396" height="44" rx="5" fill="#172554" stroke="#60a5fa"/>
  <text x="50" y="93" fill="#e2e8f0" font-size="10.5" font-weight="600">Ring 3 用户态 (CS=0x23, SS=0x1B, GS_BASE=user_gs)</text>
  <text x="50" y="109" fill="#94a3b8" font-size="9.5">独立 PML4[0..255] · 12-bit PCID · CR0.TS/EM 硬件拦截 x87/SSE</text>
  <text x="236" y="134" text-anchor="middle" fill="#fbbf24" font-size="9.5" font-weight="700">▼ SYSCALL (STAR/LSTAR/FMASK) → swapgs → 切至 PER_CPU.kernel_rsp0 ▼</text>
  <rect x="38" y="142" width="396" height="66" rx="5" fill="#0f172a" stroke="#f59e0b"/>
  <text x="50" y="160" fill="#fde68a" font-size="10.5" font-weight="600">Ring 0 内核态 (CS=0x08, SS=0x10, GS_BASE=&amp;PER_CPU)</text>
  <text x="50" y="176" fill="#cbd5e1" font-size="9.5">• 128B SyscallFrame 保存全部寄存器 (支撑无损 CoW fork() 克隆)</text>
  <text x="50" y="191" fill="#cbd5e1" font-size="9.5">• uaccess 逐页持锁钉扎 + 固定 4 KiB 栈上分块中转 (零 64K SLUB 分配)</text>
  <text x="50" y="203" fill="#94a3b8" font-size="9.2">• 17 受控系统调用 + 非法访存/FP 仅终止进程 (-11/-4)，绝不崩溃内核</text>
  <rect x="38" y="218" width="396" height="52" rx="5" fill="#14532d" stroke="#34d399"/>
  <text x="50" y="236" fill="#d1fae5" font-size="10.5" font-weight="700">▲ 统一 sanitize_user_frame(rip, rsp, rflags) (swapgs 前执行) ▲</text>
  <text x="50" y="252" fill="#a7f3d0" font-size="9.3">• 强制 RIP &lt; USER_LIMIT &amp;&amp; RSP &lt; USER_LIMIT (防 CVE-2012-0217)</text>
  <text x="50" y="264" fill="#a7f3d0" font-size="9.3">• 白名单掩码清洗 RFLAGS (强置 bit1|IF, 清零 IOPL/TF/NT/RF/VM/AC)</text>
  <rect x="468" y="44" width="428" height="238" rx="7" fill="#1e293b" stroke="#a78bfa" stroke-width="1.3"/>
  <text x="482" y="64" fill="#c4b5fd" font-size="11.5" font-weight="700">2. FreeBSD Capsicum 能力派生树与安全审计环</text>
  <rect x="572" y="76" width="220" height="36" rx="5" fill="#0f172a" stroke="#34d399" stroke-width="1.4"/>
  <text x="682" y="92" text-anchor="middle" fill="#a7f3d0" font-size="10" font-weight="700">Parent FD 3 (tok=7): RW-SDV</text>
  <text x="682" y="106" text-anchor="middle" fill="#94a3b8" font-size="9">绑定稳定 OpenFile(mount, rel_path, ino)</text>
  <line x1="632" y1="112" x2="565" y2="144" stroke="#38bdf8" stroke-width="1.4"/>
  <line x1="732" y1="112" x2="795" y2="144" stroke="#f87171" stroke-width="1.4" stroke-dasharray="3 2"/>
  <rect x="482" y="144" width="182" height="44" rx="5" fill="#0f172a" stroke="#38bdf8"/>
  <text x="573" y="161" text-anchor="middle" fill="#bae6fd" font-size="10" font-weight="700">CAP_DERIVE → FD 4 (tok=8)</text>
  <text x="573" y="175" text-anchor="middle" fill="#cbd5e1" font-size="9">单调衰减 R--S-- (parent &amp; mask)</text>
  <text x="573" y="185" text-anchor="middle" fill="#fbbf24" font-size="8.5">写操作 → EACCES (-13)</text>
  <rect x="680" y="144" width="202" height="44" rx="5" fill="#450a0a" stroke="#f87171"/>
  <text x="781" y="161" text-anchor="middle" fill="#fecaca" font-size="10" font-weight="700">CAP_REVOKE(FD 3) 级联吊销</text>
  <text x="781" y="175" text-anchor="middle" fill="#fca5a5" font-size="9">有界栈 DFS 吊销全部后代 (跨 fork)</text>
  <text x="781" y="185" text-anchor="middle" fill="#fca5a5" font-size="8.5">FD 4 读/stat → EREVOKED (-128)</text>
  <rect x="482" y="200" width="400" height="70" rx="5" fill="#0f172a" stroke="#64748b"/>
  <text x="494" y="217" fill="#e2e8f0" font-size="10" font-weight="700">配额硬限与 64 条静态零堆分配安全审计环 (AUDIT_RING_CAP = 64)</text>
  <text x="494" y="233" fill="#cbd5e1" font-size="9.3">• MAX_FDS = 32 / 进程 · MAX_CAP_NODES = 512 · MAX_CAP_DEPTH = 16</text>
  <text x="494" y="248" fill="#cbd5e1" font-size="8.0">• 审计事件: CAP_DERIVE / CAP_ENTER / CAPMODE_DENY / CAP_DENIED / CAP_REVOKE / USER_FAULT</text>
  <text x="494" y="262" fill="#94a3b8" font-size="9">• 关闭 FD 或进程退出自动剪枝死亡节点，支持 #PF 非阻塞写入与 F4 HUD 实时消费</text>
</svg>
</div>

- **每进程独立 `AddressSpace`（`mm/address_space.rs`）**：每个用户进程拥有独立 4 KiB 用户 PML4（`0..256` 完全隔离、`256..512` 克隆内核高半区）、独立 12-bit PCID 与私有 `VmaMap`，并强制单进程资源配额：`MAX_USER_VMAS = 64`、`MAX_USER_RESIDENT_PAGES = 2048`（8 MiB）及 `KERNEL_BUDDY_HEADROOM_FRAMES = 256`（1 MiB 内核余量）。`destroy_user_half_locked` 仅在开中断任务上下文 `user_reap_queue` 中执行，全程零堆分配，先失效 PCID 与 TLB 再递减叶帧 `refcount`（归零才回收至 Buddy）。
- **17 个受控系统调用（`user/syscall.rs`）**：沿用 x86_64 Linux 寄存器 ABI（`rax=nr, rdi, rsi, rdx, r10, r8, r9`），涵盖 I/O 与文件（`0 SYS_READ`、`1 SYS_WRITE`、`2 SYS_OPEN` 含 `O_EXCL`、`3 SYS_CLOSE`、`4 SYS_STAT`、`87 SYS_UNLINK` 含 inode-bound 清理）、内存（`9 SYS_MMAP_ANON`，拒绝 `PROT_NONE`/未知位）、调度与进程（`24 SYS_YIELD`、`35 SYS_SLEEP`、`39 SYS_GETPID`、`57 SYS_FORK`、`60 SYS_EXIT`、`61 SYS_WAITPID`）以及 Capsicum 能力调用（`200 SYS_CAP_DERIVE`、`201 SYS_CAP_REVOKE`、`202 SYS_CAP_RIGHTS`、**`203 SYS_CAP_ENTER`** 不可逆能力模式）。
- **跨态安全拷贝 `uaccess`（`user/uaccess.rs`）**：所有用户指针先校验低半边界与 VMA 权限，每 4 KiB 步全程持 `AddressSpace` 锁钉扎物理页后经 HHDM 拷贝（自动透明触发 Demand Paging 与 CoW）；`SYS_READ`/`SYS_WRITE` 采用固定 4 KiB 栈上分块中转缓冲，消除大块 SLUB 分配。

### 6.2 静态 `W^X` ELF64 加载与按需 CoW `fork()`

- **静态 ELF64 加载器（`user/elf.rs`）**：先验 `p_filesz <= p_memsz`、强制拒绝 `PT_INTERP` 与 `PT_DYNAMIC`、严格强制 **`W^X`**（拒绝 `PF_W | PF_X`，非可执行段强制置 `NX`）、校验 `e_entry` 严格落于某可执行 `PT_LOAD` 字节区间 `[p_vaddr, p_vaddr + p_memsz)`（排除页对齐填充区）、强制累计段页上限 `MAX_ELF_TOTAL_PAGES = 512`（2 MiB），并映射带 4 KiB 未映射 Guard Page 的 16 KiB 用户栈。
- **零快照 CoW `fork()`**：`AddressSpace::clone_cow()` 直接经 `VmaMap::iter()` 零快照克隆用户 VMA 与页表，将父子可写页降级为只读、递增 Buddy `PageMeta.refcount` 并刷新父 TLB；子进程通过 `Task` TCB 内联字段 `initial_user_frame: Option<UserEntryFrame>`（消除 128B 堆闭包泄露）经 `sanitize_user_frame` + `iretq` 返回 `0`。后续任意一方写入触发 `#PF (P=1, W=1)`：`refcount == 1` 就地晋升可写，`refcount > 1` 分配新 4 KiB 物理帧拷贝后重映射并 `invlpg`。
- **6 个真实 `no_std` Ring 3 二进制（`user/src/bin/`）**：`/bin/hello.elf`、`/bin/cow_demo.elf`、`/bin/cap_demo.elf`（唯一 `O_EXCL` scratch + `CAP_ENTER` 跨 `fork` 继承 + 跨进程 `CAP_REVOKE` + inode-bound 清理）、`/bin/fault_demo.elf`（触发 `-11 SIGSEGV`）、`/bin/bench_syscall.elf`（1000× `SYS_GETPID` + 4 页 CoW `fork()`）以及旗舰跨子系统闭环程序 **`/bin/sandbox_pipeline.elf`**（`Btrfs RO -> Capsicum cap_enter/CoW -> ext4 JBD2 WAL`）。

### 6.3 Capsicum 不可逆能力模式（`SYS_CAP_ENTER`）、有界能力树与零 FP/SIMD 门禁

- **不可逆能力模式（`SYS_CAP_ENTER = 203`）**：`UserProcess` 持有 `cap_mode: AtomicBool`（默认 `false`，`sys_fork` 强制继承父进程状态）；进程调用 `SYS_CAP_ENTER()` 后单向永久置 `true`，此后任何基于全局路径的环境权限调用（`SYS_OPEN`、`SYS_UNLINK`）立即被拒绝返回 **`ECAPMODE (-94)`** 并向 `AUDIT_RING` 写入 `CAPMODE_DENY`（`CAPMODE_OPEN` / `CAPMODE_UNLINK`），而基于已持有合法 Capability FD 的 `read`/`write`/`stat`/`close`/`cap_derive`/`cap_revoke`/`fork`/`waitpid` 仍按能力权限位放行。
- **稳定 `OpenFile` 句柄与无副作用 `SYS_OPEN`**：每个打开 FD 绑定 `OpenFile = Arc<TaskMutex<OpenFileInner>>`（持有挂载实例、`rel_path`、稳定 `ino` 及串行游标偏移），跨 `fork()` 共享并经 `*_bound` 接口核验 Inode 身份，彻底防范路径替换重定向。`SYS_OPEN` 支持 `O_EXCL` 排他创建、先拒只读卷写/创/截（`EROFS`）并先预留 FD 槽位与能力令牌，杜绝 `EMFILE` 副作用。
- **有界派生与级联吊销（`user/cap.rs`）**：权限位包含 `READ | WRITE | EXEC | STAT | DERIVE | REVOKE`（`0x3F`）；实施 `MAX_CAP_NODES = 512`、`MAX_CAP_DEPTH = 16` 先验配额，`revoke_cascade` 与 `prune_dead_bounded` 全部使用固定栈数组有界迭代，零堆分配无递归。
- **静态 + 硬件双重零 XMM/x87 防线**：在编译期通过 `x86_64-unknown-none` soft-float 目标属性禁用 FP/SIMD，在运行期通过 `CR0.TS=1, CR0.EM=1` 硬件拦截，并在 `scripts/verify-iso.sh` 中采用严格 AWK 反汇编解析器对生产内核、冒烟内核及全部 **6 个**用户 ELF 执行自动化零 XMM/AVX/x87/`crc32` 门禁检查。

---

## 第 7 章 教学可视化与开中断按需采样 HUD 设计

### 7.1 开中断 (`IF=1`) 按需双缓冲采样与窄屏兼容设计

传统教学 OS 在图形绘制时常出现“持关中断自旋锁刷 MMIO 导致时钟/键盘丢中断”或“全屏重绘引入严重闪烁与堆抖动”两大缺陷。VexelOS 遥测 HUD（`kernel/src/hud.rs`、`kernel/src/console.rs`）作为内核内置示波器，遵循“**开中断 (`IF=1`) 按需双缓冲采样、渲染期不屏蔽时钟与键盘中断、零闪烁、退出清队防键码回流**”设计原则：

1. **无内部锁快照预采集**：在获取 `CONSOLE` 锁之前，HUD 先分别通过只读快照接口采集 Buddy/SLUB、VMM `walk_va`/VMA、Scheduler 跟踪环 `GanttPrep` 或 Page Cache/Btrfs/Capsicum 审计数据，**持 `CONSOLE` 锁渲染阶段零堆分配、绝不嵌套获取任何子系统锁**。
2. **开中断 (`IF=1`) 分片双缓冲、批处理与提交前采样**：全局 `CONSOLE` 锁采用开中断阻塞锁 `TaskMutex`；控制台与 HUD 均采用按扫描行分片的 `ScanlineBuffer`（每片 `<= 1 MiB`、`Vec<u64>` 8 字节对齐、可失败 `try_reserve_exact`、总容量上限提升至 **`16 MiB`**，彻底突破单块 4 MiB Buddy 上限，在 `1280×1024`/`1920×1080`/`2560×1440` 高分辨率 VMware UEFI GOP 下仍保持 `2xBUF` 与完整 `F1–F4` HUD 可用）；配合 512 字节栈上 `_kprint` 聚合、可嵌套 RAII `console::with_batch` 批处理提交、标量 64-bit 对齐 `blit_scanline_slice`（零 SIMD）及 COM1 TX 8 次连续超时熔断器，彻底消除多行 Shell 输出（如 `ls`/`help`/`ps`）的 MMIO 刷新风暴。进入 HUD 时按需分配独立 `hud_backbuf`，同时保留 `vexel>` 控制台后备缓冲与 `CONSOLE_WRITE_SEQ` 后台写入计数；`console::render_hud` 在紧贴 `surface.commit()` 提交 MMIO 前后采样 `RFLAGS.IF`，在右下角如实显示 `~5Hz | 2xBUF (IF=1)`。无 GOP、无双缓冲或视口小于 `640×400` 时显式拒绝进入隐形 HUD 并维持正常 Shell 交互。
3. **统一单调 TSC 时间轴**：`GanttPrep` 对采样窗口内的 CPU 切换切片与 `PipInherit`/`PipRestore`/`Boost` 标记执行单趟单调 TSC 归一并提取唯一 `(t_min, t_max)`，使 F3 面板的 CPU 执行条与垂直事件线在真实硬件时间尺度上精确对齐。
4. **退出瞬间 PS/2 清队防回流与 `640×480` 窄屏适配**：HUD 忽略按键长按 typematic 重复；退出收敛点 `HudController::exit_interactive()` 同步释放临时 `hud_backbuf` 与 2 MiB 演示页，调用 `ps2::drain_pending_events()` 清排截至退出时刻的全部残留键码，杜绝常规 `Esc`/`F5`/`q` 或 PIP 试验中途按键回流至 `shell::run()` 主循环的输入处理路径（`dispatch_key_event()` / `handle_key_event()`）。针对 `640×480` 窄屏（`cw < 840`），采用紧凑顶栏/底栏与零堆分配定宽 `CompactU64` + `NarrowTaskRow`（严格定宽 `72 <= 74` 字符），确保 `TICKS` 与最右侧 `SWITCHES` 即使在 `u64::MAX` 极值下也绝不截断。

### 7.2 4 个实时遥测面板截图与原理剖析（QEMU + OVMF/KVM 实测）

用户可在 `vexel>` 下运行 `demo workload` 后随时按 **`F1`–`F4`**（或输入 `hud <1|2|3|4|off>`）无闪烁切换 4 个面板，按 **`Esc` / `F5` / `q`** 瞬时返回控制台。以下 4 张截图均为冻结生产 ISO（`sha256=f2d994aaafc433829eb56b3db04fe94663cce90c9b5fb4c5e03fbbd337a9c233`）在 **QEMU + UEFI/OVMF + KVM (`1280×800 @ 32bpp`)** 下运行 `test-hugepage`、`demo fault` 与 `demo workload` 后自动采集的虚拟机实测截图（VMware 实机点验截图待完成清单后独立归档）：

#### 面板一：`F1:Memory` — Linux Buddy (Order 0..10) 与 Linux SLUB 内核堆

![F1 Memory HUD：Buddy Order 0..10 与 SLUB kmalloc-16..2048 QEMU 实测截图](./assets/m4-hud-mem.png)

- **顶部状态与 KPI 卡**：HUD 顶栏与控制台状态栏统一以 `MEM <used>/<total>M`（例如 `MEM 9/184M`）展示已用/总物理内存，杜绝将空闲内存置分子造成“满内存”误解；F1 首个 KPI 卡同步展示 `Used 9 / 184 MiB (4%)` 与精确空闲/已用页帧数（`free=176M (45202p) used=2120p`），其余 KPI 卡展示 Buddy 累计分配/释放、`splits / coalesces` 以及 SLUB 活跃对象数、Slab 页数与 `>2 KiB` 大块 Buddy 占用。
- **中部与底部主表**：水平柱状图直观呈现 Order 0 (`4 KiB`) 至 Order 10 (`4 MiB`) 的空闲块分布（可清晰观察 43 块 4 MiB 连续大块与低阶碎片分布），卡片右侧汇总精确 `Used / Free / Total` 帧数与 MiB；底部以 `/proc/slabinfo` 格式列出 `kmalloc-16..2048` 全部 8 档缓存的对象利用率、活跃/部分/满 Slab 计数及分配释放次数。

#### 面板二：`F2:VMM/PT` — 硬件多级页表遍历 (`walk_va`) 与 VMA 区间表

![F2 VMM/PT HUD：3 级 2 MiB 大页 walk_va 流水图与 VMA 区间表 QEMU 实测截图](./assets/m4-hud-vmm.png)

- **交互式页表流水框图**：按 **`[Space]` / `[Tab]`** 在 5 个预设虚拟地址间循环切换（`Kernel .text`、`2M HugeDemo`、`HHDM Direct`、`IST1 Stack`、`IST1 Guard`）。图中展示 `2M HugeDemo` (`0xfffff00003000000`) 的 3 级遍历：`PML4[480] -> PDPT[0] -> PD[24] (PS=1 2 MiB LEAF) -> PT BYPASSED (HUGE) -> PhysAddr 0xdc00000`，并在下方以高亮徽章精确解码 `P / W / U / NX / PS / PAT / G / A / D` 架构标志位。
- **VMA 与硬件计数**：顶栏同步展示 `Demand #PF`、`CoW #PF`（反映 `demo workload` 触发的 CoW 分离）、`2M->4K Splits`、`CR3 PML4` 及 `NX:ON / PCID:OFF / SMEP:ON` 真实硬件状态；底部列出全部已登记内核 VMA（红色高亮 `ist1.guard` 与 `task.guard` 未映射保护页）。

#### 面板三：`F3:Sched/PIP` — 统一 TSC 甘特图、策略热切换与有界 20t PIP 对照

![F3 Sched/PIP HUD：统一单调 TSC 甘特图与 20t PIP 11.0x 对比 QEMU 实测截图](./assets/m4-hud-sched.png)

- **现场交互控制**：按 **`[1] RR` / `[2] MLFQ` / `[3] EEVDF`** 实时无损热切换调度策略；按 **`[P]`** 在当前面板现场触发有界 20-tick 优先级反转对比试验（图中右上卡片直观展示 `PIP OFF: wait=22 ticks (220ms)` vs `PIP ON: wait=2 ticks (20ms) | ~11.0x faster (EEVDF)`）。
- **多泳道甘特图与任务表**：直接消费 1024 条零堆分配轨迹环，在统一单调 TSC 轴上绘制 `ALL CPU SLICES` 与各任务泳道，并用琥珀色竖线标注 `PipInherit`、翠绿色竖线标注 `PipRestore`；底部展示实时任务表（`TID`、`STATE`、`PRIO(B/E)`、`MLFQ`、`VRUNTIME`、`VDEADLINE`、`TICKS`、`SWITCHES`）。

#### 面板四：`F4:FS/Audit` — Page Cache、Btrfs 子卷与 Capsicum (`CAP_ENTER`/`CAPMODE_OPEN`) 审计环

![F4 FS/Audit HUD：Page Cache、Btrfs 子卷与 Capsicum CAP_ENTER/CAPMODE_OPEN 审计环 QEMU 实测截图](./assets/m4-hud-fs-sec.png)

- **存储与页缓存**：左上卡片实时展示 4 KiB Page Cache 命中/失效率条（图中 `demo workload` 运行后达 `95.3%`）、页占用率与 `Evictions`/`Writebacks`/`Dirty`，按 **`[C]`** 可瞬时热切 `LRU` / `Clock`；右上卡片列出 4 个 VFS 挂载点（含真实 `RW`/`RO` 与后端来源）及 Btrfs 3 个子卷（`id=5 FS_TREE`、`id=256 subvol_rw [rw]`、`id=257 snap_ro [ro]`）与已校验 CRC32C 节点数。
- **64 条 Capsicum 安全审计环**：底层环形缓冲保留最近 `AUDIT_RING_CAP = 64` 条事件，底部按视口高度动态展示最近**最多 `20` 条**（`1280×800`）或**最多 `6` 条**（`640×480`）可见审计记录（完整保留记录可由 Shell `audit` 命令查看）。截图中清晰串联了 `demo fault` 与 `demo workload` 产生的完整安全因果链：`USER_FAULT` -> `CAP_DERIVE` -> 紫色 **`CAP_ENTER (cap_enter irreversible)`** -> 红色 **`CAPMODE_DENY (CAPMODE_OPEN)`** -> 琥珀色 `CAP_DENIED (sys_write)` -> 青色 `CAP_REVOKE` -> 红色 `CAP_REVOKED`。

---

## 第 8 章 全栈测试验证、量化评测分析与工程收敛边界

### 8.1 双 ISO 构建隔离与 `verify-iso.sh` 自动化洁净门禁

VexelOS 通过 `scripts/build-iso.sh` 对生产镜像（`build/vexel-os.iso`，`target/prod`，`boot/limine.conf`）与冒烟测试镜像（`build/vexel-os-smoke.iso`，`target/smoke`，启用 `qemu-test` feature，`boot/limine-smoke.conf`）实施严格目录与特性隔离，且均使用临时 ISO + 原子 `mv -f` 替换，保证 `make test-smoke` 前后生产 ISO SHA-256 逐位不变。

`make verify-iso`（`scripts/verify-iso.sh`）执行 4 阶段只读门禁验证（全部已在冻结基线 `ea2d812` 的生产与冒烟构建中通过）：

1. **AWK 指令扫描器内置正/反例自测**：采用 `awk -F'\t'` 精确解析 `objdump -d -M intel` 指令列（跳过 `lock`/`rep`/`rex*` 及 `cs`/`ds`/`es`/`fs`/`gs`/`ss` 段覆盖前缀，剥离 `(287 only)` 等括注后缀），内置自测夹具确认：
   - 清白负例（含符号名伪干扰、`fs nop`、`gs mov rax,QWORD PTR gs:0x0`、`lfence`、`rdtsc`）：`clean[incl. fs nop/gs mov]=0`；
   - 正例拦截全覆盖：`xmm/avx+vzeroupper=4/4`、`x87+frstpm/fnsetpm(287 only)=7/7`、`crc32=1/1`、`f4(out+in+mov)=3/3`。
2. **El Torito 双引导与 `/notices/` 字节级一致性**：验证 BIOS 与 UEFI 双 El Torito 引导项存在，且 ISO `/notices/{LICENSE,LICENSE-DOCS.md,THIRD_PARTY.md}` 与仓库源文件 `cmp -s` 逐字节一致。
3. **生产/冒烟内核 ELF 洁净核验**：生产内核 ELF 确认 `xmm=0 x87=0 crc32=0 out_f4=0 in_f4=0 mov_f4=0 smoke=0`；冒烟内核 ELF 确认 `xmm=0 x87=0 crc32=0`。
4. **6 个 Ring 3 用户 ELF 核验**：对 `initrd.tar` 中 `/bin/{hello,cow_demo,cap_demo,fault_demo,bench_syscall,sandbox_pipeline}.elf` 逐一验证无 `INTERP`/`DYNAMIC` 段、无 `RWE` 违反 `W^X` 段且 `xmm=0 x87=0 crc32=0`。

当前发布产物校验和（内核基线 `ea2d812`）：
- 生产 ISO：`build/vexel-os.iso`（`30,490,624` 字节，`sha256=f2d994aaafc433829eb56b3db04fe94663cce90c9b5fb4c5e03fbbd337a9c233`）

### 8.2 五模式全栈冒烟验证矩阵

`make test-smoke`（`scripts/smoke-test.sh`）覆盖 **3 组全串口深度校验模式 + 2 组无串口安全降级模式**，并在执行前生成干净基线 `ext4.img` / `btrfs.img` 夹具（预先核验 `e2fsck -fn=0`、`btrfs check --readonly=0` 与 `ROOT_REF`/`RDONLY`）：

| 测试模式 | 固件 / 启动 | 存储后端 | 串口模式 | 校验项与结果 |
| :--- | :--- | :--- | :--- | :--- |
| **1. BIOS + ATA** | Legacy BIOS (`X86BIOS`) | 一次性可写 `ata-pio` `ext4` + 只读 `snapshot=on` `btrfs` | `-serial stdio` | **70/70** 串口标记（含 `TxGuard`、`ECAPMODE`、`WORKLOAD PASS`）+ 退出码 `33` + `e2fsck -fn == 0` + 零 `.cap_demo_*`/`.wl_*` 残留 |
| **2. UEFI + ATA** | UEFI OVMF (`UEFI64`) | 一次性可写 `ata-pio` `ext4` + 只读 `snapshot=on` `btrfs` | `-serial stdio` | **70/70** 串口标记 + 退出码 `33` + `e2fsck -fn == 0` + 零临时残留核验 |
| **3. UEFI ISO-Only** | UEFI OVMF (`UEFI64`) | 零外挂 ATA 盘 -> `limine-ramdisk` 回退 | `-serial stdio` | **70/70** 串口标记 + 退出码 `33`（验证单 ISO 零外挂盘回退路径与 `PAT WC` 帧缓冲重映射） |
| **4. BIOS `-serial none`** | Legacy BIOS | `limine-ramdisk` | `-serial none` | 退出码 `33` / 无卡死验证（UART 禁用降级，不适用串口标记） |
| **5. UEFI `-serial none`** | UEFI OVMF | `limine-ramdisk` | `-serial none` | 退出码 `33` / 无卡死验证（UART 禁用降级，不适用串口标记） |

### 8.3 量化微基准与端到端闭环评测分析（严格对齐 `docs/BENCHMARKS.md`）

全部定量数据由 `make bench`（`scripts/run-bench.sh`）直接驱动**同一生产 ISO**（`build/vexel-os.iso`，`sha256=f2d994aaafc433829eb56b3db04fe94663cce90c9b5fb4c5e03fbbd337a9c233`）在 **QEMU 8.2.2 (`q35`, 256 MiB, `-vga std` 1280×800, UEFI OVMF, KVM `-cpu host`)** 下运行 `bench-all` 实测采集，受测宿主机 CPU 为 `AuthenticAMD`（PIT 标定 `est_mhz=2494 MHz`, `tsc_per_tick=24949995`, `tsc_hz=2494999500 Hz`），实际激活硬件位 `NXE=true`、`CPUID.PCID=false / CR4.PCIDE=false`（无硬件 PCID 时自动回退全刷 `CR3`）、`SMEP=true`，存储后端为 `ext4=RW(ata-pio)` 与 `btrfs=RO(ata-pio)`，运行结束后实测变更 ATA `ext4` 盘 `e2fsck -fn` 退出码 `0`、base-fixture 只读 `btrfs check --readonly` 退出码 `0`。

#### Suite 1：内存子系统（16 轮交替指针追逐 4 KiB vs 2 MiB、Buddy & SLUB）

为打破 AMD Zen 大容量 L2 STLB 与硬件预取器掩蔽效应，基准对同一块 2 MiB 物理内存采用 **16 轮交替配对**（`4K -> 2M` / `2M -> 4K`）的 512 页全周期指针追逐（Hull-Dobell 步进 `next = (cur * 21 + 37) mod 512`，消除乱序执行内存级并行 MLP），每次追逐前刷新 `CR3` TLB：

| 负载项 | 样本规模 | 中位数 (`TSC ticks`) | 分布 (`min .. max`, `IQR`) | 平均延迟 (`cyc/op`) | 结论 / 加速比 |
| :--- | ---: | ---: | :--- | ---: | :--- |
| **4 KiB 分页指针追逐** | 16 × 512 页 | 19,075 | 19,025 .. 42,625 (IQR 75) | 37 | 基线 4 级页表（`CR3` 冷 TLB） |
| **2 MiB 大页指针追逐** | 16 × 512 页 | 16,187 | 16,150 .. 16,275 (IQR 50) | 31 | **1.17×** 加速（降低 TLB 缺失开销） |
| **Buddy Order 0 (4 KiB)** | 512 alloc+free | — | — | 69 | $O(1)$ 侵入式双向链摘插 |
| **Buddy Order 9 (2 MiB)** | 64 alloc+free | — | — | 72 | 高阶对齐块分裂合并 |
| **SLUB `kmalloc-64`** | 1024 alloc+free | — | — | 125 | 页内 `u16` 偏移空闲链快路径 |
| **SLUB `kmalloc-512`** | 1024 alloc+free | — | — | 124 | 尺寸无关的恒定快路径开销 |

- **零泄漏与测量窗口口径**：`buddy_leaked_frames = 0`（`PASS`）。本轮测得的最长单趟 512 页指针追逐窗口为 **`~17.0 us`**（`max=42,625 TSC ticks`）；该窗口**不含**同一短 `cli..sti` 临界段内前置执行的 `CR3` TLB 刷新时间，且属于**宿主机与负载相关的观测值**而非通用硬件上界。

#### Suite 2：调度策略对比（含非 IRQ0 `SemWake2Dispatch`）与有界 20-Tick PIP

| 策略 | 稳态切换次数 | 稳态切换 (`cyc/sw`) | `IRQ0 Wake` 均值 (`cyc`) | 跨任务同步 `SemWake2Dispatch` (`cyc`, 非 IRQ0) | `SemWake` 总等待 (`ticks`) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **RR** | 200 | 358 | 149,728,857 | 64,865,220 | 13 |
| **MLFQ** | 200 | 270 | 316 | **2,485** | 0 |
| **EEVDF** | 200 | 327 | 575 | **4,995,090** | 1 |

| 优先级反转对照模式（20-Tick 有界合成模型） | `mpf-high` 等待 (`ticks` / `ms`) | `mpf-high` 等待 (`RDTSC cycles`) | `PipInherit` / `PipRestore` | 延迟改善 |
| :--- | ---: | ---: | ---: | :--- |
| **PIP OFF** | 22 ticks (220 ms) | 548,880,099 | 0 / 0 | 发生确定性优先级反转 |
| **PIP ON** | 2 ticks (20 ms) | 49,852,550 | 1 / 1 | **11.0×** ticks / **11.01×** cycles 加速 |

- **原理分析**：新增的 `SemWake2Dispatch` 严格在 `IRQ0` 之外由 CPU 竞争任务直接调用 `Semaphore::up()` 唤醒交互任务且不主动让出 CPU，有效消除了仅测 `IRQ0` 内部唤醒的盲区——`RR` 仍需等待时间片耗尽（均值 `64.87M cyc` / 合计 `13 ticks`），而接入 `should_preempt_for_wakeup` 后，`MLFQ` 在 `2,485 cyc (0 ticks)`、`EEVDF` 在 `4,995,090 cyc (1 tick)` 内完成跨任务唤醒派发。

#### Suite 3：存储与页缓存（隔离 `LRU` vs `Clock` + `ext4` 128 KiB 顺序 I/O）

- **Page Cache 严格隔离对比**（两策略各自在独立空白 `PageCache` 实例、`cap=16` 页、零外部污染下运行 160 次单一合成“8 页热工作集 + 8 页顺序冷扫描”轨迹，满足 `evictions == misses - capacity`；该结果反映此特定扫描轨迹下的算法差异，不作泛化性能宣称）：
  - **LRU**：`96 hits / 64 misses`，命中率 **`60.0%`**，淘汰 `48` 页；
  - **Clock (Second-Chance)**：`72 hits / 88 misses`，命中率 **`45.0%`**，淘汰 `72` 页。

- **`ext4` 顺序 4 KiB I/O（`32 × 4 KiB = 128 KiB`，独占唯一临时文件 + 128 位直接 TSC 吞吐核算）**：

| 操作 | 数据量 | 实测周期 (`RDTSC`) | 估算耗时 (`us`) | 吞吐 (`KiB/s`) | 完整性与口径边界 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **ext4 顺序写 + `sync_all`（WAL + 介质刷盘）** | 128 KiB | 13,561,810,744 | 5,435,597 | **24 KiB/s** | JBD2 WAL + Extent Tree 经 `ata-pio` 落盘 |
| **warm-cache read+verify（页缓存全命中，非磁盘介质吞吐）** | 128 KiB | 249,225 | 100 | **1,281,412 KiB/s** | `verified=true`（100% RAM 页缓存命中拷贝 + 逐块标签校验） |
| **ext4 Unlink + `sync_all`** | 1 独占临时 inode | 677,462,527 | 271,528 | — | `cleaned=true`（`Err(NotFound)` 核验，`e2fsck -fn == 0`） |

- **口径说明**：写行包含遗留 `ata-pio` 逐字 `outw` VM-Exit 与完整 JBD2 WAL 多次硬件 `CACHE FLUSH` 的介质同步开销（`24 KiB/s`）；而读行为 **warm-cache read+verify**（页缓存全命中内存读取+校验，不代表物理存储介质吞吐），两者不可混淆比较。

#### Suite 4：Ring 3 隔离（`SYSCALL`）、CoW `fork()` 与零泄漏核验

在 `/bin/bench_syscall.elf`（独立 PML4、`CPUID.PCID=false` 自动回退全刷 `CR3` 路径）中实测：

| 指标 | 样本规模 | 总周期 (`RDTSC`) | 平均开销 (`cyc/op`) | 核验状态 |
| :--- | ---: | ---: | ---: | :--- |
| **Ring 3 `SYS_GETPID` 往返** | 1,000 次 | 106,925 | **106 cyc/call** | `SYSCALL`/`SYSRET` + `swapgs` |
| **Ring 3 `fork()` 地址空间克隆** | 1 次（4 共享页） | 17,250 | 17,250 cyc | `isolated=ok` |
| **Ring 3 CoW 写缺页 `#PF`** | 4 页 | 5,125 | **1,281 cyc/page** | 内核 `cow_pf_delta=+6` |
| **端到端 ELF 总核算** | `syscalls=+1086` | 11,726,194 | — | `exit=0` |

- **全栈零泄漏断言**：`buddy_leaked_frames = 0`（`page_cache_delta = 0`）、`slub_leaked_objs = 0`、`slub_leaked_large_pages = 0`（`PASS`）。

#### Suite 5：旗舰端到端混合负载闭环（`demo workload` / `/bin/sandbox_pipeline.elf`）

在同一实验运行中将四大子系统沿因果链贯穿验证：

| 维度 | 对照项 / 指标 | 实测结果 | 核验结论 |
| :--- | :--- | :--- | :--- |
| **调度与同步唤醒** | `RR + PIP OFF` vs `EEVDF + PIP ON` (`SemWake2Dispatch`) | `64,867,066 cyc (13t)` → **`4,991,375 cyc (1t)`** | 非 IRQ0 同步信号量抢占生效 |
| **锁反转抑制** | `RR + PIP OFF` vs `EEVDF + PIP ON` (`PIP 20t`) | `22t (548.9M cyc)` → **`2t (49.9M cyc)`** | 20-tick 优先级反转消除 |
| **Ring 3 隔离与能力审计** | `/bin/sandbox_pipeline.elf`（并发 `wl-bg-cpu` 干扰） | `exit=0`, `cow_pf=+4`, `cap_enter=+1`, `ECAPMODE=+1`, `EACCES=+1`, `revokes=+2` | 全局路径与只读 FD 越权均入 `F4` 审计环 |
| **存储与页缓存闭环** | Btrfs RO (`84B` CRC32C) → ext4 JBD2 WAL 逐字节回读 | `pc_hits=+182`, `pc_misses=+1`, `pc_wb=+49`, `scratch_clean=true` | inode-bound 零残留清理、`e2fsck -fn == 0` |
| **确定性资源归还** | Buddy + SLUB 闭环净差值 | `buddy_leaked=0`, `slub_leaked=0`, `slub_large=0` | **`WORKLOAD PASS`** |

### 8.4 经三轮交叉审计确立的客观工程边界

经 M0–M4 多轮独立跨模型审查（含 M4 三轮 Astra 审阅闭环），VexelOS 明确界定并客观披露以下当前版本工程收敛边界：

1. **单核教学环境下的 `ext4` 唯一路径 + 原子 `unlink_bound` 模型**：基准临时文件采用 `TID + 序号 + TSC` 唯一路径与 `O_CREAT|O_EXCL` 排他创建，并在 `Ext4Inner` 单锁内通过 `unlink_bound(rel_path, expected_ino)` 核验 Inode 与常规文件类型后原子删除，未额外修改磁盘 `i_generation` 字段；同时在无 CMOS/RTC 驱动前采用合成非零删除时间戳 `i_dtime = 1_765_200_000`（适用于当前教学/实验镜像 `s_inodes_count` 范围）。
2. **内核 `VmaMap`（`KERNEL_VMAS`）结构保持 M1 既定设计**：内核态 VMA 管理器 `VmaMap`（全局实例 `KERNEL_VMAS: IrqSpinLock<VmaMap>`，位于 `kernel/src/mm/vma.rs`）继续沿用 `alloc::collections::BTreeMap` 容器（用户进程侧已实施 `MAX_USER_VMAS = 64`、`MAX_USER_RESIDENT_PAGES = 2048` 与 `KERNEL_BUDDY_HEADROOM_FRAMES = 256` 强配额保护）；`BTreeMap::insert` 在极端堆 OOM（如任务派生登记栈区间）下属于既有的不可恢复边界，按 M4 收敛原则不扩改核心 VMM 底层容器，将可失败 VMA 容器改造界定为未来架构扩展项。
3. **HUD 退出清排与后续物理长按边界**：`HudController::exit_interactive()` 在退出收敛点原子清排截至退出时刻已入队的全部历史与同批 PS/2 键码，彻底消除快捷键回流；用户退出 HUD 后继续物理按住键盘触发的新硬件 typematic 键码则按标准终端语义归属正常 Shell 处理。
4. **单核 BSP 与文件系统支持子集边界**：当前内核为单核 BSP 设计（保留 `PerCpuScratch` 与 `TaskMutex` 以平滑演进 SMP）；`ext4` RW 与 `Btrfs` RO 均执行严格特性白名单（详见第 5 章与 [DEVLOG.md](./DEVLOG.md)），超出白名单的磁盘卷以 fail-closed 只读或回退 RAMDisk 处理，绝不损坏未知格式介质。

---

## 第 9 章 构建复现、VMware 部署与教学应用

### 9.1 锁定工具链版本的容器化构建与全量验证

宿主机仅需安装 `docker` 与 `make`（容器内锁定 `rust-toolchain.toml`、`Cargo.lock` 与 Limine `v9.6.7` 提交号；Ubuntu 底层系统包由镜像构建时安装），即可一键复现编译与验证：

```bash
# 1. 构建容器化工具链与 Limine v9.6.7 镜像
make docker-image

# 2. 编译 6 个 Ring 3 用户态 ELF 与生产内核，生成 UEFI+BIOS 混合 ISO (build/vexel-os.iso)
make all

# 3. 执行只读 ISO/El Torito/notices/ELF 指令洁净门禁（含 AWK 正反例自测）
make verify-iso

# 4. 执行 5 模式全栈冒烟验证（3 全串口 70/70 标记 + 2 无串口 + e2fsck/btrfs check）
make test-smoke

# 5. 执行生产 ISO 定量微基准与 demo workload（UEFI/OVMF + KVM）并生成 docs/BENCHMARKS.md
make bench

# 6. 自动抓取 4 张 1280x800 QEMU + OVMF/KVM HUD 实测 PNG 截图至 docs/assets/
make screenshot

# 7. 在 QEMU 中交互启动（默认 UEFI/OVMF，可选 make run-bios）
make run
```

### 9.2 VMware 兼容部署要点与待验收点验清单

默认构建产物 `build/vexel-os.iso` 不含任何 QEMU 专属 `0xf4` 调试退出指令与 VirtIO 依赖，围绕 **VMware Workstation、Intel x86_64 宿主 VMware Fusion（注：Apple Silicon / ARM 宿主 Fusion 不适用于直接运行 x86_64 客户机）与 VMware ESXi** 硬件规范完成兼容设计与 QEMU 5 模式冒烟验证，**VMware 实机兼容状态目前为待验收（待按《VMWARE_CHECKLIST.md》完成 8 项实机点验）**：

- 客户机类型选择 **Other 64-bit**（或 Linux 64-bit），内存 **256 MB ~ 1024 MB**（推荐 512 MB），固件支持 **UEFI（关闭 Secure Boot）与 Legacy BIOS**，CD/DVD 挂载 `build/vexel-os.iso`；
- 默认 GOP 分辨率建议 `1280×800`（启动期探测并应用 `PAT WC`，分片双缓冲支持至 `16 MiB` / `1920×1080` 并向下兼容 `640×480` 窄屏）；无需配置 VirtIO 或串口即可启动。
- 完整 8 项实机逐条点验步骤、录屏演示动线与希冀 GitLab 提交核查规范请参阅 [**《VMware 实机验收与希冀 GitLab 交付手册》**](./VMWARE_CHECKLIST.md)。

### 9.3 操作系统原理课程教学应用场景

VexelOS 将内核原理拆解为 **7 个**可重复、可量化的课堂演示与实验单元，前 6 个单元覆盖 Buddy/SLUB 与大页拆分、TLB 与 `RDTSC` 微基准、EEVDF/MLFQ/RR 与 20-tick PIP 对照、Page Cache `LRU` vs `Clock`、`ext4` JBD2 与 `Btrfs` 磁盘结构互操作，以及 Ring 3 `SYSCALL`/CoW `fork()`/Capsicum `cap_enter()` 能力安全；**实验七（`demo workload`）**将全部子系统串联为一条端到端能力沙箱与混合负载综合实验。完整实验步骤、精确指令、预期基线与思考题请参阅 [**《VexelOS 操作系统原理教学实验指导书》**](./TEACHING_MANUAL.md)。

---

## 第 10 章 AI 辅助开发合规声明、开源协议与参考文献

### 10.1 AI 辅助开发合规声明（依据赛事章程第八条）

依据 **2026 全国大学生计算机系统能力大赛 · 操作系统设计赛** 章程第八条，本项目自 Day-1 起建立全过程、可追溯的 AI 辅助开发披露机制：

1. **参与工具与模型清单**：
   - **主开发与文档协作**：`Antigravity Agent (Gemini)`，参与合规脚手架、模块化 Rust 内核与用户态实现、自动化构建/测试/评测脚本及设计/教学文档撰写；
   - **独立只读交叉审查**：`Astra`（M0–M6 全周期架构、安全、内存、并发、文件系统与交付合规独立只读审查）与 `Carbon`（M6 封板前独立只读架构定位、VMware 实机隐患与核心正确性审计）。
2. **多轮人机协作与交叉审计闭环流程**：
   - 团队通过仓库提交模板 [`.gitmessage`](../.gitmessage) 提供提交规范提醒，并在每次合入前通过人工与 `git log` 核验确保提交携带 `AI-Assisted`、`AI-Tool`、`AI-Scope` 三个标准合规 Trailer（全仓与 PDF 严禁出现任何本地代理/中转网关前缀）；
   - 所有 AI 辅助代码与文档均经人工架构审核、独立只读交叉审查、Docker `--locked` 零警告编译、5 模式自动化冒烟（含 `e2fsck -fn == 0` / `btrfs check --readonly == 0`）、硬件 `RDTSC` 实测与截图/PDF 逐页目检后方可合入；
   - 按里程碑逐条对应的完整工具使用台账与 Commit 映射详见 [**《AI 辅助开发披露台账 (AI_USAGE.md)》**](./AI_USAGE.md) 与 [**《分阶段开发日志 (DEVLOG.md)》**](./DEVLOG.md)。

### 10.2 开源协议与第三方借鉴声明

本仓库实行**源代码与文档分协议许可**，清晰界定代码再分发与文档署名共享的法律边界：

- **源代码与构建工程（MIT License）**：适用于 `kernel/`、`user/`、`boot/`、`scripts/`、`Makefile`、`Dockerfile`、`Cargo.toml` 等全部源码与构建脚本，协议全文见 [LICENSE](../LICENSE)。
- **设计/教学文档与配图（CC BY-SA 4.0）**：适用于 `docs/` 下全部 Markdown/PDF 文档、架构图、截图（`docs/assets/`）与 `README.md` 正文，详见 [LICENSE-DOCS.md](./LICENSE-DOCS.md)。其中 `docs/VexelOS-系统设计文档.pdf` 由 [`scripts/build-docs-pdf.sh`](../scripts/build-docs-pdf.sh) 离线排版生成，因 Chromium/Skia PDF 导出含渲染器版本与时间元数据，单次产出的 SHA-256 仅作为当次构建参考指纹，**不承诺跨构建或跨宿主环境字节级确定性全等**。
- **第三方开源组件与 PDF 排版开源字体清单**（内核与 ISO 随附组件的完整版权声明及 BSD-2-Clause / MIT 原文见 [THIRD_PARTY.md](./THIRD_PARTY.md) 并随生产 ISO 打包至 `/notices/`）：
  1. **Limine Bootloader** `v9.6.7-binary`（commit `ee5d29cd0a8034612dcd1df3f00052480db785c5`，BSD-2-Clause）；
  2. **Spleen 8×16 Bitmap Font** `v2.3.0`（BSD-2-Clause，静态嵌入 `kernel/src/font.rs`）；
  3. **`limine` Rust Crate** `0.5.0`（MIT OR Apache-2.0，直接依赖）与 **`bitflags` Rust Crate** `2.13.2`（MIT OR Apache-2.0，传递依赖）；
  4. **参考模板**：`limine-rust-template`（BSD-0-Clause / Public Domain，参考 Higher-Half 链接脚本段布局）；
  5. **PDF 离线排版嵌入开源字体**（经 `pdffonts` 实测确认零专有字体、无 `TimesNewRomanPSMT` 等闭源回退，仅用于离线生成 `docs/VexelOS-系统设计文档.pdf`，不静态链接或打包进内核 ISO）：
     - **Source Han Sans SC（思源黑体）**（`SourceHanSansSC-Regular` / `Medium` / `Bold`，SIL Open Font License 1.1）；
     - **Noto Sans & Noto Sans Math**（`NotoSans-Italic` / `MediumItalic`、`NotoSansMath-Regular`，SIL Open Font License 1.1）；
     - **DejaVu Sans Mono**（`DejaVuSansMono` / `Bold` / `Oblique`，Bitstream Vera / DejaVu Fonts License）。

### 10.3 主要技术参考文献与规范资料

1. Intel Corporation. *Intel® 64 and IA-32 Architectures Software Developer's Manual*, Volumes 1–4 (Paging, PCID, SYSCALL/SYSRET, RDTSC Serialization, Control Registers CR0/CR4/EFER).
2. AMD. *AMD64 Architecture Programmer's Manual*, Volumes 1–3.
3. Limine Bootloader Project. *Limine Boot Protocol Specification (Base Revision 3)*, <https://github.com/limine-bootloader/limine>.
4. Stoica, I., & Abdel-Wahab, H. (1995). *Earliest Eligible Virtual Deadline First: A Flexible and Accurate Mechanism for Proportional Share Resource Allocation*. Old Dominion University Technical Report TR-95-22; Linux Kernel 6.6+ `kernel/sched/fair.c` EEVDF implementation.
5. Lameter, C. *The Slab Allocator in the Linux Kernel (SLUB)*, Linux Kernel Documentation (`mm/slub.c`).
6. Sha, L., Rajkumar, R., & Lehoczky, J. P. (1990). *Priority Inheritance Protocols: An Approach to Real-Time Synchronization*. IEEE Transactions on Computers, 39(9), 1175–1185.
7. Linux Kernel Organization. *Ext4 Disk Layout & JBD2 Journaling Specification*, <https://docs.kernel.org/filesystems/ext4/>.
8. Btrfs Wiki / Linux Kernel Documentation. *Btrfs On-Disk Format (Superblock, Chunk/Root/FS B-Trees, Castagnoli CRC32C)*.
9. Watson, R. N. M., Anderson, J., Laurie, B., & Kennaway, K. (2010). *Capsicum: Practical Capabilities for UNIX*. Proceedings of the 19th USENIX Security Symposium.
10. Arpaci-Dusseau, R. H., & Arpaci-Dusseau, A. C. *Operating Systems: Three Easy Pieces (OSTEP)* (MLFQ, Paging, TLB, Page Replacement, Journaling).

---

*本文档依据 [CC BY-SA 4.0](./LICENSE-DOCS.md) 协议发布 · Copyright © 2026 VexelOS Team (`T2026102699913644`).*
