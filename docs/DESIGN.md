# VexelOS 系统设计文档

> **项目**：VexelOS v0.7.0 · 面向 AI 编程助手并行工具调用的双架构操作系统内核（`x86_64` & `RISC-V 64`）  
> **赛事**：2026 全国大学生计算机系统能力大赛 · 操作系统设计赛 · 华东区域赛 · OS 原理赛道（`26OS_HDK`，队名：`ycbutcher`，队伍 ID：`T2026102699913644`）<br>
> **代码**：锁定提交 `3e2eccbd`（`https://gitlab.eduxiji.net/T2026102699913644/project3331746-427838.git`）；指纹见附录 A  
> **许可**：文档与插图 [CC BY-SA 4.0](./LICENSE-DOCS.md) · 代码 [MIT](../LICENSE) · 第三方见 [THIRD_PARTY.md](./THIRD_PARTY.md)

## 目录

- [第 1 章 问题与系统概览](#第-1-章-问题与系统概览)
- [第 2 章 硬件抽象与多核启动](#第-2-章-硬件抽象与多核启动)
- [第 3 章 内存管理与记账](#第-3-章-内存管理与记账)
- [第 4 章 CPU 记账与调度](#第-4-章-cpu-记账与调度)
- [第 5 章 文件系统与工作空间](#第-5-章-文件系统与工作空间)
- [第 6 章 执行域](#第-6-章-执行域)
- [第 7 章 用户态与观测面板](#第-7-章-用户态与观测面板)
- [第 8 章 实验评估](#第-8-章-实验评估)
- [第 9 章 配套内核实验](#第-9-章-配套内核实验)
- [第 10 章 缺陷案例、局限与说明](#第-10-章-缺陷案例局限与说明)
- [附录 A 构建基线与复现指纹](#附录-a-构建基线与复现指纹)
- [附录 B 跨子系统锁序表](#附录-b-跨子系统锁序表)

## 第 1 章 问题与系统概览

### 1.1 一次工具调用需要怎样的隔离

AI 编程助手在代码仓库里工作时，会频繁启动短生命周期的工具：编译、运行测试、搜索文件、试改一段代码。为了更快找到可行的修改，它常常让多个候选方案并行运行，再保留通过检查的那一个。从内核看，验证一个候选方案会产生一棵进程树。每个候选的文件改动都要单独保留，等协调程序决定是否合并。

这种负载带来三个具体问题。

- **CPU 怎么分。** 候选 A 只运行 1 个进程，候选 B 派生了 8 个进程。如果调度器按进程平分，B 会拿到约 8/9 的 CPU 时间。但两个候选同等重要，份额应当按候选计算，而不是按进程数。
- **内存记在谁名下。** 工具写进工作区的临时文件、写时复制（CoW）产生的私有页、重复加载同一个工具程序占用的页，都要算到某个候选头上。一个候选耗尽内存时，不应连累同一会话里的其他候选。
- **失败后谁来清理。** 协调程序放弃一个候选时，它的后代进程可能已经通过两次 `fork` 脱离父进程，运行在别的核上。这些进程必须全部终止，它们对文件的修改也不能进入主代码树。

现有系统和工具已经分别解决了其中一些问题。Linux 的 cgroup v2 可以为一组进程设定 CPU 权重和内存上限，还能用 `cgroup.kill` 终止组内进程及其子组中的进程 [9]。OverlayFS 和 `git worktree` 可以为各个方案提供独立的文件视图。FreeBSD 的 Capsicum 则提供了显式授权的能力模型 [11]。

VexelOS 尝试另一种组织方式：以一次工具调用为资源管理单位，把调度权重、内存预算、工作空间写租约和后代进程绑定到同一个内核对象上，我们称之为执行域（Execution Domain）。域关闭时，内核停止接纳新成员，回收残留进程，核对资源账本并冻结回执；协调程序（Coordinator）再依据工具输出与回执，决定是否合并工作空间。

VexelOS 本身不包含大模型；AI 编程助手（或任意上层程序）作为协调程序运行在用户态，通过系统调用创建执行域并读取回执。第 8 章实验使用确定性的用户态测试协调程序以保证结果可复现。

VexelOS 用 `no_std` Rust 从零编写，在两种架构上都支持四核运行。系统调用接口限制在 38 项，不含 Linux 兼容层，文件系统直接在内核中实现。两种架构共用 AHCI 磁盘和 Intel `e1000` 网卡驱动，分别使用 GOP 和 `ramfb` 帧缓冲，都支持 4 KiB 与 2 MiB 混合分页，以及带 JBD2 日志的 `ext4` 子集。§7.3 用未经修改的 `suckless sbase 0.1 cmp` 检验系统调用接口；第 9 章介绍五套内核补丁实验与双候选综合实验。

表 1-1 对比了相关工作已有的能力与本文关注的设计。

| 相关工作 | 已有能力 | VexelOS 的做法 |
| :--- | :--- | :--- |
| Resource Containers [1]、Linux cgroup v2 [9] | 资源归属、组调度、内存控制与进程组终止（`cpu.weight`、内存控制器、`cgroup.kill`） | 进程树、文件分支写租约、两级延迟退费与回执冻结怎样由同一个对象管理 |
| Linux 文件页缓存与文件映射 | 同一文件的只读映射可共享物理页 | 哪些 InitRD 页可以共享；物理页共享后，各域的配额仍按独占计算 |
| OverlayFS、文件系统快照与工作树 | 文件视图隔离和不同粒度的数据复用 | 内存态候选版本、文件级三路冲突预检、历史页数缓存和显式落盘边界 |
| Capsicum [11] | 能力约束和显式授权 | 分支路径策略、委托 FD 执行（`SYS_FEXECVE`）与关域后的可观测审计结果 |

表 1-2 用 Exp E4（§8.7）说明一次双候选任务怎样完成。两个工具同时运行，各自修改同名文件。内核隔离写入、限制内存并回收进程。用户态协调程序核对文件内容、退出码和回执中的内存耗尽标志，只有一支合格时才合并它。

| 步骤与事件 | 可观察输出 | 对应章节 |
| :--- | :--- | :--- |
| 1. 从同一基线创建两个工作空间，并行启动两个工具进程 | 两支均报告 `STEP1_READY`，说明两者的生命周期重叠 | §5、§6.1 |
| 2. 失败分支派生后代并触发父账本配额拒绝 | `parent_reject_ok=1`；正常分支不受影响，`good_progress_ok=1` | §3.3、§4 |
| 3. 关闭执行域，终止残留进程并冻结回执 | `orphans_zero=1`，退出状态与资源占用由内核写入 | §6.1、§6.4 |
| 4. 协调程序核对内容与退出状态后选择合并分支 | 默认 `merged=B`；交换角色 `merged=A`；双错 `merged=NONE` | §5.6、§8.7 |
| 5. 丢弃临时工作空间，回读目标文件。清理测试文件后，核对工作空间页数与会话总用量是否回到初值（判据见 §8.7） | 正向与对抗用例 `mem_reconciled=1`、`VERDICT=PASS`；故障注入用例检出 `fault_detected=1`、`VERDICT=FAIL`（`rc=1`） | §8.7、§9.3 |

### 1.2 威胁模型

我们假设硬件平台、固件（UEFI/BIOS 或 OpenSBI）、Limine 引导器和内核代码构成可信计算基（TCB）。协调程序也是可信的，负责创建工作空间、设定执行域 CPU 权重与内存配额并审查合并结果。进入执行域运行的工具程序及其派生的全部后代进程视为不可信实体，可能出错，也可能主动越界。

| 越界行为 | 攻击或失控模型 | 内核处理机制 |
| :--- | :--- | :--- |
| 凭据读取与路径越界 | 尝试读取 `.env`、`.ssh`、`*.key`，或用 `..` 访问主代码树与其他分支 | 凭据访问返回 `EACCES (-13)`；越界访问会被 `BranchContext` 拦下并计入 `sec_denies`；域内进程仅可直接 `execve` `/bin/*.elf`，其他程序须由上层协调程序打开文件后经 `SYS_FEXECVE` 委托执行（外部程序委托执行规则，见 §6.1） |
| 大量派生多占 CPU | 恶意执行域通过反复 `fork()` 派生计算进程，挤占兄弟域的 CPU | 外层 Stride 按域固定权重调度，内层 EEVDF 调度域内进程，`fork()` 不增加域权重 |
| 内存与工作区连带耗尽 | 失控工具通过匿名页、CoW 写入或工作区写文件耗尽内存，连累父会话或兄弟域 | `SandboxMemAccount` 按 `child -> parent` 扣费，父账本拒绝时原子回滚子级，超限返回 `ENOMEM` |
| 分支竞写与残留后代 | 两个执行域同时写入同一分支；工具经两次 `fork` 留下脱离父进程的孙进程 | 建域获取分支独占写租约（第二写者返回 `EBUSY`）；关域置 `Closing` 并通知相关核终止残留进程 |
| 提权与能力模式越界 | 工具子进程试图提升自身调度角色，或在进入能力模式后打开全局路径 | `AgentRole` 只降不升；`SYS_CAP_ENTER` 成功时返回 `0`，进程此后无法退出能力模式。若再按全局路径打开文件，内核会返回 `ECAPMODE`。进程入域时也会失去前台 TTY |
| 残留明文与网络外泄 | 复用已释放页读取明文；按配额阈值推测他域加载行为；借 DNS 隧道外泄 | `PG_ZERO_ON_FREE` 归还前标量清零；`mm::elf_cache` 按域独立计算配额；`CAP_NET` 禁用 DNS 仅放行单端点 |

### 1.3 模块分层与锁序原则

内核自底向上分为四层：双架构 HAL 与标准 PCI 设备驱动、两级内存配额与双架构 VMM/分层调度、执行域与工作空间/存储/网络，以及用户态程序与实时观测面板；各层通过内核接口协作。图 1-1 给出两种架构的硬件抽象、执行域与存储之间的数据流。

![VexelOS 内核的四层结构与跨层数据流](./images/vexelos-arch.svg)

多核内核里有两类问题既常见又难排查：两条路径以相反顺序获取同一对锁（ABBA 死锁），以及在关中断、持有自旋锁时进入睡眠。VexelOS 给跨子系统的关键锁规定了 14 级获取顺序（L1→L14）：跨层加锁时，新锁的编号必须大于当前所持锁的编号；L13 内部按固定顺序加锁，L14 各把锁之间不得嵌套。

这个顺序是人工约定的。内核没有类似 Linux lockdep 的运行时检查，违例要靠代码审查和四核压力测试发现。完整顺序见附录 B。

有时，下一步要用的锁排在当前锁之前。处理文件缺页时，内核须先放开 L7 `AddressSpace`，才能通过 L3 `Ext4Fs` 读盘。撤销建域操作时，也须先放开 L14 `DOMAIN_REGISTRY`，再释放 L10 `SCHED` 槽和 L2 写租约。

锁序正确，临界区也可能过长。持有 L7 `AddressSpace` 或 L11 `VMM_LOCK` 时，等待 L13 `BUDDY` 或 L14 `ACCOUNT_REGISTRY` 会延长关中断的时间。若此时释放最后一个账本引用，析构函数还会排空延迟退费，并获取 `ACCOUNT_REGISTRY` 锁注销账本。同理，持有 L12 `CAS_STORE` 时发现重复页，也要等到锁外再清零并归还 `BUDDY`。这四处都按下面三步处理。

1. 在当前锁内，只拷贝需要的元数据或摘除待处理对象；
2. 释放当前锁，恢复并发或中断状态；
3. 在锁外执行阻塞操作，或将工作放入单向流动的延迟排空队列。

§3.3 的延迟退费与 §3.5 的文件缺页是这个办法的两个具体例子。

## 第 2 章 硬件抽象与多核启动

### 2.1 双架构硬件抽象边界

架构相关代码主要分布在两处。`kernel/src/arch/{x86_64,riscv64}/` 处理启动、中断和特权切换，`kernel/src/mm/vmm/{x86_64,sv39}/` 负责页表操作。两种实现分别遵循 Intel 64 和 RISC-V 规范 [19]。RISC-V 使用 Sv39 分页，内存访问遵循 RVWMO 模型。其余内核代码通过一组编译期接口访问每核数据、两种时钟（`read_cycles` 与 `read_sync_time`）、陷阱帧、跨核中断与 TLB 刷新、页表操作和系统调用寄存器约定。

引导交给 Limine v9.6.7。`x86_64` 单镜像同时支持 Legacy BIOS 与 UEFI，`RISC-V 64` 走 UEFI（`BOOTRISCV64.EFI`）；两边都通过 Limine Base Revision 3 拿到同样格式的物理内存图、高半区直映偏移（HHDM）和帧缓冲描述（图 2-1）。

![x86_64 与 RISC-V 64 的硬件抽象层与共用驱动](./images/dual-arch-hal-symmetry.svg)

| 抽象维度 | `x86_64` 实现 | `RISC-V 64` 实现 | 上层接口 |
| :--- | :--- | :--- | :--- |
| 引导与固件 | Limine BIOS + UEFI 双模单 ISO | Limine UEFI（`BOOTRISCV64.EFI`）+ EDK2 + OpenSBI | Limine Base Revision 3 内存图与帧缓冲 |
| Per-CPU 指针 | `IA32_GS_BASE` + `swapgs` | `tp`（S 态）+ `sscratch`（U↔S 交换，入口清零） | `arch::percpu::current()`（64B 对齐） |
| 中断与多核 | ACPI MADT + xAPIC + IOAPIC + LAPIC Timer | OpenSBI HSM + SBI Timer + PLIC（`ctx=2*hart+1`） | `online=4/4`、`IPI_RESCHED` 与外设 IRQ |
| 时钟语义 | 不变频率 `rdtsc` / 序列化 `rdtsc_ordered` | 本核 `rdcycle` + 全核共享 `rdtime` | `arch::read_cycles()` / `read_sync_time()` |
| 分页与 TLB | 4 级 PML4 + PCID + 硬件 `A/D` + `CR2` | 3 级 Sv39 + ASID + 软件 `A/D` + `stval/scause` | `mm::vmm::{walk_va_in,map_4k_in,split_user_2m_in}` |
| 跨核刷页 | APIC `IPI_TLB_SHOOTDOWN`（`0xF0`）+ `invlpg` | OpenSBI `RFENCE` + `sfence.vma va, asid` | 自旋锁轮询刷页 + `SeqCst` 序列号屏障 |
| 特权与系统调用 | `SYSCALL/SYSRET`、`CR4.SMEP`、`EFER.NXE` | `ecall/sret`、`sstatus.SUM=0`、`scounteren=7` | 38 项系统调用与 `uaccess` 边界检查 |
| PCI 与外设 | Legacy `0xCF8/0xCFC` + MSI/IOAPIC + i8042 | PCIe ECAM（`0x3000_0000`）+ PLIC INTx + `ns16550a` | 共用 `ich9-ahci`、`e1000` 与 GOP/`ramfb` |

### 2.2 两种架构的功能差异

两种架构共用调度、内存管理和文件系统等核心机制，差异集中在引导、时钟、页表维护和显示设备上。

| 子系统或能力 | `x86_64`（QEMU/KVM） | `RISC-V 64`（QEMU `virt` TCG） | 差异说明 |
| :--- | :---: | :---: | :--- |
| 4 核 SMP、两层调度与跨域 PIP | 支持 | 支持 | RV64 `rdcycle` 仅作本核记账，跨核等待与重叠判定用 `rdtime` |
| 4K/2M 分页、2M→4K 拆分与文件 `mmap` | 支持 | 支持 | RV64 Sv39 在陷阱路径维护软件 `A/D`、陈旧 TLB 刷新守卫与 `SUM=0` |
| `ext4 + JBD2` 与 Intel `e1000` TCP/IP | 支持 | 支持 | 共用 `drivers/ahci.rs`、`drivers/e1000.rs`、`fs/ext4/` 与 `net/` |
| 9 个静态 `W^X` ELF + 外部 `sbase cmp` | 支持 | 支持 | 两种架构均通过静态 `W^X` 与无浮点/向量指令审计 |
| 四面板 HUD、五题与 Exp E4 | 支持 | 支持 | x86 用 PAT WC GOP；RV64 用 `-device ramfb` 1280×800 双缓冲 |
| Legacy BIOS / KVM 性能测量 | 支持 | 不适用 | 测量口径见 §8.1 |

### 2.3 每核数据、多核启动与自旋锁

每个逻辑核在静态数组 `PER_CPU[MAX_CPUS]` 中有一个 64 字节对齐的 `PerCpu` 实例（完整定义见 `kernel/src/arch/percpu.rs`），避免跨核伪共享。汇编入口直接按偏移访问前四个字段，这些偏移由编译期 `const` 断言固定。`RISC-V 64` 的陷阱入口 `.Lfrom_user` 在保存 `t0`/`t1` 后立即用 `csrrw t1, sscratch, zero` 清零 `sscratch`；这样压栈期间若再次陷入，入口不会把它误判为来自用户态。

```rust
#[repr(C, align(64))]
pub struct PerCpu {
    pub kernel_rsp0: u64,                   // +0x00: 活跃任务内核栈顶（x86 同步 TSS.rsp0）
    pub user_rsp_tmp: u64,                  // +0x08: 陷阱/系统调用入口用户栈暂存槽
    pub self_ptr: u64,                      // +0x10: 指向本 PerCpu 的自引用虚拟地址
    pub cpu_id: u32,                        // +0x18: 逻辑核号（BSP = 0, AP = 1..MAX_CPUS）
    // ... 中断深度、当前任务 TID、100 Hz 滴答与两阶段切换槽位见 kernel/src/arch/percpu.rs
    pub online: AtomicBool,                 // +0x29: 从核上线完成标志（SeqCst 发布）
    pub tlb_ack_seq: AtomicU64,             // +0x50: 最近确认的刷页序列号
    pub current_user_proc_ptr: AtomicUsize, // +0x60: UserProcess 指针镜像（#PF 无锁读）
    // ... 调度负载计数（busy_ticks / idle_ticks / switches）
    #[cfg(target_arch = "riscv64")]
    pub last_tlb_refresh_sepc: AtomicU64,   // +0x90: Sv39 陈旧 TLB 刷新守卫 (sepc)
    #[cfg(target_arch = "riscv64")]
    pub last_tlb_refresh_va: AtomicU64,     // +0x98: Sv39 陈旧 TLB 刷新守卫 (va)
    #[cfg(target_arch = "riscv64")]
    pub last_tlb_refresh_scause: AtomicU64, // +0xa0: Sv39 陈旧 TLB 刷新守卫 (scause)
}
```

引导核（BSP）枚举全部逻辑核后逐个启动从核。`x86_64` 为每个核准备独立的 GDT、TSS 和三个带保护页的异常栈（IST1–IST3）。随后打开不可执行页、写保护、全局页和 SMEP 四项保护（`NXE`/`WP`/`PGE`/`SMEP`），并置位 `CR0.MP/EM/TS`，让内核里一旦出现浮点或向量指令就立即陷入。`RISC-V 64` 则经 OpenSBI HSM 扩展启动从核，配置 `sstatus.FS=0`、`sstatus.SUM=0` 与 `scounteren=7` [19]。

从核上线有一个顺序要求：它必须先以 `SeqCst` 对齐全局刷页序号 `tlb_ack_seq` 并载入最新页表根，再发布 `online=true`。否则，主核在这段时间里发出的刷页请求会被它漏掉（图 2-2）。

![四核上线同步、TLB 刷新与每核 PCID/ASID 表](./images/smp-boot-tlb-shootdown.svg)

关中断自旋锁还有一个陷阱。设想核 A 持有 `VMM_LOCK` 发起跨核刷页，等待核 B 确认；核 B 恰好在关中断状态下自旋等待同一把锁，收不到刷页中断，两个核就会一直互相等待。`kernel/src/sync/spinlock.rs` 的 Ticket 锁 `IrqSpinLock<T>` 按 FIFO 顺序发放锁，并在自旋循环里主动处理挂起的刷页请求。锁守卫标记为 `!Send + !Sync`，不能转移到别的线程。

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
        // 本地关中断自旋期间仍主动消费跨核刷页请求，避免 ABBA 活锁
        arch::smp::poll_pending_tlb_shootdown();
        core::hint::spin_loop();
    }
}
```

### 2.4 设备驱动

两种架构共用同一套标准 PCI 驱动（遵循 AHCI 1.3.1 与 Intel 8254x 控制器规范 [20]），不依赖 VirtIO 设备；这是 `x86_64` 镜像面向 VMware 等标准 PC 虚拟平台的前提。

**PCI 枚举与共享中断线。** 多个 PCI 设备可能共用同一根中断线：QEMU `virt` 上是 PLIC 的 32–35 号中断，x86 上是 IOAPIC 的同一 GSI。如果某个驱动探测失败后直接在中断控制器上屏蔽这根线，同线的其他设备（例如 `e1000` 网卡）也会一起失去中断。

因此 `drivers/pci.rs` 用一张 32 项的静态表 `PCI_IRQ_CHAIN` 记录每根线上还有哪些设备在用。设备卸载时，先只置位它自己 PCI Command 寄存器中的 `INTx Disable` 位（bit 10）；确认同线已无其他设备后，才到控制器上屏蔽这根线。

枚举方式两边不同。`x86_64` 使用 `0xCF8/0xCFC` 配置端口；`RISC-V 64` 映射位于 `0x3000_0000` 的 ECAM 窗口（8 个 2 MiB 大页，覆盖 Bus 0–15），并在 `0x4000_0000–0x8000_0000` 范围内为固件未分配地址的 32 位 BAR 补分配。

**AHCI 与内存序。** `drivers/ahci.rs` 映射控制器寄存器（ABAR）前先核对物理内存图，避免与 RAM 重叠；它最多驱动 4 个端口，DMA 经 32 KiB 对齐的中转缓冲区（bounce buffer）进行。RISC-V 采用弱内存序（RVWMO），所以写门铃寄存器 `PxCI` 之前、DMA 完成后读缓冲之前，都要插入 `arch::mmio_fence()`（即 `fence iorw, iorw`），让描述符、数据和寄存器写入按顺序生效。中断优先用 MSI（`x86_64`），否则回落到 IOAPIC 或 PLIC INTx；没有 SATA 盘时回退到 ATA PIO 或 Limine RAMDisk。

**网卡、显示与输入。** `drivers/e1000.rs` 兼容 QEMU 的 82540EM（`8086:100E`）和 VMware 的 82545EM（`8086:100F`），使用 32 × 2048 B 的描述符环；收包借用 1536 B 的静态 `.bss` 缓冲，使中断栈帧不超过 200 B。

显示层在 `x86_64` 上启用 PAT 写合并（Write-Combining），双缓冲拆成每片不超过 1 MiB 的 `ScanlineBuffer`，提交时只写回最小的脏矩形，单字符回显的 MMIO 写入因此从 92 KiB 降到 576 B（约 160 倍）。`drivers/ps2.rs` 主动禁用鼠标辅口，并挂接 IRQ12 排空残留字节。发送字符时，如果串口状态寄存器读出 `0xFF`（总线浮空），驱动就放弃这次等待。连续 8 次超时后，驱动会把串口标为不可用，控制台仍能继续工作。

## 第 3 章 内存管理与记账

本章从物理页分配讲起，然后介绍混合分页、两级内存配额和只读程序页共享。后两者是执行域内存隔离的基础。

### 3.1 Buddy、SLUB 与释放清零

伙伴分配器 `kernel/src/mm/buddy.rs` 管理 Order 0–10（4 KiB–4 MiB）的连续物理块。每页常规内存对应一个 20 字节的 `PageMeta` 描述符，空闲链、SLUB 活跃数、引用计数（CoW、共享 ELF 页、页缓存）和配额归属 ID 都记在这里。

```rust
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct PageMeta {
    pub prev: u32,          // Free/Slab 时为前驱 PFN；PG_VM_QUOTA_CHARGED 时记录归属 account_id
    pub next: u32,          // 侵入式双向链表后继 PFN（PFN_NONE = u32::MAX）
    pub refcount: u32,      // 物理帧引用计数（CoW、共享 2M 模板、elf_cache 与 PageCache 钉扎）
    pub slab_freelist: u16, // SLUB 页内首个空闲对象偏移（0..4096）
    pub slab_inuse: u16,    // SLUB 页内已分配对象数
    pub state: PageState,   // Reserved=0, Free=1, Tail=2, Allocated=3, Slab=4
    pub order: u8,          // 伙伴块阶数（0..=10）
    pub slab_cache: u8,     // SLUB 档位（0..8，对应 kmalloc-16..2048）
    pub flags: u8,          // bit0=PG_USABLE, bit1=PG_ZERO_ON_FREE, bit2=PG_VM_QUOTA_CHARGED
}
```

SLUB 堆（`mm/slub.rs`）提供 `kmalloc-16..2048` 共 8 档缓存，超过 2 KiB 的请求直接交给 Buddy，空的 Slab 立即归还。用户私有页、CoW 页和工作空间的 CAS 数据页都带 `PG_ZERO_ON_FREE` 标志：引用计数归零、归还之前，先用标量指令清零整页 4096 字节（每页多花约 325 周期），下一个使用者因此读不到旧内容。

### 3.2 混合分页与大页拆分

`mm/vmm/{x86_64,sv39}` 为两种架构实现语义相同的 4 KiB / 2 MiB 混合分页。下面分别说明 TLB 标签管理、Sv39 的软件脏位和大页拆分。

**每核 TLB 标签表。** 每个核单独记录哪个地址空间正占用哪个 PCID/ASID 槽。这张表 `PER_CPU_TLB_SLOTS[MAX_CPUS]` 只在本核关中断时读写，不与其他核共享，早期跨核共享数组带来的读写撕裂和缓存行争用因此消失。切换地址空间时能否免刷 TLB，由槽位代次 `INVAL_GEN[4096]` 和全局代次 `GLOBAL_TLB_GEN` 判断。

**RISC-V 的 ASID 位宽。** 硬件可能只实现少于 12 位的 ASID（例如 9 位）。如果仍按 12 位分配，截断后两个进程可能拿到同一个 ASID，甚至与内核的 ASID 0 重合。分配器因此把范围收缩到 `1..=vmm::max_hw_pcid()`；硬件掩码或截断后的 `hw_asid` 为 0 时，不再尝试免刷，直接刷新整个 TLB。

**Sv39 的软件脏位。** 为了让 `msync` 能跟踪脏页，Sv39 上可写的用户页初始设 `PTE_D = 0`。任务跨核迁移后可能出现这样的情况：远端核已经在内存里把 `PTE_D` 置 1，本核 TLB 却还缓存着旧条目，于是写入再次触发 `scause = 15`。

`try_handle_sv39_ad_fault` 先确认权限合法、内存中的 PTE 已满足要求，再执行 `sfence.vma va` 并返回 `Fixed`。为防止同一故障反复出现，`PerCpu` 中留有一个单槽守卫，记录最近一次的 `(sepc, va, scause)`，在 `switch_cr3` 时清零；同一三元组连续命中两次，就转交普通异常路径处理。

**大页拆分。** 进程首次写入只读的 2 MiB 共享模板时，内核先拆分映射。`AddressSpace::split_cow_2m_with_quota` 用 512 个 4 KiB 的只读映射替换原来的大页映射，数据仍在原处。接下来，内核才为要写的那一页创建私有副本。用户态缺页和内核 `uaccess` 写入都走这条路径。拆分分五步进行（图 3-1）。

![2 MiB 大页拆分为 512 个 4 KiB 页的五个步骤，以及只读程序页的逻辑与物理记账](./images/hugepage-cow-split.svg)

```text
Step 1 [配额预扣]: 分配页表帧前先核验模板 VMA 常驻上限并预扣 1 页 VM 配额
                   （#PF 路径调用 try_charge_vm_from_pf(1)。首次预扣失败且仍有退费在途时，拆分函数返回 Retry。uaccess 路径可阻塞等待预扣结果。）
Step 2 [属性迁移]: 获取 VMM_LOCK 与 1 个已清零的 Buddy 帧作为新 4 KiB 叶子页表（x86 PT / Sv39 L0）；
                   提取原 2 MiB 物理基址与权限（x86 迁移 PDE bit 12 PAT 至 PTE bit 7；Sv39 保留 R/X/U/A），
                   强制剥离 WRITABLE 与 GLOBAL。
Step 3 [填充 512 项]: 写入 512 条指向连续 4 KiB 帧的只读 PTE，这时 512 项均只读，继续共享原物理帧。
Step 4 [原子发布]: Release 屏障后原子替换原 2 MiB 目录项，并广播 512 页范围 TLB Shootdown。
Step 5 [回滚与私有化]: Step 2–4 或重遍历遇 LockContended/OOM 时立即调用 release_vm(1) 退还配额；
                   成功后进入标准 4 KiB CoW 路径，仅拷贝被写入的 1 页。
```

### 3.3 两级内存配额

一个工具可以通过两条途径消耗内存：分配虚拟内存（匿名页、CoW 页），或者往工作空间写文件。如果两条途径分开记账，工具就能在两边各用满一份限额，总占用超出预算。所以 `mm/address_space.rs` 与 `agent/quota.rs` 把两者记在同一本账上。

两级内存配额由 `SandboxMemAccount` 实现，结构类似 cgroup v2 的层次内存控制 [9]：会话（`Session`）一本父账本，会话中的每次工具调用（`ToolCall`）各一本子账本。子账本的上限不能超过父账本，用户态只能调低上限，不能调高。各层用原子操作增减用量，延迟退费队列另有锁保护。

```rust
pub struct SandboxMemAccount {
    account_id: u32,
    parent: Option<Arc<SandboxMemAccount>>, // None = Session 父账本, Some = ToolCall 子账本
    quota_pages: AtomicU32,                 // 硬上限页数（用户态仅允许单调收紧）
    used_pages: AtomicU32,                  // 统一总占用 = vm_pages + wt_mem_pages
    peak_pages: AtomicU32,                  // 生命周期峰值占用（供 72B ExecutionReceipt 采集）
    vm_pages: AtomicU32,                    // 匿名页、CoW 页、大页拆分产生的页与 mmap 页计数
    wt_mem_pages: AtomicU32,                // 工作空间写缓冲与历史去重页计数
    quota_hits: AtomicU64,                  // 超限拦截次数（写入审计环）
}
```

扣费按 `child -> parent` 的顺序进行：先扣子账本，再扣父账本；父账本不够时，子账本刚扣的部分立即退回。只有各级扣费都成功，才更新本层的峰值 `peak_pages`。举个例子：会话上限 8 页，A、B 两次调用各自上限 6 页（`Session=8 / A=6 / B=6`）。A 已占 5 页、B 已占 3 页时，B 再申请 1 页，子账本通过，父账本却拒绝。回滚后 B 仍是 3 页、会话仍是 8 页；等 A 释放 1 页，B 重试即可成功。

```rust
fn try_charge_common_inner(&self, pages: u32, record_hit: bool) -> Result<(), ()> {
    if pages == 0 {
        return Ok(());
    }
    buddy::try_drain_deferred_ref_releases_nonblocking();
    Self::try_drain_deferred_vm_refunds_nonblocking();
    let next_self = self.try_charge_self_only(pages, record_hit)?;
    if let Some(ref parent) = self.parent
        && parent.try_charge_common_inner(pages, record_hit).is_err()
    {
        self.rollback_used_self_only(pages);
        if record_hit {
            self.quota_hits.fetch_add(1, Ordering::AcqRel);
        }
        return Err(());
    }
    self.peak_pages.fetch_max(next_self, Ordering::AcqRel);
    Ok(())
}
```

再看 A 释放的那 1 页。页帧释放后，退费可能还没记到会话账上。如果 B 恰在这时重试，内核怎样区分“配额确已用完”和“有一笔退费还没入账”？

缺页处理持有 `AddressSpace` 锁或 `VMM_LOCK` 时，中断已关闭。即使锁序允许，也不能一直等 `BUDDY`（L13）或 `ACCOUNT_REGISTRY`（L14）。因此内核只尝试 `try_lock`，遇到争用就把退费留到锁外处理。最后一个账本引用也要在锁外释放。

第一级队列 `buddy::DEFERRED_REF_RELEASES` 处理延迟释放的页帧引用，第二级队列 `DEFERRED_VM_REFUNDS` 有 512 个槽，处理跨账本退费。两级在途计数分别记作 $R_1$ 和 $R_2$。从进入队列到退费入账，两个计数不能同时为零。我们把这个条件记作 $I_{\text{pending}}$：

$$
I_{\text{pending}}\,: \quad \forall t \in [t_{\text{enqueue}},\, t_{\text{refund\_committed}}),\quad R_1(t) + R_2(t) \ge 1
$$

维持这个不变量靠操作顺序。从一阶交给二阶时，先执行 `R2.fetch_add(1, SeqCst)` 并入队，再执行 `R1.fetch_sub(1, SeqCst)`；二阶排空时，`release_vm` 先从 `used_pages` 中减去页数，然后才减 $R_2$。

缺页时，若首次预扣失败且 $R_1 + R_2 > 0$，说明还有退费在途。预扣函数返回 `RetryDeferredDrain`。缺页处理程序释放地址空间锁后，仍保持关中断，以非阻塞方式尝试处理延迟退费，然后重试（图 3-2）。

![两级延迟退费的交接顺序：先增 R2，后减 R1](./images/deferred-refund-ipending.svg)

### 3.4 只读程序页共享

多个工具并发启动时，常常反复加载同一个程序，例如 `/bin/sh.elf` 或 `/bin/bench_concurrent.elf`。如果每次加载都复制一份代码页，四个实例就要占四份物理内存。`kernel/src/mm/elf_cache.rs` 让这些实例共享同一组只读页，共享边界的划定参考了 VMware ESX 的页面共享 [5] 和 SOCK [6]。

共享范围有意收得很窄。只有来自只读 InitRD（`fs_type == "initrd" && ino != 0`）、页对齐、完整覆盖 4 KiB 且权限为 `R` 或 `RX` 的整页才进入缓存；栈、可写数据段、BSS、不完整的尾页，以及可变工作空间里的程序都保持私有。缓存最多 512 帧（2 MiB），以 `(image_generation, object_id, page_offset, permissions)` 为键，按 LRU 优先淘汰没有活跃映射的条目，锁序固定为 `AddressSpace -> ELF_CACHE -> BUDDY`。

共享只节省物理页帧，各执行域仍按独占一份计算逻辑用量。这样，共享与否不会改变该域加载程序所需的配额。以 `/bin/bench_concurrent.elf` 为例，`x86_64` 上有 $H=25$ 个整页可共享，开关缓存时运行成功所需的最低配额均为 39 页。`RISC-V 64` 上有 $H=17$ 个，两种设置下的最低配额均为 31 页。探针用 `options(nostack)` 汇编编写，避免 `fork` 后写栈触发 CoW 干扰结果。

省下的内存随并发数增长。交互会话中，协调程序与 $N$ 个并发工作进程共享同一组 $H = 25$ 帧，$N=4$ 时净省 **100 个物理帧**（400 KiB）；缓存元数据占 3,072 B，即 1 页。冷启动测试中，首个协调程序由内核直启路径加载、未绑定用户态 `execve` 的 `initrd` inode 身份，因此首轮仅由 $N$ 个 `execve` 工作子进程互相共享只读代码帧，净省 75 帧。

### 3.5 文件映射与可睡眠缺页

`SYS_MMAP_FILE (206)`、`SYS_MUNMAP (11)` 与 `SYS_MSYNC (26)` 支持 `MAP_SHARED` 文件映射：内核把页缓存中的物理帧钉住，直接装入进程页表，不做复制；磁盘 DMA 仍经 32 KiB 中转缓冲区。单个 ext4 文件的映射上限为 2 MiB，全局最多钉住 256 个不同的块（1 MiB），工作空间内的文件只允许私有映射。

同一个文件可能被映射两次，一次可写、一次可执行，借此绕过 `W^X`。`open_and_pin_mmap_info` 在一把锁内检查同一 Inode 的全部 VMA，拒绝这种组合。

文件缺页可能要等 AHCI DMA 读盘，而持有 `AddressSpace` 自旋锁时不能睡眠。`handle_file_page_in` 因此分三步：短暂持锁做快照，放锁读盘，再重新持锁核对快照是否仍然有效。重新拿到锁后，内核先看这段地址的映射是否仍与快照一致。若映射已撤销或被替换，就释放本次取得的页帧引用并返回 `Denied`。若映射仍有效，但页表项已经填好，就释放这次多取得的引用，直接返回成功：

```rust
// handle_file_page_in 节选：已在锁外取得共享页，重新持锁核验映射
let mut as_guard = as_lock.lock();
if !meta_matches(&as_guard) {
    drop(as_guard);
    crate::fs::page_cache::unpin_mmap_block(dev_id, phys_blk, false);
    return Err(FilePfError::Denied("file VMA removed or replaced concurrently"));
}
if vmm::walk_va_in(as_guard.pml4_phys, VirtAddr::new(page_va)).mapped {
    drop(as_guard);
    crate::fs::page_cache::unpin_mmap_block(dev_id, phys_blk, false);
    return Ok(());
}
if as_guard.resident_pages >= MAX_USER_RESIDENT_PAGES {
    drop(as_guard);
    crate::fs::page_cache::unpin_mmap_block(dev_id, phys_blk, false);
    return Err(FilePfError::Denied("resident page quota exceeded on file mmap"));
}
// 通过检查后再预扣配额、安装映射，失败时退费并解除钉扎
```

## 第 4 章 CPU 记账与调度

### 4.1 两阶段跨核栈交接

多核抢占切换有一个时序问题：如果栈指针还没离开旧任务的栈，旧任务就被放回就绪队列，另一个核可能立刻取走它，两个核会同时使用同一块 16 KiB 内核栈。`kernel/src/sched/` 参考 Linux 的 `finish_task_switch`，把交接分成两个阶段（图 4-1）。

切换前，当前核持有 `SCHED` 锁，把旧任务标为 `TaskState::Switching`，将待处理信息写入本核 `PerCpu` 的槽位。调用汇编例程 `switch_context` 切栈时，这把锁始终由当前核持有。等到在新栈上运行，当前核才读出槽位，把旧任务放回就绪队列或标为 `Exited`，随后释放 `SCHED` 锁，在锁外发送 `IPI_RESCHED`。

![两阶段栈交接、两层调度与跨域优先级继承](./images/sched-two-phase-stride-eevdf-pip.svg)

### 4.2 执行域 on-CPU 记账

回执里的 `cpu_cycles`（Shell 显示为 `cycles`）记录执行域从创建到关闭经过的时间，阻塞等待也算在内。要知道进程实际占用了多少 CPU，可以通过 `DOMAIN_OP_STATS_V1 (11)` 读取 `DomainCpuStats.runtime_cycles`（`on_cpu_cyc`）。这份带版本号的统计结构占 56 字节，原有回执仍占 72 字节：

```rust
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DomainCpuStats {
    pub version: u32,               // +0x00 (4B): 版本号（当前 = 1）
    pub reserved: u32,              // +0x04 (4B): 对齐保留
    pub runtime_cycles: u64,        // +0x08 (8B): 实际 on-CPU 运行周期累计
    pub runnable_wait_cycles: u64,  // +0x10 (8B): 就绪队列等待时间累计（跨核同步时钟）
    pub context_switches: u64,      // +0x18 (8B): 域内上下文切换次数
    pub migrations: u64,            // +0x20 (8B): 跨核迁移次数
    pub cpu_weight: u32,            // +0x28 (4B): 执行域权重 w ∈ [10, 1000]（默认 100）
    pub pip_boost_events: u32,      // +0x2c (4B): 跨域 PIP 提权次数
    pub active_tasks_peak: u32,     // +0x30 (4B): 域内活跃任务数峰值
    pub flags: u32,                 // +0x34 (4B): FROZEN | ACCOUNTING_ON | HIER_SCHED | CLOCK_ANOMALY
}
const _: () = assert!(core::mem::size_of::<DomainCpuStats>() == 56);
```

时钟滴答、上下文切换、角色变更以及入域和退出路径都调用同一个结算函数 `sched::eevdf::settle_domain_runtime_ex`。它一进入就计算 `delta = now_tsc - *last_tsc` 并更新 `*last_tsc = now_tsc`，所以同一时刻先后发生的滴答和切换不会把同一段时间计两次。

**时钟倒退。** 如果 `now_tsc < *last_tsc`，函数递增 `clock_anomalies`，更新游标，本次计入 0 个周期。读取统计时可见 `CLOCK_ANOMALY` 标志。

RISC-V 上这个问题更常见：每个 hart 的 `rdcycle` 起点和速率都可能不同，两个核的读数不能直接相减。所以 VexelOS 按用途区分两种时钟。统计本核运行时间用 `arch::read_cycles()`，任务迁移或开关记账时把目标核的游标清零、重新起算；统计跨核就绪等待（在 A 核入队、在 B 核出队）和判断两个任务是否同时运行，则用全核共享的 `arch::read_sync_time()`，它在 `x86_64` 上是序列化的 `rdtsc`，在 `RISC-V 64` 上是 `rdtime`。

调度器槽位带 `generation` 代次，关域时冻结统计，供销毁前读取。作为检验，一个纯睡眠 60 ms 的域测得 `runtime_cycles / wall_cycles` 为 `0.006%–0.007%`。

### 4.3 两层调度与优先级继承

VexelOS 的每个进程只有一个线程，下文统一称进程。如果调度器把所有进程放在一起平分 CPU（下文称平铺调度），执行域 A 有 1 个进程、B 有 8 个进程时，A 只能得到约 $1/9 \approx 11.1\%$。要让 A 和 B 各得一半，就得先在执行域之间分配，再在域内分配，这是 Resource Containers [1] 提出的思路。

VexelOS 的外层用 Stride 调度在执行域之间按权重分配，内层用 EEVDF 在域内挑选进程。调度策略（RR、MLFQ、EEVDF）以及平铺与分层两种模式都可以在运行时切换，方便做对照实验。

**外层：执行域之间的 Stride 调度 [2, 3]。** 每个执行域有一个固定权重 $w \in [10, 1000]$（由 `DOMAIN_OP_SET_CPU_WEIGHT` 设定）、一个虚拟行程 `pass` 和一个跨时间片的余数 `pass_rem`。域运行 $\Delta\,\text{cycles}$ 后，行程按下式推进（比例常数 $K = 6000$）：

$$
\Delta\,\text{pass} = \left\lfloor \frac{\Delta\,\text{cycles} \cdot K + \text{pass\_rem}}{w} \right\rfloor
$$

域内每个进程实际用掉的 CPU 周期，都按上式折算成行程增量，累加到同一个 `pass` 上。B 即使从 1 个进程增加到 8 个，权重 $w_B$ 也不变。若两个域持续竞争 CPU，且都有足够的并行度用满各自的份额，稳态下就有 $\text{CPU}_A / w_A \approx \text{CPU}_B / w_B$。

一个域休眠时，其他域的 `pass` 仍在增长。若醒来的域行程落后太多，调度器就可能连续选中它。为此，`clamp_domain_wakeup_pass` 只在它的 `pass` 低于其他活跃域的最小值时，才把它调到这个最小值。在确定性轨迹测试中，唤醒后的 20 个时间片里，两个域各得 10 个。

多核同时选域时，正在运行的域先预支一笔 `reserved_pass_delta`，`pick_next_domain` 按 `(effective_pass, pass, idx)` 选最小者，切走时再冲销没用完的部分。并行度不足的域（如 4 核上单进程域与八进程域并存）用不满的核会借给仍有可运行进程的域，不会空转。

**内层：域内的 EEVDF [4]。** 域内调度分两步。先用平均虚拟时钟 $V$ 判断哪些任务有资格运行，再从中选出虚拟截止期最早的任务。这里用定长槽位表保存任务，省去了红黑树和 Linux 的逐实体负载跟踪（PELT）。计算全用整数，`VTIME_SCALE = 1024`，基准权重为 1024，除法余数由 `vtime_rem` 保留。下式中，$\mathcal{R}$ 表示参与计算的任务集合，$v_i$ 和 $w_i$ 分别是任务的虚拟运行时间和权重，$\mathit{ve}_i$ 和 $\mathit{vd}_i$ 分别表示它何时有资格运行、何时到达虚拟截止期：

$$
V = v_0 + \left\lfloor \frac{\sum_{i \in \mathcal{R}} w_i (v_i - v_0)}{\sum_{i \in \mathcal{R}} w_i} \right\rfloor, \qquad v_0 = \min_{i \in \mathcal{R}}\, v_i, \qquad \mathit{vd}_i = \mathit{ve}_i + \left\lfloor \frac{\text{slice}_i \cdot 1024 \cdot 1024}{w_i} \right\rfloor
$$

任务阻塞时保留有界的滞后量 $\text{lag}_i = \text{clamp}(V - v_i,\, [-\text{vslice}_i, +\text{vslice}_i])$；当且仅当 $\mathit{ve}_i \le V$ 时，任务才有资格被选中。任务角色 `AgentRole` 分三级：Coordinator（权重 9548）、Worker（1024）与 IdleGc（15，在 MLFQ 下固定为 Q3），用户态只能把角色往下调。

**跨域优先级继承（PIP）[10]。** 两层调度带来一个新问题：高优先级任务可能在等一把锁，而持锁者属于另一个执行域，正排在别的域后面。`kernel/src/sched/pip.rs` 沿等待链传递优先级。若等待者的优先级更高，调度器就提高持锁者的有效优先级 `effective_prio`，并为受提升的普通任务调整 EEVDF 虚拟时间，使它立即有资格运行。跨域等待还有一条独立规则。即使两者优先级相同，调度器也可以给普通调度类的持锁者设置 `pip_domain_bypass`，让它暂时越过域间选择。**这期间用掉的 CPU 仍记在持锁者自己的域上。**

插入等待边之前，代码沿 `owner -> waiting_on` 做有界的环路检测（上界 `MAX_TASKS + 1`），发现环就返回 `Deadlock`。解锁时按仍在等待的任务重算优先级，重新启用 PIP 时沿等待链做有界的不动点迭代。以下节选展示普通任务获得优先级捐赠后的调整。

```rust
// sched/mod.rs · sync_pip_fair_boost_locked 节选
let avg_v = self.update_avg_vruntime_locked();
let Some(t) = self.tasks.get_mut(&tid) else { return; };
if t.is_rt_band() { return; }
if t.effective_prio > t.base_prio {
    let donor_weight = if t.effective_prio >= PRIO_COORDINATOR {
        weight_for_nice(AgentRole::Coordinator.nice())
    } else {
        weight_for_nice(AgentRole::Worker.nice())
    };
    let new_weight = t.base_weight.max(donor_weight);
    if t.weight != new_weight {
        t.weight = new_weight;
        t.vtime_rem = 0;
    }
    t.vruntime = t.vruntime.min(avg_v);
    t.eligible_time = t.vruntime;
    let boost_slice = t.slice_ticks.min(AgentRole::Coordinator.slice_ticks());
    t.vdeadline = t.eligible_time.saturating_add(calc_vslice(boost_slice, t.weight));
    // 省略 MLFQ 队列调整及解锁后的恢复分支
}
```

### 4.4 控制台输入等待协议

交互线程发现没有输入、准备休眠，与此同时键盘或串口中断恰好写入了一个字符。如果中断在线程登记为等待者之前就检查了等待者，这次唤醒就会丢失。`kernel/src/sched/wait.rs` 用 Dekker 式的 `SeqCst` 协议排除这个窗口：消费者先写 `INPUT_WAITER_TID`，再复查输入缓冲；生产者先把字符入队，再以 `SeqCst` 读取 `INPUT_WAITER_TID` 并唤醒。两边都是先写后读，至少有一方能看到对方的写入。

```rust
// 消费者侧（持有 SCHED 锁，关中断）
INPUT_WAITER_TID.store(cur_tid, Ordering::SeqCst);
if has_input() {
    let _ = INPUT_WAITER_TID.compare_exchange(
        cur_tid, NO_TID_SENTINEL, Ordering::SeqCst, Ordering::Relaxed,
    );
    SCHED.unlock_raw();
    None
} else {
    let wake_tick = pit::ticks().saturating_add(ticks);
    sched.prepare_fair_block_locked(cur_tid);
    if let Some(t) = sched.tasks.get_mut(&cur_tid) {
        t.state = TaskState::Sleeping { wake_tick };
    }
    sched.sleepers.push((cur_tid, wake_tick));
    switch_locked(sched_ptr, SchedReason::Block, false, false, 0);
    Some(cur_tid)
}
```

## 第 5 章 文件系统与工作空间

持久化数据存放在 ext4 子集中，工具的修改则先写入内存中的工作空间。本章依次介绍这两层，以及合并回主树时的冲突检查。

### 5.1 VFS、页缓存与 ext4 恢复

VFS 维护四个挂载点：`/`（只读 InitRD）、`/proc`（内核状态）、`/mnt/ext4`（可读写的 `ext4` 子集）与 `/wt`（内存中的工作空间）。

页缓存 `fs/page_cache.rs` 是一张 1024 桶的静态开放寻址哈希表，不做堆分配。**生产内核默认容量为 512 页（2 MiB）**，页帧按需向 Buddy 申请，占满时为 512 MiB 内存的 0.4%。正在做 I/O、写日志或被 `mmap` 钉住的块分别由 `io_pinned`、`wal_pinned` 与 `mmap_pinned` 保护，不会被淘汰；淘汰策略可在 LRU 与 Clock 之间在线切换。§8.6 的 LRU/Clock 微基准使用另一个独立的 16 页实例，与生产缓存无关。

`fs/ext4/` 实现了 ext4 的一个子集：深度最多 5 层的 Extent 树和 JBD2 物理块日志。为了控制范围，`metadata_csum`、`64bit`、`dir_index`、`orphan_file`、`flex_bg` 等特性都关闭，也没有实现延迟分配、htree 目录和扩展属性。它写出的磁盘镜像可以直接用宿主机的 `e2fsck -fn` 检查。

所有元数据修改都包在 `Ext4TxGuard` 事务里，按 `data=ordered` 的顺序落盘。挂载时的日志恢复（`fs/ext4/jbd2.rs`）分两趟：第一趟找出所有完整提交的事务，同时收集撤销记录；第二趟按序重放，但跳过被同一或更晚事务撤销的块，否则旧日志会覆盖一个已被释放、又被重新使用的块。

还有两个细节。事务序号只有 32 位，会回绕，所以比较时用有符号差值 `seq_le(txn.seq, rev_seq)`。如果某个数据块的前 4 字节恰好等于日志魔数 `JBD2_MAGIC`（`0xC03B3998`），写日志时会先把这 4 字节清零并做转义标记，重放时再写回去，即下面代码中的 `escaped` 分支：

```rust
// Pass 2: 重放已提交事务至目标 ext4 磁盘块
for txn in &committed_txns {
    for &(data_jblk, target_blk, escaped) in &txn.writes {
        if let Some(&rev_seq) = revoke_map.get(&target_blk) && seq_le(txn.seq, rev_seq) {
            continue; // 撤销判定：跳过被同一或更晚事务撤销的旧块
        }
        let src_phys = self.jbd2.journal_blocks[data_jblk as usize];
        let mut payload = vec![0u8; BLOCK_SIZE_4K];
        self.read_block(src_phys, &mut payload)?;
        if escaped {
            put_be32(&mut payload, 0, JBD2_MAGIC); // 还原首 4 字节魔数
        }
        page_cache::write_block(self.dev_id, &self.dev, target_blk, &payload).map_err(VfsError::from)?;
        replayed_blks += 1;
    }
}
```

崩溃一致性用软件故障注入检验，测试方法借鉴了 ALICE 对崩溃前后块写重排与部分写入的系统化分析 [15]。`FaultInjectBlockDevice` 是一个覆盖在内存上的块设备，它记录两笔特制 `ext4` 事务产生的块写序列（40 次写、12 次刷盘），再在每个可能的位置模拟掉电，共 **65 个软件块层故障场景**。其中 41 种在整块写的边界上模拟掉电，包括第一次写入前和最后一次写入后。另 24 种模拟写到一个块的中途掉电。一个块含多个 512 B 的扇区，掉电前只写完了其中一部分。

每个场景截断后丢弃缓存、重新挂载，文件系统都恢复到三个合法状态之一（图 5-1）：S0（两笔事务都未生效）出现 24 次，S1（事务 1 已提交）32 次，S2（事务 2 已提交）9 次。其间日志重放 26 次（`jbd2_replays=26`），部分写回退 4 次（`torn_rollbacks=4`），`corruptions=0`。重挂载检查的是内存覆盖设备上的状态；此外，宿主机还对 QEMU 使用的磁盘镜像运行 `e2fsck -fn`，退出码均为 0。

![ext4 + JBD2 两趟日志恢复与掉电场景收敛到的三个合法状态](./images/jbd2-recovery-and-slotgen.svg)

### 5.2 内存态工作空间的定位与边界

工作空间是工具修改文件的地方。`kernel/src/fs/workspace/`（8 个文件，4,185 物理行 / 3,779 SLOC）实现了一个只存在于内存中的覆盖层，挂载在 `/wt`，建在 ext4 之上。它没有自己的磁盘格式，系统重启后内容清空。

工作空间的分层视图与 OverlayFS 类似 [18]，内容寻址的版本历史借鉴 Venti 的去重思想 [14]，隔离试错与延迟可见提交的语义则与 Speculator 一脉相承 [13]（图 5-2）。下面五点说明这套设计能做什么、不能做什么：

1. **去重以整文件为单位。** 每个文件按全部内容计算 SHA-256（纯 32 位整数实现），数据存放在 4 KiB 物理页中。两个不同的大文件即使有某一页完全相同，也不会共享这一页。
2. **基线快照有条数上限。** 创建分支时，`capture_base_sources` 扫描宿主目录，记下三路合并的起点。`Source` 类条目超过 512 个时，它返回 `Err(CheckoutError::LimitExceeded)`（系统调用返回 `ENOSPC`），而不是悄悄截断，以免漏记的文件在合并时被误判。
3. **历史记录有上限。** 每个工作空间最多保存 64 次提交、512 个差异和 2,048 页数据。只写文件、不提交也不回退的稳态写入期间，`unique_cas_pages()` 直接返回缓存值，不再扫描全部历史；提交、派生、回退和裁剪历史时仍需维护缓存。
4. **回退后须重新核对版本，丢弃后须重新取得句柄。** `rewind` 推进分支版本号 `branch_gen` 和文件版本下界 `file_gen_floor`，并清空 `file_gens`。此时仍可使用原分支，但带旧版本号的 `DOMAIN_OP_APPLY_IF_GEN` 等操作会返回 `ECONFLICT`。`discard` 则递增槽位的 14 位代次 `generation`，再使用旧句柄就会得到 `ESTALE`。
5. **合并不是跨文件的原子事务。** `apply_checkout_checked` 在 `APPLY_LOCK` 下先做文件级三路冲突预检，通过后逐个操作经 `ext4/JBD2` 落盘。写盘出错时，它用事先保存在内存中的旧内容（上限 4 MiB）尽力回退；但若中途掉电，已写入的文件不会整体撤销。

![内存工作空间（fs/workspace）与两条内存消耗途径共用的两级内存配额](./images/workspace-isolation-arch.svg)

### 5.3 路径策略与整文件 SHA-256 CAS

路径策略在 `policy.rs` 中。它先规范化路径：折叠 `.` 和连续的 `/`，拒绝 `..` 与 NUL。然后逐个路径分量分类，优先级为 `Hidden > Secret > Cache > Local > Source`，一旦落入较高的类别就不会再降级。

敏感路径包括 `.ssh`、`.gnupg`、`.aws`、`.kube`、`.docker` 等目录，以及 `.env`、`*.pem`、`*.key`、`credentials*` 等文件名；`.env.example`、`.env.sample`、`.env.template`、`.env.dist` 这类公开模板放行。读取敏感路径时返回 `EACCES` 并写入审计环。因为每个分量都要检查，`cache/.env` 这样把凭据藏在普通目录下的写法同样会被拒绝。

内容寻址存储在 `cas.rs` 中，借鉴 Venti 的内容哈希去重思想 [14]，采用纯 32 位整数实现的 FIPS 180-4 SHA-256 [20]。哈希在获取 `CAS_STORE`（L12）锁之前就算好；持锁时查重，命中就增加引用计数，未命中就插入新对象；重复的物理页等释放锁之后再清零归还，这样每页约 325 周期的清零与 `BUDDY` 锁争用不会落在 `CAS_STORE` 的关中断持锁区间里：

```rust
pub(super) fn put_write_buffer(mut wb: WriteBuffer) -> Result<CasBlobRef, CheckoutError> {
    let hash = wb.sha256(); // 锁外纯 32 位整型 SHA-256（无 FP/SIMD）
    let (size, page_count) = (wb.size, wb.pages.len());
    let pages = core::mem::take(&mut wb.pages);
    wb.size = 0;

    let dup_pages = {
        let mut store = CAS_STORE.lock();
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
        free_pages_outside_lock(dups); // CAS_STORE (L12) 锁外归还 Buddy 并执行 Zero-on-Free
    }
    Ok(CasBlobRef { hash, size, page_count })
}
```

### 5.4 扁平清单与历史页数缓存

如果每次提交只记录相对上一版的差异，查找一个路径就要沿提交链逐层回溯，深度为 $D$ 时代价是 $O(D \cdot \log N)$。`history.rs` 的做法是每次提交保存一份完整的不可变清单 `Manifest`，目录改名用单层重定向表记录。运行时查找路径最多看两层：当前未提交的修改 `dirty`，以及最新提交的清单 `head_manifest`。

配额计算需要知道历史中一共引用了多少不同的页。`CommitHistory` 在每个改变时间线的操作里同步更新 `cached_history_unique_pages`，稳态写入时 `unique_cas_pages()` 直接返回这个缓存值。在 Exp B 中，全量扫描因此从 2,048 次降到 0，耗时缩短 79.13%（§8.2）。

```rust
#[derive(Clone)]
pub(super) struct Manifest {
    pub(super) entries: BTreeMap<String, TreeEntry>, // 相对路径 -> 不可变条目（克隆仅增 refcount）
    pub(super) redirects: BTreeMap<String, String>,  // 单层复合目录重命名映射 (new_dir -> base_origin)
}
```

### 5.5 53 位文件标识与变更围栏

工作空间为每个文件合成一个 53 位的无符号标识，位域布局见下表。取 53 位且高位恒为 0，是为了供宿主侧导出 JSON 回执或跨语言解析时无损保持整数精度：IEEE 754 双精度浮点数能精确表示所有 53 位无符号整数。各字段如下：

| 位区间 | 字段 | 含义 |
| :--- | :--- | :--- |
| `0–29` | `Inode` | 层内合成编号 |
| `30–31` | `IdSpace` | `0=Base`（宿主基线）、`1=Upper`（当前脏层）、`2=Frozen`（历史提交层） |
| `32–45` | `Generation` | 14 位槽位代次。`create` 读取当前代次，`discard` 将其递增并跳过 0。再使用旧句柄时返回 `ESTALE` |
| `46–52` | `Slot` | 7 位，索引 64 槽工作空间注册表（0 为无效哨兵） |
| `53–63` | 保留 | 恒为 0 |

**变更围栏。** 变更围栏是一种基于分支创建纪元的失效检查。读取 Cache 类文件时，分支默认访问底层目录。若目录中的文件后来被改写，分支就可能读到创建时还不存在的新内容。为识别这种变化，`note_host_path_change` 以 `SeqCst` 递增全局 `CHANGE_EPOCH`，把路径记入可容纳 1024 项的 `HOST_CHANGE_LOG`，淘汰旧记录时更新 `HOST_CHANGE_EVICTED_FLOOR`。读取时，内核取这条路径、各级父目录的变更纪元与淘汰下界中的最大值。若它达到或超过分支创建时记录的围栏纪元，就返回 `NotFound`（`ENOENT`，`-2`）。`demo agent` 中，旧分支看不到更新后的 `cache/app.o`，新分支可以读取。分支销毁后再用旧句柄才返回 `ESTALE (-116)`。

**工作空间配额。** 每个工作空间只有一本总账 `WorkspaceQuotaLedger`，始终满足 `charged_pages == history.unique_cas_pages() + dirty.dirty_pages()`。把这本账转交给另一个账本之前，先确认目标账本扣费成功，以免目标账本已经超限、这笔费用却没有记上。

### 5.6 文件级三路合并与故障边界

内核控制台的 `wt apply <name>` 和用户态 Shell 的 `wt merge <name>` 都调用 `merge.rs` 中的 `apply_checkout`。它在 `APPLY_LOCK` 下先确认目标宿主文件没有活跃的 `mmap`（否则返回 `EBUSY`），然后对每个文件比较三个版本的 `(size, mode, SHA-256)`：分支起点 **Base**、分支修改 **Ours**、宿主现状 **Theirs**。裁决规则如下：

| Base | Ours | Theirs | 裁决语义 | 执行动作 |
| :---: | :---: | :---: | :--- | :--- |
| $B$ | $O$（修改） | $T = B$ | 宿主未变，安全修改 | 写入 $O$ 至 ext4 并回读校验 SHA-256 |
| $\varnothing$ | $O$（新增） | $\varnothing$ | 无冲突新建 | 创建父目录并写入 $O$ |
| $B$ | $\varnothing$（删除） | $T = B$ | 宿主未变，安全删除 | 调用 `vfs::unlink` 删除 |
| $B$ 或 $\varnothing$ | $O$ | $T = O$ | 同内容幂等收敛 | 标记 `already_converged`，跳过重复落盘 |
| $B$ | $\varnothing$ | $\varnothing$ | 双删幂等收敛 | 直接计入已应用 |
| $B$ / $\varnothing$ | $O$ / $\varnothing$ | $T \neq B \land T \neq O$ | 并发修改冲突 | 拒绝落盘，返回 `ECONFLICT (-117)` 并记审计环 |

预检通过后，`apply_checkout_checked` 先把将被覆盖的内容读入内存，保存在 `BeforeImage` 中。旧内容超过 4 MiB 就拒绝合并。随后，内核通过 `ext4/JBD2` 逐项写盘。如果写到第 $k$ 个文件时发生 I/O 错误，内核会尝试按逆序删除新建的文件，并写回保存的旧内容。若中途掉电，内存中的备份也会丢失。此时 `ext4/JBD2` 能维护单个文件的元数据一致性，却无法把整批文件一起退回合并前的版本。测试后，`e2fsck -fn` 的退出码为 0。

协调程序可以把同一基线派生出的几个分支登记为一个竞争组（`First-Commit-Wins`）：组内第一个合并成功的分支胜出，其余兄弟分支作废，交给后台的 `wt-trash-gc`（`IdleGc` 角色）异步回收。

## 第 6 章 执行域

前几章分别介绍了调度、两级内存配额和工作空间。本章把它们放到一起，说明执行域怎样创建、运行时受哪些限制、关闭时怎样回收，最后跟踪一条 Shell 命令的完整路径。

### 6.1 状态机、路径路由、进程回收与回执

执行域的实现在 `kernel/src/agent/domain.rs`。全局注册表 `DOMAIN_REGISTRY` 是静态分配的：最多 64 个执行域，每个域最多 64 个成员进程，另有 256 个槽位记录待回收的进程（图 6-1）。

![执行域的资源隔离、调度与关域回收结构](./images/execution-domain-arch.svg)

**创建：四步完成，失败逆序撤销。** 执行域的生命周期是 `Creating -> Active -> Closing -> Draining -> Closed`（图 6-2）。创建由守卫对象 `DomainCreateTx` 分四步完成：

1. 在注册表中预留一个处于 `Creating` 状态的槽位；
2. 取得分支的独占写租约，同一分支的第二个写者得到 `EBUSY`；
3. 派生 `ToolCall` 子账本，并把分支中已有的工作空间页按净额转到子账本名下；
4. 在调度器中分配执行域槽。

以上四步以绑定分支并设置工具配额为例。四步都成功后，内核才把域设为 `Active`。如果 64 个槽位都已占用，第一步就会失败。若中途失败，守卫按 4 → 3 → 2 → 1 的顺序撤销已经完成的操作。释放调度槽、恢复账本和释放写租约都在 `DOMAIN_REGISTRY` 锁外进行。最后，内核持锁清空 `Creating` 槽，放锁后再释放取出的账本引用。

![执行域的五个状态、创建失败的逆序撤销与跨核回收残留进程](./images/domain-lifecycle-orphan-reap.svg)

**运行：路径按进程路由。** 进程入域后便绑定一个 `BranchContext`（`agent/branch.rs`），此后不能自行解除绑定。调用 `fork` 时，子进程继承这份绑定。调用 `execve` 或 `fexecve` 更换程序映像后，原进程仍受这份绑定约束。`route_posix_path` 在内核中把进程看到的普通路径映射到它所在分支的工作空间；访问主代码树或兄弟分支会被拒绝，并递增 `sec_denies`。

域内进程只能按路径直接执行只读的 `/bin/*.elf`。直接对外部程序调用 `SYS_EXECVE` 会返回 `EACCES`。要执行外部程序，协调程序须先打开文件，再把文件描述符交给子进程调用 `SYS_FEXECVE`（§7.3）。

**关闭：先封口，再回收。** `close_and_reap_domain` 先短暂持有 `DOMAIN_REGISTRY`，把域置为 `Closing`。从这一刻起，域内进程再 `fork` 出的子进程会被直接记入 `reaping_pids[256]` 并标记终止。放开注册表锁后，内核请求终止仍在运行的成员，并用 `IPI_RESCHED` 通知相关的核重新调度。随后，内核对这些成员和 `reaping_pids` 中的进程逐个调用 `sched::join(pid)`，等它们离开 CPU。只要名单里还有待处理的进程，就再检查一轮。

进入 `Draining` 后，内核排空延迟释放和退费队列，把保留的工作空间页按净额转回父账本，并释放写租约。随后，内核核对分支差异，冻结 56 字节的 `DomainCpuStats`，把域置为 `Closed`，返回 72 字节的 `ExecutionReceipt`。回执结构如下：

```rust
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExecutionReceipt {
    pub domain_id: u64,      // +0x00 (8B): 执行域 ID
    pub branch_id: u64,      // +0x08 (8B): 绑定的工作空间 ID
    pub exit_code: i64,      // +0x10 (8B): 域根进程退出码（强杀 -9，OOM -12）
    pub flags: u32,          // +0x18 (4B): OOM|ABORT|CONFLICT_LOST|COMMIT|REAPED|EXITED
    pub files_created: u32,  // +0x1c (4B): 新增文件数
    pub files_modified: u32, // +0x20 (4B): 修改文件数
    pub files_deleted: u32,  // +0x24 (4B): 删除文件数
    pub peak_pages: u64,     // +0x28 (8B): VM + Workspace 峰值页数
    pub cpu_cycles: u64,     // +0x30 (8B): 墙钟耗时（实际 on-CPU 见 DomainCpuStats）
    pub sec_denies: u32,     // +0x38 (4B): 越权与凭据拦截次数
    pub orphans_reaped: u32, // +0x3c (4B): 关域回收的残留子孙数
    pub branch_gen: u64,     // +0x40 (8B): 关联分支最终版本纪元
}
const _: () = assert!(core::mem::size_of::<ExecutionReceipt>() == 72);
```

### 6.2 乐观并发控制、能力模式与审计环

除了执行域本身，还有三种机制约束工具能做什么。

- **乐观并发控制（OCC）[12]。** 写入前先读取版本号，写入时若版本已变就拒绝。`DOMAIN_OP_GET_GEN` 读取版本，`DOMAIN_OP_WRITE_IF_GEN` 和 `DOMAIN_OP_APPLY_IF_GEN` 做条件写入与合并。内核用 256 槽 `HostGenTable` 跟踪主树变更。版本变化时返回 `ECONFLICT (-117)`；`First-Commit-Wins` 裁决建立在它之上。
- **能力模式子集（`user/cap.rs`）。** 参考 Capsicum [11]。进程调用 `SYS_CAP_ENTER (203)` 后不能再退出能力模式：此后打开全局路径返回 `ECAPMODE (-94)`，前台 TTY 也被剥离。`SYS_CAP_DERIVE (200)` 只能派生权限更窄的能力，`SYS_CAP_REVOKE (201)` 级联吊销；能力 FD 可以经 IPC 传递并用于 epoll。目前没有实现 `openat(dirfd)` 和 `pdfork`。
- **64 槽安全审计环。** 所有拒绝事件都写入一个 64 槽的静态环形缓冲，释放锁后再递增所属域的 `sec_denies`；`audit` 命令和 `F4` 面板从这里读取。

### 6.3 受限域单端点网络隔离（CAP_NET）

网络隔离针对的是数据外泄。进入能力模式后，`SYS_NET_RESOLVE` 被禁用，工具无法借 DNS 查询带出数据，只能凭 `CAP_NET` 能力连接事先授权的一个 `IP:Port`。授权令牌被 `SYS_CAP_REVOKE` 吊销后，内核在 20 tick（200 ms）内唤醒阻塞在读写上的进程并返回 `-EACCES`，同时发送 `RST`、释放 TCP 槽位。

支撑这一隔离的是 `kernel/src/net/` 中内置的精简 L2–L4 协议栈：Ethernet、ARP、IPv4、ICMP、UDP/DHCP、DNS，以及只支持主动连接的 16 槽 TCP 状态机（遵循 RFC 9293、RFC 6528 与 RFC 8439 [20]）。它没有拥塞控制，也不做 IP 分片重组。TCP 初始序号在 `TCP_TABLE` 锁外从纯整数实现的 ChaCha20 随机数发生器（`SYS_GETRANDOM = 223`）采样；多核收发由支持 PIP 的 `NET_POLL_LOCK` 保护。

### 6.4 一次 `domrun` 的完整路径

下面跟踪两条 Shell 命令，看一次工具调用怎样从用户态进入内核、再回到用户态。准备步骤与 README 中的示例相同：先执行 `wt create fix_bug /mnt/ext4/var`、`wt write fix_bug patch.rs fn_fix_v1` 和 `wt commit fix_bug`。准备好 `fix_bug` 后，依次运行下面两条 `domrun` 命令。两次调用只换了文件名。第一次应读到 `patch.rs` 中的 `fn_fix_v1`，第二次应在打开 `.env` 时收到 `EACCES`。

```text
vexel-sh> domrun fix_bug 256 cat patch.rs   # 场景 A：合法读取工作空间文件
vexel-sh> domrun fix_bug 256 cat .env       # 场景 B：读取凭据被内核路径策略拒绝
```

1. **Shell 请求创建执行域。** `/bin/sh.elf`（解析代码在 `user/src/bin/sh/wt_dom.rs`）不使用堆，在栈帧中解析出三个参数：分支 `fix_bug`、内存上限 256 KiB（64 页）和命令 `cat`，然后通过 `SYS_AGENT_DOMAIN(DOMAIN_OP_CREATE)` 进入内核。内核按 §6.1 的四步建域：预留槽位、取得 `fix_bug` 的写租约、派生 64 页的子账本、分配默认权重 100 的调度槽。之后域进入 `Active` 状态。
2. **子进程入域。** Shell 调用 `SYS_FORK`，子进程调用 `DOMAIN_OP_ENTER` 绑定 `BranchContext(fix_bug)`，并失去前台 TTY。`cat` 是 `/bin/sh.elf` 的内建命令，入域的子进程直接执行它；独立的外部程序则通过 `SYS_EXECVE`（限 `/bin/*.elf`）或协调程序委托的 `SYS_FEXECVE` 加载；其中来自只读 InitRD 的程序，其只读代码页由 `mm::elf_cache` 共享。
3. **调度与路径检查。** 在四核配置下，调度器先选域再选进程，`settle_domain_runtime_ex` 把它实际运行的周期记入 `DomainCpuStats`。场景 A 调用 `SYS_OPEN("patch.rs")`，`route_posix_path` 把路径映射到 `/wt/fix_bug/patch.rs`，在两层视图中找到对应的 CAS 页，输出 `fn_fix_v1`。场景 B 打开 `.env`，`policy::classify_path` 判定它是凭据文件，于是写入 `AUDIT_RING`、递增 `sec_denies`，返回 `-13 (EACCES)`。
4. **关闭与回执。** 子进程退出后，Shell 调用 `DOMAIN_OP_CLOSE`。内核按 §6.1 的顺序封口、清理残留进程、排空退费队列，把保留的工作空间页转回父账本并释放写租约，随后冻结 56 字节的 `DomainCpuStats` 并返回 72 字节的 `ExecutionReceipt`。Shell 随后打印的 `[receipt]` 行就来自这两份记录。

## 第 7 章 用户态与观测面板

### 7.1 38 项系统调用与双架构约定

两种架构提供同样的 38 个系统调用。`x86_64` 用 `SYSCALL` 进入内核，用 `SYSRET` 返回用户态。`RISC-V 64` 对应的两条指令是 `ecall` 和 `sret`。`uaccess` 检查每个用户指针都落在合法的用户地址空间内；`RISC-V 64` 只在拷贝期间短暂置 `sstatus.SUM=1`，拷完立即清零。大块读写按 4 KiB 分段经栈中转，峰值栈占用不超出 16 KiB 的内核栈。

| 约定维度 | `x86_64`（`SYSCALL / SYSRET`） | `RISC-V 64`（`ecall / sret`） |
| :--- | :--- | :--- |
| 系统调用号 / 返回值 | `rax` / `rax`（负值为 `-errno`） | `a7` (`x17`) / `a0` (`x10`) |
| 6 个参数寄存器 | `rdi`, `rsi`, `rdx`, `r10`, `r8`, `r9` | `a0`–`a5` (`x10`–`x15`) |
| 返回 PC 与标志 | `rcx` (RIP), `r11` (RFLAGS), `FMASK` 清 `IF` | `sepc`（内核 `+4` 跳过 `ecall`）, `sstatus.SPIE/SPP` |
| 内核栈切换 | `swapgs` → `gs:[0x08]` / `gs:[0x00]` | `csrrw tp, sscratch, tp` → `0x08(tp)`，入口清 `sscratch=0` |

| 功能分组 | 系统调用号与名称 | 数量 |
| :--- | :--- | :---: |
| 文件与 I/O | `READ (0)`、`WRITE (1)`、`OPEN (2)`、`CLOSE (3)`、`STAT (4)`、`PIPE (22)`、`DUP2 (33)`、`UNLINK (87)` | 8 |
| 内存映射 | `MMAP_ANON (9)`、`MUNMAP (11)`、`MSYNC (26)`、`MMAP_FILE (206)` | 4 |
| 进程与随机 | `YIELD (24)`、`SLEEP (35)`、`GETPID (39)`、`FORK (57)`、`EXECVE (59)`、`EXIT (60)`、`WAITPID (61)`、`FEXECVE (205)`、`GETRANDOM (223)` | 9 |
| 能力与沙箱 | `CAP_DERIVE (200)`、`CAP_REVOKE (201)`、`CAP_RIGHTS (202)`、`CAP_ENTER (203)`、`SANDBOX_CTL (204)` | 5 |
| 工作空间与执行域 | `WT_CREATE (210)`、`WT_CTL (211)`、`AGENT_DOMAIN (212)` | 3 |
| 网络 | `NET_CONNECT (220)`、`NET_RESOLVE (221)`、`NET_INFO (222)` | 3 |
| IPC 与事件 | `IPC_PAIR (230)`、`IPC_SEND (231)`、`IPC_RECV (232)`、`EPOLL_CREATE (233)`、`EPOLL_CTL (234)`、`EPOLL_WAIT (235)` | 6 |

### 7.2 9 个静态 ELF 与交互式 Shell

`user/src/` 为 `x86_64` 和 `riscv64imac` 各交叉编译出 9 个静态 `ET_EXEC` ELF64 程序：`/bin/sh.elf`、`bench_concurrent.elf`、`contract_demo.elf`、`agent_demo.elf`、`swarm_demo.elf`、`mmap_demo.elf`、`net_demo.elf`、`bench_syscall.elf` 和 `hello.elf`。各段按 4 KiB 边界分开，`verify-iso` 与 `verify-iso-rv64` 检查它们都满足页级 `W^X`，且不含浮点或向量指令。

`/bin/sh.elf` 不使用堆。行缓冲、参数表、4 KiB 读缓冲和 8 KiB 长行缓冲都放在栈帧或静态区；静态缓冲由 RAII 守卫 `StaticBufGuard` 借出，守卫放在循环外，每次迭代不必重复获取。

Shell 按文件大小从 256、512、1024、2048 B 和 4 KiB 五档中选取读缓冲。文件不超过 2048 B 时，选能容纳整个文件的最小一档，内核可从 SLUB 分配中转缓冲。更大的文件统一按 4 KiB 分块读取。`wc_fd` 读完后把行数、词数和字节数一起输出。Exp A 的对照结果见 §8.2。

### 7.3 外部标准 C 程序验证（`sbase cmp`）

38 个系统调用、ELF64 加载器和执行域，能否支持一个不是为 VexelOS 写的程序？`examples/external-c-cmp/` 用未经修改、以 MIT 许可发布的 **`suckless sbase 0.1`** 中的 `cmp` 来检验（`cmp.c` 82 行，`arg.h` 65 行 [17]），全程不改动内核与 InitRD。

适配代码只有四部分：最小汇编入口 `crt0_{x86_64,riscv64}.S`、系统调用头文件 `vexel_sys.h`、最小 C 适配层 `vexel_libc_min.c` 和 `domain_runner.c`。两种架构分别用 `gcc + ld` 与 `riscv64-elf-gcc + ld` 编译为页级 `W^X`、不含浮点指令的静态 ELF64。

适配层封装 `SYS_OPEN`、`READ`、`WRITE`、`CLOSE` 和 `EXIT`。`domain_runner.c` 还用 `fork` 在配额为 256 KiB 的域内运行程序，检查直接执行是否按外部程序委托执行规则返回 `EACCES`，以及协调程序委托的 `SYS_FEXECVE` 能否成功。稳态下，空闲页帧数、SLUB 活跃对象数和逻辑记账页数的前后差值均为 0。清理后，`wt status` 中的 `Branches`、`CAS`、`MemTier`、`Trash` 四项均为零。

这个例子也演示了外部程序委托执行规则。把 `cmp.elf` 放进 `/mnt/ext4/` 后，域内进程直接 `SYS_EXECVE(/mnt/ext4/cmp.elf)` 会被拒绝，返回 `EACCES (-13)`；协调程序以 `O_RDONLY | O_EXEC` 打开文件，再经 `SYS_FEXECVE (205)` 委托，程序才在 256 KiB 配额的执行域内运行。

| 架构 | 工具链与静态检查 | 5 组测试输入（直接调用 + 域内委托调用） | 隔离与测后核验 |
| :--- | :--- | :--- | :--- |
| `x86_64` | `gcc + ld`，`18,328 B`，`W^X=ok`，0 XMM/x87 | **9 次直接调用**（9 次退出码均与宿主机 `cmp` 一致；5 次 `-s` 调用均无输出，另 4 次均含预期的诊断信息）+ **5 次域内 `SYS_FEXECVE` 调用**（峰值 `15` 页） | 直接执行返回 `EACCES (-13)`；稳态三项差值为 0，`wt status` 四项为零；`e2fsck=0` |
| `riscv64` | `riscv64-elf-gcc + ld`，`14,648 B`，`W^X=ok`，0 FP/V | **9 次直接调用**（9 次退出码均与宿主机 `cmp` 一致；5 次 `-s` 调用均无输出，另 4 次均含预期的诊断信息）+ **5 次域内 `SYS_FEXECVE` 调用**（峰值 `14` 页） | 直接执行返回 `EACCES (-13)`；稳态三项差值为 0，`wt status` 四项为零；`e2fsck=0` |

### 7.4 四面板实时观测界面

`kernel/src/hud/` 提供四个图形观测面板，按 `F1`–`F4` 打开，约每秒刷新 5 次，按 `Esc`/`F5`/`q` 退出并归还临时缓冲。每一帧先按锁序从各子系统拷贝快照、释放锁，再获取 `CONSOLE` 锁，在开中断（`IF=1`）的状态下绘制并提交脏矩形，所以观测本身不会长时间关中断。各面板内容如下：

- **`F1:Memory`**：Buddy Order 0–10 柱图、SLUB 占用、逻辑配额与物理唯一帧的分开计数、`ELF-ROCache` 省帧，以及 `PG_ZERO_ON_FREE` 与 `2M->4K` 拆分计数。
- **`F2:VMM/PT`**：按空格切换 2 MiB 大页演示，展示 `x86_64` 四级或 `RISC-V 64` Sv39 三级页表遍历与内核 VMA。
- **`F3:Sched/PIP`**：4 核负载、执行域 CPU 份额表（`Domain CPU Share`）和用同步时钟绘制的甘特图。按 `1/2/3` 切换调度策略；按 `P` 运行一个 20 tick 的三任务优先级反转测试（场景取自 1997 年火星探路者号的优先级反转问题），开启 PIP 后等待时间从 22 tick 降到 2 tick。
- **`F4:FS/Audit`**：四个挂载点、页缓存命中率和占用量（图中 `9/512 pages` 表示 512 页中已用 9 页，按 `C` 切换 LRU/Clock）、工作空间 CAS 去重和 64 槽安全审计环。

![F1 Memory HUD：Buddy、SLUB、逻辑与物理记账、ELF 只读页共享](./images/hud-f1-memory.png)

![F2 VMM/PT HUD：4K 与 2M 混合页表遍历及内核 VMA](./images/hud-f2-vmm.png)

![F3 Sched/PIP HUD：4 核负载、执行域份额、甘特图与 PIP 对比（22 tick 降至 2 tick）](./images/hud-f3-sched-pip.png)

![F4 FS/Audit HUD：512 页缓存（9/512）、四个挂载点、CAS 去重与安全审计环](./images/hud-f4-fs-audit.png)

## 第 8 章 实验评估

本章回答三个问题：两层调度在什么条件下有效、代价是什么；各项存储与内存优化的实际效果如何；系统长时间运行后资源能否回到原位。完整数据表见 `docs/BENCHMARKS.md`。

### 8.1 实验方法

除特别说明，性能数字都在同一台 32 核 Linux 宿主机上串行测得：QEMU 8.2.2 配合 KVM（`-M q35 -enable-kvm -cpu host`，OVMF），客户机 512 MiB 内存、1 或 4 个 vCPU，数据盘是 AHCI 接口的 `ext4` 镜像。被测代码为提交 **`3e2eccbd`**，默认 512 页缓存。微基准、消融实验 G1–G5 和 65 场景掉电测试使用 256 MiB、4 个 vCPU。每组实验前记录宿主机负载，结束后用 `e2fsck -fn` 检查磁盘镜像。

各评估项与复现入口的对应关系如下：Exp A/B/D 由客户机内 `/bin/bench_concurrent.elf` 的 `exp-a`、`exp-b`、`exp-d` 子命令运行，Exp C1–C3 由内核控制台命令 `bench-exp-c` 运行；Exp E2–E4 是 `scripts/run-exp-e.sh` 的 `--exp e2`、`--exp e3`、`--exp e4` 三项扩展评估，负载分布事先由 `scripts/extract_tracelab_dist.py --verify-static` 离线校验；微基准与 G1–G5 由 `make bench` 采集。

- **负载。** Exp E2 和 Exp E3 都按真实工具调用的统计分布生成读请求，再在测试文件上执行，不是真实会话的回放。E2 的一组负载取自公开数据集 UW SyFi TraceLab v0.0.2（CC BY 4.0）[16]，按每批读取次数的分布生成。另一组取自开源编程助手 Pi 的 20 个本地会话（配置记为 `pi`），既考虑每批读取次数，也考虑批内重复读（160 批、841 次文件读，其中 68 批含重复读，共 132 次重复读）。E3 使用后一份分布。
- **架构。** `RISC-V 64` 运行在 QEMU 软件模拟（TCG）上，只用来验证功能、安全边界和资源回收，不与 `x86_64` KVM 比较耗时，也不据此下性能结论。
- **配对与两类变化率口径。** 对照实验按偶数轮 `A→B`、奇数轮 `B→A` 交替运行。标有“配对”字样的列（Exp E2）先对每一对计算 `100 × (实验 / 基线 − 1)` 再取中位数；标有“中位变化”的列（Exp A、Exp B、Exp D）为两组中位数的相对变化 `100 × (med_实验 / med_基线 − 1)`。负值表示耗时缩短，正值表示耗时延长。例如，表中 1C Pi、$W=1$ 的 `-43.5%` 是先算出 30 对运行各自的变化率，再取中位数。若直接拿表中的 `60.27M` 和 `119.75M` 相除，得到的是另一种统计量。

| 实验套件 | 拓扑与规模 | 观测指标 |
| :--- | :--- | :--- |
| **Exp A / B** | 1C & 4C 512 MiB KVM，各 30 对 ABBA | 读次数、中位与 P95 周期、历史重扫次数 |
| **Exp C1–C3** | 1C & 4C 512 MiB KVM，30 对 + 120 样本 | 记账开销、域份额偏差、吞吐变化、PIP 尾延迟 |
| **Exp D** | 1C & 4C 512 MiB KVM，30 对 × 4 并发（960 批） | 净省帧数（$H=25$）、5 段拆分、PIT 桶、配额阈值 |
| **Exp E2** | 512 页缓存同负载 472 条（440 KVM + 32 RV64 TCG） | 前台 `a_elapsed`/`a_p95`、`both_elapsed`、`switches_a` |
| **Exp E3** | 1C 100 轮（84,100 ops）+ 4C 20 轮 + RV64 5 轮 | 稳态漂移与四项资源计数差值 |
| **Exp E4** 并行候选核验 | `x86_64` KVM + `riscv64` TCG（2 正向 + 2 对抗 + 1 故障注入） | 隔离试错、正确选择、无残留进程与故障检出 |
| **微基准与 G1–G5** | 4C 256 MiB KVM（`make bench`） | 分页、调度、G1–G5 内部对照与 65 场景掉电 |

### 8.2 读缓冲与历史页数缓存

Exp A 比较读普通文件时固定 256 B 读缓冲与最大 4 KiB 的自适应读缓冲（表中沿用 `4 KiB` 这一模式名；读 1 MiB 文件时每次请求 4 KiB，读 512 B 文件时每次请求 512 B），Exp B 比较工作空间历史页数缓存的开与关，两者各跑 30 对 ABBA。

Exp A 的 240 行记录都满足 `reads_total == reads_ctrl + reads_data`。其中 `reads_ctrl` 取自控制样本 `echo ok` 的 `ctrl_reads` 字段，均为 2；读 1 MiB 文件的理论载荷读次数是 4,096（256 B 缓冲）和 256（4 KiB 缓冲），多出的 1 次是探测文件末尾。Exp B 中，缓存把稳态全量重扫从 2,048 次降到 0，结果与慢速参考算法的差值为 0。

| 实验与拓扑（512 MiB KVM，30 对） | 读次数 / 全扫变化 | 基线（256 B / OFF）中位 / P95 | 优化（4 KiB / ON）中位 / P95 | 中位变化（倍率） | P95 变化 |
| :--- | :--- | ---: | ---: | ---: | ---: |
| **Exp A** 1C `1 MiB` | `4,099 → 259`（data `4,097 → 257`） | `26.04M / 26.24M` | `4.08M / 4.19M` | **`-84.32%` (6.38×)** | **`-84.03%`** |
| **Exp A** 1C `512 B` | `5 → 4`（data `3 → 2`） | `80,625 / 85,925` | `80,038 / 83,400` | `-0.73%` (1.01×) | **`-2.94%`** |
| **Exp A** 4C `1 MiB` | `4,099 → 259`（data `4,097 → 257`） | `26.49M / 27.59M` | `4.50M / 5.64M` | **`-83.02%` (5.89×)** | **`-79.55%`** |
| **Exp A** 4C `512 B` | `5 → 4`（PIT 100 Hz 节拍量化） | `806k / 24.44M` | `4.53M / 24.91M` | `+461.20%` | `+1.94%` |
| **Exp B** 1C 历史缓存 | 稳态全扫 `2,048 → 0` | `45.19M / 45.42M` | `9.43M / 9.52M` | **`-79.13%` (4.79×)** | **`-79.05%`** |
| **Exp B** 4C 历史缓存 | 稳态全扫 `2,048 → 0` | `45.54M / 46.67M` | `9.63M / 9.98M` | **`-78.85%` (4.73×)** | **`-78.61%`** |

小文件的两行需要分开读。`1C 512 B` 一行是缓冲开关的单因素对照，P95 从 `85,925` 降到 `83,400` 周期（`-2.94%`）。

四核读 512 B 文件时，中位耗时增加了 461.20%。这里测的是整条 `fork + exec + waitpid` 路径。较快的样本用时不到 1 ms，跨核唤醒若遇上 100 Hz 时钟的节拍边界，等待就可能接近 10 ms（约 25M 周期）。两组 P95 分别为 `24.44M` 和 `24.91M` 周期，读这行数据时要把调度等待也算进去。

### 8.3 执行域记账、公平调度与 PIP

Exp C 检验 CPU 记账和两层调度：C1 测记账本身的开销，C2 测域间份额，C3 测跨域锁链上 PIP 的尾延迟。对照基线都在同一内核中运行。

| 子实验与拓扑（512 MiB KVM） | 对照基线 | 实验组结果 | 结论 |
| :--- | :--- | :--- | :--- |
| **Exp C1** 记账开销（1C / 4C，30 对） | Flat OFF：`891k` / `1,241k` cyc | Flat ON：`897k` / `1,252k` cyc | 中位开销 **`+0.6%`** / **`+0.8%`** |
| **Exp C2** `1C A1/B8` `100:100` | Flat EEVDF：A 占 `11.0%` | Hier Stride+EEVDF：A 占 **`49.9%`** | 理论 `50.0%`（偏差 `0.1 pp`），吞吐变化 `0.0%` |
| **Exp C2** `1C A1/B8` `100:300` | Flat EEVDF：A 占 `11.0%` | Hier Stride+EEVDF：A 占 **`25.0%`** | 理论 `25.0%`（偏差 `0.0 pp`），吞吐变化 `0.0%` |
| **Exp C2** `4C A1/B8` `100:100` | Flat EEVDF：A 占 `10.4%` | Hier Stride+EEVDF：A 占 **`24.9%`** | 1:3 核工作守恒借用，吞吐变化 `0.0%` |
| **Exp C2** `4C A2/B8` `100:100` | Flat EEVDF：A 占 `19.0%` | Hier Stride+EEVDF：A 占 **`48.7%`** | 2:2 核均衡，偏差 `1.3 pp`，吞吐变化 `0.0%` |
| **Exp C3** 跨域 2 锁链 PIP（120 样本） | Flat+PIP：P95 `6,500` / `6,825` | Hier+PIP：P95 **`4,350`** / **`4,825`** | P95 变化率为 1C **`-33.0%`**、4C **`-29.3%`**。两组泄漏计数均为 0 |

四核 `A1/B8` 下 A 只得到 24.9%，这并不违背等权：A 只有一个进程，同一时刻最多占用一个核（全机的 25%），其余三个核借给了 B。A 有两个进程时，份额回到 48.7%。

### 8.4 合成读负载下的跨域干扰

Exp E2 让前台执行域 A 发出读请求，同时让后台执行域 B 用 $W$ 个工作进程制造干扰（$W=0$ 为无干扰对照），比较平铺调度与分层调度下 A 的完成时间。在提交 `3e2eccbd`（默认 512 页缓存）上共记录 472 条数据：`x86_64` KVM 的 440 条性能数据，以及 `RISC-V 64` TCG 的 32 条功能验证数据。全部运行没有失败或超时，测后 `e2fsck -fn` 退出码为 0。

图 8-1 同时给出 Exp C2 的域份额和 E2 的配对变化率。变化率以零轴为界：负值表示分层调度耗时更短，正值表示更长。下表列出 `x86_64` KVM 512 页缓存下的配对变化率汇总结果（Pi 均取 `req_a=48`，TraceLab 取 `req_a=24`；三列 `Δ` 均为逐对变化率中位数）：

![Exp C2 域间 CPU 份额与 Exp E2 配对变化率（512 页缓存，负值表示耗时缩短）](./images/bench-exp-c-e2-interference.svg)

括号外是前台完成全部请求所用时间的中位数。括号内的数值先在每次运行中计算单个请求延迟的 P95，再对各次运行取中位数。两者都以周期计。

| 负载配置 | `W` | 配对数 | 平铺总耗时（请求 P95） | 分层总耗时（请求 P95） | Δ前台耗时 | Δ请求 P95 | Δ双域耗时 | 分层较快（对） | A 的切换次数 |
| :--- | :-: | :-: | ---: | ---: | ---: | ---: | ---: | :-: | :---: |
| **1C Pi** | `0` | 30 | 34.87M (755k) | 34.91M (756k) | `+0.0%` | `+0.3%` | `+0.0%` | 13/30 | `6 → 4` |
| **1C Pi** | `1` | 30 | 119.75M (773k) | 60.27M (767k) | **`-43.5%`** | `-1.4%` | `-0.0%` | 30/30 | `11 → 7` |
| **1C Pi** | `2` | 30 | 91.54M (764k) | 59.41M (774k) | **`-36.0%`** | `+0.9%` | `-0.0%` | 30/30 | `11 → 8` |
| **1C Pi** | `4` | 30 | 81.27M (777k) | 60.57M (793k) | **`-25.2%`** | `+1.7%` | `-0.0%` | 28/30 | `11 → 8` |
| **1C TraceLab** | `1` | 10 | 79.36M (766k) | 42.59M (769k) | **`-46.2%`** | `+0.1%` | `-0.0%` | 10/10 | `8 → 6` |
| **1C TraceLab** | `2` | 10 | 57.09M (753k) | 29.93M (755k) | **`-46.2%`** | `+0.2%` | `+0.1%` | 10/10 | `8 → 6` |
| **1C TraceLab** | `4` | 10 | 57.60M (768k) | 20.07M (771k) | **`-50.8%`** | `+0.4%` | `-0.7%` | 10/10 | `8 → 6` |
| **4C Pi** | `1` | 15 | 93.27M (2.03M) | 104.57M (2.26M) | **`+12.4%`** | **`+13.2%`** | `+1.9%` | 0/15 | **`867 → 1,726`** |
| **4C Pi** | `2` | 15 | 132.12M (2.96M) | 149.38M (3.33M) | **`+13.0%`** | **`+13.7%`** | `+2.9%` | 0/15 | **`867 → 1,725`** |
| **4C Pi** | `4` | 15 | 190.43M (4.90M) | 214.76M (5.54M) | **`+12.9%`** | **`+13.3%`** | `+3.1%` | 0/15 | **`866 → 1,725`** |

**单核。** CPU 是瓶颈时，分层调度明显缩短了前台完成时间：Pi 分布下缩短 **`25.2%–43.5%`**（90 对中 88 对更快），TraceLab 分布下缩短 **`46.2%–50.8%`**（30 对全部更快）。两个域的总完成时间 `both_elapsed` 变化在 `-0.7%` 到 `+0.1%` 之间，说明前台的改善没有以总吞吐为代价。前台 P95 基本不变（`-1.4%` 到 `+1.7%`），收益主要来自就绪等待的减少，例如 Pi 分布 $W=1$ 时 `a_runnable_wait` 从 81.81M 降到 56.75M 周期。

**四核。** CPU 不再紧张，`a_runnable_wait` 只有约 `12.5M–13.1M` 周期，分层调度反而使前台完成时间延长 **`12.4%–13.0%`**，P95 延长 `13.2%–13.7%`，45 对中没有一对更快；两个域的总完成时间增加 `1.9%–3.1%`。

四核 Pi 负载下，无论后台运行 1、2 还是 4 个工作进程，分层调度下前台的上下文切换次数都接近翻倍，三档的前台运行时间 `a_runtime` 增加了 `8.07M–8.53M` 周期。

四核 Pi 组中，$W=1$ 时前台多切换了 859 次（`867 → 1,726`）。单轮 864 次 `ext4` 文件操作会争用 `Ext4Fs::inner`。跨域等锁时，持锁者可能获得 `pip_domain_bypass`。`sched/pip.rs` 在解锁时若撤回提升、启用了分层调度且本核还有就绪任务，就会请求重新调度。两项计数接近，但本轮没有逐次记录切换原因，尚无法确定其中多少次由解锁触发。

**故障注入。** 两种架构上，故意篡改文件内容的 `--neg-corrupt` 用例都被检出，退出码为 `1`；RV64 TCG 1C/4C 的 32 行全部通过功能核验。

**配置敏感性。** 默认页缓存扩容前为 **128 页**配置。在相同负载参数下（完整表见 `docs/BENCHMARKS.md` §5.2），Pi 1C 分层缩短 `64.0%–74.8%`（P95 `-64.0%`–`-40.0%`），TraceLab 1C 缩短 `47.6%–61.0%`；Pi 4C 的绝对耗时高得多，处在缓存频繁换出的区间，分层表现为 `-2.9%`–`-1.9%`（P95 `-9.5%`–`-6.4%`）。两组数据对应不同的缓存容量配置，各自单列，用来观察缓存容量对干扰模式的影响。

### 8.5 程序页共享与长期回收

在 $H=25$ 的配置下，Exp D 测量只读程序页共享（§3.4）的效果：每批启动 $N$ 个工作进程，把端到端时间 `e2e` 拆成 `create`、`exec`、`barrier`、`work`、`reclaim` 五段，960 批中五段之和都等于 `e2e`。Exp E3 反复创建和关闭执行域，检查资源是否回到原位：1C 100 轮共 `84,100` 次操作，另有 4C 20 轮和 RV64 5 轮。图 8-2 汇总了两者的趋势。

![Exp A/B 优化、Exp D 五段拆分与 Exp E3 100 轮稳定性曲线](./images/bench-exp-ad-e3-stability.svg)

| Exp D 拓扑与并发（30 对，`@ 3e2eccbd`） | 净省帧数 | `exec` 中位 (`off→on`) | `e2e` 中位 (`off→on`) | `e2e` 中位变化 | `e2e` P95 变化 | 节拍桶 `(0t/1t/2t+)` | `exec/barrier` ≥5M 尖刺 *(480 轮)* |
| :--- | :-: | :---: | :---: | ---: | ---: | :---: | :---: |
| 1C Cold/Warm $N=1$ | 25 | `72.6k→67.9k` / `72.5k→68.1k` | `114.1k→108.4k` / `113.9k→108.8k` | **`-4.93%` / `-4.46%`** | `-15.88%` / `-13.94%` | `30/0/0` | `0` |
| 1C Cold/Warm $N=2$ | 50 | `87.8k→83.3k` / `88.1k→83.2k` | `230.3k→219.1k` / `230.6k→219.5k` | **`-4.88%` / `-4.80%`** | `+10.16%` / `+3.68%` | `30/0/0` | `0` |
| 1C Cold/Warm $N=3$ | 75 | `102.9k→98.0k` / `103.3k→98.3k` | `341.9k→325.0k` / `342.9k→325.5k` | **`-4.93%` / `-5.09%`** | `-7.20%` / `-6.02%` | `30/0/0` | `0` |
| 1C Cold/Warm $N=4$ | **100** | `118.3k→114.2k` / `119.3k→114.4k` | `456.6k→431.0k` / `456.1k→432.7k` | **`-5.61%` / `-5.12%`** | `-13.87%` / `-4.81%` | `30/0/0` | `0` |
| 4C Warm $N=1\text{–}3$（零超订） | 25–75 | `212.7k→205.3k`–`503.5k→472.9k` | `422.3k→413.9k`–`1,108.7k→1,094.1k` | **`-2.00%`–`-1.32%`** | `-1.18%`–`+33.58%` | `30/0/0`–`29/1/0` | **`0`** |
| 4C Cold/Warm $N=4$（5 任务超订） | **100** | `692.4k→694.7k` / `730.9k→733.8k` | `1.59M→2.07M` / `20.60M→24.32M` | `+30.47%` / `+18.03%` | `+84.00%` / `+1.26%` | `17/11/2` / `10/19/1` | **`0`** |

**Exp D 结果与适用范围。** 单核下，开启共享使端到端中位数缩短 `4.46%–5.61%`，但 P95 有升有降（$N=2$ 时 Cold `+10.16%`、Warm `+3.68%`）。四核共测了 480 轮。`exec` 和 `barrier` 两段均未出现达到 5M 周期的尖刺（**`0 / 480`**）。这组计时没有单独测量 `elf_cache` 锁的等待时间。

当 $N=1\text{–}3$ 时，四核足以容纳所有活跃进程，360 轮测试中各组端到端耗时的中位数缩短了 `1.32%–2.12%`。当 $N=4$ 时，5 个活跃进程争用 4 个核，中位数反而增加了 `18.03%–30.47%`。尖刺集中在工作阶段 `work` 和回收阶段中等待进程退出、关闭和销毁执行域的部分 `wait_dom`，可见 100 Hz 时钟带来的单节拍波动。同一并发度下，共享可净省 **100 个物理帧**（400 KiB），缓存元数据为 3,072 B，占 1 页。

**Exp E3 长期回收结果。** `x86_64` KVM 1C 的 100 轮（`84,100` 次操作）中，前 10 轮是冷启动爬坡。从稳态窗口 `20–29` 到 `90–99`，每轮耗时 `round_elapsed` 变化 **`-0.10%`**（`78.67M → 78.60M`），批中位延迟 `batch_p50` 变化 **`+0.16%`**（`458.5k → 459.3k`）。

资源计数方面，1C 100 轮、4C 20 轮（`16,820` 次操作）和 RV64 TCG 5 轮（`4,205` 次操作）中，`buddy_free`、`slub_objs`、`logical_charged` 与 `logical_wt` 四项计数每轮差值均为 `0`，测后 `e2fsck -fn` 退出码为 0。

### 8.6 微基准与消融实验

下表是 `make bench`（4C、256 MiB、KVM、AHCI DMA）的结果。所有对照都在同一个内核内进行，G1–G5 是消融实验：每组去掉或替换一个机制，观察差别。

| 类别 / 消融组 | 对照基线与被测机制 | 本项目测量结果 |
| :--- | :--- | :--- |
| 分页与分配器 | 4K 映射 vs 2M 映射；Buddy / SLUB | 4K `17,937` cyc vs 2M `15,425` cyc（`1.16×`）；Buddy O0/O9 `63/67`；SLUB `124/124` |
| 调度与 PIP | RR / MLFQ / EEVDF；三任务优先级反转 PIP 关 vs 开 | 切换 `446/355/403`；`SemWake2Dispatch` 均值 EEVDF `4.99M`（5 轮中 4 轮即时抢占、1 轮顺延 1 tick）；PIP `22 tick → 2 tick`（`11.0×`） |
| 缓存与掉电 | 独立 16 页测试实例 LRU vs Clock；65 块层掉电 | LRU 命中率 `60.0%` vs Clock `45.0%`；65 场景 `S0=24/S1=32/S2=9`，`corruptions=0` |
| **G1** 工作空间存储 | 同内核 `ext4_full_copy`（`625.1M`）vs `workspace_cas_manifest`（`1.56M`） | 建分支快约 **400 倍**，探索期 `0` 盘写；重复负载页 `542 → 26`（`21×`）；回滚 `30.3k`（`2.7×`）；显式 `wt_apply` 另耗 `33.4 ms` |
| **G2** 路径路由 | 同内核服务线程队列（`17,659`）vs PCB `BranchContext` 直查（`5,814`） | 直查快 **3.03 倍**（P95 `7,253` cyc/op） |
| **G3** 2M 模板 | 4 Worker 独立拷贝（`2,048` 页）vs 共享 2M 模板拆分（`516` 页） | 省页 **75%**，耗时 `452.6k` vs `662.4k` cyc，`leaked=0` |
| **G4** 4 核锁链 PIP | CPU 0 锁链（15 轮）：EEVDF+QoS（`74.9M`）vs 启用 PIP（`36,700`） | 中位降约 **2,040 倍**，P95 `25.01M`（1-tick 边界） |
| **G5** 回收与安全层 | 无域残留 1 vs 域回收 0；`bare` `14.2k` vs `+cap/+fence/+occ` | 孤儿残留 `1 → 0`（`242.4k`）；`+cap` `13.9k`、`+fence` `40.9k`、`+occ` `43.1k` |

### 8.7 双架构并行候选核验

表 1-2 中的例子由 `user/src/exp_e/e4_harness.rs` 实现，复现子命令为 `bash scripts/run-exp-e.sh --exp e4`（默认 `x86_64`）。准备好两种架构的生产 ISO 后，它不需要联网。在 32 核宿主机上完整运行五种情形（包括生成测试输入和 `e2fsck -fn`），`x86_64` KVM 用时 **`8.01 s`**，`RISC-V 64` TCG 用时 **`13.98 s`**，合计约 22 秒。

两种架构上，2 个正向用例和 2 个对抗用例均输出 `VERDICT=PASS`（`rc=0`）。故障注入用例故意跳过检验、强行合并失败分支，回读文件时被检查程序发现，输出 `fault_detected=1` 与 `VERDICT=FAIL`（`rc=1`），与预期一致。正向与对抗用例中的 `mem_reconciled=1` 表示清理测试文件后工作空间页数回到初值、会话总用量至多比初值多 1 页。

| 用例参数 | 检验目标 | 审计回显关键字段 | `x86_64` KVM | `riscv64` TCG |
| :--- | :--- | :--- | :---: | :---: |
| `exp-e4`（正向默认） | A 错 B 对，仅合并 B 并核对父账本拒绝、孤儿与账本 | `merged=B parent_reject_ok=1 orphans_zero=1 mem_reconciled=1 VERDICT=PASS` | PASS (`rc=0`) | PASS (`rc=0`) |
| `--input alt_seed_99`（正向变更） | 变更输入种子，排除硬编码摘要 | `merged=B host_eq_expected=1 VERDICT=PASS` | PASS (`rc=0`) | PASS (`rc=0`) |
| `--neg-swap`（对抗） | 交换 A/B 角色与顺序，排除槽位偏置 | `merged=A host_eq_expected=1 VERDICT=PASS` | PASS (`rc=0`) | PASS (`rc=0`) |
| `--neg-both-wrong`（对抗） | 两候选均错时不污染基线 | `merged=NONE host_eq_baseline=1 VERDICT=PASS` | PASS (`rc=0`) | PASS (`rc=0`) |
| `--neg-fault-skip-check`（故障注入） | 故意跳过检验强行合并失败分支，验证后置检测 | `fault_detected=1 merged=A VERDICT=FAIL` | 预期 FAIL (`rc=1`) | 预期 FAIL (`rc=1`) |

**复现记录。** 使用附录 A 的 RISC-V 64 生产镜像在单核 TCG 上另跑三次 Exp E4，一次完成全部五项，两次分别在更换输入和默认用例中断。两次均出现 CoW 缺页超限，审计行显示 `parent_reject_ok=0`。这两次应判为实验失败。只有跳检用例预期返回 1，且须同时报告 `fault_detected=1`。

### 8.8 测量误差与复现

1. **串行运行与 ABBA 交错。** 实验串行进行，每次运行前记录宿主机的 `uptime` 负载，避免并行编译影响睿频和末级缓存。每对实验按 `A→B`、`B→A` 交替采集，成对比较时可以抵消温度和频率的缓慢漂移。
2. **序列化计时与跨核时钟分离。** 单核微计时用 `lfence; rdtsc; lfence` 防止乱序读取；跨核等待和五段时间戳都用 `read_sync_time()`。
3. **报告节拍量化。** 内核时钟节拍为 10 ms（约 `24.95M` 周期）。超订或唤醒恰好落在节拍边界时，尾延迟会被量化为 10 ms 的整数倍，所以我们同时报告中位数、P95 和节拍桶分布。

构建好生产 ISO（`make iso && make iso-rv64`）后，在仓库根目录执行以下命令即可复现。Exp A/B/C/D 需要在客户机内运行，命令见 `docs/BENCHMARKS.md` §7。

```bash
# 1. 静态核验 TraceLab v0.0.2 与 Pi 分布直方图（离线）
python3 scripts/extract_tracelab_dist.py --verify-static

# 2. 复现 512 页缓存同负载 Exp E2（Pi req_a=48 / TraceLab req_a=24）
bash scripts/run-exp-e.sh --arch x86_64 --exp e2 \
    --profile pi --smp 1 --pairs 30 --req-a 48 --file-kib-e2 64 \
    --seed 20261223
bash scripts/run-exp-e.sh --arch x86_64 --exp e2 \
    --profile pi --smp 4 --pairs 15 --req-a 48 --file-kib-e2 64 \
    --seed 20261223
bash scripts/run-exp-e.sh --arch x86_64 --exp e2 \
    --profile tracelab --smp 1 --pairs 10 --req-a 24 --file-kib-e2 64 \
    --seed 20261223

# 3. 复现 Exp E3 长期回收、双架构并行候选核验（Exp E4）与外部标准 C 程序验证
bash scripts/run-exp-e.sh --arch x86_64 --exp e3 \
    --smp 1 --rounds 100 --seed 20261223
bash scripts/run-exp-e.sh --arch x86_64 --exp e4 && \
    bash scripts/run-exp-e.sh --arch riscv64 --exp e4
make -C examples/external-c-cmp test
```

## 第 9 章 配套内核实验

并行试改同一份代码时，哪些资源可以共享，哪些必须按工具调用隔离？学生先分五题补全内核代码，再用双候选综合实验 Exp E4 检验从建域到合并的全过程。题面与评分细则见 `docs/TEACHING_MANUAL.md`。

### 9.1 五套实验设计与双架构映射

与 Pintos [7]、Nachos [8] 一样，学生要修改内核并观察运行结果。VexelOS 在主干保留参考实现，每题用 `labs/` 下的可逆补丁留出待补代码，五题共 **411 行**。`x86_64` 和 `RISC-V 64` 各自判分，每题 100 分，每种架构满分 500 分。

![五套计分实验的源码与观测入口，以及独立运行的双候选综合实验](./images/labs-teaching-closed-loop.svg)

| 实验 | 待补行数 | 实现要求与验证方法 |
| :--- | :---: | :--- |
| **Lab 1** · 共享模板 | 136 | 写入共享的 2 MiB 只读模板前预扣 1 页，拆分映射后只复制被写的 4 KiB 页。拆分失败须退费。 |
| **Lab 2** · 域调度 | 142 | 按实际运行周期记账。先按域权重选域，再选进程，使 `fork` 无法增加域权重。跨域争用 `RtMutex` 时沿等待链传递优先级。 |
| **Lab 3** · 日志恢复 | 15 | 候选试改留在 `/wt`，核验后才由 `wt apply` 逐项写入 `ext4`。挂载时，JBD2 第二趟重放须跳过已撤销的块，恢复转义的魔数。 |
| **Lab 4** · 分支隔离 | 67 | 各分支独立写入。按整文件 SHA-256 去重，在 `policy.rs` 中拦截 `.env` 和 `.ssh`，让稳态写入能在常数时间内查到历史页数。 |
| **Lab 5** · 两级配额 | 51 | 先扣工具子账本，再扣会话父账本。父级拒绝时退还预扣页。建域失败时先释放最后取得的资源，逐步撤销已完成的操作。 |

Lab 1 保留引导期的 2 MiB 映射与拆分测试，未补代码也能拿到 `L1.1` 的 20 分。Lab 3 只补 15 行，却要处理 32 位事务序号回绕。可用 `bench-crash` 核对 65 个掉电场景的恢复结果。

### 9.2 Lab 2 课堂案例：从预测到判分排障

AI 编程助手同时用一个进程检索代码（域 A）、八个进程编译（域 B）。两域等权（`100:100`）。在单核和四核上，A 各能用到全机多少 CPU？先写下预测，再看 Exp C2。

| 拓扑 | 平铺 A 份额 | 分层 A 份额 | 原理分析 |
| :--- | ---: | ---: | :--- |
| `1C A1/B8` | `11.0%` | **`49.9%`** | 调度份额按执行域而非进程数分配 |
| `4C A1/B8` | `10.4%` | **`24.9%`** | 单进程同时最多占用 1 核（25%），剩余 3 核借给 B（工作守恒） |
| `4C A2/B8` | `19.0%` | **`48.7%`** | A 有 2 个进程后可占满 2 核，接近 50% 的等权目标 |

在独立副本上应用 Lab 2 补丁并运行判分器。环路检测尚未补全时，桩代码把争用误判为 `Deadlock`，演示程序取锁失败，触发内核 panic（`3e2eccbd`，x86_64 输出节选，提示已简写）：

```text
Lab 2 | Domain CPU Accounting, Stride+EEVDF & PIP  [  0/100 FAIL]  (HUD: F3)
  [ FAIL  ] L2.1 ( 0/20) Real on-CPU domain accounting & generation isolation
            Hint: Check settle_domain_runtime_ex in kernel/src/sched/eevdf.rs
  [ FAIL  ] L2.2 ( 0/20) Single-core equal-weight A1/B8 fairness (det 100/100 + live)
            Hint: Check pick_next_domain in kernel/src/sched/eevdf.rs
  [ FAIL  ] L2.6 ( 0/10) Cross-domain RtMutex PIP inheritance, restore & zero leak
            Hint: Check wait-for cycle detection, transitive PIP propagation in kernel/src/sched/pip.rs
  QEMU exited with code 35 (expected 33): panicked at kernel/src/verify/sched_demo.rs:332:49: Deadlock
TOTAL: 0/100 (0.0%) FAIL
```

先查看 `sched_demo.rs` 第 332 行，再沿取锁路径找到 `would_create_cycle_locked`。补全 `eevdf.rs` 与 `pip.rs` 后，双架构均通过六项检查，测后 `e2fsck -fn` 退出码为 0。

```text
Lab 2 | Domain CPU Accounting, Stride+EEVDF & PIP  [100/100 PASS]  (HUD: F3)
  [ PASS  ] L2.1 (20/20) .. L2.6 (10/10)  |  Post-QEMU e2fsck -fn exit code: 0
TOTAL: 100/100 (100.0%) PASS
```

回到开头的预测。四核上，A 只有一个进程，最多用到一个核。实测 24.9% 已接近上限。若把检索拆成两个可同时运行的进程，A 的份额就能接近等权目标。

### 9.3 自动判分机制与课堂演示

`scripts/grade-labs.py` 根据串口检查点、QEMU 退出码和测后 `e2fsck -fn` 结果判分。`PASS` 表示通过，`FAIL` 附失分提示，`BLOCKED` 表示前置步骤中断，当前项无法判定。`3e2eccbd` 的参考解在两种架构上均得 500 分，五份补丁分别应用后，对应题得 20、0、0、0、0 分。

`make grade` 默认评测 `x86_64`。评测另一架构用 `python3 scripts/grade-labs.py --arch riscv64`。脚本默认检查冒烟镜像的时间戳。使用 `--no-build` 前须自行重编。`make check-solutions` 和 `python3 scripts/grade-labs.py --arch riscv64 --check-solutions` 分别在临时副本验证参考解和五份补丁。

**Exp E4 独立运行，不计分。** 两个工具在各自分支修改同一文件。一支触发会话上限（`ENOMEM`），撤销预扣后关域。另一支继续完成任务。协调程序检查内容与关域回执，确认 `orphans_zero=1`，只合并唯一合格的分支。交换角色后应改选 A，双错时应拒合。故意跳过校验时，回读应检出错误合并（§8.7）。

```bash
bash scripts/run-exp-e.sh --arch x86_64 --exp e4
bash scripts/run-exp-e.sh --arch riscv64 --exp e4
```

## 第 10 章 缺陷案例、局限与说明

本章汇总开发中修复的五个典型并发缺陷，列出系统目前的局限，并给出许可、第三方组件与参考文献。

### 10.1 并发缺陷索引

下面五个并发与一致性缺陷出现在四核压力测试、RISC-V 移植和代码审查中，现均已修复并加入回归测试。具体机制已在前文对应章节展开，这里给出索引对照：

| 缺陷 | 典型现象 | 修复机制与详述章节 | 演进记录位置 |
| :--- | :--- | :--- | :--- |
| 1. 刷页活锁与从核漏刷 | 四核并发 `mmap` 或大页拆分偶发卡死，从核漏刷页表 | 自旋锁等锁循环轮询刷页；从核 `SeqCst` 对齐 `tlb_ack_seq` 后发布 `online`（§2.3） | `EVOLUTION.md` §3 缺陷 2 |
| 2. Sv39 陈旧脏位与 ASID 别名 | RV64 任务迁移后偶发 `scause=15`；9 位硬件截断 ASID 冲突 | `try_handle_sv39_ad_fault` 与单槽守卫；每核 TLB 表并收缩 ASID 至 `max_hw_pcid()`（§3.2） | `EVOLUTION.md` §1 阶段 5 加固 |
| 3. 紧配额下误报 `ENOMEM` | 两级延迟队列交接瞬间 $R_1+R_2=0$，他核缺页误判满配额 | 交接改为先增 $R_2$ 再减 $R_1$。缺页时先尝试预扣 1 页；若首次预扣失败且仍有退费在途（$R_1+R_2>0$），拆分函数就返回 `Retry`，由调用方在锁外尝试处理退费后重试（§3.3） | `EVOLUTION.md` §3 缺陷 1 |
| 4. 共享中断线误断 `e1000` | QEMU `virt` 卸载同线设备时误关 PLIC 线，网卡失联 | 32 项 `PCI_IRQ_CHAIN` 跟踪设备，先置自身 `INTx Disable`，无同线设备才关控制器线（§2.4） | `EVOLUTION.md` §1 阶段 5 加固 |
| 5. 配额探针的栈写偏差 | `fork` 子进程在 `execve` 前写栈触发 CoW，导致共享前后阈值差 1 页 | 双架构 `options(nostack)` 汇编探针 `fork_enter_exec_probe`，开关缓存时运行成功所需的最低配额一致（39 页 / 31 页，§3.4） | `EVOLUTION.md` §3 缺陷 7 |

### 10.2 局限与后续工作

1. **存储与工作空间。** `ext4` 子集不含延迟分配（`delalloc`）、`htree` 与扩展属性（`xattr`）。工作空间只在内存中，重启后清空。多文件合并逐个操作落盘，出错时用最多 4 MiB 的内存旧内容补偿；后续实现跨文件掉电原子性，可采用基于临时暂存目录与提交标记清单的两阶段落盘机制。
2. **多核扩展。** 14 级锁序目前靠人工审查。我们计划用编译选项在测试版本中启用检查，让每个核用位图记录当前持锁层级，发现逆序加锁就触发断言。

   §8.4 的四核 Pi 负载在有后台干扰时改用分层调度，前台耗时延长了 `12.4%–13.0%`。下一步计划记录锁等待时间，并试验一条更严格的抢占规则。撤回 `pip_domain_bypass` 时，只有本核就绪队首的任务优先级更高，或它属于另一个 `effective_pass` 更小的域，才触发抢占。其他备选方案包括为每个核设置就绪队列，以减轻全局 `SCHED` 锁的争用。此外，还可细分文件系统锁，并用无节拍定时器替代固定的 100 Hz 节拍。
3. **能力模型与验证范围。** 能力模式没有 `openat(dirfd)` 与 `pdfork`；TCP/IP 没有拥塞控制和 IP 分片。`RISC-V 64` 已在 QEMU TCG 的单核和四核配置上验证。与弱内存序（RVWMO）有关的行为还需在 RV64 开发板上检验。
4. **VMware 尚未实机验证。** 仓库提供了 `x86_64` 生产 ISO 的 VMware 配置与验证指南（[docs/VMWARE_CHECKLIST.md](./VMWARE_CHECKLIST.md)），当前双架构版本的实机验证尚未执行。

### 10.3 许可、第三方组件与 AI 使用说明

- **开源协议与第三方组件。** 代码与脚本采用 MIT License，文档与插图采用 CC BY-SA 4.0。第三方组件包括 Limine v9.6.7、Spleen 8×16、`limine 0.5.0`、`bitflags 2.13.2`、UW SyFi TraceLab v0.0.2（CC BY 4.0）与 `suckless sbase 0.1`（MIT）。清单与上游许可证全文见 [docs/THIRD_PARTY.md](./THIRD_PARTY.md)，并随生产 ISO 打包在 `/notices/` 中；工作空间设计参考的开源项目见参考文献 [18]。
- **AI 辅助开发。** 选题、架构边界、锁序和发布决策由参赛团队负责；`Antigravity Agent (Gemini)` 辅助编码与文档整理，ChatGPT Astra 参与文档审校与 PDF 核验，改动经过跨模型只读代码审查、三类自动化检查和团队人工复核。完整记录见 [docs/AI_USAGE.md](./AI_USAGE.md)。

### 10.4 参考文献

1. Banga, G., Druschel, P., & Mogul, J. C. *Resource Containers: A New Facility for Resource Management in Server Systems*. USENIX OSDI '99, 1999, pp. 45–58.
2. Waldspurger, C. A., & Weihl, W. E. *Lottery Scheduling: Flexible Proportional-Share Resource Management*. USENIX OSDI '94, 1994, pp. 1–11.
3. Waldspurger, C. A., & Weihl, W. E. *Stride Scheduling: Deterministic Proportional-Share Resource Management*. MIT/LCS/TM-528, 1995.
4. Stoica, I., & Abdel-Wahab, H. *Earliest Eligible Virtual Deadline First*. Old Dominion University TR-95-22, 1995.
5. Waldspurger, C. A. *Memory Resource Management in VMware ESX Server*. USENIX OSDI '02, 2002, pp. 181–194.
6. Oakes, E., et al. *SOCK: Rapid Task Provisioning with Serverless-Optimized Containers*. USENIX ATC '18, 2018, pp. 57–70.
7. Pfaff, B., Romano, A., & Back, G. *The Pintos Instructional Operating System Kernel*. ACM SIGCSE '09, 2009, pp. 453–457.
8. Christopher, W. A., Procter, S. J., & Anderson, T. E. *The Nachos Instructional Operating System*. UC Berkeley UCB/CSD-93-739, 1993.
9. The Linux Kernel Development Community. *Control Group v2 (cgroup v2) Documentation*. https://docs.kernel.org/admin-guide/cgroup-v2.html.
10. Sha, L., Rajkumar, R., & Lehoczky, J. P. *Priority Inheritance Protocols: An Approach to Real-Time Synchronization*. IEEE Trans. Computers, 1990, 39(9): 1175–1185.
11. Watson, R. N. M., Anderson, J., Laurie, B., & Kennaway, K. *Capsicum: Practical Capabilities for UNIX*. USENIX Security '10, 2010, pp. 29–46.
12. Kung, H. T., & Robinson, J. T. *On Optimistic Methods for Concurrency Control*. ACM TODS, 1981, 6(2): 213–226.
13. Nightingale, E. B., Chen, P. M., & Flinn, J. *Speculative Execution in a Distributed File System (Speculator)*. ACM SOSP '05, 2005, pp. 191–205.
14. Quinlan, S., & Dorward, S. *Venti: A New Approach to Archival Storage*. USENIX FAST '02, 2002.
15. Pillai, T. S., et al. *All File Systems Are Not Created Equal (ALICE)*. USENIX OSDI '14, 2014, pp. 433–448.
16. UW SyFi Lab. *TraceLab v0.0.2: Coding Agent Tool-Call Trace Dataset* (CC BY 4.0). https://github.com/uw-syfi/TraceLab/releases/tag/v0.0.2.
17. suckless.org. *sbase 0.1: Portable UNIX Tools (`cmp.c`, `arg.h`)* (MIT License). https://dl.suckless.org/sbase/sbase-0.1.tar.gz.
18. `stencil-hq/ovnfs` (MIT License) & `Ephemeral-AI-Lab/layerfs`; Linux OverlayFS Documentation (https://docs.kernel.org/filesystems/overlayfs.html).
19. Intel Corp. *Intel 64 and IA-32 Architectures SDM*; RISC-V International. *RISC-V Privileged Architecture (Sv39 & RVWMO)*.
20. SATA-IO *AHCI 1.3.1*; Intel *8254x GbE Controller SDM*; NIST *FIPS PUB 180-4 (SHA-256)*; IETF *RFC 9293*, *RFC 6528*, *RFC 8439*.

## 附录 A 构建基线与复现指纹

### A.1 工具链与 ISO 指纹

内核源码、用户态程序与实验数据以锁定代码提交 `3e2eccbd` 为准。下表给出 4 份 ISO 的字节数与 SHA-256 指纹；`verify-iso` 和 `verify-iso-rv64` 会把镜像中的许可文本与仓库中的对应文件逐字节比对。

- **代码仓库**：`https://gitlab.eduxiji.net/T2026102699913644/project3331746-427838.git`
- **锁定代码提交**：`3e2eccbd02a0a5f2d30a0f16e1a94654ae466ab2`（短 SHA `3e2eccbd`）
- **工具链与依赖**：Rust Edition 2024（`nightly-2026-12-08`，`cargo build --locked`），唯一直接外部 Crate 依赖 `limine 0.5.0`（传递依赖 `bitflags 2.13.2`），引导器 Limine `v9.6.7-binary`。四份镜像编译时均无警告，并通过 9/9 静态 `W^X` 与无浮点/SIMD 检查。

| 镜像文件 | 字节数 | SHA-256 |
| :--- | ---: | :--- |
| `build/vexel-os.iso` | `17,041,408` | `0870fbb502eb93ed83554cb800533e098639754ec0de3b25973e07f4f474f03d` |
| `build/vexel-os-smoke.iso` | `17,883,136` | `e06b989490b937b968cd27a15d7c1179279013cccdd0335b31adeb37f167a63e` |
| `build/vexel-os-riscv64.iso` | `16,041,984` | `359403c72b1fa85e835682a0ede2c4380c6b2d902cb7112ea2872860048cc787` |
| `build/vexel-os-smoke-riscv64.iso` | `18,096,128` | `0306c01bd39fa8d08a1361aa7e39e56bd62f774880819ab539e82b89485c6302` |

注：表列 SHA-256 为归档构建产物指纹；因 `mkfs.ext4` 与 `xorriso` 会写入构建时间戳与随机卷标识，本地重新执行 `make iso` / `make iso-rv64` 所得镜像哈希不同属正常现象，复现校验以 `make verify-iso` 与 `make verify-iso-rv64` 全部检查通过为准。

### A.2 分层代码规模

下表按 13 个互不重叠的区域统计提交 `3e2eccbd` 中受跟踪的 Rust 源码。

| 分层区域（13 个互不重叠的受跟踪 Rust 源码区域） | 文件数 | 物理行 (Raw) | 净代码 (SLOC) |
| :--- | ---: | ---: | ---: |
| 1. `kernel/src/arch/` | 23 | 9,031 | 7,249 |
| 2. `kernel/src/mm/` | 14 | 11,503 | 9,824 |
| 3. `kernel/src/sched/` 与 `kernel/src/sync/` | 15 | 8,581 | 7,237 |
| 4. `kernel/src/fs/ext4/` 与 `fs/page_cache.rs` | 7 | 7,041 | 6,186 |
| 5. `kernel/src/fs/workspace/` | 8 | 4,185 | 3,779 |
| 6. `kernel/src/fs/`（其余 VFS/InitRD/`/proc`/故障注入） | 5 | 2,034 | 1,761 |
| 7. `kernel/src/drivers/` 与 `kernel/src/net/` | 17 | 8,860 | 7,421 |
| 8. `kernel/src/agent/` 与 `kernel/src/user/` | 18 | 10,346 | 9,056 |
| 9. `kernel/src/hud/`、`console`、`shell`、`fb`、`font`、`main`、`boot`、`serial` | 12 | 8,265 | 7,139 |
| **内核源码小计（不含内置测试，第 1–9 项）** | **119** | **69,846** | **59,652** |
| 10. `kernel/src/verify/` | 27 | 20,809 | 18,031 |
| 11. `user/src/`（不含 `exp_e/`） | 13 | 8,130 | 7,232 |
| 12. `user/src/exp_e/` | 5 | 4,240 | 3,719 |
| 13. `kernel/build.rs` 与 `user/build.rs` | 2 | 32 | 28 |
| **全仓受跟踪 Rust 合计** | **166** | **103,057** | **88,662** |

独立于内核的外部程序验证工程 `examples/external-c-cmp/`（不计入上表）包含 16 个 C/H/Asm/LD 文件（1,224 Raw / 1,080 SLOC）与双架构测试脚本 `test_dual_arch.sh`（605 Raw）。

## 附录 B 跨子系统锁序表

下表是完整的 14 级人工约定锁序。跨层加锁时，新锁的编号必须大于当前所持锁的编号。L13 内部另有固定顺序，依次为 `SLUB` → `BUDDY` → `DEFERRED_REF_RELEASES`。L14 的各把锁之间不得嵌套。需要逆序操作或避免在关中断自旋锁内阻塞与清零时，按 §1.3 的三步办法处理。

| 层级 | 锁标识符与位置 | 原语类型 | 保护对象 | 主要约束 |
| :---: | :--- | :--- | :--- | :--- |
| L1 | `APPLY_LOCK`（`fs/workspace/merge.rs`） | `TaskMutex` | 合并预检与 `ext4` 落盘串行化 | 仅任务态获取；最外层合并锁 |
| L2 | `REGISTRY`（`fs/workspace/mod.rs`） | `TaskMutex` | 64 槽 `CheckoutRegistry` | 不可在任何自旋锁内获取 |
| L3 | `Ext4Fs::inner` / `PAGE_CACHE_IO` | `TaskMutex` | `ext4` 事务与磁盘块 I/O | 可睡眠等 DMA；不反向申请 L1/L2 |
| L4 | `CONSOLE`（`console.rs`） | `TaskMutex` | 双缓冲帧缓冲与终端状态 | HUD 快照在获此锁前锁外采集 |
| L5 | `NET_POLL_LOCK`（`net/mod.rs`） | `RtMutex` | 4 核网络收发轮询 | 支持 PIP；仅向下调 `TCP_TABLE` 与 `E1000` |
| L6 | `CHANNEL_LOCKS` / AHCI 端口锁 | `TaskMutex` | 块设备 DMA/PIO 提交 | 仅向下访问寄存器与帧分配 |
| L7 | `AddressSpace` / `UserProcess` 锁 | `IrqSpinLock` | 单进程 VMA、页表根、FD 表 | 文件缺页阻塞读盘前须先释锁 |
| L8 | `PAGE_CACHE` / `MOUNTS` | `IrqSpinLock` | 1024 桶缓存索引与挂载表 | 磁盘读写在锁外；解钉入延迟队列 |
| L9 | `CAP_TREE`（`user/cap.rs`） | `IrqSpinLock` | 能力派生树与级联吊销 | 摘除条目释锁后析构 |
| L10 | `SCHED`（`sched/mod.rs`） | `IrqSpinLock` | 4 核运行队列、域槽、任务表与 PI 图 | 锁内无堆扩容；仅向下调叶级锁 |
| L11 | `VMM_LOCK` / `PCID_ALLOC` / `KERNEL_VMAS` | `IrqSpinLock` | 页表修改、PCID/ASID 与内核 VMA | 仅向下调 `BUDDY` 分配页表帧 |
| L12 | `CAS_STORE` / `HOST_CHANGE_LOG` / `HOST_GEN_TABLE` / `TRASH_QUEUE` / `ELF_CACHE` | `IrqSpinLock` | 工作空间 CAS、围栏日志、纪元表与 ELF 缓存 | `CAS_STORE` 锁外算哈希并清零释页；`AddressSpace -> ELF_CACHE -> BUDDY` 无环 |
| L13 | `SLUB` → `BUDDY` → `DEFERRED_REF_RELEASES` | `IrqSpinLock` | Slab、伙伴帧池与一阶延迟释放 | 单向：Buddy 不反向调用 SLUB |
| L14 | 叶级锁：`DOMAIN_REGISTRY`、`DEFERRED_VM_REFUNDS`、`ACCOUNT_REGISTRY`、`TRACE_RING`、`AUDIT_RING`、`TCP_TABLE`、`E1000`、`PS2`、`TTY_STATE`、`IOAPIC/PLIC`、`PCI_LOCK`、`PCI_IRQ_CHAIN`、`CSPRNG`、`SERIAL_LOCK` | `IrqSpinLock` | 域映射、二阶退费、共享 INTx、审计/轨迹环与硬件寄存器 | 纯叶级，互相不嵌套，不反向获取 `SCHED` 或 `REGISTRY` |

> **注**：`TaskMutex` 在多任务调度启动后底层封装 `RtMutex`（支持 PIP）。即使等待者与持锁者优先级相同，跨域争用 `Ext4Fs::inner` 等锁时，普通调度类的持锁者也会获得 `pip_domain_bypass` 暂时越过域间选择。§8.4 讨论了撤回该标记与额外调度的可能联系。

---

*本文档依据 [CC BY-SA 4.0](./LICENSE-DOCS.md) 协议发布 · Copyright © 2026 VexelOS Team (T2026102699913644).*
