# VexelOS 系统设计文档

> **项目名称**：VexelOS `v0.7.0`（M0–M8 全栈闭环 · 冻结内核基线 `7c3f3e7` · 分支 `ycyc/m8-net-stack`）  
> **核心定位**：面向 AI Agent 并发联网执行的白盒教学操作系统内核（`x86_64` · Rust `no_std + alloc`）  
> **赛事与赛道**：2026 全国大学生计算机系统能力大赛 · 操作系统设计赛 · 华东区域赛 · OS 原理赛道（`26OS_HDK` · 方向 1：操作系统内核实现）  
> **参赛队伍 ID**：`T2026102699913644` · **工具链**：Rust Edition 2024（`nightly-2026-12-08`，强制 `--locked`）  
> **生产 ISO 指纹**：`build/vexel-os.iso`（`31,377,408` 字节，SHA-256 `23aca531d005e43c6e16ad97c5bbc30a3cb2bbfe9b8eb2ce1e6c313ca1ea20a0`）  
> **伴生独立仓**：[`ycyc0421/mini-pi`](https://github.com/ycyc0421/mini-pi)（锁定 `1be4f3c3f7e9753dc45505cecf6de748b3eba6b2`，MIT，0 外部 Crate）  
> **许可协议**：文档与配图采用 [CC BY-SA 4.0](./LICENSE-DOCS.md) · 源代码采用 [MIT License](../LICENSE) · 第三方声明见 [THIRD_PARTY.md](./THIRD_PARTY.md)

---

## 目录

1. [第 1 章 问题定义、设计目标与 AI-Native 核心命题](#第-1-章-问题定义设计目标与-ai-native-核心命题)
2. [第 2 章 引导协议、中断架构与零 VirtIO 硬件抽象层](#第-2-章-引导协议中断架构与零-virtio-硬件抽象层)
3. [第 3 章 内存管理、统一硬配额与 2M→4K 在线模板裂变](#第-3-章-内存管理统一硬配额与-2m4k-在线模板裂变)
4. [第 4 章 抢占式调度、三级单调 AgentRole QoS 与公平带 PIP](#第-4-章-抢占式调度三级单调-agentrole-qos-与公平带-pip)
5. [第 5 章 双标准存储底座与内核原生 /wt Checkout 引擎](#第-5-章-双标准存储底座与内核原生-wt-checkout-引擎)
6. [第 6 章 Ring 3 隔离、23 受控系统调用与 Capsicum 不可逆能力模式](#第-6-章-ring-3-隔离23-受控系统调用与-capsicum-不可逆能力模式)
7. [第 7 章 M8 裸机网络协议栈、CAP_NET 能力化隔离与独立仓 mini-pi 实战闭环](#第-7-章-m8-裸机网络协议栈cap_net-能力化隔离与独立仓-mini-pi-实战闭环)
8. [第 8 章 开中断 IF=1 四面板白盒遥测 HUD 设计与实测截图](#第-8-章-开中断-if1-四面板白盒遥测-hud-设计与实测截图)
9. [第 9 章 全栈测试验证、Suite 1–6 实证评测与客观工程收敛边界](#第-9-章-全栈测试验证suite-16-实证评测与客观工程收敛边界)
10. [第 10 章 构建复现、VMware 实机验收与 9 单元课程教学应用](#第-10-章-构建复现vmware-实机验收与-9-单元课程教学应用)
11. [第 11 章 AI 辅助开发合规披露专章、开源协议与参考文献](#第-11-章-ai-辅助开发合规披露专章开源协议与参考文献)

---

## 第 1 章 问题定义、设计目标与 AI-Native 核心命题

### 1.1 问题定义：为什么 AI Agent 并发联网执行需要内核原生协同

随着多 Agent 编码、工具调用、联网调用大语言模型（LLM）与并行探索工作流成为新型高频系统负载，传统通用操作系统的用户态拼装方案暴露出四类结构性失配：

1. **文件系统隔离与进程沙箱割裂**：传统并行工作树依赖 `git worktree`、`cp -r` 全量拷贝构建目录或用户态 `fuse-overlayfs`，不仅创建与丢弃成本随代码库/缓存体积线性膨胀、频繁触发磁盘写放大，更无法对“源码（可合并）、缓存（受控复用）、机密配置（严禁外泄）”施加差异化内核语义。即便在文件语义层面高度先进的用户态方案（如 `stencil-hq/ovnfs`），其自身也明确界定了“**仅隔离文件视图、并非进程安全沙箱**”的边界——一旦被隔离进程拥有环境路径权限或绕过挂载边界，仍可读取宿主机敏感文件或逃逸目录作用域。
2. **内存记账割裂引发 OOM 连坐与跨租户残留**：当多个探索型 Agent 共享同一 256–512 MiB 受限单核虚拟机或容器节点时，用户态虚拟内存（Demand Paging / CoW）与临时工作树内存叠加层分属不同子系统记账，单个失控 Worker 暴涨堆内存或疯狂写临时文件极易耗尽全局物理页帧导致兄弟沙箱与宿主协调者连坐崩溃；同时，未在物理页归还前执行确定性擦除的释放路径会留下跨沙箱明文残留风险。
3. **混合工作负载下的控制面尾延迟尖峰**：AI Agent 运行时同时存在三类极不对称的任务形态——低延迟交互型 **Coordinator**（工具路由与策略决策）、CPU/内存密集型 **Worker**（编译/测试/探索）以及后台 **Trash GC**（废置工作树回收）。在传统均匀时间片轮转（RR）或缺少公平带优先级继承（PIP）的内核中，一旦后台 Worker 持有共享元数据锁且遭遇 CPU 竞争，Coordinator 的工具调用 P95 尾延迟会被拉长至数十毫秒甚至秒级。
4. **联网 Coding Agent 的数据外泄与非受控落盘风险**：真实的 Coding Agent 必须通过网络访问 LLM 接口，但传统容器往往开放宽泛的出站网络与 DNS 解析权限，一旦提示词注入发生，恶意载荷即可通过 DNS 隧道或任意外连 IP 窃取本地 `.env` 凭据，或未经人工/协调者审阅直接覆盖宿主机代码库。

与此同时，传统本科教学内核常采用玩具文件系统与黑盒串口日志，难以让学生直观观测真实分页裂变、调度抢占、日志崩溃恢复、能力沙箱与裸机 TCP/IP 协议栈如何协同应对现代系统负载。

### 1.2 核心命题（Kernel Thesis）与架构设计目标

**VexelOS** 提出并落地了清晰的唯一核心命题：

> **VexelOS：面向 AI Agent 并发联网执行的白盒教学操作系统内核（`x86_64` · Rust `no_std + alloc`）**  
> 在 **77 个核心 Rust 源文件 / 52,617 行**零第三方算法依赖的内核与用户态基线（辅以伴生独立开源仓 [`ycyc0421/mini-pi`](https://github.com/ycyc0421/mini-pi) **9 个 `.rs` / 3,735 行**零外部 Crate 源码）内，将 **内核原生 `/wt` Checkout 引擎**、**统一 `SandboxMemAccount` 硬配额与 `2M→4K` 在线模板裂变**、**不可逆 Capsicum (`cap_enter` + `CAP_NET`) 文件/网络双隔离**、**裸机 Intel `e1000` + 原生 L2–L4 TCP/IP 与真实 Ring 3 `mini-pi` Coding Agent**、**三级单调 `AgentRole` QoS 与公平带 `PIP`**、**双标准存储底座（`ext4 RW JBD2 WAL` & `Btrfs RO CRC32C`）** 以及 **开中断 (`IF=1`) 4 面板白盒遥测 HUD** 融合为可实测、可消融、可联网实战、可教学的统一内核执行闭环。

![VexelOS AI-Native 并发执行闭环架构](./images/ai-native-checkout-arch.svg)

围绕该核心命题，VexelOS 坚持五项可核验工程目标：

| 对比维度 | 传统教学内核 | 用户态拼装（`git worktree` / `ovnfs` / 容器） | **VexelOS v0.7.0 M0–M8（内核原生协同）** |
| :--- | :--- | :--- | :--- |
| **工作树隔离** | 无，或仅单根玩具 FS | 文件视图隔离，**非进程沙箱**；全量拷贝写放大高 | **`/wt` 原生 Checkout**：4 类 PathClass + `Change-Time Fence` + 53-bit `Slot+Gen` ID + 512 项有界 `3-Way Apply` (`b.size` 校验) + `IDLE_GC` |
| **内存与防连坐** | 无每沙箱统一配额 | VM 内存与临时文件缓存分账，易触发全局 OOM 连坐 | **统一 `SandboxMemAccount` 硬配额**（VM + `/wt MemTier` + `frozen_layers` 同账本）+ `2M→4K` CoW 裂变（512× 节省）+ `PG_ZERO_ON_FREE` |
| **进程与网络隔离** | 无能力模式或无网络栈 | 依赖外部容器/seccomp/iptables 胶水配置，易留 DNS 隧道 | **不可逆 `Capsicum cap_enter` (`ECAPMODE`) + `CAP_NET` 单端点白名单** + 永久封禁 DNS 外泄 + `Secret` 路径硬拦截 + `CAP_REVOKE` 即时熔断 + 64 条审计环 |
| **真实 Agent 联网闭环** | 仅停留在本地模拟脚本 | Agent 直接拥有宿主机凭据或宽泛写权限 | **裸机 PCI Intel `e1000` + 原生 L2–L4 TCP/IP + `/bin/mini_pi.elf`**：沙箱内完成多轮 ReAct 改码，协调者经 `pi diff` → `pi apply` 原子落盘 `ext4` JBD2 WAL |
| **混合调度与白盒观测** | 单一 RR + 纯串口打印 | 难以把文件 GC/锁竞争纳入统一调度原语 | **`EEVDF / MLFQ / RR` 热切换** + 三级 `AgentRole` + **公平带/实时 `PIP`**（B3 P95 压平 448×）+ 双标准存储互验 + **`F1–F4` `IF=1` HUD** |

### 1.3 四层模块化总体架构与代码规模分布

VexelOS 自底向上划分为严格无循环依赖的四层结构，全系统坚持单向锁序（`SLUB -> BUDDY`、`SCHED -> TRACE`、I/O 层与 Checkout 注册表采用开中断 `TaskMutex`，叶级数据结构采用嵌套关中断 `IrqSpinLock`，网络层引入 `IN_NET_POLL` 非重入守卫与锁外 `IF=1` 析构）：

![VexelOS v0.7.0 M0-M8 四层模块化内核总体架构图](./images/vexelos-arch.svg)

当前冻结内核基线（`7c3f3e7`）中，核心仓库（`kernel/` + `user/`）共包含 **77 个 Rust 源文件，合计 52,617 行代码**（其中 `kernel/` 67 文件 50,170 行，`user/` 10 文件 2,447 行，强制 `cargo build --locked` 零编译警告通过，全仓仅 **1 个直接外部 Crate：`limine 0.5.0` 及其传递依赖 `bitflags 2.13.2`**）；另独立伴生仓库快照 `third_party/mini-pi/`（[`ycyc0421/mini-pi`](https://github.com/ycyc0421/mini-pi) @ `1be4f3c`，MIT，**0 外部 Crate**）包含 **9 个 Rust 源文件，合计 3,735 行**及纯标准库 Python 桥接器 `bridge/llm_bridge.py`（1,235 行）：

| 子系统目录 | 文件数 | 代码行数 | 核心职责与代表模块 |
| :--- | ---: | ---: | :--- |
| `kernel/src/arch/` | 7 | 2,455 | CPUID/PAT/控制寄存器 (`cpu.rs`)、GDT/TSS/IST (`gdt.rs`)、256 项 IDT (`idt.rs`)、双 PIC/100Hz PIT (`pic.rs`/`pit.rs`)、`SYSCALL`/`swapgs` (`syscall.rs`) |
| `kernel/src/mm/` | 7 | 5,600 | 地址布局 (`addr.rs`)、Buddy + `PG_ZERO_ON_FREE` + 全图 BAR 校验 (`buddy.rs`)、SLUB (`slub.rs`)、4K/2M VMM + `PAT WC` + `UC MMIO` (`vmm.rs`)、VMA (`vma.rs`)、`AddressSpace` + `SandboxMemAccount` + `2M→4K` (`address_space.rs`) |
| `kernel/src/sched/` | 8 | 4,937 | `GuardedStack` & `AgentRole` (`task.rs`)、汇编切换 (`switch.rs`)、EEVDF (`eevdf.rs`)、MLFQ (`mlfq.rs`)、RR (`rr.rs`)、1024 轨迹环 (`trace.rs`)、唤醒抢占与公平带 PIP (`mod.rs`)、PIP 演示 (`demo.rs`) |
| `kernel/src/sync/` | 4 | 638 | 嵌套关中断自旋锁 (`spinlock.rs`)、阻塞信号量 (`semaphore.rs`)、传递性 `RtMutex<T>` (Fair/RT PIP) 与 `TaskMutex<T>` (`rt_mutex.rs`) |
| `kernel/src/drivers/` | 6 | 2,877 | 加固 `i8042` PS/2 含 AUX 过滤 (`ps2.rs`)、ATA PIO LBA28/48 (`ata.rs`)、块设备/Buddy `RamDisk` (`block.rs`)、**PCI 总线/桥接枚举 (`pci.rs`) 与 Intel `e1000` 裸机网卡 (`e1000.rs`)** |
| `kernel/src/net/` | 9 | 2,845 | **零第三方 Crate 原生 L2–L4 TCP/IP 协议栈**：`eth.rs`、`arp.rs`、`ipv4.rs`、`icmp.rs`、`udp.rs`、`dhcp.rs`、`dns.rs`、RFC 9293 16 槽 `tcp.rs`、非重入 `mod.rs` |
| `kernel/src/fs/` | 9 | 12,109 | 统一 VFS + 有界 `readdir_bounded` + Fence 钩子 (`vfs.rs`)、1024 桶零堆 `PageCache` (`page_cache.rs`)、InitRD (`initrd.rs`)、`/proc` (`procfs.rs`)、`ext4` + `Ext4TxGuard` + JBD2 (`ext4.rs`)、`Btrfs` RO (`btrfs.rs`)、标量 `CRC32C` (`crc32c.rs`)、**`/wt` 原生 Checkout 引擎 (`checkout.rs`)** |
| `kernel/src/user/` | 5 | 3,727 | 进程/血缘/配额/Prompt 擦除 (`mod.rs`)、**23 受控系统调用 (`syscall.rs`)**、静态 `W^X` ELF64 (`elf.rs`)、Capsicum + `CAP_NET` 与 64 条审计环 (`cap.rs`)、`uaccess` (`uaccess.rs`) |
| `kernel/src/` 顶层 | 11 | 14,974 | 引导入口 + `memmap_truncated` (`main.rs`/`boot.rs`)、COM1 熔断 (`serial.rs`)、Spleen/64-bit GOP (`font.rs`/`fb.rs`)、16M 分片控制台 (`console.rs`)、4 面板 HUD (`hud.rs`)、Shell 含 `net`/`pi` (`shell.rs`)、Suite 1–5 (`bench.rs`)、M7 `agent_bench.rs`、全栈回归自检 (`selftest.rs`) |
| `user/src/` | 9 | 2,439 | 零依赖 Ring 3 系统调用封装 (`lib.rs`) 与 **8 个内置用户态 ELF64**（`hello`、`cow_demo`、`cap_demo`、`fault_demo`、`bench_syscall`、`sandbox_pipeline`、`agent_demo`、**`net_demo`**） |
| `kernel/build.rs` & `user/build.rs` | 2 | 16 | 链接脚本重编触发声明 |
| **核心仓合计 (`kernel/` + `user/`)** | **77** | **52,617** | 仅 1 直接 Crate (`limine 0.5.0`)，`--locked` 零警告通过 |
| 伴生仓快照 (`third_party/mini-pi/`) | 9 `.rs` (+1 `.py`) | 3,735 (+1,235) | 独立仓 `ycyc0421/mini-pi@1be4f3c`（MIT，**0 外部 Crate**）：`mini-pi-core` (5 文件 2,331 行，20/20 单测) + `mini-pi-vexel` (4 文件 1,404 行 → 第 9 个 ELF `/bin/mini_pi.elf`) + `llm_bridge.py` (1,235 行纯标准库) |

### 1.4 里程碑演进概览（M0–M8）

| 里程碑 | 核心交付内容 | 独立交叉审查与加固成果 | 自动化验证规模 |
| :--- | :--- | :--- | :--- |
| **M0–M1** | Limine v9.6.7 混合 ISO、GDT/TSS/IST1 Guard、256 项 IDT、100 Hz PIT、Linux Buddy/SLUB、4K/2M 分页 + PCID、VMA、`i8042` PS/2 与双缓冲 Shell | Astra 两轮审查修复 `PageMeta` 初始化 UB、有界 PIT/TSC 标定、`IrqSpinLock` 嵌套深度、PS/2 输入加固 | 18/18 标记 + `-serial none` 双启 |
| **M2** | 20 KiB `GuardedStack`、`switch_context`、EEVDF / MLFQ / RR 热切换、1024 轨迹环、`Semaphore`、传递性 `RtMutex` PIP 与 20-tick 试验 | 修复死锁环检测、授信唤醒防伪唤醒、EEVDF `vlag`/余数无漂移、`TSS.RSP0` 追踪 | 28/28 标记 + 零泄漏 |
| **M3a–M3b** | ATA PIO + RAMDisk、统一 VFS、`/proc`、Page Cache (`LRU`/`Clock`)、受控 `ext4` (Extent+JBD2)、只读 `Btrfs` (CRC32C+`ROOT_REF`)；Ring 3 `SYSCALL/SYSRET`、CoW `fork()`、Capsicum 能力树与审计环 | 累计闭环 14 P0 + 15 P1（`ext4` RW 白名单与满叶分裂、统一 `sanitize_user_frame`、`CR0.TS/EM` 硬件 FP 陷阱、独立 IST 诊断桩、零堆释放地址空间） | 50/50 标记 + `e2fsck=0` + `btrfs check=0` |
| **M4–M5** | `IF=1` 分片双缓冲 4 面板 GOP HUD (`F1–F4`，16 MiB 上限支持 1920×1080 与 640×480 窄屏)、512B 批处理 + 64-bit MMIO + COM1 熔断、序列化 `RDTSC` 微基准与纯开源字体 PDF 流水线 | 三轮 Astra M4 审查 + M5 VMware 专项加固（`35d529f` 修复版经项目所有者 VMware 实机确认） | 5 模式冒烟（66/66）+ 4 张 HUD 截图 |
| **M6** | 不可逆 `SYS_CAP_ENTER (203)` / `ECAPMODE`、`O_EXCL` + `SYS_UNLINK (87)`、RAII `Ext4TxGuard`、`EEVDF/MLFQ` 同步唤醒抢占、`PAT WC`、旗舰 `demo workload` (`/bin/sandbox_pipeline.elf`) | 响应 Carbon & Astra 双独立审计，关闭全局 `SYS_OPEN` 环境权限后门并补齐非 IRQ0 `SemWake2Dispatch` | 5 模式冒烟（70/70）+ 6/6 用户 ELF 洁净 |
| **M7 (`43e160d`)** | **全面升级为 AI-Native 并发执行内核**：内核原生 `/wt` Checkout 引擎、统一 `SandboxMemAccount` 硬配额、`2M→4K` 模板裂变、`PG_ZERO_ON_FREE`、三级单调 `AgentRole` + 公平带 `PIP`、`/bin/agent_demo.elf` (`demo agent`)、`bench-agent` (B1–B4) 与 F1/F4 AI-Native 遥测 | **Carbon (`PASS`) + Astra (三轮终审 `PASS`) 双模型零 P0/P1 放行**：闭环修复 `ext4` WAL 失败路径、1024 桶零堆 `PageIndex`、`cap_mode` 绑定顺序与血缘校验、`/` 重入自锁、`frozen_layers` 配额迁移与 B3 严格四组单因子消融 | 5 模式冒烟（78/78 标记）+ 7/7 ELF 洁净 + Suite 1–6 全量实测 |
| **M8 (`7c3f3e7`)** | **裸机网络栈 + `CAP_NET` + 独立仓 `mini-pi` 实战闭环**：PCI + Intel `e1000` (`UC` MMIO/DMA)、零依赖 L2–L4 TCP/IP、23 系统调用 + `CAP_NET` 单端点隔离、伴生仓 `ycyc0421/mini-pi@1be4f3c` (`/bin/mini_pi.elf` + `llm_bridge.py`)、Shell `net`/`pi`/`pi diff`/`pi apply` 与 Mode 6 端到端冒烟 | **5 轮 Carbon + Astra 独立双审零 P0/P1 终审放行**：闭环修复 `SYS_CLOSE` `IF=0` 死锁、`net::poll` 16 KiB 栈递归、`chunked` `end+2` 回绕、全内存图 BAR + `memmap_truncated` 强拒绝、DNS 逐 Wire Label 防欺骗、`fork()` 共享套接字读竞争、`apply` 提交后清层与 `b.size` 冲突检验、`llm_bridge.py` 禁 3xx 重定向与线程前并发限流 | **6 模式冒烟全绿**（含 Mode 6 `e1000`+`mini-pi` 4 轮 ReAct + `wt_apply` + `debugfs` + `e2fsck=0`）+ **9/9 页级 `W^X` ELF** + 20/20 `mini-pi-core` 单测 |

---

## 第 2 章 引导协议、中断架构与零 VirtIO 硬件抽象层

### 2.1 Limine v9.6.7 UEFI+BIOS 混合 ISO 与 HHDM

`scripts/build-iso.sh` 使用锁定版本 `limine v9.6.7-binary`（commit `ee5d29cd0a8034612dcd1df3f00052480db785c5`）与 `xorriso` 生成单一 UEFI + Legacy BIOS 混合光盘镜像 `build/vexel-os.iso`，同时打包 `/boot/{vexel-os,initrd.tar,ext4.img,btrfs.img}` 与 `/notices/{LICENSE,LICENSE-DOCS.md,THIRD_PARTY.md}`。`kernel/src/boot.rs` 基于 Limine Base Revision 3 校验 `HhdmRequest`（高半直映基址 `0xffff_8000_0000_0000`）、`KernelAddressRequest`（`0xffff_ffff_8000_0000`）、`MemoryMapRequest`（256 项全量物理内存图）、`ModuleRequest`（HHDM 落界与非空校验）与 `FramebufferRequest`（严格核验 RGB 掩码、stride 溢出与 `bpp ∈ {16, 24, 32}`，异常时优雅降级纯串口）。

### 2.2 CPUID 硬件安全激活、GOP `PAT WC` 与分片 `ScanlineBuffer`

`kernel/src/arch/cpu.rs` 按安全顺序激活硬件保护与加速特性：

1. **硬件权限与隔离位**：开启 `IA32_EFER.NXE`（用户态 `W^X` 硬件根基）、`CR0.WP`（内核态写保护）、`CR4.PGE`（内核全局页）、`CR4.SMEP`（若支持，禁止内核执行用户页）与 `CR4.PCIDE`（若硬件支持 12-bit PCID 则清零 `CR3[11:0]` 后激活；不支持时自动回落标准全刷 `CR3`）。
2. **强制零 XMM/x87 硬件防线**：永久置位 `CR0.MP=1, CR0.EM=1, CR0.TS=1` 并清零 `CR4.OSFXSR/OSXMMEXCPT/OSXSAVE`（全内核零 `clts`），从硬件根除跨进程浮点/向量寄存器侧信道泄露，任何 Ring 3 非法 x87/SSE/AVX 指令均被确定性拦截并以 `-4 SIGILL` 终止违规进程。
3. **`IA32_PAT` 探测与 GOP `WC (Write-Combining)` 重映射**：启动期探测 `CPUID.PAT` 与 `IA32_PAT (0x277)`，复用固件 `WC (0x01)` 槽位（或安全写入 `PA4`），经 `vmm::configure_framebuffer_pat_wc()` 遍历帧缓冲映射区（妥善处理 4K `PTE.PAT(bit 7)`、2M `PDE.PAT(bit 12)` 及边界 `split_2m_page` + `invlpg`），并在横幅与 `sysinfo` 中实报 `FB cache: WC (PAT PA...)`。
4. **最高 `16 MiB` 分片 `ScanlineBuffer` 与批处理提交**：控制台与 HUD 均采用按扫描行分片（单片 `<= 1 MiB`、`Vec<u64>` 8 字节对齐、可失败 `try_reserve_exact`）的双缓冲结构，彻底突破单块 4 MiB Buddy 上限，在 `1280×800`、`1920×1080` 乃至 `2560×1440` 高分 UEFI GOP 下仍保持 `2xBUF`；配合 512B 栈聚合、可嵌套 `console::with_batch` 与标量 64-bit 对齐 `blit_scanline_slice`，消除多行 Shell 输出的 MMIO 刷新风暴。

### 2.3 GDT/TSS/IST1 Guard、256 项 IDT 与零 VirtIO 外设加固

- **7 槽位 `SYSRET` 序 GDT + IST1 Guard（`arch/gdt.rs`）**：精准满足 `STAR[63:48]+8 | 3 == User Data (0x1B)` 与 `+16 | 3 == User Code64 (0x23)` 硬件布局；VMM 就绪后在 `PML4[480]` 为 `#DF` 分配 **1 页未映射 Guard Page + 4 页 Buddy `RW+NX` 栈（20 KiB）** 并迁移 `TSS.ist[0]`。
- **256 项 `naked_asm!` IDT（`arch/idt.rs`）**：常规异常/中断保存 16 字节对齐 `TrapFrame`，对 CPL3 对称执行 `swapgs` 并经 `sanitize_user_frame()` 校验 `RIP`/`RSP`/`RFLAGS`；`#NMI` (IST2)、`#DF` (IST1)、`#MC` (IST3) 绑定独立非调度 `ist_diag_stub`，绝不执行 `swapgs` 或获取常规锁。
- **双 PIC + 100 Hz PIT + COM1 熔断 + 加固 PS/2**：PIT Channel 0 以 `11932` 分频产生 100 Hz 节拍；COM1 (`0x3F8`) 具备浮空总线/Scratch/Loopback 三段探测、常规路径阻塞锁 `SERIAL_LOCK.lock()` 与连续 8 次 TX 超时自动熔断；`i8042` PS/2 驱动在读取配置字节时经 `read_controller_non_aux_byte()` 过滤 `STATUS_AUX_DATA (0x20)` 防止在途鼠标字节干扰，并结合 IRQ1 与 100 Hz `ps2::poll()` 有界排空。

---

## 第 3 章 内存管理、统一硬配额与 2M→4K 在线模板裂变

### 3.1 虚拟地址空间布局与 Buddy / SLUB 底座

<div class="diagram-box">
<svg viewBox="0 0 920 355" width="100%" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="VexelOS x86_64 虚拟地址空间与 AI-Native 内存管理联动图">
  <rect x="0" y="0" width="920" height="355" rx="10" fill="#0f172a" stroke="#334155" stroke-width="1.5"/>
  <text x="460" y="25" text-anchor="middle" fill="#f8fafc" font-size="14" font-weight="700" font-family="Source Han Sans SC, Noto Sans, DejaVu Sans">x86_64 虚拟地址空间分区 (PML4[0..511]) 与 Buddy / SLUB / SandboxMemAccount 联动</text>
  <text x="225" y="49" text-anchor="middle" fill="#38bdf8" font-size="11.5" font-weight="700">48-bit Canonical 虚拟地址空间</text>
  <rect x="24" y="58" width="402" height="34" rx="4" fill="#1e3a5f" stroke="#38bdf8"/>
  <text x="34" y="74" fill="#f8fafc" font-size="10.2" font-weight="600">0xffff_ffff_8000_0000+  [PML4 511] 内核 ELF 镜像</text>
  <text x="34" y="87" fill="#94a3b8" font-size="9">.text (RX) · .rodata (RO+NX) · .data+.bss (RW+NX) · Global</text>
  <rect x="24" y="98" width="402" height="58" rx="4" fill="#1e293b" stroke="#fbbf24"/>
  <text x="34" y="114" fill="#fde68a" font-size="10.2" font-weight="600">0xffff_f000_0000_0000+  [PML4 480] 内核动态区与受保护栈</text>
  <text x="34" y="128" fill="#cbd5e1" font-size="8.6">+0x0000_0000: IST1 Guard(4K)+Stack(16K) · +0x0020_0000: HugePage</text>
  <text x="34" y="140" fill="#cbd5e1" font-size="8.6">+0x0100_0000: Demand · +0x0200/0220_0000: Bench · +0x0300_0000: HUD</text>
  <text x="34" y="152" fill="#94a3b8" font-size="8.6">+0x1000_0000: 256 槽位 Task GuardedStack 池 (32 KiB = 1G + 4S)</text>
  <rect x="24" y="162" width="402" height="34" rx="4" fill="#1e293b" stroke="#34d399"/>
  <text x="34" y="178" fill="#a7f3d0" font-size="10.2" font-weight="600">0xffff_8000_0000_0000+  [PML4 256..] HHDM 物理直映与 GOP WC</text>
  <text x="34" y="191" fill="#94a3b8" font-size="9">Buddy PageMeta · SLUB · PageCache · RamDisk · /wt MemTier 帧</text>
  <rect x="24" y="202" width="402" height="22" rx="3" fill="#0b1120" stroke="#475569" stroke-dasharray="4 3"/>
  <text x="225" y="217" text-anchor="middle" fill="#64748b" font-size="9.2">Non-Canonical Hole (硬件强制 #GP，CVE-2012-0217 拦截界)</text>
  <rect x="24" y="230" width="402" height="108" rx="4" fill="#172554" stroke="#a78bfa"/>
  <text x="34" y="246" fill="#ddd6fe" font-size="9.5" font-weight="700">0x0000_0000_0000_1000..0x0000_8000_0000_0000 [PML4 0..255] 用户区</text>
  <text x="34" y="262" fill="#cbd5e1" font-size="8.7">• 0x0000_7FFF_F000_0000 向下: 16 KiB 用户栈 (RW+NX) + 4K Guard</text>
  <text x="34" y="276" fill="#fde68a" font-size="8.7">• 0x0000_0000_6000_0000 起: 2 MiB 共享 RO 模板 (在线 2M→4K CoW)</text>
  <text x="34" y="290" fill="#cbd5e1" font-size="8.7">• 0x0000_0000_4000_0000 起: SYS_MMAP_ANON 按需/CoW (受配额硬限)</text>
  <text x="34" y="304" fill="#cbd5e1" font-size="8.7">• 0x0000_0000_0040_0000 起: 静态 W^X ELF64 (.text RX / .rodata / .data)</text>
  <text x="34" y="318" fill="#f87171" font-size="8.7">• 0x0000_0000_0000_0000..0xFFF: 0 号页永久未映射 (NULL 捕获)</text>
  <text x="674" y="49" text-anchor="middle" fill="#fbbf24" font-size="11.5" font-weight="700">AI-Native 内存底座与统一硬配额协作链</text>
  <rect x="452" y="58" width="444" height="72" rx="6" fill="#1e293b" stroke="#f59e0b"/>
  <text x="464" y="75" fill="#fde68a" font-size="10.8" font-weight="700">1. Linux Buddy + PG_ZERO_ON_FREE (mm/buddy.rs)</text>
  <text x="464" y="91" fill="#cbd5e1" font-size="9.4">• Order 0..10 (4 KiB..4 MiB) O(1) 侵入式双向链 + 20B PageMeta (refcount)</text>
  <text x="464" y="105" fill="#cbd5e1" font-size="9.4">• PG_ZERO_ON_FREE 位：释放归还 Buddy 前整页擦除 4096B (+400 cyc)</text>
  <text x="464" y="119" fill="#94a3b8" font-size="9.2">• KERNEL_BUDDY_HEADROOM_FRAMES = 256 帧保护内核余量</text>
  <rect x="452" y="140" width="444" height="62" rx="6" fill="#1e293b" stroke="#34d399"/>
  <text x="464" y="157" fill="#a7f3d0" font-size="10.8" font-weight="700">2. Linux SLUB #[global_allocator] (mm/slub.rs)</text>
  <text x="464" y="173" fill="#cbd5e1" font-size="9.4">• 8 档 kmalloc-16..2048，元数据叠加于 PageMeta，页内零对象头部</text>
  <text x="464" y="188" fill="#94a3b8" font-size="9.2">• 空 Slab 立即归还 Buddy；单向锁序 SLUB -&gt; BUDDY，全量零泄漏断言</text>
  <rect x="452" y="212" width="444" height="126" rx="6" fill="#1e293b" stroke="#38bdf8"/>
  <text x="464" y="229" fill="#bae6fd" font-size="10.8" font-weight="700">3. 统一 SandboxMemAccount 硬配额与 2M→4K 模板裂变</text>
  <text x="464" y="246" fill="#fde68a" font-size="9.4">• 单一原子账本覆盖：用户态 VM (Demand/CoW) + /wt MemTier + frozen_layers</text>
  <text x="464" y="261" fill="#cbd5e1" font-size="9.4">• fork() 共享父配额账本，仅允许单调收紧（尝试调大返 EPERM + ROLE_DENY）</text>
  <text x="464" y="276" fill="#cbd5e1" font-size="9.4">• 2 MiB 共享 RO 模板按大页享受 TLB 加速；写缺页在线 2M→4K CoW 仅增 1 页</text>
  <text x="464" y="291" fill="#cbd5e1" font-size="9.4">• 触发硬墙立即返回 -12 (ENOMEM) 并写入 F4 AUDIT_RING (MEM_QUOTA)</text>
  <text x="464" y="306" fill="#94a3b8" font-size="9.2">• enable_zero_on_free() 回溯标记既有私有页及 refcount==1 就地晋升页</text>
  <text x="464" y="321" fill="#94a3b8" font-size="9.2">• unmap / reclaim_empty_pt 严格“先刷 TLB/PCID，再归还页表帧至 Buddy”</text>
</svg>
</div>

- **Linux Buddy（`mm/buddy.rs`）与 Linux SLUB（`mm/slub.rs`）**：Buddy 采用 Order `0..=10`（`4 KiB ~ 4 MiB`）侵入式双向链与 20 字节紧凑 `PageMeta`（承载 `prev`/`next`、CoW `refcount: u32`、SLUB `slab_freelist`/`slab_inuse`/`slab_cache` 以及 M7 新增的 `PG_ZERO_ON_FREE` 标志位）；SLUB 提供 `kmalloc-16..2048` 8 档零对象头内核堆，空 Slab 即刻归还 Buddy。
- **4K/2M 混合 VMM 与 PCID（`mm/vmm.rs`、`mm/vma.rs`）**：支持 4 KiB / 2 MiB 混合映射与在线 `split_2m_page`（将 `PD.PAT(bit 12)` 正确转换至 `PTE.PAT(bit 7)`）；12-bit PCID（`0` 内核，`1..=4095` 用户）随硬件能力自动回落标准 `CR3` 刷新；`#PF` 路径带 `PF_DEPTH` 防重入守卫与非阻塞 `try_lock()`。

### 3.2 统一 `SandboxMemAccount` 硬配额（防多 Agent OOM 连坐）

在资源受限虚拟机中，仅限制虚拟地址空间大小无法阻止失控 Agent 通过向 `/wt` 写入海量临时文件耗尽物理页帧。VexelOS 在 `mm/address_space.rs` 与 `fs/checkout.rs` 之间建立统一的 **`SandboxMemAccount`**（`Arc` 共享原子页账本）：

- **跨子系统单一记账面**：同一沙箱的用户态按需调页（Demand `#PF`）、CoW 私有页复制、`/wt` Checkout Upper `MemTierFile` 页帧以及经 `wt_snap` / `wt_fork` 冻结的 `frozen_layers` 独占页帧，全部通过原子 `try_charge(pages)` / `uncharge(pages)` 记入同一 `SandboxMemAccount`。
- **血缘共享与单调收紧防绕过**：当进程设置了有限配额后执行 `fork()`，子进程强制共享父进程的 `Arc<SandboxMemAccount>`（防止通过 `fork()` 乘数效应突破沙箱总限额）；`SANDBOX_OP_SET_MEM_QUOTA` 严格遵循单调收紧语义——任何试图调高上限或解除限额的调用立即拒绝返回 `EPERM (-1)` 并记录 `ROLE_DENY (mem_quota raise denied)`；将进程绑定至已有 Upper/frozen 数据的 Checkout 时，`checkout::bind_account()` 先原子校验并迁移全部既有内存页配额，超额则在修改任何状态前拒绝 `ENOMEM`。
- **精确熔断与零兄弟连坐**：一旦失控 Worker 在 `#PF` 或 `/wt` 写入中撞击配额硬墙，内核立即向 `AUDIT_RING` 写入 `MEM_QUOTA`（记录精确 `fault_va` 与 `rip`），并以 `-12 (ENOMEM)` 隔离终止违规进程、同步释放其全部页帧；同机并发运行的兄弟 Agent 与宿主协调者毫发无损。

### 3.3 `2M→4K` 在线共享模板裂变与 `PG_ZERO_ON_FREE` 回溯擦除

- **2 MiB 共享只读模板 + 在线 `2M→4K` CoW 裂变**：多个 AI Agent 常加载相同的只读运行时镜像、只读词表或只读代码索引。VexelOS 通过 `SANDBOX_OP_MAP_SHARED_2M` 在用户态只读映射 2 MiB 对齐的共享大页模板（`PDE.PS=1, U=1, W=0, NX=1`），让所有只读扫描享受单条 2M TLB 加速；一旦某个 Agent 需要修改其中某一 4 KiB 子页，写缺页 `#PF (P=1, W=1)` 触发在线 **`2M→4K` CoW 裂变**：为该进程分配新 4 KiB PT 页表，将其余 511 个子页以只读方式继续共享原物理模板页，仅为被写目标页分配 **1 帧（4 KiB）** 私有物理页拷贝并记账至 `SandboxMemAccount`，相比整块 2 MiB 私有拷贝节省 **512×** 物理内存增量（B2 实测 `4 KiB` vs `2048 KiB`，`cow_2m_splits=+1`）。
- **`PG_ZERO_ON_FREE` 确定性物理页擦除**：沙箱启用 `SANDBOX_OP_ENABLE_ZERO_ON_FREE`（及所有 `/wt MemTier` 页）后，内核在页帧释放归还 Buddy 前强制执行确定性 4096 字节清零并累加 `ZERO_ON_FREE_PAGES` 与 `RDTSC` 成本统计。经 Astra 独立复审加固，`enable_zero_on_free()` 不仅对未来新分配页生效，还会**立即遍历并回溯标记进程既有全部私有可写 4K 物理页**，同时覆盖 `refcount == 1` 就地 CoW 晋升路径，杜绝旧私有页逃逸擦除。

---

## 第 4 章 抢占式调度、三级单调 AgentRole QoS 与公平带 PIP

### 4.1 20 KiB `GuardedStack`、三策略热切换与同步唤醒抢占

VexelOS 多任务内核（`kernel/src/sched/`）为每个任务在高半虚拟池（`0xffff_f000_1000_0000`，256 槽位）分配 1 页未映射 Guard Page + 4 页 Buddy `RW+NX` 栈（20 KiB），任务退出通过延迟 `reap_queue` / `user_reap_queue` 在开中断安全点回收，杜绝自栈自释。`naked_asm!` `switch_context` 同步更新 `CR3`/PCID、`TSS.RSP0`、`PER_CPU.kernel_rsp0` 与 `CURRENT_USER_PROC_PTR` 并严格守恒 `IRQ_DISABLE_DEPTH`。

系统支持运行时零堆分配热切换三种经典调度策略，并配备 1024 条全序列化 `RDTSC` 轨迹环（`sched/trace.rs`）：

| 调度策略 | 核心算法与防漂移设计 | 唤醒抢占判定 (`should_preempt_for_wakeup`) |
| :--- | :--- | :--- |
| **Linux 6.6+ EEVDF**（默认） | 全整数定点 `VTIME_SCALE = 1024`（零 FP/SSE），40 项 `SCHED_PRIO_TO_WEIGHT` 表；跨 tick 保留余数 `vtime_rem` 防混合权重漂移，跨休眠保留有界符号 `vlag`；仅合格任务（$ve_i \le V$）按最早虚拟截止时间 $vd_i$ 调度 | 被唤醒任务合格（$ve \le V$）且当前任务失格或 $vd_{\text{woken}} < vd_{\text{cur}}$ 时立即抢占 |
| **Unix MLFQ** | 4 级队列 `Q0..Q3`（时间片 `2/4/8/16 ticks`），每 `100 ticks` 全局 Boost（`AgentRole::IdleGc` 跨 Boost 始终钳位在 `Q3`） | 被唤醒任务队列严格高于当前任务（`woken.mlfq_level < cur.mlfq_level`）时立即抢占 |
| **Round-Robin (RR)** | FIFO 就绪队列，固定 `4 ticks` 轮转 | 仅保留 RT 抢占，作为基准对照组量化队头阻塞 |

全部 6 条非 `IRQ0` 唤醒/派生路径（`on_input_irq`、`wake_for_semaphore`、`rt_mutex_unlock`、`wake_parent_for_child_exit`、`spawn_with_config`、`spawn_user_task`）统一接入 `should_preempt_for_wakeup`，彻底消除同步 `Semaphore::up()` 唤醒被迫等待下一 10 ms 时钟滴答的盲区。

### 4.2 三级单调 `AgentRole` QoS 与公平带 / 实时传递性 `PIP`

针对多 Agent 混合工作负载的尾延迟问题，M7 在调度器与 `RtMutex<T>` 中引入三级单调角色与公平带优先级继承：

- **单调公平带优先级梯队（不侵占硬实时带）**：
  $$\text{PRIO\_IDLE\_GC}\ (8,\ w=110)\ <\ \text{PRIO\_NORMAL / Worker}\ (10,\ w=1024)\ <\ \text{PRIO\_COORDINATOR}\ (12,\ w=9548)\ <\ \text{PRIO\_RT\_LOW}\ (25)$$
  进程角色由 `SYS_SANDBOX_CTL(SANDBOX_OP_SET_ROLE)` 配置，严格遵循**单调降权**安全法则（仅允许保持或降低角色，严禁 Worker 自行提权为 Coordinator，越权立即返回 `EPERM` 并写入 `ROLE_DENY` 审计项）；发生角色降级时立即复核 `NEED_RESCHED`；内核后台垃圾回收线程 `wt-trash-gc` 以 `AgentRole::IdleGc` 运行，在 EEVDF 下仅分配极低权重（`110`）、在 MLFQ 下永久钳位 `Q3`，确保回收绝不冲击控制面。
- **公平带 + 实时带统一传递性 `PIP`（`sync/rt_mutex.rs`、`sched/mod.rs`）**：
  - `RtMutex::lock()` 先执行有界环路检测（防自锁与 AB-BA 死锁，遇环返回 `Deadlock`），发生阻塞时沿等待链传递性捐赠有效优先级；
  - 当较高优先级的 `Coordinator (12)` 阻塞在 `Worker (10)` 持有的元数据锁（如 `/wt` Checkout 注册表锁）上时，除提升有效优先级外，调度器同步向持锁 `Worker` 传播**临时 EEVDF 权重（`9548`）/ 紧迫 `vdeadline` 与 MLFQ 队列提升**，并在解锁瞬间完整恢复原始权重与队列——在 B3 严苛四组单因子消融中，该单一机制将 P95 尾延迟从 `24,979,425 cyc` 直线压平至 **`55,775 cyc`（448× 降延，`pip=16`）**。

<div class="diagram-box">
<svg viewBox="0 0 920 265" width="100%" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="有界 20-Tick 火星探路者优先级反转与 PIP 优先级继承时序对比图">
  <rect x="0" y="0" width="920" height="265" rx="10" fill="#0f172a" stroke="#334155" stroke-width="1.5"/>
  <text x="460" y="25" text-anchor="middle" fill="#f8fafc" font-size="14" font-weight="700" font-family="Source Han Sans SC, Noto Sans, DejaVu Sans">有界 20-Tick「火星探路者」优先级反转 (PIP OFF) vs 优先级继承 (PIP ON) 时序对比</text>
  <text x="26" y="54" fill="#f87171" font-size="11.2" font-weight="700">A. PIP OFF（无优先级继承：mpf-high 被中等优先级 mpf-mid 抢占阻塞 22 ticks / 220 ms）</text>
  <text x="26" y="76" fill="#cbd5e1" font-size="10">mpf-high (P60)</text>
  <rect x="135" y="64" width="750" height="16" rx="2" fill="#1e293b"/>
  <rect x="195" y="64" width="540" height="16" rx="2" fill="#7f1d1d" stroke="#f87171" stroke-dasharray="3 2"/>
  <text x="465" y="76" text-anchor="middle" fill="#fecaca" font-size="9.5">BLOCKED ON bus_mutex (22 ticks / 548.89M cycles)</text>
  <rect x="735" y="64" width="56" height="16" rx="2" fill="#34d399"/>
  <text x="763" y="76" text-anchor="middle" fill="#052e16" font-size="9" font-weight="700">RUN</text>
  <text x="26" y="102" fill="#cbd5e1" font-size="10">mpf-mid (P40)</text>
  <rect x="135" y="90" width="750" height="16" rx="2" fill="#1e293b"/>
  <rect x="210" y="90" width="490" height="16" rx="2" fill="#f59e0b"/>
  <text x="455" y="102" text-anchor="middle" fill="#451a03" font-size="9.5" font-weight="700">CPU-BOUND SPIN (20 ticks 抢占持锁低优任务)</text>
  <text x="26" y="128" fill="#cbd5e1" font-size="10">mpf-low (P25)</text>
  <rect x="135" y="116" width="750" height="16" rx="2" fill="#1e293b"/>
  <rect x="135" y="116" width="60" height="16" rx="2" fill="#38bdf8"/>
  <rect x="700" y="116" width="35" height="16" rx="2" fill="#38bdf8"/>
  <text x="26" y="160" fill="#34d399" font-size="11.2" font-weight="700">B. PIP ON（传递性优先级继承：mpf-low 瞬时继承 P60，mpf-high 等待降至 2 ticks / 11.00× 加速）</text>
  <text x="26" y="182" fill="#cbd5e1" font-size="10">mpf-high (P60)</text>
  <rect x="135" y="170" width="750" height="16" rx="2" fill="#1e293b"/>
  <rect x="195" y="170" width="52" height="16" rx="2" fill="#7f1d1d" stroke="#f87171"/>
  <rect x="247" y="170" width="60" height="16" rx="2" fill="#34d399"/>
  <text x="277" y="182" text-anchor="middle" fill="#052e16" font-size="9" font-weight="700">DONE 2t</text>
  <text x="26" y="208" fill="#cbd5e1" font-size="10">mpf-mid (P40)</text>
  <rect x="135" y="196" width="750" height="16" rx="2" fill="#1e293b"/>
  <rect x="307" y="196" width="490" height="16" rx="2" fill="#f59e0b"/>
  <text x="552" y="208" text-anchor="middle" fill="#451a03" font-size="9.5" font-weight="700">仅在 mpf-high 完成后执行 (零优先级反转)</text>
  <text x="26" y="234" fill="#cbd5e1" font-size="10">mpf-low (P25)</text>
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

---

## 第 5 章 双标准存储底座与内核原生 `/wt` Checkout 引擎

### 5.1 块设备层、零堆 1024 桶页缓存与双标准磁盘底座（`ext4 RW` + `Btrfs RO`）

- **ATA PIO + Buddy `RamDisk` 回退（`drivers/ata.rs`、`drivers/block.rs`）**：ATA PIO 支持 LBA28/LBA48、浮空总线快速跳过、开中断 `TaskMutex` 序列化，并为 `CMD_CACHE_FLUSH` 配置独立 15 秒 PIT / 30M 轮询预算；无外挂物理盘或遇到未支持特性盘时，内核绝不篡改宿主介质，自动回退至由 Buddy 页帧支撑写叠加（显式追踪 `RAMDISK_OVERLAY_FRAMES`）的零配置 `RamDisk`。
- **零堆分配 1024 桶开放寻址 `PageCache`（`fs/page_cache.rs`）**：默认管理 128 帧真实 4 KiB Buddy 页，支持 `LRU` / `Clock` 热切换；M7 彻底将原 `BTreeMap` 索引替换为固定容量 **1024 桶线性探测开放寻址 `PageIndex`**（在 `PAGE_CACHE_IO` 开中断路径预分配，消除关中断路径堆分配；带至少 1 空槽哨兵保护与有界后移删除循环）；`discard_block()` 与 `abort_wal_blocks()` 均在 `PAGE_CACHE_IO` 下严格串行化。
- **标准 `ext4` RW 驱动（`fs/ext4.rs`）**：受控白名单覆盖 `4 KiB` 块、32-bit BGDT、Extent Tree（`EXT4_EXTENTS_FL = 0x0008_0000`，`EXT4_EXT_MAGIC = 0xF30A`，支持 depth `0..2` 分裂与未写入区间）与 `inode 8` JBD2 WAL：
  ```text
  [1. data=ordered 写盘+flush] → [2. 钉扎脏元数据主页(wal_pinned)]
    → [3. JBD2 Descriptor+日志块+flush] → [4. Commit+flush] → [5. 更新 s_start+flush]
    → [6. 解钉并 Checkpoint 主页+flush] → [7. 推进 s_sequence, 清零 s_start+flush]
  ```
  全部事务由 RAII **`Ext4TxGuard`** 托管：任意 `?` 早退、Step 1 数据写回失败或非 JBD2 写回错误均触发 `abort_tx()`，经 `page_cache::abort_wal_blocks()` 丢弃未提交脏页并重载干净前像（或立即冻结 `read_only = true`），防止后续 `vfs::sync_all()` 绕过 WAL 落盘；单锁原子 `unlink_bound` 根除 TOCTOU，全部冒烟与评测变更盘均通过宿主机 `e2fsck -fn == 0`。
- **原生 `Btrfs` RO 检查器（`fs/btrfs.rs`、`fs/crc32c.rs`）**：纯标量 256 项查表 Castagnoli CRC32C（零 SSE4.2），校验 Superblock、Chunk Tree 与多级 B-Tree 节点，真实解析 `FS_TREE (5)`、`subvol_rw (256, RW)` 与 `snap_ro (257, RDONLY)` `ROOT_REF` 子卷，经宿主机 `btrfs check --readonly == 0` 互验。

### 5.2 内核原生 `/wt` Checkout 文件系统引擎（`kernel/src/fs/checkout.rs`）

VexelOS 在统一 VFS 的 `/wt` 挂载点实现了原生 `WorktreeFs`（架构理念受 `stencil-hq/ovnfs` 隔离语义启发，100% 独立以 `no_std` Rust 原生重写并与内核进程安全、统一内存配额和调度器深度融合）：

1. **四类 `PathClass` 差异化语义分流**：
   - **`Source`**（源码文件）：执行写时复制（Copy-on-Write）落入沙箱 Upper `MemTier`，自动计算标量 FNV-1a/CRC32C 内容指纹，完整参与 `wt_diff`、`wt_snap`、`wt_fork` 与三路哈希冲突检测 `wt_apply`；
   - **`Cache`**（构建缓存/产物，如 `cache/app.o`、`target/*`）：零拷贝直通基线以消除重复拷贝开销，同时受单调 **`Change-Time Fence`** 保护——若基线文件在 Checkout 创建后被宿主机修改，旧 Checkout 自动屏蔽该更新，而新建 Checkout 立即看见最新版本；宿主机变更事件（含 `SYS_OPEN O_CREAT/O_TRUNC`、`write`、`unlink`、`mkdir`）通过 VFS 钩子沿祖先目录传播 `host_path_epoch`；
   - **`Local { is_secret }`**（本地状态与机密凭据，如 `.env`）：执行 Copy-Up 且永久排除在 `diff`/`snap`/`apply` 之外；标记为 `is_secret` 的路径在 `cap_mode` 下由内核强制拒绝返回 `EACCES` 并立即写入 `F4 AUDIT_RING`（`SECRET_DENY`）；
   - **`Hidden`**（隐藏目录/元数据）：向沙箱恒返 `ENOENT`。
2. **稳定 53-bit `Slot+Gen` `file_id`、Whiteout + `opaque` 与 $O(1)$ 目录 `Redirect`**：
   - 每个虚拟文件/目录分配唯一 **53-bit `file_id`**（内嵌 14-bit Checkout 代际 `generation` + Slot 索引 + 实体标识）；Checkout 销毁或槽位复用后，陈旧句柄在单 `REGISTRY` 锁覆写的 `stat_bound`/`read_bound`/`write_bound`/`unlink_bound` 中立即被核验并返回 **`ESTALE (-116)`**，消除跨代际别名碰撞与绑定 I/O TOCTOU；
   - 删除基线文件记录 Whiteout 墓碑；删除并重建目录标记 `opaque` 阻止已删基线成员“复活”；目录重命名采用 $O(1)$ **`Redirect`** 表映射（禁止目录自嵌套、重命名时重写嵌套子节点重定向、并将重定向正确投影至 `collect_source_changes`），无需递归拷贝整棵基线子树；
   - `capture_base_sources` 严格拒绝 `"/"`、`"/wt"`、`"/wt/*"`、`"/wt"` 祖先与 `"/proc"`，并防范全部基线回退路径重入 `/wt`，彻底消除同线程 `REGISTRY TaskMutex` 自死锁。
3. **$O(1)$ 不可变快照/派生、有界三路并发合并与异步 `IDLE_GC`**：
   - **`wt_snap` / `wt_fork`**：仅以 $O(1)$ 将当前可写 Upper 层封装进只读 `frozen_layers`（B1 实测 **`4,750 cyc`**），支撑并发 Agent 瞬间从同一中间探索态派生多个子分支；
   - **统一 `MAX_REVIEWABLE_DIFFS = 512` 有界审阅与 `wt_apply` 原子回滚**：底层 `readdir_bounded_by_id` 与前置有界 `collect_source_diff_summary` 对 `diff` 与 `apply` 统一施加 `512` 项硬上限（超限即返 `TooManyChanges / E2BIG`，严禁提交超出可审阅范围的未审差异）；全局 `APPLY_LOCK` 串行化提交，逐文件完整校验 `(b.size, b.mode, b.fnv64, b.crc32c)` 与基线实态——若宿主机基线发生任意内容、权限或文件长度漂移即刻拒绝返回 **`ECONFLICT (-117)`** 并写入 `WT_CONFLICT` 审计；校验通过后暂存前像，将 `ext4` JBD2 WAL 落盘与 `vfs::sync_all()` 共同纳入事务错误路径，任意 I/O 或刷盘失败立即执行完整 before-image 回滚并保留原 Checkout 不丢弃，成功则清空已提交 Upper/frozen 层并同步刷新基线快照；
   - **`wt_discard(if_touched)` 与 `wt-trash-gc`**：支持乐观并发保护（若丢弃期间检测到并发写入，返回 `ECONFLICT` 阻止误丢新补丁）；合法丢弃仅在 `TRASH_QUEUE` 锁内 $O(1)$ 摘除（B1 实测 **`20,900 cyc`**），由低权重的后台 `AgentRole::IdleGc` 线程 `wt-trash-gc` 异步擦除并归还 Buddy 页帧，同时提供确定性 `gc_drain()` 供同步核验零泄漏。

---

## 第 6 章 Ring 3 隔离、23 受控系统调用与 Capsicum 不可逆能力模式

### 6.1 每进程隔离、23 受控系统调用与 Capsicum 血缘绑定

<div class="diagram-box">
<svg viewBox="0 0 920 330" width="100%" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Ring 3 SYSCALL/SYSRET、23 受控系统调用与 Capsicum 不可逆能力模式安全架构图">
  <rect x="0" y="0" width="920" height="330" rx="10" fill="#0f172a" stroke="#334155" stroke-width="1.5"/>
  <text x="460" y="25" text-anchor="middle" fill="#f8fafc" font-size="14" font-weight="700" font-family="Source Han Sans SC, Noto Sans, DejaVu Sans">Ring 3 特权边界 (23 Syscall)、Capsicum cap_enter() + CAP_NET 与安全审计架构</text>
  <rect x="20" y="42" width="430" height="270" rx="7" fill="#1e293b" stroke="#38bdf8" stroke-width="1.3"/>
  <text x="34" y="61" fill="#38bdf8" font-size="11.2" font-weight="700">1. SYSCALL/SYSRET 边界与 23 受控系统调用</text>
  <rect x="34" y="70" width="402" height="44" rx="5" fill="#172554" stroke="#60a5fa"/>
  <text x="46" y="88" fill="#e2e8f0" font-size="10.2" font-weight="600">Ring 3 用户态 (9 个静态页级 W^X no_std ELF64)</text>
  <text x="46" y="103" fill="#94a3b8" font-size="9">独立 PML4 · 12-bit PCID · CR0.TS/EM 硬件封禁 x87/SSE</text>
  <text x="235" y="128" text-anchor="middle" fill="#fbbf24" font-size="9.3" font-weight="700">▼ SYSCALL → swapgs → 切至 PER_CPU.kernel_rsp0 ▼</text>
  <rect x="34" y="136" width="402" height="104" rx="5" fill="#0f172a" stroke="#f59e0b"/>
  <text x="46" y="153" fill="#fde68a" font-size="10.2" font-weight="600">Ring 0 系统调用分派 (user/syscall.rs · 23 Syscall)</text>
  <text x="46" y="168" fill="#cbd5e1" font-size="8.4">• 基础 I/O/内存/进程 (13): read/write/open(O_EXCL)/close/stat/unlink/</text>
  <text x="46" y="180" fill="#cbd5e1" font-size="8.4">  mmap_anon/yield/sleep/getpid/fork/exit/waitpid</text>
  <text x="46" y="194" fill="#a7f3d0" font-size="8.2">• Capsicum (4): cap_derive(200) · cap_revoke(201) · cap_rights(202) · cap_enter(203)</text>
  <text x="46" y="208" fill="#bae6fd" font-size="8.3">• AI-Native (3): sandbox_ctl(204) · wt_create(210) · wt_ctl(211)</text>
  <text x="46" y="222" fill="#7dd3fc" font-size="8.3">• 裸机网络 CAP_NET (3): net_connect(220) · net_resolve(221) · net_info(222)</text>
  <text x="46" y="234" fill="#94a3b8" font-size="8.2">• uaccess 逐页持锁钉扎 + 4 KiB 栈分块拷贝，异常仅终止进程 (-11/-4/-12)</text>
  <rect x="34" y="248" width="402" height="54" rx="5" fill="#14532d" stroke="#34d399"/>
  <text x="46" y="265" fill="#d1fae5" font-size="10.2" font-weight="700">▲ 统一 sanitize_user_frame(rip, rsp, rflags) ▲</text>
  <text x="46" y="281" fill="#a7f3d0" font-size="9">• 强验 RIP &lt; USER_LIMIT &amp;&amp; RSP &lt; USER_LIMIT (防 CVE-2012-0217)</text>
  <text x="46" y="294" fill="#a7f3d0" font-size="9">• RFLAGS 白名单掩码清洗 (强置 bit1|IF，清零 IOPL/TF/NT/RF/VM/AC)</text>
  <rect x="466" y="42" width="434" height="270" rx="7" fill="#1e293b" stroke="#a78bfa" stroke-width="1.3"/>
  <text x="480" y="61" fill="#c4b5fd" font-size="11.2" font-weight="700">2. 不可逆 cap_mode、CAP_NET 单端点白名单与安全审计环</text>
  <rect x="480" y="70" width="406" height="62" rx="5" fill="#0f172a" stroke="#34d399"/>
  <text x="492" y="87" fill="#a7f3d0" font-size="10" font-weight="700">不可逆 SYS_CAP_ENTER (203) + fork() 强制继承</text>
  <text x="492" y="102" fill="#cbd5e1" font-size="8.6">• 永久关闭全局环境权限：SYS_OPEN/UNLINK/WT_CREATE/DNS 返 ECAPMODE</text>
  <text x="492" y="116" fill="#cbd5e1" font-size="8.6">• 仅可访问已绑定单一 Checkout、既有能力 FD 与先序登记的单一 (IP,Port)</text>
  <rect x="480" y="142" width="198" height="68" rx="5" fill="#0f172a" stroke="#38bdf8"/>
  <text x="579" y="158" text-anchor="middle" fill="#bae6fd" font-size="9.8" font-weight="700">CAP_DERIVE / CAP_REVOKE</text>
  <text x="579" y="173" text-anchor="middle" fill="#cbd5e1" font-size="8.6">权限单调衰减 (parent &amp; mask)</text>
  <text x="579" y="186" text-anchor="middle" fill="#cbd5e1" font-size="8.6">覆盖文件与 TcpSocket 能力句柄</text>
  <text x="579" y="199" text-anchor="middle" fill="#fbbf24" font-size="8.4">跨 fork 级联吊销返 EREVOKED</text>
  <rect x="688" y="142" width="198" height="68" rx="5" fill="#450a0a" stroke="#f87171"/>
  <text x="787" y="158" text-anchor="middle" fill="#fecaca" font-size="9.8" font-weight="700">M7+M8 强安全拦截红线</text>
  <text x="787" y="173" text-anchor="middle" fill="#fca5a5" font-size="8.6">• 改绑 WT / 篡改端点 → ECAPMODE</text>
  <text x="787" y="186" text-anchor="middle" fill="#fca5a5" font-size="8.6">• 外连非法 IP / DNS → NET_DENY</text>
  <text x="787" y="199" text-anchor="middle" fill="#fca5a5" font-size="8.6">• Secret / 提权 / 抬配额硬拦截</text>
  <rect x="480" y="220" width="406" height="82" rx="5" fill="#0f172a" stroke="#64748b"/>
  <text x="492" y="237" fill="#e2e8f0" font-size="10" font-weight="700">64 条零堆分配结构化安全审计环 (AUDIT_RING_CAP = 64)</text>
  <text x="492" y="253" fill="#cbd5e1" font-size="8.7">• 完整事件覆盖: CAP_DERIVE · CAP_ENTER · CAPMODE_DENY · CAP_DENIED ·</text>
  <text x="492" y="267" fill="#cbd5e1" font-size="8.7">  CAP_REVOKE · CAP_REVOKED · USER_FAULT · SECRET_DENY · ROLE_DENY ·</text>
  <text x="492" y="281" fill="#fde68a" font-size="8.7">  MEM_QUOTA · WT_CONFLICT · NET_DENY（直通 Shell audit 与 F4 HUD）</text>
  <text x="492" y="294" fill="#94a3b8" font-size="8.4">• 支持 #PF 非阻塞写入，零堆分配，绝不拖慢或死锁故障隔离路径</text>
</svg>
</div>

### 6.2 完整 23 项受控系统调用清单（`kernel/src/user/syscall.rs`）

| 分类 | 系统调用号与名称 | 核心语义与安全边界 |
| :--- | :--- | :--- |
| **基础 I/O 与文件 (6)** | `0 SYS_READ`、`1 SYS_WRITE`、`2 SYS_OPEN`、`3 SYS_CLOSE`、`4 SYS_STAT`、`87 SYS_UNLINK` | `SYS_OPEN` 支持 `O_CREAT \| O_EXCL`，`SYS_UNLINK` 绑定目录与 inode 防 TOCTOU；`cap_mode` 下 `OPEN`/`UNLINK` 恒返 `ECAPMODE (-94)`；`SYS_CLOSE` 先从锁内摘除 `CapFdEntry` 再于 `IF=1` 锁外析构 |
| **内存与进程生命周期 (7)** | `9 SYS_MMAP_ANON`、`24 SYS_YIELD`、`35 SYS_SLEEP`、`39 SYS_GETPID`、`57 SYS_FORK`、`60 SYS_EXIT`、`61 SYS_WAITPID` | `MMAP_ANON` 受 `SandboxMemAccount` 硬限；`FORK` 强制继承 `cap_mode`、共享内存配额与能力 FD（但不继承每进程 Prompt） |
| **Capsicum 能力模型 (4)** | `200 SYS_CAP_DERIVE`、`201 SYS_CAP_REVOKE`、`202 SYS_CAP_RIGHTS`、`203 SYS_CAP_ENTER` | 权限单调衰减；`CAP_REVOKE` 跨 `fork()` 迭代级联吊销文件及 `TcpSocket` 能力句柄；`CAP_ENTER` 不可逆锁死环境权限 |
| **AI-Native 沙箱与 Checkout (3)** | `204 SYS_SANDBOX_CTL`、`210 SYS_WT_CREATE`、`211 SYS_WT_CTL` | `SANDBOX_CTL` 覆盖 `SET_ROLE` / `SET_MEM_QUOTA` / `BIND_WT` / `MAP_SHARED_2M` / `ENABLE_ZERO_ON_FREE` / **`ALLOW_NET_ENDPOINT (8)`** / **`GET_PROMPT (9)`**；`WT_CTL` 覆盖 `SNAP` / `FORK` / `APPLY` / `DISCARD` / `STAT` / `DIFF` / `OPEN` / `UNLINK` / `MKDIR` / **`LIST (12)`** |
| **裸机网络 `CAP_NET` (3)** | `220 SYS_NET_CONNECT`、`221 SYS_NET_RESOLVE`、`222 SYS_NET_INFO` | `NET_CONNECT` 返回受 Capsicum 管控的 `TcpSocket` 能力 FD（`cap_mode` 下仅放行先序登记的单一 `(ip, port)`）；`NET_RESOLVE` 在 `cap_mode` 下无条件拒绝返 `ECAPMODE` 防 DNS 隧道外泄；`NET_INFO` 只读返回 IP/掩码/网关/DNS/链路态 |

### 6.3 全部 9 个静态 `ET_EXEC` 页级 `W^X` Ring 3 ELF64 清单

全部用户程序均通过 `scripts/verify-iso.sh` 自动化反汇编与 `PT_LOAD` 4 KiB 跨段页级 `W^X` 核验（`xmm=0 x87=0 crc32=0`，禁止任意页同时具备可写与可执行权限）：

| 序号 | InitRD 路径 | 来源仓库 | 验证目标与作用 |
| :---: | :--- | :--- | :--- |
| 1–4 | `/bin/{hello,cow_demo,cap_demo,fault_demo}.elf` | `user/src/bin/` | 基础 `SYSCALL`、CoW `fork()` 隔离、Capsicum 衰减/`cap_enter`/跨进程吊销、`SIGSEGV (-11)` 故障隔离 |
| 5–6 | `/bin/{bench_syscall,sandbox_pipeline}.elf` | `user/src/bin/` | Suite 4 `RDTSC` 微基准与 Suite 5 旗舰 `demo workload` 跨子系统闭环 |
| 7 | `/bin/agent_demo.elf` | `user/src/bin/` | M7 6 步 AI-Native 闭环（`Fence`、`Secret`、`Role`、3-Way 冲突、`2M→4K`、硬配额熔断） |
| 8 | `/bin/net_demo.elf` | `user/src/bin/` | M8a 裸机网络与 `CAP_NET` 综合验证（DNS/IP/白名单篡改拒绝、HTTP `200 OK`、`CAP_REVOKE`、`fork()`+`SIGSEGV`、`SYS_CLOSE`） |
| 9 | `/bin/mini_pi.elf` | `third_party/mini-pi/` (`ycyc0421/mini-pi@1be4f3c`) | M8c 独立仓真实 Coding Agent（`no_std + alloc`、0 外部 Crate，在 `/wt/pi-agent` + 单端点 `CAP_NET` 下完成多轮 ReAct 改码） |

---

## 第 7 章 M8 裸机网络协议栈、`CAP_NET` 能力化隔离与独立仓 `mini-pi` 实战闭环

M8 将 VexelOS 从本地沙箱演示内核推进至**可真实联网运行独立 Coding Agent 的 AI-Native 执行内核**：在不引入任何第三方网络 Crate、不依赖任何 VirtIO 网卡的前提下，实现从 PCI Intel `e1000` 裸机驱动、原生 L2–L4 TCP/IP、Capsicum `CAP_NET` 单端点防外泄，到独立开源伴生仓 [`ycyc0421/mini-pi`](https://github.com/ycyc0421/mini-pi)（`/bin/mini_pi.elf` + 宿主机 `llm_bridge.py`）与协调者 `pi diff` → `pi apply` 原子落盘的完整闭环。

![VexelOS M8 裸机网络、CAP_NET 边界与 mini-pi 端到端闭环架构](./images/m8-net-minipi-arch.svg)

### 7.1 PCI 总线枚举与 Intel `e1000` 裸机网卡驱动加固（`drivers/{pci,e1000}.rs`）

1. **零 VirtIO PCI Mechanism #1 (`0xCF8`/`0xCFC`) 枚举**：支持直接扫描与 PCI-to-PCI 桥接二级总线递归枚举，识别主流标准 Intel 网卡设备 ID——包括 **`82540EM` (`0x100E`，QEMU 默认 `e1000`)**、**`82545EM` (`0x100F`，VMware 默认 `e1000`)**、`82574L` (`0x10D3`) 与 `82543GC` (`0x1004`)；无网卡时静默安全降级，确保 5 种无网卡冒烟模式 100% 绿灯。
2. **全量 Limine 物理内存图 BAR 重叠校验与 `memmap_truncated` 强拒绝**：
   - `buddy::init` 完整登记 Limine 内存图中的全部非 PCI-MMIO 物理区间（`Usable`、`BootloaderReclaimable`、`ExecutableAndModules`、`AcpiReclaimable`、`AcpiNvs`、`Framebuffer`、`BadMemory`）；若启动阶段内存图项数超过上界触发截断，置位 `memmap_truncated = true` 并强制 `buddy::overlaps_ram_or_reserved()` **fail-closed 拒绝映射任何 BAR**，杜绝恶意/异常 BAR0 覆盖内核或可用 RAM；
   - 配置 PCI Command 寄存器时使用精准 **16-bit 写操作**（绝不以 32-bit 写破坏高 16 位 Status W1C 清除位）；校验失败或 `CTRL.RST` 复位超时时，先经 `pci::disable_mem_and_bus_master()` 显式关闭 `MEM_SPACE | BUS_MASTER`，再释放全部已分配 DMA 帧，杜绝设备在帧释放后继续 DMA 踩踏内存。
3. **`UC (Uncacheable)` MMIO 映射与 Buddy DMA 环**：BAR0 经 `vmm` 显式映射为不可缓存 `UC`（`PWT | PCD`）并在 `F2` HUD 的 VMA 表中直观展示为 **`pci.e1000.mmio (128 KiB)`**；收发各维护 `32 × 2048B` Buddy 物理连续 DMA 缓冲环（零栈中转多段 TX 发送、RX 帧长严格限幅 `14..=1518` 并通过 `dropping_frag` 排空超长分片、TX 环满先释放锁退避重试防死锁）。

### 7.2 零第三方 Crate 原生 L2–L4 TCP/IP 协议栈与并发加固（`kernel/src/net/`）

`kernel/src/net/`（9 个模块、2,845 行纯 `no_std` Rust）完整实现 Ethernet II、ARP、IPv4、ICMP Echo、UDP、DHCPv4、DNS A 记录查询与 RFC 9293 TCP 客户端，并历经 5 轮 Carbon + Astra 双审完成以下核心并发与安全加固：

- **打破 `net::poll()` 16 KiB 栈递归重入**：引入 RAII 守卫 `IN_NET_POLL` 与非阻塞发送路径 `ipv4::try_send_parts()`；所有 RX 触发的 ICMP/TCP 回包、RTO 重传、窗口更新与 FIN 均走非阻塞发送，`arp::resolve()` 在 `IF=0`、持锁或 `IN_NET_POLL` 上下文下拒绝阻塞，根除协议栈重入爆栈。
- **RFC 9293 16 槽静态缓冲 TCP 引擎（`net/tcp.rs`）**：
  - 严格四元组匹配（源/目的 IP + 源/目的端口），落实 RFC 9293 `RST` 序列号窗口校验、对重复 `SYN+ACK` 与 Keepalive 探针回送 ACK、严格执行 `snd_wnd - in_flight` 发送流控，并跟踪 `last_adv_wnd` 在接收缓存腾空后主动发送窗口重开 ACK；
  - **`IF=1` 锁外 `SYS_CLOSE`**：`CapTable::close()` 仅在 `IrqSpinLock` 内摘除 `CapFdEntry`，释放锁并恢复 `IF=1` 后再执行 `Drop` 触发 `tcp::close()`，配合 PIT 停滞安全 `NetDeadline`（有界 `<= 10 ticks` + RDTSC 停滞预算），彻底消除关中断死锁与静默对端挂死；
  - **`fork()` 共享 TCP 套接字读互斥与零丢字节**：`TcpSocketFd` 引入 `read_busy: AtomicBool` 与 `IF=1` 礼让守卫 `lock_read()`，将 `peek_recv -> copy_to_user -> consume_recv` 串行化（且绝不在 `copy_to_user` 期间持有 `IrqSpinLock`），既消除多进程读竞态，又在非法用户指针触发 `EFAULT` 时完整保留未消费接收字节。
- **DNS 逐 Wire Label 防欺骗与 DHCPv4 强制 Option 54**：
  - `net/dns.rs` 将报文域名按 RFC 1035 逐 Wire Label 解码为 `Vec<Vec<u8>>` 进行忽略大小写精确比对（含字面 `'.'` 的畸形单标签永不匹配拆分域名），严格核验源 IP/53 端口、`TC=0` 未截断标志、Question 回显与最多 8 跳 CNAME 链；
  - `net/dhcp.rs` 拒绝截断 TLV，强制核验源端口 `67`、`OFFER` Option 54（Server ID）非零，且 `ACK` Option 54 非零并与选定 Server ID 及 `yiaddr` 严格一致。

### 7.3 Capsicum `CAP_NET` 单端点隔离与防外泄红线

1. **先序单端点白名单（`SANDBOX_OP_ALLOW_NET_ENDPOINT = 8`）**：进程必须在调用 `SYS_CAP_ENTER (203)` 之前一次性登记唯一允许通信的 `(ipv4_be, port)`（例如宿主机网关 `10.0.2.2:18080`）。进入 `cap_mode` 后，任何试图再次调用 `ALLOW_NET_ENDPOINT`（无论是修改为其他端点、清零还是重复写入同端点）均无条件拒绝返回 `ECAPMODE (-94)` 并写入 `CAPMODE_ALLOW_NET`。
2. **封禁 DNS 隧道外泄与任意外连**：进入 `cap_mode` 后，`SYS_NET_RESOLVE (221)` 永久返回 `ECAPMODE (-94)` 并写入 **`NET_DENY (CAPMODE_NET_RESOLVE)`**（彻底阻断通过编码子域名向外部 DNS 服务器外泄机密）；任何向非白名单地址发起的 `SYS_NET_CONNECT (220)`（如 `1.1.1.1:80`）均返回 `ECAPMODE (-94)` 并写入 **`NET_DENY (CAPMODE_NET_CONNECT)`**。
3. **`CAP_REVOKE` 即时熔断与每进程 Prompt 隔离**：`SYS_NET_CONNECT` 返回标准 Capsicum 能力描述符，协调者或父进程调用 `SYS_CAP_REVOKE (201)` 可立即跨 `fork()` 级联吊销活跃 TCP 套接字（后续读写返 `EREVOKED (-128)`）；任务提示词经 `UserProcess` 私有存储（`fork()` 不继承，进程退出及 `Drop` 时以 `write_volatile` 确定性擦除），由 `SANDBOX_OP_GET_PROMPT (9)` 单次受控读取。

### 7.4 独立伴生仓 [`ycyc0421/mini-pi`](https://github.com/ycyc0421/mini-pi) 实战闭环（`/bin/mini_pi.elf` + `llm_bridge.py`）

- **架构解耦与离线复现**：`mini-pi` 作为独立开源项目发布于 `https://github.com/ycyc0421/mini-pi`（MIT License，零外部 Crate 依赖），其锁定源码快照（commit `1be4f3c3f7e9753dc45505cecf6de748b3eba6b2`）完整镜像至 `third_party/mini-pi/` 并登记于 [`docs/THIRD_PARTY.md`](./THIRD_PARTY.md)，在不改动 VexelOS 根 `Cargo.lock` 的前提下支持 100% 离线编译出第 9 个 Ring 3 ELF `/bin/mini_pi.elf`。
- **`mini-pi-core`（20/20 单元测试）与 `mini-pi-vexel`（Fail-Closed 沙箱）**：
  - 纯 `no_std + alloc` 手写 HTTP/1.1 客户端（含 `chunked` 解码 `end.checked_add(2)` 防整数回绕校验）、递归下降 JSON 解析器与 ReAct 工具调度循环（`list_dir` / `read_file` / `write_file` / `edit_file` / `diff`）；
  - `/bin/mini_pi.elf` 启动后严格将 Checkout `pi-agent` 绑定于 `/mnt/ext4/.pi_workspace`（目录缺失或绑定失败立即 fail-closed 退出，绝不回退至根目录），登记 `gw:18080` 单端点后立刻 `SYS_CAP_ENTER()` 锁死沙箱；其全部修改仅写入 `/wt/pi-agent` 内存层，退出后由协调者通过 Shell 命令 **`pi diff`** 审查（512 项有界）、**`pi apply`**（经三路哈希 + `b.size` 检验写入 `ext4` JBD2 WAL + `IDLE_GC` 回收）或 **`pi discard`** 回滚（未处理会话受 `(wt_id, owner_pid)` 保护禁止静默覆盖，需显式 `pi --force`）。
- **宿主机零依赖桥接器 `llm_bridge.py`（`--self-test` 全通）**：纯 Python 3 标准库实现，负责将客户机明文 HTTP/1.1 协议桥接至宿主机 `--mode mock`（确定性 4 轮测试，故意下发读 `.env` 与连 `1.1.1.1:80` 工具调用以现场演练双拦截）、`--mode ollama`（本地模型）或 `--mode proxy`（HTTPS TLS 真实 LLM，密钥仅留宿主机环境变量）；内置 **`NoRedirectHandler`** 严格禁用 3xx 重定向（且不读取重定向体即关闭连接，防 SSRF 与 `Authorization` 凭据外泄），并在创建处理线程之前以 **`MAX_CONCURRENT_REQUESTS = 16`** 信号量拦截过载请求防止线程耗尽。

---

## 第 8 章 开中断 (`IF=1`) 四面板白盒遥测 HUD 设计与实测截图

### 8.1 `IF=1` 按需双缓冲采样与 `640×480` 窄屏兼容

VexelOS 的 4 面板 GOP HUD（`kernel/src/hud.rs`、`kernel/src/console.rs`）定位为内核内置白盒示波器：

1. **无内部锁快照预采集**：持 `CONSOLE` `TaskMutex` 渲染前先分模块只读采样，渲染阶段零堆分配、不嵌套子系统锁、保持开中断（`IF=1`，右下角按提交前后真实 `RFLAGS.IF` 实报 `~5Hz | 2xBUF (IF=1)`）。
2. **退出零泄漏与 PS/2 清队**：`HudController::exit_interactive()` 同步释放临时 `hud_backbuf` 与 2 MiB 演示页，调用 `ps2::drain_pending_events()` 排空残留键码防止退出键回流至 `vexel>` 命令行。
3. **`640×480` 窄屏与 `1280×800` 宽屏双适配**：F1 紧凑行高 `buddy_row_h=16` 保障 8 档 SLUB 行与 AI-Native MM 摘要行完整可见；F3 采用零堆分配定宽 72 列任务表；F4 宽屏展示全部 5 个挂载点（确保 **`/wt`** 可见）并单行汇总 `Checkouts` 与全部 6 项 `Denials`（含 `net=`）。

### 8.2 4 张最新 `1280×800` QEMU + OVMF/KVM + Intel `e1000` SLIRP 实测 HUD 截图

以下 4 张截图由 `scripts/capture-screenshot.sh` 驱动冻结生产镜像 `build/vexel-os.iso`（`sha256=23aca531d005e43c6e16ad97c5bbc30a3cb2bbfe9b8eb2ce1e6c313ca1ea20a0`）在 **QEMU + UEFI/OVMF + KVM + Intel `e1000` SLIRP + `llm_bridge.py --mode mock` (`1280×800 @ 32bpp`)** 中依次执行 `test-hugepage`、`demo fault`、`demo workload`、`demo agent`、`net info`、`demo net` 与 **`pi`**（保持 `/wt/pi-agent` 处于待审活跃态）后自动采集：

#### 面板一：`F1:Memory` — Buddy / SLUB 与活跃 `/wt/pi-agent` 配额/清零/裂变

![F1 Memory HUD：Buddy Order 0..10、SLUB 与活跃 WT-MemTier=1p AI-Native MM 遥测 QEMU 实测截图](./images/hud-f1-memory.png)

- 顶栏清晰呈现 `VexelOS v0.7.0 HUD | EEVDF | MEM 9/183M | UP 14.4s`，统一采用已用/总物理内存口径（`Used 9 / 183 MiB (4%)`，`free=174M (44726p) used=2209p`，`SLUB 108 active objs / 12 pages`）。
- 中部 Buddy 柱状图底部绿字实时呈现 M7/M8 AI-Native MM 摘要：**`AI-Native MM: Quota(act=1 hits=1) | Zero-on-Free=42p | 2M->4K Splits=1 | WT-MemTier=1p`**，清晰印证挂起待审的 `/wt/pi-agent` 正通过统一配额占管 `1p` 易失性 `WT-MemTier` 内存页，且累计已完成 `42p` 释放前确定性清零与 `1` 次硬配额精准拦截。

#### 面板二：`F2:VMM/PT` — 硬件多级页表遍历 (`walk_va`) 与 `pci.e1000.mmio` VMA

![F2 VMM/PT HUD：3 级 2 MiB 大页 walk_va 流水图与 pci.e1000.mmio VMA 表 QEMU 实测截图](./images/hud-f2-vmm.png)

- 顶栏实时反映 `Demand #PF: 22 | CoW #PF: 14 | 2M->4K Splits: 3 | CR3 PML4: 0x00000e533000 | NX:ON PCID:OFF SMEP:ON`；中部流水图呈现 `2M HugeDemo` 3 级遍历（`PML4[480] -> PDPT[0] -> PD[24] PS=1 (2 MiB LEAF) -> PT BYPASSED (HUGE)`）。
- 底部 13 条 VMA 清晰标识 `gop.framebuffer`、`ist1.guard`、受保护任务栈，以及 M8 裸机网卡驱动映射的 **`0xfffff00020000000 .. 0xfffff00020020000 (128 KiB) mmio pci.e1000.mmio`**。

#### 面板三：`F3:Sched/PIP` — 统一 TSC 甘特图、20t PIP 对照与 `wt-trash-gc`

![F3 Sched/PIP HUD：统一单调 TSC 甘特图、20t PIP 11.0x 与 wt-trash-gc QEMU 实测截图](./images/hud-f3-sched-pip.png)

- 右上卡片实测展示 `[P]` 有界 20-tick PIP 对照（`PIP OFF: 22 ticks / 220ms` vs `PIP ON: 2 ticks / 20ms | ~11.0x faster`），中部统一 TSC 甘特图以琥珀/翠绿竖线标出 `PipInherit` / `PipRestore`；底部实时任务表可见内核异步回收线程 **`TID 38 wt-trash-gc`** 以 `PRIO 8/8` 稳定钳位在 `MLFQ Q3`。

#### 面板四：`F4:FS/Audit` — 活跃 `/wt/pi-agent` 与 `NET_DENY` / `SECRET_DENY` 审计环

![F4 FS/Audit HUD：活跃 /wt/pi-agent、CAP_NET NET_DENY 与 mini-pi SECRET_DENY 安全审计环 QEMU 实测截图](./images/hud-f4-fs-audit.png)

- 左上展示 Page Cache 命中率 `98.8%`（`Hits=2866 Misses=34, Occupancy=20/128 pages, Dirty=0`）；右上完整列出 5 大 VFS 挂载点（含 **`/wt checkout RW`**）及 3 个真实 Btrfs 子卷（`FS_TREE`、`subvol_rw [rw]`、`snap_ro [ro]`）。
- 下半安全审计面板汇总 **`Checkouts: active=1 snaps=1 fence=1 trash=0 (mem=1p) | Denials: capmode=9 secret=2 quota=1 conflict=2 role=2 net=3`**；底部审计环（SEQ 26–44）按序实录 `demo agent`（`WT_CONFLICT`、`ROLE_DENY`、`MEM_QUOTA`）、`demo net`（**`NET_DENY (CAPMODE_NET_RESOLVE / CAPMODE_NET_CONNECT)`**、`CAPMODE_DENY (CAPMODE_ALLOW_NET)`、`CAP_REVOKE`、`CAP_REVOKED`、`USER_FAULT`）以及 `/bin/mini_pi.elf` 现场触发的 **`CAP_ENTER`** → **`SECRET_DENY (SECRET_PATH_BLOCKED)`**（拦截 `.env`）→ **`NET_DENY (CAPMODE_NET_CONNECT)`**（拦截 `1.1.1.1:80`）完整安全因果链。

---

## 第 9 章 全栈测试验证、Suite 1–6 实证评测与客观工程收敛边界

### 9.1 冻结镜像、页级 `W^X` 洁净门禁与六模式自动化冒烟验证

- **冻结生产镜像**：`build/vexel-os.iso`（`31,377,408` 字节，SHA-256 `23aca531d005e43c6e16ad97c5bbc30a3cb2bbfe9b8eb2ce1e6c313ca1ea20a0`，冻结内核基线 `7c3f3e7`）。
- **`make verify-iso` 只读门禁全绿**：AWK 反汇编解析器自测通过（清白负例 `0` 误报、正例全拦截）；BIOS + UEFI 双 El Torito 引导项与 `/notices/` 三份许可文件逐字节一致；生产内核 `xmm=0 x87=0 crc32=0 out_f4=0 in_f4=0 mov_f4=0 smoke=0`；全部 **9 个** Ring 3 静态 `ET_EXEC` ELF（含 `/bin/net_demo.elf` 与 `/bin/mini_pi.elf`）均通过跨 `PT_LOAD` 4 KiB 页级 `W^X` 审计且 `xmm=0 x87=0 crc32=0`。
- **伴生独立仓单元测试全绿**：`mini-pi-core`（`cargo test --offline`）**`20/20 PASS`（0 warnings）**，`third_party/mini-pi/bridge/llm_bridge.py --self-test` 全绿（含 `NoRedirectHandler` 零 body 读取与并发限流自检）。
- **`make test-smoke` 六模式自动化冒烟矩阵**：

| 测试模式 | 固件 / 存储 / 网络后端 | 串口配置 | 验证结果 |
| :--- | :--- | :--- | :--- |
| **1. BIOS + ATA** | Legacy BIOS · 可写 `ata-pio` `ext4` + RO `btrfs` · `-net none` | `-serial stdio` | **78/78 串口标记**（含 M7a 回归、`WORKLOAD PASS`、`AGENT DEMO PASS`）+ 退出码 `33` + `e2fsck -fn == 0` + 0 临时残留 |
| **2. UEFI + ATA** | UEFI OVMF · 可写 `ata-pio` `ext4` + RO `btrfs` · `-net none` | `-serial stdio` | **78/78 串口标记** + 退出码 `33` + `e2fsck -fn == 0` + 0 临时残留 |
| **3. UEFI ISO-Only** | UEFI OVMF · 零外挂盘 -> `limine-ramdisk` 回退 · `-net none` | `-serial stdio` | **78/78 串口标记** + 退出码 `33` + `PAT WC` 核验 |
| **4. BIOS `-serial none`** | Legacy BIOS · `limine-ramdisk` · `-net none` | `-serial none` | 退出码 `33` / 无卡死降级验证 |
| **5. UEFI `-serial none`** | UEFI OVMF · `limine-ramdisk` · `-net none` | `-serial none` | 退出码 `33` / 无卡死降级验证 |
| **6. UEFI + ATA + `e1000` SLIRP** | UEFI OVMF · `ata-pio` `ext4`/`btrfs` + **Intel `e1000` SLIRP + `llm_bridge.py --mode mock`** | `-serial stdio` | **DHCP (`10.0.2.15`) + `/bin/net_demo.elf` (CHECK1–6) + `/bin/mini_pi.elf` 4 轮 ReAct (`.env` `SECRET_DENY` + `1.1.1.1:80` `NET_DENY`) + `wt_apply` + 宿主机 `debugfs` 校验 `/.pi_workspace/src/app.rs` + `e2fsck -fn == 0` + `btrfs check == 0` + `active_tcp=0 buddy_leaked=0 slub_leaked=0`** |

### 9.2 Suite 1–6 量化微基准与 AI-Native 评测分析（逐字对齐 `docs/BENCHMARKS.md`）

> **评测环境**：由 `scripts/run-bench.sh` 直接驱动冻结生产 ISO（`sha256=23aca531...`，内核基线 `7c3f3e7`）于 **QEMU 8.2.2 (`q35`, `256 MiB`, `-vga std` `1280×800`, UEFI OVMF, KVM `-cpu host`)** 实测，CPU `AuthenticAMD`（PIT 标定 `est_mhz=2494 MHz`, `tsc_per_tick=24945646`, `tsc_hz=2494564600 Hz`），激活硬件位 `NXE=true`、`CPUID.PCID=false / CR4.PCIDE=false`（自动回退全刷 `CR3`）、`SMEP=true`，全程 `lfence; rdtsc; lfence` 硬件序列化，跑后变更 ATA `ext4` 盘 `e2fsck -fn == 0`、只读 `btrfs check --readonly == 0`。

#### 一、Suite 6（M7 核心实证）：`demo agent` 闭环与 `bench-agent`（B1–B4）

**1. 6 步 AI-Native 闭环（`demo agent` / `/bin/agent_demo.elf`）**

| 验证环节 | 实测证据 | 判定 |
| :--- | :--- | :---: |
| **Checkout 隔离与 Change-Time Fence** | `fence_masks=+1`（旧 Checkout 屏蔽宿主机 `cache/app.o` 更新，新 Checkout 立即可见） | `PASS` |
| **Capsicum + Secret + Role 审计** | `secret_deny=+1`, `capmode_deny=+4`, `role_deny=+2`（全量进入 `F4 AUDIT_RING`） | `PASS` |
| **三路哈希冲突 + `if-touched` 乐观丢弃** | `conflict_deny=+2`（`ECONFLICT=-117`，`ext4` 主树经 JBD2 WAL 保持完整一致） | `PASS` |
| **`2M→4K` CoW 裂变 + 统一硬配额围栏** | `cow_2m_splits=+1`, `quota_deny=+1`, `zero_on_free=+13p`（失控 Worker `-12`，兄弟 `0`） | `PASS` |
| **零泄漏与干净磁盘收口** | `exit=0`, `wall=3,523,390,475 cyc`, `buddy_leaked=0`, `slub_leaked=0`, `scratch_clean=true` | **`AGENT DEMO PASS`** |

**2. B1 — 工作树隔离效率（`Copy-All` vs `Source-Only` vs `VexelOS Checkout`，3 轮）**

> **持久化边界声明**：测试基线包含 4 个 `Source`（共 8 KiB）+ 8 个 `Cache`（共 32 KiB，合计 40 KiB）。`Copy-All` 与 `Source-Only` 对每个复制文件均同步经 `ext4` JBD2 WAL + 硬件 `ATA CMD_CACHE_FLUSH` 落盘；`VexelOS Checkout` 将探索期暂态编辑存放于易失性 Buddy `MemTier`（零盘回写），仅在显式调用 `wt_apply` 采纳补丁时执行 `ext4` JBD2 WAL 持久化；后台垃圾回收 `gc_drain` 独立单列测报。

| 模式 | Create (`med cyc` / `us`) | Single Edit (`med cyc`) | Snap + Fork (`med cyc`) | Discard (`med cyc`) | 额外 RAM (`pages`) | `ext4` 磁盘回写次数 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Traditional Copy-All (40 KiB, WAL)** | 23,315,319,524 (9,346,448 us) | 1,676,233,009 | 25,325,966,628 | 29,807,551,531 | — | 791 |
| **Source-Only Copy (8 KiB, WAL 对照)** | 9,223,396,074 (3,697,397 us) | — | — | — | — | 152 |
| **VexelOS Checkout (`MemTier` + `trash`)** | **552,925 (222 us)** | **227,550** | **4,750** | **20,900** | **1** | **0** |

- **显式采纳提交（`wt_apply`，1 变更文件经 `ext4` JBD2 WAL + 回读校验）**：`1,963,891,228 cyc`（`787,268 us`），`ext4` 回写 `31` 次；
- **后台 `IDLE_GC` 异步回收（`gc_drain`，2 个已丢弃 Checkout）**：`2,150 cyc`（彻底解耦于前台 `discard` 热路径）。

**3. B2 — 2 MiB 共享模板扫描（奇偶 `(r & 1)` 严格交替，9 轮）、实测裂变增量与硬配额**

| 评测指标 | 4 KiB 映射 / 整块 2 MiB 私有拷贝 | 2 MiB 共享模板 (`2M→4K` CoW) | 核验状态 |
| :--- | ---: | ---: | :--- |
| **512 页只读指针追逐 (`med` / `p95` cyc)** | 66,200 / 74,975 | **26,650 / 44,950** | 严格奇偶 `(r & 1)` 交替，同块 2 MiB 物理内存 |
| **单页写入物理内存增量** | 2048 KiB（Buddy Δ = 512p） | **4 KiB**（Account Δ = 1p，**512×** 节省） | 实时增量实测（`cow_2m_splits=+1`） |
| **统一硬配额围栏（VM + MemTier）** | 无硬边界 | 强制触发硬墙（`quota_blocked=true`） | 兄弟沙箱零连坐 |

**4. B3 — 多 Agent 混合负载四组严格单因子调度消融（16 次工具调用，2 CPU Workers + `Worker` Trash 负载）**

> **消融严谨性设计**：相邻两组严格只翻转 **1 个变量**（`RR→EEVDF`、`PIP OFF→ON`、`SyncGC→IDLE_GC`）；全部 4 组中 `b3-worker-0`（持锁者）、`b3-worker-1`（CPU 竞争者）与 `b3-trash-load` 均以 `AgentRole::Worker` 运行（仅内核 `wt-trash-gc` 为 `AgentRole::IdleGc`），测量窗口完整覆盖从 `Semaphore::up()` 唤醒 `b3-coord`（`Coordinator`, `prio=12, w=9548`）到抢占获取竞争 `RtMutex` 并完成 `checkout::stat_checkout()` 的端到端周期：

| 消融组（调度器 + PIP + 垃圾回收） | 端到端中位数 (`cyc`) | P95 尾延迟 (`cyc`) | 均值 (`cyc`) | 完成次数 | `PIP` 继承次数 | 因果归因（单一变量 Δ） |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| **1. `RR + PIP OFF + SyncGC`**（基线） | 1,196,718,138 | 3,291,047,729 | 1,265,281,616 | 16 | 0 | 队头阻塞 + 锁反转 + 同步回收三重叠加 |
| **2. `EEVDF + PIP OFF + SyncGC`**（+Δ1） | 48,800 | 24,979,425 | 4,721,173 | 16 | 0 | **纯 EEVDF 唤醒抢占**：中位数压平 24,523×，但锁反转仍残留 25.0M P95 尖峰 |
| **3. `EEVDF + PIP ON + SyncGC`**（+Δ2） | 49,050 | **55,775** | 49,212 | 16 | **16** | **纯公平带 PIP 锁继承**：P95 较第 2 组再压平 **448×**，均值压平 95.9× |
| **4. `EEVDF + PIP ON + IDLE_GC`**（+Δ3） | **48,125** | 58,925 | **48,443** | 16 | **16** | **纯低权重异步 `IDLE_GC`**：中位数与均值进一步收敛（`48.1K / 48.4K`），P95 保持 `58.9K`（较第 2 组仍压平 424×） |

**5. B4 — 安全隔离诚实开销（32 轮，无修饰实测成本）**

安全机制从不免费。VexelOS 明确实测并公开每一项内核安全原语的单次 CPU 周期代价：

| 安全隔离原语 | 基线 (`med` / `p95` cyc) | 加固路径 (`med` / `p95` cyc) | 诚实实测增量 (`delta cyc/op`) |
| :--- | ---: | ---: | ---: |
| **Checkout Overlay + PathClass + Fence 查表** | 30,725 / 53,900 | 84,425 / 101,175 | **`+53,700 cyc`** |
| **PathClass (`Secret`) + Capsicum 权限校验** | — | 725 | **`725 cyc`** |
| **`Zero-on-Free` 4 KiB 物理页擦除** | 150（普通释放） | 550 / 575 | **`+400 cyc / 4 KiB 页`** |

全套 M7 基准结束后严格通过 `buddy_leaked=0`、`slub_leaked=0`、`slub_large_leaked=0` 零泄漏硬断言。

#### 二、基础内核全栈微基准与跨子系统闭环（Suite 1–5 摘要）

| 套件 | 核心指标 | 实测结果（冻结 ISO `23aca531...`） | 核验状态与口径 |
| :--- | :--- | :--- | :--- |
| **Suite 1 · 内存** | 16 轮 4K vs 2M 冷 TLB 指针追逐；Buddy & SLUB | 4K `38,250` (`74 cyc/op`, IQR `25`) vs 2M `33,125` (`64 cyc/op`, IQR `25`, max `~36.4 us`) → **1.15×**；Buddy O0 `218` / O9 `108 cyc/op`；SLUB 64B `223` / 512B `221 cyc/op` | `buddy_leaked=0`（追逐计时不含前置 `CR3` 刷新，属宿主相关观测值） |
| **Suite 2 · 调度与 PIP** | `RR` / `MLFQ` / `EEVDF` 切换、非 IRQ0 `SemWake2Dispatch` 与 20-tick PIP | 切换 `946` / `535` / `685 cyc/sw`；`SemWake2Dispatch` `RR 64,846,619 (13t)` vs **`MLFQ 1,510 (0t)`** vs **`EEVDF 4,990,465 (1t)`**；PIP `22t (548.78M cyc)` → **`2t (49.85M cyc)`**（**11.0×**） | `PipInherit=1 / PipRestore=1` |
| **Suite 3 · 存储与页缓存** | 隔离 Page Cache (`cap=16, 160 ops`) & `ext4` 128 KiB I/O | **LRU `60.0%`** (`96/64`, 48 evict) vs **Clock `45.0%`** (`72/88`, 72 evict)；`ext4` WAL+介质刷盘写 **`12 KiB/s`**（`27.39B cyc`）；**warm-cache read+verify（100% 内存页缓存命中，非物理磁盘介质吞吐）** `722,939 KiB/s`（`441,675 cyc`） | `verified=true`, `cleaned=true`, `e2fsck -fn == 0`, `btrfs check == 0` |
| **Suite 4 · Ring 3** | `/bin/bench_syscall.elf`（`CPUID.PCID=false` 回退全刷 `CR3`） | `SYS_GETPID` **`235 cyc/call`**（1000 次）；`fork()` `102,375 cyc`；4 页 CoW `#PF` **`2,406 cyc/page`**（`cow_pf_delta=+6`） | `exit=0`, `buddy_leaked=0`, `pc_delta=0`, `slub_leaked=0` |
| **Suite 5 · 跨子系统闭环** | **`demo workload`** (`/bin/sandbox_pipeline.elf`) | `SemWake` `64.86M (13t) → 4.99M (1t)`；`PIP` `22t → 2t`；`cow_pf=+4`, `cap_enter=+1`, `ECAPMODE=+1`, `EACCES=+1`, `revokes=+2`, Btrfs `84B` → ext4 WAL 一致 | **`WORKLOAD PASS`**（`buddy_leaked=0`, `slub_leaked=0`, `scratch_clean=true`） |

### 9.3 工程收敛边界与诚实声明

经 M0–M8 多轮独立对抗审查，VexelOS 明确界定并客观披露以下工程边界，不作超范围宣称：

1. **单核 BSP 与网络协议边界**：当前内核面向资源受限单核虚拟机设计（保留 `PerCpuScratch` 与 `TaskMutex` 以平滑演进 SMP），不包含多核 AP 启动；M8 网络栈实现了零第三方 Crate 的 PCI Intel `e1000` + IPv4 / ARP / ICMP / UDP / DHCPv4 / DNS A / 16 槽 RFC 9293 TCP 客户端，为保持内核零密码学外部依赖与最小 TCB，TLS 终结与 LLM API 密钥管理由宿主机 `llm_bridge.py`（`--mode proxy` / `ollama` / `mock`）承担，客户机沙箱永不接触上游凭据。
2. **持久性与吞吐口径区分**：Suite 3 读吞吐（`722,939 KiB/s`）为 **warm-cache read+verify**（100% 内存页缓存命中，不代表物理介质吞吐），写吞吐（`12 KiB/s`）如实包含 `ata-pio` 逐字 VM-Exit 与 JBD2 多次硬件刷盘开销；B1 中 `VexelOS Checkout` 探索态驻留易失性 Buddy `MemTier`，仅显式 `wt_apply` 提供断电级 `ext4` JBD2 WAL 持久性。
3. **跨平台实机验收状态**：全部 6 模式冒烟（含 Mode 6 `e1000` SLIRP + `llm_bridge.py --mode mock`）、Suite 1–6 基准与 4 张 HUD 截图均在 **QEMU + UEFI/OVMF + KVM** 虚拟机中实测采集；VMware 实机方面，**`35d529f` 修复版已由项目所有者实机确认**，**`7c3f3e7` 终版待项目所有者按 [`docs/VMWARE_CHECKLIST.md`](./VMWARE_CHECKLIST.md) 完成最终实机点验（含 M7 闭环与 M8 Intel `e1000` `82545EM` `0x100F` NAT 联网点验）**。
4. **既有 M1 `KERNEL_VMAS` 容器与文件系统白名单边界**：内核全局 `KERNEL_VMAS` 沿用 `BTreeMap`（用户进程侧已实施强配额与 256 帧内核余量保护），极端堆 OOM 下内核 VMA 登记属既有不可恢复边界；`ext4` RW（含无 RTC 下的合成 `i_dtime = 1_765_200_000`）与 `Btrfs` RO 均严格执行受控特性白名单，超出白名单的外部盘 fail-closed 保护原盘不写入。

---

## 第 10 章 构建复现、VMware 实机验收与 9 单元课程教学应用

### 10.1 锁定工具链容器化复现

宿主机仅需 `docker` 与 `make`（容器锁定 `nightly-2026-12-08`、`Cargo.lock` 与 Limine `v9.6.7`，`third_party/mini-pi/` 支持 100% 离线构建）：

```bash
make docker-image               # 1. 构建容器化工具链与 QEMU/OVMF 环境
make all                        # 2. 离线编译 9 个 Ring 3 ELF (含 mini_pi.elf) 与生产内核 -> build/vexel-os.iso
make verify-iso                 # 3. 执行只读 El Torito /notices/ 与 9/9 ELF 页级 W^X 洁净门禁
make test-smoke                 # 4. 执行 6 模式全栈冒烟（含 Mode 6 e1000+mini-pi 端到端 + debugfs/e2fsck/btrfs）
make bench                      # 5. 驱动生产 ISO 运行 Suite 1–6 (含 B1–B4) -> docs/BENCHMARKS.md
bash scripts/build-docs-pdf.sh  # 6. 离线生成全开源字体设计文档 PDF -> docs/VexelOS-系统设计文档.pdf
make run                        # 7. UEFI/OVMF + Intel e1000 SLIRP 启动（NET=0 关闭网卡，make run-bios 走 BIOS）
```

### 10.2 VMware 实机点验与希冀 GitLab（`VexelOS`）交付规范

默认 `build/vexel-os.iso` 零 VirtIO 依赖、生产核零 `0xf4` 调试退出指令，推荐以 **Other 64-bit / 512 MB RAM / UEFI（关 Secure Boot）或 Legacy BIOS / CD-ROM 挂载 ISO + 默认 Intel `e1000` (`82545EM`, `0x100F`) NAT 网卡** 启动。`35d529f` 修复版已由项目所有者在 VMware 实机确认，针对当前冻结终版 `7c3f3e7`，请按 [**《VMware 实机验收与希冀 GitLab 交付手册》**](./VMWARE_CHECKLIST.md) 完成包含 M7 闭环与 M8 Intel `e1000` NAT 联网链路在内的最终实机点验；远端希冀 GitLab 仓库展示名统一写作 **`VexelOS`**（切勿修改系统生成的 URL slug）。

### 10.3 9 单元操作系统原理课程实验体系

[**《VexelOS 操作系统原理教学实验指导书》**](./TEACHING_MANUAL.md) 提供 9 个循序渐进的实机实验：实验一（Buddy/SLUB 与大页拆分）、实验二（TLB 指针追逐与序列化 `RDTSC`）、实验三（EEVDF/MLFQ/RR 与 20-tick PIP）、实验四（Page Cache `LRU` vs `Clock`）、实验五（`ext4` JBD2 与 `Btrfs` 宿主机互操作）、实验六（Ring 3 `SYSCALL` / CoW `fork()` / Capsicum `cap_enter`）、实验七（`demo workload` 跨子系统综合闭环）、实验八（AI-Native 多 Agent 并发 Checkout、硬配额与四组单因子消融），以及 M8 全新推出的 **实验九：裸机 Intel `e1000` 网络、`CAP_NET` 单端点防外泄与 `mini-pi` 联网 Coding Agent 沙箱实验**。

---

## 第 11 章 AI 辅助开发合规披露专章、开源协议与参考文献

### 11.1 AI 辅助开发合规声明（严格对齐章程第八条与评审准则六字段）

依据 **2026 全国大学生计算机系统能力大赛 · 操作系统设计赛** 章程第八条，本项目自 Day-1 起建立透明、可追溯、逐提交可审计的 AI 辅助开发披露体系（完整台账见 [docs/AI_USAGE.md](./AI_USAGE.md)）：

| 披露字段 | 合规披露详情 |
| :--- | :--- |
| **1. 工具与模型清单** | 主实现与文档协作：**`Antigravity Agent (Gemini)`**；独立只读对抗审查：**`Carbon`**（M6/M7/M8 架构定位、安全与基准严谨性多轮深度复审）与 **`Astra`**（M0–M8 全周期多轮独立只读代码、内存、并发、网络、文件系统与合规审计）。全仓 Markdown、SVG、PDF 与 commit trailer 严格使用干净名称，**零代理/网关前缀**。 |
| **2. 使用场景** | 合规工程脚手架、Rust `no_std` 内核/用户态/网络栈/伴生 Agent 模块编码辅助、跨模型独立只读缺陷排查与边界对抗评审、自动化构建/冒烟/微基准脚本编写、以及系统设计与教学实验文档排版整理。 |
| **3. 产出范围** | 覆盖 M0–M8 全周期核心源码、独立伴生仓 `mini-pi`、6 模式自动化回归、基准脚本与 `docs/` 体系文档；主要特性开发与审查提交均遵循仓库 [`.gitmessage`](../.gitmessage) 模板规范并携带 `AI-Assisted`、`AI-Tool`、`AI-Scope` 三项标准 Trailer，少量单行微修提交（`43e160d`、`a60935c`、`c710406`）为保留冻结提交历史未改写，均已在 [docs/AI_USAGE.md](./AI_USAGE.md) 完整交叉登记。 |
| **4. 人工主导决策与实机验收** | 参赛团队全程主导核心命题演进（从白盒教学底座 → AI-Native 并发执行内核 → M8 裸机联网 `mini-pi` 闭环）、选型收敛边界、依赖红线（1 个直接 Crate、伴生仓 0 外部 Crate、零 FP/SIMD 门禁）、多轮交叉审查裁决，并亲自负责 **VMware 实机验证（已实机确认 `35d529f` 修复版，并负责 `7c3f3e7` 终版含 `e1000` NAT 在内的实机点验）** 与最终交付封板把关。 |
| **5. 独立对抗审查缺陷闭环** | M0–M8 累计经 Carbon 与 Astra 独立对抗审查闭环数十项缺陷，**M8 五轮双审**代表性高危闭环：<br>• **`SYS_CLOSE` `IF=0` 死锁 / `net::poll()` 16 KiB 栈递归**：`CapTable::close` 锁外 `IF=1` 析构触发有界 `tcp::close`；`IN_NET_POLL` 守卫 + 非阻塞 `try_send_parts` 根除重入爆栈；<br>• **`mini-pi` `chunked` `end+2` 回绕 & `llm_bridge.py` 加固**：`http.rs` `checked_add(2)` 防溢出；零体读取 `NoRedirectHandler` 禁 3xx + 线程前 `MAX_CONCURRENT_REQUESTS=16` 限流；<br>• **PCI BAR 全图校验与 `memmap_truncated` 强拒绝**：登记 Limine 全部非 MMIO 区间，截断时 fail-closed 拒映 BAR，失败先 16-bit 写清零 `MEM\|BME`；<br>• **DNS 逐 Wire Label & `fork()` 共享套接字读互斥**：逐标签解码阻断 `'.'` 注入；`TcpSocketFd::read_busy` 串行化 `peek→copy_to_user→consume`；<br>• **`apply` 清层与 `b.size` 冲突校验**：补齐 `b.size != live_len` 冲突比对、512 项上限与 `sync_all` 失败回滚。 |
| **6. 第三方来源与独立性核验** | 根仓仅 1 直接 Crate（`limine 0.5.0`）；独立仓 [`ycyc0421/mini-pi`](https://github.com/ycyc0421/mini-pi)（`@1be4f3c`，MIT，0 外部 Crate）镜像至 `third_party/mini-pi/` 并登记于 `docs/THIRD_PARTY.md`；`/wt` 理念致谢 `stencil-hq/ovnfs`（MIT），100% 原生 `no_std` Rust 原创。 |

### 11.2 开源协议与工程致谢

- **协议边界**：源代码与构建工程采用 [MIT License](../LICENSE)；文档与配图采用 [CC BY-SA 4.0](./LICENSE-DOCS.md)。离线 PDF 由 [`scripts/build-docs-pdf.sh`](../scripts/build-docs-pdf.sh) 仅嵌入开源字体（`Source Han Sans SC` / `Noto Sans` / `DejaVu Sans Mono`）生成，单次构建 SHA-256 仅作参考指纹。
- **第三方台账**：见 [THIRD_PARTY.md](./THIRD_PARTY.md)（Limine `v9.6.7-binary`、Spleen 8×16、`limine 0.5.0`、`bitflags 2.13.2`、伴生仓 `ycyc0421/mini-pi@1be4f3c` 及 `stencil-hq/ovnfs` 理念致谢）。

### 11.3 主要参考资料

1. Intel® 64 and IA-32 Architectures SDM, Vols. 1–3; Intel® PCI/PCI-X Gigabit Ethernet Controllers SDM (`82540EM`/`82545EM` `e1000`).
2. IETF RFC 9293 (TCP), RFC 791 (IPv4), RFC 826 (ARP), RFC 2131 (DHCPv4), RFC 1035 (DNS).
3. Limine Boot Protocol Specification (Base Revision 3), `v9.6.7-binary`.
4. Linux Kernel Documentation: *EEVDF Scheduler (Linux 6.6+)*, *Buddy & SLUB Allocator*, *ext4 Disk Layout & JBD2 Journaling*, *Btrfs On-Disk Format*.
5. R. N. M. Watson et al., *Capsicum: Practical Capabilities for UNIX*, USENIX Security Symposium, 2010.
6. L. Sha, R. Rajkumar, J. P. Lehoczky, *Priority Inheritance Protocols: An Approach to Real-Time Synchronization*, IEEE Trans. Computers, 1990.
7. `stencil-hq/ovnfs` (MIT License) — Conceptual inspiration for checkout path classification and change-time fencing (zero code copied; 100% independent `no_std` Rust).
8. `ycyc0421/mini-pi` (`1be4f3c3f7e9753dc45505cecf6de748b3eba6b2`, MIT License) — Companion standalone zero-dependency `no_std` Coding Agent & Python 3 stdlib LLM bridge for VexelOS M8.
