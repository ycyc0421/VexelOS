# VexelOS

基于 `no_std` Rust 的 x86_64 多核白盒教学操作系统内核（v0.7.0）

`no_std Rust` · `x86_64 4-Core SMP` · `Zero-VirtIO Hardware` · `ext4 + JBD2 WAL` · `Memory CAS Workspace` · `Auto-Graded Labs`

VexelOS 是一套从零构建的 x86_64 多核通用教学操作系统内核，完整覆盖 BIOS/UEFI 双模引导、4 核 APIC SMP、零 VirtIO 真实硬件驱动栈（PCI AHCI SATA DMA、Intel e1000、PAT WC 2D 脏矩形 GOP）、4K/2M 混合分页与零拷贝文件映射、多核抢占调度与传递性优先级继承，以及与宿主机 `e2fsck` 互认的 ext4 Extent 与 JBD2 预写日志底座。在此多核 OS 底座之上，系统针对并发 AI Agent 沙箱执行中的目录拷贝放大、内存与脏页分账失控、跨核孤儿残留及越权访问四类典型开销，内建了内存态页级 CAS 事务工作区层、层次资源容器配额、跨核进程组孤儿收割与受 Capsicum 启发的能力隔离原语，形成一套可实测、可消融、可白盒观测的教学内核。

![VexelOS 四层模块化多核内核总体架构图](./docs/images/vexelos-arch.svg)

## 30 秒快速上手与沙箱实录

VexelOS 通过容器化锁定工具链实现全离线编译、运行、全栈冒烟与四实验自动判分：

```bash
make docker-image   # 首次构建锁定 Rust Nightly / Limine / QEMU+OVMF 容器
make all            # 离线编译 8 个静态 W^X Ring 3 ELF 与 BIOS/UEFI 双模 ISO
make run            # 以 4 核 SMP + UEFI/OVMF + Intel e1000 启动（按 F1–F4 打开 HUD）
make test-smoke     # 运行 8 模式全栈冒烟测试与 65 点掉电恢复（含宿主机 e2fsck 互验）
make grade          # 运行 4 核无头 100 分制四实验自动判分器
```

启动进入 `vexel>` 后键入 `sh`，即可在 Ring 3 `/bin/sh.elf` 中体验内存态工作区分支提交、72 字节内核执行回执、敏感凭据读取拦截与微秒级回滚：

```text
vexel-sh> wt create fix_bug /mnt/ext4/var
[wt] created fix_bug id=65537
vexel-sh> echo fn_fix_v1 > /wt/fix_bug/patch.rs
vexel-sh> wt commit fix_bug
[wt] commit #1 parent=#0 changed=1 pages=1 hash=6ae91716
vexel-sh> domrun fix_bug 256 cat patch.rs
fn_fix_v1
[receipt] branch=fix_bug domain=1 exit=0 oom=0 reaped=0 peak_pages=1 sec_denies=0 created=1 modified=0 deleted=0 diff_entries=1 gen=103 cycles=412850
vexel-sh> domrun fix_bug 256 cat .env
cat: cannot open .env (rc=-13)
[receipt] branch=fix_bug domain=2 exit=1 oom=0 reaped=0 peak_pages=1 sec_denies=1 created=1 modified=0 deleted=0 diff_entries=1 gen=103 cycles=318400
vexel-sh> wt rewind fix_bug 1
[wt] rewound fix_bug to #1
vexel-sh> wt discard fix_bug
[wt] discarded fix_bug
```

在 `vexel>` 内核交互台中还可直接运行以下命令完成全栈体验：

1. **硬件与存储巡检**：输入 `sysinfo`、`smp`、`disk`、`mem` 查看 4 核 SMP 上线状态、PCI AHCI SATA DMA、PAT WC 双缓冲帧缓冲与四大 VFS 挂载点。
2. **Ring 3 交互式 Shell**：输入 `sh` 进入 `/bin/sh.elf`，测试多级管道、`<`/`>`/`>>` 重定向、13 个内建文件命令以及 `wt` 时间线与 `domrun` 沙箱执行器。
3. **内核隔离原语演练**：依次执行 `demo contracts`、`demo agent`、`demo mmap`、`demo swarm`、`demo net`，逐项验证进程级工作区视图、统一文件映射、能力 FD 传递 IPC 与单端点网络隔离。
4. **量化基准与掉电验证**：运行 `bench-all`、`bench-agent` 与 `bench-crash` 复现核心微基准、5 组单因素消融与 65 点块层掉电恢复。
5. **白盒实时教学 HUD**：任意时刻按 `F1`–`F4` 切入开中断四面板图形遥测界面，按 `Esc`、`F5` 或 `q` 瞬时返回控制台并释放全部临时缓冲。

## 四大核心架构设计

### 1. 4 核 SMP 硬件底座、定长槽位 EEVDF 调度与传递性 PIP

硬件层坚持零 VirtIO 规范，覆盖 Limine BIOS/UEFI 双模引导、4 核 APIC SMP 两阶段跨核栈交接、内嵌刷页轮询的防死锁 Ticket 自旋锁、PCI AHCI SATA DMA、Intel e1000 硬件中断网卡与 PAT WC 2D 脏矩形双缓冲控制台。调度器支持 RR、MLFQ 与基于定长任务槽位的 EEVDF 虚拟截止期调度在线热切换，配套跨核传递性 `RtMutex` 优先级继承与开中断四面板 GOP 教学 HUD，让多核内核内部状态实时可见。

### 2. 混合分页、2M→4K 写时裂变与统一文件映射

内存子系统由 Buddy、SLUB 与确定性 `PG_ZERO_ON_FREE` 底座构成，支持 PCID 与 VMM ↔ Page Cache 物理帧零拷贝共享文件 `mmap`（含可睡眠缺页读盘与二次校验）。并发沙箱共享只读 2 MiB 大页模板并在首次写入时在线裂变为 4 KiB CoW 页，用户态虚拟内存与工作区写缓冲页统一归入 Session 至 ToolCall 两级层次资源容器账本 `SandboxMemAccount`，并借助两级延迟退费不变量消除紧配额假阳性。

### 3. ext4 JBD2 持久底座与内存态页级 CAS 事务工作区（`fs/layerfs`）

持久层实现与宿主机 `e2fsck -fn` 互认的 ext4 Extent 与 JBD2 物理块 WAL 核心读写子集，并通过 65 点整块与跨扇区撕裂掉电测试（零损坏）。架于该持久底座之上的 `fs/layerfs` 模块（8 文件 3,877 行，约占全仓 4.6%）是纯内存态（RAM-backed）事务工作区覆盖层，不定义独立磁盘格式，重启即清空，持久化仅经三路合并原子落盘至 ext4。该层在 `no_std` Rust 中融合了四类路径分流与变更围栏（借鉴自 `stencil-hq/ovnfs`）及 4 KiB 页帧 SHA-256 CAS 去重与扁平不可变 Manifest（借鉴自 `Ephemeral-AI-Lab/layerfs`）。

### 4. 并发沙箱隔离原语、跨核孤儿收割与受 Capsicum 启发的能力控制

围绕经典操作系统隔离机制，内核经 `SYS_AGENT_DOMAIN` 提供进程级工作区挂载视图（`PCB BranchContext`）、跨 4 核 `IPI_RESCHED` 双层 `fork` 进程组孤儿强制收割（`AgentDomain`，类似内核 Job Object / `cgroup.kill`）、72 字节不可伪造内核资源审计回执（`ExecutionReceipt`，类似原子化 `getrusage`）以及 256 槽保守单调纪元乐观并发控制（OCC）与 `ESTALE` 代数句柄。配合受 Capsicum 启发的不可逆能力模式 `SYS_CAP_ENTER`、句柄权限单调收窄吊销与精简零依赖 e1000 TCP/IP 单端点白名单，将最小权限边界收敛在 38 项正交系统调用内。

## 核心实测对比速览

以下数据均采集自 4 核 SMP + UEFI/OVMF + KVM + PCI AHCI SATA DMA 环境下的序列化 `RDTSC` 实测，完整消融曲线、实验负载参数与原始串口日志见 [docs/BENCHMARKS.md](./docs/BENCHMARKS.md)。

| 评测维度 | 传统基线 | VexelOS 原语 | 核心收益 |
| :--- | :--- | :--- | :--- |
| 工作区分支创建（G1） | ext4 全量目录拷贝：625.08M cyc | 内存态 CAS 工作区（`fs/layerfs`）：1.56M cyc | **400×** 加速，会话期盘回写归零 |
| 32 层历史物理页占用（G1） | 无去重文件 CoW：546 页 | SHA-256 CAS + 扁平 Manifest：26 页 | **21×** 内存压缩，回滚 30,275 cyc |
| 分支路径访问路由（G2） | 跨任务 IPC 文件服务：17,659 cyc/op | Ring 0 `BranchContext` 直查：5,814 cyc/op | **3.03×** 路径访问提速 |
| 4 Worker 模板内存扩展（G3） | 独立 4 KiB 私有拷贝：2,048 页 | 共享 2 MiB 模板写时裂变：516 页 | 近 **4×** 省页，失控子域零连坐 |
| 4 核协调者唤醒延迟（G4） | RR 基线中位数：299.41M cyc | EEVDF + QoS + 传递性 PIP：36,700 cyc | 中位数降延 **8,158×** |
| 跨核孤儿收割与掉电恢复（G5 / WAL） | 无域基线残留 1 个脱管孤儿 | `AgentDomain` 围剿 + JBD2 65 点掉电 | 孤儿存活归 **0**，65/65 掉电 **0 损坏** |

## 白盒教学 HUD 与四实验自动判分

在 4 核 SMP 1280×800 环境下按 `F1`–`F4` 可实时观察内核各子系统状态，所有遥测快照均在获取显示锁前锁外采集，渲染全程保持开中断零丢键：

| `F1:Memory` — Buddy / SLUB / 配额与裂变遥测 | `F2:VMM/PT` — 4K/2M 页表遍历与内核 VMA |
| :---: | :---: |
| ![F1 Memory HUD](./docs/images/hud-f1-memory.png) | ![F2 VMM/PT HUD](./docs/images/hud-f2-vmm.png) |
| `F3:Sched/PIP` — 4 核负载、TSC 甘特图与 11.0× PIP | `F4:FS/Audit` — 挂载点、CAS 工作区与审计环 |
| ![F3 Sched/PIP HUD](./docs/images/hud-f3-sched-pip.png) | ![F4 FS/Audit HUD](./docs/images/hud-f4-fs-audit.png) |

项目内置 4 套与主干代码零侵入解耦的补丁式原理实验，每题 25 分，满分 100 分。执行 `python3 scripts/grade-labs.py --prepare lab1` 下发题目桩代码，完成后运行 `make iso-smoke && make grade` 自动重编判分，最后用 `--restore lab1` 一键还原：

| 实验目录 | 分值 | 核心内核原理与源码锚点 | 观测界面 |
| :--- | :---: | :--- | :--- |
| [labs/lab1_hugepage_cow](./labs/lab1_hugepage_cow/README.md) | 25 | 2 MiB 至 4 KiB 写时 CoW 裂变与配额预扣回滚（`kernel/src/mm/address_space.rs`） | `F1` / `F2` |
| [labs/lab2_smp_pip](./labs/lab2_smp_pip/README.md) | 25 | 4 核优先级反转复现与传递性 `RtMutex` 优先级继承（`kernel/src/sync/rt_mutex.rs`） | `F3` |
| [labs/lab3_ext4_jbd2_recovery](./labs/lab3_ext4_jbd2_recovery/README.md) | 25 | ext4 JBD2 WAL 两趟崩溃恢复、撤销支配与 65 点掉电检验（`kernel/src/fs/ext4/jbd2.rs`） | `F4` / `bench-crash` |
| [labs/lab4_layerfs_cas_sandbox](./labs/lab4_layerfs_cas_sandbox/README.md) | 25 | 内存态 CAS 工作区去重与 Secret 零信任拦截（`kernel/src/fs/layerfs/{cas,policy}.rs`） | `F4` / `sh` |

## 文档导航、工程规模与许可

| 文档 | 内容说明 |
| :--- | :--- |
| [docs/DESIGN.md](./docs/DESIGN.md) | 《VexelOS 系统设计文档》，涵盖多核底座、架构权衡、数据结构布局、并发协议与消融剖析 |
| [docs/VexelOS-系统设计文档.pdf](./docs/VexelOS-系统设计文档.pdf) | 《VexelOS 系统设计文档》离线排版 A4 正式交付版 |
| [docs/BENCHMARKS.md](./docs/BENCHMARKS.md) | 4 核 AHCI DMA 核心微基准、5 组单因素消融、65 点掉电恢复报告与原始串口日志 |
| [docs/TEACHING_MANUAL.md](./docs/TEACHING_MANUAL.md) | 《VexelOS 操作系统原理教学实验指导书》，含函数签名走读、内核 API 速查与排障指南 |
| [docs/VMWARE_CHECKLIST.md](./docs/VMWARE_CHECKLIST.md) | VMware Workstation 与 Intel x86_64 宿主 Fusion 实机配置与 8 项复验清单 |
| [docs/AI_USAGE.md](./docs/AI_USAGE.md) | AI 辅助开发合规披露台账与跨模型独立对抗审查记录 |
| [docs/THIRD_PARTY.md](./docs/THIRD_PARTY.md) | 第三方组件台账、`Cargo.lock` 校验和、架构理念致谢与完整上游许可证全文 |

- **代码规模与依赖**：全仓包含 `kernel/` 78,067 行与 `user/` 6,201 行，合计 142 个 Rust 源文件、84,268 行自主实现的 `no_std` Rust 代码，仅保留单一直接外部依赖 `limine 0.5.0`。所有内核与 8 个静态 Ring 3 ELF 均通过 `make verify-iso` 页级 W^X 与零浮点/向量指令审计。
- **赛事归属与开源许可**：面向 2026 全国大学生计算机系统能力大赛操作系统设计赛华东区域赛 OS 原理赛道（`26OS_HDK`，队伍 ID：`T2026102699913644`）。源代码与构建脚本采用 [MIT License](./LICENSE)，全部文档与插图采用 [CC BY-SA 4.0](./docs/LICENSE-DOCS.md)。
