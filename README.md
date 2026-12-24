<div align="center">
<br>
<img src="./docs/images/brand/hero.svg" width="880" alt="VexelOS：面向 AI 编程助手并行工具调用的双架构操作系统内核">
<p>
<a href="./LICENSE"><img src="./docs/images/brand/badge-license.svg" height="24" alt="License: MIT"></a>
<a href="./docs/LICENSE-DOCS.md"><img src="./docs/images/brand/badge-docs.svg" height="24" alt="Docs: CC BY-SA 4.0"></a>
<a href="./kernel/Cargo.toml"><img src="./docs/images/brand/badge-kernel.svg" height="24" alt="Kernel: no_std Rust"></a>
<a href="./kernel/src/arch"><img src="./docs/images/brand/badge-arch.svg" height="24" alt="Arch: x86_64 · RISC-V"></a>
<a href="./docs/DESIGN.md"><img src="./docs/images/brand/badge-model.svg" height="24" alt="Model: Execution Domain"></a>
</p>
<p>
<a href="#快速上手">快速上手</a>&nbsp;&nbsp;·&nbsp;&nbsp;<a href="#核心机制">核心机制</a>&nbsp;&nbsp;·&nbsp;&nbsp;<a href="./docs/VexelOS-系统设计文档.pdf">系统设计文档 (PDF)</a>&nbsp;&nbsp;·&nbsp;&nbsp;<a href="./docs/BENCHMARKS.md">实验评测</a>&nbsp;&nbsp;·&nbsp;&nbsp;<a href="#实时观测面板与配套实验">配套实验</a>
</p>
</div>

## 快速上手

### 构建双架构生产 ISO

首次构建工具链容器需要联网，用于拉取基础包、锁定版本的 Rust nightly 工具链与 Limine 引导器，并初始化 Cargo 缓存卷（版本见 [`rust-toolchain.toml`](./rust-toolchain.toml)）。容器与生产 ISO 就绪后，后续的运行、测试与判分都可以离线完成。在宿主机仓库根目录执行：

```bash
# 构建工具链容器（若宿主机已预置 vexelos-builder:latest 可跳过）
make docker-image

# 编译并校验 x86_64 与 RISC-V 64 生产 ISO
make iso && make verify-iso
make iso-rv64 && make verify-iso-rv64
```

### 启动系统与交互体验

```bash
make run
```

宿主机具备 QEMU、OVMF 与图形显示时，`make run` 以 UEFI 多核虚拟机启动系统并打开图形界面；缺少 QEMU 或 OVMF 时，命令会改用容器中的 QEMU，通过串口交互。进入系统后，按 `F1`–`F4` 查看四个实时内核观测面板，按 `Esc` 返回控制台；也可以在 `vexel>` 提示符下输入 `sh` 进入用户态 Shell，用 `wt` 命令创建、提交和回退工作空间分支，用 `domrun` 在执行域内运行命令。

<details>
<summary>展开工作空间提交、回退与路径策略的串口交互示例</summary>

以下记录来自 `build/vexel-os.iso` 在 QEMU UEFI、4 核 KVM 下的一次运行。提交号、域编号和周期数每次运行都可能不同，`wt rewind` 的参数以 `wt commit` 实际返回的提交号为准：

```text
vexel-sh> wt create fix_bug /mnt/ext4/var
[wt] created fix_bug id=65537
vexel-sh> wt write fix_bug patch.rs fn_fix_v1
[wt] wrote 9B to patch.rs
vexel-sh> wt commit fix_bug
[wt] commit #1 parent=#0 changed=1 pages=1 hash=a1c8b06f
vexel-sh> wt write fix_bug patch.rs fn_fix_broken
[wt] wrote 13B to patch.rs
vexel-sh> domrun fix_bug 256 cat patch.rs
fn_fix_broken[receipt] branch=fix_bug domain=1 exit=0 oom=0 reaped=0 peak_pages=4 sec_denies=0 created=1 modified=0 deleted=0 diff_entries=1 gen=105 cycles=1403944 on_cpu_cyc=1062706 ctx_sw=0 weight=100
vexel-sh> wt rewind fix_bug 1
[wt] rewound fix_bug to #1
vexel-sh> domrun fix_bug 256 cat patch.rs
fn_fix_v1[receipt] branch=fix_bug domain=2 exit=0 oom=0 reaped=0 peak_pages=3 sec_denies=0 created=1 modified=0 deleted=0 diff_entries=1 gen=106 cycles=1068853 on_cpu_cyc=757902 ctx_sw=0 weight=100
vexel-sh> domrun fix_bug 256 cat .env
cat: cannot open .env (rc=-13)
[receipt] branch=fix_bug domain=3 exit=1 oom=0 reaped=0 peak_pages=2 sec_denies=1 created=1 modified=0 deleted=0 diff_entries=1 gen=106 cycles=3187136 on_cpu_cyc=2914975 ctx_sw=0 weight=100
vexel-sh> wt discard fix_bug
[wt] discarded fix_bug
```

执行 `wt rewind fix_bug 1` 之后，`patch.rs` 的内容从 `fn_fix_broken` 变回 `fn_fix_v1`（文件内容不含末尾换行，执行回执紧随其后输出）。读取 `.env` 被内核的路径策略拒绝，返回 `rc=-13`（`EACCES`），回执中的 `sec_denies` 随之记录这次拒绝。每条回执同时给出墙钟周期 `cycles` 与实际占用 CPU 的周期 `on_cpu_cyc`。

</details>

### 自动化回归与并行候选核验

```bash
make test-smoke
make test-smoke-rv64
bash scripts/run-exp-e.sh --arch x86_64 --exp e4
bash scripts/run-exp-e.sh --arch riscv64 --exp e4
make -C examples/external-c-cmp test
make grade
```

冒烟测试覆盖 `x86_64` 的多种启动模式与软件块层掉电恢复，以及 `RISC-V 64` 的单核 RAMDisk 与四核 PCIe 设备配置。并行候选核验让两个工具进程在各自的分支上修改同一份文件，由用户态协调程序核对文件内容与执行回执后决定合并哪一份，并检验故意跳过检查的错误合并能被事后发现。外部 C 程序示例把未经修改的 suckless sbase `cmp` 编译为两种架构的静态 ELF（宿主机需要 `gcc` 与 `riscv64-elf-gcc`），验证外部程序委托执行规则：域内进程只能直接运行 `/bin/*.elf`，其他程序须由上层协调程序打开后经 `SYS_FEXECVE` 委托执行；`make grade` 则对下文的配套实验运行自动判分。

## 核心机制

AI 编程助手常在同一份代码上并行尝试多种候选修改。一次工具调用可能派生规模不等的进程树，并写入临时文件。按进程平分资源，会让只需一个进程的轻量候选被派生大量进程的候选挤占；放弃某个分支时，还要清理它残留的子进程与内存文件。VexelOS 本身不包含大模型；上层协调程序运行在用户态，通过系统调用为每次工具调用创建独立的执行域（Execution Domain），并在关域时读取执行回执。

<p align="center"><img src="./docs/images/execution-domain-arch.svg" width="780" alt="执行域的资源隔离、调度与关域回收结构"></p>

**两层域调度与跨核回收。** 调度器先按权重在执行域之间分配 CPU（Stride），再在选中的域内挑选进程（EEVDF），派生再多的进程也不会抬高域的权重。跨域等锁时，持锁者可经优先级继承（PIP）临时越过域间选择，期间消耗的 CPU 仍记在它所在的域上。关域时，内核停止接纳新成员，跨核终止残留进程，交还工作空间页与写租约，再冻结域的 CPU 统计（`DomainCpuStats`）并返回执行回执（`ExecutionReceipt`）。

**双架构同源内核与标准 PCI 设备驱动。** 内核用 `no_std` Rust 从零编写，`x86_64` 与 `RISC-V 64` 均支持多核 SMP。架构相关代码集中在 `kernel/src/arch/` 与 `kernel/src/mm/vmm/` 下的各自子目录，其余内核源码与全部静态 `W^X` 用户态程序由两种架构共用。两种架构共用同一套标准 PCI 设备驱动：`ich9-ahci` SATA、Intel `e1000` 网卡与 GOP / `ramfb` 帧缓冲。

**两级内存配额。** 会话与其中的每次工具调用各有一份配额，结构类似 cgroup v2 的层次内存控制。虚拟内存页与工作空间占用的页受同一份配额约束；扣费先记在工具调用一级，再记到会话一级，会话超限时内核立即撤销刚才的扣费。多个进程加载同一只读程序时，代码页在物理上共享（`mm::elf_cache`），各域的配额仍按独占计算。

**内存态分支工作空间与日志崩溃恢复。** 工具修改文件时，改动保存在与该域绑定的 `/wt` 内存工作空间里，整文件按内容哈希去重，支持提交、回退与分支。显式执行 `wt apply` 时，内核先做文件级三路冲突预检，再逐项经 `ext4` + `JBD2` 日志写盘；在软件块层模拟的各类掉电情形下，文件系统都能恢复到一致状态。

<details>
<summary>展开双架构四层总图</summary>

<p align="center">
<img src="./docs/images/vexelos-arch.svg" width="820" alt="VexelOS 内核的四层结构">
</p>

</details>

## 实时观测面板与配套实验

系统在四核 UEFI 图形模式下内置 `F1`–`F4` 四个 1280×800 实时内核观测面板，直接展示内存分账、页表结构、执行域调度份额与页缓存审计状态：

| F1 · 内存记账与 ELF 共享 | F2 · 页表遍历与大页 |
| :---: | :---: |
| <img src="./docs/images/hud-f1-memory.png" width="360" alt="F1 内存记账与只读 ELF 缓存"> | <img src="./docs/images/hud-f2-vmm.png" width="360" alt="F2 页表遍历与大页"> |
| **F3 · 执行域调度与 PIP 甘特图** | **F4 · 页缓存与安全审计环** |
| <img src="./docs/images/hud-f3-sched-pip.png" width="360" alt="F3 多核负载、执行域份额与 PIP 甘特图"> | <img src="./docs/images/hud-f4-fs-audit.png" width="360" alt="F4 页缓存与安全审计环"> |

依托清晰的模块边界与实时内核观测面板，仓库在 `labs/` 下配套了五套可逆补丁内核实验与双架构自动判分脚本（`scripts/grade-labs.py`），供操作系统课程延伸实验使用。完整的实验指导、评分细则与课堂案例见 [docs/TEACHING_MANUAL.md](./docs/TEACHING_MANUAL.md)。

| 实验 | 核心靶点文件 | 观测面板 |
| :--- | :--- | :---: |
| [双架构大页拆分与写时复制](./labs/lab1_dual_arch_hugepage_cow/README.md) | `mm/address_space.rs`、`mm/vmm/{x86_64,sv39}/fault.rs` | `F1` · `F2` |
| [执行域 CPU 记账与两层调度](./labs/lab2_domain_cpu_sched/README.md) | `sched/eevdf.rs`、`sched/pip.rs` | `F3` |
| [ext4 与 JBD2 崩溃恢复](./labs/lab3_ext4_jbd2_recovery/README.md) | `fs/ext4/jbd2.rs` | `F4` |
| [工作空间去重与历史缓存](./labs/lab4_workspace_cache/README.md) | `fs/workspace/{cas,policy,history}.rs` | `F4` |
| [两级内存配额与事务建域](./labs/lab5_domain_mem_quota/README.md) | `mm/address_space.rs`、`agent/domain.rs` | `F1` |

## 实验评估、文档与许可

系统的实验评估覆盖域间调度公平、按工具调用读分布生成的跨域干扰、读缓冲与只读程序页共享、长期反复建域与回收、双架构并行候选核验、块层掉电恢复，以及外部标准 C 程序 `sbase cmp` 的委托执行。所有实验条件、对比数据与一键复现脚本见 [docs/BENCHMARKS.md](./docs/BENCHMARKS.md)；完整的架构、形式化不变量与结果分析见 [系统设计文档 (PDF)](./docs/VexelOS-系统设计文档.pdf)。

**适用边界。** VexelOS 提供一套独立的精简系统调用集，不含 Linux ABI 兼容层。内存态工作空间在显式合并前不落盘；多文件合并先做文件级三路预检，再逐个经 `ext4` / `JBD2` 落盘，中途掉电时不提供跨文件的事务回滚。`RISC-V 64` 目前在 QEMU TCG 下验证功能与资源回收。标准 PC / VMware 硬件的配置与验证方法见 [docs/VMWARE_CHECKLIST.md](./docs/VMWARE_CHECKLIST.md)。

| 文档 | 内容 |
| :--- | :--- |
| [docs/DESIGN.md](./docs/DESIGN.md) · [PDF 版](./docs/VexelOS-系统设计文档.pdf) | 系统设计全文：问题、架构、不变量、实验分析、配套实验与构建指纹 |
| [docs/BENCHMARKS.md](./docs/BENCHMARKS.md) | 全部实验的原始数据表、测量条件与复现命令 |
| [docs/TEACHING_MANUAL.md](./docs/TEACHING_MANUAL.md) | 实验指导书：环境准备、评分细则、课堂案例与并行候选核验演示 |
| [docs/EVOLUTION.md](./docs/EVOLUTION.md) | 架构演进记录、删减决策与并发缺陷复盘 |
| [docs/VMWARE_CHECKLIST.md](./docs/VMWARE_CHECKLIST.md) | 标准 PC 硬件（VMware）配置、验证清单与演示观察要点 |
| [docs/AI_USAGE.md](./docs/AI_USAGE.md) · [docs/THIRD_PARTY.md](./docs/THIRD_PARTY.md) | AI 辅助开发说明；第三方组件清单与上游许可证全文 |

**赛事与许可。** 2026 全国大学生计算机系统能力大赛 · 操作系统设计赛 · 华东区域赛 · OS 原理赛道（`26OS_HDK`，队伍 ID：`T2026102699913644`）。代码与脚本采用 [MIT License](./LICENSE)，文档与插图采用 [CC BY-SA 4.0](./docs/LICENSE-DOCS.md)。
