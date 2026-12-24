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
<a href="https://vexelos.ychome.net/">演示视频</a>&nbsp;&nbsp;·&nbsp;&nbsp;<a href="#快速上手">快速上手</a>&nbsp;&nbsp;·&nbsp;&nbsp;<a href="#核心机制">核心机制</a>&nbsp;&nbsp;·&nbsp;&nbsp;<a href="./docs/VexelOS-系统设计文档.pdf">系统设计文档 (PDF)</a>&nbsp;&nbsp;·&nbsp;&nbsp;<a href="./docs/BENCHMARKS.md">实验评测</a>&nbsp;&nbsp;·&nbsp;&nbsp;<a href="#实时观测面板与配套实验">配套实验</a>
</p>
</div>

## 快速上手

[在线观看演示视频](https://vexelos.ychome.net/)（[百度网盘](https://pan.baidu.com/s/16RIyh-Q-SF-71X3rz_n-qw?pwd=2v5x)，提取码 `2v5x`），或在本地启动系统，跟随下方示例查看一次工具调用如何修改文件、回退版本并留下执行回执。

### 构建双架构生产 ISO

首次构建工具链容器需要联网，用于拉取基础包、锁定版本的 Rust nightly 工具链与 Limine 引导器，并初始化 Cargo 缓存卷（版本见 [`rust-toolchain.toml`](./rust-toolchain.toml)）。两种架构的生产镜像和冒烟镜像备齐后，运行、测试和判分都可以离线完成。在宿主机仓库根目录执行：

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
python3 scripts/grade-labs.py --arch riscv64
```

`make test-smoke` 和 `make test-smoke-rv64` 检查启动、设备与文件系统恢复。两条 `run-exp-e.sh` 命令运行双候选综合实验 Exp E4。外部 C 示例用两种架构的编译器构建未经修改的 `sbase cmp`，验证受限进程能否通过协调程序授权的文件描述符执行它（`SYS_FEXECVE`，见[构建要求](./examples/external-c-cmp/README.md)）。最后两条命令分别为 `x86_64` 和 `RISC-V 64` 的五套内核实验判分。

## 核心机制

AI 编程助手在同一份代码上并行试改时，一个候选可能只需搜索文件，另一个却要派生多个进程编译和测试。按进程平分 CPU，搜索就可能被编译任务拖慢。放弃一个候选时，还要找回它留下的子进程和临时文件。VexelOS 让用户态协调程序为每次工具调用建立一个执行域（Execution Domain）。内核按域分配资源，关域时回收残留进程并返回执行回执。

<p align="center"><img src="./docs/images/execution-domain-arch.svg" width="780" alt="执行域的资源隔离、调度与关域回收结构"></p>

**两层域调度与跨核回收。** 调度器先按权重在执行域之间分配 CPU（Stride），再在选中的域内挑选进程（EEVDF），派生再多的进程也不会抬高域的权重。跨域等锁时，持锁者可经优先级继承（PIP）临时越过域间选择，期间消耗的 CPU 仍记在它所在的域上。关域时，内核停止接纳新成员，跨核终止残留进程，交还工作空间页与写租约，再冻结域的 CPU 统计（`DomainCpuStats`）并返回执行回执（`ExecutionReceipt`）。

**双架构同源内核。** `x86_64` 和 `RISC-V 64` 共用 `no_std` Rust 内核和静态 `W^X` 用户程序，都支持四核 SMP。启动、中断和页表代码主要位于 `kernel/src/arch/` 和 `kernel/src/mm/vmm/`。两种架构共用 AHCI 磁盘和 Intel `e1000` 网卡驱动，分别通过 GOP 和 `ramfb` 显示画面。

**两级内存配额。** 会话与其中的每次工具调用各有一份配额，结构类似 cgroup v2 的层次内存控制。虚拟内存页与工作空间占用的页受同一份配额约束；扣费先记在工具调用一级，再记到会话一级，会话超限时内核立即撤销刚才的扣费。多个进程加载同一只读程序时，代码页在物理上共享（`mm::elf_cache`），各域的配额仍按独占计算。

**工作空间与落盘。** 工具在各自的 `/wt` 内存分支中修改文件，提交时按整文件 SHA-256 去重。协调程序核验候选后才显式合并。内核控制台的 `wt apply <name>` 和用户态 Shell 的 `wt merge <name>` 都会先检查文件级三路冲突，再逐项写入带 JBD2 日志的 `ext4`。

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

[实验指导书](./docs/TEACHING_MANUAL.md)围绕并行工具调用安排了 **5 套计分实验和 1 套综合实验**。每道计分题用一份可逆补丁留出待补代码，共 411 行。两种架构分别判分，每题 100 分，参考实现各得 500/500 分。

| 实验 | 要解决的问题 | 观测 |
| :--- | :--- | :--- |
| [Lab 1 · 模板写时复制](./labs/lab1_dual_arch_hugepage_cow/README.md) | 工具共享 2 MiB 只读模板。首次写入时，如何先预扣配额，再只复制被写的 4 KiB 页？ | `F1` / `F2` |
| [Lab 2 · 两层调度](./labs/lab2_domain_cpu_sched/README.md) | 编译工具派生 8 个进程，单进程检索还能分到多少 CPU？跨域争用 `RtMutex` 时，谁继承优先级？ | `F3` |
| [Lab 3 · 合并后的崩溃恢复](./labs/lab3_ext4_jbd2_recovery/README.md) | `wt apply` 写入 `ext4` 时掉电，重新挂载时 JBD2 应重放哪些块？ | `bench-crash` / `F4` |
| [Lab 4 · 分支与凭据隔离](./labs/lab4_workspace_cache/README.md) | 两个分支各自写入时，如何复用相同内容、拦截对 `.env` 和 `.ssh` 的访问，并缓存历史页数？ | `F4` |
| [Lab 5 · 两级配额](./labs/lab5_domain_mem_quota/README.md) | 会话拒绝分配时，如何退还工具的预扣页？建域中途失败时，如何撤销已完成的步骤？ | `F1` |

**[Exp E4 · 双候选并行对抗实验](./docs/TEACHING_MANUAL.md#八exp-e4双候选并行对抗实验)** 独立运行，不计入 500 分。两个工具在各自的分支里改同一文件。一个触发会话配额上限，另一个继续完成修改。关域后，协调程序核对文件内容和回执，只合并唯一合格的分支。交换角色、两支都错和故意跳过检查时，分别观察改选、拒合与错误合并被检出的过程。

## 实验评估、文档与许可

系统的实验评估覆盖域间调度公平、按工具调用读分布生成的跨域干扰、读缓冲与只读程序页共享、长期反复建域与回收、双架构并行候选核验、块层掉电恢复，以及外部标准 C 程序 `sbase cmp` 的委托执行。所有实验条件、对比数据与一键复现脚本见 [docs/BENCHMARKS.md](./docs/BENCHMARKS.md)；完整的架构、形式化不变量与结果分析见 [系统设计文档 (PDF)](./docs/VexelOS-系统设计文档.pdf)。

**适用边界。** VexelOS 提供一套独立的精简系统调用集，不含 Linux ABI 兼容层。多文件合并中途掉电时，JBD2 可恢复已提交的文件系统事务，无法回滚整批文件。`RISC-V 64` 目前在 QEMU TCG 下验证功能与资源回收。标准 PC / VMware 硬件的配置与验证方法见 [docs/VMWARE_CHECKLIST.md](./docs/VMWARE_CHECKLIST.md)。

| 文档 | 内容 |
| :--- | :--- |
| [docs/DESIGN.md](./docs/DESIGN.md) · [PDF 版](./docs/VexelOS-系统设计文档.pdf) | 系统设计全文：问题、架构、不变量、实验分析、配套实验与构建指纹 |
| [docs/BENCHMARKS.md](./docs/BENCHMARKS.md) | 全部实验的原始数据表、测量条件与复现命令 |
| [docs/TEACHING_MANUAL.md](./docs/TEACHING_MANUAL.md) | 实验指导书：环境准备、评分细则、课堂案例与并行候选核验演示 |
| [docs/EVOLUTION.md](./docs/EVOLUTION.md) | 架构演进记录、删减决策与并发缺陷复盘 |
| [docs/VMWARE_CHECKLIST.md](./docs/VMWARE_CHECKLIST.md) | 标准 PC 硬件（VMware）配置、验证清单与演示观察要点 |
| [docs/AI_USAGE.md](./docs/AI_USAGE.md) · [docs/THIRD_PARTY.md](./docs/THIRD_PARTY.md) | AI 辅助开发说明；第三方组件清单与上游许可证全文 |

**赛事与许可。** 2026 全国大学生计算机系统能力大赛 · 操作系统设计赛 · 华东区域赛 · OS 原理赛道（`26OS_HDK`，队名：`ycbutcher`，队伍 ID：`T2026102699913644`）。代码与脚本采用 [MIT License](./LICENSE)，文档与插图采用 [CC BY-SA 4.0](./docs/LICENSE-DOCS.md)。
