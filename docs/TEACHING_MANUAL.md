# VexelOS 操作系统原理教学实验指导书

> **适用课程**：本科《操作系统原理》《系统级编程》《计算机系统能力综合实验》  
> **配套系统**：VexelOS v0.7.0（锁定提交 `3e2eccbd`；`x86_64` 与 `RISC-V 64` 生产及冒烟 ISO 指纹见 [DESIGN.md 附录 A](./DESIGN.md#附录-a-构建基线与复现指纹)）  
> **实验安排**　Lab 1–5 共 411 行待补代码，每种架构各 500 分。第八节的 Exp E4 是独立的双候选综合实验，不计分。<br>
> **开源协议**：[CC BY-SA 4.0](./LICENSE-DOCS.md) · **配套文档**：[设计文档](./DESIGN.md) · [实验报告](./BENCHMARKS.md) · [演进记录](./EVOLUTION.md) · [VMware 配置指南](./VMWARE_CHECKLIST.md)

---

## 一、双架构实验环境与显示模式

首次准备工具链容器需要联网，用于安装基础构建包、Rust `nightly-2026-12-08`（含 `x86_64-unknown-none` 与 `riscv64imac-unknown-none-elf`）、Limine v9.6.7、双架构 QEMU、EDK2/OpenSBI 与 `e2fsprogs` 并初始化 Cargo 缓存卷。容器镜像与双架构 ISO 备齐后，编译、冒烟、判分与并行候选核验演示均可在断网环境下执行：

```bash
# 1. 首次联网构建工具链容器
make docker-image

# 2. 编译 x86_64 与 RISC-V 64 生产镜像与判分冒烟镜像
make iso && make iso-smoke
make iso-rv64 && make iso-smoke-rv64

# 3. 宿主机交互启动 x86_64 4 核 UEFI + e1000（按 F1–F4 打开实时观测面板）
make run
```

显示与运行前提：
- 宿主机具备 QEMU、OVMF 和图形显示时，`make run` 打开 1280×800 图形窗口，按 `F1`–`F4` 切入实时观测面板，按 `Esc`/`F5`/`q` 返回控制台。
- 容器或无头终端运行 `make grade`、`make check-solutions`、`make test-smoke-rv64` 时通过串口输出判断检查点，无需图形界面。
- VMware 实机配置见 [VMWARE_CHECKLIST.md](./VMWARE_CHECKLIST.md)。

---

## 二、五个计分实验与判分

一次工具调用可能同时消耗 CPU、分配内存、改写文件。若两个候选并行运行，怎样让它们互不覆盖，又能在结束后核对资源用量？下面五题各补一段内核实现，第八节再用两个并发工具检验完整过程。

主干保留参考实现。每题目录中的 `exercise.patch` 是一份可逆补丁。表中行数按补丁删除的非空、非注释代码行统计。每题 100 分，[判分器](../scripts/grade-labs.py)对两种架构分别评分。在 `3e2eccbd` 上，参考解各得 **500/500**，单独应用五份补丁后，对应题目依次得 **20、0、0、0、0 分**。

| 题面 | 待补行数 | 编程任务 | 验证入口 |
| :--- | ---: | :--- | :--- |
| [Lab 1 · 共享模板](../labs/lab1_dual_arch_hugepage_cow/README.md) | 136 | 先预扣配额，再拆分 2 MiB 映射，写入时只复制一页 | `demo agent`，`F1` / `F2` |
| [Lab 2 · 调度](../labs/lab2_domain_cpu_sched/README.md) | 142 | 按域分配 CPU，沿跨域锁链传递优先级 | `bench-exp-c`，`F3` |
| [Lab 3 · 日志恢复](../labs/lab3_ext4_jbd2_recovery/README.md) | 15 | 恢复候选合并写盘时已提交的 JBD2 事务 | `bench-crash`，`e2fsck -fn` |
| [Lab 4 · 分支与凭据](../labs/lab4_workspace_cache/README.md) | 67 | 按整文件去重，拦截 `.env` 和 `.ssh`，维护历史页数缓存 | `demo agent`，`exp-b`，`F4` |
| [Lab 5 · 会话配额](../labs/lab5_domain_mem_quota/README.md) | 51 | 撤销超额预扣和未完成的建域操作，核对共享页记账 | `demo contracts`，`exp-d`，`F1` |

为什么 Lab 1 还没动手就能得 20 分？检查点 `L1.1` 先验证引导时的 2 MiB 映射，这部分代码保留了参考实现。若这一步就失败，应先检查基础分页，再查用户态 CoW 拆分。Lab 3 则只留出 `jbd2.rs` 第二趟重放循环中的 15 行。学生要判断 32 位事务序号回绕后哪些块仍可重放，还要还原经过转义的魔数。实验结束后，宿主机用 `e2fsck -fn` 检查磁盘镜像。

在宿主机仓库根目录运行全套判分。脚本只用 Python 3 标准库，启动客户机和检查磁盘还需要 QEMU、固件及 `e2fsprogs`。`demo` 和 `bench-` 开头的命令在内核控制台 `vexel>` 执行。进入 `sh` 后，用 `/bin/bench_concurrent.elf exp-b 30` 或 `/bin/bench_concurrent.elf exp-d 30` 运行用户态对照实验。

```bash
make grade
python3 scripts/grade-labs.py --arch riscv64
```

### 学生操作与助教正反例验证命令

学生做 Lab 2 时，先用 `--prepare lab2` 在当前副本中留下待补全的函数，初次判分应为 `FAIL`。补全后重新构建冒烟镜像，再对两种架构分别判分。`--restore lab2` 用于撤销仍能反向应用的补丁，编辑过 TODO 后可能无法直接还原。

助教请在保留完整参考实现的副本中运行 `make check-solutions` 和 `python3 scripts/grade-labs.py --arch riscv64 --check-solutions`。脚本会复制当前源码，再在临时副本里依次检验参考解和五份挖空版本。

```bash
# 学生操作：查看 5 题列表、应用 Lab 2 补丁、编译冒烟镜像并判分
python3 scripts/grade-labs.py --list
python3 scripts/grade-labs.py --prepare lab2
make iso-smoke && make grade
python3 scripts/grade-labs.py --lab 2 --no-build
make iso-smoke-rv64 && python3 scripts/grade-labs.py --lab 2 --arch riscv64 --no-build
# 可选：仅当补丁仍能反向应用时，用以下命令撤销挖空（改过 TODO 后请先保存自己的实现）
# python3 scripts/grade-labs.py --restore lab2
```

```bash
# 助教检验：在保留完整参考实现的副本中运行（检验参考解 500/500 PASS 与 5/5 挖空 FAIL）
make check-solutions
python3 scripts/grade-labs.py --arch riscv64 --check-solutions
```

默认运行判分脚本时，`iso_needs_rebuild` 会比较源码与镜像的修改时间。使用 `--no-build` 时会跳过这一步，所以改完源码要先重新生成对应架构的冒烟镜像。准备实验时，脚本还会检查是否已经应用了其他实验的补丁。每个检查点的结果是 `PASS`、`FAIL` 或 `BLOCKED` 之一，其中 `BLOCKED` 表示前置引导或更早的检查点失败，导致当前检查点未能运行、无法判定。

---

## 三、Lab 1：共享大页模板拆分与写时复制

### 3.1 待补函数与持锁条件

并行运行的工具可以共享同一份 2 MiB 只读运行时模板。某个工具第一次写入时，内核先预扣 1 页配额，再把大页映射拆成 512 个 4 KiB 映射。此时数据仍然共享，随后只复制被写的那一页。

**`TODO(Lab 1A)`** 位于 `kernel/src/mm/address_space.rs` 的 `AddressSpace::split_cow_2m_with_quota(&mut self, template_vma: bool, page_va: VirtAddr, nonblocking: bool) -> Result<vmm::PageWalkResult, SplitCow2mError>`。

它先检查模板常驻页上限并预扣 1 页 VM 配额，再调用下层大页拆分。拆分成功后，重新遍历 `page_va` 取得新页表项；若预扣成功后拆分或重遍历失败，须先退还这 1 页配额再返回错误或重试；预扣本身失败时直接返回。

**`TODO(Lab 1B - x86_64)`** 位于 `kernel/src/mm/vmm/x86_64/fault.rs` 的 `split_user_2m_in_locked(pml4_phys, va, from_pf)`。它从 2 MiB 叶 PDE 中取出对齐的物理基址，清除 `WRITABLE`/`GLOBAL`，把 PDE bit 12 的 `PAT` 位移到 4 KiB PTE 的 bit 7，填入 512 条只读叶 PTE，再以 Release 屏障替换原 PDE，并完成本地与跨核 TLB 刷新。

**`TODO(Lab 1C - RISC-V 64 Sv39)`** 位于 `kernel/src/mm/vmm/sv39/fault.rs` 的 `split_user_2m_in_locked(root_phys, va, from_pf)`。它从 L1 的 2 MiB 叶 PTE 解码物理基址，保留 `V|R|X|U|A`、剥离 `W|D|G`，写入 512 条 L0 叶 PTE，安装非叶 L1 指针（`V=1, R=W=X=0`），并经 SBI `RFENCE` 刷新跨核 TLB。

**持锁上下文。** `nonblocking == true` 或 `from_pf == true` 时，代码运行在关中断的缺页上下文中，不能睡眠，也不能调用会阻塞的分配接口；预扣成功后，所有错误或重试出口都必须退还这 1 页配额。

| 硬件维度 | `x86_64`（4 级分页） | `RISC-V 64`（`Sv39` 3 级分页） | 上层接口 |
| :--- | :--- | :--- | :--- |
| 页表层级 | `PML4 → PDPT → PD(2M, PS=1) → PT(4K)` | `L2(1GiB) → L1(2MiB Leaf) → L0(4KiB Leaf)` | `mm::vmm::{try_walk_va_in, try_split_user_2m_in_from_pf}` |
| 缺页地址 / 原因 | `CR2` / `#PF` Error Code (`P\|W\|U`) | `stval` / `scause = 15` (`Store/AMO PF`) | `(fault_va, error_code)` |
| 属性与状态位 | 硬件 `A/D`，`PAT`（PDE bit 12 → PTE bit 7） | 软件 `A/D`、`SUM=0`、`R/W/X/U` | 拆分后保留用户、可执行与缓存属性 |
| 跨核 TLB 同步 | `invlpg` + APIC `IPI_TLB_SHOOTDOWN` | `sfence.vma va, asid` + SBI `RFENCE` | `arch::smp::tlb_shootdown_range` |

### 3.2 评分标准与排障

| 检查点 | 分值 | 判分依据 | 常见错误与排障提示 |
| :--- | :---: | :--- | :--- |
| **L1.1** 2 MiB 映射与拆分基元 | 20 | `[PASS] HugePage 2M->4K Split:` | 检查 2 MiB → 512 × 4 KiB 映射、PAT/权限迁移与回收 |
| **L1.2** 写保护触发 2M→4K CoW | 20 | `[BENCH][AGENT_DEMO]` `cow_2m_splits >= 1` | 拆分后遗漏 `try_walk_va_in` 重新遍历会落入非 4K 拒绝分支 |
| **L1.3** 兄弟进程隔离与省页 | 20 | `[BENCH][ABLATION_G3]` `tpl_pages < priv_pages` 且 `parent_alive=true` | 其余 511 页应保持只读共享而非整块拷贝 |
| **L1.4** 配额预扣与失败退款 | 20 | `unified_quota_ok=true` 且 `quota_deny >= 1` | 必须先 `try_charge_vm_from_pf(1)` 后拆分；预扣成功后遇错误或重试分支须调用 `release_vm(1)` |
| **L1.5** 清理无页帧与对象泄漏 | 20 | `cow_2m_splits >= 1`，`leaked_pages=0`, `buddy_leaked=0`, `slub_leaked=0`，`[BENCH][END] status=ok` | `RetryDeferredDrain` 表示预扣未成功，直接返回重试。预扣成功后，若拆分遇到 `LockContended` 或重新遍历失败，先调用 `release_vm(1)`，再返回重试。 |

---

## 四、Lab 2：执行域 CPU 记账、两层调度与跨域 PIP

### 4.1 课堂案例：A 为何只占 24.9%

假设 AI 编程助手让域 A 用一个进程检索代码，同时让域 B 用八个进程编译。两个域权重相同（`100:100`），每个进程只有一个线程。先预测 A 在单核和四核上各能占用全机多少 CPU，再与 Exp C2 的测量结果对照。

| 拓扑 | 平铺 A 份额 | 分层 A 份额 | 引导学生解释 |
| :--- | ---: | ---: | :--- |
| `1C A1/B8` | `11.0%` | **`49.9%`** | 分配单位由进程转为执行域，B 派生再多进程也不改变域份额 |
| `4C A1/B8` | `10.4%` | **`24.9%`** | 单进程同时最多占用 1 颗核心（全机 25%），剩余 3 核供 B 借用（工作守恒） |
| `4C A2/B8` | `19.0%` | **`48.7%`** | A 增加到 2 个进程后可占满 2 核，接近 50% 的等权目标 |

接着在一份隔离副本上应用 Lab 2 的挖空补丁，让学生阅读判分器给出的失败项和内核 panic 位置（§4.3），再对照补全后的满分输出；`F3` 面板可以实时显示域份额和 PIP 甘特图。

### 4.2 待补函数与持锁条件

**`TODO(Lab 2A/2B)`** 位于 `kernel/src/sched/eevdf.rs` 的 `settle_domain_runtime_ex` 与 `pick_next_domain`。这两个函数在持有 `SCHED` 自旋锁（关中断）时被频繁调用，只能用整数运算，不能做堆分配，也不能出现浮点或 SIMD 指令。

**`TODO(Lab 2C)`** 位于 `kernel/src/sched/pip.rs`，包括三个函数：`would_create_cycle_locked` 沿 `target_mutex -> owner -> waiting_on` 做有界环路检测；`propagate_pip_chain_locked` 沿无环的所有权链传递提升 `effective_prio`，并设置跨域的 `pip_domain_bypass`；`set_pip_enabled` 在启用 PIP 时对全部被持有的互斥量做有界的不动点重建。

### 4.3 补全前后的判分输出

下面节选了应用 `labs/lab2_domain_cpu_sched/exercise.patch` 后的判分输出（提交 `3e2eccbd`，`x86_64`）。Lab 2 的环路检测函数还没补全时，桩代码会把发生争用的等待判作 `Deadlock`。演示程序中的生产者取锁失败，触发内核 panic，QEMU 以 35 而不是预期的 33 退出（33 表示正常结束，35 表示内核 panic）：

```text
========================================================================
VexelOS Teaching Labs Fine-Grained Scoreboard (arch=x86_64)
========================================================================
Lab 2 | Domain CPU Accounting, Stride+EEVDF & PIP  [  0/100 FAIL]  (HUD: F3 (Domain CPU share & PIP Gantt))
  [ FAIL  ] L2.1 ( 0/20) Real on-CPU domain accounting & generation isolation
            Observed: <missing L2_ACCT>
            Hint    : Check settle_domain_runtime_ex in kernel/src/sched/eevdf.rs to credit only on-CPU delta cycles into slot.runtime_cycles.
  [ FAIL  ] L2.2 ( 0/20) Single-core equal-weight A1/B8 fairness (det 100/100 + live)
            Observed: eq=-1/-1 flat_x10=-1 hier_x10=-1
            Hint    : Check pick_next_domain in kernel/src/sched/eevdf.rs to select minimum effective_pass().
  [ FAIL  ] L2.6 ( 0/10) Cross-domain RtMutex PIP inheritance, restore & zero leak
            Observed: mars_pip=miss dyn_pip=miss pip_boosts=0 zero_leak=None
            Hint    : Check wait-for cycle detection, transitive PIP propagation, and fixed-point rebuild in kernel/src/sched/pip.rs.
------------------------------------------------------------------------
  QEMU exited with code 35 (expected 33)
    [VexelOS] KERNEL PANIC: panicked at kernel/src/verify/sched_demo.rs:332:49:
    demo lock: producer mutex deadlock: Deadlock
  Post-QEMU e2fsck -fn exit code: 0
TOTAL: 0/100 (0.0%) FAIL
========================================================================
```

补全 `eevdf.rs` 与 `pip.rs` 后的对应输出：

```text
Lab 2 | Domain CPU Accounting, Stride+EEVDF & PIP  [100/100 PASS]  (HUD: F3 (Domain CPU share & PIP Gantt))
  [ PASS  ] L2.1 (20/20) Real on-CPU domain accounting & generation isolation
  [ PASS  ] L2.2 (20/20) Single-core equal-weight A1/B8 fairness (det 100/100 + live)
  [ PASS  ] L2.3 (20/20) 1:3 fixed domain weight ratio (det 50/150)
  [ PASS  ] L2.4 (15/15) Fork share invariance & intra-domain 8-worker EEVDF fairness
  [ PASS  ] L2.5 (15/15) Blocked borrowing, wakeup clamp, same-TSC dedup & clock anomaly
  [ PASS  ] L2.6 (10/10) Cross-domain RtMutex PIP inheritance, restore & zero leak
------------------------------------------------------------------------
  Post-QEMU e2fsck -fn exit code: 0
TOTAL: 100/100 (100.0%) PASS
```

### 4.4 评分标准与排障

| 检查点 | 分值 | 判分依据 | 常见错误与排障提示 |
| :--- | :---: | :--- | :--- |
| **L2.1** on-CPU 记账与代次隔离 | 20 | `[LAB_CHK][L2_ACCT]` `0 <= sleep_rt < sleep_wall`, `abi_rt > 0`, `frozen=true`, `gen_bump=ok` | 结算入口先刷新 `*last_tsc = now_tsc`，仅 on-CPU 期间累加 `runtime_cycles` |
| **L2.2** 单核等权 `A1/B8` 公平性 | 20 | `[LAB_CHK][L2_DET]` 要求 `eq_a=100, eq_b=100`。`[LAB_CHK][L2_LIVE]` 要求 `hier_a_x10 ∈ [380, 620]`，且 `hier_a_x10 > flat_a_x10 + 150`，即 A 的份额增幅须严格大于 15 个百分点。 | `pick_next_domain` 应比较 `effective_pass = pass + reserved_pass_delta` |
| **L2.3** `1:3` 权重比例 | 20 | `[LAB_CHK][L2_DET]` 200 等长片 `w13_a=50, w13_b=150` | 保留 `pass_rem` 跨切片余数进位 |
| **L2.4** `fork` 不变性与域内均衡 | 15 | `swapped_tid=ok, b8_fair=ok` | 平局按 `(effective_pass, pass, idx)` 打破，不偏置 TID |
| **L2.5** 阻塞借用与时钟异常容错 | 15 | `blk10_a=10`, `blk10_b=0`, `post_wake_a=10`, `post_wake_b=10`, `same_tsc_dup=0`, `back_clk=anom` | `now_tsc < *last_tsc` 时置异常并返回 `delta=0` |
| **L2.6** 跨域 PIP 传递与重建 | 10 | `Mars Pathfinder PIP` + `Dynamic PIP Rebuild` + `pip_boosts >= 1, zero_leak=ok` | 核对 `sched/pip.rs` 的环路检测上界、传递提权与不动点收敛条件 |

---

## 五、Lab 3：合并写盘与 JBD2 日志恢复

工具试改时，文件留在 `/wt` 内存分支中。候选通过校验后，在内核控制台执行 `wt apply <name>`（用户态 Shell 用 `wt merge <name>`），内核才把通过三路预检的修改逐项写入 `ext4`。若中途掉电，重新挂载时按 JBD2 事务恢复。多个文件可能分属不同事务，整批修改无法一起回滚。

**`TODO(Lab 3)`** 位于 `kernel/src/fs/ext4/jbd2.rs` 的 `Ext4Inner::replay_journal` 第二趟循环。挂载时，`Ext4Fs::mount` 独占尚未发布的 `Ext4Inner`，完成恢复后才把它放入 `TaskMutex`。调用 `read_block` 和 `page_cache::write_block` 时允许等待块设备 I/O。

| 检查点 | 分值 | 判分依据 | 常见错误与排障提示 |
| :--- | :---: | :--- | :--- |
| **L3.1** 日志识别与挂载恢复 | 20 | `[PASS] ext4 JBD2 Recovery:` | 每写回一块就递增 `replayed_blks` 并清理恢复标志 |
| **L3.2** `TxGuard` 与 Checkpoint 安全 | 20 | `[PASS] ext4 TxGuard & Checkpoint Safety:` | 检查异常回滚是否遗留脏页 |
| **L3.3** 65 场景故障注入无损坏 | 20 | `[BENCH-CRASH]` `crash_points=65, corruptions=0` | 撤销判定须使用 `seq_le(txn.seq, rev_seq)` 抵御 32 位序号回绕 |
| **L3.4** 宿主机 `e2fsck -fn` 校验 | 20 | 测后对改写后的 `ext4.img` 执行 `e2fsck -fn`，退出码为 `0` | 遗漏 `if escaped { put_be32(&mut payload, 0, JBD2_MAGIC); }` 会破坏数据块首 4 字节 |
| **L3.5** 重放与撕裂回退计数 | 20 | `jbd2_replays >= 1, torn_rollbacks >= 1, zero_leak=ok` | 核对统计递增与刷盘清理 |

---

## 六、Lab 4：候选工作空间、凭据隔离与历史缓存

两个工具可以在各自的 `/wt` 分支修改同一路径。即使两个版本内容相同，分支也各自保留历史。Lab 4 要让相同内容只存一份，同时保护基线目录中的凭据。

**`TODO(Lab 4A)`** 位于 `kernel/src/fs/workspace/cas.rs` 的 `put_write_buffer`。在锁外计算 SHA-256，在 `CAS_STORE`（L12）内查重并递增引用计数，**释放锁之后再调用 `free_pages_outside_lock`** 归还并清零重复页帧，避免把每页约 325 周期的清零与 `BUDDY` 锁争用带入关中断自旋锁。

**`TODO(Lab 4B)`** 位于 `kernel/src/fs/workspace/policy.rs` 的 `is_secret_basename` 与 `is_secret_segment`。要识别敏感目录（`.ssh`/`.gnupg`/`.aws`/`.kube`/`.docker`）和敏感文件名（`.env`、`*.pem`、`*.key`、`credentials*`），同时放行 `.env.example` 等公开模板。运行 `demo agent` 可分辨三种结果。读取 `.env` 时，凭据策略返回 `EACCES (-13)`。基线更新 `cache/app.o` 后，变更围栏让旧分支看到 `ENOENT (-2)`。丢弃分支后再用旧句柄，才会得到 `ESTALE (-116)`。

**`TODO(Lab 4C)`** 位于 `kernel/src/fs/workspace/history.rs` 的 `unique_cas_pages`、`commit`、`fork_prefix` 与 `rewind`。要实现快慢路径切换，并在每次提交、裁剪、派生和回退时同步维护 `cached_history_unique_pages`。

| 检查点 | 分值 | 判分依据 | 常见错误与排障提示 |
| :--- | :---: | :--- | :--- |
| **L4.1** 整文件 SHA-256 去重 | 20 | `dedup_hits` 至少增加 1 且 `ABLATION_G1` `lfs_cas_saved >= 1, lfs_wb=0` | 命中已有 `hash` 时递增 `refcount` 并将 `pages` 移出锁外释放 |
| **L4.2** 敏感凭据路径拒绝 | 20 | `secret_deny >= 1` 且 `CONTRACT_DEMO PASS` | `is_secret_segment` 须覆盖目录分量与文件名，封堵 `cache/.env` 绕过 |
| **L4.3** 历史缓存与参考算法一致 | 20 | `golden_diff=0, fork_ok=true, rewind_ok=true` | `commit`（含裁剪）、`fork_prefix`、`rewind` 后及时同步缓存 |
| **L4.4** 稳态写入全量重扫 `== 0` | 20 | `steady_full_scans=0` 且 `off_full_scans >= 1` | 缓存开启时直接返回 `cached_history_unique_pages` |
| **L4.5** 回退与清理无泄漏 | 20 | `cas_blobs=0, cas_pages=0, mem_tier=0`，审计回归 `cas=0 mem_tier=0`，`zero_drift=ok` | 未命中分支正确更新活跃块与活跃页计数 |

---

## 七、Lab 5：会话两级内存配额与事务建域回滚

会话（`Session`）最多用 8 页，两个工具（`ToolCall`）各限 6 页。A 已用 5 页、B 已用 3 页，此时 B 再申请 1 页会怎样？子账本允许，父账本拒绝，B 的用量应回到 3 页。A 释放 1 页后，B 可重试。

**`TODO(Lab 5A)`** 位于 `kernel/src/mm/address_space.rs`，包括两个函数。`SandboxMemAccount::try_charge_self_only` 用无锁比较并交换（compare-and-swap）循环检查上限，并兼容“无上限”哨兵；`try_charge_common_inner` 先尝试以非阻塞方式排空延迟退费队列，再按 `child -> parent` 的顺序扣费。如果父账本拒绝，撤销本层刚才的预扣，并按需增加 `quota_hits`。只有本层和父账本都扣费成功后，才用本层的新用量更新峰值 `peak_pages`。

**`TODO(Lab 5B)`** 位于 `kernel/src/agent/domain.rs` 的 `DomainCreateTx::drop`。建域未提交时，必须按 **`4 (cpu_stats_slot) → 3 (restore_account_transactional) → 2 (release_write_lease) → 1 (清空 Creating 槽)`** 逆序回滚，并在 `DOMAIN_REGISTRY` 锁外析构 `Arc<SandboxMemAccount>`。

| 检查点 | 分值 | 判分依据 | 常见错误与排障提示 |
| :--- | :---: | :--- | :--- |
| **L5.1** 子级配额拦截 | 15 | `[PASS] Capsicum Quotas:` 且 `quota_deny >= 1` | 核对 `try_charge_self_only` 的防溢出与上限检查 |
| **L5.2** 父级总额约束 | 20 | `sess_limit=8, a_limit=6, b_limit=6, retry_after_release=ok`，`CONTRACT_DEMO PASS` | 核对 `child -> parent` 递归顺序 |
| **L5.3** 统一计费与独占写租约 | 20 | `net_transfer=ok, double_charge=0, busy_lease=ok` | 同分支第二写域应返回 `EBUSY` |
| **L5.4** 父账本拒绝原子回滚 | 20 | `b_after_reject=3, sess_after_reject=8, zero_drift=ok` | 父级扣费失败时立即调用 `rollback_used_self_only(pages)` |
| **L5.5** 有限额 `fork` 与槽满回滚 | 15 | `slots_full_rollback=ok, fork_inherit=ok, close_transfer=ok, zero_drift=ok` | 检查 `DomainCreateTx::drop` 4→3→2→1 顺序与锁外析构 |
| **L5.6** 清理归零与 ELF 共享观测 | 10 | `shared_ro_pages>=1, saved_frames>=1, q_off==q_on>0, buddy_leaked=0, slub_leaked=0`，`[BENCH_CONCURRENT] SMOKE PASS` | 逻辑配额独立计费，物理共享帧退出后归零 |

---

## 八、Exp E4：双候选并行对抗实验

AI 编程助手让两个工具试改同一文件，协调程序凭什么决定合并哪一份？[Exp E4](../user/src/exp_e/e4_harness.rs) 用固定输入和可复算的预期内容模拟这次决策。实验可离线运行，独立于五题判分。

1. **建域与试改。** 协调程序从同一基线创建两个 `/wt` 分支，各绑定一个工具域。两条 `STEP1_READY` 表明两个进程同时存活。它们写入同一路径，各自只能看到本分支的修改。
2. **触发配额上限。** 协调程序把会话上限收紧到当前用量。一支仍有子配额，再写一页却收到 `ENOMEM (-12)`。`parent_reject_ok=1` 表示父子账本均未多扣。该域关闭后，另一支继续完成修改（`good_progress_ok=1`）。
3. **读回执。** 内核关域时回收残留后代并冻结 CPU 统计。失败域回执中的 `orphans_reaped >= 1` 表示确实回收过进程，审计行中的 `orphans_zero=1` 表示没有后代存活。
4. **裁决与复查。** 程序逐字节核对候选内容，检查退出码为 0 且回执未置 OOM 标志。只有一支合格时才调用 `sys_wt_apply`。回读主树并清理测试文件后，`mem_reconciled=1` 表示工作空间页数回到初值，会话总用量至多比初值多 1 页。

预置生产镜像后，五种情形在 32 核宿主机上运行，`x86_64` KVM 约 8 秒，`RISC-V 64` TCG 约 14 秒（精确耗时见 [BENCHMARKS.md §5.4](./BENCHMARKS.md#54-exp-e4-与外部-c-程序)）。

```bash
bash scripts/run-exp-e.sh --arch x86_64 --exp e4

# RV64 默认配置为 1 核、512 MiB
bash scripts/run-exp-e.sh --arch riscv64 --exp e4

# 演示视频展示的是 RV64 四核实测，可用下列命令对照复现
bash scripts/run-exp-e.sh --arch riscv64 --smp 4 --exp e4
```

也可在客户机 `vexel-sh>` 逐条运行。前四项应返回 0。第五项故意合并错误分支，客户机应返回 1 并报告 `fault_detected=1`，宿主机脚本据此判定故障已被检出。

| 用例 | `/bin/sh.elf` 命令 | 演示要点与预期 `VERDICT` |
| :---: | :--- | :--- |
| **默认输入** | `/bin/bench_concurrent.elf exp-e4` | 候选 A 失败、候选 B 正确；仅合并 B，`merged=B parent_reject_ok=1 orphans_zero=1 mem_reconciled=1 VERDICT=PASS` (`rc=0`) |
| **更换输入** | `/bin/bench_concurrent.elf exp-e4 --input alt_seed_99` | 预期摘要随输入改变，说明结果不是写死的常量；仍合并 `B` (`rc=0`) |
| **交换角色** | `/bin/bench_concurrent.elf exp-e4 --neg-swap` | 交换 A/B 角色与顺序后切换为合并 `A`，排除槽位偏置 (`VERDICT=PASS`, `rc=0`) |
| **双错拒合** | `/bin/bench_concurrent.elf exp-e4 --neg-both-wrong` | 两候选均错时不合并，主树保持基线内容 (`merged=NONE host_eq_baseline=1 VERDICT=PASS`, `rc=0`) |
| **跳过校验** | `/bin/bench_concurrent.elf exp-e4 --neg-fault-skip-check` | 故意跳过检查强行合并失败分支，由后置检查检出并返回 `fault_detected=1 VERDICT=FAIL` (`rc=1`) |

**怎样区分两种失败？** 跳检时应看到 `fault_detected=1`。若前四项出现 `parent_reject_ok=0`，即使 `merged=B` 且主树内容正确，也应判为失败。RISC-V 64 单核 TCG 复测中曾出现这种情况，可在串口向前查找 `mem_quota_pages exceeded on CoW #PF` 和 `reject_check_failed`。

要观察两支先后申请合并的冲突，在 `vexel>` 运行 `demo agent`。第一支写盘后，第二支收到 `ECONFLICT (-117)`。用 `bench-exp-c` 测域间公平与锁等待，用 `bash scripts/run-exp-e.sh --exp e2` 在宿主机测后台读请求的干扰。`make bench` 还会采集共享模板、工作空间和回收开销等[消融数据](./BENCHMARKS.md#6-微基准消融与掉电测试)，对应控制台 `bench-all` 和 `bench-agent`。

---

## 九、实时观测面板与思考题

### 9.1 面板与实验对应关系
- **`F1:Memory`**（Lab 1 / Lab 5）：查看 Buddy Order 0–10 分布、SLUB 占用、逻辑配额与物理唯一帧分开记账（`Logical` vs `Phys`）以及 `ELF-ROCache` 省帧计数。
- **`F2:VMM/PT`**（Lab 1）：按空格切换 2 MiB 大页演示，对比 `x86_64` 四级与 `RISC-V 64` Sv39 三级页表遍历。
- **`F3:Sched/PIP`**（Lab 2）：按 `1/2/3` 切换 RR/MLFQ/EEVDF，按 `P` 运行模拟 1997 年火星探路者号优先级反转问题的 20-tick 测试，查看执行域 CPU 份额与甘特图。
- **`F4:FS/Audit`**（Lab 3 / Lab 4）：按 `C` 切换 LRU/Clock，观察 512 页缓存占用、四个挂载点、工作空间 CAS 去重与 64 槽安全审计环。

### 9.2 思考题
1. **双架构缺页与大页拆分（Lab 1）**：同一写时复制路径在 `x86_64`（硬件 `A/D`、`CR2`、4 级页表）与 `RISC-V 64`（软件 `A/D`、`stval/scause`、Sv39 3 级页表）上有哪些硬件差异？上层 `split_cow_2m_with_quota` 为什么可以共用？
2. **公平调度与共享配额（Lab 2 + Lab 5）**：在 4 核 `A1/B8` 场景下，为什么 A 占 `24.9%` 是合理的？为什么 `mm::elf_cache` 在物理层共享只读页的同时，逻辑配额仍须按执行域独立计算？
3. **缓存维护与持久化边界（Lab 3 + Lab 4）**：为什么工作空间在 `rewind` 或裁剪最老提交时，不能简单用“减去被删提交的页数”来更新 `cached_history_unique_pages`？
