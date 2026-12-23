# VexelOS 操作系统原理教学实验指导书

> **适用课程**：本科《操作系统原理》《系统级编程》《计算机系统能力综合实验》课程实验与双架构课堂白盒演示  
> **配套系统**：VexelOS v0.7.0（`x86_64` 镜像 `build/vexel-os.iso` / `build/vexel-os-smoke.iso`；`RISC-V 64` 镜像 `build/vexel-os-riscv64.iso` / `build/vexel-os-smoke-riscv64.iso`）  
> **教学体系**：100% 离线构建 · **5 套零核心侵入 100 分细粒度实验（500 分制）** · 双架构自动判分（`make grade`）与正反双向防假绿校验（`make check-solutions`）· 开中断四面板实时教学 HUD  
> **开源协议**：[CC BY-SA 4.0](./LICENSE-DOCS.md) · **配套文档**：[系统设计文档](./DESIGN.md) · [量化评测报告](./BENCHMARKS.md) · [架构演进记录](./EVOLUTION.md) · [VMware 验收手册](./VMWARE_CHECKLIST.md)

---

## 一、双架构实验环境与交互显示

VexelOS 将锁定版本 Rust Nightly 工具链（`nightly-2026-12-08`，含 `x86_64-unknown-none` 与 `riscv64imac-unknown-none-elf` 双目标）、Limine v9.6.7、`e2fsprogs`、`xorriso`、双架构 QEMU 及 EDK2/OpenSBI 固件统一封装于容器镜像中，确保不同宿主机下的编译与判分结果完全可复现：

```bash
# 1. 首次使用前构建容器化双架构工具链
make docker-image

# 2. 编译 x86_64 与 RISC-V 64 生产镜像及实验判分冒烟镜像
make iso && make iso-smoke
make iso-rv64 && make iso-smoke-rv64

# 3. 交互式启动 x86_64 4 核 UEFI/OVMF + Intel e1000（按 F1–F4 打开实时教学 HUD）
make run
```

关于显示与运行模式：
- 宿主机具备图形界面时，`make run` 弹出 `-vga std` 1280×800 图形窗口，按 `F1`–`F4` 即可切入开中断四面板教学 HUD，按 `Esc`/`F5`/`q` 瞬时返回控制台。
- 无头容器执行 `make grade`、`make check-solutions`、`make test-smoke-rv64` 或 `make screenshot` 时，系统通过串口输出结构化检查点标记并仍保留后台帧缓冲测试能力。
- 如在 VMware Workstation 实机体验，请参照 [VMWARE_CHECKLIST.md](./VMWARE_CHECKLIST.md)（推荐 4 vCPU + 512 MiB + UEFI 关闭 Secure Boot + SATA AHCI + e1000）。

---

## 二、5 套 100 分细粒度零侵入实验体系与双向防假绿校验

仓库主干始终保留完整可运行的参考实现，5 套实验的挖空桩代码以可逆标准补丁形式独立存放于 `labs/lab{1..5}_*/exercise.patch`，由零外部依赖的 Python 3 双架构判分器 [scripts/grade-labs.py](../scripts/grade-labs.py) 统一驱动（每题 100 分，总分 **500 分**）：

| 实验编号 | 实验目录与导读 | 分值 | 核心靶点源码与函数 | 观测界面 |
| :---: | :--- | :---: | :--- | :--- |
| **Lab 1** | [labs/lab1_dual_arch_hugepage_cow](../labs/lab1_dual_arch_hugepage_cow/README.md) | 100 | `kernel/src/mm/address_space.rs`：`split_cow_2m_with_quota` | `F1` / `F2`（x86_64 四级 vs RV64 Sv39 三级） |
| **Lab 2** | [labs/lab2_domain_cpu_sched](../labs/lab2_domain_cpu_sched/README.md) | 100 | `kernel/src/sched/eevdf.rs`：`settle_domain_runtime_ex`、`pick_next_domain`；`kernel/src/sync/rt_mutex.rs`：`pip_enabled`、`set_pip_enabled` | `F3`（域 CPU 份额表 + `P` 键 PIP 甘特） |
| **Lab 3** | [labs/lab3_ext4_jbd2_recovery](../labs/lab3_ext4_jbd2_recovery/README.md) | 100 | `kernel/src/fs/ext4/jbd2.rs`：`Ext4Inner::replay_journal`（Pass 2） | `F4`、`bench-crash`、宿主机 `e2fsck -fn` |
| **Lab 4** | [labs/lab4_workspace_cache](../labs/lab4_workspace_cache/README.md) | 100 | `kernel/src/fs/workspace/{cas,policy,history}.rs`：`put_write_buffer`、`is_secret_segment`、`unique_cas_pages` | `F4`、`/bin/sh.elf` `wt`、`bench_concurrent` |
| **Lab 5** | [labs/lab5_domain_mem_quota](../labs/lab5_domain_mem_quota/README.md) | 100 | `kernel/src/mm/address_space.rs`：`try_charge_common_inner`；`kernel/src/agent/domain.rs`：`DomainCreateTx::drop` | `F1`（逻辑/物理分账 + `ELF-ROCache`） |

### 标准学生闭环与助教防假绿验证命令

```bash
# 查看 5 题列表与源码锚点
python3 scripts/grade-labs.py --list

# 下发指定实验的零警告 TODO 桩代码（以 lab2 为例）
python3 scripts/grade-labs.py --prepare lab2

# 编译冒烟镜像并在 x86_64 或 RISC-V 64 上运行单题或全套 500 分细粒度判分
make iso-smoke && make grade
python3 scripts/grade-labs.py --lab 2 --no-build
make iso-smoke-rv64 && python3 scripts/grade-labs.py --lab 2 --arch riscv64 --no-build

# 助教/CI 双向防假绿门禁：在隔离临时副本验证参考解 500/500 PASS + 5 份挖空补丁 5/5 FAIL（支持 --arch riscv64）
make check-solutions
python3 scripts/grade-labs.py --arch riscv64 --check-solutions --lab 1

# 还原参考实现（已编辑 TODO 时可用 git checkout -- <文件>）
python3 scripts/grade-labs.py --restore lab2
```

判分器内置 **源码新鲜度自动检测（`iso_needs_rebuild`）**、**分点独立断言解耦** 与 **PASS / FAIL / BLOCKED 三态归因**，防止忘记重编导致的“旧镜像假绿”，并针对每个失分检查点直接定位到对应内核不变量与排障阶梯。

---

## 三、Lab 1（100 分）：跨架构混合大页裂变与写时复制

### 3.1 靶点签名、持锁上下文与跨架构对照
- **目标文件**：`kernel/src/mm/address_space.rs`
- **靶点方法**：`AddressSpace::split_cow_2m_with_quota(&mut self, template_vma: bool, page_va: VirtAddr, nonblocking: bool) -> Result<vmm::PageWalkResult, SplitCow2mError>`（`#PF` 与 `uaccess` 统一复用的唯一 2M→4K 裂变入口，标记 `TODO(Lab 1)`）。
- **持锁上下文**：持有单进程 `AddressSpace` 自旋锁且处于关中断状态（`IF=0` / `SIE=0`），严禁阻塞睡眠，所有下层调用均须使用非阻塞 `try_*` 接口，遇锁争用或延迟退费非空立即退费并返回 `Ok(UserPfOutcome::Retry)`。

| 硬件维度 | `x86_64`（4 级分页） | `RISC-V 64`（`Sv39` 3 级分页） | VexelOS 统一抽象 |
| :--- | :--- | :--- | :--- |
| 页表层级 | `PML4 -> PDPT -> PD(2M, PS=1) -> PT(4K)` | `L2(1GiB) -> L1(2MiB Leaf) -> L0(4KiB Leaf)` | `mm::vmm::{try_walk_va_in, try_split_user_2m_in_from_pf}` |
| 缺页地址 / 原因 | `CR2` / `#PF` Error Code (`P\|W\|U`) | `stval` / `scause = 15` (`Store/AMO PF`) | 统一抽象 `(fault_va, error_code)` |
| 权限与状态位 | 硬件 `A/D`，`PAT`（PDE bit 12 → PTE bit 7） | 软件 `A/D` 维护、`SUM=0` 隔离、`R/W/X/U` | 裂变完整保留用户执行与缓存属性 |
| 跨核 TLB 同步 | `invlpg` + APIC `IPI_TLB_SHOOTDOWN` | `sfence.vma va, asid` + SBI `RFENCE` | `vmm::invalidate_page` / SMP shootdown |

### 3.2 细粒度 100 分评分标准与排障阶梯

| 检查点 | 分值 | 自动判分依据 | 常见错误与排障提示 |
| :--- | :---: | :--- | :--- |
| **L1.1** 2 MiB 大页映射与裂变基元 | 20 | `[PASS] HugePage 2M->4K Split:` | 检查 2 MiB → 512 × 4 KiB 映射与回收路径 |
| **L1.2** 写保护触发 2M→4K CoW 裂变 | 20 | `[BENCH][AGENT_DEMO]` `cow_2m_splits >= 1` | 裂变后忘记调用 `try_walk_va_in` 刷新 `walk` 导致落入非 4K 拒绝分支 |
| **L1.3** 兄弟进程写时隔离与省页 | 20 | `[BENCH][ABLATION_G3]` `tpl_pages < priv_pages` 且 `parent_alive=true` | 检查剩余 511 页是否保持只读共享而非全量复制 |
| **L1.4** 配额预扣与失败退款守恒 | 20 | `unified_quota_ok=true` 且 `quota_deny >= 1` | 必须“先 `try_charge_vm_from_pf(1)`、后裂变”，全部错误分支调用 `release_vm(1)` |
| **L1.5** 清理零物理帧与对象泄漏 | 20 | `leaked_pages=0`, `buddy_leaked=0`, `slub_leaked=0` | 检查 `RetryDeferredDrain` 与 `LockContended` 退出前是否漏退预扣页 |

---

## 四、Lab 2（100 分）：执行域真实 CPU 记账、分层公平调度与跨域 PIP

### 4.1 靶点签名与核心算法约束
- **目标文件 1**：`kernel/src/sched/eevdf.rs`
  - `pub fn settle_domain_runtime_ex(slot: &mut DomainSchedSlot, last_tsc: &mut u64, now_tsc: u64, record_stats: bool, advance_stride: bool) -> (u64, u64, bool)`（`TODO(Lab 2A)`）
  - `pub fn pick_next_domain(slots: &[DomainSchedSlot], eligible_mask: u128) -> Option<usize>`（`TODO(Lab 2B)`）
- **目标文件 2**：`kernel/src/sync/rt_mutex.rs`
  - `pub fn pip_enabled() -> bool` 与 `pub fn set_pip_enabled(enabled: bool)`（`TODO(Lab 2C)`）
- **持锁上下文**：`settle_domain_runtime_ex` 与 `pick_next_domain` 在持有 `SCHED` 自旋锁（关中断）时被高频调用，必须为纯整数无堆分配实现（零浮点/SIMD）；`set_pip_enabled` 须转发给 `sched::set_pip_enabled(enabled)` 在单次 `SCHED` 锁内完成全锁链不动点重建。

### 4.2 细粒度 100 分评分标准与排障阶梯

| 检查点 | 分值 | 自动判分依据 | 常见错误与排障提示 |
| :--- | :---: | :--- | :--- |
| **L2.1** 真实 on-CPU 记账与代次防污染 | 20 | `[LAB_CHK][L2_ACCT]` `sleep_rt < sleep_wall`, `abi_rt > 0`, `frozen=true`, `gen_bump=ok` | 必须在结算开始立即刷新 `*last_tsc = now_tsc`，且仅 on-CPU 期间累加 `runtime_cycles` |
| **L2.2** 单核等权 `A1/B8` 公平性 | 20 | `[LAB_CHK][L2_DET]` `eq_a=100, eq_b=100` 且 `[LAB_CHK][L2_LIVE]` `hier_a_x10 ∈ [380, 620]` | 确认外层 `pick_next_domain` 比较 `effective_pass = pass + reserved_pass_delta` |
| **L2.3** `1:3` 固定权重精确比例 | 20 | `[LAB_CHK][L2_DET]` 200 等长片轨迹 `w13_a=50, w13_b=150` | 确认 `pass_rem` 余数跨切片进位未被截断丢失 |
| **L2.4** `fork` 份额不变性与域内均衡 | 15 | `[LAB_CHK][L2_DET]` `swapped_tid=ok, b8_fair=ok` | 平局打破按 `(effective_pass, pass, idx)` 确定性比较，避免偏置低 TID |
| **L2.5** 阻塞防囤积与同刻/倒退容错 | 15 | `blk10=10/0`, `post_wake=10/10`, `same_tsc_dup=0`, `back_clk=anom` | 当 `now_tsc < *last_tsc` 时置异常并返回 `delta=0` 绝不负扣；同刻第二次必须 `delta=0` |
| **L2.6** 跨域 PIP 继承恢复与零泄漏 | 10 | `Mars Pathfinder PIP` + `Dynamic PIP Rebuild` + `pip_boosts >= 1, zero_leak=ok` | `set_pip_enabled` 不可直接写 `AtomicBool` 绕过调度器不动点重建 |

---

## 五、Lab 3（100 分）：`ext4 + JBD2` 两趟崩溃一致性恢复

### 5.1 靶点签名与持锁上下文
- **目标文件**：`kernel/src/fs/ext4/jbd2.rs`
- **靶点方法**：`Ext4Inner::replay_journal(&mut self) -> Result<(), VfsError>` 的 Pass 2 已提交事务重放循环（`TODO(Lab 3)`）。
- **持锁上下文**：挂载恢复期持有 `Ext4Fs::inner`（`TaskMutex`，开中断任务上下文），可安全调用 `self.read_block` 与 `page_cache::write_block`。

### 5.2 细粒度 100 分评分标准与排障阶梯

| 检查点 | 分值 | 自动判分依据 | 常见错误与排障提示 |
| :--- | :---: | :--- | :--- |
| **L3.1** 日志识别与挂载恢复 | 20 | `[PASS] ext4 JBD2 Recovery:` | 确认 Pass 2 循环完成后递增 `replayed_blks` 并清除恢复标志 |
| **L3.2** `TxGuard` 事务保护与 Checkpoint 安全 | 20 | `[PASS] ext4 TxGuard & Checkpoint Safety:` | 检查异常回滚路径是否污染页缓存 |
| **L3.3** 65 场景故障注入零损坏 | 20 | `[BENCH-CRASH]` `crash_points=65` 且 `corruptions=0` | 必须检查 `revoke_map.get(&target_blk)` 并用 `seq_le(txn.seq, rev_seq)` 防 32 位序号回绕 |
| **L3.4** 外层宿主机 `e2fsck -fn == 0` | 20 | 判分器对 QEMU 实盘改写的 `ext4.img` 运行 `e2fsck -fn` 退出码 `== 0` | 遗漏 `if escaped { put_be32(&mut payload, 0, JBD2_MAGIC); }` 将导致魔数块损坏 |
| **L3.5** 已提交重放与撕裂回退统计 | 20 | `[BENCH-CRASH]` `jbd2_replays >= 1, torn_rollbacks >= 1, zero_leak=ok` | 核对 `replayed_blks` 计数与重放后刷盘清理 |

---

## 六、Lab 4（100 分）：工作空间内容去重、安全围栏与历史页数缓存优化

### 6.1 靶点签名与持锁上下文
- **目标文件 1（Lab 4A）**：`kernel/src/fs/workspace/cas.rs` — `pub(super) fn put_write_buffer(mut wb: WriteBuffer) -> Result<CasBlobRef, CheckoutError>`
- **目标文件 2（Lab 4B）**：`kernel/src/fs/workspace/policy.rs` — `fn is_secret_segment(seg: &str) -> bool`
- **目标文件 3（Lab 4C）**：`kernel/src/fs/workspace/history.rs` — `pub(super) fn unique_cas_pages(&self) -> usize`
- **锁序铁律**：`CAS_STORE` 为第 12 级叶级 `IrqSpinLock`，**严禁在锁内算 SHA-256 或调用 `free_pages_outside_lock`**；必须先在锁外算哈希，锁内查重合并引用计数，释锁后再归还重复页。

### 6.2 细粒度 100 分评分标准与排障阶梯

| 检查点 | 分值 | 自动判分依据 | 常见错误与排障提示 |
| :--- | :---: | :--- | :--- |
| **L4.1** 整文件 SHA-256 CAS 去重 | 20 | `[PASS] Workspace 4-Layer Engine` `dedup_hits >= +1` 且 `ABLATION_G1` `lfs_cas_saved >= 1, lfs_wb=0` | 命中已有 `hash` 时须 `saturating_add(1)` 递增 `refcount` 并移出 `pages` 在锁外释放 |
| **L4.2** 敏感凭证路径安全围栏拦截 | 20 | `[BENCH][AGENT_DEMO]` `secret_deny >= 1` 且 `CONTRACT_DEMO PASS` | `is_secret_segment` 须同时覆盖 `.ssh`/`.gnupg`/`.aws`/`.kube`/`.docker` 与 `is_secret_basename(seg)` |
| **L4.3** 历史页数缓存与慢算黄金基准零误差 | 20 | `[LAB_CHK][L4_HIST_CACHE]` `golden_diff=0, fork_ok=true, rewind_ok=true` | 确认结构变更后缓存已同步更新 |
| **L4.4** 定量性能门禁：稳态写入全量重扫 `== 0` | 20 | `[LAB_CHK][L4_HIST_CACHE]` `steady_full_scans=0` 且 `off_full_scans >= 1` | 当 `HISTORY_PAGE_CACHE_ENABLED.load(Ordering::Acquire)` 为真时直接返回 `self.cached_history_unique_pages` |
| **L4.5** 回退与清理零 CAS/页帧泄漏 | 20 | `cas_blobs=0, cas_pages=0, mem_tier=0, zero_drift=ok` | 检查未命中分支是否正确维护 `CAS_ACTIVE_PAGES` 与 `CAS_ACTIVE_BLOBS` |

---

## 七、Lab 5（100 分）：分层内存配额原子回滚与共享执行环境

### 7.1 靶点签名与持锁上下文
- **目标文件 1（Lab 5A）**：`kernel/src/mm/address_space.rs` — `SandboxMemAccount::try_charge_common_inner(&self, pages: u32, record_hit: bool) -> Result<(), ()>`
- **目标文件 2（Lab 5B）**：`kernel/src/agent/domain.rs` — `impl Drop for DomainCreateTx { fn drop(&mut self) }`
- **锁序铁律**：`try_charge_common_inner` 全程无锁原子 CAS，可在 `#PF` 关中断路径调用；`DomainCreateTx::drop` 必须严格按 **`4 (cpu_stats_slot) → 3 (restore_account_transactional) → 2 (release_write_lease) → 1 (清空 Creating 槽)`** 逆序回滚，且严禁在持有 `DOMAIN_REGISTRY` 自旋锁时调用 `sched::*`、`checkout::*` 或析构 `Arc<SandboxMemAccount>`。

### 7.2 细粒度 100 分评分标准与排障阶梯

| 检查点 | 分值 | 自动判分依据 | 常见错误与排障提示 |
| :--- | :---: | :--- | :--- |
| **L5.1** 子级配额约束与越界拦截 | 15 | `[PASS] Capsicum Quotas:` 且 `[BENCH][AGENT_DEMO]` `quota_deny >= 1` | 核对子级无锁 CAS 上限检查 |
| **L5.2** 父级总额约束与双层隔离 | 20 | `[LAB_CHK][L5_QUOTA]` `sess_limit=8, a_limit=6, b_limit=6, retry_after_release=ok` | 核对 `child -> parent` 递归顺序 |
| **L5.3** VM/工作空间统一计费与独占写租约 | 20 | `[LAB_CHK][L5_DOM_TX]` `net_transfer=ok, double_charge=0, busy_lease=ok` | 检查同分支第二写域是否返回 `EBUSY` |
| **L5.4** 父拒原子回滚（`Session=8/A=6/B=6`） | 20 | `[LAB_CHK][L5_QUOTA]` `b_after_reject=3, sess_after_reject=8, zero_drift=ok` | 父级 `try_charge_common_inner` 失败时立即 `self.rollback_used_self_only(pages)` 并按 `record_hit` 累加 `quota_hits` |
| **L5.5** 有限额 `fork` 继承与槽满逆序撤销 | 15 | `[LAB_CHK][L5_DOM_TX]` `slots_full_rollback=ok, fork_inherit=ok, close_transfer=ok` | 检查 `DomainCreateTx::drop` 在 `!self.committed` 时是否按 4→3→2→1 完整释放且在锁外 `drop(session_account)` |
| **L5.6** 清理零漂移与 ELF 只读页共享观测 | 10 | `[LAB_CHK][L5_ELF_SHARE]` `shared_ro_pages>=1, saved_frames>=1, q_off==q_on, buddy_leaked=0, slub_leaked=0` 且 `[BENCH_CONCURRENT] SMOKE PASS` | 核对逻辑配额独立计费与物理共享帧退出释放归零 |

---

## 八、Exp E4 最小离线双架构教学 Harness（3 分钟课堂演示手册）

除 5 套 100 分源码实现实验外，VexelOS 内置 **Exp E4 最小离线双架构教学 Harness**（位于 `user/src/exp_e/e4_harness.rs`，随 `/bin/bench_concurrent.elf` 打包），无需外网或外部模型 API，**3 分钟即可在 `x86_64` KVM 与 `RISC-V 64` TCG 双端完成“AI Agent 双分支隔离试错 → 独立验收 → 仅合并正确分支并彻底清理失败孤儿”的完整课堂实操演示**。

### 8.1 课堂一键运行命令（正例 + 3 项反例防假绿）

```bash
# 1. 一键跑通 x86_64 全部 2 项正例 + 3 项反例门禁（含测后 e2fsck -fn == 0）
bash scripts/run-exp-e.sh --arch x86_64 --exp e4

# 2. 切换至 RISC-V 64 验证同一教学场景的双架构语义完全等价
bash scripts/run-exp-e.sh --arch riscv64 --exp e4
```

也可以在交互式 `/bin/sh.elf` 中逐条手动执行，现场向学生展示每个检查点的串口审计输出：

| 课堂步骤 | `/bin/sh.elf` 现场命令 | 教学要点与预期 `VERDICT` |
| :---: | :--- | :--- |
| **Step 1（默认正例）** | `/bin/bench_concurrent.elf exp-e4` | 候选 A 产出错误补丁、候选 B 产出正确补丁；独立校验器拒绝 A、归并 B，并输出 `merged=B parent_reject_ok=1 orphans_zero=1 mem_reconciled=1 VERDICT=PASS` (`rc=0`) |
| **Step 2（输入驱动）** | `/bin/bench_concurrent.elf exp-e4 --input alt_seed_99` | 证明预期摘要随输入动态变化而非硬编码常量，准确归并 `B` (`rc=0`) |
| **Step 3（交换反例）** | `/bin/bench_concurrent.elf exp-e4 --neg-swap` | 交换 A/B 角色与起跑顺序后准确切换归并 `A`，排除槽位或执行顺序偏置 (`rc=0`) |
| **Step 4（全错拒合）** | `/bin/bench_concurrent.elf exp-e4 --neg-both-wrong` | 两支候选皆错时严格零合并，验证宿主文件与基线逐字节一致 (`merged=NONE host_eq_baseline=1`, `rc=0`) |
| **Step 5（跳检必败）** | `/bin/bench_concurrent.elf exp-e4 --neg-fault-skip-check` | 故意注入“跳过校验强合失败分支”缺陷，由独立后置检查器确定性抓包并返 `fault_detected=1 VERDICT=FAIL` (`rc=1`) |

---

## 九、白盒 HUD 课堂观测与综合思考题

### 9.1 实时 HUD 观测指南
- **`F1:Memory`**（Lab 1 / Lab 5）：实时查看 Buddy Order 0–10 分布、SLUB 8 档对象占用、**逻辑配额 vs 物理唯一帧双口径分账**（`Logical(VM/WT)` vs `Phys(Priv/SharedMap/Unique)`）与 **`ELF-ROCache` 共享省帧**。
- **`F2:VMM/PT`**（Lab 1）：按空格键切换 2 MiB 大页演示，对比 `x86_64` 四级（`PML4->PDPT->PD->PT`）与 `RISC-V 64` Sv39 三级（`L2->L1->L0`）页表遍历与内核 VMA 映射。
- **`F3:Sched/PIP`**（Lab 2）：按 `1/2/3` 切换 RR/MLFQ/EEVDF，按 `P` 触发 20-tick 火星探路者试验，实时观察 **执行域 CPU 份额表（`Domain Share`）** 与 4 核甘特图。
- **`F4:FS/Audit`**（Lab 3 / Lab 4）：按 `C` 切换 LRU/Clock，观测四大挂载点、工作空间 CAS 去重计数与 64 条安全审计环。

### 9.2 综合拓展思考题
1. **跨架构页表与陷阱（Lab 1）**：同一份用户态 CoW 写入在 `x86_64`（硬件 `A/D`、`CR2`、4 级表）与 `RISC-V 64`（Sv39 软件 `A/D`、`stval/scause`、3 级表）上的硬件路径有何异同？为什么 VexelOS 仍可用同一套上层缺页策略复用？
2. **执行域 CPU 与内存协同（Lab 2 + Lab 5）**：为何外层 Stride 需要 `reserved_pass_delta` 防多核震荡，而 `mm::elf_cache` 在物理上共享只读页的同时却要求逻辑配额按执行域独立计费？
3. **锁序、缓存与持久化边界（Lab 3 + Lab 4）**：为什么工作空间历史唯一页数缓存能够在稳态写入下将全量重扫降至 `0`，而在 `rewind`/`trim` 时又不能仅靠简单减法维护？结合 65 场景掉电测试分析将探索期驻留内存而显式合并经 `ext4/JBD2` 持久化的工程取舍。
