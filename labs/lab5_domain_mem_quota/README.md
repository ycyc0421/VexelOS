# Lab 5：分层内存配额原子回滚与共享执行环境（Hierarchical Memory Quota & Shared Execution Environment）

## 1. 实验目的

1. 掌握 `Session -> ToolCall` 两级层级内存配额账本（`SandboxMemAccount`）的统一计费模型，将虚拟内存（匿名页/CoW 私有页）与工作空间内存缓冲页纳入同一笔硬配额。
2. 实现严格按 **`child -> parent`** 顺序的原子预扣与**父级拒付原子回滚**（典型边界：`Session=8 / A=6 / B=6`），确保并发超限时零脏记账、零漂移。
3. 实现 `AgentDomain` 事务化创建状态机（`Creating -> Active -> Closing -> Draining -> Closed`）的 RAII 逆序回滚守卫 `DomainCreateTx`，结合独占写租约与不可变 InitRD ELF 只读页共享缓存，验证槽满/冲突失败零泄漏与逻辑/物理分账一致。

## 2. 操作系统原理背景

### 2.1 两级层级内存配额与父拒原子回滚
单个工具执行域 `ToolCall` 受其自身子配额约束，同时多个兄弟 `ToolCall` 共享同一个父 `Session` 总额约束。记账采用无锁原子 CAS 按严格 `child -> parent` 顺序推进：
- 假设 `Session = 8`、`A = 6`、`B = 6`，当前已使用 `A = 5`、`B = 3`（合计 `Session = 8`）；
- 当 `B` 再申请 `+1` 页时，`B` 层原子检查 `3 + 1 <= 6` 先行通过并推进 `B.used_pages = 4`，随后向父级 `Session` 申请 `+1` 页因 `8 + 1 > 8` 遭父拒；
- 此时**必须立即调用 `self.rollback_used_self_only(pages)` 将 `B.used_pages` 原子回退至 `3`**（并按需递增 `B.quota_hits`）；一旦 `A` 释放 1 页使 `Session = 7`，`B` 重试 `+1` 必须成功达到 `B = 4, Session = 8`。若遗漏回滚，则会永久泄漏 `B` 的 1 页配额额度。

### 2.2 `AgentDomain` 事务化创建与逆序撤销
创建绑定工作空间分支的执行域涉及 4 项跨子系统资源预留：
1. 预留带代次的 `Creating` 域槽（`DOMAIN_REGISTRY`）；
2. 为目标分支申请独占写租约（`checkout::acquire_write_lease`，同分支第二写者返回 `EBUSY`）；
3. 派生 `ToolCall` 子账本并按共同父级净额语义改绑工作空间存量（`checkout::bind_account_transactional`，零双计）；
4. 分配并绑定 `SCHED` 执行域 CPU 记账槽位（`sched::alloc_domain_sched_slot`）。

任意步骤失败时，RAII 守卫 `DomainCreateTx::drop` 必须严格按 **4 → 3 → 2 → 1** 的逆序撤销所有已申请资源，且在 `DOMAIN_REGISTRY` 锁外安全析构 `Arc<SandboxMemAccount>`，确保绝不遗留幽灵写租约、残留子账本或泄漏的调度器槽位。

### 2.3 逻辑配额与物理帧共享分账
对于不可变 InitRD 静态 `W^X` ELF（如 `/bin/contract_demo.elf`、`bench_concurrent.elf`），多个并发执行域通过 `mm::elf_cache` 共享其对齐的只读 `RX`/`R` 物理页以节约物理内存，但逻辑配额仍按单进程视图独立计费，保证 `elf_cache=off` 与 `elf_cache=on` 的配额拒绝阈值完全一致。

## 3. 靶点函数签名与持锁上下文

- **目标文件 1**：[`kernel/src/mm/address_space.rs`](../../kernel/src/mm/address_space.rs)
  ```rust
  impl SandboxMemAccount {
      fn try_charge_common_inner(&self, pages: u32, record_hit: bool) -> Result<(), ()>
  }
  ```
  - 靶点：`TODO(Lab 5A)` —— 当 `parent.try_charge_common_inner(pages, record_hit)` 返回 `Err(())` 时，立即调用 `self.rollback_used_self_only(pages)` 并在 `record_hit == true` 时递增 `self.quota_hits`。
  - 上下文：全程无锁原子操作，可在关中断 `#PF` 路径与系统调用任务上下文安全调用。
- **目标文件 2**：[`kernel/src/agent/domain.rs`](../../kernel/src/agent/domain.rs)
  ```rust
  impl Drop for DomainCreateTx {
      fn drop(&mut self)
  }
  ```
  - 靶点：`TODO(Lab 5B)` —— 当 `!self.committed` 时按严格逆序释放 `cpu_stats_slot`、调用 `checkout::restore_account_transactional` 还原工作空间账本、调用 `checkout::release_write_lease` 释放写租约、最后加锁清空 `Creating` 槽位并在锁外 `drop` 返回的 `session_account`。
  - 锁序铁律：严禁在持有 `DOMAIN_REGISTRY` 自旋锁时调用 `sched::*`、`checkout::*` 或析构 `Arc<SandboxMemAccount>`。

## 4. 操作步骤

```bash
# 1. 下发 Lab 5 题目桩代码（TODO(Lab 5A/5B)）
python3 scripts/grade-labs.py --prepare lab5

# 2. 编译冒烟镜像并运行 Lab 5 细粒度判分（预期 FAIL）
make iso-smoke && python3 scripts/grade-labs.py --lab 5 --no-build

# 3. 编辑 kernel/src/mm/address_space.rs 与 kernel/src/agent/domain.rs 完成 TODO(Lab 5A/5B)

# 4. 重新编译并在双架构验证 100/100 PASS
make iso-smoke && python3 scripts/grade-labs.py --lab 5 --no-build
make iso-smoke-rv64 && python3 scripts/grade-labs.py --lab 5 --arch riscv64 --no-build

# 5. 运行全套 5 题参考解 + 挖空反例防假绿门禁
make check-solutions

# 6. 还原参考答案
python3 scripts/grade-labs.py --restore lab5
```

## 5. 细粒度评分标准（100 分）

| 检查点 | 分值 | 判分依据与验证目标 |
| :--- | :---: | :--- |
| **L5.1 子级配额约束与越界拦截** | 15 | `[PASS] Capsicum Quotas:` 且 `[BENCH][AGENT_DEMO]` `quota_deny >= 1` |
| **L5.2 父级总额约束与双层隔离** | 20 | `[LAB_CHK][L5_QUOTA]` `sess_limit=8, a_limit=6, b_limit=6, retry_after_release=ok` 且 `CONTRACT_DEMO PASS` |
| **L5.3 VM 与工作空间统一计费及独占写租约** | 20 | `[LAB_CHK][L5_DOM_TX]` `net_transfer=ok, double_charge=0, busy_lease=ok` |
| **L5.4 父拒原子回滚 `Session=8/A=6/B=6`** | 20 | `[LAB_CHK][L5_QUOTA]` `b_after_reject=3, sess_after_reject=8, zero_drift=ok` |
| **L5.5 有限额 `fork` 继承与槽满逆序撤销** | 15 | `[LAB_CHK][L5_DOM_TX]` `slots_full_rollback=ok, fork_inherit=ok, close_transfer=ok` |
| **L5.6 清理零漂移与 ELF 只读页共享观测** | 10 | `[LAB_CHK][L5_ELF_SHARE]` `shared_ro_pages>=1, saved_frames>=1, q_off==q_on, buddy_leaked=0, slub_leaked=0` 且 `[BENCH_CONCURRENT] SMOKE PASS` |

## 6. HUD 观测指南

- 启动交互镜像后按 **`F1`** 进入 **内存与逻辑/物理分账视图（Memory & Accounting HUD）**：
  - 实时观测 Buddy 物理帧分布、SLUB 缓存对象、活跃根/子 `SandboxMemAccount` 的逻辑计费总额（`VM + Workspace`）以及不可变 ELF 只读页共享缓存的 `cached_frames / active_mappings / saved_frames`；
  - 在 Ring 3 Shell 运行 `/bin/bench_concurrent.elf all` 可对比 1/2/4 并发域场景下的物理帧节约与延迟分布。

## 7. 思考题

1. 当父 `Session(limit=8)` 下已有两个工作空间分支共占 6 页（各 3 页），此时为一个分支绑定 `ToolCall(limit=6)` 子账本时，如果直接先给子账本 `try_charge(3)` 再释放父账本 `3`，为什么会触发假 OOM？共同父级净额语义如何避免这一问题？
2. 为什么不可变 InitRD ELF 只读页共享缓存（`mm::elf_cache`）在物理上复用了页面，但在逻辑配额上依然按每个执行域独立计费？这样做如何保证安全隔离与配额边界一致性？
3. 在 `DomainCreateTx::drop` 中，为什么要严格遵守“先释放 `cpu_stats_slot` → 还原工作空间账本 → 释放写租约 → 清空 `Creating` 槽”的逆序撤销，且把 `Arc` 的析构推迟到 `DOMAIN_REGISTRY` 锁之外？
