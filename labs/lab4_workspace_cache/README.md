# Lab 4：工作空间内容去重、安全围栏与历史页数缓存优化（Workspace CAS, Fence & History Cache）

## 1. 实验目的

1. 掌握面向多执行域并发隔离工作空间（Workspace）的四层引擎设计：内容寻址存储（SHA-256 CAS）、路径安全围栏策略与不可变扁平清单时间线（`commit / branch / rewind`）。
2. 在高并发写入场景下，实现**整文件 SHA-256 去重**、**敏感凭证路径硬件级零信任拦截**以及**历史唯一页数缓存维护**，消除稳态写入路径上 $O(\text{commits} \times \text{entries})$ 的全量历史重扫瓶颈。
3. 验证定量性能门禁（稳态历史连续写入全量重扫次数严格 `== 0`）与回退/丢弃后的零 CAS 块与物理页泄漏。

## 2. 操作系统原理背景

### 2.1 SHA-256 CAS 整文件去重与锁外释放
工作空间提交（`commit`）将脏写缓冲 `WriteBuffer` 晋升为不可变 CAS 对象。为避免全局 `CAS_STORE` 锁争用及与物理帧分配器 `BUDDY` 形成锁序反转：
- 在锁外先计算 256 位内容哈希 `wb.sha256()`；
- 短暂持有 `CAS_STORE` 查重：若已存在相同哈希对象，仅递增其 `refcount` 并累加 `CAS_DEDUP_HITS` / `CAS_DEDUP_SAVED_PAGES`，将冗余页帧列表带出锁外调用 `free_pages_outside_lock(dups)` 释放；否则插入新 `CasBlob` 并更新全局统计。

### 2.2 零信任路径分类与安全围栏
`policy.rs` 按严格单调优先级 `Hidden > Secret > Cache > Local > Source` 对路径各分量分类。任何命中 `.ssh`、`.gnupg`、`.aws`、`.kube`、`.docker`、`.env`、`*.pem`、`*.key` 等敏感凭证规则的路径均归类为 `PathClass::Secret`，在受限分支/能力沙箱内访问时一律被内核硬件级围栏拒绝（`EACCES`）并记入 `AuditEventKind::SecretDenied`。

### 2.3 历史唯一页数缓存（$O(1)$ 稳态计费）
工作空间每次修改脏写缓冲都需要结合历史提交占用页数更新统一内存账本。若每次写操作都调用 `recompute_history_unique_pages_slow()` 遍历所有历史提交的 `Manifest` 构造 `BTreeSet<BlobHash>`，则写入延迟会随提交深度线性劣化。
`CommitHistory` 通过维护 `cached_history_unique_pages`：
- 仅在时间线结构变化（`commit` / `trim` / `fork_prefix` / `rewind` / `take_all`）时更新缓存；
- 稳态写入期间 `unique_cas_pages()` 在 `HISTORY_PAGE_CACHE_ENABLED == true` 时直接 $O(1)$ 返回 `cached_history_unique_pages`，实现**全量重扫次数严格为 `0`**，且在每次时间线操作后与慢算黄金基准保持 `0` 误差。

## 3. 靶点函数签名与持锁上下文

- **目标文件 1**：[`kernel/src/fs/workspace/cas.rs`](../../kernel/src/fs/workspace/cas.rs)
  ```rust
  pub(super) fn put_write_buffer(mut wb: WriteBuffer) -> Result<CasBlobRef, CheckoutError>
  ```
  - 靶点：`TODO(Lab 4A)` —— 持 `CAS_STORE` 查重合并引用计数，并在**释放 `CAS_STORE` 锁之后**调用 `free_pages_outside_lock` 释放重复帧。
- **目标文件 2**：[`kernel/src/fs/workspace/policy.rs`](../../kernel/src/fs/workspace/policy.rs)
  ```rust
  fn is_secret_segment(seg: &str) -> bool
  ```
  - 靶点：`TODO(Lab 4B)` —— 识别 `.ssh` / `.gnupg` / `.aws` / `.kube` / `.docker` 及 `is_secret_basename(seg)`。
- **目标文件 3**：[`kernel/src/fs/workspace/history.rs`](../../kernel/src/fs/workspace/history.rs)
  ```rust
  pub(super) fn unique_cas_pages(&self) -> usize
  ```
  - 靶点：`TODO(Lab 4C)` —— 当 `HISTORY_PAGE_CACHE_ENABLED.load(Ordering::Acquire)` 为 `true` 时直接返回 `self.cached_history_unique_pages`，仅在关闭缓存开关时回退 `self.recompute_history_unique_pages_slow()`。

## 4. 操作步骤

```bash
# 1. 下发 Lab 4 题目桩代码（TODO(Lab 4A/4B/4C)）
python3 scripts/grade-labs.py --prepare lab4

# 2. 编译冒烟镜像并运行 Lab 4 细粒度判分（预期 FAIL）
make iso-smoke && python3 scripts/grade-labs.py --lab 4 --no-build

# 3. 分别补全 cas.rs / policy.rs / history.rs 中的 TODO(Lab 4A/4B/4C)

# 4. 重新编译并验证 100/100 PASS（含稳态全量重扫 == 0 定量门禁）
make iso-smoke && python3 scripts/grade-labs.py --lab 4 --no-build
make iso-smoke-rv64 && python3 scripts/grade-labs.py --lab 4 --arch riscv64 --no-build

# 5. 还原参考答案
python3 scripts/grade-labs.py --restore lab4
```

## 5. 细粒度评分标准（100 分）

| 检查点 | 分值 | 判分依据与验证目标 |
| :--- | :---: | :--- |
| **L4.1 整文件 SHA-256 CAS 去重** | 20 | `[PASS] Workspace 4-Layer Engine` `dedup_hits >= +1` 且 `[BENCH][ABLATION_G1]` `lfs_cas_saved >= 1, lfs_wb=0` |
| **L4.2 敏感凭证路径安全围栏拦截** | 20 | `[BENCH][AGENT_DEMO]` `secret_deny >= 1` 且 `CONTRACT_DEMO PASS` |
| **L4.3 历史页数缓存与慢算黄金基准零误差** | 20 | `[LAB_CHK][L4_HIST_CACHE]` `golden_diff=0, fork_ok=true, rewind_ok=true` |
| **L4.4 定量性能阈值：稳态写入全量重扫 `== 0`** | 20 | `[LAB_CHK][L4_HIST_CACHE]` `steady_full_scans=0` 且关闭开关反向校验 `off_full_scans >= 1` |
| **L4.5 回退与清理零 CAS/页帧泄漏** | 20 | `cas_blobs=0, cas_pages=0, mem_tier=0` 且 `zero_drift=ok` |

## 6. HUD 观测指南

- 启动交互镜像后按 **`F4`** 查看 **工作空间与安全审计视图（Workspace & Security HUD）**：
  - 观察活跃 Checkout 分支数、CAS 唯一块数/去重命中数、安全审计事件环（`SecretDenied` / `CapModeDenied`）；
  - 在 Ring 3 Shell（`/bin/sh.elf`）中使用 `wt create / commit / log / rewind` 并在 `/bin/bench_concurrent.elf exp-b` 下实测历史缓存开启与关闭的写延迟对比。

## 7. 思考题

1. 在 `put_write_buffer` 中，为什么要把重复页帧 `dups` 移出 `CAS_STORE.lock()` 作用域之后再调用 `free_pages_outside_lock(dups)`？如果在持锁期间直接释放物理帧可能触发什么锁序问题？
2. 当工作空间执行 `rewind` 或 `trim_oldest` 裁剪旧提交时，为什么不能简单地用“减去被删提交的 `blob_pages`”来增量更新 `cached_history_unique_pages`？
3. 为什么 `policy.rs` 要求路径分类按 `Hidden > Secret > Cache > Local > Source` 对每个路径分量单调求值？如果仅检查文件 basename 会存在什么绕过风险？
