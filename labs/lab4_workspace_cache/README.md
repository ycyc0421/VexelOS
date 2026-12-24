# Lab 4：工作空间去重、围栏与历史缓存

## 1. 实验目的

1. 掌握面向多执行域并发隔离工作空间（Workspace）的四层引擎设计：内容寻址存储（SHA-256 CAS）、路径安全围栏策略与不可变扁平清单时间线（`commit / branch / rewind`）。
2. 在高并发写入场景下，实现**整文件 SHA-256 去重**、**敏感凭据路径策略拦截**以及**历史唯一页数缓存维护**，消除稳态写入路径上 $O(\text{commits} \times \text{entries})$ 的全量历史重扫瓶颈。
3. 检查稳态连续写入期间是否还会重扫全部历史，预期次数为 `0`。回退或丢弃分支后，再检查是否有 CAS 块或物理页泄漏。

## 2. 操作系统原理背景

### 2.1 SHA-256 去重与锁外释放
工作空间提交（`commit`）将脏写缓冲 `WriteBuffer` 晋升为不可变 CAS 对象。为缩短全局 `CAS_STORE` 关中断自旋锁持锁时间，避免把整页清零与物理帧分配器 `BUDDY` 锁争用带入临界区：
- 在锁外先计算 256 位内容哈希 `wb.sha256()`；
- 短暂持有 `CAS_STORE` 查重：若已存在相同哈希对象，仅递增其 `refcount` 并累加 `CAS_DEDUP_HITS` / `CAS_DEDUP_SAVED_PAGES`，将冗余页帧列表带出锁外调用 `free_pages_outside_lock(dups)` 释放；否则插入新 `CasBlob` 并更新全局统计。

### 2.2 路径分类与敏感凭据过滤
`policy.rs` 按严格单调优先级 `Hidden > Secret > Cache > Local > Source` 对路径各分量分类。任何命中敏感凭据隔离策略的路径均归类为 `PathClass::Local { is_secret: true }`，在受限分支/能力沙箱内访问时一律被内核路径策略拒绝（`EACCES`）并记入 `AuditEventKind::SecretDenied`。敏感凭据覆盖四类目标：
1. **敏感凭据目录分量。** SSH、GPG、云服务、容器与集群编排工具的默认隐秘凭据目录（`.ssh`、`.gnupg`、`.aws`、`.kube`、`.docker`）；
2. **环境变量机密文件。** `.env` 及 `.env.*`（但显式豁免非机密示例模板 `.env.example`、`.env.sample`、`.env.template`、`.env.dist`）；
3. **常见凭据配置与 SSH 私钥文件名。** `.netrc`、`.npmrc`、`.pypirc`、`.git-credentials`、`credentials*`、`id_rsa` / `id_dsa` / `id_ecdsa` / `id_ed25519`；
4. **私钥与证书扩展名。** `.pem`、`.key`、`.p12`、`.pfx`。

### 2.3 历史唯一页数缓存
工作空间每次修改脏写缓冲都需要结合历史提交占用页数更新两级内存配额。若每次写操作都调用 `recompute_history_unique_pages_slow()` 遍历所有历史提交的 `Manifest` 构造 `BTreeSet<BlobHash>`，则写入延迟会随提交深度线性劣化。

`CommitHistory` 把历史中去重后的页数记在 `cached_history_unique_pages` 中。只有 `commit`、`trim`、`fork_prefix`、`rewind` 或 `take_all` 改变历史时，才同步更新这个数。启用缓存后，稳态写入调用 `unique_cas_pages()` 只需 $O(1)$ 时间，全量重扫次数为 `0`。每次执行 `commit`、`fork_prefix` 或 `rewind` 后，都要用完整遍历的结果核对缓存，两者的差值应为 `0`。

## 3. 靶点函数签名与持锁上下文

- **目标文件 1**：[`kernel/src/fs/workspace/cas.rs`](../../kernel/src/fs/workspace/cas.rs)
  ```rust
  pub(super) fn put_write_buffer(mut wb: WriteBuffer) -> Result<CasBlobRef, CheckoutError>
  ```
  - 靶点：`TODO(Lab 4A)` —— 在 `CAS_STORE` 锁内按 SHA-256 查重并维护引用计数与遥测统计，并在**释放 `CAS_STORE` 锁之后**归还并清零重复物理页帧，缩短关中断持锁区间。
- **目标文件 2**：[`kernel/src/fs/workspace/policy.rs`](../../kernel/src/fs/workspace/policy.rs)
  ```rust
  fn is_secret_basename(name: &str) -> bool
  fn is_secret_segment(seg: &str) -> bool
  ```
  - 靶点：`TODO(Lab 4B)` —— 实现上述四类敏感凭证目录与文件名的识别规则及 `.env.*` 模板豁免。
- **目标文件 3**：[`kernel/src/fs/workspace/history.rs`](../../kernel/src/fs/workspace/history.rs)
  ```rust
  pub(super) fn unique_cas_pages(&self) -> usize
  pub(super) fn commit(...) -> Result<(CommitLogEntry, Option<Arc<Commit>>), CheckoutError>
  pub(super) fn fork_prefix(&self, from_commit_id: CommitId) -> Result<Self, CheckoutError>
  pub(super) fn rewind(&mut self, target_commit_id: CommitId) -> Result<Vec<Arc<Commit>>, CheckoutError>
  ```
  - 靶点：`TODO(Lab 4C)` —— 实现读路径缓存快慢切换（`unique_cas_pages`），并在 `commit`（含裁剪最老提交）、`fork_prefix`（整分支 $O(1)$ 复用 vs 前缀重算）与 `rewind`（截断/清空后同步）中精确维护 `cached_history_unique_pages`。

## 4. 操作步骤

```bash
# 1. 下发 Lab 4 题目桩代码（TODO(Lab 4A/4B/4C)）
python3 scripts/grade-labs.py --prepare lab4

# 2. 编译冒烟镜像并运行 Lab 4 细粒度判分（预期 FAIL）
make iso-smoke && python3 scripts/grade-labs.py --lab 4 --no-build

# 3. 分别补全 cas.rs / policy.rs / history.rs 中的 TODO(Lab 4A/4B/4C)

# 4. 重新编译并验证 100/100 PASS（含稳态写入全量重扫 == 0 检查）
make iso-smoke && python3 scripts/grade-labs.py --lab 4 --no-build
make iso-smoke-rv64 && python3 scripts/grade-labs.py --lab 4 --arch riscv64 --no-build

# 5. 仅当补丁仍能反向应用时，用下列命令撤销挖空。改过 TODO 后，请先保存自己的实现。
python3 scripts/grade-labs.py --restore lab4
```

## 5. 细粒度评分标准（100 分）

| 检查点 | 分值 | 判分依据与验证目标 |
| :--- | :---: | :--- |
| **L4.1 整文件 SHA-256 CAS 去重** | 20 | `[PASS] Workspace 4-Layer Engine` `dedup_hits >= +1` 且 `[BENCH][ABLATION_G1]` `lfs_cas_saved >= 1, lfs_wb=0` |
| **L4.2 敏感凭据路径拒绝** | 20 | `[BENCH][AGENT_DEMO]` `secret_deny >= 1` 且 `CONTRACT_DEMO PASS` |
| **L4.3 历史缓存与参考算法一致** | 20 | `[LAB_CHK][L4_HIST_CACHE]` `golden_diff=0, fork_ok=true, rewind_ok=true` |
| **L4.4 稳态写入全量重扫 `== 0`** | 20 | `[LAB_CHK][L4_HIST_CACHE]` `steady_full_scans=0` 且关闭开关反向校验 `off_full_scans >= 1` |
| **L4.5 回退与清理零 CAS/页帧泄漏** | 20 | `cas_blobs=0, cas_pages=0, mem_tier=0` 且 `zero_drift=ok` |

## 6. HUD 观测指南

- 启动交互镜像后按 **`F4`** 查看 **工作空间与安全审计视图（Workspace & Security HUD）**：
  - 观察活跃 Checkout 分支数、CAS 唯一块数/去重命中数、安全审计事件环（`SecretDenied` / `CapModeDenied`）；
  - 在用户态 Shell（`/bin/sh.elf`）中使用 `wt create / commit / log / rewind` 并在 `/bin/bench_concurrent.elf exp-b` 下实测历史缓存开启与关闭的写延迟对比。

## 7. 思考题

1. 在 `put_write_buffer` 中，为什么要把重复页帧 `dups` 移出 `CAS_STORE.lock()` 作用域之后再调用 `free_pages_outside_lock(dups)`？如果在关中断持锁期间直接释放并清零物理帧会带来什么持锁与争用问题？
2. 当工作空间执行 `rewind` 或 `trim_oldest` 裁剪旧提交时，为什么不能简单地用“减去被删提交的 `blob_pages`”来增量更新 `cached_history_unique_pages`？
3. 为什么 `policy.rs` 要求路径分类按 `Hidden > Secret > Cache > Local > Source` 对每个路径分量单调求值？如果仅检查文件 basename 会存在什么绕过风险？
