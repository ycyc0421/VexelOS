# Lab 4：候选工作空间去重、凭据隔离与历史缓存

## 1. 实验目的

两个候选工具在各自的 `/wt` 分支里改同一文件。它们不能互相覆盖，也不应读到基线目录里的凭据。若两支提交的内容相同，如何只存一份，又能在其中一支回退时正确计算占用？

1. 对整文件计算 SHA-256，命中已有对象时复用数据，在锁外释放重复页。
2. 在 `policy.rs` 中识别敏感文件和目录，验证 `.env`、`.ssh` 被拒绝，公开模板 `.env.example` 可通过分类检查。
3. 维护历史中去重后的页数。稳态写入时，全量重扫次数应为 0。丢弃分支后，检查 CAS 对象和物理页是否全部归还。

## 2. 操作系统原理背景

### 2.1 SHA-256 去重与锁外释放
工作空间提交（`commit`）将脏写缓冲 `WriteBuffer` 晋升为不可变 CAS 对象。为缩短全局 `CAS_STORE` 关中断自旋锁持锁时间，避免把整页清零与物理帧分配器 `BUDDY` 锁争用带入临界区：
- 在锁外先计算 256 位内容哈希 `wb.sha256()`；
- 短暂持有 `CAS_STORE` 查重：若已存在相同哈希对象，仅递增其 `refcount` 并累加 `CAS_DEDUP_HITS` / `CAS_DEDUP_SAVED_PAGES`，将冗余页帧列表带出锁外调用 `free_pages_outside_lock(dups)` 释放；否则插入新 `CasBlob` 并更新全局统计。

### 2.2 路径分类与敏感凭据过滤
`policy.rs` 中的 `classify_path` 逐个检查路径分量，按 `Hidden > Secret > Cache > Local > Source` 的优先级分类。若最高优先级为 Secret，返回 `PathClass::Local { is_secret: true }`。域内打开这类文件会收到 `EACCES (-13)`，审计环记录 `AuditEventKind::SecretDenied`。请覆盖以下四类名称。
1. **敏感凭据目录分量。** SSH、GPG、云服务、容器与集群编排工具的默认隐秘凭据目录（`.ssh`、`.gnupg`、`.aws`、`.kube`、`.docker`）；
2. **环境变量机密文件。** `.env` 及 `.env.*`（但显式豁免非机密示例模板 `.env.example`、`.env.sample`、`.env.template`、`.env.dist`）；
3. **常见凭据配置与 SSH 私钥文件名。** `.netrc`、`.npmrc`、`.pypirc`、`.git-credentials`、`credentials*`、`id_rsa` / `id_dsa` / `id_ecdsa` / `id_ed25519`；
4. **私钥与证书扩展名。** `.pem`、`.key`、`.p12`、`.pfx`。

在 `vexel>` 运行 `demo agent`，对照三种访问结果。`.env` 因凭据策略被拒绝。基线中的 `cache/app.o` 更新后，变更围栏（Change-Time Fence）按纪元屏蔽旧分支中的该文件，返回 `ENOENT (-2)`。丢弃分支后再读旧文件描述符，代次检查返回 `ESTALE (-116)`。本题只需补全第一种检查的路径分类函数。

### 2.3 历史唯一页数缓存
工作空间每次修改脏写缓冲都需要结合历史提交占用页数更新两级内存配额。若每次写操作都调用 `recompute_history_unique_pages_slow()` 遍历所有历史提交的 `Manifest` 构造 `BTreeSet<BlobHash>`，则写入延迟会随提交深度线性劣化。

`CommitHistory` 把历史中去重后的页数记在 `cached_history_unique_pages` 中。只有 `commit`（含裁剪）、`fork_prefix`、`rewind` 或 `take_all` 改变历史时，才同步更新这个数。启用缓存后，稳态写入调用 `unique_cas_pages()` 只需 $O(1)$ 时间，全量重扫次数为 `0`。每次执行 `commit`、`fork_prefix` 或 `rewind` 后，都要用完整遍历的结果核对缓存，两者的差值应为 `0`。

## 3. 待补函数与持锁条件

- **目标文件 1**：[`kernel/src/fs/workspace/cas.rs`](../../kernel/src/fs/workspace/cas.rs)
  ```rust
  pub(super) fn put_write_buffer(mut wb: WriteBuffer) -> Result<CasBlobRef, CheckoutError>
  ```
  - `TODO(Lab 4A)`　在 `CAS_STORE` 锁内按 SHA-256 查重并维护引用计数与遥测统计，并在**释放 `CAS_STORE` 锁之后**归还并清零重复物理页帧，缩短关中断持锁区间。
- **目标文件 2**：[`kernel/src/fs/workspace/policy.rs`](../../kernel/src/fs/workspace/policy.rs)
  ```rust
  fn is_secret_basename(name: &str) -> bool
  fn is_secret_segment(seg: &str) -> bool
  ```
  - `TODO(Lab 4B)`　实现上述四类敏感凭证目录与文件名的识别规则及 `.env.*` 模板豁免。
- **目标文件 3**：[`kernel/src/fs/workspace/history.rs`](../../kernel/src/fs/workspace/history.rs)
  ```rust
  pub(super) fn unique_cas_pages(&self) -> usize
  pub(super) fn commit(
      &mut self, next_commit_id: &mut u64, dirty: &mut DirtyOverlay,
      tick: u64, branch_gen: u64, trim_oldest: bool,
  ) -> Result<(CommitLogEntry, Option<Arc<Commit>>), CheckoutError>
  pub(super) fn fork_prefix(&self, from_commit_id: CommitId) -> Result<Self, CheckoutError>
  pub(super) fn rewind(&mut self, target_commit_id: CommitId) -> Result<Vec<Arc<Commit>>, CheckoutError>
  ```
  - `TODO(Lab 4C)`　实现读路径缓存快慢切换（`unique_cas_pages`），并在 `commit`（含裁剪最老提交）、`fork_prefix`（派生完整历史时复用缓存值，只取前缀时重算）与 `rewind`（截断/清空后同步）中精确维护 `cached_history_unique_pages`。

## 4. 操作步骤

```bash
# 1. 应用 Lab 4 挖空补丁（TODO(Lab 4A/4B/4C)）
python3 scripts/grade-labs.py --prepare lab4

# 2. 编译冒烟镜像并运行 Lab 4 细粒度判分（预期 FAIL）
make iso-smoke && python3 scripts/grade-labs.py --lab 4 --no-build

# 3. 分别补全 cas.rs / policy.rs / history.rs 中的 TODO(Lab 4A/4B/4C)

# 4. 重新编译并验证 100/100 PASS（含稳态写入全量重扫 == 0 检查）
make iso-smoke && python3 scripts/grade-labs.py --lab 4 --no-build
make iso-smoke-rv64 && python3 scripts/grade-labs.py --lab 4 --arch riscv64 --no-build

# 5. 仅当补丁仍能反向应用时，用下列命令撤销挖空。改过 TODO 后，请先保存自己的实现。
# python3 scripts/grade-labs.py --restore lab4
```

## 5. 细粒度评分标准（100 分）

| 检查点 | 分值 | 判分依据与验证目标 |
| :--- | :---: | :--- |
| **L4.1 整文件 SHA-256 CAS 去重** | 20 | `[PASS] Workspace 4-Layer Engine` `dedup_hits >= +1` 且 `[BENCH][ABLATION_G1]` `lfs_cas_saved >= 1, lfs_wb=0` |
| **L4.2 敏感凭据路径拒绝** | 20 | `[BENCH][AGENT_DEMO]` `secret_deny >= 1` 且 `CONTRACT_DEMO PASS` |
| **L4.3 历史缓存与参考算法一致** | 20 | `[LAB_CHK][L4_HIST_CACHE]` `golden_diff=0, fork_ok=true, rewind_ok=true` |
| **L4.4 稳态写入全量重扫 `== 0`** | 20 | `[LAB_CHK][L4_HIST_CACHE]` `steady_full_scans=0` 且关闭开关反向校验 `off_full_scans >= 1` |
| **L4.5 回退与清理零 CAS/页帧泄漏** | 20 | `cas_blobs=0, cas_pages=0, mem_tier=0`，审计回归 `cas=0 mem_tier=0`，`zero_drift=ok` |

## 6. 观测与验证

- 启动交互镜像后按 **`F4`** 查看 **工作空间与安全审计视图（Workspace & Security HUD）**：
  - 观察活跃 Checkout 分支数、CAS 唯一块数/去重命中数、安全审计事件环（`SecretDenied` / `CapModeDenied`）；
  - 在用户态 Shell（`/bin/sh.elf`）中使用 `wt create`、`wt commit`、`wt log` 和 `wt rewind` 并在 `/bin/bench_concurrent.elf exp-b` 下实测历史缓存开启与关闭的写延迟对比。

## 7. 思考题

1. 在 `put_write_buffer` 中，为什么要把重复页帧 `dups` 移出 `CAS_STORE.lock()` 作用域之后再调用 `free_pages_outside_lock(dups)`？如果在关中断持锁期间直接释放并清零物理帧会带来什么持锁与争用问题？
2. 当工作空间执行 `rewind`，或在 `commit` 时设置 `trim_oldest` 裁剪旧提交时，为什么不能简单地用“减去被删提交的 `blob_pages`”来增量更新 `cached_history_unique_pages`？
3. 分别推演 `cache/.env` 和 `.ssh/config` 的分类过程。只看最后一个分量会漏掉哪一种？
