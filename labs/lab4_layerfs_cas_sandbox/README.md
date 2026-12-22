# Lab 4：工作空间 CAS 去重与 Secret 零信任拦截（Workspace CAS & Sandbox）

## 实验目标

1. 实现基于纯 32 位整型 FIPS 180-4 SHA-256 摘要的 4 KiB 页级内容寻址存储（CAS）去重。
2. 恪守全内核 14 级锁序，将重复物理页的 Buddy 释放与 `PG_ZERO_ON_FREE` 清零严格放在 `CAS_STORE` 叶级自旋锁之外。
3. 在 Layer 0 路径策略层实现零信任 `Secret` 分类，确保受限工作区内对凭据目录与敏感文件的读取确定性返回 `EACCES`。

## 源码锚点与上下文

- **目标文件 1（Lab 4A）**：[`kernel/src/fs/workspace/cas.rs`](../../kernel/src/fs/workspace/cas.rs) 中的 `put_write_buffer`
  - 短持 `CAS_STORE.lock()` 查表命中时递增 `existing.refcount`、`CAS_DEDUP_HITS` 与 `CAS_DEDUP_SAVED_PAGES`，返回 `Some(pages)` 并在**释放锁后**调用 `free_pages_outside_lock(dups)`。
- **目标文件 2（Lab 4B）**：[`kernel/src/fs/workspace/policy.rs`](../../kernel/src/fs/workspace/policy.rs) 中的 `is_secret_segment`
  - 识别 `.ssh`、`.gnupg`、`.aws`、`.kube`、`.docker` 以及 `is_secret_basename(seg)` 覆盖的 `.env`、`*.pem`、`*.key`、`credentials*` 等凭据路径（放行 `.env.example` 等公开模板）。

## 实验步骤与判分命令

```bash
python3 scripts/grade-labs.py --prepare lab4   # 下发 Lab 4 题目 TODO 桩
make iso-smoke && make grade                   # 确认 Lab 4 CAS 去重与凭据拦截 FAIL
# 编辑 kernel/src/fs/workspace/cas.rs 与 policy.rs 完成 TODO(Lab 4A/4B)
make iso-smoke && make grade                   # 验证 Lab 4 25/25 与 TOTAL: 100/100 PASS
python3 scripts/grade-labs.py --restore lab4   # 还原参考实现（已编辑 TODO 时用 git checkout -- kernel/src/fs/workspace/cas.rs kernel/src/fs/workspace/policy.rs）
```

> 详细函数走读、`/bin/sh.elf` 实操命令与 F4 HUD 观测说明见 [`docs/TEACHING_MANUAL.md`](../../docs/TEACHING_MANUAL.md)。
