# Lab 3：ext4 JBD2 WAL 两趟崩溃恢复与 65 点掉电检验（ext4 JBD2 Recovery）

## 实验目标

1. 掌握标准 Linux ext4 配合 JBD2 预写日志的两趟（Two-Pass）崩溃恢复算法。
2. 在 Pass 2 重放阶段准确落实撤销支配（Revoke Dominance）与魔数反转义（`JBD2_FLAG_ESCAPE`）。
3. 通过 65 点整块掉电与 4 KiB 跨扇区撕裂故障注入（`bench-crash`）及宿主机 `e2fsck -fn == 0` 严格校验。

## 源码锚点与上下文

- **目标文件**：[`kernel/src/fs/ext4/jbd2.rs`](../../kernel/src/fs/ext4/jbd2.rs)
- **目标方法**：`Ext4Inner::replay_journal` 中的 Pass 2 已提交事务重放循环，对应 `TODO(Lab 3)` 桩代码
- **持锁上下文**：在持有 `Ext4Fs::inner` 任务互斥锁（开中断）的挂载恢复上下文执行，可直接读取日志物理块并经 `page_cache::write_block` 写回目标磁盘块。
- **关键辅助 API**：
  - `revoke_map.get(&target_blk)` 与 `seq_le(txn.seq, rev_seq)`（跳过已被更新事务撤销的旧块）
  - `self.jbd2.journal_blocks[data_jblk as usize]` 与 `self.read_block(src_phys, &mut payload)`
  - `put_be32(&mut payload, 0, JBD2_MAGIC)`（`escaped == true` 时还原首 4 字节魔数）
  - `page_cache::write_block(self.dev_id, &self.dev, target_blk, &payload)` 并递增 `replayed_blks`

## 实验步骤与判分命令

```bash
python3 scripts/grade-labs.py --prepare lab3   # 下发 Lab 3 题目 TODO 桩
make iso-smoke && make grade                   # 确认 Lab 3 掉电恢复检测 FAIL
# 编辑 kernel/src/fs/ext4/jbd2.rs 完成 TODO(Lab 3)
make iso-smoke && make grade                   # 验证 Lab 3 25/25 与 TOTAL: 100/100 PASS
python3 scripts/grade-labs.py --restore lab3   # 还原参考实现（已编辑 TODO 时用 git checkout -- kernel/src/fs/ext4/jbd2.rs）
```

> 详细函数走读、S0/S1/S2 切面定义与排障指南见 [`docs/TEACHING_MANUAL.md`](../../docs/TEACHING_MANUAL.md)。
