# Lab 3：ext4 与 JBD2 崩溃恢复

## 1. 实验目的

1. 深入理解 Linux 标准 `ext4` 文件系统配合 `JBD2`（Journaling Block Device 2）预写日志（Write-Ahead Logging, WAL）的两趟（Two-Pass）崩溃恢复算法。
2. 在 Pass 2 重放核心中正确落实**事务撤销记录判定（revoke 处理）**与**日志魔数反转义（`JBD2_FLAG_ESCAPE`）**。
3. 运行 `bench-crash`，在内存覆盖设备上模拟 65 种掉电情形，包括在整块写入的边界上掉电和 4 KiB 块只写入部分扇区的情况。检查恢复结果是否都属于 S0、S1 或 S2，确认 `corruptions=0`。QEMU 退出后，再在宿主机上用 `e2fsck -fn` 检查 `ext4.img`，预期退出码为 0。

## 2. 操作系统原理背景

### 2.1 JBD2 日志结构与两趟恢复算法
当 `ext4` 执行元数据或有序数据事务更新时，先通过 `TxGuard` 将脏块顺序写入日志区域（Descriptor Block + Data Blocks + Commit Block），并经硬件落盘屏障后才允许 Checkpoint 写回主文件系统。若系统在任意时刻掉电：
- **Pass 1（扫描与预检）。** 从日志超级块 `s_start` 开始按单调事务序号 `expected_seq` 顺序扫描：
  - 收集 `JBD2_DESCRIPTOR_BLOCK` 中的 `(data_jblk, target_blk, escaped)` 映射项；
  - 收集 `JBD2_REVOKE_BLOCK` 中的撤销块号，在 `revoke_map[target_blk]` 中记录最新撤销事务序号 `rev_seq`；
  - 仅当遇到完整合法的 `JBD2_COMMIT_BLOCK` 时，该事务才加入 `committed_txns`；任何缺少 Commit 块或被跨扇区撕裂破坏的尾部事务均记入 `ignored_uncommitted` 并终止扫描（保证原子回退）。
- **Pass 2（撤销记录判定与已提交块重放）。** 遍历 `committed_txns` 中的每个 `(data_jblk, target_blk, escaped)`：
    1. **撤销记录判定。** 若 `revoke_map` 中存在 `target_blk` 且 `seq_le(txn.seq, rev_seq)`（该事务序号不晚于撤销事务序号），必须跳过该块，防止用过时的旧元数据覆盖后续已释放/重用的块；
    2. **魔数反转义。** 若写入日志时数据块前 4 字节恰好等于 `JBD2_MAGIC`（`0xC03B3998`），提交阶段会将其清零并置位 `JBD2_FLAG_ESCAPE`；重放时必须通过 `put_be32(&mut payload, 0, JBD2_MAGIC)` 还原；
    3. 经 `page_cache::write_block` 安装至目标磁盘块并递增 `replayed_blks`，全部刷盘后清零 `s_start` 与 `EXT4_INCOMPAT_RECOVER`。

## 3. 靶点函数签名与持锁上下文

- **目标文件**：[`kernel/src/fs/ext4/jbd2.rs`](../../kernel/src/fs/ext4/jbd2.rs)
- **目标函数**：
  ```rust
  impl Ext4Inner {
      pub(super) fn replay_journal(&mut self) -> Result<(), VfsError>
  }
  ```
- **靶点位置**：`Ext4Inner::replay_journal` 中的 Pass 2 已提交事务重放循环（标记 `TODO(Lab 3)`）。
- **持锁上下文**：
  - 在挂载恢复阶段持有 `Ext4Fs::inner` 任务互斥锁（`TaskMutex`，开中断任务上下文），可安全调用块读取与 `page_cache::write_block`；
  - 严禁遗漏 `revoke_map` 撤销检查或魔数反转义，否则已释放间接块/extent 块会被旧日志覆盖，或含 `JBD2_MAGIC` 特征头的数据块受损。
- **核心辅助 API**：
  - `revoke_map.get(&target_blk)` 与 `seq_le(txn.seq, rev_seq)`
  - `self.jbd2.journal_blocks[data_jblk as usize]` 与 `self.read_block(src_phys, &mut payload)?`
  - `put_be32(&mut payload, 0, JBD2_MAGIC)`
  - `page_cache::write_block(self.dev_id, &self.dev, target_blk, &payload)`

## 4. 操作步骤

```bash
# 1. 下发 Lab 3 题目桩代码
python3 scripts/grade-labs.py --prepare lab3

# 2. 编译冒烟镜像并运行 Lab 3 细粒度判分（预期 FAIL）
make iso-smoke && python3 scripts/grade-labs.py --lab 3 --no-build

# 3. 编辑 kernel/src/fs/ext4/jbd2.rs 补全 Pass 2 重放逻辑（TODO(Lab 3)）

# 4. 重新编译并验证 100/100 PASS（含外层 e2fsck -fn == 0）
make iso-smoke && python3 scripts/grade-labs.py --lab 3 --no-build
make iso-smoke-rv64 && python3 scripts/grade-labs.py --lab 3 --arch riscv64 --no-build

# 5. 仅当补丁仍能反向应用时，用下列命令撤销挖空。改过 TODO 后，请先保存自己的实现。
python3 scripts/grade-labs.py --restore lab3
```

## 5. 细粒度评分标准（100 分）

| 检查点 | 分值 | 判分依据与验证目标 |
| :--- | :---: | :--- |
| **L3.1 日志识别与挂载恢复** | 20 | `[PASS] ext4 JBD2 Recovery:` 完成超级块识别、日志重放与 `EXT4_INCOMPAT_RECOVER` 清除 |
| **L3.2 TxGuard 事务保护与 Checkpoint 安全** | 20 | `[PASS] ext4 TxGuard & Checkpoint Safety:` 验证未提交事务不脏主页与异常回滚 |
| **L3.3 65 场景故障注入零损坏** | 20 | `[BENCH-CRASH]` `crash_points=65`（含整块掉电与 4 KiB 跨扇区撕裂）且 `corruptions=0` |
| **L3.4 外层 `e2fsck -fn == 0` 完整性** | 20 | QEMU 退出后判分器在宿主机对被内核实盘改写的 `ext4.img` 运行 `e2fsck -fn`，要求退出码 `== 0` |
| **L3.5 已提交重放与撕裂回退统计** | 20 | `[BENCH-CRASH]` `jbd2_replays >= 1`、`torn_rollbacks >= 1` 且 `zero_leak=ok` |

## 6. HUD 观测指南

- 启动交互镜像后按 **`F4`** 进入 **存储与审计视图（Storage & Security HUD）**：
  - 实时展示 ext4 挂载源（`ahci-dma` / `ata-pio` / `limine-ramdisk`）、页缓存（LRU/Clock）命中率、脏块回写次数与 JBD2 恢复/事务统计；
  - 在内核 Shell 运行 `bench-crash` 可直接复现 65 个掉电切面（S0/S1/S2 状态统计）与恢复延迟。

## 7. 思考题

1. 假设事务 $T_1$ 修改了元数据块 $B$，随后事务 $T_2$ 删除该文件并向日志写入了针对块 $B$ 的 Revoke 记录，接着事务 $T_3$ 将块 $B$ 复用为普通数据块直接写盘后发生掉电。如果 Pass 2 忽略 `revoke_map`，重放 $T_1$ 会导致什么严重后果？
2. 为什么必须采用 **两趟（Two-Pass）** 算法而不能在 Pass 1 边扫描 Descriptor 边直接重放数据块？
3. 在 4 KiB 文件系统块跨越 8 个 512 字节物理扇区的磁盘上，如果 Commit Block 仅落盘了前 4 个扇区就掉电，JBD2 应如何判定该事务属于“撕裂未提交”并安全回退？
