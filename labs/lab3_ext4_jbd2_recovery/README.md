# Lab 3：ext4 与 JBD2 崩溃恢复

## 1. 实验目的

候选工具的试改保存在 `/wt` 内存分支中。通过核验后，协调程序才申请合并。内核控制台用 `wt apply <name>`，用户态 Shell 用 `wt merge <name>`。三路预检通过后，内核把改动逐项写入 `ext4`。此时发生掉电，JBD2 按文件系统事务恢复，整批文件可能只写完了一部分。

1. 补全挂载时的第二趟重放，跳过已撤销的块，恢复写日志时转义的魔数。
2. 运行 `bench-crash`，在内存覆盖设备上模拟 65 种掉电情形。检查恢复结果是否都属于 S0、S1 或 S2，并确认 `corruptions=0`。
3. QEMU 退出后，核对宿主机对 `ext4.img` 运行 `e2fsck -fn` 的结果，预期退出码为 0。

## 2. 操作系统原理背景

### 2.1 JBD2 日志结构与两趟恢复算法
VexelOS 的 `ext4` 子集采用 `data=ordered`。提交元数据日志前先写回相关文件数据，日志提交后再把元数据写回原位置。若中途掉电，挂载时分两趟恢复。
- **Pass 1（扫描与预检）。** 从日志超级块 `s_start` 开始按可回绕的 32 位事务序号 `expected_seq` 顺序扫描：
  - 收集 `JBD2_DESCRIPTOR_BLOCK` 中的 `(data_jblk, target_blk, escaped)` 映射项；
  - 收集 `JBD2_REVOKE_BLOCK` 中的撤销块号，在 `revoke_map[target_blk]` 中记录最新撤销事务序号 `rev_seq`；
  - 仅当遇到完整合法的 `JBD2_COMMIT_BLOCK` 时，该事务才加入 `committed_txns`；遇到缺少提交块的尾部事务时，停止扫描。`ignored_uncommitted` 记录被忽略的未提交事务数。
- **Pass 2（撤销记录判定与已提交块重放）。** 遍历 `committed_txns` 中的每个 `(data_jblk, target_blk, escaped)`：
    1. **撤销记录判定。** 若 `revoke_map` 中存在 `target_blk` 且 `seq_le(txn.seq, rev_seq)`（该事务序号不晚于撤销事务序号），必须跳过该块，防止用过时的旧元数据覆盖后续已释放/重用的块；
    2. **魔数反转义。** 若写入日志时数据块前 4 字节恰好等于 `JBD2_MAGIC`（`0xC03B3998`），提交阶段会将其清零并置位 `JBD2_FLAG_ESCAPE`；重放时必须通过 `put_be32(&mut payload, 0, JBD2_MAGIC)` 还原；
    3. 经 `page_cache::write_block` 安装至目标磁盘块并递增 `replayed_blks`，全部刷盘后清零 `s_start` 与 `EXT4_INCOMPAT_RECOVER`。

## 3. 待补函数与持锁条件

- **目标文件**：[`kernel/src/fs/ext4/jbd2.rs`](../../kernel/src/fs/ext4/jbd2.rs)
- **目标函数**：
  ```rust
  impl Ext4Inner {
      pub(super) fn replay_journal(&mut self) -> Result<(), VfsError>
  }
  ```
- **待补位置**：`Ext4Inner::replay_journal` 中的 Pass 2 已提交事务重放循环（标记 `TODO(Lab 3)`）。
- **持锁上下文**：
  - `Ext4Fs::mount` 在构造 `TaskMutex` 之前独占 `Ext4Inner` 并调用恢复函数。此时可以等待块读取与 `page_cache::write_block` 完成。
  - 严禁遗漏 `revoke_map` 撤销检查或魔数反转义，否则已释放间接块/extent 块会被旧日志覆盖，或含 `JBD2_MAGIC` 特征头的数据块受损。
- **核心辅助 API**：
  - `revoke_map.get(&target_blk)` 与 `seq_le(txn.seq, rev_seq)`
  - `self.jbd2.journal_blocks[data_jblk as usize]` 与 `self.read_block(src_phys, &mut payload)?`
  - `put_be32(&mut payload, 0, JBD2_MAGIC)`
  - `page_cache::write_block(self.dev_id, &self.dev, target_blk, &payload)`

## 4. 操作步骤

```bash
# 1. 应用 Lab 3 挖空补丁
python3 scripts/grade-labs.py --prepare lab3

# 2. 编译冒烟镜像并运行 Lab 3 细粒度判分（预期 FAIL）
make iso-smoke && python3 scripts/grade-labs.py --lab 3 --no-build

# 3. 编辑 kernel/src/fs/ext4/jbd2.rs 补全 Pass 2 重放逻辑（TODO(Lab 3)）

# 4. 重新编译并验证 100/100 PASS（含外层 e2fsck -fn == 0）
make iso-smoke && python3 scripts/grade-labs.py --lab 3 --no-build
make iso-smoke-rv64 && python3 scripts/grade-labs.py --lab 3 --arch riscv64 --no-build

# 5. 仅当补丁仍能反向应用时，用下列命令撤销挖空。改过 TODO 后，请先保存自己的实现。
# python3 scripts/grade-labs.py --restore lab3
```

## 5. 细粒度评分标准（100 分）

| 检查点 | 分值 | 判分依据与验证目标 |
| :--- | :---: | :--- |
| **L3.1 日志识别与挂载恢复** | 20 | `[PASS] ext4 JBD2 Recovery:` 完成超级块识别、日志重放与 `EXT4_INCOMPAT_RECOVER` 清除 |
| **L3.2 TxGuard 事务保护与 Checkpoint 安全** | 20 | `[PASS] ext4 TxGuard & Checkpoint Safety:` 验证未提交事务不脏主页与异常回滚 |
| **L3.3 65 场景故障注入零损坏** | 20 | `[BENCH-CRASH]` `crash_points=65`（含整块掉电与 4 KiB 跨扇区撕裂）且 `corruptions=0` |
| **L3.4 外层 `e2fsck -fn == 0` 完整性** | 20 | QEMU 退出后判分器在宿主机对被内核实盘改写的 `ext4.img` 运行 `e2fsck -fn`，要求退出码 `== 0` |
| **L3.5 已提交重放与撕裂回退统计** | 20 | `[BENCH-CRASH]` `jbd2_replays >= 1`、`torn_rollbacks >= 1` 且 `zero_leak=ok` |

## 6. 观测与验证

按 `F4` 查看挂载点、页缓存命中率和脏块回写次数。按 `Esc` 返回 `vexel>`，执行 `bench-crash`，从串口读取重放次数和平均恢复周期。检查 65 个场景是否分别落在两笔事务均未提交（S0）、仅第一笔提交（S1）、两笔均提交（S2）这三种状态。

## 7. 思考题

1. 假设事务 $T_1$ 修改了元数据块 $B$，随后事务 $T_2$ 删除该文件并向日志写入了针对块 $B$ 的 Revoke 记录，接着事务 $T_3$ 将块 $B$ 复用为普通数据块直接写盘后发生掉电。如果 Pass 2 忽略 `revoke_map`，重放 $T_1$ 会导致什么严重后果？
2. 为什么必须采用 **两趟（Two-Pass）** 算法而不能在 Pass 1 边扫描 Descriptor 边直接重放数据块？
3. 一个 4 KiB 块跨越 8 个 512 B 扇区。若最后一个描述符块只写完了部分扇区，缺少 `LAST_TAG` 和提交块，第一趟扫描怎样保留此前已经提交的事务？
