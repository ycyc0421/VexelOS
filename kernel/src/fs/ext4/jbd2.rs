//! `ext4` JBD2 双阶段 WAL 事务提交、崩溃重放、`REVOKE` 撤销块与自检恢复演练。

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use crate::drivers::block::{
    BLOCK_SIZE_4K, BlockDevice, OverlayBlockDevice, register_device, unregister_device,
};
use crate::fs::page_cache;
use crate::fs::vfs::{Filesystem, VfsError};

use super::Ext4Fs;
use super::layout::{
    EXT4_INCOMPAT_RECOVER, EXT4_JOURNAL_INO, EXT4_SUPER_OFFSET, Ext4Inner, Ext4TxGuard,
    JBD2_COMMIT_BLOCK, JBD2_DESCRIPTOR_BLOCK, JBD2_FEATURE_COMPAT_CHECKSUM,
    JBD2_FEATURE_INCOMPAT_64BIT, JBD2_FEATURE_INCOMPAT_ALLOW, JBD2_FLAG_DELETED,
    JBD2_FLAG_ESCAPE, JBD2_FLAG_KNOWN_MASK, JBD2_FLAG_LAST_TAG,
    JBD2_FLAG_SAME_UUID, JBD2_MAGIC, JBD2_MAX_JOURNAL_BLOCKS, JBD2_REVOKE_BLOCK,
    JBD2_SUPERBLOCK_V1, JBD2_SUPERBLOCK_V2, Jbd2Info, JournalDemoReport, be16, be32, be64, le32,
    put_be16, put_be32, put_le16, put_le32, seq_le,
};

impl Ext4Inner {
    /// 开始一笔 WAL 元数据事务（防卫性清理残留钉扎，建议经 [`start_tx`] RAII 守卫调用）。
    pub(super) fn begin_tx(&mut self) {
        if !self.tx_meta_blocks.is_empty() {
            page_cache::abort_wal_blocks(self.dev_id, &self.tx_meta_blocks);
            self.tx_meta_blocks.clear();
        }
        self.tx_data_blocks.clear();
    }

    /// 开启受 RAII 保护的 WAL 事务守卫：任何 `?` 错误早退或作用域退出前未显式 `commit()` 均自动 `abort_tx()` 丢弃未提交脏元数据。
    pub(super) fn start_tx(&mut self) -> Ext4TxGuard<'_> {
        self.begin_tx();
        Ext4TxGuard {
            inner: self,
            committed: false,
        }
    }

    pub(super) fn reload_sb_and_groups_or_freeze_ro(&mut self) {
        match Self::parse_superblock(self.dev_id, &self.dev) {
            Ok(sb) => match Self::load_groups(self.dev_id, &self.dev, &sb) {
                Ok(groups) => {
                    self.sb = sb;
                    self.groups = groups;
                }
                Err(_) => {
                    self.read_only = true;
                }
            },
            Err(_) => {
                self.read_only = true;
            }
        }
    }

    /// 中止事务时在 `PAGE_CACHE_IO` 序列化下彻底丢弃所有未提交脏元数据页（清除 `dirty` 与 `wal_pinned` 并重载干净 before-image），
    /// 严禁通用 `vfs::sync_all()` 将未提交脏元数据绕过 WAL 刷回磁盘主页；若无法干净重载则冻结只读。
    pub(super) fn abort_tx(&mut self) {
        if !self.tx_data_blocks.is_empty() {
            let data_blks = core::mem::take(&mut self.tx_data_blocks);
            page_cache::abort_wal_blocks(self.dev_id, &data_blks);
        }
        if !self.tx_meta_blocks.is_empty() {
            let meta_blks = core::mem::take(&mut self.tx_meta_blocks);
            page_cache::abort_wal_blocks(self.dev_id, &meta_blks);
            // 从盘上干净 before-image 重新同步内存超级块与块组描述符，防止内存计数漂移
            self.reload_sb_and_groups_or_freeze_ro();
        }
    }

    /// 绕过 PageCache 直接在底层块设备物理块 0 上置位 `EXT4_INCOMPAT_RECOVER`（调用方负责随后与 `s_start` 一并刷盘），
    /// 保持 PageCache 中尚未 checkpoint 的脏块 0 原样钉扎（避免提前泄露未提交空闲块计数）。
    pub(super) fn set_disk_sb_recover_raw(&self) -> Result<(), VfsError> {
        let mut blk0 = vec![0u8; BLOCK_SIZE_4K];
        self.dev.read_sectors(0, &mut blk0).map_err(VfsError::from)?;
        let sb_off = EXT4_SUPER_OFFSET as usize;
        let incompat = le32(&blk0, sb_off + 0x60) | EXT4_INCOMPAT_RECOVER;
        put_le32(&mut blk0, sb_off + 0x60, incompat);
        self.dev
            .write_sectors(0, &blk0)
            .map_err(VfsError::from)
    }

    /// 清除盘上 `EXT4_INCOMPAT_RECOVER` 并直写块 0（同步页缓存副本；若 `flush` 为 true 则立即执行硬件刷盘）。
    pub(super) fn clear_sb_recover_direct(&mut self, flush: bool) -> Result<(), VfsError> {
        let mut blk0 = vec![0u8; BLOCK_SIZE_4K];
        self.read_block(0, &mut blk0)?;
        let sb_off = EXT4_SUPER_OFFSET as usize;
        let incompat = le32(&blk0, sb_off + 0x60) & !EXT4_INCOMPAT_RECOVER;
        put_le32(&mut blk0, sb_off + 0x60, incompat);
        put_le16(&mut blk0, sb_off + 0x3A, 1);
        page_cache::write_block_direct(self.dev_id, &self.dev, 0, &blk0)
            .map_err(VfsError::from)?;
        if flush {
            page_cache::flush_device_hw(self.dev_id, self.dev.as_ref()).map_err(VfsError::from)?;
        }
        self.sb.incompat &= !EXT4_INCOMPAT_RECOVER;
        Ok(())
    }

    /// 严格按 WAL 持久化顺序提交当前事务：
    /// 1. 刷盘 `data=ordered` 数据块 + 设备 flush；
    /// 2. 读取所有被钉扎的脏元数据主页镜像，写入 JBD2 描述符块（支持多描述符）与日志数据块 + flush；
    /// 3. 写入 JBD2 提交块 + flush；
    /// 4. 置位盘上 `EXT4_INCOMPAT_RECOVER` + flush，再更新 JBD2 超级块 `s_start` / `s_sequence` + flush；
    /// 5. 解除元数据钉扎，将全部主页写回磁盘 + flush（checkpoint，期间块 0 保持 `RECOVER=1`）；
    /// 6. 推进 `s_sequence` 并清零 `s_start` + flush，最后清除 `EXT4_INCOMPAT_RECOVER` + flush（恢复干净态供 `e2fsck -fn` 校验）。
    pub(super) fn commit_tx(&mut self) -> Result<(), VfsError> {
        if self.read_only {
            self.abort_tx();
            return Err(VfsError::ReadOnly);
        }

        // 1. data=ordered：先保证新写数据块落盘，再提交引用它们的元数据事务
        if !self.tx_data_blocks.is_empty() {
            let data_blks = core::mem::take(&mut self.tx_data_blocks);
            if let Err(e) = page_cache::writeback_blocks_and_flush(
                self.dev_id,
                self.dev.as_ref(),
                &data_blks,
            ) {
                page_cache::abort_wal_blocks(self.dev_id, &data_blks);
                self.abort_tx();
                return Err(VfsError::from(e));
            }
        }

        if self.tx_meta_blocks.is_empty() {
            return Ok(());
        }

        if self.jbd2.present && self.tx_meta_blocks.contains(&0) {
            // 确保 Checkpoint 写回块 0 期间盘上 `EXT4_INCOMPAT_RECOVER` 仍保持置位，直至 Step 6 清零 `s_start` 后统一清除
            self.sb.incompat |= EXT4_INCOMPAT_RECOVER;
            if let Err(e) = self.flush_superblock() {
                self.abort_tx();
                return Err(e);
            }
        }

        let mut meta_blks = core::mem::take(&mut self.tx_meta_blocks);
        meta_blks.sort_unstable();
        meta_blks.dedup();

        if self.jbd2.present {
            // 2. 快照当前仍在页缓存中钉扎的全部脏元数据块（此时主页尚未写回磁盘）
            let mut staged: Vec<(u64, Vec<u8>)> = Vec::with_capacity(meta_blks.len());
            for &blk in &meta_blks {
                let mut buf = vec![0u8; BLOCK_SIZE_4K];
                if let Err(e) = self.read_block(blk, &mut buf) {
                    page_cache::abort_wal_blocks(self.dev_id, &meta_blks);
                    self.reload_sb_and_groups_or_freeze_ro();
                    self.read_only = true;
                    return Err(e);
                }
                staged.push((blk, buf));
            }

            let seq = self.jbd2.sequence;
            let start = self.jbd2.first_block;

            // 2a+3. 直接写 JBD2 描述符块+日志数据块 -> flush -> 写提交块 -> flush
            if let Err(e) = self.write_jbd2_txn_ordered(start, seq, &staged, true) {
                page_cache::abort_wal_blocks(self.dev_id, &meta_blks);
                self.reload_sb_and_groups_or_freeze_ro();
                self.read_only = true;
                return Err(e);
            }

            // 4a. 在 `s_start != 0` 窗口之前于盘上置位 `EXT4_INCOMPAT_RECOVER` + flush
            if let Err(e) = self.set_disk_sb_recover_raw() {
                page_cache::abort_wal_blocks(self.dev_id, &meta_blks);
                self.reload_sb_and_groups_or_freeze_ro();
                self.read_only = true;
                return Err(e);
            }

            // 4b. 发布 s_start -> flush（仅在盘写与刷盘均成功后更新内存 jbd2.start）
            if let Err(e) = self.write_jbd2_superblock_direct(seq, start) {
                page_cache::abort_wal_blocks(self.dev_id, &meta_blks);
                self.reload_sb_and_groups_or_freeze_ro();
                self.read_only = true;
                return Err(e);
            }
            if let Err(e) = page_cache::flush_device_hw(self.dev_id, self.dev.as_ref()) {
                page_cache::abort_wal_blocks(self.dev_id, &meta_blks);
                self.reload_sb_and_groups_or_freeze_ro();
                self.read_only = true;
                return Err(VfsError::from(e));
            }
            self.jbd2.start = start;

            // 5. Checkpoint：解除钉扎并将全部元数据主页写回磁盘 + flush
            //    一旦日志提交块与 s_start 已持久化，Checkpoint I/O 失败必须将卷切为 read_only=true，
            //    并清除剩余脏元数据页标志，严禁通用 sync_all 在只读冻结后继续写回或后续事务覆写已提交日志！
            page_cache::unpin_wal_blocks(self.dev_id, &meta_blks);
            if let Err(e) =
                page_cache::writeback_blocks_and_flush(self.dev_id, self.dev.as_ref(), &meta_blks)
            {
                page_cache::abort_wal_blocks(self.dev_id, &meta_blks);
                self.reload_sb_and_groups_or_freeze_ro();
                self.read_only = true;
                return Err(VfsError::from(e));
            }

            // 6. 全部主页安全落盘后再推进 sequence 并清零 s_start、清除 `EXT4_INCOMPAT_RECOVER` 并统一硬件刷盘
            let next_seq = seq.wrapping_add(1);
            if let Err(e) = self.write_jbd2_superblock_direct(next_seq, 0) {
                self.read_only = true;
                return Err(e);
            }
            if let Err(e) = self.clear_sb_recover_direct(true) {
                self.read_only = true;
                return Err(e);
            }
            self.jbd2.start = 0;
            self.jbd2.sequence = next_seq;
        } else {
            page_cache::unpin_wal_blocks(self.dev_id, &meta_blks);
            if let Err(e) =
                page_cache::writeback_blocks_and_flush(self.dev_id, self.dev.as_ref(), &meta_blks)
            {
                page_cache::abort_wal_blocks(self.dev_id, &meta_blks);
                self.reload_sb_and_groups_or_freeze_ro();
                self.read_only = true;
                return Err(VfsError::from(e));
            }
        }
        Ok(())
    }


    pub(super) fn load_jbd2(&mut self) -> Result<(), VfsError> {
        let has_journal_flag = (self.sb.compat & 0x0004) != 0;
        if !has_journal_flag && self.sb.journal_inum == 0 {
            self.jbd2 = Jbd2Info::none();
            return Ok(());
        }
        let j_ino = if self.sb.journal_inum != 0 {
            self.sb.journal_inum
        } else {
            EXT4_JOURNAL_INO
        };
        let inode = self.read_inode(j_ino)?;
        let total_jblks = u32::try_from(inode.size.div_ceil(BLOCK_SIZE_4K as u64))
            .map_err(|_| VfsError::Corrupt("JBD2 journal size overflow"))?;
        if total_jblks < 4
            || total_jblks > self.sb.blocks_count
            || total_jblks > JBD2_MAX_JOURNAL_BLOCKS
        {
            return Err(VfsError::Corrupt("JBD2 journal size out of bounds"));
        }
        let mut jblocks: Vec<u64> = Vec::new();
        jblocks
            .try_reserve(total_jblks as usize)
            .map_err(|_| VfsError::NoSpace)?;
        let mut seen_jblks: BTreeSet<u64> = BTreeSet::new();
        for l in 0..total_jblks {
            let Some(m) = self.map_logical_block(&inode, l)? else {
                return Err(VfsError::Corrupt("JBD2 journal has unmapped hole"));
            };
            if m.unwritten {
                return Err(VfsError::Corrupt("JBD2 journal has unwritten extent"));
            }
            if self.is_protected_metadata_block(m.phys_blk) {
                return Err(VfsError::Corrupt(
                    "JBD2 journal overlaps protected metadata block",
                ));
            }
            if !seen_jblks.insert(m.phys_blk) {
                return Err(VfsError::Corrupt(
                    "JBD2 journal contains duplicate physical block",
                ));
            }
            jblocks.push(m.phys_blk);
        }

        let mut jsb = vec![0u8; BLOCK_SIZE_4K];
        self.read_block(jblocks[0], &mut jsb)?;
        let magic = be32(&jsb, 0);
        let btype = be32(&jsb, 4);
        if magic != JBD2_MAGIC || (btype != JBD2_SUPERBLOCK_V1 && btype != JBD2_SUPERBLOCK_V2) {
            return Err(VfsError::Corrupt("JBD2 superblock header invalid"));
        }

        let block_size = be32(&jsb, 12);
        let max_len = be32(&jsb, 16);
        let first_block = be32(&jsb, 20);
        let sequence = be32(&jsb, 24);
        let start = be32(&jsb, 28);
        let compat = if btype == JBD2_SUPERBLOCK_V2 {
            be32(&jsb, 36)
        } else {
            0
        };
        let incompat = if btype == JBD2_SUPERBLOCK_V2 {
            be32(&jsb, 40)
        } else {
            0
        };
        let ro_compat = if btype == JBD2_SUPERBLOCK_V2 {
            be32(&jsb, 44)
        } else {
            0
        };
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&jsb[48..64]);

        // 严格校验日志几何边界（不触碰 s_start）
        if block_size != BLOCK_SIZE_4K as u32
            || first_block < 1
            || max_len > total_jblks
            || max_len <= first_block.saturating_add(2)
            || (start != 0 && (start < first_block || start >= max_len))
        {
            return Err(VfsError::Corrupt("JBD2 superblock ring bounds invalid"));
        }

        // 未支持的 JBD2 校验和/扩展特性（含 JBD2_FEATURE_COMPAT_CHECKSUM、CSUM_V2/CSUM_V3/ASYNC_COMMIT/FAST_COMMIT）：
        // 若日志脏（s_start != 0 或 RECOVER 置位）则拒绝挂载且绝不修改 s_start；
        // 若日志干净则强制降级为只读挂载（禁止写出无校验和 Commit 块，且与只读兼容文档一致）。
        let jbd2_rw_unsupported = (compat & JBD2_FEATURE_COMPAT_CHECKSUM) != 0
            || (incompat & !JBD2_FEATURE_INCOMPAT_ALLOW) != 0
            || ro_compat != 0;
        if jbd2_rw_unsupported {
            if start != 0 || (self.sb.incompat & EXT4_INCOMPAT_RECOVER) != 0 {
                return Err(VfsError::Unsupported);
            }
            self.read_only = true;
        }

        self.jbd2 = Jbd2Info {
            present: true,
            block_size,
            max_len,
            first_block,
            sequence,
            start,
            incompat,
            uuid,
            journal_blocks: jblocks,
            replayed_txns: 0,
            replayed_blocks: 0,
            ignored_uncommitted: 0,
        };
        Ok(())
    }

    pub(super) fn jbd2_next_jblk(&self, jblk: u32) -> u32 {
        let next = jblk + 1;
        if next >= self.jbd2.max_len {
            self.jbd2.first_block
        } else {
            next
        }
    }

    pub(super) fn jbd2_tag_size(&self) -> usize {
        if (self.jbd2.incompat & JBD2_FEATURE_INCOMPAT_64BIT) != 0 {
            12
        } else {
            8
        }
    }

    pub(super) fn write_jbd2_superblock_direct(&self, sequence: u32, start: u32) -> Result<(), VfsError> {
        if !self.jbd2.present || self.jbd2.journal_blocks.is_empty() {
            return Ok(());
        }
        let sb_phys = self.jbd2.journal_blocks[0];
        let mut jsb = vec![0u8; BLOCK_SIZE_4K];
        self.read_block(sb_phys, &mut jsb)?;
        put_be32(&mut jsb, 24, sequence);
        put_be32(&mut jsb, 28, start);
        page_cache::write_block_direct(self.dev_id, &self.dev, sb_phys, &jsb)
            .map_err(VfsError::from)
    }

    /// 按严格 WAL 顺序直接写入一笔（支持多描述符块的）JBD2 事务：
    /// 先写所有描述符块+日志数据块并硬件刷盘，再（若 `write_commit`）写提交块并硬件刷盘。
    pub(super) fn write_jbd2_txn_ordered(
        &self,
        start_jblk: u32,
        seq: u32,
        blocks: &[(u64, Vec<u8>)],
        write_commit: bool,
    ) -> Result<u32, VfsError> {
        if !self.jbd2.present || blocks.is_empty() {
            return Err(VfsError::Unsupported);
        }
        let tag_size = self.jbd2_tag_size();
        // 每个描述符块首标签含 16B UUID，其余标签含 SAME_UUID（不含 16B）
        let max_tags_per_desc = ((BLOCK_SIZE_4K - 12 - 16) / tag_size).max(1);
        let num_descs = blocks.len().div_ceil(max_tags_per_desc);
        let needed_jblks = num_descs + blocks.len() + usize::from(write_commit);
        let ring_cap = (self.jbd2.max_len - self.jbd2.first_block) as usize;
        if needed_jblks > ring_cap {
            return Err(VfsError::NoSpace);
        }

        let mut jblk = start_jblk;
        for chunk in blocks.chunks(max_tags_per_desc) {
            let desc_phys = self.jbd2.journal_blocks[jblk as usize];
            jblk = self.jbd2_next_jblk(jblk);

            let mut desc = vec![0u8; BLOCK_SIZE_4K];
            put_be32(&mut desc, 0, JBD2_MAGIC);
            put_be32(&mut desc, 4, JBD2_DESCRIPTOR_BLOCK);
            put_be32(&mut desc, 8, seq);

            let mut off = 12usize;
            for (i, (target_blk, data)) in chunk.iter().enumerate() {
                let mut flags = 0u32;
                if i > 0 {
                    flags |= JBD2_FLAG_SAME_UUID;
                }
                if i + 1 == chunk.len() {
                    flags |= JBD2_FLAG_LAST_TAG;
                }
                let mut payload = data.clone();
                if be32(&payload, 0) == JBD2_MAGIC {
                    flags |= JBD2_FLAG_ESCAPE;
                    put_be32(&mut payload, 0, 0);
                }

                if tag_size == 12 {
                    put_be32(&mut desc, off, (*target_blk & 0xFFFF_FFFF) as u32);
                    put_be16(&mut desc, off + 4, 0);
                    put_be16(&mut desc, off + 6, flags as u16);
                    put_be32(&mut desc, off + 8, (*target_blk >> 32) as u32);
                } else {
                    put_be32(&mut desc, off, (*target_blk & 0xFFFF_FFFF) as u32);
                    put_be16(&mut desc, off + 4, 0);
                    put_be16(&mut desc, off + 6, flags as u16);
                }
                off += tag_size;
                if (flags & JBD2_FLAG_SAME_UUID) == 0 {
                    desc[off..off + 16].copy_from_slice(&self.jbd2.uuid);
                    off += 16;
                }

                let data_phys = self.jbd2.journal_blocks[jblk as usize];
                page_cache::write_block_direct(self.dev_id, &self.dev, data_phys, &payload)
                    .map_err(VfsError::from)?;
                jblk = self.jbd2_next_jblk(jblk);
            }

            page_cache::write_block_direct(self.dev_id, &self.dev, desc_phys, &desc)
                .map_err(VfsError::from)?;
        }

        // 屏障 1：所有描述符块与日志数据块必须先刷入持久介质，随后才可写提交块
        page_cache::flush_device_hw(self.dev_id, self.dev.as_ref()).map_err(VfsError::from)?;

        if write_commit {
            let mut commit = vec![0u8; BLOCK_SIZE_4K];
            put_be32(&mut commit, 0, JBD2_MAGIC);
            put_be32(&mut commit, 4, JBD2_COMMIT_BLOCK);
            put_be32(&mut commit, 8, seq);
            let commit_phys = self.jbd2.journal_blocks[jblk as usize];
            page_cache::write_block_direct(self.dev_id, &self.dev, commit_phys, &commit)
                .map_err(VfsError::from)?;
            // 屏障 2：提交块刷入持久介质
            page_cache::flush_device_hw(self.dev_id, self.dev.as_ref()).map_err(VfsError::from)?;
            jblk = self.jbd2_next_jblk(jblk);
        }

        Ok(jblk)
    }

    /// 挂载时双阶段扫描并重放 JBD2 已提交事务：
    /// - Pass 1：完整校验所有已提交事务（支持多描述符块与 `REVOKE` 块）及目标块边界，期间零写入；
    /// - Pass 2：仅当全部已提交事务校验无误后，跳过被后续 `REVOKE` 撤销的块安装重放并刷盘，最后才清零 `s_start`。
    pub(super) fn replay_journal(&mut self) -> Result<(), VfsError> {
        if !self.jbd2.present || self.jbd2.start == 0 {
            return Ok(());
        }
        if self.jbd2.start < self.jbd2.first_block || self.jbd2.start >= self.jbd2.max_len {
            return Err(VfsError::Corrupt("JBD2 s_start out of ring bounds"));
        }

        struct CommittedTxn {
            seq: u32,
            writes: Vec<(u32, u64, bool)>,
        }

        let tag_size = self.jbd2_tag_size();
        let is_64bit = (self.jbd2.incompat & JBD2_FEATURE_INCOMPAT_64BIT) != 0;
        let max_scan = self.jbd2.max_len - self.jbd2.first_block;

        let mut cur_jblk = self.jbd2.start;
        let mut expected_seq = self.jbd2.sequence;
        let mut scanned = 0u32;

        let mut committed_txns: Vec<CommittedTxn> = Vec::new();
        let mut revoke_map: BTreeMap<u64, u32> = BTreeMap::new();
        let mut ignored_uncommitted = 0u32;

        // Pass 1: 只读扫描与完整合法性校验（绝不修改磁盘或 s_start）
        // 遇到 Descriptor/Revoke 解析或边界错误时先记录在当前未提交事务上下文中：
        // 仅当后续存在匹配的 `JBD2_COMMIT_BLOCK(expected_seq)` 时才报损坏；否则视作未提交撕裂尾并保留之前所有已提交事务！
        'txn_loop: while scanned < max_scan {
            let mut txn_writes: Vec<(u32, u64, bool)> = Vec::new();
            let mut txn_revokes: Vec<u64> = Vec::new();
            let mut saw_txn_block = false;
            let mut txn_err: Option<VfsError> = None;

            loop {
                if scanned >= max_scan {
                    if saw_txn_block {
                        ignored_uncommitted += 1;
                    }
                    break 'txn_loop;
                }
                let blk_phys = self.jbd2.journal_blocks[cur_jblk as usize];
                let mut hdr = vec![0u8; BLOCK_SIZE_4K];
                self.read_block(blk_phys, &mut hdr)?;
                let magic = be32(&hdr, 0);
                let btype = be32(&hdr, 4);
                let seq = be32(&hdr, 8);

                if txn_err.is_some() {
                    // 当前事务已发现受损 Descriptor/Revoke：沿剩余日志槽前扫，仅检查是否存在匹配 COMMIT_BLOCK
                    cur_jblk = self.jbd2_next_jblk(cur_jblk);
                    scanned += 1;
                    if magic == JBD2_MAGIC && btype == JBD2_COMMIT_BLOCK && seq == expected_seq {
                        return Err(txn_err.unwrap());
                    }
                    continue;
                }

                if magic != JBD2_MAGIC || seq != expected_seq {
                    if saw_txn_block {
                        // 事务缺少匹配的提交块 -> 撕裂未提交事务，整笔丢弃
                        ignored_uncommitted += 1;
                    }
                    break 'txn_loop;
                }

                match btype {
                    JBD2_DESCRIPTOR_BLOCK => {
                        saw_txn_block = true;
                        cur_jblk = self.jbd2_next_jblk(cur_jblk);
                        scanned += 1;

                        let mut off = 12usize;
                        let mut saw_last = false;
                        while off + tag_size <= BLOCK_SIZE_4K {
                            let (target_blk, flags) = if tag_size == 12 {
                                let lo = be32(&hdr, off) as u64;
                                let fl = be16(&hdr, off + 6) as u32;
                                let hi = be32(&hdr, off + 8) as u64;
                                (lo | (hi << 32), fl)
                            } else {
                                let lo = be32(&hdr, off) as u64;
                                let fl = be16(&hdr, off + 6) as u32;
                                (lo, fl)
                            };
                            if (flags & !JBD2_FLAG_KNOWN_MASK) != 0 {
                                txn_err = Some(VfsError::Unsupported);
                                break;
                            }
                            off += tag_size;
                            if (flags & JBD2_FLAG_SAME_UUID) == 0 {
                                if off + 16 > BLOCK_SIZE_4K {
                                    txn_err = Some(VfsError::Corrupt(
                                        "JBD2 descriptor tag UUID truncated",
                                    ));
                                    break;
                                }
                                off += 16;
                            }
                            if target_blk >= self.sb.blocks_count as u64
                                || self.jbd2.journal_blocks.contains(&target_blk)
                            {
                                txn_err = Some(VfsError::Corrupt(
                                    "JBD2 descriptor target block out of bounds",
                                ));
                                break;
                            }
                            if scanned >= max_scan {
                                ignored_uncommitted += 1;
                                break 'txn_loop;
                            }
                            if (flags & JBD2_FLAG_DELETED) == 0 {
                                let escaped = (flags & JBD2_FLAG_ESCAPE) != 0;
                                txn_writes.push((cur_jblk, target_blk, escaped));
                            }
                            cur_jblk = self.jbd2_next_jblk(cur_jblk);
                            scanned += 1;

                            if (flags & JBD2_FLAG_LAST_TAG) != 0 {
                                saw_last = true;
                                break;
                            }
                        }
                        if txn_err.is_none() && !saw_last {
                            txn_err = Some(VfsError::Corrupt("JBD2 descriptor missing LAST_TAG"));
                        }
                    }
                    JBD2_REVOKE_BLOCK => {
                        saw_txn_block = true;
                        let r_count = be32(&hdr, 12) as usize;
                        let entry_sz = if is_64bit { 8usize } else { 4usize };
                        if r_count < 16
                            || r_count > BLOCK_SIZE_4K
                            || !(r_count - 16).is_multiple_of(entry_sz)
                        {
                            txn_err = Some(VfsError::Corrupt("JBD2 invalid revoke block r_count"));
                        } else {
                            let mut off = 16usize;
                            while off < r_count {
                                let rblk = if is_64bit {
                                    be64(&hdr, off)
                                } else {
                                    be32(&hdr, off) as u64
                                };
                                if rblk >= self.sb.blocks_count as u64 {
                                    txn_err = Some(VfsError::Corrupt(
                                        "JBD2 revoke target block out of bounds",
                                    ));
                                    break;
                                }
                                txn_revokes.push(rblk);
                                off += entry_sz;
                            }
                        }
                        cur_jblk = self.jbd2_next_jblk(cur_jblk);
                        scanned += 1;
                    }
                    JBD2_COMMIT_BLOCK => {
                        if let Some(err) = txn_err {
                            return Err(err);
                        }
                        cur_jblk = self.jbd2_next_jblk(cur_jblk);
                        scanned += 1;
                        for rblk in txn_revokes {
                            revoke_map
                                .entry(rblk)
                                .and_modify(|prev| {
                                    if seq_le(*prev, expected_seq) {
                                        *prev = expected_seq;
                                    }
                                })
                                .or_insert(expected_seq);
                        }
                        committed_txns.push(CommittedTxn {
                            seq: expected_seq,
                            writes: txn_writes,
                        });
                        expected_seq = expected_seq.wrapping_add(1);
                        break;
                    }
                    _ => {
                        if saw_txn_block {
                            ignored_uncommitted += 1;
                        }
                        break 'txn_loop;
                    }
                }
            }
        }

        // Pass 2: 全部已提交事务已通过预检，开始安装重放至目标磁盘块
        let mut replayed_blks = 0u32;
        for txn in &committed_txns {
            for &(data_jblk, target_blk, escaped) in &txn.writes {
                if let Some(&rev_seq) = revoke_map.get(&target_blk)
                    && seq_le(txn.seq, rev_seq)
                {
                    continue;
                }
                let src_phys = self.jbd2.journal_blocks[data_jblk as usize];
                let mut payload = vec![0u8; BLOCK_SIZE_4K];
                self.read_block(src_phys, &mut payload)?;
                if escaped {
                    put_be32(&mut payload, 0, JBD2_MAGIC);
                }
                page_cache::write_block(self.dev_id, &self.dev, target_blk, &payload)
                    .map_err(VfsError::from)?;
                replayed_blks += 1;
            }
        }

        // 刷盘全部重放主页后，再清零 s_start 与推进 sequence
        let _ = page_cache::sync_device(self.dev_id, self.dev.as_ref())?;
        page_cache::flush_device_hw(self.dev_id, self.dev.as_ref()).map_err(VfsError::from)?;

        self.write_jbd2_superblock_direct(expected_seq, 0)?;
        page_cache::flush_device_hw(self.dev_id, self.dev.as_ref()).map_err(VfsError::from)?;
        self.jbd2.replayed_txns = committed_txns.len() as u32;
        self.jbd2.replayed_blocks = replayed_blks;
        self.jbd2.ignored_uncommitted = ignored_uncommitted;
        self.jbd2.start = 0;
        self.jbd2.sequence = expected_seq;

        // 清除盘上 `EXT4_INCOMPAT_RECOVER` 并刷盘，确保后续 RO 挂载与 `e2fsck -fn` 看到干净超级块
        self.clear_sb_recover_direct(true)?;

        // 重新加载并校验被日志重放更新后的超级块与块组描述符
        self.sb = Self::parse_superblock(self.dev_id, &self.dev)?;
        self.groups = Self::load_groups(self.dev_id, &self.dev, &self.sb)?;
        Ok(())
    }
}

impl Ext4Fs {
    /// 执行标准 JBD2 日志崩溃恢复演练（在无损 `OverlayBlockDevice` 沙箱上执行）：
    /// 1. 在沙箱中创建两个文件 `/jbd2_committed.txt` 与 `/jbd2_torn.txt` 并刷盘基线；
    /// 2. 构造两笔 JBD2 日志事务直接写入 `inode 8` 日志区（绝不直接修改目标数据块）：
    ///    - 事务 `seq`（**已提交**）：附带 `JBD2_COMMIT_BLOCK`，目标覆盖 `jbd2_committed.txt`；
    ///    - 事务 `seq+1`（**未提交撕裂**）：缺失 `JBD2_COMMIT_BLOCK`，目标覆盖 `jbd2_torn.txt`；
    /// 3. 置位 `s_start` 并模拟掉电重挂载，验证 `replay_journal()` 精确重放已提交事务且完整回滚撕裂事务！
    #[cfg_attr(not(feature = "qemu-test"), allow(dead_code))]
    pub fn run_journal_recovery_demo(&self) -> Result<JournalDemoReport, VfsError> {
        self.sync()?;
        let lower_dev = {
            let g = self.inner.lock();
            Arc::clone(&g.dev)
        };

        let overlay: Arc<dyn BlockDevice> =
            Arc::new(OverlayBlockDevice::new("ext4-jbd2-demo", lower_dev));
        let ov_id = register_device(Arc::clone(&overlay), "overlay-ram", "ext4");

        let res = (|| -> Result<JournalDemoReport, VfsError> {
            let demo_fs = Ext4Fs::mount(ov_id, Arc::clone(&overlay))?;
            demo_fs.create("jbd2_committed.txt", 0o644)?;
            demo_fs.write_at("jbd2_committed.txt", 0, b"BASELINE-COMMITTED-BEFORE-CRASH")?;
            demo_fs.create("jbd2_torn.txt", 0o644)?;
            demo_fs.write_at("jbd2_torn.txt", 0, b"BASELINE-TORN-MUST-SURVIVE-INTACT")?;
            demo_fs.sync()?;

            let initial_seq = {
                let mut g = demo_fs.inner.lock();
                if !g.jbd2.present {
                    return Err(VfsError::Unsupported);
                }
                let ino_c = g.resolve_path("jbd2_committed.txt")?;
                let ino_t = g.resolve_path("jbd2_torn.txt")?;
                let pblk_c = g
                    .map_logical_block(&ino_c, 0)?
                    .ok_or(VfsError::Corrupt("missing committed file block"))?
                    .phys_blk;
                let pblk_t = g
                    .map_logical_block(&ino_t, 0)?
                    .ok_or(VfsError::Corrupt("missing torn file block"))?
                    .phys_blk;

                let mut blk_c = vec![0u8; BLOCK_SIZE_4K];
                let msg_c = b"JBD2-COMMITTED-TXN-REPLAYED-OK!";
                blk_c[..msg_c.len()].copy_from_slice(msg_c);

                let mut blk_t = vec![0u8; BLOCK_SIZE_4K];
                let msg_t = b"JBD2-TORN-TXN-CORRUPTED-UNSAFE!";
                blk_t[..msg_t.len()].copy_from_slice(msg_t);

                let seq0 = g.jbd2.sequence;
                let jstart = g.jbd2.first_block;
                // 事务 1：完整带 COMMIT 块（模拟提交后掉电尚未 checkpoint）
                let next_jblk = g.write_jbd2_txn_ordered(jstart, seq0, &[(pblk_c, blk_c)], true)?;
                // 事务 2：故意缺少 COMMIT 块（模拟写一半掉电的撕裂事务）
                let _after_torn = g.write_jbd2_txn_ordered(
                    next_jblk,
                    seq0.wrapping_add(1),
                    &[(pblk_t, blk_t)],
                    false,
                )?;

                g.set_disk_sb_recover_raw()?;
                g.write_jbd2_superblock_direct(seq0, jstart)?;
                page_cache::flush_device_hw(ov_id, overlay.as_ref()).map_err(VfsError::from)?;
                g.jbd2.start = jstart;
                seq0
            };

            // 模拟掉电重启：显式丢弃沙箱设备页缓存后重新挂载，触发双阶段 JBD2 恢复路径
            drop(demo_fs);
            page_cache::discard_device(ov_id);

            let recovered_fs = Ext4Fs::mount(ov_id, Arc::clone(&overlay))?;
            let (_, _, _, _, jinfo) = recovered_fs.summary();

            let mut buf_c = [0u8; 64];
            let nc = recovered_fs.read_at("jbd2_committed.txt", 0, &mut buf_c)?;
            let mut buf_t = [0u8; 64];
            let nt = recovered_fs.read_at("jbd2_torn.txt", 0, &mut buf_t)?;

            let committed_ok = &buf_c[..nc] == b"JBD2-COMMITTED-TXN-REPLAYED-OK!";
            let torn_ok = &buf_t[..nt] == b"BASELINE-TORN-MUST-SURVIVE-INTACT";

            Ok(JournalDemoReport {
                initial_seq,
                replayed_txns: jinfo.replayed_txns,
                replayed_blocks: jinfo.replayed_blocks,
                ignored_uncommitted: jinfo.ignored_uncommitted,
                committed_data_verified: committed_ok,
                torn_data_rolled_back: torn_ok,
                journal_clean_after: jinfo.start == 0,
            })
        })();

        page_cache::discard_device(ov_id);
        unregister_device(ov_id);
        res
    }

}

#[cfg(feature = "qemu-test")]
pub fn verify_tx_guard_and_checkpoint_safety(base: &Ext4Fs) -> Result<(), VfsError> {
    use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use crate::drivers::block::BlockError;

    struct FaultInjectDev {
        inner: Arc<OverlayBlockDevice>,
        armed: AtomicBool,
        flushes_seen: AtomicU32,
        fail_writes_after_flushes: u32,
    }

    impl BlockDevice for FaultInjectDev {
        fn name(&self) -> &str {
            "ext4-ckp-fault"
        }
        fn read_only(&self) -> bool {
            false
        }
        fn sector_count(&self) -> u64 {
            self.inner.sector_count()
        }
        fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), BlockError> {
            self.inner.read_sectors(lba, buf)
        }
        fn write_sectors(&self, lba: u64, buf: &[u8]) -> Result<(), BlockError> {
            if self.armed.load(Ordering::Acquire)
                && self.flushes_seen.load(Ordering::Acquire) >= self.fail_writes_after_flushes
            {
                return Err(BlockError::IoError);
            }
            self.inner.write_sectors(lba, buf)
        }
        fn flush(&self) -> Result<(), BlockError> {
            if self.armed.load(Ordering::Acquire) {
                self.flushes_seen.fetch_add(1, Ordering::AcqRel);
            }
            self.inner.flush()
        }
    }

    base.sync()?;
    let lower_dev = {
        let g = base.inner.lock();
        Arc::clone(&g.dev)
    };
    let overlay = Arc::new(OverlayBlockDevice::new(
        "ext4-tx-guard-ov",
        Arc::clone(&lower_dev),
    ));
    let fault_dev = Arc::new(FaultInjectDev {
        inner: overlay,
        armed: AtomicBool::new(false),
        flushes_seen: AtomicU32::new(0),
        // JBD2 commit_tx 顺序: flush#1(desc+data), flush#2(commit), flush#3(s_start) -> 之后为 Checkpoint 写回
        fail_writes_after_flushes: 3,
    });
    let dev_trait: Arc<dyn BlockDevice> = fault_dev.clone();
    let dev_id = register_device(dev_trait.clone(), "fault-overlay", "ext4");

    let res = (|| -> Result<(), VfsError> {
        let sb_fs = Ext4Fs::mount(dev_id, dev_trait.clone())?;
        if sb_fs.read_only() {
            return Err(VfsError::ReadOnly);
        }

        // 1. 验证 Ext4TxGuard 早退自动丢弃未提交脏元数据 + sync_device 绝不刷盘未提交元数据 + free_block 清脏
        {
            let free_before = { sb_fs.inner.lock().sb.free_blocks_count };
            let mut g = sb_fs.inner.lock();
            let (bm_blk, allocated_blk): (u64, u64) = {
                let mut tx = g.start_tx();
                let bm = tx.groups[0].block_bitmap as u64;
                let blk = tx.alloc_block(false)?;
                if !page_cache::is_block_dirty(dev_id, blk) {
                    return Err(VfsError::Corrupt("allocated block should be dirty before free_block"));
                }
                if page_cache::wal_pinned_count(dev_id) == 0 {
                    return Err(VfsError::Corrupt("alloc_block should have wal-pinned metadata"));
                }
                tx.free_block(blk)?;
                if page_cache::is_block_dirty(dev_id, blk) {
                    return Err(VfsError::Corrupt("free_block left dirty block in PageCache"));
                }
                // 再分配一个块并故意不调用 tx.commit()，模拟事务中途失败触发 Drop -> abort_tx()
                let _uncommitted_blk = tx.alloc_block(false)?;
                (bm, blk)
            };
            let _ = allocated_blk;
            if page_cache::wal_pinned_count(dev_id) != 0 {
                return Err(VfsError::Corrupt("Ext4TxGuard drop leaked wal_pinned pages"));
            }
            if page_cache::is_block_dirty(dev_id, bm_blk) {
                return Err(VfsError::Corrupt("abort_tx left dirty uncommitted metadata block in PageCache"));
            }
            if g.sb.free_blocks_count != free_before {
                return Err(VfsError::Corrupt("abort_tx failed to reload clean before-image superblock"));
            }
            drop(g);
            // 显式触发 sync_device：严禁将任何中止事务的未提交元数据刷回主盘
            let flushed_after_abort = page_cache::sync_device(dev_id, dev_trait.as_ref())
                .map_err(VfsError::from)?;
            if flushed_after_abort != 0 {
                return Err(VfsError::Corrupt("sync_device flushed uncommitted metadata after abort_tx"));
            }
        }

        // 2. 注入 write_jbd2_superblock_direct (发布 s_start，flush#2 之后) 写错误：
        //    验证立即冻结 read_only=true、清除脏页使 sync_device 绝不绕过 WAL 刷盘、并拒绝后续写
        {
            let ov_sstart = Arc::new(OverlayBlockDevice::new(
                "ext4-sstart-ov",
                Arc::clone(&lower_dev),
            ));
            let sstart_dev = Arc::new(FaultInjectDev {
                inner: ov_sstart,
                armed: AtomicBool::new(false),
                flushes_seen: AtomicU32::new(0),
                // flush#1(desc+data), flush#2(commit) -> 紧接着写 s_start (write_jbd2_superblock_direct) 触发 I/O 错误
                fail_writes_after_flushes: 2,
            });
            let sstart_trait: Arc<dyn BlockDevice> = sstart_dev.clone();
            let sstart_id = register_device(sstart_trait.clone(), "sstart-fault-ov", "ext4");
            let sstart_res = (|| -> Result<(), VfsError> {
                let sfs = Ext4Fs::mount(sstart_id, sstart_trait.clone())?;
                sstart_dev.flushes_seen.store(0, Ordering::Release);
                sstart_dev.armed.store(true, Ordering::Release);
                if sfs.create("sstart_fail_probe.txt", 0o644).is_ok() {
                    return Err(VfsError::Corrupt("expected s_start write_jbd2_superblock_direct failure"));
                }
                if !sfs.read_only() {
                    return Err(VfsError::Corrupt("ext4 failed to freeze read_only on s_start write error"));
                }
                if !matches!(sfs.create("sstart_after_ro.txt", 0o644), Err(VfsError::ReadOnly)) {
                    return Err(VfsError::Corrupt("ext4 allowed write after s_start read_only freeze"));
                }
                sstart_dev.armed.store(false, Ordering::Release);
                let synced = page_cache::sync_device(sstart_id, sstart_trait.as_ref())
                    .map_err(VfsError::from)?;
                if synced != 0 {
                    return Err(VfsError::Corrupt("sync_device flushed dirty metadata bypassing WAL after s_start failure"));
                }
                Ok(())
            })();
            page_cache::discard_device(sstart_id);
            unregister_device(sstart_id);
            sstart_res?;
        }

        // 4. 注入 commit_tx Step 1 (data=ordered 数据块写回，flush#0 之前) 写错误：
        //    验证 data_blks 在 abort_tx 前已被 abort_wal_blocks 清脏，sync_device 绝不刷回中止事务的脏数据页！
        {
            let ov_data = Arc::new(OverlayBlockDevice::new(
                "ext4-data-wb-ov",
                Arc::clone(&lower_dev),
            ));
            let data_dev = Arc::new(FaultInjectDev {
                inner: ov_data,
                armed: AtomicBool::new(false),
                flushes_seen: AtomicU32::new(0),
                fail_writes_after_flushes: 0,
            });
            let data_trait: Arc<dyn BlockDevice> = data_dev.clone();
            let data_id = register_device(data_trait.clone(), "data-wb-fault-ov", "ext4");
            let data_res = (|| -> Result<(), VfsError> {
                let dfs = Ext4Fs::mount(data_id, data_trait.clone())?;
                dfs.create("data_fail_probe.bin", 0o644)?;
                data_dev.flushes_seen.store(0, Ordering::Release);
                data_dev.armed.store(true, Ordering::Release);
                let payload = vec![0x5Au8; 4096];
                if dfs.write_at("data_fail_probe.bin", 0, &payload).is_ok() {
                    return Err(VfsError::Corrupt(
                        "expected data=ordered Step 1 writeback failure",
                    ));
                }
                if page_cache::wal_pinned_count(data_id) != 0 {
                    return Err(VfsError::Corrupt(
                        "Step 1 data writeback failure left wal_pinned pages",
                    ));
                }
                data_dev.armed.store(false, Ordering::Release);
                let synced = page_cache::sync_device(data_id, data_trait.as_ref())
                    .map_err(VfsError::from)?;
                if synced != 0 {
                    return Err(VfsError::Corrupt(
                        "Step 1 data writeback failure leaked dirty data block in PageCache",
                    ));
                }
                Ok(())
            })();
            page_cache::discard_device(data_id);
            unregister_device(data_id);
            data_res?;
        }

        // 3. 注入 Checkpoint 写回 I/O 错误：验证 s_start 持久化后失败将卷安全冻结为 read_only=true 且 sync 零绕过写回
        fault_dev.flushes_seen.store(0, Ordering::Release);
        fault_dev.armed.store(true, Ordering::Release);
        let ckp_res = sb_fs.create("ckp_fail_probe.txt", 0o644);
        if ckp_res.is_ok() {
            return Err(VfsError::Corrupt("expected Checkpoint I/O failure on fault-injected create"));
        }
        if !sb_fs.read_only() {
            return Err(VfsError::Corrupt("ext4 failed to freeze read_only after Checkpoint error"));
        }
        if !matches!(sb_fs.create("ckp_after_ro.txt", 0o644), Err(VfsError::ReadOnly)) {
            return Err(VfsError::Corrupt("ext4 allowed write after read_only freeze"));
        }
        if page_cache::wal_pinned_count(dev_id) != 0 {
            return Err(VfsError::Corrupt("Checkpoint failure left wal_pinned pages"));
        }
        fault_dev.armed.store(false, Ordering::Release);
        let synced_after_ckp = page_cache::sync_device(dev_id, dev_trait.as_ref())
            .map_err(VfsError::from)?;
        if synced_after_ckp != 0 {
            return Err(VfsError::Corrupt("sync_device flushed dirty metadata after Checkpoint RO freeze"));
        }
        Ok(())
    })();

    page_cache::discard_device(dev_id);
    unregister_device(dev_id);
    res
}
