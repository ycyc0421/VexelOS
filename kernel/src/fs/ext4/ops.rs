//! `ext4` 目录项管理、受检文件读写/删除与统一 VFS `Filesystem` 适配。

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::drivers::block::BLOCK_SIZE_4K;
use crate::fs::page_cache;
use crate::fs::vfs::{
    DirEntry, FileType, Filesystem, Metadata, StatFs, VfsError, split_parent_name,
};

use super::Ext4Fs;
use super::layout::{
    EXT4_EXTENTS_FL, EXT4_MAX_FILE_BYTES, EXT4_ROOT_INO, Ext4Inner, FT_DIR, FT_REG_FILE,
    FT_SYMLINK, RawInode, S_IFDIR, S_IFMT, S_IFREG, le16, le32, put_le16, put_le32,
};

impl Ext4Inner {
    /// 确保目录逻辑块已分配并返回物理块号。
    pub(super) fn get_or_alloc_dir_block(&mut self, dir: &mut RawInode, logical: u32) -> Result<u64, VfsError> {
        if let Some(m) = self.map_logical_block(dir, logical)? {
            if m.unwritten {
                return Err(VfsError::Corrupt("ext4 unwritten block in directory"));
            }
            return Ok(m.phys_blk);
        }
        let phys = self.alloc_block(true)?;
        if let Err(e) = self.extent_insert_block(dir, logical, phys) {
            let _ = self.free_block(phys);
            return Err(e);
        }
        Ok(phys)
    }

    // ------------------------------------------------------------------------
    // 目录遍历、原始字节空目录校验与修改（ext4_dir_entry_2）
    // ------------------------------------------------------------------------

    pub(super) fn dir_visit(
        &self,
        dir: &RawInode,
        visitor: &mut dyn FnMut(&str, u64, FileType) -> Result<bool, VfsError>,
    ) -> Result<(), VfsError> {
        if !dir.is_dir() {
            return Err(VfsError::NotDir);
        }
        let num_blocks_u64 = dir.size.div_ceil(BLOCK_SIZE_4K as u64);
        let num_blocks = u32::try_from(num_blocks_u64)
            .map_err(|_| VfsError::Corrupt("ext4 directory size overflow"))?;
        let mut buf = vec![0u8; BLOCK_SIZE_4K];
        for lblk in 0..num_blocks {
            let Some(m) = self.map_logical_block(dir, lblk)? else {
                return Err(VfsError::Corrupt("ext4 hole in directory"));
            };
            if m.unwritten {
                return Err(VfsError::Corrupt("ext4 unwritten block in directory"));
            }
            self.read_block(m.phys_blk, &mut buf)?;
            let mut off = 0usize;
            while off < BLOCK_SIZE_4K {
                if off + 8 > BLOCK_SIZE_4K {
                    return Err(VfsError::Corrupt("ext4 truncated dir entry header"));
                }
                let ino = le32(&buf, off);
                let rec_len = le16(&buf, off + 4) as usize;
                let name_len = buf[off + 6] as usize;
                let ft = buf[off + 7];
                if rec_len < 8 || !rec_len.is_multiple_of(4) || off + rec_len > BLOCK_SIZE_4K {
                    return Err(VfsError::Corrupt("ext4 invalid dir entry rec_len"));
                }
                if ino != 0 {
                    if name_len == 0 || 8 + name_len > rec_len {
                        return Err(VfsError::Corrupt("ext4 invalid dir entry name_len"));
                    }
                    if let Ok(name) = core::str::from_utf8(&buf[off + 8..off + 8 + name_len]) {
                        let file_type = match ft {
                            FT_DIR => FileType::Dir,
                            FT_SYMLINK => FileType::Symlink,
                            FT_REG_FILE => FileType::File,
                            _ => FileType::File,
                        };
                        if !visitor(name, ino as u64, file_type)? {
                            return Ok(());
                        }
                    }
                }
                off += rec_len;
            }
        }
        Ok(())
    }

    pub(super) fn dir_entries(&self, dir: &RawInode) -> Result<Vec<DirEntry>, VfsError> {
        let mut out = Vec::new();
        self.dir_visit(dir, &mut |name, ino, file_type| {
            out.push(DirEntry {
                name: String::from(name),
                ino,
                file_type,
            });
            Ok(true)
        })?;
        Ok(out)
    }

    /// 基于原始目录项字节严格校验目录完整性并判断是否为空（绝不跳过非 UTF-8 或畸形条目）。
    pub(super) fn dir_validate_and_is_empty(&self, dir: &RawInode) -> Result<bool, VfsError> {
        if !dir.is_dir() {
            return Err(VfsError::NotDir);
        }
        let num_blocks_u64 = dir.size.div_ceil(BLOCK_SIZE_4K as u64);
        let num_blocks = u32::try_from(num_blocks_u64)
            .map_err(|_| VfsError::Corrupt("ext4 directory size overflow"))?;
        let mut buf = vec![0u8; BLOCK_SIZE_4K];
        for lblk in 0..num_blocks {
            let Some(m) = self.map_logical_block(dir, lblk)? else {
                return Err(VfsError::Corrupt("ext4 hole in directory"));
            };
            if m.unwritten {
                return Err(VfsError::Corrupt("ext4 unwritten block in directory"));
            }
            self.read_block(m.phys_blk, &mut buf)?;
            let mut off = 0usize;
            while off < BLOCK_SIZE_4K {
                if off + 8 > BLOCK_SIZE_4K {
                    return Err(VfsError::Corrupt("ext4 truncated dir entry header"));
                }
                let ino = le32(&buf, off);
                let rec_len = le16(&buf, off + 4) as usize;
                let name_len = buf[off + 6] as usize;
                if rec_len < 8 || !rec_len.is_multiple_of(4) || off + rec_len > BLOCK_SIZE_4K {
                    return Err(VfsError::Corrupt("ext4 corrupt dir entry rec_len"));
                }
                if ino != 0 {
                    if name_len == 0 || 8 + name_len > rec_len {
                        return Err(VfsError::Corrupt("ext4 corrupt dir entry name_len"));
                    }
                    let raw_name = &buf[off + 8..off + 8 + name_len];
                    if raw_name != b"." && raw_name != b".." {
                        return Ok(false);
                    }
                }
                off += rec_len;
            }
        }
        Ok(true)
    }

    /// 流式单目录项查找：按块扫描目录项并在命中 `name` 时立即返回其 inode 号（零 `Vec<DirEntry>` 分配）。
    pub(super) fn lookup_entry_in_dir(&self, dir: &RawInode, name: &str) -> Result<Option<u32>, VfsError> {
        if !dir.is_dir() {
            return Err(VfsError::NotDir);
        }
        let target = name.as_bytes();
        let num_blocks_u64 = dir.size.div_ceil(BLOCK_SIZE_4K as u64);
        let num_blocks = u32::try_from(num_blocks_u64)
            .map_err(|_| VfsError::Corrupt("ext4 directory size overflow"))?;
        let mut buf = vec![0u8; BLOCK_SIZE_4K];
        for lblk in 0..num_blocks {
            let Some(m) = self.map_logical_block(dir, lblk)? else {
                return Err(VfsError::Corrupt("ext4 hole in directory"));
            };
            if m.unwritten {
                return Err(VfsError::Corrupt("ext4 unwritten block in directory"));
            }
            self.read_block(m.phys_blk, &mut buf)?;
            let mut off = 0usize;
            while off < BLOCK_SIZE_4K {
                if off + 8 > BLOCK_SIZE_4K {
                    return Err(VfsError::Corrupt("ext4 truncated dir entry header"));
                }
                let ino = le32(&buf, off);
                let rec_len = le16(&buf, off + 4) as usize;
                let name_len = buf[off + 6] as usize;
                if rec_len < 8 || !rec_len.is_multiple_of(4) || off + rec_len > BLOCK_SIZE_4K {
                    return Err(VfsError::Corrupt("ext4 invalid dir entry rec_len"));
                }
                if ino != 0 {
                    if name_len == 0 || 8 + name_len > rec_len {
                        return Err(VfsError::Corrupt("ext4 invalid dir entry name_len"));
                    }
                    if &buf[off + 8..off + 8 + name_len] == target {
                        return Ok(Some(ino));
                    }
                }
                off += rec_len;
            }
        }
        Ok(None)
    }

    pub(super) fn resolve_path(&self, rel_path: &str) -> Result<RawInode, VfsError> {
        let mut cur = self.read_inode(EXT4_ROOT_INO)?;
        let trimmed = rel_path.trim_matches('/');
        if trimmed.is_empty() {
            return Ok(cur);
        }
        for seg in trimmed.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if !cur.is_dir() {
                return Err(VfsError::NotDir);
            }
            let child_ino = self
                .lookup_entry_in_dir(&cur, seg)?
                .ok_or(VfsError::NotFound)?;
            cur = self.read_inode(child_ino)?;
        }
        Ok(cur)
    }

    pub(super) fn dir_actual_rec_len(name_len: usize) -> usize {
        (8 + name_len).div_ceil(4) * 4
    }

    pub(super) fn dir_add_entry(
        &mut self,
        dir: &mut RawInode,
        name: &str,
        child_ino: u32,
        file_type: u8,
    ) -> Result<(), VfsError> {
        if dir.is_htree_dir() {
            return Err(VfsError::Unsupported);
        }
        let name_bytes = name.as_bytes();
        if name_bytes.is_empty() || name_bytes.len() > 255 {
            return Err(VfsError::InvalidPath);
        }
        let needed = Self::dir_actual_rec_len(name_bytes.len());
        let num_blocks = u32::try_from(dir.size.div_ceil(BLOCK_SIZE_4K as u64))
            .map_err(|_| VfsError::Corrupt("ext4 dir size overflow"))?;
        let mut buf = vec![0u8; BLOCK_SIZE_4K];

        for lblk in 0..num_blocks {
            let Some(m) = self.map_logical_block(dir, lblk)? else {
                return Err(VfsError::Corrupt("ext4 hole in directory"));
            };
            if m.unwritten {
                return Err(VfsError::Corrupt("ext4 unwritten block in directory"));
            }
            let pblk = m.phys_blk;
            self.read_block(pblk, &mut buf)?;
            let mut off = 0usize;
            while off < BLOCK_SIZE_4K {
                if off + 8 > BLOCK_SIZE_4K {
                    return Err(VfsError::Corrupt("ext4 truncated dir entry"));
                }
                let ino = le32(&buf, off);
                let rec_len = le16(&buf, off + 4) as usize;
                let cur_nlen = buf[off + 6] as usize;
                if rec_len < 8 || !rec_len.is_multiple_of(4) || off + rec_len > BLOCK_SIZE_4K {
                    return Err(VfsError::Corrupt("ext4 invalid dir rec_len"));
                }
                if ino == 0 && rec_len >= needed {
                    put_le32(&mut buf, off, child_ino);
                    put_le16(&mut buf, off + 4, rec_len as u16);
                    buf[off + 6] = name_bytes.len() as u8;
                    buf[off + 7] = file_type;
                    buf[off + 8..off + 8 + name_bytes.len()].copy_from_slice(name_bytes);
                    self.write_meta_block(pblk, &buf)?;
                    return Ok(());
                }
                if ino != 0 {
                    let actual = Self::dir_actual_rec_len(cur_nlen);
                    if rec_len >= actual + needed {
                        let new_off = off + actual;
                        let new_rec_len = rec_len - actual;
                        put_le16(&mut buf, off + 4, actual as u16);
                        put_le32(&mut buf, new_off, child_ino);
                        put_le16(&mut buf, new_off + 4, new_rec_len as u16);
                        buf[new_off + 6] = name_bytes.len() as u8;
                        buf[new_off + 7] = file_type;
                        buf[new_off + 8..new_off + 8 + name_bytes.len()]
                            .copy_from_slice(name_bytes);
                        self.write_meta_block(pblk, &buf)?;
                        return Ok(());
                    }
                }
                off += rec_len;
            }
        }

        // 所有现有目录块已满，为目录追加一个新 4 KiB 块
        let pblk = self.get_or_alloc_dir_block(dir, num_blocks)?;
        let mut new_blk = vec![0u8; BLOCK_SIZE_4K];
        put_le32(&mut new_blk, 0, child_ino);
        put_le16(&mut new_blk, 4, BLOCK_SIZE_4K as u16);
        new_blk[6] = name_bytes.len() as u8;
        new_blk[7] = file_type;
        new_blk[8..8 + name_bytes.len()].copy_from_slice(name_bytes);
        self.write_meta_block(pblk, &new_blk)?;
        dir.size = ((num_blocks as u64) + 1) * (BLOCK_SIZE_4K as u64);
        self.write_inode(dir)?;
        Ok(())
    }

    pub(super) fn dir_remove_entry(&mut self, dir: &RawInode, name: &str) -> Result<u32, VfsError> {
        if dir.is_htree_dir() {
            return Err(VfsError::Unsupported);
        }
        let num_blocks = u32::try_from(dir.size.div_ceil(BLOCK_SIZE_4K as u64))
            .map_err(|_| VfsError::Corrupt("ext4 dir size overflow"))?;
        let mut buf = vec![0u8; BLOCK_SIZE_4K];
        for lblk in 0..num_blocks {
            let Some(m) = self.map_logical_block(dir, lblk)? else {
                return Err(VfsError::Corrupt("ext4 hole in directory"));
            };
            if m.unwritten {
                return Err(VfsError::Corrupt("ext4 unwritten block in directory"));
            }
            let pblk = m.phys_blk;
            self.read_block(pblk, &mut buf)?;
            let mut off = 0usize;
            let mut prev_off: Option<usize> = None;
            while off < BLOCK_SIZE_4K {
                if off + 8 > BLOCK_SIZE_4K {
                    return Err(VfsError::Corrupt("ext4 truncated dir entry"));
                }
                let ino = le32(&buf, off);
                let rec_len = le16(&buf, off + 4) as usize;
                let nlen = buf[off + 6] as usize;
                if rec_len < 8 || !rec_len.is_multiple_of(4) || off + rec_len > BLOCK_SIZE_4K {
                    return Err(VfsError::Corrupt("ext4 invalid dir rec_len"));
                }
                if ino != 0
                    && nlen == name.len()
                    && 8 + nlen <= rec_len
                    && &buf[off + 8..off + 8 + nlen] == name.as_bytes()
                {
                    if let Some(p_off) = prev_off {
                        let prev_rec = le16(&buf, p_off + 4) as usize;
                        put_le16(&mut buf, p_off + 4, (prev_rec + rec_len) as u16);
                    } else {
                        put_le32(&mut buf, off, 0);
                    }
                    self.write_meta_block(pblk, &buf)?;
                    return Ok(ino);
                }
                prev_off = Some(off);
                off += rec_len;
            }
        }
        Err(VfsError::NotFound)
    }

    // ------------------------------------------------------------------------
    // JBD2 日志解析、严格 WAL 事务落盘与双阶段校验重放（Inode 8）
    // ------------------------------------------------------------------------

}

impl Ext4Fs {
    pub(super) fn read_at_checked(
        &self,
        rel_path: &str,
        expected_ino: Option<u64>,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, VfsError> {
        let g = self.inner.lock();
        let ino = g.resolve_path(rel_path)?;
        if let Some(exp) = expected_ino
            && (ino.ino as u64) != exp
        {
            return Err(VfsError::NotFound);
        }
        if ino.is_dir() {
            return Err(VfsError::IsDir);
        }
        // 严格限定仅常规文件 S_IFREG 可执行文件 I/O，绝不将快速符号链接内联字节误当作块地址
        if !ino.is_reg() {
            return Err(VfsError::Unsupported);
        }
        if offset >= ino.size || buf.is_empty() {
            return Ok(0);
        }
        let remaining = ino.size - offset;
        let to_read = (remaining.min(buf.len() as u64)) as usize;
        let mut done = 0usize;
        let mut cur_off = offset;
        let mut blk_buf = vec![0u8; BLOCK_SIZE_4K];

        while done < to_read {
            let lblk_u64 = cur_off / BLOCK_SIZE_4K as u64;
            let lblk = u32::try_from(lblk_u64).map_err(|_| VfsError::Unsupported)?;
            let in_blk = (cur_off % BLOCK_SIZE_4K as u64) as usize;
            let chunk = (to_read - done).min(BLOCK_SIZE_4K - in_blk);
            match g.map_logical_block(&ino, lblk)? {
                Some(m) if !m.unwritten => {
                    g.read_block(m.phys_blk, &mut blk_buf)?;
                    buf[done..done + chunk].copy_from_slice(&blk_buf[in_blk..in_blk + chunk]);
                }
                // 稀疏空洞与未写入区间（ee_len > 32768）均严格返回全零
                _ => {
                    buf[done..done + chunk].fill(0);
                }
            }
            done += chunk;
            cur_off += chunk as u64;
        }
        Ok(done)
    }

    pub(super) fn write_at_checked(
        &self,
        rel_path: &str,
        expected_ino: Option<u64>,
        offset: u64,
        data: &[u8],
    ) -> Result<usize, VfsError> {
        let mut g = self.inner.lock();
        if g.read_only {
            return Err(VfsError::ReadOnly);
        }
        let mut ino = g.resolve_path(rel_path)?;
        if let Some(exp) = expected_ino
            && (ino.ino as u64) != exp
        {
            return Err(VfsError::NotFound);
        }
        if ino.is_dir() {
            return Err(VfsError::IsDir);
        }
        if !ino.is_reg() || !ino.uses_extents() || ino.is_huge_file() {
            return Err(VfsError::Unsupported);
        }
        // 单 Inode W^X 防别名不变量：目标文件存在活跃 PROT_EXEC 映射期间严禁原地写入覆盖运行中 NX=0 页缓存帧
        if self.is_inode_exec_mmap_active(ino.ino) {
            return Err(VfsError::Busy);
        }
        if data.is_empty() {
            return Ok(0);
        }

        // 严格拒绝不可表示的 32-bit 逻辑块偏移
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(VfsError::Unsupported)?;
        if end > EXT4_MAX_FILE_BYTES {
            return Err(VfsError::Unsupported);
        }
        let start_lblk = u32::try_from(offset / BLOCK_SIZE_4K as u64)
            .map_err(|_| VfsError::Unsupported)?;
        let end_lblk = u32::try_from((end - 1) / BLOCK_SIZE_4K as u64)
            .map_err(|_| VfsError::Unsupported)?;

        let old_size = ino.size;
        let old_tail = (old_size % BLOCK_SIZE_4K as u64) as usize;
        let mut prev_tail_zero_pblk: Option<u64> = None;
        let mut same_blk_tail_zero: Option<usize> = None;
        if offset > old_size && old_size > 0 && old_tail != 0 {
            let old_last_lblk = u32::try_from(old_size / BLOCK_SIZE_4K as u64)
                .map_err(|_| VfsError::Unsupported)?;
            if old_last_lblk < start_lblk {
                if let Some(m) = g.map_logical_block(&ino, old_last_lblk)?
                    && !m.unwritten
                {
                    if g.is_protected_metadata_block(m.phys_blk) {
                        return Err(VfsError::Corrupt(
                            "ext4 file extent targets protected metadata block",
                        ));
                    }
                    prev_tail_zero_pblk = Some(m.phys_blk);
                }
            } else if old_last_lblk == start_lblk {
                same_blk_tail_zero = Some(old_tail);
            }
        }

        // Phase 1: 预检所需新块与未写入转换并校验受保护元数据区；任何分配/树分裂错误直接交由 `Ext4TxGuard::drop -> abort_tx()` 原子回滚
        enum BlockPlan {
            ExistingInit(u64),
            ExistingUnwritten(u64),
            NewlyAllocated(u64),
        }
        let mut plans: Vec<(u32, BlockPlan)> = Vec::new();
        let mut need_new_data = 0u64;
        let mut need_unwritten = 0u64;
        for lblk in start_lblk..=end_lblk {
            match g.map_logical_block(&ino, lblk)? {
                Some(m) if !m.unwritten => {
                    if g.is_protected_metadata_block(m.phys_blk) {
                        return Err(VfsError::Corrupt(
                            "ext4 file extent targets protected metadata block",
                        ));
                    }
                    plans.push((lblk, BlockPlan::ExistingInit(m.phys_blk)));
                }
                Some(m) => {
                    if g.is_protected_metadata_block(m.phys_blk) {
                        return Err(VfsError::Corrupt(
                            "ext4 unwritten extent targets protected metadata block",
                        ));
                    }
                    need_unwritten += 1;
                    plans.push((lblk, BlockPlan::ExistingUnwritten(m.phys_blk)));
                }
                None => {
                    need_new_data += 1;
                    plans.push((lblk, BlockPlan::NewlyAllocated(0)));
                }
            }
        }
        // 为最坏情况的 Extent 树分裂（含 ExistingUnwritten 1->3 拆分 + 根升级 + 多叶分裂）预留元数据块余量
        let tree_headroom = ((need_new_data + need_unwritten.saturating_mul(2)) / 160) + 4;
        if (need_new_data > 0 || need_unwritten > 0)
            && (g.sb.free_blocks_count as u64) < need_new_data + tree_headroom
        {
            return Err(VfsError::NoSpace);
        }

        // 若目标已有数据块在事务开启前已承载未刷盘的 MAP_SHARED 修改，先行落盘，防止事务中止重载 before-image 时静默丢失既有修改
        let shared_write_active = self.is_inode_shared_write_mmap_active(ino.ino);
        let mut pre_flush: Vec<u64> = Vec::new();
        if let Some(pblk) = prev_tail_zero_pblk
            && (page_cache::is_block_dirty(g.dev_id, pblk)
                || (shared_write_active
                    && page_cache::block_mmap_pin_count(g.dev_id, pblk) > 0))
        {
            let _ = page_cache::mark_block_dirty(g.dev_id, pblk);
            pre_flush.push(pblk);
        }
        for &(_, ref plan) in &plans {
            if let BlockPlan::ExistingInit(pblk) = *plan
                && (page_cache::is_block_dirty(g.dev_id, pblk)
                    || (shared_write_active
                        && page_cache::block_mmap_pin_count(g.dev_id, pblk) > 0))
            {
                let _ = page_cache::mark_block_dirty(g.dev_id, pblk);
                if !pre_flush.contains(&pblk) {
                    pre_flush.push(pblk);
                }
            }
        }
        if !pre_flush.is_empty() {
            page_cache::writeback_blocks_and_flush(g.dev_id, g.dev.as_ref(), &pre_flush)
                .map_err(VfsError::from)?;
        }

        let mut tx = g.start_tx();
        for (_, plan) in &mut plans {
            if let BlockPlan::NewlyAllocated(p) = plan {
                *p = tx.alloc_block(false)?;
            }
        }

        // Phase 2: 写入数据块载荷 + 更新 Extent Tree（任一步失败以 `?` 触发 `abort_tx()` 原子回滚，严禁提交半分裂树！）
        let mut done = 0usize;
        let mut cur_off = offset;
        let mut blk_buf = vec![0u8; BLOCK_SIZE_4K];

        if let Some(prev_pblk) = prev_tail_zero_pblk {
            tx.read_block(prev_pblk, &mut blk_buf)?;
            blk_buf[old_tail..].fill(0);
            tx.write_data_block(prev_pblk, &blk_buf)?;
        }

        for (idx, (lblk, plan)) in plans.iter().enumerate() {
            let in_blk = (cur_off % BLOCK_SIZE_4K as u64) as usize;
            let chunk = (data.len() - done).min(BLOCK_SIZE_4K - in_blk);
            match *plan {
                BlockPlan::ExistingInit(pblk) => {
                    if in_blk != 0 || chunk != BLOCK_SIZE_4K {
                        tx.read_block(pblk, &mut blk_buf)?;
                    }
                    if idx == 0
                        && let Some(tail_off) = same_blk_tail_zero
                    {
                        blk_buf[tail_off..].fill(0);
                    }
                    blk_buf[in_blk..in_blk + chunk].copy_from_slice(&data[done..done + chunk]);
                    tx.write_data_block(pblk, &blk_buf)?;
                }
                BlockPlan::ExistingUnwritten(pblk) => {
                    // 未写入区间严格清零未写部分，绝不泄露旧磁盘字节，随后转为已初始化
                    blk_buf.fill(0);
                    blk_buf[in_blk..in_blk + chunk].copy_from_slice(&data[done..done + chunk]);
                    tx.write_data_block(pblk, &blk_buf)?;
                    tx.extent_convert_unwritten(&mut ino, *lblk, pblk)?;
                }
                BlockPlan::NewlyAllocated(pblk) => {
                    blk_buf.fill(0);
                    blk_buf[in_blk..in_blk + chunk].copy_from_slice(&data[done..done + chunk]);
                    tx.write_data_block(pblk, &blk_buf)?;
                    tx.extent_insert_block(&mut ino, *lblk, pblk)?;
                }
            }
            done += chunk;
            cur_off += chunk as u64;
        }

        if end > ino.size {
            ino.size = end;
        }
        tx.write_inode(&ino)?;
        tx.commit()?;
        Ok(done)
    }

    /// 在同一把 `Ext4Inner` 锁内原子执行删除；当 `expected_reg_ino` 为 `Some(ino)` 时，
    /// 必须严格匹配目录项 `target_ino == expected_ino && target.is_reg()`，绝不跨锁 TOCTOU 或误删他人文件/目录。
    pub(super) fn unlink_checked(&self, rel_path: &str, expected_reg_ino: Option<u64>) -> Result<(), VfsError> {
        let mut g = self.inner.lock();
        if g.read_only {
            return Err(VfsError::ReadOnly);
        }
        let (parent_path, name) = split_parent_name(rel_path)?;
        let mut parent = g.resolve_path(parent_path)?;
        if !parent.is_dir() {
            return Err(VfsError::NotDir);
        }
        if parent.is_htree_dir() {
            return Err(VfsError::Unsupported);
        }
        let target_ino_num = g
            .lookup_entry_in_dir(&parent, name)?
            .ok_or(VfsError::NotFound)?;
        let mut target = g.read_inode(target_ino_num)?;

        if let Some(expected_ino) = expected_reg_ino {
            if (target_ino_num as u64) != expected_ino {
                return Err(VfsError::NotFound);
            }
            if !target.is_reg() {
                return Err(if target.is_dir() {
                    VfsError::IsDir
                } else {
                    VfsError::InvalidPath
                });
            }
        }

        let is_dir = target.is_dir();

        if !is_dir && self.is_inode_mmap_active(target_ino_num) {
            return Err(VfsError::Busy);
        }

        // 预检：必须在删除目录项前完整验证目录空性、xattr 块、huge_file 标志与目标 Inode 布局支持度，绝不产生孤儿 Inode 或 xattr 泄漏
        if is_dir {
            if !target.uses_extents() || target.is_huge_file() || target.file_acl_lo != 0 {
                return Err(VfsError::Unsupported);
            }
            if !g.dir_validate_and_is_empty(&target)? {
                return Err(VfsError::NotEmpty);
            }
            g.validate_extent_tree(&target)?;
        } else if target.links_count <= 1 {
            if target.file_acl_lo != 0 || target.is_huge_file() {
                return Err(VfsError::Unsupported);
            }
            if target.is_fast_symlink() {
                // 快速符号链接无数据块，可安全直接释放 Inode
            } else if target.is_reg() || target.is_symlink() {
                if !target.uses_extents() {
                    return Err(VfsError::Unsupported);
                }
                g.validate_extent_tree(&target)?;
            } else {
                return Err(VfsError::Unsupported);
            }
        }

        let mut tx = g.start_tx();
        let _ = tx.dir_remove_entry(&parent, name)?;

        // 当前尚无 CMOS/RTC 墙钟驱动，暂使用固定合成非零删除时间戳（Unix 纪元秒）；
        // 该常量假设远高于典型实验盘的 `s_inodes_count`（并非对所有理论合法 ext4 几何都必然大于 `s_inodes_count`），
        // 用以在当前实验盘几何下合法标记已删除 inode，避免 `e2fsck` 将极小非零 `i_dtime` 误判为孤儿链表 next-inode 指针。
        const EXT4_SYNTHETIC_DELETE_DTIME: u32 = 1_765_200_000;

        if is_dir {
            parent.links_count = parent.links_count.saturating_sub(1);
            tx.write_inode(&parent)?;
            tx.extent_free_all(&mut target)?;
            target.links_count = 0;
            target.size = 0;
            // 无 CMOS/RTC 前的固定合成非零删除时间戳（详见上方 EXT4_SYNTHETIC_DELETE_DTIME 说明）
            target.dtime = EXT4_SYNTHETIC_DELETE_DTIME;
            tx.write_inode(&target)?;
            tx.free_inode(target_ino_num, true)?;
        } else {
            target.links_count = target.links_count.saturating_sub(1);
            if target.links_count == 0 {
                if !target.is_fast_symlink() {
                    tx.extent_free_all(&mut target)?;
                } else {
                    target.block.fill(0);
                    target.blocks_512 = 0;
                }
                target.size = 0;
                // 无 CMOS/RTC 前的固定合成非零删除时间戳（详见上方 EXT4_SYNTHETIC_DELETE_DTIME 说明）
                target.dtime = EXT4_SYNTHETIC_DELETE_DTIME;
                tx.write_inode(&target)?;
                tx.free_inode(target_ino_num, false)?;
            } else {
                tx.write_inode(&target)?;
            }
        }
        tx.commit()?;
        Ok(())
    }
}

impl Filesystem for Ext4Fs {
    fn fs_type(&self) -> &'static str {
        "ext4"
    }

    fn read_only(&self) -> bool {
        self.inner.lock().read_only
    }

    fn statfs(&self) -> Result<StatFs, VfsError> {
        let g = self.inner.lock();
        Ok(StatFs {
            fs_type: "ext4",
            block_size: g.sb.block_size,
            total_blocks: g.sb.blocks_count as u64,
            free_blocks: g.sb.free_blocks_count as u64,
            total_inodes: g.sb.inodes_count as u64,
            free_inodes: g.sb.free_inodes_count as u64,
            read_only: g.read_only,
        })
    }

    fn lookup(&self, rel_path: &str) -> Result<Metadata, VfsError> {
        let g = self.inner.lock();
        let ino = g.resolve_path(rel_path)?;
        Ok(ino.to_metadata())
    }

    fn readdir(&self, rel_path: &str) -> Result<Vec<DirEntry>, VfsError> {
        let g = self.inner.lock();
        let dir = g.resolve_path(rel_path)?;
        let mut entries = g.dir_entries(&dir)?;
        entries.retain(|e| e.name != "." && e.name != "..");
        Ok(entries)
    }

    fn readdir_visit(
        &self,
        rel_path: &str,
        visitor: &mut dyn FnMut(&str, u64, FileType) -> Result<bool, VfsError>,
    ) -> Result<(), VfsError> {
        let g = self.inner.lock();
        let dir = g.resolve_path(rel_path)?;
        g.dir_visit(&dir, &mut |name, ino, file_type| {
            if name == "." || name == ".." {
                return Ok(true);
            }
            visitor(name, ino, file_type)
        })
    }

    fn read_at(&self, rel_path: &str, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        self.read_at_checked(rel_path, None, offset, buf)
    }

    fn write_at(&self, rel_path: &str, offset: u64, data: &[u8]) -> Result<usize, VfsError> {
        self.write_at_checked(rel_path, None, offset, data)
    }

    fn stat_bound(&self, rel_path: &str, expected_ino: u64) -> Result<Metadata, VfsError> {
        let g = self.inner.lock();
        let ino = g.resolve_path(rel_path)?;
        if (ino.ino as u64) != expected_ino {
            return Err(VfsError::NotFound);
        }
        Ok(ino.to_metadata())
    }

    fn read_bound(
        &self,
        rel_path: &str,
        expected_ino: u64,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, VfsError> {
        self.read_at_checked(rel_path, Some(expected_ino), offset, buf)
    }

    fn write_bound(
        &self,
        rel_path: &str,
        expected_ino: u64,
        offset: u64,
        data: &[u8],
    ) -> Result<usize, VfsError> {
        self.write_at_checked(rel_path, Some(expected_ino), offset, data)
    }

    fn create(&self, rel_path: &str, mode: u16) -> Result<Metadata, VfsError> {
        let mut g = self.inner.lock();
        if g.read_only {
            return Err(VfsError::ReadOnly);
        }
        let (parent_path, name) = split_parent_name(rel_path)?;
        let mut parent = g.resolve_path(parent_path)?;
        if !parent.is_dir() {
            return Err(VfsError::NotDir);
        }
        if parent.is_htree_dir() {
            return Err(VfsError::Unsupported);
        }
        if g.lookup_entry_in_dir(&parent, name)?.is_some() {
            return Err(VfsError::AlreadyExists);
        }

        let mut tx = g.start_tx();
        let new_ino_num = tx.alloc_inode(false)?;
        let extra = if tx.sb.inode_size >= 256 { 32 } else { 0 };
        let mut child = RawInode {
            ino: new_ino_num,
            mode: S_IFREG | (mode & 0o7777),
            uid: 0,
            gid: 0,
            size: 0,
            links_count: 1,
            blocks_512: 0,
            flags: EXT4_EXTENTS_FL,
            dtime: 0,
            block: [0u8; 60],
            file_acl_lo: 0,
            extra_isize: extra,
        };
        Ext4Inner::init_empty_extent_root(&mut child);
        // 失败分支直接早退交由 Ext4TxGuard::drop -> abort_tx() 丢弃全部未提交脏页并重载干净 sb/groups
        tx.write_inode(&child)?;
        tx.dir_add_entry(&mut parent, name, new_ino_num, FT_REG_FILE)?;
        tx.commit()?;
        Ok(child.to_metadata())
    }

    fn mkdir(&self, rel_path: &str, mode: u16) -> Result<Metadata, VfsError> {
        let mut g = self.inner.lock();
        if g.read_only {
            return Err(VfsError::ReadOnly);
        }
        let (parent_path, name) = split_parent_name(rel_path)?;
        let mut parent = g.resolve_path(parent_path)?;
        if !parent.is_dir() {
            return Err(VfsError::NotDir);
        }
        if parent.is_htree_dir() {
            return Err(VfsError::Unsupported);
        }
        if g.lookup_entry_in_dir(&parent, name)?.is_some() {
            return Err(VfsError::AlreadyExists);
        }

        let mut tx = g.start_tx();
        let new_ino_num = tx.alloc_inode(true)?;
        let extra = if tx.sb.inode_size >= 256 { 32 } else { 0 };
        let mut child = RawInode {
            ino: new_ino_num,
            mode: S_IFDIR | (mode & 0o7777),
            uid: 0,
            gid: 0,
            size: BLOCK_SIZE_4K as u64,
            links_count: 2,
            blocks_512: 0,
            flags: EXT4_EXTENTS_FL,
            dtime: 0,
            block: [0u8; 60],
            file_acl_lo: 0,
            extra_isize: extra,
        };
        Ext4Inner::init_empty_extent_root(&mut child);

        let dir_blk = tx.get_or_alloc_dir_block(&mut child, 0)?;

        let mut buf = vec![0u8; BLOCK_SIZE_4K];
        put_le32(&mut buf, 0, new_ino_num);
        put_le16(&mut buf, 4, 12);
        buf[6] = 1;
        buf[7] = FT_DIR;
        buf[8] = b'.';

        put_le32(&mut buf, 12, parent.ino);
        put_le16(&mut buf, 16, (BLOCK_SIZE_4K - 12) as u16);
        buf[18] = 2;
        buf[19] = FT_DIR;
        buf[20] = b'.';
        buf[21] = b'.';
        tx.write_meta_block(dir_blk, &buf)?;
        tx.write_inode(&child)?;
        tx.dir_add_entry(&mut parent, name, new_ino_num, FT_DIR)?;

        parent.links_count = parent.links_count.saturating_add(1);
        tx.write_inode(&parent)?;
        tx.commit()?;
        Ok(child.to_metadata())
    }

    fn unlink(&self, rel_path: &str) -> Result<(), VfsError> {
        self.unlink_checked(rel_path, None)
    }

    fn unlink_bound(&self, rel_path: &str, expected_ino: u64) -> Result<(), VfsError> {
        self.unlink_checked(rel_path, Some(expected_ino))
    }

    fn truncate(&self, rel_path: &str, new_size: u64) -> Result<(), VfsError> {
        let mut g = self.inner.lock();
        if g.read_only {
            return Err(VfsError::ReadOnly);
        }
        let mut ino = g.resolve_path(rel_path)?;
        if ino.is_dir() {
            return Err(VfsError::IsDir);
        }
        if !ino.is_reg() || !ino.uses_extents() || ino.is_huge_file() {
            return Err(VfsError::Unsupported);
        }
        if self.is_inode_mmap_active(ino.ino) {
            return Err(VfsError::Busy);
        }
        if new_size == 0 && ino.file_acl_lo != 0 {
            return Err(VfsError::Unsupported);
        }
        if new_size > EXT4_MAX_FILE_BYTES {
            return Err(VfsError::Unsupported);
        }

        if new_size != 0 && new_size != ino.size {
            let tail_candidate = if new_size < ino.size && (new_size % BLOCK_SIZE_4K as u64) != 0 {
                Some((new_size / BLOCK_SIZE_4K as u64) as u32)
            } else if new_size > ino.size && ino.size > 0 && (ino.size % BLOCK_SIZE_4K as u64) != 0
            {
                u32::try_from(ino.size / BLOCK_SIZE_4K as u64).ok()
            } else {
                None
            };
            if let Some(lblk) = tail_candidate
                && let Some(m) = g.map_logical_block(&ino, lblk)?
                && !m.unwritten
                && !g.is_protected_metadata_block(m.phys_blk)
                && page_cache::is_block_dirty(g.dev_id, m.phys_blk)
            {
                page_cache::writeback_blocks_and_flush(
                    g.dev_id,
                    g.dev.as_ref(),
                    &[m.phys_blk],
                )
                .map_err(VfsError::from)?;
            }
        }

        let mut tx = g.start_tx();
        if new_size == 0 {
            tx.extent_free_all(&mut ino)?;
            ino.size = 0;
            tx.write_inode(&ino)?;
            tx.commit()?;
            return Ok(());
        }

        if new_size < ino.size {
            let new_blocks = u32::try_from(new_size.div_ceil(BLOCK_SIZE_4K as u64))
                .map_err(|_| VfsError::Unsupported)?;
            // 原地修剪超出 new_blocks 的 Extent 与空树节点，无需缓冲文件前缀
            tx.extent_truncate_from(&mut ino, new_blocks)?;

            // 若新长度落在块内非对齐位置，清零末块尾字节（未写入区间与空洞本来即为零）
            let tail_off = (new_size % BLOCK_SIZE_4K as u64) as usize;
            if tail_off != 0 {
                let last_blk = (new_size / BLOCK_SIZE_4K as u64) as u32;
                if let Some(m) = tx.map_logical_block(&ino, last_blk)?
                    && !m.unwritten
                {
                    if tx.is_protected_metadata_block(m.phys_blk) {
                        return Err(VfsError::Corrupt(
                            "ext4 truncate tail targets protected metadata block",
                        ));
                    }
                    let mut blk_buf = vec![0u8; BLOCK_SIZE_4K];
                    tx.read_block(m.phys_blk, &mut blk_buf)?;
                    blk_buf[tail_off..].fill(0);
                    tx.write_data_block(m.phys_blk, &blk_buf)?;
                }
            }
        } else if new_size > ino.size {
            let old_tail = (ino.size % BLOCK_SIZE_4K as u64) as usize;
            if ino.size > 0 && old_tail != 0 {
                let old_last_blk = u32::try_from(ino.size / BLOCK_SIZE_4K as u64)
                    .map_err(|_| VfsError::Unsupported)?;
                if let Some(m) = tx.map_logical_block(&ino, old_last_blk)?
                    && !m.unwritten
                {
                    if tx.is_protected_metadata_block(m.phys_blk) {
                        return Err(VfsError::Corrupt(
                            "ext4 truncate expand tail targets protected metadata block",
                        ));
                    }
                    let mut blk_buf = vec![0u8; BLOCK_SIZE_4K];
                    tx.read_block(m.phys_blk, &mut blk_buf)?;
                    blk_buf[old_tail..].fill(0);
                    tx.write_data_block(m.phys_blk, &blk_buf)?;
                }
            }
        }
        ino.size = new_size;
        tx.write_inode(&ino)?;
        tx.commit()?;
        Ok(())
    }

    fn set_mode(&self, rel_path: &str, mode: u16) -> Result<(), VfsError> {
        let mut g = self.inner.lock();
        if g.read_only {
            return Err(VfsError::ReadOnly);
        }
        let mut ino = g.resolve_path(rel_path)?;
        let new_mode = (ino.mode & S_IFMT) | (mode & 0o7777);
        if ino.mode == new_mode {
            return Ok(());
        }
        let mut tx = g.start_tx();
        ino.mode = new_mode;
        tx.write_inode(&ino)?;
        tx.commit()?;
        Ok(())
    }

    fn sync(&self) -> Result<(), VfsError> {
        let mut g = self.inner.lock();
        if !g.read_only {
            {
                let mut tx = g.start_tx();
                tx.flush_superblock()?;
                tx.commit()?;
            }
            let _ = page_cache::sync_device(g.dev_id, g.dev.as_ref())?;
        }
        Ok(())
    }
}
