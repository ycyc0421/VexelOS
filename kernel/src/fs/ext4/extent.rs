//! `ext4` Extent 树校验、查找、未写入区间转换、满叶对称分裂与截断回收。

use alloc::vec;
use alloc::vec::Vec;

use crate::drivers::block::BLOCK_SIZE_4K;
use crate::fs::vfs::VfsError;

use super::layout::{
    EXT4_EXT_MAGIC, EXT4_EXTENTS_FL, EXT4_MAX_EXTENT_DEPTH, EXT4_MAX_EXTENT_VISITS, Ext4Inner,
    ExtentIdx, ExtentLeaf, MappedBlock, RawInode, le16, le32, put_le16, put_le32,
};

impl Ext4Inner {
    pub(super) fn init_empty_extent_root(inode: &mut RawInode) {
        inode.block.fill(0);
        inode.flags |= EXT4_EXTENTS_FL;
        put_le16(&mut inode.block, 0, EXT4_EXT_MAGIC);
        put_le16(&mut inode.block, 2, 0); // eh_entries
        put_le16(&mut inode.block, 4, 4); // eh_max = (60 - 12) / 12
        put_le16(&mut inode.block, 6, 0); // eh_depth
        put_le32(&mut inode.block, 8, 0); // eh_generation
    }

    pub(super) fn parse_extent_header(
        buf: &[u8],
        expected_depth: Option<u16>,
    ) -> Result<(u16, u16, u16), VfsError> {
        if buf.len() < 12 {
            return Err(VfsError::Corrupt("ext4 extent header too small"));
        }
        let magic = le16(buf, 0);
        if magic != EXT4_EXT_MAGIC {
            return Err(VfsError::Corrupt("ext4 extent header magic mismatch"));
        }
        let phys_max = ((buf.len() - 12) / 12) as u16;
        let entries = le16(buf, 2);
        let max_entries = le16(buf, 4);
        let depth = le16(buf, 6);
        if max_entries == 0 || max_entries > phys_max || entries > max_entries {
            return Err(VfsError::Corrupt(
                "ext4 extent header max/entries exceed physical slots",
            ));
        }
        if depth > EXT4_MAX_EXTENT_DEPTH {
            return Err(VfsError::Corrupt("ext4 extent depth exceeds limit"));
        }
        if let Some(exp) = expected_depth
            && depth != exp
        {
            return Err(VfsError::Corrupt("ext4 extent child depth mismatch"));
        }
        Ok((entries, max_entries, depth))
    }

    pub(super) fn read_extent_leaf(buf: &[u8], idx: usize) -> Result<ExtentLeaf, VfsError> {
        let off = 12 + idx * 12;
        let ee_block = le32(buf, off);
        let raw_len = le16(buf, off + 4);
        let (unwritten, ee_len) = if raw_len > 32768 {
            (true, raw_len - 32768)
        } else {
            (false, raw_len)
        };
        if ee_len == 0 {
            return Err(VfsError::Corrupt("ext4 zero-length extent leaf"));
        }
        let start_hi = le16(buf, off + 6) as u64;
        let start_lo = le32(buf, off + 8) as u64;
        Ok(ExtentLeaf {
            ee_block,
            ee_len,
            unwritten,
            ee_start: start_lo | (start_hi << 32),
        })
    }

    pub(super) fn write_extent_leaf(buf: &mut [u8], idx: usize, leaf: ExtentLeaf) {
        let off = 12 + idx * 12;
        put_le32(buf, off, leaf.ee_block);
        put_le16(buf, off + 4, leaf.raw_len());
        put_le16(buf, off + 6, ((leaf.ee_start >> 32) & 0xFFFF) as u16);
        put_le32(buf, off + 8, (leaf.ee_start & 0xFFFF_FFFF) as u32);
    }

    pub(super) fn read_extent_idx(buf: &[u8], idx: usize) -> ExtentIdx {
        let off = 12 + idx * 12;
        let ei_block = le32(buf, off);
        let leaf_lo = le32(buf, off + 4) as u64;
        let leaf_hi = le16(buf, off + 8) as u64;
        ExtentIdx {
            ei_block,
            ei_leaf: leaf_lo | (leaf_hi << 32),
        }
    }

    pub(super) fn write_extent_idx(buf: &mut [u8], idx: usize, eidx: ExtentIdx) {
        let off = 12 + idx * 12;
        put_le32(buf, off, eidx.ei_block);
        put_le32(buf, off + 4, (eidx.ei_leaf & 0xFFFF_FFFF) as u32);
        put_le16(buf, off + 8, ((eidx.ei_leaf >> 32) & 0xFFFF) as u16);
        put_le16(buf, off + 10, 0);
    }

    /// 校验单个 Extent 节点内部条目的键有序性、无重叠性与物理块范围合法性（严禁落入块 0/超级块/BGDT 区间）。
    pub(super) fn validate_extent_node(
        &self,
        node: &[u8],
        expected_depth: Option<u16>,
    ) -> Result<(u16, u16, u16), VfsError> {
        let (entries, max_entries, depth) = Self::parse_extent_header(node, expected_depth)?;
        let max_blk = self.sb.blocks_count as u64;
        let min_blk = 1u64
            .checked_add(self.sb.bgdt_blocks)
            .ok_or(VfsError::Corrupt("ext4 bgdt end overflow"))?;
        if depth == 0 {
            let mut prev_end: Option<u64> = None;
            for i in 0..entries as usize {
                let leaf = Self::read_extent_leaf(node, i)?;
                let end_logical = (leaf.ee_block as u64)
                    .checked_add(leaf.ee_len as u64)
                    .ok_or(VfsError::Corrupt("ext4 extent logical overflow"))?;
                if end_logical > (u32::MAX as u64) + 1 {
                    return Err(VfsError::Corrupt("ext4 extent logical end > u32::MAX+1"));
                }
                if let Some(pe) = prev_end
                    && (leaf.ee_block as u64) < pe
                {
                    return Err(VfsError::Corrupt("ext4 extent leaves unsorted or overlapping"));
                }
                let end_phys = leaf
                    .ee_start
                    .checked_add(leaf.ee_len as u64)
                    .ok_or(VfsError::Corrupt("ext4 extent physical overflow"))?;
                if leaf.ee_start < min_blk || end_phys > max_blk {
                    return Err(VfsError::Corrupt("ext4 extent physical span out of bounds"));
                }
                prev_end = Some(end_logical);
            }
        } else {
            let mut prev_key: Option<u32> = None;
            for i in 0..entries as usize {
                let eidx = Self::read_extent_idx(node, i);
                if let Some(pk) = prev_key
                    && eidx.ei_block <= pk
                {
                    return Err(VfsError::Corrupt("ext4 extent index keys not strictly increasing"));
                }
                if eidx.ei_leaf < min_blk || eidx.ei_leaf >= max_blk {
                    return Err(VfsError::Corrupt("ext4 extent child block out of bounds"));
                }
                prev_key = Some(eidx.ei_block);
            }
        }
        Ok((entries, max_entries, depth))
    }

    /// 预检整棵 Extent 树结构合法性（用于 `unlink` 删除目录项前的完整预检）。
    pub(super) fn validate_extent_tree(&self, inode: &RawInode) -> Result<(), VfsError> {
        if !inode.uses_extents() {
            return Err(VfsError::Unsupported);
        }
        let mut budget = EXT4_MAX_EXTENT_VISITS;
        self.validate_extent_subtree(&inode.block, None, &mut budget)
    }

    pub(super) fn validate_extent_subtree(
        &self,
        node: &[u8],
        expected_depth: Option<u16>,
        budget: &mut usize,
    ) -> Result<(), VfsError> {
        if *budget == 0 {
            return Err(VfsError::Corrupt("ext4 extent traversal budget exceeded"));
        }
        *budget -= 1;
        let (entries, _, depth) = self.validate_extent_node(node, expected_depth)?;
        if depth > 0 {
            for i in 0..entries as usize {
                let eidx = Self::read_extent_idx(node, i);
                let mut child = vec![0u8; BLOCK_SIZE_4K];
                self.read_block(eidx.ei_leaf, &mut child)?;
                self.validate_extent_subtree(&child, Some(depth - 1), budget)?;
            }
        }
        Ok(())
    }

    /// 将文件逻辑块号映射为磁盘物理块号及未写入标记（支持任意合法深度 Extent Tree 及只读间接块回退）。
    pub(super) fn map_logical_block(
        &self,
        inode: &RawInode,
        logical: u32,
    ) -> Result<Option<MappedBlock>, VfsError> {
        if inode.uses_extents() {
            let mut budget = EXT4_MAX_EXTENT_VISITS;
            self.extent_lookup_in_node(&inode.block, logical, None, &mut budget)
        } else {
            self.indirect_map_block(inode, logical)
        }
    }

    pub(super) fn extent_lookup_in_node(
        &self,
        node: &[u8],
        logical: u32,
        expected_depth: Option<u16>,
        budget: &mut usize,
    ) -> Result<Option<MappedBlock>, VfsError> {
        if *budget == 0 {
            return Err(VfsError::Corrupt("ext4 extent lookup budget exceeded"));
        }
        *budget -= 1;
        let (entries, _, depth) = self.validate_extent_node(node, expected_depth)?;
        if entries == 0 {
            return Ok(None);
        }
        if depth == 0 {
            for i in 0..entries as usize {
                let leaf = Self::read_extent_leaf(node, i)?;
                if (logical as u64) >= (leaf.ee_block as u64)
                    && (logical as u64) < leaf.end_logical()
                {
                    return Ok(Some(MappedBlock {
                        phys_blk: leaf.ee_start + (logical - leaf.ee_block) as u64,
                        unwritten: leaf.unwritten,
                    }));
                }
            }
            Ok(None)
        } else {
            let mut chosen: Option<ExtentIdx> = None;
            for i in 0..entries as usize {
                let eidx = Self::read_extent_idx(node, i);
                if eidx.ei_block <= logical {
                    chosen = Some(eidx);
                } else {
                    break;
                }
            }
            let Some(eidx) = chosen else {
                return Ok(None);
            };
            let mut child_buf = vec![0u8; BLOCK_SIZE_4K];
            self.read_block(eidx.ei_leaf, &mut child_buf)?;
            self.extent_lookup_in_node(&child_buf, logical, Some(depth - 1), budget)
        }
    }

    /// 兼容传统非 extent 只读 Inode 的直接/一级间接块映射。
    pub(super) fn indirect_map_block(
        &self,
        inode: &RawInode,
        logical: u32,
    ) -> Result<Option<MappedBlock>, VfsError> {
        if logical < 12 {
            let p = le32(&inode.block, (logical as usize) * 4) as u64;
            if p == 0 {
                return Ok(None);
            }
            if p >= self.sb.blocks_count as u64 {
                return Err(VfsError::Corrupt("ext4 direct block out of bounds"));
            }
            return Ok(Some(MappedBlock {
                phys_blk: p,
                unwritten: false,
            }));
        }
        let ptrs_per_block = self.sb.block_size / 4;
        let idx1 = logical - 12;
        if idx1 < ptrs_per_block {
            let ind_blk = le32(&inode.block, 12 * 4) as u64;
            if ind_blk == 0 {
                return Ok(None);
            }
            if ind_blk >= self.sb.blocks_count as u64 {
                return Err(VfsError::Corrupt("ext4 indirect block out of bounds"));
            }
            let mut buf = vec![0u8; BLOCK_SIZE_4K];
            self.read_block(ind_blk, &mut buf)?;
            let p = le32(&buf, (idx1 as usize) * 4) as u64;
            if p == 0 {
                return Ok(None);
            }
            if p >= self.sb.blocks_count as u64 {
                return Err(VfsError::Corrupt("ext4 indirect target out of bounds"));
            }
            return Ok(Some(MappedBlock {
                phys_blk: p,
                unwritten: false,
            }));
        }
        Err(VfsError::Unsupported)
    }

    /// 将有序叶子切片合并相邻且状态一致（均已初始化且连续）的区间。
    pub(super) fn coalesce_leaves(mut leaves: Vec<ExtentLeaf>) -> Vec<ExtentLeaf> {
        leaves.sort_by_key(|l| l.ee_block);
        let mut out: Vec<ExtentLeaf> = Vec::with_capacity(leaves.len());
        for leaf in leaves {
            if let Some(prev) = out.last_mut() {
                let max_len = if prev.unwritten { 32767u16 } else { 32768u16 };
                if prev.unwritten == leaf.unwritten
                    && prev.end_logical() == leaf.ee_block as u64
                    && prev.ee_start + (prev.ee_len as u64) == leaf.ee_start
                    && (prev.ee_len as u32) + (leaf.ee_len as u32) <= max_len as u32
                {
                    prev.ee_len += leaf.ee_len;
                    continue;
                }
            }
            out.push(leaf);
        }
        out
    }

    /// 将叶子列表写入指定缓冲区（inode 根或 4K 外部叶块）。
    pub(super) fn write_leaf_node_buf(buf: &mut [u8], max_entries: u16, leaves: &[ExtentLeaf]) {
        buf.fill(0);
        put_le16(buf, 0, EXT4_EXT_MAGIC);
        put_le16(buf, 2, leaves.len() as u16);
        put_le16(buf, 4, max_entries);
        put_le16(buf, 6, 0);
        put_le32(buf, 8, 0);
        for (i, &l) in leaves.iter().enumerate() {
            Self::write_extent_leaf(buf, i, l);
        }
    }

    /// 将索引列表写入指定缓冲区（inode 根或 4K 外部索引块）。
    pub(super) fn write_idx_node_buf(buf: &mut [u8], depth: u16, max_entries: u16, idxs: &[ExtentIdx]) {
        buf.fill(0);
        put_le16(buf, 0, EXT4_EXT_MAGIC);
        put_le16(buf, 2, idxs.len() as u16);
        put_le16(buf, 4, max_entries);
        put_le16(buf, 6, depth);
        put_le32(buf, 8, 0);
        for (i, &x) in idxs.iter().enumerate() {
            Self::write_extent_idx(buf, i, x);
        }
    }

    /// 将已排序的叶子条目（支持插入新区间或替换未写入区间）安全写入 Extent Tree；
    /// 当目标叶子满载时执行严格有序两段不交对称分裂（支持 depth 0 -> depth 1 -> depth 2 升级）。
    pub(super) fn extent_upsert_leaf(
        &mut self,
        inode: &mut RawInode,
        new_leaf: ExtentLeaf,
        convert_unwritten_at: Option<u32>,
    ) -> Result<(), VfsError> {
        if !inode.uses_extents() {
            return Err(VfsError::Unsupported);
        }
        let (_, _, root_depth) = self.validate_extent_node(&inode.block, None)?;

        let ext_max = ((BLOCK_SIZE_4K - 12) / 12) as u16; // 340

        // 递归更新子树：返回 `Ok(Some(split_right_idx))` 表示子节点发生分裂并向父层上推右兄弟索引
        enum UpsertOutcome {
            Done { new_min: u32 },
            Split { left_min: u32, right_idx: ExtentIdx },
        }

        // 先处理 depth == 0（内联根）
        if root_depth == 0 {
            let (entries, max_entries, _) = self.validate_extent_node(&inode.block, Some(0))?;
            let mut leaves = Vec::with_capacity(entries as usize + 3);
            for i in 0..entries as usize {
                let l = Self::read_extent_leaf(&inode.block, i)?;
                Self::push_transformed_leaf(&mut leaves, l, convert_unwritten_at);
            }
            if convert_unwritten_at.is_none() {
                leaves.push(new_leaf);
            }
            let merged = Self::coalesce_leaves(leaves);
            if merged.len() <= max_entries as usize {
                Self::write_leaf_node_buf(&mut inode.block, max_entries, &merged);
                return Ok(());
            }
            // 内联根超过 4 项：分配外部叶子块，将根升级为 depth = 1（若 merged 超过 ext_max 仍可继续分裂）
            let leaf_blk = self.alloc_block(true)?;
            let mut leaf_buf = vec![0u8; BLOCK_SIZE_4K];
            if merged.len() <= ext_max as usize {
                Self::write_leaf_node_buf(&mut leaf_buf, ext_max, &merged);
                self.write_meta_block(leaf_blk, &leaf_buf)?;
                Self::write_idx_node_buf(
                    &mut inode.block,
                    1,
                    4,
                    &[ExtentIdx {
                        ei_block: merged[0].ee_block,
                        ei_leaf: leaf_blk,
                    }],
                );
                inode.blocks_512 = inode
                    .blocks_512
                    .checked_add(8)
                    .ok_or(VfsError::NoSpace)?;
                return Ok(());
            } else {
                // 极端情况下直接分裂为两个外部叶块
                let right_blk = match self.alloc_block(true) {
                    Ok(b) => b,
                    Err(e) => {
                        let _ = self.free_block(leaf_blk);
                        return Err(e);
                    }
                };
                let mid = merged.len() / 2;
                Self::write_leaf_node_buf(&mut leaf_buf, ext_max, &merged[..mid]);
                self.write_meta_block(leaf_blk, &leaf_buf)?;
                let mut right_buf = vec![0u8; BLOCK_SIZE_4K];
                Self::write_leaf_node_buf(&mut right_buf, ext_max, &merged[mid..]);
                self.write_meta_block(right_blk, &right_buf)?;
                Self::write_idx_node_buf(
                    &mut inode.block,
                    1,
                    4,
                    &[
                        ExtentIdx {
                            ei_block: merged[0].ee_block,
                            ei_leaf: leaf_blk,
                        },
                        ExtentIdx {
                            ei_block: merged[mid].ee_block,
                            ei_leaf: right_blk,
                        },
                    ],
                );
                inode.blocks_512 = inode
                    .blocks_512
                    .checked_add(16)
                    .ok_or(VfsError::NoSpace)?;
                return Ok(());
            }
        }

        // depth >= 1：沿索引树定位到目标叶子并自底向上传播对称分裂
        let key_logical = convert_unwritten_at.unwrap_or(new_leaf.ee_block);

        fn upsert_in_external_node(
            fs: &mut Ext4Inner,
            inode: &mut RawInode,
            node_blk: u64,
            expected_depth: u16,
            key_logical: u32,
            new_leaf: ExtentLeaf,
            convert_unwritten_at: Option<u32>,
        ) -> Result<UpsertOutcome, VfsError> {
            let ext_max = ((BLOCK_SIZE_4K - 12) / 12) as u16;
            let mut buf = vec![0u8; BLOCK_SIZE_4K];
            fs.read_block(node_blk, &mut buf)?;
            let (entries, max_entries, depth) =
                fs.validate_extent_node(&buf, Some(expected_depth))?;

            if depth == 0 {
                let mut leaves = Vec::with_capacity(entries as usize + 3);
                for i in 0..entries as usize {
                    let l = Ext4Inner::read_extent_leaf(&buf, i)?;
                    Ext4Inner::push_transformed_leaf(&mut leaves, l, convert_unwritten_at);
                }
                if convert_unwritten_at.is_none() {
                    leaves.push(new_leaf);
                }
                let merged = Ext4Inner::coalesce_leaves(leaves);
                if merged.len() <= max_entries as usize {
                    Ext4Inner::write_leaf_node_buf(&mut buf, max_entries, &merged);
                    fs.write_meta_block(node_blk, &buf)?;
                    return Ok(UpsertOutcome::Done {
                        new_min: merged[0].ee_block,
                    });
                }
                // 满叶对称分裂：严格按排序中点切分为互不相交的左/右两半（彻底修复内部空洞分裂丢后缀 Bug）
                let mid = merged.len() / 2;
                let left = &merged[..mid];
                let right = &merged[mid..];
                let right_blk = fs.alloc_block(true)?;
                Ext4Inner::write_leaf_node_buf(&mut buf, max_entries, left);
                fs.write_meta_block(node_blk, &buf)?;
                let mut right_buf = vec![0u8; BLOCK_SIZE_4K];
                Ext4Inner::write_leaf_node_buf(&mut right_buf, ext_max, right);
                fs.write_meta_block(right_blk, &right_buf)?;
                inode.blocks_512 = inode
                    .blocks_512
                    .checked_add(8)
                    .ok_or(VfsError::NoSpace)?;
                return Ok(UpsertOutcome::Split {
                    left_min: left[0].ee_block,
                    right_idx: ExtentIdx {
                        ei_block: right[0].ee_block,
                        ei_leaf: right_blk,
                    },
                });
            }

            // 内部索引节点（depth >= 1）
            if entries == 0 {
                return Err(VfsError::Corrupt("ext4 empty internal extent node"));
            }
            let mut idxs = Vec::with_capacity(entries as usize + 1);
            let mut chosen = 0usize;
            for i in 0..entries as usize {
                let x = Ext4Inner::read_extent_idx(&buf, i);
                if x.ei_block <= key_logical {
                    chosen = i;
                }
                idxs.push(x);
            }

            let child_blk = idxs[chosen].ei_leaf;
            match upsert_in_external_node(
                fs,
                inode,
                child_blk,
                depth - 1,
                key_logical,
                new_leaf,
                convert_unwritten_at,
            )? {
                UpsertOutcome::Done { new_min } => {
                    if idxs[chosen].ei_block != new_min {
                        idxs[chosen].ei_block = new_min;
                        Ext4Inner::write_idx_node_buf(&mut buf, depth, max_entries, &idxs);
                        fs.write_meta_block(node_blk, &buf)?;
                    }
                    Ok(UpsertOutcome::Done {
                        new_min: idxs[0].ei_block,
                    })
                }
                UpsertOutcome::Split {
                    left_min,
                    right_idx,
                } => {
                    idxs[chosen].ei_block = left_min;
                    idxs.push(right_idx);
                    idxs.sort_by_key(|x| x.ei_block);
                    if idxs.len() <= max_entries as usize {
                        Ext4Inner::write_idx_node_buf(&mut buf, depth, max_entries, &idxs);
                        fs.write_meta_block(node_blk, &buf)?;
                        Ok(UpsertOutcome::Done {
                            new_min: idxs[0].ei_block,
                        })
                    } else {
                        let mid = idxs.len() / 2;
                        let right_blk = fs.alloc_block(true)?;
                        Ext4Inner::write_idx_node_buf(&mut buf, depth, max_entries, &idxs[..mid]);
                        fs.write_meta_block(node_blk, &buf)?;
                        let mut right_buf = vec![0u8; BLOCK_SIZE_4K];
                        Ext4Inner::write_idx_node_buf(
                            &mut right_buf,
                            depth,
                            ext_max,
                            &idxs[mid..],
                        );
                        fs.write_meta_block(right_blk, &right_buf)?;
                        inode.blocks_512 = inode
                            .blocks_512
                            .checked_add(8)
                            .ok_or(VfsError::NoSpace)?;
                        Ok(UpsertOutcome::Split {
                            left_min: idxs[0].ei_block,
                            right_idx: ExtentIdx {
                                ei_block: idxs[mid].ei_block,
                                ei_leaf: right_blk,
                            },
                        })
                    }
                }
            }
        }

        // 从 Inode 根索引节点（depth >= 1）向下递归
        let (root_entries, root_max, _) = self.validate_extent_node(&inode.block, Some(root_depth))?;
        if root_entries == 0 {
            return Err(VfsError::Corrupt("ext4 empty extent root index"));
        }
        let mut root_idxs = Vec::with_capacity(root_entries as usize + 1);
        let mut chosen = 0usize;
        for i in 0..root_entries as usize {
            let x = Self::read_extent_idx(&inode.block, i);
            if x.ei_block <= key_logical {
                chosen = i;
            }
            root_idxs.push(x);
        }
        let child_blk = root_idxs[chosen].ei_leaf;
        match upsert_in_external_node(
            self,
            inode,
            child_blk,
            root_depth - 1,
            key_logical,
            new_leaf,
            convert_unwritten_at,
        )? {
            UpsertOutcome::Done { new_min } => {
                if root_idxs[chosen].ei_block != new_min {
                    root_idxs[chosen].ei_block = new_min;
                    Self::write_idx_node_buf(&mut inode.block, root_depth, root_max, &root_idxs);
                }
                Ok(())
            }
            UpsertOutcome::Split {
                left_min,
                right_idx,
            } => {
                root_idxs[chosen].ei_block = left_min;
                root_idxs.push(right_idx);
                root_idxs.sort_by_key(|x| x.ei_block);
                if root_idxs.len() <= root_max as usize {
                    Self::write_idx_node_buf(&mut inode.block, root_depth, root_max, &root_idxs);
                    Ok(())
                } else {
                    // 根索引 4 项已满：将根升级一层（depth -> depth + 1）
                    if root_depth >= EXT4_MAX_EXTENT_DEPTH {
                        return Err(VfsError::NoSpace);
                    }
                    let new_idx_blk = self.alloc_block(true)?;
                    let mut idx_buf = vec![0u8; BLOCK_SIZE_4K];
                    Self::write_idx_node_buf(&mut idx_buf, root_depth, ext_max, &root_idxs);
                    self.write_meta_block(new_idx_blk, &idx_buf)?;
                    Self::write_idx_node_buf(
                        &mut inode.block,
                        root_depth + 1,
                        root_max,
                        &[ExtentIdx {
                            ei_block: root_idxs[0].ei_block,
                            ei_leaf: new_idx_blk,
                        }],
                    );
                    inode.blocks_512 = inode
                        .blocks_512
                        .checked_add(8)
                        .ok_or(VfsError::NoSpace)?;
                    Ok(())
                }
            }
        }
    }

    /// 辅助：若 `convert_unwritten_at == Some(lblk)` 且 `leaf` 覆盖该未写入块，则将其切分为 1..=3 段并转为已初始化。
    pub(super) fn push_transformed_leaf(
        out: &mut Vec<ExtentLeaf>,
        leaf: ExtentLeaf,
        convert_unwritten_at: Option<u32>,
    ) {
        if let Some(target) = convert_unwritten_at
            && leaf.unwritten
            && (target as u64) >= (leaf.ee_block as u64)
            && (target as u64) < leaf.end_logical()
        {
            let before_len = (target - leaf.ee_block) as u16;
            let after_len = leaf.ee_len - before_len - 1;
            if before_len > 0 {
                out.push(ExtentLeaf {
                    ee_block: leaf.ee_block,
                    ee_len: before_len,
                    unwritten: true,
                    ee_start: leaf.ee_start,
                });
            }
            out.push(ExtentLeaf {
                ee_block: target,
                ee_len: 1,
                unwritten: false,
                ee_start: leaf.ee_start + before_len as u64,
            });
            if after_len > 0 {
                out.push(ExtentLeaf {
                    ee_block: target + 1,
                    ee_len: after_len,
                    unwritten: true,
                    ee_start: leaf.ee_start + (before_len as u64) + 1,
                });
            }
        } else {
            out.push(leaf);
        }
    }

    /// 为 Inode 插入一个已初始化的物理块映射（计入 `i_blocks`）。
    pub(super) fn extent_insert_block(
        &mut self,
        inode: &mut RawInode,
        logical: u32,
        phys_blk: u64,
    ) -> Result<(), VfsError> {
        let leaf = ExtentLeaf {
            ee_block: logical,
            ee_len: 1,
            unwritten: false,
            ee_start: phys_blk,
        };
        self.extent_upsert_leaf(inode, leaf, None)?;
        inode.blocks_512 = inode
            .blocks_512
            .checked_add(8)
            .ok_or(VfsError::NoSpace)?;
        Ok(())
    }

    /// 将覆盖 `logical` 的未写入区间转换为已初始化（不增加数据块占用，仅在分裂产生外部树块时计树块）。
    pub(super) fn extent_convert_unwritten(
        &mut self,
        inode: &mut RawInode,
        logical: u32,
        phys_blk: u64,
    ) -> Result<(), VfsError> {
        let dummy = ExtentLeaf {
            ee_block: logical,
            ee_len: 1,
            unwritten: false,
            ee_start: phys_blk,
        };
        self.extent_upsert_leaf(inode, dummy, Some(logical))
    }

    /// 原地截断 Extent Tree：仅修剪与释放 `logical >= first_free_lblk` 的数据块与空外部树节点（零全文件缓冲）。
    pub(super) fn extent_truncate_from(
        &mut self,
        inode: &mut RawInode,
        first_free_lblk: u32,
    ) -> Result<(), VfsError> {
        if !inode.uses_extents() {
            return Err(VfsError::Unsupported);
        }
        if first_free_lblk == 0 {
            return self.extent_free_all(inode);
        }

        let mut budget = EXT4_MAX_EXTENT_VISITS;

        fn prune_node(
            fs: &mut Ext4Inner,
            inode: &mut RawInode,
            node_buf: &mut [u8],
            expected_depth: Option<u16>,
            first_free_lblk: u32,
            budget: &mut usize,
        ) -> Result<(bool /*changed*/, bool /*empty*/), VfsError> {
            if *budget == 0 {
                return Err(VfsError::Corrupt("ext4 truncate traversal budget exceeded"));
            }
            *budget -= 1;
            let (entries, max_entries, depth) = fs.validate_extent_node(node_buf, expected_depth)?;
            if entries == 0 {
                return Ok((false, true));
            }
            if depth == 0 {
                let mut kept: Vec<ExtentLeaf> = Vec::with_capacity(entries as usize);
                let mut changed = false;
                for i in 0..entries as usize {
                    let mut leaf = Ext4Inner::read_extent_leaf(node_buf, i)?;
                    if (leaf.ee_block as u64) >= (first_free_lblk as u64) {
                        for k in 0..leaf.ee_len as u64 {
                            fs.free_block(leaf.ee_start + k)?;
                        }
                        inode.blocks_512 = inode
                            .blocks_512
                            .saturating_sub((leaf.ee_len as u32) * 8);
                        changed = true;
                    } else if leaf.end_logical() > (first_free_lblk as u64) {
                        let keep_len = (first_free_lblk - leaf.ee_block) as u16;
                        let drop_len = leaf.ee_len - keep_len;
                        for k in 0..drop_len as u64 {
                            fs.free_block(leaf.ee_start + (keep_len as u64) + k)?;
                        }
                        inode.blocks_512 = inode
                            .blocks_512
                            .saturating_sub((drop_len as u32) * 8);
                        leaf.ee_len = keep_len;
                        kept.push(leaf);
                        changed = true;
                    } else {
                        kept.push(leaf);
                    }
                }
                if changed {
                    Ext4Inner::write_leaf_node_buf(node_buf, max_entries, &kept);
                }
                Ok((changed, kept.is_empty()))
            } else {
                let mut kept: Vec<ExtentIdx> = Vec::with_capacity(entries as usize);
                let mut changed = false;
                for i in 0..entries as usize {
                    let eidx = Ext4Inner::read_extent_idx(node_buf, i);
                    // 仅当该子树可能包含 >= first_free_lblk 的条目时才进入（如果下一个兄弟 <= first_free_lblk 则当前子树全保留）
                    let next_starts_before_cut = if i + 1 < entries as usize {
                        let next_idx = Ext4Inner::read_extent_idx(node_buf, i + 1);
                        next_idx.ei_block <= first_free_lblk
                    } else {
                        false
                    };
                    if next_starts_before_cut {
                        kept.push(eidx);
                        continue;
                    }
                    let mut child_buf = vec![0u8; BLOCK_SIZE_4K];
                    fs.read_block(eidx.ei_leaf, &mut child_buf)?;
                    let (child_changed, child_empty) = prune_node(
                        fs,
                        inode,
                        &mut child_buf,
                        Some(depth - 1),
                        first_free_lblk,
                        budget,
                    )?;
                    if child_empty {
                        fs.free_block(eidx.ei_leaf)?;
                        inode.blocks_512 = inode.blocks_512.saturating_sub(8);
                        changed = true;
                    } else {
                        if child_changed {
                            fs.write_meta_block(eidx.ei_leaf, &child_buf)?;
                        }
                        kept.push(eidx);
                    }
                }
                if changed {
                    Ext4Inner::write_idx_node_buf(node_buf, depth, max_entries, &kept);
                }
                Ok((changed, kept.is_empty()))
            }
        }

        let mut root_copy = inode.block;
        let (changed, empty) = prune_node(
            self,
            inode,
            &mut root_copy,
            None,
            first_free_lblk,
            &mut budget,
        )?;
        if empty {
            Self::init_empty_extent_root(inode);
            inode.blocks_512 = 0;
        } else if changed {
            inode.block = root_copy;
        }
        Ok(())
    }

    /// 递归收集并释放 Inode 的全部数据块与外部 Extent 树节点块（用于 truncate(0) / unlink）。
    pub(super) fn extent_free_all(&mut self, inode: &mut RawInode) -> Result<(), VfsError> {
        if !inode.uses_extents() {
            return Err(VfsError::Unsupported);
        }
        let mut data_blocks = Vec::new();
        let mut tree_blocks = Vec::new();
        let mut budget = EXT4_MAX_EXTENT_VISITS;
        self.collect_extent_blocks(&inode.block, None, &mut budget, &mut data_blocks, &mut tree_blocks)?;
        for blk in data_blocks {
            self.free_block(blk)?;
        }
        for blk in tree_blocks {
            self.free_block(blk)?;
        }
        Self::init_empty_extent_root(inode);
        inode.blocks_512 = 0;
        Ok(())
    }

    pub(super) fn collect_extent_blocks(
        &self,
        node: &[u8],
        expected_depth: Option<u16>,
        budget: &mut usize,
        data_blocks: &mut Vec<u64>,
        tree_blocks: &mut Vec<u64>,
    ) -> Result<(), VfsError> {
        if *budget == 0 {
            return Err(VfsError::Corrupt("ext4 extent collect budget exceeded"));
        }
        *budget -= 1;
        let (entries, _, depth) = self.validate_extent_node(node, expected_depth)?;
        if depth == 0 {
            for i in 0..entries as usize {
                let leaf = Self::read_extent_leaf(node, i)?;
                for k in 0..leaf.ee_len as u64 {
                    data_blocks.push(leaf.ee_start + k);
                }
            }
        } else {
            for i in 0..entries as usize {
                let eidx = Self::read_extent_idx(node, i);
                let mut child = vec![0u8; BLOCK_SIZE_4K];
                self.read_block(eidx.ei_leaf, &mut child)?;
                self.collect_extent_blocks(
                    &child,
                    Some(depth - 1),
                    budget,
                    data_blocks,
                    tree_blocks,
                )?;
                tree_blocks.push(eidx.ei_leaf);
            }
        }
        Ok(())
    }

}
