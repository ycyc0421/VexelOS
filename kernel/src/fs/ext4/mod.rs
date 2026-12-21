//! 标准 Linux `ext4` 读写文件系统驱动（含 Extent Tree、未写入区间、原地截断与严格 JBD2 WAL/恢复）。
//!
//! 遵循 Linux `ext4` 受控特性子集（经宿主机 `mkfs.ext4` 与 `e2fsck -fn` 双向零错误互验）：
//! - **严格 RW 特性白名单**：4096B 块大小、128/256B Inode、必选 `EXTENTS`+`FILETYPE`；
//!   拒绝未支持的 incompat 特性（如 `64bit`/`inline_data`/`encrypt`），对 `metadata_csum`/
//!   `dir_index`(HTree)/未初始化位图拒绝 RW（仅在日志干净时以只读挂载，脏日志则拒绝挂载且绝不修改 `s_start`）；
//! - **受检几何与 48-bit 算术**：校验设备容量、块组数、位图容量、Inode 表落点与保留块，
//!   释放块前以 `u64` 范围与元数据保护区校验杜绝截断误释放；
//! - **Extent Tree 加固**：约束 `eh_max` 不超过物理槽位（Inode 4 / 外部块 340）、校验 `child.depth == parent.depth - 1`、
//!   键有序无重叠、物理块范围与严格遍历预算；完整处理未写入区间（`ee_len > 32768` 读零/写零转已初始化）、
//!   满叶内部空洞对称分裂（严格两段不交键域，支持 depth 0 -> 1 -> 2）与原地截断回收；
//! - **严格 JBD2 WAL 持久化顺序**：事务内所有脏元数据页均在 `page_cache` 钉扎防止淘汰提前写回主页，
//!   先刷 `data=ordered` 数据块 -> 写多描述符/日志数据块+刷盘 -> 写提交块+刷盘 -> 置 `s_start`+刷盘
//!   -> 解钉并写回主页+刷盘 -> 推进 `s_sequence` 并清零 `s_start`+刷盘；
//! - **双阶段 JBD2 崩溃重放**：先完整扫描校验全部已提交事务与 `REVOKE` 撤销块（支持多描述符），
//!   校验通过后再安装重放块并刷盘，最后才清理 `s_start`。


mod crash_bench;
mod extent;
mod jbd2;
mod layout;
mod ops;

#[cfg(feature = "qemu-test")]
pub use jbd2::verify_tx_guard_and_checkpoint_safety;
#[allow(unused_imports)]
pub use layout::{CrashBenchReport, Jbd2Info, JournalDemoReport};

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use crate::drivers::block::{BLOCK_SIZE_4K, BlockDevice, SECTORS_PER_4K};
use crate::fs::page_cache;
use crate::fs::vfs::VfsError;
use crate::sync::{IrqSpinLock, TaskMutex};

#[cfg(feature = "qemu-test")]
use layout::ExtentLeaf;
use layout::{
    EXT4_BG_BLOCK_UNINIT, EXT4_BG_INODE_UNINIT, EXT4_COMPAT_DIR_INDEX, EXT4_COMPAT_ORPHAN_FILE,
    EXT4_INCOMPAT_EXTENTS, EXT4_INCOMPAT_FILETYPE, EXT4_INCOMPAT_MOUNT_ALLOW,
    EXT4_INCOMPAT_RECOVER, EXT4_MAX_GROUP_COUNT, EXT4_RO_COMPAT_RW_ALLOW, EXT4_SUPER_MAGIC,
    EXT4_SUPER_OFFSET, Ext4Inner, GroupDesc, RawInode, S_IFMT, S_IFREG, Superblock, le16, le32,
    put_le16, put_le32,
};

impl Ext4Inner {
    pub(super) fn read_block(&self, blk: u64, out: &mut [u8]) -> Result<(), VfsError> {
        page_cache::read_block(self.dev_id, &self.dev, blk, out).map_err(VfsError::from)
    }

    pub(super) fn write_data_block(&mut self, blk: u64, data: &[u8]) -> Result<(), VfsError> {
        if self.is_protected_metadata_block(blk) {
            return Err(VfsError::Corrupt(
                "ext4 refused data write to protected metadata block",
            ));
        }
        page_cache::write_block(self.dev_id, &self.dev, blk, data).map_err(VfsError::from)?;
        if !self.tx_data_blocks.contains(&blk) {
            self.tx_data_blocks.push(blk);
        }
        Ok(())
    }

    /// 写入元数据块并施加页缓存 WAL 钉扎（确保事务提交前主页永不提前落盘）。
    pub(super) fn write_meta_block(&mut self, blk: u64, data: &[u8]) -> Result<(), VfsError> {
        page_cache::write_block_pinned(self.dev_id, &self.dev, blk, data)
            .map_err(VfsError::from)?;
        if !self.tx_meta_blocks.contains(&blk) {
            self.tx_meta_blocks.push(blk);
        }
        Ok(())
    }

    pub(super) fn read_bytes(&self, offset: u64, buf: &mut [u8]) -> Result<(), VfsError> {
        page_cache::read_bytes(self.dev_id, &self.dev, offset, buf).map_err(VfsError::from)
    }

    /// 按字节偏移写入元数据并对涉及的 4 KiB 块施加页缓存 WAL 钉扎。
    pub(super) fn write_meta_bytes(&mut self, offset: u64, data: &[u8]) -> Result<(), VfsError> {
        let touched = page_cache::write_bytes_pinned(self.dev_id, &self.dev, offset, data)
            .map_err(VfsError::from)?;
        for blk in touched {
            if !self.tx_meta_blocks.contains(&blk) {
                self.tx_meta_blocks.push(blk);
            }
        }
        Ok(())
    }


    pub(super) fn parse_superblock(dev_id: u32, dev: &Arc<dyn BlockDevice>) -> Result<Superblock, VfsError> {
        let dev_blocks = dev.sector_count() / SECTORS_PER_4K;
        if dev_blocks < 2 {
            return Err(VfsError::Corrupt("ext4 device smaller than 2 blocks"));
        }

        let mut raw = vec![0u8; 1024];
        page_cache::read_bytes(dev_id, dev, EXT4_SUPER_OFFSET, &mut raw)?;
        let magic = le16(&raw, 0x38);
        if magic != EXT4_SUPER_MAGIC {
            return Err(VfsError::Corrupt("ext4 superblock magic mismatch"));
        }
        let log_block_size = le32(&raw, 0x18);
        if log_block_size > 6 {
            return Err(VfsError::Corrupt("ext4 invalid log_block_size"));
        }
        let block_size = 1024u32
            .checked_shl(log_block_size)
            .ok_or(VfsError::Corrupt("ext4 invalid log_block_size"))?;
        if block_size != BLOCK_SIZE_4K as u32 {
            return Err(VfsError::Unsupported);
        }

        let inodes_count = le32(&raw, 0x00);
        let blocks_count = le32(&raw, 0x04);
        let r_blocks_count = le32(&raw, 0x08);
        let free_blocks_count = le32(&raw, 0x0C);
        let free_inodes_count = le32(&raw, 0x10);
        let first_data_block = le32(&raw, 0x14);
        let blocks_per_group = le32(&raw, 0x20);
        let inodes_per_group = le32(&raw, 0x28);
        let rev_level = le32(&raw, 0x4C);
        let first_ino = if rev_level >= 1 { le32(&raw, 0x54) } else { 11 };
        let inode_size = if rev_level >= 1 { le16(&raw, 0x58) } else { 128 };
        let compat = le32(&raw, 0x5C);
        let incompat = le32(&raw, 0x60);
        let ro_compat = le32(&raw, 0x64);
        let journal_inum = le32(&raw, 0xE0);

        // 严格拒绝任何未支持的 incompat 特性（含 64bit/flex_bg/inline_data/encrypt/meta_bg 等）
        if (incompat & !EXT4_INCOMPAT_MOUNT_ALLOW) != 0 {
            return Err(VfsError::Unsupported);
        }

        // 4 KiB 块大小下 first_data_block 必为 0
        if first_data_block != 0 {
            return Err(VfsError::Corrupt("ext4 non-zero first_data_block for 4K fs"));
        }
        // 严格限制 Inode 大小与布局
        if inode_size != 128 && inode_size != 256 {
            return Err(VfsError::Unsupported);
        }
        let max_bits_per_block = block_size.checked_mul(8).ok_or(VfsError::Corrupt("ext4 overflow"))?;
        if blocks_count < 2
            || (blocks_count as u64) > dev_blocks
            || blocks_per_group == 0
            || blocks_per_group > max_bits_per_block
            || inodes_per_group == 0
            || inodes_per_group > max_bits_per_block
            || inodes_count == 0
            || first_ino < 11
            || first_ino > inodes_count
            || r_blocks_count > blocks_count
            || free_blocks_count > blocks_count
            || free_inodes_count > inodes_count
        {
            return Err(VfsError::Corrupt("ext4 invalid superblock geometry"));
        }

        let span = blocks_count
            .checked_sub(first_data_block)
            .ok_or(VfsError::Corrupt("ext4 blocks_count underflow"))?;
        let group_count = span.div_ceil(blocks_per_group);
        if group_count == 0 || group_count > EXT4_MAX_GROUP_COUNT {
            return Err(VfsError::Corrupt("ext4 group_count out of range"));
        }
        let max_inodes = group_count
            .checked_mul(inodes_per_group)
            .ok_or(VfsError::Corrupt("ext4 inode count overflow"))?;
        if inodes_count > max_inodes {
            return Err(VfsError::Corrupt("ext4 inodes_count exceeds group capacity"));
        }

        let desc_size: u16 = 32;
        let bgdt_bytes = (group_count as u64)
            .checked_mul(desc_size as u64)
            .ok_or(VfsError::Corrupt("ext4 bgdt size overflow"))?;
        let bgdt_blocks = bgdt_bytes.div_ceil(block_size as u64);
        let bgdt_end = 1u64
            .checked_add(bgdt_blocks)
            .ok_or(VfsError::Corrupt("ext4 bgdt end overflow"))?;
        if bgdt_end > blocks_count as u64 {
            return Err(VfsError::Corrupt("ext4 BGDT exceeds filesystem blocks"));
        }

        let itable_bytes = (inodes_per_group as u64)
            .checked_mul(inode_size as u64)
            .ok_or(VfsError::Corrupt("ext4 itable size overflow"))?;
        let itable_blocks_per_group = itable_bytes.div_ceil(block_size as u64);
        if itable_blocks_per_group == 0 || itable_blocks_per_group >= blocks_count as u64 {
            return Err(VfsError::Corrupt("ext4 invalid inode table size"));
        }

        let name_slice = &raw[0x78..0x88];
        let name_end = name_slice
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(name_slice.len());
        let volume_name = String::from(core::str::from_utf8(&name_slice[..name_end]).unwrap_or(""));

        Ok(Superblock {
            inodes_count,
            blocks_count,
            free_blocks_count,
            free_inodes_count,
            first_data_block,
            block_size,
            blocks_per_group,
            inodes_per_group,
            first_ino,
            inode_size,
            desc_size,
            compat,
            incompat,
            ro_compat,
            journal_inum,
            volume_name,
            group_count,
            bgdt_blocks,
            itable_blocks_per_group,
        })
    }

    pub(super) fn load_groups(
        dev_id: u32,
        dev: &Arc<dyn BlockDevice>,
        sb: &Superblock,
    ) -> Result<Vec<GroupDesc>, VfsError> {
        let mut groups = Vec::with_capacity(sb.group_count as usize);
        let table_base = (sb.first_data_block as u64 + 1) * (sb.block_size as u64);
        let desc_size = sb.desc_size as usize;
        let bgdt_end = 1u64 + sb.bgdt_blocks;
        let mut raw = vec![0u8; desc_size];

        for g in 0..sb.group_count {
            let off = table_base
                .checked_add((g as u64) * (desc_size as u64))
                .ok_or(VfsError::Corrupt("ext4 BGDT offset overflow"))?;
            page_cache::read_bytes(dev_id, dev, off, &mut raw)?;
            let gd = GroupDesc {
                block_bitmap: le32(&raw, 0x00),
                inode_bitmap: le32(&raw, 0x04),
                inode_table: le32(&raw, 0x08),
                free_blocks_count: le16(&raw, 0x0C),
                free_inodes_count: le16(&raw, 0x0E),
                used_dirs_count: le16(&raw, 0x10),
                flags: le16(&raw, 0x12),
                itable_unused: le16(&raw, 0x1C),
            };

            let group_start = (sb.first_data_block as u64)
                .checked_add((g as u64) * (sb.blocks_per_group as u64))
                .ok_or(VfsError::Corrupt("ext4 group_start overflow"))?;
            let group_blocks = (sb.blocks_per_group as u64)
                .min((sb.blocks_count as u64).saturating_sub(group_start));

            let bb = gd.block_bitmap as u64;
            let ib = gd.inode_bitmap as u64;
            let it = gd.inode_table as u64;
            let it_end = it
                .checked_add(sb.itable_blocks_per_group)
                .ok_or(VfsError::Corrupt("ext4 inode_table end overflow"))?;

            if bb < bgdt_end
                || bb >= sb.blocks_count as u64
                || ib < bgdt_end
                || ib >= sb.blocks_count as u64
                || it < bgdt_end
                || it_end > sb.blocks_count as u64
                || bb == ib
                || (bb >= it && bb < it_end)
                || (ib >= it && ib < it_end)
                || (gd.free_blocks_count as u64) > group_blocks
                || (gd.free_inodes_count as u32) > sb.inodes_per_group
                || (gd.itable_unused as u32) > sb.inodes_per_group
            {
                return Err(VfsError::Corrupt("ext4 group descriptor bounds invalid"));
            }
            groups.push(gd);
        }
        Ok(groups)
    }

    /// 评估该卷是否严格满足本驱动 RW 白名单约束。
    pub(super) fn rw_features_allowed(sb: &Superblock, groups: &[GroupDesc], dev_ro: bool) -> bool {
        if dev_ro {
            return false;
        }
        if (sb.incompat & EXT4_INCOMPAT_EXTENTS) == 0 || (sb.incompat & EXT4_INCOMPAT_FILETYPE) == 0
        {
            return false;
        }
        if (sb.ro_compat & !EXT4_RO_COMPAT_RW_ALLOW) != 0 {
            return false;
        }
        if (sb.compat & (EXT4_COMPAT_DIR_INDEX | EXT4_COMPAT_ORPHAN_FILE)) != 0 {
            return false;
        }
        if groups
            .iter()
            .any(|g| (g.flags & (EXT4_BG_INODE_UNINIT | EXT4_BG_BLOCK_UNINIT)) != 0)
        {
            return false;
        }
        true
    }

    /// 判定物理块是否属于不可释放的固定文件系统元数据区（超级块、BGDT、位图、Inode 表、日志区）。
    pub(super) fn is_protected_metadata_block(&self, phys_blk: u64) -> bool {
        if phys_blk < 1 + self.sb.bgdt_blocks {
            return true;
        }
        for gd in &self.groups {
            let it = gd.inode_table as u64;
            let it_end = it.saturating_add(self.sb.itable_blocks_per_group);
            if phys_blk == gd.block_bitmap as u64
                || phys_blk == gd.inode_bitmap as u64
                || (phys_blk >= it && phys_blk < it_end)
            {
                return true;
            }
        }
        if self.jbd2.present && self.jbd2.journal_blocks.contains(&phys_blk) {
            return true;
        }
        false
    }

    pub(super) fn flush_superblock(&mut self) -> Result<(), VfsError> {
        let mut raw = vec![0u8; 1024];
        self.read_bytes(EXT4_SUPER_OFFSET, &mut raw)?;
        put_le32(&mut raw, 0x0C, self.sb.free_blocks_count);
        put_le32(&mut raw, 0x10, self.sb.free_inodes_count);
        // 保持干净状态标志 s_state = 1 (EXT4_VALID_FS) 并同步写回 s_feature_incompat (@ 0x60)
        put_le16(&mut raw, 0x3A, 1);
        put_le32(&mut raw, 0x60, self.sb.incompat);
        self.write_meta_bytes(EXT4_SUPER_OFFSET, &raw)
    }

    pub(super) fn flush_group_desc(&mut self, g: usize) -> Result<(), VfsError> {
        let table_base = (self.sb.first_data_block as u64 + 1) * (self.sb.block_size as u64);
        let desc_size = self.sb.desc_size as usize;
        let off = table_base
            .checked_add((g as u64) * (desc_size as u64))
            .ok_or(VfsError::Corrupt("ext4 BGDT flush offset overflow"))?;
        let mut raw = vec![0u8; desc_size];
        self.read_bytes(off, &mut raw)?;
        let gd = self.groups[g];
        put_le16(&mut raw, 0x0C, gd.free_blocks_count);
        put_le16(&mut raw, 0x0E, gd.free_inodes_count);
        put_le16(&mut raw, 0x10, gd.used_dirs_count);
        put_le16(&mut raw, 0x12, gd.flags);
        put_le16(&mut raw, 0x1C, gd.itable_unused);
        self.write_meta_bytes(off, &raw)
    }

    pub(super) fn inode_disk_offset(&self, ino: u32) -> Result<u64, VfsError> {
        if ino == 0 || ino > self.sb.inodes_count {
            return Err(VfsError::NotFound);
        }
        let idx = ino - 1;
        let group = (idx / self.sb.inodes_per_group) as usize;
        let local = (idx % self.sb.inodes_per_group) as u64;
        let gd = self
            .groups
            .get(group)
            .ok_or(VfsError::Corrupt("ext4 group out of range"))?;
        let base = (gd.inode_table as u64)
            .checked_mul(self.sb.block_size as u64)
            .ok_or(VfsError::Corrupt("ext4 itable base overflow"))?;
        let delta = local
            .checked_mul(self.sb.inode_size as u64)
            .ok_or(VfsError::Corrupt("ext4 inode offset overflow"))?;
        base.checked_add(delta)
            .ok_or(VfsError::Corrupt("ext4 inode offset overflow"))
    }

    pub(super) fn read_inode(&self, ino: u32) -> Result<RawInode, VfsError> {
        let off = self.inode_disk_offset(ino)?;
        let mut raw = vec![0u8; self.sb.inode_size as usize];
        self.read_bytes(off, &mut raw)?;
        let mode = le16(&raw, 0x00);
        let uid = le16(&raw, 0x02);
        let size_lo = le32(&raw, 0x04) as u64;
        let dtime = le32(&raw, 0x14);
        let gid = le16(&raw, 0x18);
        let links_count = le16(&raw, 0x1A);
        let blocks_512 = le32(&raw, 0x1C);
        let flags = le32(&raw, 0x20);
        let mut block = [0u8; 60];
        block.copy_from_slice(&raw[0x28..0x64]);
        let file_acl_lo = le32(&raw, 0x68);
        let size_hi = if (mode & S_IFMT) == S_IFREG {
            le32(&raw, 0x6C) as u64
        } else {
            0
        };
        let extra_isize = if raw.len() >= 0x82 {
            le16(&raw, 0x80)
        } else {
            0
        };
        Ok(RawInode {
            ino,
            mode,
            uid,
            gid,
            size: size_lo | (size_hi << 32),
            links_count,
            blocks_512,
            flags,
            dtime,
            block,
            file_acl_lo,
            extra_isize,
        })
    }

    pub(super) fn write_inode(&mut self, inode: &RawInode) -> Result<(), VfsError> {
        let off = self.inode_disk_offset(inode.ino)?;
        let mut raw = vec![0u8; self.sb.inode_size as usize];
        self.read_bytes(off, &mut raw)?;
        put_le16(&mut raw, 0x00, inode.mode);
        put_le16(&mut raw, 0x02, inode.uid);
        put_le32(&mut raw, 0x04, (inode.size & 0xFFFF_FFFF) as u32);
        put_le32(&mut raw, 0x14, inode.dtime);
        put_le16(&mut raw, 0x18, inode.gid);
        put_le16(&mut raw, 0x1A, inode.links_count);
        put_le32(&mut raw, 0x1C, inode.blocks_512);
        put_le32(&mut raw, 0x20, inode.flags);
        raw[0x28..0x64].copy_from_slice(&inode.block);
        if (inode.mode & S_IFMT) == S_IFREG {
            put_le32(&mut raw, 0x6C, (inode.size >> 32) as u32);
        } else {
            put_le32(&mut raw, 0x6C, 0);
        }
        if raw.len() >= 0x82 && inode.extra_isize != 0 {
            put_le16(&mut raw, 0x80, inode.extra_isize);
        }
        self.write_meta_bytes(off, &raw)
    }

    // ------------------------------------------------------------------------
    // Block & Inode Bitmap 分配器（受检算术 + 保留块守卫 + WAL 钉扎元数据）
    // ------------------------------------------------------------------------

    pub(super) fn alloc_block(&mut self, is_metadata: bool) -> Result<u64, VfsError> {
        if self.sb.free_blocks_count == 0 {
            return Err(VfsError::NoSpace);
        }
        for g in 0..self.groups.len() {
            if self.groups[g].free_blocks_count == 0 {
                continue;
            }
            if (self.groups[g].flags & EXT4_BG_BLOCK_UNINIT) != 0 {
                return Err(VfsError::Unsupported);
            }
            let bmp_blk = self.groups[g].block_bitmap as u64;
            let mut bmp = vec![0u8; BLOCK_SIZE_4K];
            self.read_block(bmp_blk, &mut bmp)?;

            let group_start = (self.sb.first_data_block as u64)
                .checked_add((g as u64) * (self.sb.blocks_per_group as u64))
                .ok_or(VfsError::Corrupt("ext4 group_start overflow"))?;
            let group_blocks = (self.sb.blocks_per_group as u64)
                .min((self.sb.blocks_count as u64).saturating_sub(group_start));

            for local in 0..group_blocks {
                let byte_i = (local / 8) as usize;
                let bit_i = (local % 8) as u8;
                if (bmp[byte_i] & (1u8 << bit_i)) == 0 {
                    let phys_blk = group_start
                        .checked_add(local)
                        .ok_or(VfsError::Corrupt("ext4 phys_blk overflow"))?;
                    if phys_blk >= self.sb.blocks_count as u64
                        || self.is_protected_metadata_block(phys_blk)
                    {
                        continue;
                    }
                    bmp[byte_i] |= 1u8 << bit_i;
                    self.write_meta_block(bmp_blk, &bmp)?;
                    self.groups[g].free_blocks_count = self.groups[g]
                        .free_blocks_count
                        .checked_sub(1)
                        .ok_or(VfsError::Corrupt("ext4 group free_blocks underflow"))?;
                    self.sb.free_blocks_count = self
                        .sb
                        .free_blocks_count
                        .checked_sub(1)
                        .ok_or(VfsError::Corrupt("ext4 sb free_blocks underflow"))?;
                    self.flush_group_desc(g)?;
                    self.flush_superblock()?;

                    let zero = vec![0u8; BLOCK_SIZE_4K];
                    if is_metadata {
                        self.write_meta_block(phys_blk, &zero)?;
                    } else {
                        self.write_data_block(phys_blk, &zero)?;
                    }
                    return Ok(phys_blk);
                }
            }
        }
        Err(VfsError::NoSpace)
    }

    /// 以完整 64 位范围校验释放物理块（杜绝 48-bit -> 32-bit 截断误释放与元数据区破坏）。
    pub(super) fn free_block(&mut self, phys_blk: u64) -> Result<(), VfsError> {
        if phys_blk < self.sb.first_data_block as u64 || phys_blk >= self.sb.blocks_count as u64 {
            return Err(VfsError::Corrupt("ext4 free_block out of 48-bit/fs range"));
        }
        if self.is_protected_metadata_block(phys_blk) {
            return Err(VfsError::Corrupt("ext4 refused freeing protected metadata block"));
        }
        let rel = phys_blk - self.sb.first_data_block as u64;
        let g = (rel / self.sb.blocks_per_group as u64) as usize;
        let local = rel % self.sb.blocks_per_group as u64;
        let gd = *self
            .groups
            .get(g)
            .ok_or(VfsError::Corrupt("ext4 free_block group out of range"))?;
        if (gd.flags & EXT4_BG_BLOCK_UNINIT) != 0 {
            return Err(VfsError::Unsupported);
        }
        let bmp_blk = gd.block_bitmap as u64;
        let mut bmp = vec![0u8; BLOCK_SIZE_4K];
        self.read_block(bmp_blk, &mut bmp)?;
        let byte_i = (local / 8) as usize;
        let bit_i = (local % 8) as u8;
        if (bmp[byte_i] & (1u8 << bit_i)) != 0 {
            bmp[byte_i] &= !(1u8 << bit_i);
            self.write_meta_block(bmp_blk, &bmp)?;
            self.groups[g].free_blocks_count = self.groups[g]
                .free_blocks_count
                .checked_add(1)
                .ok_or(VfsError::Corrupt("ext4 group free_blocks overflow"))?;
            self.sb.free_blocks_count = self
                .sb
                .free_blocks_count
                .checked_add(1)
                .ok_or(VfsError::Corrupt("ext4 sb free_blocks overflow"))?;
            self.flush_group_desc(g)?;
            self.flush_superblock()?;
        }
        // 同步清除已释放块在当前事务列表与 PageCache 中的脏/钉扎状态，防止后续写回污染磁盘
        self.tx_data_blocks.retain(|&b| b != phys_blk);
        self.tx_meta_blocks.retain(|&b| b != phys_blk);
        page_cache::discard_block(self.dev_id, phys_blk);
        Ok(())
    }

    pub(super) fn alloc_inode(&mut self, is_dir: bool) -> Result<u32, VfsError> {
        if self.sb.free_inodes_count == 0 {
            return Err(VfsError::NoSpace);
        }
        for g in 0..self.groups.len() {
            if self.groups[g].free_inodes_count == 0 {
                continue;
            }
            if (self.groups[g].flags & EXT4_BG_INODE_UNINIT) != 0 {
                return Err(VfsError::Unsupported);
            }
            let bmp_blk = self.groups[g].inode_bitmap as u64;
            let mut bmp = vec![0u8; BLOCK_SIZE_4K];
            self.read_block(bmp_blk, &mut bmp)?;

            let start_local = if g == 0 {
                self.sb.first_ino.saturating_sub(1)
            } else {
                0
            };

            for local in start_local..self.sb.inodes_per_group {
                let ino = (g as u32)
                    .checked_mul(self.sb.inodes_per_group)
                    .and_then(|base| base.checked_add(local))
                    .and_then(|v| v.checked_add(1))
                    .ok_or(VfsError::Corrupt("ext4 inode number overflow"))?;
                if ino < self.sb.first_ino {
                    continue;
                }
                if ino > self.sb.inodes_count {
                    break;
                }
                let byte_i = (local / 8) as usize;
                let bit_i = (local % 8) as u8;
                if (bmp[byte_i] & (1u8 << bit_i)) == 0 {
                    bmp[byte_i] |= 1u8 << bit_i;
                    self.write_meta_block(bmp_blk, &bmp)?;
                    self.groups[g].free_inodes_count = self.groups[g]
                        .free_inodes_count
                        .checked_sub(1)
                        .ok_or(VfsError::Corrupt("ext4 group free_inodes underflow"))?;
                    if is_dir {
                        self.groups[g].used_dirs_count = self.groups[g]
                            .used_dirs_count
                            .checked_add(1)
                            .ok_or(VfsError::Corrupt("ext4 used_dirs overflow"))?;
                    }
                    let max_unused = (self.sb.inodes_per_group - 1 - local) as u16;
                    if self.groups[g].itable_unused > max_unused {
                        self.groups[g].itable_unused = max_unused;
                    }
                    self.sb.free_inodes_count = self
                        .sb
                        .free_inodes_count
                        .checked_sub(1)
                        .ok_or(VfsError::Corrupt("ext4 sb free_inodes underflow"))?;
                    self.flush_group_desc(g)?;
                    self.flush_superblock()?;

                    let off = self.inode_disk_offset(ino)?;
                    let zeros = vec![0u8; self.sb.inode_size as usize];
                    self.write_meta_bytes(off, &zeros)?;
                    return Ok(ino);
                }
            }
        }
        Err(VfsError::NoSpace)
    }

    pub(super) fn free_inode(&mut self, ino: u32, is_dir: bool) -> Result<(), VfsError> {
        if ino < self.sb.first_ino || ino > self.sb.inodes_count {
            return Err(VfsError::Corrupt("ext4 free_inode out of range"));
        }
        let idx = ino - 1;
        let g = (idx / self.sb.inodes_per_group) as usize;
        let local = idx % self.sb.inodes_per_group;
        let gd = *self
            .groups
            .get(g)
            .ok_or(VfsError::Corrupt("ext4 free_inode group out of range"))?;
        if (gd.flags & EXT4_BG_INODE_UNINIT) != 0 {
            return Err(VfsError::Unsupported);
        }
        let bmp_blk = gd.inode_bitmap as u64;
        let mut bmp = vec![0u8; BLOCK_SIZE_4K];
        self.read_block(bmp_blk, &mut bmp)?;
        let byte_i = (local / 8) as usize;
        let bit_i = (local % 8) as u8;
        if (bmp[byte_i] & (1u8 << bit_i)) != 0 {
            bmp[byte_i] &= !(1u8 << bit_i);
            self.write_meta_block(bmp_blk, &bmp)?;
            self.groups[g].free_inodes_count = self.groups[g]
                .free_inodes_count
                .checked_add(1)
                .ok_or(VfsError::Corrupt("ext4 group free_inodes overflow"))?;
            if is_dir {
                self.groups[g].used_dirs_count = self.groups[g].used_dirs_count.saturating_sub(1);
            }
            self.sb.free_inodes_count = self
                .sb
                .free_inodes_count
                .checked_add(1)
                .ok_or(VfsError::Corrupt("ext4 sb free_inodes overflow"))?;
            self.flush_group_desc(g)?;
            self.flush_superblock()?;
        }
        Ok(())
    }

    // ------------------------------------------------------------------------
    // Extent Tree（物理槽位约束、深度递减校验、有序无重叠校验、未写入区间、满叶对称分裂与原地截断）
    // ------------------------------------------------------------------------

}

/// `Ext4Fs` 活跃 `mmap` Inode 固定容量零堆分配跟踪表（在 `IrqSpinLock` 下永不触发 SLUB 分配）。
const MAX_ACTIVE_MMAP_INODES: usize = 64;

#[derive(Clone, Copy)]
struct ActiveMmapInodeEntry {
    ino: u32,
    total_refs: u32,
    shared_write_refs: u32,
    exec_refs: u32,
}

impl ActiveMmapInodeEntry {
    const fn empty() -> Self {
        Self {
            ino: 0,
            total_refs: 0,
            shared_write_refs: 0,
            exec_refs: 0,
        }
    }
}

struct ActiveMmapInodeTable {
    entries: [ActiveMmapInodeEntry; MAX_ACTIVE_MMAP_INODES],
    len: usize,
}

impl ActiveMmapInodeTable {
    const fn new() -> Self {
        Self {
            entries: [ActiveMmapInodeEntry::empty(); MAX_ACTIVE_MMAP_INODES],
            len: 0,
        }
    }

    fn inc(&mut self, ino: u32, shared_write: bool, exec: bool) -> Result<(), VfsError> {
        if shared_write && exec {
            return Err(VfsError::PermissionDenied);
        }
        for i in 0..self.len {
            if self.entries[i].ino == ino {
                // 双 VMA W^X 反别名隔离：禁止同一 Inode 同时存在 MAP_SHARED|PROT_WRITE 与 PROT_EXEC 映射
                if (shared_write && self.entries[i].exec_refs > 0)
                    || (exec && self.entries[i].shared_write_refs > 0)
                {
                    return Err(VfsError::PermissionDenied);
                }
                let new_total = self.entries[i]
                    .total_refs
                    .checked_add(1)
                    .ok_or(VfsError::NoSpace)?;
                let new_sw = if shared_write {
                    self.entries[i]
                        .shared_write_refs
                        .checked_add(1)
                        .ok_or(VfsError::NoSpace)?
                } else {
                    self.entries[i].shared_write_refs
                };
                let new_exec = if exec {
                    self.entries[i]
                        .exec_refs
                        .checked_add(1)
                        .ok_or(VfsError::NoSpace)?
                } else {
                    self.entries[i].exec_refs
                };
                self.entries[i].total_refs = new_total;
                self.entries[i].shared_write_refs = new_sw;
                self.entries[i].exec_refs = new_exec;
                return Ok(());
            }
        }
        // Fail-closed：表满时严禁静默丢弃跟踪（杜绝绕过 EBUSY 触发 unlink/truncate UAF）
        if self.len >= MAX_ACTIVE_MMAP_INODES {
            return Err(VfsError::NoSpace);
        }
        self.entries[self.len] = ActiveMmapInodeEntry {
            ino,
            total_refs: 1,
            shared_write_refs: u32::from(shared_write),
            exec_refs: u32::from(exec),
        };
        self.len += 1;
        Ok(())
    }

    fn dec(&mut self, ino: u32, shared_write: bool, exec: bool) {
        for i in 0..self.len {
            if self.entries[i].ino == ino {
                if shared_write {
                    self.entries[i].shared_write_refs =
                        self.entries[i].shared_write_refs.saturating_sub(1);
                }
                if exec {
                    self.entries[i].exec_refs = self.entries[i].exec_refs.saturating_sub(1);
                }
                if self.entries[i].total_refs <= 1 {
                    self.len -= 1;
                    self.entries[i] = self.entries[self.len];
                    self.entries[self.len] = ActiveMmapInodeEntry::empty();
                } else {
                    self.entries[i].total_refs -= 1;
                }
                return;
            }
        }
    }

    fn is_active(&self, ino: u32) -> bool {
        for i in 0..self.len {
            if self.entries[i].ino == ino && self.entries[i].total_refs > 0 {
                return true;
            }
        }
        false
    }

    fn is_shared_write_active(&self, ino: u32) -> bool {
        for i in 0..self.len {
            if self.entries[i].ino == ino && self.entries[i].shared_write_refs > 0 {
                return true;
            }
        }
        false
    }

    fn is_exec_active(&self, ino: u32) -> bool {
        for i in 0..self.len {
            if self.entries[i].ino == ino && self.entries[i].exec_refs > 0 {
                return true;
            }
        }
        false
    }

    #[cfg_attr(not(feature = "qemu-test"), allow(dead_code))]
    fn count(&self) -> usize {
        self.len
    }
}

/// 线程安全 `ext4` 文件系统句柄（任务上下文开中断 `TaskMutex`，绝不阻塞 PIT/PS2 中断）。
pub struct Ext4Fs {
    inner: alloc::boxed::Box<TaskMutex<Ext4Inner>>,
    /// 活跃文件映射（`SYS_MMAP_FILE`）钉扎的 Inode 引用计数表（挂载期锁外堆装箱，独立叶级自旋锁内原地读写零堆分配，避免与 `AddressSpace` / `Ext4Inner` 死锁，并将 `sizeof(Ext4Fs)` 收敛至 `24 B <= 256 B`）。
    mmap_active_inodes: IrqSpinLock<alloc::boxed::Box<ActiveMmapInodeTable>>,
}

impl Ext4Fs {
    /// 挂载标准 Linux `ext4` 块设备：严格校验特性白名单与几何边界后，再决定 RW/RO 与 JBD2 恢复。
    #[inline(never)]
    pub fn mount(dev_id: u32, dev: Arc<dyn BlockDevice>) -> Result<Self, VfsError> {
        let sb = Ext4Inner::parse_superblock(dev_id, &dev)?;
        let groups = Ext4Inner::load_groups(dev_id, &dev, &sb)?;
        let rw_ok = Ext4Inner::rw_features_allowed(&sb, &groups, dev.read_only());

        let mut inner = Ext4Inner {
            dev_id,
            dev,
            sb,
            groups,
            jbd2: Jbd2Info::none(),
            read_only: !rw_ok,
            tx_meta_blocks: Vec::new(),
            tx_data_blocks: Vec::new(),
        };
        inner.load_jbd2()?;

        // 无 JBD2 日志但超级块带 EXT4_INCOMPAT_RECOVER -> 损坏镜像，拒绝挂载
        if !inner.jbd2.present && (inner.sb.incompat & EXT4_INCOMPAT_RECOVER) != 0 {
            return Err(VfsError::Corrupt(
                "ext4 EXT4_INCOMPAT_RECOVER set without JBD2 journal",
            ));
        }

        let needs_recovery =
            (inner.jbd2.present && inner.jbd2.start != 0)
                || (inner.sb.incompat & EXT4_INCOMPAT_RECOVER) != 0;

        if needs_recovery {
            if inner.read_only {
                // 不满足 RW 白名单或设备只读但日志脏：干净拒绝挂载，绝不触碰 s_start
                return Err(VfsError::Unsupported);
            }
            if inner.jbd2.present && inner.jbd2.start != 0 {
                inner.replay_journal()?;
            } else if (inner.sb.incompat & EXT4_INCOMPAT_RECOVER) != 0 {
                // `RECOVER` 置位但 `s_start == 0`：清除遗留 `EXT4_INCOMPAT_RECOVER` 并刷盘
                inner.clear_sb_recover_direct(true)?;
            }
            // 重放后重检 RW 特性白名单（防止重放后的超级块/块组引入不支持的 RW 特性）
            if !Ext4Inner::rw_features_allowed(&inner.sb, &inner.groups, inner.dev.read_only()) {
                inner.read_only = true;
            }
        }

        Ok(Self {
            inner: alloc::boxed::Box::new(TaskMutex::new(inner)),
            mmap_active_inodes: IrqSpinLock::new(alloc::boxed::Box::new(
                ActiveMmapInodeTable::new(),
            )),
        })
    }

    /// 递增指定 Inode 的活跃 `mmap` 映射引用计数（含双 VMA `W^X` 反别名检查与表满 Fail-Closed）。
    pub fn inc_mmap_inode(&self, ino: u32, shared_write: bool, exec: bool) -> Result<(), VfsError> {
        self.mmap_active_inodes.lock().inc(ino, shared_write, exec)
    }

    /// 递减指定 Inode 的活跃 `mmap` 映射引用计数（归零时移除表项）。
    pub fn dec_mmap_inode(&self, ino: u32, shared_write: bool, exec: bool) {
        self.mmap_active_inodes.lock().dec(ino, shared_write, exec);
    }

    /// 查询指定 Inode 当前是否存在活跃的 `mmap` 映射。
    #[inline]
    pub fn is_inode_mmap_active(&self, ino: u32) -> bool {
        self.mmap_active_inodes.lock().is_active(ino)
    }

    /// 查询指定 Inode 当前是否存在活跃的可写 `MAP_SHARED` `mmap` 映射（`shared_write_refs > 0`）。
    #[inline]
    pub fn is_inode_shared_write_mmap_active(&self, ino: u32) -> bool {
        self.mmap_active_inodes.lock().is_shared_write_active(ino)
    }

    /// 查询指定 Inode 当前是否存在活跃的 `PROT_EXEC` `mmap` 映射（`exec_refs > 0`）。
    #[inline]
    pub fn is_inode_exec_mmap_active(&self, ino: u32) -> bool {
        self.mmap_active_inodes.lock().is_exec_active(ino)
    }

    /// 返回当前处于活跃 `mmap` 映射状态的 Inode 数量（供遥测与零泄漏自检使用）。
    #[cfg_attr(not(feature = "qemu-test"), allow(dead_code))]
    pub fn active_mmap_inodes_count(&self) -> usize {
        self.mmap_active_inodes.lock().count()
    }

    /// 为 `SYS_MMAP_FILE` 校验目标路径并绑定 `(ino, dev_id, dev, file_size)`（拒绝目录、非常规文件、替换 Inode 与不支持布局）。
    #[cfg_attr(not(feature = "qemu-test"), allow(dead_code))]
    pub fn open_mmap_info(
        &self,
        rel_path: &str,
        expected_ino: u64,
    ) -> Result<(u32, u32, Arc<dyn BlockDevice>, u64), VfsError> {
        let g = self.inner.lock();
        let ino = g.resolve_path(rel_path)?;
        if (ino.ino as u64) != expected_ino {
            return Err(VfsError::Stale);
        }
        if ino.is_dir() {
            return Err(VfsError::IsDir);
        }
        if !ino.is_reg() || !ino.uses_extents() || ino.is_huge_file() {
            return Err(VfsError::Unsupported);
        }
        Ok((ino.ino, g.dev_id, Arc::clone(&g.dev), ino.size))
    }

    /// 为 `SYS_MMAP_FILE` 在单次 `Ext4Fs::inner` 临界区内原子完成只读挂载校验、路径/Inode 身份核对、
    /// 文件大小与页对齐区间校验以及 `inc_mmap_inode` 活跃钉扎（锁序 `Ext4Fs::inner -> mmap_active_inodes`，
    /// 彻底闭合 `open_mmap_info` 与 `alloc_file_vma` 之间的跨锁 TOCTOU Inode UAF / 并发截断竞态窗口）。
    #[allow(clippy::too_many_arguments)]
    pub fn open_and_pin_mmap_info(
        &self,
        rel_path: &str,
        expected_ino: u64,
        offset: u64,
        len: u64,
        shared_write: bool,
        exec: bool,
    ) -> Result<(u32, u32, Arc<dyn BlockDevice>, u64), VfsError> {
        if len == 0 || len > crate::mm::address_space::MAX_FILE_MMAP_BYTES {
            return Err(VfsError::InvalidPath);
        }
        if !offset.is_multiple_of(BLOCK_SIZE_4K as u64) {
            return Err(VfsError::InvalidPath);
        }
        if shared_write && exec {
            return Err(VfsError::PermissionDenied);
        }
        let g = self.inner.lock();
        if shared_write && g.read_only {
            return Err(VfsError::ReadOnly);
        }
        let ino = g.resolve_path(rel_path)?;
        if (ino.ino as u64) != expected_ino {
            return Err(VfsError::Stale);
        }
        if ino.is_dir() {
            return Err(VfsError::IsDir);
        }
        if !ino.is_reg() || !ino.uses_extents() || ino.is_huge_file() {
            return Err(VfsError::Unsupported);
        }
        if ino.size == 0 {
            return Err(VfsError::InvalidPath);
        }
        let max_aligned = crate::mm::addr::align_up(ino.size, BLOCK_SIZE_4K as u64);
        let Some(req_end) = offset.checked_add(len) else {
            return Err(VfsError::InvalidPath);
        };
        if req_end > max_aligned {
            return Err(VfsError::InvalidPath);
        }
        self.inc_mmap_inode(ino.ino, shared_write, exec)?;
        Ok((ino.ino, g.dev_id, Arc::clone(&g.dev), ino.size))
    }

    /// 为 `SYS_MMAP_FILE` 缺页/uaccess 调入解析文件逻辑块 `logical_blk` 对应的磁盘物理块号：
    /// - 已分配且已初始化的数据块直接返回 `Ok(Some(phys_blk))`；
    /// - 稀疏空洞或未写入区间（`unwritten`）：若 `for_shared_write == true`，在标准 JBD2 WAL 事务内
    ///   分配/清零并提交后返回 `Ok(Some(phys_blk))`；否则返回 `Ok(None)`（由调用方安全映射零页）。
    pub fn resolve_mmap_block(
        &self,
        ino_num: u32,
        logical_blk: u32,
        for_shared_write: bool,
    ) -> Result<Option<u64>, VfsError> {
        let mut g = self.inner.lock();
        let mut ino = g.read_inode(ino_num)?;
        if !ino.is_reg() || !ino.uses_extents() || ino.is_huge_file() {
            return Err(VfsError::Unsupported);
        }
        if ino.size == 0 {
            return Err(VfsError::InvalidPath);
        }
        let max_aligned = crate::mm::addr::align_up(ino.size, BLOCK_SIZE_4K as u64);
        let blk_byte_off = (logical_blk as u64).saturating_mul(BLOCK_SIZE_4K as u64);
        if blk_byte_off >= max_aligned {
            return Err(VfsError::InvalidPath);
        }

        match g.map_logical_block(&ino, logical_blk)? {
            Some(m) if !m.unwritten => {
                if g.is_protected_metadata_block(m.phys_blk) {
                    return Err(VfsError::Corrupt(
                        "ext4 mmap extent targets protected metadata block",
                    ));
                }
                Ok(Some(m.phys_blk))
            }
            Some(m) => {
                if g.is_protected_metadata_block(m.phys_blk) {
                    return Err(VfsError::Corrupt(
                        "ext4 mmap unwritten extent targets protected metadata block",
                    ));
                }
                if !for_shared_write {
                    return Ok(None);
                }
                if g.read_only {
                    return Err(VfsError::ReadOnly);
                }
                if (g.sb.free_blocks_count as u64) < 5 {
                    return Err(VfsError::NoSpace);
                }
                let mut tx = g.start_tx();
                let zeros = vec![0u8; BLOCK_SIZE_4K];
                tx.write_data_block(m.phys_blk, &zeros)?;
                tx.extent_convert_unwritten(&mut ino, logical_blk, m.phys_blk)?;
                tx.write_inode(&ino)?;
                tx.commit()?;
                Ok(Some(m.phys_blk))
            }
            None => {
                if !for_shared_write {
                    return Ok(None);
                }
                if g.read_only {
                    return Err(VfsError::ReadOnly);
                }
                if (g.sb.free_blocks_count as u64) < 5 {
                    return Err(VfsError::NoSpace);
                }
                let mut tx = g.start_tx();
                let new_pblk = tx.alloc_block(false)?;
                let zeros = vec![0u8; BLOCK_SIZE_4K];
                tx.write_data_block(new_pblk, &zeros)?;
                tx.extent_insert_block(&mut ino, logical_blk, new_pblk)?;
                tx.write_inode(&ino)?;
                tx.commit()?;
                Ok(Some(new_pblk))
            }
        }
    }

    /// 返回卷标、块大小、容量与 JBD2 摘要信息。
    pub fn summary(&self) -> (String, u32, u32, u32, Jbd2Info) {
        let g = self.inner.lock();
        (
            g.sb.volume_name.clone(),
            g.sb.block_size,
            g.sb.blocks_count,
            g.sb.free_blocks_count,
            g.jbd2.clone(),
        )
    }

    /// 仅限 `qemu-test` 自检：向指定常规文件预分配一个未写入区间（`unwritten = true`）并写入非零垃圾底层字节，
    /// 用于端到端验证“读未写入区间必返全零、写后转已初始化不泄露旧盘字节、且通过 `e2fsck -fn`”。
    #[cfg(feature = "qemu-test")]
    pub fn debug_attach_unwritten_extent(
        &self,
        rel_path: &str,
        logical_start: u32,
        len_blocks: u16,
        stale_poison_byte: u8,
    ) -> Result<(), VfsError> {
        let mut g = self.inner.lock();
        if g.read_only {
            return Err(VfsError::ReadOnly);
        }
        if len_blocks == 0 || len_blocks > 16 {
            return Err(VfsError::InvalidPath);
        }
        let mut ino = g.resolve_path(rel_path)?;
        if !ino.is_reg() || !ino.uses_extents() {
            return Err(VfsError::Unsupported);
        }
        let mut tx = g.start_tx();
        let mut alloced = Vec::with_capacity(len_blocks as usize);
        for _ in 0..len_blocks {
            match tx.alloc_block(false) {
                Ok(p) => alloced.push(p),
                Err(e) => {
                    for p in alloced {
                        let _ = tx.free_block(p);
                    }
                    return Err(e);
                }
            }
        }
        // 故意在未写入区间的物理磁盘块填入非零旧字节，验证读路径绝不泄露
        let poison = vec![stale_poison_byte; BLOCK_SIZE_4K];
        for (idx, &pblk) in alloced.iter().enumerate() {
            tx.write_data_block(pblk, &poison)?;
            let leaf = ExtentLeaf {
                ee_block: logical_start + idx as u32,
                ee_len: 1,
                unwritten: true,
                ee_start: pblk,
            };
            tx.extent_upsert_leaf(&mut ino, leaf, None)?;
            ino.blocks_512 = ino.blocks_512.checked_add(8).ok_or(VfsError::NoSpace)?;
        }
        let min_size = ((logical_start as u64) + (len_blocks as u64)) * (BLOCK_SIZE_4K as u64);
        if ino.size < min_size {
            ino.size = min_size;
        }
        tx.write_inode(&ino)?;
        tx.commit()
    }

}

#[allow(dead_code)]
pub fn format_summary(fs: &Ext4Fs) -> String {
    let (label, bs, blocks, free, j) = fs.summary();
    format!(
        "label='{}' bs={} blocks={}/{} free jbd2={}(seq={},start={},replayed_txns={})",
        label, bs, free, blocks, j.present, j.sequence, j.start, j.replayed_txns
    )
}
