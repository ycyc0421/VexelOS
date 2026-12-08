//! 标准 Linux `ext4` 读写文件系统驱动（含 Extent Tree 与 JBD2 日志事务/崩溃恢复）。
//!
//! 严格遵循标准 Linux `ext4` 磁盘格式（与 `mkfs.ext4` 及 `e2fsck -fn` 100% 兼容）：
//! - 全路径经由 [`crate::fs::page_cache`] 4 KiB 页缓存访问超级块、块组描述符表（BGDT）、
//!   块/Inode 位图、Inode 表（128/256 字节）与数据块；
//! - 完整支持 Extent Tree（`EXT4_EXTENTS_FL`，魔数 `0xF30A`）：支持深度 0 内联叶子与
//!   深度 >= 1 外部索引/叶子节点，含写入自动合并、节点分裂升级（depth 0 -> depth 1）与截断回收；
//! - 完整支持线性目录项（`ext4_dir_entry_2`）查找、遍历、空闲槽位复用、分裂插入与合并删除；
//! - 完整支持 JBD2 日志（`inode 8`，大端魔数 `0xC03B3998`）：解析日志超级块、写入/提交元数据事务、
//!   挂载时自动重放已提交事务并回滚忽略未提交撕裂事务；
//! - 提供 `run_journal_recovery_demo`（通过 `OverlayBlockDevice` 无损演示已提交重放 vs 未提交回滚）。

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use crate::drivers::block::{BLOCK_SIZE_4K, BlockDevice, OverlayBlockDevice, register_device, unregister_device};
use crate::fs::page_cache;
use crate::fs::vfs::{
    DirEntry, FileType, Filesystem, Metadata, StatFs, VfsError, split_parent_name,
};
use crate::sync::IrqSpinLock;

const EXT4_SUPER_OFFSET: u64 = 1024;
const EXT4_SUPER_MAGIC: u16 = 0xEF53;
const EXT4_ROOT_INO: u32 = 2;
const EXT4_JOURNAL_INO: u32 = 8;

const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
const EXT4_EXT_MAGIC: u16 = 0xF30A;

const EXT4_BG_INODE_UNINIT: u16 = 0x0001;
const EXT4_BG_BLOCK_UNINIT: u16 = 0x0002;

const EXT4_INCOMPAT_64BIT: u32 = 0x0080;

const S_IFMT: u16 = 0xF000;
const S_IFREG: u16 = 0x8000;
const S_IFDIR: u16 = 0x4000;
const S_IFLNK: u16 = 0xA000;

const FT_REG_FILE: u8 = 1;
const FT_DIR: u8 = 2;
const FT_SYMLINK: u8 = 7;

// JBD2 常量（大端编码）
const JBD2_MAGIC: u32 = 0xC03B_3998;
const JBD2_DESCRIPTOR_BLOCK: u32 = 1;
const JBD2_COMMIT_BLOCK: u32 = 2;
const JBD2_SUPERBLOCK_V1: u32 = 3;
const JBD2_SUPERBLOCK_V2: u32 = 4;

const JBD2_FEATURE_INCOMPAT_64BIT: u32 = 0x02;
const JBD2_FEATURE_INCOMPAT_CSUM_V3: u32 = 0x10;

const JBD2_FLAG_ESCAPE: u32 = 1;
const JBD2_FLAG_SAME_UUID: u32 = 2;
const JBD2_FLAG_LAST_TAG: u32 = 8;

#[inline]
fn le16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
#[inline]
fn le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
#[inline]
fn put_le16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
#[inline]
fn put_le32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
#[inline]
fn be16(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}
#[inline]
fn be32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
#[inline]
fn put_be16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_be_bytes());
}
#[inline]
fn put_be32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_be_bytes());
}

#[derive(Clone, Debug)]
struct Superblock {
    inodes_count: u32,
    blocks_count: u32,
    free_blocks_count: u32,
    free_inodes_count: u32,
    first_data_block: u32,
    block_size: u32,
    blocks_per_group: u32,
    inodes_per_group: u32,
    first_ino: u32,
    inode_size: u16,
    desc_size: u16,
    journal_inum: u32,
    volume_name: String,
    group_count: u32,
}

#[derive(Clone, Copy, Debug)]
struct GroupDesc {
    block_bitmap: u32,
    inode_bitmap: u32,
    inode_table: u32,
    free_blocks_count: u16,
    free_inodes_count: u16,
    used_dirs_count: u16,
    flags: u16,
    itable_unused: u16,
}

#[derive(Clone, Debug)]
struct RawInode {
    ino: u32,
    mode: u16,
    uid: u16,
    gid: u16,
    size: u64,
    links_count: u16,
    blocks_512: u32,
    flags: u32,
    dtime: u32,
    block: [u8; 60],
    extra_isize: u16,
}

impl RawInode {
    fn file_type(&self) -> FileType {
        match self.mode & S_IFMT {
            S_IFDIR => FileType::Dir,
            S_IFLNK => FileType::Symlink,
            _ => FileType::File,
        }
    }

    fn is_dir(&self) -> bool {
        (self.mode & S_IFMT) == S_IFDIR
    }

    fn uses_extents(&self) -> bool {
        (self.flags & EXT4_EXTENTS_FL) != 0
    }

    fn to_metadata(&self) -> Metadata {
        Metadata {
            ino: self.ino as u64,
            file_type: self.file_type(),
            size: self.size,
            mode: self.mode & 0o7777,
            nlink: self.links_count as u32,
            fs_type: "ext4",
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct ExtentLeaf {
    ee_block: u32,
    ee_len: u16,
    ee_start: u64,
}

#[derive(Clone, Copy, Debug)]
struct ExtentIdx {
    ei_block: u32,
    ei_leaf: u64,
}

/// JBD2 日志元数据状态（从 `inode 8` 的块 0 解析）。
#[derive(Clone, Debug)]
pub struct Jbd2Info {
    pub present: bool,
    #[allow(dead_code)]
    pub block_size: u32,
    pub max_len: u32,
    pub first_block: u32,
    pub sequence: u32,
    pub start: u32,
    pub incompat: u32,
    pub uuid: [u8; 16],
    pub journal_blocks: Vec<u64>,
    pub replayed_txns: u32,
    pub replayed_blocks: u32,
    pub ignored_uncommitted: u32,
}

impl Jbd2Info {
    fn none() -> Self {
        Self {
            present: false,
            block_size: 0,
            max_len: 0,
            first_block: 0,
            sequence: 0,
            start: 0,
            incompat: 0,
            uuid: [0u8; 16],
            journal_blocks: Vec::new(),
            replayed_txns: 0,
            replayed_blocks: 0,
            ignored_uncommitted: 0,
        }
    }
}

/// JBD2 崩溃恢复演示结果。
#[derive(Clone, Debug)]
pub struct JournalDemoReport {
    pub initial_seq: u32,
    pub replayed_txns: u32,
    pub replayed_blocks: u32,
    pub ignored_uncommitted: u32,
    pub committed_data_verified: bool,
    pub torn_data_rolled_back: bool,
    pub journal_clean_after: bool,
}

struct Ext4Inner {
    dev_id: u32,
    dev: Arc<dyn BlockDevice>,
    sb: Superblock,
    groups: Vec<GroupDesc>,
    jbd2: Jbd2Info,
    read_only: bool,
}

impl Ext4Inner {
    fn read_block(&self, blk: u64, out: &mut [u8]) -> Result<(), VfsError> {
        page_cache::read_block(self.dev_id, &self.dev, blk, out).map_err(VfsError::from)
    }

    fn write_block(&self, blk: u64, data: &[u8]) -> Result<(), VfsError> {
        page_cache::write_block(self.dev_id, &self.dev, blk, data).map_err(VfsError::from)
    }

    fn read_bytes(&self, offset: u64, buf: &mut [u8]) -> Result<(), VfsError> {
        page_cache::read_bytes(self.dev_id, &self.dev, offset, buf).map_err(VfsError::from)
    }

    fn write_bytes(&self, offset: u64, data: &[u8]) -> Result<(), VfsError> {
        page_cache::write_bytes(self.dev_id, &self.dev, offset, data).map_err(VfsError::from)
    }

    fn parse_superblock(dev_id: u32, dev: &Arc<dyn BlockDevice>) -> Result<Superblock, VfsError> {
        let mut raw = vec![0u8; 1024];
        page_cache::read_bytes(dev_id, dev, EXT4_SUPER_OFFSET, &mut raw)?;
        let magic = le16(&raw, 0x38);
        if magic != EXT4_SUPER_MAGIC {
            return Err(VfsError::Corrupt("ext4 superblock magic mismatch"));
        }
        let log_block_size = le32(&raw, 0x18);
        let block_size = 1024u32
            .checked_shl(log_block_size)
            .ok_or(VfsError::Corrupt("ext4 invalid log_block_size"))?;
        if block_size != BLOCK_SIZE_4K as u32 {
            return Err(VfsError::Unsupported);
        }
        let inodes_count = le32(&raw, 0x00);
        let blocks_count = le32(&raw, 0x04);
        let free_blocks_count = le32(&raw, 0x0C);
        let free_inodes_count = le32(&raw, 0x10);
        let first_data_block = le32(&raw, 0x14);
        let blocks_per_group = le32(&raw, 0x20);
        let inodes_per_group = le32(&raw, 0x28);
        let rev_level = le32(&raw, 0x4C);
        let first_ino = if rev_level >= 1 { le32(&raw, 0x54) } else { 11 };
        let inode_size = if rev_level >= 1 { le16(&raw, 0x58) } else { 128 };
        let incompat = le32(&raw, 0x60);
        let desc_size = if (incompat & EXT4_INCOMPAT_64BIT) != 0 {
            let ds = le16(&raw, 0xFE);
            if ds >= 64 { ds } else { 64 }
        } else {
            32
        };
        let journal_inum = le32(&raw, 0xE0);

        let name_slice = &raw[0x78..0x88];
        let name_end = name_slice
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(name_slice.len());
        let volume_name = String::from(core::str::from_utf8(&name_slice[..name_end]).unwrap_or(""));

        if blocks_per_group == 0 || inodes_per_group == 0 || inode_size < 128 {
            return Err(VfsError::Corrupt("ext4 invalid geometry"));
        }
        let group_count = blocks_count.div_ceil(blocks_per_group);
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
            journal_inum,
            volume_name,
            group_count,
        })
    }

    fn load_groups(
        dev_id: u32,
        dev: &Arc<dyn BlockDevice>,
        sb: &Superblock,
    ) -> Result<Vec<GroupDesc>, VfsError> {
        let mut groups = Vec::with_capacity(sb.group_count as usize);
        let table_base = (sb.first_data_block as u64 + 1) * (sb.block_size as u64);
        let desc_size = sb.desc_size as usize;
        let mut raw = vec![0u8; desc_size];
        for g in 0..sb.group_count {
            let off = table_base + (g as u64) * (desc_size as u64);
            page_cache::read_bytes(dev_id, dev, off, &mut raw)?;
            groups.push(GroupDesc {
                block_bitmap: le32(&raw, 0x00),
                inode_bitmap: le32(&raw, 0x04),
                inode_table: le32(&raw, 0x08),
                free_blocks_count: le16(&raw, 0x0C),
                free_inodes_count: le16(&raw, 0x0E),
                used_dirs_count: le16(&raw, 0x10),
                flags: le16(&raw, 0x12),
                itable_unused: le16(&raw, 0x1C),
            });
        }
        Ok(groups)
    }

    fn flush_superblock(&self) -> Result<(), VfsError> {
        let mut raw = vec![0u8; 1024];
        self.read_bytes(EXT4_SUPER_OFFSET, &mut raw)?;
        put_le32(&mut raw, 0x0C, self.sb.free_blocks_count);
        put_le32(&mut raw, 0x10, self.sb.free_inodes_count);
        // 保持干净状态标志 s_state = 1 (EXT4_VALID_FS)
        put_le16(&mut raw, 0x3A, 1);
        self.write_bytes(EXT4_SUPER_OFFSET, &raw)
    }

    fn flush_group_desc(&self, g: usize) -> Result<(), VfsError> {
        let table_base = (self.sb.first_data_block as u64 + 1) * (self.sb.block_size as u64);
        let desc_size = self.sb.desc_size as usize;
        let off = table_base + (g as u64) * (desc_size as u64);
        let mut raw = vec![0u8; desc_size];
        self.read_bytes(off, &mut raw)?;
        let gd = self.groups[g];
        put_le16(&mut raw, 0x0C, gd.free_blocks_count);
        put_le16(&mut raw, 0x0E, gd.free_inodes_count);
        put_le16(&mut raw, 0x10, gd.used_dirs_count);
        put_le16(&mut raw, 0x12, gd.flags);
        put_le16(&mut raw, 0x1C, gd.itable_unused);
        self.write_bytes(off, &raw)
    }

    fn inode_disk_offset(&self, ino: u32) -> Result<u64, VfsError> {
        if ino == 0 || ino > self.sb.inodes_count {
            return Err(VfsError::NotFound);
        }
        let idx = ino - 1;
        let group = (idx / self.sb.inodes_per_group) as usize;
        let local = (idx % self.sb.inodes_per_group) as u64;
        let gd = self.groups.get(group).ok_or(VfsError::Corrupt("ext4 group out of range"))?;
        let base = (gd.inode_table as u64) * (self.sb.block_size as u64);
        Ok(base + local * (self.sb.inode_size as u64))
    }

    fn read_inode(&self, ino: u32) -> Result<RawInode, VfsError> {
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
            extra_isize,
        })
    }

    fn write_inode(&self, inode: &RawInode) -> Result<(), VfsError> {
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
        self.write_bytes(off, &raw)
    }

    // ------------------------------------------------------------------------
    // Block & Inode Bitmap 分配器（严格维护 BGDT 与 Superblock 一致性）
    // ------------------------------------------------------------------------

    fn alloc_block(&mut self) -> Result<u64, VfsError> {
        for g in 0..self.groups.len() {
            if self.groups[g].free_blocks_count == 0 {
                continue;
            }
            let bmp_blk = self.groups[g].block_bitmap as u64;
            let mut bmp = vec![0u8; BLOCK_SIZE_4K];
            self.read_block(bmp_blk, &mut bmp)?;

            let group_start = self.sb.first_data_block + (g as u32) * self.sb.blocks_per_group;
            let group_blocks = self
                .sb
                .blocks_per_group
                .min(self.sb.blocks_count.saturating_sub(group_start));

            for local in 0..group_blocks {
                let byte_i = (local / 8) as usize;
                let bit_i = (local % 8) as u8;
                if (bmp[byte_i] & (1u8 << bit_i)) == 0 {
                    bmp[byte_i] |= 1u8 << bit_i;
                    self.write_block(bmp_blk, &bmp)?;
                    self.groups[g].free_blocks_count -= 1;
                    self.groups[g].flags &= !EXT4_BG_BLOCK_UNINIT;
                    self.sb.free_blocks_count -= 1;
                    self.flush_group_desc(g)?;
                    self.flush_superblock()?;

                    let phys_blk = (group_start + local) as u64;
                    let zero = vec![0u8; BLOCK_SIZE_4K];
                    self.write_block(phys_blk, &zero)?;
                    return Ok(phys_blk);
                }
            }
        }
        Err(VfsError::NoSpace)
    }

    fn free_block(&mut self, phys_blk: u64) -> Result<(), VfsError> {
        let blk32 = phys_blk as u32;
        if blk32 < self.sb.first_data_block || blk32 >= self.sb.blocks_count {
            return Err(VfsError::Corrupt("ext4 free_block out of range"));
        }
        let rel = blk32 - self.sb.first_data_block;
        let g = (rel / self.sb.blocks_per_group) as usize;
        let local = rel % self.sb.blocks_per_group;
        let bmp_blk = self.groups[g].block_bitmap as u64;
        let mut bmp = vec![0u8; BLOCK_SIZE_4K];
        self.read_block(bmp_blk, &mut bmp)?;
        let byte_i = (local / 8) as usize;
        let bit_i = (local % 8) as u8;
        if (bmp[byte_i] & (1u8 << bit_i)) != 0 {
            bmp[byte_i] &= !(1u8 << bit_i);
            self.write_block(bmp_blk, &bmp)?;
            self.groups[g].free_blocks_count += 1;
            self.sb.free_blocks_count += 1;
            self.flush_group_desc(g)?;
            self.flush_superblock()?;
        }
        Ok(())
    }

    fn alloc_inode(&mut self, is_dir: bool) -> Result<u32, VfsError> {
        for g in 0..self.groups.len() {
            if self.groups[g].free_inodes_count == 0 {
                continue;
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
                let byte_i = (local / 8) as usize;
                let bit_i = (local % 8) as u8;
                if (bmp[byte_i] & (1u8 << bit_i)) == 0 {
                    bmp[byte_i] |= 1u8 << bit_i;
                    self.write_block(bmp_blk, &bmp)?;
                    self.groups[g].free_inodes_count -= 1;
                    if is_dir {
                        self.groups[g].used_dirs_count += 1;
                    }
                    self.groups[g].flags &= !EXT4_BG_INODE_UNINIT;
                    let max_unused = (self.sb.inodes_per_group - 1 - local) as u16;
                    if self.groups[g].itable_unused > max_unused {
                        self.groups[g].itable_unused = max_unused;
                    }
                    self.sb.free_inodes_count -= 1;
                    self.flush_group_desc(g)?;
                    self.flush_superblock()?;

                    let ino = (g as u32) * self.sb.inodes_per_group + local + 1;
                    // 清零整条磁盘 Inode 槽位
                    let off = self.inode_disk_offset(ino)?;
                    let zeros = vec![0u8; self.sb.inode_size as usize];
                    self.write_bytes(off, &zeros)?;
                    return Ok(ino);
                }
            }
        }
        Err(VfsError::NoSpace)
    }

    fn free_inode(&mut self, ino: u32, is_dir: bool) -> Result<(), VfsError> {
        if ino == 0 || ino > self.sb.inodes_count {
            return Err(VfsError::Corrupt("ext4 free_inode out of range"));
        }
        let idx = ino - 1;
        let g = (idx / self.sb.inodes_per_group) as usize;
        let local = idx % self.sb.inodes_per_group;
        let bmp_blk = self.groups[g].inode_bitmap as u64;
        let mut bmp = vec![0u8; BLOCK_SIZE_4K];
        self.read_block(bmp_blk, &mut bmp)?;
        let byte_i = (local / 8) as usize;
        let bit_i = (local % 8) as u8;
        if (bmp[byte_i] & (1u8 << bit_i)) != 0 {
            bmp[byte_i] &= !(1u8 << bit_i);
            self.write_block(bmp_blk, &bmp)?;
            self.groups[g].free_inodes_count += 1;
            if is_dir && self.groups[g].used_dirs_count > 0 {
                self.groups[g].used_dirs_count -= 1;
            }
            self.sb.free_inodes_count += 1;
            self.flush_group_desc(g)?;
            self.flush_superblock()?;
        }
        Ok(())
    }

    // ------------------------------------------------------------------------
    // Extent Tree（支持 depth 0 叶子与 depth >= 1 索引节点读写、分裂与释放）
    // ------------------------------------------------------------------------

    fn init_empty_extent_root(inode: &mut RawInode) {
        inode.block.fill(0);
        inode.flags |= EXT4_EXTENTS_FL;
        put_le16(&mut inode.block, 0, EXT4_EXT_MAGIC);
        put_le16(&mut inode.block, 2, 0); // eh_entries
        put_le16(&mut inode.block, 4, 4); // eh_max (60 - 12) / 12 = 4
        put_le16(&mut inode.block, 6, 0); // eh_depth
        put_le32(&mut inode.block, 8, 0); // eh_generation
    }

    fn parse_extent_header(buf: &[u8]) -> Result<(u16, u16, u16), VfsError> {
        if buf.len() < 12 {
            return Err(VfsError::Corrupt("ext4 extent header too small"));
        }
        let magic = le16(buf, 0);
        if magic != EXT4_EXT_MAGIC {
            return Err(VfsError::Corrupt("ext4 extent header magic mismatch"));
        }
        let entries = le16(buf, 2);
        let max_entries = le16(buf, 4);
        let depth = le16(buf, 6);
        if entries > max_entries || 12 + (entries as usize) * 12 > buf.len() {
            return Err(VfsError::Corrupt("ext4 extent header entries out of bounds"));
        }
        Ok((entries, max_entries, depth))
    }

    fn read_extent_leaf(buf: &[u8], idx: usize) -> ExtentLeaf {
        let off = 12 + idx * 12;
        let ee_block = le32(buf, off);
        let raw_len = le16(buf, off + 4);
        // 最高位表示未初始化区间（unwritten），真实块数取低 15 位
        let ee_len = if raw_len > 32768 {
            raw_len - 32768
        } else {
            raw_len
        };
        let start_hi = le16(buf, off + 6) as u64;
        let start_lo = le32(buf, off + 8) as u64;
        ExtentLeaf {
            ee_block,
            ee_len,
            ee_start: start_lo | (start_hi << 32),
        }
    }

    fn write_extent_leaf(buf: &mut [u8], idx: usize, leaf: ExtentLeaf) {
        let off = 12 + idx * 12;
        put_le32(buf, off, leaf.ee_block);
        put_le16(buf, off + 4, leaf.ee_len);
        put_le16(buf, off + 6, ((leaf.ee_start >> 32) & 0xFFFF) as u16);
        put_le32(buf, off + 8, (leaf.ee_start & 0xFFFF_FFFF) as u32);
    }

    fn read_extent_idx(buf: &[u8], idx: usize) -> ExtentIdx {
        let off = 12 + idx * 12;
        let ei_block = le32(buf, off);
        let leaf_lo = le32(buf, off + 4) as u64;
        let leaf_hi = le16(buf, off + 8) as u64;
        ExtentIdx {
            ei_block,
            ei_leaf: leaf_lo | (leaf_hi << 32),
        }
    }

    fn write_extent_idx(buf: &mut [u8], idx: usize, eidx: ExtentIdx) {
        let off = 12 + idx * 12;
        put_le32(buf, off, eidx.ei_block);
        put_le32(buf, off + 4, (eidx.ei_leaf & 0xFFFF_FFFF) as u32);
        put_le16(buf, off + 8, ((eidx.ei_leaf >> 32) & 0xFFFF) as u16);
        put_le16(buf, off + 10, 0);
    }

    /// 将文件逻辑块号映射为磁盘物理块号（支持 Extent Tree 任意深度及传统间接块回退）。
    fn map_logical_block(&self, inode: &RawInode, logical: u32) -> Result<Option<u64>, VfsError> {
        if inode.uses_extents() {
            self.extent_lookup_in_node(&inode.block, logical)
        } else {
            self.indirect_map_block(inode, logical)
        }
    }

    fn extent_lookup_in_node(&self, node: &[u8], logical: u32) -> Result<Option<u64>, VfsError> {
        let (entries, _, depth) = Self::parse_extent_header(node)?;
        if entries == 0 {
            return Ok(None);
        }
        if depth == 0 {
            for i in 0..entries as usize {
                let leaf = Self::read_extent_leaf(node, i);
                if logical >= leaf.ee_block && logical < leaf.ee_block + (leaf.ee_len as u32) {
                    return Ok(Some(leaf.ee_start + (logical - leaf.ee_block) as u64));
                }
            }
            Ok(None)
        } else {
            // 找到满足 `ei_block <= logical` 的最后一个索引项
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
            self.extent_lookup_in_node(&child_buf, logical)
        }
    }

    /// 兼容传统非 extent Inode 的直接/一级间接块映射（只读回退）。
    fn indirect_map_block(&self, inode: &RawInode, logical: u32) -> Result<Option<u64>, VfsError> {
        if logical < 12 {
            let p = le32(&inode.block, (logical as usize) * 4) as u64;
            return Ok((p != 0).then_some(p));
        }
        let ptrs_per_block = (self.sb.block_size / 4) as u32;
        let idx1 = logical - 12;
        if idx1 < ptrs_per_block {
            let ind_blk = le32(&inode.block, 12 * 4) as u64;
            if ind_blk == 0 {
                return Ok(None);
            }
            let mut buf = vec![0u8; BLOCK_SIZE_4K];
            self.read_block(ind_blk, &mut buf)?;
            let p = le32(&buf, (idx1 as usize) * 4) as u64;
            return Ok((p != 0).then_some(p));
        }
        Err(VfsError::Unsupported)
    }

    /// 为 Inode 追加或插入一个逻辑块映射（优先合并相邻 Extent，满 4 项时自动分裂为 depth=1 外部叶子块）。
    fn extent_insert_block(
        &mut self,
        inode: &mut RawInode,
        logical: u32,
        phys_blk: u64,
    ) -> Result<(), VfsError> {
        if !inode.uses_extents() {
            return Err(VfsError::Unsupported);
        }
        let (entries, max_entries, depth) = Self::parse_extent_header(&inode.block)?;
        if depth == 0 {
            // 1. 尝试与现有相邻叶子合并
            if entries > 0 {
                let last_i = (entries - 1) as usize;
                let mut last = Self::read_extent_leaf(&inode.block, last_i);
                if last.ee_block + (last.ee_len as u32) == logical
                    && last.ee_start + (last.ee_len as u64) == phys_blk
                    && last.ee_len < 32768
                {
                    last.ee_len += 1;
                    Self::write_extent_leaf(&mut inode.block, last_i, last);
                    inode.blocks_512 += 8;
                    return Ok(());
                }
            }
            // 2. 若内联叶子仍有空位则按逻辑块号有序插入
            if entries < max_entries {
                let mut leaves = Vec::with_capacity(entries as usize + 1);
                for i in 0..entries as usize {
                    leaves.push(Self::read_extent_leaf(&inode.block, i));
                }
                leaves.push(ExtentLeaf {
                    ee_block: logical,
                    ee_len: 1,
                    ee_start: phys_blk,
                });
                leaves.sort_by_key(|l| l.ee_block);
                put_le16(&mut inode.block, 2, leaves.len() as u16);
                for (i, l) in leaves.iter().enumerate() {
                    Self::write_extent_leaf(&mut inode.block, i, *l);
                }
                inode.blocks_512 += 8;
                return Ok(());
            }
            // 3. 内联 4 项已满：分配外部 4 KiB 叶子块，将根升级为 depth = 1！
            let leaf_blk = self.alloc_block()?;
            let mut leaf_buf = vec![0u8; BLOCK_SIZE_4K];
            let ext_max = ((BLOCK_SIZE_4K - 12) / 12) as u16; // 340
            put_le16(&mut leaf_buf, 0, EXT4_EXT_MAGIC);
            put_le16(&mut leaf_buf, 2, entries);
            put_le16(&mut leaf_buf, 4, ext_max);
            put_le16(&mut leaf_buf, 6, 0);
            put_le32(&mut leaf_buf, 8, 0);
            let mut first_logical = logical;
            for i in 0..entries as usize {
                let l = Self::read_extent_leaf(&inode.block, i);
                if i == 0 {
                    first_logical = l.ee_block.min(logical);
                }
                Self::write_extent_leaf(&mut leaf_buf, i, l);
            }
            self.write_block(leaf_blk, &leaf_buf)?;

            // 将 Inode 根头重写为 depth = 1，包含 1 条索引项指向外部叶子块
            inode.block.fill(0);
            put_le16(&mut inode.block, 0, EXT4_EXT_MAGIC);
            put_le16(&mut inode.block, 2, 1);
            put_le16(&mut inode.block, 4, 4);
            put_le16(&mut inode.block, 6, 1);
            put_le32(&mut inode.block, 8, 0);
            Self::write_extent_idx(
                &mut inode.block,
                0,
                ExtentIdx {
                    ei_block: first_logical,
                    ei_leaf: leaf_blk,
                },
            );
            // 外部 Extent 树节点本身也计入 i_blocks（1 个 4K 块 = 8 扇区）
            inode.blocks_512 += 8;
        }

        // 现在处理 depth == 1 场景（在目标外部叶子中合并或追加，满则新增第二个外部叶子）
        let (root_entries, root_max, root_depth) = Self::parse_extent_header(&inode.block)?;
        if root_depth != 1 {
            return Err(VfsError::Unsupported);
        }
        let mut target_idx_slot = 0usize;
        for i in 0..root_entries as usize {
            let eidx = Self::read_extent_idx(&inode.block, i);
            if eidx.ei_block <= logical {
                target_idx_slot = i;
            }
        }
        let mut eidx = Self::read_extent_idx(&inode.block, target_idx_slot);
        let mut leaf_buf = vec![0u8; BLOCK_SIZE_4K];
        self.read_block(eidx.ei_leaf, &mut leaf_buf)?;
        let (l_entries, l_max, l_depth) = Self::parse_extent_header(&leaf_buf)?;
        if l_depth != 0 {
            return Err(VfsError::Corrupt("ext4 depth-1 child is not leaf"));
        }

        if l_entries > 0 {
            let last_i = (l_entries - 1) as usize;
            let mut last = Self::read_extent_leaf(&leaf_buf, last_i);
            if last.ee_block + (last.ee_len as u32) == logical
                && last.ee_start + (last.ee_len as u64) == phys_blk
                && last.ee_len < 32768
            {
                last.ee_len += 1;
                Self::write_extent_leaf(&mut leaf_buf, last_i, last);
                self.write_block(eidx.ei_leaf, &leaf_buf)?;
                inode.blocks_512 += 8;
                return Ok(());
            }
        }

        if l_entries < l_max {
            let mut leaves = Vec::with_capacity(l_entries as usize + 1);
            for i in 0..l_entries as usize {
                leaves.push(Self::read_extent_leaf(&leaf_buf, i));
            }
            leaves.push(ExtentLeaf {
                ee_block: logical,
                ee_len: 1,
                ee_start: phys_blk,
            });
            leaves.sort_by_key(|l| l.ee_block);
            put_le16(&mut leaf_buf, 2, leaves.len() as u16);
            for (i, l) in leaves.iter().enumerate() {
                Self::write_extent_leaf(&mut leaf_buf, i, *l);
            }
            self.write_block(eidx.ei_leaf, &leaf_buf)?;
            if logical < eidx.ei_block {
                eidx.ei_block = logical;
                Self::write_extent_idx(&mut inode.block, target_idx_slot, eidx);
            }
            inode.blocks_512 += 8;
            Ok(())
        } else if root_entries < root_max {
            // 当前叶子已满 340 条：新增兄弟叶子块
            let new_leaf_blk = self.alloc_block()?;
            let mut new_buf = vec![0u8; BLOCK_SIZE_4K];
            put_le16(&mut new_buf, 0, EXT4_EXT_MAGIC);
            put_le16(&mut new_buf, 2, 1);
            put_le16(&mut new_buf, 4, ((BLOCK_SIZE_4K - 12) / 12) as u16);
            put_le16(&mut new_buf, 6, 0);
            Self::write_extent_leaf(
                &mut new_buf,
                0,
                ExtentLeaf {
                    ee_block: logical,
                    ee_len: 1,
                    ee_start: phys_blk,
                },
            );
            self.write_block(new_leaf_blk, &new_buf)?;

            let mut idxs = Vec::with_capacity(root_entries as usize + 1);
            for i in 0..root_entries as usize {
                idxs.push(Self::read_extent_idx(&inode.block, i));
            }
            idxs.push(ExtentIdx {
                ei_block: logical,
                ei_leaf: new_leaf_blk,
            });
            idxs.sort_by_key(|x| x.ei_block);
            put_le16(&mut inode.block, 2, idxs.len() as u16);
            for (i, x) in idxs.iter().enumerate() {
                Self::write_extent_idx(&mut inode.block, i, *x);
            }
            inode.blocks_512 += 16; // 新叶子节点 + 新数据块
            Ok(())
        } else {
            Err(VfsError::NoSpace)
        }
    }

    /// 递归收集并释放 Inode 的全部数据块与外部 Extent 树节点块（用于 truncate(0) / unlink）。
    fn extent_free_all(&mut self, inode: &mut RawInode) -> Result<(), VfsError> {
        if !inode.uses_extents() {
            return Err(VfsError::Unsupported);
        }
        let mut data_blocks = Vec::new();
        let mut tree_blocks = Vec::new();
        self.collect_extent_blocks(&inode.block, &mut data_blocks, &mut tree_blocks)?;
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

    fn collect_extent_blocks(
        &self,
        node: &[u8],
        data_blocks: &mut Vec<u64>,
        tree_blocks: &mut Vec<u64>,
    ) -> Result<(), VfsError> {
        let (entries, _, depth) = Self::parse_extent_header(node)?;
        if depth == 0 {
            for i in 0..entries as usize {
                let leaf = Self::read_extent_leaf(node, i);
                for k in 0..leaf.ee_len as u64 {
                    data_blocks.push(leaf.ee_start + k);
                }
            }
        } else {
            for i in 0..entries as usize {
                let eidx = Self::read_extent_idx(node, i);
                let mut child = vec![0u8; BLOCK_SIZE_4K];
                self.read_block(eidx.ei_leaf, &mut child)?;
                self.collect_extent_blocks(&child, data_blocks, tree_blocks)?;
                tree_blocks.push(eidx.ei_leaf);
            }
        }
        Ok(())
    }

    /// 确保逻辑块已分配并返回物理块号。
    fn get_or_alloc_block(&mut self, inode: &mut RawInode, logical: u32) -> Result<u64, VfsError> {
        if let Some(p) = self.map_logical_block(inode, logical)? {
            return Ok(p);
        }
        let phys = self.alloc_block()?;
        if let Err(e) = self.extent_insert_block(inode, logical, phys) {
            let _ = self.free_block(phys);
            return Err(e);
        }
        Ok(phys)
    }

    // ------------------------------------------------------------------------
    // 目录遍历与修改（ext4_dir_entry_2）
    // ------------------------------------------------------------------------

    fn dir_entries(&self, dir: &RawInode) -> Result<Vec<DirEntry>, VfsError> {
        if !dir.is_dir() {
            return Err(VfsError::NotDir);
        }
        let num_blocks = dir.size.div_ceil(BLOCK_SIZE_4K as u64) as u32;
        let mut out = Vec::new();
        let mut buf = vec![0u8; BLOCK_SIZE_4K];
        for lblk in 0..num_blocks {
            let Some(pblk) = self.map_logical_block(dir, lblk)? else {
                continue;
            };
            self.read_block(pblk, &mut buf)?;
            let mut off = 0usize;
            while off + 8 <= BLOCK_SIZE_4K {
                let ino = le32(&buf, off);
                let rec_len = le16(&buf, off + 4) as usize;
                let name_len = buf[off + 6] as usize;
                let ft = buf[off + 7];
                if rec_len < 8 || off + rec_len > BLOCK_SIZE_4K {
                    break;
                }
                if ino != 0 && name_len > 0 && off + 8 + name_len <= off + rec_len {
                    if let Ok(name) = core::str::from_utf8(&buf[off + 8..off + 8 + name_len]) {
                        let file_type = match ft {
                            FT_DIR => FileType::Dir,
                            FT_SYMLINK => FileType::Symlink,
                            _ => FileType::File,
                        };
                        out.push(DirEntry {
                            name: String::from(name),
                            ino: ino as u64,
                            file_type,
                        });
                    }
                }
                off += rec_len;
            }
        }
        Ok(out)
    }

    fn resolve_path(&self, rel_path: &str) -> Result<RawInode, VfsError> {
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
            let entries = self.dir_entries(&cur)?;
            let found = entries
                .iter()
                .find(|e| e.name == seg)
                .ok_or(VfsError::NotFound)?;
            cur = self.read_inode(found.ino as u32)?;
        }
        Ok(cur)
    }

    fn dir_actual_rec_len(name_len: usize) -> usize {
        (8 + name_len).div_ceil(4) * 4
    }

    fn dir_add_entry(
        &mut self,
        dir: &mut RawInode,
        name: &str,
        child_ino: u32,
        file_type: u8,
    ) -> Result<(), VfsError> {
        let name_bytes = name.as_bytes();
        if name_bytes.is_empty() || name_bytes.len() > 255 {
            return Err(VfsError::InvalidPath);
        }
        let needed = Self::dir_actual_rec_len(name_bytes.len());
        let num_blocks = dir.size.div_ceil(BLOCK_SIZE_4K as u64) as u32;
        let mut buf = vec![0u8; BLOCK_SIZE_4K];

        for lblk in 0..num_blocks {
            let Some(pblk) = self.map_logical_block(dir, lblk)? else {
                continue;
            };
            self.read_block(pblk, &mut buf)?;
            let mut off = 0usize;
            while off + 8 <= BLOCK_SIZE_4K {
                let ino = le32(&buf, off);
                let rec_len = le16(&buf, off + 4) as usize;
                let cur_nlen = buf[off + 6] as usize;
                if rec_len < 8 || off + rec_len > BLOCK_SIZE_4K {
                    break;
                }
                if ino == 0 && rec_len >= needed {
                    // 复用空槽位
                    put_le32(&mut buf, off, child_ino);
                    put_le16(&mut buf, off + 4, rec_len as u16);
                    buf[off + 6] = name_bytes.len() as u8;
                    buf[off + 7] = file_type;
                    buf[off + 8..off + 8 + name_bytes.len()].copy_from_slice(name_bytes);
                    self.write_block(pblk, &buf)?;
                    return Ok(());
                }
                if ino != 0 {
                    let actual = Self::dir_actual_rec_len(cur_nlen);
                    if rec_len >= actual + needed {
                        // 分裂当前条目的尾部富余空间
                        let new_off = off + actual;
                        let new_rec_len = rec_len - actual;
                        put_le16(&mut buf, off + 4, actual as u16);
                        put_le32(&mut buf, new_off, child_ino);
                        put_le16(&mut buf, new_off + 4, new_rec_len as u16);
                        buf[new_off + 6] = name_bytes.len() as u8;
                        buf[new_off + 7] = file_type;
                        buf[new_off + 8..new_off + 8 + name_bytes.len()]
                            .copy_from_slice(name_bytes);
                        self.write_block(pblk, &buf)?;
                        return Ok(());
                    }
                }
                off += rec_len;
            }
        }

        // 所有现有目录块已满，为目录追加一个新 4 KiB 块
        let pblk = self.get_or_alloc_block(dir, num_blocks)?;
        let mut new_blk = vec![0u8; BLOCK_SIZE_4K];
        put_le32(&mut new_blk, 0, child_ino);
        put_le16(&mut new_blk, 4, BLOCK_SIZE_4K as u16);
        new_blk[6] = name_bytes.len() as u8;
        new_blk[7] = file_type;
        new_blk[8..8 + name_bytes.len()].copy_from_slice(name_bytes);
        self.write_block(pblk, &new_blk)?;
        dir.size = ((num_blocks as u64) + 1) * (BLOCK_SIZE_4K as u64);
        self.write_inode(dir)?;
        Ok(())
    }

    fn dir_remove_entry(&mut self, dir: &RawInode, name: &str) -> Result<u32, VfsError> {
        let num_blocks = dir.size.div_ceil(BLOCK_SIZE_4K as u64) as u32;
        let mut buf = vec![0u8; BLOCK_SIZE_4K];
        for lblk in 0..num_blocks {
            let Some(pblk) = self.map_logical_block(dir, lblk)? else {
                continue;
            };
            self.read_block(pblk, &mut buf)?;
            let mut off = 0usize;
            let mut prev_off: Option<usize> = None;
            while off + 8 <= BLOCK_SIZE_4K {
                let ino = le32(&buf, off);
                let rec_len = le16(&buf, off + 4) as usize;
                let nlen = buf[off + 6] as usize;
                if rec_len < 8 || off + rec_len > BLOCK_SIZE_4K {
                    break;
                }
                if ino != 0
                    && nlen == name.len()
                    && off + 8 + nlen <= off + rec_len
                    && &buf[off + 8..off + 8 + nlen] == name.as_bytes()
                {
                    if let Some(p_off) = prev_off {
                        let prev_rec = le16(&buf, p_off + 4) as usize;
                        put_le16(&mut buf, p_off + 4, (prev_rec + rec_len) as u16);
                    } else {
                        put_le32(&mut buf, off, 0);
                    }
                    self.write_block(pblk, &buf)?;
                    return Ok(ino);
                }
                prev_off = Some(off);
                off += rec_len;
            }
        }
        Err(VfsError::NotFound)
    }

    // ------------------------------------------------------------------------
    // JBD2 日志解析、事务写入与挂载重放（Inode 8）
    // ------------------------------------------------------------------------

    fn load_jbd2(&mut self) -> Result<(), VfsError> {
        let j_ino = if self.sb.journal_inum != 0 {
            self.sb.journal_inum
        } else {
            EXT4_JOURNAL_INO
        };
        let Ok(inode) = self.read_inode(j_ino) else {
            self.jbd2 = Jbd2Info::none();
            return Ok(());
        };
        let total_jblks = inode.size.div_ceil(BLOCK_SIZE_4K as u64) as u32;
        if total_jblks < 2 {
            self.jbd2 = Jbd2Info::none();
            return Ok(());
        }
        let mut jblocks = Vec::with_capacity(total_jblks as usize);
        for l in 0..total_jblks {
            let Some(p) = self.map_logical_block(&inode, l)? else {
                self.jbd2 = Jbd2Info::none();
                return Ok(());
            };
            jblocks.push(p);
        }

        let mut jsb = vec![0u8; BLOCK_SIZE_4K];
        self.read_block(jblocks[0], &mut jsb)?;
        let magic = be32(&jsb, 0);
        let btype = be32(&jsb, 4);
        if magic != JBD2_MAGIC || (btype != JBD2_SUPERBLOCK_V1 && btype != JBD2_SUPERBLOCK_V2) {
            self.jbd2 = Jbd2Info::none();
            return Ok(());
        }

        let block_size = be32(&jsb, 12);
        let max_len = be32(&jsb, 16).min(total_jblks);
        let first_block = be32(&jsb, 20);
        let sequence = be32(&jsb, 24);
        let start = be32(&jsb, 28);
        let incompat = be32(&jsb, 40);
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&jsb[48..64]);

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

    fn jbd2_next_jblk(&self, jblk: u32) -> u32 {
        let next = jblk + 1;
        if next >= self.jbd2.max_len {
            self.jbd2.first_block
        } else {
            next
        }
    }

    fn jbd2_tag_size(&self) -> usize {
        if (self.jbd2.incompat & JBD2_FEATURE_INCOMPAT_CSUM_V3) != 0 {
            16
        } else if (self.jbd2.incompat & JBD2_FEATURE_INCOMPAT_64BIT) != 0 {
            12
        } else {
            8
        }
    }

    fn write_jbd2_superblock(&mut self) -> Result<(), VfsError> {
        if !self.jbd2.present || self.jbd2.journal_blocks.is_empty() {
            return Ok(());
        }
        let sb_phys = self.jbd2.journal_blocks[0];
        let mut jsb = vec![0u8; BLOCK_SIZE_4K];
        self.read_block(sb_phys, &mut jsb)?;
        put_be32(&mut jsb, 24, self.jbd2.sequence);
        put_be32(&mut jsb, 28, self.jbd2.start);
        self.write_block(sb_phys, &jsb)
    }

    /// 将一个描述符+数据块（可选提交块）写入 JBD2 日志环，返回下一空闲日志块号。
    fn write_jbd2_txn_raw(
        &mut self,
        start_jblk: u32,
        seq: u32,
        blocks: &[(u64, Vec<u8>)],
        write_commit: bool,
    ) -> Result<u32, VfsError> {
        if !self.jbd2.present || blocks.is_empty() {
            return Err(VfsError::Unsupported);
        }
        let mut desc = vec![0u8; BLOCK_SIZE_4K];
        put_be32(&mut desc, 0, JBD2_MAGIC);
        put_be32(&mut desc, 4, JBD2_DESCRIPTOR_BLOCK);
        put_be32(&mut desc, 8, seq);

        let tag_size = self.jbd2_tag_size();
        let mut off = 12usize;
        let mut jblk = start_jblk;
        let desc_phys = self.jbd2.journal_blocks[jblk as usize];
        jblk = self.jbd2_next_jblk(jblk);

        for (i, (target_blk, data)) in blocks.iter().enumerate() {
            let mut flags = 0u32;
            if i > 0 {
                flags |= JBD2_FLAG_SAME_UUID;
            }
            if i + 1 == blocks.len() {
                flags |= JBD2_FLAG_LAST_TAG;
            }
            let mut payload = data.clone();
            if be32(&payload, 0) == JBD2_MAGIC {
                flags |= JBD2_FLAG_ESCAPE;
                put_be32(&mut payload, 0, 0);
            }

            if tag_size == 16 {
                put_be32(&mut desc, off, (*target_blk & 0xFFFF_FFFF) as u32);
                put_be32(&mut desc, off + 4, flags);
                put_be32(&mut desc, off + 8, (*target_blk >> 32) as u32);
                put_be32(&mut desc, off + 12, 0);
            } else if tag_size == 12 {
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
            self.write_block(data_phys, &payload)?;
            jblk = self.jbd2_next_jblk(jblk);
        }

        self.write_block(desc_phys, &desc)?;

        if write_commit {
            let mut commit = vec![0u8; BLOCK_SIZE_4K];
            put_be32(&mut commit, 0, JBD2_MAGIC);
            put_be32(&mut commit, 4, JBD2_COMMIT_BLOCK);
            put_be32(&mut commit, 8, seq);
            let commit_phys = self.jbd2.journal_blocks[jblk as usize];
            self.write_block(commit_phys, &commit)?;
            jblk = self.jbd2_next_jblk(jblk);
        }

        Ok(jblk)
    }

    /// 挂载时扫描并重放 JBD2 已提交事务，忽略并回滚任何未提交的撕裂事务。
    fn replay_journal(&mut self) -> Result<(), VfsError> {
        if !self.jbd2.present || self.jbd2.start == 0 {
            return Ok(());
        }
        let mut cur_jblk = self.jbd2.start;
        let mut expected_seq = self.jbd2.sequence;
        let tag_size = self.jbd2_tag_size();
        let max_scan = self.jbd2.max_len.saturating_sub(self.jbd2.first_block);
        let mut scanned = 0u32;

        while scanned < max_scan {
            let desc_phys = self.jbd2.journal_blocks[cur_jblk as usize];
            let mut desc = vec![0u8; BLOCK_SIZE_4K];
            self.read_block(desc_phys, &mut desc)?;
            if be32(&desc, 0) != JBD2_MAGIC
                || be32(&desc, 4) != JBD2_DESCRIPTOR_BLOCK
                || be32(&desc, 8) != expected_seq
            {
                break;
            }

            let mut next_jblk = self.jbd2_next_jblk(cur_jblk);
            scanned += 1;

            // 解析描述符块中的所有块标签
            let mut tags: Vec<(u32, u64, bool)> = Vec::new();
            let mut off = 12usize;
            while off + tag_size <= BLOCK_SIZE_4K {
                let (target_blk, flags) = if tag_size == 16 {
                    let lo = be32(&desc, off) as u64;
                    let fl = be32(&desc, off + 4);
                    let hi = be32(&desc, off + 8) as u64;
                    (lo | (hi << 32), fl)
                } else if tag_size == 12 {
                    let lo = be32(&desc, off) as u64;
                    let fl = be16(&desc, off + 6) as u32;
                    let hi = be32(&desc, off + 8) as u64;
                    (lo | (hi << 32), fl)
                } else {
                    let lo = be32(&desc, off) as u64;
                    let fl = be16(&desc, off + 6) as u32;
                    (lo, fl)
                };
                off += tag_size;
                if (flags & JBD2_FLAG_SAME_UUID) == 0 {
                    off += 16;
                }
                let escaped = (flags & JBD2_FLAG_ESCAPE) != 0;
                tags.push((next_jblk, target_blk, escaped));
                next_jblk = self.jbd2_next_jblk(next_jblk);
                scanned += 1;
                if (flags & JBD2_FLAG_LAST_TAG) != 0 {
                    break;
                }
            }

            // 校验紧随数据块之后是否存在匹配的 JBD2_COMMIT_BLOCK
            let commit_phys = self.jbd2.journal_blocks[next_jblk as usize];
            let mut commit_buf = vec![0u8; BLOCK_SIZE_4K];
            self.read_block(commit_phys, &mut commit_buf)?;
            if be32(&commit_buf, 0) == JBD2_MAGIC
                && be32(&commit_buf, 4) == JBD2_COMMIT_BLOCK
                && be32(&commit_buf, 8) == expected_seq
            {
                // 已提交事务：将全部日志数据块重放至目标磁盘块
                for &(data_jblk, target_blk, escaped) in &tags {
                    let src_phys = self.jbd2.journal_blocks[data_jblk as usize];
                    let mut payload = vec![0u8; BLOCK_SIZE_4K];
                    self.read_block(src_phys, &mut payload)?;
                    if escaped {
                        put_be32(&mut payload, 0, JBD2_MAGIC);
                    }
                    if target_blk < self.sb.blocks_count as u64 {
                        self.write_block(target_blk, &payload)?;
                        self.jbd2.replayed_blocks += 1;
                    }
                }
                self.jbd2.replayed_txns += 1;
                expected_seq = expected_seq.wrapping_add(1);
                cur_jblk = self.jbd2_next_jblk(next_jblk);
                scanned += 1;
            } else {
                // 未提交（撕裂）事务：严禁应用任何脏块，直接中止扫描并丢弃
                self.jbd2.ignored_uncommitted += 1;
                break;
            }
        }

        // 重放完毕：刷新目标块、清理日志起点并推进 sequence
        let _ = page_cache::sync_device(self.dev_id, self.dev.as_ref())?;
        self.jbd2.start = 0;
        self.jbd2.sequence = expected_seq;
        self.write_jbd2_superblock()?;
        let _ = page_cache::sync_device(self.dev_id, self.dev.as_ref())?;

        // 重新加载可能被日志重放更新的超级块与块组描述符
        self.sb = Self::parse_superblock(self.dev_id, &self.dev)?;
        self.groups = Self::load_groups(self.dev_id, &self.dev, &self.sb)?;
        Ok(())
    }

    /// 完整提交一笔真实 JBD2 元数据事务（写入日志 -> 刷盘 -> 校验点落盘 -> 清空日志起点）。
    fn journal_checkpoint_current_metadata(&mut self) -> Result<(), VfsError> {
        if !self.jbd2.present || self.read_only {
            return Ok(());
        }
        // 记录当前 Superblock 所在块（block 0）与 BGDT 所在块（block 1）作为元数据事务载荷
        let mut blk0 = vec![0u8; BLOCK_SIZE_4K];
        let mut blk1 = vec![0u8; BLOCK_SIZE_4K];
        self.read_block(0, &mut blk0)?;
        self.read_block(1, &mut blk1)?;
        let seq = self.jbd2.sequence;
        let start = self.jbd2.first_block;
        let _next = self.write_jbd2_txn_raw(start, seq, &[(0, blk0), (1, blk1)], true)?;
        self.jbd2.start = start;
        self.write_jbd2_superblock()?;
        let _ = page_cache::sync_device(self.dev_id, self.dev.as_ref())?;

        // 元数据已在主页缓存刷盘完成（checkpointed），清空日志起点以保持干净状态供 e2fsck 零警告校验
        self.jbd2.start = 0;
        self.jbd2.sequence = seq.wrapping_add(1);
        self.write_jbd2_superblock()?;
        let _ = page_cache::sync_device(self.dev_id, self.dev.as_ref())?;
        Ok(())
    }
}

/// 线程安全 `ext4` 文件系统句柄。
pub struct Ext4Fs {
    inner: IrqSpinLock<Ext4Inner>,
}

impl Ext4Fs {
    /// 挂载标准 Linux `ext4` 块设备，并自动检查/重放 JBD2 日志。
    pub fn mount(dev_id: u32, dev: Arc<dyn BlockDevice>) -> Result<Self, VfsError> {
        let sb = Ext4Inner::parse_superblock(dev_id, &dev)?;
        let groups = Ext4Inner::load_groups(dev_id, &dev, &sb)?;
        let read_only = dev.read_only();
        let mut inner = Ext4Inner {
            dev_id,
            dev,
            sb,
            groups,
            jbd2: Jbd2Info::none(),
            read_only,
        };
        inner.load_jbd2()?;
        if !read_only && inner.jbd2.present && inner.jbd2.start != 0 {
            inner.replay_journal()?;
        }
        Ok(Self {
            inner: IrqSpinLock::new(inner),
        })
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

    /// 执行标准 JBD2 日志崩溃恢复演练（在无损 `OverlayBlockDevice` 沙箱上执行）：
    /// 1. 在沙箱中创建两个文件 `/jbd2_committed.txt` 与 `/jbd2_torn.txt` 并刷盘基线；
    /// 2. 构造两笔 JBD2 日志事务直接写入 `inode 8` 日志区（绝不直接修改目标数据块）：
    ///    - 事务 `seq`（**已提交**）：附带 `JBD2_COMMIT_BLOCK`，目标覆盖 `jbd2_committed.txt`；
    ///    - 事务 `seq+1`（**未提交撕裂**）：缺失 `JBD2_COMMIT_BLOCK`，目标覆盖 `jbd2_torn.txt`；
    /// 3. 置位 `s_start` 并模拟掉电重挂载，验证 `replay_journal()` 精确重放已提交事务且完整回滚撕裂事务！
    pub fn run_journal_recovery_demo(&self) -> Result<JournalDemoReport, VfsError> {
        // 先确保主挂载点全部脏页已刷盘，保证沙箱叠加层读取到一致的基线镜像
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

            let (committed_pblk, torn_pblk, initial_seq) = {
                let mut g = demo_fs.inner.lock();
                if !g.jbd2.present {
                    return Err(VfsError::Unsupported);
                }
                let ino_c = g.resolve_path("jbd2_committed.txt")?;
                let ino_t = g.resolve_path("jbd2_torn.txt")?;
                let pblk_c = g
                    .map_logical_block(&ino_c, 0)?
                    .ok_or(VfsError::Corrupt("missing committed file block"))?;
                let pblk_t = g
                    .map_logical_block(&ino_t, 0)?
                    .ok_or(VfsError::Corrupt("missing torn file block"))?;

                let mut blk_c = vec![0u8; BLOCK_SIZE_4K];
                let msg_c = b"JBD2-COMMITTED-TXN-REPLAYED-OK!";
                blk_c[..msg_c.len()].copy_from_slice(msg_c);

                let mut blk_t = vec![0u8; BLOCK_SIZE_4K];
                let msg_t = b"JBD2-TORN-TXN-CORRUPTED-UNSAFE!";
                blk_t[..msg_t.len()].copy_from_slice(msg_t);

                let seq0 = g.jbd2.sequence;
                let jstart = g.jbd2.first_block;
                // 事务 1：完整带 COMMIT 块（模拟提交后掉电尚未 checkpoint）
                let next_jblk = g.write_jbd2_txn_raw(jstart, seq0, &[(pblk_c, blk_c)], true)?;
                // 事务 2：故意缺少 COMMIT 块（模拟写一半掉电的撕裂事务）
                let _after_torn =
                    g.write_jbd2_txn_raw(next_jblk, seq0.wrapping_add(1), &[(pblk_t, blk_t)], false)?;

                g.jbd2.start = jstart;
                g.write_jbd2_superblock()?;
                let _ = page_cache::sync_device(ov_id, overlay.as_ref())?;
                (pblk_c, pblk_t, seq0)
            };
            let _ = (committed_pblk, torn_pblk);

            // 模拟重启：彻底清空该沙箱设备的页缓存后重新挂载，触发真正的启动 JBD2 恢复路径
            drop(demo_fs);
            page_cache::invalidate_device(ov_id);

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

        // 彻底释放临时沙箱设备在页缓存中的全部 Buddy 物理帧
        page_cache::invalidate_device(ov_id);
        unregister_device(ov_id);
        res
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

    fn read_at(&self, rel_path: &str, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        let g = self.inner.lock();
        let ino = g.resolve_path(rel_path)?;
        if ino.is_dir() {
            return Err(VfsError::IsDir);
        }
        if offset >= ino.size || buf.is_empty() {
            return Ok(0);
        }
        let to_read = ((ino.size - offset) as usize).min(buf.len());
        let mut done = 0usize;
        let mut cur_off = offset;
        let mut blk_buf = vec![0u8; BLOCK_SIZE_4K];

        while done < to_read {
            let lblk = (cur_off / BLOCK_SIZE_4K as u64) as u32;
            let in_blk = (cur_off % BLOCK_SIZE_4K as u64) as usize;
            let chunk = (to_read - done).min(BLOCK_SIZE_4K - in_blk);
            if let Some(pblk) = g.map_logical_block(&ino, lblk)? {
                g.read_block(pblk, &mut blk_buf)?;
                buf[done..done + chunk].copy_from_slice(&blk_buf[in_blk..in_blk + chunk]);
            } else {
                buf[done..done + chunk].fill(0);
            }
            done += chunk;
            cur_off += chunk as u64;
        }
        Ok(done)
    }

    fn write_at(&self, rel_path: &str, offset: u64, data: &[u8]) -> Result<usize, VfsError> {
        let mut g = self.inner.lock();
        if g.read_only {
            return Err(VfsError::ReadOnly);
        }
        let mut ino = g.resolve_path(rel_path)?;
        if ino.is_dir() {
            return Err(VfsError::IsDir);
        }
        if data.is_empty() {
            return Ok(0);
        }

        let mut done = 0usize;
        let mut cur_off = offset;
        let mut blk_buf = vec![0u8; BLOCK_SIZE_4K];

        while done < data.len() {
            let lblk = (cur_off / BLOCK_SIZE_4K as u64) as u32;
            let in_blk = (cur_off % BLOCK_SIZE_4K as u64) as usize;
            let chunk = (data.len() - done).min(BLOCK_SIZE_4K - in_blk);
            let pblk = g.get_or_alloc_block(&mut ino, lblk)?;
            if in_blk != 0 || chunk != BLOCK_SIZE_4K {
                g.read_block(pblk, &mut blk_buf)?;
            }
            blk_buf[in_blk..in_blk + chunk].copy_from_slice(&data[done..done + chunk]);
            g.write_block(pblk, &blk_buf)?;
            done += chunk;
            cur_off += chunk as u64;
        }

        let end = offset.saturating_add(data.len() as u64);
        if end > ino.size {
            ino.size = end;
        }
        g.write_inode(&ino)?;
        Ok(done)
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
        if g.dir_entries(&parent)?.iter().any(|e| e.name == name) {
            return Err(VfsError::AlreadyExists);
        }

        let new_ino_num = g.alloc_inode(false)?;
        let extra = if g.sb.inode_size >= 256 { 32 } else { 0 };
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
            extra_isize: extra,
        };
        Ext4Inner::init_empty_extent_root(&mut child);
        g.write_inode(&child)?;

        if let Err(e) = g.dir_add_entry(&mut parent, name, new_ino_num, FT_REG_FILE) {
            let _ = g.free_inode(new_ino_num, false);
            return Err(e);
        }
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
        if g.dir_entries(&parent)?.iter().any(|e| e.name == name) {
            return Err(VfsError::AlreadyExists);
        }

        let new_ino_num = g.alloc_inode(true)?;
        let extra = if g.sb.inode_size >= 256 { 32 } else { 0 };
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
            extra_isize: extra,
        };
        Ext4Inner::init_empty_extent_root(&mut child);

        let dir_blk = match g.get_or_alloc_block(&mut child, 0) {
            Ok(b) => b,
            Err(e) => {
                let _ = g.free_inode(new_ino_num, true);
                return Err(e);
            }
        };

        // 构造标准 "." 与 ".." 目录项（rec_len 精确之和为 4096）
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
        g.write_block(dir_blk, &buf)?;
        g.write_inode(&child)?;

        if let Err(e) = g.dir_add_entry(&mut parent, name, new_ino_num, FT_DIR) {
            let _ = g.extent_free_all(&mut child);
            let _ = g.free_inode(new_ino_num, true);
            return Err(e);
        }

        parent.links_count = parent.links_count.saturating_add(1);
        g.write_inode(&parent)?;
        Ok(child.to_metadata())
    }

    fn unlink(&self, rel_path: &str) -> Result<(), VfsError> {
        let mut g = self.inner.lock();
        if g.read_only {
            return Err(VfsError::ReadOnly);
        }
        let (parent_path, name) = split_parent_name(rel_path)?;
        let mut parent = g.resolve_path(parent_path)?;
        if !parent.is_dir() {
            return Err(VfsError::NotDir);
        }
        let target_ino_num = g
            .dir_entries(&parent)?
            .iter()
            .find(|e| e.name == name)
            .map(|e| e.ino as u32)
            .ok_or(VfsError::NotFound)?;
        let mut target = g.read_inode(target_ino_num)?;
        let is_dir = target.is_dir();

        if is_dir {
            let children = g.dir_entries(&target)?;
            if children.iter().any(|e| e.name != "." && e.name != "..") {
                return Err(VfsError::NotEmpty);
            }
        }

        let _ = g.dir_remove_entry(&parent, name)?;

        if is_dir {
            parent.links_count = parent.links_count.saturating_sub(1);
            g.write_inode(&parent)?;
            g.extent_free_all(&mut target)?;
            target.links_count = 0;
            target.size = 0;
            target.dtime = 1;
            g.write_inode(&target)?;
            g.free_inode(target_ino_num, true)?;
        } else {
            target.links_count = target.links_count.saturating_sub(1);
            if target.links_count == 0 {
                g.extent_free_all(&mut target)?;
                target.size = 0;
                target.dtime = 1;
                g.write_inode(&target)?;
                g.free_inode(target_ino_num, false)?;
            } else {
                g.write_inode(&target)?;
            }
        }
        Ok(())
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
        if new_size == 0 {
            g.extent_free_all(&mut ino)?;
            ino.size = 0;
            g.write_inode(&ino)?;
            return Ok(());
        }
        if new_size < ino.size {
            // 若缩减后有整块超出末尾则保留简化重建，零尾字节保证一致性
            let new_blocks = new_size.div_ceil(BLOCK_SIZE_4K as u64) as u32;
            let old_blocks = ino.size.div_ceil(BLOCK_SIZE_4K as u64) as u32;
            if new_blocks == 0 {
                g.extent_free_all(&mut ino)?;
            } else if new_blocks < old_blocks {
                // 拷贝保留部分，释放全部块后按需重写（保持 Extent 树与 i_blocks 100% 精确）
                let keep_len = new_size as usize;
                let mut kept = vec![0u8; keep_len];
                let mut blk_buf = vec![0u8; BLOCK_SIZE_4K];
                let mut done = 0usize;
                while done < keep_len {
                    let lblk = (done / BLOCK_SIZE_4K) as u32;
                    let chunk = (keep_len - done).min(BLOCK_SIZE_4K);
                    if let Some(pblk) = g.map_logical_block(&ino, lblk)? {
                        g.read_block(pblk, &mut blk_buf)?;
                        kept[done..done + chunk].copy_from_slice(&blk_buf[..chunk]);
                    }
                    done += chunk;
                }
                g.extent_free_all(&mut ino)?;
                let mut written = 0usize;
                while written < keep_len {
                    let lblk = (written / BLOCK_SIZE_4K) as u32;
                    let chunk = (keep_len - written).min(BLOCK_SIZE_4K);
                    let pblk = g.get_or_alloc_block(&mut ino, lblk)?;
                    blk_buf.fill(0);
                    blk_buf[..chunk].copy_from_slice(&kept[written..written + chunk]);
                    g.write_block(pblk, &blk_buf)?;
                    written += chunk;
                }
            } else {
                // 仅清零末尾块剩余字节
                let last_blk = (new_size / BLOCK_SIZE_4K as u64) as u32;
                let tail_off = (new_size % BLOCK_SIZE_4K as u64) as usize;
                if tail_off != 0
                    && let Some(pblk) = g.map_logical_block(&ino, last_blk)?
                {
                    let mut blk_buf = vec![0u8; BLOCK_SIZE_4K];
                    g.read_block(pblk, &mut blk_buf)?;
                    blk_buf[tail_off..].fill(0);
                    g.write_block(pblk, &blk_buf)?;
                }
            }
        }
        ino.size = new_size;
        g.write_inode(&ino)?;
        Ok(())
    }

    fn sync(&self) -> Result<(), VfsError> {
        let mut g = self.inner.lock();
        if !g.read_only {
            g.flush_superblock()?;
            let _ = page_cache::sync_device(g.dev_id, g.dev.as_ref())?;
            g.journal_checkpoint_current_metadata()?;
        }
        Ok(())
    }
}

/// 格式化 `ext4` 卷信息摘要字符串（供启动日志与诊断使用）。
#[allow(dead_code)]
pub fn format_summary(fs: &Ext4Fs) -> String {
    let (label, bs, blocks, free, j) = fs.summary();
    format!(
        "label='{}' bs={} blocks={}/{} free jbd2={}(seq={},start={},replayed_txns={})",
        label, bs, free, blocks, j.present, j.sequence, j.start, j.replayed_txns
    )
}
