//! `ext4` 磁盘结构布局、特性白名单常量、端序读写辅助与核心数据结构定义。

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::drivers::block::{BLOCK_SIZE_4K, BlockDevice};
use crate::fs::vfs::{FileType, Metadata, VfsError};

pub(super) const EXT4_SUPER_OFFSET: u64 = 1024;
pub(super) const EXT4_SUPER_MAGIC: u16 = 0xEF53;
pub(super) const EXT4_ROOT_INO: u32 = 2;
pub(super) const EXT4_JOURNAL_INO: u32 = 8;

pub(super) const EXT4_INDEX_FL: u32 = 0x0000_1000;
pub(super) const EXT4_HUGE_FILE_FL: u32 = 0x0004_0000;
pub(super) const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
pub(super) const EXT4_EXT_MAGIC: u16 = 0xF30A;
pub(super) const EXT4_MAX_EXTENT_DEPTH: u16 = 5;
pub(super) const EXT4_MAX_EXTENT_VISITS: usize = 1024;
pub(super) const EXT4_MAX_GROUP_COUNT: u32 = 65536;
pub(super) const EXT4_MAX_FILE_BYTES: u64 = ((u32::MAX as u64) + 1) * (BLOCK_SIZE_4K as u64);

pub(super) const EXT4_BG_INODE_UNINIT: u16 = 0x0001;
pub(super) const EXT4_BG_BLOCK_UNINIT: u16 = 0x0002;

// ext4 特性标志位
pub(super) const EXT4_COMPAT_DIR_INDEX: u32 = 0x0020;
pub(super) const EXT4_COMPAT_ORPHAN_FILE: u32 = 0x1000;

pub(super) const EXT4_INCOMPAT_FILETYPE: u32 = 0x0002;
pub(super) const EXT4_INCOMPAT_RECOVER: u32 = 0x0004;
pub(super) const EXT4_INCOMPAT_EXTENTS: u32 = 0x0040;
pub(super) const EXT4_INCOMPAT_MOUNT_ALLOW: u32 =
    EXT4_INCOMPAT_FILETYPE | EXT4_INCOMPAT_RECOVER | EXT4_INCOMPAT_EXTENTS;

pub(super) const EXT4_RO_COMPAT_SPARSE_SUPER: u32 = 0x0001;
pub(super) const EXT4_RO_COMPAT_LARGE_FILE: u32 = 0x0002;
pub(super) const EXT4_RO_COMPAT_HUGE_FILE: u32 = 0x0008;
pub(super) const EXT4_RO_COMPAT_DIR_NLINK: u32 = 0x0020;
pub(super) const EXT4_RO_COMPAT_EXTRA_ISIZE: u32 = 0x0040;
pub(super) const EXT4_RO_COMPAT_RW_ALLOW: u32 = EXT4_RO_COMPAT_SPARSE_SUPER
    | EXT4_RO_COMPAT_LARGE_FILE
    | EXT4_RO_COMPAT_HUGE_FILE
    | EXT4_RO_COMPAT_DIR_NLINK
    | EXT4_RO_COMPAT_EXTRA_ISIZE;

pub(super) const S_IFMT: u16 = 0xF000;
pub(super) const S_IFREG: u16 = 0x8000;
pub(super) const S_IFDIR: u16 = 0x4000;
pub(super) const S_IFLNK: u16 = 0xA000;

pub(super) const FT_REG_FILE: u8 = 1;
pub(super) const FT_DIR: u8 = 2;
pub(super) const FT_SYMLINK: u8 = 7;

// JBD2 常量（大端编码）
pub(super) const JBD2_MAGIC: u32 = 0xC03B_3998;
pub(super) const JBD2_DESCRIPTOR_BLOCK: u32 = 1;
pub(super) const JBD2_COMMIT_BLOCK: u32 = 2;
pub(super) const JBD2_SUPERBLOCK_V1: u32 = 3;
pub(super) const JBD2_SUPERBLOCK_V2: u32 = 4;
pub(super) const JBD2_REVOKE_BLOCK: u32 = 5;

pub(super) const JBD2_FEATURE_COMPAT_CHECKSUM: u32 = 0x01;
pub(super) const JBD2_FEATURE_INCOMPAT_REVOKE: u32 = 0x01;
pub(super) const JBD2_FEATURE_INCOMPAT_64BIT: u32 = 0x02;
pub(super) const JBD2_FEATURE_INCOMPAT_ALLOW: u32 =
    JBD2_FEATURE_INCOMPAT_REVOKE | JBD2_FEATURE_INCOMPAT_64BIT;
pub(super) const JBD2_MAX_JOURNAL_BLOCKS: u32 = 65536;

pub(super) const JBD2_FLAG_ESCAPE: u32 = 1;
pub(super) const JBD2_FLAG_SAME_UUID: u32 = 2;
pub(super) const JBD2_FLAG_DELETED: u32 = 4;
pub(super) const JBD2_FLAG_LAST_TAG: u32 = 8;
pub(super) const JBD2_FLAG_KNOWN_MASK: u32 =
    JBD2_FLAG_ESCAPE | JBD2_FLAG_SAME_UUID | JBD2_FLAG_DELETED | JBD2_FLAG_LAST_TAG;

#[inline]
pub(super) fn le16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
#[inline]
pub(super) fn le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
#[inline]
pub(super) fn put_le16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
#[inline]
pub(super) fn put_le32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
#[inline]
pub(super) fn be16(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}
#[inline]
pub(super) fn be32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
#[inline]
pub(super) fn be64(b: &[u8], off: usize) -> u64 {
    u64::from_be_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}
#[inline]
pub(super) fn put_be16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_be_bytes());
}
#[inline]
pub(super) fn put_be32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_be_bytes());
}
#[inline]
pub(super) fn seq_le(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) <= 0
}

#[derive(Clone, Debug)]
pub(super) struct Superblock {
    pub(super) inodes_count: u32,
    pub(super) blocks_count: u32,
    pub(super) free_blocks_count: u32,
    pub(super) free_inodes_count: u32,
    pub(super) first_data_block: u32,
    pub(super) block_size: u32,
    pub(super) blocks_per_group: u32,
    pub(super) inodes_per_group: u32,
    pub(super) first_ino: u32,
    pub(super) inode_size: u16,
    pub(super) desc_size: u16,
    pub(super) compat: u32,
    pub(super) incompat: u32,
    pub(super) ro_compat: u32,
    pub(super) journal_inum: u32,
    pub(super) volume_name: String,
    pub(super) group_count: u32,
    pub(super) bgdt_blocks: u64,
    pub(super) itable_blocks_per_group: u64,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct GroupDesc {
    pub(super) block_bitmap: u32,
    pub(super) inode_bitmap: u32,
    pub(super) inode_table: u32,
    pub(super) free_blocks_count: u16,
    pub(super) free_inodes_count: u16,
    pub(super) used_dirs_count: u16,
    pub(super) flags: u16,
    pub(super) itable_unused: u16,
}

#[derive(Clone, Debug)]
pub(super) struct RawInode {
    pub(super) ino: u32,
    pub(super) mode: u16,
    pub(super) uid: u16,
    pub(super) gid: u16,
    pub(super) size: u64,
    pub(super) links_count: u16,
    pub(super) blocks_512: u32,
    pub(super) flags: u32,
    pub(super) dtime: u32,
    pub(super) block: [u8; 60],
    pub(super) file_acl_lo: u32,
    pub(super) extra_isize: u16,
}

impl RawInode {
    pub(super) fn file_type(&self) -> FileType {
        match self.mode & S_IFMT {
            S_IFDIR => FileType::Dir,
            S_IFLNK => FileType::Symlink,
            S_IFREG => FileType::File,
            _ => FileType::CharDev,
        }
    }

    #[inline]
    pub(super) fn is_reg(&self) -> bool {
        (self.mode & S_IFMT) == S_IFREG
    }

    #[inline]
    pub(super) fn is_dir(&self) -> bool {
        (self.mode & S_IFMT) == S_IFDIR
    }

    #[inline]
    pub(super) fn is_symlink(&self) -> bool {
        (self.mode & S_IFMT) == S_IFLNK
    }

    #[inline]
    pub(super) fn is_fast_symlink(&self) -> bool {
        self.is_symlink() && self.blocks_512 == 0 && self.size <= 60
    }

    #[inline]
    pub(super) fn uses_extents(&self) -> bool {
        (self.flags & EXT4_EXTENTS_FL) != 0
    }

    #[inline]
    pub(super) fn is_htree_dir(&self) -> bool {
        (self.flags & EXT4_INDEX_FL) != 0
    }

    #[inline]
    pub(super) fn is_huge_file(&self) -> bool {
        (self.flags & EXT4_HUGE_FILE_FL) != 0
    }

    pub(super) fn to_metadata(&self) -> Metadata {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ExtentLeaf {
    pub(super) ee_block: u32,
    /// 真实块数：`1..=32768`（已初始化）或 `1..=32767`（未写入）。
    pub(super) ee_len: u16,
    /// `true` 表示磁盘原始 `ee_len > 32768`（unwritten/preallocated 区间）。
    pub(super) unwritten: bool,
    pub(super) ee_start: u64,
}

impl ExtentLeaf {
    #[inline]
    pub(super) fn raw_len(self) -> u16 {
        if self.unwritten {
            32768u16.saturating_add(self.ee_len)
        } else {
            self.ee_len
        }
    }

    #[inline]
    pub(super) fn end_logical(self) -> u64 {
        (self.ee_block as u64) + (self.ee_len as u64)
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct ExtentIdx {
    pub(super) ei_block: u32,
    pub(super) ei_leaf: u64,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct MappedBlock {
    pub(super) phys_blk: u64,
    pub(super) unwritten: bool,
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
    pub(super) fn none() -> Self {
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
#[allow(dead_code)]
pub struct JournalDemoReport {
    pub initial_seq: u32,
    pub replayed_txns: u32,
    pub replayed_blocks: u32,
    pub ignored_uncommitted: u32,
    pub committed_data_verified: bool,
    pub torn_data_rolled_back: bool,
    pub journal_clean_after: bool,
}

/// M14 块层掉电/4K 跨扇区撕裂写故障注入量化基准报告。
#[derive(Clone, Copy, Debug)]
pub struct CrashBenchReport {
    pub total_traced_writes: usize,
    pub total_traced_flushes: usize,
    pub crash_points: usize,
    pub whole_block_cuts: usize,
    pub torn_4k_sector_cuts: usize,
    pub state_s0: usize,
    pub state_s1: usize,
    pub state_s2: usize,
    pub jbd2_replays: usize,
    pub torn_rollbacks: usize,
    pub corruptions: usize,
    pub avg_recovery_cycles: u64,
}

pub(super) struct Ext4Inner {
    pub(super) dev_id: u32,
    pub(super) dev: Arc<dyn BlockDevice>,
    pub(super) sb: Superblock,
    pub(super) groups: Vec<GroupDesc>,
    pub(super) jbd2: Jbd2Info,
    pub(super) read_only: bool,
    /// 当前 WAL 事务已钉扎的脏元数据块列表（提交前绝不允许淘汰写回主页）。
    pub(super) tx_meta_blocks: Vec<u64>,
    /// 当前 WAL 事务 `data=ordered` 待先行刷盘的数据块列表。
    pub(super) tx_data_blocks: Vec<u64>,
}

/// RAII WAL 事务守卫：离开作用域前若未显式调用 [`Self::commit`]，自动执行 `abort_tx()` 解除全部 `wal_pinned` 页帧。
pub(super) struct Ext4TxGuard<'a> {
    pub(super) inner: &'a mut Ext4Inner,
    pub(super) committed: bool,
}

impl Ext4TxGuard<'_> {
    /// 提交事务并标记守卫已收敛，阻止 Drop 重复中止。
    pub(super) fn commit(mut self) -> Result<(), VfsError> {
        self.committed = true;
        self.inner.commit_tx()
    }
}

impl core::ops::Deref for Ext4TxGuard<'_> {
    type Target = Ext4Inner;
    #[inline]
    fn deref(&self) -> &Self::Target {
        self.inner
    }
}

impl core::ops::DerefMut for Ext4TxGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.inner
    }
}

impl Drop for Ext4TxGuard<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.inner.abort_tx();
        }
    }
}

