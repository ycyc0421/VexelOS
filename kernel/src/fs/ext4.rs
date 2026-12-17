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

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use crate::drivers::block::{
    BLOCK_SIZE_4K, BlockDevice, OverlayBlockDevice, SECTORS_PER_4K, register_device,
    unregister_device,
};
use crate::fs::page_cache;
use crate::fs::vfs::{
    DirEntry, FileType, Filesystem, Metadata, StatFs, VfsError, split_parent_name,
};
use crate::sync::{IrqSpinLock, TaskMutex};

const EXT4_SUPER_OFFSET: u64 = 1024;
const EXT4_SUPER_MAGIC: u16 = 0xEF53;
const EXT4_ROOT_INO: u32 = 2;
const EXT4_JOURNAL_INO: u32 = 8;

const EXT4_INDEX_FL: u32 = 0x0000_1000;
const EXT4_HUGE_FILE_FL: u32 = 0x0004_0000;
const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
const EXT4_EXT_MAGIC: u16 = 0xF30A;
const EXT4_MAX_EXTENT_DEPTH: u16 = 5;
const EXT4_MAX_EXTENT_VISITS: usize = 1024;
const EXT4_MAX_GROUP_COUNT: u32 = 65536;
const EXT4_MAX_FILE_BYTES: u64 = ((u32::MAX as u64) + 1) * (BLOCK_SIZE_4K as u64);

const EXT4_BG_INODE_UNINIT: u16 = 0x0001;
const EXT4_BG_BLOCK_UNINIT: u16 = 0x0002;

// ext4 特性标志位
const EXT4_COMPAT_DIR_INDEX: u32 = 0x0020;
const EXT4_COMPAT_ORPHAN_FILE: u32 = 0x1000;

const EXT4_INCOMPAT_FILETYPE: u32 = 0x0002;
const EXT4_INCOMPAT_RECOVER: u32 = 0x0004;
const EXT4_INCOMPAT_EXTENTS: u32 = 0x0040;
const EXT4_INCOMPAT_MOUNT_ALLOW: u32 =
    EXT4_INCOMPAT_FILETYPE | EXT4_INCOMPAT_RECOVER | EXT4_INCOMPAT_EXTENTS;

const EXT4_RO_COMPAT_SPARSE_SUPER: u32 = 0x0001;
const EXT4_RO_COMPAT_LARGE_FILE: u32 = 0x0002;
const EXT4_RO_COMPAT_HUGE_FILE: u32 = 0x0008;
const EXT4_RO_COMPAT_DIR_NLINK: u32 = 0x0020;
const EXT4_RO_COMPAT_EXTRA_ISIZE: u32 = 0x0040;
const EXT4_RO_COMPAT_RW_ALLOW: u32 = EXT4_RO_COMPAT_SPARSE_SUPER
    | EXT4_RO_COMPAT_LARGE_FILE
    | EXT4_RO_COMPAT_HUGE_FILE
    | EXT4_RO_COMPAT_DIR_NLINK
    | EXT4_RO_COMPAT_EXTRA_ISIZE;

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
const JBD2_REVOKE_BLOCK: u32 = 5;

const JBD2_FEATURE_COMPAT_CHECKSUM: u32 = 0x01;
const JBD2_FEATURE_INCOMPAT_REVOKE: u32 = 0x01;
const JBD2_FEATURE_INCOMPAT_64BIT: u32 = 0x02;
const JBD2_FEATURE_INCOMPAT_ALLOW: u32 =
    JBD2_FEATURE_INCOMPAT_REVOKE | JBD2_FEATURE_INCOMPAT_64BIT;
const JBD2_MAX_JOURNAL_BLOCKS: u32 = 65536;

const JBD2_FLAG_ESCAPE: u32 = 1;
const JBD2_FLAG_SAME_UUID: u32 = 2;
const JBD2_FLAG_DELETED: u32 = 4;
const JBD2_FLAG_LAST_TAG: u32 = 8;
const JBD2_FLAG_KNOWN_MASK: u32 =
    JBD2_FLAG_ESCAPE | JBD2_FLAG_SAME_UUID | JBD2_FLAG_DELETED | JBD2_FLAG_LAST_TAG;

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
fn be64(b: &[u8], off: usize) -> u64 {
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
fn put_be16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_be_bytes());
}
#[inline]
fn put_be32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_be_bytes());
}
#[inline]
fn seq_le(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) <= 0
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
    compat: u32,
    incompat: u32,
    ro_compat: u32,
    journal_inum: u32,
    volume_name: String,
    group_count: u32,
    bgdt_blocks: u64,
    itable_blocks_per_group: u64,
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
    file_acl_lo: u32,
    extra_isize: u16,
}

impl RawInode {
    fn file_type(&self) -> FileType {
        match self.mode & S_IFMT {
            S_IFDIR => FileType::Dir,
            S_IFLNK => FileType::Symlink,
            S_IFREG => FileType::File,
            _ => FileType::CharDev,
        }
    }

    #[inline]
    fn is_reg(&self) -> bool {
        (self.mode & S_IFMT) == S_IFREG
    }

    #[inline]
    fn is_dir(&self) -> bool {
        (self.mode & S_IFMT) == S_IFDIR
    }

    #[inline]
    fn is_symlink(&self) -> bool {
        (self.mode & S_IFMT) == S_IFLNK
    }

    #[inline]
    fn is_fast_symlink(&self) -> bool {
        self.is_symlink() && self.blocks_512 == 0 && self.size <= 60
    }

    #[inline]
    fn uses_extents(&self) -> bool {
        (self.flags & EXT4_EXTENTS_FL) != 0
    }

    #[inline]
    fn is_htree_dir(&self) -> bool {
        (self.flags & EXT4_INDEX_FL) != 0
    }

    #[inline]
    fn is_huge_file(&self) -> bool {
        (self.flags & EXT4_HUGE_FILE_FL) != 0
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ExtentLeaf {
    ee_block: u32,
    /// 真实块数：`1..=32768`（已初始化）或 `1..=32767`（未写入）。
    ee_len: u16,
    /// `true` 表示磁盘原始 `ee_len > 32768`（unwritten/preallocated 区间）。
    unwritten: bool,
    ee_start: u64,
}

impl ExtentLeaf {
    #[inline]
    fn raw_len(self) -> u16 {
        if self.unwritten {
            32768u16.saturating_add(self.ee_len)
        } else {
            self.ee_len
        }
    }

    #[inline]
    fn end_logical(self) -> u64 {
        (self.ee_block as u64) + (self.ee_len as u64)
    }
}

#[derive(Clone, Copy, Debug)]
struct ExtentIdx {
    ei_block: u32,
    ei_leaf: u64,
}

#[derive(Clone, Copy, Debug)]
struct MappedBlock {
    phys_blk: u64,
    unwritten: bool,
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

struct Ext4Inner {
    dev_id: u32,
    dev: Arc<dyn BlockDevice>,
    sb: Superblock,
    groups: Vec<GroupDesc>,
    jbd2: Jbd2Info,
    read_only: bool,
    /// 当前 WAL 事务已钉扎的脏元数据块列表（提交前绝不允许淘汰写回主页）。
    tx_meta_blocks: Vec<u64>,
    /// 当前 WAL 事务 `data=ordered` 待先行刷盘的数据块列表。
    tx_data_blocks: Vec<u64>,
}

/// RAII WAL 事务守卫：离开作用域前若未显式调用 [`Self::commit`]，自动执行 `abort_tx()` 解除全部 `wal_pinned` 页帧。
struct Ext4TxGuard<'a> {
    inner: &'a mut Ext4Inner,
    committed: bool,
}

impl Ext4TxGuard<'_> {
    /// 提交事务并标记守卫已收敛，阻止 Drop 重复中止。
    fn commit(mut self) -> Result<(), VfsError> {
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

impl Ext4Inner {
    fn read_block(&self, blk: u64, out: &mut [u8]) -> Result<(), VfsError> {
        page_cache::read_block(self.dev_id, &self.dev, blk, out).map_err(VfsError::from)
    }

    fn write_data_block(&mut self, blk: u64, data: &[u8]) -> Result<(), VfsError> {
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
    fn write_meta_block(&mut self, blk: u64, data: &[u8]) -> Result<(), VfsError> {
        page_cache::write_block_pinned(self.dev_id, &self.dev, blk, data)
            .map_err(VfsError::from)?;
        if !self.tx_meta_blocks.contains(&blk) {
            self.tx_meta_blocks.push(blk);
        }
        Ok(())
    }

    fn read_bytes(&self, offset: u64, buf: &mut [u8]) -> Result<(), VfsError> {
        page_cache::read_bytes(self.dev_id, &self.dev, offset, buf).map_err(VfsError::from)
    }

    /// 按字节偏移写入元数据并对涉及的 4 KiB 块施加页缓存 WAL 钉扎。
    fn write_meta_bytes(&mut self, offset: u64, data: &[u8]) -> Result<(), VfsError> {
        let touched = page_cache::write_bytes_pinned(self.dev_id, &self.dev, offset, data)
            .map_err(VfsError::from)?;
        for blk in touched {
            if !self.tx_meta_blocks.contains(&blk) {
                self.tx_meta_blocks.push(blk);
            }
        }
        Ok(())
    }

    /// 开始一笔 WAL 元数据事务（防卫性清理残留钉扎，建议经 [`start_tx`] RAII 守卫调用）。
    fn begin_tx(&mut self) {
        if !self.tx_meta_blocks.is_empty() {
            page_cache::abort_wal_blocks(self.dev_id, &self.tx_meta_blocks);
            self.tx_meta_blocks.clear();
        }
        self.tx_data_blocks.clear();
    }

    /// 开启受 RAII 保护的 WAL 事务守卫：任何 `?` 错误早退或作用域退出前未显式 `commit()` 均自动 `abort_tx()` 丢弃未提交脏元数据。
    fn start_tx(&mut self) -> Ext4TxGuard<'_> {
        self.begin_tx();
        Ext4TxGuard {
            inner: self,
            committed: false,
        }
    }

    fn reload_sb_and_groups_or_freeze_ro(&mut self) {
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
    fn abort_tx(&mut self) {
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
    fn set_disk_sb_recover_raw(&self) -> Result<(), VfsError> {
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
    fn clear_sb_recover_direct(&mut self, flush: bool) -> Result<(), VfsError> {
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
    fn commit_tx(&mut self) -> Result<(), VfsError> {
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

    fn parse_superblock(dev_id: u32, dev: &Arc<dyn BlockDevice>) -> Result<Superblock, VfsError> {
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

    fn load_groups(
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
    fn rw_features_allowed(sb: &Superblock, groups: &[GroupDesc], dev_ro: bool) -> bool {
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
    fn is_protected_metadata_block(&self, phys_blk: u64) -> bool {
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

    fn flush_superblock(&mut self) -> Result<(), VfsError> {
        let mut raw = vec![0u8; 1024];
        self.read_bytes(EXT4_SUPER_OFFSET, &mut raw)?;
        put_le32(&mut raw, 0x0C, self.sb.free_blocks_count);
        put_le32(&mut raw, 0x10, self.sb.free_inodes_count);
        // 保持干净状态标志 s_state = 1 (EXT4_VALID_FS) 并同步写回 s_feature_incompat (@ 0x60)
        put_le16(&mut raw, 0x3A, 1);
        put_le32(&mut raw, 0x60, self.sb.incompat);
        self.write_meta_bytes(EXT4_SUPER_OFFSET, &raw)
    }

    fn flush_group_desc(&mut self, g: usize) -> Result<(), VfsError> {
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

    fn inode_disk_offset(&self, ino: u32) -> Result<u64, VfsError> {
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

    fn write_inode(&mut self, inode: &RawInode) -> Result<(), VfsError> {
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

    fn alloc_block(&mut self, is_metadata: bool) -> Result<u64, VfsError> {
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
    fn free_block(&mut self, phys_blk: u64) -> Result<(), VfsError> {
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

    fn alloc_inode(&mut self, is_dir: bool) -> Result<u32, VfsError> {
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

    fn free_inode(&mut self, ino: u32, is_dir: bool) -> Result<(), VfsError> {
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

    fn init_empty_extent_root(inode: &mut RawInode) {
        inode.block.fill(0);
        inode.flags |= EXT4_EXTENTS_FL;
        put_le16(&mut inode.block, 0, EXT4_EXT_MAGIC);
        put_le16(&mut inode.block, 2, 0); // eh_entries
        put_le16(&mut inode.block, 4, 4); // eh_max = (60 - 12) / 12
        put_le16(&mut inode.block, 6, 0); // eh_depth
        put_le32(&mut inode.block, 8, 0); // eh_generation
    }

    fn parse_extent_header(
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

    fn read_extent_leaf(buf: &[u8], idx: usize) -> Result<ExtentLeaf, VfsError> {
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

    fn write_extent_leaf(buf: &mut [u8], idx: usize, leaf: ExtentLeaf) {
        let off = 12 + idx * 12;
        put_le32(buf, off, leaf.ee_block);
        put_le16(buf, off + 4, leaf.raw_len());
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

    /// 校验单个 Extent 节点内部条目的键有序性、无重叠性与物理块范围合法性（严禁落入块 0/超级块/BGDT 区间）。
    fn validate_extent_node(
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
    fn validate_extent_tree(&self, inode: &RawInode) -> Result<(), VfsError> {
        if !inode.uses_extents() {
            return Err(VfsError::Unsupported);
        }
        let mut budget = EXT4_MAX_EXTENT_VISITS;
        self.validate_extent_subtree(&inode.block, None, &mut budget)
    }

    fn validate_extent_subtree(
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
    fn map_logical_block(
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

    fn extent_lookup_in_node(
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
    fn indirect_map_block(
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
    fn coalesce_leaves(mut leaves: Vec<ExtentLeaf>) -> Vec<ExtentLeaf> {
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
    fn write_leaf_node_buf(buf: &mut [u8], max_entries: u16, leaves: &[ExtentLeaf]) {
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
    fn write_idx_node_buf(buf: &mut [u8], depth: u16, max_entries: u16, idxs: &[ExtentIdx]) {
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
    fn extent_upsert_leaf(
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
    fn push_transformed_leaf(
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
    fn extent_insert_block(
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
    fn extent_convert_unwritten(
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
    fn extent_truncate_from(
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
    fn extent_free_all(&mut self, inode: &mut RawInode) -> Result<(), VfsError> {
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

    fn collect_extent_blocks(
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

    /// 确保目录逻辑块已分配并返回物理块号。
    fn get_or_alloc_dir_block(&mut self, dir: &mut RawInode, logical: u32) -> Result<u64, VfsError> {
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

    fn dir_visit(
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

    fn dir_entries(&self, dir: &RawInode) -> Result<Vec<DirEntry>, VfsError> {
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
    fn dir_validate_and_is_empty(&self, dir: &RawInode) -> Result<bool, VfsError> {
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
    fn lookup_entry_in_dir(&self, dir: &RawInode, name: &str) -> Result<Option<u32>, VfsError> {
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
            let child_ino = self
                .lookup_entry_in_dir(&cur, seg)?
                .ok_or(VfsError::NotFound)?;
            cur = self.read_inode(child_ino)?;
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

    fn dir_remove_entry(&mut self, dir: &RawInode, name: &str) -> Result<u32, VfsError> {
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

    fn load_jbd2(&mut self) -> Result<(), VfsError> {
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

    fn jbd2_next_jblk(&self, jblk: u32) -> u32 {
        let next = jblk + 1;
        if next >= self.jbd2.max_len {
            self.jbd2.first_block
        } else {
            next
        }
    }

    fn jbd2_tag_size(&self) -> usize {
        if (self.jbd2.incompat & JBD2_FEATURE_INCOMPAT_64BIT) != 0 {
            12
        } else {
            8
        }
    }

    fn write_jbd2_superblock_direct(&self, sequence: u32, start: u32) -> Result<(), VfsError> {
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
    fn write_jbd2_txn_ordered(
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
    fn replay_journal(&mut self) -> Result<(), VfsError> {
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
                            let escaped = (flags & JBD2_FLAG_ESCAPE) != 0;
                            txn_writes.push((cur_jblk, target_blk, escaped));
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

    fn is_exec_active(&self, ino: u32) -> bool {
        for i in 0..self.len {
            if self.entries[i].ino == ino && self.entries[i].exec_refs > 0 {
                return true;
            }
        }
        false
    }

    fn count(&self) -> usize {
        self.len
    }
}

/// 线程安全 `ext4` 文件系统句柄（任务上下文开中断 `TaskMutex`，绝不阻塞 PIT/PS2 中断）。
pub struct Ext4Fs {
    inner: TaskMutex<Ext4Inner>,
    /// 活跃文件映射（`SYS_MMAP_FILE`）钉扎的 Inode 引用计数表（独立叶级自旋锁，零堆分配，避免与 `AddressSpace` / `Ext4Inner` 死锁）。
    mmap_active_inodes: IrqSpinLock<ActiveMmapInodeTable>,
}

impl Ext4Fs {
    /// 挂载标准 Linux `ext4` 块设备：严格校验特性白名单与几何边界后，再决定 RW/RO 与 JBD2 恢复。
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
            inner: TaskMutex::new(inner),
            mmap_active_inodes: IrqSpinLock::new(ActiveMmapInodeTable::new()),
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

    /// 查询指定 Inode 当前是否存在活跃的 `PROT_EXEC` `mmap` 映射（`exec_refs > 0`）。
    #[inline]
    pub fn is_inode_exec_mmap_active(&self, ino: u32) -> bool {
        self.mmap_active_inodes.lock().is_exec_active(ino)
    }

    /// 返回当前处于活跃 `mmap` 映射状态的 Inode 数量（供遥测与零泄漏自检使用）。
    pub fn active_mmap_inodes_count(&self) -> usize {
        self.mmap_active_inodes.lock().count()
    }

    /// 为 `SYS_MMAP_FILE` 校验目标路径并绑定 `(ino, dev_id, dev, file_size)`（拒绝目录、非常规文件、替换 Inode 与不支持布局）。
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

    /// 执行标准 JBD2 日志崩溃恢复演练（在无损 `OverlayBlockDevice` 沙箱上执行）：
    /// 1. 在沙箱中创建两个文件 `/jbd2_committed.txt` 与 `/jbd2_torn.txt` 并刷盘基线；
    /// 2. 构造两笔 JBD2 日志事务直接写入 `inode 8` 日志区（绝不直接修改目标数据块）：
    ///    - 事务 `seq`（**已提交**）：附带 `JBD2_COMMIT_BLOCK`，目标覆盖 `jbd2_committed.txt`；
    ///    - 事务 `seq+1`（**未提交撕裂**）：缺失 `JBD2_COMMIT_BLOCK`，目标覆盖 `jbd2_torn.txt`；
    /// 3. 置位 `s_start` 并模拟掉电重挂载，验证 `replay_journal()` 精确重放已提交事务且完整回滚撕裂事务！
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

    /// M14 基准事务 1 (`S0 -> S1`)：单笔原子 JBD2 事务内写时分配新数据块覆写 `/tx_alpha.txt` 并创建 `/tx_beta.txt`。
    fn apply_bench_txn1_inner(g: &mut Ext4Inner) -> Result<(), VfsError> {
        const ALPHA_V1: &[u8] = b"ALPHA-V1-COMMITTED-TXN-111111111";
        const BETA_V1: &[u8] = b"BETA-V1-NEW-FILE-111111111111111";

        let mut root = g.read_inode(EXT4_ROOT_INO)?;
        let alpha_ino_num = g
            .lookup_entry_in_dir(&root, "tx_alpha.txt")?
            .ok_or(VfsError::NotFound)?;
        let mut alpha = g.read_inode(alpha_ino_num)?;
        let old_alpha_pblk = g
            .map_logical_block(&alpha, 0)?
            .ok_or(VfsError::Corrupt("bench txn1 missing alpha block"))?
            .phys_blk;

        // 严格先分配新数据块（B1 与 B_beta），再释放旧块 B0，保证掉电回滚时 S0 物理数据块绝不被覆写
        let new_alpha_pblk = g.alloc_block(false)?;
        let beta_pblk = g.alloc_block(false)?;

        let mut buf = vec![0u8; BLOCK_SIZE_4K];
        buf[..ALPHA_V1.len()].copy_from_slice(ALPHA_V1);
        g.write_data_block(new_alpha_pblk, &buf)?;

        buf.fill(0);
        buf[..BETA_V1.len()].copy_from_slice(BETA_V1);
        g.write_data_block(beta_pblk, &buf)?;

        Ext4Inner::init_empty_extent_root(&mut alpha);
        alpha.blocks_512 = 0;
        g.extent_insert_block(&mut alpha, 0, new_alpha_pblk)?;
        alpha.size = ALPHA_V1.len() as u64;
        g.write_inode(&alpha)?;
        g.free_block(old_alpha_pblk)?;

        let beta_ino_num = g.alloc_inode(false)?;
        let extra = if g.sb.inode_size >= 256 { 32 } else { 0 };
        let mut beta = RawInode {
            ino: beta_ino_num,
            mode: S_IFREG | 0o644,
            uid: 0,
            gid: 0,
            size: BETA_V1.len() as u64,
            links_count: 1,
            blocks_512: 0,
            flags: EXT4_EXTENTS_FL,
            dtime: 0,
            block: [0u8; 60],
            file_acl_lo: 0,
            extra_isize: extra,
        };
        Ext4Inner::init_empty_extent_root(&mut beta);
        g.extent_insert_block(&mut beta, 0, beta_pblk)?;
        g.write_inode(&beta)?;
        g.dir_add_entry(&mut root, "tx_beta.txt", beta_ino_num, FT_REG_FILE)?;
        Ok(())
    }

    /// M14 基准事务 2 (`S1 -> S2`)：单笔原子 JBD2 事务内写时分配覆写 `/tx_alpha.txt`、删除 `/tx_beta.txt` 并创建 `/tx_gamma.txt`。
    fn apply_bench_txn2_inner(g: &mut Ext4Inner) -> Result<(), VfsError> {
        const ALPHA_V2: &[u8] = b"ALPHA-V2-FINAL-STATE-22222222222";
        const GAMMA_V2: &[u8] = b"GAMMA-V2-RENAMED-222222222222222";
        const EXT4_SYNTHETIC_DELETE_DTIME: u32 = 1_765_200_000;

        let mut root = g.read_inode(EXT4_ROOT_INO)?;
        let alpha_ino_num = g
            .lookup_entry_in_dir(&root, "tx_alpha.txt")?
            .ok_or(VfsError::NotFound)?;
        let beta_ino_num = g
            .lookup_entry_in_dir(&root, "tx_beta.txt")?
            .ok_or(VfsError::NotFound)?;
        let mut alpha = g.read_inode(alpha_ino_num)?;
        let mut beta = g.read_inode(beta_ino_num)?;
        let old_alpha_pblk = g
            .map_logical_block(&alpha, 0)?
            .ok_or(VfsError::Corrupt("bench txn2 missing alpha block"))?
            .phys_blk;

        // 严格先分配 B2 与 B_gamma，再释放 B1 与 tx_beta 数据块，保证掉电回滚时 S1 物理块毫发无损
        let new_alpha_pblk = g.alloc_block(false)?;
        let gamma_pblk = g.alloc_block(false)?;

        let mut buf = vec![0u8; BLOCK_SIZE_4K];
        buf[..ALPHA_V2.len()].copy_from_slice(ALPHA_V2);
        g.write_data_block(new_alpha_pblk, &buf)?;

        buf.fill(0);
        buf[..GAMMA_V2.len()].copy_from_slice(GAMMA_V2);
        g.write_data_block(gamma_pblk, &buf)?;

        Ext4Inner::init_empty_extent_root(&mut alpha);
        alpha.blocks_512 = 0;
        g.extent_insert_block(&mut alpha, 0, new_alpha_pblk)?;
        alpha.size = ALPHA_V2.len() as u64;
        g.write_inode(&alpha)?;
        g.free_block(old_alpha_pblk)?;

        let _ = g.dir_remove_entry(&root, "tx_beta.txt")?;
        g.extent_free_all(&mut beta)?;
        beta.links_count = 0;
        beta.size = 0;
        beta.dtime = EXT4_SYNTHETIC_DELETE_DTIME;
        g.write_inode(&beta)?;
        g.free_inode(beta_ino_num, false)?;

        let gamma_ino_num = g.alloc_inode(false)?;
        let extra = if g.sb.inode_size >= 256 { 32 } else { 0 };
        let mut gamma = RawInode {
            ino: gamma_ino_num,
            mode: S_IFREG | 0o644,
            uid: 0,
            gid: 0,
            size: GAMMA_V2.len() as u64,
            links_count: 1,
            blocks_512: 0,
            flags: EXT4_EXTENTS_FL,
            dtime: 0,
            block: [0u8; 60],
            file_acl_lo: 0,
            extra_isize: extra,
        };
        Ext4Inner::init_empty_extent_root(&mut gamma);
        g.extent_insert_block(&mut gamma, 0, gamma_pblk)?;
        g.write_inode(&gamma)?;
        g.dir_add_entry(&mut root, "tx_gamma.txt", gamma_ino_num, FT_REG_FILE)?;
        Ok(())
    }

    fn run_bench_txn1(&self) -> Result<(), VfsError> {
        let mut g = self.inner.lock();
        let mut tx = g.start_tx();
        Self::apply_bench_txn1_inner(&mut tx)?;
        tx.commit()
    }

    fn run_bench_txn2(&self) -> Result<(), VfsError> {
        let mut g = self.inner.lock();
        let mut tx = g.start_tx();
        Self::apply_bench_txn2_inner(&mut tx)?;
        tx.commit()
    }

    /// 流水线 JBD2 撕裂写试验：先将 `T1` 完整提交至日志（置位 `RECOVER` 与 `s_start`，不 checkpoint 主页），
    /// 再将 `T2` 叠加写入日志时触发 `FaultInjectBlockDevice` 4K 跨扇区撕裂掉电，验证重挂载精确重放 `T1` 并回滚撕裂 `T2`。
    /// `target_stage`: `0` = 撕裂 `T2` 描述符块 (`cut_after_writes = t2_staged.len()`), `1` = 撕裂 `T2` 首载荷块 (`cut_after_writes = 0`)。
    fn run_pipelined_torn_jbd2_trial(
        &self,
        fault_dev: &crate::fs::crash_inject::FaultInjectBlockDevice,
        target_stage: usize,
        tear_sectors_on_cut: usize,
    ) -> Result<(), VfsError> {
        let mut g = self.inner.lock();
        if !g.jbd2.present || g.read_only {
            return Err(VfsError::Unsupported);
        }

        // 1. 执行 T1 并将 data=ordered 数据块刷盘 + 仅提交至 JBD2 日志（不 checkpoint）
        g.begin_tx();
        Self::apply_bench_txn1_inner(&mut g)?;
        let t1_data = core::mem::take(&mut g.tx_data_blocks);
        if !t1_data.is_empty() {
            page_cache::writeback_blocks_and_flush(g.dev_id, g.dev.as_ref(), &t1_data)
                .map_err(VfsError::from)?;
        }
        if g.tx_meta_blocks.contains(&0) {
            g.sb.incompat |= EXT4_INCOMPAT_RECOVER;
            g.flush_superblock()?;
        }
        let mut t1_meta = core::mem::take(&mut g.tx_meta_blocks);
        t1_meta.sort_unstable();
        t1_meta.dedup();
        let mut t1_staged: Vec<(u64, Vec<u8>)> = Vec::with_capacity(t1_meta.len());
        for &blk in &t1_meta {
            let mut buf = vec![0u8; BLOCK_SIZE_4K];
            g.read_block(blk, &mut buf)?;
            t1_staged.push((blk, buf));
        }
        let seq0 = g.jbd2.sequence;
        let jstart = g.jbd2.first_block;
        let next_jblk = g.write_jbd2_txn_ordered(jstart, seq0, &t1_staged, true)?;
        g.set_disk_sb_recover_raw()?;
        g.write_jbd2_superblock_direct(seq0, jstart)?;
        page_cache::flush_device_hw(g.dev_id, g.dev.as_ref()).map_err(VfsError::from)?;
        g.jbd2.start = jstart;

        // 2. 在 T1 内存状态之上构造 T2 并落盘 T2 的新数据块（B2/B_gamma 不覆盖 S1 数据块）
        g.begin_tx();
        Self::apply_bench_txn2_inner(&mut g)?;
        let t2_data = core::mem::take(&mut g.tx_data_blocks);
        if !t2_data.is_empty() {
            page_cache::writeback_blocks_and_flush(g.dev_id, g.dev.as_ref(), &t2_data)
                .map_err(VfsError::from)?;
        }
        if g.tx_meta_blocks.contains(&0) {
            g.sb.incompat |= EXT4_INCOMPAT_RECOVER;
            g.flush_superblock()?;
        }
        let mut t2_meta = core::mem::take(&mut g.tx_meta_blocks);
        t2_meta.sort_unstable();
        t2_meta.dedup();
        let mut t2_staged: Vec<(u64, Vec<u8>)> = Vec::with_capacity(t2_meta.len());
        for &blk in &t2_meta {
            let mut buf = vec![0u8; BLOCK_SIZE_4K];
            g.read_block(blk, &mut buf)?;
            t2_staged.push((blk, buf));
        }

        // 3. 上膛故障注入器：write_jbd2_txn_ordered 先写 t2_staged.len() 个载荷块，再写描述符块，再写提交块
        let cut_after_writes = if target_stage == 0 {
            t2_staged.len()
        } else {
            0
        };
        fault_dev.arm_inject(cut_after_writes, tear_sectors_on_cut);
        let _ = g.write_jbd2_txn_ordered(next_jblk, seq0.wrapping_add(1), &t2_staged, true);
        Ok(())
    }

    /// 校验恢复挂载后的 `Ext4Fs` 严格满足：
    /// 1) `jinfo.start == 0` 且磁盘超级块 `EXT4_INCOMPAT_RECOVER == 0`；
    /// 2) 根目录可读、Extent Tree 完整合法、空闲块/Inode 统计自洽；
    /// 3) 三个文件 (`tx_alpha.txt`/`tx_beta.txt`/`tx_gamma.txt`) 逐字节匹配 `{S0, S1, S2}` 之一。
    fn verify_crash_bench_state(fs: &Ext4Fs, dev: &dyn BlockDevice) -> Result<u8, VfsError> {
        const ALPHA_V0: &[u8] = b"ALPHA-V0-BASELINE-STATE-00000000";
        const ALPHA_V1: &[u8] = b"ALPHA-V1-COMMITTED-TXN-111111111";
        const BETA_V1: &[u8] = b"BETA-V1-NEW-FILE-111111111111111";
        const ALPHA_V2: &[u8] = b"ALPHA-V2-FINAL-STATE-22222222222";
        const GAMMA_V2: &[u8] = b"GAMMA-V2-RENAMED-222222222222222";

        let (_, _, _, _, jinfo) = fs.summary();
        if jinfo.start != 0 {
            return Err(VfsError::Corrupt("JBD2 s_start not cleared after recovery"));
        }
        let mut sb_sec = [0u8; 512];
        dev.read_sectors(2, &mut sb_sec).map_err(VfsError::from)?;
        if (le32(&sb_sec, 0x60) & EXT4_INCOMPAT_RECOVER) != 0 {
            return Err(VfsError::Corrupt(
                "on-disk EXT4_INCOMPAT_RECOVER not cleared after recovery",
            ));
        }

        // 结构一致性校验：根目录枚举、statfs 计数边界与各文件 Extent Tree
        let _ = fs.readdir("")?;
        let stfs = fs.statfs()?;
        if stfs.free_blocks > stfs.total_blocks || stfs.free_inodes > stfs.total_inodes {
            return Err(VfsError::Corrupt("ext4 statfs free counts out of bounds"));
        }
        {
            let g = fs.inner.lock();
            let root = g.read_inode(EXT4_ROOT_INO)?;
            g.validate_extent_tree(&root)?;
            for name in ["tx_alpha.txt", "tx_beta.txt", "tx_gamma.txt"] {
                if let Some(ino_n) = g.lookup_entry_in_dir(&root, name)? {
                    let ino = g.read_inode(ino_n)?;
                    g.validate_extent_tree(&ino)?;
                }
            }
        }

        let read_opt = |name: &str| -> Result<Option<Vec<u8>>, VfsError> {
            match fs.lookup(name) {
                Ok(meta) => {
                    let mut out = vec![0u8; meta.size as usize];
                    if !out.is_empty() {
                        let n = fs.read_at(name, 0, &mut out)?;
                        out.truncate(n);
                    }
                    Ok(Some(out))
                }
                Err(VfsError::NotFound) => Ok(None),
                Err(e) => Err(e),
            }
        };

        let alpha = read_opt("tx_alpha.txt")?;
        let beta = read_opt("tx_beta.txt")?;
        let gamma = read_opt("tx_gamma.txt")?;

        if alpha.as_deref() == Some(ALPHA_V0) && beta.is_none() && gamma.is_none() {
            Ok(0)
        } else if alpha.as_deref() == Some(ALPHA_V1)
            && beta.as_deref() == Some(BETA_V1)
            && gamma.is_none()
        {
            Ok(1)
        } else if alpha.as_deref() == Some(ALPHA_V2)
            && beta.is_none()
            && gamma.as_deref() == Some(GAMMA_V2)
        {
            Ok(2)
        } else {
            Err(VfsError::Corrupt("ext4 atomic prefix state violation"))
        }
    }

    /// 执行 M14 确定性块层掉电与 4 KiB 跨扇区撕裂写故障注入遍历基准（全程运行在隔离叠加层，零污染实盘，零内存泄漏）。
    pub fn run_crash_consistency_bench(&self) -> Result<CrashBenchReport, VfsError> {
        use crate::fs::crash_inject::FaultInjectBlockDevice;
        const ALPHA_V0: &[u8] = b"ALPHA-V0-BASELINE-STATE-00000000";

        self.sync()?;
        let (lower_dev, journal_blks) = {
            let g = self.inner.lock();
            if !g.jbd2.present || g.read_only {
                return Err(VfsError::Unsupported);
            }
            (Arc::clone(&g.dev), g.jbd2.journal_blocks.clone())
        };

        // Step 0: 构造一次干净的 S0 基线叠加镜像供所有崩溃试验共享（绝不污染实盘）
        let base_s0_ov: Arc<dyn BlockDevice> =
            Arc::new(OverlayBlockDevice::new("ext4-crash-base-s0", lower_dev));
        let base_s0_id = register_device(Arc::clone(&base_s0_ov), "overlay-ram", "ext4");
        let base_setup = (|| -> Result<(), VfsError> {
            let base_fs = Ext4Fs::mount(base_s0_id, Arc::clone(&base_s0_ov))?;
            base_fs.create("tx_alpha.txt", 0o644)?;
            base_fs.write_at("tx_alpha.txt", 0, ALPHA_V0)?;
            base_fs.sync()?;
            Ok(())
        })();
        page_cache::discard_device(base_s0_id);
        unregister_device(base_s0_id);
        base_setup?;

        // Phase A: 干跑轨迹录制，测绘 T1 + T2 发出的精确写与刷盘总数
        let trace_ov: Arc<dyn BlockDevice> = Arc::new(OverlayBlockDevice::new(
            "ext4-crash-trace",
            Arc::clone(&base_s0_ov),
        ));
        let rec_dev = Arc::new(FaultInjectBlockDevice::new_record("crash-rec", trace_ov));
        let rec_dyn: Arc<dyn BlockDevice> = rec_dev.clone();
        let rec_id = register_device(Arc::clone(&rec_dyn), "fault-inject", "ext4");
        let trace_res = (|| -> Result<(usize, usize, Vec<crate::fs::crash_inject::IoTraceOp>), VfsError> {
            let fs = Ext4Fs::mount(rec_id, Arc::clone(&rec_dyn))?;
            fs.run_bench_txn1()?;
            fs.run_bench_txn2()?;
            let st = Self::verify_crash_bench_state(&fs, rec_dyn.as_ref())?;
            if st != 2 {
                return Err(VfsError::Corrupt("dry-run did not reach S2"));
            }
            Ok(rec_dev.trace_snapshot())
        })();
        page_cache::discard_device(rec_id);
        unregister_device(rec_id);
        let (total_traced_writes, total_traced_flushes, trace_ops) = trace_res?;

        let mut report = CrashBenchReport {
            total_traced_writes,
            total_traced_flushes,
            crash_points: 0,
            whole_block_cuts: 0,
            torn_4k_sector_cuts: 0,
            state_s0: 0,
            state_s1: 0,
            state_s2: 0,
            jbd2_replays: 0,
            torn_rollbacks: 0,
            corruptions: 0,
            avg_recovery_cycles: 0,
        };
        let mut total_recovery_cycles: u64 = 0;

        let mut run_single_cut = |cut_k: usize, tear_secs: usize, is_torn: bool| {
            let trial_ov: Arc<dyn BlockDevice> = Arc::new(OverlayBlockDevice::new(
                "ext4-crash-trial",
                Arc::clone(&base_s0_ov),
            ));
            let fdev = Arc::new(FaultInjectBlockDevice::new_inject(
                "crash-inj",
                trial_ov,
                cut_k,
                tear_secs,
            ));
            let fdev_dyn: Arc<dyn BlockDevice> = fdev.clone();
            let tid = register_device(Arc::clone(&fdev_dyn), "fault-inject", "ext4");

            if let Ok(fs) = Ext4Fs::mount(tid, Arc::clone(&fdev_dyn)) {
                let _ = fs.run_bench_txn1().and_then(|()| fs.run_bench_txn2());
                drop(fs);
            }
            page_cache::discard_device(tid);
            fdev.power_restore();

            let t0 = crate::arch::cpu::rdtsc_ordered();
            let rec_res = Ext4Fs::mount(tid, Arc::clone(&fdev_dyn));
            let t1 = crate::arch::cpu::rdtsc_ordered();
            total_recovery_cycles = total_recovery_cycles.saturating_add(t1.saturating_sub(t0));

            report.crash_points += 1;
            if is_torn {
                report.torn_4k_sector_cuts += 1;
            } else {
                report.whole_block_cuts += 1;
            }

            match rec_res {
                Ok(rec_fs) => {
                    let (_, _, _, _, jinfo) = rec_fs.summary();
                    report.jbd2_replays += jinfo.replayed_txns as usize;
                    report.torn_rollbacks += jinfo.ignored_uncommitted as usize;
                    match Self::verify_crash_bench_state(&rec_fs, fdev_dyn.as_ref()) {
                        Ok(0) => report.state_s0 += 1,
                        Ok(1) => report.state_s1 += 1,
                        Ok(2) => report.state_s2 += 1,
                        _ => report.corruptions += 1,
                    }
                    drop(rec_fs);
                }
                Err(_) => {
                    report.corruptions += 1;
                }
            }

            page_cache::discard_device(tid);
            unregister_device(tid);
        };

        // Phase B1: 穷举全部整块写边界 0..=total_traced_writes
        for k in 0..=total_traced_writes {
            run_single_cut(k, 0, false);
        }

        // Phase B2: 基于录制轨迹精准定位 JBD2 日志写与 Checkpoint 主页写，注入 4K 跨扇区撕裂写 (1/3/5/7 扇区)
        let mut key_cuts: Vec<usize> = Vec::new();
        let mut picked_jbd2 = 0usize;
        let mut picked_ckp = 0usize;
        for op in &trace_ops {
            if op.is_flush || op.sectors != SECTORS_PER_4K || op.op_idx >= total_traced_writes {
                continue;
            }
            let blk = op.lba / SECTORS_PER_4K;
            let in_journal = journal_blks.contains(&blk);
            if in_journal && picked_jbd2 < 2 && !key_cuts.contains(&op.op_idx) {
                key_cuts.push(op.op_idx);
                picked_jbd2 += 1;
            } else if !in_journal && picked_ckp < 2 && op.op_idx > 2 && !key_cuts.contains(&op.op_idx) {
                key_cuts.push(op.op_idx);
                picked_ckp += 1;
            }
            if picked_jbd2 >= 2 && picked_ckp >= 2 {
                break;
            }
        }
        if key_cuts.is_empty() && total_traced_writes >= 4 {
            key_cuts.push(total_traced_writes / 2);
        }
        for &k in &key_cuts {
            for tear_secs in [1usize, 3, 5, 7] {
                run_single_cut(k, tear_secs, true);
            }
        }

        // Phase B3: 流水线 JBD2 跨扇区撕裂写（T1 已提交驻留日志，T2 描述符/载荷写一半断电 -> 精确重放 T1 并回滚撕裂 T2）
        for target_stage in [0usize, 1] {
            for tear_secs in [1usize, 3, 5, 7] {
                let trial_ov: Arc<dyn BlockDevice> = Arc::new(OverlayBlockDevice::new(
                    "ext4-crash-pipe",
                    Arc::clone(&base_s0_ov),
                ));
                let fdev = Arc::new(FaultInjectBlockDevice::new_passthrough(
                    "crash-pipe",
                    trial_ov,
                ));
                let fdev_dyn: Arc<dyn BlockDevice> = fdev.clone();
                let tid = register_device(Arc::clone(&fdev_dyn), "fault-inject", "ext4");

                if let Ok(fs) = Ext4Fs::mount(tid, Arc::clone(&fdev_dyn)) {
                    let _ = fs.run_pipelined_torn_jbd2_trial(&fdev, target_stage, tear_secs);
                    drop(fs);
                }
                page_cache::discard_device(tid);
                fdev.power_restore();

                let t0 = crate::arch::cpu::rdtsc_ordered();
                let rec_res = Ext4Fs::mount(tid, Arc::clone(&fdev_dyn));
                let t1 = crate::arch::cpu::rdtsc_ordered();
                total_recovery_cycles = total_recovery_cycles.saturating_add(t1.saturating_sub(t0));

                report.crash_points += 1;
                report.torn_4k_sector_cuts += 1;

                match rec_res {
                    Ok(rec_fs) => {
                        let (_, _, _, _, jinfo) = rec_fs.summary();
                        report.jbd2_replays += jinfo.replayed_txns as usize;
                        report.torn_rollbacks += jinfo.ignored_uncommitted as usize;
                        let expect_ignored = target_stage == 0;
                        let jbd2_ok = jinfo.replayed_txns >= 1
                            && (!expect_ignored || jinfo.ignored_uncommitted >= 1);
                        match Self::verify_crash_bench_state(&rec_fs, fdev_dyn.as_ref()) {
                            Ok(1) if jbd2_ok => {
                                report.state_s1 += 1;
                            }
                            _ => report.corruptions += 1,
                        }
                        drop(rec_fs);
                    }
                    Err(_) => {
                        report.corruptions += 1;
                    }
                }

                page_cache::discard_device(tid);
                unregister_device(tid);
            }
        }

        if report.crash_points > 0 {
            report.avg_recovery_cycles = total_recovery_cycles / (report.crash_points as u64);
        }
        Ok(report)
    }

    /// 仅限 `qemu-test`：验证 M9b `EXT4_INCOMPAT_RECOVER` 生命周期（重放后自动清零）与
    /// Pass 1 容忍未提交撕裂 `JBD2_DESCRIPTOR_BLOCK` 尾部（无 `LAST_TAG` / 无 `COMMIT_BLOCK`）且完整恢复先前已提交事务。
    #[cfg(feature = "qemu-test")]
    pub fn run_m9b_jbd2_regression_test(&self) -> Result<(), VfsError> {
        self.sync()?;
        let lower_dev = {
            let g = self.inner.lock();
            Arc::clone(&g.dev)
        };

        let overlay: Arc<dyn BlockDevice> =
            Arc::new(OverlayBlockDevice::new("ext4-m9b-jbd2-reg", lower_dev));
        let ov_id = register_device(Arc::clone(&overlay), "overlay-ram", "ext4");

        let res = (|| -> Result<(), VfsError> {
            let demo_fs = Ext4Fs::mount(ov_id, Arc::clone(&overlay))?;
            demo_fs.create("m9b_committed.txt", 0o644)?;
            demo_fs.write_at("m9b_committed.txt", 0, b"M9B-BASE-COMMITTED")?;
            demo_fs.sync()?;

            {
                let g = demo_fs.inner.lock();
                if !g.jbd2.present {
                    return Err(VfsError::Unsupported);
                }
                let ino_c = g.resolve_path("m9b_committed.txt")?;
                let pblk_c = g
                    .map_logical_block(&ino_c, 0)?
                    .ok_or(VfsError::Corrupt("missing m9b committed block"))?
                    .phys_blk;

                let mut blk_c = vec![0u8; BLOCK_SIZE_4K];
                let msg = b"M9B-REPLAYED-OK!!!";
                blk_c[..msg.len()].copy_from_slice(msg);

                let seq0 = g.jbd2.sequence;
                let jstart = g.jbd2.first_block;
                // 事务 1（已提交）
                let next_jblk = g.write_jbd2_txn_ordered(jstart, seq0, &[(pblk_c, blk_c)], true)?;

                // 事务 2（撕裂 Descriptor 块：仅含头部 magic+DESCRIPTOR+seq0+1，后部全零 -> 无 LAST_TAG 且无 COMMIT_BLOCK）
                let torn_desc_phys = g.jbd2.journal_blocks[next_jblk as usize];
                let mut torn_desc = vec![0u8; BLOCK_SIZE_4K];
                put_be32(&mut torn_desc, 0, JBD2_MAGIC);
                put_be32(&mut torn_desc, 4, JBD2_DESCRIPTOR_BLOCK);
                put_be32(&mut torn_desc, 8, seq0.wrapping_add(1));
                page_cache::write_block_direct(ov_id, &overlay, torn_desc_phys, &torn_desc)
                    .map_err(VfsError::from)?;

                g.set_disk_sb_recover_raw()?;
                g.write_jbd2_superblock_direct(seq0, jstart)?;
                page_cache::flush_device_hw(ov_id, overlay.as_ref()).map_err(VfsError::from)?;
            }

            drop(demo_fs);
            page_cache::discard_device(ov_id);

            // 重挂载：必须容忍撕裂 Descriptor 尾、重放事务 1 并清零盘上 EXT4_INCOMPAT_RECOVER
            let recovered = Ext4Fs::mount(ov_id, Arc::clone(&overlay))?;
            let (_, _, _, _, jinfo) = recovered.summary();
            if jinfo.replayed_txns != 1 || jinfo.ignored_uncommitted != 1 || jinfo.start != 0 {
                return Err(VfsError::Corrupt("M9b JBD2 torn descriptor tail replay mismatch"));
            }

            let mut rbuf = [0u8; 32];
            let n = recovered.read_at("m9b_committed.txt", 0, &mut rbuf)?;
            if &rbuf[..n] != b"M9B-REPLAYED-OK!!!" {
                return Err(VfsError::Corrupt("M9b JBD2 replayed payload mismatch"));
            }

            // 直接读取磁盘块 0 校验 EXT4_INCOMPAT_RECOVER 已清零
            let mut blk0 = vec![0u8; BLOCK_SIZE_4K];
            overlay.read_sectors(0, &mut blk0).map_err(VfsError::from)?;
            let on_disk_incompat = le32(&blk0, EXT4_SUPER_OFFSET as usize + 0x60);
            if (on_disk_incompat & EXT4_INCOMPAT_RECOVER) != 0 {
                return Err(VfsError::Corrupt(
                    "M9b EXT4_INCOMPAT_RECOVER not cleared after replay",
                ));
            }
            Ok(())
        })();

        page_cache::discard_device(ov_id);
        unregister_device(ov_id);
        res
    }
}

impl Ext4Fs {
    fn read_at_checked(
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

    fn write_at_checked(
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

        for (lblk, plan) in &plans {
            let in_blk = (cur_off % BLOCK_SIZE_4K as u64) as usize;
            let chunk = (data.len() - done).min(BLOCK_SIZE_4K - in_blk);
            match *plan {
                BlockPlan::ExistingInit(pblk) => {
                    if in_blk != 0 || chunk != BLOCK_SIZE_4K {
                        tx.read_block(pblk, &mut blk_buf)?;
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
    fn unlink_checked(&self, rel_path: &str, expected_reg_ino: Option<u64>) -> Result<(), VfsError> {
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

/// 格式化 `ext4` 卷信息摘要字符串（供启动日志与诊断使用）。
#[allow(dead_code)]
pub fn format_summary(fs: &Ext4Fs) -> String {
    let (label, bs, blocks, free, j) = fs.summary();
    format!(
        "label='{}' bs={} blocks={}/{} free jbd2={}(seq={},start={},replayed_txns={})",
        label, bs, free, blocks, j.present, j.sequence, j.start, j.replayed_txns
    )
}

/// 仅限 `qemu-test`：在隔离叠加层沙箱上验证三项 JBD2 事务安全性：
/// 1. `Ext4TxGuard` 早退自动 `abort_tx()` 完整解除全部 `wal_pinned` 页帧（0 残留）；
/// 2. `free_block()` 释放块时同步清除/丢弃 `PageCache` 中的脏标志；
/// 3. JBD2 提交块与 `s_start` 落盘后若 Checkpoint 回写发生 I/O 错误，卷必须立即切为 `read_only = true`，
///    阻断后续写操作覆写未完成 Checkpoint 的已提交日志。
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
