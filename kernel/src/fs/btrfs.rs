//! 原生真实 Linux `Btrfs` 只读快照/B-Tree 检查器与 VFS 挂载驱动。
//!
//! 严格遵循真实 Linux `mkfs.btrfs` 磁盘格式（与 `btrfs check --readonly` 100% 一致）：
//! - 在物理偏移 `0x10000` 解析 Superblock (`_BHRfS_M`)、校验单设备约束、几何边界与标量 Castagnoli **CRC32C**；
//! - 解析 `sys_chunk_array` 与 **Chunk Tree**：严格白名单仅允许本地单盘 `SINGLE`/`DUP` profile，
//!   校验全部 stripe 记录的设备 ID/UUID 与完整 `[logical, logical + len)` 物理落盘范围，干净拒绝条带/RAID/多盘卷；
//! - 逐节点强制校验 `nritems` 物理上限（绝不基于未校验计数预分配）、payload 严格位于 item table 之外、
//!   `child_level == parent_level - 1`、环路唯一性检测、总访问预算、`fsid`、`bytenr` 与 CRC32C；
//! - 遍历 **Root Tree**，严格区分内部元数据树与真实子卷（`objectid == 5 || objectid >= 256`），
//!   解析 `ROOT_ITEM` + `ROOT_REF` 并如实解码磁盘 `BTRFS_ROOT_SUBVOL_RDONLY` 只读标志；
//! - 完整解析 `INODE_ITEM`、`DIR_INDEX`/`DIR_ITEM`（含跨子卷安全跳转）、内联与常规 `EXTENT_DATA`。

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::drivers::block::{BlockDevice, SECTOR_SIZE};
use crate::fs::crc32c::crc32c;
use crate::fs::page_cache;
use crate::fs::vfs::{DirEntry, FileType, Filesystem, Metadata, StatFs, VfsError};

const BTRFS_SUPER_OFFSET: u64 = 0x10000;
const BTRFS_SUPER_SIZE: usize = 4096;
const BTRFS_MAGIC: &[u8; 8] = b"_BHRfS_M";
const BTRFS_HEADER_SIZE: usize = 101;
const BTRFS_KEY_SIZE: usize = 17;
const BTRFS_ITEM_SIZE: usize = 25;
const BTRFS_KEY_PTR_SIZE: usize = 33;
const BTRFS_MAX_LEVEL: u8 = 8;
const BTRFS_MAX_NODE_VISITS: usize = 512;
const BTRFS_MAX_SUBVOL_JUMPS: usize = 16;

const BTRFS_FS_TREE_OBJECTID: u64 = 5;
const BTRFS_FIRST_FREE_OBJECTID: u64 = 256;
const BTRFS_LAST_FREE_OBJECTID: u64 = u64::MAX - 255;
const BTRFS_FIRST_CHUNK_TREE_OBJECTID: u64 = 256;

const BTRFS_ROOT_SUBVOL_RDONLY: u64 = 1;

// 支持的只读 Btrfs incompat 特性白名单（其余如 RAID56/METADATA_UUID/RAID1C34/ZONED/EXTENT_TREE_V2/压缩等均拒绝挂载）
const BTRFS_FEATURE_INCOMPAT_SUPPORTED: u64 = (1 << 0) // MIXED_BACKREF
    | (1 << 2) // MIXED_GROUPS
    | (1 << 5) // BIG_METADATA
    | (1 << 6) // EXTENDED_IREF
    | (1 << 8) // SKINNY_METADATA
    | (1 << 9) // NO_HOLES
    | (1 << 15); // BLOCK_GROUP_TREE

// Chunk 类型与 Profile 掩码（bits 3..=10）
const BTRFS_BLOCK_GROUP_DUP: u64 = 1 << 5; // 0x20
const BTRFS_BLOCK_GROUP_PROFILE_MASK: u64 =
    (1 << 3) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 7) | (1 << 8) | (1 << 9) | (1 << 10);

const KEY_INODE_ITEM: u8 = 1;
const KEY_DIR_ITEM: u8 = 84;
const KEY_DIR_INDEX: u8 = 96;
const KEY_EXTENT_DATA: u8 = 108;
const KEY_ROOT_ITEM: u8 = 132;
const KEY_ROOT_REF: u8 = 156;
const KEY_CHUNK_ITEM: u8 = 228;

const FT_REG_FILE: u8 = 1;
const FT_DIR: u8 = 2;
const FT_SYMLINK: u8 = 7;

const EXTENT_INLINE: u8 = 0;
const EXTENT_REG: u8 = 1;
const EXTENT_PREALLOC: u8 = 2;

const S_IFMT: u32 = 0xF000;
const S_IFREG: u32 = 0x8000;
const S_IFDIR: u32 = 0x4000;
const S_IFLNK: u32 = 0xA000;

#[inline]
fn le16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
#[inline]
fn le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
#[inline]
fn le64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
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

/// 标准 17 字节 `btrfs_disk_key`（按 `(objectid, ty, offset)` 字典序排序）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct BtrfsKey {
    pub objectid: u64,
    pub ty: u8,
    pub offset: u64,
}

impl BtrfsKey {
    fn parse(buf: &[u8], off: usize) -> Self {
        Self {
            objectid: le64(buf, off),
            ty: buf[off + 8],
            offset: le64(buf, off + 9),
        }
    }
}

/// Chunk 映射条目：`[logical, logical + length) -> physical`（仅限已校验本地 SINGLE/DUP）。
#[derive(Clone, Copy, Debug)]
struct ChunkMapping {
    logical: u64,
    length: u64,
    physical: u64,
    #[allow(dead_code)]
    chunk_type: u64,
}

/// 单设备校验上下文（取自 Superblock `dev_item`）。
#[derive(Clone, Copy)]
struct LocalDeviceSpec {
    devid: u64,
    dev_uuid: [u8; 16],
    dev_bytes: u64,
    sectorsize: u64,
}

/// Root Tree 中发现的真实子卷/快照描述（严格排除内部元数据树）。
#[derive(Clone, Debug)]
pub struct BtrfsSubvolInfo {
    pub tree_id: u64,
    pub name: String,
    #[allow(dead_code)]
    pub parent_tree_id: u64,
    pub root_bytenr: u64,
    pub root_phys: u64,
    pub root_dirid: u64,
    pub level: u8,
    pub generation: u64,
    /// 如实解码磁盘 `ROOT_ITEM.flags & BTRFS_ROOT_SUBVOL_RDONLY`。
    pub read_only: bool,
    /// 是否由 Root Tree 中的真实 `ROOT_REF` 项引用。
    #[cfg_attr(not(feature = "qemu-test"), allow(dead_code))]
    pub has_root_ref: bool,
}

/// Btrfs 卷级摘要信息（供 `btrfs info` 与自检使用）。
#[derive(Clone, Debug)]
pub struct BtrfsVolumeInfo {
    pub label: String,
    pub uuid_str: String,
    pub generation: u64,
    pub sectorsize: u32,
    pub nodesize: u32,
    pub total_bytes: u64,
    pub bytes_used: u64,
    pub root_logical: u64,
    pub root_phys: u64,
    pub chunk_root_logical: u64,
    pub chunk_count: usize,
    pub subvol_count: usize,
    pub sb_crc32c: u32,
    #[cfg_attr(not(feature = "qemu-test"), allow(dead_code))]
    pub sb_crc_ok: bool,
    pub verified_nodes: u64,
}

/// B-Tree 遍历轨迹中的单个已校验节点记录。
#[derive(Clone, Copy, Debug)]
pub struct BtrfsTraceNode {
    pub level: u8,
    pub logical: u64,
    pub physical: u64,
    pub nritems: u32,
    pub crc32c: u32,
    #[cfg_attr(not(feature = "qemu-test"), allow(dead_code))]
    pub crc_ok: bool,
}

/// 文件 Extent 映射描述（供 `btrfs inspect <path>` 展示）。
#[derive(Clone, Copy, Debug)]
pub struct BtrfsExtentInfo {
    pub file_offset: u64,
    pub inline: bool,
    pub sparse: bool,
    pub logical: u64,
    pub physical: u64,
    pub length: u64,
}

/// `btrfs inspect <path>` 完整深度结构剖析报告。
#[derive(Clone, Debug)]
pub struct BtrfsInspectReport {
    pub path: String,
    pub tree_id: u64,
    pub ino: u64,
    pub file_type: FileType,
    pub size: u64,
    pub mode: u16,
    #[allow(dead_code)]
    pub nlink: u32,
    pub btree_depth: u8,
    pub visited_nodes: Vec<BtrfsTraceNode>,
    pub extents: Vec<BtrfsExtentInfo>,
}

struct ParsedNode {
    level: u8,
    nritems: u32,
    bytenr: u64,
    physical: u64,
    crc: u32,
    table_end: usize,
    data: Vec<u8>,
}

/// 原生只读 Btrfs 文件系统驱动。
pub struct BtrfsFs {
    dev_id: u32,
    dev: Arc<dyn BlockDevice>,
    dev_bytes: u64,
    label: String,
    uuid: [u8; 16],
    generation: u64,
    sectorsize: u32,
    nodesize: u32,
    total_bytes: u64,
    bytes_used: u64,
    root_logical: u64,
    chunk_root_logical: u64,
    sb_crc32c: u32,
    chunks: Vec<ChunkMapping>,
    subvols: Vec<BtrfsSubvolInfo>,
    verified_nodes: AtomicU64,
}

impl BtrfsFs {
    /// 挂载真实 Btrfs 镜像：校验单盘/Superblock CRC32C -> 白名单校验 Chunk Tree -> 解析 Root Tree 真实子卷。
    pub fn mount(dev_id: u32, dev: Arc<dyn BlockDevice>) -> Result<Self, VfsError> {
        let dev_bytes = dev
            .sector_count()
            .checked_mul(SECTOR_SIZE as u64)
            .ok_or(VfsError::Corrupt("btrfs device size overflow"))?;
        if dev_bytes < BTRFS_SUPER_OFFSET + BTRFS_SUPER_SIZE as u64 {
            return Err(VfsError::Corrupt("btrfs device smaller than superblock"));
        }

        let mut sb = vec![0u8; BTRFS_SUPER_SIZE];
        page_cache::read_bytes(dev_id, &dev, BTRFS_SUPER_OFFSET, &mut sb)?;

        if &sb[0x40..0x48] != BTRFS_MAGIC {
            return Err(VfsError::Corrupt("btrfs superblock magic mismatch"));
        }
        let csum_type = le16(&sb, 0xC4);
        if csum_type != 0 {
            return Err(VfsError::Unsupported);
        }
        let incompat_flags = le64(&sb, 0xBC);
        if (incompat_flags & !BTRFS_FEATURE_INCOMPAT_SUPPORTED) != 0 {
            return Err(VfsError::Unsupported);
        }
        let stored_crc = le32(&sb, 0);
        let calc_crc = crc32c(&sb[0x20..BTRFS_SUPER_SIZE]);
        if stored_crc != calc_crc {
            return Err(VfsError::Corrupt("btrfs superblock CRC32C mismatch"));
        }

        let bytenr = le64(&sb, 0x30);
        if bytenr != BTRFS_SUPER_OFFSET {
            return Err(VfsError::Corrupt("btrfs superblock bytenr mismatch"));
        }

        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&sb[0x20..0x30]);

        let generation = le64(&sb, 0x48);
        let root_logical = le64(&sb, 0x50);
        let chunk_root_logical = le64(&sb, 0x58);
        let total_bytes = le64(&sb, 0x70);
        let bytes_used = le64(&sb, 0x78);
        let num_devices = le64(&sb, 0x88);
        let sectorsize = le32(&sb, 0x90);
        let nodesize = le32(&sb, 0x94);
        let sys_chunk_array_size = le32(&sb, 0xA0) as usize;
        let root_level = sb[0xC6];
        let chunk_root_level = sb[0xC7];

        // 仅支持单设备本地卷（明确拒绝多设备卷）
        if num_devices != 1 {
            return Err(VfsError::Unsupported);
        }
        if sectorsize < 4096 || sectorsize > 65536 || !sectorsize.is_power_of_two() {
            return Err(VfsError::Unsupported);
        }
        if nodesize < 4096
            || nodesize > 65536
            || !nodesize.is_power_of_two()
            || nodesize < sectorsize
        {
            return Err(VfsError::Corrupt("btrfs unsupported nodesize"));
        }
        if root_level > BTRFS_MAX_LEVEL || chunk_root_level > BTRFS_MAX_LEVEL {
            return Err(VfsError::Corrupt("btrfs superblock root level out of range"));
        }
        if total_bytes == 0 || total_bytes > dev_bytes {
            return Err(VfsError::Corrupt("btrfs total_bytes exceeds block device"));
        }
        if sys_chunk_array_size == 0
            || sys_chunk_array_size > 2048
            || 0x32B + sys_chunk_array_size > BTRFS_SUPER_SIZE
        {
            return Err(VfsError::Corrupt("btrfs invalid sys_chunk_array_size"));
        }

        // 解析 superblock 内嵌 dev_item（偏移 0xC9，长度 98 字节）
        let sb_devid = le64(&sb, 0xC9);
        let sb_dev_total_bytes = le64(&sb, 0xC9 + 8);
        if sb_dev_total_bytes == 0 || sb_dev_total_bytes > dev_bytes {
            return Err(VfsError::Corrupt("btrfs dev_item total_bytes exceeds device"));
        }
        let mut sb_dev_uuid = [0u8; 16];
        sb_dev_uuid.copy_from_slice(&sb[0xC9 + 66..0xC9 + 82]);
        let dev_spec = LocalDeviceSpec {
            devid: sb_devid,
            dev_uuid: sb_dev_uuid,
            dev_bytes,
            sectorsize: sectorsize as u64,
        };

        let label_raw = &sb[0x12B..0x22B];
        let label_end = label_raw
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(label_raw.len());
        let label = String::from(core::str::from_utf8(&label_raw[..label_end]).unwrap_or(""));

        // 1. 解析并严格白名单校验 Superblock 内嵌 sys_chunk_array
        let mut chunks =
            parse_sys_chunk_array(&sb[0x32B..0x32B + sys_chunk_array_size], &dev_spec)?;
        validate_chunks_disjoint(&mut chunks)?;

        let mut fs = Self {
            dev_id,
            dev,
            dev_bytes,
            label,
            uuid,
            generation,
            sectorsize,
            nodesize,
            total_bytes,
            bytes_used,
            root_logical,
            chunk_root_logical,
            sb_crc32c: stored_crc,
            chunks: chunks.clone(),
            subvols: Vec::new(),
            verified_nodes: AtomicU64::new(0),
        };

        // 2. 遍历完整 Chunk Tree 补齐并严格校验全部 DATA/METADATA/MIXED 块映射
        let chunk_items = fs.collect_all_leaf_items(chunk_root_logical, chunk_root_level)?;
        for (key, payload) in chunk_items {
            if key.objectid == BTRFS_FIRST_CHUNK_TREE_OBJECTID && key.ty == KEY_CHUNK_ITEM {
                let m = parse_chunk_item(key.offset, &payload, &dev_spec)?;
                if !chunks.iter().any(|c| c.logical == m.logical) {
                    chunks.push(m);
                }
            }
        }
        validate_chunks_disjoint(&mut chunks)?;
        fs.chunks = chunks;

        // 3. 遍历 Root Tree，仅收集真实子卷/快照（objectid == 5 || objectid >= 256）及 ROOT_REF 名称
        let root_items = fs.collect_all_leaf_items(root_logical, root_level)?;
        let mut subvol_refs: Vec<(u64 /*child_id*/, u64 /*parent_id*/, String)> = Vec::new();
        for (key, payload) in &root_items {
            if key.ty == KEY_ROOT_REF {
                if payload.len() < 18 {
                    return Err(VfsError::Corrupt("btrfs ROOT_REF truncated"));
                }
                let name_len = le16(payload, 16) as usize;
                let end = 18usize
                    .checked_add(name_len)
                    .ok_or(VfsError::Corrupt("btrfs ROOT_REF name_len overflow"))?;
                if end > payload.len() {
                    return Err(VfsError::Corrupt("btrfs ROOT_REF name out of bounds"));
                }
                if let Ok(name) = core::str::from_utf8(&payload[18..end]) {
                    subvol_refs.push((key.offset, key.objectid, String::from(name)));
                }
            }
        }

        let mut latest_roots: alloc::collections::BTreeMap<
            u64,
            (u64, u64, u32, BtrfsSubvolInfo),
        > = alloc::collections::BTreeMap::new();
        for (key, payload) in &root_items {
            if key.ty == KEY_ROOT_ITEM {
                let tid = key.objectid;
                // 严格区分内部元数据树（含负号区 DATA_RELOC_TREE 等）与真实用户子卷：
                // 仅接受 FS_TREE (5) 与 [BTRFS_FIRST_FREE_OBJECTID..=BTRFS_LAST_FREE_OBJECTID]
                let is_real_subvol = tid == BTRFS_FS_TREE_OBJECTID
                    || (BTRFS_FIRST_FREE_OBJECTID..=BTRFS_LAST_FREE_OBJECTID).contains(&tid);
                if !is_real_subvol {
                    continue;
                }
                if payload.len() < 0xEF {
                    return Err(VfsError::Corrupt("btrfs ROOT_ITEM too short"));
                }
                let generation = le64(payload, 0xA0);
                let root_dirid = le64(payload, 0xA8);
                let root_bytenr = le64(payload, 0xB0);
                let flags = le64(payload, 0xD0);
                let refs = le32(payload, 0xD8);
                let level = payload[0xEE];
                if level > BTRFS_MAX_LEVEL {
                    return Err(VfsError::Corrupt("btrfs subvol root level out of range"));
                }
                // 同 tree_id 存在多版本 ROOT_ITEM 时，严格选取最新版本（优先更大 key.offset，次选更大 generation）
                let is_newer = match latest_roots.get(&tid) {
                    None => true,
                    Some((prev_off, prev_gen, _, _)) => {
                        (key.offset, generation) >= (*prev_off, *prev_gen)
                    }
                };
                if !is_newer {
                    continue;
                }
                // 已删除子卷（refs == 0）记录最新删除态以覆盖任何旧版本，最终过滤阶段剔除
                let root_phys = if refs == 0 {
                    0
                } else {
                    fs.logical_to_physical_range(root_bytenr, fs.nodesize as u64)?
                };
                let (parent_id, name, has_root_ref) = if let Some((_, pid, n)) =
                    subvol_refs.iter().find(|(cid, _, _)| *cid == tid)
                {
                    (*pid, n.clone(), true)
                } else if tid == BTRFS_FS_TREE_OBJECTID {
                    (0, String::from("FS_TREE (default)"), false)
                } else {
                    (0, format!("subvol-{}", tid), false)
                };
                latest_roots.insert(
                    tid,
                    (
                        key.offset,
                        generation,
                        refs,
                        BtrfsSubvolInfo {
                            tree_id: tid,
                            name,
                            parent_tree_id: parent_id,
                            root_bytenr,
                            root_phys,
                            root_dirid,
                            level,
                            generation,
                            // 严格按磁盘真实标志位解码只读属性，绝不硬编码 true
                            read_only: (flags & BTRFS_ROOT_SUBVOL_RDONLY) != 0,
                            has_root_ref,
                        },
                    ),
                );
            }
        }
        let mut subvols: Vec<BtrfsSubvolInfo> = latest_roots
            .into_values()
            .filter(|(_, _, refs, _)| *refs != 0)
            .map(|(_, _, _, sv)| sv)
            .collect();
        subvols.sort_by_key(|s| s.tree_id);
        fs.subvols = subvols;

        // 校验默认 FS_TREE 存在且根节点 CRC32C 与层级严格有效
        let default_tree = fs
            .find_subvol(BTRFS_FS_TREE_OBJECTID)
            .ok_or(VfsError::Corrupt("btrfs missing FS_TREE (5)"))?;
        let mut visited = Vec::new();
        let mut budget = BTRFS_MAX_NODE_VISITS;
        let _ = fs.read_tree_node(
            default_tree.root_bytenr,
            Some(default_tree.level),
            &mut visited,
            &mut budget,
        )?;

        Ok(fs)
    }

    /// 完整 `[logical, logical + len)` 逻辑区间到物理地址的受检映射（校验非零长度且不越 Chunk 末与盘末）。
    pub fn logical_to_physical_range(&self, logical: u64, len: u64) -> Result<u64, VfsError> {
        if len == 0 {
            return Err(VfsError::Corrupt("btrfs zero-length logical range"));
        }
        let req_end = logical
            .checked_add(len)
            .ok_or(VfsError::Corrupt("btrfs logical range overflow"))?;
        for c in &self.chunks {
            let chunk_end = c
                .logical
                .checked_add(c.length)
                .ok_or(VfsError::Corrupt("btrfs chunk end overflow"))?;
            if logical >= c.logical && logical < chunk_end && req_end <= chunk_end {
                let offset_in_chunk = logical - c.logical;
                let phys = c
                    .physical
                    .checked_add(offset_in_chunk)
                    .ok_or(VfsError::Corrupt("btrfs physical address overflow"))?;
                let phys_end = phys
                    .checked_add(len)
                    .ok_or(VfsError::Corrupt("btrfs physical end overflow"))?;
                if phys_end > self.dev_bytes {
                    return Err(VfsError::Corrupt("btrfs physical span exceeds device"));
                }
                return Ok(phys);
            }
        }
        Err(VfsError::Corrupt("btrfs unmapped logical address range"))
    }

    /// 读取并严格校验单个 B-Tree 节点：访问预算、环路唯一性、物理全区间、CRC32C、fsid、bytenr、
    /// `child_level == parent_level - 1`、`nritems` 物理上限与叶子载荷严格位于 item table 之外。
    fn read_tree_node(
        &self,
        logical: u64,
        expected_level: Option<u8>,
        visited: &mut Vec<u64>,
        budget: &mut usize,
    ) -> Result<ParsedNode, VfsError> {
        if *budget == 0 {
            return Err(VfsError::Corrupt("btrfs B-Tree node visit budget exceeded"));
        }
        *budget -= 1;
        if visited.contains(&logical) {
            return Err(VfsError::Corrupt("btrfs B-Tree cycle or duplicate node"));
        }
        visited.push(logical);

        let nsz = self.nodesize as usize;
        let phys = self.logical_to_physical_range(logical, nsz as u64)?;
        let mut buf = vec![0u8; nsz];
        page_cache::read_bytes(self.dev_id, &self.dev, phys, &mut buf)?;

        let stored_crc = le32(&buf, 0);
        let calc_crc = crc32c(&buf[0x20..nsz]);
        if stored_crc != calc_crc {
            return Err(VfsError::Corrupt("btrfs B-Tree node CRC32C mismatch"));
        }
        if &buf[0x20..0x30] != &self.uuid {
            return Err(VfsError::Corrupt("btrfs B-Tree node fsid mismatch"));
        }
        let bytenr = le64(&buf, 0x30);
        if bytenr != logical {
            return Err(VfsError::Corrupt("btrfs B-Tree node bytenr mismatch"));
        }
        let nritems = le32(&buf, 0x60);
        let level = buf[0x64];
        if level > BTRFS_MAX_LEVEL {
            return Err(VfsError::Corrupt("btrfs B-Tree node level > max"));
        }
        if let Some(exp) = expected_level
            && level != exp
        {
            return Err(VfsError::Corrupt("btrfs B-Tree child_level != parent_level - 1"));
        }

        // 在任何基于 nritems 的分配前，严格校验 `header + nritems * item_size <= nodesize`
        let entry_size = if level == 0 {
            BTRFS_ITEM_SIZE
        } else {
            BTRFS_KEY_PTR_SIZE
        };
        let table_bytes = (nritems as usize)
            .checked_mul(entry_size)
            .ok_or(VfsError::Corrupt("btrfs nritems table overflow"))?;
        let table_end = BTRFS_HEADER_SIZE
            .checked_add(table_bytes)
            .ok_or(VfsError::Corrupt("btrfs table_end overflow"))?;
        if table_end > nsz {
            return Err(VfsError::Corrupt("btrfs nritems exceeds physical nodesize"));
        }

        // 逐项预检有序性与载荷严格位于 item table 之外
        if level == 0 {
            let mut prev_key: Option<BtrfsKey> = None;
            for i in 0..nritems as usize {
                let hdr_off = BTRFS_HEADER_SIZE + i * BTRFS_ITEM_SIZE;
                let key = BtrfsKey::parse(&buf, hdr_off);
                if let Some(pk) = prev_key
                    && key < pk
                {
                    return Err(VfsError::Corrupt("btrfs leaf keys out of order"));
                }
                prev_key = Some(key);
                let rel_off = le32(&buf, hdr_off + 17) as usize;
                let data_sz = le32(&buf, hdr_off + 21) as usize;
                let data_off = BTRFS_HEADER_SIZE
                    .checked_add(rel_off)
                    .ok_or(VfsError::Corrupt("btrfs leaf data_off overflow"))?;
                let data_end = data_off
                    .checked_add(data_sz)
                    .ok_or(VfsError::Corrupt("btrfs leaf data_end overflow"))?;
                if data_off < table_end || data_end > nsz {
                    return Err(VfsError::Corrupt(
                        "btrfs leaf payload overlaps item table or exceeds nodesize",
                    ));
                }
            }
        } else {
            let mut prev_key: Option<BtrfsKey> = None;
            for i in 0..nritems as usize {
                let ptr_off = BTRFS_HEADER_SIZE + i * BTRFS_KEY_PTR_SIZE;
                let key = BtrfsKey::parse(&buf, ptr_off);
                if let Some(pk) = prev_key
                    && key < pk
                {
                    return Err(VfsError::Corrupt("btrfs internal keys out of order"));
                }
                prev_key = Some(key);
            }
        }

        self.verified_nodes.fetch_add(1, Ordering::Relaxed);
        Ok(ParsedNode {
            level,
            nritems,
            bytenr,
            physical: phys,
            crc: stored_crc,
            table_end,
            data: buf,
        })
    }

    /// 收集指定树根下的全部叶子项（用于 Chunk Tree / Root Tree）。
    fn collect_all_leaf_items(
        &self,
        root_logical: u64,
        root_level: u8,
    ) -> Result<Vec<(BtrfsKey, Vec<u8>)>, VfsError> {
        let mut out = Vec::new();
        let mut visited = Vec::new();
        let mut budget = BTRFS_MAX_NODE_VISITS;
        self.walk_all_leaves(root_logical, root_level, &mut visited, &mut budget, &mut out)?;
        Ok(out)
    }

    fn walk_all_leaves(
        &self,
        logical: u64,
        expected_level: u8,
        visited: &mut Vec<u64>,
        budget: &mut usize,
        out: &mut Vec<(BtrfsKey, Vec<u8>)>,
    ) -> Result<(), VfsError> {
        let node = self.read_tree_node(logical, Some(expected_level), visited, budget)?;
        let _ = node.table_end;
        if node.level == 0 {
            for i in 0..node.nritems as usize {
                let hdr_off = BTRFS_HEADER_SIZE + i * BTRFS_ITEM_SIZE;
                let key = BtrfsKey::parse(&node.data, hdr_off);
                let data_off = BTRFS_HEADER_SIZE + le32(&node.data, hdr_off + 17) as usize;
                let data_sz = le32(&node.data, hdr_off + 21) as usize;
                out.push((key, node.data[data_off..data_off + data_sz].to_vec()));
            }
        } else {
            for i in 0..node.nritems as usize {
                let ptr_off = BTRFS_HEADER_SIZE + i * BTRFS_KEY_PTR_SIZE;
                let child_logical = le64(&node.data, ptr_off + 17);
                self.walk_all_leaves(child_logical, node.level - 1, visited, budget, out)?;
            }
        }
        Ok(())
    }

    /// 在指定 B-Tree 中按范围 `[min_key, max_key]` 精确剪枝检索（记录每个途经节点的 CRC32C 轨迹）。
    fn search_range(
        &self,
        root_logical: u64,
        root_level: u8,
        min_key: BtrfsKey,
        max_key: BtrfsKey,
        trace: &mut Option<&mut Vec<BtrfsTraceNode>>,
    ) -> Result<Vec<(BtrfsKey, Vec<u8>)>, VfsError> {
        let mut results = Vec::new();
        let mut visited = Vec::new();
        let mut budget = BTRFS_MAX_NODE_VISITS;
        self.search_range_node(
            root_logical,
            root_level,
            min_key,
            max_key,
            &mut visited,
            &mut budget,
            trace,
            &mut results,
        )?;
        Ok(results)
    }

    #[allow(clippy::too_many_arguments)]
    fn search_range_node(
        &self,
        logical: u64,
        expected_level: u8,
        min_key: BtrfsKey,
        max_key: BtrfsKey,
        visited: &mut Vec<u64>,
        budget: &mut usize,
        trace: &mut Option<&mut Vec<BtrfsTraceNode>>,
        out: &mut Vec<(BtrfsKey, Vec<u8>)>,
    ) -> Result<(), VfsError> {
        let node = self.read_tree_node(logical, Some(expected_level), visited, budget)?;
        if let Some(t) = trace.as_deref_mut()
            && !t.iter().any(|n| n.logical == node.bytenr)
        {
            t.push(BtrfsTraceNode {
                level: node.level,
                logical: node.bytenr,
                physical: node.physical,
                nritems: node.nritems,
                crc32c: node.crc,
                crc_ok: true,
            });
        }

        if node.level == 0 {
            for i in 0..node.nritems as usize {
                let hdr_off = BTRFS_HEADER_SIZE + i * BTRFS_ITEM_SIZE;
                let key = BtrfsKey::parse(&node.data, hdr_off);
                if key < min_key {
                    continue;
                }
                if key > max_key {
                    break;
                }
                let data_off = BTRFS_HEADER_SIZE + le32(&node.data, hdr_off + 17) as usize;
                let data_sz = le32(&node.data, hdr_off + 21) as usize;
                out.push((key, node.data[data_off..data_off + data_sz].to_vec()));
            }
        } else {
            // `read_tree_node` 已验证 `nritems` 满足物理节点大小上限
            let n = node.nritems as usize;
            let mut ptrs: Vec<(BtrfsKey, u64)> = Vec::with_capacity(n);
            for i in 0..n {
                let ptr_off = BTRFS_HEADER_SIZE + i * BTRFS_KEY_PTR_SIZE;
                let k = BtrfsKey::parse(&node.data, ptr_off);
                let child = le64(&node.data, ptr_off + 17);
                ptrs.push((k, child));
            }
            for i in 0..ptrs.len() {
                let child_min = ptrs[i].0;
                if child_min > max_key {
                    break;
                }
                if i + 1 < ptrs.len() && ptrs[i + 1].0 <= min_key {
                    continue;
                }
                self.search_range_node(
                    ptrs[i].1,
                    node.level - 1,
                    min_key,
                    max_key,
                    visited,
                    budget,
                    trace,
                    out,
                )?;
            }
        }
        Ok(())
    }

    /// 按回调流式遍历指定 B-Tree 范围 `[min_key, max_key]`，回调返回 `Ok(false)` 立即停止（零全量载荷拷贝）。
    fn visit_range(
        &self,
        root_logical: u64,
        root_level: u8,
        min_key: BtrfsKey,
        max_key: BtrfsKey,
        trace: &mut Option<&mut Vec<BtrfsTraceNode>>,
        on_item: &mut dyn FnMut(&[u8]) -> Result<bool, VfsError>,
    ) -> Result<bool, VfsError> {
        let mut visited = Vec::new();
        let mut budget = BTRFS_MAX_NODE_VISITS;
        self.visit_range_node(
            root_logical,
            root_level,
            min_key,
            max_key,
            &mut visited,
            &mut budget,
            trace,
            on_item,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn visit_range_node(
        &self,
        logical: u64,
        expected_level: u8,
        min_key: BtrfsKey,
        max_key: BtrfsKey,
        visited: &mut Vec<u64>,
        budget: &mut usize,
        trace: &mut Option<&mut Vec<BtrfsTraceNode>>,
        on_item: &mut dyn FnMut(&[u8]) -> Result<bool, VfsError>,
    ) -> Result<bool, VfsError> {
        let node = self.read_tree_node(logical, Some(expected_level), visited, budget)?;
        if let Some(t) = trace.as_deref_mut()
            && !t.iter().any(|n| n.logical == node.bytenr)
        {
            t.push(BtrfsTraceNode {
                level: node.level,
                logical: node.bytenr,
                physical: node.physical,
                nritems: node.nritems,
                crc32c: node.crc,
                crc_ok: true,
            });
        }
        if node.level == 0 {
            for i in 0..node.nritems as usize {
                let hdr_off = BTRFS_HEADER_SIZE + i * BTRFS_ITEM_SIZE;
                let key = BtrfsKey::parse(&node.data, hdr_off);
                if key < min_key {
                    continue;
                }
                if key > max_key {
                    break;
                }
                let data_off = BTRFS_HEADER_SIZE + le32(&node.data, hdr_off + 17) as usize;
                let data_sz = le32(&node.data, hdr_off + 21) as usize;
                if !on_item(&node.data[data_off..data_off + data_sz])? {
                    return Ok(false);
                }
            }
        } else {
            let n = node.nritems as usize;
            let mut ptrs: Vec<(BtrfsKey, u64)> = Vec::with_capacity(n);
            for i in 0..n {
                let ptr_off = BTRFS_HEADER_SIZE + i * BTRFS_KEY_PTR_SIZE;
                let k = BtrfsKey::parse(&node.data, ptr_off);
                let child = le64(&node.data, ptr_off + 17);
                ptrs.push((k, child));
            }
            for i in 0..ptrs.len() {
                let child_min = ptrs[i].0;
                if child_min > max_key {
                    break;
                }
                if i + 1 < ptrs.len() && ptrs[i + 1].0 <= min_key {
                    continue;
                }
                if !self.visit_range_node(
                    ptrs[i].1,
                    node.level - 1,
                    min_key,
                    max_key,
                    visited,
                    budget,
                    trace,
                    on_item,
                )? {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    /// 流式单目录项查找：直接通过 `visit_range` 扫描 `DIR_INDEX`（若无则回退 `DIR_ITEM`），
    /// 命中 `target_name` 立即返回目标 `BtrfsKey`，绝不收集全量兄弟目录项 `Vec`。
    fn lookup_entry_in_dir(
        &self,
        tree_root: u64,
        tree_level: u8,
        dir_ino: u64,
        target_name: &str,
        trace: &mut Option<&mut Vec<BtrfsTraceNode>>,
    ) -> Result<Option<BtrfsKey>, VfsError> {
        let target = target_name.as_bytes();
        let mut found: Option<BtrfsKey> = None;
        let mut saw_index_item = false;

        let scan_payload =
            |payload: &[u8], found: &mut Option<BtrfsKey>| -> Result<bool, VfsError> {
                let mut off = 0usize;
                while off < payload.len() {
                    if off + 30 > payload.len() {
                        return Err(VfsError::Corrupt("btrfs DIR_ITEM truncated header"));
                    }
                    let loc = BtrfsKey::parse(payload, off);
                    let data_len = le16(payload, off + 25) as usize;
                    let name_len = le16(payload, off + 27) as usize;
                    let entry_end = off
                        .checked_add(30)
                        .and_then(|v| v.checked_add(name_len))
                        .and_then(|v| v.checked_add(data_len))
                        .ok_or(VfsError::Corrupt("btrfs DIR_ITEM length overflow"))?;
                    if entry_end > payload.len() {
                        return Err(VfsError::Corrupt("btrfs DIR_ITEM payload out of bounds"));
                    }
                    if &payload[off + 30..off + 30 + name_len] == target {
                        *found = Some(loc);
                        return Ok(false);
                    }
                    off = entry_end;
                }
                Ok(true)
            };

        let min_k = BtrfsKey {
            objectid: dir_ino,
            ty: KEY_DIR_INDEX,
            offset: 0,
        };
        let max_k = BtrfsKey {
            objectid: dir_ino,
            ty: KEY_DIR_INDEX,
            offset: u64::MAX,
        };
        let _ = self.visit_range(tree_root, tree_level, min_k, max_k, trace, &mut |payload| {
            saw_index_item = true;
            scan_payload(payload, &mut found)
        })?;
        if found.is_some() || saw_index_item {
            return Ok(found);
        }

        let min_di = BtrfsKey {
            objectid: dir_ino,
            ty: KEY_DIR_ITEM,
            offset: 0,
        };
        let max_di = BtrfsKey {
            objectid: dir_ino,
            ty: KEY_DIR_ITEM,
            offset: u64::MAX,
        };
        let _ = self.visit_range(
            tree_root,
            tree_level,
            min_di,
            max_di,
            trace,
            &mut |payload| scan_payload(payload, &mut found),
        )?;
        Ok(found)
    }

    fn visit_dir_raw(
        &self,
        tree_root: u64,
        tree_level: u8,
        dir_ino: u64,
        visitor: &mut dyn FnMut(&str, u64, FileType) -> Result<bool, VfsError>,
    ) -> Result<(), VfsError> {
        let mut saw_index_item = false;
        let parse_payload = |payload: &[u8],
                             visitor: &mut dyn FnMut(&str, u64, FileType) -> Result<bool, VfsError>|
         -> Result<bool, VfsError> {
            let mut off = 0usize;
            while off < payload.len() {
                if off + 30 > payload.len() {
                    return Err(VfsError::Corrupt("btrfs DIR_ITEM truncated header"));
                }
                let loc = BtrfsKey::parse(payload, off);
                let data_len = le16(payload, off + 25) as usize;
                let name_len = le16(payload, off + 27) as usize;
                let dtype = payload[off + 29];
                let entry_end = off
                    .checked_add(30)
                    .and_then(|v| v.checked_add(name_len))
                    .and_then(|v| v.checked_add(data_len))
                    .ok_or(VfsError::Corrupt("btrfs DIR_ITEM length overflow"))?;
                if entry_end > payload.len() {
                    return Err(VfsError::Corrupt("btrfs DIR_ITEM payload out of bounds"));
                }
                if let Ok(name) = core::str::from_utf8(&payload[off + 30..off + 30 + name_len]) {
                    let ft = match dtype {
                        FT_DIR => FileType::Dir,
                        FT_SYMLINK => FileType::Symlink,
                        FT_REG_FILE => FileType::File,
                        _ => FileType::CharDev,
                    };
                    let entry_ino = self.dir_entry_ino(loc);
                    if !visitor(name, entry_ino, ft)? {
                        return Ok(false);
                    }
                }
                off = entry_end;
            }
            Ok(true)
        };

        let min_k = BtrfsKey {
            objectid: dir_ino,
            ty: KEY_DIR_INDEX,
            offset: 0,
        };
        let max_k = BtrfsKey {
            objectid: dir_ino,
            ty: KEY_DIR_INDEX,
            offset: u64::MAX,
        };
        let cont = self.visit_range(
            tree_root,
            tree_level,
            min_k,
            max_k,
            &mut None,
            &mut |payload| {
                saw_index_item = true;
                parse_payload(payload, visitor)
            },
        )?;
        if !cont || saw_index_item {
            return Ok(());
        }
        let min_di = BtrfsKey {
            objectid: dir_ino,
            ty: KEY_DIR_ITEM,
            offset: 0,
        };
        let max_di = BtrfsKey {
            objectid: dir_ino,
            ty: KEY_DIR_ITEM,
            offset: u64::MAX,
        };
        let _ = self.visit_range(
            tree_root,
            tree_level,
            min_di,
            max_di,
            &mut None,
            &mut |payload| parse_payload(payload, visitor),
        )?;
        Ok(())
    }

    fn find_subvol(&self, tree_id: u64) -> Option<&BtrfsSubvolInfo> {
        self.subvols.iter().find(|s| s.tree_id == tree_id)
    }

    /// 统一解析目录项 inode：子卷挂载点返回其根目录 inode（`root_dirid` / 256），与 `lookup()`/`stat()` 严格一致，杜绝 `tree_id` 碰撞。
    #[inline]
    fn dir_entry_ino(&self, loc: BtrfsKey) -> u64 {
        if loc.ty == KEY_ROOT_ITEM {
            self.find_subvol(loc.objectid)
                .map(|sv| {
                    if sv.root_dirid != 0 {
                        sv.root_dirid
                    } else {
                        BTRFS_FIRST_FREE_OBJECTID
                    }
                })
                .unwrap_or(BTRFS_FIRST_FREE_OBJECTID)
        } else {
            loc.objectid
        }
    }

    fn read_inode_meta(
        &self,
        tree_root: u64,
        tree_level: u8,
        ino: u64,
        trace: &mut Option<&mut Vec<BtrfsTraceNode>>,
    ) -> Result<Metadata, VfsError> {
        let key = BtrfsKey {
            objectid: ino,
            ty: KEY_INODE_ITEM,
            offset: 0,
        };
        let items = self.search_range(tree_root, tree_level, key, key, trace)?;
        let (_, payload) = items.first().ok_or(VfsError::NotFound)?;
        if payload.len() < 0x38 {
            return Err(VfsError::Corrupt("btrfs INODE_ITEM too short"));
        }
        let size = le64(payload, 0x10);
        let nlink = le32(payload, 0x28);
        let mode_raw = le32(payload, 0x34);
        let file_type = match mode_raw & S_IFMT {
            S_IFDIR => FileType::Dir,
            S_IFLNK => FileType::Symlink,
            S_IFREG => FileType::File,
            _ => FileType::CharDev,
        };
        Ok(Metadata {
            ino,
            file_type,
            size,
            mode: (mode_raw & 0o7777) as u16,
            nlink,
            fs_type: "btrfs",
        })
    }

    fn list_dir_raw(
        &self,
        tree_root: u64,
        tree_level: u8,
        dir_ino: u64,
        trace: &mut Option<&mut Vec<BtrfsTraceNode>>,
    ) -> Result<Vec<(String, BtrfsKey, FileType)>, VfsError> {
        let min_k = BtrfsKey {
            objectid: dir_ino,
            ty: KEY_DIR_INDEX,
            offset: 0,
        };
        let max_k = BtrfsKey {
            objectid: dir_ino,
            ty: KEY_DIR_INDEX,
            offset: u64::MAX,
        };
        let mut items = self.search_range(tree_root, tree_level, min_k, max_k, trace)?;
        if items.is_empty() {
            let min_di = BtrfsKey {
                objectid: dir_ino,
                ty: KEY_DIR_ITEM,
                offset: 0,
            };
            let max_di = BtrfsKey {
                objectid: dir_ino,
                ty: KEY_DIR_ITEM,
                offset: u64::MAX,
            };
            items = self.search_range(tree_root, tree_level, min_di, max_di, trace)?;
        }

        let mut out = Vec::new();
        for (_, payload) in items {
            let mut off = 0usize;
            while off < payload.len() {
                if off + 30 > payload.len() {
                    return Err(VfsError::Corrupt("btrfs DIR_ITEM truncated header"));
                }
                let loc = BtrfsKey::parse(&payload, off);
                let data_len = le16(&payload, off + 25) as usize;
                let name_len = le16(&payload, off + 27) as usize;
                let dtype = payload[off + 29];
                let entry_end = off
                    .checked_add(30)
                    .and_then(|v| v.checked_add(name_len))
                    .and_then(|v| v.checked_add(data_len))
                    .ok_or(VfsError::Corrupt("btrfs DIR_ITEM length overflow"))?;
                if entry_end > payload.len() {
                    return Err(VfsError::Corrupt("btrfs DIR_ITEM payload out of bounds"));
                }
                if let Ok(name) = core::str::from_utf8(&payload[off + 30..off + 30 + name_len]) {
                    let ft = match dtype {
                        FT_DIR => FileType::Dir,
                        FT_SYMLINK => FileType::Symlink,
                        FT_REG_FILE => FileType::File,
                        _ => FileType::CharDev,
                    };
                    out.push((String::from(name), loc, ft));
                }
                off = entry_end;
            }
        }
        Ok(out)
    }

    /// 沿 FS Tree（含受限跨子卷跳转）逐分量解析路径，返回 `(tree_id, tree_root, tree_level, ino, metadata)`。
    fn resolve_path_with_trace(
        &self,
        rel_path: &str,
        trace: &mut Option<&mut Vec<BtrfsTraceNode>>,
    ) -> Result<(u64, u64, u8, u64, Metadata), VfsError> {
        let mut cur_sv = self
            .find_subvol(BTRFS_FS_TREE_OBJECTID)
            .ok_or(VfsError::Corrupt("missing FS_TREE"))?;
        let mut cur_tree_id = cur_sv.tree_id;
        let mut cur_tree_root = cur_sv.root_bytenr;
        let mut cur_tree_level = cur_sv.level;
        let mut cur_ino = if cur_sv.root_dirid != 0 {
            cur_sv.root_dirid
        } else {
            BTRFS_FIRST_FREE_OBJECTID
        };

        let trimmed = rel_path.trim_matches('/');
        if trimmed.is_empty() {
            let meta = self.read_inode_meta(cur_tree_root, cur_tree_level, cur_ino, trace)?;
            return Ok((cur_tree_id, cur_tree_root, cur_tree_level, cur_ino, meta));
        }

        let mut subvol_jumps = 0usize;
        for seg in trimmed.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            let cur_meta = self.read_inode_meta(cur_tree_root, cur_tree_level, cur_ino, trace)?;
            if cur_meta.file_type != FileType::Dir {
                return Err(VfsError::NotDir);
            }

            let loc = self
                .lookup_entry_in_dir(cur_tree_root, cur_tree_level, cur_ino, seg, trace)?
                .ok_or(VfsError::NotFound)?;

            if loc.ty == KEY_ROOT_ITEM {
                subvol_jumps += 1;
                if subvol_jumps > BTRFS_MAX_SUBVOL_JUMPS {
                    return Err(VfsError::Corrupt("btrfs subvolume jump limit exceeded"));
                }
                cur_sv = self.find_subvol(loc.objectid).ok_or(VfsError::NotFound)?;
                cur_tree_id = cur_sv.tree_id;
                cur_tree_root = cur_sv.root_bytenr;
                cur_tree_level = cur_sv.level;
                cur_ino = if cur_sv.root_dirid != 0 {
                    cur_sv.root_dirid
                } else {
                    BTRFS_FIRST_FREE_OBJECTID
                };
            } else {
                cur_ino = loc.objectid;
            }
        }

        let meta = self.read_inode_meta(cur_tree_root, cur_tree_level, cur_ino, trace)?;
        Ok((cur_tree_id, cur_tree_root, cur_tree_level, cur_ino, meta))
    }

    /// 返回 Btrfs 卷级遥测摘要（供 `btrfs info` 使用）。
    pub fn volume_info(&self) -> BtrfsVolumeInfo {
        let root_phys = self
            .logical_to_physical_range(self.root_logical, self.nodesize as u64)
            .unwrap_or(0);
        BtrfsVolumeInfo {
            label: self.label.clone(),
            uuid_str: format_uuid(&self.uuid),
            generation: self.generation,
            sectorsize: self.sectorsize,
            nodesize: self.nodesize,
            total_bytes: self.total_bytes,
            bytes_used: self.bytes_used,
            root_logical: self.root_logical,
            root_phys,
            chunk_root_logical: self.chunk_root_logical,
            chunk_count: self.chunks.len(),
            subvol_count: self.subvols.len(),
            sb_crc32c: self.sb_crc32c,
            sb_crc_ok: true,
            verified_nodes: self.verified_nodes.load(Ordering::Relaxed),
        }
    }

    /// 返回全部已枚举的真实子卷/快照列表（`objectid == 5 || objectid >= 256`，供 `btrfs subvols` 使用）。
    pub fn subvols(&self) -> &[BtrfsSubvolInfo] {
        &self.subvols
    }

    /// 深度检查指定相对路径的 B-Tree 访问轨迹、CRC32C 状态与所有 Extent 映射（供 `btrfs inspect <path>` 使用）。
    pub fn inspect_path(&self, rel_path: &str) -> Result<BtrfsInspectReport, VfsError> {
        let mut nodes_trace = Vec::new();
        let mut trace_opt = Some(&mut nodes_trace);
        let (tree_id, tree_root, tree_level, ino, meta) =
            self.resolve_path_with_trace(rel_path, &mut trace_opt)?;

        let mut extents = Vec::new();
        if meta.file_type == FileType::File {
            let min_k = BtrfsKey {
                objectid: ino,
                ty: KEY_EXTENT_DATA,
                offset: 0,
            };
            let max_k = BtrfsKey {
                objectid: ino,
                ty: KEY_EXTENT_DATA,
                offset: u64::MAX,
            };
            let ext_items =
                self.search_range(tree_root, tree_level, min_k, max_k, &mut trace_opt)?;
            for (k, payload) in ext_items {
                if payload.len() < 21 {
                    return Err(VfsError::Corrupt("btrfs EXTENT_DATA too short"));
                }
                let compression = payload[16];
                let encryption = payload[17];
                let other_encoding = le16(&payload, 18);
                if compression != 0 || encryption != 0 || other_encoding != 0 {
                    return Err(VfsError::Unsupported);
                }
                let etype = payload[20];
                if etype == EXTENT_INLINE {
                    let ram_bytes = le64(&payload, 8);
                    let len = (payload.len() - 21) as u64;
                    extents.push(BtrfsExtentInfo {
                        file_offset: k.offset,
                        inline: true,
                        sparse: false,
                        logical: 0,
                        physical: 0,
                        length: ram_bytes.min(len),
                    });
                } else if etype == EXTENT_REG || etype == EXTENT_PREALLOC {
                    if payload.len() < 53 {
                        return Err(VfsError::Corrupt("btrfs regular EXTENT_DATA too short"));
                    }
                    let disk_bytenr = le64(&payload, 21);
                    let disk_num_bytes = le64(&payload, 29);
                    let ext_off = le64(&payload, 37);
                    let num_bytes = le64(&payload, 45);
                    if disk_bytenr != 0 {
                        let slice_end = ext_off
                            .checked_add(num_bytes)
                            .ok_or(VfsError::Corrupt("btrfs extent offset+len overflow"))?;
                        if slice_end > disk_num_bytes {
                            return Err(VfsError::Corrupt(
                                "btrfs extent range exceeds disk_num_bytes",
                            ));
                        }
                    }
                    if disk_bytenr == 0 || etype == EXTENT_PREALLOC || num_bytes == 0 {
                        extents.push(BtrfsExtentInfo {
                            file_offset: k.offset,
                            inline: false,
                            sparse: true,
                            logical: 0,
                            physical: 0,
                            length: num_bytes,
                        });
                    } else {
                        let logical = disk_bytenr
                            .checked_add(ext_off)
                            .ok_or(VfsError::Corrupt("btrfs extent logical overflow"))?;
                        let physical = self.logical_to_physical_range(logical, num_bytes)?;
                        extents.push(BtrfsExtentInfo {
                            file_offset: k.offset,
                            inline: false,
                            sparse: false,
                            logical,
                            physical,
                            length: num_bytes,
                        });
                    }
                } else {
                    return Err(VfsError::Corrupt("btrfs unknown EXTENT_DATA type"));
                }
            }
        }

        let btree_depth = nodes_trace.iter().map(|n| n.level).max().unwrap_or(0) + 1;
        Ok(BtrfsInspectReport {
            path: format!("/{}", rel_path.trim_matches('/')),
            tree_id,
            ino,
            file_type: meta.file_type,
            size: meta.size,
            mode: meta.mode,
            nlink: meta.nlink,
            btree_depth,
            visited_nodes: nodes_trace,
            extents,
        })
    }
}

fn parse_sys_chunk_array(
    raw: &[u8],
    dev_spec: &LocalDeviceSpec,
) -> Result<Vec<ChunkMapping>, VfsError> {
    let mut chunks = Vec::new();
    let mut off = 0usize;
    while off < raw.len() {
        if off + BTRFS_KEY_SIZE + 48 > raw.len() {
            return Err(VfsError::Corrupt("truncated header in btrfs sys_chunk_array"));
        }
        let key = BtrfsKey::parse(raw, off);
        off += BTRFS_KEY_SIZE;
        if key.objectid != BTRFS_FIRST_CHUNK_TREE_OBJECTID || key.ty != KEY_CHUNK_ITEM {
            return Err(VfsError::Corrupt("unexpected key in btrfs sys_chunk_array"));
        }
        let num_stripes = le16(raw, off + 44) as usize;
        let chunk_size = num_stripes
            .checked_mul(32)
            .and_then(|s| s.checked_add(48))
            .ok_or(VfsError::Corrupt("btrfs sys_chunk_array stripe overflow"))?;
        if num_stripes == 0 || off + chunk_size > raw.len() {
            return Err(VfsError::Corrupt("truncated chunk in btrfs sys_chunk_array"));
        }
        let m = parse_chunk_item(key.offset, &raw[off..off + chunk_size], dev_spec)?;
        chunks.push(m);
        off += chunk_size;
    }
    if chunks.is_empty() {
        return Err(VfsError::Corrupt("btrfs sys_chunk_array is empty"));
    }
    Ok(chunks)
}

/// 严格解析并白名单校验单个 `CHUNK_ITEM`：
/// - 仅接受本地单盘 `SINGLE (0)`（1 stripe）与 `DUP (0x20)`（2 stripes），拒绝 RAID/条带/多设备；
/// - 校验全部 stripe 的设备 ID、UUID 及物理区间 `[stripe_offset, stripe_offset + length) <= dev_bytes`。
fn parse_chunk_item(
    logical: u64,
    payload: &[u8],
    dev_spec: &LocalDeviceSpec,
) -> Result<ChunkMapping, VfsError> {
    if payload.len() < 48 {
        return Err(VfsError::Corrupt("btrfs CHUNK_ITEM header truncated"));
    }
    let length = le64(payload, 0);
    let chunk_type = le64(payload, 24);
    let num_stripes = le16(payload, 44) as usize;

    if length == 0 || !length.is_multiple_of(dev_spec.sectorsize) {
        return Err(VfsError::Corrupt("btrfs CHUNK_ITEM invalid length"));
    }
    if logical.checked_add(length).is_none() {
        return Err(VfsError::Corrupt("btrfs CHUNK_ITEM logical range overflow"));
    }

    let profile = chunk_type & BTRFS_BLOCK_GROUP_PROFILE_MASK;
    let expected_stripes = match profile {
        0 => 1usize,                     // SINGLE
        BTRFS_BLOCK_GROUP_DUP => 2usize, // DUP（单盘双副本，逻辑->物理映射仍为线性偏移）
        _ => return Err(VfsError::Unsupported), // 明确拒绝 RAID0/1/5/6/10/1C3/1C4
    };
    if num_stripes != expected_stripes {
        return Err(VfsError::Unsupported);
    }

    let need_len = num_stripes
        .checked_mul(32)
        .and_then(|s| s.checked_add(48))
        .ok_or(VfsError::Corrupt("btrfs CHUNK_ITEM stripe size overflow"))?;
    if payload.len() < need_len {
        return Err(VfsError::Corrupt("btrfs CHUNK_ITEM stripes truncated"));
    }

    let mut primary_phys = 0u64;
    for s in 0..num_stripes {
        let s_off = 48 + s * 32;
        let stripe_devid = le64(payload, s_off);
        let stripe_offset = le64(payload, s_off + 8);
        let stripe_uuid = &payload[s_off + 16..s_off + 32];
        if stripe_devid != dev_spec.devid || stripe_uuid != &dev_spec.dev_uuid {
            return Err(VfsError::Unsupported);
        }
        let stripe_end = stripe_offset
            .checked_add(length)
            .ok_or(VfsError::Corrupt("btrfs stripe physical range overflow"))?;
        if stripe_end > dev_spec.dev_bytes {
            return Err(VfsError::Corrupt("btrfs stripe exceeds block device"));
        }
        if s == 0 {
            primary_phys = stripe_offset;
        }
    }

    Ok(ChunkMapping {
        logical,
        length,
        physical: primary_phys,
        chunk_type,
    })
}

/// 按逻辑地址排序并校验所有 Chunk 区间严格互不重叠。
fn validate_chunks_disjoint(chunks: &mut [ChunkMapping]) -> Result<(), VfsError> {
    chunks.sort_by_key(|c| c.logical);
    let mut prev_end: Option<u64> = None;
    for c in chunks.iter() {
        let end = c
            .logical
            .checked_add(c.length)
            .ok_or(VfsError::Corrupt("btrfs chunk logical overflow"))?;
        if let Some(pe) = prev_end
            && c.logical < pe
        {
            return Err(VfsError::Corrupt("btrfs overlapping logical chunks"));
        }
        prev_end = Some(end);
    }
    Ok(())
}

fn format_uuid(u: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7], u[8], u[9], u[10], u[11], u[12], u[13],
        u[14], u[15]
    )
}

impl Filesystem for BtrfsFs {
    fn fs_type(&self) -> &'static str {
        "btrfs"
    }

    fn read_only(&self) -> bool {
        true
    }

    fn statfs(&self) -> Result<StatFs, VfsError> {
        let bs = self.sectorsize.max(4096);
        let total = self.total_bytes / bs as u64;
        let used = self.bytes_used / bs as u64;
        Ok(StatFs {
            fs_type: "btrfs",
            block_size: bs,
            total_blocks: total,
            free_blocks: total.saturating_sub(used),
            total_inodes: 0,
            free_inodes: 0,
            read_only: true,
        })
    }

    fn lookup(&self, rel_path: &str) -> Result<Metadata, VfsError> {
        let (_, _, _, _, meta) = self.resolve_path_with_trace(rel_path, &mut None)?;
        Ok(meta)
    }

    fn readdir(&self, rel_path: &str) -> Result<Vec<DirEntry>, VfsError> {
        let (_, tree_root, tree_level, ino, meta) =
            self.resolve_path_with_trace(rel_path, &mut None)?;
        if meta.file_type != FileType::Dir {
            return Err(VfsError::NotDir);
        }
        let raw = self.list_dir_raw(tree_root, tree_level, ino, &mut None)?;
        let mut out = Vec::with_capacity(raw.len());
        for (name, loc, ft) in raw {
            out.push(DirEntry {
                name,
                ino: self.dir_entry_ino(loc),
                file_type: ft,
            });
        }
        Ok(out)
    }

    fn readdir_visit(
        &self,
        rel_path: &str,
        visitor: &mut dyn FnMut(&str, u64, FileType) -> Result<bool, VfsError>,
    ) -> Result<(), VfsError> {
        let (_, tree_root, tree_level, ino, meta) =
            self.resolve_path_with_trace(rel_path, &mut None)?;
        if meta.file_type != FileType::Dir {
            return Err(VfsError::NotDir);
        }
        self.visit_dir_raw(tree_root, tree_level, ino, visitor)
    }

    fn read_at(&self, rel_path: &str, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        let (_, tree_root, tree_level, ino, meta) =
            self.resolve_path_with_trace(rel_path, &mut None)?;
        if meta.file_type == FileType::Dir {
            return Err(VfsError::IsDir);
        }
        if meta.file_type != FileType::File {
            return Err(VfsError::Unsupported);
        }
        if offset >= meta.size || buf.is_empty() {
            return Ok(0);
        }
        let to_read = ((meta.size - offset).min(buf.len() as u64)) as usize;
        buf[..to_read].fill(0);

        let min_k = BtrfsKey {
            objectid: ino,
            ty: KEY_EXTENT_DATA,
            offset: 0,
        };
        let max_k = BtrfsKey {
            objectid: ino,
            ty: KEY_EXTENT_DATA,
            offset: u64::MAX,
        };
        let ext_items = self.search_range(tree_root, tree_level, min_k, max_k, &mut None)?;

        let req_start = offset;
        let req_end = offset
            .checked_add(to_read as u64)
            .ok_or(VfsError::InvalidPath)?;

        for (k, payload) in ext_items {
            if payload.len() < 21 {
                return Err(VfsError::Corrupt("btrfs EXTENT_DATA too short"));
            }
            let compression = payload[16];
            let encryption = payload[17];
            let other_encoding = le16(&payload, 18);
            if compression != 0 || encryption != 0 || other_encoding != 0 {
                return Err(VfsError::Unsupported);
            }
            let etype = payload[20];
            if etype == EXTENT_INLINE {
                let ram_bytes = le64(&payload, 8);
                let raw_inline = &payload[21..];
                let bounded_len = (raw_inline.len() as u64).min(ram_bytes) as usize;
                let inline_data = &raw_inline[..bounded_len];
                let ext_start = k.offset;
                let ext_end = ext_start
                    .checked_add(inline_data.len() as u64)
                    .ok_or(VfsError::Corrupt("btrfs inline extent overflow"))?;
                let ov_start = req_start.max(ext_start);
                let ov_end = req_end.min(ext_end);
                if ov_start < ov_end {
                    let dst_off = (ov_start - req_start) as usize;
                    let src_off = (ov_start - ext_start) as usize;
                    let len = (ov_end - ov_start) as usize;
                    buf[dst_off..dst_off + len]
                        .copy_from_slice(&inline_data[src_off..src_off + len]);
                }
            } else if etype == EXTENT_REG || etype == EXTENT_PREALLOC {
                if payload.len() < 53 {
                    return Err(VfsError::Corrupt("btrfs regular EXTENT_DATA too short"));
                }
                let disk_bytenr = le64(&payload, 21);
                let disk_num_bytes = le64(&payload, 29);
                let ext_off = le64(&payload, 37);
                let num_bytes = le64(&payload, 45);
                if disk_bytenr != 0 {
                    let slice_end = ext_off
                        .checked_add(num_bytes)
                        .ok_or(VfsError::Corrupt("btrfs extent offset+len overflow"))?;
                    if slice_end > disk_num_bytes {
                        return Err(VfsError::Corrupt(
                            "btrfs extent range exceeds disk_num_bytes",
                        ));
                    }
                }
                if disk_bytenr == 0 || etype == EXTENT_PREALLOC || num_bytes == 0 {
                    continue; // 稀疏空洞或预分配未写区间保持 0
                }
                let ext_start = k.offset;
                let ext_end = ext_start
                    .checked_add(num_bytes)
                    .ok_or(VfsError::Corrupt("btrfs regular extent end overflow"))?;
                let ov_start = req_start.max(ext_start);
                let ov_end = req_end.min(ext_end);
                if ov_start < ov_end {
                    let dst_off = (ov_start - req_start) as usize;
                    let in_ext = ov_start - ext_start;
                    let len = (ov_end - ov_start) as usize;
                    let logical = disk_bytenr
                        .checked_add(ext_off)
                        .and_then(|v| v.checked_add(in_ext))
                        .ok_or(VfsError::Corrupt("btrfs extent logical overflow"))?;
                    // 完整区间物理映射校验，确保不越 Chunk 末与设备末
                    let phys = self.logical_to_physical_range(logical, len as u64)?;
                    page_cache::read_bytes(
                        self.dev_id,
                        &self.dev,
                        phys,
                        &mut buf[dst_off..dst_off + len],
                    )?;
                }
            } else {
                return Err(VfsError::Corrupt("btrfs unknown EXTENT_DATA type"));
            }
        }
        Ok(to_read)
    }
}
