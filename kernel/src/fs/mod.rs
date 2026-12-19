//! VexelOS M3a 统一文件系统与页缓存子系统总控模块。
//!
//! 集成挂载架构：
//! - `/`           : POSIX USTAR InitRD（只读，来自 Limine `/boot/initrd.tar`）
//! - `/proc`       : 动态 Linux `/proc` 实时遥测文件系统
//! - `/mnt/ext4`   : 标准 Linux `ext4` 读写文件系统（Extent Tree + JBD2 日志）
//! - `/mnt/btrfs`  : 原生真实 Linux `Btrfs` 只读 B-Tree/快照检查器（CRC32C 逐节点校验）
//! - `/wt`         : M7 内核原生 AI-Native Checkout 隔离文件系统（四类路径 + Fence + Memory Tier）

pub mod btrfs;
pub mod crash_inject;
pub mod crc32c;
pub mod ext4;
pub mod initrd;
pub mod page_cache;
pub mod procfs;
pub mod vfs;

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU8, Ordering};

use crate::drivers::block;
use crate::fs::btrfs::BtrfsFs;
use crate::fs::ext4::Ext4Fs;
use crate::fs::initrd::InitrdFs;
use crate::fs::procfs::ProcFs;
use crate::fs::vfs::Filesystem;
use crate::serial_println;
use crate::sync::IrqSpinLock;

/// 全局保存已挂载的 `ext4` 与 `btrfs` 实例句柄（供 `ext4-journal-demo` 与 `btrfs info/subvols/inspect` 直接调用）。
static MOUNTED_EXT4: IrqSpinLock<Option<Arc<Ext4Fs>>> = IrqSpinLock::new(None);
static MOUNTED_BTRFS: IrqSpinLock<Option<Arc<BtrfsFs>>> = IrqSpinLock::new(None);
static EXT4_SOURCE_CODE: AtomicU8 = AtomicU8::new(0);

fn encode_source_kind(kind: &str) -> u8 {
    match kind {
        "ahci-dma" => 1,
        "ata-pio" => 2,
        "limine-ramdisk" => 3,
        _ => 0,
    }
}

/// 返回当前已挂载 `/mnt/ext4` 底层存储后端标签（`"ahci-dma"` / `"ata-pio"` / `"limine-ramdisk"` / `"none"`）。
pub fn ext4_source_kind() -> &'static str {
    match EXT4_SOURCE_CODE.load(Ordering::Acquire) {
        1 => "ahci-dma",
        2 => "ata-pio",
        3 => "limine-ramdisk",
        _ => "none",
    }
}

/// 启动阶段挂载摘要（用于启动横幅与冒烟校验）。
#[derive(Clone, Copy, Debug)]
pub struct FsInitSummary {
    pub initrd_entries: usize,
    pub ext4_mounted: bool,
    pub ext4_read_only: bool,
    pub ext4_source_kind: &'static str,
    pub btrfs_mounted: bool,
    pub btrfs_read_only: bool,
    pub btrfs_source_kind: &'static str,
}

/// 初始化并挂载 `/`、`/proc`、`/mnt/ext4` 与 `/mnt/btrfs`。
pub fn init() -> FsInitSummary {
    // 1. 挂载 POSIX USTAR InitRD 到 /
    let initrd_fs = match block::initrd_bytes() {
        Some(raw) => match InitrdFs::from_tar(raw) {
            Ok(fs) => {
                serial_println!(
                    "[VexelOS] VFS: mounted POSIX USTAR InitRD at / ({} entries, {} bytes)",
                    fs.entry_count(),
                    raw.len()
                );
                Arc::new(fs)
            }
            Err(e) => {
                serial_println!("[VexelOS] VFS: WARNING failed to parse InitRD ({}); using empty root", e);
                Arc::new(InitrdFs::empty())
            }
        },
        None => {
            serial_println!("[VexelOS] VFS: InitRD module absent; mounting empty root at /");
            Arc::new(InitrdFs::empty())
        }
    };
    let initrd_entries = initrd_fs.entry_count();
    let _ = vfs::mount("/", "initrd", initrd_fs);

    // 2. 挂载动态 /proc
    let proc_fs = Arc::new(ProcFs);
    let _ = vfs::mount("/proc", "proc", proc_fs);
    serial_println!("[VexelOS] VFS: mounted dynamic procfs at /proc");

    // 3. 挂载标准 ext4（物理 ATA 优先；若 ATA 磁盘损坏或含不支持特性，干净回退至 Limine 模块 RAMDisk）
    let mut ext4_mounted = false;
    let mut ext4_read_only = true;
    let mut ext4_source_kind = "none";
    for (dev_id, dev, kind) in block::ext4_ata_candidates() {
        let src_name = alloc::format!("{}({})", dev.name(), kind);
        match Ext4Fs::mount(dev_id, Arc::clone(&dev)) {
            Ok(fs) => {
                let arc = Arc::new(fs);
                let (label, bs, blocks, free, j) = arc.summary();
                let is_ro = arc.read_only();
                let mode_str = if is_ro { "RO" } else { "RW" };
                serial_println!(
                    "[VexelOS] VFS: mounted ext4 ({}) at /mnt/ext4 from {} (label='{}', bs={}, free={}/{}, jbd2={}, seq={})",
                    mode_str,
                    src_name,
                    label,
                    bs,
                    free,
                    blocks,
                    j.present,
                    j.sequence
                );
                *MOUNTED_EXT4.lock() = Some(Arc::clone(&arc));
                let _ = vfs::mount("/mnt/ext4", &src_name, arc);
                ext4_mounted = true;
                ext4_read_only = is_ro;
                ext4_source_kind = kind;
                break;
            }
            Err(e) => {
                serial_println!(
                    "[VexelOS] VFS: WARNING ext4 mount failed on {} ({}); trying fallback",
                    src_name,
                    e
                );
                page_cache::discard_device(dev_id);
            }
        }
    }
    if !ext4_mounted {
        if let Some((dev_id, dev, kind)) = block::activate_ext4_ramdisk_fallback() {
            let src_name = alloc::format!("{}({})", dev.name(), kind);
            match Ext4Fs::mount(dev_id, Arc::clone(&dev)) {
                Ok(fs) => {
                    let arc = Arc::new(fs);
                    let (label, bs, blocks, free, j) = arc.summary();
                    let is_ro = arc.read_only();
                    let mode_str = if is_ro { "RO" } else { "RW" };
                    serial_println!(
                        "[VexelOS] VFS: mounted ext4 ({}) at /mnt/ext4 from {} (label='{}', bs={}, free={}/{}, jbd2={}, seq={})",
                        mode_str,
                        src_name,
                        label,
                        bs,
                        free,
                        blocks,
                        j.present,
                        j.sequence
                    );
                    *MOUNTED_EXT4.lock() = Some(Arc::clone(&arc));
                    let _ = vfs::mount("/mnt/ext4", &src_name, arc);
                    ext4_mounted = true;
                    ext4_read_only = is_ro;
                    ext4_source_kind = kind;
                }
                Err(e) => {
                    serial_println!(
                        "[VexelOS] VFS: WARNING ext4 RAMDisk fallback mount failed on {}: {}",
                        src_name,
                        e
                    );
                    page_cache::discard_device(dev_id);
                }
            }
        } else {
            serial_println!("[VexelOS] VFS: no mountable ext4 block device found");
        }
    }

    // 4. 挂载原生只读 Btrfs（物理 ATA 优先；若 ATA 挂载失败则干净回退至 Limine 模块 RAMDisk）
    let mut btrfs_mounted = false;
    let mut btrfs_read_only = true;
    let mut btrfs_source_kind = "none";
    for (dev_id, dev, kind) in block::btrfs_ata_candidates() {
        let src_name = alloc::format!("{}({})", dev.name(), kind);
        match BtrfsFs::mount(dev_id, Arc::clone(&dev)) {
            Ok(fs) => {
                let arc = Arc::new(fs);
                let is_ro = arc.read_only();
                let info = arc.volume_info();
                serial_println!(
                    "[VexelOS] VFS: mounted btrfs ({}) at /mnt/btrfs from {} (label='{}', nodesize={}, chunks={}, subvols={}, sb_crc32c={:#010x} OK)",
                    if is_ro { "RO" } else { "RW" },
                    src_name,
                    info.label,
                    info.nodesize,
                    info.chunk_count,
                    info.subvol_count,
                    info.sb_crc32c
                );
                *MOUNTED_BTRFS.lock() = Some(Arc::clone(&arc));
                let _ = vfs::mount("/mnt/btrfs", &src_name, arc);
                btrfs_mounted = true;
                btrfs_read_only = is_ro;
                btrfs_source_kind = kind;
                break;
            }
            Err(e) => {
                serial_println!(
                    "[VexelOS] VFS: WARNING btrfs mount failed on {} ({}); trying fallback",
                    src_name,
                    e
                );
                page_cache::discard_device(dev_id);
            }
        }
    }
    if !btrfs_mounted {
        if let Some((dev_id, dev, kind)) = block::activate_btrfs_ramdisk_fallback() {
            let src_name = alloc::format!("{}({})", dev.name(), kind);
            match BtrfsFs::mount(dev_id, Arc::clone(&dev)) {
                Ok(fs) => {
                    let arc = Arc::new(fs);
                    let is_ro = arc.read_only();
                    let info = arc.volume_info();
                    serial_println!(
                        "[VexelOS] VFS: mounted btrfs ({}) at /mnt/btrfs from {} (label='{}', nodesize={}, chunks={}, subvols={}, sb_crc32c={:#010x} OK)",
                        if is_ro { "RO" } else { "RW" },
                        src_name,
                        info.label,
                        info.nodesize,
                        info.chunk_count,
                        info.subvol_count,
                        info.sb_crc32c
                    );
                    *MOUNTED_BTRFS.lock() = Some(Arc::clone(&arc));
                    let _ = vfs::mount("/mnt/btrfs", &src_name, arc);
                    btrfs_mounted = true;
                    btrfs_read_only = is_ro;
                    btrfs_source_kind = kind;
                }
                Err(e) => {
                    serial_println!(
                        "[VexelOS] VFS: WARNING btrfs RAMDisk fallback mount failed on {}: {}",
                        src_name,
                        e
                    );
                    page_cache::discard_device(dev_id);
                }
            }
        } else {
            serial_println!("[VexelOS] VFS: no mountable btrfs block device found");
        }
    }

    // 5. 挂载 M7 内核原生 AI-Native Checkout 隔离引擎于 /wt
    let wt_fs = Arc::new(crate::agent::checkout::WorktreeFs);
    crate::agent::checkout::register_mounted_fs(Arc::clone(&wt_fs));
    let _ = vfs::mount("/wt", "checkout", wt_fs);
    serial_println!("[VexelOS] VFS: mounted AI-Native Checkout engine at /wt");

    EXT4_SOURCE_CODE.store(encode_source_kind(ext4_source_kind), Ordering::Release);

    FsInitSummary {
        initrd_entries,
        ext4_mounted,
        ext4_read_only,
        ext4_source_kind,
        btrfs_mounted,
        btrfs_read_only,
        btrfs_source_kind,
    }
}

/// 获取已挂载的 `Ext4Fs` 实例句柄。
pub fn mounted_ext4() -> Option<Arc<Ext4Fs>> {
    MOUNTED_EXT4.lock().as_ref().map(Arc::clone)
}

/// 获取已挂载的 `BtrfsFs` 实例句柄。
pub fn mounted_btrfs() -> Option<Arc<BtrfsFs>> {
    MOUNTED_BTRFS.lock().as_ref().map(Arc::clone)
}
