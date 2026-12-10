//! 块设备抽象层（Block Device Layer）、RAMDisk 与存储设备注册表。
//!
//! 职责：
//! - 定义统一的 512B 扇区粒度 [`BlockDevice`] trait；
//! - 提供基于 4 KiB 页叠加（Copy-on-Write Overlay）的 [`RamDisk`] 与 [`OverlayBlockDevice`]，
//!   既支持零拷贝挂载 Limine 启动模块（避免突破 Buddy 4 MiB 单次连续分配上限），
//!   又支持读写叠加与隔离沙箱演示；
//! - 启动时优先探测物理 ATA PIO 硬盘并按真实超级块魔数（`ext4` `0xEF53` / `btrfs` `_BHRfS_M`）自动识别，
//!   在 VMware 零配置单 ISO（无外挂 IDE 磁盘）场景下无缝回退到 Limine 模块后备 RAMDisk。

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::boot::BootModule;
use crate::drivers::{ahci, ata};
use crate::mm::addr::PhysAddr;
use crate::mm::buddy;
use crate::sync::{IrqSpinLock, TaskMutex};

/// 全局所有活跃 `RamDisk` 按需物化的 4 KiB 虚拟磁盘叠加物理帧数（供零泄漏审计与页缓存同口径扣除）。
static RAMDISK_OVERLAY_FRAMES: AtomicUsize = AtomicUsize::new(0);

/// 返回当前所有活跃 `RamDisk` 占用的 4 KiB 叠加物理帧总数。
pub fn ramdisk_overlay_frames() -> usize {
    RAMDISK_OVERLAY_FRAMES.load(Ordering::Acquire)
}

/// 标准磁盘扇区大小（512 字节）。
pub const SECTOR_SIZE: usize = 512;
/// 标准文件系统 4 KiB 页块大小。
pub const BLOCK_SIZE_4K: usize = 4096;
/// 每个 4 KiB 页块对应的 512 字节扇区数。
pub const SECTORS_PER_4K: u64 = (BLOCK_SIZE_4K / SECTOR_SIZE) as u64;

/// 块设备 I/O 错误类型。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockError {
    /// 请求扇区越界。
    OutOfRange,
    /// 缓冲区长度非 512 字节整数倍或为空。
    InvalidBuffer,
    /// 尝试写入只读块设备。
    ReadOnly,
    /// 硬件底层 I/O 错误。
    IoError,
    /// 硬件轮询超时。
    Timeout,
    /// 页缓存钉扎配额或内核物理内存余量耗尽。
    QuotaExceeded,
}

impl fmt::Display for BlockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfRange => write!(f, "sector out of range"),
            Self::InvalidBuffer => write!(f, "invalid sector buffer length"),
            Self::ReadOnly => write!(f, "block device is read-only"),
            Self::IoError => write!(f, "hardware I/O error"),
            Self::Timeout => write!(f, "hardware I/O timeout"),
            Self::QuotaExceeded => write!(f, "page cache quota or memory headroom exceeded"),
        }
    }
}

/// 统一块设备接口（512B 扇区寻址，线程/中断安全）。
pub trait BlockDevice: Send + Sync {
    /// 设备名称（如 `"ata0"`, `"ram-ext4"`, `"ram-btrfs"`）。
    fn name(&self) -> &str;
    /// 设备总扇区数（每扇区 512 字节）。
    fn sector_count(&self) -> u64;
    /// 是否只读设备。
    fn read_only(&self) -> bool;
    /// 从 `lba` 开始连续读取 `buf.len() / 512` 个扇区。
    fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), BlockError>;
    /// 从 `lba` 开始连续写入 `buf.len() / 512` 个扇区。
    fn write_sectors(&self, lba: u64, buf: &[u8]) -> Result<(), BlockError>;
    /// 将底层设备写缓存刷入持久介质。
    fn flush(&self) -> Result<(), BlockError>;
}

/// 块设备容量校验辅助函数。
#[inline]
pub fn validate_sector_io(total_sectors: u64, lba: u64, buf_len: usize) -> Result<u64, BlockError> {
    if buf_len == 0 || !buf_len.is_multiple_of(SECTOR_SIZE) {
        return Err(BlockError::InvalidBuffer);
    }
    let count = (buf_len / SECTOR_SIZE) as u64;
    let end = lba.checked_add(count).ok_or(BlockError::OutOfRange)?;
    if end > total_sectors {
        return Err(BlockError::OutOfRange);
    }
    Ok(count)
}

/// 4 KiB 页叠加型 RAMDisk：
/// - 读操作优先命中已写入的 4 KiB Buddy 脏页，否则直接零拷贝读取静态后备切片（或全零）；
/// - 写操作仅在需要时按 4 KiB Buddy 页帧懒分配叠加块并计入 `RAMDISK_OVERLAY_FRAMES`（零 SLUB/BTreeMap 抖动）。
pub struct RamDisk {
    name: String,
    backing: Option<&'static [u8]>,
    total_sectors: u64,
    read_only: bool,
    overrides: TaskMutex<Vec<Option<PhysAddr>>>,
}

impl Drop for RamDisk {
    fn drop(&mut self) {
        let mut overrides = self.overrides.lock();
        let mut freed = 0usize;
        for slot in overrides.iter_mut() {
            if let Some(pa) = slot.take() {
                buddy::free_frame(pa);
                freed += 1;
            }
        }
        if freed > 0 {
            RAMDISK_OVERLAY_FRAMES.fetch_sub(freed, Ordering::AcqRel);
        }
    }
}

impl RamDisk {
    /// 从静态 Limine 启动模块切片构造零拷贝/写时叠加 RAMDisk。
    pub fn from_static(name: &str, backing: &'static [u8], read_only: bool) -> Self {
        let total_sectors = (backing.len() / SECTOR_SIZE) as u64;
        let total_pages = if read_only {
            0
        } else {
            total_sectors.div_ceil(SECTORS_PER_4K) as usize
        };
        Self {
            name: String::from(name),
            backing: Some(backing),
            total_sectors,
            read_only,
            overrides: TaskMutex::new(vec![None; total_pages]),
        }
    }

    /// 构造指定字节容量的空白可写 RAMDisk（按 4 KiB Buddy 页帧按需分配）。
    #[allow(dead_code)]
    pub fn new_zeroed(name: &str, size_bytes: usize) -> Self {
        let total_sectors = (size_bytes / SECTOR_SIZE) as u64;
        let total_pages = total_sectors.div_ceil(SECTORS_PER_4K) as usize;
        Self {
            name: String::from(name),
            backing: None,
            total_sectors,
            read_only: false,
            overrides: TaskMutex::new(vec![None; total_pages]),
        }
    }

    fn read_backing_page(&self, page_idx: u64, dst: &mut [u8]) {
        dst.fill(0);
        if let Some(raw) = self.backing {
            let start = (page_idx as usize).saturating_mul(BLOCK_SIZE_4K);
            if start < raw.len() {
                let copy_len = (raw.len() - start).min(BLOCK_SIZE_4K);
                dst[..copy_len].copy_from_slice(&raw[start..start + copy_len]);
            }
        }
    }
}

impl BlockDevice for RamDisk {
    fn name(&self) -> &str {
        &self.name
    }

    fn sector_count(&self) -> u64 {
        self.total_sectors
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), BlockError> {
        let count = validate_sector_io(self.total_sectors, lba, buf.len())?;
        let overrides = self.overrides.lock();
        for i in 0..count {
            let cur_lba = lba + i;
            let page_idx = (cur_lba / SECTORS_PER_4K) as usize;
            let off_in_page = ((cur_lba % SECTORS_PER_4K) as usize) * SECTOR_SIZE;
            let dst = &mut buf[(i as usize) * SECTOR_SIZE..((i as usize) + 1) * SECTOR_SIZE];

            if let Some(&Some(pa)) = overrides.get(page_idx) {
                // SAFETY: `pa` 为本 `RamDisk` 独占持有的 4 KiB Buddy 帧且已持有 `overrides` 锁。
                let page = unsafe {
                    core::slice::from_raw_parts(pa.to_virt().as_u64() as *const u8, BLOCK_SIZE_4K)
                };
                dst.copy_from_slice(&page[off_in_page..off_in_page + SECTOR_SIZE]);
            } else if let Some(raw) = self.backing {
                let byte_off = (cur_lba as usize) * SECTOR_SIZE;
                if byte_off + SECTOR_SIZE <= raw.len() {
                    dst.copy_from_slice(&raw[byte_off..byte_off + SECTOR_SIZE]);
                } else {
                    dst.fill(0);
                }
            } else {
                dst.fill(0);
            }
        }
        Ok(())
    }

    fn write_sectors(&self, lba: u64, buf: &[u8]) -> Result<(), BlockError> {
        if self.read_only {
            return Err(BlockError::ReadOnly);
        }
        let count = validate_sector_io(self.total_sectors, lba, buf.len())?;
        let mut overrides = self.overrides.lock();
        for i in 0..count {
            let cur_lba = lba + i;
            let page_idx = (cur_lba / SECTORS_PER_4K) as usize;
            let off_in_page = ((cur_lba % SECTORS_PER_4K) as usize) * SECTOR_SIZE;
            let src = &buf[(i as usize) * SECTOR_SIZE..((i as usize) + 1) * SECTOR_SIZE];

            let slot = overrides.get_mut(page_idx).ok_or(BlockError::OutOfRange)?;
            let pa = match *slot {
                Some(existing) => existing,
                None => {
                    let frame = buddy::alloc_frame_zeroed().ok_or(BlockError::IoError)?;
                    // SAFETY: 新分配的 4 KiB Buddy 帧经 HHDM 线性映射且独占可写。
                    let dst_page = unsafe {
                        core::slice::from_raw_parts_mut(
                            frame.to_virt().as_u64() as *mut u8,
                            BLOCK_SIZE_4K,
                        )
                    };
                    self.read_backing_page(page_idx as u64, dst_page);
                    *slot = Some(frame);
                    RAMDISK_OVERLAY_FRAMES.fetch_add(1, Ordering::AcqRel);
                    frame
                }
            };
            // SAFETY: `pa` 为本 `RamDisk` 独占持有的 4 KiB Buddy 帧且已持有 `overrides` 锁。
            let page = unsafe {
                core::slice::from_raw_parts_mut(pa.to_virt().as_u64() as *mut u8, BLOCK_SIZE_4K)
            };
            page[off_in_page..off_in_page + SECTOR_SIZE].copy_from_slice(src);
        }
        Ok(())
    }

    fn flush(&self) -> Result<(), BlockError> {
        Ok(())
    }
}

/// 针对任意现有块设备的只写内存叠加层（用于 `ext4-journal-demo` 无损演练，绝不修改底层磁盘）。
pub struct OverlayBlockDevice {
    name: String,
    lower: Arc<dyn BlockDevice>,
    overrides: TaskMutex<BTreeMap<u64, Vec<u8>>>,
}

impl OverlayBlockDevice {
    pub fn new(name: &str, lower: Arc<dyn BlockDevice>) -> Self {
        Self {
            name: String::from(name),
            lower,
            overrides: TaskMutex::new(BTreeMap::new()),
        }
    }
}

impl BlockDevice for OverlayBlockDevice {
    fn name(&self) -> &str {
        &self.name
    }

    fn sector_count(&self) -> u64 {
        self.lower.sector_count()
    }

    fn read_only(&self) -> bool {
        false
    }

    fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), BlockError> {
        let count = validate_sector_io(self.lower.sector_count(), lba, buf.len())?;
        let overrides = self.overrides.lock();
        for i in 0..count {
            let cur_lba = lba + i;
            let page_idx = cur_lba / SECTORS_PER_4K;
            let off_in_page = ((cur_lba % SECTORS_PER_4K) as usize) * SECTOR_SIZE;
            let dst = &mut buf[(i as usize) * SECTOR_SIZE..((i as usize) + 1) * SECTOR_SIZE];
            if let Some(page) = overrides.get(&page_idx) {
                dst.copy_from_slice(&page[off_in_page..off_in_page + SECTOR_SIZE]);
            } else {
                self.lower.read_sectors(cur_lba, dst)?;
            }
        }
        Ok(())
    }

    fn write_sectors(&self, lba: u64, buf: &[u8]) -> Result<(), BlockError> {
        let count = validate_sector_io(self.lower.sector_count(), lba, buf.len())?;
        let mut overrides = self.overrides.lock();
        for i in 0..count {
            let cur_lba = lba + i;
            let page_idx = cur_lba / SECTORS_PER_4K;
            let off_in_page = ((cur_lba % SECTORS_PER_4K) as usize) * SECTOR_SIZE;
            let src = &buf[(i as usize) * SECTOR_SIZE..((i as usize) + 1) * SECTOR_SIZE];
            if !overrides.contains_key(&page_idx) {
                let mut page = vec![0u8; BLOCK_SIZE_4K];
                let base_lba = page_idx * SECTORS_PER_4K;
                let max_secs = self.lower.sector_count().saturating_sub(base_lba).min(SECTORS_PER_4K);
                if max_secs > 0 {
                    let bytes = (max_secs as usize) * SECTOR_SIZE;
                    self.lower.read_sectors(base_lba, &mut page[..bytes])?;
                }
                overrides.insert(page_idx, page);
            }
            let page = overrides.get_mut(&page_idx).unwrap();
            page[off_in_page..off_in_page + SECTOR_SIZE].copy_from_slice(src);
        }
        Ok(())
    }

    fn flush(&self) -> Result<(), BlockError> {
        Ok(())
    }
}

/// 已注册块设备的只读描述信息。
#[derive(Clone, Debug)]
pub struct BlockDeviceInfo {
    pub dev_id: u32,
    pub name: String,
    pub sector_count: u64,
    pub read_only: bool,
    pub kind: &'static str,
    pub detected_fs: &'static str,
}

struct RegisteredDevice {
    dev_id: u32,
    dev: Arc<dyn BlockDevice>,
    kind: &'static str,
    detected_fs: &'static str,
}

struct BlockRegistry {
    next_id: u32,
    devices: Vec<RegisteredDevice>,
    ext4_ata_ids: Vec<u32>,
    btrfs_ata_ids: Vec<u32>,
    ext4_fallback_id: Option<u32>,
    btrfs_fallback_id: Option<u32>,
    initrd_bytes: Option<&'static [u8]>,
    ext4_fallback_bytes: Option<&'static [u8]>,
    btrfs_fallback_bytes: Option<&'static [u8]>,
}

impl BlockRegistry {
    const fn new() -> Self {
        Self {
            next_id: 1,
            devices: Vec::new(),
            ext4_ata_ids: Vec::new(),
            btrfs_ata_ids: Vec::new(),
            ext4_fallback_id: None,
            btrfs_fallback_id: None,
            initrd_bytes: None,
            ext4_fallback_bytes: None,
            btrfs_fallback_bytes: None,
        }
    }
}

static REGISTRY: IrqSpinLock<BlockRegistry> = IrqSpinLock::new(BlockRegistry::new());

/// 检测块设备是否包含标准 Linux ext4 超级块魔数（偏移 `1024 + 56` 处为 `0xEF53`）。
pub fn probe_ext4_magic(dev: &dyn BlockDevice) -> bool {
    if dev.sector_count() < 4 {
        return false;
    }
    let mut sec = [0u8; SECTOR_SIZE];
    if dev.read_sectors(2, &mut sec).is_err() {
        return false;
    }
    u16::from_le_bytes([sec[56], sec[57]]) == 0xEF53
}

/// 检测块设备是否包含标准 Linux Btrfs 超级块魔数（偏移 `0x10040` 处为 `"_BHRfS_M"`）。
pub fn probe_btrfs_magic(dev: &dyn BlockDevice) -> bool {
    // 0x10000 = 65536 = sector 128
    if dev.sector_count() < 136 {
        return false;
    }
    let mut sec = [0u8; SECTOR_SIZE];
    if dev.read_sectors(128, &mut sec).is_err() {
        return false;
    }
    &sec[0x40..0x48] == b"_BHRfS_M"
}

/// 检测模块是否匹配给定关键字（检查 `cmdline` 与 `path`）。
fn module_matches(m: &BootModule, tag: &str) -> bool {
    m.cmdline.eq_ignore_ascii_case(tag) || m.path.contains(tag)
}

/// 向全局块设备表注册一个临时或持久化块设备，返回唯一 `dev_id`。
pub fn register_device(dev: Arc<dyn BlockDevice>, kind: &'static str, detected_fs: &'static str) -> u32 {
    let mut reg = REGISTRY.lock();
    let id = reg.next_id;
    reg.next_id = reg.next_id.wrapping_add(1).max(1);
    reg.devices.push(RegisteredDevice {
        dev_id: id,
        dev,
        kind,
        detected_fs,
    });
    id
}

/// 注销临时测试块设备（配合 Page Cache 清理使用）。
pub fn unregister_device(dev_id: u32) {
    let mut reg = REGISTRY.lock();
    reg.devices.retain(|d| d.dev_id != dev_id);
}

/// 探测全部物理 ATA PIO 硬盘，并记录 Limine 启动模块作为无缝回退源（ATA 挂载失败时自动回退 RAMDisk）。
pub fn init(boot_modules: &[BootModule]) {
    // 1. 保存 InitRD 与 ext4/btrfs 回退静态模块切片
    let mut initrd_slice: Option<&'static [u8]> = None;
    let mut mod_ext4: Option<&'static [u8]> = None;
    let mut mod_btrfs: Option<&'static [u8]> = None;

    for m in boot_modules {
        let bytes = m.as_bytes();
        if bytes.is_empty() {
            continue;
        }
        if initrd_slice.is_none() && module_matches(m, "initrd") {
            initrd_slice = Some(bytes);
        } else if mod_ext4.is_none() && module_matches(m, "ext4") {
            mod_ext4 = Some(bytes);
        } else if mod_btrfs.is_none() && module_matches(m, "btrfs") {
            mod_btrfs = Some(bytes);
        }
    }

    // 2. 统一存储探测序：PCI AHCI SATA DMA 优先 -> Legacy ATA PIO 回退 -> Limine RAMDisk 兜底
    let mut ext4_disk_ids: Vec<u32> = Vec::new();
    let mut btrfs_disk_ids: Vec<u32> = Vec::new();

    for dev in ahci::probe_all() {
        let dev_arc: Arc<dyn BlockDevice> = Arc::new(dev);
        let fs_tag = if probe_ext4_magic(dev_arc.as_ref()) {
            "ext4"
        } else if probe_btrfs_magic(dev_arc.as_ref()) {
            "btrfs"
        } else {
            "raw"
        };
        let id = register_device(Arc::clone(&dev_arc), "ahci-dma", fs_tag);
        if fs_tag == "ext4" {
            ext4_disk_ids.push(id);
        } else if fs_tag == "btrfs" {
            btrfs_disk_ids.push(id);
        }
    }

    // 3. 探测物理 ATA PIO 通道（Primary/Secondary Master/Slave），严格防浮空总线挂死
    let ata_devs = ata::probe_all();
    for dev in ata_devs {
        let dev_arc: Arc<dyn BlockDevice> = Arc::new(dev);
        let fs_tag = if probe_ext4_magic(dev_arc.as_ref()) {
            "ext4"
        } else if probe_btrfs_magic(dev_arc.as_ref()) {
            "btrfs"
        } else {
            "raw"
        };
        let id = register_device(Arc::clone(&dev_arc), "ata-pio", fs_tag);
        if fs_tag == "ext4" {
            ext4_disk_ids.push(id);
        } else if fs_tag == "btrfs" {
            btrfs_disk_ids.push(id);
        }
    }

    let mut reg = REGISTRY.lock();
    reg.initrd_bytes = initrd_slice;
    reg.ext4_fallback_bytes = mod_ext4;
    reg.btrfs_fallback_bytes = mod_btrfs;
    reg.ext4_ata_ids = ext4_disk_ids;
    reg.btrfs_ata_ids = btrfs_disk_ids;
}

/// 返回 Limine 加载的 InitRD 静态字节切片（若存在）。
pub fn initrd_bytes() -> Option<&'static [u8]> {
    REGISTRY.lock().initrd_bytes
}

/// 返回 Limine 加载的 `ext4` 回退镜像静态字节切片（若存在）。
#[allow(dead_code)]
pub fn ext4_fallback_bytes() -> Option<&'static [u8]> {
    REGISTRY.lock().ext4_fallback_bytes
}

/// 返回 Limine 加载的 `btrfs` 回退镜像静态字节切片（若存在）。
#[allow(dead_code)]
pub fn btrfs_fallback_bytes() -> Option<&'static [u8]> {
    REGISTRY.lock().btrfs_fallback_bytes
}

/// 按 `dev_id` 获取已注册块设备句柄。
#[allow(dead_code)]
pub fn get_device(dev_id: u32) -> Option<Arc<dyn BlockDevice>> {
    REGISTRY
        .lock()
        .devices
        .iter()
        .find(|d| d.dev_id == dev_id)
        .map(|d| Arc::clone(&d.dev))
}

/// 返回当前已挂载根块设备的只读句柄及其存储后端标签（供 `bench-io` 与 M11 自检使用）。
pub fn primary_ext4_device() -> Option<(u32, Arc<dyn BlockDevice>, &'static str)> {
    let reg = REGISTRY.lock();
    for &id in &reg.ext4_ata_ids {
        if let Some(entry) = reg.devices.iter().find(|d| d.dev_id == id) {
            return Some((entry.dev_id, Arc::clone(&entry.dev), entry.kind));
        }
    }
    if let Some(id) = reg.ext4_fallback_id
        && let Some(entry) = reg.devices.iter().find(|d| d.dev_id == id)
    {
        return Some((entry.dev_id, Arc::clone(&entry.dev), entry.kind));
    }
    None
}

/// 返回按探测顺序排列的全部物理磁盘 `ext4` 候选设备（AHCI SATA DMA 优先，其次 Legacy ATA PIO）。
pub fn ext4_ata_candidates() -> Vec<(u32, Arc<dyn BlockDevice>, &'static str)> {
    let reg = REGISTRY.lock();
    let mut out = Vec::with_capacity(reg.ext4_ata_ids.len());
    for &id in &reg.ext4_ata_ids {
        if let Some(entry) = reg.devices.iter().find(|d| d.dev_id == id) {
            out.push((entry.dev_id, Arc::clone(&entry.dev), entry.kind));
        }
    }
    out
}

/// 返回按探测顺序排列的全部物理 ATA `btrfs` 候选设备。
pub fn btrfs_ata_candidates() -> Vec<(u32, Arc<dyn BlockDevice>, &'static str)> {
    let reg = REGISTRY.lock();
    let mut out = Vec::with_capacity(reg.btrfs_ata_ids.len());
    for &id in &reg.btrfs_ata_ids {
        if let Some(entry) = reg.devices.iter().find(|d| d.dev_id == id) {
            out.push((entry.dev_id, Arc::clone(&entry.dev), entry.kind));
        }
    }
    out
}

/// 按需激活并返回 Limine `ext4` 模块 RAMDisk 回退设备（当无 ATA `ext4` 或 ATA 挂载失败时调用）。
pub fn activate_ext4_ramdisk_fallback() -> Option<(u32, Arc<dyn BlockDevice>, &'static str)> {
    let (existing_id, raw_opt) = {
        let reg = REGISTRY.lock();
        (reg.ext4_fallback_id, reg.ext4_fallback_bytes)
    };
    if let Some(id) = existing_id {
        let reg = REGISTRY.lock();
        let entry = reg.devices.iter().find(|d| d.dev_id == id)?;
        return Some((entry.dev_id, Arc::clone(&entry.dev), entry.kind));
    }
    let raw = raw_opt?;
    let rd: Arc<dyn BlockDevice> = Arc::new(RamDisk::from_static("ram-ext4", raw, false));
    if !probe_ext4_magic(rd.as_ref()) {
        return None;
    }
    let id = register_device(Arc::clone(&rd), "limine-ramdisk", "ext4");
    REGISTRY.lock().ext4_fallback_id = Some(id);
    Some((id, rd, "limine-ramdisk"))
}

/// 按需激活并返回 Limine `btrfs` 模块 RAMDisk 回退设备（当无 ATA `btrfs` 或 ATA 挂载失败时调用）。
pub fn activate_btrfs_ramdisk_fallback() -> Option<(u32, Arc<dyn BlockDevice>, &'static str)> {
    let (existing_id, raw_opt) = {
        let reg = REGISTRY.lock();
        (reg.btrfs_fallback_id, reg.btrfs_fallback_bytes)
    };
    if let Some(id) = existing_id {
        let reg = REGISTRY.lock();
        let entry = reg.devices.iter().find(|d| d.dev_id == id)?;
        return Some((entry.dev_id, Arc::clone(&entry.dev), entry.kind));
    }
    let raw = raw_opt?;
    let rd: Arc<dyn BlockDevice> = Arc::new(RamDisk::from_static("ram-btrfs", raw, true));
    if !probe_btrfs_magic(rd.as_ref()) {
        return None;
    }
    let id = register_device(Arc::clone(&rd), "limine-ramdisk", "btrfs");
    REGISTRY.lock().btrfs_fallback_id = Some(id);
    Some((id, rd, "limine-ramdisk"))
}

/// 返回所有已注册块设备的只读快照列表。
#[cfg_attr(feature = "qemu-test", allow(dead_code))]
pub fn list_devices() -> Vec<BlockDeviceInfo> {
    REGISTRY
        .lock()
        .devices
        .iter()
        .map(|d| BlockDeviceInfo {
            dev_id: d.dev_id,
            name: String::from(d.dev.name()),
            sector_count: d.dev.sector_count(),
            read_only: d.dev.read_only(),
            kind: d.kind,
            detected_fs: d.detected_fs,
        })
        .collect()
}
