//! Buddy 内存写吸收层（`MemTierFile`）、不可变冻结层（`FrozenLayer`）、流式指纹与 `IDLE_GC` 异步 `trash` 回收队列。

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::fs::crc32c;
use crate::fs::vfs;
use crate::mm::addr::{PAGE_SIZE_4K, PhysAddr};
use crate::mm::address_space::SandboxMemAccount;
use crate::mm::buddy::{self, KERNEL_BUDDY_HEADROOM_FRAMES};
use crate::sched;
use crate::sched::task::{AgentRole, SpawnConfig};
use crate::sync::{IrqSpinLock, Semaphore};
use crate::user::cap::{self, AuditEventKind, CapRights};

use super::fence::{
    MEM_TIER_USED_PAGES, STAT_TRASH_PENDING, STAT_TRASH_RECLAIMED_ITEMS,
    STAT_TRASH_RECLAIMED_PAGES,
};
use super::policy::{CheckoutError, FNV1A_OFFSET, FNV1A_PRIME, MEM_TIER_MAX_PAGES};

// ============================================================================
// Buddy 页帧承载的 Memory Tier 写缓冲（与沙箱统一配额 + Zero-on-Free 深度融合）
// ============================================================================

/// 单个由 Buddy 4 KiB 物理页帧承载的 Memory Tier 文件缓冲。
///
/// 每分配 1 页均：
/// 1. 计入全局 `MEM_TIER_USED_PAGES` 硬上限与所属沙箱 `SandboxMemAccount` 硬配额；
/// 2. 标记 `PG_ZERO_ON_FREE`（释放回 Buddy 前确定性清零 4096 字节，防敏感上下文残留）；
/// 3. `Drop` 时确定性归还全部物理页帧与配额账本，确保 `buddy_leaked == 0`。
pub(super) struct MemTierFile {
    pub(super) pages: Vec<PhysAddr>,
    pub(super) size: usize,
    pub(super) mode: u16,
    pub(super) stable_ino: u64,
    pub(super) account: Option<Arc<SandboxMemAccount>>,
}

impl MemTierFile {
    pub(super) fn new(mode: u16, stable_ino: u64, account: Option<Arc<SandboxMemAccount>>) -> Self {
        Self {
            pages: Vec::new(),
            size: 0,
            mode,
            stable_ino,
            account,
        }
    }

    #[inline]
    pub(super) fn page_count(&self) -> usize {
        self.pages.len()
    }

    pub(super) fn ensure_pages(&mut self, needed: usize) -> Result<(), CheckoutError> {
        let old_len = self.pages.len();
        let rollback = |pages: &mut Vec<PhysAddr>, account: &Option<Arc<SandboxMemAccount>>| {
            let mut freed = 0usize;
            while pages.len() > old_len {
                if let Some(pa) = pages.pop() {
                    buddy::free_frame(pa);
                    freed += 1;
                }
            }
            if freed > 0 {
                MEM_TIER_USED_PAGES.fetch_sub(freed, Ordering::AcqRel);
                if let Some(acc) = account {
                    acc.release_wt(freed as u32);
                }
            }
        };
        while self.pages.len() < needed {
            // 1. 先检查全局 Memory Tier 预算上限
            let prev = MEM_TIER_USED_PAGES.fetch_add(1, Ordering::AcqRel);
            if prev >= MEM_TIER_MAX_PAGES {
                MEM_TIER_USED_PAGES.fetch_sub(1, Ordering::AcqRel);
                rollback(&mut self.pages, &self.account);
                return Err(CheckoutError::QuotaExceeded);
            }
            // 2. 检查所属沙箱统一硬内存配额（与虚存按需/CoW 页共享同一笔账！）
            if let Some(ref acc) = self.account
                && acc.try_charge_wt(1).is_err()
            {
                MEM_TIER_USED_PAGES.fetch_sub(1, Ordering::AcqRel);
                let pid = sched::current_tid_lockfree();
                cap::record_cap_event(
                    pid,
                    AuditEventKind::MemQuotaDenied,
                    -1,
                    0,
                    CapRights::EMPTY,
                    CapRights::WRITE,
                    "wt_mem_tier quota exceeded",
                );
                rollback(&mut self.pages, &self.account);
                return Err(CheckoutError::QuotaExceeded);
            }
            // 3. 分配已清零且带 PG_ZERO_ON_FREE 标记的真实 4 KiB Buddy 帧
            let Some(pa) = buddy::alloc_frame_sensitive(KERNEL_BUDDY_HEADROOM_FRAMES) else {
                if let Some(ref acc) = self.account {
                    acc.release_wt(1);
                }
                MEM_TIER_USED_PAGES.fetch_sub(1, Ordering::AcqRel);
                rollback(&mut self.pages, &self.account);
                return Err(CheckoutError::QuotaExceeded);
            };
            self.pages.push(pa);
        }
        Ok(())
    }

    pub(super) fn write_at(&mut self, offset: usize, data: &[u8]) -> Result<usize, CheckoutError> {
        if data.is_empty() {
            return Ok(0);
        }
        let end = offset
            .checked_add(data.len())
            .ok_or(CheckoutError::QuotaExceeded)?;
        let needed_pages = end.div_ceil(PAGE_SIZE_4K as usize);
        self.ensure_pages(needed_pages)?;

        let mut written = 0usize;
        while written < data.len() {
            let pos = offset + written;
            let page_idx = pos / (PAGE_SIZE_4K as usize);
            let page_off = pos % (PAGE_SIZE_4K as usize);
            let chunk = ((PAGE_SIZE_4K as usize) - page_off).min(data.len() - written);
            let pa = self.pages[page_idx];
            unsafe {
                core::ptr::copy_nonoverlapping(
                    data.as_ptr().add(written),
                    pa.as_mut_ptr::<u8>().add(page_off),
                    chunk,
                );
            }
            written += chunk;
        }
        if end > self.size {
            self.size = end;
        }
        Ok(written)
    }

    pub(super) fn read_at(&self, offset: usize, buf: &mut [u8]) -> usize {
        if offset >= self.size || buf.is_empty() {
            return 0;
        }
        let avail = (self.size - offset).min(buf.len());
        let mut done = 0usize;
        while done < avail {
            let pos = offset + done;
            let page_idx = pos / (PAGE_SIZE_4K as usize);
            let page_off = pos % (PAGE_SIZE_4K as usize);
            let chunk = ((PAGE_SIZE_4K as usize) - page_off).min(avail - done);
            let pa = self.pages[page_idx];
            unsafe {
                core::ptr::copy_nonoverlapping(
                    pa.as_mut_ptr::<u8>().add(page_off) as *const u8,
                    buf.as_mut_ptr().add(done),
                    chunk,
                );
            }
            done += chunk;
        }
        done
    }

    /// 零堆分配逐 4 KiB 页流式将内容写入目标 VFS 路径（替代多 MiB `to_vec()`，彻底杜绝大文件 OOM Panic）。
    pub(super) fn write_to_vfs(&self, abs: &str, mode: u16) -> Result<(), CheckoutError> {
        vfs::write_all_with_mode(abs, &[], mode).map_err(CheckoutError::from)?;
        let mut offset = 0usize;
        for &pa in &self.pages {
            if offset >= self.size {
                break;
            }
            let chunk_len = (self.size - offset).min(PAGE_SIZE_4K as usize);
            let slice = unsafe {
                core::slice::from_raw_parts(pa.as_mut_ptr::<u8>() as *const u8, chunk_len)
            };
            vfs::write_at(abs, offset as u64, slice).map_err(CheckoutError::from)?;
            offset += chunk_len;
        }
        Ok(())
    }

    /// 零堆分配逐页流式计算 `(fnv1a_64, crc32c)` 内容双指纹（用于 `diff` / `stat`，绝不克隆整文件 `Vec<u8>`）。
    pub(super) fn fingerprint_streaming(&self) -> (u64, u32) {
        let mut fnv = FNV1A_OFFSET;
        let mut crc = 0xFFFF_FFFFu32;
        let mut remain = self.size;
        for &pa in &self.pages {
            if remain == 0 {
                break;
            }
            let chunk = remain.min(PAGE_SIZE_4K as usize);
            let slice =
                unsafe { core::slice::from_raw_parts(pa.as_mut_ptr::<u8>() as *const u8, chunk) };
            for &b in slice {
                fnv ^= b as u64;
                fnv = fnv.wrapping_mul(FNV1A_PRIME);
            }
            crc = crc32c::crc32c_raw(crc, slice);
            remain -= chunk;
        }
        (fnv, crc ^ 0xFFFF_FFFF)
    }

    pub(super) fn truncate(&mut self, new_size: usize) -> Result<(), CheckoutError> {
        if new_size > self.size {
            let needed = new_size.div_ceil(PAGE_SIZE_4K as usize);
            self.ensure_pages(needed)?;
            self.size = new_size;
            return Ok(());
        }
        let keep_pages = new_size.div_ceil(PAGE_SIZE_4K as usize);
        // 清零尾页截断后的残余字节
        if keep_pages > 0 {
            let tail_off = new_size % (PAGE_SIZE_4K as usize);
            if tail_off != 0 {
                let pa = self.pages[keep_pages - 1];
                unsafe {
                    core::ptr::write_bytes(
                        pa.as_mut_ptr::<u8>().add(tail_off),
                        0,
                        (PAGE_SIZE_4K as usize) - tail_off,
                    );
                }
            }
        }
        let mut freed = 0usize;
        while self.pages.len() > keep_pages {
            if let Some(pa) = self.pages.pop() {
                buddy::free_frame(pa);
                freed += 1;
            }
        }
        if freed > 0 {
            MEM_TIER_USED_PAGES.fetch_sub(freed, Ordering::AcqRel);
            if let Some(ref acc) = self.account {
                acc.release_wt(freed as u32);
            }
        }
        self.size = new_size;
        Ok(())
    }

    /// 零连续堆分配逐 4 KiB 物理页帧拷贝（彻底消除 >4 MiB `to_vec()` OOM Panic）。
    pub(super) fn clone_into(&self, new_account: Option<Arc<SandboxMemAccount>>) -> Result<Self, CheckoutError> {
        let mut dst = Self::new(self.mode, self.stable_ino, new_account);
        if self.size > 0 {
            let needed_pages = self.size.div_ceil(PAGE_SIZE_4K as usize);
            dst.ensure_pages(needed_pages)?;
            for (i, &src_pa) in self.pages.iter().take(needed_pages).enumerate() {
                let dst_pa = dst.pages[i];
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        src_pa.as_mut_ptr::<u8>() as *const u8,
                        dst_pa.as_mut_ptr::<u8>(),
                        PAGE_SIZE_4K as usize,
                    );
                }
            }
            dst.size = self.size;
        }
        Ok(dst)
    }
}

impl Drop for MemTierFile {
    fn drop(&mut self) {
        let count = self.pages.len();
        for pa in self.pages.drain(..) {
            buddy::free_frame(pa);
        }
        if count > 0 {
            MEM_TIER_USED_PAGES.fetch_sub(count, Ordering::AcqRel);
            if let Some(ref acc) = self.account {
                acc.release_wt(count as u32);
            }
        }
    }
}

/// Upper / Frozen 层中的单个路径条目（支持常规文件、目录（含 `opaque` 禁穿透标记）与 Whiteout 墓碑）。
pub(super) enum LayerEntry {
    File(MemTierFile),
    Dir {
        mode: u16,
        stable_ino: u64,
        opaque: bool,
    },
    Whiteout,
}

impl LayerEntry {
    pub(super) fn mem_pages(&self) -> usize {
        match self {
            Self::File(f) => f.page_count(),
            Self::Dir { .. } | Self::Whiteout => 0,
        }
    }
}

/// 可写 Upper 层（含 Memory Tier 条目与 $O(1)$ 目录逻辑重定向映射 `new_dir -> lower_origin_dir`）。
pub(super) struct UpperLayer {
    pub(super) entries: BTreeMap<String, LayerEntry>,
    pub(super) redirects: BTreeMap<String, String>,
}

impl UpperLayer {
    pub(super) fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            redirects: BTreeMap::new(),
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.redirects.is_empty()
    }

    pub(super) fn mem_pages(&self) -> usize {
        self.entries.values().map(LayerEntry::mem_pages).sum()
    }
}

/// 经 `snap` 在 $O(1)$ 内冻结的不可变只读层（被 `fork` 跨 Checkout 零拷贝 `Arc` 共享）。
pub(super) struct FrozenLayer {
    #[allow(dead_code)]
    pub(super) snap_id: u64,
    pub(super) entries: BTreeMap<String, LayerEntry>,
    pub(super) redirects: BTreeMap<String, String>,
}

impl FrozenLayer {
    pub(super) fn from_upper(snap_id: u64, upper: UpperLayer) -> Self {
        Self {
            snap_id,
            entries: upper.entries,
            redirects: upper.redirects,
        }
    }

    pub(super) fn mem_pages(&self) -> usize {
        self.entries.values().map(LayerEntry::mem_pages).sum()
    }
}

/// 打开 Checkout 时捕获的基线 `Source` 文件指纹表（用于三路冲突检测 `apply`）。
#[derive(Clone, Debug)]
pub(super) struct CapturedSourceEntry {
    #[allow(dead_code)]
    pub(super) base_ino: u64,
    pub(super) size: u64,
    pub(super) mode: u16,
    pub(super) fnv64: u64,
    pub(super) crc32c: u32,
}

#[derive(Clone)]
pub(super) struct BaseCapture {
    pub(super) base_root: String,
    pub(super) sources: BTreeMap<String, CapturedSourceEntry>,
}

/// 绑定到指定 `SandboxMemAccount` 的共享 `frozen_layers` 配额记账守卫。
/// 随 `Checkout` 转移至 `TrashItem`，并在析构或 `bind_account` 重绑时确定性归还 `release_wt`，
/// 保证任何跨 `fork()` 共享的不可变层页帧都被计入硬配额且销毁后严丝合缝归零（无泄漏、无下溢、无双释）。
pub(super) struct SharedFrozenCharge {
    pub(super) account: Option<Arc<SandboxMemAccount>>,
    pub(super) pages: u32,
}

impl SharedFrozenCharge {
    pub(super) const fn empty() -> Self {
        Self {
            account: None,
            pages: 0,
        }
    }

    pub(super) fn release_and_clear(&mut self) {
        if self.pages > 0
            && let Some(ref acc) = self.account
        {
            acc.release_wt(self.pages);
        }
        self.pages = 0;
        self.account = None;
    }

    pub(super) fn replace_without_release(&mut self, account: Option<Arc<SandboxMemAccount>>, pages: u32) {
        self.account = account;
        self.pages = pages;
    }
}

impl Drop for SharedFrozenCharge {
    fn drop(&mut self) {
        self.release_and_clear();
    }
}


/// 4 KiB 分块可失败字节缓冲（绝不做 >4 KiB 连续堆分配，用于 `apply_checkout` 回滚与自覆盖重定向快照）。
pub(super) struct ChunkedBytes {
    pub(super) chunks: Vec<Vec<u8>>,
}

impl ChunkedBytes {
    pub(super) fn read_from_vfs(abs: &str, budget_remaining: &mut usize) -> Result<Self, CheckoutError> {
        let mut chunks: Vec<Vec<u8>> = Vec::new();
        let mut offset = 0u64;
        loop {
            let mut buf = Vec::new();
            buf.try_reserve_exact(PAGE_SIZE_4K as usize)
                .map_err(|_| CheckoutError::QuotaExceeded)?;
            buf.resize(PAGE_SIZE_4K as usize, 0);
            let n = vfs::read_at(abs, offset, &mut buf).map_err(CheckoutError::from)?;
            if n == 0 {
                break;
            }
            if n > *budget_remaining {
                return Err(CheckoutError::QuotaExceeded);
            }
            *budget_remaining -= n;
            buf.truncate(n);
            chunks
                .try_reserve(1)
                .map_err(|_| CheckoutError::QuotaExceeded)?;
            chunks.push(buf);
            offset = offset.saturating_add(n as u64);
            if n < PAGE_SIZE_4K as usize {
                break;
            }
        }
        Ok(Self { chunks })
    }

    pub(super) fn write_to_vfs(&self, abs: &str, mode: u16) -> Result<(), CheckoutError> {
        vfs::write_all_with_mode(abs, &[], mode).map_err(CheckoutError::from)?;
        let mut offset = 0u64;
        for c in &self.chunks {
            if !c.is_empty() {
                vfs::write_at(abs, offset, c).map_err(CheckoutError::from)?;
                offset = offset.saturating_add(c.len() as u64);
            }
        }
        Ok(())
    }
}

/// 逐 4 KiB 块流式拷贝基线 VFS 文件（无多 MiB 连续分配，供目录重定向 `apply` 使用）。
#[inline(never)]
pub(super) fn vfs_copy_streaming(src_abs: &str, dst_abs: &str, mode: u16) -> Result<(), CheckoutError> {
    vfs::write_all_with_mode(dst_abs, &[], mode).map_err(CheckoutError::from)?;
    let mut buf = Vec::new();
    buf.try_reserve_exact(PAGE_SIZE_4K as usize)
        .map_err(|_| CheckoutError::QuotaExceeded)?;
    buf.resize(PAGE_SIZE_4K as usize, 0);
    let mut offset = 0u64;
    loop {
        let n = vfs::read_at(src_abs, offset, &mut buf).map_err(CheckoutError::from)?;
        if n == 0 {
            break;
        }
        vfs::write_at(dst_abs, offset, &buf[..n]).map_err(CheckoutError::from)?;
        offset = offset.saturating_add(n as u64);
        if n < buf.len() {
            break;
        }
    }
    Ok(())
}

/// 以单个可失败 4 KiB 块缓冲逐块流式计算基线 VFS 文件长度与双指纹 `(size, fnv1a_64, crc32c)`（支持 >2 MiB 文件，绝不 OOM Panic）。
#[inline(never)]
pub(super) fn vfs_file_fingerprint_streaming(abs: &str) -> Result<(u64, u64, u32), CheckoutError> {
    let mut fnv = FNV1A_OFFSET;
    let mut crc = 0xFFFF_FFFFu32;
    let mut buf = Vec::new();
    buf.try_reserve_exact(PAGE_SIZE_4K as usize)
        .map_err(|_| CheckoutError::QuotaExceeded)?;
    buf.resize(PAGE_SIZE_4K as usize, 0);
    let mut offset = 0u64;
    loop {
        let n = vfs::read_at(abs, offset, &mut buf).map_err(CheckoutError::from)?;
        if n == 0 {
            break;
        }
        let slice = &buf[..n];
        for &b in slice {
            fnv ^= b as u64;
            fnv = fnv.wrapping_mul(FNV1A_PRIME);
        }
        crc = crc32c::crc32c_raw(crc, slice);
        offset = offset.saturating_add(n as u64);
        if n < buf.len() {
            break;
        }
    }
    Ok((offset, fnv, crc ^ 0xFFFF_FFFF))
}

// ============================================================================
// 异步低优 `IDLE_GC` Trash 回收队列
// ============================================================================

pub(super) struct TrashItem {
    pub(super) upper: UpperLayer,
    pub(super) frozen_layers: Vec<Arc<FrozenLayer>>,
    #[allow(dead_code)]
    pub(super) base: Arc<BaseCapture>,
    #[allow(dead_code)]
    pub(super) shared_frozen_charge: SharedFrozenCharge,
}

impl TrashItem {
    /// 统计本次析构将实际归还的 Buddy Memory Tier 页数（含 Upper 与即将归零释放的独占 FrozenLayer）。
    pub(super) fn reclaimable_pages(&self) -> usize {
        let mut pages = self.upper.mem_pages();
        for layer in &self.frozen_layers {
            if Arc::strong_count(layer) == 1 {
                pages += layer.mem_pages();
            }
        }
        pages
    }
}

const TRASH_QUEUE_BASE_CAP: usize = 32;
const TRASH_QUEUE_MAX_PENDING: usize = 128;

static TRASH_QUEUE: IrqSpinLock<VecDeque<TrashItem>> = IrqSpinLock::new(VecDeque::new());
static TRASH_SEM: Semaphore = Semaphore::new(0);
static TRASH_GC_STARTED: AtomicBool = AtomicBool::new(false);
static TRASH_GC_READY: AtomicBool = AtomicBool::new(false);
static TRASH_GC_IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

#[inline]
pub fn trash_gc_ready() -> bool {
    TRASH_GC_READY.load(Ordering::Acquire)
}

/// 启动运行于 EEVDF 最低权重 `AgentRole::IdleGc` 的后台异步 `trash` GC 内核线程（幂等，仅启动一次）。
pub fn ensure_trash_gc_started() {
    if !sched::is_active() {
        return;
    }
    if TRASH_GC_STARTED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    // 预分配 TRASH_QUEUE 基础容量（32 槽），避免常规异步丢弃触发动态扩容
    TRASH_QUEUE.lock().reserve(TRASH_QUEUE_BASE_CAP);
    let cfg = SpawnConfig::for_role(AgentRole::IdleGc);
    if sched::spawn_with_config("wt-trash-gc", cfg, || {
        TRASH_GC_READY.store(true, Ordering::Release);
        loop {
            TRASH_SEM.down();
            while let Some(item) = {
                let mut q = TRASH_QUEUE.lock();
                let popped = q.pop_front();
                if popped.is_some() {
                    TRASH_GC_IN_FLIGHT.fetch_add(1, Ordering::AcqRel);
                    STAT_TRASH_PENDING.store(q.len(), Ordering::Release);
                }
                popped
            } {
                let pages = item.reclaimable_pages();
                drop(item);
                STAT_TRASH_RECLAIMED_ITEMS.fetch_add(1, Ordering::AcqRel);
                STAT_TRASH_RECLAIMED_PAGES.fetch_add(pages as u64, Ordering::AcqRel);
                TRASH_GC_IN_FLIGHT.fetch_sub(1, Ordering::AcqRel);
                // 每释放一项主动让出，确保绝不干扰前台 Coordinator/Worker 尾延迟
                sched::yield_now();
            }
        }
    })
    .is_err()
    {
        TRASH_GC_STARTED.store(false, Ordering::Release);
    }
}

/// 将已移除的 Checkout 层在 $O(1)$ 内推入异步 `trash` 队列并立即返回（超过背压上限时同步回收最老项防止堆失控）。
pub(super) fn enqueue_trash(item: TrashItem) {
    ensure_trash_gc_started();
    let overflow_old = {
        let mut q = TRASH_QUEUE.lock();
        let old = if q.len() >= TRASH_QUEUE_MAX_PENDING {
            q.pop_front()
        } else {
            None
        };
        q.push_back(item);
        // 在持锁临界区内原子更新待回收计数，杜绝与 wt-trash-gc / gc_drain 写 0 产生竞态覆盖
        STAT_TRASH_PENDING.store(q.len(), Ordering::Release);
        old
    };
    if let Some(old) = overflow_old {
        let pages = old.reclaimable_pages();
        drop(old);
        STAT_TRASH_RECLAIMED_ITEMS.fetch_add(1, Ordering::AcqRel);
        STAT_TRASH_RECLAIMED_PAGES.fetch_add(pages as u64, Ordering::AcqRel);
    } else {
        TRASH_SEM.up();
    }
}

/// 同步排空 `TRASH_QUEUE`（供确定性零泄漏自检与 `bench-agent` 收尾校验 `buddy_leaked == 0`）。
pub fn gc_drain() {
    loop {
        let popped = {
            let mut q = TRASH_QUEUE.lock();
            let item = q.pop_front();
            STAT_TRASH_PENDING.store(q.len(), Ordering::Release);
            item
        };
        if let Some(item) = popped {
            let pages = item.reclaimable_pages();
            drop(item);
            STAT_TRASH_RECLAIMED_ITEMS.fetch_add(1, Ordering::AcqRel);
            STAT_TRASH_RECLAIMED_PAGES.fetch_add(pages as u64, Ordering::AcqRel);
        } else if TRASH_GC_IN_FLIGHT.load(Ordering::Acquire) > 0 {
            sched::yield_now();
        } else {
            // 若高峰期突发扩容超过基础 32 槽，先在锁外预分配基础缓冲再替换，归还多余堆缓冲
            let need_shrink = {
                let q = TRASH_QUEUE.lock();
                q.is_empty() && q.capacity() > TRASH_QUEUE_BASE_CAP
            };
            if need_shrink {
                let fresh = VecDeque::with_capacity(TRASH_QUEUE_BASE_CAP);
                let old_buf = {
                    let mut q = TRASH_QUEUE.lock();
                    if q.is_empty() && q.capacity() > TRASH_QUEUE_BASE_CAP {
                        Some(core::mem::replace(&mut *q, fresh))
                    } else {
                        Some(fresh)
                    }
                };
                drop(old_buf);
            }
            break;
        }
    }
}

// ============================================================================
// Checkout 全局注册表
