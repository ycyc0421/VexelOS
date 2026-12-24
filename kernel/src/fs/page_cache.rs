//! Linux 风格 4 KiB 页缓存（Page Cache），支持运行时热切换 `LRU` / `Clock (Second-Chance)` 淘汰策略、
//! 开中断任务态 I/O 序列化、WAL 元数据页钉扎（Pinning）与跨淘汰 `pending_flush` 追踪。
//!
//! 关键工程设计：
//! - 缓存页直接由内核 Buddy 物理页帧分配器分配 4 KiB 真实物理帧（经 HHDM 访问），
//!   淘汰或释放时精准复用或归还 Buddy，零页帧泄漏；
//! - 严禁在持有 `IrqSpinLock`（关中断）状态下执行慢速块设备读写或刷盘：
//!   任务上下文经 [`TaskMutex`]（开中断阻塞锁，早期引导自动回退）序列化 I/O 路径，
//!   `IrqSpinLock` 仅用于纳秒级内存元数据查表与拷贝，所有磁盘读写/刷盘均在锁外开中断执行并对目标帧钉扎；
//! - 支持 WAL 钉扎（`wal_pinned`）：被 `ext4` 当前事务钉扎的脏元数据主页绝不会被缓存淘汰或 `sync_all` 提前写回磁盘，
//!   保障严格的 Write-Ahead Logging 持久化顺序；
//! - 按设备持久追踪 `pending_flush`：即便脏页在淘汰时已写回块设备，该设备仍保持 `pending_flush` 标记，
//!   直至 `dev.flush()` 真正返回 `Ok(())` 才清除；
//! - 显式区分 `invalidate_clean_device`（拒绝丢弃脏页/钉扎页）与 `discard_device`（仅限临时/崩溃演练显式丢弃）。

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::drivers::block::{
    BLOCK_SIZE_4K, BlockDevice, BlockError, SECTOR_SIZE, SECTORS_PER_4K,
};
use crate::mm::addr::PhysAddr;
use crate::mm::buddy;
use crate::sync::{IrqSpinLock, TaskMutex};

/// 默认最大缓存页数（512 页 = 2 MiB，按需惰性分配，占 512 MiB 内存 0.4%）。
pub const DEFAULT_CACHE_CAPACITY: usize = 512;
/// 开放定址哈希索引槽位数（覆盖 `set_capacity(4..=512)` 时负载因子恒 ≤ 0.5，且为 WAL 弹性钉扎留足裕量）。
const PAGE_INDEX_CAP: usize = 1024;
/// `SYS_MMAP_FILE` 允许同时钉扎在页缓存中的独立物理块数硬上限（严格小于 `PAGE_INDEX_CAP / 2 = 512`，
/// 永久为常规页缓存读写与 `ext4` JBD2 WAL 事务钉扎保留至少 256 个槽位）。
pub const MAX_MMAP_PINNED_ENTRIES: usize = 256;
const PAGE_INDEX_EMPTY: u16 = u16::MAX;

#[derive(Clone, Copy)]
struct IndexBucket {
    block_no: u64,
    dev_id: u32,
    slot: u16,
}

impl IndexBucket {
    const fn empty() -> Self {
        Self {
            block_no: 0,
            dev_id: 0,
            slot: PAGE_INDEX_EMPTY,
        }
    }

    #[inline]
    const fn key(self) -> PageKey {
        PageKey {
            dev_id: self.dev_id,
            block_no: self.block_no,
        }
    }

    #[inline]
    const fn matches(self, key: &PageKey) -> bool {
        self.dev_id == key.dev_id && self.block_no == key.block_no
    }
}

/// 固定容量开放定址线性探测索引（在 `PAGE_CACHE_IO` 开中断路径下一次性预分配 1024×16B = 16 KiB，
/// 持有 `IrqSpinLock` 期间零堆分配、零 SLUB 抖动，并保证至少保留 1 个空哨兵桶）。
struct PageIndex {
    buckets: Vec<IndexBucket>,
}

impl PageIndex {
    const fn new() -> Self {
        Self {
            buckets: Vec::new(),
        }
    }

    #[inline]
    fn is_initialized(&self) -> bool {
        self.buckets.len() == PAGE_INDEX_CAP
    }

    #[inline]
    fn install_buckets(&mut self, buckets: Vec<IndexBucket>) {
        if self.buckets.len() != PAGE_INDEX_CAP {
            self.buckets = buckets;
        }
    }

    #[inline]
    const fn hash(key: &PageKey) -> usize {
        let mut x = key.block_no.wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ (key.dev_id as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        x ^= x >> 30;
        x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        x ^= x >> 27;
        (x as usize) & (PAGE_INDEX_CAP - 1)
    }

    #[inline]
    fn get(&self, key: &PageKey) -> Option<usize> {
        if self.buckets.len() != PAGE_INDEX_CAP {
            return None;
        }
        let mut idx = Self::hash(key);
        for _ in 0..PAGE_INDEX_CAP {
            let b = self.buckets[idx];
            if b.slot == PAGE_INDEX_EMPTY {
                return None;
            }
            if b.matches(key) {
                return Some(b.slot as usize);
            }
            idx = (idx + 1) & (PAGE_INDEX_CAP - 1);
        }
        None
    }

    fn insert(&mut self, key: PageKey, slot: usize) -> bool {
        if self.buckets.len() != PAGE_INDEX_CAP {
            return false;
        }
        let mut idx = Self::hash(&key);
        for _ in 0..PAGE_INDEX_CAP {
            let b = &mut self.buckets[idx];
            if b.slot == PAGE_INDEX_EMPTY || b.matches(&key) {
                b.dev_id = key.dev_id;
                b.block_no = key.block_no;
                b.slot = slot as u16;
                return true;
            }
            idx = (idx + 1) & (PAGE_INDEX_CAP - 1);
        }
        false
    }

    fn remove(&mut self, key: &PageKey) -> Option<usize> {
        if self.buckets.len() != PAGE_INDEX_CAP {
            return None;
        }
        let mut idx = Self::hash(key);
        for _ in 0..PAGE_INDEX_CAP {
            let b = self.buckets[idx];
            if b.slot == PAGE_INDEX_EMPTY {
                return None;
            }
            if b.matches(key) {
                let removed = b.slot as usize;
                let mut hole = idx;
                let mut cur = (hole + 1) & (PAGE_INDEX_CAP - 1);
                for _ in 0..PAGE_INDEX_CAP {
                    if cur == idx || self.buckets[cur].slot == PAGE_INDEX_EMPTY {
                        break;
                    }
                    let home = Self::hash(&self.buckets[cur].key());
                    let dist_cur = cur.wrapping_sub(home) & (PAGE_INDEX_CAP - 1);
                    let dist_hole = hole.wrapping_sub(home) & (PAGE_INDEX_CAP - 1);
                    if dist_hole < dist_cur {
                        self.buckets[hole] = self.buckets[cur];
                        hole = cur;
                    }
                    cur = (cur + 1) & (PAGE_INDEX_CAP - 1);
                }
                self.buckets[hole] = IndexBucket::empty();
                return Some(removed);
            }
            idx = (idx + 1) & (PAGE_INDEX_CAP - 1);
        }
        None
    }

    fn clear(&mut self) {
        for b in &mut self.buckets {
            *b = IndexBucket::empty();
        }
    }
}

/// 页缓存替换淘汰策略。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CachePolicy {
    /// 最近最少使用（Least Recently Used）。
    Lru,
    /// 时钟二次机会算法（Clock / Second-Chance）。
    Clock,
}

impl CachePolicy {
    pub fn name(self) -> &'static str {
        match self {
            Self::Lru => "LRU",
            Self::Clock => "Clock",
        }
    }
}

impl fmt::Display for CachePolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// 页缓存运行期遥测快照（面向 `/proc/cacheinfo` 与 Shell）。
#[derive(Clone, Copy, Debug)]
pub struct PageCacheStats {
    pub policy: CachePolicy,
    pub capacity: usize,
    pub cached_pages: usize,
    pub dirty_pages: usize,
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub writebacks: u64,
}

impl PageCacheStats {
    /// 命中率千分比整数（0..=1000），避免任何浮点指令。
    pub fn hit_rate_permille(&self) -> u64 {
        let total = self.hits.saturating_add(self.misses);
        if total == 0 {
            0
        } else {
            (self.hits.saturating_mul(1000)) / total
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct PageKey {
    dev_id: u32,
    block_no: u64,
}

struct CacheEntry {
    key: PageKey,
    dev: Arc<dyn BlockDevice>,
    frame_pa: PhysAddr,
    /// 缓存帧内容是否有效（与磁盘已提交镜像或最新合法写入一致）。
    /// 当 `abort_wal_blocks_under_io` 回滚期间读盘失败且该槽位仍被钉扎（如 `mmap_pinned > 0`）无法立即摘除时，
    /// 置 `valid = false`（并强制 `dirty = false`），阻止后续读/部分写/`mmap` 命中未提交字节并禁止任何路径标脏写回。
    valid: bool,
    dirty: bool,
    referenced: bool,
    last_access: u64,
    /// 解锁执行底层 I/O 期间的瞬时钉扎引用计数。
    io_pinned: u32,
    /// `ext4` WAL 事务提交前的持久化顺序钉扎标志（防止淘汰或 `sync_all` 提前写回主页）。
    wal_pinned: bool,
    /// 文件映射（`SYS_MMAP_FILE`）共享物理帧钉扎计数（每个指向该帧的 Ring 3 PTE 持 1 次引用）。
    mmap_pinned: u32,
}

impl CacheEntry {
    #[inline]
    fn is_pinned(&self) -> bool {
        self.io_pinned > 0 || self.wal_pinned || self.mmap_pinned > 0
    }

    #[inline]
    fn as_slice(&self) -> &[u8; BLOCK_SIZE_4K] {
        frame_as_slice(self.frame_pa)
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8; BLOCK_SIZE_4K] {
        frame_as_mut_slice(self.frame_pa)
    }
}

#[inline]
fn frame_as_slice(frame_pa: PhysAddr) -> &'static [u8; BLOCK_SIZE_4K] {
    let ptr = frame_pa.to_virt().as_u64() as *const [u8; BLOCK_SIZE_4K];
    // SAFETY: `frame_pa` 为 Buddy 分配的 4 KiB 独占物理帧且经 HHDM 线性映射。
    unsafe { &*ptr }
}

#[inline]
fn frame_as_mut_slice(frame_pa: PhysAddr) -> &'static mut [u8; BLOCK_SIZE_4K] {
    let ptr = frame_pa.to_virt().as_u64() as *mut [u8; BLOCK_SIZE_4K];
    // SAFETY: 调用方持有互斥访问权（`PAGE_CACHE` 锁或已钉扎的独占 I/O 所有权）。
    unsafe { &mut *ptr }
}

#[inline]
fn dev_byte_len(dev: &dyn BlockDevice) -> Result<u64, BlockError> {
    dev.sector_count()
        .checked_mul(SECTOR_SIZE as u64)
        .ok_or(BlockError::OutOfRange)
}

/// 校验整块 4 KiB 访问范围，返回起始 LBA。
#[inline]
fn validate_full_block(dev: &dyn BlockDevice, block_no: u64) -> Result<u64, BlockError> {
    let lba = block_no
        .checked_mul(SECTORS_PER_4K)
        .ok_or(BlockError::OutOfRange)?;
    let end = lba
        .checked_add(SECTORS_PER_4K)
        .ok_or(BlockError::OutOfRange)?;
    if end > dev.sector_count() {
        return Err(BlockError::OutOfRange);
    }
    Ok(lba)
}

/// 计算任意块（含末尾不足 4 KiB 的非对齐设备尾页）的有效扇区起始 LBA 与有效字节数。
#[inline]
fn block_io_span(dev: &dyn BlockDevice, block_no: u64) -> Result<(u64, usize), BlockError> {
    let lba = block_no
        .checked_mul(SECTORS_PER_4K)
        .ok_or(BlockError::OutOfRange)?;
    let avail = dev
        .sector_count()
        .checked_sub(lba)
        .filter(|&s| s > 0)
        .ok_or(BlockError::OutOfRange)?;
    let secs = avail.min(SECTORS_PER_4K) as usize;
    Ok((lba, secs * SECTOR_SIZE))
}

/// 在不持 `PAGE_CACHE` 自旋锁的开中断环境下从底层设备读取块至指定物理帧（仅用于尚未挂入 `pc.index` 的独占帧）。
fn load_block_into_frame_unlocked(
    dev: &dyn BlockDevice,
    block_no: u64,
    frame_pa: PhysAddr,
) -> Result<(), BlockError> {
    let (lba, bytes) = block_io_span(dev, block_no)?;
    let buf = frame_as_mut_slice(frame_pa);
    buf.fill(0);
    dev.read_sectors(lba, &mut buf[..bytes])
}

/// 在不持 `PAGE_CACHE` 自旋锁的开中断环境下从底层设备读取块至 4 KiB 堆中转缓冲；
/// 仅当 `read_sectors` 返回 `Ok(())` 时再由调用方拷入已驻留 `frame_pa`，杜绝读盘失败或重载期间原地抹零直播 `mmap` 帧。
fn load_block_into_staging_unlocked(
    dev: &dyn BlockDevice,
    block_no: u64,
    staging: &mut [u8],
) -> Result<(), BlockError> {
    if staging.len() != BLOCK_SIZE_4K {
        return Err(BlockError::InvalidBuffer);
    }
    let (lba, bytes) = block_io_span(dev, block_no)?;
    staging.fill(0);
    dev.read_sectors(lba, &mut staging[..bytes])
}

/// 在不持 `PAGE_CACHE` 自旋锁的开中断环境下将物理帧有效扇区写回底层设备。
fn write_frame_to_disk_unlocked(
    dev: &dyn BlockDevice,
    block_no: u64,
    frame_pa: PhysAddr,
) -> Result<(), BlockError> {
    if dev.read_only() {
        return Err(BlockError::ReadOnly);
    }
    let (lba, bytes) = block_io_span(dev, block_no)?;
    let buf = frame_as_slice(frame_pa);
    dev.write_sectors(lba, &buf[..bytes])
}

struct PageCache {
    policy: CachePolicy,
    capacity: usize,
    entries: Vec<CacheEntry>,
    index: PageIndex,
    /// 已向块设备写回扇区但尚未成功完成 `dev.flush()` 的设备表（跨缓存淘汰持久保持）。
    pending_flush: BTreeMap<u32, Arc<dyn BlockDevice>>,
    clock_hand: usize,
    access_seq: u64,
    hits: u64,
    misses: u64,
    evictions: u64,
    writebacks: u64,
}

impl PageCache {
    const fn new() -> Self {
        Self {
            policy: CachePolicy::Lru,
            capacity: DEFAULT_CACHE_CAPACITY,
            entries: Vec::new(),
            index: PageIndex::new(),
            pending_flush: BTreeMap::new(),
            clock_hand: 0,
            access_seq: 0,
            hits: 0,
            misses: 0,
            evictions: 0,
            writebacks: 0,
        }
    }

    fn next_seq(&mut self) -> u64 {
        self.access_seq = self.access_seq.wrapping_add(1);
        self.access_seq
    }

    fn dirty_count(&self) -> usize {
        self.entries.iter().filter(|e| e.valid && e.dirty).count()
    }

    fn stats(&self) -> PageCacheStats {
        PageCacheStats {
            policy: self.policy,
            capacity: self.capacity,
            cached_pages: self.entries.len(),
            dirty_pages: self.dirty_count(),
            hits: self.hits,
            misses: self.misses,
            evictions: self.evictions,
            writebacks: self.writebacks,
        }
    }

    /// 从所有未钉扎槽位中按当前策略挑选待淘汰槽位（优先回收 `!valid` 失效槽位；若全部槽位均被钉扎则返回 `None`）。
    fn pick_unpinned_victim(&mut self) -> Option<usize> {
        if self.entries.is_empty() {
            return None;
        }
        for (i, e) in self.entries.iter().enumerate() {
            if !e.is_pinned() && !e.valid {
                return Some(i);
            }
        }
        match self.policy {
            CachePolicy::Lru => {
                let mut best: Option<(usize, u64)> = None;
                for (i, e) in self.entries.iter().enumerate() {
                    if e.is_pinned() {
                        continue;
                    }
                    match best {
                        None => best = Some((i, e.last_access)),
                        Some((_, best_seq)) if e.last_access < best_seq => {
                            best = Some((i, e.last_access));
                        }
                        _ => {}
                    }
                }
                best.map(|(idx, _)| idx)
            }
            CachePolicy::Clock => {
                let n = self.entries.len();
                if self.clock_hand >= n {
                    self.clock_hand = 0;
                }
                for _ in 0..(n * 2 + 1) {
                    let idx = self.clock_hand;
                    self.clock_hand = (self.clock_hand + 1) % n;
                    if self.entries[idx].is_pinned() {
                        continue;
                    }
                    if self.entries[idx].referenced {
                        self.entries[idx].referenced = false;
                    } else {
                        return Some(idx);
                    }
                }
                None
            }
        }
    }

    /// 将 `slot` 以 `swap_remove` 方式移除并修复 `index` 映射与 `clock_hand`。
    fn remove_slot_swap(&mut self, slot: usize) {
        let last = self.entries.len() - 1;
        self.entries.swap_remove(slot);
        if slot < self.entries.len() && slot != last {
            let moved_key = self.entries[slot].key;
            let _ = self.index.insert(moved_key, slot);
        }
        if self.entries.is_empty() {
            self.clock_hand = 0;
        } else if self.clock_hand >= self.entries.len() {
            self.clock_hand %= self.entries.len();
        }
    }
}

/// 外层任务态 I/O 序列化互斥锁（开中断运行，防止慢速 ATA PIO / flush 阻塞时钟与键盘中断）。
static PAGE_CACHE_IO: TaskMutex<()> = TaskMutex::new(());
/// 内层纳秒级自旋锁（仅保护内存元数据与页帧拷贝，绝不跨块设备 I/O 持有）。
static PAGE_CACHE: IrqSpinLock<PageCache> = IrqSpinLock::new(PageCache::new());

/// 关中断 `#PF` CoW 替换 `MAP_PRIVATE` 页时若 `PAGE_CACHE` 自旋锁争用，将解钉请求暂存至此有界队列，
/// 杜绝 `#PF` 路径死锁，并在后续任意页缓存操作中按严格单向锁序 `PAGE_CACHE -> DEFERRED_MMAP_UNPINS` 即时原子排空。
const DEFERRED_MMAP_UNPIN_CAP: usize = 512;

#[derive(Clone, Copy)]
struct DeferredMmapUnpin {
    dev_id: u32,
    block_no: u64,
    mark_dirty: bool,
}

struct DeferredMmapUnpinQueue {
    buf: [DeferredMmapUnpin; DEFERRED_MMAP_UNPIN_CAP],
    len: usize,
}

impl DeferredMmapUnpinQueue {
    const fn new() -> Self {
        Self {
            buf: [DeferredMmapUnpin {
                dev_id: 0,
                block_no: 0,
                mark_dirty: false,
            }; DEFERRED_MMAP_UNPIN_CAP],
            len: 0,
        }
    }
}

static DEFERRED_MMAP_UNPINS: IrqSpinLock<DeferredMmapUnpinQueue> =
    IrqSpinLock::new(DeferredMmapUnpinQueue::new());
/// 已预留与已入队的延迟解钉槽位总数（严格单原子守恒 `q.len + active_reservations == DEFERRED_MMAP_RESERVED <= DEFERRED_MMAP_UNPIN_CAP`，
/// 杜绝多核 ABA 与任意争用场景下的解钉丢失）。
static DEFERRED_MMAP_RESERVED: AtomicUsize = AtomicUsize::new(0);

/// 供 `#PF` CoW 在修改 PTE 前原子预留 1 个延迟解钉槽位（队列满返回 `false`，由调用方返回 `Retry` 协助排空）。
pub fn try_reserve_deferred_mmap_unpin() -> bool {
    DEFERRED_MMAP_RESERVED
        .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
            (cur < DEFERRED_MMAP_UNPIN_CAP).then_some(cur + 1)
        })
        .is_ok()
}

/// `#PF` CoW 在修改 PTE 前中途回滚时归还先前预留的 1 个延迟解钉槽位。
pub fn cancel_deferred_mmap_unpin_reservation() {
    let prev = DEFERRED_MMAP_RESERVED.fetch_sub(1, Ordering::AcqRel);
    debug_assert!(prev > 0);
}

/// 将延迟队列中待处理的 `mmap_pinned` 解钉项原子排空至 `PAGE_CACHE`
/// （严格遵守无环单向锁序 `PAGE_CACHE -> DEFERRED_MMAP_UNPINS`，消除 SMP 并发排空可见性撕裂；
/// 若失效槽位解钉后不再被任何引用钉扎，在释放两把自旋锁后统一归还 Buddy 物理帧）。
fn drain_deferred_mmap_unpins() {
    if DEFERRED_MMAP_RESERVED.load(Ordering::Acquire) == 0 {
        return;
    }
    loop {
        let mut to_free = [PhysAddr::new(0); 32];
        let mut free_cnt = 0usize;
        let done = {
            let mut pc = PAGE_CACHE.lock();
            let mut q = DEFERRED_MMAP_UNPINS.lock();
            if q.len == 0 {
                return;
            }
            let take = q.len.min(32);
            for _ in 0..take {
                q.len -= 1;
                let item = q.buf[q.len];
                let key = PageKey {
                    dev_id: item.dev_id,
                    block_no: item.block_no,
                };
                if let Some(slot) = pc.index.get(&key) {
                    if item.mark_dirty && pc.entries[slot].valid {
                        pc.entries[slot].dirty = true;
                    }
                    pc.entries[slot].mmap_pinned = pc.entries[slot].mmap_pinned.saturating_sub(1);
                    if !pc.entries[slot].valid && !pc.entries[slot].is_pinned() {
                        pc.entries[slot].dirty = false;
                        let pa = pc.entries[slot].frame_pa;
                        pc.index.remove(&key);
                        pc.remove_slot_swap(slot);
                        to_free[free_cnt] = pa;
                        free_cnt += 1;
                    }
                }
            }
            DEFERRED_MMAP_RESERVED.fetch_sub(take, Ordering::Release);
            q.len == 0
        };
        for &pa in &to_free[..free_cnt] {
            let _ = buddy::dec_page_refcount_and_free(pa);
        }
        if done {
            return;
        }
    }
}

/// 供 `#PF` `UserPfOutcome::Retry` 自旋路径调用：全程非阻塞 `try_lock` 协助排空延迟解钉队列，
/// 保证在任意多核高争用下满队都能即时疏通且绝不产生锁序死锁（`#PF` 内绝不锁 `BUDDY`）。
pub fn try_drain_deferred_mmap_unpins_nonblocking() {
    if DEFERRED_MMAP_RESERVED.load(Ordering::Acquire) == 0 {
        return;
    }
    let Some(mut pc) = PAGE_CACHE.try_lock() else {
        return;
    };
    let Some(mut q) = DEFERRED_MMAP_UNPINS.try_lock() else {
        return;
    };
    let take = q.len.min(32);
    if take == 0 {
        return;
    }
    for _ in 0..take {
        q.len -= 1;
        let item = q.buf[q.len];
        let key = PageKey {
            dev_id: item.dev_id,
            block_no: item.block_no,
        };
        if let Some(slot) = pc.index.get(&key) {
            if item.mark_dirty && pc.entries[slot].valid {
                pc.entries[slot].dirty = true;
            }
            pc.entries[slot].mmap_pinned = pc.entries[slot].mmap_pinned.saturating_sub(1);
        }
    }
    DEFERRED_MMAP_RESERVED.fetch_sub(take, Ordering::Release);
}

/// 在持有 `PAGE_CACHE_IO` 的前提下，将单个脏槽位回写至底层设备（I/O 在解锁 `PAGE_CACHE` 后开中断执行）。
fn writeback_key_under_io(key: PageKey, allow_wal_pinned: bool) -> Result<bool, BlockError> {
    let (dev, frame_pa) = {
        let mut pc = PAGE_CACHE.lock();
        let Some(slot) = pc.index.get(&key) else {
            return Ok(false);
        };
        let entry = &mut pc.entries[slot];
        if !entry.valid || !entry.dirty || (entry.wal_pinned && !allow_wal_pinned) {
            return Ok(false);
        }
        entry.io_pinned += 1;
        (Arc::clone(&entry.dev), entry.frame_pa)
    };

    let io_res = write_frame_to_disk_unlocked(dev.as_ref(), key.block_no, frame_pa);

    let mut pc = PAGE_CACHE.lock();
    if let Some(slot) = pc.index.get(&key) {
        pc.entries[slot].io_pinned = pc.entries[slot].io_pinned.saturating_sub(1);
        if io_res.is_ok() && pc.entries[slot].valid {
            pc.entries[slot].dirty = false;
            pc.writebacks = pc.writebacks.saturating_add(1);
            if !dev.read_only() {
                pc.pending_flush.insert(key.dev_id, dev);
            }
        }
    }
    io_res.map(|()| true)
}

/// 在持有 `PAGE_CACHE_IO` 的前提下，淘汰一个未钉扎槽位以腾出空间并归还其 Buddy 帧（必要时先解锁写回脏页）。
/// 若所有槽位均被钉扎，则返回 `Ok(None)`（允许弹性分配新帧避免 WAL 死锁）。
fn evict_one_unpinned_under_io() -> Result<Option<PhysAddr>, BlockError> {
    drain_deferred_mmap_unpins();
    loop {
        let picked = {
            let mut pc = PAGE_CACHE.lock();
            let Some(victim) = pc.pick_unpinned_victim() else {
                return Ok(None);
            };
            let entry = &pc.entries[victim];
            if entry.valid && entry.dirty {
                (Some(entry.key), None)
            } else {
                let old_key = entry.key;
                let frame_pa = entry.frame_pa;
                pc.index.remove(&old_key);
                pc.remove_slot_swap(victim);
                pc.evictions = pc.evictions.saturating_add(1);
                (None, Some(frame_pa))
            }
        };

        if let Some(frame_pa) = picked.1 {
            return Ok(Some(frame_pa));
        }
        if let Some(dirty_key) = picked.0 {
            let _ = writeback_key_under_io(dirty_key, false)?;
            // 写回完成后再原子摘除该（现已干净且未钉扎的）槽位
            let mut pc = PAGE_CACHE.lock();
            if let Some(slot) = pc.index.get(&dirty_key)
                && !pc.entries[slot].dirty
                && !pc.entries[slot].is_pinned()
            {
                let frame_pa = pc.entries[slot].frame_pa;
                pc.index.remove(&dirty_key);
                pc.remove_slot_swap(slot);
                pc.evictions = pc.evictions.saturating_add(1);
                return Ok(Some(frame_pa));
            }
        }
    }
}

/// 在 `PAGE_CACHE_IO` 序列化且开中断（`IF=1`）环境下预分配 `PageIndex` 桶表与 `entries` 容量，
/// 彻底消除 `PAGE_CACHE` `IrqSpinLock`（`IF=0`）临界区内的堆分配。
fn ensure_backing_storage_under_io() {
    let (need_buckets, need_entries) = {
        let pc = PAGE_CACHE.lock();
        (
            !pc.index.is_initialized(),
            pc.entries.capacity() < PAGE_INDEX_CAP,
        )
    };
    if !need_buckets && !need_entries {
        return;
    }
    let new_buckets = if need_buckets {
        Some(alloc::vec![IndexBucket::empty(); PAGE_INDEX_CAP])
    } else {
        None
    };
    let new_entries = if need_entries {
        Some(Vec::with_capacity(PAGE_INDEX_CAP))
    } else {
        None
    };
    let old_entries = {
        let mut pc = PAGE_CACHE.lock();
        if let Some(buckets) = new_buckets
            && !pc.index.is_initialized()
        {
            pc.index.install_buckets(buckets);
        }
        if let Some(mut entries) = new_entries
            && pc.entries.capacity() < PAGE_INDEX_CAP
        {
            entries.extend(pc.entries.drain(..));
            Some(core::mem::replace(&mut pc.entries, entries))
        } else {
            None
        }
    };
    drop(old_entries);
}

/// 在持有 `PAGE_CACHE_IO` 的前提下，确保 `(dev_id, block_no)` 位于缓存中，并对其应用回调 `f`。
fn with_cached_block_under_io<R, F>(
    dev_id: u32,
    dev: &Arc<dyn BlockDevice>,
    block_no: u64,
    skip_disk_read: bool,
    f: F,
) -> Result<R, BlockError>
where
    F: FnOnce(&mut CacheEntry) -> R,
{
    with_cached_block_under_io_ex(dev_id, dev, block_no, skip_disk_read, false, f)
}

/// `with_cached_block_under_io` 内部实现：`user_headroom == true` 时严格通过
/// `buddy::alloc_user_frame_zeroed(KERNEL_BUDDY_HEADROOM_FRAMES)` 分配页帧，保护内核 1 MiB 物理帧余量。
fn with_cached_block_under_io_ex<R, F>(
    dev_id: u32,
    dev: &Arc<dyn BlockDevice>,
    block_no: u64,
    skip_disk_read: bool,
    user_headroom: bool,
    f: F,
) -> Result<R, BlockError>
where
    F: FnOnce(&mut CacheEntry) -> R,
{
    let key = PageKey { dev_id, block_no };

    // 1. 快速命中路径（纳秒级内存操作）；若命中失效槽位（`!entry.valid`），原地整块覆写或经堆中转缓冲重读磁盘恢复同一 `frame_pa`
    let need_reload_existing = {
        let mut pc = PAGE_CACHE.lock();
        if let Some(slot) = pc.index.get(&key) {
            if pc.entries[slot].valid {
                pc.hits = pc.hits.saturating_add(1);
                let seq = pc.next_seq();
                let entry = &mut pc.entries[slot];
                entry.last_access = seq;
                entry.referenced = true;
                return Ok(f(entry));
            }
            pc.misses = pc.misses.saturating_add(1);
            if skip_disk_read {
                let seq = pc.next_seq();
                let entry = &mut pc.entries[slot];
                entry.as_mut_slice().fill(0);
                entry.valid = true;
                entry.dirty = false;
                entry.last_access = seq;
                entry.referenced = true;
                return Ok(f(entry));
            }
            pc.entries[slot].io_pinned = pc.entries[slot].io_pinned.saturating_add(1);
            true
        } else {
            pc.misses = pc.misses.saturating_add(1);
            false
        }
    };

    if need_reload_existing {
        let mut staging = alloc::vec![0u8; BLOCK_SIZE_4K];
        let io_res = load_block_into_staging_unlocked(dev.as_ref(), block_no, &mut staging);
        let mut late_free: Option<PhysAddr> = None;
        let out = {
            let mut pc = PAGE_CACHE.lock();
            if let Some(slot) = pc.index.get(&key) {
                pc.entries[slot].io_pinned = pc.entries[slot].io_pinned.saturating_sub(1);
                match io_res {
                    Ok(()) => {
                        let seq = pc.next_seq();
                        let entry = &mut pc.entries[slot];
                        entry.as_mut_slice().copy_from_slice(&staging);
                        entry.valid = true;
                        entry.dirty = false;
                        entry.last_access = seq;
                        entry.referenced = true;
                        Ok(f(entry))
                    }
                    Err(e) => {
                        pc.entries[slot].valid = false;
                        pc.entries[slot].dirty = false;
                        if !pc.entries[slot].is_pinned() {
                            let pa = pc.entries[slot].frame_pa;
                            pc.index.remove(&key);
                            pc.remove_slot_swap(slot);
                            late_free = Some(pa);
                        }
                        Err(e)
                    }
                }
            } else {
                Err(io_res.err().unwrap_or(BlockError::IoError))
            }
        };
        if let Some(pa) = late_free {
            let _ = buddy::dec_page_refcount_and_free(pa);
        }
        return out;
    }

    // 1.5 在开中断路径完成索引桶与 entries 预分配，确保进入 IrqSpinLock 后零堆分配
    ensure_backing_storage_under_io();

    // 2. 未命中：若此前因 WAL 弹性扩容导致缓存页数超出 capacity，先循环淘汰多余未钉扎页归还 Buddy
    shrink_to_capacity_under_io()?;

    // 决定是否需要淘汰复用页帧，或直接从 Buddy 分配新页帧（均在锁外执行磁盘 I/O）
    let need_evict = {
        let pc = PAGE_CACHE.lock();
        pc.entries.len() >= pc.capacity
    };

    let frame_pa = if need_evict {
        if let Some(reused) = evict_one_unpinned_under_io()? {
            reused
        } else {
            // 全部页帧均处于 WAL / mmap 钉扎态：临时弹性分配 Buddy 页帧以防死锁（受 PAGE_INDEX_CAP/2 硬上限保护）
            let full = {
                let pc = PAGE_CACHE.lock();
                pc.entries.len() >= (PAGE_INDEX_CAP / 2)
            };
            if full {
                return Err(if user_headroom {
                    BlockError::QuotaExceeded
                } else {
                    BlockError::IoError
                });
            }
            if user_headroom {
                buddy::alloc_user_frame_zeroed(buddy::KERNEL_BUDDY_HEADROOM_FRAMES)
                    .ok_or(BlockError::QuotaExceeded)?
            } else {
                buddy::alloc_frame_zeroed().ok_or(BlockError::IoError)?
            }
        }
    } else if user_headroom {
        buddy::alloc_user_frame_zeroed(buddy::KERNEL_BUDDY_HEADROOM_FRAMES)
            .ok_or(BlockError::QuotaExceeded)?
    } else {
        buddy::alloc_frame_zeroed().ok_or(BlockError::IoError)?
    };

    if skip_disk_read {
        frame_as_mut_slice(frame_pa).fill(0);
    } else if let Err(e) = load_block_into_frame_unlocked(dev.as_ref(), block_no, frame_pa) {
        let _ = buddy::dec_page_refcount_and_free(frame_pa);
        return Err(e);
    }

    // 3. 将填充完毕的页帧登记入页缓存并执行用户读写回调（全程零堆分配，绝不 panic）
    let mut pc = PAGE_CACHE.lock();
    if pc.entries.len() + 1 >= PAGE_INDEX_CAP || pc.entries.len() >= pc.entries.capacity() {
        drop(pc);
        let _ = buddy::dec_page_refcount_and_free(frame_pa);
        return Err(BlockError::IoError);
    }
    let seq = pc.next_seq();
    let slot = pc.entries.len();
    if !pc.index.insert(key, slot) {
        drop(pc);
        let _ = buddy::dec_page_refcount_and_free(frame_pa);
        return Err(BlockError::IoError);
    }
    pc.entries.push(CacheEntry {
        key,
        dev: Arc::clone(dev),
        frame_pa,
        valid: true,
        dirty: false,
        referenced: true,
        last_access: seq,
        io_pinned: 0,
        wal_pinned: false,
        mmap_pinned: 0,
    });
    Ok(f(&mut pc.entries[slot]))
}

/// 获取当前页缓存策略。
pub fn current_policy() -> CachePolicy {
    PAGE_CACHE.lock().policy
}

/// 热切换页缓存淘汰策略（`LRU` <-> `Clock`）。
pub fn set_policy(policy: CachePolicy) {
    let mut pc = PAGE_CACHE.lock();
    pc.policy = policy;
    pc.clock_hand = 0;
}

/// 在已持有 `PAGE_CACHE_IO` 的前提下，将超出 `capacity` 的未钉扎缓存页循环淘汰并归还 Buddy。
fn shrink_to_capacity_under_io() -> Result<(), BlockError> {
    loop {
        let over = {
            let pc = PAGE_CACHE.lock();
            pc.entries.len() > pc.capacity
        };
        if !over {
            break;
        }
        match evict_one_unpinned_under_io()? {
            Some(frame_pa) => {
                let _ = buddy::dec_page_refcount_and_free(frame_pa);
            }
            None => break, // 剩余全部为 WAL / mmap 钉扎页，待提交或解钉后再收缩
        }
    }
    Ok(())
}

/// 调整页缓存最大页数容量（最小 4 页，最大 512 页），必要时解锁刷盘并归还多余 Buddy 物理帧。
#[allow(dead_code)]
pub fn set_capacity(cap: usize) -> Result<(), BlockError> {
    let _io = PAGE_CACHE_IO.lock();
    let clamped = cap.clamp(4, 512);
    {
        PAGE_CACHE.lock().capacity = clamped;
    }
    shrink_to_capacity_under_io()
}

/// 获取页缓存实时遥测快照（无阻塞短锁）。
pub fn stats() -> PageCacheStats {
    PAGE_CACHE.lock().stats()
}

/// 经由页缓存读取完整 4 KiB 块（先验边界校验）。
pub fn read_block(
    dev_id: u32,
    dev: &Arc<dyn BlockDevice>,
    block_no: u64,
    out: &mut [u8],
) -> Result<(), BlockError> {
    if out.len() != BLOCK_SIZE_4K {
        return Err(BlockError::InvalidBuffer);
    }
    let _ = validate_full_block(dev.as_ref(), block_no)?;
    let _io = PAGE_CACHE_IO.lock();
    with_cached_block_under_io(dev_id, dev, block_no, false, |entry| {
        out.copy_from_slice(entry.as_slice());
    })
}

/// 经由页缓存写入完整 4 KiB 块（标记脏页）。
pub fn write_block(
    dev_id: u32,
    dev: &Arc<dyn BlockDevice>,
    block_no: u64,
    data: &[u8],
) -> Result<(), BlockError> {
    if dev.read_only() {
        return Err(BlockError::ReadOnly);
    }
    if data.len() != BLOCK_SIZE_4K {
        return Err(BlockError::InvalidBuffer);
    }
    let _ = validate_full_block(dev.as_ref(), block_no)?;
    let _io = PAGE_CACHE_IO.lock();
    with_cached_block_under_io(dev_id, dev, block_no, true, |entry| {
        entry.as_mut_slice().copy_from_slice(data);
        entry.dirty = true;
    })
}

/// 经由页缓存写入完整 4 KiB 元数据块并施加 WAL 钉扎（事务提交前禁止淘汰或提前刷回主页）。
pub fn write_block_pinned(
    dev_id: u32,
    dev: &Arc<dyn BlockDevice>,
    block_no: u64,
    data: &[u8],
) -> Result<(), BlockError> {
    if dev.read_only() {
        return Err(BlockError::ReadOnly);
    }
    if data.len() != BLOCK_SIZE_4K {
        return Err(BlockError::InvalidBuffer);
    }
    let _ = validate_full_block(dev.as_ref(), block_no)?;
    let _io = PAGE_CACHE_IO.lock();
    with_cached_block_under_io(dev_id, dev, block_no, true, |entry| {
        entry.as_mut_slice().copy_from_slice(data);
        entry.dirty = true;
        entry.wal_pinned = true;
    })
}

/// 直接向底层块设备写入完整 4 KiB 块（专用于 JBD2 日志块严格落盘顺序），同时保持页缓存副本干净一致。
pub fn write_block_direct(
    dev_id: u32,
    dev: &Arc<dyn BlockDevice>,
    block_no: u64,
    data: &[u8],
) -> Result<(), BlockError> {
    if dev.read_only() {
        return Err(BlockError::ReadOnly);
    }
    if data.len() != BLOCK_SIZE_4K {
        return Err(BlockError::InvalidBuffer);
    }
    let lba = validate_full_block(dev.as_ref(), block_no)?;
    let _io = PAGE_CACHE_IO.lock();
    dev.write_sectors(lba, data)?;
    let mut pc = PAGE_CACHE.lock();
    pc.pending_flush.insert(dev_id, Arc::clone(dev));
    let key = PageKey { dev_id, block_no };
    if let Some(slot) = pc.index.get(&key) {
        pc.entries[slot].as_mut_slice().copy_from_slice(data);
        pc.entries[slot].valid = true;
        pc.entries[slot].dirty = false;
    }
    pc.writebacks = pc.writebacks.saturating_add(1);
    Ok(())
}

/// 显式执行底层硬件刷盘并仅在 `dev.flush()` 成功时清除 `pending_flush` 标记。
pub fn flush_device_hw(dev_id: u32, dev: &dyn BlockDevice) -> Result<(), BlockError> {
    if dev.read_only() {
        return Ok(());
    }
    let _io = PAGE_CACHE_IO.lock();
    dev.flush()?;
    PAGE_CACHE.lock().pending_flush.remove(&dev_id);
    Ok(())
}

/// 经由页缓存按任意字节偏移读取数据（先验全范围边界校验，自动跨越 4 KiB 页边界）。
pub fn read_bytes(
    dev_id: u32,
    dev: &Arc<dyn BlockDevice>,
    byte_offset: u64,
    buf: &mut [u8],
) -> Result<(), BlockError> {
    let dev_bytes = dev_byte_len(dev.as_ref())?;
    let end = byte_offset
        .checked_add(buf.len() as u64)
        .ok_or(BlockError::OutOfRange)?;
    if end > dev_bytes {
        return Err(BlockError::OutOfRange);
    }
    if buf.is_empty() {
        return Ok(());
    }

    let _io = PAGE_CACHE_IO.lock();
    let mut pos = 0usize;
    let mut cur_off = byte_offset;
    while pos < buf.len() {
        let block_no = cur_off / (BLOCK_SIZE_4K as u64);
        let in_block = (cur_off % (BLOCK_SIZE_4K as u64)) as usize;
        let to_copy = (buf.len() - pos).min(BLOCK_SIZE_4K - in_block);
        with_cached_block_under_io(dev_id, dev, block_no, false, |entry| {
            buf[pos..pos + to_copy]
                .copy_from_slice(&entry.as_slice()[in_block..in_block + to_copy]);
        })?;
        pos += to_copy;
        cur_off += to_copy as u64;
    }
    Ok(())
}

/// 经由页缓存按任意字节偏移写入数据（先验全范围边界校验，部分尾页绝不越界设备扇区）。
#[allow(dead_code)]
pub fn write_bytes(
    dev_id: u32,
    dev: &Arc<dyn BlockDevice>,
    byte_offset: u64,
    data: &[u8],
) -> Result<(), BlockError> {
    let _ = write_bytes_internal(dev_id, dev, byte_offset, data, false)?;
    Ok(())
}

/// 经由页缓存按字节偏移写入元数据并施加 WAL 钉扎，返回受影响的 4 KiB 块号列表。
pub fn write_bytes_pinned(
    dev_id: u32,
    dev: &Arc<dyn BlockDevice>,
    byte_offset: u64,
    data: &[u8],
) -> Result<Vec<u64>, BlockError> {
    write_bytes_internal(dev_id, dev, byte_offset, data, true)
}

fn write_bytes_internal(
    dev_id: u32,
    dev: &Arc<dyn BlockDevice>,
    byte_offset: u64,
    data: &[u8],
    pin_wal: bool,
) -> Result<Vec<u64>, BlockError> {
    if dev.read_only() {
        return Err(BlockError::ReadOnly);
    }
    let dev_bytes = dev_byte_len(dev.as_ref())?;
    let end = byte_offset
        .checked_add(data.len() as u64)
        .ok_or(BlockError::OutOfRange)?;
    if end > dev_bytes {
        return Err(BlockError::OutOfRange);
    }
    let mut touched = Vec::new();
    if data.is_empty() {
        return Ok(touched);
    }

    let _io = PAGE_CACHE_IO.lock();
    let mut pos = 0usize;
    let mut cur_off = byte_offset;
    while pos < data.len() {
        let block_no = cur_off / (BLOCK_SIZE_4K as u64);
        let in_block = (cur_off % (BLOCK_SIZE_4K as u64)) as usize;
        let to_copy = (data.len() - pos).min(BLOCK_SIZE_4K - in_block);
        let span_res = block_io_span(dev.as_ref(), block_no);
        let (_, valid_bytes) = match span_res {
            Ok(v) => v,
            Err(e) => {
                if pin_wal && !touched.is_empty() {
                    abort_wal_blocks_under_io(dev_id, &touched);
                }
                return Err(e);
            }
        };
        let full_overwrite = in_block == 0 && to_copy == valid_bytes;
        let res = with_cached_block_under_io(dev_id, dev, block_no, full_overwrite, |entry| {
            entry.as_mut_slice()[in_block..in_block + to_copy]
                .copy_from_slice(&data[pos..pos + to_copy]);
            entry.dirty = true;
            if pin_wal {
                entry.wal_pinned = true;
            }
        });
        if let Err(e) = res {
            if pin_wal && !touched.is_empty() {
                abort_wal_blocks_under_io(dev_id, &touched);
            }
            return Err(e);
        }
        touched.push(block_no);
        pos += to_copy;
        cur_off += to_copy as u64;
    }
    Ok(touched)
}

/// 解除指定元数据块集合的 WAL 钉扎（在 JBD2 提交落盘准备 Checkpoint 时调用），并在超容时即时收缩至 `<= capacity`。
pub fn unpin_wal_blocks(dev_id: u32, blocks: &[u64]) {
    let over_capacity = {
        let mut pc = PAGE_CACHE.lock();
        for &block_no in blocks {
            let key = PageKey { dev_id, block_no };
            if let Some(slot) = pc.index.get(&key) {
                pc.entries[slot].wal_pinned = false;
            }
        }
        pc.entries.len() > pc.capacity
    };
    if over_capacity {
        let _io = PAGE_CACHE_IO.lock();
        let _ = shrink_to_capacity_under_io();
    }
}

fn abort_wal_blocks_under_io(dev_id: u32, blocks: &[u64]) {
    if blocks.is_empty() {
        return;
    }
    drain_deferred_mmap_unpins();
    let mut frames_to_free: Vec<PhysAddr> = Vec::with_capacity(blocks.len());
    let mut to_reload: Vec<(PageKey, Arc<dyn BlockDevice>)> = Vec::with_capacity(blocks.len());
    {
        let mut pc = PAGE_CACHE.lock();
        for &block_no in blocks {
            let key = PageKey { dev_id, block_no };
            if let Some(slot) = pc.index.get(&key) {
                pc.entries[slot].wal_pinned = false;
                pc.entries[slot].dirty = false;
                if pc.entries[slot].io_pinned == 0 && pc.entries[slot].mmap_pinned == 0 {
                    let frame_pa = pc.entries[slot].frame_pa;
                    pc.index.remove(&key);
                    pc.remove_slot_swap(slot);
                    frames_to_free.push(frame_pa);
                } else if !to_reload.iter().any(|(k, _)| *k == key) {
                    pc.entries[slot].valid = false;
                    pc.entries[slot].io_pinned += 1;
                    let dev = Arc::clone(&pc.entries[slot].dev);
                    to_reload.push((key, dev));
                }
            }
        }
    }
    for pa in frames_to_free {
        let _ = buddy::dec_page_refcount_and_free(pa);
    }
    if to_reload.is_empty() {
        return;
    }
    let mut staging = alloc::vec![0u8; BLOCK_SIZE_4K];
    for (key, dev) in to_reload {
        let reload_ok =
            load_block_into_staging_unlocked(dev.as_ref(), key.block_no, &mut staging).is_ok();
        let late_free = {
            let mut pc = PAGE_CACHE.lock();
            if let Some(slot) = pc.index.get(&key) {
                pc.entries[slot].io_pinned = pc.entries[slot].io_pinned.saturating_sub(1);
                pc.entries[slot].dirty = false;
                if reload_ok {
                    pc.entries[slot].as_mut_slice().copy_from_slice(&staging);
                    pc.entries[slot].valid = true;
                    None
                } else {
                    pc.entries[slot].valid = false;
                    if !pc.entries[slot].is_pinned() {
                        let pa = pc.entries[slot].frame_pa;
                        pc.index.remove(&key);
                        pc.remove_slot_swap(slot);
                        Some(pa)
                    } else {
                        None
                    }
                }
            } else {
                None
            }
        };
        if let Some(pa) = late_free {
            let _ = buddy::dec_page_refcount_and_free(pa);
        }
    }
}

/// 事务中止或失败路径专用：在 `PAGE_CACHE_IO` 序列化下丢弃全部未提交脏元数据页（清除 `dirty` 与 `wal_pinned` 并移出缓存），
/// 迫使后续读从盘上重载干净 before-image，彻底防止通用 `vfs::sync_all()` 绕过 WAL 将未提交脏元数据写回主页。
pub fn abort_wal_blocks(dev_id: u32, blocks: &[u64]) {
    if blocks.is_empty() {
        return;
    }
    let _io = PAGE_CACHE_IO.lock();
    abort_wal_blocks_under_io(dev_id, blocks);
}

/// 清除并丢弃已释放物理块在页缓存中的脏标志与 WAL 钉扎（供 `ext4::free_block` 调用，防止已释放块被写回污染磁盘）。
/// 与 `discard_device` 一致获取 `PAGE_CACHE_IO` 串行化，确保 `free_block` 返回前不存在针对该块的在途写回竞态；
/// 若该块仍存在活跃 `io_pinned` 或 `mmap_pinned` 引用，则保留条目与脏状态，杜绝页缓存与活跃 Ring 3 PTE 脑裂。
pub fn discard_block(dev_id: u32, block_no: u64) {
    let _io = PAGE_CACHE_IO.lock();
    drain_deferred_mmap_unpins();
    let frame_to_free: Option<PhysAddr> = {
        let mut pc = PAGE_CACHE.lock();
        let key = PageKey { dev_id, block_no };
        if let Some(slot) = pc.index.get(&key) {
            pc.entries[slot].wal_pinned = false;
            if pc.entries[slot].io_pinned == 0 && pc.entries[slot].mmap_pinned == 0 {
                pc.entries[slot].dirty = false;
                let frame_pa = pc.entries[slot].frame_pa;
                pc.index.remove(&key);
                pc.remove_slot_swap(slot);
                Some(frame_pa)
            } else {
                None
            }
        } else {
            None
        }
    };
    if let Some(pa) = frame_to_free {
        let _ = buddy::dec_page_refcount_and_free(pa);
    }
}

/// 统计指定设备当前处于 `wal_pinned` 状态的页缓存条目数（供事务早退无泄漏自检使用）。
#[cfg_attr(not(feature = "qemu-test"), allow(dead_code))]
pub fn wal_pinned_count(dev_id: u32) -> usize {
    let pc = PAGE_CACHE.lock();
    pc.entries
        .iter()
        .filter(|e| e.key.dev_id == dev_id && e.wal_pinned)
        .count()
}

/// 查询指定设备物理块在页缓存中是否仍为有效脏页（供 `msync` 与 `free_block` 清除脏标志自检使用）。
pub fn is_block_dirty(dev_id: u32, block_no: u64) -> bool {
    drain_deferred_mmap_unpins();
    let pc = PAGE_CACHE.lock();
    let key = PageKey { dev_id, block_no };
    pc.index
        .get(&key)
        .is_some_and(|slot| pc.entries[slot].valid && pc.entries[slot].dirty)
}

/// 统计当前全部页缓存条目累计的 `mmap_pinned` 引用总数（自动排空延迟队列，供零泄漏遥测与自检使用）。
pub fn mmap_pinned_pages() -> usize {
    drain_deferred_mmap_unpins();
    let pc = PAGE_CACHE.lock();
    pc.entries.iter().map(|e| e.mmap_pinned as usize).sum()
}

/// 查询指定设备物理块当前的 `mmap_pinned` 引用计数（用于 `SYS_MSYNC` 检测活跃跨进程共享映射）。
pub fn block_mmap_pin_count(dev_id: u32, block_no: u64) -> u32 {
    drain_deferred_mmap_unpins();
    let pc = PAGE_CACHE.lock();
    let key = PageKey { dev_id, block_no };
    pc.index
        .get(&key)
        .map_or(0, |slot| pc.entries[slot].mmap_pinned)
}

/// 供 `SYS_MMAP_FILE` 缺页/uaccess 调入使用：在任务态开中断环境下将 `(dev_id, block_no)` 载入页缓存，
/// 受 `MAX_MMAP_PINNED_ENTRIES` 与 `KERNEL_BUDDY_HEADROOM_FRAMES` 双重保护，
/// 原子递增 `entry.mmap_pinned` 与 Buddy `PageMeta.refcount` 后返回可直接映射至 Ring 3 页表的物理帧地址。
pub fn pin_block_frame(
    dev_id: u32,
    dev: &Arc<dyn BlockDevice>,
    block_no: u64,
) -> Result<PhysAddr, BlockError> {
    let _ = validate_full_block(dev.as_ref(), block_no)?;
    let _io = PAGE_CACHE_IO.lock();
    drain_deferred_mmap_unpins();
    {
        let pc = PAGE_CACHE.lock();
        let key = PageKey { dev_id, block_no };
        let already_pinned = pc
            .index
            .get(&key)
            .is_some_and(|slot| pc.entries[slot].mmap_pinned > 0);
        if !already_pinned {
            let distinct_pinned = pc.entries.iter().filter(|e| e.mmap_pinned > 0).count();
            if distinct_pinned >= MAX_MMAP_PINNED_ENTRIES {
                return Err(BlockError::QuotaExceeded);
            }
        }
    }
    with_cached_block_under_io_ex(dev_id, dev, block_no, false, true, |entry| {
        entry.mmap_pinned = entry.mmap_pinned.saturating_add(1);
        let _ = buddy::inc_page_refcount(entry.frame_pa);
        entry.frame_pa
    })
}

/// 供 `fork()` (`AddressSpace::clone_cow`) 使用：页表克隆已通过 `vmm::clone_user_pages_cow_with_shared`
/// 递增 Buddy 引用计数，此处仅递增既有页缓存槽位的 `mmap_pinned` 钉扎计数。
pub fn inc_mmap_pin_only(dev_id: u32, block_no: u64) -> Option<PhysAddr> {
    drain_deferred_mmap_unpins();
    let mut pc = PAGE_CACHE.lock();
    let key = PageKey { dev_id, block_no };
    let slot = pc.index.get(&key)?;
    let entry = &mut pc.entries[slot];
    entry.mmap_pinned = entry.mmap_pinned.saturating_add(1);
    Some(entry.frame_pa)
}

/// 仅递减 `entry.mmap_pinned`（仅在槽位有效时允许标脏），不触碰调用方 PTE 对应的 Buddy 引用计数
/// （用于 PTE 已由 VMM 递减 Buddy refcount 的路径：`SYS_MUNMAP`、`AddressSpace::drop`、`uaccess` CoW）；
/// 若槽位已处于 `!entry.valid` 失效态且解钉后不再有任何钉扎引用，则在释放 `PAGE_CACHE` 锁后一并摘除并归还页缓存持有的 Buddy 引用。
pub fn unpin_mmap_only(dev_id: u32, block_no: u64, mark_dirty: bool) {
    drain_deferred_mmap_unpins();
    let invalid_free_pa = {
        let mut pc = PAGE_CACHE.lock();
        let key = PageKey { dev_id, block_no };
        if let Some(slot) = pc.index.get(&key) {
            if mark_dirty && pc.entries[slot].valid {
                pc.entries[slot].dirty = true;
            }
            pc.entries[slot].mmap_pinned = pc.entries[slot].mmap_pinned.saturating_sub(1);
            if !pc.entries[slot].valid && !pc.entries[slot].is_pinned() {
                pc.entries[slot].dirty = false;
                let pa = pc.entries[slot].frame_pa;
                pc.index.remove(&key);
                pc.remove_slot_swap(slot);
                Some(pa)
            } else {
                None
            }
        } else {
            None
        }
    };
    if let Some(pa) = invalid_free_pa {
        let _ = buddy::dec_page_refcount_and_free(pa);
    }
}

/// 完整回滚一次尚未写入用户 PTE 的 `pin_block_frame`（同时递减 `mmap_pinned` 与 Buddy `refcount`）；
/// 对 `!entry.valid` 槽位拒绝标脏，并在解钉后无任何钉扎时于锁外同步释放页缓存自身帧引用。
pub fn unpin_mmap_block(dev_id: u32, block_no: u64, mark_dirty: bool) {
    drain_deferred_mmap_unpins();
    let (pin_pa, evicted_invalid_pa) = {
        let mut pc = PAGE_CACHE.lock();
        let key = PageKey { dev_id, block_no };
        if let Some(slot) = pc.index.get(&key) {
            if mark_dirty && pc.entries[slot].valid {
                pc.entries[slot].dirty = true;
            }
            pc.entries[slot].mmap_pinned = pc.entries[slot].mmap_pinned.saturating_sub(1);
            let pa = pc.entries[slot].frame_pa;
            let evicted = if !pc.entries[slot].valid && !pc.entries[slot].is_pinned() {
                pc.entries[slot].dirty = false;
                pc.index.remove(&key);
                pc.remove_slot_swap(slot);
                Some(pa)
            } else {
                None
            };
            (Some(pa), evicted)
        } else {
            (None, None)
        }
    };
    if let Some(pa) = pin_pa {
        let _ = buddy::dec_page_refcount_and_free(pa);
    }
    if let Some(pa) = evicted_invalid_pa {
        let _ = buddy::dec_page_refcount_and_free(pa);
    }
}

/// 供关中断 `#PF` CoW 路径在 `try_reserve_deferred_mmap_unpin()` 成功后提交解钉：
/// 优先非阻塞直接扣减 `PAGE_CACHE`，争用时获取严格叶锁 `DEFERRED_MMAP_UNPINS.lock()` 入队，
/// 因预留守恒保证队列必有空槽，数学上彻底消除任意 SMP 争用下的 `mmap_pinned` 泄漏。
pub fn commit_deferred_mmap_unpin_from_pf(dev_id: u32, block_no: u64) {
    if let Some(mut pc) = PAGE_CACHE.try_lock() {
        let key = PageKey { dev_id, block_no };
        if let Some(slot) = pc.index.get(&key) {
            pc.entries[slot].mmap_pinned = pc.entries[slot].mmap_pinned.saturating_sub(1);
        }
        drop(pc);
        DEFERRED_MMAP_RESERVED.fetch_sub(1, Ordering::Release);
        return;
    }
    let mut q = DEFERRED_MMAP_UNPINS.lock();
    debug_assert!(q.len < DEFERRED_MMAP_UNPIN_CAP);
    if q.len < DEFERRED_MMAP_UNPIN_CAP {
        let idx = q.len;
        q.buf[idx] = DeferredMmapUnpin {
            dev_id,
            block_no,
            mark_dirty: false,
        };
        q.len += 1;
    } else {
        DEFERRED_MMAP_RESERVED.fetch_sub(1, Ordering::Release);
    }
}

/// 专供 `qemu-test` 回归自检使用：模拟 `#PF` CoW 遭遇 `PAGE_CACHE.try_lock()` 争用失败后的慢路径，
/// 原子预留 `DEFERRED_MMAP_RESERVED` 并直接推入 `DEFERRED_MMAP_UNPINS` 队列（全程不触碰 `PAGE_CACHE`）。
#[cfg(feature = "qemu-test")]
pub fn debug_enqueue_deferred_mmap_unpin_for_test(
    dev_id: u32,
    block_no: u64,
    mark_dirty: bool,
) -> bool {
    if !try_reserve_deferred_mmap_unpin() {
        return false;
    }
    let mut q = DEFERRED_MMAP_UNPINS.lock();
    if q.len < DEFERRED_MMAP_UNPIN_CAP {
        let idx = q.len;
        q.buf[idx] = DeferredMmapUnpin {
            dev_id,
            block_no,
            mark_dirty,
        };
        q.len += 1;
        true
    } else {
        DEFERRED_MMAP_RESERVED.fetch_sub(1, Ordering::Release);
        false
    }
}

/// 专供 `qemu-test` 回归自检读取 `(DEFERRED_MMAP_RESERVED, DEFERRED_MMAP_UNPINS.len)` 快照。
#[cfg(feature = "qemu-test")]
pub fn debug_deferred_mmap_unpin_counts_for_test() -> (usize, usize) {
    let q_len = DEFERRED_MMAP_UNPINS.lock().len;
    let reserved = DEFERRED_MMAP_RESERVED.load(Ordering::Acquire);
    (reserved, q_len)
}

/// 将页缓存中的有效槽位 `(dev_id, block_no)` 显式标记为脏页（供 `SYS_MSYNC` 与 `uaccess` 写入 `MAP_SHARED` 调用）；
/// 对 `!entry.valid` 的失效槽位拒绝标脏并返回 `false`。
pub fn mark_block_dirty(dev_id: u32, block_no: u64) -> bool {
    let mut pc = PAGE_CACHE.lock();
    let key = PageKey { dev_id, block_no };
    if let Some(slot) = pc.index.get(&key)
        && pc.entries[slot].valid
    {
        pc.entries[slot].dirty = true;
        true
    } else {
        false
    }
}

/// 单锁原子 `pre_flush` 预检辅助函数：先排空延迟 `mmap` 解钉队列，随后在**单次 `PAGE_CACHE.lock()` 临界区**内
/// 判断 `(dev_id, block_no)` 是否有效且已脏，或在活跃可写 `MAP_SHARED` 映射下仍被钉扎（`mmap_pinned > 0`）；
/// 若成立则当场标记 `entry.dirty = true` 并返回 `true`，彻底消除事务前 `pre_flush` 与并发 `SYS_MUNMAP` 的 TOCTOU 窗口。
pub fn mark_dirty_if_dirty_or_shared_pinned(
    dev_id: u32,
    block_no: u64,
    shared_write_active: bool,
) -> bool {
    drain_deferred_mmap_unpins();
    let mut pc = PAGE_CACHE.lock();
    let key = PageKey { dev_id, block_no };
    if let Some(slot) = pc.index.get(&key) {
        let entry = &mut pc.entries[slot];
        if entry.valid && (entry.dirty || (shared_write_active && entry.mmap_pinned > 0)) {
            entry.dirty = true;
            return true;
        }
    }
    false
}

/// 查询当前驻留于页缓存中的 `(dev_id, block_no)` 对应的真实 4 KiB 物理帧地址（供零拷贝物理帧同一性验证）。
#[cfg_attr(not(feature = "qemu-test"), allow(dead_code))]
pub fn query_block_frame_pa(dev_id: u32, block_no: u64) -> Option<PhysAddr> {
    let pc = PAGE_CACHE.lock();
    let key = PageKey { dev_id, block_no };
    pc.index.get(&key).map(|slot| pc.entries[slot].frame_pa)
}

/// 将指定块集合回写至底层设备并执行 `dev.flush()`（用于 WAL data=ordered 刷盘与 checkpoint 主页写回）。
pub fn writeback_blocks_and_flush(
    dev_id: u32,
    dev: &dyn BlockDevice,
    blocks: &[u64],
) -> Result<usize, BlockError> {
    if dev.read_only() {
        return Ok(0);
    }
    let _io = PAGE_CACHE_IO.lock();
    drain_deferred_mmap_unpins();
    let mut sorted: Vec<u64> = blocks.to_vec();
    sorted.sort_unstable();
    sorted.dedup();

    let mut flushed = 0usize;
    for blk in sorted {
        let key = PageKey {
            dev_id,
            block_no: blk,
        };
        if writeback_key_under_io(key, false)? {
            flushed += 1;
        }
    }
    dev.flush()?;
    PAGE_CACHE.lock().pending_flush.remove(&dev_id);
    Ok(flushed)
}

/// 将指定设备的全部未钉扎脏页回写到底层块设备并执行硬件刷盘（同步覆盖跨淘汰遗留的 `pending_flush`）。
pub fn sync_device(dev_id: u32, dev: &dyn BlockDevice) -> Result<usize, BlockError> {
    let _io = PAGE_CACHE_IO.lock();
    drain_deferred_mmap_unpins();
    let mut keys: Vec<PageKey> = {
        let pc = PAGE_CACHE.lock();
        pc.entries
            .iter()
            .filter(|e| e.key.dev_id == dev_id && e.valid && e.dirty && !e.wal_pinned)
            .map(|e| e.key)
            .collect()
    };
    keys.sort_unstable();

    let mut flushed = 0usize;
    for key in keys {
        if writeback_key_under_io(key, false)? {
            flushed += 1;
        }
    }

    let needs_hw_flush = !dev.read_only()
        && (flushed > 0 || PAGE_CACHE.lock().pending_flush.contains_key(&dev_id));
    if needs_hw_flush {
        dev.flush()?;
        PAGE_CACHE.lock().pending_flush.remove(&dev_id);
    }
    Ok(flushed)
}

/// 将页缓存中所有设备的未钉扎脏页回写并刷盘（含已淘汰但仍处于 `pending_flush` 状态的设备）。
pub fn sync_all() -> Result<usize, BlockError> {
    let _io = PAGE_CACHE_IO.lock();
    drain_deferred_mmap_unpins();
    let mut keys: Vec<PageKey> = {
        let pc = PAGE_CACHE.lock();
        pc.entries
            .iter()
            .filter(|e| e.valid && e.dirty && !e.wal_pinned)
            .map(|e| e.key)
            .collect()
    };
    keys.sort_unstable();

    let mut flushed = 0usize;
    for key in keys {
        if writeback_key_under_io(key, false)? {
            flushed += 1;
        }
    }

    let pending: Vec<(u32, Arc<dyn BlockDevice>)> = {
        let pc = PAGE_CACHE.lock();
        pc.pending_flush
            .iter()
            .map(|(&id, dev)| (id, Arc::clone(dev)))
            .collect()
    };
    for (dev_id, dev) in pending {
        if !dev.read_only() {
            dev.flush()?;
        }
        PAGE_CACHE.lock().pending_flush.remove(&dev_id);
    }
    Ok(flushed)
}

/// 干净失效指定设备的所有缓存页：若存在任何未刷盘脏页或钉扎页则拒绝返回 `Err(BlockError::IoError)`。
#[allow(dead_code)]
pub fn invalidate_clean_device(dev_id: u32) -> Result<(), BlockError> {
    let _io = PAGE_CACHE_IO.lock();
    drain_deferred_mmap_unpins();
    let frames_to_free: Vec<PhysAddr> = {
        let mut pc = PAGE_CACHE.lock();
        if pc
            .entries
            .iter()
            .any(|e| e.key.dev_id == dev_id && ((e.valid && e.dirty) || e.is_pinned()))
        {
            return Err(BlockError::IoError);
        }
        if pc.pending_flush.contains_key(&dev_id) {
            return Err(BlockError::IoError);
        }
        let mut frames = Vec::new();
        let mut i = 0usize;
        while i < pc.entries.len() {
            if pc.entries[i].key.dev_id == dev_id {
                let key = pc.entries[i].key;
                let frame_pa = pc.entries[i].frame_pa;
                pc.index.remove(&key);
                pc.remove_slot_swap(i);
                frames.push(frame_pa);
            } else {
                i += 1;
            }
        }
        frames
    };
    for pa in frames_to_free {
        let _ = buddy::dec_page_refcount_and_free(pa);
    }
    Ok(())
}

/// 显式丢弃指定设备的全部缓存页（含脏页与 `pending_flush`）并归还 Buddy 物理帧。
/// 仅限临时沙箱/基准设备卸载或掉电崩溃恢复演练显式调用。
pub fn discard_device(dev_id: u32) {
    let _io = PAGE_CACHE_IO.lock();
    drain_deferred_mmap_unpins();
    let frames_to_free: Vec<PhysAddr> = {
        let mut pc = PAGE_CACHE.lock();
        let mut any_pinned = false;
        let mut frames = Vec::new();
        let mut i = 0usize;
        while i < pc.entries.len() {
            if pc.entries[i].key.dev_id == dev_id {
                pc.entries[i].wal_pinned = false;
                if pc.entries[i].io_pinned == 0 && pc.entries[i].mmap_pinned == 0 {
                    pc.entries[i].dirty = false;
                    let key = pc.entries[i].key;
                    let frame_pa = pc.entries[i].frame_pa;
                    pc.index.remove(&key);
                    pc.remove_slot_swap(i);
                    frames.push(frame_pa);
                } else {
                    any_pinned = true;
                    i += 1;
                }
            } else {
                i += 1;
            }
        }
        if !any_pinned {
            pc.pending_flush.remove(&dev_id);
        }
        frames
    };
    for pa in frames_to_free {
        let _ = buddy::dec_page_refcount_and_free(pa);
    }
}

/// `LRU` vs `Clock` 对比基准结果。
#[derive(Clone, Copy, Debug)]
pub struct CacheBenchResult {
    pub cache_pages: usize,
    pub total_ops: u64,
    pub lru_hits: u64,
    pub lru_misses: u64,
    pub lru_evictions: u64,
    pub clock_hits: u64,
    pub clock_misses: u64,
    pub clock_evictions: u64,
}

/// 在完全隔离的独立 [`PageCache`] 实例与临时 RAMDisk 上执行确定性“热工作集 + 顺序冷扫描”混合负载，
/// 严格公平地对比 `LRU` 与 `Clock (Second-Chance)` 替换策略表现。
///
/// 隔离保证：
/// - `LRU` 与 `Clock` 各自从**完全空白、容量相同 (`cap = 16`)、零无关设备页面占用**的独立 `PageCache` 实例启动，
///   使用与全局页缓存完全一致的 `PageCache::pick_unpinned_victim` / `remove_slot_swap` 算法与真实 Buddy 4 KiB 物理页帧；
/// - 绝不淘汰或污染已挂载 `ext4` 的实时全局页缓存状态；
/// - 每轮结束后无论成功或出错均归还全部分配的 Buddy 物理帧，保证零页帧泄漏且 `evictions == misses - capacity`。
pub fn benchmark_lru_vs_clock() -> Result<CacheBenchResult, BlockError> {
    use crate::drivers::block::RamDisk;

    const BENCH_CAP: usize = 16;
    const TOTAL_BLOCKS: usize = 64;
    const BENCH_DEV_ID: u32 = u32::MAX;

    let bench_dev: Arc<dyn BlockDevice> = Arc::new(RamDisk::new_zeroed(
        "bench-cache",
        TOTAL_BLOCKS * BLOCK_SIZE_4K,
    ));

    let run_isolated = |policy: CachePolicy| -> Result<(u64, u64, u64), BlockError> {
        let mut pc = PageCache::new();
        pc.policy = policy;
        pc.capacity = BENCH_CAP;
        pc.index
            .install_buckets(alloc::vec![IndexBucket::empty(); PAGE_INDEX_CAP]);
        pc.entries.reserve_exact(BENCH_CAP);

        let mut buf = alloc::vec![0u8; BLOCK_SIZE_4K];
        let mut access_block = |block_no: u64| -> Result<(), BlockError> {
            let _ = validate_full_block(bench_dev.as_ref(), block_no)?;
            let key = PageKey {
                dev_id: BENCH_DEV_ID,
                block_no,
            };
            if let Some(slot) = pc.index.get(&key) {
                pc.hits = pc.hits.saturating_add(1);
                let seq = pc.next_seq();
                let entry = &mut pc.entries[slot];
                entry.last_access = seq;
                entry.referenced = true;
                buf.copy_from_slice(entry.as_slice());
                return Ok(());
            }

            pc.misses = pc.misses.saturating_add(1);
            let frame_pa = if pc.entries.len() >= pc.capacity {
                let victim = pc.pick_unpinned_victim().ok_or(BlockError::IoError)?;
                let old_key = pc.entries[victim].key;
                let pa = pc.entries[victim].frame_pa;
                pc.index.remove(&old_key);
                pc.remove_slot_swap(victim);
                pc.evictions = pc.evictions.saturating_add(1);
                pa
            } else {
                buddy::alloc_frame_zeroed().ok_or(BlockError::IoError)?
            };

            if let Err(e) = load_block_into_frame_unlocked(bench_dev.as_ref(), block_no, frame_pa) {
                let _ = buddy::dec_page_refcount_and_free(frame_pa);
                return Err(e);
            }

            let seq = pc.next_seq();
            let slot = pc.entries.len();
            pc.entries.push(CacheEntry {
                key,
                dev: Arc::clone(&bench_dev),
                frame_pa,
                valid: true,
                dirty: false,
                referenced: true,
                last_access: seq,
                io_pinned: 0,
                wal_pinned: false,
                mmap_pinned: 0,
            });
            pc.index.insert(key, slot);
            buf.copy_from_slice(pc.entries[slot].as_slice());
            Ok(())
        };

        // 确定性混合访问序列（160 ops，cap=16）：
        // 1) 初始填满 16 页 (0..16)；
        // 2) 6 轮循环：复访 8 页热工作集 (0..8) 确立精确 MRU 顺序 -> 顺序扫描 8 页冷块 (16 + round*8 .. +8) -> 再读热工作集 (0..8)。
        //    精确 LRU 淘汰最老页保留热集 0..8；1-bit Clock 无法区分刚载入 ref=1 页与近期复用热页而产生额外淘汰。
        let res = (|| -> Result<(), BlockError> {
            for b in 0..16u64 {
                access_block(b)?;
            }
            for round in 0..6u64 {
                for hot in 0..8u64 {
                    access_block(hot)?;
                }
                let cold_base = 16 + round * 8;
                for cold in cold_base..cold_base + 8 {
                    access_block(cold)?;
                }
                for hot in 0..8u64 {
                    access_block(hot)?;
                }
            }
            Ok(())
        })();

        let out = (pc.hits, pc.misses, pc.evictions);
        for entry in pc.entries.drain(..) {
            let _ = buddy::dec_page_refcount_and_free(entry.frame_pa);
        }
        pc.index.clear();

        res?;
        Ok(out)
    };

    let (lru_hits, lru_misses, lru_evictions) = run_isolated(CachePolicy::Lru)?;
    let (clock_hits, clock_misses, clock_evictions) = run_isolated(CachePolicy::Clock)?;

    Ok(CacheBenchResult {
        cache_pages: BENCH_CAP,
        total_ops: lru_hits + lru_misses,
        lru_hits,
        lru_misses,
        lru_evictions,
        clock_hits,
        clock_misses,
        clock_evictions,
    })
}
