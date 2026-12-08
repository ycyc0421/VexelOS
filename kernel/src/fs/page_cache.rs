//! Linux 风格 4 KiB 页缓存（Page Cache），支持运行时热切换 `LRU` / `Clock (Second-Chance)` 淘汰策略。
//!
//! 关键工程设计：
//! - 缓存页直接由内核 Buddy 物理页帧分配器分配 4 KiB 真实物理帧（经 HHDM 访问），
//!   淘汰或释放时精准复用或归还 Buddy，零页帧泄漏；
//! - 上界默认 128 页（512 KiB，可运行时调整），便于在交互终端与基准测试中清晰观测命中率与淘汰行为；
//! - 完整支持脏页追踪（Dirty Tracking）、淘汰时自动脏页写回（Writeback）与显式 `sync` 持久化；
//! - 暴露实时遥测计数器（`hits`, `misses`, `evictions`, `dirty_pages`, `cached_pages`, `writebacks`），
//!   供 `/proc/cacheinfo`、`cache status` 与 M4 HUD 消费。

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

use crate::drivers::block::{BLOCK_SIZE_4K, BlockDevice, BlockError, SECTORS_PER_4K};
use crate::mm::addr::PhysAddr;
use crate::mm::buddy;
use crate::sync::IrqSpinLock;

/// 默认最大缓存页数（128 页 = 512 KiB）。
pub const DEFAULT_CACHE_CAPACITY: usize = 128;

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
    /// 命中率百分比整数（0..=100），避免任何浮点指令。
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
    dirty: bool,
    referenced: bool,
    last_access: u64,
}

impl CacheEntry {
    #[inline]
    fn as_slice(&self) -> &[u8; BLOCK_SIZE_4K] {
        let ptr = self.frame_pa.to_virt().as_u64() as *const [u8; BLOCK_SIZE_4K];
        // SAFETY: `frame_pa` 为本缓存独占持有的 4 KiB Buddy 页帧且通过 HHDM 线性映射。
        unsafe { &*ptr }
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8; BLOCK_SIZE_4K] {
        let ptr = self.frame_pa.to_virt().as_u64() as *mut [u8; BLOCK_SIZE_4K];
        // SAFETY: `frame_pa` 为本缓存独占持有的 4 KiB Buddy 页帧且持有全局 `PAGE_CACHE` 互斥锁。
        unsafe { &mut *ptr }
    }
}

struct PageCache {
    policy: CachePolicy,
    capacity: usize,
    entries: Vec<CacheEntry>,
    index: BTreeMap<PageKey, usize>,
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
            index: BTreeMap::new(),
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
        self.entries.iter().filter(|e| e.dirty).count()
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

    /// 将单个缓存槽位的脏页刷回底层块设备。
    fn writeback_slot(&mut self, slot: usize) -> Result<(), BlockError> {
        if !self.entries[slot].dirty {
            return Ok(());
        }
        let key = self.entries[slot].key;
        let lba = key.block_no.saturating_mul(SECTORS_PER_4K);
        let dev = Arc::clone(&self.entries[slot].dev);
        let max_sectors = dev.sector_count().saturating_sub(lba);
        if max_sectors == 0 {
            return Err(BlockError::OutOfRange);
        }
        let secs = max_sectors.min(SECTORS_PER_4K) as usize;
        let bytes = secs * 512;
        dev.write_sectors(lba, &self.entries[slot].as_slice()[..bytes])?;
        self.entries[slot].dirty = false;
        self.writebacks = self.writebacks.saturating_add(1);
        Ok(())
    }

    /// 从底层块设备加载 4 KiB 块内容到指定物理页帧。
    fn load_block_into_frame(
        dev: &dyn BlockDevice,
        block_no: u64,
        frame_pa: PhysAddr,
    ) -> Result<(), BlockError> {
        let ptr = frame_pa.to_virt().as_u64() as *mut [u8; BLOCK_SIZE_4K];
        let buf = unsafe { &mut *ptr };
        buf.fill(0);
        let lba = block_no.saturating_mul(SECTORS_PER_4K);
        let avail = dev.sector_count().saturating_sub(lba);
        if avail == 0 {
            return Err(BlockError::OutOfRange);
        }
        let secs = avail.min(SECTORS_PER_4K) as usize;
        dev.read_sectors(lba, &mut buf[..secs * 512])
    }

    /// 选择待淘汰槽位下标（根据当前活跃策略：LRU 或 Clock）。
    fn pick_victim(&mut self) -> usize {
        assert!(!self.entries.is_empty());
        match self.policy {
            CachePolicy::Lru => {
                let mut best_idx = 0usize;
                let mut best_seq = self.entries[0].last_access;
                for (i, e) in self.entries.iter().enumerate().skip(1) {
                    if e.last_access < best_seq {
                        best_seq = e.last_access;
                        best_idx = i;
                    }
                }
                best_idx
            }
            CachePolicy::Clock => {
                let n = self.entries.len();
                if self.clock_hand >= n {
                    self.clock_hand = 0;
                }
                // 至多扫描两圈必然找到 `referenced == false` 的槽位
                for _ in 0..(n * 2 + 1) {
                    let idx = self.clock_hand;
                    self.clock_hand = (self.clock_hand + 1) % n;
                    if self.entries[idx].referenced {
                        self.entries[idx].referenced = false;
                    } else {
                        return idx;
                    }
                }
                0
            }
        }
    }

    /// 查找或加载 `(dev_id, block_no)` 对应的缓存槽位索引。
    fn get_or_load(
        &mut self,
        dev_id: u32,
        dev: &Arc<dyn BlockDevice>,
        block_no: u64,
        skip_disk_read: bool,
    ) -> Result<usize, BlockError> {
        let key = PageKey { dev_id, block_no };
        if let Some(&slot) = self.index.get(&key) {
            self.hits = self.hits.saturating_add(1);
            let seq = self.next_seq();
            self.entries[slot].last_access = seq;
            self.entries[slot].referenced = true;
            return Ok(slot);
        }

        self.misses = self.misses.saturating_add(1);

        if self.entries.len() < self.capacity {
            let frame_pa = buddy::alloc_frame_zeroed().ok_or(BlockError::IoError)?;
            if !skip_disk_read
                && let Err(e) = Self::load_block_into_frame(dev.as_ref(), block_no, frame_pa)
            {
                buddy::free_frame(frame_pa);
                return Err(e);
            }
            let seq = self.next_seq();
            let slot = self.entries.len();
            self.entries.push(CacheEntry {
                key,
                dev: Arc::clone(dev),
                frame_pa,
                dirty: false,
                referenced: true,
                last_access: seq,
            });
            self.index.insert(key, slot);
            Ok(slot)
        } else {
            // 淘汰一个槽位并原地复用其 Buddy 4 KiB 物理页帧
            let victim = self.pick_victim();
            if self.entries[victim].dirty {
                self.writeback_slot(victim)?;
            }
            let old_key = self.entries[victim].key;
            let frame_pa = self.entries[victim].frame_pa;
            self.index.remove(&old_key);
            self.evictions = self.evictions.saturating_add(1);

            if skip_disk_read {
                self.entries[victim].as_mut_slice().fill(0);
            } else if let Err(e) = Self::load_block_into_frame(dev.as_ref(), block_no, frame_pa) {
                // 加载失败时释放该帧并压缩向量保持索引一致
                buddy::free_frame(frame_pa);
                self.remove_slot_swap(victim);
                return Err(e);
            }

            let seq = self.next_seq();
            self.entries[victim].key = key;
            self.entries[victim].dev = Arc::clone(dev);
            self.entries[victim].dirty = false;
            self.entries[victim].referenced = true;
            self.entries[victim].last_access = seq;
            self.index.insert(key, victim);
            Ok(victim)
        }
    }

    /// 将 `victim` 槽位以 `swap_remove` 方式移除并修复 `index` 映射。
    fn remove_slot_swap(&mut self, slot: usize) {
        let last = self.entries.len() - 1;
        self.entries.swap_remove(slot);
        if slot < self.entries.len() && slot != last {
            let moved_key = self.entries[slot].key;
            self.index.insert(moved_key, slot);
        }
        if self.entries.is_empty() {
            self.clock_hand = 0;
        } else if self.clock_hand >= self.entries.len() {
            self.clock_hand %= self.entries.len();
        }
    }

    /// 调整最大缓存页数，必要时刷盘并释放多余 Buddy 物理页帧。
    fn set_capacity(&mut self, new_cap: usize) -> Result<(), BlockError> {
        let clamped = new_cap.clamp(4, 512);
        self.capacity = clamped;
        while self.entries.len() > self.capacity {
            let victim = self.pick_victim();
            if self.entries[victim].dirty {
                self.writeback_slot(victim)?;
            }
            let old_key = self.entries[victim].key;
            let frame_pa = self.entries[victim].frame_pa;
            self.index.remove(&old_key);
            buddy::free_frame(frame_pa);
            self.remove_slot_swap(victim);
            self.evictions = self.evictions.saturating_add(1);
        }
        Ok(())
    }

    /// 刷新指定设备的全部脏页并执行设备 `flush()`。
    fn sync_device(&mut self, dev_id: u32, dev: &dyn BlockDevice) -> Result<usize, BlockError> {
        let mut dirty_slots: Vec<(u64, usize)> = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.key.dev_id == dev_id && e.dirty)
            .map(|(idx, e)| (e.key.block_no, idx))
            .collect();
        dirty_slots.sort_unstable_by_key(|&(blk, _)| blk);
        let mut flushed = 0usize;
        for (_, slot) in dirty_slots {
            self.writeback_slot(slot)?;
            flushed += 1;
        }
        if !dev.read_only() {
            dev.flush()?;
        }
        Ok(flushed)
    }

    /// 刷新所有设备的全部脏页并逐一调用底层 `flush()`。
    fn sync_all(&mut self) -> Result<usize, BlockError> {
        let mut dirty_slots: Vec<(u32, u64, usize)> = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.dirty)
            .map(|(idx, e)| (e.key.dev_id, e.key.block_no, idx))
            .collect();
        dirty_slots.sort_unstable_by_key(|&(dev_id, blk, _)| (dev_id, blk));

        let mut flushed = 0usize;
        let mut touched_devs: Vec<(u32, Arc<dyn BlockDevice>)> = Vec::new();
        for (dev_id, _, slot) in dirty_slots {
            let dev = Arc::clone(&self.entries[slot].dev);
            self.writeback_slot(slot)?;
            flushed += 1;
            if !touched_devs.iter().any(|(id, _)| *id == dev_id) {
                touched_devs.push((dev_id, dev));
            }
        }
        for (_, dev) in touched_devs {
            if !dev.read_only() {
                dev.flush()?;
            }
        }
        Ok(flushed)
    }

    /// 废弃指定设备的所有缓存页并归还 Buddy 物理页帧（用于日志重放/基准隔离）。
    fn invalidate_device(&mut self, dev_id: u32) {
        let mut i = 0usize;
        while i < self.entries.len() {
            if self.entries[i].key.dev_id == dev_id {
                let key = self.entries[i].key;
                let frame_pa = self.entries[i].frame_pa;
                self.index.remove(&key);
                buddy::free_frame(frame_pa);
                self.remove_slot_swap(i);
            } else {
                i += 1;
            }
        }
    }
}

static PAGE_CACHE: IrqSpinLock<PageCache> = IrqSpinLock::new(PageCache::new());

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

/// 调整页缓存最大页数容量（最小 4 页，最大 512 页）。
pub fn set_capacity(cap: usize) -> Result<(), BlockError> {
    PAGE_CACHE.lock().set_capacity(cap)
}

/// 获取页缓存实时遥测快照。
pub fn stats() -> PageCacheStats {
    PAGE_CACHE.lock().stats()
}

/// 经由页缓存读取完整 4 KiB 块。
pub fn read_block(
    dev_id: u32,
    dev: &Arc<dyn BlockDevice>,
    block_no: u64,
    out: &mut [u8],
) -> Result<(), BlockError> {
    if out.len() != BLOCK_SIZE_4K {
        return Err(BlockError::InvalidBuffer);
    }
    let mut pc = PAGE_CACHE.lock();
    let slot = pc.get_or_load(dev_id, dev, block_no, false)?;
    out.copy_from_slice(pc.entries[slot].as_slice());
    Ok(())
}

/// 经由页缓存写入完整 4 KiB 块（标记脏页，不跳过缓存）。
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
    let mut pc = PAGE_CACHE.lock();
    let slot = pc.get_or_load(dev_id, dev, block_no, true)?;
    pc.entries[slot].as_mut_slice().copy_from_slice(data);
    pc.entries[slot].dirty = true;
    Ok(())
}

/// 经由页缓存按任意字节偏移读取数据（自动跨越 4 KiB 页边界）。
pub fn read_bytes(
    dev_id: u32,
    dev: &Arc<dyn BlockDevice>,
    byte_offset: u64,
    buf: &mut [u8],
) -> Result<(), BlockError> {
    let mut pos = 0usize;
    let mut cur_off = byte_offset;
    let mut pc = PAGE_CACHE.lock();
    while pos < buf.len() {
        let block_no = cur_off / (BLOCK_SIZE_4K as u64);
        let in_block = (cur_off % (BLOCK_SIZE_4K as u64)) as usize;
        let to_copy = (buf.len() - pos).min(BLOCK_SIZE_4K - in_block);
        let slot = pc.get_or_load(dev_id, dev, block_no, false)?;
        buf[pos..pos + to_copy]
            .copy_from_slice(&pc.entries[slot].as_slice()[in_block..in_block + to_copy]);
        pos += to_copy;
        cur_off += to_copy as u64;
    }
    Ok(())
}

/// 经由页缓存按任意字节偏移写入数据（支持非对齐写与跨页写，自动标记脏页）。
pub fn write_bytes(
    dev_id: u32,
    dev: &Arc<dyn BlockDevice>,
    byte_offset: u64,
    data: &[u8],
) -> Result<(), BlockError> {
    if dev.read_only() {
        return Err(BlockError::ReadOnly);
    }
    let mut pos = 0usize;
    let mut cur_off = byte_offset;
    let mut pc = PAGE_CACHE.lock();
    while pos < data.len() {
        let block_no = cur_off / (BLOCK_SIZE_4K as u64);
        let in_block = (cur_off % (BLOCK_SIZE_4K as u64)) as usize;
        let to_copy = (data.len() - pos).min(BLOCK_SIZE_4K - in_block);
        let full_overwrite = in_block == 0 && to_copy == BLOCK_SIZE_4K;
        let slot = pc.get_or_load(dev_id, dev, block_no, full_overwrite)?;
        pc.entries[slot].as_mut_slice()[in_block..in_block + to_copy]
            .copy_from_slice(&data[pos..pos + to_copy]);
        pc.entries[slot].dirty = true;
        pos += to_copy;
        cur_off += to_copy as u64;
    }
    Ok(())
}

/// 将指定设备的全部脏页回写到底层块设备并执行硬件刷盘。
pub fn sync_device(dev_id: u32, dev: &dyn BlockDevice) -> Result<usize, BlockError> {
    PAGE_CACHE.lock().sync_device(dev_id, dev)
}

/// 将页缓存中所有设备的脏页回写并刷盘。
pub fn sync_all() -> Result<usize, BlockError> {
    PAGE_CACHE.lock().sync_all()
}

/// 清空并释放指定设备在页缓存中占用的全部 Buddy 物理帧。
pub fn invalidate_device(dev_id: u32) {
    PAGE_CACHE.lock().invalidate_device(dev_id);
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

/// 在隔离临时 RAMDisk 上执行确定性热工作集 + 顺序扫描混合负载，对比 `LRU` 与 `Clock` 策略表现。
///
/// 基准结束后自动释放临时缓存页与临时设备，并无损恢复原有策略与容量。
pub fn benchmark_lru_vs_clock() -> Result<CacheBenchResult, BlockError> {
    use crate::drivers::block::{RamDisk, register_device, unregister_device};

    const BENCH_CAP: usize = 16;
    const TOTAL_BLOCKS: usize = 64;
    let saved_policy = current_policy();
    let saved_cap = stats().capacity;

    let bench_dev: Arc<dyn BlockDevice> = Arc::new(RamDisk::new_zeroed(
        "bench-cache",
        TOTAL_BLOCKS * BLOCK_SIZE_4K,
    ));
    let dev_id = register_device(Arc::clone(&bench_dev), "bench-ram", "raw");

    // 混合负载：热点工作集 (0..8) 反复访问，中间穿插冷扫描 (16..48)
    let run_workload = |policy: CachePolicy| -> Result<(u64, u64, u64), BlockError> {
        invalidate_device(dev_id);
        set_capacity(BENCH_CAP)?;
        set_policy(policy);
        let before = stats();
        let mut buf = alloc::vec![0u8; BLOCK_SIZE_4K];
        for round in 0..6u64 {
            // 热点集多次命中
            for hot in 0..8u64 {
                read_block(dev_id, &bench_dev, hot, &mut buf)?;
                read_block(dev_id, &bench_dev, hot, &mut buf)?;
            }
            // 冷数据扫描触发淘汰
            let cold_base = 16 + (round % 3) * 10;
            for cold in cold_base..cold_base + 12 {
                read_block(dev_id, &bench_dev, cold, &mut buf)?;
            }
            // 再次访问热点集验证抗污染留存
            for hot in 0..8u64 {
                read_block(dev_id, &bench_dev, hot, &mut buf)?;
            }
        }
        let after = stats();
        Ok((
            after.hits.saturating_sub(before.hits),
            after.misses.saturating_sub(before.misses),
            after.evictions.saturating_sub(before.evictions),
        ))
    };

    let lru_res = run_workload(CachePolicy::Lru);
    let clock_res = run_workload(CachePolicy::Clock);

    // 清理临时设备与缓存页并恢复原设置
    invalidate_device(dev_id);
    unregister_device(dev_id);
    let _ = set_capacity(saved_cap);
    set_policy(saved_policy);

    let (lru_hits, lru_misses, lru_evictions) = lru_res?;
    let (clock_hits, clock_misses, clock_evictions) = clock_res?;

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
