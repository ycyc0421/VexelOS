//! 不可变 InitRD ELF 只读页（`RX` / `R`）跨执行域共享物理页缓存。
//!
//! 设计边界（架构无关，无任何 `x86_64` 硬编码）：
//! - 以 [`ImagePageKey`] = `(image_generation, object_id, page_offset, permissions)` 索引有界物理帧缓存
//!   （默认上限 [`MAX_ELF_CACHE_FRAMES`] = 512 帧 = 2 MiB）；
//! - 仅接受不可变 InitRD 来源、对齐、完整覆盖 4 KiB 且权限严格为只读（`R` 或 `RX`，严禁 `W`）的整页；
//! - 缓存持有 1 份基准 Buddy `refcount`，每次映射递增 1 份进程 PTE 引用；
//!   末进程解除映射后由 [`evict_unused`] 或容量淘汰回收，保证物理帧与 SLUB 元数据 0 泄漏；
//! - 严格遵守锁序：`ELF_CACHE` 为叶级之上（仅调用 `buddy`），绝不与 `AddressSpace`、`VMM_LOCK` 或 `SCHED` 嵌套。

use alloc::vec::Vec;
use core::mem::size_of;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::mm::addr::{PAGE_SIZE_4K, PhysAddr};
use crate::mm::buddy::{self, KERNEL_BUDDY_HEADROOM_FRAMES};
use crate::sync::IrqSpinLock;

/// 有界只读 ELF 页缓存物理帧上限（512 帧 = 2 MiB）。
pub const MAX_ELF_CACHE_FRAMES: usize = 512;
/// 不可变只读 InitRD 的静态镜像代次标识。
pub const INITRD_IMAGE_GENERATION: u64 = 1;

/// 缓存页权限位（仅允许只读组合，严禁可写）。
pub const ELF_PERM_READ: u8 = 1 << 0;
pub const ELF_PERM_EXEC: u8 = 1 << 2;
const ELF_PERM_ALLOWED: u8 = ELF_PERM_READ | ELF_PERM_EXEC;

/// 不可变镜像只读页唯一键。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ImagePageKey {
    pub image_generation: u64,
    pub object_id: u64,
    pub page_offset: u64,
    pub permissions: u8,
}

#[derive(Clone, Copy)]
struct CacheEntry {
    key: ImagePageKey,
    frame_pa: PhysAddr,
    last_use: u64,
}

/// 不可变 ELF 页缓存实时遥测快照（含硬件级活跃映射计数与元数据字节数）。
#[derive(Clone, Copy, Debug, Default)]
pub struct ElfCacheStats {
    pub enabled: bool,
    pub cached_frames: usize,
    pub max_frames: usize,
    /// 当前被所有存活用户地址空间映射指向缓存帧的 PTE 总数（$\sum m_i$）。
    pub active_mappings: u64,
    /// 当前至少被 1 个存活地址空间映射的唯一缓存物理帧数。
    pub active_unique_frames: u64,
    /// 当前同时存活的共享节约帧数（$\sum_{m_i > 1} (m_i - 1) = (N-1)H$）。
    pub active_saved_frames: u64,
    pub hits: u64,
    pub misses: u64,
    #[allow(dead_code)]
    pub evictions: u64,
    /// 缓存元数据已分配堆容量字节数（`capacity * sizeof(CacheEntry)`）。
    pub meta_bytes: usize,
    /// 缓存元数据按 4 KiB 页向上取整后的占用页数。
    pub meta_pages: usize,
}

struct ElfPageCache {
    entries: Vec<CacheEntry>,
    clock: u64,
    hits: u64,
    misses: u64,
    evictions: u64,
}

impl ElfPageCache {
    const fn new() -> Self {
        Self {
            entries: Vec::new(),
            clock: 1,
            hits: 0,
            misses: 0,
            evictions: 0,
        }
    }

    #[inline]
    fn tick(&mut self) -> u64 {
        let t = self.clock;
        self.clock = self.clock.wrapping_add(1).max(1);
        t
    }

    fn find_index(&self, key: &ImagePageKey) -> Result<usize, usize> {
        self.entries.binary_search_by(|e| e.key.cmp(key))
    }

    /// 淘汰一条 LRU 条目（优先淘汰当前无存活进程映射的条目 `refcount <= 1`），返回待锁外释放的物理帧。
    fn evict_one_lru(&mut self) -> Option<PhysAddr> {
        if self.entries.is_empty() {
            return None;
        }
        let mut unmapped_victim: Option<(usize, u64)> = None;
        let mut any_victim: Option<(usize, u64)> = None;
        for (idx, ent) in self.entries.iter().enumerate() {
            let rc = buddy::page_refcount(ent.frame_pa);
            if rc <= 1
                && unmapped_victim.is_none_or(|(_, best_t)| ent.last_use < best_t)
            {
                unmapped_victim = Some((idx, ent.last_use));
            }
            if any_victim.is_none_or(|(_, best_t)| ent.last_use < best_t) {
                any_victim = Some((idx, ent.last_use));
            }
        }
        let victim_idx = unmapped_victim.or(any_victim).map(|(i, _)| i)?;
        let removed = self.entries.remove(victim_idx);
        self.evictions = self.evictions.saturating_add(1);
        Some(removed.frame_pa)
    }
}

static ELF_CACHE_ENABLED: AtomicBool = AtomicBool::new(true);
static ELF_CACHE: IrqSpinLock<ElfPageCache> = IrqSpinLock::new(ElfPageCache::new());
/// 累计成功命中只读共享页缓存次数（供快速无锁读取）。
static ELF_CACHE_HITS_FAST: AtomicU64 = AtomicU64::new(0);

/// 查询不可变 ELF 只读页共享缓存是否启用。
#[inline]
pub fn is_enabled() -> bool {
    ELF_CACHE_ENABLED.load(Ordering::Acquire)
}

/// 切换不可变 ELF 只读页共享缓存 A/B 开关。
pub fn set_enabled(enabled: bool) {
    ELF_CACHE_ENABLED.store(enabled, Ordering::Release);
}

/// 查询或加载指定不可变只读 ELF 页，返回 `(frame_pa, cache_hit)`（已为调用方 PTE 递增 `refcount`）。
///
/// 若缓存关闭、权限非严格只读、页长度非 4 KiB 或内存/元数据不足，返回 `Err(())` 以便调用方无缝降级回私有加载。
pub fn get_or_load(key: ImagePageKey, page_bytes: &[u8]) -> Result<(PhysAddr, bool), ()> {
    if !is_enabled() {
        return Err(());
    }
    if page_bytes.len() != PAGE_SIZE_4K as usize
        || key.image_generation == 0
        || key.object_id == 0
        || !key.page_offset.is_multiple_of(PAGE_SIZE_4K)
        || (key.permissions & ELF_PERM_READ) == 0
        || (key.permissions & !ELF_PERM_ALLOWED) != 0
    {
        return Err(());
    }

    // 1. 快速命中路径
    {
        let mut cache = ELF_CACHE.lock();
        if let Ok(idx) = cache.find_index(&key) {
            let now = cache.tick();
            cache.entries[idx].last_use = now;
            let pa = cache.entries[idx].frame_pa;
            let _ = buddy::inc_page_refcount(pa);
            cache.hits = cache.hits.saturating_add(1);
            ELF_CACHE_HITS_FAST.fetch_add(1, Ordering::Relaxed);
            return Ok((pa, true));
        }
    }

    // 2. 锁外分配干净物理帧并拷贝 4 KiB 只读页内容（避免持锁拷贝）
    let new_pa = buddy::alloc_user_frame_zeroed(KERNEL_BUDDY_HEADROOM_FRAMES).ok_or(())?;
    unsafe {
        core::ptr::copy_nonoverlapping(
            page_bytes.as_ptr(),
            new_pa.as_mut_ptr::<u8>(),
            PAGE_SIZE_4K as usize,
        );
    }

    // 3. 重新加锁插入（处理并发填充竞态与有界 LRU 逐出）
    let mut redundant_pa: Option<PhysAddr> = None;
    let mut evicted_pa: Option<PhysAddr> = None;
    let res = {
        let mut cache = ELF_CACHE.lock();
        if !is_enabled() {
            redundant_pa = Some(new_pa);
            Err(())
        } else if let Ok(idx) = cache.find_index(&key) {
            let now = cache.tick();
            cache.entries[idx].last_use = now;
            let pa = cache.entries[idx].frame_pa;
            let _ = buddy::inc_page_refcount(pa);
            cache.hits = cache.hits.saturating_add(1);
            ELF_CACHE_HITS_FAST.fetch_add(1, Ordering::Relaxed);
            redundant_pa = Some(new_pa);
            Ok((pa, true))
        } else {
            if cache.entries.len() >= MAX_ELF_CACHE_FRAMES {
                evicted_pa = cache.evict_one_lru();
            }
            if cache.entries.try_reserve(1).is_err() {
                redundant_pa = Some(new_pa);
                Err(())
            } else {
                let insert_pos = match cache.find_index(&key) {
                    Ok(i) | Err(i) => i,
                };
                let now = cache.tick();
                // 缓存持 1 份基准引用，再为调用方 PTE 递增 1 份引用（共 refcount == 2）
                let _ = buddy::inc_page_refcount(new_pa);
                cache.entries.insert(
                    insert_pos,
                    CacheEntry {
                        key,
                        frame_pa: new_pa,
                        last_use: now,
                    },
                );
                cache.misses = cache.misses.saturating_add(1);
                Ok((new_pa, false))
            }
        }
    };

    if let Some(pa) = redundant_pa {
        buddy::free_frame(pa);
    }
    if let Some(pa) = evicted_pa {
        let _ = buddy::dec_page_refcount_and_free(pa);
    }
    res
}

/// 逐出全部当前无存活用户进程映射（`refcount <= 1`）的只读 ELF 缓存帧，
/// 当缓存清空时同步释放底层 `Vec` 堆容量以保证 SLUB 零残留。返回本次逐出帧数。
pub fn evict_unused() -> usize {
    buddy::drain_deferred_refcount_releases();
    let mut total_evicted = 0usize;
    loop {
        let mut batch = [PhysAddr::new(0); 32];
        let mut batch_len = 0usize;
        let old_vec: Option<Vec<CacheEntry>> = {
            let mut cache = ELF_CACHE.lock();
            let mut i = 0usize;
            while i < cache.entries.len() && batch_len < batch.len() {
                if buddy::page_refcount(cache.entries[i].frame_pa) <= 1 {
                    let removed = cache.entries.remove(i);
                    batch[batch_len] = removed.frame_pa;
                    batch_len += 1;
                    cache.evictions = cache.evictions.saturating_add(1);
                } else {
                    i += 1;
                }
            }
            if cache.entries.is_empty() && cache.entries.capacity() > 0 {
                Some(core::mem::take(&mut cache.entries))
            } else {
                None
            }
        };
        drop(old_vec);
        if batch_len == 0 {
            break;
        }
        for &pa in &batch[..batch_len] {
            let _ = buddy::dec_page_refcount_and_free(pa);
        }
        total_evicted += batch_len;
    }
    total_evicted
}

/// 采集当前不可变 ELF 只读页缓存的完整实时统计（锁外 `IF=1` 安全，不嵌套 `AddressSpace`/`SCHED`）。
pub fn stats() -> ElfCacheStats {
    let cache = ELF_CACHE.lock();
    let mut active_mappings = 0u64;
    let mut active_unique_frames = 0u64;
    let mut active_saved_frames = 0u64;
    for ent in &cache.entries {
        let rc = buddy::page_refcount(ent.frame_pa) as u64;
        let mapped = rc.saturating_sub(1);
        if mapped > 0 {
            active_mappings = active_mappings.saturating_add(mapped);
            active_unique_frames = active_unique_frames.saturating_add(1);
            if mapped > 1 {
                active_saved_frames = active_saved_frames.saturating_add(mapped - 1);
            }
        }
    }
    let meta_bytes = cache.entries.capacity().saturating_mul(size_of::<CacheEntry>());
    let meta_pages = meta_bytes.div_ceil(PAGE_SIZE_4K as usize);
    ElfCacheStats {
        enabled: is_enabled(),
        cached_frames: cache.entries.len(),
        max_frames: MAX_ELF_CACHE_FRAMES,
        active_mappings,
        active_unique_frames,
        active_saved_frames,
        hits: cache.hits,
        misses: cache.misses,
        evictions: cache.evictions,
        meta_bytes,
        meta_pages,
    }
}

/// 重置命中/未命中/逐出计数（保留当前缓存条目，便于基准测试逐轮对照）。
#[allow(dead_code)]
pub fn reset_counters() {
    let mut cache = ELF_CACHE.lock();
    cache.hits = 0;
    cache.misses = 0;
    cache.evictions = 0;
    ELF_CACHE_HITS_FAST.store(0, Ordering::Release);
}
