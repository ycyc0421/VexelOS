//! Linux 风格 Buddy 物理页帧分配器（Order `0..=10`，块大小 `4 KiB..=4 MiB`）。
//!
//! 严格遵循工业级物理内存管理设计：
//! - 从 Limine `BootInfo::memory_regions()` 初始化，自动避开物理 0 号页与自身元数据表；
//! - 为物理地址空间中的每个 4 KiB 帧维护紧凑的 `PageMeta` 描述符（含 `state`、`order`、
//!   面向 M3 CoW 的 `refcount: u32`、以及复用双向链表指针供 SLUB 挂载 slab 链）；
//! - 采用侵入式双向空闲链表实现 O(1) 伙伴摘链与精确 `pfn ^ (1 << order)` 分裂/合并；
//! - 全程由 [`IrqSpinLock`] 保护，确保中断与内核主路径并发安全；
//! - 暴露 `/proc/buddyinfo` 风格统计 [`BuddyStats`] 与面向 M4 HUD 的粗粒度物理帧图快照接口。

use core::mem::size_of;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
#[cfg(feature = "qemu-test")]
use core::sync::atomic::AtomicU32;

use crate::boot::{MAX_MEMORY_REGIONS, MemoryRegion, MemoryRegionKind};
use crate::mm::addr::{PAGE_SHIFT_4K, PAGE_SIZE_4K, PhysAddr, align_down, align_up};
use crate::sync::IrqSpinLock;

/// 为内核关键路径（中断、页表回收、调度栈等）保留的最小 Buddy 物理帧安全余量（256 帧 = 1 MiB）。
pub const KERNEL_BUDDY_HEADROOM_FRAMES: usize = 256;

/// 最大伙伴阶数（`Order 10 = 1024 页 = 4 MiB`）。
pub const MAX_ORDER: usize = 10;
/// 阶数总数（`0..=10` 共 11 阶）。
pub const NUM_ORDERS: usize = MAX_ORDER + 1;
/// 2 MiB 大页对应的伙伴阶数（`Order 9 = 512 页 = 2 MiB`）。
pub const ORDER_2M: usize = 9;

/// 侵入式双向链表的空 PFN 哨兵值。
pub const PFN_NONE: u32 = u32::MAX;
/// 可由 `u32` 侵入式链无损表示的最大 PFN 槽位数（有效 PFN 严格小于 `PFN_NONE`）。
const MAX_MANAGED_PFN_SLOTS: u64 = PFN_NONE as u64;
/// 可由平坦 `PageMeta` 数组管理的物理地址上限（`(u32::MAX) * 4 KiB` ≈ 16 TiB - 4 KiB）。
const MAX_MANAGED_PHYS_END: u64 = MAX_MANAGED_PFN_SLOTS << PAGE_SHIFT_4K;
/// SLUB 空闲对象偏移哨兵值（表示该 slab 页内已无空闲对象）。
pub const SLAB_FREELIST_NONE: u16 = u16::MAX;
/// 非 SLUB 页的缓存索引哨兵值。
pub const SLAB_CACHE_NONE: u8 = u8::MAX;

/// `PageMeta::flags` 标志：该物理页帧属于可分配常规 RAM。
const PG_USABLE: u8 = 1 << 0;
/// `PageMeta::flags` 标志：敏感沙箱/Checkout 物理帧，归还 Buddy 前必须确定性清零 4096 字节（Zero-on-Free）。
const PG_ZERO_ON_FREE: u8 = 1 << 1;
/// `PageMeta::flags` 标志：该 Order-0 用户物理帧已计入某 `SandboxMemAccount` 的 VM 配额（其 `account_id` 存于 `PageMeta::prev`）。
const PG_VM_QUOTA_CHARGED: u8 = 1 << 2;

/// 敏感页帧释放确定性归零（Zero-on-Free）累计清零页数与序列化 RDTSC 周期统计。
static ZERO_ON_FREE_PAGES: AtomicU64 = AtomicU64::new(0);
static ZERO_ON_FREE_CYCLES: AtomicU64 = AtomicU64::new(0);

/// 物理页帧生命周期状态。
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageState {
    /// 保留页（固件、MMIO、0 号页、内核镜像或 `PageMeta` 表自身）。
    Reserved = 0,
    /// 空闲伙伴块的首帧（挂接于 `free_lists[order]`）。
    Free = 1,
    /// 复合块内的非首帧（属于某空闲或已分配的高阶伙伴块内部）。
    Tail = 2,
    /// 通过 Buddy 直接分配出去的块首帧。
    Allocated = 3,
    /// 被 Linux SLUB 缓存持有的 4 KiB Slab 页。
    Slab = 4,
}

/// 每物理帧元数据描述符（20 字节，类比 Linux `struct page` / `struct slab` 叠加布局）。
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct PageMeta {
    /// 侵入式双向链表前驱 PFN（`Free` 时用于 Buddy 空闲链，`Slab` 时用于 SLUB 链表）。
    pub prev: u32,
    /// 侵入式双向链表后继 PFN。
    pub next: u32,
    /// 页引用计数（就绪以支撑 M3 Copy-on-Write 写时复制）。
    pub refcount: u32,
    /// SLUB 页内首个空闲对象的字节偏移（`0..4096`，满时为 [`SLAB_FREELIST_NONE`]）。
    pub slab_freelist: u16,
    /// SLUB 页内当前活跃已分配对象数。
    pub slab_inuse: u16,
    /// 页当前状态。
    pub state: PageState,
    /// 伙伴阶数（`0..=10`）。
    pub order: u8,
    /// 所属 SLUB 缓存编号（`0..8`，非 Slab 页为 [`SLAB_CACHE_NONE`]）。
    pub slab_cache: u8,
    /// 辅助属性标志位（如 `PG_USABLE`）。
    pub flags: u8,
}

impl PageMeta {
    const fn reserved() -> Self {
        Self {
            prev: PFN_NONE,
            next: PFN_NONE,
            refcount: 0,
            slab_freelist: SLAB_FREELIST_NONE,
            slab_inuse: 0,
            state: PageState::Reserved,
            order: 0,
            slab_cache: SLAB_CACHE_NONE,
            flags: 0,
        }
    }
}

/// `/proc/buddyinfo` 风格的物理内存分配器统计快照。
#[derive(Clone, Copy, Debug, Default)]
#[cfg_attr(feature = "qemu-test", allow(dead_code))]
pub struct BuddyStats {
    /// 可供 Buddy 管理的物理帧总数（不含元数据与保留区）。
    pub total_frames: usize,
    /// 当前空闲物理帧数。
    pub free_frames: usize,
    /// 当前已分配物理帧数（含直接 Buddy 分配与 SLUB 占用）。
    pub used_frames: usize,
    /// 当前由 SLUB 持有的 4 KiB 页数。
    pub slab_frames: usize,
    /// `PageMeta` 数组占用的物理页数。
    pub metadata_frames: usize,
    /// `PageMeta` 覆盖的物理页帧号上限。
    #[allow(dead_code)]
    pub total_pfn_slots: usize,
    /// 各阶（`0..=10`）当前空闲块数量。
    pub free_blocks_by_order: [usize; NUM_ORDERS],
    /// 累计分裂次数。
    pub split_count: u64,
    /// 累计合并次数。
    pub coalesce_count: u64,
    /// 累计分配请求次数。
    pub alloc_count: u64,
    /// 累计释放请求次数。
    pub free_count: u64,
}

impl BuddyStats {
    /// 已托管物理内存总量（MiB，向下取整）。
    #[inline]
    pub const fn total_mib(&self) -> usize {
        self.total_frames / 256
    }

    /// 当前空闲物理内存（MiB，向下取整）。
    #[inline]
    pub const fn free_mib(&self) -> usize {
        self.free_frames / 256
    }

    /// 当前已用物理内存（MiB，向上取整并钳位至 `total_mib`，避免小占用误显 `0/total` 或舍入越界）。
    #[inline]
    pub const fn used_mib(&self) -> usize {
        let total = self.total_mib();
        let used = self.used_frames.div_ceil(256);
        if used > total { total } else { used }
    }
}

/// 面向 M4 HUD 的粗粒度物理帧图状态编码。
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameMapBucketState {
    Reserved = 0,
    Free = 1,
    Allocated = 2,
    Slab = 3,
}

struct BuddyAllocator {
    initialized: bool,
    meta_ptr: Option<NonNull<PageMeta>>,
    total_pfn_slots: usize,
    metadata_frames: usize,
    total_frames: usize,
    free_frames: usize,
    slab_frames: usize,
    free_lists: [u32; NUM_ORDERS],
    free_counts: [usize; NUM_ORDERS],
    split_count: u64,
    coalesce_count: u64,
    alloc_count: u64,
    free_count: u64,
    /// 启动期记录的全部非 PCI-MMIO 物理内存区间（含 Usable/Kernel/Bootloader/ACPI/Framebuffer/BadMemory 及超 Buddy 上界 RAM）。
    memmap_occupied: [(u64, u64); MAX_MEMORY_REGIONS],
    memmap_occupied_count: usize,
    /// 启动期 Limine 内存映射表被截断或 `memmap_occupied` 满载溢出标记（置位后 BAR 重叠校验强制 fail-closed）。
    memmap_truncated: bool,
}

// SAFETY: `BuddyAllocator` 仅经由全局 `IrqSpinLock` 互斥访问，内部指针指向永久有效的 HHDM 物理内存。
unsafe impl Send for BuddyAllocator {}

impl BuddyAllocator {
    const fn new() -> Self {
        Self {
            initialized: false,
            meta_ptr: None,
            total_pfn_slots: 0,
            metadata_frames: 0,
            total_frames: 0,
            free_frames: 0,
            slab_frames: 0,
            free_lists: [PFN_NONE; NUM_ORDERS],
            free_counts: [0; NUM_ORDERS],
            split_count: 0,
            coalesce_count: 0,
            alloc_count: 0,
            free_count: 0,
            memmap_occupied: [(0, 0); MAX_MEMORY_REGIONS],
            memmap_occupied_count: 0,
            memmap_truncated: false,
        }
    }

    #[inline]
    fn meta(&self, pfn: usize) -> &PageMeta {
        assert!(
            pfn < self.total_pfn_slots,
            "Buddy meta PFN {} out of range (slots={})",
            pfn,
            self.total_pfn_slots
        );
        let ptr = self.meta_ptr.expect("Buddy allocator not initialized").as_ptr();
        unsafe { &*ptr.add(pfn) }
    }

    #[inline]
    fn meta_mut(&mut self, pfn: usize) -> &mut PageMeta {
        assert!(
            pfn < self.total_pfn_slots,
            "Buddy meta_mut PFN {} out of range (slots={})",
            pfn,
            self.total_pfn_slots
        );
        let ptr = self.meta_ptr.expect("Buddy allocator not initialized").as_ptr();
        unsafe { &mut *ptr.add(pfn) }
    }

    /// 将 `(pfn, order)` 头插至 `free_lists[order]`。
    fn push_free_block(&mut self, pfn: usize, order: usize) {
        debug_assert!(order <= MAX_ORDER);
        debug_assert!(pfn.is_multiple_of(1usize << order));
        let old_head = self.free_lists[order];
        {
            let m = self.meta_mut(pfn);
            m.state = PageState::Free;
            m.order = order as u8;
            m.refcount = 0;
            m.slab_cache = SLAB_CACHE_NONE;
            m.slab_freelist = SLAB_FREELIST_NONE;
            m.slab_inuse = 0;
            m.prev = PFN_NONE;
            m.next = old_head;
        }
        if old_head != PFN_NONE {
            self.meta_mut(old_head as usize).prev = pfn as u32;
        }
        self.free_lists[order] = pfn as u32;
        self.free_counts[order] += 1;
    }

    /// 从 `free_lists[order]` 头部弹出一个空闲块。
    fn pop_free_block(&mut self, order: usize) -> Option<usize> {
        let head = self.free_lists[order];
        if head == PFN_NONE {
            return None;
        }
        let head_idx = head as usize;
        let next = self.meta(head_idx).next;
        if next != PFN_NONE {
            self.meta_mut(next as usize).prev = PFN_NONE;
        }
        self.free_lists[order] = next;
        self.free_counts[order] -= 1;

        let m = self.meta_mut(head_idx);
        m.prev = PFN_NONE;
        m.next = PFN_NONE;
        Some(head_idx)
    }

    /// O(1) 从 `free_lists[order]` 中摘除任意指定伙伴块。
    fn unlink_free_block(&mut self, pfn: usize, order: usize) {
        let prev = self.meta(pfn).prev;
        let next = self.meta(pfn).next;

        if prev != PFN_NONE {
            self.meta_mut(prev as usize).next = next;
        } else {
            debug_assert_eq!(self.free_lists[order], pfn as u32);
            self.free_lists[order] = next;
        }
        if next != PFN_NONE {
            self.meta_mut(next as usize).prev = prev;
        }

        let m = self.meta_mut(pfn);
        m.prev = PFN_NONE;
        m.next = PFN_NONE;
        self.free_counts[order] -= 1;
    }

    /// 在所有可用物理内存区间中选择可无损表示（`PFN < u32::MAX`）且净可用内存最大的平坦元数据布局，
    /// 自动规避极端物理空洞（导致 `PageMeta` 表过大或无法连续安放）与超大 PFN 截断风险。
    fn select_managed_layout(regions: &[MemoryRegion]) -> (u64, usize, u64, usize, u64) {
        let mut raw_max_usable_end: u64 = 0;
        let mut candidates = [0u64; 256];
        let mut candidate_count = 0usize;

        for region in regions {
            if region.kind != MemoryRegionKind::Usable {
                continue;
            }
            let start = align_up(region.base, PAGE_SIZE_4K).max(PAGE_SIZE_4K);
            let raw_end = align_down(region.base.saturating_add(region.length), PAGE_SIZE_4K);
            if raw_end > start && raw_end > raw_max_usable_end {
                raw_max_usable_end = raw_end;
            }
            let end = raw_end.min(MAX_MANAGED_PHYS_END);
            if end <= start {
                continue;
            }
            if !candidates[..candidate_count].contains(&end) && candidate_count < candidates.len() {
                candidates[candidate_count] = end;
                candidate_count += 1;
            }
        }

        assert!(
            candidate_count > 0,
            "No usable physical RAM found within representable PFN range"
        );

        // 按上限从高到低排序（最多 256 项，零堆分配）
        for i in 1..candidate_count {
            let key = candidates[i];
            let mut j = i;
            while j > 0 && candidates[j - 1] < key {
                candidates[j] = candidates[j - 1];
                j -= 1;
            }
            candidates[j] = key;
        }

        let mut best: Option<(u64, usize, u64, usize, u64)> = None;

        for &cap_end in &candidates[..candidate_count] {
            let slots_u64 = cap_end >> PAGE_SHIFT_4K;
            if slots_u64 == 0 || slots_u64 > MAX_MANAGED_PFN_SLOTS {
                continue;
            }
            let Some(raw_meta_bytes) = slots_u64.checked_mul(size_of::<PageMeta>() as u64) else {
                continue;
            };
            let meta_bytes = align_up(raw_meta_bytes, PAGE_SIZE_4K);
            if meta_bytes < raw_meta_bytes {
                continue;
            }

            // 计算 [PAGE_SIZE_4K, cap_end) 内的可用内存总量
            let mut usable_below_cap: u64 = 0;
            for region in regions {
                if region.kind != MemoryRegionKind::Usable {
                    continue;
                }
                let start = align_up(region.base, PAGE_SIZE_4K).max(PAGE_SIZE_4K);
                let end = align_down(region.base.saturating_add(region.length), PAGE_SIZE_4K)
                    .min(cap_end);
                if end > start {
                    usable_below_cap = usable_below_cap.saturating_add(end - start);
                }
            }

            if usable_below_cap <= meta_bytes {
                continue;
            }

            // 在 [min_base, cap_end) 内为 PageMeta 数组选址（优先 >= 1 MiB，否则 >= 4 KiB）
            let mut chosen_meta_phys: Option<u64> = None;
            for &min_base in &[0x10_0000u64, PAGE_SIZE_4K] {
                for region in regions {
                    if region.kind != MemoryRegionKind::Usable {
                        continue;
                    }
                    let start = align_up(region.base, PAGE_SIZE_4K).max(min_base);
                    let end = align_down(region.base.saturating_add(region.length), PAGE_SIZE_4K)
                        .min(cap_end);
                    if end > start && (end - start) >= meta_bytes {
                        chosen_meta_phys = Some(start);
                        break;
                    }
                }
                if chosen_meta_phys.is_some() {
                    break;
                }
            }

            let Some(meta_phys) = chosen_meta_phys else {
                continue;
            };

            let net_usable = usable_below_cap - meta_bytes;
            let meta_pages = (meta_bytes >> PAGE_SHIFT_4K) as usize;
            let slots = slots_u64 as usize;

            let is_better = match best {
                None => true,
                Some((_, _, _, _, best_net)) => net_usable > best_net,
            };
            if is_better {
                best = Some((cap_end, slots, meta_phys, meta_pages, net_usable));
            }
        }

        let (managed_end, total_pfn_slots, meta_phys, meta_pages, _) =
            best.expect("Insufficient contiguous RAM for PageMeta array");
        (
            managed_end,
            total_pfn_slots,
            meta_phys,
            meta_pages,
            raw_max_usable_end,
        )
    }

    /// 根据 Limine 完整内存映射表初始化 `PageMeta` 数组与各阶空闲链表。
    fn init(&mut self, regions: &[MemoryRegion], memmap_truncated: bool) {
        assert!(!self.initialized, "Buddy allocator already initialized");

        // 1. 选择安全可表示且规避极端物理空洞的元数据布局
        let (managed_end, total_pfn_slots, meta_phys, meta_pages, raw_max_usable_end) =
            Self::select_managed_layout(regions);
        let meta_pfn = (meta_phys >> PAGE_SHIFT_4K) as usize;
        assert!(
            meta_pfn.checked_add(meta_pages).is_some_and(|e| e <= total_pfn_slots),
            "PageMeta backing frames exceed total_pfn_slots"
        );
        if managed_end < raw_max_usable_end {
            crate::serial_println!(
                "[Buddy] Capped flat PageMeta coverage at {:#018x} (raw max usable {:#018x}) to bound metadata and u32 PFN range",
                managed_end,
                raw_max_usable_end
            );
        }

        let meta_virt = PhysAddr::new(meta_phys).as_mut_ptr::<PageMeta>();
        assert!(!meta_virt.is_null(), "PageMeta HHDM pointer is null");

        // 2. 在构造任何 `&PageMeta` / `&mut PageMeta` 引用之前，逐项经由 `ptr::write` 初始化全部槽位，
        //    彻底消除未初始化内存上枚举字段 (`PageState`) 导致的 Rust UB。
        for pfn in 0..total_pfn_slots {
            // SAFETY: `meta_virt` 指向长度至少为 `total_pfn_slots * size_of::<PageMeta>()` 字节的
            // HHDM 映射可写常规物理内存，`ptr::write` 不读取旧值。
            unsafe {
                core::ptr::write(meta_virt.add(pfn), PageMeta::reserved());
            }
        }

        self.meta_ptr = NonNull::new(meta_virt);
        self.total_pfn_slots = total_pfn_slots;
        self.metadata_frames = meta_pages;

        // 2b. 记录完整 Limine 非 PCI-MMIO 物理区间（覆盖 Usable 含超 Buddy 托管上界 RAM 与 PageMeta、
        //     BootloaderReclaimable、ExecutableAndModules、ACPI、Framebuffer 与 BadMemory），供 PCI BAR 重叠校验。
        //     若启动阶段 Limine memmap 已截断或此处数组容量满载，则置位 `memmap_truncated` 强制 fail-closed。
        self.memmap_occupied_count = 0;
        self.memmap_truncated = memmap_truncated;
        for region in regions {
            if region.length == 0 {
                continue;
            }
            let is_non_mmio_span = matches!(
                region.kind,
                MemoryRegionKind::Usable
                    | MemoryRegionKind::BootloaderReclaimable
                    | MemoryRegionKind::ExecutableAndModules
                    | MemoryRegionKind::AcpiReclaimable
                    | MemoryRegionKind::AcpiNvs
                    | MemoryRegionKind::Framebuffer
                    | MemoryRegionKind::BadMemory
            );
            if !is_non_mmio_span {
                continue;
            }
            let span_end = region.base.saturating_add(region.length);
            if span_end <= region.base {
                continue;
            }
            if self.memmap_occupied_count < MAX_MEMORY_REGIONS {
                self.memmap_occupied[self.memmap_occupied_count] = (region.base, span_end);
                self.memmap_occupied_count += 1;
            } else {
                self.memmap_truncated = true;
            }
        }
        if self.memmap_truncated {
            crate::serial_println!(
                "[Buddy][WARN] Limine memmap truncated or occupied span table saturated; PCI BAR overlap check will fail closed"
            );
        }

        // 3. 标记所有位于 `[PAGE_SIZE_4K, managed_end)` 内的 Usable 帧（排除 PFN 0 与超界帧）
        for region in regions {
            if region.kind != MemoryRegionKind::Usable {
                continue;
            }
            let start = align_up(region.base, PAGE_SIZE_4K).max(PAGE_SIZE_4K);
            let end = align_down(region.base.saturating_add(region.length), PAGE_SIZE_4K)
                .min(managed_end);
            if end <= start {
                continue;
            }
            let start_pfn = (start >> PAGE_SHIFT_4K) as usize;
            let end_pfn = (end >> PAGE_SHIFT_4K) as usize;
            for pfn in start_pfn..end_pfn {
                let m = self.meta_mut(pfn);
                m.flags = PG_USABLE;
                m.state = PageState::Tail;
            }
        }

        // 4. 排除 PageMeta 数组本身所占用的物理帧
        for pfn in meta_pfn..(meta_pfn + meta_pages) {
            *self.meta_mut(pfn) = PageMeta::reserved();
        }

        // 5. 将全部连续 PG_USABLE 区间按最大对齐 2 的幂次拆解入链
        let mut pfn = 0;
        while pfn < total_pfn_slots {
            if (self.meta(pfn).flags & PG_USABLE) == 0 {
                pfn += 1;
                continue;
            }
            let run_start = pfn;
            while pfn < total_pfn_slots && (self.meta(pfn).flags & PG_USABLE) != 0 {
                pfn += 1;
            }
            let run_end = pfn;

            let mut cur = run_start;
            while cur < run_end {
                let remaining = run_end - cur;
                let mut order = MAX_ORDER;
                while order > 0 {
                    let block_pages = 1usize << order;
                    if cur.is_multiple_of(block_pages) && block_pages <= remaining {
                        break;
                    }
                    order -= 1;
                }
                let block_pages = 1usize << order;
                self.push_free_block(cur, order);
                self.total_frames += block_pages;
                self.free_frames += block_pages;
                cur += block_pages;
            }
        }

        self.initialized = true;
    }

    /// 分配 `1 << order` 个连续且自然对齐的物理页帧。
    fn alloc_order(&mut self, order: usize) -> Option<PhysAddr> {
        if !self.initialized || order > MAX_ORDER {
            return None;
        }
        let mut k = order;
        while k <= MAX_ORDER && self.free_lists[k] == PFN_NONE {
            k += 1;
        }
        if k > MAX_ORDER {
            return None;
        }

        let pfn = self.pop_free_block(k)?;
        while k > order {
            k -= 1;
            let right_buddy = pfn + (1usize << k);
            self.push_free_block(right_buddy, k);
            self.split_count += 1;
        }

        let m = self.meta_mut(pfn);
        m.state = PageState::Allocated;
        m.order = order as u8;
        m.refcount = 1;
        m.flags = PG_USABLE;
        m.slab_cache = SLAB_CACHE_NONE;
        m.slab_freelist = SLAB_FREELIST_NONE;
        m.slab_inuse = 0;

        let pages = 1usize << order;
        self.free_frames -= pages;
        self.alloc_count += 1;

        Some(PhysAddr::new((pfn as u64) << PAGE_SHIFT_4K))
    }

    /// 归还由 Buddy 分配的 `order` 阶物理块并执行精确伙伴合并（`pfn ^ (1 << order)`）。
    fn free_order(&mut self, phys: PhysAddr, order: usize, expect_slab: bool) {
        assert!(self.initialized, "Buddy allocator not initialized");
        assert!(order <= MAX_ORDER, "Invalid buddy order");
        let block_pages = 1usize << order;
        assert!(
            phys.is_aligned((block_pages as u64) * PAGE_SIZE_4K),
            "Unaligned physical address for buddy free"
        );

        let pfn = phys.pfn();
        assert!(
            pfn < self.total_pfn_slots
                && pfn
                    .checked_add(block_pages)
                    .is_some_and(|end| end <= self.total_pfn_slots),
            "Buddy free refused: PFN {} (order={}) out of managed range",
            pfn,
            order
        );

        let meta = *self.meta(pfn);
        assert!(
            (meta.flags & PG_USABLE) != 0,
            "Buddy free refused: unmanaged/reserved frame pfn={}",
            pfn
        );
        if expect_slab {
            assert_eq!(
                order, 0,
                "Buddy slab free requires order 0 (got {})",
                order
            );
            assert_eq!(
                meta.state,
                PageState::Slab,
                "Buddy slab free on frame that is not PageState::Slab"
            );
        } else {
            assert_eq!(
                meta.state,
                PageState::Allocated,
                "Buddy free on frame that is not PageState::Allocated"
            );
        }
        assert_eq!(meta.order as usize, order, "Buddy free order mismatch");
        assert!(
            meta.refcount <= 1,
            "Buddy free refused: frame pfn={} still has active refcount={}",
            pfn,
            meta.refcount
        );

        if (meta.flags & PG_ZERO_ON_FREE) != 0 {
            let t0 = crate::arch::cpu::rdtsc_start();
            unsafe {
                core::ptr::write_bytes(
                    phys.as_mut_ptr::<u8>(),
                    0,
                    block_pages * (PAGE_SIZE_4K as usize),
                );
            }
            core::sync::atomic::compiler_fence(Ordering::SeqCst);
            let dt = crate::arch::cpu::rdtsc_end().saturating_sub(t0);
            self.meta_mut(pfn).flags &= !PG_ZERO_ON_FREE;
            ZERO_ON_FREE_PAGES.fetch_add(block_pages as u64, Ordering::AcqRel);
            ZERO_ON_FREE_CYCLES.fetch_add(dt, Ordering::AcqRel);
        }

        if meta.state == PageState::Slab {
            self.slab_frames = self.slab_frames.saturating_sub(1);
        }
        self.meta_mut(pfn).flags &= !PG_VM_QUOTA_CHARGED;

        self.free_frames += block_pages;
        self.free_count += 1;

        let mut cur_pfn = pfn;
        let mut cur_order = order;
        while cur_order < MAX_ORDER {
            let buddy_pfn = cur_pfn ^ (1usize << cur_order);
            if buddy_pfn >= self.total_pfn_slots {
                break;
            }
            let buddy = self.meta(buddy_pfn);
            if buddy.state != PageState::Free
                || buddy.order as usize != cur_order
                || (buddy.flags & PG_USABLE) == 0
            {
                break;
            }
            self.unlink_free_block(buddy_pfn, cur_order);
            self.meta_mut(buddy_pfn).state = PageState::Tail;
            self.meta_mut(cur_pfn).state = PageState::Tail;
            cur_pfn = cur_pfn.min(buddy_pfn);
            cur_order += 1;
            self.coalesce_count += 1;
        }

        self.push_free_block(cur_pfn, cur_order);
    }

    fn stats(&self) -> BuddyStats {
        BuddyStats {
            total_frames: self.total_frames,
            free_frames: self.free_frames,
            used_frames: self.total_frames.saturating_sub(self.free_frames),
            slab_frames: self.slab_frames,
            metadata_frames: self.metadata_frames,
            total_pfn_slots: self.total_pfn_slots,
            free_blocks_by_order: self.free_counts,
            split_count: self.split_count,
            coalesce_count: self.coalesce_count,
            alloc_count: self.alloc_count,
            free_count: self.free_count,
        }
    }

    /// 生成粗粒度物理帧占用地图快照（面向 M4 实时 HUD 可视化）。
    fn snapshot_frame_map(&self, out: &mut [FrameMapBucketState]) -> usize {
        if !self.initialized || out.is_empty() || self.total_pfn_slots == 0 {
            return 0;
        }
        let buckets = out.len();
        let slots = self.total_pfn_slots;
        for (i, slot) in out.iter_mut().enumerate() {
            let start_pfn = (i * slots) / buckets;
            let end_pfn = (((i + 1) * slots) / buckets).max(start_pfn + 1).min(slots);
            let mut has_slab = false;
            let mut has_alloc = false;
            let mut has_free = false;

            let mut pfn = start_pfn;
            while pfn < end_pfn {
                let m = self.meta(pfn);
                match m.state {
                    PageState::Slab => {
                        has_slab = true;
                        pfn += 1;
                    }
                    PageState::Allocated => {
                        has_alloc = true;
                        pfn += 1usize << (m.order as usize).min(MAX_ORDER);
                    }
                    PageState::Free => {
                        has_free = true;
                        pfn += 1usize << (m.order as usize).min(MAX_ORDER);
                    }
                    PageState::Tail => {
                        // 查找该 Tail 帧所属高阶伙伴块的头帧（按 2^order 对齐向上回溯），精确区分 Allocated / Free 尾块而非误标 Reserved
                        let mut resolved_end = pfn + 1;
                        for order in 1..=MAX_ORDER {
                            let step = 1usize << order;
                            let head_pfn = pfn & !(step - 1);
                            let hm = self.meta(head_pfn);
                            if hm.order as usize == order
                                && matches!(hm.state, PageState::Allocated | PageState::Free)
                            {
                                match hm.state {
                                    PageState::Allocated => has_alloc = true,
                                    PageState::Free => has_free = true,
                                    _ => {}
                                }
                                resolved_end = head_pfn + step;
                                break;
                            }
                        }
                        pfn = resolved_end.max(pfn + 1);
                    }
                    PageState::Reserved => {
                        pfn += 1;
                    }
                }
            }

            *slot = if has_slab {
                FrameMapBucketState::Slab
            } else if has_alloc {
                FrameMapBucketState::Allocated
            } else if has_free {
                FrameMapBucketState::Free
            } else {
                FrameMapBucketState::Reserved
            };
        }
        buckets
    }
}

static BUDDY: IrqSpinLock<BuddyAllocator> = IrqSpinLock::new(BuddyAllocator::new());

/// 初始化全局 Buddy 物理页帧分配器。
pub fn init(regions: &[MemoryRegion], memmap_truncated: bool) -> BuddyStats {
    let mut guard = BUDDY.lock();
    guard.init(regions, memmap_truncated);
    guard.stats()
}

/// 分配 `1 << order` 个连续物理页帧（`order` 范围 `0..=10`）。
#[inline]
pub fn alloc_order(order: usize) -> Option<PhysAddr> {
    BUDDY.lock().alloc_order(order)
}

/// 分配单个 4 KiB 物理页帧（Order 0）。
#[inline]
pub fn alloc_frame() -> Option<PhysAddr> {
    alloc_order(0)
}

/// 分配单个 4 KiB 物理页帧并将其内容全部清零（通过 HHDM）。
pub fn alloc_frame_zeroed() -> Option<PhysAddr> {
    let phys = alloc_frame()?;
    unsafe {
        core::ptr::write_bytes(phys.as_mut_ptr::<u8>(), 0, PAGE_SIZE_4K as usize);
    }
    Some(phys)
}

/// 非阻塞尝试分配单个清零 4 KiB 物理页帧（供 `#PF` 异常路径使用，避免在锁已被外层持有时死锁）。
///
/// 返回：
/// - `Ok(Some(phys))`：分配并清零成功；
/// - `Ok(None)`：物理内存耗尽；
/// - `Err(())`：Buddy 锁正在被中断前上下文持有。
pub fn try_alloc_frame_zeroed() -> Result<Option<PhysAddr>, ()> {
    let Some(mut guard) = BUDDY.try_lock() else {
        return Err(());
    };
    let phys = guard.alloc_order(0);
    drop(guard);
    if let Some(pa) = phys {
        unsafe {
            core::ptr::write_bytes(pa.as_mut_ptr::<u8>(), 0, PAGE_SIZE_4K as usize);
        }
        Ok(Some(pa))
    } else {
        Ok(None)
    }
}

/// 归还 `order` 阶物理块并尝试向上合并伙伴块。
#[inline]
pub fn free_order(phys: PhysAddr, order: usize) {
    BUDDY.lock().free_order(phys, order, false);
}

/// 归还单个 4 KiB 物理页帧（Order 0）。
#[inline]
pub fn free_frame(phys: PhysAddr) {
    free_order(phys, 0);
}

/// 非阻塞尝试归还单个 4 KiB 物理页帧（供 `#PF` 错误回滚路径使用）。
#[inline]
pub fn try_free_frame(phys: PhysAddr) -> bool {
    if let Some(mut guard) = BUDDY.try_lock() {
        guard.free_order(phys, 0, false);
        true
    } else {
        false
    }
}

/// 供 VMM 回收空页表前校验：确认 `phys` 为 Buddy 分配的单页普通帧且无多重引用。
#[inline]
pub(crate) fn is_reclaimable_page_table_frame(phys: PhysAddr) -> bool {
    if !phys.is_aligned(PAGE_SIZE_4K) {
        return false;
    }
    let guard = BUDDY.lock();
    if !guard.initialized {
        return false;
    }
    let pfn = phys.pfn();
    if pfn >= guard.total_pfn_slots {
        return false;
    }
    let m = guard.meta(pfn);
    (m.flags & PG_USABLE) != 0
        && m.state == PageState::Allocated
        && m.order == 0
        && m.slab_cache == SLAB_CACHE_NONE
        && m.refcount <= 1
}

/// 供 SLUB 专用：分配一个 4 KiB 页并将其 `PageMeta` 标记为 `PageState::Slab`。
pub(crate) fn alloc_slab_page(cache_idx: u8, freelist_head: u16) -> Option<usize> {
    let mut guard = BUDDY.lock();
    let phys = guard.alloc_order(0)?;
    let pfn = phys.pfn();
    let m = guard.meta_mut(pfn);
    m.state = PageState::Slab;
    m.order = 0;
    m.slab_cache = cache_idx;
    m.slab_freelist = freelist_head;
    m.slab_inuse = 0;
    m.prev = PFN_NONE;
    m.next = PFN_NONE;
    guard.slab_frames += 1;
    Some(pfn)
}

/// 供 SLUB 专用：将一个已清空的 4 KiB Slab 页归还给 Buddy 并参与伙伴合并。
pub(crate) fn free_slab_page(pfn: usize) {
    let phys = PhysAddr::new((pfn as u64) << PAGE_SHIFT_4K);
    BUDDY.lock().free_order(phys, 0, true);
}

/// 供 SLUB 专用：在持有 Buddy 锁时安全访问指定 PFN 的 `PageMeta`（严守 `SLUB -> BUDDY` 单向锁序）。
#[inline]
pub(crate) fn with_meta_mut<R>(pfn: usize, f: impl FnOnce(&mut PageMeta) -> R) -> R {
    let mut guard = BUDDY.lock();
    f(guard.meta_mut(pfn))
}

/// 供 SLUB 释放路径查询某物理页的 `(PageState, order, slab_cache)`。
#[inline]
pub(crate) fn inspect_page(pfn: usize) -> Option<(PageState, u8, u8)> {
    let guard = BUDDY.lock();
    if !guard.initialized || pfn >= guard.total_pfn_slots {
        return None;
    }
    let m = guard.meta(pfn);
    Some((m.state, m.order, m.slab_cache))
}

/// 读取页引用计数（为 M3 CoW 预留；运行时校验对齐、范围、归属与生命周期状态）。
#[inline]
#[allow(dead_code)]
pub fn page_refcount(phys: PhysAddr) -> u32 {
    if !phys.is_aligned(PAGE_SIZE_4K) {
        return 0;
    }
    let guard = BUDDY.lock();
    if !guard.initialized {
        return 0;
    }
    let pfn = phys.pfn();
    if pfn >= guard.total_pfn_slots {
        return 0;
    }
    let m = guard.meta(pfn);
    if (m.flags & PG_USABLE) != 0 && matches!(m.state, PageState::Allocated | PageState::Slab) {
        m.refcount
    } else {
        0
    }
}

/// 递增页引用计数并返回新值（为 M3 CoW 预留；严格运行时校验对齐、边界、归属与状态）。
#[inline]
#[allow(dead_code)]
pub fn inc_page_refcount(phys: PhysAddr) -> u32 {
    assert!(
        phys.is_aligned(PAGE_SIZE_4K),
        "inc_page_refcount: unaligned physical address"
    );
    let mut guard = BUDDY.lock();
    assert!(guard.initialized, "Buddy allocator not initialized");
    let pfn = phys.pfn();
    assert!(
        pfn < guard.total_pfn_slots,
        "inc_page_refcount: PFN {} out of managed range",
        pfn
    );
    let m = guard.meta_mut(pfn);
    assert!(
        (m.flags & PG_USABLE) != 0,
        "inc_page_refcount: unmanaged/reserved frame pfn={}",
        pfn
    );
    assert_eq!(
        m.state,
        PageState::Allocated,
        "inc_page_refcount: frame pfn={} is not PageState::Allocated",
        pfn
    );
    assert!(
        m.refcount >= 1,
        "inc_page_refcount: frame pfn={} has invalid zero refcount",
        pfn
    );
    m.refcount = m
        .refcount
        .checked_add(1)
        .expect("inc_page_refcount: refcount overflow");
    m.refcount
}

/// 递减页引用计数并返回新值（为 M3 CoW 预留；严格运行时校验对齐、边界、归属与下溢）。
#[inline]
#[allow(dead_code)]
pub fn dec_page_refcount(phys: PhysAddr) -> u32 {
    assert!(
        phys.is_aligned(PAGE_SIZE_4K),
        "dec_page_refcount: unaligned physical address"
    );
    let mut guard = BUDDY.lock();
    assert!(guard.initialized, "Buddy allocator not initialized");
    let pfn = phys.pfn();
    assert!(
        pfn < guard.total_pfn_slots,
        "dec_page_refcount: PFN {} out of managed range",
        pfn
    );
    let m = guard.meta_mut(pfn);
    assert!(
        (m.flags & PG_USABLE) != 0,
        "dec_page_refcount: unmanaged/reserved frame pfn={}",
        pfn
    );
    assert_eq!(
        m.state,
        PageState::Allocated,
        "dec_page_refcount: frame pfn={} is not PageState::Allocated",
        pfn
    );
    assert!(
        m.refcount >= 1,
        "dec_page_refcount: refcount underflow on frame pfn={}",
        pfn
    );
    m.refcount -= 1;
    m.refcount
}

/// 原子递减单页引用计数；若引用计数归零则在同一把 Buddy 锁内立即回收至 Buddy，
/// 并返回 `(remaining_refcount, freed_vm_quota_account_id)`（仅当该帧本次归零释放且曾绑定 `SandboxMemAccount` 时为 `Some(account_id)`）。
#[inline]
pub fn dec_page_refcount_and_free_tagged(phys: PhysAddr) -> (u32, Option<u32>) {
    assert!(
        phys.is_aligned(PAGE_SIZE_4K),
        "dec_page_refcount_and_free: unaligned physical address"
    );
    let mut guard = BUDDY.lock();
    assert!(guard.initialized, "Buddy allocator not initialized");
    let pfn = phys.pfn();
    assert!(
        pfn < guard.total_pfn_slots,
        "dec_page_refcount_and_free: PFN {} out of managed range",
        pfn
    );
    let m = guard.meta_mut(pfn);
    assert!(
        (m.flags & PG_USABLE) != 0,
        "dec_page_refcount_and_free: unmanaged/reserved frame pfn={}",
        pfn
    );
    assert_eq!(
        m.state,
        PageState::Allocated,
        "dec_page_refcount_and_free: frame pfn={} is not PageState::Allocated",
        pfn
    );
    assert_eq!(
        m.order, 0,
        "dec_page_refcount_and_free: frame pfn={} is not order 0",
        pfn
    );
    assert!(
        m.refcount >= 1,
        "dec_page_refcount_and_free: refcount underflow on frame pfn={}",
        pfn
    );
    m.refcount -= 1;
    let remaining = m.refcount;
    let freed_acct = if remaining == 0 {
        let acct = if (m.flags & PG_VM_QUOTA_CHARGED) != 0 {
            Some(m.prev)
        } else {
            None
        };
        guard.free_order(phys, 0, false);
        acct
    } else {
        None
    };
    (remaining, freed_acct)
}

/// 原子递减单页引用计数；若引用计数归零则在同一把 Buddy 锁内立即回收至 Buddy（用于 CoW 与地址空间销毁）。
#[inline]
#[allow(dead_code)]
pub fn dec_page_refcount_and_free(phys: PhysAddr) -> u32 {
    dec_page_refcount_and_free_tagged(phys).0
}

/// 非阻塞读取单页引用计数（供 `#PF` CoW 路径使用，锁争用返回 `Err(())`）。
#[inline]
pub fn try_page_refcount(phys: PhysAddr) -> Result<u32, ()> {
    if !phys.is_aligned(PAGE_SIZE_4K) {
        return Ok(0);
    }
    let Some(guard) = BUDDY.try_lock() else {
        return Err(());
    };
    if !guard.initialized {
        return Ok(0);
    }
    let pfn = phys.pfn();
    if pfn >= guard.total_pfn_slots {
        return Ok(0);
    }
    let m = guard.meta(pfn);
    if (m.flags & PG_USABLE) != 0 && m.state == PageState::Allocated {
        Ok(m.refcount)
    } else {
        Ok(0)
    }
}

/// 非阻塞原子递减单页引用计数并在归零时回收（供 `#PF` CoW 路径使用，锁争用返回 `Err(())`），
/// 同时返回本次归零释放帧绑定的 `SandboxMemAccount` ID（若有）。
#[inline]
pub fn try_dec_page_refcount_and_free_tagged(phys: PhysAddr) -> Result<(u32, Option<u32>), ()> {
    if !phys.is_aligned(PAGE_SIZE_4K) {
        return Ok((0, None));
    }
    let Some(mut guard) = BUDDY.try_lock() else {
        return Err(());
    };
    if !guard.initialized {
        return Ok((0, None));
    }
    let pfn = phys.pfn();
    if pfn >= guard.total_pfn_slots {
        return Ok((0, None));
    }
    let m = guard.meta_mut(pfn);
    if (m.flags & PG_USABLE) == 0 || m.state != PageState::Allocated || m.order != 0 || m.refcount == 0 {
        return Ok((0, None));
    }
    m.refcount -= 1;
    let remaining = m.refcount;
    let freed_acct = if remaining == 0 {
        let acct = if (m.flags & PG_VM_QUOTA_CHARGED) != 0 {
            Some(m.prev)
        } else {
            None
        };
        guard.free_order(phys, 0, false);
        acct
    } else {
        None
    };
    Ok((remaining, freed_acct))
}

/// 为指定沙箱配额账本分配单个清零 4 KiB 用户物理帧（可选打上 `PG_ZERO_ON_FREE`），
/// 在同一把 Buddy 锁内原子写入 `PG_VM_QUOTA_CHARGED` 与 `account_id`，将配额释放严格绑定到帧实际归零释放。
pub fn alloc_user_frame_for_account(
    headroom_frames: usize,
    sensitive: bool,
    account_id: u32,
) -> Option<PhysAddr> {
    let phys = {
        let mut guard = BUDDY.lock();
        if !guard.initialized || guard.free_frames <= headroom_frames {
            return None;
        }
        let pa = guard.alloc_order(0)?;
        let m = guard.meta_mut(pa.pfn());
        if sensitive {
            m.flags |= PG_ZERO_ON_FREE;
        }
        if account_id != 0 && account_id != PFN_NONE {
            m.flags |= PG_VM_QUOTA_CHARGED;
            m.prev = account_id;
        }
        pa
    };
    unsafe {
        core::ptr::write_bytes(phys.as_mut_ptr::<u8>(), 0, PAGE_SIZE_4K as usize);
    }
    Some(phys)
}

/// 非阻塞为指定沙箱配额账本分配单个清零 4 KiB 用户物理帧（供 `#PF` 按需/CoW 路径使用）。
pub fn try_alloc_user_frame_for_account(
    headroom_frames: usize,
    sensitive: bool,
    account_id: u32,
) -> Result<Option<PhysAddr>, ()> {
    let Some(mut guard) = BUDDY.try_lock() else {
        return Err(());
    };
    if !guard.initialized || guard.free_frames <= headroom_frames {
        return Ok(None);
    }
    let phys = guard.alloc_order(0);
    if let Some(pa) = phys {
        let m = guard.meta_mut(pa.pfn());
        if sensitive {
            m.flags |= PG_ZERO_ON_FREE;
        }
        if account_id != 0 && account_id != PFN_NONE {
            m.flags |= PG_VM_QUOTA_CHARGED;
            m.prev = account_id;
        }
    }
    drop(guard);
    if let Some(pa) = phys {
        unsafe {
            core::ptr::write_bytes(pa.as_mut_ptr::<u8>(), 0, PAGE_SIZE_4K as usize);
        }
        Ok(Some(pa))
    } else {
        Ok(None)
    }
}

/// 校验指定 4 KiB 帧是否归属 `account_id` 的独占已计费用户帧（`refcount == 1 && PG_VM_QUOTA_CHARGED && prev == account_id`）。
#[inline]
pub fn is_exclusive_account_frame(phys: PhysAddr, account_id: u32) -> bool {
    if !phys.is_aligned(PAGE_SIZE_4K) || account_id == 0 || account_id == PFN_NONE {
        return false;
    }
    let guard = BUDDY.lock();
    if !guard.initialized {
        return false;
    }
    let pfn = phys.pfn();
    if pfn >= guard.total_pfn_slots {
        return false;
    }
    let m = guard.meta(pfn);
    (m.flags & PG_USABLE) != 0
        && m.state == PageState::Allocated
        && m.order == 0
        && m.refcount == 1
        && (m.flags & PG_VM_QUOTA_CHARGED) != 0
        && m.prev == account_id
}

/// 将独占已计费用户帧（`refcount == 1 && PG_VM_QUOTA_CHARGED && prev == old_account_id`）的配额归属
/// 原子重标为 `new_account_id`（供 `AddressSpace::adopt_mem_account` 迁移两级层级账本使用）。
#[inline]
pub fn relabel_exclusive_account_frame(
    phys: PhysAddr,
    old_account_id: u32,
    new_account_id: u32,
) -> bool {
    if !phys.is_aligned(PAGE_SIZE_4K)
        || old_account_id == 0
        || old_account_id == PFN_NONE
        || new_account_id == 0
        || new_account_id == PFN_NONE
    {
        return false;
    }
    let mut guard = BUDDY.lock();
    if !guard.initialized {
        return false;
    }
    let pfn = phys.pfn();
    if pfn >= guard.total_pfn_slots {
        return false;
    }
    let m = guard.meta_mut(pfn);
    if (m.flags & PG_USABLE) != 0
        && m.state == PageState::Allocated
        && m.order == 0
        && m.refcount == 1
        && (m.flags & PG_VM_QUOTA_CHARGED) != 0
        && m.prev == old_account_id
    {
        m.prev = new_account_id;
        true
    } else {
        false
    }
}

/// 为用户态页分配单个清零 4 KiB 物理帧，严格保留至少 `headroom_frames` 个 Buddy 内核余量帧。
pub fn alloc_user_frame_zeroed(headroom_frames: usize) -> Option<PhysAddr> {
    let phys = {
        let mut guard = BUDDY.lock();
        if !guard.initialized || guard.free_frames <= headroom_frames {
            return None;
        }
        guard.alloc_order(0)?
    };
    unsafe {
        core::ptr::write_bytes(phys.as_mut_ptr::<u8>(), 0, PAGE_SIZE_4K as usize);
    }
    Some(phys)
}

/// 非阻塞尝试为用户态分配单个清零 4 KiB 物理帧（供 `#PF` 使用），严格保留 `headroom_frames` 内核余量。
pub fn try_alloc_user_frame_zeroed(headroom_frames: usize) -> Result<Option<PhysAddr>, ()> {
    let Some(mut guard) = BUDDY.try_lock() else {
        return Err(());
    };
    if !guard.initialized || guard.free_frames <= headroom_frames {
        return Ok(None);
    }
    let phys = guard.alloc_order(0);
    drop(guard);
    if let Some(pa) = phys {
        unsafe {
            core::ptr::write_bytes(pa.as_mut_ptr::<u8>(), 0, PAGE_SIZE_4K as usize);
        }
        Ok(Some(pa))
    } else {
        Ok(None)
    }
}

/// `#PF` CoW / 按需调页路径遇到 Buddy 锁争用而延迟归还引用的 512 槽预留队列（严格单原子预留守恒，零丢页）。
const DEFERRED_REF_SLOTS: usize = 512;

struct DeferredRefQueue {
    buf: [u64; DEFERRED_REF_SLOTS],
    len: usize,
}

impl DeferredRefQueue {
    const fn new() -> Self {
        Self {
            buf: [0; DEFERRED_REF_SLOTS],
            len: 0,
        }
    }
}

static DEFERRED_REF_RELEASES: IrqSpinLock<DeferredRefQueue> =
    IrqSpinLock::new(DeferredRefQueue::new());
/// 已预留与已入队的延迟物理帧释放槽位总数（严格满足 `q.len + active_reservations == DEFERRED_REF_RESERVED <= DEFERRED_REF_SLOTS`）。
static DEFERRED_REF_RESERVED: AtomicUsize = AtomicUsize::new(0);

/// P1-2 仅放行持有者显式排空及配额慢路径。调度恢复时 reap 也会使用持有者的 TID。
#[cfg(feature = "qemu-test")]
static TEST_DEFERRED_REF_DRAIN_OWNER: AtomicU32 = AtomicU32::new(0);
#[cfg(feature = "qemu-test")]
static TEST_DEFERRED_REF_DRAIN_IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

#[cfg(feature = "qemu-test")]
#[must_use]
pub struct DeferredRefDrainPauseGuard {
    _private: (),
}

#[cfg(feature = "qemu-test")]
impl DeferredRefDrainPauseGuard {
    pub fn new() -> Self {
        let tid = crate::sched::current_tid_lockfree();
        assert_ne!(tid, 0, "P1-2 requires task context");
        TEST_DEFERRED_REF_DRAIN_OWNER
            .compare_exchange(0, tid, Ordering::SeqCst, Ordering::SeqCst)
            .expect("P1-2 nested deferred drain guard");
        let guard = Self { _private: () };
        Self::wait_until(|| TEST_DEFERRED_REF_DRAIN_IN_FLIGHT.load(Ordering::SeqCst) == 0);
        guard.drain();
        guard
    }

    fn wait_until(mut ready: impl FnMut() -> bool) {
        for _ in 0..1000 {
            if ready() {
                return;
            }
            crate::arch::smp::poll_pending_tlb_shootdown();
            crate::sched::sleep_ticks(1);
        }
        assert!(ready(), "P1-2 deferred drain timed out");
    }

    pub fn drain(&self) {
        // 两级出队后仍可能在锁外退费，等待 reserved 全部归零。
        Self::wait_until(|| self.try_drain());
    }

    pub fn try_drain(&self) -> bool {
        drain_deferred_for_quota();
        !has_pending_deferred_ref_releases()
            && !crate::mm::address_space::SandboxMemAccount::has_pending_deferred_vm_refunds()
    }

    pub fn queued(&self) -> usize {
        DEFERRED_REF_RELEASES.lock().len
    }
}

#[cfg(feature = "qemu-test")]
impl Drop for DeferredRefDrainPauseGuard {
    fn drop(&mut self) {
        TEST_DEFERRED_REF_DRAIN_OWNER.store(0, Ordering::SeqCst);
    }
}

/// 查询当前是否存在待排空或正由 `#PF` 预留提交的第一级延迟物理帧释放项。
#[inline]
pub fn has_pending_deferred_ref_releases() -> bool {
    DEFERRED_REF_RESERVED.load(Ordering::Acquire) > 0
}

/// 供 `#PF` 在修改 PTE 前原子预留 1 个延迟帧释放槽位（队列满返回 `false`，由调用方返回 `Retry` 协助排空）。
pub fn try_reserve_deferred_ref_release() -> bool {
    DEFERRED_REF_RESERVED
        .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
            (cur < DEFERRED_REF_SLOTS).then_some(cur + 1)
        })
        .is_ok()
}

/// `#PF` 未用到先前预留的延迟帧释放槽位（如直接释放成功或中途回滚）时归还预留计数。
pub fn cancel_deferred_ref_release_reservation() {
    let prev = DEFERRED_REF_RESERVED.fetch_sub(1, Ordering::AcqRel);
    debug_assert!(prev > 0);
}

/// 在已持有 1 个预留槽位的前提下，将因 `#PF` 锁争用未能立即递减引用的物理帧提交入队（必有空槽，100% 无丢弃）。
pub fn commit_deferred_ref_release_from_pf(phys: PhysAddr) {
    let raw = phys.as_u64() & !1;
    if raw == 0 {
        cancel_deferred_ref_release_reservation();
        return;
    }
    let mut q = DEFERRED_REF_RELEASES.lock();
    debug_assert!(q.len < DEFERRED_REF_SLOTS);
    if q.len < DEFERRED_REF_SLOTS {
        let idx = q.len;
        q.buf[idx] = raw;
        q.len += 1;
    } else {
        DEFERRED_REF_RESERVED.fetch_sub(1, Ordering::Release);
    }
}

/// 在已持有 1 个预留槽位的前提下，将未绑定额外配额的回滚物理帧（`bit 0 = 1` 标记跳过配额退还）提交入队。
pub fn commit_deferred_frame_free_untagged_from_pf(phys: PhysAddr) {
    let raw = phys.as_u64();
    if raw == 0 || !phys.is_aligned(PAGE_SIZE_4K) {
        cancel_deferred_ref_release_reservation();
        return;
    }
    let tagged = raw | 1;
    let mut q = DEFERRED_REF_RELEASES.lock();
    debug_assert!(q.len < DEFERRED_REF_SLOTS);
    if q.len < DEFERRED_REF_SLOTS {
        let idx = q.len;
        q.buf[idx] = tagged;
        q.len += 1;
    } else {
        DEFERRED_REF_RESERVED.fetch_sub(1, Ordering::Release);
    }
}

struct LocalIrqGuard;

impl LocalIrqGuard {
    #[inline]
    fn new() -> Self {
        crate::sync::irq_disable_push();
        Self
    }
}

impl Drop for LocalIrqGuard {
    #[inline]
    fn drop(&mut self) {
        crate::sync::irq_disable_pop();
    }
}

/// 供 `#PF` `UserPfOutcome::Retry` 路径非阻塞协助排空延迟帧释放队列，杜绝极端多核争用下满队停滞。
#[inline]
pub fn try_drain_deferred_ref_releases_nonblocking() {
    if DEFERRED_REF_RESERVED.load(Ordering::Acquire) != 0 {
        try_drain_deferred_ref_releases_slow();
    }
}

#[inline(never)]
fn try_drain_deferred_ref_releases_slow() {
    let irq_guard = LocalIrqGuard::new();
    let Some(mut guard) = BUDDY.try_lock() else {
        return;
    };
    if !guard.initialized {
        return;
    }
    let mut batch = [0u64; 16];
    let count = {
        let Some(mut q) = DEFERRED_REF_RELEASES.try_lock() else {
            return;
        };
        let mut taken = 0usize;
        while taken < batch.len() && q.len > 0 {
            let cand = q.buf[q.len - 1];
            let skip_quota = (cand & 1) != 0;
            if !skip_quota
                && !crate::mm::address_space::SandboxMemAccount::try_reserve_deferred_vm_refund()
            {
                break;
            }
            q.len -= 1;
            batch[taken] = cand;
            taken += 1;
        }
        if taken == 0 {
            return;
        }
        taken
    };

    let mut refunds = [0u32; 16];
    for i in 0..count {
        let raw = batch[i];
        let skip_quota = (raw & 1) != 0;
        let pa = PhysAddr::new(raw & !1);
        if pa.is_aligned(PAGE_SIZE_4K) {
            let pfn = pa.pfn();
            if pfn < guard.total_pfn_slots {
                let m = guard.meta_mut(pfn);
                if (m.flags & PG_USABLE) != 0
                    && m.state == PageState::Allocated
                    && m.order == 0
                    && m.refcount > 0
                {
                    m.refcount -= 1;
                    if m.refcount == 0 {
                        let acct = if !skip_quota && (m.flags & PG_VM_QUOTA_CHARGED) != 0 {
                            m.prev
                        } else {
                            0
                        };
                        guard.free_order(pa, 0, false);
                        refunds[i] = acct;
                    }
                }
            }
        }
    }
    drop(guard);

    for i in 0..count {
        let skip_quota = (batch[i] & 1) != 0;
        if skip_quota {
            continue;
        }
        let acct_id = refunds[i];
        if acct_id != 0 && acct_id != PFN_NONE {
            if crate::mm::address_space::SandboxMemAccount::try_release_vm_by_id(acct_id, 1) {
                crate::mm::address_space::SandboxMemAccount::cancel_deferred_vm_refund_reservation();
            } else {
                crate::mm::address_space::SandboxMemAccount::commit_deferred_vm_refund_from_pf(
                    acct_id, 1,
                );
            }
        } else {
            crate::mm::address_space::SandboxMemAccount::cancel_deferred_vm_refund_reservation();
        }
    }
    DEFERRED_REF_RESERVED.fetch_sub(count, Ordering::Release);
    drop(irq_guard);
}

/// 在任务上下文中按严格无环单向锁序 `BUDDY -> DEFERRED_REF_RELEASES` 原子排空所有延迟的 CoW 页引用递减请求
/// 与跨核延迟账本退费缓冲，消除 `reap_idle_nonblocking` 与前台零泄漏快照并发排空时的 SMP 可见性撕裂，
/// 并严格保持 `DEFERRED_REF_RESERVED > 0` 直至锁外 `release_vm_by_id` 全部落地。
#[inline]
pub fn drain_deferred_refcount_releases() {
    #[cfg(feature = "qemu-test")]
    if TEST_DEFERRED_REF_DRAIN_OWNER.load(Ordering::SeqCst) != 0 {
        return;
    }
    if DEFERRED_REF_RESERVED.load(Ordering::Acquire) > 0 {
        #[cfg(feature = "qemu-test")]
        drain_deferred_refcount_releases_slow(false);
        #[cfg(not(feature = "qemu-test"))]
        drain_deferred_refcount_releases_slow();
    }
    crate::mm::address_space::SandboxMemAccount::drain_deferred_vm_refunds();
}

#[cfg(feature = "qemu-test")]
pub(super) fn drain_deferred_for_quota() {
    if has_pending_deferred_ref_releases() {
        drain_deferred_refcount_releases_slow(true);
    }
    crate::mm::address_space::SandboxMemAccount::drain_deferred_vm_refunds();
}

#[inline(never)]
fn drain_deferred_refcount_releases_slow(#[cfg(feature = "qemu-test")] allow_owner: bool) {
    loop {
        let irq_guard = LocalIrqGuard::new();
        // 先登记再复查门控；整批计数都在关中断区内，避免同核 idle 被抢占后无法退出。
        #[cfg(feature = "qemu-test")]
        let in_flight = DeferredRefDrainInFlightGuard::new();
        #[cfg(feature = "qemu-test")]
        {
            let owner = TEST_DEFERRED_REF_DRAIN_OWNER.load(Ordering::SeqCst);
            if owner != 0 && (!allow_owner || owner != crate::sched::current_tid_lockfree()) {
                return;
            }
        }
        let mut refunds = [0u32; 32];
        let mut refund_cnt = 0usize;
        let (take, done) = {
            let mut guard = BUDDY.lock();
            let mut q = DEFERRED_REF_RELEASES.lock();
            if q.len == 0 {
                (0, true)
            } else {
                let take = q.len.min(32);
                for _ in 0..take {
                    q.len -= 1;
                    let raw = q.buf[q.len];
                    if raw != 0 {
                        let skip_quota = (raw & 1) != 0;
                        let pa = PhysAddr::new(raw & !1);
                        if pa.is_aligned(PAGE_SIZE_4K) && guard.initialized {
                            let pfn = pa.pfn();
                            if pfn < guard.total_pfn_slots {
                                let m = guard.meta_mut(pfn);
                                if (m.flags & PG_USABLE) != 0
                                    && m.state == PageState::Allocated
                                    && m.order == 0
                                    && m.refcount > 0
                                {
                                    m.refcount -= 1;
                                    if m.refcount == 0 {
                                        let acct = if !skip_quota
                                            && (m.flags & PG_VM_QUOTA_CHARGED) != 0
                                        {
                                            m.prev
                                        } else {
                                            0
                                        };
                                        guard.free_order(pa, 0, false);
                                        if acct != 0 && acct != PFN_NONE {
                                            refunds[refund_cnt] = acct;
                                            refund_cnt += 1;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                (take, q.len == 0)
            }
        };
        #[cfg(feature = "qemu-test")]
        if refund_cnt > 0 {
            crate::mm::address_space::SandboxMemAccount::maybe_pause_stage1_inflight_for_test(
                &refunds[..refund_cnt],
            );
        }
        for &acct_id in &refunds[..refund_cnt] {
            crate::mm::address_space::SandboxMemAccount::release_vm_by_id(acct_id, 1);
        }
        if take > 0 {
            DEFERRED_REF_RESERVED.fetch_sub(take, Ordering::Release);
        }
        #[cfg(feature = "qemu-test")]
        drop(in_flight);
        drop(irq_guard);
        if take == 0 || (done && DEFERRED_REF_RESERVED.load(Ordering::Acquire) == 0) {
            break;
        }
    }
}

#[cfg(feature = "qemu-test")]
struct DeferredRefDrainInFlightGuard;

#[cfg(feature = "qemu-test")]
impl DeferredRefDrainInFlightGuard {
    fn new() -> Self {
        TEST_DEFERRED_REF_DRAIN_IN_FLIGHT.fetch_add(1, Ordering::SeqCst);
        Self
    }
}

#[cfg(feature = "qemu-test")]
impl Drop for DeferredRefDrainInFlightGuard {
    fn drop(&mut self) {
        TEST_DEFERRED_REF_DRAIN_IN_FLIGHT.fetch_sub(1, Ordering::Release);
    }
}

/// 获取 `/proc/buddyinfo` 风格统计快照。
#[inline]
pub fn stats() -> BuddyStats {
    BUDDY.lock().stats()
}

/// 获取粗粒度物理帧占用地图快照（面向 M4 HUD）。
#[inline]
#[allow(dead_code)]
pub fn snapshot_frame_map(out: &mut [FrameMapBucketState]) -> usize {
    BUDDY.lock().snapshot_frame_map(out)
}

/// 返回敏感页帧 Zero-on-Free 累计清零统计 `(zeroed_pages, total_cycles)`。
#[inline]
pub fn zero_on_free_stats() -> (u64, u64) {
    (
        ZERO_ON_FREE_PAGES.load(Ordering::Acquire),
        ZERO_ON_FREE_CYCLES.load(Ordering::Acquire),
    )
}

/// 为已分配物理页帧打上 `PG_ZERO_ON_FREE` 敏感归零标记（释放归还 Buddy 前强制清零 4096 字节）。
pub fn mark_zero_on_free(phys: PhysAddr) {
    if !phys.is_aligned(PAGE_SIZE_4K) {
        return;
    }
    let mut guard = BUDDY.lock();
    if !guard.initialized {
        return;
    }
    let pfn = phys.pfn();
    if pfn < guard.total_pfn_slots {
        let m = guard.meta_mut(pfn);
        if (m.flags & PG_USABLE) != 0 && m.state == PageState::Allocated {
            m.flags |= PG_ZERO_ON_FREE;
        }
    }
}

/// 非阻塞为已分配物理页帧打上 `PG_ZERO_ON_FREE` 标记（专供 `#PF` 上下文调用，锁竞争返回 `Err(())`）。
pub fn try_mark_zero_on_free(phys: PhysAddr) -> Result<(), ()> {
    if !phys.is_aligned(PAGE_SIZE_4K) {
        return Ok(());
    }
    let mut guard = BUDDY.try_lock().ok_or(())?;
    if !guard.initialized {
        return Ok(());
    }
    let pfn = phys.pfn();
    if pfn < guard.total_pfn_slots {
        let m = guard.meta_mut(pfn);
        if (m.flags & PG_USABLE) != 0 && m.state == PageState::Allocated {
            m.flags |= PG_ZERO_ON_FREE;
        }
    }
    Ok(())
}

/// 分配单个已清零且标记 `PG_ZERO_ON_FREE` 的敏感 4 KiB 物理页帧（用于 Checkout Memory Tier / 敏感沙箱）。
pub fn alloc_frame_sensitive(headroom_frames: usize) -> Option<PhysAddr> {
    let phys = {
        let mut guard = BUDDY.lock();
        if !guard.initialized || guard.free_frames <= headroom_frames {
            return None;
        }
        let pa = guard.alloc_order(0)?;
        let pfn = pa.pfn();
        guard.meta_mut(pfn).flags |= PG_ZERO_ON_FREE;
        pa
    };
    unsafe {
        core::ptr::write_bytes(phys.as_mut_ptr::<u8>(), 0, PAGE_SIZE_4K as usize);
    }
    Some(phys)
}

/// 非阻塞尝试为用户态敏感沙箱分配单个清零且标记 `PG_ZERO_ON_FREE` 的 4 KiB 帧（供 `#PF` 使用）。
#[allow(dead_code)]
pub fn try_alloc_user_frame_sensitive(headroom_frames: usize) -> Result<Option<PhysAddr>, ()> {
    let Some(mut guard) = BUDDY.try_lock() else {
        return Err(());
    };
    if !guard.initialized || guard.free_frames <= headroom_frames {
        return Ok(None);
    }
    let phys = guard.alloc_order(0);
    if let Some(pa) = phys {
        let pfn = pa.pfn();
        guard.meta_mut(pfn).flags |= PG_ZERO_ON_FREE;
    }
    drop(guard);
    if let Some(pa) = phys {
        unsafe {
            core::ptr::write_bytes(pa.as_mut_ptr::<u8>(), 0, PAGE_SIZE_4K as usize);
        }
        Ok(Some(pa))
    } else {
        Ok(None)
    }
}

/// 分配 2 MiB 物理连续对齐块并拆分为 512 个独立 Order-0 `Allocated` 帧（初始 `refcount=1`），
/// 使该物理区域既可作为硬件 2 MiB 只读共享大页 (`PDE.PS=1`) 映射以享极低 TLB 缺失，
/// 又支持单页 `2M -> 4K` CoW 裂变后其余 511 页精确独立引用计数与归零自动伙伴合并回 Order 9。
pub fn alloc_2m_template_frames() -> Option<PhysAddr> {
    let base_pa = {
        let mut guard = BUDDY.lock();
        if !guard.initialized || guard.free_frames <= KERNEL_BUDDY_HEADROOM_FRAMES + 512 {
            return None;
        }
        let pa = guard.alloc_order(ORDER_2M)?;
        let base_pfn = pa.pfn();
        for i in 0..512usize {
            let m = guard.meta_mut(base_pfn + i);
            m.state = PageState::Allocated;
            m.order = 0;
            m.refcount = 1;
            m.flags = PG_USABLE;
            m.slab_cache = SLAB_CACHE_NONE;
            m.slab_freelist = SLAB_FREELIST_NONE;
            m.slab_inuse = 0;
            m.prev = PFN_NONE;
            m.next = PFN_NONE;
        }
        pa
    };
    unsafe {
        core::ptr::write_bytes(base_pa.as_mut_ptr::<u8>(), 0, 512 * (PAGE_SIZE_4K as usize));
    }
    Some(base_pa)
}

/// 在单次 Buddy 锁内为 2 MiB 模板区的全部 512 个 4 KiB 子帧递增引用计数（用于共享 2M 映射与 `fork()`）。
pub fn inc_2m_subframes_refcount(base_pa: PhysAddr) {
    assert!(
        base_pa.is_aligned((512 * PAGE_SIZE_4K) as u64),
        "inc_2m_subframes_refcount: base_pa not 2 MiB aligned"
    );
    let mut guard = BUDDY.lock();
    assert!(guard.initialized, "Buddy allocator not initialized");
    let base_pfn = base_pa.pfn();
    assert!(
        base_pfn + 512 <= guard.total_pfn_slots,
        "inc_2m_subframes_refcount: range out of bounds"
    );
    for i in 0..512usize {
        let m = guard.meta_mut(base_pfn + i);
        assert_eq!(m.state, PageState::Allocated);
        assert_eq!(m.order, 0);
        assert!(m.refcount >= 1);
        m.refcount = m
            .refcount
            .checked_add(1)
            .expect("inc_2m_subframes_refcount: refcount overflow");
    }
}

/// 在单次 Buddy 锁内为 2 MiB 模板区的全部 512 个 4 KiB 子帧递减引用计数并在归零时释放回 Buddy（自动合并至 Order 9）。
pub fn dec_2m_subframes_refcount_and_free(base_pa: PhysAddr) {
    assert!(
        base_pa.is_aligned((512 * PAGE_SIZE_4K) as u64),
        "dec_2m_subframes_refcount_and_free: base_pa not 2 MiB aligned"
    );
    let mut guard = BUDDY.lock();
    assert!(guard.initialized, "Buddy allocator not initialized");
    let base_pfn = base_pa.pfn();
    assert!(
        base_pfn + 512 <= guard.total_pfn_slots,
        "dec_2m_subframes_refcount_and_free: range out of bounds"
    );
    for i in 0..512usize {
        let pfn = base_pfn + i;
        let m = guard.meta_mut(pfn);
        assert!((m.flags & PG_USABLE) != 0);
        assert_eq!(m.state, PageState::Allocated);
        assert_eq!(m.order, 0);
        assert!(m.refcount >= 1);
        m.refcount -= 1;
        if m.refcount == 0 {
            let pa = PhysAddr::new((pfn as u64) << PAGE_SHIFT_4K);
            guard.free_order(pa, 0, false);
        }
    }
}

/// 检查物理地址区间 `[phys_start, phys_start + len)` 是否与 Limine 物理内存图中的任意非 PCI-MMIO 区间重叠
///（覆盖全部 Usable RAM 含 PageMeta 与超 Buddy 托管上界 RAM、内核/模块、引导器可回收区、ACPI、Framebuffer 及 BadMemory）。
/// 若启动期内存图发生截断或未初始化，强制 fail-closed 返回 `true`。
pub fn overlaps_ram_or_reserved(phys_start: u64, len: u64) -> bool {
    let Some(phys_end) = phys_start.checked_add(len) else {
        return true;
    };
    let guard = BUDDY.lock();
    if !guard.initialized || guard.memmap_truncated {
        return true;
    }
    if len == 0 {
        return false;
    }
    for &(span_start, span_end) in &guard.memmap_occupied[..guard.memmap_occupied_count] {
        if phys_start < span_end && span_start < phys_end {
            return true;
        }
    }
    false
}
