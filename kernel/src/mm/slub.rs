//! Linux 风格 SLUB 内核堆分配器（`#[global_allocator]`），直接构建于 Buddy 分配器之上。
//!
//! 严格采用 Christoph Lameter SLUB 核心架构（零第三方堆分配器 crate）：
//! - 提供 8 个标准通用尺寸缓存：`kmalloc-16, 32, 64, 128, 256, 512, 1024, 2048`；
//! - 每个 Slab 由 1 个 4 KiB Buddy 物理页构成，元信息（`slab_freelist`、`slab_inuse`、
//!   `slab_cache` 与双向链表指针 `prev/next`）叠加存放在 Buddy `PageMeta` 中，
//!   Slab 页内零头部开销，所有对象天然按各自 2 的幂次尺寸自然对齐；
//! - 空闲对象首部内嵌 `u16` 页内偏移形成无额外内存占用的对象空闲链表；
//! - 当 Slab 内所有对象释放归零时自动归还 4 KiB 物理页给 Buddy 并触发伙伴合并；
//! - 超过 `2048 B` 或对齐需求超过 `2048 B` 的大块分配直通 Buddy 阶分配器，释放时直还 Buddy；
//! - 暴露 `/proc/slabinfo` 风格统计快照 [`SlubSnapshot`] 与 [`SlabCacheSnapshot`]。

use core::alloc::{GlobalAlloc, Layout};
use core::ptr;

use crate::mm::addr::{
    PAGE_SHIFT_4K, PAGE_SIZE_4K, PhysAddr, VirtAddr, align_up, hhdm_offset,
};
use crate::mm::buddy::{
    self, MAX_ORDER, PFN_NONE, PageState, SLAB_FREELIST_NONE,
};
use crate::sync::IrqSpinLock;

/// SLUB 通用小对象缓存数量（`16..=2048`，共 8 档）。
pub const NUM_SLUB_CACHES: usize = 8;

/// 单档 SLUB 缓存元数据。
struct KmemCache {
    name: &'static str,
    object_size: usize,
    objects_per_slab: u16,
    partial_head: u32,
    full_head: u32,
    active_objects: usize,
    partial_slabs: usize,
    full_slabs: usize,
    alloc_count: u64,
    free_count: u64,
}

impl KmemCache {
    const fn new(name: &'static str, object_size: usize) -> Self {
        Self {
            name,
            object_size,
            objects_per_slab: (PAGE_SIZE_4K as usize / object_size) as u16,
            partial_head: PFN_NONE,
            full_head: PFN_NONE,
            active_objects: 0,
            partial_slabs: 0,
            full_slabs: 0,
            alloc_count: 0,
            free_count: 0,
        }
    }

    /// 将 `pfn` 头插至指定的侵入式 Slab 双向链表（`partial_head` 或 `full_head`）。
    fn list_push(head: &mut u32, pfn: usize) {
        let old_head = *head;
        buddy::with_meta_mut(pfn, |m| {
            m.prev = PFN_NONE;
            m.next = old_head;
        });
        if old_head != PFN_NONE {
            buddy::with_meta_mut(old_head as usize, |m| {
                m.prev = pfn as u32;
            });
        }
        *head = pfn as u32;
    }

    /// 从指定的侵入式 Slab 双向链表中 O(1) 摘除 `pfn`。
    fn list_unlink(head: &mut u32, pfn: usize) {
        let (prev, next) = buddy::with_meta_mut(pfn, |m| {
            let p = m.prev;
            let n = m.next;
            m.prev = PFN_NONE;
            m.next = PFN_NONE;
            (p, n)
        });
        if prev != PFN_NONE {
            buddy::with_meta_mut(prev as usize, |m| {
                m.next = next;
            });
        } else {
            debug_assert_eq!(*head, pfn as u32);
            *head = next;
        }
        if next != PFN_NONE {
            buddy::with_meta_mut(next as usize, |m| {
                m.prev = prev;
            });
        }
    }

    /// 申请一个新的 4 KiB Buddy 页并在页内构造嵌入式空闲对象链。
    fn grow_slab(&mut self, cache_idx: usize) -> Option<usize> {
        let pfn = buddy::alloc_slab_page(cache_idx as u8, 0)?;
        let base = PhysAddr::new((pfn as u64) << PAGE_SHIFT_4K).as_mut_ptr::<u8>();

        let count = self.objects_per_slab as usize;
        let obj_size = self.object_size;
        for i in 0..count {
            let offset = i * obj_size;
            let next_offset = if i + 1 < count {
                ((i + 1) * obj_size) as u16
            } else {
                SLAB_FREELIST_NONE
            };
            // SAFETY: `offset` 按 `obj_size >= 16` 对齐且严格小于 4096。
            unsafe {
                base.add(offset).cast::<u16>().write(next_offset);
            }
        }

        Self::list_push(&mut self.partial_head, pfn);
        self.partial_slabs += 1;
        Some(pfn)
    }

    /// 从本缓存分配一个对象。
    fn alloc_obj(&mut self, cache_idx: usize) -> *mut u8 {
        if self.partial_head == PFN_NONE && self.grow_slab(cache_idx).is_none() {
            return ptr::null_mut();
        }

        let pfn = self.partial_head as usize;
        let obj_offset = buddy::with_meta_mut(pfn, |m| m.slab_freelist);
        debug_assert_ne!(obj_offset, SLAB_FREELIST_NONE);

        let base = PhysAddr::new((pfn as u64) << PAGE_SHIFT_4K).as_mut_ptr::<u8>();
        let obj_ptr = unsafe { base.add(obj_offset as usize) };
        let next_offset = unsafe { obj_ptr.cast::<u16>().read() };

        buddy::with_meta_mut(pfn, |m| {
            m.slab_freelist = next_offset;
            m.slab_inuse += 1;
        });

        if next_offset == SLAB_FREELIST_NONE {
            Self::list_unlink(&mut self.partial_head, pfn);
            self.partial_slabs -= 1;
            Self::list_push(&mut self.full_head, pfn);
            self.full_slabs += 1;
        }

        self.active_objects += 1;
        self.alloc_count += 1;
        obj_ptr
    }

    /// 向本缓存归还位于 `pfn` 页内 `obj_offset` 处的对象；空 Slab 立即归还 Buddy。
    fn free_obj(&mut self, pfn: usize, obj_ptr: *mut u8, obj_offset: u16) {
        debug_assert!((obj_offset as usize).is_multiple_of(self.object_size));

        let (was_full, now_inuse) = buddy::with_meta_mut(pfn, |m| {
            let old_head = m.slab_freelist;
            let full = old_head == SLAB_FREELIST_NONE;
            // 将旧空闲链头写入刚释放对象的首 2 字节
            unsafe {
                obj_ptr.cast::<u16>().write(old_head);
            }
            m.slab_freelist = obj_offset;
            debug_assert!(m.slab_inuse > 0);
            m.slab_inuse -= 1;
            (full, m.slab_inuse)
        });

        self.active_objects -= 1;
        self.free_count += 1;

        if was_full {
            Self::list_unlink(&mut self.full_head, pfn);
            self.full_slabs -= 1;
            if now_inuse == 0 {
                buddy::free_slab_page(pfn);
            } else {
                Self::list_push(&mut self.partial_head, pfn);
                self.partial_slabs += 1;
            }
        } else if now_inuse == 0 {
            Self::list_unlink(&mut self.partial_head, pfn);
            self.partial_slabs -= 1;
            buddy::free_slab_page(pfn);
        }
    }

    fn snapshot(&self) -> SlabCacheSnapshot {
        let total_slabs = self.partial_slabs + self.full_slabs;
        SlabCacheSnapshot {
            name: self.name,
            object_size: self.object_size,
            objects_per_slab: self.objects_per_slab as usize,
            active_objects: self.active_objects,
            total_objects: total_slabs * (self.objects_per_slab as usize),
            active_slabs: total_slabs,
            partial_slabs: self.partial_slabs,
            full_slabs: self.full_slabs,
            pages: total_slabs,
            alloc_count: self.alloc_count,
            free_count: self.free_count,
        }
    }
}

/// 单个 SLUB 缓存的 `/proc/slabinfo` 风格快照。
#[derive(Clone, Copy, Debug)]
#[cfg_attr(feature = "qemu-test", allow(dead_code))]
pub struct SlabCacheSnapshot {
    pub name: &'static str,
    pub object_size: usize,
    #[allow(dead_code)]
    pub objects_per_slab: usize,
    pub active_objects: usize,
    pub total_objects: usize,
    pub active_slabs: usize,
    pub partial_slabs: usize,
    pub full_slabs: usize,
    pub pages: usize,
    pub alloc_count: u64,
    pub free_count: u64,
}

/// 全局 SLUB 分配器统计汇总快照。
#[derive(Clone, Copy, Debug)]
#[cfg_attr(feature = "qemu-test", allow(dead_code))]
pub struct SlubSnapshot {
    pub caches: [SlabCacheSnapshot; NUM_SLUB_CACHES],
    pub total_active_objects: usize,
    pub total_slab_pages: usize,
    pub large_alloc_count: u64,
    pub large_free_count: u64,
    pub large_active_pages: usize,
}

struct SlubState {
    caches: [KmemCache; NUM_SLUB_CACHES],
    large_alloc_count: u64,
    large_free_count: u64,
    large_active_pages: usize,
}

impl SlubState {
    const fn new() -> Self {
        Self {
            caches: [
                KmemCache::new("kmalloc-16", 16),
                KmemCache::new("kmalloc-32", 32),
                KmemCache::new("kmalloc-64", 64),
                KmemCache::new("kmalloc-128", 128),
                KmemCache::new("kmalloc-256", 256),
                KmemCache::new("kmalloc-512", 512),
                KmemCache::new("kmalloc-1024", 1024),
                KmemCache::new("kmalloc-2048", 2048),
            ],
            large_alloc_count: 0,
            large_free_count: 0,
            large_active_pages: 0,
        }
    }

    /// 根据 `(size, align)` 选择最小可满足容量与对齐的 SLUB 缓存索引；超限返回 `None`。
    #[inline]
    fn select_cache(size: usize, align: usize) -> Option<usize> {
        let effective = size.max(align);
        match effective {
            0..=16 => Some(0),
            17..=32 => Some(1),
            33..=64 => Some(2),
            65..=128 => Some(3),
            129..=256 => Some(4),
            257..=512 => Some(5),
            513..=1024 => Some(6),
            1025..=2048 => Some(7),
            _ => None,
        }
    }

    /// 为大块或高对齐请求计算所需 Buddy 阶数（确保物理页数与自然对齐均被满足）。
    #[inline]
    fn select_buddy_order(size: usize, align: usize) -> Option<usize> {
        const MAX_BUDDY_BYTES: usize = (1usize << MAX_ORDER) * (PAGE_SIZE_4K as usize);
        if size > MAX_BUDDY_BYTES || align > MAX_BUDDY_BYTES {
            return None;
        }
        let bytes = (align_up(size as u64, PAGE_SIZE_4K) as usize)
            .max(align_up(align as u64, PAGE_SIZE_4K) as usize);
        let pages = (bytes / PAGE_SIZE_4K as usize).max(1);
        let mut order = 0usize;
        while order <= MAX_ORDER && (1usize << order) < pages {
            order += 1;
        }
        if order <= MAX_ORDER { Some(order) } else { None }
    }

    fn alloc(&mut self, layout: Layout) -> *mut u8 {
        if layout.size() == 0 {
            return layout.align() as *mut u8;
        }

        if let Some(cache_idx) = Self::select_cache(layout.size(), layout.align()) {
            return self.caches[cache_idx].alloc_obj(cache_idx);
        }

        // > 2048 B 或 > 2048 B 对齐：直通 Buddy 分配器
        // 当对齐要求超过 4 KiB 时，必须校验 HHDM 偏移本身是否满足对齐，避免返回未对齐虚拟指针
        if layout.align() > PAGE_SIZE_4K as usize
            && !(hhdm_offset() as usize).is_multiple_of(layout.align())
        {
            return ptr::null_mut();
        }
        let Some(order) = Self::select_buddy_order(layout.size(), layout.align()) else {
            return ptr::null_mut();
        };
        let Some(phys) = buddy::alloc_order(order) else {
            return ptr::null_mut();
        };
        let ptr = phys.as_mut_ptr::<u8>();
        if !(ptr as usize).is_multiple_of(layout.align()) {
            buddy::free_order(phys, order);
            return ptr::null_mut();
        }
        self.large_alloc_count += 1;
        self.large_active_pages += 1usize << order;
        ptr
    }

    fn dealloc(&mut self, ptr: *mut u8, layout: Layout) {
        if layout.size() == 0 || ptr.is_null() {
            return;
        }

        let phys = VirtAddr::new(ptr as u64).hhdm_to_phys();
        let pfn = phys.pfn();
        let Some((state, order, cache_idx)) = buddy::inspect_page(pfn) else {
            panic!("SLUB dealloc on out-of-range pointer {:#p}", ptr);
        };

        match state {
            PageState::Slab => {
                let idx = cache_idx as usize;
                assert!(idx < NUM_SLUB_CACHES, "Invalid SLUB cache index in PageMeta");
                let offset = (phys.as_u64() & 0xFFF) as u16;
                self.caches[idx].free_obj(pfn, ptr, offset);
            }
            PageState::Allocated => {
                let ord = order as usize;
                buddy::free_order(phys, ord);
                self.large_free_count += 1;
                self.large_active_pages = self.large_active_pages.saturating_sub(1usize << ord);
            }
            other => {
                panic!(
                    "SLUB dealloc on invalid page state {:?} at ptr={:#p} pfn={}",
                    other, ptr, pfn
                );
            }
        }
    }

    fn snapshot(&self) -> SlubSnapshot {
        let caches = [
            self.caches[0].snapshot(),
            self.caches[1].snapshot(),
            self.caches[2].snapshot(),
            self.caches[3].snapshot(),
            self.caches[4].snapshot(),
            self.caches[5].snapshot(),
            self.caches[6].snapshot(),
            self.caches[7].snapshot(),
        ];
        let mut total_active_objects = 0;
        let mut total_slab_pages = 0;
        for c in &caches {
            total_active_objects += c.active_objects;
            total_slab_pages += c.pages;
        }
        SlubSnapshot {
            caches,
            total_active_objects,
            total_slab_pages,
            large_alloc_count: self.large_alloc_count,
            large_free_count: self.large_free_count,
            large_active_pages: self.large_active_pages,
        }
    }
}

/// Rust 全局堆分配器封装（由 [`IrqSpinLock`] 保障中断安全，严格遵守 `SLUB -> BUDDY` 锁序）。
pub struct SlubAllocator {
    inner: IrqSpinLock<SlubState>,
}

impl SlubAllocator {
    const fn new() -> Self {
        Self {
            inner: IrqSpinLock::new(SlubState::new()),
        }
    }
}

unsafe impl GlobalAlloc for SlubAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.inner.lock().alloc(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        self.inner.lock().dealloc(ptr, layout);
    }
}

#[global_allocator]
static GLOBAL_SLUB: SlubAllocator = SlubAllocator::new();

/// 返回 `/proc/slabinfo` 风格的全局 SLUB 统计快照。
pub fn snapshot() -> SlubSnapshot {
    GLOBAL_SLUB.inner.lock().snapshot()
}
