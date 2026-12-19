//! x86_64 4 级页表虚拟内存管理器（VMM）：支持 4 KiB / 2 MiB 混合分页、在线 2 MiB 大页分裂与 PCID。
//!
//! 严格遵循 Intel SDM Vol. 3A 第 4 章 4-Level Paging 规范：
//! - 支持 [`map_4k`]、[`try_map_4k_from_pf`]、[`unmap_4k`]、[`protect_4k`]、[`map_2m`]、[`unmap_2m`]；
//! - 中间页表分配失败时严格回滚并释放本次新建的空祖先页表；解除映射回收空 PT/PD/PDPT 时严格保证
//!   **先完成 TLB 失效再将页表帧归还 Buddy**；
//! - 支持在线大页分裂 [`split_2m_page`]：从 Buddy 分配 4 KiB PT，完整保留原 2 MiB PDE 的物理基址、
//!   访问权限、`NX` 与 `PAT` 属性并填充全部 512 个 4 KiB PTE，原子替换 PDE 后执行 TLB 刷新；
//! - 提供只读 4 级/3 级/2 级完整页表跟踪 [`walk_va`] 与非阻塞诊断接口 [`try_walk_va`]，
//!   按叶页粒度（4K / 2M / 1G）精确屏蔽物理地址位，仅返回架构级标志位；
//! - 提供代际感知的 PCID [`switch_cr3`]：追踪每个 PCID 绑定的 PML4 与全局 TLB 代际号，
//!   在 PCID 复用或失效后强制 `NOFLUSH=0` 刷新，并严格限制 `GLOBAL` 位仅用于高半核共享内核映射；
//! - 在经核验完全未映射的专用高半核虚拟地址槽位为 `IST1` (`#DF`) 建立带 Guard Page 的 20 KiB 保护栈。


mod fault;
mod page_table;

#[allow(unused_imports)]
pub use fault::{
    clone_higher_half_into, clone_user_pages_cow, clone_user_pages_cow_with_shared,
    destroy_user_address_space, mark_user_private_pages_zero_on_free, remap_cow_4k_in,
    split_2m_page, split_user_2m_in, transfer_exclusive_account_pages, try_map_4k_from_pf,
    try_map_4k_in_from_pf, try_remap_cow_4k_in_from_pf, try_split_user_2m_in_from_pf,
};
#[allow(unused_imports)]
pub use page_table::{
    map_2m, map_4k, map_4k_in, map_user_2m_in, protect_4k, reclaim_empty_pt,
    test_and_clear_dirty_4k_in, try_walk_va, try_walk_va_in, unmap_2m, unmap_4k, unmap_4k_in,
    unmap_user_2m_in, walk_va, walk_va_in,
};

use core::arch::asm;
use core::fmt;
use core::ops::{BitAnd, BitOr, BitOrAssign};
use core::sync::atomic::{AtomicU16, AtomicU64, Ordering};

use crate::arch::{cpu, gdt};
use crate::mm::addr::{
    IST1_GUARD_REGION_VA, IST1_SEARCH_WINDOW_SIZE, IST1_STACK_PAGES, IST1_TOTAL_PAGES,
    PAGE_SIZE_2M, PAGE_SIZE_4K, PhysAddr, VirtAddr,
};
use crate::mm::buddy;
use crate::mm::vma;
use crate::sync::{IrqSpinLock, irq_disable_pop, irq_disable_push};

/// 标准 4 KiB 页表项物理地址掩码（bits `[51:12]`）。
pub(super) const PHYS_ADDR_MASK_4K: u64 = 0x000F_FFFF_FFFF_F000;
/// 2 MiB 大页 PDE 物理地址掩码（bits `[51:21]`）。
pub(super) const PHYS_ADDR_MASK_2M: u64 = 0x000F_FFFF_FFE0_0000;
/// 1 GiB 巨页 PDPTE 物理地址掩码（bits `[51:30]`）。
pub(super) const PHYS_ADDR_MASK_1G: u64 = 0x000F_FFFF_C000_0000;
/// 2 MiB/1 GiB 大页的 PAT 位（bit 12），分裂为 4 KiB PTE 时需映射至 PTE bit 7。
pub(super) const PDE_2M_PAT: u64 = 1 << 12;
pub(super) const PTE_4K_PAT: u64 = 1 << 7;

/// 4 KiB 叶 PTE 的纯架构标志掩码（排除物理地址 `[51:12]` 及忽略/PK 位，保留 `[8:0]` 与 `NX[63]`）。
pub(super) const LEAF_FLAGS_MASK_4K: u64 = 0x8000_0000_0000_01FF;
/// 2 MiB 叶 PDE 的纯架构标志掩码（排除物理地址 `[51:21]` 及保留/忽略位，保留 `[8:0]`、`PAT[12]` 与 `NX[63]`）。
pub(super) const LEAF_FLAGS_MASK_2M: u64 = 0x8000_0000_0000_11FF;
/// 1 GiB 叶 PDPTE 的纯架构标志掩码（排除物理地址 `[51:30]` 及保留/忽略位，保留 `[8:0]`、`PAT[12]` 与 `NX[63]`）。
pub(super) const LEAF_FLAGS_MASK_1G: u64 = 0x8000_0000_0000_11FF;

/// 4 KiB PTE 中与内存类型/缓存属性相关的位（`PWT | PCD | PAT(bit 7)`），`protect_4k` 必须完整保留。
pub(super) const MEMTYPE_MASK_4K: u64 =
    PageFlags::WRITE_THROUGH.bits() | PageFlags::NO_CACHE.bits() | PTE_4K_PAT;
/// `protect_4k` 允许修改的 4 KiB 权限/属性位掩码。
pub(super) const PROTECT_MUTABLE_MASK_4K: u64 = PageFlags::PRESENT.bits()
    | PageFlags::WRITABLE.bits()
    | PageFlags::USER.bits()
    | PageFlags::GLOBAL.bits()
    | PageFlags::NO_EXECUTE.bits();

/// 12-bit PCID 槽位总数（`0..=4095`）。
const PCID_COUNT: usize = 4096;

/// 每个 PCID 当前绑定的 PML4 物理基址（0 表示未绑定）。
static PCID_OWNER_PML4: [AtomicU64; PCID_COUNT] = [const { AtomicU64::new(0) }; PCID_COUNT];
/// 每个 PCID 最近一次完成非-NOFLUSH 刷新时的全局代际号（0 表示已失效，需强制刷新）。
static PCID_GEN: [AtomicU64; PCID_COUNT] = [const { AtomicU64::new(0) }; PCID_COUNT];
/// 每个 PCID 已在本地完成当前代际刷新（可安全使用 `NOFLUSH=1`）的 CPU 位图（防止多核迁移复用陈旧 PCID TLB）。
static PCID_CPU_VALID_MASK: [AtomicU16; PCID_COUNT] = [const { AtomicU16::new(0) }; PCID_COUNT];
/// 全局单调递增的 TLB 失效代际号（永不为 0）。
static GLOBAL_TLB_GEN: AtomicU64 = AtomicU64::new(1);

/// 记录实际选定并验证的 `IST1` Guard Page 虚拟地址。
static ACTIVE_IST1_GUARD_VA: AtomicU64 = AtomicU64::new(0);
/// 记录启动期初始化完成后的主内核 PML4 物理基址（供所有用户地址空间克隆高半核 `256..512` 映射与内核线程切回）。
static KERNEL_PML4_PHYS: AtomicU64 = AtomicU64::new(0);
/// 累计成功执行的 2 MiB 大页在线分裂次数（供 M4 F2 HUD 遥测展示）。
pub(super) static SPLIT_2M_COUNT: AtomicU64 = AtomicU64::new(0);
/// 累计用户态 2 MiB 共享模板写时在线裂变为 512×4 KiB 的次数（M7 AI-Native CoW 2M->4K）。
pub(super) static COW_2M_SPLIT_COUNT: AtomicU64 = AtomicU64::new(0);

/// 返回累计用户态 2M->4K CoW 在线裂变次数。
#[inline]
pub fn cow_2m_split_count() -> u64 {
    COW_2M_SPLIT_COUNT.load(Ordering::Acquire)
}

/// GOP 帧缓冲页表缓存属性配置结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FbCacheMode {
    NoFramebuffer,
    Inherited(&'static str),
    PatWc {
        slot: u8,
        pages_4k: usize,
        pages_2m: usize,
    },
}

static FB_CACHE_MODE: IrqSpinLock<FbCacheMode> = IrqSpinLock::new(FbCacheMode::NoFramebuffer);

/// 返回启动期探测并应用于 GOP 帧缓冲的缓存属性状态。
#[inline]
pub fn fb_cache_mode() -> FbCacheMode {
    *FB_CACHE_MODE.lock()
}

/// 为 Limine GOP 帧缓冲虚拟区间安全应用 `PAT WC (Write-Combining)` 页表缓存属性：
/// - 妥善处理 4 KiB PTE (`PAT=bit 7`) 与 2 MiB PDE (`PAT=bit 12`)；
/// - 若某个 2 MiB PDE 仅部分覆盖帧缓冲边界，先无损分裂为 512×4 KiB PTE 再精确标记帧缓冲页，绝不波及相邻 MMIO；
/// - 若遇到未支持的 1 GiB 巨页或 CPU 不支持 PAT，则安全保留固件原有属性返回 [`FbCacheMode::Inherited`]；
/// - 完成后对每页执行 `invlpg` + `invalidate_all_pcids` + `flush_tlb_current` 保证 TLB 一致性。
pub fn configure_framebuffer_pat_wc(base_va: u64, len: u64) -> FbCacheMode {
    if len == 0 {
        let m = FbCacheMode::NoFramebuffer;
        *FB_CACHE_MODE.lock() = m;
        return m;
    }
    let Some(slot) = cpu::pat_wc_slot() else {
        let m = FbCacheMode::Inherited("CPUID.PAT unavailable");
        *FB_CACHE_MODE.lock() = m;
        return m;
    };

    let start = crate::mm::addr::align_down(base_va, PAGE_SIZE_4K);
    let Some(raw_end) = base_va.checked_add(len) else {
        let m = FbCacheMode::Inherited("fb range overflow");
        *FB_CACHE_MODE.lock() = m;
        return m;
    };
    let Some(end) = crate::mm::addr::checked_align_up(raw_end, PAGE_SIZE_4K) else {
        let m = FbCacheMode::Inherited("fb align overflow");
        *FB_CACHE_MODE.lock() = m;
        return m;
    };
    if end <= start || !VirtAddr::new(start).is_canonical() || !VirtAddr::new(end - 1).is_canonical() {
        let m = FbCacheMode::Inherited("invalid fb range");
        *FB_CACHE_MODE.lock() = m;
        return m;
    }

    let pwt_bit = if (slot & 1) != 0 { PageFlags::WRITE_THROUGH.bits() } else { 0 };
    let pcd_bit = if (slot & 2) != 0 { PageFlags::NO_CACHE.bits() } else { 0 };
    let pat_on = (slot & 4) != 0;
    let wc_4k = pwt_bit | pcd_bit | if pat_on { PTE_4K_PAT } else { 0 };
    let wc_2m = pwt_bit | pcd_bit | if pat_on { PDE_2M_PAT } else { 0 };
    let clear_4k = PageFlags::WRITE_THROUGH.bits() | PageFlags::NO_CACHE.bits() | PTE_4K_PAT;
    let clear_2m = PageFlags::WRITE_THROUGH.bits() | PageFlags::NO_CACHE.bits() | PDE_2M_PAT;

    // 1. 预检是否需要拆分部分重叠帧缓冲边界的 2 MiB 大页
    let mut cur = start;
    while cur < end {
        let walk = walk_va(VirtAddr::new(cur));
        match walk.page_size {
            Some(PageSize::Size1G) => {
                let m = FbCacheMode::Inherited("1GiB leaf mapping");
                *FB_CACHE_MODE.lock() = m;
                return m;
            }
            Some(PageSize::Size2M) => {
                let pde_base = crate::mm::addr::align_down(cur, PAGE_SIZE_2M);
                let pde_end = pde_base.saturating_add(PAGE_SIZE_2M);
                if pde_base < start || pde_end > end {
                    if split_2m_page(VirtAddr::new(cur)).is_err() {
                        let m = FbCacheMode::Inherited("2MiB boundary split failed");
                        *FB_CACHE_MODE.lock() = m;
                        return m;
                    }
                    cur = pde_end.min(end);
                } else {
                    cur = pde_end;
                }
            }
            Some(PageSize::Size4K) => {
                cur = cur.saturating_add(PAGE_SIZE_4K);
            }
            None => {
                let m = FbCacheMode::Inherited("unmapped fb page");
                *FB_CACHE_MODE.lock() = m;
                return m;
            }
        }
    }

    // 2. 在 VMM_LOCK 保护下原地重写目标帧缓冲 4K PTE / 2M PDE 的 PAT/PCD/PWT 位并逐页 invlpg
    let mut pages_4k = 0usize;
    let mut pages_2m = 0usize;
    {
        let _guard = VMM_LOCK.lock();
        let mut va_u64 = start;
        while va_u64 < end {
            let va = VirtAddr::new(va_u64);
            let step = unsafe {
                let pml4 = table_at(active_pml4_phys());
                let pml4e = pml4.entries[va.pml4_index()];
                if (pml4e & PageFlags::PRESENT.bits()) == 0 {
                    break;
                }
                let pdpt = table_at(PhysAddr::new(pml4e & PHYS_ADDR_MASK_4K));
                let pdpte = pdpt.entries[va.pdpt_index()];
                if (pdpte & PageFlags::PRESENT.bits()) == 0
                    || (pdpte & PageFlags::HUGE_PAGE.bits()) != 0
                {
                    break;
                }
                let pd = table_at(PhysAddr::new(pdpte & PHYS_ADDR_MASK_4K));
                let pde = &mut pd.entries[va.pd_index()];
                if (*pde & PageFlags::PRESENT.bits()) == 0 {
                    break;
                }
                if (*pde & PageFlags::HUGE_PAGE.bits()) != 0 {
                    *pde = (*pde & !clear_2m) | wc_2m;
                    invlpg(va);
                    pages_2m += 1;
                    PAGE_SIZE_2M
                } else {
                    let pt = table_at(PhysAddr::new(*pde & PHYS_ADDR_MASK_4K));
                    let pte = &mut pt.entries[va.pt_index()];
                    if (*pte & PageFlags::PRESENT.bits()) != 0 {
                        *pte = (*pte & !clear_4k) | wc_4k;
                        invlpg(va);
                        pages_4k += 1;
                    }
                    PAGE_SIZE_4K
                }
            };
            va_u64 = va_u64.saturating_add(step);
        }
    }

    flush_tlb_global();

    let mode = if pages_4k > 0 || pages_2m > 0 {
        FbCacheMode::PatWc {
            slot,
            pages_4k,
            pages_2m,
        }
    } else {
        FbCacheMode::Inherited("no mapped pages updated")
    };
    *FB_CACHE_MODE.lock() = mode;
    mode
}

/// 返回累计 2 MiB -> 512×4 KiB 在线大页分裂次数。
#[inline]
pub fn split_2m_count() -> u64 {
    SPLIT_2M_COUNT.load(Ordering::Acquire)
}

/// x86_64 页表项权限与属性位集合。
#[derive(Clone, Copy, PartialEq, Eq, Default)]
#[repr(transparent)]
pub struct PageFlags(u64);

impl PageFlags {
    pub const EMPTY: Self = Self(0);
    pub const PRESENT: Self = Self(1 << 0);
    pub const WRITABLE: Self = Self(1 << 1);
    pub const USER: Self = Self(1 << 2);
    pub const WRITE_THROUGH: Self = Self(1 << 3);
    pub const NO_CACHE: Self = Self(1 << 4);
    pub const ACCESSED: Self = Self(1 << 5);
    pub const DIRTY: Self = Self(1 << 6);
    pub const HUGE_PAGE: Self = Self(1 << 7);
    pub const GLOBAL: Self = Self(1 << 8);
    pub const NO_EXECUTE: Self = Self(1 << 63);

    #[inline]
    pub const fn from_bits_truncate(bits: u64) -> Self {
        Self(bits)
    }

    #[inline]
    pub const fn bits(self) -> u64 {
        self.0
    }

    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// 根据当前 CPU `EFER.NXE` 状态清洗页表标志（无 NX 支持时剥离 bit 63 防止保留位 `#PF`）。
    #[inline]
    pub fn sanitize_for_hw(self) -> u64 {
        if cpu::nxe_enabled() {
            self.0
        } else {
            self.0 & !Self::NO_EXECUTE.0
        }
    }
}

impl BitOr for PageFlags {
    type Output = Self;
    #[inline]
    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for PageFlags {
    #[inline]
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for PageFlags {
    type Output = Self;
    #[inline]
    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

impl fmt::Debug for PageFlags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PageFlags({})", self)
    }
}

impl fmt::Display for PageFlags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;
        let mut emit = |flag: PageFlags, name: &str| -> fmt::Result {
            if self.contains(flag) {
                if !first {
                    f.write_str("|")?;
                }
                f.write_str(name)?;
                first = false;
            }
            Ok(())
        };
        emit(Self::PRESENT, "P")?;
        emit(Self::WRITABLE, "W")?;
        emit(Self::USER, "U")?;
        emit(Self::WRITE_THROUGH, "PWT")?;
        emit(Self::NO_CACHE, "PCD")?;
        emit(Self::ACCESSED, "A")?;
        emit(Self::DIRTY, "D")?;
        emit(Self::HUGE_PAGE, "PS")?;
        emit(Self::GLOBAL, "G")?;
        emit(Self::from_bits_truncate(PDE_2M_PAT), "PAT")?;
        emit(Self::NO_EXECUTE, "NX")?;
        if first {
            f.write_str("NONE")?;
        }
        Ok(())
    }
}

/// 映射页粒度分类。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageSize {
    Size4K,
    Size2M,
    Size1G,
}

impl fmt::Display for PageSize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Size4K => f.write_str("4 KiB"),
            Self::Size2M => f.write_str("2 MiB"),
            Self::Size1G => f.write_str("1 GiB"),
        }
    }
}

/// VMM 操作错误类型。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmmError {
    NonCanonicalAddress,
    UnalignedAddress,
    AlreadyMapped,
    NotMapped,
    HugePageConflict,
    NotHugePage,
    OutOfMemory,
    InvalidFlags,
    PermissionDenied,
    LockContended,
    NoVirtualSpace,
}

/// 按实际页表叶粒度正确解码并格式化标志位（4K PTE bit 7 显示为 `PAT` 而非 `PS`）。
#[derive(Clone, Copy, Debug)]
pub struct PageFlagsDisplay {
    flags: PageFlags,
    page_size: Option<PageSize>,
}

impl fmt::Display for PageFlagsDisplay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;
        let mut emit = |on: bool, name: &str| -> fmt::Result {
            if on {
                if !first {
                    f.write_str("|")?;
                }
                f.write_str(name)?;
                first = false;
            }
            Ok(())
        };
        let fl = self.flags;
        let is_4k = self.page_size == Some(PageSize::Size4K);
        emit(fl.contains(PageFlags::PRESENT), "P")?;
        emit(fl.contains(PageFlags::WRITABLE), "W")?;
        emit(fl.contains(PageFlags::USER), "U")?;
        emit(fl.contains(PageFlags::WRITE_THROUGH), "PWT")?;
        emit(fl.contains(PageFlags::NO_CACHE), "PCD")?;
        emit(fl.contains(PageFlags::ACCESSED), "A")?;
        emit(fl.contains(PageFlags::DIRTY), "D")?;
        if is_4k {
            // 4 KiB PTE 中 bit 7 为 PAT，非 PS
            emit((fl.bits() & PTE_4K_PAT) != 0, "PAT")?;
            emit(fl.contains(PageFlags::GLOBAL), "G")?;
        } else {
            emit(fl.contains(PageFlags::HUGE_PAGE), "PS")?;
            emit(fl.contains(PageFlags::GLOBAL), "G")?;
            emit((fl.bits() & PDE_2M_PAT) != 0, "PAT")?;
        }
        emit(fl.contains(PageFlags::NO_EXECUTE), "NX")?;
        if first {
            f.write_str("NONE")?;
        }
        Ok(())
    }
}

/// 完整 4 级页表跟踪结果（供 `walk` 命令、`#PF` 诊断与 M4 HUD 使用）。
#[derive(Clone, Copy, Debug)]
pub struct PageWalkResult {
    #[allow(dead_code)]
    pub va: VirtAddr,
    pub pml4_idx: usize,
    pub pdpt_idx: usize,
    pub pd_idx: usize,
    pub pt_idx: usize,
    pub pml4_entry: u64,
    pub pdpt_entry: Option<u64>,
    pub pd_entry: Option<u64>,
    pub pt_entry: Option<u64>,
    pub mapped: bool,
    pub page_size: Option<PageSize>,
    pub phys_addr: Option<PhysAddr>,
    pub flags: PageFlags,
}

impl PageWalkResult {
    /// 返回按叶页大小精确区分 4K `PAT` (bit 7) 与 2M/1G `PS` (bit 7) + `PAT` (bit 12) 的格式化视图。
    #[inline]
    pub const fn display_flags(&self) -> PageFlagsDisplay {
        PageFlagsDisplay {
            flags: self.flags,
            page_size: self.page_size,
        }
    }
}

/// 4 KiB 对齐的 512 项硬件页表结构。
#[repr(C, align(4096))]
pub(super) struct PageTable {
    pub(super) entries: [u64; 512],
}

pub(super) static VMM_LOCK: IrqSpinLock<()> = IrqSpinLock::new(());

/// 返回当前活跃 PML4 根页表的物理地址（自动剥离 PCID `[11:0]` 与 bit 63）。
#[inline]
pub fn active_pml4_phys() -> PhysAddr {
    PhysAddr::new(cpu::read_cr3() & PHYS_ADDR_MASK_4K)
}

/// 在 `mm::init()` 完成 `IST1` 高半核动态槽位映射后记录主内核 PML4 物理基址，
/// 并断言预分配的高半核动态槽 `PML4[480]` (`KERNEL_VMALLOC_BASE`) 的 PDPT 已永久钉扎。
pub fn init_kernel_pml4() {
    let pml4 = active_pml4_phys();
    unsafe {
        let slot = VirtAddr::new(crate::mm::addr::KERNEL_VMALLOC_BASE).pml4_index();
        let entry = table_ref(pml4).entries[slot];
        assert!(
            (entry & PageFlags::PRESENT.bits()) != 0,
            "init_kernel_pml4: PML4[{}] PDPT must be pre-allocated and pinned",
            slot
        );
    }
    KERNEL_PML4_PHYS.store(pml4.as_u64(), Ordering::Release);
}

/// 返回主内核 PML4 物理基址（PCID=0，内核线程共享）。
#[inline]
pub fn kernel_pml4_phys() -> PhysAddr {
    let cached = KERNEL_PML4_PHYS.load(Ordering::Acquire);
    if cached != 0 {
        PhysAddr::new(cached)
    } else {
        active_pml4_phys()
    }
}

/// 返回启动期选定并核验的 `IST1` Guard Page 虚拟地址。
#[inline]
pub fn ist1_guard_va() -> VirtAddr {
    VirtAddr::new(ACTIVE_IST1_GUARD_VA.load(Ordering::Acquire))
}

/// 失效指定虚拟地址对应的本地 TLB 条目 (`invlpg`)。
#[inline]
pub fn invlpg(va: VirtAddr) {
    unsafe {
        asm!(
            "invlpg [{}]",
            in(reg) va.as_u64(),
            options(nostack, preserves_flags)
        );
    }
}

/// 推进全局 TLB 代际号，确保其他 PCID 在下次切换时强制执行 `NOFLUSH=0` 刷新。
#[inline]
pub fn invalidate_all_pcids() {
    let prev = GLOBAL_TLB_GEN.fetch_add(1, Ordering::AcqRel);
    if prev == u64::MAX {
        // 避免回绕到 0（0 保留为“无效/未绑定”哨兵）
        GLOBAL_TLB_GEN.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Relaxed).ok();
    }
}

/// 显式使指定 PCID 的缓存代际失效（供 M2/M3 上下文销毁或地址空间回收调用）。
#[inline]
#[allow(dead_code)]
pub fn invalidate_pcid(pcid: u16) {
    let idx = (pcid & 0x0FFF) as usize;
    PCID_CPU_VALID_MASK[idx].store(0, Ordering::Release);
    PCID_GEN[idx].store(0, Ordering::Release);
}

/// 刷新当前上下文非全局 TLB（在 PCID 模式下以 `NOFLUSH=0` 重载当前 CR3 并同步该 PCID 代际）。
#[inline]
pub fn flush_tlb_current() {
    let cr3 = cpu::read_cr3();
    let pml4 = PhysAddr::new(cr3 & PHYS_ADDR_MASK_4K);
    let pcid = if cpu::pcide_enabled() {
        (cr3 & 0x0FFF) as u16
    } else {
        0
    };
    switch_cr3(pml4, pcid, false);
}

/// 仅在当前本地 CPU 上刷新全量 TLB（含 `GLOBAL` 页，不触发跨核 IPI，供本地与 SMP Shootdown 回调调用）。
///
/// 遵循 Intel SDM Vol. 3A 4.10.4.1：在关中断下短暂翻转 `CR4.PGE` (`1 -> 0 -> 1`) 强制清空全局与非全局 TLB。
pub fn flush_tlb_global_local() {
    irq_disable_push();
    invalidate_all_pcids();
    let cr4 = cpu::read_cr4();
    if (cr4 & cpu::CR4_PGE) != 0 {
        unsafe {
            cpu::write_cr4(cr4 & !cpu::CR4_PGE);
            cpu::write_cr4(cr4);
        }
    } else {
        flush_tlb_current();
    }
    irq_disable_pop();
}

/// 刷新全量 TLB（含所有 `GLOBAL` 页与所有 2M->4K 拆分层级项，推进全局 PCID 代际并同步跨核 Shootdown）。
pub fn flush_tlb_global() {
    if crate::arch::smp::online_cpu_count() > 1 {
        invalidate_all_pcids();
        crate::arch::smp::tlb_shootdown_all(true);
    } else {
        flush_tlb_global_local();
        crate::arch::smp::tlb_shootdown_all(true);
    }
}

/// 代际感知的 PCID `CR3` 地址空间切换。
///
/// 当 `CR4.PCIDE` 激活时：
/// - 仅当 `noflush == true` 且该 `pcid` 仍绑定同一 `pml4_phys` 且代际号与全局一致时，才置位 `CR3[63] = 1`；
/// - 若 `pcid` 首次使用、被复用于不同 `pml4_phys` 或已发生全局/局部 TLB 失效，则强制 `NOFLUSH=0` 刷新，
///   杜绝跨 M2/M3 上下文残留陈旧翻译。
/// 当不支持 PCID 时，优雅回退为传统 64-bit PML4 物理基址写入。
#[inline]
pub fn switch_cr3(pml4_phys: PhysAddr, pcid: u16, noflush: bool) {
    assert!(
        pml4_phys.is_aligned(PAGE_SIZE_4K),
        "switch_cr3: unaligned PML4 physical address"
    );
    let base = pml4_phys.as_u64() & PHYS_ADDR_MASK_4K;

    irq_disable_push();
    if cpu::pcide_enabled() {
        let idx = (pcid & 0x0FFF) as usize;
        let cpu_id = crate::arch::percpu::current_cpu_id();
        let cpu_bit: u16 = if cpu_id < 16 { 1u16 << cpu_id } else { 0 };
        let cur_gen = GLOBAL_TLB_GEN.load(Ordering::Acquire);
        let prev_owner = PCID_OWNER_PML4[idx].load(Ordering::Acquire);
        let prev_gen = PCID_GEN[idx].load(Ordering::Acquire);
        let cpu_valid = (PCID_CPU_VALID_MASK[idx].load(Ordering::Acquire) & cpu_bit) != 0;

        let same_owner_gen = prev_owner == base && prev_gen == cur_gen && prev_gen != 0;
        let can_noflush = noflush && same_owner_gen && cpu_valid;
        let mut cr3_val = base | (idx as u64);
        if can_noflush {
            cr3_val |= 1u64 << 63;
        }
        unsafe {
            cpu::write_cr3(cr3_val);
        }
        if !can_noflush {
            if !same_owner_gen {
                PCID_CPU_VALID_MASK[idx].store(0, Ordering::Release);
                PCID_OWNER_PML4[idx].store(base, Ordering::Release);
                PCID_GEN[idx].store(cur_gen, Ordering::Release);
            }
            PCID_CPU_VALID_MASK[idx].fetch_or(cpu_bit, Ordering::AcqRel);
        }
    } else {
        unsafe {
            cpu::write_cr3(base);
        }
    }
    crate::arch::percpu::set_active_pml4_phys(base);
    irq_disable_pop();
}

#[inline]
pub(super) unsafe fn table_at(phys: PhysAddr) -> &'static mut PageTable {
    unsafe { &mut *phys.as_mut_ptr::<PageTable>() }
}

#[inline]
pub(super) unsafe fn table_ref(phys: PhysAddr) -> &'static PageTable {
    unsafe { &*(phys.as_mut_ptr::<PageTable>() as *const PageTable) }
}


/// 检查自 `candidate_base` 起的 `IST1_TOTAL_PAGES` 个连续 4 KiB 页是否全部未映射且无任何 VMA 冲突。
fn is_ist1_slot_completely_unused(candidate_base: u64) -> bool {
    let region_bytes = IST1_TOTAL_PAGES * PAGE_SIZE_4K;
    let Some(region_end) = candidate_base.checked_add(region_bytes) else {
        return false;
    };
    let start_va = VirtAddr::new(candidate_base);
    let end_va = VirtAddr::new(region_end.saturating_sub(1));
    if !start_va.is_higher_half() || !end_va.is_higher_half() {
        return false;
    }

    for i in 0..IST1_TOTAL_PAGES {
        let page_addr = candidate_base + i * PAGE_SIZE_4K;
        if walk_va(VirtAddr::new(page_addr)).mapped {
            return false;
        }
        if !matches!(vma::try_find(page_addr), Ok(None)) {
            return false;
        }
    }
    true
}

/// 在专用高半核保留窗口内挑选一个经核验完全未映射的 5 页（20 KiB）槽位，绝不解除未知既有映射。
fn find_unused_ist1_slot() -> Option<VirtAddr> {
    let region_bytes = IST1_TOTAL_PAGES * PAGE_SIZE_4K;

    // 1. 优先搜索专用内核 vmalloc 窗口 [IST1_GUARD_REGION_VA .. +2 MiB)
    let mut candidate = IST1_GUARD_REGION_VA;
    let search_end = IST1_GUARD_REGION_VA.saturating_add(IST1_SEARCH_WINDOW_SIZE);
    while candidate.saturating_add(region_bytes) <= search_end {
        if is_ist1_slot_completely_unused(candidate) {
            return Some(VirtAddr::new(candidate));
        }
        candidate = candidate.saturating_add(PAGE_SIZE_4K);
    }

    // 2. 回退：扫描其余未占用高半核 PML4 槽位（481..508，避开 HHDM 与内核 ELF 511）
    for pml4_idx in 481u64..508u64 {
        let base = 0xffff_0000_0000_0000u64 | (pml4_idx << 39);
        if is_ist1_slot_completely_unused(base) {
            return Some(VirtAddr::new(base));
        }
    }

    None
}

/// 在经核验完全未映射的专用高半核槽位分配 5 页（20 KiB）区域，
/// 为 `#DF` (`IST1`) 建立带底端未映射 Guard Page 的保护栈并更新 `TSS.ist[0]`。
///
/// 布局：
/// - `[guard_va .. +4 KiB)`：保持原生未映射（Guard Page，溢出必触发确定性 `#PF`）
/// - `[guard_va + 4 KiB .. +20 KiB)`：4 页从 Buddy 新分配的 `RW + NX` 栈空间
///
/// 任一步骤失败时完整回滚已映射页并返回 `Err(VmmError)`，绝不静默忽略错误。
pub fn setup_ist1_guard_stack() -> Result<(VirtAddr, VirtAddr), VmmError> {
    let guard_va = find_unused_ist1_slot().ok_or(VmmError::NoVirtualSpace)?;
    let stack_base_va = VirtAddr::new(guard_va.as_u64() + PAGE_SIZE_4K);
    let stack_top_va = VirtAddr::new(guard_va.as_u64() + IST1_TOTAL_PAGES * PAGE_SIZE_4K);

    let stack_flags = PageFlags::PRESENT | PageFlags::WRITABLE | PageFlags::NO_EXECUTE;
    let mut mapped_pages = 0u64;

    for i in 0..IST1_STACK_PAGES {
        let page_va = VirtAddr::new(stack_base_va.as_u64() + i * PAGE_SIZE_4K);
        let Some(frame_pa) = buddy::alloc_frame_zeroed() else {
            for j in 0..mapped_pages {
                let undo_va = VirtAddr::new(stack_base_va.as_u64() + j * PAGE_SIZE_4K);
                if let Ok(pa) = unmap_4k(undo_va) {
                    buddy::free_frame(pa);
                }
            }
            return Err(VmmError::OutOfMemory);
        };
        if let Err(err) = map_4k(page_va, frame_pa, stack_flags) {
            buddy::free_frame(frame_pa);
            for j in 0..mapped_pages {
                let undo_va = VirtAddr::new(stack_base_va.as_u64() + j * PAGE_SIZE_4K);
                if let Ok(pa) = unmap_4k(undo_va) {
                    buddy::free_frame(pa);
                }
            }
            return Err(err);
        }
        mapped_pages += 1;
    }

    // 严格核验 Guard Page 仍未映射、全部 4 页栈均已映射
    if walk_va(guard_va).mapped {
        for j in 0..mapped_pages {
            let undo_va = VirtAddr::new(stack_base_va.as_u64() + j * PAGE_SIZE_4K);
            if let Ok(pa) = unmap_4k(undo_va) {
                buddy::free_frame(pa);
            }
        }
        return Err(VmmError::AlreadyMapped);
    }
    for i in 0..IST1_STACK_PAGES {
        let page_va = VirtAddr::new(stack_base_va.as_u64() + i * PAGE_SIZE_4K);
        if !walk_va(page_va).mapped {
            for j in 0..mapped_pages {
                let undo_va = VirtAddr::new(stack_base_va.as_u64() + j * PAGE_SIZE_4K);
                if let Ok(pa) = unmap_4k(undo_va) {
                    buddy::free_frame(pa);
                }
            }
            return Err(VmmError::NotMapped);
        }
    }

    ACTIVE_IST1_GUARD_VA.store(guard_va.as_u64(), Ordering::Release);
    unsafe {
        gdt::set_ist1_stack_top(stack_top_va.as_u64());
    }

    Ok((guard_va, stack_top_va))
}
