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

use core::arch::asm;
use core::fmt;
use core::ops::{BitAnd, BitOr, BitOrAssign};
use core::sync::atomic::{AtomicU16, AtomicU64, Ordering};

use crate::arch::{cpu, gdt};
use crate::mm::addr::{
    IST1_GUARD_REGION_VA, IST1_SEARCH_WINDOW_SIZE, IST1_STACK_PAGES, IST1_TOTAL_PAGES,
    PAGE_SIZE_1G, PAGE_SIZE_2M, PAGE_SIZE_4K, PhysAddr, VirtAddr,
};
use crate::mm::buddy;
use crate::mm::vma;
use crate::sync::{IrqSpinLock, irq_disable_pop, irq_disable_push};

/// 标准 4 KiB 页表项物理地址掩码（bits `[51:12]`）。
const PHYS_ADDR_MASK_4K: u64 = 0x000F_FFFF_FFFF_F000;
/// 2 MiB 大页 PDE 物理地址掩码（bits `[51:21]`）。
const PHYS_ADDR_MASK_2M: u64 = 0x000F_FFFF_FFE0_0000;
/// 1 GiB 巨页 PDPTE 物理地址掩码（bits `[51:30]`）。
const PHYS_ADDR_MASK_1G: u64 = 0x000F_FFFF_C000_0000;
/// 2 MiB/1 GiB 大页的 PAT 位（bit 12），分裂为 4 KiB PTE 时需映射至 PTE bit 7。
const PDE_2M_PAT: u64 = 1 << 12;
const PTE_4K_PAT: u64 = 1 << 7;

/// 4 KiB 叶 PTE 的纯架构标志掩码（排除物理地址 `[51:12]` 及忽略/PK 位，保留 `[8:0]` 与 `NX[63]`）。
const LEAF_FLAGS_MASK_4K: u64 = 0x8000_0000_0000_01FF;
/// 2 MiB 叶 PDE 的纯架构标志掩码（排除物理地址 `[51:21]` 及保留/忽略位，保留 `[8:0]`、`PAT[12]` 与 `NX[63]`）。
const LEAF_FLAGS_MASK_2M: u64 = 0x8000_0000_0000_11FF;
/// 1 GiB 叶 PDPTE 的纯架构标志掩码（排除物理地址 `[51:30]` 及保留/忽略位，保留 `[8:0]`、`PAT[12]` 与 `NX[63]`）。
const LEAF_FLAGS_MASK_1G: u64 = 0x8000_0000_0000_11FF;

/// 4 KiB PTE 中与内存类型/缓存属性相关的位（`PWT | PCD | PAT(bit 7)`），`protect_4k` 必须完整保留。
const MEMTYPE_MASK_4K: u64 =
    PageFlags::WRITE_THROUGH.bits() | PageFlags::NO_CACHE.bits() | PTE_4K_PAT;
/// `protect_4k` 允许修改的 4 KiB 权限/属性位掩码。
const PROTECT_MUTABLE_MASK_4K: u64 = PageFlags::PRESENT.bits()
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
static SPLIT_2M_COUNT: AtomicU64 = AtomicU64::new(0);
/// 累计用户态 2 MiB 共享模板写时在线裂变为 512×4 KiB 的次数（M7 AI-Native CoW 2M->4K）。
static COW_2M_SPLIT_COUNT: AtomicU64 = AtomicU64::new(0);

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
struct PageTable {
    entries: [u64; 512],
}

static VMM_LOCK: IrqSpinLock<()> = IrqSpinLock::new(());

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
unsafe fn table_at(phys: PhysAddr) -> &'static mut PageTable {
    unsafe { &mut *phys.as_mut_ptr::<PageTable>() }
}

#[inline]
unsafe fn table_ref(phys: PhysAddr) -> &'static PageTable {
    unsafe { &*(phys.as_mut_ptr::<PageTable>() as *const PageTable) }
}

#[inline]
fn is_table_empty(table: &PageTable) -> bool {
    !table
        .entries
        .iter()
        .any(|&e| (e & PageFlags::PRESENT.bits()) != 0)
}

/// 严格限制 `GLOBAL` 位仅用于高半核共享内核映射，严禁在用户或低半空间映射上启用。
#[inline]
fn validate_global_flag(va: VirtAddr, flags: PageFlags) -> Result<(), VmmError> {
    if flags.contains(PageFlags::GLOBAL)
        && (flags.contains(PageFlags::USER) || !va.is_higher_half())
    {
        return Err(VmmError::InvalidFlags);
    }
    Ok(())
}

/// 分配一个清零 4 KiB 页表帧（支持普通阻塞与 `#PF` 非阻塞两种模式，用户页表强制遵守内核余量配额）。
#[inline]
fn alloc_table_frame(nonblocking: bool, enforce_user_headroom: bool) -> Result<PhysAddr, VmmError> {
    if enforce_user_headroom {
        if nonblocking {
            match buddy::try_alloc_user_frame_zeroed(buddy::KERNEL_BUDDY_HEADROOM_FRAMES) {
                Ok(Some(pa)) => Ok(pa),
                Ok(None) => Err(VmmError::OutOfMemory),
                Err(()) => Err(VmmError::LockContended),
            }
        } else {
            buddy::alloc_user_frame_zeroed(buddy::KERNEL_BUDDY_HEADROOM_FRAMES)
                .ok_or(VmmError::OutOfMemory)
        }
    } else if nonblocking {
        match buddy::try_alloc_frame_zeroed() {
            Ok(Some(pa)) => Ok(pa),
            Ok(None) => Err(VmmError::OutOfMemory),
            Err(()) => Err(VmmError::LockContended),
        }
    } else {
        buddy::alloc_frame_zeroed().ok_or(VmmError::OutOfMemory)
    }
}

/// 归还一个页表帧（支持普通阻塞与 `#PF` 非阻塞两种模式）。
#[inline]
fn free_table_frame(phys: PhysAddr, nonblocking: bool) {
    if nonblocking {
        let _ = buddy::try_free_frame(phys);
    } else {
        buddy::free_frame(phys);
    }
}

/// 获取或按需从 Buddy 分配下一级页表，同时返回旧表项值及是否本次新建了页表帧（用于错误回滚）。
unsafe fn get_or_alloc_next_table(
    entry: &mut u64,
    propagate_user: bool,
    nonblocking: bool,
) -> Result<(&'static mut PageTable, u64, Option<PhysAddr>), VmmError> {
    let old_entry = *entry;
    if (old_entry & PageFlags::PRESENT.bits()) != 0 {
        if (old_entry & PageFlags::HUGE_PAGE.bits()) != 0 {
            return Err(VmmError::HugePageConflict);
        }
        if propagate_user && (old_entry & PageFlags::USER.bits()) == 0 {
            *entry |= PageFlags::USER.bits();
        }
        let next_phys = PhysAddr::new(*entry & PHYS_ADDR_MASK_4K);
        return Ok((unsafe { table_at(next_phys) }, old_entry, None));
    }

    let new_phys = alloc_table_frame(nonblocking, propagate_user)?;
    let mut parent_flags = PageFlags::PRESENT | PageFlags::WRITABLE;
    if propagate_user {
        parent_flags |= PageFlags::USER;
    }
    *entry = (new_phys.as_u64() & PHYS_ADDR_MASK_4K) | parent_flags.bits();
    Ok((unsafe { table_at(new_phys) }, old_entry, Some(new_phys)))
}

/// 4 KiB 映射核心实现（支持指定目标 PML4 与 OOM/冲突时的空祖先页表回滚，且在归还任何回滚帧前先刷 TLB）。
fn map_4k_in_locked(
    pml4_phys: PhysAddr,
    va: VirtAddr,
    pa: PhysAddr,
    flags: PageFlags,
    nonblocking: bool,
) -> Result<(), VmmError> {
    let user = flags.contains(PageFlags::USER);
    let pml4_idx = va.pml4_index();
    let pdpt_idx = va.pdpt_index();
    let pd_idx = va.pd_index();
    let pt_idx = va.pt_index();

    unsafe {
        let pml4 = table_at(pml4_phys);
        let (pdpt, old_pml4e, created_pdpt) =
            get_or_alloc_next_table(&mut pml4.entries[pml4_idx], user, nonblocking)?;

        let (pd, old_pdpte, created_pd) =
            match get_or_alloc_next_table(&mut pdpt.entries[pdpt_idx], user, nonblocking) {
                Ok(v) => v,
                Err(e) => {
                    pml4.entries[pml4_idx] = old_pml4e;
                    if let Some(pdpt_pa) = created_pdpt {
                        invalidate_all_pcids();
                        flush_tlb_current();
                        free_table_frame(pdpt_pa, nonblocking);
                    }
                    return Err(e);
                }
            };

        let (pt, old_pde, created_pt) =
            match get_or_alloc_next_table(&mut pd.entries[pd_idx], user, nonblocking) {
                Ok(v) => v,
                Err(e) => {
                    pdpt.entries[pdpt_idx] = old_pdpte;
                    pml4.entries[pml4_idx] = old_pml4e;
                    if created_pd.is_some() || created_pdpt.is_some() {
                        invalidate_all_pcids();
                        flush_tlb_current();
                    }
                    if let Some(pd_pa) = created_pd {
                        free_table_frame(pd_pa, nonblocking);
                    }
                    if let Some(pdpt_pa) = created_pdpt {
                        free_table_frame(pdpt_pa, nonblocking);
                    }
                    return Err(e);
                }
            };

        let pte = &mut pt.entries[pt_idx];
        if (*pte & PageFlags::PRESENT.bits()) != 0 {
            // 理论上已存在映射时不会新建祖先，但仍完整恢复可能修改的标志并回滚
            pd.entries[pd_idx] = old_pde;
            pdpt.entries[pdpt_idx] = old_pdpte;
            pml4.entries[pml4_idx] = old_pml4e;
            if created_pt.is_some() || created_pd.is_some() || created_pdpt.is_some() {
                invalidate_all_pcids();
                flush_tlb_current();
            }
            if let Some(pt_pa) = created_pt {
                free_table_frame(pt_pa, nonblocking);
            }
            if let Some(pd_pa) = created_pd {
                free_table_frame(pd_pa, nonblocking);
            }
            if let Some(pdpt_pa) = created_pdpt {
                free_table_frame(pdpt_pa, nonblocking);
            }
            return Err(VmmError::AlreadyMapped);
        }

        let hw_flags =
            ((flags | PageFlags::PRESENT).sanitize_for_hw() & LEAF_FLAGS_MASK_4K) & !PTE_4K_PAT;
        *pte = (pa.as_u64() & PHYS_ADDR_MASK_4K) | hw_flags;
    }

    if pml4_phys == active_pml4_phys() {
        invlpg(va);
    }
    Ok(())
}

/// 在指定 PML4 中建立单个 4 KiB 页映射：`va -> pa`。
pub fn map_4k_in(
    pml4_phys: PhysAddr,
    va: VirtAddr,
    pa: PhysAddr,
    flags: PageFlags,
) -> Result<(), VmmError> {
    if !va.is_canonical() {
        return Err(VmmError::NonCanonicalAddress);
    }
    if !va.is_aligned(PAGE_SIZE_4K) || !pa.is_aligned(PAGE_SIZE_4K) {
        return Err(VmmError::UnalignedAddress);
    }
    validate_global_flag(va, flags)?;

    let _guard = VMM_LOCK.lock();
    map_4k_in_locked(pml4_phys, va, pa, flags, false)
}

/// 建立单个 4 KiB 页映射：`va -> pa`（作用于当前活跃 PML4）。
pub fn map_4k(va: VirtAddr, pa: PhysAddr, flags: PageFlags) -> Result<(), VmmError> {
    map_4k_in(active_pml4_phys(), va, pa, flags)
}

/// 供 `#PF` 按需调页专用：全程非阻塞地在指定 PML4 中建立 4 KiB 页映射。
pub fn try_map_4k_in_from_pf(
    pml4_phys: PhysAddr,
    va: VirtAddr,
    pa: PhysAddr,
    flags: PageFlags,
) -> Result<(), VmmError> {
    if !va.is_canonical() {
        return Err(VmmError::NonCanonicalAddress);
    }
    if !va.is_aligned(PAGE_SIZE_4K) || !pa.is_aligned(PAGE_SIZE_4K) {
        return Err(VmmError::UnalignedAddress);
    }
    validate_global_flag(va, flags)?;

    let Some(_guard) = VMM_LOCK.try_lock() else {
        return Err(VmmError::LockContended);
    };
    map_4k_in_locked(pml4_phys, va, pa, flags, true)
}

/// 供 `#PF` 按需调页专用：全程非阻塞（`VMM_LOCK.try_lock()` + `buddy::try_alloc_frame_zeroed()`）
/// 建立 4 KiB 页映射，绝不在已持有锁的中断前上下文上自旋死锁。
pub fn try_map_4k_from_pf(va: VirtAddr, pa: PhysAddr, flags: PageFlags) -> Result<(), VmmError> {
    try_map_4k_in_from_pf(active_pml4_phys(), va, pa, flags)
}

/// CoW 页表项就地晋升或重映射核心实现（调用方已持有 `VMM_LOCK`）。
fn remap_cow_4k_in_locked(
    pml4_phys: PhysAddr,
    va: VirtAddr,
    new_pa: Option<PhysAddr>,
    new_flags: PageFlags,
) -> Result<PhysAddr, VmmError> {
    unsafe {
        let pml4 = table_at(pml4_phys);
        let pml4e = pml4.entries[va.pml4_index()];
        if (pml4e & PageFlags::PRESENT.bits()) == 0 {
            return Err(VmmError::NotMapped);
        }
        let pdpt = table_at(PhysAddr::new(pml4e & PHYS_ADDR_MASK_4K));
        let pdpte = pdpt.entries[va.pdpt_index()];
        if (pdpte & PageFlags::PRESENT.bits()) == 0 {
            return Err(VmmError::NotMapped);
        }
        if (pdpte & PageFlags::HUGE_PAGE.bits()) != 0 {
            return Err(VmmError::HugePageConflict);
        }
        let pd = table_at(PhysAddr::new(pdpte & PHYS_ADDR_MASK_4K));
        let pde = pd.entries[va.pd_index()];
        if (pde & PageFlags::PRESENT.bits()) == 0 {
            return Err(VmmError::NotMapped);
        }
        if (pde & PageFlags::HUGE_PAGE.bits()) != 0 {
            return Err(VmmError::HugePageConflict);
        }
        let pt = table_at(PhysAddr::new(pde & PHYS_ADDR_MASK_4K));
        let pte = &mut pt.entries[va.pt_index()];
        if (*pte & PageFlags::PRESENT.bits()) == 0 {
            return Err(VmmError::NotMapped);
        }
        let old_pa = PhysAddr::new(*pte & PHYS_ADDR_MASK_4K);
        let target_pa = new_pa.unwrap_or(old_pa);
        let hw_flags =
            ((new_flags | PageFlags::PRESENT).sanitize_for_hw() & LEAF_FLAGS_MASK_4K) & !PTE_4K_PAT;
        *pte = (target_pa.as_u64() & PHYS_ADDR_MASK_4K) | hw_flags;
        if pml4_phys == active_pml4_phys() {
            invlpg(va);
        } else {
            invalidate_all_pcids();
        }
        crate::arch::smp::tlb_shootdown_range(pml4_phys.as_u64(), va.as_u64(), 1);
        Ok(old_pa)
    }
}

/// 供 `#PF` CoW 路径非阻塞重映射或就地晋升 4 KiB PTE。
pub fn try_remap_cow_4k_in_from_pf(
    pml4_phys: PhysAddr,
    va: VirtAddr,
    new_pa: Option<PhysAddr>,
    new_flags: PageFlags,
) -> Result<PhysAddr, VmmError> {
    if !va.is_canonical() {
        return Err(VmmError::NonCanonicalAddress);
    }
    if !va.is_aligned(PAGE_SIZE_4K) {
        return Err(VmmError::UnalignedAddress);
    }
    if let Some(pa) = new_pa
        && !pa.is_aligned(PAGE_SIZE_4K)
    {
        return Err(VmmError::UnalignedAddress);
    }
    validate_global_flag(va, new_flags)?;
    let Some(_guard) = VMM_LOCK.try_lock() else {
        return Err(VmmError::LockContended);
    };
    remap_cow_4k_in_locked(pml4_phys, va, new_pa, new_flags)
}

/// 供 `uaccess` 写入用户 CoW 缓冲区时在常规内核上下文执行阻塞式 CoW 重映射。
pub fn remap_cow_4k_in(
    pml4_phys: PhysAddr,
    va: VirtAddr,
    new_pa: Option<PhysAddr>,
    new_flags: PageFlags,
) -> Result<PhysAddr, VmmError> {
    if !va.is_canonical() {
        return Err(VmmError::NonCanonicalAddress);
    }
    if !va.is_aligned(PAGE_SIZE_4K) {
        return Err(VmmError::UnalignedAddress);
    }
    if let Some(pa) = new_pa
        && !pa.is_aligned(PAGE_SIZE_4K)
    {
        return Err(VmmError::UnalignedAddress);
    }
    validate_global_flag(va, new_flags)?;
    let _guard = VMM_LOCK.lock();
    remap_cow_4k_in_locked(pml4_phys, va, new_pa, new_flags)
}

/// 将主内核 PML4 的高半核项 (`256..512`) 完整克隆至新分配的用户 PML4（并清空低半用户区 `0..256`）。
pub fn clone_higher_half_into(dst_pml4_phys: PhysAddr) {
    let _guard = VMM_LOCK.lock();
    let k_pml4_phys = kernel_pml4_phys();
    unsafe {
        let src = table_ref(k_pml4_phys);
        let dst = table_at(dst_pml4_phys);
        for i in 0..256 {
            dst.entries[i] = 0;
        }
        for i in 256..512 {
            dst.entries[i] = src.entries[i];
        }
    }
}

/// Copy-on-Write `fork()` 页表克隆：遍历源地址空间低半用户区 (`0..256`) 的全部已映射 4 KiB 叶页，
/// 将非 `FileShared` 的父子双方可写页均降级为只读（清除 `WRITABLE`），而 `shared_ranges` 内的
/// `MAP_SHARED` 文件映射保留原始 `WRITABLE` 位供父子共享实时写入；递增每个共享叶帧的 `PageMeta.refcount`，
/// 并立即刷新父进程 TLB。若中途 OOM，自动完整回滚目标用户半区，绝不泄露物理页或引用计数。
#[allow(dead_code)]
pub fn clone_user_pages_cow(src_pml4_phys: PhysAddr, dst_pml4_phys: PhysAddr) -> Result<(), VmmError> {
    clone_user_pages_cow_with_shared(src_pml4_phys, dst_pml4_phys, &[])
}

/// 支持保留 `FileShared` 可写语义的 CoW `fork()` 页表克隆。
pub fn clone_user_pages_cow_with_shared(
    src_pml4_phys: PhysAddr,
    dst_pml4_phys: PhysAddr,
    shared_ranges: &[(u64, u64)],
) -> Result<(), VmmError> {
    let _guard = VMM_LOCK.lock();
    let res: Result<(), VmmError> = (|| {
        unsafe {
            let src_pml4 = table_at(src_pml4_phys);
            for pml4_idx in 0..256usize {
                let pml4e = src_pml4.entries[pml4_idx];
                if (pml4e & PageFlags::PRESENT.bits()) == 0 {
                    continue;
                }
                let src_pdpt = table_at(PhysAddr::new(pml4e & PHYS_ADDR_MASK_4K));
                for pdpt_idx in 0..512usize {
                    let pdpte = src_pdpt.entries[pdpt_idx];
                    if (pdpte & PageFlags::PRESENT.bits()) == 0 {
                        continue;
                    }
                    if (pdpte & PageFlags::HUGE_PAGE.bits()) != 0 {
                        return Err(VmmError::HugePageConflict);
                    }
                    let src_pd = table_at(PhysAddr::new(pdpte & PHYS_ADDR_MASK_4K));
                    for pd_idx in 0..512usize {
                        let pde = src_pd.entries[pd_idx];
                        if (pde & PageFlags::PRESENT.bits()) == 0 {
                            continue;
                        }
                        if (pde & PageFlags::HUGE_PAGE.bits()) != 0 {
                            // 2 MiB 用户共享只读模板大页：O(1) 克隆单条只读 PDE 至子地址空间并批量递增 512 子帧引用计数
                            let pa_2m = PhysAddr::new(pde & PHYS_ADDR_MASK_2M);
                            let cow_bits = (pde & LEAF_FLAGS_MASK_2M) & !PageFlags::WRITABLE.bits();
                            let cow_flags = PageFlags::from_bits_truncate(cow_bits);
                            let va_raw = ((pml4_idx as u64) << 39)
                                | ((pdpt_idx as u64) << 30)
                                | ((pd_idx as u64) << 21);
                            map_user_2m_in_locked(dst_pml4_phys, VirtAddr::new(va_raw), pa_2m, cow_flags)?;
                            buddy::inc_2m_subframes_refcount(pa_2m);
                            src_pd.entries[pd_idx] = (pa_2m.as_u64() & PHYS_ADDR_MASK_2M) | cow_bits;
                            continue;
                        }
                        let src_pt = table_at(PhysAddr::new(pde & PHYS_ADDR_MASK_4K));
                        for pt_idx in 0..512usize {
                            let pte = &mut src_pt.entries[pt_idx];
                            if (*pte & PageFlags::PRESENT.bits()) == 0 {
                                continue;
                            }
                            let pa = PhysAddr::new(*pte & PHYS_ADDR_MASK_4K);
                            let raw_flags = *pte & LEAF_FLAGS_MASK_4K;

                            let va_raw = ((pml4_idx as u64) << 39)
                                | ((pdpt_idx as u64) << 30)
                                | ((pd_idx as u64) << 21)
                                | ((pt_idx as u64) << 12);
                            let va = VirtAddr::new(va_raw);

                            let is_shared = shared_ranges
                                .iter()
                                .any(|&(start, end)| va_raw >= start && va_raw < end);
                            // FileShared 保留 WRITABLE 供父子进程共享直写同一 PageCache 帧；
                            // 其余页清除 WRITABLE 使父子任一方写入触发 CoW #PF。
                            let child_flags_bits = if is_shared {
                                raw_flags & !PageFlags::DIRTY.bits()
                            } else {
                                raw_flags & !PageFlags::WRITABLE.bits()
                            };
                            let child_flags = PageFlags::from_bits_truncate(child_flags_bits);

                            // 先为子地址空间建立映射（可能因 OOM 失败）
                            map_4k_in_locked(dst_pml4_phys, va, pa, child_flags, false)?;
                            // 子映射建立成功后再递增 refcount（仅非 FileShared 降级父 PTE 为只读）
                            let _ = buddy::inc_page_refcount(pa);
                            if !is_shared {
                                *pte = (pa.as_u64() & PHYS_ADDR_MASK_4K) | child_flags_bits;
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    })();

    if let Err(err) = res {
        // 回滚子地址空间所有已建映射、共享页 refcount 与子页表帧（此时仍持有 VMM_LOCK）
        let _ = destroy_user_half_locked(dst_pml4_phys, 0, false, 0);
        invalidate_all_pcids();
        if src_pml4_phys == active_pml4_phys() {
            flush_tlb_current();
        }
        return Err(err);
    }

    // 父进程可写 PTE 已改为只读：必须立即刷新本地与跨核 TLB 防止父进程沿用旧可写 TLB 条目破坏 CoW 隔离
    invalidate_all_pcids();
    if src_pml4_phys == active_pml4_phys() {
        flush_tlb_current();
    }
    crate::arch::smp::tlb_shootdown_all(false);
    Ok(())
}

/// 销毁指定用户 PML4 低半区 (`0..256`) 的内部实现（调用方已持有 `VMM_LOCK`）：
/// 1. 严格先失效目标 PCID 与 TLB 代际，再释放任何用户数据帧与页表物理帧；
/// 2. 全程**零堆分配**（无 `Vec`）原地自底向上回收用户 PT/PD/PDPT（及可选 PML4 自身），绝不触碰高半核 `256..512`；
/// 3. 返回本次因 `refcount: 1 -> 0` 真正释放且归属 `account_id` 的已计费 4 KiB 用户页数。
fn destroy_user_half_locked(
    pml4_phys: PhysAddr,
    pcid: u16,
    free_pml4_self: bool,
    account_id: u32,
) -> u32 {
    assert_ne!(
        pml4_phys,
        kernel_pml4_phys(),
        "destroy_user_half: refused to destroy kernel PML4"
    );
    assert_ne!(
        pml4_phys,
        active_pml4_phys(),
        "destroy_user_half: refused to destroy currently active CR3 PML4"
    );

    // Step 1: 严格在释放任何用户数据帧或页表帧之前失效目标 PCID 与全局 TLB 代际
    if pcid != 0 {
        invalidate_pcid(pcid);
    }
    invalidate_all_pcids();
    flush_tlb_current();

    let mut freed_for_account: u32 = 0;

    // Step 2: 零堆分配直接遍历用户半区 0..256，递减叶帧引用并逐级回收空页表帧
    unsafe {
        let pml4 = table_at(pml4_phys);
        for pml4_idx in 0..256usize {
            let pml4e = pml4.entries[pml4_idx];
            if (pml4e & PageFlags::PRESENT.bits()) == 0 {
                continue;
            }
            pml4.entries[pml4_idx] = 0;
            let pdpt_phys = PhysAddr::new(pml4e & PHYS_ADDR_MASK_4K);
            let pdpt = table_at(pdpt_phys);
            for pdpt_idx in 0..512usize {
                let pdpte = pdpt.entries[pdpt_idx];
                if (pdpte & PageFlags::PRESENT.bits()) == 0 {
                    continue;
                }
                pdpt.entries[pdpt_idx] = 0;
                if (pdpte & PageFlags::HUGE_PAGE.bits()) != 0 {
                    crate::serial_println!(
                        "[VMM][ERROR] destroy_user_half: unexpected 1G leaf at pml4[{}] pdpt[{}] ({:#018x})",
                        pml4_idx,
                        pdpt_idx,
                        pdpte
                    );
                    continue;
                }
                let pd_phys = PhysAddr::new(pdpte & PHYS_ADDR_MASK_4K);
                let pd = table_at(pd_phys);
                for pd_idx in 0..512usize {
                    let pde = pd.entries[pd_idx];
                    if (pde & PageFlags::PRESENT.bits()) == 0 {
                        continue;
                    }
                    pd.entries[pd_idx] = 0;
                    if (pde & PageFlags::HUGE_PAGE.bits()) != 0 {
                        let leaf_2m = PhysAddr::new(pde & PHYS_ADDR_MASK_2M);
                        let pfn = leaf_2m.pfn();
                        match buddy::inspect_page(pfn) {
                            Some((buddy::PageState::Allocated, 0, _)) => {
                                // M7 2 MiB 共享模板大页（由 512 个独立 Order-0 帧构成）：批量递减引用并在归零时自动合并回 Buddy
                                buddy::dec_2m_subframes_refcount_and_free(leaf_2m);
                            }
                            Some((buddy::PageState::Allocated, ord, _))
                                if ord as usize == buddy::ORDER_2M =>
                            {
                                crate::serial_println!(
                                    "[VMM][WARN] destroy_user_half: reclaiming owned user 2M leaf pa={:#018x}",
                                    leaf_2m.as_u64()
                                );
                                buddy::free_order(leaf_2m, buddy::ORDER_2M);
                            }
                            _ => {
                                crate::serial_println!(
                                    "[VMM][ERROR] destroy_user_half: unexpected non-Buddy 2M leaf at pml4[{}] pdpt[{}] pd[{}] ({:#018x})",
                                    pml4_idx,
                                    pdpt_idx,
                                    pd_idx,
                                    pde
                                );
                            }
                        }
                        continue;
                    }
                    let pt_phys = PhysAddr::new(pde & PHYS_ADDR_MASK_4K);
                    let pt = table_at(pt_phys);
                    for pt_idx in 0..512usize {
                        let pte = pt.entries[pt_idx];
                        if (pte & PageFlags::PRESENT.bits()) == 0 {
                            continue;
                        }
                        pt.entries[pt_idx] = 0;
                        let leaf_pa = PhysAddr::new(pte & PHYS_ADDR_MASK_4K);
                        let (new_rc, freed_acct) = buddy::dec_page_refcount_and_free_tagged(leaf_pa);
                        if new_rc == 0
                            && let Some(acct_id) = freed_acct
                        {
                            if account_id != 0 && acct_id == account_id {
                                freed_for_account = freed_for_account.saturating_add(1);
                            } else if acct_id != 0 {
                                crate::mm::address_space::SandboxMemAccount::release_vm_by_id(
                                    acct_id, 1,
                                );
                            }
                        }
                    }
                    buddy::free_frame(pt_phys);
                }
                buddy::free_frame(pd_phys);
            }
            buddy::free_frame(pdpt_phys);
        }
    }

    if free_pml4_self {
        buddy::free_frame(pml4_phys);
    }
    freed_for_account
}

/// 安全销毁独立用户地址空间（释放用户半区全部叶帧引用、失效 PCID/TLB 后回收全部用户页表及 PML4 自身），
/// 返回本次真正归零释放且归属 `account_id` 的已计费 VM 页数。
pub fn destroy_user_address_space(pml4_phys: PhysAddr, pcid: u16, account_id: u32) -> u32 {
    let _guard = VMM_LOCK.lock();
    destroy_user_half_locked(pml4_phys, pcid, true, account_id)
}

/// 解除指定 PML4 中单个 4 KiB 页映射，完成 TLB/PCID 失效后自动递归回收已清空的 Buddy 自有空页表。
///
/// 严格安全不变量（P0-2）：仅当 `pml4_idx < 256`（低半用户区）时才允许摘除并释放空 `PDPT`，
/// 绝不摘除或释放跨所有用户 PML4 浅共享的高半核 `PDPT`（防页表 UAF）。
pub fn unmap_4k_in(pml4_phys: PhysAddr, va: VirtAddr) -> Result<PhysAddr, VmmError> {
    if !va.is_canonical() {
        return Err(VmmError::NonCanonicalAddress);
    }
    if !va.is_aligned(PAGE_SIZE_4K) {
        return Err(VmmError::UnalignedAddress);
    }

    let _guard = VMM_LOCK.lock();
    let pml4_idx = va.pml4_index();
    let pdpt_idx = va.pdpt_index();
    let pd_idx = va.pd_index();
    let pt_idx = va.pt_index();

    let (old_phys, reclaim_pt, reclaim_pd, reclaim_pdpt) = unsafe {
        let pml4 = table_at(pml4_phys);
        let pml4e = pml4.entries[pml4_idx];
        if (pml4e & PageFlags::PRESENT.bits()) == 0 {
            return Err(VmmError::NotMapped);
        }
        let pdpt_phys = PhysAddr::new(pml4e & PHYS_ADDR_MASK_4K);
        let pdpt = table_at(pdpt_phys);
        let pdpte = pdpt.entries[pdpt_idx];
        if (pdpte & PageFlags::PRESENT.bits()) == 0 {
            return Err(VmmError::NotMapped);
        }
        if (pdpte & PageFlags::HUGE_PAGE.bits()) != 0 {
            return Err(VmmError::HugePageConflict);
        }
        let pd_phys = PhysAddr::new(pdpte & PHYS_ADDR_MASK_4K);
        let pd = table_at(pd_phys);
        let pde = pd.entries[pd_idx];
        if (pde & PageFlags::PRESENT.bits()) == 0 {
            return Err(VmmError::NotMapped);
        }
        if (pde & PageFlags::HUGE_PAGE.bits()) != 0 {
            return Err(VmmError::HugePageConflict);
        }
        let pt_phys = PhysAddr::new(pde & PHYS_ADDR_MASK_4K);
        let pt = table_at(pt_phys);
        let pte = &mut pt.entries[pt_idx];
        if (*pte & PageFlags::PRESENT.bits()) == 0 {
            return Err(VmmError::NotMapped);
        }
        let old_phys = PhysAddr::new(*pte & PHYS_ADDR_MASK_4K);
        *pte = 0;

        // 立即失效叶页 TLB（含 GLOBAL 条目）并推进其他 PCID 代际
        if pml4_phys == active_pml4_phys() {
            invlpg(va);
        }
        invalidate_all_pcids();

        // 自底向上摘除完全清空且归属 Buddy 的空页表（高半核 pml4_idx >= 256 严禁摘除共享 PDPT！）
        let mut r_pt: Option<PhysAddr> = None;
        let mut r_pd: Option<PhysAddr> = None;
        let mut r_pdpt: Option<PhysAddr> = None;

        if is_table_empty(pt) && buddy::is_reclaimable_page_table_frame(pt_phys) {
            pd.entries[pd_idx] = 0;
            r_pt = Some(pt_phys);

            if is_table_empty(pd) && buddy::is_reclaimable_page_table_frame(pd_phys) {
                pdpt.entries[pdpt_idx] = 0;
                r_pd = Some(pd_phys);

                if pml4_idx < 256
                    && is_table_empty(pdpt)
                    && buddy::is_reclaimable_page_table_frame(pdpt_phys)
                {
                    pml4.entries[pml4_idx] = 0;
                    r_pdpt = Some(pdpt_phys);
                }
            }
        }

        (old_phys, r_pt, r_pd, r_pdpt)
    };

    // 严格在归还任何已摘除的 PT/PD/PDPT 物理帧给 Buddy 之前刷新本地与跨核 TLB 及页表结构缓存
    let target_pml4 = if va.is_higher_half() {
        0
    } else {
        pml4_phys.as_u64()
    };
    if reclaim_pt.is_some() || reclaim_pd.is_some() || reclaim_pdpt.is_some() {
        invalidate_all_pcids();
        flush_tlb_current();
        crate::arch::smp::tlb_shootdown_all(false);
        if let Some(pt_pa) = reclaim_pt {
            buddy::free_frame(pt_pa);
        }
        if let Some(pd_pa) = reclaim_pd {
            buddy::free_frame(pd_pa);
        }
        if let Some(pdpt_pa) = reclaim_pdpt {
            buddy::free_frame(pdpt_pa);
        }
    } else {
        crate::arch::smp::tlb_shootdown_range(target_pml4, va.as_u64(), 1);
    }

    Ok(old_phys)
}

/// 解除单个 4 KiB 页映射，完成 TLB 失效后自动递归回收已清空的 Buddy 自有空页表（PT -> PD -> 低半 PDPT）。
pub fn unmap_4k(va: VirtAddr) -> Result<PhysAddr, VmmError> {
    unmap_4k_in(active_pml4_phys(), va)
}

/// 检查并清除指定 4 KiB 用户页表项的硬件 `DIRTY` 位（位 6）；若原本为脏则执行本核与跨核 TLB 失效并返回 `true`。
pub fn test_and_clear_dirty_4k_in(pml4_phys: PhysAddr, va: VirtAddr) -> bool {
    if !va.is_canonical() || !va.is_aligned(PAGE_SIZE_4K) {
        return false;
    }
    let _guard = VMM_LOCK.lock();
    let pml4_idx = va.pml4_index();
    let pdpt_idx = va.pdpt_index();
    let pd_idx = va.pd_index();
    let pt_idx = va.pt_index();

    let was_dirty = unsafe {
        let pml4 = table_ref(pml4_phys);
        let pml4e = pml4.entries[pml4_idx];
        if (pml4e & PageFlags::PRESENT.bits()) == 0 {
            return false;
        }
        let pdpt = table_ref(PhysAddr::new(pml4e & PHYS_ADDR_MASK_4K));
        let pdpte = pdpt.entries[pdpt_idx];
        if (pdpte & PageFlags::PRESENT.bits()) == 0
            || (pdpte & PageFlags::HUGE_PAGE.bits()) != 0
        {
            return false;
        }
        let pd = table_ref(PhysAddr::new(pdpte & PHYS_ADDR_MASK_4K));
        let pde = pd.entries[pd_idx];
        if (pde & PageFlags::PRESENT.bits()) == 0 || (pde & PageFlags::HUGE_PAGE.bits()) != 0 {
            return false;
        }
        let pt = table_at(PhysAddr::new(pde & PHYS_ADDR_MASK_4K));
        let pte = &mut pt.entries[pt_idx];
        if (*pte & PageFlags::PRESENT.bits()) == 0 {
            return false;
        }
        if (*pte & PageFlags::DIRTY.bits()) == 0 {
            return false;
        }
        *pte &= !PageFlags::DIRTY.bits();
        if pml4_phys == active_pml4_phys() {
            invlpg(va);
        }
        invalidate_all_pcids();
        true
    };

    if was_dirty {
        let target_pml4 = if va.is_higher_half() {
            0
        } else {
            pml4_phys.as_u64()
        };
        crate::arch::smp::tlb_shootdown_range(target_pml4, va.as_u64(), 1);
    }
    was_dirty
}

/// 解除指定用户 PML4 中单个 2 MiB 大页映射（用于 `map_shared_2m_template` 回滚），不释放叶帧。
pub fn unmap_user_2m_in(pml4_phys: PhysAddr, va: VirtAddr) -> Result<PhysAddr, VmmError> {
    if !va.is_canonical() || va.is_higher_half() {
        return Err(VmmError::NonCanonicalAddress);
    }
    if !va.is_aligned(PAGE_SIZE_2M) {
        return Err(VmmError::UnalignedAddress);
    }
    let _guard = VMM_LOCK.lock();
    let pml4_idx = va.pml4_index();
    let pdpt_idx = va.pdpt_index();
    let pd_idx = va.pd_index();

    let (old_phys, reclaim_pd, reclaim_pdpt) = unsafe {
        let pml4 = table_at(pml4_phys);
        let pml4e = pml4.entries[pml4_idx];
        if (pml4e & PageFlags::PRESENT.bits()) == 0 {
            return Err(VmmError::NotMapped);
        }
        let pdpt_phys = PhysAddr::new(pml4e & PHYS_ADDR_MASK_4K);
        let pdpt = table_at(pdpt_phys);
        let pdpte = pdpt.entries[pdpt_idx];
        if (pdpte & PageFlags::PRESENT.bits()) == 0 {
            return Err(VmmError::NotMapped);
        }
        if (pdpte & PageFlags::HUGE_PAGE.bits()) != 0 {
            return Err(VmmError::HugePageConflict);
        }
        let pd_phys = PhysAddr::new(pdpte & PHYS_ADDR_MASK_4K);
        let pd = table_at(pd_phys);
        let pde = &mut pd.entries[pd_idx];
        if (*pde & PageFlags::PRESENT.bits()) == 0 {
            return Err(VmmError::NotMapped);
        }
        if (*pde & PageFlags::HUGE_PAGE.bits()) == 0 {
            return Err(VmmError::NotHugePage);
        }
        let old_phys = PhysAddr::new(*pde & PHYS_ADDR_MASK_2M);
        *pde = 0;

        let mut r_pd: Option<PhysAddr> = None;
        let mut r_pdpt: Option<PhysAddr> = None;
        if is_table_empty(pd) && buddy::is_reclaimable_page_table_frame(pd_phys) {
            pdpt.entries[pdpt_idx] = 0;
            r_pd = Some(pd_phys);
            if pml4_idx < 256
                && is_table_empty(pdpt)
                && buddy::is_reclaimable_page_table_frame(pdpt_phys)
            {
                pml4.entries[pml4_idx] = 0;
                r_pdpt = Some(pdpt_phys);
            }
        }
        (old_phys, r_pd, r_pdpt)
    };

    invalidate_all_pcids();
    if pml4_phys == active_pml4_phys() || reclaim_pd.is_some() || reclaim_pdpt.is_some() {
        flush_tlb_current();
    }
    crate::arch::smp::tlb_shootdown_range(pml4_phys.as_u64(), va.as_u64(), 512);
    if let Some(pd_pa) = reclaim_pd {
        buddy::free_frame(pd_pa);
    }
    if let Some(pdpt_pa) = reclaim_pdpt {
        buddy::free_frame(pdpt_pa);
    }
    Ok(old_phys)
}

/// 仅沿指定用户地址空间中已存在（`PRESENT=1`）的页表子树遍历 `[start, end)`，
/// 对全部独占（`refcount == 1`）4 KiB 叶帧标记 `PG_ZERO_ON_FREE`（跳过空 PML4E/PDPTE/PDE 与 2M 共享模板，杜绝未映射空间线性扫描）。
pub fn mark_user_private_pages_zero_on_free(pml4_phys: PhysAddr, start: u64, end: u64) {
    let start_aligned = start & !(PAGE_SIZE_4K - 1);
    let end_aligned = end.min(crate::mm::addr::USER_LIMIT);
    if start_aligned >= end_aligned {
        return;
    }
    let _guard = VMM_LOCK.lock();
    unsafe {
        let pml4 = table_ref(pml4_phys);
        let p4_start = VirtAddr::new(start_aligned).pml4_index();
        let p4_end = VirtAddr::new(end_aligned - 1).pml4_index().min(255);
        for p4 in p4_start..=p4_end {
            let pml4e = pml4.entries[p4];
            if (pml4e & PageFlags::PRESENT.bits()) == 0 {
                continue;
            }
            let pdpt = table_ref(PhysAddr::new(pml4e & PHYS_ADDR_MASK_4K));
            let p4_base = (p4 as u64) << 39;
            for p3 in 0..512usize {
                let pdpt_base = p4_base | ((p3 as u64) << 30);
                let pdpt_end = pdpt_base + PAGE_SIZE_1G;
                if pdpt_end <= start_aligned || pdpt_base >= end_aligned {
                    continue;
                }
                let pdpte = pdpt.entries[p3];
                if (pdpte & PageFlags::PRESENT.bits()) == 0
                    || (pdpte & PageFlags::HUGE_PAGE.bits()) != 0
                {
                    continue;
                }
                let pd = table_ref(PhysAddr::new(pdpte & PHYS_ADDR_MASK_4K));
                for p2 in 0..512usize {
                    let pd_base = pdpt_base | ((p2 as u64) << 21);
                    let pd_end = pd_base + PAGE_SIZE_2M;
                    if pd_end <= start_aligned || pd_base >= end_aligned {
                        continue;
                    }
                    let pde = pd.entries[p2];
                    if (pde & PageFlags::PRESENT.bits()) == 0
                        || (pde & PageFlags::HUGE_PAGE.bits()) != 0
                    {
                        continue;
                    }
                    let pt = table_ref(PhysAddr::new(pde & PHYS_ADDR_MASK_4K));
                    for p1 in 0..512usize {
                        let va = pd_base | ((p1 as u64) << 12);
                        if va < start_aligned || va >= end_aligned {
                            continue;
                        }
                        let pte = pt.entries[p1];
                        if (pte & PageFlags::PRESENT.bits()) == 0 {
                            continue;
                        }
                        let pa = PhysAddr::new(pte & PHYS_ADDR_MASK_4K);
                        if buddy::page_refcount(pa) == 1 {
                            buddy::mark_zero_on_free(pa);
                        }
                    }
                }
            }
        }
    }
}

/// 修改单个已映射 4 KiB 页的访问权限并刷新 TLB。
///
/// 严格：
/// - 校验祖先表项（PML4E/PDPTE/PDE）的有效权限（`W`/`U`/`NX`），防止发布无法生效或越权的叶项；
/// - 完整保留原 PTE 中的内存类型/PAT 位（`PWT`、`PCD`、`PAT`）而不将其清零；
/// - 禁止在用户或低半空间映射上设置 `GLOBAL`。
pub fn protect_4k(va: VirtAddr, new_flags: PageFlags) -> Result<(), VmmError> {
    if !va.is_canonical() {
        return Err(VmmError::NonCanonicalAddress);
    }
    if !va.is_aligned(PAGE_SIZE_4K) {
        return Err(VmmError::UnalignedAddress);
    }
    validate_global_flag(va, new_flags)?;

    let _guard = VMM_LOCK.lock();
    unsafe {
        let pml4 = table_at(active_pml4_phys());
        let pml4e = pml4.entries[va.pml4_index()];
        if (pml4e & PageFlags::PRESENT.bits()) == 0 {
            return Err(VmmError::NotMapped);
        }
        let pdpt = table_at(PhysAddr::new(pml4e & PHYS_ADDR_MASK_4K));
        let pdpte = pdpt.entries[va.pdpt_index()];
        if (pdpte & PageFlags::PRESENT.bits()) == 0 {
            return Err(VmmError::NotMapped);
        }
        if (pdpte & PageFlags::HUGE_PAGE.bits()) != 0 {
            return Err(VmmError::HugePageConflict);
        }
        let pd = table_at(PhysAddr::new(pdpte & PHYS_ADDR_MASK_4K));
        let pde = pd.entries[va.pd_index()];
        if (pde & PageFlags::PRESENT.bits()) == 0 {
            return Err(VmmError::NotMapped);
        }
        if (pde & PageFlags::HUGE_PAGE.bits()) != 0 {
            return Err(VmmError::HugePageConflict);
        }
        let pt = table_at(PhysAddr::new(pde & PHYS_ADDR_MASK_4K));
        let pte = &mut pt.entries[va.pt_index()];
        if (*pte & PageFlags::PRESENT.bits()) == 0 {
            return Err(VmmError::NotMapped);
        }

        // 在发布新 PTE 前核验祖先表项的有效权限约束
        let ancestors_writable = (pml4e & pdpte & pde & PageFlags::WRITABLE.bits()) != 0;
        let ancestors_user = (pml4e & pdpte & pde & PageFlags::USER.bits()) != 0;
        let ancestors_nx = ((pml4e | pdpte | pde) & PageFlags::NO_EXECUTE.bits()) != 0;

        if new_flags.contains(PageFlags::WRITABLE) && !ancestors_writable {
            return Err(VmmError::PermissionDenied);
        }
        if new_flags.contains(PageFlags::USER) && !ancestors_user {
            return Err(VmmError::PermissionDenied);
        }
        if !new_flags.contains(PageFlags::NO_EXECUTE) && cpu::nxe_enabled() && ancestors_nx {
            return Err(VmmError::PermissionDenied);
        }

        let pa = *pte & PHYS_ADDR_MASK_4K;
        let existing_memtype = *pte & MEMTYPE_MASK_4K;
        let updated_perms =
            (new_flags | PageFlags::PRESENT).sanitize_for_hw() & PROTECT_MUTABLE_MASK_4K;
        *pte = pa | existing_memtype | updated_perms;
    }

    invlpg(va);
    invalidate_all_pcids();
    let target_pml4 = if va.is_higher_half() {
        0
    } else {
        active_pml4_phys().as_u64()
    };
    crate::arch::smp::tlb_shootdown_range(target_pml4, va.as_u64(), 1);
    Ok(())
}

/// 建立单个 2 MiB 大页映射（`PDE.PS = 1`），OOM/冲突时回滚本次新建的空祖先页表。
pub fn map_2m(va: VirtAddr, pa: PhysAddr, flags: PageFlags) -> Result<(), VmmError> {
    if !va.is_canonical() {
        return Err(VmmError::NonCanonicalAddress);
    }
    if !va.is_aligned(PAGE_SIZE_2M) || !pa.is_aligned(PAGE_SIZE_2M) {
        return Err(VmmError::UnalignedAddress);
    }
    if flags.contains(PageFlags::USER) {
        return Err(VmmError::InvalidFlags);
    }
    validate_global_flag(va, flags)?;

    let _guard = VMM_LOCK.lock();
    let user = flags.contains(PageFlags::USER);
    let pml4_idx = va.pml4_index();
    let pdpt_idx = va.pdpt_index();
    let pd_idx = va.pd_index();

    unsafe {
        let pml4 = table_at(active_pml4_phys());
        let (pdpt, old_pml4e, created_pdpt) =
            get_or_alloc_next_table(&mut pml4.entries[pml4_idx], user, false)?;

        let (pd, old_pdpte, created_pd) =
            match get_or_alloc_next_table(&mut pdpt.entries[pdpt_idx], user, false) {
                Ok(v) => v,
                Err(e) => {
                    pml4.entries[pml4_idx] = old_pml4e;
                    if let Some(pdpt_pa) = created_pdpt {
                        invalidate_all_pcids();
                        flush_tlb_current();
                        buddy::free_frame(pdpt_pa);
                    }
                    return Err(e);
                }
            };

        let pde = &mut pd.entries[pd_idx];
        if (*pde & PageFlags::PRESENT.bits()) != 0 {
            pdpt.entries[pdpt_idx] = old_pdpte;
            pml4.entries[pml4_idx] = old_pml4e;
            if created_pd.is_some() || created_pdpt.is_some() {
                invalidate_all_pcids();
                flush_tlb_current();
            }
            if let Some(pd_pa) = created_pd {
                buddy::free_frame(pd_pa);
            }
            if let Some(pdpt_pa) = created_pdpt {
                buddy::free_frame(pdpt_pa);
            }
            return Err(VmmError::AlreadyMapped);
        }

        let hw_flags =
            (flags | PageFlags::PRESENT | PageFlags::HUGE_PAGE).sanitize_for_hw() & LEAF_FLAGS_MASK_2M;
        *pde = (pa.as_u64() & PHYS_ADDR_MASK_2M) | hw_flags;
    }

    invlpg(va);
    Ok(())
}

/// 解除单个未分裂的 2 MiB 大页映射并返回原 2 MiB 物理基址，TLB 失效后回收已清空的 Buddy 空祖先页表。
pub fn unmap_2m(va: VirtAddr) -> Result<PhysAddr, VmmError> {
    if !va.is_canonical() {
        return Err(VmmError::NonCanonicalAddress);
    }
    if !va.is_aligned(PAGE_SIZE_2M) {
        return Err(VmmError::UnalignedAddress);
    }

    let _guard = VMM_LOCK.lock();
    let pml4_idx = va.pml4_index();
    let pdpt_idx = va.pdpt_index();
    let pd_idx = va.pd_index();

    let (old_phys, was_global, reclaim_pd, reclaim_pdpt) = unsafe {
        let pml4 = table_at(active_pml4_phys());
        let pml4e = pml4.entries[pml4_idx];
        if (pml4e & PageFlags::PRESENT.bits()) == 0 {
            return Err(VmmError::NotMapped);
        }
        let pdpt_phys = PhysAddr::new(pml4e & PHYS_ADDR_MASK_4K);
        let pdpt = table_at(pdpt_phys);
        let pdpte = pdpt.entries[pdpt_idx];
        if (pdpte & PageFlags::PRESENT.bits()) == 0 {
            return Err(VmmError::NotMapped);
        }
        if (pdpte & PageFlags::HUGE_PAGE.bits()) != 0 {
            return Err(VmmError::HugePageConflict);
        }
        let pd_phys = PhysAddr::new(pdpte & PHYS_ADDR_MASK_4K);
        let pd = table_at(pd_phys);
        let pde = &mut pd.entries[pd_idx];
        if (*pde & PageFlags::PRESENT.bits()) == 0 {
            return Err(VmmError::NotMapped);
        }
        if (*pde & PageFlags::HUGE_PAGE.bits()) == 0 {
            return Err(VmmError::NotHugePage);
        }
        let was_global = (*pde & PageFlags::GLOBAL.bits()) != 0;
        let old_phys = PhysAddr::new(*pde & PHYS_ADDR_MASK_2M);
        *pde = 0;

        let mut r_pd: Option<PhysAddr> = None;
        let mut r_pdpt: Option<PhysAddr> = None;
        if is_table_empty(pd) && buddy::is_reclaimable_page_table_frame(pd_phys) {
            pdpt.entries[pdpt_idx] = 0;
            r_pd = Some(pd_phys);

            if pml4_idx < 256
                && is_table_empty(pdpt)
                && buddy::is_reclaimable_page_table_frame(pdpt_phys)
            {
                pml4.entries[pml4_idx] = 0;
                r_pdpt = Some(pdpt_phys);
            }
        }

        (old_phys, was_global, r_pd, r_pdpt)
    };

    // 先完成本地与跨核 TLB 失效与全局 PCID 代际推进，再归还空页表帧给 Buddy（GLOBAL 2M 页必须翻转 CR4.PGE 清全量 TLB）
    if was_global {
        flush_tlb_global();
    } else {
        invlpg(va);
        invalidate_all_pcids();
        flush_tlb_current();
        let target_pml4 = if va.is_higher_half() {
            0
        } else {
            active_pml4_phys().as_u64()
        };
        crate::arch::smp::tlb_shootdown_range(target_pml4, va.as_u64(), 512);
    }

    if let Some(pd_pa) = reclaim_pd {
        buddy::free_frame(pd_pa);
    }
    if let Some(pdpt_pa) = reclaim_pdpt {
        buddy::free_frame(pdpt_pa);
    }

    Ok(old_phys)
}

/// 在线将包含 `va` 的 2 MiB 大页无损分裂为 512 个连续 4 KiB 页表项。
///
/// 步骤：
/// 1. 定位对应 PDE 并校验 `PRESENT | HUGE_PAGE`；
/// 2. 从 Buddy 分配一个新的 4 KiB 页表页 (`pt_phys`)；
/// 3. 完整保留原 2 MiB 页的物理地址、权限标志、`NX` 位以及 `PAT` 位（PDE bit 12 -> PTE bit 7），
///    填充全部 512 个 4 KiB PTE（非高半核或用户页剥离 `GLOBAL`）；
/// 4. 用指向新 PT 的目录项替换原 PDE；
/// 5. 执行 `invlpg` + 全局 PCID 失效 + 本地 TLB 刷新确保不残留旧 2 MiB TLB 缓存条目。
pub fn split_2m_page(va: VirtAddr) -> Result<PhysAddr, VmmError> {
    if !va.is_canonical() {
        return Err(VmmError::NonCanonicalAddress);
    }
    let base_va = va.align_down(PAGE_SIZE_2M);

    let _guard = VMM_LOCK.lock();
    let (pt_phys, was_global) = unsafe {
        let pml4 = table_at(active_pml4_phys());
        let pml4e = pml4.entries[base_va.pml4_index()];
        if (pml4e & PageFlags::PRESENT.bits()) == 0 {
            return Err(VmmError::NotMapped);
        }
        let pdpt = table_at(PhysAddr::new(pml4e & PHYS_ADDR_MASK_4K));
        let pdpte = pdpt.entries[base_va.pdpt_index()];
        if (pdpte & PageFlags::PRESENT.bits()) == 0 {
            return Err(VmmError::NotMapped);
        }
        if (pdpte & PageFlags::HUGE_PAGE.bits()) != 0 {
            return Err(VmmError::HugePageConflict);
        }
        let pd = table_at(PhysAddr::new(pdpte & PHYS_ADDR_MASK_4K));
        let pde = &mut pd.entries[base_va.pd_index()];
        if (*pde & PageFlags::PRESENT.bits()) == 0 {
            return Err(VmmError::NotMapped);
        }
        if (*pde & PageFlags::HUGE_PAGE.bits()) == 0 {
            return Err(VmmError::NotHugePage);
        }

        let old_pde = *pde;
        let was_global = (old_pde & PageFlags::GLOBAL.bits()) != 0;
        let base_pa = old_pde & PHYS_ADDR_MASK_2M;

        // 保留常规属性位并精确转换 PAT 位（PDE bit 12 -> PTE bit 7）
        let preserve_mask = (PageFlags::PRESENT
            | PageFlags::WRITABLE
            | PageFlags::USER
            | PageFlags::WRITE_THROUGH
            | PageFlags::NO_CACHE
            | PageFlags::ACCESSED
            | PageFlags::DIRTY
            | PageFlags::GLOBAL
            | PageFlags::NO_EXECUTE)
            .sanitize_for_hw();
        let mut pte_flags = old_pde & preserve_mask;
        if (old_pde & PageFlags::USER.bits()) != 0 || !base_va.is_higher_half() {
            pte_flags &= !PageFlags::GLOBAL.bits();
        }
        if (old_pde & PDE_2M_PAT) != 0 {
            pte_flags |= PTE_4K_PAT;
        }

        let new_pt_phys = buddy::alloc_frame_zeroed().ok_or(VmmError::OutOfMemory)?;
        let new_pt = table_at(new_pt_phys);
        for i in 0..512usize {
            let page_pa = base_pa + (i as u64) * PAGE_SIZE_4K;
            core::ptr::write_volatile(
                &mut new_pt.entries[i] as *mut u64,
                (page_pa & PHYS_ADDR_MASK_4K) | pte_flags,
            );
        }

        let mut new_pde_flags = PageFlags::PRESENT | PageFlags::WRITABLE;
        if (old_pde & PageFlags::USER.bits()) != 0 {
            new_pde_flags |= PageFlags::USER;
        }
        // Release 屏障 + 原子发布 PDE，确保全部 512 条 PTE 先于 PDE 可见于硬件页表遍历器
        core::sync::atomic::fence(Ordering::Release);
        let new_pde_val = (new_pt_phys.as_u64() & PHYS_ADDR_MASK_4K) | new_pde_flags.bits();
        AtomicU64::from_ptr(pde as *mut u64).store(new_pde_val, Ordering::Release);
        (new_pt_phys, was_global)
    };

    // GLOBAL 2M 页分裂必须翻转 CR4.PGE 刷清全部潜在 512×4K 拆分层级 TLB 项；非 GLOBAL 页执行 invlpg + PCID + CR3 + 跨核 Shootdown
    if was_global {
        flush_tlb_global();
    } else {
        invlpg(base_va);
        invalidate_all_pcids();
        flush_tlb_current();
        let target_pml4 = if base_va.is_higher_half() {
            0
        } else {
            active_pml4_phys().as_u64()
        };
        crate::arch::smp::tlb_shootdown_range(target_pml4, base_va.as_u64(), 512);
    }
    SPLIT_2M_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(pt_phys)
}

/// 在指定用户 PML4 中映射单个 2 MiB 共享只读模板大页（`PDE.PS=1, USER=1, GLOBAL=0`，调用方已持有 `VMM_LOCK`）。
fn map_user_2m_in_locked(
    pml4_phys: PhysAddr,
    va: VirtAddr,
    pa: PhysAddr,
    flags: PageFlags,
) -> Result<(), VmmError> {
    if !va.is_canonical() {
        return Err(VmmError::NonCanonicalAddress);
    }
    if !va.is_aligned(PAGE_SIZE_2M) || !pa.is_aligned(PAGE_SIZE_2M) {
        return Err(VmmError::UnalignedAddress);
    }
    if va.is_higher_half() || !flags.contains(PageFlags::USER) || flags.contains(PageFlags::GLOBAL) {
        return Err(VmmError::InvalidFlags);
    }

    let pml4_idx = va.pml4_index();
    let pdpt_idx = va.pdpt_index();
    let pd_idx = va.pd_index();

    unsafe {
        let pml4 = table_at(pml4_phys);
        let (pdpt, old_pml4e, created_pdpt) =
            get_or_alloc_next_table(&mut pml4.entries[pml4_idx], true, false)?;

        let (pd, old_pdpte, created_pd) =
            match get_or_alloc_next_table(&mut pdpt.entries[pdpt_idx], true, false) {
                Ok(v) => v,
                Err(e) => {
                    pml4.entries[pml4_idx] = old_pml4e;
                    if let Some(pdpt_pa) = created_pdpt {
                        invalidate_all_pcids();
                        flush_tlb_current();
                        buddy::free_frame(pdpt_pa);
                    }
                    return Err(e);
                }
            };

        let pde = &mut pd.entries[pd_idx];
        if (*pde & PageFlags::PRESENT.bits()) != 0 {
            pdpt.entries[pdpt_idx] = old_pdpte;
            pml4.entries[pml4_idx] = old_pml4e;
            if created_pd.is_some() || created_pdpt.is_some() {
                invalidate_all_pcids();
                flush_tlb_current();
            }
            if let Some(pd_pa) = created_pd {
                buddy::free_frame(pd_pa);
            }
            if let Some(pdpt_pa) = created_pdpt {
                buddy::free_frame(pdpt_pa);
            }
            return Err(VmmError::AlreadyMapped);
        }

        let hw_flags = ((flags | PageFlags::PRESENT | PageFlags::HUGE_PAGE).sanitize_for_hw()
            & LEAF_FLAGS_MASK_2M)
            & !PageFlags::GLOBAL.bits();
        *pde = (pa.as_u64() & PHYS_ADDR_MASK_2M) | hw_flags;
    }

    if pml4_phys == active_pml4_phys() {
        invlpg(va);
    }
    Ok(())
}

/// 在指定用户 PML4 中建立 2 MiB 共享只读模板大页映射（不改变物理帧引用计数，由调用方对称管理）。
pub fn map_user_2m_in(
    pml4_phys: PhysAddr,
    va: VirtAddr,
    pa: PhysAddr,
    flags: PageFlags,
) -> Result<(), VmmError> {
    let _guard = VMM_LOCK.lock();
    map_user_2m_in_locked(pml4_phys, va, pa, flags)
}

/// 在指定用户 PML4 中将 2 MiB 共享只读大页在线无损裂变为 512×4 KiB 只读 PTE（精确保留 `USER`/`NX`/`PAT` 并剥离 `GLOBAL`）。
fn split_user_2m_in_locked(
    pml4_phys: PhysAddr,
    va: VirtAddr,
    from_pf: bool,
) -> Result<PhysAddr, VmmError> {
    if !va.is_canonical() || va.is_higher_half() {
        return Err(VmmError::NonCanonicalAddress);
    }
    let base_va = va.align_down(PAGE_SIZE_2M);

    let pt_phys = unsafe {
        let pml4 = table_at(pml4_phys);
        let pml4e = pml4.entries[base_va.pml4_index()];
        if (pml4e & PageFlags::PRESENT.bits()) == 0 {
            return Err(VmmError::NotMapped);
        }
        let pdpt = table_at(PhysAddr::new(pml4e & PHYS_ADDR_MASK_4K));
        let pdpte = pdpt.entries[base_va.pdpt_index()];
        if (pdpte & PageFlags::PRESENT.bits()) == 0 {
            return Err(VmmError::NotMapped);
        }
        if (pdpte & PageFlags::HUGE_PAGE.bits()) != 0 {
            return Err(VmmError::HugePageConflict);
        }
        let pd = table_at(PhysAddr::new(pdpte & PHYS_ADDR_MASK_4K));
        let pde = &mut pd.entries[base_va.pd_index()];
        if (*pde & PageFlags::PRESENT.bits()) == 0 {
            return Err(VmmError::NotMapped);
        }
        if (*pde & PageFlags::HUGE_PAGE.bits()) == 0 {
            return Err(VmmError::NotHugePage);
        }

        let old_pde = *pde;
        let base_pa = old_pde & PHYS_ADDR_MASK_2M;

        // 保留常规属性位，强制清除 WRITABLE & GLOBAL，并精确转换 PAT 位（PDE bit 12 -> PTE bit 7）
        let preserve_mask = (PageFlags::PRESENT
            | PageFlags::USER
            | PageFlags::WRITE_THROUGH
            | PageFlags::NO_CACHE
            | PageFlags::ACCESSED
            | PageFlags::DIRTY
            | PageFlags::NO_EXECUTE)
            .sanitize_for_hw();
        let mut pte_flags = old_pde & preserve_mask;
        if (old_pde & PDE_2M_PAT) != 0 {
            pte_flags |= PTE_4K_PAT;
        }

        let new_pt_phys = if from_pf {
            match buddy::try_alloc_user_frame_zeroed(buddy::KERNEL_BUDDY_HEADROOM_FRAMES) {
                Ok(Some(pa)) => pa,
                Ok(None) => return Err(VmmError::OutOfMemory),
                Err(()) => return Err(VmmError::LockContended),
            }
        } else {
            buddy::alloc_user_frame_zeroed(buddy::KERNEL_BUDDY_HEADROOM_FRAMES)
                .ok_or(VmmError::OutOfMemory)?
        };

        let new_pt = table_at(new_pt_phys);
        for i in 0..512usize {
            let page_pa = base_pa + (i as u64) * PAGE_SIZE_4K;
            core::ptr::write_volatile(
                &mut new_pt.entries[i] as *mut u64,
                (page_pa & PHYS_ADDR_MASK_4K) | pte_flags,
            );
        }

        let new_pde_flags = PageFlags::PRESENT | PageFlags::WRITABLE | PageFlags::USER;
        core::sync::atomic::fence(Ordering::Release);
        let new_pde_val = (new_pt_phys.as_u64() & PHYS_ADDR_MASK_4K) | new_pde_flags.bits();
        AtomicU64::from_ptr(pde as *mut u64).store(new_pde_val, Ordering::Release);
        new_pt_phys
    };

    invalidate_all_pcids();
    if pml4_phys == active_pml4_phys() {
        invlpg(base_va);
        flush_tlb_current();
    }
    crate::arch::smp::tlb_shootdown_range(pml4_phys.as_u64(), base_va.as_u64(), 512);
    SPLIT_2M_COUNT.fetch_add(1, Ordering::AcqRel);
    COW_2M_SPLIT_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(pt_phys)
}

/// 供 `#PF` 非阻塞调用：将用户 2 MiB 共享大页在线裂变为 512×4 KiB 只读 PTE。
pub fn try_split_user_2m_in_from_pf(pml4_phys: PhysAddr, va: VirtAddr) -> Result<PhysAddr, VmmError> {
    let Some(_guard) = VMM_LOCK.try_lock() else {
        return Err(VmmError::LockContended);
    };
    split_user_2m_in_locked(pml4_phys, va, true)
}

/// 供常规内核路径（`uaccess`）调用：将用户 2 MiB 共享大页在线裂变为 512×4 KiB 只读 PTE。
pub fn split_user_2m_in(pml4_phys: PhysAddr, va: VirtAddr) -> Result<PhysAddr, VmmError> {
    let _guard = VMM_LOCK.lock();
    split_user_2m_in_locked(pml4_phys, va, false)
}

/// 若包含 `va` 的最底层 4 KiB PT（及连带清空的 PD/PDPT）已全部清空且属于 Buddy 分配页，
/// 则严格在 **先清父项 + 完成 TLB 刷新** 之后安全回收至 Buddy。
#[allow(dead_code)]
pub fn reclaim_empty_pt(va: VirtAddr) -> bool {
    if !va.is_canonical() {
        return false;
    }
    let _guard = VMM_LOCK.lock();
    let pml4_idx = va.pml4_index();
    let pdpt_idx = va.pdpt_index();
    let pd_idx = va.pd_index();

    let (reclaim_pt, reclaim_pd, reclaim_pdpt) = unsafe {
        let pml4 = table_at(active_pml4_phys());
        let pml4e = pml4.entries[pml4_idx];
        if (pml4e & PageFlags::PRESENT.bits()) == 0 {
            return false;
        }
        let pdpt_phys = PhysAddr::new(pml4e & PHYS_ADDR_MASK_4K);
        let pdpt = table_at(pdpt_phys);
        let pdpte = pdpt.entries[pdpt_idx];
        if (pdpte & PageFlags::PRESENT.bits()) == 0 || (pdpte & PageFlags::HUGE_PAGE.bits()) != 0 {
            return false;
        }
        let pd_phys = PhysAddr::new(pdpte & PHYS_ADDR_MASK_4K);
        let pd = table_at(pd_phys);
        let pde = pd.entries[pd_idx];
        if (pde & PageFlags::PRESENT.bits()) == 0 || (pde & PageFlags::HUGE_PAGE.bits()) != 0 {
            return false;
        }
        let pt_phys = PhysAddr::new(pde & PHYS_ADDR_MASK_4K);
        let pt = table_ref(pt_phys);
        if !is_table_empty(pt) || !buddy::is_reclaimable_page_table_frame(pt_phys) {
            return false;
        }

        pd.entries[pd_idx] = 0;
        let r_pt = Some(pt_phys);
        let mut r_pd = None;
        let mut r_pdpt = None;

        if is_table_empty(pd) && buddy::is_reclaimable_page_table_frame(pd_phys) {
            pdpt.entries[pdpt_idx] = 0;
            r_pd = Some(pd_phys);

            if pml4_idx < 256
                && is_table_empty(pdpt)
                && buddy::is_reclaimable_page_table_frame(pdpt_phys)
            {
                pml4.entries[pml4_idx] = 0;
                r_pdpt = Some(pdpt_phys);
            }
        }

        (r_pt, r_pd, r_pdpt)
    };

    // 先失效 TLB 与页表结构缓存，再归还页表帧给 Buddy
    invalidate_all_pcids();
    flush_tlb_current();

    if let Some(pt_pa) = reclaim_pt {
        buddy::free_frame(pt_pa);
    }
    if let Some(pd_pa) = reclaim_pd {
        buddy::free_frame(pd_pa);
    }
    if let Some(pdpt_pa) = reclaim_pdpt {
        buddy::free_frame(pdpt_pa);
    }
    true
}

/// 只读 4 级页表遍历内部实现（调用方必须已持有 `VMM_LOCK`，全程仅构造不可变 `&PageTable`）。
fn walk_va_in_locked(pml4_phys: PhysAddr, va: VirtAddr) -> PageWalkResult {
    let pml4_idx = va.pml4_index();
    let pdpt_idx = va.pdpt_index();
    let pd_idx = va.pd_index();
    let pt_idx = va.pt_index();

    let mut res = PageWalkResult {
        va,
        pml4_idx,
        pdpt_idx,
        pd_idx,
        pt_idx,
        pml4_entry: 0,
        pdpt_entry: None,
        pd_entry: None,
        pt_entry: None,
        mapped: false,
        page_size: None,
        phys_addr: None,
        flags: PageFlags::EMPTY,
    };

    if !va.is_canonical() {
        return res;
    }

    unsafe {
        let pml4 = table_ref(pml4_phys);
        let pml4e = pml4.entries[pml4_idx];
        res.pml4_entry = pml4e;
        if (pml4e & PageFlags::PRESENT.bits()) == 0 {
            return res;
        }

        let pdpt = table_ref(PhysAddr::new(pml4e & PHYS_ADDR_MASK_4K));
        let pdpte = pdpt.entries[pdpt_idx];
        res.pdpt_entry = Some(pdpte);
        if (pdpte & PageFlags::PRESENT.bits()) == 0 {
            return res;
        }
        if (pdpte & PageFlags::HUGE_PAGE.bits()) != 0 {
            let base = pdpte & PHYS_ADDR_MASK_1G;
            let _ = PAGE_SIZE_1G;
            res.mapped = true;
            res.page_size = Some(PageSize::Size1G);
            res.phys_addr = Some(PhysAddr::new(base + va.page_offset_1g()));
            res.flags = PageFlags::from_bits_truncate(pdpte & LEAF_FLAGS_MASK_1G);
            return res;
        }

        let pd = table_ref(PhysAddr::new(pdpte & PHYS_ADDR_MASK_4K));
        let pde = pd.entries[pd_idx];
        res.pd_entry = Some(pde);
        if (pde & PageFlags::PRESENT.bits()) == 0 {
            return res;
        }
        if (pde & PageFlags::HUGE_PAGE.bits()) != 0 {
            let base = pde & PHYS_ADDR_MASK_2M;
            res.mapped = true;
            res.page_size = Some(PageSize::Size2M);
            res.phys_addr = Some(PhysAddr::new(base + va.page_offset_2m()));
            res.flags = PageFlags::from_bits_truncate(pde & LEAF_FLAGS_MASK_2M);
            return res;
        }

        let pt = table_ref(PhysAddr::new(pde & PHYS_ADDR_MASK_4K));
        let pte = pt.entries[pt_idx];
        res.pt_entry = Some(pte);
        if (pte & PageFlags::PRESENT.bits()) == 0 {
            return res;
        }

        let base = pte & PHYS_ADDR_MASK_4K;
        res.mapped = true;
        res.page_size = Some(PageSize::Size4K);
        res.phys_addr = Some(PhysAddr::new(base + va.page_offset_4k()));
        res.flags = PageFlags::from_bits_truncate(pte & LEAF_FLAGS_MASK_4K);
    }

    res
}

/// 在指定 PML4 上执行完整只读 4 级页表遍历（常规上下文获取 `VMM_LOCK`）。
pub fn walk_va_in(pml4_phys: PhysAddr, va: VirtAddr) -> PageWalkResult {
    let _guard = VMM_LOCK.lock();
    walk_va_in_locked(pml4_phys, va)
}

/// 非阻塞在指定 PML4 上执行只读 4 级页表遍历（`#PF` 路径调用）。
pub fn try_walk_va_in(pml4_phys: PhysAddr, va: VirtAddr) -> Option<PageWalkResult> {
    let _guard = VMM_LOCK.try_lock()?;
    Some(walk_va_in_locked(pml4_phys, va))
}

/// 执行完整只读 4 级页表遍历（常规上下文获取 `VMM_LOCK`）。
pub fn walk_va(va: VirtAddr) -> PageWalkResult {
    walk_va_in(active_pml4_phys(), va)
}

/// 非阻塞诊断专用只读 4 级页表遍历（`#PF` 路径调用）。
///
/// 若 `VMM_LOCK` 正被中断前上下文持有则立即返回 `None`，绝不无锁访问页表或构造可变引用。
pub fn try_walk_va(va: VirtAddr) -> Option<PageWalkResult> {
    try_walk_va_in(active_pml4_phys(), va)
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
