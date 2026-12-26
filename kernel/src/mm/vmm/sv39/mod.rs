//! RISC-V 64 Sv39 3 级页表虚拟内存管理器（VMM）：支持 4 KiB / 2 MiB 混合分页、在线 2 MiB 大页裂变、
//! 软件 `A`/`D` 位维护与硬件 ASID 感知的 `satp` 切换。
//!
//! 严格遵循 RISC-V Privileged Architecture Sv39 规范：
//! - 3 级 512 项页表：`L2 (VPN[2], 1 GiB)` -> `L1 (VPN[1], 2 MiB megapage)` -> `L0 (VPN[0], 4 KiB)`；
//! - 物理页号 PPN 位于 PTE bits `[53:10]`，高保留位 `[63:54]` 严格置 `0`；
//! - **非叶目录项严格保证 `V=1, R=W=X=U=G=A=D=0`**；
//! - 高半核共享 `L2[256..512]`，低半用户区位于 `L2[0..256]`（256 GiB）；
//! - 完整实现 `2 MiB -> 512 × 4 KiB` 在线裂变、`test_and_clear_dirty_4k_in` 与软件 `A`/`D` 位原子更新。

mod fault;
mod page_table;

pub use fault::{
    clone_higher_half_into, clone_user_pages_cow_with_shared, destroy_user_address_space,
    mark_user_private_pages_zero_on_free, remap_cow_4k_in, split_2m_page, split_user_2m_in,
    transfer_exclusive_account_pages, try_map_4k_from_pf, try_map_4k_in_from_pf,
    try_remap_cow_4k_in_from_pf, try_split_user_2m_in_from_pf,
};
pub use page_table::{
    map_2m, map_4k, map_4k_in, map_user_2m_in, protect_4k, protect_4k_in,
    test_and_clear_dirty_4k_in, try_walk_va, try_walk_va_in, unmap_2m, unmap_4k, unmap_4k_in,
    unmap_user_2m_in, walk_va, walk_va_in,
};

use super::{FbCacheMode, PageSize, VmmError};

use core::fmt;
use core::ops::{BitAnd, BitOr, BitOrAssign};
use core::ptr::addr_of_mut;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::arch::gdt;
use crate::arch::percpu::MAX_CPUS;
use crate::arch::riscv64::csr::{
    self, SATP_ASID_SHIFT, SATP_MODE_SV39, SATP_PPN_MASK,
};
use crate::mm::addr::{
    IST1_GUARD_REGION_VA, IST1_SEARCH_WINDOW_SIZE, IST1_STACK_PAGES, IST1_TOTAL_PAGES,
    KERNEL_VMALLOC_BASE, PAGE_SIZE_4K, PhysAddr, VirtAddr,
};
use crate::mm::buddy;
use crate::mm::vma;
use crate::sync::{IrqSpinLock, irq_disable_pop, irq_disable_push};

// Sv39 硬件 PTE 位定义
pub(super) const PTE_V: u64 = 1 << 0;
pub(super) const PTE_R: u64 = 1 << 1;
pub(super) const PTE_W: u64 = 1 << 2;
pub(super) const PTE_X: u64 = 1 << 3;
pub(super) const PTE_U: u64 = 1 << 4;
pub(super) const PTE_G: u64 = 1 << 5;
pub(super) const PTE_A: u64 = 1 << 6;
pub(super) const PTE_D: u64 = 1 << 7;
pub(super) const PTE_RWX: u64 = PTE_R | PTE_W | PTE_X;

/// Sv39 PPN 字段掩码（44-bit PPN 位于 PTE bits `[53:10]`）。
pub(super) const SV39_PPN_MASK: u64 = (1u64 << 44) - 1;

#[inline]
pub(super) const fn pte_is_valid(pte: u64) -> bool {
    (pte & PTE_V) != 0
}

#[inline]
pub(super) const fn pte_is_leaf(pte: u64) -> bool {
    (pte & PTE_V) != 0 && (pte & PTE_RWX) != 0
}

#[inline]
pub(super) const fn pte_phys_addr(pte: u64) -> PhysAddr {
    PhysAddr::new(((pte >> 10) & SV39_PPN_MASK) << 12)
}

#[inline]
pub(super) const fn encode_ppn(pa: PhysAddr) -> u64 {
    ((pa.as_u64() >> 12) & SV39_PPN_MASK) << 10
}

/// 构造严格合规的 Sv39 非叶目录项（`V=1`，`R=W=X=U=G=A=D=0`）。
#[inline]
pub(super) const fn encode_non_leaf_pte(child_phys: PhysAddr) -> u64 {
    encode_ppn(child_phys) | PTE_V
}

/// 将跨架构 [`PageFlags`] 编码为 Sv39 叶 PTE 硬件属性位。
///
/// - 所有有效叶页均置 `V | R | A`；
/// - 可写内核页与显式携带 `DIRTY` 的页预置 `D=1`；可写用户页默认 `D=0`，首次写入经软件 A/D 快速路径置 `D=1`，
///   完整支持 `msync` `test_and_clear_dirty_4k_in` 脏页收割；
/// - `NO_EXECUTE` 反向编码为硬件 `X` 位；高保留位 `[63:54]` 严格清零防止无 Svpbmt 硬件报保留位缺页。
#[inline]
pub(super) const fn encode_leaf_flags(flags: PageFlags) -> u64 {
    let mut bits = PTE_V | PTE_R | PTE_A;
    if flags.contains(PageFlags::WRITABLE) {
        bits |= PTE_W;
        if !flags.contains(PageFlags::USER) || flags.contains(PageFlags::DIRTY) {
            bits |= PTE_D;
        }
    }
    if !flags.contains(PageFlags::NO_EXECUTE) {
        bits |= PTE_X;
    }
    if flags.contains(PageFlags::USER) {
        bits |= PTE_U;
    }
    if flags.contains(PageFlags::GLOBAL) {
        bits |= PTE_G;
    }
    bits
}

/// 将 Sv39 叶 PTE 硬件位解码为跨架构 [`PageFlags`]。
#[inline]
pub(super) const fn decode_leaf_flags(pte: u64, is_huge: bool) -> PageFlags {
    if (pte & PTE_V) == 0 {
        return PageFlags::EMPTY;
    }
    let mut bits = PageFlags::PRESENT.bits();
    if (pte & PTE_W) != 0 {
        bits |= PageFlags::WRITABLE.bits();
    }
    if (pte & PTE_U) != 0 {
        bits |= PageFlags::USER.bits();
    }
    if (pte & PTE_X) == 0 {
        bits |= PageFlags::NO_EXECUTE.bits();
    }
    if (pte & PTE_G) != 0 {
        bits |= PageFlags::GLOBAL.bits();
    }
    if (pte & PTE_A) != 0 {
        bits |= PageFlags::ACCESSED.bits();
    }
    if (pte & PTE_D) != 0 {
        bits |= PageFlags::DIRTY.bits();
    }
    if is_huge {
        bits |= PageFlags::HUGE_PAGE.bits();
    }
    PageFlags::from_bits_truncate(bits)
}

/// 软件 A/D 位缺页快速路径处理结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdFaultOutcome {
    /// 命中仅缺 `A`/`D` 位的合法叶 PTE，已原子置位并执行 `sfence.vma` 可直接重试。
    Fixed,
    /// 非 A/D 位故障（未映射或真实权限违例），交由上层缺页处理器处理。
    NotAdFault { leaf_present: bool },
    /// `VMM_LOCK` 短暂争用。
    LockContended,
}

/// ASID 槽位总数（映射 12-bit 逻辑 ASID `0..=4095`，并按硬件有效位宽掩码截断）。
const ASID_COUNT: usize = 4096;

#[derive(Clone, Copy)]
struct PerCpuAsidSlot {
    owner_root: u64,
    global_gen: u64,
    slot_gen: u64,
}

impl PerCpuAsidSlot {
    const fn empty() -> Self {
        Self {
            owner_root: 0,
            global_gen: 0,
            slot_gen: 0,
        }
    }
}

#[repr(C, align(64))]
struct PerCpuTlbSlots {
    slots: [PerCpuAsidSlot; ASID_COUNT],
}

impl PerCpuTlbSlots {
    const fn new() -> Self {
        Self {
            slots: [PerCpuAsidSlot::empty(); ASID_COUNT],
        }
    }
}

/// 纯每核私有硬件 ASID 状态表：仅在关中断下由本核按 `hw_asid` 下标独占读写，零数据竞争、零缓存行乒乓。
static mut PER_CPU_TLB_SLOTS: [PerCpuTlbSlots; MAX_CPUS] = [const { PerCpuTlbSlots::new() }; MAX_CPUS];
/// 按硬件 ASID 槽位单调递增的失效代际号（仅由 `invalidate_pcid` 递增，`switch_cr3` 只读）。
static ASID_INVAL_GEN: [AtomicU64; ASID_COUNT] = [const { AtomicU64::new(1) }; ASID_COUNT];
static GLOBAL_TLB_GEN: AtomicU64 = AtomicU64::new(1);

/// 返回当前硬件支持的非零有效 ASID 上限（收敛至 `0..=4095`，防止 `<12-bit` 硬件发生 ASID 截断别名）。
#[inline]
pub fn max_hw_pcid() -> u16 {
    (csr::asid_mask().min(0x0FFF)) as u16
}

static ACTIVE_IST1_GUARD_VA: AtomicU64 = AtomicU64::new(0);
static KERNEL_ROOT_PHYS: AtomicU64 = AtomicU64::new(0);
pub(super) static SPLIT_2M_COUNT: AtomicU64 = AtomicU64::new(0);
pub(super) static COW_2M_SPLIT_COUNT: AtomicU64 = AtomicU64::new(0);

static FB_CACHE_MODE: IrqSpinLock<FbCacheMode> = IrqSpinLock::new(FbCacheMode::NoFramebuffer);

#[inline]
pub fn cow_2m_split_count() -> u64 {
    COW_2M_SPLIT_COUNT.load(Ordering::Acquire)
}

#[inline]
pub fn split_2m_count() -> u64 {
    SPLIT_2M_COUNT.load(Ordering::Acquire)
}

#[inline]
pub fn fb_cache_mode() -> FbCacheMode {
    *FB_CACHE_MODE.lock()
}

/// Sv39 平台 GOP/ramfb 帧缓冲直接沿用固件与 HHDM 映射（不依赖 x86 PAT）。
pub fn configure_framebuffer_pat_wc(_base_va: u64, len: u64) -> FbCacheMode {
    let mode = if len == 0 {
        FbCacheMode::NoFramebuffer
    } else {
        FbCacheMode::Inherited("Sv39 direct/ramfb")
    };
    *FB_CACHE_MODE.lock() = mode;
    mode
}

/// 跨架构统一页表权限与属性标志集合（`PRESENT = 1 << 0` 与 Sv39 `PTE_V` 严格对齐）。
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

    #[inline]
    #[allow(dead_code)]
    pub fn sanitize_for_hw(self) -> u64 {
        self.0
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
        let disp = PageFlagsDisplay {
            flags: *self,
            page_size: if self.contains(Self::HUGE_PAGE) {
                Some(PageSize::Size2M)
            } else {
                Some(PageSize::Size4K)
            },
        };
        fmt::Display::fmt(&disp, f)
    }
}

/// 按 Sv39 架构语义格式化页表标志位 (`V|R|W|X|U|G|A|D|2M`)。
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
        let valid = fl.contains(PageFlags::PRESENT);
        emit(valid, "V")?;
        emit(valid, "R")?;
        emit(fl.contains(PageFlags::WRITABLE), "W")?;
        emit(valid && !fl.contains(PageFlags::NO_EXECUTE), "X")?;
        emit(fl.contains(PageFlags::USER), "U")?;
        emit(fl.contains(PageFlags::GLOBAL), "G")?;
        emit(fl.contains(PageFlags::ACCESSED), "A")?;
        emit(fl.contains(PageFlags::DIRTY), "D")?;
        if matches!(self.page_size, Some(PageSize::Size2M)) {
            emit(true, "2M")?;
        } else if matches!(self.page_size, Some(PageSize::Size1G)) {
            emit(true, "1G")?;
        }
        if first {
            f.write_str("NONE")?;
        }
        Ok(())
    }
}

/// Sv39 3 级页表遍历结果（字段与 x86_64 [`PageWalkResult`] 对齐以零改动复用上层诊断与 HUD）：
/// - `pdpt_idx` / `pdpt_entry`：Sv39 根表 `L2 (VPN[2])`（同时镜像至 `pml4_idx` / `pml4_entry` 保持兼容）；
/// - `pd_idx` / `pd_entry`：Sv39 `L1 (VPN[1], 2 MiB)`；
/// - `pt_idx` / `pt_entry`：Sv39 `L0 (VPN[0], 4 KiB)`。
#[derive(Clone, Copy, Debug)]
pub struct PageWalkResult {
    #[allow(dead_code)]
    pub va: VirtAddr,
    #[allow(dead_code)]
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
    #[inline]
    pub const fn display_flags(&self) -> PageFlagsDisplay {
        PageFlagsDisplay {
            flags: self.flags,
            page_size: self.page_size,
        }
    }
}

#[repr(C, align(4096))]
pub(super) struct PageTable {
    pub(super) entries: [u64; 512],
}

pub(super) static VMM_LOCK: IrqSpinLock<()> = IrqSpinLock::new(());

/// 返回当前活跃 Sv39 根页表 (`L2`) 的物理地址（从 `satp.PPN` 提取）。
#[inline]
pub fn active_pml4_phys() -> PhysAddr {
    PhysAddr::new((csr::read_satp() & SATP_PPN_MASK) << 12)
}

/// 记录主内核 Sv39 根页表物理基址，并断言高半核动态窗口 `L2[496]` 已预分配并钉扎。
pub fn init_kernel_pml4() {
    let root = active_pml4_phys();
    unsafe {
        let slot = VirtAddr::new(KERNEL_VMALLOC_BASE).pdpt_index();
        let entry = table_ref(root).entries[slot];
        assert!(
            pte_is_valid(entry) && !pte_is_leaf(entry),
            "init_kernel_pml4: Sv39 L2[{}] L1 table must be pre-allocated and pinned",
            slot
        );
    }
    KERNEL_ROOT_PHYS.store(root.as_u64(), Ordering::Release);
}

/// 返回主内核 Sv39 根页表物理基址（ASID=0，供内核线程切回及高半核 `L2[256..512]` 克隆）。
#[inline]
pub fn kernel_pml4_phys() -> PhysAddr {
    let cached = KERNEL_ROOT_PHYS.load(Ordering::Acquire);
    if cached != 0 {
        PhysAddr::new(cached)
    } else {
        active_pml4_phys()
    }
}

#[inline]
pub fn ist1_guard_va() -> VirtAddr {
    VirtAddr::new(ACTIVE_IST1_GUARD_VA.load(Ordering::Acquire))
}

#[inline]
pub fn invlpg(va: VirtAddr) {
    csr::sfence_vma_addr(va.as_u64());
}

#[inline]
pub fn invalidate_all_pcids() {
    let prev = GLOBAL_TLB_GEN.fetch_add(1, Ordering::AcqRel);
    if prev == u64::MAX {
        GLOBAL_TLB_GEN
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Relaxed)
            .ok();
    }
}

#[inline]
#[allow(dead_code)]
pub fn invalidate_pcid(asid: u16) {
    let eff_mask = csr::asid_mask() & 0x0FFF;
    if eff_mask == 0 {
        invalidate_all_pcids();
        return;
    }
    let hw_idx = ((asid as u64) & eff_mask) as usize;
    let prev = ASID_INVAL_GEN[hw_idx].fetch_add(1, Ordering::AcqRel);
    if prev == u64::MAX {
        ASID_INVAL_GEN[hw_idx]
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Relaxed)
            .ok();
    }
}

#[inline]
pub fn flush_tlb_current() {
    csr::sfence_vma_all();
}

pub fn flush_tlb_global_local() {
    irq_disable_push();
    invalidate_all_pcids();
    csr::sfence_vma_all();
    irq_disable_pop();
}

pub fn flush_tlb_global() {
    if crate::arch::smp::online_cpu_count() > 1 {
        invalidate_all_pcids();
        crate::arch::smp::tlb_shootdown_all(true);
    } else {
        flush_tlb_global_local();
        crate::arch::smp::tlb_shootdown_all(true);
    }
}

/// 硬件 ASID 感知的 Sv39 `satp` 地址空间切换（每核私有表按硬件截断后的 `hw_asid` 索引）。
#[inline]
pub fn switch_cr3(root_phys: PhysAddr, asid: u16, noflush: bool) {
    assert!(
        root_phys.is_aligned(PAGE_SIZE_4K),
        "switch_cr3: unaligned Sv39 root physical address"
    );
    let base = root_phys.as_u64();
    let ppn = (base >> 12) & SATP_PPN_MASK;

    irq_disable_push();
    let eff_mask = csr::asid_mask() & 0x0FFF;
    let hw_asid = (asid as u64) & eff_mask;
    let cpu_id = crate::arch::percpu::current_cpu_id();

    if eff_mask != 0 && hw_asid != 0 && cpu_id < MAX_CPUS {
        let slot_idx = hw_asid as usize;
        let cur_gen = GLOBAL_TLB_GEN.load(Ordering::Acquire);
        let cur_slot_gen = ASID_INVAL_GEN[slot_idx].load(Ordering::Acquire);
        let slot = unsafe { &mut (*addr_of_mut!(PER_CPU_TLB_SLOTS[cpu_id])).slots[slot_idx] };
        let can_noflush = noflush
            && slot.owner_root == base
            && slot.global_gen == cur_gen
            && slot.slot_gen == cur_slot_gen
            && cur_gen != 0
            && cur_slot_gen != 0;

        let satp_val = SATP_MODE_SV39 | (hw_asid << SATP_ASID_SHIFT) | ppn;
        unsafe {
            csr::write_satp(satp_val);
        }
        if !can_noflush {
            csr::sfence_vma_asid(hw_asid as u16);
            slot.owner_root = base;
            slot.global_gen = cur_gen;
            slot.slot_gen = cur_slot_gen;
        }
    } else {
        // hw_mask == 0 或 hw_asid == 0（内核根表/退化态）：强制全量刷新 TLB
        let satp_val = SATP_MODE_SV39 | ppn;
        unsafe {
            csr::write_satp(satp_val);
        }
        csr::sfence_vma_all();
    }
    crate::arch::percpu::current()
        .last_tlb_refresh_scause
        .store(0, Ordering::Relaxed);
    crate::arch::percpu::set_active_pml4_phys(base);
    irq_disable_pop();
}

/// Sv39 软件 `A`/`D` 位与跨核陈旧 TLB 缺页快速路径（供 `trap.rs` 在缺页异常最前端调用）：
/// - 若当前活跃页表在 `va` 处存在合法叶 PTE、权限完全允许本次访存、且缺失 `A` 或写缺失 `D` 位，
///   则原地原子置位 `PTE_A | (is_write -> PTE_D)` 并执行 `sfence.vma va` 后返回 [`AdFaultOutcome::Fixed`]；
/// - 若权限已完全允许且内存中 `PTE_A/PTE_D` 均已就绪（典型场景：远端核已置 `PTE_D=1` 而本核残留 `D=0` 陈旧 TLB），
///   则经每核单槽防死循环守卫校验后执行本核 `sfence.vma va` 并返回 [`AdFaultOutcome::Fixed`]。
pub fn try_handle_sv39_ad_fault(
    va: VirtAddr,
    sepc: u64,
    scause: u64,
    from_user: bool,
    is_write: bool,
    is_exec: bool,
) -> AdFaultOutcome {
    if !va.is_canonical() {
        return AdFaultOutcome::NotAdFault {
            leaf_present: false,
        };
    }
    let Some(_guard) = VMM_LOCK.try_lock() else {
        return AdFaultOutcome::LockContended;
    };

    unsafe {
        let l2 = table_at(active_pml4_phys());
        let l2e = &mut l2.entries[va.pdpt_index()];
        if !pte_is_valid(*l2e) {
            return AdFaultOutcome::NotAdFault {
                leaf_present: false,
            };
        }
        let leaf_ptr: *mut u64 = if pte_is_leaf(*l2e) {
            l2e as *mut u64
        } else {
            let l1 = table_at(pte_phys_addr(*l2e));
            let l1e = &mut l1.entries[va.pd_index()];
            if !pte_is_valid(*l1e) {
                return AdFaultOutcome::NotAdFault {
                    leaf_present: false,
                };
            }
            if pte_is_leaf(*l1e) {
                l1e as *mut u64
            } else {
                let l0 = table_at(pte_phys_addr(*l1e));
                let l0e = &mut l0.entries[va.pt_index()];
                if !pte_is_leaf(*l0e) {
                    return AdFaultOutcome::NotAdFault {
                        leaf_present: false,
                    };
                }
                l0e as *mut u64
            }
        };

        let pte = *leaf_ptr;
        // 核验特权级与访问权限
        let is_user_page = (pte & PTE_U) != 0;
        if from_user && !is_user_page {
            return AdFaultOutcome::NotAdFault { leaf_present: true };
        }
        if !from_user && is_user_page {
            return AdFaultOutcome::NotAdFault { leaf_present: true };
        }
        let allowed = if is_exec {
            (pte & PTE_X) != 0
        } else if is_write {
            (pte & PTE_W) != 0
        } else {
            (pte & PTE_R) != 0
        };
        if !allowed {
            return AdFaultOutcome::NotAdFault { leaf_present: true };
        }

        let need = PTE_A | if is_write { PTE_D } else { 0 };
        let pcpu = crate::arch::percpu::current();
        if (pte & need) != need {
            pcpu.last_tlb_refresh_scause.store(0, Ordering::Relaxed);
            AtomicU64::from_ptr(leaf_ptr).fetch_or(need, Ordering::AcqRel);
            csr::sfence_vma_addr(va.as_u64());
            return AdFaultOutcome::Fixed;
        }

        // 内存中 PTE_V/R/W/X/U 与 A/D 均已合法就绪：必然是本核陈旧 TLB 导致缺页。
        // 通过每核单槽 (sepc, va, scause) 守卫杜绝未知硬件异常下的无限页故障死循环。
        let prev_scause = pcpu.last_tlb_refresh_scause.load(Ordering::Relaxed);
        let prev_sepc = pcpu.last_tlb_refresh_sepc.load(Ordering::Relaxed);
        let prev_va = pcpu.last_tlb_refresh_va.load(Ordering::Relaxed);
        if prev_scause == scause && prev_sepc == sepc && prev_va == va.as_u64() {
            pcpu.last_tlb_refresh_scause.store(0, Ordering::Relaxed);
            return AdFaultOutcome::NotAdFault { leaf_present: true };
        }
        pcpu.last_tlb_refresh_sepc.store(sepc, Ordering::Relaxed);
        pcpu.last_tlb_refresh_va.store(va.as_u64(), Ordering::Relaxed);
        pcpu.last_tlb_refresh_scause.store(scause, Ordering::Relaxed);
        csr::sfence_vma_addr(va.as_u64());
        AdFaultOutcome::Fixed
    }
}

#[inline]
pub(super) unsafe fn table_at(phys: PhysAddr) -> &'static mut PageTable {
    unsafe { &mut *phys.as_mut_ptr::<PageTable>() }
}

#[inline]
pub(super) unsafe fn table_ref(phys: PhysAddr) -> &'static PageTable {
    unsafe { &*(phys.as_mut_ptr::<PageTable>() as *const PageTable) }
}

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

fn find_unused_ist1_slot() -> Option<VirtAddr> {
    let region_bytes = IST1_TOTAL_PAGES * PAGE_SIZE_4K;
    let mut candidate = IST1_GUARD_REGION_VA;
    let search_end = IST1_GUARD_REGION_VA.saturating_add(IST1_SEARCH_WINDOW_SIZE);
    while candidate.saturating_add(region_bytes) <= search_end {
        if is_ist1_slot_completely_unused(candidate) {
            return Some(VirtAddr::new(candidate));
        }
        candidate = candidate.saturating_add(PAGE_SIZE_4K);
    }
    None
}

/// 在专用高半核动态槽 `L2[496]` (`KERNEL_VMALLOC_BASE`) 分配带 Guard Page 的 20 KiB 保护栈，
/// 同时自动钉扎 `L2[496]` 供所有用户地址空间共享高半核动态窗口。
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
