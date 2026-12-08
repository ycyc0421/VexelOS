//! x86_64 4 级页表虚拟内存管理器（VMM）：支持 4 KiB / 2 MiB 混合分页、在线 2 MiB 大页分裂与 PCID。
//!
//! 严格遵循 Intel SDM Vol. 3A 第 4 章 4-Level Paging 规范：
//! - 支持 [`map_4k`]、[`unmap_4k`]、[`protect_4k`]、[`map_2m`]、[`unmap_2m`]；
//! - 支持在线大页分裂 [`split_2m_page`]：从 Buddy 分配 4 KiB PT，完整保留原 2 MiB PDE 的物理基址、
//!   访问权限、`NX` 与 `PAT` 属性并填充全部 512 个 4 KiB PTE，原子替换 PDE 后执行 TLB 刷新；
//! - 提供 4 级/3 级/2 级完整页表跟踪 [`walk_va`] -> [`PageWalkResult`]，服务于 `walk` 命令、
//!   `#PF` 诊断与 M4 实时 HUD；
//! - 提供 PCID 感知的 [`switch_cr3`]（启用 `CR4.PCIDE` 时设置 `CR3[11:0] = pcid` 与 `CR3[63] = noflush`，
//!   不支持 PCID 时优雅降级为传统 CR3 切换）；
//! - 负责在启动期分配并映射带底端未映射 Guard Page 的 20 KiB `IST1` (`#DF`) 保护栈并更新 TSS。

use core::arch::asm;
use core::fmt;
use core::ops::{BitAnd, BitOr, BitOrAssign};

use crate::arch::{cpu, gdt};
use crate::mm::addr::{
    IST1_GUARD_REGION_VA, IST1_STACK_PAGES, IST1_TOTAL_PAGES, PAGE_SIZE_1G, PAGE_SIZE_2M,
    PAGE_SIZE_4K, PhysAddr, VirtAddr,
};
use crate::mm::buddy::{self, PageState};
use crate::sync::IrqSpinLock;

/// 标准 4 KiB 页表项物理地址掩码（bits `[51:12]`）。
const PHYS_ADDR_MASK_4K: u64 = 0x000F_FFFF_FFFF_F000;
/// 2 MiB 大页 PDE 物理地址掩码（bits `[51:21]`）。
const PHYS_ADDR_MASK_2M: u64 = 0x000F_FFFF_FFE0_0000;
/// 1 GiB 巨页 PDPTE 物理地址掩码（bits `[51:30]`）。
const PHYS_ADDR_MASK_1G: u64 = 0x000F_FFFF_C000_0000;
/// 2 MiB PDE 的 PAT 位（bit 12），分裂为 4 KiB PTE 时需映射至 PTE bit 7。
const PDE_2M_PAT: u64 = 1 << 12;
const PTE_4K_PAT: u64 = 1 << 7;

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

/// 刷新当前上下文非全局 TLB（在 PCID 模式下以 `NOFLUSH=0` 重载当前 CR3）。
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

/// PCID 感知的 CR3 地址空间切换。
///
/// 当 `CR4.PCIDE` 激活时：
/// - `CR3[11:0]` 写入 12-bit `pcid`；
/// - `CR3[63]` 写入 `noflush`（置 1 时跳过刷新该 PCID 的既有 TLB 条目）；
/// 否则优雅回退为传统 64-bit PML4 物理基址写入。
#[inline]
pub fn switch_cr3(pml4_phys: PhysAddr, pcid: u16, noflush: bool) {
    debug_assert!(pml4_phys.is_aligned(PAGE_SIZE_4K));
    let base = pml4_phys.as_u64() & PHYS_ADDR_MASK_4K;
    let cr3_val = if cpu::pcide_enabled() {
        let mut v = base | ((pcid & 0x0FFF) as u64);
        if noflush {
            v |= 1u64 << 63;
        }
        v
    } else {
        base
    };
    unsafe {
        cpu::write_cr3(cr3_val);
    }
}

#[inline]
unsafe fn table_at(phys: PhysAddr) -> &'static mut PageTable {
    unsafe { &mut *phys.as_mut_ptr::<PageTable>() }
}

/// 获取或按需从 Buddy 分配下一级页表。
unsafe fn get_or_alloc_next_table(
    entry: &mut u64,
    propagate_user: bool,
) -> Result<&'static mut PageTable, VmmError> {
    if (*entry & PageFlags::PRESENT.bits()) != 0 {
        if (*entry & PageFlags::HUGE_PAGE.bits()) != 0 {
            return Err(VmmError::HugePageConflict);
        }
        if propagate_user && (*entry & PageFlags::USER.bits()) == 0 {
            *entry |= PageFlags::USER.bits();
        }
        let next_phys = PhysAddr::new(*entry & PHYS_ADDR_MASK_4K);
        return Ok(unsafe { table_at(next_phys) });
    }

    let new_phys = buddy::alloc_frame_zeroed().ok_or(VmmError::OutOfMemory)?;
    let mut parent_flags = PageFlags::PRESENT | PageFlags::WRITABLE;
    if propagate_user {
        parent_flags |= PageFlags::USER;
    }
    *entry = (new_phys.as_u64() & PHYS_ADDR_MASK_4K) | parent_flags.bits();
    Ok(unsafe { table_at(new_phys) })
}

/// 建立单个 4 KiB 页映射：`va -> pa`。
pub fn map_4k(va: VirtAddr, pa: PhysAddr, flags: PageFlags) -> Result<(), VmmError> {
    if !va.is_canonical() {
        return Err(VmmError::NonCanonicalAddress);
    }
    if !va.is_aligned(PAGE_SIZE_4K) || !pa.is_aligned(PAGE_SIZE_4K) {
        return Err(VmmError::UnalignedAddress);
    }

    let _guard = VMM_LOCK.lock();
    let user = flags.contains(PageFlags::USER);

    unsafe {
        let pml4 = table_at(active_pml4_phys());
        let pdpt = get_or_alloc_next_table(&mut pml4.entries[va.pml4_index()], user)?;
        let pd = get_or_alloc_next_table(&mut pdpt.entries[va.pdpt_index()], user)?;
        let pt = get_or_alloc_next_table(&mut pd.entries[va.pd_index()], user)?;

        let pte = &mut pt.entries[va.pt_index()];
        if (*pte & PageFlags::PRESENT.bits()) != 0 {
            return Err(VmmError::AlreadyMapped);
        }

        let hw_flags = (flags | PageFlags::PRESENT).sanitize_for_hw() & !PageFlags::HUGE_PAGE.bits();
        *pte = (pa.as_u64() & PHYS_ADDR_MASK_4K) | hw_flags;
    }

    invlpg(va);
    Ok(())
}

/// 解除单个 4 KiB 页映射并返回原映射物理地址。
pub fn unmap_4k(va: VirtAddr) -> Result<PhysAddr, VmmError> {
    if !va.is_canonical() {
        return Err(VmmError::NonCanonicalAddress);
    }
    if !va.is_aligned(PAGE_SIZE_4K) {
        return Err(VmmError::UnalignedAddress);
    }

    let _guard = VMM_LOCK.lock();
    let phys = unsafe {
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
        let old_phys = PhysAddr::new(*pte & PHYS_ADDR_MASK_4K);
        *pte = 0;
        old_phys
    };

    invlpg(va);
    Ok(phys)
}

/// 修改单个已映射 4 KiB 页的访问权限并刷新 TLB。
pub fn protect_4k(va: VirtAddr, new_flags: PageFlags) -> Result<(), VmmError> {
    if !va.is_canonical() {
        return Err(VmmError::NonCanonicalAddress);
    }
    if !va.is_aligned(PAGE_SIZE_4K) {
        return Err(VmmError::UnalignedAddress);
    }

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
        let pa = *pte & PHYS_ADDR_MASK_4K;
        let hw_flags =
            (new_flags | PageFlags::PRESENT).sanitize_for_hw() & !PageFlags::HUGE_PAGE.bits();
        *pte = pa | hw_flags;
    }

    invlpg(va);
    Ok(())
}

/// 建立单个 2 MiB 大页映射（`PDE.PS = 1`）。
pub fn map_2m(va: VirtAddr, pa: PhysAddr, flags: PageFlags) -> Result<(), VmmError> {
    if !va.is_canonical() {
        return Err(VmmError::NonCanonicalAddress);
    }
    if !va.is_aligned(PAGE_SIZE_2M) || !pa.is_aligned(PAGE_SIZE_2M) {
        return Err(VmmError::UnalignedAddress);
    }

    let _guard = VMM_LOCK.lock();
    let user = flags.contains(PageFlags::USER);

    unsafe {
        let pml4 = table_at(active_pml4_phys());
        let pdpt = get_or_alloc_next_table(&mut pml4.entries[va.pml4_index()], user)?;
        let pd = get_or_alloc_next_table(&mut pdpt.entries[va.pdpt_index()], user)?;

        let pde = &mut pd.entries[va.pd_index()];
        if (*pde & PageFlags::PRESENT.bits()) != 0 {
            return Err(VmmError::AlreadyMapped);
        }

        let hw_flags = (flags | PageFlags::PRESENT | PageFlags::HUGE_PAGE).sanitize_for_hw();
        *pde = (pa.as_u64() & PHYS_ADDR_MASK_2M) | hw_flags;
    }

    invlpg(va);
    Ok(())
}

/// 解除单个未分裂的 2 MiB 大页映射并返回原 2 MiB 物理基址。
pub fn unmap_2m(va: VirtAddr) -> Result<PhysAddr, VmmError> {
    if !va.is_canonical() {
        return Err(VmmError::NonCanonicalAddress);
    }
    if !va.is_aligned(PAGE_SIZE_2M) {
        return Err(VmmError::UnalignedAddress);
    }

    let _guard = VMM_LOCK.lock();
    let phys = unsafe {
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
        let pde = &mut pd.entries[va.pd_index()];
        if (*pde & PageFlags::PRESENT.bits()) == 0 {
            return Err(VmmError::NotMapped);
        }
        if (*pde & PageFlags::HUGE_PAGE.bits()) == 0 {
            return Err(VmmError::NotHugePage);
        }
        let old_phys = PhysAddr::new(*pde & PHYS_ADDR_MASK_2M);
        *pde = 0;
        old_phys
    };

    invlpg(va);
    flush_tlb_current();
    Ok(phys)
}

/// 在线将包含 `va` 的 2 MiB 大页无损分裂为 512 个连续 4 KiB 页表项。
///
/// 步骤：
/// 1. 定位对应 PDE 并校验 `PRESENT | HUGE_PAGE`；
/// 2. 从 Buddy 分配一个新的 4 KiB 页表页 (`pt_phys`)；
/// 3. 完整保留原 2 MiB 页的物理地址、权限标志、`NX` 位以及 `PAT` 位（PDE bit 12 -> PTE bit 7），
///    填充全部 512 个 4 KiB PTE；
/// 4. 用指向新 PT 的目录项替换原 PDE；
/// 5. 执行 `invlpg` + 本地 TLB 刷新确保不残留旧 2 MiB TLB 缓存条目。
pub fn split_2m_page(va: VirtAddr) -> Result<PhysAddr, VmmError> {
    if !va.is_canonical() {
        return Err(VmmError::NonCanonicalAddress);
    }
    let base_va = va.align_down(PAGE_SIZE_2M);

    let _guard = VMM_LOCK.lock();
    let pt_phys = unsafe {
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
        if (old_pde & PDE_2M_PAT) != 0 {
            pte_flags |= PTE_4K_PAT;
        }

        let new_pt_phys = buddy::alloc_frame_zeroed().ok_or(VmmError::OutOfMemory)?;
        let new_pt = table_at(new_pt_phys);
        for i in 0..512usize {
            let page_pa = base_pa + (i as u64) * PAGE_SIZE_4K;
            new_pt.entries[i] = (page_pa & PHYS_ADDR_MASK_4K) | pte_flags;
        }

        let mut new_pde_flags = PageFlags::PRESENT | PageFlags::WRITABLE;
        if (old_pde & PageFlags::USER.bits()) != 0 {
            new_pde_flags |= PageFlags::USER;
        }
        *pde = (new_pt_phys.as_u64() & PHYS_ADDR_MASK_4K) | new_pde_flags.bits();
        new_pt_phys
    };

    // 同时执行 invlpg（清除可能带 GLOBAL 的 2M TLB 项）与本地 CR3 TLB 刷新
    invlpg(base_va);
    flush_tlb_current();
    Ok(pt_phys)
}

/// 若包含 `va` 的最底层 4 KiB PT 页表已全部清空且属于 Buddy 分配页，则安全回收至 Buddy 并清零 PDE。
pub fn reclaim_empty_pt(va: VirtAddr) -> bool {
    if !va.is_canonical() {
        return false;
    }
    let _guard = VMM_LOCK.lock();
    let reclaimed = unsafe {
        let pml4 = table_at(active_pml4_phys());
        let pml4e = pml4.entries[va.pml4_index()];
        if (pml4e & PageFlags::PRESENT.bits()) == 0 {
            return false;
        }
        let pdpt = table_at(PhysAddr::new(pml4e & PHYS_ADDR_MASK_4K));
        let pdpte = pdpt.entries[va.pdpt_index()];
        if (pdpte & PageFlags::PRESENT.bits()) == 0 || (pdpte & PageFlags::HUGE_PAGE.bits()) != 0 {
            return false;
        }
        let pd = table_at(PhysAddr::new(pdpte & PHYS_ADDR_MASK_4K));
        let pde = &mut pd.entries[va.pd_index()];
        if (*pde & PageFlags::PRESENT.bits()) == 0 || (*pde & PageFlags::HUGE_PAGE.bits()) != 0 {
            return false;
        }
        let pt_phys = PhysAddr::new(*pde & PHYS_ADDR_MASK_4K);
        let pt = table_at(pt_phys);
        if pt.entries.iter().any(|&e| (e & PageFlags::PRESENT.bits()) != 0) {
            return false;
        }
        // 仅回收由 Buddy 分配的页表帧，绝不误释放 Limine 启动保留页表
        if buddy::inspect_page(pt_phys.pfn()) != Some((PageState::Allocated, 0, buddy::SLAB_CACHE_NONE)) {
            return false;
        }
        *pde = 0;
        buddy::free_frame(pt_phys);
        true
    };
    if reclaimed {
        flush_tlb_current();
    }
    reclaimed
}

/// 执行完整 4 级页表遍历（在 `#PF` 异常路径也可通过 `try_lock` 安全无死锁调用）。
pub fn walk_va(va: VirtAddr) -> PageWalkResult {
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

    let _guard = VMM_LOCK.try_lock();
    unsafe {
        let pml4 = table_at(active_pml4_phys());
        let pml4e = pml4.entries[pml4_idx];
        res.pml4_entry = pml4e;
        if (pml4e & PageFlags::PRESENT.bits()) == 0 {
            return res;
        }

        let pdpt = table_at(PhysAddr::new(pml4e & PHYS_ADDR_MASK_4K));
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
            res.flags = PageFlags::from_bits_truncate(pdpte);
            return res;
        }

        let pd = table_at(PhysAddr::new(pdpte & PHYS_ADDR_MASK_4K));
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
            res.flags = PageFlags::from_bits_truncate(pde);
            return res;
        }

        let pt = table_at(PhysAddr::new(pde & PHYS_ADDR_MASK_4K));
        let pte = pt.entries[pt_idx];
        res.pt_entry = Some(pte);
        if (pte & PageFlags::PRESENT.bits()) == 0 {
            return res;
        }

        let base = pte & PHYS_ADDR_MASK_4K;
        res.mapped = true;
        res.page_size = Some(PageSize::Size4K);
        res.phys_addr = Some(PhysAddr::new(base + va.page_offset_4k()));
        res.flags = PageFlags::from_bits_truncate(pte);
    }

    res
}

/// 分配 5 页（20 KiB）区域为 `#DF` (`IST1`) 建立带底端未映射 Guard Page 的保护栈，并更新 `TSS.ist[0]`。
///
/// 布局：
/// - `[IST1_GUARD_REGION_VA .. +4 KiB)`：显式保留未映射（Guard Page，溢出必触发确定性 `#PF`）
/// - `[+4 KiB .. +20 KiB)`：4 页从 Buddy 新分配的 `RW + NX` 栈空间
///
/// 返回 `(guard_page_va, stack_top_va)`。
pub fn setup_ist1_guard_stack() -> (VirtAddr, VirtAddr) {
    let guard_va = VirtAddr::new(IST1_GUARD_REGION_VA);
    let stack_base_va = VirtAddr::new(IST1_GUARD_REGION_VA + PAGE_SIZE_4K);
    let stack_top_va = VirtAddr::new(IST1_GUARD_REGION_VA + IST1_TOTAL_PAGES * PAGE_SIZE_4K);

    // 确认 Guard Page 当前确实未映射（若存在旧映射则先解除）
    if walk_va(guard_va).mapped {
        let _ = unmap_4k(guard_va);
    }

    let stack_flags = PageFlags::PRESENT | PageFlags::WRITABLE | PageFlags::NO_EXECUTE;
    for i in 0..IST1_STACK_PAGES {
        let page_va = VirtAddr::new(stack_base_va.as_u64() + i * PAGE_SIZE_4K);
        let frame_pa = buddy::alloc_frame_zeroed()
            .expect("Out of physical memory allocating IST1 guard-protected stack");
        map_4k(page_va, frame_pa, stack_flags)
            .expect("Failed to map IST1 stack page");
    }

    // 严格核验 Guard Page 未映射、栈首页已映射
    assert!(
        !walk_va(guard_va).mapped,
        "IST1 Guard Page must remain unmapped"
    );
    assert!(
        walk_va(stack_base_va).mapped,
        "IST1 stack bottom page must be mapped"
    );

    unsafe {
        gdt::set_ist1_stack_top(stack_top_va.as_u64());
    }

    (guard_va, stack_top_va)
}
