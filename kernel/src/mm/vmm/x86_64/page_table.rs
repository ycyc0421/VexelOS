//! 4 级页表遍历、4 KiB / 2 MiB 映射/解除映射、权限变更、脏位收割与空页表回收。

use crate::arch::cpu;
use crate::mm::addr::{PAGE_SIZE_1G, PAGE_SIZE_2M, PAGE_SIZE_4K, PhysAddr, VirtAddr};
use crate::mm::buddy;

use super::{
    LEAF_FLAGS_MASK_1G, LEAF_FLAGS_MASK_2M, LEAF_FLAGS_MASK_4K, MEMTYPE_MASK_4K,
    PHYS_ADDR_MASK_1G, PHYS_ADDR_MASK_2M, PHYS_ADDR_MASK_4K, PROTECT_MUTABLE_MASK_4K, PTE_4K_PAT,
    PageFlags, PageSize, PageTable, PageWalkResult, VMM_LOCK, VmmError, active_pml4_phys,
    flush_tlb_current, flush_tlb_global, invalidate_all_pcids, invlpg, table_at, table_ref,
};

#[inline]
pub(super) fn is_table_empty(table: &PageTable) -> bool {
    !table
        .entries
        .iter()
        .any(|&e| (e & PageFlags::PRESENT.bits()) != 0)
}

/// 严格限制 `GLOBAL` 位仅用于高半核共享内核映射，严禁在用户或低半空间映射上启用。
#[inline]
pub(super) fn validate_global_flag(va: VirtAddr, flags: PageFlags) -> Result<(), VmmError> {
    if flags.contains(PageFlags::GLOBAL)
        && (flags.contains(PageFlags::USER) || !va.is_higher_half())
    {
        return Err(VmmError::InvalidFlags);
    }
    Ok(())
}

/// 分配一个清零 4 KiB 页表帧（支持普通阻塞与 `#PF` 非阻塞两种模式，用户页表强制遵守内核余量配额）。
#[inline]
pub(super) fn alloc_table_frame(nonblocking: bool, enforce_user_headroom: bool) -> Result<PhysAddr, VmmError> {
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
pub(super) fn free_table_frame(phys: PhysAddr, nonblocking: bool) {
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
pub(super) fn map_4k_in_locked(
    pml4_phys: PhysAddr,
    va: VirtAddr,
    pa: PhysAddr,
    flags: PageFlags,
    nonblocking: bool,
) -> Result<(), VmmError> {
    // 低半用户空间中间页表目录（PML4E/PDPTE/PDE）恒定置位 USER 并纳入用户 Buddy 余量检查，
    // 使 `PROT_NONE` 仅清除叶 PTE 的 USER 位而不破坏后续 `mprotect(PROT_READ)` 或 `fork()` 继承。
    let user = flags.contains(PageFlags::USER) || !va.is_higher_half();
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


/// 修改指定 PML4 页表中单个已映射 4 KiB 页的访问权限并执行本地 + 跨核 TLB Shootdown。
pub fn protect_4k_in(
    pml4_phys: PhysAddr,
    va: VirtAddr,
    new_flags: PageFlags,
) -> Result<(), VmmError> {
    if !va.is_canonical() {
        return Err(VmmError::NonCanonicalAddress);
    }
    if !va.is_aligned(PAGE_SIZE_4K) {
        return Err(VmmError::UnalignedAddress);
    }
    validate_global_flag(va, new_flags)?;

    let _guard = VMM_LOCK.lock();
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
        let existing_ad = *pte & (PageFlags::ACCESSED.bits() | PageFlags::DIRTY.bits());
        let updated_perms =
            (new_flags | PageFlags::PRESENT).sanitize_for_hw() & PROTECT_MUTABLE_MASK_4K;
        *pte = pa | existing_memtype | existing_ad | updated_perms;
    }

    if pml4_phys == active_pml4_phys() {
        invlpg(va);
    }
    invalidate_all_pcids();
    let target_pml4 = if va.is_higher_half() {
        0
    } else {
        pml4_phys.as_u64()
    };
    crate::arch::smp::tlb_shootdown_range(target_pml4, va.as_u64(), 1);
    Ok(())
}

/// 修改单个已映射 4 KiB 页的访问权限并刷新 TLB。
pub fn protect_4k(va: VirtAddr, new_flags: PageFlags) -> Result<(), VmmError> {
    protect_4k_in(active_pml4_phys(), va, new_flags)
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
    // 低半用户空间中间页表目录（PML4E/PDPTE/PDE）恒定置位 USER 并纳入用户 Buddy 余量检查，
    // 使 `PROT_NONE` 仅清除叶 PTE 的 USER 位而不破坏后续 `mprotect(PROT_READ)` 或 `fork()` 继承。
    let user = flags.contains(PageFlags::USER) || !va.is_higher_half();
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


/// 在指定用户 PML4 中映射单个 2 MiB 共享只读模板大页（`PDE.PS=1, USER=1, GLOBAL=0`，调用方已持有 `VMM_LOCK`）。
pub(super) fn map_user_2m_in_locked(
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

