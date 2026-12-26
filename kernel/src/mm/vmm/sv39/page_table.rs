//! Sv39 3 级页表遍历、4 KiB / 2 MiB 映射/解除映射、权限修改、脏位收割与空页表回收。

use crate::mm::addr::{PAGE_SIZE_2M, PAGE_SIZE_4K, PhysAddr, VirtAddr};
use crate::mm::buddy;

use super::{
    PTE_A, PTE_D, PTE_G, PageFlags, PageSize, PageTable, PageWalkResult, VMM_LOCK, VmmError,
    active_pml4_phys, decode_leaf_flags, encode_leaf_flags, encode_non_leaf_pte, encode_ppn,
    flush_tlb_current, flush_tlb_global, invalidate_all_pcids, invlpg, pte_is_leaf, pte_is_valid,
    pte_phys_addr, table_at, table_ref,
};

#[inline]
pub(super) fn is_table_empty(table: &PageTable) -> bool {
    !table.entries.iter().any(|&e| pte_is_valid(e))
}

#[inline]
pub(super) fn validate_global_flag(va: VirtAddr, flags: PageFlags) -> Result<(), VmmError> {
    if flags.contains(PageFlags::GLOBAL)
        && (flags.contains(PageFlags::USER) || !va.is_higher_half())
    {
        return Err(VmmError::InvalidFlags);
    }
    Ok(())
}

#[inline]
pub(super) fn alloc_table_frame(
    nonblocking: bool,
    enforce_user_headroom: bool,
) -> Result<PhysAddr, VmmError> {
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

#[inline]
pub(super) fn free_table_frame(phys: PhysAddr, nonblocking: bool) {
    if nonblocking {
        let _ = buddy::try_free_frame(phys);
    } else {
        buddy::free_frame(phys);
    }
}

/// 获取或按需分配下一级 Sv39 页表（非叶目录项严格置 `V=1, R=W=X=U=G=A=D=0`）。
unsafe fn get_or_alloc_next_table(
    entry: &mut u64,
    enforce_user_headroom: bool,
    nonblocking: bool,
) -> Result<(&'static mut PageTable, u64, Option<PhysAddr>), VmmError> {
    let old_entry = *entry;
    if pte_is_valid(old_entry) {
        if pte_is_leaf(old_entry) {
            return Err(VmmError::HugePageConflict);
        }
        let next_phys = pte_phys_addr(old_entry);
        return Ok((unsafe { table_at(next_phys) }, old_entry, None));
    }

    let new_phys = alloc_table_frame(nonblocking, enforce_user_headroom)?;
    *entry = encode_non_leaf_pte(new_phys);
    Ok((unsafe { table_at(new_phys) }, old_entry, Some(new_phys)))
}

/// Sv39 4 KiB 映射核心实现（调用方已持有 `VMM_LOCK`）。
pub(super) fn map_4k_in_locked(
    root_phys: PhysAddr,
    va: VirtAddr,
    pa: PhysAddr,
    flags: PageFlags,
    nonblocking: bool,
) -> Result<(), VmmError> {
    let user = flags.contains(PageFlags::USER);
    let l2_idx = va.pdpt_index();
    let l1_idx = va.pd_index();
    let l0_idx = va.pt_index();

    unsafe {
        let l2 = table_at(root_phys);
        let (l1, old_l2e, created_l1) =
            get_or_alloc_next_table(&mut l2.entries[l2_idx], user, nonblocking)?;

        let (l0, old_l1e, created_l0) =
            match get_or_alloc_next_table(&mut l1.entries[l1_idx], user, nonblocking) {
                Ok(v) => v,
                Err(e) => {
                    l2.entries[l2_idx] = old_l2e;
                    if let Some(l1_pa) = created_l1 {
                        invalidate_all_pcids();
                        flush_tlb_current();
                        free_table_frame(l1_pa, nonblocking);
                    }
                    return Err(e);
                }
            };

        let pte = &mut l0.entries[l0_idx];
        if pte_is_valid(*pte) {
            l1.entries[l1_idx] = old_l1e;
            l2.entries[l2_idx] = old_l2e;
            if created_l0.is_some() || created_l1.is_some() {
                invalidate_all_pcids();
                flush_tlb_current();
            }
            if let Some(l0_pa) = created_l0 {
                free_table_frame(l0_pa, nonblocking);
            }
            if let Some(l1_pa) = created_l1 {
                free_table_frame(l1_pa, nonblocking);
            }
            return Err(VmmError::AlreadyMapped);
        }

        *pte = encode_ppn(pa) | encode_leaf_flags(flags);
    }

    if root_phys == active_pml4_phys() {
        invlpg(va);
    }
    Ok(())
}

pub fn map_4k_in(
    root_phys: PhysAddr,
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
    map_4k_in_locked(root_phys, va, pa, flags, false)
}

pub fn map_4k(va: VirtAddr, pa: PhysAddr, flags: PageFlags) -> Result<(), VmmError> {
    map_4k_in(active_pml4_phys(), va, pa, flags)
}

/// 解除指定 Sv39 根页表中的单个 4 KiB 映射，先完成 TLB 刷新与跨核 Shootdown 再回收空 L0/L1 页表帧。
pub fn unmap_4k_in(root_phys: PhysAddr, va: VirtAddr) -> Result<PhysAddr, VmmError> {
    if !va.is_canonical() {
        return Err(VmmError::NonCanonicalAddress);
    }
    if !va.is_aligned(PAGE_SIZE_4K) {
        return Err(VmmError::UnalignedAddress);
    }

    let _guard = VMM_LOCK.lock();
    let l2_idx = va.pdpt_index();
    let l1_idx = va.pd_index();
    let l0_idx = va.pt_index();

    let (old_phys, was_global, reclaim_l0, reclaim_l1) = unsafe {
        let l2 = table_at(root_phys);
        let l2e = l2.entries[l2_idx];
        if !pte_is_valid(l2e) {
            return Err(VmmError::NotMapped);
        }
        if pte_is_leaf(l2e) {
            return Err(VmmError::HugePageConflict);
        }
        let l1_phys = pte_phys_addr(l2e);
        let l1 = table_at(l1_phys);
        let l1e = l1.entries[l1_idx];
        if !pte_is_valid(l1e) {
            return Err(VmmError::NotMapped);
        }
        if pte_is_leaf(l1e) {
            return Err(VmmError::HugePageConflict);
        }
        let l0_phys = pte_phys_addr(l1e);
        let l0 = table_at(l0_phys);
        let pte = &mut l0.entries[l0_idx];
        if !pte_is_leaf(*pte) {
            return Err(VmmError::NotMapped);
        }
        let was_global = (*pte & PTE_G) != 0;
        let old_phys = pte_phys_addr(*pte);
        *pte = 0;

        let mut r_l0: Option<PhysAddr> = None;
        let mut r_l1: Option<PhysAddr> = None;
        if is_table_empty(l0) && buddy::is_reclaimable_page_table_frame(l0_phys) {
            l1.entries[l1_idx] = 0;
            r_l0 = Some(l0_phys);
            // 高半核 L2[256..512]（含钉扎的 L2[496]）绝不摘除 L1 表，保持全地址空间共享！
            if l2_idx < 256 && is_table_empty(l1) && buddy::is_reclaimable_page_table_frame(l1_phys)
            {
                l2.entries[l2_idx] = 0;
                r_l1 = Some(l1_phys);
            }
        }
        (old_phys, was_global, r_l0, r_l1)
    };

    if was_global {
        flush_tlb_global();
    } else {
        if root_phys == active_pml4_phys() {
            invlpg(va);
        }
        invalidate_all_pcids();
        if reclaim_l0.is_some() || reclaim_l1.is_some() {
            flush_tlb_current();
        }
        let target_root = if va.is_higher_half() {
            0
        } else {
            root_phys.as_u64()
        };
        crate::arch::smp::tlb_shootdown_range(target_root, va.as_u64(), 1);
    }

    if let Some(l0_pa) = reclaim_l0 {
        buddy::free_frame(l0_pa);
    }
    if let Some(l1_pa) = reclaim_l1 {
        buddy::free_frame(l1_pa);
    }
    Ok(old_phys)
}

pub fn unmap_4k(va: VirtAddr) -> Result<PhysAddr, VmmError> {
    unmap_4k_in(active_pml4_phys(), va)
}

/// 原子测试并清除指定 4 KiB PTE 的硬件/软件 `D` (Dirty) 位，供 `msync` 收割脏页。
pub fn test_and_clear_dirty_4k_in(root_phys: PhysAddr, va: VirtAddr) -> bool {
    if !va.is_canonical() || !va.is_aligned(PAGE_SIZE_4K) {
        return false;
    }
    let _guard = VMM_LOCK.lock();
    let was_dirty = unsafe {
        let l2 = table_at(root_phys);
        let l2e = l2.entries[va.pdpt_index()];
        if !pte_is_valid(l2e) || pte_is_leaf(l2e) {
            return false;
        }
        let l1 = table_at(pte_phys_addr(l2e));
        let l1e = l1.entries[va.pd_index()];
        if !pte_is_valid(l1e) || pte_is_leaf(l1e) {
            return false;
        }
        let l0 = table_at(pte_phys_addr(l1e));
        let pte = &mut l0.entries[va.pt_index()];
        if !pte_is_leaf(*pte) || (*pte & PTE_D) == 0 {
            return false;
        }
        *pte &= !PTE_D;
        if root_phys == active_pml4_phys() {
            invlpg(va);
        }
        invalidate_all_pcids();
        true
    };

    if was_dirty {
        let target_root = if va.is_higher_half() {
            0
        } else {
            root_phys.as_u64()
        };
        crate::arch::smp::tlb_shootdown_range(target_root, va.as_u64(), 1);
    }
    was_dirty
}

/// 修改指定 Sv39 根页表中单个已映射 4 KiB 叶页的权限并刷新本地及跨核 TLB。
pub fn protect_4k_in(
    root_phys: PhysAddr,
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
        let l2 = table_at(root_phys);
        let l2e = l2.entries[va.pdpt_index()];
        if !pte_is_valid(l2e) {
            return Err(VmmError::NotMapped);
        }
        if pte_is_leaf(l2e) {
            return Err(VmmError::HugePageConflict);
        }
        let l1 = table_at(pte_phys_addr(l2e));
        let l1e = l1.entries[va.pd_index()];
        if !pte_is_valid(l1e) {
            return Err(VmmError::NotMapped);
        }
        if pte_is_leaf(l1e) {
            return Err(VmmError::HugePageConflict);
        }
        let l0 = table_at(pte_phys_addr(l1e));
        let pte = &mut l0.entries[va.pt_index()];
        if !pte_is_leaf(*pte) {
            return Err(VmmError::NotMapped);
        }
        let pa = pte_phys_addr(*pte);
        let existing_ad = *pte & (PTE_A | PTE_D);
        *pte = encode_ppn(pa) | encode_leaf_flags(new_flags | PageFlags::PRESENT) | existing_ad;
    }

    if root_phys == active_pml4_phys() {
        invlpg(va);
    }
    invalidate_all_pcids();
    let target_root = if va.is_higher_half() {
        0
    } else {
        root_phys.as_u64()
    };
    crate::arch::smp::tlb_shootdown_range(target_root, va.as_u64(), 1);
    Ok(())
}

/// 修改单个已映射 4 KiB Sv39 叶页的权限并刷新本地及跨核 TLB。
pub fn protect_4k(va: VirtAddr, new_flags: PageFlags) -> Result<(), VmmError> {
    protect_4k_in(active_pml4_phys(), va, new_flags)
}

/// 在当前活跃页表中建立单个 Sv39 2 MiB 大页（L1 叶 PTE）。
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
    let l2_idx = va.pdpt_index();
    let l1_idx = va.pd_index();

    unsafe {
        let l2 = table_at(active_pml4_phys());
        let (l1, old_l2e, created_l1) =
            get_or_alloc_next_table(&mut l2.entries[l2_idx], false, false)?;

        let l1e = &mut l1.entries[l1_idx];
        if pte_is_valid(*l1e) {
            l2.entries[l2_idx] = old_l2e;
            if let Some(l1_pa) = created_l1 {
                invalidate_all_pcids();
                flush_tlb_current();
                buddy::free_frame(l1_pa);
            }
            return Err(VmmError::AlreadyMapped);
        }
        *l1e = encode_ppn(pa) | encode_leaf_flags(flags | PageFlags::PRESENT);
    }

    invlpg(va);
    Ok(())
}

/// 解除当前活跃页表中单个未分裂的 Sv39 2 MiB 大页映射。
pub fn unmap_2m(va: VirtAddr) -> Result<PhysAddr, VmmError> {
    if !va.is_canonical() {
        return Err(VmmError::NonCanonicalAddress);
    }
    if !va.is_aligned(PAGE_SIZE_2M) {
        return Err(VmmError::UnalignedAddress);
    }

    let _guard = VMM_LOCK.lock();
    let l2_idx = va.pdpt_index();
    let l1_idx = va.pd_index();

    let (old_phys, was_global, reclaim_l1) = unsafe {
        let l2 = table_at(active_pml4_phys());
        let l2e = l2.entries[l2_idx];
        if !pte_is_valid(l2e) {
            return Err(VmmError::NotMapped);
        }
        if pte_is_leaf(l2e) {
            return Err(VmmError::HugePageConflict);
        }
        let l1_phys = pte_phys_addr(l2e);
        let l1 = table_at(l1_phys);
        let l1e = &mut l1.entries[l1_idx];
        if !pte_is_valid(*l1e) {
            return Err(VmmError::NotMapped);
        }
        if !pte_is_leaf(*l1e) {
            return Err(VmmError::NotHugePage);
        }
        let was_global = (*l1e & PTE_G) != 0;
        let old_phys = pte_phys_addr(*l1e);
        *l1e = 0;

        let mut r_l1 = None;
        if l2_idx < 256 && is_table_empty(l1) && buddy::is_reclaimable_page_table_frame(l1_phys) {
            l2.entries[l2_idx] = 0;
            r_l1 = Some(l1_phys);
        }
        (old_phys, was_global, r_l1)
    };

    if was_global {
        flush_tlb_global();
    } else {
        invlpg(va);
        invalidate_all_pcids();
        flush_tlb_current();
        let target_root = if va.is_higher_half() {
            0
        } else {
            active_pml4_phys().as_u64()
        };
        crate::arch::smp::tlb_shootdown_range(target_root, va.as_u64(), 512);
    }

    if let Some(l1_pa) = reclaim_l1 {
        buddy::free_frame(l1_pa);
    }
    Ok(old_phys)
}

/// 在指定用户 Sv39 根页表中映射单个 2 MiB 共享模板大页（调用方已持有 `VMM_LOCK`）。
pub(super) fn map_user_2m_in_locked(
    root_phys: PhysAddr,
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
    if va.is_higher_half() || !flags.contains(PageFlags::USER) || flags.contains(PageFlags::GLOBAL)
    {
        return Err(VmmError::InvalidFlags);
    }

    let l2_idx = va.pdpt_index();
    let l1_idx = va.pd_index();

    unsafe {
        let l2 = table_at(root_phys);
        let (l1, old_l2e, created_l1) =
            get_or_alloc_next_table(&mut l2.entries[l2_idx], true, false)?;

        let l1e = &mut l1.entries[l1_idx];
        if pte_is_valid(*l1e) {
            l2.entries[l2_idx] = old_l2e;
            if let Some(l1_pa) = created_l1 {
                invalidate_all_pcids();
                flush_tlb_current();
                buddy::free_frame(l1_pa);
            }
            return Err(VmmError::AlreadyMapped);
        }
        *l1e = encode_ppn(pa) | encode_leaf_flags(flags | PageFlags::PRESENT);
    }

    if root_phys == active_pml4_phys() {
        invlpg(va);
    }
    Ok(())
}

pub fn map_user_2m_in(
    root_phys: PhysAddr,
    va: VirtAddr,
    pa: PhysAddr,
    flags: PageFlags,
) -> Result<(), VmmError> {
    let _guard = VMM_LOCK.lock();
    map_user_2m_in_locked(root_phys, va, pa, flags)
}

pub fn unmap_user_2m_in(root_phys: PhysAddr, va: VirtAddr) -> Result<PhysAddr, VmmError> {
    if !va.is_canonical() || va.is_higher_half() {
        return Err(VmmError::NonCanonicalAddress);
    }
    if !va.is_aligned(PAGE_SIZE_2M) {
        return Err(VmmError::UnalignedAddress);
    }
    let _guard = VMM_LOCK.lock();
    let l2_idx = va.pdpt_index();
    let l1_idx = va.pd_index();

    let (old_phys, reclaim_l1) = unsafe {
        let l2 = table_at(root_phys);
        let l2e = l2.entries[l2_idx];
        if !pte_is_valid(l2e) {
            return Err(VmmError::NotMapped);
        }
        if pte_is_leaf(l2e) {
            return Err(VmmError::HugePageConflict);
        }
        let l1_phys = pte_phys_addr(l2e);
        let l1 = table_at(l1_phys);
        let l1e = &mut l1.entries[l1_idx];
        if !pte_is_valid(*l1e) {
            return Err(VmmError::NotMapped);
        }
        if !pte_is_leaf(*l1e) {
            return Err(VmmError::NotHugePage);
        }
        let old_phys = pte_phys_addr(*l1e);
        *l1e = 0;

        let mut r_l1 = None;
        if l2_idx < 256 && is_table_empty(l1) && buddy::is_reclaimable_page_table_frame(l1_phys) {
            l2.entries[l2_idx] = 0;
            r_l1 = Some(l1_phys);
        }
        (old_phys, r_l1)
    };

    invalidate_all_pcids();
    if root_phys == active_pml4_phys() || reclaim_l1.is_some() {
        flush_tlb_current();
    }
    crate::arch::smp::tlb_shootdown_range(root_phys.as_u64(), va.as_u64(), 512);
    if let Some(l1_pa) = reclaim_l1 {
        buddy::free_frame(l1_pa);
    }
    Ok(old_phys)
}

fn walk_va_in_locked(root_phys: PhysAddr, va: VirtAddr) -> PageWalkResult {
    let l2_idx = va.pdpt_index();
    let l1_idx = va.pd_index();
    let l0_idx = va.pt_index();

    let mut res = PageWalkResult {
        va,
        pml4_idx: l2_idx,
        pdpt_idx: l2_idx,
        pd_idx: l1_idx,
        pt_idx: l0_idx,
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
        let l2 = table_ref(root_phys);
        let l2e = l2.entries[l2_idx];
        res.pml4_entry = l2e;
        res.pdpt_entry = Some(l2e);
        if !pte_is_valid(l2e) {
            return res;
        }
        if pte_is_leaf(l2e) {
            let base = pte_phys_addr(l2e).as_u64();
            res.mapped = true;
            res.page_size = Some(PageSize::Size1G);
            res.phys_addr = Some(PhysAddr::new(base + va.page_offset_1g()));
            res.flags = decode_leaf_flags(l2e, true);
            return res;
        }

        let l1 = table_ref(pte_phys_addr(l2e));
        let l1e = l1.entries[l1_idx];
        res.pd_entry = Some(l1e);
        if !pte_is_valid(l1e) {
            return res;
        }
        if pte_is_leaf(l1e) {
            let base = pte_phys_addr(l1e).as_u64();
            res.mapped = true;
            res.page_size = Some(PageSize::Size2M);
            res.phys_addr = Some(PhysAddr::new(base + va.page_offset_2m()));
            res.flags = decode_leaf_flags(l1e, true);
            return res;
        }

        let l0 = table_ref(pte_phys_addr(l1e));
        let l0e = l0.entries[l0_idx];
        res.pt_entry = Some(l0e);
        if !pte_is_leaf(l0e) {
            return res;
        }

        let base = pte_phys_addr(l0e).as_u64();
        res.mapped = true;
        res.page_size = Some(PageSize::Size4K);
        res.phys_addr = Some(PhysAddr::new(base + va.page_offset_4k()));
        res.flags = decode_leaf_flags(l0e, false);
    }

    res
}

pub fn walk_va_in(root_phys: PhysAddr, va: VirtAddr) -> PageWalkResult {
    let _guard = VMM_LOCK.lock();
    walk_va_in_locked(root_phys, va)
}

pub fn try_walk_va_in(root_phys: PhysAddr, va: VirtAddr) -> Option<PageWalkResult> {
    let _guard = VMM_LOCK.try_lock()?;
    Some(walk_va_in_locked(root_phys, va))
}

pub fn walk_va(va: VirtAddr) -> PageWalkResult {
    walk_va_in(active_pml4_phys(), va)
}

pub fn try_walk_va(va: VirtAddr) -> Option<PageWalkResult> {
    try_walk_va_in(active_pml4_phys(), va)
}
