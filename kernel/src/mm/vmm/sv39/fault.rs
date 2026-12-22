//! Sv39 `#PF` 非阻塞调页、CoW 重映射、`2 MiB -> 512 × 4 KiB` 在线裂变、`ZERO_ON_FREE` 回溯与用户地址空间销毁。

use core::sync::atomic::{AtomicU64, Ordering};

use crate::mm::addr::{PAGE_SIZE_2M, PAGE_SIZE_4K, PhysAddr, VirtAddr};
use crate::mm::buddy;

use super::page_table::{map_4k_in_locked, map_user_2m_in_locked, validate_global_flag};
use super::{
    COW_2M_SPLIT_COUNT, PTE_A, PTE_D, PTE_G, PTE_R, PTE_U, PTE_V, PTE_W, PTE_X, PageFlags,
    SPLIT_2M_COUNT, VMM_LOCK, VmmError, active_pml4_phys, decode_leaf_flags, encode_leaf_flags,
    encode_non_leaf_pte, encode_ppn, flush_tlb_current, flush_tlb_global, invalidate_all_pcids,
    invalidate_pcid, invlpg, kernel_pml4_phys, pte_is_leaf, pte_is_valid, pte_phys_addr, table_at,
    table_ref,
};

pub fn try_map_4k_in_from_pf(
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

    let Some(_guard) = VMM_LOCK.try_lock() else {
        return Err(VmmError::LockContended);
    };
    map_4k_in_locked(root_phys, va, pa, flags, true)
}

pub fn try_map_4k_from_pf(va: VirtAddr, pa: PhysAddr, flags: PageFlags) -> Result<(), VmmError> {
    try_map_4k_in_from_pf(active_pml4_phys(), va, pa, flags)
}

fn remap_cow_4k_in_locked(
    root_phys: PhysAddr,
    va: VirtAddr,
    new_pa: Option<PhysAddr>,
    new_flags: PageFlags,
) -> Result<PhysAddr, VmmError> {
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
        let old_pa = pte_phys_addr(*pte);
        let target_pa = new_pa.unwrap_or(old_pa);
        // CoW 晋升或重映射：预置 D=1（如果是可写页）减少一次额外软件 D-bit 缺页
        let mut flags_with_d = new_flags | PageFlags::PRESENT;
        if flags_with_d.contains(PageFlags::WRITABLE) {
            flags_with_d |= PageFlags::DIRTY;
        }
        *pte = encode_ppn(target_pa) | encode_leaf_flags(flags_with_d);
        if root_phys == active_pml4_phys() {
            invlpg(va);
        } else {
            invalidate_all_pcids();
        }
        crate::arch::smp::tlb_shootdown_range(root_phys.as_u64(), va.as_u64(), 1);
        Ok(old_pa)
    }
}

pub fn try_remap_cow_4k_in_from_pf(
    root_phys: PhysAddr,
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
    remap_cow_4k_in_locked(root_phys, va, new_pa, new_flags)
}

pub fn remap_cow_4k_in(
    root_phys: PhysAddr,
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
    remap_cow_4k_in_locked(root_phys, va, new_pa, new_flags)
}

/// 将主内核 Sv39 根表高半核 `L2[256..512]` 完整克隆至新用户根表并清空低半区 `L2[0..256]`。
pub fn clone_higher_half_into(dst_root_phys: PhysAddr) {
    let _guard = VMM_LOCK.lock();
    let k_root_phys = kernel_pml4_phys();
    unsafe {
        let src = table_ref(k_root_phys);
        let dst = table_at(dst_root_phys);
        for i in 0..256 {
            dst.entries[i] = 0;
        }
        for i in 256..512 {
            dst.entries[i] = src.entries[i];
        }
    }
}

/// Sv39 CoW `fork()` 用户半区 `L2[0..256]` 页表克隆（支持保留 `FileShared` 可写语义与 O(1) 2M 只读模板共享）。
pub fn clone_user_pages_cow_with_shared(
    src_root_phys: PhysAddr,
    dst_root_phys: PhysAddr,
    shared_ranges: &[(u64, u64)],
) -> Result<(), VmmError> {
    let _guard = VMM_LOCK.lock();
    let res: Result<(), VmmError> = (|| {
        unsafe {
            let src_l2 = table_at(src_root_phys);
            for l2_idx in 0..256usize {
                let l2e = src_l2.entries[l2_idx];
                if !pte_is_valid(l2e) {
                    continue;
                }
                if pte_is_leaf(l2e) {
                    return Err(VmmError::HugePageConflict);
                }
                let src_l1 = table_at(pte_phys_addr(l2e));
                for l1_idx in 0..512usize {
                    let l1e = src_l1.entries[l1_idx];
                    if !pte_is_valid(l1e) {
                        continue;
                    }
                    if pte_is_leaf(l1e) {
                        // 2 MiB 用户共享只读模板大页：O(1) 克隆单条 L1 叶项并递增 512 子帧引用计数
                        let pa_2m = pte_phys_addr(l1e);
                        let cow_flags = PageFlags::from_bits_truncate(
                            decode_leaf_flags(l1e, true).bits() & !PageFlags::WRITABLE.bits(),
                        );
                        let va_raw = ((l2_idx as u64) << 30) | ((l1_idx as u64) << 21);
                        map_user_2m_in_locked(dst_root_phys, VirtAddr::new(va_raw), pa_2m, cow_flags)?;
                        buddy::inc_2m_subframes_refcount(pa_2m);
                        src_l1.entries[l1_idx] = l1e & !(PTE_W | PTE_D);
                        continue;
                    }
                    let src_l0 = table_at(pte_phys_addr(l1e));
                    for l0_idx in 0..512usize {
                        let pte = &mut src_l0.entries[l0_idx];
                        if !pte_is_leaf(*pte) {
                            continue;
                        }
                        let pa = pte_phys_addr(*pte);
                        let va_raw = ((l2_idx as u64) << 30)
                            | ((l1_idx as u64) << 21)
                            | ((l0_idx as u64) << 12);
                        let va = VirtAddr::new(va_raw);

                        let is_shared = shared_ranges
                            .iter()
                            .any(|&(start, end)| va_raw >= start && va_raw < end);
                        let raw_flags = decode_leaf_flags(*pte, false);
                        let child_flags = if is_shared {
                            PageFlags::from_bits_truncate(
                                raw_flags.bits() & !PageFlags::DIRTY.bits(),
                            )
                        } else {
                            PageFlags::from_bits_truncate(
                                raw_flags.bits() & !(PageFlags::WRITABLE.bits() | PageFlags::DIRTY.bits()),
                            )
                        };

                        map_4k_in_locked(dst_root_phys, va, pa, child_flags, false)?;
                        let _ = buddy::inc_page_refcount(pa);
                        if !is_shared {
                            *pte &= !(PTE_W | PTE_D);
                        }
                    }
                }
            }
        }
        Ok(())
    })();

    if let Err(err) = res {
        let _ = destroy_user_half_locked(dst_root_phys, 0, false, 0);
        invalidate_all_pcids();
        if src_root_phys == active_pml4_phys() {
            flush_tlb_current();
        }
        return Err(err);
    }

    invalidate_all_pcids();
    if src_root_phys == active_pml4_phys() {
        flush_tlb_current();
    }
    crate::arch::smp::tlb_shootdown_all(false);
    Ok(())
}

fn destroy_user_half_locked(
    root_phys: PhysAddr,
    asid: u16,
    free_root_self: bool,
    account_id: u32,
) -> u32 {
    assert_ne!(
        root_phys,
        kernel_pml4_phys(),
        "destroy_user_half: refused to destroy kernel Sv39 root"
    );
    assert_ne!(
        root_phys,
        active_pml4_phys(),
        "destroy_user_half: refused to destroy currently active satp root"
    );

    if asid != 0 {
        invalidate_pcid(asid);
    }
    invalidate_all_pcids();
    flush_tlb_current();

    let mut freed_for_account: u32 = 0;

    unsafe {
        let l2 = table_at(root_phys);
        for l2_idx in 0..256usize {
            let l2e = l2.entries[l2_idx];
            if !pte_is_valid(l2e) {
                continue;
            }
            l2.entries[l2_idx] = 0;
            if pte_is_leaf(l2e) {
                continue;
            }
            let l1_phys = pte_phys_addr(l2e);
            let l1 = table_at(l1_phys);
            for l1_idx in 0..512usize {
                let l1e = l1.entries[l1_idx];
                if !pte_is_valid(l1e) {
                    continue;
                }
                l1.entries[l1_idx] = 0;
                if pte_is_leaf(l1e) {
                    let leaf_2m = pte_phys_addr(l1e);
                    let pfn = leaf_2m.pfn();
                    match buddy::inspect_page(pfn) {
                        Some((buddy::PageState::Allocated, 0, _)) => {
                            buddy::dec_2m_subframes_refcount_and_free(leaf_2m);
                        }
                        Some((buddy::PageState::Allocated, ord, _))
                            if ord as usize == buddy::ORDER_2M =>
                        {
                            buddy::free_order(leaf_2m, buddy::ORDER_2M);
                        }
                        _ => {}
                    }
                    continue;
                }
                let l0_phys = pte_phys_addr(l1e);
                let l0 = table_at(l0_phys);
                for l0_idx in 0..512usize {
                    let pte = l0.entries[l0_idx];
                    if !pte_is_leaf(pte) {
                        continue;
                    }
                    l0.entries[l0_idx] = 0;
                    let leaf_pa = pte_phys_addr(pte);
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
                buddy::free_frame(l0_phys);
            }
            buddy::free_frame(l1_phys);
        }
    }

    if free_root_self {
        buddy::free_frame(root_phys);
    }
    freed_for_account
}

pub fn destroy_user_address_space(root_phys: PhysAddr, asid: u16, account_id: u32) -> u32 {
    let _guard = VMM_LOCK.lock();
    destroy_user_half_locked(root_phys, asid, true, account_id)
}

pub fn transfer_exclusive_account_pages<F>(
    root_phys: PhysAddr,
    old_account_id: u32,
    new_account_id: u32,
    charge_fn: F,
) -> Result<u32, ()>
where
    F: FnOnce(u32) -> Result<(), ()>,
{
    let _guard = VMM_LOCK.lock();
    let mut exclusive_pages = 0u32;
    unsafe {
        let l2 = table_ref(root_phys);
        for l2_idx in 0..256usize {
            let l2e = l2.entries[l2_idx];
            if !pte_is_valid(l2e) || pte_is_leaf(l2e) {
                continue;
            }
            let l1 = table_ref(pte_phys_addr(l2e));
            for l1_idx in 0..512usize {
                let l1e = l1.entries[l1_idx];
                if !pte_is_valid(l1e) || pte_is_leaf(l1e) {
                    continue;
                }
                let l0 = table_ref(pte_phys_addr(l1e));
                for l0_idx in 0..512usize {
                    let pte = l0.entries[l0_idx];
                    if !pte_is_leaf(pte) {
                        continue;
                    }
                    let leaf_pa = pte_phys_addr(pte);
                    if buddy::is_exclusive_account_frame(leaf_pa, old_account_id) {
                        exclusive_pages = exclusive_pages.saturating_add(1);
                    }
                }
            }
        }
    }

    charge_fn(exclusive_pages)?;

    if exclusive_pages > 0 {
        unsafe {
            let l2 = table_ref(root_phys);
            for l2_idx in 0..256usize {
                let l2e = l2.entries[l2_idx];
                if !pte_is_valid(l2e) || pte_is_leaf(l2e) {
                    continue;
                }
                let l1 = table_ref(pte_phys_addr(l2e));
                for l1_idx in 0..512usize {
                    let l1e = l1.entries[l1_idx];
                    if !pte_is_valid(l1e) || pte_is_leaf(l1e) {
                        continue;
                    }
                    let l0 = table_ref(pte_phys_addr(l1e));
                    for l0_idx in 0..512usize {
                        let pte = l0.entries[l0_idx];
                        if !pte_is_leaf(pte) {
                            continue;
                        }
                        let leaf_pa = pte_phys_addr(pte);
                        let _ = buddy::relabel_exclusive_account_frame(
                            leaf_pa,
                            old_account_id,
                            new_account_id,
                        );
                    }
                }
            }
        }
    }

    Ok(exclusive_pages)
}

pub fn mark_user_private_pages_zero_on_free<F>(
    root_phys: PhysAddr,
    start: u64,
    end: u64,
    mut should_mark: F,
) where
    F: FnMut(u64, PhysAddr) -> bool,
{
    let start_aligned = start & !(PAGE_SIZE_4K - 1);
    let end_aligned = end.min(crate::mm::addr::USER_LIMIT);
    if start_aligned >= end_aligned {
        return;
    }
    let _guard = VMM_LOCK.lock();
    unsafe {
        let l2 = table_ref(root_phys);
        let l2_start = VirtAddr::new(start_aligned).pdpt_index();
        let l2_end = VirtAddr::new(end_aligned - 1).pdpt_index().min(255);
        for l2_idx in l2_start..=l2_end {
            let l2e = l2.entries[l2_idx];
            if !pte_is_valid(l2e) || pte_is_leaf(l2e) {
                continue;
            }
            let l1 = table_ref(pte_phys_addr(l2e));
            let l2_base = (l2_idx as u64) << 30;
            for l1_idx in 0..512usize {
                let l1_base = l2_base | ((l1_idx as u64) << 21);
                let l1_end = l1_base + PAGE_SIZE_2M;
                if l1_end <= start_aligned || l1_base >= end_aligned {
                    continue;
                }
                let l1e = l1.entries[l1_idx];
                if !pte_is_valid(l1e) || pte_is_leaf(l1e) {
                    continue;
                }
                let l0 = table_ref(pte_phys_addr(l1e));
                for l0_idx in 0..512usize {
                    let va = l1_base | ((l0_idx as u64) << 12);
                    if va < start_aligned || va >= end_aligned {
                        continue;
                    }
                    let pte = l0.entries[l0_idx];
                    if !pte_is_leaf(pte) {
                        continue;
                    }
                    let pa = pte_phys_addr(pte);
                    if should_mark(va, pa) && buddy::page_refcount(pa) >= 1 {
                        buddy::mark_zero_on_free(pa);
                    }
                }
            }
        }
    }
}

/// Sv39 在线 2 MiB 大页无损裂变为 512 × 4 KiB 页表项（L1 叶 PTE -> 非叶指针 `V=1, R=W=X=0`）。
pub fn split_2m_page(va: VirtAddr) -> Result<PhysAddr, VmmError> {
    if !va.is_canonical() {
        return Err(VmmError::NonCanonicalAddress);
    }
    let base_va = va.align_down(PAGE_SIZE_2M);

    let _guard = VMM_LOCK.lock();
    let (l0_phys, was_global) = unsafe {
        let l2 = table_at(active_pml4_phys());
        let l2e = l2.entries[base_va.pdpt_index()];
        if !pte_is_valid(l2e) {
            return Err(VmmError::NotMapped);
        }
        if pte_is_leaf(l2e) {
            return Err(VmmError::HugePageConflict);
        }
        let l1 = table_at(pte_phys_addr(l2e));
        let l1e = &mut l1.entries[base_va.pd_index()];
        if !pte_is_valid(*l1e) {
            return Err(VmmError::NotMapped);
        }
        if !pte_is_leaf(*l1e) {
            return Err(VmmError::NotHugePage);
        }

        let old_l1e = *l1e;
        let was_global = (old_l1e & PTE_G) != 0;
        let base_pa = pte_phys_addr(old_l1e).as_u64();

        let mut leaf_bits = old_l1e & (PTE_V | PTE_R | PTE_W | PTE_X | PTE_U | PTE_G | PTE_A | PTE_D);
        if (old_l1e & PTE_U) != 0 || !base_va.is_higher_half() {
            leaf_bits &= !PTE_G;
        }

        let new_l0_phys = buddy::alloc_frame_zeroed().ok_or(VmmError::OutOfMemory)?;
        let new_l0 = table_at(new_l0_phys);
        for i in 0..512usize {
            let page_pa = PhysAddr::new(base_pa + (i as u64) * PAGE_SIZE_4K);
            core::ptr::write_volatile(
                &mut new_l0.entries[i] as *mut u64,
                encode_ppn(page_pa) | leaf_bits,
            );
        }

        core::sync::atomic::fence(Ordering::Release);
        let new_l1e_val = encode_non_leaf_pte(new_l0_phys);
        AtomicU64::from_ptr(l1e as *mut u64).store(new_l1e_val, Ordering::Release);
        (new_l0_phys, was_global)
    };

    if was_global {
        flush_tlb_global();
    } else {
        invlpg(base_va);
        invalidate_all_pcids();
        flush_tlb_current();
        let target_root = if base_va.is_higher_half() {
            0
        } else {
            active_pml4_phys().as_u64()
        };
        crate::arch::smp::tlb_shootdown_range(target_root, base_va.as_u64(), 512);
    }
    SPLIT_2M_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(l0_phys)
}

fn split_user_2m_in_locked(
    root_phys: PhysAddr,
    va: VirtAddr,
    from_pf: bool,
) -> Result<PhysAddr, VmmError> {
    if !va.is_canonical() || va.is_higher_half() {
        return Err(VmmError::NonCanonicalAddress);
    }
    let base_va = va.align_down(PAGE_SIZE_2M);

    let l0_phys = unsafe {
        let l2 = table_at(root_phys);
        let l2e = l2.entries[base_va.pdpt_index()];
        if !pte_is_valid(l2e) {
            return Err(VmmError::NotMapped);
        }
        if pte_is_leaf(l2e) {
            return Err(VmmError::HugePageConflict);
        }
        let l1 = table_at(pte_phys_addr(l2e));
        let l1e = &mut l1.entries[base_va.pd_index()];
        if !pte_is_valid(*l1e) {
            return Err(VmmError::NotMapped);
        }
        if !pte_is_leaf(*l1e) {
            return Err(VmmError::NotHugePage);
        }

        let old_l1e = *l1e;
        let base_pa = pte_phys_addr(old_l1e).as_u64();
        // 强制清除 W/D/G，保留 V|R|X|U|A
        let leaf_bits = old_l1e & (PTE_V | PTE_R | PTE_X | PTE_U | PTE_A);

        let new_l0_phys = if from_pf {
            match buddy::try_alloc_user_frame_zeroed(buddy::KERNEL_BUDDY_HEADROOM_FRAMES) {
                Ok(Some(pa)) => pa,
                Ok(None) => return Err(VmmError::OutOfMemory),
                Err(()) => return Err(VmmError::LockContended),
            }
        } else {
            buddy::alloc_user_frame_zeroed(buddy::KERNEL_BUDDY_HEADROOM_FRAMES)
                .ok_or(VmmError::OutOfMemory)?
        };

        let new_l0 = table_at(new_l0_phys);
        for i in 0..512usize {
            let page_pa = PhysAddr::new(base_pa + (i as u64) * PAGE_SIZE_4K);
            core::ptr::write_volatile(
                &mut new_l0.entries[i] as *mut u64,
                encode_ppn(page_pa) | leaf_bits,
            );
        }

        core::sync::atomic::fence(Ordering::Release);
        let new_l1e_val = encode_non_leaf_pte(new_l0_phys);
        AtomicU64::from_ptr(l1e as *mut u64).store(new_l1e_val, Ordering::Release);
        new_l0_phys
    };

    invalidate_all_pcids();
    if root_phys == active_pml4_phys() {
        invlpg(base_va);
        flush_tlb_current();
    }
    crate::arch::smp::tlb_shootdown_range(root_phys.as_u64(), base_va.as_u64(), 512);
    SPLIT_2M_COUNT.fetch_add(1, Ordering::AcqRel);
    COW_2M_SPLIT_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(l0_phys)
}

pub fn try_split_user_2m_in_from_pf(
    root_phys: PhysAddr,
    va: VirtAddr,
) -> Result<PhysAddr, VmmError> {
    let Some(_guard) = VMM_LOCK.try_lock() else {
        return Err(VmmError::LockContended);
    };
    split_user_2m_in_locked(root_phys, va, true)
}

pub fn split_user_2m_in(root_phys: PhysAddr, va: VirtAddr) -> Result<PhysAddr, VmmError> {
    let _guard = VMM_LOCK.lock();
    split_user_2m_in_locked(root_phys, va, false)
}
