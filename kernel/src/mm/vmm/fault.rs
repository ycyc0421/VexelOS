//! `#PF` 非阻塞调页、CoW 写时复制重映射、`2M -> 4K` 在线大页裂变、`ZERO_ON_FREE` 回溯标记与用户地址空间销毁。

use core::sync::atomic::{AtomicU64, Ordering};

use crate::mm::addr::{PAGE_SIZE_1G, PAGE_SIZE_2M, PAGE_SIZE_4K, PhysAddr, VirtAddr};
use crate::mm::buddy;

use super::page_table::{
    map_4k_in_locked, map_user_2m_in_locked, validate_global_flag,
};
use super::{
    COW_2M_SPLIT_COUNT, LEAF_FLAGS_MASK_2M, LEAF_FLAGS_MASK_4K, PDE_2M_PAT, PHYS_ADDR_MASK_2M,
    PHYS_ADDR_MASK_4K, PTE_4K_PAT, PageFlags, SPLIT_2M_COUNT, VMM_LOCK, VmmError,
    active_pml4_phys, flush_tlb_current, flush_tlb_global, invalidate_all_pcids, invalidate_pcid,
    invlpg, kernel_pml4_phys, table_at, table_ref,
};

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

/// 在 `VMM_LOCK` 保护下精确扫描用户半区 `pml4[0..256]` 中全部归属 `old_account_id` 的独占已计费 4 KiB 叶帧：
/// 先以精确页数调用 `charge_fn(exclusive_pages)` 原子扣费，扣费成功后再将上述独占叶帧的 Buddy
/// `PageMeta.account_id` 原地重标为 `new_account_id`（扣费失败时零修改返回 `Err(())`）。
pub fn transfer_exclusive_account_pages<F>(
    pml4_phys: PhysAddr,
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
        let pml4 = table_ref(pml4_phys);
        for p4 in 0..256usize {
            let pml4e = pml4.entries[p4];
            if (pml4e & PageFlags::PRESENT.bits()) == 0 {
                continue;
            }
            let pdpt = table_ref(PhysAddr::new(pml4e & PHYS_ADDR_MASK_4K));
            for p3 in 0..512usize {
                let pdpte = pdpt.entries[p3];
                if (pdpte & PageFlags::PRESENT.bits()) == 0
                    || (pdpte & PageFlags::HUGE_PAGE.bits()) != 0
                {
                    continue;
                }
                let pd = table_ref(PhysAddr::new(pdpte & PHYS_ADDR_MASK_4K));
                for p2 in 0..512usize {
                    let pde = pd.entries[p2];
                    if (pde & PageFlags::PRESENT.bits()) == 0
                        || (pde & PageFlags::HUGE_PAGE.bits()) != 0
                    {
                        continue;
                    }
                    let pt = table_ref(PhysAddr::new(pde & PHYS_ADDR_MASK_4K));
                    for p1 in 0..512usize {
                        let pte = pt.entries[p1];
                        if (pte & PageFlags::PRESENT.bits()) == 0 {
                            continue;
                        }
                        let leaf_pa = PhysAddr::new(pte & PHYS_ADDR_MASK_4K);
                        if buddy::is_exclusive_account_frame(leaf_pa, old_account_id) {
                            exclusive_pages = exclusive_pages.saturating_add(1);
                        }
                    }
                }
            }
        }
    }

    charge_fn(exclusive_pages)?;

    if exclusive_pages > 0 {
        unsafe {
            let pml4 = table_ref(pml4_phys);
            for p4 in 0..256usize {
                let pml4e = pml4.entries[p4];
                if (pml4e & PageFlags::PRESENT.bits()) == 0 {
                    continue;
                }
                let pdpt = table_ref(PhysAddr::new(pml4e & PHYS_ADDR_MASK_4K));
                for p3 in 0..512usize {
                    let pdpte = pdpt.entries[p3];
                    if (pdpte & PageFlags::PRESENT.bits()) == 0
                        || (pdpte & PageFlags::HUGE_PAGE.bits()) != 0
                    {
                        continue;
                    }
                    let pd = table_ref(PhysAddr::new(pdpte & PHYS_ADDR_MASK_4K));
                    for p2 in 0..512usize {
                        let pde = pd.entries[p2];
                        if (pde & PageFlags::PRESENT.bits()) == 0
                            || (pde & PageFlags::HUGE_PAGE.bits()) != 0
                        {
                            continue;
                        }
                        let pt = table_ref(PhysAddr::new(pde & PHYS_ADDR_MASK_4K));
                        for p1 in 0..512usize {
                            let pte = pt.entries[p1];
                            if (pte & PageFlags::PRESENT.bits()) == 0 {
                                continue;
                            }
                            let leaf_pa = PhysAddr::new(pte & PHYS_ADDR_MASK_4K);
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
    }

    Ok(exclusive_pages)
}


/// 仅沿指定用户地址空间中已存在（`PRESENT=1`）的页表子树遍历 `[start, end)`，
/// 对满足 `should_mark(va, leaf_pa)` 的全部已映射用户私有/CoW 4 KiB 叶帧（含 `refcount >= 1`）
/// 标记 `PG_ZERO_ON_FREE`（跳过空 PML4E/PDPTE/PDE 与 2M 共享模板大页，杜绝未映射空间线性扫描）。
pub fn mark_user_private_pages_zero_on_free<F>(
    pml4_phys: PhysAddr,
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
                        if should_mark(va, pa) && buddy::page_refcount(pa) >= 1 {
                            buddy::mark_zero_on_free(pa);
                        }
                    }
                }
            }
        }
    }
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

