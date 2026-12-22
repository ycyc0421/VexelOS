//! Slice C R2-P1-1 跨核延迟排空尾窗（Stage 1 / Stage 2 / SMP IF=0 自旋与高并发压测）回归子套件（`qemu-test`）。

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::arch::{percpu, smp};
use crate::mm::addr::PAGE_SIZE_4K;
use crate::mm::address_space::{AddressSpace, SandboxMemAccount, UserPfOutcome};
use crate::mm::buddy::{self, KERNEL_BUDDY_HEADROOM_FRAMES};
use crate::mm::vma::VmaFlags;
use crate::sched;
use crate::sync::IrqSpinLock;

#[inline(never)]
fn wait_for_tail_window_flag(check: fn() -> bool, label: &str) {
    let mut spins = 0u32;
    while !check() {
        spins += 1;
        assert!(
            spins < 5_000_000,
            "R2-P1-1 timed out waiting for {} tail window",
            label
        );
        smp::poll_pending_tlb_shootdown();
        if (spins & 0x3FF) == 0 {
            sched::sleep_ticks(1);
        } else {
            core::hint::spin_loop();
        }
    }
}

#[inline(never)]
pub(super) fn slice_c_test_r2_p1_1_stage1_tail_window() {
    // 真实复现 [R2-P1-1] 第一级排空尾窗：后台线程已在 `buddy::drain_deferred_refcount_releases` 中
    // 弹出队列最后 1 帧（`q.len == 0`）并归还 Buddy，但尚未执行 `release_vm_by_id`（`used_pages == 1/1`）：
    // 1. 不变量 I_pending：`buddy::has_pending_deferred_ref_releases()` 必须保持 `true`；
    // 2. `#PF` `try_charge_vm_from_pf` 在 `q.len == 0` 尾窗内必须返回 `Retry`（`quota_hits == 0`），绝不误杀 `-12`；
    // 3. 任务态阻塞慢路径（`is_at_or_over_quota_blocking` + `populate_private_page`）必须等待在途退费落地后成功。
    let acct = Arc::new(SandboxMemAccount::new_unlimited());
    acct.tighten_quota(1).expect("R2-P1-1 s1 tighten quota=1");
    let mut user_as =
        AddressSpace::new_user_with_account(Arc::clone(&acct), false).expect("R2-P1-1 s1 user_as");
    let va = user_as
        .alloc_anon_vma(PAGE_SIZE_4K, VmaFlags::READ | VmaFlags::WRITE, "r2p11.s1")
        .expect("R2-P1-1 s1 alloc_anon_vma");

    let acct_dr = Arc::clone(&acct);
    let drainer = sched::spawn("sc-r2-s1-drain", move || {
        let my_tid = sched::current_tid_lockfree();
        SandboxMemAccount::test_arm_stage1_inflight_pause(acct_dr.id(), my_tid, true);
        loop {
            if !buddy::has_pending_deferred_ref_releases() && acct_dr.try_charge_vm(1).is_ok() {
                let pa = buddy::alloc_user_frame_for_account(
                    KERNEL_BUDDY_HEADROOM_FRAMES,
                    false,
                    acct_dr.id(),
                )
                .expect("R2-P1-1 s1 alloc charged frame");
                assert!(buddy::try_reserve_deferred_ref_release());
                buddy::commit_deferred_ref_release_from_pf(pa);
            }
            buddy::drain_deferred_refcount_releases();
            if SandboxMemAccount::test_stage1_was_hit() {
                break;
            }
            core::hint::spin_loop();
        }
    })
    .expect("R2-P1-1 spawn s1 drainer");

    wait_for_tail_window_flag(
        SandboxMemAccount::test_stage1_in_tail_window,
        "stage-1 drain_deferred_refcount_releases",
    );

    // 此时 `DEFERRED_REF_RELEASES.len == 0` 且锁已全部释放，但 `used_pages` 仍为 1/1
    assert!(
        buddy::has_pending_deferred_ref_releases(),
        "R2-P1-1 I_pending broken: DEFERRED_REF_RESERVED dropped to 0 before release_vm_by_id"
    );
    for _ in 0..4 {
        let pf = user_as
            .try_handle_user_page_fault(va, 0x6)
            .expect("R2-P1-1 s1 tail-window #PF");
        assert_eq!(
            pf,
            UserPfOutcome::Retry,
            "R2-P1-1 #PF in stage-1 q.len==0 inflight tail window must return Retry, not QuotaExceeded"
        );
        assert_eq!(acct.quota_hits(), 0);
    }

    let releaser = sched::spawn("sc-r2-s1-rel", || {
        sched::sleep_ticks(1);
        SandboxMemAccount::test_release_stage1_inflight_pause();
    })
    .expect("R2-P1-1 spawn s1 releaser");

    assert!(
        !acct.is_at_or_over_quota_blocking(),
        "R2-P1-1 is_at_or_over_quota_blocking must wait for inflight stage-1 refund"
    );
    user_as
        .populate_private_page(va, b"R2-P1-1-S1-OK", true)
        .expect("R2-P1-1 populate_private_page must wait for inflight stage-1 refund");
    assert_eq!(acct.quota_hits(), 0);
    assert_eq!(acct.used_pages(), 1);

    sched::join(releaser);
    sched::join(drainer);
    drop(user_as);
    drop(acct);
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
}

/// Pre-materializes the `PDPT -> PD -> PT` skeleton for the first 2 MiB of `USER_MMAP_BASE`
/// using a pinned anchor page (occupying 1 page of `acct`), so subsequent non-blocking `#PF`
/// calls in the same 2 MiB window never trigger `vmm::free_table_frame(nonblocking=true)`
/// rollback under concurrent 4-core `BUDDY.lock()` contention.
#[inline(never)]
pub(super) fn pin_mmap_pt_anchor(asp: &mut AddressSpace, acct: &SandboxMemAccount) -> u64 {
    let anchor_va = asp
        .alloc_anon_vma(PAGE_SIZE_4K, VmaFlags::READ | VmaFlags::WRITE, "sc.pt.anchor")
        .expect("Slice C pin PT anchor vma");
    asp.populate_private_page(anchor_va, b"PT-ANCHOR", true)
        .expect("Slice C pin PT anchor page");
    assert_eq!(acct.used_pages(), 1);
    assert_eq!(acct.quota_hits(), 0);
    anchor_va
}

#[inline(never)]
pub(super) fn slice_c_test_r2_p1_1_stage2_tail_window() {
    // 真实复现 [R2-P1-1] 第二级非阻塞与阻塞两条排空路径的 `q.len == 0` 尾窗：
    // 覆盖 `try_drain_deferred_vm_refunds_nonblocking` 与 `drain_deferred_vm_refunds`
    let acct = Arc::new(SandboxMemAccount::new_unlimited());
    SandboxMemAccount::register(&acct);
    // quota=2 with 1 pinned PT anchor page => exact 1-page tight headroom while keeping PT resident.
    acct.tighten_quota(2).expect("R2-P1-1 s2 tighten quota=2");
    let mut user_as =
        AddressSpace::new_user_with_account(Arc::clone(&acct), false).expect("R2-P1-1 s2 user_as");
    let anchor_va = pin_mmap_pt_anchor(&mut user_as, &acct);
    let va = user_as
        .alloc_anon_vma(PAGE_SIZE_4K, VmaFlags::READ | VmaFlags::WRITE, "r2p11.s2")
        .expect("R2-P1-1 s2 alloc_anon_vma");

    // 公共 Stage-2 尾窗触发辅助函数（同时覆盖 nonblocking 与 blocking 两条排空路径）
    let mut run_stage2_phase = |name: &'static str,
                                label: &'static str,
                                blocking: bool,
                                pf_checks: usize,
                                on_wait: &mut dyn FnMut(&Arc<SandboxMemAccount>)| {
        let acct_bg = Arc::clone(&acct);
        let drainer = sched::spawn(name, move || {
            let my_tid = sched::current_tid_lockfree();
            SandboxMemAccount::test_arm_stage2_inflight_pause(acct_bg.id(), my_tid, true);
            loop {
                if !SandboxMemAccount::has_pending_deferred_vm_refunds()
                    && acct_bg.try_charge_vm(1).is_ok()
                {
                    assert!(SandboxMemAccount::try_reserve_deferred_vm_refund());
                    SandboxMemAccount::commit_deferred_vm_refund_from_pf(acct_bg.id(), 1);
                }
                if blocking {
                    SandboxMemAccount::drain_deferred_vm_refunds();
                } else {
                    SandboxMemAccount::try_drain_deferred_vm_refunds_nonblocking();
                }
                if SandboxMemAccount::test_stage2_was_hit() {
                    break;
                }
                core::hint::spin_loop();
            }
        })
        .expect("R2-P1-1 spawn s2 drainer");

        wait_for_tail_window_flag(SandboxMemAccount::test_stage2_in_tail_window, label);
        assert!(!buddy::has_pending_deferred_ref_releases());
        assert!(
            SandboxMemAccount::has_pending_deferred_vm_refunds(),
            "R2-P1-1 I_pending broken in {} before release_vm",
            label
        );
        for _ in 0..pf_checks {
            assert_eq!(
                user_as
                    .try_handle_user_page_fault(va, 0x6)
                    .expect("R2-P1-1 s2 tail-window #PF"),
                UserPfOutcome::Retry
            );
            assert_eq!(acct.quota_hits(), 0);
        }
        let rel = sched::spawn("sc-r2-s2-rel", || {
            sched::sleep_ticks(1);
            SandboxMemAccount::test_release_stage2_inflight_pause();
        })
        .expect("R2-P1-1 spawn s2 releaser");

        on_wait(&acct);
        assert_eq!(acct.quota_hits(), 0);
        assert_eq!(acct.used_pages(), 2);
        acct.release_wt(1);

        sched::join(rel);
        sched::join(drainer);
    };

    run_stage2_phase(
        "sc-r2-s2nb",
        "stage-2 try_drain_deferred_vm_refunds_nonblocking",
        false,
        4,
        &mut |a| {
            a.try_charge_wt(1)
                .expect("R2-P1-1 try_charge_wt must wait for inflight stage-2 nonblocking refund");
        },
    );
    run_stage2_phase(
        "sc-r2-s2blk",
        "stage-2 drain_deferred_vm_refunds",
        true,
        1,
        &mut |a| {
            a.try_tighten_quota_with_wt_charge(2, 1).expect(
                "R2-P1-1 try_tighten_quota_with_wt_charge must wait for inflight stage-2 refund",
            );
        },
    );
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();

    let mut pf_retries = 0u32;
    let post_pf = loop {
        match user_as
            .try_handle_user_page_fault(va, 0x6)
            .expect("R2-P1-1 s2b post-drain #PF")
        {
            UserPfOutcome::Retry if pf_retries < 100_000 => {
                pf_retries += 1;
                SandboxMemAccount::try_drain_deferred_vm_refunds_nonblocking();
                buddy::try_drain_deferred_ref_releases_nonblocking();
                smp::poll_pending_tlb_shootdown();
                core::hint::spin_loop();
            }
            other => break other,
        }
    };
    assert_eq!(post_pf, UserPfOutcome::DemandPaged);
    assert_eq!(acct.quota_hits(), 0);
    assert_eq!(acct.used_pages(), 2);

    user_as
        .munmap_range(anchor_va, PAGE_SIZE_4K)
        .expect("R2-P1-1 s2 unmap anchor");
    drop(user_as);
    drop(acct);
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
}

#[inline(never)]
pub(super) fn slice_c_test_r2_p1_1_smp_irq_disabled_spin_and_stress() {
    // Part A: 多核 SMP（online_cpu_count >= 3，如 -smp 4 模式）下，验证当前核持 `AddressSpace`（`IrqSpinLock`, `IF=0`）
    //         执行纯自旋等待（禁止 `yield_now`）直至远端 AP 核在途退费落地成功。
    let online = smp::online_cpu_count();
    if online >= 3 {
        let cur_cpu = percpu::current_cpu_id();
        let drain_cpu = (cur_cpu + 1) % online;
        let rel_cpu = (cur_cpu + 2) % online;

        let acct = Arc::new(SandboxMemAccount::new_unlimited());
        acct.tighten_quota(1).expect("R2-P1-1 smp tighten quota=1");
        let as_lock = IrqSpinLock::new(
            AddressSpace::new_user_with_account(Arc::clone(&acct), false)
                .expect("R2-P1-1 smp user_as"),
        );
        let acct_smp = Arc::clone(&acct);
        let drainer = sched::spawn_on_cpu("sc-r2-smp-d", drain_cpu, move || {
            let my_tid = sched::current_tid_lockfree();
            SandboxMemAccount::test_arm_stage1_inflight_pause(acct_smp.id(), my_tid, false);
            loop {
                if acct_smp.try_charge_vm(1).is_ok() {
                    let pa = buddy::alloc_user_frame_for_account(
                        KERNEL_BUDDY_HEADROOM_FRAMES,
                        false,
                        acct_smp.id(),
                    )
                    .expect("R2-P1-1 smp alloc charged");
                    assert!(buddy::try_reserve_deferred_ref_release());
                    buddy::commit_deferred_ref_release_from_pf(pa);
                }
                buddy::drain_deferred_refcount_releases();
                if SandboxMemAccount::test_stage1_was_hit() {
                    break;
                }
                core::hint::spin_loop();
            }
        })
        .expect("R2-P1-1 spawn_on_cpu drainer");

        wait_for_tail_window_flag(
            SandboxMemAccount::test_stage1_in_tail_window,
            "SMP stage-1 IF=0 tail window",
        );

        let releaser_live = Arc::new(AtomicBool::new(false));
        let releaser_go = Arc::new(AtomicBool::new(false));
        let live_cl = Arc::clone(&releaser_live);
        let go_cl = Arc::clone(&releaser_go);
        let releaser = sched::spawn_on_cpu("sc-r2-smp-r", rel_cpu, move || {
            live_cl.store(true, Ordering::Release);
            while !go_cl.load(Ordering::Acquire) {
                smp::poll_pending_tlb_shootdown();
                core::hint::spin_loop();
            }
            for _ in 0..2048 {
                smp::poll_pending_tlb_shootdown();
                core::hint::spin_loop();
            }
            SandboxMemAccount::test_release_stage1_inflight_pause();
        })
        .expect("R2-P1-1 spawn_on_cpu releaser");

        while !releaser_live.load(Ordering::Acquire) {
            sched::sleep_ticks(1);
        }
        // 在持 AddressSpace IrqSpinLock (IF=0, irq_disable_depth > 0) 状态下触发跨核在途等待
        {
            let mut guard = as_lock.lock();
            releaser_go.store(true, Ordering::Release);
            let va = guard
                .alloc_anon_vma(PAGE_SIZE_4K, VmaFlags::READ | VmaFlags::WRITE, "r2p11.smp")
                .expect("R2-P1-1 IF=0 alloc_anon_vma must spin-wait for remote AP refund");
            guard
                .populate_private_page(va, b"R2-P1-1-SMP4", true)
                .expect("R2-P1-1 IF=0 populate_private_page must succeed");
        }
        assert_eq!(acct.quota_hits(), 0);
        assert_eq!(acct.used_pages(), 1);

        sched::join(releaser);
        sched::join(drainer);
        drop(as_lock);
        drop(acct);
        sched::reap_exited();
        buddy::drain_deferred_refcount_releases();
    }

    // Part B: 双后台并发排空线程 + 1 页紧配额前台 `#PF` / 任务态高强度交错压测（64 轮 0 虚假 ENOMEM / 0 虚假 quota_hits）
    // 使用 quota=2 + 1 页常驻 PT 锚点页（剩余紧配额严格为 1 页），保证 64 轮 munmap 期间
    // 首段 2 MiB 的 PDPT/PD/PT 骨架不被空表回收，从而完全避开 `free_table_frame(nonblocking=true)` 锁争用丢帧。
    let acct = Arc::new(SandboxMemAccount::new_unlimited());
    SandboxMemAccount::register(&acct);
    acct.tighten_quota(2)
        .expect("R2-P1-1 stress tighten quota=2");
    let mut stress_as = AddressSpace::new_user_with_account(Arc::clone(&acct), false)
        .expect("R2-P1-1 stress_as");
    let anchor_va = pin_mmap_pt_anchor(&mut stress_as, &acct);

    let stop = Arc::new(AtomicBool::new(false));
    let stop1 = Arc::clone(&stop);
    let stop2 = Arc::clone(&stop);
    let bg1 = sched::spawn("sc-r2-bg1", move || {
        let mut iter = 0u32;
        while !stop1.load(Ordering::Acquire) {
            buddy::drain_deferred_refcount_releases();
            iter = iter.wrapping_add(1);
            if (iter & 0xFF) == 0 {
                sched::sleep_ticks(1);
            } else {
                core::hint::spin_loop();
            }
        }
    })
    .expect("R2-P1-1 spawn bg1");
    let bg2 = sched::spawn("sc-r2-bg2", move || {
        let mut iter = 0u32;
        while !stop2.load(Ordering::Acquire) {
            buddy::try_drain_deferred_ref_releases_nonblocking();
            SandboxMemAccount::try_drain_deferred_vm_refunds_nonblocking();
            SandboxMemAccount::drain_deferred_vm_refunds();
            iter = iter.wrapping_add(1);
            if (iter & 0xFF) == 0 {
                sched::sleep_ticks(1);
            } else {
                core::hint::spin_loop();
            }
        }
    })
    .expect("R2-P1-1 spawn bg2");

    {
        for round in 0..64u32 {
            acct.try_charge_vm(1).expect("R2-P1-1 stress pre-charge");
            if (round & 1) == 0 {
                let pa = buddy::alloc_user_frame_for_account(
                    KERNEL_BUDDY_HEADROOM_FRAMES,
                    false,
                    acct.id(),
                )
                .expect("R2-P1-1 stress alloc frame");
                while !buddy::try_reserve_deferred_ref_release() {
                    buddy::try_drain_deferred_ref_releases_nonblocking();
                    core::hint::spin_loop();
                }
                buddy::commit_deferred_ref_release_from_pf(pa);

                let va = stress_as
                    .alloc_anon_vma(PAGE_SIZE_4K, VmaFlags::READ | VmaFlags::WRITE, "r2.st.pf")
                    .expect("R2-P1-1 stress alloc_anon_vma even");
                let mut retries = 0u32;
                loop {
                    match stress_as
                        .try_handle_user_page_fault(va, 0x6)
                        .expect("R2-P1-1 stress #PF")
                    {
                        UserPfOutcome::DemandPaged => break,
                        UserPfOutcome::Retry => {
                            retries += 1;
                            assert!(retries < 1_000_000, "R2-P1-1 stress #PF retry stuck");
                            SandboxMemAccount::try_drain_deferred_vm_refunds_nonblocking();
                            buddy::try_drain_deferred_ref_releases_nonblocking();
                            smp::poll_pending_tlb_shootdown();
                            if (retries & 0x3FF) == 0 {
                                sched::sleep_ticks(1);
                            } else {
                                core::hint::spin_loop();
                            }
                        }
                        other => panic!("R2-P1-1 stress unexpected #PF outcome: {:?}", other),
                    }
                }
                stress_as
                    .munmap_range(va, PAGE_SIZE_4K)
                    .expect("R2-P1-1 stress munmap even");
            } else {
                while !SandboxMemAccount::try_reserve_deferred_vm_refund() {
                    SandboxMemAccount::try_drain_deferred_vm_refunds_nonblocking();
                    core::hint::spin_loop();
                }
                SandboxMemAccount::commit_deferred_vm_refund_from_pf(acct.id(), 1);

                let va = stress_as
                    .alloc_anon_vma(PAGE_SIZE_4K, VmaFlags::READ | VmaFlags::WRITE, "r2.st.tk")
                    .expect("R2-P1-1 stress alloc_anon_vma odd");
                stress_as
                    .populate_private_page(va, b"R2-STRESS", true)
                    .expect("R2-P1-1 stress populate_private_page odd");
                stress_as
                    .munmap_range(va, PAGE_SIZE_4K)
                    .expect("R2-P1-1 stress munmap odd");
            }
            assert_eq!(
                acct.quota_hits(),
                0,
                "R2-P1-1 concurrent stress observed spurious quota_hit at round {}",
                round
            );
            assert_eq!(acct.used_pages(), 1);
        }
    }

    stop.store(true, Ordering::Release);
    sched::join(bg1);
    sched::join(bg2);
    stress_as
        .munmap_range(anchor_va, PAGE_SIZE_4K)
        .expect("R2-P1-1 stress unmap anchor");
    assert_eq!(acct.used_pages(), 0);
    drop(stress_as);
    drop(acct);
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    SandboxMemAccount::drain_deferred_vm_refunds();
}
