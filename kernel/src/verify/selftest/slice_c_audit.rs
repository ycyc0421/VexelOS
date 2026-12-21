//! Slice C（物理/虚拟内存、文件 `mmap` 与沙箱配额）阶段二全项确定性回归自检套件（`qemu-test`）。
//!
//! 1:1 覆盖全部 5 项代码级审计修复（`0 P0 / 2 P1 / 3 P2`）并严格校验全子系统零泄漏：
//! - `[P1-1]`：`Ext4Fs::open_and_pin_mmap_info` 在 `Ext4Fs::inner` 单锁临界区内原子完成校验与 `inc_mmap_inode` 钉扎
//!   （VMA 分配前窗口即对 `unlink`/`truncate`/反向 `W^X` `O_RDWR` 生效 `EBUSY`/`EACCES`），且 `alloc_file_vma_prepinned`
//!   在配额/参数失败时精确回滚一次 `dec_mmap_inode`；
//! - `[P1-2]`：4 核 SMP 第一级 `buddy::DEFERRED_REF_RELEASES` 与第二级 `SandboxMemAccount` 排空联动，验证紧配额（`1` 页）
//!   账本在第一级延迟队列含待释放计费帧时 `#PF` 返回 `Retry`（`quota_hits == 0`）、排空后成功映射，且任务态扣费自动阻塞排空零虚假 `ENOMEM`；
//! - `[P2-1]`：`enable_zero_on_free()` 完整标记 `fork()` CoW 共享敏感私有页（`refcount == 2`）与入沙箱前映射的只读 `/wt` `MAP_PRIVATE` 页，
//!   同时跳过 `PageCache` `pinned_blocks` 共享帧与 `2 MiB` 共享模板帧，归还 Buddy 时物理页全 4096 字节确定性清零；
//! - `[P2-2]`：`2 MiB` 共享模板 VMA 首次 CoW 私有化使 `resident_pages + 1` 后，反复执行 `clone_cow` + 二次 CoW 写入（覆盖 `#PF` 与 `uaccess`）
//!   + 子地址空间释放，`resident_pages` 严格守恒零单调泄漏；
//! - `[P2-3]`：`/wt` `SYS_MMAP_FILE(..., MAP_PRIVATE)` 触及沙箱内存配额墙（`alloc_anon_vma` 与 `populate_private_page` 双拦截点）
//!   精确递增 `MemQuotaDenied` 审计计数，且对合法 `/wt` `MAP_PRIVATE` 区间调用 `SYS_MSYNC` 返回 `0`。

use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::agent::checkout;
use crate::arch::{percpu, smp};
use crate::drivers::block;
use crate::fs::{
    self, page_cache,
    vfs::{self, VfsError},
};
use crate::kprintln;
use crate::mm::addr::{PAGE_SIZE_4K, VirtAddr};
use crate::mm::address_space::{self, AddressSpace, SandboxMemAccount, UserPfOutcome};
use crate::mm::buddy::{self, KERNEL_BUDDY_HEADROOM_FRAMES};
use crate::mm::slub;
use crate::mm::vma::VmaFlags;
use crate::mm::vmm::{self, VmmError};
use crate::sched;
use crate::sync::IrqSpinLock;
use crate::user::{self, cap};

use super::build_synthetic_elf64;

#[inline(never)]
fn slice_c_test_p1_1_atomic_mmap_pin_and_rollback() {
    let ext4 = fs::mounted_ext4().expect("Slice C P1-1 requires mounted ext4");
    let path = "/mnt/ext4/.slice_c_p11.bin";
    let empty_path = "/mnt/ext4/.slice_c_p11_empty.bin";
    let _ = vfs::unlink(path);
    let _ = vfs::unlink(empty_path);

    let seed = alloc::vec![0x90u8; PAGE_SIZE_4K as usize];
    vfs::write_all_with_mode(path, &seed, 0o755).expect("P1-1 write 0o755 probe");
    vfs::write_all(empty_path, b"").expect("P1-1 write empty probe");

    let meta = vfs::stat(path).expect("P1-1 stat probe");
    let empty_meta = vfs::stat(empty_path).expect("P1-1 stat empty probe");
    let ino_u32 = meta.ino as u32;
    let active_base = ext4.active_mmap_inodes_count();

    // 1. 任何前置校验失败均绝不得遗留 Inode 钉扎
    assert_eq!(
        ext4.open_and_pin_mmap_info(".slice_c_p11.bin", meta.ino + 1, 0, 4096, false, false)
            .err(),
        Some(VfsError::Stale)
    );
    assert_eq!(
        ext4.open_and_pin_mmap_info(".slice_c_p11.bin", meta.ino, 2048, 4096, false, false)
            .err(),
        Some(VfsError::InvalidPath)
    );
    assert_eq!(
        ext4.open_and_pin_mmap_info(".slice_c_p11.bin", meta.ino, 4096, 4096, false, false)
            .err(),
        Some(VfsError::InvalidPath)
    );
    assert_eq!(
        ext4.open_and_pin_mmap_info(".slice_c_p11.bin", meta.ino, 0, 4096, true, true)
            .err(),
        Some(VfsError::PermissionDenied)
    );
    assert_eq!(
        ext4.open_and_pin_mmap_info(
            ".slice_c_p11_empty.bin",
            empty_meta.ino,
            0,
            4096,
            false,
            false
        )
        .err(),
        Some(VfsError::InvalidPath)
    );
    assert!(!ext4.is_inode_mmap_active(ino_u32));
    assert_eq!(ext4.active_mmap_inodes_count(), active_base);

    // 2. open_and_pin_mmap_info 返回瞬间（尚未进入 AddressSpace::alloc_file_vma_prepinned 的窗口内）
    //    即已完成 inc_mmap_inode：unlink、O_TRUNC 写覆盖、反向 W^X 写映射与 Ring 3 O_RDWR open 均立即被拦截！
    let (pinned_ino, dev_id, dev, file_sz) = ext4
        .open_and_pin_mmap_info(".slice_c_p11.bin", meta.ino, 0, 4096, false, true)
        .expect("P1-1 open_and_pin_mmap_info PROT_EXEC");
    assert_eq!(pinned_ino, ino_u32);
    assert!(
        ext4.is_inode_mmap_active(ino_u32) && ext4.is_inode_exec_mmap_active(ino_u32),
        "P1-1 inode must already be pinned with exec_refs > 0 before AddressSpace lock"
    );
    assert_eq!(
        vfs::unlink(path),
        Err(VfsError::Busy),
        "P1-1 concurrent unlink in pre-VMA window must fail with EBUSY"
    );
    assert_eq!(
        vfs::write_all(path, b"trunc"),
        Err(VfsError::Busy),
        "P1-1 concurrent truncate/overwrite in pre-VMA window must fail with EBUSY"
    );
    assert_eq!(
        ext4.open_and_pin_mmap_info(".slice_c_p11.bin", meta.ino, 0, 4096, true, false)
            .err(),
        Some(VfsError::PermissionDenied),
        "P1-1 concurrent MAP_SHARED|PROT_WRITE against pre-pinned PROT_EXEC must fail W^X"
    );

    // Ring 3 并发 SYS_OPEN(path, O_RDWR=2) 在 VMA 分配前窗口亦必须返回 EBUSY (-16 = 0xF0)
    {
        let mut code = Vec::new();
        code.push(0xBF); // mov edi, path_va
        let patch_off = code.len();
        code.extend_from_slice(&[0, 0, 0, 0]);
        code.extend_from_slice(&[0xBE, 2, 0, 0, 0]); // mov esi, O_RDWR (2)
        code.extend_from_slice(&[0x31, 0xD2]); // xor edx, edx
        code.extend_from_slice(&[0xB8, 2, 0, 0, 0, 0x0F, 0x05]); // SYS_OPEN
        code.extend_from_slice(&[0x48, 0x83, 0xF8, 0xF0]); // cmp rax, -16 (EBUSY)
        code.extend_from_slice(&[0x74, 0x07]); // je +7
        code.extend_from_slice(&[0xBF, 1, 0, 0, 0, 0xEB, 0x02]); // mov edi, 1; jmp +2
        code.extend_from_slice(&[0x31, 0xFF]); // xor edi, edi
        code.extend_from_slice(&[0xB8, 60, 0, 0, 0, 0x0F, 0x05]); // SYS_EXIT
        let path_va = 0x0040_0000u32 + (code.len() as u32);
        code.extend_from_slice(b"/mnt/ext4/.slice_c_p11.bin\0");
        code[patch_off..patch_off + 4].copy_from_slice(&path_va.to_le_bytes());

        let elf = build_synthetic_elf64(&code);
        let (_, rc) = user::run_elf_bytes_and_wait("sc-p11-open-ebusy", &elf)
            .expect("P1-1 run sc-p11-open-ebusy");
        assert_eq!(rc, 0, "P1-1 Ring 3 SYS_OPEN(O_RDWR) must see EBUSY in pre-VMA window");
        sched::reap_exited();
    }

    // 3. alloc_file_vma_prepinned 因沙箱硬配额已满失败时，必须精确回滚一次 dec_mmap_inode 归零
    {
        let full_acct = Arc::new(SandboxMemAccount::new_unlimited());
        full_acct.tighten_quota(1).expect("P1-1 tighten quota=1");
        let mut full_as =
            AddressSpace::new_user_with_account(Arc::clone(&full_acct), false).expect("P1-1 as");
        let anon_va = full_as
            .alloc_anon_vma(4096, VmaFlags::READ | VmaFlags::WRITE, "p11.fill")
            .expect("P1-1 fill anon");
        full_as
            .populate_private_page(anon_va, b"fill", true)
            .expect("P1-1 populate 1/1");
        assert_eq!(full_acct.used_pages(), 1);

        let err = full_as
            .alloc_file_vma_prepinned(
                path,
                Arc::clone(&ext4),
                dev_id,
                Arc::clone(&dev),
                pinned_ino,
                0,
                4096,
                file_sz,
                VmaFlags::READ | VmaFlags::EXEC,
                false,
            )
            .unwrap_err();
        assert_eq!(err, VmmError::OutOfMemory);
    }
    assert!(
        !ext4.is_inode_mmap_active(ino_u32) && !ext4.is_inode_exec_mmap_active(ino_u32),
        "P1-1 failed alloc_file_vma_prepinned (quota) must atomically roll back inode pin"
    );
    assert_eq!(ext4.active_mmap_inodes_count(), active_base);

    // 4. alloc_file_vma_prepinned 因参数/W^X 前置错误早退时同样精确回滚一次，无泄漏亦无双减
    let (pinned_ino2, dev_id2, dev2, file_sz2) = ext4
        .open_and_pin_mmap_info(".slice_c_p11.bin", meta.ino, 0, 4096, true, false)
        .expect("P1-1 open_and_pin_mmap_info shared_write");
    {
        let mut tmp_as = AddressSpace::new_user().expect("P1-1 tmp_as");
        assert_eq!(
            tmp_as
                .alloc_file_vma_prepinned(
                    path,
                    Arc::clone(&ext4),
                    dev_id2,
                    Arc::clone(&dev2),
                    pinned_ino2,
                    0,
                    4096,
                    file_sz2,
                    VmaFlags::EMPTY,
                    true,
                )
                .unwrap_err(),
            VmmError::InvalidFlags
        );
    }
    assert!(!ext4.is_inode_mmap_active(ino_u32));

    // 5. 正常路径：open_and_pin_mmap_info -> alloc_file_vma_prepinned 接管钉扎 -> munmap_range 精确归零释放
    let (pinned_ino3, dev_id3, dev3, file_sz3) = ext4
        .open_and_pin_mmap_info(".slice_c_p11.bin", meta.ino, 0, 4096, true, false)
        .expect("P1-1 open_and_pin_mmap_info ok");
    {
        let mut ok_as = AddressSpace::new_user().expect("P1-1 ok_as");
        let va = ok_as
            .alloc_file_vma_prepinned(
                path,
                Arc::clone(&ext4),
                dev_id3,
                dev3,
                pinned_ino3,
                0,
                4096,
                file_sz3,
                VmaFlags::READ | VmaFlags::WRITE,
                true,
            )
            .expect("P1-1 alloc_file_vma_prepinned ok");
        assert!(ext4.is_inode_mmap_active(ino_u32));
        ok_as.munmap_range(va, 4096).expect("P1-1 munmap ok");
    }
    assert!(!ext4.is_inode_mmap_active(ino_u32));
    assert_eq!(ext4.active_mmap_inodes_count(), active_base);

    vfs::unlink(path).expect("P1-1 unlink probe after unpin");
    vfs::unlink(empty_path).expect("P1-1 unlink empty probe");
}

#[inline(never)]
fn slice_c_test_p1_2_deferred_ref_release_quota_sync() {
    buddy::drain_deferred_refcount_releases();

    // Part A: `#PF` 路径（`quota_pages = 1`）：
    // 将属于本账本的带 `PG_VM_QUOTA_CHARGED` 帧压入 `buddy::DEFERRED_REF_RELEASES` 栈底（index 0），
    // 其上方压入 16 个无配额回滚帧（模拟多核争用下首轮非阻塞排空 16 帧后本账本帧仍在第一级延迟队列中）：
    // - 第 1 次 `try_handle_user_page_fault` 必须返回 `Ok(UserPfOutcome::Retry)` 且 `quota_hits == 0`（严禁误判 `QuotaExceeded`）；
    // - 经排空重试后第 2 次 `try_handle_user_page_fault` 成功返回 `DemandPaged` 且 `quota_hits == 0, used_pages == 1`；
    // - 当延迟队列真正排空后继续访问第 2 页，精确触发 `QuotaExceeded` 且 `quota_hits == 1`。
    {
        let acct = Arc::new(SandboxMemAccount::new_unlimited());
        acct.tighten_quota(1).expect("P1-2 tighten quota=1");
        let mut user_as =
            AddressSpace::new_user_with_account(Arc::clone(&acct), false).expect("P1-2 user_as");
        let va = user_as
            .alloc_anon_vma(2 * PAGE_SIZE_4K, VmaFlags::READ | VmaFlags::WRITE, "p12.pf")
            .expect("P1-2 alloc 2p demand VMA");

        acct.try_charge_vm(1).expect("P1-2 pre-charge 1 page");
        let charged_pa = buddy::alloc_user_frame_for_account(
            KERNEL_BUDDY_HEADROOM_FRAMES,
            false,
            acct.id(),
        )
        .expect("P1-2 alloc charged frame");
        assert!(buddy::try_reserve_deferred_ref_release());
        buddy::commit_deferred_ref_release_from_pf(charged_pa);

        for _ in 0..16 {
            let filler_pa = buddy::alloc_user_frame_zeroed(KERNEL_BUDDY_HEADROOM_FRAMES)
                .expect("P1-2 alloc filler frame");
            assert!(buddy::try_reserve_deferred_ref_release());
            buddy::commit_deferred_frame_free_untagged_from_pf(filler_pa);
        }
        assert!(buddy::has_pending_deferred_ref_releases());

        // 首轮 #PF：非阻塞排空顶部 16 个 filler 后，栈底 charged_pa 仍待排空 -> 必须返回 Retry 且零误记 quota_hits
        let first_pf = user_as
            .try_handle_user_page_fault(va, 0x6)
            .expect("P1-2 first #PF");
        assert_eq!(
            first_pf,
            UserPfOutcome::Retry,
            "P1-2 #PF must return Retry (not QuotaExceeded) while deferred release queue still holds frames"
        );
        assert_eq!(
            acct.quota_hits(),
            0,
            "P1-2 Retry due to pending deferred release must NOT increment quota_hits"
        );

        // 次轮 #PF：排空栈底 charged_pa 并退还 1 页配额后，按需缺页成功映射
        buddy::try_drain_deferred_ref_releases_nonblocking();
        SandboxMemAccount::try_drain_deferred_vm_refunds_nonblocking();
        let second_pf = user_as
            .try_handle_user_page_fault(va, 0x6)
            .expect("P1-2 second #PF");
        assert_eq!(second_pf, UserPfOutcome::DemandPaged);
        assert_eq!(acct.quota_hits(), 0);
        assert_eq!(acct.used_pages(), 1);

        // 延迟队列为空时真正超额访问第 2 页：确定性返回 QuotaExceeded 且精确记 1 次 quota_hits
        assert!(!buddy::has_pending_deferred_ref_releases());
        assert!(!SandboxMemAccount::has_pending_deferred_vm_refunds());
        let over_pf = user_as
            .try_handle_user_page_fault(va + PAGE_SIZE_4K, 0x6)
            .expect("P1-2 genuine over-quota #PF");
        assert!(
            matches!(over_pf, UserPfOutcome::QuotaExceeded(_)),
            "P1-2 genuine quota breach with empty deferred queues must return QuotaExceeded"
        );
        assert_eq!(acct.quota_hits(), 1);
    }

    // Part B: 任务上下文慢路径（超过单批 16 帧的第一级延迟队列）：
    // `alloc_anon_vma` 与 `populate_private_page` 自动执行阻塞排空，零虚假 `ENOMEM`、零虚假 `quota_hits`。
    {
        let acct2 = Arc::new(SandboxMemAccount::new_unlimited());
        acct2.tighten_quota(1).expect("P1-2 task tighten quota=1");
        let mut task_as =
            AddressSpace::new_user_with_account(Arc::clone(&acct2), false).expect("P1-2 task_as");

        acct2.try_charge_vm(1).expect("P1-2 task pre-charge 1 page");
        let charged_pa2 = buddy::alloc_user_frame_for_account(
            KERNEL_BUDDY_HEADROOM_FRAMES,
            false,
            acct2.id(),
        )
        .expect("P1-2 task alloc charged frame");
        assert!(buddy::try_reserve_deferred_ref_release());
        buddy::commit_deferred_ref_release_from_pf(charged_pa2);
        for _ in 0..20 {
            let filler_pa = buddy::alloc_user_frame_zeroed(KERNEL_BUDDY_HEADROOM_FRAMES)
                .expect("P1-2 task alloc filler");
            assert!(buddy::try_reserve_deferred_ref_release());
            buddy::commit_deferred_frame_free_untagged_from_pf(filler_pa);
        }

        let va2 = task_as
            .alloc_anon_vma(PAGE_SIZE_4K, VmaFlags::READ | VmaFlags::WRITE, "p12.task")
            .expect("P1-2 task alloc_anon_vma must drain >16 deferred frames without false OOM");
        task_as
            .populate_private_page(va2, b"P12-TASK-DRAIN", true)
            .expect("P1-2 task populate_private_page must succeed after draining deferred queue");
        assert_eq!(acct2.quota_hits(), 0);
        assert_eq!(acct2.used_pages(), 1);
    }

    buddy::drain_deferred_refcount_releases();
}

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
fn slice_c_test_r2_p1_1_stage1_tail_window() {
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
            if acct_dr.try_charge_vm(1).is_ok() {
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

#[inline(never)]
fn slice_c_test_r2_p1_1_stage2_tail_window() {
    // 真实复现 [R2-P1-1] 第二级非阻塞与阻塞两条排空路径的 `q.len == 0` 尾窗：
    // 覆盖 `try_drain_deferred_vm_refunds_nonblocking` 与 `drain_deferred_vm_refunds`
    let acct = Arc::new(SandboxMemAccount::new_unlimited());
    SandboxMemAccount::register(&acct);
    acct.tighten_quota(1).expect("R2-P1-1 s2 tighten quota=1");
    let mut user_as =
        AddressSpace::new_user_with_account(Arc::clone(&acct), false).expect("R2-P1-1 s2 user_as");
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
                if acct_bg.try_charge_vm(1).is_ok() {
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
                user_as.try_handle_user_page_fault(va, 0x6).expect("R2-P1-1 s2 tail-window #PF"),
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
        assert_eq!(acct.used_pages(), 1);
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
            a.try_tighten_quota_with_wt_charge(1, 1)
                .expect("R2-P1-1 try_tighten_quota_with_wt_charge must wait for inflight stage-2 refund");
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
    assert_eq!(acct.used_pages(), 1);

    drop(user_as);
    drop(acct);
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
}

#[inline(never)]
fn slice_c_test_r2_p1_1_smp_irq_disabled_spin_and_stress() {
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
        let acct = Arc::new(SandboxMemAccount::new_unlimited());
        SandboxMemAccount::register(&acct);
        acct.tighten_quota(1).expect("R2-P1-1 stress tighten quota=1");
        let mut stress_as = AddressSpace::new_user_with_account(Arc::clone(&acct), false)
            .expect("R2-P1-1 stress_as");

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
            assert_eq!(acct.used_pages(), 0);
        }
    }

    stop.store(true, Ordering::Release);
    sched::join(bg1);
    sched::join(bg2);
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    SandboxMemAccount::drain_deferred_vm_refunds();
}

#[inline(never)]
fn slice_c_test_p2_1_zero_on_free_cow_and_wt_priv() {
    // Part A: `fork()` (`clone_cow`) 后 CoW 共享敏感私有页（`refcount == 2`）调用 `enable_zero_on_free()`，
    //         父子进程先后退出后，该物理帧必须触发 `PG_ZERO_ON_FREE` 全页 4096 字节清零。
    {
        let mut parent_as = AddressSpace::new_user().expect("P2-1 parent_as");
        let va = parent_as
            .alloc_anon_vma(PAGE_SIZE_4K, VmaFlags::READ | VmaFlags::WRITE, "p21.cow.secret")
            .expect("P2-1 alloc_anon_vma");
        let secret_payload = alloc::vec![0xA5u8; PAGE_SIZE_4K as usize];
        parent_as
            .populate_private_page(va, &secret_payload, true)
            .expect("P2-1 populate secret");
        drop(secret_payload);

        let shared_pa = vmm::walk_va_in(parent_as.pml4_phys(), VirtAddr::new(va))
            .phys_addr
            .expect("P2-1 walk shared_pa");
        assert_eq!(buddy::page_refcount(shared_pa), 1);

        let mut child_as = parent_as.clone_cow().expect("P2-1 clone_cow");
        assert_eq!(
            buddy::page_refcount(shared_pa),
            2,
            "P2-1 CoW shared page must have refcount == 2 at enable_zero_on_free time"
        );

        // 子沙箱在 refcount == 2 共享态下启用 Zero-on-Free（同时校验二次调用幂等早退）
        child_as.enable_zero_on_free();
        assert!(child_as.zero_on_free_enabled());
        child_as.enable_zero_on_free();

        let (z_before, _) = buddy::zero_on_free_stats();
        drop(parent_as);
        assert_eq!(buddy::page_refcount(shared_pa), 1);
        // 父进程退出时存活子进程的共享字节必须保持完整未损毁
        let first_byte_alive = unsafe { *(shared_pa.as_mut_ptr::<u8>() as *const u8) };
        assert_eq!(first_byte_alive, 0xA5);

        drop(child_as);
        let (z_after, _) = buddy::zero_on_free_stats();
        assert!(
            z_after > z_before,
            "P2-1 refcount==2 CoW page marked by enable_zero_on_free must increment zero_on_free_stats on final release"
        );
        let freed_bytes = unsafe {
            core::slice::from_raw_parts(
                shared_pa.as_mut_ptr::<u8>() as *const u8,
                PAGE_SIZE_4K as usize,
            )
        };
        assert!(
            freed_bytes.iter().all(|&b| b == 0),
            "P2-1 freed CoW shared sensitive frame must be 100% zeroed in Buddy"
        );
    }

    // Part B: 入 `cap_mode` 前映射的只读 `/wt` `MAP_PRIVATE` (`"user.mmap.wt.priv"`) 快照页在
    //         `enable_zero_on_free()` + `munmap` 后必须全页清零；而同地址空间内未 CoW 的 `FilePrivate`
    //         `PageCache` `pinned_blocks` 共享帧绝不得被误标 `PG_ZERO_ON_FREE`。
    {
        let ext4 = fs::mounted_ext4().expect("P2-1 ext4");
        let fp_path = "/mnt/ext4/.slice_c_p21_fp.bin";
        let _ = vfs::unlink(fp_path);
        let fp_seed = alloc::vec![0x77u8; PAGE_SIZE_4K as usize];
        vfs::write_all(fp_path, &fp_seed).expect("P2-1 seed FilePrivate file");
        let fp_meta = vfs::stat(fp_path).expect("P2-1 stat FilePrivate file");
        let (fp_ino, fp_dev_id, fp_dev, fp_sz) = ext4
            .open_and_pin_mmap_info(".slice_c_p21_fp.bin", fp_meta.ino, 0, 4096, false, false)
            .expect("P2-1 open_and_pin FilePrivate");

        let as_lock = IrqSpinLock::new(AddressSpace::new_user().expect("P2-1 wt_as"));
        let wt_va = as_lock
            .lock()
            .alloc_anon_vma(PAGE_SIZE_4K, VmaFlags::READ, "user.mmap.wt.priv")
            .expect("P2-1 alloc ro user.mmap.wt.priv");
        let wt_secret = alloc::vec![0x5Cu8; PAGE_SIZE_4K as usize];
        as_lock
            .lock()
            .populate_private_page(wt_va, &wt_secret, false)
            .expect("P2-1 populate ro wt.priv");
        drop(wt_secret);
        let wt_pa = vmm::walk_va_in(as_lock.lock().pml4_phys(), VirtAddr::new(wt_va))
            .phys_addr
            .expect("P2-1 walk wt_pa");

        let fp_va = as_lock
            .lock()
            .alloc_file_vma_prepinned(
                fp_path,
                Arc::clone(&ext4),
                fp_dev_id,
                fp_dev,
                fp_ino,
                0,
                4096,
                fp_sz,
                VmaFlags::READ | VmaFlags::WRITE,
                false,
            )
            .expect("P2-1 alloc writable FilePrivate");
        // 只读调入 FilePrivate：驻留在 PageCache pinned_blocks 中
        address_space::handle_file_page_in(&as_lock, fp_va, false)
            .expect("P2-1 read fault FilePrivate PageCache frame");
        let pc_pa = vmm::walk_va_in(as_lock.lock().pml4_phys(), VirtAddr::new(fp_va))
            .phys_addr
            .expect("P2-1 walk pc_pa");

        as_lock.lock().enable_zero_on_free();

        let (z_before, _) = buddy::zero_on_free_stats();
        as_lock
            .lock()
            .munmap_range(wt_va, PAGE_SIZE_4K)
            .expect("P2-1 munmap ro wt.priv");
        let (z_after, _) = buddy::zero_on_free_stats();
        assert_eq!(
            z_after,
            z_before + 1,
            "P2-1 pre-cap_mode read-only /wt MAP_PRIVATE page must be scrubbed on munmap"
        );
        let wt_freed = unsafe {
            core::slice::from_raw_parts(
                wt_pa.as_mut_ptr::<u8>() as *const u8,
                PAGE_SIZE_4K as usize,
            )
        };
        assert!(
            wt_freed.iter().all(|&b| b == 0),
            "P2-1 freed read-only /wt MAP_PRIVATE frame must be 100% zeroed"
        );

        // 解映射 FilePrivate 后，PageCache 缓存帧内容必须保持 0x77 且未被污染为 PG_ZERO_ON_FREE
        drop(as_lock);
        let pc_byte = unsafe { *(pc_pa.as_mut_ptr::<u8>() as *const u8) };
        assert_eq!(pc_byte, 0x77);
        vfs::unlink(fp_path).expect("P2-1 cleanup fp_path");
    }
}

#[inline(never)]
fn slice_c_test_p2_2_template_2m_secondary_cow_resident_conservation() {
    let base_pa =
        address_space::get_or_init_shared_template_2m().expect("P2-2 get_or_init_shared_template_2m");
    {
        let mut tpl_as = AddressSpace::new_user().expect("P2-2 tpl_as");
        assert_eq!(tpl_as.resident_pages(), 0);
        let tpl_va = tpl_as
            .map_shared_2m_template(base_pa, true)
            .expect("P2-2 map_shared_2m_template");
        assert_eq!(tpl_as.resident_pages(), 0);

        // 首次写入同一 4K 页：从 2M 共享模板裂变私有化，resident_pages 精确 +1
        let first = tpl_as
            .try_handle_user_page_fault(tpl_va, 0x7)
            .expect("P2-2 initial 2M->4K CoW #PF");
        assert_eq!(first, UserPfOutcome::CowResolved);
        assert_eq!(tpl_as.resident_pages(), 1);

        // 循环 32 次 clone_cow + 二次 CoW 写入（偶数轮走 #PF，奇数轮走 uaccess）+ 子地址空间释放：
        // 旧帧已非共享模板帧，1:1 替换私有帧后 resident_pages 必须恒为 1！
        for round in 0..32u32 {
            let child_as = tpl_as.clone_cow().expect("P2-2 clone_cow");
            assert_eq!(child_as.resident_pages(), 1);
            if (round & 1) == 0 {
                let res = tpl_as
                    .try_handle_user_page_fault(tpl_va, 0x7)
                    .expect("P2-2 secondary CoW #PF");
                assert_eq!(res, UserPfOutcome::CowResolved);
            } else {
                let pa = tpl_as
                    .resolve_user_page_for_uaccess(tpl_va, true)
                    .expect("P2-2 secondary CoW uaccess");
                unsafe {
                    (pa.as_mut_ptr::<u32>()).write(round);
                }
            }
            assert_eq!(
                tpl_as.resident_pages(),
                1,
                "P2-2 secondary CoW on already-privatized template page leaked resident_pages at round {}",
                round
            );
            drop(child_as);
            assert_eq!(tpl_as.resident_pages(), 1);
        }
    }
    address_space::release_shared_template_2m();
}

#[inline(never)]
fn slice_c_test_p2_3_wt_mmap_quota_audit_and_msync() {
    let base_dir = "/mnt/ext4/.slice_c_p23";
    let _ = vfs::unlink(&format!("{}/data.rs", base_dir));
    let _ = vfs::unlink(base_dir);
    vfs::mkdir(base_dir, 0o755).expect("P2-3 mkdir base_dir");
    let two_pages = alloc::vec![0x42u8; 2 * (PAGE_SIZE_4K as usize)];
    vfs::write_all(&format!("{}/data.rs", base_dir), &two_pages).expect("P2-3 seed data.rs");

    let quota_denials_before = cap::audit_stats().quota_denials;

    // 构造 Ring 3 探测 ELF（使用共享 AsmProbeBuilder）：
    // 0. wt_create -> r14; 1. open(/wt/sc_p23_wt/data.rs) -> r12; 2. mmap_file(4K, PROT_READ, MAP_PRIVATE) -> r13
    // 3. msync(MS_SYNC=4)==0 & msync(MS_ASYNC=1)==0; 4-5. quota=2 -> mmap(8K)==-12; 6-7. quota=1 -> mmap(4K)==-12
    // 8. munmap + close + wt_discard + exit(0)
    use super::{Arg, AsmProbeBuilder, Reg};
    let mut b = AsmProbeBuilder::new();
    let s_name = b.intern(b"sc_p23_wt\0");
    let s_base = b.intern(b"/mnt/ext4/.slice_c_p23\0");
    let s_path = b.intern(b"/wt/sc_p23_wt/data.rs\0");

    b.syscall(210, &[Arg::Str(s_name), Arg::Str(s_base), Arg::Imm(0)]);
    b.expect_pos(10);
    b.save_rax(Reg::R14);
    b.syscall(2, &[Arg::Str(s_path), Arg::Imm(0), Arg::Imm(0)]);
    b.expect_nonneg(1);
    b.save_rax(Reg::R12);
    b.syscall(206, &[Arg::Reg(Reg::R12), Arg::Imm(0), Arg::Imm(4096), Arg::Imm(1), Arg::Imm(2)]);
    b.expect_pos(2);
    b.save_rax(Reg::R13);
    b.syscall(26, &[Arg::Reg(Reg::R13), Arg::Imm(4096), Arg::Imm(4)]);
    b.expect_eq(0, 3);
    b.syscall(26, &[Arg::Reg(Reg::R13), Arg::Imm(4096), Arg::Imm(1)]);
    b.expect_eq(0, 4);
    b.syscall(204, &[Arg::Imm(3), Arg::Imm(2), Arg::Imm(0)]);
    b.expect_eq(2, 5);
    b.syscall(206, &[Arg::Reg(Reg::R12), Arg::Imm(0), Arg::Imm(8192), Arg::Imm(3), Arg::Imm(2)]);
    b.expect_eq(-12, 6);
    b.syscall(204, &[Arg::Imm(3), Arg::Imm(1), Arg::Imm(0)]);
    b.expect_eq(1, 7);
    b.syscall(206, &[Arg::Reg(Reg::R12), Arg::Imm(0), Arg::Imm(4096), Arg::Imm(1), Arg::Imm(2)]);
    b.expect_eq(-12, 8);
    b.syscall(11, &[Arg::Reg(Reg::R13), Arg::Imm(4096)]);
    b.expect_eq(0, 9);
    b.syscall(3, &[Arg::Reg(Reg::R12)]);
    b.syscall(211, &[Arg::Reg(Reg::R14), Arg::Imm(6), Arg::Imm(0), Arg::Imm(0), Arg::Imm(0)]);
    b.expect_eq(0, 11);
    b.exit(0);

    let elf = b.finish_elf();
    let (_, rc) = user::run_elf_bytes_and_wait("sc-p23-wt-mmap", &elf)
        .expect("P2-3 run sc-p23-wt-mmap");
    assert_eq!(
        rc, 0,
        "P2-3 /wt MAP_PRIVATE msync(0) + quota walls failed at step {}",
        rc
    );
    sched::reap_exited();

    let quota_denials_after = cap::audit_stats().quota_denials;
    assert_eq!(
        quota_denials_after,
        quota_denials_before + 2,
        "P2-3 both /wt SYS_MMAP_FILE quota walls (populate_private_page + alloc_anon_vma) must record MemQuotaDenied (+2)"
    );

    checkout::gc_drain();
    vfs::unlink(&format!("{}/data.rs", base_dir)).expect("P2-3 unlink data.rs");
    vfs::unlink(base_dir).expect("P2-3 unlink base_dir");
    checkout::clear_host_change_log_prefix(base_dir);
}

struct LeakBaseline {
    free_frames: usize,
    slab_frames: usize,
    slub_objects: usize,
    slub_large_pages: usize,
    cached_pages: usize,
    rd_frames: usize,
    acct_count: usize,
    cap_nodes: usize,
    wt_count: usize,
    mmap_inos: usize,
}

#[inline(never)]
fn sample_leak_baseline() -> LeakBaseline {
    let b = buddy::stats();
    let s = slub::snapshot();
    let pc = page_cache::stats();
    LeakBaseline {
        free_frames: b.free_frames,
        slab_frames: b.slab_frames,
        slub_objects: s.total_active_objects,
        slub_large_pages: s.large_active_pages,
        cached_pages: pc.cached_pages,
        rd_frames: block::ramdisk_overlay_frames(),
        acct_count: SandboxMemAccount::registered_count(),
        cap_nodes: cap::active_node_count(),
        wt_count: checkout::telemetry().active_checkouts,
        mmap_inos: fs::mounted_ext4().map_or(0, |e| e.active_mmap_inodes_count()),
    }
}

#[inline(never)]
pub fn run_slice_c_audit_regressions() {
    let _ = vfs::sync_all();
    checkout::gc_drain();
    // 预热并发任务槽位与回收路径，确保零泄漏基线不受调度器容器首次扩容影响
    {
        let w1 = sched::spawn("sc-warm-1", || sched::yield_now()).expect("sc-warm-1");
        let w2 = sched::spawn("sc-warm-2", || sched::yield_now()).expect("sc-warm-2");
        let w3 = sched::spawn("sc-warm-3", || sched::yield_now()).expect("sc-warm-3");
        sched::join(w1);
        sched::join(w2);
        sched::join(w3);
    }
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    SandboxMemAccount::drain_deferred_vm_refunds();

    let before = sample_leak_baseline();

    slice_c_test_p1_1_atomic_mmap_pin_and_rollback();
    slice_c_test_p1_2_deferred_ref_release_quota_sync();
    slice_c_test_r2_p1_1_stage1_tail_window();
    slice_c_test_r2_p1_1_stage2_tail_window();
    slice_c_test_r2_p1_1_smp_irq_disabled_spin_and_stress();
    slice_c_test_p2_1_zero_on_free_cow_and_wt_priv();
    slice_c_test_p2_2_template_2m_secondary_cow_resident_conservation();
    slice_c_test_p2_3_wt_mmap_quota_audit_and_msync();

    let _ = vfs::sync_all();
    checkout::gc_drain();
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    SandboxMemAccount::drain_deferred_vm_refunds();
    sched::sleep_ticks(1);
    sched::reap_exited();
    checkout::gc_drain();
    buddy::drain_deferred_refcount_releases();
    SandboxMemAccount::drain_deferred_vm_refunds();

    let after = sample_leak_baseline();

    assert_eq!(
        page_cache::mmap_pinned_pages(),
        0,
        "Slice C regressions leaked mmap_pinned_pages"
    );
    assert_eq!(
        after.mmap_inos,
        before.mmap_inos,
        "Slice C regressions leaked active_mmap_inodes"
    );
    assert_eq!(
        after.acct_count,
        before.acct_count,
        "Slice C regressions leaked SandboxMemAccount registrations"
    );
    assert_eq!(
        after.cap_nodes,
        before.cap_nodes,
        "Slice C regressions leaked CAP_TREE nodes"
    );
    assert_eq!(
        after.wt_count,
        before.wt_count,
        "Slice C regressions leaked active Checkouts"
    );

    let buddy_leaked = ((before.free_frames as isize) - (after.free_frames as isize))
        - ((after.cached_pages as isize) - (before.cached_pages as isize))
        - ((after.slab_frames as isize) - (before.slab_frames as isize))
        - ((after.rd_frames as isize) - (before.rd_frames as isize));
    assert_eq!(
        buddy_leaked, 0,
        "Slice C regressions leaked {} Buddy frames",
        buddy_leaked
    );
    assert_eq!(
        after.slub_objects, before.slub_objects,
        "Slice C regressions leaked SLUB objects ({} -> {})",
        before.slub_objects, after.slub_objects
    );
    assert_eq!(
        after.slub_large_pages, before.slub_large_pages,
        "Slice C regressions leaked SLUB large pages"
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Slice C MM/Mmap/Quota Regressions: P1-1(atomic-pin) + P1-2(deferred-quota) + P2-1(cow/wt-zof) + P2-2(tpl-resident) + P2-3(wt-audit/msync) ok (leaked=0)"
    );
}
