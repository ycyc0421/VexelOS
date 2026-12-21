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

use crate::agent::checkout;
use crate::arch::smp;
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
use super::slice_c_r2_audit::{
    pin_mmap_pt_anchor, slice_c_test_r2_p1_1_smp_irq_disabled_spin_and_stress,
    slice_c_test_r2_p1_1_stage1_tail_window, slice_c_test_r2_p1_1_stage2_tail_window,
};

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
        // quota=2 with 1 pinned PT anchor page => exact 1-page tight headroom while keeping PT resident.
        acct.tighten_quota(2).expect("P1-2 tighten quota=2");
        let mut user_as =
            AddressSpace::new_user_with_account(Arc::clone(&acct), false).expect("P1-2 user_as");
        let anchor_va = pin_mmap_pt_anchor(&mut user_as, &acct);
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

        // 次轮 #PF：彻底排空栈底 charged_pa 并退还 1 页配额后，按需缺页成功映射（容忍 4 核瞬态 BUDDY 争用 Retry）
        buddy::drain_deferred_refcount_releases();
        SandboxMemAccount::drain_deferred_vm_refunds();
        let mut second_retries = 0u32;
        let second_pf = loop {
            match user_as
                .try_handle_user_page_fault(va, 0x6)
                .expect("P1-2 second #PF")
            {
                UserPfOutcome::Retry if second_retries < 10_000 => {
                    second_retries += 1;
                    smp::poll_pending_tlb_shootdown();
                    core::hint::spin_loop();
                }
                other => break other,
            }
        };
        assert_eq!(second_pf, UserPfOutcome::DemandPaged);
        assert_eq!(acct.quota_hits(), 0);
        assert_eq!(acct.used_pages(), 2);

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
        user_as
            .munmap_range(anchor_va, PAGE_SIZE_4K)
            .expect("P1-2 unmap anchor");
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
    // Use WT_DISCARD_SYNC_FREE (2) so checkout pages are released synchronously without
    // leaving an async wt-trash-gc cross-core race window on 4-core SMP.
    b.syscall(211, &[Arg::Reg(Reg::R14), Arg::Imm(6), Arg::Imm(2), Arg::Imm(0), Arg::Imm(0)]);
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
fn quiesce_slice_c_subsystems() {
    let _ = vfs::sync_all();
    for _ in 0..2 {
        checkout::gc_drain();
        sched::reap_exited();
        buddy::drain_deferred_refcount_releases();
        SandboxMemAccount::drain_deferred_vm_refunds();
        sched::sleep_ticks(1);
    }
    checkout::gc_drain();
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    SandboxMemAccount::drain_deferred_vm_refunds();
}

#[inline(never)]
pub fn run_slice_c_audit_regressions() {
    let _ = vfs::sync_all();
    checkout::gc_drain();
    // 预热全在线核任务槽位、跨核回收路径与 Checkout 同步创建/销毁路径，确保零泄漏基线不受冷路径首次扩容影响
    {
        let online = smp::online_cpu_count().max(1);
        let mut tids = Vec::with_capacity(online + 3);
        for cpu in 0..online {
            if let Ok(t) = sched::spawn_on_cpu("sc-warm-cpu", cpu, || sched::yield_now()) {
                tids.push(t);
            }
        }
        for name in ["sc-warm-1", "sc-warm-2", "sc-warm-3"] {
            tids.push(sched::spawn(name, || sched::yield_now()).expect(name));
        }
        for t in tids {
            sched::join(t);
        }
        if let Ok(wt_id) = checkout::create_checkout("sc_warm_wt", "/mnt/ext4/var", None) {
            let _ = checkout::discard_checkout(wt_id, None, true);
        }
    }
    quiesce_slice_c_subsystems();

    let before = sample_leak_baseline();

    slice_c_test_p1_1_atomic_mmap_pin_and_rollback();
    slice_c_test_p1_2_deferred_ref_release_quota_sync();
    slice_c_test_r2_p1_1_stage1_tail_window();
    slice_c_test_r2_p1_1_stage2_tail_window();
    slice_c_test_r2_p1_1_smp_irq_disabled_spin_and_stress();
    slice_c_test_p2_1_zero_on_free_cow_and_wt_priv();
    slice_c_test_p2_2_template_2m_secondary_cow_resident_conservation();
    slice_c_test_p2_3_wt_mmap_quota_audit_and_msync();

    quiesce_slice_c_subsystems();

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

    let slub_large_delta = (after.slub_large_pages as isize) - (before.slub_large_pages as isize);
    let buddy_leaked = ((before.free_frames as isize) - (after.free_frames as isize))
        - ((after.cached_pages as isize) - (before.cached_pages as isize))
        - ((after.slab_frames as isize) - (before.slab_frames as isize))
        - ((after.rd_frames as isize) - (before.rd_frames as isize))
        - slub_large_delta;
    assert_eq!(
        buddy_leaked, 0,
        "Slice C regressions leaked {} Buddy frames (free {}->{}, pc {}->{}, slab {}->{}, rd {}->{}, slub_large {}->{})",
        buddy_leaked,
        before.free_frames,
        after.free_frames,
        before.cached_pages,
        after.cached_pages,
        before.slab_frames,
        after.slab_frames,
        before.rd_frames,
        after.rd_frames,
        before.slub_large_pages,
        after.slub_large_pages
    );
    assert_eq!(
        after.slub_objects, before.slub_objects,
        "Slice C regressions leaked SLUB objects ({} -> {})",
        before.slub_objects, after.slub_objects
    );
    assert_eq!(
        after.slub_large_pages, before.slub_large_pages,
        "Slice C regressions leaked SLUB large pages ({} -> {})",
        before.slub_large_pages, after.slub_large_pages
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Slice C MM/Mmap/Quota Regressions: P1-1(atomic-pin) + P1-2(deferred-quota) + P2-1(cow/wt-zof) + P2-2(tpl-resident) + P2-3(wt-audit/msync) ok (leaked=0)"
    );
}
