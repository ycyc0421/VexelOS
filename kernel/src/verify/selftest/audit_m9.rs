//! M9a / M9b 全量审计加固回归自检。

use crate::kprintln;
use crate::mm::addr::{PAGE_SIZE_4K, VirtAddr};
use crate::mm::buddy;
use crate::mm::slub;
use crate::mm::vma::VmaFlags;
use crate::mm::vmm::{self, PageFlags};
use crate::sched;

/// M9a 全量审计加固回归自检：覆盖 P0-2 (`PML4[480]` `AGENT_B2_VA` 钉扎)、P1-4 (`fork()`+父退出共享配额保持与零泄漏)、
/// P1-6 (Checkout 单调配额绑定与 `fork` 冻结层计费)、P1-9 (`CAP_TREE` 路径压缩防死链耗尽与级联吊销保留) 与 P2-4 (`ZERO_ON_FREE` 幂等)。
#[cfg(feature = "qemu-test")]
#[inline(never)]
pub fn test_m9a_audit_regressions() {
    use alloc::sync::Arc;
    use crate::agent::checkout;
    use crate::fs::vfs;
    use crate::mm::addr::{AGENT_B2_VA, KERNEL_VMALLOC_BASE};
    use crate::mm::address_space::{AddressSpace, SandboxMemAccount};
    use crate::user::cap::{self, CapError, CapRights};

    checkout::gc_drain();
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();

    let b_before = buddy::stats();
    let s_before = slub::snapshot();

    // 1. P0-2: 验证 AGENT_B2_VA 位于启动钉扎的高半核动态槽（x86_64 PML4[480] / RV64 Sv39 L2[496]），
    //    映射/解映射后高半核页目录绝不被摘除或泄漏
    {
        #[cfg(target_arch = "x86_64")]
        assert_eq!(
            VirtAddr::new(AGENT_B2_VA).pml4_index(),
            VirtAddr::new(KERNEL_VMALLOC_BASE).pml4_index(),
            "AGENT_B2_VA must reside in pinned PML4[480]"
        );
        #[cfg(target_arch = "riscv64")]
        assert_eq!(
            VirtAddr::new(AGENT_B2_VA).pdpt_index(),
            VirtAddr::new(KERNEL_VMALLOC_BASE).pdpt_index(),
            "AGENT_B2_VA must reside in pinned Sv39 L2[496]"
        );
        let pml4_entry_before = vmm::walk_va(VirtAddr::new(AGENT_B2_VA)).pml4_entry;
        assert_ne!(
            pml4_entry_before & PageFlags::PRESENT.bits(),
            0,
            "PML4[480] must be pre-allocated and PRESENT"
        );
        let frame = buddy::alloc_frame_zeroed().expect("M9a alloc frame for AGENT_B2_VA");
        vmm::map_4k(
            VirtAddr::new(AGENT_B2_VA),
            frame,
            PageFlags::PRESENT | PageFlags::NO_EXECUTE,
        )
        .expect("M9a map_4k AGENT_B2_VA");
        let unmapped = vmm::unmap_4k(VirtAddr::new(AGENT_B2_VA)).expect("M9a unmap_4k AGENT_B2_VA");
        assert_eq!(unmapped, frame);
        buddy::free_frame(frame);
        let pml4_entry_after = vmm::walk_va(VirtAddr::new(AGENT_B2_VA)).pml4_entry;
        assert_eq!(
            pml4_entry_after, pml4_entry_before,
            "PML4[480] shared higher-half PDPT must never be unlinked on unmap"
        );
    }

    // 2. P1-4 + P3-3: fork() + 父进程退出共享硬配额不归零，且子进程退出后精确归零释放
    {
        let acct = Arc::new(SandboxMemAccount::new_unlimited());
        assert_eq!(acct.tighten_quota(4), Ok(4));
        let mut parent_as = AddressSpace::new_user_with_account(Arc::clone(&acct), false)
            .expect("M9a parent AddressSpace");
        let base_va = parent_as
            .alloc_anon_vma(4 * PAGE_SIZE_4K, VmaFlags::READ | VmaFlags::WRITE, "m9a.q")
            .expect("M9a parent alloc_anon_vma");
        for i in 0..4u64 {
            let _ = parent_as
                .resolve_user_page_for_uaccess(base_va + i * PAGE_SIZE_4K, true)
                .expect("M9a demand page");
        }
        assert_eq!(acct.used_pages(), 4);
        assert_eq!(acct.vm_pages(), 4);

        let mut child_as = parent_as.clone_cow().expect("M9a clone_cow");
        drop(parent_as);
        assert_eq!(
            acct.used_pages(),
            4,
            "parent exit must NOT release shared VM quota while child still holds frames"
        );
        assert_eq!(acct.vm_pages(), 4);

        let hits_before = acct.quota_hits();
        assert!(
            child_as
                .alloc_anon_vma(PAGE_SIZE_4K, VmaFlags::READ | VmaFlags::WRITE, "m9a.over")
                .is_err(),
            "child must be blocked by preserved shared quota after parent exit"
        );
        assert!(
            acct.quota_hits() > hits_before,
            "alloc_anon_vma quota rejection must increment account.quota_hits"
        );
        drop(child_as);
        assert_eq!(acct.used_pages(), 0, "shared VM quota must return to 0 after last holder exits");
        assert_eq!(acct.vm_pages(), 0);
    }

    // 3. P1-9: CAP_TREE 路径压缩复用（64 次链式 derive+close 不累积死中间节点，且祖先 revoke 仍级联吊销后代）
    {
        let nodes_before = cap::active_node_count();
        let root = cap::create_root_token(CapRights::ALL).expect("M9a cap root");
        let mut cur = root;
        for _ in 0..64 {
            let (next, _) = cap::derive_token(cur, CapRights::READ | CapRights::DERIVE)
                .expect("M9a cap derive chain");
            if cur != root {
                cap::release_token(cur);
            }
            cur = next;
        }
        assert_eq!(
            cap::active_node_count(),
            nodes_before + 2,
            "CAP_TREE path compression must eliminate dead intermediate nodes (only root + live leaf remain)"
        );
        let (revoked_cnt, _) = cap::revoke_token(root).expect("M9a cap revoke root");
        assert_eq!(revoked_cnt, 2, "cascade revoke must still reach compressed descendant");
        assert_eq!(
            cap::check_rights(cur, CapRights::READ).unwrap_err().0,
            CapError::Revoked
        );
        cap::release_token(cur);
        cap::release_token(root);
        assert_eq!(cap::active_node_count(), nodes_before, "CAP_TREE must leak 0 nodes");
    }

    // 4. P1-6: bind_account 禁止用无配额账本覆写有限配额 Checkout，支持共享冻结层同/跨账本重绑，且 fork_checkout_owned 对冻结层计费并校验上限
    {
        let strict_acct = Arc::new(SandboxMemAccount::new_unlimited());
        assert_eq!(strict_acct.tighten_quota(4), Ok(4));
        let loose_acct = Arc::new(SandboxMemAccount::new_unlimited());
        let tiny_acct = Arc::new(SandboxMemAccount::new_unlimited());
        assert_eq!(tiny_acct.tighten_quota(1), Ok(1));

        let wt_id = checkout::create_checkout("m9a_q_src", "/etc", Some(Arc::clone(&strict_acct)))
            .expect("M9a create checkout");
        let two_pages = alloc::vec![0x5Au8; 2 * (PAGE_SIZE_4K as usize)];
        vfs::write_all("/wt/m9a_q_src/blob.bin", &two_pages).expect("M9a write 2 pages");
        assert_eq!(strict_acct.wt_mem_pages(), 2);

        // 拒绝用无配额账本冲淡有限配额 Checkout
        assert_eq!(
            checkout::bind_account(wt_id, Arc::clone(&loose_acct)),
            Err(checkout::CheckoutError::AccessDenied),
            "bind_account must refuse loosening finite-quota Checkout to unlimited account"
        );
        // 新账本配额不足 (1 < 2) 时拒绝 fork_checkout_owned 继承冻结层
        assert_eq!(
            checkout::fork_checkout_owned(wt_id, "m9a_q_over", Some(Arc::clone(&tiny_acct)), 0),
            Err(checkout::CheckoutError::QuotaExceeded),
            "fork_checkout_owned must reject when inherited frozen layers exceed target quota"
        );
        // 充足账本 fork_checkout_owned 精确扣费 + 共享冻结层同账本幂等重绑 + 跨账本迁移零漂移
        let ok_acct = Arc::new(SandboxMemAccount::new_unlimited());
        assert_eq!(ok_acct.tighten_quota(4), Ok(4));
        let fk_id = checkout::fork_checkout_owned(wt_id, "m9a_q_ok", Some(Arc::clone(&ok_acct)), 0)
            .expect("M9a fork_checkout_owned within quota");
        assert_eq!(ok_acct.wt_mem_pages(), 2);
        checkout::bind_account(fk_id, Arc::clone(&ok_acct))
            .expect("M9a idempotent re-bind shared frozen layers");
        assert_eq!(ok_acct.wt_mem_pages(), 2);
        let alt_acct = Arc::new(SandboxMemAccount::new_unlimited());
        assert_eq!(alt_acct.tighten_quota(3), Ok(3));
        checkout::bind_account(fk_id, Arc::clone(&alt_acct))
            .expect("M9a cross-account re-bind shared frozen layers");
        assert_eq!(ok_acct.wt_mem_pages(), 0);
        assert_eq!(alt_acct.wt_mem_pages(), 2);
        checkout::discard_checkout(fk_id, None, true).expect("M9a discard fork");
        checkout::discard_checkout(wt_id, None, true).expect("M9a discard src");
        checkout::gc_drain();
        assert_eq!(ok_acct.wt_mem_pages(), 0);
        assert_eq!(alt_acct.wt_mem_pages(), 0);
        assert_eq!(strict_acct.wt_mem_pages(), 0);
    }

    // 6. M9c [Astra P1-7]: EXIT_TABLE 3-state Reserved/Exited 原子预留生命周期与零槽位泄漏回归校验
    {
        use crate::user;
        let free_before = user::debug_exit_table_free_slots();
        let (res_before, ex_before) = user::debug_exit_table_counts();

        // (a) Drop 守卫在 fork 失败时自动回滚 Reserved 槽位
        {
            let guard = user::reserve_exit_slot(7777, true)
                .expect("M9c reserve_exit_slot for rollback test");
            assert_eq!(user::debug_exit_table_free_slots(), free_before - 1);
            assert_eq!(user::debug_exit_table_counts(), (res_before + 1, ex_before));
            drop(guard);
        }
        assert_eq!(
            user::debug_exit_table_free_slots(),
            free_before,
            "ExitSlotReservation::drop must release uncommitted Reserved slot"
        );
        assert_eq!(user::debug_exit_table_counts(), (res_before, ex_before));

        // (b) bind_and_commit -> waitpid 绝不提前匹配 Reserved -> record 就地转为 Exited -> consume 归还 Empty
        let guard = user::reserve_exit_slot(7777, true)
            .expect("M9c reserve_exit_slot for lifecycle test");
        guard.bind_and_commit(8888, 7777);
        assert_eq!(
            user::debug_exit_table_peek(7777, Some(8888)),
            None,
            "waitpid peek must NEVER match a Reserved slot"
        );
        assert_eq!(
            user::debug_exit_table_peek(7777, None),
            None,
            "wildcard waitpid peek must NEVER match a Reserved slot"
        );
        user::debug_exit_table_record(8888, 7777, 42);
        assert_eq!(
            user::debug_exit_table_free_slots(),
            free_before - 1,
            "Reserved -> Exited transition must reuse reserved slot in-place"
        );
        assert_eq!(user::debug_exit_table_counts(), (res_before, ex_before + 1));
        assert_eq!(user::debug_exit_table_peek(7777, Some(8888)), Some((8888, 42)));
        assert!(user::debug_exit_table_consume(7777, 8888));
        assert_eq!(user::debug_exit_table_free_slots(), free_before);
        assert_eq!(user::debug_exit_table_counts(), (res_before, ex_before));

        // (c) 父退出 reap_children_of 同时回收 Exited 与已孤儿化 Reserved；孤儿退出 release_orphaned_slot 零泄漏
        let g1 = user::reserve_exit_slot(7777, true).expect("M9c reserve child 1");
        g1.bind_and_commit(8889, 7777);
        let g2 = user::reserve_exit_slot(7777, true).expect("M9c reserve child 2");
        g2.bind_and_commit(8890, 7777);
        user::debug_exit_table_record(8890, 7777, 7);
        user::debug_exit_table_reap_children(7777);
        assert_eq!(
            user::debug_exit_table_free_slots(),
            free_before,
            "reap_children_of must release both Exited and orphaned Reserved slots"
        );
        let g3 = user::reserve_exit_slot(7778, true).expect("M9c reserve orphan child");
        g3.bind_and_commit(8891, 7778);
        user::debug_exit_table_release_orphaned(8891);
        assert_eq!(
            user::debug_exit_table_free_slots(),
            free_before,
            "release_orphaned_slot must leave 0 leaked EXIT_TABLE slots"
        );
        assert_eq!(user::debug_exit_table_counts(), (res_before, ex_before));
    }

    // 7. M9c [Astra P1-6]: 单锁原子 tighten_quota_and_bind_account 失败不遗留半收紧状态，成功同步收紧并迁移记账
    {
        let atomic_acc = Arc::new(SandboxMemAccount::new_unlimited());
        let wt_id = checkout::create_checkout("m9c_atomic_q", "/etc", None)
            .expect("M9c create checkout");
        let two_pages = alloc::vec![0x3Cu8; 2 * (PAGE_SIZE_4K as usize)];
        vfs::write_all("/wt/m9c_atomic_q/blob.bin", &two_pages).expect("M9c write 2 pages");
        checkout::snap_checkout(wt_id).expect("M9c snap checkout");

        assert_eq!(
            checkout::tighten_quota_and_bind_account(wt_id, Arc::clone(&atomic_acc), 1),
            Err(checkout::CheckoutError::QuotaExceeded),
            "tighten_quota_and_bind_account must reject when wt pages exceed new_limit"
        );
        assert_eq!(
            atomic_acc.quota_pages(),
            None,
            "failed tighten_quota_and_bind_account must NOT leave account half-tightened"
        );
        assert_eq!(atomic_acc.wt_mem_pages(), 0);
        assert_eq!(atomic_acc.used_pages(), 0);

        assert_eq!(
            checkout::tighten_quota_and_bind_account(wt_id, Arc::clone(&atomic_acc), 4),
            Ok(4),
            "tighten_quota_and_bind_account within quota must atomically tighten and charge"
        );
        assert_eq!(atomic_acc.quota_pages(), Some(4));
        assert_eq!(atomic_acc.wt_mem_pages(), 2);
        assert_eq!(atomic_acc.used_pages(), 2);

        checkout::discard_checkout(wt_id, None, true).expect("M9c discard atomic checkout");
        checkout::gc_drain();
        assert_eq!(atomic_acc.wt_mem_pages(), 0);
        assert_eq!(atomic_acc.used_pages(), 0);
    }

    // 8. M9c [Carbon P2-New-1]: 跨账本 PG_VM_QUOTA_CHARGED 帧归零释放精准回冲原归属账本（零漂移 + 零注册表泄漏）
    {
        let reg_before = SandboxMemAccount::registered_count();
        let parent_acc = Arc::new(SandboxMemAccount::new_unlimited());
        let mut parent_as = AddressSpace::new_user_with_account(Arc::clone(&parent_acc), false)
            .expect("M9c cross-acct parent AddressSpace");
        let base_va = parent_as
            .alloc_anon_vma(2 * PAGE_SIZE_4K, VmaFlags::READ | VmaFlags::WRITE, "m9c.xacct")
            .expect("M9c cross-acct alloc_anon_vma");
        let _ = parent_as
            .resolve_user_page_for_uaccess(base_va, true)
            .expect("M9c touch page 0");
        let _ = parent_as
            .resolve_user_page_for_uaccess(base_va + PAGE_SIZE_4K, true)
            .expect("M9c touch page 1");
        assert_eq!(parent_acc.vm_pages(), 2);
        assert_eq!(parent_acc.used_pages(), 2);

        // 无限配额父进程 fork() 派生独立 account_id 的子地址空间
        let child_as = parent_as.clone_cow().expect("M9c cross-acct clone_cow");
        assert_ne!(child_as.mem_account().id(), parent_acc.id());

        // 父进程写入页 0 触发 CoW（父得新帧 +1，原页 0 仅剩子进程持有 refcount=1）
        let _ = parent_as
            .resolve_user_page_for_uaccess(base_va, true)
            .expect("M9c parent CoW page 0");
        assert_eq!(parent_acc.vm_pages(), 3);

        // 子进程退出销毁时，原页 0 (tagged parent_acc.id()) refcount 1->0 必须跨账本归还给 parent_acc！
        drop(child_as);
        assert_eq!(
            parent_acc.vm_pages(),
            2,
            "child exit releasing parent-tagged CoW frame must credit parent vm_pages back"
        );
        assert_eq!(parent_acc.used_pages(), 2);

        drop(parent_as);
        assert_eq!(parent_acc.vm_pages(), 0);
        assert_eq!(parent_acc.used_pages(), 0);
        drop(parent_acc);
        assert_eq!(
            SandboxMemAccount::registered_count(),
            reg_before,
            "ACCOUNT_REGISTRY must leak 0 entries after AddressSpace/SandboxMemAccount drop"
        );
    }

    checkout::gc_drain();
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    let b_after = buddy::stats();
    let s_after = slub::snapshot();
    let buddy_leaked = ((b_before.free_frames as isize) - (b_after.free_frames as isize))
        - ((b_after.slab_frames as isize) - (b_before.slab_frames as isize));
    assert_eq!(
        buddy_leaked, 0,
        "M9a regressions leaked {} Buddy frames",
        buddy_leaked
    );
    assert_eq!(
        s_after.total_active_objects, s_before.total_active_objects,
        "M9a regressions leaked SLUB objects ({} -> {})",
        s_before.total_active_objects, s_after.total_active_objects
    );
    assert_eq!(
        s_after.large_active_pages, s_before.large_active_pages,
        "M9a regressions leaked SLUB large pages"
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m M9a Audit Regressions: PML4[480] AGENT_B2_VA + fork-parent-exit quota + CAP_TREE path compression + ZERO_ON_FREE idempotency + Checkout quota monotonicity ok (leaked=0)"
    );
}

/// 仅限 `qemu-test`：M9b 全量审计 Part 2 确定性零泄漏回归自检（覆盖 Checkout P0-5/P0-6/P1-10/P1-11/P1-12/P1-13/P1-15/P2-7、VFS P2-8 与 ext4 P1-18/P1-19）。
#[cfg(feature = "qemu-test")]
#[inline(never)]
pub fn test_m9b_audit_regressions() {
    use crate::drivers::block;
    use crate::agent::checkout;
    use crate::fs::{self, page_cache, vfs};
    use crate::mm::address_space::AddressSpace;
    use crate::user::UserProcess;
    use crate::user::cap::CapTable;

    checkout::gc_drain();
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    let b_before = buddy::stats();
    let s_before = slub::snapshot();
    let pc_before = page_cache::stats();
    let rd_before = block::ramdisk_overlay_frames();

    let base = "/mnt/ext4/.m9b_reg_base";
    let _ = vfs::mkdir(base, 0o755);
    let _ = vfs::mkdir(&alloc::format!("{}/src", base), 0o755);
    let _ = vfs::mkdir(&alloc::format!("{}/d1", base), 0o755);
    let _ = vfs::mkdir(&alloc::format!("{}/d2", base), 0o755);
    let _ = vfs::mkdir(&alloc::format!("{}/cache", base), 0o755);
    let _ = vfs::write_all(&alloc::format!("{}/src/main.rs", base), b"fn main() {}\n");
    let _ = vfs::write_all(&alloc::format!("{}/d1/a.txt", base), b"from-d1\n");
    let _ = vfs::write_all(&alloc::format!("{}/d2/old.txt", base), b"old-d2\n");
    let _ = vfs::write_all(&alloc::format!("{}/cache/item.o", base), b"obj-v1\n");
    let _ = vfs::write_all(&alloc::format!("{}/plain.txt", base), b"regular-file\n");

    // 1. P2-8: VFS 常规文件带尾斜杠 unlink 必须报 NotDir（不误删），statfs 不存在路径报 NotFound
    assert_eq!(
        vfs::unlink(&alloc::format!("{}/plain.txt/", base)),
        Err(vfs::VfsError::NotDir),
        "vfs::unlink on regular file with trailing slash must return NotDir"
    );
    assert!(
        vfs::stat(&alloc::format!("{}/plain.txt", base)).is_ok(),
        "plain.txt must remain intact after trailing-slash unlink rejection"
    );
    assert!(
        matches!(
            vfs::statfs("/mnt/ext4/.m9b_nonexistent_path_xyz"),
            Err(vfs::VfsError::NotFound)
        ),
        "vfs::statfs on nonexistent path must return NotFound"
    );

    // 2. P0-5 + P0-6: opaque 父目录 + O(1) 子目录重定向（Upper 与 snap 后 Frozen 双验证）+ Base 目录重命名覆盖 Whiteout
    {
        let wt1 = checkout::create_checkout("m9b_wt1", base, None).expect("create m9b_wt1");
        vfs::mkdir("/wt/m9b_wt1/newdir", 0o755).expect("mkdir opaque newdir");
        checkout::rename_in_checkout(wt1, "src", "newdir/src", false)
            .expect("rename Base dir src into opaque newdir/src");

        // Upper 层可见性与 readdir 校验
        let st = vfs::stat("/wt/m9b_wt1/newdir/src/main.rs")
            .expect("P0-5: redirected child under opaque parent must be visible in upper");
        assert_eq!(st.file_type, vfs::FileType::File);
        let dir_list = vfs::readdir("/wt/m9b_wt1/newdir/src")
            .expect("P0-5: readdir on redirected child under opaque parent must succeed");
        assert!(
            dir_list.iter().any(|e| e.name == "main.rs"),
            "P0-5: readdir must include main.rs"
        );

        // snap() 进入 frozen_layers 后仍可见
        checkout::snap_checkout(wt1).expect("snap m9b_wt1");
        let st_frozen = vfs::stat("/wt/m9b_wt1/newdir/src/main.rs")
            .expect("P0-5: redirected child under opaque parent must remain visible after snap()");
        assert_eq!(st_frozen.file_type, vfs::FileType::File);
        let dir_list_frozen = vfs::readdir("/wt/m9b_wt1/newdir/src")
            .expect("P0-5: readdir after snap() must succeed");
        assert!(
            dir_list_frozen.iter().any(|e| e.name == "main.rs"),
            "P0-5: readdir after snap() must include main.rs"
        );

        // P0-6: 删除 d2 留下 Whiteout 后将 Base 目录 d1 重命名到 d2，目录树绝不能消失
        checkout::unlink_in_checkout(wt1, "d2/old.txt", false).expect("unlink d2/old.txt");
        checkout::unlink_in_checkout(wt1, "d2", false).expect("unlink d2 -> Whiteout");
        checkout::rename_in_checkout(wt1, "d1", "d2", false)
            .expect("P0-6: rename Base dir d1 onto Whiteout d2");
        let d2_meta = vfs::stat("/wt/m9b_wt1/d2").expect("P0-6: d2 must exist as Dir");
        assert_eq!(d2_meta.file_type, vfs::FileType::Dir);
        let d2_child = vfs::stat("/wt/m9b_wt1/d2/a.txt").expect("P0-6: d2/a.txt must exist");
        assert_eq!(d2_child.file_type, vfs::FileType::File);
        assert!(
            vfs::stat("/wt/m9b_wt1/d1").is_err(),
            "P0-6: old path d1 must be gone"
        );

        checkout::discard_checkout(wt1, None, true).expect("discard m9b_wt1");
    }

    // 3. P1-12 + P1-13 + P1-10 + P1-11 + P1-15 + P2-7
    {
        let wt2 = checkout::create_checkout_owned("m9b_wt2", base, None, 4242)
            .expect("create m9b_wt2");

        // P1-10: 禁止跨 PathClass 目录重命名（Cache -> Source）
        assert_eq!(
            checkout::rename_in_checkout(wt2, "cache", "exposed_cache", true),
            Err(checkout::CheckoutError::AccessDenied),
            "P1-10: cross-PathClass directory rename (Cache -> Source) must be rejected"
        );
        assert_eq!(
            checkout::rename_in_checkout(wt2, "cache", "exposed_cache", false),
            Err(checkout::CheckoutError::AccessDenied),
            "P1-10: cross-PathClass directory rename must be rejected even outside cap_mode"
        );

        // P1-11: WorktreeFs 跨进程属主/绑定鉴权校验
        let outsider = UserProcess::new_with_lineage_and_net(
            0,
            AddressSpace::new_user().expect("outsider aspace"),
            CapTable::new_with_stdio().expect("outsider caps"),
            false,
            0,
            None,
            alloc::vec::Vec::new(),
        );
        outsider.bind_pid(9999);
        assert_eq!(
            checkout::debug_verify_worktree_auth(wt2, &outsider),
            Err(vfs::VfsError::PermissionDenied),
            "P1-11: unrelated Ring 3 process must be denied WorktreeFs access"
        );
        let owner_proc = UserProcess::new_with_lineage_and_net(
            0,
            AddressSpace::new_user().expect("owner aspace"),
            CapTable::new_with_stdio().expect("owner caps"),
            false,
            0,
            None,
            alloc::vec::Vec::new(),
        );
        owner_proc.bind_pid(4242);
        assert!(
            checkout::debug_verify_worktree_auth(wt2, &owner_proc).is_ok(),
            "P1-11: owner Ring 3 process must be authorized for WorktreeFs access"
        );

        // P1-15: WT_OP_FENCE_BUMP 必须校验路径严格落在该 Checkout 的 base_root 内
        assert_eq!(
            checkout::bump_fence_for_checkout_path(wt2, "/mnt"),
            Err(checkout::CheckoutError::AccessDenied),
            "P1-15: fence bump outside Checkout base_root must be denied"
        );
        assert!(
            checkout::bump_fence_for_checkout_path(wt2, &alloc::format!("{}/cache/item.o", base))
                .is_ok(),
            "P1-15: fence bump strictly inside Checkout base_root must succeed"
        );

        // P1-12: 删除基线目录 d1 后创建同名常规文件 d1，旧子文件 d1/a.txt 绝不幽灵复活
        checkout::unlink_in_checkout(wt2, "d1/a.txt", false).expect("unlink d1/a.txt");
        checkout::unlink_in_checkout(wt2, "d1", false).expect("unlink d1");
        vfs::create("/wt/m9b_wt2/d1", 0o644).expect("create regular file d1");
        assert!(
            vfs::stat("/wt/m9b_wt2/d1/a.txt").is_err(),
            "P1-12: regular file d1 must block lower-layer descendant d1/a.txt"
        );
        assert!(
            checkout::rename_in_checkout(wt2, "d1/a.txt", "stolen.txt", false).is_err(),
            "P1-12: renaming blocked descendant under regular file must fail"
        );

        // P2-7: 用同名目录替换基线常规文件 plain.txt 时，diff 必须发出 Delete("plain.txt")
        checkout::unlink_in_checkout(wt2, "plain.txt", false).expect("unlink plain.txt");
        vfs::mkdir("/wt/m9b_wt2/plain.txt", 0o755).expect("mkdir plain.txt");
        vfs::create("/wt/m9b_wt2/plain.txt/inner.rs", 0o644).expect("create plain.txt/inner.rs");
        let (diffs, _) = checkout::diff_checkout(wt2).expect("diff m9b_wt2");
        assert!(
            diffs.iter().any(|(t, p)| *t == 'D' && p == "d1/a.txt"),
            "P1-12: diff must report D d1/a.txt"
        );
        assert!(
            diffs.iter().any(|(t, p)| *t == 'D' && p == "plain.txt"),
            "P2-7: diff must report D plain.txt when replaced by directory"
        );
        assert!(
            diffs.iter().any(|(t, p)| *t == 'A' && p == "plain.txt/inner.rs"),
            "P2-7: diff must report A plain.txt/inner.rs"
        );

        // P1-13: fork_checkout_owned 必须继承 next_synth_id，子 Checkout 新建文件绝不与冻结层碰撞 synth_id
        let parent_meta = vfs::create("/wt/m9b_wt2/p_new.txt", 0o644).expect("create p_new.txt");
        let (_, _, _, p_synth_val) = checkout::decode_file_id(parent_meta.ino);
        let fk = checkout::fork_checkout_owned(wt2, "m9b_wt2_fork", None, 4242)
            .expect("fork m9b_wt2");
        let child_meta =
            vfs::create("/wt/m9b_wt2_fork/c_new.txt", 0o644).expect("create c_new.txt");
        let (_, _, _, c_synth_val) = checkout::decode_file_id(child_meta.ino);
        assert_ne!(
            p_synth_val, c_synth_val,
            "P1-13: forked Checkout must inherit next_synth_id and never collide with frozen synth_id"
        );

        checkout::discard_checkout(fk, None, true).expect("discard m9b_wt2_fork");
        checkout::discard_checkout(wt2, None, true).expect("discard m9b_wt2");
    }

    // 4. P1-18 + P1-19: ext4 EXT4_INCOMPAT_RECOVER 重放清零 + Pass 1 容忍撕裂 Descriptor 尾部
    if let Some(ext4) = fs::mounted_ext4() {
        ext4.run_m9b_jbd2_regression_test()
            .expect("P1-18/P1-19: ext4 RECOVER clear + torn descriptor tail recovery");
    }

    // 清理临时 ext4 基线目录与变更日志
    let _ = vfs::unlink(&alloc::format!("{}/src/main.rs", base));
    let _ = vfs::unlink(&alloc::format!("{}/src", base));
    let _ = vfs::unlink(&alloc::format!("{}/d1/a.txt", base));
    let _ = vfs::unlink(&alloc::format!("{}/d1", base));
    let _ = vfs::unlink(&alloc::format!("{}/d2/old.txt", base));
    let _ = vfs::unlink(&alloc::format!("{}/d2", base));
    let _ = vfs::unlink(&alloc::format!("{}/cache/item.o", base));
    let _ = vfs::unlink(&alloc::format!("{}/cache", base));
    let _ = vfs::unlink(&alloc::format!("{}/plain.txt", base));
    let _ = vfs::unlink(base);
    checkout::clear_host_change_log_prefix(base);
    let _ = vfs::sync_all();

    checkout::gc_drain();
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    let b_after = buddy::stats();
    let s_after = slub::snapshot();
    let pc_after = page_cache::stats();
    let rd_after = block::ramdisk_overlay_frames();
    let buddy_leaked = ((b_before.free_frames as isize) - (b_after.free_frames as isize))
        - ((pc_after.cached_pages as isize) - (pc_before.cached_pages as isize))
        - ((b_after.slab_frames as isize) - (b_before.slab_frames as isize))
        - ((rd_after as isize) - (rd_before as isize));
    assert_eq!(
        buddy_leaked, 0,
        "M9b regressions leaked {} Buddy frames",
        buddy_leaked
    );
    assert_eq!(
        s_after.total_active_objects, s_before.total_active_objects,
        "M9b regressions leaked SLUB objects ({} -> {})",
        s_before.total_active_objects, s_after.total_active_objects
    );
    assert_eq!(
        s_after.large_active_pages, s_before.large_active_pages,
        "M9b regressions leaked SLUB large pages"
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m M9b Audit Regressions: opaque+redirect + rename-over-whiteout + file-non-resurrection + fork-synth-id + cross-PathClass + WorktreeFs-auth + ext4-RECOVER/torn-desc ok (leaked=0)"
    );
}

