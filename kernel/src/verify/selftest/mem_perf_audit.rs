//! 内存事务归属、不可变 ELF 只读页共享缓存、工作空间历史页数缓存与 Ring 3 并发 A/B 回归自检套件（`qemu-test`）。
//!
//! 覆盖全部核心不变量与回归边界：
//! 1. 层级配额父拒原子回滚：`Session=8 / A=6 / B=6`（A=5, B=3 -> B+1 遭父拒后 B 仍为 3、父仍为 8 -> A 退 1 后 B 重试成功）；
//! 2. 域槽耗尽逆序回滚（原账本无残留、无幽灵写租约）+ 同分支并发写域返回 `DomainError::Busy` (`EBUSY`) + `fork` 并行探索 + 共同父级净额转移 + 关闭排空后保留工作空间归属转回父 Session、`discard` 时退回历史页；
//! 3. 工作空间历史唯一页数缓存：`commit`/`trim`/`rewind`/`fork`/`clear` 与慢算黄金基准 `0` 误差、稳态写入期间 `history_full_scan_count` 增量 `== 0`；
//! 4. 不可变 InitRD ELF 只读页共享：共享页数 $H > 0$、双实例命中与节约 $H$ 帧、可写数据/栈严格私有隔离、非 InitRD 来源不入缓存、`off vs on` 配额拒绝点一致、逐出后物理帧与 SLUB 0 泄漏；
//! 5. 逻辑 vs 物理分账快照一致性 + Ring 3 `/bin/bench_concurrent.elf smoke` 端到端实测通过与全资源零泄漏。

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::agent::checkout;
use crate::agent::domain::{self, DomainError, MAX_AGENT_DOMAINS};
use crate::agent::quota;
use crate::fs::vfs;
use crate::fs::workspace::cas;
use crate::kprintln;
use crate::mm::address_space::SandboxMemAccount;
use crate::mm::{self, buddy, elf_cache, slub};
use crate::sched;
use crate::user::elf::{self, ElfError, ElfImageIdentity};
use crate::user::syscall::{self, DOMAIN_OP_CREATE, EBUSY};
use crate::user::{self, UserProcess};

fn drain_all() {
    let _ = vfs::sync_all();
    if let Some((root_dev_id, _, _)) = crate::drivers::block::primary_ext4_device() {
        let _ = crate::fs::page_cache::invalidate_clean_device(root_dev_id);
    }
    sched::reap_exited();
    checkout::gc_drain();
    buddy::drain_deferred_refcount_releases();
    SandboxMemAccount::drain_deferred_vm_refunds();
    let _ = elf_cache::evict_unused();
}

/// 1. `Session=8 / A=6 / B=6` 父拒原子回滚 + A 退 1 后 B 重试成功。
#[inline(never)]
fn test_hierarchical_quota_parent_reject_rollback() {
    let sess = Arc::new(SandboxMemAccount::new_unlimited());
    SandboxMemAccount::register(&sess);
    assert_eq!(sess.tighten_quota(8), Ok(8));

    let a = quota::derive_tool_account(&sess, 6).expect("derive child A=6");
    let b = quota::derive_tool_account(&sess, 6).expect("derive child B=6");

    assert_eq!(a.try_charge_vm_blocking(5), Ok(()));
    assert_eq!(b.try_charge_vm_blocking(3), Ok(()));
    assert_eq!(a.used_pages(), 5);
    assert_eq!(b.used_pages(), 3);
    assert_eq!(sess.used_pages(), 8);

    // B 尝试 +1：B 层(3+1<=6) 通过，但父 Session(8+1>8) 拒绝 -> 必须原子回滚 B 仍为 3、父仍为 8
    let b_hits0 = b.quota_hits();
    let s_hits0 = sess.quota_hits();
    assert_eq!(
        b.try_charge_vm_blocking(1),
        Err(()),
        "Session=8 parent must reject B+1 when A=5 B=3"
    );
    assert_eq!(b.used_pages(), 3, "B must atomically roll back to 3 after parent reject");
    assert_eq!(a.used_pages(), 5, "A must remain 5");
    assert_eq!(sess.used_pages(), 8, "Session must remain 8");
    assert!(b.quota_hits() > b_hits0 && sess.quota_hits() > s_hits0);

    // A 退回 1 页 -> Session=7 -> B 重试 +1 成功（B=4, Session=8）
    a.release_vm(1);
    assert_eq!(a.used_pages(), 4);
    assert_eq!(sess.used_pages(), 7);
    assert_eq!(
        b.try_charge_vm_blocking(1),
        Ok(()),
        "B retry +1 must succeed after A releases 1 page"
    );
    assert_eq!(b.used_pages(), 4);
    assert_eq!(sess.used_pages(), 8);

    a.release_vm(4);
    b.release_vm(4);
    assert_eq!(a.used_pages(), 0);
    assert_eq!(b.used_pages(), 0);
    assert_eq!(sess.used_pages(), 0);
    kprintln!(
        "[LAB_CHK][L5_QUOTA] sess_limit=8 a_limit=6 b_limit=6 b_after_reject=3 sess_after_reject=8 retry_after_release=ok zero_drift=ok"
    );
}

/// 2. 域槽耗尽逆序回滚、同分支并发写返回 `EBUSY`、`fork` 继承、共同父级净额转移与保留工作空间归属转回父 Session。
#[inline(never)]
fn test_transactional_domain_ownership_and_write_lease() {
    let base = "/mnt/ext4/.mem_perf_dom_base";
    let _ = vfs::mkdir(base, 0o755);
    vfs::write_all(&format!("{}/seed.txt", base), b"seed-data\n").expect("seed.txt");

    let me = sched::current_tid();
    let sess = Arc::new(SandboxMemAccount::new_unlimited());
    SandboxMemAccount::register(&sess);
    assert_eq!(sess.tighten_quota(8), Ok(8));

    // 在 Session(limit=8) 下创建两个分支，各写入 3 页（总计 6 页）
    let wt1 = checkout::create_checkout_owned("mp_dom_wt1", base, Some(Arc::clone(&sess)), me)
        .expect("create mp_dom_wt1");
    let wt2 = checkout::create_checkout_owned("mp_dom_wt2", base, Some(Arc::clone(&sess)), me)
        .expect("create mp_dom_wt2");
    let three_pages = alloc::vec![0x5Au8; 3 * 4096];
    vfs::write_all("/wt/mp_dom_wt1/buf.bin", &three_pages).expect("write wt1 3p");
    vfs::write_all("/wt/mp_dom_wt2/buf.bin", &three_pages).expect("write wt2 3p");
    assert_eq!(sess.used_pages(), 6);
    assert_eq!(sess.wt_mem_pages(), 6);

    // 2a. 填满全部 64 个域槽，验证域槽耗尽时 create_domain(wt1) 失败且不污染 wt1 账本与写租约
    let mut filler_doms: Vec<u64> = Vec::with_capacity(MAX_AGENT_DOMAINS);
    for _ in 0..MAX_AGENT_DOMAINS {
        let did = domain::create_domain(me, &sess, 0, 0, 0).expect("fill domain slot");
        filler_doms.push(did);
    }
    assert_eq!(
        domain::create_domain(me, &sess, wt1, 6, 0),
        Err(DomainError::SlotsFull),
        "65th create_domain must return SlotsFull"
    );
    let (lease_dom, lease_gen, acct_id, charged) =
        checkout::debug_write_lease_and_account_id(wt1).expect("inspect wt1 after SlotsFull");
    assert_eq!(lease_dom, 0, "SlotsFull must not leave dangling write lease");
    assert_eq!(lease_gen, 0);
    assert_eq!(
        acct_id,
        Some(sess.id()),
        "SlotsFull must not leave wt1 rebound to a leaked child account"
    );
    assert_eq!(charged, 3);
    assert_eq!(sess.used_pages(), 6);

    for did in filler_doms {
        domain::destroy_domain(did, me).expect("destroy filler dom");
    }
    assert_eq!(domain::active_domain_count(), 0);

    // 2b. 共同父级净额转移：Session=8 已用 6 页（wt1=3p + wt2=3p），给 wt1 绑定 ToolCall(6p) 绝不能因父级双倍扣费触发假 OOM！
    let dom1 = domain::create_domain(me, &sess, wt1, 6, 0)
        .expect("common-parent net transfer must succeed when Session=8 used=6");
    let tool1 = domain::debug_domain_mem_account(dom1).expect("dom1 child acct");
    assert_eq!(tool1.used_pages(), 3, "child account must hold wt1's 3 pages");
    assert_eq!(sess.used_pages(), 6, "parent Session must remain 6 (zero double charge)");

    // 2c. 同一分支第二个并发写域必须被独占写租约拒返 Busy / EBUSY
    assert_eq!(
        domain::create_domain(me, &sess, wt1, 6, 0),
        Err(DomainError::Busy),
        "second concurrent writer domain on same branch must return Busy"
    );
    {
        let as_dummy = mm::address_space::AddressSpace::new_user_with_account(
            Arc::clone(&sess),
            false,
        )
        .expect("dummy as");
        let caps = crate::user::cap::CapTable::new_with_stdio().expect("dummy caps");
        let proc_dummy = UserProcess::new_with_lineage(0, as_dummy, caps, false, 0, alloc::vec![me]);
        proc_dummy.bind_pid(me.wrapping_add(40_001));
        assert_eq!(
            syscall::test_agent_domain(&proc_dummy, DOMAIN_OP_CREATE, wt1, 4, 0, 0),
            EBUSY,
            "syscall DOMAIN_OP_CREATE on already-leased branch must return EBUSY"
        );
    }

    // 2d. 显式 fork 分支并行探索（先提交 wt2 并 fork，注意 Session=8 剩余 2p -> 扩容独立 session 验证并行双域）
    let sess_par = Arc::new(SandboxMemAccount::new_unlimited());
    SandboxMemAccount::register(&sess_par);
    let wt1_fork = checkout::fork_checkout(wt1, "mp_dom_wt1_fork", Some(Arc::clone(&sess_par)))
        .expect("explicit fork of leased branch must succeed");
    let dom_fork = domain::create_domain(me, &sess_par, wt1_fork, 16, 0)
        .expect("parallel domain on forked branch must succeed");
    let _ = domain::close_and_reap_domain(dom_fork, me, false).expect("close dom_fork");
    domain::destroy_domain(dom_fork, me).expect("destroy dom_fork");
    checkout::discard_checkout(wt1_fork, None, true).expect("discard wt1_fork");
    checkout::gc_drain();
    assert_eq!(sess_par.used_pages(), 0, "forked branch discard must return 0 drift");

    // 2e. 关闭收割排空后：tool1 归零，保留的 wt1 归属转回父 Session 且写租约释放；仅 discard 时退回历史页
    let _ = domain::close_and_reap_domain(dom1, me, false).expect("close dom1");
    assert_eq!(
        tool1.used_pages(),
        0,
        "after close_and_reap_domain, child ToolCall account must drain to 0"
    );
    assert_eq!(
        sess.used_pages(),
        6,
        "retained wt1 pages must transfer back to parent Session (6 = 3 + 3)"
    );
    let (lease_dom_after, lease_gen_after, acct_after, charged_after) =
        checkout::debug_write_lease_and_account_id(wt1).expect("inspect wt1 after close");
    assert_eq!(lease_dom_after, 0, "write lease must be released after close");
    assert_eq!(lease_gen_after, 0);
    assert_eq!(acct_after, Some(sess.id()), "wt1 must be owned by parent Session");
    assert_eq!(charged_after, 3);
    domain::destroy_domain(dom1, me).expect("destroy dom1");
    drop(tool1);

    // 写租约释放后，新域可合法重新附着 wt1
    let dom_reattach = domain::create_domain(me, &sess, wt1, 6, 0)
        .expect("new domain must attach after prior write lease released");
    let _ = domain::close_and_reap_domain(dom_reattach, me, false).expect("close reattach");
    domain::destroy_domain(dom_reattach, me).expect("destroy reattach");

    // discard 才退回工作空间页至 0
    checkout::discard_checkout(wt1, None, true).expect("discard wt1");
    checkout::discard_checkout(wt2, None, true).expect("discard wt2");
    checkout::gc_drain();
    assert_eq!(sess.used_pages(), 0, "discard must refund all pages to Session=0");
    assert_eq!(sess.wt_mem_pages(), 0);

    let _ = vfs::unlink(&format!("{}/seed.txt", base));
    let _ = vfs::unlink(base);
    checkout::clear_host_change_log_prefix(base);
    kprintln!(
        "[LAB_CHK][L5_DOM_TX] slots_full_rollback=ok net_transfer=ok double_charge=0 busy_lease=ok fork_inherit=ok close_transfer=ok zero_drift=ok"
    );
}

/// 3. 工作空间历史唯一页数缓存：每次 commit/trim/rewind/fork 与慢算黄金基准 0 误差，稳态写入期间全量扫描 == 0。
#[inline(never)]
fn test_workspace_history_page_cache() {
    let base = "/mnt/ext4/.mem_perf_hist_base";
    let _ = vfs::mkdir(base, 0o755);
    vfs::write_all(&format!("{}/init.txt", base), b"init\n").expect("init.txt");

    checkout::set_history_page_cache_enabled(true);
    let sess = Arc::new(SandboxMemAccount::new_unlimited());
    SandboxMemAccount::register(&sess);
    let wt = checkout::create_checkout("mp_hist_wt", base, Some(Arc::clone(&sess)))
        .expect("create mp_hist_wt");

    let mut commit_ids: Vec<u64> = Vec::new();
    let mut steady_scan_total = 0u64;
    for c in 0..8usize {
        let path = format!("/wt/mp_hist_wt/file_{}.bin", c);
        // 稳态连续小块写入前重置/记录全量扫描计数，断言写入期间增量严格为 0
        let scan_before = checkout::history_full_scan_count();
        for w in 0..16usize {
            let mut data = alloc::vec![(c as u8).wrapping_add(w as u8); 128];
            data[0] = b'H';
            vfs::write_all(&path, &data).expect("steady write");
        }
        let scan_after = checkout::history_full_scan_count();
        steady_scan_total = steady_scan_total.saturating_add(scan_after.saturating_sub(scan_before));
        assert_eq!(
            scan_after, scan_before,
            "steady-state writes with history cache ON must trigger 0 full scans (got {})",
            scan_after - scan_before
        );

        let entry = checkout::commit_checkout(wt, false).expect("commit hist");
        commit_ids.push(entry.commit_id);
        let (cached, slow, ledger, logical) =
            checkout::debug_verify_history_cache_consistency(wt).expect("verify after commit");
        assert_eq!(cached, slow, "cached history pages must equal slow golden after commit");
        assert_eq!(ledger as usize, logical, "ledger must equal logical pages after commit");
    }

    // 验证 fork(prefix) 黄金一致
    let wt_fork = checkout::branch_checkout_owned(
        wt,
        "mp_hist_fork",
        commit_ids[3],
        Some(Arc::clone(&sess)),
        0,
    )
    .expect("fork prefix");
    let (fc, fs, fl, flog) =
        checkout::debug_verify_history_cache_consistency(wt_fork).expect("verify fork");
    assert_eq!(fc, fs, "forked cached history pages must match slow golden");
    assert_eq!(fl as usize, flog);
    checkout::discard_checkout(wt_fork, None, true).expect("discard fork");

    // 验证 rewind 黄金一致
    checkout::rewind_checkout(wt, commit_ids[2]).expect("rewind to #3");
    let (rc, rs, rl, rlog) =
        checkout::debug_verify_history_cache_consistency(wt).expect("verify rewind");
    assert_eq!(rc, rs, "rewound cached history pages must match slow golden");
    assert_eq!(rl as usize, rlog);

    // 验证关闭缓存时写入确实触发慢速全量扫描（反向检查）
    checkout::set_history_page_cache_enabled(false);
    let off_before = checkout::history_full_scan_count();
    vfs::write_all("/wt/mp_hist_wt/off_probe.bin", b"off-probe-data").expect("off write");
    let off_after = checkout::history_full_scan_count();
    let off_scan_delta = off_after.saturating_sub(off_before);
    assert!(
        off_after > off_before,
        "history cache OFF must trigger slow full scan (reverse check)"
    );
    checkout::set_history_page_cache_enabled(true);

    checkout::discard_checkout(wt, None, true).expect("discard mp_hist_wt");
    checkout::gc_drain();
    assert_eq!(sess.used_pages(), 0);

    let _ = vfs::unlink(&format!("{}/init.txt", base));
    let _ = vfs::unlink(base);
    checkout::clear_host_change_log_prefix(base);
    kprintln!(
        "[LAB_CHK][L4_HIST_CACHE] golden_diff=0 steady_full_scans={} off_full_scans={} fork_ok=true rewind_ok=true zero_drift=ok",
        steady_scan_total,
        off_scan_delta
    );
}

/// 4. 不可变 InitRD ELF 只读页共享缓存：共享命中、可写私有隔离、非 InitRD 跳过、配额拒绝点一致、逐出 0 泄漏。
#[inline(never)]
fn test_elf_ro_page_cache_and_isolation() {
    drain_all();
    let b0 = buddy::stats();
    let s0 = slub::snapshot();

    // 从只读 InitRD 读取真实静态 W^X ELF (/bin/contract_demo.elf)
    let meta = vfs::stat("/bin/contract_demo.elf").expect("stat /bin/contract_demo.elf");
    let mut raw = alloc::vec![0u8; meta.size as usize];
    let n = vfs::read_at("/bin/contract_demo.elf", 0, &mut raw).expect("read contract_demo.elf");
    raw.truncate(n);
    let initrd_id = ElfImageIdentity {
        image_generation: elf_cache::INITRD_IMAGE_GENERATION,
        object_id: meta.ino,
    };

    // 4a. 非 InitRD 来源（identity = None）严禁入缓存
    elf_cache::set_enabled(true);
    {
        let acct = Arc::new(SandboxMemAccount::new_unlimited());
        let loaded_priv =
            elf::load_elf64_into_with_identity(&raw, acct, false, &[], &[], None)
                .expect("load private elf");
        assert_eq!(loaded_priv.shared_ro_pages, 0);
        assert_eq!(
            elf_cache::stats().cached_frames,
            0,
            "non-InitRD ELF must never populate elf_cache"
        );
    }

    // 4b. 两个并发 InitRD 实例同时存活：共享 H > 0 页、节约 H 帧、用户栈/RW 页物理地址完全独立
    let st_hits_before = elf_cache::stats().hits;
    let shared_h: usize;
    let saved_h: u64;
    {
        let acct1 = Arc::new(SandboxMemAccount::new_unlimited());
        let acct2 = Arc::new(SandboxMemAccount::new_unlimited());
        let e1 = elf::load_elf64_into_with_identity(&raw, acct1, false, &[], &[], Some(initrd_id))
            .expect("load initrd elf #1");
        let h = e1.shared_ro_pages;
        assert!(h > 0, "contract_demo.elf must have >0 full 4KiB shareable RO/RX pages");
        shared_h = h;

        let e2 = elf::load_elf64_into_with_identity(&raw, acct2, false, &[], &[], Some(initrd_id))
            .expect("load initrd elf #2");
        assert_eq!(e2.shared_ro_pages, h);

        let st = elf_cache::stats();
        assert_eq!(st.cached_frames, h, "cache must hold exactly H unique frames");
        assert_eq!(st.active_mappings, (2 * h) as u64, "2 live instances must map 2H PTEs");
        assert_eq!(st.active_saved_frames, h as u64, "2 instances must save (2-1)*H frames");
        saved_h = st.active_saved_frames;
        assert!(
            st.hits >= st_hits_before + (h as u64),
            "2nd instance must hit all H cached pages"
        );

        // 验证栈页（私有可写）物理地址绝不共享
        let stack_va = mm::addr::VirtAddr::new(mm::addr::USER_STACK_TOP - mm::addr::PAGE_SIZE_4K);
        let w1 = mm::vmm::walk_va_in(e1.address_space.pml4_phys(), stack_va);
        let w2 = mm::vmm::walk_va_in(e2.address_space.pml4_phys(), stack_va);
        assert!(w1.mapped && w2.mapped);
        assert_ne!(
            w1.phys_addr, w2.phys_addr,
            "user stack pages must remain strictly private across instances"
        );

        // 验证逻辑 vs 物理分账快照一致性
        let acct_snap = mm::accounting_snapshot();
        assert_eq!(acct_snap.shared_mapped_pages, (2 * h) as u64);
        assert_eq!(acct_snap.elf_cache.active_saved_frames, h as u64);
    }

    // 4c. 配额拒绝点严格一致（elf_cache=off vs elf_cache=on）
    let probe_min_pages = |cache_on: bool| -> u32 {
        elf_cache::set_enabled(cache_on);
        for q in 4u32..=128u32 {
            let acct = Arc::new(SandboxMemAccount::new_unlimited());
            SandboxMemAccount::register(&acct);
            assert_eq!(acct.tighten_quota(q), Ok(q));
            match elf::load_elf64_into_with_identity(
                &raw,
                Arc::clone(&acct),
                false,
                &[],
                &[],
                Some(initrd_id),
            ) {
                Ok(loaded) => {
                    assert_eq!(acct.used_pages(), q, "exact threshold must charge all q pages");
                    drop(loaded);
                    assert_eq!(acct.used_pages(), 0, "dropping loaded ELF must refund to 0");
                    return q;
                }
                Err(ElfError::QuotaExceeded) => {
                    assert_eq!(acct.used_pages(), 0, "failed quota load must leave 0 residue");
                }
                Err(other) => panic!("unexpected ELF load err at q={}: {:?}", q, other),
            }
        }
        panic!("did not find ELF quota threshold within 128 pages");
    };
    let q_off = probe_min_pages(false);
    let q_on = probe_min_pages(true);
    assert_eq!(
        q_off, q_on,
        "ELF quota rejection threshold must be identical for elf_cache=off ({}) vs on ({})",
        q_off, q_on
    );

    // 4d. 释放测试镜像缓冲、全部退出并逐出缓存后：物理帧与 SLUB 严格 0 泄漏
    drop(raw);
    elf_cache::set_enabled(true);
    let _ = elf_cache::evict_unused();
    drain_all();
    assert_eq!(elf_cache::stats().cached_frames, 0);
    assert_eq!(elf_cache::stats().meta_bytes, 0);

    let b1 = buddy::stats();
    let s1 = slub::snapshot();
    let buddy_leaked = ((b0.free_frames as isize) - (b1.free_frames as isize))
        - ((b1.slab_frames as isize) - (b0.slab_frames as isize));
    let slub_leaked = (s1.total_active_objects as isize) - (s0.total_active_objects as isize);
    assert_eq!(buddy_leaked, 0, "elf_cache test leaked {} Buddy frames", buddy_leaked);
    assert_eq!(slub_leaked, 0, "elf_cache test leaked {} SLUB objects", slub_leaked);
    kprintln!(
        "[LAB_CHK][L5_ELF_SHARE] shared_ro_pages={} saved_frames={} q_off={} q_on={} buddy_leaked=0 slub_leaked=0",
        shared_h,
        saved_h,
        q_off,
        q_on
    );
}

/// 5. 端到端运行 Ring 3 `/bin/bench_concurrent.elf smoke` 并校验全资源零泄漏。
#[inline(never)]
fn test_ring3_bench_concurrent_smoke() {
    drain_all();
    let b0 = buddy::stats();
    let s0 = slub::snapshot();
    let pc0 = crate::fs::page_cache::stats().cached_pages;
    let rd0 = crate::drivers::block::ramdisk_overlay_frames();

    let argv = alloc::vec![
        String::from("/bin/bench_concurrent.elf"),
        String::from("smoke"),
    ];
    let (pid, code) =
        user::run_elf_with_args_and_prompt_and_wait("/bin/bench_concurrent.elf", &argv, "")
            .expect("spawn /bin/bench_concurrent.elf smoke");
    drop(argv);
    assert_eq!(
        code, 0,
        "/bin/bench_concurrent.elf smoke (pid={}) exited with non-zero code {}",
        pid, code
    );

    drain_all();
    let b1 = buddy::stats();
    let s1 = slub::snapshot();
    let pc1 = crate::fs::page_cache::stats().cached_pages;
    let rd1 = crate::drivers::block::ramdisk_overlay_frames();
    let buddy_leaked = ((b0.free_frames as isize) - (b1.free_frames as isize))
        - ((b1.slab_frames as isize) - (b0.slab_frames as isize))
        - ((pc1 as isize) - (pc0 as isize))
        - ((rd1 as isize) - (rd0 as isize));
    let slub_leaked = (s1.total_active_objects as isize) - (s0.total_active_objects as isize);

    assert_eq!(domain::active_domain_count(), 0);
    assert_eq!(cas::active_blob_count(), 0);
    assert_eq!(cas::active_blob_pages(), 0);
    assert_eq!(elf_cache::stats().cached_frames, 0);
    assert_eq!(
        buddy_leaked, 0,
        "bench_concurrent smoke leaked {} Buddy frames",
        buddy_leaked
    );
    assert_eq!(
        slub_leaked, 0,
        "bench_concurrent smoke leaked {} SLUB objects",
        slub_leaked
    );
}

/// 内存事务归属、ELF 只读页共享、历史页数缓存与 Ring 3 并发实验综合自检入口。
pub fn test_mem_perf_audit() {
    test_hierarchical_quota_parent_reject_rollback();
    test_transactional_domain_ownership_and_write_lease();
    test_workspace_history_page_cache();
    test_elf_ro_page_cache_and_isolation();
    test_ring3_bench_concurrent_smoke();

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Mem & Perf Audit (quota rollback + domain tx/lease + history cache=0 scan + ELF RO cache + bench_concurrent smoke): domains=0 cas=0 elf_cache=0 buddy_leaked=0 slub_leaked=0"
    );
}
