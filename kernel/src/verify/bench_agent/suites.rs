//! M7 AI-Native `bench-agent` (B1–B4) 定量压测套件。

use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::arch::{self, cpu, pit};
use crate::agent::checkout::{self, PathClass};
use crate::fs::page_cache;
use crate::fs::vfs;
use crate::mm::addr::{AGENT_B2_VA, PAGE_SIZE_4K, PhysAddr, VirtAddr};
use crate::mm::address_space::{self, SandboxMemAccount};
use crate::mm::buddy::{self, KERNEL_BUDDY_HEADROOM_FRAMES};
use crate::mm::vmm::{self, PageFlags};
use crate::sched;
use crate::sched::task::{AgentRole, SpawnConfig};
use crate::sched::trace::SchedPolicy;
use crate::sync::{RtMutex, Semaphore};
use crate::user::cap::{self, CapRights};

use super::{
    CapTokenGuard, CheckoutCleanupGuard, Ext4TreeGuard, Mapped2mGuard, Mapped4kGuard,
    Template2mGuard, remove_ext4_tree, stats_med_p95_avg,
};

// ============================================================================
// 旗舰量化压测套件：`bench-agent` (B1 – B4)
// ============================================================================

#[derive(Clone, Copy, Debug)]
pub struct AgentB1Report {
    pub rounds: usize,
    pub copy_create_med: u64,
    pub copy_edit_med: u64,
    pub copy_snapfork_med: u64,
    pub copy_discard_med: u64,
    pub copy_disk_writes: u64,
    pub src_copy_create_med: u64,
    pub src_copy_disk_writes: u64,
    pub wt_create_med: u64,
    pub wt_edit_med: u64,
    pub wt_snapfork_med: u64,
    pub wt_discard_med: u64,
    pub wt_apply_med: u64,
    pub wt_apply_disk_writes: u64,
    pub wt_gc_drain_med: u64,
    pub wt_mem_pages: usize,
    pub wt_disk_writes: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct AgentB2Report {
    pub rounds: usize,
    pub scan_4k_med: u64,
    pub scan_4k_p95: u64,
    pub scan_2m_med: u64,
    pub scan_2m_p95: u64,
    pub split_cow_data_kib: u64,
    pub full_copy_kib: u64,
    pub quota_blocked: bool,
    pub cow_2m_splits_delta: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct AgentB3Report {
    pub samples: usize,
    pub rr_sync_med: u64,
    pub rr_sync_p95: u64,
    pub rr_sync_avg: u64,
    pub rr_sync_ops: u64,
    pub eevdf_sync_med: u64,
    pub eevdf_sync_p95: u64,
    pub eevdf_sync_avg: u64,
    pub eevdf_sync_ops: u64,
    pub eevdf_pip_sync_med: u64,
    pub eevdf_pip_sync_p95: u64,
    pub eevdf_pip_sync_avg: u64,
    pub eevdf_pip_sync_ops: u64,
    pub eevdf_pip_sync_inherits: u64,
    pub eevdf_async_med: u64,
    pub eevdf_async_p95: u64,
    pub eevdf_async_avg: u64,
    pub eevdf_async_ops: u64,
    pub eevdf_pip_inherits: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct AgentB4Report {
    pub rounds: usize,
    pub direct_lookup_med: u64,
    pub direct_lookup_p95: u64,
    pub fenced_lookup_med: u64,
    pub fenced_lookup_p95: u64,
    pub cap_secret_check_med: u64,
    pub plain_free_med: u64,
    pub zero_on_free_med: u64,
    pub zero_on_free_p95: u64,
}

/// B1: 传统全量拷贝 (Copy-All, 12 文件/40 KiB) vs 仅拷贝源码对照 (Source-Only, 4 文件/8 KiB)
///     vs VexelOS 内核原生 Checkout (瞬态试错 0 落盘 + 单文件 `wt_apply` JBD2 WAL 落盘 + `gc_drain` 后台回收)。
#[inline(never)]
pub(super) fn run_b1_worktree_efficiency() -> Result<AgentB1Report, &'static str> {
    const ROUNDS: usize = 3;
    const SRC_FILES: usize = 4;
    const CACHE_FILES: usize = 8;

    let base = "/mnt/ext4/.b1_base";
    let copy_dir = "/mnt/ext4/.b1_copy";
    let fork_dir = "/mnt/ext4/.b1_fork";
    let src_copy_dir = "/mnt/ext4/.b1_srccopy";
    remove_ext4_tree(base);
    remove_ext4_tree(copy_dir);
    remove_ext4_tree(fork_dir);
    remove_ext4_tree(src_copy_dir);

    // 构造真实基线：4 个 2 KiB Source 文件 (8 KiB) + 8 个 4 KiB Cache 构建产物 (32 KiB)
    let _base_guard = Ext4TreeGuard(base);
    let _copy_guard = Ext4TreeGuard(copy_dir);
    let _fork_guard = Ext4TreeGuard(fork_dir);
    let _src_copy_guard = Ext4TreeGuard(src_copy_dir);

    vfs::mkdir(base, 0o755).map_err(|_| "B1 mkdir base")?;
    vfs::mkdir(&format!("{}/src", base), 0o755).map_err(|_| "B1 mkdir src")?;
    vfs::mkdir(&format!("{}/cache", base), 0o755).map_err(|_| "B1 mkdir cache")?;

    let src_blob = alloc::vec![b'S'; 2048];
    let cache_blob = alloc::vec![b'C'; 4096];
    for i in 0..SRC_FILES {
        vfs::write_all(&format!("{}/src/mod_{}.rs", base, i), &src_blob)
            .map_err(|_| "B1 seed src")?;
    }
    for i in 0..CACHE_FILES {
        vfs::write_all(&format!("{}/cache/obj_{}.o", base, i), &cache_blob)
            .map_err(|_| "B1 seed cache")?;
    }
    let _ = vfs::sync_all();

    let mut copy_create = [0u64; ROUNDS];
    let mut copy_edit = [0u64; ROUNDS];
    let mut copy_snapfork = [0u64; ROUNDS];
    let mut copy_discard = [0u64; ROUNDS];
    let mut copy_disk_writes = 0u64;

    let mut src_copy_create = [0u64; ROUNDS];
    let mut src_copy_disk_writes = 0u64;

    let mut wt_create = [0u64; ROUNDS];
    let mut wt_edit = [0u64; ROUNDS];
    let mut wt_snapfork = [0u64; ROUNDS];
    let mut wt_discard = [0u64; ROUNDS];
    let mut wt_apply = [0u64; ROUNDS];
    let mut wt_apply_disk_writes = 0u64;
    let mut wt_gc_drain = [0u64; ROUNDS];
    let mut wt_mem_pages = 0usize;
    let mut wt_disk_writes = 0u64;

    let patch_bytes = b"// B1 single-file source edit inside isolated workspace\n";

    for r in 0..ROUNDS {
        // --- Baseline A: 传统全量拷贝工作区 (4 Source + 8 Cache = 40 KiB, ext4 JBD2 WAL) ---
        let wb0 = page_cache::stats().writebacks;
        let t0 = cpu::rdtsc_start();
        vfs::mkdir(copy_dir, 0o755).map_err(|_| "B1 copy mkdir")?;
        vfs::mkdir(&format!("{}/src", copy_dir), 0o755).map_err(|_| "B1 copy mkdir src")?;
        vfs::mkdir(&format!("{}/cache", copy_dir), 0o755).map_err(|_| "B1 copy mkdir cache")?;
        for i in 0..SRC_FILES {
            let data = vfs::read_to_vec(&format!("{}/src/mod_{}.rs", base, i))
                .map_err(|_| "B1 copy read src")?;
            vfs::write_all(&format!("{}/src/mod_{}.rs", copy_dir, i), &data)
                .map_err(|_| "B1 copy write src")?;
        }
        for i in 0..CACHE_FILES {
            let data = vfs::read_to_vec(&format!("{}/cache/obj_{}.o", base, i))
                .map_err(|_| "B1 copy read cache")?;
            vfs::write_all(&format!("{}/cache/obj_{}.o", copy_dir, i), &data)
                .map_err(|_| "B1 copy write cache")?;
        }
        copy_create[r] = cpu::rdtsc_end().saturating_sub(t0);

        let t1 = cpu::rdtsc_start();
        vfs::write_all(&format!("{}/src/mod_0.rs", copy_dir), patch_bytes)
            .map_err(|_| "B1 copy edit")?;
        copy_edit[r] = cpu::rdtsc_end().saturating_sub(t1);

        let t2 = cpu::rdtsc_start();
        vfs::mkdir(fork_dir, 0o755).map_err(|_| "B1 fork mkdir")?;
        vfs::mkdir(&format!("{}/src", fork_dir), 0o755).map_err(|_| "B1 fork mkdir src")?;
        vfs::mkdir(&format!("{}/cache", fork_dir), 0o755).map_err(|_| "B1 fork mkdir cache")?;
        for i in 0..SRC_FILES {
            let data = vfs::read_to_vec(&format!("{}/src/mod_{}.rs", copy_dir, i))
                .map_err(|_| "B1 fork read src")?;
            vfs::write_all(&format!("{}/src/mod_{}.rs", fork_dir, i), &data)
                .map_err(|_| "B1 fork write src")?;
        }
        for i in 0..CACHE_FILES {
            let data = vfs::read_to_vec(&format!("{}/cache/obj_{}.o", copy_dir, i))
                .map_err(|_| "B1 fork read cache")?;
            vfs::write_all(&format!("{}/cache/obj_{}.o", fork_dir, i), &data)
                .map_err(|_| "B1 fork write cache")?;
        }
        copy_snapfork[r] = cpu::rdtsc_end().saturating_sub(t2);
        let _ = vfs::sync_all();
        let wb1 = page_cache::stats().writebacks;
        if r == 0 {
            copy_disk_writes = wb1.saturating_sub(wb0);
        }

        let t3 = cpu::rdtsc_start();
        remove_ext4_tree(fork_dir);
        remove_ext4_tree(copy_dir);
        copy_discard[r] = cpu::rdtsc_end().saturating_sub(t3);

        // --- Baseline B: 仅拷贝 Source 中间对照 (4 Source = 8 KiB，跳过 Cache，真实 ext4 JBD2 WAL) ---
        let _ = vfs::sync_all();
        let swb0 = page_cache::stats().writebacks;
        let ts0 = cpu::rdtsc_start();
        vfs::mkdir(src_copy_dir, 0o755).map_err(|_| "B1 src_copy mkdir")?;
        vfs::mkdir(&format!("{}/src", src_copy_dir), 0o755).map_err(|_| "B1 src_copy mkdir src")?;
        for i in 0..SRC_FILES {
            let data = vfs::read_to_vec(&format!("{}/src/mod_{}.rs", base, i))
                .map_err(|_| "B1 src_copy read")?;
            vfs::write_all(&format!("{}/src/mod_{}.rs", src_copy_dir, i), &data)
                .map_err(|_| "B1 src_copy write")?;
        }
        src_copy_create[r] = cpu::rdtsc_end().saturating_sub(ts0);
        let _ = vfs::sync_all();
        let swb1 = page_cache::stats().writebacks;
        if r == 0 {
            src_copy_disk_writes = swb1.saturating_sub(swb0);
        }
        remove_ext4_tree(src_copy_dir);

        // --- VexelOS 内核原生 Checkout (瞬态试错零落盘 + O(1) snap/fork + 异步 trash + gc_drain 实测) ---
        let _ = vfs::sync_all();
        let w_wb0 = page_cache::stats().writebacks;

        let wt_name = format!("b1_wt_{}", r);
        let wt_fork_name = format!("b1_fk_{}", r);

        let t4 = cpu::rdtsc_start();
        let wt_id =
            checkout::create_checkout(&wt_name, base, None).map_err(|_| "B1 wt create")?;
        wt_create[r] = cpu::rdtsc_end().saturating_sub(t4);
        let mut wt_guard = CheckoutCleanupGuard(Some(wt_id));

        let t5 = cpu::rdtsc_start();
        vfs::write_all(&format!("/wt/{}/src/mod_0.rs", wt_name), patch_bytes)
            .map_err(|_| "B1 wt edit")?;
        wt_edit[r] = cpu::rdtsc_end().saturating_sub(t5);
        if r == 0 {
            wt_mem_pages = checkout::stat_checkout(wt_id)
                .map(|s| s.mem_pages as usize)
                .unwrap_or(0);
        }

        let t6 = cpu::rdtsc_start();
        let _ = checkout::snap_checkout(wt_id).map_err(|_| "B1 wt snap")?;
        let fk_id =
            checkout::fork_checkout(wt_id, &wt_fork_name, None).map_err(|_| "B1 wt fork")?;
        wt_snapfork[r] = cpu::rdtsc_end().saturating_sub(t6);
        let mut fk_guard = CheckoutCleanupGuard(Some(fk_id));

        let w_wb1 = page_cache::stats().writebacks;
        if r == 0 {
            wt_disk_writes = w_wb1.saturating_sub(w_wb0);
        }

        // 单独测量单文件 wt_apply（真实经 ext4 JBD2 WAL 落盘 1 变更文件并校验指纹）
        let ap_wb0 = page_cache::stats().writebacks;
        let ta0 = cpu::rdtsc_start();
        let applied = checkout::apply_checkout(wt_id).map_err(|_| "B1 wt apply")?;
        wt_apply[r] = cpu::rdtsc_end().saturating_sub(ta0);
        if applied != 1 {
            return Err("B1 wt_apply expected 1 file");
        }
        let ap_wb1 = page_cache::stats().writebacks;
        if r == 0 {
            wt_apply_disk_writes = ap_wb1.saturating_sub(ap_wb0);
        }
        // 恢复主树基线文件供下一轮对照
        vfs::write_all(&format!("{}/src/mod_0.rs", base), &src_blob)
            .map_err(|_| "B1 restore mod_0")?;
        let _ = vfs::sync_all();

        let t7 = cpu::rdtsc_start();
        let fk_raw = fk_guard.disarm().unwrap_or(fk_id);
        let wt_raw = wt_guard.disarm().unwrap_or(wt_id);
        checkout::discard_checkout(fk_raw, None, false).map_err(|_| "B1 wt discard fork")?;
        checkout::discard_checkout(wt_raw, None, false).map_err(|_| "B1 wt discard")?;
        wt_discard[r] = cpu::rdtsc_end().saturating_sub(t7);

        // 显式测量后台 gc_drain 回收耗时，透明披露异步释放成本
        let t8 = cpu::rdtsc_start();
        checkout::gc_drain();
        wt_gc_drain[r] = cpu::rdtsc_end().saturating_sub(t8);
    }

    remove_ext4_tree(base);
    let _ = vfs::sync_all();

    Ok(AgentB1Report {
        rounds: ROUNDS,
        copy_create_med: stats_med_p95_avg(&mut copy_create).0,
        copy_edit_med: stats_med_p95_avg(&mut copy_edit).0,
        copy_snapfork_med: stats_med_p95_avg(&mut copy_snapfork).0,
        copy_discard_med: stats_med_p95_avg(&mut copy_discard).0,
        copy_disk_writes,
        src_copy_create_med: stats_med_p95_avg(&mut src_copy_create).0,
        src_copy_disk_writes,
        wt_create_med: stats_med_p95_avg(&mut wt_create).0,
        wt_edit_med: stats_med_p95_avg(&mut wt_edit).0,
        wt_snapfork_med: stats_med_p95_avg(&mut wt_snapfork).0,
        wt_discard_med: stats_med_p95_avg(&mut wt_discard).0,
        wt_apply_med: stats_med_p95_avg(&mut wt_apply).0,
        wt_apply_disk_writes,
        wt_gc_drain_med: stats_med_p95_avg(&mut wt_gc_drain).0,
        wt_mem_pages,
        wt_disk_writes,
    })
}

/// B2: 2M 共享只读模板（真正奇偶交替 4K RO vs 2M RO 指针追逐）+ 实测物理页增量对比（2M->4K 裂变 vs 真实 2M 私有拷贝）+ 配额防爆验证。
#[inline(never)]
pub(super) fn run_b2_template_and_quota() -> Result<AgentB2Report, &'static str> {
    const ROUNDS: usize = 9;
    const PAGES: usize = 512;

    let base_pa = buddy::alloc_2m_template_frames().ok_or("B2 alloc 2M template failed")?;
    let _base_guard = Template2mGuard(Some(base_pa));
    // 构造伪随机跨页指针追逐环（每页首 8 字节存下一页索引，强迫 TLB 逐页翻译，消除硬件预取器作弊）
    unsafe {
        let base_ptr = base_pa.as_mut_ptr::<u8>();
        for i in 0..PAGES {
            let next = (i * 73 + 17) % PAGES;
            let off = i * (PAGE_SIZE_4K as usize);
            (base_ptr.add(off) as *mut u64).write(next as u64);
        }
    }

    let ro_flags = PageFlags::PRESENT | PageFlags::NO_EXECUTE;
    let mut cyc_4k = [0u64; ROUNDS];
    let mut cyc_2m = [0u64; ROUNDS];

    let measure_4k = || -> Result<u64, &'static str> {
        let mut map_guard = Mapped4kGuard {
            base_va: AGENT_B2_VA,
            mapped: 0,
        };
        for i in 0..PAGES {
            let va = VirtAddr::new(AGENT_B2_VA + (i as u64) * PAGE_SIZE_4K);
            let pa = PhysAddr::new(base_pa.as_u64() + (i as u64) * PAGE_SIZE_4K);
            vmm::map_4k(va, pa, ro_flags).map_err(|_| "B2 map_4k failed")?;
            map_guard.mapped = i + 1;
        }
        vmm::flush_tlb_current();

        arch::cli();
        let t0 = cpu::rdtsc_start();
        let mut idx = 0usize;
        let mut acc = 0u64;
        for _ in 0..PAGES {
            let p = (AGENT_B2_VA + (idx as u64) * PAGE_SIZE_4K) as *const u64;
            idx = unsafe { p.read_volatile() as usize };
            acc = acc.wrapping_add(idx as u64);
        }
        let elapsed = cpu::rdtsc_end().saturating_sub(t0);
        arch::sti();
        core::hint::black_box(acc);

        map_guard.mapped = 0;
        for i in 0..PAGES {
            let va = VirtAddr::new(AGENT_B2_VA + (i as u64) * PAGE_SIZE_4K);
            let _ = vmm::unmap_4k(va).map_err(|_| "B2 unmap_4k failed")?;
        }
        Ok(elapsed)
    };

    let measure_2m = || -> Result<u64, &'static str> {
        vmm::map_2m(VirtAddr::new(AGENT_B2_VA), base_pa, ro_flags)
            .map_err(|_| "B2 map_2m failed")?;
        let mut map_guard = Mapped2mGuard {
            base_va: AGENT_B2_VA,
            active: true,
        };
        vmm::flush_tlb_current();

        arch::cli();
        let t1 = cpu::rdtsc_start();
        let mut idx2 = 0usize;
        let mut acc2 = 0u64;
        for _ in 0..PAGES {
            let p = (AGENT_B2_VA + (idx2 as u64) * PAGE_SIZE_4K) as *const u64;
            idx2 = unsafe { p.read_volatile() as usize };
            acc2 = acc2.wrapping_add(idx2 as u64);
        }
        let elapsed = cpu::rdtsc_end().saturating_sub(t1);
        arch::sti();
        core::hint::black_box(acc2);

        map_guard.active = false;
        let _ = vmm::unmap_2m(VirtAddr::new(AGENT_B2_VA)).map_err(|_| "B2 unmap_2m failed")?;
        Ok(elapsed)
    };

    // 严格按 (r & 1) 奇偶轮交替执行 4K->2M 与 2M->4K 指针追逐，与 Suite 1 保持同口径消除热身偏差
    for r in 0..ROUNDS {
        if (r & 1) == 0 {
            cyc_4k[r] = measure_4k()?;
            cyc_2m[r] = measure_2m()?;
        } else {
            cyc_2m[r] = measure_2m()?;
            cyc_4k[r] = measure_4k()?;
        }
    }

    // 3. 实测 2M->4K 在线裂变单页写入物理数据页增量（经真实 SandboxMemAccount 前后差值验证 == 1 页 / 4 KiB）
    let splits_before = vmm::cow_2m_split_count();
    let cow_acc = Arc::new(SandboxMemAccount::new_unlimited());
    let mut user_as = address_space::AddressSpace::new_user_with_account(Arc::clone(&cow_acc), false)
        .map_err(|_| "B2 new_user")?;
    let tpl_va = user_as
        .map_shared_2m_template(base_pa, true)
        .map_err(|_| "B2 map_shared_2m_template")?;
    let vm_pages_before = cow_acc.vm_pages();
    let target_va = tpl_va + 3 * PAGE_SIZE_4K;
    let cow_pa = user_as
        .resolve_user_page_for_uaccess(target_va, true)
        .map_err(|_| "B2 2M->4K CoW resolve failed")?;
    let vm_pages_after = cow_acc.vm_pages();
    let orig_page3_pa = base_pa.as_u64() + 3 * PAGE_SIZE_4K;
    if cow_pa.as_u64() == orig_page3_pa {
        return Err("B2 2M->4K CoW did not privatize faulting 4K page");
    }
    let split_cow_pages = vm_pages_after.saturating_sub(vm_pages_before) as u64;
    let split_cow_data_kib = split_cow_pages * 4;
    let splits_after = vmm::cow_2m_split_count();
    let cow_2m_splits_delta = splits_after.saturating_sub(splits_before);
    drop(user_as);

    // 3b. 真实 2M 私有拷贝对照组（通过 Buddy 前后真实 free_frames 差值实测 == 512 页 / 2048 KiB，零硬编码常量）
    let free_before_full = buddy::stats().free_frames;
    let full_copy_pa = buddy::alloc_2m_template_frames().ok_or("B2 full 2M copy alloc failed")?;
    let _full_guard = Template2mGuard(Some(full_copy_pa));
    unsafe {
        core::ptr::copy_nonoverlapping(
            base_pa.as_mut_ptr::<u8>() as *const u8,
            full_copy_pa.as_mut_ptr::<u8>(),
            PAGES * (PAGE_SIZE_4K as usize),
        );
    }
    let free_after_full = buddy::stats().free_frames;
    let full_copy_pages = free_before_full.saturating_sub(free_after_full) as u64;
    let full_copy_kib = full_copy_pages * 4;
    drop(_full_guard);
    drop(_base_guard);

    // 4. 校验统一沙箱配额账本硬拦截（VM + Checkout Memory Tier 共享同一上限）
    let acc = SandboxMemAccount::new_unlimited();
    let _ = acc.tighten_quota(4);
    let mut quota_blocked = true;
    for _ in 0..2 {
        quota_blocked &= acc.try_charge_vm(1).is_ok();
    }
    for _ in 0..2 {
        quota_blocked &= acc.try_charge_wt(1).is_ok();
    }
    // 第 5 页（无论虚存还是 Checkout Memory Tier）均必须被硬墙拦截
    quota_blocked &= acc.try_charge_vm(1).is_err();
    quota_blocked &= acc.try_charge_wt(1).is_err();
    acc.release_vm(2);
    acc.release_wt(2);

    let (scan_4k_med, scan_4k_p95, _) = stats_med_p95_avg(&mut cyc_4k);
    let (scan_2m_med, scan_2m_p95, _) = stats_med_p95_avg(&mut cyc_2m);

    Ok(AgentB2Report {
        rounds: ROUNDS,
        scan_4k_med,
        scan_4k_p95,
        scan_2m_med,
        scan_2m_p95,
        split_cow_data_kib,
        full_copy_kib,
        quota_blocked,
        cow_2m_splits_delta,
    })
}

/// B3: 多 Agent 混合负载端到端锁竞争 3 组消融对照：
///   1) `RR + PIP OFF + SyncGC`（基线）
///   2) `EEVDF + PIP OFF + SyncGC`（单因子拆出 EEVDF 唤醒抢占收益）
///   3) `EEVDF + PIP ON + IDLE_GC`（拆出 PIP 锁竞争继承 + IDLE_GC 后台回收隔离收益，实测 `pip_inherits > 0`）
/// 全部组别保持 `b3-trash-load` 为 `AgentRole::Worker`，计时窗覆盖真实 `shared_lock.lock()` + `checkout::stat_checkout`。
#[inline(never)]
pub(super) fn run_b3_mixed_agent_tail_latency() -> Result<AgentB3Report, &'static str> {
    const SAMPLES: usize = 16;

    if !pit::is_calibrated() {
        return Err("B3 requires calibrated PIT 100Hz");
    }

    let saved_policy = sched::current_policy();
    let saved_pip = crate::sync::pip_enabled();

    /// B3 单组运行 RAII 回收守卫：无论中途哪个线程 spawn 失败或提前返回，
    /// 必然发 stop 信号、join 全部已派生线程、销毁 `coord_wt_id` 并排空 trash，杜绝无限循环孤儿线程。
    struct B3ModeGuard {
        stop: Arc<AtomicBool>,
        bg_tids: Vec<u32>,
        coord_wt_id: Option<u64>,
    }

    impl Drop for B3ModeGuard {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            for tid in self.bg_tids.drain(..) {
                sched::join(tid);
            }
            if let Some(wt_id) = self.coord_wt_id.take() {
                let _ = checkout::discard_checkout(wt_id, None, true);
            }
            checkout::gc_drain();
            sched::reap_exited();
        }
    }

    fn run_one_mode(
        policy: SchedPolicy,
        pip_on: bool,
        sync_trash: bool,
    ) -> Result<(u64, u64, u64, u64, u64), &'static str> {
        let _pin_cpu0 = sched::CpuPinGuard::pin_to_cpu(0);
        let _ = sched::set_policy(policy);
        crate::sync::set_pip_enabled(pip_on);

        // 为 Coordinator 创建一个专属 Checkout 以便在计时窗内执行真实 stat_checkout（覆盖 REGISTRY 锁路径）
        let coord_wt_id = checkout::create_checkout("b3_coord_wt", "/etc", None)
            .map_err(|_| "B3 create coord checkout")?;

        let stop = Arc::new(AtomicBool::new(false));
        let mut guard = B3ModeGuard {
            stop: Arc::clone(&stop),
            bg_tids: Vec::with_capacity(4),
            coord_wt_id: Some(coord_wt_id),
        };

        // 按样本索引独立存放 wake_tsc，配合 done_sem 每轮闭环握手，彻底消除开环覆写与信号量积压失真
        let wake_tsc: Arc<[AtomicU64; SAMPLES]> =
            Arc::new(core::array::from_fn(|_| AtomicU64::new(0)));
        let tool_ops = Arc::new(AtomicU64::new(0));
        let tool_sem = Arc::new(Semaphore::new(0));
        let done_sem = Arc::new(Semaphore::new(0));
        let shared_lock = Arc::new(RtMutex::new(()));
        let lat_samples = Arc::new(crate::sync::IrqSpinLock::new([0u64; SAMPLES]));

        let pip_before = sched::status().trace.pip_inherits;

        // 1. 后台锁持有 Worker（模拟持有共享元数据/锁的后台任务，在临界区内主动让出以制造真实优先级反转场景）
        {
            let cfg = SpawnConfig::for_role(AgentRole::Worker);
            let stop_c = Arc::clone(&stop);
            let lock_c = Arc::clone(&shared_lock);
            let tid = sched::spawn_with_config_on_cpu("b3-worker-0", cfg, 1u16 << 0, move || {
                let mut acc = 0u64;
                while !stop_c.load(Ordering::Acquire) {
                    {
                        let _g = lock_c.lock();
                        for _ in 0..2000 {
                            acc = acc.wrapping_add(1);
                            core::hint::spin_loop();
                        }
                        // 在持锁期间主动让出一次，使并发 CPU Worker 与唤醒的 Coordinator 真实撞锁并触发 PIP
                        sched::yield_now();
                        for _ in 0..1000 {
                            acc = acc.wrapping_add(1);
                            core::hint::spin_loop();
                        }
                    }
                    for _ in 0..1000 {
                        acc = acc.wrapping_add(1);
                        core::hint::spin_loop();
                    }
                    core::hint::black_box(acc);
                }
            })
            .map_err(|_| "B3 spawn worker-0")?;
            guard.bg_tids.push(tid);
        }

        // 2. 后台纯 CPU 竞争 Worker（模拟高算力并行推理/编译任务，在 PIP OFF 时压制持锁者）
        {
            let cfg = SpawnConfig::for_role(AgentRole::Worker);
            let stop_c = Arc::clone(&stop);
            let tid = sched::spawn_with_config_on_cpu("b3-worker-1", cfg, 1u16 << 0, move || {
                let mut acc = 0u64;
                while !stop_c.load(Ordering::Acquire) {
                    for _ in 0..4000 {
                        acc = acc.wrapping_add(1);
                        core::hint::spin_loop();
                    }
                    core::hint::black_box(acc);
                }
            })
            .map_err(|_| "B3 spawn worker-1")?;
            guard.bg_tids.push(tid);
        }

        // 3. 后台 Checkout 创建与 trash 销毁负载线程（全部 4 组统一保持 AgentRole::Worker，仅内核 wt-trash-gc 为 IdleGc）
        {
            let trash_cfg = SpawnConfig::for_role(AgentRole::Worker);
            let stop_t = Arc::clone(&stop);
            let trash_tid = sched::spawn_with_config_on_cpu("b3-trash-load", trash_cfg, 1u16 << 0, move || {
                static TRASH_PAYLOAD: [u8; 4096] = [0xA5u8; 4096];
                let mut seq = 0u64;
                while !stop_t.load(Ordering::Acquire) {
                    let nm = format!("b3t_{}", seq & 7);
                    if let Ok(id) = checkout::create_checkout(&nm, "/etc", None) {
                        for p in 0..4usize {
                            let _ = vfs::write_all(
                                &format!("/wt/{}/tmp_{}.bin", nm, p),
                                &TRASH_PAYLOAD,
                            );
                        }
                        let _ = checkout::discard_checkout(id, None, sync_trash);
                    }
                    seq = seq.wrapping_add(1);
                    sched::yield_now();
                }
            })
            .map_err(|_| "B3 spawn trash load")?;
            guard.bg_tids.push(trash_tid);
        }

        // 4. 前台交互 Coordinator 工具调用线程（SpawnConfig::for_role(Coordinator)，闭环每轮握手汇报完成）
        let coord_cfg = SpawnConfig::for_role(AgentRole::Coordinator);
        let sem_c = Arc::clone(&tool_sem);
        let done_c = Arc::clone(&done_sem);
        let wake_c = Arc::clone(&wake_tsc);
        let ops_c = Arc::clone(&tool_ops);
        let lock_coord = Arc::clone(&shared_lock);
        let lat_c = Arc::clone(&lat_samples);
        let coord_tid = sched::spawn_with_config_on_cpu("b3-coord", coord_cfg, 1u16 << 0, move || {
            for s in 0..SAMPLES {
                sem_c.down();
                {
                    let _g = lock_coord.lock();
                    let _ = checkout::stat_checkout(coord_wt_id);
                    ops_c.fetch_add(1, Ordering::AcqRel);
                }
                let now = cpu::rdtsc_end();
                let w = wake_c[s].load(Ordering::Acquire);
                lat_c.lock()[s] = now.saturating_sub(w);
                done_c.up();
            }
        })
        .map_err(|_| "B3 spawn coord")?;

        // 公平预热 2 ticks 让后台任务与锁状态进入稳态，随后逐轮闭环采样：
        // 严格等待 b3-coord 阻塞于 tool_sem (waiting > 0) 后再写入 wake_tsc[s] 并释放许可，待 done_sem 返回后再开始下一样本
        sched::sleep_ticks(2);
        for s in 0..SAMPLES {
            while tool_sem.stats().waiting == 0 {
                sched::yield_now();
            }
            sched::sleep_ticks(1);
            wake_tsc[s].store(cpu::rdtsc_start(), Ordering::Release);
            tool_sem.up();
            done_sem.down();
        }

        sched::join(coord_tid);
        drop(guard);
        let pip_after = sched::status().trace.pip_inherits;

        let mut copy = *lat_samples.lock();
        let (med, p95, avg) = stats_med_p95_avg(&mut copy);
        let ops = tool_ops.load(Ordering::Acquire);
        let pip_delta = pip_after.saturating_sub(pip_before);
        Ok((med, p95, avg, ops, pip_delta))
    }

    // 严格 4 组单因子消融阶梯（相邻两组每次仅改变 1 个变量）：
    // 1. RR + PIP_OFF + SyncGC (基线)
    // 2. EEVDF + PIP_OFF + SyncGC (+Δ1: 纯 EEVDF 同步唤醒抢占)
    // 3. EEVDF + PIP_ON + SyncGC (+Δ2: 纯 PIP 优先级继承)
    // 4. EEVDF + PIP_ON + IDLE_GC (+Δ3: 纯低权重异步 IDLE_GC)
    let rr_res = run_one_mode(SchedPolicy::Rr, false, true);
    let eevdf_sync_res = run_one_mode(SchedPolicy::Eevdf, false, true);
    let eevdf_pip_sync_res = run_one_mode(SchedPolicy::Eevdf, true, true);
    let eevdf_async_res = run_one_mode(SchedPolicy::Eevdf, true, false);

    // 严格恢复原有调度策略与 PIP 状态
    let _ = sched::set_policy(saved_policy);
    crate::sync::set_pip_enabled(saved_pip);

    let (rr_sync_med, rr_sync_p95, rr_sync_avg, rr_sync_ops, _) = rr_res?;
    let (eevdf_sync_med, eevdf_sync_p95, eevdf_sync_avg, eevdf_sync_ops, _) = eevdf_sync_res?;
    let (
        eevdf_pip_sync_med,
        eevdf_pip_sync_p95,
        eevdf_pip_sync_avg,
        eevdf_pip_sync_ops,
        eevdf_pip_sync_inherits,
    ) = eevdf_pip_sync_res?;
    let (eevdf_async_med, eevdf_async_p95, eevdf_async_avg, eevdf_async_ops, eevdf_pip_inherits) =
        eevdf_async_res?;

    Ok(AgentB3Report {
        samples: SAMPLES,
        rr_sync_med,
        rr_sync_p95,
        rr_sync_avg,
        rr_sync_ops,
        eevdf_sync_med,
        eevdf_sync_p95,
        eevdf_sync_avg,
        eevdf_sync_ops,
        eevdf_pip_sync_med,
        eevdf_pip_sync_p95,
        eevdf_pip_sync_avg,
        eevdf_pip_sync_ops,
        eevdf_pip_sync_inherits,
        eevdf_async_med,
        eevdf_async_p95,
        eevdf_async_avg,
        eevdf_async_ops,
        eevdf_pip_inherits,
    })
}

/// B4: 安全隔离的诚实开销（无沙箱直接访问 vs PathClass/Fence 叠加 + Cap/Secret 校验 + Zero-on-Free 逐页清零成本）。
#[inline(never)]
pub(super) fn run_b4_honest_security_overhead() -> Result<AgentB4Report, &'static str> {
    const ROUNDS: usize = 32;

    let base = "/mnt/ext4/.b4_base";
    remove_ext4_tree(base);
    let _base_guard = Ext4TreeGuard(base);
    vfs::mkdir(base, 0o755).map_err(|_| "B4 mkdir base")?;
    vfs::mkdir(&format!("{}/cache", base), 0o755).map_err(|_| "B4 mkdir cache")?;
    vfs::write_all(&format!("{}/cache/obj.o", base), b"B4-CACHE-PAYLOAD\n")
        .map_err(|_| "B4 seed cache")?;
    let _ = vfs::sync_all();

    let wt_id = checkout::create_checkout("b4_wt", base, None).map_err(|_| "B4 wt create")?;
    let _wt_guard = CheckoutCleanupGuard(Some(wt_id));
    let cap_tok = cap::create_root_token(CapRights::READ | CapRights::STAT)
        .map_err(|_| "B4 cap token")?;
    let _cap_guard = CapTokenGuard(Some(cap_tok));

    let mut direct_cyc = [0u64; ROUNDS];
    let mut fenced_cyc = [0u64; ROUNDS];
    let mut cap_sec_cyc = [0u64; ROUNDS];
    let mut plain_free = [0u64; ROUNDS];
    let mut zfree_cyc = [0u64; ROUNDS];

    let direct_path = format!("{}/cache/obj.o", base);
    let wt_path = "/wt/b4_wt/cache/obj.o";

    for r in 0..ROUNDS {
        // 1. 无沙箱直接 VFS lookup
        let t0 = cpu::rdtsc_start();
        let _ = core::hint::black_box(vfs::stat(&direct_path));
        direct_cyc[r] = cpu::rdtsc_end().saturating_sub(t0);

        // 2. 经 Checkout Overlay + PathClass + Change-Time Fence 校验的 lookup
        let t1 = cpu::rdtsc_start();
        let _ = core::hint::black_box(vfs::stat(wt_path));
        fenced_cyc[r] = cpu::rdtsc_end().saturating_sub(t1);

        // 3. 路径策略分类 (Secret 判定) + Capsicum 权限位核验单次开销
        let t2 = cpu::rdtsc_start();
        let cls = core::hint::black_box(checkout::classify_path(".env.production"));
        let ok = core::hint::black_box(cap::check_rights(cap_tok, CapRights::READ));
        let _ = (cls == PathClass::Local { is_secret: true }, ok.is_ok());
        cap_sec_cyc[r] = cpu::rdtsc_end().saturating_sub(t2);

        // 4. 普通 Buddy free_frame vs 敏感页帧 Zero-on-Free 确定性清零 4096 字节释放开销
        if let Some(pa) = buddy::alloc_user_frame_zeroed(KERNEL_BUDDY_HEADROOM_FRAMES) {
            let t3 = cpu::rdtsc_start();
            buddy::free_frame(pa);
            plain_free[r] = cpu::rdtsc_end().saturating_sub(t3);
        }
        if let Some(pa_s) = buddy::alloc_frame_sensitive(KERNEL_BUDDY_HEADROOM_FRAMES) {
            let t4 = cpu::rdtsc_start();
            buddy::free_frame(pa_s);
            zfree_cyc[r] = cpu::rdtsc_end().saturating_sub(t4);
        }
    }

    drop(_cap_guard);
    drop(_wt_guard);
    drop(_base_guard);

    let (direct_lookup_med, direct_lookup_p95, _) = stats_med_p95_avg(&mut direct_cyc);
    let (fenced_lookup_med, fenced_lookup_p95, _) = stats_med_p95_avg(&mut fenced_cyc);
    let (cap_secret_check_med, _, _) = stats_med_p95_avg(&mut cap_sec_cyc);
    let (plain_free_med, _, _) = stats_med_p95_avg(&mut plain_free);
    let (zero_on_free_med, zero_on_free_p95, _) = stats_med_p95_avg(&mut zfree_cyc);

    Ok(AgentB4Report {
        rounds: ROUNDS,
        direct_lookup_med,
        direct_lookup_p95,
        fenced_lookup_med,
        fenced_lookup_p95,
        cap_secret_check_med,
        plain_free_med,
        zero_on_free_med,
        zero_on_free_p95,
    })
}

