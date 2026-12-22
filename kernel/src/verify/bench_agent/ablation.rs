//! Groups 1-3 of the 5-group single-factor ablation suite (`[BENCH][ABLATION_G1..G3]`).
//!
//! All latency and memory figures are live-measured with serialized `lfence; rdtsc; lfence`
//! and pure 64/128-bit integer arithmetic (zero FP/SIMD). Buffers `>= 256 B` use heap
//! allocation and every sub-benchmark is `#[inline(never)]` to keep kernel stack frames small.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::format;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::agent::branch::{self, BranchContext};
use crate::agent::checkout;
use crate::agent::domain;
use crate::arch::cpu;
use crate::fs::workspace::cas;
use crate::fs::page_cache;
use crate::fs::vfs;
use crate::mm::addr::{PAGE_SIZE_4K, PhysAddr};
use crate::mm::address_space::{AddressSpace, SandboxMemAccount};
use crate::mm::buddy::{self, KERNEL_BUDDY_HEADROOM_FRAMES};
use crate::sched;
use crate::sync::{IrqSpinLock, Semaphore};

use super::ablation_smp::{
    AblationG4Report, AblationG5Report, run_g4_smp_pip_ablation,
    run_g5_domain_reap_and_sec_layers,
};
use super::{
    CheckoutCleanupGuard, Ext4TreeGuard, Template2mGuard, remove_ext4_tree, stats_med_p95_avg,
};

/// Group 1: Four-level progressive workspace storage ablation.
#[derive(Clone, Copy, Debug)]
pub struct AblationG1Report {
    pub rounds: usize,
    pub ext4_create_med: u64,
    pub ext4_create_p95: u64,
    pub ext4_commit_med: u64,
    pub ext4_rewind_med: u64,
    pub ext4_wb: u64,
    pub naive_create_med: u64,
    pub naive_commit32_med: u64,
    pub naive_commit32_p95: u64,
    pub naive_rewind_med: u64,
    pub naive_pages: usize,
    pub mem_snapshot_copy_create_med: u64,
    pub mem_snapshot_copy_commit32_med: u64,
    pub mem_snapshot_copy_commit32_p95: u64,
    pub mem_snapshot_copy_rewind_med: u64,
    pub mem_snapshot_copy_pages: usize,
    pub mem_snapshot_copy_wb: u64,
    pub lfs_create_med: u64,
    pub lfs_commit32_med: u64,
    pub lfs_commit32_p95: u64,
    pub lfs_rewind_med: u64,
    pub lfs_rewind_p95: u64,
    pub lfs_pages: usize,
    pub lfs_cas_saved: u64,
    pub lfs_wb: u64,
}

/// Group 2: Ring 0 PCB `BranchContext` direct VFS routing vs. cross-task IPC file daemon.
#[derive(Clone, Copy, Debug)]
pub struct AblationG2Report {
    pub ops: usize,
    pub rounds: usize,
    pub direct_med: u64,
    pub direct_p95: u64,
    pub ipc_med: u64,
    pub ipc_p95: u64,
    pub speedup_x100: u64,
}

/// Group 3: 2 MiB shared template `2M->4K` split & unified `Session -> ToolCall` quota containment.
#[derive(Clone, Copy, Debug)]
pub struct AblationG3Report {
    pub rounds: usize,
    pub workers: usize,
    pub tpl_setup_med: u64,
    pub tpl_setup_p95: u64,
    pub priv_setup_med: u64,
    pub priv_setup_p95: u64,
    pub tpl_pages: usize,
    pub priv_pages: usize,
    pub unified_quota_ok: bool,
    pub parent_alive: bool,
    pub leaked_pages: usize,
}

/// Aggregate report for all 5 ablation groups.
#[derive(Clone, Copy, Debug)]
pub struct AblationSuiteReport {
    pub g1: AblationG1Report,
    pub g2: AblationG2Report,
    pub g3: AblationG3Report,
    pub g4: AblationG4Report,
    pub g5: AblationG5Report,
    pub cas_leaked: usize,
    pub domains_leaked: usize,
    pub all_ok: bool,
}

struct FrameBag(Vec<PhysAddr>);
impl Drop for FrameBag {
    fn drop(&mut self) {
        for pa in self.0.drain(..) {
            buddy::free_frame(pa);
        }
    }
}

#[inline(never)]
fn alloc_copy_frames(src: &[u8]) -> Result<FrameBag, &'static str> {
    let pages = src.len().div_ceil(PAGE_SIZE_4K as usize).max(1);
    let mut bag = FrameBag(Vec::with_capacity(pages));
    for p in 0..pages {
        let pa = buddy::alloc_user_frame_zeroed(KERNEL_BUDDY_HEADROOM_FRAMES)
            .ok_or("ablation frame alloc failed")?;
        let start = p * (PAGE_SIZE_4K as usize);
        let end = (start + PAGE_SIZE_4K as usize).min(src.len());
        if start < end {
            unsafe {
                core::ptr::copy_nonoverlapping(
                    src.as_ptr().add(start),
                    pa.as_mut_ptr::<u8>(),
                    end - start,
                );
            }
        }
        bag.0.push(pa);
    }
    Ok(bag)
}

#[inline(never)]
fn copy_frames_into_buf(bag: &FrameBag, dst: &mut [u8]) {
    let mut off = 0usize;
    for &pa in &bag.0 {
        if off >= dst.len() {
            break;
        }
        let chunk = (dst.len() - off).min(PAGE_SIZE_4K as usize);
        unsafe {
            core::ptr::copy_nonoverlapping(
                pa.as_mut_ptr::<u8>() as *const u8,
                dst.as_mut_ptr().add(off),
                chunk,
            );
        }
        off += chunk;
    }
}

#[inline(never)]
fn copy_ext4_workspace(src: &str, dst: &str, src_files: usize, cache_files: usize) -> Result<(), &'static str> {
    vfs::mkdir(dst, 0o755).map_err(|_| "G1 ext4 mkdir dst")?;
    vfs::mkdir(&format!("{}/src", dst), 0o755).map_err(|_| "G1 ext4 mkdir src")?;
    vfs::mkdir(&format!("{}/cache", dst), 0o755).map_err(|_| "G1 ext4 mkdir cache")?;
    for i in 0..src_files {
        let data = vfs::read_to_vec(&format!("{}/src/mod_{}.rs", src, i))
            .map_err(|_| "G1 ext4 read src")?;
        vfs::write_all(&format!("{}/src/mod_{}.rs", dst, i), &data)
            .map_err(|_| "G1 ext4 write src")?;
    }
    let big = vfs::read_to_vec(&format!("{}/src/big.rs", src)).map_err(|_| "G1 ext4 read big")?;
    vfs::write_all(&format!("{}/src/big.rs", dst), &big).map_err(|_| "G1 ext4 write big")?;
    for i in 0..cache_files {
        let data = vfs::read_to_vec(&format!("{}/cache/obj_{}.o", src, i))
            .map_err(|_| "G1 ext4 read cache")?;
        vfs::write_all(&format!("{}/cache/obj_{}.o", dst, i), &data)
            .map_err(|_| "G1 ext4 write cache")?;
    }
    Ok(())
}

#[inline(never)]
fn g1_level1_ext4(
    base: &str,
    copy_dir: &str,
    snap_dir: &str,
    patch_4k: &[u8],
    src_files: usize,
    cache_files: usize,
) -> Result<(u64, u64, u64, u64, u64), &'static str> {
    const EXT4_ROUNDS: usize = 3;
    let mut ext4_create = vec![0u64; EXT4_ROUNDS];
    let mut ext4_commit = vec![0u64; EXT4_ROUNDS];
    let mut ext4_rewind = vec![0u64; EXT4_ROUNDS];
    let mut ext4_wb = 0u64;
    for r in 0..EXT4_ROUNDS {
        let _ = vfs::sync_all();
        let wb0 = page_cache::stats().writebacks;

        let t0 = cpu::rdtsc_start();
        copy_ext4_workspace(base, copy_dir, src_files, cache_files)?;
        let _ = vfs::sync_all();
        ext4_create[r] = cpu::rdtsc_end().saturating_sub(t0);

        let _ = vfs::write_at(&format!("{}/src/big.rs", copy_dir), 0, patch_4k);
        let t1 = cpu::rdtsc_start();
        copy_ext4_workspace(copy_dir, snap_dir, src_files, cache_files)?;
        let _ = vfs::sync_all();
        ext4_commit[r] = cpu::rdtsc_end().saturating_sub(t1);

        let t2 = cpu::rdtsc_start();
        let snap_big = vfs::read_to_vec(&format!("{}/src/big.rs", snap_dir))
            .map_err(|_| "G1 ext4 rewind read")?;
        vfs::write_all(&format!("{}/src/big.rs", copy_dir), &snap_big)
            .map_err(|_| "G1 ext4 rewind write")?;
        let _ = vfs::sync_all();
        ext4_rewind[r] = cpu::rdtsc_end().saturating_sub(t2);

        if r == 0 {
            ext4_wb = page_cache::stats().writebacks.saturating_sub(wb0);
        }
        remove_ext4_tree(snap_dir);
        remove_ext4_tree(copy_dir);
    }
    let (create_med, create_p95, _) = stats_med_p95_avg(&mut ext4_create);
    let (commit_med, _, _) = stats_med_p95_avg(&mut ext4_commit);
    let (rewind_med, _, _) = stats_med_p95_avg(&mut ext4_rewind);
    Ok((create_med, create_p95, commit_med, rewind_med, ext4_wb))
}

#[inline(never)]
fn g1_level2_naive(
    base: &str,
    src_blob: &[u8],
    big_blob: &[u8],
    patch_4k: &[u8],
    cache_files: usize,
    rounds: usize,
    depth: usize,
) -> Result<(u64, u64, u64, u64, usize), &'static str> {
    let mut naive_create = vec![0u64; rounds];
    let mut naive_commit32 = vec![0u64; rounds];
    let mut naive_rewind = vec![0u64; rounds];
    let mut naive_pages = 0usize;
    for r in 0..=rounds {
        let t0 = cpu::rdtsc_start();
        let mut init_bags: Vec<FrameBag> = Vec::with_capacity(cache_files + 1);
        for i in 0..cache_files {
            let d = vfs::read_to_vec(&format!("{}/cache/obj_{}.o", base, i))
                .map_err(|_| "G1 naive read cache")?;
            init_bags.push(alloc_copy_frames(&d)?);
        }
        let c_cyc = cpu::rdtsc_end().saturating_sub(t0);

        let mut working_big = big_blob.to_vec();
        let mut working_mod0 = src_blob.to_vec();
        let t1 = cpu::rdtsc_start();
        let mut snaps: Vec<(FrameBag, Option<FrameBag>)> = Vec::with_capacity(depth);
        for step in 0..depth {
            if step <= 1 {
                working_big[..4096].copy_from_slice(patch_4k);
                snaps.push((alloc_copy_frames(&working_big)?, None));
            } else {
                let tag = [b'0' + (step as u8 % 10); 16];
                working_mod0.clear();
                working_mod0.extend_from_slice(&tag);
                snaps.push((
                    alloc_copy_frames(&working_big)?,
                    Some(alloc_copy_frames(&working_mod0)?),
                ));
            }
        }
        let cm_cyc = cpu::rdtsc_end().saturating_sub(t1);
        if r == 1 {
            let snap_pgs: usize = snaps
                .iter()
                .map(|(b, m)| b.0.len() + m.as_ref().map_or(0, |mb| mb.0.len()))
                .sum();
            let cache_pgs: usize = init_bags.iter().map(|b| b.0.len()).sum();
            naive_pages = snap_pgs + cache_pgs;
        }

        let mut restore_buf = vec![0u8; big_blob.len()];
        let t2 = cpu::rdtsc_start();
        copy_frames_into_buf(&snaps[0].0, &mut restore_buf);
        let restored = alloc_copy_frames(&restore_buf)?;
        let rw_cyc = cpu::rdtsc_end().saturating_sub(t2);
        core::hint::black_box((restored.0.len(), restore_buf[0]));
        drop(restored);
        drop(snaps);
        drop(init_bags);

        if r > 0 {
            naive_create[r - 1] = c_cyc;
            naive_commit32[r - 1] = cm_cyc;
            naive_rewind[r - 1] = rw_cyc;
        }
    }
    let (create_med, _, _) = stats_med_p95_avg(&mut naive_create);
    let (commit32_med, commit32_p95, _) = stats_med_p95_avg(&mut naive_commit32);
    let (rewind_med, _, _) = stats_med_p95_avg(&mut naive_rewind);
    Ok((create_med, commit32_med, commit32_p95, rewind_med, naive_pages))
}

#[inline(never)]
fn g1_level3_mem_snapshot_copy(
    base: &str,
    src_blob: &[u8],
    big_blob: &[u8],
    patch_4k: &[u8],
    rounds: usize,
    depth: usize,
) -> Result<(u64, u64, u64, u64, usize, u64), &'static str> {
    let mut snap_create = vec![0u64; rounds];
    let mut snap_commit32 = vec![0u64; rounds];
    let mut snap_rewind = vec![0u64; rounds];
    let mut snap_pages = 0usize;
    let mut snap_wb = 0u64;
    for r in 0..=rounds {
        let wb0 = page_cache::stats().writebacks;
        let name = format!("ab_g1_ov_{}", r);
        let big_path = format!("/wt/{}/src/big.rs", name);
        let mod0_path = format!("/wt/{}/src/mod_0.rs", name);
        let t0 = cpu::rdtsc_start();
        let wt_id = checkout::create_checkout(&name, base, None).map_err(|_| "G1 ov create")?;
        let c_cyc = cpu::rdtsc_end().saturating_sub(t0);
        let _wt_g = CheckoutCleanupGuard(Some(wt_id));

        let mut working_big = big_blob.to_vec();
        let mut working_mod0 = src_blob.to_vec();
        let t1 = cpu::rdtsc_start();
        let mut snaps: Vec<(FrameBag, Option<FrameBag>)> = Vec::with_capacity(depth);
        for step in 0..depth {
            if step <= 1 {
                vfs::write_at(&big_path, 0, patch_4k).map_err(|_| "G1 ov write big")?;
                working_big[..4096].copy_from_slice(patch_4k);
                snaps.push((alloc_copy_frames(&working_big)?, None));
            } else {
                let tag = [b'0' + (step as u8 % 10); 16];
                vfs::write_all(&mod0_path, &tag).map_err(|_| "G1 ov edit mod_0")?;
                working_mod0.clear();
                working_mod0.extend_from_slice(&tag);
                snaps.push((
                    alloc_copy_frames(&working_big)?,
                    Some(alloc_copy_frames(&working_mod0)?),
                ));
            }
        }
        let cm_cyc = cpu::rdtsc_end().saturating_sub(t1);
        if r == 1 {
            snap_pages = snaps
                .iter()
                .map(|(b, m)| b.0.len() + m.as_ref().map_or(0, |mb| mb.0.len()))
                .sum();
            snap_wb = page_cache::stats().writebacks.saturating_sub(wb0);
        }

        let mut restore_big = vec![0u8; big_blob.len()];
        let t2 = cpu::rdtsc_start();
        copy_frames_into_buf(&snaps[0].0, &mut restore_big);
        vfs::write_all(&big_path, &restore_big).map_err(|_| "G1 ov rewind big")?;
        vfs::write_all(&mod0_path, src_blob).map_err(|_| "G1 ov rewind mod_0")?;
        let rw_cyc = cpu::rdtsc_end().saturating_sub(t2);
        core::hint::black_box(restore_big[0]);
        drop(snaps);
        drop(_wt_g);

        if r > 0 {
            snap_create[r - 1] = c_cyc;
            snap_commit32[r - 1] = cm_cyc;
            snap_rewind[r - 1] = rw_cyc;
        }
    }
    let (create_med, _, _) = stats_med_p95_avg(&mut snap_create);
    let (commit32_med, commit32_p95, _) = stats_med_p95_avg(&mut snap_commit32);
    let (rewind_med, _, _) = stats_med_p95_avg(&mut snap_rewind);
    Ok((create_med, commit32_med, commit32_p95, rewind_med, snap_pages, snap_wb))
}

#[inline(never)]
fn g1_level4_workspace(
    base: &str,
    patch_4k: &[u8],
    rounds: usize,
    depth: usize,
) -> Result<(u64, u64, u64, u64, u64, usize, u64, u64), &'static str> {
    let mut lfs_create = vec![0u64; rounds];
    let mut lfs_commit32 = vec![0u64; rounds];
    let mut lfs_rewind = vec![0u64; rounds];
    let mut lfs_pages = 0usize;
    let mut lfs_cas_saved = 0u64;
    let mut lfs_wb = 0u64;
    for r in 0..=rounds {
        let wb0 = page_cache::stats().writebacks;
        let saved0 = cas::dedup_saved_pages();
        let name = format!("ab_g1_lf_{}", r);
        let big_path = format!("/wt/{}/src/big.rs", name);
        let mod0_path = format!("/wt/{}/src/mod_0.rs", name);
        let t0 = cpu::rdtsc_start();
        let wt_id = checkout::create_checkout(&name, base, None).map_err(|_| "G1 lfs create")?;
        let c_cyc = cpu::rdtsc_end().saturating_sub(t0);
        let _wt_g = CheckoutCleanupGuard(Some(wt_id));

        let mut first_cid = 0u64;
        let t1 = cpu::rdtsc_start();
        for step in 0..depth {
            if step <= 1 {
                vfs::write_at(&big_path, 0, patch_4k).map_err(|_| "G1 lfs write big")?;
            } else {
                let tag = [b'0' + (step as u8 % 10); 16];
                vfs::write_all(&mod0_path, &tag).map_err(|_| "G1 lfs edit mod_0")?;
            }
            let ent = checkout::commit_checkout(wt_id, false).map_err(|_| "G1 lfs commit")?;
            if step == 0 {
                first_cid = ent.commit_id;
            }
        }
        let cm_cyc = cpu::rdtsc_end().saturating_sub(t1);

        if r == 1 {
            lfs_pages = cas::active_blob_pages();
            lfs_cas_saved = cas::dedup_saved_pages().saturating_sub(saved0);
            lfs_wb = page_cache::stats().writebacks.saturating_sub(wb0);
        }

        let t2 = cpu::rdtsc_start();
        let _ = checkout::rewind_checkout(wt_id, first_cid).map_err(|_| "G1 lfs rewind")?;
        let rw_cyc = cpu::rdtsc_end().saturating_sub(t2);
        drop(_wt_g);

        if r > 0 {
            lfs_create[r - 1] = c_cyc;
            lfs_commit32[r - 1] = cm_cyc;
            lfs_rewind[r - 1] = rw_cyc;
        }
    }
    let (create_med, _, _) = stats_med_p95_avg(&mut lfs_create);
    let (commit32_med, commit32_p95, _) = stats_med_p95_avg(&mut lfs_commit32);
    let (rewind_med, rewind_p95, _) = stats_med_p95_avg(&mut lfs_rewind);
    Ok((
        create_med,
        commit32_med,
        commit32_p95,
        rewind_med,
        rewind_p95,
        lfs_pages,
        lfs_cas_saved,
        lfs_wb,
    ))
}

/// Group 1: 4-level progressive workspace storage ablation (ext4 full copy -> naive file CoW ->
/// PathClass+MemTier without CAS -> full Workspace with SHA-256 CAS + immutable flat Manifest).
#[inline(never)]
pub(super) fn run_g1_storage_ablation() -> Result<AblationG1Report, &'static str> {
    const MEM_ROUNDS: usize = 9;
    const DEPTH: usize = 32;
    const SRC_FILES: usize = 4;
    const CACHE_FILES: usize = 4;
    const BIG_SIZE: usize = 64 * 1024;

    let base = "/mnt/ext4/.ab_g1_base";
    let copy_dir = "/mnt/ext4/.ab_g1_copy";
    let snap_dir = "/mnt/ext4/.ab_g1_snap";
    remove_ext4_tree(base);
    remove_ext4_tree(copy_dir);
    remove_ext4_tree(snap_dir);

    let _g_base = Ext4TreeGuard(base);
    let _g_copy = Ext4TreeGuard(copy_dir);
    let _g_snap = Ext4TreeGuard(snap_dir);

    vfs::mkdir(base, 0o755).map_err(|_| "G1 mkdir base")?;
    vfs::mkdir(&format!("{}/src", base), 0o755).map_err(|_| "G1 mkdir src")?;
    vfs::mkdir(&format!("{}/cache", base), 0o755).map_err(|_| "G1 mkdir cache")?;

    let src_blob = vec![b'S'; 2048];
    let cache_blob = vec![b'C'; 4096];
    let mut big_blob = vec![b'B'; BIG_SIZE];
    for (idx, b) in big_blob.iter_mut().enumerate() {
        *b = b'A' + ((idx / 4096) as u8 % 26);
    }
    let patch_4k = vec![b'P'; 4096];

    for i in 0..SRC_FILES {
        vfs::write_all(&format!("{}/src/mod_{}.rs", base, i), &src_blob)
            .map_err(|_| "G1 seed src")?;
    }
    vfs::write_all(&format!("{}/src/big.rs", base), &big_blob).map_err(|_| "G1 seed big")?;
    for i in 0..CACHE_FILES {
        vfs::write_all(&format!("{}/cache/obj_{}.o", base, i), &cache_blob)
            .map_err(|_| "G1 seed cache")?;
    }
    let _ = vfs::sync_all();

    let (ext4_create_med, ext4_create_p95, ext4_commit_med, ext4_rewind_med, ext4_wb) =
        g1_level1_ext4(base, copy_dir, snap_dir, &patch_4k, SRC_FILES, CACHE_FILES)?;
    let (naive_create_med, naive_commit32_med, naive_commit32_p95, naive_rewind_med, naive_pages) =
        g1_level2_naive(base, &src_blob, &big_blob, &patch_4k, CACHE_FILES, MEM_ROUNDS, DEPTH)?;
    let (
        mem_snapshot_copy_create_med,
        mem_snapshot_copy_commit32_med,
        mem_snapshot_copy_commit32_p95,
        mem_snapshot_copy_rewind_med,
        mem_snapshot_copy_pages,
        mem_snapshot_copy_wb,
    ) = g1_level3_mem_snapshot_copy(base, &src_blob, &big_blob, &patch_4k, MEM_ROUNDS, DEPTH)?;
    let (
        lfs_create_med,
        lfs_commit32_med,
        lfs_commit32_p95,
        lfs_rewind_med,
        lfs_rewind_p95,
        lfs_pages,
        lfs_cas_saved,
        lfs_wb,
    ) = g1_level4_workspace(base, &patch_4k, MEM_ROUNDS, DEPTH)?;

    Ok(AblationG1Report {
        rounds: MEM_ROUNDS,
        ext4_create_med,
        ext4_create_p95,
        ext4_commit_med,
        ext4_rewind_med,
        ext4_wb,
        naive_create_med,
        naive_commit32_med,
        naive_commit32_p95,
        naive_rewind_med,
        naive_pages,
        mem_snapshot_copy_create_med,
        mem_snapshot_copy_commit32_med,
        mem_snapshot_copy_commit32_p95,
        mem_snapshot_copy_rewind_med,
        mem_snapshot_copy_pages,
        mem_snapshot_copy_wb,
        lfs_create_med,
        lfs_commit32_med,
        lfs_commit32_p95,
        lfs_rewind_med,
        lfs_rewind_p95,
        lfs_pages,
        lfs_cas_saved,
        lfs_wb,
    })
}

/// Group 2: Ring 0 PCB `BranchContext` direct VFS routing vs. cross-task IPC file daemon.
#[inline(never)]
pub(super) fn run_g2_branch_vs_ipc_daemon() -> Result<AblationG2Report, &'static str> {
    const ROUNDS: usize = 9;
    const OPS_PER_ROUND: usize = 32;
    const TOTAL_OPS: usize = ROUNDS * OPS_PER_ROUND;

    let wt_id = checkout::create_checkout("ab_g2_wt", "/mnt/ext4/var", None)
        .map_err(|_| "G2 wt create")?;
    let _wt_g = CheckoutCleanupGuard(Some(wt_id));
    vfs::write_all("/wt/ab_g2_wt/probe.rs", b"pub fn route() -> u32 { 2026 }\n")
        .map_err(|_| "G2 write probe")?;
    let bctx = BranchContext::from_wt_id(wt_id).map_err(|_| "G2 branch ctx")?;

    let mut direct_per_op = vec![0u64; ROUNDS];
    let mut rbuf = [0u8; 64];
    for r in 0..=ROUNDS {
        let t0 = cpu::rdtsc_start();
        for _ in 0..OPS_PER_ROUND {
            match branch::route_posix_path(&bctx, "probe.rs", false) {
                branch::BranchRoute::BranchRel { branch_id, rel_path } => {
                    let f = checkout::open_file_by_id(
                        branch_id,
                        &rel_path,
                        false,
                        false,
                        false,
                        false,
                        0,
                        true,
                    )
                    .map_err(|_| "G2 direct open")?;
                    let n = f
                        .fs
                        .read_bound(&f.rel_path, f.meta.ino, 0, &mut rbuf)
                        .map_err(|_| "G2 direct read")?;
                    core::hint::black_box(n);
                }
                _ => return Err("G2 direct route failed"),
            }
        }
        let elapsed = cpu::rdtsc_end().saturating_sub(t0);
        if r > 0 {
            direct_per_op[r - 1] = elapsed / (OPS_PER_ROUND as u64);
        }
    }

    let req_q: Arc<IrqSpinLock<VecDeque<&'static str>>> = Arc::new(IrqSpinLock::new(VecDeque::new()));
    let rep_q: Arc<IrqSpinLock<VecDeque<[u8; 64]>>> = Arc::new(IrqSpinLock::new(VecDeque::new()));
    let req_sem = Arc::new(Semaphore::new(0));
    let rep_sem = Arc::new(Semaphore::new(0));
    let stop = Arc::new(AtomicBool::new(false));

    let req_q_s = Arc::clone(&req_q);
    let rep_q_s = Arc::clone(&rep_q);
    let req_sem_s = Arc::clone(&req_sem);
    let rep_sem_s = Arc::clone(&rep_sem);
    let stop_s = Arc::clone(&stop);
    let bctx_s = bctx.clone();

    let server_tid = sched::spawn("ab-g2-svc", move || {
        let mut sbuf = [0u8; 64];
        loop {
            req_sem_s.down();
            if stop_s.load(Ordering::Acquire) {
                break;
            }
            let path_opt = req_q_s.lock().pop_front();
            if let Some(path) = path_opt {
                if let branch::BranchRoute::BranchRel { branch_id, rel_path } =
                    branch::route_posix_path(&bctx_s, path, false)
                    && let Ok(f) = checkout::open_file_by_id(
                        branch_id,
                        &rel_path,
                        false,
                        false,
                        false,
                        false,
                        0,
                        true,
                    )
                {
                    let _ = f.fs.read_bound(&f.rel_path, f.meta.ino, 0, &mut sbuf);
                }
                rep_q_s.lock().push_back(sbuf);
                rep_sem_s.up();
            }
        }
    })
    .map_err(|_| "G2 spawn server")?;

    let mut ipc_per_op = vec![0u64; ROUNDS];
    for r in 0..=ROUNDS {
        let t0 = cpu::rdtsc_start();
        for _ in 0..OPS_PER_ROUND {
            req_q.lock().push_back("probe.rs");
            req_sem.up();
            rep_sem.down();
            let got = rep_q.lock().pop_front();
            core::hint::black_box(got);
        }
        let elapsed = cpu::rdtsc_end().saturating_sub(t0);
        if r > 0 {
            ipc_per_op[r - 1] = elapsed / (OPS_PER_ROUND as u64);
        }
    }

    stop.store(true, Ordering::Release);
    req_sem.up();
    sched::join(server_tid);
    sched::reap_exited();

    let (direct_med, direct_p95, _) = stats_med_p95_avg(&mut direct_per_op);
    let (ipc_med, ipc_p95, _) = stats_med_p95_avg(&mut ipc_per_op);
    let speedup_x100 = if direct_med > 0 {
        ((ipc_med as u128 * 100) / (direct_med as u128)) as u64
    } else {
        0
    };

    Ok(AblationG2Report {
        ops: TOTAL_OPS,
        rounds: ROUNDS,
        direct_med,
        direct_p95,
        ipc_med,
        ipc_p95,
        speedup_x100,
    })
}

/// Group 3: Multi-worker 2 MiB shared template `2M->4K` CoW split vs. independent 4 KiB
/// private mapping, plus unified `Session -> ToolCall` VM + Workspace memory quota enforcement.
#[inline(never)]
pub(super) fn run_g3_template_and_unified_quota() -> Result<AblationG3Report, &'static str> {
    const ROUNDS: usize = 9;
    const WORKERS: usize = 4;

    let base_pa = buddy::alloc_2m_template_frames().ok_or("G3 alloc 2M template")?;
    let _tpl_guard = Template2mGuard(Some(base_pa));

    let mut tpl_setup = vec![0u64; ROUNDS];
    let mut priv_setup = vec![0u64; ROUNDS];
    let mut tpl_pages = 0usize;
    let mut priv_pages = 0usize;

    for r in 0..=ROUNDS {
        let t0 = cpu::rdtsc_start();
        let mut spaces: Vec<AddressSpace> = Vec::with_capacity(WORKERS);
        let mut accs: Vec<Arc<SandboxMemAccount>> = Vec::with_capacity(WORKERS);
        for w in 0..WORKERS {
            let acc = Arc::new(SandboxMemAccount::new_unlimited());
            let mut asp = AddressSpace::new_user_with_account(Arc::clone(&acc), false)
                .map_err(|_| "G3 new_user tpl")?;
            let va = asp
                .map_shared_2m_template(base_pa, true)
                .map_err(|_| "G3 map_shared_2m")?;
            let target = va + (w as u64) * PAGE_SIZE_4K;
            let _ = asp
                .resolve_user_page_for_uaccess(target, true)
                .map_err(|_| "G3 cow split")?;
            accs.push(acc);
            spaces.push(asp);
        }
        let tpl_cyc = cpu::rdtsc_end().saturating_sub(t0);
        if r == 1 {
            let worker_delta: usize = accs.iter().map(|a| a.vm_pages() as usize).sum();
            tpl_pages = 512 + worker_delta;
        }
        drop(spaces);
        drop(accs);

        let free0 = buddy::stats().free_frames;
        let t1 = cpu::rdtsc_start();
        let mut copies: Vec<Template2mGuard> = Vec::with_capacity(WORKERS);
        for _ in 0..WORKERS {
            let pa = buddy::alloc_2m_template_frames().ok_or("G3 priv 2M alloc")?;
            unsafe {
                core::ptr::copy_nonoverlapping(
                    base_pa.as_mut_ptr::<u8>() as *const u8,
                    pa.as_mut_ptr::<u8>(),
                    512 * (PAGE_SIZE_4K as usize),
                );
            }
            copies.push(Template2mGuard(Some(pa)));
        }
        let priv_cyc = cpu::rdtsc_end().saturating_sub(t1);
        if r == 1 {
            priv_pages = free0.saturating_sub(buddy::stats().free_frames);
        }
        drop(copies);

        if r > 0 {
            tpl_setup[r - 1] = tpl_cyc;
            priv_setup[r - 1] = priv_cyc;
        }
    }
    drop(_tpl_guard);

    let session = Arc::new(SandboxMemAccount::new_unlimited());
    let _ = session.tighten_quota(32);
    let tool = SandboxMemAccount::derive_child(&session, 8).map_err(|_| "G3 derive_child")?;

    let wt_id = checkout::create_checkout("ab_g3_quota", "/mnt/ext4/var", Some(Arc::clone(&tool)))
        .map_err(|_| "G3 wt create")?;
    let mut wt_g = CheckoutCleanupGuard(Some(wt_id));

    let mut unified_quota_ok = tool.try_charge_vm(4).is_ok();
    let chunk_4k = vec![0x5Au8; 4096];
    let mut wt_hit_err = false;
    for i in 0..6usize {
        let p = format!("/wt/ab_g3_quota/p{}.bin", i);
        if vfs::write_all(&p, &chunk_4k).is_err() {
            wt_hit_err = true;
            break;
        }
    }
    unified_quota_ok &= wt_hit_err;
    tool.release_vm(4);
    if let Some(id) = wt_g.disarm() {
        let _ = checkout::discard_checkout(id, None, true);
        checkout::gc_drain();
    }
    buddy::drain_deferred_refcount_releases();
    SandboxMemAccount::drain_deferred_vm_refunds();

    let parent_alive = session.try_charge_vm(2).is_ok();
    if parent_alive {
        session.release_vm(2);
    }
    let leaked_pages = (session.used_pages() as usize) + (tool.used_pages() as usize);

    let (tpl_setup_med, tpl_setup_p95, _) = stats_med_p95_avg(&mut tpl_setup);
    let (priv_setup_med, priv_setup_p95, _) = stats_med_p95_avg(&mut priv_setup);

    Ok(AblationG3Report {
        rounds: ROUNDS,
        workers: WORKERS,
        tpl_setup_med,
        tpl_setup_p95,
        priv_setup_med,
        priv_setup_p95,
        tpl_pages,
        priv_pages,
        unified_quota_ok,
        parent_alive,
        leaked_pages,
    })
}

/// Runs all 5 single-factor ablation groups and checks zero CAS / Domain residue.
#[inline(never)]
pub(super) fn run_all_ablation_groups() -> Result<Box<AblationSuiteReport>, &'static str> {
    let g1 = run_g1_storage_ablation()?;
    let g2 = run_g2_branch_vs_ipc_daemon()?;
    let g3 = run_g3_template_and_unified_quota()?;
    let g4 = run_g4_smp_pip_ablation()?;
    let g5 = run_g5_domain_reap_and_sec_layers()?;

    checkout::gc_drain();
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    SandboxMemAccount::drain_deferred_vm_refunds();

    let cas_leaked = cas::active_blob_pages();
    let domains_leaked = domain::active_domain_count();
    let all_ok = g1.lfs_wb == 0
        && g1.lfs_commit32_med > 0
        && g1.lfs_rewind_med > 0
        && g1.lfs_cas_saved > 0
        && g2.direct_med > 0
        && g2.ipc_med > 0
        && g3.unified_quota_ok
        && g3.parent_alive
        && g3.leaked_pages == 0
        && g3.tpl_pages < g3.priv_pages
        && g4.pip_inherits > 0
        && g5.naive_survivors >= 1
        && g5.domain_survivors == 0
        && g5.receipt_bytes == 72
        && g5.orphans_reaped_total >= g5.rounds as u64
        && cas_leaked == 0
        && domains_leaked == 0;

    Ok(Box::new(AblationSuiteReport {
        g1,
        g2,
        g3,
        g4,
        g5,
        cas_leaked,
        domains_leaked,
        all_ok,
    }))
}
