//! M4 微基准四大子系统评测套件（Memory / Scheduler / Storage / Ring 3）。

use alloc::alloc::{Layout, alloc, dealloc};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::arch::{self, cpu, pit};
use crate::fs::page_cache;
use crate::fs::vfs::{self, FileType, VfsError};
use crate::kprintln;
use crate::mm::addr::{BENCH_2M_VA, BENCH_4K_VA, PAGE_SIZE_4K, PhysAddr, VirtAddr};
use crate::mm::address_space;
use crate::mm::buddy::{self, ORDER_2M};
use crate::mm::slub;
use crate::mm::vmm::{self, PageFlags};
use crate::sched;
use crate::sched::trace::SchedPolicy;
use crate::user;
use crate::verify::sched_demo as demo;

use super::{
    MemSuiteReport, PagingBenchResult, Ring3SuiteReport, SchedSuiteReport, StorageSuiteReport,
};

/// 单调递增临时文件序号，用于独占创建唯一 scratch 文件（绝不触碰或误删已有生产文件）。
static BENCH_SCRATCH_SEQ: AtomicU64 = AtomicU64::new(0);

/// ext4 顺序 4 KiB 读写块数（32 × 4 KiB = 128 KiB）。
const EXT4_BENCH_BLOCKS: usize = 32;
const BLOCK_4K: usize = 4096;

/// 高精度 128 位纯整数将 RDTSC 周期转换为微秒（四舍五入，零浮点）。
#[inline]
pub(super) fn cycles_to_us(cycles: u64, tsc_hz: u64) -> u64 {
    let hz = (tsc_hz.max(1)) as u128;
    let num = (cycles as u128)
        .saturating_mul(1_000_000u128)
        .saturating_add(hz / 2);
    (num / hz) as u64
}

/// 高精度 128 位纯整数直接由 `(total_bytes, cycles, tsc_hz)` 计算 `KiB/s`（禁止先整除取整为微秒后再求速率）。
///
/// 公式：`KiB/s = (total_bytes / 1024) / (cycles / tsc_hz) = (total_bytes * tsc_hz) / (1024 * cycles)`。
#[inline]
pub(super) fn kib_per_sec_from_cycles(total_bytes: usize, cycles: u64, tsc_hz: u64) -> u64 {
    let num = (total_bytes as u128).saturating_mul(tsc_hz as u128);
    let den = (cycles.max(1) as u128).saturating_mul(1024u128);
    ((num.saturating_add(den / 2)) / den) as u64
}

/// 计算已排序定长偶数样本的中位数（下上中位平均）、最小值、最大值与四分位距（IQR = Q3 - Q1）。
fn summarize_samples<const N: usize>(samples: &mut [u64; N]) -> (u64, u64, u64, u64) {
    samples.sort_unstable();
    let min_v = samples[0];
    let max_v = samples[N - 1];
    let med = if N % 2 == 1 {
        samples[N / 2]
    } else {
        samples[N / 2 - 1].saturating_add(samples[N / 2]) / 2
    };
    let q1 = samples[N / 4];
    let q3 = samples[(3 * N) / 4];
    let iqr = q3.saturating_sub(q1);
    (med.max(1), min_v, max_v, iqr)
}

/// 4 KiB vs 2 MiB 冷 TLB 跨页访存对比：
/// - 在同一块 2 MiB 物理内存上构建覆盖全部 512 页的单环指针追逐链表（Hull-Dobell 全周期 `next = (cur * 21 + 37) & 511`），
///   借助严格数据依赖抑制硬件预取与乱序并行（MLP）掩盖 TLB 缺失；
/// - 16 轮**交替配对**执行（偶轮 `4K -> 2M`、奇轮 `2M -> 4K`）消除轮次顺序与温漂偏置；
/// - 单轮短暂关中断排除定时器抢占伪影，轮间立即恢复中断（实测追逐窗口不含前置 `CR3` TLB flush 且取决于宿主机/负载）；
/// - 输出每组中位数、min/max 与 IQR（单位 `TSC ticks`）。
fn bench_4k_vs_2m_cold_tlb() -> Result<PagingBenchResult, &'static str> {
    const ROUNDS: usize = 16;
    const PAGES: usize = 512;

    let huge_pa =
        buddy::alloc_order(ORDER_2M).ok_or("Order 9 (2 MiB) unavailable due to fragmentation")?;
    let rw_nx = PageFlags::PRESENT | PageFlags::WRITABLE | PageFlags::NO_EXECUTE;

    for i in 0..PAGES {
        if vmm::map_4k(
            VirtAddr::new(BENCH_4K_VA + (i as u64) * PAGE_SIZE_4K),
            PhysAddr::new(huge_pa.as_u64() + (i as u64) * PAGE_SIZE_4K),
            rw_nx,
        )
        .is_err()
        {
            for j in 0..i {
                let _ = vmm::unmap_4k(VirtAddr::new(BENCH_4K_VA + (j as u64) * PAGE_SIZE_4K));
            }
            buddy::free_order(huge_pa, ORDER_2M);
            return Err("vmm::map_4k failed during M4 paging bench");
        }
    }
    if vmm::map_2m(VirtAddr::new(BENCH_2M_VA), huge_pa, rw_nx).is_err() {
        for j in 0..PAGES {
            let _ = vmm::unmap_4k(VirtAddr::new(BENCH_4K_VA + (j as u64) * PAGE_SIZE_4K));
        }
        buddy::free_order(huge_pa, ORDER_2M);
        return Err("vmm::map_2m failed during M4 paging bench");
    }

    // 初始化 512 页全周期指针追逐链：每页首字存储下一页的字节偏移（相对 2 MiB 基址），
    // 因此同一物理后备既可供 BENCH_4K_VA 也可供 BENCH_2M_VA 无差追逐。
    // Hull-Dobell 定理：a=21 (a-1=20 为 4 的倍数), c=37 (奇数) => mod 512 构成单一 512 节点哈密顿环！
    for page in 0..PAGES {
        let next_page = (page.wrapping_mul(21).wrapping_add(37)) & (PAGES - 1);
        let next_off = next_page * (PAGE_SIZE_4K as usize);
        let ptr = (BENCH_2M_VA as usize + page * (PAGE_SIZE_4K as usize)) as *mut usize;
        unsafe {
            ptr.write_volatile(next_off);
        }
    }

    let run_chase_once = |base_va: u64| -> (u64, bool) {
        let irqs_were_on = arch::are_interrupts_enabled();
        if irqs_were_on {
            arch::cli();
        }
        vmm::flush_tlb_current();
        let t0 = cpu::rdtsc_start();
        let mut off: usize = 0;
        for _ in 0..PAGES {
            let ptr = (base_va as usize + off) as *const usize;
            off = unsafe { ptr.read_volatile() };
        }
        let t1 = cpu::rdtsc_end();
        if irqs_were_on {
            arch::sti();
        }
        core::hint::black_box(off);
        (t1.saturating_sub(t0).max(1), off == 0)
    };

    // 预热数据缓存并验证 512 步指针追逐闭环
    let (_, warm_ok) = run_chase_once(BENCH_2M_VA);

    let mut samples_4k = [0u64; ROUNDS];
    let mut samples_2m = [0u64; ROUNDS];
    let mut cycle_ok = warm_ok;

    for r in 0..ROUNDS {
        if r % 2 == 0 {
            let (c4k, ok4) = run_chase_once(BENCH_4K_VA);
            let (c2m, ok2) = run_chase_once(BENCH_2M_VA);
            samples_4k[r] = c4k;
            samples_2m[r] = c2m;
            cycle_ok &= ok4 && ok2;
        } else {
            let (c2m, ok2) = run_chase_once(BENCH_2M_VA);
            let (c4k, ok4) = run_chase_once(BENCH_4K_VA);
            samples_2m[r] = c2m;
            samples_4k[r] = c4k;
            cycle_ok &= ok4 && ok2;
        }
    }

    let _ = vmm::unmap_2m(VirtAddr::new(BENCH_2M_VA));
    for i in 0..PAGES {
        let _ = vmm::unmap_4k(VirtAddr::new(BENCH_4K_VA + (i as u64) * PAGE_SIZE_4K));
    }
    buddy::free_order(huge_pa, ORDER_2M);

    if !cycle_ok {
        return Err("M4 4K vs 2M pointer-chase cycle integrity mismatch");
    }

    let (med_4k, min_4k, max_4k, iqr_4k) = summarize_samples(&mut samples_4k);
    let (med_2m, min_2m, max_2m, iqr_2m) = summarize_samples(&mut samples_2m);

    Ok(PagingBenchResult {
        rounds: ROUNDS,
        pages_per_round: PAGES as u64,
        cycles_4k_median: med_4k,
        cycles_4k_min: min_4k,
        cycles_4k_max: max_4k,
        cycles_4k_iqr: iqr_4k,
        cycles_2m_median: med_2m,
        cycles_2m_min: min_2m,
        cycles_2m_max: max_2m,
        cycles_2m_iqr: iqr_2m,
        cycles_4k_per_op: med_4k / (PAGES as u64),
        cycles_2m_per_op: med_2m / (PAGES as u64),
    })
}

/// 执行 Suite 1：Memory Suite (4K vs 2M 交替配对指针追逐 + Buddy O0/O9 + SLUB 64B/512B)。
#[inline(never)]
pub(super) fn run_suite_memory() -> Result<MemSuiteReport, &'static str> {
    // 预热 SLUB kmalloc-64 / kmalloc-512 缓存页，避免首次懒分配页帧混入 Buddy 泄露核算
    let layout64 = Layout::from_size_align(64, 64).unwrap();
    let layout512 = Layout::from_size_align(512, 64).unwrap();
    unsafe {
        let p64 = alloc(layout64);
        if !p64.is_null() {
            dealloc(p64, layout64);
        }
        let p512 = alloc(layout512);
        if !p512.is_null() {
            dealloc(p512, layout512);
        }
    }

    let buddy_start = buddy::stats().free_frames;

    // 1. 4 KiB vs 2 MiB Huge Page 交替配对指针追逐冷 TLB 对比
    let paging = bench_4k_vs_2m_cold_tlb()?;
    let huge_speedup_x100 = paging
        .cycles_4k_median
        .saturating_mul(100)
        .checked_div(paging.cycles_2m_median.max(1))
        .unwrap_or(100);

    // 2. Buddy Order 0 (4 KiB) alloc+free 延迟
    const O0_ITERS: u64 = 512;
    let b0_start = cpu::rdtsc_start();
    for _ in 0..O0_ITERS {
        let pa = buddy::alloc_frame().ok_or("Buddy Order 0 alloc failed")?;
        core::hint::black_box(pa);
        buddy::free_frame(pa);
    }
    let b0_end = cpu::rdtsc_end();
    let buddy_o0_cyc = b0_end.saturating_sub(b0_start).max(1) / O0_ITERS;

    // 3. Buddy Order 9 (2 MiB) alloc+free 延迟
    const O9_ITERS: u64 = 64;
    let b9_start = cpu::rdtsc_start();
    for _ in 0..O9_ITERS {
        let pa = buddy::alloc_order(ORDER_2M).ok_or("Buddy Order 9 alloc failed")?;
        core::hint::black_box(pa);
        buddy::free_order(pa, ORDER_2M);
    }
    let b9_end = cpu::rdtsc_end();
    let buddy_o9_cyc = b9_end.saturating_sub(b9_start).max(1) / O9_ITERS;

    // 4. SLUB kmalloc-64 与 kmalloc-512 alloc+free 延迟（1024 次独立热路径实测；遇空指针立即失败中止）
    const SLUB_ITERS: u64 = 1024;
    let s64_0 = cpu::rdtsc_start();
    for _ in 0..SLUB_ITERS {
        unsafe {
            let p = alloc(layout64);
            if p.is_null() {
                return Err("SLUB kmalloc-64 alloc returned null pointer");
            }
            core::hint::black_box(p);
            dealloc(p, layout64);
        }
    }
    let s64_1 = cpu::rdtsc_end();
    let slub_64_cyc = s64_1.saturating_sub(s64_0).max(1) / SLUB_ITERS;

    let s512_0 = cpu::rdtsc_start();
    for _ in 0..SLUB_ITERS {
        unsafe {
            let p = alloc(layout512);
            if p.is_null() {
                return Err("SLUB kmalloc-512 alloc returned null pointer");
            }
            core::hint::black_box(p);
            dealloc(p, layout512);
        }
    }
    let s512_1 = cpu::rdtsc_end();
    let slub_512_cyc = s512_1.saturating_sub(s512_0).max(1) / SLUB_ITERS;

    let buddy_end = buddy::stats().free_frames;
    let buddy_leaked = (buddy_start as isize) - (buddy_end as isize);

    Ok(MemSuiteReport {
        paging,
        huge_speedup_x100,
        buddy_o0_iters: O0_ITERS,
        buddy_o0_cyc_per_op: buddy_o0_cyc,
        buddy_o9_iters: O9_ITERS,
        buddy_o9_cyc_per_op: buddy_o9_cyc,
        slub_64_iters: SLUB_ITERS,
        slub_64_cyc_per_op: slub_64_cyc,
        slub_512_iters: SLUB_ITERS,
        slub_512_cyc_per_op: slub_512_cyc,
        buddy_leaked_frames: buddy_leaked,
    })
}

/// 执行 Suite 2：Scheduler & Sync Suite (RR / MLFQ / EEVDF + 有界 20-tick Mars Pathfinder PIP)。
#[inline(never)]
pub(super) fn run_suite_sched() -> Result<SchedSuiteReport, &'static str> {
    if !pit::is_calibrated() {
        return Err("PIT 100Hz not calibrated");
    }
    let orig = sched::current_policy();
    let res = (|| -> Result<SchedSuiteReport, &'static str> {
        let rr = demo::bench_one_policy(SchedPolicy::Rr)?;
        let mlfq = demo::bench_one_policy(SchedPolicy::Mlfq)?;
        let eevdf = demo::bench_one_policy(SchedPolicy::Eevdf)?;
        let _ = sched::set_policy(orig);

        let pip_off = demo::run_pip_trial(false)?;
        let pip_on = demo::run_pip_trial(true)?;

        let pip_tick_speedup_x10 = if pip_on.high_wait_ticks > 0 {
            (pip_off.high_wait_ticks.saturating_mul(10)) / pip_on.high_wait_ticks
        } else {
            pip_off.high_wait_ticks.saturating_mul(10)
        };
        let pip_cycle_speedup_x100 = pip_off
            .high_wait_cycles
            .saturating_mul(100)
            .checked_div(pip_on.high_wait_cycles.max(1))
            .unwrap_or(100);

        Ok(SchedSuiteReport {
            rr,
            mlfq,
            eevdf,
            pip_off,
            pip_on,
            pip_tick_speedup_x10,
            pip_cycle_speedup_x100,
        })
    })();
    let _ = sched::set_policy(orig);
    res
}

/// 独占创建唯一 ext4 临时基准文件（等价 `O_CREAT | O_EXCL`：绝不预先删除或覆写任意既有路径）。
pub(super) fn create_unique_ext4_scratch() -> Result<(String, u64), &'static str> {
    let tid = sched::current_tid();
    for _ in 0..64u32 {
        let seq = BENCH_SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
        let tsc_lo = (cpu::rdtsc_start() & 0xFFFF_FFFF) as u32;
        let path = format!("/mnt/ext4/m4b_{}_{}_{:08x}.tmp", tid, seq, tsc_lo);
        match vfs::create(&path, 0o644) {
            Ok(meta) => return Ok((path, meta.ino)),
            Err(VfsError::AlreadyExists) => continue,
            Err(_) => return Err("ext4 bench exclusive create failed"),
        }
    }
    Err("ext4 bench could not allocate unique scratch path after 64 attempts")
}

/// 在同一 ext4 锁内按 `(scratch_path, created_ino)` 原子执行 `unlink_bound + sync_all`（消除 stat->unlink TOCTOU），
/// 并在清理后严格以 `Err(VfsError::NotFound)` 核验删除生效。若清理前文件已丢失或 inode 不匹配，直接报错绝不伪报成功。
pub(super) fn cleanup_owned_ext4_scratch(scratch_path: &str, created_ino: u64) -> Result<(u64, bool), &'static str> {
    let u0 = cpu::rdtsc_start();
    vfs::unlink_bound(scratch_path, created_ino)
        .map_err(|_| "ext4 bench atomic unlink_bound failed (missing or inode/type mismatch)")?;
    vfs::sync_all().map_err(|_| "ext4 bench post-unlink sync_all failed")?;
    let u1 = cpu::rdtsc_end();

    let cleaned = matches!(vfs::stat(scratch_path), Err(VfsError::NotFound));
    if !cleaned {
        return Err("ext4 bench scratch path still present after unlink_bound + sync_all");
    }
    Ok((u1.saturating_sub(u0).max(1), cleaned))
}

/// 执行 Suite 3：Storage & Cache Suite (隔离基线 LRU vs Clock + 独占临时文件 ext4 Write/Sync、Cached Read 与 Unlink/Sync)。
#[inline(never)]
pub(super) fn run_suite_storage(tsc_hz: Option<u64>) -> Result<StorageSuiteReport, &'static str> {
    // 1. 严格隔离空白基线的 Page Cache LRU vs Clock 对比微基准
    let cache = page_cache::benchmark_lru_vs_clock().map_err(|_| "page cache benchmark failed")?;

    // 2. 独占创建唯一临时文件（绝不预先 unlink 固定路径，杜绝误删生产文件或空目录）
    let (scratch_path, created_ino) = create_unique_ext4_scratch()?;

    let total_bytes = EXT4_BENCH_BLOCKS * BLOCK_4K;

    // 所有读写/同步路径全程绑定 `created_ino` 并统一汇聚至原子 `unlink_bound + sync_all` 清理
    let io_result: Result<(u64, u64, bool), &'static str> = (|| {
        let mut wr_buf = vec![0u8; BLOCK_4K];
        let mut rd_buf = vec![0u8; BLOCK_4K];

        let w0 = cpu::rdtsc_start();
        for blk in 0..EXT4_BENCH_BLOCKS {
            let tag = (0x4D34_0000u32 | (blk as u32)).to_le_bytes();
            wr_buf[0..4].copy_from_slice(&tag);
            wr_buf[BLOCK_4K - 4..BLOCK_4K].copy_from_slice(&tag);
            let off = (blk * BLOCK_4K) as u64;
            let written = vfs::write_bound(&scratch_path, created_ino, off, &wr_buf)
                .map_err(|_| "ext4 bench write_bound failed")?;
            if written != BLOCK_4K {
                return Err("ext4 bench short write");
            }
        }
        vfs::sync_all().map_err(|_| "ext4 bench sync_all failed")?;
        let w1 = cpu::rdtsc_end();

        let meta_after_write = vfs::stat_bound(&scratch_path, created_ino)
            .map_err(|_| "ext4 bench stat_bound after write failed")?;
        if meta_after_write.file_type != FileType::File
            || meta_after_write.size != total_bytes as u64
        {
            return Err("ext4 bench written file type/size mismatch");
        }

        let mut verified = true;
        let r0 = cpu::rdtsc_start();
        for blk in 0..EXT4_BENCH_BLOCKS {
            let off = (blk * BLOCK_4K) as u64;
            let read_n = vfs::read_bound(&scratch_path, created_ino, off, &mut rd_buf)
                .map_err(|_| "ext4 bench read_bound failed")?;
            let tag = (0x4D34_0000u32 | (blk as u32)).to_le_bytes();
            if read_n != BLOCK_4K
                || rd_buf[0..4] != tag
                || rd_buf[BLOCK_4K - 4..BLOCK_4K] != tag
            {
                verified = false;
            }
        }
        let r1 = cpu::rdtsc_end();

        Ok((
            w1.saturating_sub(w0).max(1),
            r1.saturating_sub(r0).max(1),
            verified,
        ))
    })();

    // 统一收敛清理：无论 I/O 成功或失败均只清理本轮独占创建的 scratch inode 并落盘
    let cleanup_res = cleanup_owned_ext4_scratch(&scratch_path, created_ino);
    let (write_cycles, read_cycles, verified) = io_result?;
    let (unlink_cycles, cleaned) = cleanup_res?;

    let (write_us, write_kib_s, read_us, read_kib_s, unlink_us) = if let Some(hz) = tsc_hz {
        (
            Some(cycles_to_us(write_cycles, hz)),
            Some(kib_per_sec_from_cycles(total_bytes, write_cycles, hz)),
            Some(cycles_to_us(read_cycles, hz)),
            Some(kib_per_sec_from_cycles(total_bytes, read_cycles, hz)),
            Some(cycles_to_us(unlink_cycles, hz)),
        )
    } else {
        (None, None, None, None, None)
    };

    Ok(StorageSuiteReport {
        cache,
        ext4_blocks: EXT4_BENCH_BLOCKS,
        ext4_bytes: total_bytes,
        pit_calibrated: tsc_hz.is_some(),
        ext4_write_cycles: write_cycles,
        ext4_write_us: write_us,
        ext4_write_kib_s: write_kib_s,
        ext4_read_cycles: read_cycles,
        ext4_read_us: read_us,
        ext4_read_kib_s: read_kib_s,
        ext4_unlink_cycles: unlink_cycles,
        ext4_unlink_us: unlink_us,
        ext4_verified: verified,
        ext4_cleaned: cleaned,
    })
}

/// 执行 Suite 4：Ring 3 Isolation & CoW Suite (`/bin/bench_syscall.elf` + 严格零泄露核验)。
#[inline(never)]
pub(super) fn run_suite_ring3() -> Result<Ring3SuiteReport, &'static str> {
    // 1. 预热 1 轮稳定 SLUB 懒分配缓存，再对实测轮次执行严格零泄露校验
    kprintln!("[BENCH][RING3_WARMUP] warming up Ring 3 ELF & slab caches...");
    let (_, warm_rc) = user::run_elf_and_wait("/bin/hello.elf")?;
    if warm_rc != 0 {
        return Err("warmup /bin/hello.elf exited non-zero");
    }
    let (_, warm_cow) = user::run_elf_and_wait("/bin/bench_syscall.elf")?;
    if warm_cow != 0 {
        return Err("warmup /bin/bench_syscall.elf exited non-zero");
    }
    sched::reap_exited();

    let buddy_before = buddy::stats();
    let pc_before = page_cache::stats().cached_pages;
    let rd_before = crate::drivers::block::ramdisk_overlay_frames();
    let slub_before = slub::snapshot();
    let sc_before = user::syscall::total_syscalls();
    let cow_before = address_space::cow_fault_count();

    kprintln!("[BENCH][RING3_MEASURED] running /bin/bench_syscall.elf (1000x SYS_GETPID + 4-page CoW fork)...");
    let t0 = cpu::rdtsc_start();
    let (_, exit_code) = user::run_elf_and_wait("/bin/bench_syscall.elf")?;
    let t1 = cpu::rdtsc_end();

    sched::reap_exited();
    let buddy_after = buddy::stats();
    let pc_after = page_cache::stats().cached_pages;
    let rd_after = crate::drivers::block::ramdisk_overlay_frames();
    let slub_after = slub::snapshot();
    let sc_after = user::syscall::total_syscalls();
    let cow_after = address_space::cow_fault_count();

    // 显式按受控 Page Cache / SLUB Slab / RamDisk Overlay 页帧增量净核算 Buddy 帧差，确证真实 Buddy 泄露严格为 0
    let raw_buddy_delta =
        (buddy_before.free_frames as isize) - (buddy_after.free_frames as isize);
    let pc_pages_delta = (pc_after as isize) - (pc_before as isize);
    let slab_frames_delta =
        (buddy_after.slab_frames as isize) - (buddy_before.slab_frames as isize);
    let ramdisk_delta = (rd_after as isize) - (rd_before as isize);
    let net_buddy_leaked = raw_buddy_delta - pc_pages_delta - slab_frames_delta - ramdisk_delta;

    Ok(Ring3SuiteReport {
        exit_code,
        syscalls_delta: sc_after.saturating_sub(sc_before),
        cow_faults_delta: cow_after.saturating_sub(cow_before),
        wall_cycles: t1.saturating_sub(t0).max(1),
        buddy_leaked_frames: net_buddy_leaked,
        page_cache_pages_delta: pc_pages_delta,
        slub_leaked_objs: (slub_after.total_active_objects as isize)
            - (slub_before.total_active_objects as isize),
        slub_leaked_large_pages: (slub_after.large_active_pages as isize)
            - (slub_before.large_active_pages as isize),
    })
}

