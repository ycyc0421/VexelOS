//! VexelOS M4 可复现全栈定量微基准套件 (`bench-all` + `make bench`)。
//!
//! 严格使用完整串行化硬件时间戳 (`lfence; rdtsc; lfence`，无 `nomem` 屏障) 与纯整数 64/128 位定点数运算
//! （零 XMM / 零浮点指令），顺序执行 4 大子系统评测并输出确定性结构化串口标记 `[BENCH][...]` 与人类可读汇总表：
//! 1. **Memory Suite**: 交替配对轮次 + 指针追逐 4 KiB vs 2 MiB 冷 TLB 对比（中位数与 min/max/IQR）+ Buddy O0/O9 + SLUB 64B/512B；
//! 2. **Scheduler & Sync Suite**: `RR` / `MLFQ` / `EEVDF` 稳态切换与 `Wake2Dispatch` + 有界 20-tick Mars Pathfinder PIP 对比；
//! 3. **Storage & Cache Suite**: 严格隔离空白基线的 Page Cache `LRU` vs `Clock` + 独占唯一临时文件的 `ext4` Write/Sync、Cached Read (incl. verify) 与 Unlink/Sync；
//! 4. **Ring 3 Isolation & CoW Suite**: Ring 3 `/bin/bench_syscall.elf` (`1000x SYS_GETPID` + 4-page CoW `fork()`) + Buddy/SLUB（含页缓存净核算）零泄露门控。

use alloc::alloc::{Layout, alloc, dealloc};
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::arch::{self, cpu, pit};
use crate::console;
use crate::fs::page_cache::{self, CacheBenchResult};
use crate::fs::vfs::{self, FileType, VfsError};
use crate::kprintln;
use crate::mm::addr::{BENCH_2M_VA, BENCH_4K_VA, PAGE_SIZE_4K, PhysAddr, VirtAddr};
use crate::mm::address_space;
use crate::mm::buddy::{self, ORDER_2M};
use crate::mm::slub;
use crate::mm::vmm::{self, PageFlags};
use crate::sched;
use crate::sched::demo::{self, PipTrialResult, PolicyBenchResult};
use crate::sched::task::{PRIO_NORMAL, SpawnConfig};
use crate::sched::trace::SchedPolicy;
use crate::sync::{pip_enabled, set_pip_enabled};
use crate::user;

/// 单调递增临时文件序号，用于独占创建唯一 scratch 文件（绝不触碰或误删已有生产文件）。
static BENCH_SCRATCH_SEQ: AtomicU64 = AtomicU64::new(0);
/// 首次 `demo workload` 预热标记（确保首次冷启动交互运行亦能精确通过 SLUB/Buddy 零泄漏门控）。
static WORKLOAD_WARMED: AtomicBool = AtomicBool::new(false);

/// ext4 顺序 4 KiB 读写块数（32 × 4 KiB = 128 KiB）。
const EXT4_BENCH_BLOCKS: usize = 32;
const BLOCK_4K: usize = 4096;

/// 4 KiB vs 2 MiB 交替配对指针追逐冷 TLB 分页遍历实测结果（单位均为 `TSC ticks`）。
#[derive(Clone, Copy, Debug)]
pub struct PagingBenchResult {
    pub rounds: usize,
    pub pages_per_round: u64,
    pub cycles_4k_median: u64,
    pub cycles_4k_min: u64,
    pub cycles_4k_max: u64,
    pub cycles_4k_iqr: u64,
    pub cycles_2m_median: u64,
    pub cycles_2m_min: u64,
    pub cycles_2m_max: u64,
    pub cycles_2m_iqr: u64,
    pub cycles_4k_per_op: u64,
    pub cycles_2m_per_op: u64,
}

/// Memory Suite 实测汇总。
#[derive(Clone, Copy, Debug)]
pub struct MemSuiteReport {
    pub paging: PagingBenchResult,
    pub huge_speedup_x100: u64,
    pub buddy_o0_iters: u64,
    pub buddy_o0_cyc_per_op: u64,
    pub buddy_o9_iters: u64,
    pub buddy_o9_cyc_per_op: u64,
    pub slub_64_iters: u64,
    pub slub_64_cyc_per_op: u64,
    pub slub_512_iters: u64,
    pub slub_512_cyc_per_op: u64,
    pub buddy_leaked_frames: isize,
}

/// Scheduler & Sync Suite 实测汇总。
#[derive(Clone, Copy, Debug)]
pub struct SchedSuiteReport {
    pub rr: PolicyBenchResult,
    pub mlfq: PolicyBenchResult,
    pub eevdf: PolicyBenchResult,
    pub pip_off: PipTrialResult,
    pub pip_on: PipTrialResult,
    pub pip_tick_speedup_x10: u64,
    pub pip_cycle_speedup_x100: u64,
}

/// Storage & Cache Suite 实测汇总。
#[derive(Clone, Copy, Debug)]
pub struct StorageSuiteReport {
    pub cache: CacheBenchResult,
    pub ext4_blocks: usize,
    pub ext4_bytes: usize,
    #[allow(dead_code)]
    pub pit_calibrated: bool,
    pub ext4_write_cycles: u64,
    pub ext4_write_us: Option<u64>,
    pub ext4_write_kib_s: Option<u64>,
    pub ext4_read_cycles: u64,
    pub ext4_read_us: Option<u64>,
    pub ext4_read_kib_s: Option<u64>,
    pub ext4_unlink_cycles: u64,
    pub ext4_unlink_us: Option<u64>,
    pub ext4_verified: bool,
    pub ext4_cleaned: bool,
}

/// Ring 3 Isolation & CoW Suite 实测汇总。
#[derive(Clone, Copy, Debug)]
pub struct Ring3SuiteReport {
    pub exit_code: i32,
    pub syscalls_delta: u64,
    pub cow_faults_delta: u64,
    pub wall_cycles: u64,
    /// 经受控 Page Cache 常驻页帧增量净核算后的真实 Buddy 泄露帧数（严格应为 0）。
    pub buddy_leaked_frames: isize,
    /// 实测窗口内受控 Page Cache 常驻页帧变化量。
    pub page_cache_pages_delta: isize,
    pub slub_leaked_objs: isize,
    pub slub_leaked_large_pages: isize,
}

/// 跨子系统旗舰端到端闭环（`demo workload` / `/bin/sandbox_pipeline.elf`）实测汇总。
#[derive(Clone, Copy, Debug)]
pub struct WorkloadReport {
    pub rr_sem_wake_cycles: u64,
    pub rr_sem_wake_ticks: u64,
    pub eevdf_sem_wake_cycles: u64,
    pub eevdf_sem_wake_ticks: u64,
    pub pip_off_ticks: u64,
    pub pip_off_cycles: u64,
    pub pip_on_ticks: u64,
    pub pip_on_cycles: u64,
    pub pipeline_exit: i32,
    pub pipeline_wall_cycles: u64,
    pub cow_pf_delta: u64,
    pub cap_enters_delta: u64,
    pub ecapmode_delta: u64,
    pub eacces_delta: u64,
    pub revokes_delta: u64,
    pub btrfs_bytes: u64,
    pub pc_hits_delta: u64,
    pub pc_misses_delta: u64,
    pub pc_writebacks_delta: u64,
    pub buddy_leaked_frames: isize,
    pub slub_leaked_objs: isize,
    pub slub_leaked_large_pages: isize,
    pub scratch_clean: bool,
    pub passed: bool,
}

/// `bench-all` 全套微基准报告。
#[derive(Clone, Copy, Debug)]
#[cfg_attr(not(feature = "qemu-test"), allow(dead_code))]
pub struct BenchAllReport {
    #[allow(dead_code)]
    pub pit_calibrated: bool,
    #[allow(dead_code)]
    pub cpu_mhz: u64,
    #[allow(dead_code)]
    pub tsc_per_tick: u64,
    pub mem: Option<MemSuiteReport>,
    pub sched: Option<SchedSuiteReport>,
    pub storage: Option<StorageSuiteReport>,
    pub ring3: Option<Ring3SuiteReport>,
    pub workload: Option<WorkloadReport>,
    pub agent_demo: Option<crate::agent_bench::AgentDemoReport>,
    pub agent_bench: Option<crate::agent_bench::AgentBenchReport>,
    pub all_ok: bool,
}

/// 高精度 128 位纯整数将 RDTSC 周期转换为微秒（四舍五入，零浮点）。
#[inline]
fn cycles_to_us(cycles: u64, tsc_hz: u64) -> u64 {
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
fn kib_per_sec_from_cycles(total_bytes: usize, cycles: u64, tsc_hz: u64) -> u64 {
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
fn run_suite_memory() -> Result<MemSuiteReport, &'static str> {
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
fn run_suite_sched() -> Result<SchedSuiteReport, &'static str> {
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
fn create_unique_ext4_scratch() -> Result<(String, u64), &'static str> {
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
fn cleanup_owned_ext4_scratch(scratch_path: &str, created_ino: u64) -> Result<(u64, bool), &'static str> {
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
fn run_suite_storage(tsc_hz: Option<u64>) -> Result<StorageSuiteReport, &'static str> {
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
fn run_suite_ring3() -> Result<Ring3SuiteReport, &'static str> {
    // 1. 预热 1 轮稳定 SLUB 懒分配缓存，再对实测轮次执行严格零泄露校验
    kprintln!("[BENCH][RING3_WARMUP] warming up Ring 3 ELF & slab caches...");
    let (_, warm_rc) = user::run_elf_and_wait("/bin/hello.elf")?;
    if warm_rc != 0 {
        return Err("warmup /bin/hello.elf exited non-zero");
    }
    let (_, warm_cow) = user::run_elf_and_wait("/bin/cow_demo.elf")?;
    if warm_cow != 0 {
        return Err("warmup /bin/cow_demo.elf exited non-zero");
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

/// 运行旗舰跨子系统端到端闭环（`demo workload`）：
/// 将 `Btrfs RO 校验快照 -> Capsicum cap_enter/CoW 沙箱 -> EEVDF/PIP 混合负载竞争 -> ext4 JBD2 WAL 持久化校验 -> F1–F4 遥测`
/// 焊为同一因果链，输出单屏结构化汇总、机器可读 `[BENCH][WORKLOAD]` 标记与 `WORKLOAD PASS`。
#[inline(never)]
pub fn run_demo_workload() -> Result<WorkloadReport, &'static str> {
    if !pit::is_calibrated() {
        return Err("PIT 100Hz not calibrated");
    }

    let orig_policy = sched::current_policy();
    let prev_pip = pip_enabled();

    // 确认 Btrfs RO 快照源可读并记录源字节数
    let btrfs_meta = vfs::stat("/mnt/btrfs/snap_ro/manifest.txt")
        .map_err(|_| "workload: /mnt/btrfs/snap_ro/manifest.txt unavailable")?;
    let btrfs_bytes = btrfs_meta.size;

    // 首次冷启动预热 1 轮，仅在预热成功后置位 WORKLOAD_WARMED，避免失败后永久跳过预热
    if !WORKLOAD_WARMED.load(Ordering::Acquire) {
        let (_, warm_rc) = user::run_elf_and_wait("/bin/sandbox_pipeline.elf")?;
        if warm_rc != 0 {
            return Err("workload: warmup /bin/sandbox_pipeline.elf exited non-zero");
        }
        let _ = vfs::sync_all();
        WORKLOAD_WARMED.store(true, Ordering::Release);
    }

    sched::reap_exited();
    let buddy_before = buddy::stats();
    let pc_before = page_cache::stats();
    let rd_before = crate::drivers::block::ramdisk_overlay_frames();
    let slub_before = slub::snapshot();
    let cow_before = address_space::cow_fault_count();
    let audit_before = user::cap::audit_stats();

    let run_res = (|| -> Result<WorkloadReport, &'static str> {
        // Phase A: 基线对照 (RR + PIP OFF)
        let _ = sched::set_policy(SchedPolicy::Rr);
        let (_, rr_sem_cyc, rr_sem_ticks) = demo::bench_sem_wakeup_for_policy(SchedPolicy::Rr)?;
        let pip_off = demo::run_pip_trial(false)?;

        // Phase B: 优化对照 (EEVDF + PIP ON)
        let _ = sched::set_policy(SchedPolicy::Eevdf);
        set_pip_enabled(true);
        let (_, eevdf_sem_cyc, eevdf_sem_ticks) =
            demo::bench_sem_wakeup_for_policy(SchedPolicy::Eevdf)?;
        let pip_on = demo::run_pip_trial(true)?;

        // Phase C: 在 EEVDF + PIP ON 与受控背景 CPU 干扰共存下运行 Ring 3 /bin/sandbox_pipeline.elf
        let stop_bg = Arc::new(AtomicBool::new(false));
        let sb = Arc::clone(&stop_bg);
        let bg_tid = sched::spawn_with_config(
            "wl-bg-cpu",
            SpawnConfig {
                base_prio: PRIO_NORMAL,
                nice: 5,
                slice_ticks: 6,
            },
            move || {
                let mut acc = 0u64;
                while !sb.load(Ordering::Acquire) {
                    acc = acc.wrapping_add(1);
                    core::hint::black_box(acc);
                    if (acc & 0x3FFF) == 0 {
                        sched::yield_now();
                    }
                }
            },
        )
        .map_err(|_| "workload: failed to spawn wl-bg-cpu worker")?;

        let t0 = cpu::rdtsc_start();
        let elf_res = user::run_elf_and_wait("/bin/sandbox_pipeline.elf");
        let t1 = cpu::rdtsc_end();

        stop_bg.store(true, Ordering::Release);
        sched::join(bg_tid);
        drop(stop_bg);

        let (_, pipeline_exit) = elf_res?;
        vfs::sync_all().map_err(|_| "workload: post-pipeline sync_all failed")?;
        sched::reap_exited();

        let scratch_clean = vfs::readdir("/mnt/ext4")
            .map(|entries| !entries.iter().any(|e| e.name.starts_with(".wl_")))
            .unwrap_or(false);

        let buddy_after = buddy::stats();
        let pc_after = page_cache::stats();
        let rd_after = crate::drivers::block::ramdisk_overlay_frames();
        let slub_after = slub::snapshot();
        let cow_after = address_space::cow_fault_count();
        let audit_after = user::cap::audit_stats();

        let raw_buddy_delta =
            (buddy_before.free_frames as isize) - (buddy_after.free_frames as isize);
        let pc_pages_delta = (pc_after.cached_pages as isize) - (pc_before.cached_pages as isize);
        let slab_frames_delta =
            (buddy_after.slab_frames as isize) - (buddy_before.slab_frames as isize);
        let ramdisk_delta = (rd_after as isize) - (rd_before as isize);
        let net_buddy_leaked =
            raw_buddy_delta - pc_pages_delta - slab_frames_delta - ramdisk_delta;
        let slub_leaked_objs = (slub_after.total_active_objects as isize)
            - (slub_before.total_active_objects as isize);
        let slub_leaked_large_pages = (slub_after.large_active_pages as isize)
            - (slub_before.large_active_pages as isize);

        let cow_pf_delta = cow_after.saturating_sub(cow_before);
        let cap_enters_delta = audit_after
            .cap_mode_enters
            .saturating_sub(audit_before.cap_mode_enters);
        let ecapmode_delta = audit_after
            .cap_mode_denials
            .saturating_sub(audit_before.cap_mode_denials);
        let eacces_delta = audit_after
            .cap_denials
            .saturating_sub(audit_before.cap_denials);
        let revokes_delta = audit_after.revokes.saturating_sub(audit_before.revokes);

        let passed = pipeline_exit == 0
            && scratch_clean
            && pip_off.high_wait_ticks > pip_on.high_wait_ticks
            && eevdf_sem_cyc < rr_sem_cyc
            && cow_pf_delta >= 2
            && cap_enters_delta >= 1
            && ecapmode_delta >= 1
            && eacces_delta >= 1
            && revokes_delta >= 2
            && net_buddy_leaked == 0
            && slub_leaked_objs == 0
            && slub_leaked_large_pages == 0;

        Ok(WorkloadReport {
            rr_sem_wake_cycles: rr_sem_cyc,
            rr_sem_wake_ticks: rr_sem_ticks,
            eevdf_sem_wake_cycles: eevdf_sem_cyc,
            eevdf_sem_wake_ticks: eevdf_sem_ticks,
            pip_off_ticks: pip_off.high_wait_ticks,
            pip_off_cycles: pip_off.high_wait_cycles,
            pip_on_ticks: pip_on.high_wait_ticks,
            pip_on_cycles: pip_on.high_wait_cycles,
            pipeline_exit,
            pipeline_wall_cycles: t1.saturating_sub(t0).max(1),
            cow_pf_delta,
            cap_enters_delta,
            ecapmode_delta,
            eacces_delta,
            revokes_delta,
            btrfs_bytes,
            pc_hits_delta: pc_after.hits.saturating_sub(pc_before.hits),
            pc_misses_delta: pc_after.misses.saturating_sub(pc_before.misses),
            pc_writebacks_delta: pc_after.writebacks.saturating_sub(pc_before.writebacks),
            buddy_leaked_frames: net_buddy_leaked,
            slub_leaked_objs,
            slub_leaked_large_pages,
            scratch_clean,
            passed,
        })
    })();

    // 恢复原调度策略与 PIP 状态
    let _ = sched::set_policy(orig_policy);
    set_pip_enabled(prev_pip);

    let rep = run_res?;
    print_workload_report(&rep);
    Ok(rep)
}

/// 单屏结构化打印旗舰端到端闭环汇总（同时输出机器可读 `[BENCH][WORKLOAD]` 与 `WORKLOAD PASS/FAIL`）。
pub fn print_workload_report(w: &WorkloadReport) {
    console::with_batch(|| {
        kprintln!("\x1b[1;36m=== VexelOS End-to-End Auditable Workload Closure (Btrfs RO -> Capsicum/CoW -> EEVDF/PIP -> ext4 WAL) ===\x1b[0m");
        kprintln!(
            "  [Sched/PIP] RR+PIP_OFF   : SemWake2Dispatch={} cyc ({}t) | PIP_Wait={}t ({} cyc)",
            w.rr_sem_wake_cycles, w.rr_sem_wake_ticks, w.pip_off_ticks, w.pip_off_cycles
        );
        kprintln!(
            "  [Sched/PIP] EEVDF+PIP_ON : SemWake2Dispatch={} cyc ({}t) | PIP_Wait={}t ({} cyc)",
            w.eevdf_sem_wake_cycles, w.eevdf_sem_wake_ticks, w.pip_on_ticks, w.pip_on_cycles
        );
        kprintln!(
            "  [Isolation] /bin/sandbox_pipeline.elf: exit={} wall={} cyc | cow_pf=+{} | cap_enter=+{} ECAPMODE=+{} EACCES=+{} revokes=+{}",
            w.pipeline_exit,
            w.pipeline_wall_cycles,
            w.cow_pf_delta,
            w.cap_enters_delta,
            w.ecapmode_delta,
            w.eacces_delta,
            w.revokes_delta
        );
        kprintln!(
            "  [Storage]   Btrfs RO ({}B CRC32C) -> ext4 JBD2 WAL (verified, clean={}) | PageCache hits=+{} misses=+{} wb=+{}",
            w.btrfs_bytes, w.scratch_clean, w.pc_hits_delta, w.pc_misses_delta, w.pc_writebacks_delta
        );
        kprintln!(
            "  [Zero-Leak] buddy_leaked={} frames | slub_leaked={} objs | slub_large_leaked={} pages",
            w.buddy_leaked_frames, w.slub_leaked_objs, w.slub_leaked_large_pages
        );
        kprintln!(
            "[BENCH][WORKLOAD] rr_sem_cyc={} rr_sem_ticks={} eevdf_sem_cyc={} eevdf_sem_ticks={} pip_off_ticks={} pip_off_cyc={} pip_on_ticks={} pip_on_cyc={} exit={} wall_cyc={} cow_pf={} cap_enter={} ecapmode={} eacces={} revokes={} btrfs_bytes={} pc_hits={} pc_misses={} pc_wb={} buddy_leaked={} slub_leaked={} slub_large_leaked={} scratch_clean={} status={}",
            w.rr_sem_wake_cycles,
            w.rr_sem_wake_ticks,
            w.eevdf_sem_wake_cycles,
            w.eevdf_sem_wake_ticks,
            w.pip_off_ticks,
            w.pip_off_cycles,
            w.pip_on_ticks,
            w.pip_on_cycles,
            w.pipeline_exit,
            w.pipeline_wall_cycles,
            w.cow_pf_delta,
            w.cap_enters_delta,
            w.ecapmode_delta,
            w.eacces_delta,
            w.revokes_delta,
            w.btrfs_bytes,
            w.pc_hits_delta,
            w.pc_misses_delta,
            w.pc_writebacks_delta,
            w.buddy_leaked_frames,
            w.slub_leaked_objs,
            w.slub_leaked_large_pages,
            w.scratch_clean,
            if w.passed { "pass" } else { "fail" },
        );
        if w.passed {
            kprintln!(
                "  \x1b[1;32mWORKLOAD PASS\x1b[0m  (Press \x1b[33mF1-F4\x1b[0m now to inspect live Memory/VMM/Sched/Audit evidence from this run)"
            );
        } else {
            kprintln!("  \x1b[1;31mWORKLOAD FAIL\x1b[0m");
        }
    });
}

/// 运行完整定量微基准套件（4 项单维微基准 + 旗舰端到端 `demo workload` 闭环）并输出自动化串口标记。
#[inline(never)]
pub fn run_all_benchmarks() -> BenchAllReport {
    let cpu_feat = cpu::features();
    let cpu_st = cpu::active_state();
    let pit_calibrated = pit::is_calibrated();
    let tsc_per_tick = pit::tsc_per_tick();
    let cpu_mhz = if pit_calibrated {
        pit::estimated_cpu_mhz()
    } else {
        0
    };
    let tsc_hz: Option<u64> = if pit_calibrated && tsc_per_tick > 0 {
        tsc_per_tick.checked_mul(pit::PIT_FREQ_HZ as u64)
    } else {
        None
    };

    kprintln!("\x1b[1;36m========================================================================================\x1b[0m");
    kprintln!("\x1b[1;37m  VexelOS v0.7.0 Reproducible Quantitative Microbenchmark Suite (Serialized RDTSC)\x1b[0m");
    kprintln!("\x1b[1;36m========================================================================================\x1b[0m");
    if let Some(hz) = tsc_hz {
        kprintln!(
            "[BENCH][BEGIN] cpu_vendor={} pit_cal=true est_mhz={} tsc_per_tick={} tsc_hz={} nx={} pcid_cap={} pcide_active={} smep={}",
            cpu_st.vendor_str().trim(),
            cpu_mhz,
            tsc_per_tick,
            hz,
            cpu_st.nxe_enabled,
            cpu_feat.pcid,
            cpu_st.pcide_enabled,
            cpu_st.smep_enabled
        );
    } else {
        kprintln!(
            "[BENCH][BEGIN] cpu_vendor={} pit_cal=false est_mhz=na tsc_per_tick=na tsc_hz=na nx={} pcid_cap={} pcide_active={} smep={}",
            cpu_st.vendor_str().trim(),
            cpu_st.nxe_enabled,
            cpu_feat.pcid,
            cpu_st.pcide_enabled,
            cpu_st.smep_enabled
        );
    }

    // Suite 1: Memory
    let mem = match run_suite_memory() {
        Ok(m) => {
            kprintln!("\x1b[1;36m--- Suite 1: Memory (Alternating Pointer-Chase 4K vs 2M, Buddy O0/O9, SLUB 64B/512B) ---\x1b[0m");
            kprintln!(
                "  4 KiB Paging ({}x{} chase): med={} cyc ({} cyc/touch) | min={} max={} iqr={} ticks",
                m.paging.rounds,
                m.paging.pages_per_round,
                m.paging.cycles_4k_median,
                m.paging.cycles_4k_per_op,
                m.paging.cycles_4k_min,
                m.paging.cycles_4k_max,
                m.paging.cycles_4k_iqr
            );
            kprintln!(
                "  2 MiB Huge   ({}x{} chase): med={} cyc ({} cyc/touch) | min={} max={} iqr={} | speedup={}.{:02}x",
                m.paging.rounds,
                m.paging.pages_per_round,
                m.paging.cycles_2m_median,
                m.paging.cycles_2m_per_op,
                m.paging.cycles_2m_min,
                m.paging.cycles_2m_max,
                m.paging.cycles_2m_iqr,
                m.huge_speedup_x100 / 100,
                m.huge_speedup_x100 % 100
            );
            kprintln!(
                "  Buddy Order 0 ({} iters)   : {} cyc/alloc+free",
                m.buddy_o0_iters, m.buddy_o0_cyc_per_op
            );
            kprintln!(
                "  Buddy Order 9 ({} iters)    : {} cyc/alloc+free",
                m.buddy_o9_iters, m.buddy_o9_cyc_per_op
            );
            kprintln!(
                "  SLUB kmalloc-64  ({} iters): {} cyc/alloc+free",
                m.slub_64_iters, m.slub_64_cyc_per_op
            );
            kprintln!(
                "  SLUB kmalloc-512 ({} iters): {} cyc/alloc+free",
                m.slub_512_iters, m.slub_512_cyc_per_op
            );
            kprintln!(
                "[BENCH][MEM] rounds={} pages={} cyc4k_med={} cyc4k_min={} cyc4k_max={} cyc4k_iqr={} cyc4k_op={} cyc2m_med={} cyc2m_min={} cyc2m_max={} cyc2m_iqr={} cyc2m_op={} speedup_x100={} buddy_o0_cyc={} buddy_o9_cyc={} slub64_cyc={} slub512_cyc={} buddy_leaked={}",
                m.paging.rounds,
                m.paging.pages_per_round,
                m.paging.cycles_4k_median,
                m.paging.cycles_4k_min,
                m.paging.cycles_4k_max,
                m.paging.cycles_4k_iqr,
                m.paging.cycles_4k_per_op,
                m.paging.cycles_2m_median,
                m.paging.cycles_2m_min,
                m.paging.cycles_2m_max,
                m.paging.cycles_2m_iqr,
                m.paging.cycles_2m_per_op,
                m.huge_speedup_x100,
                m.buddy_o0_cyc_per_op,
                m.buddy_o9_cyc_per_op,
                m.slub_64_cyc_per_op,
                m.slub_512_cyc_per_op,
                m.buddy_leaked_frames,
            );
            Some(m)
        }
        Err(e) => {
            kprintln!("\x1b[33m[BENCH][MEM] FAILED:\x1b[0m {}", e);
            None
        }
    };

    // Suite 2: Scheduler & Sync
    let sched_rep = match run_suite_sched() {
        Ok(s) => {
            kprintln!("\x1b[1;36m--- Suite 2: Scheduler (RR/MLFQ/EEVDF) & Bounded 20-Tick Mars Pathfinder PIP ---\x1b[0m");
            kprintln!("  Policy   SteadySw   Switch(cyc/sw)   Irq0Wake(cyc)   SemWake2Dispatch(cyc)   SemTicks");
            for r in [s.rr, s.mlfq, s.eevdf] {
                kprintln!(
                    "  {:<6}   {:8}   {:14}   {:13}   {:21}   {:8}",
                    r.policy.short_name(),
                    r.steady_switches,
                    r.steady_cycles_per_switch,
                    r.wake_avg_cycles,
                    r.sem_wake_avg_cycles,
                    r.sem_wake_total_ticks
                );
                kprintln!(
                    "[BENCH][SCHED_POL] policy={} steady_sw={} cyc_per_sw={} wake_samples={} wake_avg_cyc={} wake_ticks={} sem_wake_samples={} sem_wake_avg_cyc={} sem_wake_ticks={}",
                    r.policy.short_name(),
                    r.steady_switches,
                    r.steady_cycles_per_switch,
                    r.wake_samples,
                    r.wake_avg_cycles,
                    r.wake_total_ticks,
                    r.sem_wake_samples,
                    r.sem_wake_avg_cycles,
                    r.sem_wake_total_ticks
                );
            }
            kprintln!(
                "  PIP OFF (20t trial): high_wait={} ticks ({} ms, {} cycles) | inherits={} restores={}",
                s.pip_off.high_wait_ticks,
                s.pip_off.high_wait_ticks * 10,
                s.pip_off.high_wait_cycles,
                s.pip_off.pip_inherits,
                s.pip_off.pip_restores
            );
            kprintln!(
                "  PIP ON  (20t trial): high_wait={} ticks ({} ms, {} cycles) | inherits={} restores={} | speedup=~{}.{}x ticks ({}.{:02}x cyc)",
                s.pip_on.high_wait_ticks,
                s.pip_on.high_wait_ticks * 10,
                s.pip_on.high_wait_cycles,
                s.pip_on.pip_inherits,
                s.pip_on.pip_restores,
                s.pip_tick_speedup_x10 / 10,
                s.pip_tick_speedup_x10 % 10,
                s.pip_cycle_speedup_x100 / 100,
                s.pip_cycle_speedup_x100 % 100,
            );
            kprintln!(
                "[BENCH][PIP] off_ticks={} off_cycles={} on_ticks={} on_cycles={} on_inherits={} on_restores={} tick_speedup_x10={} cyc_speedup_x100={}",
                s.pip_off.high_wait_ticks,
                s.pip_off.high_wait_cycles,
                s.pip_on.high_wait_ticks,
                s.pip_on.high_wait_cycles,
                s.pip_on.pip_inherits,
                s.pip_on.pip_restores,
                s.pip_tick_speedup_x10,
                s.pip_cycle_speedup_x100,
            );
            Some(s)
        }
        Err(e) => {
            kprintln!("\x1b[33m[BENCH][SCHED] FAILED:\x1b[0m {}", e);
            None
        }
    };

    // Suite 3: Storage & Cache
    let storage = match run_suite_storage(tsc_hz) {
        Ok(st) => {
            let lru_pm = (st.cache.lru_hits * 1000) / st.cache.total_ops.max(1);
            let clk_pm = (st.cache.clock_hits * 1000) / st.cache.total_ops.max(1);
            kprintln!("\x1b[1;36m--- Suite 3: Storage & Page Cache (Isolated LRU vs Clock + ext4 Seq I/O) ---\x1b[0m");
            kprintln!(
                "  PageCache LRU   (cap={}, {} ops, isolated): hits={} misses={} hit_rate={}.{}% evictions={}",
                st.cache.cache_pages,
                st.cache.total_ops,
                st.cache.lru_hits,
                st.cache.lru_misses,
                lru_pm / 10,
                lru_pm % 10,
                st.cache.lru_evictions
            );
            kprintln!(
                "  PageCache Clock (cap={}, {} ops, isolated): hits={} misses={} hit_rate={}.{}% evictions={}",
                st.cache.cache_pages,
                st.cache.total_ops,
                st.cache.clock_hits,
                st.cache.clock_misses,
                clk_pm / 10,
                clk_pm % 10,
                st.cache.clock_evictions
            );
            if let (Some(wus), Some(wkibs), Some(rus), Some(rkibs), Some(uus)) = (
                st.ext4_write_us,
                st.ext4_write_kib_s,
                st.ext4_read_us,
                st.ext4_read_kib_s,
                st.ext4_unlink_us,
            ) {
                kprintln!(
                    "  ext4 Seq Write + sync_all ({}x4K = {} KiB)        : {} cyc (~{} us, {} KiB/s)",
                    st.ext4_blocks,
                    st.ext4_bytes / 1024,
                    st.ext4_write_cycles,
                    wus,
                    wkibs
                );
                kprintln!(
                    "  Warm-Cache VFS/ext4 Read+Verify ({} KiB, RAM hit): {} cyc (~{} us, {} KiB/s) | verified={}",
                    st.ext4_bytes / 1024,
                    st.ext4_read_cycles,
                    rus,
                    rkibs,
                    st.ext4_verified
                );
                kprintln!(
                    "  ext4 Unlink + sync_all                            : {} cyc (~{} us) | cleaned={}",
                    st.ext4_unlink_cycles,
                    uus,
                    st.ext4_cleaned
                );
                kprintln!(
                    "[BENCH][EXT4] blocks={} bytes={} pit_cal=true wr_cycles={} wr_us={} wr_kibs={} rd_cycles={} rd_us={} rd_kibs={} unlink_cycles={} unlink_us={} verified={} cleaned={}",
                    st.ext4_blocks,
                    st.ext4_bytes,
                    st.ext4_write_cycles,
                    wus,
                    wkibs,
                    st.ext4_read_cycles,
                    rus,
                    rkibs,
                    st.ext4_unlink_cycles,
                    uus,
                    st.ext4_verified,
                    st.ext4_cleaned,
                );
            } else {
                kprintln!(
                    "  ext4 Seq Write + sync_all ({}x4K = {} KiB)        : {} cyc (PIT uncalibrated: us/KiB/s omitted)",
                    st.ext4_blocks,
                    st.ext4_bytes / 1024,
                    st.ext4_write_cycles
                );
                kprintln!(
                    "  Cached VFS/ext4 Read (incl. verify, {} KiB)       : {} cyc | verified={}",
                    st.ext4_bytes / 1024,
                    st.ext4_read_cycles,
                    st.ext4_verified
                );
                kprintln!(
                    "  ext4 Unlink + sync_all                            : {} cyc | cleaned={}",
                    st.ext4_unlink_cycles,
                    st.ext4_cleaned
                );
                kprintln!(
                    "[BENCH][EXT4] blocks={} bytes={} pit_cal=false wr_cycles={} wr_us=na wr_kibs=na rd_cycles={} rd_us=na rd_kibs=na unlink_cycles={} unlink_us=na verified={} cleaned={}",
                    st.ext4_blocks,
                    st.ext4_bytes,
                    st.ext4_write_cycles,
                    st.ext4_read_cycles,
                    st.ext4_unlink_cycles,
                    st.ext4_verified,
                    st.ext4_cleaned,
                );
            }
            kprintln!(
                "[BENCH][CACHE] cap={} ops={} lru_hits={} lru_misses={} lru_pm={} lru_evict={} clock_hits={} clock_misses={} clock_pm={} clock_evict={}",
                st.cache.cache_pages,
                st.cache.total_ops,
                st.cache.lru_hits,
                st.cache.lru_misses,
                lru_pm,
                st.cache.lru_evictions,
                st.cache.clock_hits,
                st.cache.clock_misses,
                clk_pm,
                st.cache.clock_evictions,
            );
            Some(st)
        }
        Err(e) => {
            kprintln!("\x1b[33m[BENCH][FS] FAILED:\x1b[0m {}", e);
            None
        }
    };

    // Suite 4: Ring 3 Isolation & CoW
    let ring3 = match run_suite_ring3() {
        Ok(r) => {
            kprintln!("\x1b[1;36m--- Suite 4: Ring 3 SYSCALL, CoW fork() & Zero-Leak Verification ---\x1b[0m");
            kprintln!(
                "  /bin/bench_syscall.elf: exit={} | syscalls=+{} | cow_pf=+{} | wall={} cyc",
                r.exit_code, r.syscalls_delta, r.cow_faults_delta, r.wall_cycles
            );
            kprintln!(
                "  Zero-Leak Check       : buddy_leaked_net={} (pc_delta={}) | slub_leaked_objs={} | slub_large_leaked={}",
                r.buddy_leaked_frames,
                r.page_cache_pages_delta,
                r.slub_leaked_objs,
                r.slub_leaked_large_pages
            );
            kprintln!(
                "[BENCH][RING3] exit={} syscalls_delta={} cow_pf_delta={} wall_cycles={} buddy_leaked={} pc_delta={} slub_leaked={} slub_large_leaked={}",
                r.exit_code,
                r.syscalls_delta,
                r.cow_faults_delta,
                r.wall_cycles,
                r.buddy_leaked_frames,
                r.page_cache_pages_delta,
                r.slub_leaked_objs,
                r.slub_leaked_large_pages,
            );
            Some(r)
        }
        Err(e) => {
            kprintln!("\x1b[33m[BENCH][RING3] FAILED:\x1b[0m {}", e);
            None
        }
    };

    // Suite 5: End-to-End Auditable Workload Closure (`demo workload`)
    let workload = match run_demo_workload() {
        Ok(w) => Some(w),
        Err(e) => {
            kprintln!("\x1b[33m[BENCH][WORKLOAD] FAILED:\x1b[0m {}", e);
            None
        }
    };

    // Suite 6: M7 AI-Native Execution Kernel Closure (`demo agent`) & Quantitative Suite (`bench-agent` B1-B4)
    let agent_demo = match crate::agent_bench::run_demo_agent() {
        Ok(d) => Some(d),
        Err(e) => {
            kprintln!("\x1b[33m[BENCH][AGENT_DEMO] FAILED:\x1b[0m {}", e);
            None
        }
    };
    let agent_bench = match crate::agent_bench::run_bench_agent() {
        Ok(ab) => Some(ab),
        Err(e) => {
            kprintln!("\x1b[33m[BENCH][AGENT_B] FAILED:\x1b[0m {}", e);
            None
        }
    };

    // Fail-Closed 门禁：仅当全部 4 大套件与端到端 workload 闭环均运行成功、核心不变量满足且真实泄露严格为 0 时方输出 status=ok
    let mem_ok = mem.is_some_and(|m| {
        m.buddy_leaked_frames == 0
            && m.paging.cycles_4k_median > 0
            && m.paging.cycles_2m_median > 0
            && m.buddy_o0_cyc_per_op > 0
            && m.buddy_o9_cyc_per_op > 0
            && m.slub_64_cyc_per_op > 0
            && m.slub_512_cyc_per_op > 0
    });
    let sched_ok = sched_rep.is_some_and(|s| {
        s.rr.steady_switches > 0
            && s.mlfq.steady_switches > 0
            && s.eevdf.steady_switches > 0
            && s.rr.wake_samples > 0
            && s.mlfq.wake_samples > 0
            && s.eevdf.wake_samples > 0
            && s.rr.sem_wake_samples > 0
            && s.mlfq.sem_wake_samples > 0
            && s.eevdf.sem_wake_samples > 0
            && s.mlfq.sem_wake_avg_cycles < s.rr.sem_wake_avg_cycles
            && s.eevdf.sem_wake_avg_cycles < s.rr.sem_wake_avg_cycles
            && s.pip_on.pip_inherits >= 1
            && s.pip_on.pip_restores >= 1
            && s.pip_off.high_wait_ticks > s.pip_on.high_wait_ticks
    });
    let storage_ok = storage.is_some_and(|st| {
        st.ext4_verified
            && st.ext4_cleaned
            && st.ext4_write_cycles > 0
            && st.ext4_read_cycles > 0
            && st.ext4_unlink_cycles > 0
            && st.cache.total_ops > 0
            && st.cache.lru_hits > 0
            && st.cache.clock_hits > 0
            && st.cache.lru_evictions > 0
            && st.cache.clock_evictions > 0
            && st.cache.lru_evictions == st.cache.lru_misses.saturating_sub(st.cache.cache_pages as u64)
            && st.cache.clock_evictions == st.cache.clock_misses.saturating_sub(st.cache.cache_pages as u64)
    });
    let ring3_ok = ring3.is_some_and(|r| {
        r.exit_code == 0
            && r.syscalls_delta >= 1000
            && r.cow_faults_delta >= 4
            && r.buddy_leaked_frames == 0
            && r.slub_leaked_objs == 0
            && r.slub_leaked_large_pages == 0
    });
    let workload_ok = workload.is_some_and(|w| w.passed);
    let agent_demo_ok = agent_demo.is_some_and(|d| d.passed);
    let agent_bench_ok = agent_bench.is_some_and(|ab| ab.all_ok);

    let all_ok =
        mem_ok && sched_ok && storage_ok && ring3_ok && workload_ok && agent_demo_ok && agent_bench_ok;
    if all_ok {
        kprintln!("[BENCH][END] status=ok");
    } else {
        kprintln!(
            "[BENCH][END] status=fail mem_ok={} sched_ok={} storage_ok={} ring3_ok={} workload_ok={} agent_demo_ok={} agent_bench_ok={}",
            mem_ok, sched_ok, storage_ok, ring3_ok, workload_ok, agent_demo_ok, agent_bench_ok
        );
    }

    BenchAllReport {
        pit_calibrated,
        cpu_mhz,
        tsc_per_tick,
        mem,
        sched: sched_rep,
        storage,
        ring3,
        workload,
        agent_demo,
        agent_bench,
        all_ok,
    }
}
