//! VexelOS M4 可复现全栈定量微基准套件 (`bench-all` + `make bench`)。
//!
//! 严格使用硬件串行化时间戳 (`lfence; rdtsc`) 与纯整数定点数运算（零 XMM / 零浮点指令），
//! 顺序执行 4 大子系统评测并输出确定性结构化串口标记 `[BENCH][...]` 与人类可读汇总表：
//! 1. **Memory Suite**: 4 KiB vs 2 MiB Huge Page 跨页访存对比 + Buddy Order 0 / Order 9 分配释放延迟 + SLUB `kmalloc-64` / `kmalloc-512` 延迟；
//! 2. **Scheduler & Sync Suite**: `RR` / `MLFQ` / `EEVDF` 稳态上下文切换与真实 `Wake2Dispatch` 延迟 + Mars Pathfinder `PIP OFF` vs `PIP ON` 对比；
//! 3. **Storage & Cache Suite**: Page Cache `LRU` vs `Clock` 命中率对比 + `ext4` 顺序 4 KiB 读写吞吐（完毕彻底清理临时文件确保 `e2fsck -fn == 0`）；
//! 4. **Ring 3 Isolation & CoW Suite**: Ring 3 `/bin/bench_syscall.elf` (`1000x SYS_GETPID` + 4-page CoW `fork()`) + Buddy & SLUB 零泄露核验。

use alloc::alloc::{Layout, alloc, dealloc};
use alloc::vec;

use crate::arch::{cpu, pit};
use crate::fs::page_cache::{self, CacheBenchResult};
use crate::fs::vfs;
use crate::kprintln;
use crate::mm::addr::{BENCH_2M_VA, BENCH_4K_VA, PAGE_SIZE_4K, PhysAddr, VirtAddr};
use crate::mm::address_space;
use crate::mm::buddy::{self, ORDER_2M};
use crate::mm::slub;
use crate::mm::vmm::{self, PageFlags};
use crate::sched;
use crate::sched::demo::{self, PipTrialResult, PolicyBenchResult};
use crate::sched::trace::SchedPolicy;
use crate::user;

/// 临时 ext4 吞吐测试文件路径（测试完毕后立即 `unlink` + `sync_all` 保持磁盘镜像洁净）。
const EXT4_BENCH_PATH: &str = "/mnt/ext4/m4_bench.tmp";
/// ext4 顺序 4 KiB 读写块数（32 × 4 KiB = 128 KiB）。
const EXT4_BENCH_BLOCKS: usize = 32;
const BLOCK_4K: usize = 4096;

/// 4 KiB vs 2 MiB 冷 TLB 分页遍历实测结果。
#[derive(Clone, Copy, Debug)]
pub struct PagingBenchResult {
    pub touches: u64,
    pub cycles_4k_total: u64,
    pub cycles_2m_total: u64,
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
    pub ext4_write_cycles: u64,
    pub ext4_write_us: u64,
    pub ext4_write_kib_s: u64,
    pub ext4_read_cycles: u64,
    pub ext4_read_us: u64,
    pub ext4_read_kib_s: u64,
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
    pub buddy_leaked_frames: isize,
    pub slub_leaked_objs: isize,
    pub slub_leaked_large_pages: isize,
}

/// `bench-all` 全套微基准报告。
#[derive(Clone, Copy, Debug)]
#[cfg_attr(not(feature = "qemu-test"), allow(dead_code))]
pub struct BenchAllReport {
    #[allow(dead_code)]
    pub cpu_mhz: u64,
    #[allow(dead_code)]
    pub tsc_per_tick: u64,
    pub mem: Option<MemSuiteReport>,
    pub sched: Option<SchedSuiteReport>,
    pub storage: Option<StorageSuiteReport>,
    pub ring3: Option<Ring3SuiteReport>,
}

/// 纯整数将 RDTSC 周期转换为微秒（`1 tick = 10 ms = 10_000 us`），防止溢出且零浮点。
#[inline]
fn cycles_to_us(cycles: u64, tsc_per_tick: u64) -> u64 {
    let tpt = tsc_per_tick.max(1);
    if cycles <= u64::MAX / 10_000 {
        (cycles * 10_000 / tpt).max(1)
    } else {
        ((cycles / tpt).saturating_mul(10_000)).max(1)
    }
}

/// 纯整数计算 `KiB/s` 吞吐率（`total_kib * 1_000_000 / elapsed_us`）。
#[inline]
fn kib_per_sec(total_kib: u64, elapsed_us: u64) -> u64 {
    total_kib
        .saturating_mul(1_000_000)
        .checked_div(elapsed_us.max(1))
        .unwrap_or(0)
}

/// 4 KiB vs 2 MiB 冷 TLB 跨页访存对比：每轮扫描前刷新 CR3 TLB，真实放大 512×4K 4 级页表遍历 vs 1×2M 3 级大页 TLB 命中差距。
fn bench_4k_vs_2m_cold_tlb() -> Result<PagingBenchResult, &'static str> {
    let huge_pa =
        buddy::alloc_order(ORDER_2M).ok_or("Order 9 (2 MiB) unavailable due to fragmentation")?;
    let rw_nx = PageFlags::PRESENT | PageFlags::WRITABLE | PageFlags::NO_EXECUTE;

    for i in 0..512u64 {
        if vmm::map_4k(
            VirtAddr::new(BENCH_4K_VA + i * PAGE_SIZE_4K),
            PhysAddr::new(huge_pa.as_u64() + i * PAGE_SIZE_4K),
            rw_nx,
        )
        .is_err()
        {
            for j in 0..i {
                let _ = vmm::unmap_4k(VirtAddr::new(BENCH_4K_VA + j * PAGE_SIZE_4K));
            }
            buddy::free_order(huge_pa, ORDER_2M);
            return Err("vmm::map_4k failed during M4 paging bench");
        }
    }
    if vmm::map_2m(VirtAddr::new(BENCH_2M_VA), huge_pa, rw_nx).is_err() {
        for j in 0..512u64 {
            let _ = vmm::unmap_4k(VirtAddr::new(BENCH_4K_VA + j * PAGE_SIZE_4K));
        }
        buddy::free_order(huge_pa, ORDER_2M);
        return Err("vmm::map_2m failed during M4 paging bench");
    }

    // 预热数据缓存，避免首次冷 DRAM 访存掩盖 TLB 差异
    for i in 0..512u64 {
        let ptr = (BENCH_2M_VA + i * PAGE_SIZE_4K) as *mut u64;
        unsafe {
            ptr.write_volatile(i);
        }
    }

    const PASSES: u64 = 16;
    const PAGES: u64 = 512;
    const TOUCHES: u64 = PASSES * PAGES;

    // 1) 4 KiB 映射：每轮先执行 CR3 TLB 失效（不计入耗时），随后逐页访问 512 个 4 KiB 页触发 512 次 4 级页表遍历
    let mut cycles_4k_total: u64 = 0;
    let mut sum_4k: u64 = 0;
    for p in 0..PASSES {
        vmm::flush_tlb_current();
        let t0 = cpu::rdtsc_ordered();
        for i in 0..PAGES {
            // 素数步长遍历 512 页，抑制硬件步长预取器掩盖 TLB 缺失
            let idx = (i.wrapping_mul(17)) & 511;
            let ptr = (BENCH_4K_VA + idx * PAGE_SIZE_4K) as *mut u64;
            unsafe {
                ptr.write_volatile(p.wrapping_add(idx));
                sum_4k = sum_4k.wrapping_add(ptr.read_volatile());
            }
        }
        let t1 = cpu::rdtsc_ordered();
        cycles_4k_total = cycles_4k_total.saturating_add(t1.saturating_sub(t0));
    }
    let cycles_4k_total = cycles_4k_total.max(1);

    // 2) 2 MiB 大页映射：同样每轮先刷新 TLB，但 512 次跨页访问仅触发 1 次 3 级大页 TLB 填充！
    let mut cycles_2m_total: u64 = 0;
    let mut sum_2m: u64 = 0;
    for p in 0..PASSES {
        vmm::flush_tlb_current();
        let t2 = cpu::rdtsc_ordered();
        for i in 0..PAGES {
            let idx = (i.wrapping_mul(17)) & 511;
            let ptr = (BENCH_2M_VA + idx * PAGE_SIZE_4K) as *mut u64;
            unsafe {
                ptr.write_volatile(p.wrapping_add(idx));
                sum_2m = sum_2m.wrapping_add(ptr.read_volatile());
            }
        }
        let t3 = cpu::rdtsc_ordered();
        cycles_2m_total = cycles_2m_total.saturating_add(t3.saturating_sub(t2));
    }
    let cycles_2m_total = cycles_2m_total.max(1);
    assert_eq!(sum_4k, sum_2m, "M4 4K vs 2M paging bench checksum mismatch");

    let _ = vmm::unmap_2m(VirtAddr::new(BENCH_2M_VA));
    for i in 0..512u64 {
        let _ = vmm::unmap_4k(VirtAddr::new(BENCH_4K_VA + i * PAGE_SIZE_4K));
    }
    buddy::free_order(huge_pa, ORDER_2M);

    Ok(PagingBenchResult {
        touches: TOUCHES,
        cycles_4k_total,
        cycles_2m_total,
        cycles_4k_per_op: cycles_4k_total / TOUCHES,
        cycles_2m_per_op: cycles_2m_total / TOUCHES,
    })
}

/// 执行 Suite 1：Memory Suite (4K vs 2M + Buddy O0/O9 + SLUB 64B/512B)。
fn run_suite_memory() -> Result<MemSuiteReport, &'static str> {
    let buddy_start = buddy::stats().free_frames;

    // 1. 4 KiB vs 2 MiB Huge Page 冷 TLB 跨页访存对比
    let paging = bench_4k_vs_2m_cold_tlb()?;
    let huge_speedup_x100 = paging
        .cycles_4k_total
        .saturating_mul(100)
        .checked_div(paging.cycles_2m_total.max(1))
        .unwrap_or(100);

    // 2. Buddy Order 0 (4 KiB) alloc+free 延迟
    const O0_ITERS: u64 = 512;
    let b0_start = cpu::rdtsc_ordered();
    for _ in 0..O0_ITERS {
        let pa = buddy::alloc_frame().ok_or("Buddy Order 0 alloc failed")?;
        core::hint::black_box(pa);
        buddy::free_frame(pa);
    }
    let b0_end = cpu::rdtsc_ordered();
    let buddy_o0_cyc = b0_end.saturating_sub(b0_start).max(1) / O0_ITERS;

    // 3. Buddy Order 9 (2 MiB) alloc+free 延迟
    const O9_ITERS: u64 = 64;
    let b9_start = cpu::rdtsc_ordered();
    for _ in 0..O9_ITERS {
        let pa = buddy::alloc_order(ORDER_2M).ok_or("Buddy Order 9 alloc failed")?;
        core::hint::black_box(pa);
        buddy::free_order(pa, ORDER_2M);
    }
    let b9_end = cpu::rdtsc_ordered();
    let buddy_o9_cyc = b9_end.saturating_sub(b9_start).max(1) / O9_ITERS;

    // 4. SLUB kmalloc-64 与 kmalloc-512 alloc+free 延迟（1024 次独立热路径实测）
    const SLUB_ITERS: u64 = 1024;
    let layout64 = Layout::from_size_align(64, 64).unwrap();
    let s64_0 = cpu::rdtsc_ordered();
    for _ in 0..SLUB_ITERS {
        unsafe {
            let p = alloc(layout64);
            core::hint::black_box(p);
            if !p.is_null() {
                dealloc(p, layout64);
            }
        }
    }
    let s64_1 = cpu::rdtsc_ordered();
    let slub_64_cyc = s64_1.saturating_sub(s64_0).max(1) / SLUB_ITERS;

    let layout512 = Layout::from_size_align(512, 64).unwrap();
    let s512_0 = cpu::rdtsc_ordered();
    for _ in 0..SLUB_ITERS {
        unsafe {
            let p = alloc(layout512);
            core::hint::black_box(p);
            if !p.is_null() {
                dealloc(p, layout512);
            }
        }
    }
    let s512_1 = cpu::rdtsc_ordered();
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

/// 执行 Suite 2：Scheduler & Sync Suite (RR / MLFQ / EEVDF + Mars Pathfinder PIP)。
fn run_suite_sched() -> Result<SchedSuiteReport, &'static str> {
    if !pit::is_calibrated() {
        return Err("PIT 100Hz not calibrated");
    }
    let orig = sched::current_policy();
    let rr = demo::bench_one_policy(SchedPolicy::Rr);
    let mlfq = demo::bench_one_policy(SchedPolicy::Mlfq);
    let eevdf = demo::bench_one_policy(SchedPolicy::Eevdf);
    let _ = sched::set_policy(orig);

    let pip_off = demo::run_pip_trial(false);
    let pip_on = demo::run_pip_trial(true);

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
}

/// 执行 Suite 3：Storage & Cache Suite (LRU vs Clock + ext4 sequential 4 KiB write/read)。
fn run_suite_storage(tsc_per_tick: u64) -> Result<StorageSuiteReport, &'static str> {
    // 1. Page Cache LRU vs Clock 对比微基准
    let cache = page_cache::benchmark_lru_vs_clock().map_err(|_| "page cache benchmark failed")?;

    // 2. ext4 顺序 4 KiB 写吞吐 + 读吞吐（完毕彻底 unlink + sync_all 保持 e2fsck -fn == 0）
    let _ = vfs::unlink(EXT4_BENCH_PATH);
    let _ = vfs::sync_all();
    vfs::create(EXT4_BENCH_PATH, 0o644).map_err(|_| "ext4 bench create failed")?;

    let mut wr_buf = vec![0u8; BLOCK_4K];
    let mut rd_buf = vec![0u8; BLOCK_4K];
    let total_bytes = EXT4_BENCH_BLOCKS * BLOCK_4K;
    let total_kib = (total_bytes / 1024) as u64;

    let w0 = cpu::rdtsc_ordered();
    for blk in 0..EXT4_BENCH_BLOCKS {
        let tag = (0x4D34_0000u32 | (blk as u32)).to_le_bytes();
        wr_buf[0..4].copy_from_slice(&tag);
        wr_buf[BLOCK_4K - 4..BLOCK_4K].copy_from_slice(&tag);
        let off = (blk * BLOCK_4K) as u64;
        let written = vfs::write_at(EXT4_BENCH_PATH, off, &wr_buf)
            .map_err(|_| "ext4 bench write_at failed")?;
        if written != BLOCK_4K {
            let _ = vfs::unlink(EXT4_BENCH_PATH);
            let _ = vfs::sync_all();
            return Err("ext4 bench short write");
        }
    }
    vfs::sync_all().map_err(|_| "ext4 bench sync_all failed")?;
    let w1 = cpu::rdtsc_ordered();

    let mut verified = true;
    let r0 = cpu::rdtsc_ordered();
    for blk in 0..EXT4_BENCH_BLOCKS {
        let off = (blk * BLOCK_4K) as u64;
        let read_n = vfs::read_at(EXT4_BENCH_PATH, off, &mut rd_buf)
            .map_err(|_| "ext4 bench read_at failed")?;
        let tag = (0x4D34_0000u32 | (blk as u32)).to_le_bytes();
        if read_n != BLOCK_4K || rd_buf[0..4] != tag || rd_buf[BLOCK_4K - 4..BLOCK_4K] != tag {
            verified = false;
        }
    }
    let r1 = cpu::rdtsc_ordered();

    // 彻底删除临时文件并落盘，保证 ext4 镜像零残留、e2fsck -fn == 0
    vfs::unlink(EXT4_BENCH_PATH).map_err(|_| "ext4 bench unlink failed")?;
    vfs::sync_all().map_err(|_| "ext4 bench post-unlink sync_all failed")?;
    let cleaned = vfs::stat(EXT4_BENCH_PATH).is_err();

    let write_cycles = w1.saturating_sub(w0).max(1);
    let read_cycles = r1.saturating_sub(r0).max(1);
    let write_us = cycles_to_us(write_cycles, tsc_per_tick);
    let read_us = cycles_to_us(read_cycles, tsc_per_tick);

    Ok(StorageSuiteReport {
        cache,
        ext4_blocks: EXT4_BENCH_BLOCKS,
        ext4_bytes: total_bytes,
        ext4_write_cycles: write_cycles,
        ext4_write_us: write_us,
        ext4_write_kib_s: kib_per_sec(total_kib, write_us),
        ext4_read_cycles: read_cycles,
        ext4_read_us: read_us,
        ext4_read_kib_s: kib_per_sec(total_kib, read_us),
        ext4_verified: verified,
        ext4_cleaned: cleaned,
    })
}

/// 执行 Suite 4：Ring 3 Isolation & CoW Suite (`/bin/bench_syscall.elf` + Zero-Leak 验证)。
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

    let buddy_before = buddy::stats().free_frames;
    let slub_before = slub::snapshot();
    let sc_before = user::syscall::total_syscalls();
    let cow_before = address_space::cow_fault_count();

    kprintln!("[BENCH][RING3_MEASURED] running /bin/bench_syscall.elf (1000x SYS_GETPID + 4-page CoW fork)...");
    let t0 = cpu::rdtsc_ordered();
    let (_, exit_code) = user::run_elf_and_wait("/bin/bench_syscall.elf")?;
    let t1 = cpu::rdtsc_ordered();

    sched::reap_exited();
    let buddy_after = buddy::stats().free_frames;
    let slub_after = slub::snapshot();
    let sc_after = user::syscall::total_syscalls();
    let cow_after = address_space::cow_fault_count();

    Ok(Ring3SuiteReport {
        exit_code,
        syscalls_delta: sc_after.saturating_sub(sc_before),
        cow_faults_delta: cow_after.saturating_sub(cow_before),
        wall_cycles: t1.saturating_sub(t0).max(1),
        buddy_leaked_frames: (buddy_before as isize) - (buddy_after as isize),
        slub_leaked_objs: (slub_after.total_active_objects as isize)
            - (slub_before.total_active_objects as isize),
        slub_leaked_large_pages: (slub_after.large_active_pages as isize)
            - (slub_before.large_active_pages as isize),
    })
}

/// 运行完整 M4 四大定量微基准套件并打印结构化表格与自动化串口标记。
pub fn run_all_benchmarks() -> BenchAllReport {
    let cpu_st = cpu::active_state();
    let cpu_mhz = pit::estimated_cpu_mhz();
    let tsc_per_tick = pit::tsc_per_tick();

    kprintln!("\x1b[1;36m========================================================================================\x1b[0m");
    kprintln!("\x1b[1;37m  VexelOS M4 Reproducible Quantitative Microbenchmark Suite (RDTSC)\x1b[0m");
    kprintln!("\x1b[1;36m========================================================================================\x1b[0m");
    kprintln!(
        "[BENCH][BEGIN] cpu_vendor={} est_mhz={} tsc_per_tick={} nx={} pcid={} smep={}",
        cpu_st.vendor_str().trim(),
        cpu_mhz,
        tsc_per_tick,
        cpu_st.nxe_enabled,
        cpu_st.pcide_enabled,
        cpu_st.smep_enabled
    );

    // Suite 1: Memory
    let mem = match run_suite_memory() {
        Ok(m) => {
            kprintln!("\x1b[1;36m--- Suite 1: Memory (4K vs 2M Paging, Buddy O0/O9, SLUB 64B/512B) ---\x1b[0m");
            kprintln!(
                "  4 KiB Paging ({} touches) : {:10} cyc total ({} cyc/touch)",
                m.paging.touches, m.paging.cycles_4k_total, m.paging.cycles_4k_per_op
            );
            kprintln!(
                "  2 MiB Huge   ({} touches) : {:10} cyc total ({} cyc/touch) | speedup={}.{:02}x",
                m.paging.touches,
                m.paging.cycles_2m_total,
                m.paging.cycles_2m_per_op,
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
                "[BENCH][MEM] touches={} cyc4k_total={} cyc4k_op={} cyc2m_total={} cyc2m_op={} speedup_x100={} buddy_o0_cyc={} buddy_o9_cyc={} slub64_cyc={} slub512_cyc={} buddy_leaked={}",
                m.paging.touches,
                m.paging.cycles_4k_total,
                m.paging.cycles_4k_per_op,
                m.paging.cycles_2m_total,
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
            kprintln!("\x1b[33m[BENCH][MEM] SKIPPED:\x1b[0m {}", e);
            None
        }
    };

    // Suite 2: Scheduler & Sync
    let sched_rep = match run_suite_sched() {
        Ok(s) => {
            kprintln!("\x1b[1;36m--- Suite 2: Scheduler (RR/MLFQ/EEVDF) & Mars Pathfinder PIP ---\x1b[0m");
            kprintln!("  Policy   SteadySw   Switch(cyc/sw)   WakeSamples   Wake2Dispatch(cyc)   WakeTicks");
            for r in [s.rr, s.mlfq, s.eevdf] {
                kprintln!(
                    "  {:<6}   {:8}   {:14}   {:11}   {:18}   {:9}",
                    r.policy.short_name(),
                    r.steady_switches,
                    r.steady_cycles_per_switch,
                    r.wake_samples,
                    r.wake_avg_cycles,
                    r.wake_total_ticks
                );
                kprintln!(
                    "[BENCH][SCHED_POL] policy={} steady_sw={} cyc_per_sw={} wake_samples={} wake_avg_cyc={} wake_ticks={}",
                    r.policy.short_name(),
                    r.steady_switches,
                    r.steady_cycles_per_switch,
                    r.wake_samples,
                    r.wake_avg_cycles,
                    r.wake_total_ticks
                );
            }
            kprintln!(
                "  PIP OFF  : high_wait={} ticks ({} ms, {} cycles) | inherits={} restores={}",
                s.pip_off.high_wait_ticks,
                s.pip_off.high_wait_ticks * 10,
                s.pip_off.high_wait_cycles,
                s.pip_off.pip_inherits,
                s.pip_off.pip_restores
            );
            kprintln!(
                "  PIP ON   : high_wait={} ticks ({} ms, {} cycles) | inherits={} restores={} | speedup=~{}.{}x ticks ({}.{:02}x cyc)",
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
            kprintln!("\x1b[33m[BENCH][SCHED] SKIPPED:\x1b[0m {}", e);
            None
        }
    };

    // Suite 3: Storage & Cache
    let storage = match run_suite_storage(tsc_per_tick) {
        Ok(st) => {
            let lru_pm = (st.cache.lru_hits * 1000) / st.cache.total_ops.max(1);
            let clk_pm = (st.cache.clock_hits * 1000) / st.cache.total_ops.max(1);
            kprintln!("\x1b[1;36m--- Suite 3: Storage & Page Cache (LRU vs Clock + ext4 4 KiB Seq I/O) ---\x1b[0m");
            kprintln!(
                "  PageCache LRU   (cap={}, {} ops): hits={} misses={} hit_rate={}.{}% evictions={}",
                st.cache.cache_pages,
                st.cache.total_ops,
                st.cache.lru_hits,
                st.cache.lru_misses,
                lru_pm / 10,
                lru_pm % 10,
                st.cache.lru_evictions
            );
            kprintln!(
                "  PageCache Clock (cap={}, {} ops): hits={} misses={} hit_rate={}.{}% evictions={}",
                st.cache.cache_pages,
                st.cache.total_ops,
                st.cache.clock_hits,
                st.cache.clock_misses,
                clk_pm / 10,
                clk_pm % 10,
                st.cache.clock_evictions
            );
            kprintln!(
                "  ext4 Seq Write ({}x4K = {} KiB + sync): {} cyc (~{} us, {} KiB/s)",
                st.ext4_blocks,
                st.ext4_bytes / 1024,
                st.ext4_write_cycles,
                st.ext4_write_us,
                st.ext4_write_kib_s
            );
            kprintln!(
                "  ext4 Seq Read  ({}x4K = {} KiB)      : {} cyc (~{} us, {} KiB/s) | verified={} cleaned={}",
                st.ext4_blocks,
                st.ext4_bytes / 1024,
                st.ext4_read_cycles,
                st.ext4_read_us,
                st.ext4_read_kib_s,
                st.ext4_verified,
                st.ext4_cleaned
            );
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
            kprintln!(
                "[BENCH][EXT4] blocks={} bytes={} wr_cycles={} wr_us={} wr_kibs={} rd_cycles={} rd_us={} rd_kibs={} verified={} cleaned={}",
                st.ext4_blocks,
                st.ext4_bytes,
                st.ext4_write_cycles,
                st.ext4_write_us,
                st.ext4_write_kib_s,
                st.ext4_read_cycles,
                st.ext4_read_us,
                st.ext4_read_kib_s,
                st.ext4_verified,
                st.ext4_cleaned,
            );
            Some(st)
        }
        Err(e) => {
            kprintln!("\x1b[33m[BENCH][FS] SKIPPED:\x1b[0m {}", e);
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
                "  Zero-Leak Check       : buddy_leaked_frames={} | slub_leaked_objs={} | slub_large_leaked={}",
                r.buddy_leaked_frames, r.slub_leaked_objs, r.slub_leaked_large_pages
            );
            kprintln!(
                "[BENCH][RING3] exit={} syscalls_delta={} cow_pf_delta={} wall_cycles={} buddy_leaked={} slub_leaked={} slub_large_leaked={}",
                r.exit_code,
                r.syscalls_delta,
                r.cow_faults_delta,
                r.wall_cycles,
                r.buddy_leaked_frames,
                r.slub_leaked_objs,
                r.slub_leaked_large_pages,
            );
            Some(r)
        }
        Err(e) => {
            kprintln!("\x1b[33m[BENCH][RING3] SKIPPED:\x1b[0m {}", e);
            None
        }
    };

    kprintln!("[BENCH][END] status=ok");
    BenchAllReport {
        cpu_mhz,
        tsc_per_tick,
        mem,
        sched: sched_rep,
        storage,
        ring3,
    }
}
