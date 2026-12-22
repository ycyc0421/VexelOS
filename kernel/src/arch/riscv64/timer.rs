//! RISC-V 64 10 MHz `rdtime` 墙钟 + 每核 100 Hz OpenSBI Timer 驱动（同时兼容 `arch::pit` 接口）。
//!
//! - QEMU `virt` 固定 `timebase-frequency = 10_000_000 Hz`（10 MHz），每 10 ms tick = `100_000` ticks；
//! - BSP 与每个 AP 各自维护无漂移的下一次 `stimecmp` 目标并响应 STIP (`scause = 1<<63 | 5`)；
//! - 启动期基于 100 Hz 滴答窗口标定 `rdcycle` 速率，为 `ahci.rs` 有界超时与微基准提供精确 `tsc_per_ms()`。

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::arch::percpu::{self, MAX_CPUS};
use crate::arch::riscv64::{csr, sbi};

/// QEMU `virt` 恒定 `timebase-frequency`（10 MHz）。
pub const TIMEBASE_HZ: u64 = 10_000_000;
/// VexelOS 统一系统时钟频率（100 Hz = 每 10 ms 一次滴答）。
pub const PIT_FREQ_HZ: u32 = 100;
/// 每次 100 Hz 定时器中断对应的 `rdtime` 增量（`10_000_000 / 100 = 100_000`）。
pub const TIMER_INTERVAL: u64 = TIMEBASE_HZ / (PIT_FREQ_HZ as u64);

/// 未标定时的保守每 tick 周期数（匹配 10 MHz 基准：100,000 cycles/10ms -> 10,000 cycles/ms）。
pub const DEFAULT_TSC_PER_TICK: u64 = TIMER_INTERVAL;

/// 每 CPU 上次编程的绝对 `rdtime` 目标值（防止漂移）。
static NEXT_DEADLINE: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

/// 全局单调递增的 100 Hz 系统时钟滴答计数（由 BSP 定时器中断推进）。
static TICKS: AtomicU64 = AtomicU64::new(0);
/// 标定得到的每 10 ms tick 对应的 `rdcycle` 周期数。
static TSC_PER_TICK: AtomicU64 = AtomicU64::new(DEFAULT_TSC_PER_TICK);
static CALIBRATION_OK: AtomicBool = AtomicBool::new(false);

/// 与 `x86_64::pit::PitCalibration` 兼容的标定摘要结构。
#[derive(Clone, Copy, Debug)]
pub struct PitCalibration {
    pub tsc_per_tick: u64,
    pub elapsed_ticks: u64,
    pub timed_out: bool,
}

/// 初始化 BSP 100 Hz SBI Timer 并使能 `SIE.STIE`。
pub fn init_bsp() {
    TICKS.store(0, Ordering::Release);
    TSC_PER_TICK.store(DEFAULT_TSC_PER_TICK, Ordering::Release);
    CALIBRATION_OK.store(false, Ordering::Release);
    arm_hart_timer(0);
}

/// 初始化指定 AP 的 100 Hz SBI Timer 并使能 `SIE.STIE`。
pub fn init_ap(cpu_id: usize) {
    arm_hart_timer(cpu_id);
}

/// 为指定逻辑 CPU 编程下一次 10 ms SBI Timer 并置位 `sie.STIE`。
#[inline]
pub fn arm_hart_timer(cpu_id: usize) {
    let now = csr::rdtime();
    let next = now.wrapping_add(TIMER_INTERVAL);
    if cpu_id < MAX_CPUS {
        NEXT_DEADLINE[cpu_id].store(next, Ordering::Relaxed);
    }
    sbi::set_timer(next);
    unsafe {
        csr::set_sie(csr::SIE_STIE);
    }
}

/// STIP (`scause = 1<<63 | 5`) 中断处理程序：先重装下一次 SBI Timer 清除挂起位，再推进滴答与调度。
pub fn on_timer_irq() {
    let cur = percpu::current();
    let cpu_id = cur.cpu_id as usize;

    let now = csr::rdtime();
    let next = if cpu_id < MAX_CPUS {
        let prev_dl = NEXT_DEADLINE[cpu_id].load(Ordering::Relaxed);
        let cand = prev_dl.wrapping_add(TIMER_INTERVAL);
        let chosen = if prev_dl != 0 && cand > now && cand.wrapping_sub(now) <= TIMER_INTERVAL * 2 {
            cand
        } else {
            now.wrapping_add(TIMER_INTERVAL)
        };
        NEXT_DEADLINE[cpu_id].store(chosen, Ordering::Relaxed);
        chosen
    } else {
        now.wrapping_add(TIMER_INTERVAL)
    };
    // 写入新的 stimecmp 会由 SBI 立即清除 sip.STIP
    sbi::set_timer(next);

    let local_ticks = cur.lapic_ticks.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    crate::arch::random::mix_entropy(((cpu_id as u64) << 48) ^ local_ticks ^ now);

    if cpu_id == 0 {
        TICKS.fetch_add(1, Ordering::Relaxed);
        crate::sched::on_timer_tick();
    } else if crate::sched::is_active() && cur.sched_ready.load(Ordering::Acquire) {
        crate::sched::on_apic_timer_tick(cpu_id);
    }
}

/// 读取当前累计 100 Hz 系统时钟滴答数。
#[inline]
pub fn ticks() -> u64 {
    TICKS.load(Ordering::Acquire)
}

/// 返回系统运行时间（毫秒，10 ms 精度）。
#[inline]
#[cfg_attr(feature = "qemu-test", allow(dead_code))]
pub fn uptime_ms() -> u64 {
    ticks().saturating_mul(1000 / PIT_FREQ_HZ as u64)
}

/// 在开中断状态下有界等待 `ticks()` 推进至 `target_tick`（基于 10 MHz `rdtime` 精确墙钟防假死）。
fn wait_until_tick_bounded(target_tick: u64) -> bool {
    if !crate::arch::are_interrupts_enabled() {
        return ticks() >= target_tick;
    }
    let mut last_tick = ticks();
    let mut last_time = csr::rdtime();
    // 单 tick 最大墙钟停滞预算：2 秒 = 20,000,000 ticks @ 10 MHz
    const MAX_STALL_TIME: u64 = 2 * TIMEBASE_HZ;
    let mut spins: u64 = 0;

    while last_tick < target_tick {
        let cur = ticks();
        if cur != last_tick {
            last_tick = cur;
            last_time = csr::rdtime();
            spins = 0;
            continue;
        }
        spins = spins.saturating_add(1);
        if (spins & 0x0FFF) == 0 && csr::rdtime().wrapping_sub(last_time) >= MAX_STALL_TIME {
            return false;
        }
        if spins >= 200_000_000 {
            return false;
        }
        core::hint::spin_loop();
    }
    true
}

/// 在开中断状态下有界等待 `delta` 个 100 Hz 时钟滴答。
#[allow(dead_code)]
pub fn wait_ticks(delta: u64) -> bool {
    if delta == 0 {
        return true;
    }
    if !crate::arch::are_interrupts_enabled() {
        return false;
    }
    wait_until_tick_bounded(ticks().saturating_add(delta))
}

/// 基于 100 Hz SBI Timer 窗口标定 `rdcycle` 周期速率（供 `tsc_per_ms()` 与微基准使用）。
pub fn calibrate_tsc(sample_ticks: u64) -> PitCalibration {
    let samples = sample_ticks.max(1);
    if !crate::arch::are_interrupts_enabled() {
        TSC_PER_TICK.store(DEFAULT_TSC_PER_TICK, Ordering::Release);
        CALIBRATION_OK.store(false, Ordering::Release);
        return PitCalibration {
            tsc_per_tick: DEFAULT_TSC_PER_TICK,
            elapsed_ticks: 0,
            timed_out: true,
        };
    }

    let edge = ticks();
    if !wait_until_tick_bounded(edge.saturating_add(1)) {
        TSC_PER_TICK.store(DEFAULT_TSC_PER_TICK, Ordering::Release);
        CALIBRATION_OK.store(false, Ordering::Release);
        return PitCalibration {
            tsc_per_tick: DEFAULT_TSC_PER_TICK,
            elapsed_ticks: 0,
            timed_out: true,
        };
    }

    let start_tick = ticks();
    let start_cyc = csr::rdtsc_ordered();
    let target = start_tick.saturating_add(samples);
    let ok = wait_until_tick_bounded(target);
    let end_tick = ticks();
    let end_cyc = csr::rdtsc_ordered();
    let elapsed = end_tick.saturating_sub(start_tick);

    if !ok || elapsed == 0 {
        TSC_PER_TICK.store(DEFAULT_TSC_PER_TICK, Ordering::Release);
        CALIBRATION_OK.store(false, Ordering::Release);
        return PitCalibration {
            tsc_per_tick: DEFAULT_TSC_PER_TICK,
            elapsed_ticks: elapsed,
            timed_out: true,
        };
    }

    let raw_per_tick = end_cyc.saturating_sub(start_cyc) / elapsed;
    let per_tick = if raw_per_tick >= 1_000 {
        raw_per_tick
    } else {
        DEFAULT_TSC_PER_TICK
    };
    TSC_PER_TICK.store(per_tick, Ordering::Release);
    CALIBRATION_OK.store(true, Ordering::Release);

    PitCalibration {
        tsc_per_tick: per_tick,
        elapsed_ticks: elapsed,
        timed_out: false,
    }
}

#[inline]
pub fn is_calibrated() -> bool {
    CALIBRATION_OK.load(Ordering::Acquire)
}

#[inline]
pub fn is_healthy() -> bool {
    is_calibrated() && crate::arch::are_interrupts_enabled()
}

#[inline]
pub fn tsc_per_tick() -> u64 {
    TSC_PER_TICK.load(Ordering::Acquire)
}

/// 估算每毫秒周期数（严防 `ahci.rs` 500× 超时假死：最低保障 10,000 cycles/ms 对应 10 MHz）。
#[inline]
pub fn tsc_per_ms() -> u64 {
    (tsc_per_tick() / 10).max(10_000)
}

#[inline]
pub fn estimated_cpu_mhz() -> u64 {
    tsc_per_tick() / 10_000
}
