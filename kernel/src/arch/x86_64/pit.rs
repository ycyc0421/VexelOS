//! 8253/8254 可编程间隔定时器（PIT Channel 0）系统时钟模块。
//!
//! 固定工作在 **100 Hz**（每 10 ms 触发一次 IRQ0 / 向量 `0x20`），
//! 在 QEMU TCG、KVM 与 VMware Workstation/ESXi 环境下均具有高度稳定性与确定性。
//! 同时基于 PIT 滴答窗口标定近似 `tsc_per_tick`，为 `RDTSC` 性能评测提供换算基准；
//! 所有滴答等待与标定循环均带有严格有界的 `RDTSC` + 迭代预算，确保 IRQ0 缺失或错路由时绝不死等。

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::arch::{self, cpu, outb};

/// 标准 PC PIT 输入振荡器基准频率（1,193,182 Hz）。
const PIT_BASE_HZ: u32 = 1_193_182;
/// VexelOS M1 系统时钟滴答频率（100 Hz，周期 10 ms）。
pub const PIT_FREQ_HZ: u32 = 100;
/// 100 Hz 对应的 16-bit 分频除数（`1193182 / 100 = 11932`）。
const PIT_DIVISOR: u16 = (PIT_BASE_HZ / PIT_FREQ_HZ) as u16;

const PIT_CH0_DATA: u16 = 0x40;
const PIT_MODE_CMD: u16 = 0x43;
/// Channel 0 + Lobytes/Hibyte + Mode 2 (Rate Generator) + Binary。
const PIT_CMD_CH0_RATE_GEN: u8 = 0x34;

/// 当 IRQ0 缺失或标定超时时的回退每 tick（10 ms）TSC 周期数（约对应 2.0 GHz）。
pub const DEFAULT_TSC_PER_TICK: u64 = 20_000_000;
/// 无任何新 tick 推进时的最大 `RDTSC` 周期停滞预算（约 1.5~2.5 s；一旦收到新 tick 即重置预算）。
const MAX_STALL_TSC_PER_TICK: u64 = 5_000_000_000;
/// 单次 4096 次自旋抽检窗口允许计入的最大 TSC 增量，过滤宿主机跨核迁移导致的单次阶跃跳变。
const MAX_TSC_STEP_PER_SAMPLE: u64 = 100_000_000;
/// 无任何新 tick 推进时的最大自旋迭代停滞预算（防止 TSC 停滞时无限循环）。
const MAX_STALL_ITERS_PER_TICK: u64 = 200_000_000;

/// 全局单调递增的 PIT 滴答计数器（每 10 ms +1）。
static TICKS: AtomicU64 = AtomicU64::new(0);
/// 经 PIT 标定得到的每 10 ms tick 对应的近似 TSC 周期数。
static TSC_PER_TICK: AtomicU64 = AtomicU64::new(DEFAULT_TSC_PER_TICK);
/// 标记最近一次 PIT/TSC 标定是否成功收到完整 IRQ0 滴答窗口。
static CALIBRATION_OK: AtomicBool = AtomicBool::new(false);

/// PIT/TSC 标定结果摘要。
#[derive(Clone, Copy, Debug)]
pub struct PitCalibration {
    /// 标定得到的每 10 ms tick 的 TSC 周期数（超时回退为 [`DEFAULT_TSC_PER_TICK`]）。
    pub tsc_per_tick: u64,
    /// 标定窗口内实际推进的 PIT 滴答数。
    pub elapsed_ticks: u64,
    /// 是否因 IRQ0 缺失/错路由或中断未开启而触发有界超时回退。
    pub timed_out: bool,
}

/// 配置 PIT Channel 0 为 100 Hz 周期性中断源。
pub fn init() {
    TICKS.store(0, Ordering::Release);
    TSC_PER_TICK.store(DEFAULT_TSC_PER_TICK, Ordering::Release);
    CALIBRATION_OK.store(false, Ordering::Release);
    unsafe {
        outb(PIT_MODE_CMD, PIT_CMD_CH0_RATE_GEN);
        outb(PIT_CH0_DATA, (PIT_DIVISOR & 0xFF) as u8);
        outb(PIT_CH0_DATA, ((PIT_DIVISOR >> 8) & 0xFF) as u8);
    }
}

/// IRQ0 中断回调：原子递增系统时钟滴答。
#[inline]
pub fn on_tick() {
    TICKS.fetch_add(1, Ordering::Relaxed);
}

/// 读取当前累计 PIT 滴答数（100 Hz）。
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

/// 有界等待 `ticks()` 推进至至少 `target_tick`。
///
/// 采用“单 tick 停滞窗口”双重预算（`RDTSC` 周期差 + 自旋迭代数）：
/// - 每当 `ticks()` 确实向前推进时重置停滞计时，避免慢速 QEMU TCG 调度抖动造成误判；
/// - 若在预算窗口内无任何新 IRQ0 滴答到达，则立即返回 `false`，杜绝缺失/错路由 IRQ0 导致的永久挂死。
fn wait_until_tick_bounded(target_tick: u64, max_stall_tsc: u64, max_stall_iters: u64) -> bool {
    if !arch::are_interrupts_enabled() {
        return ticks() >= target_tick;
    }

    let mut last_tick = ticks();
    let mut prev_tsc = cpu::rdtsc_ordered();
    let mut accum_stall_tsc: u64 = 0;
    let mut stall_iters: u64 = 0;

    while last_tick < target_tick {
        let cur_tick = ticks();
        if cur_tick != last_tick {
            last_tick = cur_tick;
            stall_iters = 0;
            accum_stall_tsc = 0;
            prev_tsc = cpu::rdtsc_ordered();
            continue;
        }

        stall_iters = stall_iters.saturating_add(1);
        if stall_iters >= max_stall_iters {
            crate::serial_println!(
                "[PIT] wait timeout (iters): ticks={} target={} stall_iters={}",
                last_tick,
                target_tick,
                stall_iters
            );
            return false;
        }
        // 每 4096 次迭代抽检一次 RDTSC 并对单步增量限幅，过滤跨核 TSC 阶跃跳变同时保持有界超时
        if (stall_iters & 0x0FFF) == 0 {
            let now_tsc = cpu::rdtsc_ordered();
            let step = now_tsc.saturating_sub(prev_tsc).min(MAX_TSC_STEP_PER_SAMPLE);
            prev_tsc = now_tsc;
            accum_stall_tsc = accum_stall_tsc.saturating_add(step);
            if accum_stall_tsc >= max_stall_tsc {
                crate::serial_println!(
                    "[PIT] wait timeout (tsc): ticks={} target={} stall_iters={} accum_tsc={}",
                    last_tick,
                    target_tick,
                    stall_iters,
                    accum_stall_tsc
                );
                return false;
            }
        }
        core::hint::spin_loop();
    }

    true
}

/// 在开中断状态下有界等待指定数量的 PIT 滴答。
///
/// 返回 `true` 表示按时等满 `delta` 个滴答；若中断关闭或 IRQ0 超时缺失则返回 `false`（绝不永久阻塞）。
#[allow(dead_code)]
pub fn wait_ticks(delta: u64) -> bool {
    if delta == 0 {
        return true;
    }
    if !arch::are_interrupts_enabled() {
        return false;
    }
    let target = ticks().saturating_add(delta);
    wait_until_tick_bounded(target, MAX_STALL_TSC_PER_TICK, MAX_STALL_ITERS_PER_TICK)
}

/// 利用 PIT 100 Hz 滴答窗口有界标定每 tick 的近似 `RDTSC` 周期数。
///
/// 若当前中断未开启或 IRQ0 缺失/错路由导致超时，将自动回退为 [`DEFAULT_TSC_PER_TICK`] 并标记 `timed_out = true`，
/// 绝不阻塞生产内核进入交互式 Shell。
pub fn calibrate_tsc(sample_ticks: u64) -> PitCalibration {
    let samples = sample_ticks.max(1);
    if !arch::are_interrupts_enabled() {
        TSC_PER_TICK.store(DEFAULT_TSC_PER_TICK, Ordering::Release);
        CALIBRATION_OK.store(false, Ordering::Release);
        return PitCalibration {
            tsc_per_tick: DEFAULT_TSC_PER_TICK,
            elapsed_ticks: 0,
            timed_out: true,
        };
    }

    // 1. 有界对齐至下一次 tick 边沿，减少首 tick 截断误差
    let edge = ticks();
    if !wait_until_tick_bounded(
        edge.saturating_add(1),
        MAX_STALL_TSC_PER_TICK,
        MAX_STALL_ITERS_PER_TICK,
    ) {
        TSC_PER_TICK.store(DEFAULT_TSC_PER_TICK, Ordering::Release);
        CALIBRATION_OK.store(false, Ordering::Release);
        return PitCalibration {
            tsc_per_tick: DEFAULT_TSC_PER_TICK,
            elapsed_ticks: 0,
            timed_out: true,
        };
    }

    // 2. 有界采样 `samples` 个完整 PIT 滴答窗口
    let start_tick = ticks();
    let start_tsc = cpu::rdtsc_ordered();
    let target_tick = start_tick.saturating_add(samples);

    let completed =
        wait_until_tick_bounded(target_tick, MAX_STALL_TSC_PER_TICK, MAX_STALL_ITERS_PER_TICK);

    let end_tick = ticks();
    let end_tsc = cpu::rdtsc_ordered();
    let elapsed_ticks = end_tick.saturating_sub(start_tick);

    if !completed || elapsed_ticks == 0 {
        TSC_PER_TICK.store(DEFAULT_TSC_PER_TICK, Ordering::Release);
        CALIBRATION_OK.store(false, Ordering::Release);
        return PitCalibration {
            tsc_per_tick: DEFAULT_TSC_PER_TICK,
            elapsed_ticks,
            timed_out: true,
        };
    }

    let raw_per_tick = end_tsc.saturating_sub(start_tsc) / elapsed_ticks;
    let per_tick = if raw_per_tick > 0 {
        raw_per_tick
    } else {
        DEFAULT_TSC_PER_TICK
    };

    TSC_PER_TICK.store(per_tick, Ordering::Release);
    CALIBRATION_OK.store(raw_per_tick > 0, Ordering::Release);

    PitCalibration {
        tsc_per_tick: per_tick,
        elapsed_ticks,
        timed_out: false,
    }
}

/// 返回最近一次 PIT/TSC 标定是否成功。
#[inline]
#[allow(dead_code)]
pub fn is_calibrated() -> bool {
    CALIBRATION_OK.load(Ordering::Acquire)
}

/// 返回 PIT 时钟中断是否健康可用（标定成功且当前中断已开启）。
#[inline]
pub fn is_healthy() -> bool {
    is_calibrated() && arch::are_interrupts_enabled()
}

/// 返回已标定的每 tick（10 ms）TSC 周期数。
#[inline]
pub fn tsc_per_tick() -> u64 {
    TSC_PER_TICK.load(Ordering::Acquire)
}

/// 返回已标定的 TSC 频标 `(clock_khz, calibrated)`（`1 tick = 10 ms`，故 `cycles/ms == kHz`）。
#[inline]
pub fn tsc_khz() -> (u64, bool) {
    let cal = is_calibrated();
    let khz = if cal {
        (tsc_per_tick() / 10).max(1)
    } else {
        0
    };
    (khz, cal)
}

/// 根据标定结果估算 CPU 主频（MHz）；若尚未标定返回 0。
#[inline]
pub fn estimated_cpu_mhz() -> u64 {
    // 1 tick = 10 ms = 0.01 s -> cycles_per_sec = tsc_per_tick * 100 -> MHz = tsc_per_tick / 10_000
    tsc_per_tick() / 10_000
}
