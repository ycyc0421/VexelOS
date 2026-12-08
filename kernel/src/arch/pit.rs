//! 8253/8254 可编程间隔定时器（PIT Channel 0）系统时钟模块。
//!
//! 固定工作在 **100 Hz**（每 10 ms 触发一次 IRQ0 / 向量 `0x20`），
//! 在 QEMU TCG、KVM 与 VMware Workstation/ESXi 环境下均具有高度稳定性与确定性。
//! 同时基于 PIT 滴答窗口标定近似 `tsc_per_tick`，为 `RDTSC` 性能评测提供换算基准。

use core::sync::atomic::{AtomicU64, Ordering};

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

/// 全局单调递增的 PIT 滴答计数器（每 10 ms +1）。
static TICKS: AtomicU64 = AtomicU64::new(0);
/// 经 PIT 标定得到的每 10 ms tick 对应的近似 TSC 周期数。
static TSC_PER_TICK: AtomicU64 = AtomicU64::new(0);

/// 配置 PIT Channel 0 为 100 Hz 周期性中断源。
pub fn init() {
    TICKS.store(0, Ordering::Release);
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

/// 在开中断状态下低功耗等待指定数量的 PIT 滴答。
///
/// 若当前未开启中断则直接断言失败，避免死等。
#[allow(dead_code)]
pub fn wait_ticks(delta: u64) {
    assert!(
        arch::are_interrupts_enabled(),
        "pit::wait_ticks requires interrupts enabled (IF=1)"
    );
    let target = ticks().saturating_add(delta);
    while ticks() < target {
        arch::hlt();
    }
}

/// 利用 PIT 100 Hz 滴答窗口标定每 tick 的近似 `RDTSC` 周期数。
///
/// 要求调用时已开启中断（`sti`），采样 `sample_ticks`（建议 `5..=10`）个完整滴答。
pub fn calibrate_tsc(sample_ticks: u64) -> u64 {
    let samples = sample_ticks.max(1);
    assert!(
        arch::are_interrupts_enabled(),
        "pit::calibrate_tsc requires interrupts enabled (IF=1)"
    );

    // 对齐至下一次 tick 边沿，减少首 tick 截断误差
    let edge = ticks();
    while ticks() == edge {
        arch::hlt();
    }

    let start_tick = ticks();
    let start_tsc = cpu::rdtsc_ordered();
    let target_tick = start_tick.saturating_add(samples);

    while ticks() < target_tick {
        arch::hlt();
    }

    let end_tick = ticks();
    let end_tsc = cpu::rdtsc_ordered();
    let elapsed_ticks = end_tick.saturating_sub(start_tick).max(1);
    let per_tick = end_tsc.saturating_sub(start_tsc) / elapsed_ticks;

    TSC_PER_TICK.store(per_tick, Ordering::Release);
    per_tick
}

/// 返回已标定的每 tick（10 ms）TSC 周期数。
#[inline]
pub fn tsc_per_tick() -> u64 {
    TSC_PER_TICK.load(Ordering::Acquire)
}

/// 根据标定结果估算 CPU 主频（MHz）；若尚未标定返回 0。
#[inline]
pub fn estimated_cpu_mhz() -> u64 {
    // 1 tick = 10 ms = 0.01 s -> cycles_per_sec = tsc_per_tick * 100 -> MHz = tsc_per_tick / 10_000
    tsc_per_tick() / 10_000
}
