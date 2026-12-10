//! M2 教学演示与调度性能评测模块：
//! 1. `demo pip [off|on|compare]` — 火星探路者（Mars Pathfinder）优先级反转与 PIP 消除饥饿实测（确定性原子相位屏障）；
//! 2. `demo lock` — 多任务有界缓冲 Producer-Consumer（`Semaphore` + `RtMutex`）争用与精确校验和压测；
//! 3. `bench-sched` — `RR` / `MLFQ` / `EEVDF` 稳态上下文切换延迟（排除 spawn/join/reap 开销）
//!    与基于跟踪环时间戳的真实 runnable-to-dispatch 唤醒延迟对比评测。

use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use crate::arch::{cpu, pit};
use crate::kprintln;
use crate::sched;
use crate::sched::task::{PRIO_NORMAL, PRIO_RT_HIGH, PRIO_RT_LOW, PRIO_RT_MID, SpawnConfig};
use crate::sched::trace::{self, SchedPolicy, SchedReason, TRACE_CAPACITY};
use crate::sync::{RtMutex, Semaphore, pip_enabled, set_pip_enabled};

/// 单次火星探路者优先级反转实验实测结果。
#[derive(Clone, Copy, Debug)]
pub struct PipTrialResult {
    pub pip_on: bool,
    pub high_wait_ticks: u64,
    pub high_wait_cycles: u64,
    pub low_ticks: u64,
    pub mid_ticks: u64,
    pub pip_inherits: u64,
    pub pip_restores: u64,
}

/// 执行单次火星探路者优先级反转实验（`enable_pip = false` 演示有界 20-tick 饥饿，`true` 演示 PIP 消除反转）。
///
/// 全程采用确定性原子相位屏障 + 信号量门控（零 `sleep_ticks` 脆弱时序对齐），
/// 任何任务创建失败均会安全中止并回收已派生子任务、恢复原 PIP 开关后返回 `Err`，绝不 Panic。
pub fn run_pip_trial(enable_pip: bool) -> Result<PipTrialResult, &'static str> {
    let _pin_cpu0 = sched::CpuPinGuard::pin_to_cpu(0);
    let prev_pip = pip_enabled();
    set_pip_enabled(enable_pip);

    let trace_before = trace::stats();

    struct Shared {
        bus_mutex: RtMutex<u64>,
        low_release_gate: Semaphore,
        abort_trial: AtomicBool,
        low_locked: AtomicBool,
        high_waiting: AtomicBool,
        contenders_ready: AtomicBool,
        race_start_tick: AtomicU64,
        race_start_tsc: AtomicU64,
        high_wait_ticks: AtomicU64,
        high_wait_cycles: AtomicU64,
        low_ticks: AtomicU64,
        mid_ticks: AtomicU64,
    }

    let shared = Arc::new(Shared {
        bus_mutex: RtMutex::new(0),
        low_release_gate: Semaphore::new(0),
        abort_trial: AtomicBool::new(false),
        low_locked: AtomicBool::new(false),
        high_waiting: AtomicBool::new(false),
        contenders_ready: AtomicBool::new(false),
        race_start_tick: AtomicU64::new(0),
        race_start_tsc: AtomicU64::new(0),
        high_wait_ticks: AtomicU64::new(0),
        high_wait_cycles: AtomicU64::new(0),
        low_ticks: AtomicU64::new(0),
        mid_ticks: AtomicU64::new(0),
    });

    // 相位 1：派生低优先级任务 low (prio 25) 获取共享总线互斥锁并在 `low_release_gate` 处等待竞争者就位
    let s_low = Arc::clone(&shared);
    let low_tid = match sched::spawn_with_config_on_cpu(
        "mpf-low",
        SpawnConfig {
            base_prio: PRIO_RT_LOW,
            nice: 0,
            slice_ticks: 4,
        },
        1u16 << 0,
        move || {
            let Ok(mut guard) = s_low.bus_mutex.lock() else {
                s_low.low_locked.store(true, Ordering::Release);
                return;
            };
            s_low.low_locked.store(true, Ordering::Release);

            // 持锁阻塞等待所有竞争者就位信号（释放 CPU 令协调者有序拉起 high 与 mid）
            s_low.low_release_gate.down();
            if s_low.abort_trial.load(Ordering::Acquire) {
                drop(guard);
                return;
            }
            if !s_low.contenders_ready.load(Ordering::Acquire) {
                drop(guard);
                return;
            }

            // 确定性临界区计算负载（累计执行 2 ticks）
            let target = sched::current_ticks_run().saturating_add(2);
            let mut acc = *guard;
            while sched::current_ticks_run() < target {
                acc = acc.wrapping_add(1);
                core::hint::black_box(acc);
            }
            *guard = acc;
            s_low
                .low_ticks
                .store(sched::current_ticks_run(), Ordering::Release);
            drop(guard);
        },
    ) {
        Ok(tid) => tid,
        Err(_) => {
            set_pip_enabled(prev_pip);
            return Err("demo pip: failed to spawn mpf-low (task limit or OOM)");
        }
    };

    // 确认 low 已完成加锁并阻塞于 gate（因 25 > PRIO_NORMAL，low 必已抢占执行至此）
    while !shared.low_locked.load(Ordering::Acquire) {
        sched::yield_now();
    }

    // 相位 2：派生高优先级任务 high (prio 60) 尝试获取同一互斥锁并阻塞于 RtMutex（若 PIP ON 则立即提权 low->60）
    let s_high = Arc::clone(&shared);
    let high_tid = match sched::spawn_with_config_on_cpu(
        "mpf-high",
        SpawnConfig {
            base_prio: PRIO_RT_HIGH,
            nice: -10,
            slice_ticks: 2,
        },
        1u16 << 0,
        move || {
            s_high.high_waiting.store(true, Ordering::Release);
            let Ok(mut guard) = s_high.bus_mutex.lock() else {
                return;
            };
            if s_high.abort_trial.load(Ordering::Acquire) {
                drop(guard);
                return;
            }
            let t1 = pit::ticks();
            let c1 = cpu::rdtsc_end();
            let t0 = s_high.race_start_tick.load(Ordering::Acquire);
            let c0 = s_high.race_start_tsc.load(Ordering::Acquire);
            *guard = guard.wrapping_add(0x1000);
            s_high
                .high_wait_ticks
                .store(t1.saturating_sub(t0), Ordering::Release);
            s_high
                .high_wait_cycles
                .store(c1.saturating_sub(c0), Ordering::Release);
            drop(guard);
        },
    ) {
        Ok(tid) => tid,
        Err(_) => {
            shared.abort_trial.store(true, Ordering::Release);
            shared.low_release_gate.up();
            sched::join(low_tid);
            set_pip_enabled(prev_pip);
            return Err("demo pip: failed to spawn mpf-high (task limit or OOM)");
        }
    };

    // 确认 high 已进入等待互斥锁（60 > 10，协调者仅在 high 阻塞于 RtMutex 后才会恢复执行）
    while !shared.high_waiting.load(Ordering::Acquire) {
        sched::yield_now();
    }

    // 相位 3：派生中等优先级 CPU 独占任务 mid (prio 40)：
    // 就位后置位 `contenders_ready`、记下竞赛起点时间戳并释放 `low_release_gate`：
    // - PIP ON : low 有效优先级已提升为 60 > mid (40)，up() 即刻触发 low 抢占 mid，~2 ticks 完成并移交 high！
    // - PIP OFF: low 有效优先级仍为 25 < mid (40)，mid 独占 20 ticks CPU 饿死 low，high 被迫等待 ~22 ticks！
    let s_mid = Arc::clone(&shared);
    let mid_tid = match sched::spawn_with_config_on_cpu(
        "mpf-mid",
        SpawnConfig {
            base_prio: PRIO_RT_MID,
            nice: 0,
            slice_ticks: 4,
        },
        1u16 << 0,
        move || {
            s_mid.contenders_ready.store(true, Ordering::Release);
            s_mid.race_start_tick.store(pit::ticks(), Ordering::Release);
            s_mid
                .race_start_tsc
                .store(cpu::rdtsc_start(), Ordering::Release);
            s_mid.low_release_gate.up();

            let target = sched::current_ticks_run().saturating_add(20);
            let mut spin_acc = 0u64;
            while sched::current_ticks_run() < target {
                spin_acc = spin_acc.wrapping_add(3);
                core::hint::black_box(spin_acc);
            }
            s_mid
                .mid_ticks
                .store(sched::current_ticks_run(), Ordering::Release);
        },
    ) {
        Ok(tid) => tid,
        Err(_) => {
            shared.abort_trial.store(true, Ordering::Release);
            shared.low_release_gate.up();
            sched::join(high_tid);
            sched::join(low_tid);
            set_pip_enabled(prev_pip);
            return Err("demo pip: failed to spawn mpf-mid (task limit or OOM)");
        }
    };

    sched::join(high_tid);
    sched::join(mid_tid);
    sched::join(low_tid);

    let trace_after = trace::stats();
    set_pip_enabled(prev_pip);

    Ok(PipTrialResult {
        pip_on: enable_pip,
        high_wait_ticks: shared.high_wait_ticks.load(Ordering::Acquire),
        high_wait_cycles: shared.high_wait_cycles.load(Ordering::Acquire),
        low_ticks: shared.low_ticks.load(Ordering::Acquire),
        mid_ticks: shared.mid_ticks.load(Ordering::Acquire),
        pip_inherits: trace_after
            .pip_inherits
            .saturating_sub(trace_before.pip_inherits),
        pip_restores: trace_after
            .pip_restores
            .saturating_sub(trace_before.pip_restores),
    })
}

/// 交互式 `demo pip [off|on|compare]` 命令实现。
#[cfg_attr(feature = "qemu-test", allow(dead_code))]
pub fn cmd_demo_pip(arg: Option<&str>) {
    if !pit::is_calibrated() {
        kprintln!(
            "\x1b[33m[WARN]\x1b[0m demo pip requires active 100 Hz PIT IRQ0 ticks (PIT unavailable on this platform)."
        );
        return;
    }
    match arg.unwrap_or("compare") {
        "off" => match run_pip_trial(false) {
            Ok(r) => print_single_pip_result(&r),
            Err(e) => kprintln!("\x1b[31m[DEMO PIP] Failed:\x1b[0m {}", e),
        },
        "on" => match run_pip_trial(true) {
            Ok(r) => print_single_pip_result(&r),
            Err(e) => kprintln!("\x1b[31m[DEMO PIP] Failed:\x1b[0m {}", e),
        },
        "compare" => {
            kprintln!(
                "\x1b[1;36m=== Mars Pathfinder Priority Inversion Demo (Bounded 20-Tick Trial, Policy: {}) ===\x1b[0m",
                sched::current_policy()
            );
            kprintln!("  Tasks: mpf-low(prio=25, lock holder) | mpf-mid(prio=40, 20t CPU hog) | mpf-high(prio=60, waiter)");
            let off = match run_pip_trial(false) {
                Ok(r) => r,
                Err(e) => {
                    kprintln!("\x1b[31m[DEMO PIP] PIP OFF failed:\x1b[0m {}", e);
                    return;
                }
            };
            let on = match run_pip_trial(true) {
                Ok(r) => r,
                Err(e) => {
                    kprintln!("\x1b[31m[DEMO PIP] PIP ON failed:\x1b[0m {}", e);
                    return;
                }
            };
            kprintln!("  Mode      HighWaitTicks  HighWaitCycles     PipInherit  PipRestore  Status");
            kprintln!(
                "  \x1b[31mPIP OFF\x1b[0m   {:9} ({:3}ms) {:14}  {:10}  {:10}  \x1b[31mINVERSION (20t mid starved low)\x1b[0m",
                off.high_wait_ticks,
                off.high_wait_ticks * 10,
                off.high_wait_cycles,
                off.pip_inherits,
                off.pip_restores,
            );
            kprintln!(
                "  \x1b[32mPIP ON \x1b[0m   {:9} ({:3}ms) {:14}  {:10}  {:10}  \x1b[32mRECOVERED (low boosted->60)\x1b[0m",
                on.high_wait_ticks,
                on.high_wait_ticks * 10,
                on.high_wait_cycles,
                on.pip_inherits,
                on.pip_restores,
            );
            let saved_ticks = off.high_wait_ticks.saturating_sub(on.high_wait_ticks);
            let speedup_x10 = if on.high_wait_ticks > 0 {
                (off.high_wait_ticks * 10) / on.high_wait_ticks
            } else {
                off.high_wait_ticks * 10
            };
            kprintln!(
                "  \x1b[36mSummary\x1b[0m : High-prio wait reduced by {} ticks ({} ms) | ~{}.{}x lower latency",
                saved_ticks,
                saved_ticks * 10,
                speedup_x10 / 10,
                speedup_x10 % 10,
            );
        }
        other => {
            kprintln!(
                "\x1b[33mUsage:\x1b[0m demo pip [off|on|compare]  (got '{}')",
                other
            );
        }
    }
}

#[cfg_attr(feature = "qemu-test", allow(dead_code))]
fn print_single_pip_result(r: &PipTrialResult) {
    let tag = if r.pip_on {
        "\x1b[32mPIP ON\x1b[0m"
    } else {
        "\x1b[31mPIP OFF\x1b[0m"
    };
    kprintln!(
        "  [{}] high_wait={} ticks ({} ms, {} cycles) | low={}t mid={}t | PipInherit={} PipRestore={}",
        tag,
        r.high_wait_ticks,
        r.high_wait_ticks * 10,
        r.high_wait_cycles,
        r.low_ticks,
        r.mid_ticks,
        r.pip_inherits,
        r.pip_restores
    );
}

/// Producer-Consumer 压测结果。
#[derive(Clone, Copy, Debug)]
pub struct LockStressResult {
    pub total_items: usize,
    pub consumed_items: usize,
    pub produced_sum: u64,
    pub consumed_sum: u64,
    pub produced_xor: u64,
    pub consumed_xor: u64,
    pub mutex_acquisitions: u64,
    pub mutex_contentions: u64,
    pub elapsed_ticks: u64,
    pub elapsed_cycles: u64,
}

/// 多任务有界缓冲 Producer-Consumer 压测（2 生产者 + 2 消费者，`Semaphore` + `RtMutex`）。
pub fn run_prod_cons_stress() -> LockStressResult {
    const BUF_CAP: usize = 8;
    const NUM_PRODUCERS: usize = 2;
    const NUM_CONSUMERS: usize = 2;
    const ITEMS_PER_PRODUCER: usize = 64;
    const TOTAL_ITEMS: usize = NUM_PRODUCERS * ITEMS_PER_PRODUCER;
    const ITEMS_PER_CONSUMER: usize = TOTAL_ITEMS / NUM_CONSUMERS;

    struct BoundedRing {
        slots: [u64; BUF_CAP],
        head: usize,
        tail: usize,
        len: usize,
    }

    impl BoundedRing {
        const fn new() -> Self {
            Self {
                slots: [0; BUF_CAP],
                head: 0,
                tail: 0,
                len: 0,
            }
        }

        fn push(&mut self, val: u64) {
            assert!(self.len < BUF_CAP, "BoundedRing overflow");
            self.slots[self.head] = val;
            self.head = (self.head + 1) % BUF_CAP;
            self.len += 1;
        }

        fn pop(&mut self) -> u64 {
            assert!(self.len > 0, "BoundedRing underflow");
            let val = self.slots[self.tail];
            self.tail = (self.tail + 1) % BUF_CAP;
            self.len -= 1;
            val
        }
    }

    struct SharedPc {
        empty: Semaphore,
        filled: Semaphore,
        ring: RtMutex<BoundedRing>,
        produced_sum: AtomicU64,
        produced_xor: AtomicU64,
        consumed_sum: AtomicU64,
        consumed_xor: AtomicU64,
        consumed_count: AtomicUsize,
    }

    let pc = Arc::new(SharedPc {
        empty: Semaphore::new(BUF_CAP),
        filled: Semaphore::new(0),
        ring: RtMutex::new(BoundedRing::new()),
        produced_sum: AtomicU64::new(0),
        produced_xor: AtomicU64::new(0),
        consumed_sum: AtomicU64::new(0),
        consumed_xor: AtomicU64::new(0),
        consumed_count: AtomicUsize::new(0),
    });

    let t0 = pit::ticks();
    let c0 = cpu::rdtsc_ordered();

    let mut tids = Vec::with_capacity(NUM_PRODUCERS + NUM_CONSUMERS);

    for p in 0..NUM_PRODUCERS {
        let s = Arc::clone(&pc);
        let name = format!("prod-{}", p);
        let tid = sched::spawn(&name, move || {
            for seq in 0..ITEMS_PER_PRODUCER {
                let item = (((p as u64) + 1) << 32) | ((seq as u64 + 1) * 0x9E37_79B9);
                s.empty.down();
                {
                    let mut buf = s.ring.lock().expect("demo lock: producer mutex deadlock");
                    if (seq & 0x7) == 0 {
                        // 持锁短暂让出以真实制造多任务 RtMutex 争用并检验互斥不破坏缓冲区
                        sched::yield_now();
                    }
                    buf.push(item);
                }
                s.filled.up();
                s.produced_sum.fetch_add(item, Ordering::Relaxed);
                s.produced_xor.fetch_xor(item, Ordering::Relaxed);
                if (seq & 0x3) == 0 {
                    sched::yield_now();
                }
            }
        })
        .expect("demo lock: spawn producer failed");
        tids.push(tid);
    }

    for c in 0..NUM_CONSUMERS {
        let s = Arc::clone(&pc);
        let name = format!("cons-{}", c);
        let tid = sched::spawn(&name, move || {
            for seq in 0..ITEMS_PER_CONSUMER {
                s.filled.down();
                let item = {
                    let mut buf = s.ring.lock().expect("demo lock: consumer mutex deadlock");
                    if (seq & 0x7) == 3 {
                        sched::yield_now();
                    }
                    buf.pop()
                };
                s.empty.up();
                s.consumed_sum.fetch_add(item, Ordering::Relaxed);
                s.consumed_xor.fetch_xor(item, Ordering::Relaxed);
                s.consumed_count.fetch_add(1, Ordering::Relaxed);
                if (seq & 0x3) == 1 {
                    sched::yield_now();
                }
            }
        })
        .expect("demo lock: spawn consumer failed");
        tids.push(tid);
    }

    for tid in tids {
        sched::join(tid);
    }

    let t1 = pit::ticks();
    let c1 = cpu::rdtsc_ordered();
    let mstats = pc.ring.stats();

    LockStressResult {
        total_items: TOTAL_ITEMS,
        consumed_items: pc.consumed_count.load(Ordering::Acquire),
        produced_sum: pc.produced_sum.load(Ordering::Acquire),
        consumed_sum: pc.consumed_sum.load(Ordering::Acquire),
        produced_xor: pc.produced_xor.load(Ordering::Acquire),
        consumed_xor: pc.consumed_xor.load(Ordering::Acquire),
        mutex_acquisitions: mstats.acquisitions,
        mutex_contentions: mstats.contentions,
        elapsed_ticks: t1.saturating_sub(t0),
        elapsed_cycles: c1.saturating_sub(c0),
    }
}

/// 交互式 `demo lock` 命令实现。
#[cfg_attr(feature = "qemu-test", allow(dead_code))]
pub fn cmd_demo_lock() {
    kprintln!("\x1b[1;36m=== Producer-Consumer Contention Stress Test (Semaphore + RtMutex) ===\x1b[0m");
    let r = run_prod_cons_stress();
    let ok = r.consumed_items == r.total_items
        && r.consumed_sum == r.produced_sum
        && r.consumed_xor == r.produced_xor;
    kprintln!(
        "  Items      : {}/{} transferred (zero loss/corruption: {})",
        r.consumed_items,
        r.total_items,
        if ok { "\x1b[32mPASS\x1b[0m" } else { "\x1b[31mFAIL\x1b[0m" }
    );
    kprintln!(
        "  Checksums  : sum={:#018x} (match={})  xor={:#018x} (match={})",
        r.consumed_sum,
        r.consumed_sum == r.produced_sum,
        r.consumed_xor,
        r.consumed_xor == r.produced_xor
    );
    kprintln!(
        "  Contention : mutex_locks={} contentions={} | elapsed={} ticks ({} cycles)",
        r.mutex_acquisitions,
        r.mutex_contentions,
        r.elapsed_ticks,
        r.elapsed_cycles
    );
}

/// 单个调度策略的 `bench-sched` 评测结果。
#[derive(Clone, Copy, Debug)]
pub struct PolicyBenchResult {
    pub policy: SchedPolicy,
    /// 稳态乒乓切换样本数（排除任务 spawn/join/reap 栈分配与释放开销）。
    pub steady_switches: u64,
    /// 稳态单次上下文切换平均 RDTSC 周期（`steady_cycles / steady_switches`）。
    pub steady_cycles_per_switch: u64,
    /// 从 `TRACE_RING` 提取的 IRQ0 定时器唤醒样本数（`sleep_ticks` 在 `IRQ0` 内唤醒）。
    pub wake_samples: u64,
    /// IRQ0 定时器唤醒平均派发延迟（RDTSC 周期）。
    pub wake_avg_cycles: u64,
    /// IRQ0 定时器唤醒累计等待滴答数（PIT ticks）。
    pub wake_total_ticks: u64,
    /// 真实跨任务同步 `Semaphore::up()` 唤醒（非 IRQ0 路径）样本数。
    pub sem_wake_samples: u64,
    /// 真实跨任务同步 `Semaphore::up()` 唤醒派发平均延迟（RDTSC 周期，`SemWake2Dispatch`）。
    pub sem_wake_avg_cycles: u64,
    /// 真实跨任务同步 `Semaphore::up()` 唤醒累计等待滴答数（PIT ticks）。
    pub sem_wake_total_ticks: u64,
}

/// 在指定调度策略下测量真实跨任务同步 `Semaphore::up()` 唤醒派发延迟（`SemWake2Dispatch`，严格在 `IRQ0` 之外触发）。
///
/// 场景：后台 CPU 竞争任务（`nice=0, slice=8`）先消耗 10 ticks 使其在 MLFQ 降级至低优先队列并在 EEVDF 中推进 `vruntime`，
/// 随后每轮在任务态直接调用 `Semaphore::up()` 唤醒阻塞中的交互任务（`nice=-2, slice=2`）并继续占用 CPU 不主动让出：
/// - `RR`：不抢占，交互任务需等到当前时间片耗尽（数 ticks / 千万级周期）；
/// - `MLFQ` / `EEVDF`：`should_preempt_for_wakeup` 立即在 `up()` 内同步抢占（微秒级 / 0 ticks）。
pub fn bench_sem_wakeup_for_policy(policy: SchedPolicy) -> Result<(u64, u64, u64), &'static str> {
    const SEM_ROUNDS: usize = 5;
    let _pin_cpu0 = sched::CpuPinGuard::pin_to_cpu(0);
    let orig_policy = sched::current_policy();
    let _ = sched::set_policy(policy);

    struct SemBenchShared {
        wake_sem: Semaphore,
        round_done: AtomicBool,
        abort: AtomicBool,
        wake_tsc: AtomicU64,
        wake_tick: AtomicU64,
        cycles_sum: AtomicU64,
        ticks_sum: AtomicU64,
        samples: AtomicU64,
    }

    let sh = Arc::new(SemBenchShared {
        wake_sem: Semaphore::new(0),
        round_done: AtomicBool::new(false),
        abort: AtomicBool::new(false),
        wake_tsc: AtomicU64::new(0),
        wake_tick: AtomicU64::new(0),
        cycles_sum: AtomicU64::new(0),
        ticks_sum: AtomicU64::new(0),
        samples: AtomicU64::new(0),
    });

    let sh_inter = Arc::clone(&sh);
    let inter_tid = match sched::spawn_with_config_on_cpu(
        "sem-inter",
        SpawnConfig {
            base_prio: PRIO_NORMAL,
            nice: -2,
            slice_ticks: 2,
        },
        1u16 << 0,
        move || {
            for _ in 0..SEM_ROUNDS {
                sh_inter.wake_sem.down();
                let c1 = cpu::rdtsc_end();
                let t1 = pit::ticks();
                if sh_inter.abort.load(Ordering::Acquire) {
                    return;
                }
                let c0 = sh_inter.wake_tsc.load(Ordering::Acquire);
                let t0 = sh_inter.wake_tick.load(Ordering::Acquire);
                sh_inter
                    .cycles_sum
                    .fetch_add(c1.saturating_sub(c0), Ordering::Relaxed);
                sh_inter
                    .ticks_sum
                    .fetch_add(t1.saturating_sub(t0), Ordering::Relaxed);
                sh_inter.samples.fetch_add(1, Ordering::Relaxed);
                // 极短交互计算（保持低 CPU 占用，MLFQ 留在 Q0、EEVDF 保持正 lag/短截止时间）
                let mut v = 0u64;
                for k in 0..256u64 {
                    v = v.wrapping_add(k);
                    core::hint::black_box(v);
                }
                sh_inter.round_done.store(true, Ordering::Release);
            }
        },
    ) {
        Ok(tid) => tid,
        Err(_) => {
            let _ = sched::set_policy(orig_policy);
            return Err("bench-sched: failed to spawn sem-inter worker");
        }
    };

    let sh_hog = Arc::clone(&sh);
    let hog_tid = match sched::spawn_with_config_on_cpu(
        "sem-hog",
        SpawnConfig {
            base_prio: PRIO_NORMAL,
            nice: 0,
            slice_ticks: 8,
        },
        1u16 << 0,
        move || {
            // 先消耗 10 ticks CPU，使后台任务在 MLFQ 降级至 Q2/Q3 且在 EEVDF 积累充足 vruntime
            let warmup_target = sched::current_ticks_run().saturating_add(10);
            let mut acc = 0u64;
            while sched::current_ticks_run() < warmup_target {
                acc = acc.wrapping_add(1);
                core::hint::black_box(acc);
            }

            for _ in 0..SEM_ROUNDS {
                // 等待交互任务确实阻塞在 wake_sem 上
                while sh_hog.wake_sem.stats().waiting == 0 {
                    sched::yield_now();
                }
                sh_hog.round_done.store(false, Ordering::Release);
                // 在当前时间片内先运行 1 tick，确保处于非刚 yield 的真实 CPU 竞争态
                let mid_target = sched::current_ticks_run().saturating_add(1);
                while sched::current_ticks_run() < mid_target {
                    acc = acc.wrapping_add(3);
                    core::hint::black_box(acc);
                }

                // 在任务态（非 IRQ0）直接记录起点并调用 Semaphore::up() 唤醒交互任务
                sh_hog.wake_tick.store(pit::ticks(), Ordering::Release);
                sh_hog
                    .wake_tsc
                    .store(cpu::rdtsc_start(), Ordering::Release);
                sh_hog.wake_sem.up();

                // 不主动让出 CPU，继续自旋直至交互任务获得调度并置位 round_done
                while !sh_hog.round_done.load(Ordering::Acquire) {
                    acc = acc.wrapping_add(5);
                    core::hint::black_box(acc);
                }
            }
        },
    ) {
        Ok(tid) => tid,
        Err(_) => {
            sh.abort.store(true, Ordering::Release);
            sh.wake_sem.up();
            sched::join(inter_tid);
            let _ = sched::set_policy(orig_policy);
            return Err("bench-sched: failed to spawn sem-hog worker");
        }
    };

    sched::join(hog_tid);
    sched::join(inter_tid);
    let _ = sched::set_policy(orig_policy);

    let samples = sh.samples.load(Ordering::Acquire);
    if samples == 0 {
        return Err("bench-sched: zero SemWake2Dispatch samples recorded");
    }
    let avg_cyc = sh.cycles_sum.load(Ordering::Acquire) / samples;
    let total_ticks = sh.ticks_sum.load(Ordering::Acquire);
    Ok((samples, avg_cyc, total_ticks))
}

/// 评测单个调度策略的**稳态**上下文切换开销与基于跟踪时间戳的真实 runnable-to-dispatch 唤醒延迟。
///
/// 任何任务创建失败都会安全回收已派生子任务并恢复原始调度策略后返回 `Err`，绝不 Panic。
pub fn bench_one_policy(policy: SchedPolicy) -> Result<PolicyBenchResult, &'static str> {
    let _pin_cpu0 = sched::CpuPinGuard::pin_to_cpu(0);
    let orig_policy = sched::current_policy();
    let _ = sched::set_policy(policy);

    // 1. 稳态 Ping-pong 自愿切换延迟测量（RDTSC 严格仅包裹稳态切换循环，完全排除 spawn/join/reap）
    const WARMUP_ROUNDS: u64 = 4;
    const ROUNDS: u64 = 100;
    let partner_ready = Arc::new(AtomicBool::new(false));
    let stop_partner = Arc::new(AtomicBool::new(false));

    let pr = Arc::clone(&partner_ready);
    let sp = Arc::clone(&stop_partner);
    let partner = match sched::spawn_on_cpu("bench-pp", 0, move || {
        pr.store(true, Ordering::Release);
        while !sp.load(Ordering::Acquire) {
            sched::yield_now();
        }
    }) {
        Ok(tid) => tid,
        Err(_) => {
            let _ = sched::set_policy(orig_policy);
            return Err("bench-sched: failed to spawn ping-pong partner");
        }
    };

    while !partner_ready.load(Ordering::Acquire) {
        sched::yield_now();
    }
    for _ in 0..WARMUP_ROUNDS {
        sched::yield_now();
    }

    let sw_before = sched::total_switches();
    let c0 = cpu::rdtsc_start();
    for _ in 0..ROUNDS {
        sched::yield_now();
    }
    let c1 = cpu::rdtsc_end();
    let sw_after = sched::total_switches();

    stop_partner.store(true, Ordering::Release);
    sched::join(partner);

    let steady_switches = sw_after.saturating_sub(sw_before);
    if steady_switches == 0 {
        let _ = sched::set_policy(orig_policy);
        return Err("bench-sched: zero steady-state context switches observed");
    }
    let steady_cycles_per_switch = c1.saturating_sub(c0) / steady_switches;

    // 2. 真实 runnable-to-dispatch 唤醒延迟测量：
    //    2 个 CPU 密集背景任务满载干扰下，交互任务执行 3 轮短休眠；
    //    直接从 `TRACE_RING` 配对每次 `Wake (is_switch=false)` -> `Dispatch (is_switch=true)` 时间戳！
    const BURSTS: u64 = 3;
    let stop_bg = Arc::new(AtomicBool::new(false));
    let mut bg_tids = Vec::new();
    for i in 0..2usize {
        let stop = Arc::clone(&stop_bg);
        let name = format!("bg-cpu-{}", i);
        let tid = match sched::spawn_with_config_on_cpu(
            &name,
            SpawnConfig {
                base_prio: PRIO_NORMAL,
                nice: 0,
                slice_ticks: 8,
            },
            1u16 << 0,
            move || {
                let mut acc = 0u64;
                while !stop.load(Ordering::Acquire) {
                    acc = acc.wrapping_add(1);
                    core::hint::black_box(acc);
                }
            },
        ) {
            Ok(tid) => tid,
            Err(_) => {
                stop_bg.store(true, Ordering::Release);
                for prev in bg_tids {
                    sched::join(prev);
                }
                let _ = sched::set_policy(orig_policy);
                return Err("bench-sched: failed to spawn bg-cpu worker");
            }
        };
        bg_tids.push(tid);
    }

    let measure_start_tsc = Arc::new(AtomicU64::new(0));
    let ms = Arc::clone(&measure_start_tsc);
    let interactive_tid = match sched::spawn_with_config_on_cpu(
        "interactive",
        SpawnConfig {
            base_prio: PRIO_NORMAL,
            nice: -2,
            slice_ticks: 2,
        },
        1u16 << 0,
        move || {
            // 记录进入首轮 sleep 前的基准 TSC，确保只统计真实 sleep->wake->dispatch 窗口
            ms.store(cpu::rdtsc_start(), Ordering::Release);
            for _ in 0..BURSTS {
                sched::sleep_ticks(2);
                // 模拟极短交互响应处理后再次休眠
                let mut v = 0u64;
                for k in 0..512u64 {
                    v = v.wrapping_add(k);
                    core::hint::black_box(v);
                }
            }
        },
    ) {
        Ok(tid) => tid,
        Err(_) => {
            stop_bg.store(true, Ordering::Release);
            for prev in bg_tids {
                sched::join(prev);
            }
            let _ = sched::set_policy(orig_policy);
            return Err("bench-sched: failed to spawn interactive worker");
        }
    };

    sched::join(interactive_tid);
    stop_bg.store(true, Ordering::Release);
    for tid in bg_tids {
        sched::join(tid);
    }
    let _ = sched::set_policy(orig_policy);

    // 从调度器跟踪环精确配对 `Wake (!is_switch)` 与后续 `Dispatch (is_switch)`
    let start_tsc = measure_start_tsc.load(Ordering::Acquire);
    let events = trace::snapshot_recent(TRACE_CAPACITY);
    let mut pending_wake: Option<(u64, u64)> = None;
    let mut wake_samples: u64 = 0;
    let mut wake_cycles_sum: u64 = 0;
    let mut wake_ticks_sum: u64 = 0;

    for ev in &events {
        if ev.tsc < start_tsc || ev.to_tid != interactive_tid {
            continue;
        }
        if !ev.is_switch && ev.reason == SchedReason::Wake {
            pending_wake = Some((ev.tsc, ev.tick));
        } else if ev.is_switch
            && let Some((w_tsc, w_tick)) = pending_wake.take()
        {
            wake_cycles_sum = wake_cycles_sum.saturating_add(ev.tsc.saturating_sub(w_tsc));
            wake_ticks_sum = wake_ticks_sum.saturating_add(ev.tick.saturating_sub(w_tick));
            wake_samples += 1;
        }
    }

    if wake_samples == 0 {
        return Err("bench-sched: zero Wake->Dispatch samples observed in trace ring");
    }
    let wake_avg_cycles = wake_cycles_sum / wake_samples;

    // 3. 真实跨任务同步 Semaphore::up() 唤醒派发延迟（非 IRQ0 路径，验证 EEVDF/MLFQ 同步抢占）
    let (sem_wake_samples, sem_wake_avg_cycles, sem_wake_total_ticks) =
        bench_sem_wakeup_for_policy(policy)?;

    Ok(PolicyBenchResult {
        policy,
        steady_switches,
        steady_cycles_per_switch,
        wake_samples,
        wake_avg_cycles,
        wake_total_ticks: wake_ticks_sum,
        sem_wake_samples,
        sem_wake_avg_cycles,
        sem_wake_total_ticks,
    })
}

/// 交互式 `bench-sched` 命令：对比 `RR` / `MLFQ` / `EEVDF` 稳态切换延迟与真实唤醒派发延迟。
#[cfg_attr(feature = "qemu-test", allow(dead_code))]
pub fn cmd_bench_sched() {
    if !pit::is_calibrated() {
        kprintln!(
            "\x1b[33m[WARN]\x1b[0m bench-sched requires active 100 Hz PIT IRQ0 ticks (PIT unavailable on this platform)."
        );
        return;
    }
    let orig = sched::current_policy();
    kprintln!("\x1b[1;36m=== Scheduler Comparative Benchmark (Steady-State Switch & Trace Wake Latency) ===\x1b[0m");
    let rr = match bench_one_policy(SchedPolicy::Rr) {
        Ok(r) => r,
        Err(e) => {
            let _ = sched::set_policy(orig);
            kprintln!("\x1b[31m[BENCH-SCHED] Failed (RR):\x1b[0m {}", e);
            return;
        }
    };
    let mlfq = match bench_one_policy(SchedPolicy::Mlfq) {
        Ok(r) => r,
        Err(e) => {
            let _ = sched::set_policy(orig);
            kprintln!("\x1b[31m[BENCH-SCHED] Failed (MLFQ):\x1b[0m {}", e);
            return;
        }
    };
    let eevdf = match bench_one_policy(SchedPolicy::Eevdf) {
        Ok(r) => r,
        Err(e) => {
            let _ = sched::set_policy(orig);
            kprintln!("\x1b[31m[BENCH-SCHED] Failed (EEVDF):\x1b[0m {}", e);
            return;
        }
    };
    let _ = sched::set_policy(orig);

    let results = [rr, mlfq, eevdf];
    kprintln!("  Policy   SteadySw   Switch(cyc/sw)   Irq0Wake(cyc)   SemWake2Dispatch(cyc)   SemTicks");
    for r in &results {
        kprintln!(
            "  \x1b[33m{:<6}\x1b[0m   {:8}   {:14}   {:13}   {:21}   {:8}",
            r.policy.short_name(),
            r.steady_switches,
            r.steady_cycles_per_switch,
            r.wake_avg_cycles,
            r.sem_wake_avg_cycles,
            r.sem_wake_total_ticks,
        );
    }
    kprintln!("  (Irq0Wake = sleep_ticks inside IRQ0; SemWake2Dispatch = sync Semaphore::up outside IRQ0)");
    kprintln!("  (Restored active policy to {})", orig);
}
