//! 执行域真实 on-CPU 记账与两层公平调度（外层 Stride + 内层 EEVDF + 跨域 PIP）自检与 Exp C A/B 实测套件。
//!
//! 严格架构无关（仅通过 `arch::read_cycles` / `arch::read_cycles_ordered` / `arch::mono_ticks` /
//! `arch::tsc_per_ms` 与 `sched` HAL 工作），全程纯整数定点运算（零 FP/SIMD）。

use alloc::boxed::Box;
use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use crate::agent::domain;
use crate::agent::receipt::{
    DOMAIN_CPU_FLAG_FROZEN, DOMAIN_CPU_STATS_VERSION, DOMAIN_CPU_WEIGHT_DEFAULT,
};
#[cfg(feature = "qemu-test")]
use crate::agent::receipt::{
    DOMAIN_SCHED_CTL_GET_FLAGS, DOMAIN_SCHED_CTL_SET_ACCOUNTING, DOMAIN_SCHED_CTL_SET_MODE,
    DomainCpuStats,
};
use crate::arch::{self, smp};
use crate::kprintln;
use crate::mm::buddy;
use crate::mm::slub;
use crate::sched;
use crate::sched::eevdf::{
    self, DomainSchedSlot, EevdfRunQueue, calc_stride_pass_delta, calc_vslice,
    clamp_domain_wakeup_pass, pick_next_domain, settle_domain_runtime, weight_for_nice,
};
use crate::sched::task::{
    AgentRole, GuardedStack, PRIO_NORMAL, SpawnConfig, Task, TaskState, TaskTable, Tid,
};
use crate::sched::trace::SchedPolicy;
use crate::sync::{RtMutex, Semaphore, pip_enabled, set_pip_enabled};

/// 统计排序后样本数组的 `(median, p95, min, max)`（纯整数，零浮点）。
fn stats_med_p95_min_max(samples: &mut [u64]) -> (u64, u64, u64, u64) {
    if samples.is_empty() {
        return (0, 0, 0, 0);
    }
    samples.sort_unstable();
    let n = samples.len();
    let min = samples[0];
    let max = samples[n - 1];
    let med = if (n & 1) == 1 {
        samples[n / 2]
    } else {
        (samples[n / 2 - 1] / 2)
            .saturating_add(samples[n / 2] / 2)
            .saturating_add((samples[n / 2 - 1] & 1) & (samples[n / 2] & 1))
    };
    let p95_idx = ((n.saturating_mul(95)).div_ceil(100)).saturating_sub(1).min(n - 1);
    let p95 = samples[p95_idx];
    (med, p95, min, max)
}

/// 计算相对变化百分点（单位 0.1%，带符号：`(cur - base) * 1000 / base`）。
fn signed_delta_x10_pct(cur: u64, base: u64) -> i64 {
    if base == 0 {
        return 0;
    }
    let diff = (cur as i128) - (base as i128);
    ((diff * 1000) / (base as i128)) as i64
}

/// 构造无硬件依赖的模拟任务（供确定性单核 200 片轨迹校验复用真实 `EevdfRunQueue`）。
fn make_trace_task(tid: Tid, slot_idx: u16, generation: u32, stack: GuardedStack) -> Box<Task> {
    let w = weight_for_nice(0);
    let vs = calc_vslice(1, w);
    let mut t = unsafe {
        Task::new(
            tid,
            "trace-w",
            SpawnConfig {
                base_prio: PRIO_NORMAL,
                nice: 0,
                slice_ticks: 1,
            },
            w,
            0,
            vs,
            1,
            stack,
            0,
            Box::new(|| {}),
        )
    };
    t.state = TaskState::Ready;
    t.domain_sched_ref = Some((slot_idx, generation));
    Box::new(t)
}

/// 运行确定性单核 200 等长片轨迹校验（100% 复用生产 `settle_domain_runtime` / `pick_next_domain` /
/// `clamp_domain_wakeup_pass` / `EevdfRunQueue`）。
fn run_two_domain_200_slice_trace(
    slot_a: usize,
    slot_b: usize,
    weight_a: u32,
    weight_b: u32,
    tid_a: Tid,
    tids_b: &[Tid; 8],
) -> (u32, u32, [u32; 8]) {
    const SLICE_CYCLES: u64 = 10_000;
    const TOTAL_SLICES: usize = 200;

    let b_before = buddy::stats();
    let mut slots = [DomainSchedSlot::empty(); 4];
    slots[slot_a].reset_for_alloc(weight_a, 0);
    slots[slot_b].reset_for_alloc(weight_b, 0);
    let gen_a = slots[slot_a].generation;
    let gen_b = slots[slot_b].generation;

    let mut tasks = TaskTable::new();
    tasks.reserve(10);
    let mut rq = EevdfRunQueue::new();
    rq.reserve(10);

    let sa = GuardedStack::alloc().expect("trace stack A");
    tasks.insert(tid_a, make_trace_task(tid_a, slot_a as u16, gen_a, sa));
    rq.enqueue(tid_a);

    for &tb in tids_b {
        let sb = GuardedStack::alloc().expect("trace stack B");
        tasks.insert(tb, make_trace_task(tb, slot_b as u16, gen_b, sb));
        rq.enqueue(tb);
    }

    let group_of = |t: &Task| -> usize {
        t.domain_sched_ref.map_or(3, |(s, _)| s as usize)
    };

    let mut a_slices = 0u32;
    let mut b_slices = 0u32;
    let mut b_per_worker = [0u32; 8];
    let mut clock = 1_000_000u64;
    let mut last_tsc = clock;

    for _ in 0..TOTAL_SLICES {
        let (elig_mask, _) = rq.scan_ready_groups_for_cpu(&tasks, 0, group_of);
        let picked_g = pick_next_domain(&slots, elig_mask).expect("must pick domain");
        let picked_tid = rq
            .pick_next_in_group_for_cpu(&tasks, 0, &[], picked_g, group_of)
            .expect("must pick task in domain");

        if let Some(t) = tasks.get_mut(&picked_tid) {
            t.state = TaskState::Running;
        }
        clock = clock.saturating_add(SLICE_CYCLES);
        let (delta, _, anom) =
            settle_domain_runtime(&mut slots[picked_g], &mut last_tsc, clock, true);
        assert_eq!(delta, SLICE_CYCLES);
        assert!(!anom);

        if picked_g == slot_a {
            a_slices += 1;
        } else {
            b_slices += 1;
            if let Some(pos) = tids_b.iter().position(|&x| x == picked_tid) {
                b_per_worker[pos] += 1;
            }
        }

        if let Some(t) = tasks.get_mut(&picked_tid) {
            let _ = eevdf::account_tick(t);
            t.state = TaskState::Ready;
        }
        rq.enqueue(picked_tid);
    }

    assert_eq!(
        slots[slot_a].runtime_cycles,
        (a_slices as u64) * SLICE_CYCLES
    );
    assert_eq!(
        slots[slot_b].runtime_cycles,
        (b_slices as u64) * SLICE_CYCLES
    );

    for (_, mut t) in tasks {
        if let Some(stk) = t.stack.take() {
            unsafe {
                stk.free();
            }
        }
    }
    drop(rq);
    let b_after = buddy::stats();
    let raw_delta = (b_before.free_frames as isize) - (b_after.free_frames as isize);
    let slab_delta = (b_after.slab_frames as isize) - (b_before.slab_frames as isize);
    assert!(
        raw_delta - slab_delta <= 0,
        "deterministic trace leaked Buddy frames (raw_delta={}, slab_delta={})",
        raw_delta,
        slab_delta
    );
    (a_slices, b_slices, b_per_worker)
}

/// 全部确定性单核轨迹与隐藏变式校验（200 片 1:1 / 1:3 / B 阻塞 10 片 / 交换 TID / 同刻无重计 /
/// 时钟倒退异常 / 提前 yield / 四核预留防震荡与跨核迁移结算）。
pub fn verify_deterministic_200_slice_traces() {
    // 1. 等权 A1/B8 (100:100, 200 片) -> 精确 100 / 100，B 内 8 线程均分 12..=13 片
    let b_tids = [10, 11, 12, 13, 14, 15, 16, 17];
    let (a_eq, b_eq, b_dist) = run_two_domain_200_slice_trace(0, 1, 100, 100, 2, &b_tids);
    assert_eq!((a_eq, b_eq), (100, 100), "A1/B8 1:1 must be exact 100/100");
    for (i, &c) in b_dist.iter().enumerate() {
        assert!(
            (12..=13).contains(&c),
            "B worker {} got {} slices (expected 12..=13)",
            i,
            c
        );
    }

    // 2. 1:3 权重 A1/B8 (100:300, 200 片) -> 精确 50 / 150
    let (a_13, b_13, _) = run_two_domain_200_slice_trace(0, 1, 100, 300, 2, &b_tids);
    assert_eq!((a_13, b_13), (50, 150), "A1/B8 1:3 must be exact 50/150");

    // 3. 隐藏变式：交换 TID 与槽位顺序 (B 在槽 0 且 TID 2..=9，A 在槽 1 且 TID 99) -> 仍精确 100/100 与 50/150
    let swapped_b_tids = [2, 3, 4, 5, 6, 7, 8, 9];
    let (a_sw_eq, b_sw_eq, _) = run_two_domain_200_slice_trace(1, 0, 100, 100, 99, &swapped_b_tids);
    assert_eq!(
        (a_sw_eq, b_sw_eq),
        (100, 100),
        "swapped TID/slot 1:1 must remain exact 100/100"
    );
    let (a_sw_13, b_sw_13, _) = run_two_domain_200_slice_trace(1, 0, 100, 300, 99, &swapped_b_tids);
    assert_eq!(
        (a_sw_13, b_sw_13),
        (50, 150),
        "swapped TID/slot 1:3 must remain exact 50/150"
    );

    // 4. B 阻塞 10 片（全部 10 片归 A，工作守恒）+ 唤醒限幅防囤积信用（随后 20 片精确 10/10）
    {
        const SLICE: u64 = 10_000;
        let mut slots = [DomainSchedSlot::empty(); 2];
        slots[0].reset_for_alloc(100, 0);
        slots[1].reset_for_alloc(100, 0);
        let mut clock = 500_000u64;
        let mut last = clock;

        let mut a_blk = 0u32;
        let mut b_blk = 0u32;
        for _ in 0..10 {
            let g = pick_next_domain(&slots, 1u128 << 0).unwrap();
            clock += SLICE;
            let _ = settle_domain_runtime(&mut slots[g], &mut last, clock, true);
            if g == 0 {
                a_blk += 1;
            } else {
                b_blk += 1;
            }
        }
        assert_eq!((a_blk, b_blk), (10, 0), "blocked 10 slices must all go to A");

        // B 唤醒时夹紧 pass 至当前活跃域 A 的 pass，防止囤积 10 片信用反噬 A
        clamp_domain_wakeup_pass(&mut slots, 1, 1u128 << 0);
        assert_eq!(slots[1].pass, slots[0].pass, "wakeup pass clamp must align B to A");

        let mut a_post = 0u32;
        let mut b_post = 0u32;
        for _ in 0..20 {
            let g = pick_next_domain(&slots, (1u128 << 0) | (1u128 << 1)).unwrap();
            clock += SLICE;
            let _ = settle_domain_runtime(&mut slots[g], &mut last, clock, true);
            if g == 0 {
                a_post += 1;
            } else {
                b_post += 1;
            }
        }
        assert_eq!(
            (a_post, b_post),
            (10, 10),
            "post-wakeup 20 slices must be 10/10 with zero credit hoarding"
        );
    }

    // 5. 同刻 tick + switch 零重复计费 & 时钟倒退异常不负扣
    {
        let mut slot = DomainSchedSlot::empty();
        slot.reset_for_alloc(100, 0);
        let mut last = 1_000_000u64;
        let (d1, p1, a1) = settle_domain_runtime(&mut slot, &mut last, 1_010_000, true);
        let (d2, p2, a2) = settle_domain_runtime(&mut slot, &mut last, 1_010_000, true);
        assert_eq!((d1, a1), (10_000, false));
        assert!(p1 > 0);
        assert_eq!((d2, p2, a2), (0, 0, false), "same-timestamp tick+switch must not double-bill");
        assert_eq!(slot.runtime_cycles, 10_000);

        let rt_before = slot.runtime_cycles;
        let pass_before = slot.pass;
        let (d3, p3, a3) = settle_domain_runtime(&mut slot, &mut last, 1_009_500, true);
        assert_eq!((d3, p3, a3), (0, 0, true), "backward clock must flag anomaly without deduction");
        assert_eq!(slot.runtime_cycles, rt_before);
        assert_eq!(slot.pass, pass_before);
        assert_eq!(slot.clock_anomalies, 1);
    }

    // 6. 提前 yield（25% 时间片）与四核预留冲销 / 跨核迁移结算
    {
        const FULL_SLICE: u64 = 10_000;
        let mut slots = [DomainSchedSlot::empty(); 2];
        slots[0].reset_for_alloc(100, 0);
        slots[1].reset_for_alloc(100, 0);
        let (full_res, _) = calc_stride_pass_delta(FULL_SLICE, 100, 0);

        // 核 0 选中域 0 并预留 1 片虚拟服务；核 1 并发选域看到域 0 有效 pass 更大，立即选域 1（零震荡）
        let g0 = pick_next_domain(&slots, 0b11).unwrap();
        assert_eq!(g0, 0);
        slots[0].reserved_pass_delta = slots[0].reserved_pass_delta.saturating_add(full_res);
        let g1 = pick_next_domain(&slots, 0b11).unwrap();
        assert_eq!(g1, 1, "Core 1 must pick Domain 1 while Core 0 holds reservation on Domain 0");

        // 域 0 在核 0 仅运行 25% 片即提前 yield：按实耗结算 2500 cyc，冲销剩余预留
        let mut cpu0_last = 2_000_000u64;
        let (d_yield, dpass_yield, _) =
            settle_domain_runtime(&mut slots[0], &mut cpu0_last, 2_002_500, true);
        assert_eq!(d_yield, 2_500);
        assert_eq!(dpass_yield, full_res / 4);
        slots[0].reserved_pass_delta = 0; // 切离冲销全部剩余预留
        assert_eq!(slots[0].pass, full_res / 4);

        // 模拟跨核迁移至核 1：源核已结算 2500 cyc，目标核从自身时钟游标重启并计 1 次迁移
        let mut cpu1_last = 9_500_000u64;
        slots[0].migrations = slots[0].migrations.saturating_add(1);
        let (d_dst, _, _) = settle_domain_runtime(&mut slots[0], &mut cpu1_last, 9_507_500, true);
        assert_eq!(d_dst, 7_500);
        assert_eq!(slots[0].runtime_cycles, 10_000);
        assert_eq!(slots[0].migrations, 1);
    }
}

/// 实测纯睡眠任务在睡眠期的真实 `runtime_cycles` 远小于墙钟耗时（接近 0）。
fn verify_real_kernel_sleep_accounting() -> (u64, u64) {
    let _pin_cpu0 = sched::CpuPinGuard::pin_to_cpu(0);
    let slot = sched::alloc_domain_sched_slot(DOMAIN_CPU_WEIGHT_DEFAULT)
        .expect("alloc sleep test domain slot");
    let wall_t0 = arch::read_cycles_ordered();
    let tid = sched::spawn_in_domain_slot_on_cpu(
        "dom-sleep",
        SpawnConfig::for_role(AgentRole::Worker),
        1u16 << 0,
        slot,
        || {
            sched::sleep_ticks(6);
        },
    )
    .expect("spawn dom-sleep");
    sched::join(tid);
    let wall_cyc = arch::read_cycles_ordered().saturating_sub(wall_t0).max(1);
    let stats = sched::freeze_domain_sched_slot(slot).expect("freeze sleep domain slot");
    sched::free_domain_sched_slot(slot);

    assert_eq!(stats.version, DOMAIN_CPU_STATS_VERSION);
    assert_eq!(stats.active_tasks_peak, 1);
    assert!(
        (stats.flags & DOMAIN_CPU_FLAG_FROZEN) != 0,
        "frozen sleep domain stats must set FROZEN flag"
    );
    assert!(
        stats.runtime_cycles.saturating_mul(10) < wall_cyc,
        "sleeping domain runtime_cycles ({}) must be << wall_cycles ({})",
        stats.runtime_cycles,
        wall_cyc
    );
    (wall_cyc, stats.runtime_cycles)
}

/// 运行单次饱和双域 CPU 份额与吞吐量实测（`na` 个 A 线程 vs `nb` 个 B 线程，持续 `duration_ticks`）。
/// 返回 `(a_share_x10_pct, a_runtime_cyc, b_runtime_cyc, tput_work_per_100m_cyc)`。
fn run_domain_fairness_trial(
    cpu_mask: u16,
    na: usize,
    nb: usize,
    weight_a: u32,
    weight_b: u32,
    duration_ticks: u64,
    hierarchical: bool,
) -> (u64, u64, u64, u64) {
    let prev_pol = sched::current_policy();
    let prev_acct = sched::is_domain_accounting_enabled();
    let prev_hier = sched::is_hierarchical_sched_enabled();

    let _ = sched::set_policy(SchedPolicy::Eevdf);
    let _ = sched::set_domain_accounting_enabled(true);
    let _ = sched::set_hierarchical_sched_enabled(hierarchical);

    let slot_a = sched::alloc_domain_sched_slot(weight_a).expect("alloc trial slot A");
    let slot_b = sched::alloc_domain_sched_slot(weight_b).expect("alloc trial slot B");

    let ready_cnt = Arc::new(AtomicUsize::new(0));
    let go = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));
    let work_a = Arc::new(AtomicU64::new(0));
    let work_b = Arc::new(AtomicU64::new(0));
    let total_workers = na + nb;

    let mut tids = Vec::with_capacity(total_workers);

    for i in 0..na {
        let rc = Arc::clone(&ready_cnt);
        let g = Arc::clone(&go);
        let s = Arc::clone(&stop);
        let w = Arc::clone(&work_a);
        let nm = format!("domA-w{}", i);
        let tid = sched::spawn_in_domain_slot_on_cpu(
            &nm,
            SpawnConfig::for_role(AgentRole::Worker),
            cpu_mask,
            slot_a,
            move || {
                rc.fetch_add(1, Ordering::AcqRel);
                while !g.load(Ordering::Acquire) {
                    sched::yield_now();
                }
                let mut acc = 0x1234_5678u64;
                let mut units = 0u64;
                while !s.load(Ordering::Acquire) {
                    for _ in 0..2048u32 {
                        acc = acc.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                    }
                    core::hint::black_box(acc);
                    units += 1;
                }
                w.fetch_add(units, Ordering::Relaxed);
            },
        )
        .expect("spawn domA worker");
        tids.push(tid);
    }

    for i in 0..nb {
        let rc = Arc::clone(&ready_cnt);
        let g = Arc::clone(&go);
        let s = Arc::clone(&stop);
        let w = Arc::clone(&work_b);
        let nm = format!("domB-w{}", i);
        let tid = sched::spawn_in_domain_slot_on_cpu(
            &nm,
            SpawnConfig::for_role(AgentRole::Worker),
            cpu_mask,
            slot_b,
            move || {
                rc.fetch_add(1, Ordering::AcqRel);
                while !g.load(Ordering::Acquire) {
                    sched::yield_now();
                }
                let mut acc = 0x8765_4321u64;
                let mut units = 0u64;
                while !s.load(Ordering::Acquire) {
                    for _ in 0..2048u32 {
                        acc = acc.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                    }
                    core::hint::black_box(acc);
                    units += 1;
                }
                w.fetch_add(units, Ordering::Relaxed);
            },
        )
        .expect("spawn domB worker");
        tids.push(tid);
    }

    while ready_cnt.load(Ordering::Acquire) < total_workers {
        sched::yield_now();
    }
    let wall_t0 = arch::read_cycles_ordered();
    go.store(true, Ordering::Release);
    sched::sleep_ticks(duration_ticks);
    stop.store(true, Ordering::Release);
    let wall_cyc = arch::read_cycles_ordered().saturating_sub(wall_t0).max(1);

    for tid in tids {
        sched::join(tid);
    }

    let st_a = sched::freeze_domain_sched_slot(slot_a).expect("freeze slot A");
    let st_b = sched::freeze_domain_sched_slot(slot_b).expect("freeze slot B");
    sched::free_domain_sched_slot(slot_a);
    sched::free_domain_sched_slot(slot_b);

    let _ = sched::set_hierarchical_sched_enabled(prev_hier);
    let _ = sched::set_domain_accounting_enabled(prev_acct);
    let _ = sched::set_policy(prev_pol);

    let total_rt = st_a.runtime_cycles.saturating_add(st_b.runtime_cycles).max(1);
    let a_x10 = ((st_a.runtime_cycles as u128).saturating_mul(1000) / (total_rt as u128)) as u64;
    let total_work = work_a
        .load(Ordering::Relaxed)
        .saturating_add(work_b.load(Ordering::Relaxed));
    // 归一化真实吞吐率：每 100M 墙钟周期完成的工作单元数（消除协调者单核唤醒尾差，与总耗时严格同口径）
    let tput_rate = ((total_work as u128).saturating_mul(100_000_000) / (wall_cyc as u128)) as u64;
    (a_x10, st_a.runtime_cycles, st_b.runtime_cycles, tput_rate)
}

/// 实测跨域 2 锁链 PIP 兼容性与尾延迟（`H(DomA) -> mtx1 -> L1(DomB) -> mtx2 -> L2(DomC)`，
/// 同时 DomB/DomC 存在背景 CPU 竞争者）。返回 `(samples_vec, total_pip_boosts)`。
fn run_cross_domain_pip_chain(samples: usize, hierarchical: bool) -> (Vec<u64>, u32) {
    let _pin_cpu0 = sched::CpuPinGuard::pin_to_cpu(0);
    let prev_pol = sched::current_policy();
    let prev_acct = sched::is_domain_accounting_enabled();
    let prev_hier = sched::is_hierarchical_sched_enabled();
    let prev_pip = pip_enabled();

    let _ = sched::set_policy(SchedPolicy::Eevdf);
    let _ = sched::set_domain_accounting_enabled(true);
    let _ = sched::set_hierarchical_sched_enabled(hierarchical);
    set_pip_enabled(true);

    let slot_a = sched::alloc_domain_sched_slot(100).expect("alloc pip slot A");
    let slot_b = sched::alloc_domain_sched_slot(100).expect("alloc pip slot B");
    let slot_c = sched::alloc_domain_sched_slot(100).expect("alloc pip slot C");

    struct ChainShared {
        mtx1: RtMutex<u64>,
        mtx2: RtMutex<u64>,
        start_round: Semaphore,
        l2_locked: Semaphore,
        l1_locked: Semaphore,
        h_arm: Semaphore,
        l2_go: Semaphore,
        round_done: Semaphore,
        t0_cyc: AtomicU64,
        stop: AtomicBool,
    }

    let sh = Arc::new(ChainShared {
        mtx1: RtMutex::new(0),
        mtx2: RtMutex::new(0),
        start_round: Semaphore::new(0),
        l2_locked: Semaphore::new(0),
        l1_locked: Semaphore::new(0),
        h_arm: Semaphore::new(0),
        l2_go: Semaphore::new(0),
        round_done: Semaphore::new(0),
        t0_cyc: AtomicU64::new(0),
        stop: AtomicBool::new(false),
    });

    // 背景 CPU 竞争者（DomB 与 DomC 各 2 个，在无 PIP 越组保护时会严重延后 L1/L2）
    let mut bg_tids = Vec::with_capacity(4);
    for idx in 0..4usize {
        let stop_c = Arc::clone(&sh);
        let slot = if (idx & 1) == 0 { slot_b } else { slot_c };
        let tid = sched::spawn_in_domain_slot_on_cpu(
            "pip-bg",
            SpawnConfig::for_role(AgentRole::Worker),
            1u16 << 0,
            slot,
            move || {
                let mut acc = 1u64;
                while !stop_c.stop.load(Ordering::Acquire) {
                    for _ in 0..1024u32 {
                        acc = acc.wrapping_add(3);
                    }
                    core::hint::black_box(acc);
                    sched::yield_now();
                }
            },
        )
        .expect("spawn pip bg");
        bg_tids.push(tid);
    }

    // L2 (DomC): 持 mtx2，等待 l2_go 信号后短临界区工作再释放 mtx2
    let sh_l2 = Arc::clone(&sh);
    let l2_tid = sched::spawn_in_domain_slot_on_cpu(
        "pip-L2",
        SpawnConfig::for_role(AgentRole::Worker),
        1u16 << 0,
        slot_c,
        move || {
            for _ in 0..samples {
                sh_l2.start_round.down();
                let mut g2 = sh_l2.mtx2.lock().expect("L2 lock mtx2");
                sh_l2.l2_locked.up();
                sh_l2.l2_go.down();
                let mut acc = *g2;
                for _ in 0..2048u32 {
                    acc = acc.wrapping_add(7);
                }
                core::hint::black_box(acc);
                *g2 = acc;
                drop(g2);
                sh_l2.round_done.down();
            }
        },
    )
    .expect("spawn pip-L2");

    // L1 (DomB): 持 mtx1 后阻塞等待 mtx2（形成 H -> mtx1 -> L1 -> mtx2 -> L2 跨域 2 跳锁链）
    let sh_l1 = Arc::clone(&sh);
    let l1_tid = sched::spawn_in_domain_slot_on_cpu(
        "pip-L1",
        SpawnConfig::for_role(AgentRole::Worker),
        1u16 << 0,
        slot_b,
        move || {
            for _ in 0..samples {
                sh_l1.l2_locked.down();
                let mut g1 = sh_l1.mtx1.lock().expect("L1 lock mtx1");
                sh_l1.l1_locked.up();
                let g2 = sh_l1.mtx2.lock().expect("L1 lock mtx2");
                *g1 = g1.wrapping_add(*g2 & 0xFF);
                drop(g2);
                drop(g1);
            }
        },
    )
    .expect("spawn pip-L1");

    // H (DomA): 等 L1 拿稳 mtx1 后唤醒协调触发器并立即阻塞于 mtx1（确保 100% 真实形成 2 跳跨域传递性 PIP 锁链）
    let latencies = Arc::new(crate::sync::IrqSpinLock::new(Vec::with_capacity(samples)));
    let sh_h = Arc::clone(&sh);
    let lat_h = Arc::clone(&latencies);
    let h_tid = sched::spawn_in_domain_slot_on_cpu(
        "pip-H",
        SpawnConfig::for_role(AgentRole::Worker),
        1u16 << 0,
        slot_a,
        move || {
            for _ in 0..samples {
                sh_h.start_round.up();
                sh_h.l1_locked.down();
                sh_h.h_arm.up();
                let g1 = sh_h.mtx1.lock().expect("H lock mtx1");
                let dt = arch::read_cycles_ordered()
                    .saturating_sub(sh_h.t0_cyc.load(Ordering::Acquire));
                core::hint::black_box(*g1);
                drop(g1);
                lat_h.lock().push(dt);
                sh_h.round_done.up();
            }
        },
    )
    .expect("spawn pip-H");

    // 确定性锁链释放器（Coordinator 角色）：等 H 真实阻塞于 mtx1 后记录精确 t0 并放行 L2，消除开环竞态
    let sh_trig = Arc::clone(&sh);
    let trig_tid = sched::spawn_with_config_on_cpu(
        "pip-trig",
        SpawnConfig::for_role(AgentRole::Coordinator),
        1u16 << 0,
        move || {
            for _ in 0..samples {
                sh_trig.h_arm.down();
                // 等待 H 真实进入 Blocked(RtMutex)（确保 2 跳 PIP 链已完整建立）
                while !sched::task_snapshots().iter().any(|s| {
                    s.tid == h_tid && matches!(s.state, TaskState::Blocked(_))
                }) {
                    sched::yield_now();
                }
                sh_trig
                    .t0_cyc
                    .store(arch::read_cycles_ordered(), Ordering::Release);
                sh_trig.l2_go.up();
            }
        },
    )
    .expect("spawn pip-trig");

    sched::join(trig_tid);
    sched::join(h_tid);
    sched::join(l1_tid);
    sched::join(l2_tid);
    sh.stop.store(true, Ordering::Release);
    for tid in bg_tids {
        sched::join(tid);
    }

    let st_a = sched::freeze_domain_sched_slot(slot_a).expect("freeze pip A");
    let st_b = sched::freeze_domain_sched_slot(slot_b).expect("freeze pip B");
    let st_c = sched::freeze_domain_sched_slot(slot_c).expect("freeze pip C");
    sched::free_domain_sched_slot(slot_a);
    sched::free_domain_sched_slot(slot_b);
    sched::free_domain_sched_slot(slot_c);

    let boosts = st_a
        .pip_boost_events
        .saturating_add(st_b.pip_boost_events)
        .saturating_add(st_c.pip_boost_events);

    set_pip_enabled(prev_pip);
    let _ = sched::set_hierarchical_sched_enabled(prev_hier);
    let _ = sched::set_domain_accounting_enabled(prev_acct);
    let _ = sched::set_policy(prev_pol);

    let out = core::mem::take(&mut *latencies.lock());
    (out, boosts)
}

/// Exp C1 单次记账开销试炼：固定平铺 EEVDF，2 个核 0 钉扎 Worker 交替让出 + 计算，返回总周期。
fn run_c1_accounting_trial(accounting_on: bool) -> u64 {
    const YIELDS_PER_WORKER: usize = 300;
    let _pin_cpu0 = sched::CpuPinGuard::pin_to_cpu(0);
    let prev_pol = sched::current_policy();
    let prev_acct = sched::is_domain_accounting_enabled();
    let prev_hier = sched::is_hierarchical_sched_enabled();

    let _ = sched::set_policy(SchedPolicy::Eevdf);
    let _ = sched::set_hierarchical_sched_enabled(false);
    let _ = sched::set_domain_accounting_enabled(accounting_on);

    let slot = sched::alloc_domain_sched_slot(100).expect("alloc C1 slot");
    let ready = Arc::new(AtomicUsize::new(0));
    let go = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicUsize::new(0));

    let mut tids = [0u32; 2];
    for (i, tslot) in tids.iter_mut().enumerate() {
        let r = Arc::clone(&ready);
        let g = Arc::clone(&go);
        let d = Arc::clone(&done);
        let nm = if i == 0 { "c1-w0" } else { "c1-w1" };
        *tslot = sched::spawn_in_domain_slot_on_cpu(
            nm,
            SpawnConfig::for_role(AgentRole::Worker),
            1u16 << 0,
            slot,
            move || {
                r.fetch_add(1, Ordering::AcqRel);
                while !g.load(Ordering::Acquire) {
                    sched::yield_now();
                }
                let mut acc = 0xCAFE_0001u64.wrapping_add(i as u64);
                for _ in 0..YIELDS_PER_WORKER {
                    for _ in 0..2048u32 {
                        acc = acc.wrapping_mul(6364136223846793005).wrapping_add(1);
                    }
                    core::hint::black_box(acc);
                    sched::yield_now();
                }
                d.fetch_add(1, Ordering::AcqRel);
            },
        )
        .expect("spawn C1 worker");
    }

    while ready.load(Ordering::Acquire) < 2 {
        sched::yield_now();
    }
    let t0 = arch::read_cycles_ordered();
    go.store(true, Ordering::Release);
    while done.load(Ordering::Acquire) < 2 {
        sched::yield_now();
    }
    let elapsed = arch::read_cycles_ordered().saturating_sub(t0);

    for tid in tids {
        sched::join(tid);
    }
    sched::free_domain_sched_slot(slot);

    let _ = sched::set_domain_accounting_enabled(prev_acct);
    let _ = sched::set_hierarchical_sched_enabled(prev_hier);
    let _ = sched::set_policy(prev_pol);
    elapsed
}

/// 生产内核可执行的全量 Exp C1 / C2 / C3 硬核 A/B 实测套件（供 `bench-exp-c` 命令在 1 核与 4 核 KVM 下运行）。
pub fn run_exp_c_suite() {
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    crate::mm::address_space::SandboxMemAccount::drain_deferred_vm_refunds();
    let b0 = buddy::stats();
    let s0 = slub::snapshot();
    let online_cpus = smp::online_cpu_count().max(1);

    kprintln!(
        "[EXP_C][BEGIN] cpus={} tsc_per_ms={} mono_ticks={}",
        online_cpus,
        arch::tsc_per_ms(),
        arch::mono_ticks()
    );

    // 0. 确定性单核 200 片轨迹 + 隐藏变式 + 睡眠记账核验
    verify_deterministic_200_slice_traces();
    kprintln!("[EXP_C][DET] eq_200=100/100 w1to3_200=50/150 blk10=10/0 post_wake20=10/10 swapped_tid=ok same_tsc=0_dup back_clk=anom early_yield=ok smp_res_mig=ok");

    let (sleep_wall, sleep_rt) = verify_real_kernel_sleep_accounting();
    let sleep_permille = ((sleep_rt as u128).saturating_mul(1000) / (sleep_wall.max(1) as u128)) as u64;
    kprintln!(
        "[EXP_C][SLEEP] wall_cyc={} runtime_cyc={} ratio_permille={}",
        sleep_wall,
        sleep_rt,
        sleep_permille
    );

    // 1. Exp C1: 关闭 vs 开启真实 on-CPU 记账（30 对交错运行，2 轮预热）
    const C1_PAIRS: usize = 30;
    for _ in 0..2 {
        let _ = run_c1_accounting_trial(false);
        let _ = run_c1_accounting_trial(true);
    }
    let mut c1_off = [0u64; C1_PAIRS];
    let mut c1_on = [0u64; C1_PAIRS];
    for r in 0..C1_PAIRS {
        if (r & 1) == 0 {
            c1_off[r] = run_c1_accounting_trial(false);
            c1_on[r] = run_c1_accounting_trial(true);
        } else {
            c1_on[r] = run_c1_accounting_trial(true);
            c1_off[r] = run_c1_accounting_trial(false);
        }
    }
    let (off_med, off_p95, off_min, off_max) = stats_med_p95_min_max(&mut c1_off);
    let (on_med, on_p95, on_min, on_max) = stats_med_p95_min_max(&mut c1_on);
    let c1_ovh_x10 = signed_delta_x10_pct(on_med, off_med);
    kprintln!(
        "[EXP_C][C1] pairs={} off_med={} off_p95={} off_min={} off_max={} on_med={} on_p95={} on_min={} on_max={} overhead_x10_pct={}",
        C1_PAIRS, off_med, off_p95, off_min, off_max, on_med, on_p95, on_min, on_max, c1_ovh_x10
    );

    // 2. Exp C2: 平铺 EEVDF vs 分层 Stride+EEVDF 饱和域公平与吞吐 A/B（每组 30 对交错运行）
    const C2_PAIRS: usize = 30;
    const C2_TICKS: u64 = 12;

    let run_c2_case = |label: &str, mask: u16, na: usize, nb: usize, wa: u32, wb: u32| {
        let mut flat_a = [0u64; C2_PAIRS];
        let mut hier_a = [0u64; C2_PAIRS];
        let mut flat_tp = [0u64; C2_PAIRS];
        let mut hier_tp = [0u64; C2_PAIRS];
        // 1 对预热
        let _ = run_domain_fairness_trial(mask, na, nb, wa, wb, 4, false);
        let _ = run_domain_fairness_trial(mask, na, nb, wa, wb, 4, true);

        for r in 0..C2_PAIRS {
            if (r & 1) == 0 {
                let (fa, _, _, ftp) = run_domain_fairness_trial(mask, na, nb, wa, wb, C2_TICKS, false);
                let (ha, _, _, htp) = run_domain_fairness_trial(mask, na, nb, wa, wb, C2_TICKS, true);
                flat_a[r] = fa;
                flat_tp[r] = ftp;
                hier_a[r] = ha;
                hier_tp[r] = htp;
            } else {
                let (ha, _, _, htp) = run_domain_fairness_trial(mask, na, nb, wa, wb, C2_TICKS, true);
                let (fa, _, _, ftp) = run_domain_fairness_trial(mask, na, nb, wa, wb, C2_TICKS, false);
                hier_a[r] = ha;
                hier_tp[r] = htp;
                flat_a[r] = fa;
                flat_tp[r] = ftp;
            }
        }
        let (fa_med, fa_p95, fa_min, fa_max) = stats_med_p95_min_max(&mut flat_a);
        let (ha_med, ha_p95, ha_min, ha_max) = stats_med_p95_min_max(&mut hier_a);
        let (ftp_med, _, _, _) = stats_med_p95_min_max(&mut flat_tp);
        let (htp_med, _, _, _) = stats_med_p95_min_max(&mut hier_tp);
        let tp_delta_x10 = signed_delta_x10_pct(htp_med, ftp_med);
        kprintln!(
            "[EXP_C][C2] case={} pairs={} flat_a_med_x10={} flat_a_p95_x10={} flat_a_min_x10={} flat_a_max_x10={} hier_a_med_x10={} hier_a_p95_x10={} hier_a_min_x10={} hier_a_max_x10={} flat_tput_med={} hier_tput_med={} tput_delta_x10_pct={}",
            label,
            C2_PAIRS,
            fa_med, fa_p95, fa_min, fa_max,
            ha_med, ha_p95, ha_min, ha_max,
            ftp_med, htp_med, tp_delta_x10
        );
    };

    run_c2_case("1C_A1B8_1TO1", 1u16 << 0, 1, 8, 100, 100);
    run_c2_case("1C_A1B8_1TO3", 1u16 << 0, 1, 8, 100, 300);

    if online_cpus >= 4 {
        let mask4 = 0x000Fu16;
        run_c2_case("4C_A1B8_1TO1", mask4, 1, 8, 100, 100);
        run_c2_case("4C_A2B8_1TO1", mask4, 2, 8, 100, 100);
    }

    // 3. Exp C3: 跨域 2 锁链 PIP 尾延迟对照（平铺 vs 分层，各 120 样本，分 6 批交替降低系统漂移）
    const C3_BATCHES: usize = 6;
    const C3_PER_BATCH: usize = 20;
    let mut flat_lat = Vec::with_capacity(C3_BATCHES * C3_PER_BATCH);
    let mut hier_lat = Vec::with_capacity(C3_BATCHES * C3_PER_BATCH);
    let mut hier_boosts = 0u32;
    let mut flat_boosts = 0u32;

    for b in 0..C3_BATCHES {
        if (b & 1) == 0 {
            let (fl, fb) = run_cross_domain_pip_chain(C3_PER_BATCH, false);
            let (hl, hb) = run_cross_domain_pip_chain(C3_PER_BATCH, true);
            flat_lat.extend_from_slice(&fl);
            hier_lat.extend_from_slice(&hl);
            flat_boosts = flat_boosts.saturating_add(fb);
            hier_boosts = hier_boosts.saturating_add(hb);
        } else {
            let (hl, hb) = run_cross_domain_pip_chain(C3_PER_BATCH, true);
            let (fl, fb) = run_cross_domain_pip_chain(C3_PER_BATCH, false);
            hier_lat.extend_from_slice(&hl);
            flat_lat.extend_from_slice(&fl);
            hier_boosts = hier_boosts.saturating_add(hb);
            flat_boosts = flat_boosts.saturating_add(fb);
        }
    }
    let (fl_med, fl_p95, fl_min, fl_max) = stats_med_p95_min_max(&mut flat_lat);
    let (hl_med, hl_p95, hl_min, hl_max) = stats_med_p95_min_max(&mut hier_lat);
    let c3_samples = flat_lat.len();
    drop(flat_lat);
    drop(hier_lat);
    let c3_p95_delta_x10 = signed_delta_x10_pct(hl_p95, fl_p95);
    kprintln!(
        "[EXP_C][C3] samples={} flat_med={} flat_p95={} flat_min={} flat_max={} flat_boosts={} hier_med={} hier_p95={} hier_min={} hier_max={} hier_boosts={} p95_delta_x10_pct={}",
        c3_samples,
        fl_med, fl_p95, fl_min, fl_max, flat_boosts,
        hl_med, hl_p95, hl_min, hl_max, hier_boosts,
        c3_p95_delta_x10
    );

    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    crate::mm::address_space::SandboxMemAccount::drain_deferred_vm_refunds();
    sched::sleep_ticks(1);
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    crate::mm::address_space::SandboxMemAccount::drain_deferred_vm_refunds();
    let b1 = buddy::stats();
    let s1 = slub::snapshot();
    let raw_buddy_delta = (b0.free_frames as isize) - (b1.free_frames as isize);
    let slab_delta = (b1.slab_frames as isize) - (b0.slab_frames as isize);
    let buddy_leaked = (raw_buddy_delta - slab_delta).max(0);
    let slub_leaked =
        (s1.total_active_objects as isize) - (s0.total_active_objects as isize);
    let active_slots = sched::active_domain_sched_slot_count();

    kprintln!(
        "[EXP_C][END] status=ok slots={} domains={} buddy_leaked={} slub_leaked={}",
        active_slots,
        domain::active_domain_count(),
        buddy_leaked,
        slub_leaked
    );
}

/// 自动化冒烟测试入口（`qemu-test`）：覆盖全部确定性 200 片校验、隐藏变式、睡眠记账、
/// `DOMAIN_OP_STATS_V1` / `DOMAIN_OP_SET_CPU_WEIGHT` / `DOMAIN_OP_SCHED_CTL` ABI、代次防污染、
/// 实核公平性与跨域 PIP 恢复及零泄漏断言。
#[cfg(feature = "qemu-test")]
pub fn test_domain_cpu_accounting_and_sched() {
    use crate::mm::address_space::AddressSpace;
    use crate::mm::vma::VmaFlags;
    use crate::user::cap::CapTable;
    use crate::user::syscall::{
        DOMAIN_OP_CLOSE, DOMAIN_OP_CREATE, DOMAIN_OP_DESTROY, DOMAIN_OP_ENTER,
        DOMAIN_OP_SCHED_CTL, DOMAIN_OP_SET_CPU_WEIGHT, DOMAIN_OP_STATS_V1, ECAPMODE, EINVAL,
        test_agent_domain,
    };
    use crate::user::{UserProcess, uaccess};

    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    crate::mm::address_space::SandboxMemAccount::drain_deferred_vm_refunds();
    sched::sleep_ticks(1);
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    crate::mm::address_space::SandboxMemAccount::drain_deferred_vm_refunds();
    let b0 = buddy::stats();
    let s0 = slub::snapshot();
    assert_eq!(sched::active_domain_sched_slot_count(), 0);
    assert_eq!(domain::active_domain_count(), 0);

    // 1. 确定性单核 200 片轨迹校验（1:1、1:3、B 阻塞 10 片、交换 TID、同刻无重计、时钟倒退、提前 yield、多核预留与迁移）
    verify_deterministic_200_slice_traces();
    kprintln!(
        "[LAB_CHK][L2_DET] eq_a=100 eq_b=100 w13_a=50 w13_b=150 swapped_tid=ok b8_fair=ok blk10_a=10 blk10_b=0 post_wake_a=10 post_wake_b=10 same_tsc_dup=0 back_clk=anom early_yield=ok smp_mig=ok"
    );

    // 2. 真实内核纯睡眠任务 runtime_cycles ≈ 0 校验
    let (sleep_wall, sleep_rt) = verify_real_kernel_sleep_accounting();

    // 3. 系统调用 ABI 校验（STATS_V1 / SET_CPU_WEIGHT / SCHED_CTL / ECAPMODE 拦截 / close 后冻结 / destroy 后代次防污染）
    {
        let mut as_parent = AddressSpace::new_user().expect("dom abi parent AS");
        let stats_va = as_parent
            .alloc_anon_vma(4096, VmaFlags::READ | VmaFlags::WRITE, "dom.stats.v1")
            .expect("dom stats vma");
        let caps_p = CapTable::new_with_stdio().expect("dom abi caps");
        let proc_parent = Arc::new(UserProcess::new(0, as_parent, caps_p));
        let me = sched::current_tid();
        proc_parent.bind_pid(me);

        // 查询并测试 A/B 开关（随后恢复）
        let init_flags = test_agent_domain(
            &proc_parent,
            DOMAIN_OP_SCHED_CTL,
            DOMAIN_SCHED_CTL_GET_FLAGS,
            0,
            0,
            0,
        );
        assert_eq!(init_flags, 0b11, "default accounting + hierarchical flags must be ON");
        assert_eq!(
            test_agent_domain(
                &proc_parent,
                DOMAIN_OP_SCHED_CTL,
                DOMAIN_SCHED_CTL_SET_MODE,
                0,
                0,
                0,
            ),
            1
        );
        assert_eq!(
            test_agent_domain(
                &proc_parent,
                DOMAIN_OP_SCHED_CTL,
                DOMAIN_SCHED_CTL_SET_ACCOUNTING,
                0,
                0,
                0,
            ),
            1
        );
        assert_eq!(
            test_agent_domain(
                &proc_parent,
                DOMAIN_OP_SCHED_CTL,
                DOMAIN_SCHED_CTL_GET_FLAGS,
                0,
                0,
                0,
            ),
            0
        );
        // 恢复默认开启
        assert_eq!(
            test_agent_domain(
                &proc_parent,
                DOMAIN_OP_SCHED_CTL,
                DOMAIN_SCHED_CTL_SET_ACCOUNTING,
                1,
                0,
                0,
            ),
            0
        );
        assert_eq!(
            test_agent_domain(
                &proc_parent,
                DOMAIN_OP_SCHED_CTL,
                DOMAIN_SCHED_CTL_SET_MODE,
                1,
                0,
                0,
            ),
            0
        );

        let dom_id = test_agent_domain(&proc_parent, DOMAIN_OP_CREATE, 0, 0, 0, 0);
        assert!(dom_id > 0, "DOMAIN_OP_CREATE failed: {}", dom_id);
        let dom_id = dom_id as u64;
        let orig_slot = domain::domain_cpu_slot(dom_id).expect("domain cpu slot missing");

        // 权重越界拦截 & 合法设置
        assert_eq!(
            test_agent_domain(&proc_parent, DOMAIN_OP_SET_CPU_WEIGHT, dom_id, 9, 0, 0),
            EINVAL
        );
        assert_eq!(
            test_agent_domain(&proc_parent, DOMAIN_OP_SET_CPU_WEIGHT, dom_id, 1001, 0, 0),
            EINVAL
        );
        assert_eq!(
            test_agent_domain(&proc_parent, DOMAIN_OP_SET_CPU_WEIGHT, dom_id, 250, 0, 0),
            0
        );

        // 在独立子线程中模拟入域，验证域内进程被禁止篡改自身权重或全局调度模式 (ECAPMODE)
        let (proc_child, _) =
            UserProcess::new_arc_for_test(me, 0, alloc::vec![me], false).expect("dom child proc");
        let pc_cl = Arc::clone(&proc_child);
        let child_tid = sched::spawn("dom-abi-child", move || {
            let ctid = sched::current_tid();
            pc_cl.bind_pid(ctid);
            assert_eq!(
                test_agent_domain(&pc_cl, DOMAIN_OP_ENTER, dom_id, 0, 0, 0),
                0
            );
            assert_eq!(
                test_agent_domain(&pc_cl, DOMAIN_OP_SET_CPU_WEIGHT, dom_id, 999, 0, 0),
                ECAPMODE
            );
            assert_eq!(
                test_agent_domain(
                    &pc_cl,
                    DOMAIN_OP_SCHED_CTL,
                    DOMAIN_SCHED_CTL_SET_MODE,
                    0,
                    0,
                    0,
                ),
                ECAPMODE
            );
            let mut acc = 1u64;
            for _ in 0..8192u32 {
                acc = acc.wrapping_mul(3).wrapping_add(1);
            }
            core::hint::black_box(acc);
            domain::on_process_exit(ctid, 0);
        })
        .expect("spawn dom-abi-child");
        sched::join(child_tid);
        drop(proc_child);

        // close 冻结后、destroy 前读取 DomainCpuStats
        assert_eq!(
            test_agent_domain(&proc_parent, DOMAIN_OP_CLOSE, dom_id, 0, 0, 0),
            0
        );
        assert_eq!(
            test_agent_domain(&proc_parent, DOMAIN_OP_STATS_V1, dom_id, stats_va, 0, 0),
            0
        );
        let mut raw = [0u8; core::mem::size_of::<DomainCpuStats>()];
        uaccess::copy_from_user(&proc_parent.address_space, stats_va, &mut raw)
            .expect("copy DomainCpuStats back");
        let stats: DomainCpuStats =
            unsafe { core::ptr::read_unaligned(raw.as_ptr() as *const DomainCpuStats) };
        assert_eq!(stats.version, DOMAIN_CPU_STATS_VERSION);
        assert_eq!(stats.cpu_weight, 250);
        assert!(stats.runtime_cycles > 0, "domain must record non-zero on-CPU runtime_cycles");
        assert!(stats.active_tasks_peak >= 1);
        assert!((stats.flags & DOMAIN_CPU_FLAG_FROZEN) != 0);

        // destroy 后重新分配槽位，核验 generation 已递增且旧代引用彻底失效
        assert_eq!(
            test_agent_domain(&proc_parent, DOMAIN_OP_DESTROY, dom_id, 0, 0, 0),
            0
        );
        let dom2 = test_agent_domain(&proc_parent, DOMAIN_OP_CREATE, 0, 0, 0, 0) as u64;
        let new_slot = domain::domain_cpu_slot(dom2).expect("dom2 cpu slot");
        assert_eq!(new_slot.0, orig_slot.0, "reused slot index expected");
        assert_ne!(
            new_slot.1, orig_slot.1,
            "generation must bump on slot reuse to prevent stale-ref contamination"
        );
        assert!(
            sched::snapshot_domain_sched_slot(orig_slot).is_none(),
            "stale (slot, old_gen) ref must be rejected"
        );
        assert_eq!(
            test_agent_domain(&proc_parent, DOMAIN_OP_DESTROY, dom2, 0, 0, 0),
            0
        );
        kprintln!(
            "[LAB_CHK][L2_ACCT] sleep_rt={} sleep_wall={} abi_rt={} abi_weight={} frozen={} gen_bump=ok",
            sleep_rt,
            sleep_wall,
            stats.runtime_cycles,
            stats.cpu_weight,
            (stats.flags & DOMAIN_CPU_FLAG_FROZEN) != 0
        );
        drop(proc_parent);
    }

    // 4. 真实内核单核饱和 A1/B8 公平性快速自检（平铺 vs 分层）
    let (flat_a_x10, _, _, _) = run_domain_fairness_trial(1u16 << 0, 1, 8, 100, 100, 10, false);
    let (hier_a_x10, _, _, _) = run_domain_fairness_trial(1u16 << 0, 1, 8, 100, 100, 10, true);
    assert!(
        hier_a_x10 >= 380 && hier_a_x10 <= 620,
        "hierarchical 1-core A1/B8 share out of bounds: {}.{}% (flat={}.{}%)",
        hier_a_x10 / 10,
        hier_a_x10 % 10,
        flat_a_x10 / 10,
        flat_a_x10 % 10
    );
    assert!(
        hier_a_x10 > flat_a_x10.saturating_add(150),
        "hierarchical A1/B8 ({}.{}%) must significantly improve over flat ({}.{}%)",
        hier_a_x10 / 10,
        hier_a_x10 % 10,
        flat_a_x10 / 10,
        flat_a_x10 % 10
    );

    // 5. 跨域 2 锁链 PIP 兼容性与解锁恢复自检
    let (pip_lats, pip_boosts) = run_cross_domain_pip_chain(8, true);
    assert_eq!(pip_lats.len(), 8);
    drop(pip_lats);
    assert!(
        pip_boosts >= 1,
        "cross-domain PIP chain must trigger >= 1 pip_boost_events"
    );

    // 6. 严格零槽位 / 零 Buddy / 零 SLUB 泄漏核验
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    crate::mm::address_space::SandboxMemAccount::drain_deferred_vm_refunds();
    sched::sleep_ticks(1);
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    crate::mm::address_space::SandboxMemAccount::drain_deferred_vm_refunds();
    assert_eq!(
        sched::active_domain_sched_slot_count(),
        0,
        "domain_cpu_sched leaked domain sched slots"
    );
    assert_eq!(
        domain::active_domain_count(),
        0,
        "domain_cpu_sched leaked AgentDomains"
    );
    let b1 = buddy::stats();
    let s1 = slub::snapshot();
    let raw_buddy_delta = (b0.free_frames as isize) - (b1.free_frames as isize);
    let slab_delta = (b1.slab_frames as isize) - (b0.slab_frames as isize);
    assert!(
        raw_buddy_delta - slab_delta <= 0,
        "domain_cpu_sched leaked Buddy frames (delta={}, slab_delta={})",
        raw_buddy_delta,
        slab_delta
    );
    assert_eq!(
        s1.total_active_objects, s0.total_active_objects,
        "domain_cpu_sched leaked SLUB objects ({} -> {})",
        s0.total_active_objects, s1.total_active_objects
    );

    kprintln!(
        "[LAB_CHK][L2_LIVE] flat_a_x10={} hier_a_x10={} pip_boosts={} active_slots=0 active_domains=0 zero_leak=ok",
        flat_a_x10,
        hier_a_x10,
        pip_boosts
    );
    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Domain CPU Accounting & Hierarchical Stride+EEVDF Scheduler: det200=100/100+50/150+blk10 sleep={}/{}cyc abi+gen=ok a1b8_flat={}.{}%_hier={}.{}% pip_boosts={} zero_leak=ok",
        sleep_rt,
        sleep_wall,
        flat_a_x10 / 10,
        flat_a_x10 % 10,
        hier_a_x10 / 10,
        hier_a_x10 % 10,
        pip_boosts
    );
}
