//! Linux 6.6+ EEVDF（Earliest Eligible Virtual Deadline First）虚拟截止时间调度器。
//!
//! 全部运算严格采用 `u64` / `u128` / `i128` 精确整数定点数学（**内核零浮点/零 SSE 指令**）：
//! - Linux 标准 `nice (-20..=+19)` -> `weight` 权重映射表（`nice 0 => 1024`）；
//! - 虚拟时间定点比例尺 `VTIME_SCALE = 1024`（`nice 0` 每 1 tick 推进 `1024` 单位虚拟运行时间），
//!   并在每任务 `vtime_rem` 中跨 tick 进位余数以彻底消除混合权重切片截断漂移；
//! - 严格仅由公平（非 RT/PIP、非 idle）可运行实体计算加权平均虚拟时钟
//!   $V = \text{avg\_vruntime} = v_0 + \frac{\sum w_i (v_i - v_0)}{\sum w_i}$；
//! - 跨休眠/唤醒保留有界符号 $\text{lag}_i = \text{clamp}(V - v_i, [-\text{vslice}_i, +\text{vslice}_i])$；
//! - 资格判定（Eligibility）：$\text{lag}_i \ge 0 \iff ve_i \le V$；当前公平任务失去资格（$ve > V$）
//!   时，只要存在任意具备资格的就绪公平任务即立即抢占（即便后者虚拟截止时间更晚）；
//! - 在全部具备资格的可运行任务中选择虚拟截止时间 $vd_i = ve_i + \frac{\text{slice}_i \cdot \text{VTIME\_SCALE} \cdot 1024}{w_i}$
//!   最早者（若受整数舍入影响无任务满足 $ve_i \le V$，安全回退为最小 $ve_i$ 任务）。

use alloc::vec::Vec;

use crate::agent::receipt::{
    DOMAIN_CPU_FLAG_ACCOUNTING_ENABLED, DOMAIN_CPU_FLAG_CLOCK_ANOMALY, DOMAIN_CPU_FLAG_FROZEN,
    DOMAIN_CPU_FLAG_HIERARCHICAL_SCHED, DOMAIN_CPU_STATS_VERSION, DOMAIN_CPU_WEIGHT_DEFAULT,
    DOMAIN_CPU_WEIGHT_MAX, DOMAIN_CPU_WEIGHT_MIN, DomainCpuStats,
};
use crate::mm::vmm::VmmError;
use crate::sched::task::{MAX_SLICE_TICKS, Task, TaskState, TaskTable, Tid};

/// 用户执行域预分配调度槽位上限（与 `MAX_AGENT_DOMAINS = 64` 严格对齐，零堆分配）。
pub const MAX_DOMAIN_SCHED_SLOTS: usize = 64;
/// 非域普通任务独立默认组槽位索引。
pub const SYSTEM_DEFAULT_GROUP: usize = MAX_DOMAIN_SCHED_SLOTS;
/// 交互协调者独立调度组槽位索引。
pub const SYSTEM_COORD_GROUP: usize = MAX_DOMAIN_SCHED_SLOTS + 1;
/// 调度器总外层调度组槽位数（64 个用户执行域 + 1 默认组 + 1 协调者组）。
pub const TOTAL_SCHED_GROUPS: usize = MAX_DOMAIN_SCHED_SLOTS + 2;
/// 协调者独立组默认外层 Stride 权重（高于普通执行域默认权重 100，保证交互响应性）。
pub const COORD_GROUP_DEFAULT_WEIGHT: u32 = 500;
/// 外层确定性 Stride 分子常数 K（可被 10/25/50/100/200/300/500/1000 整除，配合 `pass_rem` 余数进位零漂移）。
pub const DOMAIN_STRIDE_K: u64 = 6_000;

/// 预分配于 `SCHED` 内的执行域 CPU 记账与外层 Stride 公平调度槽位（无堆分配、跨架构纯整数）。
#[derive(Clone, Copy, Debug)]
pub struct DomainSchedSlot {
    pub in_use: bool,
    pub frozen: bool,
    pub is_system_group: bool,
    pub generation: u32,
    pub domain_id: u64,
    // 外层 Stride 状态
    pub weight: u32,
    pub pass: u64,
    pub pass_rem: u64,
    /// 多核并行在途虚拟服务预留（切离或时钟结算时冲销，防止多核同时涌入同一执行域震荡）。
    pub reserved_pass_delta: u64,
    #[allow(dead_code)]
    pub runnable_count: u32,
    pub running_count: u32,
    pub active_tasks: u32,
    // 真实 on-CPU 记账统计字段
    pub runtime_cycles: u64,
    pub runnable_wait_cycles: u64,
    pub context_switches: u64,
    pub migrations: u64,
    pub pip_boost_events: u32,
    pub active_tasks_peak: u32,
    pub clock_anomalies: u32,
}

impl DomainSchedSlot {
    /// 构造空闲用户执行域槽位（`generation` 从 1 起跳，防止零值伪匹配）。
    pub const fn empty() -> Self {
        Self {
            in_use: false,
            frozen: false,
            is_system_group: false,
            generation: 1,
            domain_id: 0,
            weight: DOMAIN_CPU_WEIGHT_DEFAULT,
            pass: 0,
            pass_rem: 0,
            reserved_pass_delta: 0,
            runnable_count: 0,
            running_count: 0,
            active_tasks: 0,
            runtime_cycles: 0,
            runnable_wait_cycles: 0,
            context_switches: 0,
            migrations: 0,
            pip_boost_events: 0,
            active_tasks_peak: 0,
            clock_anomalies: 0,
        }
    }

    /// 构造常驻系统调度组槽位（默认普通组 / 协调者组）。
    pub const fn new_system(weight: u32) -> Self {
        let mut s = Self::empty();
        s.in_use = true;
        s.is_system_group = true;
        s.weight = weight;
        s
    }

    /// 重置槽位并激活为新执行域（保留并递增的 `generation`）。
    pub fn reset_for_alloc(&mut self, weight: u32, init_pass: u64) {
        let slot_gen = self.generation.max(1);
        *self = Self::empty();
        self.in_use = true;
        self.generation = slot_gen;
        self.weight = clamp_domain_weight(weight);
        self.pass = init_pass;
    }

    /// 释放用户执行域槽位并递增 `generation` 防止旧代引用污染后续复用域。
    pub fn release_and_bump_gen(&mut self) {
        let next_gen = self.generation.wrapping_add(1).max(1);
        *self = Self::empty();
        self.generation = next_gen;
    }

    /// 计算当前有效 Stride `pass`（真实消耗 + 他核在途预留服务）。
    #[inline]
    pub const fn effective_pass(&self) -> u64 {
        self.pass.saturating_add(self.reserved_pass_delta)
    }

    /// 导出向后兼容的 56 字节 [`DomainCpuStats`] 快照。
    pub const fn to_cpu_stats(
        &self,
        accounting_enabled: bool,
        hierarchical_sched: bool,
    ) -> DomainCpuStats {
        let mut flags = 0u32;
        if self.frozen {
            flags |= DOMAIN_CPU_FLAG_FROZEN;
        }
        if accounting_enabled {
            flags |= DOMAIN_CPU_FLAG_ACCOUNTING_ENABLED;
        }
        if hierarchical_sched {
            flags |= DOMAIN_CPU_FLAG_HIERARCHICAL_SCHED;
        }
        if self.clock_anomalies > 0 {
            flags |= DOMAIN_CPU_FLAG_CLOCK_ANOMALY;
        }
        DomainCpuStats {
            version: DOMAIN_CPU_STATS_VERSION,
            reserved: 0,
            runtime_cycles: self.runtime_cycles,
            runnable_wait_cycles: self.runnable_wait_cycles,
            context_switches: self.context_switches,
            migrations: self.migrations,
            cpu_weight: self.weight,
            pip_boost_events: self.pip_boost_events,
            active_tasks_peak: self.active_tasks_peak,
            flags,
        }
    }
}

/// 将执行域固定权重钳位至合法区间 `[10..=1000]`。
#[inline]
pub const fn clamp_domain_weight(weight: u32) -> u32 {
    if weight < DOMAIN_CPU_WEIGHT_MIN {
        DOMAIN_CPU_WEIGHT_MIN
    } else if weight > DOMAIN_CPU_WEIGHT_MAX {
        DOMAIN_CPU_WEIGHT_MAX
    } else {
        weight
    }
}

/// 按执行域固定权重计算 `delta_cycles` 对应的 Stride `pass` 增量与定点余数（64 位快路径 + 128 位防溢出回退，零浮点）。
#[inline]
pub const fn calc_stride_pass_delta(delta_cycles: u64, weight: u32, rem: u64) -> (u64, u64) {
    if delta_cycles == 0 {
        return (0, rem);
    }
    let w = clamp_domain_weight(weight) as u64;
    const FAST_LIMIT: u64 = (u64::MAX - (DOMAIN_CPU_WEIGHT_MAX as u64)) / DOMAIN_STRIDE_K;
    if delta_cycles <= FAST_LIMIT && rem < w {
        let total = delta_cycles * DOMAIN_STRIDE_K + rem;
        return (total / w, total % w);
    }
    let w128 = w as u128;
    let total = (delta_cycles as u128)
        .saturating_mul(DOMAIN_STRIDE_K as u128)
        .saturating_add(rem as u128);
    let quot = total / w128;
    let new_rem = (total % w128) as u64;
    let dpass = if quot >= u64::MAX as u128 {
        u64::MAX
    } else {
        quot as u64
    };
    (dpass, new_rem)
}

/// 纯函数、无硬件依赖的执行域运行时间结算与外层 Stride `pass` 推进核心（支持独立控制是否推进 Stride）。
#[inline]
pub fn settle_domain_runtime_ex(
    slot: &mut DomainSchedSlot,
    last_tsc: &mut u64,
    now_tsc: u64,
    record_stats: bool,
    advance_stride: bool,
) -> (u64, u64, bool) {
    if *last_tsc == 0 {
        *last_tsc = now_tsc;
        return (0, 0, false);
    }
    if now_tsc < *last_tsc {
        *last_tsc = now_tsc;
        slot.clock_anomalies = slot.clock_anomalies.saturating_add(1);
        return (0, 0, true);
    }
    let delta = now_tsc - *last_tsc;
    *last_tsc = now_tsc;
    if delta == 0 || slot.frozen {
        return (0, 0, false);
    }
    if record_stats {
        slot.runtime_cycles = slot.runtime_cycles.saturating_add(delta);
    }
    if !advance_stride {
        return (delta, 0, false);
    }
    let (dpass, new_rem) = calc_stride_pass_delta(delta, slot.weight, slot.pass_rem);
    slot.pass = slot.pass.saturating_add(dpass);
    slot.pass_rem = new_rem;
    (delta, dpass, false)
}

/// 纯函数、无硬件依赖的执行域运行时间结算与外层 Stride `pass` 推进核心。
///
/// 不变式保证：
/// - 立即将 `*last_tsc` 更新为 `now_tsc`，确保同刻 tick + switch 绝不重复计费；
/// - 若观测到时钟倒退（`now_tsc < *last_tsc`），仅记录 `clock_anomalies` 而不做负扣减；
/// - 返回 `(delta_cycles, dpass, clock_anomaly)`，供生产调度器与确定性单核轨迹测试 100% 复用。
#[inline]
pub fn settle_domain_runtime(
    slot: &mut DomainSchedSlot,
    last_tsc: &mut u64,
    now_tsc: u64,
    record_stats: bool,
) -> (u64, u64, bool) {
    settle_domain_runtime_ex(slot, last_tsc, now_tsc, record_stats, true)
}

/// 纯函数、无硬件依赖的执行域唤醒限幅（防止长期休眠囤积信用后独占 CPU）。
///
/// 当执行域从无活跃任务态唤醒为可运行时，将其 `pass` 向上夹紧至当前其余活跃执行域的最小 `pass`。
#[inline]
pub fn clamp_domain_wakeup_pass(
    slots: &mut [DomainSchedSlot],
    waking_idx: usize,
    active_mask: u128,
) {
    let mut min_pass = u64::MAX;
    let mut m = active_mask;
    if waking_idx < 128 {
        m &= !(1u128 << waking_idx);
    }
    while m != 0 {
        let idx = m.trailing_zeros() as usize;
        m &= m - 1;
        if let Some(s) = slots.get(idx)
            && s.in_use
            && !s.frozen
        {
            min_pass = min_pass.min(s.pass);
        }
    }
    if min_pass != u64::MAX
        && let Some(target) = slots.get_mut(waking_idx)
        && target.pass < min_pass
    {
        target.pass = min_pass;
        target.pass_rem = 0;
    }
}

/// 纯函数、无硬件依赖的外层确定性 Stride 选域核心。
///
/// 在 `eligible_mask` 标记为有亲和就绪任务且活跃未冻结的执行域中，挑选有效 `pass`
/// （`pass + reserved_pass_delta`）最小者；平局按 `(effective_pass, pass, slot_idx)` 确定性打破。
/// 采用位图 `trailing_zeros` 迭代，复杂度为 $O(\text{活跃域数})$ 而非扫描全表。
#[inline]
pub fn pick_next_domain(slots: &[DomainSchedSlot], eligible_mask: u128) -> Option<usize> {
    let mut best: Option<(usize, u64, u64)> = None;
    let mut m = eligible_mask;
    while m != 0 {
        let idx = m.trailing_zeros() as usize;
        m &= m - 1;
        let Some(s) = slots.get(idx) else {
            continue;
        };
        if !s.in_use || s.frozen {
            continue;
        }
        let eff_pass = s.effective_pass();
        let cand = (eff_pass, s.pass, idx);
        let replace = match best {
            None => true,
            Some((bidx, beff, bpass)) => cand < (beff, bpass, bidx),
        };
        if replace {
            best = Some((idx, eff_pass, s.pass));
        }
    }
    best.map(|(idx, _, _)| idx)
}

/// `nice = 0` 对应的基准权重（与 Linux `NICE_0_LOAD` 完全一致）。
pub const NICE_0_WEIGHT: u64 = 1024;

/// 虚拟运行时间定点放大倍数（纯整数运算，避免低权重或高权重下的整数截断误差）。
pub const VTIME_SCALE: u64 = 1024;

/// 有界符号 `vlag` 的绝对值硬上限（防止 `i64` 边界溢出）。
const MAX_VLAG_ABS: u64 = (i64::MAX / 2) as u64;

/// Linux 内核标准 `sched_prio_to_weight[40]` 映射表（`nice -20` 至 `+19`）。
pub const SCHED_PRIO_TO_WEIGHT: [u64; 40] = [
    /* -20 */ 88761, 71755, 56483, 46273, 36291,
    /* -15 */ 29154, 23254, 18705, 14949, 11916,
    /* -10 */ 9548, 7620, 6100, 4904, 3906,
    /*  -5 */ 3121, 2501, 1991, 1586, 1277,
    /*   0 */ 1024, 820, 655, 526, 423,
    /*   5 */ 335, 272, 215, 172, 137,
    /*  10 */ 110, 87, 70, 56, 45,
    /*  15 */ 36, 29, 23, 18, 15,
];

/// 将 `nice (-20..=+19)` 映射为 Linux EEVDF 整数权重（超界自动钳位）。
#[inline]
pub const fn weight_for_nice(nice: i8) -> u64 {
    let clamped = if nice < -20 {
        -20
    } else if nice > 19 {
        19
    } else {
        nice
    };
    SCHED_PRIO_TO_WEIGHT[(clamped + 20) as usize]
}

/// 按权重计算 `delta_ticks` 对应的虚拟运行时间增量（`u128` 饱和防溢出，绝不回绕截断）。
#[inline]
pub const fn calc_delta_vruntime(delta_ticks: u64, weight: u64) -> u64 {
    if delta_ticks == 0 {
        return 0;
    }
    let w = if weight == 0 { NICE_0_WEIGHT } else { weight } as u128;
    let scale = (VTIME_SCALE as u128) * (NICE_0_WEIGHT as u128);
    let num = (delta_ticks as u128).saturating_mul(scale);
    let quot = num / w;
    if quot >= u64::MAX as u128 {
        u64::MAX
    } else if quot == 0 {
        1
    } else {
        quot as u64
    }
}

/// 计算任务单个请求时间片对应的虚拟切片宽度 `vslice = clamp(slice, 1..=MAX_SLICE_TICKS) * VTIME_SCALE * 1024 / weight`。
#[inline]
pub const fn calc_vslice(slice_ticks: u64, weight: u64) -> u64 {
    let s = if slice_ticks == 0 {
        1
    } else if slice_ticks > MAX_SLICE_TICKS {
        MAX_SLICE_TICKS
    } else {
        slice_ticks
    };
    calc_delta_vruntime(s, weight)
}

/// 判断任务是否为合法的公平（非 RT/PIP、非 idle、可运行）EEVDF 实体。
#[inline]
fn is_fair_runnable(t: &Task) -> bool {
    !t.is_idle
        && !t.is_rt_band()
        && matches!(t.state, TaskState::Ready | TaskState::Running)
}

/// 严格仅由公平（非 RT/PIP）可运行实体计算加权平均虚拟时钟 `avg_vruntime` ($V$)（支持多核多个同时运行的公平任务）。
pub fn compute_avg_vruntime_multi(
    tasks: &TaskTable,
    ready_tids: &[Tid],
    extra_running: &[Tid],
    fallback_v: u64,
) -> u64 {
    let mut min_v = u64::MAX;
    let mut any = false;

    for &tid in ready_tids {
        if let Some(t) = tasks.get(&tid)
            && is_fair_runnable(t)
        {
            min_v = min_v.min(t.vruntime);
            any = true;
        }
    }
    for &cur in extra_running {
        if !ready_tids.contains(&cur)
            && let Some(t) = tasks.get(&cur)
            && is_fair_runnable(t)
        {
            min_v = min_v.min(t.vruntime);
            any = true;
        }
    }

    if !any {
        return fallback_v;
    }

    let mut weighted_delta: u128 = 0;
    let mut total_weight: u128 = 0;

    for &tid in ready_tids {
        if let Some(t) = tasks.get(&tid)
            && is_fair_runnable(t)
        {
            let w = t.weight.max(1) as u128;
            let dv = (t.vruntime.saturating_sub(min_v)) as u128;
            weighted_delta = weighted_delta.saturating_add(w.saturating_mul(dv));
            total_weight = total_weight.saturating_add(w);
        }
    }
    for &cur in extra_running {
        if !ready_tids.contains(&cur)
            && let Some(t) = tasks.get(&cur)
            && is_fair_runnable(t)
        {
            let w = t.weight.max(1) as u128;
            let dv = (t.vruntime.saturating_sub(min_v)) as u128;
            weighted_delta = weighted_delta.saturating_add(w.saturating_mul(dv));
            total_weight = total_weight.saturating_add(w);
        }
    }

    if total_weight == 0 {
        return min_v;
    }

    let avg_delta = (weighted_delta / total_weight).min(u64::MAX as u128) as u64;
    min_v.saturating_add(avg_delta)
}

/// 严格仅由公平（非 RT/PIP）可运行实体计算加权平均虚拟时钟 `avg_vruntime` ($V$)。
#[allow(dead_code)]
pub fn compute_avg_vruntime(
    tasks: &TaskTable,
    ready_tids: &[Tid],
    extra_running: Option<Tid>,
    fallback_v: u64,
) -> u64 {
    match extra_running {
        Some(tid) => compute_avg_vruntime_multi(tasks, ready_tids, &[tid], fallback_v),
        None => compute_avg_vruntime_multi(tasks, ready_tids, &[], fallback_v),
    }
}

/// EEVDF 就绪队列。
pub struct EevdfRunQueue {
    ready: Vec<Tid>,
    pub avg_vruntime: u64,
}

impl EevdfRunQueue {
    pub const fn new() -> Self {
        Self {
            ready: Vec::new(),
            avg_vruntime: 0,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.ready.len()
    }

    #[inline]
    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.ready.is_empty()
    }

    /// 预分配就绪队列容量，避免运行期在调度器锁内发生堆扩容。
    pub fn reserve(&mut self, additional: usize) {
        self.ready.reserve(additional);
    }

    /// 可失败预留额外就绪槽位（OOM 时返回 `OutOfMemory` 而不 Panic）。
    pub fn try_reserve(&mut self, additional: usize) -> Result<(), VmmError> {
        self.ready
            .try_reserve(additional)
            .map_err(|_| VmmError::OutOfMemory)
    }

    /// 返回底层预分配容量（供零分配热切换自检核验）。
    #[inline]
    #[cfg_attr(not(feature = "qemu-test"), allow(dead_code))]
    pub fn capacity(&self) -> usize {
        self.ready.capacity()
    }

    /// 将任务加入 EEVDF 就绪队列（自动去重）。
    pub fn enqueue(&mut self, tid: Tid) {
        if !self.ready.contains(&tid) {
            self.ready.push(tid);
        }
    }

    /// 从 EEVDF 就绪队列移除指定任务。
    pub fn remove(&mut self, tid: Tid) -> bool {
        if let Some(pos) = self.ready.iter().position(|&x| x == tid) {
            self.ready.swap_remove(pos);
            true
        } else {
            false
        }
    }

    /// 原地 `.drain(..)` 导出并清空全部就绪任务，保留预分配缓冲区容量（零堆分配热切换）。
    pub fn drain_into_slice(&mut self, out: &mut [Tid]) -> usize {
        let mut count = 0usize;
        for tid in self.ready.drain(..) {
            if count < out.len() {
                out[count] = tid;
                count += 1;
            }
        }
        count
    }

    /// 计算当前 EEVDF 就绪队列中所有任务允许运行的 CPU 亲和性位图并集。
    pub fn ready_cpu_mask(&self, tasks: &TaskTable) -> u16 {
        let mut mask = 0u16;
        for &tid in &self.ready {
            if let Some(t) = tasks.get(&tid)
                && t.state == TaskState::Ready
            {
                mask |= t.cpu_mask;
            }
        }
        mask
    }

    /// 检查 EEVDF 就绪队列是否存在允许运行在 `cpu_id` 上的任务。
    pub fn has_eligible_for_cpu(&self, tasks: &TaskTable, cpu_id: usize) -> bool {
        self.ready.iter().any(|&tid| {
            tasks
                .get(&tid)
                .is_some_and(|t| is_fair_runnable(t) && t.can_run_on_cpu(cpu_id))
        })
    }

    /// 刷新加权虚拟时钟并返回最新 `avg_vruntime`（严格仅纳入公平可运行实体，支持多核多运行任务）。
    pub fn update_avg_vruntime_multi(
        &mut self,
        tasks: &TaskTable,
        running_fair: &[Tid],
    ) -> u64 {
        let v = compute_avg_vruntime_multi(tasks, &self.ready, running_fair, self.avg_vruntime);
        self.avg_vruntime = v;
        v
    }

    /// 刷新加权虚拟时钟并返回最新 `avg_vruntime`（严格仅纳入公平可运行实体）。
    #[allow(dead_code)]
    pub fn update_avg_vruntime(
        &mut self,
        tasks: &TaskTable,
        running_fair: Option<Tid>,
    ) -> u64 {
        let v = compute_avg_vruntime(tasks, &self.ready, running_fair, self.avg_vruntime);
        self.avg_vruntime = v;
        v
    }

    /// 判定当前公平任务是否应被 EEVDF 抢占（仅考虑允许运行于 `cpu_id` 的就绪任务）。
    pub fn should_preempt_current_for_cpu(
        &mut self,
        tasks: &TaskTable,
        running_fair: &[Tid],
        cur_eligible_time: u64,
        cur_vdeadline: u64,
        cpu_id: usize,
    ) -> bool {
        if self.ready.is_empty() {
            return false;
        }
        let avg_v = self.update_avg_vruntime_multi(tasks, running_fair);
        let cur_ineligible = cur_eligible_time > avg_v;
        for &tid in &self.ready {
            if let Some(t) = tasks.get(&tid)
                && is_fair_runnable(t)
                && t.can_run_on_cpu(cpu_id)
                && t.eligible_time <= avg_v
                && (cur_ineligible || t.vdeadline < cur_vdeadline)
            {
                return true;
            }
        }
        false
    }

    /// 判定当前公平任务是否应被 EEVDF 抢占（兼容单核自检入口）。
    #[allow(dead_code)]
    pub fn should_preempt_current(
        &mut self,
        tasks: &TaskTable,
        running_tid: Tid,
        cur_eligible_time: u64,
        cur_vdeadline: u64,
    ) -> bool {
        self.should_preempt_current_for_cpu(
            tasks,
            &[running_tid],
            cur_eligible_time,
            cur_vdeadline,
            0,
        )
    }

    /// 按 EEVDF 规则为指定 `cpu_id` 挑选下一个允许在该核运行的任务。
    pub fn pick_next_for_cpu(
        &mut self,
        tasks: &TaskTable,
        cpu_id: usize,
        running_fair: &[Tid],
    ) -> Option<Tid> {
        if self.ready.is_empty() {
            return None;
        }

        let avg_v = self.update_avg_vruntime_multi(tasks, running_fair);

        let mut best_eligible: Option<(usize, u64, u64, Tid)> = None;
        let mut best_fallback: Option<(usize, u64, u64, Tid)> = None;

        for (idx, &tid) in self.ready.iter().enumerate() {
            let Some(t) = tasks.get(&tid) else {
                continue;
            };
            if !is_fair_runnable(t) || !t.can_run_on_cpu(cpu_id) {
                continue;
            }

            if t.eligible_time <= avg_v {
                let cand = (t.vdeadline, t.vruntime, tid);
                let replace = match best_eligible {
                    None => true,
                    Some((_, vd, vr, btid)) => cand < (vd, vr, btid),
                };
                if replace {
                    best_eligible = Some((idx, t.vdeadline, t.vruntime, tid));
                }
            }

            let fb_cand = (t.eligible_time, t.vdeadline, tid);
            let fb_replace = match best_fallback {
                None => true,
                Some((_, ve, vd, btid)) => fb_cand < (ve, vd, btid),
            };
            if fb_replace {
                best_fallback = Some((idx, t.eligible_time, t.vdeadline, tid));
            }
        }

        let chosen_idx = best_eligible.or(best_fallback).map(|(idx, _, _, _)| idx)?;
        Some(self.ready.swap_remove(chosen_idx))
    }

    /// 扫描 EEVDF 就绪队列，返回允许在 `cpu_id` 运行的公平任务所属外层执行域位图
    /// 以及（若存在）最优的跨域 PIP 越组提权就绪任务在 `self.ready` 中的索引。
    pub fn scan_ready_groups_for_cpu(
        &self,
        tasks: &TaskTable,
        cpu_id: usize,
        group_of: impl Fn(&Task) -> usize,
    ) -> (u128, Option<usize>) {
        let mut eligible_mask = 0u128;
        let mut best_bypass: Option<(usize, u8, u64, Tid)> = None;

        for (idx, &tid) in self.ready.iter().enumerate() {
            let Some(t) = tasks.get(&tid) else {
                continue;
            };
            if !is_fair_runnable(t) || !t.can_run_on_cpu(cpu_id) {
                continue;
            }
            let g = group_of(t);
            if g < 128 {
                eligible_mask |= 1u128 << g;
            }
            if t.pip_domain_bypass || t.pip_handoff_pending {
                // 越组提权或刚接管 RtMutex 所有权的任务按有效优先级降序、虚拟截止期升序优先派发
                let replace = match best_bypass {
                    None => true,
                    Some((_, bprio, bvd, btid)) => {
                        t.effective_prio > bprio
                            || (t.effective_prio == bprio && (t.vdeadline, tid) < (bvd, btid))
                    }
                };
                if replace {
                    best_bypass = Some((idx, t.effective_prio, t.vdeadline, tid));
                }
            }
        }

        (eligible_mask, best_bypass.map(|(idx, _, _, _)| idx))
    }

    /// 检查是否存在任意允许运行于 `cpu_id` 的跨域 PIP 越组提权就绪任务。
    pub fn has_pip_bypass_for_cpu(&self, tasks: &TaskTable, cpu_id: usize) -> bool {
        self.ready.iter().any(|&tid| {
            tasks.get(&tid).is_some_and(|t| {
                is_fair_runnable(t) && t.can_run_on_cpu(cpu_id) && t.pip_domain_bypass
            })
        })
    }

    /// 从就绪队列弹出指定索引处的任务（配合 `scan_ready_groups_for_cpu` 使用）。
    #[inline]
    pub fn take_ready_at(&mut self, idx: usize) -> Tid {
        self.ready.swap_remove(idx)
    }

    /// 扫描所有在 `self.ready` 中处于可运行状态的任务，构造全局活跃组位图（不含 `running_fair`）。
    pub fn ready_group_mask(
        &self,
        tasks: &TaskTable,
        group_of: impl Fn(&Task) -> usize,
    ) -> u128 {
        let mut mask = 0u128;
        for &tid in &self.ready {
            if let Some(t) = tasks.get(&tid)
                && is_fair_runnable(t)
            {
                let g = group_of(t);
                if g < 128 {
                    mask |= 1u128 << g;
                }
            }
        }
        mask
    }

    /// 统计 `target_group` 在就绪队列中的可运行任务数（供 F3 HUD 与唤醒判定使用）。
    pub fn count_ready_in_group(
        &self,
        tasks: &TaskTable,
        target_group: usize,
        group_of: impl Fn(&Task) -> usize,
    ) -> u32 {
        let mut cnt = 0u32;
        for &tid in &self.ready {
            if let Some(t) = tasks.get(&tid)
                && is_fair_runnable(t)
                && group_of(t) == target_group
            {
                cnt = cnt.saturating_add(1);
            }
        }
        cnt
    }

    /// 计算单个执行域 `target_group` 内公平可运行实体的加权平均虚拟时钟 `group_avg_vruntime`。
    fn compute_group_avg_vruntime(
        &self,
        tasks: &TaskTable,
        running_fair: &[Tid],
        target_group: usize,
        group_of: &impl Fn(&Task) -> usize,
    ) -> u64 {
        let mut min_v = u64::MAX;
        let mut any = false;

        for &tid in &self.ready {
            if let Some(t) = tasks.get(&tid)
                && is_fair_runnable(t)
                && group_of(t) == target_group
            {
                min_v = min_v.min(t.vruntime);
                any = true;
            }
        }
        for &cur in running_fair {
            if !self.ready.contains(&cur)
                && let Some(t) = tasks.get(&cur)
                && is_fair_runnable(t)
                && group_of(t) == target_group
            {
                min_v = min_v.min(t.vruntime);
                any = true;
            }
        }
        if !any {
            return self.avg_vruntime;
        }

        let mut weighted_delta: u128 = 0;
        let mut total_weight: u128 = 0;
        for &tid in &self.ready {
            if let Some(t) = tasks.get(&tid)
                && is_fair_runnable(t)
                && group_of(t) == target_group
            {
                let w = t.weight.max(1) as u128;
                let dv = t.vruntime.saturating_sub(min_v) as u128;
                weighted_delta = weighted_delta.saturating_add(w.saturating_mul(dv));
                total_weight = total_weight.saturating_add(w);
            }
        }
        for &cur in running_fair {
            if !self.ready.contains(&cur)
                && let Some(t) = tasks.get(&cur)
                && is_fair_runnable(t)
                && group_of(t) == target_group
            {
                let w = t.weight.max(1) as u128;
                let dv = t.vruntime.saturating_sub(min_v) as u128;
                weighted_delta = weighted_delta.saturating_add(w.saturating_mul(dv));
                total_weight = total_weight.saturating_add(w);
            }
        }
        if total_weight == 0 {
            return min_v;
        }
        let avg_delta = (weighted_delta / total_weight).min(u64::MAX as u128) as u64;
        min_v.saturating_add(avg_delta)
    }

    /// 内层域内 EEVDF 选任务：在已选中的执行域 `target_group` 内挑选允许运行于 `cpu_id` 且
    /// 合格、虚拟截止期最早的任务（同时更新组内加权虚拟时钟，杜绝跨域权重/运行速度污染）。
    pub fn pick_next_in_group_for_cpu(
        &mut self,
        tasks: &TaskTable,
        cpu_id: usize,
        running_fair: &[Tid],
        target_group: usize,
        group_of: impl Fn(&Task) -> usize,
    ) -> Option<Tid> {
        if self.ready.is_empty() {
            return None;
        }
        let avg_v = self.compute_group_avg_vruntime(tasks, running_fair, target_group, &group_of);

        let mut best_eligible: Option<(usize, u64, u64, Tid)> = None;
        let mut best_fallback: Option<(usize, u64, u64, Tid)> = None;

        for (idx, &tid) in self.ready.iter().enumerate() {
            let Some(t) = tasks.get(&tid) else {
                continue;
            };
            if !is_fair_runnable(t) || !t.can_run_on_cpu(cpu_id) || group_of(t) != target_group {
                continue;
            }
            if t.eligible_time <= avg_v {
                let cand = (t.vdeadline, t.vruntime, tid);
                let replace = match best_eligible {
                    None => true,
                    Some((_, vd, vr, btid)) => cand < (vd, vr, btid),
                };
                if replace {
                    best_eligible = Some((idx, t.vdeadline, t.vruntime, tid));
                }
            }
            let fb_cand = (t.eligible_time, t.vdeadline, tid);
            let fb_replace = match best_fallback {
                None => true,
                Some((_, ve, vd, btid)) => fb_cand < (ve, vd, btid),
            };
            if fb_replace {
                best_fallback = Some((idx, t.eligible_time, t.vdeadline, tid));
            }
        }

        let chosen_idx = best_eligible.or(best_fallback).map(|(idx, _, _, _)| idx)?;
        Some(self.ready.swap_remove(chosen_idx))
    }

    /// 判定同一执行域 `target_group` 内是否存在应抢占当前任务的内层 EEVDF 就绪任务。
    pub fn should_preempt_in_group_for_cpu(
        &self,
        tasks: &TaskTable,
        running_fair: &[Tid],
        cur_eligible_time: u64,
        cur_vdeadline: u64,
        cpu_id: usize,
        target_group: usize,
        group_of: impl Fn(&Task) -> usize,
    ) -> bool {
        if self.ready.is_empty() {
            return false;
        }
        let avg_v = self.compute_group_avg_vruntime(tasks, running_fair, target_group, &group_of);
        let cur_ineligible = cur_eligible_time > avg_v;
        for &tid in &self.ready {
            if let Some(t) = tasks.get(&tid)
                && is_fair_runnable(t)
                && t.can_run_on_cpu(cpu_id)
                && group_of(t) == target_group
                && t.eligible_time <= avg_v
                && (cur_ineligible || t.vdeadline < cur_vdeadline)
            {
                return true;
            }
        }
        false
    }
}

/// 公平任务离开可运行集合（休眠/阻塞）时保存有界符号 `vlag = clamp(avg_v - vruntime, [-vslice, +vslice])`。
pub fn on_sleep(task: &mut Task, avg_vruntime: u64) {
    let limit = calc_vslice(task.slice_ticks, task.weight).min(MAX_VLAG_ABS) as i128;
    let raw_lag = (avg_vruntime as i128) - (task.vruntime as i128);
    let clamped = raw_lag.clamp(-limit, limit);
    task.vlag = clamped as i64;
}

/// 在任务唤醒加入 EEVDF 时依据有界符号 `vlag` 精确恢复其虚拟时间与虚拟截止时间：
/// - 正 `vlag`（休眠前欠账）使 `ve = avg_v - vlag <= avg_v`（即时具备资格且受限于 `vslice`）；
/// - 负 `vlag`（休眠前超支）使 `ve = avg_v + |vlag| > avg_v`（防止借短休眠抹除负 lag 欺骗调度器）。
pub fn place_entity(task: &mut Task, avg_vruntime: u64) {
    let vslice = calc_vslice(task.slice_ticks, task.weight);
    let limit = vslice.min(MAX_VLAG_ABS) as i64;
    let lag = task.vlag.clamp(-limit, limit);
    task.vruntime = if lag >= 0 {
        avg_vruntime.saturating_sub(lag as u64)
    } else {
        avg_vruntime.saturating_add(lag.unsigned_abs())
    };
    task.eligible_time = task.vruntime;
    task.vdeadline = task.eligible_time.saturating_add(vslice);
    task.vlag = 0;
}

/// 在 PIT 滴答推进当前 EEVDF 任务 1 tick 的虚拟运行时间（携带 `vtime_rem` 定点余数进位消除混合权重漂移）；
/// 若当前请求切片耗尽则刷新 `vdeadline` 并返回 `true`。
pub fn account_tick(task: &mut Task) -> bool {
    let w = if task.weight == 0 {
        NICE_0_WEIGHT
    } else {
        task.weight
    } as u128;
    let tick_num = (VTIME_SCALE as u128) * (NICE_0_WEIGHT as u128);
    let total_num = tick_num.saturating_add(task.vtime_rem as u128);
    let dv = (total_num / w).min(u64::MAX as u128) as u64;
    let rem = (total_num % w) as u64;

    task.vtime_rem = rem;
    task.vruntime = task.vruntime.saturating_add(dv.max(1));
    task.eligible_time = task.vruntime;

    if task.vruntime >= task.vdeadline {
        let vslice = calc_vslice(task.slice_ticks, task.weight);
        task.vdeadline = task.eligible_time.saturating_add(vslice);
        true
    } else {
        false
    }
}

/// 遵循 Linux 6.6 `yield_task_fair` 语义：主动 `yield_now()` 放弃当前请求剩余虚拟时间片，
/// 推进 `vruntime`/`eligible_time` 至当前 `vdeadline` 并刷新下一轮 `vdeadline`，确保同级就绪任务立即获调。
pub fn on_yield(task: &mut Task) {
    let vslice = calc_vslice(task.slice_ticks, task.weight);
    task.vruntime = task.vdeadline;
    task.eligible_time = task.vruntime;
    task.vdeadline = task.eligible_time.saturating_add(vslice);
    task.vtime_rem = 0;
}
