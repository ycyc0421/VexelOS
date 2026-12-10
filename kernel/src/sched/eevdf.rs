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

use crate::mm::vmm::VmmError;
use crate::sched::task::{MAX_SLICE_TICKS, Task, TaskState, TaskTable, Tid};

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
