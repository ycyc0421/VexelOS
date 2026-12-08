//! Linux 6.6+ EEVDF（Earliest Eligible Virtual Deadline First）虚拟截止时间调度器。
//!
//! 全部运算严格采用 `u64` / `u128` 精确整数定点数学（**内核零浮点/零 SSE 指令**）：
//! - Linux 标准 `nice (-20..=+19)` -> `weight` 权重映射表（`nice 0 => 1024`）；
//! - 虚拟时间定点比例尺 `VTIME_SCALE = 1024`（`nice 0` 每 1 tick 推进 `1024` 单位虚拟运行时间）；
//! - 加权平均虚拟时钟 $V = \text{avg\_vruntime} = v_0 + \frac{\sum w_i (v_i - v_0)}{\sum w_i}$；
//! - 资格判定（Eligibility）：$\text{lag}_i \ge 0 \iff ve_i \le V$；
//! - 在全部具备资格的可运行任务中选择虚拟截止时间 $vd_i = ve_i + \frac{\text{slice}_i \cdot \text{VTIME\_SCALE} \cdot 1024}{w_i}$
//!   最早者（若受整数舍入影响无任务满足 $ve_i \le V$，安全回退为最小 $ve_i$ 任务）。

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::sched::task::{Task, Tid};

/// `nice = 0` 对应的基准权重（与 Linux `NICE_0_LOAD` 完全一致）。
pub const NICE_0_WEIGHT: u64 = 1024;

/// 虚拟运行时间定点放大倍数（纯整数运算，避免低权重或高权重下的整数截断误差）。
pub const VTIME_SCALE: u64 = 1024;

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

/// 按权重计算 `delta_ticks` 对应的虚拟运行时间增量（`u128` 防溢出，至少推进 1）。
#[inline]
pub const fn calc_delta_vruntime(delta_ticks: u64, weight: u64) -> u64 {
    let w = if weight == 0 { NICE_0_WEIGHT } else { weight };
    let num = (delta_ticks as u128) * (VTIME_SCALE as u128) * (NICE_0_WEIGHT as u128);
    let dv = (num / (w as u128)) as u64;
    if dv == 0 { 1 } else { dv }
}

/// 计算任务单个请求时间片对应的虚拟切片宽度 `vslice = slice * VTIME_SCALE * NICE_0_WEIGHT / weight`。
#[inline]
pub const fn calc_vslice(slice_ticks: u64, weight: u64) -> u64 {
    let s = if slice_ticks == 0 { 1 } else { slice_ticks };
    calc_delta_vruntime(s, weight)
}

/// 计算给定可运行任务集合的加权平均虚拟时钟 `avg_vruntime` ($V$)。
pub fn compute_avg_vruntime(
    tasks: &BTreeMap<Tid, Box<Task>>,
    ready_tids: &[Tid],
    extra_running: Option<Tid>,
    fallback_v: u64,
) -> u64 {
    let mut min_v = u64::MAX;
    let mut any = false;

    for &tid in ready_tids {
        if let Some(t) = tasks.get(&tid) {
            min_v = min_v.min(t.vruntime);
            any = true;
        }
    }
    if let Some(cur) = extra_running
        && let Some(t) = tasks.get(&cur)
    {
        min_v = min_v.min(t.vruntime);
        any = true;
    }

    if !any {
        return fallback_v;
    }

    let mut weighted_delta: u128 = 0;
    let mut total_weight: u128 = 0;

    for &tid in ready_tids {
        if let Some(t) = tasks.get(&tid) {
            let w = t.weight.max(1) as u128;
            weighted_delta = weighted_delta.saturating_add(w * (t.vruntime - min_v) as u128);
            total_weight = total_weight.saturating_add(w);
        }
    }
    if let Some(cur) = extra_running
        && let Some(t) = tasks.get(&cur)
    {
        let w = t.weight.max(1) as u128;
        weighted_delta = weighted_delta.saturating_add(w * (t.vruntime - min_v) as u128);
        total_weight = total_weight.saturating_add(w);
    }

    if total_weight == 0 {
        return min_v;
    }

    min_v.saturating_add((weighted_delta / total_weight) as u64)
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
    pub fn is_empty(&self) -> bool {
        self.ready.is_empty()
    }

    /// 预分配就绪队列容量，避免运行期在调度器锁内发生堆扩容。
    pub fn reserve(&mut self, additional: usize) {
        self.ready.reserve(additional);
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

    /// 导出并清空全部就绪任务（用于策略热切换无损迁移）。
    pub fn drain_all(&mut self) -> Vec<Tid> {
        core::mem::take(&mut self.ready)
    }

    /// 刷新加权虚拟时钟并返回最新 `avg_vruntime`。
    pub fn update_avg_vruntime(
        &mut self,
        tasks: &BTreeMap<Tid, Box<Task>>,
        running_normal: Option<Tid>,
    ) -> u64 {
        let v = compute_avg_vruntime(tasks, &self.ready, running_normal, self.avg_vruntime);
        self.avg_vruntime = v;
        v
    }

    /// 检查就绪队列中是否存在具备资格且 `vdeadline` 严格早于 `cur_vdeadline` 的任务。
    pub fn has_earlier_eligible(
        &mut self,
        tasks: &BTreeMap<Tid, Box<Task>>,
        running_tid: Tid,
        cur_vdeadline: u64,
    ) -> bool {
        if self.ready.is_empty() {
            return false;
        }
        let avg_v = self.update_avg_vruntime(tasks, Some(running_tid));
        for &tid in &self.ready {
            if let Some(t) = tasks.get(&tid)
                && t.eligible_time <= avg_v
                && t.vdeadline < cur_vdeadline
            {
                return true;
            }
        }
        false
    }

    /// 按 EEVDF 规则挑选下一个运行任务：
    /// 1. 计算加权虚拟时钟 `avg_v` ($V$)；
    /// 2. 在满足 `eligible_time <= avg_v` 的任务中选择最小 `vdeadline`（平局按最小 `vruntime`、最小 `tid`）；
    /// 3. 若因整数舍入无任务满足资格条件，安全回退为最小 `eligible_time` 任务。
    pub fn pick_next(&mut self, tasks: &BTreeMap<Tid, Box<Task>>) -> Option<Tid> {
        if self.ready.is_empty() {
            return None;
        }

        let avg_v = self.update_avg_vruntime(tasks, None);

        let mut best_eligible: Option<(usize, u64, u64, Tid)> = None;
        let mut best_fallback: Option<(usize, u64, u64, Tid)> = None;

        for (idx, &tid) in self.ready.iter().enumerate() {
            let Some(t) = tasks.get(&tid) else {
                continue;
            };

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

/// 在任务唤醒或新加入 EEVDF 时初始化/钳位其虚拟时间，防止长期休眠任务积攒无限正向 lag。
pub fn place_entity(task: &mut Task, avg_vruntime: u64) {
    let vslice = calc_vslice(task.slice_ticks, task.weight);
    // 允许保留至多 1 个 vslice 的正向 lag，防止休眠唤醒任务饿死其他就绪任务
    let min_allowed = avg_vruntime.saturating_sub(vslice);
    if task.vruntime < min_allowed {
        task.vruntime = min_allowed;
    }
    task.eligible_time = task.vruntime;
    task.vdeadline = task.eligible_time.saturating_add(vslice);
}

/// 在 PIT 滴答推进当前 EEVDF 任务 1 tick 的虚拟运行时间；若当前请求切片耗尽则刷新 `vdeadline` 并返回 `true`。
pub fn account_tick(task: &mut Task) -> bool {
    let dv = calc_delta_vruntime(1, task.weight);
    task.vruntime = task.vruntime.saturating_add(dv);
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
}
