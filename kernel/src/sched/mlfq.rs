//! 经典 Unix 多级反馈队列调度器（MLFQ, 4 级队列 Q0..Q3）。
//!
//! 规则：
//! - 4 个优先级队列 `Q0..Q3`，时间片逐级倍增：`[2, 4, 8, 16]` ticks（20/40/80/160 ms）；
//! - 总是从最高优先级非空队列按 FIFO 派发；
//! - 时间片耗尽时逐级降权（`Q0 -> Q1 -> Q2 -> Q3`）；自愿让出/阻塞则保留原队列级数以奖励交互任务；
//! - 每 `MLFQ_BOOST_INTERVAL = 100` ticks 执行全局优先级提升（Priority Boost），将所有任务回迁至 `Q0`
//!   并记录 [`crate::sched::trace::SchedReason::Boost`]，彻底杜绝低优先级队列饥饿。

use alloc::collections::VecDeque;

use crate::mm::vmm::VmmError;
use crate::sched::task::{AgentRole, TaskTable, Tid};

/// MLFQ 队列级数（Q0..=Q3）。
pub const MLFQ_LEVELS: usize = 4;

/// 各级队列时间片配额（ticks，100 Hz）。
pub const MLFQ_QUANTA: [u64; MLFQ_LEVELS] = [2, 4, 8, 16];

/// 周期性全局优先级提升间隔（100 ticks = 1.0 s）。
pub const MLFQ_BOOST_INTERVAL: u64 = 100;

/// 4 级 MLFQ 就绪队列结构。
pub struct MlfqRunQueue {
    queues: [VecDeque<Tid>; MLFQ_LEVELS],
    ticks_since_boost: u64,
}

impl MlfqRunQueue {
    pub const fn new() -> Self {
        Self {
            queues: [
                VecDeque::new(),
                VecDeque::new(),
                VecDeque::new(),
                VecDeque::new(),
            ],
            ticks_since_boost: 0,
        }
    }

    /// 返回指定队列级数对应的时间片配额。
    #[inline]
    pub const fn quantum_for_level(level: u8) -> u64 {
        let idx = if (level as usize) < MLFQ_LEVELS {
            level as usize
        } else {
            MLFQ_LEVELS - 1
        };
        MLFQ_QUANTA[idx]
    }

    /// 返回全部队列中就绪任务总数。
    #[inline]
    pub fn len(&self) -> usize {
        self.queues.iter().map(|q| q.len()).sum()
    }

    #[inline]
    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.queues.iter().all(|q| q.is_empty())
    }

    /// 预分配各级队列容量，避免运行期在调度器锁内发生堆扩容。
    pub fn reserve(&mut self, per_level: usize) {
        for q in &mut self.queues {
            q.reserve(per_level);
        }
    }

    /// 可失败预留各级就绪槽位（OOM 时返回 `OutOfMemory` 而不 Panic）。
    pub fn try_reserve(&mut self, additional: usize) -> Result<(), VmmError> {
        for q in &mut self.queues {
            q.try_reserve(additional)
                .map_err(|_| VmmError::OutOfMemory)?;
        }
        Ok(())
    }

    /// 将任务按所属级数加入对应队列队尾（自动去重）。
    pub fn enqueue(&mut self, tid: Tid, level: u8) {
        let idx = (level as usize).min(MLFQ_LEVELS - 1);
        for q in &self.queues {
            if q.contains(&tid) {
                return;
            }
        }
        self.queues[idx].push_back(tid);
    }

    /// 从任意级队列中移除指定任务。
    pub fn remove(&mut self, tid: Tid) -> bool {
        for q in &mut self.queues {
            if let Some(pos) = q.iter().position(|&x| x == tid) {
                q.remove(pos);
                return true;
            }
        }
        false
    }

    /// 从最高优先级非空队列弹出首个允许运行于 `cpu_id` 的任务。
    pub fn pick_next_for_cpu(&mut self, tasks: &TaskTable, cpu_id: usize) -> Option<Tid> {
        for q in &mut self.queues {
            if let Some(pos) = q.iter().position(|&tid| {
                tasks
                    .get(&tid)
                    .is_some_and(|t| t.state == crate::sched::task::TaskState::Ready && t.can_run_on_cpu(cpu_id))
            }) {
                return q.remove(pos);
            }
        }
        None
    }

    /// 检查是否存在严格高于 `cur_level` 且允许运行于 `cpu_id` 的就绪任务。
    #[inline]
    pub fn has_higher_than_for_cpu(&self, tasks: &TaskTable, cur_level: u8, cpu_id: usize) -> bool {
        let limit = (cur_level as usize).min(MLFQ_LEVELS);
        for q in &self.queues[..limit] {
            if q.iter().any(|&tid| {
                tasks
                    .get(&tid)
                    .is_some_and(|t| t.state == crate::sched::task::TaskState::Ready && t.can_run_on_cpu(cpu_id))
            }) {
                return true;
            }
        }
        false
    }

    /// 检查 MLFQ 队列中是否存在允许运行于 `cpu_id` 的就绪任务。
    #[inline]
    pub fn has_eligible_for_cpu(&self, tasks: &TaskTable, cpu_id: usize) -> bool {
        self.queues.iter().any(|q| {
            q.iter().any(|&tid| {
                tasks
                    .get(&tid)
                    .is_some_and(|t| t.state == crate::sched::task::TaskState::Ready && t.can_run_on_cpu(cpu_id))
            })
        })
    }

    /// 计算当前 MLFQ 全部就绪任务允许运行的 CPU 亲和性位图并集。
    pub fn ready_cpu_mask(&self, tasks: &TaskTable) -> u16 {
        let mut mask = 0u16;
        for q in &self.queues {
            for &tid in q {
                if let Some(t) = tasks.get(&tid)
                    && t.state == crate::sched::task::TaskState::Ready
                {
                    mask |= t.cpu_mask;
                }
            }
        }
        mask
    }

    /// 原地 `.drain(..)` 导出并清空全部队列中的就绪任务（按 Q0->Q3 顺序），
    /// 保留各级队列预分配容量（零堆分配策略热切换）。
    pub fn drain_into_slice(&mut self, out: &mut [Tid]) -> usize {
        let mut count = 0usize;
        for q in &mut self.queues {
            for tid in q.drain(..) {
                if count < out.len() {
                    out[count] = tid;
                    count += 1;
                }
            }
        }
        self.ticks_since_boost = 0;
        count
    }

    /// 每个 PIT 滴答推进提升计数器；达到 `MLFQ_BOOST_INTERVAL` 时将所有就绪与运行任务重置至 Q0 并返回 `true`。
    pub fn tick_and_maybe_boost(
        &mut self,
        tasks: &mut TaskTable,
        running_normals: &[Tid],
    ) -> bool {
        self.ticks_since_boost = self.ticks_since_boost.saturating_add(1);
        if self.ticks_since_boost < MLFQ_BOOST_INTERVAL {
            return false;
        }
        self.ticks_since_boost = 0;

        for level in 1..MLFQ_LEVELS {
            let n = self.queues[level].len();
            for _ in 0..n {
                let Some(tid) = self.queues[level].pop_front() else {
                    break;
                };
                let clamp_q3 = tasks.get(&tid).is_some_and(|t| {
                    t.agent_role == AgentRole::IdleGc && t.effective_prio <= t.base_prio
                });
                if clamp_q3 {
                    if let Some(t) = tasks.get_mut(&tid) {
                        t.mlfq_level = 3;
                        t.quantum_remaining = MLFQ_QUANTA[3];
                    }
                    self.queues[3].push_back(tid);
                } else {
                    if let Some(t) = tasks.get_mut(&tid) {
                        t.mlfq_level = 0;
                        t.quantum_remaining = MLFQ_QUANTA[0];
                    }
                    self.queues[0].push_back(tid);
                }
            }
        }
        // 同步提升所有处于 Blocked/Sleeping 状态的常规任务（确保阻塞/休眠期间触发的全局 Boost 不遗漏）
        for task in tasks.values_mut() {
            if task.is_idle
                || task.is_rt_band()
                || !matches!(
                    task.state,
                    crate::sched::task::TaskState::Blocked(_)
                        | crate::sched::task::TaskState::Sleeping { .. }
                )
            {
                continue;
            }
            if task.agent_role == AgentRole::IdleGc && task.effective_prio <= task.base_prio {
                task.mlfq_level = 3;
                task.quantum_remaining = MLFQ_QUANTA[3];
            } else {
                task.mlfq_level = 0;
                task.quantum_remaining = MLFQ_QUANTA[0];
            }
            if let Some(ref mut saved) = task.saved_mlfq_level {
                *saved = if task.agent_role == AgentRole::IdleGc { 3 } else { 0 };
            }
        }
        for &cur in running_normals {
            if let Some(t) = tasks.get_mut(&cur) {
                if t.agent_role == AgentRole::IdleGc && t.effective_prio <= t.base_prio {
                    t.mlfq_level = 3;
                    t.quantum_remaining = MLFQ_QUANTA[3];
                } else {
                    t.mlfq_level = 0;
                    t.quantum_remaining = MLFQ_QUANTA[0];
                }
                if let Some(ref mut saved) = t.saved_mlfq_level {
                    *saved = if t.agent_role == AgentRole::IdleGc { 3 } else { 0 };
                }
            }
        }
        true
    }
}
