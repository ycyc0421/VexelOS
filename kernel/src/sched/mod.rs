//! VexelOS M2 抢占式多任务调度器核心（EEVDF / MLFQ / RR 热切换 + RT/PIP 优先调度带）。
//!
//! 架构要点：
//! - 严格遵循 Linux `context_switch` + `finish_task_switch` 跨栈锁交接协议：
//!   切出任务持有 `SCHED` 锁（`IF=0`, `IRQ_DISABLE_DEPTH=1`）并在自身栈上保存进入前的 `IF` 状态；
//!   切入任务在 `switch_context` 之后或 `task_entry_trampoline` 入口完成清理、恢复自身 `IF` 并释放 `SCHED` 锁；
//! - 首次切入与每次上下文切换前同步更新 `TSS.RSP0`（`arch::gdt::set_kernel_stack`），为 M3 Ring 3 陷阱铺路；
//! - PIT IRQ0 抢占路径严格在进入 [`on_timer_tick`] **之前** 由 `arch/idt.rs` 发送 8259A EOI；
//! - 退出任务的受保护内核栈绝不在自身栈上释放，而是经 `finish_task_switch` 移交 `reap_queue`，
//!   并在安全上下文（含 `idle`、`spawn`、`yield`、`join`、`exit` 与 IRQ0 尾部的无锁安全点）及时回收；
//! - RT/PIP 优先调度带（`effective_prio > PRIO_NORMAL`）独立于常规策略队列，确保火星探路者优先级反转
//!   与 PIP 恢复在 `EEVDF` / `MLFQ` / `RR` 三种策略下均具备 100% 确定性；
//! - 统一管理 `RtMutex` 所有权图：在插入等待边前遍历 `owner -> waiting_on -> owner` 等待图执行环路检测，
//!   检测到自锁或 AB-BA 死锁环时以 [`RtMutexError::Deadlock`] 干净拒绝；对无环等待链按有界深度传播
//!   传递性优先级继承（PIP），并在动态切换 `pip_enabled` 时即时重算全部活跃捐赠与就绪队列。

pub mod demo;
pub mod eevdf;
pub mod mlfq;
pub mod rr;
pub mod switch;
pub mod task;
pub mod trace;

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use crate::arch::percpu::MAX_CPUS;
use crate::arch::{self, apic, idt, percpu, pit, smp};
use crate::mm::addr::{PhysAddr, TASK_STACK_MAX_SLOTS};
use crate::mm::address_space::UserPfOutcome;
use crate::mm::vmm::{self, VmmError};
use crate::sched::eevdf::{EevdfRunQueue, calc_vslice, weight_for_nice};
use crate::sched::mlfq::MlfqRunQueue;
use crate::sched::rr::{RR_QUANTUM_TICKS, RrRunQueue};
use crate::sched::task::{
    AgentRole, CpuContext, GuardedStack, PRIO_COORDINATOR, PRIO_IDLE, PRIO_NORMAL, PRIO_RT_LOW,
    SpawnConfig, Task, TaskSnapshot, TaskState, TaskTable, Tid, WaitReason,
};
use crate::sched::trace::{SchedPolicy, SchedReason, TraceStats};
use crate::sync::rt_mutex::{self, RtMutexError};
use crate::sync::spinlock::{self, IrqSpinLock};
use crate::sync::pip_enabled;

/// 系统最大并发任务数上界（与受保护内核栈槽位池严格对齐）。
pub const MAX_TASKS: usize = TASK_STACK_MAX_SLOTS;
/// 空闲任务固定 TID（0）。
pub const IDLE_TID: Tid = 0;
/// 交互式 Shell / 初始任务固定 TID（1）。
pub const INIT_TID: Tid = 1;
/// 动态 TID 合法分配区间下界与上界（保留 `0`, `1` 与 `u32::MAX` 哨兵）。
const MIN_DYNAMIC_TID: Tid = INIT_TID + 1;
const NO_TID_SENTINEL: Tid = u32::MAX;
/// 无效/空闲 I/O 等待槽位哨兵值（供 AHCI / e1000 中断唤醒原语使用）。
pub const IO_WAITER_NONE: u32 = NO_TID_SENTINEL;
const MAX_DYNAMIC_TID: Tid = NO_TID_SENTINEL - 1;
/// 传递性优先级继承链最大遍历深度（对齐 `MAX_TASKS` 有界无环上限）。
const MAX_PI_CHAIN_DEPTH: usize = MAX_TASKS;

/// 精确唤醒目标过滤条件，杜绝跨同步对象或跨状态的误唤醒。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WakeTarget {
    Sleeping,
    Blocked(WaitReason),
}

/// 纯函数式碰撞检测 TID 查找（自 `cursor` 起在 `[MIN_DYNAMIC_TID..=MAX_DYNAMIC_TID]` 环绕查找首个未占用 TID）。
fn find_free_tid<F>(cursor: Tid, max_probes: usize, is_used: F) -> Option<(Tid, Tid)>
where
    F: Fn(Tid) -> bool,
{
    let mut cand = if !(MIN_DYNAMIC_TID..=MAX_DYNAMIC_TID).contains(&cursor) {
        MIN_DYNAMIC_TID
    } else {
        cursor
    };
    for _ in 0..max_probes {
        if !is_used(cand) {
            let next_cursor = if cand >= MAX_DYNAMIC_TID {
                MIN_DYNAMIC_TID
            } else {
                cand + 1
            };
            return Some((cand, next_cursor));
        }
        cand = if cand >= MAX_DYNAMIC_TID {
            MIN_DYNAMIC_TID
        } else {
            cand + 1
        };
    }
    None
}

/// 两阶段上下文切换挂起前任任务动作编码（存放在每核 `PerCpu.pending_prev_action`）。
const PREV_ACT_NONE: u8 = 0;
const PREV_ACT_REQUEUE_READY: u8 = 1;
const PREV_ACT_MARK_EXITED: u8 = 2;
const PREV_ACT_MARK_IDLE_READY: u8 = 3;

/// `RtMutex` 在调度器 PI 图中的运行时状态。
struct PiMutexState {
    owner: Option<Tid>,
    waiters: Vec<Tid>,
}

/// 调度器全局核心状态（受 `SCHED` `IrqSpinLock` 保护，支持多核 SMP 并行调度）。
struct Scheduler {
    initialized: bool,
    policy: SchedPolicy,
    /// 每个逻辑 CPU 当前正在运行的任务 TID（CPU 0 初始为 `IDLE_TID`，AP 为各自专属 `idle-N`）。
    current_per_cpu: [Tid; MAX_CPUS],
    /// 每个逻辑 CPU 专属的空闲任务 TID。
    idle_per_cpu: [Tid; MAX_CPUS],
    /// 标记各逻辑 CPU 是否已完成多核调度器就绪登记。
    cpu_sched_ready: [bool; MAX_CPUS],
    /// 空闲核 `IPI_RESCHED` 轮询游标（均衡多核唤醒分布）。
    kick_rr_cursor: usize,
    /// 跨 `switch_context` 延迟至释放 `SCHED` 锁后再发送的 `IPI_RESCHED` 目标 CPU 位图。
    pending_kick_mask: u16,
    next_tid: Tid,
    tasks: TaskTable,
    /// RT/PIP 高优先级就绪队列（`effective_prio > PRIO_NORMAL`）。
    rt_queue: Vec<Tid>,
    eevdf: EevdfRunQueue,
    mlfq: MlfqRunQueue,
    rr: RrRunQueue,
    /// 休眠任务列表：`(tid, wake_tick)`。
    sleepers: Vec<(Tid, u64)>,
    /// 任务 `join` 等待表：`target_tid -> waiters`。
    join_waiters: BTreeMap<Tid, Vec<Tid>>,
    /// `RtMutex` 所有权与等待者 PI 图。
    pi_mutexes: BTreeMap<u64, PiMutexState>,
    /// 已完全切离、等待释放的纯内核任务队列（可在无锁安全点或 IRQ0 尾部有界回收）。
    reap_queue: Vec<(GuardedStack, Box<Task>)>,
    /// 已完全切离的用户态任务回收队列（严格仅在任务上下文 `reap_exited()` 中释放 `AddressSpace`，绝不在 PIT IRQ0 中销毁）。
    user_reap_queue: Vec<(GuardedStack, Box<Task>)>,
    /// `set_pip_enabled` 重算期间零堆/零大栈收集优先级变更任务的 `.bss` 暂存数组。
    pip_updates_scratch: [(Tid, u8, u8); MAX_TASKS],
    total_switches: u64,
}

impl Scheduler {
    const fn new() -> Self {
        Self {
            initialized: false,
            policy: SchedPolicy::Eevdf,
            current_per_cpu: [IDLE_TID; MAX_CPUS],
            idle_per_cpu: [IDLE_TID; MAX_CPUS],
            cpu_sched_ready: [false; MAX_CPUS],
            kick_rr_cursor: 1,
            pending_kick_mask: 0,
            next_tid: MIN_DYNAMIC_TID,
            tasks: TaskTable::new(),
            rt_queue: Vec::new(),
            eevdf: EevdfRunQueue::new(),
            mlfq: MlfqRunQueue::new(),
            rr: RrRunQueue::new(),
            sleepers: Vec::new(),
            join_waiters: BTreeMap::new(),
            pi_mutexes: BTreeMap::new(),
            reap_queue: Vec::new(),
            user_reap_queue: Vec::new(),
            pip_updates_scratch: [(0, 0, 0); MAX_TASKS],
            total_switches: 0,
        }
    }

    #[inline]
    fn is_idle_tid(&self, tid: Tid) -> bool {
        tid == IDLE_TID || self.tasks.get(&tid).is_some_and(|t| t.is_idle)
    }

    #[inline]
    fn current_tid_on(&self, cpu_id: usize) -> Tid {
        self.current_per_cpu[cpu_id.min(MAX_CPUS - 1)]
    }

    #[inline]
    fn idle_tid_on(&self, cpu_id: usize) -> Tid {
        self.idle_per_cpu[cpu_id.min(MAX_CPUS - 1)]
    }

    #[inline]
    fn sync_atomic_counters(&self) {
        let mut cpu_mask_union = 0u16;
        for &tid in &self.rt_queue {
            if let Some(t) = self.tasks.get(&tid)
                && t.state == TaskState::Ready
            {
                cpu_mask_union |= t.cpu_mask;
            }
        }
        cpu_mask_union |= match self.policy {
            SchedPolicy::Eevdf => self.eevdf.ready_cpu_mask(&self.tasks),
            SchedPolicy::Mlfq => self.mlfq.ready_cpu_mask(&self.tasks),
            SchedPolicy::Rr => self.rr.ready_cpu_mask(&self.tasks),
        };
        RUNNABLE_CPU_MASK.store(cpu_mask_union, Ordering::Release);
        ACTIVE_TASK_COUNT.store(self.tasks.len(), Ordering::Release);
        TOTAL_SWITCHES.store(self.total_switches, Ordering::Release);
        ACTIVE_POLICY_CODE.store(policy_to_u8(self.policy), Ordering::Release);
        REAP_PENDING.store(self.reap_queue.len(), Ordering::Release);
        USER_REAP_PENDING.store(self.user_reap_queue.len(), Ordering::Release);
    }

    /// 为一次任务创建可失败预留全部调度器表项与队列槽位，确保持锁入表与入队零堆扩容 Panic。
    fn try_reserve_spawn_slot(&mut self) -> Result<(), VmmError> {
        self.tasks.try_reserve(1)?;
        self.rt_queue
            .try_reserve(1)
            .map_err(|_| VmmError::OutOfMemory)?;
        self.eevdf.try_reserve(1)?;
        self.mlfq.try_reserve(1)?;
        self.rr.try_reserve(1)?;
        self.reap_queue
            .try_reserve(1)
            .map_err(|_| VmmError::OutOfMemory)?;
        self.user_reap_queue
            .try_reserve(1)
            .map_err(|_| VmmError::OutOfMemory)?;
        Ok(())
    }

    /// 碰撞检测 TID 分配：严格限制并发任务数 <= `MAX_TASKS`，环绕跳过活跃 TID，绝不覆盖现存 TCB。
    fn alloc_tid_locked(&mut self) -> Option<Tid> {
        if self.tasks.len() >= MAX_TASKS {
            return None;
        }
        let tasks = &self.tasks;
        let (tid, next_cursor) =
            find_free_tid(self.next_tid, MAX_TASKS + 2, |cand| tasks.contains_key(&cand))?;
        self.next_tid = next_cursor;
        Some(tid)
    }

    /// 收集所有在线核上当前正在运行且属于公平（非 RT/PIP、非 idle）调度带的 TID 集合（零堆分配）。
    #[inline]
    fn running_fair_tids(&self) -> ([Tid; MAX_CPUS], usize) {
        let mut out = [0u32; MAX_CPUS];
        let mut len = 0usize;
        for c in 0..MAX_CPUS {
            if !self.cpu_sched_ready[c] {
                continue;
            }
            let tid = self.current_per_cpu[c];
            if tid == self.idle_per_cpu[c] {
                continue;
            }
            if let Some(t) = self.tasks.get(&tid)
                && !t.is_idle
                && !t.is_rt_band()
                && t.state == TaskState::Running
            {
                out[len] = tid;
                len += 1;
            }
        }
        (out, len)
    }

    /// 收集所有在线核上当前正在运行的非空闲常规任务 TID（供 MLFQ 全局 Boost 使用）。
    #[inline]
    fn running_normal_tids(&self) -> ([Tid; MAX_CPUS], usize) {
        let mut out = [0u32; MAX_CPUS];
        let mut len = 0usize;
        for c in 0..MAX_CPUS {
            if !self.cpu_sched_ready[c] {
                continue;
            }
            let tid = self.current_per_cpu[c];
            if tid == self.idle_per_cpu[c] {
                continue;
            }
            if let Some(t) = self.tasks.get(&tid)
                && !t.is_idle
                && !t.is_rt_band()
            {
                out[len] = tid;
                len += 1;
            }
        }
        (out, len)
    }

    /// 基于所有在线核当前运行的公平任务刷新 EEVDF `avg_vruntime`。
    #[inline]
    fn update_avg_vruntime_locked(&mut self) -> u64 {
        let (buf, len) = self.running_fair_tids();
        self.eevdf.update_avg_vruntime_multi(&self.tasks, &buf[..len])
    }

    /// 公平任务进入休眠/阻塞前，基于最新公平 `avg_vruntime` 保存其有界符号 `vlag`。
    fn prepare_fair_block_locked(&mut self, tid: Tid) {
        if self.policy != SchedPolicy::Eevdf || self.is_idle_tid(tid) {
            return;
        }
        let is_fair = self
            .tasks
            .get(&tid)
            .is_some_and(|t| !t.is_idle && !t.is_rt_band() && t.state == TaskState::Running);
        if !is_fair {
            return;
        }
        let avg_v = self.update_avg_vruntime_locked();
        if let Some(t) = self.tasks.get_mut(&tid) {
            eevdf::on_sleep(t, avg_v);
        }
    }

    /// 将处于 `Ready` 状态的非空闲任务插入 RT 优先带或当前活跃常规策略队列。
    fn enqueue_ready_locked(&mut self, tid: Tid) {
        if self.is_idle_tid(tid) {
            return;
        }
        let Some(task) = self.tasks.get(&tid) else {
            return;
        };
        if task.state != TaskState::Ready {
            return;
        }
        if task.is_rt_band() {
            if !self.rt_queue.contains(&tid) {
                self.rt_queue.push(tid);
            }
            return;
        }
        match self.policy {
            SchedPolicy::Eevdf => self.eevdf.enqueue(tid),
            SchedPolicy::Mlfq => {
                let level = task.mlfq_level;
                self.mlfq.enqueue(tid, level);
            }
            SchedPolicy::Rr => self.rr.enqueue(tid),
        }
    }

    /// 从任意就绪队列（RT 或常规策略）移除指定任务。
    fn remove_from_ready_locked(&mut self, tid: Tid) -> bool {
        if let Some(pos) = self.rt_queue.iter().position(|&x| x == tid) {
            self.rt_queue.remove(pos);
            return true;
        }
        match self.policy {
            SchedPolicy::Eevdf => self.eevdf.remove(tid),
            SchedPolicy::Mlfq => self.mlfq.remove(tid),
            SchedPolicy::Rr => self.rr.remove(tid),
        }
    }

    /// 从 RT/PIP 优先带中挑选允许运行于 `cpu_id` 且 `effective_prio` 最高的任务（平局按 FIFO 顺序）。
    fn pick_rt_next_for_cpu_locked(&mut self, cpu_id: usize) -> Option<Tid> {
        if self.rt_queue.is_empty() {
            return None;
        }
        let mut best_pos: Option<usize> = None;
        let mut best_prio = 0u8;
        for (i, &tid) in self.rt_queue.iter().enumerate() {
            let Some(t) = self.tasks.get(&tid) else {
                continue;
            };
            if t.state != TaskState::Ready || !t.can_run_on_cpu(cpu_id) {
                continue;
            }
            if best_pos.is_none() || t.effective_prio > best_prio {
                best_prio = t.effective_prio;
                best_pos = Some(i);
            }
        }
        best_pos.map(|pos| self.rt_queue.remove(pos))
    }

    /// 查询 RT 优先带中允许运行于 `cpu_id` 的最高有效优先级（无则返回 0）。
    fn highest_rt_ready_prio_for_cpu(&self, cpu_id: usize) -> u8 {
        let mut max_p = 0u8;
        for &tid in &self.rt_queue {
            if let Some(t) = self.tasks.get(&tid)
                && t.state == TaskState::Ready
                && t.can_run_on_cpu(cpu_id)
            {
                max_p = max_p.max(t.effective_prio);
            }
        }
        max_p
    }

    /// 检查是否存在至少一个允许运行于 `cpu_id` 的非空闲就绪任务。
    fn has_runnable_for_cpu(&self, cpu_id: usize) -> bool {
        if self.highest_rt_ready_prio_for_cpu(cpu_id) >= PRIO_RT_LOW {
            return true;
        }
        match self.policy {
            SchedPolicy::Eevdf => self.eevdf.has_eligible_for_cpu(&self.tasks, cpu_id),
            SchedPolicy::Mlfq => self.mlfq.has_eligible_for_cpu(&self.tasks, cpu_id),
            SchedPolicy::Rr => self.rr.has_eligible_for_cpu(&self.tasks, cpu_id),
        }
    }

    /// 按“RT/PIP 优先带 -> 当前活跃常规策略 -> None (回退本核 idle)”为 `cpu_id` 挑选下一个运行任务。
    fn pick_next_for_cpu_locked(&mut self, cpu_id: usize) -> Option<Tid> {
        if let Some(rt_tid) = self.pick_rt_next_for_cpu_locked(cpu_id) {
            return Some(rt_tid);
        }
        match self.policy {
            SchedPolicy::Eevdf => {
                let (buf, len) = self.running_fair_tids();
                self.eevdf
                    .pick_next_for_cpu(&self.tasks, cpu_id, &buf[..len])
            }
            SchedPolicy::Mlfq => self.mlfq.pick_next_for_cpu(&self.tasks, cpu_id),
            SchedPolicy::Rr => self.rr.pick_next_for_cpu(&self.tasks, cpu_id),
        }
    }

    /// 为刚入队的任务 `tid` 选择一个需要经 `IPI_RESCHED` 唤醒的远端 CPU（优先挑空闲且亲和的在线核），
    /// 并置位目标核 `need_resched` 及输出位图 `kick_mask`（由调用方在释放 `SCHED` 锁后发送 IPI）。
    fn mark_kick_target_locked(&mut self, self_cpu: usize, tid: Tid, kick_mask: &mut u16) {
        if smp::online_cpu_count() <= 1 || !apic::is_enabled() {
            return;
        }
        let Some(task) = self.tasks.get(&tid) else {
            return;
        };
        if task.is_idle || task.state != TaskState::Ready {
            return;
        }
        let mask = task.cpu_mask;
        let is_rt = task.is_rt_band();
        let prio = task.effective_prio;
        let max_cpus = smp::total_cpu_count().min(MAX_CPUS);
        if max_cpus <= 1 {
            return;
        }

        // 第一优先：轮询寻找一个当前处于 idle 且亲和的远端就绪核（尚未在本批 kick_mask 中）
        let start = self.kick_rr_cursor % max_cpus;
        for step in 0..max_cpus {
            let c = (start + step) % max_cpus;
            if c == self_cpu || !self.cpu_sched_ready[c] {
                continue;
            }
            let bit = 1u16 << c;
            if (mask & bit) == 0 || (*kick_mask & bit) != 0 {
                continue;
            }
            if self.current_per_cpu[c] == self.idle_per_cpu[c] {
                if let Some(pcpu) = percpu::get(c) {
                    pcpu.need_resched.store(true, Ordering::Release);
                    *kick_mask |= bit;
                    self.kick_rr_cursor = (c + 1) % max_cpus;
                    return;
                }
            }
        }

        // 第二优先：若任务不允许在本核运行（如钉扎到他核），或属于高优 RT 任务可抢占他核低优任务，唤醒目标核
        let allowed_on_self = self_cpu < 16 && (mask & (1u16 << self_cpu)) != 0;
        if !allowed_on_self || is_rt {
            for step in 0..max_cpus {
                let c = (start + step) % max_cpus;
                if c == self_cpu || !self.cpu_sched_ready[c] {
                    continue;
                }
                let bit = 1u16 << c;
                if (mask & bit) == 0 {
                    continue;
                }
                let other_tid = self.current_per_cpu[c];
                let other_prio = self.tasks.get(&other_tid).map_or(0, |t| t.effective_prio);
                if !allowed_on_self || prio > other_prio {
                    if let Some(pcpu) = percpu::get(c) {
                        pcpu.need_resched.store(true, Ordering::Release);
                        *kick_mask |= bit;
                        self.kick_rr_cursor = (c + 1) % max_cpus;
                        return;
                    }
                }
            }
        }
    }

    /// 按精确 [`WakeTarget`] 唤醒目标任务（仅当任务状态严格匹配目标同步对象/休眠态时才唤醒），
    /// 并自动标记需要通过 `IPI_RESCHED` 唤醒的远端空闲核。
    fn wake_task_for_reason_locked(
        &mut self,
        self_cpu: usize,
        tid: Tid,
        target: WakeTarget,
        kick_mask: &mut u16,
    ) -> bool {
        if self.is_idle_tid(tid) {
            return false;
        }
        let matches = match self.tasks.get(&tid).map(|t| t.state) {
            Some(TaskState::Sleeping { .. }) => matches!(target, WakeTarget::Sleeping),
            Some(TaskState::Blocked(r)) => matches!(target, WakeTarget::Blocked(exp) if exp == r),
            _ => false,
        };
        if !matches {
            return false;
        }
        self.transition_to_ready_locked(self_cpu, tid, kick_mask)
    }

    /// 内部状态迁移：将非运行任务转为 `Ready`、按当前策略恢复 EEVDF lag/时间片、入队记录 `Wake` 并标记跨核 IPI。
    fn transition_to_ready_locked(
        &mut self,
        self_cpu: usize,
        tid: Tid,
        kick_mask: &mut u16,
    ) -> bool {
        if self.is_idle_tid(tid) {
            return false;
        }
        let avg_v = self.update_avg_vruntime_locked();
        let policy = self.policy;
        let (needs_fair_pip_boost, is_rt_band) = {
            let Some(task) = self.tasks.get_mut(&tid) else {
                return false;
            };
            if !matches!(task.state, TaskState::Blocked(_) | TaskState::Sleeping { .. }) {
                return false;
            }
            task.state = TaskState::Ready;
            match policy {
                SchedPolicy::Eevdf => {
                    if !task.is_rt_band() {
                        eevdf::place_entity(task, avg_v);
                    }
                }
                SchedPolicy::Mlfq => {
                    task.quantum_remaining = MlfqRunQueue::quantum_for_level(task.mlfq_level);
                }
                SchedPolicy::Rr => {
                    task.quantum_remaining = RR_QUANTUM_TICKS;
                }
            }
            (task.effective_prio > task.base_prio, task.is_rt_band())
        };
        // 在 place_entity 之后应用公平带 PIP 提升，防止唤醒时旧负 vlag 覆盖正在生效的 PIP 提升
        if !is_rt_band && needs_fair_pip_boost {
            self.sync_pip_fair_boost_locked(tid);
        }
        self.enqueue_ready_locked(tid);
        self.mark_kick_target_locked(self_cpu, tid, kick_mask);
        trace::record(self.current_tid_on(self_cpu), tid, self.policy, SchedReason::Wake);
        true
    }

    /// 当任务经 PIP 从 RT 优先带降回公平带时，将其冻结的 EEVDF `vruntime`/`eligible_time` 重锚定至当前 `avg_v`，
    /// 防止其在 RT 带运行期间落后于公平虚拟时钟而在降回公平带后长期垄断 CPU。
    fn reanchor_from_rt_to_fair_locked(&mut self, tid: Tid) {
        let avg_v = self.update_avg_vruntime_locked();
        let Some(t) = self.tasks.get_mut(&tid) else {
            return;
        };
        if t.is_rt_band() {
            return;
        }
        t.vruntime = avg_v;
        t.eligible_time = avg_v;
        t.vlag = 0;
        t.vtime_rem = 0;
        t.weight = t.base_weight;
        t.vdeadline = avg_v.saturating_add(calc_vslice(t.slice_ticks, t.weight));
    }

    /// 同步公平带任务的 PIP 临时 EEVDF 权重/截止时间与 MLFQ 队列级别（提升与解锁恢复对称生效）。
    fn sync_pip_fair_boost_locked(&mut self, tid: Tid) {
        let avg_v = self.update_avg_vruntime_locked();
        let Some(t) = self.tasks.get_mut(&tid) else {
            return;
        };
        if t.is_rt_band() {
            return;
        }
        if t.effective_prio > t.base_prio {
            let donor_weight = if t.effective_prio >= PRIO_COORDINATOR {
                weight_for_nice(AgentRole::Coordinator.nice())
            } else {
                weight_for_nice(AgentRole::Worker.nice())
            };
            let new_weight = t.base_weight.max(donor_weight);
            if t.weight != new_weight {
                t.weight = new_weight;
                t.vtime_rem = 0;
            }
            // 同步钳制 vruntime 与 eligible_time 至 <= avg_v，避免低权重任务（如 IdleGc）高 vruntime 污染 avg_v 并在 1 tick 后失格饥饿
            t.vruntime = t.vruntime.min(avg_v);
            t.eligible_time = t.vruntime;
            let boost_slice = t.slice_ticks.min(AgentRole::Coordinator.slice_ticks());
            t.vdeadline = t.eligible_time.saturating_add(calc_vslice(boost_slice, t.weight));
            if t.mlfq_level > 0 {
                if t.saved_mlfq_level.is_none() {
                    t.saved_mlfq_level = Some(t.mlfq_level);
                }
                t.mlfq_level = 0;
                t.quantum_remaining = MlfqRunQueue::quantum_for_level(0);
            }
        } else {
            if t.weight != t.base_weight {
                t.weight = t.base_weight;
                t.vtime_rem = 0;
            }
            t.vdeadline = t
                .eligible_time
                .saturating_add(calc_vslice(t.slice_ticks, t.weight));
            if let Some(saved_lvl) = t.saved_mlfq_level.take() {
                let restored = if t.agent_role == AgentRole::IdleGc {
                    3
                } else {
                    saved_lvl.min(3)
                };
                t.mlfq_level = restored;
                t.quantum_remaining = MlfqRunQueue::quantum_for_level(restored);
            } else if t.agent_role == AgentRole::IdleGc {
                t.mlfq_level = 3;
                t.quantum_remaining = MlfqRunQueue::quantum_for_level(3);
            }
        }
    }

    /// 若 `tid` 处于就绪态，在改变其 `effective_prio` 后将其重排至正确的优先带队列。
    fn reposition_if_ready_locked(&mut self, tid: Tid) {
        let is_ready = self
            .tasks
            .get(&tid)
            .is_some_and(|t| t.state == TaskState::Ready);
        if is_ready {
            let _ = self.remove_from_ready_locked(tid);
            self.enqueue_ready_locked(tid);
        }
    }

    /// 判断当前核 `cpu_id` 是否有更高优先级且亲和的 RT 任务需要立即抢占。
    fn should_preempt_for_rt_on_cpu(&self, cpu_id: usize) -> bool {
        let cur_tid = self.current_tid_on(cpu_id);
        let idle_tid = self.idle_tid_on(cpu_id);
        let highest_rt = self.highest_rt_ready_prio_for_cpu(cpu_id);
        if highest_rt < PRIO_RT_LOW {
            return false;
        }
        if cur_tid == idle_tid {
            return true;
        }
        let cur_prio = self.tasks.get(&cur_tid).map_or(0, |t| t.effective_prio);
        highest_rt > cur_prio
    }

    /// 策略感知的同步/外设唤醒抢占判定（针对指定核 `cpu_id`，统一覆盖 `RT` / `MLFQ` / `EEVDF`）：
    fn should_preempt_for_wakeup_on_cpu(&mut self, cpu_id: usize, woken_tid: Option<Tid>) -> bool {
        if self.should_preempt_for_rt_on_cpu(cpu_id) {
            return true;
        }
        let cur_tid = self.current_tid_on(cpu_id);
        let idle_tid = self.idle_tid_on(cpu_id);
        let Some(wtid) = woken_tid else {
            return false;
        };
        if wtid == cur_tid {
            return false;
        }
        let (w_rt, w_ready, w_can_run, w_level, w_ve, w_vd) = match self.tasks.get(&wtid) {
            Some(t) => (
                t.is_rt_band(),
                t.state == TaskState::Ready,
                t.can_run_on_cpu(cpu_id),
                t.mlfq_level,
                t.eligible_time,
                t.vdeadline,
            ),
            None => return false,
        };
        if !w_ready || !w_can_run {
            return false;
        }
        if cur_tid == idle_tid {
            return true;
        }
        if w_rt {
            return false;
        }
        let (cur_rt, cur_level, cur_ve, cur_vd) = match self.tasks.get(&cur_tid) {
            Some(t) => (t.is_rt_band(), t.mlfq_level, t.eligible_time, t.vdeadline),
            None => return false,
        };
        if cur_rt {
            return false;
        }
        match self.policy {
            SchedPolicy::Mlfq => w_level < cur_level,
            SchedPolicy::Eevdf => {
                let avg_v = self.update_avg_vruntime_locked();
                let cur_ineligible = cur_ve > avg_v;
                w_ve <= avg_v && (cur_ineligible || w_vd < cur_vd)
            }
            SchedPolicy::Rr => false,
        }
    }
}

/// 调度器运行时汇总统计（供 `sched status` 与顶部状态栏使用）。
#[derive(Clone, Copy, Debug)]
pub struct SchedStatus {
    pub policy: SchedPolicy,
    pub current_tid: Tid,
    pub total_tasks: usize,
    pub runnable_normal: usize,
    pub runnable_rt: usize,
    pub sleeping: usize,
    pub total_switches: u64,
    pub avg_vruntime: u64,
    pub pip_enabled: bool,
    pub trace: TraceStats,
}

/// 每 CPU 实时多核调度遥测快照（供 F3 HUD 与 `smp` 命令只读展示）。
#[derive(Clone, Copy, Debug)]
pub struct CpuSchedSnapshot {
    pub cpu_id: u32,
    pub lapic_id: u32,
    pub online: bool,
    pub running_tid: Tid,
    name_buf: [u8; 24],
    name_len: usize,
    pub running_is_idle: bool,
    pub busy_ticks: u64,
    pub idle_ticks: u64,
    pub switches: u64,
    pub lapic_ticks: u64,
    pub ipi_tlb: u64,
    pub ipi_resched: u64,
}

impl CpuSchedSnapshot {
    #[inline]
    pub fn running_name(&self) -> &str {
        core::str::from_utf8(&self.name_buf[..self.name_len]).unwrap_or("?")
    }

    #[inline]
    pub fn util_pct(&self) -> u64 {
        let total = self.busy_ticks.saturating_add(self.idle_ticks);
        if total == 0 {
            if !self.running_is_idle && self.online {
                100
            } else {
                0
            }
        } else {
            (self.busy_ticks.saturating_mul(100)) / total
        }
    }
}

/// RAII 单核亲和性钉扎守卫：构造时将当前任务钉扎至目标 CPU，离开作用域自动恢复原 `cpu_mask`。
pub struct CpuPinGuard {
    prev_mask: u16,
}

impl CpuPinGuard {
    pub fn pin_to_cpu(cpu_id: usize) -> Self {
        let prev_mask = pin_current_to_cpu(cpu_id);
        Self { prev_mask }
    }
}

impl Drop for CpuPinGuard {
    fn drop(&mut self) {
        let _ = set_current_cpu_mask(self.prev_mask);
    }
}

static SCHED: IrqSpinLock<Scheduler> = IrqSpinLock::new(Scheduler::new());
static SCHED_ACTIVE: AtomicBool = AtomicBool::new(false);
/// 所有当前就绪非空闲任务允许运行的 CPU 位图并集（每核 idle 循环零锁精确检测，防钉扎任务引起他核空转）。
static RUNNABLE_CPU_MASK: AtomicU16 = AtomicU16::new(0);
static ACTIVE_TASK_COUNT: AtomicUsize = AtomicUsize::new(0);
static TOTAL_SWITCHES: AtomicU64 = AtomicU64::new(0);
static ACTIVE_POLICY_CODE: AtomicU8 = AtomicU8::new(0);
/// `reap_queue` 中等待安全回收的已退出纯内核任务栈计数（零锁快路径判定）。
static REAP_PENDING: AtomicUsize = AtomicUsize::new(0);
/// `user_reap_queue` 中等待在任务上下文回收的已退出用户进程计数（绝不在 IRQ0 回收）。
static USER_REAP_PENDING: AtomicUsize = AtomicUsize::new(0);
/// 当前正在其他 CPU 上执行 `stack.free()` / `drop(Task)` 的飞行回收计数（确保 `reap_exited()` 返回时全核零在途回收）。
static REAP_IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);
/// 已进入多核调度器服务循环的在线 CPU 总数（用于 BSP 启动期与 AP 同步就绪屏障）。
static SCHED_ONLINE_CPUS: AtomicUsize = AtomicUsize::new(0);
/// 当前正在阻塞等待键盘输入的 Shell TID（`NO_TID_SENTINEL` 表示无等待者，受 `SCHED` 锁同步）。
static INPUT_WAITER_TID: AtomicU32 = AtomicU32::new(NO_TID_SENTINEL);

#[inline]
const fn policy_to_u8(p: SchedPolicy) -> u8 {
    match p {
        SchedPolicy::Eevdf => 0,
        SchedPolicy::Mlfq => 1,
        SchedPolicy::Rr => 2,
    }
}

#[inline]
const fn u8_to_policy(v: u8) -> SchedPolicy {
    match v {
        1 => SchedPolicy::Mlfq,
        2 => SchedPolicy::Rr,
        _ => SchedPolicy::Eevdf,
    }
}

/// 在释放 `SCHED` 锁后，按 CPU 位图向目标远端在线核发送单播 `IPI_RESCHED (0xF1)`（零锁无死锁）。
#[inline]
fn send_resched_ipis(kick_mask: u16) {
    if kick_mask == 0 || !apic::is_enabled() {
        return;
    }
    let mut m = kick_mask;
    while m != 0 {
        let c = m.trailing_zeros() as usize;
        m &= m - 1;
        if let Some(pcpu) = percpu::get(c)
            && pcpu.online.load(Ordering::Acquire)
        {
            apic::send_ipi(pcpu.lapic_id, idt::VEC_IPI_RESCHED);
        }
    }
}

/// 无锁读取调度器是否已启动进入多任务态。
#[inline]
pub fn is_active() -> bool {
    SCHED_ACTIVE.load(Ordering::Acquire)
}

/// 无锁读取当前活跃调度策略（供状态栏零锁开销显示）。
#[inline]
pub fn current_policy() -> SchedPolicy {
    u8_to_policy(ACTIVE_POLICY_CODE.load(Ordering::Acquire))
}

/// 无锁读取当前活跃任务总数（供状态栏显示）。
#[inline]
pub fn active_task_count() -> usize {
    ACTIVE_TASK_COUNT.load(Ordering::Acquire)
}

/// 无锁读取累计上下文切换次数。
#[inline]
pub fn total_switches() -> u64 {
    TOTAL_SWITCHES.load(Ordering::Acquire)
}

/// 无锁读取当前 CPU 是否存在因嵌套自旋锁被延迟的重调度请求。
#[inline]
#[allow(dead_code)]
pub fn is_resched_needed() -> bool {
    percpu::current().need_resched.load(Ordering::Acquire)
}

/// 若当前 CPU 存在被延迟的重调度请求且当前处于无锁安全上下文，立即执行一次调度切换。
#[allow(dead_code)]
pub fn resched_if_needed() {
    if !is_active() {
        return;
    }
    if spinlock::irq_disable_depth() == 0
        && arch::are_interrupts_enabled()
        && percpu::current()
            .need_resched
            .swap(false, Ordering::AcqRel)
    {
        yield_now();
    }
}

/// 无锁检查是否存在允许在当前 CPU 运行的非空闲就绪任务（供每核 `idle` 任务在 `cli` 保护下安全检测）。
#[inline]
fn has_runnable_for_current_cpu() -> bool {
    let cpu_id = percpu::current_cpu_id();
    cpu_id < 16 && (RUNNABLE_CPU_MASK.load(Ordering::Acquire) & (1u16 << cpu_id)) != 0
}

/// 切入任务侧必须执行的 SMP 安全两阶段 `finish_task_switch` 提交逻辑（此时 `SCHED` 仍持锁、已完全离开前任栈）：
/// - 将前任任务从 `Switching` 原子收口为 `Ready`（入就绪队列并标记待唤醒空闲核）或 `Exited`（移交回收队列）；
/// - 返回需要在 `SCHED.unlock_raw()` 之后发送 `IPI_RESCHED` 的目标 CPU 位图。
fn finish_task_switch_locked(sched: &mut Scheduler, cpu_id: usize) -> u16 {
    let mut kick_mask = sched.pending_kick_mask;
    sched.pending_kick_mask = 0;

    let pcpu = percpu::current();
    let prev_tid = pcpu.pending_prev_tid.swap(NO_TID_SENTINEL, Ordering::AcqRel);
    let action = pcpu.pending_prev_action.swap(PREV_ACT_NONE, Ordering::AcqRel);

    if prev_tid != NO_TID_SENTINEL {
        match action {
            PREV_ACT_REQUEUE_READY => {
                if let Some(prev_task) = sched.tasks.get_mut(&prev_tid)
                    && prev_task.state == TaskState::Switching
                {
                    prev_task.state = TaskState::Ready;
                    sched.enqueue_ready_locked(prev_tid);
                    sched.mark_kick_target_locked(cpu_id, prev_tid, &mut kick_mask);
                }
            }
            PREV_ACT_MARK_EXITED => {
                if let Some(mut boxed_task) = sched.tasks.remove(&prev_tid) {
                    boxed_task.state = TaskState::Exited;
                    if let Some(stack) = boxed_task.stack.take() {
                        if boxed_task.user_proc.is_some() {
                            sched.user_reap_queue.push((stack, boxed_task));
                        } else {
                            sched.reap_queue.push((stack, boxed_task));
                        }
                    }
                }
            }
            PREV_ACT_MARK_IDLE_READY => {
                if let Some(idle_task) = sched.tasks.get_mut(&prev_tid) {
                    idle_task.state = TaskState::Ready;
                }
            }
            _ => {}
        }
    }
    sched.sync_atomic_counters();
    kick_mask
}

/// 新任务首次被调度器切入时的统一汇编目标入口（覆盖全部内核任务与 Ring 3 用户任务）。
///
/// 约定：进入时由前序任务经 `switch_context` / `enter_first_task` 交接持有 `SCHED` 锁
/// （`IF == 0`、`IRQ_DISABLE_DEPTH == 1`）；本入口负责完成两阶段 `finish_task_switch`、
/// 将本任务恢复状态设为开中断（`true`）、释放 `SCHED` 锁并在锁外派发 `IPI_RESCHED`：
/// - 若为 Ring 3 用户任务：直接 `.take()` TCB 内联的 `initial_user_frame` 并跳转至 `return_to_usermode_iretq`（零堆闭包泄露）；
/// - 若为内核任务：执行任务闭包并在返回后调用 [`exit_current`]。
extern "C" fn task_entry_trampoline() -> ! {
    let (entry_fn, user_frame, kick_mask) = unsafe {
        let sched = &mut *SCHED.data_ptr_held();
        let cpu_id = percpu::current_cpu_id();
        let kick = finish_task_switch_locked(sched, cpu_id);
        let cur_tid = sched.current_tid_on(cpu_id);
        let pair = match sched.tasks.get_mut(&cur_tid) {
            Some(t) => (t.entry.take(), t.initial_user_frame.take()),
            None => (None, None),
        };
        spinlock::set_outermost_irq_enabled(true);
        SCHED.unlock_raw();
        (pair.0, pair.1, kick)
    };

    send_resched_ipis(kick_mask);
    reap_idle_nonblocking();

    if let Some(frame) = user_frame {
        // SAFETY: `frame` 已从 TCB 内联 `.take()` 到当前受保护内核栈，无任何遗弃堆闭包；
        // `return_to_usermode_iretq` 将先执行统一 `sanitize_user_frame` 校验再 `swapgs` + `iretq`。
        unsafe {
            arch::syscall::return_to_usermode_iretq(&frame);
        }
    }

    if let Some(f) = entry_fn {
        f();
    }

    exit_current();
}

/// 核心 SMP 安全两阶段调度切换例程：必须在已通过 `SCHED.lock_raw()` 持锁且 `IRQ_DISABLE_DEPTH == 1` 时调用。
///
/// 关键零栈损坏保证：
/// - 切出任务 `prev` 在 `switch_context` 离开其栈之前**绝不**暴露于任何就绪队列或回收队列，
///   而是先置为 `TaskState::Switching` 并记录至本核 `PerCpu.pending_prev_*`；
/// - 切入任务落地新栈后（无论经 `switch_locked` 返回还是首次进入 `task_entry_trampoline`）
///   立即在持 `SCHED` 锁状态下经 [`finish_task_switch_locked`] 完成 `prev` 的入队或回收，随后释放锁并发送跨核 IPI。
unsafe fn switch_locked(
    sched_ptr: *mut Scheduler,
    reason: SchedReason,
    requeue_current: bool,
    exiting: bool,
    extra_kick_mask: u16,
) {
    let saved_irq = spinlock::read_outermost_irq_enabled();
    assert_eq!(
        spinlock::irq_disable_depth(),
        1,
        "schedule() must not be called while holding another IrqSpinLock"
    );

    let cpu_id = percpu::current_cpu_id();
    let sched = unsafe { &mut *sched_ptr };
    let prev_tid = sched.current_tid_on(cpu_id);
    let idle_tid = sched.idle_tid_on(cpu_id);

    let (next_tid, prev_action) = if requeue_current && prev_tid != idle_tid {
        // 在持 SCHED 锁期间（他核完全不可见）精确比较 prev 与本核就绪队列，随后立即移除 prev 杜绝切换前暴露
        let prev_can_run_here = sched
            .tasks
            .get(&prev_tid)
            .is_some_and(|t| t.state == TaskState::Running && t.can_run_on_cpu(cpu_id));
        if prev_can_run_here {
            if let Some(prev_task) = sched.tasks.get_mut(&prev_tid) {
                prev_task.state = TaskState::Ready;
            }
            sched.enqueue_ready_locked(prev_tid);
        }

        let picked = sched.pick_next_for_cpu_locked(cpu_id);
        if picked == Some(prev_tid) {
            if let Some(cur) = sched.tasks.get_mut(&prev_tid) {
                cur.state = TaskState::Running;
            }
            let kick = sched.pending_kick_mask | extra_kick_mask;
            sched.pending_kick_mask = 0;
            sched.sync_atomic_counters();
            unsafe {
                SCHED.unlock_raw();
            }
            send_resched_ipis(kick);
            return;
        }

        if prev_can_run_here {
            let _ = sched.remove_from_ready_locked(prev_tid);
        }
        if let Some(prev_task) = sched.tasks.get_mut(&prev_tid) {
            prev_task.state = TaskState::Switching;
        }
        (picked.unwrap_or(idle_tid), PREV_ACT_REQUEUE_READY)
    } else if prev_tid == idle_tid {
        let picked = sched.pick_next_for_cpu_locked(cpu_id).unwrap_or(idle_tid);
        if picked == prev_tid {
            if let Some(cur) = sched.tasks.get_mut(&prev_tid) {
                cur.state = TaskState::Running;
            }
            let kick = sched.pending_kick_mask | extra_kick_mask;
            sched.pending_kick_mask = 0;
            sched.sync_atomic_counters();
            unsafe {
                SCHED.unlock_raw();
            }
            send_resched_ipis(kick);
            return;
        }
        if let Some(idle_task) = sched.tasks.get_mut(&prev_tid) {
            idle_task.state = TaskState::Switching;
        }
        (picked, PREV_ACT_MARK_IDLE_READY)
    } else {
        let picked = sched.pick_next_for_cpu_locked(cpu_id).unwrap_or(idle_tid);
        debug_assert_ne!(picked, prev_tid, "blocking/exiting task cannot be re-picked");
        let act = if exiting {
            if let Some(prev_task) = sched.tasks.get_mut(&prev_tid) {
                prev_task.state = TaskState::Switching;
            }
            PREV_ACT_MARK_EXITED
        } else {
            PREV_ACT_NONE
        };
        (picked, act)
    };

    let policy = sched.policy;
    let (prev_pml4, prev_pcid) = sched
        .tasks
        .get(&prev_tid)
        .map_or((vmm::kernel_pml4_phys(), 0u16), |t| (t.pml4_phys, t.pcid));

    sched.current_per_cpu[cpu_id] = next_tid;
    sched.total_switches = sched.total_switches.saturating_add(1);
    sched.pending_kick_mask |= extra_kick_mask;

    let (next_stack_top, next_pml4, next_pcid, next_user_ptr) = {
        let next_task = sched
            .tasks
            .get_mut(&next_tid)
            .expect("next task missing during switch");
        next_task.state = TaskState::Running;
        next_task.last_cpu = cpu_id as u8;
        next_task.switches = next_task.switches.saturating_add(1);
        let stack_top = next_task.kernel_stack_top();
        assert!(stack_top != 0, "next task missing kernel stack top");
        let user_ptr = next_task
            .user_proc
            .as_ref()
            .map_or(0usize, |arc| Arc::as_ptr(arc) as usize);
        (stack_top, next_task.pml4_phys, next_task.pcid, user_ptr)
    };
    sched.sync_atomic_counters();

    trace::record_switch(prev_tid, next_tid, policy, reason);

    // 登记本核两阶段切换挂起清理项（将在切入栈后的 finish_task_switch_locked 中原子提交）
    let pcpu = percpu::current();
    pcpu.pending_prev_tid.store(prev_tid, Ordering::Release);
    pcpu.pending_prev_action
        .store(prev_action, Ordering::Release);
    pcpu.switches.fetch_add(1, Ordering::Relaxed);

    // 无锁同步本核 CR3 (PML4 + PCID)、TSS.RSP0、SYSCALL 内核栈暂存区及每 CPU 当前任务/用户进程镜像
    if next_pml4 != prev_pml4 || next_pcid != prev_pcid {
        vmm::switch_cr3(next_pml4, next_pcid, true);
    }
    debug_assert!(
        arch::cpu::verify_fp_trap_hw(),
        "CR0/CR4 FP/SIMD trap policy must remain active across context switches"
    );
    pcpu.current_tid.store(next_tid, Ordering::Release);
    pcpu.current_user_proc_ptr
        .store(next_user_ptr, Ordering::Release);

    // SAFETY: `next_stack_top` 来自当前切入任务已映射的 4 KiB 对齐受保护内核栈顶，且当前处于关中断临界区。
    unsafe {
        arch::gdt::set_kernel_stack(next_stack_top);
        arch::syscall::set_kernel_stack(next_stack_top);
    }

    let prev_ctx: *mut CpuContext = &mut sched
        .tasks
        .get_mut(&prev_tid)
        .expect("prev task missing during switch")
        .ctx;
    let next_ctx: *const CpuContext = &sched
        .tasks
        .get(&next_tid)
        .expect("next task missing during switch")
        .ctx;

    // SAFETY: 两者均位于堆上 `Box<Task>` 固定地址且整个切换过程持锁关中断。
    unsafe {
        switch::switch_context(prev_ctx, next_ctx);
    }

    // --- 执行流已切换回本任务的栈（可能在不同的 CPU 上恢复，必须重新读取 current_cpu_id！） ---
    let kick_mask = unsafe {
        let sched_resumed = &mut *SCHED.data_ptr_held();
        let resumed_cpu = percpu::current_cpu_id();
        let kick = finish_task_switch_locked(sched_resumed, resumed_cpu);
        spinlock::set_outermost_irq_enabled(saved_irq);
        SCHED.unlock_raw();
        kick
    };

    send_resched_ipis(kick_mask);

    if saved_irq {
        reap_idle_nonblocking();
    }
}

/// 在持 `SCHED` 锁时依据入口嵌套深度执行立即抢占或安全延迟重调度（每核 `PerCpu.need_resched`）。
#[inline]
unsafe fn switch_or_defer_locked(
    sched_ptr: *mut Scheduler,
    entry_depth: usize,
    reason: SchedReason,
    extra_kick_mask: u16,
) {
    let pcpu = percpu::current();
    if entry_depth == 0 {
        pcpu.need_resched.store(false, Ordering::Release);
        unsafe {
            switch_locked(sched_ptr, reason, true, false, extra_kick_mask);
        }
    } else {
        pcpu.need_resched.store(true, Ordering::Release);
        let kick = unsafe {
            let sched = &mut *sched_ptr;
            let k = sched.pending_kick_mask | extra_kick_mask;
            sched.pending_kick_mask = 0;
            SCHED.unlock_raw();
            k
        };
        send_resched_ipis(kick);
    }
}

/// 每核专属空闲循环（BSP `idle` 与所有 AP `idle-1..N` 共用）：
/// 安全回收已退出栈、轮询跨核 TLB Shootdown 并以原子 `sti; hlt` 等待 `IPI_RESCHED` 或时钟中断。
fn idle_task_loop() {
    loop {
        reap_idle_nonblocking();

        arch::cli();
        smp::poll_pending_tlb_shootdown();
        let pcpu = percpu::current();
        if has_runnable_for_current_cpu() || pcpu.need_resched.load(Ordering::Acquire) {
            arch::sti();
            pcpu.need_resched.store(false, Ordering::Release);
            yield_now();
            continue;
        }
        // Intel SDM 规范：`sti` 后的紧邻指令处于中断阴影窗口内，故 `sti; hlt` 原子开中断并休眠，
        // 配对编译器屏障防止 LLVM 将上方 RUNNABLE_CPU_MASK / need_resched 读取重排至 `cli` 之前。
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
        unsafe {
            core::arch::asm!("sti; hlt", options(nostack));
        }
        core::sync::atomic::compiler_fence(Ordering::SeqCst);

        reap_idle_nonblocking();
        let pcpu_after = percpu::current();
        if has_runnable_for_current_cpu() || pcpu_after.need_resched.load(Ordering::Acquire) {
            pcpu_after.need_resched.store(false, Ordering::Release);
            yield_now();
        }
    }
}

/// BSP 启动多核调度后等待所有已上线 AP 核完成 `sched::init_ap(cpu_id)` 进入空闲调度循环。
fn wait_for_aps_sched_ready() {
    let target = smp::online_cpu_count();
    if target <= 1 {
        return;
    }
    if apic::is_enabled() {
        apic::send_ipi_all_excluding_self(idt::VEC_IPI_RESCHED);
    }
    let start_tick = pit::ticks();
    let mut spins: u64 = 0;
    while SCHED_ONLINE_CPUS.load(Ordering::Acquire) < target {
        if pit::ticks().saturating_sub(start_tick) >= 100 || spins >= 50_000_000 {
            break;
        }
        spins += 1;
        core::hint::spin_loop();
    }
}

/// AP 核在检测到 `sched::is_active() == true` 后调用：激活本核调度器就绪状态并永久进入每核空闲调度循环。
pub fn init_ap(cpu_id: usize) -> ! {
    assert!(cpu_id > 0 && cpu_id < MAX_CPUS, "sched::init_ap: invalid cpu_id");

    let (stack_top, guard_va) =
        smp::ap_stack_info(cpu_id).expect("sched::init_ap: AP guarded stack missing");

    let ap_idle_tid = {
        let mut sched = SCHED.lock();
        let existing = sched.idle_per_cpu[cpu_id];
        let idle_tid = if existing != IDLE_TID && sched.tasks.contains_key(&existing) {
            existing
        } else {
            let tid = sched
                .alloc_tid_locked()
                .expect("sched::init_ap: failed to allocate AP idle TID");
            let task = Box::new(Task::new_ap_idle(tid, cpu_id, stack_top, guard_va));
            sched.tasks.insert(tid, task);
            sched.idle_per_cpu[cpu_id] = tid;
            sched.current_per_cpu[cpu_id] = tid;
            tid
        };
        sched.cpu_sched_ready[cpu_id] = true;
        sched.sync_atomic_counters();
        idle_tid
    };

    let pcpu = percpu::current();
    pcpu.idle_tid.store(ap_idle_tid, Ordering::Release);
    pcpu.current_tid.store(ap_idle_tid, Ordering::Release);
    pcpu.current_user_proc_ptr.store(0, Ordering::Release);
    pcpu.need_resched.store(false, Ordering::Release);
    pcpu.sched_ready.store(true, Ordering::Release);
    SCHED_ONLINE_CPUS.fetch_add(1, Ordering::AcqRel);

    idle_task_loop();
    unreachable!("AP idle loop must never exit");
}

/// 初始化 M2/M10b 多核抢占式调度器：创建 BSP `idle`(TID 0)、`init`(TID 1) 及全部已上线 AP 专属 `idle-N` 任务并切入执行。
///
/// 永不返回；`init_entry` 将在 TID 1 的 16 KiB 受保护内核栈上以开中断状态运行。
pub fn start_multitasking<F>(init_name: &str, init_entry: F) -> !
where
    F: FnOnce() + Send + 'static,
{
    let idle_stack = GuardedStack::alloc().expect("sched: failed to allocate idle guarded stack");
    let init_stack = GuardedStack::alloc().expect("sched: failed to allocate init guarded stack");
    let init_stack_top = init_stack.stack_top_va().as_u64();
    let tramp = task_entry_trampoline as *const () as usize as u64;

    let idle_cfg = SpawnConfig {
        base_prio: PRIO_IDLE,
        nice: 19,
        slice_ticks: 1,
    };
    let init_cfg = SpawnConfig::default();
    let init_weight = weight_for_nice(init_cfg.nice);
    let init_vslice = calc_vslice(init_cfg.slice_ticks, init_weight);

    // SAFETY: `idle_stack` 与 `init_stack` 均为刚映射完毕的独占受保护栈，`tramp` 为合法内核入口。
    let mut idle_task = Box::new(unsafe {
        Task::new(
            IDLE_TID,
            "idle",
            idle_cfg,
            weight_for_nice(19),
            0,
            calc_vslice(1, weight_for_nice(19)),
            1,
            idle_stack,
            tramp,
            Box::new(idle_task_loop),
        )
    });
    idle_task.is_idle = true;
    idle_task.cpu_mask = 1u16 << 0;
    idle_task.last_cpu = 0;

    let init_wrapper = move || {
        wait_for_aps_sched_ready();
        init_entry();
    };

    let mut init_task = Box::new(unsafe {
        Task::new(
            INIT_TID,
            init_name,
            init_cfg,
            init_weight,
            0,
            init_vslice,
            MlfqRunQueue::quantum_for_level(0),
            init_stack,
            tramp,
            Box::new(init_wrapper),
        )
    });
    init_task.state = TaskState::Running;
    init_task.switches = 1;
    init_task.last_cpu = 0;

    // 在获取 SCHED 锁前为所有已上线 AP 核预先构建专属 idle-N 控制块（杜绝持锁分配或自检期间晚到分配）
    let total_cpus = smp::total_cpu_count().min(MAX_CPUS);
    let mut prebuilt_ap_idles: Vec<(usize, u64, u64, RawTaskSlot)> = Vec::new();
    for c in 1..total_cpus {
        if let Some(pcpu) = percpu::get(c)
            && pcpu.online.load(Ordering::Acquire)
            && let Some((stack_top, guard_va)) = smp::ap_stack_info(c)
            && let Ok(slot) = RawTaskSlot::alloc()
        {
            prebuilt_ap_idles.push((c, stack_top, guard_va, slot));
        }
    }

    let next_ctx: *const CpuContext = unsafe {
        let sched_ptr = SCHED.lock_raw();
        let sched = &mut *sched_ptr;
        sched.initialized = true;
        sched.policy = SchedPolicy::Eevdf;
        sched.current_per_cpu = [IDLE_TID; MAX_CPUS];
        sched.idle_per_cpu = [IDLE_TID; MAX_CPUS];
        sched.cpu_sched_ready = [false; MAX_CPUS];
        sched.current_per_cpu[0] = INIT_TID;
        sched.idle_per_cpu[0] = IDLE_TID;
        sched.cpu_sched_ready[0] = true;
        sched.next_tid = MIN_DYNAMIC_TID;
        // 按完整 MAX_TASKS (256) 上界预分配全部调度表与队列，确保运行期 IRQ 唤醒/重入队/MLFQ Boost 零堆扩容
        sched.tasks.reserve(MAX_TASKS);
        sched.rt_queue.reserve(MAX_TASKS);
        sched.eevdf.reserve(MAX_TASKS);
        sched.mlfq.reserve(MAX_TASKS);
        sched.rr.reserve(MAX_TASKS);
        sched.sleepers.reserve(MAX_TASKS);
        sched.reap_queue.reserve(MAX_TASKS);
        sched.user_reap_queue.reserve(MAX_TASKS);

        sched.tasks.insert(IDLE_TID, idle_task);
        sched.tasks.insert(INIT_TID, init_task);

        for (c, stack_top, guard_va, slot) in prebuilt_ap_idles {
            if let Some(ap_tid) = sched.alloc_tid_locked() {
                let ap_task = slot.into_box(Task::new_ap_idle(ap_tid, c, stack_top, guard_va));
                sched.tasks.insert(ap_tid, ap_task);
                sched.idle_per_cpu[c] = ap_tid;
                sched.current_per_cpu[c] = ap_tid;
                if let Some(pcpu) = percpu::get(c) {
                    pcpu.idle_tid.store(ap_tid, Ordering::Release);
                    pcpu.current_tid.store(ap_tid, Ordering::Release);
                }
            }
        }

        sched.sync_atomic_counters();

        // 首次进入任务前设置 BSP PerCpu、TSS.RSP0 与 SYSCALL 栈顶
        let bsp = percpu::current();
        bsp.idle_tid.store(IDLE_TID, Ordering::Release);
        bsp.current_tid.store(INIT_TID, Ordering::Release);
        bsp.current_user_proc_ptr.store(0, Ordering::Release);
        bsp.sched_ready.store(true, Ordering::Release);
        SCHED_ONLINE_CPUS.store(1, Ordering::Release);
        SCHED_ACTIVE.store(true, Ordering::Release);

        arch::gdt::set_kernel_stack(init_stack_top);
        arch::syscall::set_kernel_stack(init_stack_top);

        &sched.tasks.get(&INIT_TID).expect("init task missing").ctx as *const CpuContext
    };

    // SAFETY: 当前持有 `SCHED` 锁（IF=0, depth=1），`task_entry_trampoline` 将对称完成 `finish_task_switch` 与解锁。
    unsafe {
        switch::enter_first_task(next_ctx);
    }
}

/// 派生新的内核任务（默认 `PRIO_NORMAL`、`nice = 0`、`slice = 4 ticks`、`cpu_mask = u16::MAX`）。
pub fn spawn<F>(name: &str, entry: F) -> Result<Tid, VmmError>
where
    F: FnOnce() + Send + 'static,
{
    spawn_with_config_on_cpu(name, SpawnConfig::default(), u16::MAX, entry)
}

/// 派生钉扎到指定逻辑 CPU 的内核任务（`cpu_mask = 1 << cpu_id`）。
#[allow(dead_code)]
pub fn spawn_on_cpu<F>(name: &str, cpu_id: usize, entry: F) -> Result<Tid, VmmError>
where
    F: FnOnce() + Send + 'static,
{
    let mask = if cpu_id < 16 { 1u16 << cpu_id } else { u16::MAX };
    spawn_with_config_on_cpu(name, SpawnConfig::default(), mask, entry)
}

/// 可失败堆装箱：直接通过全局 `alloc` 申请内存并在 OOM 时返回 `Err(VmmError::OutOfMemory)`，
/// 绝不触发不可恢复的 `alloc_error_handler` 内核 Panic。
fn try_box<T>(val: T) -> Result<Box<T>, VmmError> {
    let layout = alloc::alloc::Layout::new::<T>();
    if layout.size() == 0 {
        return Ok(Box::new(val));
    }
    // SAFETY: `layout.size() > 0`；空指针时立即返回 `OutOfMemory`；成功时写入完整值并转交 `Box::from_raw`。
    let raw = unsafe { alloc::alloc::alloc(layout) } as *mut T;
    if raw.is_null() {
        return Err(VmmError::OutOfMemory);
    }
    unsafe {
        raw.write(val);
        Ok(Box::from_raw(raw))
    }
}

/// 预分配的 `Task` 堆槽位（RAII 守卫：在任何提前错误返回路径自动释放堆块，杜绝泄露与锁内 OOM Panic）。
struct RawTaskSlot {
    ptr: core::ptr::NonNull<Task>,
}

impl RawTaskSlot {
    fn alloc() -> Result<Self, VmmError> {
        let layout = alloc::alloc::Layout::new::<Task>();
        // SAFETY: `Task` 为非零尺寸类型，`alloc` 失败返回空指针而不触发全局 OOM Panic。
        let raw = unsafe { alloc::alloc::alloc(layout) } as *mut Task;
        let ptr = core::ptr::NonNull::new(raw).ok_or(VmmError::OutOfMemory)?;
        Ok(Self { ptr })
    }

    fn into_box(self, task: Task) -> Box<Task> {
        let ptr = self.ptr.as_ptr();
        core::mem::forget(self);
        // SAFETY: `ptr` 按 `Layout::new::<Task>()` 由全局分配器分配且已取消 `RawTaskSlot::drop`。
        unsafe {
            ptr.write(task);
            Box::from_raw(ptr)
        }
    }
}

impl Drop for RawTaskSlot {
    fn drop(&mut self) {
        let layout = alloc::alloc::Layout::new::<Task>();
        // SAFETY: 仅在未调用 `into_box` 的回滚路径释放未初始化的 `Task` 内存槽。
        unsafe {
            alloc::alloc::dealloc(self.ptr.as_ptr() as *mut u8, layout);
        }
    }
}

/// 按显式优先级、nice 值与时间片派生新的内核任务（默认 `cpu_mask = u16::MAX` 允许跨全核调度）。
pub fn spawn_with_config<F>(name: &str, cfg: SpawnConfig, entry: F) -> Result<Tid, VmmError>
where
    F: FnOnce() + Send + 'static,
{
    spawn_with_config_on_cpu(name, cfg, u16::MAX, entry)
}

/// 按显式优先级、nice 值、时间片与 CPU 亲和性位图派生新的内核任务（含 20 KiB 受保护内核栈，全程可失败分配零 OOM Panic）。
pub fn spawn_with_config_on_cpu<F>(
    name: &str,
    cfg: SpawnConfig,
    cpu_mask: u16,
    entry: F,
) -> Result<Tid, VmmError>
where
    F: FnOnce() + Send + 'static,
{
    let eff_mask = if cpu_mask == 0 { u16::MAX } else { cpu_mask };
    // 在持有 SCHED 锁之前先回收旧栈并完成全部可失败堆分配（严格遵守无锁序冲突且杜绝锁内 OOM Panic）
    reap_exited();
    let entry_box: Box<F> = try_box(entry)?;
    let dyn_entry: Box<dyn FnOnce() + Send + 'static> = entry_box;
    let task_slot = RawTaskSlot::alloc()?;
    let stack = GuardedStack::alloc()?;
    let tramp = task_entry_trampoline as *const () as usize as u64;
    let weight = weight_for_nice(cfg.nice);
    let vslice = calc_vslice(cfg.slice_ticks, weight);
    let entry_depth = spinlock::irq_disable_depth();

    unsafe {
        let sched_ptr = SCHED.lock_raw();
        let sched = &mut *sched_ptr;
        let cpu_id = percpu::current_cpu_id();

        let Some(tid) = sched.alloc_tid_locked() else {
            SCHED.unlock_raw();
            stack.free();
            drop(task_slot);
            drop(dyn_entry);
            return Err(VmmError::NoVirtualSpace);
        };

        if let Err(err) = sched.try_reserve_spawn_slot() {
            SCHED.unlock_raw();
            stack.free();
            drop(task_slot);
            drop(dyn_entry);
            return Err(err);
        }

        let cur_avg_v = sched.update_avg_vruntime_locked();
        let init_mlfq_lvl = if AgentRole::from_nice(cfg.nice) == AgentRole::IdleGc {
            3
        } else {
            0
        };
        let init_quantum = match sched.policy {
            SchedPolicy::Mlfq => MlfqRunQueue::quantum_for_level(init_mlfq_lvl),
            SchedPolicy::Rr => RR_QUANTUM_TICKS,
            SchedPolicy::Eevdf => cfg.slice_ticks.clamp(1, task::MAX_SLICE_TICKS),
        };

        let mut raw_task = Task::new(
            tid,
            name,
            cfg,
            weight,
            cur_avg_v,
            cur_avg_v.saturating_add(vslice),
            init_quantum,
            stack,
            tramp,
            dyn_entry,
        );
        raw_task.cpu_mask = eff_mask;
        let task = task_slot.into_box(raw_task);
        sched.tasks.insert(tid, task);
        sched.enqueue_ready_locked(tid);
        let mut kick_mask = 0u16;
        sched.mark_kick_target_locked(cpu_id, tid, &mut kick_mask);
        sched.sync_atomic_counters();
        trace::record(sched.current_tid_on(cpu_id), tid, sched.policy, SchedReason::Wake);

        if sched.should_preempt_for_wakeup_on_cpu(cpu_id, Some(tid)) {
            switch_or_defer_locked(sched_ptr, entry_depth, SchedReason::Wake, kick_mask);
        } else {
            SCHED.unlock_raw();
            send_resched_ipis(kick_mask);
        }
        Ok(tid)
    }
}

/// 派生绑定独立用户地址空间、Ring 3 进程控制块 (`UserProcess`) 与内联初始入口帧的用户态任务（零 128B 闭包堆分配，全程可失败分配零 OOM Panic）。
#[allow(dead_code)]
pub fn spawn_user_task(
    name: &str,
    pml4_phys: PhysAddr,
    pcid: u16,
    user_proc: Arc<crate::user::UserProcess>,
    initial_frame: arch::syscall::UserEntryFrame,
) -> Result<Tid, VmmError> {
    spawn_user_task_with_role(
        name,
        pml4_phys,
        pcid,
        user_proc,
        initial_frame,
        task::AgentRole::Coordinator,
    )
}

/// 按指定 AI Agent QoS 角色派生 Ring 3 用户态任务（`fork()` 用于继承父进程角色，防止提权）。
#[allow(dead_code)]
pub fn spawn_user_task_with_role(
    name: &str,
    pml4_phys: PhysAddr,
    pcid: u16,
    user_proc: Arc<crate::user::UserProcess>,
    initial_frame: arch::syscall::UserEntryFrame,
    role: task::AgentRole,
) -> Result<Tid, VmmError> {
    spawn_user_task_with_role_and_hook(name, pml4_phys, pcid, user_proc, initial_frame, role, |_| {})
}

/// 按指定 AI Agent QoS 角色派生 Ring 3 用户态任务，并在持有 `SCHED` 锁、分配 `tid` 之后、
/// 入队调度之前执行零堆分配的原子回调 `on_tid_assigned(tid)`（例如将预留 `EXIT_TABLE` 槽位绑定至真实 `tid`）。
pub fn spawn_user_task_with_role_and_hook<F>(
    name: &str,
    pml4_phys: PhysAddr,
    pcid: u16,
    user_proc: Arc<crate::user::UserProcess>,
    initial_frame: arch::syscall::UserEntryFrame,
    role: task::AgentRole,
    on_tid_assigned: F,
) -> Result<Tid, VmmError>
where
    F: FnOnce(Tid),
{
    reap_exited();
    let cfg = SpawnConfig::for_role(role);
    let task_slot = RawTaskSlot::alloc()?;
    let stack = GuardedStack::alloc()?;
    let tramp = task_entry_trampoline as *const () as usize as u64;
    let weight = weight_for_nice(cfg.nice);
    let vslice = calc_vslice(cfg.slice_ticks, weight);
    let entry_depth = spinlock::irq_disable_depth();

    unsafe {
        let sched_ptr = SCHED.lock_raw();
        let sched = &mut *sched_ptr;

        let Some(tid) = sched.alloc_tid_locked() else {
            SCHED.unlock_raw();
            stack.free();
            drop(task_slot);
            return Err(VmmError::NoVirtualSpace);
        };

        if let Err(err) = sched.try_reserve_spawn_slot() {
            SCHED.unlock_raw();
            stack.free();
            drop(task_slot);
            return Err(err);
        }

        let cpu_id = percpu::current_cpu_id();
        let cur_avg_v = sched.update_avg_vruntime_locked();
        let init_mlfq_lvl = if AgentRole::from_nice(cfg.nice) == AgentRole::IdleGc {
            3
        } else {
            0
        };
        let init_quantum = match sched.policy {
            SchedPolicy::Mlfq => MlfqRunQueue::quantum_for_level(init_mlfq_lvl),
            SchedPolicy::Rr => RR_QUANTUM_TICKS,
            SchedPolicy::Eevdf => cfg.slice_ticks.clamp(1, task::MAX_SLICE_TICKS),
        };

        user_proc.bind_pid(tid);
        // 在子任务入队可运行队列之前，严格在 `SCHED -> EXIT_TABLE` 锁序下提交真实 TID 绑定
        on_tid_assigned(tid);
        let task = task_slot.into_box(Task::new_user(
            tid,
            name,
            cfg,
            weight,
            cur_avg_v,
            cur_avg_v.saturating_add(vslice),
            init_quantum,
            stack,
            tramp,
            pml4_phys,
            pcid,
            user_proc,
            initial_frame,
        ));
        sched.tasks.insert(tid, task);
        sched.enqueue_ready_locked(tid);
        let mut kick_mask = 0u16;
        sched.mark_kick_target_locked(cpu_id, tid, &mut kick_mask);
        sched.sync_atomic_counters();
        trace::record(sched.current_tid_on(cpu_id), tid, sched.policy, SchedReason::Wake);

        if sched.should_preempt_for_wakeup_on_cpu(cpu_id, Some(tid)) {
            switch_or_defer_locked(sched_ptr, entry_depth, SchedReason::Wake, kick_mask);
        } else {
            SCHED.unlock_raw();
            send_resched_ipis(kick_mask);
        }
        Ok(tid)
    }
}

/// 主动让出当前 CPU，重新排入就绪队列并触发调度切换。
pub fn yield_now() {
    if !is_active() {
        return;
    }
    let entry_depth = spinlock::irq_disable_depth();
    if entry_depth > 0 {
        percpu::current().need_resched.store(true, Ordering::Release);
        return;
    }
    if REAP_PENDING.load(Ordering::Acquire) > 0 || USER_REAP_PENDING.load(Ordering::Acquire) > 0 {
        reap_exited();
    }
    unsafe {
        let sched_ptr = SCHED.lock_raw();
        let sched = &mut *sched_ptr;
        let cpu_id = percpu::current_cpu_id();
        let cur_tid = sched.current_tid_on(cpu_id);
        let idle_tid = sched.idle_tid_on(cpu_id);
        if sched.policy == SchedPolicy::Eevdf
            && cur_tid != idle_tid
            && sched.eevdf.has_eligible_for_cpu(&sched.tasks, cpu_id)
            && let Some(cur) = sched.tasks.get_mut(&cur_tid)
            && !cur.is_rt_band()
        {
            eevdf::on_yield(cur);
        }
        percpu::current()
            .need_resched
            .store(false, Ordering::Release);
        switch_locked(sched_ptr, SchedReason::Yield, true, false, 0);
    }
}

/// 使当前任务休眠至少 `ticks` 个 PIT 滴答（100 Hz，每 tick = 10 ms）。
pub fn sleep_ticks(ticks: u64) {
    if !is_active() || ticks == 0 {
        return;
    }
    if !pit::is_calibrated() {
        for _ in 0..ticks.min(64) {
            yield_now();
        }
        return;
    }
    unsafe {
        let sched_ptr = SCHED.lock_raw();
        let sched = &mut *sched_ptr;
        let cpu_id = percpu::current_cpu_id();
        let cur_tid = sched.current_tid_on(cpu_id);
        if cur_tid == sched.idle_tid_on(cpu_id) {
            SCHED.unlock_raw();
            return;
        }
        // 在持有 SCHED 锁（关中断）内采样 pit::ticks()，消除锁前抢占导致过期仍多睡 1 tick 的竞态
        let wake_tick = pit::ticks().saturating_add(ticks);
        sched.prepare_fair_block_locked(cur_tid);
        if let Some(t) = sched.tasks.get_mut(&cur_tid) {
            t.state = TaskState::Sleeping { wake_tick };
        }
        sched.sleepers.push((cur_tid, wake_tick));
        switch_locked(sched_ptr, SchedReason::Block, false, false, 0);
    }
}

/// 供交互式 Shell 使用：在 `SCHED` 锁（关中断）保护下原子复核 `has_input()` 谓词，
/// 若输入队列仍为空则原子发布 `INPUT_WAITER_TID` 并置位 `Sleeping` 切出；
/// 若期间已有 PS/2 IRQ1 入队则直接解锁返回，彻底消除“检查队列 -> 休眠”与 IRQ1 的丢失唤醒竞态。
#[cfg_attr(feature = "qemu-test", allow(dead_code))]
pub fn sleep_for_input_if<F>(ticks: u64, has_input: F)
where
    F: FnOnce() -> bool,
{
    if !is_active() || ticks == 0 {
        return;
    }
    if !pit::is_calibrated() {
        if !has_input() {
            yield_now();
        }
        return;
    }
    let slept_tid: Option<Tid> = unsafe {
        let sched_ptr = SCHED.lock_raw();
        let sched = &mut *sched_ptr;
        let cpu_id = percpu::current_cpu_id();
        let cur_tid = sched.current_tid_on(cpu_id);
        if cur_tid == sched.idle_tid_on(cpu_id) || has_input() {
            SCHED.unlock_raw();
            None
        } else {
            let wake_tick = pit::ticks().saturating_add(ticks);
            // 此时 IF == 0 且持有 SCHED 锁，IRQ1 绝无法在发布 waiter 与置位 Sleeping 之间抢先到达
            INPUT_WAITER_TID.store(cur_tid, Ordering::Release);
            sched.prepare_fair_block_locked(cur_tid);
            if let Some(t) = sched.tasks.get_mut(&cur_tid) {
                t.state = TaskState::Sleeping { wake_tick };
            }
            sched.sleepers.push((cur_tid, wake_tick));
            switch_locked(sched_ptr, SchedReason::Block, false, false, 0);
            Some(cur_tid)
        }
    };
    if let Some(cur) = slept_tid {
        let _ = INPUT_WAITER_TID.compare_exchange(
            cur,
            NO_TID_SENTINEL,
            Ordering::AcqRel,
            Ordering::Relaxed,
        );
    }
}

/// 供 `arch/idt.rs` 在 PS/2 IRQ1 发送 EOI 后调用：若 Shell 正在休眠等待按键则立即唤醒。
pub fn on_input_irq() {
    if !is_active() {
        return;
    }
    if INPUT_WAITER_TID.load(Ordering::Acquire) == NO_TID_SENTINEL {
        return;
    }
    let entry_depth = spinlock::irq_disable_depth();
    unsafe {
        let sched_ptr = SCHED.lock_raw();
        let sched = &mut *sched_ptr;
        let cpu_id = percpu::current_cpu_id();
        let waiter = INPUT_WAITER_TID.swap(NO_TID_SENTINEL, Ordering::AcqRel);
        if waiter == NO_TID_SENTINEL {
            SCHED.unlock_raw();
            return;
        }
        sched.sleepers.retain(|&(tid, _)| tid != waiter);
        let mut kick_mask = 0u16;
        let woke = sched.wake_task_for_reason_locked(
            cpu_id,
            waiter,
            WakeTarget::Sleeping,
            &mut kick_mask,
        );
        sched.sync_atomic_counters();
        if woke && sched.should_preempt_for_wakeup_on_cpu(cpu_id, Some(waiter)) {
            switch_or_defer_locked(sched_ptr, entry_depth, SchedReason::Wake, kick_mask);
        } else {
            SCHED.unlock_raw();
            send_resched_ipis(kick_mask);
        }
    }
}

/// 供 AHCI / `e1000` 等硬件 IRQ 驱动使用：在 `SCHED` 锁保护下按 Dekker `SeqCst` 序先发布等待槽位、
/// 再复核 `is_ready()` 谓词；若事件尚未到达则原子进入有界 `Sleeping` 并切出，杜绝 SMP 丢失唤醒竞态。
pub fn sleep_on_waiter_if<F>(waiter_slot: &AtomicU32, max_ticks: u64, is_ready: F)
where
    F: FnOnce() -> bool,
{
    if !is_active()
        || max_ticks == 0
        || !arch::are_interrupts_enabled()
        || spinlock::irq_disable_depth() > 0
    {
        return;
    }
    if !pit::is_calibrated() {
        if !is_ready() {
            yield_now();
        }
        return;
    }
    let claimed_tid: Option<Tid> = unsafe {
        let sched_ptr = SCHED.lock_raw();
        let sched = &mut *sched_ptr;
        let cpu_id = percpu::current_cpu_id();
        let cur_tid = sched.current_tid_on(cpu_id);
        if cur_tid == sched.idle_tid_on(cpu_id) {
            SCHED.unlock_raw();
            return;
        }
        let claimed = waiter_slot
            .compare_exchange(
                NO_TID_SENTINEL,
                cur_tid,
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_ok();
        if is_ready() {
            if claimed {
                let _ = waiter_slot.compare_exchange(
                    cur_tid,
                    NO_TID_SENTINEL,
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                );
            }
            SCHED.unlock_raw();
            return;
        }
        let wake_tick = pit::ticks().saturating_add(max_ticks);
        sched.prepare_fair_block_locked(cur_tid);
        if let Some(t) = sched.tasks.get_mut(&cur_tid) {
            t.state = TaskState::Sleeping { wake_tick };
        }
        sched.sleepers.push((cur_tid, wake_tick));
        switch_locked(sched_ptr, SchedReason::Block, false, false, 0);
        if claimed { Some(cur_tid) } else { None }
    };
    if let Some(cur) = claimed_tid {
        let _ = waiter_slot.compare_exchange(
            cur,
            NO_TID_SENTINEL,
            Ordering::AcqRel,
            Ordering::Relaxed,
        );
    }
}

/// 供硬件设备 IRQ 处理程序（必须在 `apic::eoi()` 之后调用）即时唤醒阻塞在 `waiter_slot` 上的任务。
pub fn wake_io_waiter(waiter_slot: &AtomicU32) {
    if !is_active() {
        return;
    }
    if waiter_slot.load(Ordering::SeqCst) == NO_TID_SENTINEL {
        return;
    }
    let entry_depth = spinlock::irq_disable_depth();
    unsafe {
        let sched_ptr = SCHED.lock_raw();
        let sched = &mut *sched_ptr;
        let cpu_id = percpu::current_cpu_id();
        let waiter = waiter_slot.swap(NO_TID_SENTINEL, Ordering::SeqCst);
        if waiter == NO_TID_SENTINEL {
            SCHED.unlock_raw();
            return;
        }
        sched.sleepers.retain(|&(tid, _)| tid != waiter);
        let mut kick_mask = 0u16;
        let woke = sched.wake_task_for_reason_locked(
            cpu_id,
            waiter,
            WakeTarget::Sleeping,
            &mut kick_mask,
        );
        sched.sync_atomic_counters();
        if woke && sched.should_preempt_for_wakeup_on_cpu(cpu_id, Some(waiter)) {
            switch_or_defer_locked(sched_ptr, entry_depth, SchedReason::Wake, kick_mask);
        } else {
            SCHED.unlock_raw();
            send_resched_ipis(kick_mask);
        }
    }
}

/// 原子条件阻塞原语（供 [`crate::sync::Semaphore`] 在循环中校验显式授信使用）。
///
/// 在持有 `SCHED` 锁且关中断的状态下执行 `should_block(cur_tid)`：
/// - 若返回 `true`：保存 EEVDF lag、将当前任务置为 `Blocked(reason)`、切出并返回 `true`；
/// - 若返回 `false`：直接解锁并返回 `false`。
pub(crate) fn block_current_if<F>(reason: WaitReason, should_block: F) -> bool
where
    F: FnOnce(Tid) -> bool,
{
    if !is_active() {
        return false;
    }
    unsafe {
        let sched_ptr = SCHED.lock_raw();
        let sched = &mut *sched_ptr;
        let cpu_id = percpu::current_cpu_id();
        let cur_tid = sched.current_tid_on(cpu_id);
        if cur_tid == sched.idle_tid_on(cpu_id) {
            SCHED.unlock_raw();
            return false;
        }
        if should_block(cur_tid) {
            sched.prepare_fair_block_locked(cur_tid);
            if let Some(t) = sched.tasks.get_mut(&cur_tid) {
                t.state = TaskState::Blocked(reason);
            }
            switch_locked(sched_ptr, SchedReason::Block, false, false, 0);
            true
        } else {
            SCHED.unlock_raw();
            false
        }
    }
}

/// 供 [`crate::sync::Semaphore::up`] 专用：在 `SCHED` 锁保护下执行显式令牌授信并按
/// `WaitReason::Semaphore(sem_id)` 精确唤醒队首等待者；若外层嵌套持锁则安全延迟重调度。
pub(crate) fn wake_for_semaphore<F>(sem_id: u64, grant_fn: F)
where
    F: FnOnce() -> Option<Tid>,
{
    if !is_active() {
        let _ = grant_fn();
        return;
    }
    let entry_depth = spinlock::irq_disable_depth();
    unsafe {
        let sched_ptr = SCHED.lock_raw();
        let sched = &mut *sched_ptr;
        let cpu_id = percpu::current_cpu_id();
        let woken_tid = grant_fn();
        let mut kick_mask = 0u16;
        let woke = if let Some(tid) = woken_tid {
            sched.wake_task_for_reason_locked(
                cpu_id,
                tid,
                WakeTarget::Blocked(WaitReason::Semaphore(sem_id)),
                &mut kick_mask,
            )
        } else {
            false
        };
        sched.sync_atomic_counters();
        if woke && sched.should_preempt_for_wakeup_on_cpu(cpu_id, woken_tid) {
            switch_or_defer_locked(sched_ptr, entry_depth, SchedReason::Wake, kick_mask);
        } else {
            SCHED.unlock_raw();
            send_resched_ipis(kick_mask);
        }
    }
}

/// 在任务退出前强制释放其仍持有的全部 `RtMutex`（移交所有权并唤醒最高优先级等待者，防永久死锁）。
fn release_all_owned_mutexes_locked(
    sched: &mut Scheduler,
    self_cpu: usize,
    dying_tid: Tid,
    kick_mask: &mut u16,
) {
    let policy = sched.policy;
    loop {
        let next_mid = sched
            .tasks
            .get_mut(&dying_tid)
            .and_then(|t| t.owned_mutexes.pop());
        let Some(mutex_id) = next_mid else {
            break;
        };
        let owned_by_dying = sched
            .pi_mutexes
            .get(&mutex_id)
            .is_some_and(|m| m.owner == Some(dying_tid));
        if !owned_by_dying {
            continue;
        }
        let next_owner: Option<Tid> = if let Some(m) = sched.pi_mutexes.get_mut(&mutex_id) {
            if m.waiters.is_empty() {
                m.owner = None;
                None
            } else {
                let mut best_pos = 0usize;
                let mut best_prio = 0u8;
                for (i, &wtid) in m.waiters.iter().enumerate() {
                    let p = sched.tasks.get(&wtid).map_or(0, |t| t.effective_prio);
                    if i == 0 || p > best_prio {
                        best_prio = p;
                        best_pos = i;
                    }
                }
                let chosen = m.waiters.remove(best_pos);
                m.owner = Some(chosen);
                Some(chosen)
            }
        } else {
            None
        };

        if let Some(next_tid) = next_owner {
            let mut rem_max_prio = 0u8;
            if pip_enabled()
                && let Some(m) = sched.pi_mutexes.get(&mutex_id)
            {
                for &wtid in &m.waiters {
                    if let Some(wt) = sched.tasks.get(&wtid) {
                        rem_max_prio = rem_max_prio.max(wt.effective_prio);
                    }
                }
            }
            let mut next_boosted = false;
            if let Some(nt) = sched.tasks.get_mut(&next_tid) {
                nt.waiting_on = None;
                if !nt.owned_mutexes.contains(&mutex_id) {
                    nt.owned_mutexes.push(mutex_id);
                }
                if rem_max_prio > nt.effective_prio {
                    nt.effective_prio = rem_max_prio;
                    next_boosted = true;
                    trace::record(dying_tid, next_tid, policy, SchedReason::PipInherit);
                }
            }
            if next_boosted {
                sched.sync_pip_fair_boost_locked(next_tid);
            }
            let _ = sched.wake_task_for_reason_locked(
                self_cpu,
                next_tid,
                WakeTarget::Blocked(WaitReason::RtMutex(mutex_id)),
                kick_mask,
            );
        } else {
            sched.pi_mutexes.remove(&mutex_id);
        }
    }
}

/// 供 `user::terminate_current_user_task` 专用：在单次 `SCHED` 锁（严格遵守 `SCHED -> EXIT_TABLE` 锁序）内
/// 原子完成：孤儿化尚存直系子进程 -> 重读并核验活跃父进程 -> 执行 `record_exit` 写入 `EXIT_TABLE` ->
/// 唤醒等待父进程 -> 释放持有的 `RtMutex` -> 唤醒 `join` 等待者并经两阶段切换永久切离。
pub(crate) fn finish_user_exit_under_sched_lock<F>(dying_pid: Tid, record_exit: F) -> !
where
    F: FnOnce(Option<Tid>),
{
    reap_exited();
    unsafe {
        let sched_ptr = SCHED.lock_raw();
        let sched = &mut *sched_ptr;
        let cpu_id = percpu::current_cpu_id();
        let cur_tid = sched.current_tid_on(cpu_id);
        assert!(!sched.is_idle_tid(cur_tid), "idle task must never exit");
        debug_assert_eq!(cur_tid, dying_pid);

        let mut kick_mask = 0u16;

        // 1. 孤儿化全部尚存直系子进程（仍在 SCHED 锁内，不可被子进程抢占）
        for t in sched.tasks.values() {
            if let Some(ref proc) = t.user_proc
                && proc.parent_pid() == cur_tid
            {
                proc.mark_orphaned();
            }
        }

        // 2. 重读当前任务最新 parent_pid 并校验父任务仍在存活态
        let raw_parent = sched
            .tasks
            .get(&cur_tid)
            .and_then(|t| t.user_proc.as_ref())
            .map_or(0, |p| p.parent_pid());
        let live_parent = if raw_parent != 0
            && sched
                .tasks
                .get(&raw_parent)
                .is_some_and(|pt| !matches!(pt.state, TaskState::Exited))
        {
            Some(raw_parent)
        } else {
            None
        };

        // 3. 在同一把 SCHED 锁内调用 EXIT_TABLE 回调（严格遵守 SCHED -> EXIT_TABLE 锁序）
        record_exit(live_parent);

        // 4. 若父任务存活且正等待 ChildExit，立即唤醒
        if let Some(ppid) = live_parent {
            let _ = sched.wake_task_for_reason_locked(
                cpu_id,
                ppid,
                WakeTarget::Blocked(WaitReason::ChildExit(ppid)),
                &mut kick_mask,
            );
        }

        // 5. 强制释放仍持有的任何 RtMutex，唤醒 join 等待者并经两阶段切换移交回收队列
        release_all_owned_mutexes_locked(sched, cpu_id, cur_tid, &mut kick_mask);
        if let Some(waiters) = sched.join_waiters.remove(&cur_tid) {
            for wtid in waiters {
                let _ = sched.wake_task_for_reason_locked(
                    cpu_id,
                    wtid,
                    WakeTarget::Blocked(WaitReason::TaskJoin(cur_tid)),
                    &mut kick_mask,
                );
            }
        }

        switch_locked(sched_ptr, SchedReason::Block, false, true, kick_mask);
    }
    unreachable!("Exited user task must never be resumed");
}

/// 结束当前任务并永久切换至其他任务；本任务的受保护内核栈将在切离后经 `finish_task_switch_locked` 安全移交回收。
pub fn exit_current() -> ! {
    // 退出前顺手回收其他已退出任务的栈（此时仍在安全进程上下文中）
    reap_exited();
    unsafe {
        let sched_ptr = SCHED.lock_raw();
        let sched = &mut *sched_ptr;
        let cpu_id = percpu::current_cpu_id();
        let cur_tid = sched.current_tid_on(cpu_id);
        assert!(!sched.is_idle_tid(cur_tid), "idle task must never exit");

        let mut kick_mask = 0u16;

        // 强制释放退出任务仍持有的任何 RtMutex，防止等待者永久死锁
        release_all_owned_mutexes_locked(sched, cpu_id, cur_tid, &mut kick_mask);

        // 精确唤醒所有正在 join 本任务的等待者
        if let Some(waiters) = sched.join_waiters.remove(&cur_tid) {
            for wtid in waiters {
                let _ = sched.wake_task_for_reason_locked(
                    cpu_id,
                    wtid,
                    WakeTarget::Blocked(WaitReason::TaskJoin(cur_tid)),
                    &mut kick_mask,
                );
            }
        }

        switch_locked(sched_ptr, SchedReason::Block, false, true, kick_mask);
    }
    unreachable!("Exited task must never be resumed");
}

/// 阻塞等待目标任务 `target_tid` 退出，并确保其受保护内核栈在返回前完成跨全核彻底回收。
pub fn join(target_tid: Tid) {
    if !is_active() || target_tid == IDLE_TID {
        return;
    }
    loop {
        let done = unsafe {
            let sched_ptr = SCHED.lock_raw();
            let sched = &mut *sched_ptr;
            let cpu_id = percpu::current_cpu_id();
            let cur_tid = sched.current_tid_on(cpu_id);
            // 防自连接或连接空闲任务造成永久死锁
            if target_tid == cur_tid || sched.is_idle_tid(cur_tid) || sched.is_idle_tid(target_tid)
            {
                SCHED.unlock_raw();
                return;
            }
            let alive = sched
                .tasks
                .get(&target_tid)
                .is_some_and(|t| t.state != TaskState::Exited);
            if !alive {
                SCHED.unlock_raw();
                true
            } else {
                let waiters = sched.join_waiters.entry(target_tid).or_default();
                if !waiters.contains(&cur_tid) {
                    waiters.push(cur_tid);
                }
                sched.prepare_fair_block_locked(cur_tid);
                if let Some(cur) = sched.tasks.get_mut(&cur_tid) {
                    cur.state = TaskState::Blocked(WaitReason::TaskJoin(target_tid));
                }
                switch_locked(sched_ptr, SchedReason::Block, false, false, 0);
                false
            }
        };
        if done {
            break;
        }
    }
    reap_exited();
}

/// 空闲循环专用的非阻塞回收路径：清空待回收栈与用户地址空间，但绝不自旋等待他核 `REAP_IN_FLIGHT`
/// （避免空闲核在 `REAP_IN_FLIGHT > 0` 期间忙等而延迟响应新就绪任务）。
fn reap_idle_nonblocking() {
    if !arch::are_interrupts_enabled() || spinlock::irq_disable_depth() != 0 {
        return;
    }
    if REAP_PENDING.load(Ordering::Acquire) > 0 {
        reap_kernel_only_bounded(4);
    }
    if USER_REAP_PENDING.load(Ordering::Acquire) > 0 {
        let item = {
            let mut sched = SCHED.lock();
            let popped = sched.user_reap_queue.pop();
            if popped.is_some() {
                REAP_IN_FLIGHT.fetch_add(1, Ordering::AcqRel);
            }
            USER_REAP_PENDING.store(sched.user_reap_queue.len(), Ordering::Release);
            popped
        };
        if let Some((stack, boxed_task)) = item {
            unsafe {
                stack.free();
            }
            drop(boxed_task);
            REAP_IN_FLIGHT.fetch_sub(1, Ordering::AcqRel);
        }
    }
    crate::mm::buddy::drain_deferred_refcount_releases();
}

/// 在安全任务上下文（开中断且未持有任何 `IrqSpinLock`）下彻底释放全部已退出任务的受保护内核栈、TCB 与用户 `AddressSpace`，
/// 并等待其他 CPU 上已在途的 `REAP_IN_FLIGHT` 释放收尾，确保返回时 Buddy/SLUB 帧与对象 100% 归还。
pub fn reap_exited() {
    if !arch::are_interrupts_enabled() || spinlock::irq_disable_depth() != 0 {
        return;
    }
    loop {
        reap_kernel_only_bounded(usize::MAX);
        // 严格仅在开中断任务上下文释放用户 AddressSpace / PML4 / PCID，绝不在 PIT IRQ0 中销毁！
        loop {
            let item = {
                let mut sched = SCHED.lock();
                let popped = sched.user_reap_queue.pop();
                if popped.is_some() {
                    REAP_IN_FLIGHT.fetch_add(1, Ordering::AcqRel);
                }
                USER_REAP_PENDING.store(sched.user_reap_queue.len(), Ordering::Release);
                popped
            };
            match item {
                Some((stack, boxed_task)) => {
                    // SAFETY: 目标用户任务已通过 `finish_task_switch_locked` 完全切离，CR3 已切走，当前处于任务上下文。
                    unsafe {
                        stack.free();
                    }
                    drop(boxed_task);
                    REAP_IN_FLIGHT.fetch_sub(1, Ordering::AcqRel);
                }
                None => break,
            }
        }
        // 等待他核或被抢占任务已在途的 stack.free()/drop(Task) 彻底归还 Buddy/SLUB 帧：
        // 短自旋快速路径覆盖正常跨核收尾；若持续非零（如低优先级/idle-N 持有期间被抢占），
        // 主动 sleep_ticks(1) 让出 CPU 彻底杜绝多核优先级反转死锁！
        let mut spins = 0u32;
        while REAP_IN_FLIGHT.load(Ordering::Acquire) > 0 {
            spins = spins.saturating_add(1);
            if spins >= 10_000 && is_active() {
                let cur_pcpu = percpu::current();
                if cur_pcpu.current_tid.load(Ordering::Acquire)
                    == cur_pcpu.idle_tid.load(Ordering::Acquire)
                {
                    break;
                }
                sleep_ticks(1);
                spins = 0;
            } else {
                core::hint::spin_loop();
            }
        }
        crate::mm::buddy::drain_deferred_refcount_releases();
        if REAP_PENDING.load(Ordering::Acquire) == 0
            && USER_REAP_PENDING.load(Ordering::Acquire) == 0
            && REAP_IN_FLIGHT.load(Ordering::Acquire) == 0
        {
            break;
        }
    }
}

/// 仅回收纯内核任务栈（绝不触碰 `user_reap_queue` / 用户 `AddressSpace`），可供 IRQ0/LAPIC 抢占尾端安全调用。
fn reap_kernel_only_bounded(limit: usize) {
    if spinlock::irq_disable_depth() != 0 {
        return;
    }
    let mut reaped = 0usize;
    while reaped < limit {
        let item = {
            let mut sched = SCHED.lock();
            let popped = sched.reap_queue.pop();
            if popped.is_some() {
                REAP_IN_FLIGHT.fetch_add(1, Ordering::AcqRel);
            }
            REAP_PENDING.store(sched.reap_queue.len(), Ordering::Release);
            popped
        };
        match item {
            Some((stack, boxed_task)) => {
                debug_assert!(
                    boxed_task.user_proc.is_none(),
                    "reap_kernel_only_bounded must never teardown user AddressSpace"
                );
                // SAFETY: 目标内核任务已通过 `finish_task_switch_locked` 完全切离，CPU 不再使用该栈。
                unsafe {
                    stack.free();
                }
                drop(boxed_task);
                REAP_IN_FLIGHT.fetch_sub(1, Ordering::AcqRel);
                reaped += 1;
            }
            None => break,
        }
    }
}

/// 运行时热切换调度策略（`EEVDF` / `MLFQ` / `RR`）：零堆分配原地 `.drain(..)` 无损迁移全部就绪任务。
pub fn set_policy(new_policy: SchedPolicy) -> usize {
    let mut sched = SCHED.lock();
    if sched.policy == new_policy {
        return 0;
    }

    // 1. 从旧策略队列原地 `.drain(..)` 导出至栈上定长缓冲区（保留预分配容量、零堆分配）
    let mut migrated = [0u32; MAX_TASKS];
    let count = match sched.policy {
        SchedPolicy::Eevdf => sched.eevdf.drain_into_slice(&mut migrated),
        SchedPolicy::Mlfq => sched.mlfq.drain_into_slice(&mut migrated),
        SchedPolicy::Rr => sched.rr.drain_into_slice(&mut migrated),
    };

    // 2. 切换活跃策略并同步重新初始化所有在线核当前运行常规任务与所有迁移任务的策略状态
    sched.policy = new_policy;
    let avg_v = sched.eevdf.avg_vruntime;

    let init_for_policy = |t: &mut Task, pol: SchedPolicy, av: u64| match pol {
        SchedPolicy::Eevdf => {
            let vs = calc_vslice(t.slice_ticks, t.weight);
            t.vruntime = av;
            t.eligible_time = av;
            t.vdeadline = av.saturating_add(vs);
            t.vtime_rem = 0;
            t.vlag = 0;
        }
        SchedPolicy::Mlfq => {
            let lvl = if t.agent_role == AgentRole::IdleGc && t.effective_prio <= t.base_prio {
                3
            } else {
                0
            };
            t.mlfq_level = lvl;
            t.quantum_remaining = MlfqRunQueue::quantum_for_level(lvl);
        }
        SchedPolicy::Rr => {
            t.quantum_remaining = RR_QUANTUM_TICKS;
        }
    };

    for c in 0..MAX_CPUS {
        if !sched.cpu_sched_ready[c] {
            continue;
        }
        let cur_tid = sched.current_per_cpu[c];
        if cur_tid != sched.idle_per_cpu[c]
            && let Some(cur) = sched.tasks.get_mut(&cur_tid)
            && !cur.is_idle
            && !cur.is_rt_band()
        {
            init_for_policy(cur, new_policy, avg_v);
        }
    }

    for &tid in &migrated[..count] {
        if let Some(t) = sched.tasks.get_mut(&tid) {
            init_for_policy(t, new_policy, avg_v);
        }
        sched.enqueue_ready_locked(tid);
    }

    let after_len = match new_policy {
        SchedPolicy::Eevdf => sched.eevdf.len(),
        SchedPolicy::Mlfq => sched.mlfq.len(),
        SchedPolicy::Rr => sched.rr.len(),
    };
    assert_eq!(
        after_len, count,
        "set_policy lost ready tasks during hot-switch"
    );

    sched.sync_atomic_counters();
    count
}

/// 每核时钟滴答公共记账与抢占判定核心（由 BSP PIT IRQ0 与 AP LAPIC Timer `0x40` 共用）。
fn account_cpu_tick_locked(sched: &mut Scheduler, cpu_id: usize) -> bool {
    let cur_tid = sched.current_tid_on(cpu_id);
    let idle_tid = sched.idle_tid_on(cpu_id);
    let pcpu = percpu::current();
    let mut need_resched = pcpu.need_resched.swap(false, Ordering::AcqRel);

    if cur_tid == idle_tid {
        pcpu.idle_ticks.fetch_add(1, Ordering::Relaxed);
        if sched.has_runnable_for_cpu(cpu_id) {
            need_resched = true;
        }
        return need_resched;
    }

    pcpu.busy_ticks.fetch_add(1, Ordering::Relaxed);

    let (is_rt, cur_prio, cur_level, can_run_here) = match sched.tasks.get_mut(&cur_tid) {
        Some(t) => {
            t.ticks_run = t.ticks_run.saturating_add(1);
            (
                t.is_rt_band(),
                t.effective_prio,
                t.mlfq_level,
                t.can_run_on_cpu(cpu_id),
            )
        }
        None => (false, PRIO_NORMAL, 0, true),
    };

    if !can_run_here {
        return true;
    }

    let highest_rt = sched.highest_rt_ready_prio_for_cpu(cpu_id);
    if highest_rt > cur_prio && highest_rt >= PRIO_RT_LOW {
        need_resched = true;
    } else if is_rt {
        // RT 优先带同优先级按时间片轮转，更高优先级已在上方触发抢占
        if let Some(t) = sched.tasks.get_mut(&cur_tid) {
            if t.quantum_remaining > 1 {
                t.quantum_remaining -= 1;
            } else {
                t.quantum_remaining = RR_QUANTUM_TICKS;
                if highest_rt == cur_prio {
                    need_resched = true;
                }
            }
        }
    } else {
        // 常规任务按当前活跃调度策略记账并判定时间片/资格/截止时间抢占
        match sched.policy {
            SchedPolicy::Eevdf => {
                let (exhausted, cur_ve, cur_vd) = if let Some(t) = sched.tasks.get_mut(&cur_tid) {
                    let ex = eevdf::account_tick(t);
                    (ex, t.eligible_time, t.vdeadline)
                } else {
                    (false, 0, u64::MAX)
                };
                let (rf_buf, rf_len) = sched.running_fair_tids();
                if exhausted
                    || sched.eevdf.should_preempt_current_for_cpu(
                        &sched.tasks,
                        &rf_buf[..rf_len],
                        cur_ve,
                        cur_vd,
                        cpu_id,
                    )
                {
                    need_resched = true;
                }
            }
            SchedPolicy::Mlfq => {
                let mut exhausted = false;
                if let Some(t) = sched.tasks.get_mut(&cur_tid) {
                    if t.quantum_remaining > 1 {
                        t.quantum_remaining -= 1;
                    } else {
                        t.mlfq_level = (t.mlfq_level + 1).min(3);
                        t.quantum_remaining = MlfqRunQueue::quantum_for_level(t.mlfq_level);
                        exhausted = true;
                    }
                }
                if exhausted
                    || sched
                        .mlfq
                        .has_higher_than_for_cpu(&sched.tasks, cur_level, cpu_id)
                {
                    need_resched = true;
                }
            }
            SchedPolicy::Rr => {
                if let Some(t) = sched.tasks.get_mut(&cur_tid) {
                    if t.quantum_remaining > 1 {
                        t.quantum_remaining -= 1;
                    } else {
                        t.quantum_remaining = RR_QUANTUM_TICKS;
                        need_resched = true;
                    }
                }
            }
        }
    }

    need_resched
}

/// PIT 100 Hz IRQ0 抢占回调（由 `arch/idt.rs` 在 BSP 发送 EOI **之后** 调用）。
pub fn on_timer_tick() {
    if !is_active() {
        return;
    }

    let now = pit::ticks();
    let entry_depth = spinlock::irq_disable_depth();

    unsafe {
        let sched_ptr = SCHED.lock_raw();
        let sched = &mut *sched_ptr;
        let cpu_id = percpu::current_cpu_id();
        let mut kick_mask = 0u16;

        // 1. 唤醒全部到期的休眠任务（栈内定长数组覆盖完整 MAX_TASKS 上界，IRQ0 路径零堆分配）
        if !sched.sleepers.is_empty() {
            let mut woken = [0u32; MAX_TASKS];
            let mut woken_len = 0usize;
            let mut i = 0;
            while i < sched.sleepers.len() {
                if sched.sleepers[i].1 <= now && woken_len < woken.len() {
                    let (tid, _) = sched.sleepers.swap_remove(i);
                    woken[woken_len] = tid;
                    woken_len += 1;
                } else {
                    i += 1;
                }
            }
            for &tid in &woken[..woken_len] {
                let _ = sched.wake_task_for_reason_locked(
                    cpu_id,
                    tid,
                    WakeTarget::Sleeping,
                    &mut kick_mask,
                );
            }
        }

        let cur_tid = sched.current_tid_on(cpu_id);

        // 2. MLFQ 周期性全局优先级提升（覆盖所有在线核当前运行的常规任务）
        if sched.policy == SchedPolicy::Mlfq {
            let (rn_buf, rn_len) = sched.running_normal_tids();
            let boosted = sched
                .mlfq
                .tick_and_maybe_boost(&mut sched.tasks, &rn_buf[..rn_len]);
            if boosted {
                trace::record(cur_tid, cur_tid, SchedPolicy::Mlfq, SchedReason::Boost);
            }
        }

        // 3. 当前核运行滴答记账与抢占判定
        let need_resched = account_cpu_tick_locked(sched, cpu_id);

        sched.sync_atomic_counters();

        if need_resched {
            switch_or_defer_locked(sched_ptr, entry_depth, SchedReason::TickPreempt, kick_mask);
        } else {
            SCHED.unlock_raw();
            send_resched_ipis(kick_mask);
        }
    }

    // 若本 IRQ0 中断发生于无任何 IrqSpinLock 持有的上下文（entry_depth == 0），
    // 仅回收纯内核任务栈（严格禁止在 IRQ0 中销毁任何用户 AddressSpace）
    if entry_depth == 0
        && spinlock::irq_disable_depth() == 0
        && REAP_PENDING.load(Ordering::Acquire) > 0
    {
        reap_kernel_only_bounded(4);
    }
}

/// AP 核周期性 LAPIC 定时器（向量 `0x40`，~100 Hz）记账与抢占回调（由 `arch/idt.rs` 在发送 LAPIC EOI 之后调用）。
pub fn on_apic_timer_tick(cpu_id: usize) {
    if !is_active() || !percpu::current().sched_ready.load(Ordering::Acquire) {
        return;
    }

    let entry_depth = spinlock::irq_disable_depth();

    unsafe {
        let sched_ptr = SCHED.lock_raw();
        let sched = &mut *sched_ptr;
        let need_resched = account_cpu_tick_locked(sched, cpu_id);
        sched.sync_atomic_counters();

        if need_resched {
            switch_or_defer_locked(sched_ptr, entry_depth, SchedReason::TickPreempt, 0);
        } else {
            SCHED.unlock_raw();
        }
    }

    if entry_depth == 0
        && spinlock::irq_disable_depth() == 0
        && REAP_PENDING.load(Ordering::Acquire) > 0
    {
        reap_kernel_only_bounded(4);
    }
}

/// 供 `arch/idt.rs` 在 `IPI_RESCHED (0xF1)` 或 `LAPIC_TIMER (0x40)` 尾部于 `irq_disable_depth() == 0` 时立即触发安全抢占。
pub fn preempt_from_irq() {
    if !is_active() || !percpu::current().sched_ready.load(Ordering::Acquire) {
        return;
    }
    if spinlock::irq_disable_depth() != 0 {
        return;
    }
    unsafe {
        let sched_ptr = SCHED.lock_raw();
        let sched = &mut *sched_ptr;
        let cpu_id = percpu::current_cpu_id();
        percpu::current()
            .need_resched
            .store(false, Ordering::Release);
        let cur_tid = sched.current_tid_on(cpu_id);
        let must_migrate = sched
            .tasks
            .get(&cur_tid)
            .is_some_and(|t| !t.can_run_on_cpu(cpu_id));
        if must_migrate || sched.has_runnable_for_cpu(cpu_id) {
            switch_locked(sched_ptr, SchedReason::Wake, true, false, 0);
        } else {
            SCHED.unlock_raw();
        }
    }
}

/// 在插入等待边 `waiter_tid -> target_mutex` 前遍历 `owner -> waiting_on -> owner` 等待图检测环路。
///
/// 遍历上界严格受 `tasks.len().min(MAX_TASKS) + 1` 限制，既检测自锁（长度 1）与 AB-BA（长度 2）
/// 及任意长度多锁死锁环，又保证在异常图下有界终止。
fn would_create_cycle_locked(sched: &Scheduler, waiter_tid: Tid, target_mutex: u64) -> bool {
    let max_hops = sched.tasks.len().min(MAX_TASKS).saturating_add(1);
    let mut cur_mutex = target_mutex;

    for _ in 0..max_hops {
        let Some(owner_tid) = sched.pi_mutexes.get(&cur_mutex).and_then(|m| m.owner) else {
            return false;
        };
        if owner_tid == waiter_tid {
            return true;
        }
        let Some(next_mutex) = sched.tasks.get(&owner_tid).and_then(|t| t.waiting_on) else {
            return false;
        };
        cur_mutex = next_mutex;
    }
    true
}

/// 动态切换 `pip_enabled`：在 `SCHED` 锁保护下更新全局开关，并对全部已持有 `RtMutex`
/// 执行零分配不动点重算（启用时传播活跃捐赠，关闭时回退至 `base_prio`），同步重排受影响就绪任务。
pub(crate) fn set_pip_enabled(enabled: bool) {
    if !is_active() {
        rt_mutex::store_pip_enabled_raw(enabled);
        return;
    }

    let entry_depth = spinlock::irq_disable_depth();
    unsafe {
        let sched_ptr = SCHED.lock_raw();
        let sched = &mut *sched_ptr;
        let cpu_id = percpu::current_cpu_id();
        let cur_tid = sched.current_tid_on(cpu_id);
        let policy = sched.policy;

        rt_mutex::store_pip_enabled_raw(enabled);

        // 1. 记录每个任务旧 effective_prio 并重置为 base_prio
        for task in sched.tasks.values_mut() {
            task.pi_saved_prio = task.effective_prio;
            task.effective_prio = task.base_prio;
        }

        // 2. 若启用 PIP，对全部已持有互斥锁迭代不动点传播最大等待者优先级（无环图必收敛）
        if enabled {
            for _ in 0..MAX_PI_CHAIN_DEPTH {
                let mut changed = false;
                for m in sched.pi_mutexes.values() {
                    let Some(owner_tid) = m.owner else {
                        continue;
                    };
                    let mut max_waiter_prio = 0u8;
                    for &wtid in &m.waiters {
                        if let Some(wt) = sched.tasks.get(&wtid) {
                            max_waiter_prio = max_waiter_prio.max(wt.effective_prio);
                        }
                    }
                    if let Some(owner) = sched.tasks.get_mut(&owner_tid)
                        && max_waiter_prio > owner.effective_prio
                    {
                        owner.effective_prio = max_waiter_prio;
                        changed = true;
                    }
                }
                if !changed {
                    break;
                }
            }
        }

        // 3. 收集所有有效优先级发生变化的任务并原地重排就绪队列 + 写入跟踪事件（零堆/零大栈分配）
        let mut update_len = 0usize;
        for (&tid, task) in sched.tasks.iter() {
            if task.effective_prio != task.pi_saved_prio
                && update_len < sched.pip_updates_scratch.len()
            {
                sched.pip_updates_scratch[update_len] =
                    (tid, task.pi_saved_prio, task.effective_prio);
                update_len += 1;
            }
        }
        let mut kick_mask = 0u16;
        for i in 0..update_len {
            let (tid, old_p, new_p) = sched.pip_updates_scratch[i];
            if old_p >= PRIO_RT_LOW && new_p < PRIO_RT_LOW {
                sched.reanchor_from_rt_to_fair_locked(tid);
            }
            sched.sync_pip_fair_boost_locked(tid);
            sched.reposition_if_ready_locked(tid);
            if new_p > old_p {
                sched.mark_kick_target_locked(cpu_id, tid, &mut kick_mask);
                trace::record(cur_tid, tid, policy, SchedReason::PipInherit);
            } else {
                trace::record(cur_tid, tid, policy, SchedReason::PipRestore);
            }
        }

        sched.sync_atomic_counters();

        if sched.should_preempt_for_rt_on_cpu(cpu_id) {
            switch_or_defer_locked(sched_ptr, entry_depth, SchedReason::Wake, kick_mask);
        } else {
            SCHED.unlock_raw();
            send_resched_ipis(kick_mask);
        }
    }
}

/// `RtMutex::lock` 调度器侧核心实现：
/// - 插入等待边前遍历等待图检测死锁环路，发现环路即刻返回 `Err(RtMutexError::Deadlock)`；
/// - 阻塞循环在 `SCHED` 锁下严格校验显式所有权移交（`m.owner == Some(cur_tid)`），任何伪唤醒安全重阻塞；
/// - 争用且 `pip_enabled == true` 时沿无环等待链传播传递性优先级继承。
///
/// 成功返回 `Ok((contended, boosted))` 供互斥锁统计使用。
pub(crate) fn rt_mutex_lock(mutex_id: u64) -> Result<(bool, bool), RtMutexError> {
    if !is_active() {
        return Err(RtMutexError::Deadlock);
    }
    let mut enqueued = false;
    let mut contended = false;
    let mut boosted = false;

    loop {
        unsafe {
            let sched_ptr = SCHED.lock_raw();
            let sched = &mut *sched_ptr;
            let cpu_id = percpu::current_cpu_id();
            let cur_tid = sched.current_tid_on(cpu_id);
            if sched.is_idle_tid(cur_tid) {
                SCHED.unlock_raw();
                return Err(RtMutexError::Deadlock);
            }

            let owner_opt = sched.pi_mutexes.get(&mutex_id).and_then(|m| m.owner);

            if !enqueued {
                if owner_opt.is_none() {
                    let entry = sched
                        .pi_mutexes
                        .entry(mutex_id)
                        .or_insert_with(|| PiMutexState {
                            owner: None,
                            waiters: Vec::new(),
                        });
                    entry.owner = Some(cur_tid);
                    if let Some(cur) = sched.tasks.get_mut(&cur_tid) {
                        cur.owned_mutexes.push(mutex_id);
                    }
                    SCHED.unlock_raw();
                    return Ok((false, false));
                }

                // 插入等待边前执行环路检测（覆盖自锁与任意多任务 AB-BA 死锁）
                if would_create_cycle_locked(sched, cur_tid, mutex_id) {
                    SCHED.unlock_raw();
                    return Err(RtMutexError::Deadlock);
                }

                contended = true;
                enqueued = true;
                if let Some(m) = sched.pi_mutexes.get_mut(&mutex_id)
                    && !m.waiters.contains(&cur_tid)
                {
                    m.waiters.push(cur_tid);
                }
                if let Some(cur) = sched.tasks.get_mut(&cur_tid) {
                    cur.waiting_on = Some(mutex_id);
                }
            } else {
                // 已入等待队列并在切换后恢复：严格校验是否已获显式所有权移交
                if owner_opt == Some(cur_tid) {
                    SCHED.unlock_raw();
                    return Ok((contended, boosted));
                }
                if owner_opt.is_none() {
                    let entry = sched
                        .pi_mutexes
                        .entry(mutex_id)
                        .or_insert_with(|| PiMutexState {
                            owner: None,
                            waiters: Vec::new(),
                        });
                    if let Some(pos) = entry.waiters.iter().position(|&t| t == cur_tid) {
                        entry.waiters.remove(pos);
                    }
                    entry.owner = Some(cur_tid);
                    if let Some(cur) = sched.tasks.get_mut(&cur_tid) {
                        cur.waiting_on = None;
                        if !cur.owned_mutexes.contains(&mutex_id) {
                            cur.owned_mutexes.push(mutex_id);
                        }
                    }
                    SCHED.unlock_raw();
                    return Ok((contended, boosted));
                }
                // 非授信伪唤醒：锁仍由他人持有，确保等待边仍在并重新阻塞
                if let Some(m) = sched.pi_mutexes.get_mut(&mutex_id)
                    && !m.waiters.contains(&cur_tid)
                {
                    m.waiters.push(cur_tid);
                }
                if let Some(cur) = sched.tasks.get_mut(&cur_tid) {
                    cur.waiting_on = Some(mutex_id);
                }
            }

            let cur_prio = sched
                .tasks
                .get(&cur_tid)
                .map_or(PRIO_NORMAL, |t| t.effective_prio);

            sched.prepare_fair_block_locked(cur_tid);
            if let Some(cur) = sched.tasks.get_mut(&cur_tid) {
                cur.state = TaskState::Blocked(WaitReason::RtMutex(mutex_id));
            }

            // 若开启 PIP，沿无环所有权链执行有界传递性优先级继承
            let mut kick_mask = 0u16;
            if pip_enabled()
                && propagate_pip_chain_locked(sched, cpu_id, cur_tid, mutex_id, cur_prio, &mut kick_mask)
            {
                boosted = true;
            }

            switch_locked(sched_ptr, SchedReason::Block, false, false, kick_mask);
        }
    }
}

/// 沿 `waiter -> mutex -> owner -> waiting_on -> ...` 传递性传播优先级继承（有界上限 `MAX_PI_CHAIN_DEPTH`）。
fn propagate_pip_chain_locked(
    sched: &mut Scheduler,
    self_cpu: usize,
    trigger_tid: Tid,
    start_mutex: u64,
    donor_prio: u8,
    kick_mask: &mut u16,
) -> bool {
    let mut any_boost = false;
    let mut cur_mutex = start_mutex;
    let policy = sched.policy;

    for _ in 0..MAX_PI_CHAIN_DEPTH {
        let Some(owner_tid) = sched.pi_mutexes.get(&cur_mutex).and_then(|m| m.owner) else {
            break;
        };
        let (owner_eff, next_wait_mutex) = match sched.tasks.get(&owner_tid) {
            Some(t) => (t.effective_prio, t.waiting_on),
            None => break,
        };
        if donor_prio <= owner_eff {
            break;
        }

        if let Some(owner) = sched.tasks.get_mut(&owner_tid) {
            owner.effective_prio = donor_prio;
        }
        sched.sync_pip_fair_boost_locked(owner_tid);
        sched.reposition_if_ready_locked(owner_tid);
        sched.mark_kick_target_locked(self_cpu, owner_tid, kick_mask);
        trace::record(trigger_tid, owner_tid, policy, SchedReason::PipInherit);
        any_boost = true;

        match next_wait_mutex {
            Some(next_mid) => cur_mutex = next_mid,
            None => break,
        }
    }

    any_boost
}

/// `RtMutex::unlock` 调度器侧核心实现：严格核验当前任务即为持锁者、重算释放者有效优先级、
/// 记录 `PipRestore`、显式移交所有权给最高优先级等待者并在必要时触发立即抢占。
pub(crate) fn rt_mutex_unlock(mutex_id: u64) {
    let entry_depth = spinlock::irq_disable_depth();
    unsafe {
        let sched_ptr = SCHED.lock_raw();
        let sched = &mut *sched_ptr;
        let cpu_id = percpu::current_cpu_id();
        let cur_tid = sched.current_tid_on(cpu_id);
        let policy = sched.policy;

        // 0. 严格校验当前任务即为本互斥锁的唯一所有者，防止非法解锁破坏 PI 图与数据互斥
        let owner = sched.pi_mutexes.get(&mutex_id).and_then(|m| m.owner);
        if owner != Some(cur_tid) {
            SCHED.unlock_raw();
            panic!(
                "RtMutex unlock violation: task {} does not own mutex {} (owner={:?})",
                cur_tid, mutex_id, owner
            );
        }

        // 1. 从释放者 owned_mutexes 移除本锁，零堆分配重算剩余持有锁的最大等待者优先级（绝不在 SCHED 锁内 SLUB 分配！）
        if let Some(cur) = sched.tasks.get_mut(&cur_tid)
            && let Some(pos) = cur.owned_mutexes.iter().position(|&m| m == mutex_id)
        {
            cur.owned_mutexes.swap_remove(pos);
        }

        // 2. 基于 base_prio 与剩余仍持有互斥锁的最大等待者优先级精确重算 effective_prio（分块栈上拷贝，零堆分配）
        let (base_prio, old_eff, owned_len) = sched
            .tasks
            .get(&cur_tid)
            .map_or((PRIO_NORMAL, PRIO_NORMAL, 0), |t| {
                (t.base_prio, t.effective_prio, t.owned_mutexes.len())
            });

        let mut recomputed = base_prio;
        if pip_enabled() && owned_len > 0 {
            let mut offset = 0usize;
            while offset < owned_len {
                let mut chunk = [0u64; 32];
                let mut chunk_len = 0usize;
                if let Some(cur) = sched.tasks.get(&cur_tid) {
                    for &mid in cur.owned_mutexes.iter().skip(offset).take(chunk.len()) {
                        chunk[chunk_len] = mid;
                        chunk_len += 1;
                    }
                }
                if chunk_len == 0 {
                    break;
                }
                for &other_mid in &chunk[..chunk_len] {
                    if let Some(other_m) = sched.pi_mutexes.get(&other_mid) {
                        for &wtid in &other_m.waiters {
                            if let Some(wt) = sched.tasks.get(&wtid) {
                                recomputed = recomputed.max(wt.effective_prio);
                            }
                        }
                    }
                }
                offset += chunk_len;
            }
        }
        if recomputed < old_eff {
            if let Some(cur) = sched.tasks.get_mut(&cur_tid) {
                cur.effective_prio = recomputed;
            }
            // 若经 PIP 从 RT 带回落至公平带，必须重锚定冻结的 vruntime/eligible_time 防止垄断公平带 CPU
            if old_eff >= PRIO_RT_LOW && recomputed < PRIO_RT_LOW {
                sched.reanchor_from_rt_to_fair_locked(cur_tid);
            }
            sched.sync_pip_fair_boost_locked(cur_tid);
            trace::record(cur_tid, cur_tid, policy, SchedReason::PipRestore);
        }

        // 3. 挑选本锁等待队列中有效优先级最高者（平局按 FIFO）在 SCHED 内执行显式所有权移交
        let next_owner: Option<Tid> = if let Some(m) = sched.pi_mutexes.get_mut(&mutex_id) {
            if m.waiters.is_empty() {
                m.owner = None;
                None
            } else {
                let mut best_pos = 0usize;
                let mut best_prio = 0u8;
                for (i, &wtid) in m.waiters.iter().enumerate() {
                    let p = sched.tasks.get(&wtid).map_or(0, |t| t.effective_prio);
                    if i == 0 || p > best_prio {
                        best_prio = p;
                        best_pos = i;
                    }
                }
                let chosen = m.waiters.remove(best_pos);
                m.owner = Some(chosen);
                Some(chosen)
            }
        } else {
            None
        };

        if let Some(next_tid) = next_owner {
            // 若该互斥锁仍有其余等待者且 PIP 开启，确保新持锁者继承剩余等待者最高优先级
            let mut rem_max_prio = 0u8;
            if pip_enabled()
                && let Some(m) = sched.pi_mutexes.get(&mutex_id)
            {
                for &wtid in &m.waiters {
                    if let Some(wt) = sched.tasks.get(&wtid) {
                        rem_max_prio = rem_max_prio.max(wt.effective_prio);
                    }
                }
            }

            let mut next_boosted = false;
            if let Some(nt) = sched.tasks.get_mut(&next_tid) {
                nt.waiting_on = None;
                if !nt.owned_mutexes.contains(&mutex_id) {
                    nt.owned_mutexes.push(mutex_id);
                }
                if rem_max_prio > nt.effective_prio {
                    nt.effective_prio = rem_max_prio;
                    next_boosted = true;
                    trace::record(cur_tid, next_tid, policy, SchedReason::PipInherit);
                }
            }
            if next_boosted {
                sched.sync_pip_fair_boost_locked(next_tid);
            }
            let mut kick_mask = 0u16;
            let _ = sched.wake_task_for_reason_locked(
                cpu_id,
                next_tid,
                WakeTarget::Blocked(WaitReason::RtMutex(mutex_id)),
                &mut kick_mask,
            );
            sched.sync_atomic_counters();
            if sched.should_preempt_for_wakeup_on_cpu(cpu_id, next_owner) {
                switch_or_defer_locked(sched_ptr, entry_depth, SchedReason::Wake, kick_mask);
            } else {
                SCHED.unlock_raw();
                send_resched_ipis(kick_mask);
            }
            return;
        } else {
            // 无等待者且已释放：清理 PI 表项，防止临时互斥锁造成内存残留
            sched.pi_mutexes.remove(&mutex_id);
        }

        sched.sync_atomic_counters();

        // 4. 若当前核有更高优先级就绪任务满足策略感知抢占条件（RT/MLFQ/EEVDF），立即抢占或安全延迟重调度
        if sched.should_preempt_for_wakeup_on_cpu(cpu_id, None) {
            switch_or_defer_locked(sched_ptr, entry_depth, SchedReason::Wake, 0);
        } else {
            SCHED.unlock_raw();
        }
    }
}

/// 返回当前运行任务的 TID（每核 O(1) 单指令无锁读取 `gs:[0x30]`）。
#[inline]
pub fn current_tid() -> Tid {
    if !is_active() {
        return 0;
    }
    percpu::current_tid()
}

/// 无锁读取当前运行任务的 TID（供 `#PF` / 异常审计热路径使用，每核 O(1) 读取 `gs:[0x30]`）。
#[inline]
pub fn current_tid_lockfree() -> Tid {
    if !is_active() {
        return 0;
    }
    percpu::current_tid()
}

/// 唤醒正在 `waitpid` (`WaitReason::ChildExit(parent_tid)`) 阻塞等待任意子进程退出的父进程。
#[allow(dead_code)]
pub fn wake_parent_for_child_exit(parent_tid: Tid) {
    if !is_active() || parent_tid == IDLE_TID {
        return;
    }
    let entry_depth = spinlock::irq_disable_depth();
    unsafe {
        let sched_ptr = SCHED.lock_raw();
        let sched = &mut *sched_ptr;
        let cpu_id = percpu::current_cpu_id();
        let mut kick_mask = 0u16;
        let woke = sched.wake_task_for_reason_locked(
            cpu_id,
            parent_tid,
            WakeTarget::Blocked(WaitReason::ChildExit(parent_tid)),
            &mut kick_mask,
        );
        sched.sync_atomic_counters();
        if woke && sched.should_preempt_for_wakeup_on_cpu(cpu_id, Some(parent_tid)) {
            switch_or_defer_locked(sched_ptr, entry_depth, SchedReason::Wake, kick_mask);
        } else {
            SCHED.unlock_raw();
            send_resched_ipis(kick_mask);
        }
    }
}

/// 查询 `child_tid` 是否为 `parent_tid` 的活跃直接用户子进程。
pub fn is_direct_user_child(parent_tid: Tid, child_tid: Tid) -> bool {
    if !is_active() {
        return false;
    }
    let sched = SCHED.lock();
    sched.tasks.get(&child_tid).is_some_and(|t| {
        t.state != TaskState::Exited
            && t.user_proc
                .as_ref()
                .is_some_and(|p| p.parent_pid() == parent_tid)
    })
}

/// 查询 `parent_tid` 当前是否存在任意活跃直接用户子进程。
pub fn has_any_direct_user_child(parent_tid: Tid) -> bool {
    if !is_active() {
        return false;
    }
    let sched = SCHED.lock();
    sched.tasks.values().any(|t| {
        t.state != TaskState::Exited
            && t.user_proc
                .as_ref()
                .is_some_and(|p| p.parent_pid() == parent_tid)
    })
}

/// 当父进程退出时，将其全部尚存的直接子进程标记为孤儿（`parent_pid = 0`），以便子进程退出后自动回收零僵尸泄露。
#[allow(dead_code)]
pub fn reparent_children_to_orphan(dying_parent_tid: Tid) {
    if !is_active() || dying_parent_tid == IDLE_TID {
        return;
    }
    let sched = SCHED.lock();
    for t in sched.tasks.values() {
        if let Some(ref proc) = t.user_proc
            && proc.parent_pid() == dying_parent_tid
        {
            proc.mark_orphaned();
        }
    }
}

/// 获取当前 CPU 正在运行任务的 Ring 3 进程控制块句柄（内核线程返回 `None`）。
pub fn current_user_proc() -> Option<Arc<crate::user::UserProcess>> {
    if !is_active() {
        return None;
    }
    let sched = SCHED.lock();
    let cpu_id = percpu::current_cpu_id();
    let cur_tid = sched.current_tid_on(cpu_id);
    sched
        .tasks
        .get(&cur_tid)
        .and_then(|t| t.user_proc.as_ref().map(Arc::clone))
}

/// 供 `SYS_EXECVE` / `SYS_FEXECVE` 原子切换当前任务的 `pml4_phys`、`pcid` 并立即加载新 `CR3`（关中断持 `SCHED` 锁执行，杜绝中途抢占回载旧页表）。
pub fn update_current_address_space(new_pml4: PhysAddr, new_pcid: u16) {
    if !is_active() {
        return;
    }
    let mut sched = SCHED.lock();
    let cpu_id = percpu::current_cpu_id();
    let cur_tid = sched.current_tid_on(cpu_id);
    if let Some(task) = sched.tasks.get_mut(&cur_tid) {
        task.pml4_phys = new_pml4;
        task.pcid = new_pcid;
    }
    vmm::switch_cr3(new_pml4, new_pcid, true);
}

/// 供 `#PF` 异常处理程序在关中断上下文中非阻塞访问本核当前用户地址空间并处理 CoW / Demand Paging。
///
/// 全程不触碰 `SCHED` 锁，仅通过每核 `PerCpu.current_user_proc_ptr` (`gs:[0x60]`) 与 `AddressSpace::try_lock()` 避免死锁。
pub fn try_handle_current_user_pf(cr2: u64, error_code: u64) -> Result<UserPfOutcome, &'static str> {
    let ptr = percpu::current_user_proc_ptr();
    if ptr == 0 {
        return Ok(UserPfOutcome::Denied("no active user address space"));
    }
    // SAFETY: 在 `#PF`（中断门 `IF=0`）中本核当前任务不会被切走或回收，其 `Box<Task>` 持续拥有该 `Arc<UserProcess>`。
    let proc_ref: &crate::user::UserProcess = unsafe { &*(ptr as *const crate::user::UserProcess) };
    let Some(mut as_guard) = proc_ref.address_space.try_lock() else {
        return Ok(UserPfOutcome::Retry);
    };
    as_guard.try_handle_user_page_fault(cr2, error_code)
}

/// 供 `#PF` 异常处理程序在释放 `PfDepthGuard` 并恢复开中断 (`IF=1`) 后执行休眠态文件映射调页。
pub fn handle_current_user_file_pf(
    page_va: u64,
    is_write: bool,
) -> Result<(), crate::mm::address_space::FilePfError> {
    let Some(proc) = current_user_proc() else {
        return Err(crate::mm::address_space::FilePfError::Denied(
            "no active user process for file #PF",
        ));
    };
    crate::mm::address_space::handle_file_page_in(&proc.address_space, page_va, is_write)
}

/// 返回当前运行任务的 AI Agent QoS 调度角色。
#[inline]
pub fn current_agent_role() -> task::AgentRole {
    if !is_active() {
        return task::AgentRole::Worker;
    }
    let sched = SCHED.lock();
    let cpu_id = percpu::current_cpu_id();
    let cur_tid = sched.current_tid_on(cpu_id);
    sched
        .tasks
        .get(&cur_tid)
        .map_or(task::AgentRole::Worker, |t| t.agent_role)
}

/// 单调调整当前任务的 AI Agent QoS 调度角色（只降不升：仅允许向更低权重角色降权，提权返回 `Err(())`）。
/// 降权后同步更新 `base_prio`/`effective_prio`/`base_weight`/MLFQ 队列级数并按当前策略立即检查重调度。
pub fn set_current_agent_role(new_role: task::AgentRole) -> Result<task::AgentRole, ()> {
    if !is_active() {
        return Err(());
    }
    let need_resched = {
        let mut sched = SCHED.lock();
        let cpu_id = percpu::current_cpu_id();
        let cur = sched.current_tid_on(cpu_id);
        let policy = sched.policy;

        let (cur_role, owned_len) = match sched.tasks.get(&cur) {
            Some(t) => (t.agent_role, t.owned_mutexes.len()),
            None => return Err(()),
        };
        // 严格单调降权规则：Coordinator(0) -> Worker(1) -> IdleGc(2)；禁止逆向提权！
        if (new_role as u8) < (cur_role as u8) {
            return Err(());
        }

        let new_base_prio = new_role.base_prio();
        let mut eff = new_base_prio;
        if pip_enabled() && owned_len > 0 {
            let mut offset = 0usize;
            while offset < owned_len {
                let mut chunk = [0u64; 32];
                let mut chunk_len = 0usize;
                if let Some(t) = sched.tasks.get(&cur) {
                    for &mid in t.owned_mutexes.iter().skip(offset).take(chunk.len()) {
                        chunk[chunk_len] = mid;
                        chunk_len += 1;
                    }
                }
                if chunk_len == 0 {
                    break;
                }
                for &mid in &chunk[..chunk_len] {
                    if let Some(m) = sched.pi_mutexes.get(&mid) {
                        for &wtid in &m.waiters {
                            if let Some(wt) = sched.tasks.get(&wtid) {
                                eff = eff.max(wt.effective_prio);
                            }
                        }
                    }
                }
                offset += chunk_len;
            }
        }

        {
            let Some(t) = sched.tasks.get_mut(&cur) else {
                return Err(());
            };
            let new_base_weight = weight_for_nice(new_role.nice());
            t.agent_role = new_role;
            t.base_prio = new_base_prio;
            t.effective_prio = eff;
            t.nice = new_role.nice();
            t.base_weight = new_base_weight;
            t.slice_ticks = new_role.slice_ticks();
            t.vtime_rem = 0;
            if eff <= new_base_prio {
                t.weight = t.base_weight;
                let vslice = calc_vslice(t.slice_ticks, t.weight);
                t.vdeadline = t.eligible_time.saturating_add(vslice);
                if new_role == AgentRole::IdleGc {
                    t.mlfq_level = 3;
                    t.saved_mlfq_level = None;
                    t.quantum_remaining = MlfqRunQueue::quantum_for_level(3);
                }
            }
        }
        if eff > new_base_prio {
            sched.sync_pip_fair_boost_locked(cur);
        }

        // 在 sync_pip_fair_boost_locked 之后再快照 (ve, vd, lvl) 以避免使用过时字段
        let (cur_ve, cur_vd, cur_lvl) = match sched.tasks.get(&cur) {
            Some(t) => (t.eligible_time, t.vdeadline, t.mlfq_level),
            None => return Err(()),
        };

        let sched_ref = &mut *sched;
        let (rf_buf, rf_len) = sched_ref.running_fair_tids();
        sched_ref.should_preempt_for_rt_on_cpu(cpu_id)
            || match policy {
                SchedPolicy::Eevdf => sched_ref.eevdf.should_preempt_current_for_cpu(
                    &sched_ref.tasks,
                    &rf_buf[..rf_len],
                    cur_ve,
                    cur_vd,
                    cpu_id,
                ),
                SchedPolicy::Mlfq => {
                    sched_ref
                        .mlfq
                        .has_higher_than_for_cpu(&sched_ref.tasks, cur_lvl, cpu_id)
                }
                SchedPolicy::Rr => false,
            }
    };
    if need_resched {
        percpu::current().need_resched.store(true, Ordering::Release);
        resched_if_needed();
    }
    Ok(new_role)
}

/// 更新当前任务的 CPU 亲和性位图 `mask`（返回旧位图）；若当前执行核不在 `mask` 内，立即安全迁移至目标 CPU。
/// 严格校验 `mask` 至少包含一个当前在线 CPU（`mask & online_mask != 0`），绝不允许将任务钉扎到离线核。
pub fn set_current_cpu_mask(mask: u16) -> u16 {
    if !is_active() {
        return u16::MAX;
    }
    let requested_mask = if mask == 0 { u16::MAX } else { mask };
    let (prev_mask, eff_mask, need_migrate) = {
        let mut sched = SCHED.lock();
        let cpu_id = percpu::current_cpu_id();
        let cur_tid = sched.current_tid_on(cpu_id);

        let mut online_mask = 0u16;
        for c in 0..MAX_CPUS.min(16) {
            if sched.cpu_sched_ready[c]
                || percpu::get(c).is_some_and(|p| p.online.load(Ordering::Acquire))
            {
                online_mask |= 1u16 << c;
            }
        }
        if online_mask == 0 {
            online_mask = 1;
        }

        let prev = sched.tasks.get(&cur_tid).map_or(u16::MAX, |t| t.cpu_mask);
        if (requested_mask & online_mask) == 0 {
            return prev;
        }

        if let Some(t) = sched.tasks.get_mut(&cur_tid) {
            if t.is_idle {
                return t.cpu_mask;
            }
            t.cpu_mask = requested_mask;
        }
        let on_allowed = cpu_id < 16 && (requested_mask & (1u16 << cpu_id)) != 0;
        (prev, requested_mask, !on_allowed)
    };
    if need_migrate {
        while {
            let c = percpu::current_cpu_id();
            c >= 16 || (eff_mask & (1u16 << c)) == 0
        } {
            yield_now();
        }
    }
    prev_mask
}

/// 将当前任务钉扎到指定逻辑 CPU `cpu_id`（返回原 `cpu_mask`；保证返回时已在目标 CPU 上运行）。
pub fn pin_current_to_cpu(cpu_id: usize) -> u16 {
    let target = if cpu_id < 16 { 1u16 << cpu_id } else { 1u16 << 0 };
    set_current_cpu_mask(target)
}

/// 返回当前运行任务累计执行的时钟滴答数（供确定性 CPU-hog 负载使用）。
#[inline]
pub fn current_ticks_run() -> u64 {
    if !is_active() {
        return 0;
    }
    let sched = SCHED.lock();
    let cpu_id = percpu::current_cpu_id();
    let cur_tid = sched.current_tid_on(cpu_id);
    sched.tasks.get(&cur_tid).map_or(0, |t| t.ticks_run)
}

/// 导出所有活跃任务的只读快照列表（供 `ps` 与 M4 HUD 使用）。
pub fn task_snapshots() -> Vec<TaskSnapshot> {
    let sched = SCHED.lock();
    let mut out = Vec::with_capacity(sched.tasks.len());
    for task in sched.tasks.values() {
        out.push(TaskSnapshot::from_task(task));
    }
    out
}

/// 返回调度器综合状态快照（供 `sched status` 与 HUD 使用）。
pub fn status() -> SchedStatus {
    let sched = SCHED.lock();
    let cpu_id = percpu::current_cpu_id();
    let runnable_normal = match sched.policy {
        SchedPolicy::Eevdf => sched.eevdf.len(),
        SchedPolicy::Mlfq => sched.mlfq.len(),
        SchedPolicy::Rr => sched.rr.len(),
    };
    SchedStatus {
        policy: sched.policy,
        current_tid: sched.current_tid_on(cpu_id),
        total_tasks: sched.tasks.len(),
        runnable_normal,
        runnable_rt: sched.rt_queue.len(),
        sleeping: sched.sleepers.len(),
        total_switches: sched.total_switches,
        avg_vruntime: sched.eevdf.avg_vruntime,
        pip_enabled: pip_enabled(),
        trace: trace::stats(),
    }
}

/// 导出所有已发现逻辑 CPU 的实时多核调度快照（供 F3 HUD 与 `smp` 命令使用）。
pub fn cpu_snapshots() -> Vec<CpuSchedSnapshot> {
    let total = smp::total_cpu_count().min(MAX_CPUS);
    let mut out = Vec::with_capacity(total);
    let sched = SCHED.lock();
    for c in 0..total {
        let Some(pcpu) = percpu::get(c) else {
            continue;
        };
        let online = pcpu.online.load(Ordering::Acquire);
        let running_tid = if sched.initialized && sched.cpu_sched_ready[c] {
            sched.current_per_cpu[c]
        } else {
            pcpu.current_tid.load(Ordering::Acquire)
        };
        let mut name_buf = [0u8; 24];
        let (name_len, running_is_idle) = if let Some(t) = sched.tasks.get(&running_tid) {
            let bytes = t.name().as_bytes();
            let len = bytes.len().min(name_buf.len());
            name_buf[..len].copy_from_slice(&bytes[..len]);
            (len, t.is_idle)
        } else {
            let fallback = b"boot";
            let len = fallback.len();
            name_buf[..len].copy_from_slice(fallback);
            (len, !online)
        };
        out.push(CpuSchedSnapshot {
            cpu_id: pcpu.cpu_id,
            lapic_id: pcpu.lapic_id,
            online,
            running_tid,
            name_buf,
            name_len,
            running_is_idle,
            busy_ticks: pcpu.busy_ticks.load(Ordering::Relaxed),
            idle_ticks: pcpu.idle_ticks.load(Ordering::Relaxed),
            switches: pcpu.switches.load(Ordering::Relaxed),
            lapic_ticks: pcpu.lapic_ticks.load(Ordering::Relaxed),
            ipi_tlb: pcpu.ipi_tlb_count.load(Ordering::Relaxed),
            ipi_resched: pcpu.ipi_resched_count.load(Ordering::Relaxed),
        });
    }
    out
}

/// 无锁汇总所有在线 CPU 累计收到的 `IPI_RESCHED (0xF1)` 次数。
#[inline]
pub fn total_ipi_resched() -> u64 {
    let total = smp::total_cpu_count().min(MAX_CPUS);
    let mut sum = 0u64;
    for c in 0..total {
        if let Some(pcpu) = percpu::get(c) {
            sum = sum.saturating_add(pcpu.ipi_resched_count.load(Ordering::Relaxed));
        }
    }
    sum
}

/// 自检辅助：尝试用不匹配的 `WakeTarget::Sleeping` 唤醒阻塞任务（必须拒绝并返回 `false`）。
pub(crate) fn try_wake_non_matching_for_test(tid: Tid) -> bool {
    let mut sched = SCHED.lock();
    let cpu_id = percpu::current_cpu_id();
    let mut kick_mask = 0u16;
    let woke = sched.wake_task_for_reason_locked(cpu_id, tid, WakeTarget::Sleeping, &mut kick_mask);
    sched.sync_atomic_counters();
    drop(sched);
    send_resched_ipis(kick_mask);
    woke
}

/// 自检辅助：向处于 `Blocked(_)` 的任务注入一次无授信伪唤醒（不移交锁/信号量令牌），
/// 用于实测 `RtMutex::lock` 与 `Semaphore::down` 循环面对伪唤醒时的安全重阻塞能力。
pub(crate) fn inject_spurious_wake_for_test(tid: Tid) -> bool {
    let mut sched = SCHED.lock();
    let cpu_id = percpu::current_cpu_id();
    let is_blocked = sched
        .tasks
        .get(&tid)
        .is_some_and(|t| matches!(t.state, TaskState::Blocked(_)));
    if !is_blocked {
        return false;
    }
    let mut kick_mask = 0u16;
    let woke = sched.transition_to_ready_locked(cpu_id, tid, &mut kick_mask);
    sched.sync_atomic_counters();
    drop(sched);
    send_resched_ipis(kick_mask);
    woke
}

/// 自检辅助：查询当前 EEVDF 就绪队列预分配容量（核验热切换不丢失预分配容量）。
#[cfg_attr(not(feature = "qemu-test"), allow(dead_code))]
pub(crate) fn eevdf_queue_capacity() -> usize {
    SCHED.lock().eevdf.capacity()
}

/// 自检辅助：验证 TID 分配器在 `u32::MAX - 1` 边界环绕跳过活跃 TID 并避开 `0`/`1`/`u32::MAX`。
pub(crate) fn verify_tid_wrap_collision_free() -> bool {
    // 模拟接近 u32::MAX - 1 且 TID 2、3 均被占用
    let step1 = find_free_tid(MAX_DYNAMIC_TID, 16, |t| t == 2 || t == 3);
    if step1 != Some((MAX_DYNAMIC_TID, MIN_DYNAMIC_TID)) {
        return false;
    }
    let step2 = find_free_tid(MIN_DYNAMIC_TID, 16, |t| t == 2 || t == 3);
    if step2 != Some((4, 5)) {
        return false;
    }
    // 模拟全部槽位耗尽时干净返回 None
    let exhausted = find_free_tid(MIN_DYNAMIC_TID, 8, |_| true);
    exhausted.is_none()
}
