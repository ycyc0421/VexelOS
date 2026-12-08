//! VexelOS M2 抢占式多任务调度器核心（EEVDF / MLFQ / RR 热切换 + RT/PIP 优先调度带）。
//!
//! 架构要点：
//! - 严格遵循 Linux `context_switch` + `finish_task_switch` 跨栈锁交接协议：
//!   切出任务持有 `SCHED` 锁（`IF=0`, `IRQ_DISABLE_DEPTH=1`）并在自身栈上保存进入前的 `IF` 状态；
//!   切入任务在 `switch_context` 之后或 `task_entry_trampoline` 入口完成清理、恢复自身 `IF` 并释放 `SCHED` 锁；
//! - PIT IRQ0 抢占路径严格在进入 [`on_timer_tick`] **之前** 由 `arch/idt.rs` 发送 8259A EOI；
//! - 退出任务的受保护内核栈绝不在自身栈上释放，而是经 `finish_task_switch` 移交 `reap_queue` 延迟回收；
//! - RT/PIP 优先调度带（`effective_prio > PRIO_NORMAL`）独立于常规策略队列，确保火星探路者优先级反转
//!   与 PIP 恢复在 `EEVDF` / `MLFQ` / `RR` 三种策略下均具备 100% 确定性；
//! - 统一管理 `RtMutex` 所有权图与有界深度（16 跳）传递性优先级继承链，彻底消除多锁互锁死锁。

pub mod demo;
pub mod eevdf;
pub mod mlfq;
pub mod rr;
pub mod switch;
pub mod task;
pub mod trace;

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use crate::arch::{self, pit};
use crate::mm::vmm::VmmError;
use crate::sched::eevdf::{EevdfRunQueue, calc_vslice, weight_for_nice};
use crate::sched::mlfq::MlfqRunQueue;
use crate::sched::rr::{RR_QUANTUM_TICKS, RrRunQueue};
use crate::sched::task::{
    CpuContext, GuardedStack, PRIO_IDLE, PRIO_NORMAL, SpawnConfig, Task, TaskSnapshot, TaskState,
    Tid, WaitReason,
};
use crate::sched::trace::{SchedPolicy, SchedReason, TraceStats};
use crate::sync::spinlock::{self, IrqSpinLock};
use crate::sync::{pip_enabled};

/// 空闲任务固定 TID（0）。
pub const IDLE_TID: Tid = 0;
/// 交互式 Shell / 初始任务固定 TID（1）。
pub const INIT_TID: Tid = 1;
/// 传递性优先级继承链最大遍历深度（防循环死锁边界）。
const MAX_PI_CHAIN_DEPTH: usize = 16;

/// `RtMutex` 在调度器 PI 图中的运行时状态。
struct PiMutexState {
    owner: Option<Tid>,
    waiters: Vec<Tid>,
}

/// 调度器全局核心状态（受 `SCHED` `IrqSpinLock` 保护）。
struct Scheduler {
    initialized: bool,
    policy: SchedPolicy,
    current_tid: Tid,
    next_tid: Tid,
    tasks: BTreeMap<Tid, Box<Task>>,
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
    /// 刚通过 `exit_current` 切出的待移交任务 TID（在切入侧 `finish_task_switch` 中摘除并入回收队列）。
    pending_exited_tid: Option<Tid>,
    /// 已完全切离、等待在开中断无锁上下文释放受保护栈的已退出任务队列。
    reap_queue: Vec<(GuardedStack, Box<Task>)>,
    total_switches: u64,
}

impl Scheduler {
    const fn new() -> Self {
        Self {
            initialized: false,
            policy: SchedPolicy::Eevdf,
            current_tid: IDLE_TID,
            next_tid: INIT_TID + 1,
            tasks: BTreeMap::new(),
            rt_queue: Vec::new(),
            eevdf: EevdfRunQueue::new(),
            mlfq: MlfqRunQueue::new(),
            rr: RrRunQueue::new(),
            sleepers: Vec::new(),
            join_waiters: BTreeMap::new(),
            pi_mutexes: BTreeMap::new(),
            pending_exited_tid: None,
            reap_queue: Vec::new(),
            total_switches: 0,
        }
    }

    #[inline]
    fn sync_atomic_counters(&self) {
        let runnable = self.rt_queue.len()
            + match self.policy {
                SchedPolicy::Eevdf => self.eevdf.len(),
                SchedPolicy::Mlfq => self.mlfq.len(),
                SchedPolicy::Rr => self.rr.len(),
            };
        RUNNABLE_NON_IDLE.store(runnable, Ordering::Release);
        ACTIVE_TASK_COUNT.store(self.tasks.len(), Ordering::Release);
        TOTAL_SWITCHES.store(self.total_switches, Ordering::Release);
        ACTIVE_POLICY_CODE.store(policy_to_u8(self.policy), Ordering::Release);
    }

    /// 将处于 `Ready` 状态的非空闲任务插入 RT 优先带或当前活跃常规策略队列。
    fn enqueue_ready_locked(&mut self, tid: Tid) {
        if tid == IDLE_TID {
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

    /// 从 RT/PIP 优先带中挑选最高 `effective_prio` 的任务（平局按 FIFO 顺序）。
    fn pick_rt_next_locked(&mut self) -> Option<Tid> {
        if self.rt_queue.is_empty() {
            return None;
        }
        let mut best_pos = 0usize;
        let mut best_prio = 0u8;
        for (i, &tid) in self.rt_queue.iter().enumerate() {
            let p = self.tasks.get(&tid).map_or(0, |t| t.effective_prio);
            if i == 0 || p > best_prio {
                best_prio = p;
                best_pos = i;
            }
        }
        Some(self.rt_queue.remove(best_pos))
    }

    /// 查询 RT 优先带中当前最高有效优先级（若队列为空返回 0）。
    fn highest_rt_ready_prio(&self) -> u8 {
        let mut max_p = 0u8;
        for &tid in &self.rt_queue {
            if let Some(t) = self.tasks.get(&tid) {
                max_p = max_p.max(t.effective_prio);
            }
        }
        max_p
    }

    /// 按“RT/PIP 优先带 -> 当前活跃常规策略 -> None (回退 idle)”挑选下一个运行任务。
    fn pick_next_locked(&mut self) -> Option<Tid> {
        if let Some(rt_tid) = self.pick_rt_next_locked() {
            return Some(rt_tid);
        }
        match self.policy {
            SchedPolicy::Eevdf => self.eevdf.pick_next(&self.tasks),
            SchedPolicy::Mlfq => self.mlfq.pick_next(),
            SchedPolicy::Rr => self.rr.pick_next(),
        }
    }

    /// 唤醒单个非运行任务（更新状态、EEVDF/MLFQ 唤醒记账并入就绪队列）。
    fn wake_task_locked(&mut self, tid: Tid) -> bool {
        if tid == IDLE_TID {
            return false;
        }
        let avg_v = self.eevdf.avg_vruntime;
        let policy = self.policy;
        let Some(task) = self.tasks.get_mut(&tid) else {
            return false;
        };
        match task.state {
            TaskState::Blocked(_) | TaskState::Sleeping { .. } => {
                task.state = TaskState::Ready;
                match policy {
                    SchedPolicy::Eevdf => eevdf::place_entity(task, avg_v),
                    SchedPolicy::Mlfq => {
                        task.quantum_remaining = MlfqRunQueue::quantum_for_level(task.mlfq_level);
                    }
                    SchedPolicy::Rr => {
                        task.quantum_remaining = RR_QUANTUM_TICKS;
                    }
                }
            }
            _ => return false,
        }
        self.enqueue_ready_locked(tid);
        trace::record(self.current_tid, tid, self.policy, SchedReason::Wake);
        true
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

    /// 判断当前是否有更高优先级任务需要立即抢占 `current_tid`。
    fn should_preempt_for_rt(&self) -> bool {
        let cur_tid = self.current_tid;
        let highest_rt = self.highest_rt_ready_prio();
        if highest_rt <= PRIO_NORMAL {
            return false;
        }
        if cur_tid == IDLE_TID {
            return true;
        }
        let cur_prio = self.tasks.get(&cur_tid).map_or(0, |t| t.effective_prio);
        highest_rt > cur_prio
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

static SCHED: IrqSpinLock<Scheduler> = IrqSpinLock::new(Scheduler::new());
static SCHED_ACTIVE: AtomicBool = AtomicBool::new(false);
static RUNNABLE_NON_IDLE: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_TASK_COUNT: AtomicUsize = AtomicUsize::new(0);
static TOTAL_SWITCHES: AtomicU64 = AtomicU64::new(0);
static ACTIVE_POLICY_CODE: AtomicU8 = AtomicU8::new(0);
/// 当前正在阻塞等待键盘输入的 Shell TID（`u32::MAX` 表示无等待者）。
static INPUT_WAITER_TID: AtomicU32 = AtomicU32::new(u32::MAX);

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
#[allow(dead_code)]
pub fn total_switches() -> u64 {
    TOTAL_SWITCHES.load(Ordering::Acquire)
}

/// 无锁检查是否存在非空闲可运行任务（供 `idle` 任务在 `cli` 保护下安全检测）。
#[inline]
fn has_runnable_non_idle() -> bool {
    RUNNABLE_NON_IDLE.load(Ordering::Acquire) > 0
}

/// 切入任务侧必须执行的 Linux `finish_task_switch` 清理逻辑（此时 `SCHED` 仍处于持锁关中断状态）。
fn finish_task_switch_locked(sched: &mut Scheduler) {
    if let Some(exited_tid) = sched.pending_exited_tid.take()
        && let Some(mut boxed_task) = sched.tasks.remove(&exited_tid)
        && let Some(stack) = boxed_task.stack.take()
    {
        sched.reap_queue.push((stack, boxed_task));
    }
    sched.sync_atomic_counters();
}

/// 新任务首次被调度器切入时的统一汇编目标入口。
///
/// 约定：进入时由前序任务经 `switch_context` / `enter_first_task` 交接持有 `SCHED` 锁
/// （`IF == 0`、`IRQ_DISABLE_DEPTH == 1`）；本入口负责完成 `finish_task_switch`、
/// 将本任务恢复状态设为开中断（`true`）并释放 `SCHED` 锁，随后执行任务闭包并在返回后调用 [`exit_current`]。
extern "C" fn task_entry_trampoline() -> ! {
    let entry_fn = unsafe {
        let sched = &mut *SCHED.data_ptr_held();
        finish_task_switch_locked(sched);
        let cur_tid = sched.current_tid;
        let entry = sched.tasks.get_mut(&cur_tid).and_then(|t| t.entry.take());
        spinlock::set_outermost_irq_enabled(true);
        SCHED.unlock_raw();
        entry
    };

    reap_exited();

    if let Some(f) = entry_fn {
        f();
    }

    exit_current();
}

/// 核心调度切换例程：必须在已通过 `SCHED.lock_raw()` 持锁且 `IRQ_DISABLE_DEPTH == 1` 时调用。
///
/// 返回时 `SCHED` 锁已释放，且 `RFLAGS.IF` 与 `IRQ_DISABLE_DEPTH` 已恢复至当前任务切出前状态。
unsafe fn switch_locked(sched_ptr: *mut Scheduler, reason: SchedReason, requeue_current: bool) {
    let saved_irq = spinlock::read_outermost_irq_enabled();
    assert_eq!(
        spinlock::irq_disable_depth(),
        1,
        "schedule() must not be called while holding another IrqSpinLock"
    );

    let sched = unsafe { &mut *sched_ptr };
    let prev_tid = sched.current_tid;

    if requeue_current && prev_tid != IDLE_TID {
        if let Some(prev_task) = sched.tasks.get_mut(&prev_tid)
            && prev_task.state == TaskState::Running
        {
            prev_task.state = TaskState::Ready;
            sched.enqueue_ready_locked(prev_tid);
        }
    } else if prev_tid == IDLE_TID
        && let Some(idle_task) = sched.tasks.get_mut(&IDLE_TID)
    {
        idle_task.state = TaskState::Ready;
    }

    let next_tid = sched.pick_next_locked().unwrap_or(IDLE_TID);

    if next_tid == prev_tid {
        if let Some(cur) = sched.tasks.get_mut(&prev_tid) {
            cur.state = TaskState::Running;
        }
        sched.sync_atomic_counters();
        unsafe {
            SCHED.unlock_raw();
        }
        return;
    }

    let policy = sched.policy;
    sched.current_tid = next_tid;
    sched.total_switches = sched.total_switches.saturating_add(1);
    if let Some(next_task) = sched.tasks.get_mut(&next_tid) {
        next_task.state = TaskState::Running;
        next_task.switches = next_task.switches.saturating_add(1);
    }
    sched.sync_atomic_counters();

    trace::record(prev_tid, next_tid, policy, reason);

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

    // --- 执行流已切换回本任务的栈 ---
    let sched_resumed = unsafe { &mut *SCHED.data_ptr_held() };
    finish_task_switch_locked(sched_resumed);
    spinlock::set_outermost_irq_enabled(saved_irq);
    unsafe {
        SCHED.unlock_raw();
    }

    if saved_irq {
        reap_exited();
    }
}

/// TID 0 (`idle`) 专用空闲循环：安全回收已退出栈并利用原子 `sti; hlt` 等待下一次中断。
fn idle_task_loop() {
    loop {
        reap_exited();

        arch::cli();
        if has_runnable_non_idle() {
            arch::sti();
            yield_now();
            continue;
        }
        // Intel SDM 规范：`sti` 后的紧邻指令处于中断阴影窗口内，故 `sti; hlt` 原子开中断并休眠，
        // 绝不在检查可运行队列与进入 `hlt` 之间丢失任何唤醒 IRQ（PIT 100 Hz / PS/2 IRQ1）。
        unsafe {
            core::arch::asm!("sti; hlt", options(nomem, nostack));
        }

        if has_runnable_non_idle() {
            yield_now();
        }
    }
}

/// 初始化 M2 调度器：创建 TID 0 (`idle`) 与 TID 1 (`init_name`) 受保护内核栈并单向切入多任务执行。
///
/// 永不返回；`init_entry` 将在 TID 1 的 16 KiB 受保护内核栈上以开中断状态运行。
pub fn start_multitasking<F>(init_name: &str, init_entry: F) -> !
where
    F: FnOnce() + Send + 'static,
{
    let idle_stack = GuardedStack::alloc().expect("sched: failed to allocate idle guarded stack");
    let init_stack = GuardedStack::alloc().expect("sched: failed to allocate init guarded stack");
    let tramp = task_entry_trampoline as *const () as usize as u64;

    let idle_cfg = SpawnConfig {
        base_prio: PRIO_IDLE,
        nice: 19,
        slice_ticks: 1,
    };
    let init_cfg = SpawnConfig::default();
    let init_weight = weight_for_nice(init_cfg.nice);
    let init_vslice = calc_vslice(init_cfg.slice_ticks, init_weight);

    let idle_task = Box::new(Task::new(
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
    ));

    let mut init_task = Box::new(Task::new(
        INIT_TID,
        init_name,
        init_cfg,
        init_weight,
        0,
        init_vslice,
        MlfqRunQueue::quantum_for_level(0),
        init_stack,
        tramp,
        Box::new(init_entry),
    ));
    init_task.state = TaskState::Running;
    init_task.switches = 1;

    let next_ctx: *const CpuContext = unsafe {
        let sched_ptr = SCHED.lock_raw();
        let sched = &mut *sched_ptr;
        sched.initialized = true;
        sched.policy = SchedPolicy::Eevdf;
        sched.current_tid = INIT_TID;
        sched.next_tid = INIT_TID + 1;
        // 预分配调度队列容量，彻底消除运行期热路径扩容导致的抖动与堆分配
        sched.rt_queue.reserve(32);
        sched.eevdf.reserve(32);
        sched.mlfq.reserve(32);
        sched.rr.reserve(32);
        sched.sleepers.reserve(32);
        sched.reap_queue.reserve(32);

        sched.tasks.insert(IDLE_TID, idle_task);
        sched.tasks.insert(INIT_TID, init_task);
        sched.sync_atomic_counters();
        SCHED_ACTIVE.store(true, Ordering::Release);

        &sched.tasks.get(&INIT_TID).expect("init task missing").ctx as *const CpuContext
    };

    // SAFETY: 当前持有 `SCHED` 锁（IF=0, depth=1），`task_entry_trampoline` 将对称完成 `finish_task_switch` 与解锁。
    unsafe {
        switch::enter_first_task(next_ctx);
    }
}

/// 派生新的内核任务（默认 `PRIO_NORMAL`、`nice = 0`、`slice = 4 ticks`）。
pub fn spawn<F>(name: &str, entry: F) -> Result<Tid, VmmError>
where
    F: FnOnce() + Send + 'static,
{
    spawn_with_config(name, SpawnConfig::default(), entry)
}

/// 按显式优先级、nice 值与时间片派生新的内核任务（含 20 KiB 受保护内核栈）。
pub fn spawn_with_config<F>(name: &str, cfg: SpawnConfig, entry: F) -> Result<Tid, VmmError>
where
    F: FnOnce() + Send + 'static,
{
    // 在持有 SCHED 锁之前先回收旧栈并分配新栈（严格遵守无锁序冲突）
    reap_exited();
    let stack = GuardedStack::alloc()?;
    let tramp = task_entry_trampoline as *const () as usize as u64;
    let weight = weight_for_nice(cfg.nice);
    let vslice = calc_vslice(cfg.slice_ticks, weight);

    let (tid, need_preempt) = unsafe {
        let sched_ptr = SCHED.lock_raw();
        let sched = &mut *sched_ptr;
        let tid = sched.next_tid;
        sched.next_tid = sched.next_tid.saturating_add(1);

        let cur_avg_v = sched.eevdf.update_avg_vruntime(
            &sched.tasks,
            if sched.current_tid != IDLE_TID {
                Some(sched.current_tid)
            } else {
                None
            },
        );
        let init_quantum = match sched.policy {
            SchedPolicy::Mlfq => MlfqRunQueue::quantum_for_level(0),
            SchedPolicy::Rr => RR_QUANTUM_TICKS,
            SchedPolicy::Eevdf => cfg.slice_ticks.max(1),
        };

        let task = Box::new(Task::new(
            tid,
            name,
            cfg,
            weight,
            cur_avg_v,
            cur_avg_v.saturating_add(vslice),
            init_quantum,
            stack,
            tramp,
            Box::new(entry),
        ));
        sched.tasks.insert(tid, task);
        sched.enqueue_ready_locked(tid);
        sched.sync_atomic_counters();
        trace::record(sched.current_tid, tid, sched.policy, SchedReason::Wake);

        let preempt = sched.should_preempt_for_rt();
        if preempt {
            switch_locked(sched_ptr, SchedReason::Wake, true);
            return Ok(tid);
        }

        SCHED.unlock_raw();
        (tid, preempt)
    };

    let _ = need_preempt;
    Ok(tid)
}

/// 主动让出当前 CPU，重新排入就绪队列并触发调度切换。
pub fn yield_now() {
    if !is_active() {
        return;
    }
    unsafe {
        let sched_ptr = SCHED.lock_raw();
        let sched = &mut *sched_ptr;
        let cur_tid = sched.current_tid;
        if sched.policy == SchedPolicy::Eevdf
            && cur_tid != IDLE_TID
            && !sched.eevdf.is_empty()
            && let Some(cur) = sched.tasks.get_mut(&cur_tid)
            && !cur.is_rt_band()
        {
            eevdf::on_yield(cur);
        }
        switch_locked(sched_ptr, SchedReason::Yield, true);
    }
}

/// 使当前任务休眠至少 `ticks` 个 PIT 滴答（100 Hz，每 tick = 10 ms）。
pub fn sleep_ticks(ticks: u64) {
    if !is_active() || ticks == 0 {
        return;
    }
    let wake_tick = pit::ticks().saturating_add(ticks);
    unsafe {
        let sched_ptr = SCHED.lock_raw();
        let sched = &mut *sched_ptr;
        let cur_tid = sched.current_tid;
        if cur_tid == IDLE_TID {
            SCHED.unlock_raw();
            return;
        }
        if let Some(t) = sched.tasks.get_mut(&cur_tid) {
            t.state = TaskState::Sleeping { wake_tick };
        }
        sched.sleepers.push((cur_tid, wake_tick));
        switch_locked(sched_ptr, SchedReason::Block, false);
    }
}

/// 供交互式 Shell 使用：休眠至多 `ticks` 滴答，但若期间收到 PS/2 IRQ1 键盘中断则立即唤醒。
#[cfg_attr(feature = "qemu-test", allow(dead_code))]
pub fn sleep_for_input(ticks: u64) {
    if !is_active() || ticks == 0 {
        return;
    }
    let cur = current_tid();
    INPUT_WAITER_TID.store(cur, Ordering::Release);
    sleep_ticks(ticks);
    let _ = INPUT_WAITER_TID.compare_exchange(cur, u32::MAX, Ordering::AcqRel, Ordering::Relaxed);
}

/// 供 `arch/idt.rs` 在 PS/2 IRQ1 发送 EOI 后调用：若 Shell 正在休眠等待按键则立即唤醒。
pub fn on_input_irq() {
    if !is_active() {
        return;
    }
    let waiter = INPUT_WAITER_TID.swap(u32::MAX, Ordering::AcqRel);
    if waiter == u32::MAX {
        return;
    }
    let mut sched = SCHED.lock();
    sched.sleepers.retain(|&(tid, _)| tid != waiter);
    let _ = sched.wake_task_locked(waiter);
    sched.sync_atomic_counters();
}

/// 原子条件阻塞原语（供 [`crate::sync::Semaphore`] 使用，彻底消除丢失唤醒竞态）。
///
/// 在持有 `SCHED` 锁且关中断的状态下执行 `should_block(cur_tid)`：
/// 若返回 `true` 则立即将当前任务置为 `Blocked(reason)` 并切出；否则解锁返回。
pub fn block_current_if<F>(reason: WaitReason, should_block: F)
where
    F: FnOnce(Tid) -> bool,
{
    unsafe {
        let sched_ptr = SCHED.lock_raw();
        let sched = &mut *sched_ptr;
        let cur_tid = sched.current_tid;
        if should_block(cur_tid) {
            if let Some(t) = sched.tasks.get_mut(&cur_tid) {
                t.state = TaskState::Blocked(reason);
            }
            switch_locked(sched_ptr, SchedReason::Block, false);
        } else {
            SCHED.unlock_raw();
        }
    }
}

/// 唤醒指定阻塞任务；若被唤醒任务属于更高优先级的 RT/PIP 带则立即触发抢占切换。
pub fn wake_task(tid: Tid) {
    if !is_active() {
        return;
    }
    unsafe {
        let sched_ptr = SCHED.lock_raw();
        let sched = &mut *sched_ptr;
        sched.sleepers.retain(|&(t, _)| t != tid);
        let woke = sched.wake_task_locked(tid);
        sched.sync_atomic_counters();
        if woke && sched.should_preempt_for_rt() {
            switch_locked(sched_ptr, SchedReason::Wake, true);
        } else {
            SCHED.unlock_raw();
        }
    }
}

/// 结束当前任务并永久切换至其他任务；本任务的受保护内核栈将在切离后自动安全回收。
pub fn exit_current() -> ! {
    unsafe {
        let sched_ptr = SCHED.lock_raw();
        let sched = &mut *sched_ptr;
        let cur_tid = sched.current_tid;
        assert!(cur_tid != IDLE_TID, "idle task (TID 0) must never exit");

        if let Some(t) = sched.tasks.get_mut(&cur_tid) {
            t.state = TaskState::Exited;
        }

        // 唤醒所有正在 join 本任务的等待者
        if let Some(waiters) = sched.join_waiters.remove(&cur_tid) {
            for wtid in waiters {
                let _ = sched.wake_task_locked(wtid);
            }
        }

        sched.pending_exited_tid = Some(cur_tid);
        switch_locked(sched_ptr, SchedReason::Block, false);
    }
    unreachable!("Exited task must never be resumed");
}

/// 阻塞等待目标任务 `target_tid` 退出，并确保其受保护内核栈在返回前完成彻底回收。
pub fn join(target_tid: Tid) {
    if !is_active() || target_tid == IDLE_TID {
        return;
    }
    loop {
        let done = unsafe {
            let sched_ptr = SCHED.lock_raw();
            let sched = &mut *sched_ptr;
            let cur_tid = sched.current_tid;
            let alive = sched
                .tasks
                .get(&target_tid)
                .is_some_and(|t| t.state != TaskState::Exited);
            if !alive {
                SCHED.unlock_raw();
                true
            } else {
                sched
                    .join_waiters
                    .entry(target_tid)
                    .or_default()
                    .push(cur_tid);
                if let Some(cur) = sched.tasks.get_mut(&cur_tid) {
                    cur.state = TaskState::Blocked(WaitReason::TaskJoin(target_tid));
                }
                switch_locked(sched_ptr, SchedReason::Block, false);
                false
            }
        };
        if done {
            break;
        }
    }
    reap_exited();
}

/// 在安全上下文（开中断且未持有任何 `IrqSpinLock`）下彻底释放全部已退出任务的受保护内核栈与 TCB。
pub fn reap_exited() {
    if !arch::are_interrupts_enabled() || spinlock::irq_disable_depth() != 0 {
        return;
    }
    loop {
        let item = {
            let mut sched = SCHED.lock();
            sched.reap_queue.pop()
        };
        match item {
            Some((stack, boxed_task)) => {
                // SAFETY: 目标任务已通过 `finish_task_switch` 完全切离，CPU 不再使用该栈。
                unsafe {
                    stack.free();
                }
                drop(boxed_task);
            }
            None => break,
        }
    }
}

/// 运行时热切换调度策略（`EEVDF` / `MLFQ` / `RR`）：无损迁移全部就绪任务，不丢失任何任务。
pub fn set_policy(new_policy: SchedPolicy) -> usize {
    let mut sched = SCHED.lock();
    if sched.policy == new_policy {
        return 0;
    }

    // 1. 从旧策略队列无损导出全部就绪任务
    let migrated = match sched.policy {
        SchedPolicy::Eevdf => sched.eevdf.drain_all(),
        SchedPolicy::Mlfq => sched.mlfq.drain_all(),
        SchedPolicy::Rr => sched.rr.drain_all(),
    };
    let count = migrated.len();

    // 2. 切换活跃策略并同步重新初始化当前运行常规任务与所有迁移任务的策略状态
    sched.policy = new_policy;
    let avg_v = sched.eevdf.avg_vruntime;
    let cur_tid = sched.current_tid;

    let init_for_policy = |t: &mut Task, pol: SchedPolicy, av: u64| match pol {
        SchedPolicy::Eevdf => {
            let vs = calc_vslice(t.slice_ticks, t.weight);
            t.vruntime = av;
            t.eligible_time = av;
            t.vdeadline = av.saturating_add(vs);
        }
        SchedPolicy::Mlfq => {
            t.mlfq_level = 0;
            t.quantum_remaining = MlfqRunQueue::quantum_for_level(0);
        }
        SchedPolicy::Rr => {
            t.quantum_remaining = RR_QUANTUM_TICKS;
        }
    };

    if cur_tid != IDLE_TID
        && let Some(cur) = sched.tasks.get_mut(&cur_tid)
        && !cur.is_rt_band()
    {
        init_for_policy(cur, new_policy, avg_v);
    }

    for &tid in &migrated {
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

/// PIT 100 Hz IRQ0 抢占回调（由 `arch/idt.rs` 在发送 PIC EOI **之后** 调用）。
pub fn on_timer_tick() {
    if !is_active() {
        return;
    }

    let now = pit::ticks();

    unsafe {
        let sched_ptr = SCHED.lock_raw();
        let sched = &mut *sched_ptr;

        // 1. 唤醒全部到期的休眠任务（栈内定长数组，IRQ0 路径零堆分配）
        if !sched.sleepers.is_empty() {
            let mut woken = [0u32; 32];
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
                let _ = sched.wake_task_locked(tid);
            }
        }

        let cur_tid = sched.current_tid;

        // 2. MLFQ 周期性全局优先级提升（即使当前运行 idle/RT 亦按时钟推进，避免低级队列饿死）
        let cur_is_normal = cur_tid != IDLE_TID
            && sched.tasks.get(&cur_tid).is_some_and(|t| !t.is_rt_band());
        if sched.policy == SchedPolicy::Mlfq {
            let boosted = sched.mlfq.tick_and_maybe_boost(
                &mut sched.tasks,
                if cur_is_normal { Some(cur_tid) } else { None },
            );
            if boosted {
                trace::record(cur_tid, cur_tid, SchedPolicy::Mlfq, SchedReason::Boost);
            }
        }

        // 3. 当前任务运行滴答记账与抢占判定
        let mut need_resched = false;

        if cur_tid == IDLE_TID {
            need_resched = !sched.rt_queue.is_empty()
                || match sched.policy {
                    SchedPolicy::Eevdf => !sched.eevdf.is_empty(),
                    SchedPolicy::Mlfq => !sched.mlfq.is_empty(),
                    SchedPolicy::Rr => !sched.rr.is_empty(),
                };
        } else {
            let (is_rt, cur_prio, cur_level) = match sched.tasks.get_mut(&cur_tid) {
                Some(t) => {
                    t.ticks_run = t.ticks_run.saturating_add(1);
                    (t.is_rt_band(), t.effective_prio, t.mlfq_level)
                }
                None => (false, PRIO_NORMAL, 0),
            };

            let highest_rt = sched.highest_rt_ready_prio();
            if highest_rt > cur_prio && highest_rt > PRIO_NORMAL {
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
                // 常规任务按当前活跃调度策略记账并判定时间片/截止时间抢占
                match sched.policy {
                    SchedPolicy::Eevdf => {
                        let (exhausted, cur_vd) = if let Some(t) = sched.tasks.get_mut(&cur_tid) {
                            let ex = eevdf::account_tick(t);
                            (ex, t.vdeadline)
                        } else {
                            (false, u64::MAX)
                        };
                        if exhausted
                            || sched
                                .eevdf
                                .has_earlier_eligible(&sched.tasks, cur_tid, cur_vd)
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
                                t.quantum_remaining =
                                    MlfqRunQueue::quantum_for_level(t.mlfq_level);
                                exhausted = true;
                            }
                        }
                        if exhausted || sched.mlfq.has_higher_than(cur_level) {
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
        }

        sched.sync_atomic_counters();

        if need_resched {
            switch_locked(sched_ptr, SchedReason::TickPreempt, true);
        } else {
            SCHED.unlock_raw();
        }
    }
}

/// `RtMutex::lock` 调度器侧核心实现：支持 PIP 传递性继承链与直接移交唤醒。
///
/// 返回 `(contended, boosted)` 供互斥锁统计使用。
pub(crate) fn rt_mutex_lock(mutex_id: u64) -> (bool, bool) {
    unsafe {
        let sched_ptr = SCHED.lock_raw();
        let sched = &mut *sched_ptr;
        let cur_tid = sched.current_tid;

        let owner_opt = sched.pi_mutexes.get(&mutex_id).and_then(|m| m.owner);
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
            return (false, false);
        }

        let owner_tid = owner_opt.unwrap();
        assert!(
            owner_tid != cur_tid,
            "RtMutex deadlock: task {} attempted recursive lock on mutex {}",
            cur_tid,
            mutex_id
        );

        let cur_prio = sched
            .tasks
            .get(&cur_tid)
            .map_or(PRIO_NORMAL, |t| t.effective_prio);

        // 入等待队列并记录 waiting_on 链
        if let Some(m) = sched.pi_mutexes.get_mut(&mutex_id) {
            m.waiters.push(cur_tid);
        }
        if let Some(cur) = sched.tasks.get_mut(&cur_tid) {
            cur.waiting_on = Some(mutex_id);
            cur.state = TaskState::Blocked(WaitReason::RtMutex(mutex_id));
        }

        // 若开启 PIP，沿所有权链执行有界深度传递性优先级继承
        let mut boosted = false;
        if pip_enabled() {
            boosted = propagate_pip_chain_locked(sched, cur_tid, mutex_id, cur_prio);
        }

        // 切出当前任务；唤醒时 unlock 已直接完成所有权移交
        switch_locked(sched_ptr, SchedReason::Block, false);
        (true, boosted)
    }
}

/// 沿 `waiter -> mutex -> owner -> waiting_on -> ...` 传递性传播优先级继承（最多 16 跳）。
fn propagate_pip_chain_locked(
    sched: &mut Scheduler,
    trigger_tid: Tid,
    start_mutex: u64,
    donor_prio: u8,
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
        sched.reposition_if_ready_locked(owner_tid);
        trace::record(trigger_tid, owner_tid, policy, SchedReason::PipInherit);
        any_boost = true;

        match next_wait_mutex {
            Some(next_mid) => cur_mutex = next_mid,
            None => break,
        }
    }

    any_boost
}

/// `RtMutex::unlock` 调度器侧核心实现：重算释放者有效优先级、记录 `PipRestore`、
/// 唤醒最高优先级等待者并在必要时触发立即抢占。
pub(crate) fn rt_mutex_unlock(mutex_id: u64) {
    unsafe {
        let sched_ptr = SCHED.lock_raw();
        let sched = &mut *sched_ptr;
        let cur_tid = sched.current_tid;
        let policy = sched.policy;

        // 1. 从释放者 owned_mutexes 移除本锁
        let remaining_owned: Vec<u64> = if let Some(cur) = sched.tasks.get_mut(&cur_tid) {
            if let Some(pos) = cur.owned_mutexes.iter().position(|&m| m == mutex_id) {
                cur.owned_mutexes.swap_remove(pos);
            }
            cur.owned_mutexes.clone()
        } else {
            Vec::new()
        };

        // 2. 基于 base_prio 与剩余仍持有互斥锁的最大等待者优先级精确重算 effective_prio
        let base_prio = sched
            .tasks
            .get(&cur_tid)
            .map_or(PRIO_NORMAL, |t| t.base_prio);
        let old_eff = sched
            .tasks
            .get(&cur_tid)
            .map_or(PRIO_NORMAL, |t| t.effective_prio);

        let mut recomputed = base_prio;
        if pip_enabled() {
            for &other_mid in &remaining_owned {
                if let Some(other_m) = sched.pi_mutexes.get(&other_mid) {
                    for &wtid in &other_m.waiters {
                        if let Some(wt) = sched.tasks.get(&wtid) {
                            recomputed = recomputed.max(wt.effective_prio);
                        }
                    }
                }
            }
        }
        if recomputed < old_eff {
            if let Some(cur) = sched.tasks.get_mut(&cur_tid) {
                cur.effective_prio = recomputed;
            }
            trace::record(cur_tid, cur_tid, policy, SchedReason::PipRestore);
        }

        // 3. 挑选本锁等待队列中有效优先级最高者（平局按 FIFO）执行所有权直接移交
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

            if let Some(nt) = sched.tasks.get_mut(&next_tid) {
                nt.waiting_on = None;
                nt.owned_mutexes.push(mutex_id);
                if rem_max_prio > nt.effective_prio {
                    nt.effective_prio = rem_max_prio;
                    trace::record(cur_tid, next_tid, policy, SchedReason::PipInherit);
                }
            }
            let _ = sched.wake_task_locked(next_tid);
        } else {
            // 无等待者且已释放：清理 PI 表项，防止临时互斥锁造成内存残留
            sched.pi_mutexes.remove(&mutex_id);
        }

        sched.sync_atomic_counters();

        // 4. 若唤醒的新持锁者或其他 RT 就绪任务优先级高于当前任务（或释放者降权后低于就绪 RT 任务），立即抢占
        if sched.should_preempt_for_rt() {
            switch_locked(sched_ptr, SchedReason::Wake, true);
        } else {
            SCHED.unlock_raw();
        }
    }
}

/// 返回当前运行任务的 TID。
#[inline]
pub fn current_tid() -> Tid {
    if !is_active() {
        return 0;
    }
    SCHED.lock().current_tid
}

/// 返回当前运行任务累计执行的 PIT 滴答数（供确定性 CPU-hog 负载使用）。
#[inline]
pub fn current_ticks_run() -> u64 {
    if !is_active() {
        return 0;
    }
    let sched = SCHED.lock();
    sched
        .tasks
        .get(&sched.current_tid)
        .map_or(0, |t| t.ticks_run)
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

/// 返回调度器综合状态快照（供 `sched status` 使用）。
pub fn status() -> SchedStatus {
    let sched = SCHED.lock();
    let runnable_normal = match sched.policy {
        SchedPolicy::Eevdf => sched.eevdf.len(),
        SchedPolicy::Mlfq => sched.mlfq.len(),
        SchedPolicy::Rr => sched.rr.len(),
    };
    let status = SchedStatus {
        policy: sched.policy,
        current_tid: sched.current_tid,
        total_tasks: sched.tasks.len(),
        runnable_normal,
        runnable_rt: sched.rt_queue.len(),
        sleeping: sched.sleepers.len(),
        total_switches: sched.total_switches,
        avg_vruntime: sched.eevdf.avg_vruntime,
        pip_enabled: pip_enabled(),
        trace: trace::stats(),
    };
    status
}
