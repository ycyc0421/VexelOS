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

pub mod eevdf;
pub mod mlfq;
pub mod rr;
pub mod switch;
pub mod task;
pub mod trace;

mod lifecycle;
mod pip;
mod smp;
mod wait;

pub(crate) use lifecycle::{
    allowed_cpus, current_linux_thread, exit_current, interrupt_linux, linux_process,
    linux_runtime, linux_targets, spawn_forked_user_task, spawn_linux_thread,
};
pub use lifecycle::{
    active_domain_sched_slot_count, alloc_domain_sched_slot, attach_current_to_domain_slot,
    bind_domain_slot_id, cpu_snapshots, current_agent_role, current_ticks_run, current_tid,
    current_tid_lockfree, current_user_proc, domain_sched_hud_summary, free_domain_sched_slot,
    freeze_domain_sched_slot, handle_current_user_file_pf, has_any_direct_user_child,
    is_direct_user_child, is_domain_accounting_enabled, is_hierarchical_sched_enabled,
    is_live_user_task, join, kill_user_task, pin_current_to_cpu, reap_exited,
    set_current_agent_role, set_current_cpu_mask, set_domain_accounting_enabled,
    set_domain_slot_weight, set_hierarchical_sched_enabled, snapshot_domain_sched_slot, spawn,
    spawn_in_domain_slot_on_cpu, spawn_on_cpu, spawn_user_task_with_role_and_hook,
    spawn_with_config, spawn_with_config_on_cpu, status, task_snapshots,
    try_handle_current_user_pf, update_current_exec_state, wake_parent_for_child_exit,
};
#[cfg(target_arch = "x86_64")]
#[allow(unused_imports)]
pub use lifecycle::{current_user_fs_base, set_current_user_fs_base};
#[cfg(feature = "qemu-test")]
pub use lifecycle::{spawn_user_task, total_ipi_resched};
#[cfg(feature = "qemu-test")]
pub(crate) use lifecycle::eevdf_queue_capacity;
pub(crate) use lifecycle::{
    finish_user_exit_under_sched_lock, inject_spurious_wake_for_test,
    try_wake_non_matching_for_test, verify_tid_wrap_collision_free,
};
pub(crate) use pip::{rt_mutex_lock, rt_mutex_unlock, set_pip_enabled};
pub use smp::{init_ap, on_apic_timer_tick, on_timer_tick, preempt_from_irq, set_policy, start_multitasking};
#[cfg(feature = "qemu-test")]
pub use smp::{debug_ap_idle_binding, debug_verify_offline_ap_prebuild_zero_lock_alloc};
pub(crate) use wait::{block_current_if, wake_for_semaphore};
pub use wait::{
    on_input_irq, sleep_for_input_if, sleep_on_waiter_if, sleep_ticks, wake_io_waiter, yield_now,
};

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use crate::arch::percpu::MAX_CPUS;
use crate::arch::{self, apic, percpu, smp as arch_smp};
use crate::mm::addr::TASK_STACK_MAX_SLOTS;
use crate::mm::vmm::VmmError;
use crate::sched::eevdf::{
    COORD_GROUP_DEFAULT_WEIGHT, DomainSchedSlot, EevdfRunQueue, MAX_DOMAIN_SCHED_SLOTS,
    SYSTEM_COORD_GROUP, SYSTEM_DEFAULT_GROUP, TOTAL_SCHED_GROUPS, calc_vslice, weight_for_nice,
};
use crate::agent::receipt::DOMAIN_CPU_WEIGHT_DEFAULT;
use crate::sched::mlfq::MlfqRunQueue;
use crate::sched::rr::{RR_QUANTUM_TICKS, RrRunQueue};
use crate::sched::task::{
    AgentRole, GuardedStack, PRIO_COORDINATOR, PRIO_RT_LOW, Task, TaskState, TaskTable, Tid,
    WaitReason,
};
use crate::sched::trace::{SchedPolicy, SchedReason, TraceStats};
use crate::sync::spinlock::{self, IrqSpinLock};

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
/// 无活跃在途虚拟服务预留的组索引哨兵。
const NO_GROUP_SENTINEL: u16 = u16::MAX;

/// 构造预分配的 66 槽执行域/系统组调度数组（64 用户执行域 + 1 默认组 + 1 协调者组，零堆分配）。
const fn init_domain_slots() -> [DomainSchedSlot; TOTAL_SCHED_GROUPS] {
    let mut slots = [DomainSchedSlot::empty(); TOTAL_SCHED_GROUPS];
    slots[SYSTEM_DEFAULT_GROUP] = DomainSchedSlot::new_system(DOMAIN_CPU_WEIGHT_DEFAULT);
    slots[SYSTEM_COORD_GROUP] = DomainSchedSlot::new_system(COORD_GROUP_DEFAULT_WEIGHT);
    slots
}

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
    /// 预分配 64 用户执行域 + 2 系统组（默认普通组/协调者组）调度与真实 CPU 记账槽位（零堆分配）。
    domain_slots: [DomainSchedSlot; TOTAL_SCHED_GROUPS],
    /// 每逻辑 CPU 最近一次统一结算的硬件周期游标（`arch::read_cycles()`，零堆、跨架构）。
    last_account_tsc: [u64; MAX_CPUS],
    /// 每逻辑 CPU 在途虚拟服务预留 `(group_idx, generation, remaining_pass_delta)`。
    cpu_reserved_pass: [(u16, u32, u64); MAX_CPUS],
    /// 是否启用执行域真实 on-CPU 运行时间记账（支持 A/B 单因素热切）。
    accounting_enabled: bool,
    /// 是否在 EEVDF 下启用两层执行域公平调度（外层 Stride + 内层 EEVDF，支持与平铺 EEVDF 热切对照）。
    hierarchical_sched: bool,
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
            domain_slots: init_domain_slots(),
            last_account_tsc: [0; MAX_CPUS],
            cpu_reserved_pass: [(NO_GROUP_SENTINEL, 0, 0); MAX_CPUS],
            accounting_enabled: true,
            hierarchical_sched: true,
            total_switches: 0,
        }
    }

    /// 静态解析任务所属外层调度组索引（用户执行域 `0..64` / 协调者组 `65` / 默认普通组 `64`）。
    #[inline]
    fn group_index_for_task_static(
        domain_slots: &[DomainSchedSlot; TOTAL_SCHED_GROUPS],
        task: &Task,
    ) -> usize {
        if let Some((slot_idx, slot_gen)) = task.domain_sched_ref {
            let idx = slot_idx as usize;
            if idx < MAX_DOMAIN_SCHED_SLOTS
                && domain_slots[idx].in_use
                && domain_slots[idx].generation == slot_gen
            {
                return idx;
            }
        }
        if task.agent_role == AgentRole::Coordinator {
            SYSTEM_COORD_GROUP
        } else {
            SYSTEM_DEFAULT_GROUP
        }
    }

    #[inline]
    fn group_index_for_task(&self, task: &Task) -> usize {
        Self::group_index_for_task_static(&self.domain_slots, task)
    }

    #[inline]
    fn group_index_for_tid(&self, tid: Tid) -> Option<usize> {
        let task = self.tasks.get(&tid)?;
        if task.is_idle {
            return None;
        }
        Some(self.group_index_for_task(task))
    }

    /// 计算当前全系统存在可运行或正在运行任务的外层调度组位图。
    fn active_group_mask_locked(&self) -> u128 {
        let mut mask = self.eevdf.ready_group_mask(&self.tasks, |t| {
            Self::group_index_for_task_static(&self.domain_slots, t)
        });
        let cpu_limit = arch_smp::total_cpu_count().clamp(1, MAX_CPUS);
        for c in 0..cpu_limit {
            if !self.cpu_sched_ready[c] {
                continue;
            }
            let tid = self.current_per_cpu[c];
            if tid == self.idle_per_cpu[c] {
                continue;
            }
            if let Some(g) = self.group_index_for_tid(tid)
                && g < 128
            {
                mask |= 1u128 << g;
            }
        }
        mask
    }

    /// 统一每核真实 on-CPU 运行时间与 Stride `pass` 结算核心（已解析 `cur_group` 的零重复查表快路径）。
    #[inline]
    pub(super) fn settle_current_cpu_with_group_locked(
        &mut self,
        cpu_id: usize,
        now_tsc: u64,
        cur_group: Option<usize>,
    ) {
        if !self.accounting_enabled && !self.hierarchical_sched {
            return;
        }
        let c = cpu_id.min(MAX_CPUS - 1);
        let Some(g_idx) = cur_group else {
            self.last_account_tsc[c] = now_tsc;
            return;
        };
        let record_stats = self.accounting_enabled;
        let advance_stride = self.hierarchical_sched;
        let (_delta, dpass, _anomaly) = eevdf::settle_domain_runtime_ex(
            &mut self.domain_slots[g_idx],
            &mut self.last_account_tsc[c],
            now_tsc,
            record_stats,
            advance_stride,
        );
        if dpass > 0 {
            let (res_g, res_gen, ref mut res_rem) = self.cpu_reserved_pass[c];
            if res_g as usize == g_idx && *res_rem > 0 {
                let slot = &mut self.domain_slots[g_idx];
                if slot.in_use && slot.generation == res_gen {
                    let consumed = dpass.min(*res_rem);
                    *res_rem -= consumed;
                    slot.reserved_pass_delta = slot.reserved_pass_delta.saturating_sub(consumed);
                } else {
                    *res_rem = 0;
                }
            }
        }
    }

    /// 统一每核真实 on-CPU 运行时间与 Stride `pass` 结算核心（零堆分配、无锁反序、单游标防重计）。
    #[inline]
    pub(super) fn settle_current_cpu_locked(&mut self, cpu_id: usize, now_tsc: u64) {
        if !self.accounting_enabled && !self.hierarchical_sched {
            return;
        }
        let c = cpu_id.min(MAX_CPUS - 1);
        let cur_tid = self.current_per_cpu[c];
        let cur_group = if cur_tid == self.idle_per_cpu[c] {
            None
        } else {
            self.group_index_for_tid(cur_tid)
        };
        self.settle_current_cpu_with_group_locked(c, now_tsc, cur_group);
    }

    /// 冲销并清空指定 CPU 尚未耗尽的在途虚拟服务预留（切换离核、提前 yield 或任务退出时调用）。
    pub(super) fn cancel_cpu_reservation_locked(&mut self, cpu_id: usize) {
        let c = cpu_id.min(MAX_CPUS - 1);
        let (res_g, res_gen, res_rem) = self.cpu_reserved_pass[c];
        self.cpu_reserved_pass[c] = (NO_GROUP_SENTINEL, 0, 0);
        if res_rem > 0 && (res_g as usize) < TOTAL_SCHED_GROUPS {
            let slot = &mut self.domain_slots[res_g as usize];
            if slot.in_use && slot.generation == res_gen {
                slot.reserved_pass_delta = slot.reserved_pass_delta.saturating_sub(res_rem);
            }
        }
    }

    /// 在多核分派任务上核瞬间为其所属外层组预留一片虚拟服务（约 1 tick = 10 ms），防止他核并发涌入同一执行域。
    /// 单核环境下无并发他核竞争，跳过预留以消除额外开销。
    pub(super) fn reserve_cpu_pass_locked(&mut self, cpu_id: usize, group_idx: usize) {
        self.cancel_cpu_reservation_locked(cpu_id);
        if !self.hierarchical_sched
            || group_idx >= TOTAL_SCHED_GROUPS
            || arch_smp::online_cpu_count() <= 1
        {
            return;
        }
        let slot = &mut self.domain_slots[group_idx];
        if !slot.in_use || slot.frozen {
            return;
        }
        let nominal_slice_cycles = arch::tsc_per_ms().max(1_000).saturating_mul(10);
        let (res_delta, _) = eevdf::calc_stride_pass_delta(nominal_slice_cycles, slot.weight, 0);
        if res_delta == 0 {
            return;
        }
        slot.reserved_pass_delta = slot.reserved_pass_delta.saturating_add(res_delta);
        self.cpu_reserved_pass[cpu_id.min(MAX_CPUS - 1)] =
            (group_idx as u16, slot.generation, res_delta);
    }

    /// 计算 `group_idx` 剔除 `self_cpu` 自身在途预留后的有效 `pass`（本核比较自身与其他域时绝不自罚未来预留）。
    #[inline]
    fn effective_pass_excluding_cpu(&self, group_idx: usize, self_cpu: usize) -> u64 {
        let mut eff = self.domain_slots[group_idx].effective_pass();
        let c = self_cpu.min(MAX_CPUS - 1);
        let (rg, rgen, rrem) = self.cpu_reserved_pass[c];
        if rg as usize == group_idx
            && rrem > 0
            && self.domain_slots[group_idx].generation == rgen
        {
            eff = eff.saturating_sub(rrem);
        }
        eff
    }

    /// 当执行域从空（无就绪且无运行任务）转为有可运行任务时执行唤醒限幅，防囤积信用。
    pub(super) fn note_group_wakeup_locked(&mut self, group_idx: usize) {
        if !self.hierarchical_sched || group_idx >= TOTAL_SCHED_GROUPS {
            return;
        }
        let active_mask = self.active_group_mask_locked();
        if group_idx < 128 && (active_mask & (1u128 << group_idx)) == 0 {
            eevdf::clamp_domain_wakeup_pass(&mut self.domain_slots, group_idx, active_mask);
        }
    }

    /// 递增任务所属执行域的 PIP 跨组/提权事件计数（仅对活跃未冻结用户执行域与系统组生效）。
    pub(super) fn note_pip_boost_for_tid_locked(&mut self, tid: Tid) {
        if let Some(g_idx) = self.group_index_for_tid(tid) {
            let slot = &mut self.domain_slots[g_idx];
            if slot.in_use && !slot.frozen {
                slot.pip_boost_events = slot.pip_boost_events.saturating_add(1);
            }
        }
    }

    /// 脱离并清零任务的执行域槽位绑定（任务退出或显式离域时在 `SCHED` 锁内调用）。
    pub(super) fn detach_task_domain_slot_locked(&mut self, tid: Tid) {
        let slot_ref = match self.tasks.get_mut(&tid) {
            Some(t) => {
                t.last_enqueue_cycles = 0;
                t.pip_domain_bypass = false;
                t.pip_handoff_pending = false;
                t.domain_sched_ref.take()
            }
            None => None,
        };
        if let Some((slot_idx, slot_gen)) = slot_ref {
            let idx = slot_idx as usize;
            if idx < MAX_DOMAIN_SCHED_SLOTS {
                let slot = &mut self.domain_slots[idx];
                if slot.in_use && slot.generation == slot_gen {
                    slot.active_tasks = slot.active_tasks.saturating_sub(1);
                }
            }
        }
    }

    /// 两层公平调度（外层 Stride + 内层 EEVDF + 跨域 PIP 越组通道）在时钟滴答上的抢占判定。
    pub(super) fn should_preempt_hierarchical_tick_locked(
        &self,
        cpu_id: usize,
        cur_tid: Tid,
        cur_ve: u64,
        cur_vd: u64,
        exhausted: bool,
    ) -> bool {
        let cur_bypass = self
            .tasks
            .get(&cur_tid)
            .is_some_and(|t| t.pip_domain_bypass);
        if !cur_bypass && self.eevdf.has_pip_bypass_for_cpu(&self.tasks, cpu_id) {
            return true;
        }
        if cur_bypass {
            // 持锁越组提权运行期间不被普通外层 Stride 打断，确保锁链尽快释放
            return false;
        }
        if exhausted {
            return true;
        }
        let Some(cur_g) = self.group_index_for_tid(cur_tid) else {
            return false;
        };
        let (eligible_mask, _) = self.eevdf.scan_ready_groups_for_cpu(&self.tasks, cpu_id, |t| {
            Self::group_index_for_task_static(&self.domain_slots, t)
        });
        let cur_eff = self.effective_pass_excluding_cpu(cur_g, cpu_id);
        let mut m = eligible_mask;
        while m != 0 {
            let og = m.trailing_zeros() as usize;
            m &= m - 1;
            if og != cur_g
                && og < TOTAL_SCHED_GROUPS
                && self.domain_slots[og].in_use
                && !self.domain_slots[og].frozen
                && self.domain_slots[og].effective_pass() < cur_eff
            {
                return true;
            }
        }
        let (rf_buf, rf_len) = self.running_fair_tids();
        self.eevdf.should_preempt_in_group_for_cpu(
            &self.tasks,
            &rf_buf[..rf_len],
            cur_ve,
            cur_vd,
            cpu_id,
            cur_g,
            |t| Self::group_index_for_task_static(&self.domain_slots, t),
        )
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
        let cpu_limit = arch_smp::total_cpu_count().clamp(1, MAX_CPUS);
        for c in 0..cpu_limit {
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

    /// 将处于 `Ready` 状态的非空闲任务插入 RT 优先带或当前活跃常规策略队列（复用可选已采样时间戳减少冗余 `rdtsc`）。
    fn enqueue_ready_with_ts_locked(&mut self, tid: Tid, stamp_ts: Option<u64>) {
        if self.is_idle_tid(tid) {
            return;
        }
        let accounting = self.accounting_enabled;
        let (is_ready, is_rt, mlfq_level) = match self.tasks.get_mut(&tid) {
            Some(task) => {
                if task.state != TaskState::Ready {
                    return;
                }
                if accounting && task.last_enqueue_cycles == 0 {
                    if let Some(ts) = stamp_ts {
                        task.last_enqueue_cycles = ts;
                    }
                }
                (true, task.is_rt_band(), task.mlfq_level)
            }
            None => return,
        };
        if !is_ready {
            return;
        }
        if is_rt {
            if !self.rt_queue.contains(&tid) {
                self.rt_queue.push(tid);
            }
            return;
        }
        match self.policy {
            SchedPolicy::Eevdf => self.eevdf.enqueue(tid),
            SchedPolicy::Mlfq => self.mlfq.enqueue(tid, mlfq_level),
            SchedPolicy::Rr => self.rr.enqueue(tid),
        }
    }

    /// 将处于 `Ready` 状态的非空闲任务插入 RT 优先带或当前活跃常规策略队列。
    fn enqueue_ready_locked(&mut self, tid: Tid) {
        let ts = if self.accounting_enabled {
            // 使用跨核同步单调时钟，避免 RV64 跨核唤醒时非同步 rdcycle 导致 runnable_wait_cycles 失真
            Some(arch::read_sync_time())
        } else {
            None
        };
        self.enqueue_ready_with_ts_locked(tid, ts);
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

    /// 按“RT/PIP 优先带 -> 跨域 PIP 越组通道 / 两层 Stride+EEVDF（或平铺常规策略）-> None (回退本核 idle)”
    /// 为 `cpu_id` 挑选下一个运行任务。
    fn pick_next_for_cpu_locked(&mut self, cpu_id: usize) -> Option<Tid> {
        if let Some(rt_tid) = self.pick_rt_next_for_cpu_locked(cpu_id) {
            return Some(rt_tid);
        }
        match self.policy {
            SchedPolicy::Eevdf => {
                if self.hierarchical_sched {
                    let (eligible_mask, bypass_idx) =
                        self.eevdf.scan_ready_groups_for_cpu(&self.tasks, cpu_id, |t| {
                            Self::group_index_for_task_static(&self.domain_slots, t)
                        });
                    if let Some(bidx) = bypass_idx {
                        return Some(self.eevdf.take_ready_at(bidx));
                    }
                    let target_group = eevdf::pick_next_domain(&self.domain_slots, eligible_mask)?;
                    let (buf, len) = self.running_fair_tids();
                    self.eevdf.pick_next_in_group_for_cpu(
                        &self.tasks,
                        cpu_id,
                        &buf[..len],
                        target_group,
                        |t| Self::group_index_for_task_static(&self.domain_slots, t),
                    )
                } else {
                    let (buf, len) = self.running_fair_tids();
                    self.eevdf
                        .pick_next_for_cpu(&self.tasks, cpu_id, &buf[..len])
                }
            }
            SchedPolicy::Mlfq => self.mlfq.pick_next_for_cpu(&self.tasks, cpu_id),
            SchedPolicy::Rr => self.rr.pick_next_for_cpu(&self.tasks, cpu_id),
        }
    }

    /// 为刚入队的任务 `tid` 选择一个需要经 `IPI_RESCHED` 唤醒的远端 CPU（优先挑空闲且亲和的在线核），
    /// 并置位目标核 `need_resched` 及输出位图 `kick_mask`（由调用方在释放 `SCHED` 锁后发送 IPI）。
    fn mark_kick_target_locked(&mut self, self_cpu: usize, tid: Tid, kick_mask: &mut u16) {
        if arch_smp::online_cpu_count() <= 1 || !apic::is_enabled() {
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
        let max_cpus = arch_smp::total_cpu_count().min(MAX_CPUS);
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
        if !is_rt_band
            && let Some(g_idx) = self.group_index_for_tid(tid)
        {
            self.note_group_wakeup_locked(g_idx);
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
        let (w_rt, w_ready, w_can_run, w_level, w_ve, w_vd, w_bypass) = match self.tasks.get(&wtid) {
            Some(t) => (
                t.is_rt_band(),
                t.state == TaskState::Ready,
                t.can_run_on_cpu(cpu_id),
                t.mlfq_level,
                t.eligible_time,
                t.vdeadline,
                t.pip_domain_bypass || t.pip_handoff_pending,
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
        let (cur_rt, cur_level, cur_ve, cur_vd, cur_bypass) = match self.tasks.get(&cur_tid) {
            Some(t) => (
                t.is_rt_band(),
                t.mlfq_level,
                t.eligible_time,
                t.vdeadline,
                t.pip_domain_bypass,
            ),
            None => return false,
        };
        if cur_rt {
            return false;
        }
        match self.policy {
            SchedPolicy::Mlfq => w_level < cur_level,
            SchedPolicy::Eevdf => {
                if self.hierarchical_sched {
                    if w_bypass && !cur_bypass {
                        return true;
                    }
                    if cur_bypass {
                        return false;
                    }
                    let wg = self.group_index_for_tid(wtid);
                    let cg = self.group_index_for_tid(cur_tid);
                    if let (Some(wg_idx), Some(cg_idx)) = (wg, cg) {
                        if wg_idx != cg_idx {
                            // 仅对比唤醒组与本核当前组剔除本核未来预留后的真实有效 pass；
                            // 协调者组高于普通域时即时抢占；同级普通执行域采用 ~1ms 唤醒粒度防微秒级信号量/IPC 抖动抢占
                            let w_eff = self.domain_slots[wg_idx].effective_pass();
                            let c_eff = self.effective_pass_excluding_cpu(cg_idx, cpu_id);
                            if wg_idx == SYSTEM_COORD_GROUP
                                && self.domain_slots[wg_idx].weight
                                    > self.domain_slots[cg_idx].weight
                            {
                                return w_eff <= c_eff;
                            }
                            let gran_cycles = arch::tsc_per_ms().max(1_000);
                            let (gran_pass, _) = eevdf::calc_stride_pass_delta(
                                gran_cycles,
                                self.domain_slots[cg_idx].weight,
                                0,
                            );
                            return c_eff.saturating_sub(w_eff) >= gran_pass;
                        }
                        let (rf_buf, rf_len) = self.running_fair_tids();
                        return self.eevdf.should_preempt_in_group_for_cpu(
                            &self.tasks,
                            &rf_buf[..rf_len],
                            cur_ve,
                            cur_vd,
                            cpu_id,
                            cg_idx,
                            |t| Self::group_index_for_task_static(&self.domain_slots, t),
                        );
                    }
                }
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

/// F3 HUD 执行域 CPU 份额单条只读快照（零堆分配）。
#[derive(Clone, Copy, Debug)]
pub struct DomainSchedHudSnapshot {
    pub slot_idx: u16,
    pub domain_id: u64,
    pub is_system_group: bool,
    pub frozen: bool,
    pub weight: u32,
    pub runnable_count: u32,
    pub running_count: u32,
    #[allow(dead_code)]
    pub active_tasks: u32,
    pub runtime_cycles: u64,
    pub context_switches: u64,
    #[allow(dead_code)]
    pub migrations: u64,
    pub pip_boost_events: u32,
}

impl DomainSchedHudSnapshot {
    pub const fn empty() -> Self {
        Self {
            slot_idx: 0,
            domain_id: 0,
            is_system_group: false,
            frozen: false,
            weight: 0,
            runnable_count: 0,
            running_count: 0,
            active_tasks: 0,
            runtime_cycles: 0,
            context_switches: 0,
            migrations: 0,
            pip_boost_events: 0,
        }
    }
}

/// F3 HUD 执行域 CPU 份额汇总快照（锁外一次采集、零堆分配、保持 `IF=1` 渲染契约）。
#[derive(Clone, Copy, Debug)]
pub struct DomainSchedHudSummary {
    pub accounting_enabled: bool,
    pub hierarchical_sched: bool,
    pub total_runtime_cycles: u64,
    pub active_user_domains: usize,
    pub pip_inherits: u64,
    pub pip_restores: u64,
    pub entries: [DomainSchedHudSnapshot; 6],
    pub len: usize,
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
/// 执行域真实 on-CPU 记账无锁镜像（同步 `SCHED.accounting_enabled`）。
static DOMAIN_ACCOUNTING_ENABLED: AtomicBool = AtomicBool::new(true);
/// 两层执行域公平调度无锁镜像（同步 `SCHED.hierarchical_sched`）。
static DOMAIN_HIERARCHICAL_SCHED: AtomicBool = AtomicBool::new(true);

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

