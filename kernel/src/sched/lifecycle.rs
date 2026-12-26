//! 任务生命周期（派生 / 退出 / join / 异步回收）、用户进程绑定、AgentRole 与遥测快照。

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::agent::receipt::DomainCpuStats;
use crate::user::{AbiPersonality, UserProcess, linux::{self, Thread, ThreadStart}};
use crate::arch::percpu::MAX_CPUS;
use crate::arch::{self, percpu, smp};
use crate::mm::addr::PhysAddr;
use crate::mm::address_space::UserPfOutcome;
use crate::mm::vmm::{self, VmmError};
use crate::sched::eevdf::{
    self, MAX_DOMAIN_SCHED_SLOTS, SYSTEM_COORD_GROUP, SYSTEM_DEFAULT_GROUP, TOTAL_SCHED_GROUPS,
    calc_vslice, weight_for_nice,
};
use crate::sched::mlfq::MlfqRunQueue;
use crate::sched::rr::RR_QUANTUM_TICKS;
use crate::sched::task::{
    self, AgentRole, GuardedStack, SpawnConfig, Task, TaskSnapshot, TaskState, Tid, WaitReason,
};
use crate::sched::trace::{self, SchedPolicy, SchedReason};
use crate::sync::pip_enabled;
use crate::sync::spinlock;

use super::pip::release_all_owned_mutexes_locked;
use super::smp::{send_resched_ipis, switch_locked, switch_or_defer_locked, task_entry_trampoline};
use super::wait::{sleep_ticks_uninterruptible, yield_now};
use super::{
    CpuSchedSnapshot, DOMAIN_ACCOUNTING_ENABLED, DOMAIN_HIERARCHICAL_SCHED,
    DomainSchedHudSnapshot, DomainSchedHudSummary, IDLE_TID, MAX_DYNAMIC_TID, MIN_DYNAMIC_TID,
    REAP_IN_FLIGHT, REAP_PENDING, SCHED, SchedStatus, USER_REAP_PENDING, WakeTarget,
    find_free_tid, is_active, resched_if_needed,
};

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
pub(super) struct RawTaskSlot {
    ptr: core::ptr::NonNull<Task>,
}

impl RawTaskSlot {
    pub(super) fn alloc() -> Result<Self, VmmError> {
        let layout = alloc::alloc::Layout::new::<Task>();
        // SAFETY: `Task` 为非零尺寸类型，`alloc` 失败返回空指针而不触发全局 OOM Panic。
        let raw = unsafe { alloc::alloc::alloc(layout) } as *mut Task;
        let ptr = core::ptr::NonNull::new(raw).ok_or(VmmError::OutOfMemory)?;
        Ok(Self { ptr })
    }

    pub(super) fn into_box(self, task: Task) -> Box<Task> {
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
        let group_idx = sched.group_index_for_task(&raw_task);
        sched.note_group_wakeup_locked(group_idx);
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
    spawn_user_inner(name, pml4_phys, pcid, user_proc, initial_frame, role, false, None, on_tid_assigned)
}

pub(crate) fn spawn_forked_user_task(
    pml4_phys: PhysAddr,
    pcid: u16,
    user_proc: Arc<crate::user::UserProcess>,
    initial_frame: arch::syscall::UserEntryFrame,
    on_tid_assigned: impl FnOnce(Tid),
) -> Result<Tid, VmmError> {
    spawn_user_inner(
        "user-fork",
        pml4_phys,
        pcid,
        user_proc,
        initial_frame,
        current_agent_role(),
        true,
        None,
        on_tid_assigned,
    )
}

pub(crate) fn spawn_linux_thread(
    proc: Arc<UserProcess>,
    frame: arch::syscall::UserEntryFrame,
    start: ThreadStart,
) -> Result<Tid, VmmError> {
    let (root, pcid) = {
        let space = proc.address_space.lock();
        (space.pml4_phys(), space.pcid())
    };
    spawn_user_inner("linux-thread", root, pcid, proc, frame, current_agent_role(),
                     true, Some(start), |_| {})
}

fn spawn_user_inner(
    name: &str,
    pml4_phys: PhysAddr,
    pcid: u16,
    user_proc: Arc<crate::user::UserProcess>,
    initial_frame: arch::syscall::UserEntryFrame,
    role: task::AgentRole,
    inherit_registers: bool,
    thread: Option<ThreadStart>,
    on_tid_assigned: impl FnOnce(Tid),
) -> Result<Tid, VmmError> {
    reap_exited();
    let linux_thread = (user_proc.personality() == AbiPersonality::Linux).then(|| {
        let mask = if inherit_registers {
            current_linux_thread().map_or(0, |t| t.mask.load(Ordering::Acquire))
        } else {
            0
        };
        Thread::new(mask, thread.as_ref().map_or(0, |t| t.clear_tid))
    });
    let cfg = SpawnConfig::for_role(role);
    #[cfg(target_arch = "x86_64")]
    let mut prealloc_fpu = if user_proc.personality() == crate::user::AbiPersonality::Linux {
        Some(
            crate::arch::x86_64::cpu::FxSaveArea::try_new_clean()
                .ok_or(VmmError::OutOfMemory)?,
        )
    } else {
        None
    };
    let task_slot = RawTaskSlot::alloc()?;
    let stack = GuardedStack::alloc()?;
    let tramp = task_entry_trampoline as *const () as usize as u64;
    let weight = weight_for_nice(cfg.nice);
    let vslice = calc_vslice(cfg.slice_ticks, weight);
    // Pin both TID destinations before publishing anything. Holding the
    // address-space guard defers local preemption until after SCHED unlock.
    let owner = thread.as_ref().map(|_| Arc::clone(&user_proc));
    let mut pinned = owner.as_ref().map(|p| p.address_space.lock());
    let mut words = [None; 2];
    if let (Some(start), Some(space)) = (&thread, pinned.as_mut()) {
        for (slot, addr) in words.iter_mut().zip(start.set_tid) {
            if addr != 0 {
                let Ok(ptr) = linux::word(space, addr, true) else {
                    drop(pinned);
                    unsafe { stack.free() };
                    return Err(VmmError::NotMapped);
                };
                *slot = Some(ptr);
            }
        }
    }
    let entry_depth = spinlock::irq_disable_depth();

    unsafe {
        let sched_ptr = SCHED.lock_raw();
        let sched = &mut *sched_ptr;

        let Some(tid) = sched.alloc_tid_locked() else {
            SCHED.unlock_raw();
            drop(pinned);
            stack.free();
            drop(task_slot);
            return Err(VmmError::NoVirtualSpace);
        };

        if let Err(err) = sched.try_reserve_spawn_slot() {
            SCHED.unlock_raw();
            drop(pinned);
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

        if thread.is_some() {
            if user_proc.is_killed() || !crate::agent::domain::admit_thread(user_proc.domain_id(), tid) {
                SCHED.unlock_raw();
                drop(pinned);
                stack.free();
                return Err(VmmError::NoVirtualSpace);
            }
            user_proc.linux.workers.fetch_add(1, Ordering::AcqRel);
            user_proc.linux.live_workers.fetch_add(1, Ordering::AcqRel);
            for ptr in words.into_iter().flatten() {
                (*ptr).store(tid, Ordering::SeqCst);
            }
        } else {
            user_proc.bind_pid(tid);
            if user_proc.linux.session.load(Ordering::Acquire) == 0 {
                user_proc.linux.session.store(tid, Ordering::Release);
                user_proc.linux.pgid.store(tid, Ordering::Release);
            }
        }
        // 在子任务入队可运行队列之前，严格在 `SCHED -> EXIT_TABLE` 锁序下提交真实 TID 绑定
        on_tid_assigned(tid);
        let inherited_domain_ref = if user_proc.domain_id() != 0 && !user_proc.is_killed() {
            let parent_tid = sched.current_tid_on(cpu_id);
            sched
                .tasks
                .get(&parent_tid)
                .and_then(|pt| pt.domain_sched_ref)
                .filter(|&(slot_idx, slot_gen)| {
                    let idx = slot_idx as usize;
                    idx < MAX_DOMAIN_SCHED_SLOTS
                        && sched.domain_slots[idx].in_use
                        && !sched.domain_slots[idx].frozen
                        && sched.domain_slots[idx].generation == slot_gen
                })
        } else {
            None
        };
        let mut raw_task = Task::new_user(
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
        );
        raw_task.linux_thread = linux_thread;
        #[cfg(target_arch = "x86_64")]
        if let Some(mut child_fx) = prealloc_fpu.take() {
            // A fresh image always starts clean, even if launched by a Linux task.
            if inherit_registers {
                let parent_tid = sched.current_tid_on(cpu_id);
                let pt = sched.tasks.get(&parent_tid).expect("fork requires a current task");
                debug_assert!(pt.fpu_state.is_some());
                // Linux 进程 fork()：继承父任务 IA32_FS_BASE 并直接快照当前核活跃硬件 FPU/SSE2 状态
                raw_task.user_fs_base = thread.as_ref().and_then(|s| s.tls).unwrap_or(pt.user_fs_base);
                crate::arch::x86_64::cpu::enable_linux_user_fpu();
                crate::arch::x86_64::cpu::vexel_fpu_fxsave64(child_fx.as_mut() as *mut _);
            }
            raw_task.fpu_state = Some(child_fx);
        }
        if let Some((slot_idx, slot_gen)) = inherited_domain_ref {
            raw_task.domain_sched_ref = Some((slot_idx, slot_gen));
            let slot = &mut sched.domain_slots[slot_idx as usize];
            slot.active_tasks = slot.active_tasks.saturating_add(1);
            slot.active_tasks_peak = slot.active_tasks_peak.max(slot.active_tasks);
        }
        let group_idx = sched.group_index_for_task(&raw_task);
        sched.note_group_wakeup_locked(group_idx);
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

/// 供 `user::terminate_current_user_task` 专用：在单次 `SCHED` 锁（严格遵守 `SCHED -> EXIT_TABLE` 锁序）内
/// 原子完成：孤儿化尚存直系子进程 -> 重读并核验活跃父进程 -> 执行 `record_exit` 写入 `EXIT_TABLE` ->
/// 唤醒等待父进程 -> 释放持有的 `RtMutex` -> 唤醒 `join` 等待者并经两阶段切换永久切离。
pub(crate) fn finish_user_exit_under_sched_lock<F>(dying_pid: Tid, status: i32, record_exit: F) -> !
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

        // 1. 孤儿化全部尚存直系子进程（仍在 SCHED 锁内，不可被子进程抢占；零锁剥离其可能持有的前台 TTY 归属）
        for t in sched.tasks.values() {
            if let Some(ref proc) = t.user_proc
                && proc.parent_pid() == cur_tid
            {
                let child_pid = proc.pid();
                proc.mark_orphaned();
                crate::drivers::tty::clear_foreground_owner_atomic(child_pid);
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
        if let Some(ppid) = live_parent
            && let Some(parent) = sched.tasks.get(&ppid).and_then(|t| t.user_proc.as_ref())
            && parent.personality() == AbiPersonality::Linux
        {
            parent.linux.child_exit(cur_tid, status);
            interrupt_linux_locked(sched, ppid, &mut kick_mask);
        } else if let Some(ppid) = live_parent {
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

// Both idle and synchronous reapers must retire the same worker charge.
fn reap_user_task(stack: GuardedStack, task: Box<Task>) {
    // SAFETY: finish_task_switch_locked has switched away from this stack.
    unsafe { stack.free() };
    if let Some(proc) = &task.user_proc
        && task.linux_thread.is_some() && task.tid != proc.pid()
    {
        proc.mem_account().release_vm(linux::THREAD_PAGES);
        crate::agent::domain::on_user_proc_dropped(proc.domain_id(), task.tid);
        proc.linux.workers.fetch_sub(1, Ordering::AcqRel);
    }
    drop(task);
    REAP_IN_FLIGHT.fetch_sub(1, Ordering::AcqRel);
}

/// 空闲循环专用的非阻塞回收路径：清空待回收栈与用户地址空间，但绝不自旋等待他核 `REAP_IN_FLIGHT`
/// （避免空闲核在 `REAP_IN_FLIGHT > 0` 期间忙等而延迟响应新就绪任务）。
pub(super) fn reap_idle_nonblocking() {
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
            reap_user_task(stack, boxed_task);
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
                    reap_user_task(stack, boxed_task);
                }
                None => break,
            }
        }
        // 等待他核或被抢占任务已在途的 stack.free()/drop(Task) 彻底归还 Buddy/SLUB 帧：
        // 短自旋快速路径覆盖正常跨核收尾；若持续非零（如低优先级/idle-N 持有期间被抢占），
        // 必须调用不可被 is_killed() 短路的 sleep_ticks_uninterruptible(1) 真实让出 CPU，彻底杜绝退出任务占核饿死 idle-N！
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
                sleep_ticks_uninterruptible(1);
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
pub(super) fn reap_kernel_only_bounded(limit: usize) {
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

/// 检查 `tid` 是否为调度器当前托管的活跃 Ring 3 用户任务（尚未进入 `Exited`）。
pub fn is_live_user_task(tid: Tid) -> bool {
    if !is_active() || tid == IDLE_TID {
        return false;
    }
    let sched = SCHED.lock();
    sched
        .tasks
        .get(&tid)
        .is_some_and(|t| t.state != TaskState::Exited && t.user_proc.is_some())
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

/// 不可忽略地向目标 Ring 3 用户任务下发强制终止信号（用于 `AgentDomain` 4 核 SMP 进程树原子收割）：
/// - 在单次 `SCHED` 锁内校验目标仍存活、置位 `UserProcess::killed`、唤醒处于 `Sleeping`/`Blocked(ChildExit)` 的目标，
///   并对正在远端核运行的成员置位 `IPI_RESCHED` 位图；
/// - 释锁后发送跨核 IPI，确保目标在下次陷阱/系统调用/等待点安全离核并彻底回收地址空间与打开 FD。
/// 返回 `true` 表示该任务首次由存活态转为被强杀态。
pub fn kill_user_task(target_tid: Tid, exit_code: i32) -> bool {
    if !is_active() || target_tid == IDLE_TID {
        return false;
    }
    let (newly_killed, kick_mask) = {
        let mut sched = SCHED.lock();
        let cpu_id = percpu::current_cpu_id();
        let Some(task) = sched.tasks.get(&target_tid) else {
            return false;
        };
        if task.state == TaskState::Exited {
            return false;
        }
        let Some(ref proc) = task.user_proc else {
            return false;
        };
        let newly = proc.mark_killed(exit_code);
        let state = task.state;
        let mut kick_mask = 0u16;
        match state {
            TaskState::Sleeping { .. } => {
                sched.sleepers.retain(|&(tid, _)| tid != target_tid);
                let _ = sched.transition_to_ready_locked(cpu_id, target_tid, &mut kick_mask);
            }
            TaskState::Blocked(WaitReason::ChildExit(_)) => {
                let _ = sched.transition_to_ready_locked(cpu_id, target_tid, &mut kick_mask);
            }
            TaskState::Ready => {
                sched.mark_kick_target_locked(cpu_id, target_tid, &mut kick_mask);
            }
            TaskState::Running => {
                for c in 0..MAX_CPUS {
                    if sched.cpu_sched_ready[c]
                        && sched.current_per_cpu[c] == target_tid
                        && c != cpu_id
                    {
                        if let Some(pcpu) = percpu::get(c) {
                            pcpu.need_resched.store(true, Ordering::Release);
                            kick_mask |= 1u16 << c;
                        }
                    }
                }
            }
            TaskState::Switching => {
                let last_c = task.last_cpu as usize;
                if last_c < MAX_CPUS && last_c != cpu_id && sched.cpu_sched_ready[last_c] {
                    if let Some(pcpu) = percpu::get(last_c) {
                        pcpu.need_resched.store(true, Ordering::Release);
                        kick_mask |= 1u16 << last_c;
                    }
                }
            }
            TaskState::Blocked(_) | TaskState::Exited => {}
        }
        sched.sync_atomic_counters();
        (newly, kick_mask)
    };
    send_resched_ipis(kick_mask);
    newly_killed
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

/// 供 `SYS_EXECVE` / `SYS_FEXECVE` 原子切换当前任务的 `pml4_phys`、`pcid`、TLS (`IA32_FS_BASE = 0`) 与按人格差异化 FP/SSE2 状态。
pub fn update_current_exec_state(
    new_pml4: PhysAddr,
    new_pcid: u16,
    new_personality: crate::user::AbiPersonality,
) -> Result<(), VmmError> {
    if !is_active() {
        return Ok(());
    }
    #[cfg(target_arch = "x86_64")]
    let mut new_fpu = if new_personality == crate::user::AbiPersonality::Linux {
        Some(
            crate::arch::x86_64::cpu::FxSaveArea::try_new_clean()
                .ok_or(VmmError::OutOfMemory)?,
        )
    } else {
        None
    };
    let replacement = (new_personality == AbiPersonality::Linux).then(|| {
        let mask = current_linux_thread().map_or(0, |t| t.mask.load(Ordering::Acquire));
        Thread::new(mask, 0)
    });

    #[cfg(target_arch = "x86_64")]
    let old_fpu;
    {
        let mut sched = SCHED.lock();
        let cpu_id = percpu::current_cpu_id();
        let cur_tid = sched.current_tid_on(cpu_id);
        if let Some(task) = sched.tasks.get_mut(&cur_tid) {
            task.linux_thread = replacement;
            task.pml4_phys = new_pml4;
            task.pcid = new_pcid;
            #[cfg(target_arch = "x86_64")]
            {
                task.user_fs_base = 0;
                old_fpu = core::mem::replace(&mut task.fpu_state, new_fpu.take());
                unsafe {
                    let _ = crate::arch::x86_64::cpu::write_fs_base(0);
                    if let Some(ref fx) = task.fpu_state {
                        crate::arch::x86_64::cpu::enable_linux_user_fpu();
                        crate::arch::x86_64::cpu::vexel_fpu_fxrstor64(fx.as_ref() as *const _);
                    } else {
                        crate::arch::x86_64::cpu::restore_fp_trap_hw();
                    }
                }
            }
        } else {
            #[cfg(target_arch = "x86_64")]
            {
                old_fpu = None;
            }
        }
        vmm::switch_cr3(new_pml4, new_pcid, true);
    }
    #[cfg(target_arch = "x86_64")]
    drop(old_fpu);
    Ok(())
}

/// 兼容封装：仅切换当前任务地址空间（保持 `VexelNative` 语义）。
#[allow(dead_code)]
pub fn update_current_address_space(new_pml4: PhysAddr, new_pcid: u16) {
    let _ = update_current_exec_state(
        new_pml4,
        new_pcid,
        crate::user::AbiPersonality::VexelNative,
    );
}

/// 设置当前用户任务的 `IA32_FS_BASE`（`arch_prctl(ARCH_SET_FS)`），校验 `< USER_LIMIT` 并立即写入硬件 MSR。
#[cfg(target_arch = "x86_64")]
#[allow(dead_code)]
pub fn set_current_user_fs_base(addr: u64) -> bool {
    if addr >= crate::mm::addr::USER_LIMIT || !is_active() {
        return false;
    }
    let mut sched = SCHED.lock();
    let cpu_id = percpu::current_cpu_id();
    let cur_tid = sched.current_tid_on(cpu_id);
    if let Some(task) = sched.tasks.get_mut(&cur_tid) {
        task.user_fs_base = addr;
        unsafe {
            let _ = crate::arch::x86_64::cpu::write_fs_base(addr);
        }
        true
    } else {
        false
    }
}

/// 读取当前用户任务的 `IA32_FS_BASE`（`arch_prctl(ARCH_GET_FS)`）。
#[cfg(target_arch = "x86_64")]
#[allow(dead_code)]
pub fn current_user_fs_base() -> u64 {
    if !is_active() {
        return 0;
    }
    let sched = SCHED.lock();
    let cpu_id = percpu::current_cpu_id();
    let cur_tid = sched.current_tid_on(cpu_id);
    sched
        .tasks
        .get(&cur_tid)
        .map_or(0, |task| task.user_fs_base)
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

        // 角色切换前先对当前核历史周期结算，确保入域前/降权前的周期归属原组（P2-1）
        let old_group = sched.group_index_for_tid(cur);
        let now_tsc = arch::read_cycles();
        sched.settle_current_cpu_locked(cpu_id, now_tsc);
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
        let new_group = sched.group_index_for_tid(cur);
        if old_group != new_group {
            sched.cancel_cpu_reservation_locked(cpu_id);
            if let Some(og) = old_group {
                sched.domain_slots[og].running_count =
                    sched.domain_slots[og].running_count.saturating_sub(1);
            }
            if let Some(ng) = new_group {
                sched.domain_slots[ng].running_count =
                    sched.domain_slots[ng].running_count.saturating_add(1);
                if sched.hierarchical_sched {
                    sched.reserve_cpu_pass_locked(cpu_id, ng);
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
                SchedPolicy::Eevdf => {
                    if sched_ref.hierarchical_sched {
                        sched_ref.should_preempt_hierarchical_tick_locked(
                            cpu_id, cur, cur_ve, cur_vd, false,
                        )
                    } else {
                        sched_ref.eevdf.should_preempt_current_for_cpu(
                            &sched_ref.tasks,
                            &rf_buf[..rf_len],
                            cur_ve,
                            cur_vd,
                            cpu_id,
                        )
                    }
                }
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
#[cfg_attr(not(feature = "qemu-test"), allow(dead_code))]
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

// ============================================================================
// 执行域真实 on-CPU 记账槽位生命周期、两层调度 A/B 控制与 F3 HUD 只读遥测
// ============================================================================

/// 在预分配 64 槽数组中申请一个执行域 CPU 记账与 Stride 调度槽位（零堆分配，返回 `(slot_idx, generation)`）。
pub fn alloc_domain_sched_slot(weight: u32) -> Option<(u16, u32)> {
    let mut sched = SCHED.lock();
    let active_mask = sched.active_group_mask_locked();
    let mut init_pass = u64::MAX;
    for idx in 0..TOTAL_SCHED_GROUPS {
        if (active_mask & (1u128 << idx)) != 0
            && sched.domain_slots[idx].in_use
            && !sched.domain_slots[idx].frozen
        {
            init_pass = init_pass.min(sched.domain_slots[idx].pass);
        }
    }
    if init_pass == u64::MAX {
        init_pass = 0;
    }

    for idx in 0..MAX_DOMAIN_SCHED_SLOTS {
        if !sched.domain_slots[idx].in_use {
            sched.domain_slots[idx].reset_for_alloc(weight, init_pass);
            let slot_gen = sched.domain_slots[idx].generation;
            return Some((idx as u16, slot_gen));
        }
    }
    None
}

/// 将已分配的调度槽位绑定至内核 `AgentDomain` 的唯一 `domain_id`（仅用于 HUD 与诊断展示）。
pub fn bind_domain_slot_id(slot_ref: (u16, u32), domain_id: u64) {
    let idx = slot_ref.0 as usize;
    if idx >= MAX_DOMAIN_SCHED_SLOTS {
        return;
    }
    let mut sched = SCHED.lock();
    let slot = &mut sched.domain_slots[idx];
    if slot.in_use && slot.generation == slot_ref.1 {
        slot.domain_id = domain_id;
    }
}

/// 调整目标执行域的固定 CPU 权重（允许范围 `10..=1000`；槽位已冻结或代次过期返回 `false`）。
pub fn set_domain_slot_weight(slot_ref: (u16, u32), weight: u32) -> bool {
    let idx = slot_ref.0 as usize;
    if idx >= MAX_DOMAIN_SCHED_SLOTS {
        return false;
    }
    let mut sched = SCHED.lock();
    let slot = &mut sched.domain_slots[idx];
    if !slot.in_use || slot.frozen || slot.generation != slot_ref.1 {
        return false;
    }
    slot.weight = eevdf::clamp_domain_weight(weight);
    slot.pass_rem = 0;
    true
}

/// 将当前正在执行的任务原子切换归属至指定执行域槽位（先结算当前核历史周期，再切换归属并刷新预留）。
pub fn attach_current_to_domain_slot(slot_ref: (u16, u32)) -> bool {
    if !is_active() {
        return false;
    }
    let idx = slot_ref.0 as usize;
    if idx >= MAX_DOMAIN_SCHED_SLOTS {
        return false;
    }
    let mut sched = SCHED.lock();
    let cpu_id = percpu::current_cpu_id();
    let cur_tid = sched.current_tid_on(cpu_id);
    if sched.is_idle_tid(cur_tid) {
        return false;
    }
    let valid = sched.domain_slots[idx].in_use
        && !sched.domain_slots[idx].frozen
        && sched.domain_slots[idx].generation == slot_ref.1;
    if !valid {
        return false;
    }

    // 切换归属前先对原归属结算并冲销原核预留，防止把入域前的运行时间错记入新执行域
    let now_tsc = arch::read_cycles();
    sched.settle_current_cpu_locked(cpu_id, now_tsc);
    sched.cancel_cpu_reservation_locked(cpu_id);

    if let Some(old_g) = sched.group_index_for_tid(cur_tid) {
        sched.domain_slots[old_g].running_count =
            sched.domain_slots[old_g].running_count.saturating_sub(1);
    }
    sched.detach_task_domain_slot_locked(cur_tid);
    sched.note_group_wakeup_locked(idx);

    if let Some(cur) = sched.tasks.get_mut(&cur_tid) {
        cur.domain_sched_ref = Some(slot_ref);
    }
    let slot = &mut sched.domain_slots[idx];
    slot.active_tasks = slot.active_tasks.saturating_add(1);
    slot.active_tasks_peak = slot.active_tasks_peak.max(slot.active_tasks);
    slot.running_count = slot.running_count.saturating_add(1);
    if sched.hierarchical_sched {
        sched.reserve_cpu_pass_locked(cpu_id, idx);
    }
    true
}

/// 将当前运行任务从所属执行域槽位干净脱离（结算最后一片 on-CPU 周期后归还默认组）。
#[allow(dead_code)]
pub fn detach_current_from_domain_slot() {
    if !is_active() {
        return;
    }
    let mut sched = SCHED.lock();
    let cpu_id = percpu::current_cpu_id();
    let cur_tid = sched.current_tid_on(cpu_id);
    if sched.is_idle_tid(cur_tid) {
        return;
    }
    let now_tsc = arch::read_cycles();
    sched.settle_current_cpu_locked(cpu_id, now_tsc);
    sched.cancel_cpu_reservation_locked(cpu_id);

    if let Some(old_g) = sched.group_index_for_tid(cur_tid) {
        sched.domain_slots[old_g].running_count =
            sched.domain_slots[old_g].running_count.saturating_sub(1);
    }
    sched.detach_task_domain_slot_locked(cur_tid);

    if let Some(new_g) = sched.group_index_for_tid(cur_tid) {
        sched.domain_slots[new_g].running_count =
            sched.domain_slots[new_g].running_count.saturating_add(1);
        if sched.hierarchical_sched {
            sched.reserve_cpu_pass_locked(cpu_id, new_g);
        }
    }
}

/// 派生直接归属指定执行域槽位的内核工作任务（在入队变可运行前完成槽位绑定，供白盒自检与 Exp C A/B 实验复用）。
pub fn spawn_in_domain_slot_on_cpu<F>(
    name: &str,
    cfg: SpawnConfig,
    cpu_mask: u16,
    slot_ref: (u16, u32),
    entry: F,
) -> Result<Tid, VmmError>
where
    F: FnOnce() + Send + 'static,
{
    let idx = slot_ref.0 as usize;
    if idx >= MAX_DOMAIN_SCHED_SLOTS {
        return Err(VmmError::PermissionDenied);
    }
    let eff_mask = if cpu_mask == 0 { u16::MAX } else { cpu_mask };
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

        let slot_ok = sched.domain_slots[idx].in_use
            && !sched.domain_slots[idx].frozen
            && sched.domain_slots[idx].generation == slot_ref.1;
        if !slot_ok {
            SCHED.unlock_raw();
            stack.free();
            drop(task_slot);
            drop(dyn_entry);
            return Err(VmmError::PermissionDenied);
        }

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
        raw_task.domain_sched_ref = Some(slot_ref);
        sched.note_group_wakeup_locked(idx);
        {
            let slot = &mut sched.domain_slots[idx];
            slot.active_tasks = slot.active_tasks.saturating_add(1);
            slot.active_tasks_peak = slot.active_tasks_peak.max(slot.active_tasks);
        }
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

/// 在执行域关闭时原子冻结其 CPU 统计槽位并返回冻结快照（允许 `close` 后 `destroy` 前精确读取）。
pub fn freeze_domain_sched_slot(slot_ref: (u16, u32)) -> Option<DomainCpuStats> {
    let idx = slot_ref.0 as usize;
    if idx >= MAX_DOMAIN_SCHED_SLOTS {
        return None;
    }
    let mut sched = SCHED.lock();
    let cur_cpu = percpu::current_cpu_id();
    let cur_tid = sched.current_tid_on(cur_cpu);
    if sched.group_index_for_tid(cur_tid) == Some(idx) {
        let now_tsc = arch::read_cycles();
        sched.settle_current_cpu_locked(cur_cpu, now_tsc);
    }
    for c in 0..MAX_CPUS {
        let (rg, rgen, _) = sched.cpu_reserved_pass[c];
        if rg as usize == idx && rgen == slot_ref.1 {
            sched.cancel_cpu_reservation_locked(c);
        }
    }
    let accounting = sched.accounting_enabled;
    let hier = sched.hierarchical_sched;
    let slot = &mut sched.domain_slots[idx];
    if !slot.in_use || slot.generation != slot_ref.1 {
        return None;
    }
    slot.frozen = true;
    slot.reserved_pass_delta = 0;
    Some(slot.to_cpu_stats(accounting, hier))
}

/// 读取指定执行域槽位的实时或已冻结 [`DomainCpuStats`] 快照（零堆分配）。
pub fn snapshot_domain_sched_slot(slot_ref: (u16, u32)) -> Option<DomainCpuStats> {
    let idx = slot_ref.0 as usize;
    if idx >= MAX_DOMAIN_SCHED_SLOTS {
        return None;
    }
    let mut sched = SCHED.lock();
    let accounting = sched.accounting_enabled;
    let hier = sched.hierarchical_sched;
    let live_match = sched.domain_slots[idx].in_use
        && sched.domain_slots[idx].generation == slot_ref.1;
    if !live_match {
        return None;
    }
    if !sched.domain_slots[idx].frozen {
        let cur_cpu = percpu::current_cpu_id();
        let cur_tid = sched.current_tid_on(cur_cpu);
        if sched.group_index_for_tid(cur_tid) == Some(idx) {
            let now_tsc = arch::read_cycles();
            sched.settle_current_cpu_locked(cur_cpu, now_tsc);
        }
    }
    Some(sched.domain_slots[idx].to_cpu_stats(accounting, hier))
}

/// 销毁并释放执行域调度槽位，同时递增 `generation` 防止旧代引用污染后续新域。
pub fn free_domain_sched_slot(slot_ref: (u16, u32)) {
    let idx = slot_ref.0 as usize;
    if idx >= MAX_DOMAIN_SCHED_SLOTS {
        return;
    }
    let mut sched = SCHED.lock();
    for c in 0..MAX_CPUS {
        let (rg, rgen, _) = sched.cpu_reserved_pass[c];
        if rg as usize == idx && rgen == slot_ref.1 {
            sched.cancel_cpu_reservation_locked(c);
        }
    }
    let slot = &mut sched.domain_slots[idx];
    if slot.in_use && slot.generation == slot_ref.1 {
        slot.release_and_bump_gen();
    }
}

/// 统计当前已占用（未销毁）的用户执行域调度槽位总数（供零泄漏自检校验）。
#[allow(dead_code)]
pub fn active_domain_sched_slot_count() -> usize {
    let sched = SCHED.lock();
    sched.domain_slots[..MAX_DOMAIN_SCHED_SLOTS]
        .iter()
        .filter(|s| s.in_use)
        .count()
}

/// 热切换执行域真实 on-CPU 记账开关（返回切换前状态，供 Exp C1 单因素 A/B 实验使用）。
pub fn set_domain_accounting_enabled(enabled: bool) -> bool {
    let mut sched = SCHED.lock();
    let prev = sched.accounting_enabled;
    if prev != enabled {
        let cur_cpu = percpu::current_cpu_id();
        let now_tsc = arch::read_cycles();
        if prev {
            sched.settle_current_cpu_locked(cur_cpu, now_tsc);
        }
        sched.accounting_enabled = enabled;
        DOMAIN_ACCOUNTING_ENABLED.store(enabled, Ordering::Release);
        if enabled {
            for c in 0..MAX_CPUS {
                if sched.cpu_sched_ready[c] {
                    // 远端核置 0，待其下次 Tick/Switch 用本核本地时钟锚定，杜绝 RV64 跨核 rdcycle 混用
                    sched.last_account_tsc[c] = if c == cur_cpu { now_tsc } else { 0 };
                }
            }
        }
    }
    prev
}

/// 无锁查询执行域真实 on-CPU 记账当前是否开启。
#[inline]
pub fn is_domain_accounting_enabled() -> bool {
    DOMAIN_ACCOUNTING_ENABLED.load(Ordering::Acquire)
}

/// 热切换两层公平调度（`true` = 外层 Stride + 内层 EEVDF，`false` = 平铺 EEVDF；返回旧状态）。
pub fn set_hierarchical_sched_enabled(enabled: bool) -> bool {
    let mut sched = SCHED.lock();
    let prev = sched.hierarchical_sched;
    if prev != enabled {
        let cur_cpu = percpu::current_cpu_id();
        let now_tsc = arch::read_cycles();
        for c in 0..MAX_CPUS {
            sched.cancel_cpu_reservation_locked(c);
            if sched.cpu_sched_ready[c] {
                // 远端核置 0，待其下次 Tick/Switch 用本核本地时钟锚定
                sched.last_account_tsc[c] = if c == cur_cpu { now_tsc } else { 0 };
            }
        }
        sched.hierarchical_sched = enabled;
        DOMAIN_HIERARCHICAL_SCHED.store(enabled, Ordering::Release);
        if enabled {
            // 对齐活跃组基线 pass 防止从平铺切回分层瞬间出现历史漂移
            let mut base_pass = 0u64;
            for idx in 0..TOTAL_SCHED_GROUPS {
                if sched.domain_slots[idx].in_use && !sched.domain_slots[idx].frozen {
                    base_pass = base_pass.max(sched.domain_slots[idx].pass);
                }
            }
            for idx in 0..TOTAL_SCHED_GROUPS {
                if sched.domain_slots[idx].in_use && !sched.domain_slots[idx].frozen {
                    sched.domain_slots[idx].pass = base_pass;
                    sched.domain_slots[idx].pass_rem = 0;
                    sched.domain_slots[idx].reserved_pass_delta = 0;
                }
            }
            for c in 0..MAX_CPUS {
                if sched.cpu_sched_ready[c] {
                    let tid = sched.current_per_cpu[c];
                    if tid != sched.idle_per_cpu[c]
                        && let Some(g) = sched.group_index_for_tid(tid)
                    {
                        sched.reserve_cpu_pass_locked(c, g);
                    }
                }
            }
        }
    }
    prev
}

/// 无锁查询两层执行域公平调度当前是否开启。
#[inline]
pub fn is_hierarchical_sched_enabled() -> bool {
    DOMAIN_HIERARCHICAL_SCHED.load(Ordering::Acquire)
}

/// 锁外采集 F3 HUD 执行域 CPU 份额摘要（零堆分配、单次短锁 `SCHED`，保持 `IF=1` 渲染契约）。
pub fn domain_sched_hud_summary() -> DomainSchedHudSummary {
    let trace_st = trace::stats();
    let mut entries = [DomainSchedHudSnapshot::empty(); 6];
    let mut len = 0usize;
    let mut total_runtime_cycles = 0u64;
    let mut active_user_domains = 0usize;

    let (accounting_enabled, hierarchical_sched) = {
        let sched = SCHED.lock();
        let group_of = |t: &Task| {
            if let Some((slot_idx, slot_gen)) = t.domain_sched_ref {
                let idx = slot_idx as usize;
                if idx < MAX_DOMAIN_SCHED_SLOTS
                    && sched.domain_slots[idx].in_use
                    && sched.domain_slots[idx].generation == slot_gen
                {
                    return idx;
                }
            }
            if t.agent_role == AgentRole::Coordinator {
                SYSTEM_COORD_GROUP
            } else {
                SYSTEM_DEFAULT_GROUP
            }
        };

        // 1. 优先汇总所有活跃/未销毁用户执行域
        for idx in 0..MAX_DOMAIN_SCHED_SLOTS {
            let s = &sched.domain_slots[idx];
            if !s.in_use {
                continue;
            }
            active_user_domains += 1;
            total_runtime_cycles = total_runtime_cycles.saturating_add(s.runtime_cycles);
            if len < entries.len() {
                let ready_cnt = sched.eevdf.count_ready_in_group(&sched.tasks, idx, group_of);
                entries[len] = DomainSchedHudSnapshot {
                    slot_idx: idx as u16,
                    domain_id: s.domain_id,
                    is_system_group: false,
                    frozen: s.frozen,
                    weight: s.weight,
                    runnable_count: ready_cnt,
                    running_count: s.running_count,
                    active_tasks: s.active_tasks,
                    runtime_cycles: s.runtime_cycles,
                    context_switches: s.context_switches,
                    migrations: s.migrations,
                    pip_boost_events: s.pip_boost_events,
                };
                len += 1;
            }
        }

        // 2. 补充常驻协调者组与默认普通组，确保空闲态下 F3 依然呈现真实 on-CPU 占比
        for &sys_idx in &[SYSTEM_COORD_GROUP, SYSTEM_DEFAULT_GROUP] {
            let s = &sched.domain_slots[sys_idx];
            total_runtime_cycles = total_runtime_cycles.saturating_add(s.runtime_cycles);
            if len < entries.len() {
                let ready_cnt = sched
                    .eevdf
                    .count_ready_in_group(&sched.tasks, sys_idx, group_of);
                entries[len] = DomainSchedHudSnapshot {
                    slot_idx: sys_idx as u16,
                    domain_id: 0,
                    is_system_group: true,
                    frozen: false,
                    weight: s.weight,
                    runnable_count: ready_cnt,
                    running_count: s.running_count,
                    active_tasks: ready_cnt.saturating_add(s.running_count),
                    runtime_cycles: s.runtime_cycles,
                    context_switches: s.context_switches,
                    migrations: s.migrations,
                    pip_boost_events: s.pip_boost_events,
                };
                len += 1;
            }
        }

        (sched.accounting_enabled, sched.hierarchical_sched)
    };

    DomainSchedHudSummary {
        accounting_enabled,
        hierarchical_sched,
        total_runtime_cycles,
        active_user_domains,
        pip_inherits: trace_st.pip_inherits,
        pip_restores: trace_st.pip_restores,
        entries,
        len,
    }
}

pub(crate) fn current_linux_thread() -> Option<Arc<Thread>> {
    let sched = SCHED.lock();
    sched.tasks.get(&percpu::current_tid())?.linux_thread.clone()
}

pub(crate) fn allowed_cpus() -> u16 {
    let sched = SCHED.lock();
    let tid = sched.current_tid_on(percpu::current_cpu_id());
    let mask = sched.tasks.get(&tid).map_or(1, |task| task.cpu_mask);
    let mut online = 0;
    for cpu in 0..MAX_CPUS.min(16) {
        if sched.cpu_sched_ready[cpu] {
            online |= 1 << cpu;
        }
    }
    (mask & online).max(1)
}

pub(crate) fn linux_runtime(proc: &UserProcess) -> (bool, u64) {
    let sched = SCHED.lock();
    let Some(task) = sched.tasks.get(&proc.pid()) else {
        return (false, 0);
    };
    let sleeping = matches!(task.state, TaskState::Sleeping { .. } | TaskState::Blocked(_));
    (sleeping, task.ticks_run)
}

fn visible_linux_task(caller: &UserProcess, task: &Task) -> bool {
    task.state != TaskState::Exited && task.linux_thread.is_some()
        && task.user_proc.as_ref().is_some_and(|p| {
            p.personality() == AbiPersonality::Linux && p.domain_id() == caller.domain_id()
                && p.linux.session.load(Ordering::Acquire) == caller.linux.session.load(Ordering::Acquire)
        })
}

pub(crate) fn linux_process(caller: &UserProcess, pid: Tid) -> Option<Arc<UserProcess>> {
    let sched = SCHED.lock();
    let task = sched.tasks.get(&pid)?;
    let proc = task.user_proc.as_ref()?;
    (pid == proc.pid() && visible_linux_task(caller, task)).then(|| Arc::clone(proc))
}

/// Snapshot only Linux tasks in the caller's session AND execution domain.
/// Return strong references so TID reuse cannot redirect a signal.
pub(crate) fn linux_targets(caller: &UserProcess, threads: bool)
    -> Vec<(Tid, Arc<UserProcess>, Arc<Thread>)>
{
    let mut result = Vec::new();
    let sched = SCHED.lock();
    for task in sched.tasks.values() {
        let (Some(proc), Some(thread)) = (&task.user_proc, &task.linux_thread) else {
            continue;
        };
        if (threads || task.tid == proc.pid()) && visible_linux_task(caller, task) {
            result.push((task.tid, Arc::clone(proc), Arc::clone(thread)));
        }
    }
    result
}

pub(crate) fn interrupt_linux(pid: Tid) {
    let mut kick = 0;
    {
        let mut sched = SCHED.lock();
        interrupt_linux_locked(&mut sched, pid, &mut kick);
        sched.sync_atomic_counters();
    }
    send_resched_ipis(kick);
}

fn interrupt_linux_locked(sched: &mut super::Scheduler, pid: Tid, kick: &mut u16) {
    let cpu = percpu::current_cpu_id();
    let mut tids = [0; super::MAX_TASKS];
    let mut count = 0;
    for t in sched.tasks.values() {
        if t.user_proc.as_ref().is_some_and(|p| p.pid() == pid)
            && matches!(t.state, TaskState::Sleeping { .. } | TaskState::Blocked(WaitReason::ChildExit(_)))
        {
            tids[count] = t.tid;
            count += 1;
        }
    }
    for &tid in &tids[..count] {
        sched.sleepers.retain(|&(id, _)| id != tid);
        sched.transition_to_ready_locked(cpu, tid, kick);
    }
}
