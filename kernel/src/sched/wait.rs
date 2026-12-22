//! 任务让出、定时器睡眠、输入/I/O 等待队列与信号量阻塞唤醒原语。

use core::sync::atomic::{AtomicU32, Ordering};

use crate::arch::{self, percpu, pit};
use crate::sched::eevdf;
use crate::sched::task::{TaskState, Tid, WaitReason};
use crate::sched::trace::{SchedPolicy, SchedReason};
use crate::sync::spinlock;

use super::lifecycle::reap_exited;
use super::smp::{send_resched_ipis, switch_locked, switch_or_defer_locked};
use super::{
    INPUT_WAITER_TID, NO_TID_SENTINEL, REAP_PENDING, SCHED, USER_REAP_PENDING, WakeTarget,
    is_active,
};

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
        if let Some(t) = sched.tasks.get(&cur_tid)
            && t.user_proc.as_ref().is_some_and(|p| p.is_killed())
        {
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

/// 内核内部回收退避专用（供 `reap_exited` 等待被抢占 `idle-N` 完成在途 `REAP_IN_FLIGHT` 收尾）：
/// 即使当前用户任务已标记 `is_killed()` 也必须真实进入 `Sleeping` 让出本核 1 tick，
/// 杜绝已标记强杀的任务在退出回收路径空转占核、永久饿死本核钉扎的 `idle-N`。
pub(super) fn sleep_ticks_uninterruptible(ticks: u64) {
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
        if cur_tid == sched.idle_tid_on(cpu_id) {
            SCHED.unlock_raw();
            None
        } else {
            // 严格 Dekker SeqCst 序：先发布等待者再复核 has_input()，闭合多核 SMP 跨核 IRQ1 丢失唤醒窗口
            INPUT_WAITER_TID.store(cur_tid, Ordering::SeqCst);
            if has_input() {
                let _ = INPUT_WAITER_TID.compare_exchange(
                    cur_tid,
                    NO_TID_SENTINEL,
                    Ordering::SeqCst,
                    Ordering::Relaxed,
                );
                SCHED.unlock_raw();
                None
            } else {
                let wake_tick = pit::ticks().saturating_add(ticks);
                sched.prepare_fair_block_locked(cur_tid);
                if let Some(t) = sched.tasks.get_mut(&cur_tid) {
                    t.state = TaskState::Sleeping { wake_tick };
                }
                sched.sleepers.push((cur_tid, wake_tick));
                switch_locked(sched_ptr, SchedReason::Block, false, false, 0);
                Some(cur_tid)
            }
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
    if INPUT_WAITER_TID.load(Ordering::SeqCst) == NO_TID_SENTINEL {
        return;
    }
    let entry_depth = spinlock::irq_disable_depth();
    unsafe {
        let sched_ptr = SCHED.lock_raw();
        let sched = &mut *sched_ptr;
        let cpu_id = percpu::current_cpu_id();
        let waiter = INPUT_WAITER_TID.swap(NO_TID_SENTINEL, Ordering::SeqCst);
        if waiter == NO_TID_SENTINEL {
            SCHED.unlock_raw();
            return;
        }
        sched.sleepers.retain(|&(tid, _)| tid != waiter);
        let had_other_runnable = sched.has_runnable_for_cpu(cpu_id);
        let mut kick_mask = 0u16;
        let woke = sched.wake_task_for_reason_locked(
            cpu_id,
            waiter,
            WakeTarget::Sleeping,
            &mut kick_mask,
        );
        sched.sync_atomic_counters();
        if woke && sched.should_preempt_for_wakeup_on_cpu(cpu_id, Some(waiter)) {
            if entry_depth == 0
                && !had_other_runnable
                && sched.current_tid_on(cpu_id) == sched.idle_tid_on(cpu_id)
            {
                kick_mask = 0;
            }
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
        if let Some(t) = sched.tasks.get(&cur_tid)
            && t.user_proc.as_ref().is_some_and(|p| p.is_killed())
        {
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
        let had_other_runnable = sched.has_runnable_for_cpu(cpu_id);
        let mut kick_mask = 0u16;
        let woke = sched.wake_task_for_reason_locked(
            cpu_id,
            waiter,
            WakeTarget::Sleeping,
            &mut kick_mask,
        );
        sched.sync_atomic_counters();
        if woke && sched.should_preempt_for_wakeup_on_cpu(cpu_id, Some(waiter)) {
            if entry_depth == 0
                && !had_other_runnable
                && sched.current_tid_on(cpu_id) == sched.idle_tid_on(cpu_id)
            {
                kick_mask = 0;
            }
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
