//! RT-Mutex 优先级继承协议（PIP）、死锁环路检测与传递性捐赠链传播。

use alloc::vec::Vec;

use crate::arch::percpu;
use crate::sched::task::{PRIO_NORMAL, PRIO_RT_LOW, TaskState, Tid, WaitReason};
use crate::sched::trace::{self, SchedReason};
use crate::sync::rt_mutex::{self, RtMutexError};
use crate::sync::{pip_enabled, spinlock};

use super::smp::{send_resched_ipis, switch_locked, switch_or_defer_locked};
use super::{
    MAX_PI_CHAIN_DEPTH, MAX_TASKS, PiMutexState, SCHED, Scheduler, WakeTarget, is_active,
};

/// 在任务退出前强制释放其仍持有的全部 `RtMutex`（移交所有权并唤醒最高优先级等待者，防永久死锁）。
pub(super) fn release_all_owned_mutexes_locked(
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
            let cur_group = sched.group_index_for_tid(dying_tid);
            let next_group = sched.group_index_for_tid(next_tid);
            let mut rem_max_prio = 0u8;
            let mut rem_cross_group = false;
            if pip_enabled()
                && let Some(m) = sched.pi_mutexes.get(&mutex_id)
            {
                for &wtid in &m.waiters {
                    if let Some(wt) = sched.tasks.get(&wtid) {
                        rem_max_prio = rem_max_prio.max(wt.effective_prio);
                        if !rem_cross_group {
                            let wg = sched.group_index_for_tid(wtid);
                            if wt.pip_domain_bypass
                                || (wg.is_some() && next_group.is_some() && wg != next_group)
                            {
                                rem_cross_group = true;
                            }
                        }
                    }
                }
            }
            let mut next_boosted = false;
            let mut next_bypassed = false;
            if let Some(nt) = sched.tasks.get_mut(&next_tid) {
                nt.waiting_on = None;
                if !nt.owned_mutexes.contains(&mutex_id) {
                    nt.owned_mutexes.push(mutex_id);
                }
                if rem_max_prio > nt.effective_prio {
                    nt.effective_prio = rem_max_prio;
                    next_boosted = true;
                }
                if rem_cross_group && !nt.is_rt_band() && !nt.pip_domain_bypass {
                    nt.pip_domain_bypass = true;
                    next_bypassed = true;
                }
                // 跨域显式移交锁所有权时置单次派发提示（上核瞬间清零），避免无关后台工作组插队拉长锁链尾延迟
                if pip_enabled()
                    && !nt.is_rt_band()
                    && next_group.is_some()
                    && cur_group.is_some()
                    && next_group != cur_group
                {
                    nt.pip_handoff_pending = true;
                }
            }
            if next_boosted || next_bypassed {
                sched.note_pip_boost_for_tid_locked(next_tid);
                trace::record(dying_tid, next_tid, policy, SchedReason::PipInherit);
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

        // 1. 记录每个任务旧 effective_prio 并重置为 base_prio（同步清空跨域 PIP 越组标记）
        for task in sched.tasks.values_mut() {
            task.pi_saved_prio = task.effective_prio;
            task.effective_prio = task.base_prio;
            task.pip_domain_bypass = false;
        }

        // 2. 若启用 PIP，对全部已持有互斥锁迭代不动点传播最大等待者优先级与跨域越组提权（无环图必收敛）
        if enabled {
            for _ in 0..MAX_PI_CHAIN_DEPTH {
                let mut changed = false;
                let mut mutex_count = 0usize;
                let mut mutex_owners = [(0u64, 0u32); MAX_TASKS];
                for (&mid, m) in sched.pi_mutexes.iter() {
                    if let Some(owner_tid) = m.owner
                        && mutex_count < mutex_owners.len()
                    {
                        mutex_owners[mutex_count] = (mid, owner_tid);
                        mutex_count += 1;
                    }
                }
                for &(mid, owner_tid) in &mutex_owners[..mutex_count] {
                    let owner_group = sched.group_index_for_tid(owner_tid);
                    let mut max_waiter_prio = 0u8;
                    let mut cross_group = false;
                    if let Some(m) = sched.pi_mutexes.get(&mid) {
                        for &wtid in &m.waiters {
                            if let Some(wt) = sched.tasks.get(&wtid) {
                                max_waiter_prio = max_waiter_prio.max(wt.effective_prio);
                                if !cross_group {
                                    let wg = sched.group_index_for_tid(wtid);
                                    if wt.pip_domain_bypass
                                        || (wg.is_some() && owner_group.is_some() && wg != owner_group)
                                    {
                                        cross_group = true;
                                    }
                                }
                            }
                        }
                    }
                    if let Some(owner) = sched.tasks.get_mut(&owner_tid) {
                        if max_waiter_prio > owner.effective_prio {
                            owner.effective_prio = max_waiter_prio;
                            changed = true;
                        }
                        if cross_group && !owner.is_rt_band() && !owner.pip_domain_bypass {
                            owner.pip_domain_bypass = true;
                            changed = true;
                        }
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

/// 沿 `waiter -> mutex -> owner -> waiting_on -> ...` 传递性传播优先级继承与跨域越组提权（有界上限 `MAX_PI_CHAIN_DEPTH`）。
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
    let donor_group = sched.group_index_for_tid(trigger_tid);

    for _ in 0..MAX_PI_CHAIN_DEPTH {
        let Some(owner_tid) = sched.pi_mutexes.get(&cur_mutex).and_then(|m| m.owner) else {
            break;
        };
        let (owner_eff, owner_bypass, owner_is_rt, next_wait_mutex) = match sched.tasks.get(&owner_tid) {
            Some(t) => (t.effective_prio, t.pip_domain_bypass, t.is_rt_band(), t.waiting_on),
            None => break,
        };
        let owner_group = sched.group_index_for_tid(owner_tid);
        let cross_group = donor_group.is_some() && owner_group.is_some() && donor_group != owner_group;
        let need_prio_boost = donor_prio > owner_eff;
        let need_domain_bypass = cross_group && !owner_is_rt && !owner_bypass;

        if !need_prio_boost && !need_domain_bypass {
            break;
        }

        if let Some(owner) = sched.tasks.get_mut(&owner_tid) {
            if need_prio_boost {
                owner.effective_prio = donor_prio;
            }
            if need_domain_bypass && !owner.is_rt_band() {
                owner.pip_domain_bypass = true;
            }
        }
        sched.note_pip_boost_for_tid_locked(owner_tid);
        if need_prio_boost {
            sched.sync_pip_fair_boost_locked(owner_tid);
        }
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

        // 2. 基于 base_prio 与剩余仍持有互斥锁的最大等待者优先级精确重算 effective_prio 与跨域越组标记（分块栈上拷贝，零堆分配）
        let (base_prio, old_eff, old_bypass, owned_len) = sched
            .tasks
            .get(&cur_tid)
            .map_or((PRIO_NORMAL, PRIO_NORMAL, false, 0), |t| {
                (t.base_prio, t.effective_prio, t.pip_domain_bypass, t.owned_mutexes.len())
            });
        let cur_group = sched.group_index_for_tid(cur_tid);

        let mut recomputed = base_prio;
        let mut still_cross_group = false;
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
                                if !still_cross_group {
                                    let wg = sched.group_index_for_tid(wtid);
                                    if wt.pip_domain_bypass
                                        || (wg.is_some() && cur_group.is_some() && wg != cur_group)
                                    {
                                        still_cross_group = true;
                                    }
                                }
                            }
                        }
                    }
                }
                offset += chunk_len;
            }
        }
        let mut restored_pip = false;
        let bypass_cleared = old_bypass && !still_cross_group;
        if recomputed < old_eff || bypass_cleared {
            if let Some(cur) = sched.tasks.get_mut(&cur_tid) {
                if recomputed < old_eff {
                    cur.effective_prio = recomputed;
                }
                if bypass_cleared {
                    cur.pip_domain_bypass = false;
                }
            }
            if recomputed < old_eff {
                // 若经 PIP 从 RT 带回落至公平带，必须重锚定冻结的 vruntime/eligible_time 防止垄断公平带 CPU
                if old_eff >= PRIO_RT_LOW && recomputed < PRIO_RT_LOW {
                    sched.reanchor_from_rt_to_fair_locked(cur_tid);
                }
                sched.sync_pip_fair_boost_locked(cur_tid);
            }
            trace::record(cur_tid, cur_tid, policy, SchedReason::PipRestore);
            restored_pip = true;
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
            // 若该互斥锁仍有其余等待者且 PIP 开启，确保新持锁者继承剩余等待者最高优先级与跨域越组提权
            let next_group = sched.group_index_for_tid(next_tid);
            let mut rem_max_prio = 0u8;
            let mut rem_cross_group = false;
            if pip_enabled()
                && let Some(m) = sched.pi_mutexes.get(&mutex_id)
            {
                for &wtid in &m.waiters {
                    if let Some(wt) = sched.tasks.get(&wtid) {
                        rem_max_prio = rem_max_prio.max(wt.effective_prio);
                        if !rem_cross_group {
                            let wg = sched.group_index_for_tid(wtid);
                            if wt.pip_domain_bypass
                                || (wg.is_some() && next_group.is_some() && wg != next_group)
                            {
                                rem_cross_group = true;
                            }
                        }
                    }
                }
            }

            let mut next_boosted = false;
            let mut next_bypassed = false;
            if let Some(nt) = sched.tasks.get_mut(&next_tid) {
                nt.waiting_on = None;
                if !nt.owned_mutexes.contains(&mutex_id) {
                    nt.owned_mutexes.push(mutex_id);
                }
                if rem_max_prio > nt.effective_prio {
                    nt.effective_prio = rem_max_prio;
                    next_boosted = true;
                }
                if rem_cross_group && !nt.is_rt_band() && !nt.pip_domain_bypass {
                    nt.pip_domain_bypass = true;
                    next_bypassed = true;
                }
                // 跨域显式移交锁所有权时置单次派发提示（上核瞬间清零），避免无关后台工作组插队拉长锁链尾延迟
                if pip_enabled()
                    && !nt.is_rt_band()
                    && next_group.is_some()
                    && cur_group.is_some()
                    && next_group != cur_group
                {
                    nt.pip_handoff_pending = true;
                }
            }
            if next_boosted || next_bypassed {
                sched.note_pip_boost_for_tid_locked(next_tid);
                trace::record(cur_tid, next_tid, policy, SchedReason::PipInherit);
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
            if sched.should_preempt_for_wakeup_on_cpu(cpu_id, next_owner)
                || (restored_pip && sched.hierarchical_sched && sched.has_runnable_for_cpu(cpu_id))
            {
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

        // 4. 若当前核有更高优先级就绪任务满足策略感知抢占条件（RT/MLFQ/EEVDF），或刚撤回跨域 PIP 提权且他域就绪，立即抢占或安全延迟重调度
        if sched.should_preempt_for_wakeup_on_cpu(cpu_id, None)
            || (restored_pip && sched.hierarchical_sched && sched.has_runnable_for_cpu(cpu_id))
        {
            switch_or_defer_locked(sched_ptr, entry_depth, SchedReason::Wake, 0);
        } else {
            SCHED.unlock_raw();
        }
    }
}
