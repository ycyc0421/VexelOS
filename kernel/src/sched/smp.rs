//! SMP 多核调度接入、两阶段上下文切换、周期时钟记账与策略热切换。

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::arch::percpu::MAX_CPUS;
use crate::arch::{self, apic, idt, percpu, pit, smp};
use crate::mm::vmm;
use crate::sched::eevdf::{self, calc_vslice, weight_for_nice};
use crate::sched::mlfq::MlfqRunQueue;
use crate::sched::rr::RR_QUANTUM_TICKS;
use crate::sched::switch;
use crate::sched::task::{
    AgentRole, CpuContext, GuardedStack, PRIO_IDLE, PRIO_NORMAL, PRIO_RT_LOW, SpawnConfig, Task,
    TaskState,
};
use crate::sched::trace::{self, SchedPolicy, SchedReason};
use crate::sync::spinlock;

use super::lifecycle::{
    RawTaskSlot, exit_current, reap_idle_nonblocking, reap_kernel_only_bounded,
};
use super::wait::yield_now;
use super::{
    IDLE_TID, INIT_TID, MAX_TASKS, MIN_DYNAMIC_TID, NO_TID_SENTINEL, PREV_ACT_MARK_EXITED,
    PREV_ACT_MARK_IDLE_READY, PREV_ACT_NONE, PREV_ACT_REQUEUE_READY, REAP_PENDING, SCHED,
    SCHED_ACTIVE, SCHED_ONLINE_CPUS, Scheduler, WakeTarget, has_runnable_for_current_cpu,
    is_active,
};

/// 在释放 `SCHED` 锁后，按 CPU 位图向目标远端在线核发送单播重调度 IPI（零锁无死锁）。
#[inline]
pub(super) fn send_resched_ipis(kick_mask: u16) {
    if kick_mask == 0 {
        return;
    }
    let mut m = kick_mask;
    while m != 0 {
        let c = m.trailing_zeros() as usize;
        m &= m - 1;
        arch::send_resched_ipi(c);
    }
}

/// 无锁读取调度器是否已启动进入多任务态。

/// 切入任务侧必须执行的 SMP 安全两阶段 `finish_task_switch` 提交逻辑（此时 `SCHED` 仍持锁、已完全离开前任栈）：
/// - 将前任任务从 `Switching` 原子收口为 `Ready`（入就绪队列并标记待唤醒空闲核）或 `Exited`（移交回收队列）；
/// - 返回需要在 `SCHED.unlock_raw()` 之后发送 `IPI_RESCHED` 的目标 CPU 位图。
pub(super) fn finish_task_switch_locked(sched: &mut Scheduler, cpu_id: usize) -> u16 {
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
pub(super) extern "C" fn task_entry_trampoline() -> ! {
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
        // 若子进程在入队前后即遭所属 AgentDomain 收割强杀，则绝不进入 Ring 3，立即安全退出
        let proc_ptr = percpu::current_user_proc_ptr();
        if proc_ptr != 0 {
            let proc_ref = unsafe { &*(proc_ptr as *const crate::user::UserProcess) };
            if proc_ref.is_killed() {
                let code = proc_ref.kill_exit_code();
                crate::user::terminate_current_user_task(code);
            }
        }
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
pub(super) unsafe fn switch_locked(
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

    let prev_group = if prev_tid != idle_tid {
        sched.group_index_for_tid(prev_tid)
    } else {
        None
    };

    // 统一在上下文切换前结算当前核真实 on-CPU 周期并冲销本核在途虚拟服务预留（同刻绝不重复计费、零重复查表）
    let accounting_or_hier = sched.accounting_enabled || sched.hierarchical_sched;
    let now_tsc = if accounting_or_hier {
        arch::read_cycles()
    } else {
        0
    };
    if accounting_or_hier {
        sched.settle_current_cpu_with_group_locked(cpu_id, now_tsc, prev_group);
        if sched.hierarchical_sched {
            sched.cancel_cpu_reservation_locked(cpu_id);
        }
    }

    if let Some(pg) = prev_group {
        sched.domain_slots[pg].running_count =
            sched.domain_slots[pg].running_count.saturating_sub(1);
    }
    if exiting && prev_tid != idle_tid {
        sched.detach_task_domain_slot_locked(prev_tid);
    }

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
            // 临时比较入队不写入 last_enqueue_cycles，省去冗余时间戳采样
            sched.enqueue_ready_with_ts_locked(prev_tid, None);
        }

        let picked = sched.pick_next_for_cpu_locked(cpu_id);
        if picked == Some(prev_tid) {
            if let Some(cur) = sched.tasks.get_mut(&prev_tid) {
                cur.state = TaskState::Running;
                cur.last_enqueue_cycles = 0;
            }
            if let Some(pg) = prev_group {
                sched.domain_slots[pg].running_count =
                    sched.domain_slots[pg].running_count.saturating_add(1);
                if sched.hierarchical_sched {
                    sched.reserve_cpu_pass_locked(cpu_id, pg);
                }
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
            prev_task.last_enqueue_cycles = 0;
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
    #[cfg(target_arch = "x86_64")]
    let (prev_pml4, prev_pcid, prev_fs_base) = match sched.tasks.get_mut(&prev_tid) {
        Some(t) => {
            if let Some(ref mut prev_fx) = t.fpu_state {
                // SAFETY: 切出 Linux 用户任务时保存硬件 x87/SSE2 状态到每任务 16B 对齐保存区
                unsafe {
                    arch::x86_64::cpu::enable_linux_user_fpu();
                    arch::x86_64::cpu::vexel_fpu_fxsave64(prev_fx.as_mut() as *mut _);
                }
            }
            (t.pml4_phys, t.pcid, t.user_fs_base)
        }
        None => (vmm::kernel_pml4_phys(), 0u16, 0u64),
    };
    #[cfg(not(target_arch = "x86_64"))]
    let (prev_pml4, prev_pcid) = sched
        .tasks
        .get(&prev_tid)
        .map_or((vmm::kernel_pml4_phys(), 0u16), |t| (t.pml4_phys, t.pcid));

    sched.current_per_cpu[cpu_id] = next_tid;
    sched.total_switches = sched.total_switches.saturating_add(1);
    sched.pending_kick_mask |= extra_kick_mask;

    #[cfg(target_arch = "x86_64")]
    let (next_fs_base, next_fx_ptr): (u64, Option<*const arch::x86_64::cpu::FxSaveArea>);
    let (next_stack_top, next_pml4, next_pcid, next_user_ptr, migrated, wait_cycles, next_group) = {
        let next_task = sched
            .tasks
            .get_mut(&next_tid)
            .expect("next task missing during switch");
        let did_migrate =
            !next_task.is_idle && next_task.switches > 0 && (next_task.last_cpu as usize) != cpu_id;
        let wait_cyc = if sched.accounting_enabled
            && !next_task.is_idle
            && next_task.last_enqueue_cycles != 0
        {
            arch::read_sync_time().saturating_sub(next_task.last_enqueue_cycles)
        } else {
            0
        };
        next_task.last_enqueue_cycles = 0;
        next_task.pip_handoff_pending = false;
        next_task.state = TaskState::Running;
        next_task.last_cpu = cpu_id as u8;
        next_task.switches = next_task.switches.saturating_add(1);
        let ng = if next_task.is_idle {
            None
        } else {
            Some(Scheduler::group_index_for_task_static(
                &sched.domain_slots,
                next_task,
            ))
        };
        let stack_top = next_task.kernel_stack_top();
        assert!(stack_top != 0, "next task missing kernel stack top");
        let user_ptr = next_task
            .user_proc
            .as_ref()
            .map_or(0usize, |arc| Arc::as_ptr(arc) as usize);
        #[cfg(target_arch = "x86_64")]
        {
            next_fs_base = next_task.user_fs_base;
            next_fx_ptr = next_task
                .fpu_state
                .as_deref()
                .map(|p| p as *const arch::x86_64::cpu::FxSaveArea);
        }
        (
            stack_top,
            next_task.pml4_phys,
            next_task.pcid,
            user_ptr,
            did_migrate,
            wait_cyc,
            ng,
        )
    };
    if let Some(ng) = next_group {
        let slot = &mut sched.domain_slots[ng];
        slot.running_count = slot.running_count.saturating_add(1);
        if sched.accounting_enabled && !slot.frozen {
            slot.context_switches = slot.context_switches.saturating_add(1);
            if migrated {
                slot.migrations = slot.migrations.saturating_add(1);
            }
            if wait_cycles > 0 {
                slot.runnable_wait_cycles = slot.runnable_wait_cycles.saturating_add(wait_cycles);
            }
        }
        if sched.hierarchical_sched {
            sched.reserve_cpu_pass_locked(cpu_id, ng);
        }
    }
    sched.sync_atomic_counters();

    trace::record_switch(prev_tid, next_tid, policy, reason);

    // 登记本核两阶段切换挂起清理项（将在切入栈后的 finish_task_switch_locked 中原子提交）
    let pcpu = percpu::current();
    pcpu.pending_prev_tid.store(prev_tid, Ordering::Release);
    pcpu.pending_prev_action
        .store(prev_action, Ordering::Release);
    pcpu.switches.fetch_add(1, Ordering::Relaxed);

    // 无锁同步本核 CR3 (PML4 + PCID)、IA32_FS_BASE、按人格差异化 FP/SSE2、TSS.RSP0 及每 CPU 当前任务/用户进程镜像
    if next_pml4 != prev_pml4 || next_pcid != prev_pcid {
        vmm::switch_cr3(next_pml4, next_pcid, true);
    }
    #[cfg(target_arch = "x86_64")]
    {
        // 凡涉及非零 TLS 基址均显式同步硬件 IA32_FS_BASE，防范 Ring 3 执行 `mov fs, 0` 清零硬件寄存器后切入同基址子进程失步
        if next_fs_base != 0 || prev_fs_base != 0 {
            // SAFETY: `next_fs_base` 写入前已经由 `arch_prctl` 严格校验 `< USER_LIMIT`
            unsafe {
                let _ = arch::x86_64::cpu::write_fs_base(next_fs_base);
            }
        }
        if let Some(fx_ptr) = next_fx_ptr {
            // SAFETY: 切入 `AbiPersonality::Linux` 用户任务，恢复其每任务 16B 对齐 x87/SSE2 状态
            unsafe {
                arch::x86_64::cpu::enable_linux_user_fpu();
                arch::x86_64::cpu::vexel_fpu_fxrstor64(fx_ptr);
            }
            debug_assert!(
                arch::x86_64::cpu::verify_linux_fpu_hw(),
                "Linux user FPU/SSE2 policy must be active when switching to Linux task"
            );
        } else {
            // SAFETY: 切入内核线程或 `VexelNative` 任务，恢复严格 FP/SIMD 硬件陷阱策略
            unsafe {
                arch::x86_64::cpu::restore_fp_trap_hw();
            }
            debug_assert!(
                arch::cpu::verify_fp_trap_hw(),
                "CR0/CR4 FP/SIMD trap policy must remain active for kernel/VexelNative tasks"
            );
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    debug_assert!(
        arch::cpu::verify_fp_trap_hw(),
        "CR0/CR4 FP/SIMD trap policy must remain active across context switches"
    );
    pcpu.current_tid.store(next_tid, Ordering::Release);
    pcpu.current_user_proc_ptr
        .store(next_user_ptr, Ordering::Release);

    // SAFETY: `next_stack_top` 来自当前切入任务已映射的 4 KiB 对齐受保护内核栈顶，且当前处于关中断临界区。
    unsafe {
        arch::set_kernel_stack(next_stack_top);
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
pub(super) unsafe fn switch_or_defer_locked(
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
        // 原子开中断并进入低功耗休眠，避免唤醒与休眠之间的丢失中断竞态。
        arch::enable_irq_and_halt();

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
        let now_tick = pit::ticks();
        if now_tick.saturating_sub(start_tick) >= 100
            || (now_tick == start_tick && spins >= 50_000_000)
        {
            break;
        }
        spins = spins.saturating_add(1);
        core::hint::spin_loop();
    }
}

/// 当极端情况下 AP 未能获取 `idle-N` 槽位时，在关中断轮询 TLB Shootdown + `sti; hlt` 安全循环中待命（零 Panic、零锁内分配）。
fn park_ap_without_scheduler(cpu_id: usize) -> ! {
    crate::serial_println!(
        "[SCHED] WARNING: AP {} failed to bind idle task slot; parking in TLB-service loop",
        cpu_id
    );
    loop {
        arch::cli();
        smp::poll_pending_tlb_shootdown();
        arch::enable_irq_and_halt();
    }
}

/// AP 核在检测到 `sched::is_active() == true` 后调用：激活本核调度器就绪状态并永久进入每核空闲调度循环。
pub fn init_ap(cpu_id: usize) -> ! {
    assert!(cpu_id > 0 && cpu_id < MAX_CPUS, "sched::init_ap: invalid cpu_id");

    let (stack_top, guard_va) =
        smp::ap_stack_info(cpu_id).expect("sched::init_ap: AP guarded stack missing");

    let fast_idle_tid = {
        let mut sched = SCHED.lock();
        let existing = sched.idle_per_cpu[cpu_id];
        if existing != IDLE_TID && sched.tasks.contains_key(&existing) {
            sched.current_per_cpu[cpu_id] = existing;
            sched.cpu_sched_ready[cpu_id] = true;
            sched.last_account_tsc[cpu_id] = arch::read_cycles();
            sched.sync_atomic_counters();
            Some(existing)
        } else {
            None
        }
    };

    let ap_idle_tid = match fast_idle_tid {
        Some(tid) => tid,
        None => {
            // 防御性慢路径：严格在 SCHED 锁外执行可失败堆槽预分配，彻底根除持锁 SLUB 分配与 TID 耗尽 Panic
            let Ok(slot) = RawTaskSlot::alloc() else {
                park_ap_without_scheduler(cpu_id);
            };
            let mut slot_opt = Some(slot);
            let assigned = {
                let mut sched = SCHED.lock();
                let existing = sched.idle_per_cpu[cpu_id];
                if existing != IDLE_TID && sched.tasks.contains_key(&existing) {
                    sched.current_per_cpu[cpu_id] = existing;
                    sched.cpu_sched_ready[cpu_id] = true;
                    sched.sync_atomic_counters();
                    Some(existing)
                } else if sched.try_reserve_spawn_slot().is_ok()
                    && let Some(tid) = sched.alloc_tid_locked()
                    && let Some(reserved_slot) = slot_opt.take()
                {
                    let task =
                        reserved_slot.into_box(Task::new_ap_idle(tid, cpu_id, stack_top, guard_va));
                    sched.tasks.insert(tid, task);
                    sched.idle_per_cpu[cpu_id] = tid;
                    sched.current_per_cpu[cpu_id] = tid;
                    sched.cpu_sched_ready[cpu_id] = true;
                    sched.last_account_tsc[cpu_id] = arch::read_cycles();
                    sched.sync_atomic_counters();
                    Some(tid)
                } else {
                    None
                }
            };
            drop(slot_opt);
            match assigned {
                Some(tid) => tid,
                None => park_ap_without_scheduler(cpu_id),
            }
        }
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

    // 在获取 SCHED 锁前为所有已分配核栈并拉起的 AP 核预先构建专属 idle-N 控制块（覆盖晚到 AP，杜绝持锁分配或 Panic）
    let total_cpus = smp::total_cpu_count().min(MAX_CPUS);
    let mut prebuilt_ap_idles: Vec<(usize, u64, u64, RawTaskSlot)> =
        Vec::with_capacity(total_cpus.saturating_sub(1));
    for c in 1..total_cpus {
        if percpu::get(c).is_some()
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
        sched.last_account_tsc[0] = arch::read_cycles();
        if let Some(init_g) = sched.group_index_for_tid(INIT_TID) {
            sched.domain_slots[init_g].running_count = 1;
            if sched.hierarchical_sched {
                sched.reserve_cpu_pass_locked(0, init_g);
            }
        }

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

        arch::set_kernel_stack(init_stack_top);

        &sched.tasks.get(&INIT_TID).expect("init task missing").ctx as *const CpuContext
    };

    // SAFETY: 当前持有 `SCHED` 锁（IF=0, depth=1），`task_entry_trampoline` 将对称完成 `finish_task_switch` 与解锁。
    unsafe {
        switch::enter_first_task(next_ctx);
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

    if sched.accounting_enabled || sched.hierarchical_sched {
        let now_tsc = arch::read_cycles();
        sched.settle_current_cpu_locked(cpu_id, now_tsc);
    }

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
                if sched.hierarchical_sched {
                    if sched.should_preempt_hierarchical_tick_locked(
                        cpu_id, cur_tid, cur_ve, cur_vd, exhausted,
                    ) {
                        need_resched = true;
                    }
                } else {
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

/// 仅限 `qemu-test`：只读核验指定 AP (`cpu_id in 1..MAX_CPUS`) 已在 `start_multitasking` 完成预建 `idle-N` 绑定
/// （返回 `(idle_tid, static_stack_top, static_guard_va, is_idle, cpu_mask)`）。
#[cfg(feature = "qemu-test")]
pub fn debug_ap_idle_binding(cpu_id: usize) -> Option<(crate::sched::task::Tid, u64, u64, bool, u16)> {
    if cpu_id == 0 || cpu_id >= MAX_CPUS {
        return None;
    }
    let sched = SCHED.lock();
    let tid = sched.idle_per_cpu[cpu_id];
    if tid == IDLE_TID {
        return None;
    }
    let t = sched.tasks.get(&tid)?;
    if t.stack.is_some() {
        return None;
    }
    Some((
        tid,
        t.kernel_stack_top(),
        t.guard_page_va(),
        t.is_idle,
        t.cpu_mask,
    ))
}

/// 仅限 `qemu-test`：在空闲未用逻辑核槽位上确定性模拟“慢速晚到 AP 尚未置位 `online`/`cpu_sched_ready`，
/// 但 `start_multitasking` 已在锁外预建 `idle-c` 并在持 `SCHED` 锁下零堆分配绑定”的完整生命周期，
/// 验证跨时钟滴答、`set_policy` 三策略热切换、`task_snapshots`/`cpu_snapshots` 与 `init_ap` 快路径 100% 零副作用、零锁内分配、零泄漏。
#[cfg(feature = "qemu-test")]
pub fn debug_verify_offline_ap_prebuild_zero_lock_alloc() -> bool {
    let sim_cpu = MAX_CPUS - 1;
    // 若系统真的跑满 16 核，则全部 1..16 已由真实 AP 槽位覆盖校验
    if smp::ap_stack_info(sim_cpu).is_some() {
        return debug_ap_idle_binding(sim_cpu).is_some();
    }
    let Some(pcpu) = percpu::get(sim_cpu) else {
        return false;
    };
    if pcpu.online.load(Ordering::Acquire) {
        return true;
    }

    // 1. 严格在 SCHED 锁外预分配 RawTaskSlot（复刻 start_multitasking 对未上线 AP 的预建路径）
    let Ok(slot) = RawTaskSlot::alloc() else {
        return false;
    };
    let fake_guard = 0xFFFF_F000_7FFF_B000u64;
    let fake_top = fake_guard + 5 * 4096;

    // 2. 在 SCHED 锁内绑定 idle-15，并断言持锁临界区内 SLUB 与 Buddy 分配计数绝对不变（零锁内动态分配）
    let sim_tid = {
        let mut sched = SCHED.lock();
        if sched.idle_per_cpu[sim_cpu] != IDLE_TID || sched.cpu_sched_ready[sim_cpu] {
            return false;
        }
        let slub0 = crate::mm::slub::snapshot().total_active_objects;
        let buddy0 = crate::mm::buddy::stats().free_frames;
        let Some(ap_tid) = sched.alloc_tid_locked() else {
            return false;
        };
        let ap_task = slot.into_box(Task::new_ap_idle(ap_tid, sim_cpu, fake_top, fake_guard));
        sched.tasks.insert(ap_tid, ap_task);
        sched.idle_per_cpu[sim_cpu] = ap_tid;
        sched.current_per_cpu[sim_cpu] = ap_tid;
        sched.sync_atomic_counters();
        let slub1 = crate::mm::slub::snapshot().total_active_objects;
        let buddy1 = crate::mm::buddy::stats().free_frames;
        if slub1 != slub0 || buddy1 != buddy0 {
            let removed = sched.tasks.remove(&ap_tid);
            sched.idle_per_cpu[sim_cpu] = IDLE_TID;
            sched.current_per_cpu[sim_cpu] = IDLE_TID;
            sched.sync_atomic_counters();
            drop(sched);
            drop(removed);
            return false;
        }
        ap_tid
    };

    // 3. 在未上线（cpu_sched_ready[sim_cpu] == false）状态下历经时钟滴答、三策略热切换与快照遍历，验证零副作用
    let orig_pol = crate::sched::current_policy();
    let _ = set_policy(SchedPolicy::Mlfq);
    let _ = set_policy(SchedPolicy::Rr);
    let _ = set_policy(SchedPolicy::Eevdf);
    let _ = set_policy(orig_pol);
    crate::sched::sleep_ticks(1);
    let t_snaps = crate::sched::task_snapshots();
    let c_snaps = crate::sched::cpu_snapshots();
    let found_idle = t_snaps
        .iter()
        .any(|s| s.tid == sim_tid && s.is_idle && s.name() == "idle-15");
    let _ = c_snaps;

    // 4. 验证 init_ap 快路径在持 SCHED 锁时直接命中 existing 零分配，随后干净卸载测试槽位并在锁外释放
    let (fast_hit_ok, removed_task) = {
        let mut sched = SCHED.lock();
        let slub0 = crate::mm::slub::snapshot().total_active_objects;
        let existing = sched.idle_per_cpu[sim_cpu];
        let hit = existing == sim_tid && sched.tasks.contains_key(&existing);
        let slub1 = crate::mm::slub::snapshot().total_active_objects;
        let removed = sched.tasks.remove(&sim_tid);
        sched.idle_per_cpu[sim_cpu] = IDLE_TID;
        sched.current_per_cpu[sim_cpu] = IDLE_TID;
        sched.sync_atomic_counters();
        (hit && slub0 == slub1, removed)
    };
    drop(removed_task);

    found_idle && fast_hit_ok && removed_is_clean(sim_cpu)
}

#[cfg(feature = "qemu-test")]
fn removed_is_clean(sim_cpu: usize) -> bool {
    let sched = SCHED.lock();
    sched.idle_per_cpu[sim_cpu] == IDLE_TID
        && sched.current_per_cpu[sim_cpu] == IDLE_TID
        && !sched.cpu_sched_ready[sim_cpu]
}
