//! M10a SMP/APIC/TLB Shootdown 与 M2 抢占调度器 / EEVDF / RT-Mutex / PIP 自检。

use alloc::boxed::Box;
use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[cfg(not(feature = "qemu-test"))]
use crate::arch::pit;
use crate::arch::{cpu, gdt};
use crate::kprintln;
use crate::mm::addr::{PAGE_SIZE_4K, TASK_STACK_PAGES, VirtAddr};
use crate::mm::buddy::{self, ORDER_2M};
use crate::mm::slub;
use crate::mm::vmm::{self, PageFlags};
use crate::sched;
use crate::sched::eevdf;
use crate::sched::task::{
    GuardedStack, MAX_SLICE_TICKS, PRIO_NORMAL, PRIO_RT_HIGH, PRIO_RT_LOW, SpawnConfig, Task,
    TaskState, TaskTable, WaitReason,
};
#[cfg(feature = "qemu-test")]
use crate::sched::trace::{self, SchedPolicy};
use crate::sync::{
    IrqSpinLock, RtMutex, RtMutexError, Semaphore, pip_enabled, set_pip_enabled,
};
use crate::verify::sched_demo as demo;

static M10A_TICKET_COUNTER: crate::sync::IrqSpinLock<u64> = crate::sync::IrqSpinLock::new(0);

fn m10a_ticket_stress_worker() {
    for _ in 0..10_000u64 {
        let mut guard = M10A_TICKET_COUNTER.lock();
        *guard += 1;
    }
}

/// M10a: 验证 xAPIC/IOAPIC、每核周期性 LAPIC 定时器、4K/2M 分裂跨核 IPI TLB Shootdown（零泄露）
/// 与多核公平 Ticket `IrqSpinLock` 并发计数一致性。
pub fn test_m10a_smp_apic_tlb_shootdown(strict_smoke: bool) {
    use core::sync::atomic::Ordering;
    use crate::arch::{apic, percpu, pit, smp};
    use crate::mm::addr::{SMP_SELFTEST_2M_VA, SMP_SELFTEST_4K_VA};

    let online_cpus = smp::online_cpu_count();
    let total_cpus = smp::total_cpu_count().min(percpu::MAX_CPUS);
    assert!(online_cpus >= 1, "M10a: at least BSP must be online");
    if strict_smoke {
        assert!(apic::is_enabled(), "M10a: xAPIC must be enabled");
        assert!(apic::ioapic_is_enabled(), "M10a: IOAPIC must be enabled");
    }

    // 1. 等待并断言每一个在线 CPU 均已收到周期性 LAPIC 定时器滴答 (向量 0x40)
    if apic::is_enabled() {
        for _ in 0..25u32 {
            let mut all_ticking = true;
            for cpu_id in 0..total_cpus {
                if let Some(pcpu) = percpu::get(cpu_id)
                    && pcpu.online.load(Ordering::Acquire)
                    && pcpu.lapic_ticks.load(Ordering::Acquire) == 0
                {
                    all_ticking = false;
                    break;
                }
            }
            if all_ticking {
                break;
            }
            let _ = pit::wait_ticks(1);
        }

        for cpu_id in 0..total_cpus {
            if let Some(pcpu) = percpu::get(cpu_id)
                && pcpu.online.load(Ordering::Acquire)
            {
                let ticks = pcpu.lapic_ticks.load(Ordering::Acquire);
                assert!(
                    ticks > 0,
                    "M10a: online CPU {} has 0 LAPIC timer ticks",
                    cpu_id
                );
            }
        }
    }

    // 2. 在永久钉扎的 PML4[480] 中执行 4K map/unmap + 2M map/split/unmap 跨核 TLB Shootdown 与零泄露验证
    let buddy_before_stats = buddy::stats();
    let buddy_before = buddy_before_stats.free_frames;
    let slab_before = buddy_before_stats.slab_frames;
    let slub_before = slub::snapshot().total_active_objects;
    let shootdowns_before = smp::tlb_shootdown_total();

    let mut ap_ipi_before = [0u64; percpu::MAX_CPUS];
    for (cpu_id, slot) in ap_ipi_before.iter_mut().enumerate().take(total_cpus) {
        if let Some(pcpu) = percpu::get(cpu_id) {
            *slot = pcpu.ipi_tlb_count.load(Ordering::Acquire);
        }
    }

    let rw_nx = PageFlags::PRESENT | PageFlags::WRITABLE | PageFlags::NO_EXECUTE;
    let frame_4k = buddy::alloc_frame_zeroed().expect("M10a: alloc 4K frame failed");
    let va_4k = VirtAddr::new(SMP_SELFTEST_4K_VA);
    vmm::map_4k(va_4k, frame_4k, rw_nx).expect("M10a: map_4k failed");
    unsafe {
        (SMP_SELFTEST_4K_VA as *mut u64).write_volatile(0xA10A_5A5A_CAFE_BABE);
        assert_eq!(
            (SMP_SELFTEST_4K_VA as *const u64).read_volatile(),
            0xA10A_5A5A_CAFE_BABE
        );
    }
    let unmapped_4k = vmm::unmap_4k(va_4k).expect("M10a: unmap_4k failed");
    assert_eq!(unmapped_4k, frame_4k);
    buddy::free_frame(frame_4k);

    if let Some(huge_pa) = buddy::alloc_order(ORDER_2M) {
        let va_2m = VirtAddr::new(SMP_SELFTEST_2M_VA);
        vmm::map_2m(va_2m, huge_pa, rw_nx).expect("M10a: map_2m failed");
        unsafe {
            (SMP_SELFTEST_2M_VA as *mut u64).write_volatile(0x2200_1100_DEAD_BEEF);
            assert_eq!(
                (SMP_SELFTEST_2M_VA as *const u64).read_volatile(),
                0x2200_1100_DEAD_BEEF
            );
        }
        let _pt = vmm::split_2m_page(va_2m).expect("M10a: split_2m_page failed");
        for i in 0..512u64 {
            let pva = VirtAddr::new(SMP_SELFTEST_2M_VA + i * PAGE_SIZE_4K);
            let pa = vmm::unmap_4k(pva).expect("M10a: unmap_4k split page failed");
            assert_eq!(pa.as_u64(), huge_pa.as_u64() + i * PAGE_SIZE_4K);
        }
        buddy::free_order(huge_pa, ORDER_2M);
    } else if strict_smoke {
        panic!("M10a: failed to allocate Order 9 (2 MiB) block for TLB shootdown test");
    }

    let shootdowns_after = smp::tlb_shootdown_total();
    assert!(
        shootdowns_after > shootdowns_before,
        "M10a: smp::tlb_shootdown_total did not increase ({} -> {})",
        shootdowns_before,
        shootdowns_after
    );

    let mut tlb_ipi_delta: u64 = 0;
    if online_cpus > 1 {
        for (cpu_id, &before) in ap_ipi_before.iter().enumerate().take(total_cpus).skip(1) {
            if let Some(pcpu) = percpu::get(cpu_id)
                && pcpu.online.load(Ordering::Acquire)
            {
                let after = pcpu.ipi_tlb_count.load(Ordering::Acquire);
                assert!(
                    after > before,
                    "M10a: AP {} ipi_tlb_count did not increase ({} -> {})",
                    cpu_id,
                    before,
                    after
                );
                tlb_ipi_delta = tlb_ipi_delta.saturating_add(after - before);
            }
        }
    }

    let buddy_after_stats = buddy::stats();
    let raw_buddy_delta = (buddy_before as isize) - (buddy_after_stats.free_frames as isize);
    let slab_delta = (buddy_after_stats.slab_frames as isize) - (slab_before as isize);
    let slub_after = slub::snapshot().total_active_objects;
    assert!(
        raw_buddy_delta - slab_delta <= 0,
        "M10a: Buddy frame leak detected (before={}, after={}, slab_delta={})",
        buddy_before,
        buddy_after_stats.free_frames,
        slab_delta
    );
    assert_eq!(
        slub_after, slub_before,
        "M10a: SLUB object leak detected (before={}, after={})",
        slub_before, slub_after
    );

    // 3. 多核公平 Ticket IrqSpinLock 并发压力测试（每在线核并发执行 10_000 次加锁自增）
    *M10A_TICKET_COUNTER.lock() = 0;
    let ran_cpus = smp::run_on_all_aps_and_bsp(m10a_ticket_stress_worker);
    let ticket_sum = *M10A_TICKET_COUNTER.lock();
    let expected_sum = (online_cpus as u64) * 10_000;
    assert_eq!(
        ran_cpus, online_cpus,
        "M10a: IPI_FUNC_TEST executed on {} CPUs, expected {}",
        ran_cpus, online_cpus
    );
    assert_eq!(
        ticket_sum, expected_sum,
        "M10a: Ticket IrqSpinLock lost updates (got={}, expected={})",
        ticket_sum, expected_sum
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m M10a SMP + xAPIC/IOAPIC + IPI TLB Shootdown: cpus={} apic={} ioapic={} tlb_ipi={} ticket_sum={} zero_leak=ok",
        online_cpus,
        if apic::is_enabled() { "on" } else { "off" },
        if apic::ioapic_is_enabled() { "on" } else { "off" },
        tlb_ipi_delta,
        ticket_sum,
    );
}

/// M2-1. 验证 RR / MLFQ / EEVDF 三策略抢占式推进、运行中热切换零任务丢失及调度跟踪环填充。
#[cfg(feature = "qemu-test")]
pub fn test_sched_preempt_and_policies() {
    let _pin_cpu0 = sched::CpuPinGuard::pin_to_cpu(0);
    let orig_policy = sched::current_policy();
    let trace_before = trace::stats();

    let policies = [SchedPolicy::Rr, SchedPolicy::Mlfq, SchedPolicy::Eevdf];
    let mut total_completed = 0usize;

    for &pol in &policies {
        let _ = sched::set_policy(pol);
        let done = Arc::new(AtomicUsize::new(0));
        let mut tids = Vec::with_capacity(3);
        for i in 0..3usize {
            let d = Arc::clone(&done);
            let name = format!("{}-w{}", pol.short_name(), i);
            let nice = match i {
                0 => -2,
                1 => 0,
                _ => 2,
            };
            let tid = sched::spawn_with_config_on_cpu(
                &name,
                SpawnConfig {
                    base_prio: PRIO_NORMAL,
                    nice,
                    slice_ticks: 2,
                },
                1u16 << 0,
                move || {
                    // 纯计算循环（不主动 yield），依赖 100 Hz PIT IRQ0 抢占推进
                    let target = sched::current_ticks_run().saturating_add(3);
                    let mut acc = 0u64;
                    while sched::current_ticks_run() < target {
                        acc = acc.wrapping_add(1);
                        core::hint::black_box(acc);
                    }
                    d.fetch_add(1, Ordering::AcqRel);
                },
            )
            .expect("selftest: spawn preempt worker failed");
            tids.push(tid);
        }

        // 在任务运行期间再执行一次策略热切换校验（验证迁移无丢任务且保留预分配容量）
        if pol == SchedPolicy::Mlfq {
            sched::sleep_ticks(2);
            let _ = sched::set_policy(SchedPolicy::Eevdf);
            let _ = sched::set_policy(SchedPolicy::Mlfq);
            assert!(
                sched::eevdf_queue_capacity() >= sched::MAX_TASKS,
                "EEVDF runqueue lost preallocated capacity across hot-switch"
            );
        }

        for tid in tids {
            sched::join(tid);
        }
        let c = done.load(Ordering::Acquire);
        assert_eq!(
            c, 3,
            "Preemptive workers did not all complete under {}",
            pol
        );
        total_completed += c;
    }

    let _ = sched::set_policy(orig_policy);
    let trace_after = trace::stats();
    let new_events = trace_after
        .total_events
        .saturating_sub(trace_before.total_events);
    let new_preempts = trace_after
        .tick_preempts
        .saturating_sub(trace_before.tick_preempts);

    assert!(new_events > 0, "Scheduler trace ring buffer must be populated");
    assert!(
        new_preempts > 0,
        "PIT IRQ0 preemptive switches must occur during CPU-bound tasks"
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Scheduler Preempt (RR/MLFQ/EEVDF): {}/9 workers ok, hot-switch lossless, preempts={} trace_events={}",
        total_completed,
        new_preempts,
        trace_after.buffered
    );
}

/// M2-2. 验证 `Semaphore` + `RtMutex` 多任务 Producer-Consumer 精确计数与校验和（零丢失/零损坏）。
pub fn test_sync_prod_cons() {
    let r = demo::run_prod_cons_stress();
    assert_eq!(
        r.consumed_items, r.total_items,
        "Producer-Consumer item count mismatch"
    );
    assert_eq!(
        r.consumed_sum, r.produced_sum,
        "Producer-Consumer sum checksum mismatch"
    );
    assert_eq!(
        r.consumed_xor, r.produced_xor,
        "Producer-Consumer xor checksum mismatch"
    );
    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Sync Producer-Consumer: {}/{} items exact sum+xor checksum ok (locks={}, contentions={})",
        r.consumed_items,
        r.total_items,
        r.mutex_acquisitions,
        r.mutex_contentions
    );
}

/// M2-3. 验证火星探路者优先级反转（PIP OFF 饥饿 vs PIP ON 提权恢复与显著降延，确定性相位屏障）。
#[cfg(feature = "qemu-test")]
pub fn test_mars_pathfinder_pip() {
    let off = demo::run_pip_trial(false).expect("Mars Pathfinder PIP OFF trial");
    let on = demo::run_pip_trial(true).expect("Mars Pathfinder PIP ON trial");

    assert!(
        on.pip_inherits > 0,
        "Expected PipInherit events with PIP ON (got 0)"
    );
    assert!(
        on.pip_restores > 0,
        "Expected PipRestore events with PIP ON (got 0)"
    );
    assert!(
        on.high_wait_ticks < off.high_wait_ticks,
        "Expected PIP ON wait ({}) < PIP OFF wait ({})",
        on.high_wait_ticks,
        off.high_wait_ticks
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Mars Pathfinder PIP: off_wait={}t vs on_wait={}t (PipInherit={}, PipRestore={})",
        off.high_wait_ticks,
        on.high_wait_ticks,
        on.pip_inherits,
        on.pip_restores
    );
}

/// M2-4. 验证任务受保护内核栈（Guard Page 未映射 + 4 页 RW/NX）与退出后 Buddy 零帧泄漏。
pub fn test_guarded_task_stacks_no_leak() {
    // 预热一次回收确保调度器内部小容器已初始化完毕，精确测度任务栈物理帧守恒
    let warm = sched::spawn("stack-warm", || {}).expect("selftest: spawn warmup failed");
    sched::join(warm);
    sched::reap_exited();

    let buddy_before = buddy::stats().free_frames;
    let slub_before = slub::snapshot();
    let was_checked = {
        let guard_checked = Arc::new(AtomicBool::new(false));
        let mut tids = Vec::with_capacity(6);

        for i in 0..6usize {
            let checked = Arc::clone(&guard_checked);
            let name = format!("stk-chk-{}", i);
            let tid = sched::spawn(&name, move || {
                if i == 0 {
                    let me = sched::current_tid();
                    let snaps = sched::task_snapshots();
                    if let Some(s) = snaps.iter().find(|t| t.tid == me) {
                        let gva = VirtAddr::new(s.guard_va);
                        assert!(
                            !vmm::walk_va(gva).mapped,
                            "Task Guard Page at {:#x} must be unmapped",
                            s.guard_va
                        );
                        for p in 0..TASK_STACK_PAGES {
                            let pva = VirtAddr::new(s.guard_va + (1 + p) * PAGE_SIZE_4K);
                            let w = vmm::walk_va(pva);
                            assert!(
                                w.mapped && w.flags.contains(PageFlags::WRITABLE),
                                "Task stack page {:#x} must be mapped RW",
                                pva.as_u64()
                            );
                            if cpu::nxe_enabled() {
                                assert!(
                                    w.flags.contains(PageFlags::NO_EXECUTE),
                                    "Task stack page {:#x} must be NX",
                                    pva.as_u64()
                                );
                            }
                        }
                        checked.store(true, Ordering::Release);
                    }
                }
                sched::yield_now();
            })
            .expect("selftest: spawn stack-check task failed");
            tids.push(tid);
        }

        for tid in tids {
            sched::join(tid);
        }
        guard_checked.load(Ordering::Acquire)
    };
    sched::reap_exited();

    assert!(
        was_checked,
        "Guarded stack page-table verification did not execute"
    );
    assert_eq!(
        sched::task::quarantined_stack_slots(),
        0,
        "Unexpected quarantined stack slots after clean stack teardown"
    );

    let buddy_after = buddy::stats().free_frames;
    let slub_after = slub::snapshot();
    assert_eq!(
        slub_after.total_active_objects, slub_before.total_active_objects,
        "Guarded task stacks leaked SLUB active objects ({} -> {})",
        slub_before.total_active_objects, slub_after.total_active_objects
    );
    assert_eq!(
        slub_after.large_active_pages, slub_before.large_active_pages,
        "Guarded task stacks leaked SLUB large Buddy pages ({} -> {})",
        slub_before.large_active_pages, slub_after.large_active_pages
    );
    let buddy_leaked = ((buddy_before as isize) - (buddy_after as isize))
        - ((slub_after.total_slab_pages as isize) - (slub_before.total_slab_pages as isize));
    assert_eq!(
        buddy_leaked, 0,
        "Guarded task stacks leaked Buddy frames ({} -> {}, slub_pages {} -> {})",
        buddy_before,
        buddy_after,
        slub_before.total_slab_pages,
        slub_after.total_slab_pages
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Guarded Task Stacks: 6x(1Guard+4RW/NX) verified & reclaimed (buddy_free {}=={}, slub_objs {}=={}, 0 leaked)",
        buddy_before,
        buddy_after,
        slub_before.total_active_objects,
        slub_after.total_active_objects
    );
}

/// M2-5. 验证 `RtMutex` 死锁环路检测（自锁 + 双任务 AB-BA 环路）与 `RtMutex`/`Semaphore` 伪唤醒免疫。
pub fn test_rt_mutex_deadlock_and_spurious_wake() {
    // 1. 单任务自锁检测
    let self_mtx = RtMutex::new(42u64);
    {
        let _g = self_mtx.lock().expect("self_mtx first lock");
        assert_eq!(
            self_mtx.lock().unwrap_err(),
            RtMutexError::Deadlock,
            "Recursive RtMutex::lock must return Err(Deadlock)"
        );
    }

    // 2. 双任务 AB-BA 死锁环路检测与安全脱锁
    let m1 = Arc::new(RtMutex::new(1u64));
    let m2 = Arc::new(RtMutex::new(2u64));
    let a_locked_m1 = Arc::new(AtomicBool::new(false));
    let b_locked_m2 = Arc::new(AtomicBool::new(false));
    let a_tid_slot = Arc::new(AtomicUsize::new(0));
    let b_detected = Arc::new(AtomicBool::new(false));
    let a_done = Arc::new(AtomicBool::new(false));

    let a_m1 = Arc::clone(&m1);
    let a_m2 = Arc::clone(&m2);
    let a_l1 = Arc::clone(&a_locked_m1);
    let a_l2 = Arc::clone(&b_locked_m2);
    let a_d = Arc::clone(&a_done);
    let tid_a = sched::spawn("dl-task-a", move || {
        let mut g1 = a_m1.lock().expect("A lock m1");
        a_l1.store(true, Ordering::Release);
        while !a_l2.load(Ordering::Acquire) {
            sched::yield_now();
        }
        // A 持有 m1 并阻塞等待 B 持有的 m2（无环，合法阻塞）
        let mut g2 = a_m2
            .lock()
            .expect("A should acquire m2 once B detects cycle and unlocks");
        *g1 += 10;
        *g2 += 20;
        a_d.store(true, Ordering::Release);
        drop(g2);
        drop(g1);
    })
    .expect("spawn dl-task-a");
    a_tid_slot.store(tid_a as usize, Ordering::Release);

    let b_m1 = Arc::clone(&m1);
    let b_m2 = Arc::clone(&m2);
    let b_l1 = Arc::clone(&a_locked_m1);
    let b_l2 = Arc::clone(&b_locked_m2);
    let b_at = Arc::clone(&a_tid_slot);
    let b_det = Arc::clone(&b_detected);
    let tid_b = sched::spawn("dl-task-b", move || {
        let g2 = b_m2.lock().expect("B lock m2");
        b_l2.store(true, Ordering::Release);
        while !b_l1.load(Ordering::Acquire) {
            sched::yield_now();
        }
        // 等待 A 实际阻塞于 m2，构造精确的 B -> m1 -> A -> m2 -> B 环路
        let ta = b_at.load(Ordering::Acquire) as u32;
        loop {
            let blocked_on_mtx = sched::task_snapshots()
                .iter()
                .find(|s| s.tid == ta)
                .is_some_and(|s| matches!(s.state, TaskState::Blocked(WaitReason::RtMutex(_))));
            if blocked_on_mtx {
                break;
            }
            sched::yield_now();
        }
        // B 尝试锁 m1：必须立即检测到环路并返回 Deadlock 而绝不挂死
        let res = b_m1.lock();
        assert_eq!(
            res.unwrap_err(),
            RtMutexError::Deadlock,
            "AB-BA lock attempt must be rejected with RtMutexError::Deadlock"
        );
        b_det.store(true, Ordering::Release);
        drop(g2);
    })
    .expect("spawn dl-task-b");

    sched::join(tid_a);
    sched::join(tid_b);
    assert!(b_detected.load(Ordering::Acquire), "AB-BA cycle was not detected");
    assert!(a_done.load(Ordering::Acquire), "Task A did not finish after cycle rejection");
    assert_eq!(*m1.lock().unwrap(), 11);
    assert_eq!(*m2.lock().unwrap(), 22);

    // 3. Semaphore 非授信伪唤醒免疫验证
    let sem = Arc::new(Semaphore::new(0));
    let sem_got = Arc::new(AtomicBool::new(false));
    let s1 = Arc::clone(&sem);
    let sg1 = Arc::clone(&sem_got);
    let w_sem = sched::spawn("spur-sem", move || {
        s1.down();
        sg1.store(true, Ordering::Release);
    })
    .expect("spawn spur-sem");

    loop {
        if sched::task_snapshots()
            .iter()
            .find(|s| s.tid == w_sem)
            .is_some_and(|s| matches!(s.state, TaskState::Blocked(WaitReason::Semaphore(_))))
        {
            break;
        }
        sched::yield_now();
    }
    assert!(
        !sched::try_wake_non_matching_for_test(w_sem),
        "Non-matching wake target must not wake Semaphore waiter"
    );
    assert!(
        sched::inject_spurious_wake_for_test(w_sem),
        "Spurious wake injection on Semaphore waiter failed"
    );
    for _ in 0..64 {
        if sched::task_snapshots()
            .iter()
            .find(|s| s.tid == w_sem)
            .is_some_and(|s| matches!(s.state, TaskState::Blocked(WaitReason::Semaphore(_))))
        {
            break;
        }
        sched::yield_now();
    }
    assert!(
        !sem_got.load(Ordering::Acquire),
        "Semaphore waiter spuriously acquired permit without up()"
    );
    assert!(
        sched::task_snapshots()
            .iter()
            .find(|s| s.tid == w_sem)
            .is_some_and(|s| matches!(s.state, TaskState::Blocked(WaitReason::Semaphore(_)))),
        "Semaphore waiter did not re-block after spurious wakeup"
    );
    sem.up();
    sched::join(w_sem);
    assert!(sem_got.load(Ordering::Acquire), "Semaphore waiter did not wake after up()");

    // 4. RtMutex 非授信伪唤醒免疫验证
    let mtx = Arc::new(RtMutex::new(0u64));
    let mtx_got = Arc::new(AtomicBool::new(false));
    let held_guard = mtx.lock().expect("main hold mtx");
    let m_w = Arc::clone(&mtx);
    let mg_w = Arc::clone(&mtx_got);
    let w_mtx = sched::spawn("spur-mtx", move || {
        let mut g = m_w.lock().expect("w_mtx lock");
        *g += 1;
        mg_w.store(true, Ordering::Release);
    })
    .expect("spawn spur-mtx");

    loop {
        if sched::task_snapshots()
            .iter()
            .find(|s| s.tid == w_mtx)
            .is_some_and(|s| matches!(s.state, TaskState::Blocked(WaitReason::RtMutex(_))))
        {
            break;
        }
        sched::yield_now();
    }
    assert!(
        !sched::try_wake_non_matching_for_test(w_mtx),
        "Non-matching wake target must not wake RtMutex waiter"
    );
    assert!(
        sched::inject_spurious_wake_for_test(w_mtx),
        "Spurious wake injection on RtMutex waiter failed"
    );
    for _ in 0..64 {
        if sched::task_snapshots()
            .iter()
            .find(|s| s.tid == w_mtx)
            .is_some_and(|s| matches!(s.state, TaskState::Blocked(WaitReason::RtMutex(_))))
        {
            break;
        }
        sched::yield_now();
    }
    assert!(
        !mtx_got.load(Ordering::Acquire) && *held_guard == 0,
        "RtMutex waiter spuriously entered critical section while owner held lock"
    );
    assert!(
        sched::task_snapshots()
            .iter()
            .find(|s| s.tid == w_mtx)
            .is_some_and(|s| matches!(s.state, TaskState::Blocked(WaitReason::RtMutex(_)))),
        "RtMutex waiter did not re-block after spurious wakeup"
    );
    drop(held_guard);
    sched::join(w_mtx);
    assert!(mtx_got.load(Ordering::Acquire) && *mtx.lock().unwrap() == 1);

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m RT-Mutex Deadlock & Spurious Wake: self+AB-BA cycles rejected, Sem+RtMutex non-grant wakes re-blocked safely"
    );
}

/// M2-6. 验证动态 `set_pip_enabled` 活跃捐赠重建、嵌套自旋锁 `NEED_RESCHED` 延迟重调度与 TID 环绕防碰撞。
pub fn test_dynamic_pip_toggle_and_deferred_resched() {
    let prev_pip = pip_enabled();
    set_pip_enabled(false);

    let mtx = Arc::new(RtMutex::new(0u64));
    let gate = Arc::new(Semaphore::new(0));
    let owner_locked = Arc::new(AtomicBool::new(false));

    let o_m = Arc::clone(&mtx);
    let o_g = Arc::clone(&gate);
    let o_l = Arc::clone(&owner_locked);
    let owner_tid = sched::spawn_with_config(
        "pip-dyn-own",
        SpawnConfig {
            base_prio: PRIO_RT_LOW,
            nice: 0,
            slice_ticks: 4,
        },
        move || {
            let mut g = o_m.lock().expect("owner lock");
            o_l.store(true, Ordering::Release);
            o_g.down();
            *g += 1;
            drop(g);
        },
    )
    .expect("spawn pip-dyn-own");

    while !owner_locked.load(Ordering::Acquire) {
        sched::yield_now();
    }

    let w_m = Arc::clone(&mtx);
    let waiter_tid = sched::spawn_with_config(
        "pip-dyn-hi",
        SpawnConfig {
            base_prio: PRIO_RT_HIGH,
            nice: 0,
            slice_ticks: 4,
        },
        move || {
            let mut g = w_m.lock().expect("waiter lock");
            *g += 10;
            drop(g);
        },
    )
    .expect("spawn pip-dyn-hi");

    // 确认 waiter 已真实阻塞在 RtMutex 上（多核下等待他核入队完成），且 PIP OFF 时 owner 未被提权
    loop {
        if sched::task_snapshots()
            .iter()
            .find(|s| s.tid == waiter_tid)
            .is_some_and(|s| matches!(s.state, TaskState::Blocked(WaitReason::RtMutex(_))))
        {
            break;
        }
        sched::yield_now();
    }
    let eff_prio_of = |tid: u32| -> u8 {
        sched::task_snapshots()
            .iter()
            .find(|s| s.tid == tid)
            .expect("task snapshot missing")
            .effective_prio
    };
    assert_eq!(
        eff_prio_of(owner_tid),
        PRIO_RT_LOW,
        "Owner must remain at base prio while PIP is OFF"
    );

    // 动态开启 PIP：已有阻塞等待者必须立即重建捐赠，owner 提权至 PRIO_RT_HIGH
    set_pip_enabled(true);
    assert_eq!(
        eff_prio_of(owner_tid),
        PRIO_RT_HIGH,
        "Dynamic set_pip_enabled(true) must immediately boost active mutex owner"
    );

    // 动态关闭 PIP：owner 必须立即回退至 base_prio
    set_pip_enabled(false);
    assert_eq!(
        eff_prio_of(owner_tid),
        PRIO_RT_LOW,
        "Dynamic set_pip_enabled(false) must immediately restore active mutex owner"
    );

    // 再次开启 PIP 后放行 owner 与 waiter 正常完成
    set_pip_enabled(true);
    assert_eq!(eff_prio_of(owner_tid), PRIO_RT_HIGH);
    gate.up();
    sched::join(waiter_tid);
    sched::join(owner_tid);
    assert_eq!(*mtx.lock().unwrap(), 11);
    set_pip_enabled(prev_pip);

    // 验证外层持 IrqSpinLock（entry_depth > 0）时唤醒 RT 任务绝不 Panic，而是安全置位 NEED_RESCHED
    let defer_sem = Arc::new(Semaphore::new(0));
    let rt_ran = Arc::new(AtomicBool::new(false));
    let ds = Arc::clone(&defer_sem);
    let rr = Arc::clone(&rt_ran);
    let rt_tid = sched::spawn_with_config(
        "defer-rt",
        SpawnConfig {
            base_prio: PRIO_RT_HIGH,
            nice: 0,
            slice_ticks: 2,
        },
        move || {
            ds.down();
            rr.store(true, Ordering::Release);
        },
    )
    .expect("spawn defer-rt");

    // 多核下确保 defer-rt 已确实阻塞于 Semaphore 后再在持外层自旋锁状态下唤醒它
    loop {
        if sched::task_snapshots()
            .iter()
            .find(|s| s.tid == rt_tid)
            .is_some_and(|s| matches!(s.state, TaskState::Blocked(WaitReason::Semaphore(_))))
        {
            break;
        }
        sched::yield_now();
    }

    let outer_lock = IrqSpinLock::new(0u64);
    {
        let mut guard = outer_lock.lock();
        *guard += 1;
        defer_sem.up();
        assert!(
            sched::is_resched_needed(),
            "Waking higher-prio RT task under nonzero IRQ_DISABLE_DEPTH must defer via NEED_RESCHED"
        );
    }
    sched::resched_if_needed();
    sched::join(rt_tid);
    assert!(rt_ran.load(Ordering::Acquire), "Deferred RT task did not run");
    assert!(
        sched::verify_tid_wrap_collision_free(),
        "TID wrap-around collision check failed"
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Dynamic PIP Rebuild & Defer: toggle 25->60->25->60 live, nonzero-depth NEED_RESCHED & TID-wrap ok"
    );
}

/// M2-7. 验证 EEVDF 混合权重定点余数精度、非 RT `avg_vruntime` 隔离、失格抢占与休眠/唤醒有界符号 lag。
pub fn test_eevdf_eligibility_lag_and_precision() {
    // 1. u128 -> u64 防溢出截断与时间片上限钳位
    let sat = eevdf::calc_delta_vruntime(u64::MAX, eevdf::weight_for_nice(19));
    assert_eq!(sat, u64::MAX, "calc_delta_vruntime must saturate rather than wrap u64");
    assert_eq!(
        eevdf::calc_vslice(u64::MAX, eevdf::weight_for_nice(0)),
        eevdf::calc_vslice(MAX_SLICE_TICKS, eevdf::weight_for_nice(0)),
        "calc_vslice must clamp slice_ticks to MAX_SLICE_TICKS"
    );

    // 2. 在本地隔离 EevdfRunQueue 与临时任务上精确校验混合权重余数进位、失格抢占与有界符号 lag
    let buddy_before = buddy::stats().free_frames;
    let stack_a = GuardedStack::alloc().expect("eevdf test stack A");
    let stack_b = GuardedStack::alloc().expect("eevdf test stack B");
    let stack_rt = GuardedStack::alloc().expect("eevdf test stack RT");

    let mut map = TaskTable::new();
    map.reserve(4);
    let w_hi = eevdf::weight_for_nice(-20); // 88761
    let w_mid = eevdf::weight_for_nice(1); // 820
    let vs_hi = eevdf::calc_vslice(4, w_hi);
    let vs_mid = eevdf::calc_vslice(4, w_mid);

    let mut ta = Box::new(unsafe {
        Task::new(
            100,
            "eevdf-a",
            SpawnConfig {
                base_prio: PRIO_NORMAL,
                nice: -20,
                slice_ticks: 4,
            },
            w_hi,
            0,
            vs_hi,
            4,
            stack_a,
            0,
            Box::new(|| {}),
        )
    });
    let mut tb = Box::new(unsafe {
        Task::new(
            101,
            "eevdf-b",
            SpawnConfig {
                base_prio: PRIO_NORMAL,
                nice: 1,
                slice_ticks: 4,
            },
            w_mid,
            0,
            vs_mid,
            4,
            stack_b,
            0,
            Box::new(|| {}),
        )
    });
    let mut trt = Box::new(unsafe {
        Task::new(
            102,
            "eevdf-rt",
            SpawnConfig {
                base_prio: PRIO_RT_HIGH,
                nice: 0,
                slice_ticks: 4,
            },
            eevdf::NICE_0_WEIGHT,
            999_999_999,
            1_000_000_000,
            4,
            stack_rt,
            0,
            Box::new(|| {}),
        )
    });

    // 校验混合权重（nice -20 与 nice +1）4 ticks 定点余数进位零漂移
    for t in 0..4 {
        let ex_a = eevdf::account_tick(&mut ta);
        let ex_b = eevdf::account_tick(&mut tb);
        if t < 3 {
            assert!(!ex_a && !ex_b, "EEVDF slice exhausted prematurely at tick {}", t);
        } else {
            assert!(ex_a && ex_b, "EEVDF mixed-weight slice drifted past exact 4th tick");
        }
    }
    assert_eq!(ta.vruntime, vs_hi, "nice -20 vruntime drifted after 4 ticks");
    assert_eq!(tb.vruntime, vs_mid, "nice +1 vruntime drifted after 4 ticks");

    // 校验 avg_vruntime 严格过滤 RT 实体
    ta.state = TaskState::Running;
    ta.vruntime = 5_000;
    ta.eligible_time = 5_000;
    ta.vdeadline = 6_000;
    ta.weight = eevdf::NICE_0_WEIGHT;

    tb.state = TaskState::Ready;
    tb.vruntime = 1_000;
    tb.eligible_time = 1_000;
    tb.vdeadline = 9_000; // 注意：tb 截止时间晚于 ta，但 ta 已失格而 tb 具备资格！
    tb.weight = eevdf::NICE_0_WEIGHT;

    trt.state = TaskState::Running;

    map.insert(100, ta);
    map.insert(101, tb);
    map.insert(102, trt);

    let mut rq = eevdf::EevdfRunQueue::new();
    rq.reserve(8);
    rq.enqueue(101);

    let v_ignoring_rt = rq.update_avg_vruntime(&map, Some(102));
    assert_eq!(
        v_ignoring_rt, 1_000,
        "RT task must be excluded from EEVDF avg_vruntime"
    );

    // 校验当前任务失格（ve=5000 > V=3000）时即使对端 vdeadline 更晚（9000 > 6000）也必须抢占
    assert!(
        rq.should_preempt_current(&map, 100, 5_000, 6_000),
        "Ineligible current fair task must be preempted by eligible peer even with later vdeadline"
    );

    // 校验休眠/唤醒有界符号 lag（正 lag 钳位在 +vslice，负 lag 跨休眠保留不被清零）
    let mut tb_owned = map.remove(&101).unwrap();
    tb_owned.weight = eevdf::NICE_0_WEIGHT;
    tb_owned.slice_ticks = 4;
    let vs0 = eevdf::calc_vslice(4, eevdf::NICE_0_WEIGHT);
    tb_owned.vruntime = 0;
    eevdf::on_sleep(&mut tb_owned, 100_000);
    assert_eq!(tb_owned.vlag, vs0 as i64, "Positive lag must be bounded to +vslice");
    eevdf::place_entity(&mut tb_owned, 200_000);
    assert_eq!(
        tb_owned.vruntime,
        200_000 - vs0,
        "Positive bounded lag must be preserved across sleep/wake"
    );

    // 负 lag（超支 2000 单位）跨休眠保留，唤醒后 ve > avg_v
    tb_owned.vruntime = 202_000;
    eevdf::on_sleep(&mut tb_owned, 200_000);
    assert_eq!(tb_owned.vlag, -2_000, "Negative lag must be captured on sleep");
    eevdf::place_entity(&mut tb_owned, 300_000);
    assert_eq!(
        tb_owned.vruntime, 302_000,
        "Negative lag must be preserved across sleep/wake (ve > avg_v)"
    );
    map.insert(101, tb_owned);

    // 回收全部临时栈并确认零帧泄漏
    for (_, mut t) in map {
        if let Some(stk) = t.stack.take() {
            unsafe {
                stk.free();
            }
        }
    }
    assert_eq!(
        buddy::stats().free_frames,
        buddy_before,
        "EEVDF self-test leaked Buddy frames"
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m EEVDF Precision & Lag: mixed-weight rem=0 drift, RT-excluded V, ineligible preempt & +/-vlag ok"
    );
}

/// M2-8. 验证 `TSS.RSP0` 在首次入栈与跨多任务上下文切换中精确追踪当前任务的受保护内核栈顶。
pub fn test_tss_rsp0_tracking() {
    let my_tid = sched::current_tid();
    let my_top = sched::task_snapshots()
        .iter()
        .find(|s| s.tid == my_tid)
        .expect("current task snapshot")
        .stack_top_va;
    assert!(my_top != 0 && my_top.is_multiple_of(16));
    assert_eq!(
        gdt::kernel_stack_top(),
        my_top,
        "TSS.RSP0 mismatch on initial task"
    );

    let checks = Arc::new(AtomicUsize::new(0));
    let mut tids = Vec::with_capacity(2);
    for i in 0..2usize {
        let c = Arc::clone(&checks);
        let name = format!("rsp0-w{}", i);
        let tid = sched::spawn(&name, move || {
            let me = sched::current_tid();
            let expected_top = sched::task_snapshots()
                .iter()
                .find(|s| s.tid == me)
                .expect("worker snapshot")
                .stack_top_va;
            for _ in 0..5 {
                assert_eq!(
                    gdt::kernel_stack_top(),
                    expected_top,
                    "TSS.RSP0 did not match worker TID {} kernel stack top",
                    me
                );
                c.fetch_add(1, Ordering::AcqRel);
                sched::yield_now();
            }
        })
        .expect("spawn rsp0 worker");
        tids.push(tid);
    }

    for _ in 0..5 {
        assert_eq!(
            gdt::kernel_stack_top(),
            my_top,
            "TSS.RSP0 did not restore to main task after switch"
        );
        sched::yield_now();
    }
    for tid in tids {
        sched::join(tid);
    }
    assert_eq!(gdt::kernel_stack_top(), my_top);
    let total_checks = checks.load(Ordering::Acquire);
    assert_eq!(total_checks, 10);

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m TSS.RSP0 Tracking: verified {:#018x} & {} worker switches exact",
        my_top,
        total_checks
    );
}

/// M2-9. 验证稳态 `bench-sched`（排除 spawn/join/reap 噪声）与跟踪环真实唤醒派发延迟测量。
#[cfg(feature = "qemu-test")]
pub fn test_bench_sched_steady_state() {
    let orig = sched::current_policy();
    let r = demo::bench_one_policy(SchedPolicy::Eevdf).expect("Steady-State Bench-Sched (EEVDF)");
    let _ = sched::set_policy(orig);

    assert!(
        r.steady_switches >= 100,
        "Expected >= 100 steady-state switches (got {})",
        r.steady_switches
    );
    assert!(
        r.steady_cycles_per_switch > 0,
        "Steady-state cycles_per_switch must be non-zero"
    );
    assert!(
        r.wake_samples >= 3,
        "Expected >= 3 Wake->Dispatch trace samples (got {})",
        r.wake_samples
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Steady-State Bench-Sched (EEVDF): {} sw ({} cyc/sw), wake2dispatch={} cyc ({} samples, {}t)",
        r.steady_switches,
        r.steady_cycles_per_switch,
        r.wake_avg_cycles,
        r.wake_samples,
        r.wake_total_ticks
    );
}

/// 在多任务 TID 1 中执行 M2 调度与同步自检套件：
/// - `strict_smoke == true` (`qemu-test`)：运行全部 M2 强制项（含依赖 PIT 的抢占、PIP 与稳态基准）；
/// - `strict_smoke == false`（生产启动）：运行全部无 PIT 依赖的快速安全校验，强制 PIT 试炼门控于
///   `qemu-test` 与交互命令（若 PIT 缺失则清晰打印 `[WARN]` 并平稳降级进入 `vexel> ` Shell）。
pub fn run_all_m2_selftests(strict_smoke: bool) {
    kprintln!("\x1b[1;36m--- VexelOS M2 Preemptive Scheduler & Sync Self-Tests ---\x1b[0m");

    #[cfg(feature = "qemu-test")]
    {
        if strict_smoke {
            test_sched_preempt_and_policies();
        }
    }

    test_sync_prod_cons();

    #[cfg(feature = "qemu-test")]
    {
        if strict_smoke {
            test_mars_pathfinder_pip();
        }
    }

    test_guarded_task_stacks_no_leak();
    test_rt_mutex_deadlock_and_spurious_wake();
    test_dynamic_pip_toggle_and_deferred_resched();
    test_eevdf_eligibility_lag_and_precision();
    test_tss_rsp0_tracking();

    #[cfg(feature = "qemu-test")]
    {
        if strict_smoke {
            test_bench_sched_steady_state();
        }
    }

    #[cfg(not(feature = "qemu-test"))]
    {
        let _ = strict_smoke;
        if !pit::is_calibrated() {
            kprintln!(
                "\x1b[33m[WARN]\x1b[0m PIT IRQ0 unavailable: tick-dependent preempt/PIP boot trials skipped; shell running in cooperative fallback"
            );
        } else {
            kprintln!(
                "\x1b[36m[INFO]\x1b[0m Interactive M2 trials ready: run 'demo pip compare', 'demo lock', or 'bench-sched'"
            );
        }
    }
}

