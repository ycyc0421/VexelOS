//! Linux process-wide state lives with the shared address space. Thread state
//! follows the scheduler task, including across CPU migrations.
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use super::{AbiPersonality, UserProcess, syscall::*, uaccess};
use crate::arch::pit;
use crate::sched;
use crate::sync::IrqSpinLock;

pub(crate) mod signal;

pub(crate) struct Thread {
    pub mask: AtomicU64,
    pub pending: AtomicU64,
    pub clear_tid: AtomicU64,
}

impl Thread {
    pub fn new(mask: u64, clear_tid: u64) -> Arc<Self> {
        Arc::new(Self {
            mask: AtomicU64::new(mask),
            pending: AtomicU64::new(0),
            clear_tid: AtomicU64::new(clear_tid),
        })
    }

    pub fn interrupted(&self, proc: &UserProcess) -> bool {
        let pending =
            self.pending.load(Ordering::Acquire) | proc.linux.pending.load(Ordering::Acquire);
        pending & !self.mask.load(Ordering::Acquire) != 0
    }
}

pub(crate) struct Process {
    pub cmdline: IrqSpinLock<String>,
    pub session_start: AtomicU64,
    // Live workers may still execute userspace. Workers include pending stack/CR3 reaps.
    pub live_workers: AtomicU32,
    pub workers: AtomicU32,
    pub session: AtomicU32,
    pub pgid: AtomicU32,
    pub execed: AtomicBool,
    pub pending: AtomicU64,
    pub sender: AtomicU32,
    pub child_status: AtomicU64,
    pub actions: IrqSpinLock<Vec<(u32, signal::Action)>>,
    futexes: IrqSpinLock<Vec<Arc<Waiter>>>,
}

impl Process {
    pub fn new() -> Self {
        Self {
            cmdline: IrqSpinLock::new(String::new()),
            session_start: AtomicU64::new(pit::ticks()),
            live_workers: AtomicU32::new(0),
            workers: AtomicU32::new(0),
            session: AtomicU32::new(0),
            pgid: AtomicU32::new(0),
            execed: AtomicBool::new(false),
            pending: AtomicU64::new(0),
            sender: AtomicU32::new(0),
            child_status: AtomicU64::new(0),
            actions: IrqSpinLock::new(Vec::new()),
            futexes: IrqSpinLock::new(Vec::new()),
        }
    }

    pub fn set_cmdline(&self, argv: &[String]) {
        let mut args = String::new();
        for arg in argv {
            args.push_str(arg);
            args.push('\0');
        }
        *self.cmdline.lock() = args;
    }

    pub fn inherit(&self, parent: &Self) {
        *self.cmdline.lock() = parent.cmdline.lock().clone();
        self.session_start.store(parent.session_start.load(Ordering::Acquire), Ordering::Release);
        self.session
            .store(parent.session.load(Ordering::Acquire), Ordering::Release);
        self.pgid
            .store(parent.pgid.load(Ordering::Acquire), Ordering::Release);
        *self.actions.lock() = parent.actions.lock().clone();
    }
}

pub fn interrupted(proc: &UserProcess) -> bool {
    proc.personality() == AbiPersonality::Linux
        && sched::current_linux_thread().is_some_and(|t| t.interrupted(proc))
}

// Only an aligned, resolved 32-bit word may be accessed atomically. The
// caller holds the address-space lock until the last load/store completes.
pub fn word(
    space: &mut crate::mm::address_space::AddressSpace,
    addr: u64,
    write: bool,
) -> Result<*mut AtomicU32, i64> {
    if addr & 3 != 0 {
        return Err(EINVAL);
    }
    uaccess::validate_user_range(addr, 4)?;
    let pa = space
        .resolve_user_page_for_uaccess(addr, write)
        .map_err(|_| EFAULT)?;
    Ok((pa.to_virt().as_u64() + (addr & 4095)) as *mut AtomicU32)
}

struct Waiter {
    addr: u64,
    bits: u32,
    done: AtomicBool,
    slot: AtomicU32,
}

fn wake(proc: &UserProcess, addr: u64, count: u32, bits: u32) -> i64 {
    let mut selected = Vec::new();
    {
        let mut queue = proc.linux.futexes.lock();
        queue.retain(|w| {
            if w.addr == addr && w.bits & bits != 0 && selected.len() < count as usize {
                w.done.store(true, Ordering::SeqCst);
                selected.push(Arc::clone(w));
                false
            } else {
                true
            }
        });
    }
    for waiter in &selected {
        sched::wake_io_waiter(&waiter.slot);
    }
    selected.len() as i64
}

pub fn timespec_ns(proc: &UserProcess, ptr: u64) -> Result<u64, i64> {
    let mut raw = [0; 16];
    uaccess::copy_from_user(&proc.address_space, ptr, &mut raw)?;
    let secs = i64::from_le_bytes(raw[..8].try_into().unwrap());
    let ns = i64::from_le_bytes(raw[8..].try_into().unwrap());
    if secs < 0 || !(0..1_000_000_000).contains(&ns) {
        return Err(EINVAL);
    }
    Ok((secs as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ns as u64))
}

pub fn futex(proc: &UserProcess, addr: u64, op: u32, val: u32, timeout: u64, mask: u32) -> i64 {
    const PRIVATE: u32 = 128;
    const CLOCK_REALTIME: u32 = 256;
    const WAIT: u32 = 0;
    const WAKE: u32 = 1;
    const WAIT_BITSET: u32 = 9;
    const WAKE_BITSET: u32 = 10;
    let cmd = op & !(PRIVATE | CLOCK_REALTIME);
    let bits = if matches!(cmd, WAIT_BITSET | WAKE_BITSET) {
        mask
    } else {
        u32::MAX
    };
    if addr & 3 != 0 || bits == 0 {
        return EINVAL;
    }
    if op & CLOCK_REALTIME != 0 && cmd != WAIT_BITSET {
        return ENOSYS;
    }
    if let Err(e) = uaccess::validate_user_range(addr, 4) {
        return e;
    }
    if matches!(cmd, WAKE | WAKE_BITSET) {
        return wake(proc, addr, val, bits);
    }
    if !matches!(cmd, WAIT | WAIT_BITSET) {
        return ENOSYS;
    }
    let deadline = if timeout == 0 {
        u64::MAX
    } else {
        let ns = match timespec_ns(proc, timeout) {
            Ok(n) => n,
            Err(e) => return e,
        };
        let ticks = ns.div_ceil(10_000_000);
        if cmd == WAIT {
            pit::ticks().saturating_add(ticks)
        } else if op & CLOCK_REALTIME != 0 {
            ticks.saturating_sub(1_767_225_600 * 100)
        } else {
            ticks
        }
    };
    let waiter = Arc::new(Waiter {
        addr,
        bits,
        done: AtomicBool::new(false),
        slot: AtomicU32::new(sched::IO_WAITER_NONE),
    });
    {
        // Compare and enqueue under the same lock as WAKE. Resolving the
        // address first also pins the physical page against concurrent munmap.
        let mut space = proc.address_space.lock();
        let ptr = match word(&mut space, addr, false) {
            Ok(p) => p,
            Err(e) => return e,
        };
        let mut queue = proc.linux.futexes.lock();
        if unsafe { (*ptr).load(Ordering::SeqCst) } != val {
            return EAGAIN;
        }
        queue.push(Arc::clone(&waiter));
    }
    let thread = sched::current_linux_thread().unwrap();
    let reason = loop {
        if waiter.done.load(Ordering::SeqCst) {
            return 0;
        }
        if proc.is_killed() || thread.interrupted(proc) {
            break EINTR;
        }
        let left = deadline.saturating_sub(pit::ticks());
        if left == 0 {
            break ETIMEDOUT;
        }
        sched::sleep_on_waiter_if(&waiter.slot, left.min(100), || {
            waiter.done.load(Ordering::SeqCst) || thread.interrupted(proc)
        });
    };
    let mut queue = proc.linux.futexes.lock();
    queue.retain(|w| !Arc::ptr_eq(w, &waiter));
    if waiter.done.load(Ordering::SeqCst) {
        0
    } else {
        reason
    }
}

pub(crate) struct ThreadStart {
    #[cfg(target_arch = "x86_64")]
    pub tls: Option<u64>,
    pub set_tid: [u64; 2],
    pub clear_tid: u64,
}

// Guarded kernel stack plus one page for the TCB, TLS metadata and FX area.
// User stack/TLS pages are already charged on demand by AddressSpace.
pub const THREAD_PAGES: u32 = crate::mm::addr::TASK_STACK_PAGES as u32 + 1;

pub fn clone_thread(
    proc: &Arc<UserProcess>,
    frame: &crate::arch::syscall::SyscallFrame,
    flags: u64,
    stack: u64,
    parent_tid: u64,
    child_tid: u64,
    tls: u64,
) -> i64 {
    const VM: u64 = 0x100;
    const FS: u64 = 0x200;
    const FILES: u64 = 0x400;
    const SIGHAND: u64 = 0x800;
    const THREAD: u64 = 0x10000;
    const SYSVSEM: u64 = 0x40000;
    const REQUIRED: u64 = VM | FILES | SIGHAND | THREAD;
    const SETTLS: u64 = 0x80000;
    const PARENT_SETTID: u64 = 0x100000;
    const CHILD_CLEARTID: u64 = 0x200000;
    const CHILD_SETTID: u64 = 0x1000000;
    // musl includes the obsolete CLONE_DETACHED flag, ignored by Linux.
    const DETACHED: u64 = 0x400000;
    let supported =
        REQUIRED | DETACHED | FS | SYSVSEM | SETTLS | PARENT_SETTID | CHILD_CLEARTID | CHILD_SETTID;
    if flags & REQUIRED != REQUIRED || flags & !supported != 0 {
        return EINVAL;
    }
    let tls = (flags & SETTLS != 0).then_some(tls);
    if tls.is_some_and(|base| base >= crate::mm::addr::USER_LIMIT)
        || uaccess::validate_user_range(stack, 1).is_err()
    {
        return EINVAL;
    }
    let mut start = ThreadStart {
        #[cfg(target_arch = "x86_64")]
        tls,
        set_tid: [0; 2],
        clear_tid: 0,
    };
    if flags & PARENT_SETTID != 0 {
        if parent_tid == 0 {
            return EFAULT;
        }
        start.set_tid[0] = parent_tid;
    }
    if flags & CHILD_SETTID != 0 {
        if child_tid == 0 {
            return EFAULT;
        }
        start.set_tid[1] = child_tid;
    }
    if flags & CHILD_CLEARTID != 0 {
        start.clear_tid = child_tid;
    }
    let dom = proc.domain_id();
    if dom != 0 && crate::agent::domain::check_fork_allowed(dom).is_err() {
        return EAGAIN;
    }
    let mut child = *frame;
    child.set_ret(0);
    child.set_sp(stack);
    sched::reap_exited();
    let account = proc.mem_account();
    if account.try_charge_vm(THREAD_PAGES).is_err() {
        return EAGAIN;
    }
    match sched::spawn_linux_thread(Arc::clone(proc), child, start) {
        Ok(tid) => tid as i64,
        Err(e) => {
            account.release_vm(THREAD_PAGES);
            if matches!(e, crate::mm::vmm::VmmError::NotMapped) {
                EFAULT
            } else {
                EAGAIN
            }
        }
    }
}

// Called by the exiting leader or by execve after the last worker committed to exit.
// The old address space must survive until every worker has switched away from its CR3.
pub fn wait_for_worker_reap(proc: &UserProcess) {
    while proc.linux.workers.load(Ordering::Acquire) != 0 {
        sched::reap_exited();
        sched::yield_now();
    }
}

pub fn exit_thread(proc: Arc<UserProcess>, status: i32, group: bool) -> ! {
    let tid = sched::current_tid_lockfree();
    let leader = proc.pid();
    if group && !proc.is_killed() {
        proc.mark_killed(status);
    }
    if proc.is_killed() {
        sched::interrupt_linux(leader);
    }
    if tid != leader {
        // Publish before clear_child_tid makes pthread_join return on another CPU.
        proc.linux.live_workers.fetch_sub(1, Ordering::AcqRel);
    }
    if let Some(thread) = sched::current_linux_thread() {
        let addr = thread.clear_tid.swap(0, Ordering::AcqRel);
        if addr != 0 {
            let cleared = {
                let mut space = proc.address_space.lock();
                word(&mut space, addr, true).map(|p| unsafe { (*p).store(0, Ordering::SeqCst) })
            };
            if cleared.is_ok() {
                wake(&proc, addr, 1, u32::MAX);
            }
        }
    }
    if tid != leader {
        crate::agent::domain::on_process_exit(tid, status);
        drop(proc);
        sched::exit_current();
    }
    wait_for_worker_reap(&proc);
    let code = if proc.is_killed() {
        proc.kill_exit_code()
    } else {
        status
    };
    drop(proc);
    super::finish_process_exit(code)
}
