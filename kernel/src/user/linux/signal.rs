//! Linux signal dispositions are process-wide. Masks, directed signals and
//! the active user stack belong to the calling thread.
use super::*;
#[cfg(target_arch = "x86_64")]
use crate::arch::syscall::SyscallFrame;

const ESRCH: i64 = -3;
const UNMASKABLE: u64 = (1 << 8) | (1 << 18);
#[derive(Clone, Copy, Default)]
pub(crate) struct Action {
    pub handler: u64,
    flags: u64,
    restorer: u64,
    mask: u64,
}

fn bit(sig: u32) -> u64 {
    1 << (sig - 1)
}

impl Process {
    fn action(&self, sig: u32) -> Action {
        self.actions
            .lock()
            .iter()
            .find(|a| a.0 == sig)
            .map_or(Action::default(), |a| a.1)
    }

    fn ignored(&self, sig: u32) -> bool {
        let handler = self.action(sig).handler;
        handler == 1 || (handler == 0 && matches!(sig, 17 | 18 | 23 | 28))
    }

    pub fn child_exit(&self, child: u32, status: i32) {
        let info = ((status as u64) << 32) | child as u64;
        self.child_status.store(info, Ordering::Release);
        self.queue(17, child);
    }

    pub fn queue(&self, sig: u32, sender: u32) {
        if !self.ignored(sig) {
            self.sender.store(sender, Ordering::Release);
            self.pending.fetch_or(bit(sig), Ordering::Release);
        }
    }
}

pub fn sigaction(proc: &UserProcess, sig: u64, ptr: u64, old: u64, size: u64) -> i64 {
    if !(1..=64).contains(&sig) || size != 8 || (ptr != 0 && matches!(sig, 9 | 19)) {
        return EINVAL;
    }
    let sig = sig as u32;
    let mut raw = [0; 32];
    if ptr != 0
        && let Err(e) = uaccess::copy_from_user(&proc.address_space, ptr, &mut raw)
    {
        return e;
    }
    let field = |i: usize| u64::from_le_bytes(raw[i..i + 8].try_into().unwrap());
    let action = Action {
        handler: field(0),
        flags: field(8),
        restorer: field(16),
        mask: field(24) & !UNMASKABLE,
    };
    if old != 0 {
        let a = proc.linux.action(sig);
        for (chunk, value) in raw
            .chunks_exact_mut(8)
            .zip([a.handler, a.flags, a.restorer, a.mask])
        {
            chunk.copy_from_slice(&value.to_le_bytes());
        }
        if let Err(e) = uaccess::copy_to_user(&proc.address_space, old, &raw) {
            return e;
        }
    }
    if ptr != 0 {
        let mut actions = proc.linux.actions.lock();
        actions.retain(|a| a.0 != sig);
        if action.handler != 0 {
            actions.push((sig, action));
        }
        if action.handler == 1 {
            proc.linux.pending.fetch_and(!bit(sig), Ordering::AcqRel);
        }
    }
    0
}

pub fn sigmask(proc: &UserProcess, how: u64, ptr: u64, old: u64, size: u64) -> i64 {
    if size != 8 || (ptr != 0 && how > 2) {
        return EINVAL;
    }
    let thread = sched::current_linux_thread().unwrap();
    let before = thread.mask.load(Ordering::Acquire);
    let mut raw = [0; 8];
    if ptr != 0
        && let Err(e) = uaccess::copy_from_user(&proc.address_space, ptr, &mut raw)
    {
        return e;
    }
    if old != 0
        && let Err(e) = uaccess::copy_to_user(&proc.address_space, old, &before.to_le_bytes())
    {
        return e;
    }
    if ptr != 0 {
        let set = u64::from_le_bytes(raw);
        let after = match how {
            0 => before | set,
            1 => before & !set,
            _ => set,
        };
        thread.mask.store(after & !UNMASKABLE, Ordering::Release);
    }
    0
}

pub fn pgid(proc: &UserProcess, pid: i32, new: Option<i32>) -> i64 {
    if pid < 0 || new.is_some_and(|id| id < 0) {
        return EINVAL;
    }
    let pid = if pid == 0 { proc.pid() } else { pid as u32 };
    let targets = sched::linux_targets(proc, false);
    let Some((_, target, _)) = targets.iter().find(|t| t.0 == pid) else {
        return ESRCH;
    };
    let Some(new) = new else {
        return target.linux.pgid.load(Ordering::Acquire) as i64;
    };
    if pid != proc.pid() {
        if target.parent_pid() != proc.pid() {
            return ESRCH;
        }
        if target.linux.execed.load(Ordering::Acquire) {
            return EACCES;
        }
    }
    let group = if new == 0 { pid } else { new as u32 };
    if group != pid
        && !targets
            .iter()
            .any(|t| t.1.linux.pgid.load(Ordering::Acquire) == group)
    {
        return EPERM;
    }
    target.linux.pgid.store(group, Ordering::Release);
    0
}

pub fn kill(proc: &UserProcess, pid: i32, tid: Option<u32>, sig: u32) -> i64 {
    if sig > 64 || pid == i32::MIN || tid.is_some_and(|id| id as i32 <= 0) {
        return EINVAL;
    }
    if pid == -1 && tid.is_none() {
        return EPERM;
    }
    let group = if pid == 0 {
        proc.linux.pgid.load(Ordering::Acquire)
    } else {
        pid.unsigned_abs()
    };
    let mut result = ESRCH;
    for (id, target, thread) in sched::linux_targets(proc, tid.is_some()) {
        let selected = if let Some(tid) = tid {
            id == tid && (pid == -1 || pid as u32 == target.pid())
        } else if pid <= 0 {
            target.linux.pgid.load(Ordering::Acquire) == group
        } else {
            id == pid as u32
        };
        if !selected || target.is_killed() {
            continue;
        }
        result = 0;
        if sig == 0 || target.linux.ignored(sig) {
            continue;
        }
        if sig == 9 {
            target.mark_killed(-9);
        } else if tid.is_some() {
            target.linux.sender.store(proc.pid(), Ordering::Release);
            thread.pending.fetch_or(bit(sig), Ordering::Release);
        } else {
            target.linux.queue(sig, proc.pid());
        }
        sched::interrupt_linux(target.pid());
    }
    result
}

#[cfg(target_arch = "x86_64")]
mod x86 {
    use super::*;
    use crate::arch::x86_64::{cpu, gdt, idt::TrapFrame, syscall};
    use cpu::FxSaveArea;
    const SA_RESTART: u64 = 0x10000000;
    const SA_NODEFER: u64 = 0x40000000;
    const SA_RESETHAND: u64 = 0x80000000;

    // x86-64 rt_sigframe, in 64-bit words: pretcode, ucontext (including
    // sigcontext and kernel sigset_t), siginfo, padding, aligned fxsave64.
    const GREG: usize = 6;
    const FP: usize = GREG + 23;
    const MASK: usize = 38;
    const INFO: usize = 39;
    const FX_OFFSET: u64 = 456;
    const FRAME_BYTES: u64 = FX_OFFSET + 512;

    fn bytes(words: &mut [u64]) -> &mut [u8] {
        // All words are initialized and every bit pattern is valid.
        unsafe {
            core::slice::from_raw_parts_mut(
                words.as_mut_ptr().cast(),
                core::mem::size_of_val(words),
            )
        }
    }

    fn take(pending: &AtomicU64, mask: u64) -> Option<u32> {
        let old = pending
            .try_update(Ordering::AcqRel, Ordering::Acquire, |bits| {
                let ready = bits & !mask;
                (ready != 0).then(|| bits & !(1u64 << ready.trailing_zeros()))
            })
            .ok()?;
        Some((old & !mask).trailing_zeros() + 1)
    }

    #[inline(never)]
    fn deliver(
        proc: &UserProcess,
        frame: &mut SyscallFrame,
        rcx: u64,
        r11: u64,
        restart: Option<u64>,
        fault: Option<u64>,
    ) -> Result<(), i32> {
        let thread = sched::current_linux_thread().ok_or(-11)?;
        let mask = thread.mask.load(Ordering::Acquire);
        let sig = if fault.is_some() {
            if mask & bit(8) != 0 || proc.linux.ignored(8) {
                return Err(-8);
            }
            8
        } else {
            loop {
                let Some(sig) =
                    take(&thread.pending, mask).or_else(|| take(&proc.linux.pending, mask))
                else {
                    return Ok(());
                };
                if !proc.linux.ignored(sig) {
                    break sig;
                }
            }
        };
        let action = proc.linux.action(sig);
        if action.handler <= 1 {
            return Err(-(sig as i32));
        }
        if uaccess::validate_user_range(action.handler, 1).is_err()
            || uaccess::validate_user_range(action.restorer, 1).is_err()
        {
            return Err(-11);
        }
        let sp = (frame
            .user_rsp
            .checked_sub(128 + FRAME_BYTES + 8)
            .ok_or(-11)?
            & !15)
            + 8;
        uaccess::validate_user_range(sp, FRAME_BYTES as usize).map_err(|_| -11)?;
        let mut words = [0u64; INFO + 16];
        words[0] = action.restorer;
        words[4] = 2; // uc_stack.ss_flags = SS_DISABLE
        if action.flags & SA_RESTART != 0
            && let Some(nr) = restart
        {
            frame.rcx = frame.rcx.checked_sub(2).ok_or(-11)?;
            frame.rax = nr;
        }
        words[GREG..GREG + 18].copy_from_slice(&[
            frame.r8,
            frame.r9,
            frame.r10,
            r11,
            frame.r12,
            frame.r13,
            frame.r14,
            frame.r15,
            frame.rdi,
            frame.rsi,
            frame.rbp,
            frame.rbx,
            frame.rdx,
            frame.rax,
            rcx,
            frame.user_rsp,
            frame.rcx,
            frame.r11,
        ]);
        words[GREG + 18] = gdt::USER_CS as u64 | ((gdt::USER_DS as u64) << 48);
        words[GREG + 20] = fault.unwrap_or(0);
        words[FP] = sp + FX_OFFSET;
        words[MASK] = mask;
        words[INFO] = sig as u64;
        if let Some(vector) = fault {
            words[INFO + 1] = if vector == 0 { 1 } else { 3 };
            words[INFO + 2] = frame.rcx;
        } else if sig == 17 {
            let info = proc.linux.child_status.load(Ordering::Acquire);
            let status = (info >> 32) as i32;
            words[INFO + 1] = if status < 0 { 2 } else { 1 }; // CLD_KILLED / CLD_EXITED
            words[INFO + 2] = info as u32 as u64;
            words[INFO + 3] = status.unsigned_abs() as u64;
        } else {
            words[INFO + 2] = proc.linux.sender.load(Ordering::Acquire) as u64;
        }
        let mut fx = FxSaveArea::try_new_clean().ok_or(-11)?;
        unsafe { cpu::vexel_fpu_fxsave64(&mut *fx) };
        uaccess::copy_to_user(&proc.address_space, sp, bytes(&mut words)).map_err(|_| -11)?;
        uaccess::copy_to_user(&proc.address_space, sp + FX_OFFSET, &fx.data).map_err(|_| -11)?;
        let clean = FxSaveArea::try_new_clean().ok_or(-11)?;
        unsafe { cpu::vexel_fpu_fxrstor64(&*clean) };
        if action.flags & SA_RESETHAND != 0 {
            proc.linux.actions.lock().retain(|a| a.0 != sig);
        }
        let blocked = if action.flags & SA_NODEFER == 0 {
            bit(sig)
        } else {
            0
        };
        thread
            .mask
            .store(mask | action.mask | blocked, Ordering::Release);
        frame.user_rsp = sp;
        frame.rcx = action.handler;
        frame.r11 &= !0x500;
        frame.rax = 0;
        frame.rdi = sig as u64;
        frame.rsi = sp + INFO as u64 * 8;
        frame.rdx = sp + 8;
        Ok(())
    }

    pub fn syscall_return(
        proc: &UserProcess,
        frame: &mut SyscallFrame,
        nr: u64,
        ret: i64,
    ) -> Result<(), i32> {
        let restart = (ret == EINTR && matches!(nr, 0 | 1 | 19 | 20 | 61)).then_some(nr);
        if !interrupted(proc) {
            return Ok(());
        }
        deliver(proc, frame, frame.rcx, frame.r11, restart, None)
    }

    pub fn trap_return(
        proc: &UserProcess,
        trap: &mut TrapFrame,
        fault: Option<u64>,
    ) -> Result<(), i32> {
        let mut f = SyscallFrame {
            r15: trap.r15,
            r14: trap.r14,
            r13: trap.r13,
            r12: trap.r12,
            rbp: trap.rbp,
            rbx: trap.rbx,
            r11: trap.rflags,
            r10: trap.r10,
            r9: trap.r9,
            r8: trap.r8,
            rax: trap.rax,
            rcx: trap.rip,
            rdx: trap.rdx,
            rsi: trap.rsi,
            rdi: trap.rdi,
            user_rsp: trap.rsp,
        };
        crate::arch::sti();
        let result = deliver(proc, &mut f, trap.rcx, trap.r11, None, fault);
        crate::arch::cli();
        trap.rip = f.rcx;
        trap.rsp = f.user_rsp;
        trap.rflags = f.r11;
        trap.rax = f.rax;
        trap.rdi = f.rdi;
        trap.rsi = f.rsi;
        trap.rdx = f.rdx;
        result
    }

    #[inline(never)]
    fn restore(proc: &UserProcess, sp: u64) -> Result<(SyscallFrame, u64, u64), i64> {
        let mut words = [0u64; INFO];
        uaccess::copy_from_user(
            &proc.address_space,
            sp.checked_sub(8).ok_or(EFAULT)?,
            bytes(&mut words),
        )?;
        let g = &words[GREG..];
        let (rip, rsp, flags) =
            syscall::sanitize_user_frame(g[16], g[15], g[17]).map_err(|_| EFAULT)?;
        let mut fx = FxSaveArea::try_new_clean().ok_or(ENOMEM)?;
        if words[FP] != 0 {
            unsafe { cpu::vexel_fpu_fxsave64(&mut *fx) };
            let supported = u32::from_le_bytes(fx.data[28..32].try_into().unwrap());
            let supported = if supported == 0 { 0xffbf } else { supported };
            uaccess::copy_from_user(&proc.address_space, words[FP], &mut fx.data)?;
            if u32::from_le_bytes(fx.data[24..28].try_into().unwrap()) & !supported != 0 {
                return Err(EINVAL);
            }
        }
        let frame = SyscallFrame {
            r8: g[0],
            r9: g[1],
            r10: g[2],
            r12: g[4],
            r13: g[5],
            r14: g[6],
            r15: g[7],
            rdi: g[8],
            rsi: g[9],
            rbp: g[10],
            rbx: g[11],
            rdx: g[12],
            rax: g[13],
            user_rsp: rsp,
            rcx: rip,
            r11: flags,
        };
        sched::current_linux_thread()
            .ok_or(EFAULT)?
            .mask
            .store(words[MASK] & !UNMASKABLE, Ordering::Release);
        unsafe { cpu::vexel_fpu_fxrstor64(&*fx) };
        Ok((frame, g[14], g[3]))
    }

    pub fn sigreturn(proc: Arc<UserProcess>, sp: u64) -> ! {
        let result = restore(&proc, sp);
        if proc.is_killed() {
            let status = proc.kill_exit_code();
            drop(proc);
            crate::user::terminate_current_user_task(status);
        }
        let Ok((mut frame, rcx, r11)) = result else {
            drop(proc);
            crate::user::terminate_current_user_task(-11);
        };
        // Restoring uc_sigmask can unblock a signal queued by the handler.
        // Build its frame from the restored registers and FX state before iret.
        if let Err(status) = deliver(&proc, &mut frame, rcx, r11, None, None) {
            drop(proc);
            crate::user::terminate_current_user_task(status);
        }
        drop(proc);
        // RIP/RSP/RFLAGS were sanitized above. An interrupted IDT frame has
        // independent RCX/R11 values, so SYSRET cannot resume it faithfully.
        unsafe { syscall::return_to_usermode_iretq_raw(&frame, rcx, r11) }
    }
}

#[cfg(target_arch = "x86_64")]
pub use x86::{sigreturn, syscall_return, trap_return};
