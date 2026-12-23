//! RISC-V 64 4 字节对齐 `stvec` 统一陷阱入口与异常/中断分发器（同时兼容 `arch::idt` 接口）。
//!
//! 关键机制：
//! - 使用经典 `csrrw tp, sscratch, tp; bnez tp, .Lfrom_user; csrr tp, sscratch` 协议区分 U-mode 与
//!   S-mode 嵌套陷阱，保持 S-mode `sscratch == 0`、`tp == &PerCpu` 不变式；
//! - U-mode `ecall` (`scause == 8`)：**在调用 `syscall_dispatch` 前立即执行 `frame.sepc += 4`**，
//!   确保 `fork()` 父子进程均落于 `ecall` 下一条指令且 `execve()` 覆写的新入口不被误加 4；
//! - Sv39 缺页 (`scause = 12/13/15`)：优先处理软件 `A`/`D` 位更新（命中 `V=1` 且仅缺 `A`/`D` 时
//!   原子置位并 `sfence.vma` 重试），随后映射为公共缺页语义调用用户 CoW / 按需调页与内核按需调页；
//! - 非法指令 / FPU 陷阱 (`scause = 2`)：U-mode 触发时递增 `NM_TRAP_COUNT` 并终止任务（`-4 SIGILL`）；
//! - 异步中断：SSIP (`1`) -> `smp::handle_software_ipi()`；STIP (`5`) -> `timer::on_timer_irq()`；
//!   SEIP (`9`) -> `plic::handle_external_irq()`。

use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use crate::arch::percpu::{self, MAX_CPUS};
use crate::arch::riscv64::csr::{self, SSTATUS_SIE};
use crate::arch::riscv64::syscall::{SyscallFrame, sanitize_user_frame};
use crate::arch::riscv64::{plic, smp, timer};
use crate::mm;
use crate::mm::addr::VirtAddr;
use crate::serial_println;

/// 跨架构兼容中断向量常量（供 `drivers/{ahci,e1000}` 与 `sched` 共用）。
pub const VEC_IRQ_AHCI: u8 = 0x44;
pub const VEC_IRQ_E1000: u8 = 0x45;
pub const VEC_IPI_TLB_SHOOTDOWN: u8 = 0xF0;
pub const VEC_IPI_RESCHED: u8 = 0xF1;
pub const VEC_IPI_FUNC_TEST: u8 = 0xF2;
pub const VEC_IPI_HALT: u8 = 0xFE;

/// `scause` 最高位表示异步中断。
const SCAUSE_INTERRUPT_BIT: u64 = 1 << 63;

// 同步异常代码
const EXC_INSN_MISALIGNED: u64 = 0;
const EXC_INSN_ACCESS_FAULT: u64 = 1;
const EXC_ILLEGAL_INSN: u64 = 2;
const EXC_BREAKPOINT: u64 = 3;
const EXC_LOAD_MISALIGNED: u64 = 4;
const EXC_LOAD_ACCESS_FAULT: u64 = 5;
const EXC_STORE_MISALIGNED: u64 = 6;
const EXC_STORE_ACCESS_FAULT: u64 = 7;
const EXC_USER_ECALL: u64 = 8;
const EXC_INSN_PAGE_FAULT: u64 = 12;
const EXC_LOAD_PAGE_FAULT: u64 = 13;
const EXC_STORE_PAGE_FAULT: u64 = 15;

// 异步中断代码
const IRQ_SUPERVISOR_SOFTWARE: u64 = 1;
const IRQ_SUPERVISOR_TIMER: u64 = 5;
const IRQ_SUPERVISOR_EXTERNAL: u64 = 9;

static BREAKPOINT_COUNT: AtomicU64 = AtomicU64::new(0);
static DEMAND_FAULT_COUNT: AtomicU64 = AtomicU64::new(0);
static NM_TRAP_COUNT: AtomicU64 = AtomicU64::new(0);
static PF_DEPTH: [AtomicUsize; MAX_CPUS] = [const { AtomicUsize::new(0) }; MAX_CPUS];
static FATAL_SIBLINGS_HALTED: AtomicBool = AtomicBool::new(false);

struct PfDepthGuard(usize);

impl PfDepthGuard {
    fn enter() -> (usize, Self) {
        let cpu = percpu::current_cpu_id().min(MAX_CPUS - 1);
        let depth = PF_DEPTH[cpu].fetch_add(1, Ordering::AcqRel) + 1;
        (depth, Self(cpu))
    }
}

impl Drop for PfDepthGuard {
    fn drop(&mut self) {
        PF_DEPTH[self.0].fetch_sub(1, Ordering::AcqRel);
    }
}

global_asm!(
    r#"
    .section .text.trap, "ax"
    .balign 4
    .global rv64_trap_entry
rv64_trap_entry:
    # 经典 U-mode / S-mode 零混淆协议：
    # S-mode 时 sscratch == 0, tp == &PerCpu
    # U-mode 时 sscratch == &PerCpu, tp == user_tp
    csrrw tp, sscratch, tp
    bnez  tp, .Lfrom_user

    # 来自 S-mode：原 sscratch 为 0，此时 sscratch 存有内核 tp
    csrr  tp, sscratch
    csrw  sscratch, zero
    sd    sp, 0x08(tp)
    addi  sp, sp, -288
    sd    t0,  0x020(sp)
    sd    t1,  0x028(sp)
    sd    zero, 0x018(sp)
    j     .Lsave_regs

.Lfrom_user:
    # 来自 U-mode：tp = &PerCpu，sscratch = user_tp
    sd    sp, 0x08(tp)
    ld    sp, 0x00(tp)
    addi  sp, sp, -288
    # 先保存 t0/t1 并立即清零 sscratch，消除压栈窗口期非零 sscratch 引发误判的风险
    sd    t0,  0x020(sp)
    sd    t1,  0x028(sp)
    csrrw t1,  sscratch, zero
    sd    t1,  0x018(sp)

.Lsave_regs:
    sd    ra,  0x000(sp)
    sd    gp,  0x010(sp)
    sd    t2,  0x030(sp)
    sd    s0,  0x038(sp)
    sd    s1,  0x040(sp)
    sd    a0,  0x048(sp)
    sd    a1,  0x050(sp)
    sd    a2,  0x058(sp)
    sd    a3,  0x060(sp)
    sd    a4,  0x068(sp)
    sd    a5,  0x070(sp)
    sd    a6,  0x078(sp)
    sd    a7,  0x080(sp)
    sd    s2,  0x088(sp)
    sd    s3,  0x090(sp)
    sd    s4,  0x098(sp)
    sd    s5,  0x0a0(sp)
    sd    s6,  0x0a8(sp)
    sd    s7,  0x0b0(sp)
    sd    s8,  0x0b8(sp)
    sd    s9,  0x0c0(sp)
    sd    s10, 0x0c8(sp)
    sd    s11, 0x0d0(sp)
    sd    t3,  0x0d8(sp)
    sd    t4,  0x0e0(sp)
    sd    t5,  0x0e8(sp)
    sd    t6,  0x0f0(sp)

    # 保存被中断栈指针 (sp)；被中断 tp 已在入口立即落栈且 sscratch 恒为 0
    ld    t0,  0x08(tp)
    sd    t0,  0x008(sp)

    # 保存关键 CSR
    csrr  t0,  sepc
    sd    t0,  0x0f8(sp)
    csrr  t1,  sstatus
    sd    t1,  0x100(sp)
    csrr  t2,  scause
    sd    t2,  0x108(sp)
    csrr  t3,  stval
    sd    t3,  0x110(sp)
    sd    zero, 0x118(sp)

    # 调用 Rust 顶层分发器 trap_dispatch(frame: &mut SyscallFrame)
    mv    a0,  sp
    call  rv64_trap_dispatch

    # 返回前确保 SIE = 0，加载恢复后的 sepc / sstatus
    csrc  sstatus, 2
    ld    t0,  0x0f8(sp)
    csrw  sepc, t0
    ld    t1,  0x100(sp)
    csrw  sstatus, t1

    # 检查 SPP (bit 8)：0 -> 返回 U-mode；1 -> 返回 S-mode
    andi  t2,  t1, 0x100
    bnez  t2,  .Lret_smode

    # 返回 U-mode：保存当前内核 tp (&PerCpu) 至 sscratch，恢复用户 tp
    csrw  sscratch, tp
    ld    tp,  0x018(sp)
    j     .Lrestore_regs

.Lret_smode:
    # 返回 S-mode：保持 sscratch = 0 与当前核 tp = &PerCpu
    csrw  sscratch, zero

.Lrestore_regs:
    ld    ra,  0x000(sp)
    ld    gp,  0x010(sp)
    ld    t0,  0x020(sp)
    ld    t1,  0x028(sp)
    ld    t2,  0x030(sp)
    ld    s0,  0x038(sp)
    ld    s1,  0x040(sp)
    ld    a0,  0x048(sp)
    ld    a1,  0x050(sp)
    ld    a2,  0x058(sp)
    ld    a3,  0x060(sp)
    ld    a4,  0x068(sp)
    ld    a5,  0x070(sp)
    ld    a6,  0x078(sp)
    ld    a7,  0x080(sp)
    ld    s2,  0x088(sp)
    ld    s3,  0x090(sp)
    ld    s4,  0x098(sp)
    ld    s5,  0x0a0(sp)
    ld    s6,  0x0a8(sp)
    ld    s7,  0x0b0(sp)
    ld    s8,  0x0b8(sp)
    ld    s9,  0x0c0(sp)
    ld    s10, 0x0c8(sp)
    ld    s11, 0x0d0(sp)
    ld    t3,  0x0d8(sp)
    ld    t4,  0x0e0(sp)
    ld    t5,  0x0e8(sp)
    ld    t6,  0x0f0(sp)
    ld    sp,  0x008(sp)
    sret
    "#
);

unsafe extern "C" {
    fn rv64_trap_entry();
}

/// 在当前 hart 安装 4 字节对齐的 Direct 模式 `stvec` 陷阱入口（BSP 与 AP 共用）。
pub fn init() {
    let addr = rv64_trap_entry as *const () as usize as u64;
    assert_eq!(addr & 3, 0, "rv64_trap_entry must be 4-byte aligned for stvec Direct mode");
    unsafe {
        csr::write_stvec(addr);
        csr::write_sscratch(0);
    }
}

/// 触发一次 4 字节非压缩软件断点 (`ebreak`)，验证陷阱分发与精确指令越过恢复。
pub fn trigger_breakpoint() {
    unsafe {
        asm!(
            ".option push",
            ".option norvc",
            "ebreak",
            ".option pop",
            options(preserves_flags)
        );
    }
}

#[inline]
pub fn breakpoint_count() -> u64 {
    BREAKPOINT_COUNT.load(Ordering::Acquire)
}

#[inline]
pub fn demand_fault_count() -> u64 {
    DEMAND_FAULT_COUNT.load(Ordering::Acquire)
}

#[inline]
pub fn inc_demand_fault_count() {
    DEMAND_FAULT_COUNT.fetch_add(1, Ordering::AcqRel);
}

#[inline]
#[allow(dead_code)]
pub fn nm_trap_count() -> u64 {
    NM_TRAP_COUNT.load(Ordering::Acquire)
}

#[inline]
#[allow(dead_code)]
pub fn apic_spurious_count() -> u64 {
    0
}

fn exception_name(code: u64) -> &'static str {
    match code {
        EXC_INSN_MISALIGNED => "Instruction Address Misaligned",
        EXC_INSN_ACCESS_FAULT => "Instruction Access Fault",
        EXC_ILLEGAL_INSN => "Illegal Instruction / FPU Trap",
        EXC_BREAKPOINT => "Breakpoint (ebreak)",
        EXC_LOAD_MISALIGNED => "Load Address Misaligned",
        EXC_LOAD_ACCESS_FAULT => "Load Access Fault",
        EXC_STORE_MISALIGNED => "Store/AMO Address Misaligned",
        EXC_STORE_ACCESS_FAULT => "Store/AMO Access Fault",
        EXC_USER_ECALL => "Environment Call from U-mode",
        EXC_INSN_PAGE_FAULT => "Instruction Page Fault",
        EXC_LOAD_PAGE_FAULT => "Load Page Fault",
        EXC_STORE_PAGE_FAULT => "Store/AMO Page Fault",
        _ => "Unknown RISC-V Exception",
    }
}

/// Rust 顶层陷阱分发入口（由 `rv64_trap_entry` 调用）。
#[unsafe(no_mangle)]
extern "C" fn rv64_trap_dispatch(frame: &mut SyscallFrame) {
    let scause = frame.scause;
    let is_irq = (scause & SCAUSE_INTERRUPT_BIT) != 0;
    let code = scause & !SCAUSE_INTERRUPT_BIT;

    if is_irq {
        let cur = percpu::current();
        let prev_in_irq = cur.in_irq.swap(true, Ordering::AcqRel);
        match code {
            IRQ_SUPERVISOR_SOFTWARE => smp::handle_software_ipi(),
            IRQ_SUPERVISOR_TIMER => timer::on_timer_irq(),
            IRQ_SUPERVISOR_EXTERNAL => plic::handle_external_irq(),
            _ => {
                serial_println!(
                    "[TRAP] WARNING: Unhandled async interrupt code={} sepc={:#018x}",
                    code,
                    frame.sepc
                );
            }
        }
        percpu::current().in_irq.store(prev_in_irq, Ordering::Release);
    } else {
        match code {
            EXC_USER_ECALL => {
                if !frame.is_from_user() {
                    fatal_trap(frame, "Unexpected U-mode ecall from S-mode");
                }
                // 关键不变量：在进入 syscall_dispatch 前立即 sepc += 4，
                // 保证 fork() 父子进程均落于 ecall 下一指令，且 execve() 覆写新入口不被误加 4！
                frame.sepc = frame.sepc.wrapping_add(4);
                crate::arch::sti();
                crate::user::syscall::syscall_dispatch(frame);
                crate::arch::cli();
            }
            EXC_BREAKPOINT => {
                let count = BREAKPOINT_COUNT.fetch_add(1, Ordering::AcqRel) + 1;
                // 检测 2 字节压缩 c.ebreak vs 4 字节 ebreak，安全推进 sepc
                let step = if !frame.is_from_user() && VirtAddr::new(frame.sepc).is_canonical() {
                    let half = unsafe { core::ptr::read_volatile(frame.sepc as *const u16) };
                    if (half & 0b11) != 0b11 { 2 } else { 4 }
                } else {
                    4
                };
                frame.sepc = frame.sepc.wrapping_add(step);
                serial_println!(
                    "[TRAP] Breakpoint handled cleanly (count={}, sepc={:#018x}, sp={:#018x})",
                    count,
                    frame.sepc,
                    frame.sp
                );
            }
            EXC_INSN_PAGE_FAULT | EXC_LOAD_PAGE_FAULT | EXC_STORE_PAGE_FAULT => {
                handle_page_fault(frame, code);
            }
            EXC_ILLEGAL_INSN => {
                if frame.is_from_user() {
                    NM_TRAP_COUNT.fetch_add(1, Ordering::AcqRel);
                    let pid = crate::sched::current_tid_lockfree();
                    let name = exception_name(code);
                    serial_println!(
                        "[USER] Trapped Ring 3 FP/SIMD/Illegal exception [{}] (pid={}, scause={}, sepc={:#018x}, stval={:#018x}); terminating task (-4 SIGILL)",
                        name,
                        pid,
                        code,
                        frame.sepc,
                        frame.stval
                    );
                    crate::user::cap::try_record_user_fault(pid, frame.stval, frame.sepc, name);
                    crate::user::terminate_current_user_task(-4);
                }
                fatal_trap(frame, exception_name(code));
            }
            _ => {
                if frame.is_from_user() {
                    let pid = crate::sched::current_tid_lockfree();
                    let name = exception_name(code);
                    serial_println!(
                        "[USER] Trapped Ring 3 CPU exception [{}] (pid={}, scause={}, sepc={:#018x}, stval={:#018x}); terminating task (-11)",
                        name,
                        pid,
                        code,
                        frame.sepc,
                        frame.stval
                    );
                    crate::user::cap::try_record_user_fault(pid, frame.stval, frame.sepc, name);
                    crate::user::terminate_current_user_task(-11);
                }
                fatal_trap(frame, exception_name(code));
            }
        }
    }

    // 返回前统一关中断并校验/清洗用户态返回帧
    crate::arch::cli();
    if frame.is_from_user() {
        let proc_ptr = percpu::current_user_proc_ptr();
        if proc_ptr != 0 {
            let proc_ref = unsafe { &*(proc_ptr as *const crate::user::UserProcess) };
            if proc_ref.is_killed() {
                let exit_code = proc_ref.kill_exit_code();
                crate::user::terminate_current_user_task(exit_code);
            }
        }
        match sanitize_user_frame(frame.sepc, frame.sp, frame.sstatus) {
            Ok((sepc, sp, clean_sstatus)) => {
                frame.sepc = sepc;
                frame.sp = sp;
                frame.sstatus = clean_sstatus;
            }
            Err(reason) => {
                let pid = crate::sched::current_tid_lockfree();
                serial_println!(
                    "[TRAP][SECURITY] Blocked invalid Ring 3 sret frame (pid={}, scause={:#x}, sepc={:#018x}, sp={:#018x}, reason={}); terminating (-11)",
                    pid,
                    frame.scause,
                    frame.sepc,
                    frame.sp,
                    reason
                );
                crate::user::cap::record_sysret_blocked(pid, frame.sepc, reason);
                crate::user::terminate_current_user_task(-11);
            }
        }
    } else {
        // S-mode 返回：确保 sstatus.SIE = 0（由 sret 从 SPIE 原子恢复）
        frame.sstatus &= !SSTATUS_SIE;
    }
}

/// Sv39 缺页异常处理：
/// 1. 优先处理软件 `A`/`D` 位维护（`V=1` 且权限满足仅缺 `A` 或写缺 `D` 时原地置位并 `sfence.vma` 重试）；
/// 2. 合成与公共缺页处理器一致的错误码位（`P=bit0, W=bit1, U=bit2, I=bit4`），
///    复用 `sched::try_handle_current_user_pf`（含 CoW / 2M->4K 裂变 / 文件页按需加载）与内核按需调页。
fn handle_page_fault(frame: &SyscallFrame, code: u64) {
    let (depth, pf_guard) = PfDepthGuard::enter();
    let fault_va = frame.stval;
    let from_user = frame.is_from_user();
    let is_write = code == EXC_STORE_PAGE_FAULT;
    let is_exec = code == EXC_INSN_PAGE_FAULT;

    if depth > 1 {
        freeze_sibling_cpus_on_fatal();
        if depth == 2 {
            serial_println!(
                "[TRAP] FATAL RECURSIVE PAGE FAULT (depth={}): stval={:#018x} scause={} sepc={:#018x} sp={:#018x}",
                depth,
                fault_va,
                code,
                frame.sepc,
                frame.sp
            );
            crate::fb::write_emergency_panic_banner(
                "RECURSIVE PF",
                core::format_args!(
                    "Exception: Recursive Page Fault (depth={}) STVAL={:#018x}",
                    depth, fault_va
                ),
                core::format_args!("SEPC={:#018x} SP={:#018x}", frame.sepc, frame.sp),
            );
        }
        fatal_exception_halt();
    }

    // Step 1: 软件 A/D 位与跨核陈旧 TLB 快速路径（当页表锁短暂争用时在用户态路径有界重试）
    let mut ad_retries = 0u32;
    let present = loop {
        match mm::vmm::try_handle_sv39_ad_fault(
            VirtAddr::new(fault_va),
            frame.sepc,
            code,
            from_user,
            is_write,
            is_exec,
        ) {
            mm::vmm::AdFaultOutcome::Fixed => return,
            mm::vmm::AdFaultOutcome::NotAdFault { leaf_present } => break leaf_present,
            mm::vmm::AdFaultOutcome::LockContended if from_user && ad_retries < 1_000_000 => {
                ad_retries += 1;
                smp::poll_pending_tlb_shootdown();
                core::hint::spin_loop();
                continue;
            }
            mm::vmm::AdFaultOutcome::LockContended => break false,
        }
    };

    // 合成公共缺页错误码：bit0=P, bit1=W, bit2=U, bit4=I
    let err: u64 = (if present { 1 << 0 } else { 0 })
        | (if is_write { 1 << 1 } else { 0 })
        | (if from_user { 1 << 2 } else { 0 })
        | (if is_exec { 1 << 4 } else { 0 });

    if from_user {
        use crate::mm::address_space::UserPfOutcome;
        let mut retries = 0u32;
        loop {
            match crate::sched::try_handle_current_user_pf(fault_va, err) {
                Ok(UserPfOutcome::DemandPaged) => {
                    DEMAND_FAULT_COUNT.fetch_add(1, Ordering::AcqRel);
                    return;
                }
                Ok(UserPfOutcome::CowResolved) => {
                    return;
                }
                Ok(UserPfOutcome::NeedFilePageIn { page_va, is_write }) => {
                    if crate::sync::spinlock::irq_disable_depth() != 0 {
                        let pid = crate::sched::current_tid_lockfree();
                        serial_println!(
                            "[USER #PF] Refused sleepable file page-in with non-zero irq_disable_depth (pid={}, stval={:#018x})",
                            pid,
                            fault_va
                        );
                        drop(pf_guard);
                        crate::user::terminate_current_user_task(-11);
                    }
                    drop(pf_guard);
                    crate::arch::sti();
                    let res = crate::sched::handle_current_user_file_pf(page_va, is_write);
                    crate::arch::cli();
                    match res {
                        Ok(()) => {
                            DEMAND_FAULT_COUNT.fetch_add(1, Ordering::AcqRel);
                            return;
                        }
                        Err(crate::mm::address_space::FilePfError::QuotaExceeded(reason)) => {
                            let pid = crate::sched::current_tid_lockfree();
                            serial_println!(
                                "[USER #PF] Trapped MEM_QUOTA breach on file mmap (pid={}, stval={:#018x}, sepc={:#018x}, reason={}); terminating with -12 (ENOMEM)",
                                pid,
                                fault_va,
                                frame.sepc,
                                reason
                            );
                            crate::user::cap::try_record_quota_fault(
                                pid,
                                fault_va,
                                frame.sepc,
                                reason,
                            );
                            crate::user::terminate_current_user_task(-12);
                        }
                        Err(crate::mm::address_space::FilePfError::Denied(reason)) => {
                            let pid = crate::sched::current_tid_lockfree();
                            serial_println!(
                                "[USER #PF] Trapped file mmap fault (pid={}, stval={:#018x}, sepc={:#018x}, reason={}); terminating with -11 (SIGSEGV)",
                                pid,
                                fault_va,
                                frame.sepc,
                                reason
                            );
                            crate::user::cap::try_record_user_fault(
                                pid,
                                fault_va,
                                frame.sepc,
                                reason,
                            );
                            crate::user::terminate_current_user_task(-11);
                        }
                    }
                }
                Ok(UserPfOutcome::Retry) if retries < 5_000_000 => {
                    retries += 1;
                    crate::fs::page_cache::try_drain_deferred_mmap_unpins_nonblocking();
                    mm::address_space::SandboxMemAccount::try_drain_deferred_vm_refunds_nonblocking();
                    mm::buddy::try_drain_deferred_ref_releases_nonblocking();
                    smp::poll_pending_tlb_shootdown();
                    core::hint::spin_loop();
                    continue;
                }
                Ok(UserPfOutcome::QuotaExceeded(reason)) => {
                    let pid = crate::sched::current_tid_lockfree();
                    serial_println!(
                        "[USER #PF] Trapped MEM_QUOTA breach (pid={}, stval={:#018x}, err={:#x}, sepc={:#018x}, reason={}); terminating runaway sandbox with -12 (ENOMEM)",
                        pid,
                        fault_va,
                        err,
                        frame.sepc,
                        reason
                    );
                    crate::user::cap::try_record_quota_fault(pid, fault_va, frame.sepc, reason);
                    drop(pf_guard);
                    crate::user::terminate_current_user_task(-12);
                }
                outcome => {
                    let reason = match outcome {
                        Ok(UserPfOutcome::Denied(r)) | Err(r) => r,
                        Ok(UserPfOutcome::Retry) => "lock contention timeout during user #PF",
                        _ => "illegal user page fault",
                    };
                    let pid = crate::sched::current_tid_lockfree();
                    serial_println!(
                        "[USER #PF] Trapped illegal Ring 3 fault (pid={}, stval={:#018x}, err={:#x}, sepc={:#018x}, reason={}); terminating with -11 (SIGSEGV)",
                        pid,
                        fault_va,
                        err,
                        frame.sepc,
                        reason
                    );
                    crate::user::cap::try_record_user_fault(pid, fault_va, frame.sepc, reason);
                    drop(pf_guard);
                    crate::user::terminate_current_user_task(-11);
                }
            }
        }
    }

    // S-mode 内核态按需调页
    match mm::try_handle_demand_page_fault(fault_va, err) {
        Ok(true) => {
            DEMAND_FAULT_COUNT.fetch_add(1, Ordering::AcqRel);
        }
        Ok(false) => {
            dump_pf_and_halt(frame, err, "not eligible for demand paging");
        }
        Err(reason) => {
            dump_pf_and_halt(frame, err, reason);
        }
    }
}

fn dump_pf_and_halt(frame: &SyscallFrame, err: u64, reason: &str) -> ! {
    freeze_sibling_cpus_on_fatal();
    serial_println!("============================================================");
    serial_println!("[TRAP] FATAL SV39 PAGE FAULT ({})", reason);
    serial_println!(
        "  STVAL={:#018x}  SCAUSE={}  ERR={:#06x}",
        frame.stval,
        frame.scause,
        err
    );
    serial_println!(
        "  SEPC={:#018x}   SP={:#018x}   SSTATUS={:#018x}",
        frame.sepc,
        frame.sp,
        frame.sstatus
    );
    let pcpu = percpu::current();
    serial_println!(
        "  CPU={} TID={} KRSP0={:#018x} RA={:#018x} S0={:#018x} T0={:#018x} T1={:#018x}",
        pcpu.cpu_id,
        pcpu.current_tid.load(Ordering::Relaxed),
        pcpu.kernel_rsp0,
        frame.ra,
        frame.s0,
        frame.t0,
        frame.t1
    );
    if let Some(walk) = mm::vmm::try_walk_va(VirtAddr::new(frame.stval)) {
        serial_println!(
            "  Page Walk: mapped={} size={:?} phys={:?} flags=[{}]",
            walk.mapped,
            walk.page_size,
            walk.phys_addr,
            walk.display_flags()
        );
    }
    serial_println!("============================================================");
    crate::fb::write_emergency_panic_banner(
        "KERNEL #PF",
        core::format_args!(
            "Sv39 Page Fault ({}) STVAL={:#018x} SCAUSE={}",
            reason, frame.stval, frame.scause
        ),
        core::format_args!("SEPC={:#018x} SP={:#018x}", frame.sepc, frame.sp),
    );
    fatal_exception_halt();
}

fn fatal_trap(frame: &SyscallFrame, name: &str) -> ! {
    freeze_sibling_cpus_on_fatal();
    serial_println!(
        "[TRAP] FATAL RV64 EXCEPTION [{}] (scause={:#x}): stval={:#018x} sepc={:#018x} sp={:#018x} sstatus={:#018x}",
        name,
        frame.scause,
        frame.stval,
        frame.sepc,
        frame.sp,
        frame.sstatus
    );
    crate::fb::write_emergency_panic_banner(
        "CPU EXCEPTION",
        core::format_args!(
            "Exception: {} (scause={:#x}) STVAL={:#018x}",
            name, frame.scause, frame.stval
        ),
        core::format_args!("SEPC={:#018x} SP={:#018x}", frame.sepc, frame.sp),
    );
    fatal_exception_halt();
}

#[inline]
fn freeze_sibling_cpus_on_fatal() {
    crate::arch::cli();
    if FATAL_SIBLINGS_HALTED
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_ok()
        && smp::online_cpu_count() > 1
    {
        smp::send_ipi_all_excluding_self(VEC_IPI_HALT);
    }
}

fn fatal_exception_halt() -> ! {
    freeze_sibling_cpus_on_fatal();
    #[cfg(feature = "qemu-test")]
    {
        crate::qemu_exit(0x11);
    }
    #[cfg(not(feature = "qemu-test"))]
    {
        crate::hlt_loop();
    }
}
