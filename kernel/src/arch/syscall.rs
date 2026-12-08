//! x86_64 `SYSCALL` / `SYSRET` 硬件入口、每 CPU `swapgs` 内核栈暂存区与 Ring 3 返回原语。
//!
//! 关键安全与架构设计：
//! - 启用 `IA32_EFER.SCE`，严格匹配 M1 `SYSRET` 序 GDT 布局配置 `IA32_STAR`：
//!   `SYSCALL` 加载 `CS = 0x08` / `SS = 0x10`，`SYSRETQ` 加载 `CS = 0x20 | 3` / `SS = 0x18 | 3`；
//! - 维护严格全系统 `GS_BASE` 不变式：
//!   - Ring 0 内核态始终满足 `GS_BASE == &PER_CPU`、`KERNEL_GS_BASE == user_gs`；
//!   - Ring 3 用户态始终满足 `GS_BASE == user_gs`、`KERNEL_GS_BASE == &PER_CPU`；
//!   - `SYSCALL` 入口、`SYSRET`/`iretq` 出口与 IDT Ring 3 陷阱入口/出口对称执行 `swapgs`；
//! - `naked_asm!` `syscall_entry` 在受保护内核栈上保存完整 128 字节 [`SyscallFrame`]（含用户 `rip`/`rflags`/`rsp`
//!   与全部通用寄存器），支撑无损 `fork()` 状态克隆；
//! - 执行 **CVE-2012-0217 `SYSRET` 规范返回地址与 `RFLAGS` 安全校验**：
//!   在 `sysretq` 前强制核验用户返回 `rcx < 0x0000_8000_0000_0000` 且 `r11` 满足 `IF=1 && IOPL=0`，
//!   否则转入安全降级路径（审计拦截或清洗后经 `iretq` 返回）。

use core::arch::naked_asm;
use core::mem::offset_of;
use core::ptr::addr_of;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::arch::{cpu, gdt};
use crate::mm::addr::USER_LIMIT;
use crate::serial_println;

/// Ring 3 用户态允许保留的 `RFLAGS` 位白名单掩码：
/// `CF(0) | PF(2) | AF(4) | ZF(6) | SF(7) | DF(10) | OF(11) | ID(21)`。
/// 所有特权/调试/保留位（`TF(8)`、`IOPL(12..13)`、`NT(14)`、`RF(16)`、`VM(17)`、`AC(18)`、
/// `VIF(19)`、`VIP(20)` 与 `[63:22]`）均被严格清零。
pub const USER_RFLAGS_ALLOW_MASK: u64 =
    (1 << 0) | (1 << 2) | (1 << 4) | (1 << 6) | (1 << 7) | (1 << 10) | (1 << 11) | (1 << 21);

/// Ring 3 返回帧强制置位的 `RFLAGS` 必选位：架构保留位 1 (`0x0002`) + 中断使能 `IF` (`0x0200`)。
pub const USER_RFLAGS_FORCE_MASK: u64 = (1 << 1) | (1 << 9);

/// 统一用户态返回帧校验与清洗原语（覆盖 `sysretq`、`fork()`/ELF `iretq` 与全部 Ring 3 IDT 返回路径）：
/// - 强制要求规范低半用户 `RIP < USER_LIMIT` 且规范低半用户 `RSP < USER_LIMIT`；
/// - 严格通过显式白名单掩码 [`USER_RFLAGS_ALLOW_MASK`] 清洗 `RFLAGS` 并强制置位 `bit1 | IF`。
#[inline]
pub fn sanitize_user_frame(
    rip: u64,
    rsp: u64,
    rflags: u64,
) -> Result<(u64, u64, u64), &'static str> {
    if rip >= USER_LIMIT {
        return Err("CVE-2012-0217 non-canonical or kernel-half user RIP");
    }
    if rsp >= USER_LIMIT {
        return Err("non-canonical or kernel-half user RSP");
    }
    let clean_rflags = (rflags & USER_RFLAGS_ALLOW_MASK) | USER_RFLAGS_FORCE_MASK;
    Ok((rip, rsp, clean_rflags))
}

/// 供 `Task` TCB 内联持有的用户态初始入口帧类型别名（消除 128B 堆闭包泄露）。
pub type UserEntryFrame = SyscallFrame;

/// `IA32_EFER` MSR（bit 0 = `SCE` 系统调用扩展使能）。
const IA32_EFER_MSR: u32 = 0xC000_0080;
const EFER_SCE: u64 = 1 << 0;

/// `IA32_STAR` / `IA32_LSTAR` / `IA32_FMASK` MSR 地址。
const IA32_STAR_MSR: u32 = 0xC000_0081;
const IA32_LSTAR_MSR: u32 = 0xC000_0082;
const IA32_FMASK_MSR: u32 = 0xC000_0084;

/// `IA32_GS_BASE` / `IA32_KERNEL_GS_BASE` MSR 地址。
const IA32_GS_BASE_MSR: u32 = 0xC000_0101;
const IA32_KERNEL_GS_BASE_MSR: u32 = 0xC000_0102;

/// `IA32_FMASK`：`SYSCALL` 进入内核时由硬件原子清零 `TF | IF | DF | NT | AC`。
const SYSCALL_FMASK: u64 = (1 << 8) | (1 << 9) | (1 << 10) | (1 << 14) | (1 << 18);

/// 每 CPU `swapgs` 暂存结构（单核 BSP 实例，M5 SMP 可扩展为每核数组）。
#[repr(C, align(64))]
pub struct PerCpuScratch {
    /// 偏移 `0x00`：当前活跃任务的受保护内核栈顶（与 `TSS.RSP0` 同步更新）。
    pub kernel_rsp0: u64,
    /// 偏移 `0x08`：`SYSCALL` 入口暂存用户态 `RSP` 的临时槽位。
    pub user_rsp_tmp: u64,
}

const _: () = {
    assert!(offset_of!(PerCpuScratch, kernel_rsp0) == 0x00);
    assert!(offset_of!(PerCpuScratch, user_rsp_tmp) == 0x08);
};

static mut PER_CPU: PerCpuScratch = PerCpuScratch {
    kernel_rsp0: 0,
    user_rsp_tmp: 0,
};

static SYSCALL_READY: AtomicBool = AtomicBool::new(false);

/// 完整 128 字节（16 字节对齐）`SYSCALL` 保存帧，支持 `fork()` 精确克隆全部用户态寄存器。
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct SyscallFrame {
    pub r15: u64,      // 0x00
    pub r14: u64,      // 0x08
    pub r13: u64,      // 0x10
    pub r12: u64,      // 0x18
    pub rbp: u64,      // 0x20
    pub rbx: u64,      // 0x28
    pub r11: u64,      // 0x30: 用户 RFLAGS（由 SYSCALL 保存至 r11）
    pub r10: u64,      // 0x38: arg4
    pub r9: u64,       // 0x40: arg6
    pub r8: u64,       // 0x48: arg5
    pub rax: u64,      // 0x50: 系统调用号 / 返回值
    pub rcx: u64,      // 0x58: 用户 RIP（由 SYSCALL 保存至 rcx）
    pub rdx: u64,      // 0x60: arg3
    pub rsi: u64,      // 0x68: arg2
    pub rdi: u64,      // 0x70: arg1
    pub user_rsp: u64, // 0x78: 用户 RSP
}

const _: () = {
    assert!(core::mem::size_of::<SyscallFrame>() == 128);
    assert!(offset_of!(SyscallFrame, r15) == 0x00);
    assert!(offset_of!(SyscallFrame, r14) == 0x08);
    assert!(offset_of!(SyscallFrame, r13) == 0x10);
    assert!(offset_of!(SyscallFrame, r12) == 0x18);
    assert!(offset_of!(SyscallFrame, rbp) == 0x20);
    assert!(offset_of!(SyscallFrame, rbx) == 0x28);
    assert!(offset_of!(SyscallFrame, r11) == 0x30);
    assert!(offset_of!(SyscallFrame, r10) == 0x38);
    assert!(offset_of!(SyscallFrame, r9) == 0x40);
    assert!(offset_of!(SyscallFrame, r8) == 0x48);
    assert!(offset_of!(SyscallFrame, rax) == 0x50);
    assert!(offset_of!(SyscallFrame, rcx) == 0x58);
    assert!(offset_of!(SyscallFrame, rdx) == 0x60);
    assert!(offset_of!(SyscallFrame, rsi) == 0x68);
    assert!(offset_of!(SyscallFrame, rdi) == 0x70);
    assert!(offset_of!(SyscallFrame, user_rsp) == 0x78);
};

/// 初始化 `SYSCALL` / `SYSRET` MSR 与每 CPU `GS_BASE` / `KERNEL_GS_BASE` 状态。
pub fn init() {
    // 匹配 M1 GDT 布局：
    // STAR[47:32] = 0x0008 -> SYSCALL: CS=0x08, SS=0x10
    // STAR[63:48] = 0x0010 -> SYSRETQ: CS=(0x10+16)|3 = 0x23 (USER_CS), SS=(0x10+8)|3 = 0x1B (USER_DS)
    let star: u64 = ((0x0010u64) << 48) | ((gdt::KERNEL_CS as u64) << 32);
    let lstar: u64 = syscall_entry as *const () as usize as u64;
    let per_cpu_addr = addr_of!(PER_CPU) as u64;

    unsafe {
        let mut efer = cpu::rdmsr(IA32_EFER_MSR);
        efer |= EFER_SCE;
        cpu::wrmsr(IA32_EFER_MSR, efer);

        cpu::wrmsr(IA32_STAR_MSR, star);
        cpu::wrmsr(IA32_LSTAR_MSR, lstar);
        cpu::wrmsr(IA32_FMASK_MSR, SYSCALL_FMASK);

        // Ring 0 初始不变式：GS_BASE = &PER_CPU，KERNEL_GS_BASE = 0 (用户态 GS)
        cpu::wrmsr(IA32_GS_BASE_MSR, per_cpu_addr);
        cpu::wrmsr(IA32_KERNEL_GS_BASE_MSR, 0);
    }

    SYSCALL_READY.store(true, Ordering::Release);
}

/// 查询 `SYSCALL/SYSRET` 硬件入口是否已初始化完成。
#[inline]
#[allow(dead_code)]
pub fn is_ready() -> bool {
    SYSCALL_READY.load(Ordering::Acquire)
}

/// 同步更新每 CPU `SYSCALL` 内核栈顶（与 `gdt::set_kernel_stack` 同步在每次任务切换时调用）。
///
/// # Safety
/// 调用方必须保证 `stack_top` 为 16 字节对齐的合法已映射内核栈顶，且当前处于关中断临界区。
#[inline]
pub unsafe fn set_kernel_stack(stack_top: u64) {
    debug_assert!(stack_top.is_multiple_of(16));
    unsafe {
        core::ptr::addr_of_mut!(PER_CPU.kernel_rsp0).write_volatile(stack_top);
    }
}

/// 裸汇编 `SYSCALL` 硬件入口（由 `IA32_LSTAR` 指向）。
///
/// 进入时 `IF=0`（由 `IA32_FMASK` 保证）、`rcx=user_rip`、`r11=user_rflags`、`rsp=user_rsp`。
/// 退出前强制执行 CVE-2012-0217 规范地址与 `RFLAGS` (`IF=1, IOPL=0`) 核验。
#[unsafe(naked)]
#[unsafe(no_mangle)]
extern "C" fn syscall_entry() {
    naked_asm!(
        // 1. 切换至内核 GS_BASE (&PER_CPU) 并保存用户 RSP，加载当前任务的受保护内核栈顶
        "swapgs",
        "mov gs:[0x08], rsp",
        "mov rsp, gs:[0x00]",

        // 2. 压入完整 128 字节 SyscallFrame（保持 16 字节栈对齐）
        "push qword ptr gs:[0x08]",
        "push rdi",
        "push rsi",
        "push rdx",
        "push rcx",
        "push rax",
        "push r8",
        "push r9",
        "push r10",
        "push r11",
        "push rbx",
        "push rbp",
        "push r12",
        "push r13",
        "push r14",
        "push r15",

        // 3. 开启中断并按 System V AMD64 ABI 调用 Rust 系统调用分发器
        "mov rdi, rsp",
        "cld",
        "sti",
        "call {dispatch}",
        "cli",

        // 4. 在受信任内核栈上、执行 swapgs / sysretq 之前统一经 `sanitize_user_frame` 校验 RIP/RSP/RFLAGS；
        //    非法返回地址或非法用户 RSP 将直接安全终止违规 Ring 3 任务，绝不在 CPL0 故障或破坏 GS_BASE。
        "mov rdi, rsp",
        "call {validate_ret}",

        // 5. 安全返回路径：恢复寄存器与已校验的用户 RSP，swapgs 后 sysretq 返回 Ring 3
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbp",
        "pop rbx",
        "pop r11",
        "pop r10",
        "pop r9",
        "pop r8",
        "pop rax",
        "pop rcx",
        "pop rdx",
        "pop rsi",
        "pop rdi",
        "pop rsp",
        "swapgs",
        "sysretq",
        dispatch = sym crate::user::syscall::syscall_dispatch,
        validate_ret = sym syscall_validate_return,
    );
}

/// `SYSCALL` 返回前的统一校验与清洗钩子（运行于受信任内核栈、`IF=0`、执行 `swapgs` 之前）。
extern "C" fn syscall_validate_return(frame: &mut SyscallFrame) {
    match sanitize_user_frame(frame.rcx, frame.user_rsp, frame.r11) {
        Ok((rip, rsp, clean_rflags)) => {
            if frame.r11 != clean_rflags {
                let pid = crate::sched::current_tid_lockfree();
                crate::user::cap::record_sysret_blocked(
                    pid,
                    rip,
                    "sanitized user RFLAGS on syscall return",
                );
            }
            frame.rcx = rip;
            frame.user_rsp = rsp;
            frame.r11 = clean_rflags;
        }
        Err(reason) => {
            let pid = crate::sched::current_tid_lockfree();
            serial_println!(
                "[SYSCALL][SECURITY] Blocked invalid user return (pid={}, rip={:#018x}, rsp={:#018x}, reason={}); terminating (-11)",
                pid,
                frame.rcx,
                frame.user_rsp,
                reason
            );
            crate::user::cap::record_sysret_blocked(pid, frame.rcx, reason);
            crate::user::terminate_current_user_task(-11);
        }
    }
}

/// 通过 `iretq` 将控制权从 Ring 0 安全移交至 Ring 3（用于 ELF 首次进入与 `fork()` 子进程恢复）。
///
/// 严格在受信任内核栈、执行 `swapgs` 与 `iretq` 之前经 [`sanitize_user_frame`] 校验与清洗：
/// 若用户返回 `RIP`/`RSP` 非法，则记录安全审计并仅终止当前违规 Ring 3 任务，绝不于 CPL0 触发故障。
///
/// # Safety
/// 调用前当前任务的 `CR3`、`TSS.RSP0` 与 `PER_CPU.kernel_rsp0` 必须已配置完毕。
pub unsafe fn return_to_usermode_iretq(frame: &SyscallFrame) -> ! {
    match sanitize_user_frame(frame.rcx, frame.user_rsp, frame.r11) {
        Ok((rip, rsp, clean_rflags)) => {
            if frame.r11 != clean_rflags {
                let pid = crate::sched::current_tid_lockfree();
                crate::user::cap::record_sysret_blocked(
                    pid,
                    rip,
                    "sanitized user RFLAGS on iretq return",
                );
            }
            let mut clean_frame = *frame;
            clean_frame.rcx = rip;
            clean_frame.user_rsp = rsp;
            clean_frame.r11 = clean_rflags;
            unsafe { return_to_usermode_iretq_raw(&clean_frame as *const SyscallFrame) }
        }
        Err(reason) => {
            let pid = crate::sched::current_tid_lockfree();
            serial_println!(
                "[IRETQ][SECURITY] Blocked invalid user return (pid={}, rip={:#018x}, rsp={:#018x}, reason={}); terminating (-11)",
                pid,
                frame.rcx,
                frame.user_rsp,
                reason
            );
            crate::user::cap::record_sysret_blocked(pid, frame.rcx, reason);
            crate::user::terminate_current_user_task(-11);
        }
    }
}

/// 裸汇编 `iretq` 进入 Ring 3（仅由已完成 [`sanitize_user_frame`] 校验清洗的 [`return_to_usermode_iretq`] 调用）。
#[unsafe(naked)]
#[unsafe(no_mangle)]
unsafe extern "C" fn return_to_usermode_iretq_raw(frame: *const SyscallFrame) -> ! {
    naked_asm!(
        "cli",
        // 在当前栈下方构造 5-qword iretq 帧（绝不覆盖 rdi 指向的高地址 frame）
        "sub rsp, 40",
        // [rsp + 0x20] = SS (USER_DS = 0x1B)
        "mov qword ptr [rsp + 0x20], {user_ds}",
        // [rsp + 0x18] = RSP (已校验的 frame.user_rsp)
        "mov rax, [rdi + 0x78]",
        "mov [rsp + 0x18], rax",
        // [rsp + 0x10] = RFLAGS (已按白名单清洗的 frame.r11)
        "mov rax, [rdi + 0x30]",
        "mov [rsp + 0x10], rax",
        // [rsp + 0x08] = CS (USER_CS = 0x23)
        "mov qword ptr [rsp + 0x08], {user_cs}",
        // [rsp + 0x00] = RIP (已校验的 frame.rcx)
        "mov rax, [rdi + 0x58]",
        "mov [rsp + 0x00], rax",

        // 完整恢复全部 15 个通用寄存器（rdi 最后加载）
        "mov r15, [rdi + 0x00]",
        "mov r14, [rdi + 0x08]",
        "mov r13, [rdi + 0x10]",
        "mov r12, [rdi + 0x18]",
        "mov rbp, [rdi + 0x20]",
        "mov rbx, [rdi + 0x28]",
        "mov r11, [rdi + 0x30]",
        "mov r10, [rdi + 0x38]",
        "mov r9,  [rdi + 0x40]",
        "mov r8,  [rdi + 0x48]",
        "mov rax, [rdi + 0x50]",
        "mov rcx, [rdi + 0x58]",
        "mov rdx, [rdi + 0x60]",
        "mov rsi, [rdi + 0x68]",
        "mov rdi, [rdi + 0x70]",

        // 切回用户 GS_BASE 并原子 iretq 进入 Ring 3
        "swapgs",
        "iretq",
        user_ds = const gdt::USER_DS as u64,
        user_cs = const gdt::USER_CS as u64,
    );
}
