//! 裸汇编 x86_64 上下文切换原语（`switch_context` 与首次任务启动 `enter_first_task`）。
//!
//! 严格遵循 System V AMD64 ABI（callee-saved 寄存器：`rbx, rbp, r12..r15` + `rsp` + `rip`）：
//! - 调用前由调度器持有 `SCHED` 锁且本地中断关闭（`IF == 0`、`IRQ_DISABLE_DEPTH == 1`）；
//! - 切入任务（无论是从历史 `switch_context` 返回，还是新任务进入 `task_entry_trampoline`）
//!   负责按 Linux `finish_task_switch` 协议恢复本任务的中断状态并释放 `SCHED` 锁；
//! - `x86_64-unknown-none` 内核与全部 Ring 3 用户程序均禁用 MMX/SSE/AVX/x87 指令，
//!   且 `arch::cpu::init()` 永久强制启用硬件 FP/SIMD 陷阱策略（`CR0.TS=1, CR0.EM=1, CR0.MP=1, CR4.OSFXSR=0, CR4.OSXMMEXCPT=0`），
//!   内核全程不执行 `clts`，故任何尝试执行 x87/SSE/SIMD 的 Ring 3 任务均确定性触发异常并被安全终止（`-4 SIGILL`），
//!   无需在上下文切换中保存/恢复 FPU/XMM 寄存器，亦杜绝跨进程浮点状态泄露。

use core::arch::naked_asm;

use crate::sched::task::CpuContext;

/// 将当前执行上下文保存至 `prev`，并原子切换至 `next` 所指任务的栈与指令流。
///
/// # Safety
/// - `prev` 与 `next` 必须是有效且生命周期覆盖整个切换过程的 `CpuContext` 指针；
/// - 必须在关中断且持有调度器锁的状态下调用。
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn switch_context(prev: *mut CpuContext, next: *const CpuContext) {
    naked_asm!(
        // 1. 保存当前任务 callee-saved 寄存器至 prev (rdi)
        "mov [rdi + 0x00], rbx",
        "mov [rdi + 0x08], rbp",
        "mov [rdi + 0x10], r12",
        "mov [rdi + 0x18], r13",
        "mov [rdi + 0x20], r14",
        "mov [rdi + 0x28], r15",
        // 保存返回地址 (call 压入的 [rsp]) 及弹出返回地址后的 16 字节对齐栈指针
        "mov rax, [rsp]",
        "mov [rdi + 0x38], rax",
        "lea rax, [rsp + 8]",
        "mov [rdi + 0x30], rax",

        // 2. 恢复目标任务 callee-saved 寄存器与栈指针自 next (rsi)
        "mov rbx, [rsi + 0x00]",
        "mov rbp, [rsi + 0x08]",
        "mov r12, [rsi + 0x10]",
        "mov r13, [rsi + 0x18]",
        "mov r14, [rsi + 0x20]",
        "mov r15, [rsi + 0x28]",
        "mov rsp, [rsi + 0x30]",
        // 跳转至目标任务的恢复点或新任务 trampoline
        "jmp qword ptr [rsi + 0x38]",
    );
}

/// 单向加载首个任务的硬件上下文（从引导栈永久切入多任务受保护内核栈，永不返回）。
///
/// # Safety
/// - `next` 必须指向已正确初始化的 `CpuContext`（`rsp % 16 == 8`，`rip` 指向 `task_entry_trampoline`）；
/// - 调用前必须已通过 `SCHED.lock_raw()` 关中断并持锁，以便目标任务在 `finish_task_switch` 中对称解锁。
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn enter_first_task(next: *const CpuContext) -> ! {
    naked_asm!(
        "mov rbx, [rdi + 0x00]",
        "mov rbp, [rdi + 0x08]",
        "mov r12, [rdi + 0x10]",
        "mov r13, [rdi + 0x18]",
        "mov r14, [rdi + 0x20]",
        "mov r15, [rdi + 0x28]",
        "mov rsp, [rdi + 0x30]",
        "jmp qword ptr [rdi + 0x38]",
    );
}
