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
use core::sync::atomic::{AtomicBool, Ordering};

use crate::arch::{cpu, gdt, percpu};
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

/// `IA32_FMASK`：`SYSCALL` 进入内核时由硬件原子清零 `TF | IF | DF | NT | AC`。
const SYSCALL_FMASK: u64 = (1 << 8) | (1 << 9) | (1 << 10) | (1 << 14) | (1 << 18);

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

impl SyscallFrame {
    /// 构造用于原生 `VexelNative` ELF 首次入口或 `execve` 替换的干净用户态入口帧（`rdi=argc, rsi=argv, rdx=envp`）。
    #[inline]
    pub fn new_user_entry(ip: u64, sp: u64, argc: u64, argv_ptr: u64, envp_ptr: u64) -> Self {
        Self {
            rcx: ip,
            user_rsp: sp,
            r11: 0x0202, // IF=1, reserved bit1=1, IOPL=0
            rdi: argc,
            rsi: argv_ptr,
            rdx: envp_ptr,
            ..Self::default()
        }
    }

    /// 构造用于 `AbiPersonality::Linux` ELF 首次入口或 `execve` 替换的干净用户态入口帧：
    /// 严格遵循 Linux x86_64 ABI，全部通用寄存器清零（尤其 `rdx = 0` 防止 musl/glibc 把 `rdx` 当作 `rtld_fini` 函数指针）。
    #[inline]
    pub fn new_linux_user_entry(ip: u64, sp: u64) -> Self {
        Self {
            rcx: ip,
            user_rsp: sp,
            r11: 0x0202,
            ..Self::default()
        }
    }

    /// 按 `AbiPersonality` 分流构造用户态入口帧。
    #[inline]
    pub fn new_user_entry_for_personality(
        personality: crate::user::AbiPersonality,
        ip: u64,
        sp: u64,
        argc: u64,
        argv_ptr: u64,
        envp_ptr: u64,
    ) -> Self {
        match personality {
            crate::user::AbiPersonality::VexelNative => {
                Self::new_user_entry(ip, sp, argc, argv_ptr, envp_ptr)
            }
            crate::user::AbiPersonality::Linux => Self::new_linux_user_entry(ip, sp),
        }
    }

    /// 返回系统调用号。
    #[inline]
    pub const fn nr(&self) -> u64 {
        self.rax
    }

    /// 返回第 1 个系统调用参数。
    #[inline]
    pub const fn arg1(&self) -> u64 {
        self.rdi
    }

    /// 返回第 2 个系统调用参数。
    #[inline]
    pub const fn arg2(&self) -> u64 {
        self.rsi
    }

    /// 返回第 3 个系统调用参数。
    #[inline]
    pub const fn arg3(&self) -> u64 {
        self.rdx
    }

    /// 返回第 4 个系统调用参数。
    #[inline]
    pub const fn arg4(&self) -> u64 {
        self.r10
    }

    /// 返回第 5 个系统调用参数。
    #[inline]
    pub const fn arg5(&self) -> u64 {
        self.r8
    }

    /// 返回第 6 个系统调用参数。
    #[inline]
    pub const fn arg6(&self) -> u64 {
        self.r9
    }

    /// 写入系统调用返回值。
    #[inline]
    pub fn set_ret(&mut self, ret: i64) {
        self.rax = ret as u64;
    }

    /// 返回用户态返回指令指针。
    #[inline]
    #[allow(dead_code)]
    pub const fn ip(&self) -> u64 {
        self.rcx
    }

    /// 设置用户态返回指令指针。
    #[inline]
    #[allow(dead_code)]
    pub fn set_ip(&mut self, ip: u64) {
        self.rcx = ip;
    }

    /// 返回用户态栈指针。
    #[inline]
    #[allow(dead_code)]
    pub const fn sp(&self) -> u64 {
        self.user_rsp
    }

    /// 设置用户态栈指针。
    #[inline]
    #[allow(dead_code)]
    pub fn set_sp(&mut self, sp: u64) {
        self.user_rsp = sp;
    }
}

/// 为当前 CPU 编程 `EFER.SCE`、`IA32_STAR`、`IA32_LSTAR`、`IA32_FMASK` 并保持 `PerCpu` `GS_BASE` 不变式。
fn program_syscall_msrs(cpu_id: usize) {
    // 匹配 M1/M10a GDT 布局：
    // STAR[47:32] = 0x0008 -> SYSCALL: CS=0x08, SS=0x10
    // STAR[63:48] = 0x0010 -> SYSRETQ: CS=(0x10+16)|3 = 0x23 (USER_CS), SS=(0x10+8)|3 = 0x1B (USER_DS)
    let star: u64 = ((0x0010u64) << 48) | ((gdt::KERNEL_CS as u64) << 32);
    let lstar: u64 = syscall_entry as *const () as usize as u64;
    let per_cpu_addr = percpu::percpu_addr(cpu_id);

    unsafe {
        let mut efer = cpu::rdmsr(IA32_EFER_MSR);
        efer |= EFER_SCE;
        cpu::wrmsr(IA32_EFER_MSR, efer);

        cpu::wrmsr(IA32_STAR_MSR, star);
        cpu::wrmsr(IA32_LSTAR_MSR, lstar);
        cpu::wrmsr(IA32_FMASK_MSR, SYSCALL_FMASK);

        // Ring 0 初始不变式：GS_BASE = &PER_CPU[cpu_id]，KERNEL_GS_BASE = 0 (用户态 GS)
        cpu::wrmsr(percpu::IA32_GS_BASE_MSR, per_cpu_addr);
        cpu::wrmsr(percpu::IA32_KERNEL_GS_BASE_MSR, 0);
    }
}

/// 初始化 BSP (`cpu_id = 0`) 的 `SYSCALL` / `SYSRET` MSR（与 `arch::percpu` 共享 `PerCpu` 布局）。
pub fn init_bsp() {
    assert!(
        percpu::is_ready(),
        "syscall::init_bsp must run after percpu::init_bsp"
    );
    program_syscall_msrs(0);
    SYSCALL_READY.store(true, Ordering::Release);
}

/// 初始化 AP (`cpu_id > 0`) 的 `SYSCALL` / `SYSRET` MSR（与 `arch::percpu` 共享 `PerCpu` 布局）。
pub fn init_ap(cpu_id: usize) {
    assert!(
        cpu_id > 0 && cpu_id < percpu::MAX_CPUS,
        "syscall::init_ap: invalid cpu_id"
    );
    program_syscall_msrs(cpu_id);
}

/// 兼容入口：等价于 [`init_bsp`]。
#[allow(dead_code)]
pub fn init() {
    init_bsp();
}

/// 查询 `SYSCALL/SYSRET` 硬件入口是否已初始化完成。
#[inline]
#[allow(dead_code)]
pub fn is_ready() -> bool {
    SYSCALL_READY.load(Ordering::Acquire)
}

/// 同步更新当前 CPU 的 `SYSCALL` 内核栈顶（与 `gdt::set_kernel_rsp0` 同步在每次任务切换时调用）。
///
/// # Safety
/// 调用方必须保证 `stack_top` 为 16 字节对齐的合法已映射内核栈顶，且当前处于关中断临界区。
#[inline]
pub unsafe fn set_kernel_stack(stack_top: u64) {
    unsafe {
        percpu::set_kernel_rsp0(stack_top);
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
            unsafe { return_to_usermode_iretq_raw(&clean_frame, clean_frame.rcx, clean_frame.r11) }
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
pub(crate) unsafe extern "C" fn return_to_usermode_iretq_raw(
    frame: *const SyscallFrame, saved_rcx: u64, saved_r11: u64,
) -> ! {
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
        "mov r11, rdx",
        "mov r10, [rdi + 0x38]",
        "mov r9,  [rdi + 0x40]",
        "mov r8,  [rdi + 0x48]",
        "mov rax, [rdi + 0x50]",
        "mov rcx, rsi",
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
