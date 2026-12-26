//! RISC-V 64 `ecall` / `sret` 统一保存帧（288 字节、16 字节对齐）与 U-mode 返回原语。
//!
//! 关键安全与 ABI 设计：
//! - 遵循 Linux RISC-V 系统调用 ABI：`a7 = nr`，`a0..a5 = arg1..arg6`，返回值写入 `a0`；
//! - 统一 288 字节 [`SyscallFrame`] 同时作为陷阱帧与系统调用帧，完整保留全部 31 个通用寄存器、
//!   `sepc`、`sstatus`、`scause`、`stval`，实现零寄存器丢失的 `fork()` 克隆；
//! - 返回 U-mode 前严格经 [`sanitize_user_frame`] 校验 `sepc < USER_LIMIT`、`sp < USER_LIMIT`，
//!   并强制 `sstatus` 满足 `SPP=0 (U-mode)`、`SPIE=1`、`SIE=0`、`FS=00 (FPU Off)`、`SUM=0`。

use core::arch::global_asm;
use core::mem::offset_of;

use crate::arch::riscv64::csr::{SSTATUS_SPIE, SSTATUS_SPP};
use crate::mm::addr::USER_LIMIT;
use crate::serial_println;

/// U-mode 返回标准 `sstatus`：`SPP = 0`（U-mode）、`SPIE = 1`（`sret` 后开中断）、`SIE = 0`、`FS = 0`、`SUM = 0`。
pub const USER_SSTATUS_CLEAN: u64 = SSTATUS_SPIE;

/// 供 `Task` TCB 内联持有的用户态初始入口帧类型别名。
pub type UserEntryFrame = SyscallFrame;

/// 统一用户态返回帧校验与清洗原语：
/// - 要求 `sepc < USER_LIMIT` 且 `sp < USER_LIMIT`；
/// - 强制清洗 `sstatus` 为 `SPP=0 | SPIE=1 | FS=0 | SUM=0`。
#[inline]
pub fn sanitize_user_frame(
    sepc: u64,
    sp: u64,
    _sstatus: u64,
) -> Result<(u64, u64, u64), &'static str> {
    if sepc >= USER_LIMIT {
        return Err("non-canonical or kernel-half user SEPC");
    }
    if sp >= USER_LIMIT {
        return Err("non-canonical or kernel-half user SP");
    }
    Ok((sepc, sp, USER_SSTATUS_CLEAN))
}

/// 完整 288 字节（16 字节对齐）RISC-V 64 陷阱/系统调用寄存器保存帧。
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct SyscallFrame {
    pub ra: u64,      // 0x000 (x1)
    pub sp: u64,      // 0x008 (x2)
    pub gp: u64,      // 0x010 (x3)
    pub tp: u64,      // 0x018 (x4)
    pub t0: u64,      // 0x020 (x5)
    pub t1: u64,      // 0x028 (x6)
    pub t2: u64,      // 0x030 (x7)
    pub s0: u64,      // 0x038 (x8)
    pub s1: u64,      // 0x040 (x9)
    pub a0: u64,      // 0x048 (x10: arg1 / ret)
    pub a1: u64,      // 0x050 (x11: arg2)
    pub a2: u64,      // 0x058 (x12: arg3)
    pub a3: u64,      // 0x060 (x13: arg4)
    pub a4: u64,      // 0x068 (x14: arg5)
    pub a5: u64,      // 0x070 (x15: arg6)
    pub a6: u64,      // 0x078 (x16)
    pub a7: u64,      // 0x080 (x17: syscall nr)
    pub s2: u64,      // 0x088 (x18)
    pub s3: u64,      // 0x090 (x19)
    pub s4: u64,      // 0x098 (x20)
    pub s5: u64,      // 0x0a0 (x21)
    pub s6: u64,      // 0x0a8 (x22)
    pub s7: u64,      // 0x0b0 (x23)
    pub s8: u64,      // 0x0b8 (x24)
    pub s9: u64,      // 0x0c0 (x25)
    pub s10: u64,     // 0x0c8 (x26)
    pub s11: u64,     // 0x0d0 (x27)
    pub t3: u64,      // 0x0d8 (x28)
    pub t4: u64,      // 0x0e0 (x29)
    pub t5: u64,      // 0x0e8 (x30)
    pub t6: u64,      // 0x0f0 (x31)
    pub sepc: u64,    // 0x0f8
    pub sstatus: u64, // 0x100
    pub scause: u64,  // 0x108
    pub stval: u64,   // 0x110
    pub _pad: u64,    // 0x118 (padding to 288B = 0x120)
}

const _: () = {
    assert!(core::mem::size_of::<SyscallFrame>() == 288);
    assert!(offset_of!(SyscallFrame, ra) == 0x000);
    assert!(offset_of!(SyscallFrame, sp) == 0x008);
    assert!(offset_of!(SyscallFrame, gp) == 0x010);
    assert!(offset_of!(SyscallFrame, tp) == 0x018);
    assert!(offset_of!(SyscallFrame, t0) == 0x020);
    assert!(offset_of!(SyscallFrame, s0) == 0x038);
    assert!(offset_of!(SyscallFrame, a0) == 0x048);
    assert!(offset_of!(SyscallFrame, a7) == 0x080);
    assert!(offset_of!(SyscallFrame, s2) == 0x088);
    assert!(offset_of!(SyscallFrame, t3) == 0x0d8);
    assert!(offset_of!(SyscallFrame, t6) == 0x0f0);
    assert!(offset_of!(SyscallFrame, sepc) == 0x0f8);
    assert!(offset_of!(SyscallFrame, sstatus) == 0x100);
    assert!(offset_of!(SyscallFrame, scause) == 0x108);
    assert!(offset_of!(SyscallFrame, stval) == 0x110);
};

impl SyscallFrame {
    /// 构造用于 ELF 首次入口或 `execve` 替换的干净用户态入口帧。
    #[inline]
    pub fn new_user_entry(ip: u64, sp: u64, argc: u64, argv_ptr: u64, envp_ptr: u64) -> Self {
        Self {
            sepc: ip,
            sp,
            sstatus: USER_SSTATUS_CLEAN,
            a0: argc,
            a1: argv_ptr,
            a2: envp_ptr,
            ..Self::default()
        }
    }

    /// 构造用于 `AbiPersonality::Linux` ELF 的干净用户态入口帧（通用寄存器清零）。
    #[inline]
    pub fn new_linux_user_entry(ip: u64, sp: u64) -> Self {
        Self {
            sepc: ip,
            sp,
            sstatus: USER_SSTATUS_CLEAN,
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

    #[inline]
    pub const fn nr(&self) -> u64 {
        self.a7
    }

    #[inline]
    pub const fn arg1(&self) -> u64 {
        self.a0
    }

    #[inline]
    pub const fn arg2(&self) -> u64 {
        self.a1
    }

    #[inline]
    pub const fn arg3(&self) -> u64 {
        self.a2
    }

    #[inline]
    pub const fn arg4(&self) -> u64 {
        self.a3
    }

    #[inline]
    pub const fn arg5(&self) -> u64 {
        self.a4
    }

    #[inline]
    pub const fn arg6(&self) -> u64 {
        self.a5
    }

    #[inline]
    pub fn set_ret(&mut self, ret: i64) {
        self.a0 = ret as u64;
    }

    #[inline]
    #[allow(dead_code)]
    pub const fn ip(&self) -> u64 {
        self.sepc
    }

    #[inline]
    #[allow(dead_code)]
    pub fn set_ip(&mut self, ip: u64) {
        self.sepc = ip;
    }

    #[inline]
    #[allow(dead_code)]
    pub const fn sp(&self) -> u64 {
        self.sp
    }

    #[inline]
    #[allow(dead_code)]
    pub fn set_sp(&mut self, sp: u64) {
        self.sp = sp;
    }

    #[inline]
    pub const fn is_from_user(&self) -> bool {
        (self.sstatus & SSTATUS_SPP) == 0
    }
}

global_asm!(
    r#"
    .section .text, "ax"
    .balign 4
    .global rv64_return_to_usermode_sret_raw
rv64_return_to_usermode_sret_raw:
    # a0 = *const SyscallFrame (已校验清洗，运行于关中断 S-mode，tp = &PerCpu)
    csrc sstatus, 2

    # 装载 sepc 与 sstatus (SPP=0, SPIE=1, SIE=0, FS=0, SUM=0)
    ld   t0, 0x0f8(a0)
    csrw sepc, t0
    ld   t1, 0x100(a0)
    csrw sstatus, t1

    # 建立 U-mode 不变式：sscratch = &PerCpu (当前 tp)，恢复用户 tp
    csrw sscratch, tp
    ld   tp, 0x018(a0)

    # 恢复全部通用寄存器（最后从 frame 读取 a0）
    ld   ra,  0x000(a0)
    ld   gp,  0x010(a0)
    ld   t0,  0x020(a0)
    ld   t1,  0x028(a0)
    ld   t2,  0x030(a0)
    ld   s0,  0x038(a0)
    ld   s1,  0x040(a0)
    ld   a1,  0x050(a0)
    ld   a2,  0x058(a0)
    ld   a3,  0x060(a0)
    ld   a4,  0x068(a0)
    ld   a5,  0x070(a0)
    ld   a6,  0x078(a0)
    ld   a7,  0x080(a0)
    ld   s2,  0x088(a0)
    ld   s3,  0x090(a0)
    ld   s4,  0x098(a0)
    ld   s5,  0x0a0(a0)
    ld   s6,  0x0a8(a0)
    ld   s7,  0x0b0(a0)
    ld   s8,  0x0b8(a0)
    ld   s9,  0x0c0(a0)
    ld   s10, 0x0c8(a0)
    ld   s11, 0x0d0(a0)
    ld   t3,  0x0d8(a0)
    ld   t4,  0x0e0(a0)
    ld   t5,  0x0e8(a0)
    ld   t6,  0x0f0(a0)
    ld   sp,  0x008(a0)
    ld   a0,  0x048(a0)
    sret
    "#
);

unsafe extern "C" {
    fn rv64_return_to_usermode_sret_raw(frame: *const SyscallFrame) -> !;
}

/// 经 `sret` 将控制权从 S-mode 安全移交至 U-mode（用于 ELF 首次入口与 `fork()` 子进程恢复；
/// 函数名与 x86_64 保持一致以实现 `sched/smp.rs` 零修改跨架构复用）。
pub unsafe fn return_to_usermode_iretq(frame: &SyscallFrame) -> ! {
    match sanitize_user_frame(frame.sepc, frame.sp, frame.sstatus) {
        Ok((sepc, sp, clean_sstatus)) => {
            let mut clean = *frame;
            clean.sepc = sepc;
            clean.sp = sp;
            clean.sstatus = clean_sstatus;
            unsafe { rv64_return_to_usermode_sret_raw(&clean as *const SyscallFrame) }
        }
        Err(reason) => {
            let pid = crate::sched::current_tid_lockfree();
            serial_println!(
                "[SRET][SECURITY] Blocked invalid user return (pid={}, sepc={:#018x}, sp={:#018x}, reason={}); terminating (-11)",
                pid,
                frame.sepc,
                frame.sp,
                reason
            );
            crate::user::cap::record_sysret_blocked(pid, frame.sepc, reason);
            crate::user::terminate_current_user_task(-11);
        }
    }
}
