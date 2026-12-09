//! VexelOS M3b Ring 3 `no_std` 用户态运行时与 `SYSCALL` 封装库（零外部依赖、零 FP/SSE）。

#![no_std]

use core::arch::asm;
use core::panic::PanicInfo;

// 系统调用号（与 kernel/src/user/syscall.rs 严格对齐）
pub const SYS_READ: u64 = 0;
pub const SYS_WRITE: u64 = 1;
pub const SYS_OPEN: u64 = 2;
pub const SYS_CLOSE: u64 = 3;
pub const SYS_STAT: u64 = 4;
pub const SYS_MMAP_ANON: u64 = 9;
pub const SYS_YIELD: u64 = 24;
pub const SYS_SLEEP: u64 = 35;
pub const SYS_GETPID: u64 = 39;
pub const SYS_FORK: u64 = 57;
pub const SYS_EXIT: u64 = 60;
pub const SYS_WAITPID: u64 = 61;
pub const SYS_UNLINK: u64 = 87;
pub const SYS_CAP_DERIVE: u64 = 200;
pub const SYS_CAP_REVOKE: u64 = 201;
pub const SYS_CAP_RIGHTS: u64 = 202;
pub const SYS_CAP_ENTER: u64 = 203;

// 错误码常量
pub const ENOENT: i64 = -2;
pub const EACCES: i64 = -13;
pub const EEXIST: i64 = -17;
pub const ECAPMODE: i64 = -94;
pub const EREVOKED: i64 = -128;

// 打开标志
pub const O_RDONLY: u32 = 0;
pub const O_WRONLY: u32 = 1;
pub const O_RDWR: u32 = 2;
pub const O_CREAT: u32 = 0x40;
pub const O_EXCL: u32 = 0x80;
pub const O_TRUNC: u32 = 0x200;

// 映射权限
pub const PROT_READ: u64 = 1 << 0;
pub const PROT_WRITE: u64 = 1 << 1;

// Capsicum 能力权限位
pub const CAP_READ: u32 = 1 << 0;
pub const CAP_WRITE: u32 = 1 << 1;
pub const CAP_EXEC: u32 = 1 << 2;
pub const CAP_STAT: u32 = 1 << 3;
pub const CAP_DERIVE: u32 = 1 << 4;
pub const CAP_REVOKE: u32 = 1 << 5;

/// 与内核 `UserStat` 严格对齐的 24 字节元数据结构体。
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct UserStat {
    pub ino: u64,
    pub size: u64,
    pub mode: u32,
    pub file_type: u32,
}

#[inline(always)]
pub unsafe fn syscall0(nr: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret,
            out("rcx") _,
            out("r11") _,
            options(nostack)
        );
    }
    ret
}

#[inline(always)]
pub unsafe fn syscall1(nr: u64, a1: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a1,
            out("rcx") _,
            out("r11") _,
            options(nostack)
        );
    }
    ret
}

#[inline(always)]
pub unsafe fn syscall2(nr: u64, a1: u64, a2: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a1,
            in("rsi") a2,
            out("rcx") _,
            out("r11") _,
            options(nostack)
        );
    }
    ret
}

#[inline(always)]
pub unsafe fn syscall3(nr: u64, a1: u64, a2: u64, a3: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            out("rcx") _,
            out("r11") _,
            options(nostack)
        );
    }
    ret
}

#[inline]
pub fn sys_read(fd: u64, buf: &mut [u8]) -> i64 {
    unsafe { syscall3(SYS_READ, fd, buf.as_mut_ptr() as u64, buf.len() as u64) }
}

#[inline]
pub fn sys_write(fd: u64, buf: &[u8]) -> i64 {
    unsafe { syscall3(SYS_WRITE, fd, buf.as_ptr() as u64, buf.len() as u64) }
}

#[inline]
pub fn sys_open(path_nul: &[u8], flags: u32, mode: u16) -> i64 {
    unsafe { syscall3(SYS_OPEN, path_nul.as_ptr() as u64, flags as u64, mode as u64) }
}

#[inline]
pub fn sys_close(fd: u64) -> i64 {
    unsafe { syscall1(SYS_CLOSE, fd) }
}

#[inline]
pub fn sys_stat(fd: u64, st: &mut UserStat) -> i64 {
    unsafe { syscall2(SYS_STAT, fd, (st as *mut UserStat) as u64) }
}

#[inline]
pub fn sys_mmap_anon(hint: u64, len: u64, prot: u64) -> i64 {
    unsafe { syscall3(SYS_MMAP_ANON, hint, len, prot) }
}

#[inline]
pub fn sys_yield() -> i64 {
    unsafe { syscall0(SYS_YIELD) }
}

#[inline]
pub fn sys_sleep(ticks: u64) -> i64 {
    unsafe { syscall1(SYS_SLEEP, ticks) }
}

#[inline]
pub fn sys_getpid() -> i64 {
    unsafe { syscall0(SYS_GETPID) }
}

#[inline]
pub fn sys_fork() -> i64 {
    unsafe { syscall0(SYS_FORK) }
}

#[inline]
pub fn sys_exit(status: i32) -> ! {
    unsafe {
        let _ = syscall1(SYS_EXIT, status as i64 as u64);
    }
    loop {
        core::hint::spin_loop();
    }
}

#[inline]
pub fn sys_waitpid(pid: i64, status: &mut i32) -> i64 {
    unsafe { syscall2(SYS_WAITPID, pid as u64, (status as *mut i32) as u64) }
}

#[inline]
pub fn sys_cap_derive(fd: u64, mask: u32) -> i64 {
    unsafe { syscall2(SYS_CAP_DERIVE, fd, mask as u64) }
}

#[inline]
pub fn sys_cap_revoke(fd: u64) -> i64 {
    unsafe { syscall1(SYS_CAP_REVOKE, fd) }
}

#[inline]
pub fn sys_cap_rights(fd: u64) -> i64 {
    unsafe { syscall1(SYS_CAP_RIGHTS, fd) }
}

#[inline]
pub fn sys_cap_enter() -> i64 {
    unsafe { syscall0(SYS_CAP_ENTER) }
}

/// 删除路径文件；当 `expected_ino != 0` 时内核在单文件系统锁内校验 inode 绑定后再删除。
#[inline]
pub fn sys_unlink(path_nul: &[u8], expected_ino: u64) -> i64 {
    unsafe { syscall2(SYS_UNLINK, path_nul.as_ptr() as u64, expected_ino) }
}

/// 在 Ring 3 读取串行化硬件时间戳起始边界 (`lfence; rdtsc; lfence`，无 `nomem`，零 XMM/x87)。
#[inline(always)]
pub fn rdtsc_start() -> u64 {
    let low: u32;
    let high: u32;
    unsafe {
        asm!(
            "lfence",
            "rdtsc",
            "lfence",
            out("eax") low,
            out("edx") high,
            options(nostack, preserves_flags)
        );
    }
    ((high as u64) << 32) | (low as u64)
}

/// 在 Ring 3 读取串行化硬件时间戳结束边界 (`lfence; rdtsc; lfence`，无 `nomem`，零 XMM/x87)。
#[inline(always)]
pub fn rdtsc_end() -> u64 {
    let low: u32;
    let high: u32;
    unsafe {
        asm!(
            "lfence",
            "rdtsc",
            "lfence",
            out("eax") low,
            out("edx") high,
            options(nostack, preserves_flags)
        );
    }
    ((high as u64) << 32) | (low as u64)
}

/// 在 Ring 3 读取串行化硬件时间戳计数器（兼容入口，等价于 [`rdtsc_start`]）。
#[inline(always)]
#[allow(dead_code)]
pub fn rdtsc_ordered() -> u64 {
    rdtsc_start()
}

/// 向标准输出 (`fd 1`) 打印字符串。
pub fn print(s: &str) {
    let _ = sys_write(1, s.as_bytes());
}

/// 向标准输出打印无符号十进制整数。
pub fn print_u64(mut v: u64) {
    let mut buf = [0u8; 20];
    let mut idx = buf.len();
    if v == 0 {
        print("0");
        return;
    }
    while v > 0 {
        idx -= 1;
        buf[idx] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    let _ = sys_write(1, &buf[idx..]);
}

/// 向标准输出打印有符号十进制整数。
pub fn print_i64(v: i64) {
    if v < 0 {
        print("-");
        print_u64(v.unsigned_abs());
    } else {
        print_u64(v as u64);
    }
}

/// 向标准输出打印 16 位十六进制数（`0x...`）。
pub fn print_hex64(v: u64) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 18];
    buf[0] = b'0';
    buf[1] = b'x';
    for i in 0..16 {
        let shift = (15 - i) * 4;
        buf[2 + i] = HEX[((v >> shift) & 0xF) as usize];
    }
    let _ = sys_write(1, &buf);
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    print("[user] PANIC!\n");
    sys_exit(127);
}
