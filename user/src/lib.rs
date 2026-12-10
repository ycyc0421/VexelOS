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
pub const SYS_SANDBOX_CTL: u64 = 204;
pub const SYS_WT_CREATE: u64 = 210;
pub const SYS_WT_CTL: u64 = 211;
pub const SYS_NET_CONNECT: u64 = 220;
pub const SYS_NET_RESOLVE: u64 = 221;
pub const SYS_NET_INFO: u64 = 222;

// `SYS_SANDBOX_CTL` 子操作码
pub const SANDBOX_OP_SET_ROLE: u64 = 1;
pub const SANDBOX_OP_GET_ROLE: u64 = 2;
pub const SANDBOX_OP_SET_MEM_QUOTA: u64 = 3;
pub const SANDBOX_OP_GET_MEM_STAT: u64 = 4;
pub const SANDBOX_OP_MAP_TEMPLATE_2M: u64 = 5;
pub const SANDBOX_OP_ENABLE_ZERO_ON_FREE: u64 = 6;
pub const SANDBOX_OP_BIND_WT: u64 = 7;
pub const SANDBOX_OP_ALLOW_NET_ENDPOINT: u64 = 8;
pub const SANDBOX_OP_GET_PROMPT: u64 = 9;

// 三级 AI Agent QoS 角色
pub const AGENT_ROLE_COORDINATOR: u64 = 0;
pub const AGENT_ROLE_WORKER: u64 = 1;
pub const AGENT_ROLE_IDLE_GC: u64 = 2;

// `SYS_WT_CTL` 子操作码
pub const WT_OP_OPEN: u64 = 1;
pub const WT_OP_SNAP: u64 = 2;
pub const WT_OP_FORK: u64 = 3;
pub const WT_OP_DIFF: u64 = 4;
pub const WT_OP_APPLY: u64 = 5;
pub const WT_OP_DISCARD: u64 = 6;
pub const WT_OP_STAT: u64 = 7;
pub const WT_OP_FENCE_BUMP: u64 = 8;
pub const WT_OP_RENAME: u64 = 9;
pub const WT_OP_UNLINK: u64 = 10;
pub const WT_OP_GC_DRAIN: u64 = 11;
pub const WT_OP_LIST: u64 = 12;

// `WT_OP_DISCARD` 标志位
pub const WT_DISCARD_IF_TOUCHED: u64 = 1 << 0;
pub const WT_DISCARD_SYNC_FREE: u64 = 1 << 1;

// 错误码常量
pub const EPERM: i64 = -1;
pub const ENOENT: i64 = -2;
pub const EBADF: i64 = -9;
pub const EAGAIN: i64 = -11;
pub const ENOMEM: i64 = -12;
pub const EACCES: i64 = -13;
pub const EEXIST: i64 = -17;
pub const EINVAL: i64 = -22;
pub const ECAPMODE: i64 = -94;
pub const ENETUNREACH: i64 = -101;
pub const ECONNRESET: i64 = -104;
pub const ETIMEDOUT: i64 = -110;
pub const ECONNREFUSED: i64 = -111;
pub const ESTALE: i64 = -116;
pub const ECONFLICT: i64 = -117;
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

/// 与内核 `UserSandboxMemStat` 严格对齐的 48 字节沙箱统一内存配额统计。
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct UserSandboxMemStat {
    pub quota_pages: u32,
    pub used_pages: u32,
    pub vm_pages: u32,
    pub wt_mem_pages: u32,
    pub quota_hits: u64,
    pub zero_on_free_pages: u64,
    pub cow_2m_splits: u64,
    pub role: u32,
    pub _pad: u32,
}

/// 与内核 `UserWtStat` 严格对齐的 64 字节 Checkout 状态摘要。
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct UserWtStat {
    pub wt_id: u64,
    pub fence_epoch: u64,
    pub touched_seq: u64,
    pub cache_fence_masks: u64,
    pub secret_denials: u64,
    pub slot: u32,
    pub generation: u32,
    pub mem_pages: u32,
    pub snap_count: u32,
    pub source_dirty: u32,
    pub _pad: u32,
}

/// 与内核 `UserNetInfo` 严格对齐的 48 字节网络接口与统计快照。
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct UserNetInfo {
    pub nic_present: u32,
    pub link_up: u32,
    pub ipv4_be: u32,
    pub netmask_be: u32,
    pub gateway_be: u32,
    pub dns_be: u32,
    pub mac: [u8; 6],
    pub _pad: [u8; 2],
    pub tx_packets: u64,
    pub rx_packets: u64,
}

const _: () = assert!(core::mem::size_of::<UserNetInfo>() == 48);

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

#[inline(always)]
pub unsafe fn syscall5(nr: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            in("r10") a4,
            in("r8") a5,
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

/// 校验传递给内核 `copy_user_str` 的字节切片包含尾随 NUL 终止符（防止越界读取邻近内存）。
#[inline]
fn is_nul_terminated(bytes: &[u8]) -> bool {
    bytes.last() == Some(&0)
}

#[inline]
pub fn sys_open(path_nul: &[u8], flags: u32, mode: u16) -> i64 {
    if !is_nul_terminated(path_nul) {
        return EINVAL;
    }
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
    if !is_nul_terminated(path_nul) {
        return EINVAL;
    }
    unsafe { syscall2(SYS_UNLINK, path_nul.as_ptr() as u64, expected_ino) }
}

#[inline]
pub fn sys_sandbox_set_role(role: u64) -> i64 {
    unsafe { syscall3(SYS_SANDBOX_CTL, SANDBOX_OP_SET_ROLE, role, 0) }
}

#[inline]
pub fn sys_sandbox_get_role() -> i64 {
    unsafe { syscall3(SYS_SANDBOX_CTL, SANDBOX_OP_GET_ROLE, 0, 0) }
}

#[inline]
pub fn sys_sandbox_set_mem_quota(max_pages: u32) -> i64 {
    unsafe { syscall3(SYS_SANDBOX_CTL, SANDBOX_OP_SET_MEM_QUOTA, max_pages as u64, 0) }
}

#[inline]
pub fn sys_sandbox_get_mem_stat(st: &mut UserSandboxMemStat) -> i64 {
    unsafe {
        syscall3(
            SYS_SANDBOX_CTL,
            SANDBOX_OP_GET_MEM_STAT,
            (st as *mut UserSandboxMemStat) as u64,
            0,
        )
    }
}

#[inline]
pub fn sys_sandbox_map_template_2m(as_huge_2m: bool) -> i64 {
    unsafe {
        syscall3(
            SYS_SANDBOX_CTL,
            SANDBOX_OP_MAP_TEMPLATE_2M,
            u64::from(as_huge_2m),
            0,
        )
    }
}

#[inline]
pub fn sys_sandbox_enable_zero_on_free() -> i64 {
    unsafe { syscall3(SYS_SANDBOX_CTL, SANDBOX_OP_ENABLE_ZERO_ON_FREE, 0, 0) }
}

#[inline]
pub fn sys_sandbox_bind_wt(wt_id: u64) -> i64 {
    unsafe { syscall3(SYS_SANDBOX_CTL, SANDBOX_OP_BIND_WT, wt_id, 0) }
}

#[inline]
pub fn sys_sandbox_allow_net_endpoint(ipv4_be: u32, port: u16) -> i64 {
    unsafe {
        syscall3(
            SYS_SANDBOX_CTL,
            SANDBOX_OP_ALLOW_NET_ENDPOINT,
            ipv4_be as u64,
            port as u64,
        )
    }
}

#[inline]
pub fn sys_sandbox_get_prompt(buf: &mut [u8]) -> i64 {
    unsafe {
        syscall3(
            SYS_SANDBOX_CTL,
            SANDBOX_OP_GET_PROMPT,
            buf.as_mut_ptr() as u64,
            buf.len() as u64,
        )
    }
}

#[inline]
pub fn sys_wt_create(name_nul: &[u8], base_path_nul: &[u8]) -> i64 {
    if !is_nul_terminated(name_nul) || !is_nul_terminated(base_path_nul) {
        return EINVAL;
    }
    unsafe {
        syscall3(
            SYS_WT_CREATE,
            name_nul.as_ptr() as u64,
            base_path_nul.as_ptr() as u64,
            0,
        )
    }
}

#[inline]
pub fn sys_wt_open(wt_id: u64, rel_nul: &[u8], flags: u32, mode: u16) -> i64 {
    if !is_nul_terminated(rel_nul) {
        return EINVAL;
    }
    unsafe {
        syscall5(
            SYS_WT_CTL,
            wt_id,
            WT_OP_OPEN,
            rel_nul.as_ptr() as u64,
            flags as u64,
            mode as u64,
        )
    }
}

#[inline]
pub fn sys_wt_snap(wt_id: u64) -> i64 {
    unsafe { syscall5(SYS_WT_CTL, wt_id, WT_OP_SNAP, 0, 0, 0) }
}

#[inline]
pub fn sys_wt_fork(wt_id: u64, new_name_nul: &[u8]) -> i64 {
    if !is_nul_terminated(new_name_nul) {
        return EINVAL;
    }
    unsafe {
        syscall5(
            SYS_WT_CTL,
            wt_id,
            WT_OP_FORK,
            new_name_nul.as_ptr() as u64,
            0,
            0,
        )
    }
}

#[inline]
pub fn sys_wt_diff(wt_id: u64, out_buf: &mut [u8]) -> i64 {
    unsafe {
        syscall5(
            SYS_WT_CTL,
            wt_id,
            WT_OP_DIFF,
            out_buf.as_mut_ptr() as u64,
            out_buf.len() as u64,
            0,
        )
    }
}

#[inline]
pub fn sys_wt_apply(wt_id: u64) -> i64 {
    unsafe { syscall5(SYS_WT_CTL, wt_id, WT_OP_APPLY, 0, 0, 0) }
}

#[inline]
pub fn sys_wt_discard(wt_id: u64, flags: u64, expected_touched: u64) -> i64 {
    unsafe { syscall5(SYS_WT_CTL, wt_id, WT_OP_DISCARD, flags, expected_touched, 0) }
}

#[inline]
pub fn sys_wt_stat(wt_id: u64, st: &mut UserWtStat) -> i64 {
    unsafe {
        syscall5(
            SYS_WT_CTL,
            wt_id,
            WT_OP_STAT,
            (st as *mut UserWtStat) as u64,
            0,
            0,
        )
    }
}

#[inline]
pub fn sys_wt_fence_bump(wt_id: u64, abs_path_nul: &[u8]) -> i64 {
    if !is_nul_terminated(abs_path_nul) {
        return EINVAL;
    }
    unsafe {
        syscall5(
            SYS_WT_CTL,
            wt_id,
            WT_OP_FENCE_BUMP,
            abs_path_nul.as_ptr() as u64,
            0,
            0,
        )
    }
}

#[inline]
pub fn sys_wt_rename(wt_id: u64, old_rel_nul: &[u8], new_rel_nul: &[u8]) -> i64 {
    if !is_nul_terminated(old_rel_nul) || !is_nul_terminated(new_rel_nul) {
        return EINVAL;
    }
    unsafe {
        syscall5(
            SYS_WT_CTL,
            wt_id,
            WT_OP_RENAME,
            old_rel_nul.as_ptr() as u64,
            new_rel_nul.as_ptr() as u64,
            0,
        )
    }
}

#[inline]
pub fn sys_wt_unlink(wt_id: u64, rel_nul: &[u8]) -> i64 {
    if !is_nul_terminated(rel_nul) {
        return EINVAL;
    }
    unsafe {
        syscall5(
            SYS_WT_CTL,
            wt_id,
            WT_OP_UNLINK,
            rel_nul.as_ptr() as u64,
            0,
            0,
        )
    }
}

#[inline]
pub fn sys_wt_gc_drain() -> i64 {
    unsafe { syscall5(SYS_WT_CTL, 0, WT_OP_GC_DRAIN, 0, 0, 0) }
}

#[inline]
pub fn sys_wt_list(wt_id: u64, rel_dir_nul: &[u8], out_buf: &mut [u8]) -> i64 {
    if !is_nul_terminated(rel_dir_nul) {
        return EINVAL;
    }
    unsafe {
        syscall5(
            SYS_WT_CTL,
            wt_id,
            WT_OP_LIST,
            rel_dir_nul.as_ptr() as u64,
            out_buf.as_mut_ptr() as u64,
            out_buf.len() as u64,
        )
    }
}

#[inline]
pub fn sys_net_connect(ipv4_be: u32, port: u16, timeout_ms: u64) -> i64 {
    unsafe { syscall3(SYS_NET_CONNECT, ipv4_be as u64, port as u64, timeout_ms) }
}

#[inline]
pub fn sys_net_resolve(hostname_nul: &[u8], out_ipv4_be: &mut u32, timeout_ms: u64) -> i64 {
    if !is_nul_terminated(hostname_nul) {
        return EINVAL;
    }
    unsafe {
        syscall3(
            SYS_NET_RESOLVE,
            hostname_nul.as_ptr() as u64,
            (out_ipv4_be as *mut u32) as u64,
            timeout_ms,
        )
    }
}

#[inline]
pub fn sys_net_info(out_info: &mut UserNetInfo) -> i64 {
    unsafe { syscall1(SYS_NET_INFO, (out_info as *mut UserNetInfo) as u64) }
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
