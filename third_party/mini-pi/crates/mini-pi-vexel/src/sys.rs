//! Zero-dependency VexelOS M8/M13 Ring 3 syscall bindings (24 syscalls, byte-for-byte ABI aligned).

#![allow(dead_code)]

use core::arch::asm;

// ============================================================================
// Syscall numbers (VexelOS M8 frozen ABI)
// ============================================================================
pub const SYS_READ: u64 = 0;
pub const SYS_WRITE: u64 = 1;
pub const SYS_OPEN: u64 = 2;
pub const SYS_CLOSE: u64 = 3;
pub const SYS_STAT: u64 = 4;
pub const SYS_MMAP_ANON: u64 = 9;
pub const SYS_PIPE: u64 = 22;
pub const SYS_YIELD: u64 = 24;
pub const SYS_DUP2: u64 = 33;
pub const SYS_SLEEP: u64 = 35;
pub const SYS_GETPID: u64 = 39;
pub const SYS_FORK: u64 = 57;
pub const SYS_EXECVE: u64 = 59;
pub const SYS_EXIT: u64 = 60;
pub const SYS_WAITPID: u64 = 61;
pub const SYS_UNLINK: u64 = 87;
pub const SYS_CAP_DERIVE: u64 = 200;
pub const SYS_CAP_REVOKE: u64 = 201;
pub const SYS_CAP_RIGHTS: u64 = 202;
pub const SYS_CAP_ENTER: u64 = 203;
pub const SYS_SANDBOX_CTL: u64 = 204;
pub const SYS_FEXECVE: u64 = 205;
pub const SYS_WT_CREATE: u64 = 210;
pub const SYS_WT_CTL: u64 = 211;
pub const SYS_AGENT_DOMAIN: u64 = 212;
pub const SYS_NET_CONNECT: u64 = 220;
pub const SYS_NET_RESOLVE: u64 = 221;
pub const SYS_NET_INFO: u64 = 222;
pub const SYS_GETRANDOM: u64 = 223;

// ============================================================================
// SYS_SANDBOX_CTL sub-opcodes
// ============================================================================
pub const SANDBOX_OP_SET_ROLE: u64 = 1;
pub const SANDBOX_OP_GET_ROLE: u64 = 2;
pub const SANDBOX_OP_SET_MEM_QUOTA: u64 = 3;
pub const SANDBOX_OP_GET_MEM_STAT: u64 = 4;
pub const SANDBOX_OP_MAP_TEMPLATE_2M: u64 = 5;
pub const SANDBOX_OP_ENABLE_ZERO_ON_FREE: u64 = 6;
pub const SANDBOX_OP_BIND_WT: u64 = 7;
pub const SANDBOX_OP_ALLOW_NET_ENDPOINT: u64 = 8;
pub const SANDBOX_OP_GET_PROMPT: u64 = 9;
pub const SANDBOX_OP_TTY_FG: u64 = 10;

// ============================================================================
// SYS_AGENT_DOMAIN (212) sub-opcodes, flags, and ExecutionReceipt flags
// ============================================================================
pub const DOMAIN_OP_CREATE: u64 = 1;
pub const DOMAIN_OP_ENTER: u64 = 2;
pub const DOMAIN_OP_CLOSE: u64 = 3;
pub const DOMAIN_OP_RECEIPT: u64 = 4;
pub const DOMAIN_OP_DESTROY: u64 = 5;

pub const DOMAIN_FLAG_AUTO_REAP: u64 = 1 << 0;
pub const DOMAIN_CLOSE_ABORT: u64 = 1 << 0;

pub const RECEIPT_FLAG_OOM_HIT: u32 = 1 << 0;
pub const RECEIPT_FLAG_ABORTED: u32 = 1 << 1;
pub const RECEIPT_FLAG_CONFLICT_LOST: u32 = 1 << 2;
pub const RECEIPT_FLAG_COMMITTED: u32 = 1 << 3;
pub const RECEIPT_FLAG_ORPHANS_REAPED: u32 = 1 << 4;
pub const RECEIPT_FLAG_EXITED: u32 = 1 << 5;

// Three-tier AI Agent QoS roles
pub const AGENT_ROLE_COORDINATOR: u64 = 0;
pub const AGENT_ROLE_WORKER: u64 = 1;
pub const AGENT_ROLE_IDLE_GC: u64 = 2;

// ============================================================================
// SYS_WT_CTL sub-opcodes
// ============================================================================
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

// WT_OP_DISCARD flags
pub const WT_DISCARD_IF_TOUCHED: u64 = 1 << 0;
pub const WT_DISCARD_SYNC_FREE: u64 = 1 << 1;

// ============================================================================
// Error codes
// ============================================================================
pub const EPERM: i64 = -1;
pub const ENOENT: i64 = -2;
pub const EINTR: i64 = -4;
pub const EIO: i64 = -5;
pub const EBADF: i64 = -9;
pub const EAGAIN: i64 = -11;
pub const ENOMEM: i64 = -12;
pub const EACCES: i64 = -13;
pub const EFAULT: i64 = -14;
pub const EBUSY: i64 = -16;
pub const EEXIST: i64 = -17;
pub const EINVAL: i64 = -22;
pub const EPIPE: i64 = -32;
pub const ECAPMODE: i64 = -94;
pub const ENETUNREACH: i64 = -101;
pub const ECONNRESET: i64 = -104;
pub const ETIMEDOUT: i64 = -110;
pub const ECONNREFUSED: i64 = -111;
pub const ESTALE: i64 = -116;
pub const ECONFLICT: i64 = -117;
pub const EREVOKED: i64 = -128;

// Open flags
pub const O_RDONLY: u32 = 0;
pub const O_WRONLY: u32 = 1;
pub const O_RDWR: u32 = 2;
pub const O_CREAT: u32 = 0x40;
pub const O_EXCL: u32 = 0x80;
pub const O_TRUNC: u32 = 0x200;

// mmap protection bits
pub const PROT_READ: u64 = 1 << 0;
pub const PROT_WRITE: u64 = 1 << 1;

// Capsicum rights
pub const CAP_READ: u32 = 1 << 0;
pub const CAP_WRITE: u32 = 1 << 1;
pub const CAP_EXEC: u32 = 1 << 2;
pub const CAP_STAT: u32 = 1 << 3;
pub const CAP_DERIVE: u32 = 1 << 4;
pub const CAP_REVOKE: u32 = 1 << 5;

// ============================================================================
// ABI structs (with compile-time size assertions)
// ============================================================================

/// 24-byte stat metadata structure aligned with VexelOS kernel `UserStat`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct UserStat {
    pub ino: u64,
    pub size: u64,
    pub mode: u32,
    pub file_type: u32,
}

/// 48-byte sandbox unified memory quota statistics.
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

/// 64-byte Checkout status summary.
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

/// 48-byte network status structure aligned with VexelOS M8 `UserNetInfo`.
///
/// IPv4 fields (`ipv4_be`, `netmask_be`, `gateway_be`, `dns_be`) hold numeric big-endian
/// values `u32::from_be_bytes([a, b, c, d])` (e.g., `10.0.2.2` == `0x0A00_0202`).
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

/// 72-byte unforgeable kernel tool-domain execution receipt aligned with VexelOS Stage 2A.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ExecutionReceipt {
    pub domain_id: u64,
    pub branch_id: u64,
    pub exit_code: i64,
    pub flags: u32,
    pub files_created: u32,
    pub files_modified: u32,
    pub files_deleted: u32,
    pub peak_pages: u64,
    pub cpu_cycles: u64,
    pub sec_denies: u32,
    pub orphans_reaped: u32,
    pub branch_gen: u64,
}

const _: () = assert!(core::mem::size_of::<UserStat>() == 24);
const _: () = assert!(core::mem::size_of::<UserSandboxMemStat>() == 48);
const _: () = assert!(core::mem::size_of::<UserWtStat>() == 64);
const _: () = assert!(core::mem::size_of::<UserNetInfo>() == 48);
const _: () = assert!(core::mem::size_of::<ExecutionReceipt>() == 72);

// ============================================================================
// Raw x86_64 SYSCALL primitives
// ============================================================================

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

// ============================================================================
// Typed wrappers for all 23 VexelOS M8 syscalls
// ============================================================================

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
pub fn sys_unlink(path_nul: &[u8], expected_ino: u64) -> i64 {
    unsafe { syscall2(SYS_UNLINK, path_nul.as_ptr() as u64, expected_ino) }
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
pub fn sys_sandbox_get_prompt(out_buf: &mut [u8]) -> i64 {
    unsafe {
        syscall3(
            SYS_SANDBOX_CTL,
            SANDBOX_OP_GET_PROMPT,
            out_buf.as_mut_ptr() as u64,
            out_buf.len() as u64,
        )
    }
}

#[inline]
pub fn sys_wt_create(name_nul: &[u8], base_path_nul: &[u8]) -> i64 {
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
pub fn sys_wt_fence_bump(abs_path_nul: &[u8]) -> i64 {
    unsafe {
        syscall5(
            SYS_WT_CTL,
            0,
            WT_OP_FENCE_BUMP,
            abs_path_nul.as_ptr() as u64,
            0,
            0,
        )
    }
}

#[inline]
pub fn sys_wt_rename(wt_id: u64, old_rel_nul: &[u8], new_rel_nul: &[u8]) -> i64 {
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
pub fn sys_net_info(out: &mut UserNetInfo) -> i64 {
    unsafe { syscall1(SYS_NET_INFO, (out as *mut UserNetInfo) as u64) }
}

/// Fill `buf` with cryptographically strong random bytes from the VexelOS kernel CSPRNG.
/// Allowed inside Capsicum `cap_mode`. Returns bytes written (`> 0`) or negative errno.
#[inline]
pub fn sys_getrandom(buf: &mut [u8], flags: u64) -> i64 {
    unsafe { syscall3(SYS_GETRANDOM, buf.as_mut_ptr() as u64, buf.len() as u64, flags) }
}

#[inline]
pub fn sys_pipe(fds_out: &mut [u64; 2]) -> i64 {
    unsafe { syscall1(SYS_PIPE, fds_out.as_mut_ptr() as u64) }
}

#[inline]
pub fn sys_dup2(old_fd: u64, new_fd: u64) -> i64 {
    unsafe { syscall2(SYS_DUP2, old_fd, new_fd) }
}

#[inline]
pub fn sys_execve(path_nul: &[u8], argv: *const *const u8, envp: *const *const u8) -> i64 {
    unsafe { syscall3(SYS_EXECVE, path_nul.as_ptr() as u64, argv as u64, envp as u64) }
}

#[inline]
pub fn sys_sandbox_tty_fg(mode: u64) -> i64 {
    unsafe { syscall3(SYS_SANDBOX_CTL, SANDBOX_OP_TTY_FG, mode, 0) }
}

#[inline]
pub fn sys_domain_create(branch_id: u64, tool_quota_pages: u32, flags: u64) -> i64 {
    unsafe {
        syscall5(
            SYS_AGENT_DOMAIN,
            DOMAIN_OP_CREATE,
            branch_id,
            tool_quota_pages as u64,
            flags,
            0,
        )
    }
}

#[inline]
pub fn sys_domain_enter(domain_id: u64) -> i64 {
    unsafe { syscall5(SYS_AGENT_DOMAIN, DOMAIN_OP_ENTER, domain_id, 0, 0, 0) }
}

#[inline]
pub fn sys_domain_close(domain_id: u64, flags: u64, receipt: Option<&mut ExecutionReceipt>) -> i64 {
    let ptr = match receipt {
        Some(r) => (r as *mut ExecutionReceipt) as u64,
        None => 0u64,
    };
    unsafe { syscall5(SYS_AGENT_DOMAIN, DOMAIN_OP_CLOSE, domain_id, flags, ptr, 0) }
}

#[inline]
pub fn sys_domain_receipt(domain_id: u64, receipt: &mut ExecutionReceipt) -> i64 {
    unsafe {
        syscall5(
            SYS_AGENT_DOMAIN,
            DOMAIN_OP_RECEIPT,
            domain_id,
            (receipt as *mut ExecutionReceipt) as u64,
            0,
            0,
        )
    }
}

#[inline]
pub fn sys_domain_destroy(domain_id: u64) -> i64 {
    unsafe { syscall5(SYS_AGENT_DOMAIN, DOMAIN_OP_DESTROY, domain_id, 0, 0, 0) }
}

pub unsafe fn cstr_bytes<'a>(ptr: *const u8) -> &'a [u8] {
    if ptr.is_null() {
        return b"";
    }
    let mut len = 0usize;
    while len < 512 {
        let b = unsafe { *ptr.add(len) };
        if b == 0 {
            break;
        }
        len += 1;
    }
    unsafe { core::slice::from_raw_parts(ptr, len) }
}

pub unsafe fn get_arg<'a>(argc: usize, argv: *const *const u8, idx: usize) -> Option<&'a [u8]> {
    if argv.is_null() || idx >= argc {
        return None;
    }
    let p = unsafe { *argv.add(idx) };
    if p.is_null() {
        return None;
    }
    Some(unsafe { cstr_bytes(p) })
}

// ============================================================================
// Minimal stdout (`fd 1`) print helpers
// ============================================================================

pub fn print(s: &str) {
    let bytes = s.as_bytes();
    let mut off = 0usize;
    while off < bytes.len() {
        let n = sys_write(1, &bytes[off..]);
        if n <= 0 {
            break;
        }
        off += n as usize;
    }
}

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

pub fn print_i64(v: i64) {
    if v < 0 {
        print("-");
        print_u64(v.unsigned_abs());
    } else {
        print_u64(v as u64);
    }
}

pub fn print_ipv4(ipv4_be: u32) {
    let [a, b, c, d] = ipv4_be.to_be_bytes();
    print_u64(u64::from(a));
    print(".");
    print_u64(u64::from(b));
    print(".");
    print_u64(u64::from(c));
    print(".");
    print_u64(u64::from(d));
}
