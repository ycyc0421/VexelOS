//! M3b + M7 + M8a Ring 3 系统调用分发器（23 个精炼操作系统原理系统调用：POSIX 基础 + Capsicum 能力 + CoW `fork()` + AI-Native Checkout/沙箱控制 + `CAP_NET` 隔离网络）。
//!
//! 系统调用号约定（x86_64 Linux 风格寄存器 ABI：`rax=nr, rdi=a1, rsi=a2, rdx=a3, r10=a4, r8=a5, r9=a6`）：
//! - `0`   `SYS_READ(fd, buf, len)`
//! - `1`   `SYS_WRITE(fd, buf, len)`
//! - `2`   `SYS_OPEN(path_ptr, flags, mode)`
//! - `3`   `SYS_CLOSE(fd)`
//! - `4`   `SYS_STAT(fd, stat_buf_ptr)`
//! - `9`   `SYS_MMAP_ANON(hint, len, prot)`
//! - `24`  `SYS_YIELD()`
//! - `35`  `SYS_SLEEP(ticks)`
//! - `39`  `SYS_GETPID()`
//! - `57`  `SYS_FORK()`
//! - `60`  `SYS_EXIT(status)`
//! - `61`  `SYS_WAITPID(pid, status_ptr)`
//! - `87`  `SYS_UNLINK(path_ptr, expected_ino)`（支持可选 inode-bound 清理；能力模式下被 `ECAPMODE` 拒绝）
//! - `200` `SYS_CAP_DERIVE(fd, rights_mask)`
//! - `201` `SYS_CAP_REVOKE(fd)`
//! - `202` `SYS_CAP_RIGHTS(fd)`
//! - `203` `SYS_CAP_ENTER()`（不可逆进入 Capsicum 能力模式，禁止全局路径访问）
//! - `204` `SYS_SANDBOX_CTL(op, arg1, arg2)`（三级 Agent QoS 降权、硬内存配额、2M 共享模板、Zero-on-Free、绑定 Checkout、网络白名单端点、读取任务 Prompt）
//! - `210` `SYS_WT_CREATE(name_ptr, base_path_ptr, flags)`（创建内核原生 AI-Native Checkout，返回 `wt_id`）
//! - `211` `SYS_WT_CTL(wt_id, op, arg1, arg2, arg3)`（单入口复用 `OPEN`/`SNAP`/`FORK`/`DIFF`/`APPLY`/`DISCARD`/`STAT`/`FENCE_BUMP`/`RENAME`/`UNLINK`/`GC_DRAIN`/`LIST`）
//! - `220` `SYS_NET_CONNECT(ipv4_be, port, timeout_ms)`（受 Capsicum 白名单约束的原生 TCP 外连，返回能力 FD）
//! - `221` `SYS_NET_RESOLVE(hostname_ptr, out_ipv4_ptr, timeout_ms)`（DNS A 记录解析；`cap_mode` 下无条件 `ECAPMODE` + `NET_DENY` 防外泄）
//! - `222` `SYS_NET_INFO(out_info_ptr)`（查询 48 字节 `UserNetInfo` 网卡/IP/统计快照）

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::arch::syscall::SyscallFrame;
use crate::drivers::e1000;
use crate::fs::checkout::{self, CheckoutError};
use crate::fs::vfs::{self, FileType, VfsError};
use crate::mm::address_space;
use crate::mm::buddy;
use crate::mm::vma::VmaFlags;
use crate::mm::vmm::{self, VmmError};
use crate::net::{self, NetError, tcp};
use crate::sched;
use crate::sched::task::AgentRole;
use crate::sync::TaskMutex;
use crate::user::cap::{
    self, AuditEventKind, CapError, CapRights, FdTarget, OpenFileInner, TcpSocketFd,
};
use crate::user::{self, MAX_AGENT_PROMPT_LEN, UserProcess, uaccess};
use crate::kprint;

// 系统调用号常量（共 23 个）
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

// 统一负值错误码（与 user/src/lib.rs 及 mini-pi 逐字节严格对齐）
pub const EPERM: i64 = -1;
pub const ENOENT: i64 = -2;
pub const EIO: i64 = -5;
pub const E2BIG: i64 = -7;
pub const EBADF: i64 = -9;
pub const ECHILD: i64 = -10;
pub const EAGAIN: i64 = -11;
pub const ENOMEM: i64 = -12;
pub const EACCES: i64 = -13;
pub const EFAULT: i64 = -14;
pub const EEXIST: i64 = -17;
pub const ENOTDIR: i64 = -20;
pub const EISDIR: i64 = -21;
pub const EINVAL: i64 = -22;
pub const EMFILE: i64 = -24;
pub const ENOSPC: i64 = -28;
pub const EROFS: i64 = -30;
pub const ENOSYS: i64 = -38;
/// FreeBSD Capsicum 能力模式拒绝错误码（禁止全局路径与未授权出境网络访问）。
pub const ECAPMODE: i64 = -94;
pub const ENETUNREACH: i64 = -101;
pub const ECONNRESET: i64 = -104;
pub const ETIMEDOUT: i64 = -110;
pub const ECONNREFUSED: i64 = -111;
/// Checkout 槽位句柄已失效或代际过期。
pub const ESTALE: i64 = -116;
/// 三路哈希合并冲突或乐观 `if_touched` 删除冲突。
pub const ECONFLICT: i64 = -117;
pub const EREVOKED: i64 = -128;

// `SYS_OPEN` 打开标志
const O_ACCMODE: u32 = 0x3;
const O_RDONLY: u32 = 0;
const O_WRONLY: u32 = 1;
const O_RDWR: u32 = 2;
const O_CREAT: u32 = 0x40;
const O_EXCL: u32 = 0x80;
const O_TRUNC: u32 = 0x200;

// `SYS_MMAP_ANON` 权限位
const PROT_READ: u64 = 1 << 0;
const PROT_WRITE: u64 = 1 << 1;
const PROT_EXEC: u64 = 1 << 2;
const PROT_ALLOWED: u64 = PROT_READ | PROT_WRITE | PROT_EXEC;

/// 单次 `SYS_READ`/`SYS_WRITE` 最大字节数上限（按固定 4 KiB 栈上分块缓冲流式执行，零 SLUB 堆分配）。
const MAX_IO_CHUNK: usize = 64 * 1024;
/// `SYS_READ`/`SYS_WRITE` 固定 4 KiB 分块中转缓冲大小。
const IO_BOUNCE_SIZE: usize = 4096;

/// 暴露给用户态 `SYS_STAT` 的固定 `#[repr(C)]` 元数据结构（24 字节）。
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct UserStat {
    pub ino: u64,
    pub size: u64,
    pub mode: u32,
    pub file_type: u32,
}

/// 暴露给用户态 `SYS_SANDBOX_CTL(SANDBOX_OP_GET_MEM_STAT)` 的统一内存配额统计（48 字节）。
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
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

/// 暴露给用户态 `SYS_WT_CTL(WT_OP_STAT)` 的 Checkout 状态摘要（64 字节）。
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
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

/// 暴露给用户态 `SYS_NET_INFO` 的网络接口与统计快照（严格 48 字节，与 `mini-pi` 逐字节对齐）。
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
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

static TOTAL_SYSCALLS: AtomicU64 = AtomicU64::new(0);

/// 返回累计完成的 Ring 3 系统调用总数。
#[inline]
#[allow(dead_code)]
pub fn total_syscalls() -> u64 {
    TOTAL_SYSCALLS.load(Ordering::Acquire)
}

#[inline]
fn vfs_err_to_errno(e: VfsError) -> i64 {
    match e {
        VfsError::NotFound => ENOENT,
        VfsError::AlreadyExists => EEXIST,
        VfsError::NotDir => ENOTDIR,
        VfsError::IsDir => EISDIR,
        VfsError::InvalidPath => EINVAL,
        VfsError::ReadOnly => EROFS,
        VfsError::NoSpace => ENOSPC,
        VfsError::QuotaExceeded => ENOMEM,
        VfsError::PermissionDenied => EACCES,
        VfsError::Stale => ESTALE,
        VfsError::IoError | VfsError::Corrupt(_) => EIO,
        VfsError::NotEmpty | VfsError::Unsupported => EINVAL,
    }
}

#[inline]
fn checkout_err_to_errno(e: CheckoutError) -> i64 {
    match e {
        CheckoutError::NotFound => ENOENT,
        CheckoutError::AlreadyExists => EEXIST,
        CheckoutError::InvalidPath | CheckoutError::NotEmpty => EINVAL,
        CheckoutError::IsDir => EISDIR,
        CheckoutError::AccessDenied => EACCES,
        CheckoutError::QuotaExceeded | CheckoutError::SlotsFull => ENOMEM,
        CheckoutError::LimitExceeded => ENOSPC,
        CheckoutError::TooManyChanges => E2BIG,
        CheckoutError::Stale => ESTALE,
        CheckoutError::Conflict => ECONFLICT,
        CheckoutError::ReadOnly => EROFS,
        CheckoutError::IoError => EIO,
    }
}

#[inline]
fn cap_err_to_errno(e: CapError) -> i64 {
    match e {
        CapError::BadFd => EBADF,
        CapError::Denied => EACCES,
        CapError::Revoked => EREVOKED,
        CapError::TableFull => EMFILE,
        CapError::QuotaExceeded => ENOMEM,
        CapError::MaxDepth => EINVAL,
    }
}

#[inline]
fn net_err_to_errno(e: NetError) -> i64 {
    match e {
        NetError::InvalidArg => EINVAL,
        NetError::NetUnreach => ENETUNREACH,
        NetError::ConnReset => ECONNRESET,
        NetError::TimedOut => ETIMEDOUT,
        NetError::ConnRefused => ECONNREFUSED,
        NetError::NoSlots => EAGAIN,
    }
}

/// Rust 系统调用统一分发入口（由 `arch/syscall.rs` `syscall_entry` 调用）。
pub extern "C" fn syscall_dispatch(frame: &mut SyscallFrame) {
    TOTAL_SYSCALLS.fetch_add(1, Ordering::AcqRel);
    let Some(proc) = sched::current_user_proc() else {
        frame.rax = ENOSYS as u64;
        return;
    };

    let nr = frame.rax;
    let a1 = frame.rdi;
    let a2 = frame.rsi;
    let a3 = frame.rdx;
    let a4 = frame.r10;
    let a5 = frame.r8;
    let _a6 = frame.r9;

    let ret: i64 = match nr {
        SYS_READ => sys_read(&proc, a1, a2, a3),
        SYS_WRITE => sys_write(&proc, a1, a2, a3),
        SYS_OPEN => {
            let Ok(flags) = u32::try_from(a2) else {
                frame.rax = EINVAL as u64;
                return;
            };
            let Ok(mode) = u16::try_from(a3) else {
                frame.rax = EINVAL as u64;
                return;
            };
            sys_open(&proc, a1, flags, mode)
        }
        SYS_CLOSE => sys_close(&proc, a1),
        SYS_STAT => sys_stat(&proc, a1, a2),
        SYS_MMAP_ANON => sys_mmap_anon(&proc, a1, a2, a3),
        SYS_YIELD => {
            sched::yield_now();
            0
        }
        SYS_SLEEP => {
            let ticks = a1.min(1000);
            if crate::arch::pit::is_calibrated() {
                sched::sleep_ticks(ticks);
            } else {
                // PIT 不可用时退化为有界礼让，防止用户进程永久挂死
                for _ in 0..ticks.min(64) {
                    sched::yield_now();
                }
            }
            0
        }
        SYS_GETPID => proc.pid() as i64,
        SYS_FORK => sys_fork(&proc, frame),
        SYS_EXIT => {
            let status = a1 as i32;
            // 必须在永不返回的 terminate_current_user_task 之前显式释放栈上的 Arc<UserProcess> 引用，
            // 否则 strong_count 残留为 1 导致 AddressSpace 永不析构！
            drop(proc);
            user::terminate_current_user_task(status);
        }
        SYS_WAITPID => sys_waitpid(&proc, a1 as i64, a2),
        SYS_UNLINK => sys_unlink(&proc, a1, a2),
        SYS_CAP_DERIVE => {
            let Ok(mask_bits) = u32::try_from(a2) else {
                frame.rax = EINVAL as u64;
                return;
            };
            sys_cap_derive(&proc, a1, mask_bits)
        }
        SYS_CAP_REVOKE => sys_cap_revoke(&proc, a1),
        SYS_CAP_RIGHTS => sys_cap_rights(&proc, a1),
        SYS_CAP_ENTER => sys_cap_enter(&proc),
        SYS_SANDBOX_CTL => sys_sandbox_ctl(&proc, a1, a2, a3),
        SYS_WT_CREATE => sys_wt_create(&proc, a1, a2, a3),
        SYS_WT_CTL => sys_wt_ctl(&proc, a1, a2, a3, a4, a5),
        SYS_NET_CONNECT => sys_net_connect(&proc, a1, a2, a3),
        SYS_NET_RESOLVE => sys_net_resolve(&proc, a1, a2, a3),
        SYS_NET_INFO => sys_net_info(&proc, a1),
        _ => ENOSYS,
    };

    frame.rax = ret as u64;
}

/// 校验 FD 能力并在被拒绝/已吊销时记录结构化 Capsicum 安全审计事件。
fn lookup_and_check_fd(
    proc: &UserProcess,
    fd_raw: u64,
    req: CapRights,
    op_name: &'static str,
) -> Result<(u64, FdTarget), i64> {
    let fd = usize::try_from(fd_raw).map_err(|_| EBADF)?;
    let (token_id, target) = {
        let tbl = proc.cap_table.lock();
        let entry = tbl.get(fd).ok_or(EBADF)?;
        (entry.token_id, entry.target.clone())
    };

    match cap::check_rights(token_id, req) {
        Ok(_) => Ok((token_id, target)),
        Err((CapError::Revoked, cur_rights)) => {
            cap::record_cap_event(
                proc.pid(),
                AuditEventKind::CapRevokedDenied,
                fd as i32,
                token_id,
                cur_rights,
                req,
                op_name,
            );
            Err(EREVOKED)
        }
        Err((CapError::Denied, cur_rights)) => {
            cap::record_cap_event(
                proc.pid(),
                AuditEventKind::CapDenied,
                fd as i32,
                token_id,
                cur_rights,
                req,
                op_name,
            );
            Err(EACCES)
        }
        Err((other, _)) => Err(cap_err_to_errno(other)),
    }
}

#[inline(never)]
fn sys_tcp_read(proc: &UserProcess, sock: &TcpSocketFd, buf_ptr: u64, len: usize) -> i64 {
    const NET_BOUNCE_SIZE: usize = 1024;
    let chunk = len.min(NET_BOUNCE_SIZE);
    if let Err(e) = uaccess::validate_user_range(buf_ptr, chunk) {
        return e;
    }
    let mut kbuf = [0u8; NET_BOUNCE_SIZE];
    // 串行化跨 fork() 共享套接字并发 sys_read（IF=1 礼让守卫，绝不在 copy_to_user 期间持有 IrqSpinLock）
    let _rd_guard = sock.lock_read();
    // 先窥视再拷贝到用户态，仅在 copy_to_user 成功后推进 TCP RX 游标，杜绝 EFAULT 丢字节
    match tcp::peek_recv(sock.handle, &mut kbuf[..chunk], 15_000) {
        Ok(0) => 0,
        Ok(n) => match uaccess::copy_to_user(&proc.address_space, buf_ptr, &kbuf[..n]) {
            Ok(()) => {
                tcp::consume_recv(sock.handle, n);
                n as i64
            }
            Err(e) => e,
        },
        Err(e) => net_err_to_errno(e),
    }
}

#[inline(never)]
fn sys_tcp_write(proc: &UserProcess, sock: &TcpSocketFd, buf_ptr: u64, len: usize) -> i64 {
    const NET_BOUNCE_SIZE: usize = 1024;
    let mut kbuf = [0u8; NET_BOUNCE_SIZE];
    let mut total = 0usize;
    while total < len {
        let chunk = (len - total).min(NET_BOUNCE_SIZE);
        let Some(src_va) = buf_ptr.checked_add(total as u64) else {
            return if total > 0 { total as i64 } else { EFAULT };
        };
        if let Err(e) = uaccess::copy_from_user(&proc.address_space, src_va, &mut kbuf[..chunk]) {
            return if total > 0 { total as i64 } else { e };
        }
        match tcp::send(sock.handle, &kbuf[..chunk], 15_000) {
            Ok(n) => {
                total += n;
                if n < chunk {
                    break;
                }
            }
            Err(e) => {
                return if total > 0 {
                    total as i64
                } else {
                    net_err_to_errno(e)
                };
            }
        }
    }
    total as i64
}

fn sys_read(proc: &UserProcess, fd: u64, buf_ptr: u64, len_u64: u64) -> i64 {
    let (_, target) = match lookup_and_check_fd(proc, fd, CapRights::READ, "sys_read") {
        Ok(v) => v,
        Err(e) => return e,
    };
    let len = (len_u64 as usize).min(MAX_IO_CHUNK);
    if len == 0 {
        return 0;
    }

    match target {
        FdTarget::ConsoleStdin => 0, // 非阻塞 EOF
        FdTarget::ConsoleStdout | FdTarget::ConsoleStderr => EBADF,
        FdTarget::VfsFile(file_arc) => {
            // 持有可休眠 RtMutex 串行化共享 OpenFile 游标偏移，并以固定 4 KiB 栈上中转缓冲分块读取（零 SLUB 分配）
            let mut f = file_arc.lock();
            let mut kbuf = [0u8; IO_BOUNCE_SIZE];
            let mut total = 0usize;
            while total < len {
                let chunk = (len - total).min(IO_BOUNCE_SIZE);
                let n = match f.fs.read_bound(&f.rel_path, f.ino, f.offset, &mut kbuf[..chunk]) {
                    Ok(n) => n,
                    Err(e) => {
                        return if total > 0 {
                            total as i64
                        } else {
                            vfs_err_to_errno(e)
                        };
                    }
                };
                if n == 0 {
                    break;
                }
                let Some(dst_va) = buf_ptr.checked_add(total as u64) else {
                    return if total > 0 { total as i64 } else { EFAULT };
                };
                if let Err(e) = uaccess::copy_to_user(&proc.address_space, dst_va, &kbuf[..n]) {
                    return if total > 0 { total as i64 } else { e };
                }
                f.offset = f.offset.saturating_add(n as u64);
                total += n;
                if n < chunk {
                    break;
                }
            }
            total as i64
        }
        FdTarget::TcpSocket(sock) => sys_tcp_read(proc, &sock, buf_ptr, len),
    }
}

fn sys_write(proc: &UserProcess, fd: u64, buf_ptr: u64, len_u64: u64) -> i64 {
    let (_, target) = match lookup_and_check_fd(proc, fd, CapRights::WRITE, "sys_write") {
        Ok(v) => v,
        Err(e) => return e,
    };
    let len = (len_u64 as usize).min(MAX_IO_CHUNK);
    if len == 0 {
        return 0;
    }

    match target {
        FdTarget::ConsoleStdout | FdTarget::ConsoleStderr => {
            let mut kbuf = [0u8; IO_BOUNCE_SIZE];
            let mut total = 0usize;
            while total < len {
                let chunk = (len - total).min(IO_BOUNCE_SIZE);
                let Some(src_va) = buf_ptr.checked_add(total as u64) else {
                    return if total > 0 { total as i64 } else { EFAULT };
                };
                if let Err(e) =
                    uaccess::copy_from_user(&proc.address_space, src_va, &mut kbuf[..chunk])
                {
                    return if total > 0 { total as i64 } else { e };
                }
                // 将 Ring 3 控制台输出镜像至 GOP 双缓冲控制台与 COM1 串口
                if let Ok(s) = core::str::from_utf8(&kbuf[..chunk]) {
                    kprint!("{}", s);
                } else {
                    for &b in &kbuf[..chunk] {
                        if b.is_ascii_graphic() || b == b' ' || b == b'\n' || b == b'\t' {
                            kprint!("{}", b as char);
                        }
                    }
                }
                total += chunk;
            }
            total as i64
        }
        FdTarget::ConsoleStdin => EBADF,
        FdTarget::VfsFile(file_arc) => {
            // 持有可休眠 RtMutex 串行化共享 OpenFile 游标偏移，并以固定 4 KiB 栈上中转缓冲分块写入（零 SLUB 分配）
            let mut f = file_arc.lock();
            let mut kbuf = [0u8; IO_BOUNCE_SIZE];
            let mut total = 0usize;
            while total < len {
                let chunk = (len - total).min(IO_BOUNCE_SIZE);
                let Some(src_va) = buf_ptr.checked_add(total as u64) else {
                    return if total > 0 { total as i64 } else { EFAULT };
                };
                if let Err(e) =
                    uaccess::copy_from_user(&proc.address_space, src_va, &mut kbuf[..chunk])
                {
                    return if total > 0 { total as i64 } else { e };
                }
                let written =
                    match f.fs.write_bound(&f.rel_path, f.ino, f.offset, &kbuf[..chunk]) {
                        Ok(n) => n,
                        Err(e) => {
                            return if total > 0 {
                                total as i64
                            } else {
                                vfs_err_to_errno(e)
                            };
                        }
                    };
                f.offset = f.offset.saturating_add(written as u64);
                total += written;
                if written < chunk {
                    break;
                }
            }
            if total > 0 && f.mountpoint != "/wt" {
                let abs = if f.mountpoint == "/" {
                    alloc::format!("/{}", f.rel_path)
                } else if f.rel_path.is_empty() {
                    f.mountpoint.clone()
                } else {
                    alloc::format!("{}/{}", f.mountpoint, f.rel_path)
                };
                checkout::note_host_path_change(&abs);
            }
            total as i64
        }
        FdTarget::TcpSocket(sock) => sys_tcp_write(proc, &sock, buf_ptr, len),
    }
}

fn sys_open(proc: &UserProcess, path_ptr: u64, flags: u32, mode: u16) -> i64 {
    // Capsicum 能力模式下严格禁止通过全局路径重新获取环境权限
    if proc.in_cap_mode() {
        cap::record_cap_event(
            proc.pid(),
            AuditEventKind::CapModeDenied,
            -1,
            0,
            CapRights::EMPTY,
            CapRights::EMPTY,
            "CAPMODE_OPEN",
        );
        return ECAPMODE;
    }

    let acc = flags & O_ACCMODE;
    if acc == 3 || (flags & !(O_ACCMODE | O_CREAT | O_EXCL | O_TRUNC)) != 0 {
        return EINVAL;
    }
    let want_read = acc == O_RDONLY || acc == O_RDWR;
    let want_write = acc == O_WRONLY || acc == O_RDWR;
    let want_creat = (flags & O_CREAT) != 0;
    let want_excl = (flags & O_EXCL) != 0;
    let want_trunc = (flags & O_TRUNC) != 0;

    let raw_path =
        match uaccess::copy_user_str(&proc.address_space, path_ptr, uaccess::MAX_USER_STR_LEN) {
            Ok(s) => s,
            Err(e) => return e,
        };

    // 直接通过 VFS 逐分量路径解析原始用户路径（保留中间目录校验与末尾 `/` 检查，绝不先折叠）
    let resolved = match vfs::resolve_from("/", &raw_path) {
        Ok(r) => r,
        Err(e) => return vfs_err_to_errno(e),
    };

    // 在任何文件创建/截断或 FD 分配之前先拒绝只读挂载点上的写/创建/截断请求
    if resolved.fs.read_only() && (want_write || want_creat || want_trunc) {
        return EROFS;
    }

    let mut rights = CapRights::STAT | CapRights::DERIVE | CapRights::REVOKE;
    if want_read {
        rights |= CapRights::READ;
    }
    if want_write {
        rights |= CapRights::WRITE;
    }

    // 严格在任何 create/truncate 文件系统变更之前先预留 FD 槽位与能力令牌，确保 EMFILE / 配额满零副作用
    let fd = match proc.cap_table.lock().reserve_fd() {
        Ok(fd) => fd,
        Err(e) => return cap_err_to_errno(e),
    };
    let token_id = match cap::create_root_token(rights) {
        Ok(id) => id,
        Err(e) => {
            proc.cap_table.lock().cancel_reserved_fd(fd);
            return cap_err_to_errno(e);
        }
    };

    let meta = match resolved.fs.lookup(&resolved.rel_path) {
        Ok(m) => {
            if want_creat && want_excl {
                cap::release_token(token_id);
                proc.cap_table.lock().cancel_reserved_fd(fd);
                return EEXIST;
            }
            if m.file_type == FileType::Dir {
                cap::release_token(token_id);
                proc.cap_table.lock().cancel_reserved_fd(fd);
                return EISDIR;
            }
            if resolved.trailing_slash {
                cap::release_token(token_id);
                proc.cap_table.lock().cancel_reserved_fd(fd);
                return ENOTDIR;
            }
            if want_write && want_trunc {
                if let Err(e) = resolved.fs.truncate(&resolved.rel_path, 0) {
                    cap::release_token(token_id);
                    proc.cap_table.lock().cancel_reserved_fd(fd);
                    return vfs_err_to_errno(e);
                }
                checkout::note_host_path_change(&resolved.abs_path);
            }
            m
        }
        Err(VfsError::NotFound) if want_creat => {
            if resolved.trailing_slash || resolved.leaf_is_dot_or_dotdot {
                cap::release_token(token_id);
                proc.cap_table.lock().cancel_reserved_fd(fd);
                return if resolved.trailing_slash { ENOTDIR } else { EINVAL };
            }
            let create_mode = if mode == 0 { 0o644 } else { mode & 0o777 };
            match resolved.fs.create(&resolved.rel_path, create_mode) {
                Ok(m) => {
                    checkout::note_host_path_change(&resolved.abs_path);
                    m
                }
                Err(e) => {
                    cap::release_token(token_id);
                    proc.cap_table.lock().cancel_reserved_fd(fd);
                    return vfs_err_to_errno(e);
                }
            }
        }
        Err(e) => {
            cap::release_token(token_id);
            proc.cap_table.lock().cancel_reserved_fd(fd);
            return vfs_err_to_errno(e);
        }
    };

    let target = FdTarget::VfsFile(Arc::new(TaskMutex::new(OpenFileInner {
        fs: resolved.fs,
        mountpoint: resolved.mountpoint,
        rel_path: resolved.rel_path,
        ino: meta.ino,
        file_type: meta.file_type,
        offset: 0,
        open_flags: flags,
    })));
    proc.cap_table.lock().commit_reserved_fd(fd, token_id, target);
    fd as i64
}

fn sys_close(proc: &UserProcess, fd_raw: u64) -> i64 {
    let Ok(fd) = usize::try_from(fd_raw) else {
        return EBADF;
    };
    // 严格在释放 cap_table IrqSpinLock 恢复 IF=1 之后再析构 CapFdEntry（避免 TcpSocketFd::drop 在 IF=0 下阻塞）
    let entry = match proc.cap_table.lock().close(fd) {
        Ok(e) => e,
        Err(e) => return cap_err_to_errno(e),
    };
    drop(entry);
    0
}

fn sys_stat(proc: &UserProcess, fd_raw: u64, stat_buf_ptr: u64) -> i64 {
    let (_, target) = match lookup_and_check_fd(proc, fd_raw, CapRights::STAT, "sys_stat") {
        Ok(v) => v,
        Err(e) => return e,
    };

    let ust = match target {
        FdTarget::ConsoleStdin | FdTarget::ConsoleStdout | FdTarget::ConsoleStderr => UserStat {
            ino: 0,
            size: 0,
            mode: 0o666,
            file_type: 3, // CharDev
        },
        FdTarget::VfsFile(file_arc) => {
            let f = file_arc.lock();
            match f.fs.stat_bound(&f.rel_path, f.ino) {
                Ok(m) => UserStat {
                    ino: m.ino,
                    size: m.size,
                    mode: m.mode as u32,
                    file_type: match m.file_type {
                        FileType::File => 1,
                        FileType::Dir => 2,
                        FileType::Symlink => 4,
                        FileType::CharDev => 3,
                    },
                },
                Err(e) => return vfs_err_to_errno(e),
            }
        }
        FdTarget::TcpSocket(sock) => UserStat {
            ino: ((sock.handle.generation as u64) << 8) | (sock.handle.slot as u64),
            size: tcp::rx_available(sock.handle) as u64,
            mode: 0o600,
            file_type: 5, // Socket
        },
    };

    let raw = unsafe {
        core::slice::from_raw_parts(
            (&ust as *const UserStat) as *const u8,
            core::mem::size_of::<UserStat>(),
        )
    };
    match uaccess::copy_to_user(&proc.address_space, stat_buf_ptr, raw) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

fn sys_mmap_anon(proc: &UserProcess, _hint: u64, len: u64, prot: u64) -> i64 {
    // 严格拒绝 PROT_NONE (0) 与未知保护位，绝不静默转为可读映射
    if prot == 0 || (prot & !PROT_ALLOWED) != 0 {
        return EINVAL;
    }
    let mut flags = VmaFlags::EMPTY;
    if (prot & PROT_READ) != 0 {
        flags |= VmaFlags::READ;
    }
    if (prot & PROT_WRITE) != 0 {
        flags |= VmaFlags::WRITE;
    }
    if (prot & PROT_EXEC) != 0 {
        flags |= VmaFlags::EXEC;
    }
    // 严格 W^X 校验
    if flags.contains(VmaFlags::WRITE | VmaFlags::EXEC) {
        return EACCES;
    }

    let mut as_guard = proc.address_space.lock();
    match as_guard.alloc_anon_vma(len, flags, "user.mmap.anon") {
        Ok(va) => va as i64,
        Err(VmmError::InvalidFlags) => EINVAL,
        Err(VmmError::PermissionDenied) => EACCES,
        Err(VmmError::OutOfMemory) => {
            drop(as_guard);
            if proc.mem_account.quota_pages().is_some() {
                cap::record_cap_event(
                    proc.pid(),
                    AuditEventKind::MemQuotaDenied,
                    -1,
                    0,
                    CapRights::EMPTY,
                    CapRights::WRITE,
                    "sys_mmap_anon quota wall",
                );
            }
            ENOMEM
        }
        Err(_) => ENOMEM,
    }
}

#[inline(never)]
fn sys_fork(parent: &Arc<UserProcess>, parent_frame: &SyscallFrame) -> i64 {
    let parent_pid = parent.pid();
    // 严格在克隆地址空间前原子预留全局 EXIT_TABLE 槽位与单进程子进程配额（中途任意失败由 Drop 守卫自动归还）
    let Some(exit_reservation) = user::reserve_exit_slot(parent_pid, true) else {
        return EAGAIN;
    };
    if !parent.try_reserve_child_slot() {
        return EAGAIN;
    }
    let child_as = match parent.address_space.lock().clone_cow() {
        Ok(a) => a,
        Err(_) => {
            parent.cancel_child_slot();
            return ENOMEM;
        }
    };
    let child_pml4 = child_as.pml4_phys();
    let child_pcid = child_as.pcid();
    let child_caps = parent.cap_table.lock().clone_for_fork();

    let child_proc = Arc::new(UserProcess::new_with_lineage_and_net(
        parent_pid,
        child_as,
        child_caps,
        parent.in_cap_mode(),
        parent.bound_wt_id(),
        parent.allowed_net_endpoint(),
        parent.child_lineage_pids(),
    ));
    let mut child_frame = *parent_frame;
    child_frame.rax = 0; // fork() 在子进程中返回 0

    let parent_role = sched::current_agent_role();
    let mut exit_res = Some(exit_reservation);
    let child_tid = match sched::spawn_user_task_with_role_and_hook(
        "user-fork",
        child_pml4,
        child_pcid,
        Arc::clone(&child_proc),
        child_frame,
        parent_role,
        |tid| {
            if let Some(res) = exit_res.take() {
                res.bind_and_commit(tid, parent_pid);
            }
        },
    ) {
        Ok(tid) => tid,
        Err(_) => {
            parent.cancel_child_slot();
            return ENOMEM;
        }
    };

    parent.commit_child_slot(child_tid);
    child_tid as i64
}

fn sys_waitpid(proc: &Arc<UserProcess>, target_pid: i64, status_ptr: u64) -> i64 {
    let (waited_pid, exit_code) =
        match user::waitpid_peek_for_parent(proc.pid(), target_pid, Some(proc)) {
            Ok(pair) => pair,
            Err(e) => return e,
        };

    if status_ptr != 0 {
        let bytes = exit_code.to_le_bytes();
        if let Err(e) = uaccess::copy_to_user(&proc.address_space, status_ptr, &bytes) {
            // 保留父进程持有的僵尸记录，确保 EFAULT 绝不丢弃子进程退出状态
            return e;
        }
    }
    user::consume_zombie(proc.pid(), waited_pid, Some(proc));
    waited_pid as i64
}

fn sys_cap_derive(proc: &UserProcess, fd_raw: u64, mask_bits: u32) -> i64 {
    let Ok(fd) = usize::try_from(fd_raw) else {
        return EBADF;
    };
    let (parent_token, parent_target) = {
        let tbl = proc.cap_table.lock();
        let Some(entry) = tbl.get(fd) else {
            return EBADF;
        };
        (entry.token_id, entry.target.clone())
    };

    // 先预留目标 FD 槽位，避免 EMFILE 时污染全局能力派生树
    let new_fd = match proc.cap_table.lock().reserve_fd() {
        Ok(slot) => slot,
        Err(e) => return cap_err_to_errno(e),
    };

    let req_mask = CapRights::from_bits_truncate(mask_bits);
    let (child_token, new_rights) = match cap::derive_token(parent_token, req_mask) {
        Ok(v) => v,
        Err(CapError::Revoked) => {
            proc.cap_table.lock().cancel_reserved_fd(new_fd);
            cap::record_cap_event(
                proc.pid(),
                AuditEventKind::CapRevokedDenied,
                fd as i32,
                parent_token,
                CapRights::EMPTY,
                CapRights::DERIVE,
                "cap_derive",
            );
            return EREVOKED;
        }
        Err(CapError::Denied) => {
            proc.cap_table.lock().cancel_reserved_fd(new_fd);
            let cur = cap::query_rights(parent_token).unwrap_or(CapRights::EMPTY);
            cap::record_cap_event(
                proc.pid(),
                AuditEventKind::CapDenied,
                fd as i32,
                parent_token,
                cur,
                CapRights::DERIVE,
                "cap_derive",
            );
            return EACCES;
        }
        Err(e) => {
            proc.cap_table.lock().cancel_reserved_fd(new_fd);
            return cap_err_to_errno(e);
        }
    };

    // 为派生出的文件能力句柄创建绑定同一稳定 (fs, rel_path, ino) 的独立游标（初始 offset=0），避免无 lseek 时读到末尾
    let child_target = match parent_target {
        FdTarget::VfsFile(orig_arc) => {
            let orig = orig_arc.lock();
            FdTarget::VfsFile(Arc::new(TaskMutex::new(OpenFileInner {
                fs: Arc::clone(&orig.fs),
                mountpoint: orig.mountpoint.clone(),
                rel_path: orig.rel_path.clone(),
                ino: orig.ino,
                file_type: orig.file_type,
                offset: 0,
                open_flags: orig.open_flags,
            })))
        }
        other => other,
    };

    proc.cap_table
        .lock()
        .commit_reserved_fd(new_fd, child_token, child_target);
    cap::record_cap_event(
        proc.pid(),
        AuditEventKind::CapDerive,
        new_fd as i32,
        child_token,
        new_rights,
        req_mask,
        "cap_derive ok",
    );
    new_fd as i64
}

fn sys_cap_revoke(proc: &UserProcess, fd_raw: u64) -> i64 {
    let Ok(fd) = usize::try_from(fd_raw) else {
        return EBADF;
    };
    let token_id = {
        let tbl = proc.cap_table.lock();
        let Some(entry) = tbl.get(fd) else {
            return EBADF;
        };
        entry.token_id
    };

    match cap::revoke_token(token_id) {
        Ok((_revoked_count, rights)) => {
            cap::record_cap_event(
                proc.pid(),
                AuditEventKind::CapRevoke,
                fd as i32,
                token_id,
                rights,
                CapRights::REVOKE,
                "cap_revoke cascade",
            );
            0
        }
        Err(CapError::Revoked) => {
            cap::record_cap_event(
                proc.pid(),
                AuditEventKind::CapRevokedDenied,
                fd as i32,
                token_id,
                CapRights::EMPTY,
                CapRights::REVOKE,
                "cap_revoke",
            );
            EREVOKED
        }
        Err(CapError::Denied) => {
            let cur = cap::query_rights(token_id).unwrap_or(CapRights::EMPTY);
            cap::record_cap_event(
                proc.pid(),
                AuditEventKind::CapDenied,
                fd as i32,
                token_id,
                cur,
                CapRights::REVOKE,
                "cap_revoke",
            );
            EACCES
        }
        Err(e) => cap_err_to_errno(e),
    }
}

fn sys_cap_rights(proc: &UserProcess, fd_raw: u64) -> i64 {
    let Ok(fd) = usize::try_from(fd_raw) else {
        return EBADF;
    };
    let token_id = {
        let tbl = proc.cap_table.lock();
        let Some(entry) = tbl.get(fd) else {
            return EBADF;
        };
        entry.token_id
    };
    match cap::query_rights(token_id) {
        Ok(r) => r.bits() as i64,
        Err(CapError::Revoked) => EREVOKED,
        Err(e) => cap_err_to_errno(e),
    }
}

/// 不可逆进入 Capsicum 能力模式（关闭所有基于全局路径的环境权限访问，子进程强制继承）。
fn sys_cap_enter(proc: &UserProcess) -> i64 {
    let was_entered = proc.in_cap_mode();
    proc.enter_cap_mode();
    // 进入不可逆 Capsicum 沙箱时自动激活 Zero-on-Free 敏感页帧释放清零策略
    proc.address_space.lock().enable_zero_on_free();
    if !was_entered {
        cap::record_cap_event(
            proc.pid(),
            AuditEventKind::CapModeEnter,
            -1,
            0,
            CapRights::EMPTY,
            CapRights::EMPTY,
            "cap_enter (irreversible)",
        );
    }
    0
}

/// 删除 VFS 路径文件（当 `expected_ino != 0` 时执行单锁原子 `unlink_bound` 校验 inode 身份）；
/// 在 Capsicum 能力模式下立即拒绝返回 `ECAPMODE` 并记录安全审计。
fn sys_unlink(proc: &UserProcess, path_ptr: u64, expected_ino: u64) -> i64 {
    if proc.in_cap_mode() {
        cap::record_cap_event(
            proc.pid(),
            AuditEventKind::CapModeDenied,
            -1,
            0,
            CapRights::EMPTY,
            CapRights::EMPTY,
            "CAPMODE_UNLINK",
        );
        return ECAPMODE;
    }

    let raw_path =
        match uaccess::copy_user_str(&proc.address_space, path_ptr, uaccess::MAX_USER_STR_LEN) {
            Ok(s) => s,
            Err(e) => return e,
        };
    let resolved = match vfs::resolve_from("/", &raw_path) {
        Ok(r) => r,
        Err(e) => return vfs_err_to_errno(e),
    };
    if resolved.fs.read_only() {
        return EROFS;
    }
    if resolved.trailing_slash || resolved.leaf_is_dot_or_dotdot || resolved.rel_path.is_empty() {
        return EINVAL;
    }
    let res = if expected_ino != 0 {
        resolved.fs.unlink_bound(&resolved.rel_path, expected_ino)
    } else {
        resolved.fs.unlink(&resolved.rel_path)
    };
    match res {
        Ok(()) => {
            checkout::note_host_path_change(&resolved.abs_path);
            0
        }
        Err(e) => vfs_err_to_errno(e),
    }
}

/// 校验并规范化 Checkout 相对路径安全边界（折叠 `.` 与 `//`，拒绝绝对路径、空串、NUL、尾斜杠与 `..` 路径穿越）。
fn validate_wt_rel_path(rel: &str) -> Result<alloc::string::String, i64> {
    let trimmed = rel.trim();
    if trimmed.is_empty() || trimmed.starts_with('/') || trimmed.bytes().any(|b| b == 0) {
        return Err(EINVAL);
    }
    if trimmed.ends_with('/') {
        return Err(ENOTDIR);
    }
    for seg in trimmed.split('/') {
        if seg == ".." {
            return Err(EACCES);
        }
    }
    checkout::normalize_rel_path(trimmed).map_err(|_| EINVAL)
}

/// M7 + M8a 沙箱统一控制入口：三级 Agent QoS 单调降权、硬内存配额、2M 共享模板、Zero-on-Free、绑定 Checkout、网络白名单与任务 Prompt 读取。
#[inline(never)]
fn sys_sandbox_ctl(proc: &UserProcess, op: u64, arg1: u64, arg2: u64) -> i64 {
    match op {
        SANDBOX_OP_SET_ROLE => {
            let Some(new_role) = AgentRole::from_u64(arg1) else {
                return EINVAL;
            };
            match sched::set_current_agent_role(new_role) {
                Ok(r) => r as i64,
                Err(()) => {
                    cap::record_cap_event(
                        proc.pid(),
                        AuditEventKind::RoleEscalationDenied,
                        -1,
                        arg1,
                        CapRights::EMPTY,
                        CapRights::EMPTY,
                        "role self-escalation denied",
                    );
                    EPERM
                }
            }
        }
        SANDBOX_OP_GET_ROLE => sched::current_agent_role() as i64,
        SANDBOX_OP_SET_MEM_QUOTA => {
            let Ok(limit) = u32::try_from(arg1) else {
                return EINVAL;
            };
            if limit == 0 || limit == address_space::MEM_QUOTA_UNLIMITED {
                cap::record_cap_event(
                    proc.pid(),
                    AuditEventKind::RoleEscalationDenied,
                    -1,
                    arg1,
                    CapRights::EMPTY,
                    CapRights::EMPTY,
                    "mem_quota raise denied",
                );
                return EPERM;
            }
            if let Some(cur_q) = proc.mem_account.quota_pages()
                && limit > cur_q
            {
                cap::record_cap_event(
                    proc.pid(),
                    AuditEventKind::RoleEscalationDenied,
                    -1,
                    arg1,
                    CapRights::EMPTY,
                    CapRights::EMPTY,
                    "mem_quota raise denied",
                );
                return EPERM;
            }
            let bound_wt = proc.bound_wt_id();
            let tightened = if bound_wt != 0 {
                match checkout::tighten_quota_and_bind_account(
                    bound_wt,
                    Arc::clone(&proc.mem_account),
                    limit,
                ) {
                    Ok(q) => Ok(q),
                    Err(CheckoutError::Stale) => proc.mem_account.tighten_quota(limit),
                    Err(e) => return checkout_err_to_errno(e),
                }
            } else {
                proc.mem_account.tighten_quota(limit)
            };
            match tightened {
                Ok(q) => {
                    proc.address_space.lock().enable_zero_on_free();
                    q as i64
                }
                Err(()) => {
                    cap::record_cap_event(
                        proc.pid(),
                        AuditEventKind::RoleEscalationDenied,
                        -1,
                        arg1,
                        CapRights::EMPTY,
                        CapRights::EMPTY,
                        "mem_quota raise denied",
                    );
                    EPERM
                }
            }
        }
        SANDBOX_OP_GET_MEM_STAT => {
            let (zpages, _) = buddy::zero_on_free_stats();
            let st = UserSandboxMemStat {
                quota_pages: proc
                    .mem_account
                    .quota_pages()
                    .unwrap_or(address_space::MEM_QUOTA_UNLIMITED),
                used_pages: proc.mem_account.used_pages(),
                vm_pages: proc.mem_account.vm_pages(),
                wt_mem_pages: proc.mem_account.wt_mem_pages(),
                quota_hits: proc.mem_account.quota_hits(),
                zero_on_free_pages: zpages,
                cow_2m_splits: vmm::cow_2m_split_count(),
                role: sched::current_agent_role() as u32,
                _pad: 0,
            };
            let raw = unsafe {
                core::slice::from_raw_parts(
                    (&st as *const UserSandboxMemStat) as *const u8,
                    core::mem::size_of::<UserSandboxMemStat>(),
                )
            };
            match uaccess::copy_to_user(&proc.address_space, arg1, raw) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }
        SANDBOX_OP_MAP_TEMPLATE_2M => {
            let as_huge = arg1 != 0;
            let base_pa = match address_space::get_or_init_shared_template_2m() {
                Ok(pa) => pa,
                Err(_) => return ENOMEM,
            };
            match proc
                .address_space
                .lock()
                .map_shared_2m_template(base_pa, as_huge)
            {
                Ok(va) => va as i64,
                Err(VmmError::OutOfMemory | VmmError::NoVirtualSpace) => ENOMEM,
                Err(_) => EINVAL,
            }
        }
        SANDBOX_OP_ENABLE_ZERO_ON_FREE => {
            proc.address_space.lock().enable_zero_on_free();
            0
        }
        SANDBOX_OP_BIND_WT => {
            if proc.in_cap_mode() {
                // Capsicum 公理：进入 cap_mode 后先于参数校验拦截一切与当前绑定不同的绑定/解绑（含 arg1 == 0 或 cur == 0）
                let cur = proc.bound_wt_id();
                if cur != arg1 {
                    cap::record_cap_event(
                        proc.pid(),
                        AuditEventKind::CapModeDenied,
                        -1,
                        arg1,
                        CapRights::EMPTY,
                        CapRights::EMPTY,
                        "CAPMODE_BIND_WT",
                    );
                    return ECAPMODE;
                }
                if arg1 == 0 {
                    return EINVAL;
                }
                match checkout::bind_account(arg1, Arc::clone(&proc.mem_account)) {
                    Ok(()) | Err(CheckoutError::Stale) => return 0,
                    Err(e) => return checkout_err_to_errno(e),
                }
            }
            if arg1 == 0 {
                return EINVAL;
            }
            let wt_owner = match checkout::owner_pid(arg1) {
                Ok(pid) => pid,
                Err(e) => return checkout_err_to_errno(e),
            };
            if !proc.is_authorized_for_wt_owner(wt_owner) && proc.bound_wt_id() != arg1 {
                cap::record_cap_event(
                    proc.pid(),
                    AuditEventKind::CapDenied,
                    -1,
                    arg1,
                    CapRights::EMPTY,
                    CapRights::WRITE,
                    "wt_bind unauthorized owner",
                );
                return EACCES;
            }
            if let Err(e) = checkout::bind_account(arg1, Arc::clone(&proc.mem_account)) {
                return checkout_err_to_errno(e);
            }
            proc.bind_wt_id(arg1);
            0
        }
        SANDBOX_OP_ALLOW_NET_ENDPOINT => {
            if proc.in_cap_mode() {
                // Capsicum 红线：进入 cap_mode 后无条件拒绝一切白名单配置调用（含同端点、异端点与 (0,0)）
                cap::record_cap_event(
                    proc.pid(),
                    AuditEventKind::CapModeDenied,
                    -1,
                    arg1,
                    CapRights::EMPTY,
                    CapRights::EMPTY,
                    "CAPMODE_ALLOW_NET",
                );
                return ECAPMODE;
            }
            if arg1 == 0 || arg1 > u32::MAX as u64 || !(1..=65535).contains(&arg2) {
                return EINVAL;
            }
            proc.set_allowed_net_endpoint(Some((arg1 as u32, arg2 as u16)));
            0
        }
        SANDBOX_OP_GET_PROMPT => {
            let max_len = (arg2 as usize).min(MAX_AGENT_PROMPT_LEN);
            if max_len > 0 {
                if let Err(e) = uaccess::validate_user_range(arg1, max_len) {
                    return e;
                }
            }
            let mut kbuf = [0u8; MAX_AGENT_PROMPT_LEN];
            let plen = proc.read_prompt(&mut kbuf);
            let copy_len = plen.min(max_len);
            if copy_len > 0 {
                if let Err(e) = uaccess::copy_to_user(&proc.address_space, arg1, &kbuf[..copy_len])
                {
                    return e;
                }
            }
            copy_len as i64
        }
        _ => EINVAL,
    }
}

/// 仅限 `qemu-test`：直接验证 `SANDBOX_OP_BIND_WT` 在 `cap_mode` 下的先序审计拦截与边界返回码。
#[cfg(feature = "qemu-test")]
pub fn test_sandbox_bind_wt(proc: &UserProcess, wt_id: u64) -> i64 {
    sys_sandbox_ctl(proc, SANDBOX_OP_BIND_WT, wt_id, 0)
}

/// 仅限 `qemu-test`：直接验证 `SANDBOX_OP_ALLOW_NET_ENDPOINT` 在 `cap_mode` 下的先序审计拦截与边界返回码。
#[cfg(feature = "qemu-test")]
pub fn test_sandbox_allow_net(proc: &UserProcess, ipv4_be: u64, port: u64) -> i64 {
    sys_sandbox_ctl(proc, SANDBOX_OP_ALLOW_NET_ENDPOINT, ipv4_be, port)
}

/// 仅限 `qemu-test`：直接验证 `SYS_WT_CTL` 在 `cap_mode` 跨 Checkout 隔离与指针预校验逻辑。
#[cfg(feature = "qemu-test")]
pub fn test_wt_ctl(
    proc: &UserProcess,
    wt_id: u64,
    op: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
) -> i64 {
    sys_wt_ctl(proc, wt_id, op, arg1, arg2, arg3)
}

/// M7 创建内核原生 AI-Native Checkout（能力模式下拒绝，返回 `wt_id`）。
fn sys_wt_create(proc: &UserProcess, name_ptr: u64, base_path_ptr: u64, _flags: u64) -> i64 {
    if proc.in_cap_mode() {
        cap::record_cap_event(
            proc.pid(),
            AuditEventKind::CapModeDenied,
            -1,
            0,
            CapRights::EMPTY,
            CapRights::EMPTY,
            "CAPMODE_WT_CREATE",
        );
        return ECAPMODE;
    }
    let name = match uaccess::copy_user_str(&proc.address_space, name_ptr, 64) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let base_path =
        match uaccess::copy_user_str(&proc.address_space, base_path_ptr, uaccess::MAX_USER_STR_LEN)
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    match checkout::create_checkout_owned(
        &name,
        &base_path,
        Some(Arc::clone(&proc.mem_account)),
        proc.pid(),
    ) {
        Ok(wt_id) => wt_id as i64,
        Err(e) => checkout_err_to_errno(e),
    }
}

/// M7 Checkout 统一控制入口（复用单系统调用实现 `OPEN`/`SNAP`/`FORK`/`DIFF`/`APPLY`/`DISCARD`/`STAT`/`FENCE_BUMP`/`RENAME`/`UNLINK`/`GC_DRAIN`）。
#[inline(never)]
fn sys_wt_ctl(proc: &UserProcess, wt_id: u64, op: u64, arg1: u64, arg2: u64, arg3: u64) -> i64 {
    // 能力模式严格权限边界：仅允许对绑定到本沙箱的 `wt_id` 执行受限文件操作与只读 Source 差异自省，禁止跨沙箱越权与全局写回
    if proc.in_cap_mode() {
        let allowed_in_cap = matches!(
            op,
            WT_OP_OPEN | WT_OP_DIFF | WT_OP_STAT | WT_OP_RENAME | WT_OP_UNLINK | WT_OP_LIST
        );
        if !allowed_in_cap {
            cap::record_cap_event(
                proc.pid(),
                AuditEventKind::CapModeDenied,
                -1,
                wt_id,
                CapRights::EMPTY,
                CapRights::EMPTY,
                "CAPMODE_WT_CTL",
            );
            return ECAPMODE;
        }
        let bound = proc.bound_wt_id();
        if bound == 0 || bound != wt_id {
            cap::record_cap_event(
                proc.pid(),
                AuditEventKind::CapModeDenied,
                -1,
                wt_id,
                CapRights::EMPTY,
                CapRights::READ,
                "CAPMODE_WT_CROSS_SANDBOX",
            );
            return ECAPMODE;
        }
    } else if op != WT_OP_GC_DRAIN {
        // 非 cap_mode 下同样校验属主/血缘（含 WT_OP_FENCE_BUMP），防止无关进程控制或致盲他人 Checkout
        let wt_owner = match checkout::owner_pid(wt_id) {
            Ok(pid) => pid,
            Err(e) => return checkout_err_to_errno(e),
        };
        if !proc.is_authorized_for_wt_owner(wt_owner) && proc.bound_wt_id() != wt_id {
            cap::record_cap_event(
                proc.pid(),
                AuditEventKind::CapDenied,
                -1,
                wt_id,
                CapRights::EMPTY,
                CapRights::WRITE,
                "wt_ctl unauthorized owner",
            );
            return EACCES;
        }
    }

    match op {
        WT_OP_OPEN => {
            let Ok(flags) = u32::try_from(arg2) else {
                return EINVAL;
            };
            let Ok(mode) = u16::try_from(arg3) else {
                return EINVAL;
            };
            sys_wt_open(proc, wt_id, arg1, flags, mode)
        }
        WT_OP_SNAP => match checkout::snap_checkout(wt_id) {
            Ok(snap_id) => snap_id as i64,
            Err(e) => checkout_err_to_errno(e),
        },
        WT_OP_FORK => {
            let new_name = match uaccess::copy_user_str(&proc.address_space, arg1, 64) {
                Ok(s) => s,
                Err(e) => return e,
            };
            match checkout::fork_checkout_owned(
                wt_id,
                &new_name,
                Some(Arc::clone(&proc.mem_account)),
                proc.pid(),
            ) {
                Ok(child_id) => child_id as i64,
                Err(e) => checkout_err_to_errno(e),
            }
        }
        WT_OP_DIFF => {
            // 仅 arg1 == 0 && arg2 == 0 为纯计数查询；arg1 == 0 && arg2 > 0 立即返回 EFAULT
            if arg1 == 0 && arg2 > 0 {
                return EFAULT;
            }
            // 即使差异为空也无条件预校验非空用户缓冲区指针（防绕过地址检查）
            let out_cap = if arg1 != 0 && arg2 > 0 {
                let cap = (arg2 as usize).min(MAX_IO_CHUNK);
                if let Err(e) = uaccess::validate_user_range(arg1, cap) {
                    return e;
                }
                cap
            } else {
                0
            };
            let (diffs, truncated) = match checkout::compute_diff_summary_by_id(
                wt_id,
                checkout::MAX_REVIEWABLE_DIFFS,
            ) {
                Ok(d) => d,
                Err(e) => return checkout_err_to_errno(e),
            };
            if out_cap > 0 {
                let fmt_cap = out_cap.min(16 * 1024);
                let mut text = alloc::vec::Vec::new();
                for (tag, path) in &diffs {
                    let rem = fmt_cap.saturating_sub(text.len());
                    if rem == 0 {
                        break;
                    }
                    let line_len = 2 + path.len() + 1;
                    let need = line_len.min(rem);
                    if text.try_reserve(need).is_err() {
                        return ENOMEM;
                    }
                    let mut pushed = 0usize;
                    for &b in &[*tag as u8, b' '] {
                        if pushed < need {
                            text.push(b);
                            pushed += 1;
                        }
                    }
                    for &b in path.as_bytes() {
                        if pushed < need {
                            text.push(b);
                            pushed += 1;
                        }
                    }
                    if pushed < need {
                        text.push(b'\n');
                    }
                }
                if truncated {
                    const TRUNC_NOTE: &[u8] = b"... (truncated at 512)\n";
                    let rem = fmt_cap.saturating_sub(text.len());
                    if rem > 0 {
                        let need = TRUNC_NOTE.len().min(rem);
                        if text.try_reserve(need).is_err() {
                            return ENOMEM;
                        }
                        text.extend_from_slice(&TRUNC_NOTE[..need]);
                    }
                }
                if !text.is_empty()
                    && let Err(e) = uaccess::copy_to_user(&proc.address_space, arg1, &text)
                {
                    return e;
                }
            }
            diffs.len() as i64
        }
        WT_OP_APPLY => match checkout::apply_checkout(wt_id) {
            Ok(n) => n as i64,
            Err(e) => checkout_err_to_errno(e),
        },
        WT_OP_DISCARD => {
            let expected_touched = if (arg1 & 1) != 0 { Some(arg2) } else { None };
            let sync_free = (arg1 & 2) != 0;
            match checkout::discard_checkout(wt_id, expected_touched, sync_free) {
                Ok(()) => 0,
                Err(e) => checkout_err_to_errno(e),
            }
        }
        WT_OP_STAT => {
            let st = match checkout::stat_checkout(wt_id) {
                Ok(s) => s,
                Err(e) => return checkout_err_to_errno(e),
            };
            let ust = UserWtStat {
                wt_id: st.wt_id,
                fence_epoch: st.fence_epoch,
                touched_seq: st.touched_seq,
                cache_fence_masks: st.cache_fence_masks,
                secret_denials: st.secret_denials,
                slot: st.slot,
                generation: st.generation,
                mem_pages: st.mem_pages,
                snap_count: st.snap_count,
                source_dirty: st.source_dirty,
                _pad: 0,
            };
            let raw = unsafe {
                core::slice::from_raw_parts(
                    (&ust as *const UserWtStat) as *const u8,
                    core::mem::size_of::<UserWtStat>(),
                )
            };
            match uaccess::copy_to_user(&proc.address_space, arg1, raw) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }
        WT_OP_FENCE_BUMP => {
            let abs_path =
                match uaccess::copy_user_str(&proc.address_space, arg1, uaccess::MAX_USER_STR_LEN) {
                    Ok(s) => s,
                    Err(e) => return e,
                };
            match checkout::bump_fence_for_checkout_path(wt_id, &abs_path) {
                Ok(epoch) => epoch as i64,
                Err(e) => checkout_err_to_errno(e),
            }
        }
        WT_OP_RENAME => {
            let old_raw =
                match uaccess::copy_user_str(&proc.address_space, arg1, uaccess::MAX_USER_STR_LEN) {
                    Ok(s) => s,
                    Err(e) => return e,
                };
            let new_raw =
                match uaccess::copy_user_str(&proc.address_space, arg2, uaccess::MAX_USER_STR_LEN) {
                    Ok(s) => s,
                    Err(e) => return e,
                };
            let old_rel = match validate_wt_rel_path(&old_raw) {
                Ok(s) => s,
                Err(e) => return e,
            };
            let new_rel = match validate_wt_rel_path(&new_raw) {
                Ok(s) => s,
                Err(e) => return e,
            };
            match checkout::rename_in_checkout(wt_id, &old_rel, &new_rel, proc.in_cap_mode()) {
                Ok(()) => 0,
                Err(e) => checkout_err_to_errno(e),
            }
        }
        WT_OP_UNLINK => {
            let raw =
                match uaccess::copy_user_str(&proc.address_space, arg1, uaccess::MAX_USER_STR_LEN) {
                    Ok(s) => s,
                    Err(e) => return e,
                };
            let rel = match validate_wt_rel_path(&raw) {
                Ok(s) => s,
                Err(e) => return e,
            };
            match checkout::unlink_in_checkout(wt_id, &rel, proc.in_cap_mode()) {
                Ok(()) => 0,
                Err(e) => checkout_err_to_errno(e),
            }
        }
        WT_OP_GC_DRAIN => {
            checkout::gc_drain();
            0
        }
        WT_OP_LIST => {
            let raw_dir =
                match uaccess::copy_user_str(&proc.address_space, arg1, uaccess::MAX_USER_STR_LEN) {
                    Ok(s) => s,
                    Err(e) => return e,
                };
            let out_cap = (arg3 as usize).min(MAX_IO_CHUNK);
            if out_cap > 0 {
                if let Err(e) = uaccess::validate_user_range(arg2, out_cap) {
                    return e;
                }
            }
            let text = match checkout::list_formatted_in_checkout(
                wt_id,
                &raw_dir,
                proc.in_cap_mode(),
                out_cap,
            ) {
                Ok(buf) => buf,
                Err(e) => return checkout_err_to_errno(e),
            };
            if !text.is_empty() {
                if let Err(e) = uaccess::copy_to_user(&proc.address_space, arg2, &text) {
                    return e;
                }
            }
            text.len() as i64
        }
        _ => EINVAL,
    }
}

/// M8a `SYS_NET_CONNECT(ipv4_be, port, timeout_ms) -> fd | -errno`：
/// 在 Capsicum `cap_mode` 下严格校验唯一授权端点，未授权立即记入 `NET_DENY` 并返回 `ECAPMODE`（绝不发包）。
fn sys_net_connect(proc: &UserProcess, ipv4_be: u64, port: u64, timeout_ms: u64) -> i64 {
    if proc.in_cap_mode() {
        let authorized = match proc.allowed_net_endpoint() {
            Some((ip, p)) => ipv4_be == (ip as u64) && port == (p as u64),
            None => false,
        };
        if !authorized {
            cap::record_cap_event(
                proc.pid(),
                AuditEventKind::NetDenied,
                -1,
                ipv4_be,
                CapRights::EMPTY,
                CapRights::WRITE,
                "CAPMODE_NET_CONNECT",
            );
            return ECAPMODE;
        }
    }

    if ipv4_be == 0 || ipv4_be > u32::MAX as u64 || !(1..=65535).contains(&port) {
        return EINVAL;
    }

    let rights = CapRights::READ
        | CapRights::WRITE
        | CapRights::STAT
        | CapRights::DERIVE
        | CapRights::REVOKE;

    let fd = match proc.cap_table.lock().reserve_fd() {
        Ok(fd) => fd,
        Err(e) => return cap_err_to_errno(e),
    };
    let token_id = match cap::create_root_token(rights) {
        Ok(id) => id,
        Err(e) => {
            proc.cap_table.lock().cancel_reserved_fd(fd);
            return cap_err_to_errno(e);
        }
    };

    let timeout = if timeout_ms == 0 { 5000 } else { timeout_ms };
    let handle = match tcp::connect(ipv4_be as u32, port as u16, timeout) {
        Ok(h) => h,
        Err(e) => {
            cap::release_token(token_id);
            proc.cap_table.lock().cancel_reserved_fd(fd);
            return net_err_to_errno(e);
        }
    };

    let target = FdTarget::TcpSocket(Arc::new(TcpSocketFd::new(handle)));
    proc.cap_table.lock().commit_reserved_fd(fd, token_id, target);
    fd as i64
}

/// M8a `SYS_NET_RESOLVE(hostname_ptr, out_ipv4_ptr, timeout_ms) -> 0 | -errno`：
/// 在 Capsicum `cap_mode` 下无条件拦截 DNS 解析防外泄通道，记入 `NET_DENY` 并返回 `ECAPMODE`。
fn sys_net_resolve(proc: &UserProcess, hostname_ptr: u64, out_ipv4_ptr: u64, timeout_ms: u64) -> i64 {
    if proc.in_cap_mode() {
        cap::record_cap_event(
            proc.pid(),
            AuditEventKind::NetDenied,
            -1,
            0,
            CapRights::EMPTY,
            CapRights::READ,
            "CAPMODE_NET_RESOLVE",
        );
        return ECAPMODE;
    }

    let host = match uaccess::copy_user_str(&proc.address_space, hostname_ptr, 255) {
        Ok(s) => s,
        Err(e) => return e,
    };
    if let Err(e) = uaccess::validate_user_range(out_ipv4_ptr, core::mem::size_of::<u32>()) {
        return e;
    }

    let timeout = if timeout_ms == 0 { 3000 } else { timeout_ms };
    let ip_be = match net::resolve(&host, timeout) {
        Ok(ip) => ip,
        Err(e) => return net_err_to_errno(e),
    };
    match uaccess::copy_to_user(&proc.address_space, out_ipv4_ptr, &ip_be.to_ne_bytes()) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

/// M8a `SYS_NET_INFO(out_info_ptr) -> 0 | -errno`：返回 48 字节 `UserNetInfo` 接口与统计快照。
fn sys_net_info(proc: &UserProcess, out_info_ptr: u64) -> i64 {
    let cfg = net::config();
    let info = UserNetInfo {
        nic_present: u32::from(e1000::is_present()),
        link_up: u32::from(e1000::link_up()),
        ipv4_be: cfg.ipv4_be,
        netmask_be: cfg.netmask_be,
        gateway_be: cfg.gateway_be,
        dns_be: cfg.dns_be,
        mac: e1000::mac_addr(),
        _pad: [0; 2],
        tx_packets: e1000::tx_packets(),
        rx_packets: e1000::rx_packets(),
    };
    let raw = unsafe {
        core::slice::from_raw_parts(
            (&info as *const UserNetInfo) as *const u8,
            core::mem::size_of::<UserNetInfo>(),
        )
    };
    match uaccess::copy_to_user(&proc.address_space, out_info_ptr, raw) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

/// 在指定 Checkout 内按 `(slot, generation)` 单锁原子打开相对路径文件并返回 Capsicum 能力 FD（消除名称重解析 TOCTOU）。
fn sys_wt_open(proc: &UserProcess, wt_id: u64, rel_ptr: u64, flags: u32, mode: u16) -> i64 {
    let acc = flags & O_ACCMODE;
    if acc == 3 || (flags & !(O_ACCMODE | O_CREAT | O_EXCL | O_TRUNC)) != 0 {
        return EINVAL;
    }
    let want_read = acc == O_RDONLY || acc == O_RDWR;
    let want_write = acc == O_WRONLY || acc == O_RDWR;
    let want_creat = (flags & O_CREAT) != 0;
    let want_excl = (flags & O_EXCL) != 0;
    let want_trunc = (flags & O_TRUNC) != 0;

    let raw_rel =
        match uaccess::copy_user_str(&proc.address_space, rel_ptr, uaccess::MAX_USER_STR_LEN) {
            Ok(s) => s,
            Err(e) => return e,
        };
    let rel = match validate_wt_rel_path(&raw_rel) {
        Ok(s) => s,
        Err(e) => return e,
    };

    let mut rights = CapRights::STAT | CapRights::DERIVE | CapRights::REVOKE;
    if want_read {
        rights |= CapRights::READ;
    }
    if want_write {
        rights |= CapRights::WRITE;
    }

    let fd = match proc.cap_table.lock().reserve_fd() {
        Ok(fd) => fd,
        Err(e) => return cap_err_to_errno(e),
    };
    let token_id = match cap::create_root_token(rights) {
        Ok(id) => id,
        Err(e) => {
            proc.cap_table.lock().cancel_reserved_fd(fd);
            return cap_err_to_errno(e);
        }
    };

    let opened = match checkout::open_file_by_id(
        wt_id,
        &rel,
        want_write,
        want_creat,
        want_excl,
        want_trunc,
        mode,
        proc.in_cap_mode(),
    ) {
        Ok(f) => f,
        Err(e) => {
            cap::release_token(token_id);
            proc.cap_table.lock().cancel_reserved_fd(fd);
            if e == CheckoutError::AccessDenied
                && proc.in_cap_mode()
                && checkout::classify_path(&rel).is_secret()
            {
                cap::record_cap_event(
                    proc.pid(),
                    AuditEventKind::SecretDenied,
                    -1,
                    wt_id,
                    CapRights::EMPTY,
                    if want_write {
                        CapRights::WRITE
                    } else {
                        CapRights::READ
                    },
                    "SECRET_PATH_BLOCKED",
                );
            }
            return checkout_err_to_errno(e);
        }
    };

    let target = FdTarget::VfsFile(Arc::new(TaskMutex::new(OpenFileInner {
        fs: opened.fs,
        mountpoint: alloc::string::String::from("/wt"),
        rel_path: opened.rel_path,
        ino: opened.meta.ino,
        file_type: opened.meta.file_type,
        offset: 0,
        open_flags: flags,
    })));
    proc.cap_table.lock().commit_reserved_fd(fd, token_id, target);
    fd as i64
}
