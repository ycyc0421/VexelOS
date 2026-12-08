//! M3b Ring 3 系统调用分发器（15 个精炼操作系统原理系统调用 + Capsicum 能力调用 + CoW `fork()`）。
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
//! - `200` `SYS_CAP_DERIVE(fd, rights_mask)`
//! - `201` `SYS_CAP_REVOKE(fd)`
//! - `202` `SYS_CAP_RIGHTS(fd)`

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::arch::syscall::{self, SyscallFrame};
use crate::fs::vfs::{self, FileType, VfsError};
use crate::mm::addr::{USER_LIMIT, USER_MIN_ADDR};
use crate::mm::vma::VmaFlags;
use crate::sched;
use crate::sync::IrqSpinLock;
use crate::user::cap::{self, AuditEventKind, CapError, CapRights, FdTarget, OpenVfsFile};
use crate::user::{self, UserProcess, uaccess};
use crate::{kprint, serial_println};

// 系统调用号常量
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
pub const SYS_CAP_DERIVE: u64 = 200;
pub const SYS_CAP_REVOKE: u64 = 201;
pub const SYS_CAP_RIGHTS: u64 = 202;

// 统一负值错误码（与 user/src/lib.rs 严格对齐）
pub const ENOENT: i64 = -2;
pub const EIO: i64 = -5;
pub const EBADF: i64 = -9;
pub const ECHILD: i64 = -10;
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
pub const EREVOKED: i64 = -128;

// `SYS_OPEN` 打开标志
const O_ACCMODE: u32 = 0x3;
const O_RDONLY: u32 = 0;
const O_WRONLY: u32 = 1;
const O_RDWR: u32 = 2;
const O_CREAT: u32 = 0x40;
const O_TRUNC: u32 = 0x200;

// `SYS_MMAP_ANON` 权限位
const PROT_READ: u64 = 1 << 0;
const PROT_WRITE: u64 = 1 << 1;
const PROT_EXEC: u64 = 1 << 2;

/// 单次 `SYS_READ`/`SYS_WRITE` 最大字节数上限（防止超大分配或长时间占用内核）。
const MAX_IO_CHUNK: usize = 64 * 1024;

/// 暴露给用户态 `SYS_STAT` 的固定 `#[repr(C)]` 元数据结构（24 字节）。
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct UserStat {
    pub ino: u64,
    pub size: u64,
    pub mode: u32,
    pub file_type: u32,
}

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
        VfsError::IoError | VfsError::Corrupt(_) => EIO,
        VfsError::NotEmpty | VfsError::Unsupported => EINVAL,
    }
}

#[inline]
fn cap_err_to_errno(e: CapError) -> i64 {
    match e {
        CapError::BadFd => EBADF,
        CapError::Denied => EACCES,
        CapError::Revoked => EREVOKED,
        CapError::TableFull => EMFILE,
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
    let _a4 = frame.r10;
    let _a5 = frame.r8;
    let _a6 = frame.r9;

    let ret: i64 = match nr {
        SYS_READ => sys_read(&proc, a1, a2, a3),
        SYS_WRITE => sys_write(&proc, a1, a2, a3),
        SYS_OPEN => sys_open(&proc, a1, a2 as u32, a3 as u16),
        SYS_CLOSE => sys_close(&proc, a1),
        SYS_STAT => sys_stat(&proc, a1, a2),
        SYS_MMAP_ANON => sys_mmap_anon(&proc, a1, a2, a3),
        SYS_YIELD => {
            sched::yield_now();
            0
        }
        SYS_SLEEP => {
            let ticks = a1.min(1000);
            sched::sleep_ticks(ticks);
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
        SYS_CAP_DERIVE => sys_cap_derive(&proc, a1, a2 as u32),
        SYS_CAP_REVOKE => sys_cap_revoke(&proc, a1),
        SYS_CAP_RIGHTS => sys_cap_rights(&proc, a1),
        _ => ENOSYS,
    };

    frame.rax = ret as u64;
}

/// CVE-2012-0217 安全回退处理：拦截非规范返回地址或清洗异常 `RFLAGS` 后经 `iretq` 返回。
pub fn handle_unsafe_sysret(frame: &mut SyscallFrame) -> ! {
    let pid = sched::current_tid_lockfree();
    let rip = frame.rcx;
    if !(USER_MIN_ADDR..USER_LIMIT).contains(&rip) {
        serial_println!(
            "[SYSCALL][SECURITY] Blocked non-canonical/kernel SYSRET RIP={:#018x} for pid={}; terminating (-11)",
            rip,
            pid
        );
        cap::record_sysret_blocked(pid, rip, "CVE-2012-0217 non-canonical/kernel RIP");
        user::terminate_current_user_task(-11);
    }

    // 返回地址合法但 RFLAGS 异常（如 IOPL!=0 或 IF=0）：审计并清洗后改用 iretq 返回
    cap::record_sysret_blocked(pid, rip, "sanitized user RFLAGS via iretq fallback");
    frame.r11 = (frame.r11 & !0x7100) | 0x0202;
    let local_frame = *frame;
    unsafe { syscall::return_to_usermode_iretq(&local_frame as *const SyscallFrame) }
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
            let (path, off) = {
                let f = file_arc.lock();
                (f.path.clone(), f.offset)
            };
            let mut kbuf = vec![0u8; len];
            let n = match vfs::read_at(&path, off, &mut kbuf) {
                Ok(n) => n,
                Err(e) => return vfs_err_to_errno(e),
            };
            if n > 0 {
                if let Err(e) = uaccess::copy_to_user(&proc.address_space, buf_ptr, &kbuf[..n]) {
                    return e;
                }
                file_arc.lock().offset = off.saturating_add(n as u64);
            }
            n as i64
        }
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

    let mut kbuf = vec![0u8; len];
    if let Err(e) = uaccess::copy_from_user(&proc.address_space, buf_ptr, &mut kbuf) {
        return e;
    }

    match target {
        FdTarget::ConsoleStdout | FdTarget::ConsoleStderr => {
            // 将 Ring 3 控制台输出镜像至 GOP 双缓冲控制台与 COM1 串口
            if let Ok(s) = core::str::from_utf8(&kbuf) {
                kprint!("{}", s);
            } else {
                for &b in &kbuf {
                    if b.is_ascii_graphic() || b == b' ' || b == b'\n' || b == b'\t' {
                        kprint!("{}", b as char);
                    }
                }
            }
            len as i64
        }
        FdTarget::ConsoleStdin => EBADF,
        FdTarget::VfsFile(file_arc) => {
            let (path, off) = {
                let f = file_arc.lock();
                (f.path.clone(), f.offset)
            };
            let written = match vfs::write_at(&path, off, &kbuf) {
                Ok(n) => n,
                Err(e) => return vfs_err_to_errno(e),
            };
            file_arc.lock().offset = off.saturating_add(written as u64);
            written as i64
        }
    }
}

fn sys_open(proc: &UserProcess, path_ptr: u64, flags: u32, mode: u16) -> i64 {
    let raw_path = match uaccess::copy_user_str(&proc.address_space, path_ptr, uaccess::MAX_USER_STR_LEN) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let norm_path = match vfs::normalize_path(&raw_path) {
        Ok(p) => p,
        Err(e) => return vfs_err_to_errno(e),
    };

    let acc = flags & O_ACCMODE;
    let want_read = acc == O_RDONLY || acc == O_RDWR;
    let want_write = acc == O_WRONLY || acc == O_RDWR;

    match vfs::stat(&norm_path) {
        Ok(meta) => {
            if meta.file_type == FileType::Dir {
                return EISDIR;
            }
            if want_write && (flags & O_TRUNC) != 0
                && let Err(e) = vfs::truncate(&norm_path, 0)
            {
                return vfs_err_to_errno(e);
            }
        }
        Err(VfsError::NotFound) if (flags & O_CREAT) != 0 => {
            let create_mode = if mode == 0 { 0o644 } else { mode & 0o777 };
            if let Err(e) = vfs::create(&norm_path, create_mode) {
                return vfs_err_to_errno(e);
            }
        }
        Err(e) => return vfs_err_to_errno(e),
    }

    let mut rights = CapRights::STAT | CapRights::DERIVE | CapRights::REVOKE;
    if want_read {
        rights |= CapRights::READ;
    }
    if want_write {
        rights |= CapRights::WRITE;
    }

    let token_id = cap::create_root_token(rights);
    let target = FdTarget::VfsFile(Arc::new(IrqSpinLock::new(OpenVfsFile {
        path: norm_path,
        offset: 0,
        open_flags: flags,
    })));

    match proc.cap_table.lock().alloc_fd(token_id, target) {
        Ok(fd) => fd as i64,
        Err(e) => {
            cap::release_token(token_id);
            cap_err_to_errno(e)
        }
    }
}

fn sys_close(proc: &UserProcess, fd_raw: u64) -> i64 {
    let Ok(fd) = usize::try_from(fd_raw) else {
        return EBADF;
    };
    match proc.cap_table.lock().close(fd) {
        Ok(()) => 0,
        Err(e) => cap_err_to_errno(e),
    }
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
            let path = file_arc.lock().path.clone();
            match vfs::stat(&path) {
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
        Err(_) => ENOMEM,
    }
}

fn sys_fork(parent: &Arc<UserProcess>, parent_frame: &SyscallFrame) -> i64 {
    let child_as = match parent.address_space.lock().clone_cow() {
        Ok(a) => a,
        Err(_) => return ENOMEM,
    };
    let child_pml4 = child_as.pml4_phys();
    let child_pcid = child_as.pcid();
    let child_caps = parent.cap_table.lock().clone_for_fork();

    let child_proc = Arc::new(UserProcess::new(parent.pid(), child_as, child_caps));
    let mut child_frame = *parent_frame;
    child_frame.rax = 0; // fork() 在子进程中返回 0

    let child_name = String::from("user-fork");
    let child_tid = match sched::spawn_user_task(
        &child_name,
        child_pml4,
        child_pcid,
        Arc::clone(&child_proc),
        move || {
            let local_frame = child_frame;
            // SAFETY: 当前已运行于子进程独立的 CR3/PML4、PCID、TSS.RSP0 与受保护内核栈上。
            unsafe {
                syscall::return_to_usermode_iretq(&local_frame as *const SyscallFrame);
            }
        },
    ) {
        Ok(tid) => tid,
        Err(_) => return ENOMEM,
    };

    parent.register_child(child_tid);
    child_tid as i64
}

fn sys_waitpid(proc: &Arc<UserProcess>, target_pid: i64, status_ptr: u64) -> i64 {
    let (waited_pid, exit_code) = match user::waitpid_for_parent(proc.pid(), target_pid, Some(proc)) {
        Ok(pair) => pair,
        Err(e) => return e,
    };

    if status_ptr != 0 {
        let bytes = exit_code.to_le_bytes();
        if let Err(e) = uaccess::copy_to_user(&proc.address_space, status_ptr, &bytes) {
            return e;
        }
    }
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

    let req_mask = CapRights::from_bits_truncate(mask_bits);
    let (child_token, new_rights) = match cap::derive_token(parent_token, req_mask) {
        Ok(v) => v,
        Err(CapError::Revoked) => {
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
        Err(e) => return cap_err_to_errno(e),
    };

    // 为派生出的文件能力句柄创建独立的读取/写入游标（初始 offset=0），避免无 lseek 时读到末尾
    let child_target = match parent_target {
        FdTarget::VfsFile(orig_arc) => {
            let orig = orig_arc.lock();
            FdTarget::VfsFile(Arc::new(IrqSpinLock::new(OpenVfsFile {
                path: orig.path.clone(),
                offset: 0,
                open_flags: orig.open_flags,
            })))
        }
        other => other,
    };

    match proc.cap_table.lock().alloc_fd(child_token, child_target) {
        Ok(new_fd) => {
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
        Err(e) => {
            cap::release_token(child_token);
            cap_err_to_errno(e)
        }
    }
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
