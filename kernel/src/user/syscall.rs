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
//! - `87`  `SYS_UNLINK(path_ptr, expected_ino)`（支持可选 inode-bound 清理；能力模式下被 `ECAPMODE` 拒绝）
//! - `200` `SYS_CAP_DERIVE(fd, rights_mask)`
//! - `201` `SYS_CAP_REVOKE(fd)`
//! - `202` `SYS_CAP_RIGHTS(fd)`
//! - `203` `SYS_CAP_ENTER()`（不可逆进入 Capsicum 能力模式，禁止全局路径访问）

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::arch::syscall::SyscallFrame;
use crate::fs::vfs::{self, FileType, VfsError};
use crate::mm::vma::VmaFlags;
use crate::mm::vmm::VmmError;
use crate::sched;
use crate::sync::TaskMutex;
use crate::user::cap::{self, AuditEventKind, CapError, CapRights, FdTarget, OpenFileInner};
use crate::user::{self, UserProcess, uaccess};
use crate::kprint;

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
pub const SYS_UNLINK: u64 = 87;
pub const SYS_CAP_DERIVE: u64 = 200;
pub const SYS_CAP_REVOKE: u64 = 201;
pub const SYS_CAP_RIGHTS: u64 = 202;
pub const SYS_CAP_ENTER: u64 = 203;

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
/// FreeBSD Capsicum 能力模式拒绝错误码（禁止全局路径环境权限访问）。
pub const ECAPMODE: i64 = -94;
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
        CapError::QuotaExceeded => ENOMEM,
        CapError::MaxDepth => EINVAL,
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
        SYS_UNLINK => sys_unlink(&proc, a1, a2),
        SYS_CAP_DERIVE => sys_cap_derive(&proc, a1, a2 as u32),
        SYS_CAP_REVOKE => sys_cap_revoke(&proc, a1),
        SYS_CAP_RIGHTS => sys_cap_rights(&proc, a1),
        SYS_CAP_ENTER => sys_cap_enter(&proc),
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

    let mut kbuf = [0u8; IO_BOUNCE_SIZE];
    match target {
        FdTarget::ConsoleStdout | FdTarget::ConsoleStderr => {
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
            total as i64
        }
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
            if want_write && want_trunc
                && let Err(e) = resolved.fs.truncate(&resolved.rel_path, 0)
            {
                cap::release_token(token_id);
                proc.cap_table.lock().cancel_reserved_fd(fd);
                return vfs_err_to_errno(e);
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
                Ok(m) => m,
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

    let child_proc = Arc::new(UserProcess::new_with_cap_mode(
        parent.pid(),
        child_as,
        child_caps,
        parent.in_cap_mode(),
    ));
    let mut child_frame = *parent_frame;
    child_frame.rax = 0; // fork() 在子进程中返回 0

    let child_tid = match sched::spawn_user_task(
        "user-fork",
        child_pml4,
        child_pcid,
        Arc::clone(&child_proc),
        child_frame,
    ) {
        Ok(tid) => tid,
        Err(_) => return ENOMEM,
    };

    parent.register_child(child_tid);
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
        Ok(()) => 0,
        Err(e) => vfs_err_to_errno(e),
    }
}
