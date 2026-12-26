//! Linux x86_64 ABI 系统调用分发器（仅对 `AbiPersonality::Linux` 进程生效）。
//!
//! 安全边界：
//! - 严格隔离：绝不向 Linux 进程暴露 VexelOS 原生特权号（`200..=235` 等）；
//! - 严禁伪装成功：所有未实现系统调用一律明确返回 `-ENOSYS (-38)`；
//! - 完整复用现有 `BranchContext`（含 `/workspace` RW、`/inputs` RO `-EROFS`、`/tmp` RW、`/bin` & `/usr/bin` RO）、
//!   `SandboxMemAccount` 硬内存配额、Capsicum 能力模式与 `ExecutionReceipt.sec_denies` 审计链路。

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::agent::branch::{self, BranchRoute};
use crate::agent::checkout::{self, CheckoutError};
use crate::arch::pit;
use crate::arch::syscall::SyscallFrame;
use crate::fs::vfs::{self, DirEntry, FileType, Metadata, VfsError};
use crate::mm::addr::PAGE_SIZE_4K;
use crate::mm::address_space::PrivateFilePages;
use crate::mm::vma::VmaFlags;
use crate::mm::vmm::VmmError;
use crate::net::tcp;
use crate::sched;
use crate::sync::TaskMutex;
use crate::user::cap::{self, AuditEventKind, CapRights, FdTarget, OpenFileInner, PseudoDevKind};
use crate::user::ipc;
use crate::user::linux::{self, signal};
use crate::user::{self, UserProcess, uaccess};

use super::{
    EACCES, EBADF, EBUSY, ECAPMODE, EEXIST, EFAULT, EINVAL, EISDIR, EMFILE, ENODEV, ENOENT, ENOMEM,
    ENOSYS, ENOTDIR, EPERM, EROFS, ESTALE, IO_BOUNCE_SIZE, MAX_IO_CHUNK, PROT_ALLOWED, PROT_EXEC,
    PROT_READ, PROT_WRITE, READ_SYSCALL_COUNT, cap_err_to_errno, checkout_err_to_errno, fs,
    lookup_and_check_fd, mm, proc_ipc, vfs_err_to_errno,
};

// Linux 额外错误码
const ENOTTY: i64 = -25;
const ESPIPE: i64 = -29;
const ERANGE: i64 = -34;
const ENOTEMPTY: i64 = -39;

// Linux x86_64 open / openat 标志位
const LINUX_O_ACCMODE: u32 = 0o3;
const LINUX_O_RDONLY: u32 = 0o0;
const LINUX_O_WRONLY: u32 = 0o1;
const LINUX_O_RDWR: u32 = 0o2;
const LINUX_O_CREAT: u32 = 0o100;
const LINUX_O_EXCL: u32 = 0o200;
const LINUX_O_TRUNC: u32 = 0o1000;
const LINUX_O_APPEND: u32 = 0o2000;
const LINUX_O_NONBLOCK: u32 = 0o4000;
const LINUX_O_DIRECTORY: u32 = 0o200000;
const LINUX_O_CLOEXEC: u32 = 0o2000000;

const AT_FDCWD: i32 = -100;
const AT_SYMLINK_NOFOLLOW: u32 = 0x100;
const AT_REMOVEDIR: u32 = 0x200;
const AT_NO_AUTOMOUNT: u32 = 0x800;
const AT_EMPTY_PATH: u32 = 0x1000;

// Linux mmap 标志位
const LINUX_MAP_SHARED: u64 = 0x01;
const LINUX_MAP_PRIVATE: u64 = 0x02;
const LINUX_MAP_FIXED: u64 = 0x10;
const LINUX_MAP_ANONYMOUS: u64 = 0x20;
const LINUX_MAP_FIXED_NOREPLACE: u64 = 0x10_0000;

// Linux fcntl 命令
const F_DUPFD: u64 = 0;
const F_GETFD: u64 = 1;
const F_SETFD: u64 = 2;
const F_GETFL: u64 = 3;
const F_SETFL: u64 = 4;
const F_DUPFD_CLOEXEC: u64 = 1030;
const FD_CLOEXEC: u64 = 1;

// Linux ioctl 常用 TTY 命令
const TCGETS: u64 = 0x5401;
const TIOCGWINSZ: u64 = 0x5413;

// Linux lseek whence
const SEEK_SET: u64 = 0;
const SEEK_CUR: u64 = 1;
const SEEK_END: u64 = 2;

// Linux wait4 options
const WNOHANG: u64 = 1;

// Linux clone 标志
const CLONE_VM: u64 = 0x0000_0100;
const CLONE_FS: u64 = 0x0000_0200;
const CLONE_FILES: u64 = 0x0000_0400;
const CLONE_SIGHAND: u64 = 0x0000_0800;
const CLONE_THREAD: u64 = 0x0001_0000;

// Linux arch_prctl 操作码
#[cfg(target_arch = "x86_64")]
const ARCH_SET_FS: u64 = 0x1002;
#[cfg(target_arch = "x86_64")]
const ARCH_GET_FS: u64 = 0x1003;

// Linux x86_64 struct stat (144 字节)
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct LinuxStat {
    st_dev: u64,
    st_ino: u64,
    st_nlink: u64,
    st_mode: u32,
    st_uid: u32,
    st_gid: u32,
    __pad0: u32,
    st_rdev: u64,
    st_size: i64,
    st_blksize: i64,
    st_blocks: i64,
    st_atime: i64,
    st_atime_nsec: i64,
    st_mtime: i64,
    st_mtime_nsec: i64,
    st_ctime: i64,
    st_ctime_nsec: i64,
    __unused: [i64; 3],
}

const _: () = assert!(core::mem::size_of::<LinuxStat>() == 144);

#[repr(C)]
#[derive(Clone, Copy)]
struct LinuxUtsname {
    sysname: [u8; 65],
    nodename: [u8; 65],
    release: [u8; 65],
    version: [u8; 65],
    machine: [u8; 65],
    domainname: [u8; 65],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct LinuxTimespec {
    tv_sec: i64,
    tv_nsec: i64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct LinuxIovec {
    iov_base: u64,
    iov_len: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct LinuxPollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct LinuxWinsize {
    ws_row: u16,
    ws_col: u16,
    ws_xpixel: u16,
    ws_ypixel: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct LinuxRlimit64 {
    rlim_cur: u64,
    rlim_max: u64,
}

/// Linux x86_64 系统调用分发入口（由 `syscall_dispatch` 在 `proc.personality() == Linux` 时按值移交 `Arc<UserProcess>` 调用）。
#[inline(never)]
pub(super) fn dispatch_linux(proc: Arc<UserProcess>, frame: &mut SyscallFrame) {
    let nr = frame.nr();
    let a1 = frame.arg1();
    let a2 = frame.arg2();
    let a3 = frame.arg3();
    let a4 = frame.arg4();
    let a5 = frame.arg5();
    let a6 = frame.arg6();

    if nr == 60 || nr == 231 {
        linux::exit_thread(proc, a1 as u8 as i32, nr == 231);
    }
    #[cfg(target_arch = "x86_64")]
    if nr == 15 {
        signal::sigreturn(proc, frame.sp());
    }

    let ret = match nr {
        // --- I/O & FD ---
        0 => {
            READ_SYSCALL_COUNT.fetch_add(1, Ordering::Relaxed);
            fs::sys_read(&proc, a1, a2, a3)
        }
        1 => linux_write(&proc, a1, a2, a3),
        2 => linux_openat(&proc, AT_FDCWD as u64, a1, a2 as u32, a3 as u16),
        3 => fs::sys_close(&proc, a1),
        4 => linux_stat_path(&proc, AT_FDCWD as u64, a1, a2, 0),
        6 => linux_stat_path(&proc, AT_FDCWD as u64, a1, a2, AT_SYMLINK_NOFOLLOW),
        5 => linux_fstat(&proc, a1, a2),
        7 => linux_poll(&proc, a1, a2, a3 as i32),
        8 => linux_lseek(&proc, a1, a2 as i64, a3),
        16 => linux_ioctl(&proc, a1, a2, a3),
        17 => linux_pread64(&proc, a1, a2, a3, a4 as i64),
        18 => linux_pwrite64(&proc, a1, a2, a3, a4 as i64),
        19 => linux_readv(&proc, a1, a2, a3),
        20 => linux_writev(&proc, a1, a2, a3),
        21 => linux_faccessat(&proc, AT_FDCWD as u64, a1, a2 as u32),
        22 => linux_pipe2(&proc, a1, 0),
        32 => linux_dup(&proc, a1),
        33 => linux_dup2(&proc, a1, a2),
        72 => linux_fcntl(&proc, a1, a2, a3),
        77 => linux_ftruncate(&proc, a1, a2 as i64),
        79 => linux_getcwd(&proc, a1, a2),
        80 => linux_chdir(&proc, a1),
        81 => linux_fchdir(&proc, a1),
        82 => linux_renameat2(&proc, AT_FDCWD as u64, a1, AT_FDCWD as u64, a2, 0),
        83 => linux_mkdirat(&proc, AT_FDCWD as u64, a1, a2 as u16),
        84 => linux_unlinkat(&proc, AT_FDCWD as u64, a1, AT_REMOVEDIR),
        87 => linux_unlinkat(&proc, AT_FDCWD as u64, a1, 0),
        89 => linux_readlinkat(&proc, AT_FDCWD as u64, a1, a2, a3),
        90 => linux_chmod(&proc, a1, a2 as u16),
        95 => 0o022, // umask: 返回默认 0o022
        217 => linux_getdents64(&proc, a1, a2, a3),
        257 => linux_openat(&proc, a1, a2, a3 as u32, a4 as u16),
        258 => linux_mkdirat(&proc, a1, a2, a3 as u16),
        262 => linux_stat_path(&proc, a1, a2, a3, a4 as u32),
        263 => linux_unlinkat(&proc, a1, a2, a3 as u32),
        264 => linux_renameat2(&proc, a1, a2, a3, a4, 0),
        267 => linux_readlinkat(&proc, a1, a2, a3, a4),
        269 | 439 => linux_faccessat(&proc, a1, a2, a3 as u32),
        280 => linux_utimensat(&proc, a1, a2, a3, a4 as u32),
        292 => linux_dup3(&proc, a1, a2, a3 as u32),
        293 => linux_pipe2(&proc, a1, a2 as u32),
        316 => linux_renameat2(&proc, a1, a2, a3, a4, a5 as u32),

        // --- 内存管理 ---
        9 => linux_mmap(&proc, a1, a2, a3, a4, a5 as i64, a6),
        10 => linux_mprotect(&proc, a1, a2, a3),
        11 => linux_munmap(&proc, a1, a2),
        12 => linux_brk(&proc, a1),
        25 => ENOMEM, // mremap: 返回 -ENOMEM 引导 musl 安全回退至 mmap+memcpy
        26 => mm::sys_msync(&proc, a1, a2, a3),
        28 => linux_madvise(a1, a2, a3),

        // --- 信号、调度、时间、身份、进程、TLS、随机 ---
        13 => signal::sigaction(&proc, a1, a2, a3, a4),
        14 => signal::sigmask(&proc, a1, a2, a3, a4),
        24 => {
            sched::yield_now();
            0
        }
        35 => linux_nanosleep(&proc, a1, a2),
        39 => proc.pid() as i64,
        56 if a1 & CLONE_THREAD != 0 => linux::clone_thread(&proc, frame, a1, a2, a3, a4, a5),
        56 => linux_clone(&proc, frame, a1, a2),
        57 => proc_ipc::sys_fork(&proc, frame),
        58 => proc_ipc::fork_process(&proc, frame, true),
        59 if proc.linux.live_workers.load(Ordering::Acquire) != 0 => EBUSY,
        59 => linux_execve(&proc, frame, a1, a2, a3),
        61 => linux_wait4(&proc, a1 as i32 as i64, a2, a3 as u32 as u64, a4),
        62 => signal::kill(&proc, a1 as i32, None, a2 as u32),
        63 => linux_uname(&proc, a1),
        102 | 104 | 107 | 108 => 0, // getuid/getgid/geteuid/getegid
        110 => proc.parent_pid() as i64,
        109 => signal::pgid(&proc, a1 as i32, Some(a2 as i32)),
        111 => proc.linux.pgid.load(Ordering::Acquire) as i64,
        121 => signal::pgid(&proc, a1 as i32, None),
        158 => linux_arch_prctl(&proc, a1, a2),
        186 => sched::current_tid_lockfree() as i64,
        200 => signal::kill(&proc, -1, Some(a1 as u32), a2 as u32),
        202 => linux::futex(&proc, a1, a2 as u32, a3 as u32, a4, a6 as u32),
        218 => {
            sched::current_linux_thread().unwrap().clear_tid.store(a1, Ordering::Release);
            sched::current_tid_lockfree() as i64
        }
        230 if matches!(a1, 0 | 1) && a2 == 0 => linux_nanosleep(&proc, a3, a4),
        234 if a1 as i32 <= 0 => EINVAL,
        234 => signal::kill(&proc, a1 as i32, Some(a2 as u32), a3 as u32),
        228 => linux_clock_gettime(&proc, a1 as i32, a2),
        273 => {
            // set_robust_list(head, len)
            if a2 == 24 { 0 } else { EINVAL }
        }
        302 => linux_prlimit64(&proc, a1 as i32, a2 as u32, a3, a4),
        318 => linux_getrandom(&proc, a1, a2, a3 as u32),

        // 所有未实现 Linux syscall 一律明确返回 -ENOSYS，严禁伪装成功
        _ => ENOSYS,
    };

    if proc.is_killed() {
        let code = proc.kill_exit_code();
        drop(proc);
        user::terminate_current_user_task(code);
    }
    // execve (59) 成功后已将新映像入口帧完整写入 frame，绝不覆写其入口寄存器（如 RV64 a0=argc 或 Linux rdx=0）
    if nr == 59 && ret == 0 {
        return;
    }
    frame.set_ret(ret);
    #[cfg(target_arch = "x86_64")]
    if let Err(code) = signal::syscall_return(&proc, frame, nr, ret) {
        drop(proc);
        user::terminate_current_user_task(code);
    }
}

// ============================================================================
// 路径解析与 BranchContext / Session View 统一辅助
// ============================================================================

fn vfs_err_linux(e: VfsError) -> i64 {
    match e {
        VfsError::NotEmpty => ENOTEMPTY,
        other => vfs_err_to_errno(other),
    }
}

fn checkout_err_linux(e: CheckoutError) -> i64 {
    match e {
        CheckoutError::NotEmpty => ENOTEMPTY,
        other => checkout_err_to_errno(other),
    }
}

fn record_escape_deny(proc: &UserProcess, branch_id: u64, req: CapRights, reason: &'static str) {
    cap::record_cap_event(
        proc.pid(),
        AuditEventKind::CapModeDenied,
        -1,
        branch_id,
        CapRights::EMPTY,
        req,
        reason,
    );
}

fn join_base_and_rel(base: &str, raw_rel: &str) -> String {
    if raw_rel.starts_with('/') {
        return String::from(raw_rel);
    }
    if base == "/" || base.is_empty() {
        alloc::format!("/{}", raw_rel)
    } else {
        alloc::format!("{}/{}", base.trim_end_matches('/'), raw_rel)
    }
}

/// 将 `(dirfd, raw_path)` 组合为绝对逻辑路径（尚未穿越 `BranchContext` 视图，保留原始 `..` 供逃逸检测）。
fn resolve_dirfd_path(proc: &UserProcess, dirfd_raw: u64, raw_path: &str) -> Result<String, i64> {
    if raw_path.is_empty() {
        return Err(ENOENT);
    }
    if raw_path.starts_with('/') {
        return Ok(String::from(raw_path));
    }
    let dirfd = dirfd_raw as i32;
    if dirfd == AT_FDCWD {
        let cwd = proc.cwd();
        return Ok(join_base_and_rel(&cwd, raw_path));
    }
    if dirfd < 0 {
        return Err(EBADF);
    }
    let (_, target) = lookup_and_check_fd(proc, dirfd as u64, CapRights::READ, "linux_dirfd")?;
    let FdTarget::VfsFile(file_arc) = target else {
        return Err(ENOTDIR);
    };
    let f = file_arc.lock();
    if f.file_type != FileType::Dir {
        return Err(ENOTDIR);
    }
    let base = if let Some(ref vp) = f.virtual_path {
        vp.clone()
    } else if f.mountpoint == "/" {
        if f.rel_path.is_empty() {
            String::from("/")
        } else {
            alloc::format!("/{}", f.rel_path)
        }
    } else if f.rel_path.is_empty() {
        f.mountpoint.clone()
    } else {
        alloc::format!("{}/{}", f.mountpoint, f.rel_path)
    };
    Ok(join_base_and_rel(&base, raw_path))
}

fn ensure_checkout_tmp_dir(branch_id: u64, rel_path: &str) {
    if rel_path == ".tmp" || rel_path.starts_with(".tmp/") {
        let _ = checkout::mkdir_in_checkout(branch_id, ".tmp", 0o755, false);
    }
}

fn stat_from_meta(meta: &Metadata) -> LinuxStat {
    let st_dev = match meta.fs_type {
        "initrd" => 1,
        "procfs" => 2,
        "ext4" => 3,
        "checkout" => 4,
        _ => 5,
    };
    let type_bits: u32 = match meta.file_type {
        FileType::File => 0o100000,
        FileType::Dir => 0o040000,
        FileType::CharDev => 0o020000,
        FileType::Symlink => 0o120000,
    };
    LinuxStat {
        st_dev,
        st_ino: meta.ino,
        st_nlink: meta.nlink.max(1) as u64,
        st_mode: type_bits | ((meta.mode as u32) & 0o7777),
        st_uid: 0,
        st_gid: 0,
        __pad0: 0,
        st_rdev: 0,
        st_size: meta.size as i64,
        st_blksize: 4096,
        st_blocks: meta.size.div_ceil(512) as i64,
        ..LinuxStat::default()
    }
}

fn copy_stat_to_user(proc: &UserProcess, ptr: u64, st: &LinuxStat) -> i64 {
    let raw = unsafe {
        core::slice::from_raw_parts(
            (st as *const LinuxStat) as *const u8,
            core::mem::size_of::<LinuxStat>(),
        )
    };
    match uaccess::copy_to_user(&proc.address_space, ptr, raw) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

fn check_host_pseudo_dev(abs_path: &str) -> Option<PseudoDevKind> {
    match abs_path {
        "/dev/null" => Some(PseudoDevKind::Null),
        "/dev/zero" => Some(PseudoDevKind::Zero),
        "/dev/urandom" | "/dev/random" => Some(PseudoDevKind::Urandom),
        _ => None,
    }
}

// ============================================================================
// I/O 与文件系统系统调用
// ============================================================================

#[inline(never)]
fn linux_write(proc: &UserProcess, fd: u64, buf_ptr: u64, len_u64: u64) -> i64 {
    // 仅轻查 FD 目标以处理 O_APPEND，将权威 Capsicum 权限校验与审计留给 fs::sys_write 单次完成，避免拒绝审计/sec_denies 双计
    if let Ok(fd_idx) = usize::try_from(fd) {
        let file_arc_opt = {
            let tbl = proc.cap_table.lock();
            match tbl.get(fd_idx) {
                Some(entry)
                    if cap::check_rights(entry.token_id, CapRights::WRITE).is_ok() =>
                {
                    match &entry.target {
                        FdTarget::VfsFile(f) => Some(Arc::clone(f)),
                        _ => None,
                    }
                }
                _ => None,
            }
        };
        if let Some(file_arc) = file_arc_opt {
            let mut f = file_arc.lock();
            if (f.open_flags & LINUX_O_APPEND) != 0
                && let Ok(meta) = f.fs.stat_bound(&f.rel_path, f.ino)
            {
                f.offset = meta.size;
            }
        }
    }
    fs::sys_write(proc, fd, buf_ptr, len_u64)
}

#[inline(never)]
fn linux_pread64(proc: &UserProcess, fd: u64, buf_ptr: u64, len_u64: u64, offset: i64) -> i64 {
    if offset < 0 {
        return EINVAL;
    }
    let (_, target) = match lookup_and_check_fd(proc, fd, CapRights::READ, "linux_pread64") {
        Ok(v) => v,
        Err(e) => return e,
    };
    let len = (len_u64 as usize).min(MAX_IO_CHUNK);
    if len == 0 {
        return 0;
    }
    let FdTarget::VfsFile(file_arc) = target else {
        return ESPIPE;
    };
    let alloc_sz = len.min(IO_BOUNCE_SIZE);
    let mut kbuf = Vec::new();
    if kbuf.try_reserve_exact(alloc_sz).is_err() {
        return ENOMEM;
    }
    kbuf.resize(alloc_sz, 0);
    let mut f = file_arc.lock();
    let mut total = 0usize;
    let mut cur_off = offset as u64;
    while total < len {
        let chunk = (len - total).min(alloc_sz);
        let n = {
            let OpenFileInner {
                ref fs,
                ref rel_path,
                ino,
                ref mut proc_snapshot,
                ..
            } = *f;
            match fs.read_bound_with_snapshot(
                rel_path,
                ino,
                cur_off,
                &mut kbuf[..chunk],
                proc_snapshot,
            ) {
                Ok(n) => n,
                Err(e) => {
                    return if total > 0 {
                        total as i64
                    } else {
                        vfs_err_linux(e)
                    };
                }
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
        cur_off = cur_off.saturating_add(n as u64);
        total += n;
        if n < chunk {
            break;
        }
    }
    total as i64
}

#[inline(never)]
fn linux_pwrite64(proc: &UserProcess, fd: u64, buf_ptr: u64, len_u64: u64, offset: i64) -> i64 {
    if offset < 0 {
        return EINVAL;
    }
    let (_, target) = match lookup_and_check_fd(proc, fd, CapRights::WRITE, "linux_pwrite64") {
        Ok(v) => v,
        Err(e) => return e,
    };
    let len = (len_u64 as usize).min(MAX_IO_CHUNK);
    if len == 0 {
        return 0;
    }
    let FdTarget::VfsFile(file_arc) = target else {
        return ESPIPE;
    };
    let alloc_sz = len.min(IO_BOUNCE_SIZE);
    let mut kbuf = Vec::new();
    if kbuf.try_reserve_exact(alloc_sz).is_err() {
        return ENOMEM;
    }
    kbuf.resize(alloc_sz, 0);
    let f = file_arc.lock();
    let mut total = 0usize;
    let mut cur_off = offset as u64;
    while total < len {
        let chunk = (len - total).min(alloc_sz);
        let Some(src_va) = buf_ptr.checked_add(total as u64) else {
            return if total > 0 { total as i64 } else { EFAULT };
        };
        if let Err(e) = uaccess::copy_from_user(&proc.address_space, src_va, &mut kbuf[..chunk]) {
            return if total > 0 { total as i64 } else { e };
        }
        let written = match f.fs.write_bound(&f.rel_path, f.ino, cur_off, &kbuf[..chunk]) {
            Ok(n) => n,
            Err(e) => {
                return if total > 0 {
                    total as i64
                } else {
                    vfs_err_linux(e)
                };
            }
        };
        cur_off = cur_off.saturating_add(written as u64);
        total += written;
        if written < chunk {
            break;
        }
    }
    total as i64
}

#[inline(never)]
fn linux_readv(proc: &UserProcess, fd: u64, iov_ptr: u64, iovcnt: u64) -> i64 {
    let count = iovcnt as i64;
    if !(0..=1024).contains(&count) {
        return EINVAL;
    }
    let mut total: i64 = 0;
    for i in 0..(count as u64) {
        let Some(elem_va) = iov_ptr.checked_add(i * 16) else {
            return if total > 0 { total } else { EFAULT };
        };
        let mut raw = [0u8; 16];
        if let Err(e) = uaccess::copy_from_user(&proc.address_space, elem_va, &mut raw) {
            return if total > 0 { total } else { e };
        }
        let iov = LinuxIovec {
            iov_base: u64::from_le_bytes(raw[0..8].try_into().unwrap()),
            iov_len: u64::from_le_bytes(raw[8..16].try_into().unwrap()),
        };
        if iov.iov_len == 0 {
            continue;
        }
        let n = fs::sys_read(proc, fd, iov.iov_base, iov.iov_len);
        if n < 0 {
            return if total > 0 { total } else { n };
        }
        total += n;
        if (n as u64) < iov.iov_len {
            break;
        }
    }
    total
}

#[inline(never)]
fn linux_writev(proc: &UserProcess, fd: u64, iov_ptr: u64, iovcnt: u64) -> i64 {
    let count = iovcnt as i64;
    if !(0..=1024).contains(&count) {
        return EINVAL;
    }
    let mut total: i64 = 0;
    for i in 0..(count as u64) {
        let Some(elem_va) = iov_ptr.checked_add(i * 16) else {
            return if total > 0 { total } else { EFAULT };
        };
        let mut raw = [0u8; 16];
        if let Err(e) = uaccess::copy_from_user(&proc.address_space, elem_va, &mut raw) {
            return if total > 0 { total } else { e };
        }
        let iov = LinuxIovec {
            iov_base: u64::from_le_bytes(raw[0..8].try_into().unwrap()),
            iov_len: u64::from_le_bytes(raw[8..16].try_into().unwrap()),
        };
        if iov.iov_len == 0 {
            continue;
        }
        let n = linux_write(proc, fd, iov.iov_base, iov.iov_len);
        if n < 0 {
            return if total > 0 { total } else { n };
        }
        total += n;
        if (n as u64) < iov.iov_len {
            break;
        }
    }
    total
}

#[inline(never)]
fn linux_openat(
    proc: &UserProcess,
    dirfd_raw: u64,
    path_ptr: u64,
    flags: u32,
    mode: u16,
) -> i64 {
    if proc.in_cap_mode() {
        cap::record_cap_event(
            proc.pid(),
            AuditEventKind::CapModeDenied,
            -1,
            0,
            CapRights::EMPTY,
            CapRights::EMPTY,
            "LINUX_CAPMODE_OPENAT",
        );
        return ECAPMODE;
    }

    let raw_path =
        match uaccess::copy_user_str(&proc.address_space, path_ptr, uaccess::MAX_USER_STR_LEN) {
            Ok(s) => s,
            Err(e) => return e,
        };
    let mut full_path = match resolve_dirfd_path(proc, dirfd_raw, &raw_path) {
        Ok(p) => p,
        Err(e) => return e,
    };

    let acc = flags & LINUX_O_ACCMODE;
    if acc == 3 {
        return EINVAL;
    }
    let want_read = acc == LINUX_O_RDONLY || acc == LINUX_O_RDWR;
    let want_write = acc == LINUX_O_WRONLY || acc == LINUX_O_RDWR;
    let want_creat = (flags & LINUX_O_CREAT) != 0;
    let want_excl = (flags & LINUX_O_EXCL) != 0;
    let want_trunc = (flags & LINUX_O_TRUNC) != 0;
    let want_dir = (flags & LINUX_O_DIRECTORY) != 0;
    let cloexec = (flags & LINUX_O_CLOEXEC) != 0;

    let open_pseudo_dev = |kind: PseudoDevKind| -> i64 {
        if want_dir {
            return ENOTDIR;
        }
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
        proc.cap_table
            .lock()
            .commit_reserved_fd_ex(fd, token_id, FdTarget::PseudoDev(kind), cloexec);
        fd as i64
    };

    // 分支/会话隔离视图路由
    let mut target_host_path: Option<(String, bool, Option<String>)> = None; // (vfs_abs_path, force_ro, virtual_path)
    if let Some(bctx) = proc.branch_ctx() {
        if full_path == "/proc/self/exe" {
            let exe = proc.exe_path();
            if exe.starts_with("/workspace/") {
                if want_write || want_creat || want_trunc {
                    return EROFS;
                }
                full_path = exe;
            }
        }
        let allow_ro_bin = !want_write && !want_creat && !want_trunc;
        match branch::route_posix_path(&bctx, &full_path, allow_ro_bin) {
            BranchRoute::BranchRel {
                branch_id,
                rel_path,
            } => {
                ensure_checkout_tmp_dir(branch_id, &rel_path);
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
                let allow_dir = !want_write && !want_creat && !want_trunc;
                let opened = match checkout::open_node_by_id(
                    branch_id,
                    &rel_path,
                    want_write,
                    want_creat,
                    want_excl,
                    want_trunc,
                    allow_dir,
                    mode,
                    true,
                ) {
                    Ok(f) => f,
                    Err(e) => {
                        cap::release_token(token_id);
                        proc.cap_table.lock().cancel_reserved_fd(fd);
                        if e == CheckoutError::AccessDenied
                            && checkout::classify_path(&rel_path).is_secret()
                        {
                            cap::record_cap_event(
                                proc.pid(),
                                AuditEventKind::SecretDenied,
                                -1,
                                branch_id,
                                CapRights::EMPTY,
                                if want_write {
                                    CapRights::WRITE
                                } else {
                                    CapRights::READ
                                },
                                "LINUX_BRANCH_SECRET_BLOCKED",
                            );
                        }
                        return checkout_err_linux(e);
                    }
                };
                if want_dir && opened.meta.file_type != FileType::Dir {
                    cap::release_token(token_id);
                    proc.cap_table.lock().cancel_reserved_fd(fd);
                    return ENOTDIR;
                }
                let vpath = if bctx.session_view {
                    if rel_path.is_empty() {
                        Some(String::from("/workspace"))
                    } else if let Some(tmp_rest) = rel_path.strip_prefix(".tmp/") {
                        Some(alloc::format!("/tmp/{}", tmp_rest))
                    } else if rel_path == ".tmp" {
                        Some(String::from("/tmp"))
                    } else {
                        Some(alloc::format!("/workspace/{}", rel_path))
                    }
                } else {
                    None
                };
                let target = FdTarget::VfsFile(Arc::new(TaskMutex::new(OpenFileInner {
                    fs: opened.fs,
                    mountpoint: String::from("/wt"),
                    rel_path: opened.rel_path,
                    ino: opened.meta.ino,
                    file_type: opened.meta.file_type,
                    offset: 0,
                    open_flags: flags,
                    proc_snapshot: None,
                    dir_cursor: 0,
                    virtual_path: vpath,
                })));
                proc.cap_table
                    .lock()
                    .commit_reserved_fd_ex(fd, token_id, target, cloexec);
                return fd as i64;
            }
            BranchRoute::ReadOnlyInputs { abs_path } => {
                if want_write || want_creat || want_trunc {
                    return EROFS;
                }
                let norm_v = vfs::normalize_path(&full_path).ok();
                target_host_path = Some((abs_path, true, norm_v));
            }
            BranchRoute::ReadOnlySysBin | BranchRoute::ReadOnlyProc => {
                if want_write || want_creat || want_trunc {
                    return EROFS;
                }
                target_host_path = Some((full_path.clone(), true, None));
            }
            BranchRoute::PseudoDev(kind) => return open_pseudo_dev(kind),
            BranchRoute::ProcSelfExe => {
                if want_write || want_creat || want_trunc {
                    return EROFS;
                }
                let exe = proc.exe_path();
                if exe.is_empty() {
                    return ENOENT;
                }
                target_host_path = Some((exe, true, None));
            }
            BranchRoute::EscapeDenied(reason) => {
                record_escape_deny(
                    proc,
                    bctx.branch_id,
                    if want_write {
                        CapRights::WRITE
                    } else {
                        CapRights::READ
                    },
                    reason,
                );
                return EACCES;
            }
            BranchRoute::Invalid => return EINVAL,
        }
    }

    let (vfs_path, force_ro, vpath_opt) = match target_host_path {
        Some(t) => t,
        None => {
            if let Ok(norm) = vfs::normalize_path(&full_path) {
                if let Some(kind) = check_host_pseudo_dev(&norm) {
                    return open_pseudo_dev(kind);
                }
                if norm == "/proc/self/exe" {
                    let exe = proc.exe_path();
                    if exe.is_empty() {
                        return ENOENT;
                    }
                    (exe, true, None)
                } else {
                    (full_path, false, None)
                }
            } else {
                (full_path, false, None)
            }
        }
    };

    let resolved = match vfs::resolve_from("/", &vfs_path) {
        Ok(r) => r,
        Err(e) => return vfs_err_linux(e),
    };
    if (force_ro || resolved.fs.read_only()) && (want_write || want_creat || want_trunc) {
        return EROFS;
    }

    // A proc fd link describes an existing capability. Never reopen its target
    // through the global namespace or derive fresh rights from the link.
    if resolved.mountpoint == "/proc" && resolved.rel_path.contains("/fd/") {
        return match resolved.fs.lookup(&resolved.rel_path) {
            Ok(_) => EACCES,
            Err(e) => vfs_err_linux(e),
        };
    }

    let mut rights = CapRights::STAT | CapRights::DERIVE | CapRights::REVOKE;
    if want_read {
        rights |= CapRights::READ;
        // Only executable libraries in the immutable system image can grant RX mappings.
        if resolved.fs.fs_type() == "initrd"
            && (resolved.abs_path.starts_with("/lib/") || resolved.abs_path.starts_with("/usr/lib/"))
            && resolved.fs.lookup(&resolved.rel_path)
                .is_ok_and(|m| m.file_type == FileType::File && m.mode & 0o111 != 0)
        {
            rights |= CapRights::EXEC;
        }
    }
    if want_write && !force_ro {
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

    let meta = match resolved.fs.lookup(&resolved.rel_path) {
        Ok(m) => {
            if want_creat && want_excl {
                cap::release_token(token_id);
                proc.cap_table.lock().cancel_reserved_fd(fd);
                return EEXIST;
            }
            if m.file_type == FileType::Dir {
                if want_write || want_creat || want_trunc {
                    cap::release_token(token_id);
                    proc.cap_table.lock().cancel_reserved_fd(fd);
                    return EISDIR;
                }
            } else if want_dir || resolved.trailing_slash {
                cap::release_token(token_id);
                proc.cap_table.lock().cancel_reserved_fd(fd);
                return ENOTDIR;
            }
            if want_write
                && resolved.mountpoint == "/mnt/ext4"
                && let Some(ext4) = crate::fs::mounted_ext4()
                && let Ok(ino_u32) = u32::try_from(m.ino)
                && ext4.is_inode_exec_mmap_active(ino_u32)
            {
                cap::release_token(token_id);
                proc.cap_table.lock().cancel_reserved_fd(fd);
                return EBUSY;
            }
            if want_write && want_trunc {
                if let Err(e) = resolved.fs.truncate(&resolved.rel_path, 0) {
                    cap::release_token(token_id);
                    proc.cap_table.lock().cancel_reserved_fd(fd);
                    return vfs_err_linux(e);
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
                    return vfs_err_linux(e);
                }
            }
        }
        Err(e) => {
            cap::release_token(token_id);
            proc.cap_table.lock().cancel_reserved_fd(fd);
            return vfs_err_linux(e);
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
        proc_snapshot: None,
        dir_cursor: 0,
        virtual_path: vpath_opt,
    })));
    proc.cap_table
        .lock()
        .commit_reserved_fd_ex(fd, token_id, target, cloexec);
    fd as i64
}

#[inline(never)]
fn linux_fstat(proc: &UserProcess, fd: u64, stat_ptr: u64) -> i64 {
    let (_, target) = match lookup_and_check_fd(proc, fd, CapRights::STAT, "linux_fstat") {
        Ok(v) => v,
        Err(e) => return e,
    };
    let st = match target {
        FdTarget::ConsoleStdin | FdTarget::ConsoleStdout | FdTarget::ConsoleStderr => LinuxStat {
            st_dev: 6,
            st_ino: 1,
            st_nlink: 1,
            st_mode: 0o020000 | 0o666,
            st_blksize: 4096,
            ..LinuxStat::default()
        },
        FdTarget::PseudoDev(_) => LinuxStat {
            st_dev: 6,
            st_ino: 2,
            st_nlink: 1,
            st_mode: 0o020000 | 0o666,
            st_blksize: 4096,
            ..LinuxStat::default()
        },
        FdTarget::BrokerChannel(_) => return EBADF,
        FdTarget::VfsFile(file_arc) => {
            let f = file_arc.lock();
            match f.fs.stat_bound(&f.rel_path, f.ino) {
                Ok(m) => stat_from_meta(&m),
                Err(e) => return vfs_err_linux(e),
            }
        }
        FdTarget::Pipe(pipe) => LinuxStat {
            st_dev: 7,
            st_ino: 1,
            st_nlink: 1,
            st_mode: 0o010000 | 0o600,
            st_size: pipe.buffered_len() as i64,
            st_blksize: 4096,
            ..LinuxStat::default()
        },
        FdTarget::TcpSocket(sock) => LinuxStat {
            st_dev: 8,
            st_ino: ((sock.handle.generation as u64) << 8) | (sock.handle.slot as u64),
            st_nlink: 1,
            st_mode: 0o140000 | 0o600,
            st_size: tcp::rx_available(sock.handle) as i64,
            st_blksize: 4096,
            ..LinuxStat::default()
        },
        FdTarget::IpcChannel(_) | FdTarget::EventPoll(_) => LinuxStat {
            st_dev: 9,
            st_ino: 1,
            st_nlink: 1,
            st_mode: 0o140000 | 0o600,
            st_blksize: 4096,
            ..LinuxStat::default()
        },
    };
    copy_stat_to_user(proc, stat_ptr, &st)
}

fn stat_logical_path(proc: &UserProcess, full_path: &str) -> Result<LinuxStat, i64> {
    if let Some(bctx) = proc.branch_ctx() {
        match branch::route_posix_path(&bctx, full_path, true) {
            BranchRoute::BranchRel {
                branch_id,
                rel_path,
            } => {
                ensure_checkout_tmp_dir(branch_id, &rel_path);
                let meta = checkout::stat_in_checkout(branch_id, &rel_path, true)
                    .map_err(checkout_err_linux)?;
                return Ok(stat_from_meta(&meta));
            }
            BranchRoute::ReadOnlyInputs { abs_path } => {
                let meta = vfs::stat(&abs_path).map_err(vfs_err_linux)?;
                return Ok(stat_from_meta(&meta));
            }
            BranchRoute::ReadOnlySysBin | BranchRoute::ReadOnlyProc => {
                let meta = vfs::stat(full_path).map_err(vfs_err_linux)?;
                return Ok(stat_from_meta(&meta));
            }
            BranchRoute::PseudoDev(_) => {
                return Ok(LinuxStat {
                    st_dev: 6,
                    st_ino: 2,
                    st_nlink: 1,
                    st_mode: 0o020000 | 0o666,
                    st_blksize: 4096,
                    ..LinuxStat::default()
                });
            }
            BranchRoute::ProcSelfExe => {
                let exe = proc.exe_path();
                if exe.is_empty() {
                    return Err(ENOENT);
                }
                if let Some(rel) = exe.strip_prefix("/workspace/") {
                    let meta = checkout::stat_in_checkout(bctx.branch_id, rel, true)
                        .map_err(checkout_err_linux)?;
                    return Ok(stat_from_meta(&meta));
                }
                let meta = vfs::stat(&exe).map_err(vfs_err_linux)?;
                return Ok(stat_from_meta(&meta));
            }
            BranchRoute::EscapeDenied(reason) => {
                record_escape_deny(proc, bctx.branch_id, CapRights::STAT, reason);
                return Err(EACCES);
            }
            BranchRoute::Invalid => return Err(EINVAL),
        }
    }

    if let Ok(norm) = vfs::normalize_path(full_path) {
        if check_host_pseudo_dev(&norm).is_some() {
            return Ok(LinuxStat {
                st_dev: 6,
                st_ino: 2,
                st_nlink: 1,
                st_mode: 0o020000 | 0o666,
                st_blksize: 4096,
                ..LinuxStat::default()
            });
        }
        if norm == "/proc/self/exe" {
            let exe = proc.exe_path();
            if exe.is_empty() {
                return Err(ENOENT);
            }
            let meta = vfs::stat(&exe).map_err(vfs_err_linux)?;
            return Ok(stat_from_meta(&meta));
        }
    }
    let meta = vfs::stat(full_path).map_err(vfs_err_linux)?;
    Ok(stat_from_meta(&meta))
}

#[inline(never)]
fn linux_stat_path(
    proc: &UserProcess,
    dirfd_raw: u64,
    path_ptr: u64,
    stat_ptr: u64,
    flags: u32,
) -> i64 {
    if flags & !(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT) != 0 {
        return EINVAL;
    }
    let raw_path =
        match uaccess::copy_user_str(&proc.address_space, path_ptr, uaccess::MAX_USER_STR_LEN) {
            Ok(s) => s,
            Err(e) => return e,
        };
    if raw_path.is_empty() && (flags & AT_EMPTY_PATH) != 0 {
        return linux_fstat(proc, dirfd_raw, stat_ptr);
    }
    if proc.in_cap_mode() {
        cap::record_cap_event(
            proc.pid(),
            AuditEventKind::CapModeDenied,
            -1,
            0,
            CapRights::EMPTY,
            CapRights::STAT,
            "LINUX_CAPMODE_STAT",
        );
        return ECAPMODE;
    }
    let full_path = match resolve_dirfd_path(proc, dirfd_raw, &raw_path) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if (flags & AT_SYMLINK_NOFOLLOW != 0 || full_path.contains("/fd/"))
        && proc.branch_ctx().is_none_or(|ctx| {
            matches!(
                branch::route_posix_path(&ctx, &full_path, true),
                BranchRoute::ReadOnlyProc | BranchRoute::ProcSelfExe
            )
        })
        && let Ok(path) = vfs::resolve_from("/", &full_path)
        && path.mountpoint == "/proc" && !path.trailing_slash
    {
        let meta = match path.fs.lookup(&path.rel_path) {
            Ok(meta) => meta,
            Err(e) => return vfs_err_linux(e),
        };
        if flags & AT_SYMLINK_NOFOLLOW != 0
            && (path.rel_path == "self" || meta.file_type == FileType::Symlink)
        {
            let mut st = stat_from_meta(&meta);
            st.st_mode = 0o120777;
            st.st_size = match crate::fs::procfs::link(proc, &path.rel_path) {
                Ok(link) => link.len() as i64,
                Err(e) => return vfs_err_linux(e),
            };
            return copy_stat_to_user(proc, stat_ptr, &st);
        }
        if let Some((_, fd)) = path.rel_path.split_once("/fd/")
            && let Ok(fd) = fd.parse()
        {
            return linux_fstat(proc, fd, stat_ptr);
        }
    }
    match stat_logical_path(proc, &full_path) {
        Ok(st) => copy_stat_to_user(proc, stat_ptr, &st),
        Err(e) => e,
    }
}

#[inline(never)]
fn linux_faccessat(proc: &UserProcess, dirfd_raw: u64, path_ptr: u64, mode: u32) -> i64 {
    if proc.in_cap_mode() {
        cap::record_cap_event(
            proc.pid(),
            AuditEventKind::CapModeDenied,
            -1,
            0,
            CapRights::EMPTY,
            CapRights::STAT,
            "LINUX_CAPMODE_ACCESS",
        );
        return ECAPMODE;
    }
    let raw_path =
        match uaccess::copy_user_str(&proc.address_space, path_ptr, uaccess::MAX_USER_STR_LEN) {
            Ok(s) => s,
            Err(e) => return e,
        };
    let full_path = match resolve_dirfd_path(proc, dirfd_raw, &raw_path) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let st = match stat_logical_path(proc, &full_path) {
        Ok(s) => s,
        Err(e) => return e,
    };
    // W_OK = 2: 检查只读 /inputs 与 /bin 写权限
    if (mode & 2) != 0
        && let Some(bctx) = proc.branch_ctx()
        && matches!(
            branch::route_posix_path(&bctx, &full_path, true),
            BranchRoute::ReadOnlyInputs { .. }
            | BranchRoute::ReadOnlySysBin
            | BranchRoute::ReadOnlyProc | BranchRoute::ProcSelfExe
        )
    {
        return EROFS;
    }
    // X_OK = 1
    if (mode & 1) != 0 && (st.st_mode & 0o111) == 0 {
        return EACCES;
    }
    0
}

fn linux_lseek(proc: &UserProcess, fd: u64, offset: i64, whence: u64) -> i64 {
    let (_, target) = match lookup_and_check_fd(proc, fd, CapRights::STAT, "linux_lseek") {
        Ok(v) => v,
        Err(e) => return e,
    };
    match target {
        FdTarget::PseudoDev(_) => 0,
        FdTarget::BrokerChannel(_) => EBADF,
        FdTarget::VfsFile(file_arc) => {
            let mut f = file_arc.lock();
            let base: i64 = match whence {
                SEEK_SET => 0,
                SEEK_CUR => f.offset as i64,
                SEEK_END => match f.fs.stat_bound(&f.rel_path, f.ino) {
                    Ok(m) => m.size as i64,
                    Err(e) => return vfs_err_linux(e),
                },
                _ => return EINVAL,
            };
            let Some(new_off) = base.checked_add(offset) else {
                return EINVAL;
            };
            if new_off < 0 {
                return EINVAL;
            }
            f.offset = new_off as u64;
            if f.file_type == FileType::Dir && new_off == 0 {
                f.dir_cursor = 0;
            }
            new_off
        }
        _ => ESPIPE,
    }
}

fn linux_ioctl(proc: &UserProcess, fd: u64, req: u64, arg: u64) -> i64 {
    let (_, target) = match lookup_and_check_fd(proc, fd, CapRights::STAT, "linux_ioctl") {
        Ok(v) => v,
        Err(e) => return e,
    };
    let is_console = matches!(
        target,
        FdTarget::ConsoleStdin | FdTarget::ConsoleStdout | FdTarget::ConsoleStderr
    );
    match req {
        TIOCGWINSZ if is_console => {
            if arg == 0 {
                return EFAULT;
            }
            let ws = LinuxWinsize {
                ws_row: 40,
                ws_col: 120,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            let raw = unsafe {
                core::slice::from_raw_parts(
                    (&ws as *const LinuxWinsize) as *const u8,
                    core::mem::size_of::<LinuxWinsize>(),
                )
            };
            match uaccess::copy_to_user(&proc.address_space, arg, raw) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }
        TCGETS => ENOTTY,
        _ => ENOTTY,
    }
}

fn linux_poll(proc: &UserProcess, fds_ptr: u64, nfds: u64, _timeout_ms: i32) -> i64 {
    if nfds > 64 {
        return EINVAL;
    }
    let mut ready = 0i64;
    for i in 0..nfds {
        let Some(va) = fds_ptr.checked_add(i * 8) else {
            return EFAULT;
        };
        let mut raw = [0u8; 8];
        if let Err(e) = uaccess::copy_from_user(&proc.address_space, va, &mut raw) {
            return e;
        }
        let mut pfd = LinuxPollFd {
            fd: i32::from_le_bytes(raw[0..4].try_into().unwrap()),
            events: i16::from_le_bytes(raw[4..6].try_into().unwrap()),
            revents: 0,
        };
        if pfd.fd >= 0 {
            let tbl = proc.cap_table.lock();
            if let Some(entry) = tbl.get(pfd.fd as usize) {
                let mut rev = 0i16;
                match &entry.target {
                    FdTarget::VfsFile(_) | FdTarget::PseudoDev(_) => {
                        rev = pfd.events & (0x001 | 0x004); // POLLIN | POLLOUT
                    }
                    FdTarget::ConsoleStdout | FdTarget::ConsoleStderr => {
                        rev = pfd.events & 0x004;
                    }
                    FdTarget::Pipe(p) => {
                        let write_closed = !p.core_handle().has_open_end(true);
                        if !p.is_write() && (p.buffered_len() > 0 || write_closed) {
                            rev |= pfd.events & 0x001;
                            if write_closed {
                                rev |= 0x010; // POLLHUP
                            }
                        } else if p.is_write() {
                            rev |= pfd.events & 0x004;
                        }
                    }
                    _ => {}
                }
                pfd.revents = rev;
                if rev != 0 {
                    ready += 1;
                }
            } else {
                pfd.revents = 0x020; // POLLNVAL
                ready += 1;
            }
        }
        let out_raw = unsafe {
            core::slice::from_raw_parts((&pfd as *const LinuxPollFd) as *const u8, 8)
        };
        if let Err(e) = uaccess::copy_to_user(&proc.address_space, va, out_raw) {
            return e;
        }
    }
    ready
}

fn linux_dup(proc: &UserProcess, old_fd: u64) -> i64 {
    let Ok(old) = usize::try_from(old_fd) else {
        return EBADF;
    };
    match proc.cap_table.lock().dup_from(old, 0, false) {
        Ok(new_fd) => new_fd as i64,
        Err(e) => cap_err_to_errno(e),
    }
}

fn linux_dup2(proc: &UserProcess, old_fd: u64, new_fd: u64) -> i64 {
    let (Ok(old), Ok(new)) = (usize::try_from(old_fd), usize::try_from(new_fd)) else {
        return EBADF;
    };
    let replaced = match proc.cap_table.lock().dup2_with_cloexec(old, new, false) {
        Ok(prev) => prev,
        Err(e) => return cap_err_to_errno(e),
    };
    drop(replaced);
    new as i64
}

fn linux_dup3(proc: &UserProcess, old_fd: u64, new_fd: u64, flags: u32) -> i64 {
    if old_fd == new_fd || (flags & !LINUX_O_CLOEXEC) != 0 {
        return EINVAL;
    }
    let (Ok(old), Ok(new)) = (usize::try_from(old_fd), usize::try_from(new_fd)) else {
        return EBADF;
    };
    let cloexec = (flags & LINUX_O_CLOEXEC) != 0;
    let replaced = match proc.cap_table.lock().dup2_with_cloexec(old, new, cloexec) {
        Ok(prev) => prev,
        Err(e) => return cap_err_to_errno(e),
    };
    drop(replaced);
    new as i64
}

fn linux_pipe2(proc: &UserProcess, fds_out_ptr: u64, flags: u32) -> i64 {
    if (flags & !(LINUX_O_CLOEXEC | LINUX_O_NONBLOCK)) != 0 {
        return EINVAL;
    }
    let cloexec = (flags & LINUX_O_CLOEXEC) != 0;
    let (r_fd, w_fd) = {
        let mut tbl = proc.cap_table.lock();
        let Ok(r) = tbl.reserve_fd() else {
            return EMFILE;
        };
        let Ok(w) = tbl.reserve_fd() else {
            tbl.cancel_reserved_fd(r);
            return EMFILE;
        };
        (r, w)
    };
    let r_tok = match cap::create_root_token(CapRights::READ | CapRights::STAT | CapRights::DERIVE) {
        Ok(id) => id,
        Err(e) => {
            let mut tbl = proc.cap_table.lock();
            tbl.cancel_reserved_fd(r_fd);
            tbl.cancel_reserved_fd(w_fd);
            return cap_err_to_errno(e);
        }
    };
    let w_tok = match cap::create_root_token(CapRights::WRITE | CapRights::STAT | CapRights::DERIVE) {
        Ok(id) => id,
        Err(e) => {
            cap::release_token(r_tok);
            let mut tbl = proc.cap_table.lock();
            tbl.cancel_reserved_fd(r_fd);
            tbl.cancel_reserved_fd(w_fd);
            return cap_err_to_errno(e);
        }
    };
    let (r_end, w_end) = ipc::PipeEnd::new_pair();
    if flags & LINUX_O_NONBLOCK != 0 {
        r_end.set_nonblocking(true);
        w_end.set_nonblocking(true);
    }
    let out = [r_fd as i32, w_fd as i32];
    let mut raw = [0u8; 8];
    raw[0..4].copy_from_slice(&out[0].to_le_bytes());
    raw[4..8].copy_from_slice(&out[1].to_le_bytes());
    if let Err(e) = uaccess::copy_to_user(&proc.address_space, fds_out_ptr, &raw) {
        drop(r_end);
        drop(w_end);
        cap::release_token(w_tok);
        cap::release_token(r_tok);
        let mut tbl = proc.cap_table.lock();
        tbl.cancel_reserved_fd(r_fd);
        tbl.cancel_reserved_fd(w_fd);
        return e;
    }
    let mut tbl = proc.cap_table.lock();
    tbl.commit_reserved_fd_ex(r_fd, r_tok, FdTarget::Pipe(r_end), cloexec);
    tbl.commit_reserved_fd_ex(w_fd, w_tok, FdTarget::Pipe(w_end), cloexec);
    0
}

fn linux_fcntl(proc: &UserProcess, fd_raw: u64, cmd: u64, arg: u64) -> i64 {
    let Ok(fd) = usize::try_from(fd_raw) else {
        return EBADF;
    };
    match cmd {
        F_DUPFD | F_DUPFD_CLOEXEC => {
            let Ok(min_fd) = usize::try_from(arg) else {
                return EINVAL;
            };
            if min_fd >= cap::MAX_FDS {
                return EINVAL;
            }
            let cloexec = cmd == F_DUPFD_CLOEXEC;
            match proc.cap_table.lock().dup_from(fd, min_fd, cloexec) {
                Ok(nfd) => nfd as i64,
                Err(e) => cap_err_to_errno(e),
            }
        }
        F_GETFD => match proc.cap_table.lock().get_cloexec(fd) {
            Ok(true) => FD_CLOEXEC as i64,
            Ok(false) => 0,
            Err(e) => cap_err_to_errno(e),
        },
        F_SETFD => match proc.cap_table.lock().set_cloexec(fd, (arg & FD_CLOEXEC) != 0) {
            Ok(()) => 0,
            Err(e) => cap_err_to_errno(e),
        },
        F_GETFL | F_SETFL => {
            let (_, target) = match lookup_and_check_fd(proc, fd_raw, CapRights::EMPTY, "linux_fcntl") {
                Ok(pair) => pair,
                Err(e) => return e,
            };
            if cmd == F_SETFL {
                match target {
                    FdTarget::ConsoleStdin | FdTarget::ConsoleStdout | FdTarget::ConsoleStderr => {}
                    FdTarget::Pipe(p) => p.set_nonblocking(arg as u32 & LINUX_O_NONBLOCK != 0),
                    FdTarget::VfsFile(fa) => {
                        let mut f = fa.lock();
                        let mutable = LINUX_O_APPEND | LINUX_O_NONBLOCK;
                        f.open_flags = (f.open_flags & !mutable) | ((arg as u32) & mutable);
                    }
                    _ => return EINVAL,
                }
                return 0;
            }
            match target {
                FdTarget::VfsFile(fa) => {
                    let creation = LINUX_O_CLOEXEC | LINUX_O_CREAT | LINUX_O_EXCL | LINUX_O_TRUNC;
                    (fa.lock().open_flags & !creation) as i64
                }
                FdTarget::ConsoleStdin => LINUX_O_RDONLY as i64,
                FdTarget::ConsoleStdout | FdTarget::ConsoleStderr => LINUX_O_WRONLY as i64,
                FdTarget::Pipe(p) => {
                    let access = if p.is_write() { LINUX_O_WRONLY } else { LINUX_O_RDONLY };
                    let flags = if p.nonblocking() { LINUX_O_NONBLOCK } else { 0 };
                    (access | flags) as i64
                }
                _ => LINUX_O_RDWR as i64,
            }
        }
        _ => EINVAL,
    }
}

fn linux_ftruncate(proc: &UserProcess, fd: u64, length: i64) -> i64 {
    if length < 0 {
        return EINVAL;
    }
    let (_, target) = match lookup_and_check_fd(proc, fd, CapRights::WRITE, "linux_ftruncate") {
        Ok(v) => v,
        Err(e) => return e,
    };
    let FdTarget::VfsFile(file_arc) = target else {
        return EINVAL;
    };
    let f = file_arc.lock();
    if f.fs.read_only() {
        return EROFS;
    }
    match f.fs.truncate(&f.rel_path, length as u64) {
        Ok(()) => 0,
        Err(e) => vfs_err_linux(e),
    }
}

fn linux_getcwd(proc: &UserProcess, buf_ptr: u64, size: u64) -> i64 {
    if size == 0 {
        return EINVAL;
    }
    let cwd = proc.cwd();
    let bytes = cwd.as_bytes();
    let need = bytes.len() + 1;
    if (size as usize) < need {
        return ERANGE;
    }
    let mut tmp = Vec::with_capacity(need);
    tmp.extend_from_slice(bytes);
    tmp.push(0);
    match uaccess::copy_to_user(&proc.address_space, buf_ptr, &tmp) {
        Ok(()) => need as i64,
        Err(e) => e,
    }
}

fn linux_chdir(proc: &UserProcess, path_ptr: u64) -> i64 {
    if proc.in_cap_mode() {
        cap::record_cap_event(
            proc.pid(),
            AuditEventKind::CapModeDenied,
            -1,
            0,
            CapRights::EMPTY,
            CapRights::STAT,
            "LINUX_CAPMODE_CHDIR",
        );
        return ECAPMODE;
    }
    let raw_path =
        match uaccess::copy_user_str(&proc.address_space, path_ptr, uaccess::MAX_USER_STR_LEN) {
            Ok(s) => s,
            Err(e) => return e,
        };
    let full = match resolve_dirfd_path(proc, AT_FDCWD as u64, &raw_path) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let st = match stat_logical_path(proc, &full) {
        Ok(s) => s,
        Err(e) => return e,
    };
    if (st.st_mode & 0o170000) != 0o040000 {
        return ENOTDIR;
    }
    let norm = match vfs::normalize_path(&full) {
        Ok(n) => n,
        Err(e) => return vfs_err_linux(e),
    };
    proc.set_cwd(norm);
    0
}

fn linux_fchdir(proc: &UserProcess, fd: u64) -> i64 {
    let (_, target) = match lookup_and_check_fd(proc, fd, CapRights::READ, "linux_fchdir") {
        Ok(v) => v,
        Err(e) => return e,
    };
    let FdTarget::VfsFile(file_arc) = target else {
        return ENOTDIR;
    };
    let f = file_arc.lock();
    if f.file_type != FileType::Dir {
        return ENOTDIR;
    }
    let new_cwd = if let Some(ref vp) = f.virtual_path {
        vp.clone()
    } else if f.mountpoint == "/" {
        if f.rel_path.is_empty() {
            String::from("/")
        } else {
            alloc::format!("/{}", f.rel_path)
        }
    } else if f.rel_path.is_empty() {
        f.mountpoint.clone()
    } else {
        alloc::format!("{}/{}", f.mountpoint, f.rel_path)
    };
    proc.set_cwd(new_cwd);
    0
}

#[inline(never)]
fn linux_mkdirat(proc: &UserProcess, dirfd_raw: u64, path_ptr: u64, mode: u16) -> i64 {
    if proc.in_cap_mode() {
        cap::record_cap_event(
            proc.pid(),
            AuditEventKind::CapModeDenied,
            -1,
            0,
            CapRights::EMPTY,
            CapRights::WRITE,
            "LINUX_CAPMODE_MKDIRAT",
        );
        return ECAPMODE;
    }
    let raw_path =
        match uaccess::copy_user_str(&proc.address_space, path_ptr, uaccess::MAX_USER_STR_LEN) {
            Ok(s) => s,
            Err(e) => return e,
        };
    let full = match resolve_dirfd_path(proc, dirfd_raw, &raw_path) {
        Ok(p) => p,
        Err(e) => return e,
    };

    if let Some(bctx) = proc.branch_ctx() {
        return match branch::route_posix_path(&bctx, &full, false) {
            BranchRoute::BranchRel {
                branch_id,
                rel_path,
            } => {
                if rel_path.is_empty() {
                    return EEXIST;
                }
                ensure_checkout_tmp_dir(branch_id, &rel_path);
                match checkout::mkdir_in_checkout(branch_id, &rel_path, mode, true) {
                    Ok(_) => 0,
                    Err(e) => checkout_err_linux(e),
                }
            }
            BranchRoute::ReadOnlyInputs { .. }
            | BranchRoute::ReadOnlySysBin
            | BranchRoute::ReadOnlyProc => EROFS,
            BranchRoute::PseudoDev(_) | BranchRoute::ProcSelfExe => EEXIST,
            BranchRoute::EscapeDenied(reason) => {
                record_escape_deny(proc, bctx.branch_id, CapRights::WRITE, reason);
                EACCES
            }
            BranchRoute::Invalid => EINVAL,
        };
    }

    match vfs::mkdir(&full, if mode == 0 { 0o755 } else { mode & 0o777 }) {
        Ok(_) => 0,
        Err(e) => vfs_err_linux(e),
    }
}

#[inline(never)]
fn linux_unlinkat(proc: &UserProcess, dirfd_raw: u64, path_ptr: u64, flags: u32) -> i64 {
    if (flags & !AT_REMOVEDIR) != 0 {
        return EINVAL;
    }
    if proc.in_cap_mode() {
        cap::record_cap_event(
            proc.pid(),
            AuditEventKind::CapModeDenied,
            -1,
            0,
            CapRights::EMPTY,
            CapRights::WRITE,
            "LINUX_CAPMODE_UNLINKAT",
        );
        return ECAPMODE;
    }
    let raw_path =
        match uaccess::copy_user_str(&proc.address_space, path_ptr, uaccess::MAX_USER_STR_LEN) {
            Ok(s) => s,
            Err(e) => return e,
        };
    let full = match resolve_dirfd_path(proc, dirfd_raw, &raw_path) {
        Ok(p) => p,
        Err(e) => return e,
    };

    if let Some(bctx) = proc.branch_ctx() {
        return match branch::route_posix_path(&bctx, &full, false) {
            BranchRoute::BranchRel {
                branch_id,
                rel_path,
            } => {
                if rel_path.is_empty() {
                    return EBUSY;
                }
                match checkout::unlink_in_checkout(branch_id, &rel_path, true) {
                    Ok(()) => 0,
                    Err(e) => checkout_err_linux(e),
                }
            }
            BranchRoute::ReadOnlyInputs { .. }
            | BranchRoute::ReadOnlySysBin
            | BranchRoute::ReadOnlyProc => EROFS,
            BranchRoute::PseudoDev(_) | BranchRoute::ProcSelfExe => EACCES,
            BranchRoute::EscapeDenied(reason) => {
                record_escape_deny(proc, bctx.branch_id, CapRights::WRITE, reason);
                EACCES
            }
            BranchRoute::Invalid => EINVAL,
        };
    }

    match vfs::unlink(&full) {
        Ok(()) => 0,
        Err(e) => vfs_err_linux(e),
    }
}

#[inline(never)]
fn linux_renameat2(
    proc: &UserProcess,
    old_dirfd: u64,
    old_ptr: u64,
    new_dirfd: u64,
    new_ptr: u64,
    flags: u32,
) -> i64 {
    if flags != 0 {
        return EINVAL;
    }
    if proc.in_cap_mode() {
        cap::record_cap_event(
            proc.pid(),
            AuditEventKind::CapModeDenied,
            -1,
            0,
            CapRights::EMPTY,
            CapRights::WRITE,
            "LINUX_CAPMODE_RENAME",
        );
        return ECAPMODE;
    }
    let old_raw =
        match uaccess::copy_user_str(&proc.address_space, old_ptr, uaccess::MAX_USER_STR_LEN) {
            Ok(s) => s,
            Err(e) => return e,
        };
    let new_raw =
        match uaccess::copy_user_str(&proc.address_space, new_ptr, uaccess::MAX_USER_STR_LEN) {
            Ok(s) => s,
            Err(e) => return e,
        };
    let old_full = match resolve_dirfd_path(proc, old_dirfd, &old_raw) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let new_full = match resolve_dirfd_path(proc, new_dirfd, &new_raw) {
        Ok(p) => p,
        Err(e) => return e,
    };

    if let Some(bctx) = proc.branch_ctx() {
        let r1 = branch::route_posix_path(&bctx, &old_full, false);
        let r2 = branch::route_posix_path(&bctx, &new_full, false);
        return match (r1, r2) {
            (
                BranchRoute::BranchRel {
                    branch_id: b1,
                    rel_path: old_rel,
                },
                BranchRoute::BranchRel {
                    branch_id: b2,
                    rel_path: new_rel,
                },
            ) if b1 == b2 && !old_rel.is_empty() && !new_rel.is_empty() => {
                ensure_checkout_tmp_dir(b1, &new_rel);
                match checkout::rename_in_checkout(b1, &old_rel, &new_rel, true) {
                    Ok(()) => 0,
                    Err(e) => checkout_err_linux(e),
                }
            }
            (BranchRoute::ReadOnlyInputs { .. }, _)
            | (_, BranchRoute::ReadOnlyInputs { .. })
            | (BranchRoute::ReadOnlyProc, _)
            | (_, BranchRoute::ReadOnlyProc)
            | (BranchRoute::ReadOnlySysBin, _)
            | (_, BranchRoute::ReadOnlySysBin) => EROFS,
            (BranchRoute::EscapeDenied(reason), _) | (_, BranchRoute::EscapeDenied(reason)) => {
                record_escape_deny(proc, bctx.branch_id, CapRights::WRITE, reason);
                EACCES
            }
            _ => EINVAL,
        };
    }

    // 宿主层简化 rename（先检查同路径无操作避免自删数据，且检查 unlink 错误防止只读源假成功）
    let old_norm = vfs::normalize_path(&old_full).unwrap_or_else(|_| old_full.clone());
    let new_norm = vfs::normalize_path(&new_full).unwrap_or_else(|_| new_full.clone());
    let Ok(meta) = vfs::stat(&old_norm) else {
        return ENOENT;
    };
    if meta.file_type != FileType::File {
        return EINVAL;
    }
    if old_norm == new_norm {
        return 0;
    }
    let data = match vfs::read_to_vec(&old_norm) {
        Ok(d) => d,
        Err(e) => return vfs_err_linux(e),
    };
    if let Err(e) = vfs::write_all_with_mode(&new_norm, &data, meta.mode) {
        return vfs_err_linux(e);
    }
    if let Err(e) = vfs::unlink(&old_norm) {
        return vfs_err_linux(e);
    }
    0
}

#[inline(never)]
fn linux_utimensat(
    proc: &UserProcess,
    dirfd_raw: u64,
    path_ptr: u64,
    _times_ptr: u64,
    _flags: u32,
) -> i64 {
    if path_ptr == 0 {
        // futimens(dirfd, times)
        let (_, target) = match lookup_and_check_fd(proc, dirfd_raw, CapRights::WRITE, "linux_utimensat") {
            Ok(v) => v,
            Err(e) => return e,
        };
        return match target {
            FdTarget::VfsFile(fa) => {
                if fa.lock().fs.read_only() { EROFS } else { 0 }
            }
            _ => 0,
        };
    }
    if proc.in_cap_mode() {
        cap::record_cap_event(
            proc.pid(),
            AuditEventKind::CapModeDenied,
            -1,
            0,
            CapRights::EMPTY,
            CapRights::WRITE,
            "LINUX_CAPMODE_UTIMENSAT",
        );
        return ECAPMODE;
    }
    let raw_path =
        match uaccess::copy_user_str(&proc.address_space, path_ptr, uaccess::MAX_USER_STR_LEN) {
            Ok(s) => s,
            Err(e) => return e,
        };
    let full = match resolve_dirfd_path(proc, dirfd_raw, &raw_path) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if let Some(bctx) = proc.branch_ctx() {
        return match branch::route_posix_path(&bctx, &full, false) {
            BranchRoute::BranchRel {
                branch_id,
                rel_path,
            } => match checkout::stat_in_checkout(branch_id, &rel_path, true) {
                Ok(_) => 0,
                Err(e) => checkout_err_linux(e),
            },
            BranchRoute::ReadOnlyInputs { .. }
            | BranchRoute::ReadOnlySysBin
            | BranchRoute::ReadOnlyProc => EROFS,
            BranchRoute::PseudoDev(_) => 0,
            BranchRoute::ProcSelfExe => EROFS,
            BranchRoute::EscapeDenied(reason) => {
                record_escape_deny(proc, bctx.branch_id, CapRights::WRITE, reason);
                EACCES
            }
            BranchRoute::Invalid => EINVAL,
        };
    }
    let resolved = match vfs::resolve_from("/", &full) {
        Ok(r) => r,
        Err(e) => return vfs_err_linux(e),
    };
    if resolved.fs.read_only() {
        return EROFS;
    }
    match resolved.fs.lookup(&resolved.rel_path) {
        Ok(_) => 0,
        Err(e) => vfs_err_linux(e),
    }
}

fn linux_chmod(proc: &UserProcess, path_ptr: u64, mode: u16) -> i64 {
    if proc.in_cap_mode() {
        cap::record_cap_event(
            proc.pid(),
            AuditEventKind::CapModeDenied,
            -1,
            0,
            CapRights::EMPTY,
            CapRights::WRITE,
            "LINUX_CAPMODE_CHMOD",
        );
        return ECAPMODE;
    }
    let raw_path =
        match uaccess::copy_user_str(&proc.address_space, path_ptr, uaccess::MAX_USER_STR_LEN) {
            Ok(s) => s,
            Err(e) => return e,
        };
    let full = match resolve_dirfd_path(proc, AT_FDCWD as u64, &raw_path) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if let Some(bctx) = proc.branch_ctx() {
        return match branch::route_posix_path(&bctx, &full, false) {
            BranchRoute::BranchRel {
                branch_id,
                rel_path,
            } => match checkout::chmod_file(branch_id, &rel_path, mode) {
                Ok(_) => 0,
                Err(e) => checkout_err_linux(e),
            },
            BranchRoute::ReadOnlyInputs { .. }
            | BranchRoute::ReadOnlySysBin
            | BranchRoute::ReadOnlyProc => EROFS,
            BranchRoute::EscapeDenied(reason) => {
                record_escape_deny(proc, bctx.branch_id, CapRights::WRITE, reason);
                EACCES
            }
            _ => EINVAL,
        };
    }
    let resolved = match vfs::resolve_from("/", &full) {
        Ok(r) => r,
        Err(e) => return vfs_err_linux(e),
    };
    if resolved.fs.read_only() {
        return EROFS;
    }
    match resolved.fs.set_mode(&resolved.rel_path, mode & 0o7777) {
        Ok(()) => 0,
        Err(VfsError::Unsupported) => 0,
        Err(e) => vfs_err_linux(e),
    }
}

#[inline(never)]
fn linux_readlinkat(
    proc: &UserProcess,
    dirfd_raw: u64,
    path_ptr: u64,
    buf_ptr: u64,
    bufsiz: u64,
) -> i64 {
    // P1-1: Capsicum 能力模式下严格禁止通过全局路径探测文件存在性
    if proc.in_cap_mode() {
        record_escape_deny(proc, 0, CapRights::EMPTY, "LINUX_READLINK_CAPMODE");
        return ECAPMODE;
    }
    if bufsiz == 0 {
        return EINVAL;
    }
    let raw_path =
        match uaccess::copy_user_str(&proc.address_space, path_ptr, uaccess::MAX_USER_STR_LEN) {
            Ok(s) => s,
            Err(e) => return e,
        };
    let full = match resolve_dirfd_path(proc, dirfd_raw, &raw_path) {
        Ok(p) => p,
        Err(e) => return e,
    };

    // P1-1: 绝不在 BranchContext 路由前调用 normalize_path 吞掉 ".."，直接交由 route_posix_path 拦截逃逸并递增 sec_denies
    if let Some(bctx) = proc.branch_ctx() {
        match branch::route_posix_path(&bctx, &full, true) {
            BranchRoute::ProcSelfExe | BranchRoute::ReadOnlyProc => {}
            BranchRoute::EscapeDenied(reason) => {
                record_escape_deny(proc, bctx.branch_id, CapRights::READ, reason);
                return EACCES;
            }
            BranchRoute::Invalid => return EINVAL,
            _ => {
                return match stat_logical_path(proc, &full) {
                    Ok(_) => EINVAL,
                    Err(e) => e,
                };
            }
        }
    }

    if let Ok(path) = vfs::resolve_from("/", &full)
        && path.mountpoint == "/proc" && !path.trailing_slash
    {
        let link = match crate::fs::procfs::link(proc, &path.rel_path) {
            Ok(link) => link,
            Err(e) => return vfs_err_linux(e),
        };
        let bytes = link.as_bytes();
        let n = bytes.len().min(bufsiz as usize);
        return match uaccess::copy_to_user(&proc.address_space, buf_ptr, &bytes[..n]) {
            Ok(()) => n as i64,
            Err(e) => e,
        };
    }
    // 普通文件非符号链接按 POSIX 返回 -EINVAL（不存在则返回 -ENOENT）
    match stat_logical_path(proc, &full) {
        Ok(_) => EINVAL,
        Err(e) => e,
    }
}

#[inline(never)]
fn linux_getdents64(proc: &UserProcess, fd: u64, dirp: u64, count: u64) -> i64 {
    let (_, target) = match lookup_and_check_fd(proc, fd, CapRights::READ, "linux_getdents64") {
        Ok(v) => v,
        Err(e) => return e,
    };
    let FdTarget::VfsFile(file_arc) = target else {
        return ENOTDIR;
    };
    let max_bytes = (count as usize).min(MAX_IO_CHUNK);
    if max_bytes < 24 {
        return EINVAL;
    }
    let mut f = file_arc.lock();
    if f.file_type != FileType::Dir {
        return ENOTDIR;
    }
    let raw_entries = match f.fs.readdir(&f.rel_path) {
        Ok(v) => v,
        Err(e) => return vfs_err_linux(e),
    };

    // 统一补齐标准 `.` 与 `..` 目录项
    let mut entries: Vec<DirEntry> = Vec::with_capacity(raw_entries.len() + 2);
    if !raw_entries.iter().any(|e| e.name == ".") {
        entries.push(DirEntry {
            name: String::from("."),
            ino: f.ino,
            file_type: FileType::Dir,
        });
    }
    if !raw_entries.iter().any(|e| e.name == "..") {
        entries.push(DirEntry {
            name: String::from(".."),
            ino: f.ino,
            file_type: FileType::Dir,
        });
    }
    entries.extend(raw_entries);

    if f.dir_cursor >= entries.len() {
        return 0;
    }

    let mut out = Vec::new();
    let mut idx = f.dir_cursor;
    while idx < entries.len() {
        let e = &entries[idx];
        let name_bytes = e.name.as_bytes();
        let reclen = (19 + name_bytes.len() + 1 + 7) & !7;
        if out.len() + reclen > max_bytes {
            break;
        }
        let d_type: u8 = match e.file_type {
            FileType::Dir => 4,     // DT_DIR
            FileType::File => 8,    // DT_REG
            FileType::CharDev => 2, // DT_CHR
            FileType::Symlink => 10, // DT_LNK
        };
        let next_off = (idx + 1) as i64;
        out.extend_from_slice(&e.ino.to_le_bytes());
        out.extend_from_slice(&next_off.to_le_bytes());
        out.extend_from_slice(&(reclen as u16).to_le_bytes());
        out.push(d_type);
        out.extend_from_slice(name_bytes);
        out.push(0);
        while out.len() % 8 != 0 {
            out.push(0);
        }
        idx += 1;
    }

    if out.is_empty() {
        return EINVAL;
    }
    if let Err(e) = uaccess::copy_to_user(&proc.address_space, dirp, &out) {
        return e;
    }
    f.dir_cursor = idx;
    out.len() as i64
}

// ============================================================================
// 内存管理系统调用（6 参数 mmap / mprotect / munmap / brk / madvise）
// ============================================================================

fn parse_linux_prot(prot: u64) -> Result<VmaFlags, i64> {
    if (prot & !PROT_ALLOWED) != 0 {
        return Err(EINVAL);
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
    if flags.contains(VmaFlags::WRITE | VmaFlags::EXEC) {
        return Err(EACCES);
    }
    Ok(flags)
}

#[inline(never)]
fn linux_mmap(
    proc: &UserProcess,
    addr: u64,
    len: u64,
    prot: u64,
    flags: u64,
    fd: i64,
    offset: u64,
) -> i64 {
    if len == 0 || !offset.is_multiple_of(PAGE_SIZE_4K) {
        return EINVAL;
    }
    let prot_flags = match parse_linux_prot(prot) {
        Ok(f) => f,
        Err(e) => return e,
    };
    let is_shared = (flags & LINUX_MAP_SHARED) != 0;
    let is_private = (flags & LINUX_MAP_PRIVATE) != 0;
    if is_shared == is_private {
        return EINVAL;
    }
    let fixed = (flags & LINUX_MAP_FIXED) != 0;
    let fixed_noreplace = (flags & LINUX_MAP_FIXED_NOREPLACE) != 0;
    let is_anon = (flags & LINUX_MAP_ANONYMOUS) != 0;

    if is_anon {
        let mut as_guard = proc.address_space.lock();
        return match as_guard.alloc_anon_vma_linux(
            addr,
            len,
            prot_flags,
            fixed,
            fixed_noreplace,
            "linux.mmap.anon",
        ) {
            Ok(va) => va as i64,
            Err(VmmError::AlreadyMapped) => EEXIST,
            Err(VmmError::InvalidFlags) => EINVAL,
            Err(VmmError::PermissionDenied) => EACCES,
            Err(_) => {
                drop(as_guard);
                if proc.mem_account().has_effective_quota() {
                    cap::record_cap_event(
                        proc.pid(),
                        AuditEventKind::MemQuotaDenied,
                        -1,
                        0,
                        CapRights::EMPTY,
                        CapRights::WRITE,
                        "linux_mmap quota wall",
                    );
                }
                ENOMEM
            }
        };
    }

    // 文件映射
    if fd < 0 {
        return EBADF;
    }
    if is_shared {
        if fixed || fixed_noreplace || prot == 0 {
            return EINVAL;
        }
        return mm::sys_mmap_file(proc, fd as u64, offset, len, prot, LINUX_MAP_SHARED);
    }

    if len > crate::mm::address_space::MAX_FILE_MMAP_BYTES
        || offset.checked_add(len).is_none_or(|end| end > i64::MAX as u64)
    {
        return EINVAL;
    }

    // MAP_PRIVATE 文件映射：支持 /mnt/ext4、/wt 与只读 initrd
    let mut req = CapRights::READ;
    if prot_flags.contains(VmaFlags::EXEC) {
        req |= CapRights::EXEC;
    }
    let (_, target) = match lookup_and_check_fd(proc, fd as u64, req, "linux_mmap_file") {
        Ok(v) => v,
        Err(e) => return e,
    };
    let FdTarget::VfsFile(file_arc) = target else {
        return ENODEV;
    };

    // 优先走统一 PageCache 零拷贝路径（ext4 非 FIXED 且未超文件页尾）
    let (mountpoint, file_size) = {
        let f = file_arc.lock();
        let sz = match f.fs.stat_bound(&f.rel_path, f.ino) {
            Ok(m) if m.file_type == FileType::File => m.size,
            Ok(_) => return ENODEV,
            Err(e) => return vfs_err_linux(e),
        };
        (f.mountpoint.clone(), sz)
    };
    if mountpoint == "/proc" || (mountpoint == "/wt" && prot_flags.contains(VmaFlags::EXEC)) {
        return EACCES;
    }
    if mountpoint == "/mnt/ext4"
        && !fixed
        && !fixed_noreplace
        && prot != 0
        && file_size > 0
        && offset.saturating_add(len) <= crate::mm::addr::align_up(file_size, PAGE_SIZE_4K)
    {
        let rc = mm::sys_mmap_file(proc, fd as u64, offset, len, prot, LINUX_MAP_PRIVATE);
        if rc >= 0
            || rc == ENOMEM
            || rc == EACCES
            || rc == EINVAL
            || rc == EBUSY
            || rc == ESTALE
        {
            return rc;
        }
    }

    // 通用私有快照映射（兼容 /wt Checkout、initrd 与 MAP_FIXED）
    // Expose the entire last mapped page up to EOF, including bytes past len.
    let read_len = crate::mm::addr::align_up(len, PAGE_SIZE_4K)
        .min(file_size.saturating_sub(offset)) as usize;
    let sensitive = proc.address_space.lock().zero_on_free_enabled();
    let mut snapshot = match PrivateFilePages::new(proc.mem_account(), len, sensitive) {
        Ok(pages) => pages,
        Err(_) => return ENOMEM,
    };
    {
        let mut f = file_arc.lock();
        let OpenFileInner { ref fs, ref rel_path, ino, ref mut proc_snapshot, .. } = *f;
        let mut got = 0usize;
        while got < read_len {
            let page = snapshot.page_mut(got / PAGE_SIZE_4K as usize);
            let pos = got % PAGE_SIZE_4K as usize;
            let end = page.len().min(pos + read_len - got);
            match fs.read_bound_with_snapshot(
                rel_path, ino, offset + got as u64, &mut page[pos..end], proc_snapshot,
            ) {
                Ok(0) => return ESTALE,
                Ok(n) => got += n,
                Err(e) => return vfs_err_linux(e),
            }
        }
    }
    let mut as_guard = proc.address_space.lock();
    match as_guard.map_private_file_pages(addr, prot_flags, fixed, fixed_noreplace, snapshot) {
        Ok(va) => va as i64,
        Err(VmmError::AlreadyMapped) => EEXIST,
        Err(VmmError::InvalidFlags) => EINVAL,
        Err(VmmError::PermissionDenied) => EACCES,
        Err(_) => ENOMEM,
    }
}

#[inline(never)]
fn linux_mprotect(proc: &UserProcess, addr: u64, len: u64, prot: u64) -> i64 {
    let prot_flags = match parse_linux_prot(prot) {
        Ok(f) => f,
        Err(e) => return e,
    };
    let mut as_guard = proc.address_space.lock();
    match as_guard.mprotect_range(addr, len, prot_flags) {
        Ok(()) => 0,
        Err(VmmError::NotMapped) => ENOMEM,
        Err(VmmError::PermissionDenied) => EACCES,
        Err(VmmError::OutOfMemory) => ENOMEM,
        Err(_) => EINVAL,
    }
}

fn linux_munmap(proc: &UserProcess, addr: u64, len: u64) -> i64 {
    let mut as_guard = proc.address_space.lock();
    match as_guard.munmap_partial_range(addr, len) {
        Ok(()) => 0,
        Err(VmmError::PermissionDenied) => EACCES,
        Err(VmmError::OutOfMemory) => ENOMEM,
        Err(_) => EINVAL,
    }
}

fn linux_brk(proc: &UserProcess, req_brk: u64) -> i64 {
    proc.address_space.lock().set_brk(req_brk) as i64
}

fn linux_madvise(addr: u64, len: u64, _advice: u64) -> i64 {
    if !addr.is_multiple_of(PAGE_SIZE_4K) || addr.checked_add(len).is_none() {
        return EINVAL;
    }
    0
}

// ============================================================================
// 信号、时间、进程、TLS、身份、资源与随机源
// ============================================================================

fn linux_nanosleep(proc: &UserProcess, req_ptr: u64, rem_ptr: u64) -> i64 {
    let ns = match linux::timespec_ns(proc, req_ptr) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let deadline = pit::ticks().saturating_add(ns.div_ceil(10_000_000));
    let thread = sched::current_linux_thread().unwrap();
    let slot = core::sync::atomic::AtomicU32::new(sched::IO_WAITER_NONE);
    loop {
        let left = deadline.saturating_sub(pit::ticks());
        if left == 0 {
            return 0;
        }
        if proc.is_killed() || thread.interrupted(proc) {
            if rem_ptr != 0 {
                let remaining = left.saturating_mul(10_000_000).min(ns);
                let mut raw = [0; 16];
                raw[..8].copy_from_slice(&(remaining / 1_000_000_000).to_le_bytes());
                raw[8..].copy_from_slice(&(remaining % 1_000_000_000).to_le_bytes());
                if let Err(e) = uaccess::copy_to_user(&proc.address_space, rem_ptr, &raw) {
                    return e;
                }
            }
            return super::EINTR;
        }
        sched::sleep_on_waiter_if(&slot, left.min(100), || thread.interrupted(proc));
    }
}

fn linux_clock_gettime(proc: &UserProcess, clk_id: i32, tp_ptr: u64) -> i64 {
    // CLOCK_REALTIME(0), CLOCK_MONOTONIC(1), PROCESS/THREAD CPUTIME(2/3), MONOTONIC_RAW(4), COARSE(5/6), BOOTTIME(7)
    if !(0..=7).contains(&clk_id) {
        return EINVAL;
    }
    let ticks = pit::ticks();
    let total_ns = ticks.saturating_mul(10_000_000); // PIT = 100 Hz (10 ms/tick)
    let mut sec = (total_ns / 1_000_000_000) as i64;
    let nsec = (total_ns % 1_000_000_000) as i64;
    if clk_id == 0 || clk_id == 5 {
        // CLOCK_REALTIME: 固定 2026-01-01T00:00:00Z 基准 + 单调运行秒数
        sec = sec.saturating_add(1_767_225_600);
    }
    let ts = LinuxTimespec {
        tv_sec: sec,
        tv_nsec: nsec,
    };
    let raw = unsafe {
        core::slice::from_raw_parts((&ts as *const LinuxTimespec) as *const u8, 16)
    };
    match uaccess::copy_to_user(&proc.address_space, tp_ptr, raw) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

fn linux_clone(proc: &Arc<UserProcess>, frame: &SyscallFrame, flags: u64, child_stack: u64) -> i64 {
    // CLONE_THREAD is handled separately. A process clone cannot share these resources.
    if (flags & (CLONE_VM | CLONE_THREAD | CLONE_SIGHAND | CLONE_FS | CLONE_FILES)) != 0 {
        return ENOSYS;
    }
    if child_stack != 0 {
        let mut custom_frame = *frame;
        #[cfg(target_arch = "x86_64")]
        {
            custom_frame.user_rsp = child_stack;
        }
        #[cfg(target_arch = "riscv64")]
        {
            custom_frame.sp = child_stack;
        }
        return proc_ipc::sys_fork(proc, &custom_frame);
    }
    proc_ipc::sys_fork(proc, frame)
}

#[inline(never)]
fn exec_workspace(
    proc: &UserProcess,
    frame: &mut SyscallFrame,
    branch_id: u64,
    lease: u64,
    rel: &str,
    argv: &[String],
    envp: &[String],
) -> i64 {
    let meta = match checkout::stat_in_checkout(branch_id, rel, true) {
        Ok(m) => m,
        Err(e) => return checkout_err_linux(e),
    };
    if meta.file_type != FileType::File || meta.mode & 0o111 == 0 {
        return EACCES;
    }
    if meta.size == 0 || meta.size > super::MAX_EXEC_ELF_BYTES as u64 {
        return super::E2BIG;
    }
    // Account for the temporary copy while both old and new images can coexist.
    let account = proc.mem_account();
    let pages = meta.size.div_ceil(PAGE_SIZE_4K) as u32;
    if account.try_charge_vm_blocking(pages).is_err() {
        return ENOMEM;
    }
    let mut bytes = Vec::new();
    let rc = if bytes.try_reserve_exact(meta.size as usize).is_err() {
        ENOMEM
    } else {
        bytes.resize(meta.size as usize, 0);
        match checkout::read_exec_snapshot(
            branch_id, proc.domain_id(), lease, rel, meta.ino, &mut bytes,
        ) {
            Ok(()) => proc_ipc::finish_exec_image(
                proc, frame, &bytes, argv, envp, None, Some(alloc::format!("/workspace/{}", rel)),
            ),
            Err(e) => checkout_err_linux(e),
        }
    };
    drop(bytes);
    account.release_vm(pages);
    rc
}

#[inline(never)]
fn linux_execve(
    proc: &UserProcess,
    frame: &mut SyscallFrame,
    path_ptr: u64,
    argv_ptr: u64,
    envp_ptr: u64,
) -> i64 {
    linux::wait_for_worker_reap(proc);
    if proc.in_cap_mode() {
        cap::record_cap_event(
            proc.pid(),
            AuditEventKind::CapModeDenied,
            -1,
            0,
            CapRights::EMPTY,
            CapRights::EXEC,
            "LINUX_CAPMODE_EXECVE",
        );
        return ECAPMODE;
    }
    let raw_path =
        match uaccess::copy_user_str(&proc.address_space, path_ptr, uaccess::MAX_USER_STR_LEN) {
            Ok(s) => s,
            Err(e) => return e,
        };
    let full_path = match resolve_dirfd_path(proc, AT_FDCWD as u64, &raw_path) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let (argv, envp) = match proc_ipc::copy_exec_argv_envp(proc, argv_ptr, envp_ptr) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if let Some(bctx) = proc.branch_ctx() {
        match branch::route_posix_path(&bctx, &full_path, true) {
            BranchRoute::ReadOnlySysBin => {}
            BranchRoute::BranchRel { branch_id, rel_path }
                if bctx.session_view && full_path.starts_with("/workspace/")
                    && !full_path.split('/').any(|part| part == "..")
                    && !rel_path.is_empty() && !full_path.ends_with('/')
                    && !full_path.ends_with("/.") =>
            {
                let Some(lease) = crate::agent::domain::workspace_exec_lease(
                    proc.domain_id(), proc.pid(), branch_id,
                ) else {
                    record_escape_deny(proc, branch_id, CapRights::EXEC, "WORKSPACE_EXEC_DENIED");
                    return EACCES;
                };
                return exec_workspace(proc, frame, branch_id, lease, &rel_path, &argv, &envp);
            }
            BranchRoute::BranchRel { .. }
            | BranchRoute::ReadOnlyInputs { .. }
            | BranchRoute::PseudoDev(_)
            | BranchRoute::ReadOnlyProc
            | BranchRoute::ProcSelfExe => {
                cap::record_cap_event(
                    proc.pid(),
                    AuditEventKind::CapDenied,
                    -1,
                    bctx.branch_id,
                    CapRights::EMPTY,
                    CapRights::EXEC,
                    "LINUX_BRANCH_EXECVE_DENIED",
                );
                return EACCES;
            }
            BranchRoute::EscapeDenied(reason) => {
                record_escape_deny(proc, bctx.branch_id, CapRights::EXEC, reason);
                return EACCES;
            }
            BranchRoute::Invalid => return EINVAL,
        }
    }

    let resolved = match vfs::resolve_from("/", &full_path) {
        Ok(r) => r,
        Err(e) => return vfs_err_linux(e),
    };
    if resolved.trailing_slash || resolved.leaf_is_dot_or_dotdot {
        return ENOTDIR;
    }
    let meta = match resolved.fs.lookup(&resolved.rel_path) {
        Ok(m) => m,
        Err(e) => return vfs_err_linux(e),
    };
    if meta.file_type != FileType::File || (meta.mode & 0o111) == 0 {
        return EACCES;
    }
    let image_identity = if resolved.fs.fs_type() == "initrd" && meta.ino != 0 {
        Some(crate::user::elf::ElfImageIdentity {
            image_generation: crate::mm::elf_cache::INITRD_IMAGE_GENERATION,
            object_id: meta.ino,
        })
    } else {
        None
    };

    if let Some(static_bytes) = resolved.fs.static_slice(&resolved.rel_path) {
        return proc_ipc::finish_exec_image(
            proc,
            frame,
            static_bytes,
            &argv,
            &envp,
            image_identity,
            Some(resolved.abs_path),
        );
    }
    let raw_bytes = match proc_ipc::read_elf_from_bound_fs(&resolved.fs, &resolved.rel_path, meta.ino)
    {
        Ok(b) => b,
        Err(e) => return e,
    };
    proc_ipc::finish_exec_image(
        proc,
        frame,
        &raw_bytes,
        &argv,
        &envp,
        image_identity,
        Some(resolved.abs_path),
    )
}

fn linux_wait4(
    proc: &Arc<UserProcess>,
    pid: i64,
    wstatus_ptr: u64,
    options: u64,
    rusage_ptr: u64,
) -> i64 {
    // WUNTRACED and WCONTINUED also select ordinary exit events.
    if options & !(WNOHANG | 2 | 8) != 0 {
        return EINVAL;
    }
    if rusage_ptr != 0 {
        return ENOSYS;
    }
    let target_pid = if pid == 0 { -1 } else { pid };
    let nonblocking = (options & WNOHANG) != 0;
    let res = match user::waitpid_peek_for_parent_ex(
        proc.pid(),
        target_pid,
        Some(proc),
        nonblocking,
    ) {
        Ok(Some(pair)) => pair,
        Ok(None) => return 0, // WNOHANG 且子进程仍在运行
        Err(e) => return e,
    };
    let (waited_pid, exit_code) = res;
    if wstatus_ptr != 0 {
        // 标准 POSIX wait4 wstatus 编码：正常退出 = (code & 0xff) << 8；信号终止 = (-code) & 0x7f
        let wstatus: i32 = if exit_code >= 0 {
            (exit_code & 0xFF) << 8
        } else {
            exit_code.wrapping_neg() & 0x7F
        };
        if let Err(e) =
            uaccess::copy_to_user(&proc.address_space, wstatus_ptr, &wstatus.to_le_bytes())
        {
            return e;
        }
    }
    if user::try_consume_zombie(proc.pid(), waited_pid, Some(proc)) {
        waited_pid as i64
    } else {
        super::ECHILD
    }
}

fn fill_uts_field(dst: &mut [u8; 65], s: &str) {
    let b = s.as_bytes();
    let n = b.len().min(64);
    dst[..n].copy_from_slice(&b[..n]);
    dst[n] = 0;
}

#[inline(never)]
fn linux_uname(proc: &UserProcess, buf_ptr: u64) -> i64 {
    let mut u = LinuxUtsname {
        sysname: [0; 65],
        nodename: [0; 65],
        release: [0; 65],
        version: [0; 65],
        machine: [0; 65],
        domainname: [0; 65],
    };
    fill_uts_field(&mut u.sysname, "Linux");
    fill_uts_field(&mut u.nodename, "vexel-os");
    fill_uts_field(&mut u.release, "6.8.0-vexelos");
    fill_uts_field(&mut u.version, "#1 SMP VexelOS");
    #[cfg(target_arch = "x86_64")]
    fill_uts_field(&mut u.machine, "x86_64");
    #[cfg(target_arch = "riscv64")]
    fill_uts_field(&mut u.machine, "riscv64");
    fill_uts_field(&mut u.domainname, "(none)");
    let raw = unsafe {
        core::slice::from_raw_parts(
            (&u as *const LinuxUtsname) as *const u8,
            core::mem::size_of::<LinuxUtsname>(),
        )
    };
    match uaccess::copy_to_user(&proc.address_space, buf_ptr, raw) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

fn linux_arch_prctl(proc: &UserProcess, code: u64, addr: u64) -> i64 {
    #[cfg(target_arch = "x86_64")]
    match code {
        ARCH_SET_FS => {
            if sched::set_current_user_fs_base(addr) {
                0
            } else {
                EINVAL
            }
        }
        ARCH_GET_FS => {
            let fs_base = sched::current_user_fs_base();
            match uaccess::copy_to_user(&proc.address_space, addr, &fs_base.to_le_bytes()) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }
        _ => EINVAL,
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (proc, code, addr);
        ENOSYS
    }
}

#[inline(never)]
fn linux_prlimit64(
    proc: &UserProcess,
    pid: i32,
    resource: u32,
    new_limit_ptr: u64,
    old_limit_ptr: u64,
) -> i64 {
    if pid != 0 && (pid as u32) != proc.pid() {
        return EPERM;
    }
    if resource >= 16 {
        return EINVAL;
    }
    if new_limit_ptr != 0 {
        return EPERM;
    }
    if old_limit_ptr != 0 {
        let lim = match resource {
            3 => LinuxRlimit64 {
                // RLIMIT_STACK
                rlim_cur: crate::mm::addr::LINUX_USER_STACK_PAGES * PAGE_SIZE_4K,
                rlim_max: crate::mm::addr::LINUX_USER_STACK_PAGES * PAGE_SIZE_4K,
            },
            7 => LinuxRlimit64 {
                // RLIMIT_NOFILE
                rlim_cur: cap::MAX_FDS as u64,
                rlim_max: cap::MAX_FDS as u64,
            },
            _ => LinuxRlimit64 {
                rlim_cur: (crate::mm::address_space::MAX_USER_RESIDENT_PAGES as u64) * PAGE_SIZE_4K,
                rlim_max: (crate::mm::address_space::MAX_USER_RESIDENT_PAGES as u64) * PAGE_SIZE_4K,
            },
        };
        let raw = unsafe {
            core::slice::from_raw_parts((&lim as *const LinuxRlimit64) as *const u8, 16)
        };
        if let Err(e) = uaccess::copy_to_user(&proc.address_space, old_limit_ptr, raw) {
            return e;
        }
    }
    0
}

#[inline(never)]
fn linux_getrandom(proc: &UserProcess, buf_ptr: u64, len_u64: u64, flags: u32) -> i64 {
    // 仅放行 GRND_NONBLOCK (1) | GRND_RANDOM (2) | GRND_INSECURE (4)
    if (flags & !0x7) != 0 {
        return EINVAL;
    }
    let len = (len_u64 as usize).min(MAX_IO_CHUNK);
    if len == 0 {
        return 0;
    }
    let alloc_sz = len.min(IO_BOUNCE_SIZE);
    let mut kbuf = Vec::new();
    if kbuf.try_reserve_exact(alloc_sz).is_err() {
        return ENOMEM;
    }
    kbuf.resize(alloc_sz, 0);
    let mut total = 0usize;
    while total < len {
        let chunk = (len - total).min(alloc_sz);
        crate::arch::random::fill_bytes(&mut kbuf[..chunk]);
        let Some(dst_va) = buf_ptr.checked_add(total as u64) else {
            return if total > 0 { total as i64 } else { EFAULT };
        };
        if let Err(e) = uaccess::copy_to_user(&proc.address_space, dst_va, &kbuf[..chunk]) {
            return if total > 0 { total as i64 } else { e };
        }
        total += chunk;
    }
    total as i64
}

#[cfg(all(feature = "qemu-test", target_arch = "x86_64"))]
pub fn test_linux_readlink_capmode(
    proc: &UserProcess,
    path_ptr: u64,
    buf_ptr: u64,
    bufsiz: u64,
) -> i64 {
    linux_readlinkat(proc, AT_FDCWD as u64, path_ptr, buf_ptr, bufsiz)
}
