//! 文件与 VFS 类系统调用（`read` / `write` / `open` / `close` / `stat` / `unlink`）。

use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::agent::branch::{self, BranchRoute};
use crate::agent::checkout::{self, CheckoutError};
use crate::fs::vfs::{self, FileType, VfsError};
use crate::kprint;
use crate::net::tcp;
use crate::sync::TaskMutex;
use crate::user::cap::{self, AuditEventKind, CapRights, FdTarget, OpenFileInner};
use crate::user::ipc;
use crate::user::{UserProcess, uaccess};

use super::net::{sys_tcp_read, sys_tcp_write};
use super::{
    EACCES, EBADF, EBUSY, ECAPMODE, EEXIST, EFAULT, EINVAL, EISDIR, ENOMEM, ENOTDIR, EROFS,
    IO_BOUNCE_SIZE, MAX_IO_CHUNK, O_ACCMODE, O_CREAT, O_EXCL, O_EXEC, O_RDONLY, O_RDWR, O_TRUNC,
    O_WRONLY, UserStat, cap_err_to_errno, checkout_err_to_errno, lookup_and_check_fd,
    vfs_err_to_errno,
};

#[inline(never)]
fn write_console_chunks(proc: &UserProcess, buf_ptr: u64, len: usize) -> i64 {
    const CONSOLE_BOUNCE_SIZE: usize = 512;
    let mut kbuf = [0u8; CONSOLE_BOUNCE_SIZE];
    let mut total = 0usize;
    crate::console::with_batch(|| {
        while total < len {
            let chunk = (len - total).min(CONSOLE_BOUNCE_SIZE);
            let Some(src_va) = buf_ptr.checked_add(total as u64) else {
                return if total > 0 { total as i64 } else { EFAULT };
            };
            if let Err(e) = uaccess::copy_from_user(&proc.address_space, src_va, &mut kbuf[..chunk])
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
    })
}

#[inline(never)]
pub(super) fn sys_read(proc: &UserProcess, fd: u64, buf_ptr: u64, len_u64: u64) -> i64 {
    let (token_id, target) = match lookup_and_check_fd(proc, fd, CapRights::READ, "sys_read") {
        Ok(v) => v,
        Err(e) => return e,
    };
    let len = (len_u64 as usize).min(MAX_IO_CHUNK);
    if len == 0 {
        return 0;
    }

    match target {
        FdTarget::ConsoleStdin => crate::drivers::tty::read_stdin(proc, token_id, buf_ptr, len),
        FdTarget::ConsoleStdout | FdTarget::ConsoleStderr => EBADF,
        FdTarget::VfsFile(file_arc) => {
            // 可失败堆分配 4 KiB 中转块（压降单函数内核栈帧至 < 512 B，调用结束即刻释放零泄漏），并持 RtMutex 串行化共享游标
            let alloc_sz = len.min(IO_BOUNCE_SIZE);
            let mut kbuf = Vec::new();
            if kbuf.try_reserve_exact(alloc_sz).is_err() {
                return ENOMEM;
            }
            kbuf.resize(alloc_sz, 0);
            let mut f = file_arc.lock();
            let mut total = 0usize;
            while total < len {
                let chunk = (len - total).min(alloc_sz);
                let n = {
                    let OpenFileInner {
                        ref fs,
                        ref rel_path,
                        ino,
                        offset: cur_off,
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
                                vfs_err_to_errno(e)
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
                f.offset = f.offset.saturating_add(n as u64);
                total += n;
                if n < chunk {
                    break;
                }
            }
            total as i64
        }
        FdTarget::TcpSocket(sock) => sys_tcp_read(proc, fd as i32, token_id, &sock, buf_ptr, len),
        FdTarget::Pipe(pipe) => {
            if pipe.is_write() {
                EBADF
            } else {
                ipc::pipe_read(proc, token_id, &pipe, buf_ptr, len)
            }
        }
        FdTarget::PseudoDev(kind) => {
            use crate::user::cap::PseudoDevKind;
            match kind {
                PseudoDevKind::Null => 0,
                PseudoDevKind::Zero => {
                    let alloc_sz = len.min(IO_BOUNCE_SIZE);
                    let mut zbuf = Vec::new();
                    if zbuf.try_reserve_exact(alloc_sz).is_err() {
                        return ENOMEM;
                    }
                    zbuf.resize(alloc_sz, 0);
                    let mut total = 0usize;
                    while total < len {
                        let chunk = (len - total).min(alloc_sz);
                        let Some(dst_va) = buf_ptr.checked_add(total as u64) else {
                            return if total > 0 { total as i64 } else { EFAULT };
                        };
                        if let Err(e) =
                            uaccess::copy_to_user(&proc.address_space, dst_va, &zbuf[..chunk])
                        {
                            return if total > 0 { total as i64 } else { e };
                        }
                        total += chunk;
                    }
                    total as i64
                }
                PseudoDevKind::Urandom => {
                    let alloc_sz = len.min(IO_BOUNCE_SIZE);
                    let mut rbuf = Vec::new();
                    if rbuf.try_reserve_exact(alloc_sz).is_err() {
                        return ENOMEM;
                    }
                    rbuf.resize(alloc_sz, 0);
                    let mut total = 0usize;
                    while total < len {
                        let chunk = (len - total).min(alloc_sz);
                        crate::arch::random::fill_bytes(&mut rbuf[..chunk]);
                        let Some(dst_va) = buf_ptr.checked_add(total as u64) else {
                            return if total > 0 { total as i64 } else { EFAULT };
                        };
                        if let Err(e) =
                            uaccess::copy_to_user(&proc.address_space, dst_va, &rbuf[..chunk])
                        {
                            return if total > 0 { total as i64 } else { e };
                        }
                        total += chunk;
                    }
                    total as i64
                }
            }
        }
        FdTarget::IpcChannel(ch) => ch.stream_read(proc, token_id, buf_ptr, len),
        FdTarget::BrokerChannel(_) => crate::drivers::com2::read_user(proc, token_id, buf_ptr, len),
        FdTarget::EventPoll(_) => EINVAL,
    }
}

#[inline(never)]
pub(super) fn sys_write(proc: &UserProcess, fd: u64, buf_ptr: u64, len_u64: u64) -> i64 {
    let (token_id, target) = match lookup_and_check_fd(proc, fd, CapRights::WRITE, "sys_write") {
        Ok(v) => v,
        Err(e) => return e,
    };
    let len = (len_u64 as usize).min(MAX_IO_CHUNK);
    if len == 0 {
        return 0;
    }

    match target {
        FdTarget::ConsoleStdout | FdTarget::ConsoleStderr => {
            write_console_chunks(proc, buf_ptr, len)
        }
        FdTarget::ConsoleStdin => EBADF,
        FdTarget::VfsFile(file_arc) => {
            // 可失败堆分配 4 KiB 中转块（压降单函数内核栈帧至 < 512 B，调用结束即刻释放零泄漏），并持 RtMutex 串行化共享游标
            let alloc_sz = len.min(IO_BOUNCE_SIZE);
            let mut kbuf = Vec::new();
            if kbuf.try_reserve_exact(alloc_sz).is_err() {
                return ENOMEM;
            }
            kbuf.resize(alloc_sz, 0);
            let mut f = file_arc.lock();
            let mut total = 0usize;
            while total < len {
                let chunk = (len - total).min(alloc_sz);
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
        FdTarget::TcpSocket(sock) => sys_tcp_write(proc, fd as i32, token_id, &sock, buf_ptr, len),
        FdTarget::Pipe(pipe) => {
            if !pipe.is_write() {
                EBADF
            } else {
                ipc::pipe_write(proc, token_id, &pipe, buf_ptr, len)
            }
        }
        FdTarget::PseudoDev(_) => len as i64,
        FdTarget::IpcChannel(ch) => ch.stream_write(proc, token_id, buf_ptr, len),
        FdTarget::BrokerChannel(_) => {
            crate::drivers::com2::write_user(proc, token_id, buf_ptr, len)
        }
        FdTarget::EventPoll(_) => EINVAL,
    }
}

pub(super) fn sys_open(proc: &UserProcess, path_ptr: u64, flags: u32, mode: u16) -> i64 {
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
    if acc == 3 || (flags & !(O_ACCMODE | O_CREAT | O_EXCL | O_TRUNC | O_EXEC)) != 0 {
        return EINVAL;
    }
    let want_read = acc == O_RDONLY || acc == O_RDWR;
    let want_write = acc == O_WRONLY || acc == O_RDWR;
    let want_creat = (flags & O_CREAT) != 0;
    let want_excl = (flags & O_EXCL) != 0;
    let want_trunc = (flags & O_TRUNC) != 0;
    let want_exec = (flags & O_EXEC) != 0;
    if want_exec && (want_write || want_creat || want_trunc) {
        return EINVAL;
    }

    let raw_path =
        match uaccess::copy_user_str(&proc.address_space, path_ptr, uaccess::MAX_USER_STR_LEN) {
            Ok(s) => s,
            Err(e) => return e,
        };

    // 契约一（外化屏障）：若进程绑定了不可逃逸 BranchContext，则普通标准 POSIX `SYS_OPEN`
    // 透明路由至绑定 `/wt/<id>` Checkout 层（原生享有四类策略、Secret 硬件拦截与 Buddy MemTier 暂存），
    // 并严密阻断任何跳出分支访问宿主机主树或其他 `/wt/<other>` 的越界企图。
    if let Some(bctx) = proc.branch_ctx() {
        let allow_ro_bin = !want_write && !want_creat && !want_trunc;
        match branch::route_posix_path(&bctx, &raw_path, allow_ro_bin) {
            BranchRoute::BranchRel {
                branch_id,
                rel_path,
            } => {
                if want_exec {
                    cap::record_cap_event(
                        proc.pid(),
                        AuditEventKind::CapDenied,
                        -1,
                        branch_id,
                        CapRights::EMPTY,
                        CapRights::EXEC,
                        "BRANCH_OPEN_EXEC_DENIED",
                    );
                    return EACCES;
                }
                if raw_path.ends_with('/') {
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
                let opened = match checkout::open_file_by_id(
                    branch_id,
                    &rel_path,
                    want_write,
                    want_creat,
                    want_excl,
                    want_trunc,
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
                                "BRANCH_POSIX_SECRET_BLOCKED",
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
                    proc_snapshot: None,
                    dir_cursor: 0,
                    virtual_path: None,
                })));
                proc.cap_table.lock().commit_reserved_fd(fd, token_id, target);
                return fd as i64;
            }
            BranchRoute::ReadOnlySysBin => {
                // 允许分支内进程只读打开 InitRD `/bin/*.elf`（不写不改）
            }
            BranchRoute::ReadOnlyInputs { .. } => {
                if want_write || want_creat || want_trunc {
                    return EROFS;
                }
                return EACCES;
            }
            BranchRoute::PseudoDev(kind) => {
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
                    .commit_reserved_fd(fd, token_id, FdTarget::PseudoDev(kind));
                return fd as i64;
            }
            BranchRoute::ReadOnlyProc | BranchRoute::ProcSelfExe => return EACCES,
            BranchRoute::EscapeDenied(reason) => {
                cap::record_cap_event(
                    proc.pid(),
                    AuditEventKind::CapModeDenied,
                    -1,
                    bctx.branch_id,
                    CapRights::EMPTY,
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

    // 直接通过 VFS 逐分量路径解析原始用户路径（保留中间目录校验与末尾 `/` 检查，绝不先折叠）
    let resolved = match vfs::resolve_from("/", &raw_path) {
        Ok(r) => r,
        Err(e) => return vfs_err_to_errno(e),
    };

    // 在任何文件创建/截断或 FD 分配之前先拒绝只读挂载点上的写/创建/截断请求
    if resolved.fs.read_only() && (want_write || want_creat || want_trunc) {
        return EROFS;
    }

    let is_bin_elf =
        want_read && !want_write && resolved.abs_path.starts_with("/bin/") && resolved.abs_path.ends_with(".elf");
    let grant_exec = want_exec || is_bin_elf;

    let mut rights = CapRights::STAT | CapRights::DERIVE | CapRights::REVOKE;
    if want_read {
        rights |= CapRights::READ;
    }
    if want_write {
        rights |= CapRights::WRITE;
    }
    if grant_exec {
        rights |= CapRights::EXEC;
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
            if grant_exec && (m.mode & 0o111) == 0 {
                cap::release_token(token_id);
                proc.cap_table.lock().cancel_reserved_fd(fd);
                return EACCES;
            }
            // 单 Inode W^X 防别名不变量：目标 ext4 文件存在活跃 PROT_EXEC 映射期间拒绝一切可写打开（无论是否带 O_TRUNC）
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
        proc_snapshot: None,
        dir_cursor: 0,
        virtual_path: None,
    })));
    proc.cap_table.lock().commit_reserved_fd(fd, token_id, target);
    fd as i64
}

pub(super) fn sys_close(proc: &UserProcess, fd_raw: u64) -> i64 {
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

pub(super) fn sys_stat(proc: &UserProcess, fd_raw: u64, stat_buf_ptr: u64) -> i64 {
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
        FdTarget::Pipe(pipe) => UserStat {
            ino: 0,
            size: pipe.buffered_len() as u64,
            mode: if pipe.is_write() { 0o200 } else { 0o400 },
            file_type: 6, // Pipe
        },
        FdTarget::IpcChannel(ch) => UserStat {
            ino: ch.side() as u64,
            size: ch.queued_count() as u64,
            mode: 0o600,
            file_type: 7, // IpcChannel
        },
        FdTarget::EventPoll(ep) => UserStat {
            ino: 0,
            size: ep.watch_count() as u64,
            mode: 0o600,
            file_type: 8, // EventPoll
        },
        FdTarget::PseudoDev(_) => UserStat {
            ino: 0,
            size: 0,
            mode: 0o666,
            file_type: 3, // CharDev
        },
        FdTarget::BrokerChannel(_) => UserStat {
            ino: 0x2F8,
            size: 0,
            mode: 0o600,
            file_type: 3, // CharDev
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

/// 删除 VFS 路径文件（当 `expected_ino != 0` 时执行单锁原子 `unlink_bound` 校验 inode 身份）；
/// 在 Capsicum 能力模式下立即拒绝返回 `ECAPMODE` 并记录安全审计。
pub(super) fn sys_unlink(proc: &UserProcess, path_ptr: u64, expected_ino: u64) -> i64 {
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
    if let Some(bctx) = proc.branch_ctx() {
        return match branch::route_posix_path(&bctx, &raw_path, false) {
            BranchRoute::BranchRel {
                branch_id,
                rel_path,
            } => {
                if raw_path.ends_with('/') {
                    return EINVAL;
                }
                match checkout::unlink_in_checkout(branch_id, &rel_path, true) {
                    Ok(()) => 0,
                    Err(e) => {
                        if e == CheckoutError::AccessDenied
                            && checkout::classify_path(&rel_path).is_secret()
                        {
                            cap::record_cap_event(
                                proc.pid(),
                                AuditEventKind::SecretDenied,
                                -1,
                                branch_id,
                                CapRights::EMPTY,
                                CapRights::WRITE,
                                "BRANCH_POSIX_UNLINK_SECRET",
                            );
                        }
                        checkout_err_to_errno(e)
                    }
                }
            }
            BranchRoute::EscapeDenied(reason) => {
                cap::record_cap_event(
                    proc.pid(),
                    AuditEventKind::CapModeDenied,
                    -1,
                    bctx.branch_id,
                    CapRights::EMPTY,
                    CapRights::WRITE,
                    reason,
                );
                EACCES
            }
            BranchRoute::ReadOnlyInputs { .. } => EROFS,
            BranchRoute::PseudoDev(_) | BranchRoute::ReadOnlyProc | BranchRoute::ProcSelfExe => EACCES,
            BranchRoute::ReadOnlySysBin => {
                cap::record_cap_event(
                    proc.pid(),
                    AuditEventKind::CapModeDenied,
                    -1,
                    bctx.branch_id,
                    CapRights::EMPTY,
                    CapRights::WRITE,
                    "BRANCH_UNLINK_READONLY_SYSBIN",
                );
                EACCES
            }
            BranchRoute::Invalid => EINVAL,
        };
    }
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

/// 创建 VFS 目录（仅限非 `cap_mode` 且非受限分支的宿主进程，供 `vexel-brokerd` 管理 `/mnt/ext4/.cr_inputs`）。
pub(super) fn sys_mkdir(proc: &UserProcess, path_ptr: u64, mode: u16) -> i64 {
    if proc.in_cap_mode() || proc.has_branch_ctx() {
        cap::record_cap_event(
            proc.pid(),
            AuditEventKind::CapModeDenied,
            -1,
            0,
            CapRights::EMPTY,
            CapRights::WRITE,
            "CAPMODE_MKDIR",
        );
        return ECAPMODE;
    }
    let raw_path =
        match uaccess::copy_user_str(&proc.address_space, path_ptr, uaccess::MAX_USER_STR_LEN) {
            Ok(s) => s,
            Err(e) => return e,
        };
    match vfs::mkdir(&raw_path, mode) {
        Ok(_) => {
            checkout::note_host_path_change(&raw_path);
            0
        }
        Err(e) => vfs_err_to_errno(e),
    }
}

/// 删除空 VFS 目录（仅限非 `cap_mode` 且非受限分支的宿主进程）。
pub(super) fn sys_rmdir(proc: &UserProcess, path_ptr: u64) -> i64 {
    if proc.in_cap_mode() || proc.has_branch_ctx() {
        cap::record_cap_event(
            proc.pid(),
            AuditEventKind::CapModeDenied,
            -1,
            0,
            CapRights::EMPTY,
            CapRights::WRITE,
            "CAPMODE_RMDIR",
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
    if resolved.leaf_is_dot_or_dotdot || resolved.rel_path.is_empty() {
        return EINVAL;
    }
    match resolved.fs.unlink(&resolved.rel_path) {
        Ok(()) => {
            checkout::note_host_path_change(&resolved.abs_path);
            0
        }
        Err(e) => vfs_err_to_errno(e),
    }
}

#[cfg(feature = "qemu-test")]
pub fn test_sys_read(proc: &UserProcess, fd: u64, buf_ptr: u64, len: u64) -> i64 {
    sys_read(proc, fd, buf_ptr, len)
}

#[cfg(feature = "qemu-test")]
pub fn test_sys_write(proc: &UserProcess, fd: u64, buf_ptr: u64, len: u64) -> i64 {
    sys_write(proc, fd, buf_ptr, len)
}

#[cfg(feature = "qemu-test")]
pub fn test_sys_open(proc: &UserProcess, path_ptr: u64, flags: u32, mode: u16) -> i64 {
    sys_open(proc, path_ptr, flags, mode)
}

#[cfg(feature = "qemu-test")]
pub fn test_sys_close(proc: &UserProcess, fd: u64) -> i64 {
    sys_close(proc, fd)
}
