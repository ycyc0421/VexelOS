//! 进程管理、Capsicum 能力操控、管道、`execve`/`fexecve`、能力传递 IPC 与 `EventPoll` 系统调用。

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::agent::branch::{self, BranchRoute};
use crate::agent::domain;
use crate::arch::syscall::SyscallFrame;
use crate::fs::vfs::{self, FileType};
use crate::sched;
use crate::sync::TaskMutex;
use crate::user::cap::{self, AuditEventKind, CapError, CapRights, FdTarget, OpenFileInner};
use crate::user::elf::{self, ElfError};
use crate::user::epoll::{self, EventPoll};
use crate::user::ipc::{IpcChannelEnd, MAX_IPC_MSG_LEN, PipeEnd, TransferredCap};
use crate::user::{self, UserProcess, uaccess};

use super::{
    E2BIG, EACCES, EAGAIN, EBADF, ECAPMODE, EFAULT, EINTR, EINVAL, EMSGSIZE, ENOMEM, ENOTDIR,
    EREVOKED, MAX_EXEC_ARGS, MAX_EXEC_BYTES, MAX_EXEC_ELF_BYTES, MAX_EXEC_ENVS, cap_err_to_errno,
    lookup_and_check_fd, vfs_err_to_errno,
};

#[inline(never)]
pub(super) fn sys_fork(parent: &Arc<UserProcess>, parent_frame: &SyscallFrame) -> i64 {
    fork_process(parent, parent_frame, false)
}

// vfork 使用独立 CoW 地址空间，父任务等到子进程提交 exec 或发布退出记录。
pub(super) fn fork_process(
    parent: &Arc<UserProcess>,
    parent_frame: &SyscallFrame,
    vfork: bool,
) -> i64 {
    let parent_pid = parent.pid();
    let parent_dom = parent.domain_id();
    if parent_dom != 0 {
        match domain::check_fork_allowed(parent_dom) {
            Ok(()) => {}
            Err(domain::DomainError::SlotsFull) => return EAGAIN,
            Err(_) => return EINTR,
        }
    }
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
    let child_caps = match parent.cap_table.lock().clone_for_fork() {
        Ok(c) => c,
        Err(_) => {
            parent.cancel_child_slot();
            return ENOMEM;
        }
    };

    let child_proc = Arc::new(UserProcess::new_full(
        parent_pid,
        child_as,
        child_caps,
        parent.in_cap_mode(),
        parent.bound_wt_id(),
        parent_dom,
        parent.branch_ctx(),
        parent.allowed_net_endpoint(),
        parent.child_lineage_pids(),
    ));
    child_proc.vfork_pending.store(vfork, Ordering::Release);
    child_proc.set_personality(parent.personality());
    child_proc.linux.inherit(&parent.linux);
    child_proc.set_cwd(parent.cwd());
    child_proc.set_exe_path(parent.exe_path());
    let mut child_frame = *parent_frame;
    child_frame.set_ret(0); // fork() 在子进程中返回 0

    let mut exit_res = Some(exit_reservation);
    let child_for_hook = Arc::clone(&child_proc);
    let child_tid = match sched::spawn_forked_user_task(
        child_pml4,
        child_pcid,
        Arc::clone(&child_proc),
        child_frame,
        |tid| {
            if let Some(res) = exit_res.take() {
                res.bind_and_commit(tid, parent_pid);
            }
            parent.commit_child_slot(tid);
            if parent_dom != 0 && !domain::register_forked_member(parent_dom, tid) {
                child_for_hook.mark_killed(-9);
            }
        },
    ) {
        Ok(tid) => tid,
        Err(_) => {
            parent.cancel_child_slot();
            return ENOMEM;
        }
    };

    if vfork {
        // 与退出路径同序持有 SCHED -> EXIT_TABLE，避免先退出后阻塞丢失唤醒。
        let pending = || {
            !parent.is_killed()
                && child_proc.vfork_pending.load(Ordering::Acquire)
                && user::EXIT_TABLE.lock().peek(parent_pid, Some(child_tid)).is_none()
        };
        while pending() {
            sched::block_current_if(sched::task::WaitReason::ChildExit(parent_pid), |_| pending());
        }
    }
    child_tid as i64
}

pub(super) fn sys_waitpid(proc: &Arc<UserProcess>, target_pid: i64, status_ptr: u64) -> i64 {
    sys_waitpid_inner(proc, target_pid, status_ptr, false)
}

pub(super) fn sys_waitpid_nohang(proc: &Arc<UserProcess>, target_pid: i64, status_ptr: u64) -> i64 {
    sys_waitpid_inner(proc, target_pid, status_ptr, true)
}

fn sys_waitpid_inner(
    proc: &Arc<UserProcess>,
    target_pid: i64,
    status_ptr: u64,
    nohang: bool,
) -> i64 {
    let (waited_pid, exit_code) = match user::waitpid_peek_for_parent_ex(
        proc.pid(),
        target_pid,
        Some(proc),
        nohang,
    ) {
        Ok(Some(pair)) => pair,
        Ok(None) => return 0,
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

pub(super) fn sys_cap_derive(proc: &UserProcess, fd_raw: u64, mask_bits: u32) -> i64 {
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
                proc_snapshot: None,
                dir_cursor: 0,
                virtual_path: orig.virtual_path.clone(),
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

pub(super) fn sys_cap_revoke(proc: &UserProcess, fd_raw: u64) -> i64 {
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
            // 立即唤醒可能正休眠于 EventPoll 等待该能力状态的任务（触发 EPOLLERR|EPOLLHUP）
            epoll::notify_event();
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

pub(super) fn sys_cap_rights(proc: &UserProcess, fd_raw: u64) -> i64 {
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
pub(super) fn sys_cap_enter(proc: &UserProcess) -> i64 {
    let was_entered = proc.in_cap_mode();
    proc.enter_cap_mode();
    // [E-2] 进入不可逆 Capsicum 沙箱瞬间自动剥离本进程可能持有的前台交互 TTY 归属
    crate::drivers::tty::release_foreground_if_owner(proc.pid());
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

// ============================================================================
// M12 新增系统调用实现：Pipe / dup2 / execve / fexecve / Cap-IPC / EventPoll
// ============================================================================

/// M12 `SYS_PIPE(fds_out_ptr) -> 0 | -errno`（允许在 `cap_mode` 下调用，失败零 FD/CapTree 泄漏）。
#[inline(never)]
pub(super) fn sys_pipe(proc: &UserProcess, fds_out_ptr: u64) -> i64 {
    if let Err(e) = uaccess::validate_user_range(fds_out_ptr, 16) {
        return e;
    }

    let (r_fd, w_fd) = {
        let mut tbl = proc.cap_table.lock();
        let r_fd = match tbl.reserve_fd() {
            Ok(fd) => fd,
            Err(e) => return cap_err_to_errno(e),
        };
        let w_fd = match tbl.reserve_fd() {
            Ok(fd) => fd,
            Err(e) => {
                tbl.cancel_reserved_fd(r_fd);
                return cap_err_to_errno(e);
            }
        };
        (r_fd, w_fd)
    };

    let r_tok = match cap::create_root_token(
        CapRights::READ | CapRights::STAT | CapRights::DERIVE | CapRights::REVOKE,
    ) {
        Ok(id) => id,
        Err(e) => {
            let mut tbl = proc.cap_table.lock();
            tbl.cancel_reserved_fd(w_fd);
            tbl.cancel_reserved_fd(r_fd);
            return cap_err_to_errno(e);
        }
    };
    let w_tok = match cap::create_root_token(
        CapRights::WRITE | CapRights::STAT | CapRights::DERIVE | CapRights::REVOKE,
    ) {
        Ok(id) => id,
        Err(e) => {
            cap::release_token(r_tok);
            let mut tbl = proc.cap_table.lock();
            tbl.cancel_reserved_fd(w_fd);
            tbl.cancel_reserved_fd(r_fd);
            return cap_err_to_errno(e);
        }
    };

    let (r_end, w_end) = PipeEnd::new_pair();
    {
        let mut tbl = proc.cap_table.lock();
        tbl.commit_reserved_fd(r_fd, r_tok, FdTarget::Pipe(r_end));
        tbl.commit_reserved_fd(w_fd, w_tok, FdTarget::Pipe(w_end));
    }

    let mut raw = [0u8; 16];
    raw[0..8].copy_from_slice(&(r_fd as u64).to_le_bytes());
    raw[8..16].copy_from_slice(&(w_fd as u64).to_le_bytes());
    if let Err(e) = uaccess::copy_to_user(&proc.address_space, fds_out_ptr, &raw) {
        // 写回失败：锁外析构两端，确保零 FD / CapTree / Pipe 泄漏
        let (e1, e2) = {
            let mut tbl = proc.cap_table.lock();
            (tbl.close(r_fd).ok(), tbl.close(w_fd).ok())
        };
        drop(e1);
        drop(e2);
        return e;
    }
    0
}

/// M12 `SYS_DUP2(old_fd, new_fd) -> new_fd | -errno`（允许在 `cap_mode` 下调用，严守锁外析构与零提权）。
pub(super) fn sys_dup2(proc: &UserProcess, old_fd_raw: u64, new_fd_raw: u64) -> i64 {
    let Ok(old_fd) = usize::try_from(old_fd_raw) else {
        return EBADF;
    };
    let Ok(new_fd) = usize::try_from(new_fd_raw) else {
        return EBADF;
    };
    let replaced = match proc.cap_table.lock().dup2(old_fd, new_fd) {
        Ok(r) => r,
        Err(e) => return cap_err_to_errno(e),
    };
    drop(replaced);
    new_fd as i64
}

/// 安全从用户态读取 NUL 终止指针数组（`argv` / `envp`），受 `max_items` 与累计 `MAX_EXEC_BYTES` 双重约束。
fn copy_user_str_array(
    proc: &UserProcess,
    arr_ptr: u64,
    max_items: usize,
    total_bytes: &mut usize,
) -> Result<Vec<String>, i64> {
    if arr_ptr == 0 {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for i in 0..=max_items {
        let ptr_va = arr_ptr
            .checked_add((i as u64).saturating_mul(8))
            .ok_or(EFAULT)?;
        let mut ptr_buf = [0u8; 8];
        uaccess::copy_from_user(&proc.address_space, ptr_va, &mut ptr_buf)?;
        let str_ptr = u64::from_le_bytes(ptr_buf);
        if str_ptr == 0 {
            break;
        }
        if i == max_items {
            return Err(E2BIG);
        }
        let s = uaccess::copy_user_str(&proc.address_space, str_ptr, uaccess::MAX_USER_STR_LEN)?;
        let need = s.len().saturating_add(1);
        if total_bytes.saturating_add(need) > MAX_EXEC_BYTES {
            return Err(E2BIG);
        }
        *total_bytes += need;
        out.push(s);
    }
    Ok(out)
}

/// 在修改当前进程地址空间之前完整提取并校验 `argv` / `envp`。
pub(super) fn copy_exec_argv_envp(
    proc: &UserProcess,
    argv_ptr: u64,
    envp_ptr: u64,
) -> Result<(Vec<String>, Vec<String>), i64> {
    let mut total_bytes = 0usize;
    let argv = copy_user_str_array(proc, argv_ptr, MAX_EXEC_ARGS, &mut total_bytes)?;
    let envp = copy_user_str_array(proc, envp_ptr, MAX_EXEC_ENVS, &mut total_bytes)?;
    Ok((argv, envp))
}

/// 在不修改共享文件偏移的前提下从指定 VFS 绑定文件读入完整 ELF64 字节（受 `MAX_EXEC_ELF_BYTES` 约束）。
pub(super) fn read_elf_from_bound_fs(
    fs: &Arc<dyn crate::fs::vfs::Filesystem>,
    rel_path: &str,
    ino: u64,
) -> Result<Vec<u8>, i64> {
    let meta = fs.stat_bound(rel_path, ino).map_err(vfs_err_to_errno)?;
    if meta.file_type != FileType::File {
        return Err(EACCES);
    }
    let size = usize::try_from(meta.size).map_err(|_| E2BIG)?;
    if size == 0 {
        return Err(EINVAL);
    }
    if size > MAX_EXEC_ELF_BYTES {
        return Err(E2BIG);
    }
    let mut raw = Vec::new();
    if raw.try_reserve_exact(size).is_err() {
        return Err(ENOMEM);
    }
    raw.resize(size, 0);
    let mut off = 0usize;
    while off < size {
        let n = fs
            .read_bound(rel_path, ino, off as u64, &mut raw[off..size])
            .map_err(vfs_err_to_errno)?;
        if n == 0 {
            raw.truncate(off);
            break;
        }
        off += n;
    }
    Ok(raw)
}

/// 用新加载的 `W^X` ELF64 映像原子替换当前进程地址空间与 `SyscallFrame`（保留 FD 表、能力模式、配额与绑定状态）。
#[inline(never)]
pub(super) fn finish_exec_image(
    proc: &UserProcess,
    frame: &mut SyscallFrame,
    raw_bytes: &[u8],
    argv: &[String],
    envp: &[String],
    image_identity: Option<elf::ElfImageIdentity>,
    new_exe_path: Option<String>,
) -> i64 {
    let zero_on_free = proc.address_space.lock().zero_on_free_enabled();
    let loaded = match elf::load_exec_image(
        raw_bytes,
        proc.mem_account(),
        zero_on_free,
        argv,
        envp,
        image_identity,
        new_exe_path.as_deref().unwrap_or(""),
        !proc.in_cap_mode(),
    ) {
        Ok(l) => l,
        Err(ElfError::QuotaExceeded) => {
            cap::record_cap_event(
                proc.pid(),
                AuditEventKind::MemQuotaDenied,
                -1,
                0,
                CapRights::EMPTY,
                CapRights::EXEC,
                "execve/fexecve mem_quota_pages exceeded",
            );
            return ENOMEM;
        }
        Err(ElfError::OutOfMemory) => return ENOMEM,
        Err(_) => return EINVAL,
    };

    // A writable workspace ELF may carry a forged native ABI note.
    if new_exe_path.as_deref().is_some_and(|path| path.starts_with("/workspace/"))
        && loaded.personality != crate::user::AbiPersonality::Linux
    {
        return EACCES;
    }
    let new_pml4 = loaded.address_space.pml4_phys();
    let new_pcid = loaded.address_space.pcid();
    let new_personality = loaded.personality;
    let entry_rip = loaded.entry_rip;
    let user_rsp = loaded.user_rsp;
    let argc = loaded.argc;
    let argv_ptr = loaded.argv_ptr;
    let envp_ptr = loaded.envp_ptr;

    // 1. 替换 UserProcess.address_space（保留 old_as 存活至 CR3 与 Task.pml4_phys 原子切换完成之后）
    let old_as = {
        let mut as_guard = proc.address_space.lock();
        core::mem::replace(&mut *as_guard, loaded.address_space)
    };
    // 2. 在 SCHED 关中断临界区内原子更新 Task.pml4_phys/pcid、清零 IA32_FS_BASE、按人格切换 FPU 并加载硬件 CR3
    if sched::update_current_exec_state(new_pml4, new_pcid, new_personality).is_err() {
        let failed_as = {
            let mut as_guard = proc.address_space.lock();
            core::mem::replace(&mut *as_guard, old_as)
        };
        drop(failed_as);
        return ENOMEM;
    }
    // 3. 在开中断锁外安全销毁旧 AddressSpace（触发跨核 IPI TLB Shootdown、Zero-on-Free 与零泄漏回收）
    drop(old_as);
    // 3b. 关闭所有标记了 FD_CLOEXEC 的描述符（严格在锁外析构，避免锁内 TcpSocketFd/Pipe drop）
    let cloexec_entries = proc.cap_table.lock().take_cloexec_fds();
    drop(cloexec_entries);
    // 3c. 随新映像切换 ABI 人格并更新 /proc/self/exe
    proc.set_personality(new_personality);
    proc.linux.execed.store(true, Ordering::Release);
    proc.linux.actions.lock().retain(|(_, action)| action.handler == 1);
    proc.linux.set_cmdline(argv);
    if let Some(p) = new_exe_path {
        proc.set_exe_path(p);
    }
    // 4. 擦除旧任务私有 Prompt（新映像参数经由 System V argv/envp 传递）
    proc.scrub_prompt();

    // 5. 清洗全部通用寄存器防止旧映像寄存器泄漏，并按人格配置用户态返回新入口
    *frame = SyscallFrame::new_user_entry_for_personality(
        new_personality,
        entry_rip,
        user_rsp,
        argc,
        argv_ptr,
        envp_ptr,
    );
    if proc.vfork_pending.swap(false, Ordering::AcqRel) {
        sched::wake_parent_for_child_exit(proc.parent_pid());
        sched::interrupt_linux(proc.parent_pid());
    }
    0
}

/// M12 `SYS_EXECVE(path_ptr, argv_ptr, envp_ptr) -> 0 (不返旧映像) | -errno`（`cap_mode` 下严格 `ECAPMODE` + 审计拦截）。
#[inline(never)]
pub(super) fn sys_execve(
    proc: &UserProcess,
    frame: &mut SyscallFrame,
    path_ptr: u64,
    argv_ptr: u64,
    envp_ptr: u64,
) -> i64 {
    if proc.in_cap_mode() {
        cap::record_cap_event(
            proc.pid(),
            AuditEventKind::CapModeDenied,
            -1,
            0,
            CapRights::EMPTY,
            CapRights::EXEC,
            "CAPMODE_EXECVE",
        );
        return ECAPMODE;
    }

    let raw_path =
        match uaccess::copy_user_str(&proc.address_space, path_ptr, uaccess::MAX_USER_STR_LEN) {
            Ok(s) => s,
            Err(e) => return e,
        };
    let (argv, envp) = match copy_exec_argv_envp(proc, argv_ptr, envp_ptr) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if let Some(bctx) = proc.branch_ctx() {
        match branch::route_posix_path(&bctx, &raw_path, true) {
            BranchRoute::ReadOnlySysBin => {}
            BranchRoute::BranchRel { .. }
            | BranchRoute::ReadOnlyInputs { .. }
            | BranchRoute::PseudoDev(_)
            | BranchRoute::ReadOnlyProc | BranchRoute::ProcSelfExe => {
                cap::record_cap_event(
                    proc.pid(),
                    AuditEventKind::CapDenied,
                    -1,
                    bctx.branch_id,
                    CapRights::EMPTY,
                    CapRights::EXEC,
                    "BRANCH_EXECVE_UNTRUSTED_DENIED",
                );
                return EACCES;
            }
            BranchRoute::EscapeDenied(reason) => {
                cap::record_cap_event(
                    proc.pid(),
                    AuditEventKind::CapModeDenied,
                    -1,
                    bctx.branch_id,
                    CapRights::EMPTY,
                    CapRights::EXEC,
                    reason,
                );
                return EACCES;
            }
            BranchRoute::Invalid => return EINVAL,
        }
    }

    let resolved = match vfs::resolve_from("/", &raw_path) {
        Ok(r) => r,
        Err(e) => return vfs_err_to_errno(e),
    };
    if resolved.trailing_slash || resolved.leaf_is_dot_or_dotdot {
        return ENOTDIR;
    }
    let meta = match resolved.fs.lookup(&resolved.rel_path) {
        Ok(m) => m,
        Err(e) => return vfs_err_to_errno(e),
    };
    if meta.file_type != FileType::File || (meta.mode & 0o111) == 0 {
        return EACCES;
    }
    let image_identity = if resolved.fs.fs_type() == "initrd" && meta.ino != 0 {
        Some(elf::ElfImageIdentity {
            image_generation: crate::mm::elf_cache::INITRD_IMAGE_GENERATION,
            object_id: meta.ino,
        })
    } else {
        None
    };

    if let Some(static_bytes) = resolved.fs.static_slice(&resolved.rel_path) {
        return finish_exec_image(
            proc,
            frame,
            static_bytes,
            &argv,
            &envp,
            image_identity,
            Some(resolved.abs_path),
        );
    }
    let raw_bytes = match read_elf_from_bound_fs(&resolved.fs, &resolved.rel_path, meta.ino) {
        Ok(b) => b,
        Err(e) => return e,
    };

    finish_exec_image(
        proc,
        frame,
        &raw_bytes,
        &argv,
        &envp,
        image_identity,
        Some(resolved.abs_path),
    )
}

/// M12 `SYS_FEXECVE(elf_fd, argv_ptr, envp_ptr) -> 0 (不返旧映像) | -errno`（支持 `cap_mode`，要求持有 `CapRights::EXEC`）。
#[inline(never)]
pub(super) fn sys_fexecve(
    proc: &UserProcess,
    frame: &mut SyscallFrame,
    elf_fd: u64,
    argv_ptr: u64,
    envp_ptr: u64,
) -> i64 {
    let (_, target) = match lookup_and_check_fd(proc, elf_fd, CapRights::EXEC, "sys_fexecve") {
        Ok(v) => v,
        Err(e) => return e,
    };
    let FdTarget::VfsFile(file_arc) = target else {
        return EACCES;
    };

    let (argv, envp) = match copy_exec_argv_envp(proc, argv_ptr, envp_ptr) {
        Ok(v) => v,
        Err(e) => return e,
    };

    let (static_slice_opt, raw_bytes_opt, image_identity, exe_path) = {
        let f = file_arc.lock();
        if proc.has_branch_ctx() && f.fs.fs_type() == "checkout" {
            cap::record_cap_event(
                proc.pid(),
                AuditEventKind::CapDenied,
                elf_fd as i32,
                proc.branch_ctx().map(|b| b.branch_id).unwrap_or(0),
                CapRights::EMPTY,
                CapRights::EXEC,
                "BRANCH_FEXECVE_UNTRUSTED_DENIED",
            );
            return EACCES;
        }
        let identity = if f.fs.fs_type() == "initrd" && f.ino != 0 {
            Some(elf::ElfImageIdentity {
                image_generation: crate::mm::elf_cache::INITRD_IMAGE_GENERATION,
                object_id: f.ino,
            })
        } else {
            None
        };
        let abs = if f.mountpoint == "/" {
            alloc::format!("/{}", f.rel_path)
        } else if f.rel_path.is_empty() {
            f.mountpoint.clone()
        } else {
            alloc::format!("{}/{}", f.mountpoint, f.rel_path)
        };
        if let Some(sl) = f.fs.static_slice(&f.rel_path) {
            (Some(sl), None, identity, Some(abs))
        } else {
            let bytes = match read_elf_from_bound_fs(&f.fs, &f.rel_path, f.ino) {
                Ok(b) => b,
                Err(e) => return e,
            };
            (None, Some(bytes), identity, Some(abs))
        }
    };

    if let Some(sl) = static_slice_opt {
        return finish_exec_image(proc, frame, sl, &argv, &envp, image_identity, exe_path);
    }
    let raw_bytes = raw_bytes_opt.unwrap_or_default();
    finish_exec_image(proc, frame, &raw_bytes, &argv, &envp, image_identity, exe_path)
}

const IPC_PAIR_NONBLOCK_A: u64 = 1 << 0;
const IPC_PAIR_NONBLOCK_B: u64 = 1 << 1;

/// M12 `SYS_IPC_PAIR(fds_out_ptr, flags) -> 0 | -errno`（创建双向能力传递 IPC 通道对，允许在 `cap_mode` 下调用）。
#[inline(never)]
pub(super) fn sys_ipc_pair(proc: &UserProcess, fds_out_ptr: u64, flags: u64) -> i64 {
    if (flags & !(IPC_PAIR_NONBLOCK_A | IPC_PAIR_NONBLOCK_B)) != 0 {
        return EINVAL;
    }
    if let Err(e) = uaccess::validate_user_range(fds_out_ptr, 16) {
        return e;
    }

    let (fd_a, fd_b) = {
        let mut tbl = proc.cap_table.lock();
        let fd_a = match tbl.reserve_fd() {
            Ok(fd) => fd,
            Err(e) => return cap_err_to_errno(e),
        };
        let fd_b = match tbl.reserve_fd() {
            Ok(fd) => fd,
            Err(e) => {
                tbl.cancel_reserved_fd(fd_a);
                return cap_err_to_errno(e);
            }
        };
        (fd_a, fd_b)
    };

    let rights = CapRights::READ
        | CapRights::WRITE
        | CapRights::STAT
        | CapRights::DERIVE
        | CapRights::REVOKE;
    let tok_a = match cap::create_root_token(rights) {
        Ok(id) => id,
        Err(e) => {
            let mut tbl = proc.cap_table.lock();
            tbl.cancel_reserved_fd(fd_b);
            tbl.cancel_reserved_fd(fd_a);
            return cap_err_to_errno(e);
        }
    };
    let tok_b = match cap::create_root_token(rights) {
        Ok(id) => id,
        Err(e) => {
            cap::release_token(tok_a);
            let mut tbl = proc.cap_table.lock();
            tbl.cancel_reserved_fd(fd_b);
            tbl.cancel_reserved_fd(fd_a);
            return cap_err_to_errno(e);
        }
    };

    let (end_a, end_b) = IpcChannelEnd::new_pair_ex(
        (flags & IPC_PAIR_NONBLOCK_A) != 0,
        (flags & IPC_PAIR_NONBLOCK_B) != 0,
    );
    {
        let mut tbl = proc.cap_table.lock();
        tbl.commit_reserved_fd(fd_a, tok_a, FdTarget::IpcChannel(end_a));
        tbl.commit_reserved_fd(fd_b, tok_b, FdTarget::IpcChannel(end_b));
    }

    let mut raw = [0u8; 16];
    raw[0..8].copy_from_slice(&(fd_a as u64).to_le_bytes());
    raw[8..16].copy_from_slice(&(fd_b as u64).to_le_bytes());
    if let Err(e) = uaccess::copy_to_user(&proc.address_space, fds_out_ptr, &raw) {
        let (e1, e2) = {
            let mut tbl = proc.cap_table.lock();
            (tbl.close(fd_a).ok(), tbl.close(fd_b).ok())
        };
        drop(e1);
        drop(e2);
        return e;
    }
    0
}

/// M12 `SYS_IPC_SEND(ch_fd, buf_ptr, buf_len, send_fd_opt, rights_mask) -> bytes_sent | -errno`（支持单调衰减能力传递）。
#[inline(never)]
pub(super) fn sys_ipc_send(
    proc: &UserProcess,
    ch_fd: u64,
    buf_ptr: u64,
    buf_len: u64,
    send_fd_opt: i64,
    rights_mask: u64,
) -> i64 {
    let (_, ch_target) = match lookup_and_check_fd(proc, ch_fd, CapRights::WRITE, "sys_ipc_send") {
        Ok(v) => v,
        Err(e) => return e,
    };
    let FdTarget::IpcChannel(ch_end) = ch_target else {
        return EINVAL;
    };

    let Ok(len) = usize::try_from(buf_len) else {
        return EMSGSIZE;
    };
    if len > MAX_IPC_MSG_LEN {
        return EMSGSIZE;
    }

    let mut payload = Vec::new();
    if len > 0 {
        if payload.try_reserve_exact(len).is_err() {
            return ENOMEM;
        }
        payload.resize(len, 0);
        if let Err(e) = uaccess::copy_from_user(&proc.address_space, buf_ptr, &mut payload) {
            return e;
        }
    }

    let transferred_cap = if send_fd_opt >= 0 {
        let Ok(send_fd) = usize::try_from(send_fd_opt) else {
            return EBADF;
        };
        let Ok(mask_u32) = u32::try_from(rights_mask) else {
            return EINVAL;
        };
        let (parent_token, parent_target) = {
            let tbl = proc.cap_table.lock();
            let Some(entry) = tbl.get(send_fd) else {
                return EBADF;
            };
            (entry.token_id, entry.target.clone())
        };
        // 防循环 FD 传递环路与特权通道泄露：严禁在 IPC 通道中传递 IpcChannel / EventPoll / BrokerChannel 句柄
        if matches!(
            parent_target,
            FdTarget::IpcChannel(_) | FdTarget::EventPoll(_) | FdTarget::BrokerChannel(_)
        ) {
            return EINVAL;
        }

        let req_mask = CapRights::from_bits_truncate(mask_u32);
        let (child_token, new_rights) = match cap::derive_token(parent_token, req_mask) {
            Ok(v) => v,
            Err(CapError::Revoked) => {
                cap::record_cap_event(
                    proc.pid(),
                    AuditEventKind::CapRevokedDenied,
                    send_fd as i32,
                    parent_token,
                    CapRights::EMPTY,
                    CapRights::DERIVE,
                    "ipc_send cap derive",
                );
                return EREVOKED;
            }
            Err(CapError::Denied) => {
                let cur = cap::query_rights(parent_token).unwrap_or(CapRights::EMPTY);
                cap::record_cap_event(
                    proc.pid(),
                    AuditEventKind::CapDenied,
                    send_fd as i32,
                    parent_token,
                    cur,
                    CapRights::DERIVE,
                    "ipc_send cap derive",
                );
                return EACCES;
            }
            Err(e) => return cap_err_to_errno(e),
        };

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
                    proc_snapshot: None,
                    dir_cursor: 0,
                    virtual_path: orig.virtual_path.clone(),
                })))
            }
            other => other,
        };

        cap::record_cap_event(
            proc.pid(),
            AuditEventKind::CapDerive,
            send_fd as i32,
            child_token,
            new_rights,
            req_mask,
            "ipc_send cap transfer",
        );
        Some(TransferredCap::new(child_token, child_target))
    } else {
        None
    };

    match ch_end.send_msg(payload, transferred_cap) {
        Ok(n) => n as i64,
        Err(e) => e,
    }
}

/// M12 `SYS_IPC_RECV(ch_fd, buf_ptr, buf_len, recv_fd_out_ptr, timeout_ms) -> bytes_recv | 0(EOF) | -errno`。
#[inline(never)]
pub(super) fn sys_ipc_recv(
    proc: &UserProcess,
    ch_fd: u64,
    buf_ptr: u64,
    buf_len: u64,
    recv_fd_out_ptr: u64,
    timeout_ms: u64,
) -> i64 {
    let (token_id, ch_target) =
        match lookup_and_check_fd(proc, ch_fd, CapRights::READ, "sys_ipc_recv") {
            Ok(v) => v,
            Err(e) => return e,
        };
    let FdTarget::IpcChannel(ch_end) = ch_target else {
        return EINVAL;
    };
    let max_len = (buf_len as usize).min(MAX_IPC_MSG_LEN);
    ch_end.recv_msg(proc, token_id, buf_ptr, max_len, recv_fd_out_ptr, timeout_ms)
}

/// M12 `SYS_EPOLL_CREATE(flags) -> epfd | -errno`（允许在 `cap_mode` 下调用）。
pub(super) fn sys_epoll_create(proc: &UserProcess, flags: u64) -> i64 {
    if flags != 0 {
        return EINVAL;
    }
    let fd = match proc.cap_table.lock().reserve_fd() {
        Ok(fd) => fd,
        Err(e) => return cap_err_to_errno(e),
    };
    let rights = CapRights::READ
        | CapRights::WRITE
        | CapRights::STAT
        | CapRights::DERIVE
        | CapRights::REVOKE;
    let token_id = match cap::create_root_token(rights) {
        Ok(id) => id,
        Err(e) => {
            proc.cap_table.lock().cancel_reserved_fd(fd);
            return cap_err_to_errno(e);
        }
    };
    let ep = Arc::new(EventPoll::new());
    proc.cap_table
        .lock()
        .commit_reserved_fd(fd, token_id, FdTarget::EventPoll(ep));
    fd as i64
}

/// M12 `SYS_EPOLL_CTL(epfd, op, target_fd, events_mask, user_data) -> 0 | -errno`。
#[inline(never)]
pub(super) fn sys_epoll_ctl(
    proc: &UserProcess,
    epfd: u64,
    op: u64,
    target_fd_raw: u64,
    events_mask: u64,
    user_data: u64,
) -> i64 {
    let (_, ep_target) = match lookup_and_check_fd(proc, epfd, CapRights::WRITE, "sys_epoll_ctl") {
        Ok(v) => v,
        Err(e) => return e,
    };
    let FdTarget::EventPoll(ep) = ep_target else {
        return EINVAL;
    };
    if epfd == target_fd_raw {
        return EINVAL;
    }
    let Ok(target_fd) = usize::try_from(target_fd_raw) else {
        return EBADF;
    };

    let (cur_token_id, target_opt, is_tcp_target) = {
        let tbl = proc.cap_table.lock();
        let Some(entry) = tbl.get(target_fd) else {
            return EBADF;
        };
        let is_tcp = matches!(entry.target, FdTarget::TcpSocket(_));
        let target_opt = if op == epoll::EPOLL_CTL_ADD {
            Some(entry.target.clone())
        } else {
            None
        };
        (entry.token_id, target_opt, is_tcp)
    };
    if is_tcp_target
        && (op == epoll::EPOLL_CTL_ADD || op == epoll::EPOLL_CTL_MOD)
        && (proc.domain_id() != 0 || proc.has_branch_ctx())
    {
        drop(target_opt);
        cap::record_cap_event(
            proc.pid(),
            AuditEventKind::NetDenied,
            target_fd as i32,
            cur_token_id,
            CapRights::EMPTY,
            CapRights::READ,
            "DOMAIN_EPOLL_TCP_DENIED",
        );
        return ECAPMODE;
    }
    if op == epoll::EPOLL_CTL_ADD {
        if let Err(CapError::Revoked) = cap::query_rights(cur_token_id) {
            return EREVOKED;
        }
    }

    ep.ctl(op, target_fd, cur_token_id, target_opt, events_mask, user_data)
}

/// 仅限 `qemu-test`：直接验证 `sys_epoll_ctl` 对子域 `TcpSocket` 监听的拦截。
#[cfg(feature = "qemu-test")]
pub fn test_epoll_ctl_in_domain(proc: &UserProcess, epfd: u64, op: u64, target_fd: u64, events_mask: u64, user_data: u64) -> i64 {
    sys_epoll_ctl(proc, epfd, op, target_fd, events_mask, user_data)
}

/// M12 `SYS_EPOLL_WAIT(epfd, events_out_ptr, max_events, timeout_ms) -> n_events | -errno`。
#[inline(never)]
pub(super) fn sys_epoll_wait(
    proc: &UserProcess,
    epfd: u64,
    events_out_ptr: u64,
    max_events: u64,
    timeout_ms: u64,
) -> i64 {
    let (ep_token_id, ep_target) =
        match lookup_and_check_fd(proc, epfd, CapRights::READ, "sys_epoll_wait") {
            Ok(v) => v,
            Err(e) => return e,
        };
    let FdTarget::EventPoll(ep) = ep_target else {
        return EINVAL;
    };
    let max_ev = usize::try_from(max_events).unwrap_or(epoll::MAX_EPOLL_TARGETS);
    ep.wait(proc, ep_token_id, events_out_ptr, max_ev, timeout_ms)
}

#[cfg(feature = "qemu-test")]
pub fn test_sys_cap_derive(proc: &UserProcess, fd: u64, mask_bits: u32) -> i64 {
    sys_cap_derive(proc, fd, mask_bits)
}

#[cfg(feature = "qemu-test")]
pub fn test_sys_cap_revoke(proc: &UserProcess, fd: u64) -> i64 {
    sys_cap_revoke(proc, fd)
}

#[cfg(feature = "qemu-test")]
pub fn test_sys_cap_enter(proc: &UserProcess) -> i64 {
    sys_cap_enter(proc)
}
