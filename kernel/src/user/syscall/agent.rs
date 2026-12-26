//! AI-Native 沙箱控制（`SYS_SANDBOX_CTL`）与内核 Checkout 工作区（`SYS_WT_CREATE` / `SYS_WT_CTL`）系统调用。

use alloc::sync::Arc;

use crate::agent::checkout::{self, CheckoutError};
use crate::mm::address_space;
use crate::mm::buddy;
use crate::mm::vmm::{self, VmmError};
use crate::sched;
use crate::sched::task::AgentRole;
use crate::sync::TaskMutex;
use crate::user::cap::{self, AuditEventKind, CapRights, FdTarget, OpenFileInner};
use crate::user::{MAX_AGENT_PROMPT_LEN, UserProcess, uaccess};

use super::{
    EACCES, EBUSY, ECAPMODE, EFAULT, EINVAL, ENOMEM, ENOTDIR, EPERM, MAX_IO_CHUNK, O_ACCMODE,
    O_CREAT, O_EXCL, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY, SANDBOX_OP_ALLOW_NET_ENDPOINT,
    SANDBOX_OP_BIND_WT, SANDBOX_OP_ENABLE_ZERO_ON_FREE, SANDBOX_OP_GET_CLOCK_INFO,
    SANDBOX_OP_GET_MEM_STAT, SANDBOX_OP_GET_MM_ACCT, SANDBOX_OP_GET_PROMPT, SANDBOX_OP_GET_ROLE,
    SANDBOX_OP_MAP_TEMPLATE_2M, SANDBOX_OP_OPEN_BROKER_COM2, SANDBOX_OP_PERF_CTL,
    SANDBOX_OP_SET_MEM_QUOTA, SANDBOX_OP_SET_ROLE, SANDBOX_OP_TTY_FG, UserMmAccountingStat,
    UserSandboxMemStat, UserWtStat, WT_COMMIT_TRIM_OLDEST, WT_OP_APPLY, WT_OP_COMMIT, WT_OP_DIFF,
    WT_OP_DISCARD, WT_OP_FENCE_BUMP, WT_OP_FORK, WT_OP_GC_DRAIN, WT_OP_LIST, WT_OP_LOG,
    WT_OP_OPEN, WT_OP_RENAME, WT_OP_REWIND, WT_OP_STAT, WT_OP_UNLINK, cap_err_to_errno,
    checkout_err_to_errno, read_syscall_count, total_syscalls,
};

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct UserClockInfo {
    clock_khz: u64,
    mono_ticks: u64,
    pit_hz: u32,
    calibrated: u32,
}

const _: () = assert!(core::mem::size_of::<UserClockInfo>() == 24);

/// 将 `CommitLogEntry` 按显式小端字节序序列化为精确 64 字节切片（零对齐 UB、零栈填充泄漏）。
fn encode_wt_log_entry(e: &checkout::CommitLogEntry) -> [u8; 64] {
    let mut raw = [0u8; 64];
    raw[0..8].copy_from_slice(&e.commit_id.to_le_bytes());
    raw[8..16].copy_from_slice(&e.parent_id.to_le_bytes());
    raw[16..24].copy_from_slice(&e.tick.to_le_bytes());
    raw[24..32].copy_from_slice(&e.branch_gen.to_le_bytes());
    raw[32..48].copy_from_slice(&e.manifest_hash);
    raw[48..52].copy_from_slice(&e.changed_entries.to_le_bytes());
    raw[52..56].copy_from_slice(&e.entry_count.to_le_bytes());
    raw[56..60].copy_from_slice(&e.blob_pages.to_le_bytes());
    raw[60..64].copy_from_slice(&e.flags.to_le_bytes());
    raw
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
pub(super) fn sys_sandbox_ctl(proc: &UserProcess, op: u64, arg1: u64, arg2: u64) -> i64 {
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
            buddy::drain_deferred_refcount_releases();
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
            let mem_acct = proc.mem_account();
            if let Some(cur_q) = mem_acct.quota_pages()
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
                    Arc::clone(&mem_acct),
                    limit,
                ) {
                    Ok(q) => Ok(q),
                    Err(CheckoutError::Stale) => mem_acct.tighten_quota(limit),
                    Err(e) => return checkout_err_to_errno(e),
                }
            } else {
                mem_acct.tighten_quota(limit)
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
            buddy::drain_deferred_refcount_releases();
            let (zpages, _) = buddy::zero_on_free_stats();
            let mem_acct = proc.mem_account();
            let st = UserSandboxMemStat {
                quota_pages: mem_acct
                    .quota_pages()
                    .unwrap_or(address_space::MEM_QUOTA_UNLIMITED),
                used_pages: mem_acct.used_pages(),
                vm_pages: mem_acct.vm_pages(),
                wt_mem_pages: mem_acct.wt_mem_pages(),
                quota_hits: mem_acct.quota_hits(),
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
            buddy::drain_deferred_refcount_releases();
            let mem_acct = proc.mem_account();
            if proc.in_cap_mode() || proc.has_branch_ctx() {
                // Capsicum / 外化屏障公理：进入 cap_mode 或绑定不可逃逸 BranchContext 后禁止改绑/解绑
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
                match checkout::bind_account(arg1, mem_acct) {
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
            if let Err(e) = checkout::bind_account(arg1, mem_acct) {
                return checkout_err_to_errno(e);
            }
            proc.bind_wt_id(arg1);
            0
        }
        SANDBOX_OP_ALLOW_NET_ENDPOINT => {
            if proc.in_cap_mode() || proc.domain_id() != 0 || proc.has_branch_ctx() {
                // Capsicum / 子域零网络红线：进入 cap_mode、AgentDomain 或 BranchContext 后无条件拒绝白名单配置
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
        SANDBOX_OP_TTY_FG => match arg1 {
            0 => {
                crate::drivers::tty::release_foreground_if_owner(proc.pid());
                0
            }
            1 => {
                if proc.in_cap_mode()
                    || proc.has_branch_ctx()
                    || proc.domain_id() != 0
                    || proc.parent_pid() == 0
                {
                    cap::record_cap_event(
                        proc.pid(),
                        AuditEventKind::CapModeDenied,
                        0,
                        0,
                        CapRights::EMPTY,
                        CapRights::READ,
                        "TTY_FG_ACQUIRE_CONFINED",
                    );
                    return if proc.in_cap_mode() || proc.has_branch_ctx() {
                        ECAPMODE
                    } else {
                        EPERM
                    };
                }
                match crate::drivers::tty::acquire_foreground(proc.pid()) {
                    Ok(()) => {
                        // [E-2] 4 核 SMP Dekker SeqCst 后置复检：闭合与父进程并发退出孤儿化或并发入沙箱的 TOCTOU 窗口
                        let in_cap = proc.in_cap_mode();
                        let in_branch = proc.has_branch_ctx();
                        let in_dom = proc.domain_id() != 0;
                        let orphaned = proc.parent_pid() == 0;
                        if in_cap || in_branch || in_dom || orphaned {
                            crate::drivers::tty::release_foreground_if_owner(proc.pid());
                            cap::record_cap_event(
                                proc.pid(),
                                AuditEventKind::CapModeDenied,
                                0,
                                0,
                                CapRights::EMPTY,
                                CapRights::READ,
                                "TTY_FG_ACQUIRE_CONFINED",
                            );
                            return if in_cap || in_branch {
                                ECAPMODE
                            } else {
                                EPERM
                            };
                        }
                        0
                    }
                    Err(()) => EBUSY,
                }
            }
            2 => crate::drivers::tty::foreground_pid() as i64,
            _ => EINVAL,
        },
        SANDBOX_OP_PERF_CTL => {
            if proc.in_cap_mode() || proc.domain_id() != 0 || proc.has_branch_ctx() {
                cap::record_cap_event(
                    proc.pid(),
                    AuditEventKind::CapModeDenied,
                    -1,
                    arg1,
                    CapRights::EMPTY,
                    CapRights::EMPTY,
                    "PERF_CTL_CONFINED",
                );
                return ECAPMODE;
            }
            match arg1 {
                // 0: 不可变 ELF 只读页缓存控制（0=off, 1=on, 2=query, 3=evict_unused）
                0 => match arg2 {
                    0 => {
                        crate::mm::elf_cache::set_enabled(false);
                        0
                    }
                    1 => {
                        crate::mm::elf_cache::set_enabled(true);
                        1
                    }
                    2 => i64::from(crate::mm::elf_cache::is_enabled()),
                    3 => crate::mm::elf_cache::evict_unused() as i64,
                    _ => EINVAL,
                },
                // 1: 工作空间历史唯一页数缓存控制（0=off, 1=on, 2=query, 3=full_scan_count, 4=reset_scan_count）
                1 => match arg2 {
                    0 => {
                        checkout::set_history_page_cache_enabled(false);
                        0
                    }
                    1 => {
                        checkout::set_history_page_cache_enabled(true);
                        1
                    }
                    2 => i64::from(checkout::history_page_cache_enabled()),
                    3 => checkout::history_full_scan_count() as i64,
                    4 => {
                        checkout::reset_history_full_scan_count();
                        0
                    }
                    _ => EINVAL,
                },
                // 2: 系统调用统计查询（0=SYS_READ 次数, 1=总系统调用次数）
                2 => match arg2 {
                    0 => read_syscall_count() as i64,
                    1 => total_syscalls() as i64,
                    _ => EINVAL,
                },
                _ => EINVAL,
            }
        }
        SANDBOX_OP_GET_MM_ACCT => {
            if arg1 == 0 {
                return EINVAL;
            }
            if let Err(e) =
                uaccess::validate_user_range(arg1, core::mem::size_of::<UserMmAccountingStat>())
            {
                return e;
            }
            buddy::drain_deferred_refcount_releases();
            address_space::SandboxMemAccount::drain_deferred_vm_refunds();
            let snap = crate::mm::accounting_snapshot();
            let mut flags = 0u64;
            if snap.elf_cache.enabled {
                flags |= 1 << 0;
            }
            if checkout::history_page_cache_enabled() {
                flags |= 1 << 1;
            }
            let st = UserMmAccountingStat {
                logical_charged_pages: snap.logical_charged_pages,
                logical_vm_pages: snap.logical_vm_pages,
                logical_wt_pages: snap.logical_wt_pages,
                buddy_used_frames: snap.buddy_used_frames,
                buddy_free_frames: snap.buddy_free_frames,
                buddy_slab_frames: snap.buddy_slab_frames,
                slub_active_objs: snap.slub_active_objs,
                elf_cache_entries: snap.elf_cache.cached_frames as u64,
                elf_cache_active_mappings: snap.elf_cache.active_mappings,
                elf_cache_saved_frames: snap.elf_cache.active_saved_frames,
                elf_cache_hits: snap.elf_cache.hits,
                elf_cache_misses: snap.elf_cache.misses,
                elf_cache_meta_bytes: snap.elf_cache.meta_bytes as u64,
                elf_cache_meta_pages: snap.elf_cache.meta_pages as u64,
                history_full_scans: checkout::history_full_scan_count(),
                flags,
            };
            let raw = unsafe {
                core::slice::from_raw_parts(
                    (&st as *const UserMmAccountingStat) as *const u8,
                    core::mem::size_of::<UserMmAccountingStat>(),
                )
            };
            match uaccess::copy_to_user(&proc.address_space, arg1, raw) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }
        SANDBOX_OP_OPEN_BROKER_COM2 => {
            if proc.in_cap_mode() {
                cap::record_cap_event(
                    proc.pid(),
                    AuditEventKind::CapModeDenied,
                    -1,
                    0,
                    CapRights::EMPTY,
                    CapRights::READ | CapRights::WRITE,
                    "BROKER_COM2_CAPMODE_DENIED",
                );
                return ECAPMODE;
            }
            if proc.domain_id() != 0 || proc.has_branch_ctx() {
                cap::record_cap_event(
                    proc.pid(),
                    AuditEventKind::CapDenied,
                    -1,
                    proc.domain_id(),
                    CapRights::EMPTY,
                    CapRights::READ | CapRights::WRITE,
                    "BROKER_COM2_CONFINED_DENIED",
                );
                return EACCES;
            }
            let fd = match proc.cap_table.lock().reserve_fd() {
                Ok(fd) => fd,
                Err(e) => return cap_err_to_errno(e),
            };
            let handle = match crate::drivers::com2::open_channel() {
                Ok(h) => h,
                Err(e) => {
                    proc.cap_table.lock().cancel_reserved_fd(fd);
                    return e;
                }
            };
            let rights = CapRights::READ | CapRights::WRITE | CapRights::STAT;
            let token_id = match cap::create_root_token(rights) {
                Ok(id) => id,
                Err(e) => {
                    drop(handle);
                    proc.cap_table.lock().cancel_reserved_fd(fd);
                    return cap_err_to_errno(e);
                }
            };
            proc.cap_table.lock().commit_reserved_fd_ex(
                fd,
                token_id,
                FdTarget::BrokerChannel(handle),
                true, // cloexec=true，绝不跨 execve/fork 泄露给子进程
            );
            fd as i64
        }
        SANDBOX_OP_GET_CLOCK_INFO => {
            if arg1 == 0 {
                return EINVAL;
            }
            if let Err(e) =
                uaccess::validate_user_range(arg1, core::mem::size_of::<UserClockInfo>())
            {
                return e;
            }
            let (clock_khz, mono_ticks, pit_hz, calibrated) = crate::arch::clock_info();
            let info = UserClockInfo {
                clock_khz,
                mono_ticks,
                pit_hz,
                calibrated: u32::from(calibrated),
            };
            let raw = unsafe {
                core::slice::from_raw_parts(
                    (&info as *const UserClockInfo) as *const u8,
                    core::mem::size_of::<UserClockInfo>(),
                )
            };
            match uaccess::copy_to_user(&proc.address_space, arg1, raw) {
                Ok(()) => 0,
                Err(e) => e,
            }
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

/// 仅限 `qemu-test`：直接验证 `SANDBOX_OP_TTY_FG` 前台交互 TTY 申请/释放/查询与沙箱/孤儿边界。
#[cfg(feature = "qemu-test")]
pub fn test_sandbox_tty_fg(proc: &UserProcess, arg1: u64) -> i64 {
    sys_sandbox_ctl(proc, SANDBOX_OP_TTY_FG, arg1, 0)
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

/// M7 创建内核原生 AI-Native Checkout（能力模式与分支外化屏障下拒绝，返回 `wt_id`）。
pub(super) fn sys_wt_create(proc: &UserProcess, name_ptr: u64, base_path_ptr: u64, _flags: u64) -> i64 {
    if proc.in_cap_mode() || proc.has_branch_ctx() {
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
        Some(proc.mem_account()),
        proc.pid(),
    ) {
        Ok(wt_id) => wt_id as i64,
        Err(e) => checkout_err_to_errno(e),
    }
}

/// M7 Checkout 统一控制入口（复用单系统调用实现 `OPEN`/`SNAP`/`FORK`/`DIFF`/`APPLY`/`DISCARD`/`STAT`/`FENCE_BUMP`/`RENAME`/`UNLINK`/`GC_DRAIN`）。
#[inline(never)]
pub(super) fn sys_wt_ctl(proc: &UserProcess, wt_id: u64, op: u64, arg1: u64, arg2: u64, arg3: u64) -> i64 {
    // 能力模式严格权限边界：仅允许对绑定到本沙箱的 `wt_id` 执行受限文件操作与只读 Source/历史自省，禁止跨沙箱越权、提交/回滚与全局写回
    if proc.in_cap_mode() || proc.has_branch_ctx() {
        let allowed_in_cap = matches!(
            op,
            WT_OP_OPEN
                | WT_OP_DIFF
                | WT_OP_STAT
                | WT_OP_RENAME
                | WT_OP_UNLINK
                | WT_OP_LIST
                | WT_OP_LOG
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
        WT_OP_COMMIT => {
            if (arg1 & !WT_COMMIT_TRIM_OLDEST) != 0 {
                return EINVAL;
            }
            if arg2 != 0
                && let Err(e) = uaccess::validate_user_range(arg2, 64)
            {
                return e;
            }
            let trim_oldest = (arg1 & WT_COMMIT_TRIM_OLDEST) != 0;
            let entry = match checkout::commit_checkout(wt_id, trim_oldest) {
                Ok(e) => e,
                Err(e) => return checkout_err_to_errno(e),
            };
            if arg2 != 0 {
                let raw = encode_wt_log_entry(&entry);
                if let Err(e) = uaccess::copy_to_user(&proc.address_space, arg2, &raw) {
                    return e;
                }
            }
            entry.commit_id as i64
        }
        WT_OP_FORK => {
            let new_name = match uaccess::copy_user_str(&proc.address_space, arg1, 64) {
                Ok(s) => s,
                Err(e) => return e,
            };
            match checkout::branch_checkout_owned(
                wt_id,
                &new_name,
                arg2,
                Some(proc.mem_account()),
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
            let enforce_secret = proc.in_cap_mode() || proc.has_branch_ctx();
            match checkout::rename_in_checkout(wt_id, &old_rel, &new_rel, enforce_secret) {
                Ok(()) => 0,
                Err(e) => {
                    if e == CheckoutError::AccessDenied
                        && enforce_secret
                        && (checkout::classify_path(&old_rel).is_secret()
                            || checkout::classify_path(&new_rel).is_secret())
                    {
                        cap::record_cap_event(
                            proc.pid(),
                            AuditEventKind::SecretDenied,
                            -1,
                            wt_id,
                            CapRights::EMPTY,
                            CapRights::WRITE,
                            "WT_RENAME_SECRET_BLOCKED",
                        );
                    }
                    checkout_err_to_errno(e)
                }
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
            let enforce_secret = proc.in_cap_mode() || proc.has_branch_ctx();
            match checkout::unlink_in_checkout(wt_id, &rel, enforce_secret) {
                Ok(()) => 0,
                Err(e) => {
                    if e == CheckoutError::AccessDenied
                        && enforce_secret
                        && checkout::classify_path(&rel).is_secret()
                    {
                        cap::record_cap_event(
                            proc.pid(),
                            AuditEventKind::SecretDenied,
                            -1,
                            wt_id,
                            CapRights::EMPTY,
                            CapRights::WRITE,
                            "WT_UNLINK_SECRET_BLOCKED",
                        );
                    }
                    checkout_err_to_errno(e)
                }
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
            let enforce_secret = proc.in_cap_mode() || proc.has_branch_ctx();
            let text = match checkout::list_formatted_in_checkout(
                wt_id,
                &raw_dir,
                enforce_secret,
                out_cap,
            ) {
                Ok(buf) => buf,
                Err(e) => {
                    if e == CheckoutError::AccessDenied && enforce_secret {
                        cap::record_cap_event(
                            proc.pid(),
                            AuditEventKind::SecretDenied,
                            -1,
                            wt_id,
                            CapRights::EMPTY,
                            CapRights::READ,
                            "WT_LIST_SECRET_BLOCKED",
                        );
                    }
                    return checkout_err_to_errno(e);
                }
            };
            if !text.is_empty() {
                if let Err(e) = uaccess::copy_to_user(&proc.address_space, arg2, &text) {
                    return e;
                }
            }
            text.len() as i64
        }
        WT_OP_REWIND => match checkout::rewind_checkout(wt_id, arg1) {
            Ok(_) => 0,
            Err(e) => checkout_err_to_errno(e),
        },
        WT_OP_LOG => {
            if arg1 == 0 && arg2 > 0 {
                return EFAULT;
            }
            let max_entries = if arg2 == 0 {
                checkout::MAX_COMMITS_PER_BRANCH
            } else {
                (arg2 as usize).min(checkout::MAX_COMMITS_PER_BRANCH)
            };
            if arg1 != 0 && arg2 > 0 {
                let Some(byte_len) = max_entries.checked_mul(64) else {
                    return EINVAL;
                };
                if let Err(e) = uaccess::validate_user_range(arg1, byte_len) {
                    return e;
                }
            }
            let entries = match checkout::log_commits(wt_id, max_entries) {
                Ok(v) => v,
                Err(e) => return checkout_err_to_errno(e),
            };
            if arg1 != 0 && arg2 > 0 {
                for (i, entry) in entries.iter().enumerate() {
                    let raw = encode_wt_log_entry(entry);
                    let dst = arg1.wrapping_add((i * 64) as u64);
                    if let Err(e) = uaccess::copy_to_user(&proc.address_space, dst, &raw) {
                        return e;
                    }
                }
            }
            entries.len() as i64
        }
        _ => EINVAL,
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

    let enforce_secret = proc.in_cap_mode() || proc.has_branch_ctx();
    let opened = match checkout::open_file_by_id(
        wt_id,
        &rel,
        want_write,
        want_creat,
        want_excl,
        want_trunc,
        mode,
        enforce_secret,
    ) {
        Ok(f) => f,
        Err(e) => {
            cap::release_token(token_id);
            proc.cap_table.lock().cancel_reserved_fd(fd);
            if e == CheckoutError::AccessDenied
                && enforce_secret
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
        proc_snapshot: None,
        dir_cursor: 0,
        virtual_path: None,
    })));
    proc.cap_table.lock().commit_reserved_fd(fd, token_id, target);
    fd as i64
}
