//! `SYS_AGENT_DOMAIN` (`212`) 系统调用实现：统一承载四大 AI-Native 内核契约原语。
//!
//! 子操作码：
//! - `DOMAIN_OP_CREATE (1)`：创建 `AgentDomain`（绑定可选 `branch_id` 与两级 `ToolCall` 子内存配额）；
//! - `DOMAIN_OP_ENTER (2)`：不可逆入域（切换至 `ToolCall` 子账本、绑定进程树不可逃逸 `BranchContext`）；
//! - `DOMAIN_OP_CLOSE (3)`：关闭/中止域，4 核 SMP 原子收割残留子孙与孤儿进程并导出 `ExecutionReceipt`；
//! - `DOMAIN_OP_RECEIPT (4)`：查询域当前或最终不可伪造 `ExecutionReceipt`（72 字节）；
//! - `DOMAIN_OP_DESTROY (5)`：释放已关闭域槽位（零 SLUB 泄漏）；
//! - `DOMAIN_OP_BRANCH_GROUP_CREATE (6)`：分配 `First-Commit-Wins` 并发探索兄弟组 ID；
//! - `DOMAIN_OP_BRANCH_JOIN_GROUP (7)`：将活跃 Checkout 加入指定并发探索兄弟组；
//! - `DOMAIN_OP_GET_GEN (8)`：查询 OCC 分支或文件的当前单调版本代数；
//! - `DOMAIN_OP_WRITE_IF_GEN (9)`：OCC 预期代数护栏原子条件写入（陈旧返回 `ECONFLICT`）；
//! - `DOMAIN_OP_APPLY_IF_GEN (10)`：OCC 预期代数护栏 + `First-Commit-Wins` 提交。

use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::agent::branch::{self, BranchContext};
use crate::agent::checkout;
use crate::agent::domain::{self, DOMAIN_CLOSE_ABORT, DomainError};
use crate::agent::receipt::{
    DOMAIN_SCHED_CTL_GET_FLAGS, DOMAIN_SCHED_CTL_SET_ACCOUNTING, DOMAIN_SCHED_CTL_SET_MODE,
    DomainCpuStats, DomainQuotaSnapshot, ExecutionReceipt,
};
use crate::mm::address_space::SandboxMemAccount;
use crate::sched;
use crate::user::cap::{self, AuditEventKind, CapRights};
use crate::user::{UserProcess, uaccess};

use super::{
    DOMAIN_OP_APPLY_IF_GEN, DOMAIN_OP_BRANCH_GROUP_CREATE, DOMAIN_OP_BRANCH_JOIN_GROUP,
    DOMAIN_OP_CLOSE, DOMAIN_OP_CREATE, DOMAIN_OP_DESTROY, DOMAIN_OP_ENTER, DOMAIN_OP_GET_GEN,
    DOMAIN_OP_QUOTA_SNAPSHOT, DOMAIN_OP_RECEIPT, DOMAIN_OP_SCHED_CTL, DOMAIN_OP_SET_CPU_WEIGHT,
    DOMAIN_OP_STATS_V1, DOMAIN_OP_WRITE_IF_GEN, EACCES, EBUSY, ECAPMODE, ECONFLICT, EINVAL, ENOENT,
    ENOMEM, EPERM, GenWriteReq, MAX_IO_CHUNK, checkout_err_to_errno,
};

#[inline]
fn domain_err_to_errno(e: DomainError) -> i64 {
    match e {
        DomainError::NotFound => ENOENT,
        DomainError::SlotsFull | DomainError::QuotaExceeded => ENOMEM,
        DomainError::PermissionDenied | DomainError::AlreadyBound => EACCES,
        DomainError::InvalidArg => EINVAL,
        DomainError::Closing | DomainError::Conflict => ECONFLICT,
        DomainError::Busy => EBUSY,
    }
}

fn copy_receipt_to_user(
    proc: &UserProcess,
    out_ptr: u64,
    receipt: &ExecutionReceipt,
) -> Result<(), i64> {
    if out_ptr == 0 {
        return Ok(());
    }
    let raw = unsafe {
        core::slice::from_raw_parts(
            (receipt as *const ExecutionReceipt) as *const u8,
            core::mem::size_of::<ExecutionReceipt>(),
        )
    };
    uaccess::copy_to_user(&proc.address_space, out_ptr, raw)
}

fn copy_cpu_stats_to_user(
    proc: &UserProcess,
    out_ptr: u64,
    stats: &DomainCpuStats,
) -> Result<(), i64> {
    let raw = unsafe {
        core::slice::from_raw_parts(
            (stats as *const DomainCpuStats) as *const u8,
            core::mem::size_of::<DomainCpuStats>(),
        )
    };
    uaccess::copy_to_user(&proc.address_space, out_ptr, raw)
}

fn copy_quota_snapshot_to_user(
    proc: &UserProcess,
    out_ptr: u64,
    snap: &DomainQuotaSnapshot,
) -> Result<(), i64> {
    let raw = unsafe {
        core::slice::from_raw_parts(
            (snap as *const DomainQuotaSnapshot) as *const u8,
            core::mem::size_of::<DomainQuotaSnapshot>(),
        )
    };
    uaccess::copy_to_user(&proc.address_space, out_ptr, raw)
}

#[inline(never)]
pub(super) fn sys_agent_domain(
    proc: &UserProcess,
    op: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
) -> i64 {
    match op {
        DOMAIN_OP_CREATE => {
            if proc.in_cap_mode() || proc.domain_id() != 0 || proc.has_branch_ctx() {
                cap::record_cap_event(
                    proc.pid(),
                    AuditEventKind::CapModeDenied,
                    -1,
                    a1,
                    CapRights::EMPTY,
                    CapRights::EMPTY,
                    "DOMAIN_CREATE_CONFINED",
                );
                return ECAPMODE;
            }
            let branch_id = a1;
            let Ok(tool_quota_pages) = u32::try_from(a2) else {
                return EINVAL;
            };
            let flags_cfg = a3;
            if branch_id != 0 {
                let wt_owner = match checkout::owner_pid(branch_id) {
                    Ok(pid) => pid,
                    Err(e) => return checkout_err_to_errno(e),
                };
                if !proc.is_authorized_for_wt_owner(wt_owner) && proc.bound_wt_id() != branch_id {
                    cap::record_cap_event(
                        proc.pid(),
                        AuditEventKind::CapDenied,
                        -1,
                        branch_id,
                        CapRights::EMPTY,
                        CapRights::WRITE,
                        "domain_create unauthorized branch",
                    );
                    return EACCES;
                }
            }
            let (session_acct, dedicated_session) = if a4 != 0 {
                // 仅允许无配额限制的宿主特权守护进程（例如 vexel-brokerd）为每个并发会话创建独立父 Session 账本
                let Ok(sess_quota_pages) = u32::try_from(a4) else {
                    return EINVAL;
                };
                if proc.mem_account().quota_pages().is_some() {
                    return EPERM;
                }
                let fresh = Arc::new(SandboxMemAccount::new_unlimited());
                if fresh.tighten_quota(sess_quota_pages).is_err() {
                    return EINVAL;
                }
                (fresh, true)
            } else {
                (proc.mem_account(), false)
            };
            match domain::create_domain_ex(
                proc.pid(),
                &session_acct,
                branch_id,
                tool_quota_pages,
                flags_cfg,
                dedicated_session,
            ) {
                Ok(id) => id as i64,
                Err(e) => domain_err_to_errno(e),
            }
        }
        DOMAIN_OP_ENTER => {
            if proc.in_cap_mode() {
                cap::record_cap_event(
                    proc.pid(),
                    AuditEventKind::CapModeDenied,
                    -1,
                    a1,
                    CapRights::EMPTY,
                    CapRights::EMPTY,
                    "DOMAIN_ENTER_CAPMODE_DENIED",
                );
                return ECAPMODE;
            }
            let domain_id = a1;
            if domain_id == 0 {
                return EINVAL;
            }
            if proc.domain_id() != 0 || proc.has_branch_ctx() {
                cap::record_cap_event(
                    proc.pid(),
                    AuditEventKind::CapModeDenied,
                    -1,
                    domain_id,
                    CapRights::EMPTY,
                    CapRights::EMPTY,
                    "DOMAIN_REENTER_DENIED",
                );
                return EACCES;
            }
            let (branch_id, child_acct_opt) = match domain::enter_domain(
                domain_id,
                proc.pid(),
                |creator_pid| proc.is_authorized_for_wt_owner(creator_pid),
            ) {
                Ok(v) => v,
                Err(e) => return domain_err_to_errno(e),
            };
            if proc.bound_wt_id() != 0 && branch_id != proc.bound_wt_id() {
                domain::abort_enter_domain(domain_id, proc.pid());
                cap::record_cap_event(
                    proc.pid(),
                    AuditEventKind::CapDenied,
                    -1,
                    domain_id,
                    CapRights::EMPTY,
                    CapRights::WRITE,
                    "DOMAIN_ENTER_WT_REBIND_DENIED",
                );
                return EACCES;
            }
            let inputs_root_opt = if a2 != 0 {
                let s = match uaccess::copy_user_str(
                    &proc.address_space,
                    a2,
                    uaccess::MAX_USER_STR_LEN,
                ) {
                    Ok(s) => s,
                    Err(e) => {
                        domain::abort_enter_domain(domain_id, proc.pid());
                        return e;
                    }
                };
                if !s.starts_with("/mnt/ext4/") || s.contains("..") {
                    domain::abort_enter_domain(domain_id, proc.pid());
                    return EINVAL;
                }
                Some(s)
            } else {
                None
            };
            let branch_ctx_opt = if branch_id != 0 {
                let res = if let Some(inputs_root) = inputs_root_opt {
                    BranchContext::from_wt_id_session(branch_id, Some(inputs_root))
                } else {
                    BranchContext::from_wt_id(branch_id)
                };
                match res {
                    Ok(c) => Some(c),
                    Err(e) => {
                        domain::abort_enter_domain(domain_id, proc.pid());
                        return checkout_err_to_errno(e);
                    }
                }
            } else {
                None
            };
            if let Some(child_acct) = child_acct_opt {
                match proc.adopt_mem_account(child_acct) {
                    Ok(()) => {}
                    Err(crate::mm::vmm::VmmError::PermissionDenied) => {
                        domain::abort_enter_domain(domain_id, proc.pid());
                        cap::record_cap_event(
                            proc.pid(),
                            AuditEventKind::RoleEscalationDenied,
                            -1,
                            domain_id,
                            CapRights::EMPTY,
                            CapRights::EMPTY,
                            "DOMAIN_ENTER_QUOTA_LOOSEN_DENIED",
                        );
                        return EPERM;
                    }
                    Err(_) => {
                        domain::abort_enter_domain(domain_id, proc.pid());
                        return ENOMEM;
                    }
                }
            }
            if let Some(ctx) = branch_ctx_opt
                && !proc.bind_branch_ctx_once(ctx)
            {
                domain::abort_enter_domain(domain_id, proc.pid());
                return EACCES;
            }
            if !proc.set_domain_id_once(domain_id) {
                crate::drivers::tty::release_foreground_if_owner(proc.pid());
                domain::abort_enter_domain(domain_id, proc.pid());
                return EACCES;
            }
            // [P0-1] 入域提交瞬间剥离进程已继承的 TcpSocket 句柄（锁外安全析构，彻底封堵继承句柄网络旁路）
            let stripped_tcp = proc.cap_table.lock().strip_tcp_sockets();
            drop(stripped_tcp);
            // [E-2] 入域进入受限沙箱瞬间自动剥离本进程可能持有的前台交互 TTY 归属
            crate::drivers::tty::release_foreground_if_owner(proc.pid());
            // 工具子域强制单调降权至 Worker QoS（若已为 IdleGc 则维持低优不变）
            let _ = crate::sched::set_current_agent_role(crate::sched::task::AgentRole::Worker);
            // 原子切换当前任务的执行域真实 on-CPU 记账与外层 Stride 槽位归属（先结旧账，再入新域）
            if let Some(cpu_slot) = domain::domain_cpu_slot(domain_id) {
                let _ = sched::attach_current_to_domain_slot(cpu_slot);
            }
            0
        }
        DOMAIN_OP_CLOSE => {
            if proc.in_cap_mode() {
                cap::record_cap_event(
                    proc.pid(),
                    AuditEventKind::CapModeDenied,
                    -1,
                    a1,
                    CapRights::EMPTY,
                    CapRights::EMPTY,
                    "DOMAIN_CLOSE_CAPMODE_DENIED",
                );
                return ECAPMODE;
            }
            let domain_id = a1;
            let flags = a2;
            let receipt_out_ptr = a3;
            if domain_id == 0 || (flags & !DOMAIN_CLOSE_ABORT) != 0 {
                return EINVAL;
            }
            if receipt_out_ptr != 0
                && let Err(e) = uaccess::validate_user_range(
                    receipt_out_ptr,
                    core::mem::size_of::<ExecutionReceipt>(),
                )
            {
                return e;
            }
            let abort = (flags & DOMAIN_CLOSE_ABORT) != 0;
            let receipt = match domain::close_and_reap_domain(domain_id, proc.pid(), abort) {
                Ok(r) => r,
                Err(e) => return domain_err_to_errno(e),
            };
            if let Err(e) = copy_receipt_to_user(proc, receipt_out_ptr, &receipt) {
                return e;
            }
            0
        }
        DOMAIN_OP_RECEIPT => {
            if proc.in_cap_mode() {
                cap::record_cap_event(
                    proc.pid(),
                    AuditEventKind::CapModeDenied,
                    -1,
                    a1,
                    CapRights::EMPTY,
                    CapRights::READ,
                    "DOMAIN_RECEIPT_CAPMODE_DENIED",
                );
                return ECAPMODE;
            }
            let domain_id = a1;
            let receipt_out_ptr = a2;
            if domain_id == 0 || receipt_out_ptr == 0 {
                return EINVAL;
            }
            if let Err(e) = uaccess::validate_user_range(
                receipt_out_ptr,
                core::mem::size_of::<ExecutionReceipt>(),
            ) {
                return e;
            }
            let receipt = match domain::get_receipt(domain_id, proc.pid()) {
                Ok(r) => r,
                Err(e) => return domain_err_to_errno(e),
            };
            if let Err(e) = copy_receipt_to_user(proc, receipt_out_ptr, &receipt) {
                return e;
            }
            0
        }
        DOMAIN_OP_DESTROY => {
            if proc.in_cap_mode() {
                cap::record_cap_event(
                    proc.pid(),
                    AuditEventKind::CapModeDenied,
                    -1,
                    a1,
                    CapRights::EMPTY,
                    CapRights::EMPTY,
                    "DOMAIN_DESTROY_CAPMODE_DENIED",
                );
                return ECAPMODE;
            }
            let domain_id = a1;
            if domain_id == 0 {
                return EINVAL;
            }
            match domain::destroy_domain(domain_id, proc.pid()) {
                Ok(()) => 0,
                Err(e) => domain_err_to_errno(e),
            }
        }
        DOMAIN_OP_BRANCH_GROUP_CREATE => {
            if proc.in_cap_mode() || proc.has_branch_ctx() {
                cap::record_cap_event(
                    proc.pid(),
                    AuditEventKind::CapModeDenied,
                    -1,
                    0,
                    CapRights::EMPTY,
                    CapRights::EMPTY,
                    "BRANCH_GROUP_CREATE_CONFINED",
                );
                return ECAPMODE;
            }
            branch::alloc_branch_group() as i64
        }
        DOMAIN_OP_BRANCH_JOIN_GROUP => {
            if proc.in_cap_mode() || proc.has_branch_ctx() {
                cap::record_cap_event(
                    proc.pid(),
                    AuditEventKind::CapModeDenied,
                    -1,
                    a1,
                    CapRights::EMPTY,
                    CapRights::EMPTY,
                    "BRANCH_JOIN_GROUP_CONFINED",
                );
                return ECAPMODE;
            }
            let wt_id = a1;
            let group_id = a2;
            let wt_owner = match checkout::owner_pid(wt_id) {
                Ok(pid) => pid,
                Err(e) => return checkout_err_to_errno(e),
            };
            if !proc.is_authorized_for_wt_owner(wt_owner) && proc.bound_wt_id() != wt_id {
                return EACCES;
            }
            match branch::join_branch_group(wt_id, group_id) {
                Ok(()) => 0,
                Err(e) => checkout_err_to_errno(e),
            }
        }
        DOMAIN_OP_GET_GEN => {
            let wt_id = a1;
            let path_ptr = a2;
            if wt_id != 0 {
                if proc.in_cap_mode() || proc.has_branch_ctx() {
                    if proc.bound_wt_id() != wt_id {
                        cap::record_cap_event(
                            proc.pid(),
                            AuditEventKind::CapModeDenied,
                            -1,
                            wt_id,
                            CapRights::EMPTY,
                            CapRights::READ,
                            "GET_GEN_CROSS_BRANCH",
                        );
                        return ECAPMODE;
                    }
                } else {
                    let wt_owner = match checkout::owner_pid(wt_id) {
                        Ok(pid) => pid,
                        Err(e) => return checkout_err_to_errno(e),
                    };
                    if !proc.is_authorized_for_wt_owner(wt_owner) && proc.bound_wt_id() != wt_id {
                        return EACCES;
                    }
                }
            } else if proc.in_cap_mode() || proc.has_branch_ctx() {
                cap::record_cap_event(
                    proc.pid(),
                    AuditEventKind::CapModeDenied,
                    -1,
                    0,
                    CapRights::EMPTY,
                    CapRights::READ,
                    "GET_GEN_HOST_CONFINED",
                );
                return ECAPMODE;
            }

            let path = if path_ptr == 0 {
                alloc::string::String::new()
            } else {
                match uaccess::copy_user_str(&proc.address_space, path_ptr, uaccess::MAX_USER_STR_LEN)
                {
                    Ok(s) => s,
                    Err(e) => return e,
                }
            };
            if wt_id == 0 && path.is_empty() {
                return EINVAL;
            }
            match branch::get_gen(wt_id, &path) {
                Ok(gen_val) => gen_val as i64,
                Err(e) => checkout_err_to_errno(e),
            }
        }
        DOMAIN_OP_WRITE_IF_GEN => {
            let wt_id = a1;
            let req_ptr = a2;
            if wt_id != 0 {
                if proc.in_cap_mode() || proc.has_branch_ctx() {
                    if proc.bound_wt_id() != wt_id {
                        cap::record_cap_event(
                            proc.pid(),
                            AuditEventKind::CapModeDenied,
                            -1,
                            wt_id,
                            CapRights::EMPTY,
                            CapRights::WRITE,
                            "WRITE_IF_GEN_CROSS_BRANCH",
                        );
                        return ECAPMODE;
                    }
                } else {
                    let wt_owner = match checkout::owner_pid(wt_id) {
                        Ok(pid) => pid,
                        Err(e) => return checkout_err_to_errno(e),
                    };
                    if !proc.is_authorized_for_wt_owner(wt_owner) && proc.bound_wt_id() != wt_id {
                        return EACCES;
                    }
                }
            } else if proc.in_cap_mode() || proc.has_branch_ctx() {
                cap::record_cap_event(
                    proc.pid(),
                    AuditEventKind::CapModeDenied,
                    -1,
                    0,
                    CapRights::EMPTY,
                    CapRights::WRITE,
                    "WRITE_IF_GEN_HOST_CONFINED",
                );
                return ECAPMODE;
            }
            if req_ptr == 0 {
                return EINVAL;
            }
            let mut req_bytes = [0u8; core::mem::size_of::<GenWriteReq>()];
            if let Err(e) = uaccess::copy_from_user(&proc.address_space, req_ptr, &mut req_bytes) {
                return e;
            }
            let req: GenWriteReq =
                unsafe { core::ptr::read_unaligned(req_bytes.as_ptr() as *const GenWriteReq) };
            let Ok(data_len) = usize::try_from(req.data_len) else {
                return EINVAL;
            };
            if data_len > MAX_IO_CHUNK {
                return EINVAL;
            }

            let path = match uaccess::copy_user_str(
                &proc.address_space,
                req.path_ptr,
                uaccess::MAX_USER_STR_LEN,
            ) {
                Ok(s) => s,
                Err(e) => return e,
            };
            let mut data = Vec::new();
            if data_len > 0 {
                if data.try_reserve_exact(data_len).is_err() {
                    return ENOMEM;
                }
                data.resize(data_len, 0);
                if let Err(e) = uaccess::copy_from_user(&proc.address_space, req.data_ptr, &mut data)
                {
                    return e;
                }
            }
            let enforce_secret = proc.in_cap_mode() || proc.has_branch_ctx();
            match branch::write_if_gen(wt_id, &path, req.expected_gen, &data, enforce_secret) {
                Ok(n) => n as i64,
                Err(e) => {
                    if e == checkout::CheckoutError::AccessDenied
                        && enforce_secret
                        && checkout::classify_path(&path).is_secret()
                    {
                        cap::record_cap_event(
                            proc.pid(),
                            AuditEventKind::SecretDenied,
                            -1,
                            wt_id,
                            CapRights::EMPTY,
                            CapRights::WRITE,
                            "OCC_WRITE_IF_GEN_SECRET_BLOCKED",
                        );
                    }
                    checkout_err_to_errno(e)
                }
            }
        }
        DOMAIN_OP_APPLY_IF_GEN => {
            if proc.in_cap_mode() || proc.has_branch_ctx() {
                cap::record_cap_event(
                    proc.pid(),
                    AuditEventKind::CapModeDenied,
                    -1,
                    a1,
                    CapRights::EMPTY,
                    CapRights::WRITE,
                    "APPLY_IF_GEN_CONFINED",
                );
                return ECAPMODE;
            }
            let wt_id = a1;
            let expected_gen = a2;
            let wt_owner = match checkout::owner_pid(wt_id) {
                Ok(pid) => pid,
                Err(e) => return checkout_err_to_errno(e),
            };
            if !proc.is_authorized_for_wt_owner(wt_owner) && proc.bound_wt_id() != wt_id {
                return EPERM;
            }
            match checkout::apply_checkout_checked(wt_id, Some(expected_gen)) {
                Ok(n) => n as i64,
                Err(e) => checkout_err_to_errno(e),
            }
        }
        DOMAIN_OP_STATS_V1 => {
            if proc.in_cap_mode() {
                cap::record_cap_event(
                    proc.pid(),
                    AuditEventKind::CapModeDenied,
                    -1,
                    a1,
                    CapRights::EMPTY,
                    CapRights::READ,
                    "DOMAIN_STATS_V1_CAPMODE_DENIED",
                );
                return ECAPMODE;
            }
            let domain_id = a1;
            let stats_out_ptr = a2;
            if domain_id == 0 || stats_out_ptr == 0 {
                return EINVAL;
            }
            if let Err(e) = uaccess::validate_user_range(
                stats_out_ptr,
                core::mem::size_of::<DomainCpuStats>(),
            ) {
                return e;
            }
            let stats = match domain::get_cpu_stats(domain_id, proc.pid()) {
                Ok(s) => s,
                Err(e) => return domain_err_to_errno(e),
            };
            if let Err(e) = copy_cpu_stats_to_user(proc, stats_out_ptr, &stats) {
                return e;
            }
            0
        }
        DOMAIN_OP_SET_CPU_WEIGHT => {
            if proc.in_cap_mode() || proc.domain_id() != 0 {
                cap::record_cap_event(
                    proc.pid(),
                    AuditEventKind::CapModeDenied,
                    -1,
                    a1,
                    CapRights::EMPTY,
                    CapRights::WRITE,
                    "DOMAIN_SET_WEIGHT_CONFINED",
                );
                return ECAPMODE;
            }
            let domain_id = a1;
            let Ok(weight) = u32::try_from(a2) else {
                return EINVAL;
            };
            if domain_id == 0 {
                return EINVAL;
            }
            match domain::set_cpu_weight(domain_id, proc.pid(), weight) {
                Ok(()) => 0,
                Err(e) => domain_err_to_errno(e),
            }
        }
        DOMAIN_OP_SCHED_CTL => {
            if proc.in_cap_mode() || proc.domain_id() != 0 || proc.has_branch_ctx() {
                cap::record_cap_event(
                    proc.pid(),
                    AuditEventKind::CapModeDenied,
                    -1,
                    a1,
                    CapRights::EMPTY,
                    CapRights::WRITE,
                    "DOMAIN_SCHED_CTL_CONFINED",
                );
                return ECAPMODE;
            }
            let subcmd = a1;
            let val = a2;
            match subcmd {
                DOMAIN_SCHED_CTL_GET_FLAGS => {
                    let mut bits = 0i64;
                    if sched::is_domain_accounting_enabled() {
                        bits |= 1 << 0;
                    }
                    if sched::is_hierarchical_sched_enabled() {
                        bits |= 1 << 1;
                    }
                    bits
                }
                DOMAIN_SCHED_CTL_SET_ACCOUNTING => {
                    let prev = sched::set_domain_accounting_enabled(val != 0);
                    i64::from(prev)
                }
                DOMAIN_SCHED_CTL_SET_MODE => {
                    if val > 1 {
                        return EINVAL;
                    }
                    let prev = sched::set_hierarchical_sched_enabled(val != 0);
                    i64::from(prev)
                }
                DOMAIN_OP_QUOTA_SNAPSHOT => {
            if proc.in_cap_mode() {
                cap::record_cap_event(
                    proc.pid(),
                    AuditEventKind::CapModeDenied,
                    -1,
                    a1,
                    CapRights::EMPTY,
                    CapRights::READ,
                    "DOMAIN_QUOTA_SNAP_CAPMODE_DENIED",
                );
                return ECAPMODE;
            }
            let domain_id = a1;
            let snap_out_ptr = a2;
            if domain_id == 0 || snap_out_ptr == 0 {
                return EINVAL;
            }
            if let Err(e) = uaccess::validate_user_range(
                snap_out_ptr,
                core::mem::size_of::<DomainQuotaSnapshot>(),
            ) {
                return e;
            }
            let snap = match domain::get_quota_snapshot(domain_id, proc.pid()) {
                Ok(s) => s,
                Err(e) => return domain_err_to_errno(e),
            };
            if let Err(e) = copy_quota_snapshot_to_user(proc, snap_out_ptr, &snap) {
                return e;
            }
            0
        }
        _ => EINVAL,
            }
        }
        DOMAIN_OP_QUOTA_SNAPSHOT => {
            if proc.in_cap_mode() {
                cap::record_cap_event(
                    proc.pid(),
                    AuditEventKind::CapModeDenied,
                    -1,
                    a1,
                    CapRights::EMPTY,
                    CapRights::READ,
                    "DOMAIN_QUOTA_SNAP_CAPMODE_DENIED",
                );
                return ECAPMODE;
            }
            let domain_id = a1;
            let snap_out_ptr = a2;
            if domain_id == 0 || snap_out_ptr == 0 {
                return EINVAL;
            }
            if let Err(e) = uaccess::validate_user_range(
                snap_out_ptr,
                core::mem::size_of::<DomainQuotaSnapshot>(),
            ) {
                return e;
            }
            let snap = match domain::get_quota_snapshot(domain_id, proc.pid()) {
                Ok(s) => s,
                Err(e) => return domain_err_to_errno(e),
            };
            if let Err(e) = copy_quota_snapshot_to_user(proc, snap_out_ptr, &snap) {
                return e;
            }
            0
        }
        _ => EINVAL,
    }
}

/// 仅限 `qemu-test`：直接调用 `sys_agent_domain` 验证 `ECAPMODE` 隔离与配额单调不放宽。
#[cfg(feature = "qemu-test")]
pub fn test_agent_domain(proc: &UserProcess, op: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> i64 {
    sys_agent_domain(proc, op, a1, a2, a3, a4)
}
