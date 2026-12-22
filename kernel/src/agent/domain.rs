//! 契约二 & 三：`AgentDomain` 工具执行域对象、4 核 SMP 进程树原子收割与不可伪造回执汇总。
//!
//! 核心机制：
//! - 每个 [`AgentDomain`] 绑定 `domain_id`、可选 `branch_id`、可选 `ToolCall` 子账本、起始 TSC、成员 PID 集合与实时回执；
//! - 一旦进程进入某 `AgentDomain`，跨 `fork()` / `execve()` / `fexecve()` 所有子孙进程强制继承同一 `domain_id` 且不可脱离；
//! - 当域关闭、显式中止、`First-Commit-Wins` 落败或启用 `DOMAIN_FLAG_AUTO_REAP` 且根进程退出时：
//!   内核禁止新成员继续 `fork` 入域，原子向全部存活成员（含孤儿孙进程）下发不可忽略的强制终止信号并经 `IPI_RESCHED`
//!   唤醒全核，等待所有成员安全离核后彻底回收地址空间、打开 FD（含管道写端）与未释放页帧，准确累加 `orphans_reaped`。
//!
//! 严格锁序不变式：
//! - 绝不在持有 `DOMAIN_REGISTRY` (`IrqSpinLock`) 时获取 `SCHED`、`REGISTRY` (`TaskMutex`) 或调用 `sched::join` / `reap_exited`；
//! - 先短锁快照成员 PID / 账本句柄并释放 `DOMAIN_REGISTRY`，随后在开中断任务上下文完成跨核强杀、离核等待、回收与回执刷新。

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::agent::checkout;
use crate::agent::quota;
use crate::agent::receipt::{
    DOMAIN_CPU_WEIGHT_DEFAULT, DOMAIN_CPU_WEIGHT_MAX, DOMAIN_CPU_WEIGHT_MIN, DomainCpuStats,
    ExecutionReceipt, RECEIPT_FLAG_ABORTED, RECEIPT_FLAG_COMMITTED, RECEIPT_FLAG_CONFLICT_LOST,
    RECEIPT_FLAG_EXITED, RECEIPT_FLAG_OOM_HIT, RECEIPT_FLAG_ORPHANS_REAPED,
};
use crate::arch::cpu;
use crate::mm::address_space::SandboxMemAccount;
use crate::mm::buddy;
use crate::sched;
use crate::sched::task::Tid;
use crate::sync::IrqSpinLock;

/// 全局并发活跃/未销毁 `AgentDomain` 上限（静态 `.bss` 槽位，零堆分配）。
pub const MAX_AGENT_DOMAINS: usize = 64;
/// 单个域内允许追踪的最大成员 PID 数（定长内联数组，零堆分配，支持在 `SCHED` 钩子中安全调用）。
const MAX_DOMAIN_MEMBERS: usize = 64;
/// `pid -> domain_id` 静态映射槽位数（对齐 `MAX_TASKS = 256`，零堆分配）。
const PID_MAP_CAP: usize = 256;

/// `DOMAIN_OP_CREATE` 标志位：根进程退出时自动异步标记并唤醒收割残留子孙进程。
pub const DOMAIN_FLAG_AUTO_REAP: u64 = 1 << 0;
/// `DOMAIN_OP_CLOSE` 标志位：显式中止域（置 `RECEIPT_FLAG_ABORTED` 并强杀含根进程在内的全部成员）。
pub const DOMAIN_CLOSE_ABORT: u64 = 1 << 0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomainError {
    NotFound,
    SlotsFull,
    PermissionDenied,
    InvalidArg,
    AlreadyBound,
    Closing,
    QuotaExceeded,
    Conflict,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DomainState {
    Active,
    Closing,
    Closed,
}

struct AgentDomain {
    domain_id: u64,
    creator_pid: Tid,
    branch_id: u64,
    flags_cfg: u64,
    state: DomainState,
    mem_account: Option<Arc<SandboxMemAccount>>,
    start_tsc: u64,
    end_tsc: Option<u64>,
    root_pid: Option<Tid>,
    members: [Tid; MAX_DOMAIN_MEMBERS],
    member_len: usize,
    reaping_pids: [Tid; PID_MAP_CAP],
    reaping_len: usize,
    exit_code: i64,
    receipt_flags: u32,
    sec_denies: u32,
    orphans_reaped: u32,
    /// 分支提交或销毁前冻结的真实变更统计与代数快照（确保 commit/discard 后回执依然精确）。
    frozen_diff: Option<(u32, u32, u32, u64)>,
    /// 预分配于 `SCHED` 内的执行域真实 on-CPU 记账与两层 Stride 槽位引用 `(slot_idx, generation)`。
    cpu_stats_slot: Option<(u16, u32)>,
    /// 域关闭瞬间冻结的 [`DomainCpuStats`] 最终快照（支持 `close` 后 `destroy` 前精确读取）。
    frozen_cpu_stats: Option<DomainCpuStats>,
}

impl AgentDomain {
    const fn empty() -> Self {
        Self {
            domain_id: 0,
            creator_pid: 0,
            branch_id: 0,
            flags_cfg: 0,
            state: DomainState::Closed,
            mem_account: None,
            start_tsc: 0,
            end_tsc: None,
            root_pid: None,
            members: [0; MAX_DOMAIN_MEMBERS],
            member_len: 0,
            reaping_pids: [0; PID_MAP_CAP],
            reaping_len: 0,
            exit_code: 0,
            receipt_flags: 0,
            sec_denies: 0,
            orphans_reaped: 0,
            frozen_diff: None,
            cpu_stats_slot: None,
            frozen_cpu_stats: None,
        }
    }

    fn has_member(&self, pid: Tid) -> bool {
        self.members[..self.member_len].contains(&pid)
    }

    fn add_member(&mut self, pid: Tid) -> bool {
        if self.has_member(pid) {
            return true;
        }
        if self.member_len >= MAX_DOMAIN_MEMBERS {
            return false;
        }
        self.members[self.member_len] = pid;
        self.member_len += 1;
        true
    }

    fn remove_member(&mut self, pid: Tid) {
        if let Some(pos) = self.members[..self.member_len].iter().position(|&m| m == pid) {
            self.member_len -= 1;
            self.members[pos] = self.members[self.member_len];
            self.members[self.member_len] = 0;
        }
    }

    fn has_reaping_pid(&self, pid: Tid) -> bool {
        self.reaping_pids[..self.reaping_len].contains(&pid)
    }

    fn add_reaping_pid(&mut self, pid: Tid) {
        if pid == 0 || self.has_reaping_pid(pid) {
            return;
        }
        if self.reaping_len < PID_MAP_CAP {
            self.reaping_pids[self.reaping_len] = pid;
            self.reaping_len += 1;
        }
    }

    fn remove_reaping_pid(&mut self, pid: Tid) {
        if let Some(pos) = self.reaping_pids[..self.reaping_len]
            .iter()
            .position(|&m| m == pid)
        {
            self.reaping_len -= 1;
            self.reaping_pids[pos] = self.reaping_pids[self.reaping_len];
            self.reaping_pids[self.reaping_len] = 0;
        }
    }

    fn snapshot_receipt_locked(&self, live_diff: Option<(u32, u32, u32, u64)>) -> ExecutionReceipt {
        let now_tsc = self.end_tsc.unwrap_or_else(cpu::rdtsc_ordered);
        let cycles = now_tsc.saturating_sub(self.start_tsc).max(1);
        let (peak_pages, oom_from_acct) = match self.mem_account {
            Some(ref acct) => (acct.peak_pages() as u64, acct.quota_hits() > 0),
            None => (0, false),
        };
        let mut flags = self.receipt_flags;
        if oom_from_acct {
            flags |= RECEIPT_FLAG_OOM_HIT;
        }
        if self.orphans_reaped > 0 {
            flags |= RECEIPT_FLAG_ORPHANS_REAPED;
        }
        let (files_created, files_modified, files_deleted, branch_gen) = self
            .frozen_diff
            .or(live_diff)
            .unwrap_or((0, 0, 0, 0));

        ExecutionReceipt {
            domain_id: self.domain_id,
            branch_id: self.branch_id,
            exit_code: self.exit_code,
            flags,
            files_created,
            files_modified,
            files_deleted,
            peak_pages,
            cpu_cycles: cycles,
            sec_denies: self.sec_denies,
            orphans_reaped: self.orphans_reaped,
            branch_gen,
        }
    }
}

struct DomainRegistry {
    domains: [Option<AgentDomain>; MAX_AGENT_DOMAINS],
    pid_to_domain: [(Tid, u64); PID_MAP_CAP],
}

impl DomainRegistry {
    const fn new() -> Self {
        Self {
            domains: [const { None }; MAX_AGENT_DOMAINS],
            pid_to_domain: [(0, 0); PID_MAP_CAP],
        }
    }

    fn get(&self, id: u64) -> Option<&AgentDomain> {
        self.domains
            .iter()
            .filter_map(|s| s.as_ref())
            .find(|d| d.domain_id == id)
    }

    fn get_mut(&mut self, id: u64) -> Option<&mut AgentDomain> {
        self.domains
            .iter_mut()
            .filter_map(|s| s.as_mut())
            .find(|d| d.domain_id == id)
    }

    fn alloc_empty_domain(&mut self) -> Result<&mut AgentDomain, DomainError> {
        for slot in &mut self.domains {
            if slot.is_none() {
                return Ok(slot.insert(AgentDomain::empty()));
            }
        }
        Err(DomainError::SlotsFull)
    }

    fn remove_domain_and_unmap(
        &mut self,
        id: u64,
    ) -> Option<(Option<Arc<SandboxMemAccount>>, Option<(u16, u32)>)> {
        let mut unmap_buf = [0u32; MAX_DOMAIN_MEMBERS];
        let mut unmap_len = 0usize;
        let mut found = None;
        for slot in &mut self.domains {
            if let Some(dom) = slot.as_mut()
                && dom.domain_id == id
            {
                unmap_len = dom.member_len.min(MAX_DOMAIN_MEMBERS);
                unmap_buf[..unmap_len].copy_from_slice(&dom.members[..unmap_len]);
                let acct = dom.mem_account.take();
                let cpu_slot = dom.cpu_stats_slot.take();
                found = Some((acct, cpu_slot));
                *slot = None;
                break;
            }
        }
        if found.is_some() {
            for &m in &unmap_buf[..unmap_len] {
                let _ = self.unmap_pid(m);
            }
        }
        found
    }

    fn pid_domain(&self, pid: Tid) -> Option<u64> {
        if pid == 0 {
            return None;
        }
        for &(p, d) in &self.pid_to_domain {
            if p == pid && d != 0 {
                return Some(d);
            }
        }
        None
    }

    fn map_pid(&mut self, pid: Tid, domain_id: u64) {
        if pid == 0 || domain_id == 0 {
            return;
        }
        let mut free_idx: Option<usize> = None;
        for (i, &(p, _)) in self.pid_to_domain.iter().enumerate() {
            if p == pid {
                self.pid_to_domain[i] = (pid, domain_id);
                return;
            }
            if p == 0 && free_idx.is_none() {
                free_idx = Some(i);
            }
        }
        if let Some(i) = free_idx {
            self.pid_to_domain[i] = (pid, domain_id);
        }
    }

    fn unmap_pid(&mut self, pid: Tid) -> Option<u64> {
        if pid == 0 {
            return None;
        }
        for slot in &mut self.pid_to_domain {
            if slot.0 == pid && slot.1 != 0 {
                let d = slot.1;
                *slot = (0, 0);
                return Some(d);
            }
        }
        None
    }
}

static NEXT_DOMAIN_ID: AtomicU64 = AtomicU64::new(1);
static DOMAIN_REGISTRY: IrqSpinLock<DomainRegistry> = IrqSpinLock::new(DomainRegistry::new());

/// 创建一个新的 `AgentDomain`（绑定可选 `branch_id` 与可选 `ToolCall` 子内存配额账本）。
pub fn create_domain(
    creator_pid: Tid,
    session_account: &Arc<SandboxMemAccount>,
    branch_id: u64,
    tool_quota_pages: u32,
    flags_cfg: u64,
) -> Result<u64, DomainError> {
    if (flags_cfg & !DOMAIN_FLAG_AUTO_REAP) != 0 {
        return Err(DomainError::InvalidArg);
    }

    let child_account = if tool_quota_pages > 0 {
        let acct = quota::derive_tool_account(session_account, tool_quota_pages)
            .map_err(|_| DomainError::PermissionDenied)?;
        Some(acct)
    } else {
        None
    };

    if branch_id != 0 {
        // 核验 Checkout 存在且活跃；若派生了 ToolCall 子账本，将 Checkout Memory Tier 同步记账至子/父双层账本
        let (_, _, _, _, status) = checkout::checkout_branch_meta(branch_id).map_err(|e| match e {
            checkout::CheckoutError::Conflict => DomainError::Conflict,
            _ => DomainError::NotFound,
        })?;
        if status == checkout::BranchStatus::ConflictLost
            || status == checkout::BranchStatus::Aborted
        {
            return Err(DomainError::Conflict);
        }
        if let Some(ref acct) = child_account {
            checkout::bind_account(branch_id, Arc::clone(acct)).map_err(|e| match e {
                checkout::CheckoutError::QuotaExceeded => DomainError::QuotaExceeded,
                checkout::CheckoutError::AccessDenied => DomainError::PermissionDenied,
                _ => DomainError::NotFound,
            })?;
        }
    }

    let cpu_slot = sched::alloc_domain_sched_slot(DOMAIN_CPU_WEIGHT_DEFAULT)
        .ok_or(DomainError::SlotsFull)?;

    let domain_id = {
        let mut reg = DOMAIN_REGISTRY.lock();
        let dom = match reg.alloc_empty_domain() {
            Ok(d) => d,
            Err(e) => {
                drop(reg);
                sched::free_domain_sched_slot(cpu_slot);
                return Err(e);
            }
        };
        let domain_id = NEXT_DOMAIN_ID.fetch_add(1, Ordering::AcqRel);
        dom.domain_id = domain_id;
        dom.creator_pid = creator_pid;
        dom.branch_id = branch_id;
        dom.flags_cfg = flags_cfg;
        dom.state = DomainState::Active;
        dom.mem_account = child_account;
        dom.start_tsc = cpu::rdtsc_ordered();
        dom.cpu_stats_slot = Some(cpu_slot);
        domain_id
    };
    sched::bind_domain_slot_id(cpu_slot, domain_id);
    Ok(domain_id)
}

/// 校验并登记当前进程加入目标 `AgentDomain`，返回 `(branch_id, Option<Arc<SandboxMemAccount>>)`。
pub fn enter_domain(
    domain_id: u64,
    pid: Tid,
    caller_authorized: impl FnOnce(Tid) -> bool,
) -> Result<(u64, Option<Arc<SandboxMemAccount>>), DomainError> {
    let mut reg = DOMAIN_REGISTRY.lock();
    if reg.pid_domain(pid).is_some() {
        return Err(DomainError::AlreadyBound);
    }
    let Some(dom) = reg.get_mut(domain_id) else {
        return Err(DomainError::NotFound);
    };
    if !caller_authorized(dom.creator_pid) {
        return Err(DomainError::PermissionDenied);
    }
    if dom.state != DomainState::Active {
        return Err(DomainError::Closing);
    }
    if !dom.add_member(pid) {
        return Err(DomainError::SlotsFull);
    }
    if dom.root_pid.is_none() {
        dom.root_pid = Some(pid);
    }
    let branch_id = dom.branch_id;
    let acct = dom.mem_account.clone();
    reg.map_pid(pid, domain_id);
    Ok((branch_id, acct))
}

/// 当 `DOMAIN_OP_ENTER` 后续步骤（分支构造或账本切换）失败时原子回滚成员登记，避免残留幽灵成员。
pub fn abort_enter_domain(domain_id: u64, pid: Tid) {
    let mut reg = DOMAIN_REGISTRY.lock();
    if reg.pid_domain(pid) == Some(domain_id) {
        let _ = reg.unmap_pid(pid);
    }
    if let Some(dom) = reg.get_mut(domain_id) {
        dom.remove_member(pid);
        if dom.root_pid == Some(pid) {
            dom.root_pid = None;
        }
    }
}

/// 供 `sys_fork` 调用：在派生子进程前验证域处于活跃态且未触及 `MAX_DOMAIN_MEMBERS (64)` 硬上限。
pub fn check_fork_allowed(domain_id: u64) -> Result<(), DomainError> {
    let reg = DOMAIN_REGISTRY.lock();
    let Some(dom) = reg.get(domain_id) else {
        return Err(DomainError::Closing);
    };
    if dom.state != DomainState::Active {
        return Err(DomainError::Closing);
    }
    if dom.member_len >= MAX_DOMAIN_MEMBERS {
        return Err(DomainError::SlotsFull);
    }
    Ok(())
}

/// 供 `sys_fork` 原子钩子调用（零堆分配，可在 `SCHED` 锁内安全执行）：将新出生的子/孙进程登记到父进程所属 `AgentDomain`；
/// 若在并发窗口内域已开始关闭或已满 `MAX_DOMAIN_MEMBERS (64)`，绝不静默放行，将其记入 `reaping_pids`
/// （`Closing` 状态下同步计入 `orphans_reaped`）并返回 `false`，确保调用方标记 `killed(-9)` 后关域同步等待其彻底析构。
pub fn register_forked_member(domain_id: u64, child_pid: Tid) -> bool {
    if domain_id == 0 || child_pid == 0 {
        return false;
    }
    let mut reg = DOMAIN_REGISTRY.lock();
    let Some(dom) = reg.get_mut(domain_id) else {
        return false;
    };
    if dom.state != DomainState::Active {
        if dom.state != DomainState::Closed {
            dom.add_reaping_pid(child_pid);
            if dom.state == DomainState::Closing {
                dom.orphans_reaped = dom.orphans_reaped.saturating_add(1);
                dom.receipt_flags |= RECEIPT_FLAG_ORPHANS_REAPED;
            }
        }
        return false;
    }
    if !dom.add_member(child_pid) {
        dom.add_reaping_pid(child_pid);
        return false;
    }
    reg.map_pid(child_pid, domain_id);
    true
}

/// 由安全审计环或分支拦截钩子调用：在 `AUDIT_RING` 锁外递增目标进程所属域的 `sec_denies`（4 核 SMP 零漏计）。
pub fn note_sec_deny_for_pid(pid: Tid) {
    if pid == 0 {
        return;
    }
    let mut reg = DOMAIN_REGISTRY.lock();
    let Some(domain_id) = reg.pid_domain(pid) else {
        return;
    };
    if let Some(dom) = reg.get_mut(domain_id) {
        dom.sec_denies = dom.sec_denies.saturating_add(1);
    }
}

/// 由 `user::terminate_current_user_task` 在进程退出前调用（全程无阻塞、零堆分配、IRQ 安全）：
/// 记录根进程退出码与 OOM 标记，并按 `DOMAIN_FLAG_AUTO_REAP` 即时向残留子孙发出不可忽略强制终止。
pub fn on_process_exit(pid: Tid, exit_code: i32) {
    if pid == 0 {
        return;
    }
    // 在获取叶级 DOMAIN_REGISTRY 前判定是否为真实调度器托管用户任务（严守 SCHED 与 DOMAIN_REGISTRY 零反向嵌套）
    let track_reaping = sched::is_live_user_task(pid);
    let mut auto_kill_pids = [0u32; MAX_DOMAIN_MEMBERS];
    let mut auto_kill_len = 0usize;
    let hit_domain_id;
    {
        let mut reg = DOMAIN_REGISTRY.lock();
        let Some(domain_id) = reg.unmap_pid(pid) else {
            return;
        };
        hit_domain_id = domain_id;
        if let Some(dom) = reg.get_mut(domain_id) {
            dom.remove_member(pid);
            if track_reaping && dom.state != DomainState::Closed {
                dom.add_reaping_pid(pid);
            }
            if exit_code == -12 {
                dom.receipt_flags |= RECEIPT_FLAG_OOM_HIT;
            }
            if dom.root_pid == Some(pid) {
                dom.exit_code = exit_code as i64;
                dom.receipt_flags |= RECEIPT_FLAG_EXITED;
                if dom.end_tsc.is_none() {
                    dom.end_tsc = Some(cpu::rdtsc_ordered());
                }
                if (dom.flags_cfg & DOMAIN_FLAG_AUTO_REAP) != 0 && dom.member_len > 0 {
                    if dom.state == DomainState::Active {
                        dom.state = DomainState::Closing;
                    }
                    auto_kill_len = dom.member_len.min(MAX_DOMAIN_MEMBERS);
                    auto_kill_pids[..auto_kill_len].copy_from_slice(&dom.members[..auto_kill_len]);
                }
            }
        }
    }
    if auto_kill_len > 0 {
        let mut newly_killed = 0u32;
        for &mpid in &auto_kill_pids[..auto_kill_len] {
            if mpid != 0 && sched::kill_user_task(mpid, -9) {
                newly_killed = newly_killed.saturating_add(1);
            }
        }
        if newly_killed > 0 {
            let mut reg = DOMAIN_REGISTRY.lock();
            if let Some(dom) = reg.get_mut(hit_domain_id) {
                dom.orphans_reaped = dom.orphans_reaped.saturating_add(newly_killed);
                dom.receipt_flags |= RECEIPT_FLAG_ORPHANS_REAPED;
            }
        }
    }
}

/// 由 `UserProcess` 末尾成员守卫 `DomainProcDropGuard::drop` 在 `AddressSpace` 与 `CapTable`
/// 完整析构后调用（纯叶级 `DOMAIN_REGISTRY` 自旋锁，零堆分配，IRQ 安全）。
pub fn on_user_proc_dropped(domain_id: u64, pid: Tid) {
    if domain_id == 0 || pid == 0 {
        return;
    }
    let mut reg = DOMAIN_REGISTRY.lock();
    if let Some(dom) = reg.get_mut(domain_id) {
        dom.remove_reaping_pid(pid);
    }
}

/// 当分支经 `apply_checkout` 成功提交时，固化绑定域的真实文件变更计数与 `RECEIPT_FLAG_COMMITTED`。
pub fn on_branch_committed(
    wt_id: u64,
    files_created: u32,
    files_modified: u32,
    files_deleted: u32,
    branch_gen: u64,
) {
    let mut reg = DOMAIN_REGISTRY.lock();
    for slot in &mut reg.domains {
        if let Some(dom) = slot.as_mut()
            && dom.branch_id == wt_id
        {
            dom.receipt_flags |= RECEIPT_FLAG_COMMITTED;
            if dom.state != DomainState::Closed || dom.frozen_diff.is_none() {
                dom.frozen_diff = Some((files_created, files_modified, files_deleted, branch_gen));
            }
        }
    }
}

/// 当分支经 `WT_OP_DISCARD` 销毁槽位前，向尚未冻结回执的绑定域保存真实文件变更计数与 `branch_gen`，
/// 确保先丢弃分支后拉取 `ExecutionReceipt` 仍保留完整变更自省统计。
pub fn on_branch_discarded(
    wt_id: u64,
    files_created: u32,
    files_modified: u32,
    files_deleted: u32,
    branch_gen: u64,
) {
    let mut reg = DOMAIN_REGISTRY.lock();
    for slot in &mut reg.domains {
        if let Some(dom) = slot.as_mut()
            && dom.branch_id == wt_id
            && dom.frozen_diff.is_none()
        {
            dom.frozen_diff = Some((files_created, files_modified, files_deleted, branch_gen));
        }
    }
}

/// 当兄弟分支因 `First-Commit-Wins` 落败作废时，标记其绑定域 `CONFLICT_LOST` 并原子收割全部存活进程树。
pub fn on_branch_conflict_lost(loser_wt_id: u64) {
    let mut target_domains = [0u64; MAX_AGENT_DOMAINS];
    let mut count = 0usize;
    {
        let mut reg = DOMAIN_REGISTRY.lock();
        for slot in &mut reg.domains {
            if let Some(dom) = slot.as_mut()
                && dom.branch_id == loser_wt_id
            {
                dom.receipt_flags |= RECEIPT_FLAG_CONFLICT_LOST;
                if count < MAX_AGENT_DOMAINS {
                    target_domains[count] = dom.domain_id;
                    count += 1;
                }
            }
        }
    }
    for &domain_id in &target_domains[..count] {
        let _ = reap_domain_internal(domain_id, false, 0);
    }
}

/// 关闭或中止目标域：
/// 原子强杀该域全部存活子孙进程（含孤儿孙进程），在 4 核 SMP 上等待离核并彻底回收地址空间、FD（含管道写端）与页帧，
/// 累加 `orphans_reaped` 并返回最终 [`ExecutionReceipt`]。
pub fn close_and_reap_domain(
    domain_id: u64,
    caller_pid: Tid,
    abort: bool,
) -> Result<ExecutionReceipt, DomainError> {
    {
        let reg = DOMAIN_REGISTRY.lock();
        let Some(dom) = reg.get(domain_id) else {
            return Err(DomainError::NotFound);
        };
        if dom.creator_pid != caller_pid {
            return Err(DomainError::PermissionDenied);
        }
        // 严禁域内成员自调关闭（逃逸保护）
        if reg.pid_domain(caller_pid) == Some(domain_id) {
            return Err(DomainError::PermissionDenied);
        }
    }
    reap_domain_internal(domain_id, abort, caller_pid)
}

fn reap_domain_internal(
    domain_id: u64,
    abort: bool,
    exclude_pid: Tid,
) -> Result<ExecutionReceipt, DomainError> {
    let branch_id = {
        let mut reg = DOMAIN_REGISTRY.lock();
        let Some(dom) = reg.get_mut(domain_id) else {
            return Err(DomainError::NotFound);
        };
        if dom.state == DomainState::Active {
            dom.state = DomainState::Closing;
        }
        if abort {
            dom.receipt_flags |= RECEIPT_FLAG_ABORTED;
        }
        dom.branch_id
    };

    // 迭代强杀并等待域内所有存活成员与正在退出/析构的成员（reaping_pids）彻底离核析构完毕
    let mut total_killed = 0u32;
    loop {
        let mut victims = [0u32; MAX_DOMAIN_MEMBERS];
        let mut vlen = 0usize;
        let mut reaping = [0u32; MAX_DOMAIN_MEMBERS];
        let mut rlen = 0usize;
        {
            let reg = DOMAIN_REGISTRY.lock();
            let Some(dom) = reg.get(domain_id) else {
                return Err(DomainError::NotFound);
            };
            for &p in &dom.members[..dom.member_len] {
                if p != 0 && p != exclude_pid {
                    if vlen < victims.len() {
                        victims[vlen] = p;
                        vlen += 1;
                    } else {
                        break;
                    }
                }
            }
            for &p in &dom.reaping_pids[..dom.reaping_len] {
                if p != 0 && p != exclude_pid {
                    if rlen < reaping.len() {
                        reaping[rlen] = p;
                        rlen += 1;
                    } else {
                        break;
                    }
                }
            }
        }
        if vlen == 0 && rlen == 0 {
            break;
        }
        for &pid in &victims[..vlen] {
            if sched::kill_user_task(pid, -9) {
                total_killed = total_killed.saturating_add(1);
            }
        }
        for &pid in &victims[..vlen] {
            sched::join(pid);
        }
        for &pid in &reaping[..rlen] {
            sched::join(pid);
        }
        sched::reap_exited();
        buddy::drain_deferred_refcount_releases();
        SandboxMemAccount::drain_deferred_vm_refunds();

        let still_pending = {
            let reg = DOMAIN_REGISTRY.lock();
            reg.get(domain_id).is_some_and(|dom| {
                dom.members[..dom.member_len]
                    .iter()
                    .any(|&p| p != 0 && p != exclude_pid)
                    || dom.reaping_pids[..dom.reaping_len]
                        .iter()
                        .any(|&p| p != 0 && p != exclude_pid)
            })
        };
        if !still_pending {
            break;
        }
        sched::yield_now();
    }

    // 强制排空所有延迟页帧引用与跨账本配额退费，确保返回瞬间 1:1 归零
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    SandboxMemAccount::drain_deferred_vm_refunds();

    // 若分支仍活跃，在锁外计算最新 diff 统计（严格避免 DOMAIN_REGISTRY -> REGISTRY 嵌套锁）
    let live_diff = if branch_id != 0 {
        checkout::diff_counts_and_gen(branch_id).ok()
    } else {
        None
    };

    let cpu_slot_opt = {
        let reg = DOMAIN_REGISTRY.lock();
        reg.get(domain_id).and_then(|d| d.cpu_stats_slot)
    };
    let frozen_cpu = cpu_slot_opt.and_then(sched::freeze_domain_sched_slot);

    let mut reg = DOMAIN_REGISTRY.lock();
    let Some(dom) = reg.get_mut(domain_id) else {
        return Err(DomainError::NotFound);
    };
    dom.state = DomainState::Closed;
    dom.receipt_flags |= RECEIPT_FLAG_EXITED;
    if total_killed > 0 {
        dom.orphans_reaped = dom.orphans_reaped.saturating_add(total_killed);
        dom.receipt_flags |= RECEIPT_FLAG_ORPHANS_REAPED;
    }
    if dom.end_tsc.is_none() {
        dom.end_tsc = Some(cpu::rdtsc_ordered());
    }
    if abort && dom.exit_code == 0 {
        dom.exit_code = -9;
    }
    if let Some(d) = live_diff
        && dom.frozen_diff.is_none()
    {
        dom.frozen_diff = Some(d);
    }
    if let Some(fc) = frozen_cpu {
        dom.frozen_cpu_stats = Some(fc);
    }
    Ok(dom.snapshot_receipt_locked(live_diff))
}

/// 读取指定域当前或最终的 [`ExecutionReceipt`]。
pub fn get_receipt(domain_id: u64, caller_pid: Tid) -> Result<ExecutionReceipt, DomainError> {
    let branch_id = {
        let reg = DOMAIN_REGISTRY.lock();
        let Some(dom) = reg.get(domain_id) else {
            return Err(DomainError::NotFound);
        };
        if dom.creator_pid != caller_pid {
            return Err(DomainError::PermissionDenied);
        }
        dom.branch_id
    };
    let live_diff = if branch_id != 0 {
        checkout::diff_counts_and_gen(branch_id).ok()
    } else {
        None
    };
    let reg = DOMAIN_REGISTRY.lock();
    let Some(dom) = reg.get(domain_id) else {
        return Err(DomainError::NotFound);
    };
    Ok(dom.snapshot_receipt_locked(live_diff))
}

/// 销毁并移除已关闭的 `AgentDomain` 记录（若尚未关闭则先原子收割），确保零 SLUB/账本残留。
pub fn destroy_domain(domain_id: u64, caller_pid: Tid) -> Result<(), DomainError> {
    let need_reap = {
        let reg = DOMAIN_REGISTRY.lock();
        let Some(dom) = reg.get(domain_id) else {
            return Err(DomainError::NotFound);
        };
        if dom.creator_pid != caller_pid {
            return Err(DomainError::PermissionDenied);
        }
        dom.state != DomainState::Closed
    };
    if need_reap {
        let _ = reap_domain_internal(domain_id, true, caller_pid)?;
    }
    let removed = {
        let mut reg = DOMAIN_REGISTRY.lock();
        reg.remove_domain_and_unmap(domain_id)
    };
    if let Some((removed_acct, removed_cpu_slot)) = removed {
        if let Some(slot) = removed_cpu_slot {
            sched::free_domain_sched_slot(slot);
        }
        drop(removed_acct);
    }
    SandboxMemAccount::drain_deferred_vm_refunds();
    Ok(())
}

/// 查询目标执行域绑定的 `SCHED` CPU 记账槽位引用（锁外移交调度器，严守无嵌套锁序）。
pub fn domain_cpu_slot(domain_id: u64) -> Option<(u16, u32)> {
    let reg = DOMAIN_REGISTRY.lock();
    reg.get(domain_id).and_then(|d| d.cpu_stats_slot)
}

/// 读取指定执行域当前（运行中）或关闭后冻结的 [`DomainCpuStats`] 真实 on-CPU 统计。
pub fn get_cpu_stats(domain_id: u64, caller_pid: Tid) -> Result<DomainCpuStats, DomainError> {
    let (frozen_opt, slot_opt) = {
        let reg = DOMAIN_REGISTRY.lock();
        let Some(dom) = reg.get(domain_id) else {
            return Err(DomainError::NotFound);
        };
        if dom.creator_pid != caller_pid {
            return Err(DomainError::PermissionDenied);
        }
        (dom.frozen_cpu_stats, dom.cpu_stats_slot)
    };
    if let Some(frozen) = frozen_opt {
        return Ok(frozen);
    }
    let Some(slot) = slot_opt else {
        return Err(DomainError::NotFound);
    };
    sched::snapshot_domain_sched_slot(slot).ok_or(DomainError::NotFound)
}

/// 设置执行域固定 CPU 权重（允许范围 `10..=1000`，仅允许创建者在未关闭前配置）。
pub fn set_cpu_weight(domain_id: u64, caller_pid: Tid, weight: u32) -> Result<(), DomainError> {
    if !(DOMAIN_CPU_WEIGHT_MIN..=DOMAIN_CPU_WEIGHT_MAX).contains(&weight) {
        return Err(DomainError::InvalidArg);
    }
    let slot = {
        let reg = DOMAIN_REGISTRY.lock();
        let Some(dom) = reg.get(domain_id) else {
            return Err(DomainError::NotFound);
        };
        if dom.creator_pid != caller_pid {
            return Err(DomainError::PermissionDenied);
        }
        if reg.pid_domain(caller_pid) == Some(domain_id) {
            return Err(DomainError::PermissionDenied);
        }
        if dom.state != DomainState::Active {
            return Err(DomainError::Closing);
        }
        dom.cpu_stats_slot.ok_or(DomainError::NotFound)?
    };
    if sched::set_domain_slot_weight(slot, weight) {
        Ok(())
    } else {
        Err(DomainError::Closing)
    }
}

/// 零堆分配检查是否存在由 `creator_pid` 创建且尚未销毁的 `AgentDomain`。
pub fn has_domains_created_by(creator_pid: Tid) -> bool {
    if creator_pid == 0 {
        return false;
    }
    let reg = DOMAIN_REGISTRY.lock();
    reg.domains
        .iter()
        .any(|slot| slot.as_ref().is_some_and(|d| d.creator_pid == creator_pid))
}

/// 当父进程退出时自动清理其创建但尚未显式销毁的全部 `AgentDomain`（防用户进程早退遗留 SLUB/孤儿）。
pub fn cleanup_domains_created_by(creator_pid: Tid) {
    if creator_pid == 0 {
        return;
    }
    let mut ids: Vec<u64> = Vec::new();
    {
        let reg = DOMAIN_REGISTRY.lock();
        for slot in &reg.domains {
            if let Some(d) = slot.as_ref()
                && d.creator_pid == creator_pid
            {
                ids.push(d.domain_id);
            }
        }
    }
    for id in ids {
        let _ = destroy_domain(id, creator_pid);
    }
}

/// 返回当前全局活跃未销毁的 `AgentDomain` 数量（用于自检零泄漏校验与控制台诊断）。
pub fn active_domain_count() -> usize {
    DOMAIN_REGISTRY
        .lock()
        .domains
        .iter()
        .filter(|s| s.is_some())
        .count()
}

/// 仅限 `qemu-test`：获取目标自治域关联的 `ToolCall` 子内存配额账本句柄（用于验证收割返回瞬间双层账本归零）。
#[cfg(feature = "qemu-test")]
pub fn debug_domain_mem_account(domain_id: u64) -> Option<Arc<SandboxMemAccount>> {
    DOMAIN_REGISTRY
        .lock()
        .get(domain_id)
        .and_then(|d| d.mem_account.clone())
}

/// 仅限 `qemu-test`：查询目标自治域当前待彻底析构的 `reaping_pids` 追踪计数。
#[cfg(feature = "qemu-test")]
pub fn debug_domain_reaping_len(domain_id: u64) -> Option<usize> {
    DOMAIN_REGISTRY.lock().get(domain_id).map(|d| d.reaping_len)
}
