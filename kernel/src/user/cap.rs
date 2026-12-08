//! FreeBSD Capsicum 风格能力描述符（Capability FD）与安全审计环形缓冲区子系统。
//!
//! 核心安全机制：
//! - 细粒度权限位 [`CapRights`]：`READ | WRITE | EXEC | STAT | DERIVE | REVOKE`；
//! - 全局能力派生树（`CAP_TREE`）记录 `parent -> children` 派生边：
//!   - [`derive_token`] 强制单调衰减（`new_rights = parent.rights & mask`，要求父令牌未吊销且含 `DERIVE`）；
//!   - [`revoke_token`] 要求含 `REVOKE` 并沿派生树迭代级联吊销目标句柄及其全部传递派生后代
//!     （覆盖同进程派生句柄与 `fork()` 跨进程继承句柄）；
//!   - 关闭 FD 或进程退出时自动递减引用并剪枝死亡节点，确保零内存泄露；
//! - 定长静态安全审计环形缓冲区（零堆分配记录，支持 `#PF` 非阻塞写入），记录派生、吊销、权限拒绝、
//!   级联吊销拒绝、用户态非法内存故障及 `SYSRET` 拦截事件，供 `audit` 命令与 M4 HUD 消费。

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::ops::{BitAnd, BitOr, BitOrAssign};

use crate::arch::pit;
use crate::sched::task::Tid;
use crate::sync::IrqSpinLock;

/// 每个进程最大并发打开文件描述符数。
pub const MAX_FDS: usize = 32;

/// 安全审计环形缓冲区定长容量（零堆分配，防止 `#PF` 与热路径触发分配器重入）。
pub const AUDIT_RING_CAP: usize = 64;

/// 能力令牌全局唯一标识符。
pub type CapTokenId = u64;

/// FreeBSD Capsicum 风格细粒度文件描述符权限位。
#[derive(Clone, Copy, PartialEq, Eq, Default)]
#[repr(transparent)]
pub struct CapRights(u32);

impl CapRights {
    pub const EMPTY: Self = Self(0);
    pub const READ: Self = Self(1 << 0);
    pub const WRITE: Self = Self(1 << 1);
    pub const EXEC: Self = Self(1 << 2);
    pub const STAT: Self = Self(1 << 3);
    pub const DERIVE: Self = Self(1 << 4);
    pub const REVOKE: Self = Self(1 << 5);
    pub const ALL: Self = Self(0x3F);

    #[inline]
    pub const fn from_bits_truncate(bits: u32) -> Self {
        Self(bits & Self::ALL.0)
    }

    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

impl BitOr for CapRights {
    type Output = Self;
    #[inline]
    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for CapRights {
    #[inline]
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for CapRights {
    type Output = Self;
    #[inline]
    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

impl fmt::Debug for CapRights {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CapRights({})", self)
    }
}

impl fmt::Display for CapRights {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let r = if self.contains(Self::READ) { 'R' } else { '-' };
        let w = if self.contains(Self::WRITE) { 'W' } else { '-' };
        let x = if self.contains(Self::EXEC) { 'X' } else { '-' };
        let s = if self.contains(Self::STAT) { 'S' } else { '-' };
        let d = if self.contains(Self::DERIVE) { 'D' } else { '-' };
        let v = if self.contains(Self::REVOKE) { 'V' } else { '-' };
        write!(f, "{r}{w}{x}{s}{d}{v}")
    }
}

/// 能力校验错误类型。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapError {
    BadFd,
    Denied,
    Revoked,
    TableFull,
}

/// 全局能力派生树节点。
struct CapNode {
    parent: Option<CapTokenId>,
    children: Vec<CapTokenId>,
    rights: CapRights,
    revoked: bool,
    open_refs: usize,
}

struct CapTree {
    next_id: CapTokenId,
    nodes: BTreeMap<CapTokenId, CapNode>,
}

impl CapTree {
    const fn new() -> Self {
        Self {
            next_id: 1,
            nodes: BTreeMap::new(),
        }
    }

    fn alloc_id(&mut self) -> CapTokenId {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        id
    }

    fn create_root(&mut self, rights: CapRights) -> CapTokenId {
        let id = self.alloc_id();
        self.nodes.insert(
            id,
            CapNode {
                parent: None,
                children: Vec::new(),
                rights,
                revoked: false,
                open_refs: 1,
            },
        );
        id
    }

    fn clone_ref(&mut self, id: CapTokenId) {
        if let Some(node) = self.nodes.get_mut(&id) {
            node.open_refs = node.open_refs.saturating_add(1);
        }
    }

    fn derive(
        &mut self,
        parent_id: CapTokenId,
        mask: CapRights,
    ) -> Result<(CapTokenId, CapRights), CapError> {
        let (parent_rights, parent_revoked) = match self.nodes.get(&parent_id) {
            Some(n) => (n.rights, n.revoked),
            None => return Err(CapError::BadFd),
        };
        if parent_revoked {
            return Err(CapError::Revoked);
        }
        if !parent_rights.contains(CapRights::DERIVE) {
            return Err(CapError::Denied);
        }

        // 单调衰减：新权限严格为父权限与请求掩码的交集
        let new_rights = parent_rights & mask;
        let child_id = self.alloc_id();
        self.nodes.insert(
            child_id,
            CapNode {
                parent: Some(parent_id),
                children: Vec::new(),
                rights: new_rights,
                revoked: false,
                open_refs: 1,
            },
        );
        if let Some(parent) = self.nodes.get_mut(&parent_id) {
            parent.children.push(child_id);
        }
        Ok((child_id, new_rights))
    }

    fn revoke_cascade(&mut self, root_id: CapTokenId) -> Result<(usize, CapRights), CapError> {
        let (rights, revoked) = match self.nodes.get(&root_id) {
            Some(n) => (n.rights, n.revoked),
            None => return Err(CapError::BadFd),
        };
        if revoked {
            return Err(CapError::Revoked);
        }
        if !rights.contains(CapRights::REVOKE) {
            return Err(CapError::Denied);
        }

        // 迭代 DFS 级联吊销目标节点及全部传递派生后代
        let mut stack = Vec::new();
        stack.push(root_id);
        let mut count = 0usize;
        while let Some(cur) = stack.pop() {
            if let Some(node) = self.nodes.get_mut(&cur) {
                if !node.revoked {
                    node.revoked = true;
                    count += 1;
                }
                for &ch in &node.children {
                    stack.push(ch);
                }
            }
        }
        Ok((count, rights))
    }

    fn check(&self, id: CapTokenId, required: CapRights) -> Result<CapRights, (CapError, CapRights)> {
        let Some(node) = self.nodes.get(&id) else {
            return Err((CapError::BadFd, CapRights::EMPTY));
        };
        if node.revoked {
            return Err((CapError::Revoked, node.rights));
        }
        if !node.rights.contains(required) {
            return Err((CapError::Denied, node.rights));
        }
        Ok(node.rights)
    }

    fn query(&self, id: CapTokenId) -> Result<CapRights, CapError> {
        let Some(node) = self.nodes.get(&id) else {
            return Err(CapError::BadFd);
        };
        if node.revoked {
            return Err(CapError::Revoked);
        }
        Ok(node.rights)
    }

    /// 递减引用并自底向上剪枝不再有打开 FD 且无活跃后代的死亡节点，确保零泄露。
    fn release(&mut self, id: CapTokenId) {
        if let Some(node) = self.nodes.get_mut(&id) {
            node.open_refs = node.open_refs.saturating_sub(1);
        } else {
            return;
        }
        let mut cur = Some(id);
        while let Some(nid) = cur {
            let can_prune = self
                .nodes
                .get(&nid)
                .is_some_and(|n| n.open_refs == 0 && n.children.is_empty());
            if !can_prune {
                break;
            }
            let parent = self.nodes.remove(&nid).and_then(|n| n.parent);
            if let Some(pid) = parent
                && let Some(pnode) = self.nodes.get_mut(&pid)
            {
                pnode.children.retain(|&c| c != nid);
            }
            cur = parent;
        }
    }
}

static CAP_TREE: IrqSpinLock<CapTree> = IrqSpinLock::new(CapTree::new());

/// 创建根能力令牌。
pub fn create_root_token(rights: CapRights) -> CapTokenId {
    CAP_TREE.lock().create_root(rights)
}

/// 递增现有能力令牌的打开引用计数（供 `fork()` 继承使用）。
pub fn clone_token_ref(id: CapTokenId) {
    CAP_TREE.lock().clone_ref(id);
}

/// 从父令牌单调派生衰减子令牌。
pub fn derive_token(
    parent_id: CapTokenId,
    mask: CapRights,
) -> Result<(CapTokenId, CapRights), CapError> {
    CAP_TREE.lock().derive(parent_id, mask)
}

/// 级联吊销目标令牌及其全部传递派生后代。
pub fn revoke_token(id: CapTokenId) -> Result<(usize, CapRights), CapError> {
    CAP_TREE.lock().revoke_cascade(id)
}

/// 核验令牌未被吊销且包含所需权限位。
pub fn check_rights(id: CapTokenId, req: CapRights) -> Result<CapRights, (CapError, CapRights)> {
    CAP_TREE.lock().check(id, req)
}

/// 查询令牌当前有效权限位（已吊销返回 `Err(CapError::Revoked)`）。
pub fn query_rights(id: CapTokenId) -> Result<CapRights, CapError> {
    CAP_TREE.lock().query(id)
}

/// 释放令牌打开引用并在可剪枝时回收节点。
pub fn release_token(id: CapTokenId) {
    CAP_TREE.lock().release(id);
}

/// 已打开 VFS 文件描述符的底层状态（含路径、偏移与打开标志）。
pub struct OpenVfsFile {
    pub path: String,
    pub offset: u64,
    #[allow(dead_code)]
    pub open_flags: u32,
}

/// 文件描述符底层指向目标。
#[derive(Clone)]
pub enum FdTarget {
    ConsoleStdin,
    ConsoleStdout,
    ConsoleStderr,
    VfsFile(Arc<IrqSpinLock<OpenVfsFile>>),
}

/// 单个带能力令牌的进程文件描述符槽位。
pub struct CapFdEntry {
    pub token_id: CapTokenId,
    pub target: FdTarget,
}

/// 每进程 Capsicum 能力文件描述符表（固定 32 槽位）。
pub struct CapTable {
    entries: [Option<CapFdEntry>; MAX_FDS],
}

impl CapTable {
    /// 创建带标准输入/输出/错误（fd 0/1/2）的新能力 FD 表。
    pub fn new_with_stdio() -> Self {
        let mut entries: [Option<CapFdEntry>; MAX_FDS] = [const { None }; MAX_FDS];
        entries[0] = Some(CapFdEntry {
            token_id: create_root_token(CapRights::READ | CapRights::STAT | CapRights::DERIVE),
            target: FdTarget::ConsoleStdin,
        });
        entries[1] = Some(CapFdEntry {
            token_id: create_root_token(CapRights::WRITE | CapRights::STAT | CapRights::DERIVE),
            target: FdTarget::ConsoleStdout,
        });
        entries[2] = Some(CapFdEntry {
            token_id: create_root_token(CapRights::WRITE | CapRights::STAT | CapRights::DERIVE),
            target: FdTarget::ConsoleStderr,
        });
        Self { entries }
    }

    /// 为 `fork()` 克隆整个能力 FD 表：共享同一 `CapTokenId`（递增 `open_refs`）使父进程吊销可实时级联至子进程。
    pub fn clone_for_fork(&self) -> Self {
        let mut entries: [Option<CapFdEntry>; MAX_FDS] = [const { None }; MAX_FDS];
        for (i, slot) in self.entries.iter().enumerate() {
            if let Some(entry) = slot {
                clone_token_ref(entry.token_id);
                entries[i] = Some(CapFdEntry {
                    token_id: entry.token_id,
                    target: entry.target.clone(),
                });
            }
        }
        Self { entries }
    }

    /// 分配最低可用 FD 槽位。
    pub fn alloc_fd(&mut self, token_id: CapTokenId, target: FdTarget) -> Result<usize, CapError> {
        for (fd, slot) in self.entries.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(CapFdEntry { token_id, target });
                return Ok(fd);
            }
        }
        Err(CapError::TableFull)
    }

    #[inline]
    pub fn get(&self, fd: usize) -> Option<&CapFdEntry> {
        self.entries.get(fd).and_then(|s| s.as_ref())
    }

    /// 关闭指定 FD 并释放其能力令牌引用。
    pub fn close(&mut self, fd: usize) -> Result<(), CapError> {
        let Some(slot) = self.entries.get_mut(fd) else {
            return Err(CapError::BadFd);
        };
        let Some(entry) = slot.take() else {
            return Err(CapError::BadFd);
        };
        release_token(entry.token_id);
        Ok(())
    }
}

impl Drop for CapTable {
    fn drop(&mut self) {
        for slot in &mut self.entries {
            if let Some(entry) = slot.take() {
                release_token(entry.token_id);
            }
        }
    }
}

// ============================================================================
// 固定容量安全审计环形缓冲区（Security Audit Ring Buffer）
// ============================================================================

/// 安全审计事件类别。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditEventKind {
    CapDerive,
    CapRevoke,
    CapDenied,
    CapRevokedDenied,
    UserFault,
    SysretBlocked,
}

impl AuditEventKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::CapDerive => "CAP_DERIVE",
            Self::CapRevoke => "CAP_REVOKE",
            Self::CapDenied => "CAP_DENIED",
            Self::CapRevokedDenied => "CAP_REVOKED",
            Self::UserFault => "USER_FAULT",
            Self::SysretBlocked => "SYSRET_BLK",
        }
    }
}

/// 单条结构化安全审计记录。
#[derive(Clone, Copy, Debug)]
pub struct CapAuditEvent {
    pub seq: u64,
    pub tick: u64,
    pub pid: Tid,
    pub kind: AuditEventKind,
    pub fd: i32,
    pub token_id: u64,
    pub rights: CapRights,
    pub req_rights: CapRights,
    pub fault_va: u64,
    pub fault_rip: u64,
    pub detail: &'static str,
}

impl CapAuditEvent {
    const fn empty() -> Self {
        Self {
            seq: 0,
            tick: 0,
            pid: 0,
            kind: AuditEventKind::CapDerive,
            fd: -1,
            token_id: 0,
            rights: CapRights::EMPTY,
            req_rights: CapRights::EMPTY,
            fault_va: 0,
            fault_rip: 0,
            detail: "",
        }
    }
}

/// 安全审计汇总计数快照。
#[derive(Clone, Copy, Debug, Default)]
pub struct AuditStats {
    pub total_events: u64,
    pub derives: u64,
    pub revokes: u64,
    pub cap_denials: u64,
    pub revoked_denials: u64,
    pub user_faults: u64,
    pub sysret_blocked: u64,
}

struct AuditRing {
    buf: [CapAuditEvent; AUDIT_RING_CAP],
    head: usize,
    len: usize,
    stats: AuditStats,
}

impl AuditRing {
    const fn new() -> Self {
        Self {
            buf: [CapAuditEvent::empty(); AUDIT_RING_CAP],
            head: 0,
            len: 0,
            stats: AuditStats {
                total_events: 0,
                derives: 0,
                revokes: 0,
                cap_denials: 0,
                revoked_denials: 0,
                user_faults: 0,
                sysret_blocked: 0,
            },
        }
    }

    fn push(&mut self, mut ev: CapAuditEvent) {
        self.stats.total_events = self.stats.total_events.saturating_add(1);
        ev.seq = self.stats.total_events;
        ev.tick = pit::ticks();
        match ev.kind {
            AuditEventKind::CapDerive => self.stats.derives += 1,
            AuditEventKind::CapRevoke => self.stats.revokes += 1,
            AuditEventKind::CapDenied => self.stats.cap_denials += 1,
            AuditEventKind::CapRevokedDenied => self.stats.revoked_denials += 1,
            AuditEventKind::UserFault => self.stats.user_faults += 1,
            AuditEventKind::SysretBlocked => self.stats.sysret_blocked += 1,
        }
        let idx = (self.head + self.len) % AUDIT_RING_CAP;
        self.buf[idx] = ev;
        if self.len < AUDIT_RING_CAP {
            self.len += 1;
        } else {
            self.head = (self.head + 1) % AUDIT_RING_CAP;
        }
    }
}

static AUDIT_RING: IrqSpinLock<AuditRing> = IrqSpinLock::new(AuditRing::new());

/// 记录 Capsicum 能力操作/拒绝审计事件。
pub fn record_cap_event(
    pid: Tid,
    kind: AuditEventKind,
    fd: i32,
    token_id: u64,
    rights: CapRights,
    req_rights: CapRights,
    detail: &'static str,
) {
    AUDIT_RING.lock().push(CapAuditEvent {
        seq: 0,
        tick: 0,
        pid,
        kind,
        fd,
        token_id,
        rights,
        req_rights,
        fault_va: 0,
        fault_rip: 0,
        detail,
    });
}

/// 非阻塞记录 Ring 3 非法内存访问/异常故障事件（供 `#PF` 与异常路径调用，绝不自旋死锁）。
pub fn try_record_user_fault(pid: Tid, fault_va: u64, fault_rip: u64, detail: &'static str) {
    if let Some(mut ring) = AUDIT_RING.try_lock() {
        ring.push(CapAuditEvent {
            seq: 0,
            tick: 0,
            pid,
            kind: AuditEventKind::UserFault,
            fd: -1,
            token_id: 0,
            rights: CapRights::EMPTY,
            req_rights: CapRights::EMPTY,
            fault_va,
            fault_rip,
            detail,
        });
    }
}

/// 记录 `SYSRET` CVE-2012-0217 拦截/降级审计事件。
pub fn record_sysret_blocked(pid: Tid, rip: u64, detail: &'static str) {
    if let Some(mut ring) = AUDIT_RING.try_lock() {
        ring.push(CapAuditEvent {
            seq: 0,
            tick: 0,
            pid,
            kind: AuditEventKind::SysretBlocked,
            fd: -1,
            token_id: 0,
            rights: CapRights::EMPTY,
            req_rights: CapRights::EMPTY,
            fault_va: 0,
            fault_rip: rip,
            detail,
        });
    }
}

/// 导出最近全部审计事件快照（按时间先后顺序）。
pub fn audit_snapshot() -> Vec<CapAuditEvent> {
    let ring = AUDIT_RING.lock();
    let mut out = Vec::with_capacity(ring.len);
    for i in 0..ring.len {
        let idx = (ring.head + i) % AUDIT_RING_CAP;
        out.push(ring.buf[idx]);
    }
    out
}

/// 返回安全审计统计快照。
pub fn audit_stats() -> AuditStats {
    AUDIT_RING.lock().stats
}
