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

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::ops::{BitAnd, BitOr, BitOrAssign};
use core::sync::atomic::{AtomicBool, Ordering};

use crate::arch::pit;
use crate::fs::vfs::{FileType, Filesystem};
use crate::net::tcp::{self, TcpHandle};
use crate::sched::task::Tid;
use crate::sync::{IrqSpinLock, TaskMutex};

/// 每个进程最大并发打开文件描述符数（堆分配 `Box<[CapSlot]>`，不占 16 KiB 内核栈）。
pub const MAX_FDS: usize = 64;

/// 全局 Capsicum 能力派生树节点总数上限（防止无限派生/吊销耗尽内核堆或引发长关中断遍历）。
pub const MAX_CAP_NODES: usize = 1024;

/// Capsicum 能力派生最大深度上限（根节点深度为 0，最大允许派生深度为 16）。
pub const MAX_CAP_DEPTH: u8 = 16;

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
    QuotaExceeded,
    MaxDepth,
}

/// 全局能力派生树节点。
struct CapNode {
    parent: Option<CapTokenId>,
    children: Vec<CapTokenId>,
    rights: CapRights,
    depth: u8,
    revoked: bool,
    open_refs: usize,
}

struct CapTree {
    next_id: CapTokenId,
    nodes: BTreeMap<CapTokenId, CapNode>,
    /// 预留于 `.bss` 的零堆/零栈迭代遍历缓冲（避免在 16 KiB 受保护内核栈上分配 4 KiB 局部数组）。
    dead_scratch: [CapTokenId; MAX_CAP_NODES],
    dfs_scratch: [CapTokenId; MAX_CAP_NODES],
}

impl CapTree {
    const fn new() -> Self {
        Self {
            next_id: 1,
            nodes: BTreeMap::new(),
            dead_scratch: [0; MAX_CAP_NODES],
            dfs_scratch: [0; MAX_CAP_NODES],
        }
    }

    fn alloc_id(&mut self) -> CapTokenId {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        id
    }

    /// 递减指定子树的 `depth`（用于路径压缩移除死亡中间节点后维护深度不变量，零堆/零大栈迭代 DFS）。
    fn dec_subtree_depth_bounded(&mut self, roots: &[CapTokenId]) {
        let mut sp = 0usize;
        for &r in roots {
            if sp < MAX_CAP_NODES {
                self.dfs_scratch[sp] = r;
                sp += 1;
            }
        }
        let mut steps = 0usize;
        while sp > 0 && steps < MAX_CAP_NODES {
            sp -= 1;
            steps += 1;
            let cur = self.dfs_scratch[sp];
            if let Some(node) = self.nodes.get_mut(&cur) {
                node.depth = node.depth.saturating_sub(1);
                for &ch in &node.children {
                    if sp < MAX_CAP_NODES {
                        self.dfs_scratch[sp] = ch;
                        sp += 1;
                    }
                }
            }
        }
    }

    /// 路径压缩移除单个 `open_refs == 0` 的死亡节点：
    /// - 若无子节点，直接删除并从父节点 `children` 中摘除；
    /// - 若有存活子节点，将其 `children` 重挂至 `node.parent`（完整保留祖先级联吊销语义）并递减子树 `depth`，
    ///   杜绝通过反复 `cap_derive` + `close` 锚定死中间节点链耗尽全局 `CAP_TREE` (512 槽)。
    /// 返回其父节点 ID（供调用方继续检查祖先）。
    fn remove_or_compress_dead_node(&mut self, nid: CapTokenId) -> Option<CapTokenId> {
        let is_dead = self.nodes.get(&nid).is_some_and(|n| n.open_refs == 0);
        if !is_dead {
            return None;
        }
        let Some(node) = self.nodes.remove(&nid) else {
            return None;
        };
        let parent_id = node.parent;
        let children = node.children;

        if let Some(pid) = parent_id
            && let Some(pnode) = self.nodes.get_mut(&pid)
        {
            pnode.children.retain(|&c| c != nid);
            for &ch in &children {
                if !pnode.children.contains(&ch) {
                    pnode.children.push(ch);
                }
            }
        }

        if !children.is_empty() {
            for &ch in &children {
                if let Some(cnode) = self.nodes.get_mut(&ch) {
                    cnode.parent = parent_id;
                }
            }
            self.dec_subtree_depth_bounded(&children);
        }
        parent_id
    }

    /// 有界迭代剪枝并路径压缩所有 `open_refs == 0` 的死亡叶节点与死亡中间节点（绝不递归、零堆/零大栈遍历）。
    fn prune_dead_bounded(&mut self) {
        let mut sp = 0usize;
        for (&id, node) in self.nodes.iter() {
            if node.open_refs == 0 && sp < MAX_CAP_NODES {
                self.dead_scratch[sp] = id;
                sp += 1;
            }
        }
        let mut steps = 0usize;
        while sp > 0 && steps < MAX_CAP_NODES {
            sp -= 1;
            steps += 1;
            let nid = self.dead_scratch[sp];
            if let Some(parent_id) = self.remove_or_compress_dead_node(nid)
                && self.nodes.get(&parent_id).is_some_and(|n| n.open_refs == 0)
                && sp < MAX_CAP_NODES
            {
                self.dead_scratch[sp] = parent_id;
                sp += 1;
            }
        }
    }

    fn create_root(&mut self, rights: CapRights) -> Result<CapTokenId, CapError> {
        if self.nodes.len() >= MAX_CAP_NODES {
            self.prune_dead_bounded();
        }
        if self.nodes.len() >= MAX_CAP_NODES {
            return Err(CapError::QuotaExceeded);
        }
        let id = self.alloc_id();
        self.nodes.insert(
            id,
            CapNode {
                parent: None,
                children: Vec::new(),
                rights,
                depth: 0,
                revoked: false,
                open_refs: 1,
            },
        );
        Ok(id)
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
        let (parent_rights, parent_depth, parent_revoked) = match self.nodes.get(&parent_id) {
            Some(n) => (n.rights, n.depth, n.revoked),
            None => return Err(CapError::BadFd),
        };
        if parent_revoked {
            return Err(CapError::Revoked);
        }
        if !parent_rights.contains(CapRights::DERIVE) {
            return Err(CapError::Denied);
        }
        if parent_depth >= MAX_CAP_DEPTH {
            return Err(CapError::MaxDepth);
        }
        if self.nodes.len() >= MAX_CAP_NODES {
            self.prune_dead_bounded();
        }
        if self.nodes.len() >= MAX_CAP_NODES {
            return Err(CapError::QuotaExceeded);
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
                depth: parent_depth + 1,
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

        // 零堆/零大栈有界迭代 DFS（复用 `.bss` `dfs_scratch`，上限 MAX_CAP_NODES）
        let mut sp = 0usize;
        self.dfs_scratch[sp] = root_id;
        sp += 1;

        let mut count = 0usize;
        let mut steps = 0usize;
        while sp > 0 && steps < MAX_CAP_NODES {
            sp -= 1;
            steps += 1;
            let cur = self.dfs_scratch[sp];
            if let Some(node) = self.nodes.get_mut(&cur) {
                if !node.revoked {
                    node.revoked = true;
                    count += 1;
                }
                for &ch in &node.children {
                    if sp < MAX_CAP_NODES {
                        self.dfs_scratch[sp] = ch;
                        sp += 1;
                    }
                }
            }
        }
        self.prune_dead_bounded();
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

    /// 递减引用并执行有界自底向上剪枝/路径压缩（上限 `MAX_CAP_DEPTH + 2`），
    /// 立即回收 `open_refs == 0` 的叶节点与死亡中间节点（保留祖先级联吊销关系）。
    fn release(&mut self, id: CapTokenId) {
        if let Some(node) = self.nodes.get_mut(&id) {
            node.open_refs = node.open_refs.saturating_sub(1);
        } else {
            return;
        }
        let mut cur = Some(id);
        let max_hops = (MAX_CAP_DEPTH as usize) + 2;
        for _ in 0..max_hops {
            let Some(nid) = cur else {
                break;
            };
            if !self.nodes.get(&nid).is_some_and(|n| n.open_refs == 0) {
                break;
            }
            cur = self.remove_or_compress_dead_node(nid);
        }
    }
}

static CAP_TREE: IrqSpinLock<CapTree> = IrqSpinLock::new(CapTree::new());

/// 创建根能力令牌（超过全局节点配额时返回 `Err(CapError::QuotaExceeded)`）。
pub fn create_root_token(rights: CapRights) -> Result<CapTokenId, CapError> {
    CAP_TREE.lock().create_root(rights)
}

/// 返回全局能力派生树当前活跃节点总数（供诊断与配额自检使用）。
#[allow(dead_code)]
pub fn active_node_count() -> usize {
    CAP_TREE.lock().nodes.len()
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
    let res = CAP_TREE.lock().revoke_cascade(id);
    if res.is_ok() && crate::sync::spinlock::irq_disable_depth() == 0 {
        crate::net::notify_rx_irq();
        crate::net::wake_rx_waiters();
    }
    res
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

/// 稳定打开文件描述（绑定打开时的文件系统挂载实例、相对路径、Inode 身份与每句柄专属 `/proc` 动态快照，由可休眠 `TaskMutex` 串行化游标偏移）。
pub struct OpenFileInner {
    pub fs: Arc<dyn Filesystem>,
    #[allow(dead_code)]
    pub mountpoint: String,
    pub rel_path: String,
    pub ino: u64,
    #[allow(dead_code)]
    pub file_type: FileType,
    pub offset: u64,
    #[allow(dead_code)]
    pub open_flags: u32,
    pub proc_snapshot: Option<String>,
    /// 目录读取游标（供 Linux `getdents64` 分页枚举使用）。
    #[allow(dead_code)]
    pub dir_cursor: usize,
    /// 可选会话虚拟路径（如 `"/workspace/sub"` 或 `"/inputs"`，供 `fchdir` / `openat(dirfd, ...)` 保持隔离视图一致）。
    #[allow(dead_code)]
    pub virtual_path: Option<String>,
}

/// 跨 `fork()` 安全共享的稳定打开文件描述句柄。
pub type OpenFile = Arc<TaskMutex<OpenFileInner>>;

/// 跨 `fork()` / `SYS_CAP_DERIVE` 安全共享的 TCP 套接字句柄（最后引用释放时确定性发 FIN 并归还槽位）。
pub struct TcpSocketFd {
    pub handle: TcpHandle,
    /// 串行化共享套接字跨 `fork()` 并发 `sys_read`（`peek_recv` -> `copy_to_user` -> `consume_recv`），
    /// 仅在 `IF=1` 下通过 `sched::yield_now()` 礼让自旋，绝不在 `copy_to_user` 期间持有 `IrqSpinLock`。
    read_busy: AtomicBool,
}

/// 共享 TCP 套接字读路径 RAII 独占守卫（析构时自动释放 `read_busy`）。
pub struct TcpReadGuard<'a> {
    flag: &'a AtomicBool,
}

impl Drop for TcpReadGuard<'_> {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Release);
    }
}

impl TcpSocketFd {
    pub const fn new(handle: TcpHandle) -> Self {
        Self {
            handle,
            read_busy: AtomicBool::new(false),
        }
    }

    /// 获取共享套接字读路径独占守卫（在 `IF=1` 协同抢占上下文中竞争让出，绝不阻塞中断）。
    pub fn lock_read(&self) -> TcpReadGuard<'_> {
        while self
            .read_busy
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            crate::sched::yield_now();
        }
        TcpReadGuard {
            flag: &self.read_busy,
        }
    }
}

impl Drop for TcpSocketFd {
    fn drop(&mut self) {
        tcp::close(self.handle);
    }
}

/// 安全无副作用伪字符设备类别（`/dev/null`, `/dev/zero`, `/dev/urandom`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PseudoDevKind {
    Null,
    Zero,
    Urandom,
}

/// 文件描述符底层指向目标。
#[derive(Clone)]
pub enum FdTarget {
    ConsoleStdin,
    ConsoleStdout,
    ConsoleStderr,
    VfsFile(OpenFile),
    TcpSocket(Arc<TcpSocketFd>),
    Pipe(crate::user::ipc::PipeEnd),
    IpcChannel(crate::user::ipc::IpcChannelEnd),
    EventPoll(Arc<crate::user::epoll::EventPoll>),
    PseudoDev(PseudoDevKind),
    BrokerChannel(#[allow(dead_code)] Arc<crate::drivers::com2::BrokerChannelHandle>),
}

/// 单个带能力令牌的进程文件描述符槽位。
pub struct CapFdEntry {
    pub token_id: CapTokenId,
    pub target: FdTarget,
    pub cloexec: bool,
}

enum CapSlot {
    Empty,
    Reserved,
    Occupied(CapFdEntry),
}

/// 每进程 Capsicum 能力文件描述符表（堆分配 `MAX_FDS` 槽位，支持先占位后提交以消除 `EMFILE` 副作用）。
pub struct CapTable {
    entries: Box<[CapSlot]>,
}

fn alloc_empty_cap_slots() -> Result<Box<[CapSlot]>, CapError> {
    let mut v = Vec::new();
    v.try_reserve_exact(MAX_FDS)
        .map_err(|_| CapError::QuotaExceeded)?;
    for _ in 0..MAX_FDS {
        v.push(CapSlot::Empty);
    }
    Ok(v.into_boxed_slice())
}

impl CapTable {
    /// 创建带标准输入/输出/错误（fd 0/1/2）的新能力 FD 表。
    pub fn new_with_stdio() -> Result<Self, CapError> {
        let mut entries = alloc_empty_cap_slots()?;
        let t0 = create_root_token(CapRights::READ | CapRights::STAT | CapRights::DERIVE)?;
        let t1 = match create_root_token(CapRights::WRITE | CapRights::STAT | CapRights::DERIVE) {
            Ok(id) => id,
            Err(e) => {
                release_token(t0);
                return Err(e);
            }
        };
        let t2 = match create_root_token(CapRights::WRITE | CapRights::STAT | CapRights::DERIVE) {
            Ok(id) => id,
            Err(e) => {
                release_token(t1);
                release_token(t0);
                return Err(e);
            }
        };
        entries[0] = CapSlot::Occupied(CapFdEntry {
            token_id: t0,
            target: FdTarget::ConsoleStdin,
            cloexec: false,
        });
        entries[1] = CapSlot::Occupied(CapFdEntry {
            token_id: t1,
            target: FdTarget::ConsoleStdout,
            cloexec: false,
        });
        entries[2] = CapSlot::Occupied(CapFdEntry {
            token_id: t2,
            target: FdTarget::ConsoleStderr,
            cloexec: false,
        });
        Ok(Self { entries })
    }

    #[cfg(feature = "qemu-test")]
    pub fn try_new_empty_for_test() -> Option<Self> {
        alloc_empty_cap_slots().ok().map(|entries| Self { entries })
    }

    /// 为 `fork()` 克隆整个能力 FD 表：共享同一 `CapTokenId`（递增 `open_refs`）与同一 `OpenFile` 描述，
    /// 使父进程吊销可实时级联至子进程且共享偏移经 `TaskMutex` 串行化安全推进。
    pub fn clone_for_fork(&self) -> Result<Self, CapError> {
        let mut entries = alloc_empty_cap_slots()?;
        for (i, slot) in self.entries.iter().enumerate() {
            if let CapSlot::Occupied(entry) = slot {
                // 特权宿主机 COM2 通道句柄绝不跨 fork 继承给任何子进程/沙箱
                if matches!(entry.target, FdTarget::BrokerChannel(_)) {
                    continue;
                }
                clone_token_ref(entry.token_id);
                entries[i] = CapSlot::Occupied(CapFdEntry {
                    token_id: entry.token_id,
                    target: entry.target.clone(),
                    cloexec: entry.cloexec,
                });
            }
        }
        Ok(Self { entries })
    }

    /// 摘除所有标记了 `cloexec` 的槽位（供 `execve`/`fexecve` 成功后在锁外安全析构），同时释放对应令牌引用。
    pub fn take_cloexec_fds(&mut self) -> Vec<CapFdEntry> {
        let mut removed = Vec::new();
        for slot in self.entries.iter_mut() {
            let is_cloexec = matches!(
                slot,
                CapSlot::Occupied(e) if e.cloexec || matches!(e.target, FdTarget::BrokerChannel(_))
            );
            if is_cloexec {
                let old = core::mem::replace(slot, CapSlot::Empty);
                if let CapSlot::Occupied(entry) = old {
                    release_token(entry.token_id);
                    removed.push(entry);
                }
            }
        }
        removed
    }

    /// 剥离并关闭当前进程 FD 表中所有 `FdTarget::TcpSocket` 槽位（供 `DOMAIN_OP_ENTER` 强制零网络执行），
    /// 返回被摘除的条目向量，由调用方在释放 `cap_table` 锁后安全析构以严格遵守锁序。
    pub fn strip_tcp_sockets(&mut self) -> Vec<CapFdEntry> {
        let mut removed = Vec::new();
        for slot in self.entries.iter_mut() {
            let is_privileged = matches!(
                slot,
                CapSlot::Occupied(CapFdEntry {
                    target: FdTarget::TcpSocket(_) | FdTarget::BrokerChannel(_),
                    ..
                })
            );
            if is_privileged {
                let old = core::mem::replace(slot, CapSlot::Empty);
                if let CapSlot::Occupied(entry) = old {
                    release_token(entry.token_id);
                    removed.push(entry);
                }
            }
        }
        removed
    }

    /// 预留最低可用 FD 槽位（用于 `SYS_OPEN` / `SYS_CAP_DERIVE` 在任何文件系统或树变更前消除 `EMFILE` 副作用）。
    pub fn reserve_fd(&mut self) -> Result<usize, CapError> {
        self.reserve_fd_from(0)
    }

    /// 预留 `>= min_fd` 的最低可用 FD 槽位。
    pub fn reserve_fd_from(&mut self, min_fd: usize) -> Result<usize, CapError> {
        if min_fd >= self.entries.len() {
            return Err(CapError::TableFull);
        }
        for (fd, slot) in self.entries.iter_mut().enumerate().skip(min_fd) {
            if matches!(slot, CapSlot::Empty) {
                *slot = CapSlot::Reserved;
                return Ok(fd);
            }
        }
        Err(CapError::TableFull)
    }

    /// 将已预留的 FD 槽位提交为正式打开的能力描述符（默认 `cloexec = false`）。
    pub fn commit_reserved_fd(&mut self, fd: usize, token_id: CapTokenId, target: FdTarget) {
        self.commit_reserved_fd_ex(fd, token_id, target, false);
    }

    /// 将已预留的 FD 槽位提交为正式打开的能力描述符（可显式指定 `cloexec`）。
    pub fn commit_reserved_fd_ex(
        &mut self,
        fd: usize,
        token_id: CapTokenId,
        target: FdTarget,
        cloexec: bool,
    ) {
        if let Some(slot) = self.entries.get_mut(fd) {
            debug_assert!(matches!(slot, CapSlot::Reserved));
            let effective_cloexec = cloexec || matches!(target, FdTarget::BrokerChannel(_));
            *slot = CapSlot::Occupied(CapFdEntry {
                token_id,
                target,
                cloexec: effective_cloexec,
            });
        }
    }

    /// 取消先前预留的 FD 槽位（当打开或派生中途失败时无副作用回滚）。
    pub fn cancel_reserved_fd(&mut self, fd: usize) {
        if let Some(slot) = self.entries.get_mut(fd)
            && matches!(slot, CapSlot::Reserved)
        {
            *slot = CapSlot::Empty;
        }
    }

    #[inline]
    pub fn get(&self, fd: usize) -> Option<&CapFdEntry> {
        match self.entries.get(fd) {
            Some(CapSlot::Occupied(e)) => Some(e),
            _ => None,
        }
    }

    #[allow(dead_code)]
    pub fn get_cloexec(&self, fd: usize) -> Result<bool, CapError> {
        match self.entries.get(fd) {
            Some(CapSlot::Occupied(e)) => Ok(e.cloexec),
            _ => Err(CapError::BadFd),
        }
    }

    #[allow(dead_code)]
    pub fn set_cloexec(&mut self, fd: usize, cloexec: bool) -> Result<(), CapError> {
        match self.entries.get_mut(fd) {
            Some(CapSlot::Occupied(e)) => {
                e.cloexec = cloexec || matches!(e.target, FdTarget::BrokerChannel(_));
                Ok(())
            }
            _ => Err(CapError::BadFd),
        }
    }

    /// 将 `old_fd` 复制到 `>= min_fd` 的最低空闲槽位，并设置目标槽位的 `cloexec`。
    #[allow(dead_code)]
    pub fn dup_from(
        &mut self,
        old_fd: usize,
        min_fd: usize,
        cloexec: bool,
    ) -> Result<usize, CapError> {
        if old_fd >= self.entries.len() {
            return Err(CapError::BadFd);
        }
        let (token_id, target) = match &self.entries[old_fd] {
            CapSlot::Occupied(e) => (e.token_id, e.target.clone()),
            _ => return Err(CapError::BadFd),
        };
        let effective_cloexec = cloexec || matches!(target, FdTarget::BrokerChannel(_));
        let new_fd = self.reserve_fd_from(min_fd)?;
        clone_token_ref(token_id);
        self.commit_reserved_fd_ex(new_fd, token_id, target, effective_cloexec);
        Ok(new_fd)
    }

    /// 将 `old_fd` 精确复制到 `new_fd`（保留完全相同的 `CapTokenId` 与单调衰减权限，绝不提权）：
    /// - 若 `old_fd == new_fd`，核验 `old_fd` 合法后返回 `Ok(None)`；
    /// - 若 `new_fd` 原先已被占用，释放原令牌引用并返回旧 [`CapFdEntry`] 供调用方在**释放锁后**析构。
    pub fn dup2(
        &mut self,
        old_fd: usize,
        new_fd: usize,
    ) -> Result<Option<CapFdEntry>, CapError> {
        self.dup2_with_cloexec(old_fd, new_fd, false)
    }

    /// 带 `cloexec` 控制的 `dup2`/`dup3`。
    pub fn dup2_with_cloexec(
        &mut self,
        old_fd: usize,
        new_fd: usize,
        cloexec: bool,
    ) -> Result<Option<CapFdEntry>, CapError> {
        if old_fd >= self.entries.len() || new_fd >= self.entries.len() {
            return Err(CapError::BadFd);
        }
        let (token_id, target) = match &self.entries[old_fd] {
            CapSlot::Occupied(e) => (e.token_id, e.target.clone()),
            _ => return Err(CapError::BadFd),
        };
        if old_fd == new_fd {
            return Ok(None);
        }
        if matches!(self.entries[new_fd], CapSlot::Reserved) {
            return Err(CapError::BadFd);
        }
        let effective_cloexec = cloexec || matches!(target, FdTarget::BrokerChannel(_));
        clone_token_ref(token_id);
        let prev = core::mem::replace(
            &mut self.entries[new_fd],
            CapSlot::Occupied(CapFdEntry {
                token_id,
                target,
                cloexec: effective_cloexec,
            }),
        );
        match prev {
            CapSlot::Occupied(old_entry) => {
                release_token(old_entry.token_id);
                Ok(Some(old_entry))
            }
            _ => Ok(None),
        }
    }

    /// 关闭指定 FD、释放能力令牌引用并返回被移除的 [`CapFdEntry`]（由调用方在释放锁恢复 `IF=1` 后析构，杜绝锁内 `TcpSocketFd::drop` 死锁）。
    pub fn close(&mut self, fd: usize) -> Result<CapFdEntry, CapError> {
        let Some(slot) = self.entries.get_mut(fd) else {
            return Err(CapError::BadFd);
        };
        let prev = core::mem::replace(slot, CapSlot::Empty);
        match prev {
            CapSlot::Occupied(entry) => {
                release_token(entry.token_id);
                Ok(entry)
            }
            CapSlot::Reserved => {
                // 还原并发预留槽位并拒绝关闭未就绪 FD
                *slot = CapSlot::Reserved;
                Err(CapError::BadFd)
            }
            CapSlot::Empty => Err(CapError::BadFd),
        }
    }
}

impl Drop for CapTable {
    fn drop(&mut self) {
        for slot in self.entries.iter_mut() {
            if let CapSlot::Occupied(entry) = core::mem::replace(slot, CapSlot::Empty) {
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
    CapModeEnter,
    CapModeDenied,
    UserFault,
    SysretBlocked,
    SecretDenied,
    MemQuotaDenied,
    RoleEscalationDenied,
    ConflictDenied,
    NetDenied,
}

impl AuditEventKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::CapDerive => "CAP_DERIVE",
            Self::CapRevoke => "CAP_REVOKE",
            Self::CapDenied => "CAP_DENIED",
            Self::CapRevokedDenied => "CAP_REVOKED",
            Self::CapModeEnter => "CAP_ENTER",
            Self::CapModeDenied => "CAPMODE_DENY",
            Self::UserFault => "USER_FAULT",
            Self::SysretBlocked => "SYSRET_BLK",
            Self::SecretDenied => "SECRET_DENY",
            Self::MemQuotaDenied => "MEM_QUOTA",
            Self::RoleEscalationDenied => "ROLE_DENY",
            Self::ConflictDenied => "WT_CONFLICT",
            Self::NetDenied => "NET_DENY",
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
    pub cap_mode_enters: u64,
    pub cap_mode_denials: u64,
    pub user_faults: u64,
    pub sysret_blocked: u64,
    pub secret_denials: u64,
    pub quota_denials: u64,
    pub role_denials: u64,
    pub conflict_denials: u64,
    pub net_denials: u64,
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
                cap_mode_enters: 0,
                cap_mode_denials: 0,
                user_faults: 0,
                sysret_blocked: 0,
                secret_denials: 0,
                quota_denials: 0,
                role_denials: 0,
                conflict_denials: 0,
                net_denials: 0,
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
            AuditEventKind::CapModeEnter => self.stats.cap_mode_enters += 1,
            AuditEventKind::CapModeDenied => self.stats.cap_mode_denials += 1,
            AuditEventKind::UserFault => self.stats.user_faults += 1,
            AuditEventKind::SysretBlocked => self.stats.sysret_blocked += 1,
            AuditEventKind::SecretDenied => self.stats.secret_denials += 1,
            AuditEventKind::MemQuotaDenied => self.stats.quota_denials += 1,
            AuditEventKind::RoleEscalationDenied => self.stats.role_denials += 1,
            AuditEventKind::ConflictDenied => self.stats.conflict_denials += 1,
            AuditEventKind::NetDenied => self.stats.net_denials += 1,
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
    if matches!(
        kind,
        AuditEventKind::CapDenied
            | AuditEventKind::CapRevokedDenied
            | AuditEventKind::CapModeDenied
            | AuditEventKind::SecretDenied
            | AuditEventKind::NetDenied
            | AuditEventKind::RoleEscalationDenied
    ) {
        crate::agent::domain::note_sec_deny_for_pid(pid);
    }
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

/// 非阻塞记录 Ring 3 沙箱触及硬内存配额墙事件（供 `#PF` 与内存配额拦截路径调用，绝不自旋死锁）。
pub fn try_record_quota_fault(pid: Tid, fault_va: u64, fault_rip: u64, detail: &'static str) {
    if let Some(mut ring) = AUDIT_RING.try_lock() {
        ring.push(CapAuditEvent {
            seq: 0,
            tick: 0,
            pid,
            kind: AuditEventKind::MemQuotaDenied,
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
