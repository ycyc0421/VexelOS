//! VexelOS M3b Ring 3 用户态进程管理总控模块。
//!
//! 整合：
//! - [`cap`]：FreeBSD Capsicum 风格能力文件描述符表、单调衰减派生、级联吊销与安全审计环形缓冲；
//! - [`uaccess`]：安全跨特权级拷贝（`copy_from_user`/`copy_to_user`/`copy_user_str`）；
//! - [`elf`]：严格 `W^X` 与溢出检查的静态 ELF64 加载器；
//! - [`syscall`]：23 个精炼 Ring 3 系统调用（含 Capsicum 能力、CoW `fork()`、AI-Native Checkout、沙箱配额/QoS 与 `CAP_NET` 隔离网络）；
//! - 进程生命周期：`exec_elf_from_vfs`、`waitpid_for_parent`、`run_elf_and_wait`、`terminate_current_user_task`。

pub mod cap;
pub mod elf;
pub mod epoll;
pub mod ipc;
pub(crate) mod linux;
pub mod syscall;
pub mod uaccess;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, AtomicU32, AtomicU64, Ordering};

/// 用户态进程 ABI 人格（按 ELF `PT_NOTE` `"VexelOS\0"` 自动识别，跨 `fork()` 继承，跨 `execve()`/`fexecve()` 随新镜像切换）。
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AbiPersonality {
    /// 原生 VexelOS ABI（带 `.note.vexelos` `PT_NOTE`）：38 个原生系统调用、16 KiB 栈、硬禁 Ring 3 FP/SSE。
    VexelNative = 0,
    /// Linux x86_64 静态 ABI（无 `.note.vexelos` `PT_NOTE`，如静态 musl / BusyBox）：Linux syscall 分发、256 KiB 按需栈、per-task TLS/SSE2。
    Linux = 1,
}

impl AbiPersonality {
    #[inline]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Linux,
            _ => Self::VexelNative,
        }
    }
}

use crate::agent::branch::BranchContext;
use crate::arch::syscall::UserEntryFrame;
use crate::fs::vfs;
use crate::mm::address_space::{AddressSpace, SandboxMemAccount};
use crate::mm::vmm::VmmError;
use crate::sched;
use crate::sched::task::{Tid, WaitReason};
use crate::sync::IrqSpinLock;
use crate::user::cap::CapTable;
use crate::user::syscall::{ECHILD, EINTR, EINVAL};

/// 静态定长退出状态槽位数（对齐 `MAX_TASKS = 256`，零堆分配记录退出状态且绝不驱逐活跃父进程的僵尸记录）。
const EXIT_TABLE_CAP: usize = sched::MAX_TASKS;
/// 单进程允许同时持有的最大活跃与未回收子进程上限（防单进程无限 `fork()` 耗尽全局 `EXIT_TABLE` 或撑爆 `children` 堆向量）。
pub const MAX_CHILDREN_PER_PROC: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExitSlotState {
    Empty,
    Reserved,
    Exited,
}

#[derive(Clone, Copy)]
struct ExitRecord {
    state: ExitSlotState,
    pid: Tid,
    parent_pid: Tid,
    exit_code: i32,
}

impl ExitRecord {
    const fn empty() -> Self {
        Self {
            state: ExitSlotState::Empty,
            pid: 0,
            parent_pid: 0,
            exit_code: 0,
        }
    }
}

struct ExitTable {
    slots: [ExitRecord; EXIT_TABLE_CAP],
}

impl ExitTable {
    const fn new() -> Self {
        Self {
            slots: [ExitRecord::empty(); EXIT_TABLE_CAP],
        }
    }

    fn reserve(&mut self, parent_pid: Tid, require_headroom: bool) -> Option<usize> {
        if require_headroom && self.free_slots() <= 4 {
            return None;
        }
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if slot.state == ExitSlotState::Empty {
                *slot = ExitRecord {
                    state: ExitSlotState::Reserved,
                    pid: 0,
                    parent_pid,
                    exit_code: 0,
                };
                return Some(idx);
            }
        }
        None
    }

    fn bind_reserved(&mut self, slot_idx: usize, pid: Tid, parent_pid: Tid) {
        if let Some(slot) = self.slots.get_mut(slot_idx)
            && slot.state == ExitSlotState::Reserved
            && slot.pid == 0
        {
            slot.pid = pid;
            slot.parent_pid = parent_pid;
        }
    }

    fn cancel_reserved(&mut self, slot_idx: usize) {
        if let Some(slot) = self.slots.get_mut(slot_idx)
            && slot.state == ExitSlotState::Reserved
            && slot.pid == 0
        {
            *slot = ExitRecord::empty();
        }
    }

    fn release_orphaned_slot(&mut self, pid: Tid) {
        if pid == 0 {
            return;
        }
        for slot in &mut self.slots {
            if slot.state != ExitSlotState::Empty && slot.pid == pid {
                *slot = ExitRecord::empty();
            }
        }
    }

    fn record(&mut self, pid: Tid, parent_pid: Tid, exit_code: i32) {
        // 孤儿进程（parent_pid == 0）自动立即回收，并释放其既有预留槽位
        if parent_pid == 0 {
            self.release_orphaned_slot(pid);
            return;
        }
        // 第一趟优先就地将 `Reserved`（或同 PID 既有槽位）转为 `Exited`，保证预留子进程退出码绝不丢失
        for slot in &mut self.slots {
            if slot.state != ExitSlotState::Empty && slot.pid == pid {
                *slot = ExitRecord {
                    state: ExitSlotState::Exited,
                    pid,
                    parent_pid,
                    exit_code,
                };
                return;
            }
        }
        // 第二趟兜底寻找首个空闲槽位
        for slot in &mut self.slots {
            if slot.state == ExitSlotState::Empty {
                *slot = ExitRecord {
                    state: ExitSlotState::Exited,
                    pid,
                    parent_pid,
                    exit_code,
                };
                return;
            }
        }
    }

    fn free_slots(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| s.state == ExitSlotState::Empty)
            .count()
    }

    #[cfg(feature = "qemu-test")]
    fn counts(&self) -> (usize, usize) {
        let mut reserved = 0usize;
        let mut exited = 0usize;
        for s in &self.slots {
            match s.state {
                ExitSlotState::Empty => {}
                ExitSlotState::Reserved => reserved += 1,
                ExitSlotState::Exited => exited += 1,
            }
        }
        (reserved, exited)
    }

    /// 严格按 `parent_pid` 校验直系父子归属并只读查看已退出（`Exited`）僵尸记录（绝不匹配 `Reserved` 槽位）。
    fn peek(&self, parent_pid: Tid, exact_child: Option<Tid>) -> Option<(Tid, i32)> {
        for slot in &self.slots {
            if slot.state != ExitSlotState::Exited || slot.parent_pid != parent_pid {
                continue;
            }
            if let Some(target) = exact_child {
                if slot.pid == target {
                    return Some((slot.pid, slot.exit_code));
                }
            } else {
                return Some((slot.pid, slot.exit_code));
            }
        }
        None
    }

    /// 消费并移除指定父进程拥有的 `Exited` 僵尸记录（清空为 `Empty`）。
    fn consume(&mut self, parent_pid: Tid, child_pid: Tid) -> bool {
        for slot in &mut self.slots {
            if slot.state == ExitSlotState::Exited
                && slot.parent_pid == parent_pid
                && slot.pid == child_pid
            {
                *slot = ExitRecord::empty();
                return true;
            }
        }
        false
    }

    /// 当父进程退出时，清理其名下所有尚未被 `waitpid` 回收的 `Exited` 僵尸记录，
    /// 并同步释放已孤儿化直系子进程的 `Reserved` 槽位（孤儿退出时不再留僵尸，彻底杜绝槽位泄漏）。
    fn reap_children_of(&mut self, dying_parent_pid: Tid) {
        if dying_parent_pid == 0 {
            return;
        }
        for slot in &mut self.slots {
            if slot.state != ExitSlotState::Empty && slot.parent_pid == dying_parent_pid {
                *slot = ExitRecord::empty();
            }
        }
    }
}

static EXIT_TABLE: IrqSpinLock<ExitTable> = IrqSpinLock::new(ExitTable::new());

/// `EXIT_TABLE` 原子预留守卫：在 `fork()` / `exec()` 派生子进程前锁定一个 `Reserved` 槽位，
/// 若中途任何步骤失败则由 `Drop` 自动归还为 `Empty`；成功分配 `child_tid` 后在子进程入队调度前
/// 通过 [`ExitSlotReservation::bind_and_commit`] 绑定真实 `pid`。
pub struct ExitSlotReservation {
    slot_idx: usize,
    committed: bool,
}

impl ExitSlotReservation {
    /// 将预留槽位绑定到子进程真实 `child_tid` 并提交（须在子进程入队调度前调用）。
    pub fn bind_and_commit(mut self, child_tid: Tid, parent_pid: Tid) {
        EXIT_TABLE
            .lock()
            .bind_reserved(self.slot_idx, child_tid, parent_pid);
        self.committed = true;
    }
}

impl Drop for ExitSlotReservation {
    fn drop(&mut self) {
        if !self.committed {
            EXIT_TABLE.lock().cancel_reserved(self.slot_idx);
        }
    }
}

/// 在 `EXIT_TABLE` 中原子预留一个 `Reserved` 槽位（`require_headroom == true` 时保留 4 个内核余量槽位）。
pub fn reserve_exit_slot(parent_pid: Tid, require_headroom: bool) -> Option<ExitSlotReservation> {
    let slot_idx = EXIT_TABLE.lock().reserve(parent_pid, require_headroom)?;
    Some(ExitSlotReservation {
        slot_idx,
        committed: false,
    })
}

#[cfg(feature = "qemu-test")]
pub fn debug_exit_table_free_slots() -> usize {
    EXIT_TABLE.lock().free_slots()
}

#[cfg(feature = "qemu-test")]
pub fn debug_exit_table_counts() -> (usize, usize) {
    EXIT_TABLE.lock().counts()
}

#[cfg(feature = "qemu-test")]
pub fn debug_exit_table_peek(parent_pid: Tid, exact_child: Option<Tid>) -> Option<(Tid, i32)> {
    EXIT_TABLE.lock().peek(parent_pid, exact_child)
}

#[cfg(feature = "qemu-test")]
pub fn debug_exit_table_record(pid: Tid, parent_pid: Tid, exit_code: i32) {
    EXIT_TABLE.lock().record(pid, parent_pid, exit_code);
}

#[cfg(feature = "qemu-test")]
pub fn debug_exit_table_consume(parent_pid: Tid, child_pid: Tid) -> bool {
    EXIT_TABLE.lock().consume(parent_pid, child_pid)
}

#[cfg(feature = "qemu-test")]
pub fn debug_exit_table_reap_children(parent_pid: Tid) {
    EXIT_TABLE.lock().reap_children_of(parent_pid);
}

#[cfg(feature = "qemu-test")]
pub fn debug_exit_table_release_orphaned(pid: Tid) {
    EXIT_TABLE.lock().release_orphaned_slot(pid);
}

struct ChildSlots {
    tids: Vec<Tid>,
    reserved: usize,
}

impl ChildSlots {
    fn new() -> Self {
        Self {
            tids: Vec::new(),
            reserved: 0,
        }
    }
}

/// 每进程私有任务 Prompt 最大长度（512 字节 UTF-8，退出或析构时确定性 `write_volatile` 清零，不跨进程共享且不被 `fork()` 继承）。
pub const MAX_AGENT_PROMPT_LEN: usize = 512;

struct ProcessPrompt {
    len: usize,
    data: [u8; MAX_AGENT_PROMPT_LEN],
}

impl ProcessPrompt {
    const fn empty() -> Self {
        Self {
            len: 0,
            data: [0; MAX_AGENT_PROMPT_LEN],
        }
    }

    fn set_str(&mut self, prompt: &str) -> bool {
        self.scrub();
        let bytes = prompt.as_bytes();
        let truncated = bytes.len() > MAX_AGENT_PROMPT_LEN;
        let mut cut = bytes.len().min(MAX_AGENT_PROMPT_LEN);
        // 确保截断不劈裂 UTF-8 多字节字符边界
        while cut > 0 && !prompt.is_char_boundary(cut) {
            cut -= 1;
        }
        self.data[..cut].copy_from_slice(&bytes[..cut]);
        self.len = cut;
        truncated
    }

    fn scrub(&mut self) {
        for b in &mut self.data {
            unsafe {
                core::ptr::write_volatile(b as *mut u8, 0);
            }
        }
        unsafe {
            core::ptr::write_volatile(&mut self.len as *mut usize, 0);
        }
    }
}

impl Drop for ProcessPrompt {
    fn drop(&mut self) {
        self.scrub();
    }
}

/// `UserProcess` 末尾成员析构守卫：利用 Rust RFC 1857 结构体字段按声明顺序析构保证，
/// 确保 `address_space`（解绑全部 `ext4` `mmap_active_inodes` 并退还 `ToolCall`/`Session` 页帧）
/// 与 `cap_table`（关闭全部管道写端/FD/能力令牌）100% 析构完毕后，才通知 `AgentDomain` 移除 `reaping_pids`。
struct DomainProcDropGuard {
    pid: AtomicU32,
    domain_id: AtomicU64,
}

impl DomainProcDropGuard {
    const fn new(domain_id: u64) -> Self {
        Self {
            pid: AtomicU32::new(0),
            domain_id: AtomicU64::new(domain_id),
        }
    }
}

impl Drop for DomainProcDropGuard {
    fn drop(&mut self) {
        let pid = self.pid.load(Ordering::Acquire);
        let domain_id = self.domain_id.load(Ordering::Acquire);
        if pid != 0 && domain_id != 0 {
            crate::agent::domain::on_user_proc_dropped(domain_id, pid);
        }
    }
}

/// Ring 3 用户进程控制块（绑定于 `Task::user_proc`）。
pub struct UserProcess {
    pid: AtomicU32,
    parent_pid: AtomicU32,
    /// 用户态 ABI 人格（`VexelNative = 0`, `Linux = 1`）。
    personality: AtomicU8,
    /// FreeBSD Capsicum 不可逆能力模式标志（一旦由 `SYS_CAP_ENTER` 置位则禁止退出，且 `fork()` 强制继承）。
    cap_mode: AtomicBool,
    /// 进程绑定的内核 Checkout 句柄（`0` 表示未绑定；`fork()` 继承，限制 `cap_mode` 子沙箱仅可访问自有 Checkout）。
    bound_wt_id: AtomicU64,
    /// 进程所属 `AgentDomain` 标识（`0` 表示未入域；入域后不可脱离，跨 `fork()`/`execve()` 强制继承）。
    domain_id: AtomicU64,
    /// 进程树级不可逃逸分支视图（跨 `fork()`/`execve()` 自动继承；启用后数据面标准 POSIX 透明路由至绑定分支）。
    branch_ctx: IrqSpinLock<Option<BranchContext>>,
    /// 当前工作目录（默认 `"/"`，进入带会话视图的域后默认为 `"/workspace"`；跨 `fork()`/`execve()` 继承）。
    cwd: IrqSpinLock<String>,
    /// 当前进程可执行映像路径（供 `/proc/self/exe` 与 `readlink` 查询，如 BusyBox 多 applet 识别）。
    exe_path: IrqSpinLock<String>,
    /// 不可忽略强制终止标记（由 `AgentDomain` 原子收割或 `First-Commit-Wins` 落败置位，在陷阱/系统调用出口安全离核）。
    killed: AtomicBool,
    kill_exit_code: AtomicI32,
    vfork_pending: AtomicBool,
    pub(crate) linux: linux::Process,
    /// M8a Capsicum 能力模式下唯一允许外连的 `(ipv4_be, port)` 白名单端点（`fork()` 强制继承，进入 `cap_mode` 后不可篡改）。
    allowed_net_endpoint: IrqSpinLock<Option<(u32, u16)>>,
    /// 每进程隔离的私有任务 Prompt（堆按需分配，不被 `fork()` 继承，退出或 `Drop` 时确定性清零）。
    prompt: IrqSpinLock<Option<Box<ProcessPrompt>>>,
    /// `fork()` 继承血缘祖先 PID 链（按创建顺序，用于校验 Checkout 属主血缘，防无关进程凭数字 `wt_id` 越权劫持）。
    lineage_pids: Vec<Tid>,
    /// 与 `AddressSpace` 共享的无锁统一沙箱内存配额账本（虚存按需/CoW 页 + Checkout Memory Tier 写缓冲页合一记账）。
    mem_account: IrqSpinLock<Arc<SandboxMemAccount>>,
    pub address_space: IrqSpinLock<AddressSpace>,
    pub cap_table: IrqSpinLock<CapTable>,
    children: IrqSpinLock<ChildSlots>,
    /// 必须始终保持为 `UserProcess` 最后一个字段，严禁在其后追加任何持有资源的字段。
    domain_drop_guard: DomainProcDropGuard,
}

impl UserProcess {
    pub fn new(parent_pid: Tid, address_space: AddressSpace, cap_table: CapTable) -> Self {
        Self::new_with_lineage(parent_pid, address_space, cap_table, false, 0, Vec::new())
    }

    pub fn new_with_lineage(
        parent_pid: Tid,
        address_space: AddressSpace,
        cap_table: CapTable,
        cap_mode: bool,
        bound_wt_id: u64,
        lineage_pids: Vec<Tid>,
    ) -> Self {
        Self::new_with_lineage_and_net(
            parent_pid,
            address_space,
            cap_table,
            cap_mode,
            bound_wt_id,
            None,
            lineage_pids,
        )
    }

    pub fn new_with_lineage_and_net(
        parent_pid: Tid,
        address_space: AddressSpace,
        cap_table: CapTable,
        cap_mode: bool,
        bound_wt_id: u64,
        allowed_net_endpoint: Option<(u32, u16)>,
        lineage_pids: Vec<Tid>,
    ) -> Self {
        Self::new_full(
            parent_pid,
            address_space,
            cap_table,
            cap_mode,
            bound_wt_id,
            0,
            None,
            allowed_net_endpoint,
            lineage_pids,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_full(
        parent_pid: Tid,
        address_space: AddressSpace,
        cap_table: CapTable,
        cap_mode: bool,
        bound_wt_id: u64,
        domain_id: u64,
        branch_ctx: Option<BranchContext>,
        allowed_net_endpoint: Option<(u32, u16)>,
        lineage_pids: Vec<Tid>,
    ) -> Self {
        let mem_account = address_space.mem_account();
        Self {
            pid: AtomicU32::new(0),
            parent_pid: AtomicU32::new(parent_pid),
            personality: AtomicU8::new(AbiPersonality::VexelNative as u8),
            cap_mode: AtomicBool::new(cap_mode),
            bound_wt_id: AtomicU64::new(bound_wt_id),
            domain_id: AtomicU64::new(domain_id),
            branch_ctx: IrqSpinLock::new(branch_ctx),
            cwd: IrqSpinLock::new(String::from("/")),
            exe_path: IrqSpinLock::new(String::new()),
            killed: AtomicBool::new(false),
            kill_exit_code: AtomicI32::new(-9),
            vfork_pending: AtomicBool::new(false),
            linux: linux::Process::new(),
            allowed_net_endpoint: IrqSpinLock::new(allowed_net_endpoint),
            prompt: IrqSpinLock::new(None),
            lineage_pids,
            mem_account: IrqSpinLock::new(mem_account),
            address_space: IrqSpinLock::new(address_space),
            cap_table: IrqSpinLock::new(cap_table),
            children: IrqSpinLock::new(ChildSlots::new()),
            domain_drop_guard: DomainProcDropGuard::new(domain_id),
        }
    }

    /// 仅限 `qemu-test`：在堆上就地构造 `Arc<UserProcess>`（可选映射 1 页匿名测试缓冲），零大结构体栈上中转。
    #[cfg(feature = "qemu-test")]
    #[inline(never)]
    pub fn new_arc_for_test(
        parent_pid: Tid,
        pid: Tid,
        lineage_pids: Vec<Tid>,
        map_scratch_page: bool,
    ) -> Option<(Arc<Self>, u64)> {
        use crate::user::cap::{CapRights, FdTarget};

        let mut address_space = AddressSpace::new_user().ok()?;
        let scratch_va = if map_scratch_page {
            address_space
                .alloc_anon_vma(
                    4096,
                    crate::mm::vma::VmaFlags::READ | crate::mm::vma::VmaFlags::WRITE,
                    "selftest.scratch",
                )
                .ok()?
        } else {
            0
        };
        let t0 = cap::create_root_token(CapRights::READ | CapRights::STAT | CapRights::DERIVE).ok()?;
        let t1 = match cap::create_root_token(CapRights::WRITE | CapRights::STAT | CapRights::DERIVE) {
            Ok(id) => id,
            Err(_) => {
                cap::release_token(t0);
                return None;
            }
        };
        let t2 = match cap::create_root_token(CapRights::WRITE | CapRights::STAT | CapRights::DERIVE) {
            Ok(id) => id,
            Err(_) => {
                cap::release_token(t1);
                cap::release_token(t0);
                return None;
            }
        };
        let mem_account = address_space.mem_account();
        let mut uninit = Arc::<Self>::new_uninit();
        let Some(uninit_ref) = Arc::get_mut(&mut uninit) else {
            cap::release_token(t2);
            cap::release_token(t1);
            cap::release_token(t0);
            return None;
        };
        let Some(cap_table_empty) = CapTable::try_new_empty_for_test() else {
            cap::release_token(t2);
            cap::release_token(t1);
            cap::release_token(t0);
            return None;
        };
        let ptr = uninit_ref.as_mut_ptr();
        let proc = unsafe {
            core::ptr::addr_of_mut!((*ptr).pid).write(AtomicU32::new(pid));
            core::ptr::addr_of_mut!((*ptr).parent_pid).write(AtomicU32::new(parent_pid));
            core::ptr::addr_of_mut!((*ptr).personality)
                .write(AtomicU8::new(AbiPersonality::VexelNative as u8));
            core::ptr::addr_of_mut!((*ptr).cap_mode).write(AtomicBool::new(false));
            core::ptr::addr_of_mut!((*ptr).bound_wt_id).write(AtomicU64::new(0));
            core::ptr::addr_of_mut!((*ptr).domain_id).write(AtomicU64::new(0));
            core::ptr::addr_of_mut!((*ptr).branch_ctx).write(IrqSpinLock::new(None));
            core::ptr::addr_of_mut!((*ptr).cwd).write(IrqSpinLock::new(String::from("/")));
            core::ptr::addr_of_mut!((*ptr).exe_path).write(IrqSpinLock::new(String::new()));
            core::ptr::addr_of_mut!((*ptr).killed).write(AtomicBool::new(false));
            core::ptr::addr_of_mut!((*ptr).kill_exit_code).write(AtomicI32::new(-9));
            core::ptr::addr_of_mut!((*ptr).linux).write(linux::Process::new());
            core::ptr::addr_of_mut!((*ptr).vfork_pending).write(AtomicBool::new(false));
            core::ptr::addr_of_mut!((*ptr).allowed_net_endpoint).write(IrqSpinLock::new(None));
            core::ptr::addr_of_mut!((*ptr).prompt).write(IrqSpinLock::new(None));
            core::ptr::addr_of_mut!((*ptr).lineage_pids).write(lineage_pids);
            core::ptr::addr_of_mut!((*ptr).mem_account).write(IrqSpinLock::new(mem_account));
            core::ptr::addr_of_mut!((*ptr).address_space).write(IrqSpinLock::new(address_space));
            core::ptr::addr_of_mut!((*ptr).cap_table).write(IrqSpinLock::new(cap_table_empty));
            core::ptr::addr_of_mut!((*ptr).children).write(IrqSpinLock::new(ChildSlots::new()));
            let guard = DomainProcDropGuard::new(0);
            guard.pid.store(pid, Ordering::Release);
            core::ptr::addr_of_mut!((*ptr).domain_drop_guard).write(guard);
            uninit.assume_init()
        };
        {
            let mut tbl = proc.cap_table.lock();
            if let Ok(fd0) = tbl.reserve_fd() {
                tbl.commit_reserved_fd(fd0, t0, FdTarget::ConsoleStdin);
            } else {
                cap::release_token(t0);
            }
            if let Ok(fd1) = tbl.reserve_fd() {
                tbl.commit_reserved_fd(fd1, t1, FdTarget::ConsoleStdout);
            } else {
                cap::release_token(t1);
            }
            if let Ok(fd2) = tbl.reserve_fd() {
                tbl.commit_reserved_fd(fd2, t2, FdTarget::ConsoleStderr);
            } else {
                cap::release_token(t2);
            }
        }
        Some((proc, scratch_va))
    }

    /// 读取当前进程绑定的统一沙箱内存配额账本句柄。
    #[inline]
    pub fn mem_account(&self) -> Arc<SandboxMemAccount> {
        Arc::clone(&self.mem_account.lock())
    }

    /// 在 `ToolCall` 子域入域时同步切换 `AddressSpace` 与 `UserProcess` 的内存配额账本（严守 `address_space -> mem_account` 锁序）。
    pub fn adopt_mem_account(&self, new_account: Arc<SandboxMemAccount>) -> Result<(), VmmError> {
        SandboxMemAccount::drain_deferred_vm_refunds();
        let mut as_guard = self.address_space.lock();
        as_guard.adopt_mem_account(Arc::clone(&new_account))?;
        *self.mem_account.lock() = new_account;
        Ok(())
    }

    #[inline]
    pub fn domain_id(&self) -> u64 {
        self.domain_id.load(Ordering::SeqCst)
    }

    #[inline]
    pub fn set_domain_id_once(&self, id: u64) -> bool {
        let ok = self
            .domain_id
            .compare_exchange(0, id, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok();
        if ok {
            self.domain_drop_guard.domain_id.store(id, Ordering::Release);
            self.linux.session_start.store(crate::arch::pit::ticks(), Ordering::Release);
        }
        ok
    }

    #[inline]
    pub fn branch_ctx(&self) -> Option<BranchContext> {
        self.branch_ctx.lock().clone()
    }

    #[inline]
    pub fn has_branch_ctx(&self) -> bool {
        self.branch_ctx.lock().is_some()
    }

    /// 不可逆绑定进程树级分支视图（一旦绑定禁止解绑或切换，且严禁覆写已绑定的不同 `bound_wt_id`）。
    pub fn bind_branch_ctx_once(&self, ctx: BranchContext) -> bool {
        let mut g = self.branch_ctx.lock();
        if g.is_some() {
            return false;
        }
        let cur_wt = self.bound_wt_id.load(Ordering::Acquire);
        if cur_wt != 0 && cur_wt != ctx.branch_id {
            return false;
        }
        self.bound_wt_id.store(ctx.branch_id, Ordering::Release);
        *g = Some(ctx);
        true
    }

    /// 标记本进程已被内核强制终止（返回 `true` 表示首次从存活转为被杀，保证 `orphans_reaped` 不重复计数）。
    #[inline]
    pub fn mark_killed(&self, exit_code: i32) -> bool {
        self.kill_exit_code.store(exit_code, Ordering::Release);
        !self.killed.swap(true, Ordering::AcqRel)
    }

    #[inline]
    pub fn is_killed(&self) -> bool {
        self.killed.load(Ordering::Acquire)
    }

    #[inline]
    pub fn kill_exit_code(&self) -> i32 {
        self.kill_exit_code.load(Ordering::Acquire)
    }

    /// 读取当前进程唯一允许的 Capsicum 出境网络端点白名单。
    #[inline]
    pub fn allowed_net_endpoint(&self) -> Option<(u32, u16)> {
        *self.allowed_net_endpoint.lock()
    }

    /// 设置当前进程允许的 Capsicum 出境网络端点白名单（仅在非 `cap_mode` 下由 `SANDBOX_OP_ALLOW_NET_ENDPOINT` 调用）。
    #[inline]
    pub fn set_allowed_net_endpoint(&self, endpoint: Option<(u32, u16)>) {
        *self.allowed_net_endpoint.lock() = endpoint;
    }

    #[inline]
    pub fn personality(&self) -> AbiPersonality {
        AbiPersonality::from_u8(self.personality.load(Ordering::Acquire))
    }

    #[inline]
    pub fn set_personality(&self, p: AbiPersonality) {
        self.personality.store(p as u8, Ordering::Release);
    }

    #[inline]
    pub fn cwd(&self) -> String {
        self.cwd.lock().clone()
    }

    #[inline]
    pub fn set_cwd(&self, new_cwd: String) {
        *self.cwd.lock() = new_cwd;
    }

    #[inline]
    pub fn exe_path(&self) -> String {
        self.exe_path.lock().clone()
    }

    #[inline]
    pub fn set_exe_path(&self, path: String) {
        *self.exe_path.lock() = path;
    }

    /// 写入本进程私有任务 Prompt（返回 `true` 表示超出 512 字节已按 UTF-8 边界截断）。
    pub fn set_prompt(&self, prompt: &str) -> bool {
        let mut g = self.prompt.lock();
        let p = g.get_or_insert_with(|| Box::new(ProcessPrompt::empty()));
        p.set_str(prompt)
    }

    /// 读取本进程私有任务 Prompt 到目标缓冲区并返回字节数。
    pub fn read_prompt(&self, out: &mut [u8; MAX_AGENT_PROMPT_LEN]) -> usize {
        let g = self.prompt.lock();
        let Some(p) = g.as_ref() else {
            return 0;
        };
        let n = p.len.min(MAX_AGENT_PROMPT_LEN);
        out[..n].copy_from_slice(&p.data[..n]);
        n
    }

    /// 显式清零本进程私有任务 Prompt（进程退出时立即擦除）。
    pub fn scrub_prompt(&self) {
        if let Some(p) = self.prompt.lock().as_mut() {
            p.scrub();
        }
    }

    /// 为 `fork()` 子进程构造继承血缘祖先列表（父祖先链 + 父进程自身 PID）。
    pub fn child_lineage_pids(&self) -> Vec<Tid> {
        let mut out = Vec::with_capacity(self.lineage_pids.len().min(31) + 1);
        for &p in self.lineage_pids.iter().take(31) {
            out.push(p);
        }
        let my_pid = self.pid();
        if my_pid != 0 && !out.contains(&my_pid) {
            out.push(my_pid);
        }
        out
    }

    /// 校验当前进程是否为 Checkout 创建者本人或其 `fork()` 血缘直系子孙。
    #[inline]
    pub fn is_authorized_for_wt_owner(&self, owner_pid: Tid) -> bool {
        if owner_pid == 0 {
            return false;
        }
        self.pid() == owner_pid || self.lineage_pids.contains(&owner_pid)
    }

    #[inline]
    pub fn bound_wt_id(&self) -> u64 {
        self.bound_wt_id.load(Ordering::Acquire)
    }

    #[inline]
    pub fn bind_wt_id(&self, wt_id: u64) {
        self.bound_wt_id.store(wt_id, Ordering::Release);
    }

    /// 不可逆单向进入 Capsicum 能力模式（禁止所有基于全局路径的环境权限访问；`SeqCst` 同步前台 TTY 剥离）。
    #[inline]
    pub fn enter_cap_mode(&self) {
        self.cap_mode.store(true, Ordering::SeqCst);
    }

    /// 查询当前进程是否已处于 Capsicum 能力模式。
    #[inline]
    pub fn in_cap_mode(&self) -> bool {
        self.cap_mode.load(Ordering::SeqCst)
    }

    #[inline]
    pub fn bind_pid(&self, pid: Tid) {
        self.pid.store(pid, Ordering::Release);
        self.domain_drop_guard.pid.store(pid, Ordering::Release);
    }

    #[inline]
    pub fn pid(&self) -> Tid {
        self.pid.load(Ordering::Acquire)
    }

    #[inline]
    pub fn parent_pid(&self) -> Tid {
        self.parent_pid.load(Ordering::SeqCst)
    }

    #[inline]
    pub fn mark_orphaned(&self) {
        self.parent_pid.store(0, Ordering::SeqCst);
    }

    /// 在 `sys_fork` 克隆地址空间前预留一个子进程槽位（严格受 `MAX_CHILDREN_PER_PROC` 约束）。
    pub fn try_reserve_child_slot(&self) -> bool {
        let mut g = self.children.lock();
        if g.tids.len().saturating_add(g.reserved) >= MAX_CHILDREN_PER_PROC {
            return false;
        }
        g.reserved += 1;
        true
    }

    pub fn commit_child_slot(&self, child_pid: Tid) {
        let mut g = self.children.lock();
        g.reserved = g.reserved.saturating_sub(1);
        if !g.tids.contains(&child_pid) {
            g.tids.push(child_pid);
        }
    }

    pub fn cancel_child_slot(&self) {
        let mut g = self.children.lock();
        g.reserved = g.reserved.saturating_sub(1);
    }

    pub fn remove_child(&self, child_pid: Tid) {
        self.children.lock().tids.retain(|&c| c != child_pid);
    }

    pub fn has_child(&self, child_pid: Tid) -> bool {
        self.children.lock().tids.contains(&child_pid)
    }

    pub fn has_any_child(&self) -> bool {
        !self.children.lock().tids.is_empty()
    }
}

/// 终止当前 Ring 3 进程：擦除私有 Prompt，随后在单次 `SCHED -> EXIT_TABLE` 原子临界区内完成
/// 子进程孤儿化、重读并校验活跃 `parent_pid`、清理名下孤儿僵尸、写入退出状态、唤醒父进程并永久切离，
/// 彻底消除父子并发退出导致的僵尸槽永久泄漏竞态。
pub fn terminate_current_user_task(exit_code: i32) -> ! {
    if let Some(proc) = sched::current_user_proc()
        && proc.personality() == AbiPersonality::Linux
    {
        // Fault/kill paths may enter with IF clear. Reaping and clear_child_tid
        // can fault in user pages and must run outside the interrupt context.
        if crate::sync::spinlock::irq_disable_depth() == 0 {
            crate::arch::sti();
        }
        linux::exit_thread(proc, exit_code, true);
    }
    finish_process_exit(exit_code)
}

fn finish_process_exit(exit_code: i32) -> ! {
    sched::reap_exited();
    let pid = sched::current_tid_lockfree();
    if let Some(proc) = sched::current_user_proc() {
        proc.scrub_prompt();
        // [P2-3] 若本进程已将前台 TTY 交接给直系子进程且本进程异常退出，先回收将孤儿化子进程的前台归属
        let fg = crate::drivers::tty::foreground_pid();
        if fg != 0 && proc.has_child(fg) {
            crate::drivers::tty::release_foreground_if_owner(fg);
        }
    }
    crate::drivers::tty::release_foreground_if_owner(pid);
    crate::agent::domain::on_process_exit(pid, exit_code);
    if crate::sync::spinlock::irq_disable_depth() == 0
        && crate::agent::domain::has_domains_created_by(pid)
    {
        if !crate::arch::are_interrupts_enabled() {
            crate::arch::sti();
        }
        crate::agent::domain::cleanup_domains_created_by(pid);
    }
    sched::finish_user_exit_under_sched_lock(pid, exit_code, |live_parent| {
        let mut tbl = EXIT_TABLE.lock();
        tbl.reap_children_of(pid);
        if let Some(ppid) = live_parent {
            tbl.record(pid, ppid, exit_code);
        } else {
            tbl.release_orphaned_slot(pid);
        }
    });
}

/// 从静态 ELF64 字节缓冲构建隔离地址空间并派生 Ring 3 任务（可选注入 System V `argv` 与进程私有 Prompt），返回新进程 PID。
pub fn exec_elf_from_bytes_with_args_and_prompt(
    name: &str,
    raw: &[u8],
    argv: &[alloc::string::String],
    prompt: Option<&str>,
) -> Result<Tid, &'static str> {
    let loaded = if argv.is_empty() {
        elf::load_elf64(raw).map_err(|e| e.as_str())?
    } else {
        let mem_account = Arc::new(SandboxMemAccount::new_unlimited());
        elf::load_elf64_into(raw, mem_account, false, argv, &[]).map_err(|e| e.as_str())?
    };

    let pml4_phys = loaded.address_space.pml4_phys();
    let pcid = loaded.address_space.pcid();
    let entry_rip = loaded.entry_rip;
    let user_rsp = loaded.user_rsp;
    let parent_pid = sched::current_tid();

    let cap_table =
        CapTable::new_with_stdio().map_err(|_| "failed to allocate stdio capability table")?;
    let proc = Arc::new(UserProcess::new(parent_pid, loaded.address_space, cap_table));
    proc.set_personality(loaded.personality);
    proc.linux.set_cmdline(argv);
    if !name.is_empty() {
        let exe = if name.starts_with('/') {
            String::from(name)
        } else {
            alloc::format!("/bin/{}", name)
        };
        proc.set_exe_path(exe);
    }
    if let Some(p) = prompt
        && !p.is_empty()
    {
        let _ = proc.set_prompt(p);
    }

    let initial_frame = UserEntryFrame::new_user_entry_for_personality(
        loaded.personality,
        entry_rip,
        user_rsp,
        loaded.argc,
        loaded.argv_ptr,
        loaded.envp_ptr,
    );

    let mut exit_res = if parent_pid != 0 {
        Some(reserve_exit_slot(parent_pid, false).ok_or("EXIT_TABLE full")?)
    } else {
        None
    };

    let tid = sched::spawn_user_task_with_role_and_hook(
        name,
        pml4_phys,
        pcid,
        proc,
        initial_frame,
        crate::sched::task::AgentRole::Coordinator,
        |tid| {
            if let Some(res) = exit_res.take() {
                res.bind_and_commit(tid, parent_pid);
            }
        },
    )
    .map_err(|_| "failed to spawn Ring 3 task (out of stack slots or memory)")?;

    Ok(tid)
}

/// 从静态 ELF64 字节缓冲构建隔离地址空间并派生 Ring 3 任务（内联 TCB 入口帧，零 128B 堆闭包），返回新进程 PID。
#[cfg_attr(not(feature = "qemu-test"), allow(dead_code))]
pub fn exec_elf_from_bytes(name: &str, raw: &[u8]) -> Result<Tid, &'static str> {
    exec_elf_from_bytes_with_args_and_prompt(name, raw, &[], None)
}

/// 从 VFS 路径读取静态 ELF64 镜像、构建隔离地址空间并派生 Ring 3 任务（可选注入 `argv` 与私有 Prompt），返回新进程 PID。
pub fn exec_elf_from_vfs_with_args_and_prompt(
    path: &str,
    argv: &[alloc::string::String],
    prompt: Option<&str>,
) -> Result<Tid, &'static str> {
    if let Some(static_bytes) = vfs::read_static_slice(path) {
        return exec_elf_from_bytes_with_args_and_prompt(path, static_bytes, argv, prompt);
    }
    let raw = vfs::read_to_vec(path).map_err(|_| "failed to read ELF binary from VFS")?;
    let res = exec_elf_from_bytes_with_args_and_prompt(path, &raw, argv, prompt);
    drop(raw);
    res
}

/// 从 VFS 路径读取静态 ELF64 镜像、构建隔离地址空间并派生 Ring 3 任务，返回新进程 PID。
pub fn exec_elf_from_vfs(path: &str) -> Result<Tid, &'static str> {
    exec_elf_from_vfs_with_args_and_prompt(path, &[], None)
}

/// 支持可选非阻塞（`WNOHANG`）的子进程状态窥视（供 Linux `wait4` 与原生 `waitpid` 共用）。
pub fn waitpid_peek_for_parent_ex(
    parent_pid: Tid,
    target_pid: i64,
    parent_proc: Option<&Arc<UserProcess>>,
    nonblocking: bool,
) -> Result<Option<(Tid, i32)>, i64> {
    let thread = parent_proc.filter(|p| p.personality() == AbiPersonality::Linux)
        .and_then(|_| sched::current_linux_thread());
    let interrupted = || thread.as_ref().is_some_and(|t| t.interrupted(parent_proc.unwrap()));
    let exact_child: Option<Tid> = if target_pid == -1 {
        None
    } else if target_pid > 0 {
        let cid = Tid::try_from(target_pid).map_err(|_| ECHILD)?;
        Some(cid)
    } else {
        return Err(EINVAL);
    };

    loop {
        if let Some(p) = parent_proc
            && p.is_killed()
        {
            return Err(EINTR);
        }
        if let Some(res) = EXIT_TABLE.lock().peek(parent_pid, exact_child) {
            return Ok(Some(res));
        }

        let has_matching_child = match (exact_child, parent_proc) {
            (Some(cid), Some(p)) => p.has_child(cid),
            (Some(cid), None) => sched::is_direct_user_child(parent_pid, cid),
            (None, Some(p)) => p.has_any_child(),
            (None, None) => sched::has_any_direct_user_child(parent_pid),
        };

        if !has_matching_child {
            if let Some(res) = EXIT_TABLE.lock().peek(parent_pid, exact_child) {
                return Ok(Some(res));
            }
            return Err(ECHILD);
        }

        if nonblocking {
            return Ok(None);
        }

        if interrupted() {
            return Err(EINTR);
        }
        sched::block_current_if(WaitReason::ChildExit(parent_pid), |_| {
            !interrupted() &&
            !parent_proc.is_some_and(|p| p.is_killed())
                && EXIT_TABLE.lock().peek(parent_pid, exact_child).is_none()
        });
        sched::reap_exited();
    }
}

/// 阻塞等待指定直系子进程（`target_pid > 0`，严禁 `u64->u32` 静默截断）或任意直系子进程（`target_pid == -1`），
/// 仅只读窥视并返回 `(child_pid, exit_code)`，保留僵尸记录直到调用方完成 `copy_to_user` 后再调用 [`consume_zombie`]。
pub fn waitpid_peek_for_parent(
    parent_pid: Tid,
    target_pid: i64,
    parent_proc: Option<&Arc<UserProcess>>,
) -> Result<(Tid, i32), i64> {
    match waitpid_peek_for_parent_ex(parent_pid, target_pid, parent_proc, false)? {
        Some(pair) => Ok(pair),
        None => Err(ECHILD),
    }
}

/// 在退出状态成功写回用户空间（或内核调用方接收）后正式消费僵尸记录并彻底回收子进程内核栈与地址空间。
pub fn consume_zombie(
    parent_pid: Tid,
    child_pid: Tid,
    parent_proc: Option<&Arc<UserProcess>>,
) {
    let _ = try_consume_zombie(parent_pid, child_pid, parent_proc);
}

fn try_consume_zombie(
    parent_pid: Tid,
    child_pid: Tid,
    parent_proc: Option<&Arc<UserProcess>>,
) -> bool {
    if !EXIT_TABLE.lock().consume(parent_pid, child_pid) {
        return false;
    }
    if let Some(p) = parent_proc {
        p.remove_child(child_pid);
    }
    sched::join(child_pid);
    sched::reap_exited();
    true
}

/// 前台运行指定 VFS 路径的 Ring 3 ELF64 程序并等待其退出与彻底资源回收，返回 `(pid, exit_code)`。
pub fn run_elf_and_wait(path: &str) -> Result<(Tid, i32), &'static str> {
    let parent_pid = sched::current_tid();
    let pid = exec_elf_from_vfs(path)?;
    let (waited_pid, exit_code) = waitpid_peek_for_parent(parent_pid, pid as i64, None)
        .map_err(|_| "waitpid failed for spawned Ring 3 process")?;
    consume_zombie(parent_pid, waited_pid, None);
    Ok((waited_pid, exit_code))
}

/// 前台运行指定 VFS 路径的 Ring 3 ELF64 程序并在进入 Ring 3 前注入 `argv` 与私有 Prompt（退出后确定性擦除）。
pub fn run_elf_with_args_and_prompt_and_wait(
    path: &str,
    argv: &[alloc::string::String],
    prompt: &str,
) -> Result<(Tid, i32), &'static str> {
    let parent_pid = sched::current_tid();
    let pid = exec_elf_from_vfs_with_args_and_prompt(path, argv, Some(prompt))?;
    let (waited_pid, exit_code) = waitpid_peek_for_parent(parent_pid, pid as i64, None)
        .map_err(|_| "waitpid failed for spawned Ring 3 process")?;
    consume_zombie(parent_pid, waited_pid, None);
    Ok((waited_pid, exit_code))
}

/// 仅限 `qemu-test`：运行内存构造的合成 ELF64 探测程序并等待其退出与彻底回收。
#[cfg(feature = "qemu-test")]
pub fn run_elf_bytes_and_wait(name: &str, raw: &[u8]) -> Result<(Tid, i32), &'static str> {
    let parent_pid = sched::current_tid();
    let pid = exec_elf_from_bytes(name, raw)?;
    let (waited_pid, exit_code) = waitpid_peek_for_parent(parent_pid, pid as i64, None)
        .map_err(|_| "waitpid failed for synthetic Ring 3 probe")?;
    consume_zombie(parent_pid, waited_pid, None);
    Ok((waited_pid, exit_code))
}
