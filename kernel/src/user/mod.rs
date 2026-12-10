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
pub mod syscall;
pub mod uaccess;

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::arch::syscall::UserEntryFrame;
use crate::fs::vfs;
use crate::mm::address_space::{AddressSpace, SandboxMemAccount};
use crate::sched;
use crate::sched::task::{Tid, WaitReason};
use crate::sync::IrqSpinLock;
use crate::user::cap::CapTable;
use crate::user::syscall::{ECHILD, EINVAL};

/// 静态定长退出状态槽位数（对齐 `MAX_TASKS = 256`，零堆分配记录退出状态且绝不驱逐活跃父进程的僵尸记录）。
const EXIT_TABLE_CAP: usize = sched::MAX_TASKS;
/// 单进程允许同时持有的最大活跃与未回收子进程上限（防单进程无限 `fork()` 耗尽全局 `EXIT_TABLE` 或撑爆 `children` 堆向量）。
pub const MAX_CHILDREN_PER_PROC: usize = 32;

#[derive(Clone, Copy)]
struct ExitRecord {
    used: bool,
    pid: Tid,
    parent_pid: Tid,
    exit_code: i32,
}

impl ExitRecord {
    const fn empty() -> Self {
        Self {
            used: false,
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

    fn record(&mut self, pid: Tid, parent_pid: Tid, exit_code: i32) {
        // 孤儿进程（parent_pid == 0）自动立即回收，不留僵尸记录
        if parent_pid == 0 {
            return;
        }
        // 第一趟先匹配同 PID 既有槽位（防止产生重复 PID 条目）
        for slot in &mut self.slots {
            if slot.used && slot.pid == pid {
                *slot = ExitRecord {
                    used: true,
                    pid,
                    parent_pid,
                    exit_code,
                };
                return;
            }
        }
        // 第二趟寻找首个空闲槽位
        for slot in &mut self.slots {
            if !slot.used {
                *slot = ExitRecord {
                    used: true,
                    pid,
                    parent_pid,
                    exit_code,
                };
                return;
            }
        }
    }

    fn free_slots(&self) -> usize {
        self.slots.iter().filter(|s| !s.used).count()
    }

    /// 严格按 `parent_pid` 校验直系父子归属并只读查看匹配僵尸记录（不移除，待 `copy_to_user` 成功后消费）。
    fn peek(&self, parent_pid: Tid, exact_child: Option<Tid>) -> Option<(Tid, i32)> {
        for slot in &self.slots {
            if !slot.used || slot.parent_pid != parent_pid {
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

    /// 消费并移除指定父进程拥有的僵尸记录。
    fn consume(&mut self, parent_pid: Tid, child_pid: Tid) -> bool {
        for slot in &mut self.slots {
            if slot.used && slot.parent_pid == parent_pid && slot.pid == child_pid {
                *slot = ExitRecord::empty();
                return true;
            }
        }
        false
    }

    /// 当父进程退出时，清理其名下所有尚未被 `waitpid` 回收的孤儿僵尸记录。
    fn reap_children_of(&mut self, dying_parent_pid: Tid) {
        if dying_parent_pid == 0 {
            return;
        }
        for slot in &mut self.slots {
            if slot.used && slot.parent_pid == dying_parent_pid {
                *slot = ExitRecord::empty();
            }
        }
    }
}

static EXIT_TABLE: IrqSpinLock<ExitTable> = IrqSpinLock::new(ExitTable::new());

/// 校验全局 `EXIT_TABLE` 仍保留安全余量（防止 `fork()` 在全局僵尸表将满时盲目创建无法记录退出码的子进程）。
pub fn exit_table_has_headroom() -> bool {
    EXIT_TABLE.lock().free_slots() > 4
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

/// Ring 3 用户进程控制块（绑定于 `Task::user_proc`）。
pub struct UserProcess {
    pid: AtomicU32,
    parent_pid: AtomicU32,
    /// FreeBSD Capsicum 不可逆能力模式标志（一旦由 `SYS_CAP_ENTER` 置位则禁止退出，且 `fork()` 强制继承）。
    cap_mode: AtomicBool,
    /// 进程绑定的内核 Checkout 句柄（`0` 表示未绑定；`fork()` 继承，限制 `cap_mode` 子沙箱仅可访问自有 Checkout）。
    bound_wt_id: AtomicU64,
    /// M8a Capsicum 能力模式下唯一允许外连的 `(ipv4_be, port)` 白名单端点（`fork()` 强制继承，进入 `cap_mode` 后不可篡改）。
    allowed_net_endpoint: IrqSpinLock<Option<(u32, u16)>>,
    /// 每进程隔离的私有任务 Prompt（不被 `fork()` 继承，退出或 `Drop` 时确定性清零）。
    prompt: IrqSpinLock<ProcessPrompt>,
    /// `fork()` 继承血缘祖先 PID 链（按创建顺序，用于校验 Checkout 属主血缘，防无关进程凭数字 `wt_id` 越权劫持）。
    lineage_pids: Vec<Tid>,
    /// 与 `AddressSpace` 共享的无锁统一沙箱内存配额账本（虚存按需/CoW 页 + Checkout Memory Tier 写缓冲页合一记账）。
    pub mem_account: Arc<SandboxMemAccount>,
    pub address_space: IrqSpinLock<AddressSpace>,
    pub cap_table: IrqSpinLock<CapTable>,
    children: IrqSpinLock<ChildSlots>,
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
        let mem_account = address_space.mem_account();
        Self {
            pid: AtomicU32::new(0),
            parent_pid: AtomicU32::new(parent_pid),
            cap_mode: AtomicBool::new(cap_mode),
            bound_wt_id: AtomicU64::new(bound_wt_id),
            allowed_net_endpoint: IrqSpinLock::new(allowed_net_endpoint),
            prompt: IrqSpinLock::new(ProcessPrompt::empty()),
            lineage_pids,
            mem_account,
            address_space: IrqSpinLock::new(address_space),
            cap_table: IrqSpinLock::new(cap_table),
            children: IrqSpinLock::new(ChildSlots::new()),
        }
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

    /// 写入本进程私有任务 Prompt（返回 `true` 表示超出 512 字节已按 UTF-8 边界截断）。
    pub fn set_prompt(&self, prompt: &str) -> bool {
        self.prompt.lock().set_str(prompt)
    }

    /// 读取本进程私有任务 Prompt 到目标缓冲区并返回字节数。
    pub fn read_prompt(&self, out: &mut [u8; MAX_AGENT_PROMPT_LEN]) -> usize {
        let g = self.prompt.lock();
        let n = g.len.min(MAX_AGENT_PROMPT_LEN);
        out[..n].copy_from_slice(&g.data[..n]);
        n
    }

    /// 显式清零本进程私有任务 Prompt（进程退出时立即擦除）。
    pub fn scrub_prompt(&self) {
        self.prompt.lock().scrub();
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

    /// 不可逆单向进入 Capsicum 能力模式（禁止所有基于全局路径的环境权限访问）。
    #[inline]
    pub fn enter_cap_mode(&self) {
        self.cap_mode.store(true, Ordering::Release);
    }

    /// 查询当前进程是否已处于 Capsicum 能力模式。
    #[inline]
    pub fn in_cap_mode(&self) -> bool {
        self.cap_mode.load(Ordering::Acquire)
    }

    #[inline]
    pub fn bind_pid(&self, pid: Tid) {
        self.pid.store(pid, Ordering::Release);
    }

    #[inline]
    pub fn pid(&self) -> Tid {
        self.pid.load(Ordering::Acquire)
    }

    #[inline]
    pub fn parent_pid(&self) -> Tid {
        self.parent_pid.load(Ordering::Acquire)
    }

    #[inline]
    pub fn mark_orphaned(&self) {
        self.parent_pid.store(0, Ordering::Release);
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
    let pid = sched::current_tid_lockfree();
    if let Some(proc) = sched::current_user_proc() {
        proc.scrub_prompt();
    }
    sched::finish_user_exit_under_sched_lock(pid, |live_parent| {
        let mut tbl = EXIT_TABLE.lock();
        tbl.reap_children_of(pid);
        if let Some(ppid) = live_parent {
            tbl.record(pid, ppid, exit_code);
        }
    });
}

/// 从静态 ELF64 字节缓冲构建隔离地址空间并派生 Ring 3 任务（可选注入进程私有 Prompt），返回新进程 PID。
pub fn exec_elf_from_bytes_with_prompt(
    name: &str,
    raw: &[u8],
    prompt: Option<&str>,
) -> Result<Tid, &'static str> {
    let loaded = elf::load_elf64(raw).map_err(|e| e.as_str())?;

    let pml4_phys = loaded.address_space.pml4_phys();
    let pcid = loaded.address_space.pcid();
    let entry_rip = loaded.entry_rip;
    let user_rsp = loaded.user_rsp;
    let parent_pid = sched::current_tid();

    let cap_table =
        CapTable::new_with_stdio().map_err(|_| "failed to allocate stdio capability table")?;
    let proc = Arc::new(UserProcess::new(parent_pid, loaded.address_space, cap_table));
    if let Some(p) = prompt
        && !p.is_empty()
    {
        let _ = proc.set_prompt(p);
    }

    let mut initial_frame = UserEntryFrame::default();
    initial_frame.rcx = entry_rip;
    initial_frame.r11 = 0x0202; // IF=1, reserved bit1=1, IOPL=0
    initial_frame.user_rsp = user_rsp;

    let tid = sched::spawn_user_task(name, pml4_phys, pcid, proc, initial_frame)
        .map_err(|_| "failed to spawn Ring 3 task (out of stack slots or memory)")?;

    Ok(tid)
}

/// 从静态 ELF64 字节缓冲构建隔离地址空间并派生 Ring 3 任务（内联 TCB 入口帧，零 128B 堆闭包），返回新进程 PID。
#[cfg_attr(not(feature = "qemu-test"), allow(dead_code))]
pub fn exec_elf_from_bytes(name: &str, raw: &[u8]) -> Result<Tid, &'static str> {
    exec_elf_from_bytes_with_prompt(name, raw, None)
}

/// 从 VFS 路径读取静态 ELF64 镜像、构建隔离地址空间并派生 Ring 3 任务（可选注入私有 Prompt），返回新进程 PID。
pub fn exec_elf_from_vfs_with_prompt(path: &str, prompt: Option<&str>) -> Result<Tid, &'static str> {
    let raw = vfs::read_to_vec(path).map_err(|_| "failed to read ELF binary from VFS")?;
    let short_name = path.rsplit('/').next().unwrap_or("user-elf");
    let res = exec_elf_from_bytes_with_prompt(short_name, &raw, prompt);
    drop(raw);
    res
}

/// 从 VFS 路径读取静态 ELF64 镜像、构建隔离地址空间并派生 Ring 3 任务，返回新进程 PID。
pub fn exec_elf_from_vfs(path: &str) -> Result<Tid, &'static str> {
    exec_elf_from_vfs_with_prompt(path, None)
}

/// 阻塞等待指定直系子进程（`target_pid > 0`，严禁 `u64->u32` 静默截断）或任意直系子进程（`target_pid == -1`），
/// 仅只读窥视并返回 `(child_pid, exit_code)`，保留僵尸记录直到调用方完成 `copy_to_user` 后再调用 [`consume_zombie`]。
pub fn waitpid_peek_for_parent(
    parent_pid: Tid,
    target_pid: i64,
    parent_proc: Option<&Arc<UserProcess>>,
) -> Result<(Tid, i32), i64> {
    let exact_child: Option<Tid> = if target_pid == -1 {
        None
    } else if target_pid > 0 {
        let cid = Tid::try_from(target_pid).map_err(|_| ECHILD)?;
        Some(cid)
    } else {
        return Err(EINVAL);
    };

    // 校验直系父子归属（正 PID 必须属于本父进程，通配 -1 必须存在至少一个直系子进程或已就绪僵尸）
    loop {
        if let Some(res) = EXIT_TABLE.lock().peek(parent_pid, exact_child) {
            return Ok(res);
        }

        let has_matching_child = match (exact_child, parent_proc) {
            (Some(cid), Some(p)) => p.has_child(cid),
            (Some(cid), None) => sched::is_direct_user_child(parent_pid, cid),
            (None, Some(p)) => p.has_any_child(),
            (None, None) => sched::has_any_direct_user_child(parent_pid),
        };

        if !has_matching_child {
            // 二次核验：防止子进程恰好在两次检查之间完成退出登记
            if let Some(res) = EXIT_TABLE.lock().peek(parent_pid, exact_child) {
                return Ok(res);
            }
            return Err(ECHILD);
        }

        // 在 SCHED 锁保护下原子复核僵尸表并阻塞于 `ChildExit(parent_pid)`，任意直系子进程退出即刻唤醒
        sched::block_current_if(WaitReason::ChildExit(parent_pid), |_| {
            EXIT_TABLE.lock().peek(parent_pid, exact_child).is_none()
        });
        sched::reap_exited();
    }
}

/// 在退出状态成功写回用户空间（或内核调用方接收）后正式消费僵尸记录并彻底回收子进程内核栈与地址空间。
pub fn consume_zombie(
    parent_pid: Tid,
    child_pid: Tid,
    parent_proc: Option<&Arc<UserProcess>>,
) {
    let _ = EXIT_TABLE.lock().consume(parent_pid, child_pid);
    if let Some(p) = parent_proc {
        p.remove_child(child_pid);
    }
    sched::join(child_pid);
    sched::reap_exited();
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

/// 前台运行指定 VFS 路径的 Ring 3 ELF64 程序并在进入 Ring 3 前将私有 Prompt 仅注入该进程（退出后随进程确定性擦除）。
pub fn run_elf_with_prompt_and_wait(path: &str, prompt: &str) -> Result<(Tid, i32), &'static str> {
    let parent_pid = sched::current_tid();
    let pid = exec_elf_from_vfs_with_prompt(path, Some(prompt))?;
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
