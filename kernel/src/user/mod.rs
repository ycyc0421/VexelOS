//! VexelOS M3b Ring 3 用户态进程管理总控模块。
//!
//! 整合：
//! - [`cap`]：FreeBSD Capsicum 风格能力文件描述符表、单调衰减派生、级联吊销与安全审计环形缓冲；
//! - [`uaccess`]：安全跨特权级拷贝（`copy_from_user`/`copy_to_user`/`copy_user_str`）；
//! - [`elf`]：严格 `W^X` 与溢出检查的静态 ELF64 加载器；
//! - [`syscall`]：15 个精炼 Ring 3 系统调用与 Copy-on-Write `fork()` 分发器；
//! - 进程生命周期：`exec_elf_from_vfs`、`waitpid_for_parent`、`run_elf_and_wait`、`terminate_current_user_task`。

pub mod cap;
pub mod elf;
pub mod syscall;
pub mod uaccess;

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use crate::arch::syscall::{self as arch_syscall, SyscallFrame};
use crate::fs::vfs;
use crate::mm::address_space::AddressSpace;
use crate::sched;
use crate::sched::task::Tid;
use crate::sync::IrqSpinLock;
use crate::user::cap::CapTable;
use crate::user::syscall::ECHILD;

/// 静态定长退出状态槽位数（零堆分配记录退出状态，供 `#PF` 安全调用且无残留堆泄露）。
const EXIT_TABLE_CAP: usize = 64;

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
    evict_cursor: usize,
}

impl ExitTable {
    const fn new() -> Self {
        Self {
            slots: [ExitRecord::empty(); EXIT_TABLE_CAP],
            evict_cursor: 0,
        }
    }

    fn record(&mut self, pid: Tid, parent_pid: Tid, exit_code: i32) {
        for slot in &mut self.slots {
            if !slot.used || slot.pid == pid {
                *slot = ExitRecord {
                    used: true,
                    pid,
                    parent_pid,
                    exit_code,
                };
                return;
            }
        }
        let idx = self.evict_cursor % EXIT_TABLE_CAP;
        self.evict_cursor = (idx + 1) % EXIT_TABLE_CAP;
        self.slots[idx] = ExitRecord {
            used: true,
            pid,
            parent_pid,
            exit_code,
        };
    }

    fn take(&mut self, parent_pid: Tid, target_pid: i64) -> Option<(Tid, i32)> {
        for slot in &mut self.slots {
            if !slot.used {
                continue;
            }
            let match_target = if target_pid > 0 {
                slot.pid == (target_pid as Tid)
            } else {
                slot.parent_pid == parent_pid
            };
            if match_target {
                let res = (slot.pid, slot.exit_code);
                *slot = ExitRecord::empty();
                return Some(res);
            }
        }
        None
    }
}

static EXIT_TABLE: IrqSpinLock<ExitTable> = IrqSpinLock::new(ExitTable::new());

/// Ring 3 用户进程控制块（绑定于 `Task::user_proc`）。
pub struct UserProcess {
    pid: AtomicU32,
    parent_pid: AtomicU32,
    pub address_space: IrqSpinLock<AddressSpace>,
    pub cap_table: IrqSpinLock<CapTable>,
    children: IrqSpinLock<Vec<Tid>>,
}

impl UserProcess {
    pub fn new(parent_pid: Tid, address_space: AddressSpace, cap_table: CapTable) -> Self {
        Self {
            pid: AtomicU32::new(0),
            parent_pid: AtomicU32::new(parent_pid),
            address_space: IrqSpinLock::new(address_space),
            cap_table: IrqSpinLock::new(cap_table),
            children: IrqSpinLock::new(Vec::new()),
        }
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

    pub fn register_child(&self, child_pid: Tid) {
        self.children.lock().push(child_pid);
    }

    pub fn remove_child(&self, child_pid: Tid) {
        self.children.lock().retain(|&c| c != child_pid);
    }

    pub fn first_child(&self) -> Option<Tid> {
        self.children.lock().first().copied()
    }
}

/// 终止当前 Ring 3 进程：记录退出状态、唤醒等待中的父进程并永久切离（由安全回收路径释放栈与地址空间）。
pub fn terminate_current_user_task(exit_code: i32) -> ! {
    let pid = sched::current_tid_lockfree();
    let parent_pid = sched::current_user_proc().map_or(0, |p| p.parent_pid());
    EXIT_TABLE.lock().record(pid, parent_pid, exit_code);
    sched::exit_current();
}

/// 从 VFS 路径读取静态 ELF64 镜像、构建隔离地址空间并派生 Ring 3 任务，返回新进程 PID。
pub fn exec_elf_from_vfs(path: &str) -> Result<Tid, &'static str> {
    let raw = vfs::read_to_vec(path).map_err(|_| "failed to read ELF binary from VFS")?;
    let loaded = elf::load_elf64(&raw).map_err(|e| e.as_str())?;
    drop(raw);

    let pml4_phys = loaded.address_space.pml4_phys();
    let pcid = loaded.address_space.pcid();
    let entry_rip = loaded.entry_rip;
    let user_rsp = loaded.user_rsp;
    let parent_pid = sched::current_tid();

    let cap_table = CapTable::new_with_stdio();
    let proc = Arc::new(UserProcess::new(parent_pid, loaded.address_space, cap_table));

    let short_name = path.rsplit('/').next().unwrap_or("user-elf");

    let mut initial_frame = SyscallFrame::default();
    initial_frame.rcx = entry_rip;
    initial_frame.r11 = 0x0202; // IF=1, reserved bit1=1, IOPL=0
    initial_frame.user_rsp = user_rsp;

    let tid = sched::spawn_user_task(short_name, pml4_phys, pcid, proc, move || {
        let local_frame = initial_frame;
        // SAFETY: 调度器已切换至该进程的独立 PML4/PCID、TSS.RSP0 与受保护内核栈。
        unsafe {
            arch_syscall::return_to_usermode_iretq(&local_frame as *const SyscallFrame);
        }
    })
    .map_err(|_| "failed to spawn Ring 3 task (out of stack slots or memory)")?;

    Ok(tid)
}

/// 阻塞等待指定子进程（`target_pid > 0`）或任意子进程（`target_pid <= 0`）退出并确保回收。
pub fn waitpid_for_parent(
    parent_pid: Tid,
    target_pid: i64,
    parent_proc: Option<&Arc<UserProcess>>,
) -> Result<(Tid, i32), i64> {
    if target_pid > 0 {
        let child_tid = target_pid as Tid;
        if let Some(res) = EXIT_TABLE.lock().take(parent_pid, target_pid) {
            if let Some(p) = parent_proc {
                p.remove_child(res.0);
            }
            sched::reap_exited();
            return Ok(res);
        }
        sched::join(child_tid);
        sched::reap_exited();
        if let Some(res) = EXIT_TABLE.lock().take(parent_pid, target_pid) {
            if let Some(p) = parent_proc {
                p.remove_child(res.0);
            }
            return Ok(res);
        }
        return Err(ECHILD);
    }

    // target_pid <= 0: 等待任意子进程
    loop {
        if let Some(res) = EXIT_TABLE.lock().take(parent_pid, -1) {
            if let Some(p) = parent_proc {
                p.remove_child(res.0);
            }
            sched::reap_exited();
            return Ok(res);
        }
        let Some(p) = parent_proc else {
            return Err(ECHILD);
        };
        let Some(child_tid) = p.first_child() else {
            return Err(ECHILD);
        };
        sched::join(child_tid);
        sched::reap_exited();
    }
}

/// 前台运行指定 VFS 路径的 Ring 3 ELF64 程序并等待其退出与彻底资源回收，返回 `(pid, exit_code)`。
pub fn run_elf_and_wait(path: &str) -> Result<(Tid, i32), &'static str> {
    let parent_pid = sched::current_tid();
    let pid = exec_elf_from_vfs(path)?;
    let (_, exit_code) = waitpid_for_parent(parent_pid, pid as i64, None)
        .map_err(|_| "waitpid failed for spawned Ring 3 process")?;
    sched::reap_exited();
    Ok((pid, exit_code))
}
