//! 任务控制块（TCB）、CPU 上下文帧与受保护内核栈（Guard Page + 16 KiB RW+NX）管理。
//!
//! 关键安全设计：
//! - 每个任务独占 5 页（20 KiB）高半核虚拟槽位：底端 1 页原生未映射 Guard Page + 4 页
//!   Buddy 分配的 `RW + NX` 可用内核栈（16 KiB），并同步登记至 [`crate::mm::vma`]；
//! - 任务退出后栈绝不在自身栈上释放，而是由调度器 `finish_task_switch` 在切离后转移至
//!   延迟回收队列，于开中断且不持有调度器锁时经 [`GuardedStack::free`] 解除映射并归还 Buddy 帧；
//! - [`CpuContext`] 严格按 `#[repr(C)]` 排布 callee-saved 寄存器（`rbx, rbp, r12..r15, rsp, rip`），
//!   供 [`crate::sched::switch::switch_context`] 裸汇编直接读写。

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::mem::offset_of;
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::mm::addr::{
    PAGE_SIZE_4K, PhysAddr, TASK_STACK_MAX_SLOTS, TASK_STACK_PAGES, TASK_STACK_REGION_BASE,
    TASK_STACK_SLOT_STRIDE, TASK_STACK_TOTAL_PAGES, VirtAddr,
};
use crate::mm::buddy;
use crate::mm::vma::{self, VmaArea, VmaFlags, VmaKind};
use crate::mm::vmm::{self, PageFlags, VmmError};
use crate::sync::IrqSpinLock;

/// 任务唯一标识符（TID 0 = `idle`，TID 1 = `shell` / `init`）。
pub type Tid = u32;

/// 空闲任务优先级（最低）。
pub const PRIO_IDLE: u8 = 0;
/// 公平带内后台异步回收角色优先级（`AgentRole::IdleGc`，不进入 RT 带但参与 PIP 继承梯度）。
pub const PRIO_IDLE_GC: u8 = 8;
/// 常规交互与后台 Worker 任务基准优先级（由当前活跃策略 RR/MLFQ/EEVDF 调度）。
pub const PRIO_NORMAL: u8 = 10;
/// 公平带内交互协调器角色优先级（`AgentRole::Coordinator`，低于 `PRIO_RT_LOW` 但高于 Worker/IdleGc 以真实触发 PIP）。
pub const PRIO_COORDINATOR: u8 = 12;
/// 实时/PIP 优先级带下界：`effective_prio >= PRIO_RT_LOW` 的任务立即按严格有效优先级抢占常规任务。
pub const PRIO_RT_LOW: u8 = 25;
pub const PRIO_RT_MID: u8 = 40;
pub const PRIO_RT_HIGH: u8 = 60;

/// 任务默认时间片（ticks，100 Hz 下 4 ticks = 40 ms）。
pub const DEFAULT_SLICE_TICKS: u64 = 4;
/// EEVDF 请求时间片上限（100 ticks = 1.0 s），防止过大时间片引发虚拟时间乘法溢出或饿死。
pub const MAX_SLICE_TICKS: u64 = 100;

/// 任务名称最大字节长度（栈内定长缓冲，零额外堆分配）。
const TASK_NAME_CAP: usize = 24;

/// 阻塞原因分类（绑定具体同步对象 ID 以支持精确授信唤醒）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitReason {
    Semaphore(u64),
    RtMutex(u64),
    TaskJoin(Tid),
    ChildExit(Tid),
}

impl fmt::Display for WaitReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Semaphore(id) => write!(f, "Sem#{}", id),
            Self::RtMutex(id) => write!(f, "RtMtx#{}", id),
            Self::TaskJoin(tid) => write!(f, "Join#{}", tid),
            Self::ChildExit(pid) => write!(f, "WaitChild#{}", pid),
        }
    }
}

/// 任务生命周期状态机。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskState {
    Ready,
    Running,
    /// SMP 两阶段上下文切换中（已选出下一任务但尚未离开本任务栈，对其他 CPU 不可见）。
    Switching,
    Blocked(WaitReason),
    Sleeping { wake_tick: u64 },
    Exited,
}

impl TaskState {
    pub fn short_label(self) -> &'static str {
        match self {
            Self::Ready => "Ready",
            Self::Running => "Running",
            Self::Switching => "Switch",
            Self::Blocked(_) => "Blocked",
            Self::Sleeping { .. } => "Sleeping",
            Self::Exited => "Exited",
        }
    }
}

/// x86_64 System V AMD64 ABI callee-saved 上下文保存结构。
///
/// 布局偏移与 `switch.rs` 中的 `naked_asm!` 严格一一对应，并通过编译期断言锁定。
#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct CpuContext {
    pub rbx: u64, // 0x00
    pub rbp: u64, // 0x08
    pub r12: u64, // 0x10
    pub r13: u64, // 0x18
    pub r14: u64, // 0x20
    pub r15: u64, // 0x28
    pub rsp: u64, // 0x30
    pub rip: u64, // 0x38
}

#[cfg(target_arch = "x86_64")]
const _: () = {
    assert!(offset_of!(CpuContext, rbx) == 0x00);
    assert!(offset_of!(CpuContext, rbp) == 0x08);
    assert!(offset_of!(CpuContext, r12) == 0x10);
    assert!(offset_of!(CpuContext, r13) == 0x18);
    assert!(offset_of!(CpuContext, r14) == 0x20);
    assert!(offset_of!(CpuContext, r15) == 0x28);
    assert!(offset_of!(CpuContext, rsp) == 0x30);
    assert!(offset_of!(CpuContext, rip) == 0x38);
};

/// RISC-V 64 LP64 ABI callee-saved 上下文保存结构（`ra, sp, s0..s11`，14 × 8 = 112 字节）。
///
/// 布局偏移与 `switch.rs` 中的 RV64 `naked_asm!` 严格一一对应。
#[cfg(target_arch = "riscv64")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct CpuContext {
    pub ra: u64,  // 0x00
    pub sp: u64,  // 0x08
    pub s0: u64,  // 0x10
    pub s1: u64,  // 0x18
    pub s2: u64,  // 0x20
    pub s3: u64,  // 0x28
    pub s4: u64,  // 0x30
    pub s5: u64,  // 0x38
    pub s6: u64,  // 0x40
    pub s7: u64,  // 0x48
    pub s8: u64,  // 0x50
    pub s9: u64,  // 0x58
    pub s10: u64, // 0x60
    pub s11: u64, // 0x68
}

#[cfg(target_arch = "riscv64")]
const _: () = {
    assert!(core::mem::size_of::<CpuContext>() == 112);
    assert!(offset_of!(CpuContext, ra) == 0x00);
    assert!(offset_of!(CpuContext, sp) == 0x08);
    assert!(offset_of!(CpuContext, s0) == 0x10);
    assert!(offset_of!(CpuContext, s1) == 0x18);
    assert!(offset_of!(CpuContext, s2) == 0x20);
    assert!(offset_of!(CpuContext, s3) == 0x28);
    assert!(offset_of!(CpuContext, s4) == 0x30);
    assert!(offset_of!(CpuContext, s5) == 0x38);
    assert!(offset_of!(CpuContext, s6) == 0x40);
    assert!(offset_of!(CpuContext, s7) == 0x48);
    assert!(offset_of!(CpuContext, s8) == 0x50);
    assert!(offset_of!(CpuContext, s9) == 0x58);
    assert!(offset_of!(CpuContext, s10) == 0x60);
    assert!(offset_of!(CpuContext, s11) == 0x68);
};

impl CpuContext {
    /// 构造指向 `trampoline_addr` 与已映射内核栈顶 `stack_top` 的新任务初始硬件上下文。
    #[inline]
    pub unsafe fn new_trampoline(stack_top: u64, trampoline_addr: u64) -> Self {
        #[cfg(target_arch = "x86_64")]
        {
            // System V AMD64 ABI：进入 `extern "C" fn` 入口时要求 `rsp % 16 == 8`
            let initial_rsp = stack_top - 8;
            unsafe {
                (initial_rsp as *mut u64).write(0);
            }
            Self {
                rbx: 0,
                rbp: 0,
                r12: 0,
                r13: 0,
                r14: 0,
                r15: 0,
                rsp: initial_rsp,
                rip: trampoline_addr,
            }
        }
        #[cfg(target_arch = "riscv64")]
        {
            // RISC-V LP64 ABI：进入函数时要求 `sp % 16 == 0`
            let initial_sp = stack_top & !0xFu64;
            Self {
                ra: trampoline_addr,
                sp: initial_sp,
                ..Self::default()
            }
        }
    }
}

/// 256 槽位受保护任务栈虚地址位图管理器。
struct StackSlotAllocator {
    bitmap: [u64; TASK_STACK_MAX_SLOTS / 64],
}

impl StackSlotAllocator {
    const fn new() -> Self {
        Self {
            bitmap: [0; TASK_STACK_MAX_SLOTS / 64],
        }
    }

    fn alloc_slot(&mut self) -> Option<usize> {
        for (word_idx, word) in self.bitmap.iter_mut().enumerate() {
            if *word != u64::MAX {
                let bit = (!*word).trailing_zeros() as usize;
                *word |= 1u64 << bit;
                return Some(word_idx * 64 + bit);
            }
        }
        None
    }

    fn free_slot(&mut self, slot: usize) {
        if slot < TASK_STACK_MAX_SLOTS {
            let word_idx = slot / 64;
            let bit = slot % 64;
            self.bitmap[word_idx] &= !(1u64 << bit);
        }
    }
}

static STACK_SLOTS: IrqSpinLock<StackSlotAllocator> = IrqSpinLock::new(StackSlotAllocator::new());
/// 因 `unmap_4k` 失败而被永久隔离（拒绝复用）的虚拟栈槽位计数。
static QUARANTINED_STACK_SLOTS: AtomicUsize = AtomicUsize::new(0);

/// 返回因解除映射失败被隔离的虚拟栈槽位总数（正常情况下应恒为 0）。
#[inline]
#[allow(dead_code)]
pub fn quarantined_stack_slots() -> usize {
    QUARANTINED_STACK_SLOTS.load(Ordering::Acquire)
}

/// 受保护的 20 KiB 任务内核栈（1 未映射 Guard Page + 4 映射 RW+NX 栈页 = 16 KiB 可用栈）。
///
/// 显式不实现 `Copy`/`Clone` 且内部地址字段私有，通过独占所有权防止双释或伪造地址释放。
#[derive(Debug)]
pub struct GuardedStack {
    slot_idx: usize,
    guard_va: VirtAddr,
    stack_base_va: VirtAddr,
    stack_top_va: VirtAddr,
}

impl GuardedStack {
    /// 只读访问本栈所属槽位索引。
    #[inline]
    #[allow(dead_code)]
    pub const fn slot_idx(&self) -> usize {
        self.slot_idx
    }

    /// 只读访问底端未映射 Guard Page 虚拟地址。
    #[inline]
    pub const fn guard_va(&self) -> VirtAddr {
        self.guard_va
    }

    /// 只读访问可用栈底（第 1 页映射起始）虚拟地址。
    #[inline]
    #[allow(dead_code)]
    pub const fn stack_base_va(&self) -> VirtAddr {
        self.stack_base_va
    }

    /// 只读访问 16 KiB 可用栈顶虚拟地址（4 KiB 对齐，适用于 `TSS.RSP0` 与初始栈帧）。
    #[inline]
    pub const fn stack_top_va(&self) -> VirtAddr {
        self.stack_top_va
    }

    /// 分配高半核虚地址槽位、Buddy 物理页帧、VMM `RW+NX` 映射与 VMA 登记。
    pub fn alloc() -> Result<Self, VmmError> {
        let slot_idx = STACK_SLOTS
            .lock()
            .alloc_slot()
            .ok_or(VmmError::NoVirtualSpace)?;

        let guard_addr =
            TASK_STACK_REGION_BASE + (slot_idx as u64) * TASK_STACK_SLOT_STRIDE;
        let guard_va = VirtAddr::new(guard_addr);
        let stack_base_va = VirtAddr::new(guard_addr + PAGE_SIZE_4K);
        let stack_top_va = VirtAddr::new(guard_addr + TASK_STACK_TOTAL_PAGES * PAGE_SIZE_4K);

        let flags = PageFlags::PRESENT | PageFlags::WRITABLE | PageFlags::NO_EXECUTE;
        let mut mapped_pages = 0u64;

        for i in 0..TASK_STACK_PAGES {
            let page_va = VirtAddr::new(stack_base_va.as_u64() + i * PAGE_SIZE_4K);
            let Some(frame_pa) = buddy::alloc_frame_zeroed() else {
                release_or_quarantine_slot(slot_idx, rollback_stack_pages(slot_idx, stack_base_va, mapped_pages));
                return Err(VmmError::OutOfMemory);
            };
            if let Err(err) = vmm::map_4k(page_va, frame_pa, flags) {
                buddy::free_frame(frame_pa);
                release_or_quarantine_slot(slot_idx, rollback_stack_pages(slot_idx, stack_base_va, mapped_pages));
                return Err(err);
            }
            mapped_pages += 1;
        }

        // 核验 Guard Page 严格未映射
        if vmm::walk_va(guard_va).mapped {
            release_or_quarantine_slot(slot_idx, rollback_stack_pages(slot_idx, stack_base_va, mapped_pages));
            return Err(VmmError::AlreadyMapped);
        }

        // 登记 Guard Page 与可用内核栈 VMA（失败时干净回滚）
        if vma::insert(VmaArea {
            start: guard_va.as_u64(),
            end: stack_base_va.as_u64(),
            kind: VmaKind::Guard,
            flags: VmaFlags::EMPTY,
            name: "task.guard",
        })
        .is_err()
        {
            release_or_quarantine_slot(slot_idx, rollback_stack_pages(slot_idx, stack_base_va, mapped_pages));
            return Err(VmmError::AlreadyMapped);
        }

        if vma::insert(VmaArea {
            start: stack_base_va.as_u64(),
            end: stack_top_va.as_u64(),
            kind: VmaKind::KernelStack,
            flags: VmaFlags::READ | VmaFlags::WRITE,
            name: "task.stack",
        })
        .is_err()
        {
            let _ = vma::remove(guard_va.as_u64());
            release_or_quarantine_slot(slot_idx, rollback_stack_pages(slot_idx, stack_base_va, mapped_pages));
            return Err(VmmError::AlreadyMapped);
        }

        Ok(Self {
            slot_idx,
            guard_va,
            stack_base_va,
            stack_top_va,
        })
    }

    /// 解除全部 4 个栈页映射（含空 PT 自动回收）、归还 Buddy 物理帧、移除 VMA 并释放虚地址槽位。
    /// 若任意栈页 `unmap_4k` 失败，则高声记录错误并永久隔离该 VA 槽位（拒绝放回空闲池复用）。
    ///
    /// # Safety
    /// 严禁在当前 CPU 仍使用本栈执行时调用；必须仅在切离该任务后于安全上下文调用。
    pub unsafe fn free(self) {
        let mut all_unmapped = true;

        for i in 0..TASK_STACK_PAGES {
            let page_va = VirtAddr::new(self.stack_base_va.as_u64() + i * PAGE_SIZE_4K);
            match vmm::unmap_4k(page_va) {
                Ok(frame_pa) => buddy::free_frame(frame_pa),
                Err(err) => {
                    all_unmapped = false;
                    crate::serial_println!(
                        "[SCHED][ERROR] GuardedStack::free: unmap_4k({:#018x}) failed ({:?}) for slot {}; quarantining VA slot",
                        page_va.as_u64(),
                        err,
                        self.slot_idx
                    );
                }
            }
        }

        if all_unmapped {
            let _ = vma::remove(self.stack_base_va.as_u64());
            let _ = vma::remove(self.guard_va.as_u64());
            STACK_SLOTS.lock().free_slot(self.slot_idx);
        } else {
            QUARANTINED_STACK_SLOTS.fetch_add(1, Ordering::AcqRel);
            crate::serial_println!(
                "[SCHED][ERROR] GuardedStack::free: slot {} quarantined (total quarantined={})",
                self.slot_idx,
                QUARANTINED_STACK_SLOTS.load(Ordering::Acquire)
            );
        }
    }
}

fn rollback_stack_pages(slot_idx: usize, stack_base_va: VirtAddr, count: u64) -> bool {
    let mut all_unmapped = true;
    for j in 0..count {
        let undo_va = VirtAddr::new(stack_base_va.as_u64() + j * PAGE_SIZE_4K);
        match vmm::unmap_4k(undo_va) {
            Ok(pa) => buddy::free_frame(pa),
            Err(err) => {
                all_unmapped = false;
                crate::serial_println!(
                    "[SCHED][ERROR] GuardedStack rollback: unmap_4k({:#018x}) failed ({:?}) for slot {}; quarantining VA slot",
                    undo_va.as_u64(),
                    err,
                    slot_idx
                );
            }
        }
    }
    all_unmapped
}

fn release_or_quarantine_slot(slot_idx: usize, all_unmapped: bool) {
    if all_unmapped {
        STACK_SLOTS.lock().free_slot(slot_idx);
    } else {
        QUARANTINED_STACK_SLOTS.fetch_add(1, Ordering::AcqRel);
    }
}

/// M7 AI-Native 三级 Agent QoS 调度角色（严格单调降权：只降不升）。
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AgentRole {
    /// 高权重交互协调器 / 短工具调用（`nice=-10`, weight=9548, slice=2 ticks，受 EEVDF 唤醒抢占 + PIP 保护）。
    Coordinator = 0,
    /// 常规后台执行任务（`nice=0`, weight=1024, slice=4 ticks）。
    Worker = 1,
    /// 最低权重异步 `trash` GC 后台回收角色（`nice=+19`, weight=15, slice=1 tick）。
    IdleGc = 2,
}

impl AgentRole {
    pub const fn from_u64(v: u64) -> Option<Self> {
        match v {
            0 => Some(Self::Coordinator),
            1 => Some(Self::Worker),
            2 => Some(Self::IdleGc),
            _ => None,
        }
    }

    pub const fn nice(self) -> i8 {
        match self {
            Self::Coordinator => -10,
            Self::Worker => 0,
            Self::IdleGc => 19,
        }
    }

    pub const fn base_prio(self) -> u8 {
        match self {
            Self::Coordinator => PRIO_COORDINATOR,
            Self::Worker => PRIO_NORMAL,
            Self::IdleGc => PRIO_IDLE_GC,
        }
    }

    pub const fn slice_ticks(self) -> u64 {
        match self {
            Self::Coordinator => 2,
            Self::Worker => DEFAULT_SLICE_TICKS,
            Self::IdleGc => 1,
        }
    }

    pub const fn from_nice(nice: i8) -> Self {
        if nice <= -5 {
            Self::Coordinator
        } else if nice >= 15 {
            Self::IdleGc
        } else {
            Self::Worker
        }
    }

    #[allow(dead_code)]
    pub const fn short_label(self) -> &'static str {
        match self {
            Self::Coordinator => "COORD",
            Self::Worker => "WORKR",
            Self::IdleGc => "IDLGC",
        }
    }
}

/// 任务启动配置参数。
#[derive(Clone, Copy, Debug)]
pub struct SpawnConfig {
    pub base_prio: u8,
    pub nice: i8,
    pub slice_ticks: u64,
}

impl SpawnConfig {
    pub const fn for_role(role: AgentRole) -> Self {
        Self {
            base_prio: role.base_prio(),
            nice: role.nice(),
            slice_ticks: role.slice_ticks(),
        }
    }
}

impl Default for SpawnConfig {
    fn default() -> Self {
        Self {
            base_prio: PRIO_NORMAL,
            nice: 0,
            slice_ticks: DEFAULT_SLICE_TICKS,
        }
    }
}

/// 内核任务控制块（TCB）。
pub struct Task {
    pub tid: Tid,
    name_buf: [u8; TASK_NAME_CAP],
    name_len: usize,
    pub state: TaskState,
    pub base_prio: u8,
    pub effective_prio: u8,
    pub agent_role: AgentRole,
    // EEVDF 字段（全整数定点运算，含跨滴答余数进位与休眠/唤醒有界符号 lag）
    #[allow(dead_code)]
    pub nice: i8,
    pub base_weight: u64,
    pub weight: u64,
    pub slice_ticks: u64,
    pub vruntime: u64,
    pub eligible_time: u64,
    pub vdeadline: u64,
    /// EEVDF 定点除法跨 tick 余数累加器（`0 <= vtime_rem < weight`），消除混合权重时间片截断漂移。
    pub vtime_rem: u64,
    /// EEVDF 休眠/阻塞期间保留的有界符号 lag（`avg_v - vruntime`），唤醒时精确恢复。
    pub vlag: i64,
    // MLFQ / RR 字段
    pub mlfq_level: u8,
    /// 公平带 PIP 临时提升至 Q0 前保存的原 MLFQ 队列级数（解锁恢复时精确还原，杜绝非 IdleGc 任务提升泄漏）。
    pub saved_mlfq_level: Option<u8>,
    pub quantum_remaining: u64,
    // 统计计数器与 SMP 亲和性
    pub ticks_run: u64,
    pub switches: u64,
    /// 允许运行的逻辑 CPU 位图（默认 `u16::MAX` 表示可在任意在线核自由运行与迁移）。
    pub cpu_mask: u16,
    /// 是否为每核专属空闲任务（`idle` / `idle-N`，永不进入就绪队列或公平时钟计算）。
    pub is_idle: bool,
    /// 最近一次被调度运行的逻辑 CPU 编号。
    pub last_cpu: u8,
    /// AP 专属空闲任务的静态受保护栈顶/Guard 页虚拟地址（`stack == None` 时使用）。
    static_stack_top: u64,
    static_guard_va: u64,
    // RT-Mutex PIP 追踪
    pub owned_mutexes: Vec<u64>,
    pub waiting_on: Option<u64>,
    /// 动态 `set_pip_enabled` 重建期间记录旧有效优先级的零分配暂存槽。
    pub(crate) pi_saved_prio: u8,
    /// 跨域 `RtMutex` PIP 临时越组提权标记（解锁恢复常态，不改变真实归属域记账与服务债）。
    pub pip_domain_bypass: bool,
    /// `RtMutex` 解锁显式移交所有权后的单次派发提示（上核瞬间即清零，防无关后台任务插队拉长锁链尾延迟）。
    pub pip_handoff_pending: bool,
    /// 执行域调度与真实 on-CPU 记账槽位引用 `(slot_idx, generation)`（架构无关，带代次防重用污染）。
    pub domain_sched_ref: Option<(u16, u32)>,
    /// 任务最近一次进入就绪队列的硬件周期时间戳（用于累计 `runnable_wait_cycles`，0 表示未在等待）。
    pub last_enqueue_cycles: u64,
    // M3b 每进程地址空间与 Ring 3 进程状态（内核线程固定使用内核 PML4、pcid=0、user_proc=None）
    pub pml4_phys: PhysAddr,
    pub pcid: u16,
    #[cfg(target_arch = "x86_64")]
    pub user_fs_base: u64,
    #[cfg(target_arch = "x86_64")]
    pub fpu_state: Option<Box<crate::arch::x86_64::cpu::FxSaveArea>>,
    pub linux_thread: Option<Arc<crate::user::linux::Thread>>,
    pub user_proc: Option<Arc<crate::user::UserProcess>>,
    /// 内联存储的 Ring 3 初始入口帧（在跳入 `iretq` 前 `.take()` 至当前受保护内核栈，彻底消除 128B 堆闭包泄露）。
    pub initial_user_frame: Option<crate::arch::syscall::UserEntryFrame>,
    // 硬件上下文、受保护栈与一次性内核入口闭包
    pub ctx: CpuContext,
    pub stack: Option<GuardedStack>,
    pub entry: Option<Box<dyn FnOnce() + Send + 'static>>,
}

impl Task {
    /// 构造带受保护内核栈与初始上下文的新任务（底层栈帧写入构造器）。
    ///
    /// # Safety
    /// - `stack` 必须是新近分配、已映射且当前未被任何执行上下文使用的受保护内核栈；
    /// - `trampoline_addr` 必须是合法的内核入口地址（遵循 System V AMD64 `rsp % 16 == 8` 进入约定）。
    pub unsafe fn new(
        tid: Tid,
        name: &str,
        cfg: SpawnConfig,
        weight: u64,
        init_vruntime: u64,
        init_vdeadline: u64,
        init_quantum: u64,
        stack: GuardedStack,
        trampoline_addr: u64,
        entry: Box<dyn FnOnce() + Send + 'static>,
    ) -> Self {
        let mut name_buf = [0u8; TASK_NAME_CAP];
        let bytes = name.as_bytes();
        let copy_len = bytes.len().min(TASK_NAME_CAP);
        name_buf[..copy_len].copy_from_slice(&bytes[..copy_len]);

        let ctx =
            unsafe { CpuContext::new_trampoline(stack.stack_top_va().as_u64(), trampoline_addr) };

        let role = AgentRole::from_nice(cfg.nice);
        let init_mlfq_level = if role == AgentRole::IdleGc { 3 } else { 0 };
        Self {
            tid,
            name_buf,
            name_len: copy_len,
            state: TaskState::Ready,
            base_prio: cfg.base_prio,
            effective_prio: cfg.base_prio,
            agent_role: role,
            nice: cfg.nice,
            base_weight: weight,
            weight,
            slice_ticks: cfg.slice_ticks.clamp(1, MAX_SLICE_TICKS),
            vruntime: init_vruntime,
            eligible_time: init_vruntime,
            vdeadline: init_vdeadline,
            vtime_rem: 0,
            vlag: 0,
            mlfq_level: init_mlfq_level,
            saved_mlfq_level: None,
            quantum_remaining: init_quantum.max(1),
            ticks_run: 0,
            switches: 0,
            cpu_mask: u16::MAX,
            is_idle: false,
            last_cpu: 0,
            static_stack_top: 0,
            static_guard_va: 0,
            owned_mutexes: Vec::new(),
            waiting_on: None,
            pi_saved_prio: cfg.base_prio,
            pip_domain_bypass: false,
            pip_handoff_pending: false,
            domain_sched_ref: None,
            last_enqueue_cycles: 0,
            pml4_phys: vmm::kernel_pml4_phys(),
            pcid: 0,
            #[cfg(target_arch = "x86_64")]
            user_fs_base: 0,
            #[cfg(target_arch = "x86_64")]
            fpu_state: None,
            linux_thread: None,
            user_proc: None,
            initial_user_frame: None,
            ctx,
            stack: Some(stack),
            entry: Some(entry),
        }
    }

    /// 构造 Ring 3 用户态任务控制块：内联存储 `initial_user_frame`（`entry = None`，零堆闭包分配）。
    ///
    /// # Safety
    /// - `stack` 必须是新近分配、已映射且当前未被任何执行上下文使用的受保护内核栈；
    /// - `trampoline_addr` 必须是合法的内核入口地址（遵循 System V AMD64 `rsp % 16 == 8` 进入约定）。
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn new_user(
        tid: Tid,
        name: &str,
        cfg: SpawnConfig,
        weight: u64,
        init_vruntime: u64,
        init_vdeadline: u64,
        init_quantum: u64,
        stack: GuardedStack,
        trampoline_addr: u64,
        pml4_phys: PhysAddr,
        pcid: u16,
        user_proc: Arc<crate::user::UserProcess>,
        initial_user_frame: crate::arch::syscall::UserEntryFrame,
    ) -> Self {
        let mut name_buf = [0u8; TASK_NAME_CAP];
        let bytes = name.as_bytes();
        let copy_len = bytes.len().min(TASK_NAME_CAP);
        name_buf[..copy_len].copy_from_slice(&bytes[..copy_len]);

        let ctx =
            unsafe { CpuContext::new_trampoline(stack.stack_top_va().as_u64(), trampoline_addr) };

        let role = AgentRole::from_nice(cfg.nice);
        let init_mlfq_level = if role == AgentRole::IdleGc { 3 } else { 0 };
        Self {
            tid,
            name_buf,
            name_len: copy_len,
            state: TaskState::Ready,
            base_prio: cfg.base_prio,
            effective_prio: cfg.base_prio,
            agent_role: role,
            nice: cfg.nice,
            base_weight: weight,
            weight,
            slice_ticks: cfg.slice_ticks.clamp(1, MAX_SLICE_TICKS),
            vruntime: init_vruntime,
            eligible_time: init_vruntime,
            vdeadline: init_vdeadline,
            vtime_rem: 0,
            vlag: 0,
            mlfq_level: init_mlfq_level,
            saved_mlfq_level: None,
            quantum_remaining: init_quantum.max(1),
            ticks_run: 0,
            switches: 0,
            cpu_mask: u16::MAX,
            is_idle: false,
            last_cpu: 0,
            static_stack_top: 0,
            static_guard_va: 0,
            owned_mutexes: Vec::new(),
            waiting_on: None,
            pi_saved_prio: cfg.base_prio,
            pip_domain_bypass: false,
            pip_handoff_pending: false,
            domain_sched_ref: None,
            last_enqueue_cycles: 0,
            pml4_phys,
            pcid,
            #[cfg(target_arch = "x86_64")]
            user_fs_base: 0,
            #[cfg(target_arch = "x86_64")]
            fpu_state: None,
            linux_thread: None,
            user_proc: Some(user_proc),
            initial_user_frame: Some(initial_user_frame),
            ctx,
            stack: Some(stack),
            entry: None,
        }
    }

    /// 构造 AP 核专属空闲任务（复用 `smp.rs` 已分配的永久受保护核栈，永不退出、永不入就绪队列）。
    pub fn new_ap_idle(tid: Tid, cpu_id: usize, stack_top: u64, guard_va: u64) -> Self {
        let mut name_buf = [0u8; TASK_NAME_CAP];
        // 手动格式化 "idle-<cpu_id>"（零堆分配）
        let prefix = b"idle-";
        name_buf[..prefix.len()].copy_from_slice(prefix);
        let mut pos = prefix.len();
        if cpu_id >= 10 {
            name_buf[pos] = b'0' + ((cpu_id / 10) % 10) as u8;
            pos += 1;
        }
        name_buf[pos] = b'0' + (cpu_id % 10) as u8;
        pos += 1;

        Self {
            tid,
            name_buf,
            name_len: pos,
            state: TaskState::Running,
            base_prio: PRIO_IDLE,
            effective_prio: PRIO_IDLE,
            agent_role: AgentRole::IdleGc,
            nice: 19,
            base_weight: 15,
            weight: 15,
            slice_ticks: 1,
            vruntime: 0,
            eligible_time: 0,
            vdeadline: 0,
            vtime_rem: 0,
            vlag: 0,
            mlfq_level: 3,
            saved_mlfq_level: None,
            quantum_remaining: 1,
            ticks_run: 0,
            switches: 0,
            cpu_mask: 1u16 << (cpu_id.min(15)),
            is_idle: true,
            last_cpu: cpu_id as u8,
            static_stack_top: stack_top,
            static_guard_va: guard_va,
            owned_mutexes: Vec::new(),
            waiting_on: None,
            pi_saved_prio: PRIO_IDLE,
            pip_domain_bypass: false,
            pip_handoff_pending: false,
            domain_sched_ref: None,
            last_enqueue_cycles: 0,
            pml4_phys: vmm::kernel_pml4_phys(),
            pcid: 0,
            #[cfg(target_arch = "x86_64")]
            user_fs_base: 0,
            #[cfg(target_arch = "x86_64")]
            fpu_state: None,
            linux_thread: None,
            user_proc: None,
            initial_user_frame: None,
            ctx: CpuContext::default(),
            stack: None,
            entry: None,
        }
    }

    #[inline]
    pub fn kernel_stack_top(&self) -> u64 {
        self.stack
            .as_ref()
            .map_or(self.static_stack_top, |s| s.stack_top_va().as_u64())
    }

    #[inline]
    pub fn guard_page_va(&self) -> u64 {
        self.stack
            .as_ref()
            .map_or(self.static_guard_va, |s| s.guard_va().as_u64())
    }

    #[inline]
    pub fn can_run_on_cpu(&self, cpu_id: usize) -> bool {
        cpu_id < 16 && (self.cpu_mask & (1u16 << cpu_id)) != 0
    }

    #[inline]
    #[allow(dead_code)]
    pub fn name(&self) -> &str {
        core::str::from_utf8(&self.name_buf[..self.name_len]).unwrap_or("?")
    }

    /// 判断本任务当前是否处于 RT 优先调度带（公平带 `PRIO_IDLE_GC=8 / PRIO_NORMAL=10 / PRIO_COORDINATOR=12` 均走公平队列）。
    #[inline]
    pub fn is_rt_band(&self) -> bool {
        self.effective_prio >= PRIO_RT_LOW
    }
}

/// 面向 `ps` 命令与 M4 HUD 的只读任务快照。
#[derive(Clone, Copy, Debug)]
pub struct TaskSnapshot {
    pub tid: Tid,
    name_buf: [u8; TASK_NAME_CAP],
    name_len: usize,
    pub state: TaskState,
    pub base_prio: u8,
    pub effective_prio: u8,
    pub mlfq_level: u8,
    #[allow(dead_code)]
    pub weight: u64,
    pub vruntime: u64,
    pub vdeadline: u64,
    pub ticks_run: u64,
    pub switches: u64,
    pub guard_va: u64,
    pub stack_top_va: u64,
    #[allow(dead_code)]
    pub pcid: u16,
    #[allow(dead_code)]
    pub is_user: bool,
    #[allow(dead_code)]
    pub agent_role: AgentRole,
    #[allow(dead_code)]
    pub last_cpu: u8,
    #[allow(dead_code)]
    pub cpu_mask: u16,
    #[allow(dead_code)]
    pub is_idle: bool,
}

impl TaskSnapshot {
    pub fn from_task(t: &Task) -> Self {
        Self {
            tid: t.tid,
            name_buf: t.name_buf,
            name_len: t.name_len,
            state: t.state,
            base_prio: t.base_prio,
            effective_prio: t.effective_prio,
            mlfq_level: t.mlfq_level,
            weight: t.weight,
            vruntime: t.vruntime,
            vdeadline: t.vdeadline,
            ticks_run: t.ticks_run,
            switches: t.switches,
            guard_va: t.guard_page_va(),
            stack_top_va: t.kernel_stack_top(),
            pcid: t.pcid,
            is_user: t.user_proc.is_some(),
            agent_role: t.agent_role,
            last_cpu: t.last_cpu,
            cpu_mask: t.cpu_mask,
            is_idle: t.is_idle,
        }
    }

    #[inline]
    #[allow(dead_code)]
    pub fn name(&self) -> &str {
        core::str::from_utf8(&self.name_buf[..self.name_len]).unwrap_or("?")
    }
}

/// 可失败预分配的有序任务控制块表（替代不可失败扩容的 `BTreeMap`，消除创建任务时的堆 OOM Panic）。
pub struct TaskTable {
    entries: Vec<(Tid, Box<Task>)>,
}

impl TaskTable {
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn reserve(&mut self, additional: usize) {
        self.entries.reserve(additional);
    }

    pub fn try_reserve(&mut self, additional: usize) -> Result<(), VmmError> {
        self.entries
            .try_reserve(additional)
            .map_err(|_| VmmError::OutOfMemory)
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub fn contains_key(&self, tid: &Tid) -> bool {
        self.entries.binary_search_by_key(tid, |&(k, _)| k).is_ok()
    }

    #[inline]
    pub fn get(&self, tid: &Tid) -> Option<&Box<Task>> {
        let idx = self.entries.binary_search_by_key(tid, |&(k, _)| k).ok()?;
        Some(&self.entries[idx].1)
    }

    #[inline]
    pub fn get_mut(&mut self, tid: &Tid) -> Option<&mut Box<Task>> {
        let idx = self.entries.binary_search_by_key(tid, |&(k, _)| k).ok()?;
        Some(&mut self.entries[idx].1)
    }

    /// 在调用方已预留容量（`reserve` / `try_reserve(1)`）的前提下插入任务条目（零额外堆分配）。
    pub fn insert(&mut self, tid: Tid, task: Box<Task>) {
        match self.entries.binary_search_by_key(&tid, |&(k, _)| k) {
            Ok(idx) => self.entries[idx].1 = task,
            Err(idx) => self.entries.insert(idx, (tid, task)),
        }
    }

    pub fn remove(&mut self, tid: &Tid) -> Option<Box<Task>> {
        let idx = self.entries.binary_search_by_key(tid, |&(k, _)| k).ok()?;
        Some(self.entries.remove(idx).1)
    }

    pub fn values(&self) -> impl Iterator<Item = &Box<Task>> {
        self.entries.iter().map(|(_, t)| t)
    }

    pub fn values_mut(&mut self) -> impl Iterator<Item = &mut Box<Task>> {
        self.entries.iter_mut().map(|(_, t)| t)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&Tid, &Box<Task>)> {
        self.entries.iter().map(|(k, t)| (k, t))
    }
}

impl IntoIterator for TaskTable {
    type Item = (Tid, Box<Task>);
    type IntoIter = alloc::vec::IntoIter<(Tid, Box<Task>)>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries.into_iter()
    }
}
