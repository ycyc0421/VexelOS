//! 每 CPU（Per-CPU）核心元数据与 `IA32_GS_BASE` 基础设施模块。
//!
//! 关键设计不变式：
//! - `PerCpu` 偏移 `0x00` 固定为 `kernel_rsp0`，偏移 `0x08` 固定为 `user_rsp_tmp`，
//!   与 `arch/syscall.rs` 裸汇编 `gs:[0x00]` / `gs:[0x08]` 严格对齐；
//! - `0x10` 为 `self_ptr`（指向本 CPU 的 `&PER_CPU[cpu_id]`），`0x18` 为 `cpu_id`；
//! - Ring 0 内核态恒定满足 `IA32_GS_BASE == &PER_CPU[cpu_id]` 且 `IA32_KERNEL_GS_BASE == user_gs`，
//!   Ring 3 用户态经 `swapgs` 对称互换；
//! - `irq_disable_depth` 与 `outermost_irq_enabled` 每核独立存放，确保多核并发持锁互不干扰。

use core::arch::asm;
use core::mem::offset_of;
use core::ptr::{addr_of, addr_of_mut};
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use crate::arch::cpu;

/// 内核静态支持的最大逻辑 CPU 核心数（兼顾 256–512 MiB 内存紧凑性与多核扩展）。
pub const MAX_CPUS: usize = 16;

/// `IA32_GS_BASE` / `IA32_KERNEL_GS_BASE` MSR 地址。
pub const IA32_GS_BASE_MSR: u32 = 0xC000_0101;
pub const IA32_KERNEL_GS_BASE_MSR: u32 = 0xC000_0102;

/// 每 CPU 核心状态结构（64 字节缓存行对齐，避免伪共享）。
#[repr(C, align(64))]
pub struct PerCpu {
    /// `0x00`: 当前 CPU 活跃任务的内核栈顶（与 `TSS[cpu_id].rsp0` 同步，供 `syscall.rs` `gs:[0x00]` 读取）。
    pub kernel_rsp0: u64,
    /// `0x08`: `SYSCALL` 入口暂存用户态 `RSP` 的临时槽位（供 `syscall.rs` `gs:[0x08]` 读写）。
    pub user_rsp_tmp: u64,
    /// `0x10`: 指向本 `PerCpu` 实例的自引用虚拟地址（供 `gs:[0x10]` 快速获取 `&'static PerCpu`）。
    pub self_ptr: u64,
    /// `0x18`: 内核分配的逻辑 CPU 编号（BSP = `0`，AP = `1..MAX_CPUS`）。
    pub cpu_id: u32,
    /// `0x1c`: 硬件 Local APIC ID。
    pub lapic_id: u32,
    /// `0x20`: 本 CPU 的关中断嵌套深度（供 `IrqSpinLock` 使用）。
    pub irq_disable_depth: AtomicUsize,
    /// `0x28`: 本 CPU 最外层进入关中断临界区前的 `RFLAGS.IF` 状态。
    pub outermost_irq_enabled: AtomicBool,
    /// `0x29`: 本 CPU 是否已完成启动并在线。
    pub online: AtomicBool,
    /// `0x2a`: 本 CPU 当前是否正处于中断上下文。
    pub in_irq: AtomicBool,
    /// `0x2b`: 本 CPU 是否收到重调度请求（由 `IPI_RESCHED` 置位）。
    pub need_resched: AtomicBool,
    _pad0: u32,
    /// `0x30`: 本 CPU 当前运行任务 TID。
    pub current_tid: AtomicU32,
    _pad1: u32,
    /// `0x38`: 本 CPU 周期性 LAPIC 定时器（向量 `0x40`）累计滴答数。
    pub lapic_ticks: AtomicU64,
    /// `0x40`: 本 CPU 收到的跨核 TLB Shootdown IPI（向量 `0xF0`）累计次数。
    pub ipi_tlb_count: AtomicU64,
    /// `0x48`: 本 CPU 收到的重调度 IPI（向量 `0xF1`）累计次数。
    pub ipi_resched_count: AtomicU64,
    /// `0x50`: 本 CPU 最近已确认完成的 TLB Shootdown 序列号。
    pub tlb_ack_seq: AtomicU64,
    /// `0x58`: 本 CPU 当前激活的 PML4 物理基址缓存。
    pub active_pml4_phys: AtomicU64,
    /// `0x60`: 本 CPU 当前运行任务的 `Arc<UserProcess>` 裸指针镜像（`0` 表示内核线程；供 `#PF` 零锁读取）。
    pub current_user_proc_ptr: AtomicUsize,
    /// `0x68`: 本 CPU 专属空闲任务 TID（BSP = 0，AP = 动态分配的 `idle-N`）。
    pub idle_tid: AtomicU32,
    /// `0x6c`: 两阶段上下文切换待提交的前任任务 TID（`u32::MAX` 表示无待提交任务）。
    pub pending_prev_tid: AtomicU32,
    /// `0x70`: 两阶段上下文切换待提交动作（`0=None, 1=RequeueReady, 2=MarkExited, 3=MarkIdleReady`）。
    pub pending_prev_action: AtomicU8,
    /// `0x71`: 本 CPU 是否已完成多核调度器就绪注册并进入调度循环。
    pub sched_ready: AtomicBool,
    _pad2: [u8; 6],
    /// `0x78`: 本 CPU 累计非空闲运行滴答数（用于 F3 HUD / `smp` 利用率计算）。
    pub busy_ticks: AtomicU64,
    /// `0x80`: 本 CPU 累计空闲滴答数。
    pub idle_ticks: AtomicU64,
    /// `0x88`: 本 CPU 累计上下文切换次数。
    pub switches: AtomicU64,
}

const _: () = {
    assert!(offset_of!(PerCpu, kernel_rsp0) == 0x00);
    assert!(offset_of!(PerCpu, user_rsp_tmp) == 0x08);
    assert!(offset_of!(PerCpu, self_ptr) == 0x10);
    assert!(offset_of!(PerCpu, cpu_id) == 0x18);
    assert!(offset_of!(PerCpu, lapic_id) == 0x1c);
    assert!(offset_of!(PerCpu, irq_disable_depth) == 0x20);
    assert!(offset_of!(PerCpu, outermost_irq_enabled) == 0x28);
    assert!(offset_of!(PerCpu, online) == 0x29);
    assert!(offset_of!(PerCpu, in_irq) == 0x2a);
    assert!(offset_of!(PerCpu, need_resched) == 0x2b);
    assert!(offset_of!(PerCpu, current_tid) == 0x30);
    assert!(offset_of!(PerCpu, lapic_ticks) == 0x38);
    assert!(offset_of!(PerCpu, ipi_tlb_count) == 0x40);
    assert!(offset_of!(PerCpu, ipi_resched_count) == 0x48);
    assert!(offset_of!(PerCpu, tlb_ack_seq) == 0x50);
    assert!(offset_of!(PerCpu, active_pml4_phys) == 0x58);
    assert!(offset_of!(PerCpu, current_user_proc_ptr) == 0x60);
    assert!(offset_of!(PerCpu, idle_tid) == 0x68);
    assert!(offset_of!(PerCpu, pending_prev_tid) == 0x6c);
    assert!(offset_of!(PerCpu, pending_prev_action) == 0x70);
    assert!(offset_of!(PerCpu, sched_ready) == 0x71);
    assert!(offset_of!(PerCpu, busy_ticks) == 0x78);
    assert!(offset_of!(PerCpu, idle_ticks) == 0x80);
    assert!(offset_of!(PerCpu, switches) == 0x88);
};

impl PerCpu {
    const fn new() -> Self {
        Self {
            kernel_rsp0: 0,
            user_rsp_tmp: 0,
            self_ptr: 0,
            cpu_id: 0,
            lapic_id: 0,
            irq_disable_depth: AtomicUsize::new(0),
            outermost_irq_enabled: AtomicBool::new(false),
            online: AtomicBool::new(false),
            in_irq: AtomicBool::new(false),
            need_resched: AtomicBool::new(false),
            _pad0: 0,
            current_tid: AtomicU32::new(0),
            _pad1: 0,
            lapic_ticks: AtomicU64::new(0),
            ipi_tlb_count: AtomicU64::new(0),
            ipi_resched_count: AtomicU64::new(0),
            tlb_ack_seq: AtomicU64::new(0),
            active_pml4_phys: AtomicU64::new(0),
            current_user_proc_ptr: AtomicUsize::new(0),
            idle_tid: AtomicU32::new(0),
            pending_prev_tid: AtomicU32::new(u32::MAX),
            pending_prev_action: AtomicU8::new(0),
            sched_ready: AtomicBool::new(false),
            _pad2: [0; 6],
            busy_ticks: AtomicU64::new(0),
            idle_ticks: AtomicU64::new(0),
            switches: AtomicU64::new(0),
        }
    }
}

static mut PER_CPU: [PerCpu; MAX_CPUS] = [const { PerCpu::new() }; MAX_CPUS];
static PERCPU_READY: AtomicBool = AtomicBool::new(false);

/// 返回指定 `cpu_id` 对应的 `PerCpu` 基址（虚拟地址）。
#[inline]
pub fn percpu_addr(cpu_id: usize) -> u64 {
    assert!(cpu_id < MAX_CPUS, "percpu_addr: cpu_id out of range");
    unsafe { addr_of!(PER_CPU[cpu_id]) as u64 }
}

/// 初始化 BSP（`cpu_id = 0`）的 `PerCpu` 槽位并编程 `IA32_GS_BASE` / `IA32_KERNEL_GS_BASE`。
///
/// 必须在 BSP `gdt::init()` 之后（`mov gs, 0` 清零 GS 基址之后）、`IrqSpinLock` 多核竞争与 `syscall::init` 之前调用。
pub fn init_bsp(lapic_id: u32) {
    let base = percpu_addr(0);
    let cr3_pml4 = cpu::read_cr3() & 0x000F_FFFF_FFFF_F000;
    unsafe {
        let slot = addr_of_mut!(PER_CPU[0]);
        addr_of_mut!((*slot).self_ptr).write(base);
        addr_of_mut!((*slot).cpu_id).write(0);
        addr_of_mut!((*slot).lapic_id).write(lapic_id);
        (*slot).active_pml4_phys.store(cr3_pml4, Ordering::Relaxed);
        (*slot).current_user_proc_ptr.store(0, Ordering::Relaxed);
        (*slot).idle_tid.store(0, Ordering::Relaxed);
        (*slot).pending_prev_tid.store(u32::MAX, Ordering::Relaxed);
        (*slot).pending_prev_action.store(0, Ordering::Relaxed);
        (*slot).sched_ready.store(false, Ordering::Relaxed);
        (*slot).busy_ticks.store(0, Ordering::Relaxed);
        (*slot).idle_ticks.store(0, Ordering::Relaxed);
        (*slot).switches.store(0, Ordering::Relaxed);
        (*slot).online.store(true, Ordering::Release);

        cpu::wrmsr(IA32_GS_BASE_MSR, base);
        cpu::wrmsr(IA32_KERNEL_GS_BASE_MSR, 0);
    }
    PERCPU_READY.store(true, Ordering::Release);
}

/// 初始化指定 AP（`cpu_id in 1..MAX_CPUS`）的 `PerCpu` 槽位并编程该 AP 的 `IA32_GS_BASE` / `IA32_KERNEL_GS_BASE`。
///
/// 必须在 AP `gdt::init_ap()` 之后调用，且此时该 AP 尚未向系统宣告 `online = true`。
pub unsafe fn init_ap(cpu_id: usize, lapic_id: u32, kernel_rsp0: u64, active_pml4_phys: u64) {
    assert!(
        cpu_id > 0 && cpu_id < MAX_CPUS,
        "percpu::init_ap: invalid cpu_id"
    );
    let base = percpu_addr(cpu_id);
    unsafe {
        let slot = addr_of_mut!(PER_CPU[cpu_id]);
        addr_of_mut!((*slot).kernel_rsp0).write_volatile(kernel_rsp0);
        addr_of_mut!((*slot).user_rsp_tmp).write_volatile(0);
        addr_of_mut!((*slot).self_ptr).write(base);
        addr_of_mut!((*slot).cpu_id).write(cpu_id as u32);
        addr_of_mut!((*slot).lapic_id).write(lapic_id);
        (*slot).irq_disable_depth.store(0, Ordering::Relaxed);
        (*slot).outermost_irq_enabled.store(false, Ordering::Relaxed);
        (*slot).in_irq.store(false, Ordering::Relaxed);
        (*slot).need_resched.store(false, Ordering::Relaxed);
        (*slot).current_tid.store(0, Ordering::Relaxed);
        (*slot).lapic_ticks.store(0, Ordering::Relaxed);
        (*slot).ipi_tlb_count.store(0, Ordering::Relaxed);
        (*slot).ipi_resched_count.store(0, Ordering::Relaxed);
        (*slot).tlb_ack_seq.store(0, Ordering::Relaxed);
        (*slot)
            .active_pml4_phys
            .store(active_pml4_phys, Ordering::Relaxed);
        (*slot).current_user_proc_ptr.store(0, Ordering::Relaxed);
        (*slot).idle_tid.store(0, Ordering::Relaxed);
        (*slot).pending_prev_tid.store(u32::MAX, Ordering::Relaxed);
        (*slot).pending_prev_action.store(0, Ordering::Relaxed);
        (*slot).sched_ready.store(false, Ordering::Relaxed);
        (*slot).busy_ticks.store(0, Ordering::Relaxed);
        (*slot).idle_ticks.store(0, Ordering::Relaxed);
        (*slot).switches.store(0, Ordering::Relaxed);

        cpu::wrmsr(IA32_GS_BASE_MSR, base);
        cpu::wrmsr(IA32_KERNEL_GS_BASE_MSR, 0);
    }
}

/// 查询 `PerCpu` 基础设施是否已在 BSP 完成初始化。
#[inline]
pub fn is_ready() -> bool {
    PERCPU_READY.load(Ordering::Acquire)
}

/// 返回当前执行 CPU 的逻辑编号（从 `gs:[0x18]` 读取；早期启动未就绪时返回 `0`）。
#[inline]
pub fn current_cpu_id() -> usize {
    if !PERCPU_READY.load(Ordering::Acquire) {
        return 0;
    }
    let id: u32;
    unsafe {
        asm!(
            "mov {:e}, gs:[0x18]",
            out(reg) id,
            options(nostack, readonly, preserves_flags)
        );
    }
    id as usize
}

/// 返回当前执行 CPU 的只读 `&'static PerCpu` 引用（从 `gs:[0x10]` 读取；早期启动未就绪时返回 `&PER_CPU[0]`）。
#[inline]
pub fn current() -> &'static PerCpu {
    if !PERCPU_READY.load(Ordering::Acquire) {
        return unsafe { &*addr_of!(PER_CPU[0]) };
    }
    let ptr: u64;
    unsafe {
        asm!(
            "mov {}, gs:[0x10]",
            out(reg) ptr,
            options(nostack, readonly, preserves_flags)
        );
        &*(ptr as *const PerCpu)
    }
}

/// 按逻辑 `cpu_id` 查询指定 CPU 的只读 `&'static PerCpu` 引用。
#[inline]
pub fn get(cpu_id: usize) -> Option<&'static PerCpu> {
    if cpu_id < MAX_CPUS {
        Some(unsafe { &*addr_of!(PER_CPU[cpu_id]) })
    } else {
        None
    }
}

/// 原子更新当前 CPU 的 `kernel_rsp0`（偏移 `0x00`，与 `TSS[cpu_id].rsp0` 保持同步）。
///
/// # Safety
/// 调用方应保证 `rsp0` 为 16 字节对齐的合法内核栈顶且处于关中断临界区。
#[inline]
pub unsafe fn set_kernel_rsp0(rsp0: u64) {
    debug_assert!(rsp0.is_multiple_of(16));
    if PERCPU_READY.load(Ordering::Acquire) {
        unsafe {
            asm!(
                "mov gs:[0x00], {}",
                in(reg) rsp0,
                options(nostack, preserves_flags)
            );
        }
    } else {
        unsafe {
            addr_of_mut!(PER_CPU[0].kernel_rsp0).write_volatile(rsp0);
        }
    }
}

/// 更新当前 CPU 的 `active_pml4_phys` 缓存（由 `vmm::switch_cr3` 调用）。
#[inline]
pub fn set_active_pml4_phys(pml4_phys: u64) {
    current().active_pml4_phys.store(pml4_phys, Ordering::Release);
}

/// 更新 BSP 的 `lapic_id`（在读取硬件 xAPIC ID 后校正）。
#[inline]
pub fn update_bsp_lapic_id(lapic_id: u32) {
    unsafe {
        addr_of_mut!(PER_CPU[0].lapic_id).write(lapic_id);
    }
}

/// 单指令无锁读取当前执行 CPU 正在运行的任务 TID（从 `gs:[0x30]` 读取，天然免疫跨核迁移撕裂）。
#[inline]
pub fn current_tid() -> u32 {
    if !PERCPU_READY.load(Ordering::Acquire) {
        return 0;
    }
    let tid: u32;
    unsafe {
        asm!(
            "mov {:e}, gs:[0x30]",
            out(reg) tid,
            options(nostack, readonly, preserves_flags)
        );
    }
    tid
}

/// 单指令无锁读取当前执行 CPU 的 `Arc<UserProcess>` 裸指针镜像（从 `gs:[0x60]` 读取，供 `#PF` 使用）。
#[inline]
pub fn current_user_proc_ptr() -> usize {
    if !PERCPU_READY.load(Ordering::Acquire) {
        return 0;
    }
    let ptr: usize;
    unsafe {
        asm!(
            "mov {}, gs:[0x60]",
            out(reg) ptr,
            options(nostack, readonly, preserves_flags)
        );
    }
    ptr
}
