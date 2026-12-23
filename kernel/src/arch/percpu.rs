//! 架构无关的每 CPU（Per-CPU）核心状态布局与公共槽位表。
//!
//! 关键布局不变式（跨 `x86_64` 与 `riscv64` 共用）：
//! - `0x00` 为 `kernel_rsp0`、`0x08` 为 `user_rsp_tmp`、`0x10` 为 `self_ptr`、`0x18` 为 `cpu_id`；
//! - `irq_disable_depth`、`outermost_irq_enabled`、`current_tid`、两阶段切换字段及核级遥测计数器
//!   按 64 字节缓存行对齐每核独立存放，避免多核伪共享；
//! - 架构专属寄存器寻址（x86_64 `IA32_GS_BASE` / RV64 `tp`+`sscratch`）由各架构后端提供。

use core::mem::offset_of;
use core::ptr::{addr_of, addr_of_mut};
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};

#[cfg(target_arch = "x86_64")]
pub use crate::arch::x86_64::percpu::{
    IA32_GS_BASE_MSR, IA32_KERNEL_GS_BASE_MSR, current, current_cpu_id, current_tid,
    current_user_proc_ptr, init_ap, set_kernel_rsp0,
};

#[cfg(target_arch = "riscv64")]
pub use crate::arch::riscv64::percpu::{
    current, current_cpu_id, current_tid, current_user_proc_ptr, set_kernel_rsp0,
};

/// 内核静态支持的最大逻辑 CPU 核心数（兼顾 256–512 MiB 内存紧凑性与多核扩展）。
pub const MAX_CPUS: usize = 16;

/// 每 CPU 核心状态结构（64 字节缓存行对齐，避免伪共享）。
#[repr(C, align(64))]
pub struct PerCpu {
    /// `0x00`: 当前 CPU 活跃任务的内核栈顶（供系统调用与陷阱汇编入口直接加载）。
    pub kernel_rsp0: u64,
    /// `0x08`: 陷阱/系统调用入口暂存用户态栈指针的临时槽位。
    pub user_rsp_tmp: u64,
    /// `0x10`: 指向本 `PerCpu` 实例的自引用虚拟地址。
    pub self_ptr: u64,
    /// `0x18`: 内核分配的逻辑 CPU 编号（BSP = `0`，AP = `1..MAX_CPUS`）。
    pub cpu_id: u32,
    /// `0x1c`: 硬件处理器 ID（x86_64 Local APIC ID / RISC-V Hart ID）。
    pub lapic_id: u32,
    /// `0x20`: 本 CPU 的关中断嵌套深度（供 `IrqSpinLock` 使用）。
    pub irq_disable_depth: AtomicUsize,
    /// `0x28`: 本 CPU 最外层进入关中断临界区前的本地中断使能状态。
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
    /// `0x38`: 本 CPU 周期性核内定时器累计滴答数。
    pub lapic_ticks: AtomicU64,
    /// `0x40`: 本 CPU 收到的跨核 TLB Shootdown IPI 累计次数。
    pub ipi_tlb_count: AtomicU64,
    /// `0x48`: 本 CPU 收到的重调度 IPI 累计次数。
    pub ipi_resched_count: AtomicU64,
    /// `0x50`: 本 CPU 最近已确认完成的 TLB Shootdown 序列号。
    pub tlb_ack_seq: AtomicU64,
    /// `0x58`: 本 CPU 当前激活的根页表物理基址缓存。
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
    /// `0x72`: 多路复用软件 IPI 待处理位图（RISC-V 单一 SSIP 向量分发用；x86_64 保持 0）。
    #[allow(dead_code)]
    pub pending_ipi_mask: AtomicU8,
    _pad2: [u8; 5],
    /// `0x78`: 本 CPU 累计非空闲运行滴答数（用于 F3 HUD / `smp` 利用率计算）。
    pub busy_ticks: AtomicU64,
    /// `0x80`: 本 CPU 累计空闲滴答数。
    pub idle_ticks: AtomicU64,
    /// `0x88`: 本 CPU 累计上下文切换次数。
    pub switches: AtomicU64,
    /// `0x90`: Sv39 软件 A/D 陈旧 TLB 刷新防死循环守卫（最近一次刷新时的 `sepc`）。
    #[cfg(target_arch = "riscv64")]
    pub last_tlb_refresh_sepc: AtomicU64,
    /// `0x98`: Sv39 软件 A/D 陈旧 TLB 刷新防死循环守卫（最近一次刷新时的故障 `va`）。
    #[cfg(target_arch = "riscv64")]
    pub last_tlb_refresh_va: AtomicU64,
    /// `0xa0`: Sv39 软件 A/D 陈旧 TLB 刷新防死循环守卫（最近一次刷新时的 `scause`，0 表示空槽）。
    #[cfg(target_arch = "riscv64")]
    pub last_tlb_refresh_scause: AtomicU64,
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
            pending_ipi_mask: AtomicU8::new(0),
            _pad2: [0; 5],
            busy_ticks: AtomicU64::new(0),
            idle_ticks: AtomicU64::new(0),
            switches: AtomicU64::new(0),
            #[cfg(target_arch = "riscv64")]
            last_tlb_refresh_sepc: AtomicU64::new(0),
            #[cfg(target_arch = "riscv64")]
            last_tlb_refresh_va: AtomicU64::new(0),
            #[cfg(target_arch = "riscv64")]
            last_tlb_refresh_scause: AtomicU64::new(0),
        }
    }
}

pub(crate) static mut PER_CPU: [PerCpu; MAX_CPUS] = [const { PerCpu::new() }; MAX_CPUS];
pub(crate) static PERCPU_READY: AtomicBool = AtomicBool::new(false);

/// 返回指定 `cpu_id` 对应的 `PerCpu` 基址（虚拟地址）。
#[inline]
pub fn percpu_addr(cpu_id: usize) -> u64 {
    assert!(cpu_id < MAX_CPUS, "percpu_addr: cpu_id out of range");
    unsafe { addr_of!(PER_CPU[cpu_id]) as u64 }
}

/// 查询 `PerCpu` 基础设施是否已在 BSP 完成初始化。
#[inline]
pub fn is_ready() -> bool {
    PERCPU_READY.load(Ordering::Acquire)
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

/// 更新当前 CPU 的 `active_pml4_phys` 缓存（由 VMM 地址空间切换调用）。
#[inline]
pub fn set_active_pml4_phys(pml4_phys: u64) {
    current().active_pml4_phys.store(pml4_phys, Ordering::Release);
}

/// 更新 BSP 的硬件处理器 ID（在读取硬件 APIC/Hart ID 后校正）。
#[inline]
#[allow(dead_code)]
pub fn update_bsp_lapic_id(lapic_id: u32) {
    unsafe {
        addr_of_mut!(PER_CPU[0].lapic_id).write(lapic_id);
    }
}
