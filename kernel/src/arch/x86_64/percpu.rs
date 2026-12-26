//! x86_64 `IA32_GS_BASE` / `swapgs` 每 CPU 寻址后端。
//!
//! Ring 0 内核态恒定满足 `IA32_GS_BASE == &PER_CPU[cpu_id]` 且 `IA32_KERNEL_GS_BASE == user_gs`，
//! Ring 3 用户态经 `swapgs` 对称互换。

use core::arch::asm;
use core::ptr::{addr_of, addr_of_mut};
use core::sync::atomic::Ordering;

use crate::arch::percpu::{MAX_CPUS, PER_CPU, PERCPU_READY, PerCpu, percpu_addr};
use crate::arch::x86_64::cpu;

/// `IA32_FS_BASE` / `IA32_GS_BASE` / `IA32_KERNEL_GS_BASE` MSR 地址。
pub const IA32_FS_BASE_MSR: u32 = 0xC000_0100;
pub const IA32_GS_BASE_MSR: u32 = 0xC000_0101;
pub const IA32_KERNEL_GS_BASE_MSR: u32 = 0xC000_0102;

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

        cpu::wrmsr(IA32_FS_BASE_MSR, 0);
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

        cpu::wrmsr(IA32_FS_BASE_MSR, 0);
        cpu::wrmsr(IA32_GS_BASE_MSR, base);
        cpu::wrmsr(IA32_KERNEL_GS_BASE_MSR, 0);
    }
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
