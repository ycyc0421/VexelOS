//! RISC-V 64 `tp` (`x4`) + `sscratch` 每 CPU 寻址后端。
//!
//! 严格维持全局不变式：
//! - S-mode 内核态恒定满足 `tp == &PER_CPU[cpu_id]` 且 `sscratch == 0`；
//! - U-mode 用户态恒定满足 `sscratch == &PER_CPU[cpu_id]`，`tp` 供用户态自由使用；
//! - 陷阱入口通过 `csrrw tp, sscratch, tp; bnez tp, .Lfrom_user; csrr tp, sscratch` 原子识别来源特权级。

use core::arch::asm;
use core::ptr::{addr_of, addr_of_mut};
use core::sync::atomic::Ordering;

use crate::arch::percpu::{MAX_CPUS, PER_CPU, PERCPU_READY, PerCpu, percpu_addr};
use crate::arch::riscv64::csr;

/// 将当前 hart 的 `tp` 设置为 `base` 并清零 `sscratch = 0`（建立 S-mode 不变式）。
#[inline]
unsafe fn set_tp_and_clear_sscratch(base: u64) {
    unsafe {
        asm!(
            "mv tp, {base}",
            "csrw sscratch, zero",
            base = in(reg) base,
            options(nostack)
        );
    }
}

/// 初始化 BSP (`cpu_id = 0`) 的 `PerCpu` 槽位并编程 `tp = &PER_CPU[0]`、`sscratch = 0`。
pub fn init_bsp(hart_id: u32) {
    let base = percpu_addr(0);
    let root_phys = (csr::read_satp() & csr::SATP_PPN_MASK) << 12;
    unsafe {
        let slot = addr_of_mut!(PER_CPU[0]);
        addr_of_mut!((*slot).self_ptr).write(base);
        addr_of_mut!((*slot).cpu_id).write(0);
        addr_of_mut!((*slot).lapic_id).write(hart_id);
        (*slot).active_pml4_phys.store(root_phys, Ordering::Relaxed);
        (*slot).current_user_proc_ptr.store(0, Ordering::Relaxed);
        (*slot).idle_tid.store(0, Ordering::Relaxed);
        (*slot).pending_prev_tid.store(u32::MAX, Ordering::Relaxed);
        (*slot).pending_prev_action.store(0, Ordering::Relaxed);
        (*slot).pending_ipi_mask.store(0, Ordering::Relaxed);
        (*slot).sched_ready.store(false, Ordering::Relaxed);
        (*slot).busy_ticks.store(0, Ordering::Relaxed);
        (*slot).idle_ticks.store(0, Ordering::Relaxed);
        (*slot).switches.store(0, Ordering::Relaxed);
        (*slot).last_tlb_refresh_sepc.store(0, Ordering::Relaxed);
        (*slot).last_tlb_refresh_va.store(0, Ordering::Relaxed);
        (*slot).last_tlb_refresh_scause.store(0, Ordering::Relaxed);
        (*slot).online.store(true, Ordering::Release);

        set_tp_and_clear_sscratch(base);
    }
    PERCPU_READY.store(true, Ordering::Release);
}

/// 初始化指定 AP (`cpu_id in 1..MAX_CPUS`) 的 `PerCpu` 槽位并编程本 hart 的 `tp` / `sscratch = 0`。
pub unsafe fn init_ap(cpu_id: usize, hart_id: u32, kernel_rsp0: u64, active_root_phys: u64) {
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
        addr_of_mut!((*slot).lapic_id).write(hart_id);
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
            .store(active_root_phys, Ordering::Relaxed);
        (*slot).current_user_proc_ptr.store(0, Ordering::Relaxed);
        (*slot).idle_tid.store(0, Ordering::Relaxed);
        (*slot).pending_prev_tid.store(u32::MAX, Ordering::Relaxed);
        (*slot).pending_prev_action.store(0, Ordering::Relaxed);
        (*slot).pending_ipi_mask.store(0, Ordering::Relaxed);
        (*slot).sched_ready.store(false, Ordering::Relaxed);
        (*slot).busy_ticks.store(0, Ordering::Relaxed);
        (*slot).idle_ticks.store(0, Ordering::Relaxed);
        (*slot).switches.store(0, Ordering::Relaxed);
        (*slot).last_tlb_refresh_sepc.store(0, Ordering::Relaxed);
        (*slot).last_tlb_refresh_va.store(0, Ordering::Relaxed);
        (*slot).last_tlb_refresh_scause.store(0, Ordering::Relaxed);

        set_tp_and_clear_sscratch(base);
    }
}

/// 读取当前 `tp` 寄存器中的 `PerCpu` 基址。
#[inline]
fn read_tp() -> u64 {
    let ptr: u64;
    unsafe {
        asm!("mv {}, tp", out(reg) ptr, options(nomem, nostack, preserves_flags));
    }
    ptr
}

/// 返回当前执行 CPU 的逻辑编号（从 `0x18(tp)` 读取；早期启动未就绪时返回 `0`）。
#[inline]
pub fn current_cpu_id() -> usize {
    if !PERCPU_READY.load(Ordering::Acquire) {
        return 0;
    }
    let id: u32;
    unsafe {
        asm!(
            "lwu {}, 0x18(tp)",
            out(reg) id,
            options(nostack, readonly)
        );
    }
    id as usize
}

/// 返回当前执行 CPU 的只读 `&'static PerCpu` 引用（从 `tp` 读取；早期启动未就绪时返回 `&PER_CPU[0]`）。
#[inline]
pub fn current() -> &'static PerCpu {
    if !PERCPU_READY.load(Ordering::Acquire) {
        return unsafe { &*addr_of!(PER_CPU[0]) };
    }
    let ptr = read_tp();
    unsafe { &*(ptr as *const PerCpu) }
}

/// 更新当前 CPU 的 `kernel_rsp0`（偏移 `0x00(tp)`，供统一陷阱入口切换 U-mode -> S-mode 内核栈）。
#[inline]
pub unsafe fn set_kernel_rsp0(rsp0: u64) {
    debug_assert!(rsp0.is_multiple_of(16));
    if PERCPU_READY.load(Ordering::Acquire) {
        unsafe {
            asm!(
                "sd {}, 0x00(tp)",
                in(reg) rsp0,
                options(nostack)
            );
        }
    } else {
        unsafe {
            addr_of_mut!(PER_CPU[0].kernel_rsp0).write_volatile(rsp0);
        }
    }
}

/// 无锁读取当前执行 CPU 正在运行的任务 TID（从 `0x30(tp)` 读取）。
#[inline]
pub fn current_tid() -> u32 {
    if !PERCPU_READY.load(Ordering::Acquire) {
        return 0;
    }
    let tid: u32;
    unsafe {
        asm!(
            "lwu {}, 0x30(tp)",
            out(reg) tid,
            options(nostack, readonly)
        );
    }
    tid
}

/// 无锁读取当前执行 CPU 的 `Arc<UserProcess>` 裸指针镜像（从 `0x60(tp)` 读取）。
#[inline]
pub fn current_user_proc_ptr() -> usize {
    if !PERCPU_READY.load(Ordering::Acquire) {
        return 0;
    }
    let ptr: usize;
    unsafe {
        asm!(
            "ld {}, 0x60(tp)",
            out(reg) ptr,
            options(nostack, readonly)
        );
    }
    ptr
}
