//! RISC-V 64 (`riscv64imac`) 架构专属子系统与跨架构 HAL 后端实现。

pub mod csr;
pub(in crate::arch) mod percpu;
pub mod plic;
pub mod sbi;
pub mod smp;
pub mod syscall;
pub mod timer;
pub mod trap;

// 跨架构兼容子模块别名（使架构无关内核与自检零冲突编译）
pub use csr as cpu;
pub use plic as apic;
pub use timer as pit;
pub use trap as idt;

/// 轻量 `gdt` 兼容门面（记录 RV64 异常保护栈顶与当前核栈顶，供 `boot_mm.rs`/`smp_sched.rs`/`shell.rs` 读取）。
pub mod gdt {
    use core::sync::atomic::{AtomicU64, Ordering};

    static IST1_STACK_TOP: AtomicU64 = AtomicU64::new(0);

    #[inline]
    pub unsafe fn set_ist1_stack_top(top: u64) {
        IST1_STACK_TOP.store(top, Ordering::Release);
    }

    #[inline]
    pub fn ist1_stack_top() -> u64 {
        IST1_STACK_TOP.load(Ordering::Acquire)
    }

    #[inline]
    pub fn kernel_stack_top() -> u64 {
        crate::arch::percpu::current().kernel_rsp0
    }

    #[inline]
    #[allow(dead_code)]
    pub unsafe fn set_kernel_stack(top: u64) {
        unsafe {
            crate::arch::percpu::set_kernel_rsp0(top);
        }
    }
}

use core::arch::asm;
use core::sync::atomic::{AtomicBool, Ordering, compiler_fence};

use crate::boot::BootInfo;
use crate::mm::addr::{
    PhysAddr, RV64_SIFIVE_TEST_MMIO_VA, RV64_UART_MMIO_VA, VirtAddr,
};
use crate::mm::vmm::{self, PageFlags};
use crate::serial_println;

/// QEMU `virt` `sifive_test` 退出控制器物理基址。
const SIFIVE_TEST_PHYS: u64 = 0x0010_0000;
/// `sifive_test` 状态码：`0x5555` = 正常退出 (PASS)，`0x3333` = 异常退出 (FAIL)。
#[cfg(feature = "qemu-test")]
const SIFIVE_TEST_PASS: u32 = 0x5555;
#[cfg(feature = "qemu-test")]
const SIFIVE_TEST_FAIL: u32 = 0x3333;

static SIFIVE_TEST_MAPPED: AtomicBool = AtomicBool::new(false);

/// RISC-V 64 早期架构初始化（Per-CPU `tp/sscratch` -> CSR 加固与 ASID 探测 -> CSPRNG -> `stvec` 陷阱入口）。
pub fn early_init(info: &BootInfo<'_>) -> csr::CpuActiveState {
    let bsp_hart = crate::boot::bsp_hartid() as u32;
    percpu::init_bsp(bsp_hart);
    let (_feat, state) = csr::init();
    crate::arch::random::init(info, bsp_hart);
    trap::init();
    state
}

/// 在 `mm::init()` 之后映射 RV64 平台基础 MMIO（UART0、`sifive_test`），初始化 PLIC、100 Hz SBI Timer 并唤醒全部 AP。
pub fn irq_smp_init(_info: &BootInfo<'_>) {
    let bsp_hart = crate::boot::bsp_hartid() as u32;
    let mmio_flags =
        PageFlags::PRESENT | PageFlags::WRITABLE | PageFlags::NO_CACHE | PageFlags::NO_EXECUTE;
    let k_root = vmm::kernel_pml4_phys();

    // 1. 映射 QEMU virt ns16550a UART (`0x1000_0000`) 并无缝切换至 MMIO 串口收发
    if vmm::map_4k_in(
        k_root,
        VirtAddr::new(RV64_UART_MMIO_VA),
        PhysAddr::new(crate::serial::RV64_UART0_PHYS),
        mmio_flags,
    )
    .is_ok()
    {
        crate::serial::activate_mmio_uart(RV64_UART_MMIO_VA);
    }

    // 2. 映射 `sifive_test` (`0x0010_0000`) 供 `qemu_exit` 与关机使用
    if vmm::map_4k_in(
        k_root,
        VirtAddr::new(RV64_SIFIVE_TEST_MMIO_VA),
        PhysAddr::new(SIFIVE_TEST_PHYS),
        mmio_flags,
    )
    .is_ok()
    {
        SIFIVE_TEST_MAPPED.store(true, Ordering::Release);
    }

    // 3. 初始化 PLIC（Context = 2*hartid + 1）、BSP 100 Hz SBI Timer，开启本地中断并启动多核 SMP
    let plic_ok = plic::init_bsp(bsp_hart);
    timer::init_bsp();
    sti();

    // 先做一次简短标定以便 `tsc_per_ms()` 反映真实 `rdcycle` 速率
    let _ = timer::calibrate_tsc(5);
    smp::init();
    crate::arch::random::reseed_from_hw();

    serial_println!(
        "[VexelOS] Interrupts enabled (ctrl={}, SBI Timer 100Hz, ASID={}b, bsp_hart={})",
        if plic_ok { "SiFive PLIC" } else { "SBI-Only" },
        csr::asid_bits(),
        bsp_hart
    );
}

/// 关闭本地 Supervisor 中断 (`csrc sstatus, SIE`)。
#[inline]
pub fn cli() {
    compiler_fence(Ordering::SeqCst);
    unsafe {
        csr::clear_sstatus(csr::SSTATUS_SIE);
    }
    compiler_fence(Ordering::SeqCst);
}

/// 开启本地 Supervisor 中断 (`csrs sstatus, SIE`)。
#[inline]
pub fn sti() {
    compiler_fence(Ordering::SeqCst);
    unsafe {
        csr::set_sstatus(csr::SSTATUS_SIE);
    }
    compiler_fence(Ordering::SeqCst);
}

/// 等待下一次中断 (`wfi`)。
#[inline]
pub fn halt_cpu() {
    compiler_fence(Ordering::SeqCst);
    unsafe {
        asm!("wfi", options(nostack));
    }
    compiler_fence(Ordering::SeqCst);
}

/// 开启中断并进入 `wfi` 低功耗等待（RISC-V `wfi` 在挂起中断时即使刚开启或关闭中断均可立即唤醒）。
#[inline]
pub fn enable_irq_and_halt() {
    compiler_fence(Ordering::SeqCst);
    unsafe {
        asm!("csrs sstatus, 2", "wfi", options(nostack));
    }
    compiler_fence(Ordering::SeqCst);
}

/// 永久关中断并进入 `wfi` 停机循环。
pub fn halt_forever() -> ! {
    loop {
        unsafe {
            asm!("csrc sstatus, 2", "wfi", options(nomem, nostack));
        }
    }
}

/// 经 OpenSBI SRST 执行冷重启，失败则永久停机。
pub fn reboot() -> ! {
    cli();
    let _ = sbi::system_reset(sbi::RESET_TYPE_COLD_REBOOT, sbi::RESET_REASON_NONE);
    halt_forever();
}

/// 仅在 `qemu-test` 下写 `sifive_test` MMIO (`0x0010_0000`) 终止 QEMU（`0x10` -> `0x5555` 正常退出；其余 -> `0x3333` 错误退出）。
#[cfg(feature = "qemu-test")]
pub fn qemu_exit(code: u32) -> ! {
    cli();
    let val = if code == 0x10 {
        SIFIVE_TEST_PASS
    } else {
        // 高 16 位附带退出状态码，低 16 位为 0x3333 (FAIL)
        ((code & 0xFFFF) << 16) | SIFIVE_TEST_FAIL
    };
    if SIFIVE_TEST_MAPPED.load(Ordering::Acquire) {
        unsafe {
            core::ptr::write_volatile(RV64_SIFIVE_TEST_MMIO_VA as *mut u32, val);
        }
        mmio_fence();
    } else if let Some(hhdm) = crate::boot::hhdm_offset_early() {
        unsafe {
            core::ptr::write_volatile((hhdm + SIFIVE_TEST_PHYS) as *mut u32, val);
        }
        mmio_fence();
    }
    // 兜底调用 SBI SRST 关机
    let reason = if code == 0x10 {
        sbi::RESET_REASON_NONE
    } else {
        sbi::RESET_REASON_SYSTEM_FAILURE
    };
    let _ = sbi::system_reset(sbi::RESET_TYPE_SHUTDOWN, reason);
    halt_forever();
}

/// 查询当前本地中断是否开启 (`sstatus.SIE == 1`)。
#[inline]
pub fn are_interrupts_enabled() -> bool {
    (csr::read_sstatus() & csr::SSTATUS_SIE) != 0
}

#[inline]
pub fn save_and_disable_irq() -> bool {
    let enabled = are_interrupts_enabled();
    if enabled {
        cli();
    }
    enabled
}

#[inline]
pub fn restore_irq(was_enabled: bool) {
    if was_enabled {
        sti();
    }
}

/// 返回系统频标与单调时钟信息 `(clock_khz, mono_ticks, pit_hz, calibrated)`。
#[inline]
pub fn clock_info() -> (u64, u64, u32, bool) {
    let cal = timer::is_calibrated();
    let khz = if cal { timer::tsc_per_ms().max(1) } else { 0 };
    (khz, timer::ticks(), 100, cal)
}

#[inline]
pub fn mono_ticks() -> u64 {
    timer::ticks()
}

#[inline]
pub fn tsc_per_ms() -> u64 {
    timer::tsc_per_ms()
}

#[inline]
pub fn read_cycles() -> u64 {
    csr::rdtsc()
}

#[inline]
pub fn read_cycles_ordered() -> u64 {
    csr::rdtsc_ordered()
}

/// 读取跨核同步单调硬件时钟（RV64 下为全核统一时基 `rdtime`）。
#[inline]
pub fn read_sync_time() -> u64 {
    csr::rdtime()
}

/// RVWMO 完整 I/O 与内存读写屏障 (`fence iorw, iorw`)。
#[inline]
pub fn mmio_fence() {
    unsafe {
        asm!("fence iorw, iorw", options(nostack));
    }
}

#[inline]
pub fn send_resched_ipi(target_cpu: usize) {
    smp::send_ipi_to_cpu(target_cpu, smp::IPI_BIT_RESCHED);
}

#[inline]
pub fn send_halt_ipi() {
    if smp::online_cpu_count() > 1 {
        smp::send_ipi_all_excluding_self(trap::VEC_IPI_HALT);
    }
}

#[inline]
pub unsafe fn set_kernel_stack(stack_top: u64) {
    unsafe {
        percpu::set_kernel_rsp0(stack_top);
    }
}

#[inline]
pub fn current_stack_ptr() -> u64 {
    let sp: u64;
    unsafe {
        asm!("mv {}, sp", out(reg) sp, options(nomem, nostack));
    }
    sp
}
