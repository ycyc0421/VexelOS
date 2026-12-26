//! 跨架构硬件抽象层（HAL）统一入口。
//!
//! 职责划分：
//! - 架构无关层保留 [`percpu`] 公共布局与 [`random`] ChaCha20 CSPRNG；
//! - 各架构专属实现收口于 `arch/<target_arch>/`（当前已就绪 [`x86_64`]，为 `riscv64` 留出对称槽位）；
//! - 向上暴露统一的 HAL 原语（`early_init`、`irq_smp_init`、`save_and_disable_irq`、`restore_irq`、
//!   `irq_enabled`、`halt_cpu`、`cpu_relax`、`reboot`、`qemu_exit`、`mono_ticks`、`tsc_per_ms`、
//!   `read_cycles`、`mmio_fence`、`send_resched_ipi`、`send_halt_ipi`、`set_kernel_stack`、`current_stack_ptr`），
//!   同时在 `x86_64` 下兼容重导出原有子模块与端口原语以保证既有调用点零回归。

pub mod percpu;
pub mod random;

#[cfg(target_arch = "x86_64")]
pub mod x86_64;

#[cfg(target_arch = "riscv64")]
pub mod riscv64;

#[cfg(target_arch = "x86_64")]
pub use x86_64::{
    acpi, apic, are_interrupts_enabled, cli, cpu, gdt, idt, inb, inl, inw, io_wait, outb, outl,
    outw, pic, pit, smp, sti, syscall,
};

#[cfg(target_arch = "riscv64")]
pub use riscv64::{
    apic, are_interrupts_enabled, cli, cpu, gdt, idt, pit, plic, smp, sti, syscall,
};

use crate::boot::BootInfo;

/// 执行早期体系结构初始化（特权表/Per-CPU/特性加固/CSPRNG/陷阱表/系统调用入口）。
#[cfg(target_arch = "x86_64")]
pub fn early_init(info: &BootInfo<'_>) -> x86_64::cpu::CpuActiveState {
    x86_64::early_init(info)
}

/// 执行早期体系结构初始化（RISC-V 64：Per-CPU `tp/sscratch`、CSR 加固与 ASID 探测、CSPRNG、`stvec` 陷阱入口）。
#[cfg(target_arch = "riscv64")]
pub fn early_init(info: &BootInfo<'_>) -> riscv64::cpu::CpuActiveState {
    riscv64::early_init(info)
}

/// 初始化中断控制器、系统时钟、平台输入设备、开中断与多核 SMP 启动。
pub fn irq_smp_init(info: &BootInfo<'_>) {
    #[cfg(target_arch = "x86_64")]
    x86_64::irq_smp_init(info);
    #[cfg(target_arch = "riscv64")]
    riscv64::irq_smp_init(info);
}

/// 保存当前本地中断开关状态并关闭中断，返回先前是否处于开中断状态。
#[inline]
pub fn save_and_disable_irq() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        x86_64::save_and_disable_irq()
    }
    #[cfg(target_arch = "riscv64")]
    {
        riscv64::save_and_disable_irq()
    }
}

/// 根据先前保存的状态恢复本地中断开关。
#[inline]
pub fn restore_irq(was_enabled: bool) {
    #[cfg(target_arch = "x86_64")]
    x86_64::restore_irq(was_enabled);
    #[cfg(target_arch = "riscv64")]
    riscv64::restore_irq(was_enabled);
}

/// 查询当前本地中断是否处于开启状态。
#[inline]
pub fn irq_enabled() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        x86_64::are_interrupts_enabled()
    }
    #[cfg(target_arch = "riscv64")]
    {
        riscv64::are_interrupts_enabled()
    }
}

/// 等待下一次中断（单次低功耗休眠指令）。
#[inline]
#[allow(dead_code)]
pub fn halt_cpu() {
    #[cfg(target_arch = "x86_64")]
    x86_64::halt_cpu();
    #[cfg(target_arch = "riscv64")]
    riscv64::halt_cpu();
}

/// 原子开启中断并进入低功耗等待状态（供空闲循环与无唤醒竞态等待路径使用）。
#[inline]
pub fn enable_irq_and_halt() {
    #[cfg(target_arch = "x86_64")]
    x86_64::enable_irq_and_halt();
    #[cfg(target_arch = "riscv64")]
    riscv64::enable_irq_and_halt();
}

/// 永久关中断并进入停机循环。
pub fn halt_forever() -> ! {
    #[cfg(target_arch = "x86_64")]
    x86_64::halt_forever();
    #[cfg(target_arch = "riscv64")]
    riscv64::halt_forever()
}

/// 自旋等待提示指令（降低总线争用与功耗）。
#[inline]
#[allow(dead_code)]
pub fn cpu_relax() {
    core::hint::spin_loop();
}

/// 触发平台硬件重启，失败则进入永久停机。
pub fn reboot() -> ! {
    #[cfg(target_arch = "x86_64")]
    x86_64::reboot();
    #[cfg(target_arch = "riscv64")]
    riscv64::reboot()
}

/// 仅在 `qemu-test` feature 下通过测试退出设备终止 QEMU 并返回指定退出码。
#[cfg(feature = "qemu-test")]
pub fn qemu_exit(code: u32) -> ! {
    #[cfg(target_arch = "x86_64")]
    x86_64::qemu_exit(code);
    #[cfg(target_arch = "riscv64")]
    riscv64::qemu_exit(code)
}

/// 读取全局单调系统时钟滴答数（100 Hz）。
#[inline]
pub fn mono_ticks() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        x86_64::mono_ticks()
    }
    #[cfg(target_arch = "riscv64")]
    {
        riscv64::mono_ticks()
    }
}

/// 返回近似每毫秒计时周期数（用于驱动与硬件轮询的有界超时预算）。
#[inline]
pub fn tsc_per_ms() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        x86_64::tsc_per_ms()
    }
    #[cfg(target_arch = "riscv64")]
    {
        riscv64::tsc_per_ms()
    }
}

/// 返回系统频标与单调时钟信息 `(clock_khz, mono_ticks, pit_hz, calibrated)`。
#[inline]
pub fn clock_info() -> (u64, u64, u32, bool) {
    #[cfg(target_arch = "x86_64")]
    {
        x86_64::clock_info()
    }
    #[cfg(target_arch = "riscv64")]
    {
        riscv64::clock_info()
    }
}

/// 读取快速硬件周期计数（非序列化路径）。
#[inline]
pub fn read_cycles() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        x86_64::read_cycles()
    }
    #[cfg(target_arch = "riscv64")]
    {
        riscv64::read_cycles()
    }
}

/// 读取序列化硬件周期计数（供精确计时与超时判定使用）。
#[inline]
pub fn read_cycles_ordered() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        x86_64::read_cycles_ordered()
    }
    #[cfg(target_arch = "riscv64")]
    {
        riscv64::read_cycles_ordered()
    }
}

/// 读取跨核同步单调硬件时钟（x86_64 为 invariant `rdtsc_ordered`，RV64 为全核统一 `rdtime`），
/// 专用于跨核等待时间差与跨核并发区间对比，避免 RV64 每核非同步 `rdcycle` 漂移。
#[inline]
pub fn read_sync_time() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        x86_64::read_sync_time()
    }
    #[cfg(target_arch = "riscv64")]
    {
        riscv64::read_sync_time()
    }
}

/// MMIO / DMA 设备寄存器访问内存屏障。
#[inline]
pub fn mmio_fence() {
    #[cfg(target_arch = "x86_64")]
    x86_64::mmio_fence();
    #[cfg(target_arch = "riscv64")]
    riscv64::mmio_fence();
}

/// 向目标在线逻辑 CPU 发送单播重调度 IPI。
#[inline]
pub fn send_resched_ipi(target_cpu: usize) {
    #[cfg(target_arch = "x86_64")]
    x86_64::send_resched_ipi(target_cpu);
    #[cfg(target_arch = "riscv64")]
    riscv64::send_resched_ipi(target_cpu);
}

/// 在内核 Panic 路径向所有其他在线兄弟核广播停机 IPI。
#[inline]
pub fn send_halt_ipi() {
    #[cfg(target_arch = "x86_64")]
    x86_64::send_halt_ipi();
    #[cfg(target_arch = "riscv64")]
    riscv64::send_halt_ipi();
}

/// 同步更新当前 CPU 的特权态内核栈顶指针。
///
/// # Safety
/// 调用方必须保证 `stack_top` 为 16 字节对齐的合法已映射内核栈顶且处于关中断临界区。
#[inline]
pub unsafe fn set_kernel_stack(stack_top: u64) {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        x86_64::set_kernel_stack(stack_top);
    }
    #[cfg(target_arch = "riscv64")]
    unsafe {
        riscv64::set_kernel_stack(stack_top);
    }
}

/// 读取当前硬件栈指针寄存器值。
#[inline]
#[allow(dead_code)]
pub fn current_stack_ptr() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        x86_64::current_stack_ptr()
    }
    #[cfg(target_arch = "riscv64")]
    {
        riscv64::current_stack_ptr()
    }
}
