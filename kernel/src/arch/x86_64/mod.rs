//! x86_64 架构专属子系统与底层原语实现。

pub mod acpi;
pub mod apic;
pub mod cpu;
pub mod gdt;
pub mod idt;
pub(in crate::arch) mod percpu;
pub mod pic;
pub mod pit;
pub mod smp;
pub mod syscall;

use core::arch::asm;
use core::sync::atomic::{Ordering, compiler_fence, fence};

use crate::boot::BootInfo;
use crate::serial_println;

/// RFLAGS 中断使能位 (`IF`, bit 9)。
const RFLAGS_IF: u64 = 1 << 9;

/// x86_64 早期架构初始化（GDT/TSS -> PerCpu -> CPU 特性加固 -> CSPRNG -> IDT -> SYSCALL/SYSRET）。
pub fn early_init(info: &BootInfo<'_>) -> cpu::CpuActiveState {
    gdt::init();
    let initial_bsp_lapic_id = crate::boot::mp_response()
        .map(|r| r.bsp_lapic_id())
        .unwrap_or_else(cpu::initial_apic_id);
    percpu::init_bsp(initial_bsp_lapic_id);
    let (_cpu_feat, cpu_state) = cpu::init();
    crate::arch::random::init(info, initial_bsp_lapic_id);
    idt::init();
    syscall::init_bsp();
    cpu_state
}

/// x86_64 中断控制器、时钟、PS/2 键盘与多核 SMP 初始化。
pub fn irq_smp_init(info: &BootInfo<'_>) {
    pic::init();
    pit::init();
    let apic_ok = apic::init_bsp(info.memory_regions());
    let ps2_ok = crate::drivers::ps2::init();
    crate::drivers::ps2::drain_after_pic_unmask();
    sti();

    if apic_ok {
        apic::calibrate_and_start_bsp_timer();
    }
    if !pit::is_calibrated() {
        let _ = pit::calibrate_tsc(6);
    }
    let _com2_ok = crate::drivers::com2::init(!apic_ok);
    smp::init();
    crate::arch::random::reseed_from_hw();

    serial_println!(
        "[VexelOS] Interrupts enabled (ctrl={}, PIT 100Hz, PS/2 ready={}, cfg={:?})",
        if apic_ok {
            "xAPIC+IOAPIC"
        } else {
            "8259A PIC 0x20..0x2F"
        },
        ps2_ok,
        crate::drivers::ps2::controller_config()
    );
}

/// 关闭本地可屏蔽外部中断 (`cli`)。
#[inline]
pub fn cli() {
    compiler_fence(Ordering::SeqCst);
    unsafe {
        asm!("cli", options(nostack, preserves_flags));
    }
    compiler_fence(Ordering::SeqCst);
}

/// 开启本地可屏蔽外部中断 (`sti`)。
#[inline]
pub fn sti() {
    compiler_fence(Ordering::SeqCst);
    unsafe {
        asm!("sti", options(nostack, preserves_flags));
    }
    compiler_fence(Ordering::SeqCst);
}

/// 等待下一次中断 (`hlt`)。
#[inline]
pub fn halt_cpu() {
    compiler_fence(Ordering::SeqCst);
    unsafe {
        asm!("hlt", options(nostack, preserves_flags));
    }
    compiler_fence(Ordering::SeqCst);
}

/// 原子开中断并进入低功耗等待状态（`sti; hlt` 利用 Intel SDM 中断阴影窗口避免唤醒竞态）。
#[inline]
pub fn enable_irq_and_halt() {
    compiler_fence(Ordering::SeqCst);
    unsafe {
        asm!("sti; hlt", options(nostack));
    }
    compiler_fence(Ordering::SeqCst);
}

/// 永久关中断并进入 `hlt` 低功耗停机循环。
pub fn halt_forever() -> ! {
    loop {
        unsafe {
            asm!("cli; hlt", options(nomem, nostack));
        }
    }
}

/// 触发 x86 硬件重启（经 8042 键盘控制器复位命令 `0xFE`），失败则永久停机。
pub fn reboot() -> ! {
    cli();
    unsafe {
        asm!("out 0x64, al", in("al") 0xFEu8, options(nomem, nostack));
    }
    halt_forever();
}

/// 仅在 `qemu-test` feature 下向 QEMU `isa-debug-exit` (`0xf4`) 端口写入退出状态。
#[cfg(feature = "qemu-test")]
pub fn qemu_exit(code: u32) -> ! {
    unsafe {
        asm!(
            "out dx, eax",
            in("dx") 0xf4u16,
            in("eax") code,
            options(nomem, nostack, preserves_flags)
        );
    }
    halt_forever();
}

/// 读取当前 `RFLAGS` 寄存器值。
#[inline]
pub fn read_rflags() -> u64 {
    let rflags: u64;
    unsafe {
        asm!(
            "pushfq",
            "pop {}",
            out(reg) rflags,
            options(nomem, preserves_flags)
        );
    }
    rflags
}

/// 查询当前本地中断是否处于开启状态（`RFLAGS.IF == 1`）。
#[inline]
pub fn are_interrupts_enabled() -> bool {
    (read_rflags() & RFLAGS_IF) != 0
}

/// 保存当前 `RFLAGS.IF` 状态并关闭中断，返回先前是否开启中断。
#[inline]
pub fn save_and_disable_irq() -> bool {
    let enabled = are_interrupts_enabled();
    if enabled {
        cli();
    }
    enabled
}

/// 根据先前保存的状态恢复中断开关。
#[inline]
pub fn restore_irq(was_enabled: bool) {
    if was_enabled {
        sti();
    }
}

/// 返回系统单调时钟滴答（100 Hz）。
#[inline]
pub fn mono_ticks() -> u64 {
    pit::ticks()
}

/// 返回近似每毫秒计时周期数（已标定按 PIT 结果换算，未标定按 5.0 GHz 保守兜底）。
#[inline]
pub fn tsc_per_ms() -> u64 {
    if pit::is_calibrated() {
        (pit::tsc_per_tick() / 10).max(100_000)
    } else {
        5_000_000
    }
}

/// 返回系统频标与单调时钟信息 `(clock_khz, mono_ticks, pit_hz, calibrated)`。
#[inline]
pub fn clock_info() -> (u64, u64, u32, bool) {
    let (khz, cal) = pit::tsc_khz();
    (khz, pit::ticks(), pit::PIT_FREQ_HZ as u32, cal)
}

/// 读取单调硬件周期计数（非序列化快速路径 `RDTSC`）。
#[inline]
pub fn read_cycles() -> u64 {
    cpu::rdtsc()
}

/// 读取序列化硬件周期计数（`lfence; rdtsc; lfence`）。
#[inline]
pub fn read_cycles_ordered() -> u64 {
    cpu::rdtsc_ordered()
}

/// 读取跨核同步单调硬件时钟（x86_64 下为不变频率 `rdtsc_ordered`）。
#[inline]
pub fn read_sync_time() -> u64 {
    cpu::rdtsc_ordered()
}

/// MMIO / DMA 内存序全屏障。
#[inline]
pub fn mmio_fence() {
    fence(Ordering::SeqCst);
}

/// 向指定在线逻辑 CPU 发送单播重调度 IPI (`VEC_IPI_RESCHED`)。
#[inline]
pub fn send_resched_ipi(target_cpu: usize) {
    if !apic::is_enabled() {
        return;
    }
    if let Some(pcpu) = crate::arch::percpu::get(target_cpu)
        && pcpu.online.load(Ordering::Acquire)
    {
        apic::send_ipi(pcpu.lapic_id, idt::VEC_IPI_RESCHED);
    }
}

/// 在内核 Panic 路径向所有其他在线兄弟核广播停机 IPI (`VEC_IPI_HALT`)。
#[inline]
pub fn send_halt_ipi() {
    if smp::online_cpu_count() > 1 && apic::is_enabled() {
        apic::send_ipi_all_excluding_self_panic(idt::VEC_IPI_HALT);
    }
}

/// 同步更新当前 CPU 的内核特权栈顶（`TSS.rsp0` + `PerCpu.kernel_rsp0`）。
///
/// # Safety
/// 调用方必须保证 `stack_top` 为 16 字节对齐的合法已映射内核栈顶且处于关中断临界区。
#[inline]
pub unsafe fn set_kernel_stack(stack_top: u64) {
    unsafe {
        gdt::set_kernel_stack(stack_top);
        syscall::set_kernel_stack(stack_top);
    }
}

/// 读取当前硬件栈指针寄存器 (`%rsp`)。
#[inline]
pub fn current_stack_ptr() -> u64 {
    let rsp: u64;
    unsafe {
        asm!("mov {}, rsp", out(reg) rsp, options(nomem, nostack, preserves_flags));
    }
    rsp
}

/// 向指定 x86 I/O 端口写入 1 字节。
#[inline]
pub unsafe fn outb(port: u16, value: u8) {
    unsafe {
        asm!(
            "out dx, al",
            in("dx") port,
            in("al") value,
            options(nomem, nostack, preserves_flags)
        );
    }
}

/// 从指定 x86 I/O 端口读取 1 字节。
#[inline]
pub unsafe fn inb(port: u16) -> u8 {
    let value: u8;
    unsafe {
        asm!(
            "in al, dx",
            out("al") value,
            in("dx") port,
            options(nomem, nostack, preserves_flags)
        );
    }
    value
}

/// 向指定 x86 I/O 端口写入 2 字节（16-bit，供 ATA PIO 数据端口使用）。
#[inline]
pub unsafe fn outw(port: u16, value: u16) {
    unsafe {
        asm!(
            "out dx, ax",
            in("dx") port,
            in("ax") value,
            options(nomem, nostack, preserves_flags)
        );
    }
}

/// 从指定 x86 I/O 端口读取 2 字节（16-bit，供 ATA PIO 数据端口使用）。
#[inline]
pub unsafe fn inw(port: u16) -> u16 {
    let value: u16;
    unsafe {
        asm!(
            "in ax, dx",
            out("ax") value,
            in("dx") port,
            options(nomem, nostack, preserves_flags)
        );
    }
    value
}

/// 向指定 x86 I/O 端口写入 4 字节（32-bit，供 PCI Configuration Space `0xCF8`/`0xCFC` 使用）。
#[inline]
pub unsafe fn outl(port: u16, value: u32) {
    unsafe {
        asm!(
            "out dx, eax",
            in("dx") port,
            in("eax") value,
            options(nomem, nostack, preserves_flags)
        );
    }
}

/// 从指定 x86 I/O 端口读取 4 字节（32-bit，供 PCI Configuration Space `0xCF8`/`0xCFC` 使用）。
#[inline]
pub unsafe fn inl(port: u16) -> u32 {
    let value: u32;
    unsafe {
        asm!(
            "in eax, dx",
            out("eax") value,
            in("dx") port,
            options(nomem, nostack, preserves_flags)
        );
    }
    value
}

/// 传统 x86 I/O 总线微小延迟（向 POST 诊断端口 `0x80` 写入 0），用于 8259A PIC 编程时序。
#[inline]
pub unsafe fn io_wait() {
    unsafe {
        outb(0x80, 0);
    }
}
