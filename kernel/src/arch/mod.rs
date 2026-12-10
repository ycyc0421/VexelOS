//! x86_64 体系结构底层抽象与硬件控制子系统。
//!
//! 包含：
//! - [`cpu`]：CPUID 特性探测、控制寄存器/MSR 启用（NXE/WP/PGE/SMEP/PCIDE）与 RDTSC 计数；
//! - [`gdt`]：兼容 `SYSRET` 选择子排布的 64-bit GDT 与 IST1/IST2/IST3 TSS；
//! - [`idt`]：256 项 64-bit IDT、统一 `TrapFrame` 裸汇编入口、异常与 `#PF` 按需调页分发；
//! - [`pic`]：双 8259A PIC 重映射（`0x20..0x2F`）及伪中断（IRQ7/IRQ15）处理；
//! - [`pit`]：100 Hz PIT Channel 0 系统时钟与 RDTSC 频率标定。

pub mod acpi;
pub mod apic;
pub mod cpu;
pub mod gdt;
pub mod idt;
pub mod percpu;
pub mod pic;
pub mod pit;
pub mod random;
pub mod smp;
pub mod syscall;

use core::arch::asm;
use core::sync::atomic::{Ordering, compiler_fence};

/// RFLAGS 中断使能位 (`IF`, bit 9)。
const RFLAGS_IF: u64 = 1 << 9;

/// 关闭本地可屏蔽外部中断 (`cli`)。
///
/// 移除 `nomem` 并配对 `SeqCst` 编译器屏障，防止 LLVM 将自旋锁/中断深度读写重排到 `cli` 之前。
#[inline]
pub fn cli() {
    compiler_fence(Ordering::SeqCst);
    unsafe {
        asm!("cli", options(nostack, preserves_flags));
    }
    compiler_fence(Ordering::SeqCst);
}

/// 开启本地可屏蔽外部中断 (`sti`)。
///
/// 移除 `nomem` 并配对 `SeqCst` 编译器屏障，防止 LLVM 将临界区内存访问下沉到 `sti` 之后。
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
#[allow(dead_code)]
pub fn hlt() {
    compiler_fence(Ordering::SeqCst);
    unsafe {
        asm!("hlt", options(nostack, preserves_flags));
    }
    compiler_fence(Ordering::SeqCst);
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
