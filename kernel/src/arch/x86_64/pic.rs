//! 双 8259A 可编程中断控制器（PIC）驱动模块。
//!
//! 符合 IBM PC / VMware 标准硬件规范：
//! - 将主片重映射至向量 `0x20..=0x27`（IRQ0..IRQ7），从片重映射至 `0x28..=0x2F`（IRQ8..IRQ15），
//!   彻底消除与 x86_64 CPU 异常向量 `0x00..=0x1F` 的冲突；
//! - 屏蔽除 IRQ0（PIT 时钟）与 IRQ1（PS/2 键盘）外的全部外部中断线；
//! - 精确识别并安全处理 IRQ7 与 IRQ15 伪中断（Spurious IRQ），防止错误发送 EOI。

use core::sync::atomic::{AtomicU64, Ordering};

use crate::arch::{inb, io_wait, outb};

/// 主片 PIC 命令/状态端口。
const PIC1_CMD: u16 = 0x20;
/// 主片 PIC 数据/IMR 端口。
const PIC1_DATA: u16 = 0x21;
/// 从片 PIC 命令/状态端口。
const PIC2_CMD: u16 = 0xA0;
/// 从片 PIC 数据/IMR 端口。
const PIC2_DATA: u16 = 0xA1;

/// 主片重映射起始中断向量（32）。
pub const PIC1_OFFSET: u8 = 0x20;
/// 从片重映射起始中断向量（40）。
pub const PIC2_OFFSET: u8 = 0x28;

const ICW1_ICW4: u8 = 0x01;
const ICW1_INIT: u8 = 0x10;
const ICW4_8086: u8 = 0x01;

const PIC_EOI: u8 = 0x20;
const PIC_READ_ISR: u8 = 0x0B;

static SPURIOUS_IRQ_COUNT: AtomicU64 = AtomicU64::new(0);

/// 初始化并重映射双 8259A PIC 至向量 `0x20..=0x2F`，仅开放 IRQ0（PIT）与 IRQ1（PS/2）。
pub fn init() {
    unsafe {
        // ICW1: 启动级联初始化序列并声明需要 ICW4
        outb(PIC1_CMD, ICW1_INIT | ICW1_ICW4);
        io_wait();
        outb(PIC2_CMD, ICW1_INIT | ICW1_ICW4);
        io_wait();

        // ICW2: 配置主/从片向量偏移
        outb(PIC1_DATA, PIC1_OFFSET);
        io_wait();
        outb(PIC2_DATA, PIC2_OFFSET);
        io_wait();

        // ICW3: 主片 IRQ2 级联从片 (0x04)，从片级联标识号为 2 (0x02)
        outb(PIC1_DATA, 0x04);
        io_wait();
        outb(PIC2_DATA, 0x02);
        io_wait();

        // ICW4: 8086/88 模式
        outb(PIC1_DATA, ICW4_8086);
        io_wait();
        outb(PIC2_DATA, ICW4_8086);
        io_wait();

        // 仅解除 IRQ0 (bit 0) 与 IRQ1 (bit 1) 屏蔽，其余全部屏蔽（0xFC / 0xFF）
        outb(PIC1_DATA, 0xFC);
        io_wait();
        outb(PIC2_DATA, 0xFF);
        io_wait();
    }
}

/// 屏蔽双 8259A PIC 全部 16 条外部 IRQ 中断线（向主/从片 IMR 写入 `0xFF`），用于切换至 xAPIC + IOAPIC 模式。
pub fn disable_all() {
    unsafe {
        outb(PIC1_DATA, 0xFF);
        io_wait();
        outb(PIC2_DATA, 0xFF);
        io_wait();
    }
}

/// 解除单条 8259A PIC 外部中断线屏蔽（仅在未启用 xAPIC + IOAPIC 回退模式下由已探测外设调用，例如 COM2 IRQ 3）。
pub fn unmask_irq(irq: u8) {
    unsafe {
        if irq < 8 {
            let mask = inb(PIC1_DATA) & !(1u8 << irq);
            outb(PIC1_DATA, mask);
            io_wait();
        } else if irq < 16 {
            let mask = inb(PIC2_DATA) & !(1u8 << (irq - 8));
            outb(PIC2_DATA, mask);
            io_wait();
        }
    }
}

/// 读取主片当前 In-Service Register (ISR)。
#[inline]
fn read_master_isr() -> u8 {
    unsafe {
        outb(PIC1_CMD, PIC_READ_ISR);
        inb(PIC1_CMD)
    }
}

/// 读取从片当前 In-Service Register (ISR)。
#[inline]
fn read_slave_isr() -> u8 {
    unsafe {
        outb(PIC2_CMD, PIC_READ_ISR);
        inb(PIC2_CMD)
    }
}

/// 检查指定 IRQ（`0..=15`）是否为 8259A 伪中断（IRQ7 / IRQ15）。
///
/// 若确认为伪中断：
/// - IRQ7：不向任何 PIC 发送 EOI；
/// - IRQ15：仅向主片发送 EOI（清除主片 IRQ2 级联位），不向从片发送 EOI。
/// 返回 `true` 表示本次为伪中断，调用方应直接返回。
pub fn handle_spurious(irq: u8) -> bool {
    if irq == 7 {
        if (read_master_isr() & (1 << 7)) == 0 {
            SPURIOUS_IRQ_COUNT.fetch_add(1, Ordering::Relaxed);
            return true;
        }
    } else if irq == 15 {
        if (read_slave_isr() & (1 << 7)) == 0 {
            SPURIOUS_IRQ_COUNT.fetch_add(1, Ordering::Relaxed);
            unsafe {
                outb(PIC1_CMD, PIC_EOI);
            }
            return true;
        }
    }
    false
}

/// 向对应 8259A PIC 发送中断结束信号（EOI）。
#[inline]
pub fn send_eoi(irq: u8) {
    unsafe {
        if irq >= 8 {
            outb(PIC2_CMD, PIC_EOI);
        }
        outb(PIC1_CMD, PIC_EOI);
    }
}

/// 返回自启动以来检测并过滤的伪中断总数。
#[inline]
#[allow(dead_code)]
pub fn spurious_count() -> u64 {
    SPURIOUS_IRQ_COUNT.load(Ordering::Relaxed)
}
