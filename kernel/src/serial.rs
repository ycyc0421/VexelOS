//! 标准 16550 UART COM1 (`0x3F8`) 串口驱动模块。
//!
//! 该模块通过 x86 I/O 端口直接操作标准 COM1 串口控制器，提供无堆分配的
//! `core::fmt::Write` 实现与 `serial_print!` / `serial_println!` 宏。
//!
//! 兼容性与 VMware 安全说明：
//! - 仅依赖 PC 兼容标准 COM1 端口 (`0x3F8..=0x3FF`)，不依赖 VirtIO。
//! - 初始化阶段主动检测浮空总线（`LSR == 0xFF`）、Scratch 寄存器（`0x3FF`）读写
//!   以及 16550 Loopback 自检；若未检测到可用 UART（例如未挂载虚拟串口的 VMware），
//!   后续所有串口输出立即零延迟返回，绝不阻塞启动。
//! - 发送等待 LSR THRE 标志时显式拒绝 `0xFF` 浮空总线并设置有限自旋上限，超时直接丢弃该字节。

use core::arch::asm;
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, Ordering};

/// COM1 串口基址。
const COM1_PORT: u16 = 0x3F8;

/// 发送/回环等待的最大自旋次数（防止无串口或阻塞时死等）。
const TX_WAIT_LIMIT: usize = 10_000;

/// 标记 COM1 UART 是否已通过硬件探测并处于可用状态。
static SERIAL_AVAILABLE: AtomicBool = AtomicBool::new(false);

/// 向指定 x86 I/O 端口写入 1 字节。
#[inline]
unsafe fn outb(port: u16, value: u8) {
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
unsafe fn inb(port: u16) -> u8 {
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

/// 探测并初始化标准 COM1 (`0x3F8`) 16550 UART 为 115200 bps、8N1、FIFO 启用模式。
///
/// 若检测到浮空总线、Scratch 寄存器不可读写或 Loopback 自检失败，则将串口标记为不可用，
/// 后续写入操作将零延迟静默跳过。
pub fn init() {
    SERIAL_AVAILABLE.store(false, Ordering::Release);

    unsafe {
        // 1. 拒绝浮空总线（未挂载 UART 时 I/O 读取通常返回 0xFF）
        if inb(COM1_PORT + 5) == 0xFF {
            return;
        }

        // 2. 验证 16550 Scratch 寄存器 (COM1 + 7) 可读写
        outb(COM1_PORT + 7, 0xA5);
        if inb(COM1_PORT + 7) != 0xA5 {
            return;
        }
        outb(COM1_PORT + 7, 0x5A);
        if inb(COM1_PORT + 7) != 0x5A {
            return;
        }

        // 3. 关闭全部串口中断
        outb(COM1_PORT + 1, 0x00);
        // 4. 开启 DLAB（除数锁存访问位），配置波特率分频器
        outb(COM1_PORT + 3, 0x80);
        // 5. 分频值 = 1 -> 115200 bps（低字节、高字节）
        outb(COM1_PORT, 0x01);
        outb(COM1_PORT + 1, 0x00);
        // 6. 关闭 DLAB，设置 8 位数据位、无校验、1 位停止位 (8N1)
        outb(COM1_PORT + 3, 0x03);
        // 7. 启用并清空收发 FIFO（14 字节触发阈值）
        outb(COM1_PORT + 2, 0xC7);

        // 8. 标准 16550 Loopback 自检：MCR = 0x1E，发送 0xAE 并校验回环接收字节
        outb(COM1_PORT + 4, 0x1E);
        outb(COM1_PORT, 0xAE);

        let mut loopback_ok = false;
        for _ in 0..TX_WAIT_LIMIT {
            let lsr = inb(COM1_PORT + 5);
            if lsr == 0xFF {
                break;
            }
            if (lsr & 0x01) != 0 {
                loopback_ok = inb(COM1_PORT) == 0xAE;
                break;
            }
            core::hint::spin_loop();
        }

        if !loopback_ok {
            outb(COM1_PORT + 4, 0x00);
            return;
        }

        // 9. 退出 Loopback，置位 DTR / RTS / OUT1 / OUT2 (0x0F)，进入正常工作模式
        outb(COM1_PORT + 4, 0x0F);
    }

    SERIAL_AVAILABLE.store(true, Ordering::Release);
}

/// 返回 COM1 串口当前是否可用。
#[inline]
pub fn is_available() -> bool {
    SERIAL_AVAILABLE.load(Ordering::Acquire)
}

/// 通过 COM1 串口发送单个字节。
///
/// 若 COM1 未检测到，则立即返回；若等待发送缓冲区空闲超时或检测到浮空总线 (`0xFF`)，
/// 则优雅丢弃该字节以避免卡死。
pub fn write_byte(byte: u8) {
    if !SERIAL_AVAILABLE.load(Ordering::Acquire) {
        return;
    }
    unsafe {
        // 等待 LSR bit 5 (Transmitter Holding Register Empty) 置位，并拒绝 0xFF 浮空总线
        let mut ready = false;
        for _ in 0..TX_WAIT_LIMIT {
            let lsr = inb(COM1_PORT + 5);
            if lsr != 0xFF && (lsr & 0x20) != 0 {
                ready = true;
                break;
            }
            core::hint::spin_loop();
        }
        if ready {
            outb(COM1_PORT, byte);
        }
    }
}

/// 串口格式化写入器。
pub struct SerialWriter;

impl Write for SerialWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if !SERIAL_AVAILABLE.load(Ordering::Acquire) {
            return Ok(());
        }
        for &b in s.as_bytes() {
            if b == b'\n' {
                write_byte(b'\r');
            }
            write_byte(b);
        }
        Ok(())
    }
}

/// 内部格式化输出辅助函数，供宏调用。
#[doc(hidden)]
pub fn _print(args: fmt::Arguments<'_>) {
    if !SERIAL_AVAILABLE.load(Ordering::Acquire) {
        return;
    }
    let mut writer = SerialWriter;
    let _ = writer.write_fmt(args);
}

/// 向 COM1 串口格式化输出文本（不自动换行）。
#[macro_export]
macro_rules! serial_print {
    ($($arg:tt)*) => {
        $crate::serial::_print(core::format_args!($($arg)*))
    };
}

/// 向 COM1 串口格式化输出一行文本（自动附加 `\r\n`）。
#[macro_export]
macro_rules! serial_println {
    () => {
        $crate::serial_print!("\n")
    };
    ($($arg:tt)*) => {
        $crate::serial::_print(core::format_args!("{}\n", core::format_args!($($arg)*)))
    };
}
