//! 标准 16550 UART COM1 (`0x3F8`) 串口驱动模块。
//!
//! 该模块通过 x86 I/O 端口直接操作标准 COM1 串口控制器，提供中断安全（[`IrqSpinLock`]）、
//! 无堆分配的 `core::fmt::Write` 实现、`serial_print!` / `serial_println!` 宏，以及
//! 非阻塞串口接收轮询 [`try_read_byte`]（供 M1 Shell 作为 PS/2 键盘之外的辅助输入）。
//!
//! 兼容性与 VMware 安全说明：
//! - 仅依赖 PC 兼容标准 COM1 端口 (`0x3F8..=0x3FF`)，不依赖 VirtIO。
//! - 初始化阶段主动检测浮空总线（`LSR == 0xFF`）、Scratch 寄存器（`0x3FF`）读写
//!   以及 16550 Loopback 自检；若未检测到可用 UART（例如未挂载虚拟串口的 VMware 或 `-serial none`），
//!   后续所有串口输出与接收轮询立即零延迟返回，绝不阻塞启动。
//! - 发送等待 LSR THRE 标志时显式拒绝 `0xFF` 浮空总线并设置有限自旋上限；若虚拟 COM1 后端阻塞导致
//!   连续多次发送超时，自动触发熔断器关闭串口输出，防止在 VMware 上引发百万次 VM-exit 假死。

use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::arch::{inb, outb};
use crate::sync::IrqSpinLock;

/// COM1 串口基址。
const COM1_PORT: u16 = 0x3F8;

/// 发送/回环等待的最大自旋次数（防止无串口或阻塞时死等）。
const TX_WAIT_LIMIT: usize = 10_000;

/// 连续 TX 超时熔断阈值：达到该值后自动熔断关闭串口发送，避免阻塞控制台/Shell。
pub const TX_CIRCUIT_BREAKER_THRESHOLD: u32 = 8;

/// 标记 COM1 UART 是否已通过硬件探测并处于可用状态。
static SERIAL_AVAILABLE: AtomicBool = AtomicBool::new(false);

/// 连续 TX 发送超时计数（任意一次成功发送立即归零）。
static TX_CONSECUTIVE_TIMEOUTS: AtomicU32 = AtomicU32::new(0);

/// 串口输出互斥锁（保存并屏蔽中断，避免中断上下文与主循环日志交错或死锁）。
static SERIAL_LOCK: IrqSpinLock<()> = IrqSpinLock::new(());

/// 探测并初始化标准 COM1 (`0x3F8`) 16550 UART 为 115200 bps、8N1、FIFO 启用模式。
///
/// 若检测到浮空总线、Scratch 寄存器不可读写或 Loopback 自检失败，则将串口标记为不可用，
/// 后续写入与接收操作将零延迟静默跳过。
pub fn init() {
    SERIAL_AVAILABLE.store(false, Ordering::Release);
    TX_CONSECUTIVE_TIMEOUTS.store(0, Ordering::Release);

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

/// 非阻塞读取一个 COM1 串口输入字节（若无 UART 或接收缓冲为空立即返回 `None`）。
#[cfg_attr(feature = "qemu-test", allow(dead_code))]
pub fn try_read_byte() -> Option<u8> {
    if !SERIAL_AVAILABLE.load(Ordering::Acquire) {
        return None;
    }
    let _guard = SERIAL_LOCK.lock();
    unsafe {
        let lsr = inb(COM1_PORT + 5);
        if lsr == 0xFF || (lsr & 0x01) == 0 {
            return None;
        }
        Some(inb(COM1_PORT))
    }
}

/// 串口 TX 熔断器纯状态机推进函数（返回 `true` 表示本次触发熔断）。
///
/// - `tx_ready == true`：发送成功，连续超时计数归零；
/// - `tx_ready == false`：连续超时计数递增，达到 [`TX_CIRCUIT_BREAKER_THRESHOLD`] 时自动置
///   `available = false` 熔断后续输出。
#[inline]
pub fn advance_tx_breaker_state(
    consecutive_timeouts: &AtomicU32,
    available: &AtomicBool,
    tx_ready: bool,
) -> bool {
    if tx_ready {
        if consecutive_timeouts.load(Ordering::Relaxed) != 0 {
            consecutive_timeouts.store(0, Ordering::Relaxed);
        }
        false
    } else {
        let count = consecutive_timeouts.fetch_add(1, Ordering::AcqRel).saturating_add(1);
        if count >= TX_CIRCUIT_BREAKER_THRESHOLD {
            available.store(false, Ordering::Release);
            true
        } else {
            false
        }
    }
}

/// 内部无锁发送单个字节（调用方须已持有 `SERIAL_LOCK` 或处于 Panic 兜底路径）。
/// 返回 `true` 表示串口仍可用，`false` 表示已熔断应立刻中止剩余字符遍历。
#[inline]
fn write_byte_unlocked(byte: u8) -> bool {
    if !SERIAL_AVAILABLE.load(Ordering::Acquire) {
        return false;
    }
    unsafe {
        let mut ready = false;
        for _ in 0..TX_WAIT_LIMIT {
            let lsr = inb(COM1_PORT + 5);
            if lsr == 0xFF {
                break;
            }
            if (lsr & 0x20) != 0 {
                ready = true;
                break;
            }
            core::hint::spin_loop();
        }
        if ready {
            outb(COM1_PORT, byte);
            advance_tx_breaker_state(&TX_CONSECUTIVE_TIMEOUTS, &SERIAL_AVAILABLE, true);
            true
        } else {
            !advance_tx_breaker_state(&TX_CONSECUTIVE_TIMEOUTS, &SERIAL_AVAILABLE, false)
        }
    }
}

/// 通过 COM1 串口发送单个字节（中断安全）。
#[allow(dead_code)]
pub fn write_byte(byte: u8) {
    if !SERIAL_AVAILABLE.load(Ordering::Acquire) {
        return;
    }
    let _guard = SERIAL_LOCK.lock();
    let _ = write_byte_unlocked(byte);
}

/// 向 COM1 串口写入字符串，并自动剥离 ANSI CSI (`\x1b[...m`) 颜色转义序列，
/// 保持自动化冒烟与串口日志纯文本可读（常规路径严格持有 `SERIAL_LOCK.lock()` 消除无锁并发穿透）。
pub fn write_str_plain(s: &str) {
    if !SERIAL_AVAILABLE.load(Ordering::Acquire) {
        return;
    }
    let _guard = SERIAL_LOCK.lock();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if !SERIAL_AVAILABLE.load(Ordering::Acquire) {
            return;
        }
        if bytes[i] == 0x1B && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
            i += 2;
            while i < bytes.len() && !(bytes[i] >= 0x40 && bytes[i] <= 0x7E) {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            continue;
        }
        let b = bytes[i];
        if b == b'\n' && !write_byte_unlocked(b'\r') {
            return;
        }
        if !write_byte_unlocked(b) {
            return;
        }
        i += 1;
    }
}

/// 串口格式化写入器（供内部持锁路径使用）。
struct SerialWriterUnlocked;

impl Write for SerialWriterUnlocked {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for &b in s.as_bytes() {
            if !SERIAL_AVAILABLE.load(Ordering::Acquire) {
                break;
            }
            if b == b'\n' && !write_byte_unlocked(b'\r') {
                break;
            }
            if !write_byte_unlocked(b) {
                break;
            }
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
    // 使用 try_lock 防止在 Panic/异常路径中若恰巧在持锁点崩溃而发生自旋死锁
    let _guard = SERIAL_LOCK.try_lock();
    let mut writer = SerialWriterUnlocked;
    let _ = writer.write_fmt(args);
}

/// 完全无锁、不触碰 `IRQ_DISABLE_DEPTH` 的底层诊断串口输出（专供 `#NMI`/`#MC`/`#DF` IST 异常路径使用）。
pub fn write_diag_raw(args: fmt::Arguments<'_>) {
    if !SERIAL_AVAILABLE.load(Ordering::Acquire) {
        return;
    }
    let mut writer = SerialWriterUnlocked;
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
