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
#[cfg(target_arch = "riscv64")]
use core::sync::atomic::AtomicU64;

#[cfg(target_arch = "x86_64")]
use crate::arch::{inb, outb};
use crate::sync::IrqSpinLock;

/// COM1 串口基址（x86_64 端口 I/O）。
#[cfg(target_arch = "x86_64")]
const COM1_PORT: u16 = 0x3F8;

/// QEMU `virt` ns16550a MMIO UART 物理基址（RISC-V 64）。
#[cfg(target_arch = "riscv64")]
pub const RV64_UART0_PHYS: u64 = 0x1000_0000;

/// RISC-V 64 当前活跃的 ns16550a MMIO 虚拟基址（`0` 表示尚未映射，回退 OpenSBI 控制台）。
#[cfg(target_arch = "riscv64")]
static UART_MMIO_BASE: AtomicU64 = AtomicU64::new(0);

#[inline]
unsafe fn uart_read(off: u16) -> u8 {
    #[cfg(target_arch = "x86_64")]
    {
        unsafe { inb(COM1_PORT + off) }
    }
    #[cfg(target_arch = "riscv64")]
    {
        let base = UART_MMIO_BASE.load(Ordering::Acquire);
        if base == 0 {
            return 0xFF;
        }
        unsafe { core::ptr::read_volatile((base + off as u64) as *const u8) }
    }
}

#[inline]
unsafe fn uart_write(off: u16, val: u8) {
    #[cfg(target_arch = "x86_64")]
    {
        unsafe { outb(COM1_PORT + off, val) }
    }
    #[cfg(target_arch = "riscv64")]
    {
        let base = UART_MMIO_BASE.load(Ordering::Acquire);
        if base != 0 {
            unsafe {
                core::ptr::write_volatile((base + off as u64) as *mut u8, val);
            }
        }
    }
}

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

/// RV64 中断驱动接收环形缓冲（供 PLIC IRQ 10 排空 ns16550a RX FIFO，杜绝电平中断风暴）。
#[cfg(target_arch = "riscv64")]
struct RxRing {
    buf: [u8; 128],
    head: usize,
    tail: usize,
}

#[cfg(target_arch = "riscv64")]
impl RxRing {
    const fn new() -> Self {
        Self {
            buf: [0; 128],
            head: 0,
            tail: 0,
        }
    }

    fn push(&mut self, b: u8) {
        let next = (self.head + 1) & 127;
        if next != self.tail {
            self.buf[self.head] = b;
            self.head = next;
        }
    }

    fn pop(&mut self) -> Option<u8> {
        if self.head == self.tail {
            None
        } else {
            let b = self.buf[self.tail];
            self.tail = (self.tail + 1) & 127;
            Some(b)
        }
    }
}

#[cfg(target_arch = "riscv64")]
static RX_RING: IrqSpinLock<RxRing> = IrqSpinLock::new(RxRing::new());

/// PLIC UART0 IRQ 10 中断回调：排空 ns16550a 接收 FIFO 并存入环形缓冲。
#[cfg(target_arch = "riscv64")]
pub fn on_rx_irq() -> bool {
    if !SERIAL_AVAILABLE.load(Ordering::Acquire) || UART_MMIO_BASE.load(Ordering::Acquire) == 0 {
        return false;
    }
    let mut got_any = false;
    let mut ring = RX_RING.lock();
    for _ in 0..64 {
        let lsr = unsafe { uart_read(5) };
        if lsr == 0xFF || (lsr & 0x01) == 0 {
            break;
        }
        let b = unsafe { uart_read(0) };
        ring.push(b);
        got_any = true;
    }
    got_any
}

/// 探测并初始化标准 16550 UART（x86_64 COM1 `0x3F8` / RV64 `0x1000_0000` MMIO ns16550a）为 115200 bps、8N1、FIFO 启用模式。
///
/// 若检测到浮空总线、Scratch 寄存器不可读写或 Loopback 自检失败，则将串口标记为不可用，
/// 后续写入与接收操作将零延迟静默跳过。
pub fn init() {
    SERIAL_AVAILABLE.store(false, Ordering::Release);
    TX_CONSECUTIVE_TIMEOUTS.store(0, Ordering::Release);

    #[cfg(target_arch = "riscv64")]
    {
        // 启动早期（VMM 尚未建立显式 MMIO 映射前）优先使用 OpenSBI 调试控制台输出，
        // 待 `mm::init()` 建立 `RV64_UART_MMIO_VA` 后由 `activate_mmio_uart()` 无缝切至 ns16550a MMIO。
        UART_MMIO_BASE.store(0, Ordering::Release);
        SERIAL_AVAILABLE.store(true, Ordering::Release);
        return;
    }

    #[cfg(target_arch = "x86_64")]
    init_16550_hw();
}

/// 在 VMM 完成 `RV64_UART_MMIO_VA` 映射后启用 QEMU `virt` `ns16550a` (`0x1000_0000`) MMIO 串口收发。
#[cfg(target_arch = "riscv64")]
pub fn activate_mmio_uart(mmio_va: u64) {
    let _guard = SERIAL_LOCK.lock();
    UART_MMIO_BASE.store(mmio_va, Ordering::Release);
    TX_CONSECUTIVE_TIMEOUTS.store(0, Ordering::Release);
    unsafe {
        // 仅在检测到非浮空总线时初始化 ns16550a 并启用接收中断 (IER bit 0)
        if uart_read(5) == 0xFF {
            UART_MMIO_BASE.store(0, Ordering::Release);
            return;
        }
        // 关闭中断 -> 8N1 -> 启用并清空 FIFO -> 开启接收数据就绪中断 (RDAI, bit 0)
        uart_write(1, 0x00);
        uart_write(3, 0x03);
        uart_write(2, 0xC7);
        uart_write(4, 0x0F);
        uart_write(1, 0x01);
    }
    SERIAL_AVAILABLE.store(true, Ordering::Release);
}

#[cfg(target_arch = "x86_64")]
fn init_16550_hw() {
    unsafe {
        // 1. 拒绝浮空总线（未挂载 UART 时 I/O 读取通常返回 0xFF）
        if uart_read(5) == 0xFF {
            return;
        }

        // 2. 验证 16550 Scratch 寄存器 (COM1 + 7) 可读写
        uart_write(7, 0xA5);
        if uart_read(7) != 0xA5 {
            return;
        }
        uart_write(7, 0x5A);
        if uart_read(7) != 0x5A {
            return;
        }

        // 3. 关闭全部串口中断
        uart_write(1, 0x00);
        // 4. 开启 DLAB（除数锁存访问位），配置波特率分频器
        uart_write(3, 0x80);
        // 5. 分频值 = 1 -> 115200 bps（低字节、高字节）
        uart_write(0, 0x01);
        uart_write(1, 0x00);
        // 6. 关闭 DLAB，设置 8 位数据位、无校验、1 位停止位 (8N1)
        uart_write(3, 0x03);
        // 7. 启用并清空收发 FIFO（14 字节触发阈值）
        uart_write(2, 0xC7);

        // 8. 标准 16550 Loopback 自检：MCR = 0x1E，发送 0xAE 并校验回环接收字节
        uart_write(4, 0x1E);
        uart_write(0, 0xAE);

        let mut loopback_ok = false;
        for _ in 0..TX_WAIT_LIMIT {
            let lsr = uart_read(5);
            if lsr == 0xFF {
                break;
            }
            if (lsr & 0x01) != 0 {
                loopback_ok = uart_read(0) == 0xAE;
                break;
            }
            core::hint::spin_loop();
        }

        if !loopback_ok {
            uart_write(4, 0x00);
            return;
        }

        // 9. 退出 Loopback，置位 DTR / RTS / OUT1 / OUT2 (0x0F)，进入正常工作模式
        uart_write(4, 0x0F);
    }

    SERIAL_AVAILABLE.store(true, Ordering::Release);
}

/// 返回 COM1 串口当前是否可用。
#[inline]
pub fn is_available() -> bool {
    SERIAL_AVAILABLE.load(Ordering::Acquire)
}

/// 非阻塞读取一个串口输入字节（若无 UART 或接收缓冲为空立即返回 `None`）。
#[cfg_attr(feature = "qemu-test", allow(dead_code))]
pub fn try_read_byte() -> Option<u8> {
    if !SERIAL_AVAILABLE.load(Ordering::Acquire) {
        return None;
    }
    #[cfg(target_arch = "riscv64")]
    {
        if let Some(b) = RX_RING.lock().pop() {
            return Some(b);
        }
    }
    let _guard = SERIAL_LOCK.lock();
    unsafe {
        let lsr = uart_read(5);
        if lsr == 0xFF || (lsr & 0x01) == 0 {
            return None;
        }
        Some(uart_read(0))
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
    #[cfg(target_arch = "riscv64")]
    {
        if UART_MMIO_BASE.load(Ordering::Acquire) == 0 {
            crate::arch::riscv64::sbi::debug_console_write_byte(byte);
            return true;
        }
    }
    unsafe {
        let mut ready = false;
        for _ in 0..TX_WAIT_LIMIT {
            let lsr = uart_read(5);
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
            uart_write(0, byte);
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
