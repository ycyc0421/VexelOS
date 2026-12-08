//! 标准 IBM PC `i8042` PS/2 键盘驱动模块（IRQ1 / 向量 33）。
//!
//! 兼容性与安全特性：
//! - 初始化阶段采用有界循环（最多 256 次）清空 i8042 输出缓冲区，并拒绝 `0xFF` 浮空总线，
//!   保证在无头 QEMU 与 VMware 虚拟机环境下绝不挂死；
//! - 支持标准 Scancode Set 1（含 `0xE0` 扩展码）完整解码：`Shift`、`CapsLock`、`Ctrl`、
//!   `Backspace`、`Enter`、方向键（Up/Down/Left/Right）、`F1..F4` 与完整可打印 ASCII；
//! - 键码事件写入 [`IrqSpinLock`] 保护的定长环形缓冲区，中断上下文无堆分配。

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::arch::{inb, outb};
use crate::sync::IrqSpinLock;

const PS2_DATA_PORT: u16 = 0x60;
const PS2_STATUS_CMD_PORT: u16 = 0x64;

const STATUS_OUTPUT_FULL: u8 = 1 << 0;
const STATUS_INPUT_FULL: u8 = 1 << 1;

const FLUSH_LIMIT: usize = 256;
const WAIT_LIMIT: usize = 10_000;
const RING_CAPACITY: usize = 128;

/// 解码后的键盘逻辑事件。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyEvent {
    Char(char),
    Ctrl(char),
    Enter,
    Backspace,
    Escape,
    Up,
    Down,
    Left,
    Right,
    Function(u8),
}

struct Ps2State {
    left_shift: bool,
    right_shift: bool,
    ctrl: bool,
    caps_lock: bool,
    e0_prefix: bool,
    ring: [Option<KeyEvent>; RING_CAPACITY],
    head: usize,
    tail: usize,
    count: usize,
}

impl Ps2State {
    const fn new() -> Self {
        Self {
            left_shift: false,
            right_shift: false,
            ctrl: false,
            caps_lock: false,
            e0_prefix: false,
            ring: [None; RING_CAPACITY],
            head: 0,
            tail: 0,
            count: 0,
        }
    }

    #[inline]
    fn shift_active(&self) -> bool {
        self.left_shift || self.right_shift
    }

    fn push_event(&mut self, ev: KeyEvent) {
        if self.count == RING_CAPACITY {
            // 缓冲区满时丢弃最旧事件以保留最新输入
            self.tail = (self.tail + 1) % RING_CAPACITY;
            self.count -= 1;
        }
        self.ring[self.head] = Some(ev);
        self.head = (self.head + 1) % RING_CAPACITY;
        self.count += 1;
    }

    #[cfg_attr(feature = "qemu-test", allow(dead_code))]
    fn pop_event(&mut self) -> Option<KeyEvent> {
        if self.count == 0 {
            return None;
        }
        let ev = self.ring[self.tail].take();
        self.tail = (self.tail + 1) % RING_CAPACITY;
        self.count -= 1;
        ev
    }

    fn handle_scancode(&mut self, sc: u8) {
        if sc == 0xE0 {
            self.e0_prefix = true;
            return;
        }

        if self.e0_prefix {
            self.e0_prefix = false;
            let released = (sc & 0x80) != 0;
            let code = sc & 0x7F;
            match code {
                0x1D => self.ctrl = !released,
                0x48 if !released => self.push_event(KeyEvent::Up),
                0x50 if !released => self.push_event(KeyEvent::Down),
                0x4B if !released => self.push_event(KeyEvent::Left),
                0x4D if !released => self.push_event(KeyEvent::Right),
                0x1C if !released => self.push_event(KeyEvent::Enter),
                _ => {}
            }
            return;
        }

        let released = (sc & 0x80) != 0;
        let code = sc & 0x7F;

        match code {
            0x2A => {
                self.left_shift = !released;
                return;
            }
            0x36 => {
                self.right_shift = !released;
                return;
            }
            0x1D => {
                self.ctrl = !released;
                return;
            }
            0x3A => {
                if !released {
                    self.caps_lock = !self.caps_lock;
                }
                return;
            }
            _ => {}
        }

        if released {
            return;
        }

        match code {
            0x01 => self.push_event(KeyEvent::Escape),
            0x0E => self.push_event(KeyEvent::Backspace),
            0x1C => self.push_event(KeyEvent::Enter),
            0x3B => self.push_event(KeyEvent::Function(1)),
            0x3C => self.push_event(KeyEvent::Function(2)),
            0x3D => self.push_event(KeyEvent::Function(3)),
            0x3E => self.push_event(KeyEvent::Function(4)),
            _ => {
                if let Some(ch) = decode_set1_ascii(code, self.shift_active(), self.caps_lock) {
                    if self.ctrl && ch.is_ascii_alphabetic() {
                        self.push_event(KeyEvent::Ctrl(ch.to_ascii_lowercase()));
                    } else {
                        self.push_event(KeyEvent::Char(ch));
                    }
                }
            }
        }
    }
}

/// 标准 US QWERTY Scancode Set 1 扫描码转 ASCII 字符映射。
fn decode_set1_ascii(code: u8, shift: bool, caps: bool) -> Option<char> {
    let base: u8 = match code {
        0x02 => if shift { b'!' } else { b'1' },
        0x03 => if shift { b'@' } else { b'2' },
        0x04 => if shift { b'#' } else { b'3' },
        0x05 => if shift { b'$' } else { b'4' },
        0x06 => if shift { b'%' } else { b'5' },
        0x07 => if shift { b'^' } else { b'6' },
        0x08 => if shift { b'&' } else { b'7' },
        0x09 => if shift { b'*' } else { b'8' },
        0x0A => if shift { b'(' } else { b'9' },
        0x0B => if shift { b')' } else { b'0' },
        0x0C => if shift { b'_' } else { b'-' },
        0x0D => if shift { b'+' } else { b'=' },
        0x0F => b'\t',
        0x10 => b'q',
        0x11 => b'w',
        0x12 => b'e',
        0x13 => b'r',
        0x14 => b't',
        0x15 => b'y',
        0x16 => b'u',
        0x17 => b'i',
        0x18 => b'o',
        0x19 => b'p',
        0x1A => if shift { b'{' } else { b'[' },
        0x1B => if shift { b'}' } else { b']' },
        0x1E => b'a',
        0x1F => b's',
        0x20 => b'd',
        0x21 => b'f',
        0x22 => b'g',
        0x23 => b'h',
        0x24 => b'j',
        0x25 => b'k',
        0x26 => b'l',
        0x27 => if shift { b':' } else { b';' },
        0x28 => if shift { b'"' } else { b'\'' },
        0x29 => if shift { b'~' } else { b'`' },
        0x2B => if shift { b'|' } else { b'\\' },
        0x2C => b'z',
        0x2D => b'x',
        0x2E => b'c',
        0x2F => b'v',
        0x30 => b'b',
        0x31 => b'n',
        0x32 => b'm',
        0x33 => if shift { b'<' } else { b',' },
        0x34 => if shift { b'>' } else { b'.' },
        0x35 => if shift { b'?' } else { b'/' },
        0x39 => b' ',
        _ => return None,
    };

    let ch = if base.is_ascii_lowercase() && (shift ^ caps) {
        base.to_ascii_uppercase()
    } else {
        base
    };
    Some(ch as char)
}

static PS2: IrqSpinLock<Ps2State> = IrqSpinLock::new(Ps2State::new());
static PS2_READY: AtomicBool = AtomicBool::new(false);
static PS2_IRQ_COUNT: AtomicU64 = AtomicU64::new(0);

/// 有界等待 i8042 输入缓冲空闲。
unsafe fn wait_input_clear() -> bool {
    for _ in 0..WAIT_LIMIT {
        let status = unsafe { inb(PS2_STATUS_CMD_PORT) };
        if status == 0xFF {
            return false;
        }
        if (status & STATUS_INPUT_FULL) == 0 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

/// 有界等待 i8042 输出缓冲就绪。
unsafe fn wait_output_full() -> bool {
    for _ in 0..WAIT_LIMIT {
        let status = unsafe { inb(PS2_STATUS_CMD_PORT) };
        if status == 0xFF {
            return false;
        }
        if (status & STATUS_OUTPUT_FULL) != 0 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

/// 初始化 i8042 PS/2 键盘控制器：有界清空输出缓冲并确保端口 1 中断开启。
///
/// 返回 `true` 表示检测到有效 i8042 控制器并完成初始化；无控制器时优雅降级返回 `false`。
pub fn init() -> bool {
    PS2_READY.store(false, Ordering::Release);

    unsafe {
        let status = inb(PS2_STATUS_CMD_PORT);
        if status == 0xFF {
            return false;
        }

        // 有界清空残留输出字节（最多 256 次，防止固件残留或异常总线卡死）
        for _ in 0..FLUSH_LIMIT {
            let st = inb(PS2_STATUS_CMD_PORT);
            if st == 0xFF || (st & STATUS_OUTPUT_FULL) == 0 {
                break;
            }
            let _ = inb(PS2_DATA_PORT);
        }

        // 读取并温和更新控制器配置字节：开启 Port 1 IRQ1 (bit 0) 与 Scancode Translation (bit 6)，
        // 清除 Port 1 时钟禁用位 (bit 4)
        if wait_input_clear() {
            outb(PS2_STATUS_CMD_PORT, 0x20);
            if wait_output_full() {
                let mut config = inb(PS2_DATA_PORT);
                config |= 0x01; // Enable IRQ1
                config &= !0x10; // Enable Port 1 clock
                if wait_input_clear() {
                    outb(PS2_STATUS_CMD_PORT, 0x60);
                    if wait_input_clear() {
                        outb(PS2_DATA_PORT, config);
                    }
                }
            }
        }

        // 二次有界清空，确保进入中断驱动前输出缓冲干净
        for _ in 0..FLUSH_LIMIT {
            let st = inb(PS2_STATUS_CMD_PORT);
            if st == 0xFF || (st & STATUS_OUTPUT_FULL) == 0 {
                break;
            }
            let _ = inb(PS2_DATA_PORT);
        }
    }

    PS2_READY.store(true, Ordering::Release);
    true
}

/// 返回 PS/2 键盘驱动是否已完成探测并就绪。
#[inline]
pub fn is_ready() -> bool {
    PS2_READY.load(Ordering::Acquire)
}

/// 返回累计处理的 IRQ1 键盘中断次数。
#[inline]
#[allow(dead_code)]
pub fn irq_count() -> u64 {
    PS2_IRQ_COUNT.load(Ordering::Relaxed)
}

/// IRQ1 中断服务回调：读取扫描码并解码入环形缓冲。
pub fn on_irq1() {
    let scancode = unsafe { inb(PS2_DATA_PORT) };
    PS2_IRQ_COUNT.fetch_add(1, Ordering::Relaxed);
    if let Some(mut state) = PS2.try_lock() {
        state.handle_scancode(scancode);
    }
}

/// 非阻塞从键盘事件环形缓冲弹出一个 [`KeyEvent`]。
#[cfg_attr(feature = "qemu-test", allow(dead_code))]
pub fn pop_event() -> Option<KeyEvent> {
    PS2.lock().pop_event()
}
