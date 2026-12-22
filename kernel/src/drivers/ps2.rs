//! 标准 IBM PC `i8042` PS/2 键盘驱动模块（IRQ1 / 向量 33）。
//!
//! 兼容性与安全特性：
//! - 初始化阶段采用有界循环（最多 256 次）清空 i8042 输出缓冲区，并拒绝 `0xFF` 浮空总线，
//!   保证在无头 QEMU 与 VMware 虚拟机环境下绝不挂死；
//! - 支持标准 Scancode Set 1（含 `0xE0` 扩展码）完整解码：`Shift`、`CapsLock`、`Ctrl`、
//!   `Backspace`、`Enter`、方向键（Up/Down/Left/Right）、`F1..F4` 与完整可打印 ASCII；
//! - 键码事件写入 [`IrqSpinLock`] 保护的定长环形缓冲区，中断上下文无堆分配。

/// 解码后的键盘逻辑事件（跨架构共用，供 TTY / Shell / HUD 统一消费）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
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

#[cfg(target_arch = "x86_64")]
mod x86_64_impl {
use super::KeyEvent;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};

use crate::arch::{inb, outb};
use crate::serial_println;
use crate::sync::IrqSpinLock;

const PS2_DATA_PORT: u16 = 0x60;
const PS2_STATUS_CMD_PORT: u16 = 0x64;

const STATUS_OUTPUT_FULL: u8 = 1 << 0;
const STATUS_INPUT_FULL: u8 = 1 << 1;
/// i8042 状态寄存器 bit 5：输出缓冲中的字节来自辅口（PS/2 鼠标），必须丢弃以防阻塞键盘。
const STATUS_AUX_DATA: u8 = 1 << 5;

const CMD_READ_CONFIG: u8 = 0x20;
const CMD_WRITE_CONFIG: u8 = 0x60;
const CMD_DISABLE_PORT2: u8 = 0xA7;
const CMD_DISABLE_PORT1: u8 = 0xAD;
const CMD_ENABLE_PORT1: u8 = 0xAE;
const CMD_WRITE_PORT2_INPUT: u8 = 0xD4;

const KBD_CMD_ENABLE_SCANNING: u8 = 0xF4;
const AUX_CMD_DISABLE_REPORTING: u8 = 0xF5;
const KBD_ACK: u8 = 0xFA;

const FLUSH_LIMIT: usize = 256;
/// 宽裕的有界 I/O 等待上限（配合 `inb(0x80)` 端口延迟，兼容 VMware 实机控制器响应时序）。
const WAIT_LIMIT: usize = 100_000;
/// 辅口鼠标禁流探测使用的短有界等待上限，避免无 Port 2 平台拖慢启动。
const AUX_WAIT_LIMIT: usize = 8_000;
/// 单次 IRQ1 或轮询排空的最大字节预算，防止异常总线导致死循环。
const DRAIN_BUDGET: usize = 32;
const RING_CAPACITY: usize = 128;

struct Ps2State {
    left_shift: bool,
    right_shift: bool,
    left_ctrl: bool,
    right_ctrl: bool,
    caps_lock: bool,
    e0_prefix: bool,
    /// `0xE1` Pause/Break 6 字节序列剩余需忽略字节数（防止污染 `pressed[0x1D]` 与左 Ctrl 状态）。
    e1_skip: u8,
    pressed: [bool; 128],
    pressed_e0: [bool; 128],
    ring: [Option<(KeyEvent, bool)>; RING_CAPACITY],
    head: usize,
    tail: usize,
    count: usize,
}

impl Ps2State {
    const fn new() -> Self {
        Self {
            left_shift: false,
            right_shift: false,
            left_ctrl: false,
            right_ctrl: false,
            caps_lock: false,
            e0_prefix: false,
            e1_skip: 0,
            pressed: [false; 128],
            pressed_e0: [false; 128],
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

    #[inline]
    fn ctrl_active(&self) -> bool {
        self.left_ctrl || self.right_ctrl
    }

    fn push_event(&mut self, ev: KeyEvent, is_repeat: bool) {
        // 对非文本编辑控制键（F1-F5 / Esc）直接忽略长按自动重复，避免积压无效动作
        if is_repeat && matches!(ev, KeyEvent::Escape | KeyEvent::Function(_)) {
            return;
        }
        if self.count == RING_CAPACITY {
            // 缓冲区满时丢弃最旧事件以保留最新输入
            self.tail = (self.tail + 1) % RING_CAPACITY;
            self.count -= 1;
        }
        self.ring[self.head] = Some((ev, is_repeat));
        self.head = (self.head + 1) % RING_CAPACITY;
        self.count += 1;
    }

    #[cfg_attr(feature = "qemu-test", allow(dead_code))]
    fn pop_event_ex(&mut self) -> Option<(KeyEvent, bool)> {
        if self.count == 0 {
            return None;
        }
        let item = self.ring[self.tail].take();
        self.tail = (self.tail + 1) % RING_CAPACITY;
        self.count -= 1;
        item
    }

    /// 清空软件事件环形队列中当前积压的全部已解码键盘事件（保留修饰键与按键按下态，避免丢 release 导致卡键）。
    #[cfg_attr(feature = "qemu-test", allow(dead_code))]
    fn clear_pending_events(&mut self) {
        for slot in &mut self.ring {
            *slot = None;
        }
        self.head = 0;
        self.tail = 0;
        self.count = 0;
    }

    /// 检查缓冲队列中是否存在待处理的 HUD 退出键（非重复的 `Esc`/`F5`/`q`/`Q`）。
    /// 一旦命中，立即清空截至退出时刻已入队的全部积压事件（含退出键之前的历史按键与同批残留事件），
    /// 杜绝残留事件回流进 `shell::readline`；返回 `true` 表示命中并已清排。
    #[cfg_attr(feature = "qemu-test", allow(dead_code))]
    fn consume_hud_exit_pending(&mut self) -> bool {
        let mut found_exit = false;
        for i in 0..self.count {
            let idx = (self.tail + i) % RING_CAPACITY;
            if let Some((ev, rep)) = self.ring[idx]
                && !rep
                && matches!(
                    ev,
                    KeyEvent::Escape
                        | KeyEvent::Function(5)
                        | KeyEvent::Char('q')
                        | KeyEvent::Char('Q')
                )
            {
                found_exit = true;
                break;
            }
        }
        if found_exit {
            self.clear_pending_events();
        }
        found_exit
    }

    #[cfg_attr(feature = "qemu-test", allow(dead_code))]
    fn discard_pending_char_ci(&mut self, target: char) {
        let lower = target.to_ascii_lowercase();
        let mut kept: [Option<(KeyEvent, bool)>; RING_CAPACITY] = [None; RING_CAPACITY];
        let mut new_count = 0usize;
        for i in 0..self.count {
            let idx = (self.tail + i) % RING_CAPACITY;
            if let Some((ev, rep)) = self.ring[idx].take() {
                if let KeyEvent::Char(ch) = ev
                    && ch.to_ascii_lowercase() == lower
                {
                    continue;
                }
                kept[new_count] = Some((ev, rep));
                new_count += 1;
            }
        }
        self.ring = kept;
        self.tail = 0;
        self.head = new_count % RING_CAPACITY;
        self.count = new_count;
    }

    fn handle_scancode(&mut self, sc: u8) {
        if self.e1_skip > 0 {
            self.e1_skip -= 1;
            return;
        }
        if sc == 0xE1 {
            self.e0_prefix = false;
            self.e1_skip = 5;
            return;
        }
        if sc == 0xE0 {
            self.e0_prefix = true;
            return;
        }

        if self.e0_prefix {
            self.e0_prefix = false;
            let released = (sc & 0x80) != 0;
            let code = (sc & 0x7F) as usize;
            let is_repeat = if released {
                self.pressed_e0[code] = false;
                false
            } else {
                let was = self.pressed_e0[code];
                self.pressed_e0[code] = true;
                was
            };
            match code as u8 {
                0x1D => self.right_ctrl = !released,
                0x48 if !released => self.push_event(KeyEvent::Up, is_repeat),
                0x50 if !released => self.push_event(KeyEvent::Down, is_repeat),
                0x4B if !released => self.push_event(KeyEvent::Left, is_repeat),
                0x4D if !released => self.push_event(KeyEvent::Right, is_repeat),
                0x1C if !released => self.push_event(KeyEvent::Enter, is_repeat),
                _ => {}
            }
            return;
        }

        let released = (sc & 0x80) != 0;
        let code_u8 = sc & 0x7F;
        let code = code_u8 as usize;
        let is_repeat = if released {
            self.pressed[code] = false;
            false
        } else {
            let was = self.pressed[code];
            self.pressed[code] = true;
            was
        };

        match code_u8 {
            0x2A => {
                self.left_shift = !released;
                return;
            }
            0x36 => {
                self.right_shift = !released;
                return;
            }
            0x1D => {
                self.left_ctrl = !released;
                return;
            }
            0x3A => {
                if !released && !is_repeat {
                    self.caps_lock = !self.caps_lock;
                }
                return;
            }
            _ => {}
        }

        if released {
            return;
        }

        match code_u8 {
            0x01 => self.push_event(KeyEvent::Escape, is_repeat),
            0x0E => self.push_event(KeyEvent::Backspace, is_repeat),
            0x1C => self.push_event(KeyEvent::Enter, is_repeat),
            0x3B => self.push_event(KeyEvent::Function(1), is_repeat),
            0x3C => self.push_event(KeyEvent::Function(2), is_repeat),
            0x3D => self.push_event(KeyEvent::Function(3), is_repeat),
            0x3E => self.push_event(KeyEvent::Function(4), is_repeat),
            0x3F => self.push_event(KeyEvent::Function(5), is_repeat),
            _ => {
                if let Some(ch) = decode_set1_ascii(code_u8, self.shift_active(), self.caps_lock) {
                    if self.ctrl_active() && ch.is_ascii_alphabetic() {
                        self.push_event(KeyEvent::Ctrl(ch.to_ascii_lowercase()), is_repeat);
                    } else {
                        self.push_event(KeyEvent::Char(ch), is_repeat);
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
/// 检测到非浮空（`status != 0xFF`）i8042 控制器。
static PS2_PRESENT: AtomicBool = AtomicBool::new(false);
/// 控制器已完成配置且就绪。
static PS2_READY: AtomicBool = AtomicBool::new(false);
/// 最近一次回读的 i8042 配置字节与有效性标志。
static PS2_CONFIG_BYTE: AtomicU8 = AtomicU8::new(0);
static PS2_CONFIG_VALID: AtomicBool = AtomicBool::new(false);
static PS2_IRQ_COUNT: AtomicU64 = AtomicU64::new(0);

const CONFIG_ENABLE_PORT1_IRQ: u8 = 1 << 0;
const CONFIG_ENABLE_PORT2_IRQ: u8 = 1 << 1;
const CONFIG_DISABLE_PORT1_CLOCK: u8 = 1 << 4;
const CONFIG_DISABLE_PORT2_CLOCK: u8 = 1 << 5;
const CONFIG_ENABLE_TRANSLATION: u8 = 1 << 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IoWaitErr {
    FloatingBus,
    Timeout,
}

/// 通过读取 POST 端口 `0x80` 产生约 1 us 的经典 x86 I/O 总线延迟。
#[inline]
unsafe fn port80_delay() {
    let _ = unsafe { inb(0x80) };
}

/// 有界等待 i8042 输入缓冲空闲（带 `inb(0x80)` 延迟，区分 `0xFF` 浮空总线与超时）。
unsafe fn wait_input_clear() -> Result<(), IoWaitErr> {
    for _ in 0..WAIT_LIMIT {
        let status = unsafe { inb(PS2_STATUS_CMD_PORT) };
        if status == 0xFF {
            return Err(IoWaitErr::FloatingBus);
        }
        if (status & STATUS_INPUT_FULL) == 0 {
            return Ok(());
        }
        unsafe { port80_delay() };
        core::hint::spin_loop();
    }
    Err(IoWaitErr::Timeout)
}

/// 有界等待 i8042 输出缓冲就绪（带 `inb(0x80)` 延迟，区分 `0xFF` 浮空总线与超时）。
unsafe fn wait_output_full() -> Result<u8, IoWaitErr> {
    for _ in 0..WAIT_LIMIT {
        let status = unsafe { inb(PS2_STATUS_CMD_PORT) };
        if status == 0xFF {
            return Err(IoWaitErr::FloatingBus);
        }
        if (status & STATUS_OUTPUT_FULL) != 0 {
            return Ok(status);
        }
        unsafe { port80_delay() };
        core::hint::spin_loop();
    }
    Err(IoWaitErr::Timeout)
}

/// 有界等待并读取控制器/端口 1 字节，显式过滤 `STATUS_AUX_DATA (0x20)` 丢弃在途鼠标字节。
unsafe fn read_controller_non_aux_byte() -> Result<u8, IoWaitErr> {
    for _ in 0..64 {
        let status = unsafe { wait_output_full()? };
        let byte = unsafe { inb(PS2_DATA_PORT) };
        if (status & STATUS_AUX_DATA) != 0 {
            unsafe { port80_delay() };
            continue;
        }
        return Ok(byte);
    }
    Err(IoWaitErr::Timeout)
}

/// 有界清空 i8042 输出缓冲（包括任何残留的键盘或辅口鼠标字节）。
unsafe fn drain_output_buffer() -> Result<(), IoWaitErr> {
    for _ in 0..FLUSH_LIMIT {
        let st = unsafe { inb(PS2_STATUS_CMD_PORT) };
        if st == 0xFF {
            return Err(IoWaitErr::FloatingBus);
        }
        if (st & STATUS_OUTPUT_FULL) == 0 {
            return Ok(());
        }
        let _ = unsafe { inb(PS2_DATA_PORT) };
        unsafe { port80_delay() };
    }
    Err(IoWaitErr::Timeout)
}

/// 有界向辅口 PS/2 鼠标发送 `0xD4 -> 0xF5` (Disable Data Reporting) 并吸收可选 `0xFA` ACK，
/// 防止 VMware 鼠标滑过窗口时向共享单字节 `0x60` 注入 AUX 字节阻塞键盘 IRQ1（非致命）。
unsafe fn try_disable_aux_data_reporting() {
    let wait_ibf_short = || -> bool {
        for _ in 0..AUX_WAIT_LIMIT {
            let st = unsafe { inb(PS2_STATUS_CMD_PORT) };
            if st == 0xFF { return false; }
            if (st & STATUS_INPUT_FULL) == 0 { return true; }
            unsafe { port80_delay() };
            core::hint::spin_loop();
        }
        false
    };
    if !wait_ibf_short() { return; }
    unsafe { outb(PS2_STATUS_CMD_PORT, CMD_WRITE_PORT2_INPUT) };
    if !wait_ibf_short() { return; }
    unsafe { outb(PS2_DATA_PORT, AUX_CMD_DISABLE_REPORTING) };
    for _ in 0..AUX_WAIT_LIMIT {
        let st = unsafe { inb(PS2_STATUS_CMD_PORT) };
        if st == 0xFF { return; }
        if (st & STATUS_OUTPUT_FULL) != 0 && unsafe { inb(PS2_DATA_PORT) } == KBD_ACK {
            break;
        }
        unsafe { port80_delay() };
        core::hint::spin_loop();
    }
}

/// 有界向端口 1 键盘发送 `0xF4` (Enable Scanning) 并尽量吸收 `0xFA` ACK（辅口字节直接丢弃）。
unsafe fn enable_keyboard_scanning() {
    if unsafe { wait_input_clear() }.is_err() {
        serial_println!("[PS/2] Note: skipped 0xF4 enable-scanning (input buffer busy)");
        return;
    }
    unsafe { outb(PS2_DATA_PORT, KBD_CMD_ENABLE_SCANNING) };

    // 有界等待并排空 ACK (0xFA)，若遇到 VMware 固件怪癖未回 ACK 则非致命继续
    for _ in 0..8 {
        match unsafe { wait_output_full() } {
            Ok(st) => {
                let byte = unsafe { inb(PS2_DATA_PORT) };
                if (st & STATUS_AUX_DATA) != 0 {
                    // 丢弃辅口鼠标残留字节
                    continue;
                }
                if byte == KBD_ACK {
                    return;
                }
            }
            Err(_) => {
                serial_println!(
                    "[PS/2] Note: no 0xFA ACK for 0xF4 enable-scanning (non-fatal VMware quirk)"
                );
                return;
            }
        }
    }
}

/// 初始化 i8042 PS/2 键盘控制器：
/// 1. 仅当 `0x64` 状态寄存器读回 `0xFF`（浮空总线）时判定控制器缺失；
/// 2. 显式禁用 Port 1 (`0xAD`) 与 Port 2 辅口鼠标 (`0xA7`) 并排空缓冲，防止 VMware 点击窗口注入鼠标包阻塞键盘；
/// 3. 读取并更新控制器配置字节：置位 bit 0 (IRQ1)、清零 bit 1 (禁 IRQ12)、清零 bit 4 (开 Port 1 时钟)、
///    置位 bit 5 (禁 Port 2 辅口时钟)、置位 bit 6 (开启 Scancode Set 2 -> Set 1 转换) 并回读核验；
/// 4. 重新启用 Port 1 (`0xAE`)、发送键盘扫描使能 `0xF4` 并吸收 `0xFA` ACK；
/// 5. 最终排空输出缓冲以防止 8259A 边沿触发锁死。
pub fn init() -> bool {
    PS2_READY.store(false, Ordering::Release);
    PS2_PRESENT.store(false, Ordering::Release);
    PS2_CONFIG_VALID.store(false, Ordering::Release);

    unsafe {
        let initial_status = inb(PS2_STATUS_CMD_PORT);
        if initial_status == 0xFF {
            return fail_ps2_init("controller absent (status=0xFF)", true);
        }
        PS2_PRESENT.store(true, Ordering::Release);

        // 1. 显式禁用 Port 1 (0xAD) 与 Port 2 辅口鼠标 (0xA7)，防止初始化期间鼠标包干扰（严格校验 IBF 超时与浮空总线）
        if let Err(err) = wait_input_clear() {
            return fail_ps2_init(
                if err == IoWaitErr::FloatingBus {
                    "floating bus before 0xAD"
                } else {
                    "timeout before 0xAD"
                },
                err == IoWaitErr::FloatingBus,
            );
        }
        outb(PS2_STATUS_CMD_PORT, CMD_DISABLE_PORT1);

        if let Err(err) = wait_input_clear() {
            return fail_ps2_init(
                if err == IoWaitErr::FloatingBus {
                    "floating bus before 0xA7"
                } else {
                    "timeout before 0xA7"
                },
                err == IoWaitErr::FloatingBus,
            );
        }
        outb(PS2_STATUS_CMD_PORT, CMD_DISABLE_PORT2);

        if let Err(err) = wait_input_clear() {
            return fail_ps2_init(
                if err == IoWaitErr::FloatingBus {
                    "floating bus after 0xA7"
                } else {
                    "timeout after 0xA7"
                },
                err == IoWaitErr::FloatingBus,
            );
        }

        // 2. 向辅口 PS/2 鼠标发送 0xD4 -> 0xF5 停止数据上报，再二次禁用 Port 2 并排空残留字节
        try_disable_aux_data_reporting();
        if let Err(err) = wait_input_clear() {
            return fail_ps2_init("wait failed before second 0xA7", err == IoWaitErr::FloatingBus);
        }
        outb(PS2_STATUS_CMD_PORT, CMD_DISABLE_PORT2);
        if let Err(err) = wait_input_clear() {
            return fail_ps2_init("wait failed after second 0xA7", err == IoWaitErr::FloatingBus);
        }
        if let Err(IoWaitErr::FloatingBus) = drain_output_buffer() {
            return fail_ps2_init("floating bus during initial flush", true);
        }

        // 3. 读取控制器配置字节 (0x20)，严格过滤 STATUS_AUX_DATA (0x20) 防止误吞在途鼠标字节
        if let Err(err) = wait_input_clear() {
            return fail_ps2_init(
                if err == IoWaitErr::FloatingBus {
                    "floating bus before cmd 0x20"
                } else {
                    "timeout before cmd 0x20"
                },
                err == IoWaitErr::FloatingBus,
            );
        }
        outb(PS2_STATUS_CMD_PORT, CMD_READ_CONFIG);

        let mut config = match read_controller_non_aux_byte() {
            Ok(b) => b,
            Err(err) => {
                return fail_ps2_init(
                    if err == IoWaitErr::FloatingBus {
                        "floating bus reading config byte"
                    } else {
                        "timeout reading config byte"
                    },
                    err == IoWaitErr::FloatingBus,
                );
            }
        };

        // 4. 配置：开 IRQ1 (bit 0)、禁 IRQ12 (bit 1)、开 Port 1 时钟 (bit 4=0)、
        //    禁 Port 2 辅口时钟 (bit 5=1)、开 Set 2->Set 1 转换 (bit 6=1)
        config |= CONFIG_ENABLE_PORT1_IRQ | CONFIG_DISABLE_PORT2_CLOCK | CONFIG_ENABLE_TRANSLATION;
        config &= !(CONFIG_ENABLE_PORT2_IRQ | CONFIG_DISABLE_PORT1_CLOCK);

        // 5. 写回控制器配置字节 (0x60)
        if let Err(err) = wait_input_clear() {
            return fail_ps2_init(
                if err == IoWaitErr::FloatingBus {
                    "floating bus before cmd 0x60"
                } else {
                    "timeout before cmd 0x60"
                },
                err == IoWaitErr::FloatingBus,
            );
        }
        outb(PS2_STATUS_CMD_PORT, CMD_WRITE_CONFIG);

        if let Err(err) = wait_input_clear() {
            return fail_ps2_init(
                if err == IoWaitErr::FloatingBus {
                    "floating bus before writing config byte"
                } else {
                    "timeout before writing config byte"
                },
                err == IoWaitErr::FloatingBus,
            );
        }
        outb(PS2_DATA_PORT, config);

        if let Err(err) = wait_input_clear() {
            return fail_ps2_init(
                if err == IoWaitErr::FloatingBus {
                    "floating bus committing config byte"
                } else {
                    "timeout committing config byte"
                },
                err == IoWaitErr::FloatingBus,
            );
        }

        // 6. 回读核验配置字节（确认 bit 0 与 bit 6 置位、bit 1 清零，过滤在途 AUX 鼠标字节）
        outb(PS2_STATUS_CMD_PORT, CMD_READ_CONFIG);
        match read_controller_non_aux_byte() {
            Ok(readback) => {
                PS2_CONFIG_BYTE.store(readback, Ordering::Release);
                PS2_CONFIG_VALID.store(true, Ordering::Release);
                let ok_bits = (readback & CONFIG_ENABLE_PORT1_IRQ) != 0
                    && (readback & CONFIG_ENABLE_TRANSLATION) != 0
                    && (readback & CONFIG_ENABLE_PORT2_IRQ) == 0;
                if !ok_bits {
                    serial_println!(
                        "[PS/2] WARNING: i8042 config readback mismatch (wrote={:#04x}, read={:#04x})",
                        config,
                        readback
                    );
                }
            }
            Err(IoWaitErr::FloatingBus) => {
                return fail_ps2_init("floating bus on config readback", true);
            }
            Err(IoWaitErr::Timeout) => {
                serial_println!("[PS/2] Note: config readback timed out (non-fatal quirk)");
            }
        }

        // 7. 重新启用 Port 1 (0xAE)
        if let Err(err) = wait_input_clear() {
            return fail_ps2_init(
                if err == IoWaitErr::FloatingBus {
                    "floating bus before 0xAE"
                } else {
                    "timeout before 0xAE"
                },
                err == IoWaitErr::FloatingBus,
            );
        }
        outb(PS2_STATUS_CMD_PORT, CMD_ENABLE_PORT1);

        // 8. 发送 0xF4 使能键盘扫描并有界吸收 0xFA ACK
        enable_keyboard_scanning();

        // 9. 排空输出缓冲，确保干净进入中断驱动模式
        if let Err(IoWaitErr::FloatingBus) = drain_output_buffer() {
            return fail_ps2_init("floating bus during post-init flush", true);
        }
    }

    PS2_READY.store(true, Ordering::Release);
    true
}

fn fail_ps2_init(reason: &str, absent: bool) -> bool {
    PS2_READY.store(false, Ordering::Release);
    if absent {
        PS2_PRESENT.store(false, Ordering::Release);
    }
    serial_println!(
        "[PS/2] WARNING: i8042 keyboard unavailable ({}); falling back to COM1 input",
        reason
    );
    false
}

/// 在 PIC 解除 IRQ1 屏蔽之后执行最终有界排空，防止 `0x60` 残留字节导致 8259A 边沿触发 IRQ1 锁死。
pub fn drain_after_pic_unmask() {
    if !PS2_PRESENT.load(Ordering::Acquire) {
        return;
    }
    let _guard = PS2.lock();
    unsafe {
        let _ = drain_output_buffer();
    }
}

/// 返回 PS/2 键盘驱动是否已完成探测与配置并就绪。
#[inline]
pub fn is_ready() -> bool {
    PS2_READY.load(Ordering::Acquire)
}

/// 返回初始化阶段回读确认的 i8042 控制器配置字节（若可用）。
#[inline]
pub fn controller_config() -> Option<u8> {
    if PS2_CONFIG_VALID.load(Ordering::Acquire) {
        Some(PS2_CONFIG_BYTE.load(Ordering::Acquire))
    } else {
        None
    }
}

/// 返回累计处理的 IRQ1 键盘中断次数。
#[inline]
#[allow(dead_code)]
pub fn irq_count() -> u64 {
    PS2_IRQ_COUNT.load(Ordering::Relaxed)
}

/// 在已持有 `PS2` 锁时有界排空 `0x60`：优先读状态口 `0x64`，丢弃辅口鼠标字节 (`status & 0x20 != 0`)，
/// 解码键盘扫描码并压入事件环形缓冲区；返回本次是否至少解码出 1 字节键盘扫描码。
fn drain_and_decode_locked(state: &mut Ps2State) -> bool {
    let mut got_kbd = false;
    for _ in 0..DRAIN_BUDGET {
        let status = unsafe { inb(PS2_STATUS_CMD_PORT) };
        if status == 0xFF || (status & STATUS_OUTPUT_FULL) == 0 {
            break;
        }
        let byte = unsafe { inb(PS2_DATA_PORT) };
        if (status & STATUS_AUX_DATA) != 0 {
            // 丢弃辅口（PS/2 鼠标）数据包，绝不阻塞键盘流
            continue;
        }
        got_kbd = true;
        state.handle_scancode(byte);
    }
    got_kbd
}

/// IRQ1 中断服务回调：在纯叶级 `PS2.lock()` 下必达排空 `0x60` 输出缓冲、丢弃辅口鼠标字节并解码入队，
/// 彻底消除多核 SMP 下 `try_lock()` 失败漏读导致边沿触发 IRQ1 锁死的竞态。
pub fn on_irq1() {
    if !PS2_PRESENT.load(Ordering::Acquire) {
        return;
    }
    PS2_IRQ_COUNT.fetch_add(1, Ordering::Relaxed);
    let mut state = PS2.lock();
    let _ = drain_and_decode_locked(&mut state);
}

/// IRQ12（PS/2 辅口鼠标）兜底中断服务回调：即时排空 `0x60` 丢弃残留鼠标字节，防止单字节硬件输出缓冲卡死 IRQ1；
/// 若顺带排空出紧随其后的键盘扫描码则返回 `true`，供调用方同步唤醒输入等待者。
pub fn on_irq12() -> bool {
    if !PS2_PRESENT.load(Ordering::Acquire) {
        return false;
    }
    let mut state = PS2.lock();
    drain_and_decode_locked(&mut state)
}

/// 非阻塞主动轮询兜底接口（由 `shell.rs` 在 100 Hz PIT 唤醒及 `hlt` 前调用）：
/// 执行与 IRQ1 完全一致的受 `IrqSpinLock` 保护的排空与解码逻辑（自动丢弃辅口鼠标字节），
/// 确保在 VMware UEFI/PIC 丢边沿场景下依然可流畅输入。
#[inline]
pub fn poll() {
    if !PS2_PRESENT.load(Ordering::Acquire) {
        return;
    }
    if let Some(mut state) = PS2.try_lock() {
        drain_and_decode_locked(&mut state);
    }
}

/// 查询环形缓冲区内是否存在尚未消费的键盘事件。
#[inline]
#[cfg_attr(feature = "qemu-test", allow(dead_code))]
pub fn has_pending_event() -> bool {
    PS2.lock().count > 0
}

/// 非阻塞从键盘事件环形缓冲弹出一个 `(KeyEvent, is_repeat)`。
#[cfg_attr(feature = "qemu-test", allow(dead_code))]
pub fn pop_event_ex() -> Option<(KeyEvent, bool)> {
    PS2.lock().pop_event_ex()
}

/// 同步排空 i8042 硬件缓冲（解码维护修饰/按下态）并清空软件环形队列中截至当前时刻已入队的全部 PS/2 事件。
/// 供 HUD 退出收敛点调用，防止退出时刻及之前的历史按键或同批 HUD 快捷键回流进 `shell::readline`。
#[cfg_attr(feature = "qemu-test", allow(dead_code))]
pub fn drain_pending_events() {
    let mut state = PS2.lock();
    if PS2_PRESENT.load(Ordering::Acquire) {
        drain_and_decode_locked(&mut state);
    }
    state.clear_pending_events();
}

/// 同步轮询并检查缓冲队列中是否存在待处理的 HUD 退出键（`Esc`/`F5`/`q`/`Q`）；
/// 若命中则在同一把 `PS2` 锁内清排截至退出时刻的全部积压事件，确保无残留键码回流进 Shell 输入行。
#[cfg_attr(feature = "qemu-test", allow(dead_code))]
pub fn consume_hud_exit_pending() -> bool {
    let mut state = PS2.lock();
    if PS2_PRESENT.load(Ordering::Acquire) {
        drain_and_decode_locked(&mut state);
    }
    state.consume_hud_exit_pending()
}

/// 清除缓冲队列中残留的指定字符按键（不区分大小写），保留 `Esc`/`F1-F5` 等控制键。
#[cfg_attr(feature = "qemu-test", allow(dead_code))]
pub fn discard_pending_char_ci(target: char) {
    PS2.lock().discard_pending_char_ci(target);
}
}

#[cfg(target_arch = "x86_64")]
pub use x86_64_impl::*;

#[cfg(not(target_arch = "x86_64"))]
#[allow(dead_code)]
mod stub {
    use super::KeyEvent;

    pub fn init() -> bool { false }
    pub fn drain_after_pic_unmask() {}
    pub fn is_ready() -> bool { false }
    pub fn controller_config() -> Option<u8> { None }
    pub fn irq_count() -> u64 { 0 }
    pub fn on_irq1() {}
    pub fn on_irq12() -> bool { false }
    pub fn poll() {}
    pub fn has_pending_event() -> bool { false }
    pub fn pop_event_ex() -> Option<(KeyEvent, bool)> { None }
    pub fn drain_pending_events() {}
    pub fn consume_hud_exit_pending() -> bool { false }
    pub fn discard_pending_char_ci(_target: char) {}
}

#[cfg(not(target_arch = "x86_64"))]
pub use stub::*;
