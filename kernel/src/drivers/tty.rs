//! VexelOS 阶段 2A 内核交互式 TTY 行规则驱动（接通 Ring 3 `fd=0` 与 `EventPoll`）。
//!
//! 架构要点：
//! - 统一汇聚 COM1 串口 (`serial::try_read_byte`) 与 PS/2 键盘 (`ps2::pop_event_ex`) 输入，
//!   在内核层提供零堆分配定长规范模式行编辑缓冲（回显、Backspace/DEL `0x08`/`0x7F`、`Enter` 提交、
//!   `Ctrl-D` EOF、`Ctrl-C` 清行并向阻塞读者返回 `-EINTR`）；
//! - 严格遵守前台 TTY 归属隔离（`TTY_FG_PID`）：
//!   - 仅当 Ring 3 进程显式绑定为前台交互 TTY（`SANDBOX_OP_TTY_FG`）时阻塞等待行输入；
//!   - 非交互后台/批处理 ELF（如 `net_demo`、`swarm_demo`）在未绑定前台且无预注入数据时维持原有立即返回 `0` EOF 行为，
//!     绝不卡死任何既有非交互自动化冒烟；
//!   - 持有前台 TTY 的进程退出时自动释放归属，将输入无缝交还内核控制台；
//! - 完整接通 `SYS_READ(0)` Dekker `SeqCst` 休眠唤醒与 `EventPoll` (`EPOLLIN`) 就绪通知；
//! - 仅在 `#[cfg(feature = "qemu-test")]` 下提供确定性字节注入自检接口，支持零人工交互端到端回归测试。

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::arch;
use crate::drivers::ps2::{self, KeyEvent};
use crate::kprint;
use crate::sched;
use crate::sched::task::Tid;
use crate::serial;
use crate::sync::{IrqSpinLock, spinlock};
use crate::user::cap::{self, CapError, CapRights, CapTokenId};
use crate::user::epoll;
use crate::user::syscall::{EINTR, EREVOKED};
use crate::user::{UserProcess, uaccess};

const TTY_LINE_CAP: usize = 512;
const TTY_OUT_CAP: usize = 1024;
const TTY_WAITER_SLOTS: usize = 4;
const TTY_BOUNCE_SIZE: usize = 512;

#[derive(Clone, Copy)]
enum EchoAction {
    None,
    Char(u8),
    Newline,
    Backspace,
    CtrlC,
}

struct TtyState {
    line: [u8; TTY_LINE_CAP],
    line_len: usize,
    out: [u8; TTY_OUT_CAP],
    out_head: usize,
    out_len: usize,
    eof_pending: bool,
    intr_pending: bool,
    echo: bool,
}

impl TtyState {
    const fn new() -> Self {
        Self {
            line: [0; TTY_LINE_CAP],
            line_len: 0,
            out: [0; TTY_OUT_CAP],
            out_head: 0,
            out_len: 0,
            eof_pending: false,
            intr_pending: false,
            echo: true,
        }
    }

    fn push_out_byte(&mut self, b: u8) {
        if self.out_len >= TTY_OUT_CAP {
            // 环形缓冲满时丢弃最旧 1 字节以维持有界零堆语义
            self.out_head = (self.out_head + 1) % TTY_OUT_CAP;
            self.out_len -= 1;
        }
        let tail = (self.out_head + self.out_len) % TTY_OUT_CAP;
        self.out[tail] = b;
        self.out_len += 1;
    }

    fn commit_line(&mut self, append_newline: bool) {
        for i in 0..self.line_len {
            let b = self.line[i];
            self.push_out_byte(b);
        }
        self.line_len = 0;
        if append_newline {
            self.push_out_byte(b'\n');
        }
    }

    fn peek_out(&self, dst: &mut [u8]) -> usize {
        let n = dst.len().min(self.out_len);
        if n == 0 {
            return 0;
        }
        let first = (TTY_OUT_CAP - self.out_head).min(n);
        dst[..first].copy_from_slice(&self.out[self.out_head..self.out_head + first]);
        if n > first {
            dst[first..n].copy_from_slice(&self.out[..n - first]);
        }
        n
    }

    fn consume_out(&mut self, count: usize) {
        let n = count.min(self.out_len);
        self.out_head = (self.out_head + n) % TTY_OUT_CAP;
        self.out_len -= n;
    }

    /// 按规范模式处理单个输入字节，返回 `(should_wake, echo_action)`。
    fn feed_raw_byte(&mut self, byte: u8) -> (bool, EchoAction) {
        match byte {
            // Ctrl-C (ETX): 清空未提交编辑行，挂起中断事件并唤醒等待者返回 -EINTR
            0x03 => {
                self.line_len = 0;
                self.intr_pending = true;
                (
                    true,
                    if self.echo {
                        EchoAction::CtrlC
                    } else {
                        EchoAction::None
                    },
                )
            }
            // Ctrl-D (EOT): 若编辑行非空则立即提交当前缓冲；若编辑行为空则置位 EOF
            0x04 => {
                if self.line_len > 0 {
                    self.commit_line(false);
                } else {
                    self.eof_pending = true;
                }
                (true, EchoAction::None)
            }
            // Backspace / DEL
            0x08 | 0x7F => {
                if self.line_len > 0 {
                    self.line_len -= 1;
                    (
                        false,
                        if self.echo {
                            EchoAction::Backspace
                        } else {
                            EchoAction::None
                        },
                    )
                } else {
                    (false, EchoAction::None)
                }
            }
            // Enter (\r / \n): 提交整行至就绪缓冲并唤醒读者 + epoll
            b'\r' | b'\n' => {
                self.commit_line(true);
                (
                    true,
                    if self.echo {
                        EchoAction::Newline
                    } else {
                        EchoAction::None
                    },
                )
            }
            // 可打印 ASCII 与 Tab
            0x20..=0x7E | b'\t' => {
                if self.line_len < TTY_LINE_CAP - 1 {
                    self.line[self.line_len] = byte;
                    self.line_len += 1;
                    (
                        false,
                        if self.echo {
                            EchoAction::Char(byte)
                        } else {
                            EchoAction::None
                        },
                    )
                } else {
                    (false, EchoAction::None)
                }
            }
            _ => (false, EchoAction::None),
        }
    }

    fn reset(&mut self) {
        self.line_len = 0;
        self.out_head = 0;
        self.out_len = 0;
        self.eof_pending = false;
        self.intr_pending = false;
    }
}

static TTY_STATE: IrqSpinLock<TtyState> = IrqSpinLock::new(TtyState::new());
/// 当前持有前台交互 TTY 的 Ring 3 进程 PID（`0` 表示归属内核控制台，无 Ring 3 前台占用）。
static TTY_FG_PID: AtomicU32 = AtomicU32::new(0);
static TTY_EVENT_SEQ: AtomicU64 = AtomicU64::new(0);
static TTY_WAITERS: [AtomicU32; TTY_WAITER_SLOTS] =
    [const { AtomicU32::new(sched::IO_WAITER_NONE) }; TTY_WAITER_SLOTS];
/// 串行化 `peek_out -> copy_to_user -> consume_out` 的读事务互斥标志（带 RAII 守卫防早退泄漏）。
static TTY_READ_BUSY: AtomicBool = AtomicBool::new(false);

struct TtyReadBusyGuard;

impl Drop for TtyReadBusyGuard {
    fn drop(&mut self) {
        TTY_READ_BUSY.store(false, Ordering::Release);
    }
}

fn try_lock_tty_read() -> Option<TtyReadBusyGuard> {
    if TTY_READ_BUSY
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_ok()
    {
        Some(TtyReadBusyGuard)
    } else {
        None
    }
}

#[inline]
pub fn foreground_pid() -> Tid {
    TTY_FG_PID.load(Ordering::SeqCst)
}

#[inline]
pub fn has_foreground() -> bool {
    TTY_FG_PID.load(Ordering::SeqCst) != 0
}

#[inline]
pub fn is_foreground(pid: Tid) -> bool {
    pid != 0 && TTY_FG_PID.load(Ordering::SeqCst) == pid
}

/// 由 Ring 3 进程显式获取前台交互 TTY 归属（若已被其他进程占用则返回 `Err(())`；采用 `SeqCst` 闭合孤儿化/入沙箱 Dekker 对）。
pub fn acquire_foreground(pid: Tid) -> Result<(), ()> {
    if pid == 0 {
        return Err(());
    }
    let cur = TTY_FG_PID.load(Ordering::SeqCst);
    if cur == pid {
        return Ok(());
    }
    TTY_FG_PID
        .compare_exchange(0, pid, Ordering::SeqCst, Ordering::SeqCst)
        .map(|_| ())
        .map_err(|_| ())
}

/// 若当前前台 TTY 归属 `pid` 则释放并唤醒任何残留等待者（供显式释放、入沙箱剥离或进程退出钩子调用）。
pub fn release_foreground_if_owner(pid: Tid) {
    if pid == 0 {
        return;
    }
    if TTY_FG_PID
        .compare_exchange(pid, 0, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
    {
        TTY_STATE.lock().reset();
        bump_and_wake();
    }
}

/// 零锁原子清除 `TTY_FG_PID`（仅供 `SCHED` 锁内将子进程孤儿化时调用，严禁在持 `SCHED` 锁时获取 `TTY_STATE` 或唤醒任务）。
#[inline]
pub fn clear_foreground_owner_atomic(pid: Tid) {
    if pid == 0 {
        return;
    }
    let _ = TTY_FG_PID.compare_exchange(pid, 0, Ordering::SeqCst, Ordering::SeqCst);
}

/// 无条件归还前台 TTY 至内核控制台并清空行缓冲（供 `vexel>` 同步运行子进程返回后兜底回收）。
pub fn force_release_foreground() {
    let prev = TTY_FG_PID.swap(0, Ordering::SeqCst);
    if prev != 0 {
        TTY_STATE.lock().reset();
        bump_and_wake();
    }
}

/// 若 `pid` 为当前前台 TTY 拥有者，轮询硬件输入并检查/消费待处理 `Ctrl-C` 中断（供阻塞网络读即时响应 `-EINTR`）。
pub fn poll_and_consume_intr_if_foreground(pid: Tid) -> bool {
    if !is_foreground(pid) {
        return false;
    }
    poll_hw_if_foreground();
    let mut st = TTY_STATE.lock();
    if st.intr_pending {
        st.intr_pending = false;
        true
    } else {
        false
    }
}

fn wake_read_waiters() {
    for slot in &TTY_WAITERS {
        sched::wake_io_waiter(slot);
    }
}

#[inline]
fn bump_and_wake() {
    TTY_EVENT_SEQ.fetch_add(1, Ordering::SeqCst);
    wake_read_waiters();
    epoll::notify_event();
}

/// 供 `arch/idt.rs` 在 PS/2 IRQ1 发送 EOI 后调用：
/// 若当前有 Ring 3 进程占用前台交互 TTY，零锁唤醒 TTY 读者与 `EventPoll` 等待者（不在 IRQ 中做回显）。
#[allow(dead_code)]
pub fn on_ps2_irq() {
    if has_foreground() {
        bump_and_wake();
    }
}

fn emit_echo(action: EchoAction) {
    match action {
        EchoAction::None => {}
        EchoAction::Char(b) => kprint!("{}", b as char),
        EchoAction::Newline => kprint!("\n"),
        EchoAction::Backspace => kprint!("\x08 \x08"),
        EchoAction::CtrlC => kprint!("^C\n"),
    }
}

fn feed_byte_and_echo(byte: u8) -> bool {
    let (wake, echo) = TTY_STATE.lock().feed_raw_byte(byte);
    emit_echo(echo);
    wake
}

fn key_event_to_byte(ev: KeyEvent) -> Option<u8> {
    match ev {
        KeyEvent::Char(ch) if ch.is_ascii() => Some(ch as u8),
        KeyEvent::Enter => Some(b'\n'),
        KeyEvent::Backspace => Some(0x08),
        KeyEvent::Ctrl('c') => Some(0x03),
        KeyEvent::Ctrl('d') => Some(0x04),
        _ => None,
    }
}

/// 在开中断任务上下文中吸收 PS/2 键盘与 COM1 串口输入进入内核 TTY 行规则（仅在前台绑定时执行，不干扰内核 Shell）。
///
/// 经 `console::with_batch` 合并单轮排空的全部回显字符，避免连敲或多键突发时逐字节触发 GOP MMIO 刷屏。
pub fn poll_hw_if_foreground() {
    if !has_foreground() {
        return;
    }
    let mut woke = false;
    ps2::poll();
    crate::console::with_batch(|| {
        while let Some((ev, _is_repeat)) = ps2::pop_event_ex() {
            if let Some(b) = key_event_to_byte(ev)
                && feed_byte_and_echo(b)
            {
                woke = true;
            }
        }
        while let Some(b) = serial::try_read_byte() {
            if feed_byte_and_echo(b) {
                woke = true;
            }
        }
    });
    if woke {
        bump_and_wake();
    }
}

/// 供 `EventPoll` 查询指定进程视角下的 `ConsoleStdin` (`fd=0`) 实时就绪掩码：
/// 当其他进程正持有前台 TTY（`fg != 0 && fg != caller_pid`）时严格返回 `0`，阻断非前台进程窥探/窃取前台事件。
pub fn epoll_readiness_for_pid(caller_pid: Tid) -> u32 {
    let fg = foreground_pid();
    if fg != 0 && fg != caller_pid {
        return 0;
    }
    let st = TTY_STATE.lock();
    if st.out_len > 0 || st.eof_pending || st.intr_pending {
        epoll::EPOLLIN
    } else {
        0
    }
}

/// 供 `SYS_READ(0, ...)` 调用的规范模式 TTY 读取实现：
/// - 若前台 TTY 正被其他进程占有（`fg != 0 && fg != proc.pid()`）：立即返回 `0`（绝不触碰前台缓冲/Ctrl-C/EOF）；
/// - 若进程已绑定为前台 TTY：可休眠等待完整输入行（支持 Backspace/DEL、Enter、Ctrl-D EOF、Ctrl-C `-EINTR`）；
/// - 使用 `TTY_READ_BUSY` RAII 守卫串行化 `peek_out -> copy_to_user -> consume_out`，杜绝并发读者双倍消费；
/// - 若进程未绑定前台 TTY 且无待读数据：保持既有非交互语义，立即返回 `0`（EOF），绝不阻塞批处理任务。
#[inline(never)]
pub fn read_stdin(
    proc: &UserProcess,
    token_id: CapTokenId,
    buf_ptr: u64,
    len: usize,
) -> i64 {
    let chunk = len.min(TTY_BOUNCE_SIZE);
    if chunk == 0 {
        return 0;
    }
    if let Err(e) = uaccess::validate_user_range(buf_ptr, chunk) {
        return e;
    }

    let mut kbuf = [0u8; TTY_BOUNCE_SIZE];

    loop {
        if proc.is_killed() || crate::user::linux::interrupted(proc) {
            return EINTR;
        }
        if let Err((CapError::Revoked, _)) = cap::check_rights(token_id, CapRights::READ) {
            return EREVOKED;
        }

        let fg = foreground_pid();
        if fg != 0 && fg != proc.pid() {
            return 0;
        }
        let is_fg = fg == proc.pid() && fg != 0;

        // [P2-4] 严格在 `poll_hw_if_foreground()` 之前采样 `TTY_EVENT_SEQ`，消除 20ms 延迟唤醒窗口
        let seq_before = TTY_EVENT_SEQ.load(Ordering::SeqCst);
        if is_fg {
            poll_hw_if_foreground();
        }

        let Some(read_guard) = try_lock_tty_read() else {
            if sched::is_active() {
                sched::yield_now();
            } else {
                core::hint::spin_loop();
            }
            continue;
        };

        // 持 `read_guard` 复核前台归属，防止竞态窗口内前台易主
        let fg_now = foreground_pid();
        if fg_now != 0 && fg_now != proc.pid() {
            drop(read_guard);
            return 0;
        }

        let (peeked, hit_intr, hit_eof) = {
            let mut st = TTY_STATE.lock();
            if st.intr_pending {
                st.intr_pending = false;
                (0usize, true, false)
            } else if st.out_len > 0 {
                (st.peek_out(&mut kbuf[..chunk]), false, false)
            } else if st.eof_pending {
                st.eof_pending = false;
                (0usize, false, true)
            } else {
                (0usize, false, false)
            }
        };

        if hit_intr {
            drop(read_guard);
            return EINTR;
        }
        if peeked > 0 {
            if let Err(e) = uaccess::copy_to_user(&proc.address_space, buf_ptr, &kbuf[..peeked]) {
                drop(read_guard);
                return e;
            }
            TTY_STATE.lock().consume_out(peeked);
            drop(read_guard);
            return peeked as i64;
        }
        drop(read_guard);
        if hit_eof || !is_fg {
            return 0;
        }

        if sched::is_active()
            && arch::are_interrupts_enabled()
            && spinlock::irq_disable_depth() == 0
        {
            if TTY_EVENT_SEQ.load(Ordering::SeqCst) != seq_before {
                continue;
            }
            let slot_idx = (sched::current_tid_lockfree() as usize) % TTY_WAITER_SLOTS;
            sched::sleep_on_waiter_if(&TTY_WAITERS[slot_idx], 2, || {
                TTY_EVENT_SEQ.load(Ordering::SeqCst) != seq_before
            });
        } else if sched::is_active() {
            sched::yield_now();
        } else {
            core::hint::spin_loop();
        }
    }
}

/// 仅限 `qemu-test`：向内核 TTY 规范模式行规则确定性注入原始字节序列（支持 Backspace、`Enter`、`Ctrl-D`、`Ctrl-C`），
/// 并即时唤醒阻塞在 `SYS_READ(0)` 或 `SYS_EPOLL_WAIT` 上的任务，实现零人工交互端到端自动化验证。
#[cfg(feature = "qemu-test")]
pub fn inject_bytes_for_test(bytes: &[u8]) {
    let mut should_wake = false;
    {
        let mut st = TTY_STATE.lock();
        let prev_echo = st.echo;
        st.echo = false;
        for &b in bytes {
            let (wake, _) = st.feed_raw_byte(b);
            if wake {
                should_wake = true;
            }
        }
        st.echo = prev_echo;
    }
    if should_wake {
        bump_and_wake();
    }
}

/// 仅限 `qemu-test`：重置 TTY 行缓冲、就绪缓冲与前台绑定状态（供单元测试收尾清理）。
#[cfg(feature = "qemu-test")]
pub fn reset_for_test() {
    TTY_FG_PID.store(0, Ordering::Release);
    TTY_STATE.lock().reset();
}
