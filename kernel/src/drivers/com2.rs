//! 标准 16550A UART COM2 (`0x2F8`, ISA IRQ 3 -> IDT 向量 `0x23`) 128 KiB 中断驱动双工通道。
//!
//! 专为特权守护进程 `/bin/vexel_brokerd.elf` 与宿主机之间的 `VXCR v1` 二进制协议复用通道设计：
//! - 硬件探测遵循安全降级原则：浮空总线检测（`LSR != 0xFF`）、Scratch 寄存器 (`0x2FF`) 读写、
//!   16550 Loopback (`0xAE`) 自检；未挂载 COM2 时安全标记不可用，绝不阻塞普通单串口/VMware 启动；
//! - **禁用连续超时熔断器**，绝不丢弃二进制协议帧字节；
//! - 堆分配 **128 KiB RX Ring + 128 KiB TX Ring**，常开接收中断 (`IER.ERBFI = 0x01`)，
//!   发送保持寄存器空中断 (`IER.ETBEI = 0x02`) 仅在 TX 环非空时动态置位、排空即关，杜绝空转中断风暴；
//! - 任何硬件 `LSR.OE` 或软件 128 KiB RX 环满溢出都会置位 `rx_overrun_latched`，后续 `read()`
//!   立即返回 `-EIO` 触发上层 fail-closed，绝不静默吞字节；
//! - 全局单主占用（`COM2_OWNER_OPEN` RAII 句柄）与 `EventPoll`（`EPOLLIN | EPOLLOUT | EPOLLERR`）联动。

#[cfg(target_arch = "x86_64")]
use core::sync::atomic::AtomicU32;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[cfg(target_arch = "x86_64")]
use alloc::boxed::Box;
use alloc::sync::Arc;
#[cfg(target_arch = "x86_64")]
use alloc::vec::Vec;

#[cfg(target_arch = "x86_64")]
use crate::arch::{inb, outb};
#[cfg(target_arch = "x86_64")]
use crate::sched;
#[cfg(target_arch = "x86_64")]
use crate::sync::IrqSpinLock;
#[cfg(target_arch = "x86_64")]
use crate::user::cap::{self, CapRights, CapTokenId};
#[cfg(target_arch = "x86_64")]
use crate::user::epoll::{self, EPOLLERR, EPOLLIN, EPOLLOUT};
#[cfg(target_arch = "x86_64")]
use crate::user::{UserProcess, uaccess};

#[cfg(target_arch = "x86_64")]
const COM2_PORT: u16 = 0x2F8;
#[cfg(target_arch = "x86_64")]
const COM2_RING_CAP: usize = 128 * 1024;
#[cfg(target_arch = "x86_64")]
const COM2_MASK: usize = COM2_RING_CAP - 1;
#[cfg(target_arch = "x86_64")]
const COM2_WAITER_SLOTS: usize = 4;
#[cfg(target_arch = "x86_64")]
const COM2_BOUNCE_SIZE: usize = 2048;
#[cfg(target_arch = "x86_64")]
const LOOPBACK_WAIT_LIMIT: usize = 10_000;

#[cfg(target_arch = "x86_64")]
const IER_ERBFI: u8 = 0x01;
#[cfg(target_arch = "x86_64")]
const IER_ETBEI: u8 = 0x02;

static COM2_AVAILABLE: AtomicBool = AtomicBool::new(false);
static COM2_OWNER_OPEN: AtomicBool = AtomicBool::new(false);
#[cfg(target_arch = "x86_64")]
static COM2_RX_OVERRUN_LATCHED: AtomicBool = AtomicBool::new(false);
static COM2_RX_OVERRUNS: AtomicU64 = AtomicU64::new(0);
static COM2_IRQ_COUNT: AtomicU64 = AtomicU64::new(0);
#[cfg(target_arch = "x86_64")]
static COM2_EVENT_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(target_arch = "x86_64")]
static RX_WAITERS: [AtomicU32; COM2_WAITER_SLOTS] =
    [const { AtomicU32::new(sched::IO_WAITER_NONE) }; COM2_WAITER_SLOTS];
#[cfg(target_arch = "x86_64")]
static TX_WAITERS: [AtomicU32; COM2_WAITER_SLOTS] =
    [const { AtomicU32::new(sched::IO_WAITER_NONE) }; COM2_WAITER_SLOTS];

#[cfg(target_arch = "x86_64")]
struct ByteRing {
    buf: Box<[u8]>,
    head: usize,
    tail: usize,
    len: usize,
}

#[cfg(target_arch = "x86_64")]
impl ByteRing {
    fn try_new(cap: usize) -> Option<Self> {
        let mut v = Vec::new();
        v.try_reserve_exact(cap).ok()?;
        v.resize(cap, 0);
        Some(Self {
            buf: v.into_boxed_slice(),
            head: 0,
            tail: 0,
            len: 0,
        })
    }

    #[inline]
    fn clear(&mut self) {
        self.head = 0;
        self.tail = 0;
        self.len = 0;
    }

    #[inline]
    fn len(&self) -> usize {
        self.len
    }

    #[inline]
    fn free(&self) -> usize {
        self.buf.len() - self.len
    }

    #[inline]
    fn push_byte(&mut self, b: u8) -> bool {
        if self.len >= self.buf.len() {
            return false;
        }
        self.buf[self.head] = b;
        self.head = (self.head + 1) & COM2_MASK;
        self.len += 1;
        true
    }

    #[inline]
    fn pop_byte(&mut self) -> Option<u8> {
        if self.len == 0 {
            return None;
        }
        let b = self.buf[self.tail];
        self.tail = (self.tail + 1) & COM2_MASK;
        self.len -= 1;
        Some(b)
    }

    fn peek_slice(&self, out: &mut [u8]) -> usize {
        let n = out.len().min(self.len);
        if n == 0 {
            return 0;
        }
        let cap = self.buf.len();
        let first = n.min(cap - self.tail);
        out[..first].copy_from_slice(&self.buf[self.tail..self.tail + first]);
        if n > first {
            out[first..n].copy_from_slice(&self.buf[..n - first]);
        }
        n
    }

    fn consume(&mut self, n: usize) {
        let actual = n.min(self.len);
        self.tail = (self.tail + actual) & COM2_MASK;
        self.len -= actual;
    }

    fn push_slice(&mut self, data: &[u8]) -> usize {
        let n = data.len().min(self.free());
        if n == 0 {
            return 0;
        }
        let cap = self.buf.len();
        let first = n.min(cap - self.head);
        self.buf[self.head..self.head + first].copy_from_slice(&data[..first]);
        if n > first {
            self.buf[..n - first].copy_from_slice(&data[first..n]);
        }
        self.head = (self.head + n) & COM2_MASK;
        self.len += n;
        n
    }
}

#[cfg(target_arch = "x86_64")]
struct Com2State {
    rx: ByteRing,
    tx: ByteRing,
    tx_irq_enabled: bool,
}

#[cfg(target_arch = "x86_64")]
static COM2_STATE: IrqSpinLock<Option<Com2State>> = IrqSpinLock::new(None);

/// 全局单主 COM2 通道 RAII 句柄：最后一个持有 FD 关闭时自动释放单主锁，允许守护进程重启重连。
pub struct BrokerChannelHandle {
    _private: (),
}

impl Drop for BrokerChannelHandle {
    fn drop(&mut self) {
        COM2_OWNER_OPEN.store(false, Ordering::Release);
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn com2_in(off: u16) -> u8 {
    unsafe { inb(COM2_PORT + off) }
}

#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn com2_out(off: u16, val: u8) {
    unsafe { outb(COM2_PORT + off, val) }
}

#[cfg(target_arch = "x86_64")]
fn set_tx_irq_locked(st: &mut Com2State, enable: bool) {
    if st.tx_irq_enabled != enable {
        let ier = if enable {
            IER_ERBFI | IER_ETBEI
        } else {
            IER_ERBFI
        };
        unsafe { com2_out(1, ier) };
        st.tx_irq_enabled = enable;
    }
}

#[cfg(target_arch = "x86_64")]
fn drain_rx_hw_locked(st: &mut Com2State, max_bytes: usize) -> (bool, bool) {
    let mut got_any = false;
    let mut overrun = false;
    for _ in 0..max_bytes {
        let lsr = unsafe { com2_in(5) };
        if lsr == 0xFF {
            break;
        }
        if (lsr & 0x02) != 0 {
            overrun = true;
        }
        if (lsr & 0x01) == 0 {
            break;
        }
        let b = unsafe { com2_in(0) };
        if !st.rx.push_byte(b) {
            overrun = true;
        } else {
            got_any = true;
        }
    }
    if overrun {
        COM2_RX_OVERRUNS.fetch_add(1, Ordering::Relaxed);
        COM2_RX_OVERRUN_LATCHED.store(true, Ordering::Release);
    }
    (got_any, overrun)
}

#[cfg(target_arch = "x86_64")]
fn refill_tx_hw_locked(st: &mut Com2State) -> bool {
    let mut sent_any = false;
    if st.tx.len() > 0 {
        let lsr = unsafe { com2_in(5) };
        if lsr != 0xFF && (lsr & 0x20) != 0 {
            // 16550A 16B TX FIFO：当 THRE=1 时一次最多压入 16 字节
            for _ in 0..16 {
                let Some(b) = st.tx.pop_byte() else {
                    break;
                };
                unsafe { com2_out(0, b) };
                sent_any = true;
            }
        }
    }
    set_tx_irq_locked(st, st.tx.len() > 0);
    sent_any
}

/// 探测并初始化 COM2 (`0x2F8`, IRQ 3 -> `0x23`) 128 KiB 中断驱动环形通道。
///
/// 须在 `mm::init()`（堆分配可用）之后调用；若 `use_pic_fallback` 为 `true` 且探测成功，自动解除 8259A PIC IRQ 3 屏蔽。
#[cfg(target_arch = "x86_64")]
pub fn init(use_pic_fallback: bool) -> bool {
    COM2_AVAILABLE.store(false, Ordering::Release);
    COM2_RX_OVERRUN_LATCHED.store(false, Ordering::Release);
    COM2_RX_OVERRUNS.store(0, Ordering::Release);

    let hw_ok = unsafe {
        // 1. 拒绝浮空总线
        if com2_in(5) == 0xFF {
            false
        } else {
            // 2. Scratch 寄存器 (0x2FF) 读写验证
            com2_out(7, 0xA5);
            let s1 = com2_in(7);
            com2_out(7, 0x5A);
            let s2 = com2_in(7);
            if s1 != 0xA5 || s2 != 0x5A {
                false
            } else {
                // 3. 关中断 -> 115200 8N1 -> 16B FIFO (14B 触发阈值)
                com2_out(1, 0x00);
                com2_out(3, 0x80);
                com2_out(0, 0x01);
                com2_out(1, 0x00);
                com2_out(3, 0x03);
                com2_out(2, 0xC7);

                // 4. Loopback (0xAE) 自检
                com2_out(4, 0x1E);
                com2_out(0, 0xAE);
                let mut lb_ok = false;
                for _ in 0..LOOPBACK_WAIT_LIMIT {
                    let lsr = com2_in(5);
                    if lsr == 0xFF {
                        break;
                    }
                    if (lsr & 0x01) != 0 {
                        lb_ok = com2_in(0) == 0xAE;
                        break;
                    }
                    core::hint::spin_loop();
                }
                if !lb_ok {
                    com2_out(4, 0x00);
                    false
                } else {
                    // 5. 清空 FIFO，置位 DTR|RTS|OUT2 (0x0B) 接通 ISA IRQ 3
                    com2_out(2, 0xC7);
                    com2_out(4, 0x0B);
                    let _ = com2_in(5);
                    let _ = com2_in(0);
                    let _ = com2_in(2);
                    let _ = com2_in(6);
                    true
                }
            }
        }
    };

    if !hw_ok {
        return false;
    }

    let (Some(rx), Some(tx)) = (
        ByteRing::try_new(COM2_RING_CAP),
        ByteRing::try_new(COM2_RING_CAP),
    ) else {
        unsafe {
            com2_out(1, 0x00);
            com2_out(4, 0x00);
        }
        return false;
    };

    {
        let mut g = COM2_STATE.lock();
        *g = Some(Com2State {
            rx,
            tx,
            tx_irq_enabled: false,
        });
        // 常开 RX 中断 (ERBFI=0x01)，TX 中断仅在 TX 环非空时动态开启
        unsafe { com2_out(1, IER_ERBFI) };
    }

    if use_pic_fallback {
        crate::arch::x86_64::pic::unmask_irq(3);
    }

    COM2_AVAILABLE.store(true, Ordering::Release);
    crate::serial_println!(
        "[VexelOS] COM2: 16550A @ 0x2f8 IRQ3 (vec=0x23) ready (rx=128KiB tx=128KiB irq-driven)"
    );
    true
}

#[inline]
pub fn is_available() -> bool {
    COM2_AVAILABLE.load(Ordering::Acquire)
}

#[allow(dead_code)]
#[inline]
pub fn stats() -> (u64, u64) {
    (
        COM2_IRQ_COUNT.load(Ordering::Relaxed),
        COM2_RX_OVERRUNS.load(Ordering::Relaxed),
    )
}

/// ISA IRQ 3 (`0x23`) 硬中断顶部回调：在 `EOI` 之前排空 RBR 并续填 THR，返回 `(rx_event, tx_event)`。
#[cfg(target_arch = "x86_64")]
pub fn on_irq() -> (bool, bool) {
    if !COM2_AVAILABLE.load(Ordering::Acquire) {
        return (false, false);
    }
    COM2_IRQ_COUNT.fetch_add(1, Ordering::Relaxed);
    let mut rx_ev = false;
    let mut tx_ev = false;
    let mut g = COM2_STATE.lock();
    let Some(st) = g.as_mut() else {
        return (false, false);
    };
    for _ in 0..64 {
        let iir = unsafe { com2_in(2) };
        let (got_rx, ovr) = drain_rx_hw_locked(st, 64);
        if got_rx || ovr {
            rx_ev = true;
        }
        if refill_tx_hw_locked(st) {
            tx_ev = true;
        }
        if (iir & 0x01) != 0 {
            break;
        }
    }
    (rx_ev, tx_ev)
}

/// 严格在 `apic::eoi()` / `pic::send_eoi(3)` 之后调用，唤醒等待读/写的任务并通知 `EventPoll`。
#[cfg(target_arch = "x86_64")]
pub fn after_irq_wake(rx_ev: bool, tx_ev: bool) {
    if !rx_ev && !tx_ev {
        return;
    }
    COM2_EVENT_SEQ.fetch_add(1, Ordering::AcqRel);
    if rx_ev {
        wake_slots(&RX_WAITERS);
    }
    if tx_ev {
        wake_slots(&TX_WAITERS);
    }
    epoll::notify_event();
}

#[cfg(target_arch = "x86_64")]
fn wake_slots(slots: &[AtomicU32; COM2_WAITER_SLOTS]) {
    for slot in slots {
        sched::wake_io_waiter(slot);
    }
}

#[cfg(target_arch = "x86_64")]
fn wait_com2_seq(slots: &[AtomicU32; COM2_WAITER_SLOTS], seq_before: u64) {
    if sched::is_active()
        && crate::arch::are_interrupts_enabled()
        && crate::sync::spinlock::irq_disable_depth() == 0
    {
        if COM2_EVENT_SEQ.load(Ordering::SeqCst) != seq_before {
            return;
        }
        let slot_idx = (sched::current_tid_lockfree() as usize) % COM2_WAITER_SLOTS;
        sched::sleep_on_waiter_if(&slots[slot_idx], 2, || {
            COM2_EVENT_SEQ.load(Ordering::SeqCst) != seq_before
        });
    } else if sched::is_active() {
        sched::yield_now();
    } else {
        core::hint::spin_loop();
    }
}

/// 独占打开 COM2 通道（仅限特权守护进程，未就绪返回 `-ENODEV`，已被占用返回 `-EBUSY`）。
pub fn open_channel() -> Result<Arc<BrokerChannelHandle>, i64> {
    if !COM2_AVAILABLE.load(Ordering::Acquire) {
        return Err(crate::user::syscall::ENODEV);
    }
    if COM2_OWNER_OPEN
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err(crate::user::syscall::EBUSY);
    }

    #[cfg(target_arch = "x86_64")]
    {
        // 打开瞬间清空任何残留开机噪声与旧溢出标志，确保活跃会话起于干净字节流
        let mut g = COM2_STATE.lock();
        if let Some(st) = g.as_mut() {
            st.rx.clear();
            st.tx.clear();
            set_tx_irq_locked(st, false);
            unsafe {
                com2_out(2, 0xC7);
                for _ in 0..32 {
                    let lsr = com2_in(5);
                    if lsr == 0xFF || (lsr & 0x01) == 0 {
                        break;
                    }
                    let _ = com2_in(0);
                }
            }
        }
        COM2_RX_OVERRUN_LATCHED.store(false, Ordering::Release);
    }

    Ok(Arc::new(BrokerChannelHandle { _private: () }))
}

/// 供 `EventPoll` 查询当前 COM2 通道就绪掩码（锁内即时排空一次硬件 FIFO 以防边沿遗漏）。
pub fn epoll_readiness() -> u32 {
    #[cfg(not(target_arch = "x86_64"))]
    {
        0
    }
    #[cfg(target_arch = "x86_64")]
    {
        if !COM2_AVAILABLE.load(Ordering::Acquire) {
            return EPOLLERR;
        }
        let mut g = COM2_STATE.lock();
        let Some(st) = g.as_mut() else {
            return EPOLLERR;
        };
        let _ = drain_rx_hw_locked(st, 64);
        let _ = refill_tx_hw_locked(st);
        let mut mask = 0u32;
        if COM2_RX_OVERRUN_LATCHED.load(Ordering::Acquire) {
            mask |= EPOLLIN | EPOLLERR;
        } else if st.rx.len() > 0 {
            mask |= EPOLLIN;
        }
        if st.tx.free() > 0 {
            mask |= EPOLLOUT;
        }
        mask
    }
}

/// 从 COM2 128 KiB RX 环读取用户数据（若已触发硬件/软件 overrun，立即返回 `-EIO` 触发 fail-closed）。
#[cfg(target_arch = "x86_64")]
pub fn read_user(
    proc: &UserProcess,
    token_id: CapTokenId,
    buf_ptr: u64,
    len: usize,
) -> i64 {
    if len == 0 {
        return 0;
    }
    if !COM2_AVAILABLE.load(Ordering::Acquire) {
        return crate::user::syscall::ENODEV;
    }

    let mut kbuf = [0u8; COM2_BOUNCE_SIZE];
    let want = len.min(COM2_BOUNCE_SIZE);

    loop {
        if proc.is_killed() {
            return crate::user::syscall::EINTR;
        }
        if cap::check_rights(token_id, CapRights::READ).is_err() {
            return crate::user::syscall::EREVOKED;
        }

        let seq_before = COM2_EVENT_SEQ.load(Ordering::Acquire);
        let peeked = {
            let mut g = COM2_STATE.lock();
            let Some(st) = g.as_mut() else {
                return crate::user::syscall::ENODEV;
            };
            let _ = drain_rx_hw_locked(st, 64);
            if COM2_RX_OVERRUN_LATCHED.load(Ordering::Acquire) {
                return crate::user::syscall::EIO;
            }
            st.rx.peek_slice(&mut kbuf[..want])
        };

        if peeked > 0 {
            if let Err(e) = uaccess::copy_to_user(&proc.address_space, buf_ptr, &kbuf[..peeked]) {
                return e;
            }
            {
                let mut g = COM2_STATE.lock();
                if let Some(st) = g.as_mut() {
                    st.rx.consume(peeked);
                }
            }
            return peeked as i64;
        }

        wait_com2_seq(&RX_WAITERS, seq_before);
    }
}

/// 向 COM2 128 KiB TX 环写入用户数据并动态开启 `ETBEI` 中断续传（禁用超时熔断，绝不丢字节）。
#[cfg(target_arch = "x86_64")]
pub fn write_user(
    proc: &UserProcess,
    token_id: CapTokenId,
    buf_ptr: u64,
    len: usize,
) -> i64 {
    if len == 0 {
        return 0;
    }
    if !COM2_AVAILABLE.load(Ordering::Acquire) {
        return crate::user::syscall::ENODEV;
    }

    let mut kbuf = [0u8; COM2_BOUNCE_SIZE];
    let mut total = 0usize;

    while total < len {
        if proc.is_killed() {
            return if total > 0 {
                total as i64
            } else {
                crate::user::syscall::EINTR
            };
        }
        if cap::check_rights(token_id, CapRights::WRITE).is_err() {
            return if total > 0 {
                total as i64
            } else {
                crate::user::syscall::EREVOKED
            };
        }

        let chunk = (len - total).min(COM2_BOUNCE_SIZE);
        let Some(src_va) = buf_ptr.checked_add(total as u64) else {
            return if total > 0 {
                total as i64
            } else {
                crate::user::syscall::EFAULT
            };
        };
        if let Err(e) = uaccess::copy_from_user(&proc.address_space, src_va, &mut kbuf[..chunk]) {
            return if total > 0 { total as i64 } else { e };
        }

        let mut off = 0usize;
        while off < chunk {
            if proc.is_killed() {
                return if total + off > 0 {
                    (total + off) as i64
                } else {
                    crate::user::syscall::EINTR
                };
            }
            let seq_before = COM2_EVENT_SEQ.load(Ordering::Acquire);
            let pushed = {
                let mut g = COM2_STATE.lock();
                let Some(st) = g.as_mut() else {
                    return crate::user::syscall::ENODEV;
                };
                // 先尽力排空 TX FIFO 与 RX FIFO，最大化吞吐并避免 RX 堆积
                let _ = drain_rx_hw_locked(st, 32);
                let _ = refill_tx_hw_locked(st);
                let n = st.tx.push_slice(&kbuf[off..chunk]);
                let _ = refill_tx_hw_locked(st);
                n
            };

            if pushed > 0 {
                off += pushed;
                continue;
            }

            wait_com2_seq(&TX_WAITERS, seq_before);
        }
        total += chunk;
    }

    total as i64
}

#[cfg(not(target_arch = "x86_64"))]
pub fn read_user(
    _proc: &crate::user::UserProcess,
    _token_id: crate::user::cap::CapTokenId,
    _buf_ptr: u64,
    _len: usize,
) -> i64 {
    crate::user::syscall::ENODEV
}

#[cfg(not(target_arch = "x86_64"))]
pub fn write_user(
    _proc: &crate::user::UserProcess,
    _token_id: crate::user::cap::CapTokenId,
    _buf_ptr: u64,
    _len: usize,
) -> i64 {
    crate::user::syscall::ENODEV
}
