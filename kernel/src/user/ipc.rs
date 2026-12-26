//! M12 匿名能力管道（Pipe）与跨进程能力传递双向 IPC 通道子系统。
//!
//! 核心架构与安全不变式：
//! - **Pipe (`PipeEnd`)**：8 KiB 堆分配环形缓冲（零内核栈大数组），经 `IrqSpinLock` 跟踪 `readers`/`writers`、
//!   `event_seq` 与 Dekker 序等待槽位；读端支持 `peek -> copy_to_user -> consume` 防止 `EFAULT` 丢字节，
//!   写端在 `readers == 0` 时返回 `EPIPE (-32)`，两端全程实时核验 `CAP_REVOKE` (`EREVOKED`) 并联动唤醒 `EventPoll`；
//! - **IPC Channel (`IpcChannelEnd`)**：双向连接信道对，每方向最多 `MAX_IPC_QUEUE = 16` 条消息、每条上限 `512 B` 载荷 +
//!   可选 `1` 个单调衰减派生能力句柄（`TransferredCap`）；严格禁止在通道内传递 `IpcChannel` 或 `EventPoll` FD（返回 `EINVAL`），
//!   彻底杜绝 `Arc` 循环引用内存泄漏；关闭通道或异常回滚时一律在**锁外**释放所有未读 `TransferredCap`，保证零 Buddy/SLUB/CapTree 泄漏。

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::arch::{self, pit};
use crate::sched;
use crate::sync::{IrqSpinLock, spinlock};
use crate::user::cap::{self, AuditEventKind, CapError, CapRights, CapTokenId, FdTarget};
use crate::user::epoll;
use crate::user::syscall::{EAGAIN, ECAPMODE, EFAULT, EINTR, EMSGSIZE, EPIPE, EREVOKED, ETIMEDOUT};
use crate::user::{UserProcess, uaccess};

/// 匿名管道环形缓冲容量（8 KiB，堆分配避免占用 16 KiB 受保护内核栈）。
pub const PIPE_BUF_SIZE: usize = 8192;
/// 双向 IPC 通道每方向最大排队消息条数。
pub const MAX_IPC_QUEUE: usize = 16;
/// 双向 IPC 通道单条消息最大有效载荷字节数。
pub const MAX_IPC_MSG_LEN: usize = 512;

const PIPE_WAITER_SLOTS: usize = 4;
const IPC_WAITER_SLOTS: usize = 4;
/// 管道/IPC 读/写单次分块栈上中转缓冲大小（1 KiB）。
const PIPE_BOUNCE_SIZE: usize = 1024;

// ============================================================================
// 1. 匿名能力管道（Pipe）
// ============================================================================

struct PipeRing {
    buf: Box<[u8]>,
    head: usize,
    len: usize,
    readers: usize,
    writers: usize,
}

impl PipeRing {
    fn new() -> Self {
        Self {
            buf: vec![0u8; PIPE_BUF_SIZE].into_boxed_slice(),
            head: 0,
            len: 0,
            readers: 1,
            writers: 1,
        }
    }

    fn peek(&self, dst: &mut [u8]) -> usize {
        let n = dst.len().min(self.len);
        if n == 0 {
            return 0;
        }
        let first = (PIPE_BUF_SIZE - self.head).min(n);
        dst[..first].copy_from_slice(&self.buf[self.head..self.head + first]);
        if n > first {
            dst[first..n].copy_from_slice(&self.buf[..n - first]);
        }
        n
    }

    fn consume(&mut self, count: usize) {
        let n = count.min(self.len);
        self.head = (self.head + n) % PIPE_BUF_SIZE;
        self.len -= n;
    }

    fn write(&mut self, src: &[u8]) -> usize {
        let space = PIPE_BUF_SIZE.saturating_sub(self.len);
        let n = src.len().min(space);
        if n == 0 {
            return 0;
        }
        let tail = (self.head + self.len) % PIPE_BUF_SIZE;
        let first = (PIPE_BUF_SIZE - tail).min(n);
        self.buf[tail..tail + first].copy_from_slice(&src[..first]);
        if n > first {
            self.buf[..n - first].copy_from_slice(&src[first..n]);
        }
        self.len += n;
        n
    }
}

/// 匿名管道共享内核核心（可被 `EventPoll` 安全持有而不影响 `readers`/`writers` 引用计数）。
pub struct PipeCore {
    ring: IrqSpinLock<PipeRing>,
    event_seq: AtomicU64,
    read_waiters: [AtomicU32; PIPE_WAITER_SLOTS],
    write_waiters: [AtomicU32; PIPE_WAITER_SLOTS],
    /// 串行化共享读端跨 `fork()`/`dup2()` 并发 `peek -> copy_to_user -> consume`，绝不持自旋锁拷贝用户态。
    read_busy: AtomicBool,
    // Each end represents one open file description shared by fork and dup.
    nonblocking: [AtomicBool; 2],
}

struct PipeReadGuard<'a> {
    flag: &'a AtomicBool,
}

impl Drop for PipeReadGuard<'_> {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Release);
    }
}

impl PipeCore {
    fn new() -> Self {
        Self {
            ring: IrqSpinLock::new(PipeRing::new()),
            event_seq: AtomicU64::new(0),
            read_waiters: [const { AtomicU32::new(sched::IO_WAITER_NONE) }; PIPE_WAITER_SLOTS],
            write_waiters: [const { AtomicU32::new(sched::IO_WAITER_NONE) }; PIPE_WAITER_SLOTS],
            read_busy: AtomicBool::new(false),
            nonblocking: [const { AtomicBool::new(false) }; 2],
        }
    }

    fn lock_read(&self) -> PipeReadGuard<'_> {
        while self
            .read_busy
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            sched::yield_now();
        }
        PipeReadGuard {
            flag: &self.read_busy,
        }
    }

    fn wake_readers(&self) {
        for slot in &self.read_waiters {
            sched::wake_io_waiter(slot);
        }
    }

    fn wake_writers(&self) {
        for slot in &self.write_waiters {
            sched::wake_io_waiter(slot);
        }
    }

    /// 供 `SYS_STAT` 查询当前管道可读字节数。
    pub fn buffered_len(&self) -> usize {
        self.ring.lock().len
    }

    /// 供 `EventPoll` 检查被监视的管道端是否仍有打开句柄（读端 `readers > 0`，写端 `writers > 0`）。
    pub fn has_open_end(&self, is_write: bool) -> bool {
        let g = self.ring.lock();
        if is_write {
            g.writers > 0
        } else {
            g.readers > 0
        }
    }

    /// 供 `EventPoll` 计算管道实时就绪事件掩码（绝不修改 `readers`/`writers`）。
    pub fn epoll_readiness(&self, is_write: bool) -> u32 {
        let g = self.ring.lock();
        let mut mask = 0u32;
        if !is_write {
            if g.len > 0 {
                mask |= epoll::EPOLLIN;
            }
            if g.writers == 0 {
                mask |= epoll::EPOLLHUP;
            }
        } else if g.readers == 0 {
            mask |= epoll::EPOLLERR | epoll::EPOLLHUP;
        } else if g.len < PIPE_BUF_SIZE {
            mask |= epoll::EPOLLOUT;
        }
        mask
    }
}

/// 匿名管道单端句柄（持有 `readers` 或 `writers` 精确计数，随 `Clone`/`Drop` 同步维护）。
pub struct PipeEnd {
    core: Arc<PipeCore>,
    is_write: bool,
}

impl PipeEnd {
    /// 创建一对相连的匿名管道句柄 `(read_end, write_end)`。
    pub fn new_pair() -> (Self, Self) {
        let core = Arc::new(PipeCore::new());
        let read_end = Self {
            core: Arc::clone(&core),
            is_write: false,
        };
        let write_end = Self {
            core,
            is_write: true,
        };
        (read_end, write_end)
    }

    #[inline]
    pub fn nonblocking(&self) -> bool {
        self.core.nonblocking[self.is_write as usize].load(Ordering::Acquire)
    }

    pub fn set_nonblocking(&self, enabled: bool) {
        self.core.nonblocking[self.is_write as usize].store(enabled, Ordering::Release);
    }

    pub fn is_write(&self) -> bool {
        self.is_write
    }

    /// 返回底层 [`PipeCore`] 句柄（供 `EventPoll` 监视就绪而不影响 `readers`/`writers` 计数）。
    #[inline]
    pub fn core_handle(&self) -> Arc<PipeCore> {
        Arc::clone(&self.core)
    }

    #[inline]
    pub fn buffered_len(&self) -> usize {
        self.core.buffered_len()
    }

    /// 仅限 x86_64 `qemu-test`：非阻塞排空当前管道可读数据到内核缓冲，唤醒阻塞写端；返回 `true` 表示所有写端已关闭且缓冲已排空。
    #[cfg(all(feature = "qemu-test", target_arch = "x86_64"))]
    pub fn drain_to_vec(&self, out: &mut Vec<u8>) -> bool {
        let mut tmp = [0u8; 512];
        loop {
            let (n, eof) = {
                let mut g = self.core.ring.lock();
                let n = g.peek(&mut tmp);
                if n > 0 {
                    g.consume(n);
                }
                (n, g.writers == 0 && g.len == 0)
            };
            if n > 0 {
                out.extend_from_slice(&tmp[..n]);
                self.core.event_seq.fetch_add(1, Ordering::AcqRel);
                self.core.wake_writers();
            }
            if n < tmp.len() {
                return eof;
            }
        }
    }
}

impl Clone for PipeEnd {
    fn clone(&self) -> Self {
        {
            let mut g = self.core.ring.lock();
            if self.is_write {
                g.writers = g.writers.saturating_add(1);
            } else {
                g.readers = g.readers.saturating_add(1);
            }
        }
        Self {
            core: Arc::clone(&self.core),
            is_write: self.is_write,
        }
    }
}

impl Drop for PipeEnd {
    fn drop(&mut self) {
        let became_zero = {
            let mut g = self.core.ring.lock();
            if self.is_write {
                g.writers = g.writers.saturating_sub(1);
                g.writers == 0
            } else {
                g.readers = g.readers.saturating_sub(1);
                g.readers == 0
            }
        };
        if became_zero {
            self.core.event_seq.fetch_add(1, Ordering::SeqCst);
            if self.is_write {
                self.core.wake_readers();
            } else {
                self.core.wake_writers();
            }
            epoll::notify_event();
        }
    }
}

/// 从管道读端安全读取数据至用户态（`peek -> copy_to_user -> consume`，杜绝 `EFAULT` 丢字节；空且有写端时休眠唤醒）。
#[inline(never)]
pub fn pipe_read(
    proc: &UserProcess,
    token_id: CapTokenId,
    pipe: &PipeEnd,
    buf_ptr: u64,
    len: usize,
) -> i64 {
    let chunk = len.min(PIPE_BOUNCE_SIZE);
    if chunk == 0 {
        return 0;
    }
    if let Err(e) = uaccess::validate_user_range(buf_ptr, chunk) {
        return e;
    }

    let mut kbuf = [0u8; PIPE_BOUNCE_SIZE];

    loop {
        if proc.is_killed() || crate::user::linux::interrupted(proc) {
            return EINTR;
        }
        if let Err((CapError::Revoked, _)) = cap::check_rights(token_id, CapRights::READ) {
            return EREVOKED;
        }

        // M12 P2-3: 仅在 `peek -> copy_to_user -> consume` 窗口内持有 `read_busy`，
        // 管道为空准备休眠前必须释放，杜绝并发 `fork()` 读端相互饥饿阻塞。
        let rd_guard = pipe.core.lock_read();
        if let Err((CapError::Revoked, _)) = cap::check_rights(token_id, CapRights::READ) {
            drop(rd_guard);
            return EREVOKED;
        }
        let seq_before = pipe.core.event_seq.load(Ordering::SeqCst);
        let (peeked, writers) = {
            let g = pipe.core.ring.lock();
            (g.peek(&mut kbuf[..chunk]), g.writers)
        };

        if peeked > 0 {
            if let Err(e) = uaccess::copy_to_user(&proc.address_space, buf_ptr, &kbuf[..peeked]) {
                drop(rd_guard);
                return e;
            }
            {
                let mut g = pipe.core.ring.lock();
                g.consume(peeked);
            }
            drop(rd_guard);
            pipe.core.event_seq.fetch_add(1, Ordering::SeqCst);
            pipe.core.wake_writers();
            epoll::notify_event();
            return peeked as i64;
        }

        drop(rd_guard);

        if writers == 0 {
            return 0; // EOF
        }

        if pipe.nonblocking() {
            return EAGAIN;
        }
        wait_seq_or_yield(&pipe.core.read_waiters, &pipe.core.event_seq, seq_before, 5);
    }
}

/// 向管道写端安全写入数据（无读端返回 `EPIPE (-32)`；满且有读端时休眠唤醒；全程核验 `CAP_REVOKE`）。
#[inline(never)]
pub fn pipe_write(
    proc: &UserProcess,
    token_id: CapTokenId,
    pipe: &PipeEnd,
    buf_ptr: u64,
    len: usize,
) -> i64 {
    if len == 0 {
        return 0;
    }
    if let Err(e) = uaccess::validate_user_range(buf_ptr, len) {
        return e;
    }

    // Linux PIPE_BUF writes must commit in one ring operation. Keep larger
    // bounce buffers off the 16 KiB kernel stack and outside the ring lock.
    let atomic = len <= 4096 && proc.personality() == crate::user::AbiPersonality::Linux;
    let mut small = [0u8; PIPE_BOUNCE_SIZE];
    let mut large = Vec::new();
    let kbuf = if atomic && len > small.len() {
        if large.try_reserve_exact(len).is_err() {
            return crate::user::syscall::ENOMEM;
        }
        large.resize(len, 0);
        large.as_mut_slice()
    } else {
        &mut small[..]
    };
    let mut total = 0usize;

    while total < len {
        let chunk = (len - total).min(kbuf.len());
        let Some(src_va) = buf_ptr.checked_add(total as u64) else {
            return if total > 0 { total as i64 } else { EFAULT };
        };
        if let Err(e) = uaccess::copy_from_user(&proc.address_space, src_va, &mut kbuf[..chunk]) {
            return if total > 0 { total as i64 } else { e };
        }

        let mut chunk_off = 0usize;
        while chunk_off < chunk {
            if proc.is_killed() || crate::user::linux::interrupted(proc) {
                return if total > 0 { total as i64 } else { EINTR };
            }
            if let Err((CapError::Revoked, _)) = cap::check_rights(token_id, CapRights::WRITE) {
                return if total > 0 { total as i64 } else { EREVOKED };
            }
            let seq_before = pipe.core.event_seq.load(Ordering::SeqCst);
            let (wrote, readers) = {
                let mut g = pipe.core.ring.lock();
                if g.readers == 0 {
                    (0usize, 0usize)
                } else if atomic && PIPE_BUF_SIZE - g.len < len {
                    (0, g.readers)
                } else {
                    let w = g.write(&kbuf[chunk_off..chunk]);
                    (w, g.readers)
                }
            };

            if readers == 0 {
                return if total > 0 { total as i64 } else { EPIPE };
            }
            if wrote > 0 {
                chunk_off += wrote;
                total += wrote;
                pipe.core.event_seq.fetch_add(1, Ordering::SeqCst);
                pipe.core.wake_readers();
                epoll::notify_event();
            } else if pipe.nonblocking() {
                return if total > 0 { total as i64 } else { EAGAIN };
            } else {
                wait_seq_or_yield(
                    &pipe.core.write_waiters,
                    &pipe.core.event_seq,
                    seq_before,
                    5,
                );
            }
        }
    }

    total as i64
}

// ============================================================================
// 2. 跨进程能力传递双向 IPC 通道（IpcChannel）
// ============================================================================

/// 随 IPC 消息在进程间传递的单调衰减能力描述符（RAII：若未安装入接收进程表则自动释放 `CapTree` 令牌，杜绝泄漏）。
pub struct TransferredCap {
    token_id: CapTokenId,
    target: Option<FdTarget>,
}

impl TransferredCap {
    pub fn new(token_id: CapTokenId, target: FdTarget) -> Self {
        Self {
            token_id,
            target: Some(target),
        }
    }

    /// 检查随消息传递的能力目标是否为 `TcpSocket`（供子域零网络强制拦截使用）。
    #[inline]
    pub fn is_tcp_socket(&self) -> bool {
        matches!(self.target, Some(FdTarget::TcpSocket(_)))
    }

    /// 消费并移交所有权给接收进程 `CapTable`（清零内部 `token_id` 避免 `Drop` 重复释放）。
    pub fn into_parts(mut self) -> (CapTokenId, FdTarget) {
        let token_id = self.token_id;
        self.token_id = 0;
        let target = self
            .target
            .take()
            .expect("TransferredCap target missing on into_parts");
        (token_id, target)
    }
}

impl Drop for TransferredCap {
    fn drop(&mut self) {
        if self.token_id != 0 {
            cap::release_token(self.token_id);
            self.token_id = 0;
        }
        // `self.target` 随之在锁外安全析构
    }
}

/// 双向 IPC 通道每方向字节流环形缓冲容量（64 KiB，按需堆分配，供 `CR_BROKER_FD` 全双工 `read`/`write` 使用）。
const IPC_STREAM_BUF_SIZE: usize = 65_536;

struct IpcStreamRing {
    buf: Box<[u8]>,
    head: usize,
    len: usize,
}

impl IpcStreamRing {
    fn try_new() -> Option<Box<Self>> {
        let mut v = Vec::new();
        v.try_reserve_exact(IPC_STREAM_BUF_SIZE).ok()?;
        v.resize(IPC_STREAM_BUF_SIZE, 0);
        Some(Box::new(Self {
            buf: v.into_boxed_slice(),
            head: 0,
            len: 0,
        }))
    }

    #[inline]
    fn free(&self) -> usize {
        IPC_STREAM_BUF_SIZE.saturating_sub(self.len)
    }

    fn peek(&self, dst: &mut [u8]) -> usize {
        let n = dst.len().min(self.len);
        if n == 0 {
            return 0;
        }
        let first = (IPC_STREAM_BUF_SIZE - self.head).min(n);
        dst[..first].copy_from_slice(&self.buf[self.head..self.head + first]);
        if n > first {
            dst[first..n].copy_from_slice(&self.buf[..n - first]);
        }
        n
    }

    fn consume(&mut self, count: usize) {
        let n = count.min(self.len);
        self.head = (self.head + n) % IPC_STREAM_BUF_SIZE;
        self.len -= n;
    }

    fn write(&mut self, src: &[u8]) -> usize {
        let n = src.len().min(self.free());
        if n == 0 {
            return 0;
        }
        let tail = (self.head + self.len) % IPC_STREAM_BUF_SIZE;
        let first = (IPC_STREAM_BUF_SIZE - tail).min(n);
        self.buf[tail..tail + first].copy_from_slice(&src[..first]);
        if n > first {
            self.buf[..n - first].copy_from_slice(&src[first..n]);
        }
        self.len += n;
        n
    }
}

struct IpcMessage {
    payload: Vec<u8>,
    cap: Option<TransferredCap>,
}

struct IpcChannelState {
    queues: [VecDeque<IpcMessage>; 2],
    streams: [Option<Box<IpcStreamRing>>; 2],
    open_ends: [usize; 2],
}

impl IpcChannelState {
    fn new() -> Self {
        Self {
            queues: [VecDeque::new(), VecDeque::new()],
            streams: [None, None],
            open_ends: [1, 1],
        }
    }
}

/// 双向能力传递 IPC 通道内核核心（可由 `EventPoll` 安全持有而不影响 `open_ends` 关闭检测）。
pub struct IpcChannelCore {
    state: IrqSpinLock<IpcChannelState>,
    event_seq: AtomicU64,
    waiters: [[AtomicU32; IPC_WAITER_SLOTS]; 2],
    /// 串行化各端字节流并发 `peek -> copy_to_user -> consume`，绝不持自旋锁拷贝用户态。
    stream_read_busy: [AtomicBool; 2],
    /// 各端字节流非阻塞模式标记（置位后满写/空读立即返回 `-EAGAIN`，供 `vexel_brokerd` 消除停读租户阻塞）。
    stream_nonblock: [AtomicBool; 2],
}

impl IpcChannelCore {
    fn new(nonblock_a: bool, nonblock_b: bool) -> Self {
        Self {
            state: IrqSpinLock::new(IpcChannelState::new()),
            event_seq: AtomicU64::new(0),
            waiters: [
                [const { AtomicU32::new(sched::IO_WAITER_NONE) }; IPC_WAITER_SLOTS],
                [const { AtomicU32::new(sched::IO_WAITER_NONE) }; IPC_WAITER_SLOTS],
            ],
            stream_read_busy: [AtomicBool::new(false), AtomicBool::new(false)],
            stream_nonblock: [AtomicBool::new(nonblock_a), AtomicBool::new(nonblock_b)],
        }
    }

    fn lock_stream_read(&self, side: usize) -> PipeReadGuard<'_> {
        while self.stream_read_busy[side]
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            if crate::arch::are_interrupts_enabled() && spinlock::irq_disable_depth() == 0 {
                sched::yield_now();
            } else {
                core::hint::spin_loop();
            }
        }
        PipeReadGuard {
            flag: &self.stream_read_busy[side],
        }
    }

    fn wake_side(&self, side: usize) {
        for slot in &self.waiters[side] {
            sched::wake_io_waiter(slot);
        }
    }

    /// 供 `SYS_STAT` 查询本端待收消息队列长度。
    pub fn queued_count(&self, side: usize) -> usize {
        self.state.lock().queues[side].len()
    }

    /// 供 `EventPoll` 检查被监视的 IPC 通道本端是否仍有打开句柄。
    pub fn has_open_side(&self, side: usize) -> bool {
        self.state.lock().open_ends[side] > 0
    }

    /// 供 `EventPoll` 计算通道实时就绪事件掩码（同时覆盖消息队列与全双工字节流缓冲）。
    pub fn epoll_readiness(&self, side: usize) -> u32 {
        let g = self.state.lock();
        let peer = 1 - side;
        let mut mask = 0u32;
        let stream_in = g.streams[side].as_ref().is_some_and(|s| s.len > 0);
        if !g.queues[side].is_empty() || stream_in {
            mask |= epoll::EPOLLIN;
        }
        if g.open_ends[peer] == 0 {
            mask |= epoll::EPOLLHUP;
        } else {
            let stream_out = g.streams[peer]
                .as_ref()
                .map_or(true, |s| s.free() > 0);
            if g.queues[peer].len() < MAX_IPC_QUEUE && stream_out {
                mask |= epoll::EPOLLOUT;
            }
        }
        mask
    }
}

/// 双向 IPC 通道端点句柄（`side = 0` 或 `1`，随 `Clone`/`Drop` 精确维护 `open_ends` 并在关闭时锁外排空未读能力）。
pub struct IpcChannelEnd {
    core: Arc<IpcChannelCore>,
    side: usize,
}

impl IpcChannelEnd {
    /// 创建一对互相连接的 IPC 通道端点 `(end_a, end_b)`。
    #[allow(dead_code)]
    pub fn new_pair() -> (Self, Self) {
        Self::new_pair_ex(false, false)
    }

    /// 创建一对互相连接的 IPC 通道端点，可分别指定两端字节流是否启用非阻塞模式。
    pub fn new_pair_ex(nonblock_a: bool, nonblock_b: bool) -> (Self, Self) {
        let core = Arc::new(IpcChannelCore::new(nonblock_a, nonblock_b));
        let end_a = Self {
            core: Arc::clone(&core),
            side: 0,
        };
        let end_b = Self { core, side: 1 };
        (end_a, end_b)
    }

    #[inline]
    pub fn side(&self) -> usize {
        self.side
    }

    /// 返回底层 [`IpcChannelCore`] 句柄（供 `EventPoll` 监视就绪而不影响 `open_ends`）。
    #[inline]
    pub fn core_handle(&self) -> Arc<IpcChannelCore> {
        Arc::clone(&self.core)
    }

    #[inline]
    pub fn queued_count(&self) -> usize {
        self.core.queued_count(self.side)
    }

    /// 仅限 `qemu-test`：读取当前通道 `event_seq` 代际计数。
    #[cfg(feature = "qemu-test")]
    #[inline]
    pub fn event_seq(&self) -> u64 {
        self.core.event_seq.load(Ordering::SeqCst)
    }

    /// 仅限 `qemu-test`：模拟接收路径弹出首条消息进入空队列窗口后触发 `push_front_rollback`。
    #[cfg(feature = "qemu-test")]
    pub fn debug_pop_and_rollback_after<F: FnOnce()>(&self, while_empty: F) -> bool {
        let popped = {
            let mut g = self.core.state.lock();
            g.queues[self.side].pop_front()
        };
        let Some(msg) = popped else {
            return false;
        };
        while_empty();
        self.push_front_rollback(msg);
        true
    }

    /// 向对端发送一条带可选单调衰减能力的 IPC 消息（队列满返回 `EAGAIN`，对端已关闭返回 `EPIPE`）。
    pub fn send_msg(
        &self,
        payload: Vec<u8>,
        cap_opt: Option<TransferredCap>,
    ) -> Result<usize, i64> {
        let peer = 1 - self.side;
        let msg_len = payload.len();
        let msg = IpcMessage {
            payload,
            cap: cap_opt,
        };
        // 将失败时需释放的消息带出锁外析构，绝不在 IrqSpinLock 内析构 TransferredCap！
        let rejected_msg: Option<(IpcMessage, i64)> = {
            let mut g = self.core.state.lock();
            if g.open_ends[peer] == 0 {
                Some((msg, EPIPE))
            } else if g.queues[peer].len() >= MAX_IPC_QUEUE {
                Some((msg, EAGAIN))
            } else {
                g.queues[peer].push_back(msg);
                None
            }
        };

        if let Some((dropped_msg, err)) = rejected_msg {
            drop(dropped_msg);
            return Err(err);
        }

        self.core.event_seq.fetch_add(1, Ordering::SeqCst);
        self.core.wake_side(peer);
        epoll::notify_event();
        Ok(msg_len)
    }

    /// 全双工字节流读取（供标准 POSIX `read()` 与 `vexel-brokerd` 复用 `SYS_IPC_PAIR` 信道）：
    /// - 缓冲有数据时立即返回 `1..=min(len, 4096)` 字节；
    /// - 缓冲为空且对端已关闭返回 `0` (EOF)，否则休眠等待唤醒。
    #[inline(never)]
    pub fn stream_read(
        &self,
        proc: &UserProcess,
        token_id: CapTokenId,
        buf_ptr: u64,
        len: usize,
    ) -> i64 {
        let want = len.min(PIPE_BOUNCE_SIZE);
        if want == 0 {
            return 0;
        }
        if let Err(e) = uaccess::validate_user_range(buf_ptr, want) {
            return e;
        }
        let peer = 1 - self.side;
        let mut kbuf = [0u8; PIPE_BOUNCE_SIZE];

        loop {
            if proc.is_killed() {
                return EINTR;
            }
            if let Err((CapError::Revoked, _)) = cap::check_rights(token_id, CapRights::READ) {
                return EREVOKED;
            }
            let seq_before = self.core.event_seq.load(Ordering::SeqCst);
            let read_guard = self.core.lock_stream_read(self.side);
            let (peeked, peer_open) = {
                let g = self.core.state.lock();
                let n = g.streams[self.side]
                    .as_ref()
                    .map_or(0, |s| s.peek(&mut kbuf[..want]));
                (n, g.open_ends[peer])
            };
            if peeked > 0 {
                if let Err(e) = uaccess::copy_to_user(&proc.address_space, buf_ptr, &kbuf[..peeked])
                {
                    return e;
                }
                {
                    let mut g = self.core.state.lock();
                    if let Some(s) = g.streams[self.side].as_mut() {
                        s.consume(peeked);
                    }
                }
                drop(read_guard);
                self.core.event_seq.fetch_add(1, Ordering::SeqCst);
                self.core.wake_side(peer);
                epoll::notify_event();
                return peeked as i64;
            }
            drop(read_guard);
            if peer_open == 0 {
                return 0;
            }
            if self.core.stream_nonblock[self.side].load(Ordering::Acquire) {
                return EAGAIN;
            }
            wait_seq_or_yield(
                &self.core.waiters[self.side],
                &self.core.event_seq,
                seq_before,
                5,
            );
        }
    }

    /// 全双工字节流写入（有可用空间时立即写入并返回写入字节数，不阻塞多会话事件循环；满时休眠，对端已关返回 `EPIPE`）。
    #[inline(never)]
    pub fn stream_write(
        &self,
        proc: &UserProcess,
        token_id: CapTokenId,
        buf_ptr: u64,
        len: usize,
    ) -> i64 {
        let want = len.min(PIPE_BOUNCE_SIZE);
        if want == 0 {
            return 0;
        }
        if let Err(e) = uaccess::validate_user_range(buf_ptr, want) {
            return e;
        }
        let mut kbuf = [0u8; PIPE_BOUNCE_SIZE];
        if let Err(e) = uaccess::copy_from_user(&proc.address_space, buf_ptr, &mut kbuf[..want]) {
            return e;
        }
        let peer = 1 - self.side;

        loop {
            if proc.is_killed() {
                return EINTR;
            }
            if let Err((CapError::Revoked, _)) = cap::check_rights(token_id, CapRights::WRITE) {
                return EREVOKED;
            }
            let seq_before = self.core.event_seq.load(Ordering::SeqCst);
            // 若对端字节流缓冲尚未分配，在锁外可失败分配后再安装，严禁在 IrqSpinLock 内分配大块内存
            let need_alloc = {
                let g = self.core.state.lock();
                if g.open_ends[peer] == 0 {
                    return EPIPE;
                }
                g.streams[peer].is_none()
            };
            if need_alloc {
                let Some(fresh) = IpcStreamRing::try_new() else {
                    return crate::user::syscall::ENOMEM;
                };
                let mut unused = Some(fresh);
                {
                    let mut g = self.core.state.lock();
                    if g.streams[peer].is_none() {
                        g.streams[peer] = unused.take();
                    }
                }
                // 竞态多余分配的 64 KiB Box 严格在 IrqSpinLock 外释放，绝不持关中断自旋锁 drop 堆内存
                drop(unused);
            }
            let (written, peer_open) = {
                let mut g = self.core.state.lock();
                let open = g.open_ends[peer];
                if open == 0 {
                    (0, 0)
                } else {
                    let n = g.streams[peer]
                        .as_mut()
                        .map_or(0, |s| s.write(&kbuf[..want]));
                    (n, open)
                }
            };
            if peer_open == 0 {
                return EPIPE;
            }
            if written > 0 {
                self.core.event_seq.fetch_add(1, Ordering::SeqCst);
                self.core.wake_side(peer);
                epoll::notify_event();
                return written as i64;
            }
            if self.core.stream_nonblock[self.side].load(Ordering::Acquire) {
                return EAGAIN;
            }
            wait_seq_or_yield(
                &self.core.waiters[self.side],
                &self.core.event_seq,
                seq_before,
                5,
            );
        }
    }

    /// 从本端接收一条 IPC 消息（含可选转移能力），严格按 `timeout_ms` 阻塞或超时，
    /// 并在 `EFAULT`/`EMFILE`/`EMSGSIZE` 时无损回滚放回队头（零消息与能力泄漏）。
    #[inline(never)]
    pub fn recv_msg(
        &self,
        proc: &UserProcess,
        token_id: CapTokenId,
        buf_ptr: u64,
        buf_len: usize,
        recv_fd_out_ptr: u64,
        timeout_ms: u64,
    ) -> i64 {
        let peer = 1 - self.side;
        let check_len = buf_len.min(MAX_IPC_MSG_LEN);
        if let Err(e) = uaccess::validate_user_range(buf_ptr, check_len) {
            return e;
        }
        if recv_fd_out_ptr != 0 {
            if let Err(e) = uaccess::validate_user_range(recv_fd_out_ptr, 8) {
                return e;
            }
        }

        let start_tick = pit::ticks();
        let infinite_wait = timeout_ms == u64::MAX;
        let timeout_ticks = if timeout_ms == 0 || infinite_wait {
            0
        } else {
            ((timeout_ms.saturating_add(9)) / 10).max(1)
        };
        let mut fallback_yields = 0u64;

        loop {
            if proc.is_killed() {
                return EINTR;
            }
            if let Err((CapError::Revoked, _)) = cap::check_rights(token_id, CapRights::READ) {
                return EREVOKED;
            }

            let seq_before = self.core.event_seq.load(Ordering::SeqCst);
            enum PopOutcome {
                Msg(IpcMessage),
                TooLarge,
                Eof,
                Empty,
            }

            let outcome = {
                let mut g = self.core.state.lock();
                if let Some(front) = g.queues[self.side].front() {
                    if front.payload.len() > buf_len {
                        PopOutcome::TooLarge
                    } else {
                        PopOutcome::Msg(g.queues[self.side].pop_front().unwrap())
                    }
                } else if g.open_ends[peer] == 0 {
                    PopOutcome::Eof
                } else {
                    PopOutcome::Empty
                }
            };

            match outcome {
                PopOutcome::TooLarge => return EMSGSIZE,
                PopOutcome::Eof => return 0,
                PopOutcome::Msg(mut msg) => {
                    // [P0-1] 子域/分支视图禁止经 IPC 安装 TcpSocket 能力（锁外安全析构 msg 零泄漏，记 NetDenied 并返回 ECAPMODE）
                    if (proc.domain_id() != 0 || proc.has_branch_ctx())
                        && msg.cap.as_ref().is_some_and(TransferredCap::is_tcp_socket)
                    {
                        drop(msg);
                        cap::record_cap_event(
                            proc.pid(),
                            AuditEventKind::NetDenied,
                            -1,
                            token_id,
                            CapRights::EMPTY,
                            CapRights::READ,
                            "DOMAIN_IPC_TCP_RECV_DENIED",
                        );
                        self.core.event_seq.fetch_add(1, Ordering::SeqCst);
                        self.core.wake_side(peer);
                        epoll::notify_event();
                        return ECAPMODE;
                    }
                    let payload_len = msg.payload.len();
                    // 若消息携带转移能力且调用方提供接收槽，则先预留 FD 槽位再拷贝用户态，失败全部无损回滚
                    if msg.cap.is_some() && recv_fd_out_ptr != 0 {
                        let new_fd = match proc.cap_table.lock().reserve_fd() {
                            Ok(fd) => fd,
                            Err(e) => {
                                self.push_front_rollback(msg);
                                return crate::user::syscall::cap_err_to_errno_pub(e);
                            }
                        };
                        if payload_len > 0
                            && let Err(e) = uaccess::copy_to_user(
                                &proc.address_space,
                                buf_ptr,
                                &msg.payload,
                            )
                        {
                            proc.cap_table.lock().cancel_reserved_fd(new_fd);
                            self.push_front_rollback(msg);
                            return e;
                        }
                        let fd_bytes = (new_fd as i64).to_le_bytes();
                        if let Err(e) = uaccess::copy_to_user(
                            &proc.address_space,
                            recv_fd_out_ptr,
                            &fd_bytes,
                        ) {
                            proc.cap_table.lock().cancel_reserved_fd(new_fd);
                            self.push_front_rollback(msg);
                            return e;
                        }
                        let (cap_tok, cap_target) = msg.cap.take().unwrap().into_parts();
                        proc.cap_table
                            .lock()
                            .commit_reserved_fd(new_fd, cap_tok, cap_target);
                    } else {
                        if payload_len > 0
                            && let Err(e) = uaccess::copy_to_user(
                                &proc.address_space,
                                buf_ptr,
                                &msg.payload,
                            )
                        {
                            self.push_front_rollback(msg);
                            return e;
                        }
                        if recv_fd_out_ptr != 0 {
                            let no_fd_bytes = (-1i64).to_le_bytes();
                            if let Err(e) = uaccess::copy_to_user(
                                &proc.address_space,
                                recv_fd_out_ptr,
                                &no_fd_bytes,
                            ) {
                                self.push_front_rollback(msg);
                                return e;
                            }
                        }
                        // 若调用方传入 recv_fd_out_ptr == 0 但消息含能力，锁外 drop(msg) 自动释放令牌与目标
                        drop(msg);
                    }

                    self.core.event_seq.fetch_add(1, Ordering::SeqCst);
                    self.core.wake_side(peer);
                    epoll::notify_event();
                    return payload_len as i64;
                }
                PopOutcome::Empty => {
                    if timeout_ms == 0 {
                        return EAGAIN;
                    }
                    let rem_ticks = if infinite_wait {
                        5
                    } else if pit::is_calibrated() {
                        let elapsed = pit::ticks().wrapping_sub(start_tick);
                        if elapsed >= timeout_ticks {
                            return ETIMEDOUT;
                        }
                        (timeout_ticks - elapsed).min(5)
                    } else {
                        fallback_yields += 1;
                        if fallback_yields > timeout_ticks.max(1).saturating_mul(64) {
                            return ETIMEDOUT;
                        }
                        1
                    };
                    wait_seq_or_yield(
                        &self.core.waiters[self.side],
                        &self.core.event_seq,
                        seq_before,
                        rem_ticks,
                    );
                }
            }
        }
    }

    fn push_front_rollback(&self, msg: IpcMessage) {
        {
            let mut g = self.core.state.lock();
            g.queues[self.side].push_front(msg);
        }
        self.core.event_seq.fetch_add(1, Ordering::SeqCst);
        self.core.wake_side(self.side);
        epoll::notify_event();
    }
}

impl Clone for IpcChannelEnd {
    fn clone(&self) -> Self {
        {
            let mut g = self.core.state.lock();
            g.open_ends[self.side] = g.open_ends[self.side].saturating_add(1);
        }
        Self {
            core: Arc::clone(&self.core),
            side: self.side,
        }
    }
}

impl Drop for IpcChannelEnd {
    fn drop(&mut self) {
        let peer = 1 - self.side;
        // 严守 M8 P0-1 锁外析构不变式：当本端全部引用归零时，把本端未读队列整体搬出锁外析构
        let (became_zero, drained): (bool, Option<VecDeque<IpcMessage>>) = {
            let mut g = self.core.state.lock();
            g.open_ends[self.side] = g.open_ends[self.side].saturating_sub(1);
            if g.open_ends[self.side] == 0 {
                let q = core::mem::take(&mut g.queues[self.side]);
                (true, Some(q))
            } else {
                (false, None)
            }
        };
        drop(drained);
        if became_zero {
            self.core.event_seq.fetch_add(1, Ordering::SeqCst);
            self.core.wake_side(peer);
            self.core.wake_side(self.side);
            epoll::notify_event();
        }
    }
}

/// 统一 SMP 安全事件序列睡眠/礼让等待辅助（Dekker `SeqCst` 序，杜绝多核丢失唤醒与死循环）。
fn wait_seq_or_yield<const N: usize>(
    waiters: &[AtomicU32; N],
    seq: &AtomicU64,
    seq_before: u64,
    max_ticks: u64,
) {
    if sched::is_active()
        && arch::are_interrupts_enabled()
        && spinlock::irq_disable_depth() == 0
    {
        if seq.load(Ordering::SeqCst) != seq_before {
            return;
        }
        let slot_idx = (sched::current_tid_lockfree() as usize) % N;
        sched::sleep_on_waiter_if(&waiters[slot_idx], max_ticks.clamp(1, 5), || {
            seq.load(Ordering::SeqCst) != seq_before
        });
    } else if sched::is_active() {
        sched::yield_now();
    } else {
        core::hint::spin_loop();
    }
}
