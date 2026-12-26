//! M12 内核事件多路复用器 `EventPoll`（`SYS_EPOLL_CREATE`/`SYS_EPOLL_CTL`/`SYS_EPOLL_WAIT`）。
//!
//! 关键设计要点：
//! - 单个 `EventPoll` 实例最多监视 `MAX_EPOLL_TARGETS = 32` 个目标，覆盖 **Pipe**、**IPC Channel** 与 **TCP Socket**；
//! - 严禁将 `EventPoll` 自身嵌套加入 `EventPoll`（返回 `EINVAL`），彻底杜绝 `Arc` 循环引用泄漏；
//! - 对 Pipe/IPC 持有底层 `Arc<PipeCore>` / `Arc<IpcChannelCore>`（不影响 `readers`/`writers`/`open_ends` 关闭计数），
//!   对 TCP 持有轻量代际句柄 `TcpHandle`（不延迟套接字关闭），并校验 `CapTokenId` 吊销状态（已吊销即时上报 `EPOLLERR | EPOLLHUP`）；
//! - 真正事件驱动休眠唤醒：维护全局单调 `EPOLL_WAKE_SEQ` 与 8 槽 Dekker `SeqCst` 等待器数组，
//!   每当 Pipe 读写/关闭、IPC 收发/关闭、`e1000` RX IRQ 到达或 `CAP_REVOKE` 执行时立即推进序号并唤醒休眠任务（零忙等）。

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::arch::{self, pit};
use crate::net::{self, tcp::{self, TcpHandle}};
use crate::sched;
use crate::sync::{IrqSpinLock, spinlock};
use crate::user::cap::{self, CapError, CapRights, CapTokenId, FdTarget};
use crate::user::ipc::{IpcChannelCore, PipeCore};
use crate::user::syscall::{EEXIST, EINTR, EINVAL, ENOENT, ENOSPC, EREVOKED};
use crate::user::{UserProcess, uaccess};

/// `SYS_EPOLL_CTL` 操作码。
pub const EPOLL_CTL_ADD: u64 = 1;
pub const EPOLL_CTL_DEL: u64 = 2;
pub const EPOLL_CTL_MOD: u64 = 3;

/// `EventPoll` 就绪事件位掩码。
pub const EPOLLIN: u32 = 0x001;
pub const EPOLLOUT: u32 = 0x004;
pub const EPOLLERR: u32 = 0x008;
pub const EPOLLHUP: u32 = 0x010;
pub const EPOLL_ALLOWED_MASK: u32 = EPOLLIN | EPOLLOUT | EPOLLERR | EPOLLHUP;

/// 单个 `EventPoll` 实例最大监视目标数量。
pub const MAX_EPOLL_TARGETS: usize = 32;

const EPOLL_WAITER_SLOTS: usize = 8;

/// 暴露给用户态 `SYS_EPOLL_WAIT` 的固定 16 字节事件结构（与 `user/src/lib.rs` 逐字节对齐）。
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct EpollEvent {
    pub events: u32,
    pub _pad: u32,
    pub data: u64,
}

const _: () = assert!(core::mem::size_of::<EpollEvent>() == 16);

/// 全局事件多路复用唤醒序列号（IRQ 上半部零锁递增安全）。
static EPOLL_WAKE_SEQ: AtomicU64 = AtomicU64::new(0);
/// 全局 8 槽 `EventPoll` 等待任务槽位（供多核任务并发 `epoll_wait` 无丢唤醒睡眠）。
static EPOLL_WAITERS: [AtomicU32; EPOLL_WAITER_SLOTS] =
    [const { AtomicU32::new(sched::IO_WAITER_NONE) }; EPOLL_WAITER_SLOTS];

/// 仅递增全局事件多路复用序列号（供 `e1000::on_irq()` 等硬件中断上半部零锁调用）。
#[inline]
pub fn bump_wake_seq() {
    EPOLL_WAKE_SEQ.fetch_add(1, Ordering::SeqCst);
}

/// 唤醒全部休眠中的 `EventPoll` 任务（须在 `apic::eoi()` 之后或常规内核态上下文中调用）。
pub fn wake_waiters() {
    for slot in &EPOLL_WAITERS {
        sched::wake_io_waiter(slot);
    }
}

/// 常规内核路径（Pipe / IPC / `CAP_REVOKE`）统一通知钩子：推进序列号并即时唤醒全部 `EventPoll` 等待者。
#[inline]
pub fn notify_event() {
    bump_wake_seq();
    wake_waiters();
}

enum EpollTarget {
    Pipe {
        core: Weak<PipeCore>,
        is_write: bool,
    },
    Ipc {
        core: Weak<IpcChannelCore>,
        side: usize,
    },
    Tcp {
        handle: TcpHandle,
    },
    ConsoleStdin,
    BrokerChannel,
}

struct EpollEntry {
    fd: usize,
    token_id: CapTokenId,
    target: EpollTarget,
    interest: u32,
    user_data: u64,
}

impl EpollEntry {
    /// 判断该监视条目对应的 FD/目标是否已关闭或弱引用失效（已吊销但仍打开的 FD 不视为陈旧，以便继续上报 `EPOLLERR|EPOLLHUP`）。
    fn is_stale(&self) -> bool {
        if matches!(cap::query_rights(self.token_id), Err(CapError::BadFd)) {
            return true;
        }
        match &self.target {
            EpollTarget::Pipe { core, is_write } => match core.upgrade() {
                None => true,
                Some(c) => !c.has_open_end(*is_write),
            },
            EpollTarget::Ipc { core, side } => match core.upgrade() {
                None => true,
                Some(c) => !c.has_open_side(*side),
            },
            EpollTarget::Tcp { handle } => !tcp::is_handle_alive(*handle),
            EpollTarget::ConsoleStdin => false,
            EpollTarget::BrokerChannel => !crate::drivers::com2::is_available(),
        }
    }

    fn compute_readiness(&self, caller_pid: crate::sched::task::Tid) -> u32 {
        if self.is_stale() {
            return 0;
        }
        match cap::query_rights(self.token_id) {
            Ok(_) => {}
            Err(CapError::Revoked) => return EPOLLERR | EPOLLHUP,
            Err(_) => return 0,
        }

        let raw = match &self.target {
            EpollTarget::Pipe { core, is_write } => match core.upgrade() {
                Some(c) => c.epoll_readiness(*is_write),
                None => return 0,
            },
            EpollTarget::Ipc { core, side } => match core.upgrade() {
                Some(c) => c.epoll_readiness(*side),
                None => return 0,
            },
            EpollTarget::Tcp { handle } => tcp::epoll_readiness(*handle),
            EpollTarget::ConsoleStdin => crate::drivers::tty::epoll_readiness_for_pid(caller_pid),
            EpollTarget::BrokerChannel => crate::drivers::com2::epoll_readiness(),
        };
        raw & (self.interest | EPOLLERR | EPOLLHUP)
    }
}

/// 每实例内核 `EventPoll` 事件多路复用器对象。
pub struct EventPoll {
    entries: IrqSpinLock<Vec<EpollEntry>>,
}

impl EventPoll {
    pub fn new() -> Self {
        Self {
            entries: IrqSpinLock::new(Vec::new()),
        }
    }

    /// 供 `SYS_STAT` 查询当前已注册的活跃监视目标数（自动过滤已关闭/弱引用失效的陈旧条目）。
    pub fn watch_count(&self) -> usize {
        self.entries.lock().iter().filter(|e| !e.is_stale()).count()
    }

    /// 执行 `EPOLL_CTL_ADD` / `EPOLL_CTL_DEL` / `EPOLL_CTL_MOD`（严格按 `(target_fd, cur_token_id)` 匹配并在操作前清理陈旧槽位）。
    pub fn ctl(
        &self,
        op: u64,
        target_fd: usize,
        cur_token_id: CapTokenId,
        target_opt: Option<FdTarget>,
        events_mask: u64,
        user_data: u64,
    ) -> i64 {
        match op {
            EPOLL_CTL_ADD => {
                let Ok(mask_u32) = u32::try_from(events_mask) else {
                    return EINVAL;
                };
                if (mask_u32 & !EPOLL_ALLOWED_MASK) != 0 {
                    return EINVAL;
                }
                let Some(fd_target) = target_opt else {
                    return EINVAL;
                };
                let target = match fd_target {
                    FdTarget::Pipe(p) => EpollTarget::Pipe {
                        core: Arc::downgrade(&p.core_handle()),
                        is_write: p.is_write(),
                    },
                    FdTarget::IpcChannel(ch) => EpollTarget::Ipc {
                        core: Arc::downgrade(&ch.core_handle()),
                        side: ch.side(),
                    },
                    FdTarget::TcpSocket(sock) => EpollTarget::Tcp {
                        handle: sock.handle,
                    },
                    FdTarget::ConsoleStdin => EpollTarget::ConsoleStdin,
                    FdTarget::BrokerChannel(_) => EpollTarget::BrokerChannel,
                    // 严格拒绝嵌套监视 EventPoll（杜绝 Arc 环）及非流式目标
                    FdTarget::EventPoll(_)
                    | FdTarget::VfsFile(_)
                    | FdTarget::ConsoleStdout
                    | FdTarget::ConsoleStderr
                    | FdTarget::PseudoDev(_) => return EINVAL,
                };
                let mut g = self.entries.lock();
                // M12 P2-2 / M13 P1-4: 清理所有已关闭/弱引用失效的陈旧监视槽，避免未调用 EPOLL_CTL_DEL 的 FD 阻塞复用或误报 EEXIST/ENOSPC
                g.retain(|e| !e.is_stale());
                if g.iter()
                    .any(|e| e.fd == target_fd && e.token_id == cur_token_id)
                {
                    return EEXIST;
                }
                if g.len() >= MAX_EPOLL_TARGETS {
                    return ENOSPC;
                }
                g.push(EpollEntry {
                    fd: target_fd,
                    token_id: cur_token_id,
                    target,
                    interest: mask_u32,
                    user_data,
                });
                0
            }
            EPOLL_CTL_DEL => {
                let mut g = self.entries.lock();
                g.retain(|e| !e.is_stale());
                let Some(pos) = g
                    .iter()
                    .position(|e| e.fd == target_fd && e.token_id == cur_token_id)
                else {
                    return ENOENT;
                };
                g.swap_remove(pos);
                0
            }
            EPOLL_CTL_MOD => {
                let Ok(mask_u32) = u32::try_from(events_mask) else {
                    return EINVAL;
                };
                if (mask_u32 & !EPOLL_ALLOWED_MASK) != 0 {
                    return EINVAL;
                }
                let mut g = self.entries.lock();
                g.retain(|e| !e.is_stale());
                let Some(entry) = g
                    .iter_mut()
                    .find(|e| e.fd == target_fd && e.token_id == cur_token_id)
                else {
                    return ENOENT;
                };
                entry.interest = mask_u32;
                entry.user_data = user_data;
                0
            }
            _ => EINVAL,
        }
    }

    /// 阻塞或非阻塞等待已监视目标就绪，并将最多 `max_events` 条 [`EpollEvent`] 写入用户缓冲区。
    #[inline(never)]
    pub fn wait(
        &self,
        proc: &UserProcess,
        ep_token_id: CapTokenId,
        events_out_ptr: u64,
        max_events: usize,
        timeout_ms: u64,
    ) -> i64 {
        let cap = max_events.min(MAX_EPOLL_TARGETS);
        if cap == 0 {
            return EINVAL;
        }
        let out_bytes_len = cap * core::mem::size_of::<EpollEvent>();
        if let Err(e) = uaccess::validate_user_range(events_out_ptr, out_bytes_len) {
            return e;
        }

        let start_tick = pit::ticks();
        let infinite_wait = timeout_ms == u64::MAX;
        let timeout_ticks = if timeout_ms == 0 || infinite_wait {
            0
        } else {
            ((timeout_ms.saturating_add(9)) / 10).max(1)
        };
        let mut fallback_yields = 0u64;
        let mut ready_buf = [EpollEvent::default(); MAX_EPOLL_TARGETS];

        loop {
            if proc.is_killed() {
                return EINTR;
            }
            if let Err((CapError::Revoked, _)) = cap::check_rights(ep_token_id, CapRights::READ) {
                return EREVOKED;
            }

            let seq_before = EPOLL_WAKE_SEQ.load(Ordering::SeqCst);

            let (count, has_tcp, has_stdin) = {
                let mut g = self.entries.lock();
                g.retain(|e| !e.is_stale());
                let mut n = 0usize;
                let mut any_tcp = false;
                let mut any_stdin = false;
                for entry in g.iter() {
                    if matches!(entry.target, EpollTarget::Tcp { .. }) {
                        any_tcp = true;
                    }
                    if matches!(entry.target, EpollTarget::ConsoleStdin) {
                        any_stdin = true;
                    }
                    let revents = entry.compute_readiness(proc.pid());
                    if revents != 0 && n < cap {
                        ready_buf[n] = EpollEvent {
                            events: revents,
                            _pad: 0,
                            data: entry.user_data,
                        };
                        n += 1;
                    }
                }
                (n, any_tcp, any_stdin)
            };

            if count > 0 {
                let raw = unsafe {
                    core::slice::from_raw_parts(
                        ready_buf.as_ptr() as *const u8,
                        count * core::mem::size_of::<EpollEvent>(),
                    )
                };
                return match uaccess::copy_to_user(&proc.address_space, events_out_ptr, raw) {
                    Ok(()) => count as i64,
                    Err(e) => e,
                };
            }

            // 若监视列表含 TCP 套接字或前台 TTY，在锁外推进一次轮询以吸收已到达报文/键码
            if has_tcp || has_stdin {
                if has_tcp {
                    net::poll_if_ready();
                }
                if has_stdin && crate::drivers::tty::is_foreground(proc.pid()) {
                    crate::drivers::tty::poll_hw_if_foreground();
                }
                let count_after_poll = {
                    let mut g = self.entries.lock();
                    g.retain(|e| !e.is_stale());
                    let mut n = 0usize;
                    for entry in g.iter() {
                        let revents = entry.compute_readiness(proc.pid());
                        if revents != 0 && n < cap {
                            ready_buf[n] = EpollEvent {
                                events: revents,
                                _pad: 0,
                                data: entry.user_data,
                            };
                            n += 1;
                        }
                    }
                    n
                };
                if count_after_poll > 0 {
                    let raw = unsafe {
                        core::slice::from_raw_parts(
                            ready_buf.as_ptr() as *const u8,
                            count_after_poll * core::mem::size_of::<EpollEvent>(),
                        )
                    };
                    return match uaccess::copy_to_user(&proc.address_space, events_out_ptr, raw) {
                        Ok(()) => count_after_poll as i64,
                        Err(e) => e,
                    };
                }
            }

            if timeout_ms == 0 {
                return 0;
            }

            let rem_ticks = if infinite_wait {
                5
            } else if pit::is_calibrated() {
                let elapsed = pit::ticks().wrapping_sub(start_tick);
                if elapsed >= timeout_ticks {
                    return 0;
                }
                (timeout_ticks - elapsed).min(5)
            } else {
                fallback_yields += 1;
                if fallback_yields > timeout_ticks.max(1).saturating_mul(64) {
                    return 0;
                }
                1
            };

            if sched::is_active()
                && arch::are_interrupts_enabled()
                && spinlock::irq_disable_depth() == 0
            {
                if EPOLL_WAKE_SEQ.load(Ordering::SeqCst) != seq_before {
                    continue;
                }
                let slot_idx = (sched::current_tid_lockfree() as usize) % EPOLL_WAITER_SLOTS;
                sched::sleep_on_waiter_if(&EPOLL_WAITERS[slot_idx], rem_ticks.clamp(1, 5), || {
                    EPOLL_WAKE_SEQ.load(Ordering::SeqCst) != seq_before
                });
            } else if sched::is_active() {
                sched::yield_now();
            } else {
                core::hint::spin_loop();
            }
        }
    }
}
