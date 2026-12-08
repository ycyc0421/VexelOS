//! 阻塞式计数信号量（Counting Semaphore）同步原语。
//!
//! 特点：
//! - 采用直接移交（direct handoff）语义：`up()` 存在等待任务时直接唤醒队首等待者并移交令牌，
//!   防止新到达任务插队导致饥饿；
//! - `down()` 通过 [`crate::sched::block_current_if`] 在调度器锁与关中断保护下原子完成
//!   "计数检查 -> 入等待队列 -> 置位 Blocked 状态"，彻底消除丢失唤醒（lost wakeup）竞态；
//! - 严格遵守 `SCHED -> SEM_INNER` 单向锁序，`up()` 先释放内部叶锁再唤醒目标任务。

use alloc::collections::VecDeque;

use crate::sched;
use crate::sched::task::{Tid, WaitReason};
use crate::sync::IrqSpinLock;

struct SemInner {
    count: usize,
    waiters: VecDeque<Tid>,
    total_downs: u64,
    total_ups: u64,
    contended_blocks: u64,
}

/// 阻塞计数信号量统计快照。
#[derive(Clone, Copy, Debug)]
#[allow(dead_code)]
pub struct SemaphoreStats {
    pub count: usize,
    pub waiting: usize,
    pub total_downs: u64,
    pub total_ups: u64,
    pub contended_blocks: u64,
}

/// 内核态阻塞计数信号量。
pub struct Semaphore {
    inner: IrqSpinLock<SemInner>,
}

impl Semaphore {
    /// 构造初始计数为 `initial` 的计数信号量。
    pub const fn new(initial: usize) -> Self {
        Self {
            inner: IrqSpinLock::new(SemInner {
                count: initial,
                waiters: VecDeque::new(),
                total_downs: 0,
                total_ups: 0,
                contended_blocks: 0,
            }),
        }
    }

    /// P 操作（`down`）：若计数大于 0 则立即减 1 返回；否则原子入队并阻塞直到被 `up()` 唤醒。
    pub fn down(&self) {
        sched::block_current_if(WaitReason::Semaphore, |tid| {
            let mut inner = self.inner.lock();
            inner.total_downs = inner.total_downs.saturating_add(1);
            if inner.count > 0 {
                inner.count -= 1;
                false
            } else {
                inner.contended_blocks = inner.contended_blocks.saturating_add(1);
                inner.waiters.push_back(tid);
                true
            }
        });
    }

    /// 非阻塞尝试 P 操作：若当前计数 > 0 则减 1 返回 `true`，否则立即返回 `false`。
    #[allow(dead_code)]
    pub fn try_down(&self) -> bool {
        let mut inner = self.inner.lock();
        if inner.count > 0 {
            inner.count -= 1;
            inner.total_downs = inner.total_downs.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// V 操作（`up`）：若存在等待任务则直接移交令牌并唤醒队首任务，否则递增计数。
    pub fn up(&self) {
        let wake_tid = {
            let mut inner = self.inner.lock();
            inner.total_ups = inner.total_ups.saturating_add(1);
            if let Some(tid) = inner.waiters.pop_front() {
                Some(tid)
            } else {
                inner.count = inner.count.saturating_add(1);
                None
            }
        };

        if let Some(tid) = wake_tid {
            sched::wake_task(tid);
        }
    }

    /// 读取信号量统计快照。
    #[allow(dead_code)]
    pub fn stats(&self) -> SemaphoreStats {
        let inner = self.inner.lock();
        SemaphoreStats {
            count: inner.count,
            waiting: inner.waiters.len(),
            total_downs: inner.total_downs,
            total_ups: inner.total_ups,
            contended_blocks: inner.contended_blocks,
        }
    }
}
