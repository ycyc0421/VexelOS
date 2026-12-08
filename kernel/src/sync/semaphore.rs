//! 阻塞式计数信号量（Counting Semaphore）同步原语。
//!
//! 特点：
//! - 采用显式令牌授信移交（explicit permit grant）语义：`up()` 在 `SCHED` 锁保护下将队首等待者
//!   记录至 `granted` 集合后按精确 [`WaitReason::Semaphore`] 唤醒，防止新到达任务插队导致饥饿；
//! - `down()` 通过 [`crate::sched::block_current_if`] 在循环中校验显式授信记录，任何非授信或
//!   伪唤醒均安全重阻塞，彻底消除丢失唤醒（lost wakeup）与伪唤醒越权取得令牌竞态；
//! - 严格遵守 `SCHED -> SEM_INNER` 单向锁序，`SEM_INNER` 为纯叶锁且绝不跨切换持有。

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::sched;
use crate::sched::task::{Tid, WaitReason};
use crate::sync::IrqSpinLock;

/// 单调递增的 `Semaphore` 唯一标识符分配器（0 保留为未初始化哨兵）。
static NEXT_SEM_ID: AtomicU64 = AtomicU64::new(1);

struct SemInner {
    count: usize,
    waiters: VecDeque<Tid>,
    /// 已由 `up()` 显式授予令牌、等待目标任务在 `down()` 循环中消费的 TID 集合。
    granted: Vec<Tid>,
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
    id: AtomicU64,
    inner: IrqSpinLock<SemInner>,
}

impl Semaphore {
    /// 构造初始计数为 `initial` 的计数信号量。
    pub const fn new(initial: usize) -> Self {
        Self {
            id: AtomicU64::new(0),
            inner: IrqSpinLock::new(SemInner {
                count: initial,
                waiters: VecDeque::new(),
                granted: Vec::new(),
                total_downs: 0,
                total_ups: 0,
                contended_blocks: 0,
            }),
        }
    }

    #[inline]
    fn ensure_id(&self) -> u64 {
        let existing = self.id.load(Ordering::Acquire);
        if existing != 0 {
            return existing;
        }
        let fresh = NEXT_SEM_ID.fetch_add(1, Ordering::Relaxed);
        match self
            .id
            .compare_exchange(0, fresh, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => fresh,
            Err(actual) => actual,
        }
    }

    /// P 操作（`down`）：若计数大于 0 则立即减 1 返回；否则原子入队并在循环中等待显式授信唤醒，
    /// 任何非授信伪唤醒均自动重新阻塞而绝不越权获取令牌。
    pub fn down(&self) {
        let sem_id = self.ensure_id();
        let mut enqueued = false;
        loop {
            let blocked = sched::block_current_if(WaitReason::Semaphore(sem_id), |tid| {
                let mut inner = self.inner.lock();
                if let Some(pos) = inner.granted.iter().position(|&t| t == tid) {
                    inner.granted.swap_remove(pos);
                    return false;
                }
                if !enqueued {
                    inner.total_downs = inner.total_downs.saturating_add(1);
                    if inner.count > 0 {
                        inner.count -= 1;
                        return false;
                    }
                    inner.contended_blocks = inner.contended_blocks.saturating_add(1);
                    inner.waiters.push_back(tid);
                    enqueued = true;
                }
                true
            });
            if !blocked {
                break;
            }
        }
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

    /// V 操作（`up`）：在 `SCHED` 锁保护下执行显式令牌授信并按对象精确唤醒队首等待者，否则递增计数。
    pub fn up(&self) {
        let sem_id = self.ensure_id();
        sched::wake_for_semaphore(sem_id, || {
            let mut inner = self.inner.lock();
            inner.total_ups = inner.total_ups.saturating_add(1);
            if let Some(tid) = inner.waiters.pop_front() {
                inner.granted.push(tid);
                Some(tid)
            } else {
                inner.count = inner.count.saturating_add(1);
                None
            }
        });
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
