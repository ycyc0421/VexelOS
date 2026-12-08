//! 经典固定时间片轮转调度器（Round-Robin, FIFO Ready Queue）。

use alloc::collections::VecDeque;

use crate::mm::vmm::VmmError;
use crate::sched::task::Tid;

/// 轮转调度固定时间片（4 ticks = 40 ms @ 100 Hz）。
pub const RR_QUANTUM_TICKS: u64 = 4;

/// FIFO 轮转就绪队列。
pub struct RrRunQueue {
    queue: VecDeque<Tid>,
}

impl RrRunQueue {
    pub const fn new() -> Self {
        Self {
            queue: VecDeque::new(),
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// 预分配就绪队列容量，避免运行期在调度器锁内发生堆扩容。
    pub fn reserve(&mut self, additional: usize) {
        self.queue.reserve(additional);
    }

    /// 可失败预留额外就绪槽位（OOM 时返回 `OutOfMemory` 而不 Panic）。
    pub fn try_reserve(&mut self, additional: usize) -> Result<(), VmmError> {
        self.queue
            .try_reserve(additional)
            .map_err(|_| VmmError::OutOfMemory)
    }

    /// 入队尾（自动去重）。
    pub fn enqueue(&mut self, tid: Tid) {
        if !self.queue.contains(&tid) {
            self.queue.push_back(tid);
        }
    }

    /// 从队列中移除指定任务。
    pub fn remove(&mut self, tid: Tid) -> bool {
        if let Some(pos) = self.queue.iter().position(|&x| x == tid) {
            self.queue.remove(pos);
            true
        } else {
            false
        }
    }

    /// 从队首弹出下一个任务。
    #[inline]
    pub fn pick_next(&mut self) -> Option<Tid> {
        self.queue.pop_front()
    }

    /// 原地 `.drain(..)` 导出并清空全部就绪任务，保留预分配容量（零堆分配策略热切换）。
    pub fn drain_into_slice(&mut self, out: &mut [Tid]) -> usize {
        let mut count = 0usize;
        for tid in self.queue.drain(..) {
            if count < out.len() {
                out[count] = tid;
                count += 1;
            }
        }
        count
    }
}
