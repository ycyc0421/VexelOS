//! 支持优先级继承协议（PIP, Priority Inheritance Protocol）的 Linux RT-Mutex 风格阻塞互斥锁。
//!
//! 关键特性：
//! - 运行时全局开关 [`pip_enabled`] / [`set_pip_enabled`]（默认 `true`），支持实时对比教学实验；
//! - 所有权图、优先级排序等待队列与任务 `owned_mutexes` / `waiting_on` 链统一由调度器受控管理，
//!   支持有界深度（最大 16 跳）的传递性优先级继承（`C -> M2 -> B -> M1 -> A`），杜绝多锁互锁死锁；
//! - 高优先级任务阻塞于被占用的 `RtMutex` 且 `pip_enabled == true` 时，立即将持锁者 `effective_prio`
//!   提升至等待者优先级、记录 [`crate::sched::SchedReason::PipInherit`] 并更新调度队列使持锁者立即抢占中等优先级任务；
//! - 解锁时基于 `base_prio` 与剩余持有锁的最大等待者优先级精确重算 `effective_prio`，
//!   记录 [`crate::sched::SchedReason::PipRestore`]，按最高有效优先级直接移交锁给等待者并在必要时触发立即抢占。

use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::sched;

/// 全局优先级继承协议（PIP）开关（默认开启，可运行时切换用于教学对比）。
static PIP_ENABLED: AtomicBool = AtomicBool::new(true);

/// 单调递增的 `RtMutex` 唯一标识符分配器（0 保留为未初始化哨兵）。
static NEXT_MUTEX_ID: AtomicU64 = AtomicU64::new(1);

/// 查询当前全局 PIP 开关状态。
#[inline]
pub fn pip_enabled() -> bool {
    PIP_ENABLED.load(Ordering::Acquire)
}

/// 运行时切换全局 PIP 开关。
#[inline]
pub fn set_pip_enabled(enabled: bool) {
    PIP_ENABLED.store(enabled, Ordering::Release);
}

/// `RtMutex` 运行时统计快照。
#[derive(Clone, Copy, Debug)]
pub struct RtMutexStats {
    pub acquisitions: u64,
    pub contentions: u64,
    #[allow(dead_code)]
    pub pip_boosts: u64,
}

/// 支持优先级继承协议（PIP）的内核态阻塞互斥锁。
pub struct RtMutex<T> {
    id: AtomicU64,
    acquisitions: AtomicU64,
    contentions: AtomicU64,
    pip_boosts: AtomicU64,
    data: UnsafeCell<T>,
}

// SAFETY: 通过调度器同步的阻塞互斥机制保证任意时刻至多一个任务持有锁并访问内部 T。
unsafe impl<T: Send> Sync for RtMutex<T> {}
unsafe impl<T: Send> Send for RtMutex<T> {}

/// [`RtMutex`] 的 RAII 锁守卫；离开作用域时自动释放互斥锁并执行 PIP 优先级恢复与等待者唤醒。
pub struct RtMutexGuard<'a, T> {
    mutex: &'a RtMutex<T>,
}

impl<T> RtMutex<T> {
    /// 以 `const fn` 构造未加锁的 [`RtMutex`]。
    pub const fn new(value: T) -> Self {
        Self {
            id: AtomicU64::new(0),
            acquisitions: AtomicU64::new(0),
            contentions: AtomicU64::new(0),
            pip_boosts: AtomicU64::new(0),
            data: UnsafeCell::new(value),
        }
    }

    /// 懒分配全局唯一非零 `MutexId`（保证 `const fn new` 可用于静态变量与动态堆对象）。
    #[inline]
    fn ensure_id(&self) -> u64 {
        let existing = self.id.load(Ordering::Acquire);
        if existing != 0 {
            return existing;
        }
        let fresh = NEXT_MUTEX_ID.fetch_add(1, Ordering::Relaxed);
        match self
            .id
            .compare_exchange(0, fresh, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => fresh,
            Err(actual) => actual,
        }
    }

    /// 阻塞获取互斥锁（争用且 `pip_enabled == true` 时立即触发优先级继承）。
    pub fn lock(&self) -> RtMutexGuard<'_, T> {
        let id = self.ensure_id();
        self.acquisitions.fetch_add(1, Ordering::Relaxed);
        let (contended, boosted) = sched::rt_mutex_lock(id);
        if contended {
            self.contentions.fetch_add(1, Ordering::Relaxed);
        }
        if boosted {
            self.pip_boosts.fetch_add(1, Ordering::Relaxed);
        }
        RtMutexGuard { mutex: self }
    }

    /// 读取本互斥锁的获取、争用与 PIP 提权统计。
    pub fn stats(&self) -> RtMutexStats {
        RtMutexStats {
            acquisitions: self.acquisitions.load(Ordering::Relaxed),
            contentions: self.contentions.load(Ordering::Relaxed),
            pip_boosts: self.pip_boosts.load(Ordering::Relaxed),
        }
    }
}

impl<T> Deref for RtMutexGuard<'_, T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &Self::Target {
        // SAFETY: 持有 `RtMutexGuard` 期间当前任务独占访问内部数据。
        unsafe { &*self.mutex.data.get() }
    }
}

impl<T> DerefMut for RtMutexGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: 持有 `RtMutexGuard` 期间当前任务独占可变访问内部数据。
        unsafe { &mut *self.mutex.data.get() }
    }
}

impl<T> Drop for RtMutexGuard<'_, T> {
    fn drop(&mut self) {
        let id = self.mutex.id.load(Ordering::Acquire);
        if id != 0 {
            sched::rt_mutex_unlock(id);
        }
    }
}
