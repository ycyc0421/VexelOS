//! 支持优先级继承协议（PIP, Priority Inheritance Protocol）的 Linux RT-Mutex 风格阻塞互斥锁。
//!
//! 关键特性：
//! - 运行时全局开关 [`pip_enabled`] / [`set_pip_enabled`]（默认 `true`），动态切换时在 `SCHED`
//!   锁保护下即时重算全部已持有互斥锁的活跃 PI 捐赠并重排受影响任务；
//! - 所有权图、优先级排序等待队列与任务 `owned_mutexes` / `waiting_on` 链统一由调度器受控管理：
//!   在插入等待边前遍历 `owner -> waiting_on -> owner` 等待图执行环路检测，发现自锁或 AB-BA 死锁
//!   环时以 [`RtMutexError::Deadlock`] 干净拒绝而绝不挂死；
//! - 高优先级任务阻塞于被占用的 `RtMutex` 且 `pip_enabled == true` 时，立即沿无环等待链传播优先级继承、
//!   记录 [`crate::sched::SchedReason::PipInherit`] 并更新调度队列使持锁者立即抢占中等优先级任务；
//! - 解锁前严格校验当前任务即为持锁者，基于 `base_prio` 与剩余持有锁的最大等待者优先级精确重算
//!   `effective_prio`，记录 [`crate::sched::SchedReason::PipRestore`]，按最高有效优先级在 `SCHED`
//!   内显式移交所有权并在必要时触发立即抢占；
//! - [`RtMutexGuard`] 显式 `!Send + !Sync`，且阻塞等待方在循环中校验显式所有权移交，免疫伪唤醒。

use core::cell::UnsafeCell;
use core::fmt;
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::sched;

/// 全局优先级继承协议（PIP）开关（默认开启，可运行时切换用于教学对比）。
static PIP_ENABLED: AtomicBool = AtomicBool::new(true);

/// 单调递增的 `RtMutex` 唯一标识符分配器（0 保留为未初始化哨兵）。
static NEXT_MUTEX_ID: AtomicU64 = AtomicU64::new(1);

/// `RtMutex::lock` 失败错误类型。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RtMutexError {
    /// 检测到自锁或等待图环路（如 AB-BA 死锁），已拒绝插入等待边。
    Deadlock,
}

impl fmt::Display for RtMutexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Deadlock => f.write_str("RtMutex deadlock cycle detected"),
        }
    }
}

/// 查询当前全局 PIP 开关状态。
#[inline]
pub fn pip_enabled() -> bool {
    PIP_ENABLED.load(Ordering::Acquire)
}

/// 调度器内部受控更新全局 PIP 原子标志（由 `sched::set_pip_enabled` 在持 `SCHED` 锁时调用）。
#[inline]
pub(crate) fn store_pip_enabled_raw(enabled: bool) {
    PIP_ENABLED.store(enabled, Ordering::Release);
}

/// 运行时切换全局 PIP 开关，并在调度器锁内即时重建全部活跃互斥锁的 PI 优先级捐赠与就绪队列位置。
#[inline]
pub fn set_pip_enabled(enabled: bool) {
    sched::set_pip_enabled(enabled);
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

// SAFETY: 通过调度器同步的阻塞互斥机制保证任意时刻至多一个任务持有锁并访问内部 T；
// 要求 T: Send 以确保跨任务转移独占访问安全；RtMutexGuard 显式 !Send + !Sync，
// 绝不会跨任务暴露 `!Sync` 类型的 `&T`。
unsafe impl<T: Send> Sync for RtMutex<T> {}
unsafe impl<T: Send> Send for RtMutex<T> {}

/// [`RtMutex`] 的 RAII 锁守卫；离开作用域时自动释放互斥锁并执行 PIP 优先级恢复与等待者唤醒。
///
/// 通过 `PhantomData<*mut ()>` 显式标记为 `!Send` 且 `!Sync`，防止锁守卫跨任务转移或跨任务共享 `&T`。
pub struct RtMutexGuard<'a, T> {
    mutex: &'a RtMutex<T>,
    _not_send_sync: PhantomData<*mut ()>,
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

    /// 阻塞获取互斥锁（争用且 `pip_enabled == true` 时立即触发优先级继承）；
    /// 若检测到自锁或等待图环路（如 AB-BA 死锁），拒绝阻塞并返回 `Err(RtMutexError::Deadlock)`。
    pub fn lock(&self) -> Result<RtMutexGuard<'_, T>, RtMutexError> {
        let id = self.ensure_id();
        let (contended, boosted) = sched::rt_mutex_lock(id)?;
        self.acquisitions.fetch_add(1, Ordering::Relaxed);
        if contended {
            self.contentions.fetch_add(1, Ordering::Relaxed);
        }
        if boosted {
            self.pip_boosts.fetch_add(1, Ordering::Relaxed);
        }
        Ok(RtMutexGuard {
            mutex: self,
            _not_send_sync: PhantomData,
        })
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

impl<T: fmt::Debug> fmt::Debug for RtMutexGuard<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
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

/// 任务上下文互斥锁（`RtMutex<T>` 封装 + 调度器启动前的早期单线程安全回退）。
///
/// 专用于块设备 I/O（ATA PIO）、页缓存与文件系统路径：
/// - 多任务调度启动后（`sched::is_active() == true`）使用支持 PIP 的阻塞 [`RtMutex`]，
///   **全程保持 CPU 中断开启**，绝不因慢速磁盘 PIO/刷盘阻塞 PIT 时钟滴答或 PS/2 键盘中断；
/// - 调度器尚未启动的早期引导阶段（`sched::is_active() == false`）回退至不关中断的原子互斥标志，
///   守卫内部显式记录加锁模式以确保释放路径 100% 匹配。
pub struct TaskMutex<T> {
    rt: RtMutex<T>,
    early_locked: AtomicBool,
}

unsafe impl<T: Send> Sync for TaskMutex<T> {}
unsafe impl<T: Send> Send for TaskMutex<T> {}

enum TaskGuardKind<'a, T> {
    Rt(RtMutexGuard<'a, T>),
    Early(&'a TaskMutex<T>),
}

/// [`TaskMutex`] 的 `!Send + !Sync` RAII 守卫。
pub struct TaskMutexGuard<'a, T> {
    kind: TaskGuardKind<'a, T>,
    _not_send_sync: PhantomData<*mut ()>,
}

impl<T> TaskMutex<T> {
    /// 以 `const fn` 构造未加锁的 [`TaskMutex`]。
    pub const fn new(value: T) -> Self {
        Self {
            rt: RtMutex::new(value),
            early_locked: AtomicBool::new(false),
        }
    }

    /// 在任务上下文中开中断阻塞获取锁（早期引导未启动调度器时回退至原子标志）。
    pub fn lock(&self) -> TaskMutexGuard<'_, T> {
        if sched::is_active() {
            let guard = self
                .rt
                .lock()
                .expect("TaskMutex deadlock cycle detected in kernel task path");
            TaskMutexGuard {
                kind: TaskGuardKind::Rt(guard),
                _not_send_sync: PhantomData,
            }
        } else {
            assert!(
                self.early_locked
                    .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok(),
                "TaskMutex reentrant lock during early single-threaded boot"
            );
            TaskMutexGuard {
                kind: TaskGuardKind::Early(self),
                _not_send_sync: PhantomData,
            }
        }
    }
}

impl<T> Deref for TaskMutexGuard<'_, T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &Self::Target {
        match &self.kind {
            TaskGuardKind::Rt(g) => g,
            // SAFETY: 早期单核未启动多任务阶段已通过 `early_locked` 获得独占访问。
            TaskGuardKind::Early(m) => unsafe { &*m.rt.data.get() },
        }
    }
}

impl<T> DerefMut for TaskMutexGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        match &mut self.kind {
            TaskGuardKind::Rt(g) => g,
            // SAFETY: 早期单核未启动多任务阶段已通过 `early_locked` 获得独占可变访问。
            TaskGuardKind::Early(m) => unsafe { &mut *m.rt.data.get() },
        }
    }
}

impl<T> Drop for TaskMutexGuard<'_, T> {
    fn drop(&mut self) {
        if let TaskGuardKind::Early(m) = self.kind {
            m.early_locked.store(false, Ordering::Release);
        }
    }
}
