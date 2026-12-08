//! 中断安全自旋锁（IRQ-Saving SpinLock）同步原语模块。
//!
//! 实现标准的单核嵌套感知 IRQ-Saving 自旋锁 [`IrqSpinLock<T>`]：
//! - 通过全局原子嵌套深度 `IRQ_DISABLE_DEPTH` 与最外层中断状态 `OUTERMOST_IRQ_ENABLED`
//!   精确追踪关中断嵌套层数；
//! - 即使在嵌套加锁后以非 LIFO 顺序释放守卫，也绝不会在外层锁仍被持有时提前 `sti` 开中断；
//! - [`IrqSpinLockGuard`] 显式标记为 `!Send` 且 `!Sync`（通过 `PhantomData<*mut ()>`），
//!   防止锁守卫跨上下文/任务转移，同时要求 `T: Send` 方可满足 `IrqSpinLock<T>: Sync`；
//! - 提供 `pub(crate)` 底层切换辅助原语，严格服务于调度器 Linux `finish_task_switch`
//!   跨栈解锁协议，确保 `IRQ_DISABLE_DEPTH` 与各任务中断状态在上下文切换前后精确守恒。

use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::arch;

/// 当前 CPU 的关中断嵌套深度（单核原子计数；M5 SMP 可扩展为每 CPU GS 基址变量）。
static IRQ_DISABLE_DEPTH: AtomicUsize = AtomicUsize::new(0);
/// 最外层进入临界区前的 `RFLAGS.IF` 状态（仅在深度从 0 -> 1 时记录，1 -> 0 时恢复）。
static OUTERMOST_IRQ_ENABLED: AtomicBool = AtomicBool::new(false);

/// 进入一层关中断临界区：首次进入时保存 `RFLAGS.IF` 并关闭本地中断，递增嵌套深度。
#[inline]
pub fn irq_disable_push() {
    let was_enabled = arch::save_and_disable_irq();
    // 此时本地中断已关闭（IF=0），单核环境下不存在异步中断重入竞争。
    let prev_depth = IRQ_DISABLE_DEPTH.fetch_add(1, Ordering::Acquire);
    if prev_depth == 0 {
        OUTERMOST_IRQ_ENABLED.store(was_enabled, Ordering::Relaxed);
    }
}

/// 退出一层关中断临界区：仅当嵌套深度归零（1 -> 0）时才按最外层保存状态恢复 `RFLAGS.IF`。
#[inline]
pub fn irq_disable_pop() {
    let prev_depth = IRQ_DISABLE_DEPTH.fetch_sub(1, Ordering::Release);
    assert!(prev_depth > 0, "IRQ_DISABLE_DEPTH underflow");
    if prev_depth == 1 {
        let restore = OUTERMOST_IRQ_ENABLED.swap(false, Ordering::Relaxed);
        arch::restore_irq(restore);
    }
}

/// 读取当前关中断嵌套深度（供调度器切换前断言与诊断使用）。
#[inline]
pub(crate) fn irq_disable_depth() -> usize {
    IRQ_DISABLE_DEPTH.load(Ordering::Acquire)
}

/// 读取当前最外层保存的中断开关状态（仅在 `IF == 0` 且持有调度器锁时由调度器调用）。
#[inline]
pub(crate) fn read_outermost_irq_enabled() -> bool {
    OUTERMOST_IRQ_ENABLED.load(Ordering::Relaxed)
}

/// 更新最外层保存的中断开关状态（仅在 `finish_task_switch` 恢复目标任务前调用）。
#[inline]
pub(crate) fn set_outermost_irq_enabled(enabled: bool) {
    OUTERMOST_IRQ_ENABLED.store(enabled, Ordering::Relaxed);
}

/// 保存并屏蔽本地中断的互斥自旋锁。
pub struct IrqSpinLock<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

// SAFETY: 通过原子锁与关中断机制保证任意时刻至多一个执行上下文访问内部 T；
// 要求 T: Send 以确保跨执行上下文共享安全。
unsafe impl<T: Send> Sync for IrqSpinLock<T> {}
unsafe impl<T: Send> Send for IrqSpinLock<T> {}

/// [`IrqSpinLock`] 的 RAII 锁守卫；离开作用域时自动解锁并在最外层退出时恢复中断状态。
///
/// 通过 `PhantomData<*mut ()>` 显式确保 `!Send` 与 `!Sync`。
pub struct IrqSpinLockGuard<'a, T> {
    lock: &'a IrqSpinLock<T>,
    _not_send_sync: PhantomData<*mut ()>,
}

impl<T> IrqSpinLock<T> {
    /// 以 `const fn` 构造未加锁的 [`IrqSpinLock`]。
    #[inline]
    pub const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(value),
        }
    }

    /// 关中断并获取互斥锁，返回 `!Send + !Sync` 的 RAII 守卫。
    #[inline]
    pub fn lock(&self) -> IrqSpinLockGuard<'_, T> {
        irq_disable_push();
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            while self.locked.load(Ordering::Relaxed) {
                core::hint::spin_loop();
            }
        }
        IrqSpinLockGuard {
            lock: self,
            _not_send_sync: PhantomData,
        }
    }

    /// 尝试非阻塞获取互斥锁（用于异常/Panic 诊断路径避免潜在重入死锁）。
    #[inline]
    pub fn try_lock(&self) -> Option<IrqSpinLockGuard<'_, T>> {
        irq_disable_push();
        if self
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            Some(IrqSpinLockGuard {
                lock: self,
                _not_send_sync: PhantomData,
            })
        } else {
            irq_disable_pop();
            None
        }
    }

    /// 调度器专用底层加锁：关中断并获取互斥锁，返回内部数据裸指针。
    ///
    /// # Safety
    /// 调用方必须配对调用 [`Self::unlock_raw`]（允许在 `switch_context` 之后的切入任务侧释放，
    /// 遵循 Linux `finish_task_switch` 锁交接协议），并在持锁期间保证对内部数据的独占访问。
    #[inline]
    pub(crate) unsafe fn lock_raw(&self) -> *mut T {
        irq_disable_push();
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            while self.locked.load(Ordering::Relaxed) {
                core::hint::spin_loop();
            }
        }
        self.data.get()
    }

    /// 调度器专用：在已知当前已通过锁交接持有本锁时获取内部数据裸指针。
    ///
    /// # Safety
    /// 调用方必须确保当前执行上下文已独占持有本锁（如 `task_entry_trampoline` 承接切出任务锁）。
    #[inline]
    pub(crate) unsafe fn data_ptr_held(&self) -> *mut T {
        self.data.get()
    }

    /// 调度器专用底层解锁：释放互斥锁并按当前最外层保存状态恢复 `RFLAGS.IF`。
    ///
    /// # Safety
    /// 调用方必须已通过 [`Self::lock_raw`]（或由切出任务经上下文切换交接）持有本锁，
    /// 且不得再访问先前获取的内部数据指针。
    #[inline]
    pub(crate) unsafe fn unlock_raw(&self) {
        self.locked.store(false, Ordering::Release);
        irq_disable_pop();
    }
}

impl<T> Deref for IrqSpinLockGuard<'_, T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &Self::Target {
        // SAFETY: 持有锁期间独占访问 `UnsafeCell`。
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for IrqSpinLockGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: 持有锁期间独占可变访问 `UnsafeCell`。
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for IrqSpinLockGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
        irq_disable_pop();
    }
}
