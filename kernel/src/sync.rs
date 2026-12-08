//! 中断安全自旋锁（IRQ-Saving SpinLock）同步原语模块。
//!
//! 实现标准的单核/多核兼容 IRQ-Saving 自旋锁 [`IrqSpinLock<T>`]：
//! - 加锁前保存当前 CPU `RFLAGS` 并执行 `cli` 关中断；
//! - 自旋获取原子锁标志（配合 `core::hint::spin_loop()` 降低总线争用）；
//! - 解锁（Drop）时先释放原子锁，再按保存的 `RFLAGS.IF` 位精确恢复先前中断状态。
//!
//! 该设计彻底杜绝了在持有 Buddy、SLUB、VMM、VMA、串口、控制台或 PS/2 环形缓冲锁期间
//! 触发时钟/键盘/缺页中断并重入同一锁导致的死锁问题。

use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, Ordering};

use crate::arch;

/// 保存并屏蔽本地中断的互斥自旋锁。
pub struct IrqSpinLock<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

// SAFETY: 通过原子锁与关中断机制保证任意时刻至多一个执行上下文访问内部 T。
unsafe impl<T: Send> Sync for IrqSpinLock<T> {}
unsafe impl<T: Send> Send for IrqSpinLock<T> {}

/// [`IrqSpinLock`] 的 RAII 锁守卫；离开作用域时自动解锁并恢复中断状态。
pub struct IrqSpinLockGuard<'a, T> {
    lock: &'a IrqSpinLock<T>,
    saved_irq_enabled: bool,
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

    /// 关中断并获取互斥锁，返回 RAII 守卫。
    #[inline]
    pub fn lock(&self) -> IrqSpinLockGuard<'_, T> {
        let saved_irq_enabled = arch::save_and_disable_irq();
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
            saved_irq_enabled,
        }
    }

    /// 尝试非阻塞获取互斥锁（用于异常/Panic 诊断路径避免潜在重入死锁）。
    #[inline]
    pub fn try_lock(&self) -> Option<IrqSpinLockGuard<'_, T>> {
        let saved_irq_enabled = arch::save_and_disable_irq();
        if self
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            Some(IrqSpinLockGuard {
                lock: self,
                saved_irq_enabled,
            })
        } else {
            arch::restore_irq(saved_irq_enabled);
            None
        }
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
        arch::restore_irq(self.saved_irq_enabled);
    }
}
