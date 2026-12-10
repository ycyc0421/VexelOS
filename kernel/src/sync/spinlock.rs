//! SMP 安全公平票据自旋锁（Fair Ticket IRQ-Saving SpinLock）同步原语模块。
//!
//! 关键设计：
//! - 升级为 FIFO 公平 **Ticket Spinlock**（`next_ticket: AtomicU32`、`serving_ticket: AtomicU32`），
//!   消除多核高竞争下的饥饿现象，严格使用 `Acquire`/`Release` 内存序与 `core::hint::spin_loop()`；
//! - 在自旋等待循环内轮询 `smp::poll_pending_tlb_shootdown()`，确保即便持锁方发起跨核 TLB Shootdown
//!   而其他核在 `IF=0` 状态下自旋等锁，也绝不发生 ABBA 死锁；
//! - `irq_disable_depth` 与 `outermost_irq_enabled` 存放于每 CPU `arch::percpu::current()`，
//!   各核并发加/解锁互不干扰；
//! - [`IrqSpinLockGuard`] 显式 `!Send + !Sync`，保持调度器 `lock_raw` / `unlock_raw` 锁交接协议不变。

use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU32, Ordering};

use crate::arch;

/// 进入一层关中断临界区：首次进入时保存 `RFLAGS.IF` 并关闭本地中断，递增本 CPU 嵌套深度。
#[inline]
pub fn irq_disable_push() {
    let was_enabled = arch::save_and_disable_irq();
    // 此时本地中断已关闭（IF=0），当前 CPU 不存在异步中断重入竞争。
    let cpu = arch::percpu::current();
    let prev_depth = cpu.irq_disable_depth.fetch_add(1, Ordering::Acquire);
    if prev_depth == 0 {
        cpu.outermost_irq_enabled
            .store(was_enabled, Ordering::Relaxed);
    }
}

/// 退出一层关中断临界区：仅当本 CPU 嵌套深度归零（1 -> 0）时才按最外层保存状态恢复 `RFLAGS.IF`。
#[inline]
pub fn irq_disable_pop() {
    let cpu = arch::percpu::current();
    let prev_depth = cpu.irq_disable_depth.fetch_sub(1, Ordering::Release);
    assert!(prev_depth > 0, "IRQ_DISABLE_DEPTH underflow");
    if prev_depth == 1 {
        let restore = cpu.outermost_irq_enabled.swap(false, Ordering::Relaxed);
        arch::restore_irq(restore);
    }
}

/// 读取当前 CPU 的关中断嵌套深度（供调度器切换前断言与诊断使用）。
#[inline]
pub(crate) fn irq_disable_depth() -> usize {
    arch::percpu::current()
        .irq_disable_depth
        .load(Ordering::Acquire)
}

/// 读取当前 CPU 最外层保存的中断开关状态（仅在 `IF == 0` 且持有调度器锁时由调度器调用）。
#[inline]
pub(crate) fn read_outermost_irq_enabled() -> bool {
    arch::percpu::current()
        .outermost_irq_enabled
        .load(Ordering::Relaxed)
}

/// 更新当前 CPU 最外层保存的中断开关状态（仅在 `finish_task_switch` 恢复目标任务前调用）。
#[inline]
pub(crate) fn set_outermost_irq_enabled(enabled: bool) {
    arch::percpu::current()
        .outermost_irq_enabled
        .store(enabled, Ordering::Relaxed);
}

/// 保存并屏蔽本地中断的 SMP 公平票据自旋锁。
pub struct IrqSpinLock<T> {
    next_ticket: AtomicU32,
    serving_ticket: AtomicU32,
    data: UnsafeCell<T>,
}

// SAFETY: 通过 FIFO Ticket 互斥锁与关中断机制保证任意时刻至多一个 CPU/执行上下文访问内部 T；
// 要求 T: Send 以确保跨核心/跨上下文共享安全。
unsafe impl<T: Send> Sync for IrqSpinLock<T> {}
unsafe impl<T: Send> Send for IrqSpinLock<T> {}

/// [`IrqSpinLock`] 的 RAII 锁守卫；离开作用域时自动推进票据并在最外层退出时恢复本 CPU 中断状态。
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
            next_ticket: AtomicU32::new(0),
            serving_ticket: AtomicU32::new(0),
            data: UnsafeCell::new(value),
        }
    }

    #[inline]
    fn acquire_ticket(&self) {
        let my_ticket = self.next_ticket.fetch_add(1, Ordering::Relaxed);
        while self.serving_ticket.load(Ordering::Acquire) != my_ticket {
            arch::smp::poll_pending_tlb_shootdown();
            core::hint::spin_loop();
        }
    }

    #[inline]
    fn release_ticket(&self) {
        let next = self.serving_ticket.load(Ordering::Relaxed).wrapping_add(1);
        self.serving_ticket.store(next, Ordering::Release);
    }

    /// 关中断并以 FIFO 公平顺序获取互斥锁，返回 `!Send + !Sync` 的 RAII 守卫。
    #[inline]
    pub fn lock(&self) -> IrqSpinLockGuard<'_, T> {
        irq_disable_push();
        self.acquire_ticket();
        IrqSpinLockGuard {
            lock: self,
            _not_send_sync: PhantomData,
        }
    }

    /// 尝试非阻塞获取互斥锁（原子 CAS `next_ticket` 匹配 `serving_ticket`，用于异常/Panic 诊断路径）。
    #[inline]
    pub fn try_lock(&self) -> Option<IrqSpinLockGuard<'_, T>> {
        irq_disable_push();
        // Acquire 读取 serving_ticket，与前任持锁者的 Release store 同步
        let serving = self.serving_ticket.load(Ordering::Acquire);
        if self
            .next_ticket
            .compare_exchange(
                serving,
                serving.wrapping_add(1),
                Ordering::Acquire,
                Ordering::Relaxed,
            )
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
        self.acquire_ticket();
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

    /// 调度器专用底层解锁：推进票据释放互斥锁并按本 CPU 最外层保存状态恢复 `RFLAGS.IF`。
    ///
    /// # Safety
    /// 调用方必须已通过 [`Self::lock_raw`]（或由切出任务经上下文切换交接）持有本锁，
    /// 且不得再访问先前获取的内部数据指针。
    #[inline]
    pub(crate) unsafe fn unlock_raw(&self) {
        self.release_ticket();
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
        self.lock.release_ticket();
        irq_disable_pop();
    }
}
