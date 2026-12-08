//! 内核同步原语子系统：中断安全自旋锁（`IrqSpinLock`）、阻塞计数信号量（`Semaphore`）
//! 与支持优先级继承协议（PIP）的实时互斥锁（`RtMutex<T>`）。
//!
//! 锁序规范（严格无环）：
//! - `SCHED`（调度器核心锁）-> `TRACE` / `SEM_INNER` / `PI_TABLE`
//! - 绝不在持有任何 `IrqSpinLock` 时触发阻塞或上下文切换（除调度器内部严格受控的
//!   `lock_raw` / `unlock_raw` `finish_task_switch` 切换路径外）。

pub mod rt_mutex;
pub mod semaphore;
pub mod spinlock;

pub use rt_mutex::{RtMutex, RtMutexError, TaskMutex, pip_enabled, set_pip_enabled};
pub use semaphore::Semaphore;
pub use spinlock::{IrqSpinLock, irq_disable_pop, irq_disable_push};
