//! 零堆分配调度事件环形跟踪缓冲区（面向 `sched trace` 与 M4 HUD 甘特图）。
//!
//! 特点：
//! - 固定容量 `TRACE_CAPACITY = 1024` 条 [`SchedEvent`]，运行期写入全程零堆分配；
//! - 采用叶级 [`IrqSpinLock`] 保护（遵守 `SCHED -> TRACE` 单向锁序），可在调度核心持锁期间安全记录；
//! - 同时维护全局原子事件计数（`PipInherit` / `PipRestore` / `Boost` / `TickPreempt` / 总切换），
//!   供自动化自检断言与顶部状态栏无锁读取。

use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::arch::{cpu, pit};
use crate::sched::task::Tid;
use crate::sync::IrqSpinLock;

/// 调度跟踪环形缓冲区定长容量（1024 条事件）。
pub const TRACE_CAPACITY: usize = 1024;

/// 可运行时热切换的三种工业级调度策略。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SchedPolicy {
    Eevdf,
    Mlfq,
    Rr,
}

impl SchedPolicy {
    pub const fn short_name(self) -> &'static str {
        match self {
            Self::Eevdf => "EEVDF",
            Self::Mlfq => "MLFQ",
            Self::Rr => "RR",
        }
    }
}

impl fmt::Display for SchedPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.short_name())
    }
}

/// 调度与同步事件触发原因分类。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SchedReason {
    TickPreempt,
    Yield,
    Block,
    Wake,
    Boost,
    PipInherit,
    PipRestore,
}

impl SchedReason {
    pub const fn label(self) -> &'static str {
        match self {
            Self::TickPreempt => "TickPreempt",
            Self::Yield => "Yield",
            Self::Block => "Block",
            Self::Wake => "Wake",
            Self::Boost => "Boost",
            Self::PipInherit => "PipInherit",
            Self::PipRestore => "PipRestore",
        }
    }
}

impl fmt::Display for SchedReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// 单条调度器事件跟踪记录（零堆分配、`Copy`）。
#[derive(Clone, Copy, Debug)]
#[allow(dead_code)]
pub struct SchedEvent {
    pub tick: u64,
    pub tsc: u64,
    pub from_tid: Tid,
    pub to_tid: Tid,
    pub policy: SchedPolicy,
    pub reason: SchedReason,
    /// `true` 表示实际发生了上下文切换派发（`switch_locked`），`false` 表示唤醒/提权/事件通知。
    pub is_switch: bool,
}

impl SchedEvent {
    const EMPTY: Self = Self {
        tick: 0,
        tsc: 0,
        from_tid: 0,
        to_tid: 0,
        policy: SchedPolicy::Eevdf,
        reason: SchedReason::Yield,
        is_switch: false,
    };
}

struct TraceRing {
    buf: [SchedEvent; TRACE_CAPACITY],
    head: usize,
    count: usize,
    total_recorded: u64,
}

impl TraceRing {
    const fn new() -> Self {
        Self {
            buf: [SchedEvent::EMPTY; TRACE_CAPACITY],
            head: 0,
            count: 0,
            total_recorded: 0,
        }
    }

    #[inline]
    fn push(&mut self, ev: SchedEvent) {
        self.buf[self.head] = ev;
        self.head = (self.head + 1) % TRACE_CAPACITY;
        if self.count < TRACE_CAPACITY {
            self.count += 1;
        }
        self.total_recorded = self.total_recorded.saturating_add(1);
    }
}

/// 跟踪统计摘要。
#[derive(Clone, Copy, Debug)]
pub struct TraceStats {
    pub buffered: usize,
    pub capacity: usize,
    pub total_events: u64,
    pub tick_preempts: u64,
    pub mlfq_boosts: u64,
    pub pip_inherits: u64,
    pub pip_restores: u64,
}

static TRACE_RING: IrqSpinLock<TraceRing> = IrqSpinLock::new(TraceRing::new());
static TICK_PREEMPT_COUNT: AtomicU64 = AtomicU64::new(0);
static MLFQ_BOOST_COUNT: AtomicU64 = AtomicU64::new(0);
static PIP_INHERIT_COUNT: AtomicU64 = AtomicU64::new(0);
static PIP_RESTORE_COUNT: AtomicU64 = AtomicU64::new(0);

/// 记录一条调度/同步通知事件（零堆分配，叶锁安全；`is_switch = false`）。
#[inline]
pub fn record(from_tid: Tid, to_tid: Tid, policy: SchedPolicy, reason: SchedReason) {
    record_inner(from_tid, to_tid, policy, reason, false);
}

/// 记录一条实际上下文切换派发事件（零堆分配，叶锁安全；`is_switch = true`），
/// 配合 `Wake` 事件时间戳可精确测算 runnable-to-dispatch 唤醒延迟。
#[inline]
pub fn record_switch(from_tid: Tid, to_tid: Tid, policy: SchedPolicy, reason: SchedReason) {
    record_inner(from_tid, to_tid, policy, reason, true);
}

#[inline]
fn record_inner(
    from_tid: Tid,
    to_tid: Tid,
    policy: SchedPolicy,
    reason: SchedReason,
    is_switch: bool,
) {
    match reason {
        SchedReason::TickPreempt => {
            TICK_PREEMPT_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        SchedReason::Boost => {
            MLFQ_BOOST_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        SchedReason::PipInherit => {
            PIP_INHERIT_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        SchedReason::PipRestore => {
            PIP_RESTORE_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        _ => {}
    }

    let ev = SchedEvent {
        tick: pit::ticks(),
        tsc: cpu::rdtsc_ordered(),
        from_tid,
        to_tid,
        policy,
        reason,
        is_switch,
    };

    TRACE_RING.lock().push(ev);
}

/// 导出最近至多 `limit` 条跟踪事件（按时间从旧到新排列）。
pub fn snapshot_recent(limit: usize) -> Vec<SchedEvent> {
    let ring = TRACE_RING.lock();
    let take = ring.count.min(limit);
    let mut out = Vec::with_capacity(take);
    if take == 0 {
        return out;
    }
    let start = (ring.head + TRACE_CAPACITY - take) % TRACE_CAPACITY;
    for i in 0..take {
        let idx = (start + i) % TRACE_CAPACITY;
        out.push(ring.buf[idx]);
    }
    out
}

/// 返回跟踪环形缓冲区与关键事件计数摘要。
pub fn stats() -> TraceStats {
    let ring = TRACE_RING.lock();
    TraceStats {
        buffered: ring.count,
        capacity: TRACE_CAPACITY,
        total_events: ring.total_recorded,
        tick_preempts: TICK_PREEMPT_COUNT.load(Ordering::Relaxed),
        mlfq_boosts: MLFQ_BOOST_COUNT.load(Ordering::Relaxed),
        pip_inherits: PIP_INHERIT_COUNT.load(Ordering::Relaxed),
        pip_restores: PIP_RESTORE_COUNT.load(Ordering::Relaxed),
    }
}
