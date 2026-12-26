//! 契约三：内核原生副作用自省回执（`ExecutionReceipt`）。
//!
//! 严格采用固定 `#[repr(C)]` 内存布局（72 字节，零隐式填充），与用户态 `user/src/lib.rs` 逐字节对齐。
//! Coordinator 在工具子域退出或收割后通过 `SYS_AGENT_DOMAIN` 一次拉取不可伪造的真实内核执行回执。

/// 子域运行期间触及 `ToolCall` / `Session` 硬内存配额上限。
pub const RECEIPT_FLAG_OOM_HIT: u32 = 1 << 0;
/// 子域被显式中止（`DOMAIN_CLOSE_ABORT`）。
pub const RECEIPT_FLAG_ABORTED: u32 = 1 << 1;
/// 绑定分支在 `First-Commit-Wins` 并发探索裁决中落败作废。
pub const RECEIPT_FLAG_CONFLICT_LOST: u32 = 1 << 2;
/// 绑定分支已成功通过三路冲突校验并经 `ext4` JBD2 WAL 原子提交。
pub const RECEIPT_FLAG_COMMITTED: u32 = 1 << 3;
/// 子域收割时强杀了至少 1 个残留子孙/孤儿进程。
pub const RECEIPT_FLAG_ORPHANS_REAPED: u32 = 1 << 4;
/// 子域根进程已退出或域已完成收割。
pub const RECEIPT_FLAG_EXITED: u32 = 1 << 5;

/// 内核直接出具的不可伪造工具子域执行回执（严格 72 字节 `#[repr(C)]`）。
///
/// 兼容性说明：`cpu_cycles` 严格保留为历史墙钟耗时（`elapsed_cycles`），保持 72 字节二进制布局
/// 100% 向后兼容；执行域真实 on-CPU 运行周期与调度统计请通过 `DOMAIN_OP_STATS_V1` 读取 [`DomainCpuStats`]。
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExecutionReceipt {
    pub domain_id: u64,
    pub branch_id: u64,
    pub exit_code: i64,
    pub flags: u32,
    pub files_created: u32,
    pub files_modified: u32,
    pub files_deleted: u32,
    pub peak_pages: u64,
    /// 历史墙钟耗时（`elapsed_cycles`）；保留字段名与偏移以确保 72 字节 ABI 零破坏。
    pub cpu_cycles: u64,
    pub sec_denies: u32,
    pub orphans_reaped: u32,
    pub branch_gen: u64,
}

const _: () = assert!(core::mem::size_of::<ExecutionReceipt>() == 72);

/// [`DomainCpuStats`] 结构版本号。
pub const DOMAIN_CPU_STATS_VERSION: u32 = 1;
/// 执行域固定 CPU 权重下限、默认值与上限。
pub const DOMAIN_CPU_WEIGHT_MIN: u32 = 10;
pub const DOMAIN_CPU_WEIGHT_DEFAULT: u32 = 100;
pub const DOMAIN_CPU_WEIGHT_MAX: u32 = 1000;

/// [`DomainCpuStats::flags`] 标志位：域已关闭并冻结最终 CPU 统计快照。
pub const DOMAIN_CPU_FLAG_FROZEN: u32 = 1 << 0;
/// [`DomainCpuStats::flags`] 标志位：采样时真实 on-CPU 记账处于开启状态。
pub const DOMAIN_CPU_FLAG_ACCOUNTING_ENABLED: u32 = 1 << 1;
/// [`DomainCpuStats::flags`] 标志位：采样时两层公平调度（Stride + EEVDF）处于开启状态。
pub const DOMAIN_CPU_FLAG_HIERARCHICAL_SCHED: u32 = 1 << 2;
/// [`DomainCpuStats::flags`] 标志位：记账期间观测到非单调时钟倒退异常（未负扣）。
pub const DOMAIN_CPU_FLAG_CLOCK_ANOMALY: u32 = 1 << 3;

/// `DOMAIN_OP_SCHED_CTL` 子控制码（用于单因素 A/B 对照开关）。
pub const DOMAIN_SCHED_CTL_GET_FLAGS: u64 = 0;
pub const DOMAIN_SCHED_CTL_SET_ACCOUNTING: u64 = 1;
pub const DOMAIN_SCHED_CTL_SET_MODE: u64 = 2;

/// 执行域真实 on-CPU 运行时间与两层公平调度遥测结构（严格 56 字节 `#[repr(C)]`，零隐式填充）。
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DomainCpuStats {
    pub version: u32,
    pub reserved: u32,
    pub runtime_cycles: u64,
    pub runnable_wait_cycles: u64,
    pub context_switches: u64,
    pub migrations: u64,
    pub cpu_weight: u32,
    pub pip_boost_events: u32,
    pub active_tasks_peak: u32,
    pub flags: u32,
}

const _: () = assert!(core::mem::size_of::<DomainCpuStats>() == 56);

/// [`DomainQuotaSnapshot`] 结构版本号。
pub const DOMAIN_QUOTA_SNAPSHOT_VERSION: u32 = 1;
/// 两级配额 OOM 归因范围：`0 = none`, `1 = tool_subdomain`, `2 = session`。
pub const DOMAIN_OOM_SCOPE_NONE: u32 = 0;
pub const DOMAIN_OOM_SCOPE_TOOL_SUBDOMAIN: u32 = 1;
pub const DOMAIN_OOM_SCOPE_SESSION: u32 = 2;

/// 执行域两级配额（父 `Session` + 子 `ToolCall`）与 `oom_scope` 冻结快照（严格 64 字节 `#[repr(C)]`，零隐式填充）。
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DomainQuotaSnapshot {
    pub version: u32,
    pub oom_scope: u32,
    pub tool_limit_pages: u32,
    pub tool_used_pages: u32,
    pub tool_peak_pages: u32,
    pub session_limit_pages: u32,
    pub session_used_pages: u32,
    pub session_peak_pages: u32,
    pub tool_quota_hits: u64,
    pub session_quota_hits_total: u64,
    pub session_quota_hits_delta: u64,
    pub reserved: u64,
}

const _: () = assert!(core::mem::size_of::<DomainQuotaSnapshot>() == 64);
