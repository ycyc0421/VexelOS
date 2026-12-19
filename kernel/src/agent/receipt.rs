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
    pub cpu_cycles: u64,
    pub sec_denies: u32,
    pub orphans_reaped: u32,
    pub branch_gen: u64,
}

const _: () = assert!(core::mem::size_of::<ExecutionReceipt>() == 72);
