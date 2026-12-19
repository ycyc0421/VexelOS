//! 契约二（内存爆炸半径收敛）：`Session -> ToolCall` 两级层级硬配额原语。
//!
//! 底层基于 [`SandboxMemAccount`] 无锁原子 `child -> parent` 记账序实现：
//! - `Session`（父账本）可派生多个短命 `ToolCall` 子账本（强约束 `child.limit <= parent.limit`）；
//! - 每次匿名页、CoW 页、`mmap` 页、`execve` ELF/栈页或 Checkout `MemTier` 页分配均严格按
//!   `child -> parent` 原子校验与扣减，任一层超限即原子回滚双层并返回 `-ENOMEM`；
//! - 子进程撞破 `child.limit` 仅熔断自身，父 `Session` 100% 存活且可继续正常分配内存并回收结果；
//! - 子域回收后双层账本严丝合缝归零，保留 `PG_ZERO_ON_FREE` 敏感清零语义。

use alloc::sync::Arc;

use crate::mm::address_space::{MEM_QUOTA_UNLIMITED, SandboxMemAccount};

/// 两级层级配额快照（供诊断与自检核对双层守恒）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(dead_code)]
pub struct QuotaSnapshot {
    pub limit_pages: u32,
    pub used_pages: u32,
    pub peak_pages: u32,
    pub vm_pages: u32,
    pub wt_mem_pages: u32,
    pub quota_hits: u64,
}

/// 从父 `Session` 账本派生受硬上限约束的 `ToolCall` 子账本。
///
/// 校验规则：
/// - `child_limit_pages` 必须为 `1..MEM_QUOTA_UNLIMITED`；
/// - 若父 `Session` 设有有限上限，强制要求 `child_limit_pages <= parent.limit`；
/// - 禁止从 `ToolCall` 子账本再嵌套派生第三级账本。
pub fn derive_tool_account(
    session_parent: &Arc<SandboxMemAccount>,
    child_limit_pages: u32,
) -> Result<Arc<SandboxMemAccount>, ()> {
    SandboxMemAccount::derive_child(session_parent, child_limit_pages)
}

/// 读取指定账本的实时配额与峰值统计快照。
#[allow(dead_code)]
pub fn snapshot(account: &SandboxMemAccount) -> QuotaSnapshot {
    QuotaSnapshot {
        limit_pages: account.quota_pages().unwrap_or(MEM_QUOTA_UNLIMITED),
        used_pages: account.used_pages(),
        peak_pages: account.peak_pages(),
        vm_pages: account.vm_pages(),
        wt_mem_pages: account.wt_mem_pages(),
        quota_hits: account.quota_hits(),
    }
}
