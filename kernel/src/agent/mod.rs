//! VexelOS AI-Native 执行内核核心原语层。
//!
//! 统一收口面向 Agent 沙箱工作流的核心内核原语与门面导出：
//! - [`checkout`]：内核原生 `/wt` 瞬态隔离工作区引擎（四类路径策略、Change-Time Fence、
//!   53-bit `Slot+Gen` 文件身份、Buddy Memory Tier、`O(1)` `snap`/`fork` 与 JBD2 原子合并）；
//! - 跨子系统 AI-Native 核心类型重导出（[`SandboxMemAccount`]、[`AgentRole`]），保持原有所有权与锁序不变。

pub mod checkout;

#[allow(unused_imports)]
pub use crate::mm::address_space::SandboxMemAccount;
#[allow(unused_imports)]
pub use crate::sched::task::AgentRole;
