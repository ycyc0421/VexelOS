//! VexelOS AI-Native 执行内核核心原语层。
//!
//! 统一收口面向 Agent 沙箱工作流的四大 AI-Native 内核契约与门面导出：
//! - [`checkout`]：内核原生 `/wt` 瞬态隔离工作区引擎（四类路径策略、Change-Time Fence、
//!   53-bit `Slot+Gen` 文件身份、Buddy Memory Tier、`O(1)` `snap`/`fork` 与 JBD2 原子合并）；
//! - [`branch`]：契约一（进程树不可逃逸 `BranchContext` 透明 POSIX 路由 + `First-Commit-Wins` 兄弟裁决）
//!   与契约四（`Concord` 单调版本代数防盲写冲突）；
//! - [`quota`]：契约二（`Session -> ToolCall` 两级层级硬内存配额）；
//! - [`domain`]：契约二（`AgentDomain` 子域进程树 4 核 SMP 原子收割，根治管道挂死与孤儿偷写）；
//! - [`receipt`]：契约三（72 字节 `#[repr(C)]` 不可伪造内核副作用自省回执 `ExecutionReceipt`）。

pub mod branch;
pub mod domain;
pub mod quota;
pub mod receipt;

/// 兼容重导出：底层引擎已迁入 `crate::fs::layerfs`（严格向下 4 层内核 LayerFS）。
pub use crate::fs::layerfs as checkout;

#[allow(unused_imports)]
pub use crate::mm::address_space::SandboxMemAccount;
#[allow(unused_imports)]
pub use crate::sched::task::AgentRole;
