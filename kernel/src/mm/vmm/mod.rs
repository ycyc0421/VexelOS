//! 跨架构虚拟内存管理器（VMM）统一边界。
//!
//! - 通用层定义 [`PageSize`]、[`VmmError`]、[`FbCacheMode`]；
//! - 各架构页表引擎收口于 `mm/vmm/<arch>/`（当前已就绪 [`x86_64`] 4 级页表 + PCID 引擎，
//!   为 `riscv64` Sv39 3 级页表 + ASID 引擎保留对称槽位）；
//! - 保持全部既有公共函数与类型签名不变（`map_4k_in`、`unmap_4k_in`、`try_walk_va_in`、
//!   `try_split_user_2m_in_from_pf`、`test_and_clear_dirty_4k_in` 等）。

use core::fmt;

#[cfg(target_arch = "x86_64")]
mod x86_64;

#[cfg(target_arch = "x86_64")]
pub use x86_64::*;

#[cfg(target_arch = "riscv64")]
mod sv39;

#[cfg(target_arch = "riscv64")]
pub use sv39::*;

/// 映射页粒度分类。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageSize {
    Size4K,
    Size2M,
    Size1G,
}

impl fmt::Display for PageSize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Size4K => f.write_str("4 KiB"),
            Self::Size2M => f.write_str("2 MiB"),
            Self::Size1G => f.write_str("1 GiB"),
        }
    }
}

/// VMM 操作错误类型。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmmError {
    NonCanonicalAddress,
    UnalignedAddress,
    AlreadyMapped,
    NotMapped,
    HugePageConflict,
    NotHugePage,
    OutOfMemory,
    InvalidFlags,
    PermissionDenied,
    LockContended,
    NoVirtualSpace,
}

/// GOP 帧缓冲页表缓存属性配置结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub enum FbCacheMode {
    NoFramebuffer,
    Inherited(&'static str),
    PatWc {
        slot: u8,
        pages_4k: usize,
        pages_2m: usize,
    },
}
