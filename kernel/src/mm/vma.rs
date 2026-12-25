//! Linux 风格虚拟内存区域（VMA）区间管理器。
//!
//! 基于 `alloc::collections::BTreeMap` 管理互不重叠的页对齐虚拟地址区间 `[start, end)`，
//! 支持 O(log N) 区间查找、非重叠插入、区间分裂（`split`）、移除（`remove`）与快照遍历。
//! 为 `#PF` 按需调页（Demand Paging）、M3 写时复制（CoW）及 `vma` 命令提供统一元数据视图。

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::fmt;
use core::ops::{BitAnd, BitOr, BitOrAssign};

use crate::mm::addr::PAGE_SIZE_4K;
use crate::sync::IrqSpinLock;

/// VMA 区域语义分类。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmaKind {
    KernelCode,
    KernelRodata,
    KernelData,
    Framebuffer,
    Mmio,
    KernelStack,
    Guard,
    Anonymous,
    HugePage,
    UserCode,
    UserData,
    UserHeap,
    UserStack,
    FileShared,
    FilePrivate,
}

impl fmt::Display for VmaKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::KernelCode => "kernel-text",
            Self::KernelRodata => "kernel-rodata",
            Self::KernelData => "kernel-data",
            Self::Framebuffer => "framebuffer",
            Self::Mmio => "mmio",
            Self::KernelStack => "kernel-stack",
            Self::Guard => "guard",
            Self::Anonymous => "anonymous",
            Self::HugePage => "hugepage",
            Self::UserCode => "user-text",
            Self::UserData => "user-data",
            Self::UserHeap => "user-heap",
            Self::UserStack => "user-stack",
            Self::FileShared => "file-shared",
            Self::FilePrivate => "file-private",
        };
        f.pad(s)
    }
}

/// VMA 权限与内存管理属性标志。
#[derive(Clone, Copy, PartialEq, Eq, Default)]
#[repr(transparent)]
pub struct VmaFlags(u32);

impl VmaFlags {
    pub const EMPTY: Self = Self(0);
    pub const READ: Self = Self(1 << 0);
    pub const WRITE: Self = Self(1 << 1);
    pub const EXEC: Self = Self(1 << 2);
    pub const USER: Self = Self(1 << 3);
    pub const DEMAND: Self = Self(1 << 4);
    pub const COW: Self = Self(1 << 5);
    pub const HUGE: Self = Self(1 << 6);

    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

impl BitOr for VmaFlags {
    type Output = Self;
    #[inline]
    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for VmaFlags {
    #[inline]
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for VmaFlags {
    type Output = Self;
    #[inline]
    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

impl fmt::Debug for VmaFlags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VmaFlags({})", self)
    }
}

impl fmt::Display for VmaFlags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let r = if self.contains(Self::READ) { 'r' } else { '-' };
        let w = if self.contains(Self::WRITE) { 'w' } else { '-' };
        let x = if self.contains(Self::EXEC) { 'x' } else { '-' };
        let u = if self.contains(Self::USER) { 'u' } else { 'k' };
        let d = if self.contains(Self::DEMAND) { 'D' } else { '-' };
        let c = if self.contains(Self::COW) { 'C' } else { '-' };
        let h = if self.contains(Self::HUGE) { 'H' } else { '-' };
        write!(f, "{r}{w}{x}{u}{d}{c}{h}")
    }
}

/// 单个虚拟内存区域描述（半开区间 `[start, end)`，均按 4 KiB 对齐）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmaArea {
    pub start: u64,
    pub end: u64,
    pub kind: VmaKind,
    pub flags: VmaFlags,
    pub name: &'static str,
}

impl VmaArea {
    /// 返回该 VMA 的字节长度。
    #[inline]
    #[cfg_attr(feature = "qemu-test", allow(dead_code))]
    pub const fn size(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }
}

/// VMA 管理操作错误类型。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmaError {
    InvalidRange,
    Unaligned,
    Overlapping,
    NotFound,
    QuotaExceeded,
}

/// 非重叠虚拟内存区域集合（以区间起址为键存入 `BTreeMap`）。
pub struct VmaMap {
    areas: BTreeMap<u64, VmaArea>,
}

impl VmaMap {
    pub const fn new() -> Self {
        Self {
            areas: BTreeMap::new(),
        }
    }

    /// 插入新的非重叠 VMA 区间。
    pub fn insert(&mut self, area: VmaArea) -> Result<(), VmaError> {
        if area.start >= area.end {
            return Err(VmaError::InvalidRange);
        }
        if !area.start.is_multiple_of(PAGE_SIZE_4K) || !area.end.is_multiple_of(PAGE_SIZE_4K) {
            return Err(VmaError::Unaligned);
        }

        // 检查前驱区间是否与 [start, end) 重叠
        if let Some((_, prev)) = self.areas.range(..=area.start).next_back()
            && prev.end > area.start
        {
            return Err(VmaError::Overlapping);
        }

        // 检查后继区间是否与 [start, end) 重叠
        if let Some((_, next)) = self.areas.range(area.start..).next()
            && next.start < area.end
        {
            return Err(VmaError::Overlapping);
        }

        self.areas.insert(area.start, area);
        Ok(())
    }

    /// 查找包含虚拟地址 `va` 的 VMA（满足 `start <= va < end`）。
    pub fn find(&self, va: u64) -> Option<VmaArea> {
        let (_, area) = self.areas.range(..=va).next_back()?;
        if va < area.end { Some(*area) } else { None }
    }

    /// 在页对齐切分点 `split_va` 处将一个 VMA 分裂为 `[start, split_va)` 与 `[split_va, end)`。
    #[allow(dead_code)]
    pub fn split(&mut self, split_va: u64) -> Result<(VmaArea, VmaArea), VmaError> {
        if !split_va.is_multiple_of(PAGE_SIZE_4K) {
            return Err(VmaError::Unaligned);
        }
        let area = self.find(split_va).ok_or(VmaError::NotFound)?;
        if split_va <= area.start || split_va >= area.end {
            return Err(VmaError::InvalidRange);
        }

        let left = VmaArea {
            end: split_va,
            ..area
        };
        let right = VmaArea {
            start: split_va,
            ..area
        };

        self.areas.insert(left.start, left);
        self.areas.insert(right.start, right);
        Ok((left, right))
    }

    /// 按起址移除指定 VMA。
    pub fn remove(&mut self, start: u64) -> Option<VmaArea> {
        self.areas.remove(&start)
    }

    /// 收集与半开区间 `[start, end)` 相交的全部有序 VMA（供部分 `munmap` / `mprotect` 使用）。
    #[allow(dead_code)]
    pub fn overlapping(&self, start: u64, end: u64) -> Vec<VmaArea> {
        if start >= end {
            return Vec::new();
        }
        let mut out = Vec::new();
        if let Some((_, prev)) = self.areas.range(..start).next_back()
            && prev.end > start
        {
            out.push(*prev);
        }
        for (_, area) in self.areas.range(start..end) {
            out.push(*area);
        }
        out
    }

    /// 原地更新已登记 VMA（保持 `area.start` 不变）。
    #[allow(dead_code)]
    pub fn replace_at(&mut self, area: VmaArea) {
        self.areas.insert(area.start, area);
    }

    /// 零分配直接迭代当前全部有序 VMA（供 `fork()` 避免构造大 `Vec` 快照）。
    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = &VmaArea> {
        self.areas.values()
    }

    /// 导出当前全部 VMA 的有序快照（便于无锁打印或 HUD 渲染）。
    #[cfg_attr(feature = "qemu-test", allow(dead_code))]
    pub fn snapshot(&self) -> Vec<VmaArea> {
        self.areas.values().copied().collect()
    }

    /// 供 CoW `fork()` 批量为全部非共享文件/非 Guard 的用户 VMA 附加 `VmaFlags::COW` 标志
    /// （含只读与 `PROT_NONE` 映射，防止子进程经 `mprotect(PROT_READ|PROT_WRITE)` 写穿父进程共享物理帧）。
    pub fn mark_writable_user_cow(&mut self) {
        for area in self.areas.values_mut() {
            if matches!(area.kind, VmaKind::FileShared | VmaKind::Guard) {
                continue;
            }
            if area.flags.contains(VmaFlags::USER) {
                area.flags |= VmaFlags::COW;
            }
        }
    }

    /// 检查给定半开区间 `[start, end)` 是否与现有任意 VMA 重叠。
    pub fn has_overlap(&self, start: u64, end: u64) -> bool {
        if start >= end {
            return true;
        }
        if let Some((_, prev)) = self.areas.range(..=start).next_back()
            && prev.end > start
        {
            return true;
        }
        if let Some((_, next)) = self.areas.range(start..).next()
            && next.start < end
        {
            return true;
        }
        false
    }

    /// 返回当前登记的 VMA 总数。
    pub fn len(&self) -> usize {
        self.areas.len()
    }
}

static KERNEL_VMAS: IrqSpinLock<VmaMap> = IrqSpinLock::new(VmaMap::new());

/// 向全局内核 VMA 表注册一个新区间。
pub fn insert(area: VmaArea) -> Result<(), VmaError> {
    KERNEL_VMAS.lock().insert(area)
}

/// 在全局内核 VMA 表中非阻塞查找包含 `va` 的区间（供 `#PF` 异常路径区分“未找到”与“锁争用”）。
///
/// 返回：
/// - `Ok(Some(area))`：命中 VMA；
/// - `Ok(None)`：未命中任何 VMA；
/// - `Err(())`：`KERNEL_VMAS` 锁正被中断前上下文持有，避免自旋死锁。
pub fn try_find(va: u64) -> Result<Option<VmaArea>, ()> {
    let Some(guard) = KERNEL_VMAS.try_lock() else {
        return Err(());
    };
    Ok(guard.find(va))
}

/// 在全局内核 VMA 表中查找包含 `va` 的区间（异常路径请使用 [`try_find`]）。
#[allow(dead_code)]
pub fn find(va: u64) -> Option<VmaArea> {
    try_find(va).ok().flatten()
}

/// 在全局内核 VMA 表中按页边界分裂区间。
#[allow(dead_code)]
pub fn split(split_va: u64) -> Result<(VmaArea, VmaArea), VmaError> {
    KERNEL_VMAS.lock().split(split_va)
}

/// 从全局内核 VMA 表移除指定起址的区间。
pub fn remove(start: u64) -> Option<VmaArea> {
    KERNEL_VMAS.lock().remove(start)
}

/// 导出全局内核 VMA 列表快照。
#[cfg_attr(feature = "qemu-test", allow(dead_code))]
pub fn snapshot() -> Vec<VmaArea> {
    KERNEL_VMAS.lock().snapshot()
}

/// 返回全局内核 VMA 数量。
#[allow(dead_code)]
pub fn count() -> usize {
    KERNEL_VMAS.lock().len()
}
