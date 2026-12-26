//! 物理地址、虚拟地址、页尺寸常量与 HHDM 映射换算原语。
//!
//! 为 Buddy 物理帧分配器、SLUB 堆分配器、4 级页表管理器（4 KiB / 2 MiB）与 VMA 区间管理器
//! 提供类型安全的地址抽象与标准内核虚拟空间布局定义。

use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};

/// 标准 4 KiB 基础页大小。
pub const PAGE_SIZE_4K: u64 = 4096;
/// 4 KiB 页移位位数 (`1 << 12 = 4096`)。
pub const PAGE_SHIFT_4K: u32 = 12;
/// 2 MiB 大页大小 (`512 * 4096`)。
pub const PAGE_SIZE_2M: u64 = 2 * 1024 * 1024;
/// 2 MiB 大页移位位数 (`1 << 21 = 2 MiB`)。
#[allow(dead_code)]
pub const PAGE_SHIFT_2M: u32 = 21;
/// 1 GiB 巨页大小。
#[allow(dead_code)]
pub const PAGE_SIZE_1G: u64 = 1024 * 1024 * 1024;

/// 内核动态虚拟地址空间基址：
/// - `x86_64`：PML4 索引 480（`0xffff_f000_0000_0000`，远离 HHDM 索引 256 与内核 ELF 索引 511）；
/// - `riscv64`（Sv39）：L2 索引 496（`0xffff_fff0_0000_0000`，远离 HHDM 与内核 ELF）。
#[cfg(target_arch = "x86_64")]
pub const KERNEL_VMALLOC_BASE: u64 = 0xffff_f000_0000_0000;
#[cfg(target_arch = "riscv64")]
pub const KERNEL_VMALLOC_BASE: u64 = 0xffff_fff0_0000_0000;
/// `#DF` IST1 异常栈候选搜索窗口基址（首优先槽位；若被占用则向后搜寻完全未映射的高半核槽位）。
pub const IST1_GUARD_REGION_VA: u64 = KERNEL_VMALLOC_BASE;
/// IST1 候选槽位搜索窗口长度（2 MiB，与 `TEST_HUGEPAGE_VA` 严格互斥不重叠）。
pub const IST1_SEARCH_WINDOW_SIZE: u64 = PAGE_SIZE_2M;
/// IST1 栈页数（4 页 = 16 KiB）。
pub const IST1_STACK_PAGES: u64 = 4;
/// IST1 保护区域总页数（1 Guard Page + 4 Stack Pages = 5 页 = 20 KiB）。
pub const IST1_TOTAL_PAGES: u64 = 1 + IST1_STACK_PAGES;

/// `test-hugepage` 专用 2 MiB 对齐虚拟地址窗口。
pub const TEST_HUGEPAGE_VA: u64 = KERNEL_VMALLOC_BASE + 0x0020_0000;
/// `test-demand` 专用按需调页测试虚拟地址窗口（64 KiB = 16 页）。
pub const TEST_DEMAND_VA: u64 = KERNEL_VMALLOC_BASE + 0x0100_0000;
pub const TEST_DEMAND_SIZE: u64 = 16 * PAGE_SIZE_4K;
/// `bench-mem` 专用 4 KiB 与 2 MiB 微基准测试虚拟地址窗口（均 2 MiB 对齐）。
pub const BENCH_4K_VA: u64 = KERNEL_VMALLOC_BASE + 0x0200_0000;
pub const BENCH_2M_VA: u64 = KERNEL_VMALLOC_BASE + 0x0220_0000;
/// F2 HUD 专用 2 MiB 大页演示映射虚拟地址窗口（仅在 F2 视图激活期间映射，退出即回收）。
pub const HUD_HUGE_DEMO_VA: u64 = KERNEL_VMALLOC_BASE + 0x0300_0000;
/// B2 4K vs 2M 扫描基准专用 2 MiB 对齐虚拟地址窗口（位于启动预分配且永久钉扎的高半动态槽）。
pub const AGENT_B2_VA: u64 = KERNEL_VMALLOC_BASE + 0x0400_0000;

/// 任务受保护内核栈专用高半核虚拟地址池基址（与 IST1/测试窗口严格互斥）。
pub const TASK_STACK_REGION_BASE: u64 = KERNEL_VMALLOC_BASE + 0x1000_0000;
/// 每个任务可用内核栈页数（4 页 = 16 KiB，RW + NX）。
pub const TASK_STACK_PAGES: u64 = 4;
/// 每个任务栈保护区域页数（1 Guard Page + 4 Stack Pages = 5 页 = 20 KiB）。
pub const TASK_STACK_TOTAL_PAGES: u64 = 1 + TASK_STACK_PAGES;
/// 每个任务栈槽位虚地址步长（8 页 = 32 KiB，含额外间隔页与 2 的幂次对齐）。
pub const TASK_STACK_SLOT_STRIDE: u64 = 8 * PAGE_SIZE_4K;
/// 最大并发受保护任务栈槽位数（256 槽位 = 8 MiB 虚拟窗口）。
pub const TASK_STACK_MAX_SLOTS: usize = 256;

/// Intel `e1000` 网卡 BAR0 MMIO 专用高半核虚拟地址窗口（128 KiB = 32 页，UC/WT/NX）。
pub const E1000_MMIO_VA: u64 = KERNEL_VMALLOC_BASE + 0x2000_0000;
/// Intel `e1000` MMIO 寄存器空间固定映射长度（128 KiB）。
pub const E1000_MMIO_SIZE: u64 = 128 * 1024;

/// xAPIC (Local APIC) MMIO 专用高半核虚拟地址槽（4 KiB，强 UC/WT/NX）。
#[allow(dead_code)]
pub const LAPIC_MMIO_VA: u64 = KERNEL_VMALLOC_BASE + 0x2010_0000;
/// IOAPIC MMIO 专用高半核虚拟地址槽（4 KiB，强 UC/WT/NX）。
#[allow(dead_code)]
pub const IOAPIC_MMIO_VA: u64 = KERNEL_VMALLOC_BASE + 0x2011_0000;
/// ACPI 只读临时映射窗口（最高 256 KiB = 64 页，兼容 BIOS ROM `0xE0000..0xFFFFF` 等未在 HHDM 中映射的物理页）。
#[allow(dead_code)]
pub const ACPI_TEMP_VA: u64 = KERNEL_VMALLOC_BASE + 0x2012_0000;
/// PCI AHCI SATA HBA BAR5 (ABAR) MMIO 专用高半核虚拟地址窗口（最高 64 KiB = 16 页，强 UC/WT/NX）。
pub const AHCI_MMIO_VA: u64 = KERNEL_VMALLOC_BASE + 0x2020_0000;
/// PCI AHCI ABAR 最大映射长度（64 KiB）。
pub const AHCI_MMIO_SIZE: u64 = 64 * 1024;

/// RISC-V 64 平台 MMIO 专用高半核虚拟地址窗口（UART / SiFive Test / PLIC / PCIe ECAM）。
#[cfg(target_arch = "riscv64")]
pub const RV64_UART_MMIO_VA: u64 = KERNEL_VMALLOC_BASE + 0x2030_0000;
#[cfg(target_arch = "riscv64")]
pub const RV64_SIFIVE_TEST_MMIO_VA: u64 = KERNEL_VMALLOC_BASE + 0x2030_1000;
#[cfg(target_arch = "riscv64")]
pub const RV64_PLIC_PRIO_MMIO_VA: u64 = KERNEL_VMALLOC_BASE + 0x2031_0000;
#[cfg(target_arch = "riscv64")]
pub const RV64_PLIC_ENABLE_MMIO_VA: u64 = KERNEL_VMALLOC_BASE + 0x2031_1000;
#[cfg(target_arch = "riscv64")]
pub const RV64_PLIC_CTX_MMIO_VA: u64 = KERNEL_VMALLOC_BASE + 0x2032_0000;
/// PCIe ECAM 2 MiB 对齐映射窗口（覆盖 Bus 0..15，共 16 MiB = 8 × 2 MiB 大页）。
#[cfg(target_arch = "riscv64")]
pub const RV64_PCIE_ECAM_MMIO_VA: u64 = KERNEL_VMALLOC_BASE + 0x2400_0000;

/// AP 核受保护内核栈与异常栈专用高半核虚拟窗口（每核 4 槽 × 32 KiB）。
pub const SMP_AP_STACK_REGION_BASE: u64 = KERNEL_VMALLOC_BASE + 0x2100_0000;
/// SMP TLB Shootdown 4 KiB 自检专用虚拟地址槽。
pub const SMP_SELFTEST_4K_VA: u64 = KERNEL_VMALLOC_BASE + 0x2200_0000;
/// SMP TLB Shootdown 2 MiB 大页分裂自检专用虚拟地址槽（2 MiB 对齐）。
pub const SMP_SELFTEST_2M_VA: u64 = KERNEL_VMALLOC_BASE + 0x2220_0000;

/// Ring 3 规范用户虚拟地址空间上界（非包含）：
/// - `x86_64` 48-bit：`0x0000_8000_0000_0000` (128 TiB)
/// - `riscv64` Sv39：`0x0000_0040_0000_0000` (256 GiB)
#[cfg(target_arch = "x86_64")]
pub const USER_LIMIT: u64 = 0x0000_8000_0000_0000;
#[cfg(target_arch = "riscv64")]
pub const USER_LIMIT: u64 = 0x0000_0040_0000_0000;
/// 用户虚拟地址最低合法页地址（0 号页永久未映射作为 NULL 解引用保护页）。
pub const USER_MIN_ADDR: u64 = PAGE_SIZE_4K;
/// 用户态初始栈顶地址（16 KiB 栈 + 4 KiB 底端 Guard Page，位于规范低半空间高处）。
#[cfg(target_arch = "x86_64")]
pub const USER_STACK_TOP: u64 = 0x0000_7FFF_F000_0000;
#[cfg(target_arch = "riscv64")]
pub const USER_STACK_TOP: u64 = 0x0000_003F_F000_0000;
/// 用户态栈页数（原生 VexelNative：4 页 = 16 KiB）。
pub const USER_STACK_PAGES: u64 = 4;
/// 用户态栈底端未映射 Guard Page 起始地址（原生 VexelNative）。
pub const USER_STACK_GUARD_VA: u64 = USER_STACK_TOP - (USER_STACK_PAGES + 1) * PAGE_SIZE_4K;
/// Linux ABI 用户态初始栈页数（64 页 = 256 KiB，仅预映射顶部 4 页，下方 60 页按需调页）。
pub const LINUX_USER_STACK_PAGES: u64 = 64;
/// Linux ABI 用户态栈顶预映射页数（4 页 = 16 KiB，装载 `argv`/`envp`/`auxv`/`AT_RANDOM`）。
pub const LINUX_USER_STACK_PREMAP_PAGES: u64 = 4;
/// Linux ABI 用户态栈底端未映射 Guard Page 起始地址。
pub const LINUX_USER_STACK_GUARD_VA: u64 =
    USER_STACK_TOP - (LINUX_USER_STACK_PAGES + 1) * PAGE_SIZE_4K;
/// 静态 PIE (`ET_DYN`, 无 `PT_INTERP`) 加载基址（256 MiB，位于 `USER_MMAP_BASE` 之下，预留 768 MiB `brk` 堆空间）。
pub const USER_PIE_LOAD_BASE: u64 = 0x0000_0000_1000_0000;
/// 用户态 `SYS_MMAP_ANON` 动态匿名映射区起始基址与上界。
pub const USER_MMAP_BASE: u64 = 0x0000_0000_4000_0000;
#[cfg(target_arch = "x86_64")]
pub const USER_MMAP_LIMIT: u64 = 0x0000_7FFF_0000_0000;
#[cfg(target_arch = "riscv64")]
pub const USER_MMAP_LIMIT: u64 = 0x0000_003F_0000_0000;

/// 全局记录的 Limine HHDM 偏移值（由 `mm::init` 在启动早期一次性写入）。
static HHDM_OFFSET: AtomicU64 = AtomicU64::new(0);

/// 设置全局 HHDM 物理直映基址偏移。
pub fn set_hhdm_offset(offset: u64) {
    assert!(offset != 0, "HHDM offset must be non-zero");
    HHDM_OFFSET.store(offset, Ordering::Release);
}

/// 读取全局 HHDM 物理直映基址偏移。
#[inline]
pub fn hhdm_offset() -> u64 {
    HHDM_OFFSET.load(Ordering::Acquire)
}

/// 向下对齐至指定 2 的幂次边界。
#[inline]
pub const fn align_down(addr: u64, align: u64) -> u64 {
    addr & !(align - 1)
}

/// 向上对齐至指定 2 的幂次边界（饱和防溢出）。
#[inline]
pub const fn align_up(addr: u64, align: u64) -> u64 {
    (addr.saturating_add(align - 1)) & !(align - 1)
}

/// 严格防溢出向上对齐至指定 2 的幂次边界（若发生高位回绕则返回 `None`，绝不静默向下截断）。
#[inline]
pub const fn checked_align_up(addr: u64, align: u64) -> Option<u64> {
    let mask = align - 1;
    match addr.checked_add(mask) {
        Some(sum) => Some(sum & !mask),
        None => None,
    }
}

/// 物理地址强类型包装（x86_64 52-bit 物理地址空间）。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Hash)]
#[repr(transparent)]
pub struct PhysAddr(u64);

impl PhysAddr {
    #[inline]
    pub const fn new(addr: u64) -> Self {
        Self(addr)
    }

    #[inline]
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    #[inline]
    pub const fn is_aligned(self, align: u64) -> bool {
        (self.0 & (align - 1)) == 0
    }

    #[inline]
    #[allow(dead_code)]
    pub const fn align_down(self, align: u64) -> Self {
        Self(align_down(self.0, align))
    }

    #[inline]
    #[allow(dead_code)]
    pub const fn align_up(self, align: u64) -> Self {
        Self(align_up(self.0, align))
    }

    /// 返回该物理地址对应的 4 KiB 物理页帧号（PFN）。
    #[inline]
    pub const fn pfn(self) -> usize {
        (self.0 >> PAGE_SHIFT_4K) as usize
    }

    /// 通过全局 HHDM 偏移转换为内核直映虚拟地址。
    #[inline]
    pub fn to_virt(self) -> VirtAddr {
        VirtAddr::new(self.0.wrapping_add(hhdm_offset()))
    }

    /// 转换为 HHDM 直映原始可变指针。
    #[inline]
    pub fn as_mut_ptr<T>(self) -> *mut T {
        self.to_virt().as_u64() as *mut T
    }
}

impl fmt::Debug for PhysAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PhysAddr({:#018x})", self.0)
    }
}

impl fmt::Display for PhysAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#018x}", self.0)
    }
}

/// 虚拟地址强类型包装（x86_64 48-bit 规范地址）。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Hash)]
#[repr(transparent)]
pub struct VirtAddr(u64);

impl VirtAddr {
    #[inline]
    pub const fn new(addr: u64) -> Self {
        Self(addr)
    }

    #[inline]
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    #[inline]
    #[allow(dead_code)]
    pub const fn as_usize(self) -> usize {
        self.0 as usize
    }

    /// 校验是否为合法规范地址（x86_64 48-bit 符号扩展 / RV64 Sv39 39-bit 符号扩展）。
    #[inline]
    pub const fn is_canonical(self) -> bool {
        #[cfg(target_arch = "x86_64")]
        {
            let top = self.0 >> 47;
            top == 0 || top == 0x1FFFF
        }
        #[cfg(target_arch = "riscv64")]
        {
            let top = self.0 >> 38;
            top == 0 || top == 0x03FF_FFFF
        }
    }

    /// 校验是否为合法高半核规范地址（x86_64 `>= 0xffff_8000_0000_0000` / Sv39 `>= 0xffff_ffc0_0000_0000`）。
    #[inline]
    pub const fn is_higher_half(self) -> bool {
        #[cfg(target_arch = "x86_64")]
        {
            (self.0 >> 47) == 0x1FFFF
        }
        #[cfg(target_arch = "riscv64")]
        {
            (self.0 >> 38) == 0x03FF_FFFF
        }
    }

    #[inline]
    pub const fn is_aligned(self, align: u64) -> bool {
        (self.0 & (align - 1)) == 0
    }

    #[inline]
    #[allow(dead_code)]
    pub const fn align_down(self, align: u64) -> Self {
        Self(align_down(self.0, align))
    }

    #[inline]
    #[allow(dead_code)]
    pub const fn align_up(self, align: u64) -> Self {
        Self(align_up(self.0, align))
    }

    #[inline]
    #[allow(dead_code)]
    pub const fn pml4_index(self) -> usize {
        ((self.0 >> 39) & 0x1FF) as usize
    }

    #[inline]
    pub const fn pdpt_index(self) -> usize {
        ((self.0 >> 30) & 0x1FF) as usize
    }

    #[inline]
    pub const fn pd_index(self) -> usize {
        ((self.0 >> 21) & 0x1FF) as usize
    }

    #[inline]
    pub const fn pt_index(self) -> usize {
        ((self.0 >> 12) & 0x1FF) as usize
    }

    #[inline]
    pub const fn page_offset_4k(self) -> u64 {
        self.0 & 0xFFF
    }

    #[inline]
    pub const fn page_offset_2m(self) -> u64 {
        self.0 & 0x1F_FFFF
    }

    #[inline]
    pub const fn page_offset_1g(self) -> u64 {
        self.0 & 0x3FFF_FFFF
    }

    /// 将 HHDM 直映虚拟地址还原为物理地址（要求 `self >= hhdm_offset`）。
    #[inline]
    pub fn hhdm_to_phys(self) -> PhysAddr {
        let offset = hhdm_offset();
        assert!(self.0 >= offset, "VirtAddr {:#018x} is below HHDM offset {:#018x}", self.0, offset);
        PhysAddr::new(self.0 - offset)
    }
}

impl fmt::Debug for VirtAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VirtAddr({:#018x})", self.0)
    }
}

impl fmt::Display for VirtAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#018x}", self.0)
    }
}
