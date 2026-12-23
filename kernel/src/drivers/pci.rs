//! x86_64 PCI Configuration Space 枚举、通用 MMIO BAR 校验与 MSI / IOAPIC INTx 中断配置驱动（Mechanism #1：`0xCF8` / `0xCFC`）。
//!
//! 关键能力：
//! - BFS 枚举 PCI Bus 0、PCI-to-PCI Bridge 二级总线及多根 Host Bridge；
//! - 通用严格 [`probe_mmio_bar`]（覆盖 `BAR0..BAR5`，含 `e1000` `BAR0` 与 AHCI `BAR5/ABAR`）：
//!   32/64-bit MMIO 类型检查、非零 2 的幂大小与自然对齐校验、48-bit 物理上限及 Limine 内存图非重叠校验，
//!   仅在校验全部通过后以纯 16-bit Command 写启用 `MEM_SPACE | BUS_MASTER`，任一失败均显式清零；
//! - 支持 Intel `e1000` 网卡与标准 PCI AHCI 1.0 SATA 控制器（Class `0x01`, Subclass `0x06`, ProgIF `0x01`）发现；
//! - 双模硬件中断配置：优先扫描 PCI Capability List 启用 **PCI MSI (`cap_id == 0x05`)**，
//!   缺失 MSI 时优雅回退至 **IOAPIC Level-Triggered Active-Low Legacy INTx**。

#[cfg(target_arch = "x86_64")]
use crate::arch::{apic, inl, inw, outl, outw};
#[cfg(target_arch = "riscv64")]
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(target_arch = "riscv64")]
use crate::arch::plic;
use crate::mm::buddy;
use crate::sync::IrqSpinLock;

#[cfg(target_arch = "x86_64")]
const PCI_CONFIG_ADDRESS: u16 = 0x0CF8;
#[cfg(target_arch = "x86_64")]
const PCI_CONFIG_DATA: u16 = 0x0CFC;

/// QEMU `virt` PCIe ECAM 物理基址 (`0x3000_0000`) 与 32-bit MMIO BAR 兜底分配窗口 (`0x4000_0000..0x8000_0000`)。
#[cfg(target_arch = "riscv64")]
const RV64_ECAM_PHYS_BASE: u64 = 0x3000_0000;
#[cfg(target_arch = "riscv64")]
const RV64_ECAM_MAPPED_BUSES: u8 = 16;
#[cfg(target_arch = "riscv64")]
const RV64_PCI_MMIO32_BASE: u64 = 0x4000_0000;
#[cfg(target_arch = "riscv64")]
const RV64_PCI_MMIO32_LIMIT: u64 = 0x8000_0000;
#[cfg(target_arch = "riscv64")]
static ECAM_READY: AtomicBool = AtomicBool::new(false);
#[cfg(target_arch = "riscv64")]
static ECAM_INIT_DONE: AtomicBool = AtomicBool::new(false);
#[cfg(target_arch = "riscv64")]
static RV64_MMIO32_CURSOR: AtomicU64 = AtomicU64::new(RV64_PCI_MMIO32_BASE);

/// Intel PCI Vendor ID。
pub const PCI_VENDOR_INTEL: u16 = 0x8086;

/// 支持的 Intel `e1000` 系列网卡 Device ID 白名单（覆盖 QEMU 与 VMware 原生网卡）。
pub const INTEL_E1000_DEVICE_IDS: &[u16] = &[
    0x100E, // 82540EM (QEMU default e1000)
    0x100F, // 82545EM (VMware Workstation/Fusion default e1000)
    0x10D3, // 82574L  (QEMU e1000e / VMware e1000e)
    0x1004, // 82543GC
];

/// PCI Command 寄存器位定义（偏移 `0x04`）。
const PCI_CMD_IO_SPACE: u16 = 1 << 0;
const PCI_CMD_MEM_SPACE: u16 = 1 << 1;
const PCI_CMD_BUS_MASTER: u16 = 1 << 2;
const PCI_CMD_INTX_DISABLE: u16 = 1 << 10;

/// PCI Status 寄存器 Capabilities List 标志位（偏移 `0x06`, bit 4）。
#[cfg(target_arch = "x86_64")]
const PCI_STATUS_CAP_LIST: u16 = 1 << 4;
/// PCI MSI Capability ID。
#[cfg(target_arch = "x86_64")]
const PCI_CAP_ID_MSI: u8 = 0x05;
/// PCI Capability 链表遍历最大跳数上限（256B 配置空间内 4B 对齐最多 48 项）。
#[cfg(target_arch = "x86_64")]
const MAX_PCI_CAP_HOPS: usize = 48;

/// MSI Message Control 位定义（`cap_offset + 2`）。
#[cfg(target_arch = "x86_64")]
const MSI_CTRL_ENABLE: u16 = 1 << 0;
#[cfg(target_arch = "x86_64")]
const MSI_CTRL_MME_MASK: u16 = 0b111 << 4;
#[cfg(target_arch = "x86_64")]
const MSI_CTRL_64BIT: u16 = 1 << 7;
#[cfg(target_arch = "x86_64")]
const MSI_CTRL_PER_VECTOR_MASK: u16 = 1 << 8;

/// x86 xAPIC MSI Message Address 固定物理基址。
#[cfg(target_arch = "x86_64")]
const LAPIC_MSI_ADDR_BASE: u32 = 0xFEE0_0000;

/// Intel e1000 BAR0 最小合法 MMIO 窗口大小（128 KiB，覆盖全部寄存器）及合理上限（64 MiB）。
const E1000_MIN_BAR0_SIZE: u64 = 0x2_0000;
/// AHCI ABAR (BAR5) 最小合法 MMIO 窗口大小（`0x180` = `0x100` 全局寄存器 + 至少 1 个端口 `0x80`，兼容 `< 4 KiB` 真机 ABAR）及合理上限（64 MiB）。
const AHCI_MIN_BAR5_SIZE: u64 = 0x180;
const MAX_MMIO_BAR_SIZE: u64 = 64 * 1024 * 1024;
/// x86-64 48-bit 物理地址上界。
const MAX_PHYS_ADDR_48B: u64 = 1u64 << 48;
/// 单次 PCI 桥接总线枚举最大队列容量（防畸形桥接环路）。
const MAX_PCI_BUSES_SCAN: usize = 32;

/// 串行化 `0xCF8`/`0xCFC` 索引-数据端口访问，杜绝并发竞态。
static PCI_LOCK: IrqSpinLock<()> = IrqSpinLock::new(());

/// 共享 Legacy INTx 中断线（IOAPIC GSI / PLIC IRQ `32..=35`）活跃设备登记项。
#[derive(Clone, Copy, PartialEq, Eq)]
struct PciIrqChainEntry {
    bus: u8,
    dev: u8,
    func: u8,
    irq_line: u32,
}

const MAX_PCI_IRQ_CHAIN: usize = 32;
/// 追踪当前仍在共享同一 INTx 中断线上的活跃 PCI 设备，防止某设备卸载时误屏蔽共线存活设备的中断线。
static PCI_IRQ_CHAIN: IrqSpinLock<[Option<PciIrqChainEntry>; MAX_PCI_IRQ_CHAIN]> =
    IrqSpinLock::new([None; MAX_PCI_IRQ_CHAIN]);

fn register_intx_device(dev: &PciDevice, line: u32) {
    let mut guard = PCI_IRQ_CHAIN.lock();
    let mut free_slot: Option<usize> = None;
    for (idx, slot) in guard.iter_mut().enumerate() {
        if let Some(entry) = slot {
            if entry.bus == dev.bus && entry.dev == dev.dev && entry.func == dev.func {
                entry.irq_line = line;
                return;
            }
        } else if free_slot.is_none() {
            free_slot = Some(idx);
        }
    }
    if let Some(idx) = free_slot {
        guard[idx] = Some(PciIrqChainEntry {
            bus: dev.bus,
            dev: dev.dev,
            func: dev.func,
            irq_line: line,
        });
    }
}

/// 探测到的 PCI 设备摘要。
#[derive(Clone, Copy, Debug)]
pub struct PciDevice {
    pub bus: u8,
    pub dev: u8,
    pub func: u8,
    pub vendor_id: u16,
    pub device_id: u16,
    /// 已校验的主 MMIO BAR 物理基址（`e1000` 为 BAR0，AHCI 为 BAR5/ABAR）。
    pub bar_phys: u64,
    /// 已校验的主 MMIO BAR 字节长度。
    pub bar_size: u64,
    pub irq_line: u8,
    pub irq_pin: u8,
}

/// PCI 设备中断投递模式（MSI 优先 -> IOAPIC Level-Triggered INTx 回退 -> Poll 降级）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub enum PciIrqMode {
    Poll,
    Msi { vector: u8, cap_offset: u8 },
    IoapicIntx { gsi: u32, vector: u8 },
}

impl PciIrqMode {
    #[inline]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Poll => "Poll",
            Self::Msi { .. } => "MSI",
            Self::IoapicIntx { .. } => "IOAPIC-INTx",
        }
    }

    #[inline]
    pub const fn is_irq_enabled(self) -> bool {
        !matches!(self, Self::Poll)
    }
}

#[cfg(target_arch = "riscv64")]
fn ensure_ecam_mapped() -> bool {
    if ECAM_INIT_DONE.load(Ordering::Acquire) {
        return ECAM_READY.load(Ordering::Acquire);
    }
    let flags = crate::mm::vmm::PageFlags::PRESENT
        | crate::mm::vmm::PageFlags::WRITABLE
        | crate::mm::vmm::PageFlags::NO_CACHE
        | crate::mm::vmm::PageFlags::NO_EXECUTE;
    let mut ok = true;
    // 16 MiB (Bus 0..15) = 8 × 2 MiB Sv39 大页，无需分配额外 L0 页表
    for i in 0..8u64 {
        let va = crate::mm::addr::VirtAddr::new(
            crate::mm::addr::RV64_PCIE_ECAM_MMIO_VA + i * crate::mm::addr::PAGE_SIZE_2M,
        );
        let pa = crate::mm::addr::PhysAddr::new(
            RV64_ECAM_PHYS_BASE + i * crate::mm::addr::PAGE_SIZE_2M,
        );
        if crate::mm::vmm::map_2m(va, pa, flags).is_err() {
            ok = false;
            break;
        }
    }
    ECAM_READY.store(ok, Ordering::Release);
    ECAM_INIT_DONE.store(true, Ordering::Release);
    ok
}

#[cfg(target_arch = "riscv64")]
#[inline]
fn ecam_addr(bus: u8, dev: u8, func: u8, offset: u8) -> Option<u64> {
    if bus >= RV64_ECAM_MAPPED_BUSES || !ensure_ecam_mapped() {
        return None;
    }
    let off = ((bus as u64) << 20)
        | (((dev as u64) & 0x1F) << 15)
        | (((func as u64) & 0x07) << 12)
        | (offset as u64);
    Some(crate::mm::addr::RV64_PCIE_ECAM_MMIO_VA + off)
}

#[cfg(target_arch = "x86_64")]
#[inline]
const fn config_addr(bus: u8, dev: u8, func: u8, offset: u8) -> u32 {
    0x8000_0000
        | ((bus as u32) << 16)
        | (((dev as u32) & 0x1F) << 11)
        | (((func as u32) & 0x07) << 8)
        | ((offset as u32) & 0xFC)
}

#[inline]
unsafe fn read_u32_unlocked(bus: u8, dev: u8, func: u8, offset: u8) -> u32 {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        outl(PCI_CONFIG_ADDRESS, config_addr(bus, dev, func, offset));
        inl(PCI_CONFIG_DATA)
    }
    #[cfg(target_arch = "riscv64")]
    {
        let Some(addr) = ecam_addr(bus, dev, func, offset & !3) else {
            return 0xFFFF_FFFF;
        };
        let v = unsafe { core::ptr::read_volatile(addr as *const u32) };
        crate::arch::mmio_fence();
        v
    }
}

#[inline]
unsafe fn write_u32_unlocked(bus: u8, dev: u8, func: u8, offset: u8, val: u32) {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        outl(PCI_CONFIG_ADDRESS, config_addr(bus, dev, func, offset));
        outl(PCI_CONFIG_DATA, val);
    }
    #[cfg(target_arch = "riscv64")]
    {
        if let Some(addr) = ecam_addr(bus, dev, func, offset & !3) {
            unsafe {
                core::ptr::write_volatile(addr as *mut u32, val);
            }
            crate::arch::mmio_fence();
        }
    }
}

#[inline]
unsafe fn read_u16_unlocked(bus: u8, dev: u8, func: u8, offset: u8) -> u16 {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        outl(PCI_CONFIG_ADDRESS, config_addr(bus, dev, func, offset));
        inw(PCI_CONFIG_DATA + ((offset & 2) as u16))
    }
    #[cfg(target_arch = "riscv64")]
    {
        let Some(addr) = ecam_addr(bus, dev, func, offset & !1) else {
            return 0xFFFF;
        };
        let v = unsafe { core::ptr::read_volatile(addr as *const u16) };
        crate::arch::mmio_fence();
        v
    }
}

/// 真正的 16-bit PCI Configuration Space 写入（绝不误清相邻 16-bit Status W1C 位）。
#[inline]
unsafe fn write_u16_unlocked(bus: u8, dev: u8, func: u8, offset: u8, val: u16) {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        outl(PCI_CONFIG_ADDRESS, config_addr(bus, dev, func, offset));
        outw(PCI_CONFIG_DATA + ((offset & 2) as u16), val);
    }
    #[cfg(target_arch = "riscv64")]
    {
        if let Some(addr) = ecam_addr(bus, dev, func, offset & !1) {
            unsafe {
                core::ptr::write_volatile(addr as *mut u16, val);
            }
            crate::arch::mmio_fence();
        }
    }
}

/// 读取 PCI Configuration Space 32-bit 寄存器（4 字节对齐）。
pub fn read_u32(bus: u8, dev: u8, func: u8, offset: u8) -> u32 {
    let _g = PCI_LOCK.lock();
    unsafe { read_u32_unlocked(bus, dev, func, offset) }
}

/// 写入 PCI Configuration Space 32-bit 寄存器（4 字节对齐）。
#[allow(dead_code)]
pub fn write_u32(bus: u8, dev: u8, func: u8, offset: u8, val: u32) {
    let _g = PCI_LOCK.lock();
    unsafe {
        write_u32_unlocked(bus, dev, func, offset, val);
    }
}

/// 读取 PCI Configuration Space 16-bit 寄存器。
pub fn read_u16(bus: u8, dev: u8, func: u8, offset: u8) -> u16 {
    let _g = PCI_LOCK.lock();
    unsafe { read_u16_unlocked(bus, dev, func, offset) }
}

/// 读取 PCI Configuration Space 8-bit 寄存器。
pub fn read_u8(bus: u8, dev: u8, func: u8, offset: u8) -> u8 {
    let shift = ((offset & 3) as u32) * 8;
    ((read_u32(bus, dev, func, offset & !3) >> shift) & 0xFF) as u8
}

/// 写入 PCI Configuration Space 16-bit 寄存器（真正 16-bit I/O 写入，不触碰同双字高 16 位 W1C Status）。
pub fn write_u16(bus: u8, dev: u8, func: u8, offset: u8, val: u16) {
    let _g = PCI_LOCK.lock();
    unsafe {
        write_u16_unlocked(bus, dev, func, offset, val);
    }
}

#[inline]
unsafe fn disable_mem_and_bus_master_unlocked(bus: u8, dev: u8, func: u8) {
    unsafe {
        let cmd = read_u16_unlocked(bus, dev, func, 0x04);
        write_u16_unlocked(
            bus,
            dev,
            func,
            0x04,
            cmd & !(PCI_CMD_MEM_SPACE | PCI_CMD_BUS_MASTER),
        );
    }
}

/// 显式关闭指定 PCI 设备的 Memory Space 解码与 Bus Master DMA（纯 16-bit Command 写，绝不触碰 Status W1C 位）。
pub fn disable_mem_and_bus_master(dev: &PciDevice) {
    let _g = PCI_LOCK.lock();
    unsafe {
        disable_mem_and_bus_master_unlocked(dev.bus, dev.dev, dev.func);
    }
}

/// 通用严格 MMIO BAR 探测与校验（覆盖 `bar_idx = 0..6`，适用于 `e1000` BAR0 与 AHCI BAR5/ABAR）：
/// - 校验 MMIO 类型（仅接受 `32-bit 0x0` 或 `64-bit 0x2` 且 `64-bit` 要求 `bar_idx < 5`）；
/// - 关闭地址解码期间探测非零 2 的幂大小 `>= min_size` 且 `<= max_size`；
/// - 校验自然对齐、48-bit 物理上限及全量 Limine 内存图非重叠（`buddy::overlaps_ram_or_reserved`）；
/// - 校验未通过前绝不开启 `MEM_SPACE | BUS_MASTER`，任一失败返回 `None` 均保持安全禁用态。
fn probe_mmio_bar_bdf(
    bus: u8,
    dev: u8,
    func: u8,
    bar_idx: u8,
    min_size: u64,
    max_size: u64,
) -> Option<(u64, u64)> {
    if bar_idx >= 6 {
        return None;
    }
    let bar_off = 0x10u8 + bar_idx * 4;
    let (base_phys, size) = {
        let _g = PCI_LOCK.lock();
        unsafe {
            let bar_lo = read_u32_unlocked(bus, dev, func, bar_off);
            // Bit 0 == 1 表示 I/O BAR，严格拒绝并显式关闭 MEM_SPACE + BUS_MASTER
            if (bar_lo & 0x1) != 0 {
                disable_mem_and_bus_master_unlocked(bus, dev, func);
                return None;
            }
            // Bits 2:1 为 MMIO 类型：仅允许 0x0 (32-bit) 或 0x2 (64-bit)，拒绝保留类型 0x1 / 0x3
            let bar_type = (bar_lo >> 1) & 0x3;
            let is_64bit = match bar_type {
                0x0 => false,
                0x2 => {
                    if bar_idx >= 5 {
                        disable_mem_and_bus_master_unlocked(bus, dev, func);
                        return None;
                    }
                    true
                }
                _ => {
                    disable_mem_and_bus_master_unlocked(bus, dev, func);
                    return None;
                }
            };
            let bar_hi = if is_64bit {
                read_u32_unlocked(bus, dev, func, bar_off + 4)
            } else {
                0
            };

            let base_lo = (bar_lo & !0xFu32) as u64;
            #[cfg_attr(not(target_arch = "riscv64"), allow(unused_mut))]
            let mut base_phys = if is_64bit {
                base_lo | ((bar_hi as u64) << 32)
            } else {
                base_lo
            };
            // x86_64 拒绝固件未分配的 0 基址与低 1 MiB 常规内存；
            // RV64 若固件未分配 (base_phys == 0)，允许在探测大小后从 0x4000_0000..0x8000_0000 兜底分配。
            #[cfg(target_arch = "x86_64")]
            if base_phys < 0x10_0000 {
                disable_mem_and_bus_master_unlocked(bus, dev, func);
                return None;
            }
            #[cfg(target_arch = "riscv64")]
            if base_phys != 0 && base_phys < 0x10_0000 {
                disable_mem_and_bus_master_unlocked(bus, dev, func);
                return None;
            }

            // 仅通过 16-bit 写 Command 暂关 IO/MEM 解码与 BUS_MASTER（绝不破坏 Status W1C 位）
            let cmd_orig = read_u16_unlocked(bus, dev, func, 0x04);
            let cmd_probe_disabled =
                cmd_orig & !(PCI_CMD_IO_SPACE | PCI_CMD_MEM_SPACE | PCI_CMD_BUS_MASTER);
            write_u16_unlocked(bus, dev, func, 0x04, cmd_probe_disabled);

            write_u32_unlocked(bus, dev, func, bar_off, 0xFFFF_FFFF);
            let mask_lo = read_u32_unlocked(bus, dev, func, bar_off);
            write_u32_unlocked(bus, dev, func, bar_off, bar_lo);

            let size_opt = if is_64bit {
                write_u32_unlocked(bus, dev, func, bar_off + 4, 0xFFFF_FFFF);
                let mask_hi = read_u32_unlocked(bus, dev, func, bar_off + 4);
                write_u32_unlocked(bus, dev, func, bar_off + 4, bar_hi);
                let mask64 = ((mask_hi as u64) << 32) | ((mask_lo & !0xFu32) as u64);
                if mask64 == 0 {
                    None
                } else {
                    let sz = (!mask64).wrapping_add(1);
                    if sz != 0 && sz.is_power_of_two() && mask64 == !(sz - 1) {
                        Some(sz)
                    } else {
                        None
                    }
                }
            } else {
                let m = mask_lo & !0xFu32;
                if m == 0 {
                    None
                } else {
                    let sz32 = (!m).wrapping_add(1);
                    if sz32 != 0 && sz32.is_power_of_two() && m == !(sz32 - 1) {
                        Some(sz32 as u64)
                    } else {
                        None
                    }
                }
            };

            let Some(size) = size_opt else {
                write_u16_unlocked(
                    bus,
                    dev,
                    func,
                    0x04,
                    cmd_orig & !(PCI_CMD_MEM_SPACE | PCI_CMD_BUS_MASTER),
                );
                return None;
            };

            // RV64 兜底 32-bit MMIO BAR 分配器（0x4000_0000..0x8000_0000）
            #[cfg(target_arch = "riscv64")]
            if base_phys == 0 {
                let cur = RV64_MMIO32_CURSOR.load(Ordering::Acquire);
                let aligned = (cur.saturating_add(size - 1)) & !(size - 1);
                let Some(next) = aligned.checked_add(size) else {
                    write_u16_unlocked(
                        bus,
                        dev,
                        func,
                        0x04,
                        cmd_orig & !(PCI_CMD_MEM_SPACE | PCI_CMD_BUS_MASTER),
                    );
                    return None;
                };
                if next > RV64_PCI_MMIO32_LIMIT {
                    write_u16_unlocked(
                        bus,
                        dev,
                        func,
                        0x04,
                        cmd_orig & !(PCI_CMD_MEM_SPACE | PCI_CMD_BUS_MASTER),
                    );
                    return None;
                }
                RV64_MMIO32_CURSOR.store(next, Ordering::Release);
                base_phys = aligned;
                write_u32_unlocked(bus, dev, func, bar_off, (base_phys as u32) | (bar_lo & 0xF));
                if is_64bit {
                    write_u32_unlocked(bus, dev, func, bar_off + 4, 0);
                }
            }

            // 校验未完全通过前绝不恢复 MEM_SPACE 或 BUS_MASTER（仅保留其他 Command 控制位）
            write_u16_unlocked(
                bus,
                dev,
                func,
                0x04,
                cmd_orig & !(PCI_CMD_MEM_SPACE | PCI_CMD_BUS_MASTER),
            );

            (base_phys, size)
        }
    };

    if !(min_size..=max_size).contains(&size) {
        return None;
    }
    if (base_phys & (size - 1)) != 0 {
        return None;
    }
    let end_phys = base_phys.checked_add(size)?;
    if end_phys > MAX_PHYS_ADDR_48B {
        return None;
    }
    if buddy::overlaps_ram_or_reserved(base_phys, size) {
        return None;
    }

    Some((base_phys, size))
}

/// 面向已发现设备的通用 MMIO BAR 探测接口（验证 `bar_idx = 0..6` 并在通过后启用 `MEM_SPACE | BUS_MASTER`）。
#[allow(dead_code)]
pub fn probe_mmio_bar(dev: &PciDevice, bar_idx: u8, min_size: u64) -> Option<(u64, u64)> {
    let (phys, size) = probe_mmio_bar_bdf(
        dev.bus,
        dev.dev,
        dev.func,
        bar_idx,
        min_size,
        MAX_MMIO_BAR_SIZE,
    )?;
    let cmd = read_u16(dev.bus, dev.dev, dev.func, 0x04);
    write_u16(
        dev.bus,
        dev.dev,
        dev.func,
        0x04,
        cmd | PCI_CMD_MEM_SPACE | PCI_CMD_BUS_MASTER,
    );
    Some((phys, size))
}

/// 通用 PCI 总线拓扑 BFS 枚举辅助：对所有非桥接功能执行 `matcher(bus, dev, func, vendor, device, class, subclass, prog_if)`。
fn scan_pci_devices<F>(mut matcher: F) -> Option<PciDevice>
where
    F: FnMut(u8, u8, u8, u16, u16, u8, u8, u8) -> Option<PciDevice>,
{
    let mut visited = [false; 256];
    let mut queue = [0u8; MAX_PCI_BUSES_SCAN];
    let mut q_head = 0usize;
    let mut q_tail = 0usize;

    visited[0] = true;
    queue[q_tail] = 0;
    q_tail += 1;

    while q_head < q_tail {
        let bus = queue[q_head];
        q_head += 1;

        for dev in 0..32u8 {
            let id0 = read_u32(bus, dev, 0, 0x00);
            let vendor0 = (id0 & 0xFFFF) as u16;
            if vendor0 == 0xFFFF {
                continue;
            }
            let header_type0 = read_u8(bus, dev, 0, 0x0E);
            let max_func: u8 = if (header_type0 & 0x80) != 0 { 8 } else { 1 };

            for func in 0..max_func {
                let id = if func == 0 {
                    id0
                } else {
                    read_u32(bus, dev, func, 0x00)
                };
                let vendor_id = (id & 0xFFFF) as u16;
                if vendor_id == 0xFFFF {
                    continue;
                }
                let device_id = ((id >> 16) & 0xFFFF) as u16;

                let hdr_type = read_u8(bus, dev, func, 0x0E) & 0x7F;
                let class_code = read_u8(bus, dev, func, 0x0B);
                let subclass = read_u8(bus, dev, func, 0x0A);
                let prog_if = read_u8(bus, dev, func, 0x09);

                // PCI-to-PCI Bridge (class 0x06, subclass 0x04, header type 0x01) -> 入队二级总线
                if hdr_type == 0x01 && class_code == 0x06 && subclass == 0x04 {
                    let sec_bus = read_u8(bus, dev, func, 0x19);
                    if sec_bus != 0 && !visited[sec_bus as usize] && q_tail < MAX_PCI_BUSES_SCAN {
                        visited[sec_bus as usize] = true;
                        queue[q_tail] = sec_bus;
                        q_tail += 1;
                    }
                    continue;
                }
                // 多根总线 Host Bridge (bus 0, dev 0, func > 0)
                if bus == 0
                    && dev == 0
                    && func > 0
                    && class_code == 0x06
                    && subclass == 0x00
                    && !visited[func as usize]
                    && q_tail < MAX_PCI_BUSES_SCAN
                {
                    visited[func as usize] = true;
                    queue[q_tail] = func;
                    q_tail += 1;
                }

                if hdr_type != 0x00 {
                    continue;
                }

                if let Some(found) = matcher(
                    bus, dev, func, vendor_id, device_id, class_code, subclass, prog_if,
                ) {
                    return Some(found);
                }
            }
        }
    }
    None
}

/// 枚举 PCI 总线，查找首个通过严格 BAR0 校验的 Intel `e1000` 网卡并启用 `MEM_SPACE | BUS_MASTER`。
pub fn find_intel_e1000() -> Option<PciDevice> {
    scan_pci_devices(|bus, dev, func, vendor_id, device_id, _, _, _| {
        if vendor_id != PCI_VENDOR_INTEL || !INTEL_E1000_DEVICE_IDS.contains(&device_id) {
            return None;
        }
        let (bar_phys, bar_size) =
            probe_mmio_bar_bdf(bus, dev, func, 0, E1000_MIN_BAR0_SIZE, MAX_MMIO_BAR_SIZE)?;

        let cmd = read_u16(bus, dev, func, 0x04);
        write_u16(
            bus,
            dev,
            func,
            0x04,
            cmd | PCI_CMD_MEM_SPACE | PCI_CMD_BUS_MASTER,
        );

        let irq_line = read_u8(bus, dev, func, 0x3C);
        let irq_pin = read_u8(bus, dev, func, 0x3D);
        Some(PciDevice {
            bus,
            dev,
            func,
            vendor_id,
            device_id,
            bar_phys,
            bar_size,
            irq_line,
            irq_pin,
        })
    })
}

/// 枚举 PCI 总线，查找首个通过严格 BAR5 (`ABAR` @ `0x24`) 校验的标准 AHCI 1.0 SATA 控制器
/// (`class == 0x01 && subclass == 0x06 && prog_if == 0x01`) 并启用 `MEM_SPACE | BUS_MASTER`。
pub fn find_ahci_controller() -> Option<PciDevice> {
    scan_pci_devices(
        |bus, dev, func, vendor_id, device_id, class_code, subclass, prog_if| {
            if class_code != 0x01 || subclass != 0x06 || prog_if != 0x01 {
                return None;
            }
            let (bar_phys, bar_size) =
                probe_mmio_bar_bdf(bus, dev, func, 5, AHCI_MIN_BAR5_SIZE, MAX_MMIO_BAR_SIZE)?;

            let cmd = read_u16(bus, dev, func, 0x04);
            write_u16(
                bus,
                dev,
                func,
                0x04,
                cmd | PCI_CMD_MEM_SPACE | PCI_CMD_BUS_MASTER,
            );

            let irq_line = read_u8(bus, dev, func, 0x3C);
            let irq_pin = read_u8(bus, dev, func, 0x3D);
            Some(PciDevice {
                bus,
                dev,
                func,
                vendor_id,
                device_id,
                bar_phys,
                bar_size,
                irq_line,
                irq_pin,
            })
        },
    )
}

/// 在 PCI Capability 链表中查找指定 `target_cap_id`（带 `CAP_LIST` 校验、<=48 跳上限与防环位图）。
#[cfg(target_arch = "x86_64")]
fn find_capability(dev: &PciDevice, target_cap_id: u8) -> Option<u8> {
    let status = read_u16(dev.bus, dev.dev, dev.func, 0x06);
    if (status & PCI_STATUS_CAP_LIST) == 0 {
        return None;
    }

    let mut ptr = read_u8(dev.bus, dev.dev, dev.func, 0x34) & 0xFC;
    let mut visited = [false; 64];
    for _ in 0..MAX_PCI_CAP_HOPS {
        if ptr < 0x40 {
            break;
        }
        let slot = (ptr >> 2) as usize;
        if visited[slot] {
            break;
        }
        visited[slot] = true;

        let hdr = read_u16(dev.bus, dev.dev, dev.func, ptr);
        let cap_id = (hdr & 0xFF) as u8;
        let next_ptr = ((hdr >> 8) as u8) & 0xFC;
        if cap_id == target_cap_id {
            return Some(ptr);
        }
        ptr = next_ptr;
    }
    None
}

/// 为指定 PCI 设备配置硬件中断投递：
/// - `x86_64`：优先 PCI MSI (`0x05`) -> IOAPIC Level-Triggered Legacy INTx -> Poll；
/// - `riscv64`：跳过 LAPIC MSI，按 QEMU `virt` 路由公式 `32 + ((slot + pin - 1) & 3)` 绑定 PLIC Level-Triggered INTx。
#[cfg(target_arch = "x86_64")]
pub fn setup_device_irq(dev: &PciDevice, vector: u8) -> PciIrqMode {
    if !apic::is_enabled() {
        return PciIrqMode::Poll;
    }
    let bsp_lapic_id = apic::bsp_lapic_id();

    // 1. PCI MSI 优先
    if let Some(cap_ptr) = find_capability(dev, PCI_CAP_ID_MSI) {
        let mut msi_configured = false;
        {
            let _g = PCI_LOCK.lock();
            unsafe {
                let msg_ctrl = read_u16_unlocked(dev.bus, dev.dev, dev.func, cap_ptr + 2);
                let is_64bit = (msg_ctrl & MSI_CTRL_64BIT) != 0;
                let has_mask = (msg_ctrl & MSI_CTRL_PER_VECTOR_MASK) != 0;
                let min_cap_len = if is_64bit { 14 } else { 10 };

                if (cap_ptr as usize) + min_cap_len <= 256 {
                    // 先屏蔽 MSI，完成地址/数据编程后再置位 Enable
                    write_u16_unlocked(
                        dev.bus,
                        dev.dev,
                        dev.func,
                        cap_ptr + 2,
                        msg_ctrl & !(MSI_CTRL_ENABLE | MSI_CTRL_MME_MASK),
                    );

                    // Physical Destination Mode (DM=0), Redirection Hint=0, Fixed Edge-Triggered Delivery
                    let msg_addr_lo: u32 = LAPIC_MSI_ADDR_BASE | ((bsp_lapic_id & 0xFF) << 12);
                    let msg_data: u16 = vector as u16;
                    write_u32_unlocked(dev.bus, dev.dev, dev.func, cap_ptr + 4, msg_addr_lo);
                    if is_64bit {
                        write_u32_unlocked(dev.bus, dev.dev, dev.func, cap_ptr + 8, 0);
                        write_u16_unlocked(dev.bus, dev.dev, dev.func, cap_ptr + 12, msg_data);
                        if has_mask && (cap_ptr as usize) + 20 <= 256 {
                            write_u32_unlocked(dev.bus, dev.dev, dev.func, cap_ptr + 16, 0);
                        }
                    } else {
                        write_u16_unlocked(dev.bus, dev.dev, dev.func, cap_ptr + 8, msg_data);
                        if has_mask && (cap_ptr as usize) + 16 <= 256 {
                            write_u32_unlocked(dev.bus, dev.dev, dev.func, cap_ptr + 12, 0);
                        }
                    }

                    // 置位 PCI Command INTx Disable (bit 10) 并开启 MSI Enable (bit 0, 1 vector)
                    let cmd = read_u16_unlocked(dev.bus, dev.dev, dev.func, 0x04);
                    write_u16_unlocked(
                        dev.bus,
                        dev.dev,
                        dev.func,
                        0x04,
                        cmd | PCI_CMD_INTX_DISABLE,
                    );

                    let new_ctrl = (msg_ctrl & !MSI_CTRL_MME_MASK) | MSI_CTRL_ENABLE;
                    write_u16_unlocked(dev.bus, dev.dev, dev.func, cap_ptr + 2, new_ctrl);
                    msi_configured = true;
                }
            }
        }
        if msi_configured {
            return PciIrqMode::Msi {
                vector,
                cap_offset: cap_ptr,
            };
        }
    }

    // 2. IOAPIC Level-Triggered Legacy INTx 回退
    if dev.irq_pin != 0 && dev.irq_pin <= 4 && dev.irq_line > 0 && dev.irq_line < 24 {
        let gsi = dev.irq_line as u32;
        if apic::ioapic_route_pci_irq(gsi, vector, bsp_lapic_id) {
            register_intx_device(dev, gsi);
            let cmd = read_u16(dev.bus, dev.dev, dev.func, 0x04);
            write_u16(
                dev.bus,
                dev.dev,
                dev.func,
                0x04,
                cmd & !PCI_CMD_INTX_DISABLE,
            );
            return PciIrqMode::IoapicIntx { gsi, vector };
        }
    }

    PciIrqMode::Poll
}

#[cfg(target_arch = "riscv64")]
pub fn setup_device_irq(dev: &PciDevice, vector: u8) -> PciIrqMode {
    if !plic::is_enabled() {
        return PciIrqMode::Poll;
    }
    if dev.irq_pin == 0 || dev.irq_pin > 4 {
        return PciIrqMode::Poll;
    }
    // QEMU virt PCIe interrupt-map: (slot + pin - 1) % 4 -> PLIC IRQ 32..35
    let plic_irq = plic::IRQ_PCI_BASE + (((dev.dev as u32) + (dev.irq_pin as u32) - 1) & 3);
    if plic::enable_irq_on_bsp(plic_irq) {
        register_intx_device(dev, plic_irq);
        let cmd = read_u16(dev.bus, dev.dev, dev.func, 0x04);
        write_u16(
            dev.bus,
            dev.dev,
            dev.func,
            0x04,
            cmd & !PCI_CMD_INTX_DISABLE,
        );
        return PciIrqMode::IoapicIntx {
            gsi: plic_irq,
            vector,
        };
    }
    PciIrqMode::Poll
}

/// 关闭已配置的 PCI MSI 或 IOAPIC/PLIC Legacy INTx（供驱动回滚或无磁盘时干净卸载使用）。
pub fn teardown_device_irq(dev: &PciDevice, mode: PciIrqMode) {
    match mode {
        PciIrqMode::Poll => {}
        PciIrqMode::Msi { cap_offset, .. } => {
            #[cfg(target_arch = "x86_64")]
            {
                let _g = PCI_LOCK.lock();
                unsafe {
                    let ctrl = read_u16_unlocked(dev.bus, dev.dev, dev.func, cap_offset + 2);
                    write_u16_unlocked(
                        dev.bus,
                        dev.dev,
                        dev.func,
                        cap_offset + 2,
                        ctrl & !MSI_CTRL_ENABLE,
                    );
                }
            }
            #[cfg(not(target_arch = "x86_64"))]
            let _ = (dev, cap_offset);
        }
        PciIrqMode::IoapicIntx { gsi, .. } => {
            let cmd = read_u16(dev.bus, dev.dev, dev.func, 0x04);
            write_u16(dev.bus, dev.dev, dev.func, 0x04, cmd | PCI_CMD_INTX_DISABLE);
            let should_mask_line = {
                let mut guard = PCI_IRQ_CHAIN.lock();
                let mut removed = false;
                for slot in guard.iter_mut() {
                    if let Some(entry) = *slot
                        && entry.bus == dev.bus
                        && entry.dev == dev.dev
                        && entry.func == dev.func
                        && entry.irq_line == gsi
                    {
                        *slot = None;
                        removed = true;
                    }
                }
                let still_in_use = guard.iter().flatten().any(|e| e.irq_line == gsi);
                removed && !still_in_use
            };
            if should_mask_line {
                #[cfg(target_arch = "x86_64")]
                apic::ioapic_mask_gsi(gsi);
                #[cfg(target_arch = "riscv64")]
                plic::disable_irq_on_bsp(gsi);
            }
        }
    }
}
