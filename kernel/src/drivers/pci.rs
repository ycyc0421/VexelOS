//! x86_64 PCI Configuration Space 枚举驱动（Mechanism #1：`0xCF8` / `0xCFC`）。
//!
//! 扫描 PCI Bus 0（Device `0..32`、Function `0..8`，支持多功能设备头标志），
//! 识别 Intel `e1000` 系列千兆网卡（Vendor `0x8086`：QEMU 默认 `82540EM` `0x100E`、
//! VMware 默认 `82545EM` `0x100F`、`82574L` `0x10D3`、`82543GC` `0x1004`），
//! 解析 32/64-bit MMIO BAR0 基址与大小，并置位 Memory Space + Bus Master Enable。

use crate::arch::{inl, outl};
use crate::sync::IrqSpinLock;

const PCI_CONFIG_ADDRESS: u16 = 0x0CF8;
const PCI_CONFIG_DATA: u16 = 0x0CFC;

/// Intel PCI Vendor ID。
pub const PCI_VENDOR_INTEL: u16 = 0x8086;

/// 支持的 Intel `e1000` 系列网卡 Device ID 白名单（覆盖 QEMU 与 VMware 原生网卡）。
pub const INTEL_E1000_DEVICE_IDS: &[u16] = &[
    0x100E, // 82540EM (QEMU default e1000)
    0x100F, // 82545EM (VMware Workstation/Fusion default e1000)
    0x10D3, // 82574L  (QEMU e1000e / VMware e1000e)
    0x1004, // 82543GC
];

/// PCI Command 寄存器位定义。
const PCI_CMD_IO_SPACE: u16 = 1 << 0;
const PCI_CMD_MEM_SPACE: u16 = 1 << 1;
const PCI_CMD_BUS_MASTER: u16 = 1 << 2;

/// 串行化 `0xCF8`/`0xCFC` 索引-数据端口访问，杜绝并发竞态。
static PCI_LOCK: IrqSpinLock<()> = IrqSpinLock::new(());

/// 探测到的 PCI 设备摘要。
#[derive(Clone, Copy, Debug)]
pub struct PciDevice {
    pub bus: u8,
    pub dev: u8,
    pub func: u8,
    #[allow(dead_code)]
    pub vendor_id: u16,
    pub device_id: u16,
    pub bar0_phys: u64,
    pub bar0_size: u64,
    pub irq_line: u8,
}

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
    unsafe {
        outl(PCI_CONFIG_ADDRESS, config_addr(bus, dev, func, offset));
        inl(PCI_CONFIG_DATA)
    }
}

#[inline]
unsafe fn write_u32_unlocked(bus: u8, dev: u8, func: u8, offset: u8, val: u32) {
    unsafe {
        outl(PCI_CONFIG_ADDRESS, config_addr(bus, dev, func, offset));
        outl(PCI_CONFIG_DATA, val);
    }
}

/// 读取 PCI Configuration Space 32-bit 寄存器（4 字节对齐）。
pub fn read_u32(bus: u8, dev: u8, func: u8, offset: u8) -> u32 {
    let _g = PCI_LOCK.lock();
    unsafe { read_u32_unlocked(bus, dev, func, offset) }
}

/// 读取 PCI Configuration Space 16-bit 寄存器。
pub fn read_u16(bus: u8, dev: u8, func: u8, offset: u8) -> u16 {
    let shift = ((offset & 2) as u32) * 8;
    ((read_u32(bus, dev, func, offset & !3) >> shift) & 0xFFFF) as u16
}

/// 读取 PCI Configuration Space 8-bit 寄存器。
pub fn read_u8(bus: u8, dev: u8, func: u8, offset: u8) -> u8 {
    let shift = ((offset & 3) as u32) * 8;
    ((read_u32(bus, dev, func, offset & !3) >> shift) & 0xFF) as u8
}

/// 写入 PCI Configuration Space 16-bit 寄存器（RMW 保持同双字另一半不变）。
pub fn write_u16(bus: u8, dev: u8, func: u8, offset: u8, val: u16) {
    let _g = PCI_LOCK.lock();
    let aligned = offset & !3;
    let shift = ((offset & 2) as u32) * 8;
    unsafe {
        let cur = read_u32_unlocked(bus, dev, func, aligned);
        let mask = !(0xFFFFu32 << shift);
        let next = (cur & mask) | ((val as u32) << shift);
        write_u32_unlocked(bus, dev, func, aligned, next);
    }
}

/// 在关闭地址解码期间安全探测 BAR0（32/64-bit MMIO）物理基址与长度。
fn probe_mmio_bar0(bus: u8, dev: u8, func: u8) -> Option<(u64, u64)> {
    let _g = PCI_LOCK.lock();
    unsafe {
        let bar0 = read_u32_unlocked(bus, dev, func, 0x10);
        // Bit 0 == 1 表示 I/O BAR，非 MMIO BAR
        if (bar0 & 0x1) != 0 {
            return None;
        }
        let bar_type = (bar0 >> 1) & 0x3;
        let is_64bit = bar_type == 0x2;
        let bar1 = if is_64bit {
            read_u32_unlocked(bus, dev, func, 0x14)
        } else {
            0
        };

        let base_lo = (bar0 & !0xFu32) as u64;
        let base_phys = if is_64bit {
            base_lo | ((bar1 as u64) << 32)
        } else {
            base_lo
        };
        if base_phys == 0 {
            return None;
        }

        // 暂关 IO/MEM 解码再写全 1 探测 BAR0 长度，随后立即恢复原始 BAR 与 Command
        let cmd_reg = read_u32_unlocked(bus, dev, func, 0x04);
        let cmd_lo = (cmd_reg & 0xFFFF) as u16;
        let disabled_cmd = cmd_lo & !(PCI_CMD_IO_SPACE | PCI_CMD_MEM_SPACE);
        write_u32_unlocked(bus, dev, func, 0x04, (cmd_reg & 0xFFFF_0000) | (disabled_cmd as u32));

        write_u32_unlocked(bus, dev, func, 0x10, 0xFFFF_FFFF);
        let mask_lo = read_u32_unlocked(bus, dev, func, 0x10);
        write_u32_unlocked(bus, dev, func, 0x10, bar0);

        let size = if is_64bit {
            write_u32_unlocked(bus, dev, func, 0x14, 0xFFFF_FFFF);
            let mask_hi = read_u32_unlocked(bus, dev, func, 0x14);
            write_u32_unlocked(bus, dev, func, 0x14, bar1);
            let mask64 = ((mask_hi as u64) << 32) | ((mask_lo & !0xFu32) as u64);
            if mask64 == 0 {
                128 * 1024
            } else {
                (!mask64).wrapping_add(1)
            }
        } else {
            let m = mask_lo & !0xFu32;
            if m == 0 {
                128 * 1024
            } else {
                ((!m).wrapping_add(1)) as u64
            }
        };

        // 恢复 Command 寄存器
        write_u32_unlocked(bus, dev, func, 0x04, cmd_reg);

        Some((base_phys, size))
    }
}

/// 枚举 PCI Bus 0，查找首个支持的 Intel `e1000` 网卡并启用 Memory Space + Bus Master。
pub fn find_intel_e1000() -> Option<PciDevice> {
    let bus: u8 = 0;
    for dev in 0..32u8 {
        let id0 = read_u32(bus, dev, 0, 0x00);
        let vendor0 = (id0 & 0xFFFF) as u16;
        if vendor0 == 0xFFFF {
            continue;
        }
        let header_type = read_u8(bus, dev, 0, 0x0E);
        let max_func: u8 = if (header_type & 0x80) != 0 { 8 } else { 1 };

        for func in 0..max_func {
            let id = if func == 0 {
                id0
            } else {
                read_u32(bus, dev, func, 0x00)
            };
            let vendor_id = (id & 0xFFFF) as u16;
            if vendor_id != PCI_VENDOR_INTEL {
                continue;
            }
            let device_id = ((id >> 16) & 0xFFFF) as u16;
            if !INTEL_E1000_DEVICE_IDS.contains(&device_id) {
                continue;
            }

            let Some((bar0_phys, bar0_size)) = probe_mmio_bar0(bus, dev, func) else {
                continue;
            };

            // 置位 Memory Space Enable (bit 1) 与 Bus Master Enable (bit 2)
            let cmd = read_u16(bus, dev, func, 0x04);
            write_u16(
                bus,
                dev,
                func,
                0x04,
                cmd | PCI_CMD_MEM_SPACE | PCI_CMD_BUS_MASTER,
            );

            let irq_line = read_u8(bus, dev, func, 0x3C);
            return Some(PciDevice {
                bus,
                dev,
                func,
                vendor_id,
                device_id,
                bar0_phys,
                bar0_size,
                irq_line,
            });
        }
    }
    None
}
