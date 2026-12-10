//! x86_64 PCI Configuration Space 枚举驱动（Mechanism #1：`0xCF8` / `0xCFC`）。
//!
//! 扫描 PCI Bus 0（Device `0..32`、Function `0..8`，支持多功能设备头标志），
//! 识别 Intel `e1000` 系列千兆网卡（Vendor `0x8086`：QEMU 默认 `82540EM` `0x100E`、
//! VMware 默认 `82545EM` `0x100F`、`82574L` `0x10D3`、`82543GC` `0x1004`），
//! 解析 32/64-bit MMIO BAR0 基址与大小，并置位 Memory Space + Bus Master Enable。

use crate::arch::{inl, inw, outl, outw};
use crate::mm::buddy;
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

/// Intel e1000 BAR0 最小合法 MMIO 窗口大小（128 KiB，覆盖全部寄存器）及合理上限（64 MiB）。
const E1000_MIN_BAR0_SIZE: u64 = 0x2_0000;
const E1000_MAX_BAR0_SIZE: u64 = 64 * 1024 * 1024;
/// x86-64 48-bit 物理地址上界。
const MAX_PHYS_ADDR_48B: u64 = 1u64 << 48;
/// 单次 PCI 桥接总线枚举最大队列容量（防畸形桥接环路）。
const MAX_PCI_BUSES_SCAN: usize = 32;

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

#[inline]
unsafe fn read_u16_unlocked(bus: u8, dev: u8, func: u8, offset: u8) -> u16 {
    unsafe {
        outl(PCI_CONFIG_ADDRESS, config_addr(bus, dev, func, offset));
        inw(PCI_CONFIG_DATA + ((offset & 2) as u16))
    }
}

/// 真正的 16-bit PCI Configuration Space 写入（使用 `outw` 直写目标半字，绝不误清相邻 16-bit Status W1C 位）。
#[inline]
unsafe fn write_u16_unlocked(bus: u8, dev: u8, func: u8, offset: u8, val: u16) {
    unsafe {
        outl(PCI_CONFIG_ADDRESS, config_addr(bus, dev, func, offset));
        outw(PCI_CONFIG_DATA + ((offset & 2) as u16), val);
    }
}

/// 读取 PCI Configuration Space 32-bit 寄存器（4 字节对齐）。
pub fn read_u32(bus: u8, dev: u8, func: u8, offset: u8) -> u32 {
    let _g = PCI_LOCK.lock();
    unsafe { read_u32_unlocked(bus, dev, func, offset) }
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

/// 在关闭地址解码期间严格探测并校验 BAR0（仅接受合法 32/64-bit MMIO BAR，校验 2 的幂大小、自然对齐、48-bit 范围与不重叠 RAM/系统内存图）。
/// 任一校验失败均通过 16-bit Command 写显式清零 `MEM_SPACE | BUS_MASTER`，绝不恢复或遗留开启态。
fn probe_mmio_bar0(bus: u8, dev: u8, func: u8) -> Option<(u64, u64)> {
    let (base_phys, size) = {
        let _g = PCI_LOCK.lock();
        unsafe {
            let bar0 = read_u32_unlocked(bus, dev, func, 0x10);
            // Bit 0 == 1 表示 I/O BAR，严格拒绝并显式关闭 MEM_SPACE + BUS_MASTER
            if (bar0 & 0x1) != 0 {
                disable_mem_and_bus_master_unlocked(bus, dev, func);
                return None;
            }
            // Bits 2:1 为 MMIO 类型：仅允许 0x0 (32-bit) 或 0x2 (64-bit)，拒绝保留类型 0x1 / 0x3
            let bar_type = (bar0 >> 1) & 0x3;
            let is_64bit = match bar_type {
                0x0 => false,
                0x2 => true,
                _ => {
                    disable_mem_and_bus_master_unlocked(bus, dev, func);
                    return None;
                }
            };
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
            // 拒绝 0 基址与低 1 MiB 常规内存/BIOS 区间
            if base_phys < 0x10_0000 {
                disable_mem_and_bus_master_unlocked(bus, dev, func);
                return None;
            }

            // 仅通过 16-bit 写 Command 暂关 IO/MEM 解码与 BUS_MASTER（绝不破坏 Status W1C 位）
            let cmd_orig = read_u16_unlocked(bus, dev, func, 0x04);
            let cmd_probe_disabled =
                cmd_orig & !(PCI_CMD_IO_SPACE | PCI_CMD_MEM_SPACE | PCI_CMD_BUS_MASTER);
            write_u16_unlocked(bus, dev, func, 0x04, cmd_probe_disabled);

            write_u32_unlocked(bus, dev, func, 0x10, 0xFFFF_FFFF);
            let mask_lo = read_u32_unlocked(bus, dev, func, 0x10);
            write_u32_unlocked(bus, dev, func, 0x10, bar0);

            let size_opt = if is_64bit {
                write_u32_unlocked(bus, dev, func, 0x14, 0xFFFF_FFFF);
                let mask_hi = read_u32_unlocked(bus, dev, func, 0x14);
                write_u32_unlocked(bus, dev, func, 0x14, bar1);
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

            // 校验未完全通过前绝不恢复 MEM_SPACE 或 BUS_MASTER（仅保留其他 Command 控制位）
            write_u16_unlocked(
                bus,
                dev,
                func,
                0x04,
                cmd_orig & !(PCI_CMD_MEM_SPACE | PCI_CMD_BUS_MASTER),
            );

            let size = size_opt?;
            (base_phys, size)
        }
    };

    // 严格校验 BAR0 大小、对齐、48-bit 物理上限与禁止重叠任意 Limine 物理 RAM/系统保留区间
    // （此时 MEM_SPACE 与 BUS_MASTER 已显式保持关闭状态，任一失败返回 None 均处于安全禁用态）
    if !(E1000_MIN_BAR0_SIZE..=E1000_MAX_BAR0_SIZE).contains(&size) {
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

/// 枚举 PCI Bus 0 及 PCI-to-PCI 桥接二级总线，查找首个通过严格 BAR0 校验的 Intel `e1000` 网卡并启用 Memory Space + Bus Master。
pub fn find_intel_e1000() -> Option<PciDevice> {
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

                // 发现 PCI-to-PCI Bridge (class 0x06, subclass 0x04, header type 0x01) 时入队扫描其 Secondary Bus
                let hdr_type = read_u8(bus, dev, func, 0x0E) & 0x7F;
                let class_code = read_u8(bus, dev, func, 0x0B);
                let subclass = read_u8(bus, dev, func, 0x0A);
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

                if vendor_id != PCI_VENDOR_INTEL || !INTEL_E1000_DEVICE_IDS.contains(&device_id) {
                    continue;
                }

                // 严格先校验 BAR0，校验通过后才启用 MEM_SPACE + BUS_MASTER
                let Some((bar0_phys, bar0_size)) = probe_mmio_bar0(bus, dev, func) else {
                    continue;
                };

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
    }
    None
}
