//! 设备驱动子系统。
//!
//! - M1：[`ps2`] 标准 i8042 PS/2 键盘驱动（IRQ1 / 向量 33，Scancode Set 1 与中断安全环形缓冲）；
//! - M3a：[`block`] 块设备抽象与 Limine RAMDisk 叠加层、[`ata`] 标准 ATA PIO (`0x1F0`/`0x170`) 硬盘驱动；
//! - M8a：[`pci`] PCI Configuration Space 枚举、[`e1000`] Intel `82540EM`/`82545EM`/`82574L` 裸机网卡驱动；
//! - M11：[`ahci`] PCI AHCI 1.3 SATA DMA 驱动（MSI 优先 + IOAPIC INTx 回退）；
//! - Stage 2A：[`tty`] 内核交互式规范模式 TTY 行规则（统一 PS/2 + COM1 输入，接通 Ring 3 `fd=0` 与 `EventPoll`）。

pub mod ahci;
pub mod ata;
pub mod block;
pub mod com2;
pub mod e1000;
pub mod pci;
pub mod ps2;
pub mod tty;
