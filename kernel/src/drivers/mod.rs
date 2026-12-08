//! 设备驱动子系统。
//!
//! - M1：[`ps2`] 标准 i8042 PS/2 键盘驱动（IRQ1 / 向量 33，Scancode Set 1 与中断安全环形缓冲）；
//! - M3a：[`block`] 块设备抽象与 Limine RAMDisk 叠加层、[`ata`] 标准 ATA PIO (`0x1F0`/`0x170`) 硬盘驱动。

pub mod ata;
pub mod block;
pub mod ps2;
