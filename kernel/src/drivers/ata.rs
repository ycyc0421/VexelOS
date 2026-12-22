//! 标准 ATA PIO（Primary `0x1F0` / Secondary `0x170`）硬盘驱动。
//!
//! 关键安全与 VMware 兼容性设计：
//! - 严格执行浮空总线检测（`0xFF` 状态字立即跳过），以及全部轮询步骤的有界超时上限，
//!   确保在 VMware 无 IDE 硬盘或仅挂接 ATAPI CD-ROM 的环境下绝不挂死；
//! - 显式写入 `nIEN = 1` 屏蔽 IRQ14/IRQ15，采用确定性纯 PIO 轮询传输，避免未处理中断风暴；
//! - 识别并安全跳过 ATAPI (`0x14/0xEB`) 与 SATA (`0x3C/0xC3`) 签名设备，仅注册常规 ATA 硬盘；
//! - 支持 LBA28 与 LBA48 扇区读写及 `CACHE FLUSH` (`0xE7` / `0xEA`) 持久化刷盘。

#[cfg(target_arch = "x86_64")]
mod x86_64_impl {
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::arch::{inb, inw, outb, outw};
use crate::drivers::block::{BlockDevice, BlockError, SECTOR_SIZE, validate_sector_io};
use crate::serial_println;
use crate::sync::TaskMutex;

const PRIMARY_IO: u16 = 0x1F0;
const PRIMARY_CTRL: u16 = 0x3F6;
const SECONDARY_IO: u16 = 0x170;
const SECONDARY_CTRL: u16 = 0x376;

// ATA 状态位
const SR_ERR: u8 = 0x01;
const SR_DRQ: u8 = 0x08;
const SR_DF: u8 = 0x20;
const SR_DRDY: u8 = 0x40;
const SR_BSY: u8 = 0x80;

// ATA 命令码
const CMD_IDENTIFY: u8 = 0xEC;
const CMD_READ_PIO: u8 = 0x20;
const CMD_READ_PIO_EXT: u8 = 0x24;
const CMD_WRITE_PIO: u8 = 0x30;
const CMD_WRITE_PIO_EXT: u8 = 0x34;
const CMD_CACHE_FLUSH: u8 = 0xE7;
const CMD_CACHE_FLUSH_EXT: u8 = 0xEA;

/// 常规轮询超时上限（避免无硬件/异常控制器永久自旋）。
const MAX_POLL_ITERS: usize = 2_000_000;
/// `CMD_CACHE_FLUSH` 持久刷盘超时（开中断时按 PIT 100 Hz 墙钟最多等待 15 秒，关中断回退迭代上限）。
const FLUSH_TIMEOUT_TICKS: u64 = 1500;
const MAX_FLUSH_POLL_ITERS: usize = 30_000_000;
/// 单次 PIO 命令最大扇区数。
const MAX_CHUNK_SECTORS: u64 = 64;
/// LBA28 任务寄存器最大可寻址扇区数（合法 LBA 0..=0x0FFF_FFFE）。
const MAX_LBA28_SECTORS: u64 = 0x0FFF_FFFF;
/// LBA48 任务寄存器最大可寻址扇区数（合法 LBA 0..=0xFFFF_FFFF_FFFE）。
const MAX_LBA48_SECTORS: u64 = (1u64 << 48) - 1;

/// 通道级任务互斥锁（Primary / Secondary 各自一把锁，运行于开中断任务态，防止同通道主从盘竞争且不阻塞 PIT/PS2）。
static CHANNEL_LOCKS: [TaskMutex<()>; 2] = [TaskMutex::new(()), TaskMutex::new(())];

/// 标准 ATA PIO 块设备句柄。
pub struct AtaPioDevice {
    name: String,
    model: String,
    channel: usize,
    io_base: u16,
    ctrl_base: u16,
    is_slave: bool,
    lba48: bool,
    sectors: u64,
}

impl AtaPioDevice {
    /// 返回设备型号字符串。
    #[allow(dead_code)]
    pub fn model(&self) -> &str {
        &self.model
    }
}

#[inline]
unsafe fn delay_400ns(ctrl_base: u16) {
    unsafe {
        let _ = inb(ctrl_base);
        let _ = inb(ctrl_base);
        let _ = inb(ctrl_base);
        let _ = inb(ctrl_base);
    }
}

/// 等待 BSY 清零；返回最终状态字节或超时错误。
unsafe fn wait_not_busy(io_base: u16) -> Result<u8, BlockError> {
    for _ in 0..MAX_POLL_ITERS {
        let st = unsafe { inb(io_base + 7) };
        if st == 0xFF {
            return Err(BlockError::IoError);
        }
        if (st & SR_BSY) == 0 {
            return Ok(st);
        }
        core::hint::spin_loop();
    }
    Err(BlockError::Timeout)
}

/// 等待 `CMD_CACHE_FLUSH` 完成（BSY 清零）：对标 ATA 规范为刷盘提供更宽裕的墙钟超时，防止宿主 `fdatasync()` 瞬时抖动误判超时。
unsafe fn wait_not_busy_flush(io_base: u16) -> Result<u8, BlockError> {
    let start_ticks = crate::arch::pit::ticks();
    let if_enabled = crate::arch::are_interrupts_enabled();
    let mut iters = 0usize;
    loop {
        let st = unsafe { inb(io_base + 7) };
        if st == 0xFF {
            return Err(BlockError::IoError);
        }
        if (st & SR_BSY) == 0 {
            return Ok(st);
        }
        iters = iters.saturating_add(1);
        if if_enabled {
            if (iters & 0x3FF) == 0 {
                let elapsed = crate::arch::pit::ticks().wrapping_sub(start_ticks);
                if elapsed >= FLUSH_TIMEOUT_TICKS {
                    return Err(BlockError::Timeout);
                }
            }
            if iters >= MAX_FLUSH_POLL_ITERS {
                return Err(BlockError::Timeout);
            }
        } else if iters >= MAX_FLUSH_POLL_ITERS {
            return Err(BlockError::Timeout);
        }
        core::hint::spin_loop();
    }
}

/// 等待 BSY==0 且 DRDY==1；仅在 BSY 清零后检查状态，超时返回 `Timeout`。
unsafe fn wait_drdy(io_base: u16) -> Result<u8, BlockError> {
    for _ in 0..MAX_POLL_ITERS {
        let st = unsafe { inb(io_base + 7) };
        if st == 0xFF {
            return Err(BlockError::IoError);
        }
        if (st & SR_BSY) != 0 {
            core::hint::spin_loop();
            continue;
        }
        if (st & SR_DRDY) != 0 {
            return Ok(st);
        }
        core::hint::spin_loop();
    }
    Err(BlockError::Timeout)
}

/// 等待 BSY==0 且 DRQ==1；严格先确认 BSY==0 后才检查 ERR/DF（ATA 规范要求 BSY 置位期间其余位未定义）。
unsafe fn wait_drq(io_base: u16) -> Result<(), BlockError> {
    for _ in 0..MAX_POLL_ITERS {
        let st = unsafe { inb(io_base + 7) };
        if st == 0xFF {
            return Err(BlockError::IoError);
        }
        if (st & SR_BSY) != 0 {
            core::hint::spin_loop();
            continue;
        }
        if (st & (SR_ERR | SR_DF)) != 0 {
            return Err(BlockError::IoError);
        }
        if (st & SR_DRQ) != 0 {
            return Ok(());
        }
        core::hint::spin_loop();
    }
    Err(BlockError::Timeout)
}

/// 探测单个 ATA PIO 槽位。
fn probe_slot(
    channel: usize,
    io_base: u16,
    ctrl_base: u16,
    is_slave: bool,
    slot_idx: usize,
) -> Option<AtaPioDevice> {
    let _guard = CHANNEL_LOCKS[channel].lock();

    unsafe {
        let res = (|| -> Option<AtaPioDevice> {
            // 1. 先选定目标主/从盘并延迟 400ns（杜绝通道仅有 Slave 时因未选盘先读到浮空 0xFF 而漏检）
            outb(io_base + 6, if is_slave { 0xB0 } else { 0xA0 });
            delay_400ns(ctrl_base);

            // 2. 禁用该通道 IRQ（nIEN = bit 1），避免 PIO 产生未处理 IRQ14/15
            outb(ctrl_base, 0x02);

            // 3. 浮空总线快速检测
            let initial_status = inb(io_base + 7);
            if initial_status == 0xFF {
                return None;
            }

            // 4. 清零扇区计数与 LBA 寄存器并发送 IDENTIFY (0xEC)
            outb(io_base + 2, 0);
            outb(io_base + 3, 0);
            outb(io_base + 4, 0);
            outb(io_base + 5, 0);
            outb(io_base + 7, CMD_IDENTIFY);
            delay_400ns(ctrl_base);

            let st0 = inb(io_base + 7);
            if st0 == 0x00 || st0 == 0xFF {
                return None;
            }

            // 5. 等待 BSY 清零（带严格超时）
            let st = wait_not_busy(io_base).ok()?;

            // 6. 检查非 ATA 签名（如 ATAPI CD-ROM 0x14/0xEB 或 SATA 0x3C/0xC3）
            let lba_mid = inb(io_base + 4);
            let lba_hi = inb(io_base + 5);
            if lba_mid != 0 || lba_hi != 0 {
                return None;
            }

            // 7. 若已有 ERR/DF 则跳过
            if (st & (SR_ERR | SR_DF)) != 0 {
                return None;
            }

            // 8. 等待 DRQ 就绪并读取 256 个 16-bit IDENTIFY 字
            wait_drq(io_base).ok()?;
            let mut ident = [0u16; 256];
            for word in &mut ident {
                *word = inw(io_base);
            }

            // 9. 校验 IDENTIFY 能力字与 512 字节逻辑扇区大小
            // Word 0 bit 15 == 0 表示非 ATAPI 常规 ATA 设备
            if (ident[0] & 0x8000) != 0 {
                return None;
            }
            // Word 49 bit 9 == 1 表示支持 LBA 寻址（拒绝仅支持 CHS 的老旧设备）
            if (ident[49] & (1 << 9)) == 0 {
                return None;
            }
            // Word 106 校验逻辑扇区大小必须为 512 字节（256 words）
            if (ident[106] & 0xC000) == 0x4000 && (ident[106] & (1 << 12)) != 0 {
                let logical_words = (ident[117] as u32) | ((ident[118] as u32) << 16);
                if logical_words != (SECTOR_SIZE / 2) as u32 {
                    serial_println!(
                        "[VexelOS] ATA PIO skipping slot {}: unsupported logical sector size ({} words)",
                        slot_idx,
                        logical_words
                    );
                    return None;
                }
            }

            // 解析型号字符串（words 27..47，每字高字节在前）
            let mut model_bytes = [0u8; 40];
            for i in 0..20 {
                let w = ident[27 + i];
                model_bytes[i * 2] = (w >> 8) as u8;
                model_bytes[i * 2 + 1] = (w & 0xFF) as u8;
            }
            let model_str = core::str::from_utf8(&model_bytes)
                .unwrap_or("ATA-DISK")
                .trim();
            let model = String::from(if model_str.is_empty() {
                "ATA-DISK"
            } else {
                model_str
            });

            let lba28_sectors = ((ident[60] as u64) | ((ident[61] as u64) << 16)).min(MAX_LBA28_SECTORS);
            let word83_valid = (ident[83] & 0xC000) == 0x4000;
            let supports_lba48 = word83_valid && (ident[83] & (1 << 10)) != 0;
            let lba48_sectors = ((ident[100] as u64)
                | ((ident[101] as u64) << 16)
                | ((ident[102] as u64) << 32)
                | ((ident[103] as u64) << 48))
                .min(MAX_LBA48_SECTORS);

            let (lba48, sectors) = if supports_lba48 && lba48_sectors > 0 {
                (true, lba48_sectors)
            } else if lba28_sectors > 0 {
                (false, lba28_sectors)
            } else {
                return None;
            };

            let name = format!("ata{}", slot_idx);
            serial_println!(
                "[VexelOS] ATA PIO detected: {} (io={:#x}, {}, model='{}', sectors={}, {} MiB, lba48={})",
                name,
                io_base,
                if is_slave { "slave" } else { "master" },
                model,
                sectors,
                (sectors * SECTOR_SIZE as u64) / (1024 * 1024),
                lba48
            );

            Some(AtaPioDevice {
                name,
                model,
                channel,
                io_base,
                ctrl_base,
                is_slave,
                lba48,
                sectors,
            })
        })();
        if res.is_none() && is_slave {
            // 从盘探测失败时显式切回 Master 选择，避免通道残留缺席 Slave 浮空状态 (0xFF)
            outb(io_base + 6, 0xA0);
            delay_400ns(ctrl_base);
        }
        res
    }
}

/// 探测全部 4 个标准 ATA PIO 槽位（Primary/Secondary × Master/Slave）。
pub fn probe_all() -> Vec<AtaPioDevice> {
    let slots = [
        (0usize, PRIMARY_IO, PRIMARY_CTRL, false, 0usize),
        (0usize, PRIMARY_IO, PRIMARY_CTRL, true, 1usize),
        (1usize, SECONDARY_IO, SECONDARY_CTRL, false, 2usize),
        (1usize, SECONDARY_IO, SECONDARY_CTRL, true, 3usize),
    ];
    let mut found = Vec::new();
    for (ch, io, ctrl, slave, idx) in slots {
        if let Some(dev) = probe_slot(ch, io, ctrl, slave, idx) {
            found.push(dev);
        }
    }
    found
}

impl AtaPioDevice {
    unsafe fn select_and_issue(
        &self,
        lba: u64,
        count: u16,
        use_lba48: bool,
        cmd: u8,
    ) -> Result<(), BlockError> {
        if count == 0 {
            return Err(BlockError::InvalidBuffer);
        }
        let end_lba = lba.checked_add(count as u64).ok_or(BlockError::OutOfRange)?;
        if use_lba48 {
            if !self.lba48 || end_lba > MAX_LBA48_SECTORS {
                return Err(BlockError::OutOfRange);
            }
        } else if end_lba > MAX_LBA28_SECTORS || count > 255 {
            return Err(BlockError::OutOfRange);
        }

        unsafe {
            // 先选定目标盘并延迟 400ns，再写 nIEN=1 并等待非忙/DRDY（防缺席从盘浮空总线 0xFF 锁死主盘）
            if use_lba48 {
                let drive_sel = if self.is_slave { 0x50 } else { 0x40 };
                outb(self.io_base + 6, drive_sel);
                delay_400ns(self.ctrl_base);
                outb(self.ctrl_base, 0x02); // nIEN=1
                let _ = wait_not_busy(self.io_base)?;
                let _ = wait_drdy(self.io_base)?;

                // 高字节（先写）
                outb(self.io_base + 2, ((count >> 8) & 0xFF) as u8);
                outb(self.io_base + 3, ((lba >> 24) & 0xFF) as u8);
                outb(self.io_base + 4, ((lba >> 32) & 0xFF) as u8);
                outb(self.io_base + 5, ((lba >> 40) & 0xFF) as u8);
                // 低字节（后写）
                outb(self.io_base + 2, (count & 0xFF) as u8);
                outb(self.io_base + 3, (lba & 0xFF) as u8);
                outb(self.io_base + 4, ((lba >> 8) & 0xFF) as u8);
                outb(self.io_base + 5, ((lba >> 16) & 0xFF) as u8);
                outb(self.io_base + 7, cmd);
            } else {
                let drive_sel =
                    (if self.is_slave { 0xF0 } else { 0xE0 }) | (((lba >> 24) & 0x0F) as u8);
                outb(self.io_base + 6, drive_sel);
                delay_400ns(self.ctrl_base);
                outb(self.ctrl_base, 0x02); // nIEN=1
                let _ = wait_not_busy(self.io_base)?;
                // 严格等待 DRDY 就绪，超时立即失败绝不盲发命令
                let _ = wait_drdy(self.io_base)?;

                outb(self.io_base + 2, (count & 0xFF) as u8);
                outb(self.io_base + 3, (lba & 0xFF) as u8);
                outb(self.io_base + 4, ((lba >> 8) & 0xFF) as u8);
                outb(self.io_base + 5, ((lba >> 16) & 0xFF) as u8);
                outb(self.io_base + 7, cmd);
            }
            delay_400ns(self.ctrl_base);
            Ok(())
        }
    }
}

impl BlockDevice for AtaPioDevice {
    fn name(&self) -> &str {
        &self.name
    }

    fn sector_count(&self) -> u64 {
        self.sectors
    }

    fn read_only(&self) -> bool {
        false
    }

    fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), BlockError> {
        let total = validate_sector_io(self.sectors, lba, buf.len())?;
        let _guard = CHANNEL_LOCKS[self.channel].lock();

        let mut done = 0u64;
        while done < total {
            let chunk = (total - done).min(MAX_CHUNK_SECTORS);
            let cur_lba = lba + done;
            let use_lba48 = self.lba48 && (cur_lba + chunk > MAX_LBA28_SECTORS);
            let cmd = if use_lba48 {
                CMD_READ_PIO_EXT
            } else {
                CMD_READ_PIO
            };

            unsafe {
                self.select_and_issue(cur_lba, chunk as u16, use_lba48, cmd)?;
                for s in 0..chunk {
                    wait_drq(self.io_base)?;
                    let base = ((done + s) as usize) * SECTOR_SIZE;
                    for w in 0..(SECTOR_SIZE / 2) {
                        let word = inw(self.io_base);
                        let bytes = word.to_le_bytes();
                        buf[base + w * 2] = bytes[0];
                        buf[base + w * 2 + 1] = bytes[1];
                    }
                    delay_400ns(self.ctrl_base);
                }
                let st = wait_not_busy(self.io_base)?;
                if (st & (SR_ERR | SR_DF)) != 0 {
                    return Err(BlockError::IoError);
                }
            }
            done += chunk;
        }
        Ok(())
    }

    fn write_sectors(&self, lba: u64, buf: &[u8]) -> Result<(), BlockError> {
        let total = validate_sector_io(self.sectors, lba, buf.len())?;
        let _guard = CHANNEL_LOCKS[self.channel].lock();

        let mut done = 0u64;
        while done < total {
            let chunk = (total - done).min(MAX_CHUNK_SECTORS);
            let cur_lba = lba + done;
            let use_lba48 = self.lba48 && (cur_lba + chunk > MAX_LBA28_SECTORS);
            let cmd = if use_lba48 {
                CMD_WRITE_PIO_EXT
            } else {
                CMD_WRITE_PIO
            };

            unsafe {
                self.select_and_issue(cur_lba, chunk as u16, use_lba48, cmd)?;
                for s in 0..chunk {
                    wait_drq(self.io_base)?;
                    let base = ((done + s) as usize) * SECTOR_SIZE;
                    for w in 0..(SECTOR_SIZE / 2) {
                        let word = u16::from_le_bytes([buf[base + w * 2], buf[base + w * 2 + 1]]);
                        outw(self.io_base, word);
                    }
                    delay_400ns(self.ctrl_base);
                }
                let st = wait_not_busy(self.io_base)?;
                if (st & (SR_ERR | SR_DF)) != 0 {
                    return Err(BlockError::IoError);
                }
            }
            done += chunk;
        }
        Ok(())
    }

    fn flush(&self) -> Result<(), BlockError> {
        let _guard = CHANNEL_LOCKS[self.channel].lock();
        unsafe {
            let drive_sel = if self.is_slave { 0xB0 } else { 0xA0 };
            outb(self.io_base + 6, drive_sel);
            delay_400ns(self.ctrl_base);
            outb(self.ctrl_base, 0x02);
            let _ = wait_not_busy(self.io_base)?;
            let _ = wait_drdy(self.io_base)?;
            outb(
                self.io_base + 7,
                if self.lba48 {
                    CMD_CACHE_FLUSH_EXT
                } else {
                    CMD_CACHE_FLUSH
                },
            );
            delay_400ns(self.ctrl_base);
            let st = wait_not_busy_flush(self.io_base)?;
            if (st & (SR_ERR | SR_DF)) != 0 {
                return Err(BlockError::IoError);
            }
        }
        Ok(())
    }
}
}

#[cfg(target_arch = "x86_64")]
pub use x86_64_impl::probe_all;

#[cfg(not(target_arch = "x86_64"))]
mod stub {
    use alloc::vec::Vec;
    use crate::drivers::block::{BlockDevice, BlockError};

    /// 非 x86_64 架构下的 ATA PIO 最小空桩（PCIe AHCI DMA 为主存储路径）。
    pub struct AtaPioDevice;

    impl BlockDevice for AtaPioDevice {
        fn name(&self) -> &str { "ata-none" }
        fn sector_count(&self) -> u64 { 0 }
        fn read_only(&self) -> bool { true }
        fn read_sectors(&self, _lba: u64, _buf: &mut [u8]) -> Result<(), BlockError> {
            Err(BlockError::IoError)
        }
        fn write_sectors(&self, _lba: u64, _buf: &[u8]) -> Result<(), BlockError> {
            Err(BlockError::IoError)
        }
        fn flush(&self) -> Result<(), BlockError> { Ok(()) }
    }

    pub fn probe_all() -> Vec<AtaPioDevice> {
        Vec::new()
    }
}

#[cfg(not(target_arch = "x86_64"))]
pub use stub::probe_all;
