//! 裸机 PCI AHCI 1.3 SATA DMA 块设备驱动（支持 PCI MSI 优先 + IOAPIC Level-Triggered INTx 回退）。
//!
//! 架构与安全设计要点：
//! - 通过 [`pci::find_ahci_controller`] 发现标准 AHCI 1.0+ 控制器（Class `0x01`, Subclass `0x06`, ProgIF `0x01`），
//!   严格校验 `BAR5 (ABAR @ 0x24)` 后以强非缓存 `UC | WT | NX` 映射到永久钉扎的 `PML4[480]` 窗口 [`AHCI_MMIO_VA`]；
//! - 仅探测 `PxSSTS (DET==3 && IPM==1)` 且 `PxSIG == 0x0000_0101 (SATA_SIG_ATA)` 的常规 SATA 硬盘，
//!   严格跳过 `0xEB14_0101` ATAPI CD-ROM（绝不干扰 Limine 启动 ISO 光驱），无 SATA 硬盘时零页分配、零中断接管并干净卸载；
//! - 每个活跃端口至多分配 10 页 Buddy 物理连续 DMA 缓冲（1 页 `CLB+FB` + 1 页 `CTBA` + Order-3 `32 KiB` DMA 弹跳缓冲），
//!   兼容 256–512 MiB 紧凑内存（VMware/QEMU）；
//! - 完整实现 48-bit LBA `READ DMA EXT (0x25)`、`WRITE DMA EXT (0x35)`、`FLUSH CACHE EXT (0xEA)` 及 `IDENTIFY (0xEC)`，
//!   在调度器激活且开中断时通过硬件中断向量 `0x44` + Dekker `SeqCst` 等待槽位实现真正中断驱动完成唤醒，
//!   启动早期或无中断模式下自动使用有界轮询回退。

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering, fence};

use crate::arch::{self, idt, pit};
use crate::drivers::block::{BlockDevice, BlockError, SECTOR_SIZE, validate_sector_io};
use crate::drivers::pci::{self, PciDevice, PciIrqMode};
use crate::mm::addr::{AHCI_MMIO_SIZE, AHCI_MMIO_VA, PAGE_SIZE_4K, PhysAddr, VirtAddr};
use crate::mm::buddy;
use crate::mm::vma::{self, VmaArea, VmaFlags, VmaKind};
use crate::mm::vmm::{self, PageFlags};
use crate::sched;
use crate::serial_println;
use crate::sync::{TaskMutex, spinlock};

/// 最大支持的活跃 SATA 磁盘数（控制 512 MiB VMware 下 DMA 页预算 <= 40 页 = 160 KiB）。
pub const MAX_AHCI_PORTS: usize = 4;
/// AHCI 1.3 规范定义的最大硬件端口数。
const MAX_AHCI_HW_PORTS: usize = 32;

/// 每端口物理连续 DMA 弹跳缓冲：Order 3 = 8 页 = 32 KiB = 64 扇区。
const DMA_BOUNCE_ORDER: usize = 3;
const DMA_BOUNCE_BYTES: usize = 8 * (PAGE_SIZE_4K as usize);
const MAX_DMA_SECTORS: u64 = (DMA_BOUNCE_BYTES / SECTOR_SIZE) as u64;

/// `CLB` 与 `FB` 共享同一 4 KiB 物理页：`CLB` 位于 `+0x000` (1024B 对齐)，`FB` 位于 `+0x800` (256B 对齐)。
const FB_OFFSET_IN_PAGE: u64 = 0x800;

// AHCI 1.3 HBA 全局寄存器偏移
const HBA_REG_CAP: usize = 0x00;
const HBA_REG_GHC: usize = 0x04;
const HBA_REG_IS: usize = 0x08;
const HBA_REG_PI: usize = 0x0C;
const HBA_REG_VS: usize = 0x10;
const HBA_REG_CAP2: usize = 0x24;
const HBA_REG_BOHC: usize = 0x28;

// HBA CAP / GHC / BOHC 位
const HBA_CAP_S64A: u32 = 1 << 31;
const HBA_GHC_IE: u32 = 1 << 1;
const HBA_GHC_AE: u32 = 1 << 31;
const HBA_CAP2_BOH: u32 = 1 << 0;
const HBA_BOHC_BOS: u32 = 1 << 0;
const HBA_BOHC_OOS: u32 = 1 << 1;

// AHCI 端口寄存器基址、步长与内部偏移
const PORT_REG_BASE: usize = 0x100;
const PORT_REG_STRIDE: usize = 0x80;
const PORT_REG_CLB: usize = 0x00;
const PORT_REG_CLBU: usize = 0x04;
const PORT_REG_FB: usize = 0x08;
const PORT_REG_FBU: usize = 0x0C;
const PORT_REG_IS: usize = 0x10;
const PORT_REG_IE: usize = 0x14;
const PORT_REG_CMD: usize = 0x18;
const PORT_REG_TFD: usize = 0x20;
const PORT_REG_SIG: usize = 0x24;
const PORT_REG_SSTS: usize = 0x28;
const PORT_REG_SCTL: usize = 0x2C;
const PORT_REG_SERR: usize = 0x30;
const PORT_REG_CI: usize = 0x38;

// PxCMD 位
const PORT_CMD_ST: u32 = 1 << 0;
const PORT_CMD_FRE: u32 = 1 << 4;
const PORT_CMD_FR: u32 = 1 << 14;
const PORT_CMD_CR: u32 = 1 << 15;

// PxIS / PxIE 位
const PORT_IS_DHRS: u32 = 1 << 0; // Device to Host Register FIS
const PORT_IS_PSS: u32 = 1 << 1; // PIO Setup FIS
const PORT_IS_DSS: u32 = 1 << 2; // DMA Setup FIS
const PORT_IS_SDBS: u32 = 1 << 3; // Set Device Bits
const PORT_IS_IFS: u32 = 1 << 27; // Interface Fatal Error
const PORT_IS_HBDS: u32 = 1 << 28; // Host Bus Data Error
const PORT_IS_HBFS: u32 = 1 << 29; // Host Bus Fatal Error
const PORT_IS_TFES: u32 = 1 << 30; // Task File Error Status
const PORT_IS_FATAL: u32 = PORT_IS_TFES | PORT_IS_HBFS | PORT_IS_HBDS | PORT_IS_IFS;
const PORT_IE_ENABLE_MASK: u32 =
    PORT_IS_DHRS | PORT_IS_PSS | PORT_IS_DSS | PORT_IS_SDBS | PORT_IS_FATAL;

// PxTFD 状态位
const TFD_STS_ERR: u32 = 1 << 0;
const TFD_STS_DRQ: u32 = 1 << 3;
const TFD_STS_DF: u32 = 1 << 5;
const TFD_STS_BSY: u32 = 1 << 7;

// SATA 端口签名与链路状态 / 控制位
const SATA_SIG_ATA: u32 = 0x0000_0101;
const SSTS_DET_MASK: u32 = 0x0F;
const SSTS_DET_PRESENT: u32 = 0x3;
const SSTS_IPM_ACTIVE: u32 = 0x1;
const SCTL_DET_MASK: u32 = 0x0F;
const SCTL_DET_COMRESET: u32 = 0x1;

// FIS 类型与 ATA 命令码
const FIS_TYPE_REG_H2D: u8 = 0x27;
const ATA_CMD_IDENTIFY: u8 = 0xEC;
const ATA_CMD_READ_DMA: u8 = 0xC8;
const ATA_CMD_READ_DMA_EXT: u8 = 0x25;
const ATA_CMD_WRITE_DMA: u8 = 0xCA;
const ATA_CMD_WRITE_DMA_EXT: u8 = 0x35;
const ATA_CMD_FLUSH_CACHE: u8 = 0xE7;
const ATA_CMD_FLUSH_CACHE_EXT: u8 = 0xEA;

const MAX_LBA28_SECTORS: u64 = 0x0FFF_FFFF;
const MAX_LBA48_SECTORS: u64 = (1u64 << 48) - 1;

/// 有界等待常量（防止异常硬件永久挂死，同时严格满足 AHCI 1.3.1 时序下限）。
const PORT_STOP_MAX_ITERS: u32 = 500_000;
const PORT_ENGINE_STOP_MS: u64 = 500; // AHCI 1.3.1 §10.1.2 PxCMD.CR / FR 停机等待预算 (>= 500 ms)
const PORT_COMRESET_PULSE_MS: u64 = 2; // AHCI 1.3.1 §10.4.2 PxSCTL.DET=1 COMRESET 脉冲宽度 (>= 1 ms)
const PORT_COMRESET_WAIT_MS: u64 = 500; // COMRESET 后链路恢复与 TFD 就绪等待预算
const PORT_WAIT_FALLBACK_TSC_PER_MS: u64 = 5_000_000; // PIT 未标定时按 5.0 GHz 保守兜底，绝不提前超时
const PORT_WAIT_MAX_FALLBACK_ITERS: u64 = 500_000_000; // TSC 停滞时的绝对迭代安全上界
const CMD_TIMEOUT_TICKS: u64 = 1500; // 15 秒墙钟上限（与 ATA FLUSH 一致）
const CMD_POLL_MAX_ITERS: u64 = 40_000_000;

/// 中断投递模式编码（供无锁原子遥测使用）。
const IRQ_MODE_POLL: u8 = 0;
const IRQ_MODE_MSI: u8 = 1;
const IRQ_MODE_IOAPIC_INTX: u8 = 2;

/// AHCI Command Header（32 字节，位于 Command List Slot 0）。
#[repr(C)]
#[derive(Clone, Copy)]
struct HbaCmdHeader {
    flags: u16,
    prdtl: u16,
    prdbc: u32,
    ctba: u32,
    ctbau: u32,
    rsv: [u32; 4],
}

/// AHCI PRDT 表项（16 字节）。
#[repr(C)]
#[derive(Clone, Copy)]
struct HbaPrdtEntry {
    dba: u32,
    dbau: u32,
    rsv0: u32,
    dbc_i: u32,
}

/// AHCI Command Table（128 字节头部 + PRDT 表，128 字节对齐）。
#[repr(C, align(128))]
struct HbaCmdTable {
    cfis: [u8; 64],
    acmd: [u8; 16],
    rsv: [u8; 48],
    prdt: [HbaPrdtEntry; 8],
}

/// Register FIS - Host to Device（20 字节 = 5 DWORDs）。
#[repr(C)]
#[derive(Clone, Copy)]
struct FisRegH2D {
    fis_type: u8,
    pmport_c: u8,
    command: u8,
    featurel: u8,
    lba0: u8,
    lba1: u8,
    lba2: u8,
    device: u8,
    lba3: u8,
    lba4: u8,
    lba5: u8,
    featureh: u8,
    countl: u8,
    counth: u8,
    icc: u8,
    control: u8,
    rsv1: [u8; 4],
}

const _: () = {
    assert!(core::mem::size_of::<HbaCmdHeader>() == 32);
    assert!(core::mem::size_of::<HbaPrdtEntry>() == 16);
    assert!(core::mem::size_of::<FisRegH2D>() == 20);
};

// 全局无锁遥测与中断唤醒状态（供 IDT 0x44 ISR 零锁访问）
static AHCI_MMIO_BASE: AtomicUsize = AtomicUsize::new(0);
static AHCI_PRESENT: AtomicBool = AtomicBool::new(false);
static AHCI_DISK_COUNT: AtomicUsize = AtomicUsize::new(0);
static AHCI_IRQ_MODE: AtomicU8 = AtomicU8::new(IRQ_MODE_POLL);
static AHCI_IRQ_GSI: AtomicU32 = AtomicU32::new(0);
static AHCI_HBA_VS: AtomicU32 = AtomicU32::new(0);
static AHCI_PCI_VENDOR_DEV: AtomicU32 = AtomicU32::new(0);
static AHCI_IRQ_COUNT: AtomicU64 = AtomicU64::new(0);
static AHCI_DMA_READS: AtomicU64 = AtomicU64::new(0);
static AHCI_DMA_WRITES: AtomicU64 = AtomicU64::new(0);
static AHCI_DMA_SECTORS: AtomicU64 = AtomicU64::new(0);

static PORT_IRQ_SEQ: [AtomicU64; MAX_AHCI_HW_PORTS] =
    [const { AtomicU64::new(0) }; MAX_AHCI_HW_PORTS];
static PORT_IRQ_FATAL: [AtomicU32; MAX_AHCI_HW_PORTS] =
    [const { AtomicU32::new(0) }; MAX_AHCI_HW_PORTS];
static PORT_WAITERS: [AtomicU32; MAX_AHCI_HW_PORTS] =
    [const { AtomicU32::new(sched::IO_WAITER_NONE) }; MAX_AHCI_HW_PORTS];

#[inline]
unsafe fn mmio_read(base: usize, reg: usize) -> u32 {
    unsafe { read_volatile((base + reg) as *const u32) }
}

#[inline]
unsafe fn mmio_write(base: usize, reg: usize, val: u32) {
    unsafe {
        write_volatile((base + reg) as *mut u32, val);
    }
}

#[inline]
const fn port_mmio_base(hba_base: usize, port: usize) -> usize {
    hba_base + PORT_REG_BASE + port * PORT_REG_STRIDE
}

/// 返回是否探测到活跃 PCI AHCI SATA 磁盘。
#[inline]
pub fn is_present() -> bool {
    AHCI_PRESENT.load(Ordering::Acquire)
}

/// 返回已成功注册的 AHCI SATA 磁盘数。
#[inline]
pub fn disk_count() -> usize {
    AHCI_DISK_COUNT.load(Ordering::Acquire)
}

/// 返回累计处理的 AHCI 硬件中断次数。
#[inline]
pub fn irq_count() -> u64 {
    AHCI_IRQ_COUNT.load(Ordering::Acquire)
}

/// 返回 AHCI 中断投递模式标签（`"MSI"` / `"IOAPIC-INTx"` / `"Poll"`）。
#[inline]
pub fn irq_mode_label() -> &'static str {
    match AHCI_IRQ_MODE.load(Ordering::Acquire) {
        IRQ_MODE_MSI => "MSI",
        IRQ_MODE_IOAPIC_INTX => "IOAPIC-INTx",
        _ => "Poll",
    }
}

/// 返回 AHCI 是否已启用硬件中断（MSI 或 IOAPIC INTx）。
#[inline]
pub fn irq_enabled() -> bool {
    AHCI_IRQ_MODE.load(Ordering::Acquire) != IRQ_MODE_POLL
}

/// 返回 AHCI 累计 DMA 读请求次数。
#[inline]
pub fn dma_reads() -> u64 {
    AHCI_DMA_READS.load(Ordering::Relaxed)
}

/// 返回 AHCI 累计 DMA 写请求次数。
#[inline]
pub fn dma_writes() -> u64 {
    AHCI_DMA_WRITES.load(Ordering::Relaxed)
}

/// 返回 AHCI 累计 DMA 传输扇区总数。
#[inline]
pub fn dma_sectors() -> u64 {
    AHCI_DMA_SECTORS.load(Ordering::Relaxed)
}

/// AHCI 控制器诊断快照（供 Shell `irq` / `disk` / `mount` 使用）。
#[derive(Clone, Copy, Debug)]
#[allow(dead_code)]
pub struct AhciStats {
    pub present: bool,
    pub disks: usize,
    pub vendor_id: u16,
    pub device_id: u16,
    pub version: u32,
    pub irq_mode: &'static str,
    pub irq_gsi: u32,
    pub irq_count: u64,
    pub dma_reads: u64,
    pub dma_writes: u64,
    pub dma_sectors: u64,
}

#[allow(dead_code)]
pub fn stats() -> AhciStats {
    let vd = AHCI_PCI_VENDOR_DEV.load(Ordering::Acquire);
    AhciStats {
        present: is_present(),
        disks: disk_count(),
        vendor_id: (vd & 0xFFFF) as u16,
        device_id: (vd >> 16) as u16,
        version: AHCI_HBA_VS.load(Ordering::Acquire),
        irq_mode: irq_mode_label(),
        irq_gsi: AHCI_IRQ_GSI.load(Ordering::Acquire),
        irq_count: irq_count(),
        dma_reads: dma_reads(),
        dma_writes: dma_writes(),
        dma_sectors: dma_sectors(),
    }
}

/// IDT 向量 `0x44` (`VEC_IRQ_AHCI`) 硬件中断上半部（严格零锁、先清 `PxIS` 再清 `HBA.IS`，必须在 `apic::eoi()` 前调用）。
///
/// 返回本次确认中断的端口位图（供 `apic::eoi()` 之后调用 [`wake_waiters`] 唤醒阻塞任务）。
pub fn on_irq() -> u32 {
    let base = AHCI_MMIO_BASE.load(Ordering::Acquire);
    if base == 0 {
        return 0;
    }
    let hba_is = unsafe { mmio_read(base, HBA_REG_IS) };
    if hba_is == 0 {
        return 0;
    }

    let mut serviced = 0u32;
    let mut pending = hba_is;
    while pending != 0 {
        let port = pending.trailing_zeros() as usize;
        pending &= !(1u32 << port);
        if port < MAX_AHCI_HW_PORTS {
            let pbase = port_mmio_base(base, port);
            let px_is = unsafe { mmio_read(pbase, PORT_REG_IS) };
            if (px_is & PORT_IS_FATAL) != 0 {
                // 在 W1C 清除 PxIS 之前原子锁存致命错误位，防止任务侧丢失致命状态
                PORT_IRQ_FATAL[port].fetch_or(px_is & PORT_IS_FATAL, Ordering::SeqCst);
            }
            if px_is != 0 {
                // AHCI 1.3 10.7.2.1：必须先写 1 清除 PxIS，再清除 HBA.IS
                unsafe { mmio_write(pbase, PORT_REG_IS, px_is) };
            }
            PORT_IRQ_SEQ[port].fetch_add(1, Ordering::SeqCst);
            serviced |= 1u32 << port;
        }
    }

    unsafe { mmio_write(base, HBA_REG_IS, hba_is) };
    fence(Ordering::SeqCst);
    AHCI_IRQ_COUNT.fetch_add(1, Ordering::Relaxed);
    serviced
}

/// 在 `apic::eoi()` 之后唤醒等待指定 AHCI 端口 DMA 完成的任务。
pub fn wake_waiters(port_mask: u32) {
    let mut mask = port_mask;
    while mask != 0 {
        let port = mask.trailing_zeros() as usize;
        mask &= !(1u32 << port);
        if port < MAX_AHCI_HW_PORTS {
            sched::wake_io_waiter(&PORT_WAITERS[port]);
        }
    }
}

/// 将 AHCI BAR5 (ABAR) 物理 MMIO 空间以强 UC/WT/NX 映射至 [`AHCI_MMIO_VA`]，返回 `(hba_base, effective_len, mapped_pages)`。
fn map_mmio_window(bar_phys: u64, bar_size: u64) -> Result<(usize, usize, u64), &'static str> {
    let aligned_pa = bar_phys & !(PAGE_SIZE_4K - 1);
    let page_offset = (bar_phys - aligned_pa) as usize;
    let map_len = bar_size.min(AHCI_MMIO_SIZE);
    let pages = ((map_len + page_offset as u64 + PAGE_SIZE_4K - 1) / PAGE_SIZE_4K)
        .clamp(1, AHCI_MMIO_SIZE / PAGE_SIZE_4K);
    let flags = PageFlags::PRESENT
        | PageFlags::WRITABLE
        | PageFlags::NO_CACHE
        | PageFlags::WRITE_THROUGH
        | PageFlags::NO_EXECUTE;
    let k_pml4 = vmm::kernel_pml4_phys();

    for i in 0..pages {
        let va = VirtAddr::new(AHCI_MMIO_VA + i * PAGE_SIZE_4K);
        let pa = PhysAddr::new(aligned_pa + i * PAGE_SIZE_4K);
        if vmm::map_4k_in(k_pml4, va, pa, flags).is_err() {
            for j in 0..i {
                let _ = vmm::unmap_4k_in(k_pml4, VirtAddr::new(AHCI_MMIO_VA + j * PAGE_SIZE_4K));
            }
            return Err("failed to map AHCI ABAR MMIO window");
        }
    }
    let _ = vma::insert(VmaArea {
        start: AHCI_MMIO_VA,
        end: AHCI_MMIO_VA + pages * PAGE_SIZE_4K,
        kind: VmaKind::Mmio,
        flags: VmaFlags::READ | VmaFlags::WRITE,
        name: "pci.ahci.abar",
    });
    let effective_len = (((pages * PAGE_SIZE_4K) as usize).saturating_sub(page_offset))
        .min(bar_size as usize);
    Ok(((AHCI_MMIO_VA as usize) + page_offset, effective_len, pages))
}

fn unmap_mmio_window(mapped_pages: u64) {
    let pages = mapped_pages.min(AHCI_MMIO_SIZE / PAGE_SIZE_4K);
    let k_pml4 = vmm::kernel_pml4_phys();
    for i in 0..pages {
        let _ = vmm::unmap_4k_in(k_pml4, VirtAddr::new(AHCI_MMIO_VA + i * PAGE_SIZE_4K));
    }
    let _ = vma::remove(AHCI_MMIO_VA);
}

#[inline]
fn tsc_cycles_for_ms(min_ms: u64) -> u64 {
    let per_ms = if pit::is_calibrated() {
        (pit::tsc_per_tick() / 10).max(100_000)
    } else {
        PORT_WAIT_FALLBACK_TSC_PER_MS
    };
    per_ms.saturating_mul(min_ms)
}

/// 基于 PIT 墙钟滴答 + RDTSC 周期预算 + 充足兜底自旋上限的有界条件等待（保证至少等待 `min_ms` 毫秒后才判定超时）。
fn wait_port_cond<F: FnMut() -> bool>(min_ms: u64, mut cond: F) -> bool {
    if cond() {
        return true;
    }
    let min_ticks = (min_ms + 9) / 10 + 1;
    let min_tsc = tsc_cycles_for_ms(min_ms);
    let start_tick = pit::ticks();
    let mut last_tick = start_tick;
    let mut stall_tsc = 0u64;
    let mut total_tsc = 0u64;
    let mut prev_tsc = arch::cpu::rdtsc_ordered();
    let mut iters = 0u64;

    loop {
        if cond() {
            return true;
        }
        iters = iters.saturating_add(1);
        if (iters & 0xFF) == 0 {
            let now_tsc = arch::cpu::rdtsc_ordered();
            let step = now_tsc.saturating_sub(prev_tsc).min(100_000_000);
            prev_tsc = now_tsc;
            total_tsc = total_tsc.saturating_add(step);

            if arch::are_interrupts_enabled() {
                let cur_tick = pit::ticks();
                if cur_tick != last_tick {
                    last_tick = cur_tick;
                    stall_tsc = 0;
                } else {
                    stall_tsc = stall_tsc.saturating_add(step);
                }
                if cur_tick.saturating_sub(start_tick) >= min_ticks && total_tsc >= min_tsc / 2 {
                    break;
                }
                if stall_tsc >= 5_000_000_000 && total_tsc >= min_tsc {
                    break;
                }
            } else if total_tsc >= min_tsc {
                break;
            }
        }
        if iters >= PORT_WAIT_MAX_FALLBACK_ITERS {
            break;
        }
        core::hint::spin_loop();
    }
    cond()
}

/// 保证至少持续 `min_ms` 毫秒的有界硬件延时（用于 AHCI COMRESET `PxSCTL.DET = 1` 脉冲保持）。
fn delay_at_least_ms(min_ms: u64) {
    let min_tsc = tsc_cycles_for_ms(min_ms.saturating_add(1));
    let min_ticks = (min_ms + 9) / 10 + 1;
    let start_tick = pit::ticks();
    let mut total_tsc = 0u64;
    let mut prev_tsc = arch::cpu::rdtsc_ordered();
    let mut iters = 0u64;

    loop {
        iters = iters.saturating_add(1);
        if (iters & 0x3F) == 0 {
            let now_tsc = arch::cpu::rdtsc_ordered();
            let step = now_tsc.saturating_sub(prev_tsc).min(100_000_000);
            prev_tsc = now_tsc;
            total_tsc = total_tsc.saturating_add(step);
            if total_tsc >= min_tsc {
                break;
            }
            if total_tsc == 0
                && arch::are_interrupts_enabled()
                && pit::ticks().saturating_sub(start_tick) >= min_ticks
            {
                break;
            }
        }
        if iters >= PORT_WAIT_MAX_FALLBACK_ITERS {
            break;
        }
        core::hint::spin_loop();
    }
}

/// 停止指定 AHCI 端口的命令引擎与 FIS 接收（`clear ST -> wait CR==0 (>=500ms) -> clear FRE -> wait FR==0 (>=500ms)`）。
///
/// 遵循 AHCI 1.3.1 §10.1.2：无论 `CR` 是否超时均继续清除 `PORT_CMD_FRE` 并等待 `FR == 0`；
/// 仅在 `(PxCMD & (PORT_CMD_CR | PORT_CMD_FR)) == 0` 时确认停稳，立即关闭 `PORT_REG_IE`、
/// 清零 `PORT_REG_CLB/CLBU/FB/FBU` 并返回 `true`。
unsafe fn stop_port(port_base: usize) -> bool {
    unsafe {
        let mut cmd = mmio_read(port_base, PORT_REG_CMD);
        if (cmd & PORT_CMD_ST) != 0 {
            cmd &= !PORT_CMD_ST;
            mmio_write(port_base, PORT_REG_CMD, cmd);
        }
        let _ = wait_port_cond(PORT_ENGINE_STOP_MS, || {
            (mmio_read(port_base, PORT_REG_CMD) & PORT_CMD_CR) == 0
        });

        cmd = mmio_read(port_base, PORT_REG_CMD);
        if (cmd & (PORT_CMD_FRE | PORT_CMD_ST)) != 0 {
            cmd &= !(PORT_CMD_FRE | PORT_CMD_ST);
            mmio_write(port_base, PORT_REG_CMD, cmd);
        }
        let _ = wait_port_cond(PORT_ENGINE_STOP_MS, || {
            (mmio_read(port_base, PORT_REG_CMD) & PORT_CMD_FR) == 0
        });

        let final_cmd = mmio_read(port_base, PORT_REG_CMD);
        if (final_cmd & (PORT_CMD_CR | PORT_CMD_FR)) == 0 {
            mmio_write(port_base, PORT_REG_IE, 0);
            mmio_write(port_base, PORT_REG_CLB, 0);
            mmio_write(port_base, PORT_REG_CLBU, 0);
            mmio_write(port_base, PORT_REG_FB, 0);
            mmio_write(port_base, PORT_REG_FBU, 0);
            fence(Ordering::SeqCst);
            true
        } else {
            false
        }
    }
}

/// 启动指定 AHCI 端口的 FIS 接收与命令处理引擎（`wait CR==0 -> set FRE -> set ST`）。
unsafe fn start_port(port_base: usize) -> bool {
    unsafe {
        let cr_idle = wait_port_cond(PORT_ENGINE_STOP_MS, || {
            (mmio_read(port_base, PORT_REG_CMD) & PORT_CMD_CR) == 0
        });
        if !cr_idle {
            return false;
        }
        let mut cmd = mmio_read(port_base, PORT_REG_CMD);
        cmd |= PORT_CMD_FRE;
        mmio_write(port_base, PORT_REG_CMD, cmd);
        cmd |= PORT_CMD_ST;
        mmio_write(port_base, PORT_REG_CMD, cmd);
        true
    }
}

/// 单个活跃 AHCI SATA 端口的 DMA 资源句柄（总计 10 页 Buddy 帧：1 CLB+FB + 1 CTBA + 8 Bounce）。
struct AhciPortDma {
    port_idx: usize,
    port_base: usize,
    clb_fb_pa: PhysAddr,
    ctba_pa: PhysAddr,
    dma_buf_pa: PhysAddr,
    cmd_hdr_va: *mut HbaCmdHeader,
    cmd_tbl_va: *mut HbaCmdTable,
    dma_buf_va: *mut u8,
    wedged: bool,
    dma_unstopped: bool,
}

// DMA 指针均指向本端口独占的内核 HHDM / 专用 MMIO 槽，且由 `AhciDisk::lock` 串行化访问。
unsafe impl Send for AhciPortDma {}

impl AhciPortDma {
    /// 遵循 AHCI 1.3.1 §6.2.2 / §10.4.2 的运行期错误/超时端口恢复（含必要 COMRESET）。
    ///
    /// 若 `stop_port` 未能停稳 HBA DMA 引擎，则标记 `dma_unstopped = true` 与 `wedged = true`，
    /// 永久禁止后续任何请求复用 `dma_buf_va` 或再次下发命令。
    fn recover_port(&mut self) -> bool {
        if self.dma_unstopped {
            self.wedged = true;
            return false;
        }

        unsafe {
            let mut stopped = stop_port(self.port_base);
            PORT_IRQ_FATAL[self.port_idx].store(0, Ordering::SeqCst);
            mmio_write(self.port_base, PORT_REG_SERR, 0xFFFF_FFFF);
            mmio_write(self.port_base, PORT_REG_IS, 0xFFFF_FFFF);

            let tfd = mmio_read(self.port_base, PORT_REG_TFD);
            if !stopped || (tfd & (TFD_STS_BSY | TFD_STS_DRQ)) != 0 {
                // 执行 >= 1 ms PxSCTL.DET = 1 -> 0 硬件 COMRESET 复位 SATA 链路与设备在途状态机
                let sctl = mmio_read(self.port_base, PORT_REG_SCTL);
                mmio_write(
                    self.port_base,
                    PORT_REG_SCTL,
                    (sctl & !SCTL_DET_MASK) | SCTL_DET_COMRESET,
                );
                let _ = mmio_read(self.port_base, PORT_REG_SCTL);
                delay_at_least_ms(PORT_COMRESET_PULSE_MS);
                mmio_write(self.port_base, PORT_REG_SCTL, sctl & !SCTL_DET_MASK);
                let _ = mmio_read(self.port_base, PORT_REG_SCTL);

                let link_up = wait_port_cond(PORT_COMRESET_WAIT_MS, || {
                    (mmio_read(self.port_base, PORT_REG_SSTS) & SSTS_DET_MASK) == SSTS_DET_PRESENT
                });
                mmio_write(self.port_base, PORT_REG_SERR, 0xFFFF_FFFF);
                mmio_write(self.port_base, PORT_REG_IS, 0xFFFF_FFFF);

                if !stopped {
                    // 若首次 stop_port 未成功，绝不允许在未确认停稳的情况下继续复用 dma_buf_va；
                    // 仅当 COMRESET 后再次 stop_port 确认 CR==0 && FR==0 时才允许恢复，否则永久锁死隔离。
                    stopped = stop_port(self.port_base);
                    if !stopped {
                        mmio_write(self.port_base, PORT_REG_IE, 0);
                        self.dma_unstopped = true;
                        self.wedged = true;
                        serial_println!(
                            "[VexelOS] AHCI: ERROR port {} failed to stop DMA after COMRESET; marking port wedged",
                            self.port_idx
                        );
                        return false;
                    }
                }

                if !link_up {
                    self.wedged = true;
                    serial_println!(
                        "[VexelOS] AHCI: ERROR port {} link did not recover after COMRESET; marking port wedged",
                        self.port_idx
                    );
                    return false;
                }

                let tfd_idle = wait_port_cond(PORT_COMRESET_WAIT_MS, || {
                    (mmio_read(self.port_base, PORT_REG_TFD) & (TFD_STS_BSY | TFD_STS_DRQ)) == 0
                });
                if !tfd_idle {
                    self.wedged = true;
                    serial_println!(
                        "[VexelOS] AHCI: ERROR port {} TFD remained BSY/DRQ after COMRESET; marking port wedged",
                        self.port_idx
                    );
                    return false;
                }
            }

            // stop_port 已清零 CLB/FB/IE，在确认停稳且 TFD 空闲后重新装载本端口 DMA 基址与中断掩码并重启引擎
            let clb_pa = self.clb_fb_pa.as_u64();
            let fb_pa = clb_pa + FB_OFFSET_IN_PAGE;
            mmio_write(self.port_base, PORT_REG_CLB, clb_pa as u32);
            mmio_write(self.port_base, PORT_REG_CLBU, (clb_pa >> 32) as u32);
            mmio_write(self.port_base, PORT_REG_FB, fb_pa as u32);
            mmio_write(self.port_base, PORT_REG_FBU, (fb_pa >> 32) as u32);
            mmio_write(self.port_base, PORT_REG_SERR, 0xFFFF_FFFF);
            mmio_write(self.port_base, PORT_REG_IS, 0xFFFF_FFFF);
            PORT_IRQ_FATAL[self.port_idx].store(0, Ordering::SeqCst);
            mmio_write(self.port_base, PORT_REG_IE, PORT_IE_ENABLE_MASK);
            fence(Ordering::SeqCst);

            if !start_port(self.port_base)
                || (mmio_read(self.port_base, PORT_REG_CMD) & PORT_CMD_ST) == 0
            {
                if !stop_port(self.port_base) {
                    mmio_write(self.port_base, PORT_REG_IE, 0);
                    self.dma_unstopped = true;
                }
                self.wedged = true;
                serial_println!(
                    "[VexelOS] AHCI: ERROR port {} start_port failed during recovery; marking port wedged",
                    self.port_idx
                );
                return false;
            }
        }

        self.wedged = false;
        true
    }

    /// 统一校验端口未处于 `wedged` 隔离态且 `PxCMD.ST != 0`（若 `!wedged && ST == 0` 先尝试一次 `recover_port`）。
    #[inline]
    fn ensure_ready(&mut self) -> Result<(), BlockError> {
        if self.wedged || self.dma_unstopped {
            return Err(BlockError::IoError);
        }
        let cmd = unsafe { mmio_read(self.port_base, PORT_REG_CMD) };
        if (cmd & PORT_CMD_ST) == 0 && !self.recover_port() {
            self.wedged = true;
            return Err(BlockError::IoError);
        }
        Ok(())
    }

    /// 执行单条 AHCI Slot 0 命令（`READ DMA EXT` / `WRITE DMA EXT` / `FLUSH CACHE EXT` / `IDENTIFY`）。
    fn exec_cmd(
        &mut self,
        ata_cmd: u8,
        lba: u64,
        sector_count: u16,
        device_reg: u8,
        byte_len: usize,
        is_write: bool,
    ) -> Result<(), BlockError> {
        if byte_len > DMA_BOUNCE_BYTES {
            return Err(BlockError::InvalidBuffer);
        }
        self.ensure_ready()?;

        // 1. 有界等待驱动器空闲（ST!=0 && BSY==0 && DRQ==0 && CI slot 0 == 0）
        let mut idle = false;
        for _ in 0..PORT_STOP_MAX_ITERS {
            let cmd = unsafe { mmio_read(self.port_base, PORT_REG_CMD) };
            let tfd = unsafe { mmio_read(self.port_base, PORT_REG_TFD) };
            let ci = unsafe { mmio_read(self.port_base, PORT_REG_CI) };
            if (cmd & PORT_CMD_ST) != 0
                && (tfd & (TFD_STS_BSY | TFD_STS_DRQ)) == 0
                && (ci & 1) == 0
            {
                idle = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !idle {
            let _ = self.recover_port();
            return Err(BlockError::Timeout);
        }

        unsafe {
            // 清除历史非致命错误状态
            let serr = mmio_read(self.port_base, PORT_REG_SERR);
            if serr != 0 {
                mmio_write(self.port_base, PORT_REG_SERR, serr);
            }

            // 2. 填充 Command Table（CFIS + PRDT[0]）
            let tbl = &mut *self.cmd_tbl_va;
            core::ptr::write_bytes(tbl.cfis.as_mut_ptr(), 0, 64);

            let fis = FisRegH2D {
                fis_type: FIS_TYPE_REG_H2D,
                pmport_c: 0x80, // C=1 (Command)
                command: ata_cmd,
                featurel: 0,
                lba0: (lba & 0xFF) as u8,
                lba1: ((lba >> 8) & 0xFF) as u8,
                lba2: ((lba >> 16) & 0xFF) as u8,
                device: device_reg,
                lba3: ((lba >> 24) & 0xFF) as u8,
                lba4: ((lba >> 32) & 0xFF) as u8,
                lba5: ((lba >> 40) & 0xFF) as u8,
                featureh: 0,
                countl: (sector_count & 0xFF) as u8,
                counth: ((sector_count >> 8) & 0xFF) as u8,
                icc: 0,
                control: 0,
                rsv1: [0; 4],
            };
            core::ptr::copy_nonoverlapping(
                &fis as *const FisRegH2D as *const u8,
                tbl.cfis.as_mut_ptr(),
                core::mem::size_of::<FisRegH2D>(),
            );

            let prdtl = if byte_len > 0 {
                let buf_pa = self.dma_buf_pa.as_u64();
                let prdt0 = HbaPrdtEntry {
                    dba: buf_pa as u32,
                    dbau: (buf_pa >> 32) as u32,
                    rsv0: 0,
                    // DBC = byte_len - 1，Bit 31 = Interrupt on Completion (I=1)
                    dbc_i: ((byte_len as u32) - 1) | (1u32 << 31),
                };
                write_volatile(&mut tbl.prdt[0], prdt0);
                1u16
            } else {
                0u16
            };

            // 3. 填充 Command Header Slot 0
            // CFL = 5 DWORDs (20B FisRegH2D)，bit 6 = W (Host-to-Device Write)
            let flags = 5u16 | if is_write { 1u16 << 6 } else { 0 };
            let ctba_pa = self.ctba_pa.as_u64();
            write_volatile(
                self.cmd_hdr_va,
                HbaCmdHeader {
                    flags,
                    prdtl,
                    prdbc: 0,
                    ctba: ctba_pa as u32,
                    ctbau: (ctba_pa >> 32) as u32,
                    rsv: [0; 4],
                },
            );

            // 4. 清除陈旧致命锁存 -> SeqCst 屏障 -> 置位 PxCI bit 0 发起硬件 DMA
            PORT_IRQ_FATAL[self.port_idx].store(0, Ordering::SeqCst);
            fence(Ordering::SeqCst);
            mmio_write(self.port_base, PORT_REG_CI, 1u32);

            // 5. 等待命令完成（调度器运行且 IRQ 开启时走真正中断睡眠唤醒，否则有界轮询回退）
            let start_tick = pit::ticks();
            let mut iters = 0u64;
            loop {
                let cur_seq = PORT_IRQ_SEQ[self.port_idx].load(Ordering::SeqCst);
                let latched_fatal = PORT_IRQ_FATAL[self.port_idx].swap(0, Ordering::SeqCst);
                let px_is = mmio_read(self.port_base, PORT_REG_IS);
                if latched_fatal != 0 || (px_is & PORT_IS_FATAL) != 0 {
                    if px_is != 0 {
                        mmio_write(self.port_base, PORT_REG_IS, px_is);
                    }
                    let _ = self.recover_port();
                    return Err(BlockError::IoError);
                }
                let ci = mmio_read(self.port_base, PORT_REG_CI);
                if (ci & 1) == 0 {
                    break;
                }

                let can_sleep = irq_enabled()
                    && sched::is_active()
                    && arch::are_interrupts_enabled()
                    && spinlock::irq_disable_depth() == 0;
                if can_sleep {
                    let pbase = self.port_base;
                    let pidx = self.port_idx;
                    sched::sleep_on_waiter_if(&PORT_WAITERS[pidx], 5, || {
                        PORT_IRQ_SEQ[pidx].load(Ordering::SeqCst) != cur_seq
                            || PORT_IRQ_FATAL[pidx].load(Ordering::SeqCst) != 0
                            || (mmio_read(pbase, PORT_REG_CI) & 1) == 0
                    });
                } else {
                    core::hint::spin_loop();
                }

                iters = iters.saturating_add(1);
                let timed_out = (arch::are_interrupts_enabled()
                    && (can_sleep || (iters & 0x3FF) == 0)
                    && pit::ticks().saturating_sub(start_tick) >= CMD_TIMEOUT_TICKS)
                    || iters >= CMD_POLL_MAX_ITERS;
                if timed_out {
                    let _ = self.recover_port();
                    return Err(BlockError::Timeout);
                }
            }

            fence(Ordering::SeqCst);
            let tfd = mmio_read(self.port_base, PORT_REG_TFD);
            if (tfd & (TFD_STS_ERR | TFD_STS_DF)) != 0 {
                let _ = self.recover_port();
                return Err(BlockError::IoError);
            }
        }
        Ok(())
    }

    fn free_dma_pages(self) {
        buddy::free_order(self.dma_buf_pa, DMA_BOUNCE_ORDER);
        buddy::free_frame(self.ctba_pa);
        buddy::free_frame(self.clb_fb_pa);
    }

    /// 端口初始化中途失败的安全回收：仅在 `stop_port` 确认 DMA 完全停稳且未发生不可停滞标记时释放 Buddy 页；
    /// 若硬件 DMA 仍未停稳，则永久隔离（quarantine）这 10 个物理页并关闭端口中断，彻底杜绝 Bus Master DMA UAF。
    fn teardown_on_init_failure(self, reason: &str) {
        let stopped = !self.dma_unstopped && unsafe { stop_port(self.port_base) };
        unsafe {
            mmio_write(self.port_base, PORT_REG_IE, 0);
        }
        if stopped {
            self.free_dma_pages();
        } else {
            serial_println!(
                "[VexelOS] AHCI: WARNING port {} DMA engine did not stop after {}; quarantining 10 DMA frames to prevent Bus Master UAF",
                self.port_idx,
                reason
            );
        }
    }
}

/// 单个 PCI AHCI SATA DMA 块设备句柄（实现统一 [`BlockDevice`]）。
pub struct AhciDisk {
    name: String,
    model: String,
    port_idx: usize,
    lba48: bool,
    sectors: u64,
    dma: TaskMutex<AhciPortDma>,
}

impl AhciDisk {
    #[allow(dead_code)]
    pub fn model(&self) -> &str {
        &self.model
    }

    #[allow(dead_code)]
    pub fn port_index(&self) -> usize {
        self.port_idx
    }
}

impl BlockDevice for AhciDisk {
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
        let mut dma = self.dma.lock();
        dma.ensure_ready()?;

        let mut done = 0u64;
        while done < total {
            dma.ensure_ready()?;
            let chunk = (total - done).min(MAX_DMA_SECTORS);
            let cur_lba = lba + done;
            let byte_len = (chunk as usize) * SECTOR_SIZE;
            let use_lba48 = self.lba48;
            let cmd = if use_lba48 {
                ATA_CMD_READ_DMA_EXT
            } else {
                ATA_CMD_READ_DMA
            };
            let dev_reg = if use_lba48 {
                0x40
            } else {
                0x40 | (((cur_lba >> 24) & 0x0F) as u8)
            };

            dma.exec_cmd(cmd, cur_lba, chunk as u16, dev_reg, byte_len, false)?;

            let dst_off = (done as usize) * SECTOR_SIZE;
            unsafe {
                core::ptr::copy_nonoverlapping(
                    dma.dma_buf_va,
                    buf[dst_off..dst_off + byte_len].as_mut_ptr(),
                    byte_len,
                );
            }
            done += chunk;
        }

        AHCI_DMA_READS.fetch_add(1, Ordering::Relaxed);
        AHCI_DMA_SECTORS.fetch_add(total, Ordering::Relaxed);
        Ok(())
    }

    fn write_sectors(&self, lba: u64, buf: &[u8]) -> Result<(), BlockError> {
        let total = validate_sector_io(self.sectors, lba, buf.len())?;
        let mut dma = self.dma.lock();
        dma.ensure_ready()?;

        let mut done = 0u64;
        while done < total {
            // 必须在向常驻弹跳缓冲 dma_buf_va 拷贝待写扇区前确认端口未 wedged 且 PxCMD.ST != 0，
            // 防止前序超时未停稳的读 DMA 与本次写数据在物理缓冲上发生竞态污染。
            dma.ensure_ready()?;
            let chunk = (total - done).min(MAX_DMA_SECTORS);
            let cur_lba = lba + done;
            let byte_len = (chunk as usize) * SECTOR_SIZE;
            let src_off = (done as usize) * SECTOR_SIZE;

            unsafe {
                core::ptr::copy_nonoverlapping(
                    buf[src_off..src_off + byte_len].as_ptr(),
                    dma.dma_buf_va,
                    byte_len,
                );
            }

            let use_lba48 = self.lba48;
            let cmd = if use_lba48 {
                ATA_CMD_WRITE_DMA_EXT
            } else {
                ATA_CMD_WRITE_DMA
            };
            let dev_reg = if use_lba48 {
                0x40
            } else {
                0x40 | (((cur_lba >> 24) & 0x0F) as u8)
            };

            dma.exec_cmd(cmd, cur_lba, chunk as u16, dev_reg, byte_len, true)?;
            done += chunk;
        }

        AHCI_DMA_WRITES.fetch_add(1, Ordering::Relaxed);
        AHCI_DMA_SECTORS.fetch_add(total, Ordering::Relaxed);
        Ok(())
    }

    fn flush(&self) -> Result<(), BlockError> {
        let mut dma = self.dma.lock();
        dma.ensure_ready()?;
        let cmd = if self.lba48 {
            ATA_CMD_FLUSH_CACHE_EXT
        } else {
            ATA_CMD_FLUSH_CACHE
        };
        dma.exec_cmd(cmd, 0, 0, 0x40, 0, false)
    }
}

/// 解析 256 字 ATA `IDENTIFY DEVICE` DMA 数据块，返回 `(lba48, total_sectors, model)`。
fn parse_identify_words(ident: &[u16; 256]) -> Option<(bool, u64, String)> {
    // Word 0 bit 15 == 0: 常规 ATA 设备（拒绝 ATAPI）
    if (ident[0] & 0x8000) != 0 {
        return None;
    }
    // Word 49 bit 9 == 1: 支持 LBA 寻址
    if (ident[49] & (1 << 9)) == 0 {
        return None;
    }
    // 校验逻辑扇区大小必须为 512 字节（256 words）
    if (ident[106] & 0xC000) == 0x4000 && (ident[106] & (1 << 12)) != 0 {
        let logical_words = (ident[117] as u32) | ((ident[118] as u32) << 16);
        if logical_words != (SECTOR_SIZE / 2) as u32 {
            return None;
        }
    }

    // 清洗型号字符串（words 27..47，每字高字节在前，仅保留可见 ASCII）
    let mut model_bytes = [0u8; 40];
    for i in 0..20 {
        let w = ident[27 + i];
        let hi = (w >> 8) as u8;
        let lo = (w & 0xFF) as u8;
        model_bytes[i * 2] = if hi.is_ascii_graphic() || hi == b' ' { hi } else { b' ' };
        model_bytes[i * 2 + 1] = if lo.is_ascii_graphic() || lo == b' ' { lo } else { b' ' };
    }
    let model_trimmed = core::str::from_utf8(&model_bytes)
        .unwrap_or("SATA-DISK")
        .trim();
    let model = String::from(if model_trimmed.is_empty() {
        "SATA-DISK"
    } else {
        model_trimmed
    });

    let lba28_sectors = ((ident[60] as u64) | ((ident[61] as u64) << 16)).min(MAX_LBA28_SECTORS);
    let word83_valid = (ident[83] & 0xC000) == 0x4000;
    let supports_lba48 = word83_valid && (ident[83] & (1 << 10)) != 0;
    let lba48_sectors = ((ident[100] as u64)
        | ((ident[101] as u64) << 16)
        | ((ident[102] as u64) << 32)
        | ((ident[103] as u64) << 48))
        .min(MAX_LBA48_SECTORS);

    if supports_lba48 && lba48_sectors > 0 {
        Some((true, lba48_sectors, model))
    } else if lba28_sectors > 0 {
        Some((false, lba28_sectors, model))
    } else {
        None
    }
}

/// 初始化单个已确认 `SATA_SIG_ATA` 端口并执行 `IDENTIFY DEVICE (0xEC)` DMA 探测。
fn init_sata_port(
    hba_base: usize,
    port_idx: usize,
    s64a: bool,
    disk_ordinal: usize,
) -> Option<AhciDisk> {
    let port_base = port_mmio_base(hba_base, port_idx);
    if !unsafe { stop_port(port_base) } {
        serial_println!("[VexelOS] AHCI: port {} stop timed out; skipping", port_idx);
        return None;
    }

    // 每端口总计分配 10 页 Buddy 物理连续帧：1 CLB+FB + 1 CTBA + 8 (32 KiB) Bounce DMA
    let clb_fb_pa = buddy::alloc_frame_zeroed()?;
    let Some(ctba_pa) = buddy::alloc_frame_zeroed() else {
        buddy::free_frame(clb_fb_pa);
        return None;
    };
    let Some(dma_buf_pa) = buddy::alloc_order(DMA_BOUNCE_ORDER) else {
        buddy::free_frame(ctba_pa);
        buddy::free_frame(clb_fb_pa);
        return None;
    };

    if !s64a {
        let limit32 = 1u64 << 32;
        if clb_fb_pa.as_u64() >= limit32
            || ctba_pa.as_u64() >= limit32
            || (dma_buf_pa.as_u64() + DMA_BOUNCE_BYTES as u64) > limit32
        {
            buddy::free_order(dma_buf_pa, DMA_BOUNCE_ORDER);
            buddy::free_frame(ctba_pa);
            buddy::free_frame(clb_fb_pa);
            serial_println!("[VexelOS] AHCI: port {} DMA buffer above 4 GiB on 32-bit HBA; skipping", port_idx);
            return None;
        }
    }

    let dma_buf_va = dma_buf_pa.as_mut_ptr::<u8>();
    unsafe {
        core::ptr::write_bytes(dma_buf_va, 0, DMA_BOUNCE_BYTES);
    }

    let clb_pa = clb_fb_pa.as_u64();
    let fb_pa = clb_pa + FB_OFFSET_IN_PAGE;

    let mut dma = AhciPortDma {
        port_idx,
        port_base,
        clb_fb_pa,
        ctba_pa,
        dma_buf_pa,
        cmd_hdr_va: clb_fb_pa.as_mut_ptr::<HbaCmdHeader>(),
        cmd_tbl_va: ctba_pa.as_mut_ptr::<HbaCmdTable>(),
        dma_buf_va,
        wedged: false,
        dma_unstopped: false,
    };

    unsafe {
        mmio_write(port_base, PORT_REG_CLB, clb_pa as u32);
        mmio_write(port_base, PORT_REG_CLBU, (clb_pa >> 32) as u32);
        mmio_write(port_base, PORT_REG_FB, fb_pa as u32);
        mmio_write(port_base, PORT_REG_FBU, (fb_pa >> 32) as u32);
        mmio_write(port_base, PORT_REG_SERR, 0xFFFF_FFFF);
        mmio_write(port_base, PORT_REG_IS, 0xFFFF_FFFF);
        mmio_write(port_base, PORT_REG_IE, PORT_IE_ENABLE_MASK);
        fence(Ordering::SeqCst);

        if !start_port(port_base) {
            dma.teardown_on_init_failure("start_port timeout");
            return None;
        }
    }

    // 发送 ATA IDENTIFY DEVICE (0xEC) DMA 探测磁盘真实容量与型号
    if let Err(err) = dma.exec_cmd(ATA_CMD_IDENTIFY, 0, 1, 0x00, SECTOR_SIZE, false) {
        serial_println!(
            "[VexelOS] AHCI: port {} IDENTIFY DMA failed ({}); tearing down port",
            port_idx,
            err
        );
        dma.teardown_on_init_failure("IDENTIFY DMA failure");
        return None;
    }

    let mut ident = [0u16; 256];
    unsafe {
        let src = core::slice::from_raw_parts(dma.dma_buf_va, SECTOR_SIZE);
        for (i, w) in ident.iter_mut().enumerate() {
            *w = u16::from_le_bytes([src[i * 2], src[i * 2 + 1]]);
        }
    }

    let Some((lba48, sectors, model)) = parse_identify_words(&ident) else {
        dma.teardown_on_init_failure("rejected IDENTIFY geometry");
        return None;
    };

    let name = format!("ahci{}", disk_ordinal);
    serial_println!(
        "[VexelOS] AHCI SATA DMA detected: {} (port={}, model='{}', sectors={}, {} MiB, lba48={})",
        name,
        port_idx,
        model,
        sectors,
        (sectors * SECTOR_SIZE as u64) / (1024 * 1024),
        lba48
    );

    Some(AhciDisk {
        name,
        model,
        port_idx,
        lba48,
        sectors,
        dma: TaskMutex::new(dma),
    })
}

/// 探测 PCI AHCI SATA 控制器、配置 MSI/IOAPIC 中断并枚举全部常规 SATA 硬盘（严格跳过 ATAPI CD-ROM）。
pub fn probe_all() -> Vec<AhciDisk> {
    let Some(pci_dev): Option<PciDevice> = pci::find_ahci_controller() else {
        return Vec::new();
    };

    let (hba_base, mapped_len, mapped_pages) =
        match map_mmio_window(pci_dev.bar_phys, pci_dev.bar_size) {
            Ok(res) => res,
            Err(reason) => {
                pci::disable_mem_and_bus_master(&pci_dev);
                serial_println!("[VexelOS] AHCI: init skipped ({})", reason);
                return Vec::new();
            }
        };

    let (cap, pi, vs, s64a, candidate_ports) = unsafe {
        // 1. 启用 AHCI 模式（GHC.AE bit 31）
        let ghc = mmio_read(hba_base, HBA_REG_GHC);
        if (ghc & HBA_GHC_AE) == 0 {
            mmio_write(hba_base, HBA_REG_GHC, ghc | HBA_GHC_AE);
        }
        let vs = mmio_read(hba_base, HBA_REG_VS);

        // 2. 若支持 BIOS/OS Handoff（AHCI >= 1.2 且 CAP2.BOH == 1），先执行有界交接
        if vs >= 0x0001_0200 {
            let cap2 = mmio_read(hba_base, HBA_REG_CAP2);
            if (cap2 & HBA_CAP2_BOH) != 0 {
                let bohc = mmio_read(hba_base, HBA_REG_BOHC);
                if (bohc & HBA_BOHC_BOS) != 0 {
                    mmio_write(hba_base, HBA_REG_BOHC, bohc | HBA_BOHC_OOS);
                    for _ in 0..PORT_STOP_MAX_ITERS {
                        if (mmio_read(hba_base, HBA_REG_BOHC) & HBA_BOHC_BOS) == 0 {
                            break;
                        }
                        core::hint::spin_loop();
                    }
                }
            }
        }

        let cap = mmio_read(hba_base, HBA_REG_CAP);
        let pi = mmio_read(hba_base, HBA_REG_PI);
        let s64a = (cap & HBA_CAP_S64A) != 0;

        // 3. 预扫描实现端口，仅筛选活跃常规 SATA 磁盘（DET==3 && IPM==1 && PxSIG==0x0000_0101）
        //    严格跳过 ATAPI CD-ROM (0xEB14_0101)，避免干扰 Limine ISO 光驱。
        let mut candidates: Vec<usize> = Vec::new();
        for port in 0..MAX_AHCI_HW_PORTS {
            if candidates.len() >= MAX_AHCI_PORTS {
                break;
            }
            if (pi & (1u32 << port)) == 0 {
                continue;
            }
            if PORT_REG_BASE + (port + 1) * PORT_REG_STRIDE > mapped_len {
                break;
            }
            let pbase = port_mmio_base(hba_base, port);
            let ssts = mmio_read(pbase, PORT_REG_SSTS);
            let det = ssts & 0x0F;
            let ipm = (ssts >> 8) & 0x0F;
            if det != SSTS_DET_PRESENT || ipm != SSTS_IPM_ACTIVE {
                continue;
            }
            let sig = mmio_read(pbase, PORT_REG_SIG);
            if sig != SATA_SIG_ATA {
                continue;
            }
            candidates.push(port);
        }
        (cap, pi, vs, s64a, candidates)
    };

    // 若未检测到任何 SATA 磁盘（如仅挂接 ATAPI CD-ROM + Legacy ATA / ISO-Only 模式），
    // 零页分配、零中断改动并干净回收 MMIO 映射与 PCI Bus Master。
    if candidate_ports.is_empty() {
        unmap_mmio_window(mapped_pages);
        pci::disable_mem_and_bus_master(&pci_dev);
        return Vec::new();
    }

    // 4. 发布 MMIO 基址、清除 HBA 全局中断挂起位、挂接 PCI MSI (0x44) 或 IOAPIC INTx 回退并置位 GHC.IE
    AHCI_MMIO_BASE.store(hba_base, Ordering::Release);
    unsafe {
        mmio_write(hba_base, HBA_REG_IS, 0xFFFF_FFFF);
    }

    let irq_mode = pci::setup_device_irq(&pci_dev, idt::VEC_IRQ_AHCI);
    match irq_mode {
        PciIrqMode::Msi { .. } => {
            AHCI_IRQ_MODE.store(IRQ_MODE_MSI, Ordering::Release);
            AHCI_IRQ_GSI.store(0, Ordering::Release);
        }
        PciIrqMode::IoapicIntx { gsi, .. } => {
            AHCI_IRQ_MODE.store(IRQ_MODE_IOAPIC_INTX, Ordering::Release);
            AHCI_IRQ_GSI.store(gsi, Ordering::Release);
        }
        PciIrqMode::Poll => {
            AHCI_IRQ_MODE.store(IRQ_MODE_POLL, Ordering::Release);
            AHCI_IRQ_GSI.store(0, Ordering::Release);
        }
    }

    if irq_mode.is_irq_enabled() {
        unsafe {
            let ghc = mmio_read(hba_base, HBA_REG_GHC);
            mmio_write(hba_base, HBA_REG_GHC, ghc | HBA_GHC_AE | HBA_GHC_IE);
            fence(Ordering::SeqCst);
        }
    }

    // 5. 初始化全部候选 SATA 磁盘端口
    let mut disks: Vec<AhciDisk> = Vec::new();
    for port_idx in candidate_ports {
        if let Some(disk) = init_sata_port(hba_base, port_idx, s64a, disks.len()) {
            disks.push(disk);
        }
    }

    if disks.is_empty() {
        unsafe {
            let ghc = mmio_read(hba_base, HBA_REG_GHC);
            mmio_write(hba_base, HBA_REG_GHC, ghc & !HBA_GHC_IE);
        }
        pci::teardown_device_irq(&pci_dev, irq_mode);
        AHCI_MMIO_BASE.store(0, Ordering::Release);
        AHCI_IRQ_MODE.store(IRQ_MODE_POLL, Ordering::Release);
        unmap_mmio_window(mapped_pages);
        pci::disable_mem_and_bus_master(&pci_dev);
        return Vec::new();
    }

    AHCI_DISK_COUNT.store(disks.len(), Ordering::Release);
    AHCI_HBA_VS.store(vs, Ordering::Release);
    AHCI_PCI_VENDOR_DEV.store(
        (pci_dev.vendor_id as u32) | ((pci_dev.device_id as u32) << 16),
        Ordering::Release,
    );
    AHCI_PRESENT.store(true, Ordering::Release);

    let np = (cap & 0x1F) + 1;
    let ncs = ((cap >> 8) & 0x1F) + 1;
    serial_println!(
        "[VexelOS] AHCI: PCI {:02x}:{:02x}.{} ({:04x}:{:04x}) ABAR={:#x} ({} KiB) vs={}.{} ports={} slots={} pi={:#x} s64a={} irq={}(vec={:#x}) disks={}",
        pci_dev.bus,
        pci_dev.dev,
        pci_dev.func,
        pci_dev.vendor_id,
        pci_dev.device_id,
        pci_dev.bar_phys,
        pci_dev.bar_size / 1024,
        (vs >> 16) & 0xFFFF,
        vs & 0xFFFF,
        np,
        ncs,
        pi,
        s64a,
        irq_mode.label(),
        idt::VEC_IRQ_AHCI,
        disks.len()
    );

    disks
}
