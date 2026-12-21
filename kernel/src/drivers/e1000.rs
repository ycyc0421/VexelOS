//! Intel `e1000` (`82540EM` / `82545EM` / `82574L`) 裸机 PCI 网卡驱动。
//!
//! 设计要点：
//! - 通过 VMM 将 PCI BAR0（`128 KiB`）以 `NO_CACHE | WRITE_THROUGH | NO_EXECUTE`
//!   映射至专用高半核窗口 [`E1000_MMIO_VA`]（共享于主内核 PML4[480]，绝不干扰现有 VMA/HHDM）；
//! - 启动期执行芯片复位（`CTRL.RST`）、链路拉起（`CTRL.SLU`），支持先读 `RAL0`/`RAH0`
//!   再回退 `EERD` EEPROM 读取 6 字节 MAC（兼容 QEMU `82540EM` 与 VMware `82545EM`）；
//! - 通过 Buddy 分配固定上界的物理连续 DMA 描述符环与数据包缓冲（`32` RX × `2048 B`、`32` TX × `2048 B`），
//!   全部描述符读写与 `TDT`/`RDT` 更新严格加 `fence(Ordering::SeqCst)` + `read_volatile`/`write_volatile`；
//! - 采用轮询 + 时钟协同驱动模式（[`recv_frame`] / [`poll_rx`]），出队即释放驱动自旋锁，
//!   避免上层协议栈回包调用 [`send_frame`] 时发生锁序死锁。

use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering, fence};

use crate::arch::{idt, pit};
use crate::drivers::pci::{self, PciDevice, PciIrqMode};
use crate::mm::addr::{E1000_MMIO_SIZE, E1000_MMIO_VA, PAGE_SIZE_4K, PhysAddr, VirtAddr};
use crate::mm::buddy;
use crate::mm::vma::{self, VmaArea, VmaFlags, VmaKind};
use crate::mm::vmm::{self, PageFlags};
use crate::serial_println;
use crate::sync::IrqSpinLock;

/// RX / TX 描述符环容量（2 的幂，固定有界）。
const RX_RING_LEN: usize = 32;
const TX_RING_LEN: usize = 32;
/// 单个 DMA 数据包缓冲容量（2048 字节，与 `RCTL.BSIZE = 00b` 对齐）。
pub const DMA_BUF_SIZE: usize = 2048;
/// 32 × 2048 B = 64 KiB = 16 个 4 KiB 页（Buddy Order 4）。
const DMA_BUF_ORDER: usize = 4;
/// 以太网最大帧长（不含 FCS，14B 头 + 1500B MTU = 1514B，留余量至 1536B）。
pub const MAX_ETH_FRAME: usize = 1536;
/// `poll_rx` 单帧出队暂存上限（`recv_frame` 硬限 `<= 1518 B`，无需占用 2048 B 完整 DMA 槽位尺寸）。
const MAX_RX_ETH_FRAME_BUF: usize = MAX_ETH_FRAME;

// Intel e1000 MMIO 寄存器偏移量
const REG_CTRL: usize = 0x0000;
const REG_STATUS: usize = 0x0008;
const REG_EERD: usize = 0x0014;
const REG_ICR: usize = 0x00C0;
const REG_IMS: usize = 0x00D0;
const REG_IMC: usize = 0x00D8;
const REG_RCTL: usize = 0x0100;
const REG_TCTL: usize = 0x0400;
const REG_TIPG: usize = 0x0410;
const REG_RDBAL: usize = 0x2800;
const REG_RDBAH: usize = 0x2804;
const REG_RDLEN: usize = 0x2808;
const REG_RDH: usize = 0x2810;
const REG_RDT: usize = 0x2818;
const REG_RDTR: usize = 0x2820;

// IMS 中断掩码位（Link Status Change / RX Overrun / RX Timer）
const IMS_LSC: u32 = 1 << 2;
const IMS_RXO: u32 = 1 << 6;
const IMS_RXT0: u32 = 1 << 7;
const IMS_ENABLE_MASK: u32 = IMS_RXT0 | IMS_RXO | IMS_LSC;

const IRQ_MODE_POLL: u8 = 0;
const IRQ_MODE_MSI: u8 = 1;
const IRQ_MODE_IOAPIC_INTX: u8 = 2;
const REG_TDBAL: usize = 0x3800;
const REG_TDBAH: usize = 0x3804;
const REG_TDLEN: usize = 0x3808;
const REG_TDH: usize = 0x3810;
const REG_TDT: usize = 0x3818;
const REG_MTA_BASE: usize = 0x5200;
const REG_RAL0: usize = 0x5400;
const REG_RAH0: usize = 0x5404;

// CTRL 位
const CTRL_LRST: u32 = 1 << 3;
const CTRL_ASDE: u32 = 1 << 5;
const CTRL_SLU: u32 = 1 << 6;
const CTRL_RST: u32 = 1 << 26;
const CTRL_VME: u32 = 1 << 30;
const CTRL_PHY_RST: u32 = 1 << 31;

// STATUS 位
const STATUS_LU: u32 = 1 << 1;

// RCTL 位
const RCTL_EN: u32 = 1 << 1;
const RCTL_BAM: u32 = 1 << 15;
const RCTL_BSIZE_2048: u32 = 0 << 16;
const RCTL_SECRC: u32 = 1 << 26;

// TCTL 位
const TCTL_EN: u32 = 1 << 1;
const TCTL_PSP: u32 = 1 << 3;
const TCTL_CT_SHIFT: u32 = 4;
const TCTL_COLD_SHIFT: u32 = 12;

// RAH0 Address Valid 位
const RAH_AV: u32 = 1 << 31;

// Legacy RX 描述符状态位
const RX_STATUS_DD: u8 = 1 << 0;
const RX_STATUS_EOP: u8 = 1 << 1;

// Legacy TX 描述符命令与状态位
const TX_CMD_EOP: u8 = 1 << 0;
const TX_CMD_IFCS: u8 = 1 << 1;
const TX_CMD_RS: u8 = 1 << 3;
const TX_STATUS_DD: u8 = 1 << 0;

/// Legacy Receive Descriptor（16 字节对齐）。
#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct RxDesc {
    addr: u64,
    length: u16,
    checksum: u16,
    status: u8,
    errors: u8,
    special: u16,
}

/// Legacy Transmit Descriptor（16 字节对齐）。
#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct TxDesc {
    addr: u64,
    length: u16,
    cso: u8,
    cmd: u8,
    status: u8,
    css: u8,
    special: u16,
}

struct E1000State {
    mmio_base: usize,
    #[allow(dead_code)]
    pci_dev: PciDevice,
    mac: [u8; 6],
    rx_desc_va: *mut RxDesc,
    tx_desc_va: *mut TxDesc,
    rx_bufs_va: *mut u8,
    tx_bufs_va: *mut u8,
    rx_cur: usize,
    tx_tail: usize,
    dropping_frag: bool,
}

// 驱动内指针均指向永久内核 HHDM / 专用 MMIO 窗口，并由 `E1000` 全局 IrqSpinLock 串行化访问。
unsafe impl Send for E1000State {}

static E1000: IrqSpinLock<Option<E1000State>> = IrqSpinLock::new(None);
static E1000_MMIO_BASE: AtomicUsize = AtomicUsize::new(0);
static NIC_PRESENT: AtomicBool = AtomicBool::new(false);
static NIC_DEVICE_ID: AtomicU16 = AtomicU16::new(0);
static E1000_IRQ_MODE: AtomicU8 = AtomicU8::new(IRQ_MODE_POLL);
static E1000_IRQ_GSI: AtomicU32 = AtomicU32::new(0);
static E1000_IRQ_COUNT: AtomicU64 = AtomicU64::new(0);
static TX_PACKETS: AtomicU64 = AtomicU64::new(0);
static RX_PACKETS: AtomicU64 = AtomicU64::new(0);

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
fn is_valid_unicast_mac(mac: [u8; 6]) -> bool {
    mac != [0; 6] && mac != [0xFF; 6] && (mac[0] & 1) == 0
}

unsafe fn read_mac_from_ral_rah(base: usize) -> Option<[u8; 6]> {
    let ral = unsafe { mmio_read(base, REG_RAL0) };
    let rah = unsafe { mmio_read(base, REG_RAH0) };
    let mac = [
        (ral & 0xFF) as u8,
        ((ral >> 8) & 0xFF) as u8,
        ((ral >> 16) & 0xFF) as u8,
        ((ral >> 24) & 0xFF) as u8,
        (rah & 0xFF) as u8,
        ((rah >> 8) & 0xFF) as u8,
    ];
    if is_valid_unicast_mac(mac) {
        Some(mac)
    } else {
        None
    }
}

unsafe fn eerd_read_word(base: usize, word_addr: u8, e1000e_layout: bool) -> Option<u16> {
    let (cmd, done_mask) = if e1000e_layout {
        (((word_addr as u32) << 2) | 1, 1u32 << 1)
    } else {
        (((word_addr as u32) << 8) | 1, 1u32 << 4)
    };
    unsafe {
        mmio_write(base, REG_EERD, cmd);
    }
    for _ in 0..100_000u32 {
        let val = unsafe { mmio_read(base, REG_EERD) };
        if (val & done_mask) != 0 {
            return Some((val >> 16) as u16);
        }
        core::hint::spin_loop();
    }
    None
}

unsafe fn read_mac_from_eeprom(base: usize, device_id: u16) -> Option<[u8; 6]> {
    let primary_e1000e = device_id == 0x10D3;
    for &layout in &[primary_e1000e, !primary_e1000e] {
        if let (Some(w0), Some(w1), Some(w2)) = (
            unsafe { eerd_read_word(base, 0, layout) },
            unsafe { eerd_read_word(base, 1, layout) },
            unsafe { eerd_read_word(base, 2, layout) },
        ) {
            let mac = [
                (w0 & 0xFF) as u8,
                (w0 >> 8) as u8,
                (w1 & 0xFF) as u8,
                (w1 >> 8) as u8,
                (w2 & 0xFF) as u8,
                (w2 >> 8) as u8,
            ];
            if is_valid_unicast_mac(mac) {
                return Some(mac);
            }
        }
    }
    None
}

unsafe fn detect_mac(base: usize, device_id: u16) -> Option<[u8; 6]> {
    unsafe { read_mac_from_ral_rah(base).or_else(|| read_mac_from_eeprom(base, device_id)) }
}

/// 将 BAR0 MMIO 空间映射到主内核 PML4 的专用虚拟窗口 [`E1000_MMIO_VA`]，返回 `(mmio_base, mapped_pages)`。
fn map_mmio_window(bar0_phys: u64, size: u64) -> Result<(usize, u64), &'static str> {
    let aligned_pa = bar0_phys & !(PAGE_SIZE_4K - 1);
    let page_offset = (bar0_phys - aligned_pa) as usize;
    let map_len = size.min(E1000_MMIO_SIZE);
    let pages = ((map_len + page_offset as u64 + PAGE_SIZE_4K - 1) / PAGE_SIZE_4K)
        .clamp(1, E1000_MMIO_SIZE / PAGE_SIZE_4K);
    let flags = PageFlags::PRESENT
        | PageFlags::WRITABLE
        | PageFlags::NO_CACHE
        | PageFlags::WRITE_THROUGH
        | PageFlags::NO_EXECUTE;
    let k_pml4 = vmm::kernel_pml4_phys();

    for i in 0..pages {
        let va = VirtAddr::new(E1000_MMIO_VA + i * PAGE_SIZE_4K);
        let pa = PhysAddr::new(aligned_pa + i * PAGE_SIZE_4K);
        if vmm::map_4k_in(k_pml4, va, pa, flags).is_err() {
            for j in 0..i {
                let _ = vmm::unmap_4k_in(k_pml4, VirtAddr::new(E1000_MMIO_VA + j * PAGE_SIZE_4K));
            }
            return Err("failed to map e1000 BAR0 MMIO window");
        }
    }
    let _ = vma::insert(VmaArea {
        start: E1000_MMIO_VA,
        end: E1000_MMIO_VA + pages * PAGE_SIZE_4K,
        kind: VmaKind::Mmio,
        flags: VmaFlags::READ | VmaFlags::WRITE,
        name: "pci.e1000.mmio",
    });
    Ok(((E1000_MMIO_VA as usize) + page_offset, pages))
}

fn unmap_mmio_window(mapped_pages: u64) {
    let pages = mapped_pages.min(E1000_MMIO_SIZE / PAGE_SIZE_4K);
    let k_pml4 = vmm::kernel_pml4_phys();
    for i in 0..pages {
        let _ = vmm::unmap_4k_in(k_pml4, VirtAddr::new(E1000_MMIO_VA + i * PAGE_SIZE_4K));
    }
    let _ = vma::remove(E1000_MMIO_VA);
}

/// 探测并初始化 Intel `e1000` 网卡；无网卡时安全静默降级返回 `false`。
pub fn init() -> bool {
    let Some(pci_dev) = pci::find_intel_e1000() else {
        serial_println!("[VexelOS] NET: no Intel e1000 NIC detected (safe fallback)");
        NIC_PRESENT.store(false, Ordering::Release);
        return false;
    };

    let (mmio_base, mapped_pages) = match map_mmio_window(pci_dev.bar_phys, pci_dev.bar_size) {
        Ok(res) => res,
        Err(reason) => {
            pci::disable_mem_and_bus_master(&pci_dev);
            serial_println!("[VexelOS] NET: e1000 init skipped ({})", reason);
            return false;
        }
    };

    // 分配 RX/TX 描述符环与数据包缓冲（全部物理连续、零碎片、启动期一次分配）
    let Some(rx_desc_pa) = buddy::alloc_frame_zeroed() else {
        pci::disable_mem_and_bus_master(&pci_dev);
        unmap_mmio_window(mapped_pages);
        return false;
    };
    let Some(tx_desc_pa) = buddy::alloc_frame_zeroed() else {
        pci::disable_mem_and_bus_master(&pci_dev);
        buddy::free_frame(rx_desc_pa);
        unmap_mmio_window(mapped_pages);
        return false;
    };
    let Some(rx_bufs_pa) = buddy::alloc_order(DMA_BUF_ORDER) else {
        pci::disable_mem_and_bus_master(&pci_dev);
        buddy::free_frame(tx_desc_pa);
        buddy::free_frame(rx_desc_pa);
        unmap_mmio_window(mapped_pages);
        return false;
    };
    let Some(tx_bufs_pa) = buddy::alloc_order(DMA_BUF_ORDER) else {
        pci::disable_mem_and_bus_master(&pci_dev);
        buddy::free_order(rx_bufs_pa, DMA_BUF_ORDER);
        buddy::free_frame(tx_desc_pa);
        buddy::free_frame(rx_desc_pa);
        unmap_mmio_window(mapped_pages);
        return false;
    };

    let rx_bufs_va = rx_bufs_pa.as_mut_ptr::<u8>();
    let tx_bufs_va = tx_bufs_pa.as_mut_ptr::<u8>();
    let rx_desc_va = rx_desc_pa.as_mut_ptr::<RxDesc>();
    let tx_desc_va = tx_desc_pa.as_mut_ptr::<TxDesc>();

    unsafe {
        core::ptr::write_bytes(rx_bufs_va, 0, RX_RING_LEN * DMA_BUF_SIZE);
        core::ptr::write_bytes(tx_bufs_va, 0, TX_RING_LEN * DMA_BUF_SIZE);

        // 1. 屏蔽中断并在复位前先尝试读取 MAC（防止部分模拟器复位后清空 RAL0/RAH0）
        mmio_write(mmio_base, REG_IMC, 0xFFFF_FFFF);
        let _ = mmio_read(mmio_base, REG_ICR);
        let pre_mac = detect_mac(mmio_base, pci_dev.device_id);

        // 2. 执行芯片软复位（CTRL.RST）；超时则立即中止并释放全部 DMA 帧与 MMIO 窗口
        let ctrl = mmio_read(mmio_base, REG_CTRL);
        mmio_write(mmio_base, REG_CTRL, ctrl | CTRL_RST);
        let mut reset_done = false;
        for _ in 0..200_000u32 {
            if (mmio_read(mmio_base, REG_CTRL) & CTRL_RST) == 0 {
                reset_done = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !reset_done {
            serial_println!("[VexelOS] NET: e1000 CTRL.RST timed out; aborting init (safe fallback)");
            // 释放 DMA 帧前必须先显式清除 PCI MEM_SPACE 与 BUS_MASTER，彻底杜绝残留 DMA 写入已释放帧
            pci::disable_mem_and_bus_master(&pci_dev);
            buddy::free_order(tx_bufs_pa, DMA_BUF_ORDER);
            buddy::free_order(rx_bufs_pa, DMA_BUF_ORDER);
            buddy::free_frame(tx_desc_pa);
            buddy::free_frame(rx_desc_pa);
            unmap_mmio_window(mapped_pages);
            NIC_PRESENT.store(false, Ordering::Release);
            return false;
        }
        // 等待复位后内部状态稳定
        let _ = pit::wait_ticks(1);

        // 3. 再次屏蔽所有中断（采用轮询 + 时钟协同收包，不依赖脆弱 PIC PCI IRQ 路由）
        mmio_write(mmio_base, REG_IMC, 0xFFFF_FFFF);
        let _ = mmio_read(mmio_base, REG_ICR);

        // 4. 拉起链路（CTRL.SLU | CTRL.ASDE）
        let mut ctrl2 = mmio_read(mmio_base, REG_CTRL);
        ctrl2 |= CTRL_SLU | CTRL_ASDE;
        ctrl2 &= !(CTRL_LRST | CTRL_VME | CTRL_PHY_RST);
        mmio_write(mmio_base, REG_CTRL, ctrl2);

        // 5. 解析最终 MAC 并写回 RAL0/RAH0 (AV=1) 与清零 MTA
        let post_mac = detect_mac(mmio_base, pci_dev.device_id);
        let mac = post_mac
            .or(pre_mac)
            .unwrap_or([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);

        let ral = (mac[0] as u32)
            | ((mac[1] as u32) << 8)
            | ((mac[2] as u32) << 16)
            | ((mac[3] as u32) << 24);
        let rah = (mac[4] as u32) | ((mac[5] as u32) << 8) | RAH_AV;
        mmio_write(mmio_base, REG_RAL0, ral);
        mmio_write(mmio_base, REG_RAH0, rah);

        for i in 0..128usize {
            mmio_write(mmio_base, REG_MTA_BASE + i * 4, 0);
        }

        // 6. 初始化 RX 描述符环（32 × 2048 B）
        for i in 0..RX_RING_LEN {
            let desc = rx_desc_va.add(i);
            write_volatile(
                desc,
                RxDesc {
                    addr: rx_bufs_pa.as_u64() + (i as u64) * (DMA_BUF_SIZE as u64),
                    length: 0,
                    checksum: 0,
                    status: 0,
                    errors: 0,
                    special: 0,
                },
            );
        }
        fence(Ordering::SeqCst);

        mmio_write(mmio_base, REG_RDBAL, rx_desc_pa.as_u64() as u32);
        mmio_write(mmio_base, REG_RDBAH, (rx_desc_pa.as_u64() >> 32) as u32);
        mmio_write(
            mmio_base,
            REG_RDLEN,
            (RX_RING_LEN * core::mem::size_of::<RxDesc>()) as u32,
        );
        mmio_write(mmio_base, REG_RDH, 0);
        mmio_write(mmio_base, REG_RDT, (RX_RING_LEN - 1) as u32);
        mmio_write(mmio_base, REG_RDTR, 0);
        mmio_write(
            mmio_base,
            REG_RCTL,
            RCTL_EN | RCTL_BAM | RCTL_BSIZE_2048 | RCTL_SECRC,
        );

        // 7. 初始化 TX 描述符环（32 × 2048 B）
        for i in 0..TX_RING_LEN {
            let desc = tx_desc_va.add(i);
            write_volatile(
                desc,
                TxDesc {
                    addr: tx_bufs_pa.as_u64() + (i as u64) * (DMA_BUF_SIZE as u64),
                    length: 0,
                    cso: 0,
                    cmd: 0,
                    status: TX_STATUS_DD,
                    css: 0,
                    special: 0,
                },
            );
        }
        fence(Ordering::SeqCst);

        mmio_write(mmio_base, REG_TDBAL, tx_desc_pa.as_u64() as u32);
        mmio_write(mmio_base, REG_TDBAH, (tx_desc_pa.as_u64() >> 32) as u32);
        mmio_write(
            mmio_base,
            REG_TDLEN,
            (TX_RING_LEN * core::mem::size_of::<TxDesc>()) as u32,
        );
        mmio_write(mmio_base, REG_TDH, 0);
        mmio_write(mmio_base, REG_TDT, 0);
        mmio_write(mmio_base, REG_TIPG, 0x0060_200A);
        mmio_write(
            mmio_base,
            REG_TCTL,
            TCTL_EN | TCTL_PSP | (0x10 << TCTL_CT_SHIFT) | (0x40 << TCTL_COLD_SHIFT),
        );
        fence(Ordering::SeqCst);

        // 简短等待链路就绪（最多 5 ticks = 50 ms）
        for _ in 0..5 {
            if (mmio_read(mmio_base, REG_STATUS) & STATUS_LU) != 0 {
                break;
            }
            let _ = pit::wait_ticks(1);
        }
        let link = (mmio_read(mmio_base, REG_STATUS) & STATUS_LU) != 0;

        *E1000.lock() = Some(E1000State {
            mmio_base,
            pci_dev,
            mac,
            rx_desc_va,
            tx_desc_va,
            rx_bufs_va,
            tx_bufs_va,
            rx_cur: 0,
            tx_tail: 0,
            dropping_frag: false,
        });
        E1000_MMIO_BASE.store(mmio_base, Ordering::Release);
        NIC_DEVICE_ID.store(pci_dev.device_id, Ordering::Release);
        NIC_PRESENT.store(true, Ordering::Release);

        // 8. M11: 配置 PCI MSI (0x45) 或 IOAPIC Level-Triggered INTx 回退并开启 RXT0 | RXO | LSC 硬件中断
        let irq_mode = pci::setup_device_irq(&pci_dev, idt::VEC_IRQ_E1000);
        match irq_mode {
            PciIrqMode::Msi { .. } => {
                E1000_IRQ_MODE.store(IRQ_MODE_MSI, Ordering::Release);
                E1000_IRQ_GSI.store(0, Ordering::Release);
            }
            PciIrqMode::IoapicIntx { gsi, .. } => {
                E1000_IRQ_MODE.store(IRQ_MODE_IOAPIC_INTX, Ordering::Release);
                E1000_IRQ_GSI.store(gsi, Ordering::Release);
            }
            PciIrqMode::Poll => {
                E1000_IRQ_MODE.store(IRQ_MODE_POLL, Ordering::Release);
                E1000_IRQ_GSI.store(0, Ordering::Release);
            }
        }
        if irq_mode.is_irq_enabled() {
            let _ = mmio_read(mmio_base, REG_ICR);
            mmio_write(mmio_base, REG_IMS, IMS_ENABLE_MASK);
            fence(Ordering::SeqCst);
        }

        serial_println!(
            "[VexelOS] NET: Intel e1000 (dev={:#06x} pci={:02x}:{:02x}.{} bar0={:#x} irq_line={} pin={} irq={}(vec={:#x})) mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} link={}",
            pci_dev.device_id,
            pci_dev.bus,
            pci_dev.dev,
            pci_dev.func,
            pci_dev.bar_phys,
            pci_dev.irq_line,
            pci_dev.irq_pin,
            irq_mode.label(),
            idt::VEC_IRQ_E1000,
            mac[0],
            mac[1],
            mac[2],
            mac[3],
            mac[4],
            mac[5],
            if link { "UP" } else { "DOWN" }
        );
    }

    true
}

/// 返回是否已成功探测并启用 Intel `e1000` 网卡。
#[inline]
pub fn is_present() -> bool {
    NIC_PRESENT.load(Ordering::Acquire)
}

/// 返回 PCI Device ID（无网卡时为 0）。
#[inline]
pub fn device_id() -> u16 {
    NIC_DEVICE_ID.load(Ordering::Acquire)
}

/// 查询硬件链路状态（`STATUS.LU`）。
pub fn link_up() -> bool {
    if !is_present() {
        return false;
    }
    let guard = E1000.lock();
    match guard.as_ref() {
        Some(st) => unsafe { (mmio_read(st.mmio_base, REG_STATUS) & STATUS_LU) != 0 },
        None => false,
    }
}

/// 返回网卡 6 字节 MAC 地址（无网卡时全 0）。
pub fn mac_addr() -> [u8; 6] {
    if !is_present() {
        return [0; 6];
    }
    E1000.lock().as_ref().map_or([0; 6], |st| st.mac)
}

/// 累计已发送数据帧数。
#[inline]
pub fn tx_packets() -> u64 {
    TX_PACKETS.load(Ordering::Relaxed)
}

/// 累计已接收有效数据帧数。
#[inline]
pub fn rx_packets() -> u64 {
    RX_PACKETS.load(Ordering::Relaxed)
}

/// 累计处理的 `e1000` 硬件中断次数。
#[inline]
pub fn irq_count() -> u64 {
    E1000_IRQ_COUNT.load(Ordering::Acquire)
}

/// 返回 `e1000` 中断投递模式标签（`"MSI"` / `"IOAPIC-INTx"` / `"Poll"`）。
#[inline]
pub fn irq_mode_label() -> &'static str {
    match E1000_IRQ_MODE.load(Ordering::Acquire) {
        IRQ_MODE_MSI => "MSI",
        IRQ_MODE_IOAPIC_INTX => "IOAPIC-INTx",
        _ => "Poll",
    }
}

/// 返回 `e1000` 是否已启用硬件中断投递。
#[inline]
pub fn irq_enabled() -> bool {
    E1000_IRQ_MODE.load(Ordering::Acquire) != IRQ_MODE_POLL
}

/// 返回 `e1000` IOAPIC INTx 路由的 GSI 编号（MSI 或 Poll 模式下为 0）。
#[inline]
#[allow(dead_code)]
pub fn irq_gsi() -> u32 {
    E1000_IRQ_GSI.load(Ordering::Acquire)
}

/// IDT 向量 `0x45` (`VEC_IRQ_E1000`) 硬件中断上半部（零锁、读 `ICR` 立即清除电平中断源，必须在 `apic::eoi()` 前调用）。
///
/// 返回 `true` 表示确实捕获到有效网卡中断事件并已推进 `NET_IRQ_EVENT_SEQ`，需要 `apic::eoi()` 后唤醒等待任务。
pub fn on_irq() -> bool {
    let base = E1000_MMIO_BASE.load(Ordering::Acquire);
    if base == 0 {
        return false;
    }
    // 读 ICR 自动清除网卡中断状态并释放 Legacy INTx 电平，杜绝电平触发中断风暴
    let icr = unsafe { mmio_read(base, REG_ICR) };
    if icr == 0 {
        return false;
    }
    E1000_IRQ_COUNT.fetch_add(1, Ordering::Relaxed);
    crate::net::notify_rx_irq();
    true
}

/// 发送单帧以太网数据（不含 FCS，硬件自动补齐 60 B 最小帧并附加 CRC）。
#[allow(dead_code)]
pub fn send_frame(frame: &[u8]) -> Result<(), &'static str> {
    send_frame_parts(&[frame])
}

/// 零栈中转多段聚合并发送单帧以太网数据（直接拷贝各层头部与载荷到 TX DMA 缓冲）。
pub fn send_frame_parts(parts: &[&[u8]]) -> Result<(), &'static str> {
    if !is_present() {
        return Err("e1000 not present");
    }
    let mut total_len = 0usize;
    for p in parts {
        total_len = total_len.saturating_add(p.len());
    }
    if total_len == 0 || total_len > MAX_ETH_FRAME {
        return Err("invalid ethernet frame length");
    }

    const MAX_TX_ATTEMPTS: usize = 64;
    for attempt in 0..MAX_TX_ATTEMPTS {
        let sent = {
            let mut guard = E1000.lock();
            let Some(st) = guard.as_mut() else {
                return Err("e1000 not initialized");
            };

            let idx = st.tx_tail;
            unsafe {
                let desc = st.tx_desc_va.add(idx);
                fence(Ordering::SeqCst);
                if (read_volatile(&(*desc).status) & TX_STATUS_DD) != 0 {
                    let dst = st.tx_bufs_va.add(idx * DMA_BUF_SIZE);
                    let mut off = 0usize;
                    for p in parts {
                        if !p.is_empty() {
                            core::ptr::copy_nonoverlapping(p.as_ptr(), dst.add(off), p.len());
                            off += p.len();
                        }
                    }

                    write_volatile(&mut (*desc).length, total_len as u16);
                    write_volatile(&mut (*desc).cso, 0);
                    write_volatile(&mut (*desc).cmd, TX_CMD_EOP | TX_CMD_IFCS | TX_CMD_RS);
                    write_volatile(&mut (*desc).status, 0);
                    write_volatile(&mut (*desc).css, 0);
                    write_volatile(&mut (*desc).special, 0);
                    fence(Ordering::SeqCst);

                    st.tx_tail = (idx + 1) % TX_RING_LEN;
                    mmio_write(st.mmio_base, REG_TDT, st.tx_tail as u32);
                    true
                } else {
                    false
                }
            }
        };

        if sent {
            TX_PACKETS.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }

        // TX 环满时已先释放 IrqSpinLock 恢复 IF=1，有界退避后重试，绝不长时间关中断自旋；
        // 若当前任务自身正处于 `net::poll()` 轮询上下文，仅短自旋退避而不调用 `wait_brief()` 持锁休眠。
        if attempt + 1 < MAX_TX_ATTEMPTS {
            if crate::arch::are_interrupts_enabled()
                && crate::sync::spinlock::irq_disable_depth() == 0
                && !crate::net::is_in_net_poll()
            {
                crate::net::wait_brief();
            } else {
                for _ in 0..64 {
                    core::hint::spin_loop();
                }
            }
        }
    }

    Err("e1000 TX ring full")
}

/// 从 RX 描述符环非阻塞取出单帧数据并立即归还描述符；持锁极短，释放锁后再交由协议栈处理。
pub fn recv_frame(out: &mut [u8]) -> Option<usize> {
    if !is_present() || out.is_empty() {
        return None;
    }

    let mut guard = E1000.lock();
    let st = guard.as_mut()?;

    unsafe {
        for _ in 0..RX_RING_LEN {
            fence(Ordering::SeqCst);
            let idx = st.rx_cur;
            let desc = st.rx_desc_va.add(idx);
            let status = read_volatile(&(*desc).status);
            if (status & RX_STATUS_DD) == 0 {
                return None;
            }

            let errors = read_volatile(&(*desc).errors);
            let length = read_volatile(&(*desc).length) as usize;

            let is_eop = (status & RX_STATUS_EOP) != 0;
            let mut copied: Option<usize> = None;
            if st.dropping_frag {
                // 持续丢弃超长/多分片残余描述符直至 EOP，防止碎片泄漏到下一有效帧
                if is_eop {
                    st.dropping_frag = false;
                }
            } else if !is_eop {
                st.dropping_frag = true;
            } else if errors == 0
                && (14..=1518).contains(&length)
                && length <= DMA_BUF_SIZE
                && length <= out.len()
            {
                let src = st.rx_bufs_va.add(idx * DMA_BUF_SIZE);
                core::ptr::copy_nonoverlapping(src, out.as_mut_ptr(), length);
                copied = Some(length);
            }

            write_volatile(&mut (*desc).length, 0);
            write_volatile(&mut (*desc).checksum, 0);
            write_volatile(&mut (*desc).status, 0);
            write_volatile(&mut (*desc).errors, 0);
            write_volatile(&mut (*desc).special, 0);
            fence(Ordering::SeqCst);

            st.rx_cur = (idx + 1) % RX_RING_LEN;
            mmio_write(st.mmio_base, REG_RDT, idx as u32);

            if let Some(n) = copied {
                RX_PACKETS.fetch_add(1, Ordering::Relaxed);
                return Some(n);
            }
        }
    }
    None
}

struct RxScratchCell(UnsafeCell<[u8; MAX_RX_ETH_FRAME_BUF]>);

// SAFETY: `RX_SCRATCH` 的独占可变访问严格由 `RX_SCRATCH_BUSY` 的 `AcqRel` CAS 与 `Release` 归还守卫序列化。
unsafe impl Sync for RxScratchCell {}

static RX_SCRATCH: RxScratchCell = RxScratchCell(UnsafeCell::new([0u8; MAX_RX_ETH_FRAME_BUF]));
static RX_SCRATCH_BUSY: AtomicBool = AtomicBool::new(false);

enum RxScratchBuf {
    Static,
    Heap(Vec<u8>),
}

impl RxScratchBuf {
    #[inline]
    fn acquire() -> Option<Self> {
        if RX_SCRATCH_BUSY
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            Some(Self::Static)
        } else {
            let mut fallback = Vec::new();
            fallback.try_reserve_exact(MAX_RX_ETH_FRAME_BUF).ok()?;
            fallback.resize(MAX_RX_ETH_FRAME_BUF, 0);
            Some(Self::Heap(fallback))
        }
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        match self {
            // SAFETY: 当前 `RxScratchBuf::Static` 实例独占持有 `RX_SCRATCH_BUSY == true` 租约。
            Self::Static => unsafe { &mut *RX_SCRATCH.0.get() },
            Self::Heap(v) => v.as_mut_slice(),
        }
    }
}

impl Drop for RxScratchBuf {
    #[inline]
    fn drop(&mut self) {
        if matches!(self, Self::Static) {
            RX_SCRATCH_BUSY.store(false, Ordering::Release);
        }
    }
}

/// 轮询排空当前已到达的 RX 数据帧（单次最多 `RX_RING_LEN` 帧防报文风暴饿死；
/// 使用 `.bss` 无锁租借暂存区消除 2048 B 栈上大数组，全程保持 `IF` 状态不关中断）。
#[inline(never)]
pub fn poll_rx<F>(mut on_frame: F) -> usize
where
    F: FnMut(&[u8]),
{
    if !is_present() {
        return 0;
    }
    let Some(mut scratch) = RxScratchBuf::acquire() else {
        return 0;
    };
    let buf = scratch.as_mut_slice();
    let mut count = 0usize;
    while count < RX_RING_LEN {
        match recv_frame(buf) {
            Some(n) => {
                on_frame(&buf[..n]);
                count += 1;
            }
            None => break,
        }
    }
    count
}

/// 仅限 `qemu-test`：`.bss` RX 暂存槽与堆回退白盒租约句柄。
#[cfg(feature = "qemu-test")]
pub struct DebugRxScratchLease(RxScratchBuf);

#[cfg(feature = "qemu-test")]
impl DebugRxScratchLease {
    pub fn is_static(&self) -> bool {
        matches!(self.0, RxScratchBuf::Static)
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        self.0.as_mut_slice()
    }
}

#[cfg(feature = "qemu-test")]
pub fn debug_acquire_rx_scratch() -> Option<DebugRxScratchLease> {
    RxScratchBuf::acquire().map(DebugRxScratchLease)
}

#[cfg(feature = "qemu-test")]
pub fn debug_rx_scratch_is_busy() -> bool {
    RX_SCRATCH_BUSY.load(Ordering::Acquire)
}
