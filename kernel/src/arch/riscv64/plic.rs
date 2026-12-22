//! QEMU `virt` SiFive PLIC (`0x0C00_0000`) 外部中断控制器驱动与 `apic` 跨架构兼容门面。
//!
//! 关键硬件约定（QEMU `virt` `sifive,plic-1.0.0`）：
//! - 每个 hart 拥有两个 PLIC Context：M-mode = `2 * hartid`，**S-mode = `2 * hartid + 1`**；
//! - Priority 寄存器：`0x0C00_0000 + irq * 4`（`irq >= 1`，优先级 `1..=7`，`0` 禁用）；
//! - Enable 位图：`0x0C00_2000 + ctx * 0x80 + (irq / 32) * 4`；
//! - Context Threshold：`0x0C20_0000 + ctx * 0x1000`；
//! - Context Claim / Complete：`0x0C20_0000 + ctx * 0x1000 + 4`；
//! - 关键中断源：UART0 (`ns16550a`) = IRQ `10`；PCIe INTx 共享线 = IRQ `32..=35`
//!   （`(slot + pin - 1) % 4 + 32`，支持 AHCI + e1000 共享中断轮询分发）。

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::arch::riscv64::csr;
use crate::mm::addr::{
    PAGE_SIZE_4K, PhysAddr, RV64_PLIC_CTX_MMIO_VA, RV64_PLIC_ENABLE_MMIO_VA, RV64_PLIC_PRIO_MMIO_VA,
    VirtAddr,
};
use crate::mm::vmm::{self, PageFlags};

/// QEMU `virt` PLIC 物理基址。
pub const PLIC_PHYS_BASE: u64 = 0x0C00_0000;
const PLIC_ENABLE_PHYS: u64 = PLIC_PHYS_BASE + 0x0000_2000;
const PLIC_CTX_PHYS: u64 = PLIC_PHYS_BASE + 0x0020_0000;
/// 覆盖最多 16 个 hart（32 个 M/S 上下文 = 32 页 = 128 KiB）。
const PLIC_MAX_CONTEXTS: usize = 32;

/// QEMU `virt` UART0 (`ns16550a`) PLIC IRQ 号。
pub const IRQ_UART0: u32 = 10;
/// QEMU `virt` PCIe INTx 共享线 PLIC IRQ 区间 (`32..=35`)。
pub const IRQ_PCI_BASE: u32 = 32;
pub const IRQ_PCI_END: u32 = 35;

static PLIC_ENABLED: AtomicBool = AtomicBool::new(false);
static BSP_HART_ID: AtomicU32 = AtomicU32::new(0);
static EXTERNAL_IRQ_COUNT: AtomicU64 = AtomicU64::new(0);

/// 计算指定硬件 Hart ID 对应的 PLIC S-mode Context 索引（QEMU `virt` 约定：`2 * hartid + 1`）。
#[inline]
pub const fn smode_context(hart_id: u32) -> usize {
    (hart_id as usize) * 2 + 1
}

/// 映射 PLIC 关键 MMIO 区域并初始化 BSP S-mode Context（开启 UART IRQ 10 与 `SIE.SEIE`）。
pub fn init_bsp(bsp_hart_id: u32) -> bool {
    BSP_HART_ID.store(bsp_hart_id, Ordering::Release);

    let mmio_flags =
        PageFlags::PRESENT | PageFlags::WRITABLE | PageFlags::NO_CACHE | PageFlags::NO_EXECUTE;
    let k_root = vmm::kernel_pml4_phys();

    if vmm::map_4k_in(
        k_root,
        VirtAddr::new(RV64_PLIC_PRIO_MMIO_VA),
        PhysAddr::new(PLIC_PHYS_BASE),
        mmio_flags,
    )
    .is_err()
    {
        return false;
    }
    if vmm::map_4k_in(
        k_root,
        VirtAddr::new(RV64_PLIC_ENABLE_MMIO_VA),
        PhysAddr::new(PLIC_ENABLE_PHYS),
        mmio_flags,
    )
    .is_err()
    {
        return false;
    }
    for ctx in 0..PLIC_MAX_CONTEXTS {
        let va = VirtAddr::new(RV64_PLIC_CTX_MMIO_VA + (ctx as u64) * PAGE_SIZE_4K);
        let pa = PhysAddr::new(PLIC_CTX_PHYS + (ctx as u64) * PAGE_SIZE_4K);
        if vmm::map_4k_in(k_root, va, pa, mmio_flags).is_err() {
            return false;
        }
    }

    let bsp_ctx = smode_context(bsp_hart_id);
    if bsp_ctx >= PLIC_MAX_CONTEXTS {
        return false;
    }

    // 设置 BSP S-mode Context 阈值为 0（放行全部优先级 >= 1 的外部中断）
    set_threshold(bsp_ctx, 0);
    PLIC_ENABLED.store(true, Ordering::Release);

    // 默认开启 UART0 接收中断 (IRQ 10)
    enable_irq_on_bsp(IRQ_UART0);
    unsafe {
        csr::set_sie(csr::SIE_SEIE);
    }
    true
}

/// 为 AP 核将自身 PLIC S-mode 阈值设为最高 (7) 屏蔽外部设备中断（外设中断集中路由至 BSP）。
pub fn init_ap(hart_id: u32) {
    if !PLIC_ENABLED.load(Ordering::Acquire) {
        return;
    }
    let ctx = smode_context(hart_id);
    if ctx < PLIC_MAX_CONTEXTS {
        set_threshold(ctx, 7);
    }
}

#[inline]
fn set_threshold(ctx: usize, threshold: u32) {
    if ctx >= PLIC_MAX_CONTEXTS {
        return;
    }
    let addr = RV64_PLIC_CTX_MMIO_VA + (ctx as u64) * PAGE_SIZE_4K;
    unsafe {
        core::ptr::write_volatile(addr as *mut u32, threshold);
    }
    crate::arch::mmio_fence();
}

/// 启用指定 PLIC IRQ 并路由至 BSP S-mode Context（优先级设为 1）。
pub fn enable_irq_on_bsp(irq: u32) -> bool {
    if !PLIC_ENABLED.load(Ordering::Acquire) || irq == 0 || irq >= 1024 {
        return false;
    }
    let bsp_ctx = smode_context(BSP_HART_ID.load(Ordering::Acquire));
    if bsp_ctx >= PLIC_MAX_CONTEXTS {
        return false;
    }
    unsafe {
        // 1. 设置中断源优先级 = 1
        let prio_ptr = (RV64_PLIC_PRIO_MMIO_VA + (irq as u64) * 4) as *mut u32;
        core::ptr::write_volatile(prio_ptr, 1);
        // 2. 置位 BSP S-mode Enable 位图对应 bit
        let word_idx = (irq / 32) as u64;
        let bit = 1u32 << (irq % 32);
        let en_ptr =
            (RV64_PLIC_ENABLE_MMIO_VA + (bsp_ctx as u64) * 0x80 + word_idx * 4) as *mut u32;
        let cur = core::ptr::read_volatile(en_ptr);
        core::ptr::write_volatile(en_ptr, cur | bit);
    }
    crate::arch::mmio_fence();
    true
}

/// 屏蔽指定 PLIC IRQ（清除 BSP S-mode Enable 位）。
pub fn disable_irq_on_bsp(irq: u32) {
    if !PLIC_ENABLED.load(Ordering::Acquire) || irq == 0 || irq >= 1024 {
        return;
    }
    let bsp_ctx = smode_context(BSP_HART_ID.load(Ordering::Acquire));
    if bsp_ctx >= PLIC_MAX_CONTEXTS {
        return;
    }
    unsafe {
        let word_idx = (irq / 32) as u64;
        let bit = 1u32 << (irq % 32);
        let en_ptr =
            (RV64_PLIC_ENABLE_MMIO_VA + (bsp_ctx as u64) * 0x80 + word_idx * 4) as *mut u32;
        let cur = core::ptr::read_volatile(en_ptr);
        core::ptr::write_volatile(en_ptr, cur & !bit);
    }
    crate::arch::mmio_fence();
}

#[inline]
fn claim(ctx: usize) -> u32 {
    let addr = RV64_PLIC_CTX_MMIO_VA + (ctx as u64) * PAGE_SIZE_4K + 4;
    unsafe { core::ptr::read_volatile(addr as *const u32) }
}

#[inline]
fn complete(ctx: usize, irq: u32) {
    let addr = RV64_PLIC_CTX_MMIO_VA + (ctx as u64) * PAGE_SIZE_4K + 4;
    unsafe {
        core::ptr::write_volatile(addr as *mut u32, irq);
    }
    crate::arch::mmio_fence();
}

/// SEIP (`scause = 1<<63 | 9`) 外部中断顶层处理程序：认领 -> 分发共享设备链 -> 完成 -> 唤醒等待者。
pub fn handle_external_irq() {
    if !PLIC_ENABLED.load(Ordering::Acquire) {
        return;
    }
    let hart_id = crate::arch::percpu::current().lapic_id;
    let ctx = smode_context(hart_id);
    if ctx >= PLIC_MAX_CONTEXTS {
        return;
    }

    // 限制单次循环上限，避免异常中断风暴饿死主线程
    for _ in 0..32 {
        let irq = claim(ctx);
        if irq == 0 {
            break;
        }
        EXTERNAL_IRQ_COUNT.fetch_add(1, Ordering::Relaxed);

        match irq {
            IRQ_UART0 => {
                // 排空 ns16550a RX FIFO 解除电平中断，再 complete 并唤醒输入等待者
                let got_rx = crate::serial::on_rx_irq();
                crate::arch::random::mix_entropy(0x5541_5254_0000_0000 | (irq as u64));
                complete(ctx, irq);
                if got_rx {
                    crate::sched::on_input_irq();
                }
            }
            IRQ_PCI_BASE..=IRQ_PCI_END => {
                // PCI INTx 4 条线在多个插槽间共享：依次轮询 AHCI 与 e1000 清设备中断源，再 complete
                let ahci_serviced = crate::drivers::ahci::on_irq();
                let e1000_wake = crate::drivers::e1000::on_irq();
                if ahci_serviced != 0 {
                    crate::arch::random::mix_entropy(
                        0x4148_4349_0000_0000 | (ahci_serviced as u64),
                    );
                }
                if e1000_wake {
                    crate::arch::random::mix_entropy(
                        0xE100_0000_0000_0000 | crate::drivers::e1000::irq_count(),
                    );
                }
                complete(ctx, irq);
                if ahci_serviced != 0 {
                    crate::drivers::ahci::wake_waiters(ahci_serviced);
                }
                if e1000_wake {
                    crate::net::wake_rx_waiters();
                }
            }
            _ => {
                complete(ctx, irq);
            }
        }
    }
}

// ============================================================================
// 跨架构 `apic::*` 兼容门面（供 `fs_crash.rs`、`smp_sched.rs`、`shell.rs` 无缝复用）
// ============================================================================

#[inline]
pub fn is_enabled() -> bool {
    PLIC_ENABLED.load(Ordering::Acquire)
}

#[inline]
pub fn ioapic_is_enabled() -> bool {
    PLIC_ENABLED.load(Ordering::Acquire)
}

#[inline]
#[allow(dead_code)]
pub fn bsp_lapic_id() -> u32 {
    BSP_HART_ID.load(Ordering::Acquire)
}

#[inline]
#[allow(dead_code)]
pub fn lapic_phys() -> u64 {
    PLIC_PHYS_BASE
}

#[inline]
#[allow(dead_code)]
pub fn ioapic_phys() -> u64 {
    PLIC_PHYS_BASE
}

#[inline]
#[allow(dead_code)]
pub fn eoi() {}

#[inline]
#[allow(dead_code)]
pub fn ioapic_route_pci_irq(gsi: u32, _vector: u8, _dest_hart: u32) -> bool {
    enable_irq_on_bsp(gsi)
}

#[inline]
#[allow(dead_code)]
pub fn ioapic_mask_gsi(gsi: u32) {
    disable_irq_on_bsp(gsi);
}

#[inline]
#[allow(dead_code)]
pub fn send_ipi_all_excluding_self(vector: u8) {
    crate::arch::riscv64::smp::send_ipi_all_excluding_self(vector);
}
