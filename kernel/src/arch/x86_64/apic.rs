//! x86_64 xAPIC (Local APIC)、IOAPIC 与已标定周期性 LAPIC 定时器驱动模块。
//!
//! 架构要点：
//! - 将 MADT 提供的 `lapic_phys` 与 `ioapic_phys` 映射到永久钉扎的 `PML4[480]` 专用强非缓存 (UC) MMIO 槽
//!   [`LAPIC_MMIO_VA`] 与 [`IOAPIC_MMIO_VA`]（`PRESENT | WRITABLE | NO_CACHE | WRITE_THROUGH | NO_EXECUTE`）；
//! - 启用 BSP xAPIC、屏蔽双 8259A PIC (`pic::disable_all()`)，并按 MADT ISO 覆盖规则编程 IOAPIC
//!   路由 ISA IRQ0 (PIT -> `0x20`) 与 ISA IRQ1 (PS/2 -> `0x21`) 至 BSP；
//! - 在开中断后基于 PIT 100 Hz 滴答窗口标定 `LAPIC_INIT_COUNT`，在 BSP 与全部 AP 上启动
//!   Periodic Mode LAPIC Timer（div-16，向量 `0x40`，~100 Hz）；
//! - 提供带 ICR Delivery Status (`bit 12`) 有界轮询与 `mfence` 屏障的 IPI 发送原语
//!   (`send_ipi`、`send_ipi_all_excluding_self`)；
//! - 若平台缺失 ACPI MADT/xAPIC，优雅保留 8259A PIC 兼容回退。

use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering, fence};

use crate::arch::{acpi, cpu, idt, percpu, pic, pit};
use crate::boot::MemoryRegion;
use crate::mm::addr::{IOAPIC_MMIO_VA, LAPIC_MMIO_VA, PAGE_SIZE_4K, PhysAddr, VirtAddr};
use crate::mm::vma::{self, VmaArea, VmaFlags, VmaKind};
use crate::mm::vmm::{self, PageFlags};
use crate::serial_println;
use crate::sync::IrqSpinLock;

/// `IA32_APIC_BASE` MSR 地址。
const IA32_APIC_BASE_MSR: u32 = 0x0000_001B;
/// `IA32_APIC_BASE` bit 10: x2APIC 模式位。
const IA32_APIC_BASE_X2APIC: u64 = 1 << 10;
/// `IA32_APIC_BASE` bit 11: APIC 全局使能位。
const IA32_APIC_BASE_ENABLE: u64 = 1 << 11;

// xAPIC 寄存器偏移（相对 LAPIC_MMIO_VA）
const LAPIC_REG_ID: usize = 0x020;
const LAPIC_REG_TPR: usize = 0x080;
const LAPIC_REG_EOI: usize = 0x0B0;
const LAPIC_REG_SVR: usize = 0x0F0;
const LAPIC_REG_ESR: usize = 0x280;
const LAPIC_REG_ICR_LOW: usize = 0x300;
const LAPIC_REG_ICR_HIGH: usize = 0x310;
const LAPIC_REG_LVT_TIMER: usize = 0x320;
const LAPIC_REG_TIMER_INITCNT: usize = 0x380;
const LAPIC_REG_TIMER_CURRCNT: usize = 0x390;
const LAPIC_REG_TIMER_DIV: usize = 0x3E0;

/// SVR 软件使能位（bit 8）。
const LAPIC_SVR_ENABLE: u32 = 1 << 8;
/// ICR Delivery Status 位（bit 12）：`1` 表示上一条 IPI 仍在发送中。
const LAPIC_ICR_PENDING: u32 = 1 << 12;
/// ICR Level = Assert (`bit 14`)。
const LAPIC_ICR_LEVEL_ASSERT: u32 = 1 << 14;
/// LVT Mask 位 (`bit 16`)。
const LAPIC_LVT_MASKED: u32 = 1 << 16;
/// LVT Timer Periodic 模式 (`0b01 << 17`)。
const LAPIC_TIMER_PERIODIC: u32 = 1 << 17;
/// LAPIC Timer 16 分频配置值。
const LAPIC_TIMER_DIV_16: u32 = 0x03;

/// 当 PIT 标定不可用或超时时的安全默认 LAPIC Timer 初值（约 ~10ms @ 1GHz/16）。
const DEFAULT_LAPIC_INIT_COUNT: u32 = 625_000;
/// ICR Delivery Status 有界等待迭代上限。
const ICR_WAIT_MAX_ITERS: u32 = 1_000_000;

// IOAPIC 间接寄存器窗口偏移
const IOAPIC_IOREGSEL: usize = 0x00;
const IOAPIC_IOWIN: usize = 0x10;
const IOAPIC_REG_VER: u32 = 0x01;
const IOAPIC_REDTBL_BASE: u32 = 0x10;

static APIC_ENABLED: AtomicBool = AtomicBool::new(false);
static IOAPIC_ENABLED: AtomicBool = AtomicBool::new(false);
static LAPIC_PHYS: AtomicU64 = AtomicU64::new(0);
static IOAPIC_PHYS: AtomicU64 = AtomicU64::new(0);
static IOAPIC_GSI_BASE: AtomicU32 = AtomicU32::new(0);
static BSP_LAPIC_ID: AtomicU32 = AtomicU32::new(0);
static LAPIC_INIT_COUNT: AtomicU32 = AtomicU32::new(DEFAULT_LAPIC_INIT_COUNT);
static MADT_LAPIC_COUNT: AtomicU32 = AtomicU32::new(1);

static IOAPIC_LOCK: IrqSpinLock<()> = IrqSpinLock::new(());

#[inline]
unsafe fn lapic_read(offset: usize) -> u32 {
    unsafe { read_volatile((LAPIC_MMIO_VA as usize + offset) as *const u32) }
}

#[inline]
unsafe fn lapic_write(offset: usize, val: u32) {
    unsafe { write_volatile((LAPIC_MMIO_VA as usize + offset) as *mut u32, val) }
}

#[inline]
unsafe fn ioapic_read_locked(reg: u32) -> u32 {
    unsafe {
        write_volatile((IOAPIC_MMIO_VA as usize + IOAPIC_IOREGSEL) as *mut u32, reg);
        read_volatile((IOAPIC_MMIO_VA as usize + IOAPIC_IOWIN) as *const u32)
    }
}

#[inline]
unsafe fn ioapic_write_locked(reg: u32, val: u32) {
    unsafe {
        write_volatile((IOAPIC_MMIO_VA as usize + IOAPIC_IOREGSEL) as *mut u32, reg);
        write_volatile((IOAPIC_MMIO_VA as usize + IOAPIC_IOWIN) as *mut u32, val);
    }
}

/// 查询 BSP 与系统是否已启用 xAPIC。
#[inline]
pub fn is_enabled() -> bool {
    APIC_ENABLED.load(Ordering::Acquire)
}

/// 查询 IOAPIC 是否已启用。
#[inline]
pub fn ioapic_is_enabled() -> bool {
    IOAPIC_ENABLED.load(Ordering::Acquire)
}

/// 返回映射的 Local APIC 物理基址（未启用时为 0）。
#[inline]
#[cfg_attr(feature = "qemu-test", allow(dead_code))]
pub fn lapic_phys() -> u64 {
    LAPIC_PHYS.load(Ordering::Acquire)
}

/// 返回映射的 IOAPIC 物理基址（未启用时为 0）。
#[inline]
#[cfg_attr(feature = "qemu-test", allow(dead_code))]
pub fn ioapic_phys() -> u64 {
    IOAPIC_PHYS.load(Ordering::Acquire)
}

/// 返回 BSP 的硬件 Local APIC ID。
#[inline]
#[allow(dead_code)]
pub fn bsp_lapic_id() -> u32 {
    BSP_LAPIC_ID.load(Ordering::Acquire)
}

/// 返回 ACPI MADT 中报告的可用 Local APIC 条目总数。
#[inline]
#[allow(dead_code)]
pub fn madt_lapic_count() -> u32 {
    MADT_LAPIC_COUNT.load(Ordering::Acquire)
}

/// 读取当前执行 CPU 的硬件 Local APIC ID。
#[inline]
#[allow(dead_code)]
pub fn current_lapic_id() -> u32 {
    if is_enabled() {
        unsafe { (lapic_read(LAPIC_REG_ID) >> 24) & 0xFF }
    } else {
        cpu::initial_apic_id()
    }
}

/// 向当前 CPU 的 Local APIC 发送中断结束信号（EOI）。
#[inline]
pub fn eoi() {
    if APIC_ENABLED.load(Ordering::Relaxed) {
        unsafe {
            lapic_write(LAPIC_REG_EOI, 0);
        }
    }
}

/// 启用当前 CPU 的本地 xAPIC（检查/置位 `IA32_APIC_BASE.EN`、设置 SVR=`0x1FF`、TPR=0、清 ESR）。
fn enable_local_xapic() -> bool {
    unsafe {
        let mut apic_base = cpu::rdmsr(IA32_APIC_BASE_MSR);
        if (apic_base & IA32_APIC_BASE_X2APIC) != 0 {
            serial_println!("[APIC] Hardware is in x2APIC mode; xAPIC MMIO unavailable");
            return false;
        }
        if (apic_base & IA32_APIC_BASE_ENABLE) == 0 {
            apic_base |= IA32_APIC_BASE_ENABLE;
            cpu::wrmsr(IA32_APIC_BASE_MSR, apic_base);
        }
        // 清零 TPR 以接收全部外部与 IPI 向量
        lapic_write(LAPIC_REG_TPR, 0);
        // 启用软件 xAPIC 并设置伪中断向量 0xFF
        lapic_write(LAPIC_REG_SVR, LAPIC_SVR_ENABLE | (idt::VEC_APIC_SPURIOUS as u32));
        // 连续两次写 0 清零 ESR（Intel SDM 10.5.3）
        lapic_write(LAPIC_REG_ESR, 0);
        lapic_write(LAPIC_REG_ESR, 0);
        // 初始屏蔽本地 LVT 定时器，等待标定后统一启动
        lapic_write(
            LAPIC_REG_LVT_TIMER,
            LAPIC_LVT_MASKED | (idt::VEC_LAPIC_TIMER as u32),
        );
        lapic_write(LAPIC_REG_TIMER_INITCNT, 0);
    }
    true
}

/// 将单条 ISA IRQ 按 MADT ISO 覆盖规则编程到 IOAPIC 重定向表，路由至目标 `dest_lapic_id`。
fn route_isa_irq(madt: &acpi::MadtInfo, isa_irq: u8, vector: u8, dest_lapic_id: u32) -> bool {
    let (gsi, flags) = madt.resolve_isa_irq(isa_irq);
    if gsi < madt.ioapic_gsi_base {
        return false;
    }
    let pin = gsi - madt.ioapic_gsi_base;
    let _guard = IOAPIC_LOCK.lock();
    let max_redir = unsafe { (ioapic_read_locked(IOAPIC_REG_VER) >> 16) & 0xFF };
    if pin > max_redir {
        return false;
    }

    let polarity_bits = flags & 0x03;
    let trigger_bits = (flags >> 2) & 0x03;
    let mut low: u32 = vector as u32; // Delivery Mode = Fixed (000), Dest Mode = Physical (0), Masked = 0
    if polarity_bits == 0x03 {
        low |= 1 << 13; // Active Low
    }
    if trigger_bits == 0x03 {
        low |= 1 << 15; // Level Triggered
    }
    let high: u32 = (dest_lapic_id & 0xFF) << 24;

    let reg_low = IOAPIC_REDTBL_BASE + pin * 2;
    let reg_high = reg_low + 1;
    unsafe {
        // 先写高 32 位目标 APIC ID，再写低 32 位解屏蔽，避免竞态
        ioapic_write_locked(reg_high, high);
        ioapic_write_locked(reg_low, low);
    }
    true
}

/// 在 BSP 上解析 ACPI MADT、映射强 UC xAPIC/IOAPIC MMIO、屏蔽 8259A PIC 并路由 IRQ0/IRQ1。
///
/// 返回 `true` 表示 xAPIC + IOAPIC 已成功接管外部中断；返回 `false` 时系统安全保留 8259A PIC。
pub fn init_bsp(memory_regions: &[MemoryRegion]) -> bool {
    if !cpu::features().apic {
        serial_println!("[APIC] CPUID reports no on-chip APIC; keeping 8259A PIC fallback");
        return false;
    }

    let Some(madt) = acpi::parse_madt(memory_regions) else {
        serial_println!("[APIC] ACPI MADT unavailable; keeping 8259A PIC fallback");
        return false;
    };

    let uc_flags = PageFlags::PRESENT
        | PageFlags::WRITABLE
        | PageFlags::NO_CACHE
        | PageFlags::WRITE_THROUGH
        | PageFlags::NO_EXECUTE;
    let k_pml4 = vmm::kernel_pml4_phys();

    if vmm::map_4k_in(
        k_pml4,
        VirtAddr::new(LAPIC_MMIO_VA),
        PhysAddr::new(madt.lapic_phys),
        uc_flags,
    )
    .is_err()
    {
        serial_println!("[APIC] Failed to map LAPIC MMIO; keeping 8259A PIC fallback");
        return false;
    }

    if vmm::map_4k_in(
        k_pml4,
        VirtAddr::new(IOAPIC_MMIO_VA),
        PhysAddr::new(madt.ioapic_phys),
        uc_flags,
    )
    .is_err()
    {
        let _ = vmm::unmap_4k_in(k_pml4, VirtAddr::new(LAPIC_MMIO_VA));
        serial_println!("[APIC] Failed to map IOAPIC MMIO; keeping 8259A PIC fallback");
        return false;
    }

    let _ = vma::insert(VmaArea {
        start: LAPIC_MMIO_VA,
        end: LAPIC_MMIO_VA + PAGE_SIZE_4K,
        kind: VmaKind::Mmio,
        flags: VmaFlags::READ | VmaFlags::WRITE,
        name: "apic.lapic.mmio",
    });
    let _ = vma::insert(VmaArea {
        start: IOAPIC_MMIO_VA,
        end: IOAPIC_MMIO_VA + PAGE_SIZE_4K,
        kind: VmaKind::Mmio,
        flags: VmaFlags::READ | VmaFlags::WRITE,
        name: "apic.ioapic.mmio",
    });

    if !enable_local_xapic() {
        let _ = vmm::unmap_4k_in(k_pml4, VirtAddr::new(IOAPIC_MMIO_VA));
        let _ = vmm::unmap_4k_in(k_pml4, VirtAddr::new(LAPIC_MMIO_VA));
        let _ = vma::remove(IOAPIC_MMIO_VA);
        let _ = vma::remove(LAPIC_MMIO_VA);
        return false;
    }

    let bsp_id = unsafe { (lapic_read(LAPIC_REG_ID) >> 24) & 0xFF };
    BSP_LAPIC_ID.store(bsp_id, Ordering::Release);
    percpu::update_bsp_lapic_id(bsp_id);

    // 屏蔽 IOAPIC 全部重定向表项，再按 MADT ISO 路由 ISA IRQ0 (0x20) 与 IRQ1 (0x21)
    {
        let _guard = IOAPIC_LOCK.lock();
        let max_redir = unsafe { (ioapic_read_locked(IOAPIC_REG_VER) >> 16) & 0xFF };
        for pin in 0..=max_redir {
            let reg_low = IOAPIC_REDTBL_BASE + pin * 2;
            let reg_high = reg_low + 1;
            unsafe {
                ioapic_write_locked(reg_low, LAPIC_LVT_MASKED);
                ioapic_write_locked(reg_high, 0);
            }
        }
    }

    let irq0_ok = route_isa_irq(&madt, 0, pic::PIC1_OFFSET, bsp_id);
    let irq1_ok = route_isa_irq(&madt, 1, pic::PIC1_OFFSET + 1, bsp_id);
    // 路由 ISA IRQ3 (COM2 0x2F8 -> 0x23) 供 128 KiB 中断驱动宿主机 Broker 协议通道使用
    let _irq3_ok = route_isa_irq(&madt, 3, pic::PIC1_OFFSET + 3, bsp_id);
    // 同步路由 ISA IRQ12 (PS/2 AUX -> 0x2C) 以兜底排空虚拟机偶发注入的鼠标字节，防单字节 0x60 缓冲锁死 IRQ1
    let _irq12_ok = route_isa_irq(&madt, 12, pic::PIC2_OFFSET + 4, bsp_id);
    if !irq0_ok {
        serial_println!("[APIC] Failed to route ISA IRQ0 via IOAPIC; keeping 8259A PIC fallback");
        let _ = vmm::unmap_4k_in(k_pml4, VirtAddr::new(IOAPIC_MMIO_VA));
        let _ = vmm::unmap_4k_in(k_pml4, VirtAddr::new(LAPIC_MMIO_VA));
        let _ = vma::remove(IOAPIC_MMIO_VA);
        let _ = vma::remove(LAPIC_MMIO_VA);
        return false;
    }

    // 屏蔽 8259A 主/从 PIC 全部外部中断线，由 xAPIC + IOAPIC 正式接管
    pic::disable_all();

    LAPIC_PHYS.store(madt.lapic_phys, Ordering::Release);
    IOAPIC_PHYS.store(madt.ioapic_phys, Ordering::Release);
    IOAPIC_GSI_BASE.store(madt.ioapic_gsi_base, Ordering::Release);
    MADT_LAPIC_COUNT.store(madt.madt_lapic_count.max(1), Ordering::Release);
    IOAPIC_ENABLED.store(true, Ordering::Release);
    APIC_ENABLED.store(true, Ordering::Release);

    let (irq0_gsi, _) = madt.resolve_isa_irq(0);
    let (irq1_gsi, _) = madt.resolve_isa_irq(1);
    serial_println!(
        "[VexelOS] APIC: xAPIC={:#x} (bsp_id={}) IOAPIC={:#x} (id={}, gsi_base={}) IRQ0->GSI{} IRQ1->GSI{} (irq1_ok={}, madt_cpus={})",
        madt.lapic_phys,
        bsp_id,
        madt.ioapic_phys,
        madt.ioapic_id,
        madt.ioapic_gsi_base,
        irq0_gsi,
        irq1_gsi,
        irq1_ok,
        madt.madt_lapic_count
    );
    true
}

/// 启动当前 CPU 的周期性 LAPIC 定时器（div-16，向量 `0x40`，周期约 10 ms / 100 Hz）。
pub fn start_periodic_timer() {
    if !is_enabled() {
        return;
    }
    let init_cnt = LAPIC_INIT_COUNT.load(Ordering::Acquire).max(1_000);
    unsafe {
        lapic_write(LAPIC_REG_TIMER_DIV, LAPIC_TIMER_DIV_16);
        lapic_write(
            LAPIC_REG_LVT_TIMER,
            LAPIC_TIMER_PERIODIC | (idt::VEC_LAPIC_TIMER as u32),
        );
        lapic_write(LAPIC_REG_TIMER_INITCNT, init_cnt);
    }
}

/// 在开中断后的 BSP 上利用 PIT (`pit::ticks()`) 标定 LAPIC 定时器每 10 ms 计数值并启动 BSP 周期定时器。
pub fn calibrate_and_start_bsp_timer() {
    if !is_enabled() {
        return;
    }

    let mut calibrated = DEFAULT_LAPIC_INIT_COUNT;
    let mut cal_ok = false;

    unsafe {
        lapic_write(LAPIC_REG_TIMER_DIV, LAPIC_TIMER_DIV_16);
        lapic_write(
            LAPIC_REG_LVT_TIMER,
            LAPIC_LVT_MASKED | (idt::VEC_LAPIC_TIMER as u32),
        );
        lapic_write(LAPIC_REG_TIMER_INITCNT, 0);
    }

    // 对齐至 PIT tick 边沿，采样 4 个 PIT tick (40 ms) 内的 LAPIC 递减计数
    if pit::wait_ticks(1) {
        let start_pit = pit::ticks();
        unsafe {
            lapic_write(LAPIC_REG_TIMER_INITCNT, u32::MAX);
        }
        let waited = pit::wait_ticks(4);
        let remaining = unsafe { lapic_read(LAPIC_REG_TIMER_CURRCNT) };
        let end_pit = pit::ticks();
        unsafe {
            lapic_write(LAPIC_REG_TIMER_INITCNT, 0);
        }
        let elapsed_pit = end_pit.saturating_sub(start_pit);
        let elapsed_lapic = (u32::MAX.saturating_sub(remaining)) as u64;
        if waited && elapsed_pit > 0 && elapsed_lapic >= elapsed_pit {
            let per_10ms = (elapsed_lapic / elapsed_pit).clamp(1_000, 500_000_000) as u32;
            calibrated = per_10ms;
            cal_ok = true;
        }
    }

    LAPIC_INIT_COUNT.store(calibrated, Ordering::Release);
    start_periodic_timer();
    serial_println!(
        "[VexelOS] LAPIC Timer: calibrated={} ticks/10ms (div=16, vec={:#x}, pit_cal={})",
        calibrated,
        idt::VEC_LAPIC_TIMER,
        cal_ok
    );
}

/// 在 AP 上启用本地 xAPIC 并启动与 BSP 同频的周期性 LAPIC 定时器（向量 `0x40`）。
pub fn init_ap(_cpu_id: usize) {
    if !is_enabled() {
        return;
    }
    let _ = enable_local_xapic();
    start_periodic_timer();
}

/// 有界等待 xAPIC ICR Delivery Status (`bit 12`) 清零。
#[inline]
fn wait_icr_idle() {
    for _ in 0..ICR_WAIT_MAX_ITERS {
        let low = unsafe { lapic_read(LAPIC_REG_ICR_LOW) };
        if (low & LAPIC_ICR_PENDING) == 0 {
            return;
        }
        core::hint::spin_loop();
    }
}

/// 在已关中断上下文中向指定 8-bit xAPIC `dest_lapic_id` 发送单播固定向量 IPI。
#[inline]
unsafe fn send_ipi_raw_unlocked(dest_lapic_id: u32, vector: u8) {
    if dest_lapic_id > 0xFF {
        return;
    }
    wait_icr_idle();
    fence(Ordering::SeqCst);
    unsafe {
        lapic_write(LAPIC_REG_ICR_HIGH, (dest_lapic_id & 0xFF) << 24);
        lapic_write(LAPIC_REG_ICR_LOW, (vector as u32) | LAPIC_ICR_LEVEL_ASSERT);
    }
    wait_icr_idle();
    fence(Ordering::SeqCst);
}

/// 向指定 `dest_lapic_id` 发送单播固定向量 IPI。
#[allow(dead_code)]
pub fn send_ipi(dest_lapic_id: u32, vector: u8) {
    if !is_enabled() || dest_lapic_id > 0xFF {
        return;
    }
    crate::sync::irq_disable_push();
    unsafe {
        send_ipi_raw_unlocked(dest_lapic_id, vector);
    }
    crate::sync::irq_disable_pop();
}

/// 向除当前 CPU 外的全部已纳管在线核心（`0..MAX_CPUS` 且 `pcpu.online`）逐核单播发送固定向量 IPI，
/// 杜绝硬件 `ALL_EXCL_SELF` 物理总线广播在 `> MAX_CPUS` 机器上误击未引导核心。
pub fn send_ipi_all_excluding_self(vector: u8) {
    if !is_enabled() {
        return;
    }
    crate::sync::irq_disable_push();
    let self_id = percpu::current_cpu_id();
    for cpu_id in 0..percpu::MAX_CPUS {
        if cpu_id == self_id {
            continue;
        }
        if let Some(pcpu) = percpu::get(cpu_id)
            && pcpu.online.load(Ordering::Acquire)
        {
            unsafe {
                send_ipi_raw_unlocked(pcpu.lapic_id, vector);
            }
        }
    }
    crate::sync::irq_disable_pop();
}

/// Panic / 致命 IST (`#MC`/`#DF`) 专用无 `GS_BASE` 依赖单播 IPI 停机路径：
/// 仅执行裸 `cli` 并直接读取本地 xAPIC `LAPIC_REG_ID` 跳过自身，仅向 `0..MAX_CPUS` 中已纳管在线兄弟核单播发送 IPI。
pub fn send_ipi_all_excluding_self_panic(vector: u8) {
    crate::arch::cli();
    if !is_enabled() {
        return;
    }
    let self_lapic_id = unsafe { (lapic_read(LAPIC_REG_ID) >> 24) & 0xFF };
    for cpu_id in 0..percpu::MAX_CPUS {
        if let Some(pcpu) = percpu::get(cpu_id)
            && pcpu.online.load(Ordering::Acquire)
            && pcpu.lapic_id != self_lapic_id
        {
            unsafe {
                send_ipi_raw_unlocked(pcpu.lapic_id, vector);
            }
        }
    }
}

/// 通过 IOAPIC 路由一条 PCI Legacy INTx 外部中断（Active-Low、Level-Triggered、Fixed 物理目标至 `dest_lapic_id`）。
///
/// 重要：中断服务程序必须在调用 [`eoi`] **之前** 清除设备中断状态寄存器，防止电平触发中断风暴。
pub fn ioapic_route_pci_irq(gsi: u32, vector: u8, dest_lapic_id: u32) -> bool {
    if !is_enabled() || !ioapic_is_enabled() {
        return false;
    }
    let gsi_base = IOAPIC_GSI_BASE.load(Ordering::Acquire);
    if gsi < gsi_base {
        return false;
    }
    let pin = gsi - gsi_base;
    let _guard = IOAPIC_LOCK.lock();
    let max_redir = unsafe { (ioapic_read_locked(IOAPIC_REG_VER) >> 16) & 0xFF };
    if pin > max_redir {
        return false;
    }

    let reg_low = IOAPIC_REDTBL_BASE + pin * 2;
    let reg_high = reg_low + 1;
    // 防冲突保护：若目标 GSI 已被其他设备解屏蔽并绑定至不同中断向量，拒绝劫持并安全降级回 Poll
    let cur_low = unsafe { ioapic_read_locked(reg_low) };
    if (cur_low & LAPIC_LVT_MASKED) == 0 && (cur_low & 0xFF) != (vector as u32) {
        return false;
    }

    // Delivery Mode = Fixed (000), Dest Mode = Physical (0), Polarity = Active Low (bit 13),
    // Trigger Mode = Level (bit 15), Masked = 0 (bit 16 = 0)
    let low: u32 = (vector as u32) | (1 << 13) | (1 << 15);
    let high: u32 = (dest_lapic_id & 0xFF) << 24;

    unsafe {
        ioapic_write_locked(reg_high, high);
        ioapic_write_locked(reg_low, low);
    }
    true
}

/// 屏蔽指定 GSI 对应的 IOAPIC 重定向表项（用于驱动初始化回滚）。
pub fn ioapic_mask_gsi(gsi: u32) {
    if !is_enabled() || !ioapic_is_enabled() {
        return;
    }
    let gsi_base = IOAPIC_GSI_BASE.load(Ordering::Acquire);
    if gsi < gsi_base {
        return;
    }
    let pin = gsi - gsi_base;
    let _guard = IOAPIC_LOCK.lock();
    let max_redir = unsafe { (ioapic_read_locked(IOAPIC_REG_VER) >> 16) & 0xFF };
    if pin > max_redir {
        return;
    }
    let reg_low = IOAPIC_REDTBL_BASE + pin * 2;
    unsafe {
        let cur = ioapic_read_locked(reg_low);
        ioapic_write_locked(reg_low, cur | LAPIC_LVT_MASKED);
    }
}
