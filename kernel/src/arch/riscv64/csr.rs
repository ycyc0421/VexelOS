//! RISC-V 64 S-mode CSR 访问原语与跨架构 `cpu` 兼容门面。
//!
//! 关键安全契约：
//! - BSP 与每个 AP 启动早期均执行 `csrw scounteren, 7` 放行 U-mode `rdcycle`/`rdtime`/`rdinstret`；
//! - 清零 `sstatus.FS` (`[14:13] = 00 Off`) 永久关闭硬件 FPU，确保任何违规浮点指令确定性触发
//!   非法指令异常（`scause = 2` -> `-4 SIGILL`），满足零浮点状态上下文切换契约；
//! - 保持 `sstatus.SUM = 0`，在硬件层阻止 S-mode 直接读写 U-mode 用户页（所有 `uaccess` 经 HHDM 物理直映）。

use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};

use crate::arch::riscv64::sbi;
use crate::sync::IrqSpinLock;

/// `sstatus.SIE` (bit 1): Supervisor 中断全局使能。
pub const SSTATUS_SIE: u64 = 1 << 1;
/// `sstatus.SPIE` (bit 5): 陷阱前 `SIE` 保存位。
pub const SSTATUS_SPIE: u64 = 1 << 5;
/// `sstatus.SPP` (bit 8): 陷阱前特权级（`0 = U-mode`, `1 = S-mode`）。
pub const SSTATUS_SPP: u64 = 1 << 8;
/// `sstatus.FS` (bits 14:13): 浮点单元状态（`00 = Off`）。
pub const SSTATUS_FS_MASK: u64 = 0b11 << 13;
/// `sstatus.SUM` (bit 18): 允许 S-mode 直接访问 U-mode 页（强制保持 0）。
pub const SSTATUS_SUM: u64 = 1 << 18;
/// `sstatus.MXR` (bit 19): 允许读仅可执行页（强制保持 0）。
pub const SSTATUS_MXR: u64 = 1 << 19;

/// `sie` / `sip` 位定义。
pub const SIE_SSIE: u64 = 1 << 1;
pub const SIE_STIE: u64 = 1 << 5;
pub const SIE_SEIE: u64 = 1 << 9;

/// `satp` Sv39 模式编码（`MODE = 8` 位于 `[63:60]`）。
pub const SATP_MODE_SV39: u64 = 8 << 60;
pub const SATP_ASID_SHIFT: u32 = 44;
pub const SATP_ASID_MASK: u64 = 0xFFFF;
pub const SATP_PPN_MASK: u64 = (1u64 << 44) - 1;

/// `scounteren` 放行位：`CY(0) | TM(1) | IR(2) = 7`。
const SCOUNTEREN_USER_CY_TM_IR: u64 = 0x7;

/// 硬件探测得到的特性集合（与 `x86_64::cpu::CpuFeatures` 保持跨架构字段兼容）。
#[derive(Clone, Copy, Debug, Default)]
#[allow(dead_code)]
pub struct CpuFeatures {
    pub nx: bool,
    #[allow(dead_code)]
    pub wp: bool,
    pub pge: bool,
    pub pcid: bool,
    pub invpcid: bool,
    pub smep: bool,
    pub smap: bool,
    pub pdpe1gb: bool,
    pub pat: bool,
    pub apic: bool,
    pub tsc: bool,
    pub invariant_tsc: bool,
    pub rdrand: bool,
    pub rdseed: bool,
}

/// 实际已在当前 CPU 上激活的保护与硬件状态快照（与 `x86_64::cpu::CpuActiveState` 兼容）。
#[derive(Clone, Copy, Debug, Default)]
#[allow(dead_code)]
pub struct CpuActiveState {
    pub nxe_enabled: bool,
    pub wp_enabled: bool,
    pub pge_enabled: bool,
    pub smep_enabled: bool,
    pub pcide_enabled: bool,
    pub fp_trap_enabled: bool,
    pub pat_enabled: bool,
    pub pat_wc_slot: Option<u8>,
    pub pat_msr: u64,
    pub vendor: [u8; 12],
}

impl CpuActiveState {
    /// 返回 ASCII 形式的平台/CPU 厂商标识字符串。
    pub fn vendor_str(&self) -> &str {
        core::str::from_utf8(&self.vendor).unwrap_or("RISC-V 64   ")
    }
}

static CPU_INFO: IrqSpinLock<(CpuFeatures, CpuActiveState)> = IrqSpinLock::new((
    CpuFeatures {
        nx: true,
        wp: true,
        pge: true,
        pcid: false,
        invpcid: true,
        smep: true,
        smap: true,
        pdpe1gb: true,
        pat: false,
        apic: true,
        tsc: true,
        invariant_tsc: true,
        rdrand: false,
        rdseed: false,
    },
    CpuActiveState {
        nxe_enabled: true,
        wp_enabled: true,
        pge_enabled: true,
        smep_enabled: true,
        pcide_enabled: false,
        fp_trap_enabled: true,
        pat_enabled: false,
        pat_wc_slot: None,
        pat_msr: 0,
        vendor: *b"RISC-V Sv39 ",
    },
));

static ASID_BITS: AtomicU8 = AtomicU8::new(0);
static ASID_MASK: AtomicU64 = AtomicU64::new(0);
static ASID_ENABLED: AtomicBool = AtomicBool::new(false);

// ============================================================================
// 基础 S-mode CSR 读写原语
// ============================================================================

#[inline]
pub fn read_sstatus() -> u64 {
    let val: u64;
    unsafe {
        asm!("csrr {}, sstatus", out(reg) val, options(nomem, nostack));
    }
    val
}

#[inline]
#[allow(dead_code)]
pub unsafe fn write_sstatus(val: u64) {
    unsafe {
        asm!("csrw sstatus, {}", in(reg) val, options(nostack));
    }
}

#[inline]
pub unsafe fn set_sstatus(bits: u64) {
    unsafe {
        asm!("csrs sstatus, {}", in(reg) bits, options(nostack));
    }
}

#[inline]
pub unsafe fn clear_sstatus(bits: u64) {
    unsafe {
        asm!("csrc sstatus, {}", in(reg) bits, options(nostack));
    }
}

#[inline]
#[allow(dead_code)]
pub fn read_sie() -> u64 {
    let val: u64;
    unsafe {
        asm!("csrr {}, sie", out(reg) val, options(nomem, nostack));
    }
    val
}

#[inline]
pub unsafe fn set_sie(bits: u64) {
    unsafe {
        asm!("csrs sie, {}", in(reg) bits, options(nostack));
    }
}

#[inline]
#[allow(dead_code)]
pub unsafe fn clear_sie(bits: u64) {
    unsafe {
        asm!("csrc sie, {}", in(reg) bits, options(nostack));
    }
}

#[inline]
pub unsafe fn clear_sip(bits: u64) {
    unsafe {
        asm!("csrc sip, {}", in(reg) bits, options(nostack));
    }
}

#[inline]
pub unsafe fn write_stvec(val: u64) {
    unsafe {
        asm!("csrw stvec, {}", in(reg) val, options(nostack));
    }
}

#[inline]
pub unsafe fn write_sscratch(val: u64) {
    unsafe {
        asm!("csrw sscratch, {}", in(reg) val, options(nostack));
    }
}

#[inline]
pub fn read_satp() -> u64 {
    let val: u64;
    unsafe {
        asm!("csrr {}, satp", out(reg) val, options(nomem, nostack));
    }
    val
}

#[inline]
pub unsafe fn write_satp(val: u64) {
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
    unsafe {
        asm!("csrw satp, {}", in(reg) val, options(nostack));
    }
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
}

#[inline]
pub unsafe fn write_scounteren(val: u64) {
    unsafe {
        asm!("csrw scounteren, {}", in(reg) val, options(nostack));
    }
}

/// 读取 64-bit 恒频墙钟计数器 `time`（QEMU `virt` 固定 10 MHz）。
#[inline]
pub fn rdtime() -> u64 {
    let val: u64;
    unsafe {
        asm!("rdtime {}", out(reg) val, options(nomem, nostack));
    }
    val
}

/// 读取 64-bit CPU 周期计数器 `cycle`。
#[inline]
pub fn rdcycle() -> u64 {
    let val: u64;
    unsafe {
        asm!("rdcycle {}", out(reg) val, options(nomem, nostack));
    }
    val
}

/// 全量本地 TLB 刷新 (`sfence.vma zero, zero`)。
#[inline]
pub fn sfence_vma_all() {
    unsafe {
        asm!("sfence.vma zero, zero", options(nostack));
    }
}

/// 按虚拟地址刷新本地 TLB (`sfence.vma va, zero`)。
#[inline]
pub fn sfence_vma_addr(va: u64) {
    unsafe {
        asm!("sfence.vma {}, zero", in(reg) va, options(nostack));
    }
}

/// 按 ASID 刷新本地 TLB (`sfence.vma zero, asid`)。
#[inline]
#[allow(dead_code)]
pub fn sfence_vma_asid(asid: u16) {
    unsafe {
        asm!("sfence.vma zero, {}", in(reg) asid as u64, options(nostack));
    }
}

/// 探测硬件有效 ASID 位宽（向 `satp.ASID` 写入全 1 后回读并恢复）。
fn probe_asid_bits() -> (u8, u64) {
    let orig = read_satp();
    let probe = orig | (SATP_ASID_MASK << SATP_ASID_SHIFT);
    let readback = unsafe {
        write_satp(probe);
        let v = read_satp();
        write_satp(orig);
        sfence_vma_all();
        v
    };
    let mask = (readback >> SATP_ASID_SHIFT) & SATP_ASID_MASK;
    let bits = mask.count_ones() as u8;
    (bits, mask)
}

/// 返回硬件支持的 ASID 位宽与掩码。
#[inline]
pub fn asid_bits() -> u8 {
    ASID_BITS.load(Ordering::Acquire)
}

#[inline]
pub fn asid_mask() -> u64 {
    ASID_MASK.load(Ordering::Acquire)
}

/// 为当前 hart（BSP 或 AP）启用基础硬件加固：`scounteren = 7`、`sstatus.FS = 0`、`sstatus.SUM = 0`。
pub fn harden_hart_csrs() {
    unsafe {
        write_scounteren(SCOUNTEREN_USER_CY_TM_IR);
        clear_sstatus(SSTATUS_FS_MASK | SSTATUS_SUM | SSTATUS_MXR);
    }
}

/// BSP 早期 CPU 初始化：加固 CSR、探测 ASID 位宽并记录状态快照。
pub fn init() -> (CpuFeatures, CpuActiveState) {
    harden_hart_csrs();
    let (bits, mask) = probe_asid_bits();
    ASID_BITS.store(bits, Ordering::Release);
    ASID_MASK.store(mask, Ordering::Release);
    let asid_on = bits > 0;
    ASID_ENABLED.store(asid_on, Ordering::Release);

    let mvendorid = sbi::get_mvendorid();
    let vendor = if mvendorid == 0 {
        *b"QEMU RV64I  "
    } else {
        *b"RISC-V Sv39 "
    };

    let feat = CpuFeatures {
        nx: true,
        wp: true,
        pge: true,
        pcid: asid_on,
        invpcid: true,
        smep: true,
        smap: true,
        pdpe1gb: true,
        pat: false,
        apic: true,
        tsc: true,
        invariant_tsc: true,
        rdrand: false,
        rdseed: false,
    };
    let state = CpuActiveState {
        nxe_enabled: true,
        wp_enabled: true,
        pge_enabled: true,
        smep_enabled: true,
        pcide_enabled: asid_on,
        fp_trap_enabled: verify_fp_trap_hw(),
        pat_enabled: false,
        pat_wc_slot: None,
        pat_msr: 0,
        vendor,
    };

    *CPU_INFO.lock() = (feat, state);
    (feat, state)
}

/// AP 核早期 CSR 初始化并切换至主内核 Sv39 根页表。
pub unsafe fn init_ap(kernel_root_phys: u64) {
    harden_hart_csrs();
    let satp_val = SATP_MODE_SV39 | ((kernel_root_phys >> 12) & SATP_PPN_MASK);
    unsafe {
        write_satp(satp_val);
    }
    sfence_vma_all();
}

// ============================================================================
// 跨架构 `cpu::*` 兼容接口
// ============================================================================

#[inline]
pub fn features() -> CpuFeatures {
    CPU_INFO.lock().0
}

#[inline]
pub fn active_state() -> CpuActiveState {
    CPU_INFO.lock().1
}

#[inline]
pub fn nxe_enabled() -> bool {
    true
}

#[inline]
pub fn smep_enabled() -> bool {
    true
}

#[inline]
pub fn pcide_enabled() -> bool {
    ASID_ENABLED.load(Ordering::Acquire)
}

#[inline]
#[allow(dead_code)]
pub fn pat_wc_slot() -> Option<u8> {
    None
}

#[inline]
#[allow(dead_code)]
pub fn has_rdrand() -> bool {
    false
}

#[inline]
#[allow(dead_code)]
pub fn has_rdseed() -> bool {
    false
}

/// 核验硬件 FPU 处于关闭态（`sstatus.FS == 00 Off`），任何浮点指令必触发非法指令陷阱。
#[inline]
pub fn verify_fp_trap_hw() -> bool {
    (read_sstatus() & SSTATUS_FS_MASK) == 0
}

/// 快速读取周期计数（映射至 `rdcycle`）。
#[inline]
pub fn rdtsc() -> u64 {
    rdcycle()
}

/// 序列化读取周期计数（`fence rw, rw; rdcycle; fence rw, rw`）。
#[inline]
pub fn rdtsc_ordered() -> u64 {
    let val: u64;
    unsafe {
        asm!(
            "fence rw, rw",
            "rdcycle {}",
            "fence rw, rw",
            out(reg) val,
            options(nomem, nostack)
        );
    }
    val
}

#[inline]
pub fn rdtsc_start() -> u64 {
    rdtsc_ordered()
}

#[inline]
pub fn rdtsc_end() -> u64 {
    rdtsc_ordered()
}
