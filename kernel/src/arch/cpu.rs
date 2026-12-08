//! x86_64 CPU 特性探测（CPUID）、控制寄存器加固与时间戳计数器（RDTSC）模块。
//!
//! 职责：
//! 1. 通过标准 CPUID 叶子探测硬件特性：
//!    `nx`, `wp`, `pge`, `pcid`, `invpcid`, `smep`, `smap`, `pdpe1gb`, `apic`, `tsc`, `invariant_tsc`；
//! 2. 按安全顺序启用硬件保护与性能特性：
//!    - `IA32_EFER.NXE`（不可执行页保护）
//!    - `CR0.WP`（内核态写保护，强制遵守只读页表项）
//!    - `CR4.PGE`（全局页 TLB 保留）
//!    - `CR4.SMEP`（若支持，禁止内核态执行用户空间代码）
//!    - `CR4.PCIDE`（若支持，先保证 `CR3[11:0] == 0` 再启用 PCID，避免 `#GP`）
//! 3. 提供 `rdtsc()` 与串行化 `rdtsc_ordered()` 供时钟标定与微基准测试使用。

use core::arch::asm;
use core::arch::x86_64::__cpuid_count;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::sync::IrqSpinLock;

/// IA32_EFER MSR 地址。
const IA32_EFER_MSR: u32 = 0xC000_0080;
/// `IA32_EFER.NXE` (bit 11): 启用页表项 NX 位。
const EFER_NXE: u64 = 1 << 11;
/// `CR0.WP` (bit 16): 内核态写保护。
const CR0_WP: u64 = 1 << 16;
/// `CR4.PGE` (bit 7): 全局页使能。
const CR4_PGE: u64 = 1 << 7;
/// `CR4.PCIDE` (bit 17): 进程上下文标识符（PCID）使能。
const CR4_PCIDE: u64 = 1 << 17;
/// `CR4.SMEP` (bit 20): 管理模式执行保护。
const CR4_SMEP: u64 = 1 << 20;

/// CPUID 探测得到的硬件特性集合。
#[derive(Clone, Copy, Debug, Default)]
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
    pub apic: bool,
    pub tsc: bool,
    pub invariant_tsc: bool,
}

/// 实际已在当前 CPU 上激活的控制位状态快照。
#[derive(Clone, Copy, Debug, Default)]
pub struct CpuActiveState {
    pub nxe_enabled: bool,
    pub wp_enabled: bool,
    pub pge_enabled: bool,
    pub smep_enabled: bool,
    pub pcide_enabled: bool,
    pub vendor: [u8; 12],
}

impl CpuActiveState {
    /// 返回 ASCII 形式的 CPU 厂商标识字符串（如 `"GenuineIntel"` / `"AuthenticAMD"`）。
    pub fn vendor_str(&self) -> &str {
        core::str::from_utf8(&self.vendor).unwrap_or("Unknown")
    }
}

static CPU_INFO: IrqSpinLock<(CpuFeatures, CpuActiveState)> =
    IrqSpinLock::new((CpuFeatures {
        nx: false,
        wp: false,
        pge: false,
        pcid: false,
        invpcid: false,
        smep: false,
        smap: false,
        pdpe1gb: false,
        apic: false,
        tsc: false,
        invariant_tsc: false,
    }, CpuActiveState {
        nxe_enabled: false,
        wp_enabled: false,
        pge_enabled: false,
        smep_enabled: false,
        pcide_enabled: false,
        vendor: *b"Unknown     ",
    }));

static NXE_ACTIVE: AtomicBool = AtomicBool::new(false);
static SMEP_ACTIVE: AtomicBool = AtomicBool::new(false);
static PCIDE_ACTIVE: AtomicBool = AtomicBool::new(false);

/// 读取 64-bit 模型特定寄存器 (MSR)。
#[inline]
pub unsafe fn rdmsr(msr: u32) -> u64 {
    let low: u32;
    let high: u32;
    unsafe {
        asm!(
            "rdmsr",
            in("ecx") msr,
            out("eax") low,
            out("edx") high,
            options(nomem, nostack, preserves_flags)
        );
    }
    ((high as u64) << 32) | (low as u64)
}

/// 写入 64-bit 模型特定寄存器 (MSR)。
#[inline]
pub unsafe fn wrmsr(msr: u32, value: u64) {
    let low = value as u32;
    let high = (value >> 32) as u32;
    unsafe {
        asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") low,
            in("edx") high,
            options(nomem, nostack, preserves_flags)
        );
    }
}

/// 读取 `CR0` 控制寄存器。
#[inline]
pub fn read_cr0() -> u64 {
    let val: u64;
    unsafe {
        asm!("mov {}, cr0", out(reg) val, options(nomem, nostack, preserves_flags));
    }
    val
}

/// 写入 `CR0` 控制寄存器。
#[inline]
pub unsafe fn write_cr0(val: u64) {
    unsafe {
        asm!("mov cr0, {}", in(reg) val, options(nostack, preserves_flags));
    }
}

/// 读取 `CR2`（最近一次 `#PF` 缺页异常的线性地址）。
#[inline]
pub fn read_cr2() -> u64 {
    let val: u64;
    unsafe {
        asm!("mov {}, cr2", out(reg) val, options(nomem, nostack, preserves_flags));
    }
    val
}

/// 读取 `CR3`（当前 PML4 物理基址及可选 PCID）。
#[inline]
pub fn read_cr3() -> u64 {
    let val: u64;
    unsafe {
        asm!("mov {}, cr3", out(reg) val, options(nomem, nostack, preserves_flags));
    }
    val
}

/// 写入 `CR3`。
#[inline]
pub unsafe fn write_cr3(val: u64) {
    unsafe {
        asm!("mov cr3, {}", in(reg) val, options(nostack, preserves_flags));
    }
}

/// 读取 `CR4` 控制寄存器。
#[inline]
pub fn read_cr4() -> u64 {
    let val: u64;
    unsafe {
        asm!("mov {}, cr4", out(reg) val, options(nomem, nostack, preserves_flags));
    }
    val
}

/// 写入 `CR4` 控制寄存器。
#[inline]
pub unsafe fn write_cr4(val: u64) {
    unsafe {
        asm!("mov cr4, {}", in(reg) val, options(nostack, preserves_flags));
    }
}

/// 读取时间戳计数器 `RDTSC`（低开销非串行化版本）。
#[inline]
#[allow(dead_code)]
pub fn rdtsc() -> u64 {
    let low: u32;
    let high: u32;
    unsafe {
        asm!(
            "rdtsc",
            out("eax") low,
            out("edx") high,
            options(nomem, nostack, preserves_flags)
        );
    }
    ((high as u64) << 32) | (low as u64)
}

/// 串行化读取时间戳计数器（前置 `lfence` 防止乱序提前执行，适合微基准计时）。
#[inline]
pub fn rdtsc_ordered() -> u64 {
    let low: u32;
    let high: u32;
    unsafe {
        asm!(
            "lfence",
            "rdtsc",
            out("eax") low,
            out("edx") high,
            options(nomem, nostack, preserves_flags)
        );
    }
    ((high as u64) << 32) | (low as u64)
}

/// 通过 CPUID 探测 CPU 厂商字符串与关键硬件特性。
pub fn probe_features() -> (CpuFeatures, [u8; 12]) {
    let leaf0 = __cpuid_count(0, 0);
    let max_std_leaf = leaf0.eax;

    let mut vendor = [0u8; 12];
    vendor[0..4].copy_from_slice(&leaf0.ebx.to_le_bytes());
    vendor[4..8].copy_from_slice(&leaf0.edx.to_le_bytes());
    vendor[8..12].copy_from_slice(&leaf0.ecx.to_le_bytes());

    let mut features = CpuFeatures {
        // x86_64 体系结构恒定支持 CR0.WP
        wp: true,
        ..CpuFeatures::default()
    };

    if max_std_leaf >= 1 {
        let leaf1 = __cpuid_count(1, 0);
        features.tsc = (leaf1.edx & (1 << 4)) != 0;
        features.apic = (leaf1.edx & (1 << 9)) != 0;
        features.pge = (leaf1.edx & (1 << 13)) != 0;
        features.pcid = (leaf1.ecx & (1 << 17)) != 0;
    }

    if max_std_leaf >= 7 {
        let leaf7 = __cpuid_count(7, 0);
        features.smep = (leaf7.ebx & (1 << 7)) != 0;
        features.invpcid = (leaf7.ebx & (1 << 10)) != 0;
        features.smap = (leaf7.ebx & (1 << 20)) != 0;
    }

    let ext0 = __cpuid_count(0x8000_0000, 0);
    let max_ext_leaf = ext0.eax;

    if max_ext_leaf >= 0x8000_0001 {
        let ext1 = __cpuid_count(0x8000_0001, 0);
        features.nx = (ext1.edx & (1 << 20)) != 0;
        features.pdpe1gb = (ext1.edx & (1 << 26)) != 0;
    }

    if max_ext_leaf >= 0x8000_0007 {
        let ext7 = __cpuid_count(0x8000_0007, 0);
        features.invariant_tsc = (ext7.edx & (1 << 8)) != 0;
    }

    (features, vendor)
}

/// 探测并激活 `EFER.NXE`、`CR0.WP`、`CR4.PGE`、`CR4.SMEP` 与 `CR4.PCIDE`。
///
/// 在置位 `CR4.PCIDE` 前，严格保证 `CR3[11:0] == 0`，以符合 Intel SDM Vol. 3A 4.10.1 约束。
pub fn init() -> (CpuFeatures, CpuActiveState) {
    let (features, vendor) = probe_features();
    let mut state = CpuActiveState {
        vendor,
        ..CpuActiveState::default()
    };

    unsafe {
        // 1. 启用 EFER.NXE（不可执行位）
        if features.nx {
            let mut efer = rdmsr(IA32_EFER_MSR);
            efer |= EFER_NXE;
            wrmsr(IA32_EFER_MSR, efer);
            state.nxe_enabled = (rdmsr(IA32_EFER_MSR) & EFER_NXE) != 0;
        }

        // 2. 启用 CR0.WP（内核态写保护）
        let mut cr0 = read_cr0();
        cr0 |= CR0_WP;
        write_cr0(cr0);
        state.wp_enabled = (read_cr0() & CR0_WP) != 0;

        // 3. 启用 CR4.PGE 与 CR4.SMEP
        let mut cr4 = read_cr4();
        if features.pge {
            cr4 |= CR4_PGE;
        }
        if features.smep {
            cr4 |= CR4_SMEP;
        }
        write_cr4(cr4);

        // 4. 启用 CR4.PCIDE（必须先确保 CR3[11:0] 为 0，否则硬件抛出 #GP）
        if features.pcid {
            let cr3 = read_cr3();
            if (cr3 & 0x0FFF) != 0 {
                write_cr3(cr3 & !0x0FFF);
            }
            let cr4_now = read_cr4() | CR4_PCIDE;
            write_cr4(cr4_now);
        }

        let cr4_final = read_cr4();
        state.pge_enabled = (cr4_final & CR4_PGE) != 0;
        state.smep_enabled = (cr4_final & CR4_SMEP) != 0;
        state.pcide_enabled = (cr4_final & CR4_PCIDE) != 0;
    }

    NXE_ACTIVE.store(state.nxe_enabled, Ordering::Release);
    SMEP_ACTIVE.store(state.smep_enabled, Ordering::Release);
    PCIDE_ACTIVE.store(state.pcide_enabled, Ordering::Release);

    *CPU_INFO.lock() = (features, state);
    (features, state)
}

/// 返回已缓存的 CPU 特性探测结果。
#[inline]
pub fn features() -> CpuFeatures {
    CPU_INFO.lock().0
}

/// 返回已缓存的 CPU 激活控制状态。
#[inline]
pub fn active_state() -> CpuActiveState {
    CPU_INFO.lock().1
}

/// 无锁快速查询 `EFER.NXE` 是否已启用（供页表热路径使用）。
#[inline]
pub fn nxe_enabled() -> bool {
    NXE_ACTIVE.load(Ordering::Acquire)
}

/// 无锁快速查询 `CR4.SMEP` 是否已启用（供 `#PF` 权限校验热路径使用）。
#[inline]
pub fn smep_enabled() -> bool {
    SMEP_ACTIVE.load(Ordering::Acquire)
}

/// 无锁快速查询 `CR4.PCIDE` 是否已启用（供 `switch_cr3` 热路径使用）。
#[inline]
pub fn pcide_enabled() -> bool {
    PCIDE_ACTIVE.load(Ordering::Acquire)
}
