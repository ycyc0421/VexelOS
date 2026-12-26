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
/// IA32_PAT MSR 地址（Page Attribute Table，8 个 8-bit 槽位 PA0..PA7）。
const IA32_PAT_MSR: u32 = 0x0000_0277;
/// PAT 内存类型编码：Write-Combining (WC)。
const PAT_TYPE_WC: u8 = 0x01;
/// `IA32_EFER.NXE` (bit 11): 启用页表项 NX 位。
const EFER_NXE: u64 = 1 << 11;
/// `CR0.MP` (bit 1): 监控协处理器（配合 `CR0.TS=1` 使 `WAIT`/`FWAIT` 也触发 `#NM`）。
const CR0_MP: u64 = 1 << 1;
/// CR0.NE routes x87 exceptions to #MF.
const CR0_NE: u64 = 1 << 5;
/// `CR0.EM` (bit 2): 协处理器仿真位（强制全部 x87 指令含 `FNINIT`/`FNSTSW` 确定性触发 `#NM`）。
const CR0_EM: u64 = 1 << 2;
/// `CR0.TS` (bit 3): 任务切换位（强制用户态浮点/SIMD 指令触发 `#NM`，杜绝跨进程 FP 状态泄露）。
const CR0_TS: u64 = 1 << 3;
/// `CR0.WP` (bit 16): 内核态写保护。
const CR0_WP: u64 = 1 << 16;
/// `CR4.PGE` (bit 7): 全局页使能。
pub(crate) const CR4_PGE: u64 = 1 << 7;
/// `CR4.OSFXSR` (bit 9): 操作系统 SSE/FXSAVE 支持位（显式清零，阻止用户态访问 XMM/MXCSR 状态）。
const CR4_OSFXSR: u64 = 1 << 9;
/// `CR4.OSXMMEXCPT` (bit 10): 未屏蔽 SIMD 浮点异常支持位（显式清零）。
const CR4_OSXMMEXCPT: u64 = 1 << 10;
/// `CR4.PCIDE` (bit 17): 进程上下文标识符（PCID）使能。
const CR4_PCIDE: u64 = 1 << 17;
/// `CR4.OSXSAVE` (bit 18): XSAVE/AVX 支持位（显式清零，阻止用户态执行 AVX/XGETBV）。
const CR4_OSXSAVE: u64 = 1 << 18;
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
    pub pat: bool,
    pub apic: bool,
    pub tsc: bool,
    pub invariant_tsc: bool,
    pub rdrand: bool,
    pub rdseed: bool,
}

/// 实际已在当前 CPU 上激活的控制位状态快照。
#[derive(Clone, Copy, Debug, Default)]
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
        pat: false,
        apic: false,
        tsc: false,
        invariant_tsc: false,
        rdrand: false,
        rdseed: false,
    }, CpuActiveState {
        nxe_enabled: false,
        wp_enabled: false,
        pge_enabled: false,
        smep_enabled: false,
        pcide_enabled: false,
        fp_trap_enabled: false,
        pat_enabled: false,
        pat_wc_slot: None,
        pat_msr: 0,
        vendor: *b"Unknown     ",
    }));

static NXE_ACTIVE: AtomicBool = AtomicBool::new(false);
static PGE_ACTIVE: AtomicBool = AtomicBool::new(false);
static SMEP_ACTIVE: AtomicBool = AtomicBool::new(false);
static PCIDE_ACTIVE: AtomicBool = AtomicBool::new(false);
static FP_TRAP_ACTIVE: AtomicBool = AtomicBool::new(false);
static PAT_ENABLED_ACTIVE: AtomicBool = AtomicBool::new(false);
static PAT_WC_SLOT: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0xFF);
static BSP_PAT_MSR: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static RDRAND_SUPPORTED: AtomicBool = AtomicBool::new(false);
static RDSEED_SUPPORTED: AtomicBool = AtomicBool::new(false);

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
///
/// 移除 `nomem`，确保 MSR 修改（如 `IA32_PAT`/`EFER`/`LSTAR`）充当完整编译器内存屏障。
#[inline]
pub unsafe fn wrmsr(msr: u32, value: u64) {
    let low = value as u32;
    let high = (value >> 32) as u32;
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
    unsafe {
        asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") low,
            in("edx") high,
            options(nostack, preserves_flags)
        );
    }
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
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

/// 串行化读取时间戳计数器起始边界（`lfence; rdtsc; lfence`，无 `nomem` 充当完整编译器与 CPU 内存/指令屏障）。
#[inline]
pub fn rdtsc_start() -> u64 {
    let low: u32;
    let high: u32;
    unsafe {
        asm!(
            "lfence",
            "rdtsc",
            "lfence",
            out("eax") low,
            out("edx") high,
            options(nostack, preserves_flags)
        );
    }
    ((high as u64) << 32) | (low as u64)
}

/// 串行化读取时间戳计数器结束边界（`lfence; rdtsc; lfence`，无 `nomem` 防止编译器或 CPU 越界重排访存）。
#[inline]
pub fn rdtsc_end() -> u64 {
    let low: u32;
    let high: u32;
    unsafe {
        asm!(
            "lfence",
            "rdtsc",
            "lfence",
            out("eax") low,
            out("edx") high,
            options(nostack, preserves_flags)
        );
    }
    ((high as u64) << 32) | (low as u64)
}

/// 串行化读取时间戳计数器（兼容入口，等价于 [`rdtsc_start`]）。
#[inline]
pub fn rdtsc_ordered() -> u64 {
    rdtsc_start()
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
        features.pat = (leaf1.edx & (1 << 16)) != 0;
        features.pcid = (leaf1.ecx & (1 << 17)) != 0;
        features.rdrand = (leaf1.ecx & (1 << 30)) != 0;
    }

    if max_std_leaf >= 7 {
        let leaf7 = __cpuid_count(7, 0);
        features.smep = (leaf7.ebx & (1 << 7)) != 0;
        features.invpcid = (leaf7.ebx & (1 << 10)) != 0;
        features.rdseed = (leaf7.ebx & (1 << 18)) != 0;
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

        // 2. 启用 CR0.WP（内核态写保护）并强制启用 Ring 3 浮点/SIMD 硬件陷阱策略
        //    (CR0.TS=1, CR0.EM=1, CR0.MP=1)，确保任何 x87 指令确定性触发 #NM (vec 7)
        let mut cr0 = read_cr0();
        cr0 |= CR0_WP | CR0_NE | CR0_MP | CR0_EM | CR0_TS;
        write_cr0(cr0);
        let cr0_final = read_cr0();
        state.wp_enabled = (cr0_final & CR0_WP) != 0;

        // 3. 启用 CR4.PGE 与 CR4.SMEP，同时显式清零 CR4.OSFXSR / CR4.OSXMMEXCPT / CR4.OSXSAVE
        //    防止 Ring 3 未保存上下文下读写 XMM/YMM/MXCSR 状态，触发确定性异常并终止违规任务
        let mut cr4 = read_cr4();
        cr4 &= !(CR4_OSFXSR | CR4_OSXMMEXCPT | CR4_OSXSAVE);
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
            let cr4_now = (read_cr4() & !(CR4_OSFXSR | CR4_OSXMMEXCPT | CR4_OSXSAVE)) | CR4_PCIDE;
            write_cr4(cr4_now);
        }

        let cr4_final = read_cr4();
        state.pge_enabled = (cr4_final & CR4_PGE) != 0;
        state.smep_enabled = (cr4_final & CR4_SMEP) != 0;
        state.pcide_enabled = (cr4_final & CR4_PCIDE) != 0;
        state.fp_trap_enabled = (cr0_final & (CR0_TS | CR0_EM | CR0_MP))
            == (CR0_TS | CR0_EM | CR0_MP)
            && (cr4_final & (CR4_OSFXSR | CR4_OSXMMEXCPT | CR4_OSXSAVE)) == 0;
        // 5. 探测并安全配置 IA32_PAT 的 Write-Combining (WC=0x01) 槽位（绝不破坏 PA0..PA3 的 WB/WT/UC-/UC 语义）
        if features.pat {
            let cur_pat = rdmsr(IA32_PAT_MSR);
            let mut found_slot: Option<u8> = None;
            for slot in 0..8u8 {
                let entry = ((cur_pat >> (slot * 8)) & 0xFF) as u8;
                if entry == PAT_TYPE_WC {
                    found_slot = Some(slot);
                    break;
                }
            }
            if let Some(slot) = found_slot {
                state.pat_enabled = true;
                state.pat_wc_slot = Some(slot);
                state.pat_msr = cur_pat;
            } else {
                // 使用 PA4 (PAT=1, PCD=0, PWT=0, bits [39:32]) 配置 WC=0x01，保持 PA0..PA3 与 PA5..PA7 不变
                let new_pat = (cur_pat & !(0xFFu64 << 32)) | ((PAT_TYPE_WC as u64) << 32);
                wrmsr(IA32_PAT_MSR, new_pat);
                // 按 Intel SDM Vol. 3A 11.12.4 规范：修改 IA32_PAT 后立即执行全量 TLB（含 GLOBAL 页）刷新
                crate::mm::vmm::flush_tlb_global();
                let verified = rdmsr(IA32_PAT_MSR);
                state.pat_msr = verified;
                if (((verified >> 32) & 0xFF) as u8) == PAT_TYPE_WC {
                    state.pat_enabled = true;
                    state.pat_wc_slot = Some(4);
                }
            }
        }
    }

    NXE_ACTIVE.store(state.nxe_enabled, Ordering::Release);
    PGE_ACTIVE.store(state.pge_enabled, Ordering::Release);
    SMEP_ACTIVE.store(state.smep_enabled, Ordering::Release);
    PCIDE_ACTIVE.store(state.pcide_enabled, Ordering::Release);
    FP_TRAP_ACTIVE.store(state.fp_trap_enabled, Ordering::Release);
    PAT_ENABLED_ACTIVE.store(state.pat_enabled, Ordering::Release);
    PAT_WC_SLOT.store(state.pat_wc_slot.unwrap_or(0xFF), Ordering::Release);
    BSP_PAT_MSR.store(state.pat_msr, Ordering::Release);
    RDRAND_SUPPORTED.store(features.rdrand, Ordering::Release);
    RDSEED_SUPPORTED.store(features.rdseed, Ordering::Release);

    *CPU_INFO.lock() = (features, state);
    (features, state)
}

/// 通过 CPUID Leaf 1 读取当前逻辑核的初始 8-bit Local APIC ID（用于早期回退）。
#[inline]
pub fn initial_apic_id() -> u32 {
    let leaf0 = __cpuid_count(0, 0);
    if leaf0.eax >= 1 {
        let leaf1 = __cpuid_count(1, 0);
        (leaf1.ebx >> 24) & 0xFF
    } else {
        0
    }
}

/// 在 AP 启动早期同步与 BSP 完全一致的控制寄存器与 MSR 配置，并切换至主内核 `CR3`：
/// 1. 启用 `EFER.NXE`（先于加载带 `NX` 位的内核 `CR3`，避免保留位 `#PF`）；
/// 2. 配置 `CR0` (`WP | MP | EM | TS`)；
/// 3. 配置 `CR4`（清零 `OSFXSR/OSXMMEXCPT/OSXSAVE`，同步 `PGE`/`SMEP`）；
/// 4. 切换 `CR3 = kernel_pml4_phys`（低 12 位为 0），随后同步启用 `CR4.PCIDE`；
/// 5. 同步 `IA32_PAT` 与 BSP 一致并刷新本地全量 TLB。
pub unsafe fn init_ap(kernel_pml4_phys: u64) {
    let pml4_aligned = kernel_pml4_phys & 0x000F_FFFF_FFFF_F000;
    unsafe {
        if NXE_ACTIVE.load(Ordering::Acquire) {
            let mut efer = rdmsr(IA32_EFER_MSR);
            efer |= EFER_NXE;
            wrmsr(IA32_EFER_MSR, efer);
        }

        let mut cr0 = read_cr0();
        cr0 |= CR0_WP | CR0_NE | CR0_MP | CR0_EM | CR0_TS;
        write_cr0(cr0);

        let mut cr4 = read_cr4();
        cr4 &= !(CR4_OSFXSR | CR4_OSXMMEXCPT | CR4_OSXSAVE | CR4_PCIDE);
        if PGE_ACTIVE.load(Ordering::Acquire) {
            cr4 |= CR4_PGE;
        }
        if SMEP_ACTIVE.load(Ordering::Acquire) {
            cr4 |= CR4_SMEP;
        }
        write_cr4(cr4);

        // 先加载主内核 PML4（确保 CR3[11:0] == 0），再启用 CR4.PCIDE
        write_cr3(pml4_aligned);

        if PCIDE_ACTIVE.load(Ordering::Acquire) {
            let cr4_now = (read_cr4() & !(CR4_OSFXSR | CR4_OSXMMEXCPT | CR4_OSXSAVE)) | CR4_PCIDE;
            write_cr4(cr4_now);
        }

        if PAT_ENABLED_ACTIVE.load(Ordering::Acquire) {
            let pat_val = BSP_PAT_MSR.load(Ordering::Acquire);
            if pat_val != 0 {
                wrmsr(IA32_PAT_MSR, pat_val);
            }
        }

        // 刷新 AP 本地全量 TLB（含全局页），确保 PAT 与新 CR3 生效
        let cr4_cur = read_cr4();
        if (cr4_cur & CR4_PGE) != 0 {
            write_cr4(cr4_cur & !CR4_PGE);
            write_cr4(cr4_cur);
        } else {
            write_cr3(pml4_aligned);
        }
    }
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

/// 无锁快速查询 Ring 3 FP/SIMD 硬件陷阱策略（`CR0.TS=1, CR0.EM=1, CR4.OSFXSR=0, CR4.OSXMMEXCPT=0`）是否已激活。
#[inline]
#[allow(dead_code)]
pub fn fp_trap_enabled() -> bool {
    FP_TRAP_ACTIVE.load(Ordering::Acquire)
}

/// 无锁快速查询可用于 GOP 帧缓冲 Write-Combining 的 PAT 槽位号 (`0..=7`)。
#[inline]
pub fn pat_wc_slot() -> Option<u8> {
    let slot = PAT_WC_SLOT.load(Ordering::Acquire);
    if slot < 8 { Some(slot) } else { None }
}

/// 无锁快速查询 CPUID 是否支持硬件 `RDRAND` (`CPUID.01H:ECX[30]`)。
#[inline]
pub fn has_rdrand() -> bool {
    RDRAND_SUPPORTED.load(Ordering::Acquire)
}

/// 无锁快速查询 CPUID 是否支持硬件 `RDSEED` (`CPUID.07H:EBX[18]`)。
#[inline]
pub fn has_rdseed() -> bool {
    RDSEED_SUPPORTED.load(Ordering::Acquire)
}

/// 实时校验硬件控制寄存器是否仍严格维持 Ring 3 FP/SIMD 陷阱策略（供上下文切换与自检核验）。
#[inline]
pub fn verify_fp_trap_hw() -> bool {
    let cr0 = read_cr0();
    let cr4 = read_cr4();
    (cr0 & (CR0_TS | CR0_EM | CR0_MP)) == (CR0_TS | CR0_EM | CR0_MP)
        && (cr4 & (CR4_OSFXSR | CR4_OSXMMEXCPT | CR4_OSXSAVE)) == 0
}

/// 实时校验当前逻辑核已开启 `AbiPersonality::Linux` 用户态 SSE2/x87 支持且未开放 AVX (`OSXSAVE=0`)。
#[inline]
pub fn verify_linux_fpu_hw() -> bool {
    let cr0 = read_cr0();
    let cr4 = read_cr4();
    (cr0 & (CR0_TS | CR0_EM)) == 0
        && (cr4 & (CR4_OSFXSR | CR4_OSXMMEXCPT)) == (CR4_OSFXSR | CR4_OSXMMEXCPT)
        && (cr4 & CR4_OSXSAVE) == 0
}

/// 写当前逻辑核 `IA32_FS_BASE (0xC000_0100)`（严格校验地址位于低半规范用户空间 `< USER_LIMIT`）。
#[inline]
pub unsafe fn write_fs_base(addr: u64) -> bool {
    if addr >= crate::mm::addr::USER_LIMIT {
        return false;
    }
    unsafe {
        wrmsr(crate::arch::x86_64::percpu::IA32_FS_BASE_MSR, addr);
    }
    true
}

/// 512 字节 16 字节对齐 x87/SSE2 `FXSAVE64` 保存区（仅分配给 `AbiPersonality::Linux` 用户任务）。
#[repr(C, align(16))]
#[derive(Clone)]
pub struct FxSaveArea {
    pub data: [u8; 512],
}

const _: () = {
    assert!(core::mem::size_of::<FxSaveArea>() == 512);
    assert!(core::mem::align_of::<FxSaveArea>() == 16);
};

impl FxSaveArea {
    /// 可失败堆分配 16 字节对齐的初始 `FxSaveArea`（`FCW = 0x037F`, `MXCSR = 0x1F80`，零内核栈中转）。
    pub fn try_new_clean() -> Option<alloc::boxed::Box<Self>> {
        let layout = core::alloc::Layout::new::<Self>();
        let raw = unsafe { alloc::alloc::alloc_zeroed(layout) as *mut Self };
        if raw.is_null() {
            return None;
        }
        unsafe {
            (*raw).data[0] = 0x7F;
            (*raw).data[1] = 0x03;
            (*raw).data[24] = 0x80;
            (*raw).data[25] = 0x1F;
            (*raw).data[28] = 0xFF;
            (*raw).data[29] = 0xFF;
            Some(alloc::boxed::Box::from_raw(raw))
        }
    }
}

/// 专有裸上下文保存桩（仅允许 `scripts/verify-iso.sh` 对此唯一符号放行 `fxsave64`）。
#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe extern "C" fn vexel_fpu_fxsave64(area: *mut FxSaveArea) {
    unsafe {
        asm!(
            "fxsave64 [{0}]",
            in(reg) area,
            options(nostack, preserves_flags)
        );
    }
}

/// 专有裸上下文恢复桩（仅允许 `scripts/verify-iso.sh` 对此唯一符号放行 `fxrstor64`）。
#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe extern "C" fn vexel_fpu_fxrstor64(area: *const FxSaveArea) {
    unsafe {
        asm!(
            "fxrstor64 [{0}]",
            in(reg) area,
            options(nostack, preserves_flags)
        );
    }
}

/// 开启当前逻辑核的硬件 x87/SSE2 访问（仅供切入 `AbiPersonality::Linux` 用户任务；严禁置位 `CR4.OSXSAVE`）。
#[inline]
pub unsafe fn enable_linux_user_fpu() {
    unsafe {
        let cr0 = (read_cr0() & !(CR0_EM | CR0_TS)) | CR0_NE | CR0_MP;
        write_cr0(cr0);
        let cr4 = (read_cr4() & !CR4_OSXSAVE) | CR4_OSFXSR | CR4_OSXMMEXCPT;
        write_cr4(cr4);
    }
}

/// 恢复当前逻辑核严格 FP/SIMD 硬件陷阱策略（切入内核线程或 `VexelNative` 任务时调用）。
#[inline]
pub unsafe fn restore_fp_trap_hw() {
    unsafe {
        let cr4 = read_cr4() & !(CR4_OSFXSR | CR4_OSXMMEXCPT | CR4_OSXSAVE);
        write_cr4(cr4);
        let cr0 = read_cr0() | CR0_MP | CR0_EM | CR0_TS;
        write_cr0(cr0);
    }
}
