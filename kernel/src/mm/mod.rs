//! VexelOS 内存管理子系统总控模块（PMM Buddy + SLUB + 4-Level VMM + VMA）。
//!
//! 初始化顺序严格保证无环依赖：
//! 1. 记录 Limine HHDM 物理直映基址偏移（[`addr::set_hhdm_offset`]）；
//! 2. 初始化 Linux Buddy 物理页帧分配器（[`buddy::init`]）；
//! 3. SLUB `#[global_allocator]` 立即可用，`alloc` 容器（`Box`/`Vec`/`String`/`BTreeMap`）就绪；
//! 4. 经由 VMM 在经核验完全未映射的专用高半核槽位分配并映射带 Guard Page 的 20 KiB `IST1` (`#DF`) 保护栈并更新 TSS；
//! 5. 在 [`vma`] 区间表中注册内核镜像各段、GOP 帧缓冲与 `IST1` 保护栈/Guard VMA。

pub mod addr;
pub mod address_space;
pub mod buddy;
pub mod elf_cache;
pub mod slub;
pub mod vma;
pub mod vmm;

use crate::arch::cpu;
use crate::boot::BootInfo;
use crate::mm::addr::{IST1_TOTAL_PAGES, PAGE_SIZE_4K, VirtAddr, align_down, align_up};
use crate::mm::buddy::BuddyStats;
use crate::mm::vma::{VmaArea, VmaFlags, VmaKind};
use crate::mm::vmm::{PageFlags, VmmError};

// 链接脚本 (`kernel/linker.ld`) 导出的内核段起止边界符号。
unsafe extern "C" {
    static __text_start: u8;
    static __text_end: u8;
    static __rodata_start: u8;
    static __rodata_end: u8;
    static __data_start: u8;
    static __kernel_end: u8;
}

/// 内存管理子系统初始化摘要。
#[derive(Clone, Copy, Debug)]
pub struct MmInitSummary {
    pub buddy: BuddyStats,
    #[allow(dead_code)]
    pub ist1_guard_va: VirtAddr,
    #[allow(dead_code)]
    pub ist1_stack_top: VirtAddr,
    pub registered_vmas: usize,
    pub fb_cache: vmm::FbCacheMode,
}

/// 初始化完整 M1 内存管理栈：HHDM -> Buddy -> SLUB 就绪 -> GOP PAT WC -> IST1 Guard 栈 -> 内核 VMA 登记。
pub fn init(info: &BootInfo<'_>, fb_range: Option<(u64, u64)>) -> MmInitSummary {
    addr::set_hhdm_offset(info.hhdm_offset);
    let buddy_stats = buddy::init(info.memory_regions(), info.memmap_truncated());

    // 先登记内核镜像与 Framebuffer VMA，便于 IST1 选址校验避免与既有内核区间冲突
    register_base_kernel_vmas(fb_range);

    // 若存在 GOP 帧缓冲且 CPU 支持 PAT，将帧缓冲页表项安全重设为 Write-Combining (WC)
    let fb_cache = match fb_range {
        Some((fb_base, fb_len)) => vmm::configure_framebuffer_pat_wc(fb_base, fb_len),
        None => vmm::FbCacheMode::NoFramebuffer,
    };

    // 在 VMM 上为 #DF (IST1) 挑选经核验完全未映射的高半核槽位并建立 20 KiB Guard+Stack
    let (ist1_guard_va, ist1_stack_top) = vmm::setup_ist1_guard_stack()
        .expect("Failed to allocate and map IST1 guard-protected stack");

    // 锁定并记录已包含 PML4[480] 的主内核 PML4 物理基址，供 M3b 所有用户地址空间克隆高半核
    vmm::init_kernel_pml4();

    // 严格登记 IST1 Guard Page 与 Stack VMA，绝不忽略错误
    register_ist1_vmas(ist1_guard_va);

    MmInitSummary {
        buddy: buddy_stats,
        ist1_guard_va,
        ist1_stack_top,
        registered_vmas: vma::count(),
        fb_cache,
    }
}

/// 向 `VmaMap` 登记内核 `.text`/`.rodata`/`.data+.bss` 与 GOP Framebuffer 区间。
fn register_base_kernel_vmas(fb_range: Option<(u64, u64)>) {
    let text_start = align_down(core::ptr::addr_of!(__text_start) as u64, PAGE_SIZE_4K);
    let text_end = align_up(core::ptr::addr_of!(__text_end) as u64, PAGE_SIZE_4K);
    let rodata_start = align_down(core::ptr::addr_of!(__rodata_start) as u64, PAGE_SIZE_4K);
    let rodata_end = align_up(core::ptr::addr_of!(__rodata_end) as u64, PAGE_SIZE_4K);
    let data_start = align_down(core::ptr::addr_of!(__data_start) as u64, PAGE_SIZE_4K);
    let kernel_end = align_up(core::ptr::addr_of!(__kernel_end) as u64, PAGE_SIZE_4K);

    vma::insert(VmaArea {
        start: text_start,
        end: text_end,
        kind: VmaKind::KernelCode,
        flags: VmaFlags::READ | VmaFlags::EXEC,
        name: "kernel.text",
    })
    .expect("Failed to register kernel.text VMA");

    if rodata_end > rodata_start {
        let start = rodata_start.max(text_end);
        if rodata_end > start {
            vma::insert(VmaArea {
                start,
                end: rodata_end,
                kind: VmaKind::KernelRodata,
                flags: VmaFlags::READ,
                name: "kernel.rodata",
            })
            .expect("Failed to register kernel.rodata VMA");
        }
    }

    if kernel_end > data_start {
        let start = data_start.max(rodata_end);
        if kernel_end > start {
            vma::insert(VmaArea {
                start,
                end: kernel_end,
                kind: VmaKind::KernelData,
                flags: VmaFlags::READ | VmaFlags::WRITE,
                name: "kernel.data+bss",
            })
            .expect("Failed to register kernel.data+bss VMA");
        }
    }

    if let Some((fb_base, fb_len)) = fb_range {
        let start = align_down(fb_base, PAGE_SIZE_4K);
        if let Some(raw_end) = fb_base.checked_add(fb_len)
            && let Some(end) = crate::mm::addr::checked_align_up(raw_end, PAGE_SIZE_4K)
            && end > start
        {
            let _ = vma::insert(VmaArea {
                start,
                end,
                kind: VmaKind::Framebuffer,
                flags: VmaFlags::READ | VmaFlags::WRITE,
                name: "gop.framebuffer",
            });
        }
    }
}

/// 登记 `IST1` Guard Page（未映射）与 16 KiB 保护栈 VMA。
fn register_ist1_vmas(ist1_guard_va: VirtAddr) {
    let base = ist1_guard_va.as_u64();
    vma::insert(VmaArea {
        start: base,
        end: base + PAGE_SIZE_4K,
        kind: VmaKind::Guard,
        flags: VmaFlags::EMPTY,
        name: "ist1.guard",
    })
    .expect("Failed to register ist1.guard VMA");
    vma::insert(VmaArea {
        start: base + PAGE_SIZE_4K,
        end: base + IST1_TOTAL_PAGES * PAGE_SIZE_4K,
        kind: VmaKind::KernelStack,
        flags: VmaFlags::READ | VmaFlags::WRITE,
        name: "ist1.stack",
    })
    .expect("Failed to register ist1.stack VMA");
}

/// 统一逻辑 vs 物理内存分账快照（供 F1 HUD、Ring 3 `SYS_SANDBOX_CTL` 与自检消费，全程 `IF=1` 锁外采样安全）。
#[derive(Clone, Copy, Debug, Default)]
pub struct MmAccountingSnapshot {
    /// 逻辑总计费页数（活跃根账本私有 VM + 工作空间逻辑页）。
    pub logical_charged_pages: u64,
    /// 活跃根账本逻辑 VM 计费页数。
    pub logical_vm_pages: u64,
    /// 活跃根账本工作空间逻辑计费页数。
    pub logical_wt_pages: u64,
    /// 活跃根账本与子账本数量及有限配额计数。
    pub active_quotas: u64,
    pub root_accounts: u64,
    pub child_accounts: u64,
    pub quota_hits: u64,
    /// 物理帧分账：私有物理帧（估算 = 逻辑 VM - 共享映射页）、共享映射页数、唯一物理帧总数。
    pub private_phys_frames: u64,
    pub shared_mapped_pages: u64,
    pub unique_phys_frames: u64,
    /// Buddy 物理分配器实时统计。
    pub buddy_used_frames: u64,
    pub buddy_free_frames: u64,
    pub buddy_slab_frames: u64,
    pub slub_active_objs: u64,
    /// 工作空间 CAS 物理去重统计。
    pub wt_mem_pages: usize,
    pub wt_cas_phys_pages: u64,
    pub wt_dedup_saved_pages: u64,
    /// 不可变 InitRD ELF 只读页共享缓存统计。
    pub elf_cache: elf_cache::ElfCacheStats,
    /// Zero-on-Free 与 2M->4K CoW 裂变统计。
    pub zero_on_free_pages: u64,
    pub cow_2m_splits: u64,
}

/// 采集全系统逻辑 vs 物理内存统一分账快照（绝不嵌套持锁，可在 `IF=1` 下安全供 HUD/Syscall 调用）。
pub fn accounting_snapshot() -> MmAccountingSnapshot {
    let (logical_charged_pages, logical_vm_pages, logical_wt_pages, root_accounts, child_accounts) =
        address_space::SandboxMemAccount::logical_accounting_summary();
    let b = buddy::stats();
    let s = slub::snapshot();
    let (zpages, _) = buddy::zero_on_free_stats();
    let ec = elf_cache::stats();
    let wt = crate::agent::checkout::telemetry();

    let shared_mapped_pages = ec.active_mappings;
    let private_phys_frames = logical_vm_pages.saturating_sub(shared_mapped_pages);
    let unique_phys_frames = private_phys_frames
        .saturating_add(ec.active_unique_frames)
        .saturating_add(wt.mem_tier_pages as u64);

    MmAccountingSnapshot {
        logical_charged_pages,
        logical_vm_pages,
        logical_wt_pages,
        active_quotas: address_space::active_quota_sandboxes(),
        root_accounts,
        child_accounts,
        quota_hits: address_space::sandbox_quota_enforced_count(),
        private_phys_frames,
        shared_mapped_pages,
        unique_phys_frames,
        buddy_used_frames: b.used_frames as u64,
        buddy_free_frames: b.free_frames as u64,
        buddy_slab_frames: b.slab_frames as u64,
        slub_active_objs: s.total_active_objects as u64,
        wt_mem_pages: wt.mem_tier_pages,
        wt_cas_phys_pages: wt.cas_pages as u64,
        wt_dedup_saved_pages: wt.cas_dedup_saved_pages,
        elf_cache: ec,
        zero_on_free_pages: zpages,
        cow_2m_splits: vmm::cow_2m_split_count(),
    }
}

/// 供 `#PF` 异常处理程序调用：严格校验权限并非阻塞执行匿名按需调页（Demand Paging）。
///
/// 安全约束：
/// - 绝不在 Buddy/VMM/VMA 锁上自旋，任一锁被中断前上下文持有时立即返回 `Err(...)` 安全中止；
/// - 严格校验 `P=0`、`RSVD=0`、规范地址、可表示的 VMA 权限（x86_64 映射存在页必可读，故要求 `VmaFlags::READ`），
///   按访问类别校验 `READ`/`WRITE`/`EXEC`/`USER`，并在 SMEP 下（及纵深防御）拒绝内核态取指执行用户 VMA。
///
/// 返回值：
/// - `Ok(true)`：成功分配清零 4 KiB 物理帧、按 VMA 权限完成映射并刷新 TLB，调用方可恢复执行；
/// - `Ok(false)`：该缺页不符合按需调页条件（如权限违例、保留位错误、非匿名 VMA 或越界访问）；
/// - `Err(reason)`：按需调页过程中发生锁争用、物理内存耗尽或页表映射异常。
pub fn try_handle_demand_page_fault(cr2: u64, error_code: u64) -> Result<bool, &'static str> {
    let fault_va = VirtAddr::new(cr2);
    if !fault_va.is_canonical() {
        return Ok(false);
    }

    let present = (error_code & (1 << 0)) != 0;
    let write = (error_code & (1 << 1)) != 0;
    let user = (error_code & (1 << 2)) != 0;
    let reserved = (error_code & (1 << 3)) != 0;
    let insn_fetch = (error_code & (1 << 4)) != 0;

    // 仅处理“页不存在 (P=0)”且“无保留位错误 (RSVD=0)”的缺页异常
    if present || reserved {
        return Ok(false);
    }

    let area = match vma::try_find(cr2) {
        Ok(Some(a)) => a,
        Ok(None) => return Ok(false),
        Err(()) => return Err("VMA lock contended during #PF"),
    };

    if area.kind != VmaKind::Anonymous || !area.flags.contains(VmaFlags::DEMAND) {
        return Ok(false);
    }

    // 校验可表示的硬件页表权限：x86_64 上 PRESENT 页始终可读，无 READ 权限的 VMA 不得按需映射
    if !area.flags.contains(VmaFlags::READ) {
        return Ok(false);
    }

    // 严格核验缺页访问类别与 VMA 权限完全匹配
    if !write && !insn_fetch && !area.flags.contains(VmaFlags::READ) {
        return Ok(false);
    }
    if write && !area.flags.contains(VmaFlags::WRITE) {
        return Ok(false);
    }
    if insn_fetch && !area.flags.contains(VmaFlags::EXEC) {
        return Ok(false);
    }
    if user && !area.flags.contains(VmaFlags::USER) {
        return Ok(false);
    }
    // SMEP（及内核纵深防御）严禁内核态取指执行用户 VMA
    if insn_fetch && !user && area.flags.contains(VmaFlags::USER) {
        if cpu::smep_enabled() {
            return Ok(false);
        }
        return Ok(false);
    }

    let page_va = fault_va.align_down(PAGE_SIZE_4K);
    let frame_pa = match buddy::try_alloc_frame_zeroed() {
        Ok(Some(pa)) => pa,
        Ok(None) => return Err("out of physical memory on demand fault"),
        Err(()) => return Err("Buddy lock contended during #PF"),
    };

    let mut page_flags = PageFlags::PRESENT;
    if area.flags.contains(VmaFlags::WRITE) {
        page_flags |= PageFlags::WRITABLE;
    }
    if area.flags.contains(VmaFlags::USER) {
        page_flags |= PageFlags::USER;
    }
    if !area.flags.contains(VmaFlags::EXEC) {
        page_flags |= PageFlags::NO_EXECUTE;
    }

    if let Err(err) = vmm::try_map_4k_from_pf(page_va, frame_pa, page_flags) {
        let _ = buddy::try_free_frame(frame_pa);
        return Err(match err {
            VmmError::LockContended => "VMM/Buddy lock contended during #PF",
            VmmError::OutOfMemory => "out of memory allocating page table during #PF",
            _ => "vmm::try_map_4k_from_pf failed during demand page fault",
        });
    }

    Ok(true)
}
