//! VexelOS 内存管理子系统总控模块（PMM Buddy + SLUB + 4-Level VMM + VMA）。
//!
//! 初始化顺序严格保证无环依赖：
//! 1. 记录 Limine HHDM 物理直映基址偏移（[`addr::set_hhdm_offset`]）；
//! 2. 初始化 Linux Buddy 物理页帧分配器（[`buddy::init`]）；
//! 3. SLUB `#[global_allocator]` 立即可用，`alloc` 容器（`Box`/`Vec`/`String`/`BTreeMap`）就绪；
//! 4. 经由 VMM 分配并映射带 Guard Page 的 20 KiB `IST1` (`#DF`) 保护栈并更新 TSS；
//! 5. 在 [`vma`] 区间表中注册内核镜像各段、GOP 帧缓冲与 `IST1` 保护栈/Guard VMA。

pub mod addr;
pub mod buddy;
pub mod slub;
pub mod vma;
pub mod vmm;

use crate::boot::BootInfo;
use crate::mm::addr::{
    IST1_GUARD_REGION_VA, IST1_TOTAL_PAGES, PAGE_SIZE_4K, VirtAddr, align_down, align_up,
};
use crate::mm::buddy::BuddyStats;
use crate::mm::vma::{VmaArea, VmaFlags, VmaKind};
use crate::mm::vmm::PageFlags;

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
    pub ist1_guard_va: VirtAddr,
    #[allow(dead_code)]
    pub ist1_stack_top: VirtAddr,
    pub registered_vmas: usize,
}

/// 初始化完整 M1 内存管理栈：HHDM -> Buddy -> SLUB 就绪 -> IST1 Guard 栈 -> 内核 VMA 登记。
pub fn init(info: &BootInfo<'_>, fb_range: Option<(u64, u64)>) -> MmInitSummary {
    addr::set_hhdm_offset(info.hhdm_offset);
    let buddy_stats = buddy::init(info.memory_regions());

    // 在 VMM 上为 #DF (IST1) 分配带非映射 Guard Page 的独立 20 KiB 区域
    let (ist1_guard_va, ist1_stack_top) = vmm::setup_ist1_guard_stack();

    // 登记内核段与关键系统 VMA
    register_kernel_vmas(fb_range);

    MmInitSummary {
        buddy: buddy_stats,
        ist1_guard_va,
        ist1_stack_top,
        registered_vmas: vma::count(),
    }
}

/// 向 `VmaMap` 登记内核 `.text`/`.rodata`/`.data+.bss`、GOP Framebuffer 与 `IST1` 保护区。
fn register_kernel_vmas(fb_range: Option<(u64, u64)>) {
    let text_start = align_down(core::ptr::addr_of!(__text_start) as u64, PAGE_SIZE_4K);
    let text_end = align_up(core::ptr::addr_of!(__text_end) as u64, PAGE_SIZE_4K);
    let rodata_start = align_down(core::ptr::addr_of!(__rodata_start) as u64, PAGE_SIZE_4K);
    let rodata_end = align_up(core::ptr::addr_of!(__rodata_end) as u64, PAGE_SIZE_4K);
    let data_start = align_down(core::ptr::addr_of!(__data_start) as u64, PAGE_SIZE_4K);
    let kernel_end = align_up(core::ptr::addr_of!(__kernel_end) as u64, PAGE_SIZE_4K);

    let _ = vma::insert(VmaArea {
        start: text_start,
        end: text_end,
        kind: VmaKind::KernelCode,
        flags: VmaFlags::READ | VmaFlags::EXEC,
        name: "kernel.text",
    });

    if rodata_end > rodata_start {
        let _ = vma::insert(VmaArea {
            start: rodata_start.max(text_end),
            end: rodata_end,
            kind: VmaKind::KernelRodata,
            flags: VmaFlags::READ,
            name: "kernel.rodata",
        });
    }

    if kernel_end > data_start {
        let _ = vma::insert(VmaArea {
            start: data_start.max(rodata_end),
            end: kernel_end,
            kind: VmaKind::KernelData,
            flags: VmaFlags::READ | VmaFlags::WRITE,
            name: "kernel.data+bss",
        });
    }

    // IST1 Guard Page (未映射) + IST1 16 KiB Stack
    let _ = vma::insert(VmaArea {
        start: IST1_GUARD_REGION_VA,
        end: IST1_GUARD_REGION_VA + PAGE_SIZE_4K,
        kind: VmaKind::Guard,
        flags: VmaFlags::EMPTY,
        name: "ist1.guard",
    });
    let _ = vma::insert(VmaArea {
        start: IST1_GUARD_REGION_VA + PAGE_SIZE_4K,
        end: IST1_GUARD_REGION_VA + IST1_TOTAL_PAGES * PAGE_SIZE_4K,
        kind: VmaKind::KernelStack,
        flags: VmaFlags::READ | VmaFlags::WRITE,
        name: "ist1.stack",
    });

    if let Some((fb_base, fb_len)) = fb_range {
        let start = align_down(fb_base, PAGE_SIZE_4K);
        let end = align_up(fb_base.saturating_add(fb_len), PAGE_SIZE_4K);
        if end > start {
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

/// 供 `#PF` 异常处理程序调用：检查并执行匿名按需调页（Demand Paging）。
///
/// 返回值：
/// - `Ok(true)`：成功分配清零 4 KiB 物理帧、按 VMA 权限完成映射并刷新 TLB，调用方可恢复执行；
/// - `Ok(false)`：该缺页不符合按需调页条件（如权限违例、保留位错误、非匿名 VMA 或越界访问）；
/// - `Err(reason)`：按需调页过程中发生物理内存耗尽或页表映射异常。
pub fn try_handle_demand_page_fault(cr2: u64, error_code: u64) -> Result<bool, &'static str> {
    let present = (error_code & (1 << 0)) != 0;
    let write = (error_code & (1 << 1)) != 0;
    let user = (error_code & (1 << 2)) != 0;
    let reserved = (error_code & (1 << 3)) != 0;
    let insn_fetch = (error_code & (1 << 4)) != 0;

    // 仅处理“页不存在 (P=0)”且“无保留位错误 (R=0)”的缺页异常
    if present || reserved {
        return Ok(false);
    }

    let Some(area) = vma::find(cr2) else {
        return Ok(false);
    };

    if area.kind != VmaKind::Anonymous || !area.flags.contains(VmaFlags::DEMAND) {
        return Ok(false);
    }

    // 严格核验访问类型与 VMA 权限匹配
    if write && !area.flags.contains(VmaFlags::WRITE) {
        return Ok(false);
    }
    if insn_fetch && !area.flags.contains(VmaFlags::EXEC) {
        return Ok(false);
    }
    if user && !area.flags.contains(VmaFlags::USER) {
        return Ok(false);
    }

    let page_va = VirtAddr::new(cr2).align_down(PAGE_SIZE_4K);
    let frame_pa = buddy::alloc_frame_zeroed().ok_or("out of physical memory on demand fault")?;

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

    if vmm::map_4k(page_va, frame_pa, page_flags).is_err() {
        buddy::free_frame(frame_pa);
        return Err("vmm::map_4k failed during demand page fault");
    }

    Ok(true)
}
