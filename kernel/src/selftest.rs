//! VexelOS M1 全栈自检与性能微基准模块。
//!
//! 同时服务于：
//! 1. `qemu-test` BIOS/UEFI 自动化冒烟模式下的严格全量断言（含 2 MiB 大页、高对齐 SLUB、按需调页、PIT/TSC 与诚实 PS/2 核验）；
//! 2. 生产启动阶段的无 Panic 韧性诊断（内存碎片或 IRQ0 异常时输出清晰 `[WARN]` 并安全进入 `vexel> ` Shell）；
//! 3. 交互式内核控制台命令：`test-hugepage`、`test-demand`、`bench-mem`。

use alloc::alloc::{Layout, alloc, dealloc};
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::arch::{cpu, gdt, idt, pit};
use crate::console;
use crate::drivers::ps2;
use crate::kprintln;
use crate::mm::addr::{
    BENCH_2M_VA, BENCH_4K_VA, IST1_TOTAL_PAGES, PAGE_SIZE_2M, PAGE_SIZE_4K, PhysAddr,
    TASK_STACK_PAGES, TEST_DEMAND_SIZE, TEST_DEMAND_VA, TEST_HUGEPAGE_VA, VirtAddr,
};
use crate::mm::buddy::{self, ORDER_2M};
use crate::mm::slub;
use crate::mm::vma::{self, VmaArea, VmaFlags, VmaKind};
use crate::mm::vmm::{self, PageFlags, PageSize};
use crate::sched;
use crate::sched::demo;
use crate::sched::eevdf;
use crate::sched::task::{
    GuardedStack, MAX_SLICE_TICKS, PRIO_NORMAL, PRIO_RT_HIGH, PRIO_RT_LOW, SpawnConfig, Task,
    TaskState, TaskTable, WaitReason,
};
#[cfg(feature = "qemu-test")]
use crate::sched::trace::{self, SchedPolicy};
use crate::sync::{
    IrqSpinLock, RtMutex, RtMutexError, Semaphore, pip_enabled, set_pip_enabled,
};

/// `bench-mem` 微基准实测结果。
#[derive(Clone, Copy, Debug)]
#[cfg_attr(feature = "qemu-test", allow(dead_code))]
pub struct BenchMemResult {
    pub touches: u64,
    pub cycles_4k_total: u64,
    pub cycles_2m_total: u64,
    pub cycles_4k_per_op: u64,
    pub cycles_2m_per_op: u64,
    pub slub_iters: u64,
    pub slub_64b_cycles_per_op: u64,
    pub slub_512b_cycles_per_op: u64,
}

/// 1. 验证 GDT/TSS/IST1（含 Guard Page 未映射核验）与 IDT `#BP` 断点自检。
pub fn test_gdt_ist_idt() {
    let guard_va = vmm::ist1_guard_va();
    let stack_bottom_va = VirtAddr::new(guard_va.as_u64() + PAGE_SIZE_4K);
    let expected_top = guard_va.as_u64() + IST1_TOTAL_PAGES * PAGE_SIZE_4K;

    let guard_walk = vmm::walk_va(guard_va);
    let stack_walk = vmm::walk_va(stack_bottom_va);
    assert!(
        !guard_walk.mapped,
        "IST1 Guard Page at {:#x} must be unmapped",
        guard_va.as_u64()
    );
    assert!(
        stack_walk.mapped && stack_walk.page_size == Some(PageSize::Size4K),
        "IST1 stack bottom page must be mapped as 4 KiB"
    );
    assert_eq!(
        stack_walk.flags.bits() & 0x000F_FFFF_FFFF_F000,
        0,
        "walk_va(4K) must mask physical address bits out of returned PageFlags"
    );
    assert_eq!(
        gdt::ist1_stack_top(),
        expected_top,
        "TSS.ist[0] does not match guarded IST1 stack top"
    );

    let bp_before = idt::breakpoint_count();
    idt::trigger_breakpoint();
    let bp_after = idt::breakpoint_count();
    assert_eq!(
        bp_after,
        bp_before + 1,
        "IDT #BP handler did not increment breakpoint_count"
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m GDT/TSS/IST1 + IDT #BP: guard={:#018x}(unmapped) ist1_top={:#018x} bp_count={}",
        guard_va.as_u64(),
        expected_top,
        bp_after
    );
}

/// 2. 校验 CPU 保护/性能特性位及代际感知 PCID CR3 切换回路。
pub fn test_cpu_features_and_pcid() {
    let feat = cpu::features();
    let st = cpu::active_state();

    assert!(st.wp_enabled, "CR0.WP must be enabled");
    if feat.nx {
        assert!(st.nxe_enabled, "EFER.NXE supported but not enabled");
    }
    if feat.pge {
        assert!(st.pge_enabled, "CR4.PGE supported but not enabled");
    }
    if feat.smep {
        assert!(st.smep_enabled, "CR4.SMEP supported but not enabled");
    }
    if feat.pcid {
        assert!(st.pcide_enabled, "CR4.PCIDE supported but not enabled");
    }

    // 验证代际感知 switch_cr3（首次强制刷新建立绑定，二次同代际可走 NOFLUSH=1，失效后再切强制刷新）
    let pml4 = vmm::active_pml4_phys();
    vmm::switch_cr3(pml4, 0, true);
    vmm::switch_cr3(pml4, 0, true);
    vmm::invalidate_pcid(0);
    vmm::switch_cr3(pml4, 0, true);
    assert_eq!(
        vmm::active_pml4_phys(),
        pml4,
        "PML4 physical address mismatch after switch_cr3"
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m CPU Features ({}): NXE={} WP={} PGE={} SMEP={} PCID={} (hw_pcid={} invpcid={} 1G={} inv_tsc={} rdrand={} rdseed={})",
        st.vendor_str().trim(),
        st.nxe_enabled,
        st.wp_enabled,
        st.pge_enabled,
        st.smep_enabled,
        st.pcide_enabled,
        feat.pcid,
        feat.invpcid,
        feat.pdpe1gb,
        feat.invariant_tsc,
        feat.rdrand,
        feat.rdseed,
    );
}

/// 3. 验证 100 Hz PIT 中断计数与有界 `tsc_per_tick` 标定。
///
/// 在 `strict_smoke` (`qemu-test`) 下严格断言 IRQ0 推进 >= 5 ticks 且未超时；
/// 在生产启动下若 IRQ0 缺失或错路由则打印清晰 `[WARN]` 并采用默认标定继续启动。
pub fn test_pit_and_tsc(strict_smoke: bool) {
    let t_before = pit::ticks();
    let cal = pit::calibrate_tsc(6);
    let t_after = pit::ticks();
    let delta = t_after.saturating_sub(t_before);

    if strict_smoke {
        assert!(
            !cal.timed_out,
            "PIT/TSC calibration timed out (IRQ0 missing or misrouted; elapsed_ticks={})",
            cal.elapsed_ticks
        );
        assert!(delta >= 5, "PIT did not advance >= 5 ticks (delta={delta})");
        assert!(
            cal.tsc_per_tick > 0,
            "Calibrated tsc_per_tick must be non-zero"
        );
    } else if cal.timed_out || delta < 5 {
        kprintln!(
            "\x1b[33m[WARN]\x1b[0m PIT 100Hz + TSC: IRQ0 missing/timed out (delta={}, elapsed={}, fallback tsc_per_tick={}, ~{} MHz)",
            delta,
            cal.elapsed_ticks,
            cal.tsc_per_tick,
            pit::estimated_cpu_mhz()
        );
        return;
    }

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m PIT 100Hz + TSC: ticks={} (+{}), tsc_per_tick={} (~{} MHz)",
        t_after,
        delta,
        cal.tsc_per_tick,
        pit::estimated_cpu_mhz()
    );
}

/// 4. 验证 Linux Buddy Order 0、refcount 校验与 Order 9 (2 MiB) 分配及完全伙伴合并。
///
/// 生产启动下若物理内存碎片化导致 Order 9 无法满足，安全记录跳过而非 Panic。
pub fn test_buddy_allocator(strict_smoke: bool) {
    let before = buddy::stats();

    // Order 0 (16 x 4 KiB) 分配、读写与 refcount 校验及归还
    let mut frames = [PhysAddr::new(0); 16];
    let mut allocated = 0usize;
    for (i, slot) in frames.iter_mut().enumerate() {
        let Some(pa) = buddy::alloc_frame() else {
            for &prev in &frames[..allocated] {
                buddy::free_frame(prev);
            }
            if strict_smoke {
                panic!("Buddy Order 0 alloc failed at frame {}", i);
            }
            kprintln!(
                "\x1b[33m[WARN]\x1b[0m Buddy Allocator: Order 0 allocation exhausted at frame {}; continuing",
                i
            );
            return;
        };
        assert!(pa.is_aligned(PAGE_SIZE_4K));
        let magic = 0xB0DD_0000_0000_0000u64 | (i as u64);
        unsafe {
            let ptr = pa.as_mut_ptr::<u64>();
            ptr.write_volatile(magic);
            assert_eq!(ptr.read_volatile(), magic);
        }
        *slot = pa;
        allocated += 1;
    }

    // 校验 M3 CoW 引用计数 API 的运行时边界与增减语义
    assert_eq!(buddy::page_refcount(frames[0]), 1);
    assert_eq!(buddy::inc_page_refcount(frames[0]), 2);
    assert_eq!(buddy::page_refcount(frames[0]), 2);
    assert_eq!(buddy::dec_page_refcount(frames[0]), 1);
    assert_eq!(buddy::page_refcount(frames[0]), 1);

    for &pa in &frames[..allocated] {
        buddy::free_frame(pa);
    }

    // Order 9 (2 MiB) 大块分配、对齐与首尾读写校验及归还（生产模式碎片化时非致命）
    let huge_pa_opt = buddy::alloc_order(ORDER_2M);
    if let Some(huge_pa) = huge_pa_opt {
        assert!(
            huge_pa.is_aligned(PAGE_SIZE_2M),
            "Buddy Order 9 block is not 2 MiB aligned"
        );
        unsafe {
            let head_ptr = huge_pa.as_mut_ptr::<u64>();
            let tail_ptr = PhysAddr::new(huge_pa.as_u64() + PAGE_SIZE_2M - 8).as_mut_ptr::<u64>();
            head_ptr.write_volatile(0x2222_AAAA_5555_0001);
            tail_ptr.write_volatile(0x2222_AAAA_5555_FFFF);
            assert_eq!(head_ptr.read_volatile(), 0x2222_AAAA_5555_0001);
            assert_eq!(tail_ptr.read_volatile(), 0x2222_AAAA_5555_FFFF);
        }
        buddy::free_order(huge_pa, ORDER_2M);
    } else if strict_smoke {
        panic!("Buddy Order 9 (2 MiB) alloc failed");
    }

    let after = buddy::stats();
    assert_eq!(
        after.free_frames, before.free_frames,
        "Buddy free_frames leaked ({} -> {})",
        before.free_frames, after.free_frames
    );
    assert_eq!(
        after.free_blocks_by_order, before.free_blocks_by_order,
        "Buddy per-order free counts did not fully coalesce back to baseline"
    );

    if let Some(huge_pa) = huge_pa_opt {
        kprintln!(
            "\x1b[32m[PASS]\x1b[0m Buddy Allocator: Order 0 (16x4K) + Order 9 (2M@{:#x}) exact coalesce ok (splits={}, coalesces={})",
            huge_pa.as_u64(),
            after.split_count,
            after.coalesce_count
        );
    } else {
        kprintln!(
            "\x1b[33m[WARN]\x1b[0m Buddy Allocator: Order 0 ok, Order 9 (2 MiB) skipped due to fragmentation (splits={}, coalesces={})",
            after.split_count,
            after.coalesce_count
        );
    }
}

/// 5. 验证 Linux SLUB 小/中/大/`align > size`/`align > 4096` 分配与 `alloc` 标准容器。
pub fn test_slub_and_alloc(strict_smoke: bool) {
    let snap_before = slub::snapshot();

    // 覆盖小/中 SLUB、align > size（小缓存与 Buddy 路径）、大块与 align > 4096（8 KiB / 16 KiB）
    let cases: [(usize, usize); 13] = [
        (16, 8),
        (64, 64),
        (256, 32),
        (512, 128),
        (2048, 256),
        // align > size（SLUB 小缓存档位）
        (16, 128),
        (24, 512),
        (64, 2048),
        // 大块与 align >= 4096
        (8192, 64),
        (4096, 4096),
        (128, 4096),
        // align > 4096（校验 HHDM 虚拟地址对齐验证路径）
        (4096, 8192),
        (64, 16384),
    ];

    let mut skipped_high_align = false;
    for &(size, align) in &cases {
        let layout = Layout::from_size_align(size, align).expect("invalid layout");
        unsafe {
            let ptr = alloc(layout);
            if ptr.is_null() {
                if strict_smoke {
                    panic!("SLUB alloc returned null for {size}B/{align}B");
                }
                skipped_high_align = true;
                continue;
            }
            assert_eq!(
                (ptr as usize) % align,
                0,
                "SLUB alignment violated for {size}B/{align}B (ptr={:#p})",
                ptr
            );
            ptr.write_volatile(0xA5);
            ptr.add(size - 1).write_volatile(0x5A);
            assert_eq!(ptr.read_volatile(), 0xA5);
            assert_eq!(ptr.add(size - 1).read_volatile(), 0x5A);
            dealloc(ptr, layout);
        }
    }

    // Rust `alloc` 容器综合测试：Box + Vec + String + BTreeMap
    {
        let boxed = Box::new(0x5645_5845_4C5F_4D31u64);
        assert_eq!(*boxed, 0x5645_5845_4C5F_4D31u64);

        let mut vec_vals: Vec<u64> = Vec::with_capacity(256);
        for i in 0..512u64 {
            vec_vals.push(i * 3 + 7);
        }
        assert_eq!(vec_vals[0], 7);
        assert_eq!(vec_vals[511], 511 * 3 + 7);

        let text: String = format!("VexelOS-SLUB-OK-{}", vec_vals.len());
        assert_eq!(text.as_str(), "VexelOS-SLUB-OK-512");

        let mut map: BTreeMap<u64, u64> = BTreeMap::new();
        for k in 0..64u64 {
            map.insert(k * 17, k * k);
        }
        for k in 0..64u64 {
            assert_eq!(map.get(&(k * 17)), Some(&(k * k)));
        }
    }

    let snap_after = slub::snapshot();
    assert_eq!(
        snap_after.total_active_objects, snap_before.total_active_objects,
        "SLUB active objects leaked across alloc test"
    );
    assert_eq!(
        snap_after.large_active_pages, snap_before.large_active_pages,
        "SLUB large Buddy pages leaked across alloc test"
    );

    if skipped_high_align {
        kprintln!(
            "\x1b[33m[WARN]\x1b[0m SLUB + alloc: core caches ok, some high-align/large allocs skipped (active_objs={}, large_ops={}/{})",
            snap_after.total_active_objects,
            snap_after.large_alloc_count,
            snap_after.large_free_count
        );
    } else {
        kprintln!(
            "\x1b[32m[PASS]\x1b[0m SLUB + alloc: 16B..8192B + align>size + align>4K (8K/16K) + Box/Vec/String/BTreeMap ok (active_objs={}, large_ops={}/{})",
            snap_after.total_active_objects,
            snap_after.large_alloc_count,
            snap_after.large_free_count
        );
    }
}

/// 6. 可容错版本的 2 MiB 大页映射 -> `walk_va(2M)` -> `split_2m_page` -> `protect_4k` -> `walk_va(4K)` -> 全量自动回收测试。
pub fn try_test_hugepage_split() -> Result<(), &'static str> {
    let stats_before = buddy::stats();
    let buddy_before = stats_before.free_frames;
    let slab_before = stats_before.slab_frames;

    let huge_pa =
        buddy::alloc_order(ORDER_2M).ok_or("Order 9 (2 MiB) unavailable due to fragmentation")?;
    let base_va = VirtAddr::new(TEST_HUGEPAGE_VA);
    let rw_nx = PageFlags::PRESENT | PageFlags::WRITABLE | PageFlags::NO_EXECUTE;

    if vmm::map_2m(base_va, huge_pa, rw_nx).is_err() {
        buddy::free_order(huge_pa, ORDER_2M);
        return Err("vmm::map_2m failed");
    }
    let _ = vma::insert(VmaArea {
        start: TEST_HUGEPAGE_VA,
        end: TEST_HUGEPAGE_VA + PAGE_SIZE_2M,
        kind: VmaKind::HugePage,
        flags: VmaFlags::READ | VmaFlags::WRITE | VmaFlags::HUGE,
        name: "test.hugepage2m",
    });

    // 验证 2 MiB 大页页表遍历与物理地址位掩码清洗
    let probe_va = VirtAddr::new(TEST_HUGEPAGE_VA + 0x1234);
    let walk_2m = vmm::walk_va(probe_va);
    assert!(walk_2m.mapped, "2 MiB huge page must be mapped");
    assert_eq!(
        walk_2m.page_size,
        Some(PageSize::Size2M),
        "walk_va must report 2 MiB page size before split"
    );
    assert_eq!(
        walk_2m.phys_addr,
        Some(PhysAddr::new(huge_pa.as_u64() + 0x1234)),
        "2 MiB physical translation mismatch"
    );
    assert_eq!(
        walk_2m.flags.bits() & 0x000F_FFFF_FFE0_0000,
        0,
        "walk_va(2M) must mask physical address bits out of returned PageFlags"
    );

    // 在 2 MiB 区域多个偏移写入校验数据
    let offsets: [(u64, u64); 4] = [
        (0, 0x1111_2222_3333_4444),
        (PAGE_SIZE_4K + 16, 0x5555_6666_7777_8888),
        (255 * PAGE_SIZE_4K + 32, 0x9999_AAAA_BBBB_CCCC),
        (511 * PAGE_SIZE_4K + 4088, 0xDDDD_EEEE_FFFF_0123),
    ];
    for &(off, val) in &offsets {
        unsafe {
            ((TEST_HUGEPAGE_VA + off) as *mut u64).write_volatile(val);
        }
    }

    // 在线分裂为 512 x 4 KiB 页
    let pt_phys = match vmm::split_2m_page(base_va) {
        Ok(pa) => pa,
        Err(_) => {
            let _ = vmm::unmap_2m(base_va);
            buddy::free_order(huge_pa, ORDER_2M);
            let _ = vma::remove(TEST_HUGEPAGE_VA);
            return Err("vmm::split_2m_page failed");
        }
    };

    // 将第 1 页（+4 KiB）权限降级为只读 + NX
    let page1_va = VirtAddr::new(TEST_HUGEPAGE_VA + PAGE_SIZE_4K);
    let ro_nx = PageFlags::PRESENT | PageFlags::NO_EXECUTE;
    vmm::protect_4k(page1_va, ro_nx).expect("test-hugepage: protect_4k failed");

    let walk_p0 = vmm::walk_va(base_va);
    let walk_p1 = vmm::walk_va(page1_va);
    assert_eq!(walk_p0.page_size, Some(PageSize::Size4K));
    assert!(walk_p0.flags.contains(PageFlags::WRITABLE));
    assert_eq!(walk_p1.page_size, Some(PageSize::Size4K));
    assert!(
        !walk_p1.flags.contains(PageFlags::WRITABLE),
        "protect_4k did not clear WRITABLE bit on page 1"
    );
    assert_eq!(
        walk_p1.flags.bits() & 0x000F_FFFF_FFFF_F000,
        0,
        "walk_va(4K) must mask physical address bits out of returned PageFlags"
    );

    // 校验分裂与降权后全部跨页数据毫发无损
    for &(off, expected) in &offsets {
        let got = unsafe { ((TEST_HUGEPAGE_VA + off) as *const u64).read_volatile() };
        assert_eq!(
            got, expected,
            "Data corruption detected at hugepage offset {:#x}",
            off
        );
    }

    // 逐页解除 512 个 4 KiB 映射；最后一页解除后 `unmap_4k` 会先刷 TLB 再自动递归回收空 PT
    for i in 0..512u64 {
        let va = VirtAddr::new(TEST_HUGEPAGE_VA + i * PAGE_SIZE_4K);
        let unmapped_pa = vmm::unmap_4k(va).expect("test-hugepage: unmap_4k failed");
        assert_eq!(unmapped_pa.as_u64(), huge_pa.as_u64() + i * PAGE_SIZE_4K);
    }
    let post_walk = vmm::walk_va(base_va);
    assert!(
        !post_walk.mapped && post_walk.pt_entry.is_none(),
        "Split 4 KiB PT frame was not automatically reclaimed by unmap_4k"
    );
    buddy::free_order(huge_pa, ORDER_2M);
    let _ = vma::remove(TEST_HUGEPAGE_VA);

    let stats_after = buddy::stats();
    let raw_delta = (buddy_before as isize) - (stats_after.free_frames as isize);
    let slab_delta = (stats_after.slab_frames as isize) - (slab_before as isize);
    if raw_delta - slab_delta > 0 {
        return Err("Buddy frames leaked in test-hugepage");
    }

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m HugePage 2M->4K Split: map_2m(pa={:#x}) -> split(pt={:#x}) -> protect_4k(RO) -> data intact -> full reclaim",
        huge_pa.as_u64(),
        pt_phys.as_u64()
    );
    Ok(())
}

/// 交互式 `test-hugepage` 命令入口（出错时清晰告警而非 Panic）。
#[cfg_attr(feature = "qemu-test", allow(dead_code))]
pub fn test_hugepage_split() {
    if let Err(reason) = try_test_hugepage_split() {
        kprintln!(
            "\x1b[33m[WARN]\x1b[0m HugePage 2M->4K Split: skipped ({})",
            reason
        );
    }
}

/// 7. 可容错版本的按需调页 `#PF` 测试：访问未映射 Anonymous VMA 触发自动补页、清零校验与完整回收。
pub fn try_test_demand_paging() -> Result<(), &'static str> {
    let stats_before = buddy::stats();
    let buddy_before = stats_before.free_frames;
    let slab_before = stats_before.slab_frames;
    // 至少保留 8 帧余量（2 个按需数据页 + 最多 3 个中间页表帧 + 3 帧安全冗余），避免 #PF 触发 fatal_exception_halt
    if buddy_before < 8 {
        return Err("insufficient free physical frames for demand paging test");
    }
    let faults_before = idt::demand_fault_count();

    vma::insert(VmaArea {
        start: TEST_DEMAND_VA,
        end: TEST_DEMAND_VA + TEST_DEMAND_SIZE,
        kind: VmaKind::Anonymous,
        flags: VmaFlags::READ | VmaFlags::WRITE | VmaFlags::DEMAND,
        name: "test.demand",
    })
    .map_err(|_| "VMA insert failed for TEST_DEMAND_VA")?;

    let va0 = VirtAddr::new(TEST_DEMAND_VA);
    let va3 = VirtAddr::new(TEST_DEMAND_VA + 3 * PAGE_SIZE_4K);
    assert!(!vmm::walk_va(va0).mapped, "va0 must start unmapped");
    assert!(!vmm::walk_va(va3).mapped, "va3 must start unmapped");

    // 首次写访问触发第 1 次按需调页 #PF
    const MAGIC_0: u64 = 0xCAFE_BABE_1234_5678;
    const MAGIC_3: u64 = 0xDEAD_BEEF_90AB_CDEF;
    unsafe {
        (va0.as_u64() as *mut u64).write_volatile(MAGIC_0);
        // 首次读访问第 3 页触发第 2 次按需调页 #PF，并确认补入页已清零
        let initial_zero = (va3.as_u64() as *const u64).read_volatile();
        assert_eq!(initial_zero, 0, "Demand-paged anonymous frame must be zeroed");
        (va3.as_u64() as *mut u64).write_volatile(MAGIC_3);

        assert_eq!((va0.as_u64() as *const u64).read_volatile(), MAGIC_0);
        assert_eq!((va3.as_u64() as *const u64).read_volatile(), MAGIC_3);
    }

    let faults_after = idt::demand_fault_count();
    assert_eq!(
        faults_after,
        faults_before + 2,
        "Expected exactly 2 demand page faults"
    );
    assert!(vmm::walk_va(va0).mapped && vmm::walk_va(va3).mapped);

    // 清理测试页（`unmap_4k` 在刷 TLB 后自动回收空 PT）与临时 VMA
    let pa0 = vmm::unmap_4k(va0).expect("unmap demand page 0");
    let pa3 = vmm::unmap_4k(va3).expect("unmap demand page 3");
    buddy::free_frame(pa0);
    buddy::free_frame(pa3);
    let _ = vma::remove(TEST_DEMAND_VA);

    let stats_after = buddy::stats();
    let raw_delta = (buddy_before as isize) - (stats_after.free_frames as isize);
    let slab_delta = (stats_after.slab_frames as isize) - (slab_before as isize);
    if raw_delta - slab_delta > 0 {
        return Err("Buddy frames leaked in test-demand");
    }

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Demand Paging #PF: auto-faulted 2 pages (total_faults={}) -> zero+magic ok -> reclaimed",
        faults_after
    );
    Ok(())
}

/// 交互式 `test-demand` 命令入口。
#[cfg_attr(feature = "qemu-test", allow(dead_code))]
pub fn test_demand_paging() {
    if let Err(reason) = try_test_demand_paging() {
        kprintln!(
            "\x1b[33m[WARN]\x1b[0m Demand Paging #PF: skipped ({})",
            reason
        );
    }
}

/// 8. `bench-mem` 内存微基准：对比 4 KiB 分页 vs 2 MiB 大页跨页访存及 SLUB 分配/释放延迟。
///
/// 若内存碎片化导致 Order 9 (2 MiB) 无法分配，返回 `Err` 而非 Panic。
pub fn try_run_bench_mem() -> Result<BenchMemResult, &'static str> {
    let huge_pa =
        buddy::alloc_order(ORDER_2M).ok_or("Order 9 (2 MiB) unavailable due to fragmentation")?;
    let rw_nx = PageFlags::PRESENT | PageFlags::WRITABLE | PageFlags::NO_EXECUTE;

    // 映射同一块 2 MiB 物理内存至 4K 映射区与 2M 大页映射区
    for i in 0..512u64 {
        if vmm::map_4k(
            VirtAddr::new(BENCH_4K_VA + i * PAGE_SIZE_4K),
            PhysAddr::new(huge_pa.as_u64() + i * PAGE_SIZE_4K),
            rw_nx,
        )
        .is_err()
        {
            for j in 0..i {
                let _ = vmm::unmap_4k(VirtAddr::new(BENCH_4K_VA + j * PAGE_SIZE_4K));
            }
            buddy::free_order(huge_pa, ORDER_2M);
            return Err("vmm::map_4k failed during bench-mem setup");
        }
    }
    if vmm::map_2m(VirtAddr::new(BENCH_2M_VA), huge_pa, rw_nx).is_err() {
        for j in 0..512u64 {
            let _ = vmm::unmap_4k(VirtAddr::new(BENCH_4K_VA + j * PAGE_SIZE_4K));
        }
        buddy::free_order(huge_pa, ORDER_2M);
        return Err("vmm::map_2m failed during bench-mem setup");
    }

    const PASSES: u64 = 8;
    const PAGES: u64 = 512;
    const TOUCHES: u64 = PASSES * PAGES;

    // 1) 4 KiB 跨页访存（每轮先刷新 TLB，放大 TLB 缺失成本对比）
    vmm::flush_tlb_current();
    let t0 = cpu::rdtsc_ordered();
    let mut sum_4k: u64 = 0;
    for p in 0..PASSES {
        for i in 0..PAGES {
            let ptr = (BENCH_4K_VA + i * PAGE_SIZE_4K) as *mut u64;
            unsafe {
                ptr.write_volatile(p.wrapping_add(i));
                sum_4k = sum_4k.wrapping_add(ptr.read_volatile());
            }
        }
    }
    let t1 = cpu::rdtsc_ordered();
    let cycles_4k_total = t1.saturating_sub(t0).max(1);

    // 2) 2 MiB 大页跨页访存
    vmm::flush_tlb_current();
    let t2 = cpu::rdtsc_ordered();
    let mut sum_2m: u64 = 0;
    for p in 0..PASSES {
        for i in 0..PAGES {
            let ptr = (BENCH_2M_VA + i * PAGE_SIZE_4K) as *mut u64;
            unsafe {
                ptr.write_volatile(p.wrapping_add(i));
                sum_2m = sum_2m.wrapping_add(ptr.read_volatile());
            }
        }
    }
    let t3 = cpu::rdtsc_ordered();
    let cycles_2m_total = t3.saturating_sub(t2).max(1);
    assert_eq!(sum_4k, sum_2m, "bench-mem checksum mismatch");

    // 解除映射并彻底回收（`unmap_4k` / `unmap_2m` 均在 TLB 失效后自动回收空页表）
    let _ = vmm::unmap_2m(VirtAddr::new(BENCH_2M_VA));
    for i in 0..512u64 {
        let _ = vmm::unmap_4k(VirtAddr::new(BENCH_4K_VA + i * PAGE_SIZE_4K));
    }
    buddy::free_order(huge_pa, ORDER_2M);

    // 3) SLUB 64B 与 512B 分配/释放吞吐微基准
    const SLUB_ITERS: u64 = 512;
    let layout64 = Layout::from_size_align(64, 64).unwrap();
    let s0 = cpu::rdtsc_ordered();
    for _ in 0..SLUB_ITERS {
        unsafe {
            let p = alloc(layout64);
            core::hint::black_box(p);
            if !p.is_null() {
                dealloc(p, layout64);
            }
        }
    }
    let s1 = cpu::rdtsc_ordered();
    let slub64_cycles = s1.saturating_sub(s0).max(1);

    let layout512 = Layout::from_size_align(512, 64).unwrap();
    let s2 = cpu::rdtsc_ordered();
    for _ in 0..SLUB_ITERS {
        unsafe {
            let p = alloc(layout512);
            core::hint::black_box(p);
            if !p.is_null() {
                dealloc(p, layout512);
            }
        }
    }
    let s3 = cpu::rdtsc_ordered();
    let slub512_cycles = s3.saturating_sub(s2).max(1);

    Ok(BenchMemResult {
        touches: TOUCHES,
        cycles_4k_total,
        cycles_2m_total,
        cycles_4k_per_op: cycles_4k_total / TOUCHES,
        cycles_2m_per_op: cycles_2m_total / TOUCHES,
        slub_iters: SLUB_ITERS,
        slub_64b_cycles_per_op: slub64_cycles / SLUB_ITERS,
        slub_512b_cycles_per_op: slub512_cycles / SLUB_ITERS,
    })
}

/// 9. 诚实报告 PS/2 键盘驱动与双缓冲 GOP 控制台状态，并核验 i8042 配置回读位与非阻塞轮询路径。
pub fn test_ps2_and_console(strict_smoke: bool) {
    let ps2_ok = ps2::is_ready();
    let ps2_cfg = ps2::controller_config();
    let gfx_ok = console::is_gfx_active();
    let db_ok = console::is_double_buffered();

    // 演练非阻塞轮询兜底路径（空缓冲下应立即返回且绝不卡死）
    ps2::poll();
    console::refresh_status_bar();

    if strict_smoke {
        assert!(gfx_ok, "GOP console must be active in smoke test");
        assert!(db_ok, "GOP console must be double-buffered in smoke test");
        if !ps2_ok {
            kprintln!(
                "\x1b[31m[FAIL]\x1b[0m Input & Console: PS/2=unavailable GOP={} DoubleBuffered={}",
                gfx_ok,
                db_ok
            );
            panic!("PS/2 i8042 controller must be ready in QEMU q35 smoke test");
        }
        let cfg = ps2_cfg.expect("i8042 config byte readback must be present in smoke test");
        assert!(
            (cfg & 0x01) != 0 && (cfg & 0x40) != 0 && (cfg & 0x02) == 0,
            "i8042 config byte {:#04x} must have bit0=1 (IRQ1), bit6=1 (Set1 translation), bit1=0 (IRQ12 off)",
            cfg
        );
    }

    if ps2_ok {
        kprintln!(
            "\x1b[32m[PASS]\x1b[0m Input & Console: PS/2=ready(cfg={:#04x}) GOP={} DoubleBuffered={}",
            ps2_cfg.unwrap_or(0),
            gfx_ok,
            db_ok
        );
    } else {
        kprintln!(
            "\x1b[33m[WARN]\x1b[0m Input & Console: PS/2=unavailable (COM1 fallback) GOP={} DoubleBuffered={}",
            gfx_ok,
            db_ok
        );
    }
}

/// 执行 M1 启动自检套件：
/// - `strict_smoke == true` (`qemu-test`)：强制校验全部 M1 断言（含 2 MiB 大页分裂、按需调页、微基准与 PS/2）；
/// - `strict_smoke == false`（生产启动）：执行安全非致命启动诊断，确保内存碎片或外设缺失时平稳进入 `vexel> ` Shell。
pub fn run_all_boot_selftests(strict_smoke: bool) {
    kprintln!("\x1b[1;36m--- VexelOS M1 Subsystem Self-Tests ---\x1b[0m");
    test_gdt_ist_idt();
    test_cpu_features_and_pcid();
    test_pit_and_tsc(strict_smoke);
    test_buddy_allocator(strict_smoke);
    test_slub_and_alloc(strict_smoke);

    if strict_smoke {
        try_test_hugepage_split().expect("smoke: HugePage 2M->4K split failed");
        try_test_demand_paging().expect("smoke: Demand Paging #PF failed");
        let bench = try_run_bench_mem().expect("smoke: Bench-Mem RDTSC failed");
        kprintln!(
            "\x1b[32m[PASS]\x1b[0m Bench-Mem RDTSC: 4K={} cyc/pg ({} total), 2M={} cyc/pg ({} total), SLUB-64B={} cyc/op, SLUB-512B={} cyc/op",
            bench.cycles_4k_per_op,
            bench.cycles_4k_total,
            bench.cycles_2m_per_op,
            bench.cycles_2m_total,
            bench.slub_64b_cycles_per_op,
            bench.slub_512b_cycles_per_op,
        );
    } else {
        // 生产启动：可选大页与按需调页诊断遇碎片/受限时不 Panic，重压测试可通过交互式命令显式触发
        if let Err(reason) = try_test_hugepage_split() {
            kprintln!(
                "\x1b[33m[WARN]\x1b[0m HugePage 2M->4K Split: skipped ({}; run 'test-hugepage' manually)",
                reason
            );
        }
        if let Err(reason) = try_test_demand_paging() {
            kprintln!(
                "\x1b[33m[WARN]\x1b[0m Demand Paging #PF: skipped ({}; run 'test-demand' manually)",
                reason
            );
        }
        match try_run_bench_mem() {
            Ok(bench) => {
                kprintln!(
                    "\x1b[32m[PASS]\x1b[0m Bench-Mem RDTSC: 4K={} cyc/pg ({} total), 2M={} cyc/pg ({} total), SLUB-64B={} cyc/op, SLUB-512B={} cyc/op",
                    bench.cycles_4k_per_op,
                    bench.cycles_4k_total,
                    bench.cycles_2m_per_op,
                    bench.cycles_2m_total,
                    bench.slub_64b_cycles_per_op,
                    bench.slub_512b_cycles_per_op,
                );
            }
            Err(reason) => {
                kprintln!(
                    "\x1b[33m[WARN]\x1b[0m Bench-Mem RDTSC: skipped ({}; run 'bench-mem' manually)",
                    reason
                );
            }
        }
    }

    test_ps2_and_console(strict_smoke);
    test_m10a_smp_apic_tlb_shootdown(strict_smoke);
}

static M10A_TICKET_COUNTER: crate::sync::IrqSpinLock<u64> = crate::sync::IrqSpinLock::new(0);

fn m10a_ticket_stress_worker() {
    for _ in 0..10_000u64 {
        let mut guard = M10A_TICKET_COUNTER.lock();
        *guard += 1;
    }
}

/// M10a: 验证 xAPIC/IOAPIC、每核周期性 LAPIC 定时器、4K/2M 分裂跨核 IPI TLB Shootdown（零泄露）
/// 与多核公平 Ticket `IrqSpinLock` 并发计数一致性。
pub fn test_m10a_smp_apic_tlb_shootdown(strict_smoke: bool) {
    use core::sync::atomic::Ordering;
    use crate::arch::{apic, percpu, pit, smp};
    use crate::mm::addr::{SMP_SELFTEST_2M_VA, SMP_SELFTEST_4K_VA};

    let online_cpus = smp::online_cpu_count();
    let total_cpus = smp::total_cpu_count().min(percpu::MAX_CPUS);
    assert!(online_cpus >= 1, "M10a: at least BSP must be online");
    if strict_smoke {
        assert!(apic::is_enabled(), "M10a: xAPIC must be enabled");
        assert!(apic::ioapic_is_enabled(), "M10a: IOAPIC must be enabled");
    }

    // 1. 等待并断言每一个在线 CPU 均已收到周期性 LAPIC 定时器滴答 (向量 0x40)
    if apic::is_enabled() {
        for _ in 0..25u32 {
            let mut all_ticking = true;
            for cpu_id in 0..total_cpus {
                if let Some(pcpu) = percpu::get(cpu_id)
                    && pcpu.online.load(Ordering::Acquire)
                    && pcpu.lapic_ticks.load(Ordering::Acquire) == 0
                {
                    all_ticking = false;
                    break;
                }
            }
            if all_ticking {
                break;
            }
            let _ = pit::wait_ticks(1);
        }

        for cpu_id in 0..total_cpus {
            if let Some(pcpu) = percpu::get(cpu_id)
                && pcpu.online.load(Ordering::Acquire)
            {
                let ticks = pcpu.lapic_ticks.load(Ordering::Acquire);
                assert!(
                    ticks > 0,
                    "M10a: online CPU {} has 0 LAPIC timer ticks",
                    cpu_id
                );
            }
        }
    }

    // 2. 在永久钉扎的 PML4[480] 中执行 4K map/unmap + 2M map/split/unmap 跨核 TLB Shootdown 与零泄露验证
    let buddy_before_stats = buddy::stats();
    let buddy_before = buddy_before_stats.free_frames;
    let slab_before = buddy_before_stats.slab_frames;
    let slub_before = slub::snapshot().total_active_objects;
    let shootdowns_before = smp::tlb_shootdown_total();

    let mut ap_ipi_before = [0u64; percpu::MAX_CPUS];
    for (cpu_id, slot) in ap_ipi_before.iter_mut().enumerate().take(total_cpus) {
        if let Some(pcpu) = percpu::get(cpu_id) {
            *slot = pcpu.ipi_tlb_count.load(Ordering::Acquire);
        }
    }

    let rw_nx = PageFlags::PRESENT | PageFlags::WRITABLE | PageFlags::NO_EXECUTE;
    let frame_4k = buddy::alloc_frame_zeroed().expect("M10a: alloc 4K frame failed");
    let va_4k = VirtAddr::new(SMP_SELFTEST_4K_VA);
    vmm::map_4k(va_4k, frame_4k, rw_nx).expect("M10a: map_4k failed");
    unsafe {
        (SMP_SELFTEST_4K_VA as *mut u64).write_volatile(0xA10A_5A5A_CAFE_BABE);
        assert_eq!(
            (SMP_SELFTEST_4K_VA as *const u64).read_volatile(),
            0xA10A_5A5A_CAFE_BABE
        );
    }
    let unmapped_4k = vmm::unmap_4k(va_4k).expect("M10a: unmap_4k failed");
    assert_eq!(unmapped_4k, frame_4k);
    buddy::free_frame(frame_4k);

    if let Some(huge_pa) = buddy::alloc_order(ORDER_2M) {
        let va_2m = VirtAddr::new(SMP_SELFTEST_2M_VA);
        vmm::map_2m(va_2m, huge_pa, rw_nx).expect("M10a: map_2m failed");
        unsafe {
            (SMP_SELFTEST_2M_VA as *mut u64).write_volatile(0x2200_1100_DEAD_BEEF);
            assert_eq!(
                (SMP_SELFTEST_2M_VA as *const u64).read_volatile(),
                0x2200_1100_DEAD_BEEF
            );
        }
        let _pt = vmm::split_2m_page(va_2m).expect("M10a: split_2m_page failed");
        for i in 0..512u64 {
            let pva = VirtAddr::new(SMP_SELFTEST_2M_VA + i * PAGE_SIZE_4K);
            let pa = vmm::unmap_4k(pva).expect("M10a: unmap_4k split page failed");
            assert_eq!(pa.as_u64(), huge_pa.as_u64() + i * PAGE_SIZE_4K);
        }
        buddy::free_order(huge_pa, ORDER_2M);
    } else if strict_smoke {
        panic!("M10a: failed to allocate Order 9 (2 MiB) block for TLB shootdown test");
    }

    let shootdowns_after = smp::tlb_shootdown_total();
    assert!(
        shootdowns_after > shootdowns_before,
        "M10a: smp::tlb_shootdown_total did not increase ({} -> {})",
        shootdowns_before,
        shootdowns_after
    );

    let mut tlb_ipi_delta: u64 = 0;
    if online_cpus > 1 {
        for (cpu_id, &before) in ap_ipi_before.iter().enumerate().take(total_cpus).skip(1) {
            if let Some(pcpu) = percpu::get(cpu_id)
                && pcpu.online.load(Ordering::Acquire)
            {
                let after = pcpu.ipi_tlb_count.load(Ordering::Acquire);
                assert!(
                    after > before,
                    "M10a: AP {} ipi_tlb_count did not increase ({} -> {})",
                    cpu_id,
                    before,
                    after
                );
                tlb_ipi_delta = tlb_ipi_delta.saturating_add(after - before);
            }
        }
    }

    let buddy_after_stats = buddy::stats();
    let raw_buddy_delta = (buddy_before as isize) - (buddy_after_stats.free_frames as isize);
    let slab_delta = (buddy_after_stats.slab_frames as isize) - (slab_before as isize);
    let slub_after = slub::snapshot().total_active_objects;
    assert!(
        raw_buddy_delta - slab_delta <= 0,
        "M10a: Buddy frame leak detected (before={}, after={}, slab_delta={})",
        buddy_before,
        buddy_after_stats.free_frames,
        slab_delta
    );
    assert_eq!(
        slub_after, slub_before,
        "M10a: SLUB object leak detected (before={}, after={})",
        slub_before, slub_after
    );

    // 3. 多核公平 Ticket IrqSpinLock 并发压力测试（每在线核并发执行 10_000 次加锁自增）
    *M10A_TICKET_COUNTER.lock() = 0;
    let ran_cpus = smp::run_on_all_aps_and_bsp(m10a_ticket_stress_worker);
    let ticket_sum = *M10A_TICKET_COUNTER.lock();
    let expected_sum = (online_cpus as u64) * 10_000;
    assert_eq!(
        ran_cpus, online_cpus,
        "M10a: IPI_FUNC_TEST executed on {} CPUs, expected {}",
        ran_cpus, online_cpus
    );
    assert_eq!(
        ticket_sum, expected_sum,
        "M10a: Ticket IrqSpinLock lost updates (got={}, expected={})",
        ticket_sum, expected_sum
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m M10a SMP + xAPIC/IOAPIC + IPI TLB Shootdown: cpus={} apic={} ioapic={} tlb_ipi={} ticket_sum={} zero_leak=ok",
        online_cpus,
        if apic::is_enabled() { "on" } else { "off" },
        if apic::ioapic_is_enabled() { "on" } else { "off" },
        tlb_ipi_delta,
        ticket_sum,
    );
}

/// M2-1. 验证 RR / MLFQ / EEVDF 三策略抢占式推进、运行中热切换零任务丢失及调度跟踪环填充。
#[cfg(feature = "qemu-test")]
pub fn test_sched_preempt_and_policies() {
    let _pin_cpu0 = sched::CpuPinGuard::pin_to_cpu(0);
    let orig_policy = sched::current_policy();
    let trace_before = trace::stats();

    let policies = [SchedPolicy::Rr, SchedPolicy::Mlfq, SchedPolicy::Eevdf];
    let mut total_completed = 0usize;

    for &pol in &policies {
        let _ = sched::set_policy(pol);
        let done = Arc::new(AtomicUsize::new(0));
        let mut tids = Vec::with_capacity(3);
        for i in 0..3usize {
            let d = Arc::clone(&done);
            let name = format!("{}-w{}", pol.short_name(), i);
            let nice = match i {
                0 => -2,
                1 => 0,
                _ => 2,
            };
            let tid = sched::spawn_with_config_on_cpu(
                &name,
                SpawnConfig {
                    base_prio: PRIO_NORMAL,
                    nice,
                    slice_ticks: 2,
                },
                1u16 << 0,
                move || {
                    // 纯计算循环（不主动 yield），依赖 100 Hz PIT IRQ0 抢占推进
                    let target = sched::current_ticks_run().saturating_add(3);
                    let mut acc = 0u64;
                    while sched::current_ticks_run() < target {
                        acc = acc.wrapping_add(1);
                        core::hint::black_box(acc);
                    }
                    d.fetch_add(1, Ordering::AcqRel);
                },
            )
            .expect("selftest: spawn preempt worker failed");
            tids.push(tid);
        }

        // 在任务运行期间再执行一次策略热切换校验（验证迁移无丢任务且保留预分配容量）
        if pol == SchedPolicy::Mlfq {
            sched::sleep_ticks(2);
            let _ = sched::set_policy(SchedPolicy::Eevdf);
            let _ = sched::set_policy(SchedPolicy::Mlfq);
            assert!(
                sched::eevdf_queue_capacity() >= sched::MAX_TASKS,
                "EEVDF runqueue lost preallocated capacity across hot-switch"
            );
        }

        for tid in tids {
            sched::join(tid);
        }
        let c = done.load(Ordering::Acquire);
        assert_eq!(
            c, 3,
            "Preemptive workers did not all complete under {}",
            pol
        );
        total_completed += c;
    }

    let _ = sched::set_policy(orig_policy);
    let trace_after = trace::stats();
    let new_events = trace_after
        .total_events
        .saturating_sub(trace_before.total_events);
    let new_preempts = trace_after
        .tick_preempts
        .saturating_sub(trace_before.tick_preempts);

    assert!(new_events > 0, "Scheduler trace ring buffer must be populated");
    assert!(
        new_preempts > 0,
        "PIT IRQ0 preemptive switches must occur during CPU-bound tasks"
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Scheduler Preempt (RR/MLFQ/EEVDF): {}/9 workers ok, hot-switch lossless, preempts={} trace_events={}",
        total_completed,
        new_preempts,
        trace_after.buffered
    );
}

/// M2-2. 验证 `Semaphore` + `RtMutex` 多任务 Producer-Consumer 精确计数与校验和（零丢失/零损坏）。
pub fn test_sync_prod_cons() {
    let r = demo::run_prod_cons_stress();
    assert_eq!(
        r.consumed_items, r.total_items,
        "Producer-Consumer item count mismatch"
    );
    assert_eq!(
        r.consumed_sum, r.produced_sum,
        "Producer-Consumer sum checksum mismatch"
    );
    assert_eq!(
        r.consumed_xor, r.produced_xor,
        "Producer-Consumer xor checksum mismatch"
    );
    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Sync Producer-Consumer: {}/{} items exact sum+xor checksum ok (locks={}, contentions={})",
        r.consumed_items,
        r.total_items,
        r.mutex_acquisitions,
        r.mutex_contentions
    );
}

/// M2-3. 验证火星探路者优先级反转（PIP OFF 饥饿 vs PIP ON 提权恢复与显著降延，确定性相位屏障）。
#[cfg(feature = "qemu-test")]
pub fn test_mars_pathfinder_pip() {
    let off = demo::run_pip_trial(false).expect("Mars Pathfinder PIP OFF trial");
    let on = demo::run_pip_trial(true).expect("Mars Pathfinder PIP ON trial");

    assert!(
        on.pip_inherits > 0,
        "Expected PipInherit events with PIP ON (got 0)"
    );
    assert!(
        on.pip_restores > 0,
        "Expected PipRestore events with PIP ON (got 0)"
    );
    assert!(
        on.high_wait_ticks < off.high_wait_ticks,
        "Expected PIP ON wait ({}) < PIP OFF wait ({})",
        on.high_wait_ticks,
        off.high_wait_ticks
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Mars Pathfinder PIP: off_wait={}t vs on_wait={}t (PipInherit={}, PipRestore={})",
        off.high_wait_ticks,
        on.high_wait_ticks,
        on.pip_inherits,
        on.pip_restores
    );
}

/// M2-4. 验证任务受保护内核栈（Guard Page 未映射 + 4 页 RW/NX）与退出后 Buddy 零帧泄漏。
pub fn test_guarded_task_stacks_no_leak() {
    // 预热一次回收确保调度器内部小容器已初始化完毕，精确测度任务栈物理帧守恒
    let warm = sched::spawn("stack-warm", || {}).expect("selftest: spawn warmup failed");
    sched::join(warm);
    sched::reap_exited();

    let buddy_before = buddy::stats().free_frames;
    let slub_before = slub::snapshot();
    let was_checked = {
        let guard_checked = Arc::new(AtomicBool::new(false));
        let mut tids = Vec::with_capacity(6);

        for i in 0..6usize {
            let checked = Arc::clone(&guard_checked);
            let name = format!("stk-chk-{}", i);
            let tid = sched::spawn(&name, move || {
                if i == 0 {
                    let me = sched::current_tid();
                    let snaps = sched::task_snapshots();
                    if let Some(s) = snaps.iter().find(|t| t.tid == me) {
                        let gva = VirtAddr::new(s.guard_va);
                        assert!(
                            !vmm::walk_va(gva).mapped,
                            "Task Guard Page at {:#x} must be unmapped",
                            s.guard_va
                        );
                        for p in 0..TASK_STACK_PAGES {
                            let pva = VirtAddr::new(s.guard_va + (1 + p) * PAGE_SIZE_4K);
                            let w = vmm::walk_va(pva);
                            assert!(
                                w.mapped && w.flags.contains(PageFlags::WRITABLE),
                                "Task stack page {:#x} must be mapped RW",
                                pva.as_u64()
                            );
                            if cpu::nxe_enabled() {
                                assert!(
                                    w.flags.contains(PageFlags::NO_EXECUTE),
                                    "Task stack page {:#x} must be NX",
                                    pva.as_u64()
                                );
                            }
                        }
                        checked.store(true, Ordering::Release);
                    }
                }
                sched::yield_now();
            })
            .expect("selftest: spawn stack-check task failed");
            tids.push(tid);
        }

        for tid in tids {
            sched::join(tid);
        }
        guard_checked.load(Ordering::Acquire)
    };
    sched::reap_exited();

    assert!(
        was_checked,
        "Guarded stack page-table verification did not execute"
    );
    assert_eq!(
        sched::task::quarantined_stack_slots(),
        0,
        "Unexpected quarantined stack slots after clean stack teardown"
    );

    let buddy_after = buddy::stats().free_frames;
    let slub_after = slub::snapshot();
    assert_eq!(
        slub_after.total_active_objects, slub_before.total_active_objects,
        "Guarded task stacks leaked SLUB active objects ({} -> {})",
        slub_before.total_active_objects, slub_after.total_active_objects
    );
    assert_eq!(
        slub_after.large_active_pages, slub_before.large_active_pages,
        "Guarded task stacks leaked SLUB large Buddy pages ({} -> {})",
        slub_before.large_active_pages, slub_after.large_active_pages
    );
    assert_eq!(
        buddy_after, buddy_before,
        "Guarded task stacks leaked Buddy frames ({} -> {}, slub_pages {} -> {})",
        buddy_before,
        buddy_after,
        slub_before.total_slab_pages,
        slub_after.total_slab_pages
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Guarded Task Stacks: 6x(1Guard+4RW/NX) verified & reclaimed (buddy_free {}=={}, slub_objs {}=={}, 0 leaked)",
        buddy_before,
        buddy_after,
        slub_before.total_active_objects,
        slub_after.total_active_objects
    );
}

/// M2-5. 验证 `RtMutex` 死锁环路检测（自锁 + 双任务 AB-BA 环路）与 `RtMutex`/`Semaphore` 伪唤醒免疫。
pub fn test_rt_mutex_deadlock_and_spurious_wake() {
    // 1. 单任务自锁检测
    let self_mtx = RtMutex::new(42u64);
    {
        let _g = self_mtx.lock().expect("self_mtx first lock");
        assert_eq!(
            self_mtx.lock().unwrap_err(),
            RtMutexError::Deadlock,
            "Recursive RtMutex::lock must return Err(Deadlock)"
        );
    }

    // 2. 双任务 AB-BA 死锁环路检测与安全脱锁
    let m1 = Arc::new(RtMutex::new(1u64));
    let m2 = Arc::new(RtMutex::new(2u64));
    let a_locked_m1 = Arc::new(AtomicBool::new(false));
    let b_locked_m2 = Arc::new(AtomicBool::new(false));
    let a_tid_slot = Arc::new(AtomicUsize::new(0));
    let b_detected = Arc::new(AtomicBool::new(false));
    let a_done = Arc::new(AtomicBool::new(false));

    let a_m1 = Arc::clone(&m1);
    let a_m2 = Arc::clone(&m2);
    let a_l1 = Arc::clone(&a_locked_m1);
    let a_l2 = Arc::clone(&b_locked_m2);
    let a_d = Arc::clone(&a_done);
    let tid_a = sched::spawn("dl-task-a", move || {
        let mut g1 = a_m1.lock().expect("A lock m1");
        a_l1.store(true, Ordering::Release);
        while !a_l2.load(Ordering::Acquire) {
            sched::yield_now();
        }
        // A 持有 m1 并阻塞等待 B 持有的 m2（无环，合法阻塞）
        let mut g2 = a_m2
            .lock()
            .expect("A should acquire m2 once B detects cycle and unlocks");
        *g1 += 10;
        *g2 += 20;
        a_d.store(true, Ordering::Release);
        drop(g2);
        drop(g1);
    })
    .expect("spawn dl-task-a");
    a_tid_slot.store(tid_a as usize, Ordering::Release);

    let b_m1 = Arc::clone(&m1);
    let b_m2 = Arc::clone(&m2);
    let b_l1 = Arc::clone(&a_locked_m1);
    let b_l2 = Arc::clone(&b_locked_m2);
    let b_at = Arc::clone(&a_tid_slot);
    let b_det = Arc::clone(&b_detected);
    let tid_b = sched::spawn("dl-task-b", move || {
        let g2 = b_m2.lock().expect("B lock m2");
        b_l2.store(true, Ordering::Release);
        while !b_l1.load(Ordering::Acquire) {
            sched::yield_now();
        }
        // 等待 A 实际阻塞于 m2，构造精确的 B -> m1 -> A -> m2 -> B 环路
        let ta = b_at.load(Ordering::Acquire) as u32;
        loop {
            let blocked_on_mtx = sched::task_snapshots()
                .iter()
                .find(|s| s.tid == ta)
                .is_some_and(|s| matches!(s.state, TaskState::Blocked(WaitReason::RtMutex(_))));
            if blocked_on_mtx {
                break;
            }
            sched::yield_now();
        }
        // B 尝试锁 m1：必须立即检测到环路并返回 Deadlock 而绝不挂死
        let res = b_m1.lock();
        assert_eq!(
            res.unwrap_err(),
            RtMutexError::Deadlock,
            "AB-BA lock attempt must be rejected with RtMutexError::Deadlock"
        );
        b_det.store(true, Ordering::Release);
        drop(g2);
    })
    .expect("spawn dl-task-b");

    sched::join(tid_a);
    sched::join(tid_b);
    assert!(b_detected.load(Ordering::Acquire), "AB-BA cycle was not detected");
    assert!(a_done.load(Ordering::Acquire), "Task A did not finish after cycle rejection");
    assert_eq!(*m1.lock().unwrap(), 11);
    assert_eq!(*m2.lock().unwrap(), 22);

    // 3. Semaphore 非授信伪唤醒免疫验证
    let sem = Arc::new(Semaphore::new(0));
    let sem_got = Arc::new(AtomicBool::new(false));
    let s1 = Arc::clone(&sem);
    let sg1 = Arc::clone(&sem_got);
    let w_sem = sched::spawn("spur-sem", move || {
        s1.down();
        sg1.store(true, Ordering::Release);
    })
    .expect("spawn spur-sem");

    loop {
        if sched::task_snapshots()
            .iter()
            .find(|s| s.tid == w_sem)
            .is_some_and(|s| matches!(s.state, TaskState::Blocked(WaitReason::Semaphore(_))))
        {
            break;
        }
        sched::yield_now();
    }
    assert!(
        !sched::try_wake_non_matching_for_test(w_sem),
        "Non-matching wake target must not wake Semaphore waiter"
    );
    assert!(
        sched::inject_spurious_wake_for_test(w_sem),
        "Spurious wake injection on Semaphore waiter failed"
    );
    for _ in 0..64 {
        if sched::task_snapshots()
            .iter()
            .find(|s| s.tid == w_sem)
            .is_some_and(|s| matches!(s.state, TaskState::Blocked(WaitReason::Semaphore(_))))
        {
            break;
        }
        sched::yield_now();
    }
    assert!(
        !sem_got.load(Ordering::Acquire),
        "Semaphore waiter spuriously acquired permit without up()"
    );
    assert!(
        sched::task_snapshots()
            .iter()
            .find(|s| s.tid == w_sem)
            .is_some_and(|s| matches!(s.state, TaskState::Blocked(WaitReason::Semaphore(_)))),
        "Semaphore waiter did not re-block after spurious wakeup"
    );
    sem.up();
    sched::join(w_sem);
    assert!(sem_got.load(Ordering::Acquire), "Semaphore waiter did not wake after up()");

    // 4. RtMutex 非授信伪唤醒免疫验证
    let mtx = Arc::new(RtMutex::new(0u64));
    let mtx_got = Arc::new(AtomicBool::new(false));
    let held_guard = mtx.lock().expect("main hold mtx");
    let m_w = Arc::clone(&mtx);
    let mg_w = Arc::clone(&mtx_got);
    let w_mtx = sched::spawn("spur-mtx", move || {
        let mut g = m_w.lock().expect("w_mtx lock");
        *g += 1;
        mg_w.store(true, Ordering::Release);
    })
    .expect("spawn spur-mtx");

    loop {
        if sched::task_snapshots()
            .iter()
            .find(|s| s.tid == w_mtx)
            .is_some_and(|s| matches!(s.state, TaskState::Blocked(WaitReason::RtMutex(_))))
        {
            break;
        }
        sched::yield_now();
    }
    assert!(
        !sched::try_wake_non_matching_for_test(w_mtx),
        "Non-matching wake target must not wake RtMutex waiter"
    );
    assert!(
        sched::inject_spurious_wake_for_test(w_mtx),
        "Spurious wake injection on RtMutex waiter failed"
    );
    for _ in 0..64 {
        if sched::task_snapshots()
            .iter()
            .find(|s| s.tid == w_mtx)
            .is_some_and(|s| matches!(s.state, TaskState::Blocked(WaitReason::RtMutex(_))))
        {
            break;
        }
        sched::yield_now();
    }
    assert!(
        !mtx_got.load(Ordering::Acquire) && *held_guard == 0,
        "RtMutex waiter spuriously entered critical section while owner held lock"
    );
    assert!(
        sched::task_snapshots()
            .iter()
            .find(|s| s.tid == w_mtx)
            .is_some_and(|s| matches!(s.state, TaskState::Blocked(WaitReason::RtMutex(_)))),
        "RtMutex waiter did not re-block after spurious wakeup"
    );
    drop(held_guard);
    sched::join(w_mtx);
    assert!(mtx_got.load(Ordering::Acquire) && *mtx.lock().unwrap() == 1);

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m RT-Mutex Deadlock & Spurious Wake: self+AB-BA cycles rejected, Sem+RtMutex non-grant wakes re-blocked safely"
    );
}

/// M2-6. 验证动态 `set_pip_enabled` 活跃捐赠重建、嵌套自旋锁 `NEED_RESCHED` 延迟重调度与 TID 环绕防碰撞。
pub fn test_dynamic_pip_toggle_and_deferred_resched() {
    let prev_pip = pip_enabled();
    set_pip_enabled(false);

    let mtx = Arc::new(RtMutex::new(0u64));
    let gate = Arc::new(Semaphore::new(0));
    let owner_locked = Arc::new(AtomicBool::new(false));

    let o_m = Arc::clone(&mtx);
    let o_g = Arc::clone(&gate);
    let o_l = Arc::clone(&owner_locked);
    let owner_tid = sched::spawn_with_config(
        "pip-dyn-own",
        SpawnConfig {
            base_prio: PRIO_RT_LOW,
            nice: 0,
            slice_ticks: 4,
        },
        move || {
            let mut g = o_m.lock().expect("owner lock");
            o_l.store(true, Ordering::Release);
            o_g.down();
            *g += 1;
            drop(g);
        },
    )
    .expect("spawn pip-dyn-own");

    while !owner_locked.load(Ordering::Acquire) {
        sched::yield_now();
    }

    let w_m = Arc::clone(&mtx);
    let waiter_tid = sched::spawn_with_config(
        "pip-dyn-hi",
        SpawnConfig {
            base_prio: PRIO_RT_HIGH,
            nice: 0,
            slice_ticks: 4,
        },
        move || {
            let mut g = w_m.lock().expect("waiter lock");
            *g += 10;
            drop(g);
        },
    )
    .expect("spawn pip-dyn-hi");

    // 确认 waiter 已真实阻塞在 RtMutex 上（多核下等待他核入队完成），且 PIP OFF 时 owner 未被提权
    loop {
        if sched::task_snapshots()
            .iter()
            .find(|s| s.tid == waiter_tid)
            .is_some_and(|s| matches!(s.state, TaskState::Blocked(WaitReason::RtMutex(_))))
        {
            break;
        }
        sched::yield_now();
    }
    let eff_prio_of = |tid: u32| -> u8 {
        sched::task_snapshots()
            .iter()
            .find(|s| s.tid == tid)
            .expect("task snapshot missing")
            .effective_prio
    };
    assert_eq!(
        eff_prio_of(owner_tid),
        PRIO_RT_LOW,
        "Owner must remain at base prio while PIP is OFF"
    );

    // 动态开启 PIP：已有阻塞等待者必须立即重建捐赠，owner 提权至 PRIO_RT_HIGH
    set_pip_enabled(true);
    assert_eq!(
        eff_prio_of(owner_tid),
        PRIO_RT_HIGH,
        "Dynamic set_pip_enabled(true) must immediately boost active mutex owner"
    );

    // 动态关闭 PIP：owner 必须立即回退至 base_prio
    set_pip_enabled(false);
    assert_eq!(
        eff_prio_of(owner_tid),
        PRIO_RT_LOW,
        "Dynamic set_pip_enabled(false) must immediately restore active mutex owner"
    );

    // 再次开启 PIP 后放行 owner 与 waiter 正常完成
    set_pip_enabled(true);
    assert_eq!(eff_prio_of(owner_tid), PRIO_RT_HIGH);
    gate.up();
    sched::join(waiter_tid);
    sched::join(owner_tid);
    assert_eq!(*mtx.lock().unwrap(), 11);
    set_pip_enabled(prev_pip);

    // 验证外层持 IrqSpinLock（entry_depth > 0）时唤醒 RT 任务绝不 Panic，而是安全置位 NEED_RESCHED
    let defer_sem = Arc::new(Semaphore::new(0));
    let rt_ran = Arc::new(AtomicBool::new(false));
    let ds = Arc::clone(&defer_sem);
    let rr = Arc::clone(&rt_ran);
    let rt_tid = sched::spawn_with_config(
        "defer-rt",
        SpawnConfig {
            base_prio: PRIO_RT_HIGH,
            nice: 0,
            slice_ticks: 2,
        },
        move || {
            ds.down();
            rr.store(true, Ordering::Release);
        },
    )
    .expect("spawn defer-rt");

    // 多核下确保 defer-rt 已确实阻塞于 Semaphore 后再在持外层自旋锁状态下唤醒它
    loop {
        if sched::task_snapshots()
            .iter()
            .find(|s| s.tid == rt_tid)
            .is_some_and(|s| matches!(s.state, TaskState::Blocked(WaitReason::Semaphore(_))))
        {
            break;
        }
        sched::yield_now();
    }

    let outer_lock = IrqSpinLock::new(0u64);
    {
        let mut guard = outer_lock.lock();
        *guard += 1;
        defer_sem.up();
        assert!(
            sched::is_resched_needed(),
            "Waking higher-prio RT task under nonzero IRQ_DISABLE_DEPTH must defer via NEED_RESCHED"
        );
    }
    sched::resched_if_needed();
    sched::join(rt_tid);
    assert!(rt_ran.load(Ordering::Acquire), "Deferred RT task did not run");
    assert!(
        sched::verify_tid_wrap_collision_free(),
        "TID wrap-around collision check failed"
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Dynamic PIP Rebuild & Defer: toggle 25->60->25->60 live, nonzero-depth NEED_RESCHED & TID-wrap ok"
    );
}

/// M2-7. 验证 EEVDF 混合权重定点余数精度、非 RT `avg_vruntime` 隔离、失格抢占与休眠/唤醒有界符号 lag。
pub fn test_eevdf_eligibility_lag_and_precision() {
    // 1. u128 -> u64 防溢出截断与时间片上限钳位
    let sat = eevdf::calc_delta_vruntime(u64::MAX, eevdf::weight_for_nice(19));
    assert_eq!(sat, u64::MAX, "calc_delta_vruntime must saturate rather than wrap u64");
    assert_eq!(
        eevdf::calc_vslice(u64::MAX, eevdf::weight_for_nice(0)),
        eevdf::calc_vslice(MAX_SLICE_TICKS, eevdf::weight_for_nice(0)),
        "calc_vslice must clamp slice_ticks to MAX_SLICE_TICKS"
    );

    // 2. 在本地隔离 EevdfRunQueue 与临时任务上精确校验混合权重余数进位、失格抢占与有界符号 lag
    let buddy_before = buddy::stats().free_frames;
    let stack_a = GuardedStack::alloc().expect("eevdf test stack A");
    let stack_b = GuardedStack::alloc().expect("eevdf test stack B");
    let stack_rt = GuardedStack::alloc().expect("eevdf test stack RT");

    let mut map = TaskTable::new();
    map.reserve(4);
    let w_hi = eevdf::weight_for_nice(-20); // 88761
    let w_mid = eevdf::weight_for_nice(1); // 820
    let vs_hi = eevdf::calc_vslice(4, w_hi);
    let vs_mid = eevdf::calc_vslice(4, w_mid);

    let mut ta = Box::new(unsafe {
        Task::new(
            100,
            "eevdf-a",
            SpawnConfig {
                base_prio: PRIO_NORMAL,
                nice: -20,
                slice_ticks: 4,
            },
            w_hi,
            0,
            vs_hi,
            4,
            stack_a,
            0,
            Box::new(|| {}),
        )
    });
    let mut tb = Box::new(unsafe {
        Task::new(
            101,
            "eevdf-b",
            SpawnConfig {
                base_prio: PRIO_NORMAL,
                nice: 1,
                slice_ticks: 4,
            },
            w_mid,
            0,
            vs_mid,
            4,
            stack_b,
            0,
            Box::new(|| {}),
        )
    });
    let mut trt = Box::new(unsafe {
        Task::new(
            102,
            "eevdf-rt",
            SpawnConfig {
                base_prio: PRIO_RT_HIGH,
                nice: 0,
                slice_ticks: 4,
            },
            eevdf::NICE_0_WEIGHT,
            999_999_999,
            1_000_000_000,
            4,
            stack_rt,
            0,
            Box::new(|| {}),
        )
    });

    // 校验混合权重（nice -20 与 nice +1）4 ticks 定点余数进位零漂移
    for t in 0..4 {
        let ex_a = eevdf::account_tick(&mut ta);
        let ex_b = eevdf::account_tick(&mut tb);
        if t < 3 {
            assert!(!ex_a && !ex_b, "EEVDF slice exhausted prematurely at tick {}", t);
        } else {
            assert!(ex_a && ex_b, "EEVDF mixed-weight slice drifted past exact 4th tick");
        }
    }
    assert_eq!(ta.vruntime, vs_hi, "nice -20 vruntime drifted after 4 ticks");
    assert_eq!(tb.vruntime, vs_mid, "nice +1 vruntime drifted after 4 ticks");

    // 校验 avg_vruntime 严格过滤 RT 实体
    ta.state = TaskState::Running;
    ta.vruntime = 5_000;
    ta.eligible_time = 5_000;
    ta.vdeadline = 6_000;
    ta.weight = eevdf::NICE_0_WEIGHT;

    tb.state = TaskState::Ready;
    tb.vruntime = 1_000;
    tb.eligible_time = 1_000;
    tb.vdeadline = 9_000; // 注意：tb 截止时间晚于 ta，但 ta 已失格而 tb 具备资格！
    tb.weight = eevdf::NICE_0_WEIGHT;

    trt.state = TaskState::Running;

    map.insert(100, ta);
    map.insert(101, tb);
    map.insert(102, trt);

    let mut rq = eevdf::EevdfRunQueue::new();
    rq.reserve(8);
    rq.enqueue(101);

    let v_ignoring_rt = rq.update_avg_vruntime(&map, Some(102));
    assert_eq!(
        v_ignoring_rt, 1_000,
        "RT task must be excluded from EEVDF avg_vruntime"
    );

    // 校验当前任务失格（ve=5000 > V=3000）时即使对端 vdeadline 更晚（9000 > 6000）也必须抢占
    assert!(
        rq.should_preempt_current(&map, 100, 5_000, 6_000),
        "Ineligible current fair task must be preempted by eligible peer even with later vdeadline"
    );

    // 校验休眠/唤醒有界符号 lag（正 lag 钳位在 +vslice，负 lag 跨休眠保留不被清零）
    let mut tb_owned = map.remove(&101).unwrap();
    tb_owned.weight = eevdf::NICE_0_WEIGHT;
    tb_owned.slice_ticks = 4;
    let vs0 = eevdf::calc_vslice(4, eevdf::NICE_0_WEIGHT);
    tb_owned.vruntime = 0;
    eevdf::on_sleep(&mut tb_owned, 100_000);
    assert_eq!(tb_owned.vlag, vs0 as i64, "Positive lag must be bounded to +vslice");
    eevdf::place_entity(&mut tb_owned, 200_000);
    assert_eq!(
        tb_owned.vruntime,
        200_000 - vs0,
        "Positive bounded lag must be preserved across sleep/wake"
    );

    // 负 lag（超支 2000 单位）跨休眠保留，唤醒后 ve > avg_v
    tb_owned.vruntime = 202_000;
    eevdf::on_sleep(&mut tb_owned, 200_000);
    assert_eq!(tb_owned.vlag, -2_000, "Negative lag must be captured on sleep");
    eevdf::place_entity(&mut tb_owned, 300_000);
    assert_eq!(
        tb_owned.vruntime, 302_000,
        "Negative lag must be preserved across sleep/wake (ve > avg_v)"
    );
    map.insert(101, tb_owned);

    // 回收全部临时栈并确认零帧泄漏
    for (_, mut t) in map {
        if let Some(stk) = t.stack.take() {
            unsafe {
                stk.free();
            }
        }
    }
    assert_eq!(
        buddy::stats().free_frames,
        buddy_before,
        "EEVDF self-test leaked Buddy frames"
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m EEVDF Precision & Lag: mixed-weight rem=0 drift, RT-excluded V, ineligible preempt & +/-vlag ok"
    );
}

/// M2-8. 验证 `TSS.RSP0` 在首次入栈与跨多任务上下文切换中精确追踪当前任务的受保护内核栈顶。
pub fn test_tss_rsp0_tracking() {
    let my_tid = sched::current_tid();
    let my_top = sched::task_snapshots()
        .iter()
        .find(|s| s.tid == my_tid)
        .expect("current task snapshot")
        .stack_top_va;
    assert!(my_top != 0 && my_top.is_multiple_of(16));
    assert_eq!(
        gdt::kernel_stack_top(),
        my_top,
        "TSS.RSP0 mismatch on initial task"
    );

    let checks = Arc::new(AtomicUsize::new(0));
    let mut tids = Vec::with_capacity(2);
    for i in 0..2usize {
        let c = Arc::clone(&checks);
        let name = format!("rsp0-w{}", i);
        let tid = sched::spawn(&name, move || {
            let me = sched::current_tid();
            let expected_top = sched::task_snapshots()
                .iter()
                .find(|s| s.tid == me)
                .expect("worker snapshot")
                .stack_top_va;
            for _ in 0..5 {
                assert_eq!(
                    gdt::kernel_stack_top(),
                    expected_top,
                    "TSS.RSP0 did not match worker TID {} kernel stack top",
                    me
                );
                c.fetch_add(1, Ordering::AcqRel);
                sched::yield_now();
            }
        })
        .expect("spawn rsp0 worker");
        tids.push(tid);
    }

    for _ in 0..5 {
        assert_eq!(
            gdt::kernel_stack_top(),
            my_top,
            "TSS.RSP0 did not restore to main task after switch"
        );
        sched::yield_now();
    }
    for tid in tids {
        sched::join(tid);
    }
    assert_eq!(gdt::kernel_stack_top(), my_top);
    let total_checks = checks.load(Ordering::Acquire);
    assert_eq!(total_checks, 10);

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m TSS.RSP0 Tracking: verified {:#018x} & {} worker switches exact",
        my_top,
        total_checks
    );
}

/// M2-9. 验证稳态 `bench-sched`（排除 spawn/join/reap 噪声）与跟踪环真实唤醒派发延迟测量。
#[cfg(feature = "qemu-test")]
pub fn test_bench_sched_steady_state() {
    let orig = sched::current_policy();
    let r = demo::bench_one_policy(SchedPolicy::Eevdf).expect("Steady-State Bench-Sched (EEVDF)");
    let _ = sched::set_policy(orig);

    assert!(
        r.steady_switches >= 100,
        "Expected >= 100 steady-state switches (got {})",
        r.steady_switches
    );
    assert!(
        r.steady_cycles_per_switch > 0,
        "Steady-state cycles_per_switch must be non-zero"
    );
    assert!(
        r.wake_samples >= 3,
        "Expected >= 3 Wake->Dispatch trace samples (got {})",
        r.wake_samples
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Steady-State Bench-Sched (EEVDF): {} sw ({} cyc/sw), wake2dispatch={} cyc ({} samples, {}t)",
        r.steady_switches,
        r.steady_cycles_per_switch,
        r.wake_avg_cycles,
        r.wake_samples,
        r.wake_total_ticks
    );
}

/// 在多任务 TID 1 中执行 M2 调度与同步自检套件：
/// - `strict_smoke == true` (`qemu-test`)：运行全部 M2 强制项（含依赖 PIT 的抢占、PIP 与稳态基准）；
/// - `strict_smoke == false`（生产启动）：运行全部无 PIT 依赖的快速安全校验，强制 PIT 试炼门控于
///   `qemu-test` 与交互命令（若 PIT 缺失则清晰打印 `[WARN]` 并平稳降级进入 `vexel> ` Shell）。
pub fn run_all_m2_selftests(strict_smoke: bool) {
    kprintln!("\x1b[1;36m--- VexelOS M2 Preemptive Scheduler & Sync Self-Tests ---\x1b[0m");

    #[cfg(feature = "qemu-test")]
    {
        if strict_smoke {
            test_sched_preempt_and_policies();
        }
    }

    test_sync_prod_cons();

    #[cfg(feature = "qemu-test")]
    {
        if strict_smoke {
            test_mars_pathfinder_pip();
        }
    }

    test_guarded_task_stacks_no_leak();
    test_rt_mutex_deadlock_and_spurious_wake();
    test_dynamic_pip_toggle_and_deferred_resched();
    test_eevdf_eligibility_lag_and_precision();
    test_tss_rsp0_tracking();

    #[cfg(feature = "qemu-test")]
    {
        if strict_smoke {
            test_bench_sched_steady_state();
        }
    }

    #[cfg(not(feature = "qemu-test"))]
    {
        let _ = strict_smoke;
        if !pit::is_calibrated() {
            kprintln!(
                "\x1b[33m[WARN]\x1b[0m PIT IRQ0 unavailable: tick-dependent preempt/PIP boot trials skipped; shell running in cooperative fallback"
            );
        } else {
            kprintln!(
                "\x1b[36m[INFO]\x1b[0m Interactive M2 trials ready: run 'demo pip compare', 'demo lock', or 'bench-sched'"
            );
        }
    }
}

// ============================================================================
// M3a 存储、统一 VFS、页缓存（LRU/Clock）、/proc、ext4 (JBD2) 与 Btrfs 自检套件
// 严格门控于 `#[cfg(feature = "qemu-test")]`，生产启动绝不修改任意真实磁盘或断言测试样本文件
// ============================================================================

/// M3a-1. 验证统一 VFS 挂载表、逐分量目录校验、`resolve_from` 隔离根、USTAR InitRD、流式 4K 读与全部 6 个 `/proc` 文件。
#[cfg(feature = "qemu-test")]
pub fn test_vfs_initrd_and_procfs() {
    use crate::fs::initrd::InitrdFs;
    use crate::fs::vfs;

    // 1. 路径规范化与逐分量中间目录校验
    assert_eq!(vfs::normalize_path("/proc/../etc/./hostname").unwrap(), "/etc/hostname");
    assert_eq!(vfs::normalize_path("///mnt//ext4/../btrfs/").unwrap(), "/mnt/btrfs");
    assert_eq!(
        vfs::stat("/etc/hostname/../README.txt"),
        Err(vfs::VfsError::NotDir),
        "crossing regular file via '..' must fail with NotDir"
    );
    assert_eq!(
        vfs::stat("/no_such_dir/../README.txt"),
        Err(vfs::VfsError::NotFound),
        "crossing nonexistent dir via '..' must fail with NotFound"
    );
    assert_eq!(
        vfs::unlink("/mnt/ext4/."),
        Err(vfs::VfsError::InvalidPath),
        "unlink '.' must be rejected"
    );
    assert_eq!(
        vfs::unlink("/mnt/ext4/.."),
        Err(vfs::VfsError::InvalidPath),
        "unlink '..' must be rejected"
    );
    // 显式受限根解析（M3b 隔离命名空间就绪）
    let confined = vfs::resolve_from("/etc", "/../../hostname").expect("confined resolve_from");
    assert_eq!(confined.abs_path, "/etc/hostname");

    // 2. InitRD USTAR 安全校验（拒绝非法八进制与 `..` 路径穿越）
    let mut bad_tar = alloc::vec![0u8; 1024];
    bad_tar[0..10].copy_from_slice(b"../evil.tx");
    bad_tar[100..108].copy_from_slice(b"0000644\0");
    bad_tar[124..136].copy_from_slice(b"00000000000\0");
    bad_tar[156] = b'0';
    bad_tar[257..263].copy_from_slice(b"ustar\0");
    let mut csum = 0u64;
    for (i, &b) in bad_tar[..512].iter().enumerate() {
        csum += if (148..156).contains(&i) { b' ' as u64 } else { b as u64 };
    }
    let csum_str = format!("{:06o}\0 ", csum);
    bad_tar[148..156].copy_from_slice(&csum_str.as_bytes()[..8]);
    let leaked_bad: &'static [u8] = alloc::boxed::Box::leak(bad_tar.into_boxed_slice());
    assert!(
        InitrdFs::from_tar(leaked_bad).is_err(),
        "InitRD parser must reject '..' path traversal"
    );

    // 3. InitRD USTAR 正常文件与 /bin/ 占位校验
    let readme = vfs::read_to_vec("/README.txt").expect("read /README.txt from InitRD");
    let readme_str = core::str::from_utf8(&readme).expect("InitRD README UTF-8");
    assert!(readme_str.contains("VexelOS v0.7.0"), "unexpected InitRD README content");

    let host = vfs::read_to_vec("/proc/../etc/./hostname").expect("read /etc/hostname via normalized path");
    assert_eq!(core::str::from_utf8(&host).unwrap().trim(), "vexel-os");

    let bin_meta = vfs::stat("/bin").expect("stat /bin");
    assert_eq!(bin_meta.file_type, vfs::FileType::Dir);

    // 4. /proc 全部 6 个动态内核遥测文件校验
    let proc_files = [
        ("/proc/meminfo", "MemTotal:"),
        ("/proc/buddyinfo", "Node 0, zone"),
        ("/proc/slabinfo", "slabinfo - version"),
        ("/proc/schedstat", "policy "),
        ("/proc/mounts", "/mnt/ext4"),
        ("/proc/cacheinfo", "Policy:"),
    ];
    for &(path, needle) in &proc_files {
        let data = vfs::read_to_vec(path).unwrap_or_else(|e| panic!("read {} failed: {}", path, e));
        let text = core::str::from_utf8(&data).expect("procfs UTF-8");
        assert!(
            text.contains(needle),
            "{} missing expected token '{}'",
            path,
            needle
        );
    }

    let root_entries = vfs::readdir("/").expect("readdir /");
    assert!(root_entries.iter().any(|e| e.name == "proc"));
    assert!(root_entries.iter().any(|e| e.name == "mnt"));

    // 5. 校验 statfs 与固定 4 KiB 流式分块读（匹配 Shell 流式 cat）
    let sfs_root = vfs::statfs("/").expect("statfs /");
    assert_eq!(sfs_root.fs_type, "initrd");
    let mut chunk_buf = alloc::vec![0u8; 4096];
    let mut off = 0u64;
    let mut chunks = 0usize;
    let mut total_streamed = 0usize;
    loop {
        let n = vfs::read_at("/mnt/ext4/docs/extent-test.txt", off, &mut chunk_buf)
            .expect("streaming read_at extent-test.txt");
        if n == 0 {
            break;
        }
        chunks += 1;
        total_streamed += n;
        off += n as u64;
    }
    let exp_meta = vfs::stat("/mnt/ext4/docs/extent-test.txt").expect("stat extent-test.txt");
    assert_eq!(total_streamed as u64, exp_meta.size);
    assert!(chunks >= 4, "streaming cat must iterate multiple 4 KiB chunks");

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m VFS + InitRD + /proc: USTAR root ({} entries), confined resolve, streaming cat ({}x4K={}B) & 6 /proc files verified",
        root_entries.len(),
        chunks,
        total_streamed
    );
}

/// M3a-2. 验证 Buddy 页帧后备的页缓存 LRU vs Clock 热切换、淘汰与零页帧泄漏。
#[cfg(feature = "qemu-test")]
pub fn test_page_cache_lru_clock() {
    use crate::fs::page_cache::{self, CachePolicy};

    let buddy_before = buddy::stats().free_frames;
    let res = page_cache::benchmark_lru_vs_clock().expect("page cache benchmark");
    assert!(res.lru_hits > 0 && res.clock_hits > 0, "Page cache must record hits");
    assert!(
        res.lru_evictions > 0 && res.clock_evictions > 0,
        "Page cache benchmark must exercise evictions"
    );

    // 校验热切换接口
    let orig = page_cache::current_policy();
    page_cache::set_policy(CachePolicy::Clock);
    assert_eq!(page_cache::current_policy(), CachePolicy::Clock);
    page_cache::set_policy(CachePolicy::Lru);
    assert_eq!(page_cache::current_policy(), CachePolicy::Lru);
    page_cache::set_policy(orig);

    let buddy_after = buddy::stats().free_frames;
    assert!(
        buddy_after >= buddy_before,
        "Page cache benchmark leaked Buddy frames (before={}, after={})",
        buddy_before,
        buddy_after
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Page Cache (LRU vs Clock): cap={}p, LRU hits={}/{}, Clock hits={}/{}, evicts={}/{}",
        res.cache_pages,
        res.lru_hits,
        res.total_ops,
        res.clock_hits,
        res.total_ops,
        res.lru_evictions,
        res.clock_evictions
    );
}

/// M3a-3. 验证标准 `ext4` 读写、未写入区间、满叶内部空洞分裂、原地截断、偏移边界与 JBD2 WAL/崩溃恢复。
#[cfg(feature = "qemu-test")]
pub fn test_ext4_rw_extents_and_jbd2() {
    use crate::fs;
    use crate::fs::vfs;

    let ext4 = fs::mounted_ext4().expect("ext4 must be mounted at /mnt/ext4");

    // 1. 读取 mkfs.ext4 预置单块与多块文件
    let welcome = vfs::read_to_vec("/mnt/ext4/welcome.txt").expect("read ext4 welcome.txt");
    assert!(
        core::str::from_utf8(&welcome)
            .unwrap()
            .contains("VexelOS standard Linux ext4")
    );
    let big = vfs::read_to_vec("/mnt/ext4/docs/extent-test.txt").expect("read ext4 extent-test.txt");
    assert!(big.len() > 16 * 1024, "extent-test.txt must span multiple 4 KiB blocks");
    assert!(core::str::from_utf8(&big).unwrap().contains("VEXEL-EXT4-BLOCK-LINE-0299"));

    // 2. 创建目录与文件、验证写入/读回、越界偏移拒绝、原地截断与删除
    let base = "/mnt/ext4/m3a_smoke";
    if vfs::stat(base).is_err() {
        vfs::mkdir(base, 0o755).expect("mkdir /mnt/ext4/m3a_smoke");
    }

    let note_path = "/mnt/ext4/m3a_smoke/verified.txt";
    let payload = b"VexelOS M3a ext4 RW + Extent Tree + JBD2 verified payload!\n";
    vfs::write_all(note_path, payload).expect("write verified.txt");
    let back = vfs::read_to_vec(note_path).expect("read back verified.txt");
    assert_eq!(back.as_slice(), payload, "ext4 readback mismatch");

    // 拒绝超出 u32::MAX 逻辑块的可表示写偏移
    assert_eq!(
        vfs::write_at(note_path, ((u32::MAX as u64) + 1) * 4096, b"OOB"),
        Err(vfs::VfsError::Unsupported),
        "ext4 must reject unrepresentable write offset > u32::MAX blocks"
    );

    // 临时文件原地截断（多块缩减验证空闲块真实归还）与空目录删除测试
    let tmp_dir = "/mnt/ext4/m3a_smoke/tmp_dir";
    let tmp_file = "/mnt/ext4/m3a_smoke/tmp_dir/ephemeral.txt";
    if vfs::stat(tmp_dir).is_err() {
        vfs::mkdir(tmp_dir, 0o755).expect("mkdir tmp_dir");
    }
    let multi_payload = alloc::vec![0x5Au8; 20 * 1024]; // 5 blocks
    vfs::write_all(tmp_file, &multi_payload).expect("write multi-block tmp_file");
    let free_before_trunc = vfs::statfs("/mnt/ext4").expect("statfs ext4").free_blocks;
    vfs::truncate(tmp_file, 6000).expect("in-place truncate tmp_file to 6000B (2 blocks)");
    let free_after_trunc = vfs::statfs("/mnt/ext4").expect("statfs ext4").free_blocks;
    assert_eq!(
        free_after_trunc,
        free_before_trunc + 3,
        "in-place truncate must free exactly 3 trailing blocks"
    );
    let trunc_back = vfs::read_to_vec(tmp_file).expect("read truncated tmp_file");
    assert_eq!(trunc_back.len(), 6000);
    assert!(trunc_back.iter().all(|&b| b == 0x5A));
    assert_eq!(vfs::unlink(tmp_dir), Err(vfs::VfsError::NotEmpty));
    vfs::unlink(tmp_file).expect("unlink tmp_file");
    vfs::unlink(tmp_dir).expect("rmdir tmp_dir");

    // 3. 交替写入两个文件各 6 个 4 KiB 块触发 depth 0 -> depth 1 树分裂
    let frag_a = "/mnt/ext4/m3a_smoke/extent_depth1_a.bin";
    let frag_b = "/mnt/ext4/m3a_smoke/extent_depth1_b.bin";
    let _ = vfs::unlink(frag_a);
    let _ = vfs::unlink(frag_b);
    vfs::create(frag_a, 0o644).expect("create frag_a");
    vfs::create(frag_b, 0o644).expect("create frag_b");

    let mut blk_a = alloc::vec![0u8; 4096];
    let mut blk_b = alloc::vec![0u8; 4096];
    for idx in 0u64..6 {
        blk_a.fill(0xA0u8.wrapping_add(idx as u8));
        blk_b.fill(0xB0u8.wrapping_add(idx as u8));
        vfs::write_at(frag_a, idx * 4096, &blk_a).expect("write interleaved frag_a");
        vfs::write_at(frag_b, idx * 4096, &blk_b).expect("write interleaved frag_b");
    }
    let read_a = vfs::read_to_vec(frag_a).expect("read back frag_a");
    let read_b = vfs::read_to_vec(frag_b).expect("read back frag_b");
    assert_eq!(read_a.len(), 6 * 4096);
    assert_eq!(read_b.len(), 6 * 4096);
    for idx in 0usize..6 {
        assert_eq!(read_a[idx * 4096], 0xA0u8.wrapping_add(idx as u8));
        assert_eq!(read_a[idx * 4096 + 4095], 0xA0u8.wrapping_add(idx as u8));
        assert_eq!(read_b[idx * 4096], 0xB0u8.wrapping_add(idx as u8));
        assert_eq!(read_b[idx * 4096 + 4095], 0xB0u8.wrapping_add(idx as u8));
    }

    // 4. 未写入区间（ee_len > 32768）零读 + 局部写转已初始化校验（绝不泄露旧磁盘 0xCC 毒字节）
    let unw_path = "/mnt/ext4/m3a_smoke/unwritten.bin";
    let _ = vfs::unlink(unw_path);
    vfs::create(unw_path, 0o644).expect("create unwritten.bin");
    ext4.debug_attach_unwritten_extent("m3a_smoke/unwritten.bin", 0, 3, 0xCC)
        .expect("attach 3-block unwritten extent");
    let mut ubuf = alloc::vec![0xFFu8; 3 * 4096];
    let n_unw = vfs::read_at(unw_path, 0, &mut ubuf).expect("read unwritten extent");
    assert_eq!(n_unw, 3 * 4096);
    assert!(
        ubuf.iter().all(|&b| b == 0),
        "unwritten extent read leaked stale non-zero disk bytes!"
    );
    let marker = b"VEXEL-UNWRITTEN-CONVERTED";
    vfs::write_at(unw_path, 4096 + 128, marker).expect("partial write into unwritten extent");
    let n_after = vfs::read_at(unw_path, 0, &mut ubuf).expect("read converted unwritten extent");
    assert_eq!(n_after, 3 * 4096);
    assert!(ubuf[..4096 + 128].iter().all(|&b| b == 0), "prefix around partial write must stay zero");
    assert_eq!(&ubuf[4096 + 128..4096 + 128 + marker.len()], marker);
    assert!(
        ubuf[4096 + 128 + marker.len()..].iter().all(|&b| b == 0),
        "suffix around partial write & trailing unwritten block must stay zero"
    );

    // 5. 满叶（340 条）内部逻辑空洞对称分裂测试：稀疏写入偶数逻辑块 0,2,...,678 填满单个外部叶子，
    //    随后在内部空洞 lblk=171 写入触发对称分裂，校验分裂前后全部 341 块精确可读！
    let split_path = "/mnt/ext4/m3a_smoke/interior_split.bin";
    let _ = vfs::unlink(split_path);
    vfs::create(split_path, 0o644).expect("create interior_split.bin");
    let mut sig_buf = alloc::vec![0u8; 4096];
    for i in 0u32..340 {
        let lblk = i * 2;
        let tag = 0x5150_0000_0000_0000u64 | (lblk as u64);
        sig_buf[..8].copy_from_slice(&tag.to_le_bytes());
        vfs::write_at(split_path, (lblk as u64) * 4096, &sig_buf[..8])
            .expect("populate 340-entry extent leaf");
    }
    // 写入内部逻辑空洞 171 -> 强制 340 项满叶对称分裂为两颗键域不交的叶子
    let mid_lblk: u32 = 171;
    let mid_tag = 0x5150_0000_0000_0000u64 | (mid_lblk as u64);
    vfs::write_at(split_path, (mid_lblk as u64) * 4096, &mid_tag.to_le_bytes())
        .expect("interior hole write triggering full-leaf split");

    let mut check8 = [0u8; 8];
    for i in 0u32..340 {
        let lblk = i * 2;
        let expected = 0x5150_0000_0000_0000u64 | (lblk as u64);
        let n = vfs::read_at(split_path, (lblk as u64) * 4096, &mut check8)
            .expect("read split leaf block");
        assert_eq!(n, 8);
        assert_eq!(
            u64::from_le_bytes(check8),
            expected,
            "interior full-leaf split lost or corrupted logical block {}",
            lblk
        );
    }
    let n_mid = vfs::read_at(split_path, (mid_lblk as u64) * 4096, &mut check8)
        .expect("read interior hole block 171");
    assert_eq!(n_mid, 8);
    assert_eq!(u64::from_le_bytes(check8), mid_tag);
    let n_hole = vfs::read_at(split_path, 173u64 * 4096, &mut check8)
        .expect("read untouched hole 173");
    assert_eq!(n_hole, 8);
    assert_eq!(check8, [0u8; 8]);

    // 刷盘同步（含严格 JBD2 WAL 提交），供 QEMU 退出后 e2fsck -fn 零错误检验
    vfs::sync_all().expect("vfs::sync_all");

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m ext4 RW + Extent Tree: create/mkdir/write/in-place-truncate/unlink + unwritten-zero + 340->341 interior leaf split ok"
    );

    // 6. JBD2 崩溃恢复测试（隔离叠加层：已提交重放 vs 未提交撕裂回滚）
    let jrep = ext4.run_journal_recovery_demo().expect("JBD2 recovery demo");
    assert_eq!(jrep.replayed_txns, 1, "expected 1 committed JBD2 txn replayed");
    assert_eq!(jrep.replayed_blocks, 1, "expected 1 committed JBD2 block replayed");
    assert_eq!(jrep.ignored_uncommitted, 1, "expected 1 torn JBD2 txn ignored");
    assert!(jrep.committed_data_verified, "committed JBD2 data must match after replay");
    assert!(jrep.torn_data_rolled_back, "uncommitted JBD2 data must stay rolled back");
    assert!(jrep.journal_clean_after, "JBD2 journal s_start must be 0 after recovery");

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m ext4 JBD2 Recovery: replayed={} txn ({} blk), torn_ignored={}, clean=true",
        jrep.replayed_txns,
        jrep.replayed_blocks,
        jrep.ignored_uncommitted
    );

    // 7. 验证 RAII Ext4TxGuard 早退零 wal_pinned 泄漏、free_block 清脏与 Checkpoint I/O 失败冻结只读
    crate::fs::ext4::verify_tx_guard_and_checkpoint_safety(&ext4)
        .expect("ext4 TxGuard & Checkpoint fail-safe verification failed");
    kprintln!(
        "\x1b[32m[PASS]\x1b[0m ext4 TxGuard & Checkpoint Safety: abort_unpin=0, free_block_clean=ok, ckp_fail_ro=true"
    );
}

/// M3a-4. 验证原生只读 Linux `Btrfs` 超级块、多级 B-Tree CRC32C、真实 `ROOT_REF` 子卷（RW/RO 标志解码）与只读保护。
#[cfg(feature = "qemu-test")]
pub fn test_btrfs_crc32c_and_btree() {
    use crate::fs;
    use crate::fs::vfs;

    let btrfs = fs::mounted_btrfs().expect("btrfs must be mounted at /mnt/btrfs");
    let info = btrfs.volume_info();
    assert!(info.sb_crc_ok, "Btrfs superblock CRC32C must verify");
    assert!(info.chunk_count >= 1, "Btrfs chunk mappings must be non-empty");

    // 1. 验证真实子卷枚举（严格排除全部内部元数据树，含 DATA_RELOC_TREE，并如实解码 RW 与 RDONLY 标志）
    let subvols = btrfs.subvols();
    assert_eq!(
        subvols.len(),
        3,
        "expected exactly 3 genuine subvolumes (FS_TREE + subvol_rw + snap_ro)"
    );
    assert!(
        subvols
            .iter()
            .all(|s| s.tree_id == 5 || (256..=(u64::MAX - 255)).contains(&s.tree_id)),
        "btrfs subvols() must exclude internal metadata trees"
    );
    let sv_rw = subvols
        .iter()
        .find(|s| s.name == "subvol_rw")
        .expect("genuine ROOT_REF subvolume 'subvol_rw' missing");
    assert!(sv_rw.has_root_ref && !sv_rw.read_only, "subvol_rw must have ROOT_REF and flags=RW");
    let sv_ro = subvols
        .iter()
        .find(|s| s.name == "snap_ro")
        .expect("genuine ROOT_REF subvolume 'snap_ro' missing");
    assert!(sv_ro.has_root_ref && sv_ro.read_only, "snap_ro must have ROOT_REF and flags=RDONLY");

    // 2. 跨真实子卷边界读取并深度剖析
    let rw_manifest = vfs::read_to_vec("/mnt/btrfs/subvol_rw/manifest.txt")
        .expect("read btrfs subvol_rw/manifest.txt");
    assert!(core::str::from_utf8(&rw_manifest).unwrap().contains("subvol=subvol_rw"));
    let ro_manifest = vfs::read_to_vec("/mnt/btrfs/snap_ro/manifest.txt")
        .expect("read btrfs snap_ro/manifest.txt");
    assert!(core::str::from_utf8(&ro_manifest).unwrap().contains("subvol=snap_ro"));
    let rep_sv = btrfs
        .inspect_path("snap_ro/manifest.txt")
        .expect("inspect btrfs snap_ro/manifest.txt");
    assert_eq!(rep_sv.tree_id, sv_ro.tree_id);
    assert!(rep_sv.visited_nodes.iter().all(|n| n.crc_ok));

    // 3. 内联 Extent 文件读取与结构检查
    let readme = vfs::read_to_vec("/mnt/btrfs/README.txt").expect("read btrfs README.txt");
    assert!(
        core::str::from_utf8(&readme)
            .unwrap()
            .contains("VexelOS Native Btrfs")
    );
    let rep_inline = btrfs.inspect_path("README.txt").expect("inspect btrfs README.txt");
    assert!(rep_inline.visited_nodes.iter().all(|n| n.crc_ok));
    assert!(!rep_inline.extents.is_empty());

    // 4. 常规多块 Extent 文件读取与多级 B-Tree 轨迹校验
    let large = vfs::read_to_vec("/mnt/btrfs/docs/large-extent.txt")
        .expect("read btrfs docs/large-extent.txt");
    assert!(large.len() > 10 * 1024, "btrfs large-extent.txt must span multiple blocks");
    assert!(
        core::str::from_utf8(&large)
            .unwrap()
            .contains("VEXEL-BTRFS-REG-EXTENT-0199")
    );
    let rep_reg = btrfs
        .inspect_path("docs/large-extent.txt")
        .expect("inspect btrfs docs/large-extent.txt");
    assert!(
        rep_reg.extents.iter().any(|e| !e.inline && !e.sparse && e.physical > 0),
        "expected regular physical extent mapping on large-extent.txt"
    );
    assert!(
        rep_reg.visited_nodes.iter().all(|n| n.crc_ok),
        "all visited B-Tree nodes must pass CRC32C"
    );

    // 5. 验证深层样本目录与只读保护
    let s16 = vfs::read_to_vec("/mnt/btrfs/samples/item_16.txt").expect("read btrfs item_16.txt");
    assert!(core::str::from_utf8(&s16).unwrap().contains("#16"));
    assert_eq!(
        vfs::create("/mnt/btrfs/forbidden.txt", 0o644),
        Err(vfs::VfsError::ReadOnly)
    );

    let after = btrfs.volume_info();
    let root_ref_cnt = subvols.iter().filter(|s| s.has_root_ref).count();
    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Btrfs CRC32C + B-Tree: sb_crc={:#010x} OK, depth={}, nodes_verified={}, chunks={}, subvols={} (root_refs={}, rw+ro verified)",
        after.sb_crc32c,
        rep_reg.btree_depth,
        after.verified_nodes,
        after.chunk_count,
        after.subvol_count,
        root_ref_cnt
    );
}

/// 仅限 `qemu-test`：在多任务 TID 1 中执行 M3a 存储与文件系统全栈自检套件。
#[cfg(feature = "qemu-test")]
pub fn run_all_m3a_selftests(_strict_smoke: bool) {
    kprintln!("\x1b[1;36m--- VexelOS M3a Storage, VFS, Page Cache, ext4 & Btrfs Self-Tests ---\x1b[0m");
    test_vfs_initrd_and_procfs();
    test_page_cache_lru_clock();
    test_ext4_rw_extents_and_jbd2();
    test_btrfs_crc32c_and_btree();
}

/// M3b-1. 静态 ELF64 加载器安全边界校验（拒绝 W^X 违例、非法魔数与高半核越界段，零帧泄露）。
#[cfg(feature = "qemu-test")]
pub fn test_m3b_elf_loader_hardening() {
    use crate::user::elf::{self, ElfError};

    let free_before = buddy::stats().free_frames;

    // 1. 截断/非法魔数必须拒绝
    assert_eq!(elf::load_elf64(&[0u8; 16]).err(), Some(ElfError::Truncated));
    let mut bad = [0u8; 128];
    assert_eq!(elf::load_elf64(&bad).err(), Some(ElfError::InvalidHeader));

    // 2. 构造合法 ELF64 头 + 违反 W^X (PF_R|PF_W|PF_X = 7) 的 PT_LOAD 段，必须拒绝
    bad[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    bad[4] = 2; // ELFCLASS64
    bad[5] = 1; // ELFDATA2LSB
    bad[6] = 1; // EV_CURRENT
    bad[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    bad[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    bad[20..24].copy_from_slice(&1u32.to_le_bytes());
    bad[24..32].copy_from_slice(&0x0040_0000u64.to_le_bytes()); // e_entry
    bad[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff = 64
    bad[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    bad[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum = 1
    // PT_LOAD header @ offset 64
    bad[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    bad[68..72].copy_from_slice(&7u32.to_le_bytes()); // PF_R | PF_W | PF_X (W^X violation!)
    bad[72..80].copy_from_slice(&0u64.to_le_bytes()); // p_offset
    bad[80..88].copy_from_slice(&0x0040_0000u64.to_le_bytes()); // p_vaddr
    bad[96..104].copy_from_slice(&64u64.to_le_bytes()); // p_filesz
    bad[104..112].copy_from_slice(&4096u64.to_le_bytes()); // p_memsz
    assert_eq!(
        elf::load_elf64(&bad).err(),
        Some(ElfError::WriteExecuteViolation),
        "ELF64 loader must reject PF_W|PF_X segments"
    );

    // 3. 越界内核高半地址段必须拒绝
    bad[68..72].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    bad[80..88].copy_from_slice(&0xffff_8000_0000_0000u64.to_le_bytes()); // kernel VA!
    assert_eq!(
        elf::load_elf64(&bad).err(),
        Some(ElfError::BoundsViolation),
        "ELF64 loader must reject kernel-half PT_LOAD segments"
    );

    // 4. p_memsz == 0 但 p_filesz > 0 必须在跳过零长段之前被拒绝
    bad[80..88].copy_from_slice(&0x0040_0000u64.to_le_bytes());
    bad[96..104].copy_from_slice(&16u64.to_le_bytes()); // p_filesz = 16
    bad[104..112].copy_from_slice(&0u64.to_le_bytes()); // p_memsz = 0!
    assert_eq!(
        elf::load_elf64(&bad).err(),
        Some(ElfError::BoundsViolation),
        "ELF64 loader must validate p_filesz <= p_memsz before skipping p_memsz == 0"
    );

    // 5. PT_INTERP 与 PT_DYNAMIC 必须拒绝
    bad[64..68].copy_from_slice(&3u32.to_le_bytes()); // PT_INTERP
    assert_eq!(
        elf::load_elf64(&bad).err(),
        Some(ElfError::DynamicNotSupported),
        "ELF64 loader must reject PT_INTERP"
    );
    bad[64..68].copy_from_slice(&2u32.to_le_bytes()); // PT_DYNAMIC
    assert_eq!(
        elf::load_elf64(&bad).err(),
        Some(ElfError::DynamicNotSupported),
        "ELF64 loader must reject PT_DYNAMIC"
    );

    // 6. e_entry 落在同页但超出 [p_vaddr, p_vaddr + p_memsz) 的页填充区必须拒绝
    bad[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    bad[68..72].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    bad[72..80].copy_from_slice(&0u64.to_le_bytes()); // p_offset
    bad[80..88].copy_from_slice(&0x0040_0000u64.to_le_bytes()); // p_vaddr
    bad[96..104].copy_from_slice(&64u64.to_le_bytes()); // p_filesz = 64
    bad[104..112].copy_from_slice(&64u64.to_le_bytes()); // p_memsz = 64
    bad[24..32].copy_from_slice(&0x0040_0100u64.to_le_bytes()); // e_entry in page padding!
    assert_eq!(
        elf::load_elf64(&bad).err(),
        Some(ElfError::InvalidEntryPoint),
        "ELF64 loader must reject e_entry in page padding outside [p_vaddr, p_vaddr+p_memsz)"
    );

    // 7. 超出累计页数预算的超大 .bss 段必须拒绝
    bad[24..32].copy_from_slice(&0x0040_0000u64.to_le_bytes());
    bad[104..112].copy_from_slice(&(4u64 * 1024 * 1024).to_le_bytes()); // 4 MiB > 2 MiB budget
    assert_eq!(
        elf::load_elf64(&bad).err(),
        Some(ElfError::OutOfMemory),
        "ELF64 loader must enforce aggregate p_memsz page budget"
    );

    let free_after = buddy::stats().free_frames;
    assert_eq!(
        free_before, free_after,
        "ELF64 rejection leaked Buddy frames ({} -> {})",
        free_before, free_after
    );

    kprintln!("\x1b[32m[PASS]\x1b[0m ELF64 Loader Hardening: W^X + bounds + PT_INTERP/DYNAMIC + entry-range + budget + zero-leak verified");
}

/// M3b-2. 运行 `/bin/hello.elf` 验证 Ring 3 `iretq` 入口、`SYSCALL`/`SYSRET`、`getpid`、VFS 与 `/proc` 读取。
#[cfg(feature = "qemu-test")]
pub fn test_m3b_hello_ring3() {
    use crate::user;

    let syscalls_before = user::syscall::total_syscalls();
    let (pid, exit_code) =
        user::run_elf_and_wait("/bin/hello.elf").expect("failed to execute /bin/hello.elf");
    assert_eq!(exit_code, 0, "/bin/hello.elf exited with non-zero status {}", exit_code);
    let syscalls_delta = user::syscall::total_syscalls().saturating_sub(syscalls_before);
    assert!(syscalls_delta >= 6, "expected >= 6 Ring 3 syscalls from hello.elf");

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Ring 3 /bin/hello.elf: pid={} exit=0 syscalls={}",
        pid,
        syscalls_delta
    );
}

/// M3b-3. 运行 `/bin/cow_demo.elf` 验证 Demand Paging + 真 CoW `fork()` 隔离与退出后 0 Buddy 帧泄露。
#[cfg(feature = "qemu-test")]
pub fn test_m3b_cow_fork_zero_leak() {
    use crate::mm::address_space;
    use crate::user;

    sched::reap_exited();
    let free_before = buddy::stats().free_frames;
    let cow_before = address_space::cow_fault_count();
    let demand_before = idt::demand_fault_count();

    let (pid, exit_code) =
        user::run_elf_and_wait("/bin/cow_demo.elf").expect("failed to execute /bin/cow_demo.elf");
    assert_eq!(exit_code, 0, "/bin/cow_demo.elf exited with non-zero status {}", exit_code);

    sched::reap_exited();
    let cow_delta = address_space::cow_fault_count().saturating_sub(cow_before);
    let demand_delta = idt::demand_fault_count().saturating_sub(demand_before);
    let free_after = buddy::stats().free_frames;

    assert!(demand_delta >= 2, "expected >= 2 user demand page faults in cow_demo (got {})", demand_delta);
    assert!(cow_delta >= 1, "expected >= 1 CoW page fault in cow_demo (got {})", cow_delta);
    assert_eq!(
        free_before, free_after,
        "cow_demo leaked Buddy frames after exit/reap (before={}, after={}, leaked={})",
        free_before,
        free_after,
        free_before.saturating_sub(free_after)
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Ring 3 CoW fork() (/bin/cow_demo.elf): pid={} exit=0 demand_pf=+{} cow_pf=+{} leaked_frames=0",
        pid,
        demand_delta,
        cow_delta
    );
}

/// M3b-4. 运行 `/bin/cap_demo.elf` 验证 FreeBSD Capsicum 独占 scratch (`O_EXCL`)、`CAP_DERIVE` 单调衰减拒绝、
/// `CAP_ENTER` 不可逆能力模式 (`ECAPMODE` + `fork` 继承)、跨进程 `CAP_REVOKE` 级联吊销与零泄漏清理。
#[cfg(feature = "qemu-test")]
pub fn test_m3b_capsicum_capabilities() {
    use crate::fs::{page_cache, vfs};
    use crate::user;

    // 预热 1 轮稳定懒初始化容器与 PageCache/SLUB 缓存，再对实测轮次严格核验 Buddy/SLUB/CapTree 三重零泄漏
    let (_, warm_rc) =
        user::run_elf_and_wait("/bin/cap_demo.elf").expect("warmup /bin/cap_demo.elf failed");
    assert_eq!(warm_rc, 0, "warmup /bin/cap_demo.elf exited non-zero: {}", warm_rc);
    vfs::sync_all().expect("vfs::sync_all after cap_demo warmup");
    sched::reap_exited();

    let free_before = buddy::stats().free_frames;
    let slab_before = buddy::stats().slab_frames;
    let pc_before = page_cache::stats().cached_pages;
    let rd_before = crate::drivers::block::ramdisk_overlay_frames();
    let slub_before = slub::snapshot();
    let audit_before = user::cap::audit_stats();
    let cap_nodes_before = user::cap::active_node_count();

    let (pid, exit_code) =
        user::run_elf_and_wait("/bin/cap_demo.elf").expect("failed to execute /bin/cap_demo.elf");
    assert_eq!(exit_code, 0, "/bin/cap_demo.elf exited with non-zero status {}", exit_code);

    vfs::sync_all().expect("vfs::sync_all after cap_demo");
    sched::reap_exited();
    assert_eq!(
        user::cap::active_node_count(),
        cap_nodes_before,
        "cap_demo leaked CAP_TREE nodes!"
    );

    // 确认 /mnt/ext4 上无 .cap_demo_* 临时文件残留（必须在采样 SLUB 前释放临时 Vec<DirEntry>！）
    {
        let entries = vfs::readdir("/mnt/ext4").expect("readdir /mnt/ext4 after cap_demo");
        assert!(
            !entries.iter().any(|e| e.name.starts_with(".cap_demo_")),
            "cap_demo left residual scratch file on /mnt/ext4!"
        );
    }

    let free_after = buddy::stats().free_frames;
    let slab_after = buddy::stats().slab_frames;
    let pc_after = page_cache::stats().cached_pages;
    let rd_after = crate::drivers::block::ramdisk_overlay_frames();
    let slub_after = slub::snapshot();
    let raw_buddy_delta = (free_before as isize) - (free_after as isize);
    let pc_delta = (pc_after as isize) - (pc_before as isize);
    let slab_delta = (slab_after as isize) - (slab_before as isize);
    let rd_delta = (rd_after as isize) - (rd_before as isize);
    let net_buddy_leaked = raw_buddy_delta - pc_delta - slab_delta - rd_delta;
    assert_eq!(
        net_buddy_leaked, 0,
        "cap_demo leaked {} Buddy frames (raw={}, pc_delta={}, slab_delta={}, rd_delta={})",
        net_buddy_leaked, raw_buddy_delta, pc_delta, slab_delta, rd_delta
    );
    assert_eq!(
        slub_after.total_active_objects, slub_before.total_active_objects,
        "cap_demo leaked SLUB active objects (before={}, after={})",
        slub_before.total_active_objects, slub_after.total_active_objects
    );
    assert_eq!(
        slub_after.large_active_pages, slub_before.large_active_pages,
        "cap_demo leaked SLUB large pages"
    );

    let audit_after = user::cap::audit_stats();
    assert!(
        audit_after.derives > audit_before.derives,
        "expected CAP_DERIVE audit event"
    );
    assert!(
        audit_after.revokes > audit_before.revokes,
        "expected CAP_REVOKE audit event"
    );
    assert!(
        audit_after.cap_denials > audit_before.cap_denials,
        "expected EACCES CAP_DENIED audit event"
    );
    assert!(
        audit_after.revoked_denials > audit_before.revoked_denials,
        "expected EREVOKED CAP_REVOKED audit event"
    );
    assert!(
        audit_after.cap_mode_enters > audit_before.cap_mode_enters,
        "expected CAP_ENTER audit event"
    );
    assert!(
        audit_after.cap_mode_denials >= audit_before.cap_mode_denials + 3,
        "expected >= 3 ECAPMODE audit events (open + unlink + inherited fork open)"
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Capsicum Capability FD (/bin/cap_demo.elf): pid={} exit=0 derives={} revokes={} EACCES={} ECAPMODE={} EREVOKED={} leaked_frames=0",
        pid,
        audit_after.derives - audit_before.derives,
        audit_after.revokes - audit_before.revokes,
        audit_after.cap_denials - audit_before.cap_denials,
        audit_after.cap_mode_denials - audit_before.cap_mode_denials,
        audit_after.revoked_denials - audit_before.revoked_denials
    );
}

/// M3b-5. 运行 `/bin/fault_demo.elf` 验证非法 Ring 3 内核地址读取被安全捕获为 `-11` (`SIGSEGV`) 且内核健康。
#[cfg(feature = "qemu-test")]
pub fn test_m3b_user_fault_containment() {
    use crate::user;

    sched::reap_exited();
    let free_before = buddy::stats().free_frames;
    let audit_before = user::cap::audit_stats();

    let (pid, exit_code) =
        user::run_elf_and_wait("/bin/fault_demo.elf").expect("failed to execute /bin/fault_demo.elf");
    assert_eq!(
        exit_code, -11,
        "/bin/fault_demo.elf must be terminated with -11 (SIGSEGV), got {}",
        exit_code
    );

    sched::reap_exited();
    let audit_after = user::cap::audit_stats();
    assert!(
        audit_after.user_faults > audit_before.user_faults,
        "expected USER_FAULT audit event for fault_demo"
    );
    let free_after = buddy::stats().free_frames;
    assert_eq!(
        free_before, free_after,
        "fault_demo termination leaked Buddy frames (before={}, after={})",
        free_before, free_after
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Ring 3 Fault Containment (/bin/fault_demo.elf): pid={} exit=-11 (SIGSEGV) user_faults={} leaked_frames=0",
        pid,
        audit_after.user_faults - audit_before.user_faults
    );
}

/// 构造最小合法静态 ELF64 探测镜像（1 个 R|X `PT_LOAD` 段于 `0x0040_0000`，`e_entry = 0x0040_0000`）。
#[cfg(feature = "qemu-test")]
fn build_synthetic_elf64(code: &[u8]) -> Vec<u8> {
    assert!(!code.is_empty() && code.len() <= 4096);
    let mut img = alloc::vec![0u8; 0x1000 + code.len()];
    img[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    img[4] = 2; // ELFCLASS64
    img[5] = 1; // ELFDATA2LSB
    img[6] = 1; // EV_CURRENT
    img[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    img[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    img[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    img[24..32].copy_from_slice(&0x0040_0000u64.to_le_bytes()); // e_entry
    img[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    img[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    img[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    img[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

    // Program header 0: PT_LOAD (PF_R | PF_X)
    img[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    img[68..72].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    img[72..80].copy_from_slice(&0x1000u64.to_le_bytes()); // p_offset
    img[80..88].copy_from_slice(&0x0040_0000u64.to_le_bytes()); // p_vaddr
    img[88..96].copy_from_slice(&0x0040_0000u64.to_le_bytes()); // p_paddr
    img[96..104].copy_from_slice(&(code.len() as u64).to_le_bytes()); // p_filesz
    img[104..112].copy_from_slice(&(code.len() as u64).to_le_bytes()); // p_memsz
    img[112..120].copy_from_slice(&0x1000u64.to_le_bytes()); // p_align

    img[0x1000..0x1000 + code.len()].copy_from_slice(code);
    img
}

/// M3b-6. 重复 Ring 3 spawn 与 CoW `fork()` 压力回归：严格验证 SLUB 活跃对象数与 Buddy 空闲帧均 0 泄露（消除 128B 堆闭包泄露）。
#[cfg(feature = "qemu-test")]
pub fn test_m3b_repeated_spawn_fork_zero_leak() {
    use crate::user;

    // 预热 1 轮使懒初始化容器稳定，随后精确核对 SLUB 活跃对象与 Buddy 空闲帧回归基线
    let (_, rc_w1) = user::run_elf_and_wait("/bin/hello.elf").expect("warmup hello.elf");
    assert_eq!(rc_w1, 0);
    let (_, rc_w2) = user::run_elf_and_wait("/bin/cow_demo.elf").expect("warmup cow_demo.elf");
    assert_eq!(rc_w2, 0);
    sched::reap_exited();

    let buddy_before = buddy::stats().free_frames;
    let slub_before = slub::snapshot();

    const ROUNDS: usize = 4;
    for _ in 0..ROUNDS {
        let (_, rc1) = user::run_elf_and_wait("/bin/hello.elf").expect("repeat hello.elf");
        assert_eq!(rc1, 0);
        let (_, rc2) = user::run_elf_and_wait("/bin/cow_demo.elf").expect("repeat cow_demo.elf");
        assert_eq!(rc2, 0);
        sched::reap_exited();
    }

    let buddy_after = buddy::stats().free_frames;
    let slub_after = slub::snapshot();

    assert_eq!(
        slub_after.total_active_objects, slub_before.total_active_objects,
        "Repeated Ring 3 spawn/fork leaked SLUB objects ({} -> {})",
        slub_before.total_active_objects, slub_after.total_active_objects
    );
    assert_eq!(
        slub_after.large_active_pages, slub_before.large_active_pages,
        "Repeated Ring 3 spawn/fork leaked SLUB large pages ({} -> {})",
        slub_before.large_active_pages, slub_after.large_active_pages
    );
    assert_eq!(
        buddy_after, buddy_before,
        "Repeated Ring 3 spawn/fork leaked Buddy frames ({} -> {})",
        buddy_before, buddy_after
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Ring 3 Spawn/Fork Zero-Leak ({}x hello+cow): slub_objs {}=={}, buddy_free {}=={}",
        ROUNDS,
        slub_before.total_active_objects,
        slub_after.total_active_objects,
        buddy_before,
        buddy_after
    );
}

/// M3b-7. 验证 `waitpid` 非子进程/高位截断拒绝、通配 `waitpid(-1)` 任意子进程先退出唤醒、`EFAULT` 僵尸保留及 `PROT_NONE` 拒绝。
#[cfg(feature = "qemu-test")]
pub fn test_m3b_waitpid_and_syscall_hardening() {
    use crate::user;
    use crate::user::syscall::ECHILD;

    sched::reap_exited();
    let buddy_before = buddy::stats().free_frames;
    let my_pid = sched::current_tid();

    // 1. 通配 waitpid(-1) 唤醒验证：老子进程 A 休眠 10 ticks 后退出 11，新子进程 B 立即退出 22
    let mut sleep_code = Vec::new();
    // mov eax, 35 (SYS_SLEEP); mov edi, 10; syscall; mov eax, 60 (SYS_EXIT); mov edi, 11; syscall; jmp .
    sleep_code.extend_from_slice(&[0xB8, 35, 0, 0, 0]);
    sleep_code.extend_from_slice(&[0xBF, 10, 0, 0, 0]);
    sleep_code.extend_from_slice(&[0x0F, 0x05]);
    sleep_code.extend_from_slice(&[0xB8, 60, 0, 0, 0]);
    sleep_code.extend_from_slice(&[0xBF, 11, 0, 0, 0]);
    sleep_code.extend_from_slice(&[0x0F, 0x05, 0xEB, 0xFE]);

    let fast_code: [u8; 14] = [
        0xB8, 60, 0, 0, 0, // mov eax, 60 (SYS_EXIT)
        0xBF, 22, 0, 0, 0, // mov edi, 22
        0x0F, 0x05,        // syscall
        0xEB, 0xFE,        // jmp .
    ];

    let elf_a = build_synthetic_elf64(&sleep_code);
    let elf_b = build_synthetic_elf64(&fast_code);

    let pid_a = user::exec_elf_from_bytes("wait-slow", &elf_a).expect("spawn slow child A");
    let pid_b = user::exec_elf_from_bytes("wait-fast", &elf_b).expect("spawn fast child B");

    // 校验非子进程、错误父进程与 64-bit 高位截断 PID 均被严格拒绝 (ECHILD)
    let trunc_pid = (1i64 << 32) | (pid_a as i64);
    assert_eq!(
        user::waitpid_peek_for_parent(my_pid, trunc_pid, None),
        Err(ECHILD),
        "waitpid must reject high-bit truncated PID"
    );
    assert_eq!(
        user::waitpid_peek_for_parent(my_pid, 99_999, None),
        Err(ECHILD),
        "waitpid must reject non-child PID"
    );
    assert_eq!(
        user::waitpid_peek_for_parent(9_999, pid_a as i64, None),
        Err(ECHILD),
        "waitpid must reject non-parent caller"
    );

    // 通配 waitpid(-1) 必须被先退出的子进程 B 唤醒（而非死等老子进程 A）
    let (first_pid, first_rc) =
        user::waitpid_peek_for_parent(my_pid, -1, None).expect("wildcard waitpid(-1) #1");
    assert_eq!(
        (first_pid, first_rc),
        (pid_b, 22),
        "wildcard waitpid(-1) must wake on faster younger child B first"
    );
    // 验证未消费前僵尸记录保持存在，随后消费并等待慢子进程 A
    assert_eq!(
        user::waitpid_peek_for_parent(my_pid, pid_b as i64, None),
        Ok((pid_b, 22))
    );
    user::consume_zombie(my_pid, pid_b, None);

    let (second_pid, second_rc) =
        user::waitpid_peek_for_parent(my_pid, -1, None).expect("wildcard waitpid(-1) #2");
    assert_eq!((second_pid, second_rc), (pid_a, 11));
    user::consume_zombie(my_pid, pid_a, None);

    // 2. 端到端 Ring 3 探针：验证 mmap(PROT_NONE/unknown)->EINVAL、waitpid(non-child/trunc)->ECHILD、
    //    以及 waitpid(child, 0x10)->EFAULT 保留僵尸后重试 waitpid(child, &status) 仍精确取得退出码 42！
    let mut probe = Vec::new();
    let emit_fail_if_ne = |buf: &mut Vec<u8>, err_code: u8| {
        // je +12 (跳过 12 字节退出序列)
        buf.extend_from_slice(&[0x74, 0x0C]);
        buf.extend_from_slice(&[0xBF, err_code, 0, 0, 0]); // mov edi, err_code (5B)
        buf.extend_from_slice(&[0xB8, 60, 0, 0, 0]);       // mov eax, 60       (5B)
        buf.extend_from_slice(&[0x0F, 0x05]);              // syscall           (2B)
    };
    // (a) SYS_MMAP_ANON(0, 4096, 0) == EINVAL (-22 = 0xEA)
    probe.extend_from_slice(&[0x31, 0xFF]);                // xor edi, edi
    probe.extend_from_slice(&[0xBE, 0x00, 0x10, 0x00, 0x00]); // mov esi, 4096
    probe.extend_from_slice(&[0x31, 0xD2]);                // xor edx, edx (PROT_NONE)
    probe.extend_from_slice(&[0xB8, 9, 0, 0, 0, 0x0F, 0x05]); // SYS_MMAP_ANON
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0xEA]);    // cmp rax, -22
    emit_fail_if_ne(&mut probe, 1);

    // (b) SYS_MMAP_ANON(0, 4096, 0x80) == EINVAL (-22)
    probe.extend_from_slice(&[0x31, 0xFF]);
    probe.extend_from_slice(&[0xBE, 0x00, 0x10, 0x00, 0x00]);
    probe.extend_from_slice(&[0xBA, 0x80, 0x00, 0x00, 0x00]); // mov edx, 0x80 (unknown prot)
    probe.extend_from_slice(&[0xB8, 9, 0, 0, 0, 0x0F, 0x05]);
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0xEA]);
    emit_fail_if_ne(&mut probe, 2);

    // (c) SYS_WAITPID(1, 0) == ECHILD (-10 = 0xF6)
    probe.extend_from_slice(&[0xBF, 1, 0, 0, 0]);          // mov edi, 1
    probe.extend_from_slice(&[0x31, 0xF6]);                // xor esi, esi
    probe.extend_from_slice(&[0xB8, 61, 0, 0, 0, 0x0F, 0x05]); // SYS_WAITPID
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0xF6]);    // cmp rax, -10
    emit_fail_if_ne(&mut probe, 3);

    // (d) SYS_FORK(): child exits 42, parent stores child_pid in r12
    probe.extend_from_slice(&[0xB8, 57, 0, 0, 0, 0x0F, 0x05]); // SYS_FORK
    probe.extend_from_slice(&[0x48, 0x85, 0xC0]);          // test rax, rax
    probe.extend_from_slice(&[0x75, 0x0C]);                // jnz +12 (parent)
    probe.extend_from_slice(&[0xBF, 42, 0, 0, 0]);         // child: mov edi, 42 (5B)
    probe.extend_from_slice(&[0xB8, 60, 0, 0, 0]);         // child: mov eax, 60 (5B)
    probe.extend_from_slice(&[0x0F, 0x05]);                // child: syscall     (2B)
    probe.extend_from_slice(&[0x49, 0x89, 0xC4]);          // mov r12, rax

    // (e) SYS_WAITPID((1<<32) | child_pid, 0) == ECHILD (-10)
    probe.extend_from_slice(&[0x48, 0xBF, 0, 0, 0, 0, 1, 0, 0, 0]); // movabs rdi, 1<<32
    probe.extend_from_slice(&[0x4C, 0x09, 0xE7]);          // or rdi, r12
    probe.extend_from_slice(&[0x31, 0xF6]);                // xor esi, esi
    probe.extend_from_slice(&[0xB8, 61, 0, 0, 0, 0x0F, 0x05]);
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0xF6]);    // cmp rax, -10
    emit_fail_if_ne(&mut probe, 4);

    // (f) SYS_WAITPID(child_pid, 0x10) == EFAULT (-14 = 0xF2)，且不得丢弃僵尸退出码
    probe.extend_from_slice(&[0x4C, 0x89, 0xE7]);          // mov rdi, r12
    probe.extend_from_slice(&[0xBE, 0x10, 0, 0, 0]);       // mov esi, 0x10 (bad user ptr)
    probe.extend_from_slice(&[0xB8, 61, 0, 0, 0, 0x0F, 0x05]);
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0xF2]);    // cmp rax, -14
    emit_fail_if_ne(&mut probe, 5);

    // (g) 重试 SYS_WAITPID(child_pid, rsp) 必须返回 child_pid 且 [rsp] == 42
    probe.extend_from_slice(&[0x48, 0x83, 0xEC, 0x10]);    // sub rsp, 16
    probe.extend_from_slice(&[0xC7, 0x04, 0x24, 0, 0, 0, 0]); // mov dword ptr [rsp], 0
    probe.extend_from_slice(&[0x4C, 0x89, 0xE7]);          // mov rdi, r12
    probe.extend_from_slice(&[0x48, 0x89, 0xE6]);          // mov rsi, rsp
    probe.extend_from_slice(&[0xB8, 61, 0, 0, 0, 0x0F, 0x05]);
    probe.extend_from_slice(&[0x4C, 0x39, 0xE0]);          // cmp rax, r12
    emit_fail_if_ne(&mut probe, 6);
    probe.extend_from_slice(&[0x83, 0x3C, 0x24, 42]);      // cmp dword ptr [rsp], 42
    emit_fail_if_ne(&mut probe, 7);

    // exit(0)
    probe.extend_from_slice(&[0xBF, 0, 0, 0, 0, 0xB8, 60, 0, 0, 0, 0x0F, 0x05, 0xEB, 0xFE]);

    let probe_elf = build_synthetic_elf64(&probe);
    let (_, probe_rc) =
        user::run_elf_bytes_and_wait("wait-probe", &probe_elf).expect("run waitpid Ring 3 probe");
    assert_eq!(
        probe_rc, 0,
        "waitpid/mmap Ring 3 hardening probe failed at step {}",
        probe_rc
    );
    drop(probe_elf);
    drop(probe);
    drop(elf_b);
    drop(elf_a);
    drop(sleep_code);

    sched::reap_exited();
    let buddy_after = buddy::stats().free_frames;
    assert_eq!(
        buddy_before, buddy_after,
        "waitpid hardening test leaked Buddy frames ({} -> {})",
        buddy_before, buddy_after
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m waitpid & Syscall Hardening: non-child/u64-trunc rejected, wildcard(-1) fast-child-first, EFAULT zombie retained, PROT_NONE->EINVAL ok"
    );
}

/// M3b-8. 验证 Capsicum 全局节点数上限 (`MAX_CAP_NODES=512`)、最大派生深度 (`MAX_CAP_DEPTH=16`) 与有界剪枝零泄露。
#[cfg(feature = "qemu-test")]
pub fn test_m3b_capsicum_quotas() {
    use crate::user::cap::{self, CapError, CapRights, MAX_CAP_DEPTH, MAX_CAP_NODES};

    let base_nodes = cap::active_node_count();

    // 1. 验证最大派生深度 MAX_CAP_DEPTH (16)
    let root = cap::create_root_token(CapRights::ALL).expect("create cap root");
    let mut chain = Vec::with_capacity((MAX_CAP_DEPTH as usize) + 1);
    chain.push(root);
    let mut cur = root;
    for _ in 0..MAX_CAP_DEPTH {
        let (child, _) = cap::derive_token(cur, CapRights::ALL).expect("derive within depth limit");
        chain.push(child);
        cur = child;
    }
    assert_eq!(
        cap::derive_token(cur, CapRights::ALL),
        Err(CapError::MaxDepth),
        "Capsicum derivation beyond MAX_CAP_DEPTH={} must fail with MaxDepth",
        MAX_CAP_DEPTH
    );
    let (revoked_cnt, _) = cap::revoke_token(root).expect("bounded cascade revoke");
    assert_eq!(revoked_cnt, (MAX_CAP_DEPTH as usize) + 1);
    for id in chain {
        cap::release_token(id);
    }
    assert_eq!(
        cap::active_node_count(),
        base_nodes,
        "Capsicum depth chain leaked nodes after revoke+release"
    );

    // 2. 验证全局节点总数配额 MAX_CAP_NODES (512)
    let avail = MAX_CAP_NODES.saturating_sub(base_nodes);
    let mut roots = Vec::with_capacity(avail);
    for _ in 0..avail {
        let id = cap::create_root_token(CapRights::ALL).expect("fill cap tree to quota");
        roots.push(id);
    }
    assert_eq!(cap::active_node_count(), MAX_CAP_NODES);
    assert_eq!(
        cap::create_root_token(CapRights::ALL),
        Err(CapError::QuotaExceeded),
        "create_root_token must reject above MAX_CAP_NODES"
    );
    assert_eq!(
        cap::derive_token(roots[0], CapRights::READ),
        Err(CapError::QuotaExceeded),
        "derive_token must reject above MAX_CAP_NODES"
    );
    for id in roots {
        cap::release_token(id);
    }
    assert_eq!(
        cap::active_node_count(),
        base_nodes,
        "Capsicum quota fill leaked nodes after release"
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Capsicum Quotas: max_depth={} & max_nodes={} enforced, bounded revoke+prune zero-leak ok",
        MAX_CAP_DEPTH,
        MAX_CAP_NODES
    );
}

/// M3b-9. 验证硬件 Ring 3 FP/SIMD 陷阱策略（`#NM`/`#UD` -> `-4 SIGILL`）与非法用户 `RIP`/`RSP` 返回帧安全隔离。
#[cfg(feature = "qemu-test")]
pub fn test_m3b_fp_nm_and_return_frame_containment() {
    use crate::arch::syscall::{
        USER_RFLAGS_ALLOW_MASK, USER_RFLAGS_FORCE_MASK, UserEntryFrame, sanitize_user_frame,
    };
    use crate::mm::addr::USER_LIMIT;
    use crate::mm::address_space::AddressSpace;
    use crate::user::{self, UserProcess, cap::CapTable};

    sched::reap_exited();
    let buddy_before = buddy::stats().free_frames;

    // 1. 校验硬件控制位 CR0.TS=1, CR0.EM=1, CR0.MP=1, CR4.OSFXSR=0, CR4.OSXMMEXCPT=0
    assert!(
        cpu::verify_fp_trap_hw(),
        "Hardware FP/SIMD trap policy (CR0.TS=1, CR4.OSFXSR=0, CR4.OSXMMEXCPT=0) must be active"
    );

    // 2. 校验统一 sanitize_user_frame：拒绝非规范/内核 RIP 与 RSP，白名单清洗 RFLAGS
    assert!(sanitize_user_frame(USER_LIMIT, 0x0000_7fff_0000_0000, 0x0202).is_err());
    assert!(sanitize_user_frame(0xffff_8000_0000_0000, 0x0000_7fff_0000_0000, 0x0202).is_err());
    assert!(sanitize_user_frame(0x0040_0000, USER_LIMIT, 0x0202).is_err());
    assert!(sanitize_user_frame(0x0040_0000, 0xffff_8000_0000_0000, 0x0202).is_err());
    let (rip_ok, rsp_ok, clean_rf) = sanitize_user_frame(
        0x0040_0000,
        0x0000_7fff_0000_0000,
        0xFFFF_FFFF_FFFF_FFFF & !(1 << 9), // 故意清 IF=0 且置位 IOPL/TF/NT/AC/高位
    )
    .expect("valid canonical user RIP/RSP must pass sanitize_user_frame");
    assert_eq!(rip_ok, 0x0040_0000);
    assert_eq!(rsp_ok, 0x0000_7fff_0000_0000);
    assert_eq!(clean_rf, USER_RFLAGS_ALLOW_MASK | USER_RFLAGS_FORCE_MASK);

    // 3. Ring 3 执行 x87 `fldz` -> 确定性触发 #NM (vector 7) 并仅终止该违规任务 (-4 SIGILL)
    let nm_before = idt::nm_trap_count();
    let x87_elf = build_synthetic_elf64(&[0xD9, 0xEE, 0xEB, 0xFE]); // fldz; jmp .
    let (_, x87_rc) = user::run_elf_bytes_and_wait("fp-nm-probe", &x87_elf)
        .expect("run Ring 3 x87 #NM probe");
    assert_eq!(
        x87_rc, -4,
        "Ring 3 x87 instruction must terminate with -4 (SIGILL), got {}",
        x87_rc
    );
    assert!(
        idt::nm_trap_count() > nm_before,
        "Expected Ring 3 x87 probe to trap #NM (vector 7)"
    );

    // 4. Ring 3 执行 SSE `xorps xmm0, xmm0` -> 确定性触发 #UD (CR4.OSFXSR=0) 并仅终止该违规任务 (-4 SIGILL)
    let sse_elf = build_synthetic_elf64(&[0x0F, 0x57, 0xC0, 0xEB, 0xFE]); // xorps xmm0, xmm0; jmp .
    let (_, sse_rc) = user::run_elf_bytes_and_wait("sse-ud-probe", &sse_elf)
        .expect("run Ring 3 SSE probe");
    assert_eq!(
        sse_rc, -4,
        "Ring 3 SSE instruction must terminate with -4 (SIGILL), got {}",
        sse_rc
    );

    // 5. Ring 3 设置内核态非法 RSP (`0xffff_8000_0000_0000`) 发起 SYSCALL -> 在 swapgs/sysretq 前安全拦截并终止 (-11)
    let audit_before = user::cap::audit_stats();
    let bad_rsp_code: [u8; 19] = [
        0x48, 0xBC, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0xFF, 0xFF, // movabs rsp, 0xffff800000000000
        0xB8, 39, 0, 0, 0, // mov eax, 39 (SYS_GETPID)
        0x0F, 0x05,        // syscall
        0xEB, 0xFE,        // jmp .
    ];
    let bad_rsp_elf = build_synthetic_elf64(&bad_rsp_code);
    let (_, bad_rsp_rc) = user::run_elf_bytes_and_wait("bad-rsp-probe", &bad_rsp_elf)
        .expect("run Ring 3 bad RSP syscall probe");
    assert_eq!(
        bad_rsp_rc, -11,
        "Bad user RSP on syscall return must be terminated with -11, got {}",
        bad_rsp_rc
    );

    // 6. 非规范用户返回地址 (`0x0000_8000_0000_0000`) 进入 `return_to_usermode_iretq` -> 在 swapgs/iretq 前安全拦截 (-11)
    let bad_as = AddressSpace::new_user().expect("alloc AS for non-canonical RIP probe");
    let bad_pml4 = bad_as.pml4_phys();
    let bad_pcid = bad_as.pcid();
    let my_pid = sched::current_tid();
    let bad_caps = CapTable::new_with_stdio().expect("alloc caps for non-canonical RIP probe");
    let bad_proc = Arc::new(UserProcess::new(my_pid, bad_as, bad_caps));
    let mut bad_frame = UserEntryFrame::default();
    bad_frame.rcx = 0x0000_8000_0000_0000; // non-canonical RIP!
    bad_frame.r11 = 0x0202;
    bad_frame.user_rsp = 0x0000_7fff_0000_0000;
    let bad_rip_tid = sched::spawn_user_task("bad-rip-probe", bad_pml4, bad_pcid, bad_proc, bad_frame)
        .expect("spawn bad RIP probe");
    let (waited_bad, bad_rip_rc) =
        user::waitpid_peek_for_parent(my_pid, bad_rip_tid as i64, None).expect("wait bad RIP probe");
    user::consume_zombie(my_pid, waited_bad, None);
    assert_eq!(
        bad_rip_rc, -11,
        "Non-canonical RIP on iretq must be terminated with -11, got {}",
        bad_rip_rc
    );

    let audit_after = user::cap::audit_stats();
    assert!(
        audit_after.sysret_blocked >= audit_before.sysret_blocked + 2,
        "Expected >= 2 SYSRET_BLK audit events (bad RSP + non-canonical RIP)"
    );
    drop(bad_rsp_elf);
    drop(sse_elf);
    drop(x87_elf);

    sched::reap_exited();
    let buddy_after = buddy::stats().free_frames;
    assert_eq!(
        buddy_before, buddy_after,
        "FP/return-frame containment test leaked Buddy frames ({} -> {})",
        buddy_before, buddy_after
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Ring 3 FP/SIMD Trap & Return-Frame Containment: CR0.TS=1 #NM(-4) + SSE(-4) + bad-RSP(-11) + non-canonical-RIP(-11) blocked cleanly (0 leaked)"
    );
}

/// M10b: 真多核 SMP 并行调度、跨核 `IPI_RESCHED`、多核并行 Ring 3 CoW 执行与零泄露自检。
#[cfg(feature = "qemu-test")]
#[inline(never)]
pub fn test_m10b_smp_parallel_sched() {
    use core::sync::atomic::{AtomicI32, AtomicU32};
    use crate::arch::{percpu, smp};

    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();

    let buddy_before = buddy::stats();
    let slub_before = slub::snapshot();
    let pc_before = crate::fs::page_cache::stats().cached_pages;
    let rd_before = crate::drivers::block::ramdisk_overlay_frames();
    let online = smp::online_cpu_count().max(1);
    let resched_before = sched::total_ipi_resched();
    let tlb_before = smp::tlb_shootdown_total();

    const ITERS_PER_WORKER: u64 = 50_000;
    let (distinct_cpus, total_work, expected_work, cow_rc, hello_rc) = {
        // 1. 全在线核并行内核工作线程（原子起点屏障确保真硬件并行）
        let started = Arc::new(AtomicUsize::new(0));
        let cpu_bitmap = Arc::new(AtomicU32::new(0));
        let work_sum = Arc::new(IrqSpinLock::new(0u64));

        let mut tids = Vec::with_capacity(online);
        let mut exp_sum = 0u64;
        for idx in 0..online {
            for k in 1..=ITERS_PER_WORKER {
                exp_sum = exp_sum.wrapping_add(k ^ (idx as u64));
            }
            let st = Arc::clone(&started);
            let bm = Arc::clone(&cpu_bitmap);
            let ws = Arc::clone(&work_sum);
            let name = format!("m10b-w{}", idx);
            let tid = sched::spawn(&name, move || {
                let c0 = percpu::current_cpu_id();
                bm.fetch_or(1u32 << (c0 & 31), Ordering::AcqRel);
                st.fetch_add(1, Ordering::AcqRel);
                let mut spin = 0u64;
                while st.load(Ordering::Acquire) < online && spin < 20_000_000 {
                    spin += 1;
                    core::hint::spin_loop();
                }
                let c1 = percpu::current_cpu_id();
                bm.fetch_or(1u32 << (c1 & 31), Ordering::AcqRel);
                let mut local = 0u64;
                for k in 1..=ITERS_PER_WORKER {
                    local = local.wrapping_add(k ^ (idx as u64));
                }
                let mut g = ws.lock();
                *g = g.wrapping_add(local);
            })
            .expect("M10b: spawn parallel kernel worker failed");
            tids.push(tid);
        }

        for tid in tids {
            sched::join(tid);
        }

        let distinct = cpu_bitmap.load(Ordering::Acquire).count_ones() as usize;
        let got_sum = *work_sum.lock();

        // 2. 并行 Ring 3 多核执行：并发运行 /bin/cow_demo.elf (mmap+fork+CoW+TLB Shootdown) 与 /bin/hello.elf
        let r3_started = Arc::new(AtomicUsize::new(0));
        let cow_exit = Arc::new(AtomicI32::new(-1));
        let hello_exit = Arc::new(AtomicI32::new(-1));

        let s1 = Arc::clone(&r3_started);
        let ce = Arc::clone(&cow_exit);
        let t_cow = sched::spawn("m10b-r3-cow", move || {
            s1.fetch_add(1, Ordering::AcqRel);
            let mut spin = 0u64;
            while s1.load(Ordering::Acquire) < 2 && spin < 10_000_000 {
                spin += 1;
                core::hint::spin_loop();
            }
            let (_, rc) = crate::user::run_elf_and_wait("/bin/cow_demo.elf")
                .expect("M10b: parallel /bin/cow_demo.elf failed");
            ce.store(rc, Ordering::Release);
        })
        .expect("M10b: spawn m10b-r3-cow failed");

        let s2 = Arc::clone(&r3_started);
        let he = Arc::clone(&hello_exit);
        let t_hello = sched::spawn("m10b-r3-hello", move || {
            s2.fetch_add(1, Ordering::AcqRel);
            let mut spin = 0u64;
            while s2.load(Ordering::Acquire) < 2 && spin < 10_000_000 {
                spin += 1;
                core::hint::spin_loop();
            }
            let (_, rc) = crate::user::run_elf_and_wait("/bin/hello.elf")
                .expect("M10b: parallel /bin/hello.elf failed");
            he.store(rc, Ordering::Release);
        })
        .expect("M10b: spawn m10b-r3-hello failed");

        sched::join(t_cow);
        sched::join(t_hello);

        (
            distinct,
            got_sum,
            exp_sum,
            cow_exit.load(Ordering::Acquire),
            hello_exit.load(Ordering::Acquire),
        )
    };

    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();

    assert_eq!(
        distinct_cpus, online,
        "M10b: expected parallel workers on all {} online CPUs, observed {}",
        online, distinct_cpus
    );
    assert_eq!(
        total_work, expected_work,
        "M10b: parallel worker accumulation mismatch"
    );
    assert_eq!(cow_rc, 0, "M10b: parallel /bin/cow_demo.elf exited {}", cow_rc);
    assert_eq!(
        hello_rc, 0,
        "M10b: parallel /bin/hello.elf exited {}",
        hello_rc
    );

    let (exit_res, exit_exited) = crate::user::debug_exit_table_counts();
    assert_eq!(
        (exit_res, exit_exited),
        (0, 0),
        "M10b: EXIT_TABLE not clean after parallel Ring 3 (reserved={}, exited={})",
        exit_res,
        exit_exited
    );

    let tlb_after = smp::tlb_shootdown_total();
    assert!(
        tlb_after > tlb_before,
        "M10b: expected tlb_shootdown_total to increase during parallel Ring 3 CoW ({} -> {})",
        tlb_before,
        tlb_after
    );

    let resched_delta = sched::total_ipi_resched().saturating_sub(resched_before);
    if online > 1 {
        assert!(
            resched_delta > 0,
            "M10b: expected IPI_RESCHED > 0 on {}-core SMP",
            online
        );
    }

    let buddy_after = buddy::stats();
    let slub_after = slub::snapshot();
    let pc_after = crate::fs::page_cache::stats().cached_pages;
    let rd_after = crate::drivers::block::ramdisk_overlay_frames();

    let raw_buddy_delta = (buddy_before.free_frames as isize) - (buddy_after.free_frames as isize);
    let pc_delta = (pc_after as isize) - (pc_before as isize);
    let slab_delta = (buddy_after.slab_frames as isize) - (buddy_before.slab_frames as isize);
    let rd_delta = (rd_after as isize) - (rd_before as isize);
    let net_buddy_leaked = raw_buddy_delta - pc_delta - slab_delta - rd_delta;
    assert_eq!(
        net_buddy_leaked, 0,
        "M10b: Buddy frame leak detected (net={}, raw={}, pc={}, slab={}, rd={})",
        net_buddy_leaked, raw_buddy_delta, pc_delta, slab_delta, rd_delta
    );
    assert_eq!(
        slub_after.total_active_objects, slub_before.total_active_objects,
        "M10b: SLUB active object leak ({} -> {})",
        slub_before.total_active_objects, slub_after.total_active_objects
    );
    assert_eq!(
        slub_after.large_active_pages, slub_before.large_active_pages,
        "M10b: SLUB large page leak ({} -> {})",
        slub_before.large_active_pages, slub_after.large_active_pages
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m M10b Multi-Core SMP Scheduler & Parallel Ring 3: cpus={} distinct_worker_cpus={} parallel_ring3=ok resched_ipi={} zero_leak=ok",
        online,
        distinct_cpus,
        resched_delta,
    );
}

/// 仅限 `qemu-test`：在多任务 TID 1 中执行 M3b Ring 3、CoW fork、ELF64 与 Capsicum 全栈自检套件。
#[cfg(feature = "qemu-test")]
pub fn run_all_m3b_selftests(_strict_smoke: bool) {
    kprintln!("\x1b[1;36m--- VexelOS M3b Ring 3 SYSCALL/SYSRET, CoW fork & Capsicum Self-Tests ---\x1b[0m");
    test_m3b_elf_loader_hardening();
    test_m3b_hello_ring3();
    test_m3b_cow_fork_zero_leak();
    test_m3b_capsicum_capabilities();
    test_m3b_user_fault_containment();
    test_m3b_repeated_spawn_fork_zero_leak();
    test_m3b_waitpid_and_syscall_hardening();
    test_m3b_capsicum_quotas();
    test_m3b_fp_nm_and_return_frame_containment();
    test_m10b_smp_parallel_sched();
}

/// M4-1. 验证 4 面板 GOP 遥测 HUD (`F1`–`F4`) 在开中断 (`IF=1`) 双缓冲模式下渲染/切换及退出零泄露。
#[cfg(feature = "qemu-test")]
#[inline(never)]
pub fn test_m4_hud_render_and_switch(kernel_virt_base: u64) {
    use crate::hud::{HudController, HudPanel};

    // 预热一次使 SLUB 小对象缓存稳定，随后严格断言 Buddy 空闲帧与 SLUB 大页/活跃对象 0 泄露
    {
        let mut warm = HudController::new(kernel_virt_base);
        let _ = warm.open(HudPanel::Memory).expect("HUD warmup open must succeed on GOP");
        warm.close();
    }
    sched::reap_exited();

    let buddy_before = buddy::stats().free_frames;
    let slub_before = slub::snapshot();

    let mut hud = HudController::new(kernel_virt_base);
    let (r1, db1, if1) = hud.open(HudPanel::Memory).expect("HUD F1 open");
    assert!(r1 && db1 && if1, "HUD F1 must render double-buffered with IF=1 under CONSOLE lock");

    let (r2a, db2a, if2a) = hud.open(HudPanel::Vmm).expect("HUD F2 open");
    assert!(r2a && db2a && if2a, "HUD F2 preset 0 must render double-buffered with IF=1");
    hud.set_vmm_preset(1); // 2M HugeDemo
    let (r2b, db2b, if2b) = hud.render_now();
    assert!(r2b && db2b && if2b, "HUD F2 2M preset must render double-buffered with IF=1");
    hud.set_vmm_preset(4); // IST1 Guard
    let (r2c, db2c, if2c) = hud.render_now();
    assert!(r2c && db2c && if2c, "HUD F2 Guard preset must render double-buffered with IF=1");

    let (r3, db3, if3) = hud.open(HudPanel::Sched).expect("HUD F3 open");
    assert!(r3 && db3 && if3, "HUD F3 must render double-buffered with IF=1");

    let (r4, db4, if4) = hud.open(HudPanel::FsSec).expect("HUD F4 open");
    assert!(r4 && db4 && if4, "HUD F4 must render double-buffered with IF=1");

    hud.close();
    assert!(!console::is_hud_active(), "HUD must deactivate cleanly on close()");

    let buddy_after = buddy::stats().free_frames;
    let slub_after = slub::snapshot();
    assert_eq!(
        slub_after.total_active_objects, slub_before.total_active_objects,
        "M4 HUD leaked SLUB objects ({} -> {})",
        slub_before.total_active_objects, slub_after.total_active_objects
    );
    assert_eq!(
        slub_after.large_active_pages, slub_before.large_active_pages,
        "M4 HUD leaked SLUB large pages ({} -> {})",
        slub_before.large_active_pages, slub_after.large_active_pages
    );
    assert_eq!(
        buddy_after, buddy_before,
        "M4 HUD leaked Buddy frames ({} -> {})",
        buddy_before, buddy_after
    );
    crate::hud::verify_narrow_task_row_bounds();

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m M4 Telemetry HUD (F1-F4): double-buffered IF=1 render/switch & zero-leak exit verified (buddy {}=={})",
        buddy_before,
        buddy_after
    );
}

/// M4-2. 验证完整 M4 `bench-all` 定量微基准套件（4 大套件、防生产文件误删、隔离缓存对比、零泄露、ext4 临时文件彻底清理）。
#[cfg(feature = "qemu-test")]
#[inline(never)]
pub fn test_m4_bench_all() {
    use crate::fs::vfs::{self, FileType, VfsError};

    // P0-1a 回归验证：绝不提前 unlink 旧固定路径 `/mnt/ext4/m4_bench.tmp`！
    // - 若路径已存在（无论文件或目录），只读快照其元信息且绝不覆盖/删除，运行 `bench-all` 后验证原对象完好无损；
    // - 若返回 `NotFound`，排他创建唯一哨兵并记录 `created_ino`，运行后验证无损且仅通过原子 `unlink_bound` 删除自建哨兵。
    const SENTINEL_PATH: &str = "/mnt/ext4/m4_bench.tmp";
    const SENTINEL_BYTES: &[u8] = b"VEXEL_M4_SENTINEL_KEEP";

    enum SentinelGuard {
        PreExisting {
            meta: vfs::Metadata,
            prefix: [u8; 32],
            prefix_len: usize,
        },
        OwnedCreated {
            ino: u64,
        },
    }

    let sentinel = match vfs::stat(SENTINEL_PATH) {
        Ok(meta) => {
            let mut prefix = [0u8; 32];
            let prefix_len = if meta.file_type == FileType::File && meta.size > 0 {
                vfs::read_bound(SENTINEL_PATH, meta.ino, 0, &mut prefix)
                    .expect("read pre-existing sentinel prefix")
            } else {
                0
            };
            SentinelGuard::PreExisting {
                meta,
                prefix,
                prefix_len,
            }
        }
        Err(VfsError::NotFound) => {
            let created = vfs::create(SENTINEL_PATH, 0o644)
                .expect("exclusively create P0-1a sentinel file");
            let wn = vfs::write_bound(SENTINEL_PATH, created.ino, 0, SENTINEL_BYTES)
                .expect("write_bound P0-1a sentinel");
            assert_eq!(wn, SENTINEL_BYTES.len());
            vfs::sync_all().expect("sync P0-1a sentinel");
            SentinelGuard::OwnedCreated { ino: created.ino }
        }
        Err(e) => panic!("unexpected vfs::stat error on P0-1a sentinel path: {}", e),
    };

    let rep = crate::bench::run_all_benchmarks();

    match sentinel {
        SentinelGuard::PreExisting {
            meta: orig,
            prefix,
            prefix_len,
        } => {
            let after = vfs::stat(SENTINEL_PATH)
                .expect("pre-existing object at legacy scratch path must survive bench-all intact");
            assert_eq!(after.ino, orig.ino, "bench-all replaced pre-existing inode!");
            assert_eq!(
                after.file_type, orig.file_type,
                "bench-all changed pre-existing file type!"
            );
            assert_eq!(after.size, orig.size, "bench-all modified pre-existing size!");
            assert_eq!(after.mode, orig.mode, "bench-all modified pre-existing mode!");
            assert_eq!(after.nlink, orig.nlink, "bench-all modified pre-existing nlink!");
            assert_eq!(
                after.fs_type, orig.fs_type,
                "bench-all changed pre-existing fs_type!"
            );
            assert_eq!(after, orig, "bench-all modified pre-existing stat metadata!");
            if orig.file_type == FileType::File && prefix_len > 0 {
                let mut check = [0u8; 32];
                let rn = vfs::read_bound(SENTINEL_PATH, orig.ino, 0, &mut check)
                    .expect("read_bound pre-existing file after bench-all");
                assert_eq!(
                    &check[..rn.min(prefix_len)],
                    &prefix[..prefix_len],
                    "bench-all corrupted pre-existing file contents!"
                );
            }
        }
        SentinelGuard::OwnedCreated { ino: created_ino } => {
            let after = vfs::stat_bound(SENTINEL_PATH, created_ino)
                .expect("owned P0-1a sentinel inode must survive bench-all");
            assert_eq!(after.ino, created_ino);
            assert_eq!(after.file_type, FileType::File);
            assert_eq!(after.size, SENTINEL_BYTES.len() as u64);
            let mut check_buf = [0u8; 32];
            let rn = vfs::read_bound(SENTINEL_PATH, created_ino, 0, &mut check_buf)
                .expect("read_bound owned P0-1a sentinel");
            assert_eq!(
                &check_buf[..rn],
                SENTINEL_BYTES,
                "bench-all corrupted owned sentinel file at legacy scratch path!"
            );
            vfs::unlink_bound(SENTINEL_PATH, created_ino)
                .expect("atomic unlink_bound owned P0-1a sentinel");
            vfs::sync_all().expect("sync cleanup P0-1a sentinel");
            assert!(
                matches!(vfs::stat(SENTINEL_PATH), Err(VfsError::NotFound)),
                "owned P0-1a sentinel still present after unlink_bound"
            );
        }
    }

    assert!(rep.all_ok, "M4 bench-all fail-closed all_ok gate must pass");

    let mem = rep.mem.expect("M4 bench-all Memory Suite must succeed");
    assert_eq!(mem.buddy_leaked_frames, 0, "Memory Suite leaked Buddy frames");
    assert!(mem.paging.cycles_4k_median > 0 && mem.paging.cycles_2m_median > 0);
    assert!(mem.buddy_o0_cyc_per_op > 0 && mem.buddy_o9_cyc_per_op > 0);

    let sc = rep.sched.expect("M4 bench-all Scheduler Suite must succeed");
    assert!(sc.rr.steady_switches > 0 && sc.mlfq.steady_switches > 0 && sc.eevdf.steady_switches > 0);
    assert!(
        sc.rr.wake_samples > 0 && sc.mlfq.wake_samples > 0 && sc.eevdf.wake_samples > 0,
        "All scheduler policies must record >= 1 Wake->Dispatch sample (rr={} mlfq={} eevdf={})",
        sc.rr.wake_samples,
        sc.mlfq.wake_samples,
        sc.eevdf.wake_samples
    );
    assert!(
        sc.pip_off.high_wait_ticks > sc.pip_on.high_wait_ticks,
        "PIP ON must reduce high-prio wait ticks (off={} on={})",
        sc.pip_off.high_wait_ticks,
        sc.pip_on.high_wait_ticks
    );
    assert!(sc.pip_on.pip_inherits >= 1 && sc.pip_on.pip_restores >= 1);

    let st = rep.storage.expect("M4 bench-all Storage Suite must succeed");
    assert!(st.ext4_verified, "ext4 sequential 4K read/write verification failed");
    assert!(st.ext4_cleaned, "ext4 temporary bench file was not cleaned up");
    assert!(st.ext4_write_cycles > 0 && st.ext4_read_cycles > 0 && st.ext4_unlink_cycles > 0);
    assert_eq!(
        st.cache.lru_evictions,
        st.cache.lru_misses.saturating_sub(st.cache.cache_pages as u64),
        "LRU isolated cache benchmark eviction invariant mismatch"
    );
    assert_eq!(
        st.cache.clock_evictions,
        st.cache.clock_misses.saturating_sub(st.cache.cache_pages as u64),
        "Clock isolated cache benchmark eviction invariant mismatch"
    );
    assert_ne!(
        st.cache.lru_hits, st.cache.clock_hits,
        "Isolated LRU vs Clock workload must distinguish recency vs 1-bit second-chance"
    );

    let r3 = rep.ring3.expect("M4 bench-all Ring 3 Suite must succeed");
    assert_eq!(r3.exit_code, 0, "/bin/bench_syscall.elf exited non-zero");
    assert!(r3.syscalls_delta >= 1000, "Expected >= 1000 syscalls in bench_syscall.elf");
    assert!(r3.cow_faults_delta >= 4, "Expected >= 4 CoW faults in bench_syscall.elf");
    assert_eq!(r3.buddy_leaked_frames, 0, "Ring 3 bench leaked Buddy frames");
    assert_eq!(r3.slub_leaked_objs, 0, "Ring 3 bench leaked SLUB objects");
    assert_eq!(r3.slub_leaked_large_pages, 0, "Ring 3 bench leaked SLUB large pages");

    let wl = rep.workload.expect("M6 demo workload closure must succeed");
    assert!(wl.passed, "M6 demo workload closure gate must pass");
    assert_eq!(wl.buddy_leaked_frames, 0, "demo workload leaked Buddy frames");
    assert_eq!(wl.slub_leaked_objs, 0, "demo workload leaked SLUB objects");

    let ad = rep.agent_demo.expect("M7 demo agent closure must succeed");
    assert!(ad.passed, "M7 demo agent closure gate must pass");
    assert_eq!(ad.buddy_leaked_frames, 0, "demo agent leaked Buddy frames");
    assert_eq!(ad.slub_leaked_objs, 0, "demo agent leaked SLUB objects");
    assert_eq!(ad.slub_leaked_large_pages, 0, "demo agent leaked SLUB large pages");

    let ab = rep.agent_bench.expect("M7 bench-agent suite must succeed");
    assert!(ab.all_ok, "M7 bench-agent B1-B4 fail-closed gate must pass");
    assert!(
        ab.b3.eevdf_pip_sync_inherits > 0,
        "M7 B3 EEVDF+PIP_ON+SyncGC must trigger real PIP inheritance (got {})",
        ab.b3.eevdf_pip_sync_inherits
    );
    assert!(
        ab.b3.eevdf_pip_inherits > 0,
        "M7 B3 EEVDF+PIP_ON+IDLE_GC must trigger real PIP inheritance (got {})",
        ab.b3.eevdf_pip_inherits
    );
    assert_eq!(ab.b2.split_cow_data_kib, 4);
    assert_eq!(ab.b2.full_copy_kib, 2048);
    assert_eq!(ab.buddy_leaked_frames, 0, "bench-agent leaked Buddy frames");
    assert_eq!(ab.slub_leaked_objs, 0, "bench-agent leaked SLUB objects");
    assert_eq!(ab.slub_leaked_large_pages, 0, "bench-agent leaked SLUB large pages");

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m M7 AI-Native Execution Kernel (demo agent + bench-agent B1-B4): 4 PathClasses + Fence + Secret/ECAPMODE/ECONFLICT + Quota + 2M->4K + Zero-on-Free + IDLE_GC verified (buddy_leaked=0, slub_leaked=0)"
    );
    kprintln!(
        "\x1b[32m[PASS]\x1b[0m M4 Benchmark Suite (bench-all): 4 suites + workload closure verified (mem+sched+storage+ring3+workload, zero-leak=ok, ext4-clean=ok, sentinel-safe=ok)"
    );
}

/// M5-1. 验证分片 `ScanlineBuffer`（含 >4 MiB 1920×1080 跨分片读写与滚动边界）、
/// 嵌套 `console::with_batch` 单次 MMIO 提交、状态栏 `MEM used/total` 口径，以及 COM1 TX 熔断器状态机。
#[cfg(feature = "qemu-test")]
#[inline(never)]
pub fn test_m5_vmware_console_and_serial() {
    use core::sync::atomic::AtomicU32;
    use crate::console::{
        MAX_BACKBUF_CHUNK_BYTES, MAX_BACKBUF_TOTAL_BYTES, ScanlineBuffer,
    };
    use crate::serial::{self, TX_CIRCUIT_BREAKER_THRESHOLD};

    sched::reap_exited();
    let buddy_before = buddy::stats().free_frames;

    // 1. 模拟 >4 MiB 1920x1080x32 (7.91 MiB) 分片 ScanlineBuffer：每片 <= 1 MiB、跨分片像素读写/填充/滚动无损
    {
        let width = 1920usize;
        let height = 1080usize;
        let pitch = width * 4;
        let mut sb = ScanlineBuffer::try_new(width, height, pitch, 4)
            .expect("1920x1080x32 striped ScanlineBuffer allocation must succeed");
        assert!(sb.total_bytes() > 4 * 1024 * 1024);
        assert!(sb.total_bytes() <= MAX_BACKBUF_TOTAL_BYTES);
        assert!(sb.chunk_count() >= 8, "1920x1080x32 must span >= 8 <=1MiB chunks");
        assert!(
            sb.max_chunk_bytes() <= MAX_BACKBUF_CHUNK_BYTES,
            "every ScanlineBuffer chunk must be <= 1 MiB (got {})",
            sb.max_chunk_bytes()
        );

        let rpc = sb.rows_per_chunk();
        assert!(rpc > 18 && rpc < height);

        // 跨分片边界写入哨兵像素并执行跨分片矩形填充与 18px 向上滚动
        let boundary_y = rpc;
        let px_above = 0x0011_2233u32;
        let px_at = 0x00AA_BBCCu32;
        let px_below = 0x0044_5566u32;
        sb.fill_rect(10, boundary_y - 2, 16, 4, px_above);
        sb.write_pixel(15, boundary_y, px_at);
        sb.write_pixel(15, boundary_y + 18, px_below);
        assert_eq!(sb.read_pixel(10, boundary_y - 2), Some(px_above));
        assert_eq!(sb.read_pixel(15, boundary_y), Some(px_at));
        assert_eq!(sb.read_pixel(15, boundary_y + 18), Some(px_below));

        // 向上滚动 18 行（跨分片边界将 chunk 1 的行搬入 chunk 0）
        sb.scroll_rows_up(0, height, 18);
        assert_eq!(
            sb.read_pixel(15, boundary_y - 18),
            Some(px_at),
            "cross-chunk scroll_rows_up lost pixel from chunk boundary"
        );
        assert_eq!(
            sb.read_pixel(15, boundary_y),
            Some(px_below),
            "cross-chunk scroll_rows_up lost pixel below boundary"
        );

        // 超过 16 MiB 上限时必须优雅返回 None（绝不 Panic）
        assert!(
            ScanlineBuffer::try_new(4096, 2160, 4096 * 4, 4).is_none(),
            ">16 MiB ScanlineBuffer must return None gracefully"
        );
    }

    // 校验 1920x1080 分片缓冲释放后零 Buddy 帧泄漏
    let buddy_after_sb = buddy::stats().free_frames;
    assert_eq!(
        buddy_after_sb, buddy_before,
        "1920x1080 ScanlineBuffer leaked Buddy frames ({} -> {})",
        buddy_before, buddy_after_sb
    );

    // 2. 校验嵌套 console::with_batch 提前返回仍恢复计数，且整段批处理仅触发 1 次 MMIO 提交
    assert!(!console::is_batching());
    let flushes_before = console::mmio_flush_count();
    let early_ret: usize = console::with_batch(|| {
        assert!(console::is_batching());
        let inner_val = console::with_batch(|| {
            assert!(console::is_batching());
            kprintln!("[M5-SELFTEST] nested batch line 1");
            kprintln!("[M5-SELFTEST] nested batch line 2");
            assert_eq!(
                console::mmio_flush_count(),
                flushes_before,
                "mid-batch writes must not flush GOP MMIO prematurely"
            );
            42usize
        });
        assert!(
            console::is_batching(),
            "outer batch must remain active after inner BatchGuard drops"
        );
        assert_eq!(
            console::mmio_flush_count(),
            flushes_before,
            "inner BatchGuard drop must not flush GOP MMIO while outer batch is active"
        );
        inner_val
    });
    assert_eq!(early_ret, 42);
    assert!(!console::is_batching(), "batch depth must return to 0 on exit");
    let flushes_after = console::mmio_flush_count();
    assert_eq!(
        flushes_after,
        flushes_before + 1,
        "outermost BatchGuard drop must coalesce all lines into exactly 1 MMIO flush ({} -> {})",
        flushes_before,
        flushes_after
    );

    // 3. 校验状态栏 StatusTelemetry MEM used/total 口径一致性（绝不出现 used > total 或 0/total）
    let b = buddy::stats();
    let t = console::collect_status_telemetry();
    assert_eq!(t.used_mib, b.used_mib());
    assert_eq!(t.free_mib, b.free_mib());
    assert_eq!(t.total_mib, b.total_mib());
    assert!(t.total_mib > 0, "total_mib must be > 0");
    assert!(
        t.used_mib > 0 && t.used_mib <= t.total_mib,
        "used_mib ({}) must satisfy 0 < used_mib <= total_mib ({})",
        t.used_mib,
        t.total_mib
    );
    assert!(
        t.used_mib < t.total_mib / 2,
        "sanity check: idle kernel used_mib ({}) should be small compared to total_mib ({})",
        t.used_mib,
        t.total_mib
    );

    // 4. 在完全隔离的本地原子变量上校验 COM1 TX 熔断器状态机（绝不触碰真实 COM1）
    let sim_timeouts = AtomicU32::new(0);
    let sim_avail = AtomicBool::new(true);
    for _ in 0..(TX_CIRCUIT_BREAKER_THRESHOLD - 1) {
        assert!(
            !serial::advance_tx_breaker_state(&sim_timeouts, &sim_avail, false),
            "breaker must not trip before reaching threshold"
        );
        assert!(sim_avail.load(Ordering::Acquire));
    }
    // 任意一次成功发送必须立即将连续超时计数归零
    assert!(!serial::advance_tx_breaker_state(&sim_timeouts, &sim_avail, true));
    assert_eq!(sim_timeouts.load(Ordering::Acquire), 0);
    assert!(sim_avail.load(Ordering::Acquire));

    // 连续超时达到阈值必须精确触发熔断
    for i in 1..=TX_CIRCUIT_BREAKER_THRESHOLD {
        let tripped = serial::advance_tx_breaker_state(&sim_timeouts, &sim_avail, false);
        if i < TX_CIRCUIT_BREAKER_THRESHOLD {
            assert!(!tripped && sim_avail.load(Ordering::Acquire));
        } else {
            assert!(tripped && !sim_avail.load(Ordering::Acquire));
        }
    }

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m M5 VMware Console/Scanline/Serial: 1920x1080 striped(<=1M/chunk,0-leak), nested-batch(1-flush), MEM={}/{}M, tx-breaker({}) ok",
        t.used_mib,
        t.total_mib,
        TX_CIRCUIT_BREAKER_THRESHOLD
    );
}

/// M7a 双审阻断项全量回归自检：覆盖 P0-1 (`bind_account` 配额迁移)、P0-2 (`/` 与 `/wt` 拒建)、
/// P0-3 (`PageIndex` >256 容量与移除边界)、P1-2 (53-bit `file_id` 代际 + 原子 `WorktreeFs` `ESTALE`)、
/// P1-3 (目录 rename `diff`/`apply` + 自嵌套拒绝 + `opaque` 禁复活 + 路径规范化 + 祖先目录 Fence + 二次 apply 无误报)、
/// P1-4 (`fork()` 有限配额共享账本 + `enable_zero_on_free()` 回溯标记已有私有页)、P1-5 (`AgentRole` 优先级梯度)。
#[cfg(feature = "qemu-test")]
#[inline(never)]
pub fn test_m7a_review_regressions() {
    use alloc::format;
    use alloc::sync::Arc;
    use crate::drivers::block::{BlockDevice, BlockError, SECTORS_PER_4K};
    use crate::fs::checkout::{self, CheckoutError};
    use crate::fs::page_cache::{self, DEFAULT_CACHE_CAPACITY};
    use crate::fs::vfs::{self, VfsError};
    use crate::mm::addr::{PAGE_SIZE_4K, USER_MIN_ADDR, VirtAddr};
    use crate::mm::address_space::{AddressSpace, SandboxMemAccount};
    use crate::mm::{buddy, slub};
    use crate::mm::vma::{VmaArea, VmaFlags, VmaKind};
    use crate::mm::vmm::PageFlags;
    use crate::sched;
    use crate::sched::task::{AgentRole, PRIO_RT_LOW, SpawnConfig};
    use crate::user::{
        UserProcess,
        cap::{self, CapTable},
        syscall::{self, ECAPMODE, EINVAL},
    };

    // 1. P0-2: 严禁 `/`、`/wt` 与 `/proc` 作为 Checkout 基线
    assert_eq!(
        checkout::create_checkout("m7r_bad_root", "/", None),
        Err(CheckoutError::InvalidPath)
    );
    assert_eq!(
        checkout::create_checkout("m7r_bad_wt", "/wt", None),
        Err(CheckoutError::InvalidPath)
    );
    assert_eq!(
        checkout::create_checkout("m7r_bad_proc", "/proc", None),
        Err(CheckoutError::InvalidPath)
    );

    // 2. P0-3: 验证 PageIndex 支持 >256 缓存条目（消除 256 桶满载 IF=0 死循环与 Panic）
    {
        struct SyntheticDev {
            sectors: u64,
        }
        impl BlockDevice for SyntheticDev {
            fn name(&self) -> &str {
                "m7r-pc300"
            }
            fn sector_count(&self) -> u64 {
                self.sectors
            }
            fn read_only(&self) -> bool {
                true
            }
            fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), BlockError> {
                buf.fill((lba & 0xFF) as u8);
                Ok(())
            }
            fn write_sectors(&self, _lba: u64, _buf: &[u8]) -> Result<(), BlockError> {
                Err(BlockError::ReadOnly)
            }
            fn flush(&self) -> Result<(), BlockError> {
                Ok(())
            }
        }

        let dev: Arc<dyn BlockDevice> = Arc::new(SyntheticDev {
            sectors: 320 * SECTORS_PER_4K,
        });
        let synth_dev_id: u32 = 0x7FFF_0001;
        page_cache::set_capacity(320).expect("set_capacity(320) must succeed");
        let mut blk_buf = alloc::vec![0u8; 4096];
        for blk in 0..300u64 {
            page_cache::read_block(synth_dev_id, &dev, blk, &mut blk_buf)
                .expect("read_block across >256 PageIndex entries must succeed");
        }
        // 二次读取验证全部命中，再完整 discard_device 测试 PageIndex::remove 跨越 >256 项无死循环
        for blk in 0..300u64 {
            page_cache::read_block(synth_dev_id, &dev, blk, &mut blk_buf)
                .expect("cached read_block >256 must succeed");
        }
        page_cache::discard_device(synth_dev_id);
        page_cache::set_capacity(DEFAULT_CACHE_CAPACITY)
            .expect("restore DEFAULT_CACHE_CAPACITY must succeed");
    }

    // 3. P0-1 / P1-2 / P1-3: 在临时 ext4 基线上验证 bind_account 配额迁移、53-bit ESTALE、目录 rename diff/apply、opaque 防复活与祖先 Fence
    let base = "/mnt/ext4/.m7a_reg_base";
    let clean_tree = |root: &str| {
        let mut stack = alloc::vec![alloc::string::String::from(root)];
        let mut dirs = alloc::vec::Vec::new();
        while let Some(dir) = stack.pop() {
            let Ok(entries) = vfs::readdir(&dir) else {
                continue;
            };
            dirs.push(dir.clone());
            for e in entries {
                let child = format!("{}/{}", dir, e.name);
                if e.file_type == vfs::FileType::Dir {
                    stack.push(child);
                } else {
                    let _ = vfs::unlink(&child);
                }
            }
        }
        for d in dirs.into_iter().rev() {
            let _ = vfs::unlink(&d);
        }
    };
    clean_tree(base);
    vfs::mkdir(base, 0o755).expect("mkdir m7a_reg_base");
    vfs::mkdir(&format!("{}/src", base), 0o755).expect("mkdir src");
    vfs::mkdir(&format!("{}/cache", base), 0o755).expect("mkdir cache");
    vfs::write_all(&format!("{}/src/a.rs", base), b"pub const V: u32 = 1;\n")
        .expect("seed src/a.rs");
    vfs::write_all(&format!("{}/cache/x.o", base), b"CACHE-OBJ-V1\n").expect("seed cache/x.o");
    let _ = vfs::sync_all();

    // 3a. P0-1: bind_account 原子迁移既有 MemTierFile 配额（超配额拒绑，足额精确扣费）
    {
        let wt_id = checkout::create_checkout("m7r_bind", base, None).expect("create m7r_bind");
        let payload_8k = alloc::vec![0x42u8; 8192]; // 2 页
        vfs::write_all("/wt/m7r_bind/src/a.rs", &payload_8k).expect("write 2 pages");
        let tight_acc = Arc::new(SandboxMemAccount::new_unlimited());
        let _ = tight_acc.tighten_quota(1);
        assert_eq!(
            checkout::bind_account(wt_id, Arc::clone(&tight_acc)),
            Err(CheckoutError::QuotaExceeded),
            "bind_account must reject when existing upper pages exceed new account quota"
        );
        assert_eq!(tight_acc.wt_mem_pages(), 0);

        let ok_acc = Arc::new(SandboxMemAccount::new_unlimited());
        let _ = ok_acc.tighten_quota(3);
        checkout::bind_account(wt_id, Arc::clone(&ok_acc))
            .expect("bind_account must migrate 2 existing pages into 3-page quota");
        assert_eq!(ok_acc.wt_mem_pages(), 2);
        // 再向同一文件追加写入 2 页（总计 4 页 > 3 页上限）必须命中硬配额墙
        let payload_16k = alloc::vec![0x43u8; 16384];
        assert!(
            vfs::write_all("/wt/m7r_bind/src/a.rs", &payload_16k).is_err(),
            "post-bind write exceeding migrated quota must fail"
        );
        checkout::discard_checkout(wt_id, None, true).expect("discard m7r_bind");
        assert_eq!(ok_acc.wt_mem_pages(), 0);
    }

    // 3a-2. Astra P0-2: snap() 产生 frozen_layers（独占层 + fork() 共享层）后 bind_account 必须精确覆盖冻结层页配额且零泄漏
    {
        checkout::gc_drain();
        sched::reap_exited();
        buddy::drain_deferred_refcount_releases();
        let b_before = buddy::stats();
        let s_before = slub::snapshot();

        let payload_8k = alloc::vec![0x55u8; 8192]; // 2 页
        let payload_4k = alloc::vec![0x66u8; 4096]; // 1 页

        // (i) 独占 frozen_layers：写入 2 页 -> snap() 冻结 -> upper 清空 -> bind_account 必须计入 2 页冻结层
        let wt_ex = checkout::create_checkout("m7r_fzn_ex", base, None).expect("create m7r_fzn_ex");
        vfs::write_all("/wt/m7r_fzn_ex/src/a.rs", &payload_8k).expect("write 2 pages before snap");
        let _snap = checkout::snap_checkout(wt_ex).expect("snap m7r_fzn_ex");

        let tight_ex = Arc::new(SandboxMemAccount::new_unlimited());
        let _ = tight_ex.tighten_quota(1);
        assert_eq!(
            checkout::bind_account(wt_ex, Arc::clone(&tight_ex)),
            Err(CheckoutError::QuotaExceeded),
            "bind_account must reject when exclusive frozen_layers exceed quota"
        );
        assert_eq!(tight_ex.wt_mem_pages(), 0);
        assert_eq!(tight_ex.used_pages(), 0);

        let ok_ex = Arc::new(SandboxMemAccount::new_unlimited());
        let _ = ok_ex.tighten_quota(3);
        checkout::bind_account(wt_ex, Arc::clone(&ok_ex))
            .expect("bind_account must charge 2 exclusive frozen_layers pages into 3-page quota");
        assert_eq!(ok_ex.wt_mem_pages(), 2);
        assert_eq!(ok_ex.used_pages(), 2);
        assert!(
            vfs::write_all("/wt/m7r_fzn_ex/src/extra.rs", &payload_8k).is_err(),
            "post-bind write exceeding remaining quota after frozen_layers charge must fail"
        );
        checkout::discard_checkout(wt_ex, None, false).expect("async discard m7r_fzn_ex");
        checkout::gc_drain();
        assert_eq!(ok_ex.wt_mem_pages(), 0);
        assert_eq!(ok_ex.used_pages(), 0);

        // (ii) 跨 fork() 共享 frozen_layers（Arc::strong_count > 1）：计入新账本、支持同/跨账本重绑、销毁后严丝合缝归零
        let wt_p = checkout::create_checkout("m7r_fzn_p", base, None).expect("create m7r_fzn_p");
        vfs::write_all("/wt/m7r_fzn_p/src/a.rs", &payload_8k).expect("write 2 pages in parent");
        let wt_c =
            checkout::fork_checkout(wt_p, "m7r_fzn_c", None).expect("fork m7r_fzn_p -> m7r_fzn_c");

        let tight_sh = Arc::new(SandboxMemAccount::new_unlimited());
        let _ = tight_sh.tighten_quota(1);
        assert_eq!(
            checkout::bind_account(wt_c, Arc::clone(&tight_sh)),
            Err(CheckoutError::QuotaExceeded),
            "bind_account must reject when shared frozen_layers exceed quota"
        );
        assert_eq!(tight_sh.wt_mem_pages(), 0);

        let acc_a = Arc::new(SandboxMemAccount::new_unlimited());
        let _ = acc_a.tighten_quota(3);
        checkout::bind_account(wt_c, Arc::clone(&acc_a))
            .expect("bind_account must charge 2 shared frozen_layers pages into acc_a");
        assert_eq!(acc_a.wt_mem_pages(), 2);
        // 同账本幂等重绑绝不可重复扣费或误报超额
        checkout::bind_account(wt_c, Arc::clone(&acc_a))
            .expect("idempotent re-bind to same account must succeed without double charge");
        assert_eq!(acc_a.wt_mem_pages(), 2);

        // 跨账本重绑必须释放 acc_a 并将 2 页精准转计到 acc_b
        let acc_b = Arc::new(SandboxMemAccount::new_unlimited());
        let _ = acc_b.tighten_quota(3);
        checkout::bind_account(wt_c, Arc::clone(&acc_b))
            .expect("re-bind shared frozen_layers from acc_a to acc_b");
        assert_eq!(acc_a.wt_mem_pages(), 0);
        assert_eq!(acc_a.used_pages(), 0);
        assert_eq!(acc_b.wt_mem_pages(), 2);
        assert!(
            vfs::write_all("/wt/m7r_fzn_c/src/too_big.rs", &payload_8k).is_err(),
            "post-bind write exceeding remaining quota on shared-frozen checkout must fail"
        );
        vfs::write_all("/wt/m7r_fzn_c/src/fits.rs", &payload_4k)
            .expect("1-page write fitting remaining quota must succeed");
        assert_eq!(acc_b.wt_mem_pages(), 3);

        checkout::discard_checkout(wt_p, None, false).expect("async discard m7r_fzn_p");
        checkout::discard_checkout(wt_c, None, false).expect("async discard m7r_fzn_c");
        checkout::gc_drain();
        assert_eq!(acc_a.wt_mem_pages(), 0);
        assert_eq!(acc_b.wt_mem_pages(), 0);
        assert_eq!(acc_b.used_pages(), 0);

        drop(tight_ex);
        drop(ok_ex);
        drop(tight_sh);
        drop(acc_a);
        drop(acc_b);
        drop(payload_8k);
        drop(payload_4k);
        checkout::gc_drain();
        sched::reap_exited();
        buddy::drain_deferred_refcount_releases();
        let b_after = buddy::stats();
        let s_after = slub::snapshot();
        let buddy_leaked = ((b_before.free_frames as isize) - (b_after.free_frames as isize))
            - ((b_after.slab_frames as isize) - (b_before.slab_frames as isize));
        let slub_leaked = (s_after.total_active_objects as isize)
            - (s_before.total_active_objects as isize);
        let slub_large_leaked = (s_after.large_active_pages as isize)
            - (s_before.large_active_pages as isize);
        assert_eq!(
            buddy_leaked, 0,
            "frozen_layers bind_account + gc_drain leaked Buddy frames ({})",
            buddy_leaked
        );
        assert_eq!(
            slub_leaked, 0,
            "frozen_layers bind_account + gc_drain leaked SLUB objects ({})",
            slub_leaked
        );
        assert_eq!(
            slub_large_leaked, 0,
            "frozen_layers bind_account + gc_drain leaked SLUB large pages ({})",
            slub_large_leaked
        );
    }

    // 3a-3. Astra P0-1: 已进入 cap_mode 且已绑定的进程传 arg1 == 0 必须先返回 ECAPMODE 并增加审计计数
    {
        let bound_as = AddressSpace::new_user().expect("cap_mode bound AddressSpace");
        let bound_ct = CapTable::new_with_stdio().expect("cap_mode bound CapTable");
        let bound_proc = UserProcess::new_with_lineage(
            0,
            bound_as,
            bound_ct,
            true,
            0x0001_0001,
            alloc::vec::Vec::new(),
        );
        let aud0 = cap::audit_stats().cap_mode_denials;
        assert_eq!(
            syscall::test_sandbox_bind_wt(&bound_proc, 0),
            ECAPMODE,
            "cap_mode bound process passing wt_id=0 must return ECAPMODE before EINVAL"
        );
        let aud1 = cap::audit_stats().cap_mode_denials;
        assert_eq!(
            aud1,
            aud0 + 1,
            "cap_mode bound process passing wt_id=0 must record CapModeDenied audit event"
        );
        assert_eq!(
            syscall::test_sandbox_bind_wt(&bound_proc, 0x0001_0001),
            0,
            "cap_mode bound process passing identical bound wt_id must remain idempotent Ok(0)"
        );
        assert_eq!(cap::audit_stats().cap_mode_denials, aud1);

        let unbound_as = AddressSpace::new_user().expect("cap_mode unbound AddressSpace");
        let unbound_ct = CapTable::new_with_stdio().expect("cap_mode unbound CapTable");
        let unbound_proc =
            UserProcess::new_with_lineage(0, unbound_as, unbound_ct, true, 0, alloc::vec::Vec::new());
        assert_eq!(
            syscall::test_sandbox_bind_wt(&unbound_proc, 0),
            EINVAL,
            "cap_mode unbound process (cur==0) passing wt_id=0 must return EINVAL"
        );
        assert_eq!(cap::audit_stats().cap_mode_denials, aud1);
        assert_eq!(
            syscall::test_sandbox_bind_wt(&unbound_proc, 0x0001_0001),
            ECAPMODE,
            "cap_mode unbound process passing non-zero wt_id must return ECAPMODE"
        );
        assert_eq!(cap::audit_stats().cap_mode_denials, aud1 + 1);
    }

    // 3b. P1-2: 53-bit file_id 含 generation + 同名槽位复用后旧 ino 原子返回 VfsError::Stale
    {
        let wt1 = checkout::create_checkout("m7r_gen", base, None).expect("create gen1");
        let m1 = vfs::stat("/wt/m7r_gen/src/a.rs").expect("stat gen1");
        let (s1, g1, _, _) = checkout::decode_file_id(m1.ino);
        assert!(s1 >= 1 && g1 >= 1);
        checkout::discard_checkout(wt1, None, true).expect("discard gen1");

        let wt2 = checkout::create_checkout("m7r_gen", base, None).expect("create gen2");
        let m2 = vfs::stat("/wt/m7r_gen/src/a.rs").expect("stat gen2");
        let (s2, g2, _, _) = checkout::decode_file_id(m2.ino);
        assert_eq!(s1, s2);
        assert_ne!(g1, g2, "reused slot must advance file_id generation");
        assert_ne!(m1.ino, m2.ino);
        assert_eq!(
            vfs::stat_bound("/wt/m7r_gen/src/a.rs", m1.ino),
            Err(VfsError::Stale)
        );
        let mut rbuf = [0u8; 32];
        assert_eq!(
            vfs::read_bound("/wt/m7r_gen/src/a.rs", m1.ino, 0, &mut rbuf),
            Err(VfsError::Stale)
        );
        checkout::discard_checkout(wt2, None, true).expect("discard gen2");
    }

    // 3c. P1-3: 路径规范化 + 自嵌套拒绝 + 非空目录拒删 + 目录 rename diff/apply + opaque 防复活 + 二次 apply + 祖先目录 Fence
    {
        assert_eq!(
            checkout::normalize_rel_path("./src//a.rs").as_deref(),
            Ok("src/a.rs")
        );
        assert_eq!(
            checkout::normalize_rel_path("src/../etc"),
            Err(CheckoutError::InvalidPath)
        );

        let wt = checkout::create_checkout("m7r_dir", base, None).expect("create m7r_dir");
        // 祖先目录 Fence bump 必须屏蔽下属 cache/x.o
        assert!(vfs::stat("/wt/m7r_dir/cache/x.o").is_ok());
        checkout::bump_fence_for_path(&format!("{}/cache", base)).expect("bump cache dir fence");
        assert_eq!(
            vfs::stat("/wt/m7r_dir/cache/x.o"),
            Err(VfsError::NotFound),
            "directory fence bump must mask descendant Cache files"
        );

        // 自嵌套目录重命名必须拒绝
        assert_eq!(
            checkout::rename_in_checkout(wt, "src", "src/sub", false),
            Err(CheckoutError::InvalidPath)
        );
        // 非空目录 unlink 必须拒绝
        assert_eq!(
            checkout::unlink_in_checkout(wt, "src", false),
            Err(CheckoutError::NotEmpty)
        );
        // 目录重命名 src -> src_moved
        checkout::rename_in_checkout(wt, "src", "src_moved", false)
            .expect("rename src -> src_moved");
        // 在已迁走目录路径重新 mkdir("src")：opaque=true 必须阻断下层基线 src/a.rs 幽灵复活！
        vfs::mkdir("/wt/m7r_dir/src", 0o755).expect("mkdir opaque src");
        assert_eq!(
            vfs::stat("/wt/m7r_dir/src/a.rs"),
            Err(VfsError::NotFound),
            "opaque dir must not resurrect deleted baseline files"
        );
        assert!(
            vfs::readdir("/wt/m7r_dir/src")
                .expect("readdir opaque src")
                .is_empty()
        );
        // diff 必须精确包含 ('D', "src/a.rs") 与 ('A', "src_moved/a.rs")
        let (diffs, truncated) = checkout::diff_checkout(wt).expect("diff renamed dir");
        assert!(!truncated, "2-entry diff must not be truncated");
        assert!(
            diffs.iter().any(|(t, p)| *t == 'D' && p == "src/a.rs"),
            "diff must include deleted old path src/a.rs"
        );
        assert!(
            diffs.iter().any(|(t, p)| *t == 'A' && p == "src_moved/a.rs"),
            "diff must include renamed new path src_moved/a.rs"
        );
        // apply 落盘 2 项变更（新增 src_moved/a.rs + 删除 src/a.rs），随后清空已提交层并刷新基线；
        // 即使在 1 页紧配额且已 snap 冻结下，二次 apply 也必须严格幂等返回 Ok(0)、0 diffs、目标文件完好且零 MemTier/Buddy 泄漏！
        let mem_tier_0 = checkout::telemetry().mem_tier_pages;
        let tight_apply_acc = Arc::new(SandboxMemAccount::new_unlimited());
        let _ = tight_apply_acc.tighten_quota(1);
        checkout::bind_account(wt, Arc::clone(&tight_apply_acc))
            .expect("bind 1-page account before apply");
        let _snap = checkout::snap_checkout(wt).expect("snap renamed dir before apply");
        let applied = checkout::apply_checkout(wt).expect("apply renamed dir");
        assert_eq!(applied, 2);
        assert_eq!(
            vfs::read_to_vec(&format!("{}/src_moved/a.rs", base)).expect("read committed src_moved/a.rs"),
            b"pub const V: u32 = 1;\n"
        );
        assert_eq!(
            vfs::stat(&format!("{}/src/a.rs", base)),
            Err(VfsError::NotFound)
        );
        let (post_diffs, post_trunc) = checkout::diff_checkout(wt).expect("post-apply diff");
        assert!(!post_trunc && post_diffs.is_empty(), "post-apply diff must be empty");
        let post_stat = checkout::stat_checkout(wt).expect("post-apply stat");
        assert_eq!(post_stat.mem_pages, 0, "post-apply mem_pages must be cleared to 0");
        assert_eq!(post_stat.snap_count, 0, "post-apply frozen_layers must be cleared to 0");
        assert_eq!(tight_apply_acc.wt_mem_pages(), 0, "post-apply account wt_mem_pages must be 0");
        assert_eq!(
            checkout::telemetry().mem_tier_pages,
            mem_tier_0,
            "post-apply global mem_tier_pages must return to baseline"
        );
        let b_2nd0 = buddy::stats();
        let s_2nd0 = slub::snapshot();
        assert_eq!(
            checkout::apply_checkout(wt),
            Ok(0),
            "second apply on unchanged checkout must return Ok(0), not false ECONFLICT or destination delete"
        );
        let b_2nd1 = buddy::stats();
        let s_2nd1 = slub::snapshot();
        assert_eq!(
            b_2nd1.free_frames, b_2nd0.free_frames,
            "second idempotent apply must not leak Buddy frames"
        );
        assert_eq!(
            s_2nd1.large_active_pages, s_2nd0.large_active_pages,
            "second idempotent apply must not leak SLUB large pages"
        );
        assert_eq!(
            vfs::read_to_vec(&format!("{}/src_moved/a.rs", base)).expect("src_moved/a.rs intact after 2nd apply"),
            b"pub const V: u32 = 1;\n",
            "second apply must leave renamed destination intact on base"
        );
        assert_eq!(
            vfs::read_to_vec("/wt/m7r_dir/src_moved/a.rs").expect("read src_moved/a.rs from checkout after apply"),
            b"pub const V: u32 = 1;\n"
        );

        // 同字节不同权限 mode 的覆盖重命名绝不可被去重吞掉，必须提交源 mode（0o755）且提交后零配额/零页泄漏
        vfs::write_all_with_mode(
            "/wt/m7r_dir/src_moved/mode_src.rs",
            b"pub const V: u32 = 1;\n",
            0o755,
        )
        .expect("write identical-bytes 0o755 file");
        assert_eq!(tight_apply_acc.wt_mem_pages(), 1);
        checkout::rename_in_checkout(wt, "src_moved/mode_src.rs", "src_moved/a.rs", false)
            .expect("overwrite-rename identical bytes with 0o755 mode");
        let (mode_diffs, mode_trunc) = checkout::diff_checkout(wt).expect("diff mode-only overwrite");
        assert!(!mode_trunc);
        assert!(
            mode_diffs.iter().any(|(t, p)| *t == 'M' && p == "src_moved/a.rs"),
            "identical-bytes overwrite-rename with different mode must report 'M'"
        );
        assert_eq!(
            checkout::apply_checkout(wt),
            Ok(1),
            "mode-only overwrite-rename must apply 1 change"
        );
        assert_eq!(
            vfs::stat(&format!("{}/src_moved/a.rs", base))
                .expect("stat mode-updated base file")
                .mode
                & 0o7777,
            0o755,
            "apply_checkout must commit source mode 0o755 on identical-bytes overwrite-rename"
        );
        assert_eq!(
            checkout::apply_checkout(wt),
            Ok(0),
            "second apply after mode commit must return Ok(0)"
        );
        assert_eq!(tight_apply_acc.wt_mem_pages(), 0);
        assert_eq!(checkout::telemetry().mem_tier_pages, mem_tier_0);
        checkout::discard_checkout(wt, None, true).expect("discard m7r_dir");
        checkout::gc_drain();
        assert_eq!(checkout::telemetry().mem_tier_pages, mem_tier_0);
    }

    checkout::clear_host_change_log_prefix(base);
    clean_tree(base);
    let _ = vfs::sync_all();

    // 4. P1-4: 有限配额沙箱 fork() 共享父账本；无限配额 fork() 新建独立账本；enable_zero_on_free 回溯标记已有私有页
    {
        let finite_acc = Arc::new(SandboxMemAccount::new_unlimited());
        let _ = finite_acc.tighten_quota(4);
        let mut parent_finite =
            AddressSpace::new_user_with_account(Arc::clone(&finite_acc), false)
                .expect("finite AddressSpace");
        let child_finite = parent_finite.clone_cow().expect("clone_cow finite");
        assert!(
            Arc::ptr_eq(&parent_finite.mem_account(), &child_finite.mem_account()),
            "finite-quota sandbox fork() must share parent SandboxMemAccount"
        );
        drop(child_finite);
        drop(parent_finite);

        let mut parent_unlim = AddressSpace::new_user().expect("unlimited AddressSpace");
        let child_unlim = parent_unlim.clone_cow().expect("clone_cow unlimited");
        assert!(
            !Arc::ptr_eq(&parent_unlim.mem_account(), &child_unlim.mem_account()),
            "unlimited parent fork() should allocate independent child account"
        );
        drop(child_unlim);
        drop(parent_unlim);

        // 回溯标记既有私有可写 4K 页（如栈/.bss）：先映射页，再调用 enable_zero_on_free，释放时零化计数必递增
        let zbefore = buddy::zero_on_free_stats().0;
        {
            let mut z_as = AddressSpace::new_user().expect("zero_on_free AddressSpace");
            let va_u = USER_MIN_ADDR + 0x20000;
            z_as.insert_vma(VmaArea {
                start: va_u,
                end: va_u + PAGE_SIZE_4K,
                kind: VmaKind::UserStack,
                flags: VmaFlags::USER | VmaFlags::READ | VmaFlags::WRITE,
                name: "test.priv.stack",
            })
            .expect("insert writable stack VMA");
            let frame = buddy::alloc_user_frame_zeroed(buddy::KERNEL_BUDDY_HEADROOM_FRAMES)
                .expect("alloc test stack frame");
            z_as.map_user_page(
                VirtAddr::new(va_u),
                frame,
                PageFlags::PRESENT | PageFlags::USER | PageFlags::WRITABLE | PageFlags::NO_EXECUTE,
            )
            .expect("map private stack frame");
            z_as.enable_zero_on_free();
        }
        let zafter = buddy::zero_on_free_stats().0;
        assert!(
            zafter > zbefore,
            "enable_zero_on_free must retroactively mark existing private writable 4K pages ({} -> {})",
            zbefore,
            zafter
        );
    }

    // 5. P1-5: 校验公平带内三级 AgentRole 单调优先级梯度均低于 PRIO_RT_LOW
    {
        let p_gc = SpawnConfig::for_role(AgentRole::IdleGc).base_prio;
        let p_wk = SpawnConfig::for_role(AgentRole::Worker).base_prio;
        let p_co = SpawnConfig::for_role(AgentRole::Coordinator).base_prio;
        assert!(p_gc < p_wk && p_wk < p_co && p_co < PRIO_RT_LOW);
    }

    checkout::gc_drain();
    kprintln!(
        "\x1b[32m[PASS]\x1b[0m M7a Review Hardening Regressions: bind_account-quota + root/wt-guard + PageIndex(>256) + 53b-ESTALE + dir-rename/opaque/fence + fork-shared-quota + retroactive-zero-on-free + AgentRole-PIP ok"
    );
}

/// M9a 全量审计加固回归自检：覆盖 P0-2 (`PML4[480]` `AGENT_B2_VA` 钉扎)、P1-4 (`fork()`+父退出共享配额保持与零泄漏)、
/// P1-6 (Checkout 单调配额绑定与 `fork` 冻结层计费)、P1-9 (`CAP_TREE` 路径压缩防死链耗尽与级联吊销保留) 与 P2-4 (`ZERO_ON_FREE` 幂等)。
#[cfg(feature = "qemu-test")]
#[inline(never)]
pub fn test_m9a_audit_regressions() {
    use alloc::sync::Arc;
    use crate::fs::{checkout, vfs};
    use crate::mm::addr::{AGENT_B2_VA, KERNEL_VMALLOC_BASE};
    use crate::mm::address_space::{AddressSpace, SandboxMemAccount};
    use crate::user::cap::{self, CapError, CapRights};

    checkout::gc_drain();
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();

    let b_before = buddy::stats();
    let s_before = slub::snapshot();

    // 1. P0-2: 验证 AGENT_B2_VA 位于启动钉扎的 PML4[480]，映射/解映射后高半核 PDPT 绝不被摘除或泄漏
    {
        assert_eq!(
            VirtAddr::new(AGENT_B2_VA).pml4_index(),
            VirtAddr::new(KERNEL_VMALLOC_BASE).pml4_index(),
            "AGENT_B2_VA must reside in pinned PML4[480]"
        );
        let pml4_entry_before = vmm::walk_va(VirtAddr::new(AGENT_B2_VA)).pml4_entry;
        assert_ne!(
            pml4_entry_before & PageFlags::PRESENT.bits(),
            0,
            "PML4[480] must be pre-allocated and PRESENT"
        );
        let frame = buddy::alloc_frame_zeroed().expect("M9a alloc frame for AGENT_B2_VA");
        vmm::map_4k(
            VirtAddr::new(AGENT_B2_VA),
            frame,
            PageFlags::PRESENT | PageFlags::NO_EXECUTE,
        )
        .expect("M9a map_4k AGENT_B2_VA");
        let unmapped = vmm::unmap_4k(VirtAddr::new(AGENT_B2_VA)).expect("M9a unmap_4k AGENT_B2_VA");
        assert_eq!(unmapped, frame);
        buddy::free_frame(frame);
        let pml4_entry_after = vmm::walk_va(VirtAddr::new(AGENT_B2_VA)).pml4_entry;
        assert_eq!(
            pml4_entry_after, pml4_entry_before,
            "PML4[480] shared higher-half PDPT must never be unlinked on unmap"
        );
    }

    // 2. P1-4 + P3-3: fork() + 父进程退出共享硬配额不归零，且子进程退出后精确归零释放
    {
        let acct = Arc::new(SandboxMemAccount::new_unlimited());
        assert_eq!(acct.tighten_quota(4), Ok(4));
        let mut parent_as = AddressSpace::new_user_with_account(Arc::clone(&acct), false)
            .expect("M9a parent AddressSpace");
        let base_va = parent_as
            .alloc_anon_vma(4 * PAGE_SIZE_4K, VmaFlags::READ | VmaFlags::WRITE, "m9a.q")
            .expect("M9a parent alloc_anon_vma");
        for i in 0..4u64 {
            let _ = parent_as
                .resolve_user_page_for_uaccess(base_va + i * PAGE_SIZE_4K, true)
                .expect("M9a demand page");
        }
        assert_eq!(acct.used_pages(), 4);
        assert_eq!(acct.vm_pages(), 4);

        let mut child_as = parent_as.clone_cow().expect("M9a clone_cow");
        drop(parent_as);
        assert_eq!(
            acct.used_pages(),
            4,
            "parent exit must NOT release shared VM quota while child still holds frames"
        );
        assert_eq!(acct.vm_pages(), 4);

        let hits_before = acct.quota_hits();
        assert!(
            child_as
                .alloc_anon_vma(PAGE_SIZE_4K, VmaFlags::READ | VmaFlags::WRITE, "m9a.over")
                .is_err(),
            "child must be blocked by preserved shared quota after parent exit"
        );
        assert!(
            acct.quota_hits() > hits_before,
            "alloc_anon_vma quota rejection must increment account.quota_hits"
        );
        drop(child_as);
        assert_eq!(acct.used_pages(), 0, "shared VM quota must return to 0 after last holder exits");
        assert_eq!(acct.vm_pages(), 0);
    }

    // 3. P1-9: CAP_TREE 路径压缩复用（64 次链式 derive+close 不累积死中间节点，且祖先 revoke 仍级联吊销后代）
    {
        let nodes_before = cap::active_node_count();
        let root = cap::create_root_token(CapRights::ALL).expect("M9a cap root");
        let mut cur = root;
        for _ in 0..64 {
            let (next, _) = cap::derive_token(cur, CapRights::READ | CapRights::DERIVE)
                .expect("M9a cap derive chain");
            if cur != root {
                cap::release_token(cur);
            }
            cur = next;
        }
        assert_eq!(
            cap::active_node_count(),
            nodes_before + 2,
            "CAP_TREE path compression must eliminate dead intermediate nodes (only root + live leaf remain)"
        );
        let (revoked_cnt, _) = cap::revoke_token(root).expect("M9a cap revoke root");
        assert_eq!(revoked_cnt, 2, "cascade revoke must still reach compressed descendant");
        assert_eq!(
            cap::check_rights(cur, CapRights::READ).unwrap_err().0,
            CapError::Revoked
        );
        cap::release_token(cur);
        cap::release_token(root);
        assert_eq!(cap::active_node_count(), nodes_before, "CAP_TREE must leak 0 nodes");
    }

    // 4. P2-4: enable_zero_on_free 幂等且仅遍历 PRESENT 页表子树
    {
        let (z_before, _) = buddy::zero_on_free_stats();
        let mut user_as = AddressSpace::new_user().expect("M9a zof AddressSpace");
        let sparse_va = user_as
            .alloc_anon_vma(1024 * 1024, VmaFlags::READ | VmaFlags::WRITE, "m9a.sparse")
            .expect("M9a sparse VMA");
        let _ = user_as
            .resolve_user_page_for_uaccess(sparse_va, true)
            .expect("M9a touch 1 page in sparse VMA");
        user_as.enable_zero_on_free();
        assert!(user_as.zero_on_free_enabled());
        user_as.enable_zero_on_free(); // 幂等早退
        drop(user_as);
        let (z_after, _) = buddy::zero_on_free_stats();
        assert!(
            z_after > z_before,
            "ZERO_ON_FREE subtree walk must mark and scrub present private page ({} -> {})",
            z_before,
            z_after
        );
    }

    // 5. P1-6: bind_account 禁止用无配额账本覆写有限配额 Checkout，且 fork_checkout_owned 对冻结层计费并校验上限
    {
        let strict_acct = Arc::new(SandboxMemAccount::new_unlimited());
        assert_eq!(strict_acct.tighten_quota(4), Ok(4));
        let loose_acct = Arc::new(SandboxMemAccount::new_unlimited());
        let tiny_acct = Arc::new(SandboxMemAccount::new_unlimited());
        assert_eq!(tiny_acct.tighten_quota(1), Ok(1));

        let wt_id = checkout::create_checkout("m9a_q_src", "/etc", Some(Arc::clone(&strict_acct)))
            .expect("M9a create checkout");
        let two_pages = alloc::vec![0x5Au8; 2 * (PAGE_SIZE_4K as usize)];
        vfs::write_all("/wt/m9a_q_src/blob.bin", &two_pages).expect("M9a write 2 pages");
        assert_eq!(strict_acct.wt_mem_pages(), 2);

        // 拒绝用无配额账本冲淡有限配额 Checkout
        assert_eq!(
            checkout::bind_account(wt_id, Arc::clone(&loose_acct)),
            Err(checkout::CheckoutError::AccessDenied),
            "bind_account must refuse loosening finite-quota Checkout to unlimited account"
        );
        // 新账本配额不足 (1 < 2) 时拒绝 fork_checkout_owned 继承冻结层
        assert_eq!(
            checkout::fork_checkout_owned(wt_id, "m9a_q_over", Some(Arc::clone(&tiny_acct)), 0),
            Err(checkout::CheckoutError::QuotaExceeded),
            "fork_checkout_owned must reject when inherited frozen layers exceed target quota"
        );
        // 充足账本 fork_checkout_owned 应精确扣费并在销毁后归零
        let ok_acct = Arc::new(SandboxMemAccount::new_unlimited());
        assert_eq!(ok_acct.tighten_quota(4), Ok(4));
        let fk_id = checkout::fork_checkout_owned(wt_id, "m9a_q_ok", Some(Arc::clone(&ok_acct)), 0)
            .expect("M9a fork_checkout_owned within quota");
        assert_eq!(ok_acct.wt_mem_pages(), 2);
        checkout::discard_checkout(fk_id, None, true).expect("M9a discard fork");
        checkout::discard_checkout(wt_id, None, true).expect("M9a discard src");
        checkout::gc_drain();
        assert_eq!(ok_acct.wt_mem_pages(), 0);
        assert_eq!(strict_acct.wt_mem_pages(), 0);
    }

    // 6. M9c [Astra P1-7]: EXIT_TABLE 3-state Reserved/Exited 原子预留生命周期与零槽位泄漏回归校验
    {
        use crate::user;
        let free_before = user::debug_exit_table_free_slots();
        let (res_before, ex_before) = user::debug_exit_table_counts();

        // (a) Drop 守卫在 fork 失败时自动回滚 Reserved 槽位
        {
            let guard = user::reserve_exit_slot(7777, true)
                .expect("M9c reserve_exit_slot for rollback test");
            assert_eq!(user::debug_exit_table_free_slots(), free_before - 1);
            assert_eq!(user::debug_exit_table_counts(), (res_before + 1, ex_before));
            drop(guard);
        }
        assert_eq!(
            user::debug_exit_table_free_slots(),
            free_before,
            "ExitSlotReservation::drop must release uncommitted Reserved slot"
        );
        assert_eq!(user::debug_exit_table_counts(), (res_before, ex_before));

        // (b) bind_and_commit -> waitpid 绝不提前匹配 Reserved -> record 就地转为 Exited -> consume 归还 Empty
        let guard = user::reserve_exit_slot(7777, true)
            .expect("M9c reserve_exit_slot for lifecycle test");
        guard.bind_and_commit(8888, 7777);
        assert_eq!(
            user::debug_exit_table_peek(7777, Some(8888)),
            None,
            "waitpid peek must NEVER match a Reserved slot"
        );
        assert_eq!(
            user::debug_exit_table_peek(7777, None),
            None,
            "wildcard waitpid peek must NEVER match a Reserved slot"
        );
        user::debug_exit_table_record(8888, 7777, 42);
        assert_eq!(
            user::debug_exit_table_free_slots(),
            free_before - 1,
            "Reserved -> Exited transition must reuse reserved slot in-place"
        );
        assert_eq!(user::debug_exit_table_counts(), (res_before, ex_before + 1));
        assert_eq!(user::debug_exit_table_peek(7777, Some(8888)), Some((8888, 42)));
        assert!(user::debug_exit_table_consume(7777, 8888));
        assert_eq!(user::debug_exit_table_free_slots(), free_before);
        assert_eq!(user::debug_exit_table_counts(), (res_before, ex_before));

        // (c) 父退出 reap_children_of 同时回收 Exited 与已孤儿化 Reserved；孤儿退出 release_orphaned_slot 零泄漏
        let g1 = user::reserve_exit_slot(7777, true).expect("M9c reserve child 1");
        g1.bind_and_commit(8889, 7777);
        let g2 = user::reserve_exit_slot(7777, true).expect("M9c reserve child 2");
        g2.bind_and_commit(8890, 7777);
        user::debug_exit_table_record(8890, 7777, 7);
        user::debug_exit_table_reap_children(7777);
        assert_eq!(
            user::debug_exit_table_free_slots(),
            free_before,
            "reap_children_of must release both Exited and orphaned Reserved slots"
        );
        let g3 = user::reserve_exit_slot(7778, true).expect("M9c reserve orphan child");
        g3.bind_and_commit(8891, 7778);
        user::debug_exit_table_release_orphaned(8891);
        assert_eq!(
            user::debug_exit_table_free_slots(),
            free_before,
            "release_orphaned_slot must leave 0 leaked EXIT_TABLE slots"
        );
        assert_eq!(user::debug_exit_table_counts(), (res_before, ex_before));
    }

    // 7. M9c [Astra P1-6]: 单锁原子 tighten_quota_and_bind_account 失败不遗留半收紧状态，成功同步收紧并迁移记账
    {
        let atomic_acc = Arc::new(SandboxMemAccount::new_unlimited());
        let wt_id = checkout::create_checkout("m9c_atomic_q", "/etc", None)
            .expect("M9c create checkout");
        let two_pages = alloc::vec![0x3Cu8; 2 * (PAGE_SIZE_4K as usize)];
        vfs::write_all("/wt/m9c_atomic_q/blob.bin", &two_pages).expect("M9c write 2 pages");
        checkout::snap_checkout(wt_id).expect("M9c snap checkout");

        assert_eq!(
            checkout::tighten_quota_and_bind_account(wt_id, Arc::clone(&atomic_acc), 1),
            Err(checkout::CheckoutError::QuotaExceeded),
            "tighten_quota_and_bind_account must reject when wt pages exceed new_limit"
        );
        assert_eq!(
            atomic_acc.quota_pages(),
            None,
            "failed tighten_quota_and_bind_account must NOT leave account half-tightened"
        );
        assert_eq!(atomic_acc.wt_mem_pages(), 0);
        assert_eq!(atomic_acc.used_pages(), 0);

        assert_eq!(
            checkout::tighten_quota_and_bind_account(wt_id, Arc::clone(&atomic_acc), 4),
            Ok(4),
            "tighten_quota_and_bind_account within quota must atomically tighten and charge"
        );
        assert_eq!(atomic_acc.quota_pages(), Some(4));
        assert_eq!(atomic_acc.wt_mem_pages(), 2);
        assert_eq!(atomic_acc.used_pages(), 2);

        checkout::discard_checkout(wt_id, None, true).expect("M9c discard atomic checkout");
        checkout::gc_drain();
        assert_eq!(atomic_acc.wt_mem_pages(), 0);
        assert_eq!(atomic_acc.used_pages(), 0);
    }

    // 8. M9c [Carbon P2-New-1]: 跨账本 PG_VM_QUOTA_CHARGED 帧归零释放精准回冲原归属账本（零漂移 + 零注册表泄漏）
    {
        let reg_before = SandboxMemAccount::registered_count();
        let parent_acc = Arc::new(SandboxMemAccount::new_unlimited());
        let mut parent_as = AddressSpace::new_user_with_account(Arc::clone(&parent_acc), false)
            .expect("M9c cross-acct parent AddressSpace");
        let base_va = parent_as
            .alloc_anon_vma(2 * PAGE_SIZE_4K, VmaFlags::READ | VmaFlags::WRITE, "m9c.xacct")
            .expect("M9c cross-acct alloc_anon_vma");
        let _ = parent_as
            .resolve_user_page_for_uaccess(base_va, true)
            .expect("M9c touch page 0");
        let _ = parent_as
            .resolve_user_page_for_uaccess(base_va + PAGE_SIZE_4K, true)
            .expect("M9c touch page 1");
        assert_eq!(parent_acc.vm_pages(), 2);
        assert_eq!(parent_acc.used_pages(), 2);

        // 无限配额父进程 fork() 派生独立 account_id 的子地址空间
        let child_as = parent_as.clone_cow().expect("M9c cross-acct clone_cow");
        assert_ne!(child_as.mem_account().id(), parent_acc.id());

        // 父进程写入页 0 触发 CoW（父得新帧 +1，原页 0 仅剩子进程持有 refcount=1）
        let _ = parent_as
            .resolve_user_page_for_uaccess(base_va, true)
            .expect("M9c parent CoW page 0");
        assert_eq!(parent_acc.vm_pages(), 3);

        // 子进程退出销毁时，原页 0 (tagged parent_acc.id()) refcount 1->0 必须跨账本归还给 parent_acc！
        drop(child_as);
        assert_eq!(
            parent_acc.vm_pages(),
            2,
            "child exit releasing parent-tagged CoW frame must credit parent vm_pages back"
        );
        assert_eq!(parent_acc.used_pages(), 2);

        drop(parent_as);
        assert_eq!(parent_acc.vm_pages(), 0);
        assert_eq!(parent_acc.used_pages(), 0);
        drop(parent_acc);
        assert_eq!(
            SandboxMemAccount::registered_count(),
            reg_before,
            "ACCOUNT_REGISTRY must leak 0 entries after AddressSpace/SandboxMemAccount drop"
        );
    }

    checkout::gc_drain();
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    let b_after = buddy::stats();
    let s_after = slub::snapshot();
    let buddy_leaked = ((b_before.free_frames as isize) - (b_after.free_frames as isize))
        - ((b_after.slab_frames as isize) - (b_before.slab_frames as isize));
    assert_eq!(
        buddy_leaked, 0,
        "M9a regressions leaked {} Buddy frames",
        buddy_leaked
    );
    assert_eq!(
        s_after.total_active_objects, s_before.total_active_objects,
        "M9a regressions leaked SLUB objects ({} -> {})",
        s_before.total_active_objects, s_after.total_active_objects
    );
    assert_eq!(
        s_after.large_active_pages, s_before.large_active_pages,
        "M9a regressions leaked SLUB large pages"
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m M9a Audit Regressions: PML4[480] AGENT_B2_VA + fork-parent-exit quota + CAP_TREE path compression + ZERO_ON_FREE idempotency + Checkout quota monotonicity ok (leaked=0)"
    );
}

/// 仅限 `qemu-test`：M9b 全量审计 Part 2 确定性零泄漏回归自检（覆盖 Checkout P0-5/P0-6/P1-10/P1-11/P1-12/P1-13/P1-15/P2-7、VFS P2-8 与 ext4 P1-18/P1-19）。
#[cfg(feature = "qemu-test")]
#[inline(never)]
pub fn test_m9b_audit_regressions() {
    use crate::drivers::block;
    use crate::fs::{self, checkout, page_cache, vfs};
    use crate::mm::address_space::AddressSpace;
    use crate::user::UserProcess;
    use crate::user::cap::CapTable;

    checkout::gc_drain();
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    let b_before = buddy::stats();
    let s_before = slub::snapshot();
    let pc_before = page_cache::stats();
    let rd_before = block::ramdisk_overlay_frames();

    let base = "/mnt/ext4/.m9b_reg_base";
    let _ = vfs::mkdir(base, 0o755);
    let _ = vfs::mkdir(&alloc::format!("{}/src", base), 0o755);
    let _ = vfs::mkdir(&alloc::format!("{}/d1", base), 0o755);
    let _ = vfs::mkdir(&alloc::format!("{}/d2", base), 0o755);
    let _ = vfs::mkdir(&alloc::format!("{}/cache", base), 0o755);
    let _ = vfs::write_all(&alloc::format!("{}/src/main.rs", base), b"fn main() {}\n");
    let _ = vfs::write_all(&alloc::format!("{}/d1/a.txt", base), b"from-d1\n");
    let _ = vfs::write_all(&alloc::format!("{}/d2/old.txt", base), b"old-d2\n");
    let _ = vfs::write_all(&alloc::format!("{}/cache/item.o", base), b"obj-v1\n");
    let _ = vfs::write_all(&alloc::format!("{}/plain.txt", base), b"regular-file\n");

    // 1. P2-8: VFS 常规文件带尾斜杠 unlink 必须报 NotDir（不误删），statfs 不存在路径报 NotFound
    assert_eq!(
        vfs::unlink(&alloc::format!("{}/plain.txt/", base)),
        Err(vfs::VfsError::NotDir),
        "vfs::unlink on regular file with trailing slash must return NotDir"
    );
    assert!(
        vfs::stat(&alloc::format!("{}/plain.txt", base)).is_ok(),
        "plain.txt must remain intact after trailing-slash unlink rejection"
    );
    assert!(
        matches!(
            vfs::statfs("/mnt/ext4/.m9b_nonexistent_path_xyz"),
            Err(vfs::VfsError::NotFound)
        ),
        "vfs::statfs on nonexistent path must return NotFound"
    );

    // 2. P0-5 + P0-6: opaque 父目录 + O(1) 子目录重定向（Upper 与 snap 后 Frozen 双验证）+ Base 目录重命名覆盖 Whiteout
    {
        let wt1 = checkout::create_checkout("m9b_wt1", base, None).expect("create m9b_wt1");
        vfs::mkdir("/wt/m9b_wt1/newdir", 0o755).expect("mkdir opaque newdir");
        checkout::rename_in_checkout(wt1, "src", "newdir/src", false)
            .expect("rename Base dir src into opaque newdir/src");

        // Upper 层可见性与 readdir 校验
        let st = vfs::stat("/wt/m9b_wt1/newdir/src/main.rs")
            .expect("P0-5: redirected child under opaque parent must be visible in upper");
        assert_eq!(st.file_type, vfs::FileType::File);
        let dir_list = vfs::readdir("/wt/m9b_wt1/newdir/src")
            .expect("P0-5: readdir on redirected child under opaque parent must succeed");
        assert!(
            dir_list.iter().any(|e| e.name == "main.rs"),
            "P0-5: readdir must include main.rs"
        );

        // snap() 进入 frozen_layers 后仍可见
        checkout::snap_checkout(wt1).expect("snap m9b_wt1");
        let st_frozen = vfs::stat("/wt/m9b_wt1/newdir/src/main.rs")
            .expect("P0-5: redirected child under opaque parent must remain visible after snap()");
        assert_eq!(st_frozen.file_type, vfs::FileType::File);
        let dir_list_frozen = vfs::readdir("/wt/m9b_wt1/newdir/src")
            .expect("P0-5: readdir after snap() must succeed");
        assert!(
            dir_list_frozen.iter().any(|e| e.name == "main.rs"),
            "P0-5: readdir after snap() must include main.rs"
        );

        // P0-6: 删除 d2 留下 Whiteout 后将 Base 目录 d1 重命名到 d2，目录树绝不能消失
        checkout::unlink_in_checkout(wt1, "d2/old.txt", false).expect("unlink d2/old.txt");
        checkout::unlink_in_checkout(wt1, "d2", false).expect("unlink d2 -> Whiteout");
        checkout::rename_in_checkout(wt1, "d1", "d2", false)
            .expect("P0-6: rename Base dir d1 onto Whiteout d2");
        let d2_meta = vfs::stat("/wt/m9b_wt1/d2").expect("P0-6: d2 must exist as Dir");
        assert_eq!(d2_meta.file_type, vfs::FileType::Dir);
        let d2_child = vfs::stat("/wt/m9b_wt1/d2/a.txt").expect("P0-6: d2/a.txt must exist");
        assert_eq!(d2_child.file_type, vfs::FileType::File);
        assert!(
            vfs::stat("/wt/m9b_wt1/d1").is_err(),
            "P0-6: old path d1 must be gone"
        );

        checkout::discard_checkout(wt1, None, true).expect("discard m9b_wt1");
    }

    // 3. P1-12 + P1-13 + P1-10 + P1-11 + P1-15 + P2-7
    {
        let wt2 = checkout::create_checkout_owned("m9b_wt2", base, None, 4242)
            .expect("create m9b_wt2");

        // P1-10: 禁止跨 PathClass 目录重命名（Cache -> Source）
        assert_eq!(
            checkout::rename_in_checkout(wt2, "cache", "exposed_cache", true),
            Err(checkout::CheckoutError::AccessDenied),
            "P1-10: cross-PathClass directory rename (Cache -> Source) must be rejected"
        );
        assert_eq!(
            checkout::rename_in_checkout(wt2, "cache", "exposed_cache", false),
            Err(checkout::CheckoutError::AccessDenied),
            "P1-10: cross-PathClass directory rename must be rejected even outside cap_mode"
        );

        // P1-11: WorktreeFs 跨进程属主/绑定鉴权校验
        let outsider = UserProcess::new_with_lineage_and_net(
            0,
            AddressSpace::new_user().expect("outsider aspace"),
            CapTable::new_with_stdio().expect("outsider caps"),
            false,
            0,
            None,
            alloc::vec::Vec::new(),
        );
        outsider.bind_pid(9999);
        assert_eq!(
            checkout::debug_verify_worktree_auth(wt2, &outsider),
            Err(vfs::VfsError::PermissionDenied),
            "P1-11: unrelated Ring 3 process must be denied WorktreeFs access"
        );
        let owner_proc = UserProcess::new_with_lineage_and_net(
            0,
            AddressSpace::new_user().expect("owner aspace"),
            CapTable::new_with_stdio().expect("owner caps"),
            false,
            0,
            None,
            alloc::vec::Vec::new(),
        );
        owner_proc.bind_pid(4242);
        assert!(
            checkout::debug_verify_worktree_auth(wt2, &owner_proc).is_ok(),
            "P1-11: owner Ring 3 process must be authorized for WorktreeFs access"
        );

        // P1-15: WT_OP_FENCE_BUMP 必须校验路径严格落在该 Checkout 的 base_root 内
        assert_eq!(
            checkout::bump_fence_for_checkout_path(wt2, "/mnt"),
            Err(checkout::CheckoutError::AccessDenied),
            "P1-15: fence bump outside Checkout base_root must be denied"
        );
        assert!(
            checkout::bump_fence_for_checkout_path(wt2, &alloc::format!("{}/cache/item.o", base))
                .is_ok(),
            "P1-15: fence bump strictly inside Checkout base_root must succeed"
        );

        // P1-12: 删除基线目录 d1 后创建同名常规文件 d1，旧子文件 d1/a.txt 绝不幽灵复活
        checkout::unlink_in_checkout(wt2, "d1/a.txt", false).expect("unlink d1/a.txt");
        checkout::unlink_in_checkout(wt2, "d1", false).expect("unlink d1");
        vfs::create("/wt/m9b_wt2/d1", 0o644).expect("create regular file d1");
        assert!(
            vfs::stat("/wt/m9b_wt2/d1/a.txt").is_err(),
            "P1-12: regular file d1 must block lower-layer descendant d1/a.txt"
        );
        assert!(
            checkout::rename_in_checkout(wt2, "d1/a.txt", "stolen.txt", false).is_err(),
            "P1-12: renaming blocked descendant under regular file must fail"
        );

        // P2-7: 用同名目录替换基线常规文件 plain.txt 时，diff 必须发出 Delete("plain.txt")
        checkout::unlink_in_checkout(wt2, "plain.txt", false).expect("unlink plain.txt");
        vfs::mkdir("/wt/m9b_wt2/plain.txt", 0o755).expect("mkdir plain.txt");
        vfs::create("/wt/m9b_wt2/plain.txt/inner.rs", 0o644).expect("create plain.txt/inner.rs");
        let (diffs, _) = checkout::diff_checkout(wt2).expect("diff m9b_wt2");
        assert!(
            diffs.iter().any(|(t, p)| *t == 'D' && p == "d1/a.txt"),
            "P1-12: diff must report D d1/a.txt"
        );
        assert!(
            diffs.iter().any(|(t, p)| *t == 'D' && p == "plain.txt"),
            "P2-7: diff must report D plain.txt when replaced by directory"
        );
        assert!(
            diffs.iter().any(|(t, p)| *t == 'A' && p == "plain.txt/inner.rs"),
            "P2-7: diff must report A plain.txt/inner.rs"
        );

        // P1-13: fork_checkout_owned 必须继承 next_synth_id，子 Checkout 新建文件绝不与冻结层碰撞 synth_id
        let parent_meta = vfs::create("/wt/m9b_wt2/p_new.txt", 0o644).expect("create p_new.txt");
        let (_, _, _, p_synth_val) = checkout::decode_file_id(parent_meta.ino);
        let fk = checkout::fork_checkout_owned(wt2, "m9b_wt2_fork", None, 4242)
            .expect("fork m9b_wt2");
        let child_meta =
            vfs::create("/wt/m9b_wt2_fork/c_new.txt", 0o644).expect("create c_new.txt");
        let (_, _, _, c_synth_val) = checkout::decode_file_id(child_meta.ino);
        assert_ne!(
            p_synth_val, c_synth_val,
            "P1-13: forked Checkout must inherit next_synth_id and never collide with frozen synth_id"
        );

        checkout::discard_checkout(fk, None, true).expect("discard m9b_wt2_fork");
        checkout::discard_checkout(wt2, None, true).expect("discard m9b_wt2");
    }

    // 4. P1-18 + P1-19: ext4 EXT4_INCOMPAT_RECOVER 重放清零 + Pass 1 容忍撕裂 Descriptor 尾部
    if let Some(ext4) = fs::mounted_ext4() {
        ext4.run_m9b_jbd2_regression_test()
            .expect("P1-18/P1-19: ext4 RECOVER clear + torn descriptor tail recovery");
    }

    // 清理临时 ext4 基线目录与变更日志
    let _ = vfs::unlink(&alloc::format!("{}/src/main.rs", base));
    let _ = vfs::unlink(&alloc::format!("{}/src", base));
    let _ = vfs::unlink(&alloc::format!("{}/d1/a.txt", base));
    let _ = vfs::unlink(&alloc::format!("{}/d1", base));
    let _ = vfs::unlink(&alloc::format!("{}/d2/old.txt", base));
    let _ = vfs::unlink(&alloc::format!("{}/d2", base));
    let _ = vfs::unlink(&alloc::format!("{}/cache/item.o", base));
    let _ = vfs::unlink(&alloc::format!("{}/cache", base));
    let _ = vfs::unlink(&alloc::format!("{}/plain.txt", base));
    let _ = vfs::unlink(base);
    checkout::clear_host_change_log_prefix(base);
    let _ = vfs::sync_all();

    checkout::gc_drain();
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    let b_after = buddy::stats();
    let s_after = slub::snapshot();
    let pc_after = page_cache::stats();
    let rd_after = block::ramdisk_overlay_frames();
    let buddy_leaked = ((b_before.free_frames as isize) - (b_after.free_frames as isize))
        - ((pc_after.cached_pages as isize) - (pc_before.cached_pages as isize))
        - ((b_after.slab_frames as isize) - (b_before.slab_frames as isize))
        - ((rd_after as isize) - (rd_before as isize));
    assert_eq!(
        buddy_leaked, 0,
        "M9b regressions leaked {} Buddy frames",
        buddy_leaked
    );
    assert_eq!(
        s_after.total_active_objects, s_before.total_active_objects,
        "M9b regressions leaked SLUB objects ({} -> {})",
        s_before.total_active_objects, s_after.total_active_objects
    );
    assert_eq!(
        s_after.large_active_pages, s_before.large_active_pages,
        "M9b regressions leaked SLUB large pages"
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m M9b Audit Regressions: opaque+redirect + rename-over-whiteout + file-non-resurrection + fork-synth-id + cross-PathClass + WorktreeFs-auth + ext4-RECOVER/torn-desc ok (leaked=0)"
    );
}

/// 仅限 `qemu-test`：在多任务 TID 1 中执行 M4 遥测 HUD 与全栈定量微基准自检套件。
#[cfg(feature = "qemu-test")]
#[inline(never)]
pub fn run_all_m4_selftests(kernel_virt_base: u64) {
    kprintln!("\x1b[1;36m--- VexelOS M4 Telemetry HUD & Quantitative Microbenchmark Self-Tests ---\x1b[0m");
    test_m4_hud_render_and_switch(kernel_virt_base);
    test_m4_bench_all();
    test_m7a_review_regressions();
    test_m9a_audit_regressions();
    test_m9b_audit_regressions();
    test_m5_vmware_console_and_serial();
}

#[cfg(feature = "qemu-test")]
#[inline(never)]
fn m8a_test_allow_net_and_prompt() {
    use crate::mm::address_space::AddressSpace;
    use crate::user::cap::{self, CapTable};
    use crate::user::syscall::{self, ECAPMODE, EINVAL};
    use crate::user::{MAX_AGENT_PROMPT_LEN, UserProcess};

    let aud0 = cap::audit_stats().cap_mode_denials;
    {
        let proc_unset = UserProcess::new_with_lineage_and_net(
            0,
            AddressSpace::new_user().expect("cap_unset AddressSpace"),
            CapTable::new_with_stdio().expect("cap_unset CapTable"),
            true,
            0,
            None,
            alloc::vec::Vec::new(),
        );
        assert_eq!(
            syscall::test_sandbox_allow_net(&proc_unset, 0, 0),
            ECAPMODE,
            "cap_mode unset process passing (0,0) must return ECAPMODE before EINVAL"
        );
        assert_eq!(cap::audit_stats().cap_mode_denials, aud0 + 1);
        assert_eq!(
            syscall::test_sandbox_allow_net(&proc_unset, 0x0A00_0202, 18080),
            ECAPMODE,
            "cap_mode unset process passing endpoint must return ECAPMODE"
        );
        assert_eq!(cap::audit_stats().cap_mode_denials, aud0 + 2);
    }

    {
        let proc_set = UserProcess::new_with_lineage_and_net(
            0,
            AddressSpace::new_user().expect("cap_set AddressSpace"),
            CapTable::new_with_stdio().expect("cap_set CapTable"),
            true,
            0,
            Some((0x0A00_0202, 18080)),
            alloc::vec::Vec::new(),
        );
        assert_eq!(
            syscall::test_sandbox_allow_net(&proc_set, 0, 0),
            ECAPMODE,
            "cap_mode set process passing (0,0) must return ECAPMODE"
        );
        assert_eq!(cap::audit_stats().cap_mode_denials, aud0 + 3);
        assert_eq!(
            syscall::test_sandbox_allow_net(&proc_set, 0x0101_0101, 80),
            ECAPMODE,
            "cap_mode set process passing different endpoint must return ECAPMODE"
        );
        assert_eq!(cap::audit_stats().cap_mode_denials, aud0 + 4);
        assert_eq!(
            syscall::test_sandbox_allow_net(&proc_set, 0x0A00_0202, 18080),
            ECAPMODE,
            "cap_mode set process passing identical endpoint must unconditionally return ECAPMODE"
        );
        assert_eq!(cap::audit_stats().cap_mode_denials, aud0 + 5);

        // 验证每进程私有 Prompt 隔离（不同进程间完全不可见、显式擦除归零）
        let proc_plain = UserProcess::new(
            0,
            AddressSpace::new_user().expect("plain AddressSpace"),
            CapTable::new_with_stdio().expect("plain CapTable"),
        );
        assert_eq!(syscall::test_sandbox_allow_net(&proc_plain, 0, 80), EINVAL);
        assert_eq!(syscall::test_sandbox_allow_net(&proc_plain, 0x0A00_0202, 0), EINVAL);
        assert_eq!(syscall::test_sandbox_allow_net(&proc_plain, 0x0A00_0202, 70000), EINVAL);
        assert_eq!(syscall::test_sandbox_allow_net(&proc_plain, 0x0A00_0202, 18080), 0);
        assert_eq!(proc_plain.allowed_net_endpoint(), Some((0x0A00_0202, 18080)));

        assert!(!proc_plain.set_prompt("vexel-m8a-prompt-test"));
        let mut pbuf = [0u8; MAX_AGENT_PROMPT_LEN];
        let plen = proc_plain.read_prompt(&mut pbuf);
        assert_eq!(&pbuf[..plen], b"vexel-m8a-prompt-test");
        assert_eq!(
            proc_set.read_prompt(&mut pbuf),
            0,
            "per-process prompt must NOT leak to another UserProcess"
        );
        proc_plain.scrub_prompt();
        assert_eq!(proc_plain.read_prompt(&mut pbuf), 0);
    }
}

#[cfg(feature = "qemu-test")]
#[inline(never)]
fn m8a_test_cross_checkout_and_diff_ptr(wt_id: u64, wt_id_b: u64) {
    use crate::mm::address_space::AddressSpace;
    use crate::user::UserProcess;
    use crate::user::cap::CapTable;
    use crate::user::syscall::{self, ECAPMODE, EFAULT, WT_OP_DIFF, WT_OP_LIST};

    // 跨 Checkout 隔离：绑定到 Checkout A 的 cap_mode 沙箱访问 Checkout B 的 WT_OP_LIST / WT_OP_DIFF 返回 ECAPMODE
    {
        let proc_cross = UserProcess::new_with_lineage_and_net(
            0,
            AddressSpace::new_user().expect("cross AddressSpace"),
            CapTable::new_with_stdio().expect("cross CapTable"),
            true,
            wt_id,
            None,
            alloc::vec::Vec::new(),
        );
        assert_eq!(
            syscall::test_wt_ctl(&proc_cross, wt_id_b, WT_OP_LIST, 0, 0, 0),
            ECAPMODE,
            "cap_mode sandbox bound to Checkout A must get ECAPMODE on Checkout B WT_OP_LIST"
        );
        assert_eq!(
            syscall::test_wt_ctl(&proc_cross, wt_id_b, WT_OP_DIFF, 0, 0, 0),
            ECAPMODE,
            "cap_mode sandbox bound to Checkout A must get ECAPMODE on Checkout B WT_OP_DIFF"
        );
    }

    // 空差异 Checkout B 上传入内核非法指针 arg1 != 0 && arg2 > 0 必须无条件预校验返回 EFAULT
    {
        let proc_diff_ptr = UserProcess::new_with_lineage_and_net(
            0,
            AddressSpace::new_user().expect("diff_ptr AddressSpace"),
            CapTable::new_with_stdio().expect("diff_ptr CapTable"),
            true,
            wt_id_b,
            None,
            alloc::vec::Vec::new(),
        );
        assert_eq!(
            syscall::test_wt_ctl(
                &proc_diff_ptr,
                wt_id_b,
                WT_OP_DIFF,
                0xffff_ffff_8000_0000,
                64,
                0
            ),
            EFAULT,
            "WT_OP_DIFF with invalid non-zero user ptr must return EFAULT even when diff is empty"
        );
        // arg1 == 0 && arg2 > 0 必须立即返回 EFAULT；仅 arg1 == 0 && arg2 == 0 为计数查询
        assert_eq!(
            syscall::test_wt_ctl(&proc_diff_ptr, wt_id_b, WT_OP_DIFF, 0, 64, 0),
            EFAULT,
            "WT_OP_DIFF with null ptr and positive len must return EFAULT"
        );
        assert_eq!(
            syscall::test_wt_ctl(&proc_diff_ptr, wt_id_b, WT_OP_DIFF, 0, 0, 0),
            0,
            "WT_OP_DIFF count-only query (0, 0) on clean checkout must return 0"
        );
    }
}

/// 仅限 `qemu-test`：M8a 裸机 PCI Intel `e1000` + 原生 L2–L4 TCP/IP + Capsicum `CAP_NET` 全栈自检与无网卡安全降级验证。
#[cfg(feature = "qemu-test")]
#[inline(never)]
pub fn run_all_m8a_selftests() {
    use crate::arch::{self, pit};
    use crate::drivers::e1000;
    use crate::fs::checkout;
    use crate::fs::vfs::{self, FileType};
    use crate::net::{self, Ipv4Fmt};
    use crate::user;
    use crate::user::cap;

    kprintln!("\x1b[1;36m--- VexelOS M8a Bare-Metal e1000 TCP/IP & Capsicum CAP_NET Self-Tests ---\x1b[0m");

    // 1. 验证 SANDBOX_OP_ALLOW_NET_ENDPOINT 在 cap_mode 下的先序安全红线（无论是否已设白名单、含传 0 必先返回 ECAPMODE 并计审计）
    {
        // 先创建 ext4 基线目录与示例文件（避免 PageCache 缓存新块影响下方的纯内存零泄漏差值）
        let wt_base = "/mnt/ext4/.m8a_list_base";
        let _ = vfs::mkdir(wt_base, 0o755);
        let _ = vfs::mkdir(&format!("{}/sub", wt_base), 0o755);
        let _ = vfs::mkdir(&format!("{}/.venv", wt_base), 0o755);
        vfs::write_all(&format!("{}/b.txt", wt_base), b"b").expect("write b.txt");
        vfs::write_all(&format!("{}/a.txt", wt_base), b"a").expect("write a.txt");
        vfs::write_all(&format!("{}/.venv/pyvenv.cfg", wt_base), b"ref").expect("write hidden");
        // 验证 vfs::write_all_with_mode 在重建与覆写路径上均严格保留/恢复目标文件 mode
        let mode_probe = format!("{}/mode_probe.sh", wt_base);
        vfs::write_all_with_mode(&mode_probe, b"#!/bin/sh\n", 0o755).expect("create 0o755");
        assert_eq!(vfs::stat(&mode_probe).expect("stat 0o755").mode & 0o7777, 0o755);
        vfs::write_all_with_mode(&mode_probe, b"secret\n", 0o600).expect("update mode 0o600");
        assert_eq!(vfs::stat(&mode_probe).expect("stat 0o600").mode & 0o7777, 0o600);
        vfs::unlink(&mode_probe).expect("unlink mode_probe");
        vfs::write_all_with_mode(&mode_probe, b"#!/bin/sh\n", 0o755).expect("recreate 0o755");
        assert_eq!(vfs::stat(&mode_probe).expect("stat recreated 0o755").mode & 0o7777, 0o755);
        vfs::unlink(&mode_probe).expect("cleanup mode_probe");
        let _ = vfs::sync_all();

        checkout::gc_drain();
        sched::reap_exited();
        buddy::drain_deferred_refcount_releases();
        let b_before = buddy::stats();
        let s_before = slub::snapshot();

        m8a_test_allow_net_and_prompt();

        // 验证 WT_OP_LIST 底层 list_in_checkout 支持 "" 与 "."、过滤 Hidden/Whiteout 且有序稳定，
        // 以及 cap_mode 跨 Checkout 隔离（对 Checkout B 调用 WT_OP_LIST/WT_OP_DIFF 必须返回 ECAPMODE）与 WT_OP_DIFF 空差异指针预校验（EFAULT）
        let wt_id = checkout::create_checkout("m8a_list", wt_base, None).expect("create m8a_list");
        let wt_id_b =
            checkout::create_checkout("m8a_list_b", wt_base, None).expect("create m8a_list_b");
        checkout::unlink_in_checkout(wt_id, "b.txt", false).expect("whiteout b.txt");

        let root_empty = checkout::list_in_checkout(wt_id, "", true).expect("list root ''");
        let root_dot = checkout::list_in_checkout(wt_id, ".", true).expect("list root '.'");
        assert_eq!(root_empty.len(), root_dot.len());
        assert_eq!(root_empty.len(), 2);
        assert_eq!(root_empty[0].name, "a.txt");
        assert_eq!(root_empty[0].file_type, FileType::File);
        assert_eq!(root_empty[1].name, "sub");
        assert_eq!(root_empty[1].file_type, FileType::Dir);
        drop(root_empty);
        drop(root_dot);

        // 验证前置有界 readdir_bounded_by_id 与 compute_diff_summary_by_id 的精确截断语义 + DNS Wire Label 校验
        let (bounded_1, trunc_1) =
            checkout::readdir_bounded_by_id(wt_id, "", true, 1).expect("bounded readdir 1");
        assert_eq!(bounded_1.len(), 1);
        assert!(trunc_1, "2-entry dir bounded to 1 must report truncated=true");
        drop(bounded_1);
        let (bounded_2, trunc_2) =
            checkout::readdir_bounded_by_id(wt_id, "", true, 2).expect("bounded readdir 2");
        assert_eq!(bounded_2.len(), 2);
        assert!(!trunc_2, "2-entry dir bounded to 2 must report truncated=false");
        drop(bounded_2);

        let (diff_0, diff_trunc_0) =
            checkout::compute_diff_summary_by_id(wt_id, 0).expect("bounded diff 0");
        assert!(diff_0.is_empty());
        assert!(diff_trunc_0, "1-change checkout bounded to 0 must report truncated=true");
        drop(diff_0);

        net::dns::test_wire_label_matching();

        m8a_test_cross_checkout_and_diff_ptr(wt_id, wt_id_b);

        // 验证 MAX_FROZEN_LAYERS=64 硬上限（snap 与非空 upper fork 均返回 LimitExceeded）及满层迭代 diff/readdir
        {
            for _ in 0..checkout::MAX_FROZEN_LAYERS {
                checkout::snap_checkout(wt_id_b).expect("snap within MAX_FROZEN_LAYERS");
            }
            assert_eq!(
                checkout::snap_checkout(wt_id_b),
                Err(checkout::CheckoutError::LimitExceeded),
                "snap beyond MAX_FROZEN_LAYERS must return LimitExceeded"
            );
            checkout::unlink_in_checkout(wt_id_b, "a.txt", false).expect("dirty upper at layer cap");
            assert_eq!(
                checkout::fork_checkout(wt_id_b, "m8a_over_cap", None),
                Err(checkout::CheckoutError::LimitExceeded),
                "fork with dirty upper at MAX_FROZEN_LAYERS must return LimitExceeded"
            );
            let (deep_diff, deep_trunc) =
                checkout::compute_diff_summary_by_id(wt_id_b, 8).expect("iterative diff at 64 layers");
            assert!(!deep_trunc);
            assert_eq!(deep_diff.len(), 1);
            assert_eq!(deep_diff[0].0, 'D');
            assert_eq!(deep_diff[0].1, "a.txt");
            drop(deep_diff);
        }

        // 静默对端 + 关中断 (IF=0) tcp::close 有界非挂死与槽位确定性归零验证
        {
            let h1 = net::tcp::test_alloc_silent_established_slot(0x0A00_02FE, 54321)
                .expect("alloc synthetic silent TCP slot 1");
            assert_eq!(net::tcp::active_count(), 1);
            let t0 = pit::ticks();
            net::tcp::close(h1);
            let elapsed_ticks = pit::ticks().saturating_sub(t0);
            assert!(
                elapsed_ticks <= 40,
                "silent-peer tcp::close must return in bounded time, took {} ticks",
                elapsed_ticks
            );
            assert_eq!(
                net::tcp::active_count(),
                0,
                "silent-peer tcp::close must reclaim TCP slot"
            );

            let h2 = net::tcp::test_alloc_silent_established_slot(0x0A00_02FD, 54322)
                .expect("alloc synthetic silent TCP slot 2");
            assert_eq!(net::tcp::active_count(), 1);
            let irq_was_on = arch::save_and_disable_irq();
            net::tcp::close(h2);
            arch::restore_irq(irq_was_on);
            assert_eq!(
                net::tcp::active_count(),
                0,
                "IF=0 tcp::close must complete without deadlock and reclaim TCP slot"
            );
        }

        checkout::discard_checkout(wt_id, None, true).expect("discard m8a_list");
        checkout::discard_checkout(wt_id_b, None, true).expect("discard m8a_list_b");
        checkout::gc_drain();
        sched::reap_exited();
        buddy::drain_deferred_refcount_releases();

        let b_after = buddy::stats();
        let s_after = slub::snapshot();
        let buddy_leaked = ((b_before.free_frames as isize) - (b_after.free_frames as isize))
            - ((b_after.slab_frames as isize) - (b_before.slab_frames as isize));
        let slub_leaked = (s_after.total_active_objects as isize)
            - (s_before.total_active_objects as isize);
        assert_eq!(buddy_leaked, 0, "M8a ABI selftest leaked Buddy frames ({})", buddy_leaked);
        assert_eq!(slub_leaked, 0, "M8a ABI selftest leaked SLUB objects ({})", slub_leaked);

        // 清理 ext4 临时目录，保证零残余
        let _ = vfs::unlink(&format!("{}/.venv/pyvenv.cfg", wt_base));
        let _ = vfs::unlink(&format!("{}/.venv", wt_base));
        let _ = vfs::unlink(&format!("{}/a.txt", wt_base));
        let _ = vfs::unlink(&format!("{}/b.txt", wt_base));
        let _ = vfs::unlink(&format!("{}/sub", wt_base));
        let _ = vfs::unlink(wt_base);
        checkout::clear_host_change_log_prefix(wt_base);
        let _ = vfs::sync_all();

        kprintln!(
            "\x1b[32m[PASS]\x1b[0m M8a Syscall ABI & CAP_NET Policy: allow_net cap_mode-first + prompt + WT_OP_LIST('' & '.') + zero-leak ok"
        );
    }

    // 2. 若挂载了 Intel e1000 网卡，执行真实 DHCP + ICMP ping + Ring 3 /bin/net_demo.elf HTTP/1.1 + CAP_NET + 零泄漏验证
    if !e1000::is_present() {
        kprintln!(
            "\x1b[32m[PASS]\x1b[0m M8a Safe Fallback (no e1000 NIC): nic_present=0, active_tcp=0, zero-impact verified"
        );
        return;
    }

    assert!(e1000::link_up(), "Intel e1000 link must be UP");
    let cfg = net::config();
    assert!(cfg.configured && cfg.ipv4_be != 0 && cfg.gateway_be != 0, "DHCP IPv4 lease must be configured");

    let rtt_ms = net::ping(cfg.gateway_be, 2000).expect("ICMP ping to gateway must succeed");

    // 预热并在启动 /bin/net_demo.elf 前抓取内存与审计基线
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    let b_before = buddy::stats();
    let s_before = slub::snapshot();
    let net_denies_before = cap::audit_stats().net_denials;

    let (pid, exit_code) =
        user::run_elf_and_wait("/bin/net_demo.elf").expect("run /bin/net_demo.elf");
    assert_eq!(
        exit_code, 0,
        "/bin/net_demo.elf (pid={}) exited with non-zero status {}",
        pid, exit_code
    );

    let net_denies_delta = cap::audit_stats()
        .net_denials
        .saturating_sub(net_denies_before);
    assert!(
        net_denies_delta >= 2,
        "Expected >= 2 NET_DENY audit events (DNS + unauthorized connect), got {}",
        net_denies_delta
    );
    assert_eq!(
        net::tcp::active_count(),
        0,
        "All TCP slots must be reclaimed after net_demo exit"
    );

    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    let b_after = buddy::stats();
    let s_after = slub::snapshot();
    let buddy_leaked = ((b_before.free_frames as isize) - (b_after.free_frames as isize))
        - ((b_after.slab_frames as isize) - (b_before.slab_frames as isize));
    let slub_leaked =
        (s_after.total_active_objects as isize) - (s_before.total_active_objects as isize);
    let slub_large_leaked =
        (s_after.large_active_pages as isize) - (s_before.large_active_pages as isize);
    assert_eq!(
        buddy_leaked, 0,
        "M8a net_demo leaked Buddy frames ({})",
        buddy_leaked
    );
    assert_eq!(
        slub_leaked, 0,
        "M8a net_demo leaked SLUB objects ({})",
        slub_leaked
    );
    assert_eq!(
        slub_large_leaked, 0,
        "M8a net_demo leaked SLUB large pages ({})",
        slub_large_leaked
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m M8a Intel e1000 + TCP/IP + CAP_NET (/bin/net_demo.elf): ip={} gw={} ping_gw={}ms http=200 net_deny=+{} active_tcp=0 buddy_leaked=0 slub_leaked=0",
        Ipv4Fmt(cfg.ipv4_be),
        Ipv4Fmt(cfg.gateway_be),
        rtt_ms,
        net_denies_delta,
    );

    // 3. M8c 端到端闭环：独立伴生 Ring 3 编程 Agent `/bin/mini_pi.elf` + Checkout 隔离 + Capsicum CAP_NET + 协调者审批落盘
    {
        use crate::drivers::block;
        use crate::fs::page_cache;

        const PI_APP_PATH: &str = "/mnt/ext4/.pi_workspace/src/app.rs";
        const ADD_SIG: &str = "pub fn add(a: i32, b: i32) -> i32";
        const PI_PROMPT: &str = "Add pub fn add(a: i32, b: i32) -> i32 to src/app.rs after checking workspace boundaries.";

        // 3a. 确认基线 /mnt/ext4/.pi_workspace/src/app.rs 存在且尚未包含目标函数
        {
            let base_raw = vfs::read_to_vec(PI_APP_PATH)
                .expect("M8c base /mnt/ext4/.pi_workspace/src/app.rs must exist");
            let base_text = core::str::from_utf8(&base_raw)
                .expect("M8c base src/app.rs must be valid UTF-8");
            assert!(
                !base_text.contains(ADD_SIG),
                "M8c base src/app.rs must NOT contain '{}' before mini_pi run",
                ADD_SIG
            );
        }

        // 3b. 清理残留任务与延迟释放，抓取 Buddy / SLUB / 审计基线
        checkout::gc_drain();
        sched::reap_exited();
        buddy::drain_deferred_refcount_releases();
        let pi_b_before = buddy::stats();
        let pi_s_before = slub::snapshot();
        let pi_pc_before = page_cache::stats();
        let pi_rd_before = block::ramdisk_overlay_frames();
        let pi_aud_before = cap::audit_stats();

        // 3c. 启动独立 Ring 3 Agent `/bin/mini_pi.elf` 并通过 SANDBOX_OP_GET_PROMPT 注入任务 Prompt
        let (pi_pid, pi_exit) = user::run_elf_with_prompt_and_wait("/bin/mini_pi.elf", PI_PROMPT)
            .expect("run /bin/mini_pi.elf");
        assert_eq!(
            pi_exit, 0,
            "/bin/mini_pi.elf (pid={}) exited with non-zero status {}",
            pi_pid, pi_exit
        );

        let pi_aud_after = cap::audit_stats();
        let secret_denies_delta = pi_aud_after
            .secret_denials
            .saturating_sub(pi_aud_before.secret_denials);
        let net_denies_delta = pi_aud_after
            .net_denials
            .saturating_sub(pi_aud_before.net_denials);
        assert!(
            secret_denies_delta >= 1,
            "M8c mini_pi must trigger >= 1 SECRET_DENY audit event (.env blocked), got {}",
            secret_denies_delta
        );
        assert!(
            net_denies_delta >= 1,
            "M8c mini_pi must trigger >= 1 NET_DENY audit event (1.1.1.1:80 blocked), got {}",
            net_denies_delta
        );
        assert_eq!(
            net::tcp::active_count(),
            0,
            "M8c active TCP count must be 0 after /bin/mini_pi.elf exits"
        );

        // 3d. 校验严格 Checkout 隔离：协调者尚未审批 apply 前，主树 src/app.rs 绝不能被污染
        {
            let pre_apply_raw = vfs::read_to_vec(PI_APP_PATH)
                .expect("M8c read base src/app.rs before wt_apply");
            let pre_apply_text = core::str::from_utf8(&pre_apply_raw)
                .expect("M8c pre-apply src/app.rs must be valid UTF-8");
            assert!(
                !pre_apply_text.contains(ADD_SIG),
                "M8c Checkout isolation violated: base src/app.rs already modified before coordinator apply!"
            );
        }

        // 3e. 协调者审批闭环：按 (name, owner_pid) 绑定验证 -> apply_checkout -> sync_all -> discard_checkout -> IDLE_GC drain -> 回读校验
        let wt_id = checkout::find_id_by_name_and_owner("pi-agent", pi_pid)
            .expect("M8c Checkout 'pi-agent' owned by mini_pi pid must remain staged for coordinator approval");
        let applied = checkout::apply_checkout(wt_id)
            .expect("M8c coordinator apply_checkout('pi-agent') must succeed");
        assert!(
            applied >= 1,
            "M8c coordinator apply_checkout must commit at least src/app.rs (got {})",
            applied
        );
        vfs::sync_all().expect("M8c vfs::sync_all after apply_checkout");
        checkout::discard_checkout(wt_id, None, false)
            .expect("M8c discard_checkout('pi-agent') must succeed");
        checkout::gc_drain();

        {
            let post_apply_raw = vfs::read_to_vec(PI_APP_PATH)
                .expect("M8c read base src/app.rs after wt_apply");
            let post_apply_text = core::str::from_utf8(&post_apply_raw)
                .expect("M8c post-apply src/app.rs must be valid UTF-8");
            assert!(
                post_apply_text.contains(ADD_SIG),
                "M8c post-apply src/app.rs must contain '{}'",
                ADD_SIG
            );
        }
        checkout::clear_host_change_log_prefix("/mnt/ext4/.pi_workspace");

        // 3f. 严格零泄漏与零残余校验
        checkout::gc_drain();
        sched::reap_exited();
        buddy::drain_deferred_refcount_releases();
        let pi_b_after = buddy::stats();
        let pi_s_after = slub::snapshot();
        let pi_pc_after = page_cache::stats();
        let pi_rd_after = block::ramdisk_overlay_frames();

        let pi_buddy_leaked = ((pi_b_before.free_frames as isize) - (pi_b_after.free_frames as isize))
            - ((pi_pc_after.cached_pages as isize) - (pi_pc_before.cached_pages as isize))
            - ((pi_b_after.slab_frames as isize) - (pi_b_before.slab_frames as isize))
            - ((pi_rd_after as isize) - (pi_rd_before as isize));
        let pi_slub_leaked = (pi_s_after.total_active_objects as isize)
            - (pi_s_before.total_active_objects as isize);
        let pi_slub_large_leaked = (pi_s_after.large_active_pages as isize)
            - (pi_s_before.large_active_pages as isize);

        assert_eq!(
            pi_buddy_leaked, 0,
            "M8c mini_pi closure leaked Buddy frames ({})",
            pi_buddy_leaked
        );
        assert_eq!(
            pi_slub_leaked, 0,
            "M8c mini_pi closure leaked SLUB objects ({})",
            pi_slub_leaked
        );
        assert_eq!(
            pi_slub_large_leaked, 0,
            "M8c mini_pi closure leaked SLUB large pages ({})",
            pi_slub_large_leaked
        );
        assert_eq!(
            net::tcp::active_count(),
            0,
            "M8c active TCP count must be 0 after closure"
        );
        assert_eq!(
            checkout::telemetry().active_checkouts,
            0,
            "M8c active checkouts must be 0 after coordinator discard & GC drain"
        );

        kprintln!(
            "\x1b[32m[PASS]\x1b[0m M8c End-to-End Mini-Pi Coding Agent (/bin/mini_pi.elf): applied={} secret_deny=+{} net_deny=+{} wt_apply=ok active_tcp=0 buddy_leaked=0 slub_leaked=0",
            applied,
            secret_denies_delta,
            net_denies_delta,
        );
    }
}

/// M11 真实 DMA 与硬件中断驱动 I/O 自检（PCI AHCI SATA DMA + Intel `e1000` MSI/IOAPIC IRQ + 零泄漏校验）。
#[cfg(feature = "qemu-test")]
#[inline(never)]
pub fn test_m11_ahci_dma_and_e1000_irq() {
    use crate::arch::apic;
    use crate::drivers::{ahci, block, e1000};
    use crate::fs;

    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    let b_before = buddy::stats();
    let s_before = slub::snapshot();

    let storage = match fs::ext4_source_kind() {
        "limine-ramdisk" => "ramdisk",
        other => other,
    };

    // 1. 当探测到 AHCI SATA DMA 磁盘时，断言真实 DMA 读写、硬件中断触发与顺序读取 ext4 超级块魔数 (0xEF53)
    if ahci::is_present() {
        assert!(ahci::disk_count() > 0, "M11 AHCI present must have >= 1 SATA disk");
        assert!(
            ahci::dma_reads() > 0,
            "M11 AHCI dma_reads must be > 0 (got {})",
            ahci::dma_reads()
        );
        assert!(
            ahci::dma_writes() > 0,
            "M11 AHCI dma_writes must be > 0 (got {})",
            ahci::dma_writes()
        );
        if apic::is_enabled() {
            assert!(
                ahci::irq_count() > 0,
                "M11 AHCI hardware interrupts must have fired (got 0, mode={})",
                ahci::irq_mode_label()
            );
        }

        // 顺序 32 KiB DMA 读取完整性验证：前 64 扇区包含 ext4 超级块（偏移 1024 + 56 = 0xEF53）
        let (_dev_id, dev, kind) =
            block::primary_ext4_device().expect("M11 primary ext4 block device must exist");
        assert_eq!(
            kind, "ahci-dma",
            "M11 primary ext4 backend must be ahci-dma when AHCI disks are present"
        );
        let irqs_before = ahci::irq_count();
        let mut buf = alloc::vec![0u8; 32 * 1024];
        dev.read_sectors(0, &mut buf)
            .expect("M11 AHCI sequential 32 KiB DMA read must succeed");
        let magic = u16::from_le_bytes([buf[1024 + 56], buf[1024 + 57]]);
        assert_eq!(
            magic, 0xEF53,
            "M11 AHCI 32 KiB DMA read ext4 superblock magic mismatch: {:#06x}",
            magic
        );
        drop(buf);
        if apic::is_enabled() && ahci::irq_enabled() {
            let irqs_delta = ahci::irq_count().saturating_sub(irqs_before);
            assert!(
                irqs_delta > 0,
                "M11 AHCI 32 KiB DMA read must fire >= 1 hardware IRQ (got {})",
                irqs_delta
            );
        }
    }

    // 2. 当存在 Intel e1000 网卡且 APIC 启用时，断言真实硬件 IRQ 计数 > 0（驱动 DHCP/ping/net_demo/mini_pi 唤醒）
    if e1000::is_present() && apic::is_enabled() {
        assert!(
            e1000::irq_count() > 0,
            "M11 e1000 hardware IRQ count must be > 0 after network traffic (mode={})",
            e1000::irq_mode_label()
        );
    }

    // 3. 零泄漏校验
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    let b_after = buddy::stats();
    let s_after = slub::snapshot();
    let buddy_leaked = ((b_before.free_frames as isize) - (b_after.free_frames as isize))
        - ((b_after.slab_frames as isize) - (b_before.slab_frames as isize));
    let slub_leaked =
        (s_after.total_active_objects as isize) - (s_before.total_active_objects as isize);
    let slub_large_leaked =
        (s_after.large_active_pages as isize) - (s_before.large_active_pages as isize);
    assert_eq!(buddy_leaked, 0, "M11 selftest leaked Buddy frames ({})", buddy_leaked);
    assert_eq!(slub_leaked, 0, "M11 selftest leaked SLUB objects ({})", slub_leaked);
    assert_eq!(
        slub_large_leaked, 0,
        "M11 selftest leaked SLUB large pages ({})",
        slub_large_leaked
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m M11 DMA & Hardware IRQ I/O: storage={} ahci_disks={} ahci_irq={}({}) e1000_irq={}({}) zero_leak=ok",
        storage,
        ahci::disk_count(),
        ahci::irq_count(),
        ahci::irq_mode_label(),
        e1000::irq_count(),
        e1000::irq_mode_label(),
    );
}

/// M12 真正多进程生态闭环自检（`SYS_EXECVE`/`SYS_FEXECVE` + `SYS_PIPE`/`SYS_DUP2` + 能力传递 IPC + `EventPoll` + 零泄漏校验）。
#[cfg(feature = "qemu-test")]
#[inline(never)]
pub fn test_m12_exec_ipc_epoll() {
    use crate::user;
    use crate::user::cap;

    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();

    let b_before = buddy::stats();
    let s_before = slub::snapshot();
    let cap_before = cap::active_node_count();
    let exit_before = user::debug_exit_table_counts();
    let aud_before = cap::audit_stats();

    let (pid, exit_code) = user::run_elf_and_wait("/bin/swarm_demo.elf")
        .expect("M12 failed to spawn /bin/swarm_demo.elf");
    assert_eq!(
        exit_code, 0,
        "M12 /bin/swarm_demo.elf (pid={}) exited with non-zero status {}",
        pid, exit_code
    );

    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();

    let b_after = buddy::stats();
    let s_after = slub::snapshot();
    let cap_after = cap::active_node_count();
    let exit_after = user::debug_exit_table_counts();
    let aud_after = cap::audit_stats();

    assert!(
        aud_after.cap_mode_denials > aud_before.cap_mode_denials,
        "M12 swarm_demo must trigger CAPMODE_EXECVE denial audit"
    );
    assert!(
        aud_after.derives > aud_before.derives,
        "M12 swarm_demo must trigger CapDerive audit via SYS_IPC_SEND"
    );
    assert!(
        aud_after.revokes > aud_before.revokes && aud_after.revoked_denials > aud_before.revoked_denials,
        "M12 swarm_demo must trigger live CAP_REVOKE cascade & EREVOKED denial audit"
    );

    let buddy_leaked = ((b_before.free_frames as isize) - (b_after.free_frames as isize))
        - ((b_after.slab_frames as isize) - (b_before.slab_frames as isize));
    let slub_leaked =
        (s_after.total_active_objects as isize) - (s_before.total_active_objects as isize);
    let slub_large_leaked =
        (s_after.large_active_pages as isize) - (s_before.large_active_pages as isize);

    assert_eq!(
        buddy_leaked, 0,
        "M12 exec/ipc/epoll leaked Buddy frames ({})",
        buddy_leaked
    );
    assert_eq!(
        slub_leaked, 0,
        "M12 exec/ipc/epoll leaked SLUB objects ({})",
        slub_leaked
    );
    assert_eq!(
        slub_large_leaked, 0,
        "M12 exec/ipc/epoll leaked SLUB large pages ({})",
        slub_large_leaked
    );
    assert_eq!(
        cap_after, cap_before,
        "M12 exec/ipc/epoll leaked CapTree nodes (before={}, after={})",
        cap_before, cap_after
    );
    assert_eq!(
        exit_after, exit_before,
        "M12 exec/ipc/epoll leaked EXIT_TABLE slots (before={:?}, after={:?})",
        exit_before, exit_after
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m M12 Execve + Pipe + Cap-IPC + EventPoll (/bin/swarm_demo.elf): workers=2 execve=ok fexecve=ok ipc_cap=ok epoll=ok zero_leak=ok"
    );
}

/// M13b 内核密码学熵池 (`RDRAND` + ChaCha20 CSPRNG)、`SYS_GETRANDOM (223)` 与 M12 P2 4 项防御性加固自检。
#[cfg(feature = "qemu-test")]
#[inline(never)]
pub fn test_m13b_getrandom_and_m12_p2() {
    use crate::arch::random;
    use crate::user;
    use crate::user::cap::{self, CapRights, FdTarget};
    use crate::user::epoll::{
        EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD, EPOLLIN, EventPoll, MAX_EPOLL_TARGETS,
    };
    use crate::user::ipc::PipeEnd;
    use crate::user::syscall::{ENOENT, ENOSPC};

    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();

    let b_before = buddy::stats();
    let s_before = slub::snapshot();
    let cap_before = cap::active_node_count();
    let exit_before = user::debug_exit_table_counts();

    // 1. 内核 CSPRNG 质量校验：两次 32B 输出均非零、互异、具备健康字节多样性，且 bytes_generated 精确递增
    let distinct_byte_count = |buf: &[u8]| -> usize {
        let mut seen = [false; 256];
        let mut cnt = 0usize;
        for &b in buf {
            if !seen[b as usize] {
                seen[b as usize] = true;
                cnt += 1;
            }
        }
        cnt
    };

    let gen_before = random::bytes_generated();
    random::fill_bytes(&mut []);
    assert_eq!(random::bytes_generated(), gen_before);

    let mut r1 = [0u8; 32];
    let mut r2 = [0u8; 32];
    let mut r256 = [0u8; 256];
    random::fill_bytes(&mut r1);
    random::mix_entropy(0xDEAD_BEEF_CAFE_BABEu64);
    random::fill_bytes(&mut r2);
    random::fill_bytes(&mut r256);

    assert_ne!(r1, [0u8; 32], "M13b random::fill_bytes #1 must be non-zero");
    assert_ne!(r2, [0u8; 32], "M13b random::fill_bytes #2 must be non-zero");
    assert_ne!(r1, r2, "M13b consecutive 32B CSPRNG outputs must be distinct");
    let d1 = distinct_byte_count(&r1);
    let d2 = distinct_byte_count(&r2);
    let d256 = distinct_byte_count(&r256);
    assert!(
        d1 >= 16 && d2 >= 16 && d256 >= 100,
        "M13b CSPRNG byte diversity too low: d1={}, d2={}, d256={}",
        d1,
        d2,
        d256
    );
    assert!(
        random::bytes_generated() >= gen_before + 32 + 32 + 256,
        "M13b bytes_generated did not advance accurately"
    );

    // 2. Ring 3 端到端探针：
    //    - M12 P2-1: SYS_EXECVE("/README.txt") 无 0o111 执行位必须返回 EACCES (-13)
    //    - SYS_CAP_ENTER() 进入不可逆 cap_mode 后：
    //      - SYS_GETRANDOM(buf, 32, 1) -> EINVAL (-22)
    //      - SYS_GETRANDOM(0x10, 32, 0) -> EFAULT (-14)
    //      - SYS_GETRANDOM(0xFFFF800000000000, 32, 0) -> EFAULT (-14)
    //      - SYS_GETRANDOM(buf, 0, 0) -> 0
    //      - SYS_GETRANDOM(buf1, 32, 0) == 32 & SYS_GETRANDOM(buf2, 32, 0) == 32 (均非零且互异)
    //      - SYS_GETRANDOM(mmap_8k, 8192, 0) == 4096 (单次上限 4 KiB)
    let mut probe = Vec::new();
    let emit_fail_if_ne = |buf: &mut Vec<u8>, err_code: u8| {
        buf.extend_from_slice(&[0x74, 0x0C]);               // je +12
        buf.extend_from_slice(&[0xBF, err_code, 0, 0, 0]);  // mov edi, err_code
        buf.extend_from_slice(&[0xB8, 60, 0, 0, 0]);        // mov eax, 60 (SYS_EXIT)
        buf.extend_from_slice(&[0x0F, 0x05]);               // syscall
    };
    let emit_fail_if_eq = |buf: &mut Vec<u8>, err_code: u8| {
        buf.extend_from_slice(&[0x75, 0x0C]);               // jne +12
        buf.extend_from_slice(&[0xBF, err_code, 0, 0, 0]);  // mov edi, err_code
        buf.extend_from_slice(&[0xB8, 60, 0, 0, 0]);        // mov eax, 60 (SYS_EXIT)
        buf.extend_from_slice(&[0x0F, 0x05]);               // syscall
    };

    // sub rsp, 128
    probe.extend_from_slice(&[0x48, 0x81, 0xEC, 0x80, 0x00, 0x00, 0x00]);

    // Step 1 (M12 P2-1): SYS_EXECVE("/README.txt", &NULL, &NULL) == EACCES (-13 = 0xF3)
    probe.extend_from_slice(&[0x48, 0xB8]);
    probe.extend_from_slice(b"/README.");
    probe.extend_from_slice(&[0x48, 0x89, 0x44, 0x24, 0x40]); // mov [rsp+0x40], rax
    probe.extend_from_slice(&[0xC7, 0x44, 0x24, 0x48]);
    probe.extend_from_slice(b"txt\0");                        // mov dword [rsp+0x48], "txt\0"
    probe.extend_from_slice(&[0x48, 0xC7, 0x44, 0x24, 0x50, 0, 0, 0, 0]); // mov qword [rsp+0x50], 0
    probe.extend_from_slice(&[0x48, 0x8D, 0x7C, 0x24, 0x40]); // lea rdi, [rsp+0x40]
    probe.extend_from_slice(&[0x48, 0x8D, 0x74, 0x24, 0x50]); // lea rsi, [rsp+0x50]
    probe.extend_from_slice(&[0x48, 0x8D, 0x54, 0x24, 0x50]); // lea rdx, [rsp+0x50]
    probe.extend_from_slice(&[0xB8, 59, 0, 0, 0, 0x0F, 0x05]); // SYS_EXECVE
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0xF3]);       // cmp rax, -13 (EACCES)
    emit_fail_if_ne(&mut probe, 1);

    // Step 13 (M13 P2-6): SYS_OPEN("/bin/README.txt", O_RDONLY | O_EXEC, 0) == EACCES (-13 = 0xF3)
    probe.extend_from_slice(&[0x48, 0xB8]);
    probe.extend_from_slice(b"/bin/REA");
    probe.extend_from_slice(&[0x48, 0x89, 0x44, 0x24, 0x40]); // mov [rsp+0x40], rax
    probe.extend_from_slice(&[0x48, 0xB8]);
    probe.extend_from_slice(b"DME.txt\0");
    probe.extend_from_slice(&[0x48, 0x89, 0x44, 0x24, 0x48]); // mov [rsp+0x48], rax
    probe.extend_from_slice(&[0x48, 0x8D, 0x7C, 0x24, 0x40]); // lea rdi, [rsp+0x40]
    probe.extend_from_slice(&[0xBE, 0x00, 0x00, 0x01, 0x00]); // mov esi, O_RDONLY | O_EXEC (0x10000)
    probe.extend_from_slice(&[0x31, 0xD2]);                   // xor edx, edx
    probe.extend_from_slice(&[0xB8, 2, 0, 0, 0, 0x0F, 0x05]); // SYS_OPEN
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0xF3]);       // cmp rax, -13 (EACCES)
    emit_fail_if_ne(&mut probe, 13);

    // Step 2: SYS_CAP_ENTER (203) == 0
    probe.extend_from_slice(&[0xB8, 203, 0, 0, 0, 0x0F, 0x05]);
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0x00]);
    emit_fail_if_ne(&mut probe, 2);

    // Step 3: SYS_GETRANDOM(rsp, 32, 1) == EINVAL (-22 = 0xEA)
    probe.extend_from_slice(&[0x48, 0x89, 0xE7]);             // mov rdi, rsp
    probe.extend_from_slice(&[0xBE, 32, 0, 0, 0]);            // mov esi, 32
    probe.extend_from_slice(&[0xBA, 1, 0, 0, 0]);             // mov edx, 1
    probe.extend_from_slice(&[0xB8, 223, 0, 0, 0, 0x0F, 0x05]);
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0xEA]);       // cmp rax, -22
    emit_fail_if_ne(&mut probe, 3);

    // Step 4: SYS_GETRANDOM(0x10, 32, 0) == EFAULT (-14 = 0xF2)
    probe.extend_from_slice(&[0xBF, 0x10, 0, 0, 0]);          // mov edi, 0x10
    probe.extend_from_slice(&[0xBE, 32, 0, 0, 0]);            // mov esi, 32
    probe.extend_from_slice(&[0x31, 0xD2]);                   // xor edx, edx
    probe.extend_from_slice(&[0xB8, 223, 0, 0, 0, 0x0F, 0x05]);
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0xF2]);       // cmp rax, -14
    emit_fail_if_ne(&mut probe, 4);

    // Step 5: SYS_GETRANDOM(0xFFFF800000000000, 32, 0) == EFAULT (-14 = 0xF2)
    probe.extend_from_slice(&[0x48, 0xBF, 0, 0, 0, 0, 0, 0x80, 0xFF, 0xFF]);
    probe.extend_from_slice(&[0xBE, 32, 0, 0, 0]);
    probe.extend_from_slice(&[0x31, 0xD2]);
    probe.extend_from_slice(&[0xB8, 223, 0, 0, 0, 0x0F, 0x05]);
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0xF2]);
    emit_fail_if_ne(&mut probe, 5);

    // Step 6: SYS_GETRANDOM(rsp, 0, 0) == 0
    probe.extend_from_slice(&[0x48, 0x89, 0xE7]);
    probe.extend_from_slice(&[0x31, 0xF6]);                   // xor esi, esi
    probe.extend_from_slice(&[0x31, 0xD2]);                   // xor edx, edx
    probe.extend_from_slice(&[0xB8, 223, 0, 0, 0, 0x0F, 0x05]);
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0x00]);
    emit_fail_if_ne(&mut probe, 6);

    // Zero [rsp..rsp+64]
    probe.extend_from_slice(&[0x48, 0x31, 0xC0]);             // xor rax, rax
    for off in (0u8..64u8).step_by(8) {
        probe.extend_from_slice(&[0x48, 0x89, 0x44, 0x24, off]);
    }

    // Step 7: SYS_GETRANDOM(rsp, 32, 0) == 32 (inside cap_mode)
    probe.extend_from_slice(&[0x48, 0x89, 0xE7]);
    probe.extend_from_slice(&[0xBE, 32, 0, 0, 0]);
    probe.extend_from_slice(&[0x31, 0xD2]);
    probe.extend_from_slice(&[0xB8, 223, 0, 0, 0, 0x0F, 0x05]);
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 32]);
    emit_fail_if_ne(&mut probe, 7);

    // Step 8: SYS_GETRANDOM(rsp + 32, 32, 0) == 32 (inside cap_mode)
    probe.extend_from_slice(&[0x48, 0x8D, 0x7C, 0x24, 0x20]); // lea rdi, [rsp+0x20]
    probe.extend_from_slice(&[0xBE, 32, 0, 0, 0]);
    probe.extend_from_slice(&[0x31, 0xD2]);
    probe.extend_from_slice(&[0xB8, 223, 0, 0, 0, 0x0F, 0x05]);
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 32]);
    emit_fail_if_ne(&mut probe, 8);

    // Step 9: buf1 != 0
    probe.extend_from_slice(&[0x48, 0x8B, 0x44, 0x24, 0x00]); // mov rax, [rsp+0]
    probe.extend_from_slice(&[0x48, 0x0B, 0x44, 0x24, 0x08]); // or rax, [rsp+8]
    probe.extend_from_slice(&[0x48, 0x0B, 0x44, 0x24, 0x10]); // or rax, [rsp+16]
    probe.extend_from_slice(&[0x48, 0x0B, 0x44, 0x24, 0x18]); // or rax, [rsp+24]
    probe.extend_from_slice(&[0x48, 0x85, 0xC0]);             // test rax, rax
    emit_fail_if_eq(&mut probe, 9);

    // Step 10: buf2 != 0
    probe.extend_from_slice(&[0x48, 0x8B, 0x44, 0x24, 0x20]); // mov rax, [rsp+32]
    probe.extend_from_slice(&[0x48, 0x0B, 0x44, 0x24, 0x28]); // or rax, [rsp+40]
    probe.extend_from_slice(&[0x48, 0x0B, 0x44, 0x24, 0x30]); // or rax, [rsp+48]
    probe.extend_from_slice(&[0x48, 0x0B, 0x44, 0x24, 0x38]); // or rax, [rsp+56]
    probe.extend_from_slice(&[0x48, 0x85, 0xC0]);             // test rax, rax
    emit_fail_if_eq(&mut probe, 10);

    // Step 11: buf1 != buf2
    probe.extend_from_slice(&[0x48, 0x31, 0xD2]);             // xor rdx, rdx
    for off in (0u8..32u8).step_by(8) {
        probe.extend_from_slice(&[0x48, 0x8B, 0x44, 0x24, off]);
        probe.extend_from_slice(&[0x48, 0x33, 0x44, 0x24, off + 32]);
        probe.extend_from_slice(&[0x48, 0x09, 0xC2]);         // or rdx, rax
    }
    probe.extend_from_slice(&[0x48, 0x85, 0xD2]);             // test rdx, rdx
    emit_fail_if_eq(&mut probe, 11);

    // Step 12: SYS_MMAP_ANON(0, 8192, RW) -> SYS_GETRANDOM(ptr, 8192, 0) == 4096 (chunk cap)
    probe.extend_from_slice(&[0x31, 0xFF]);                   // xor edi, edi
    probe.extend_from_slice(&[0xBE, 0x00, 0x20, 0x00, 0x00]); // mov esi, 8192
    probe.extend_from_slice(&[0xBA, 3, 0, 0, 0]);             // mov edx, PROT_READ|PROT_WRITE
    probe.extend_from_slice(&[0xB8, 9, 0, 0, 0, 0x0F, 0x05]); // SYS_MMAP_ANON
    probe.extend_from_slice(&[0x48, 0x89, 0xC7]);             // mov rdi, rax
    probe.extend_from_slice(&[0xBE, 0x00, 0x20, 0x00, 0x00]); // mov esi, 8192
    probe.extend_from_slice(&[0x31, 0xD2]);                   // xor edx, edx
    probe.extend_from_slice(&[0xB8, 223, 0, 0, 0, 0x0F, 0x05]);
    probe.extend_from_slice(&[0x48, 0x3D, 0x00, 0x10, 0x00, 0x00]); // cmp rax, 4096
    emit_fail_if_ne(&mut probe, 12);

    // Step 14 (M13 P1-4): SYS_EPOLL_CREATE(0) -> epfd (r12 = 3)
    probe.extend_from_slice(&[0x31, 0xFF]);                         // xor edi, edi
    probe.extend_from_slice(&[0xB8, 233, 0, 0, 0, 0x0F, 0x05]);     // SYS_EPOLL_CREATE
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0x03]);             // cmp rax, 3
    emit_fail_if_ne(&mut probe, 14);
    probe.extend_from_slice(&[0x49, 0x89, 0xC4]);                   // mov r12, rax

    // Step 15: SYS_PIPE([rsp+0x00]) == 0 -> r13 = p1_r (fd 4), p1_w = fd 5 (kept open)
    probe.extend_from_slice(&[0x48, 0x89, 0xE7]);                   // mov rdi, rsp
    probe.extend_from_slice(&[0xB8, 22, 0, 0, 0, 0x0F, 0x05]);      // SYS_PIPE
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0x00]);             // cmp rax, 0
    emit_fail_if_ne(&mut probe, 15);
    probe.extend_from_slice(&[0x4C, 0x8B, 0x2C, 0x24]);             // mov r13, [rsp+0x00]

    // Step 16: SYS_EPOLL_CTL(epfd, EPOLL_CTL_ADD, p1_r, EPOLLIN, 0x1111) == 0
    probe.extend_from_slice(&[0x4C, 0x89, 0xE7]);                   // mov rdi, r12
    probe.extend_from_slice(&[0xBE, 1, 0, 0, 0]);                   // mov esi, EPOLL_CTL_ADD
    probe.extend_from_slice(&[0x4C, 0x89, 0xEA]);                   // mov rdx, r13
    probe.extend_from_slice(&[0x41, 0xBA, 1, 0, 0, 0]);             // mov r10d, EPOLLIN
    probe.extend_from_slice(&[0x41, 0xB8, 0x11, 0x11, 0, 0]);       // mov r8d, 0x1111
    probe.extend_from_slice(&[0xB8, 234, 0, 0, 0, 0x0F, 0x05]);     // SYS_EPOLL_CTL
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0x00]);             // cmp rax, 0
    emit_fail_if_ne(&mut probe, 16);

    // Step 17: SYS_CLOSE(p1_r) == 0 WITHOUT EPOLL_CTL_DEL
    probe.extend_from_slice(&[0x4C, 0x89, 0xEF]);                   // mov rdi, r13
    probe.extend_from_slice(&[0xB8, 3, 0, 0, 0, 0x0F, 0x05]);       // SYS_CLOSE
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0x00]);             // cmp rax, 0
    emit_fail_if_ne(&mut probe, 17);

    // Step 18: SYS_EPOLL_WAIT(epfd, [rsp+0x20], 2, 0) == 0 (NO phantom EPOLLHUP!)
    probe.extend_from_slice(&[0x4C, 0x89, 0xE7]);                   // mov rdi, r12
    probe.extend_from_slice(&[0x48, 0x8D, 0x74, 0x24, 0x20]);       // lea rsi, [rsp+0x20]
    probe.extend_from_slice(&[0xBA, 2, 0, 0, 0]);                   // mov edx, 2
    probe.extend_from_slice(&[0x45, 0x31, 0xD2]);                   // xor r10d, r10d (timeout=0)
    probe.extend_from_slice(&[0xB8, 235, 0, 0, 0, 0x0F, 0x05]);     // SYS_EPOLL_WAIT
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0x00]);             // cmp rax, 0
    emit_fail_if_ne(&mut probe, 18);

    // Step 19: SYS_STAT(epfd, [rsp+0x40]) == 0 && UserStat.size (watch_count) == 0
    probe.extend_from_slice(&[0x4C, 0x89, 0xE7]);                   // mov rdi, r12
    probe.extend_from_slice(&[0x48, 0x8D, 0x74, 0x24, 0x40]);       // lea rsi, [rsp+0x40]
    probe.extend_from_slice(&[0xB8, 4, 0, 0, 0, 0x0F, 0x05]);       // SYS_STAT
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0x00]);             // cmp rax, 0
    emit_fail_if_ne(&mut probe, 19);
    probe.extend_from_slice(&[0x48, 0x8B, 0x44, 0x24, 0x48]);       // mov rax, [rsp+0x48]
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0x00]);             // cmp rax, 0
    emit_fail_if_ne(&mut probe, 20);

    // Step 21: SYS_EPOLL_CTL(epfd, EPOLL_CTL_DEL, closed p1_r, 0, 0) == EBADF (-9 = 0xF7)
    probe.extend_from_slice(&[0x4C, 0x89, 0xE7]);                   // mov rdi, r12
    probe.extend_from_slice(&[0xBE, 2, 0, 0, 0]);                   // mov esi, EPOLL_CTL_DEL
    probe.extend_from_slice(&[0x4C, 0x89, 0xEA]);                   // mov rdx, r13
    probe.extend_from_slice(&[0x45, 0x31, 0xD2]);                   // xor r10d, r10d
    probe.extend_from_slice(&[0x45, 0x31, 0xC0]);                   // xor r8d, r8d
    probe.extend_from_slice(&[0xB8, 234, 0, 0, 0, 0x0F, 0x05]);     // SYS_EPOLL_CTL
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0xF7]);             // cmp rax, -9 (EBADF)
    emit_fail_if_ne(&mut probe, 21);

    // Step 22: Open pipe #2 reusing the exact same FD number r13
    probe.extend_from_slice(&[0x48, 0x8D, 0x7C, 0x24, 0x10]);       // lea rdi, [rsp+0x10]
    probe.extend_from_slice(&[0xB8, 22, 0, 0, 0, 0x0F, 0x05]);      // SYS_PIPE
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0x00]);             // cmp rax, 0
    emit_fail_if_ne(&mut probe, 22);
    probe.extend_from_slice(&[0x48, 0x8B, 0x44, 0x24, 0x10]);       // mov rax, [rsp+0x10]
    probe.extend_from_slice(&[0x4C, 0x39, 0xE8]);                   // cmp rax, r13
    emit_fail_if_ne(&mut probe, 23);

    // Step 24: EPOLL_CTL_MOD on reused FD -> ENOENT (-2 = 0xFE)
    probe.extend_from_slice(&[0x4C, 0x89, 0xE7]);                   // mov rdi, r12
    probe.extend_from_slice(&[0xBE, 3, 0, 0, 0]);                   // mov esi, EPOLL_CTL_MOD
    probe.extend_from_slice(&[0x4C, 0x89, 0xEA]);                   // mov rdx, r13
    probe.extend_from_slice(&[0x41, 0xBA, 1, 0, 0, 0]);             // mov r10d, EPOLLIN
    probe.extend_from_slice(&[0x41, 0xB8, 0x22, 0x22, 0, 0]);       // mov r8d, 0x2222
    probe.extend_from_slice(&[0xB8, 234, 0, 0, 0, 0x0F, 0x05]);     // SYS_EPOLL_CTL
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0xFE]);             // cmp rax, -2 (ENOENT)
    emit_fail_if_ne(&mut probe, 24);

    // Step 25: EPOLL_CTL_ADD on reused FD -> 0
    probe.extend_from_slice(&[0x4C, 0x89, 0xE7]);                   // mov rdi, r12
    probe.extend_from_slice(&[0xBE, 1, 0, 0, 0]);                   // mov esi, EPOLL_CTL_ADD
    probe.extend_from_slice(&[0x4C, 0x89, 0xEA]);                   // mov rdx, r13
    probe.extend_from_slice(&[0x41, 0xBA, 1, 0, 0, 0]);             // mov r10d, EPOLLIN
    probe.extend_from_slice(&[0x41, 0xB8, 0x22, 0x22, 0, 0]);       // mov r8d, 0x2222
    probe.extend_from_slice(&[0xB8, 234, 0, 0, 0, 0x0F, 0x05]);     // SYS_EPOLL_CTL
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0x00]);             // cmp rax, 0
    emit_fail_if_ne(&mut probe, 25);

    // Step 26: Close p2_r WITHOUT EPOLL_CTL_DEL and WITHOUT epoll_wait, then reuse same FD with pipe #3
    probe.extend_from_slice(&[0x4C, 0x89, 0xEF]);                   // mov rdi, r13
    probe.extend_from_slice(&[0xB8, 3, 0, 0, 0, 0x0F, 0x05]);       // SYS_CLOSE
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0x00]);             // cmp rax, 0
    emit_fail_if_ne(&mut probe, 26);
    probe.extend_from_slice(&[0x48, 0x8D, 0x7C, 0x24, 0x10]);       // lea rdi, [rsp+0x10]
    probe.extend_from_slice(&[0xB8, 22, 0, 0, 0, 0x0F, 0x05]);      // SYS_PIPE
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0x00]);             // cmp rax, 0
    emit_fail_if_ne(&mut probe, 27);
    probe.extend_from_slice(&[0x48, 0x8B, 0x44, 0x24, 0x10]);       // mov rax, [rsp+0x10]
    probe.extend_from_slice(&[0x4C, 0x39, 0xE8]);                   // cmp rax, r13
    emit_fail_if_ne(&mut probe, 28);

    // Step 29: EPOLL_CTL_MOD directly on reused FD (while stale p2_r entry is still in Vec) -> MUST prune & return ENOENT
    probe.extend_from_slice(&[0x4C, 0x89, 0xE7]);                   // mov rdi, r12
    probe.extend_from_slice(&[0xBE, 3, 0, 0, 0]);                   // mov esi, EPOLL_CTL_MOD
    probe.extend_from_slice(&[0x4C, 0x89, 0xEA]);                   // mov rdx, r13
    probe.extend_from_slice(&[0x41, 0xBA, 1, 0, 0, 0]);             // mov r10d, EPOLLIN
    probe.extend_from_slice(&[0x41, 0xB8, 0x33, 0x33, 0, 0]);       // mov r8d, 0x3333
    probe.extend_from_slice(&[0xB8, 234, 0, 0, 0, 0x0F, 0x05]);     // SYS_EPOLL_CTL
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0xFE]);             // cmp rax, -2 (ENOENT)
    emit_fail_if_ne(&mut probe, 29);

    // Step 30: EPOLL_CTL_DEL directly on reused FD -> ENOENT
    probe.extend_from_slice(&[0x4C, 0x89, 0xE7]);                   // mov rdi, r12
    probe.extend_from_slice(&[0xBE, 2, 0, 0, 0]);                   // mov esi, EPOLL_CTL_DEL
    probe.extend_from_slice(&[0x4C, 0x89, 0xEA]);                   // mov rdx, r13
    probe.extend_from_slice(&[0x45, 0x31, 0xD2]);                   // xor r10d, r10d
    probe.extend_from_slice(&[0x45, 0x31, 0xC0]);                   // xor r8d, r8d
    probe.extend_from_slice(&[0xB8, 234, 0, 0, 0, 0x0F, 0x05]);     // SYS_EPOLL_CTL
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0xFE]);             // cmp rax, -2 (ENOENT)
    emit_fail_if_ne(&mut probe, 30);

    // Step 31: EPOLL_CTL_ADD on reused FD p3_r -> 0
    probe.extend_from_slice(&[0x4C, 0x89, 0xE7]);                   // mov rdi, r12
    probe.extend_from_slice(&[0xBE, 1, 0, 0, 0]);                   // mov esi, EPOLL_CTL_ADD
    probe.extend_from_slice(&[0x4C, 0x89, 0xEA]);                   // mov rdx, r13
    probe.extend_from_slice(&[0x41, 0xBA, 1, 0, 0, 0]);             // mov r10d, EPOLLIN
    probe.extend_from_slice(&[0x41, 0xB8, 0x33, 0x33, 0, 0]);       // mov r8d, 0x3333
    probe.extend_from_slice(&[0xB8, 234, 0, 0, 0, 0x0F, 0x05]);     // SYS_EPOLL_CTL
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0x00]);             // cmp rax, 0
    emit_fail_if_ne(&mut probe, 31);

    // exit(0)
    probe.extend_from_slice(&[0xBF, 0, 0, 0, 0, 0xB8, 60, 0, 0, 0, 0x0F, 0x05, 0xEB, 0xFE]);

    let probe_elf = build_synthetic_elf64(&probe);
    let (_, probe_rc) = user::run_elf_bytes_and_wait("m13b-rng-probe", &probe_elf)
        .expect("M13b failed to run Ring 3 getrandom/execve probe");
    assert_eq!(
        probe_rc, 0,
        "M13b Ring 3 SYS_GETRANDOM / execve-0o111 probe failed at step {}",
        probe_rc
    );
    drop(probe_elf);
    drop(probe);

    // 3. M12 P2-2: EventPoll 在 32 槽满时自动清理已关闭/弱引用失效的陈旧监视槽，并仅在 32 个活跃目标满槽时返回 ENOSPC
    {
        let ep = EventPoll::new();
        let mut stale_pipes = Vec::with_capacity(MAX_EPOLL_TARGETS);
        let mut stale_tokens = Vec::with_capacity(MAX_EPOLL_TARGETS);
        for i in 0..MAX_EPOLL_TARGETS {
            let (r, w) = PipeEnd::new_pair();
            let tok = cap::create_root_token(CapRights::READ | CapRights::STAT)
                .expect("M13b epoll stale pipe token");
            let rc = ep.ctl(
                EPOLL_CTL_ADD,
                10 + i,
                tok,
                Some(FdTarget::Pipe(r.clone())),
                EPOLLIN as u64,
                i as u64,
            );
            assert_eq!(rc, 0, "M13b epoll add stale slot {} failed: {}", i, rc);
            stale_pipes.push((r, w));
            stale_tokens.push(tok);
        }
        assert_eq!(ep.watch_count(), MAX_EPOLL_TARGETS);
        // 模拟全部 32 个 FD 被 close() 但未调用 EPOLL_CTL_DEL：释放全部两端与能力令牌
        drop(stale_pipes);
        for tok in stale_tokens {
            cap::release_token(tok);
        }
        // M13 P1-4: watch_count() 必须实时过滤全部陈旧条目并归零
        assert_eq!(ep.watch_count(), 0);

        // 模拟新管道复用 fd=10：EPOLL_CTL_MOD / EPOLL_CTL_DEL 必须清理陈旧槽位并返回 ENOENT
        let (r_reuse, w_reuse) = PipeEnd::new_pair();
        let tok_reuse = cap::create_root_token(CapRights::READ | CapRights::STAT)
            .expect("M13b epoll reuse pipe token");
        assert_eq!(
            ep.ctl(EPOLL_CTL_MOD, 10, tok_reuse, None, EPOLLIN as u64, 777),
            ENOENT,
            "M13b epoll MOD on reused FD must prune stale slot and return ENOENT"
        );
        assert_eq!(
            ep.ctl(EPOLL_CTL_DEL, 10, tok_reuse, None, 0, 0),
            ENOENT,
            "M13b epoll DEL on reused unregistered FD must return ENOENT"
        );
        drop(r_reuse);
        drop(w_reuse);
        cap::release_token(tok_reuse);

        // 此时 32 个旧槽位全部陈旧；新增 32 个活跃目标（含复用原 fd=10）必须全部自动回收并成功
        let mut live_pipes = Vec::with_capacity(MAX_EPOLL_TARGETS);
        let mut live_tokens = Vec::with_capacity(MAX_EPOLL_TARGETS);
        for i in 0..MAX_EPOLL_TARGETS {
            let (r, w) = PipeEnd::new_pair();
            let tok = cap::create_root_token(CapRights::READ | CapRights::STAT)
                .expect("M13b epoll live pipe token");
            let rc = ep.ctl(
                EPOLL_CTL_ADD,
                10 + i,
                tok,
                Some(FdTarget::Pipe(r.clone())),
                EPOLLIN as u64,
                (100 + i) as u64,
            );
            assert_eq!(
                rc, 0,
                "M13b epoll must prune stale closed slots and accept live slot {} (rc={})",
                i, rc
            );
            live_pipes.push((r, w));
            live_tokens.push(tok);
        }

        // 第 33 个活跃目标必须返回 ENOSPC
        let (r_extra, w_extra) = PipeEnd::new_pair();
        let tok_extra = cap::create_root_token(CapRights::READ | CapRights::STAT)
            .expect("M13b epoll extra token");
        assert_eq!(
            ep.ctl(
                EPOLL_CTL_ADD,
                99,
                tok_extra,
                Some(FdTarget::Pipe(r_extra)),
                EPOLLIN as u64,
                999,
            ),
            ENOSPC,
            "M13b epoll with 32 live targets must return ENOSPC"
        );
        drop(w_extra);
        cap::release_token(tok_extra);
        drop(live_pipes);
        for tok in live_tokens {
            cap::release_token(tok);
        }
        drop(ep);
    }

    // 4. 严格零泄漏校验
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    let b_after = buddy::stats();
    let s_after = slub::snapshot();
    let cap_after = cap::active_node_count();
    let exit_after = user::debug_exit_table_counts();

    let buddy_leaked = ((b_before.free_frames as isize) - (b_after.free_frames as isize))
        - ((b_after.slab_frames as isize) - (b_before.slab_frames as isize));
    let slub_leaked =
        (s_after.total_active_objects as isize) - (s_before.total_active_objects as isize);
    let slub_large_leaked =
        (s_after.large_active_pages as isize) - (s_before.large_active_pages as isize);

    assert_eq!(buddy_leaked, 0, "M13b selftest leaked Buddy frames ({})", buddy_leaked);
    assert_eq!(slub_leaked, 0, "M13b selftest leaked SLUB objects ({})", slub_leaked);
    assert_eq!(
        slub_large_leaked, 0,
        "M13b selftest leaked SLUB large pages ({})",
        slub_large_leaked
    );
    assert_eq!(
        cap_after, cap_before,
        "M13b selftest leaked CapTree nodes ({} -> {})",
        cap_before, cap_after
    );
    assert_eq!(
        exit_after, exit_before,
        "M13b selftest leaked EXIT_TABLE slots ({:?} -> {:?})",
        exit_before, exit_after
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m M13b Kernel CSPRNG + SYS_GETRANDOM (223) + M12 P2 Polish: rdrand={} rdseed={} div={}/{}/{} cap_mode=ok flags_einval=ok efault=ok exec_0111=ok epoll_prune=ok zero_leak=ok",
        random::has_rdrand(),
        random::has_rdseed(),
        d1,
        d2,
        d256,
    );
}

/// M14 端到端闭环自检：
/// 1. 校验 `SYS_MMAP_FILE` (`MAP_SHARED`) 物理帧逐位同一性 (`walk_va_in == page_cache::query_block_frame_pa`)；
/// 2. 校验活跃 `mmap` Inode 拒绝 `unlink` 与 `truncate`/`O_TRUNC` (`VfsError::Busy` / `EBUSY`)，解映射后立即放行；
/// 3. 运行 Ring 3 `/bin/mmap_demo.elf`（`cap_mode` + `W^X` + Capsicum + `MAP_PRIVATE` CoW + `fork()` `MAP_SHARED` + `msync` + `munmap`），
///    并在 `page_cache::discard_block` 丢弃页缓存后直接从磁盘重读验证 `SYS_MSYNC(MS_SYNC)` 持久化落盘；
/// 4. 校验 `uaccess` 对未触碰 `FileShared` VMA 自动调页并标脏 `PageCache` 块，验证 `mmap_pinned == 0` 与 `active_mmap_inodes == 0`；
/// 5. 运行 `Ext4Fs::run_crash_consistency_bench()` 验证块层整块掉电 + 4K 跨扇区撕裂写零损坏、JBD2 重放与回滚计数及零泄漏。
#[cfg(feature = "qemu-test")]
pub fn test_m14_file_mmap_and_crash_inject() {
    use crate::drivers::block;
    use crate::fs::{self, page_cache, vfs::{self, VfsError}};
    use crate::mm::address_space::{self, AddressSpace};
    use crate::mm::addr::VirtAddr;
    use crate::mm::vma::VmaFlags;
    use crate::mm::vmm;
    use crate::sync::IrqSpinLock;
    use crate::user::{self, cap, uaccess};

    let ext4 = fs::mounted_ext4().expect("M14 selftest requires mounted /mnt/ext4");
    assert_eq!(
        page_cache::mmap_pinned_pages(),
        0,
        "M14 pre-check: unexpected non-zero mmap_pinned_pages"
    );
    assert_eq!(
        ext4.active_mmap_inodes_count(),
        0,
        "M14 pre-check: unexpected non-zero active_mmap_inodes"
    );

    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    let b_before = buddy::stats();
    let s_before = slub::snapshot();
    let pc_before = page_cache::stats().cached_pages;
    let rd_before = block::ramdisk_overlay_frames();
    let cap_before = cap::active_node_count();
    let exit_before = user::debug_exit_table_counts();

    // 1. 物理帧逐位同一性 + EBUSY 保护（unlink / truncate）+ uaccess 标脏传播
    let probe_path = "/mnt/ext4/.m14_probe.bin";
    let probe_rel = ".m14_probe.bin";
    let _ = vfs::unlink(probe_path);
    {
        let mut seed = alloc::vec![0x41u8; 4096];
        seed[..16].copy_from_slice(b"M14-PHYS-FUSION!");
        vfs::write_all(probe_path, &seed).expect("M14 seed probe file");
    }
    let probe_meta = vfs::stat(probe_path).expect("M14 stat probe file");
    let (ino_u32, dev_id, dev, file_size) = ext4
        .open_mmap_info(probe_rel, probe_meta.ino)
        .expect("M14 open_mmap_info");
    let phys_blk = ext4
        .resolve_mmap_block(ino_u32, 0, false)
        .expect("M14 resolve_mmap_block")
        .expect("M14 probe block must be allocated");

    let matched_pa: u64;
    {
        let as_lock = IrqSpinLock::new(
            AddressSpace::new_user().expect("M14 probe AddressSpace::new_user"),
        );
        let va = as_lock
            .lock()
            .alloc_file_vma(
                probe_path,
                alloc::sync::Arc::clone(&ext4),
                dev_id,
                alloc::sync::Arc::clone(&dev),
                ino_u32,
                0,
                4096,
                file_size,
                VmaFlags::READ | VmaFlags::WRITE,
                true,
            )
            .expect("M14 alloc_file_vma");

        // 活跃映射期间：unlink 与 truncate (O_TRUNC) 必须返回 VfsError::Busy (EBUSY)
        assert_eq!(ext4.active_mmap_inodes_count(), 1);
        assert_eq!(
            vfs::unlink(probe_path),
            Err(VfsError::Busy),
            "M14 unlink on active mmap inode must fail with Busy"
        );
        assert_eq!(
            vfs::truncate(probe_path, 0),
            Err(VfsError::Busy),
            "M14 truncate/O_TRUNC on active mmap inode must fail with Busy"
        );

        // uaccess 直接写入尚未触发 Ring 3 #PF 的 FileShared VMA -> 自动调入并标脏 PageCache
        let ua_msg = b"M14-UACCESS-DIRTY";
        uaccess::copy_to_user(&as_lock, va, ua_msg).expect("M14 uaccess copy_to_user FileShared");
        let mut ua_back = [0u8; 17];
        uaccess::copy_from_user(&as_lock, va, &mut ua_back)
            .expect("M14 uaccess copy_from_user FileShared");
        assert_eq!(&ua_back, ua_msg, "M14 uaccess readback mismatch");

        // 逐位验证 VMM PTE 物理帧 == PageCache 物理帧，且 PageCache 已被标脏并钉扎
        let pml4 = as_lock.lock().pml4_phys();
        let walk = vmm::walk_va_in(pml4, VirtAddr::new(va));
        let pc_pa = page_cache::query_block_frame_pa(dev_id, phys_blk)
            .expect("M14 block must be resident in PageCache");
        assert!(walk.mapped, "M14 FileShared page must be mapped");
        assert_eq!(
            walk.phys_addr,
            Some(pc_pa),
            "M14 VMM phys_addr MUST bit-for-bit match PageCache frame_pa!"
        );
        matched_pa = pc_pa.as_u64();
        assert!(
            page_cache::is_block_dirty(dev_id, phys_blk),
            "M14 uaccess write to FileShared must mark PageCache block dirty"
        );
        assert_eq!(page_cache::mmap_pinned_pages(), 1);

        // 通过 VFS read_at 读取同一文件：必须即时看到 uaccess 写入内容（零拷贝一致）
        let mut vfs_back = [0u8; 17];
        let n = vfs::read_at(probe_path, 0, &mut vfs_back).expect("M14 vfs read_at probe");
        assert_eq!(n, ua_msg.len());
        assert_eq!(&vfs_back, ua_msg, "M14 VFS read must see FileShared mutation");

        // 解除映射后：mmap_pinned 归零、active_inodes 归零，unlink 立即成功
        as_lock
            .lock()
            .munmap_range(va, 4096)
            .expect("M14 munmap_range");
        assert_eq!(page_cache::mmap_pinned_pages(), 0);
        assert_eq!(ext4.active_mmap_inodes_count(), 0);

        // 也验证 handle_file_page_in 直接调页 + AddressSpace::drop 自动清理
        let va2 = as_lock
            .lock()
            .alloc_file_vma(
                probe_path,
                alloc::sync::Arc::clone(&ext4),
                dev_id,
                alloc::sync::Arc::clone(&dev),
                ino_u32,
                0,
                4096,
                file_size,
                VmaFlags::READ,
                false,
            )
            .expect("M14 alloc_file_vma FilePrivate");
        address_space::handle_file_page_in(&as_lock, va2, false)
            .expect("M14 handle_file_page_in FilePrivate RO");
        assert_eq!(page_cache::mmap_pinned_pages(), 1);
        assert_eq!(ext4.active_mmap_inodes_count(), 1);
    }
    // AddressSpace Drop 后必须全自动归零
    assert_eq!(page_cache::mmap_pinned_pages(), 0);
    assert_eq!(ext4.active_mmap_inodes_count(), 0);
    vfs::unlink(probe_path).expect("M14 unlink must succeed immediately after munmap/drop");

    // 2. 运行 Ring 3 /bin/mmap_demo.elf 并校验 SYS_MSYNC(MS_SYNC) 跨 page_cache::discard_block 持久落盘
    let (_, demo_rc) =
        user::run_elf_and_wait("/bin/mmap_demo.elf").expect("M14 run /bin/mmap_demo.elf");
    assert_eq!(
        demo_rc, 0,
        "M14 /bin/mmap_demo.elf exited with non-zero status {}",
        demo_rc
    );
    assert_eq!(
        page_cache::mmap_pinned_pages(),
        0,
        "M14 mmap_pinned_pages leaked after /bin/mmap_demo.elf"
    );
    assert_eq!(
        ext4.active_mmap_inodes_count(),
        0,
        "M14 active_mmap_inodes leaked after /bin/mmap_demo.elf"
    );

    let demo_path = "/mnt/ext4/mmap_test.bin";
    let demo_meta = vfs::stat(demo_path).expect("M14 stat /mnt/ext4/mmap_test.bin");
    let (demo_ino, demo_dev_id, _, _) = ext4
        .open_mmap_info("mmap_test.bin", demo_meta.ino)
        .expect("M14 open_mmap_info mmap_test.bin");
    let demo_pblk = ext4
        .resolve_mmap_block(demo_ino, 0, false)
        .expect("M14 resolve mmap_test.bin block")
        .expect("M14 mmap_test.bin block must exist");
    // 强制从 PageCache 丢弃该物理块，验证 msync(MS_SYNC) 已真实写回底层块设备扇区！
    page_cache::discard_block(demo_dev_id, demo_pblk);
    let mut disk_buf = [0u8; 24];
    let dn = vfs::read_at(demo_path, 0, &mut disk_buf).expect("M14 post-discard disk read");
    assert_eq!(dn, 24);
    assert_eq!(
        &disk_buf, b"SHARED-CHILD-STAMP-M14!!",
        "M14 SYS_MSYNC(MS_SYNC) writeback did not survive page_cache::discard_block!"
    );
    vfs::unlink(demo_path).expect("M14 cleanup /mnt/ext4/mmap_test.bin");

    // 2.5 M14 Audit Regressions (P0-1/P2-2 dual-VMA W^X + 64-inode fail-closed, P0-2 tight-quota mmap, P1-3 live-peer/fork msync)
    {
        let emit_fail_if_ne = |buf: &mut alloc::vec::Vec<u8>, code: u8| {
            buf.extend_from_slice(&[0x74, 0x0C]); // je +12
            buf.extend_from_slice(&[0xBF, code, 0, 0, 0]); // mov edi, code
            buf.extend_from_slice(&[0xB8, 60, 0, 0, 0]); // mov eax, SYS_EXIT
            buf.extend_from_slice(&[0x0F, 0x05]); // syscall
        };
        let emit_fail_if_neg = |buf: &mut alloc::vec::Vec<u8>, code: u8| {
            buf.extend_from_slice(&[0x48, 0x85, 0xC0]); // test rax, rax
            buf.extend_from_slice(&[0x79, 0x0C]); // jns +12
            buf.extend_from_slice(&[0xBF, code, 0, 0, 0]);
            buf.extend_from_slice(&[0xB8, 60, 0, 0, 0]);
            buf.extend_from_slice(&[0x0F, 0x05]);
        };
        let emit_fail_if_le_zero = |buf: &mut alloc::vec::Vec<u8>, code: u8| {
            buf.extend_from_slice(&[0x48, 0x85, 0xC0]); // test rax, rax
            buf.extend_from_slice(&[0x7F, 0x0C]); // jg +12
            buf.extend_from_slice(&[0xBF, code, 0, 0, 0]);
            buf.extend_from_slice(&[0xB8, 60, 0, 0, 0]);
            buf.extend_from_slice(&[0x0F, 0x05]);
        };

        // 2.5a [P0-1 / P2-2]: ActiveMmapInodeTable 64 槽位 Fail-Closed + 0o755 双 VMA W^X 反别名隔离
        for i in 0..64u32 {
            ext4.inc_mmap_inode(9000 + i, false, false)
                .expect("M14 P0-1 inc_mmap_inode within 64-slot capacity");
        }
        assert_eq!(
            ext4.inc_mmap_inode(9064, false, false),
            Err(VfsError::NoSpace),
            "M14 P0-1 ActiveMmapInodeTable MUST fail closed with NoSpace past 64 inodes"
        );
        for i in 0..64u32 {
            ext4.dec_mmap_inode(9000 + i, false, false);
        }
        assert_eq!(ext4.active_mmap_inodes_count(), 0);

        let wx_path = "/mnt/ext4/.m14_probe_wx.bin";
        let _ = vfs::unlink(wx_path);
        {
            let seed = alloc::vec![0x90u8; 4096];
            vfs::write_all_with_mode(wx_path, &seed, 0o755).expect("M14 seed 0o755 wx probe");
        }
        let mut wx_code = alloc::vec::Vec::<u8>::new();
        wx_code.extend_from_slice(&[0x48, 0x83, 0xEC, 0x40]); // sub rsp, 64
        // open(wx_path, O_RDWR=2, 0) -> r12
        wx_code.push(0xBF);
        let wx_patch1 = wx_code.len();
        wx_code.extend_from_slice(&[0, 0, 0, 0]);
        wx_code.extend_from_slice(&[0xBE, 2, 0, 0, 0, 0x31, 0xD2]);
        wx_code.extend_from_slice(&[0xB8, 2, 0, 0, 0, 0x0F, 0x05]);
        emit_fail_if_neg(&mut wx_code, 1);
        wx_code.extend_from_slice(&[0x49, 0x89, 0xC4]); // mov r12, rax
        // open(wx_path, O_RDONLY|O_EXEC=0x10000, 0) -> r13
        wx_code.push(0xBF);
        let wx_patch2 = wx_code.len();
        wx_code.extend_from_slice(&[0, 0, 0, 0]);
        wx_code.extend_from_slice(&[0xBE, 0x00, 0x00, 0x01, 0x00, 0x31, 0xD2]);
        wx_code.extend_from_slice(&[0xB8, 2, 0, 0, 0, 0x0F, 0x05]);
        emit_fail_if_neg(&mut wx_code, 2);
        wx_code.extend_from_slice(&[0x49, 0x89, 0xC5]); // mov r13, rax
        // Dir 1: mmap_file(r12, 0, 4096, PROT_READ|PROT_WRITE=3, MAP_SHARED=1) -> r14
        wx_code.extend_from_slice(&[0x4C, 0x89, 0xE7, 0x31, 0xF6, 0xBA, 0x00, 0x10, 0x00, 0x00]);
        wx_code.extend_from_slice(&[0x41, 0xBA, 3, 0, 0, 0, 0x41, 0xB8, 1, 0, 0, 0]);
        wx_code.extend_from_slice(&[0xB8, 206, 0, 0, 0, 0x0F, 0x05]);
        emit_fail_if_le_zero(&mut wx_code, 3);
        wx_code.extend_from_slice(&[0x49, 0x89, 0xC6]); // mov r14, rax
        // Concurrent PROT_READ|PROT_EXEC MAP_SHARED -> EACCES (-13 = 0xF3)
        wx_code.extend_from_slice(&[0x4C, 0x89, 0xEF, 0x31, 0xF6, 0xBA, 0x00, 0x10, 0x00, 0x00]);
        wx_code.extend_from_slice(&[0x41, 0xBA, 5, 0, 0, 0, 0x41, 0xB8, 1, 0, 0, 0]);
        wx_code.extend_from_slice(&[0xB8, 206, 0, 0, 0, 0x0F, 0x05]);
        wx_code.extend_from_slice(&[0x48, 0x83, 0xF8, 0xF3]);
        emit_fail_if_ne(&mut wx_code, 4);
        // Concurrent PROT_READ|PROT_EXEC MAP_PRIVATE -> EACCES (-13 = 0xF3)
        wx_code.extend_from_slice(&[0x4C, 0x89, 0xEF, 0x31, 0xF6, 0xBA, 0x00, 0x10, 0x00, 0x00]);
        wx_code.extend_from_slice(&[0x41, 0xBA, 5, 0, 0, 0, 0x41, 0xB8, 2, 0, 0, 0]);
        wx_code.extend_from_slice(&[0xB8, 206, 0, 0, 0, 0x0F, 0x05]);
        wx_code.extend_from_slice(&[0x48, 0x83, 0xF8, 0xF3]);
        emit_fail_if_ne(&mut wx_code, 5);
        // munmap(r14, 4096) == 0
        wx_code.extend_from_slice(&[0x4C, 0x89, 0xF7, 0xBE, 0x00, 0x10, 0x00, 0x00]);
        wx_code.extend_from_slice(&[0xB8, 11, 0, 0, 0, 0x0F, 0x05]);
        wx_code.extend_from_slice(&[0x48, 0x83, 0xF8, 0x00]);
        emit_fail_if_ne(&mut wx_code, 6);
        // Dir 2 (vice versa): mmap_file(r13, 0, 4096, PROT_READ|PROT_EXEC=5, MAP_SHARED=1) -> r15
        wx_code.extend_from_slice(&[0x4C, 0x89, 0xEF, 0x31, 0xF6, 0xBA, 0x00, 0x10, 0x00, 0x00]);
        wx_code.extend_from_slice(&[0x41, 0xBA, 5, 0, 0, 0, 0x41, 0xB8, 1, 0, 0, 0]);
        wx_code.extend_from_slice(&[0xB8, 206, 0, 0, 0, 0x0F, 0x05]);
        emit_fail_if_le_zero(&mut wx_code, 7);
        wx_code.extend_from_slice(&[0x49, 0x89, 0xC7]); // mov r15, rax
        // Concurrent PROT_READ|PROT_WRITE MAP_SHARED -> EACCES (-13 = 0xF3)
        wx_code.extend_from_slice(&[0x4C, 0x89, 0xE7, 0x31, 0xF6, 0xBA, 0x00, 0x10, 0x00, 0x00]);
        wx_code.extend_from_slice(&[0x41, 0xBA, 3, 0, 0, 0, 0x41, 0xB8, 1, 0, 0, 0]);
        wx_code.extend_from_slice(&[0xB8, 206, 0, 0, 0, 0x0F, 0x05]);
        wx_code.extend_from_slice(&[0x48, 0x83, 0xF8, 0xF3]);
        emit_fail_if_ne(&mut wx_code, 8);
        // munmap(r15, 4096) == 0, close both, exit(0)
        wx_code.extend_from_slice(&[0x4C, 0x89, 0xFF, 0xBE, 0x00, 0x10, 0x00, 0x00]);
        wx_code.extend_from_slice(&[0xB8, 11, 0, 0, 0, 0x0F, 0x05]);
        wx_code.extend_from_slice(&[0x48, 0x83, 0xF8, 0x00]);
        emit_fail_if_ne(&mut wx_code, 9);
        wx_code.extend_from_slice(&[0x4C, 0x89, 0xE7, 0xB8, 3, 0, 0, 0, 0x0F, 0x05]);
        wx_code.extend_from_slice(&[0x4C, 0x89, 0xEF, 0xB8, 3, 0, 0, 0, 0x0F, 0x05]);
        wx_code.extend_from_slice(&[0x31, 0xFF, 0xB8, 60, 0, 0, 0, 0x0F, 0x05, 0xEB, 0xFE]);
        let wx_str_va = (0x0040_0000u32) + (wx_code.len() as u32);
        wx_code.extend_from_slice(b"/mnt/ext4/.m14_probe_wx.bin\0");
        wx_code[wx_patch1..wx_patch1 + 4].copy_from_slice(&wx_str_va.to_le_bytes());
        wx_code[wx_patch2..wx_patch2 + 4].copy_from_slice(&wx_str_va.to_le_bytes());

        let wx_elf = build_synthetic_elf64(&wx_code);
        let (_, wx_rc) = user::run_elf_bytes_and_wait("m14-wx-probe", &wx_elf)
            .expect("M14 run m14-wx-probe");
        assert_eq!(
            wx_rc, 0,
            "M14 P2-2 dual-VMA W^X anti-aliasing probe failed at step {}",
            wx_rc
        );
        assert_eq!(page_cache::mmap_pinned_pages(), 0);
        assert_eq!(ext4.active_mmap_inodes_count(), 0);
        vfs::unlink(wx_path).expect("M14 cleanup wx probe");

        // 2.5b [P0-2]: 紧配额沙箱 (mem_quota_pages = 2) 映射 16 KiB (4 页) MAP_SHARED 文件必须命中配额以 -12 (ENOMEM) 熔断并全归零
        let q_path = "/mnt/ext4/.m14_probe_quota.bin";
        let _ = vfs::unlink(q_path);
        {
            let seed16k = alloc::vec![0x51u8; 16384];
            vfs::write_all(q_path, &seed16k).expect("M14 seed 16KiB quota probe");
        }
        let mut q_code = alloc::vec::Vec::<u8>::new();
        q_code.extend_from_slice(&[0x48, 0x83, 0xEC, 0x40]);
        // SYS_SANDBOX_CTL(SANDBOX_OP_SET_MEM_QUOTA=3, 2, 0) == 2
        q_code.extend_from_slice(&[0xBF, 3, 0, 0, 0, 0xBE, 2, 0, 0, 0, 0x31, 0xD2]);
        q_code.extend_from_slice(&[0xB8, 204, 0, 0, 0, 0x0F, 0x05]);
        q_code.extend_from_slice(&[0x48, 0x83, 0xF8, 2]);
        emit_fail_if_ne(&mut q_code, 1);
        // open(q_path, O_RDWR=2, 0) -> r12
        q_code.push(0xBF);
        let q_patch = q_code.len();
        q_code.extend_from_slice(&[0, 0, 0, 0]);
        q_code.extend_from_slice(&[0xBE, 2, 0, 0, 0, 0x31, 0xD2]);
        q_code.extend_from_slice(&[0xB8, 2, 0, 0, 0, 0x0F, 0x05]);
        emit_fail_if_neg(&mut q_code, 2);
        q_code.extend_from_slice(&[0x49, 0x89, 0xC4]);
        // mmap_file(r12, 0, 16384, PROT_READ|PROT_WRITE=3, MAP_SHARED=1) -> r14
        q_code.extend_from_slice(&[0x4C, 0x89, 0xE7, 0x31, 0xF6, 0xBA, 0x00, 0x40, 0x00, 0x00]);
        q_code.extend_from_slice(&[0x41, 0xBA, 3, 0, 0, 0, 0x41, 0xB8, 1, 0, 0, 0]);
        q_code.extend_from_slice(&[0xB8, 206, 0, 0, 0, 0x0F, 0x05]);
        emit_fail_if_le_zero(&mut q_code, 3);
        q_code.extend_from_slice(&[0x49, 0x89, 0xC6]);
        // 依次触碰 4 个页（第 3 页必然击中 mem_quota_pages = 2 并由内核 #PF 以 -12 终止）
        q_code.extend_from_slice(&[0x41, 0xC6, 0x06, 0x61]); // mov byte [r14], 0x61
        q_code.extend_from_slice(&[0x41, 0xC6, 0x86, 0x00, 0x10, 0x00, 0x00, 0x62]); // [r14+0x1000]
        q_code.extend_from_slice(&[0x41, 0xC6, 0x86, 0x00, 0x20, 0x00, 0x00, 0x63]); // [r14+0x2000]
        q_code.extend_from_slice(&[0x41, 0xC6, 0x86, 0x00, 0x30, 0x00, 0x00, 0x64]); // [r14+0x3000]
        q_code.extend_from_slice(&[0x31, 0xFF, 0xB8, 60, 0, 0, 0, 0x0F, 0x05, 0xEB, 0xFE]);
        let q_str_va = (0x0040_0000u32) + (q_code.len() as u32);
        q_code.extend_from_slice(b"/mnt/ext4/.m14_probe_quota.bin\0");
        q_code[q_patch..q_patch + 4].copy_from_slice(&q_str_va.to_le_bytes());

        let q_elf = build_synthetic_elf64(&q_code);
        let (_, q_rc) = user::run_elf_bytes_and_wait("m14-quota-probe", &q_elf)
            .expect("M14 run m14-quota-probe");
        assert_eq!(
            q_rc, -12,
            "M14 P0-2 tight-quota MAP_SHARED 4-page fault MUST terminate with -12 (ENOMEM), got {}",
            q_rc
        );
        sched::reap_exited();
        assert_eq!(page_cache::mmap_pinned_pages(), 0);
        assert_eq!(ext4.active_mmap_inodes_count(), 0);

        // 验证 FilePrivate 钉扎页 CoW 替换 1:1 配额无双扣/无双释
        {
            let q_meta = vfs::stat(q_path).expect("M14 stat quota probe");
            let (q_ino, q_dev_id, q_dev, q_sz) = ext4
                .open_mmap_info(".m14_probe_quota.bin", q_meta.ino)
                .expect("M14 open_mmap_info quota probe");
            let acct = alloc::sync::Arc::new(address_space::SandboxMemAccount::new_unlimited());
            acct.tighten_quota(1).expect("M14 P0-2 tighten quota to 1");
            let as_lock = IrqSpinLock::new(
                AddressSpace::new_user_with_account(alloc::sync::Arc::clone(&acct), false)
                    .expect("M14 P0-2 CoW AddressSpace"),
            );
            let va_p = as_lock
                .lock()
                .alloc_file_vma(
                    q_path,
                    alloc::sync::Arc::clone(&ext4),
                    q_dev_id,
                    alloc::sync::Arc::clone(&q_dev),
                    q_ino,
                    0,
                    4096,
                    q_sz,
                    VmaFlags::READ | VmaFlags::WRITE,
                    false,
                )
                .expect("M14 P0-2 alloc FilePrivate");
            address_space::handle_file_page_in(&as_lock, va_p, false)
                .expect("M14 P0-2 fault read FilePrivate");
            assert_eq!(acct.used_pages(), 1);
            assert_eq!(page_cache::mmap_pinned_pages(), 1);
            uaccess::copy_to_user(&as_lock, va_p, b"COW-1TO1")
                .expect("M14 P0-2 FilePrivate CoW with quota=1 must transfer existing charge");
            assert_eq!(acct.used_pages(), 1);
            assert_eq!(page_cache::mmap_pinned_pages(), 0);
            as_lock.lock().munmap_range(va_p, 4096).expect("M14 P0-2 munmap FilePrivate");
            assert_eq!(acct.used_pages(), 0);
            assert_eq!(acct.vm_pages(), 0);
        }
        vfs::unlink(q_path).expect("M14 cleanup quota probe");

        // 2.5c [P1-3]: 2 页文件同时独立验证 Case A (fork 前写 -> clone_cow 收割脏位) 与 Case B (fork 时干净页 -> fork 后存活父进程直写 -> 子进程 MS_SYNC)
        let ms_path = "/mnt/ext4/.m14_probe_msync.bin";
        let _ = vfs::unlink(ms_path);
        {
            let seed = alloc::vec![0x41u8; 8192];
            vfs::write_all(ms_path, &seed).expect("M14 seed 8KiB msync probe");
        }
        let ms_meta = vfs::stat(ms_path).expect("M14 stat msync probe");
        let (ms_ino, ms_dev_id, ms_dev, ms_sz) = ext4
            .open_mmap_info(".m14_probe_msync.bin", ms_meta.ino)
            .expect("M14 open_mmap_info msync probe");
        let ms_pblk0 = ext4
            .resolve_mmap_block(ms_ino, 0, false)
            .expect("M14 resolve msync probe block 0")
            .expect("M14 msync probe block 0 allocated");
        let ms_pblk1 = ext4
            .resolve_mmap_block(ms_ino, 1, false)
            .expect("M14 resolve msync probe block 1")
            .expect("M14 msync probe block 1 allocated");
        page_cache::writeback_blocks_and_flush(ms_dev_id, ms_dev.as_ref(), &[ms_pblk0, ms_pblk1])
            .expect("M14 flush initial msync probe seed");
        assert!(
            !page_cache::is_block_dirty(ms_dev_id, ms_pblk0)
                && !page_cache::is_block_dirty(ms_dev_id, ms_pblk1),
            "M14 P1-3 initial probe blocks must be clean in PageCache"
        );

        // Ring 3 真硬件 PTE DIRTY 回归：
        // - 页 0: 父进程在 fork() 前直写 "PREFORK1"（仅置父 PTE DIRTY）；
        // - 页 1: 父进程在 fork() 前只读调入（干净页，PageCache.dirty == false），fork() 后保持存活直写 "LIVEP13!"（仅置父 PTE DIRTY）；
        // - 父进程阻塞于 pipe2 保持存活，子进程对 8 KiB 调用 SYS_MSYNC(MS_SYNC) 后才放行父进程直接退出（父进程绝不调 msync）。
        let mut ms_code = alloc::vec::Vec::<u8>::new();
        ms_code.extend_from_slice(&[0x48, 0x81, 0xEC, 0x80, 0x00, 0x00, 0x00]); // sub rsp, 128
        // open(ms_path, O_RDWR=2, 0) -> r12
        ms_code.push(0xBF);
        let ms_patch = ms_code.len();
        ms_code.extend_from_slice(&[0, 0, 0, 0]);
        ms_code.extend_from_slice(&[0xBE, 2, 0, 0, 0, 0x31, 0xD2]);
        ms_code.extend_from_slice(&[0xB8, 2, 0, 0, 0, 0x0F, 0x05]);
        emit_fail_if_neg(&mut ms_code, 1);
        ms_code.extend_from_slice(&[0x49, 0x89, 0xC4]); // mov r12, rax
        // mmap_file(r12, 0, 8192, PROT_READ|PROT_WRITE=3, MAP_SHARED=1) -> r14
        ms_code.extend_from_slice(&[0x4C, 0x89, 0xE7, 0x31, 0xF6, 0xBA, 0x00, 0x20, 0x00, 0x00]);
        ms_code.extend_from_slice(&[0x41, 0xBA, 3, 0, 0, 0, 0x41, 0xB8, 1, 0, 0, 0]);
        ms_code.extend_from_slice(&[0xB8, 206, 0, 0, 0, 0x0F, 0x05]);
        emit_fail_if_le_zero(&mut ms_code, 2);
        ms_code.extend_from_slice(&[0x49, 0x89, 0xC6]); // mov r14, rax
        // 页 0：fork() 前直写 "PREFORK1" 到 [r14+0]
        ms_code.extend_from_slice(&[0x48, 0xB8]);
        ms_code.extend_from_slice(b"PREFORK1");
        ms_code.extend_from_slice(&[0x49, 0x89, 0x06]); // mov [r14], rax
        // 页 1：fork() 前仅只读调入 [r14+0x1000]（保持 DIRTY=0 且 PageCache.dirty=false）
        ms_code.extend_from_slice(&[0x41, 0x8A, 0x86, 0x00, 0x10, 0x00, 0x00]); // mov al, [r14+0x1000]
        // pipe1 at [rsp+0x00], pipe2 at [rsp+0x10]
        ms_code.extend_from_slice(&[0x48, 0x89, 0xE7, 0xB8, 22, 0, 0, 0, 0x0F, 0x05]);
        ms_code.extend_from_slice(&[0x48, 0x83, 0xF8, 0]);
        emit_fail_if_ne(&mut ms_code, 3);
        ms_code.extend_from_slice(&[0x48, 0x8D, 0x7C, 0x24, 0x10, 0xB8, 22, 0, 0, 0, 0x0F, 0x05]);
        ms_code.extend_from_slice(&[0x48, 0x83, 0xF8, 0]);
        emit_fail_if_ne(&mut ms_code, 4);
        // fork()
        ms_code.extend_from_slice(&[0xB8, 57, 0, 0, 0, 0x0F, 0x05]);
        emit_fail_if_neg(&mut ms_code, 5);
        ms_code.extend_from_slice(&[0x48, 0x85, 0xC0, 0x0F, 0x85]); // test rax, rax; jnz parent
        let parent_jnz_patch = ms_code.len();
        ms_code.extend_from_slice(&[0, 0, 0, 0]);

        // --- Child ---
        // read(r1=[rsp+0], [rsp+0x20], 1) == 1 (等待父进程完成 post-fork 页 1 写入并保持存活)
        ms_code.extend_from_slice(&[0x48, 0x8B, 0x3C, 0x24, 0x48, 0x8D, 0x74, 0x24, 0x20]);
        ms_code.extend_from_slice(&[0xBA, 1, 0, 0, 0, 0x31, 0xC0, 0x0F, 0x05]);
        ms_code.extend_from_slice(&[0x48, 0x83, 0xF8, 1]);
        emit_fail_if_ne(&mut ms_code, 10);
        // msync(r14, 8192, MS_SYNC=4) == 0 (此时父进程仍存活且未调 msync/munmap!)
        ms_code.extend_from_slice(&[0x4C, 0x89, 0xF7, 0xBE, 0x00, 0x20, 0x00, 0x00, 0xBA, 4, 0, 0, 0]);
        ms_code.extend_from_slice(&[0xB8, 26, 0, 0, 0, 0x0F, 0x05]);
        ms_code.extend_from_slice(&[0x48, 0x83, 0xF8, 0]);
        emit_fail_if_ne(&mut ms_code, 11);
        // write(w2=[rsp+0x18], [rsp+0x20], 1) == 1 (通知父进程 msync 已完成)
        ms_code.extend_from_slice(&[0xC6, 0x44, 0x24, 0x20, 0x5A]);
        ms_code.extend_from_slice(&[0x48, 0x8B, 0x7C, 0x24, 0x18, 0x48, 0x8D, 0x74, 0x24, 0x20]);
        ms_code.extend_from_slice(&[0xBA, 1, 0, 0, 0, 0xB8, 1, 0, 0, 0, 0x0F, 0x05]);
        ms_code.extend_from_slice(&[0x48, 0x83, 0xF8, 1]);
        emit_fail_if_ne(&mut ms_code, 12);
        ms_code.extend_from_slice(&[0x31, 0xFF, 0xB8, 60, 0, 0, 0, 0x0F, 0x05, 0xEB, 0xFE]);

        // --- Parent ---
        let parent_target = ms_code.len();
        let parent_rel = (parent_target as i32) - ((parent_jnz_patch + 4) as i32);
        ms_code[parent_jnz_patch..parent_jnz_patch + 4].copy_from_slice(&parent_rel.to_le_bytes());
        ms_code.extend_from_slice(&[0x49, 0x89, 0xC5]); // mov r13, rax (child_pid)
        // 页 1：fork() 后父进程保持存活直写 "LIVEP13!" 到 [r14+0x1000]（仅置父 PTE DIRTY 位，PageCache.dirty 仍为 false）
        ms_code.extend_from_slice(&[0x48, 0xB8]);
        ms_code.extend_from_slice(b"LIVEP13!");
        ms_code.extend_from_slice(&[0x49, 0x89, 0x86, 0x00, 0x10, 0x00, 0x00]); // mov [r14+0x1000], rax
        // write(w1=[rsp+0x08], [rsp+0x20], 1) == 1 (唤醒子进程调用 msync)
        ms_code.extend_from_slice(&[0xC6, 0x44, 0x24, 0x20, 0x47]);
        ms_code.extend_from_slice(&[0x48, 0x8B, 0x7C, 0x24, 0x08, 0x48, 0x8D, 0x74, 0x24, 0x20]);
        ms_code.extend_from_slice(&[0xBA, 1, 0, 0, 0, 0xB8, 1, 0, 0, 0, 0x0F, 0x05]);
        ms_code.extend_from_slice(&[0x48, 0x83, 0xF8, 1]);
        emit_fail_if_ne(&mut ms_code, 20);
        // read(r2=[rsp+0x10], [rsp+0x20], 1) == 1 (保持存活直到子进程 msync 返回!)
        ms_code.extend_from_slice(&[0x48, 0x8B, 0x7C, 0x24, 0x10, 0x48, 0x8D, 0x74, 0x24, 0x20]);
        ms_code.extend_from_slice(&[0xBA, 1, 0, 0, 0, 0x31, 0xC0, 0x0F, 0x05]);
        ms_code.extend_from_slice(&[0x48, 0x83, 0xF8, 1]);
        emit_fail_if_ne(&mut ms_code, 21);
        // waitpid(r13, [rsp+0x28]) == r13 && status == 0
        ms_code.extend_from_slice(&[0x4C, 0x89, 0xEF, 0x48, 0x8D, 0x74, 0x24, 0x28]);
        ms_code.extend_from_slice(&[0xB8, 61, 0, 0, 0, 0x0F, 0x05]);
        ms_code.extend_from_slice(&[0x4C, 0x39, 0xE8]);
        emit_fail_if_ne(&mut ms_code, 22);
        ms_code.extend_from_slice(&[0x8B, 0x44, 0x24, 0x28, 0x83, 0xF8, 0]);
        emit_fail_if_ne(&mut ms_code, 23);
        // 父进程不调 msync 直接退出
        ms_code.extend_from_slice(&[0x31, 0xFF, 0xB8, 60, 0, 0, 0, 0x0F, 0x05, 0xEB, 0xFE]);

        let ms_str_va = (0x0040_0000u32) + (ms_code.len() as u32);
        ms_code.extend_from_slice(b"/mnt/ext4/.m14_probe_msync.bin\0");
        ms_code[ms_patch..ms_patch + 4].copy_from_slice(&ms_str_va.to_le_bytes());

        let ms_elf = build_synthetic_elf64(&ms_code);
        let (_, ms_rc) = user::run_elf_bytes_and_wait("m14-msync-probe", &ms_elf)
            .expect("M14 run m14-msync-probe");
        assert_eq!(
            ms_rc, 0,
            "M14 P1-3 live-parent fork+pipe+msync probe failed at step {}",
            ms_rc
        );
        // 绕过 PageCache 直接读取底层块设备扇区：父进程从未调用 msync，唯一可能写盘的仅有父存活期间子进程的 MS_SYNC！
        let mut raw_blk0 = alloc::vec![0u8; 4096];
        let mut raw_blk1 = alloc::vec![0u8; 4096];
        ms_dev
            .read_sectors(ms_pblk0 * block::SECTORS_PER_4K, &mut raw_blk0)
            .expect("M14 P1-3 raw block 0 read_sectors");
        ms_dev
            .read_sectors(ms_pblk1 * block::SECTORS_PER_4K, &mut raw_blk1)
            .expect("M14 P1-3 raw block 1 read_sectors");
        assert_eq!(
            &raw_blk0[0..8],
            b"PREFORK1",
            "M14 P1-3 raw disk block 0 missing parent pre-fork stamp after child MS_SYNC"
        );
        assert_eq!(
            &raw_blk1[0..8],
            b"LIVEP13!",
            "M14 P1-3 raw disk block 1 missing live-parent post-fork stamp after child MS_SYNC"
        );

        // 同步验证父 AddressSpace 尚未退出/尚未 munmap 时的即时落盘：父进程存活期间，子进程 prepare_msync(MS_SYNC) 即刻刷新裸盘
        {
            let parent_as = IrqSpinLock::new(
                AddressSpace::new_user().expect("M14 P1-3 kernel parent AddressSpace"),
            );
            let va_ms = parent_as
                .lock()
                .alloc_file_vma(
                    ms_path,
                    alloc::sync::Arc::clone(&ext4),
                    ms_dev_id,
                    alloc::sync::Arc::clone(&ms_dev),
                    ms_ino,
                    0,
                    4096,
                    ms_sz,
                    VmaFlags::READ | VmaFlags::WRITE,
                    true,
                )
                .expect("M14 P1-3 kernel alloc_file_vma");
            uaccess::copy_to_user(&parent_as, va_ms + 16, b"STILL-ALIVE-SYNC")
                .expect("M14 P1-3 parent write before clone_cow");
            let mut child_as = parent_as
                .lock()
                .clone_cow()
                .expect("M14 P1-3 kernel clone_cow");
            let (d_id, d_dev, d_blks) = child_as
                .prepare_msync(va_ms, 4096, true)
                .expect("M14 P1-3 child prepare_msync")
                .expect("M14 P1-3 FileShared must return Some");
            page_cache::writeback_blocks_and_flush(d_id, d_dev.as_ref(), &d_blks)
                .expect("M14 P1-3 child writeback_blocks_and_flush");
            // 此时 parent_as 仍然存活且处于映射态！立即读取底层块设备扇区验证落盘
            ms_dev
                .read_sectors(ms_pblk0 * block::SECTORS_PER_4K, &mut raw_blk0)
                .expect("M14 P1-3 raw block read while parent alive");
            assert_eq!(
                &raw_blk0[16..32],
                b"STILL-ALIVE-SYNC",
                "M14 P1-3 raw disk block must reflect parent write BEFORE parent exits/munmaps"
            );
            drop(child_as);
            drop(parent_as);
        }
        assert_eq!(page_cache::mmap_pinned_pages(), 0);
        assert_eq!(ext4.active_mmap_inodes_count(), 0);
        vfs::unlink(ms_path).expect("M14 cleanup msync probe");

        let emit_cmp_rax_i32_or_exit =
            |buf: &mut alloc::vec::Vec<u8>, expected: i32, fail_code: u8| {
                buf.extend_from_slice(&[0x48, 0x3D]); // cmp rax, imm32 (sign-extended)
                buf.extend_from_slice(&expected.to_le_bytes());
                emit_fail_if_ne(buf, fail_code);
            };

        // 2.5d [P0-03]: PROT_EXEC mmap 活跃期间，SYS_WRITE 与一切可写 SYS_OPEN (O_WRONLY/O_RDWR/O_TRUNC) 均返回 EBUSY (-16)，munmap 后恢复可写
        {
            let p03_path = "/mnt/ext4/.m14_probe_p03.bin";
            let _ = vfs::unlink(p03_path);
            let seed = alloc::vec![0x90u8; 4096];
            vfs::write_all_with_mode(p03_path, &seed, 0o755).expect("M14 P0-03 seed 0o755");

            let mut c = alloc::vec::Vec::<u8>::new();
            c.extend_from_slice(&[0x48, 0x83, 0xEC, 0x40]); // sub rsp, 64
            // [rsp+0..4] = "P03!"
            c.extend_from_slice(&[0xC7, 0x04, 0x24, b'P', b'0', b'3', b'!']);

            // 1) open(p03_path, O_RDWR=2, 0) -> r12 (先在无 PROT_EXEC 映射时拿到可写 FD)
            c.push(0xBF);
            let patch_p1 = c.len();
            c.extend_from_slice(&[0, 0, 0, 0]);
            c.extend_from_slice(&[0xBE, 2, 0, 0, 0, 0x31, 0xD2, 0xB8, 2, 0, 0, 0, 0x0F, 0x05]);
            emit_fail_if_neg(&mut c, 1);
            c.extend_from_slice(&[0x49, 0x89, 0xC4]); // mov r12, rax

            // 2) open(p03_path, O_RDONLY|O_EXEC=0x10000, 0) -> r13
            c.push(0xBF);
            let patch_p2 = c.len();
            c.extend_from_slice(&[0, 0, 0, 0]);
            c.extend_from_slice(&[
                0xBE, 0x00, 0x00, 0x01, 0x00, 0x31, 0xD2, 0xB8, 2, 0, 0, 0, 0x0F, 0x05,
            ]);
            emit_fail_if_neg(&mut c, 2);
            c.extend_from_slice(&[0x49, 0x89, 0xC5]); // mov r13, rax

            // 3) mmap_file(r13, 0, 4096, PROT_READ|PROT_EXEC=5, MAP_PRIVATE=2) -> r14
            c.extend_from_slice(&[0x4C, 0x89, 0xEF, 0x31, 0xF6, 0xBA, 0x00, 0x10, 0x00, 0x00]);
            c.extend_from_slice(&[0x41, 0xBA, 5, 0, 0, 0, 0x41, 0xB8, 2, 0, 0, 0]);
            c.extend_from_slice(&[0xB8, 206, 0, 0, 0, 0x0F, 0x05]);
            emit_fail_if_le_zero(&mut c, 3);
            c.extend_from_slice(&[0x49, 0x89, 0xC6]); // mov r14, rax

            // 4) 已持有可写 FD 调用 SYS_WRITE(r12, rsp, 4) -> 必须返回 EBUSY (-16)
            c.extend_from_slice(&[0x4C, 0x89, 0xE7, 0x48, 0x89, 0xE6, 0xBA, 4, 0, 0, 0]);
            c.extend_from_slice(&[0xB8, 1, 0, 0, 0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, -16, 4);

            // 5) 新调用 SYS_OPEN(p03_path, O_WRONLY=1) / O_RDWR=2 / O_RDWR|O_TRUNC=0x202 -> 全部返回 EBUSY (-16)
            let mut patch_opens = [0usize; 4];
            for (idx, &oflags) in [1u32, 2u32, 0x202u32].iter().enumerate() {
                c.push(0xBF);
                patch_opens[idx] = c.len();
                c.extend_from_slice(&[0, 0, 0, 0]);
                c.push(0xBE);
                c.extend_from_slice(&oflags.to_le_bytes());
                c.extend_from_slice(&[0x31, 0xD2, 0xB8, 2, 0, 0, 0, 0x0F, 0x05]);
                emit_cmp_rax_i32_or_exit(&mut c, -16, 5 + (idx as u8));
            }

            // 6) munmap(r14, 4096) == 0 后，SYS_WRITE(r12, rsp, 4) == 4 且新可写 SYS_OPEN(O_WRONLY) 立即成功
            c.extend_from_slice(&[0x4C, 0x89, 0xF7, 0xBE, 0x00, 0x10, 0x00, 0x00]);
            c.extend_from_slice(&[0xB8, 11, 0, 0, 0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, 0, 9);

            c.extend_from_slice(&[0x4C, 0x89, 0xE7, 0x48, 0x89, 0xE6, 0xBA, 4, 0, 0, 0]);
            c.extend_from_slice(&[0xB8, 1, 0, 0, 0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, 4, 10);

            c.push(0xBF);
            patch_opens[3] = c.len();
            c.extend_from_slice(&[0, 0, 0, 0]);
            c.extend_from_slice(&[0xBE, 1, 0, 0, 0, 0x31, 0xD2, 0xB8, 2, 0, 0, 0, 0x0F, 0x05]);
            emit_fail_if_neg(&mut c, 11);
            c.extend_from_slice(&[0x48, 0x89, 0xC7, 0xB8, 3, 0, 0, 0, 0x0F, 0x05]); // close new fd
            c.extend_from_slice(&[0x4C, 0x89, 0xE7, 0xB8, 3, 0, 0, 0, 0x0F, 0x05]); // close r12
            c.extend_from_slice(&[0x4C, 0x89, 0xEF, 0xB8, 3, 0, 0, 0, 0x0F, 0x05]); // close r13
            c.extend_from_slice(&[0x31, 0xFF, 0xB8, 60, 0, 0, 0, 0x0F, 0x05, 0xEB, 0xFE]);

            let p03_va = 0x0040_0000u32 + (c.len() as u32);
            c.extend_from_slice(b"/mnt/ext4/.m14_probe_p03.bin\0");
            for off in [
                patch_p1,
                patch_p2,
                patch_opens[0],
                patch_opens[1],
                patch_opens[2],
                patch_opens[3],
            ] {
                c[off..off + 4].copy_from_slice(&p03_va.to_le_bytes());
            }

            let p03_elf = build_synthetic_elf64(&c);
            let (_, p03_rc) = user::run_elf_bytes_and_wait("m14-p03-exec-wx", &p03_elf)
                .expect("M14 P0-03 run m14-p03-exec-wx");
            assert_eq!(
                p03_rc, 0,
                "M14 P0-03 PROT_EXEC write/open EBUSY regression failed at step {}",
                p03_rc
            );
            let mut head = [0u8; 4];
            assert_eq!(vfs::read_at(p03_path, 0, &mut head).expect("P0-03 verify write"), 4);
            assert_eq!(&head, b"P03!");
            assert_eq!(page_cache::mmap_pinned_pages(), 0);
            assert_eq!(ext4.active_mmap_inodes_count(), 0);
            vfs::unlink(p03_path).expect("M14 P0-03 cleanup");
        }

        // 2.5e [P1-01 / P1-02]: 宿主 MAP_SHARED|PROT_WRITE 内存写触发活跃 /wt Checkout Change-Time Fence 遮蔽，
        //      且活跃 mmap 期间 WT_OP_APPLY 在 Phase 1 原子返回 EBUSY (-16) 绝不污染同批其他文件
        {
            use crate::fs::checkout;

            let wt_base = "/mnt/ext4/.m14_probe_wt";
            let cache_host = "/mnt/ext4/.m14_probe_wt/dep.o";
            let src_a_host = "/mnt/ext4/.m14_probe_wt/a.txt";
            let src_b_host = "/mnt/ext4/.m14_probe_wt/b.txt";
            let _ = vfs::unlink(cache_host);
            let _ = vfs::unlink(src_a_host);
            let _ = vfs::unlink(src_b_host);
            let _ = vfs::unlink(wt_base);
            vfs::mkdir(wt_base, 0o755).expect("M14 P1-01/02 mkdir wt_base");

            let mut seed_cache = alloc::vec![0u8; 4096];
            seed_cache[..8].copy_from_slice(b"CACHE-V1");
            vfs::write_all(cache_host, &seed_cache).expect("M14 P1-01 seed dep.o");

            let mut seed_a = alloc::vec![b'.'; 4096];
            seed_a[..10].copy_from_slice(b"SRC-A-ORIG");
            vfs::write_all(src_a_host, &seed_a).expect("M14 P1-02 seed a.txt");

            let mut seed_b = alloc::vec![b'.'; 4096];
            seed_b[..10].copy_from_slice(b"SRC-B-ORIG");
            vfs::write_all(src_b_host, &seed_b).expect("M14 P1-02 seed b.txt");

            let mut c = alloc::vec::Vec::<u8>::new();
            c.extend_from_slice(&[0x48, 0x81, 0xEC, 0x80, 0x00, 0x00, 0x00]); // sub rsp, 128

            // 1) r12 = SYS_WT_CREATE("m14p11", "/mnt/ext4/.m14_probe_wt", 0) (nr=210)
            c.push(0xBF);
            let patch_wt_name = c.len();
            c.extend_from_slice(&[0, 0, 0, 0]);
            c.push(0xBE);
            let patch_wt_base = c.len();
            c.extend_from_slice(&[0, 0, 0, 0]);
            c.extend_from_slice(&[0x31, 0xD2, 0xB8, 210, 0, 0, 0, 0x0F, 0x05]);
            emit_fail_if_le_zero(&mut c, 1);
            c.extend_from_slice(&[0x49, 0x89, 0xC4]); // mov r12, rax (wt_id)

            // 2) 宿主变更前：WT_OP_OPEN(wt_id, 1, "dep.o", O_RDONLY=0, 0) 成功透传读取
            c.extend_from_slice(&[0x4C, 0x89, 0xE7, 0xBE, 1, 0, 0, 0]);
            c.push(0xBA);
            let patch_rel_dep1 = c.len();
            c.extend_from_slice(&[0, 0, 0, 0]);
            c.extend_from_slice(&[0x45, 0x31, 0xD2, 0x45, 0x31, 0xC0]); // xor r10d,r10d; xor r8d,r8d
            c.extend_from_slice(&[0xB8, 211, 0, 0, 0, 0x0F, 0x05]); // SYS_WT_CTL
            emit_fail_if_neg(&mut c, 2);
            c.extend_from_slice(&[0x48, 0x89, 0xC7, 0xB8, 3, 0, 0, 0, 0x0F, 0x05]); // close

            // 3) 宿主打开 "/mnt/ext4/.m14_probe_wt/dep.o" O_RDWR=2 -> r13，MAP_SHARED|PROT_WRITE 映射并直接内存写入
            c.push(0xBF);
            let patch_host_dep = c.len();
            c.extend_from_slice(&[0, 0, 0, 0]);
            c.extend_from_slice(&[0xBE, 2, 0, 0, 0, 0x31, 0xD2, 0xB8, 2, 0, 0, 0, 0x0F, 0x05]);
            emit_fail_if_neg(&mut c, 3);
            c.extend_from_slice(&[0x49, 0x89, 0xC5]); // mov r13, rax
            c.extend_from_slice(&[0x4C, 0x89, 0xEF, 0x31, 0xF6, 0xBA, 0x00, 0x10, 0x00, 0x00]);
            c.extend_from_slice(&[0x41, 0xBA, 3, 0, 0, 0, 0x41, 0xB8, 1, 0, 0, 0]);
            c.extend_from_slice(&[0xB8, 206, 0, 0, 0, 0x0F, 0x05]);
            emit_fail_if_le_zero(&mut c, 4);
            c.extend_from_slice(&[0x49, 0x89, 0xC6]); // mov r14, rax
            c.extend_from_slice(&[0x48, 0xB8]);
            c.extend_from_slice(b"CACHE-V2");
            c.extend_from_slice(&[0x49, 0x89, 0x06]); // mov [r14], rax

            // 4) 即使尚未 munmap/msync，活跃 Checkout 访问 "dep.o" 必须立即被 Change-Time Fence 遮蔽返回 ENOENT (-2)
            c.extend_from_slice(&[0x4C, 0x89, 0xE7, 0xBE, 1, 0, 0, 0]);
            c.push(0xBA);
            let patch_rel_dep2 = c.len();
            c.extend_from_slice(&[0, 0, 0, 0]);
            c.extend_from_slice(&[0x45, 0x31, 0xD2, 0x45, 0x31, 0xC0]);
            c.extend_from_slice(&[0xB8, 211, 0, 0, 0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, -2, 5);

            // munmap(r14, 4096) == 0, close(r13)
            c.extend_from_slice(&[0x4C, 0x89, 0xF7, 0xBE, 0x00, 0x10, 0x00, 0x00]);
            c.extend_from_slice(&[0xB8, 11, 0, 0, 0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, 0, 6);
            c.extend_from_slice(&[0x4C, 0x89, 0xEF, 0xB8, 3, 0, 0, 0, 0x0F, 0x05]);

            // 5) 在 Checkout 内修改 "a.txt" 与 "b.txt"
            c.extend_from_slice(&[0x4C, 0x89, 0xE7, 0xBE, 1, 0, 0, 0]);
            c.push(0xBA);
            let patch_rel_a = c.len();
            c.extend_from_slice(&[0, 0, 0, 0]);
            c.extend_from_slice(&[0x41, 0xBA, 1, 0, 0, 0, 0x45, 0x31, 0xC0]); // O_WRONLY=1
            c.extend_from_slice(&[0xB8, 211, 0, 0, 0, 0x0F, 0x05]);
            emit_fail_if_neg(&mut c, 7);
            c.extend_from_slice(&[0x49, 0x89, 0xC5]); // mov r13, fd_a
            c.extend_from_slice(&[0x4C, 0x89, 0xEF]); // rdi = fd_a
            c.push(0xBE);
            let patch_new_a = c.len();
            c.extend_from_slice(&[0, 0, 0, 0]);
            c.extend_from_slice(&[0xBA, 10, 0, 0, 0, 0xB8, 1, 0, 0, 0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, 10, 8);
            c.extend_from_slice(&[0x4C, 0x89, 0xEF, 0xB8, 3, 0, 0, 0, 0x0F, 0x05]);

            c.extend_from_slice(&[0x4C, 0x89, 0xE7, 0xBE, 1, 0, 0, 0]);
            c.push(0xBA);
            let patch_rel_b = c.len();
            c.extend_from_slice(&[0, 0, 0, 0]);
            c.extend_from_slice(&[0x41, 0xBA, 1, 0, 0, 0, 0x45, 0x31, 0xC0]); // O_WRONLY=1
            c.extend_from_slice(&[0xB8, 211, 0, 0, 0, 0x0F, 0x05]);
            emit_fail_if_neg(&mut c, 9);
            c.extend_from_slice(&[0x49, 0x89, 0xC5]); // mov r13, fd_b
            c.extend_from_slice(&[0x4C, 0x89, 0xEF]);
            c.push(0xBE);
            let patch_new_b = c.len();
            c.extend_from_slice(&[0, 0, 0, 0]);
            c.extend_from_slice(&[0xBA, 10, 0, 0, 0, 0xB8, 1, 0, 0, 0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, 10, 10);
            c.extend_from_slice(&[0x4C, 0x89, 0xEF, 0xB8, 3, 0, 0, 0, 0x0F, 0x05]);

            // 6) 在宿主侧仅对 "b.txt" 建立只读 mmap 钉扎（"a.txt" 未映射且字典序排在 "b.txt" 之前）
            c.push(0xBF);
            let patch_host_b = c.len();
            c.extend_from_slice(&[0, 0, 0, 0]);
            c.extend_from_slice(&[0x31, 0xF6, 0x31, 0xD2, 0xB8, 2, 0, 0, 0, 0x0F, 0x05]); // O_RDONLY
            emit_fail_if_neg(&mut c, 11);
            c.extend_from_slice(&[0x49, 0x89, 0xC5]); // mov r13, host_b_fd
            c.extend_from_slice(&[0x4C, 0x89, 0xEF, 0x31, 0xF6, 0xBA, 0x00, 0x10, 0x00, 0x00]);
            c.extend_from_slice(&[0x41, 0xBA, 1, 0, 0, 0, 0x41, 0xB8, 2, 0, 0, 0]); // PROT_READ, MAP_PRIVATE
            c.extend_from_slice(&[0xB8, 206, 0, 0, 0, 0x0F, 0x05]);
            emit_fail_if_le_zero(&mut c, 12);
            c.extend_from_slice(&[0x49, 0x89, 0xC6]); // mov r14, va_b

            // 7) 调用 WT_OP_APPLY=5：必须在 Phase 1 原子拦截返回 EBUSY (-16)
            c.extend_from_slice(&[0x4C, 0x89, 0xE7, 0xBE, 5, 0, 0, 0, 0x31, 0xD2]);
            c.extend_from_slice(&[0x45, 0x31, 0xD2, 0x45, 0x31, 0xC0]);
            c.extend_from_slice(&[0xB8, 211, 0, 0, 0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, -16, 13);

            // 8) 立刻校验宿主 "/mnt/ext4/.m14_probe_wt/a.txt" 未被半途污染（前 10 字节仍为 "SRC-A-ORIG"）
            c.push(0xBF);
            let patch_host_a = c.len();
            c.extend_from_slice(&[0, 0, 0, 0]);
            c.extend_from_slice(&[0x31, 0xF6, 0x31, 0xD2, 0xB8, 2, 0, 0, 0, 0x0F, 0x05]);
            emit_fail_if_neg(&mut c, 14);
            c.extend_from_slice(&[0x49, 0x89, 0xC7]); // mov r15, host_a_fd
            c.extend_from_slice(&[0x4C, 0x89, 0xFF, 0x48, 0x89, 0xE6, 0xBA, 10, 0, 0, 0]);
            c.extend_from_slice(&[0x31, 0xC0, 0x0F, 0x05]); // SYS_READ
            emit_cmp_rax_i32_or_exit(&mut c, 10, 15);
            c.extend_from_slice(&[0x4C, 0x89, 0xFF, 0xB8, 3, 0, 0, 0, 0x0F, 0x05]); // close r15
            // 比较 [rsp+6..10] == "ORIG" (而非 "NEW!")
            c.extend_from_slice(&[0x81, 0x7C, 0x24, 0x06, b'O', b'R', b'I', b'G']);
            emit_fail_if_ne(&mut c, 16);

            // 9) 解除 b.txt 的 mmap 钉扎后再次 WT_OP_APPLY -> 原子提交 2 个文件返回 2，随后同步销毁 Checkout
            c.extend_from_slice(&[0x4C, 0x89, 0xF7, 0xBE, 0x00, 0x10, 0x00, 0x00]);
            c.extend_from_slice(&[0xB8, 11, 0, 0, 0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, 0, 17);
            c.extend_from_slice(&[0x4C, 0x89, 0xEF, 0xB8, 3, 0, 0, 0, 0x0F, 0x05]); // close r13

            c.extend_from_slice(&[0x4C, 0x89, 0xE7, 0xBE, 5, 0, 0, 0, 0x31, 0xD2]);
            c.extend_from_slice(&[0x45, 0x31, 0xD2, 0x45, 0x31, 0xC0]);
            c.extend_from_slice(&[0xB8, 211, 0, 0, 0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, 2, 18);

            // WT_OP_DISCARD=6, arg1=2 (sync_free=true)
            c.extend_from_slice(&[0x4C, 0x89, 0xE7, 0xBE, 6, 0, 0, 0, 0xBA, 2, 0, 0, 0]);
            c.extend_from_slice(&[0x45, 0x31, 0xD2, 0x45, 0x31, 0xC0]);
            c.extend_from_slice(&[0xB8, 211, 0, 0, 0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, 0, 19);

            c.extend_from_slice(&[0x31, 0xFF, 0xB8, 60, 0, 0, 0, 0x0F, 0x05, 0xEB, 0xFE]);

            let push_str = |buf: &mut alloc::vec::Vec<u8>, s: &[u8]| -> u32 {
                let va = 0x0040_0000u32 + (buf.len() as u32);
                buf.extend_from_slice(s);
                va
            };
            let va_wt_name = push_str(&mut c, b"m14p11\0");
            let va_wt_base = push_str(&mut c, b"/mnt/ext4/.m14_probe_wt\0");
            let va_rel_dep = push_str(&mut c, b"dep.o\0");
            let va_host_dep = push_str(&mut c, b"/mnt/ext4/.m14_probe_wt/dep.o\0");
            let va_rel_a = push_str(&mut c, b"a.txt\0");
            let va_rel_b = push_str(&mut c, b"b.txt\0");
            let va_new_a = push_str(&mut c, b"SRC-A-NEW!");
            let va_new_b = push_str(&mut c, b"SRC-B-NEW!");
            let va_host_a = push_str(&mut c, b"/mnt/ext4/.m14_probe_wt/a.txt\0");
            let va_host_b = push_str(&mut c, b"/mnt/ext4/.m14_probe_wt/b.txt\0");

            c[patch_wt_name..patch_wt_name + 4].copy_from_slice(&va_wt_name.to_le_bytes());
            c[patch_wt_base..patch_wt_base + 4].copy_from_slice(&va_wt_base.to_le_bytes());
            c[patch_rel_dep1..patch_rel_dep1 + 4].copy_from_slice(&va_rel_dep.to_le_bytes());
            c[patch_rel_dep2..patch_rel_dep2 + 4].copy_from_slice(&va_rel_dep.to_le_bytes());
            c[patch_host_dep..patch_host_dep + 4].copy_from_slice(&va_host_dep.to_le_bytes());
            c[patch_rel_a..patch_rel_a + 4].copy_from_slice(&va_rel_a.to_le_bytes());
            c[patch_rel_b..patch_rel_b + 4].copy_from_slice(&va_rel_b.to_le_bytes());
            c[patch_new_a..patch_new_a + 4].copy_from_slice(&va_new_a.to_le_bytes());
            c[patch_new_b..patch_new_b + 4].copy_from_slice(&va_new_b.to_le_bytes());
            c[patch_host_a..patch_host_a + 4].copy_from_slice(&va_host_a.to_le_bytes());
            c[patch_host_b..patch_host_b + 4].copy_from_slice(&va_host_b.to_le_bytes());

            let wt_elf = build_synthetic_elf64(&c);
            let (_, wt_rc) = user::run_elf_bytes_and_wait("m14-p11-p12-wt", &wt_elf)
                .expect("M14 P1-01/02 run m14-p11-p12-wt");
            assert_eq!(
                wt_rc, 0,
                "M14 P1-01/02 MAP_SHARED fence & WT_OP_APPLY Phase 1 EBUSY regression failed at step {}",
                wt_rc
            );
            let mut verify_a = [0u8; 10];
            let mut verify_b = [0u8; 10];
            assert_eq!(vfs::read_at(src_a_host, 0, &mut verify_a).expect("read applied a.txt"), 10);
            assert_eq!(vfs::read_at(src_b_host, 0, &mut verify_b).expect("read applied b.txt"), 10);
            assert_eq!(&verify_a, b"SRC-A-NEW!");
            assert_eq!(&verify_b, b"SRC-B-NEW!");

            vfs::unlink(cache_host).expect("cleanup dep.o");
            vfs::unlink(src_a_host).expect("cleanup a.txt");
            vfs::unlink(src_b_host).expect("cleanup b.txt");
            vfs::unlink(wt_base).expect("cleanup wt_base");
            checkout::clear_host_change_log_prefix(wt_base);
        }

        // 2.5f [P1-03]: 有限配额沙箱调用 SYS_FEXECVE 加载超出剩余配额的 ELF 被精准拦截返回 ENOMEM (-12) 且零物理页/账本泄漏
        {
            let big_elf_path = "/mnt/ext4/.m14_probe_big.elf";
            let _ = vfs::unlink(big_elf_path);

            // 构造双 PT_LOAD 合法 ELF64：1 页 R|X .text + 16 页 R|W .bss + 4 页栈 = 21 页需求，磁盘体积仅 ~4.1 KiB
            let stub_code: &[u8] = &[0x31, 0xFF, 0xB8, 60, 0, 0, 0, 0x0F, 0x05, 0xEB, 0xFE];
            let mut big_img = alloc::vec![0u8; 0x1000 + stub_code.len()];
            big_img[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
            big_img[4] = 2;
            big_img[5] = 1;
            big_img[6] = 1;
            big_img[16..18].copy_from_slice(&2u16.to_le_bytes());
            big_img[18..20].copy_from_slice(&62u16.to_le_bytes());
            big_img[20..24].copy_from_slice(&1u32.to_le_bytes());
            big_img[24..32].copy_from_slice(&0x0040_0000u64.to_le_bytes());
            big_img[32..40].copy_from_slice(&64u64.to_le_bytes());
            big_img[52..54].copy_from_slice(&64u16.to_le_bytes());
            big_img[54..56].copy_from_slice(&56u16.to_le_bytes());
            big_img[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum = 2
            // PHDR 0: PF_R|PF_X @ 0x0040_0000 (1 page)
            big_img[64..68].copy_from_slice(&1u32.to_le_bytes());
            big_img[68..72].copy_from_slice(&5u32.to_le_bytes());
            big_img[72..80].copy_from_slice(&0x1000u64.to_le_bytes());
            big_img[80..88].copy_from_slice(&0x0040_0000u64.to_le_bytes());
            big_img[88..96].copy_from_slice(&0x0040_0000u64.to_le_bytes());
            big_img[96..104].copy_from_slice(&(stub_code.len() as u64).to_le_bytes());
            big_img[104..112].copy_from_slice(&(stub_code.len() as u64).to_le_bytes());
            big_img[112..120].copy_from_slice(&0x1000u64.to_le_bytes());
            // PHDR 1: PF_R|PF_W .bss @ 0x0041_0000 (16 pages = 65536 bytes, p_filesz = 0)
            big_img[120..124].copy_from_slice(&1u32.to_le_bytes());
            big_img[124..128].copy_from_slice(&6u32.to_le_bytes());
            big_img[128..136].copy_from_slice(&0x1000u64.to_le_bytes());
            big_img[136..144].copy_from_slice(&0x0041_0000u64.to_le_bytes());
            big_img[144..152].copy_from_slice(&0x0041_0000u64.to_le_bytes());
            big_img[152..160].copy_from_slice(&0u64.to_le_bytes());
            big_img[160..168].copy_from_slice(&(16u64 * 4096).to_le_bytes());
            big_img[168..176].copy_from_slice(&0x1000u64.to_le_bytes());
            big_img[0x1000..0x1000 + stub_code.len()].copy_from_slice(stub_code);
            vfs::write_all_with_mode(big_elf_path, &big_img, 0o755)
                .expect("M14 P1-03 write big_elf");

            let audit_before_p13 = cap::audit_stats();
            let mut c = alloc::vec::Vec::<u8>::new();
            c.extend_from_slice(&[0x48, 0x83, 0xEC, 0x60]); // sub rsp, 96
            // [rsp+0] = 0 (NULL ptr for empty argv/envp)
            c.extend_from_slice(&[0x48, 0xC7, 0x04, 0x24, 0, 0, 0, 0]);
            // 1) open(big_elf_path, O_RDONLY|O_EXEC=0x10000, 0) -> r12
            c.push(0xBF);
            let patch_big_path = c.len();
            c.extend_from_slice(&[0, 0, 0, 0]);
            c.extend_from_slice(&[
                0xBE, 0x00, 0x00, 0x01, 0x00, 0x31, 0xD2, 0xB8, 2, 0, 0, 0, 0x0F, 0x05,
            ]);
            emit_fail_if_neg(&mut c, 1);
            c.extend_from_slice(&[0x49, 0x89, 0xC4]); // mov r12, rax
            // 2) SYS_SANDBOX_CTL(SANDBOX_OP_SET_MEM_QUOTA=3, 8, 0) == 8
            c.extend_from_slice(&[0xBF, 3, 0, 0, 0, 0xBE, 8, 0, 0, 0, 0x31, 0xD2]);
            c.extend_from_slice(&[0xB8, 204, 0, 0, 0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, 8, 2);
            // 3) SYS_CAP_ENTER() == 0 (nr=203)
            c.extend_from_slice(&[0xB8, 203, 0, 0, 0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, 0, 3);
            // 4) SYS_FEXECVE(r12, rsp, rsp) (nr=205) -> 必须返回 ENOMEM (-12) 且原沙箱完好存活
            c.extend_from_slice(&[0x4C, 0x89, 0xE7, 0x48, 0x89, 0xE6, 0x48, 0x89, 0xE2]);
            c.extend_from_slice(&[0xB8, 205, 0, 0, 0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, -12, 4);
            // 5) SYS_SANDBOX_CTL(SANDBOX_OP_GET_MEM_STAT=4, rsp+16, 0) == 0 -> used_pages([rsp+20]) == 0 && vm_pages([rsp+24]) == 0
            c.extend_from_slice(&[0xBF, 4, 0, 0, 0, 0x48, 0x8D, 0x74, 0x24, 0x10, 0x31, 0xD2]);
            c.extend_from_slice(&[0xB8, 204, 0, 0, 0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, 0, 5);
            c.extend_from_slice(&[0x83, 0x7C, 0x24, 0x14, 0]); // cmp dword [rsp+20], 0 (used_pages)
            emit_fail_if_ne(&mut c, 6);
            c.extend_from_slice(&[0x83, 0x7C, 0x24, 0x18, 0]); // cmp dword [rsp+24], 0 (vm_pages)
            emit_fail_if_ne(&mut c, 7);
            // close(r12), exit(0)
            c.extend_from_slice(&[0x4C, 0x89, 0xE7, 0xB8, 3, 0, 0, 0, 0x0F, 0x05]);
            c.extend_from_slice(&[0x31, 0xFF, 0xB8, 60, 0, 0, 0, 0x0F, 0x05, 0xEB, 0xFE]);

            let big_va = 0x0040_0000u32 + (c.len() as u32);
            c.extend_from_slice(b"/mnt/ext4/.m14_probe_big.elf\0");
            c[patch_big_path..patch_big_path + 4].copy_from_slice(&big_va.to_le_bytes());

            let p13_elf = build_synthetic_elf64(&c);
            let (_, p13_rc) = user::run_elf_bytes_and_wait("m14-p13-fexecve", &p13_elf)
                .expect("M14 P1-03 run m14-p13-fexecve");
            assert_eq!(
                p13_rc, 0,
                "M14 P1-03 finite-quota SYS_FEXECVE regression failed at step {}",
                p13_rc
            );
            let audit_after_p13 = cap::audit_stats();
            assert!(
                audit_after_p13.total_events > audit_before_p13.total_events,
                "M14 P1-03 SYS_FEXECVE quota denial must record MemQuotaDenied audit event"
            );
            vfs::unlink(big_elf_path).expect("M14 P1-03 cleanup big_elf");
        }

        // 2.5g [P2-02]: 多打开句柄交错分块读取同一 /proc/* 文件且中途提前关闭其中一个句柄时无串流撕裂且内核堆零滞留
        {
            sched::reap_exited();
            buddy::drain_deferred_refcount_releases();
            let slub_p22_before = slub::snapshot();

            // 1) Ring 3 多 FD 交错分块读取 /proc/slabinfo + 中途提前 close(fd2)/close(fd3)，校验 fd1 首尾完整无撕裂
            let mut c = alloc::vec::Vec::<u8>::new();
            c.extend_from_slice(&[0x48, 0x81, 0xEC, 0x80, 0x00, 0x00, 0x00]); // sub rsp, 128
            // fd1 = open("/proc/slabinfo", O_RDONLY=0) -> r12
            c.push(0xBF);
            let patch_proc1 = c.len();
            c.extend_from_slice(&[0, 0, 0, 0]);
            c.extend_from_slice(&[0x31, 0xF6, 0x31, 0xD2, 0xB8, 2, 0, 0, 0, 0x0F, 0x05]);
            emit_fail_if_neg(&mut c, 1);
            c.extend_from_slice(&[0x49, 0x89, 0xC4]); // r12 = fd1
            // fd2 = open("/proc/slabinfo", O_RDONLY=0) -> r13
            c.push(0xBF);
            let patch_proc2 = c.len();
            c.extend_from_slice(&[0, 0, 0, 0]);
            c.extend_from_slice(&[0x31, 0xF6, 0x31, 0xD2, 0xB8, 2, 0, 0, 0, 0x0F, 0x05]);
            emit_fail_if_neg(&mut c, 2);
            c.extend_from_slice(&[0x49, 0x89, 0xC5]); // r13 = fd2
            // fd3 = open("/proc/schedstat", O_RDONLY=0) -> r14
            c.push(0xBF);
            let patch_proc3 = c.len();
            c.extend_from_slice(&[0, 0, 0, 0]);
            c.extend_from_slice(&[0x31, 0xF6, 0x31, 0xD2, 0xB8, 2, 0, 0, 0, 0x0F, 0x05]);
            emit_fail_if_neg(&mut c, 3);
            c.extend_from_slice(&[0x49, 0x89, 0xC6]); // r14 = fd3

            // read(fd1, rsp, 23) == 23
            c.extend_from_slice(&[0x4C, 0x89, 0xE7, 0x48, 0x89, 0xE6, 0xBA, 23, 0, 0, 0]);
            c.extend_from_slice(&[0x31, 0xC0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, 23, 4);
            // read(fd2, rsp+32, 19) == 19, read(fd3, rsp+64, 31) == 31
            c.extend_from_slice(&[0x4C, 0x89, 0xEF, 0x48, 0x8D, 0x74, 0x24, 0x20, 0xBA, 19, 0, 0, 0]);
            c.extend_from_slice(&[0x31, 0xC0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, 19, 5);
            c.extend_from_slice(&[0x4C, 0x89, 0xF7, 0x48, 0x8D, 0x74, 0x24, 0x40, 0xBA, 31, 0, 0, 0]);
            c.extend_from_slice(&[0x31, 0xC0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, 31, 6);
            // 中途提前关闭 fd2 与 fd3（未读到 EOF）！
            c.extend_from_slice(&[0x4C, 0x89, 0xEF, 0xB8, 3, 0, 0, 0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, 0, 7);
            c.extend_from_slice(&[0x4C, 0x89, 0xF7, 0xB8, 3, 0, 0, 0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, 0, 8);
            // 继续读取 fd1 第 2 块 (read(fd1, rsp+23, 9) == 9)，拼出前 32 字节必须精确等于 "slabinfo - version: 2.1 (VexelOS"
            c.extend_from_slice(&[0x4C, 0x89, 0xE7, 0x48, 0x8D, 0x74, 0x24, 23, 0xBA, 9, 0, 0, 0]);
            c.extend_from_slice(&[0x31, 0xC0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, 9, 9);
            c.extend_from_slice(&[0x81, 0x7C, 0x24, 24, b'(', b'V', b'e', b'x']);
            emit_fail_if_ne(&mut c, 10);
            // 中途也直接提前关闭 fd1 并退出，验证零堆滞留！
            c.extend_from_slice(&[0x4C, 0x89, 0xE7, 0xB8, 3, 0, 0, 0, 0x0F, 0x05]);
            c.extend_from_slice(&[0x31, 0xFF, 0xB8, 60, 0, 0, 0, 0x0F, 0x05, 0xEB, 0xFE]);

            let va_slab = 0x0040_0000u32 + (c.len() as u32);
            c.extend_from_slice(b"/proc/slabinfo\0");
            let va_sched = 0x0040_0000u32 + (c.len() as u32);
            c.extend_from_slice(b"/proc/schedstat\0");
            c[patch_proc1..patch_proc1 + 4].copy_from_slice(&va_slab.to_le_bytes());
            c[patch_proc2..patch_proc2 + 4].copy_from_slice(&va_slab.to_le_bytes());
            c[patch_proc3..patch_proc3 + 4].copy_from_slice(&va_sched.to_le_bytes());

            let p22_elf = build_synthetic_elf64(&c);
            let (_, p22_rc) = user::run_elf_bytes_and_wait("m14-p22-procfs", &p22_elf)
                .expect("M14 P2-02 run m14-p22-procfs");
            drop(p22_elf);
            drop(c);
            assert_eq!(
                p22_rc, 0,
                "M14 P2-02 Ring 3 multi-FD /proc interleaved read failed at step {}",
                p22_rc
            );

            // 2) 内核侧双 OpenFileInner 交错逐 17 字节分块读完整 /proc/schedstat + 中途提前 drop 句柄 B，验证全流零撕裂
            {
                let r = vfs::resolve_from("/", "/proc/schedstat").expect("resolve /proc/schedstat");
                let m = r.fs.lookup(&r.rel_path).expect("lookup /proc/schedstat");
                let mut h_a = cap::OpenFileInner {
                    fs: alloc::sync::Arc::clone(&r.fs),
                    mountpoint: r.mountpoint.clone(),
                    rel_path: r.rel_path.clone(),
                    ino: m.ino,
                    file_type: m.file_type,
                    offset: 0,
                    open_flags: 0,
                    proc_snapshot: None,
                };
                let mut h_b = cap::OpenFileInner {
                    fs: r.fs,
                    mountpoint: r.mountpoint,
                    rel_path: r.rel_path,
                    ino: m.ino,
                    file_type: m.file_type,
                    offset: 0,
                    open_flags: 0,
                    proc_snapshot: None,
                };
                let mut stream_a = alloc::vec::Vec::<u8>::new();
                let mut tmp_a = [0u8; 17];
                let mut tmp_b = [0u8; 13];

                let na0 = h_a
                    .fs
                    .read_bound_with_snapshot(
                        &h_a.rel_path,
                        h_a.ino,
                        h_a.offset,
                        &mut tmp_a,
                        &mut h_a.proc_snapshot,
                    )
                    .expect("P2-02 h_a chunk 0");
                h_a.offset += na0 as u64;
                stream_a.extend_from_slice(&tmp_a[..na0]);
                let expected_full = alloc::string::String::from(
                    h_a.proc_snapshot
                        .as_deref()
                        .expect("P2-02 h_a must retain its own snapshot"),
                );

                // 主动让出 CPU 推进调度器统计，随后用 h_b 从 offset=0 生成新快照并中途提前 drop(h_b)
                sched::yield_now();
                let nb0 = h_b
                    .fs
                    .read_bound_with_snapshot(
                        &h_b.rel_path,
                        h_b.ino,
                        h_b.offset,
                        &mut tmp_b,
                        &mut h_b.proc_snapshot,
                    )
                    .expect("P2-02 h_b chunk 0");
                assert_eq!(nb0, tmp_b.len());
                assert!(h_b.proc_snapshot.is_some());
                drop(h_b); // 中途提前关闭句柄 B！

                // h_a 继续逐 17 字节分块读至 EOF：必须与 h_a 首次捕获快照逐字节 100% 一致，绝不受 h_b 覆盖或窃取！
                loop {
                    let n = h_a
                        .fs
                        .read_bound_with_snapshot(
                            &h_a.rel_path,
                            h_a.ino,
                            h_a.offset,
                            &mut tmp_a,
                            &mut h_a.proc_snapshot,
                        )
                        .expect("P2-02 h_a continuation");
                    if n == 0 {
                        break;
                    }
                    h_a.offset += n as u64;
                    stream_a.extend_from_slice(&tmp_a[..n]);
                }
                assert!(
                    h_a.proc_snapshot.is_none(),
                    "P2-02 h_a snapshot must auto-clear on EOF"
                );
                assert_eq!(
                    stream_a.as_slice(),
                    expected_full.as_bytes(),
                    "P2-02 interleaved /proc/schedstat stream tore across concurrent handles!"
                );
            }

            sched::reap_exited();
            buddy::drain_deferred_refcount_releases();
            let slub_p22_after = slub::snapshot();
            assert_eq!(
                slub_p22_after.total_active_objects, slub_p22_before.total_active_objects,
                "M14 P2-02 early-closed /proc FDs retained SLUB objects ({} -> {})",
                slub_p22_before.total_active_objects, slub_p22_after.total_active_objects
            );
            assert_eq!(
                slub_p22_after.large_active_pages, slub_p22_before.large_active_pages,
                "M14 P2-02 early-closed /proc FDs retained large Buddy pages ({} -> {})",
                slub_p22_before.large_active_pages, slub_p22_after.large_active_pages
            );
        }
    }

    // 3. 运行确定性块层掉电 & 4K 跨扇区撕裂写故障注入基准（严格零页缓存/零 Buddy/零 SLUB 泄漏）
    let pc_before_crash = page_cache::stats().cached_pages;
    let rd_before_crash = block::ramdisk_overlay_frames();
    let report = ext4
        .run_crash_consistency_bench()
        .expect("M14 ext4 run_crash_consistency_bench failed");
    let pc_after_crash = page_cache::stats().cached_pages;
    let rd_after_crash = block::ramdisk_overlay_frames();
    assert_eq!(report.corruptions, 0, "M14 bench-crash detected corruptions!");
    assert!(
        report.crash_points >= 20,
        "M14 bench-crash crash_points={} < 20",
        report.crash_points
    );
    assert!(
        report.whole_block_cuts >= 10,
        "M14 bench-crash whole_block_cuts={} < 10",
        report.whole_block_cuts
    );
    assert!(
        report.torn_4k_sector_cuts >= 8,
        "M14 bench-crash torn_4k_sector_cuts={} < 8",
        report.torn_4k_sector_cuts
    );
    assert!(
        report.state_s0 >= 1 && report.state_s1 >= 1 && report.state_s2 >= 1,
        "M14 bench-crash missing S0/S1/S2 coverage ({}/{}/{})",
        report.state_s0,
        report.state_s1,
        report.state_s2
    );
    assert!(
        report.jbd2_replays >= 1,
        "M14 bench-crash expected jbd2_replays >= 1"
    );
    assert!(
        report.torn_rollbacks >= 1,
        "M14 bench-crash expected torn_rollbacks >= 1"
    );
    assert_eq!(
        pc_after_crash, pc_before_crash,
        "M14 bench-crash leaked PageCache entries ({} -> {})",
        pc_before_crash, pc_after_crash
    );
    assert_eq!(
        rd_after_crash, rd_before_crash,
        "M14 bench-crash leaked RamDisk overlay frames ({} -> {})",
        rd_before_crash, rd_after_crash
    );

    // 4. 全项严格零泄漏审计
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    let b_after = buddy::stats();
    let s_after = slub::snapshot();
    let pc_after = page_cache::stats().cached_pages;
    let rd_after = block::ramdisk_overlay_frames();
    let cap_after = cap::active_node_count();
    let exit_after = user::debug_exit_table_counts();

    let buddy_leaked = ((b_before.free_frames as isize) - (b_after.free_frames as isize))
        - ((b_after.slab_frames as isize) - (b_before.slab_frames as isize))
        - ((pc_after as isize) - (pc_before as isize))
        - ((rd_after as isize) - (rd_before as isize));
    let slub_leaked =
        (s_after.total_active_objects as isize) - (s_before.total_active_objects as isize);
    let slub_large_leaked =
        (s_after.large_active_pages as isize) - (s_before.large_active_pages as isize);

    assert_eq!(
        buddy_leaked, 0,
        "M14 selftest leaked Buddy frames ({})",
        buddy_leaked
    );
    assert_eq!(
        slub_leaked, 0,
        "M14 selftest leaked SLUB objects ({})",
        slub_leaked
    );
    assert_eq!(
        slub_large_leaked, 0,
        "M14 selftest leaked SLUB large pages ({})",
        slub_large_leaked
    );
    assert_eq!(
        cap_after, cap_before,
        "M14 selftest leaked CapTree nodes ({} -> {})",
        cap_before, cap_after
    );
    assert_eq!(
        exit_after, exit_before,
        "M14 selftest leaked EXIT_TABLE slots ({:?} -> {:?})",
        exit_before, exit_after
    );
    assert_eq!(page_cache::mmap_pinned_pages(), 0);
    assert_eq!(ext4.active_mmap_inodes_count(), 0);

    kprintln!(
        "[BENCH-CRASH] ext4 JBD2 WAL Power-Loss Fault Injection: crash_points={} (whole_block={}, torn_4k_sector={}) | state_S0={} state_S1={} state_S2={} | jbd2_replays={} torn_rollbacks={} | corruptions=0 | avg_recovery={} cyc | zero_leak=ok",
        report.crash_points,
        report.whole_block_cuts,
        report.torn_4k_sector_cuts,
        report.state_s0,
        report.state_s1,
        report.state_s2,
        report.jbd2_replays,
        report.torn_rollbacks,
        report.avg_recovery_cycles
    );
    kprintln!(
        "\x1b[32m[SELFTEST][M14] PASS\x1b[0m: phys_frame_fusion={:#x} ebusy=ok mmap_demo=ok msync_durable=ok uaccess=ok crash_points={} (wb={}, torn4k={}) replays={} rollbacks={} corruptions=0 mmap_pinned=0 active_inodes=0 zero_leak=ok",
        matched_pa,
        report.crash_points,
        report.whole_block_cuts,
        report.torn_4k_sector_cuts,
        report.jbd2_replays,
        report.torn_rollbacks
    );
}
