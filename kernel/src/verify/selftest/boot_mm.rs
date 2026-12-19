//! M1 启动基础设施、内存分配器（Buddy/SLUB）、2M 裂变、按需调页、微基准与 PS/2 控制台自检。

use alloc::alloc::{Layout, alloc, dealloc};
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::arch::{cpu, gdt, idt, pit};
use crate::console;
use crate::drivers::ps2;
use crate::kprintln;
use crate::mm::addr::{
    BENCH_2M_VA, BENCH_4K_VA, IST1_TOTAL_PAGES, PAGE_SIZE_2M, PAGE_SIZE_4K, PhysAddr,
    TEST_DEMAND_SIZE, TEST_DEMAND_VA, TEST_HUGEPAGE_VA, VirtAddr,
};
use crate::mm::buddy::{self, ORDER_2M};
use crate::mm::slub;
use crate::mm::vma::{self, VmaArea, VmaFlags, VmaKind};
use crate::mm::vmm::{self, PageFlags, PageSize};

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
    super::smp_sched::test_m10a_smp_apic_tlb_shootdown(strict_smoke);
}
