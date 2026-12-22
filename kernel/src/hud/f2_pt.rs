//! HUD F2 面板：x86_64 4-Level/3-Level Page Table Walk + VMA + `#PF` & 2M Split 遥测。

use crate::console::{HUD_MIN_HEIGHT, HUD_MIN_WIDTH, HudSurface};
use crate::fb::Color;
use crate::font::FONT_WIDTH;
use crate::mm::addr::{PAGE_SIZE_4K, VirtAddr};
use crate::mm::vmm::{PageFlags, PageSize};

use super::{
    ACCENT_AMBER, ACCENT_BLUE, ACCENT_CYAN, ACCENT_GREEN, ACCENT_RED, ACCENT_TEAL, ACCENT_VIOLET,
    BG_BADGE_OFF, BG_CARD, BG_HEADER, BG_TAB_ACTIVE, BG_TAB_IDLE, BORDER_ACCENT, BORDER_CARD,
    FG_BRIGHT, FG_DIM, FG_MUTED, FG_PRIMARY, FOOTER_H, TOP_BAR_H, VmmSnap, draw_card,
};

// ============================================================================
// F2 面板：x86_64 4-Level/3-Level Page Table Walk + VMA + #PF & 2M Split
// ============================================================================

pub(super) fn draw_panel_vmm(fb: &mut HudSurface<'_>, v: &VmmSnap) {
    let w = fb.width();
    let h = fb.height();
    if w < HUD_MIN_WIDTH || h < HUD_MIN_HEIGHT {
        return;
    }
    let pad = 12usize;
    let cx = pad;
    let cw = w.saturating_sub(pad * 2);
    let top = TOP_BAR_H + 10;
    let bottom = h.saturating_sub(FOOTER_H + 8);

    // 1. 顶部预设地址选择器 + #PF / 2M Split 计数条
    let sel_h = 56usize;
    fb.fill_rect(cx, top, cw, sel_h, BG_CARD);
    fb.draw_rect_outline(cx, top, cw, sel_h, BORDER_CARD);
    fb.fill_rect(cx, top, 3, sel_h, ACCENT_CYAN);

    fb.draw_str_clipped(cx + 10, top + 6, 150, "Preset VA [Space]:", ACCENT_CYAN, Some(BG_CARD));
    let mut px = cx + 164;
    for (i, preset) in v.presets.iter().enumerate() {
        let bw = (preset.short_label.len() * FONT_WIDTH + 14).min(120);
        if px.saturating_add(bw) > cx.saturating_add(cw).saturating_sub(8) {
            break;
        }
        let active = i == v.sel_idx;
        let bg = if active { BG_TAB_ACTIVE } else { BG_TAB_IDLE };
        let fg = if active { FG_BRIGHT } else { FG_MUTED };
        fb.fill_rect(px, top + 4, bw, 20, bg);
        fb.draw_rect_outline(px, top + 4, bw, 20, if active { BORDER_ACCENT } else { BORDER_CARD });
        fb.draw_str_clipped(px + 6, top + 6, bw.saturating_sub(10), preset.short_label, fg, Some(bg));
        px += bw + 6;
    }

    #[cfg(target_arch = "x86_64")]
    fb.draw_fmt_clipped(
        cx + 10,
        top + 32,
        cw.saturating_sub(20),
        FG_PRIMARY,
        Some(BG_CARD),
        format_args!(
            "Demand #PF: {}   |   CoW #PF: {}   |   2M->4K Splits: {}   |   CR3 PML4: {:#014x}   |   NX:{} PCID:{} SMEP:{}",
            v.demand_pf,
            v.cow_pf,
            v.splits_2m,
            v.pml4_phys,
            if v.nx_on { "ON" } else { "OFF" },
            if v.pcid_on { "ON" } else { "OFF" },
            if v.smep_on { "ON" } else { "OFF" },
        ),
    );
    #[cfg(target_arch = "riscv64")]
    fb.draw_fmt_clipped(
        cx + 10,
        top + 32,
        cw.saturating_sub(20),
        FG_PRIMARY,
        Some(BG_CARD),
        format_args!(
            "Demand #PF: {}   |   CoW #PF: {}   |   2M->4K Splits: {}   |   satp Sv39 L2: {:#014x}   |   X:ON ASID:{} SUM:0",
            v.demand_pf,
            v.cow_pf,
            v.splits_2m,
            v.pml4_phys,
            if v.pcid_on { "ON" } else { "OFF" },
        ),
    );

    // 2. 中部卡片：硬件页表可视化框图
    let diag_y = top + sel_h + 10;
    let diag_h = if bottom.saturating_sub(diag_y) >= 480 { 244 } else { 216 };
    let sel = v.presets[v.sel_idx];
    let walk = v.walk;
    #[cfg(target_arch = "x86_64")]
    let mode_tag = match walk.page_size {
        Some(PageSize::Size4K) => "4-Level Walk (4 KiB Page)",
        Some(PageSize::Size2M) => "3-Level Walk (2 MiB Huge Page)",
        Some(PageSize::Size1G) => "2-Level Walk (1 GiB Huge Page)",
        None => "Unmapped / Guard Trap",
    };
    #[cfg(target_arch = "riscv64")]
    let mode_tag = match walk.page_size {
        Some(PageSize::Size4K) => "Sv39 3-Level Walk (4 KiB Page)",
        Some(PageSize::Size2M) => "Sv39 2-Level Walk (2 MiB Megapage)",
        Some(PageSize::Size1G) => "Sv39 1-Level Walk (1 GiB Gigapage)",
        None => "Unmapped / Guard Trap",
    };

    #[cfg(target_arch = "x86_64")]
    let card_title = "x86_64 Hardware Page Table Walk (walk_va)";
    #[cfg(target_arch = "riscv64")]
    let card_title = "RISC-V 64 Sv39 Hardware Page Table Walk (walk_va)";

    draw_card(
        fb,
        cx,
        diag_y,
        cw,
        diag_h,
        card_title,
        Some(format_args!("{} | {}", sel.full_label, mode_tag)),
    );

    // 虚拟地址位域拆解行
    let va_u64 = sel.va;
    let off_val = match walk.page_size {
        Some(PageSize::Size2M) => va_u64 & 0x1F_FFFF,
        Some(PageSize::Size1G) => va_u64 & 0x3FFF_FFFF,
        _ => va_u64 & 0xFFF,
    };
    #[cfg(target_arch = "x86_64")]
    fb.draw_fmt_clipped(
        cx + 12,
        diag_y + 32,
        cw.saturating_sub(24),
        FG_BRIGHT,
        Some(BG_CARD),
        format_args!(
            "Target VA: {:#018x}   =>   PML4[{:3}]  |  PDPT[{:3}]  |  PD[{:3}]  |  PT[{:3}]  |  Off={:#x}",
            va_u64, walk.pml4_idx, walk.pdpt_idx, walk.pd_idx, walk.pt_idx, off_val
        ),
    );
    #[cfg(target_arch = "riscv64")]
    fb.draw_fmt_clipped(
        cx + 12,
        diag_y + 32,
        cw.saturating_sub(24),
        FG_BRIGHT,
        Some(BG_CARD),
        format_args!(
            "Target VA: {:#018x}   =>   L2/VPN[2][{:3}]  |  L1/VPN[1][{:3}]  |  L0/VPN[0][{:3}]  |  Off={:#x}",
            va_u64, walk.pdpt_idx, walk.pd_idx, walk.pt_idx, off_val
        ),
    );

    let box_y = diag_y + 56;
    let box_h = 88usize;
    let arrow_w = if cw < 760 { 12usize } else { 24usize };

    let is_2m = walk.page_size == Some(PageSize::Size2M);
    let is_1g = walk.page_size == Some(PageSize::Size1G);

    #[cfg(target_arch = "x86_64")]
    {
    // 绘制 5 级横向流水框图：PML4 -> PDPT -> PD -> PT -> PHYS
    let total_arrows = arrow_w * 4;
    let stage_w = cw.saturating_sub(24 + total_arrows) / 5;

    let stages: [(&str, Option<usize>, Option<u64>, &str, Color); 5] = [
        (
            "1. PML4 (L4)",
            Some(walk.pml4_idx),
            Some(walk.pml4_entry),
            if (walk.pml4_entry & 1) != 0 { "PRESENT -> PDPT" } else { "NOT PRESENT" },
            if (walk.pml4_entry & 1) != 0 { ACCENT_CYAN } else { ACCENT_RED },
        ),
        (
            "2. PDPT (L3)",
            Some(walk.pdpt_idx),
            walk.pdpt_entry,
            if is_1g {
                "PS=1 (1 GiB LEAF)"
            } else if walk.pdpt_entry.is_some_and(|e| (e & 1) != 0) {
                "PRESENT -> PD"
            } else {
                "NOT PRESENT"
            },
            if is_1g {
                ACCENT_AMBER
            } else if walk.pdpt_entry.is_some_and(|e| (e & 1) != 0) {
                ACCENT_CYAN
            } else {
                ACCENT_RED
            },
        ),
        (
            "3. PD (L2)",
            Some(walk.pd_idx),
            walk.pd_entry,
            if is_1g {
                "BYPASSED (1G)"
            } else if is_2m {
                "PS=1 (2 MiB LEAF)"
            } else if walk.pd_entry.is_some_and(|e| (e & 1) != 0) {
                "PRESENT -> PT"
            } else {
                "NOT PRESENT"
            },
            if is_1g {
                FG_DIM
            } else if is_2m {
                ACCENT_AMBER
            } else if walk.pd_entry.is_some_and(|e| (e & 1) != 0) {
                ACCENT_CYAN
            } else {
                ACCENT_RED
            },
        ),
        (
            "4. PT (L1)",
            Some(walk.pt_idx),
            walk.pt_entry,
            if is_2m || is_1g {
                "BYPASSED (HUGE)"
            } else if walk.pt_entry.is_some_and(|e| (e & 1) != 0) {
                "4 KiB LEAF PTE"
            } else {
                "UNMAPPED / GUARD"
            },
            if is_2m || is_1g {
                ACCENT_AMBER
            } else if walk.pt_entry.is_some_and(|e| (e & 1) != 0) {
                ACCENT_GREEN
            } else {
                ACCENT_RED
            },
        ),
        (
            "5. PHYS FRAME",
            None,
            walk.phys_addr.map(|p| p.as_u64()),
            if walk.mapped {
                match walk.page_size {
                    Some(PageSize::Size4K) => "MAPPED (4 KiB)",
                    Some(PageSize::Size2M) => "MAPPED (2 MiB)",
                    Some(PageSize::Size1G) => "MAPPED (1 GiB)",
                    None => "MAPPED",
                }
            } else {
                "FAULT (#PF TRAP)"
            },
            if walk.mapped { ACCENT_GREEN } else { ACCENT_RED },
        ),
    ];

    for (i, (title, idx_opt, val_opt, status, col)) in stages.iter().enumerate() {
        let sx = cx + 12 + i * (stage_w + arrow_w);
        let stage_text_w = stage_w.saturating_sub(14);
        fb.fill_rect(sx, box_y, stage_w, box_h, BG_HEADER);
        fb.draw_rect_outline(sx, box_y, stage_w, box_h, *col);
        fb.fill_rect(sx, box_y, stage_w, 3, *col);

        fb.draw_str_clipped(sx + 8, box_y + 8, stage_text_w, title, *col, Some(BG_HEADER));
        if let Some(idx) = idx_opt {
            fb.draw_fmt_clipped(
                sx + 8,
                box_y + 27,
                stage_text_w,
                FG_MUTED,
                Some(BG_HEADER),
                format_args!("index = {}", idx),
            );
        } else {
            fb.draw_str_clipped(
                sx + 8,
                box_y + 27,
                stage_text_w,
                "translated PA:",
                FG_MUTED,
                Some(BG_HEADER),
            );
        }
        if let Some(raw) = val_opt {
            fb.draw_fmt_clipped(
                sx + 8,
                box_y + 45,
                stage_text_w,
                FG_BRIGHT,
                Some(BG_HEADER),
                format_args!("{:#018x}", raw),
            );
        } else {
            fb.draw_str_clipped(
                sx + 8,
                box_y + 45,
                stage_text_w,
                "------------------",
                FG_DIM,
                Some(BG_HEADER),
            );
        }
        fb.draw_str_clipped(sx + 8, box_y + 65, stage_text_w, status, *col, Some(BG_HEADER));

        // 级间箭头
        if i < 4 {
            let ax = sx + stage_w;
            let ay = box_y + box_h / 2;
            let arrow_col = if walk.mapped || i == 0 { ACCENT_CYAN } else { FG_DIM };
            fb.draw_hline(ax + 2, ay, arrow_w.saturating_sub(6), arrow_col);
            fb.draw_str_clipped(ax + arrow_w.saturating_sub(10), ay.saturating_sub(8), 10, ">", arrow_col, None);
        }
    }
    }

    #[cfg(target_arch = "riscv64")]
    {
    // 绘制 Sv39 4 级横向流水框图：L2(VPN2) -> L1(2M) -> L0(4K) -> PHYS
    let total_arrows = arrow_w * 3;
    let stage_w = cw.saturating_sub(24 + total_arrows) / 4;

    let stages: [(&str, Option<usize>, Option<u64>, &str, Color); 4] = [
        (
            "1. L2 (VPN[2])",
            Some(walk.pdpt_idx),
            walk.pdpt_entry,
            if is_1g {
                "1 GiB LEAF"
            } else if walk.pdpt_entry.is_some_and(|e| (e & 1) != 0) {
                "V=1 -> L1 TABLE"
            } else {
                "INVALID (V=0)"
            },
            if is_1g {
                ACCENT_AMBER
            } else if walk.pdpt_entry.is_some_and(|e| (e & 1) != 0) {
                ACCENT_CYAN
            } else {
                ACCENT_RED
            },
        ),
        (
            "2. L1 (2M / VPN[1])",
            Some(walk.pd_idx),
            walk.pd_entry,
            if is_1g {
                "BYPASSED (1G)"
            } else if is_2m {
                "2 MiB MEGAPAGE"
            } else if walk.pd_entry.is_some_and(|e| (e & 1) != 0) {
                "V=1 -> L0 TABLE"
            } else {
                "INVALID (V=0)"
            },
            if is_1g {
                FG_DIM
            } else if is_2m {
                ACCENT_AMBER
            } else if walk.pd_entry.is_some_and(|e| (e & 1) != 0) {
                ACCENT_CYAN
            } else {
                ACCENT_RED
            },
        ),
        (
            "3. L0 (4K / VPN[0])",
            Some(walk.pt_idx),
            walk.pt_entry,
            if is_2m || is_1g {
                "BYPASSED (HUGE)"
            } else if walk.pt_entry.is_some_and(|e| (e & 1) != 0) {
                "4 KiB LEAF PTE"
            } else {
                "UNMAPPED / GUARD"
            },
            if is_2m || is_1g {
                ACCENT_AMBER
            } else if walk.pt_entry.is_some_and(|e| (e & 1) != 0) {
                ACCENT_GREEN
            } else {
                ACCENT_RED
            },
        ),
        (
            "4. PHYS FRAME",
            None,
            walk.phys_addr.map(|p| p.as_u64()),
            if walk.mapped {
                match walk.page_size {
                    Some(PageSize::Size4K) => "MAPPED (4 KiB)",
                    Some(PageSize::Size2M) => "MAPPED (2 MiB)",
                    Some(PageSize::Size1G) => "MAPPED (1 GiB)",
                    None => "MAPPED",
                }
            } else {
                "FAULT (PAGE TRAP)"
            },
            if walk.mapped { ACCENT_GREEN } else { ACCENT_RED },
        ),
    ];

    for (i, (title, idx_opt, val_opt, status, col)) in stages.iter().enumerate() {
        let sx = cx + 12 + i * (stage_w + arrow_w);
        let stage_text_w = stage_w.saturating_sub(14);
        fb.fill_rect(sx, box_y, stage_w, box_h, BG_HEADER);
        fb.draw_rect_outline(sx, box_y, stage_w, box_h, *col);
        fb.fill_rect(sx, box_y, stage_w, 3, *col);

        fb.draw_str_clipped(sx + 8, box_y + 8, stage_text_w, title, *col, Some(BG_HEADER));
        if let Some(idx) = idx_opt {
            fb.draw_fmt_clipped(
                sx + 8,
                box_y + 27,
                stage_text_w,
                FG_MUTED,
                Some(BG_HEADER),
                format_args!("index = {}", idx),
            );
        } else {
            fb.draw_str_clipped(
                sx + 8,
                box_y + 27,
                stage_text_w,
                "translated PA:",
                FG_MUTED,
                Some(BG_HEADER),
            );
        }
        if let Some(raw) = val_opt {
            fb.draw_fmt_clipped(
                sx + 8,
                box_y + 45,
                stage_text_w,
                FG_BRIGHT,
                Some(BG_HEADER),
                format_args!("{:#018x}", raw),
            );
        } else {
            fb.draw_str_clipped(
                sx + 8,
                box_y + 45,
                stage_text_w,
                "------------------",
                FG_DIM,
                Some(BG_HEADER),
            );
        }
        fb.draw_str_clipped(sx + 8, box_y + 65, stage_text_w, status, *col, Some(BG_HEADER));

        if i < 3 {
            let ax = sx + stage_w;
            let ay = box_y + box_h / 2;
            let arrow_col = if walk.mapped || i == 0 { ACCENT_CYAN } else { FG_DIM };
            fb.draw_hline(ax + 2, ay, arrow_w.saturating_sub(6), arrow_col);
            fb.draw_str_clipped(
                ax + arrow_w.saturating_sub(10),
                ay.saturating_sub(8),
                10,
                ">",
                arrow_col,
                None,
            );
        }
    }
    }

    // 架构级标志位徽章行
    let flags_y = box_y + box_h + 14;
    fb.draw_str_clipped(cx + 12, flags_y + 3, 148, "Decoded PTE Flags:", FG_MUTED, Some(BG_CARD));

    let f = walk.flags;
    #[cfg(target_arch = "x86_64")]
    let badges: [(&str, bool, Color); 9] = {
        let is_4k = walk.page_size == Some(PageSize::Size4K);
        let ps_on = matches!(walk.page_size, Some(PageSize::Size2M | PageSize::Size1G))
            && f.contains(PageFlags::HUGE_PAGE);
        let pat_on = if is_4k {
            (f.bits() & (1 << 7)) != 0
        } else {
            (f.bits() & (1 << 12)) != 0
        };
        [
            ("P", f.contains(PageFlags::PRESENT), ACCENT_GREEN),
            ("W", f.contains(PageFlags::WRITABLE), ACCENT_CYAN),
            ("U", f.contains(PageFlags::USER), ACCENT_VIOLET),
            ("NX", f.contains(PageFlags::NO_EXECUTE), ACCENT_AMBER),
            ("PS", ps_on, ACCENT_AMBER),
            ("PAT", pat_on, ACCENT_BLUE),
            ("G", f.contains(PageFlags::GLOBAL), ACCENT_TEAL),
            ("A", f.contains(PageFlags::ACCESSED), FG_PRIMARY),
            ("D", f.contains(PageFlags::DIRTY), FG_PRIMARY),
        ]
    };
    #[cfg(target_arch = "riscv64")]
    let badges: [(&str, bool, Color); 9] = {
        let valid = f.contains(PageFlags::PRESENT);
        let huge_on = matches!(walk.page_size, Some(PageSize::Size2M | PageSize::Size1G));
        [
            ("V", valid, ACCENT_GREEN),
            ("R", valid, ACCENT_GREEN),
            ("W", f.contains(PageFlags::WRITABLE), ACCENT_CYAN),
            ("X", valid && !f.contains(PageFlags::NO_EXECUTE), ACCENT_AMBER),
            ("U", f.contains(PageFlags::USER), ACCENT_VIOLET),
            ("G", f.contains(PageFlags::GLOBAL), ACCENT_TEAL),
            ("A", f.contains(PageFlags::ACCESSED), FG_PRIMARY),
            ("D", f.contains(PageFlags::DIRTY), FG_PRIMARY),
            ("2M", huge_on, ACCENT_BLUE),
        ]
    };

    let mut bx = cx + 166;
    for &(name, on, col) in &badges {
        let bw = name.len() * FONT_WIDTH + 16;
        if bx.saturating_add(bw) > cx.saturating_add(cw).saturating_sub(12) {
            break;
        }
        let bg = if on { BG_HEADER } else { BG_BADGE_OFF };
        let bdr = if on { col } else { BORDER_CARD };
        let fg = if on { col } else { FG_DIM };
        fb.fill_rect(bx, flags_y, bw, 22, bg);
        fb.draw_rect_outline(bx, flags_y, bw, 22, bdr);
        fb.draw_str_clipped(bx + 8, flags_y + 3, bw.saturating_sub(10), name, fg, Some(bg));
        bx += bw + 8;
    }

    // 底部结论摘要行
    let res_y = flags_y + 30;
    if res_y + 18 <= diag_y + diag_h {
        if walk.mapped {
            fb.draw_fmt_clipped(
                cx + 12,
                res_y,
                cw.saturating_sub(24),
                ACCENT_GREEN,
                Some(BG_CARD),
                format_args!(
                    "STATUS: MAPPED | Size={} | PhysAddr={:#018x} | Flags=[{}]",
                    walk.page_size.unwrap(),
                    walk.phys_addr.unwrap().as_u64(),
                    walk.display_flags()
                ),
            );
        } else {
            fb.draw_fmt_clipped(
                cx + 12,
                res_y,
                cw.saturating_sub(24),
                ACCENT_RED,
                Some(BG_CARD),
                format_args!(
                    "STATUS: UNMAPPED (Guard Page / Trap) | Canonical={} | PageAligned={}",
                    VirtAddr::new(va_u64).is_canonical(),
                    va_u64.is_multiple_of(PAGE_SIZE_4K)
                ),
            );
        }
    }

    // 3. 底部卡片：内核 VmaMap 区间摘要表
    let vma_y = diag_y + diag_h + 10;
    let vma_h = bottom.saturating_sub(vma_y);
    if vma_h < 64 {
        return;
    }
    draw_card(
        fb,
        cx,
        vma_y,
        cw,
        vma_h,
        "Kernel Virtual Memory Areas (VmaMap)",
        Some(format_args!("{} registered VMAs (BTreeMap O(log N))", v.vmas.len())),
    );

    let th_y = vma_y + 30;
    fb.draw_str_clipped(
        cx + 12,
        th_y,
        cw.saturating_sub(24),
        "START VA             END VA               SIZE(KiB)   FLAGS     KIND           NAME",
        ACCENT_CYAN,
        Some(BG_CARD),
    );
    fb.draw_hline(cx + 10, th_y + 18, cw.saturating_sub(20), BORDER_CARD);

    let row_h = 20usize;
    for (idx, a) in v.vmas.iter().enumerate() {
        let ry = th_y + 22 + idx * row_h;
        if ry + 16 > vma_y.saturating_add(vma_h).saturating_sub(6) {
            break;
        }
        let col = if a.name.contains("guard") {
            ACCENT_RED
        } else if a.name.contains("text") {
            ACCENT_GREEN
        } else {
            FG_PRIMARY
        };
        fb.draw_fmt_clipped(
            cx + 12,
            ry,
            cw.saturating_sub(24),
            col,
            Some(BG_CARD),
            format_args!(
                "{:#018x}   {:#018x}   {:9}   {}   {:<13}  {}",
                a.start,
                a.end,
                a.size() / 1024,
                a.flags,
                a.kind,
                a.name
            ),
        );
    }
}

