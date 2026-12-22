//! HUD F1 面板：Linux Buddy Allocator (Order 0..10) + Linux SLUB Kernel Heap + AI-Native 内存遥测。

use core::fmt::Arguments;

use crate::console::{HUD_MIN_HEIGHT, HUD_MIN_WIDTH, HudSurface};
use crate::fb::Color;
use crate::font::FONT_WIDTH;
use crate::mm::buddy::{BuddyStats, NUM_ORDERS};
use crate::mm::slub::SlubSnapshot;

use super::{
    ACCENT_AMBER, ACCENT_BLUE, ACCENT_CYAN, ACCENT_GREEN, ACCENT_TEAL, ACCENT_VIOLET, AiMemSnap,
    BG_CARD, BORDER_CARD, FG_BRIGHT, FG_DIM, FG_MUTED, FG_PRIMARY, FOOTER_H, TOP_BAR_H, draw_bar,
    draw_card,
};

// ============================================================================
// F1 面板：Linux Buddy Allocator (Order 0..10) + Linux SLUB Kernel Heap
// ============================================================================

pub(super) fn draw_panel_memory(
    fb: &mut HudSurface<'_>,
    b: &BuddyStats,
    s: &SlubSnapshot,
    ai: &AiMemSnap,
) {
    let w = fb.width();
    let h = fb.height();
    if w < HUD_MIN_WIDTH || h < HUD_MIN_HEIGHT {
        return;
    }
    let pad = 12usize;
    let content_x = pad;
    let content_w = w.saturating_sub(pad * 2);
    let content_top = TOP_BAR_H + 10;
    let content_bottom = h.saturating_sub(FOOTER_H + 8);
    let avail_h = content_bottom.saturating_sub(content_top);

    // 1. 顶部 4 格 KPI 摘要带
    let kpi_h = if avail_h >= 660 { 64 } else { 54 };
    let gap = 10usize;
    let box_w = content_w.saturating_sub(gap * 3) / 4;

    let total_mib = b.total_mib();
    let free_mib = b.free_mib();
    let used_mib = b.used_mib();
    let used_pct = if b.total_frames > 0 {
        (b.used_frames * 100) / b.total_frames
    } else {
        0
    };

    let draw_kpi = |fb: &mut HudSurface<'_>, idx: usize, label: &str, val: Arguments<'_>, sub: Arguments<'_>, accent: Color| {
        let bx = content_x + idx * (box_w + gap);
        fb.fill_rect(bx, content_top, box_w, kpi_h, BG_CARD);
        fb.draw_rect_outline(bx, content_top, box_w, kpi_h, BORDER_CARD);
        fb.fill_rect(bx, content_top, box_w, 2, accent);
        let text_w = box_w.saturating_sub(16);
        fb.draw_str_clipped(bx + 10, content_top + 6, text_w, label, FG_MUTED, Some(BG_CARD));
        fb.draw_fmt_clipped(bx + 10, content_top + 23, text_w, FG_BRIGHT, Some(BG_CARD), val);
        if kpi_h >= 58 {
            fb.draw_fmt_clipped(bx + 10, content_top + 42, text_w, FG_DIM, Some(BG_CARD), sub);
        }
    };

    draw_kpi(
        fb,
        0,
        "PHYSICAL RAM (BUDDY)",
        format_args!("Used {} / {} MiB ({}%)", used_mib, total_mib, used_pct),
        format_args!("free={}M ({}p) used={}p", free_mib, b.free_frames, b.used_frames),
        ACCENT_CYAN,
    );
    draw_kpi(
        fb,
        1,
        "BUDDY OPS (ALLOC/FREE)",
        format_args!("{} alloc / {} free", b.alloc_count, b.free_count),
        format_args!("tot={}p slab={}p meta={}p", b.total_frames, b.slab_frames, b.metadata_frames),
        ACCENT_GREEN,
    );
    draw_kpi(
        fb,
        2,
        "BUDDY SPLIT / COALESCE",
        format_args!("{} splits / {} coalesces", b.split_count, b.coalesce_count),
        format_args!("Order 0 (4K) .. Order 10 (4M)"),
        ACCENT_AMBER,
    );
    draw_kpi(
        fb,
        3,
        "SLUB KERNEL HEAP",
        format_args!("{} active objs ({} pages)", s.total_active_objects, s.total_slab_pages),
        format_args!("Large(>2K): {}/{} active={}p", s.large_alloc_count, s.large_free_count, s.large_active_pages),
        ACCENT_VIOLET,
    );

    // 2. 中部卡片：Linux Buddy Order 0..10 水平柱状图 + 逻辑/物理内存分账与 ELF 共享缓存遥测
    let y_buddy = content_top + kpi_h + 10;
    let compact = avail_h < 640;
    let buddy_row_h = if compact { 15 } else { 22 };
    let ai_rows_h = if compact { 36 } else { 42 };
    let buddy_h = 34 + NUM_ORDERS * buddy_row_h + ai_rows_h;

    draw_card(
        fb,
        content_x,
        y_buddy,
        content_w,
        buddy_h,
        "Linux Buddy Allocator - Free Blocks by Order (0..=10)",
        Some(format_args!(
            "Used={}M ({}p) | Free={}M ({}p) | Total={}M ({}p)",
            used_mib, b.used_frames, free_mib, b.free_frames, total_mib, b.total_frames
        )),
    );

    // 计算各阶最大空闲 KiB 作为柱状图归一化分母
    let mut max_free_kib = 1u64;
    for order in 0..NUM_ORDERS {
        let block_kib = 4u64 << order;
        let kib = (b.free_blocks_by_order[order] as u64).saturating_mul(block_kib);
        if kib > max_free_kib {
            max_free_kib = kib;
        }
    }

    let label_w = 148usize;
    let right_stat_w = 272usize;
    let bar_x = content_x + 12 + label_w;
    let bar_w = content_w.saturating_sub(label_w + right_stat_w + 32);

    for order in 0..NUM_ORDERS {
        let ry = y_buddy + 32 + order * buddy_row_h;
        if ry + 16 > y_buddy + buddy_h {
            break;
        }
        let block_kib = 4usize << order;
        let count = b.free_blocks_by_order[order];
        let free_kib = (count as u64).saturating_mul(block_kib as u64);

        let size_label = match order {
            0 => "  4 KiB",
            1 => "  8 KiB",
            2 => " 16 KiB",
            3 => " 32 KiB",
            4 => " 64 KiB",
            5 => "128 KiB",
            6 => "256 KiB",
            7 => "512 KiB",
            8 => "  1 MiB",
            9 => "  2 MiB",
            _ => "  4 MiB",
        };
        fb.draw_fmt_clipped(
            content_x + 12,
            ry + 1,
            label_w,
            if count > 0 { FG_PRIMARY } else { FG_DIM },
            Some(BG_CARD),
            format_args!("Ord {:2} ({})", order, size_label),
        );

        let bar_color = if order >= 9 {
            ACCENT_GREEN
        } else if order >= 5 {
            ACCENT_CYAN
        } else {
            ACCENT_BLUE
        };
        if bar_w >= 24 {
            draw_bar(fb, bar_x, ry + 3, bar_w, 12, free_kib, max_free_kib, bar_color);
        }

        let sx = bar_x + bar_w + 12;
        if free_kib >= 1024 {
            fb.draw_fmt_clipped(
                sx,
                ry + 1,
                right_stat_w,
                if count > 0 { FG_BRIGHT } else { FG_DIM },
                Some(BG_CARD),
                format_args!("{:5} blk | {:6} KiB ({} MiB)", count, free_kib, free_kib / 1024),
            );
        } else {
            fb.draw_fmt_clipped(
                sx,
                ry + 1,
                right_stat_w,
                if count > 0 { FG_PRIMARY } else { FG_DIM },
                Some(BG_CARD),
                format_args!("{:5} blk | {:6} KiB", count, free_kib),
            );
        }
    }

    // 逻辑 vs 物理分账 + 父子配额 + 不可变 ELF 只读共享缓存遥测（兼容 1280x800 与 640x480 窄屏）
    let acct = &ai.acct;
    let ec = &acct.elf_cache;
    let ai_y = y_buddy + 32 + NUM_ORDERS * buddy_row_h + 2;
    if ai_y + 16 <= y_buddy.saturating_add(buddy_h) {
        if content_w >= 860 {
            fb.draw_fmt_clipped(
                content_x + 12,
                ai_y,
                content_w.saturating_sub(24),
                ACCENT_TEAL,
                Some(BG_CARD),
                format_args!(
                    "Logical={}p (VM={}p WT={}p) | Phys: Priv={}p SharedMap={}p Unique={}p | Accts(R/C)={}/{} Qta={}/{}",
                    acct.logical_charged_pages,
                    acct.logical_vm_pages,
                    acct.logical_wt_pages,
                    acct.private_phys_frames,
                    acct.shared_mapped_pages,
                    acct.unique_phys_frames,
                    acct.root_accounts,
                    acct.child_accounts,
                    acct.active_quotas,
                    acct.quota_hits,
                ),
            );
        } else {
            fb.draw_fmt_clipped(
                content_x + 12,
                ai_y,
                content_w.saturating_sub(24),
                ACCENT_TEAL,
                Some(BG_CARD),
                format_args!(
                    "Log={}p(V={} W={}) | Phy(P={} S={} U={}) | Q={}/{}",
                    acct.logical_charged_pages,
                    acct.logical_vm_pages,
                    acct.logical_wt_pages,
                    acct.private_phys_frames,
                    acct.shared_mapped_pages,
                    acct.unique_phys_frames,
                    acct.active_quotas,
                    acct.quota_hits,
                ),
            );
        }
    }
    let ai_y2 = ai_y + if compact { 16 } else { 18 };
    if ai_y2 + 16 <= y_buddy.saturating_add(buddy_h) {
        let ec_state = if ec.enabled { "on" } else { "off" };
        if content_w >= 860 {
            fb.draw_fmt_clipped(
                content_x + 12,
                ai_y2,
                content_w.saturating_sub(24),
                ACCENT_BLUE,
                Some(BG_CARD),
                format_args!(
                    "ELF-ROCache[{}]: frames={}/{} saved={}p hits={} meta={}B | ZFree={}p | 2M->4K={} | WT-CAS={}p(save={}p)",
                    ec_state,
                    ec.cached_frames,
                    ec.max_frames,
                    ec.active_saved_frames,
                    ec.hits,
                    ec.meta_bytes,
                    acct.zero_on_free_pages,
                    acct.cow_2m_splits,
                    acct.wt_cas_phys_pages,
                    acct.wt_dedup_saved_pages,
                ),
            );
        } else {
            fb.draw_fmt_clipped(
                content_x + 12,
                ai_y2,
                content_w.saturating_sub(24),
                ACCENT_BLUE,
                Some(BG_CARD),
                format_args!(
                    "ELF[{}]: {}p save={}p meta={}B | ZF={}p | WT={}p",
                    ec_state,
                    ec.cached_frames,
                    ec.active_saved_frames,
                    ec.meta_bytes,
                    acct.zero_on_free_pages,
                    acct.wt_mem_pages,
                ),
            );
        }
    }

    // 3. 底部卡片：Linux SLUB `kmalloc-16..2048` 缓存利用率表
    let y_slub = y_buddy + buddy_h + 10;
    let slub_h = content_bottom.saturating_sub(y_slub);
    if slub_h < 60 {
        return;
    }
    draw_card(
        fb,
        content_x,
        y_slub,
        content_w,
        slub_h,
        "Linux SLUB Kernel Heap - kmalloc-16..2048 Slab Utilization",
        Some(format_args!(
            "Total Active={} | SlabPages={} | LargeBuddyPages={}",
            s.total_active_objects, s.total_slab_pages, s.large_active_pages
        )),
    );

    let th_y = y_slub + 30;
    fb.draw_str_clipped(
        content_x + 12,
        th_y,
        content_w.saturating_sub(24),
        "CACHE          OBJSZ   ACTIVE / TOTAL   UTILIZATION                   SLABS(A/P/F)   PAGES    ALLOCS / FREES",
        ACCENT_CYAN,
        Some(BG_CARD),
    );
    fb.draw_hline(content_x + 10, th_y + 18, content_w.saturating_sub(20), BORDER_CARD);

    let slub_row_h = if compact { 18 } else { 23 };
    let util_bar_x = content_x + 12 + 40 * FONT_WIDTH;
    let util_bar_w = if content_w >= 960 { 168 } else { 96 };

    for (idx, c) in s.caches.iter().enumerate() {
        let ry = th_y + 22 + idx * slub_row_h;
        if ry + 16 > y_slub.saturating_add(slub_h).saturating_sub(6) {
            break;
        }
        let util_pct = if c.total_objects > 0 {
            (c.active_objects * 100) / c.total_objects
        } else {
            0
        };
        fb.draw_fmt_clipped(
            content_x + 12,
            ry,
            40 * FONT_WIDTH,
            FG_PRIMARY,
            Some(BG_CARD),
            format_args!(
                "{:<13}  {:4}B   {:6} / {:<6}",
                c.name, c.object_size, c.active_objects, c.total_objects
            ),
        );

        let bar_col = if util_pct >= 85 {
            ACCENT_AMBER
        } else if c.active_objects > 0 {
            ACCENT_GREEN
        } else {
            FG_DIM
        };
        if util_bar_x + util_bar_w + 48 < content_x + content_w {
            draw_bar(
                fb,
                util_bar_x,
                ry + 2,
                util_bar_w,
                11,
                c.active_objects as u64,
                c.total_objects.max(1) as u64,
                bar_col,
            );
            let pct_x = util_bar_x + util_bar_w + 8;
            fb.draw_fmt_clipped(
                pct_x,
                ry,
                40,
                FG_MUTED,
                Some(BG_CARD),
                format_args!("{:3}%", util_pct),
            );
            let tail_x = pct_x + 48;
            if tail_x + 40 < content_x + content_w {
                fb.draw_fmt_clipped(
                    tail_x,
                    ry,
                    (content_x + content_w).saturating_sub(tail_x + 10),
                    FG_PRIMARY,
                    Some(BG_CARD),
                    format_args!(
                        "{:2} ({:2}/{:2})      {:5}    {:7} / {:<7}",
                        c.active_slabs,
                        c.partial_slabs,
                        c.full_slabs,
                        c.pages,
                        c.alloc_count,
                        c.free_count
                    ),
                );
            }
        }
    }
}

