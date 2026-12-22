//! HUD F4 面板：Page Cache (LRU/Clock) + VFS/ext4 + `/wt` Checkout + Capsicum 安全审计。

use crate::console::{HUD_MIN_HEIGHT, HUD_MIN_WIDTH, HudSurface};
use crate::fs::vfs::MountInfo;
use crate::user::cap::AuditEventKind;

use super::{
    ACCENT_AMBER, ACCENT_CYAN, ACCENT_GREEN, ACCENT_RED, ACCENT_TEAL, ACCENT_VIOLET, BG_CARD,
    BG_TRACK, BORDER_CARD, FG_BRIGHT, FG_MUTED, FG_PRIMARY, FOOTER_H, FsSecSnap, TOP_BAR_H,
    draw_bar, draw_card,
};

// ============================================================================
// F4 面板：Page Cache (LRU/Clock) + VFS/ext4 + `/wt` Workspace + Capsicum Security Audit
// ============================================================================

pub(super) fn draw_panel_fs_sec(fb: &mut HudSurface<'_>, f: &FsSecSnap) {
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

    // 1. 顶部双列：左 = Page Cache (LRU/Clock)，右 = VFS Mounts & /wt Workspace Engine
    let top_h = if bottom.saturating_sub(top) >= 620 { 252 } else { 204 };
    let left_w = (cw * 46) / 100;
    let right_x = cx + left_w + 10;
    let right_w = cw.saturating_sub(left_w + 10);

    // 左卡：Page Cache
    draw_card(
        fb,
        cx,
        top,
        left_w,
        top_h,
        "4 KiB Page Cache [C: Toggle LRU/Clock]",
        Some(format_args!("Policy: {}", f.pc.policy)),
    );

    let pm = f.pc.hit_rate_permille();
    let total_io = f.pc.hits.saturating_add(f.pc.misses);
    let mut py = top + 34;

    fb.draw_fmt_clipped(
        cx + 12,
        py,
        left_w.saturating_sub(24),
        FG_BRIGHT,
        Some(BG_CARD),
        format_args!(
            "Active Policy : {}   (Hit Rate: {}.{}%)",
            f.pc.policy,
            pm / 10,
            pm % 10
        ),
    );
    py += 24;

    // Hit / Miss 堆叠条
    let bar_w = left_w.saturating_sub(24);
    fb.draw_fmt_clipped(
        cx + 12,
        py,
        bar_w,
        FG_MUTED,
        Some(BG_CARD),
        format_args!("Hit / Miss Ratio (Hits={}  Misses={})", f.pc.hits, f.pc.misses),
    );
    py += 18;
    fb.fill_rect(cx + 12, py, bar_w, 16, BG_TRACK);
    if total_io > 0 {
        let hit_w = ((f.pc.hits.saturating_mul(bar_w as u64)) / total_io) as usize;
        let miss_w = bar_w.saturating_sub(hit_w);
        if hit_w > 0 {
            fb.fill_rect(cx + 12, py, hit_w, 16, ACCENT_GREEN);
        }
        if miss_w > 0 {
            fb.fill_rect(cx + 12 + hit_w, py, miss_w, 16, ACCENT_AMBER);
        }
    }
    fb.draw_rect_outline(cx + 12, py, bar_w, 16, BORDER_CARD);
    py += 26;

    // Cache 占用进度条
    fb.draw_fmt_clipped(
        cx + 12,
        py,
        bar_w,
        FG_MUTED,
        Some(BG_CARD),
        format_args!(
            "Occupancy: {}/{} pages ({} KiB) | Dirty: {}",
            f.pc.cached_pages,
            f.pc.capacity,
            f.pc.cached_pages * 4,
            f.pc.dirty_pages
        ),
    );
    py += 18;
    draw_bar(
        fb,
        cx + 12,
        py,
        bar_w,
        14,
        f.pc.cached_pages as u64,
        f.pc.capacity.max(1) as u64,
        ACCENT_CYAN,
    );
    py += 26;

    fb.draw_fmt_clipped(
        cx + 12,
        py,
        bar_w,
        FG_PRIMARY,
        Some(BG_CARD),
        format_args!(
            "Evictions: {}   |   Writebacks: {}   |   Dirty: {}",
            f.pc.evictions, f.pc.writebacks, f.pc.dirty_pages
        ),
    );

    // 右卡：VFS Mounts & /wt Workspace Engine
    draw_card(
        fb,
        right_x,
        top,
        right_w,
        top_h,
        "VFS Mounts & /wt Workspace Engine",
        Some(format_args!(
            "branches={} cas={}b/{}p",
            f.wt.active_checkouts, f.wt.cas_blobs, f.wt.cas_pages
        )),
    );

    let narrow = cw < 860;
    let mut my = top + 32;
    fb.draw_str_clipped(
        right_x + 12,
        my,
        right_w.saturating_sub(24),
        "MOUNTPOINT   TYPE     MODE  SOURCE",
        ACCENT_CYAN,
        Some(BG_CARD),
    );
    my += if narrow { 18 } else { 20 };
    let mount_step = if narrow { 17 } else { 19 };
    let mut shown_mounts: [Option<&MountInfo>; 5] = [None; 5];
    let mut shown_len = 0usize;
    for m in f.mounts.iter().take(5) {
        shown_mounts[shown_len] = Some(m);
        shown_len += 1;
    }
    if f.mounts.len() > 5
        && !shown_mounts[..shown_len]
            .iter()
            .any(|m| m.is_some_and(|x| x.mountpoint == "/wt"))
        && let Some(wt_m) = f.mounts.iter().find(|m| m.mountpoint == "/wt")
    {
        shown_mounts[4] = Some(wt_m);
    }
    for m in shown_mounts[..shown_len].iter().flatten() {
        if my + 16 > top.saturating_add(top_h).saturating_sub(4) {
            break;
        }
        fb.draw_fmt_clipped(
            right_x + 12,
            my,
            right_w.saturating_sub(24),
            if m.read_only { FG_PRIMARY } else { ACCENT_GREEN },
            Some(BG_CARD),
            format_args!(
                "{:<11}  {:<7}  {:<4}  {}",
                m.mountpoint,
                m.fs_type,
                if m.read_only { "RO" } else { "RW" },
                m.source
            ),
        );
        my += mount_step;
    }

    my += if narrow { 5 } else { 6 };
    if my + 24 < top.saturating_add(top_h) {
        fb.draw_hline(right_x + 10, my, right_w.saturating_sub(20), BORDER_CARD);
        my += if narrow { 7 } else { 8 };
        fb.draw_fmt_clipped(
            right_x + 12,
            my,
            right_w.saturating_sub(24),
            ACCENT_AMBER,
            Some(BG_CARD),
            format_args!(
                "Workspace: branches={} commits={} forks={} rewinds={} applies={}",
                f.wt.active_checkouts,
                f.wt.total_snaps,
                f.wt.total_forks,
                f.wt.total_rewinds,
                f.wt.total_applies
            ),
        );
        my += if narrow { 18 } else { 20 };
        if my + 16 <= top.saturating_add(top_h).saturating_sub(4) {
            fb.draw_fmt_clipped(
                right_x + 12,
                my,
                right_w.saturating_sub(24),
                ACCENT_CYAN,
                Some(BG_CARD),
                format_args!(
                    "CAS={}b/{}p dedup={} ({}p saved) | Mem={}p Trash={}",
                    f.wt.cas_blobs,
                    f.wt.cas_pages,
                    f.wt.cas_dedup_hits,
                    f.wt.cas_dedup_saved_pages,
                    f.wt.mem_tier_pages,
                    f.wt.trash_pending,
                ),
            );
        }
    }

    // 2. 底部卡片：64-Entry Capsicum & Ring 3 User-Fault 安全审计环形缓冲
    let aud_y = top + top_h + 10;
    let aud_h = bottom.saturating_sub(aud_y);
    if aud_h < 72 {
        return;
    }
    draw_card(
        fb,
        cx,
        aud_y,
        cw,
        aud_h,
        "Capsicum Capability FD & Ring 3 Fault Security Audit Ring (64-Entry)",
        Some(format_args!(
            "Tot={} | Drv={} Rev={} | EACCES={} ECAP={} EREV={} | Flt={}",
            f.audit_st.total_events,
            f.audit_st.derives,
            f.audit_st.revokes,
            f.audit_st.cap_denials,
            f.audit_st.cap_mode_denials,
            f.audit_st.revoked_denials,
            f.audit_st.user_faults,
        )),
    );

    // M7/M8a AI-Native Checkout & 安全拦截紧凑摘要行（严格适配 1280x800 与 640x480 窄屏零溢出）
    let wt_y = aud_y + 29;
    if cw >= 860 {
        fb.draw_fmt_clipped(
            cx + 12,
            wt_y,
            cw.saturating_sub(24),
            ACCENT_TEAL,
            Some(BG_CARD),
            format_args!(
                "Checkouts: active={} snaps={} fence={} trash={} (mem={}p) | Denials: capmode={} secret={} quota={} conflict={} role={} net={}",
                f.wt.active_checkouts,
                f.wt.total_snaps,
                f.wt.fence_masks,
                f.wt.trash_pending,
                f.wt.mem_tier_pages,
                f.audit_st.cap_mode_denials,
                f.audit_st.secret_denials,
                f.audit_st.quota_denials,
                f.audit_st.conflict_denials,
                f.audit_st.role_denials,
                f.audit_st.net_denials,
            ),
        );
    } else {
        fb.draw_fmt_clipped(
            cx + 12,
            wt_y,
            cw.saturating_sub(24),
            ACCENT_TEAL,
            Some(BG_CARD),
            format_args!(
                "WT: a={} s={} f={} t={} | Deny: cap={} sec={} qta={} cnf={} rol={} net={}",
                f.wt.active_checkouts,
                f.wt.total_snaps,
                f.wt.fence_masks,
                f.wt.trash_pending,
                f.audit_st.cap_mode_denials,
                f.audit_st.secret_denials,
                f.audit_st.quota_denials,
                f.audit_st.conflict_denials,
                f.audit_st.role_denials,
                f.audit_st.net_denials,
            ),
        );
    }

    let th_y = aud_y + 47;
    fb.draw_str_clipped(
        cx + 12,
        th_y,
        cw.saturating_sub(24),
        "SEQ   TICK    PID   EVENT         FD   RIGHTS   DETAIL",
        ACCENT_CYAN,
        Some(BG_CARD),
    );
    fb.draw_hline(cx + 10, th_y + 18, cw.saturating_sub(20), BORDER_CARD);

    if f.audit_events.is_empty() {
        fb.draw_str_clipped(
            cx + 12,
            th_y + 28,
            cw.saturating_sub(24),
            "(No security audit events yet — run 'demo agent', 'demo contracts' or 'demo net' in shell)",
            FG_MUTED,
            Some(BG_CARD),
        );
        return;
    }

    let row_h = 20usize;
    let max_rows = aud_h.saturating_sub(76) / row_h;
    let start = f.audit_events.len().saturating_sub(max_rows);
    for (idx, ev) in f.audit_events[start..].iter().enumerate() {
        let ry = th_y + 22 + idx * row_h;
        if ry + 16 > aud_y.saturating_add(aud_h).saturating_sub(4) {
            break;
        }
        let col = match ev.kind {
            AuditEventKind::CapDerive => ACCENT_GREEN,
            AuditEventKind::CapRevoke => ACCENT_CYAN,
            AuditEventKind::CapModeEnter => ACCENT_VIOLET,
            AuditEventKind::CapDenied | AuditEventKind::ConflictDenied => ACCENT_AMBER,
            AuditEventKind::CapRevokedDenied
            | AuditEventKind::CapModeDenied
            | AuditEventKind::SecretDenied
            | AuditEventKind::MemQuotaDenied
            | AuditEventKind::RoleEscalationDenied
            | AuditEventKind::NetDenied
            | AuditEventKind::UserFault
            | AuditEventKind::SysretBlocked => ACCENT_RED,
        };
        if ev.kind == AuditEventKind::UserFault
            || ev.kind == AuditEventKind::SysretBlocked
            || (ev.kind == AuditEventKind::MemQuotaDenied && ev.fault_va != 0)
        {
            fb.draw_fmt_clipped(
                cx + 12,
                ry,
                cw.saturating_sub(24),
                col,
                Some(BG_CARD),
                format_args!(
                    "{:3}   {:5}   {:3}   {:<12}  --   ------   {} (va={:#x} rip={:#x})",
                    ev.seq, ev.tick, ev.pid, ev.kind.label(), ev.detail, ev.fault_va, ev.fault_rip
                ),
            );
        } else if matches!(
            ev.kind,
            AuditEventKind::CapModeEnter
                | AuditEventKind::CapModeDenied
                | AuditEventKind::SecretDenied
                | AuditEventKind::MemQuotaDenied
                | AuditEventKind::RoleEscalationDenied
                | AuditEventKind::ConflictDenied
                | AuditEventKind::NetDenied
        ) {
            fb.draw_fmt_clipped(
                cx + 12,
                ry,
                cw.saturating_sub(24),
                col,
                Some(BG_CARD),
                format_args!(
                    "{:3}   {:5}   {:3}   {:<12}  --   ------   {}",
                    ev.seq, ev.tick, ev.pid, ev.kind.label(), ev.detail
                ),
            );
        } else {
            fb.draw_fmt_clipped(
                cx + 12,
                ry,
                cw.saturating_sub(24),
                col,
                Some(BG_CARD),
                format_args!(
                    "{:3}   {:5}   {:3}   {:<12}  {:2}   {}   {} (req={} tok={})",
                    ev.seq,
                    ev.tick,
                    ev.pid,
                    ev.kind.label(),
                    ev.fd,
                    ev.rights,
                    ev.detail,
                    ev.req_rights,
                    ev.token_id
                ),
            );
        }
    }
}
