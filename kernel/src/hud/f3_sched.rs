//! HUD F3 面板：EEVDF / MLFQ / RR Trace Gantt Chart + Live Task Table + SMP + Mars Pathfinder PIP。

use crate::console::{HUD_MIN_HEIGHT, HUD_MIN_WIDTH, HudSurface};
use crate::font::FONT_WIDTH;
#[cfg(feature = "qemu-test")]
use crate::sched;
use crate::sched::eevdf::SYSTEM_COORD_GROUP;
use crate::sched::task::{TaskSnapshot, TaskState, Tid};
use crate::sched::trace::{SchedPolicy, SchedReason};
use crate::sched::{CpuSchedSnapshot, DomainSchedHudSummary, SchedStatus};

use super::{
    ACCENT_AMBER, ACCENT_CYAN, ACCENT_GREEN, ACCENT_RED, ACCENT_TEAL, ACCENT_VIOLET, BG_BADGE_OFF,
    BG_CARD, BG_HEADER, BG_TAB_ACTIVE, BG_TAB_IDLE, BG_TRACK, BORDER_ACCENT, BORDER_CARD,
    FG_BRIGHT, FG_DIM, FG_MUTED, FG_PRIMARY, FOOTER_H, GANTT_PALETTE, GanttPrep, PipCompareRecord,
    TOP_BAR_H, draw_card,
};

// ============================================================================
// F3 面板：EEVDF / MLFQ / RR Trace Gantt Chart + Live Task Table + PIP
// ============================================================================

/// 640×480 窄屏下 F3 Live Task Table 单行可用最大字符宽：`((640 - 24) - 24) / 8 = 74`。
const NARROW_TASK_ROW_MAX_CHARS: usize = 74;
/// 窄屏（`cw < 840`）F3 Live Task Table 固定 72 列头（`576px <= 592px`），保证 `TICKS` 与 `SWITCHES` 完整可见。
const NARROW_TASK_HEADER: &str =
    " TID NAME      STATE      PRIO  Q         VRT        VDL  TICKS SWITCHES";

const _: () = {
    assert!(NARROW_TASK_HEADER.len() == 72);
    assert!(NARROW_TASK_HEADER.len() <= NARROW_TASK_ROW_MAX_CHARS);
};

#[inline]
const fn decimal_digits_u64(mut v: u64) -> usize {
    let mut digits = 1usize;
    while v >= 10 {
        v /= 10;
        digits += 1;
    }
    digits
}

/// 零堆分配定宽紧凑无符号整数格式化器（要求 `width >= 4`）：
/// - 若十进制位数 `<= width`，右对齐输出精确十进制值；
/// - 若超出 `width`，按 SI 千进位（`k`/`M`/`G`/`T`/`P`/`E`）紧凑缩放并右对齐至恰好 `width` 字符，
///   保证任意 `u64`（含 `u64::MAX`）均不撑破 640px 窄屏单行宽度上限。
struct CompactU64 {
    val: u64,
    width: usize,
}

impl CompactU64 {
    #[inline]
    const fn new(val: u64, width: usize) -> Self {
        Self { val, width }
    }
}

impl core::fmt::Display for CompactU64 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let w = self.width;
        if decimal_digits_u64(self.val) <= w {
            return write!(f, "{:>width$}", self.val, width = w);
        }

        const UNITS: &[(u64, char)] = &[
            (1_000, 'k'),
            (1_000_000, 'M'),
            (1_000_000_000, 'G'),
            (1_000_000_000_000, 'T'),
            (1_000_000_000_000_000, 'P'),
            (1_000_000_000_000_000_000, 'E'),
        ];

        let max_num_digits = w.saturating_sub(1);
        for &(div, suffix) in UNITS {
            let scaled = self.val / div;
            if decimal_digits_u64(scaled) <= max_num_digits {
                return write!(f, "{:>num_w$}{}", scaled, suffix, num_w = max_num_digits);
            }
        }
        write!(
            f,
            "{:>num_w$}E",
            self.val / 1_000_000_000_000_000_000,
            num_w = max_num_digits
        )
    }
}

/// 零堆分配格式化窄屏 F3 任务表数据行（严格定宽 72 字符 `<= 74` 字符，最右侧 `SWITCHES` 绝不截断）。
#[inline]
#[allow(clippy::too_many_arguments)]
fn fmt_narrow_task_fields(
    f: &mut impl core::fmt::Write,
    tid: Tid,
    name: &str,
    state_label: &str,
    base_prio: u8,
    effective_prio: u8,
    mlfq_level: u8,
    vruntime: u64,
    vdeadline: u64,
    ticks_run: u64,
    switches: u64,
) -> core::fmt::Result {
    write!(
        f,
        "{} {:<9.9} {:<8.8} {:3}/{:<3} Q{} {} {} {} {}",
        CompactU64::new(tid as u64, 4),
        name,
        state_label,
        base_prio,
        effective_prio,
        mlfq_level.min(9),
        CompactU64::new(vruntime, 10),
        CompactU64::new(vdeadline, 10),
        CompactU64::new(ticks_run, 6),
        CompactU64::new(switches, 8),
    )
}

struct NarrowTaskRow<'a>(&'a TaskSnapshot);

impl core::fmt::Display for NarrowTaskRow<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let t = self.0;
        fmt_narrow_task_fields(
            f,
            t.tid,
            t.name(),
            t.state.short_label(),
            t.base_prio,
            t.effective_prio,
            t.mlfq_level,
            t.vruntime,
            t.vdeadline,
            t.ticks_run,
            t.switches,
        )
    }
}

/// 冒烟自检辅助：核验窄屏 F3 任务表在常规与极大值（`u32::MAX`/`u64::MAX`/`u8::MAX`）下均严格满足 `len <= 74` 且 `SWITCHES` 无截断。
#[cfg(feature = "qemu-test")]
pub fn verify_narrow_task_row_bounds() {
    use core::fmt::Write as _;

    struct FixedBuf {
        buf: [u8; 96],
        len: usize,
    }
    impl FixedBuf {
        const fn new() -> Self {
            Self {
                buf: [0; 96],
                len: 0,
            }
        }
        fn as_str(&self) -> &str {
            core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
        }
    }
    impl core::fmt::Write for FixedBuf {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            for &b in s.as_bytes() {
                if self.len < self.buf.len() {
                    self.buf[self.len] = b;
                    self.len += 1;
                }
            }
            Ok(())
        }
    }

    let cases: &[(Tid, &str, &str, u8, u8, u8, u64, u64, u64, u64, &str)] = &[
        (0, "idle", "Ready", 0, 0, 0, 0, 0, 0, 0, "       0"),
        (
            1,
            "shell_very_long_name",
            "Sleeping",
            10,
            60,
            3,
            9_999_999_999,
            10_000_000_000,
            1_234_567,
            123_456_789,
            " 123456k",
        ),
        (
            u32::MAX,
            "extreme_overflow_task",
            "Sleeping",
            u8::MAX,
            u8::MAX,
            u8::MAX,
            u64::MAX,
            u64::MAX,
            u64::MAX,
            u64::MAX,
            "  18446P",
        ),
    ];

    for &(tid, name, state, bp, ep, q, vrt, vdl, ticks, sw, expected_sw) in cases {
        let mut line = FixedBuf::new();
        fmt_narrow_task_fields(&mut line, tid, name, state, bp, ep, q, vrt, vdl, ticks, sw)
            .expect("format narrow F3 task row");
        let s = line.as_str();
        let chars = s.chars().count();
        assert!(
            chars <= NARROW_TASK_ROW_MAX_CHARS,
            "narrow F3 task row exceeded 74 chars: len={} row='{}'",
            chars,
            s
        );
        assert_eq!(chars, NARROW_TASK_HEADER.len(), "narrow F3 row column misalignment");
        assert!(
            s.ends_with(expected_sw),
            "narrow F3 SWITCHES column mismatch/clipped: got '{}' expected suffix '{}'",
            s,
            expected_sw
        );
    }

    // 同时核验真实运行态所有任务快照
    for t in sched::task_snapshots() {
        let mut line = FixedBuf::new();
        let _ = write!(&mut line, "{}", NarrowTaskRow(&t));
        let chars = line.as_str().chars().count();
        assert!(
            chars <= NARROW_TASK_ROW_MAX_CHARS,
            "live narrow F3 task row exceeded 74 chars: len={}",
            chars
        );
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn draw_panel_sched(
    fb: &mut HudSurface<'_>,
    st: &SchedStatus,
    tasks: &[TaskSnapshot],
    cpus: &[CpuSchedSnapshot],
    dom_cpu: &DomainSchedHudSummary,
    gantt: &GanttPrep,
    pip: Option<PipCompareRecord>,
    pip_err: Option<&'static str>,
) {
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

    // 1. 顶部调度策略控制 + PIP 对比条
    let top_h = 74usize;
    let left_w = (cw * 54) / 100;
    let right_x = cx + left_w + 10;
    let right_w = cw.saturating_sub(left_w + 10);

    // 左卡：Active Policy & Hot-Switch
    fb.fill_rect(cx, top, left_w, top_h, BG_CARD);
    fb.draw_rect_outline(cx, top, left_w, top_h, BORDER_CARD);
    fb.fill_rect(cx, top, 3, top_h, ACCENT_CYAN);
    fb.draw_fmt_clipped(
        cx + 10,
        top + 6,
        left_w.saturating_sub(20),
        FG_BRIGHT,
        Some(BG_CARD),
        format_args!(
            "Active Policy: {}  |  Switches: {}  |  AvgVrt: {}",
            st.policy, st.total_switches, st.avg_vruntime
        ),
    );
    // 策略按钮标签
    let pols = [
        ("[1] RR", SchedPolicy::Rr),
        ("[2] MLFQ", SchedPolicy::Mlfq),
        ("[3] EEVDF", SchedPolicy::Eevdf),
    ];
    let mut bx = cx + 10;
    for &(label, p) in &pols {
        let bw = label.len() * FONT_WIDTH + 16;
        if bx.saturating_add(bw) > cx.saturating_add(left_w).saturating_sub(6) {
            break;
        }
        let active = st.policy == p;
        let bg = if active { BG_TAB_ACTIVE } else { BG_TAB_IDLE };
        let fg = if active { FG_BRIGHT } else { FG_MUTED };
        fb.fill_rect(bx, top + 28, bw, 20, bg);
        fb.draw_rect_outline(bx, top + 28, bw, 20, if active { BORDER_ACCENT } else { BORDER_CARD });
        fb.draw_str_clipped(bx + 8, top + 30, bw.saturating_sub(10), label, fg, Some(bg));
        bx += bw + 8;
    }
    fb.draw_fmt_clipped(
        cx + 10,
        top + 53,
        left_w.saturating_sub(20),
        FG_MUTED,
        Some(BG_CARD),
        format_args!(
            "Trace Ring: {}/{} ({} total | preempts={} boosts={} pip={}/{})",
            st.trace.buffered,
            st.trace.capacity,
            st.trace.total_events,
            st.trace.tick_preempts,
            st.trace.mlfq_boosts,
            st.trace.pip_inherits,
            st.trace.pip_restores,
        ),
    );

    // 右卡：Mars Pathfinder PIP Compare
    fb.fill_rect(right_x, top, right_w, top_h, BG_CARD);
    fb.draw_rect_outline(right_x, top, right_w, top_h, BORDER_CARD);
    fb.fill_rect(right_x, top, 3, top_h, ACCENT_AMBER);
    fb.draw_str_clipped(
        right_x + 10,
        top + 6,
        right_w.saturating_sub(20),
        "Mars Pathfinder PIP Compare (20t Trial)  [Press P]",
        ACCENT_AMBER,
        Some(BG_CARD),
    );
    if let Some(err_msg) = pip_err {
        fb.draw_fmt_clipped(
            right_x + 10,
            top + 30,
            right_w.saturating_sub(20),
            ACCENT_RED,
            Some(BG_CARD),
            format_args!("PIP trial skipped: {}", err_msg),
        );
        fb.draw_str_clipped(
            right_x + 10,
            top + 50,
            right_w.saturating_sub(20),
            "Scheduler state & priority restored safely",
            FG_MUTED,
            Some(BG_CARD),
        );
    } else if let Some(rec) = pip {
        let ratio_x10 = if rec.on.high_wait_ticks > 0 {
            (rec.off.high_wait_ticks * 10) / rec.on.high_wait_ticks
        } else {
            rec.off.high_wait_ticks * 10
        };
        fb.draw_fmt_clipped(
            right_x + 10,
            top + 28,
            right_w.saturating_sub(20),
            ACCENT_RED,
            Some(BG_CARD),
            format_args!(
                "PIP OFF: wait={} ticks ({}ms, {} cyc)",
                rec.off.high_wait_ticks,
                rec.off.high_wait_ticks * 10,
                rec.off.high_wait_cycles
            ),
        );
        fb.draw_fmt_clipped(
            right_x + 10,
            top + 50,
            right_w.saturating_sub(20),
            ACCENT_GREEN,
            Some(BG_CARD),
            format_args!(
                "PIP ON : wait={} ticks ({}ms) | ~{}.{}x faster ({})",
                rec.on.high_wait_ticks,
                rec.on.high_wait_ticks * 10,
                ratio_x10 / 10,
                ratio_x10 % 10,
                rec.policy.short_name()
            ),
        );
    } else {
        fb.draw_str_clipped(
            right_x + 10,
            top + 30,
            right_w.saturating_sub(20),
            "Press [P] to trigger live PIP OFF vs ON trial",
            FG_MUTED,
            Some(BG_CARD),
        );
        fb.draw_fmt_clipped(
            right_x + 10,
            top + 50,
            right_w.saturating_sub(20),
            FG_DIM,
            Some(BG_CARD),
            format_args!(
                "RtMutex PIP={} | Global inherits={} restores={}",
                if st.pip_enabled { "ON" } else { "OFF" },
                st.trace.pip_inherits,
                st.trace.pip_restores
            ),
        );
    }

    // 1.5 多核 SMP 每 CPU 实时状态条（兼容 1280x800 4 核卡片与 640x480 紧凑视图，零重叠）
    let smp_y = top + top_h + 8;
    let narrow_smp = cw < 840;
    let smp_h = if narrow_smp { 38usize } else { 48usize };
    fb.fill_rect(cx, smp_y, cw, smp_h, BG_CARD);
    fb.draw_rect_outline(cx, smp_y, cw, smp_h, BORDER_CARD);
    fb.fill_rect(cx, smp_y, 3, smp_h, ACCENT_TEAL);

    let shown_cpus = cpus.len().min(4).max(1);
    if narrow_smp {
        let cell_w = cw.saturating_sub(14) / shown_cpus;
        for (i, c) in cpus.iter().take(shown_cpus).enumerate() {
            let sx = cx + 8 + i * cell_w;
            let sw = cell_w.saturating_sub(4);
            let fg = if !c.online {
                FG_DIM
            } else if !c.running_is_idle {
                ACCENT_GREEN
            } else {
                FG_MUTED
            };
            fb.draw_fmt_clipped(
                sx,
                smp_y + 4,
                sw,
                fg,
                Some(BG_CARD),
                format_args!("C{}:T{} {}%", c.cpu_id, c.running_tid, c.util_pct()),
            );
            fb.draw_fmt_clipped(
                sx,
                smp_y + 20,
                sw,
                FG_DIM,
                Some(BG_CARD),
                format_args!("sw:{} r:{}", c.switches, c.ipi_resched),
            );
        }
    } else {
        let hdr_w = 112usize;
        let online_n = cpus.iter().filter(|c| c.online).count();
        fb.draw_fmt_clipped(
            cx + 10,
            smp_y + 6,
            hdr_w.saturating_sub(10),
            ACCENT_TEAL,
            Some(BG_CARD),
            format_args!("SMP {}/{} CPUs", online_n, cpus.len()),
        );
        fb.draw_fmt_clipped(
            cx + 10,
            smp_y + 26,
            hdr_w.saturating_sub(10),
            FG_DIM,
            Some(BG_CARD),
            format_args!(
                "IPI r:{}",
                cpus.iter().map(|c| c.ipi_resched).sum::<u64>()
            ),
        );
        let strip_x = cx + hdr_w + 4;
        let strip_w = cw.saturating_sub(hdr_w + 12);
        let gap = 6usize;
        let cell_w = strip_w.saturating_sub(gap * shown_cpus.saturating_sub(1)) / shown_cpus;
        for (i, c) in cpus.iter().take(shown_cpus).enumerate() {
            let sx = strip_x + i * (cell_w + gap);
            let bg = if !c.online {
                BG_BADGE_OFF
            } else if !c.running_is_idle {
                BG_HEADER
            } else {
                BG_TRACK
            };
            let bdr = if !c.online {
                BORDER_CARD
            } else if !c.running_is_idle {
                ACCENT_GREEN
            } else {
                BORDER_CARD
            };
            let title_fg = if !c.online {
                FG_DIM
            } else if !c.running_is_idle {
                ACCENT_GREEN
            } else {
                FG_PRIMARY
            };
            fb.fill_rect(sx, smp_y + 4, cell_w, smp_h.saturating_sub(8), bg);
            fb.draw_rect_outline(sx, smp_y + 4, cell_w, smp_h.saturating_sub(8), bdr);
            fb.draw_fmt_clipped(
                sx + 6,
                smp_y + 7,
                cell_w.saturating_sub(10),
                title_fg,
                Some(bg),
                format_args!(
                    "CPU{} T{}:{:<9.9} {:>3}%",
                    c.cpu_id,
                    c.running_tid,
                    c.running_name(),
                    c.util_pct()
                ),
            );
            fb.draw_fmt_clipped(
                sx + 6,
                smp_y + 24,
                cell_w.saturating_sub(10),
                FG_MUTED,
                Some(bg),
                format_args!(
                    "sw:{} tlb:{} rsch:{}",
                    c.switches, c.ipi_tlb, c.ipi_resched
                ),
            );
        }
    }

    // 1.75 紧凑 Execution Domain CPU Share 区块（锁外采样、零堆分配、保持 IF=1 渲染契约）
    let dom_y = smp_y + smp_h + 6;
    let dom_h = if narrow_smp { 34usize } else { 44usize };
    fb.fill_rect(cx, dom_y, cw, dom_h, BG_CARD);
    fb.draw_rect_outline(cx, dom_y, cw, dom_h, BORDER_CARD);
    fb.fill_rect(cx, dom_y, 3, dom_h, ACCENT_VIOLET);

    let mode_tag = if dom_cpu.hierarchical_sched {
        "STRIDE+EEVDF"
    } else {
        "FLAT-EEVDF"
    };
    let acct_tag = if dom_cpu.accounting_enabled { "ON" } else { "OFF" };
    let total_rt = dom_cpu.total_runtime_cycles.max(1);

    if narrow_smp {
        fb.draw_fmt_clipped(
            cx + 8,
            dom_y + 3,
            cw.saturating_sub(14),
            ACCENT_VIOLET,
            Some(BG_CARD),
            format_args!(
                "Domain Share [{}|ACCT:{}] doms={} pip:{}/{}",
                mode_tag, acct_tag, dom_cpu.active_user_domains, dom_cpu.pip_inherits, dom_cpu.pip_restores
            ),
        );
        let shown = dom_cpu.len.min(3).max(1);
        let cell_w = cw.saturating_sub(14) / shown;
        for i in 0..dom_cpu.len.min(3) {
            let e = &dom_cpu.entries[i];
            let pct = ((e.runtime_cycles as u128).saturating_mul(100) / (total_rt as u128)) as u64;
            let sx = cx + 8 + i * cell_w;
            let sw = cell_w.saturating_sub(4);
            let fg = if !e.is_system_group && !e.frozen {
                ACCENT_CYAN
            } else {
                FG_PRIMARY
            };
            if e.is_system_group {
                let lbl = if e.slot_idx as usize == SYSTEM_COORD_GROUP {
                    "COORD"
                } else {
                    "DFLT"
                };
                fb.draw_fmt_clipped(
                    sx,
                    dom_y + 18,
                    sw,
                    fg,
                    Some(BG_CARD),
                    format_args!("{}:w{} r{} {}%", lbl, e.weight, e.runnable_count, pct),
                );
            } else {
                fb.draw_fmt_clipped(
                    sx,
                    dom_y + 18,
                    sw,
                    fg,
                    Some(BG_CARD),
                    format_args!(
                        "D#{}:w{} r{} {}% p{}",
                        e.domain_id, e.weight, e.runnable_count, pct, e.pip_boost_events
                    ),
                );
            }
        }
    } else {
        let hdr_w = 248usize;
        fb.draw_fmt_clipped(
            cx + 10,
            dom_y + 5,
            hdr_w.saturating_sub(10),
            ACCENT_VIOLET,
            Some(BG_CARD),
            format_args!("Domain CPU Share [{}]", mode_tag),
        );
        fb.draw_fmt_clipped(
            cx + 10,
            dom_y + 23,
            hdr_w.saturating_sub(10),
            FG_MUTED,
            Some(BG_CARD),
            format_args!(
                "ACCT:{} doms:{} PIP:{}/{}",
                acct_tag, dom_cpu.active_user_domains, dom_cpu.pip_inherits, dom_cpu.pip_restores
            ),
        );
        let strip_x = cx + hdr_w + 6;
        let strip_w = cw.saturating_sub(hdr_w + 14);
        let shown = dom_cpu.len.min(4).max(1);
        let gap = 6usize;
        let cell_w = strip_w.saturating_sub(gap * shown.saturating_sub(1)) / shown;
        for i in 0..dom_cpu.len.min(4) {
            let e = &dom_cpu.entries[i];
            let pct = ((e.runtime_cycles as u128).saturating_mul(100) / (total_rt as u128)) as u64;
            let sx = strip_x + i * (cell_w + gap);
            let bg = if !e.is_system_group && !e.frozen {
                BG_HEADER
            } else {
                BG_TRACK
            };
            let bdr = if !e.is_system_group && !e.frozen {
                ACCENT_VIOLET
            } else {
                BORDER_CARD
            };
            let title_fg = if !e.is_system_group && !e.frozen {
                ACCENT_CYAN
            } else if e.frozen {
                FG_DIM
            } else {
                FG_PRIMARY
            };
            fb.fill_rect(sx, dom_y + 4, cell_w, dom_h.saturating_sub(8), bg);
            fb.draw_rect_outline(sx, dom_y + 4, cell_w, dom_h.saturating_sub(8), bdr);
            if e.is_system_group {
                let lbl = if e.slot_idx as usize == SYSTEM_COORD_GROUP {
                    "COORD"
                } else {
                    "DEFAULT"
                };
                fb.draw_fmt_clipped(
                    sx + 6,
                    dom_y + 6,
                    cell_w.saturating_sub(10),
                    title_fg,
                    Some(bg),
                    format_args!("{} w:{} {:>3}%", lbl, e.weight, pct),
                );
            } else {
                fb.draw_fmt_clipped(
                    sx + 6,
                    dom_y + 6,
                    cell_w.saturating_sub(10),
                    title_fg,
                    Some(bg),
                    format_args!(
                        "Dom#{} w:{} {:>3}%{}",
                        e.domain_id,
                        e.weight,
                        pct,
                        if e.frozen { " [F]" } else { "" }
                    ),
                );
            }
            fb.draw_fmt_clipped(
                sx + 6,
                dom_y + 22,
                cell_w.saturating_sub(10),
                FG_MUTED,
                Some(bg),
                format_args!(
                    "run:{}/{} sw:{} pip:{}",
                    e.runnable_count, e.running_count, e.context_switches, e.pip_boost_events
                ),
            );
        }
    }

    // 2. 中部卡片：直接消费锁外预采集的跟踪环数据，在统一单调 TSC 坐标轴上绘制 CPU 切片与 PIP/Boost 事件
    let gantt_y = dom_y + dom_h + 6;
    let gantt_h = if bottom.saturating_sub(gantt_y) >= 380 {
        196
    } else {
        122
    };
    draw_card(
        fb,
        cx,
        gantt_y,
        cw,
        gantt_h,
        "Scheduler Timeline Gantt (Unified Monotonic TSC Axis)",
        Some(format_args!(
            "{} events / {} switches | Slices & PIP/Boost aligned on TSC",
            gantt.total_events,
            gantt.switches.len()
        )),
    );

    draw_gantt_body(
        fb,
        cx + 12,
        gantt_y + 32,
        cw.saturating_sub(24),
        gantt_h.saturating_sub(40),
        tasks,
        gantt,
    );

    // 3. 底部卡片：实时任务表 (`sched::task_snapshots()`)
    let tbl_y = gantt_y + gantt_h + 10;
    let tbl_h = bottom.saturating_sub(tbl_y);
    if tbl_h < 64 {
        return;
    }
    let narrow_tbl = cw < 840;
    if narrow_tbl {
        draw_card(
            fb,
            cx,
            tbl_y,
            cw,
            tbl_h,
            "Live Task Table",
            Some(format_args!(
                "n={} run={} rt={} slp={}",
                st.total_tasks, st.runnable_normal, st.runnable_rt, st.sleeping
            )),
        );
    } else {
        draw_card(
            fb,
            cx,
            tbl_y,
            cw,
            tbl_h,
            "Live Task Table (sched::task_snapshots)",
            Some(format_args!(
                "tasks={} | runnable_norm={} | runnable_rt={} | sleeping={}",
                st.total_tasks, st.runnable_normal, st.runnable_rt, st.sleeping
            )),
        );
    }

    let th_y = tbl_y + 30;
    let tbl_header = if narrow_tbl {
        // 72 chars = 576px <= 592px (74 chars) available inside 640x480 card: keeps TICKS and SWITCHES unclipped
        NARROW_TASK_HEADER
    } else {
        "TID   NAME             STATE      PRIO(B/E)  MLFQ   VRUNTIME       VDEADLINE      TICKS    SWITCHES"
    };
    fb.draw_str_clipped(
        cx + 12,
        th_y,
        cw.saturating_sub(24),
        tbl_header,
        ACCENT_CYAN,
        Some(BG_CARD),
    );
    fb.draw_hline(cx + 10, th_y + 18, cw.saturating_sub(20), BORDER_CARD);

    let row_h = 20usize;
    for (idx, t) in tasks.iter().enumerate() {
        let ry = th_y + 22 + idx * row_h;
        if ry + 16 > tbl_y.saturating_add(tbl_h).saturating_sub(6) {
            break;
        }
        let col = if t.state == TaskState::Running || t.tid == st.current_tid {
            ACCENT_GREEN
        } else if t.effective_prio > t.base_prio {
            ACCENT_AMBER
        } else {
            FG_PRIMARY
        };
        if narrow_tbl {
            fb.draw_fmt_clipped(
                cx + 12,
                ry,
                cw.saturating_sub(24),
                col,
                Some(BG_CARD),
                format_args!("{}", NarrowTaskRow(t)),
            );
        } else {
            fb.draw_fmt_clipped(
                cx + 12,
                ry,
                cw.saturating_sub(24),
                col,
                Some(BG_CARD),
                format_args!(
                    "{:3}   {:<15.15}  {:<9}  {:2}/{:<2}       Q{}     {:12}   {:12}   {:6}   {:8}",
                    t.tid,
                    t.name(),
                    t.state.short_label(),
                    t.base_prio,
                    t.effective_prio,
                    t.mlfq_level,
                    t.vruntime,
                    t.vdeadline,
                    t.ticks_run,
                    t.switches,
                ),
            );
        }
    }
}

/// 将单调 TSC 时间戳精确映射至甘特图横轴像素坐标（128 位无溢出定点运算）。
#[inline]
fn tsc_to_x(tsc: u64, t_min: u64, tsc_span: u64, chart_x: usize, chart_w: usize) -> usize {
    let rel = tsc.saturating_sub(t_min).min(tsc_span);
    let px = (((rel as u128).saturating_mul(chart_w as u128)) / (tsc_span.max(1) as u128)) as usize;
    chart_x.saturating_add(px.min(chart_w))
}

fn draw_gantt_body(
    fb: &mut HudSurface<'_>,
    x: usize,
    y: usize,
    w: usize,
    h: usize,
    tasks: &[TaskSnapshot],
    gantt: &GanttPrep,
) {
    if gantt.switches.is_empty() {
        fb.draw_str_clipped(
            x,
            y + 12,
            w,
            "(no switch events recorded in trace ring yet)",
            FG_MUTED,
            Some(BG_CARD),
        );
        return;
    }

    let window = &gantt.switches;
    let n = window.len();
    let lane_count = gantt.lane_count;
    let lane_tids = &gantt.lane_tids[..lane_count];

    let label_w = if w < 640 { 112usize } else { 132usize };
    let chart_x = x + label_w;
    let chart_w = w.saturating_sub(label_w + 8);
    if chart_w < 64 {
        return;
    }

    let t_min = gantt.t_min;
    let t_max = gantt.t_max;
    let tsc_span = t_max.saturating_sub(t_min).max(1);
    let chart_end = chart_x.saturating_add(chart_w);

    // 顶部聚合总览时间轴（18px 高）
    fb.draw_str_clipped(
        x,
        y + 1,
        label_w.saturating_sub(6),
        "ALL CPU SLICES",
        ACCENT_CYAN,
        Some(BG_CARD),
    );
    fb.fill_rect(chart_x, y, chart_w, 18, BG_TRACK);
    fb.draw_rect_outline(chart_x, y, chart_w, 18, BORDER_CARD);

    // 泳道参数
    let lanes_top = y + 26;
    let avail_lanes_h = h.saturating_sub(50);
    let lane_h = (avail_lanes_h / lane_count.max(1)).clamp(16, 28);

    // 画每个泳道底轨和标签
    for (li, &tid) in lane_tids.iter().enumerate() {
        let ly = lanes_top + li * lane_h;
        let col = GANTT_PALETTE[li % GANTT_PALETTE.len()];
        let name = tasks
            .iter()
            .find(|t| t.tid == tid)
            .map(|t| t.name())
            .unwrap_or("exited");
        fb.fill_rect(x, ly + 4, 6, 10, col);
        fb.draw_fmt_clipped(
            x + 10,
            ly + 1,
            label_w.saturating_sub(14),
            FG_PRIMARY,
            Some(BG_CARD),
            format_args!("T{:<2} {:.9}", tid, name),
        );
        fb.fill_rect(
            chart_x,
            ly + 2,
            chart_w,
            lane_h.saturating_sub(6).max(8),
            BG_TRACK,
        );
    }

    // 严格按统一单调 TSC 时间轴渲染每次派发的实际运行区间 [ev[i].tsc, ev[i+1].tsc]
    for i in 0..n {
        let ev = window[i];
        let seg_t0 = ev.tsc;
        let seg_t1 = if i + 1 < n {
            window[i + 1].tsc.max(seg_t0)
        } else {
            t_max.max(seg_t0)
        };
        let x0 = tsc_to_x(seg_t0, t_min, tsc_span, chart_x, chart_w);
        let x1 = tsc_to_x(seg_t1, t_min, tsc_span, chart_x, chart_w);
        let max_seg = chart_end.saturating_sub(x0);
        if max_seg == 0 {
            continue;
        }
        let seg_w = x1.saturating_sub(x0).max(1).min(max_seg);

        if let Some(li) = lane_tids.iter().position(|&t| t == ev.to_tid) {
            let col = GANTT_PALETTE[li % GANTT_PALETTE.len()];
            // 聚合总览条
            fb.fill_rect(x0, y + 2, seg_w, 14, col);
            // 对应 TID 泳道条
            let ly = lanes_top + li * lane_h;
            let bar_h = lane_h.saturating_sub(6).max(8);
            fb.fill_rect(x0, ly + 2, seg_w, bar_h, col);
        }
    }

    // 在完全相同的单调 TSC 时间轴上标注 PIP 继承/恢复与 MLFQ Boost 事件竖线（贯穿总览与泳道区）
    let lanes_bottom = lanes_top.saturating_add(lane_count * lane_h);
    let marker_h = lanes_bottom.saturating_sub(y).max(18);
    for ev in &gantt.markers {
        let mx = tsc_to_x(ev.tsc, t_min, tsc_span, chart_x, chart_w)
            .min(chart_end.saturating_sub(1));
        let mcol = match ev.reason {
            SchedReason::PipInherit => ACCENT_AMBER,
            SchedReason::PipRestore => ACCENT_GREEN,
            _ => ACCENT_VIOLET,
        };
        fb.draw_vline(mx, y, marker_h, mcol);
    }

    // 底部时间跨度与统一 TSC 轴注记
    let axis_y = lanes_bottom + 6;
    if axis_y + 16 <= y.saturating_add(h) {
        let tick0 = window.first().map(|e| e.tick).unwrap_or(0);
        let tick1 = window.last().map(|e| e.tick).unwrap_or(tick0);
        fb.draw_fmt_clipped(
            x,
            axis_y,
            w,
            FG_MUTED,
            Some(BG_CARD),
            format_args!(
                "TSC Axis: 0 -> +{} kcyc | {} switches | Tick {} -> {} ({}t) | Markers: {} (Amber=PipInh Grn=PipRest)",
                tsc_span / 1000,
                n,
                tick0,
                tick1,
                tick1.saturating_sub(tick0),
                gantt.markers.len()
            ),
        );
    }
}

