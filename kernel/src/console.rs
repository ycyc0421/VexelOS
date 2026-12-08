//! 双缓冲 GOP 图形控制台模块（带实时顶部状态栏、ANSI SGR 彩色输出与串口双路镜像）。
//!
//! 关键工程设计：
//! - 依托已校验的 [`FramebufferCanvas`] 与 BSD-2-Clause Spleen 8×16 点阵字库；
//! - 内存管理器就绪后通过 Buddy/SLUB 分配 RAM 后备缓冲区（Backbuffer），所有字符光栅化、
//!   清屏与整屏滚动均在缓存 RAM 中完成，仅将脏扫描行区间 `[dirty_y_min, dirty_y_max)`
//!   对齐提交至 GOP MMIO，实现零闪烁滚动；
//! - 若分辨率超出单次 4 MiB Buddy 块上限或无 GOP 帧缓冲，自动优雅降级为直写/纯串口模式，绝不崩溃；
//! - 内置完整 ANSI CSI SGR (`\x1b[...m`) 状态机与统一 `kprint!` / `kprintln!` 宏（同步向 COM1
//!   输出剥离 ANSI 转义的纯文本日志，兼顾屏幕观感与自动化冒烟日志解析）。

use alloc::vec::Vec;
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::arch::{self, cpu, pit};
use crate::fb::{Color, FramebufferCanvas};
use crate::font::{self, FONT_HEIGHT, FONT_WIDTH};
use crate::mm::{buddy, slub};
use crate::sched;
use crate::serial;
use crate::sync::TaskMutex;

/// 默认深石板控制台背景色与工程配色方案。
const DEFAULT_BG: Color = Color::rgb(11, 17, 32);
const DEFAULT_FG: Color = Color::rgb(226, 232, 240);
const STATUS_BG: Color = Color::rgb(18, 30, 54);
const STATUS_ACCENT: Color = Color::rgb(56, 189, 248);
const STATUS_BORDER: Color = Color::rgb(38, 60, 96);
const STATUS_OK: Color = Color::rgb(52, 211, 153);
const STATUS_AMBER: Color = Color::rgb(251, 191, 36);
const STATUS_MUTED: Color = Color::rgb(148, 163, 184);
const CURSOR_COLOR: Color = Color::rgb(56, 189, 248);

/// 顶部实时遥测状态栏高度（像素）。
const STATUS_BAR_HEIGHT: usize = 32;
/// 终端内容区边距与行高（16 px 字高 + 2 px 行距）。
const TERM_PAD_X: usize = 12;
const TERM_PAD_Y: usize = 8;
const CELL_W: usize = FONT_WIDTH;
const CELL_H: usize = FONT_HEIGHT + 2;

/// 单块连续 RAM 后备缓冲允许的最大字节数（4 MiB，对应 Buddy Order 10 上限）。
const MAX_CONTIGUOUS_BACKBUF_BYTES: usize = 4 * 1024 * 1024;

/// M4 Telemetry HUD 最小安全视口尺寸（低于此分辨率将显式拒绝进入模态 HUD）。
pub const HUD_MIN_WIDTH: usize = 640;
pub const HUD_MIN_HEIGHT: usize = 400;

/// 标准 16 色 ANSI 调色板（针对深石板底色优化高对比度）。
const ANSI_NORMAL: [Color; 8] = [
    Color::rgb(30, 41, 59),    // 30 Black (Slate)
    Color::rgb(248, 113, 113), // 31 Red
    Color::rgb(52, 211, 153),  // 32 Green
    Color::rgb(251, 191, 36),  // 33 Yellow/Amber
    Color::rgb(96, 165, 250),  // 34 Blue
    Color::rgb(192, 132, 252), // 35 Magenta
    Color::rgb(56, 189, 248),  // 36 Cyan
    Color::rgb(226, 232, 240), // 37 White
];

const ANSI_BRIGHT: [Color; 8] = [
    Color::rgb(148, 163, 184), // 90 Bright Black (Muted)
    Color::rgb(252, 165, 165), // 91 Bright Red
    Color::rgb(110, 231, 183), // 92 Bright Green
    Color::rgb(253, 224, 71),  // 93 Bright Yellow
    Color::rgb(147, 197, 253), // 94 Bright Blue
    Color::rgb(216, 180, 254), // 95 Bright Magenta
    Color::rgb(125, 211, 252), // 96 Bright Cyan
    Color::rgb(248, 250, 252), // 97 Bright White
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum AnsiState {
    Normal,
    Esc,
    Csi,
}

/// 顶部状态栏遥测数据快照（在获取控制台锁前采集，避免与 Buddy/SLUB 形成锁序环）。
#[derive(Clone, Copy)]
pub struct StatusTelemetry {
    pub ticks: u64,
    pub free_mib: usize,
    pub total_mib: usize,
    pub slub_active_objs: usize,
    pub sched_policy: &'static str,
    pub task_count: usize,
    pub nx_on: bool,
    pub pcid_on: bool,
    pub smep_on: bool,
    pub double_buffered: bool,
}

struct GfxConsole {
    canvas: FramebufferCanvas<'static>,
    backbuf: Option<Vec<u8>>,
    hud_backbuf: Option<Vec<u8>>,
    term_x: usize,
    term_y: usize,
    cols: usize,
    rows: usize,
    cur_col: usize,
    cur_row: usize,
    fg: Color,
    bg: Color,
    bold: bool,
    ansi_state: AnsiState,
    csi_params: [u16; 8],
    csi_param_count: usize,
    csi_cur_val: u16,
    csi_has_digits: bool,
    dirty_y_min: usize,
    dirty_y_max: usize,
    cursor_visible: bool,
    hud_enter_seq: u64,
}

impl GfxConsole {
    fn new(canvas: FramebufferCanvas<'static>) -> Self {
        let width = canvas.width();
        let height = canvas.height();
        let total_bytes = canvas.total_bytes();

        // 在 Buddy/SLUB 就绪后分配 RAM 后备缓冲实现零闪烁双缓冲
        let backbuf = if total_bytes <= MAX_CONTIGUOUS_BACKBUF_BYTES {
            let mut buf = Vec::new();
            if buf.try_reserve_exact(total_bytes).is_ok() {
                buf.resize(total_bytes, 0);
                Some(buf)
            } else {
                None
            }
        } else {
            None
        };

        let term_x = TERM_PAD_X.min(width.saturating_sub(CELL_W));
        let term_y = (STATUS_BAR_HEIGHT + TERM_PAD_Y).min(height.saturating_sub(CELL_H));
        let usable_w = width.saturating_sub(term_x * 2);
        let usable_h = height.saturating_sub(term_y + TERM_PAD_Y);
        let cols = (usable_w / CELL_W).max(1);
        let rows = (usable_h / CELL_H).max(1);

        let mut console = Self {
            canvas,
            backbuf,
            hud_backbuf: None,
            term_x,
            term_y,
            cols,
            rows,
            cur_col: 0,
            cur_row: 0,
            fg: DEFAULT_FG,
            bg: DEFAULT_BG,
            bold: false,
            ansi_state: AnsiState::Normal,
            csi_params: [0; 8],
            csi_param_count: 0,
            csi_cur_val: 0,
            csi_has_digits: false,
            dirty_y_min: usize::MAX,
            dirty_y_max: 0,
            cursor_visible: false,
            hud_enter_seq: 0,
        };
        console.clear_all();
        console
    }

    #[inline]
    fn is_double_buffered(&self) -> bool {
        self.backbuf.is_some()
    }

    #[inline]
    fn mark_dirty(&mut self, y_start: usize, y_end: usize) {
        let y0 = y_start.min(self.canvas.height());
        let y1 = y_end.min(self.canvas.height());
        if y0 < y1 {
            if y0 < self.dirty_y_min {
                self.dirty_y_min = y0;
            }
            if y1 > self.dirty_y_max {
                self.dirty_y_max = y1;
            }
        }
    }

    fn flush(&mut self) {
        if self.dirty_y_min >= self.dirty_y_max {
            return;
        }
        if let Some(ref back) = self.backbuf {
            self.canvas
                .blit_scanlines(back, self.dirty_y_min, self.dirty_y_max);
        }
        self.dirty_y_min = usize::MAX;
        self.dirty_y_max = 0;
    }

    fn fill_rect_buf(&mut self, x: usize, y: usize, w: usize, h: usize, color: Color) {
        let x_end = x.saturating_add(w).min(self.canvas.width());
        let y_end = y.saturating_add(h).min(self.canvas.height());
        if x >= x_end || y >= y_end {
            return;
        }
        let packed = self.canvas.pack_color(color);
        if let Some(ref mut back) = self.backbuf {
            let bpp = self.canvas.bytes_per_pixel();
            let pitch = self.canvas.pitch();
            let px_bytes = packed.to_le_bytes();
            for py in y..y_end {
                let mut off = py * pitch + x * bpp;
                for _ in x..x_end {
                    back[off..off + bpp].copy_from_slice(&px_bytes[..bpp]);
                    off += bpp;
                }
            }
            self.mark_dirty(y, y_end);
        } else {
            for py in y..y_end {
                for px in x..x_end {
                    self.canvas.put_pixel_raw(px, py, packed);
                }
            }
        }
    }

    fn draw_glyph_buf(&mut self, x: usize, y: usize, ch: char, fg: Color, bg: Color) {
        let glyph = font::glyph_for(ch);
        let fg_packed = self.canvas.pack_color(fg);
        let bg_packed = self.canvas.pack_color(bg);
        let width = self.canvas.width();
        let height = self.canvas.height();

        if let Some(ref mut back) = self.backbuf {
            for (row, &bits) in glyph.iter().enumerate() {
                let py = y + row;
                if py >= height {
                    break;
                }
                for col in 0..FONT_WIDTH {
                    let px = x + col;
                    if px >= width {
                        break;
                    }
                    let packed = if (bits & (0x80 >> col)) != 0 {
                        fg_packed
                    } else {
                        bg_packed
                    };
                    self.canvas.write_pixel_to_backbuf(back, px, py, packed);
                }
            }
            // 填充字形下方行距像素，避免残影
            for extra in FONT_HEIGHT..CELL_H {
                let py = y + extra;
                if py >= height {
                    break;
                }
                for col in 0..FONT_WIDTH {
                    let px = x + col;
                    if px >= width {
                        break;
                    }
                    self.canvas.write_pixel_to_backbuf(back, px, py, bg_packed);
                }
            }
            self.mark_dirty(y, (y + CELL_H).min(height));
        } else {
            for (row, &bits) in glyph.iter().enumerate() {
                let py = y + row;
                if py >= height {
                    break;
                }
                for col in 0..FONT_WIDTH {
                    let px = x + col;
                    if px >= width {
                        break;
                    }
                    let packed = if (bits & (0x80 >> col)) != 0 {
                        fg_packed
                    } else {
                        bg_packed
                    };
                    self.canvas.put_pixel_raw(px, py, packed);
                }
            }
        }
    }

    fn draw_str_at(&mut self, x: usize, y: usize, text: &str, fg: Color, bg: Color) {
        let mut cx = x;
        for ch in text.chars() {
            if cx + CELL_W > self.canvas.width() {
                break;
            }
            self.draw_glyph_buf(cx, y, ch, fg, bg);
            cx += CELL_W;
        }
    }

    fn clear_all(&mut self) {
        let w = self.canvas.width();
        let h = self.canvas.height();
        self.fill_rect_buf(0, 0, w, h, DEFAULT_BG);
        self.cur_col = 0;
        self.cur_row = 0;
        self.flush();
    }

    fn clear_terminal(&mut self) {
        let w = self.canvas.width();
        let h = self.canvas.height();
        self.fill_rect_buf(0, STATUS_BAR_HEIGHT, w, h.saturating_sub(STATUS_BAR_HEIGHT), DEFAULT_BG);
        self.cur_col = 0;
        self.cur_row = 0;
        self.flush();
    }

    /// 渲染顶部实时状态栏（零堆分配、单次脏区提交）。
    fn render_status_bar(&mut self, t: StatusTelemetry) {
        let w = self.canvas.width();
        let bar_h = STATUS_BAR_HEIGHT.min(self.canvas.height());
        if bar_h < 20 {
            return;
        }

        // 顶部青色亮条 + 状态栏底板 + 底部分割线
        self.fill_rect_buf(0, 0, w, 2, STATUS_ACCENT);
        self.fill_rect_buf(0, 2, w, bar_h.saturating_sub(3), STATUS_BG);
        self.fill_rect_buf(0, bar_h.saturating_sub(1), w, 1, STATUS_BORDER);

        let text_y = 8;
        let mut x = 12;

        self.draw_str_at(x, text_y, "VexelOS v0.6.0-m4 ", STATUS_ACCENT, STATUS_BG);
        x += 19 * CELL_W;

        let mut buf = StackLine::new();
        let secs = t.ticks / 100;
        let tenths = (t.ticks % 100) / 10;
        let _ = write!(
            buf,
            "| {}({}T) | TICKS:{} ({}.{}s) | BUDDY:{}/{}M | SLUB:{} ",
            t.sched_policy, t.task_count, t.ticks, secs, tenths, t.free_mib, t.total_mib, t.slub_active_objs
        );
        self.draw_str_at(x, text_y, buf.as_str(), DEFAULT_FG, STATUS_BG);
        x += buf.len * CELL_W;

        buf.clear();
        let _ = write!(
            buf,
            "| NX:{} PCID:{} SMEP:{} ",
            if t.nx_on { "ON" } else { "OFF" },
            if t.pcid_on { "ON" } else { "OFF" },
            if t.smep_on { "ON" } else { "OFF" },
        );
        let cpu_color = if t.nx_on { STATUS_OK } else { STATUS_AMBER };
        self.draw_str_at(x, text_y, buf.as_str(), cpu_color, STATUS_BG);
        x += buf.len * CELL_W;

        let mode_tag = if t.double_buffered { "| 2xBUF" } else { "| DIRECT" };
        if x + mode_tag.len() * CELL_W < w {
            self.draw_str_at(x, text_y, mode_tag, STATUS_MUTED, STATUS_BG);
        }

        self.flush();
    }

    fn erase_cursor(&mut self) {
        if !self.cursor_visible {
            return;
        }
        let px = self.term_x + self.cur_col * CELL_W;
        let py = self.term_y + self.cur_row * CELL_H;
        self.fill_rect_buf(px, py + FONT_HEIGHT - 2, CELL_W, 2, self.bg);
        self.cursor_visible = false;
    }

    fn draw_cursor(&mut self) {
        let px = self.term_x + self.cur_col * CELL_W;
        let py = self.term_y + self.cur_row * CELL_H;
        self.fill_rect_buf(px, py + FONT_HEIGHT - 2, CELL_W, 2, CURSOR_COLOR);
        self.cursor_visible = true;
    }

    /// 零闪烁整行向上滚动（在 RAM Backbuffer 中 `copy_within`，再批量提交脏区）。
    fn scroll_up_one_row(&mut self) {
        let pitch = self.canvas.pitch();
        let term_top = self.term_y;
        let total_term_px_h = self.rows * CELL_H;
        let term_bottom = (term_top + total_term_px_h).min(self.canvas.height());

        if let Some(ref mut back) = self.backbuf {
            let src_start = (term_top + CELL_H) * pitch;
            let src_end = term_bottom * pitch;
            let dst_start = term_top * pitch;
            if src_end > src_start && src_end <= back.len() {
                back.copy_within(src_start..src_end, dst_start);
            }
            let last_row_y = term_top + (self.rows - 1) * CELL_H;
            self.fill_rect_buf(0, last_row_y, self.canvas.width(), CELL_H, DEFAULT_BG);
            self.mark_dirty(term_top, term_bottom);
        } else {
            // 非双缓冲超大分屏退化路径：清屏回到首行，保证可读不崩溃
            self.clear_terminal();
        }
    }

    fn newline(&mut self) {
        self.cur_col = 0;
        if self.cur_row + 1 < self.rows {
            self.cur_row += 1;
        } else {
            self.scroll_up_one_row();
        }
    }

    fn apply_sgr(&mut self) {
        if self.csi_has_digits && self.csi_param_count < self.csi_params.len() {
            self.csi_params[self.csi_param_count] = self.csi_cur_val;
            self.csi_param_count += 1;
        }
        if self.csi_param_count == 0 {
            self.fg = DEFAULT_FG;
            self.bg = DEFAULT_BG;
            self.bold = false;
            return;
        }

        for i in 0..self.csi_param_count {
            match self.csi_params[i] {
                0 => {
                    self.fg = DEFAULT_FG;
                    self.bg = DEFAULT_BG;
                    self.bold = false;
                }
                1 => {
                    self.bold = true;
                }
                22 => {
                    self.bold = false;
                }
                30..=37 => {
                    let idx = (self.csi_params[i] - 30) as usize;
                    self.fg = if self.bold {
                        ANSI_BRIGHT[idx]
                    } else {
                        ANSI_NORMAL[idx]
                    };
                }
                39 => self.fg = DEFAULT_FG,
                40..=47 => {
                    let idx = (self.csi_params[i] - 40) as usize;
                    self.bg = ANSI_NORMAL[idx];
                }
                49 => self.bg = DEFAULT_BG,
                90..=97 => {
                    let idx = (self.csi_params[i] - 90) as usize;
                    self.fg = ANSI_BRIGHT[idx];
                }
                100..=107 => {
                    let idx = (self.csi_params[i] - 100) as usize;
                    self.bg = ANSI_BRIGHT[idx];
                }
                _ => {}
            }
        }
    }

    fn put_char(&mut self, ch: char) {
        match self.ansi_state {
            AnsiState::Normal => {
                if ch == '\x1b' {
                    self.ansi_state = AnsiState::Esc;
                    return;
                }
            }
            AnsiState::Esc => {
                if ch == '[' {
                    self.ansi_state = AnsiState::Csi;
                    self.csi_param_count = 0;
                    self.csi_cur_val = 0;
                    self.csi_has_digits = false;
                } else {
                    self.ansi_state = AnsiState::Normal;
                }
                return;
            }
            AnsiState::Csi => {
                match ch {
                    '0'..='9' => {
                        self.csi_cur_val = self
                            .csi_cur_val
                            .saturating_mul(10)
                            .saturating_add((ch as u8 - b'0') as u16);
                        self.csi_has_digits = true;
                    }
                    ';' => {
                        if self.csi_param_count < self.csi_params.len() {
                            self.csi_params[self.csi_param_count] =
                                if self.csi_has_digits { self.csi_cur_val } else { 0 };
                            self.csi_param_count += 1;
                        }
                        self.csi_cur_val = 0;
                        self.csi_has_digits = false;
                    }
                    'm' => {
                        self.apply_sgr();
                        self.ansi_state = AnsiState::Normal;
                    }
                    '@'..='~' => {
                        self.ansi_state = AnsiState::Normal;
                    }
                    _ => {}
                }
                return;
            }
        }

        match ch {
            '\n' => self.newline(),
            '\r' => self.cur_col = 0,
            '\t' => {
                let next_tab = ((self.cur_col / 4) + 1) * 4;
                while self.cur_col < next_tab && self.cur_col < self.cols {
                    let px = self.term_x + self.cur_col * CELL_W;
                    let py = self.term_y + self.cur_row * CELL_H;
                    self.draw_glyph_buf(px, py, ' ', self.fg, self.bg);
                    self.cur_col += 1;
                }
                if self.cur_col >= self.cols {
                    self.newline();
                }
            }
            '\x08' => {
                if self.cur_col > 0 {
                    self.cur_col -= 1;
                    let px = self.term_x + self.cur_col * CELL_W;
                    let py = self.term_y + self.cur_row * CELL_H;
                    self.draw_glyph_buf(px, py, ' ', self.fg, self.bg);
                }
            }
            c if c.is_ascii() && !c.is_ascii_control() => {
                if self.cur_col >= self.cols {
                    self.newline();
                }
                let px = self.term_x + self.cur_col * CELL_W;
                let py = self.term_y + self.cur_row * CELL_H;
                self.draw_glyph_buf(px, py, c, self.fg, self.bg);
                self.cur_col += 1;
            }
            _ => {}
        }
    }

    fn write_str(&mut self, s: &str, flush_mmio: bool) {
        // HUD 激活期间禁止无后备缓冲的直写模式穿透覆盖前台画面
        if !flush_mmio && self.backbuf.is_none() {
            return;
        }
        let had_cursor = self.cursor_visible;
        if had_cursor {
            self.erase_cursor();
        }
        for ch in s.chars() {
            self.put_char(ch);
        }
        if had_cursor {
            self.draw_cursor();
        }
        if flush_mmio {
            self.flush();
        }
    }

    fn ensure_hud_backbuf(&mut self) -> Result<(), &'static str> {
        if self.hud_backbuf.is_some() {
            return Ok(());
        }
        let total_bytes = self.canvas.total_bytes();
        if total_bytes > MAX_CONTIGUOUS_BACKBUF_BYTES {
            return Err("GOP framebuffer exceeds 4 MiB HUD double-buffer limit");
        }
        let mut buf = Vec::new();
        buf.try_reserve_exact(total_bytes)
            .map_err(|_| "HUD backbuffer allocation failed (insufficient contiguous RAM)")?;
        buf.resize(total_bytes, 0);
        self.hud_backbuf = Some(buf);
        Ok(())
    }

    fn release_hud_backbuf(&mut self) {
        self.hud_backbuf = None;
    }

    fn blit_full_console_backbuf(&mut self) {
        let h = self.canvas.height();
        if let Some(ref back) = self.backbuf {
            self.canvas.blit_scanlines(back, 0, h);
        }
        self.dirty_y_min = usize::MAX;
        self.dirty_y_max = 0;
    }
}

/// 面向 M4 4-Panel GOP Telemetry HUD 的安全双缓冲绘图表面。
///
/// 所有绘制均先写入 RAM 后备缓冲（`hud_backbuf`，超限或碎片化时优雅降级为直写），
/// 并在单次 `blit_scanlines` 中于开中断 (`IF=1`) 任务态 [`TaskMutex`] 下提交至 GOP MMIO，
/// 杜绝持有 `IrqSpinLock` 关中断刷屏导致的 PIT/PS2 丢中断问题。
pub struct HudSurface<'a> {
    canvas: &'a mut FramebufferCanvas<'static>,
    backbuf: Option<&'a mut [u8]>,
}

impl<'a> HudSurface<'a> {
    #[inline]
    pub fn width(&self) -> usize {
        self.canvas.width()
    }

    #[inline]
    pub fn height(&self) -> usize {
        self.canvas.height()
    }

    #[inline]
    pub fn is_double_buffered(&self) -> bool {
        self.backbuf.is_some()
    }

    /// 填充实心矩形（自动裁剪屏幕边界，4 BPP 对齐路径使用快速字宽填充）。
    pub fn fill_rect(&mut self, x: usize, y: usize, w: usize, h: usize, color: Color) {
        let x_end = x.saturating_add(w).min(self.canvas.width());
        let y_end = y.saturating_add(h).min(self.canvas.height());
        if x >= x_end || y >= y_end {
            return;
        }
        let packed = self.canvas.pack_color(color);
        if let Some(ref mut back) = self.backbuf {
            let bpp = self.canvas.bytes_per_pixel();
            let pitch = self.canvas.pitch();
            let px_bytes = packed.to_le_bytes();
            if bpp == 4 && pitch.is_multiple_of(4) && (back.as_ptr() as usize).is_multiple_of(4) {
                let row_words = pitch / 4;
                let base_ptr = back.as_mut_ptr().cast::<u32>();
                for py in y..y_end {
                    let row_start = py * row_words;
                    for px in x..x_end {
                        unsafe {
                            base_ptr.add(row_start + px).write(packed);
                        }
                    }
                }
            } else {
                for py in y..y_end {
                    let mut off = py * pitch + x * bpp;
                    for _ in x..x_end {
                        back[off..off + bpp].copy_from_slice(&px_bytes[..bpp]);
                        off += bpp;
                    }
                }
            }
        } else {
            for py in y..y_end {
                for px in x..x_end {
                    self.canvas.put_pixel_raw(px, py, packed);
                }
            }
        }
    }

    /// 绘制 1px 水平线。
    #[inline]
    pub fn draw_hline(&mut self, x: usize, y: usize, w: usize, color: Color) {
        self.fill_rect(x, y, w, 1, color);
    }

    /// 绘制 1px 垂直线。
    #[inline]
    pub fn draw_vline(&mut self, x: usize, y: usize, h: usize, color: Color) {
        self.fill_rect(x, y, 1, h, color);
    }

    /// 绘制 1px 矩形边框。
    pub fn draw_rect_outline(&mut self, x: usize, y: usize, w: usize, h: usize, color: Color) {
        if w == 0 || h == 0 {
            return;
        }
        self.fill_rect(x, y, w, 1, color);
        self.fill_rect(x, y.saturating_add(h - 1), w, 1, color);
        self.fill_rect(x, y, 1, h, color);
        self.fill_rect(x.saturating_add(w - 1), y, 1, h, color);
    }

    /// 绘制单个 8×16 点阵字符（不越界）。
    pub fn draw_char(&mut self, x: usize, y: usize, ch: char, fg: Color, bg: Option<Color>) {
        let width = self.canvas.width();
        let height = self.canvas.height();
        if x >= width || y >= height {
            return;
        }
        let glyph = font::glyph_for(ch);
        let fg_packed = self.canvas.pack_color(fg);
        let bg_packed = bg.map(|c| self.canvas.pack_color(c));

        if let Some(ref mut back) = self.backbuf {
            let bpp = self.canvas.bytes_per_pixel();
            let pitch = self.canvas.pitch();
            let aligned32 = bpp == 4
                && pitch.is_multiple_of(4)
                && (back.as_ptr() as usize).is_multiple_of(4);
            if aligned32 {
                let row_words = pitch / 4;
                let base_ptr = back.as_mut_ptr().cast::<u32>();
                for (row, &bits) in glyph.iter().enumerate() {
                    let py = y + row;
                    if py >= height {
                        break;
                    }
                    let row_off = py * row_words;
                    for col in 0..FONT_WIDTH {
                        let px = x + col;
                        if px >= width {
                            break;
                        }
                        let pixel = if (bits & (0x80 >> col)) != 0 {
                            Some(fg_packed)
                        } else {
                            bg_packed
                        };
                        if let Some(p) = pixel {
                            unsafe {
                                base_ptr.add(row_off + px).write(p);
                            }
                        }
                    }
                }
            } else {
                for (row, &bits) in glyph.iter().enumerate() {
                    let py = y + row;
                    if py >= height {
                        break;
                    }
                    for col in 0..FONT_WIDTH {
                        let px = x + col;
                        if px >= width {
                            break;
                        }
                        let pixel = if (bits & (0x80 >> col)) != 0 {
                            Some(fg_packed)
                        } else {
                            bg_packed
                        };
                        if let Some(p) = pixel {
                            self.canvas.write_pixel_to_backbuf(back, px, py, p);
                        }
                    }
                }
            }
        } else {
            for (row, &bits) in glyph.iter().enumerate() {
                let py = y + row;
                if py >= height {
                    break;
                }
                for col in 0..FONT_WIDTH {
                    let px = x + col;
                    if px >= width {
                        break;
                    }
                    let pixel = if (bits & (0x80 >> col)) != 0 {
                        Some(fg_packed)
                    } else {
                        bg_packed
                    };
                    if let Some(p) = pixel {
                        self.canvas.put_pixel_raw(px, py, p);
                    }
                }
            }
        }
    }

    /// 在 `(x, y)` 处绘制限定最大像素宽度 `max_w` 的单行文本（超出自动截断，杜绝溢出重叠）。
    pub fn draw_str_clipped(
        &mut self,
        x: usize,
        y: usize,
        max_w: usize,
        text: &str,
        fg: Color,
        bg: Option<Color>,
    ) {
        let limit = x.saturating_add(max_w).min(self.canvas.width());
        let mut cx = x;
        for ch in text.chars() {
            if cx.saturating_add(FONT_WIDTH) > limit {
                break;
            }
            self.draw_char(cx, y, ch, fg, bg);
            cx += FONT_WIDTH;
        }
    }

    /// 零堆分配栈上格式化绘制受宽度裁剪的单行文本。
    pub fn draw_fmt_clipped(
        &mut self,
        x: usize,
        y: usize,
        max_w: usize,
        fg: Color,
        bg: Option<Color>,
        args: fmt::Arguments<'_>,
    ) {
        let mut buf = StackLine::new();
        let _ = buf.write_fmt(args);
        self.draw_str_clipped(x, y, max_w, buf.as_str(), fg, bg);
    }

    /// 提交整帧 RAM 后备缓冲至 GOP MMIO。
    fn commit(&mut self) {
        if let Some(ref back) = self.backbuf {
            let h = self.canvas.height();
            self.canvas.blit_scanlines(back, 0, h);
        }
    }
}

/// 零堆分配栈上行格式化缓冲（用于顶部状态栏与中断安全格式化）。
struct StackLine {
    buf: [u8; 256],
    len: usize,
}

impl StackLine {
    const fn new() -> Self {
        Self {
            buf: [0; 256],
            len: 0,
        }
    }

    fn clear(&mut self) {
        self.len = 0;
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl Write for StackLine {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        let avail = self.buf.len().saturating_sub(self.len);
        let n = bytes.len().min(avail);
        self.buf[self.len..self.len + n].copy_from_slice(&bytes[..n]);
        self.len += n;
        Ok(())
    }
}

static CONSOLE: TaskMutex<Option<GfxConsole>> = TaskMutex::new(None);
static GFX_ACTIVE: AtomicBool = AtomicBool::new(false);
static DOUBLE_BUFFERED: AtomicBool = AtomicBool::new(false);
static HUD_ACTIVE: AtomicBool = AtomicBool::new(false);
static CONSOLE_WRITE_SEQ: AtomicU64 = AtomicU64::new(0);

/// 初始化双缓冲 GOP 图形控制台（应在 Buddy/SLUB 就绪后调用以启用 RAM 后备缓冲）。
///
/// 若 `canvas` 为 `None`，控制台自动优雅退化为纯 COM1 串口输出模式。
pub fn init(canvas: Option<FramebufferCanvas<'static>>) {
    let Some(c) = canvas else {
        GFX_ACTIVE.store(false, Ordering::Release);
        DOUBLE_BUFFERED.store(false, Ordering::Release);
        return;
    };

    let gfx = GfxConsole::new(c);
    let is_db = gfx.is_double_buffered();
    *CONSOLE.lock() = Some(gfx);
    GFX_ACTIVE.store(true, Ordering::Release);
    DOUBLE_BUFFERED.store(is_db, Ordering::Release);

    refresh_status_bar();
}

/// 查询 GOP 图形控制台是否已激活。
#[inline]
pub fn is_gfx_active() -> bool {
    GFX_ACTIVE.load(Ordering::Acquire)
}

/// 查询 GOP 图形控制台是否启用了 RAM 双缓冲模式。
#[inline]
pub fn is_double_buffered() -> bool {
    DOUBLE_BUFFERED.load(Ordering::Acquire)
}

/// 查询 M4 Telemetry HUD 是否处于前台激活状态。
#[inline]
pub fn is_hud_active() -> bool {
    HUD_ACTIVE.load(Ordering::Acquire)
}

/// 切换进入 M4 HUD 前台模式（强制校验控制台后备缓冲与独立 HUD 双缓冲均就绪，并在 `CONSOLE` 锁内原子快照写入序号与置位）。
///
/// 严格前置校验：
/// - 若无 GOP 帧缓冲、无控制台 RAM 后备缓冲（无法无损恢复终端与提示符）、视口小于 `640x400`
///   或无法分配独立 HUD RAM 双缓冲，显式拒绝进入模态 HUD 并返回错误原因（绝不静默降级或进入隐形 HUD）；
/// - 调度器启动后必须在开中断 (`IF=1`) 任务上下文调用，绝不在关中断状态下阻塞于 [`TaskMutex`]。
pub fn enter_hud() -> Result<(), &'static str> {
    if !is_gfx_active() {
        return Err("GOP framebuffer unavailable (serial-only mode)");
    }
    if !is_double_buffered() {
        return Err("console backbuffer unavailable (cannot preserve/restore shell screen)");
    }
    if sched::is_active() && !arch::are_interrupts_enabled() {
        return Err("HUD entry requires IF=1 task context");
    }
    let mut guard = CONSOLE.lock();
    if sched::is_active() && !arch::are_interrupts_enabled() {
        return Err("IF=0 while holding CONSOLE lock during HUD entry");
    }
    let Some(ref mut gfx) = *guard else {
        return Err("GOP console not initialized");
    };
    if gfx.backbuf.is_none() {
        return Err("console backbuffer unavailable (cannot preserve/restore shell screen)");
    }
    if gfx.canvas.width() < HUD_MIN_WIDTH || gfx.canvas.height() < HUD_MIN_HEIGHT {
        return Err("GOP viewport smaller than minimum 640x400 required for HUD");
    }
    gfx.ensure_hud_backbuf()?;
    gfx.hud_enter_seq = CONSOLE_WRITE_SEQ.load(Ordering::Acquire);
    HUD_ACTIVE.store(true, Ordering::Release);
    Ok(())
}

/// 退出 M4 HUD 前台模式：在 `CONSOLE` 锁内原子清除活跃标志、比对 HUD 期间后台写入序号、
/// 释放 HUD 后备缓冲并将完整控制台画面零闪烁恢复至 GOP MMIO。
///
/// 返回 `true` 表示 HUD 激活期间有后台日志写入了控制台后备缓冲，Shell 退出后需重绘提示符与输入行。
pub fn exit_hud() -> bool {
    if !is_hud_active() || !is_gfx_active() {
        HUD_ACTIVE.store(false, Ordering::Release);
        return false;
    }
    if sched::is_active() && !arch::are_interrupts_enabled() {
        return false;
    }
    let dirty_during_hud = {
        let mut guard = CONSOLE.lock();
        let was_active = HUD_ACTIVE.swap(false, Ordering::AcqRel);
        if !was_active {
            return false;
        }
        if let Some(ref mut gfx) = *guard {
            let dirty = CONSOLE_WRITE_SEQ.load(Ordering::Acquire) != gfx.hud_enter_seq;
            gfx.release_hud_backbuf();
            gfx.blit_full_console_backbuf();
            dirty
        } else {
            false
        }
    };
    refresh_status_bar();
    dirty_during_hud
}

/// 在任务态开中断 (`IF=1`) [`TaskMutex`] 序列化下渲染一帧 M4 HUD 并单次提交至 GOP MMIO。
///
/// 返回 `(rendered, double_buffered, irqs_enabled_under_lock)`：
/// 严格在持锁绘制完成后、**紧贴实际 framebuffer MMIO `commit()` 前后**采样 `IF` 位（消除 `draw_fn` 时间窗偏差），
/// 供自检核验绝未持关中断锁刷屏。
pub fn render_hud<F>(draw_fn: F) -> (bool, bool, bool)
where
    F: FnOnce(&mut HudSurface<'_>),
{
    if !is_gfx_active() || !is_hud_active() {
        return (false, false, arch::are_interrupts_enabled());
    }
    if sched::is_active() && !arch::are_interrupts_enabled() {
        return (false, false, false);
    }
    let mut guard = CONSOLE.lock();
    if sched::is_active() && !arch::are_interrupts_enabled() {
        return (false, false, false);
    }
    let Some(ref mut gfx) = *guard else {
        return (false, false, arch::are_interrupts_enabled());
    };
    if gfx.backbuf.is_none() {
        return (false, false, arch::are_interrupts_enabled());
    }
    if gfx.canvas.width() < HUD_MIN_WIDTH || gfx.canvas.height() < HUD_MIN_HEIGHT {
        return (false, false, arch::are_interrupts_enabled());
    }
    if gfx.ensure_hud_backbuf().is_err() {
        return (false, false, arch::are_interrupts_enabled());
    }
    let mut surface = HudSurface {
        canvas: &mut gfx.canvas,
        backbuf: gfx.hud_backbuf.as_deref_mut(),
    };
    let db = surface.is_double_buffered();
    if !db {
        return (false, false, arch::are_interrupts_enabled());
    }
    draw_fn(&mut surface);
    // P2-3: 在绘制完成后、紧贴实际 framebuffer MMIO 提交动作处采样 IF 中断标志
    let irqs_before_mmio = arch::are_interrupts_enabled();
    if sched::is_active() && !irqs_before_mmio {
        return (false, db, false);
    }
    surface.commit();
    let irqs_after_mmio = arch::are_interrupts_enabled();
    (true, db, irqs_before_mmio && irqs_after_mmio)
}

/// 采集最新硬件与内存遥测快照并刷新顶部实时状态栏。
pub fn refresh_status_bar() {
    if !is_gfx_active() || is_hud_active() {
        return;
    }
    if sched::is_active() && !arch::are_interrupts_enabled() {
        return;
    }
    let b = buddy::stats();
    let s = slub::snapshot();
    let cpu_state = cpu::active_state();
    let telemetry = StatusTelemetry {
        ticks: pit::ticks(),
        free_mib: (b.free_frames * 4) / 1024,
        total_mib: (b.total_frames * 4) / 1024,
        slub_active_objs: s.total_active_objects,
        sched_policy: if sched::is_active() {
            sched::current_policy().short_name()
        } else {
            "BOOT"
        },
        task_count: sched::active_task_count(),
        nx_on: cpu_state.nxe_enabled,
        pcid_on: cpu_state.pcide_enabled,
        smep_on: cpu_state.smep_enabled,
        double_buffered: is_double_buffered(),
    };

    if let Some(ref mut gfx) = *CONSOLE.lock() {
        if !is_hud_active() {
            gfx.render_status_bar(telemetry);
        }
    }
}

/// 控制终端底部光标显示状态（供交互式 Shell 使用）。
#[cfg_attr(feature = "qemu-test", allow(dead_code))]
pub fn set_cursor_visible(visible: bool) {
    if !is_gfx_active() {
        return;
    }
    if sched::is_active() && !arch::are_interrupts_enabled() {
        return;
    }
    if let Some(ref mut gfx) = *CONSOLE.lock() {
        if visible {
            gfx.draw_cursor();
        } else {
            gfx.erase_cursor();
        }
        if !is_hud_active() {
            gfx.flush();
        }
    }
}

/// 清空控制台正文区域并重绘顶部状态栏。
#[cfg_attr(feature = "qemu-test", allow(dead_code))]
pub fn clear() {
    if sched::is_active() && !arch::are_interrupts_enabled() {
        return;
    }
    if let Some(ref mut gfx) = *CONSOLE.lock() {
        gfx.clear_terminal();
    }
    refresh_status_bar();
}

/// 向双缓冲 GOP 控制台与 COM1 串口同步写入字符串（COM1 自动剥离 ANSI 颜色转义）。
pub fn write_str(s: &str) {
    serial::write_str_plain(s);
    if !is_gfx_active() {
        return;
    }
    if sched::is_active() && !arch::are_interrupts_enabled() {
        return;
    }
    let mut guard = CONSOLE.lock();
    if let Some(ref mut gfx) = *guard {
        let flush_mmio = !is_hud_active();
        gfx.write_str(s, flush_mmio);
        CONSOLE_WRITE_SEQ.fetch_add(1, Ordering::Release);
    }
}

/// 内部格式化写入器，供 `kprint!` / `kprintln!` 宏使用。
struct DualWriter;

impl Write for DualWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        write_str(s);
        Ok(())
    }
}

#[doc(hidden)]
pub fn _kprint(args: fmt::Arguments<'_>) {
    let mut w = DualWriter;
    let _ = w.write_fmt(args);
}

/// 向 GOP 双缓冲控制台与 COM1 串口同步格式化输出（不换行）。
#[macro_export]
macro_rules! kprint {
    ($($arg:tt)*) => {
        $crate::console::_kprint(core::format_args!($($arg)*))
    };
}

/// 向 GOP 双缓冲控制台与 COM1 串口同步格式化输出一行。
#[macro_export]
macro_rules! kprintln {
    () => {
        $crate::kprint!("\n")
    };
    ($($arg:tt)*) => {
        $crate::console::_kprint(core::format_args!("{}\n", core::format_args!($($arg)*)))
    };
}
