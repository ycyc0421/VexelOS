//! Limine GOP / 线性帧缓冲绘屏驱动模块。
//!
//! 本模块基于 Limine 提供的帧缓冲元信息，严格校验地址、分辨率、行跨度（pitch）、
//! 位深（16/24/32 bpp）与 RGB 通道掩码范围，动态按位宽缩放并打包像素值，兼容
//! RGB / BGR / RGB565 / 10-bit 等不同通道排列；同时严格保证写操作对齐安全，
//! 杜绝未对齐 `u16`/`u32` `write_volatile` 及越界/溢出未定义行为。

use core::fmt::{self, Write};
use core::ptr::{addr_of, addr_of_mut};
use core::sync::atomic::{AtomicBool, Ordering};
use limine::framebuffer::{Framebuffer, MemoryModel};

use crate::font::{self, FONT_HEIGHT, FONT_WIDTH};

/// 与像素布局无关的标准 24-bit RGB 颜色值。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Color {
    /// 红色分量 (`0..=255`)。
    pub r: u8,
    /// 绿色分量 (`0..=255`)。
    pub g: u8,
    /// 蓝色分量 (`0..=255`)。
    pub b: u8,
}

impl Color {
    /// 构造 RGB 颜色。
    #[inline]
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }
}

/// 像素写入策略：仅在严格满足对齐与位宽条件时使用宽 volatile 写入，否则退回逐字节写入。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PixelWriteMode {
    AlignedU32,
    AlignedU16,
    Bytes,
}

/// 帧缓冲绘屏上下文封装。
pub struct FramebufferCanvas<'a> {
    #[allow(dead_code)]
    fb: Framebuffer<'a>,
    base_ptr: *mut u8,
    width: usize,
    height: usize,
    pitch: usize,
    bytes_per_pixel: usize,
    total_bytes: usize,
    write_mode: PixelWriteMode,
    red_shift: u8,
    red_size: u8,
    green_shift: u8,
    green_size: u8,
    blue_shift: u8,
    blue_size: u8,
}

// SAFETY: `FramebufferCanvas` 仅经由 `IrqSpinLock` 独占访问，底层 GOP MMIO 映射生命周期覆盖整个内核运行期。
unsafe impl Send for FramebufferCanvas<'_> {}

impl<'a> FramebufferCanvas<'a> {
    /// 由 Limine [`Framebuffer`] 校验并构造绘屏上下文。
    ///
    /// 若固件返回的帧缓冲参数畸形、不安全或不受支持（空地址、零尺寸、不支持的 bpp、
    /// pitch 小于行有效字节、总大小溢出、非 RGB 模型、非法 RGB 掩码偏移/位宽），
    /// 返回包含诊断原因的 `Err(&'static str)`，由调用方优雅降级跳过绘屏。
    pub fn new(fb: Framebuffer<'a>) -> Result<Self, &'static str> {
        let base_ptr = fb.addr();
        if base_ptr.is_null() {
            return Err("null framebuffer address");
        }

        if fb.memory_model() != MemoryModel::RGB {
            return Err("unsupported non-RGB framebuffer memory model");
        }

        let width = usize::try_from(fb.width()).map_err(|_| "width overflows usize")?;
        let height = usize::try_from(fb.height()).map_err(|_| "height overflows usize")?;
        let pitch = usize::try_from(fb.pitch()).map_err(|_| "pitch overflows usize")?;
        if width == 0 || height == 0 {
            return Err("zero framebuffer dimension");
        }

        let bpp = fb.bpp();
        if !matches!(bpp, 16 | 24 | 32) {
            return Err("unsupported bpp (expected 16, 24, or 32)");
        }
        let bytes_per_pixel = (bpp / 8) as usize;

        let min_row_bytes = width
            .checked_mul(bytes_per_pixel)
            .ok_or("row byte size overflow")?;
        if min_row_bytes > pitch {
            return Err("pitch smaller than width * bytes_per_pixel");
        }

        let total_bytes = pitch
            .checked_mul(height)
            .ok_or("framebuffer byte size overflow")?;
        if total_bytes > isize::MAX as usize {
            return Err("framebuffer size exceeds isize::MAX");
        }

        let red_shift = fb.red_mask_shift();
        let red_size = fb.red_mask_size();
        let green_shift = fb.green_mask_shift();
        let green_size = fb.green_mask_size();
        let blue_shift = fb.blue_mask_shift();
        let blue_size = fb.blue_mask_size();

        if !valid_channel_mask(red_shift, red_size, bpp)
            || !valid_channel_mask(green_shift, green_size, bpp)
            || !valid_channel_mask(blue_shift, blue_size, bpp)
        {
            return Err("invalid RGB channel mask size or shift");
        }

        let addr_usize = base_ptr as usize;
        let write_mode = if bpp == 32 && addr_usize.is_multiple_of(4) && pitch.is_multiple_of(4) {
            PixelWriteMode::AlignedU32
        } else if bpp == 16 && addr_usize.is_multiple_of(2) && pitch.is_multiple_of(2) {
            PixelWriteMode::AlignedU16
        } else {
            PixelWriteMode::Bytes
        };

        Ok(Self {
            fb,
            base_ptr,
            width,
            height,
            pitch,
            bytes_per_pixel,
            total_bytes,
            write_mode,
            red_shift,
            red_size,
            green_shift,
            green_size,
            blue_shift,
            blue_size,
        })
    }

    /// 返回帧缓冲宽度（像素）。
    #[inline]
    pub fn width(&self) -> usize {
        self.width
    }

    /// 返回帧缓冲高度（像素）。
    #[inline]
    pub fn height(&self) -> usize {
        self.height
    }

    /// 返回行跨度（字节）。
    #[inline]
    pub fn pitch(&self) -> usize {
        self.pitch
    }

    /// 返回每像素字节数（2 / 3 / 4）。
    #[inline]
    pub fn bytes_per_pixel(&self) -> usize {
        self.bytes_per_pixel
    }

    /// 返回帧缓冲总字节大小（`pitch * height`）。
    #[inline]
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// 返回 GOP 帧缓冲 MMIO 起始虚拟地址。
    #[inline]
    pub fn base_addr(&self) -> u64 {
        self.base_ptr as u64
    }

    /// 返回每像素位数（bpp）。
    #[inline]
    #[allow(dead_code)]
    pub fn bpp(&self) -> u16 {
        self.fb.bpp()
    }

    /// 返回 `(red_shift, green_shift, blue_shift)` 通道位偏移。
    #[inline]
    #[allow(dead_code)]
    pub fn channel_shifts(&self) -> (u8, u8, u8) {
        (self.red_shift, self.green_shift, self.blue_shift)
    }

    /// 按当前帧缓冲的像素掩码与位移规则，将标准 8-bit RGB 颜色编码为硬件像素值。
    #[inline]
    pub fn pack_color(&self, color: Color) -> u32 {
        let r = scale_channel(color.r, self.red_size) << (self.red_shift as u32);
        let g = scale_channel(color.g, self.green_size) << (self.green_shift as u32);
        let b = scale_channel(color.b, self.blue_size) << (self.blue_shift as u32);
        r | g | b
    }

    /// 将打包后的像素值写入 RAM 后备缓冲区的 `(x, y)` 处（供双缓冲控制台零闪烁绘屏使用）。
    #[inline]
    #[allow(dead_code)]
    pub fn write_pixel_to_backbuf(&self, backbuf: &mut [u8], x: usize, y: usize, packed: u32) {
        if x >= self.width || y >= self.height {
            return;
        }
        let offset = y * self.pitch + x * self.bytes_per_pixel;
        let bytes = packed.to_le_bytes();
        let end = offset + self.bytes_per_pixel;
        if end <= backbuf.len() {
            backbuf[offset..end].copy_from_slice(&bytes[..self.bytes_per_pixel]);
        }
    }

    /// 将单个连续扫描行切片 `src_rows`（起点对应屏幕第 `src_y_base` 行，每行 `pitch` 字节）
    /// 中 2D 脏矩形 `[x_start, x_end) × [y_start, y_end)` 安全、对齐地提交至 GOP MMIO。
    ///
    /// 当 32bpp 且扫描行基址满足 8 字节对齐时，自动将 `[x_start, x_end)` 向偶数像素边界对齐，
    /// 采用纯标量 `*mut u64` `write_volatile` 每次写入 2 个像素（奇数尾部回落单 `u32`），
    /// 将单字符回显 MMIO 写入量从整行 92 KiB 压降至 576 B（160x 降幅）且严格零 SIMD/XMM。
    pub fn blit_scanline_rect(
        &mut self,
        src_rows: &[u8],
        src_y_base: usize,
        x_start: usize,
        x_end: usize,
        y_start: usize,
        y_end: usize,
    ) {
        if self.pitch == 0 {
            return;
        }
        let x0 = x_start.min(self.width);
        let x1 = x_end.min(self.width);
        let y0 = y_start.max(src_y_base).min(self.height);
        let max_src_rows = src_rows.len() / self.pitch;
        let src_y_end = src_y_base.saturating_add(max_src_rows).min(self.height);
        let y1 = y_end.min(src_y_end);
        if x0 >= x1 || y0 >= y1 {
            return;
        }

        let bpp = self.bytes_per_pixel;
        let src_base_ptr = src_rows.as_ptr();

        for y in y0..y1 {
            let dst_off = y * self.pitch;
            let src_off = (y - src_y_base) * self.pitch;
            unsafe {
                let dst = self.base_ptr.add(dst_off);
                let src = src_base_ptr.add(src_off);
                match self.write_mode {
                    PixelWriteMode::AlignedU32
                        if (dst as usize).is_multiple_of(8) && (src as usize).is_multiple_of(8) =>
                    {
                        let ax0 = x0 & !1;
                        let ax1_even = (x1.saturating_add(1).min(self.width)) & !1;
                        let start_pair = ax0 / 2;
                        let end_pair = ax1_even / 2;
                        let d64 = dst.cast::<u64>();
                        let s64 = src.cast::<u64>();
                        for i in start_pair..end_pair {
                            d64.add(i).write_volatile(s64.add(i).read());
                        }
                        if x1 > ax1_even {
                            dst.cast::<u32>()
                                .add(ax1_even)
                                .write_volatile(src.cast::<u32>().add(ax1_even).read());
                        }
                    }
                    PixelWriteMode::AlignedU32 if (src as usize).is_multiple_of(4) => {
                        let d32 = dst.cast::<u32>();
                        let s32 = src.cast::<u32>();
                        for x in x0..x1 {
                            d32.add(x).write_volatile(s32.add(x).read());
                        }
                    }
                    PixelWriteMode::AlignedU16 if (src as usize).is_multiple_of(2) => {
                        let d16 = dst.cast::<u16>();
                        let s16 = src.cast::<u16>();
                        for x in x0..x1 {
                            d16.add(x).write_volatile(s16.add(x).read());
                        }
                    }
                    _ => {
                        let b0 = x0 * bpp;
                        let b1 = x1 * bpp;
                        for b in b0..b1 {
                            dst.add(b).write_volatile(src.add(b).read());
                        }
                    }
                }
            }
        }
    }

    /// 将单个连续扫描行切片 `src_rows` 中 `[y_start, y_end)` 完整扫描行安全、对齐地提交至 GOP MMIO。
    pub fn blit_scanline_slice(
        &mut self,
        src_rows: &[u8],
        src_y_base: usize,
        y_start: usize,
        y_end: usize,
    ) {
        self.blit_scanline_rect(src_rows, src_y_base, 0, self.width, y_start, y_end);
    }

    /// 将整帧后备缓冲区中 `[y_start, y_end)` 扫描行安全、对齐地批量提交至 GOP MMIO。
    #[allow(dead_code)]
    pub fn blit_scanlines(&mut self, backbuf: &[u8], y_start: usize, y_end: usize) {
        if backbuf.len() < self.total_bytes {
            return;
        }
        self.blit_scanline_slice(backbuf, 0, y_start, y_end);
    }

    /// 写入单个像素（自动执行边界裁剪，并保证绝对不发生未对齐 volatile 写）。
    #[inline]
    pub fn put_pixel_raw(&mut self, x: usize, y: usize, packed: u32) {
        if x >= self.width || y >= self.height {
            return;
        }
        // 已在 `new()` 中校验 `width * bytes_per_pixel <= pitch` 且 `pitch * height <= isize::MAX`，
        // 故此处字节偏移绝对无溢出且处于帧缓冲有效边界内。
        let offset = y * self.pitch + x * self.bytes_per_pixel;
        unsafe {
            let ptr = self.base_ptr.add(offset);
            match self.write_mode {
                PixelWriteMode::AlignedU32 => {
                    ptr.cast::<u32>().write_volatile(packed);
                }
                PixelWriteMode::AlignedU16 => {
                    ptr.cast::<u16>().write_volatile(packed as u16);
                }
                PixelWriteMode::Bytes => {
                    for byte_idx in 0..self.bytes_per_pixel {
                        ptr.add(byte_idx)
                            .write_volatile(((packed >> (byte_idx * 8)) & 0xFF) as u8);
                    }
                }
            }
        }
    }

    /// 使用指定颜色清空整个屏幕。
    #[allow(dead_code)]
    pub fn clear(&mut self, color: Color) {
        self.fill_rect(0, 0, self.width, self.height, color);
    }

    /// 绘制实心矩形（自动裁剪超出屏幕的部分）。
    #[allow(dead_code)]
    pub fn fill_rect(&mut self, x: usize, y: usize, w: usize, h: usize, color: Color) {
        let x_end = x.saturating_add(w).min(self.width);
        let y_end = y.saturating_add(h).min(self.height);
        if x >= x_end || y >= y_end {
            return;
        }
        let packed = self.pack_color(color);
        for py in y..y_end {
            for px in x..x_end {
                self.put_pixel_raw(px, py, packed);
            }
        }
    }

    /// 绘制 1 像素宽的矩形边框。
    #[allow(dead_code)]
    pub fn draw_rect_outline(&mut self, x: usize, y: usize, w: usize, h: usize, color: Color) {
        if w == 0 || h == 0 {
            return;
        }
        self.fill_rect(x, y, w, 1, color);
        self.fill_rect(x, y.saturating_add(h - 1), w, 1, color);
        self.fill_rect(x, y, 1, h, color);
        self.fill_rect(x.saturating_add(w - 1), y, 1, h, color);
    }

    /// 绘制单行水平分割线。
    #[allow(dead_code)]
    pub fn draw_hline(&mut self, x: usize, y: usize, w: usize, color: Color) {
        self.fill_rect(x, y, w, 1, color);
    }

    /// 在 `(x, y)` 处以整数倍缩放比例绘制单个 ASCII 字符。
    #[allow(dead_code)]
    pub fn draw_char_scaled(
        &mut self,
        x: usize,
        y: usize,
        ch: char,
        fg: Color,
        bg: Option<Color>,
        scale: usize,
    ) {
        let scale = scale.max(1);
        let glyph = font::glyph_for(ch);
        let fg_packed = self.pack_color(fg);
        let bg_packed = bg.map(|c| self.pack_color(c));

        for (row, &bits) in glyph.iter().enumerate() {
            for col in 0..FONT_WIDTH {
                let is_on = (bits & (0x80 >> col)) != 0;
                let pixel = if is_on { Some(fg_packed) } else { bg_packed };
                if let Some(packed) = pixel {
                    let base_x = x.saturating_add(col.saturating_mul(scale));
                    let base_y = y.saturating_add(row.saturating_mul(scale));
                    for dy in 0..scale {
                        for dx in 0..scale {
                            self.put_pixel_raw(
                                base_x.saturating_add(dx),
                                base_y.saturating_add(dy),
                                packed,
                            );
                        }
                    }
                }
            }
        }
    }

    /// 在 `(x, y)` 处绘制单行字符串（支持整数倍缩放）。
    #[allow(dead_code)]
    pub fn draw_str_scaled(
        &mut self,
        x: usize,
        y: usize,
        text: &str,
        fg: Color,
        bg: Option<Color>,
        scale: usize,
    ) {
        let scale = scale.max(1);
        let step_x = FONT_WIDTH.saturating_mul(scale);
        let mut cursor_x = x;
        for ch in text.chars() {
            let Some(next_x) = cursor_x.checked_add(step_x) else {
                break;
            };
            if next_x > self.width {
                break;
            }
            self.draw_char_scaled(cursor_x, y, ch, fg, bg, scale);
            cursor_x = next_x;
        }
    }

    /// 在 `(x, y)` 处以 1x 比例绘制标准 8x16 字符串。
    #[inline]
    #[allow(dead_code)]
    pub fn draw_str(&mut self, x: usize, y: usize, text: &str, fg: Color, bg: Option<Color>) {
        self.draw_str_scaled(x, y, text, fg, bg, 1);
    }

    /// 使用栈上固定缓冲区格式化并绘制单行文本，避免任何堆分配。
    #[allow(dead_code)]
    pub fn draw_fmt(
        &mut self,
        x: usize,
        y: usize,
        fg: Color,
        bg: Option<Color>,
        args: fmt::Arguments<'_>,
    ) {
        let mut buf = LineBuffer::new();
        let _ = buf.write_fmt(args);
        self.draw_str(x, y, buf.as_str(), fg, bg);
    }

    /// 返回标准单行文本建议行高（字高 + 行距）。
    #[inline]
    #[allow(dead_code)]
    pub const fn line_height() -> usize {
        FONT_HEIGHT + 6
    }
}

/// 校验单个 RGB 通道掩码：`mask_size > 0` 且 `mask_shift + mask_size <= bpp`。
#[inline]
const fn valid_channel_mask(mask_shift: u8, mask_size: u8, bpp: u16) -> bool {
    mask_size > 0 && (mask_shift as u16) + (mask_size as u16) <= bpp
}

/// 将 8-bit 颜色通道值精确线性缩放到任意 `mask_size` 位宽（支持 `< 8` 如 RGB565 及 `> 8` 如 10-bit），
/// 全程使用 `u64` 运算避免移位或乘法溢出。
#[inline]
const fn scale_channel(value: u8, mask_size: u8) -> u32 {
    if mask_size == 0 {
        return 0;
    }
    let bits = if mask_size > 32 { 32 } else { mask_size as u32 };
    let max_val = (1u64 << bits) - 1;
    (((value as u64) * max_val + 127) / 255) as u32
}

/// 零堆分配的固定容量行字符串缓冲（用于帧缓冲文本格式化）。
struct LineBuffer {
    buf: [u8; 160],
    len: usize,
}

impl LineBuffer {
    const fn new() -> Self {
        Self {
            buf: [0; 160],
            len: 0,
        }
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl Write for LineBuffer {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let avail = self.buf.len().saturating_sub(self.len);
        if avail == 0 {
            return Ok(());
        }
        let bytes = s.as_bytes();
        let mut to_copy = bytes.len().min(avail);
        while to_copy > 0 && !s.is_char_boundary(to_copy) {
            to_copy -= 1;
        }
        self.buf[self.len..self.len + to_copy].copy_from_slice(&bytes[..to_copy]);
        self.len += to_copy;
        Ok(())
    }
}

/// 只读紧急帧缓冲快照（在单核早期启动阶段一次性写入，供 Panic / 致命 IST 异常零锁、零堆、零 `GS_BASE` 直写显存）。
#[derive(Clone, Copy)]
struct EmergencyFb {
    base_addr: usize,
    width: usize,
    height: usize,
    pitch: usize,
    bpp: u16,
    bytes_per_pixel: usize,
    write_mode: PixelWriteMode,
    red_shift: u8,
    red_size: u8,
    green_shift: u8,
    green_size: u8,
    blue_shift: u8,
    blue_size: u8,
}

impl EmergencyFb {
    const fn empty() -> Self {
        Self {
            base_addr: 0,
            width: 0,
            height: 0,
            pitch: 0,
            bpp: 0,
            bytes_per_pixel: 0,
            write_mode: PixelWriteMode::Bytes,
            red_shift: 0,
            red_size: 0,
            green_shift: 0,
            green_size: 0,
            blue_shift: 0,
            blue_size: 0,
        }
    }

    #[inline]
    fn pack_color(&self, color: Color) -> u32 {
        let r = scale_channel(color.r, self.red_size) << (self.red_shift as u32);
        let g = scale_channel(color.g, self.green_size) << (self.green_shift as u32);
        let b = scale_channel(color.b, self.blue_size) << (self.blue_shift as u32);
        r | g | b
    }

    #[inline]
    fn put_pixel_raw(&self, x: usize, y: usize, packed: u32) {
        if x >= self.width || y >= self.height || self.bpp == 0 {
            return;
        }
        let offset = y * self.pitch + x * self.bytes_per_pixel;
        unsafe {
            let ptr = (self.base_addr as *mut u8).add(offset);
            match self.write_mode {
                PixelWriteMode::AlignedU32 => {
                    ptr.cast::<u32>().write_volatile(packed);
                }
                PixelWriteMode::AlignedU16 => {
                    ptr.cast::<u16>().write_volatile(packed as u16);
                }
                PixelWriteMode::Bytes => {
                    for byte_idx in 0..self.bytes_per_pixel {
                        ptr.add(byte_idx)
                            .write_volatile(((packed >> (byte_idx * 8)) & 0xFF) as u8);
                    }
                }
            }
        }
    }

    fn fill_rect_raw(&self, x: usize, y: usize, w: usize, h: usize, packed: u32) {
        let x_end = x.saturating_add(w).min(self.width);
        let y_end = y.saturating_add(h).min(self.height);
        if x >= x_end || y >= y_end {
            return;
        }
        for py in y..y_end {
            for px in x..x_end {
                self.put_pixel_raw(px, py, packed);
            }
        }
    }

    fn draw_ascii_bytes(&self, x: usize, y: usize, bytes: &[u8], fg_packed: u32, bg_packed: u32) {
        if y.saturating_add(FONT_HEIGHT) > self.height {
            return;
        }
        let mut cursor_x = x;
        for &b in bytes {
            let Some(next_x) = cursor_x.checked_add(FONT_WIDTH) else {
                break;
            };
            if next_x > self.width {
                break;
            }
            let ch = if (0x20..=0x7E).contains(&b) {
                b as char
            } else {
                '?'
            };
            let glyph = font::glyph_for(ch);
            for (row, &bits) in glyph.iter().enumerate() {
                let py = y + row;
                for col in 0..FONT_WIDTH {
                    let is_on = (bits & (0x80 >> col)) != 0;
                    self.put_pixel_raw(cursor_x + col, py, if is_on { fg_packed } else { bg_packed });
                }
            }
            cursor_x = next_x;
        }
    }
}

static mut EMERGENCY_FB: EmergencyFb = EmergencyFb::empty();
static EMERGENCY_FB_READY: AtomicBool = AtomicBool::new(false);
static EMERGENCY_FB_LOCK: AtomicBool = AtomicBool::new(false);

/// 在早期图形初始化阶段保存只读 [`EmergencyFb`] 显存参数快照（幂等、仅在单核早期写入一次）。
pub fn install_emergency_fb(canvas: &FramebufferCanvas<'_>) {
    if EMERGENCY_FB_READY.load(Ordering::Acquire) {
        return;
    }
    let base_addr = canvas.base_ptr as usize;
    if base_addr < 0xffff_8000_0000_0000 || canvas.width == 0 || canvas.height == 0 {
        return;
    }
    let snap = EmergencyFb {
        base_addr,
        width: canvas.width,
        height: canvas.height,
        pitch: canvas.pitch,
        bpp: canvas.fb.bpp(),
        bytes_per_pixel: canvas.bytes_per_pixel,
        write_mode: canvas.write_mode,
        red_shift: canvas.red_shift,
        red_size: canvas.red_size,
        green_shift: canvas.green_shift,
        green_size: canvas.green_size,
        blue_shift: canvas.blue_shift,
        blue_size: canvas.blue_size,
    };
    unsafe {
        addr_of_mut!(EMERGENCY_FB).write(snap);
    }
    EMERGENCY_FB_READY.store(true, Ordering::Release);
}

/// 零堆分配单行清洗缓冲：将控制字符折叠为空格并截断至固定 ASCII 字节切片，供紧急横幅安全渲染。
struct EmergencySanitizedBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> EmergencySanitizedBuf<N> {
    const fn new() -> Self {
        Self {
            buf: [b' '; N],
            len: 0,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl<const N: usize> Write for EmergencySanitizedBuf<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for ch in s.chars() {
            if self.len >= N {
                break;
            }
            let out = match ch {
                '\n' | '\r' | '\t' => b' ',
                c if (' '..='~').contains(&c) => c as u8,
                _ => b'?',
            };
            if out == b' ' && self.len > 0 && self.buf[self.len - 1] == b' ' {
                continue;
            }
            self.buf[self.len] = out;
            self.len += 1;
        }
        Ok(())
    }
}

/// 在无 `COM1` 串口或图形模式下直接在 GOP 屏幕顶部绘制醒目红底白字紧急崩溃横幅。
///
/// 安全保证：
/// - 仅通过单个 `AtomicBool` CAS 门闩防并发/重入（竞争失败立即跳过，绝不自旋死锁）；
/// - 零 `TaskMutex`、零 `IrqSpinLock`、零堆分配、零 `GS_BASE` (`PerCpu`) 依赖，纯标量 `write_volatile` 直写。
pub fn write_emergency_panic_banner(
    tag: &str,
    line1: fmt::Arguments<'_>,
    line2: fmt::Arguments<'_>,
) {
    if !EMERGENCY_FB_READY.load(Ordering::Acquire) {
        return;
    }
    if EMERGENCY_FB_LOCK
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return;
    }

    let efb = unsafe { addr_of!(EMERGENCY_FB).read() };
    if efb.base_addr < 0xffff_8000_0000_0000 || efb.width < FONT_WIDTH * 8 || efb.height < FONT_HEIGHT {
        return;
    }

    let bg_packed = efb.pack_color(Color::rgb(0xB8, 0x14, 0x14));
    let border_packed = efb.pack_color(Color::rgb(0xFF, 0xDF, 0x50));
    let title_fg = efb.pack_color(Color::rgb(0xFF, 0xF6, 0xC0));
    let body_fg = efb.pack_color(Color::rgb(0xFF, 0xFF, 0xFF));

    let banner_h = 86usize.min(efb.height);
    efb.fill_rect_raw(0, 0, efb.width, banner_h, bg_packed);
    if banner_h >= 4 {
        efb.fill_rect_raw(0, banner_h - 2, efb.width, 2, border_packed);
    }

    let pad_x = 12usize.min(efb.width / 4);
    let max_cols = efb.width.saturating_sub(pad_x * 2) / FONT_WIDTH;
    if max_cols == 0 {
        return;
    }

    let mut hdr = EmergencySanitizedBuf::<160>::new();
    let _ = write!(hdr, "[VexelOS] FATAL KERNEL CRASH ({}) - SYSTEM HALTED", tag);
    let hdr_bytes = hdr.as_bytes();
    efb.draw_ascii_bytes(
        pad_x,
        6,
        &hdr_bytes[..hdr_bytes.len().min(max_cols)],
        title_fg,
        bg_packed,
    );

    let mut row1 = EmergencySanitizedBuf::<192>::new();
    let _ = row1.write_fmt(line1);
    let r1_bytes = row1.as_bytes();
    efb.draw_ascii_bytes(
        pad_x,
        26,
        &r1_bytes[..r1_bytes.len().min(max_cols)],
        body_fg,
        bg_packed,
    );

    let mut row2 = EmergencySanitizedBuf::<320>::new();
    let _ = row2.write_fmt(line2);
    let r2_bytes = row2.as_bytes();
    let first_len = r2_bytes.len().min(max_cols);
    efb.draw_ascii_bytes(pad_x, 44, &r2_bytes[..first_len], body_fg, bg_packed);

    if r2_bytes.len() > first_len {
        let rest = &r2_bytes[first_len..];
        efb.draw_ascii_bytes(
            pad_x,
            62,
            &rest[..rest.len().min(max_cols)],
            body_fg,
            bg_packed,
        );
    } else {
        let footer = b"System halted safely; inspect crash diagnostic above or COM1 serial log.";
        efb.draw_ascii_bytes(
            pad_x,
            62,
            &footer[..footer.len().min(max_cols)],
            title_fg,
            bg_packed,
        );
    }
}
