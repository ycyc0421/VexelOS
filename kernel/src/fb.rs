//! Limine GOP / 线性帧缓冲绘屏驱动模块。
//!
//! 本模块基于 Limine 提供的帧缓冲元信息，动态依据 `red_mask_shift`、
//! `green_mask_shift`、`blue_mask_shift` 及对应位宽打包像素值，兼容 RGB / BGR
//! 等不同通道排列，确保在 QEMU 与 VMware 虚拟机下呈现一致的色彩。

use core::fmt::{self, Write};
use limine::framebuffer::Framebuffer;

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

/// 帧缓冲绘屏上下文封装。
pub struct FramebufferCanvas<'a> {
    fb: Framebuffer<'a>,
    width: usize,
    height: usize,
    pitch: usize,
    bytes_per_pixel: usize,
    red_shift: u8,
    red_size: u8,
    green_shift: u8,
    green_size: u8,
    blue_shift: u8,
    blue_size: u8,
}

impl<'a> FramebufferCanvas<'a> {
    /// 由 Limine [`Framebuffer`] 构造绘屏上下文。
    ///
    /// 若固件返回的色深低于 24bpp 或分辨率为 0，返回 `None`。
    pub fn new(fb: Framebuffer<'a>) -> Option<Self> {
        let width = fb.width() as usize;
        let height = fb.height() as usize;
        let pitch = fb.pitch() as usize;
        let bpp = fb.bpp() as usize;
        if width == 0 || height == 0 || (bpp != 24 && bpp != 32) {
            return None;
        }

        let red_shift = fb.red_mask_shift();
        let red_size = fb.red_mask_size();
        let green_shift = fb.green_mask_shift();
        let green_size = fb.green_mask_size();
        let blue_shift = fb.blue_mask_shift();
        let blue_size = fb.blue_mask_size();

        Some(Self {
            fb,
            width,
            height,
            pitch,
            bytes_per_pixel: bpp / 8,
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

    /// 返回每像素位数（bpp）。
    #[inline]
    pub fn bpp(&self) -> u16 {
        self.fb.bpp()
    }

    /// 返回 `(red_shift, green_shift, blue_shift)` 通道位偏移。
    #[inline]
    pub fn channel_shifts(&self) -> (u8, u8, u8) {
        (self.red_shift, self.green_shift, self.blue_shift)
    }

    /// 按当前帧缓冲的像素掩码与位移规则，将标准 RGB 颜色编码为硬件像素值。
    #[inline]
    pub fn pack_color(&self, color: Color) -> u32 {
        let r = scale_channel(color.r, self.red_size) << self.red_shift;
        let g = scale_channel(color.g, self.green_size) << self.green_shift;
        let b = scale_channel(color.b, self.blue_size) << self.blue_shift;
        r | g | b
    }

    /// 写入单个像素（自动执行边界裁剪）。
    #[inline]
    pub fn put_pixel_raw(&mut self, x: usize, y: usize, packed: u32) {
        if x >= self.width || y >= self.height {
            return;
        }
        let offset = y * self.pitch + x * self.bytes_per_pixel;
        unsafe {
            let ptr = self.fb.addr().add(offset);
            if self.bytes_per_pixel == 4 {
                ptr.cast::<u32>().write_volatile(packed);
            } else {
                // 24bpp 小端三字节写入
                ptr.write_volatile((packed & 0xFF) as u8);
                ptr.add(1).write_volatile(((packed >> 8) & 0xFF) as u8);
                ptr.add(2).write_volatile(((packed >> 16) & 0xFF) as u8);
            }
        }
    }

    /// 使用指定颜色清空整个屏幕。
    pub fn clear(&mut self, color: Color) {
        self.fill_rect(0, 0, self.width, self.height, color);
    }

    /// 绘制实心矩形（自动裁剪超出屏幕的部分）。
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
    pub fn draw_rect_outline(&mut self, x: usize, y: usize, w: usize, h: usize, color: Color) {
        if w == 0 || h == 0 {
            return;
        }
        self.fill_rect(x, y, w, 1, color);
        self.fill_rect(x, y + h - 1, w, 1, color);
        self.fill_rect(x, y, 1, h, color);
        self.fill_rect(x + w - 1, y, 1, h, color);
    }

    /// 绘制单行水平分割线。
    pub fn draw_hline(&mut self, x: usize, y: usize, w: usize, color: Color) {
        self.fill_rect(x, y, w, 1, color);
    }

    /// 在 `(x, y)` 处以整数倍缩放比例绘制单个 ASCII 字符。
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
                let pixel = if is_on {
                    Some(fg_packed)
                } else {
                    bg_packed
                };
                if let Some(packed) = pixel {
                    let base_x = x + col * scale;
                    let base_y = y + row * scale;
                    for dy in 0..scale {
                        for dx in 0..scale {
                            self.put_pixel_raw(base_x + dx, base_y + dy, packed);
                        }
                    }
                }
            }
        }
    }

    /// 在 `(x, y)` 处绘制单行字符串（支持整数倍缩放）。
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
        let step_x = FONT_WIDTH * scale;
        let mut cursor_x = x;
        for ch in text.chars() {
            if cursor_x + step_x > self.width {
                break;
            }
            self.draw_char_scaled(cursor_x, y, ch, fg, bg, scale);
            cursor_x += step_x;
        }
    }

    /// 在 `(x, y)` 处以 1x 比例绘制标准 8x16 字符串。
    #[inline]
    pub fn draw_str(&mut self, x: usize, y: usize, text: &str, fg: Color, bg: Option<Color>) {
        self.draw_str_scaled(x, y, text, fg, bg, 1);
    }

    /// 使用栈上固定缓冲区格式化并绘制单行文本，避免任何堆分配。
    pub fn draw_fmt(&mut self, x: usize, y: usize, fg: Color, bg: Option<Color>, args: fmt::Arguments<'_>) {
        let mut buf = LineBuffer::new();
        let _ = buf.write_fmt(args);
        self.draw_str(x, y, buf.as_str(), fg, bg);
    }

    /// 返回标准单行文本建议行高（字高 + 行距）。
    #[inline]
    pub const fn line_height() -> usize {
        FONT_HEIGHT + 6
    }
}

/// 将 8-bit 通道值按目标掩码位宽进行缩放。
#[inline]
fn scale_channel(value: u8, mask_size: u8) -> u32 {
    if mask_size == 0 || mask_size >= 8 {
        value as u32
    } else {
        (value as u32) >> (8 - mask_size)
    }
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
        let bytes = s.as_bytes();
        let avail = self.buf.len().saturating_sub(self.len);
        let to_copy = bytes.len().min(avail);
        self.buf[self.len..self.len + to_copy].copy_from_slice(&bytes[..to_copy]);
        self.len += to_copy;
        Ok(())
    }
}
