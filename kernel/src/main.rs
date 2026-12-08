//! VexelOS M0 最小 `no_std` x86_64 内核入口。
//!
//! 负责在 Limine 引导完成后执行最小早期初始化：
//! 1. 关闭中断并初始化标准 COM1 (`0x3F8`) 串口；
//! 2. 解析并校验 Limine 启动协议响应（BaseRevision、Framebuffer、HHDM、MemoryMap、KernelAddress）；
//! 3. 向串口输出结构化启动日志；
//! 4. 在 GOP Framebuffer 上绘制 VexelOS M0 系统信息看板；
//! 5. 默认构建进入低功耗 `hlt` 循环供 VMware 实机展示；仅在启用 `qemu-test` feature 时
//!    执行冒烟断言并向 `0xf4` 写入 QEMU `isa-debug-exit` 退出码。

#![no_std]
#![no_main]

mod boot;
mod fb;
mod font;
mod serial;

use core::arch::asm;
use core::panic::PanicInfo;

use boot::BootInfo;
use fb::{Color, FramebufferCanvas};

/// M0 看板视觉配色方案（深石板底色 + 青/翠/琥珀工程高亮）。
const COLOR_BG: Color = Color::rgb(11, 17, 32);
const COLOR_PANEL: Color = Color::rgb(17, 28, 51);
const COLOR_BORDER: Color = Color::rgb(35, 53, 84);
const COLOR_ACCENT: Color = Color::rgb(56, 189, 248);
const COLOR_OK: Color = Color::rgb(52, 211, 153);
const COLOR_AMBER: Color = Color::rgb(251, 191, 36);
const COLOR_TEXT: Color = Color::rgb(241, 245, 249);
const COLOR_MUTED: Color = Color::rgb(148, 163, 184);

/// 预期的 Higher-Half 内核虚拟加载基址（与 `kernel/linker.ld` 一致）。
#[cfg(feature = "qemu-test")]
const EXPECTED_KERNEL_VIRT_BASE: u64 = 0xffff_ffff_8000_0000;

/// VexelOS 内核入口点（由 Limine 在 64-bit Long Mode + Higher-Half 分页下跳转进入）。
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    // 早期启动阶段保持关中断，待后续里程碑建立 IDT 后再开启
    unsafe {
        asm!("cli", options(nomem, nostack, preserves_flags));
    }

    serial::init();
    serial_println!("[VexelOS] Booting VexelOS v0.1.0-m0 (26OS_HDK / T2026102699913644)");

    let mut info = boot::init();
    log_boot_info(&info);

    let mut fb_rendered = false;
    if let Some(fb_owned) = info.framebuffer.take() {
        serial_println!(
            "[VexelOS] Framebuffer: {}x{} @ {}bpp (pitch={}B, masks R:{}/{} G:{}/{} B:{}/{})",
            fb_owned.width(),
            fb_owned.height(),
            fb_owned.bpp(),
            fb_owned.pitch(),
            fb_owned.red_mask_shift(),
            fb_owned.red_mask_size(),
            fb_owned.green_mask_shift(),
            fb_owned.green_mask_size(),
            fb_owned.blue_mask_shift(),
            fb_owned.blue_mask_size(),
        );
        if let Some(mut canvas) = FramebufferCanvas::new(fb_owned) {
            render_dashboard(&mut canvas, &info);
            fb_rendered = true;
        }
    } else {
        serial_println!("[VexelOS] Framebuffer: unavailable");
    }

    #[cfg(feature = "qemu-test")]
    {
        run_qemu_smoke_checks(&info, fb_rendered);
    }

    #[cfg(not(feature = "qemu-test"))]
    {
        let _ = fb_rendered;
        serial_println!("[VexelOS] M0 ready; holding GOP dashboard in HLT loop.");
    }

    hlt_loop();
}

/// 将解析后的 Limine 关键信息以结构化格式输出到 COM1 串口。
fn log_boot_info(info: &BootInfo<'_>) {
    let usable_mib = info.memory.usable_bytes / (1024 * 1024);
    let usable_kib = info.memory.usable_bytes / 1024;

    serial_println!(
        "[VexelOS] Bootloader: {} {}",
        info.bootloader_name,
        info.bootloader_version
    );
    serial_println!("[VexelOS] Firmware: {}", info.firmware_name);
    serial_println!("[VexelOS] BaseRevision: supported (rev 3)");
    serial_println!("[VexelOS] HHDM: {:#018x}", info.hhdm_offset);
    serial_println!(
        "[VexelOS] KernelAddr: virt={:#018x} phys={:#018x}",
        info.kernel_virt_base,
        info.kernel_phys_base
    );
    serial_println!(
        "[VexelOS] MemoryMap: usable={} MiB ({} KiB), usable_regions={}, total_regions={}",
        usable_mib,
        usable_kib,
        info.memory.usable_regions,
        info.memory.total_regions
    );
}

/// 在 GOP Framebuffer 上绘制 VexelOS M0 信息看板。
fn render_dashboard(canvas: &mut FramebufferCanvas<'_>, info: &BootInfo<'_>) {
    canvas.clear(COLOR_BG);

    let screen_w = canvas.width();
    let screen_h = canvas.height();
    let margin_x = if screen_w >= 800 { 40 } else { 16 };
    let content_w = screen_w.saturating_sub(margin_x * 2).min(940);
    let left_x = (screen_w.saturating_sub(content_w)) / 2;

    // 顶部青色装饰条
    canvas.fill_rect(0, 0, screen_w, 4, COLOR_ACCENT);

    // 1. 标题横幅卡片
    let header_y = 24;
    let header_h = 84;
    canvas.fill_rect(left_x, header_y, content_w, header_h, COLOR_PANEL);
    canvas.draw_rect_outline(left_x, header_y, content_w, header_h, COLOR_BORDER);
    canvas.fill_rect(left_x, header_y, 5, header_h, COLOR_ACCENT);

    canvas.draw_str_scaled(left_x + 22, header_y + 14, "VexelOS  v0.1.0-m0", COLOR_TEXT, None, 2);
    canvas.draw_str(
        left_x + 22,
        header_y + 54,
        "26OS_HDK  |  Team T2026102699913644  |  x86_64 Rust no_std + Limine",
        COLOR_MUTED,
        None,
    );

    // 2. 启动与硬件遥测卡片
    let card1_y = header_y + header_h + 18;
    let lh = FramebufferCanvas::line_height();
    let card1_h = 44 + lh * 7 + 14;
    canvas.fill_rect(left_x, card1_y, content_w, card1_h, COLOR_PANEL);
    canvas.draw_rect_outline(left_x, card1_y, content_w, card1_h, COLOR_BORDER);
    canvas.draw_str(left_x + 20, card1_y + 14, "BOOT & PLATFORM TELEMETRY", COLOR_ACCENT, None);
    canvas.draw_hline(left_x + 20, card1_y + 36, content_w.saturating_sub(40), COLOR_BORDER);

    let (rs, gs, bs) = canvas.channel_shifts();
    let usable_mib = info.memory.usable_bytes / (1024 * 1024);
    let usable_kib = info.memory.usable_bytes / 1024;
    let mut row_y = card1_y + 46;
    let label_x = left_x + 20;
    let val_x = left_x + 172;

    canvas.draw_str(label_x, row_y, "Bootloader", COLOR_MUTED, None);
    canvas.draw_fmt(
        val_x,
        row_y,
        COLOR_TEXT,
        None,
        core::format_args!("{} {}  (BaseRevision 3 OK)", info.bootloader_name, info.bootloader_version),
    );
    row_y += lh;

    canvas.draw_str(label_x, row_y, "Firmware", COLOR_MUTED, None);
    canvas.draw_fmt(val_x, row_y, COLOR_OK, None, core::format_args!("{}", info.firmware_name));
    row_y += lh;

    canvas.draw_str(label_x, row_y, "Framebuffer", COLOR_MUTED, None);
    canvas.draw_fmt(
        val_x,
        row_y,
        COLOR_TEXT,
        None,
        core::format_args!(
            "{}x{} @ {}bpp  (pitch {} B, shifts R:{} G:{} B:{})",
            canvas.width(),
            canvas.height(),
            canvas.bpp(),
            canvas.pitch(),
            rs,
            gs,
            bs
        ),
    );
    row_y += lh;

    canvas.draw_str(label_x, row_y, "HHDM Offset", COLOR_MUTED, None);
    canvas.draw_fmt(val_x, row_y, COLOR_AMBER, None, core::format_args!("{:#018x}", info.hhdm_offset));
    row_y += lh;

    canvas.draw_str(label_x, row_y, "Kernel Virt", COLOR_MUTED, None);
    canvas.draw_fmt(val_x, row_y, COLOR_AMBER, None, core::format_args!("{:#018x}", info.kernel_virt_base));
    row_y += lh;

    canvas.draw_str(label_x, row_y, "Kernel Phys", COLOR_MUTED, None);
    canvas.draw_fmt(val_x, row_y, COLOR_AMBER, None, core::format_args!("{:#018x}", info.kernel_phys_base));
    row_y += lh;

    canvas.draw_str(label_x, row_y, "Usable RAM", COLOR_MUTED, None);
    canvas.draw_fmt(
        val_x,
        row_y,
        COLOR_OK,
        None,
        core::format_args!(
            "{} MiB ({} KiB)  |  {} usable / {} total regions",
            usable_mib,
            usable_kib,
            info.memory.usable_regions,
            info.memory.total_regions
        ),
    );

    // 3. 可用物理内存区域预览卡片（若屏幕高度允许）
    let card2_y = card1_y + card1_h + 18;
    let preview_rows = info.memory.preview_len.min(6);
    let card2_h = 44 + lh * preview_rows.max(1) + 12;
    let status_h = 44;

    if card2_y + card2_h + status_h + 28 <= screen_h {
        canvas.fill_rect(left_x, card2_y, content_w, card2_h, COLOR_PANEL);
        canvas.draw_rect_outline(left_x, card2_y, content_w, card2_h, COLOR_BORDER);
        canvas.draw_str(
            left_x + 20,
            card2_y + 14,
            "USABLE PHYSICAL MEMORY MAP (PREVIEW)",
            COLOR_ACCENT,
            None,
        );
        canvas.draw_hline(left_x + 20, card2_y + 36, content_w.saturating_sub(40), COLOR_BORDER);

        let mut ry = card2_y + 46;
        for idx in 0..preview_rows {
            let seg = info.memory.preview[idx];
            let end = seg.base.saturating_add(seg.length);
            let kib = seg.length / 1024;
            canvas.draw_fmt(
                left_x + 20,
                ry,
                COLOR_TEXT,
                None,
                core::format_args!(
                    "[#{idx}]  {:#018x} .. {:#018x}   ({} KiB)",
                    seg.base,
                    end,
                    kib
                ),
            );
            ry += lh;
        }
    }

    // 4. 底部状态栏
    let status_y = screen_h.saturating_sub(status_h + 16);
    canvas.fill_rect(left_x, status_y, content_w, status_h, COLOR_PANEL);
    canvas.draw_rect_outline(left_x, status_y, content_w, status_h, COLOR_BORDER);
    canvas.fill_rect(left_x, status_y, 5, status_h, COLOR_OK);
    canvas.draw_str(
        left_x + 20,
        status_y + 14,
        "[OK] M0 Bootstrap Complete  |  COM1 0x3F8 Active  |  VMware-Ready (No VirtIO)  |  HLT",
        COLOR_OK,
        None,
    );
}

/// 仅在 `qemu-test` feature 下启用：执行 M0 冒烟自检并通过 `isa-debug-exit` 优雅退出。
#[cfg(feature = "qemu-test")]
fn run_qemu_smoke_checks(info: &BootInfo<'_>, fb_rendered: bool) {
    assert!(fb_rendered, "GOP framebuffer was not rendered");
    assert!(info.hhdm_offset != 0, "HHDM offset must be non-zero");
    assert_eq!(
        info.kernel_virt_base, EXPECTED_KERNEL_VIRT_BASE,
        "Kernel virtual base does not match Higher-Half linker address"
    );
    assert!(
        info.memory.usable_bytes > 0 && info.memory.usable_regions > 0,
        "Usable physical memory must be non-empty"
    );

    serial_println!("[SMOKE] PASS: M0 assertions verified (fb_rendered=true)");
    qemu_exit(0x10); // QEMU exit code = (0x10 << 1) | 1 = 33
}

/// 仅在 `qemu-test` feature 下向 QEMU `isa-debug-exit` (`0xf4`) 端口写入退出状态。
#[cfg(feature = "qemu-test")]
fn qemu_exit(code: u32) -> ! {
    unsafe {
        asm!(
            "out dx, eax",
            in("dx") 0xf4u16,
            in("eax") code,
            options(nomem, nostack, preserves_flags)
        );
    }
    hlt_loop();
}

/// 永久关中断并进入 `hlt` 低功耗空闲循环。
fn hlt_loop() -> ! {
    loop {
        unsafe {
            asm!("cli; hlt", options(nomem, nostack));
        }
    }
}

/// `no_std` 全局 Panic 处理器：向 COM1 串口输出诊断信息后停机（冒烟模式下返回错误码）。
#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    serial_println!("[VexelOS] KERNEL PANIC: {}", info);
    #[cfg(feature = "qemu-test")]
    {
        qemu_exit(0x11); // QEMU exit code = (0x11 << 1) | 1 = 35 (failure)
    }
    #[cfg(not(feature = "qemu-test"))]
    {
        hlt_loop();
    }
}
