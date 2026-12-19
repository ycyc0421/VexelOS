//! VexelOS M1 `no_std` + `alloc` x86_64 内核入口。
//!
//! 启动流水线严格遵循分层无环依赖顺序：
//! 1. 关中断并初始化标准 COM1 (`0x3F8`) 串口（无 UART 自动静默降级）；
//! 2. 解析并校验 Limine 启动协议响应（BaseRevision 3、Framebuffer、HHDM、完整 MemoryMap、KernelAddress）；
//! 3. 初始化兼容 `SYSRET` 选择子排布的 64-bit GDT 与 IST1/IST2/IST3 TSS；
//! 4. 探测 CPUID 特性并按序启用 `EFER.NXE`、`CR0.WP`、`CR4.PGE`、`CR4.SMEP`、`CR4.PCIDE`；
//! 5. 建立 256 项 64-bit IDT（统一 `TrapFrame` 裸汇编入口、`#BP`、`#PF` 按需调页与 PIC 向量）；
//! 6. 初始化内存管理全栈（HHDM -> Linux Buddy Order 0..10 -> Linux SLUB `#[global_allocator]`
//!    -> 4 级 VMM 含 4K/2M 混合分页与 IST1 Guard Page 栈 -> Linux 风格 `VmaMap`）；
//! 7. 在内存就绪后启动双缓冲 GOP 图形控制台（零闪烁滚动 + 顶部实时遥测状态栏 + ANSI 彩色）；
//! 8. 初始化双 8259A PIC、100 Hz PIT Channel 0、i8042 PS/2 键盘驱动并执行 `sti` 开中断；
//! 9. 运行 M1 全量自检套件；`qemu-test` 模式断言通过后经 `0xf4` 退出码 33 结束，
//!    生产模式进入 `vexel> ` 交互式内核控制台。

#![no_std]
#![no_main]

extern crate alloc;

mod agent;
mod arch;
mod boot;
mod console;
mod drivers;
mod fb;
mod font;
mod fs;
mod hud;
mod mm;
mod net;
mod sched;
mod serial;
#[cfg_attr(feature = "qemu-test", allow(dead_code))]
mod shell;
mod sync;
mod user;
mod verify;

use core::panic::PanicInfo;

use boot::BootInfo;
use fb::FramebufferCanvas;

/// 预期的 Higher-Half 内核虚拟加载基址（与 `kernel/linker.ld` 一致）。
#[cfg(feature = "qemu-test")]
const EXPECTED_KERNEL_VIRT_BASE: u64 = 0xffff_ffff_8000_0000;

/// VexelOS 内核入口点（由 Limine 在 64-bit Long Mode + Higher-Half 分页下跳转进入）。
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    arch::cli();

    serial::init();
    serial_println!("[VexelOS] Booting VexelOS v0.7.0 (26OS_HDK / T2026102699913644)");

    let mut info = boot::init();
    log_boot_info(&info);

    // 校验 GOP 帧缓冲参数（畸形或缺失时优雅降级为纯串口模式）
    let mut fb_range: Option<(u64, u64)> = None;
    let canvas: Option<FramebufferCanvas<'static>> = if let Some(fb_owned) = info.framebuffer.take()
    {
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
        match FramebufferCanvas::new(fb_owned) {
            Ok(c) => {
                fb_range = Some((c.base_addr(), c.total_bytes() as u64));
                fb::install_emergency_fb(&c);
                Some(c)
            }
            Err(reason) => {
                serial_println!(
                    "[VexelOS] Framebuffer: WARNING unsupported or malformed GOP format ({}); falling back to serial-only",
                    reason
                );
                None
            }
        }
    } else {
        serial_println!("[VexelOS] Framebuffer: unavailable (serial-only mode)");
        None
    };

    // 1. 架构基础：64-bit GDT/TSS -> Per-CPU GS_BASE -> CPU 特性加固 -> 256 项 IDT -> SYSCALL/SYSRET + swapgs MSR
    arch::gdt::init();
    let initial_bsp_lapic_id = boot::mp_response()
        .map(|r| r.bsp_lapic_id())
        .unwrap_or_else(arch::cpu::initial_apic_id);
    arch::percpu::init_bsp(initial_bsp_lapic_id);
    let (_cpu_feat, cpu_state) = arch::cpu::init();
    arch::random::init(&info, initial_bsp_lapic_id);
    arch::idt::init();
    arch::syscall::init_bsp();

    // 2. 内存管理全栈：HHDM -> Buddy -> SLUB -> VMM (含 IST1 Guard Page 栈) -> VMA
    let mm_summary = mm::init(&info, fb_range);

    // 3. 启动双缓冲 GOP 图形控制台
    console::init(canvas);

    // 打印结构化 M1 启动横幅与子系统摘要
    print_m1_banner(&info, &mm_summary, &cpu_state);

    // 4. 外部中断控制器（ACPI MADT + xAPIC/IOAPIC 优先，缺失自动回退双 8259A PIC）、
    //    100 Hz PIT 时钟、PS/2 键盘驱动初始化并开启中断，随后标定 LAPIC 周期时钟并拉起全部 SMP AP 核
    arch::pic::init();
    arch::pit::init();
    let apic_ok = arch::apic::init_bsp(info.memory_regions());
    let ps2_ok = drivers::ps2::init();
    drivers::ps2::drain_after_pic_unmask();
    arch::sti();

    if apic_ok {
        arch::apic::calibrate_and_start_bsp_timer();
    }
    arch::smp::init();
    arch::random::reseed_from_hw();

    serial_println!(
        "[VexelOS] Interrupts enabled (ctrl={}, PIT 100Hz, PS/2 ready={}, cfg={:?})",
        if apic_ok { "xAPIC+IOAPIC" } else { "8259A PIC 0x20..0x2F" },
        ps2_ok,
        drivers::ps2::controller_config()
    );

    // 5. 执行 M1 全栈自检与性能基线校验
    verify::selftest::run_all_boot_selftests(cfg!(feature = "qemu-test"));
    console::refresh_status_bar();

    // 5.5 探测存储子系统（ATA PIO 优先，Limine 模块 RAMDisk 回退）并挂载统一 VFS（/, /proc, /mnt/ext4, /mnt/btrfs）
    drivers::block::init(info.modules());
    let fs_summary = fs::init();
    let mounts = fs::vfs::list_mounts();
    let ext4_mode = match mounts.iter().find(|m| m.mountpoint == "/mnt/ext4") {
        Some(m) if fs_summary.ext4_mounted => {
            if m.read_only || fs_summary.ext4_read_only {
                "RO"
            } else {
                "RW"
            }
        }
        _ => "NO",
    };
    let btrfs_mode = match mounts.iter().find(|m| m.mountpoint == "/mnt/btrfs") {
        Some(m) if fs_summary.btrfs_mounted => {
            if m.read_only || fs_summary.btrfs_read_only {
                "RO"
            } else {
                "RW"
            }
        }
        _ => "NO",
    };
    kprintln!(
        "  \x1b[36mStorage\x1b[0m  : InitRD={} entries  |  ext4={}({})  |  btrfs={}({})  |  PageCache={}",
        fs_summary.initrd_entries,
        ext4_mode,
        fs_summary.ext4_source_kind,
        btrfs_mode,
        fs_summary.btrfs_source_kind,
        fs::page_cache::current_policy()
    );
    // 5.6 探测 Intel e1000 网卡并尝试轻量 DHCPv4（无网卡静默降级，失败不阻断启动）
    net::init();
    if drivers::e1000::is_present() {
        let cfg = net::config();
        let mac = drivers::e1000::mac_addr();
        arch::random::mix_mac(&mac);
        kprintln!(
            "  \x1b[36mNetwork\x1b[0m  : Intel e1000 ({:#06x}) mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} link={} ip={} gw={} dns={}",
            drivers::e1000::device_id(),
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
            if drivers::e1000::link_up() { "UP" } else { "DOWN" },
            net::Ipv4Fmt(cfg.ipv4_be),
            net::Ipv4Fmt(cfg.gateway_be),
            net::Ipv4Fmt(cfg.dns_be),
        );
    }
    console::refresh_status_bar();

    // 6. 启动 M2 抢占式多任务调度器（TID 0 `idle` + TID 1 `shell` / `smoke-init`，均运行于 20 KiB 受保护栈）
    #[cfg(feature = "qemu-test")]
    {
        let meta = SmokeBootMeta {
            hhdm_offset: info.hhdm_offset,
            kernel_virt_base: info.kernel_virt_base,
            usable_bytes: info.usable_bytes(),
            usable_region_count: info.usable_region_count(),
            stored_regions: info.memory_regions().len(),
            total_entries: info.memory_map.total_entries,
            truncated: info.memory_map.truncated,
            fs_summary,
        };
        sched::start_multitasking("smoke-init", move || {
            verify::selftest::run_all_m2_selftests(true);
            verify::selftest::run_all_m3a_selftests(true);
            verify::selftest::run_all_m3b_selftests(true);
            verify::selftest::run_all_m4_selftests(meta.kernel_virt_base);
            verify::selftest::run_all_m8a_selftests();
            verify::selftest::test_m11_ahci_dma_and_e1000_irq();
            verify::selftest::test_m12_exec_ipc_epoll();
            verify::selftest::test_m13b_getrandom_and_m12_p2();
            verify::selftest::test_m14_file_mmap_and_crash_inject();
            verify::selftest::test_stage2a_contracts_and_tty();
            verify::selftest::test_stage2b_shell_and_chat();
            console::refresh_status_bar();
            run_qemu_smoke_assertions(&meta);
        });
    }

    #[cfg(not(feature = "qemu-test"))]
    {
        let bl_name = info.bootloader_name;
        let bl_ver = info.bootloader_version;
        let fw_name = info.firmware_name;
        let kphys = info.kernel_phys_base;
        let kvirt = info.kernel_virt_base;

        sched::start_multitasking("shell", move || {
            verify::selftest::run_all_m2_selftests(false);
            kprintln!(
                "\x1b[36m[INFO]\x1b[0m Telemetry HUD (F1-F4 / 'hud <1..4|off>'), 'demo workload' & 'bench-all' ready"
            );
            console::refresh_status_bar();
            serial_println!("[VexelOS] v0.7.0 ready; launching interactive kernel shell.");
            shell::run(bl_name, bl_ver, fw_name, kphys, kvirt);
        });
    }
}

/// 将解析后的 Limine 关键信息以结构化格式输出到 COM1 串口。
fn log_boot_info(info: &BootInfo<'_>) {
    let usable_mib = info.usable_bytes() / (1024 * 1024);
    let usable_kib = info.usable_bytes() / 1024;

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
        "[VexelOS] MemoryMap: usable={} MiB ({} KiB), usable_regions={}, stored_regions={}, total_entries={}, truncated={}",
        usable_mib,
        usable_kib,
        info.usable_region_count(),
        info.memory_regions().len(),
        info.memory_map.total_entries,
        info.memory_map.truncated
    );
    serial_println!("[VexelOS] Modules: count={}", info.modules().len());
    for (idx, m) in info.modules().iter().enumerate() {
        serial_println!(
            "[VexelOS]   mod[{}]: path='{}' cmdline='{}' size={} bytes addr={:#018x}",
            idx,
            m.path,
            m.cmdline,
            m.size(),
            m.addr()
        );
    }
}

/// 向双缓冲 GOP 控制台与串口输出 M1 工程摘要横幅。
fn print_m1_banner(
    info: &BootInfo<'_>,
    mm_summary: &mm::MmInitSummary,
    cpu_state: &arch::cpu::CpuActiveState,
) {
    let total_mib = mm_summary.buddy.total_mib();
    let free_mib = mm_summary.buddy.free_mib();
    let used_mib = mm_summary.buddy.used_mib();

    console::with_batch(|| {
        kprintln!("\x1b[1;36m========================================================================================\x1b[0m");
        kprintln!("\x1b[1;37m  VexelOS v0.7.0 \x1b[0m \x1b[90m|  26OS_HDK (Team T2026102699913644)  |  x86_64 Rust no_std + alloc\x1b[0m");
        kprintln!("\x1b[1;36m========================================================================================\x1b[0m");
        kprintln!(
            "  \x1b[36mPlatform\x1b[0m : {} {} ({})  |  CPU: {}  |  COM1: {}",
            info.bootloader_name,
            info.bootloader_version,
            info.firmware_name,
            cpu_state.vendor_str().trim(),
            if serial::is_available() { "0x3F8 Active" } else { "Absent (Safe)" }
        );
        kprintln!(
            "  \x1b[36mMemory\x1b[0m   : Buddy {} MiB used / {} MiB free / {} MiB total ({} meta pages)  |  VMA entries: {}",
            used_mib,
            free_mib,
            total_mib,
            mm_summary.buddy.metadata_frames,
            mm_summary.registered_vmas
        );
        match mm_summary.fb_cache {
            mm::vmm::FbCacheMode::PatWc {
                slot,
                pages_4k,
                pages_2m,
            } => {
                kprintln!(
                    "  \x1b[36mPaging\x1b[0m   : PML4={:#018x}  HHDM={:#018x}  FB cache: WC (PAT PA{}, 4K={} 2M={})",
                    mm::vmm::active_pml4_phys().as_u64(),
                    info.hhdm_offset,
                    slot,
                    pages_4k,
                    pages_2m
                );
            }
            mm::vmm::FbCacheMode::Inherited(reason) => {
                kprintln!(
                    "  \x1b[36mPaging\x1b[0m   : PML4={:#018x}  HHDM={:#018x}  FB cache: inherited ({})",
                    mm::vmm::active_pml4_phys().as_u64(),
                    info.hhdm_offset,
                    reason
                );
            }
            mm::vmm::FbCacheMode::NoFramebuffer => {
                kprintln!(
                    "  \x1b[36mPaging\x1b[0m   : PML4={:#018x}  HHDM={:#018x}  FB cache: none (serial-only)",
                    mm::vmm::active_pml4_phys().as_u64(),
                    info.hhdm_offset
                );
            }
        }
        kprintln!();
    });
}

/// 仅在 `qemu-test` 下使用的可 `Send` 启动元数据快照。
#[cfg(feature = "qemu-test")]
#[derive(Clone, Copy)]
struct SmokeBootMeta {
    hhdm_offset: u64,
    kernel_virt_base: u64,
    usable_bytes: u64,
    usable_region_count: usize,
    stored_regions: usize,
    total_entries: usize,
    truncated: bool,
    fs_summary: fs::FsInitSummary,
}

/// 仅在 `qemu-test` feature 下启用：最终断言并向 `0xf4` 写入 QEMU `isa-debug-exit` 成功码。
#[cfg(feature = "qemu-test")]
fn run_qemu_smoke_assertions(meta: &SmokeBootMeta) -> ! {
    assert!(meta.hhdm_offset != 0, "HHDM offset must be non-zero");
    assert_eq!(
        meta.kernel_virt_base, EXPECTED_KERNEL_VIRT_BASE,
        "Kernel virtual base does not match Higher-Half linker address"
    );
    assert!(
        meta.usable_bytes > 0 && meta.usable_region_count > 0,
        "Usable physical memory must be non-empty"
    );
    assert!(
        !meta.truncated,
        "Physical memory map was unexpectedly truncated"
    );
    assert_eq!(
        meta.stored_regions, meta.total_entries,
        "Stored memory map length must match total Limine entries when untruncated"
    );

    let b = mm::buddy::stats();
    let s = mm::slub::snapshot();
    let st = sched::status();
    serial_println!(
        "[SMOKE] PASS: M1 assertions verified (ticks={}, buddy_free={}MiB, slub_objs={}, demand_pf={}, bp={}, ps2={}, db_gfx={})",
        arch::pit::ticks(),
        (b.free_frames * 4) / 1024,
        s.total_active_objects,
        arch::idt::demand_fault_count(),
        arch::idt::breakpoint_count(),
        drivers::ps2::is_ready(),
        console::is_double_buffered(),
    );
    serial_println!(
        "[SMOKE] PASS: M2 assertions verified (policy={}, tasks={}, switches={}, trace_events={}, pip_inherits={}, pip_restores={})",
        st.policy,
        st.total_tasks,
        st.total_switches,
        st.trace.total_events,
        st.trace.pip_inherits,
        st.trace.pip_restores,
    );
    let pc = fs::page_cache::stats();
    assert!(meta.fs_summary.ext4_mounted, "ext4 must be mounted");
    assert!(meta.fs_summary.btrfs_mounted, "btrfs must be mounted");
    serial_println!(
        "[SMOKE] PASS: M3a assertions verified (initrd={}, ext4={}, btrfs={}, cache_policy={}, hits={}, misses={}, evictions={}, writebacks={})",
        meta.fs_summary.initrd_entries,
        meta.fs_summary.ext4_source_kind,
        meta.fs_summary.btrfs_source_kind,
        pc.policy,
        pc.hits,
        pc.misses,
        pc.evictions,
        pc.writebacks,
    );
    let audit = user::cap::audit_stats();
    serial_println!(
        "[SMOKE] PASS: M3b assertions verified (syscalls={}, cow_faults={}, audit_total={}, cap_denials={}, revoked_denials={}, user_faults={})",
        user::syscall::total_syscalls(),
        mm::address_space::cow_fault_count(),
        audit.total_events,
        audit.cap_denials,
        audit.revoked_denials,
        audit.user_faults,
    );
    serial_println!(
        "[SMOKE] PASS: M4 assertions verified (hud_4panel=ok, bench_all=ok, splits_2m={}, db_gfx={})",
        mm::vmm::split_2m_count(),
        console::is_double_buffered(),
    );
    qemu_exit(0x10); // QEMU exit code = (0x10 << 1) | 1 = 33
}

/// 仅在 `qemu-test` feature 下向 QEMU `isa-debug-exit` (`0xf4`) 端口写入退出状态。
#[cfg(feature = "qemu-test")]
pub fn qemu_exit(code: u32) -> ! {
    unsafe {
        core::arch::asm!(
            "out dx, eax",
            in("dx") 0xf4u16,
            in("eax") code,
            options(nomem, nostack, preserves_flags)
        );
    }
    hlt_loop();
}

/// 永久关中断并进入 `hlt` 低功耗空闲循环。
pub fn hlt_loop() -> ! {
    loop {
        unsafe {
            core::arch::asm!("cli; hlt", options(nomem, nostack));
        }
    }
}

/// `no_std` 全局 Panic 处理器：向已纳管兄弟核单播 `IPI_HALT`、输出串口诊断并同步在 GOP 屏幕顶部绘制红底白字崩溃横幅后停机。
#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    arch::cli();
    if arch::smp::online_cpu_count() > 1 && arch::apic::is_enabled() {
        arch::apic::send_ipi_all_excluding_self_panic(arch::idt::VEC_IPI_HALT);
    }
    serial::write_diag_raw(core::format_args!("[VexelOS] KERNEL PANIC: {}\n", info));
    if let Some(loc) = info.location() {
        fb::write_emergency_panic_banner(
            "KERNEL PANIC",
            core::format_args!("Location: {}:{}:{}", loc.file(), loc.line(), loc.column()),
            core::format_args!("Message:  {}", info.message()),
        );
    } else {
        fb::write_emergency_panic_banner(
            "KERNEL PANIC",
            core::format_args!("Location: <unknown>"),
            core::format_args!("Message:  {}", info.message()),
        );
    }
    #[cfg(feature = "qemu-test")]
    {
        qemu_exit(0x11); // QEMU exit code = (0x11 << 1) | 1 = 35 (failure)
    }
    #[cfg(not(feature = "qemu-test"))]
    {
        hlt_loop();
    }
}
