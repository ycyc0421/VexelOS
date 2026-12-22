//! VexelOS 交互式内核控制台（`vexel> `，运行于受保护内核栈 TID 1）。
//!
//! 消费 PS/2 IRQ1 键盘环形缓冲与非阻塞 COM1 串口输入，保留 100 Hz `ps2::poll()` 兜底轮询、
//! 16 条命令历史、行编辑、顶部遥测状态栏与 F1–F4 GOP HUD 切换恢复。

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::agent::checkout;
use crate::agent::domain;
use crate::arch::{apic, cpu, gdt, idt, pit, smp};
use crate::console;
use crate::drivers::ps2::{self, KeyEvent};
use crate::drivers::{ahci, block, e1000, tty};
use crate::fs::{self, page_cache, vfs};
use crate::hud::{HudController, HudKeyOutcome, HudPanel};
use crate::mm::addr::hhdm_offset;
use crate::mm::{buddy, slub, vmm};
use crate::net::{self, Ipv4Fmt};
use crate::sched::{self, trace::SchedPolicy};
use crate::user;
use crate::verify::{bench_agent, bench_micro as bench};
use crate::{kprint, kprintln, serial};

const MAX_LINE_LEN: usize = 256;
const MAX_HISTORY: usize = 16;
const STATUS_REFRESH_TICKS: u64 = 25;

static CRASH_BENCH_WARMED: AtomicBool = AtomicBool::new(false);

#[cfg(feature = "qemu-test")]
#[derive(Clone, Copy, Debug)]
pub struct ShellCrashBenchOutcome {
    pub crash_points: usize,
    pub whole_block_cuts: usize,
    pub torn_4k_sector_cuts: usize,
    pub corruptions: usize,
    pub buddy_leaked: isize,
    pub slub_leaked: isize,
    pub did_cold_warmup: bool,
}

#[cfg(feature = "qemu-test")]
static LAST_SHELL_CRASH_BENCH: crate::sync::IrqSpinLock<Option<ShellCrashBenchOutcome>> =
    crate::sync::IrqSpinLock::new(None);

struct SysMeta<'a> {
    bootloader_name: &'a str,
    bootloader_ver: &'a str,
    firmware_name: &'a str,
    kernel_phys: u64,
    kernel_virt: u64,
}

/// 启动交互式 `vexel> ` 控制台主循环（永不返回）。
pub fn run(
    bootloader_name: &str,
    bootloader_ver: &str,
    firmware_name: &str,
    kernel_phys: u64,
    kernel_virt: u64,
) -> ! {
    let ctx = SysMeta { bootloader_name, bootloader_ver, firmware_name, kernel_phys, kernel_virt };
    kprintln!();
    kprintln!("\x1b[1;36mVexelOS v0.7.0 Interactive Kernel Shell\x1b[0m - type '\x1b[33mhelp\x1b[0m', '\x1b[33msh\x1b[0m', '\x1b[33mwt\x1b[0m' or press \x1b[33mF1-F4\x1b[0m for Telemetry HUD.");
    if !pit::is_calibrated() {
        kprintln!("\x1b[33m[WARN]\x1b[0m PIT IRQ0 inactive (ticks=0); using safe IRQ1/COM1 idle fallback.");
    }
    print_prompt();
    console::set_cursor_visible(true);
    console::refresh_status_bar();

    let mut line = String::with_capacity(MAX_LINE_LEN);
    let mut history: Vec<String> = Vec::new();
    let mut hist_pos: Option<usize> = None;
    let mut hud = HudController::new(ctx.kernel_virt);
    let mut prompt_after_hud_exit = false;
    let mut last_status_tick = pit::ticks();
    let mut last_net_tick = last_status_tick;
    let mut last_net_seq = net::irq_event_seq();

    loop {
        let mut got_event = false;
        ps2::poll();

        while let Some((ev, is_repeat)) = ps2::pop_event_ex() {
            got_event = true;
            dispatch_key_event(ev, is_repeat, &mut line, &mut history, &mut hist_pos, &ctx, &mut hud, &mut prompt_after_hud_exit);
        }
        while let Some(byte) = serial::try_read_byte() {
            got_event = true;
            if let Some(ev) = serial_byte_to_key(byte) {
                dispatch_key_event(ev, false, &mut line, &mut history, &mut hist_pos, &ctx, &mut hud, &mut prompt_after_hud_exit);
            }
        }

        let now = pit::ticks();
        let net_seq = net::irq_event_seq();
        if !got_event
            && (net_seq != last_net_seq
                || !e1000::irq_enabled()
                || now.saturating_sub(last_net_tick) >= 5)
        {
            last_net_seq = net_seq;
            last_net_tick = now;
            net::poll_if_ready();
        }

        if hud.is_active() {
            hud.maybe_refresh(now);
        } else if !got_event && now.saturating_sub(last_status_tick) >= STATUS_REFRESH_TICKS {
            last_status_tick = now;
            console::refresh_status_bar();
        }

        if !got_event {
            ps2::poll();
            if ps2::has_pending_event() {
                continue;
            }
            if pit::is_calibrated() {
                sched::sleep_for_input_if(1, ps2::has_pending_event);
            } else if crate::arch::are_interrupts_enabled() && ps2::is_ready() && !serial::is_available() {
                crate::arch::cli();
                if !ps2::has_pending_event() {
                    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
                    unsafe { core::arch::asm!("sti; hlt", options(nostack)); }
                } else {
                    crate::arch::sti();
                }
            } else {
                sched::yield_now();
                for _ in 0..4096 {
                    core::hint::spin_loop();
                }
            }
        }
    }
}

fn print_prompt() {
    kprint!("\x1b[1;32mvexel>\x1b[0m ");
}

fn serial_byte_to_key(b: u8) -> Option<KeyEvent> {
    match b {
        b'\r' | b'\n' => Some(KeyEvent::Enter),
        b'\t' => Some(KeyEvent::Char('\t')),
        0x08 | 0x7F => Some(KeyEvent::Backspace),
        0x0C => Some(KeyEvent::Ctrl('l')),
        0x03 => Some(KeyEvent::Ctrl('c')),
        0x1B => Some(KeyEvent::Escape),
        0x20..=0x7E => Some(KeyEvent::Char(b as char)),
        _ => None,
    }
}

fn replace_input_line(line: &mut String, new_text: &str) {
    console::with_batch(|| {
        for _ in 0..line.len() {
            kprint!("\x08 \x08");
        }
        line.clear();
        line.push_str(new_text);
        kprint!("{}", line);
    });
}

fn restore_shell_after_hud(line: &str, prompt_after_hud_exit: &mut bool, console_dirty: bool) {
    if *prompt_after_hud_exit {
        *prompt_after_hud_exit = false;
        print_prompt();
        if !line.is_empty() {
            kprint!("{}", line);
        }
    } else if console_dirty {
        kprintln!();
        print_prompt();
        kprint!("{}", line);
    }
    console::set_cursor_visible(true);
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn dispatch_key_event(
    ev: KeyEvent,
    is_repeat: bool,
    line: &mut String,
    history: &mut Vec<String>,
    hist_pos: &mut Option<usize>,
    ctx: &SysMeta<'_>,
    hud: &mut HudController,
    prompt_after_hud_exit: &mut bool,
) {
    if hud.is_active() {
        if let HudKeyOutcome::Exited { console_dirty } = hud.handle_key_ex(ev, is_repeat) {
            restore_shell_after_hud(line, prompt_after_hud_exit, console_dirty);
        }
        return;
    }
    if let KeyEvent::Function(n @ 1..=4) = ev
        && !is_repeat
        && let Some(panel) = HudPanel::from_num(n)
    {
        console::set_cursor_visible(false);
        if let Err(reason) = hud.open(panel) {
            kprintln!("\n\x1b[33m[HUD]\x1b[0m Cannot open HUD: {}", reason);
            print_prompt();
            kprint!("{}", line);
            console::set_cursor_visible(true);
        }
        return;
    }

    match ev {
        KeyEvent::Char(ch) if ch != '\t' && line.len() < MAX_LINE_LEN => {
            line.push(ch);
            let mut buf = [0u8; 4];
            kprint!("{}", ch.encode_utf8(&mut buf));
        }
        KeyEvent::Backspace if line.pop().is_some() => kprint!("\x08 \x08"),
        KeyEvent::Ctrl('l') => {
            console::clear();
            print_prompt();
            kprint!("{}", line);
            console::set_cursor_visible(true);
        }
        KeyEvent::Ctrl('c') => {
            kprintln!("^C");
            line.clear();
            *hist_pos = None;
            print_prompt();
        }
        KeyEvent::Up if !history.is_empty() => {
            let idx = hist_pos.map_or(history.len() - 1, |i| i.saturating_sub(1));
            *hist_pos = Some(idx);
            let target = history[idx].clone();
            replace_input_line(line, &target);
        }
        KeyEvent::Down => {
            if let Some(i) = *hist_pos {
                if i + 1 < history.len() {
                    *hist_pos = Some(i + 1);
                    let target = history[i + 1].clone();
                    replace_input_line(line, &target);
                } else {
                    *hist_pos = None;
                    replace_input_line(line, "");
                }
            }
        }
        KeyEvent::Enter => {
            console::set_cursor_visible(false);
            kprintln!();
            let cmd = line.trim();
            if !cmd.is_empty() {
                if history.last().map(String::as_str) != Some(cmd) {
                    if history.len() >= MAX_HISTORY {
                        history.remove(0);
                    }
                    history.push(String::from(cmd));
                }
                execute_command(cmd, ctx, hud);
            }
            line.clear();
            *hist_pos = None;
            if hud.is_active() {
                *prompt_after_hud_exit = true;
            } else {
                console::refresh_status_bar();
                print_prompt();
                console::set_cursor_visible(true);
            }
        }
        _ => {}
    }
}

#[inline(never)]
fn execute_command(cmdline: &str, ctx: &SysMeta<'_>, hud: &mut HudController) {
    let mut parts = cmdline.split_whitespace();
    let Some(cmd) = parts.next() else { return };
    match cmd {
        "help" => cmd_help(),
        "clear" => console::clear(),
        "halt" => cmd_halt(),
        "reboot" => cmd_reboot(),
        "sysinfo" => cmd_sysinfo(ctx),
        "mem" => cmd_mem(parts.next()),
        "buddyinfo" => cmd_mem(Some("buddy")),
        "slabinfo" => cmd_mem(Some("slab")),
        "ps" => cmd_ps(),
        "sched" => cmd_sched(parts.next()),
        "smp" => cmd_smp(),
        "irq" => cmd_irq(),
        "disk" | "ahci" | "mount" => cmd_disk(),
        "ls" => cmd_ls(parts.next()),
        "cat" => cmd_cat(parts.next()),
        "stat" => cmd_stat(parts.next()),
        "sh" => cmd_sh(),
        "exec" => cmd_exec(parts.next()),
        "demo" => cmd_demo(parts.next()),
        "wt" | "layer" => cmd_wt(parts.next(), parts.next(), parts.next()),
        "bench-all" | "bench" => cmd_bench_all(),
        "bench-agent" => cmd_bench_agent(),
        "bench-crash" | "crash" => cmd_bench_crash(),
        "net" => cmd_net(parts.next()),
        "hud" => cmd_hud(parts.next(), hud),
        "audit" => cmd_audit(),
        other => kprintln!("\x1b[31mUnknown command:\x1b[0m '{}' (type 'help')", other),
    }
}

#[inline(never)]
fn cmd_help() {
    console::with_batch(|| {
        kprintln!("\x1b[1;36mVexelOS v0.7.0 Kernel Commands:\x1b[0m");
        kprintln!("  \x1b[33mhelp\x1b[0m / \x1b[33mclear\x1b[0m / \x1b[33mhalt\x1b[0m / \x1b[33mreboot\x1b[0m       Console & system power control");
        kprintln!("  \x1b[33mhud <1|2|3|4|off>\x1b[0m                    4-panel GOP Telemetry HUD (or F1-F4; Esc exits)");
        kprintln!("  \x1b[33msysinfo\x1b[0m / \x1b[33mmem [buddy|slab]\x1b[0m           CPU/paging/PIT telemetry & Buddy/SLUB stats");
        kprintln!("  \x1b[33mps\x1b[0m / \x1b[33msched [status|rr|mlfq|eevdf]\x1b[0m    Live task table & scheduler policy switch");
        kprintln!("  \x1b[33msmp\x1b[0m / \x1b[33mirq\x1b[0m / \x1b[33mdisk\x1b[0m (mount/ahci)       4-core SMP, IRQ counters, VFS mounts & AHCI");
        kprintln!("  \x1b[33mls [path]\x1b[0m / \x1b[33mcat <path>\x1b[0m / \x1b[33mstat <path>\x1b[0m VFS browse, streaming read & metadata");
        kprintln!("  \x1b[33msh\x1b[0m / \x1b[33mexec <path>\x1b[0m                     Launch Ring 3 /bin/sh.elf or static ELF64");
        kprintln!("  \x1b[33mdemo <agent|contracts|mmap|swarm|net>\x1b[0m Ring 3 subsystem & AI-Native contract demos");
        kprintln!("  \x1b[33mwt|layer [status|ls|diff|log|commit|rewind|apply|discard]\x1b[0m LayerFS /wt timeline & CAS");
        kprintln!("  \x1b[33mbench-all\x1b[0m / \x1b[33mbench-agent\x1b[0m / \x1b[33mbench-crash\x1b[0m RDTSC benchmarks & 65-pt crash sweep");
        kprintln!("  \x1b[33mnet [info|dhcp]\x1b[0m / \x1b[33maudit\x1b[0m              Intel e1000 TCP/IP & Capsicum audit ring");
    });
}

fn cmd_halt() {
    kprintln!("\x1b[33m[POWER]\x1b[0m Syncing filesystems and halting CPU...");
    let _ = vfs::sync_all();
    crate::hlt_loop();
}

fn cmd_reboot() {
    kprintln!("\x1b[33m[POWER]\x1b[0m Syncing filesystems and triggering hardware reset...");
    let _ = vfs::sync_all();
    crate::arch::cli();
    unsafe { core::arch::asm!("out 0x64, al", in("al") 0xFEu8, options(nomem, nostack)); }
    crate::hlt_loop();
}

#[inline(never)]
fn cmd_sysinfo(ctx: &SysMeta<'_>) {
    console::with_batch(|| {
        let f = cpu::features();
        let s = cpu::active_state();
        let b = buddy::stats();
        kprintln!("\x1b[1;36m=== VexelOS v0.7.0 System Info ===\x1b[0m");
        kprintln!(
            "  Platform   : {} {} ({}) | CPU: {} (~{} MHz, tsc/tick={})",
            ctx.bootloader_name, ctx.bootloader_ver, ctx.firmware_name,
            s.vendor_str().trim(), pit::estimated_cpu_mhz(), pit::tsc_per_tick()
        );
        kprintln!(
            "  Memory     : Used {} MiB ({}f) | Free {} MiB ({}f) | Total {} MiB ({}f)",
            b.used_mib(), b.used_frames, b.free_mib(), b.free_frames, b.total_mib(), b.total_frames
        );
        kprintln!(
            "  CPU/Paging : NXE={} WP={} PGE={} SMEP={} PCIDE={} PAT={} (cpuid: pcid={} invpcid={} inv_tsc={})",
            s.nxe_enabled, s.wp_enabled, s.pge_enabled, s.smep_enabled,
            s.pcide_enabled, s.pat_enabled, f.pcid, f.invpcid, f.invariant_tsc
        );
        match vmm::fb_cache_mode() {
            vmm::FbCacheMode::PatWc { slot, pages_4k, pages_2m } => kprintln!(
                "  FB Cache   : WC (PAT PA{}, IA32_PAT={:#018x}, 4K={} 2M={})",
                slot, s.pat_msr, pages_4k, pages_2m
            ),
            vmm::FbCacheMode::Inherited(r) => kprintln!("  FB Cache   : inherited ({})", r),
            vmm::FbCacheMode::NoFramebuffer => kprintln!("  FB Cache   : none (serial-only)"),
        }
        kprintln!(
            "  Addressing : HHDM={:#018x} KVirt={:#018x} KPhys={:#018x} PML4={:#018x} IST1={:#018x}",
            hhdm_offset(), ctx.kernel_virt, ctx.kernel_phys,
            vmm::active_pml4_phys().as_u64(), gdt::ist1_stack_top()
        );
        kprintln!(
            "  Timer/Traps: PIT=100Hz ticks={} uptime={}ms  #BP={}  #PF(demand)={}  PS/2_irqs={}",
            pit::ticks(), pit::uptime_ms(), idt::breakpoint_count(),
            idt::demand_fault_count(), ps2::irq_count()
        );
    });
}

#[inline(never)]
fn cmd_mem(section: Option<&str>) {
    console::with_batch(|| {
        let (show_buddy, show_slab) = match section {
            None => (true, true),
            Some("buddy") => (true, false),
            Some("slab") => (false, true),
            _ => {
                kprintln!("\x1b[33mUsage:\x1b[0m mem [buddy|slab]");
                return;
            }
        };
        if show_buddy {
            let st = buddy::stats();
            kprintln!("\x1b[1;36m=== Buddy Allocator (Order 0..=10) ===\x1b[0m");
            kprintln!(
                "  Total: {}f ({} MiB) | Used: {}f ({} MiB) | Free: {}f ({} MiB) | Slab={}f Meta={}f",
                st.total_frames, st.total_mib(), st.used_frames, st.used_mib(),
                st.free_frames, st.free_mib(), st.slab_frames, st.metadata_frames
            );
            kprintln!(
                "  Ops  : allocs={} frees={} splits={} coalesces={}",
                st.alloc_count, st.free_count, st.split_count, st.coalesce_count
            );
            for order in 0..buddy::NUM_ORDERS {
                let block_kib = 4usize << order;
                let count = st.free_blocks_by_order[order];
                if count > 0 || section == Some("buddy") {
                    kprintln!("  O{:<2} ({:4} KiB): {:6} blocks ({:7} KiB)", order, block_kib, count, count * block_kib);
                }
            }
        }
        if show_slab {
            let snap = slub::snapshot();
            kprintln!("\x1b[1;36m=== SLUB Kernel Heap ===\x1b[0m");
            kprintln!("  Cache          ObjSz  Active/Total  Slabs(P/F)  Pages  Allocs   Frees");
            for c in &snap.caches {
                kprintln!(
                    "  {:<13}  {:5}  {:6}/{:<6}  {:4}({}/{})   {:5}  {:6}  {:6}",
                    c.name, c.object_size, c.active_objects, c.total_objects,
                    c.active_slabs, c.partial_slabs, c.full_slabs, c.pages, c.alloc_count, c.free_count
                );
            }
            kprintln!(
                "  Totals: active_objs={} slab_pages={} | Large(>2K): allocs={} frees={} active_pages={}",
                snap.total_active_objects, snap.total_slab_pages,
                snap.large_alloc_count, snap.large_free_count, snap.large_active_pages
            );
        }
    });
}

#[inline(never)]
fn cmd_ps() {
    console::with_batch(|| {
        let snaps = sched::task_snapshots();
        kprintln!("\x1b[1;36m=== Live Task Table (Policy: {}, Tasks: {}) ===\x1b[0m", sched::current_policy(), snaps.len());
        kprintln!("  TID  NAME            STATE      PRIO(B/E)  ROLE    VRUNTIME     VDEADLINE    TICKS   SWITCHES");
        for t in &snaps {
            let role = if t.is_idle {
                "IDLE"
            } else if t.effective_prio >= sched::task::PRIO_RT_LOW {
                if t.effective_prio > t.base_prio { "RT/PIP" } else { "RT" }
            } else if t.effective_prio > t.base_prio {
                "PIP"
            } else {
                match t.agent_role {
                    sched::task::AgentRole::Coordinator => "COORD",
                    sched::task::AgentRole::Worker => "WORK",
                    sched::task::AgentRole::IdleGc => "IDLEGC",
                }
            };
            kprintln!(
                "  {:3}  {:<14}  {:<9}  {:2}/{:<2} (Q{})  {:<6}  {:11}  {:11}  {:5}   {:8}",
                t.tid, t.name(), t.state.short_label(), t.base_prio, t.effective_prio,
                t.mlfq_level, role, t.vruntime, t.vdeadline, t.ticks_run, t.switches
            );
        }
    });
}

#[inline(never)]
fn cmd_sched(arg: Option<&str>) {
    match arg.unwrap_or("status") {
        "status" => console::with_batch(|| {
            let st = sched::status();
            kprintln!("\x1b[1;36m=== Scheduler Status ===\x1b[0m");
            kprintln!(
                "  Policy: \x1b[33m{}\x1b[0m | CurTID={} | Tasks={} | Ready(N/RT)={}/{} | Sleep={} | Switches={}",
                st.policy, st.current_tid, st.total_tasks, st.runnable_normal, st.runnable_rt, st.sleeping, st.total_switches
            );
            kprintln!(
                "  EEVDF : avg_vruntime={} | PIP={} (inherits={}, restores={}) | Trace={}/{} ({} total)",
                st.avg_vruntime, if st.pip_enabled { "ON" } else { "OFF" },
                st.trace.pip_inherits, st.trace.pip_restores, st.trace.buffered, st.trace.capacity, st.trace.total_events
            );
        }),
        "rr" | "mlfq" | "eevdf" => {
            let pol = match arg.unwrap() {
                "rr" => SchedPolicy::Rr,
                "mlfq" => SchedPolicy::Mlfq,
                _ => SchedPolicy::Eevdf,
            };
            let moved = sched::set_policy(pol);
            console::refresh_status_bar();
            kprintln!("\x1b[32m[SCHED]\x1b[0m Active policy -> \x1b[33m{}\x1b[0m (migrated {} tasks)", pol, moved);
        }
        other => kprintln!("\x1b[33mUsage:\x1b[0m sched [status|rr|mlfq|eevdf] (got '{}')", other),
    }
}

#[inline(never)]
fn cmd_smp() {
    let cpus = sched::cpu_snapshots();
    console::with_batch(|| {
        kprintln!("\x1b[1;36m=== SMP & xAPIC/IOAPIC Status ===\x1b[0m");
        kprintln!(
            "  CPUs: online={}/{} | xAPIC={} ({:#x}) | IOAPIC={} ({:#x}) | TLB Shootdowns={}",
            smp::online_cpu_count(), smp::total_cpu_count(),
            if apic::is_enabled() { "on" } else { "off" }, apic::lapic_phys(),
            if apic::ioapic_is_enabled() { "on" } else { "off" }, apic::ioapic_phys(),
            smp::tlb_shootdown_total()
        );
        kprintln!("  CPU  LAPIC  ON   TID  TASK             BUSY%  SWITCHES    LAPIC_TICKS  IPI_TLB     IPI_RESCHED");
        for c in &cpus {
            kprintln!(
                "  {:>3}  {:>5}  {:<3}  {:>3}  {:<15.15}  {:>4}%  {:>10}  {:>11}  {:>10}  {:>11}",
                c.cpu_id, c.lapic_id, if c.online { "yes" } else { "no" }, c.running_tid,
                c.running_name(), c.util_pct(), c.switches, c.lapic_ticks, c.ipi_tlb, c.ipi_resched
            );
        }
    });
}

#[inline(never)]
fn cmd_irq() {
    let cpus = sched::cpu_snapshots();
    let lapic: u64 = cpus.iter().map(|c| c.lapic_ticks).sum();
    let ipi_tlb: u64 = cpus.iter().map(|c| c.ipi_tlb).sum();
    let ipi_resched: u64 = cpus.iter().map(|c| c.ipi_resched).sum();
    let ctrl = if apic::ioapic_is_enabled() { "IOAPIC" } else { "8259A-PIC" };
    console::with_batch(|| {
        kprintln!("\x1b[1;36m=== Hardware Interrupt Telemetry ===\x1b[0m");
        kprintln!("  SOURCE        VEC    DELIVERY      COUNT");
        kprintln!("  PIT           0x20   {:<12}  {}", ctrl, pit::ticks());
        kprintln!("  PS2           0x21   {:<12}  {}", ctrl, ps2::irq_count());
        kprintln!("  LAPIC_TIMER   0x40   {:<12}  {}", if apic::is_enabled() { "LAPIC-LVT" } else { "Off" }, lapic);
        kprintln!(
            "  AHCI_DMA      0x44   {:<12}  {} (disks={}, rd={}, wr={})",
            ahci::irq_mode_label(), ahci::irq_count(), ahci::disk_count(), ahci::dma_reads(), ahci::dma_writes()
        );
        kprintln!(
            "  E1000_NET     0x45   {:<12}  {} (tx={}, rx={})",
            e1000::irq_mode_label(), e1000::irq_count(), e1000::tx_packets(), e1000::rx_packets()
        );
        kprintln!("  IPI_TLB       0xF0   xAPIC-IPI     {}", ipi_tlb);
        kprintln!("  IPI_RESCHED   0xF1   xAPIC-IPI     {}", ipi_resched);
        kprintln!("  SPURIOUS      0xFF   xAPIC-SVR     {}", idt::apic_spurious_count());
    });
}

#[inline(never)]
fn cmd_disk() {
    let st = ahci::stats();
    console::with_batch(|| {
        kprintln!("\x1b[1;36m=== VFS Mounts & Storage Devices ===\x1b[0m");
        for m in vfs::list_mounts() {
            kprintln!(
                "  {:<24} on {:<12} type {:<8} ({})",
                m.source, m.mountpoint, m.fs_type, if m.read_only { "ro" } else { "rw" }
            );
        }
        kprintln!("  Active /mnt/ext4 backend: {}", fs::ext4_source_kind());
        if st.present {
            kprintln!(
                "  AHCI HBA: pci={:04x}:{:04x} ver={}.{} disks={} irq={}({}) gsi={} dma_rd={} dma_wr={} sectors={}",
                st.vendor_id, st.device_id, (st.version >> 16) & 0xFFFF, st.version & 0xFFFF,
                st.disks, st.irq_count, st.irq_mode, st.irq_gsi, st.dma_reads, st.dma_writes, st.dma_sectors
            );
        }
        for d in block::list_devices() {
            kprintln!(
                "  dev#{:<2} {:<10} {:<15} fs={:<6} sectors={:<7} ({} KiB) {}",
                d.dev_id, d.name, d.kind, d.detected_fs, d.sector_count,
                (d.sector_count * 512) / 1024, if d.read_only { "RO" } else { "RW" }
            );
        }
    });
}

#[inline(never)]
fn cmd_ls(path: Option<&str>) {
    console::with_batch(|| {
        let target = path.unwrap_or("/");
        match vfs::readdir(target) {
            Ok(entries) => {
                let norm = vfs::normalize_path(target).unwrap_or_else(|_| String::from(target));
                kprintln!("\x1b[1;36m=== ls {} ({} entries) ===\x1b[0m", norm, entries.len());
                for e in entries {
                    let child = if norm == "/" { alloc::format!("/{}", e.name) } else { alloc::format!("{}/{}", norm, e.name) };
                    let size = vfs::stat(&child).map(|m| m.size).unwrap_or(0);
                    let color = match e.file_type {
                        vfs::FileType::Dir => "\x1b[1;34m",
                        vfs::FileType::Symlink => "\x1b[36m",
                        _ => "\x1b[0m",
                    };
                    kprintln!("  [{}]  ino={:<8} {:8} B  {}{}\x1b[0m", e.file_type.short_tag(), e.ino, size, color, e.name);
                }
            }
            Err(e) => kprintln!("\x1b[31mls '{}':\x1b[0m {}", target, e),
        }
    });
}

#[inline(never)]
fn cmd_cat(path: Option<&str>) {
    console::with_batch(|| {
        let Some(target) = path else {
            kprintln!("\x1b[33mUsage:\x1b[0m cat <path>");
            return;
        };
        const MAX_DISPLAY: usize = 4096;
        let resolved = match vfs::resolve_from("/", target) {
            Ok(r) if !r.trailing_slash => r,
            Ok(_) => { kprintln!("\x1b[31mcat '{}':\x1b[0m {}", target, vfs::VfsError::NotDir); return; }
            Err(e) => { kprintln!("\x1b[31mcat '{}':\x1b[0m {}", target, e); return; }
        };
        let meta = match resolved.fs.lookup(&resolved.rel_path) {
            Ok(m) if m.file_type != vfs::FileType::Dir => m,
            Ok(_) => { kprintln!("\x1b[31mcat '{}':\x1b[0m {}", target, vfs::VfsError::IsDir); return; }
            Err(e) => { kprintln!("\x1b[31mcat '{}':\x1b[0m {}", target, e); return; }
        };

        let mut buf = alloc::vec![0u8; MAX_DISPLAY];
        let mut proc_snap: Option<String> = None;
        let (mut offset, mut displayed, mut ended_nl) = (0u64, 0usize, true);
        while displayed < MAX_DISPLAY {
            match resolved.fs.read_bound_with_snapshot(&resolved.rel_path, meta.ino, offset, &mut buf[..MAX_DISPLAY - displayed], &mut proc_snap) {
                Ok(0) => break,
                Ok(n) => {
                    let text = String::from_utf8_lossy(&buf[..n]);
                    kprint!("{}", text);
                    ended_nl = text.ends_with('\n');
                    offset = offset.saturating_add(n as u64);
                    displayed += n;
                }
                Err(e) => { kprintln!("\x1b[31mcat '{}':\x1b[0m {}", target, e); return; }
            }
        }
        if !ended_nl { kprintln!(); }
        let full = meta.size.max(offset);
        if full > displayed as u64 {
            kprintln!("\x1b[90m... ({} more bytes omitted; total {} bytes)\x1b[0m", full - displayed as u64, full);
        }
    });
}

#[inline(never)]
fn cmd_stat(path: Option<&str>) {
    console::with_batch(|| {
        let Some(target) = path else { kprintln!("\x1b[33mUsage:\x1b[0m stat <path>"); return; };
        match vfs::stat(target) {
            Ok(m) => kprintln!(
                "\x1b[1;36m=== stat {} ===\x1b[0m\n  Type={} ({}) Ino={} Size={}B Mode={:04o} Links={} FS={}",
                target, m.file_type.short_tag().trim(), m.file_type.mode_char(), m.ino, m.size, m.mode, m.nlink, m.fs_type
            ),
            Err(e) => kprintln!("\x1b[31mstat '{}':\x1b[0m {}", target, e),
        }
    });
}

#[inline(never)]
fn cmd_sh() {
    let argv = alloc::vec![String::from("/bin/sh.elf")];
    let res = user::run_elf_with_args_and_prompt_and_wait("/bin/sh.elf", &argv, "");
    tty::force_release_foreground();
    match res {
        Ok((pid, code)) => kprintln!(
            "{}[SH]\x1b[0m /bin/sh.elf (pid={}) exited with status {} (returned to vexel>)",
            if code == 0 { "\x1b[32m" } else { "\x1b[33m" }, pid, code
        ),
        Err(reason) => kprintln!("\x1b[31m[SH] Failed:\x1b[0m {}", reason),
    }
}

#[inline(never)]
fn cmd_exec(path: Option<&str>) {
    let Some(target) = path else { kprintln!("\x1b[33mUsage:\x1b[0m exec <path>"); return; };
    kprintln!("\x1b[1;36m[EXEC]\x1b[0m Launching Ring 3 ELF64 '{}'...", target);
    let res = user::run_elf_and_wait(target);
    tty::force_release_foreground();
    match res {
        Ok((pid, code)) => kprintln!(
            "{}[EXEC]\x1b[0m '{}' (pid={}) exited with status {}",
            if code == 0 { "\x1b[32m" } else { "\x1b[33m" }, target, pid, code
        ),
        Err(reason) => kprintln!("\x1b[31m[EXEC] Failed '{}':\x1b[0m {}", target, reason),
    }
}

#[inline(never)]
fn run_ring3_demo(tag: &str, banner: &str, elf_path: &str, cleanup_path: Option<&str>) {
    console::with_batch(|| {
        kprintln!("\x1b[1;36m=== {} ===\x1b[0m", banner);
        let res = user::run_elf_and_wait(elf_path);
        if let Some(p) = cleanup_path {
            let _ = vfs::unlink(p);
        }
        match res {
            Ok((pid, code)) => {
                let st = user::cap::audit_stats();
                kprintln!(
                    "{}[{}]\x1b[0m pid={} exit={} | audit: drv={} rev={} net={} cap={} | dom={} tcp={} mmap_pin={}",
                    if code == 0 { "\x1b[32m" } else { "\x1b[33m" },
                    tag, pid, code, st.derives, st.revokes, st.net_denials, st.cap_mode_denials,
                    domain::active_domain_count(), net::tcp::active_count(), page_cache::mmap_pinned_pages()
                );
            }
            Err(e) => kprintln!("\x1b[31m[{}] Failed:\x1b[0m {}", tag, e),
        }
    });
}

#[inline(never)]
fn cmd_demo(which: Option<&str>) {
    match which {
        Some("agent") => {
            if let Err(e) = bench_agent::run_demo_agent() {
                kprintln!("\x1b[31m[DEMO AGENT] Failed:\x1b[0m {}", e);
            }
        }
        Some("contracts") => run_ring3_demo("DEMO CONTRACTS", "Stage 2A AI-Native Kernel Contracts (/bin/contract_demo.elf)", "/bin/contract_demo.elf", None),
        Some("mmap") => run_ring3_demo("DEMO MMAP", "M14 Unified File-Backed mmap (/bin/mmap_demo.elf)", "/bin/mmap_demo.elf", Some("/mnt/ext4/mmap_test.bin")),
        Some("swarm") => run_ring3_demo("DEMO SWARM", "M12 Execve + Pipe + Cap-IPC + EventPoll (/bin/swarm_demo.elf)", "/bin/swarm_demo.elf", None),
        Some("net") => run_ring3_demo("DEMO NET", "M8a Intel e1000 TCP/IP + CAP_NET (/bin/net_demo.elf)", "/bin/net_demo.elf", None),
        _ => kprintln!("\x1b[33mUsage:\x1b[0m demo <agent|contracts|mmap|swarm|net>"),
    }
}

#[inline(never)]
fn cmd_bench_all() {
    let _ = bench::run_all_benchmarks();
}

#[inline(never)]
fn cmd_bench_agent() {
    if let Err(e) = bench_agent::run_bench_agent() {
        kprintln!("\x1b[31m[BENCH-AGENT] Failed:\x1b[0m {}", e);
    }
}

#[inline(never)]
fn sample_crash_bench_mem_baseline() -> (usize, usize, usize, usize, usize) {
    sched::reap_exited();
    checkout::gc_drain();
    buddy::drain_deferred_refcount_releases();
    crate::mm::address_space::SandboxMemAccount::drain_deferred_vm_refunds();
    let b = buddy::stats();
    let s_objs = crate::mm::slub::snapshot().total_active_objects;
    let pc = page_cache::stats().cached_pages;
    let rd = block::ramdisk_overlay_frames();
    (b.free_frames, b.slab_frames, s_objs, pc, rd)
}

#[inline(never)]
fn cmd_bench_crash() {
    console::with_batch(|| {
        let Some(ext4) = fs::mounted_ext4() else {
            kprintln!("\x1b[31mbench-crash:\x1b[0m /mnt/ext4 is not mounted");
            return;
        };
        #[cfg(feature = "qemu-test")]
        let mut did_cold_warmup = false;
        if !CRASH_BENCH_WARMED.swap(true, Ordering::AcqRel) {
            if let Err(e) = ext4.run_crash_consistency_bench() {
                CRASH_BENCH_WARMED.store(false, Ordering::Release);
                kprintln!("\x1b[31mbench-crash failed:\x1b[0m {}", e);
                return;
            }
            #[cfg(feature = "qemu-test")]
            {
                did_cold_warmup = true;
            }
        }
        let (b0_free, b0_slab, s0_objs, pc0, rd0) = sample_crash_bench_mem_baseline();
        match ext4.run_crash_consistency_bench() {
            Ok(r) => {
                let (b1_free, b1_slab, s1_objs, pc1, rd1) = sample_crash_bench_mem_baseline();
                let buddy_leaked = ((b0_free as isize) - (b1_free as isize))
                    - ((b1_slab as isize) - (b0_slab as isize))
                    - ((pc1 as isize) - (pc0 as isize))
                    - ((rd1 as isize) - (rd0 as isize));
                let slub_leaked = (s1_objs as isize) - (s0_objs as isize);
                #[cfg(feature = "qemu-test")]
                {
                    *LAST_SHELL_CRASH_BENCH.lock() = Some(ShellCrashBenchOutcome {
                        crash_points: r.crash_points,
                        whole_block_cuts: r.whole_block_cuts,
                        torn_4k_sector_cuts: r.torn_4k_sector_cuts,
                        corruptions: r.corruptions,
                        buddy_leaked,
                        slub_leaked,
                        did_cold_warmup,
                    });
                }
                kprintln!(
                    "[BENCH-CRASH] ext4 JBD2 WAL Power-Loss Fault Injection: crash_points={} (whole_block={}, torn_4k_sector={}, traced_writes={}, traced_flushes={}) | state_S0={} state_S1={} state_S2={} | jbd2_replays={} torn_rollbacks={} | corruptions={} | avg_recovery={} cyc | buddy_leaked={} slub_leaked={} zero_leak={}",
                    r.crash_points, r.whole_block_cuts, r.torn_4k_sector_cuts, r.total_traced_writes,
                    r.total_traced_flushes, r.state_s0, r.state_s1, r.state_s2, r.jbd2_replays,
                    r.torn_rollbacks, r.corruptions, r.avg_recovery_cycles,
                    buddy_leaked, slub_leaked,
                    if buddy_leaked == 0 && slub_leaked == 0 { "ok" } else { "LEAK" }
                );
            }
            Err(e) => kprintln!("\x1b[31mbench-crash failed:\x1b[0m {}", e),
        }
    });
}

#[inline(never)]
fn cmd_net(subcmd: Option<&str>) {
    match subcmd {
        Some("info") | None => console::with_batch(|| {
            kprintln!("\x1b[1;36m=== Network Interface (Intel e1000) ===\x1b[0m");
            if !e1000::is_present() {
                kprintln!("  NIC  : \x1b[33mNot Present\x1b[0m (pass -netdev user,id=n0 -device e1000,netdev=n0)");
                return;
            }
            let (cfg, mac) = (net::config(), e1000::mac_addr());
            kprintln!(
                "  NIC  : Intel e1000 ({:#06x}) Link={} MAC={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                e1000::device_id(), if e1000::link_up() { "\x1b[32mUP\x1b[0m" } else { "\x1b[31mDOWN\x1b[0m" },
                mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
            );
            kprintln!(
                "  IPv4 : {} ({}) Mask={} GW={} DNS={} | tx={} rx={} tcp={}/{}",
                Ipv4Fmt(cfg.ipv4_be), if cfg.configured { "DHCP" } else { "unconfigured" },
                Ipv4Fmt(cfg.netmask_be), Ipv4Fmt(cfg.gateway_be), Ipv4Fmt(cfg.dns_be),
                e1000::tx_packets(), e1000::rx_packets(), net::tcp::active_count(), net::tcp::MAX_TCP_CONNS
            );
        }),
        Some("dhcp") => match net::dhcp::acquire(2500) {
            Ok(c) => kprintln!(
                "\x1b[32m[NET]\x1b[0m DHCP ok: ip={} mask={} gw={} dns={}",
                Ipv4Fmt(c.ipv4_be), Ipv4Fmt(c.netmask_be), Ipv4Fmt(c.gateway_be), Ipv4Fmt(c.dns_be)
            ),
            Err(e) => kprintln!("\x1b[31m[NET]\x1b[0m DHCP failed: {}", e),
        },
        Some(other) => kprintln!("\x1b[33mUsage:\x1b[0m net [info|dhcp] (got '{}')", other),
    }
}

#[inline(never)]
fn cmd_wt(subcmd: Option<&str>, arg1: Option<&str>, arg2: Option<&str>) {
    fn resolve<'a>(name_opt: Option<&'a str>, usage: &str) -> Option<(&'a str, u64)> {
        let Some(name) = name_opt else {
            kprintln!("\x1b[33mUsage:\x1b[0m {}", usage);
            return None;
        };
        let Some(wt_id) = checkout::find_id_by_name(name) else {
            kprintln!("\x1b[33m[WT]\x1b[0m No active LayerFS branch '/wt/{}'.", name);
            return None;
        };
        Some((name, wt_id))
    }
    match subcmd {
        None | Some("status") | Some("ls") => console::with_batch(|| {
            let t = checkout::telemetry();
            kprintln!("\x1b[1;36m=== /wt LayerFS Branches & CAS Telemetry ===\x1b[0m");
            kprintln!(
                "  Branches={} Created={} Commits={} Forks={} Rewinds={} Applies={} Epoch={}",
                t.active_checkouts, t.total_created, t.total_snaps,
                t.total_forks, t.total_rewinds, t.total_applies, t.change_epoch
            );
            kprintln!(
                "  CAS={}b/{}p dedup_hits={} saved={}p | MemTier={}p Trash={} Conflicts={} Secrets={}",
                t.cas_blobs, t.cas_pages, t.cas_dedup_hits, t.cas_dedup_saved_pages,
                t.mem_tier_pages, t.trash_pending, t.conflict_denials, t.secret_denials
            );
            match vfs::readdir("/wt") {
                Ok(entries) if entries.is_empty() => kprintln!("  /wt: (empty)"),
                Ok(entries) => {
                    for e in entries { kprintln!("  /wt/{} (ino={})", e.name, e.ino); }
                }
                Err(e) => kprintln!("  /wt: unavailable ({})", e),
            }
        }),
        Some("diff") => console::with_batch(|| {
            let Some((name, wt_id)) = resolve(arg1, "wt diff <name>") else { return };
            match checkout::diff_checkout(wt_id) {
                Ok((entries, truncated)) => {
                    kprintln!(
                        "\x1b[1;36m=== LayerFS Diff (/wt/{}, {} Source changes{}) ===\x1b[0m",
                        name, entries.len(), if truncated { " (truncated)" } else { "" }
                    );
                    if entries.is_empty() {
                        kprintln!("  (no staged Source changes)");
                    } else {
                        for (tag, rel) in &entries { kprintln!("  {} {}", tag, rel); }
                    }
                }
                Err(e) => kprintln!("\x1b[31m[WT DIFF] Failed:\x1b[0m {:?}", e),
            }
        }),
        Some("log") => console::with_batch(|| {
            let Some((name, wt_id)) = resolve(arg1, "wt log <name>") else { return };
            match checkout::log_commits(wt_id, 16) {
                Ok(entries) => {
                    kprintln!("\x1b[1;36m=== LayerFS Commit Log (/wt/{}, {} commits) ===\x1b[0m", name, entries.len());
                    if entries.is_empty() {
                        kprintln!("  (at baseline C_0; no commits yet)");
                    } else {
                        for e in &entries {
                            let h = &e.manifest_hash;
                            kprintln!(
                                "  #{} parent=#{} tick={} gen={} changed={} entries={} pages={} hash={:02x}{:02x}{:02x}{:02x}",
                                e.commit_id, e.parent_id, e.tick, e.branch_gen,
                                e.changed_entries, e.entry_count, e.blob_pages, h[0], h[1], h[2], h[3]
                            );
                        }
                    }
                }
                Err(e) => kprintln!("\x1b[31m[WT LOG] Failed:\x1b[0m {:?}", e),
            }
        }),
        Some("commit") => {
            let Some((name, wt_id)) = resolve(arg1, "wt commit <name>") else { return };
            match checkout::commit_checkout(wt_id, false) {
                Ok(e) => kprintln!(
                    "\x1b[32m[WT COMMIT]\x1b[0m /wt/{} -> commit #{} (parent=#{}, changed={}, pages={})",
                    name, e.commit_id, e.parent_id, e.changed_entries, e.blob_pages
                ),
                Err(e) => kprintln!("\x1b[31m[WT COMMIT] Failed:\x1b[0m {:?}", e),
            }
        }
        Some("rewind") => {
            let Some((name, wt_id)) = resolve(arg1, "wt rewind <name> <commit_id>") else { return };
            let Some(cid) = arg2.and_then(|s| s.parse::<u64>().ok()) else {
                kprintln!("\x1b[33mUsage:\x1b[0m wt rewind <name> <commit_id> (0 = baseline C_0)");
                return;
            };
            match checkout::rewind_checkout(wt_id, cid) {
                Ok(new_gen) => kprintln!("\x1b[32m[WT REWIND]\x1b[0m /wt/{} -> #{} (gen={})", name, cid, new_gen),
                Err(e) => kprintln!("\x1b[31m[WT REWIND] Failed:\x1b[0m {:?}", e),
            }
        }
        Some("apply") => {
            let Some((name, wt_id)) = resolve(arg1, "wt apply <name>") else { return };
            match checkout::apply_checkout(wt_id) {
                Ok(n) => kprintln!("\x1b[32m[WT APPLY]\x1b[0m /wt/{} merged {} Source changes via JBD2 WAL.", name, n),
                Err(e) => kprintln!("\x1b[31m[WT APPLY] Failed:\x1b[0m {:?}", e),
            }
        }
        Some("discard") => {
            let Some((name, wt_id)) = resolve(arg1, "wt discard <name>") else { return };
            match checkout::discard_checkout(wt_id, None, true) {
                Ok(()) => kprintln!("\x1b[32m[WT DISCARD]\x1b[0m Destroyed /wt/{}.", name),
                Err(e) => kprintln!("\x1b[31m[WT DISCARD] Failed:\x1b[0m {:?}", e),
            }
        }
        Some(other) => kprintln!(
            "\x1b[33mUsage:\x1b[0m wt [status|ls|diff <name>|log <name>|commit <name>|rewind <name> <id>|apply <name>|discard <name>] (got '{}')",
            other
        ),
    }
}

#[inline(never)]
fn cmd_audit() {
    console::with_batch(|| {
        let (st, events) = (user::cap::audit_stats(), user::cap::audit_snapshot());
        kprintln!(
            "\x1b[1;36m=== Security Audit Ring (total={}, drv={}, rev={}, EACCES={}, ECAP={}, EREV={}, net={}, faults={}) ===\x1b[0m",
            st.total_events, st.derives, st.revokes, st.cap_denials, st.cap_mode_denials, st.revoked_denials, st.net_denials, st.user_faults
        );
        if events.is_empty() {
            kprintln!("  (no audit events yet; run 'demo agent', 'demo contracts' or 'demo net')");
            return;
        }
        kprintln!("  SEQ  TICK   PID  EVENT         FD   RIGHTS  DETAIL");
        for ev in &events[events.len().saturating_sub(16)..] {
            use user::cap::AuditEventKind as K;
            if ev.kind == K::UserFault || ev.kind == K::SysretBlocked || (ev.kind == K::MemQuotaDenied && ev.fault_va != 0) {
                kprintln!("  {:3}  {:5}  {:3}  {:<12}  -    ------  {} (va={:#x} rip={:#x})", ev.seq, ev.tick, ev.pid, ev.kind.label(), ev.detail, ev.fault_va, ev.fault_rip);
            } else if matches!(ev.kind, K::CapModeEnter | K::CapModeDenied | K::SecretDenied | K::MemQuotaDenied | K::RoleEscalationDenied | K::ConflictDenied | K::NetDenied) {
                kprintln!("  {:3}  {:5}  {:3}  {:<12}  -    ------  {}", ev.seq, ev.tick, ev.pid, ev.kind.label(), ev.detail);
            } else {
                kprintln!("  {:3}  {:5}  {:3}  {:<12}  {:2}   {}  {} (req={}, tok={})", ev.seq, ev.tick, ev.pid, ev.kind.label(), ev.fd, ev.rights, ev.detail, ev.req_rights, ev.token_id);
            }
        }
    });
}

#[inline(never)]
fn cmd_hud(arg: Option<&str>, hud: &mut HudController) {
    let panel = match arg {
        Some("1") | Some("mem") => HudPanel::Memory,
        Some("2") | Some("vmm") => HudPanel::Vmm,
        Some("3") | Some("sched") => HudPanel::Sched,
        Some("4") | Some("fs") | Some("sec") => HudPanel::FsSec,
        Some("off") => {
            let _ = hud.close();
            kprintln!("\x1b[32m[HUD]\x1b[0m Returned to interactive vexel> console.");
            return;
        }
        _ => {
            kprintln!("\x1b[33mUsage:\x1b[0m hud <1|2|3|4|off> (or press F1-F4; Esc exits)");
            return;
        }
    };
    if let Err(reason) = hud.open(panel) {
        kprintln!("\x1b[33m[HUD]\x1b[0m Cannot open HUD: {}", reason);
    }
}

#[cfg(feature = "qemu-test")]
pub fn debug_is_crash_bench_warmed() -> bool {
    CRASH_BENCH_WARMED.load(Ordering::Acquire)
}

#[cfg(feature = "qemu-test")]
pub fn debug_reset_crash_bench_warmed_for_test() {
    CRASH_BENCH_WARMED.store(false, Ordering::Release);
    *LAST_SHELL_CRASH_BENCH.lock() = None;
}

/// 仅限 `qemu-test`：在调用者当前受保护 16 KiB 内核任务栈上构造与 `shell::run` 等价的交互栈状态，
/// 逐字节经 `serial_byte_to_key` -> `dispatch_key_event` -> `execute_command` 真实驱动交互命令分发链。
#[cfg(feature = "qemu-test")]
#[inline(never)]
pub fn debug_dispatch_serial_line_for_test(serial_bytes: &[u8]) -> Option<ShellCrashBenchOutcome> {
    let ctx = SysMeta {
        bootloader_name: "Limine",
        bootloader_ver: "qemu-test",
        firmware_name: "QEMU",
        kernel_phys: 0,
        kernel_virt: 0xffff_ffff_8000_0000,
    };
    let mut line = String::with_capacity(MAX_LINE_LEN);
    let mut history: Vec<String> = Vec::new();
    let mut hist_pos: Option<usize> = None;
    let mut hud = HudController::new(ctx.kernel_virt);
    let mut prompt_after_hud_exit = false;

    *LAST_SHELL_CRASH_BENCH.lock() = None;
    for &byte in serial_bytes {
        if let Some(ev) = serial_byte_to_key(byte) {
            dispatch_key_event(
                ev,
                false,
                &mut line,
                &mut history,
                &mut hist_pos,
                &ctx,
                &mut hud,
                &mut prompt_after_hud_exit,
            );
        }
    }
    if hud.is_active() {
        let _ = hud.close();
    }
    LAST_SHELL_CRASH_BENCH.lock().take()
}
