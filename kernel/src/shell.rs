//! VexelOS M2 交互式内核控制台（`vexel> `，运行于受保护内核栈 TID 1）。
//!
//! 同时消费 PS/2 IRQ1 键盘环形缓冲区与非阻塞 COM1 串口输入，保留 100 Hz `ps2::poll()`
//! VMware 兜底轮询，支持行编辑、历史命令、顶部实时状态栏与完整 M1+M2 内核命令集：
//! - M1: `help`, `sysinfo`, `buddyinfo`, `slabinfo`, `vma`, `walk <hex_va>`,
//!       `test-hugepage`, `test-demand`, `bench-mem`, `clear`
//! - M2: `ps`, `sched [status|rr|mlfq|eevdf|trace]`, `demo pip [off|on|compare]`,
//!       `demo lock`, `bench-sched`。

use alloc::string::String;
use alloc::vec::Vec;

use crate::arch::{cpu, gdt, idt, pit};
use crate::console;
use crate::drivers::block;
use crate::drivers::e1000;
use crate::drivers::ps2::{self, KeyEvent};
use crate::fs;
use crate::agent::checkout::{self, CheckoutError};
use crate::fs::page_cache::{self, CachePolicy};
use crate::fs::vfs;
use crate::hud::{HudController, HudKeyOutcome, HudPanel};
use crate::mm::addr::{PAGE_SIZE_4K, VirtAddr, hhdm_offset};
use crate::mm::{address_space, buddy, slub, vma, vmm};
use crate::net::{self, Ipv4Fmt};
use crate::sched::{self, trace};
use crate::sched::trace::SchedPolicy;
use crate::user;
use crate::verify::{bench_agent, bench_micro as bench, sched_demo as demo, selftest};
use crate::{kprint, kprintln, serial};

/// 命令行输入最大长度。
const MAX_LINE_LEN: usize = 256;
/// 历史命令最大保留条数。
const MAX_HISTORY: usize = 16;
/// 顶部状态栏刷新周期（25 ticks = 250 ms）。
const STATUS_REFRESH_TICKS: u64 = 25;

/// 启动交互式 `vexel> ` 控制台主循环（永不返回）。
pub fn run(bootloader_name: &str, bootloader_ver: &str, firmware_name: &str, kernel_phys: u64, kernel_virt: u64) -> ! {
    let ctx = SysMeta {
        bootloader_name,
        bootloader_ver,
        firmware_name,
        kernel_phys,
        kernel_virt,
    };

    kprintln!();
    kprintln!("\x1b[1;36mVexelOS v0.7.0 Interactive Kernel Shell\x1b[0m - type '\x1b[33mhelp\x1b[0m', '\x1b[33mdemo workload\x1b[0m' or press \x1b[33mF1-F4\x1b[0m for Telemetry HUD.");
    if !pit::is_calibrated() {
        kprintln!(
            "\x1b[33m[WARN]\x1b[0m PIT IRQ0 inactive (ticks=0); timer-driven preemption/benchmarks degraded, using safe IRQ1/COM1 idle fallback."
        );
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

    loop {
        let mut got_event = false;

        // 1. 主动非阻塞轮询 i8042（兼容 VMware UEFI/PIC 丢边沿场景并自动丢弃辅口鼠标字节）与后台网络报文（ARP/ICMP）
        ps2::poll();
        net::poll_if_ready();

        // 2. 消费 PS/2 键盘事件（来自 IRQ1 或 100 Hz 轮询兜底，携带自动重复标记供 HUD 防抖）
        while let Some((ev, is_repeat)) = ps2::pop_event_ex() {
            got_event = true;
            dispatch_key_event(
                ev,
                is_repeat,
                &mut line,
                &mut history,
                &mut hist_pos,
                &ctx,
                &mut hud,
                &mut prompt_after_hud_exit,
            );
        }

        // 3. 非阻塞轮询 COM1 串口输入作为便捷回退
        while let Some(byte) = serial::try_read_byte() {
            got_event = true;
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

        // 4. 定期刷新 HUD（~5 Hz）或顶部实时遥测状态栏（4 Hz）
        let now = pit::ticks();
        if hud.is_active() {
            hud.maybe_refresh(now);
        } else if now.saturating_sub(last_status_tick) >= STATUS_REFRESH_TICKS {
            last_status_tick = now;
            console::refresh_status_bar();
        }

        if !got_event {
            // 休眠前再执行一次非阻塞轮询，若刚好有新键码则立即消费而不延迟一个 tick
            ps2::poll();
            if ps2::has_pending_event() {
                continue;
            }
            if pit::is_calibrated() {
                // 在 SCHED 锁（关中断）内原子复核 PS/2 队列为空后再发布 waiter 并休眠 1 tick，
                // 彻底消除“检查队列 -> 休眠”与 PS/2 IRQ1 之间的丢失唤醒竞态；
                // 休眠期间 TID 0 `idle` 执行原子 `sti; hlt` 节能，同时保留 100 Hz `ps2::poll()` VMware 兜底。
                sched::sleep_for_input_if(1, ps2::has_pending_event);
            } else {
                // 生产降级：PIT IRQ0 不可用时不阻塞等待永不到来的 tick，
                // 在开中断且 PS/2 可用、无 COM1 轮询需求时通过原子 cli+check+sti;hlt 节能避免 100% 死烤 CPU；
                // 若 COM1 串口可用（无串口中断），使用有界退避自旋 + 协作让出兼顾串口输入与 CPU 占用。
                if crate::arch::are_interrupts_enabled()
                    && ps2::is_ready()
                    && !serial::is_available()
                {
                    crate::arch::cli();
                    if !ps2::has_pending_event() {
                        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
                        unsafe {
                            core::arch::asm!("sti; hlt", options(nostack));
                        }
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
}

struct SysMeta<'a> {
    bootloader_name: &'a str,
    bootloader_ver: &'a str,
    firmware_name: &'a str,
    kernel_phys: u64,
    kernel_virt: u64,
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
    for _ in 0..line.len() {
        kprint!("\x08 \x08");
    }
    line.clear();
    line.push_str(new_text);
    kprint!("{}", line);
}

/// 统一原语：在 HUD 退出后按 `CONSOLE` 锁内原子判定的 `console_dirty` 状态恢复提示符、未提交输入行与光标。
fn restore_shell_after_hud(line: &str, prompt_after_hud_exit: &mut bool, console_dirty: bool) {
    if *prompt_after_hud_exit {
        *prompt_after_hud_exit = false;
        print_prompt();
        if !line.is_empty() {
            kprint!("{}", line);
        }
    } else if console_dirty {
        // HUD 期间有后台日志写入后备缓冲，退出后重绘提示符与尚未提交的输入行
        kprintln!();
        print_prompt();
        kprint!("{}", line);
    }
    console::set_cursor_visible(true);
}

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
            kprintln!();
            kprintln!("\x1b[33m[HUD]\x1b[0m Cannot open HUD: {}", reason);
            print_prompt();
            kprint!("{}", line);
            console::set_cursor_visible(true);
        }
        return;
    }

    handle_key_event(ev, line, history, hist_pos, ctx, hud, prompt_after_hud_exit);
}

fn handle_key_event(
    ev: KeyEvent,
    line: &mut String,
    history: &mut Vec<String>,
    hist_pos: &mut Option<usize>,
    ctx: &SysMeta<'_>,
    hud: &mut HudController,
    prompt_after_hud_exit: &mut bool,
) {
    match ev {
        KeyEvent::Char(ch) if ch != '\t' => {
            if line.len() < MAX_LINE_LEN {
                line.push(ch);
                let mut buf = [0u8; 4];
                kprint!("{}", ch.encode_utf8(&mut buf));
            }
        }
        KeyEvent::Backspace => {
            if line.pop().is_some() {
                kprint!("\x08 \x08");
            }
        }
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
        KeyEvent::Up => {
            if !history.is_empty() {
                let idx = match *hist_pos {
                    None => history.len() - 1,
                    Some(i) => i.saturating_sub(1),
                };
                *hist_pos = Some(idx);
                let target = history[idx].clone();
                replace_input_line(line, &target);
            }
        }
        KeyEvent::Down => {
            if let Some(i) = *hist_pos {
                if i + 1 < history.len() {
                    let next = i + 1;
                    *hist_pos = Some(next);
                    let target = history[next].clone();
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
                if history.last().map(|s| s.as_str()) != Some(cmd) {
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

fn execute_command(cmdline: &str, ctx: &SysMeta<'_>, hud: &mut HudController) {
    let mut parts = cmdline.split_whitespace();
    let Some(cmd) = parts.next() else {
        return;
    };

    match cmd {
        "help" => cmd_help(),
        "sysinfo" => cmd_sysinfo(ctx),
        "buddyinfo" => cmd_buddyinfo(),
        "slabinfo" => cmd_slabinfo(),
        "vma" => cmd_vma(),
        "walk" => {
            if let Some(arg) = parts.next() {
                cmd_walk(arg);
            } else {
                kprintln!("\x1b[33mUsage:\x1b[0m walk <hex_va>  (e.g. walk 0xffffffff80000000)");
            }
        }
        "test-hugepage" => selftest::test_hugepage_split(),
        "test-demand" => selftest::test_demand_paging(),
        "bench-mem" => console::with_batch(|| match selftest::try_run_bench_mem() {
            Ok(b) => {
                kprintln!("\x1b[1;36m=== Memory Microbenchmark (RDTSC) ===\x1b[0m");
                kprintln!(
                    "  4 KiB paging ({} touches): {:8} cycles total ({} cyc/touch)",
                    b.touches, b.cycles_4k_total, b.cycles_4k_per_op
                );
                kprintln!(
                    "  2 MiB huge   ({} touches): {:8} cycles total ({} cyc/touch)",
                    b.touches, b.cycles_2m_total, b.cycles_2m_per_op
                );
                kprintln!(
                    "  SLUB 64B     ({} iters)  : {} cyc/alloc+free",
                    b.slub_iters, b.slub_64b_cycles_per_op
                );
                kprintln!(
                    "  SLUB 512B    ({} iters)  : {} cyc/alloc+free",
                    b.slub_iters, b.slub_512b_cycles_per_op
                );
            }
            Err(reason) => {
                kprintln!("\x1b[33m[WARN]\x1b[0m bench-mem skipped: {}", reason);
            }
        }),
        "clear" => console::clear(),
        "ps" => cmd_ps(),
        "sched" => cmd_sched(parts.next()),
        "demo" => {
            match parts.next() {
                Some("agent") => {
                    if let Err(e) = bench_agent::run_demo_agent() {
                        kprintln!("\x1b[31m[DEMO AGENT] Failed:\x1b[0m {}", e);
                    }
                }
                Some("workload") => {
                    if let Err(e) = bench::run_demo_workload() {
                        kprintln!("\x1b[31m[DEMO WORKLOAD] Failed:\x1b[0m {}", e);
                    }
                }
                Some("pip") => console::with_batch(|| demo::cmd_demo_pip(parts.next())),
                Some("lock") => console::with_batch(demo::cmd_demo_lock),
                Some("cow") => cmd_demo_cow(),
                Some("cap") => cmd_demo_cap(),
                Some("fault") => cmd_demo_fault(),
                Some("net") => cmd_demo_net(),
                Some("smp") => cmd_demo_smp(),
                Some("swarm") => cmd_demo_swarm(),
                Some("mmap") => cmd_demo_mmap(),
                Some("contracts") => cmd_demo_contracts(),
                _ => {
                    kprintln!("\x1b[33mUsage:\x1b[0m demo contracts | demo mmap | demo swarm | demo agent | demo workload | demo smp | demo net | demo pip [off|on|compare] | demo lock | demo cow | demo cap | demo fault");
                }
            }
        }
        "exec" => cmd_exec(parts.next()),
        "sh" => cmd_sh(),
        "audit" => cmd_audit(),
        "bench-sched" => console::with_batch(demo::cmd_bench_sched),
        "ls" => cmd_ls(parts.next()),
        "cat" => cmd_cat(parts.next()),
        "write" => cmd_write(cmdline),
        "rm" => cmd_rm(parts.next()),
        "mkdir" => cmd_mkdir(parts.next()),
        "stat" => cmd_stat(parts.next()),
        "mount" => cmd_mount(),
        "sync" => cmd_sync(),
        "cache" => cmd_cache(parts.next()),
        "btrfs" => cmd_btrfs(parts.next(), parts.next()),
        "ext4-journal-demo" => cmd_ext4_journal_demo(),
        "bench-crash" => cmd_bench_crash(),
        "hud" => cmd_hud(parts.next(), hud),
        "smp" => cmd_smp(),
        "irq" => cmd_irq(),
        "disk" | "ahci" => cmd_disk(),
        "bench-io" => cmd_bench_io(),
        "net" => cmd_net(&mut parts),
        "ping" => cmd_ping(parts.next()),
        "pi" => cmd_pi(cmdline),
        "bench-agent" => {
            if let Err(e) = bench_agent::run_bench_agent() {
                kprintln!("\x1b[31m[BENCH-AGENT] Failed:\x1b[0m {}", e);
            }
        }
        "bench-all" => {
            let _ = bench::run_all_benchmarks();
        }
        other => {
            kprintln!(
                "\x1b[31mUnknown command:\x1b[0m '{}' (type 'help' for available commands)",
                other
            );
        }
    }
}

fn cmd_help() {
    console::with_batch(|| {
        kprintln!("\x1b[1;36mVexelOS v0.7.0 Kernel Commands:\x1b[0m");
        kprintln!("  \x1b[33mdemo agent\x1b[0m                M7 AI-Native 6-step closure (Checkout/Fence/Secret/ECONFLICT/Quota/2M->4K/IDLE_GC)");
        kprintln!("  \x1b[33mbench-agent\x1b[0m               M7 AI-Native quantitative benchmarks (B1 Worktree / B2 2M->4K / B3 Tail / B4 Honest)");
        kprintln!("  \x1b[33mdemo workload\x1b[0m             Flagship end-to-end closure (Btrfs RO -> Capsicum/CoW -> EEVDF/PIP -> ext4 WAL)");
        kprintln!("  \x1b[33mhelp\x1b[0m                      Show this command list");
        kprintln!("  \x1b[33mhud <1|2|3|4|off>\x1b[0m         Open 4-panel GOP Telemetry HUD (or press F1-F4; Esc/F5/q exits)");
        kprintln!("  \x1b[33mbench-all\x1b[0m                 Run full RDTSC microbenchmark suite + end-to-end workload closure");
        kprintln!("  \x1b[33msysinfo\x1b[0m                   CPU features, platform, PIT/TSC & interrupt telemetry");
        kprintln!("  \x1b[33msmp\x1b[0m / \x1b[33mdemo smp\x1b[0m            Multi-core SMP status & live parallel worker + Ring 3 demo");
        kprintln!("  \x1b[33mirq\x1b[0m / \x1b[33mdisk\x1b[0m / \x1b[33mbench-io\x1b[0m     M11 hardware IRQ counters, AHCI SATA DMA status & block I/O bench");
        kprintln!("  \x1b[33mbuddyinfo\x1b[0m / \x1b[33mslabinfo\x1b[0m      Buddy physical allocator & SLUB heap cache stats");
        kprintln!("  \x1b[33mvma\x1b[0m / \x1b[33mwalk <hex_va>\x1b[0m       List kernel VMAs or 4-level page table walk");
        kprintln!("  \x1b[33mtest-hugepage\x1b[0m / \x1b[33mtest-demand\x1b[0m / \x1b[33mbench-mem\x1b[0m  M1 paging & SLUB tests");
        kprintln!("  \x1b[33mps\x1b[0m / \x1b[33msched [status|rr|mlfq|eevdf|trace]\x1b[0m  M2 tasks & scheduler control");
        kprintln!("  \x1b[33mdemo pip [off|on|compare]\x1b[0m / \x1b[33mdemo lock\x1b[0m / \x1b[33mbench-sched\x1b[0m  M2 sync & sched demos");
        kprintln!("  \x1b[33mls [path]\x1b[0m / \x1b[33mcat <path>\x1b[0m / \x1b[33mstat <path>\x1b[0m     VFS browse, read & metadata");
        kprintln!("  \x1b[33mwrite <path> <text>\x1b[0m / \x1b[33mmkdir <path>\x1b[0m / \x1b[33mrm <path>\x1b[0m  VFS/ext4 write & mutate");
        kprintln!("  \x1b[33mmount\x1b[0m / \x1b[33msync\x1b[0m              Show mounted filesystems & block devices / flush dirty pages");
        kprintln!("  \x1b[33mcache [status|lru|clock|bench]\x1b[0m  Page Cache telemetry, hot-switch & benchmark");
        kprintln!("  \x1b[33mbtrfs [info|subvols|inspect <path>]\x1b[0m  Native Btrfs CRC32C & B-Tree inspector");
        kprintln!("  \x1b[33mext4-journal-demo\x1b[0m / \x1b[33mbench-crash\x1b[0m  JBD2 recovery demo & power-loss/torn-sector fault injection sweep");
        kprintln!("  \x1b[33mexec <path>\x1b[0m               Load & execute Ring 3 ELF64 binary (e.g. /bin/hello.elf)");
        kprintln!("  \x1b[33msh\x1b[0m                        Launch Ring 3 interactive userland shell (/bin/sh.elf with pipes & builtins)");
        kprintln!("  \x1b[33mdemo cow\x1b[0m / \x1b[33mdemo cap\x1b[0m / \x1b[33mdemo fault\x1b[0m / \x1b[33mdemo net\x1b[0m / \x1b[33mdemo swarm\x1b[0m / \x1b[33mdemo mmap\x1b[0m / \x1b[33mdemo contracts\x1b[0m  Ring 3 demos");
        kprintln!("  \x1b[33mnet info\x1b[0m / \x1b[33mnet dhcp\x1b[0m / \x1b[33mping <ip>\x1b[0m / \x1b[33mnet http <ip> <port> <path>\x1b[0m  M8a e1000 TCP/IP");
        kprintln!("  \x1b[33mpi [--chat|-i] [prompt]\x1b[0m / \x1b[33mpi diff\x1b[0m / \x1b[33mpi apply\x1b[0m / \x1b[33mpi discard\x1b[0m  Mini-Pi Coding Agent (single-shot / multi-turn Hub-and-Spoke)");
        kprintln!("  \x1b[33maudit\x1b[0m                     Show Capsicum Capability & Ring 3 fault security audit log");
        kprintln!("  \x1b[33mclear\x1b[0m                     Clear console output viewport");
    });
}

fn cmd_smp() {
    let cpus = sched::cpu_snapshots();
    console::with_batch(|| {
        let online = crate::arch::smp::online_cpu_count();
        let total = crate::arch::smp::total_cpu_count();
        let apic_on = crate::arch::apic::is_enabled();
        let ioapic_on = crate::arch::apic::ioapic_is_enabled();
        kprintln!("\x1b[1;36m=== VexelOS SMP & xAPIC/IOAPIC Status ===\x1b[0m");
        kprintln!(
            "  CPUs: online={}/{}  |  xAPIC={} ({:#x})  |  IOAPIC={} ({:#x})  |  TLB Shootdowns={}",
            online,
            total,
            if apic_on { "on" } else { "off" },
            crate::arch::apic::lapic_phys(),
            if ioapic_on { "on" } else { "off" },
            crate::arch::apic::ioapic_phys(),
            crate::arch::smp::tlb_shootdown_total(),
        );
        kprintln!(
            "  CPU  LAPIC_ID  ONLINE  CUR_TID  TASK             BUSY%  SWITCHES    LAPIC_TICKS  IPI_TLB     IPI_RESCHED"
        );
        kprintln!(
            "  ---  --------  ------  -------  ---------------  -----  ----------  -----------  ----------  -----------"
        );
        for c in &cpus {
            kprintln!(
                "  {:>3}  {:>8}  {:>6}  {:>7}  {:<15.15}  {:>4}%  {:>10}  {:>11}  {:>10}  {:>11}",
                c.cpu_id,
                c.lapic_id,
                if c.online { "yes" } else { "no" },
                c.running_tid,
                c.running_name(),
                c.util_pct(),
                c.switches,
                c.lapic_ticks,
                c.ipi_tlb,
                c.ipi_resched,
            );
        }
    });
}

fn cmd_irq() {
    use crate::arch::{apic, idt, pit};
    use crate::drivers::{ahci, e1000, ps2};

    let cpus = sched::cpu_snapshots();
    let total_lapic: u64 = cpus.iter().map(|c| c.lapic_ticks).sum();
    let total_ipi_tlb: u64 = cpus.iter().map(|c| c.ipi_tlb).sum();
    let total_ipi_resched: u64 = cpus.iter().map(|c| c.ipi_resched).sum();
    let ctrl_mode = if apic::ioapic_is_enabled() {
        "IOAPIC"
    } else {
        "8259A-PIC"
    };

    console::with_batch(|| {
        kprintln!("\x1b[1;36m=== VexelOS M11 Hardware Interrupt Telemetry ===\x1b[0m");
        kprintln!("  SOURCE        VEC    DELIVERY      COUNT");
        kprintln!("  ------------  -----  ------------  ----------------");
        kprintln!(
            "  PIT           0x20   {:<12}  {}",
            ctrl_mode,
            pit::ticks()
        );
        kprintln!(
            "  PS2           0x21   {:<12}  {}",
            ctrl_mode,
            ps2::irq_count()
        );
        kprintln!(
            "  LAPIC_TIMER   0x40   {:<12}  {}",
            if apic::is_enabled() { "LAPIC-LVT" } else { "Off" },
            total_lapic
        );
        kprintln!(
            "  AHCI_DMA      0x44   {:<12}  {} (disks={}, rd={}, wr={})",
            ahci::irq_mode_label(),
            ahci::irq_count(),
            ahci::disk_count(),
            ahci::dma_reads(),
            ahci::dma_writes()
        );
        kprintln!(
            "  E1000_NET     0x45   {:<12}  {} (tx={}, rx={})",
            e1000::irq_mode_label(),
            e1000::irq_count(),
            e1000::tx_packets(),
            e1000::rx_packets()
        );
        kprintln!("  IPI_TLB       0xF0   xAPIC-IPI     {}", total_ipi_tlb);
        kprintln!(
            "  IPI_RESCHED   0xF1   xAPIC-IPI     {}",
            total_ipi_resched
        );
        kprintln!(
            "  SPURIOUS      0xFF   xAPIC-SVR     {}",
            idt::apic_spurious_count()
        );
    });
}

fn cmd_disk() {
    use crate::drivers::ahci;
    let st = ahci::stats();
    console::with_batch(|| {
        kprintln!("\x1b[1;36m=== VexelOS Storage & AHCI SATA DMA Status ===\x1b[0m");
        kprintln!(
            "  Active /mnt/ext4 backend: {}",
            crate::fs::ext4_source_kind()
        );
        if st.present {
            kprintln!(
                "  AHCI HBA: pci={:04x}:{:04x} ver={}.{} disks={} irq={}({}) gsi={} dma_rd={} dma_wr={} sectors={}",
                st.vendor_id,
                st.device_id,
                (st.version >> 16) & 0xFFFF,
                st.version & 0xFFFF,
                st.disks,
                st.irq_count,
                st.irq_mode,
                st.irq_gsi,
                st.dma_reads,
                st.dma_writes,
                st.dma_sectors
            );
        } else {
            kprintln!("  AHCI HBA: no SATA disks attached (ATA PIO / RAMDisk active)");
        }
        for d in block::list_devices() {
            kprintln!(
                "  dev#{:<2} {:<10} {:<15} fs={:<6} sectors={:<7} ({} KiB) {}",
                d.dev_id,
                d.name,
                d.kind,
                d.detected_fs,
                d.sector_count,
                (d.sector_count * 512) / 1024,
                if d.read_only { "RO" } else { "RW" }
            );
        }
    });
}

fn cmd_bench_io() {
    use alloc::vec;
    use crate::arch::{cpu, pit};
    use crate::drivers::ahci;
    use crate::mm::{buddy, slub};

    let Some((_dev_id, dev, kind)) = block::primary_ext4_device() else {
        kprintln!("\x1b[33m[WARN]\x1b[0m bench-io: no primary block device available");
        return;
    };

    let total_sectors = dev.sector_count();
    if total_sectors < 64 {
        kprintln!("\x1b[33m[WARN]\x1b[0m bench-io: device too small ({} sectors)", total_sectors);
        return;
    }

    let b_before = buddy::stats();
    let s_before = slub::snapshot();
    let tsc_per_sec = pit::tsc_per_tick().max(1_000_000).saturating_mul(100);

    // 1. Sequential 4 KiB (8 sectors) reads: 128 blocks = 512 KiB
    let blocks_4k: u64 = 128.min(total_sectors / 8);
    let mut buf_4k = vec![0u8; 4096];
    let ahci_irqs_4k_before = ahci::irq_count();
    let t0 = cpu::rdtsc_ordered();
    let mut ok_4k = true;
    for i in 0..blocks_4k {
        if dev.read_sectors(i * 8, &mut buf_4k).is_err() {
            ok_4k = false;
            break;
        }
    }
    let cyc_4k = cpu::rdtsc_ordered().saturating_sub(t0).max(1);
    let ahci_irqs_4k = ahci::irq_count().saturating_sub(ahci_irqs_4k_before);
    drop(buf_4k);

    // 2. Sequential 32 KiB (64 sectors) reads: 32 blocks = 1024 KiB
    let blocks_32k: u64 = 32.min(total_sectors / 64);
    let mut buf_32k = vec![0u8; 32 * 1024];
    let ahci_irqs_32k_before = ahci::irq_count();
    let t1 = cpu::rdtsc_ordered();
    let mut ok_32k = true;
    for i in 0..blocks_32k {
        if dev.read_sectors(i * 64, &mut buf_32k).is_err() {
            ok_32k = false;
            break;
        }
    }
    let cyc_32k = cpu::rdtsc_ordered().saturating_sub(t1).max(1);
    let ahci_irqs_32k = ahci::irq_count().saturating_sub(ahci_irqs_32k_before);
    drop(buf_32k);

    let b_after = buddy::stats();
    let s_after = slub::snapshot();
    let buddy_leaked = ((b_before.free_frames as isize) - (b_after.free_frames as isize))
        - ((b_after.slab_frames as isize) - (b_before.slab_frames as isize));
    let slub_leaked =
        (s_after.total_active_objects as isize) - (s_before.total_active_objects as isize);

    let bytes_4k = blocks_4k * 4096;
    let bps_4k = ((bytes_4k as u128) * (tsc_per_sec as u128)) / (cyc_4k as u128);
    let mb10_4k = (bps_4k * 10) / (1024 * 1024);
    let cyc_per_4k_4k = if blocks_4k > 0 { cyc_4k / blocks_4k } else { 0 };

    let bytes_32k = blocks_32k * 32 * 1024;
    let bps_32k = ((bytes_32k as u128) * (tsc_per_sec as u128)) / (cyc_32k as u128);
    let mb10_32k = (bps_32k * 10) / (1024 * 1024);
    let cyc_per_4k_32k = if bytes_32k > 0 {
        (cyc_32k.saturating_mul(4096)) / bytes_32k
    } else {
        0
    };

    console::with_batch(|| {
        kprintln!(
            "\x1b[1;36m=== VexelOS M11 Block I/O Benchmark (dev={}, backend={}) ===\x1b[0m",
            dev.name(),
            kind
        );
        kprintln!(
            "  Seq 4 KiB  ({} KiB, ok={}): {}.{} MB/s | {} cyc/4KiB | ahci_irqs=+{}",
            bytes_4k / 1024,
            ok_4k,
            mb10_4k / 10,
            mb10_4k % 10,
            cyc_per_4k_4k,
            ahci_irqs_4k
        );
        kprintln!(
            "  Seq 32 KiB ({} KiB, ok={}): {}.{} MB/s | {} cyc/4KiB | ahci_irqs=+{}",
            bytes_32k / 1024,
            ok_32k,
            mb10_32k / 10,
            mb10_32k % 10,
            cyc_per_4k_32k,
            ahci_irqs_32k
        );
        kprintln!(
            "  Zero-leak check: buddy_leaked={} slub_leaked={}",
            buddy_leaked,
            slub_leaked
        );
    });
}

fn cmd_demo_smp() {
    use alloc::format;
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, AtomicUsize, Ordering};

    let online = crate::arch::smp::online_cpu_count().max(1);
    let resched_before = sched::total_ipi_resched();
    let tlb_before = crate::arch::smp::tlb_shootdown_total();

    kprintln!(
        "\x1b[1;36m=== VexelOS M10b Multi-Core SMP Parallel Execution Demo (online={} CPUs) ===\x1b[0m",
        online
    );

    // 1. Parallel kernel workers synchronized on an atomic start barrier across all online CPUs
    const ITERS_PER_WORKER: u64 = 50_000;
    let started = Arc::new(AtomicUsize::new(0));
    let cpu_bitmap = Arc::new(AtomicU32::new(0));
    let worker_cpus = Arc::new(crate::sync::IrqSpinLock::new(Vec::with_capacity(online)));
    let work_sum = Arc::new(crate::sync::IrqSpinLock::new(0u64));

    let mut tids = Vec::with_capacity(online);
    for idx in 0..online {
        let st = Arc::clone(&started);
        let bm = Arc::clone(&cpu_bitmap);
        let wc = Arc::clone(&worker_cpus);
        let ws = Arc::clone(&work_sum);
        let name = format!("smp-demo-{}", idx);
        match sched::spawn(&name, move || {
            let c0 = crate::arch::percpu::current_cpu_id();
            bm.fetch_or(1u32 << (c0 & 31), Ordering::AcqRel);
            st.fetch_add(1, Ordering::AcqRel);
            let mut spin = 0u64;
            while st.load(Ordering::Acquire) < online && spin < 20_000_000 {
                spin += 1;
                core::hint::spin_loop();
            }
            let c1 = crate::arch::percpu::current_cpu_id();
            bm.fetch_or(1u32 << (c1 & 31), Ordering::AcqRel);
            let mut local = 0u64;
            for k in 1..=ITERS_PER_WORKER {
                local = local.wrapping_add(k ^ (idx as u64));
            }
            *ws.lock() += local;
            wc.lock().push((idx, c1));
        }) {
            Ok(tid) => tids.push(tid),
            Err(e) => {
                kprintln!("\x1b[31m[DEMO SMP]\x1b[0m Failed to spawn worker {}: {:?}", idx, e);
                break;
            }
        }
    }
    for tid in tids {
        sched::join(tid);
    }

    let distinct = cpu_bitmap.load(Ordering::Acquire).count_ones() as usize;
    let total_work = *work_sum.lock();
    let placements = worker_cpus.lock().clone();
    kprintln!(
        "  Kernel Workers : {}/{} distinct CPUs active | work_sum={:#x}",
        distinct,
        online,
        total_work
    );
    for (idx, cpu_id) in placements {
        kprintln!("    worker #{} executed on CPU {}", idx, cpu_id);
    }

    // 2. Parallel Ring 3 execution: /bin/cow_demo.elf + /bin/hello.elf concurrently
    let r3_start = Arc::new(AtomicUsize::new(0));
    let cow_rc = Arc::new(AtomicI32::new(-1));
    let cow_cpu = Arc::new(AtomicU64::new(0));
    let hello_rc = Arc::new(AtomicI32::new(-1));
    let hello_cpu = Arc::new(AtomicU64::new(0));

    let s1 = Arc::clone(&r3_start);
    let rc1 = Arc::clone(&cow_rc);
    let c1 = Arc::clone(&cow_cpu);
    let t_cow = sched::spawn("smp-r3-cow", move || {
        s1.fetch_add(1, Ordering::AcqRel);
        let mut spin = 0u64;
        while s1.load(Ordering::Acquire) < 2 && spin < 10_000_000 {
            spin += 1;
            core::hint::spin_loop();
        }
        c1.store(crate::arch::percpu::current_cpu_id() as u64, Ordering::Release);
        if let Ok((_, code)) = user::run_elf_and_wait("/bin/cow_demo.elf") {
            rc1.store(code, Ordering::Release);
        }
    });

    let s2 = Arc::clone(&r3_start);
    let rc2 = Arc::clone(&hello_rc);
    let c2 = Arc::clone(&hello_cpu);
    let t_hello = sched::spawn("smp-r3-hello", move || {
        s2.fetch_add(1, Ordering::AcqRel);
        let mut spin = 0u64;
        while s2.load(Ordering::Acquire) < 2 && spin < 10_000_000 {
            spin += 1;
            core::hint::spin_loop();
        }
        c2.store(crate::arch::percpu::current_cpu_id() as u64, Ordering::Release);
        if let Ok((_, code)) = user::run_elf_and_wait("/bin/hello.elf") {
            rc2.store(code, Ordering::Release);
        }
    });

    if let Ok(t) = t_cow {
        sched::join(t);
    }
    if let Ok(t) = t_hello {
        sched::join(t);
    }

    let resched_delta = sched::total_ipi_resched().saturating_sub(resched_before);
    let tlb_delta = crate::arch::smp::tlb_shootdown_total().saturating_sub(tlb_before);
    kprintln!(
        "  Ring 3 Parallel: cow_demo.elf exit={} (CPU {}) | hello.elf exit={} (CPU {})",
        cow_rc.load(Ordering::Acquire),
        cow_cpu.load(Ordering::Acquire),
        hello_rc.load(Ordering::Acquire),
        hello_cpu.load(Ordering::Acquire),
    );
    kprintln!(
        "  IPI Telemetry  : +{} IPI_RESCHED | +{} TLB shootdowns",
        resched_delta,
        tlb_delta
    );
}

fn cmd_sysinfo(ctx: &SysMeta<'_>) {
    console::with_batch(|| {
        let f = cpu::features();
        let s = cpu::active_state();
        let b = buddy::stats();
        kprintln!("\x1b[1;36m=== VexelOS v0.7.0 System Info ===\x1b[0m");
        kprintln!(
            "  Bootloader : {} {}  |  Firmware: {}",
            ctx.bootloader_name, ctx.bootloader_ver, ctx.firmware_name
        );
        kprintln!(
            "  CPU Vendor : {}  |  Est. Clock: ~{} MHz (tsc_per_tick={})",
            s.vendor_str().trim(),
            pit::estimated_cpu_mhz(),
            pit::tsc_per_tick()
        );
        kprintln!(
            "  Memory     : Used {} MiB ({} frames) | Free {} MiB ({} frames) | Total {} MiB ({} frames)",
            b.used_mib(),
            b.used_frames,
            b.free_mib(),
            b.free_frames,
            b.total_mib(),
            b.total_frames
        );
        kprintln!(
            "  Active Bits: NXE={} WP={} PGE={} SMEP={} PCIDE={} PAT={}",
            s.nxe_enabled, s.wp_enabled, s.pge_enabled, s.smep_enabled, s.pcide_enabled, s.pat_enabled
        );
        kprintln!(
            "  CPUID Caps : nx={} pcid={} invpcid={} smep={} smap={} pdpe1gb={} pat={} apic={} tsc={} inv_tsc={}",
            f.nx, f.pcid, f.invpcid, f.smep, f.smap, f.pdpe1gb, f.pat, f.apic, f.tsc, f.invariant_tsc
        );
        match vmm::fb_cache_mode() {
            vmm::FbCacheMode::PatWc {
                slot,
                pages_4k,
                pages_2m,
            } => {
                kprintln!(
                    "  FB Cache   : WC (PAT PA{}, IA32_PAT={:#018x}, 4K={} 2M={})",
                    slot, s.pat_msr, pages_4k, pages_2m
                );
            }
            vmm::FbCacheMode::Inherited(reason) => {
                kprintln!("  FB Cache   : inherited ({})", reason);
            }
            vmm::FbCacheMode::NoFramebuffer => {
                kprintln!("  FB Cache   : none (serial-only)");
            }
        }
        kprintln!(
            "  Addressing : HHDM={:#018x}  KernelVirt={:#018x}  KernelPhys={:#018x}",
            hhdm_offset(),
            ctx.kernel_virt,
            ctx.kernel_phys
        );
        kprintln!(
            "  PML4 / IST : CR3_PML4={:#018x}  IST1_TOP={:#018x}",
            vmm::active_pml4_phys().as_u64(),
            gdt::ist1_stack_top()
        );
        kprintln!(
            "  Timer/Traps: PIT=100Hz ticks={} uptime={}ms  #BP={}  #PF(demand)={}  PS/2_irqs={}",
            pit::ticks(),
            pit::uptime_ms(),
            idt::breakpoint_count(),
            idt::demand_fault_count(),
            ps2::irq_count()
        );
    });
}

fn cmd_buddyinfo() {
    console::with_batch(|| {
        let st = buddy::stats();
        kprintln!("\x1b[1;36m=== /proc/buddyinfo (Linux Buddy Order 0..=10) ===\x1b[0m");
        kprintln!(
            "  Total: {} frames ({} MiB) | Used: {} ({} MiB) | Free: {} ({} MiB) (Slab: {}, Meta: {})",
            st.total_frames,
            st.total_mib(),
            st.used_frames,
            st.used_mib(),
            st.free_frames,
            st.free_mib(),
            st.slab_frames,
            st.metadata_frames
        );
        kprintln!(
            "  Ops  : allocs={} frees={} splits={} coalesces={}",
            st.alloc_count, st.free_count, st.split_count, st.coalesce_count
        );
        kprintln!("  Order   BlockSize   FreeBlocks    FreeKiB");
        for order in 0..buddy::NUM_ORDERS {
            let block_kib = 4usize << order;
            let count = st.free_blocks_by_order[order];
            let free_kib = count * block_kib;
            kprintln!(
                "  {:5}   {:6} KiB   {:10}   {:8} KiB",
                order, block_kib, count, free_kib
            );
        }
    });
}

fn cmd_slabinfo() {
    console::with_batch(|| {
        let snap = slub::snapshot();
        kprintln!("\x1b[1;36m=== /proc/slabinfo (Linux SLUB Kernel Heap) ===\x1b[0m");
        kprintln!("  Cache          ObjSz  ActiveObjs  TotalObjs  Slabs(P/F)  Pages  Allocs   Frees");
        for c in &snap.caches {
            kprintln!(
                "  {:<13}  {:5}  {:10}  {:9}  {:4}({}/{})   {:5}  {:6}  {:6}",
                c.name,
                c.object_size,
                c.active_objects,
                c.total_objects,
                c.active_slabs,
                c.partial_slabs,
                c.full_slabs,
                c.pages,
                c.alloc_count,
                c.free_count
            );
        }
        kprintln!(
            "  Totals: active_objs={} slab_pages={} | Large(>2K Buddy): allocs={} frees={} active_pages={}",
            snap.total_active_objects,
            snap.total_slab_pages,
            snap.large_alloc_count,
            snap.large_free_count,
            snap.large_active_pages
        );
    });
}

fn cmd_vma() {
    console::with_batch(|| {
        let areas = vma::snapshot();
        kprintln!("\x1b[1;36m=== Kernel Virtual Memory Areas (VmaMap: {} entries) ===\x1b[0m", areas.len());
        kprintln!("  Start                End                  SizeKiB   Flags    Kind           Name");
        for a in &areas {
            kprintln!(
                "  {:#018x}   {:#018x}   {:7}   {}  {:<13}  {}",
                a.start,
                a.end,
                a.size() / 1024,
                a.flags,
                a.kind,
                a.name
            );
        }
    });
}

fn parse_hex_u64(s: &str) -> Option<u64> {
    let trimmed = s
        .trim()
        .strip_prefix("0x")
        .or_else(|| s.trim().strip_prefix("0X"))
        .unwrap_or(s.trim());
    u64::from_str_radix(trimmed, 16).ok()
}

fn cmd_walk(arg: &str) {
    console::with_batch(|| {
        let Some(raw_va) = parse_hex_u64(arg) else {
            kprintln!("\x1b[31mInvalid hex address:\x1b[0m '{}'", arg);
            return;
        };
        let va = VirtAddr::new(raw_va);
        let w = vmm::walk_va(va);

        kprintln!("\x1b[1;36m=== 4-Level Page Table Walk: {:#018x} ===\x1b[0m", raw_va);
        kprintln!(
            "  PML4[{:3}] = {:#018x}",
            w.pml4_idx, w.pml4_entry
        );
        if let Some(e) = w.pdpt_entry {
            kprintln!("  PDPT[{:3}] = {:#018x}", w.pdpt_idx, e);
        }
        if let Some(e) = w.pd_entry {
            kprintln!("  PD  [{:3}] = {:#018x}", w.pd_idx, e);
        }
        if let Some(e) = w.pt_entry {
            kprintln!("  PT  [{:3}] = {:#018x}", w.pt_idx, e);
        }

        if w.mapped {
            kprintln!(
                "  Result    : \x1b[32mMAPPED\x1b[0m  size={}  phys={:#018x}  flags=[{}]",
                w.page_size.unwrap(),
                w.phys_addr.unwrap().as_u64(),
                w.display_flags()
            );
        } else {
            kprintln!(
                "  Result    : \x1b[33mUNMAPPED\x1b[0m (canonical={}, page_aligned={})",
                va.is_canonical(),
                raw_va.is_multiple_of(PAGE_SIZE_4K)
            );
        }
    });
}

fn cmd_ps() {
    console::with_batch(|| {
        let policy = sched::current_policy();
        let snaps = sched::task_snapshots();
        kprintln!(
            "\x1b[1;36m=== Live Task Table (Active Policy: {}, Tasks: {}) ===\x1b[0m",
            policy,
            snaps.len()
        );
        kprintln!("  TID  NAME            STATE      PRIO(B/E)  POLICY  VRUNTIME     VDEADLINE    TICKS   SWITCHES");
        for t in &snaps {
            let pol_label = if t.is_idle {
                "IDLE"
            } else if t.effective_prio >= sched::task::PRIO_RT_LOW {
                if t.effective_prio > t.base_prio {
                    "RT/PIP"
                } else {
                    "RT"
                }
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
                t.tid,
                t.name(),
                t.state.short_label(),
                t.base_prio,
                t.effective_prio,
                t.mlfq_level,
                pol_label,
                t.vruntime,
                t.vdeadline,
                t.ticks_run,
                t.switches,
            );
        }
    });
}

fn cmd_sched(arg: Option<&str>) {
    match arg.unwrap_or("status") {
        "status" => console::with_batch(|| {
            let st = sched::status();
            kprintln!("\x1b[1;36m=== VexelOS v0.7.0 Scheduler Status ===\x1b[0m");
            kprintln!(
                "  Active Policy : \x1b[33m{}\x1b[0m  |  Current TID: {}  |  Total Tasks: {}",
                st.policy,
                st.current_tid,
                st.total_tasks
            );
            kprintln!(
                "  Run Queues    : normal_ready={}  rt_ready={}  sleeping={}  total_switches={}",
                st.runnable_normal,
                st.runnable_rt,
                st.sleeping,
                st.total_switches
            );
            kprintln!(
                "  EEVDF / PIP   : avg_vruntime={}  |  RT-Mutex PIP={} (inherits={}, restores={})",
                st.avg_vruntime,
                if st.pip_enabled { "ON" } else { "OFF" },
                st.trace.pip_inherits,
                st.trace.pip_restores
            );
            kprintln!(
                "  Trace Ring    : {}/{} buffered ({} total, preempts={}, mlfq_boosts={})",
                st.trace.buffered,
                st.trace.capacity,
                st.trace.total_events,
                st.trace.tick_preempts,
                st.trace.mlfq_boosts
            );
        }),
        "rr" => {
            let moved = sched::set_policy(SchedPolicy::Rr);
            console::refresh_status_bar();
            kprintln!(
                "\x1b[32m[SCHED]\x1b[0m Hot-switched active policy to \x1b[33mRR\x1b[0m (migrated {} ready tasks)",
                moved
            );
        }
        "mlfq" => {
            let moved = sched::set_policy(SchedPolicy::Mlfq);
            console::refresh_status_bar();
            kprintln!(
                "\x1b[32m[SCHED]\x1b[0m Hot-switched active policy to \x1b[33mMLFQ\x1b[0m (4 queues Q0..Q3, migrated {} ready tasks)",
                moved
            );
        }
        "eevdf" => {
            let moved = sched::set_policy(SchedPolicy::Eevdf);
            console::refresh_status_bar();
            kprintln!(
                "\x1b[32m[SCHED]\x1b[0m Hot-switched active policy to \x1b[33mEEVDF\x1b[0m (Linux 6.6+ virtual deadline, migrated {} ready tasks)",
                moved
            );
        }
        "trace" => console::with_batch(|| {
            let events = trace::snapshot_recent(20);
            let st = trace::stats();
            kprintln!(
                "\x1b[1;36m=== Scheduler Trace Ring (showing latest {} of {}/{} buffered, {} total) ===\x1b[0m",
                events.len(),
                st.buffered,
                st.capacity,
                st.total_events
            );
            kprintln!("  IDX   TICK     TSC                 FROM -> TO   POLICY   REASON");
            for (idx, ev) in events.iter().enumerate() {
                kprintln!(
                    "  {:3}   {:6}   {:18}  {:4} -> {:<4}  {:<6}   {}",
                    idx,
                    ev.tick,
                    ev.tsc,
                    ev.from_tid,
                    ev.to_tid,
                    ev.policy.short_name(),
                    ev.reason
                );
            }
        }),
        other => {
            kprintln!(
                "\x1b[33mUsage:\x1b[0m sched [status|rr|mlfq|eevdf|trace]  (got '{}')",
                other
            );
        }
    }
}

// ============================================================================
// M3a 存储、VFS、页缓存、ext4 (JBD2) 与 Btrfs 交互命令
// ============================================================================

fn cmd_ls(path: Option<&str>) {
    console::with_batch(|| {
        let target = path.unwrap_or("/");
        match vfs::readdir(target) {
            Ok(entries) => {
                let norm = vfs::normalize_path(target).unwrap_or_else(|_| String::from(target));
                kprintln!(
                    "\x1b[1;36m=== ls {} ({} entries) ===\x1b[0m",
                    norm,
                    entries.len()
                );
                for e in entries {
                    let child_path = if norm == "/" {
                        alloc::format!("/{}", e.name)
                    } else {
                        alloc::format!("{}/{}", norm, e.name)
                    };
                    let size = vfs::stat(&child_path).map(|m| m.size).unwrap_or(0);
                    let color = match e.file_type {
                        vfs::FileType::Dir => "\x1b[1;34m",
                        vfs::FileType::Symlink => "\x1b[36m",
                        _ => "\x1b[0m",
                    };
                    kprintln!(
                        "  [{}]  ino={:<8} {:8} B  {}{}\x1b[0m",
                        e.file_type.short_tag(),
                        e.ino,
                        size,
                        color,
                        e.name
                    );
                }
            }
            Err(e) => kprintln!("\x1b[31mls '{}':\x1b[0m {}", target, e),
        }
    });
}

fn cmd_cat(path: Option<&str>) {
    console::with_batch(|| {
        let Some(target) = path else {
            kprintln!("\x1b[33mUsage:\x1b[0m cat <path>  (e.g. cat /proc/cacheinfo)");
            return;
        };
        const CHUNK_BYTES: usize = 4096;
        const MAX_DISPLAY: usize = 4096;

        let resolved = match vfs::resolve_from("/", target) {
            Ok(r) => r,
            Err(e) => {
                kprintln!("\x1b[31mcat '{}':\x1b[0m {}", target, e);
                return;
            }
        };
        if resolved.trailing_slash {
            kprintln!("\x1b[31mcat '{}':\x1b[0m {}", target, vfs::VfsError::NotDir);
            return;
        }
        let meta = match resolved.fs.lookup(&resolved.rel_path) {
            Ok(m) => m,
            Err(e) => {
                kprintln!("\x1b[31mcat '{}':\x1b[0m {}", target, e);
                return;
            }
        };
        if meta.file_type == vfs::FileType::Dir {
            kprintln!("\x1b[31mcat '{}':\x1b[0m {}", target, vfs::VfsError::IsDir);
            return;
        }

        // 固定 4 KiB 流式分块读取（带每会话专属 proc_snap 快照与 4 字节 UTF-8 跨块续接缓冲）
        let mut buf = alloc::vec![0u8; CHUNK_BYTES + 4];
        let mut proc_snap: Option<alloc::string::String> = None;
        let mut carry = 0usize;
        let mut offset = 0u64;
        let mut total_read = 0u64;
        let mut displayed = 0usize;
        let mut ended_with_nl = true;
        let mut printed_binary = false;

        loop {
            let n = match resolved.fs.read_bound_with_snapshot(
                &resolved.rel_path,
                meta.ino,
                offset,
                &mut buf[carry..carry + CHUNK_BYTES],
                &mut proc_snap,
            ) {
                Ok(0) => {
                    if carry > 0 && displayed < MAX_DISPLAY && !printed_binary {
                        printed_binary = true;
                        if displayed == 0 {
                            kprintln!(
                                "\x1b[33m[binary file: {} bytes; showing hex prefix]\x1b[0m",
                                meta.size.max(total_read)
                            );
                            for (i, b) in buf[..carry].iter().take(64).enumerate() {
                                kprint!("{:02x} ", b);
                                if (i + 1) % 16 == 0 {
                                    kprintln!();
                                }
                            }
                            kprintln!();
                        } else {
                            kprintln!("\n\x1b[33m[invalid UTF-8 tail truncated]\x1b[0m");
                        }
                        ended_with_nl = true;
                        displayed = MAX_DISPLAY;
                    }
                    break;
                }
                Ok(n) => n,
                Err(e) => {
                    kprintln!("\x1b[31mcat '{}':\x1b[0m {}", target, e);
                    return;
                }
            };
            total_read = total_read.saturating_add(n as u64);
            offset = offset.saturating_add(n as u64);

            if displayed < MAX_DISPLAY && !printed_binary {
                let avail = carry + n;
                let max_take = avail.min(MAX_DISPLAY - displayed);
                let slice = &buf[..max_take];
                match core::str::from_utf8(slice) {
                    Ok(text) => {
                        kprint!("{}", text);
                        ended_with_nl = text.ends_with('\n');
                        displayed += max_take;
                        carry = 0;
                    }
                    Err(err) => {
                        let valid_len = err.valid_up_to();
                        if err.error_len().is_none() {
                            // 仅末尾是不完整多字节 UTF-8 前缀
                            if valid_len > 0 {
                                if let Ok(text) = core::str::from_utf8(&slice[..valid_len]) {
                                    kprint!("{}", text);
                                    ended_with_nl = text.ends_with('\n');
                                    displayed += valid_len;
                                }
                            }
                            if max_take == avail {
                                // 跨 4 KiB 块边界拆分：保留最多 3 字节残余与下一块拼接
                                let rem = avail - valid_len;
                                buf.copy_within(valid_len..avail, 0);
                                carry = rem;
                            } else {
                                // 命中 MAX_DISPLAY 显示上限截断
                                displayed = MAX_DISPLAY;
                                carry = 0;
                            }
                        } else if displayed == 0 && valid_len == 0 {
                            printed_binary = true;
                            kprintln!(
                                "\x1b[33m[binary file: {} bytes; showing hex prefix]\x1b[0m",
                                meta.size.max(total_read)
                            );
                            for (i, b) in slice.iter().take(64).enumerate() {
                                kprint!("{:02x} ", b);
                                if (i + 1) % 16 == 0 {
                                    kprintln!();
                                }
                            }
                            kprintln!();
                            ended_with_nl = true;
                            displayed = MAX_DISPLAY;
                            carry = 0;
                        } else {
                            if valid_len > 0 {
                                if let Ok(text) = core::str::from_utf8(&slice[..valid_len]) {
                                    kprint!("{}", text);
                                    ended_with_nl = text.ends_with('\n');
                                }
                            }
                            if !ended_with_nl {
                                kprintln!();
                            }
                            kprintln!("\x1b[33m[binary/invalid UTF-8 data truncated]\x1b[0m");
                            printed_binary = true;
                            ended_with_nl = true;
                            displayed = MAX_DISPLAY;
                            carry = 0;
                        }
                    }
                }
            }
            // 已读过完整显示窗口后无需继续全盘扫描超大文件
            if displayed >= MAX_DISPLAY && meta.size > total_read {
                break;
            }
        }

        if !ended_with_nl {
            kprintln!();
        }
        let full_size = meta.size.max(total_read);
        if !printed_binary && full_size > displayed as u64 {
            kprintln!(
                "\x1b[90m... ({} more bytes omitted; total {} bytes, streamed in 4 KiB chunks)\x1b[0m",
                full_size - displayed as u64,
                full_size
            );
        }
    });
}

fn cmd_write(cmdline: &str) {
    let rest = cmdline
        .trim_start()
        .strip_prefix("write")
        .unwrap_or("")
        .trim_start();
    let Some((path, text)) = rest.split_once(char::is_whitespace) else {
        kprintln!("\x1b[33mUsage:\x1b[0m write <path> <text>  (e.g. write /mnt/ext4/hello.txt Hello VexelOS)");
        return;
    };
    let mut payload = String::from(text.trim_start());
    payload.push('\n');
    match vfs::write_all(path, payload.as_bytes()) {
        Ok(n) => kprintln!("\x1b[32m[VFS]\x1b[0m Wrote {} bytes to '{}'", n, path),
        Err(e) => kprintln!("\x1b[31mwrite '{}':\x1b[0m {}", path, e),
    }
}

fn cmd_rm(path: Option<&str>) {
    let Some(target) = path else {
        kprintln!("\x1b[33mUsage:\x1b[0m rm <path>");
        return;
    };
    match vfs::unlink(target) {
        Ok(()) => kprintln!("\x1b[32m[VFS]\x1b[0m Removed '{}'", target),
        Err(e) => kprintln!("\x1b[31mrm '{}':\x1b[0m {}", target, e),
    }
}

fn cmd_mkdir(path: Option<&str>) {
    let Some(target) = path else {
        kprintln!("\x1b[33mUsage:\x1b[0m mkdir <path>");
        return;
    };
    match vfs::mkdir(target, 0o755) {
        Ok(meta) => kprintln!(
            "\x1b[32m[VFS]\x1b[0m Created directory '{}' (ino={})",
            target, meta.ino
        ),
        Err(e) => kprintln!("\x1b[31mmkdir '{}':\x1b[0m {}", target, e),
    }
}

fn cmd_stat(path: Option<&str>) {
    console::with_batch(|| {
        let Some(target) = path else {
            kprintln!("\x1b[33mUsage:\x1b[0m stat <path>");
            return;
        };
        match vfs::stat(target) {
            Ok(m) => {
                kprintln!("\x1b[1;36m=== stat {} ===\x1b[0m", target);
                kprintln!(
                    "  Type: {} ({})  |  Inode: {}  |  Size: {} bytes  |  Mode: {:04o}  |  Links: {}  |  FS: {}",
                    m.file_type.short_tag().trim(),
                    m.file_type.mode_char(),
                    m.ino,
                    m.size,
                    m.mode,
                    m.nlink,
                    m.fs_type
                );
            }
            Err(e) => kprintln!("\x1b[31mstat '{}':\x1b[0m {}", target, e),
        }
    });
}

fn cmd_mount() {
    console::with_batch(|| {
        kprintln!("\x1b[1;36m=== Mounted Filesystems (/proc/mounts) ===\x1b[0m");
        for m in vfs::list_mounts() {
            kprintln!(
                "  {:<24} on {:<12} type {:<8} ({})",
                m.source,
                m.mountpoint,
                m.fs_type,
                if m.read_only { "ro" } else { "rw" }
            );
        }
        kprintln!("\x1b[1;36m=== Registered Block Devices ===\x1b[0m");
        for d in block::list_devices() {
            kprintln!(
                "  dev#{:<2} {:<10} {:<15} fs={:<6} sectors={:<7} ({} KiB) {}",
                d.dev_id,
                d.name,
                d.kind,
                d.detected_fs,
                d.sector_count,
                (d.sector_count * 512) / 1024,
                if d.read_only { "RO" } else { "RW" }
            );
        }
    });
}

fn cmd_sync() {
    let before = page_cache::stats();
    match vfs::sync_all() {
        Ok(()) => {
            let after = page_cache::stats();
            kprintln!(
                "\x1b[32m[SYNC]\x1b[0m Flushed dirty pages ({} -> {} dirty, total writebacks={})",
                before.dirty_pages,
                after.dirty_pages,
                after.writebacks
            );
        }
        Err(e) => kprintln!("\x1b[31msync failed:\x1b[0m {}", e),
    }
}

fn cmd_cache(arg: Option<&str>) {
    console::with_batch(|| match arg.unwrap_or("status") {
        "status" => {
            let st = page_cache::stats();
            let pm = st.hit_rate_permille();
            kprintln!("\x1b[1;36m=== Linux-Style 4 KiB Page Cache ===\x1b[0m");
            kprintln!(
                "  Policy: \x1b[33m{}\x1b[0m  |  Pages: {}/{} ({} KiB)  |  Dirty: {}",
                st.policy,
                st.cached_pages,
                st.capacity,
                st.cached_pages * 4,
                st.dirty_pages
            );
            kprintln!(
                "  Hits: {}  |  Misses: {}  |  HitRate: {}.{}%  |  Evictions: {}  |  Writebacks: {}",
                st.hits,
                st.misses,
                pm / 10,
                pm % 10,
                st.evictions,
                st.writebacks
            );
        }
        "lru" => {
            page_cache::set_policy(CachePolicy::Lru);
            kprintln!("\x1b[32m[CACHE]\x1b[0m Hot-switched eviction policy to \x1b[33mLRU\x1b[0m");
        }
        "clock" => {
            page_cache::set_policy(CachePolicy::Clock);
            kprintln!("\x1b[32m[CACHE]\x1b[0m Hot-switched eviction policy to \x1b[33mClock (Second-Chance)\x1b[0m");
        }
        "bench" => match page_cache::benchmark_lru_vs_clock() {
            Ok(r) => {
                let lru_pm = (r.lru_hits * 1000) / r.total_ops.max(1);
                let clk_pm = (r.clock_hits * 1000) / r.total_ops.max(1);
                kprintln!(
                    "\x1b[1;36m=== Page Cache Eviction Benchmark (cap={} pages, {} ops) ===\x1b[0m",
                    r.cache_pages, r.total_ops
                );
                kprintln!(
                    "  LRU   : hits={:<4} misses={:<4} hit_rate={}.{}%  evictions={}",
                    r.lru_hits,
                    r.lru_misses,
                    lru_pm / 10,
                    lru_pm % 10,
                    r.lru_evictions
                );
                kprintln!(
                    "  Clock : hits={:<4} misses={:<4} hit_rate={}.{}%  evictions={}",
                    r.clock_hits,
                    r.clock_misses,
                    clk_pm / 10,
                    clk_pm % 10,
                    r.clock_evictions
                );
            }
            Err(e) => kprintln!("\x1b[31mcache bench failed:\x1b[0m {}", e),
        },
        other => kprintln!("\x1b[33mUsage:\x1b[0m cache [status|lru|clock|bench]  (got '{}')", other),
    });
}

fn cmd_btrfs(subcmd: Option<&str>, arg: Option<&str>) {
    console::with_batch(|| {
        let Some(btrfs) = fs::mounted_btrfs() else {
            kprintln!("\x1b[31m[BTRFS]\x1b[0m No Btrfs filesystem mounted at /mnt/btrfs");
            return;
        };
        match subcmd.unwrap_or("info") {
            "info" => {
                let info = btrfs.volume_info();
                kprintln!("\x1b[1;36m=== Native Linux Btrfs Inspector (RO) ===\x1b[0m");
                kprintln!(
                    "  Label: '{}'  |  UUID: {}",
                    info.label, info.uuid_str
                );
                kprintln!(
                    "  Superblock CRC32C: \x1b[32m{:#010x} [MATCH]\x1b[0m  |  Verified B-Tree Nodes: {}",
                    info.sb_crc32c, info.verified_nodes
                );
                kprintln!(
                    "  Geometry : sectorsize={}B  nodesize={}B  gen={}  used={} KiB / {} KiB",
                    info.sectorsize,
                    info.nodesize,
                    info.generation,
                    info.bytes_used / 1024,
                    info.total_bytes / 1024
                );
                kprintln!(
                    "  Roots    : root_logical={:#x} (phys={:#x})  chunk_root={:#x}  chunks={}  trees={}",
                    info.root_logical,
                    info.root_phys,
                    info.chunk_root_logical,
                    info.chunk_count,
                    info.subvol_count
                );
            }
            "subvols" => {
                let svs = btrfs.subvols();
                kprintln!("\x1b[1;36m=== Btrfs Root Tree / Subvolumes ({} entries) ===\x1b[0m", svs.len());
                kprintln!("  ID     NAME               LVL  GEN   ROOT_LOGICAL    ROOT_PHYS       RO");
                for s in svs {
                    kprintln!(
                        "  {:5}  {:<17}  {:3}  {:4}  {:#014x}  {:#014x}  {}",
                        s.tree_id,
                        s.name,
                        s.level,
                        s.generation,
                        s.root_bytenr,
                        s.root_phys,
                        if s.read_only { "ro" } else { "rw" }
                    );
                }
            }
            "inspect" => {
                let Some(raw_path) = arg else {
                    kprintln!("\x1b[33mUsage:\x1b[0m btrfs inspect <path>  (e.g. btrfs inspect /docs/large-extent.txt)");
                    return;
                };
                let rel = raw_path
                    .strip_prefix("/mnt/btrfs")
                    .unwrap_or(raw_path)
                    .trim_start_matches('/');
                match btrfs.inspect_path(rel) {
                    Ok(rep) => {
                        kprintln!("\x1b[1;36m=== Btrfs B-Tree & Extent Inspect: {} ===\x1b[0m", rep.path);
                        kprintln!(
                            "  Tree={}  Ino={}  Type={}  Size={} B  Mode={:04o}  B-Tree Depth={}",
                            rep.tree_id,
                            rep.ino,
                            rep.file_type.short_tag().trim(),
                            rep.size,
                            rep.mode,
                            rep.btree_depth
                        );
                        kprintln!("  Visited B-Tree Nodes ({}):", rep.visited_nodes.len());
                        for n in &rep.visited_nodes {
                            kprintln!(
                                "    lvl={}  logical={:#010x} -> phys={:#010x}  items={:<3}  crc32c={:#010x} [\x1b[32mOK\x1b[0m]",
                                n.level, n.logical, n.physical, n.nritems, n.crc32c
                            );
                        }
                        kprintln!("  EXTENT_DATA Mappings ({}):", rep.extents.len());
                        for e in &rep.extents {
                            if e.inline {
                                kprintln!(
                                    "    file_off={:<6}  INLINE  len={} B (embedded inside leaf item)",
                                    e.file_offset, e.length
                                );
                            } else if e.sparse {
                                kprintln!(
                                    "    file_off={:<6}  SPARSE  len={} B (zero hole)",
                                    e.file_offset, e.length
                                );
                            } else {
                                kprintln!(
                                    "    file_off={:<6}  REG     logical={:#010x} -> phys={:#010x}  len={} B",
                                    e.file_offset, e.logical, e.physical, e.length
                                );
                            }
                        }
                    }
                    Err(e) => kprintln!("\x1b[31mbtrfs inspect '{}':\x1b[0m {}", raw_path, e),
                }
            }
            other => kprintln!("\x1b[33mUsage:\x1b[0m btrfs [info|subvols|inspect <path>]  (got '{}')", other),
        }
    });
}

fn cmd_ext4_journal_demo() {
    console::with_batch(|| {
        let Some(ext4) = fs::mounted_ext4() else {
            kprintln!("\x1b[31m[EXT4]\x1b[0m No ext4 filesystem mounted at /mnt/ext4");
            return;
        };
        kprintln!("\x1b[1;36m=== ext4 JBD2 Crash-Recovery Demo (Committed Replay vs Torn Rollback) ===\x1b[0m");
        match ext4.run_journal_recovery_demo() {
            Ok(rep) => {
                kprintln!(
                    "  Journal Base Seq    : {} (JBD2 inode 8, isolated CoW overlay)",
                    rep.initial_seq
                );
                kprintln!(
                    "  Committed Txn       : replayed={} txn ({} blk) -> data verified=\x1b[32m{}\x1b[0m",
                    rep.replayed_txns, rep.replayed_blocks, rep.committed_data_verified
                );
                kprintln!(
                    "  Uncommitted/Torn Txn: ignored={} txn -> rolled_back=\x1b[32m{}\x1b[0m",
                    rep.ignored_uncommitted, rep.torn_data_rolled_back
                );
                kprintln!(
                    "  Post-Recovery State : journal_clean (s_start==0) = \x1b[32m{}\x1b[0m",
                    rep.journal_clean_after
                );
            }
            Err(e) => kprintln!("\x1b[31mext4-journal-demo failed:\x1b[0m {}", e),
        }
    });
}

fn cmd_bench_crash() {
    console::with_batch(|| {
        let Some(ext4) = fs::mounted_ext4() else {
            kprintln!("\x1b[31mbench-crash:\x1b[0m /mnt/ext4 is not mounted");
            return;
        };
        let b_before = buddy::stats();
        let s_before = slub::snapshot();
        let pc_before = fs::page_cache::stats().cached_pages;
        let rd_before = crate::drivers::block::ramdisk_overlay_frames();

        match ext4.run_crash_consistency_bench() {
            Ok(r) => {
                let b_after = buddy::stats();
                let s_after = slub::snapshot();
                let pc_after = fs::page_cache::stats().cached_pages;
                let rd_after = crate::drivers::block::ramdisk_overlay_frames();
                let buddy_leaked = ((b_before.free_frames as isize) - (b_after.free_frames as isize))
                    - ((b_after.slab_frames as isize) - (b_before.slab_frames as isize))
                    - ((pc_after as isize) - (pc_before as isize))
                    - ((rd_after as isize) - (rd_before as isize));
                let slub_leaked = (s_after.total_active_objects as isize)
                    - (s_before.total_active_objects as isize);
                let zero_leak = if buddy_leaked == 0 && slub_leaked == 0 {
                    "ok"
                } else {
                    "LEAK"
                };
                kprintln!(
                    "[BENCH-CRASH] ext4 JBD2 WAL Power-Loss Fault Injection: crash_points={} (whole_block={}, torn_4k_sector={}, traced_writes={}, traced_flushes={}) | state_S0={} state_S1={} state_S2={} | jbd2_replays={} torn_rollbacks={} | corruptions={} | avg_recovery={} cyc | zero_leak={}",
                    r.crash_points,
                    r.whole_block_cuts,
                    r.torn_4k_sector_cuts,
                    r.total_traced_writes,
                    r.total_traced_flushes,
                    r.state_s0,
                    r.state_s1,
                    r.state_s2,
                    r.jbd2_replays,
                    r.torn_rollbacks,
                    r.corruptions,
                    r.avg_recovery_cycles,
                    zero_leak
                );
            }
            Err(e) => kprintln!("\x1b[31mbench-crash failed:\x1b[0m {}", e),
        }
    });
}

// ============================================================================
// M3b Ring 3 ELF64、CoW fork、Capsicum 能力描述符与安全审计交互命令
// ============================================================================

fn cmd_sh() {
    let argv = alloc::vec![String::from("/bin/sh.elf")];
    match user::run_elf_with_args_and_prompt_and_wait("/bin/sh.elf", &argv, "") {
        Ok((pid, code)) => {
            crate::drivers::tty::force_release_foreground();
            let color = if code == 0 { "\x1b[32m" } else { "\x1b[33m" };
            kprintln!(
                "{}[SH]\x1b[0m /bin/sh.elf (pid={}) exited with status {} (returned to vexel>)",
                color, pid, code
            );
        }
        Err(reason) => {
            crate::drivers::tty::force_release_foreground();
            kprintln!("\x1b[31m[SH] Failed to launch /bin/sh.elf:\x1b[0m {}", reason);
        }
    }
}

fn cmd_exec(path: Option<&str>) {
    let Some(target) = path else {
        kprintln!("\x1b[33mUsage:\x1b[0m exec <path>  (e.g. exec /bin/hello.elf)");
        return;
    };
    kprintln!("\x1b[1;36m[EXEC]\x1b[0m Launching Ring 3 ELF64 '{}'...", target);
    match user::run_elf_and_wait(target) {
        Ok((pid, code)) => {
            crate::drivers::tty::force_release_foreground();
            let color = if code == 0 { "\x1b[32m" } else { "\x1b[33m" };
            kprintln!(
                "{}[EXEC]\x1b[0m '{}' (pid={}) exited with status {}",
                color,
                target,
                pid,
                code
            );
        }
        Err(reason) => {
            crate::drivers::tty::force_release_foreground();
            kprintln!("\x1b[31m[EXEC] Failed '{}':\x1b[0m {}", target, reason);
        }
    }
}

fn cmd_demo_cow() {
    console::with_batch(|| {
        let cow_before = address_space::cow_fault_count();
        let demand_before = idt::demand_fault_count();
        kprintln!("\x1b[1;36m=== Ring 3 Demand Paging + Copy-on-Write fork() Demo ===\x1b[0m");
        match user::run_elf_and_wait("/bin/cow_demo.elf") {
            Ok((pid, code)) => {
                let cow_delta = address_space::cow_fault_count().saturating_sub(cow_before);
                let demand_delta = idt::demand_fault_count().saturating_sub(demand_before);
                kprintln!(
                    "\x1b[32m[DEMO COW]\x1b[0m pid={} exit={} | demand_pf=+{} cow_pf=+{} (isolated address spaces)",
                    pid, code, demand_delta, cow_delta
                );
            }
            Err(e) => kprintln!("\x1b[31m[DEMO COW] Failed:\x1b[0m {}", e),
        }
    });
}

fn cmd_demo_cap() {
    console::with_batch(|| {
        kprintln!("\x1b[1;36m=== FreeBSD Capsicum Capability FD (CAP_DERIVE + CAP_REVOKE) Demo ===\x1b[0m");
        match user::run_elf_and_wait("/bin/cap_demo.elf") {
            Ok((pid, code)) => {
                let _ = vfs::sync_all();
                let st = user::cap::audit_stats();
                kprintln!(
                    "\x1b[32m[DEMO CAP]\x1b[0m pid={} exit={} | audit: derives={} revokes={} EACCES={} ECAPMODE={} EREVOKED={}",
                    pid, code, st.derives, st.revokes, st.cap_denials, st.cap_mode_denials, st.revoked_denials
                );
            }
            Err(e) => kprintln!("\x1b[31m[DEMO CAP] Failed:\x1b[0m {}", e),
        }
    });
}

fn cmd_demo_swarm() {
    console::with_batch(|| {
        kprintln!("\x1b[1;36m=== M12 Multi-Process Execve/Fexecve + Pipe + Cap-IPC + EventPoll Demo ===\x1b[0m");
        match user::run_elf_and_wait("/bin/swarm_demo.elf") {
            Ok((pid, code)) => {
                let st = user::cap::audit_stats();
                kprintln!(
                    "\x1b[32m[DEMO SWARM]\x1b[0m pid={} exit={} | audit: derives={} revokes={} EACCES={} ECAPMODE={} EREVOKED={}",
                    pid, code, st.derives, st.revokes, st.cap_denials, st.cap_mode_denials, st.revoked_denials
                );
            }
            Err(e) => kprintln!("\x1b[31m[DEMO SWARM] Failed:\x1b[0m {}", e),
        }
    });
}

fn cmd_demo_mmap() {
    console::with_batch(|| {
        kprintln!("\x1b[1;36m=== M14 Unified File-Backed mmap (VMM <-> PageCache Fusion) Demo ===\x1b[0m");
        // 1. 先在内核侧验证 VMM PTE 与 PageCache 物理帧逐位一致（walk_va.phys_addr == query_block_frame_pa）
        let mut phys_match = false;
        let mut matched_pa: u64 = 0;
        if let Some(ext4) = fs::mounted_ext4() {
            let probe_path = "/mnt/ext4/.mmap_phys_probe.bin";
            let probe_rel = ".mmap_phys_probe.bin";
            let seed = alloc::vec![0x5Au8; 4096];
            if fs::vfs::write_all(probe_path, &seed).is_ok()
                && let Ok(meta) = fs::vfs::stat(probe_path)
                && let Ok((ino_u32, dev_id, dev, file_size)) = ext4.open_mmap_info(probe_rel, meta.ino)
                && let Ok(Some(phys_blk)) = ext4.resolve_mmap_block(ino_u32, 0, false)
                && let Ok(as_obj) = crate::mm::address_space::AddressSpace::new_user()
            {
                let as_lock = crate::sync::IrqSpinLock::new(as_obj);
                let va_res = as_lock.lock().alloc_file_vma(
                    probe_path,
                    alloc::sync::Arc::clone(&ext4),
                    dev_id,
                    dev,
                    ino_u32,
                    0,
                    4096,
                    file_size,
                    crate::mm::vma::VmaFlags::READ | crate::mm::vma::VmaFlags::WRITE,
                    true,
                );
                if let Ok(va) = va_res
                    && crate::mm::address_space::handle_file_page_in(&as_lock, va, false).is_ok()
                {
                    let pml4 = as_lock.lock().pml4_phys();
                    let walk = crate::mm::vmm::walk_va_in(pml4, crate::mm::addr::VirtAddr::new(va));
                    let pc_pa = fs::page_cache::query_block_frame_pa(dev_id, phys_blk);
                    if walk.mapped && walk.phys_addr.is_some() && walk.phys_addr == pc_pa {
                        phys_match = true;
                        matched_pa = pc_pa.map(|p| p.as_u64()).unwrap_or(0);
                    }
                    let _ = as_lock.lock().munmap_range(va, 4096);
                }
                drop(as_lock);
            }
            let _ = fs::vfs::unlink(probe_path);
        }

        // 2. 运行 Ring 3 /bin/mmap_demo.elf（cap_mode + W^X + MAP_PRIVATE CoW + fork MAP_SHARED + msync + munmap）
        match user::run_elf_and_wait("/bin/mmap_demo.elf") {
            Ok((pid, code)) => {
                let _ = fs::vfs::unlink("/mnt/ext4/mmap_test.bin");
                let pinned = fs::page_cache::mmap_pinned_pages();
                let active_inodes = fs::mounted_ext4()
                    .map(|e| e.active_mmap_inodes_count())
                    .unwrap_or(0);
                let color = if code == 0 && phys_match && pinned == 0 && active_inodes == 0 {
                    "\x1b[32m"
                } else {
                    "\x1b[33m"
                };
                kprintln!(
                    "{}[DEMO MMAP]\x1b[0m pid={} exit={} | phys_frame_fusion={} ({:#x}) | mmap_pinned={} active_inodes={}",
                    color,
                    pid,
                    code,
                    if phys_match { "BIT-EXACT" } else { "MISMATCH" },
                    matched_pa,
                    pinned,
                    active_inodes
                );
            }
            Err(e) => {
                let _ = fs::vfs::unlink("/mnt/ext4/mmap_test.bin");
                kprintln!("\x1b[31m[DEMO MMAP] Failed:\x1b[0m {}", e);
            }
        }
    });
}

fn cmd_demo_contracts() {
    console::with_batch(|| {
        kprintln!("\x1b[1;36m=== Stage 2A AI-Native Kernel Contracts Demo (/bin/contract_demo.elf) ===\x1b[0m");
        match user::run_elf_and_wait("/bin/contract_demo.elf") {
            Ok((pid, code)) => {
                let color = if code == 0 { "\x1b[32m" } else { "\x1b[33m" };
                kprintln!(
                    "{}[DEMO CONTRACTS]\x1b[0m pid={} exit={} | active_domains={}",
                    color,
                    pid,
                    code,
                    crate::agent::domain::active_domain_count()
                );
            }
            Err(e) => kprintln!("\x1b[31m[DEMO CONTRACTS] Failed:\x1b[0m {}", e),
        }
    });
}

fn cmd_demo_fault() {
    console::with_batch(|| {
        kprintln!("\x1b[1;36m=== Ring 3 User-Fault Containment Demo (Illegal Kernel VA Read) ===\x1b[0m");
        match user::run_elf_and_wait("/bin/fault_demo.elf") {
            Ok((pid, code)) => {
                kprintln!(
                    "\x1b[32m[DEMO FAULT]\x1b[0m pid={} terminated cleanly with status {} (SIGSEGV) - kernel healthy!",
                    pid, code
                );
            }
            Err(e) => kprintln!("\x1b[31m[DEMO FAULT] Failed:\x1b[0m {}", e),
        }
    });
}

fn cmd_demo_net() {
    console::with_batch(|| {
        kprintln!("\x1b[1;36m=== M8a Ring 3 Intel e1000 TCP/IP + Capsicum CAP_NET Isolation Demo ===\x1b[0m");
        match user::run_elf_and_wait("/bin/net_demo.elf") {
            Ok((pid, code)) => {
                let st = user::cap::audit_stats();
                let color = if code == 0 { "\x1b[32m" } else { "\x1b[33m" };
                kprintln!(
                    "{}[DEMO NET]\x1b[0m pid={} exit={} | audit: net_denials={} capmode={} revokes={} active_tcp={}",
                    color,
                    pid,
                    code,
                    st.net_denials,
                    st.cap_mode_denials,
                    st.revokes,
                    net::tcp::active_count()
                );
            }
            Err(e) => kprintln!("\x1b[31m[DEMO NET] Failed:\x1b[0m {}", e),
        }
    });
}

fn cmd_net<'a>(parts: &mut impl Iterator<Item = &'a str>) {
    match parts.next() {
        Some("info") | None => {
            console::with_batch(|| {
                kprintln!("\x1b[1;36m=== M8a Network Interface (Intel e1000 + Native L2-L4 Stack) ===\x1b[0m");
                if !e1000::is_present() {
                    kprintln!("  NIC      : \x1b[33mNot Present\x1b[0m (safe fallback; launch QEMU with '-netdev user,id=n0 -device e1000,netdev=n0')");
                    return;
                }
                let cfg = net::config();
                let mac = e1000::mac_addr();
                kprintln!(
                    "  NIC      : Intel e1000 (dev={:#06x})  Link: {}",
                    e1000::device_id(),
                    if e1000::link_up() { "\x1b[32mUP\x1b[0m" } else { "\x1b[31mDOWN\x1b[0m" }
                );
                kprintln!(
                    "  MAC      : {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                    mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
                );
                kprintln!(
                    "  IPv4     : {} ({})  Mask: {}  GW: {}  DNS: {}",
                    Ipv4Fmt(cfg.ipv4_be),
                    if cfg.configured { "DHCP" } else { "unconfigured" },
                    Ipv4Fmt(cfg.netmask_be),
                    Ipv4Fmt(cfg.gateway_be),
                    Ipv4Fmt(cfg.dns_be)
                );
                kprintln!(
                    "  Counters : tx_packets={}  rx_packets={}  active_tcp={}/{}",
                    e1000::tx_packets(),
                    e1000::rx_packets(),
                    net::tcp::active_count(),
                    net::tcp::MAX_TCP_CONNS
                );
            });
        }
        Some("dhcp") => {
            kprintln!("\x1b[36m[NET]\x1b[0m Acquiring IPv4 lease via DHCPv4...");
            match net::dhcp::acquire(2500) {
                Ok(cfg) => {
                    kprintln!(
                        "\x1b[32m[NET]\x1b[0m DHCP ok: ip={} mask={} gw={} dns={}",
                        Ipv4Fmt(cfg.ipv4_be),
                        Ipv4Fmt(cfg.netmask_be),
                        Ipv4Fmt(cfg.gateway_be),
                        Ipv4Fmt(cfg.dns_be)
                    );
                }
                Err(e) => kprintln!("\x1b[31m[NET]\x1b[0m DHCP failed: {}", e),
            }
        }
        Some("http") => {
            let Some(host_str) = parts.next() else {
                kprintln!("\x1b[33mUsage:\x1b[0m net http <ip|host> <port> <path>");
                return;
            };
            let Some(port_str) = parts.next() else {
                kprintln!("\x1b[33mUsage:\x1b[0m net http <ip|host> <port> <path>");
                return;
            };
            let path = parts.next().unwrap_or("/");
            let Ok(port) = port_str.parse::<u16>() else {
                kprintln!("\x1b[31m[NET]\x1b[0m Invalid port '{}'", port_str);
                return;
            };
            let ip = match net::resolve(host_str, 3000) {
                Ok(ip) => ip,
                Err(e) => {
                    kprintln!("\x1b[31m[NET]\x1b[0m Resolve '{}' failed: {:?}", host_str, e);
                    return;
                }
            };
            kprintln!(
                "\x1b[36m[NET]\x1b[0m HTTP GET http://{}:{}{}",
                Ipv4Fmt(ip),
                port,
                path
            );
            let h = match net::tcp::connect(ip, port, 5000) {
                Ok(h) => h,
                Err(e) => {
                    kprintln!("\x1b[31m[NET]\x1b[0m TCP connect failed: {:?}", e);
                    return;
                }
            };
            let req = alloc::format!(
                "GET {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\n\r\n",
                path, host_str, port
            );
            if let Err(e) = net::tcp::send(h, req.as_bytes(), 5000) {
                kprintln!("\x1b[31m[NET]\x1b[0m TCP send failed: {:?}", e);
                net::tcp::close(h);
                return;
            }
            let mut buf = [0u8; 1024];
            let mut total = 0usize;
            loop {
                match net::tcp::recv(h, &mut buf, 5000) {
                    Ok(0) => break,
                    Ok(n) => {
                        total += n;
                        if let Ok(s) = core::str::from_utf8(&buf[..n]) {
                            kprint!("{}", s);
                        }
                        if total >= 4096 {
                            kprintln!("\n\x1b[90m... (truncated at 4096 bytes)\x1b[0m");
                            break;
                        }
                    }
                    Err(e) => {
                        kprintln!("\n\x1b[33m[NET]\x1b[0m recv ended: {:?}", e);
                        break;
                    }
                }
            }
            kprintln!();
            net::tcp::close(h);
        }
        Some(other) => {
            kprintln!(
                "\x1b[33mUsage:\x1b[0m net info | net dhcp | net http <ip> <port> <path>  (got '{}')",
                other
            );
        }
    }
}

fn cmd_ping(arg: Option<&str>) {
    let Some(target) = arg else {
        kprintln!("\x1b[33mUsage:\x1b[0m ping <ip|host>  (e.g. ping 10.0.2.2)");
        return;
    };
    let ip = match net::resolve(target, 3000) {
        Ok(ip) => ip,
        Err(e) => {
            kprintln!("\x1b[31m[PING]\x1b[0m Resolve '{}' failed: {:?}", target, e);
            return;
        }
    };
    match net::ping(ip, 2000) {
        Ok(rtt_ms) => {
            kprintln!(
                "\x1b[32m[PING]\x1b[0m Reply from {}: icmp_echo ok (rtt~={} ms)",
                Ipv4Fmt(ip),
                rtt_ms
            );
        }
        Err(e) => {
            kprintln!("\x1b[31m[PING]\x1b[0m {} failed: {}", Ipv4Fmt(ip), e);
        }
    }
}

const PI_CHECKOUT_NAME: &str = "pi-agent";

struct PiSession {
    wt_id: u64,
    owner_pid: u32,
    name: String,
}

static ACTIVE_PI_SESSION: crate::sync::TaskMutex<Option<PiSession>> =
    crate::sync::TaskMutex::new(None);

fn get_active_pi_session() -> Option<(u64, u32, String)> {
    let mut guard = ACTIVE_PI_SESSION.lock();
    if let Some(sess) = guard.as_ref() {
        if checkout::verify_id_and_owner(sess.wt_id, sess.owner_pid).is_ok() {
            return Some((sess.wt_id, sess.owner_pid, sess.name.clone()));
        }
        *guard = None;
    }
    // [P1-2] 回退按名称接管从 /bin/sh.elf 启动或旧属主已退出的遗留 Checkout，彻底杜绝 EEXIST (-17) 永久锁死
    for name in [PI_CHECKOUT_NAME, "pi-chat"] {
        if let Some(wt_id) = checkout::find_id_by_name(name) {
            let owner = checkout::owner_pid(wt_id).unwrap_or(0);
            *guard = Some(PiSession {
                wt_id,
                owner_pid: owner,
                name: String::from(name),
            });
            return Some((wt_id, owner, String::from(name)));
        }
    }
    None
}

fn cmd_pi(cmdline: &str) {
    let rest = cmdline.strip_prefix("pi").unwrap_or("").trim();

    match rest {
        "diff" => {
            console::with_batch(|| {
                let Some((wt_id, _, name)) = get_active_pi_session() else {
                    kprintln!(
                        "\x1b[33m[PI DIFF]\x1b[0m No active '{}' session Checkout found (run 'pi [prompt]' first).",
                        PI_CHECKOUT_NAME
                    );
                    return;
                };
                match checkout::diff_checkout(wt_id) {
                    Ok((entries, truncated)) => {
                        let trunc_note = if truncated {
                            " (truncated at 512)"
                        } else {
                            ""
                        };
                        kprintln!(
                            "\x1b[1;36m=== Checkout Diff (/wt/{}, wt_id={:#x}, {} Source changes{}) ===\x1b[0m",
                            name,
                            wt_id,
                            entries.len(),
                            trunc_note
                        );
                        if entries.is_empty() {
                            kprintln!("  (no staged Source changes)");
                        } else {
                            for (tag, rel) in &entries {
                                kprintln!("  {} {}", tag, rel);
                            }
                            if truncated {
                                kprintln!(
                                    "  \x1b[33m... (truncated at {}; >{} Source changes — 'pi apply' will refuse with TooManyChanges)\x1b[0m",
                                    checkout::MAX_REVIEWABLE_DIFFS,
                                    checkout::MAX_REVIEWABLE_DIFFS
                                );
                            }
                        }
                    }
                    Err(e) => {
                        kprintln!("\x1b[31m[PI DIFF] Failed:\x1b[0m {:?}", e);
                    }
                }
            });
            return;
        }
        "apply" => {
            let Some((wt_id, owner_pid, name)) = get_active_pi_session() else {
                kprintln!(
                    "\x1b[33m[PI APPLY]\x1b[0m No active '{}' session Checkout found (run 'pi [prompt]' first).",
                    PI_CHECKOUT_NAME
                );
                return;
            };
            if let Err(e) = checkout::verify_id_and_owner(wt_id, owner_pid) {
                *ACTIVE_PI_SESSION.lock() = None;
                kprintln!(
                    "\x1b[31m[PI APPLY] Failed:\x1b[0m tracked session stale ({:?}).",
                    e
                );
                return;
            }
            match checkout::apply_checkout(wt_id) {
                Ok(committed) => {
                    if let Err(e) = vfs::sync_all() {
                        kprintln!(
                            "\x1b[31m[PI APPLY] Failed:\x1b[0m vfs::sync_all failed ({:?}) — Checkout '{}' preserved (NOT discarded).",
                            e,
                            name
                        );
                        return;
                    }
                    let discard_res = checkout::discard_checkout(wt_id, None, false);
                    checkout::gc_drain();
                    *ACTIVE_PI_SESSION.lock() = None;
                    match discard_res {
                        Ok(()) => {
                            kprintln!(
                                "\x1b[32m[PI APPLY]\x1b[0m Committed {} Source file(s) via ext4 JBD2 WAL and reclaimed '{}' Checkout (IDLE_GC drained).",
                                committed,
                                name
                            );
                        }
                        Err(e) => {
                            kprintln!(
                                "\x1b[33m[PI APPLY]\x1b[0m Committed {} Source file(s), discard reported {:?}.",
                                committed,
                                e
                            );
                        }
                    }
                }
                Err(CheckoutError::TooManyChanges) => {
                    kprintln!(
                        "\x1b[31m[PI APPLY] Refused (TooManyChanges):\x1b[0m Checkout '{}' exceeds MAX_REVIEWABLE_DIFFS ({}) — unreviewed changes beyond {} cannot be committed.",
                        name,
                        checkout::MAX_REVIEWABLE_DIFFS,
                        checkout::MAX_REVIEWABLE_DIFFS
                    );
                    kprintln!(
                        "  Checkout '{}' was preserved (NOT discarded). Reduce staged changes or 'pi discard' to roll back.",
                        name
                    );
                }
                Err(CheckoutError::Conflict) => {
                    kprintln!(
                        "\x1b[31m[PI APPLY] ECONFLICT:\x1b[0m 3-way hash conflict detected — base workspace was modified concurrently since '{}' was created.",
                        name
                    );
                    kprintln!(
                        "  Checkout '{}' was preserved (NOT discarded). Use 'pi diff' to review or 'pi discard' to roll back.",
                        name
                    );
                }
                Err(e) => {
                    kprintln!(
                        "\x1b[31m[PI APPLY] Failed:\x1b[0m {:?} (Checkout '{}' preserved).",
                        e,
                        name
                    );
                }
            }
            return;
        }
        "discard" => {
            let Some((wt_id, _, name)) = get_active_pi_session() else {
                kprintln!(
                    "\x1b[33m[PI DISCARD]\x1b[0m No active '{}' session Checkout found.",
                    PI_CHECKOUT_NAME
                );
                return;
            };
            match checkout::discard_checkout(wt_id, None, false) {
                Ok(()) => {
                    checkout::gc_drain();
                    *ACTIVE_PI_SESSION.lock() = None;
                    kprintln!(
                        "\x1b[32m[PI DISCARD]\x1b[0m Discarded '{}' Checkout and drained IDLE_GC trash.",
                        name
                    );
                }
                Err(e) => {
                    kprintln!("\x1b[31m[PI DISCARD] Failed:\x1b[0m {:?}", e);
                }
            }
            return;
        }
        _ => {}
    }

    let (force_rerun, rest_after_force) = if rest == "--force" {
        (true, "")
    } else if let Some(after) = rest.strip_prefix("--force ") {
        (true, after.trim())
    } else {
        (false, rest)
    };

    let (chat_mode, prompt_str) = if rest_after_force == "--chat" || rest_after_force == "-i" {
        (true, "")
    } else if let Some(after) = rest_after_force.strip_prefix("--chat ") {
        (true, after.trim())
    } else if let Some(after) = rest_after_force.strip_prefix("-i ") {
        (true, after.trim())
    } else {
        (false, rest_after_force)
    };

    // Single-shot mode requires active NIC + DHCP; --chat mode also supports offline slash commands & local sandbox tools.
    if !chat_mode && (!e1000::is_present() || !e1000::link_up() || !net::config().configured) {
        kprintln!(
            "\x1b[33m[PI]\x1b[0m Intel e1000 NIC / DHCP link required; run QEMU with -netdev user,id=n0 -device e1000,netdev=n0 or enable VMware e1000 NAT (or use 'pi --chat' offline)"
        );
        return;
    }

    if let Some((stale_id, _, stale_name)) = get_active_pi_session() {
        if !force_rerun {
            kprintln!(
                "\x1b[33m[PI]\x1b[0m Pending staged checkout '{}' (wt_id={:#x}) exists; run 'pi diff', 'pi apply', 'pi discard', or 'pi --force [prompt]' to discard and re-run.",
                stale_name,
                stale_id
            );
            return;
        }
        kprintln!(
            "\x1b[33m[PI]\x1b[0m --force specified: discarding pending '{}' Checkout (wt_id={:#x}) before launching /bin/mini_pi.elf.",
            stale_name,
            stale_id
        );
        let _ = checkout::discard_checkout(stale_id, None, false);
        checkout::gc_drain();
        *ACTIVE_PI_SESSION.lock() = None;
    }

    if prompt_str.as_bytes().len() > user::MAX_AGENT_PROMPT_LEN {
        kprintln!(
            "\x1b[33m[PI]\x1b[0m Warning: prompt length ({} bytes) exceeds {} bytes; truncating cleanly at UTF-8 boundary.",
            prompt_str.as_bytes().len(),
            user::MAX_AGENT_PROMPT_LEN
        );
    }

    let argv: Vec<String> = if chat_mode {
        alloc::vec![String::from("/bin/mini_pi.elf"), String::from("--chat")]
    } else {
        Vec::new()
    };

    kprintln!(
        "\x1b[1;36m=== Mini-Pi Ring 3 Coding Agent (/bin/mini_pi.elf{}) ===\x1b[0m",
        if chat_mode { " --chat" } else { "" }
    );
    let aud_before = user::cap::audit_stats();
    match user::run_elf_with_args_and_prompt_and_wait("/bin/mini_pi.elf", &argv, prompt_str) {
        Ok((pid, code)) => {
            crate::drivers::tty::force_release_foreground();
            let found = checkout::find_id_by_name_and_owner(PI_CHECKOUT_NAME, pid)
                .map(|id| (id, PI_CHECKOUT_NAME))
                .or_else(|| {
                    checkout::find_id_by_name_and_owner("pi-chat", pid).map(|id| (id, "pi-chat"))
                });
            if let Some((wt_id, name)) = found {
                *ACTIVE_PI_SESSION.lock() = Some(PiSession {
                    wt_id,
                    owner_pid: pid,
                    name: String::from(name),
                });
            }
            let aud_after = user::cap::audit_stats();
            let secret_delta = aud_after
                .secret_denials
                .saturating_sub(aud_before.secret_denials);
            let net_delta = aud_after.net_denials.saturating_sub(aud_before.net_denials);
            let color = if code == 0 { "\x1b[32m" } else { "\x1b[33m" };
            kprintln!(
                "{}[PI]\x1b[0m pid={} exit={} secret_deny=+{} net_deny=+{} active_tcp={}",
                color,
                pid,
                code,
                secret_delta,
                net_delta,
                net::tcp::active_count()
            );
            kprintln!("  Use 'pi diff' to review, 'pi apply' to commit via ext4 JBD2 WAL, or 'pi discard' to roll back.");
        }
        Err(e) => {
            crate::drivers::tty::force_release_foreground();
            kprintln!("\x1b[31m[PI] Failed to launch /bin/mini_pi.elf:\x1b[0m {}", e);
        }
    }
}

fn cmd_audit() {
    console::with_batch(|| {
        let st = user::cap::audit_stats();
        let events = user::cap::audit_snapshot();
        kprintln!(
            "\x1b[1;36m=== Security Audit Ring Buffer (total={}, derives={}, revokes={}, EACCES={}, ECAPMODE={}, EREVOKED={}, net={}, faults={}) ===\x1b[0m",
            st.total_events,
            st.derives,
            st.revokes,
            st.cap_denials,
            st.cap_mode_denials,
            st.revoked_denials,
            st.net_denials,
            st.user_faults
        );
        if events.is_empty() {
            kprintln!("  (no security audit events recorded yet; try 'demo workload', 'demo cap' or 'demo fault')");
            return;
        }
        kprintln!("  SEQ  TICK   PID  EVENT         FD   RIGHTS  DETAIL");
        let start = events.len().saturating_sub(16);
        for ev in &events[start..] {
            if ev.kind == user::cap::AuditEventKind::UserFault
                || ev.kind == user::cap::AuditEventKind::SysretBlocked
                || (ev.kind == user::cap::AuditEventKind::MemQuotaDenied && ev.fault_va != 0)
            {
                kprintln!(
                    "  {:3}  {:5}  {:3}  {:<12}  -    ------  {} (va={:#x} rip={:#x})",
                    ev.seq,
                    ev.tick,
                    ev.pid,
                    ev.kind.label(),
                    ev.detail,
                    ev.fault_va,
                    ev.fault_rip
                );
            } else if matches!(
                ev.kind,
                user::cap::AuditEventKind::CapModeEnter
                    | user::cap::AuditEventKind::CapModeDenied
                    | user::cap::AuditEventKind::SecretDenied
                    | user::cap::AuditEventKind::MemQuotaDenied
                    | user::cap::AuditEventKind::RoleEscalationDenied
                    | user::cap::AuditEventKind::ConflictDenied
                    | user::cap::AuditEventKind::NetDenied
            ) {
                kprintln!(
                    "  {:3}  {:5}  {:3}  {:<12}  -    ------  {}",
                    ev.seq,
                    ev.tick,
                    ev.pid,
                    ev.kind.label(),
                    ev.detail
                );
            } else {
                kprintln!(
                    "  {:3}  {:5}  {:3}  {:<12}  {:2}   {}  {} (req={}, tok={})",
                    ev.seq,
                    ev.tick,
                    ev.pid,
                    ev.kind.label(),
                    ev.fd,
                    ev.rights,
                    ev.detail,
                    ev.req_rights,
                    ev.token_id
                );
            }
        }
    });
}

fn cmd_hud(arg: Option<&str>, hud: &mut HudController) {
    let target = match arg {
        Some("1") | Some("mem") => Some(HudPanel::Memory),
        Some("2") | Some("vmm") => Some(HudPanel::Vmm),
        Some("3") | Some("sched") => Some(HudPanel::Sched),
        Some("4") | Some("fs") | Some("sec") => Some(HudPanel::FsSec),
        Some("off") => {
            let _ = hud.close();
            kprintln!("\x1b[32m[HUD]\x1b[0m Returned to interactive vexel> console.");
            return;
        }
        _ => {
            kprintln!("\x1b[33mUsage:\x1b[0m hud <1|2|3|4|off>  (or press F1-F4 anytime; Esc/F5/q returns)");
            return;
        }
    };
    if let Some(panel) = target
        && let Err(reason) = hud.open(panel)
    {
        kprintln!("\x1b[33m[HUD]\x1b[0m Cannot open HUD: {}", reason);
    }
}
