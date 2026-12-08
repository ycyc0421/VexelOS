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
use crate::drivers::ps2::{self, KeyEvent};
use crate::mm::addr::{PAGE_SIZE_4K, VirtAddr, hhdm_offset};
use crate::mm::{buddy, slub, vma, vmm};
use crate::sched::{self, demo, trace};
use crate::sched::trace::SchedPolicy;
use crate::{kprint, kprintln, selftest, serial};

/// 命令行输入最大长度。
const MAX_LINE_LEN: usize = 128;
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
    kprintln!("\x1b[1;36mVexelOS M2 Interactive Kernel Shell\x1b[0m - type '\x1b[33mhelp\x1b[0m' for commands.");
    print_prompt();
    console::set_cursor_visible(true);
    console::refresh_status_bar();

    let mut line = String::with_capacity(MAX_LINE_LEN);
    let mut history: Vec<String> = Vec::new();
    let mut hist_pos: Option<usize> = None;
    let mut last_status_tick = pit::ticks();

    loop {
        let mut got_event = false;

        // 1. 主动非阻塞轮询 i8042（兼容 VMware UEFI/PIC 丢边沿场景并自动丢弃辅口鼠标字节）
        ps2::poll();

        // 2. 消费 PS/2 键盘事件（来自 IRQ1 或 100 Hz 轮询兜底）
        while let Some(ev) = ps2::pop_event() {
            got_event = true;
            handle_key_event(ev, &mut line, &mut history, &mut hist_pos, &ctx);
        }

        // 3. 非阻塞轮询 COM1 串口输入作为便捷回退
        while let Some(byte) = serial::try_read_byte() {
            got_event = true;
            if let Some(ev) = serial_byte_to_key(byte) {
                handle_key_event(ev, &mut line, &mut history, &mut hist_pos, &ctx);
            }
        }

        // 4. 定期刷新顶部实时遥测状态栏
        let now = pit::ticks();
        if now.saturating_sub(last_status_tick) >= STATUS_REFRESH_TICKS {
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
                // 生产降级：PIT IRQ0 不可用时不阻塞等待永不到来的 tick，保持协作让出与轮询响应
                sched::yield_now();
                core::hint::spin_loop();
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
        kprint!("\x08");
    }
    line.clear();
    line.push_str(new_text);
    kprint!("{}", line);
}

fn handle_key_event(
    ev: KeyEvent,
    line: &mut String,
    history: &mut Vec<String>,
    hist_pos: &mut Option<usize>,
    ctx: &SysMeta<'_>,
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
                kprint!("\x08");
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
                execute_command(cmd, ctx);
            }
            line.clear();
            *hist_pos = None;
            console::refresh_status_bar();
            print_prompt();
            console::set_cursor_visible(true);
        }
        _ => {}
    }
}

fn execute_command(cmdline: &str, ctx: &SysMeta<'_>) {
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
        "bench-mem" => match selftest::try_run_bench_mem() {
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
        },
        "clear" => console::clear(),
        "ps" => cmd_ps(),
        "sched" => cmd_sched(parts.next()),
        "demo" => {
            match parts.next() {
                Some("pip") => demo::cmd_demo_pip(parts.next()),
                Some("lock") => demo::cmd_demo_lock(),
                _ => {
                    kprintln!("\x1b[33mUsage:\x1b[0m demo pip [off|on|compare]  |  demo lock");
                }
            }
        }
        "bench-sched" => demo::cmd_bench_sched(),
        other => {
            kprintln!(
                "\x1b[31mUnknown command:\x1b[0m '{}' (type 'help' for available commands)",
                other
            );
        }
    }
}

fn cmd_help() {
    kprintln!("\x1b[1;36mVexelOS M2 Kernel Commands:\x1b[0m");
    kprintln!("  \x1b[33mhelp\x1b[0m                      Show this command list");
    kprintln!("  \x1b[33msysinfo\x1b[0m                   CPU features, platform, PIT/TSC & interrupt telemetry");
    kprintln!("  \x1b[33mbuddyinfo\x1b[0m                 Linux /proc/buddyinfo physical page allocator stats");
    kprintln!("  \x1b[33mslabinfo\x1b[0m                  Linux /proc/slabinfo SLUB kernel heap cache stats");
    kprintln!("  \x1b[33mvma\x1b[0m                       List active kernel Virtual Memory Areas (VmaMap)");
    kprintln!("  \x1b[33mwalk <hex_va>\x1b[0m             4-level x86_64 page table walk for virtual address");
    kprintln!("  \x1b[33mtest-hugepage\x1b[0m             Run 2 MiB map -> split_2m_page -> protect_4k -> reclaim test");
    kprintln!("  \x1b[33mtest-demand\x1b[0m               Run #PF Demand Paging test on anonymous VMA");
    kprintln!("  \x1b[33mbench-mem\x1b[0m                 Run RDTSC 4K vs 2M paging & SLUB latency benchmark");
    kprintln!("  \x1b[33mps\x1b[0m                        Show live task table (TID, prio, EEVDF, ticks, switches)");
    kprintln!("  \x1b[33msched [status|rr|mlfq|eevdf|trace]\x1b[0m  Inspect, hot-switch policy, or dump trace ring");
    kprintln!("  \x1b[33mdemo pip [off|on|compare]\x1b[0m Mars Pathfinder Priority Inversion & PIP recovery demo");
    kprintln!("  \x1b[33mdemo lock\x1b[0m                 Producer-Consumer Semaphore + RtMutex contention stress test");
    kprintln!("  \x1b[33mbench-sched\x1b[0m               RDTSC switch latency & responsiveness across RR/MLFQ/EEVDF");
    kprintln!("  \x1b[33mclear\x1b[0m                     Clear console output viewport");
}

fn cmd_sysinfo(ctx: &SysMeta<'_>) {
    let f = cpu::features();
    let s = cpu::active_state();
    kprintln!("\x1b[1;36m=== VexelOS M2 System Info ===\x1b[0m");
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
        "  Active Bits: NXE={} WP={} PGE={} SMEP={} PCIDE={}",
        s.nxe_enabled, s.wp_enabled, s.pge_enabled, s.smep_enabled, s.pcide_enabled
    );
    kprintln!(
        "  CPUID Caps : nx={} pcid={} invpcid={} smep={} smap={} pdpe1gb={} apic={} tsc={} inv_tsc={}",
        f.nx, f.pcid, f.invpcid, f.smep, f.smap, f.pdpe1gb, f.apic, f.tsc, f.invariant_tsc
    );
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
}

fn cmd_buddyinfo() {
    let st = buddy::stats();
    kprintln!("\x1b[1;36m=== /proc/buddyinfo (Linux Buddy Order 0..=10) ===\x1b[0m");
    kprintln!(
        "  Total: {} frames ({} MiB) | Free: {} ({} MiB) | Used: {} (Slab: {}, Meta: {})",
        st.total_frames,
        (st.total_frames * 4) / 1024,
        st.free_frames,
        (st.free_frames * 4) / 1024,
        st.used_frames,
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
}

fn cmd_slabinfo() {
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
}

fn cmd_vma() {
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
            w.flags
        );
    } else {
        kprintln!(
            "  Result    : \x1b[33mUNMAPPED\x1b[0m (canonical={}, page_aligned={})",
            va.is_canonical(),
            raw_va.is_multiple_of(PAGE_SIZE_4K)
        );
    }
}

fn cmd_ps() {
    let policy = sched::current_policy();
    let snaps = sched::task_snapshots();
    kprintln!(
        "\x1b[1;36m=== Live Task Table (Active Policy: {}, Tasks: {}) ===\x1b[0m",
        policy,
        snaps.len()
    );
    kprintln!("  TID  NAME            STATE      PRIO(B/E)  POLICY  VRUNTIME     VDEADLINE    TICKS   SWITCHES");
    for t in &snaps {
        let pol_label = if t.tid == sched::IDLE_TID {
            "IDLE"
        } else if t.effective_prio > sched::task::PRIO_NORMAL {
            "RT/PIP"
        } else {
            policy.short_name()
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
}

fn cmd_sched(arg: Option<&str>) {
    match arg.unwrap_or("status") {
        "status" => {
            let st = sched::status();
            kprintln!("\x1b[1;36m=== VexelOS M2 Scheduler Status ===\x1b[0m");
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
        }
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
        "trace" => {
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
        }
        other => {
            kprintln!(
                "\x1b[33mUsage:\x1b[0m sched [status|rr|mlfq|eevdf|trace]  (got '{}')",
                other
            );
        }
    }
}
