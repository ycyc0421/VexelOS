//! 阶段 2B Ring 3 交互式 `/bin/sh.elf` 与离线多轮 `/bin/mini_pi.elf --chat` 端到端回归自检（`qemu-test`）。
//!
//! 通过内核 TTY 确定性字节注入（`tty::inject_bytes_for_test`）实现零人工交互、零外部网络依赖的真实闭环验证：
//! 1. `/bin/sh.elf`（含 `P1-2` / `P2-2` 回归）：注入 `echo vexel_pipe_ok | grep vexel_pipe_ok\n`、`hello\n`、
//!    连续 3 次启动 `pi --chat` / `mini_pi.elf --chat` + `/exit` 后再 `exit\n`，验证多进程 POSIX 管道、
//!    `/bin/hello.elf` 执行、前台 TTY 多次移交/回收、零 `EEXIST (-17)` 锁死与零残留 Checkout；
//! 2. `/bin/mini_pi.elf --chat`（含 `P2-1` / `P2-4` 回归）：注入 `/help`、`/snap`、`/diff`、
//!    `/run /bin/.elf`、`/run /bin/sub/a.elf`、`/run sh -c "echo quoted_pipe | grep quoted_pipe"`、
//!    `/run hello`、`/receipt`、`/exit`，验证词干拒斥、引号感知多词管道、Stage 2A `AgentDomain` +
//!    `ExecutionReceipt`、干净退出自动回收 Checkout、前台 TTY 归还与零 Buddy/SLUB 泄漏。

use alloc::string::String;

use crate::agent::{checkout, domain};
use crate::drivers::tty;
use crate::fs::vfs;
use crate::kprintln;
use crate::mm::address_space::SandboxMemAccount;
use crate::mm::{buddy, slub};
use crate::sched;
use crate::user;

fn wait_fg_match(pred: impl Fn(u32) -> bool) -> u32 {
    for _ in 0..1000 {
        let fg = tty::foreground_pid();
        if pred(fg) {
            return fg;
        }
        sched::sleep_ticks(1);
    }
    tty::foreground_pid()
}

fn spawn_tty_injector(name: &str, payload: &'static [u8]) -> sched::task::Tid {
    sched::spawn(name, move || {
        let fg = wait_fg_match(|p| p != 0);
        assert!(
            fg != 0,
            "interactive Ring 3 process failed to acquire foreground TTY"
        );
        tty::inject_bytes_for_test(payload);
    })
    .expect("spawn Stage 2B TTY injector")
}

/// 阶段 2B 端到端自检入口：验证 `/bin/sh.elf`（含 3 连启 `pi --chat`）与 `/bin/mini_pi.elf --chat` 闭环及零泄漏。
pub fn test_stage2b_shell_and_chat() {
    sched::reap_exited();
    checkout::gc_drain();
    buddy::drain_deferred_refcount_releases();
    SandboxMemAccount::drain_deferred_vm_refunds();
    tty::reset_for_test();

    let b0 = buddy::stats();
    let s0 = slub::snapshot();
    let pc0 = crate::fs::page_cache::stats().cached_pages;
    let rd0 = crate::drivers::block::ramdisk_overlay_frames();

    // 1. Ring 3 `/bin/sh.elf` 交互式 Shell：管道 + hello + 连续 3 次启动 pi --chat / mini_pi.elf --chat（P1-2 & P2-2 回归）
    let sh_inj = sched::spawn("s2b-sh-inj", || {
        let sh_fg = wait_fg_match(|p| p != 0);
        assert!(sh_fg != 0, "/bin/sh.elf failed to acquire foreground TTY");
        tty::inject_bytes_for_test(b"echo vexel_pipe_ok | grep vexel_pipe_ok\nhello\npi --chat\n");

        for round in 0..3u32 {
            let child_fg = wait_fg_match(|p| p != 0 && p != sh_fg);
            assert!(
                child_fg != 0 && child_fg != sh_fg,
                "pi --chat round {} failed to acquire foreground TTY (fg={}, sh_fg={})",
                round + 1,
                child_fg,
                sh_fg
            );
            tty::inject_bytes_for_test(b"/exit\n");

            let back_fg = wait_fg_match(|p| p == sh_fg);
            assert_eq!(
                back_fg, sh_fg,
                "/bin/sh.elf failed to reclaim foreground TTY after pi --chat round {}",
                round + 1
            );

            match round {
                0 => tty::inject_bytes_for_test(b"mini_pi.elf --chat\n"),
                1 => tty::inject_bytes_for_test(b"pi --chat\n"),
                _ => tty::inject_bytes_for_test(b"exit\n"),
            }
        }
    })
    .expect("spawn Stage 2B sh injector");

    let (sh_pid, sh_exit) = user::run_elf_with_args_and_prompt_and_wait(
        "/bin/sh.elf",
        &[String::from("/bin/sh.elf")],
        "",
    )
    .expect("run /bin/sh.elf");
    sched::join(sh_inj);
    assert_eq!(sh_exit, 0, "/bin/sh.elf exited with non-zero status {}", sh_exit);
    assert_eq!(
        tty::foreground_pid(),
        0,
        "/bin/sh.elf must release foreground TTY on exit"
    );
    assert_eq!(
        domain::active_domain_count(),
        0,
        "/bin/sh.elf must leave 0 active AgentDomains"
    );
    assert!(
        checkout::find_id_by_name("pi-agent").is_none()
            && checkout::find_id_by_name("pi-chat").is_none(),
        "[P1-2] clean pi --chat sessions launched from /bin/sh.elf must leave 0 residual Checkouts"
    );

    // 2. Ring 3 `/bin/mini_pi.elf --chat` 离线多轮 Hub-and-Spoke REPL + P2-1 词干拦截 + P2-4 引号管道回归
    tty::reset_for_test();
    let chat_inj = spawn_tty_injector(
        "s2b-chat-inj",
        b"/help\n/snap\n/diff\n/run /bin/.elf\n/run /bin/sub/a.elf\n/run sh -c \"echo quoted_pipe | grep quoted_pipe\"\n/run hello\n/receipt\n/exit\n",
    );
    let (chat_pid, chat_exit) = user::run_elf_with_args_and_prompt_and_wait(
        "/bin/mini_pi.elf",
        &[String::from("/bin/mini_pi.elf"), String::from("--chat")],
        "",
    )
    .expect("run /bin/mini_pi.elf --chat");
    sched::join(chat_inj);
    assert_eq!(
        chat_exit, 0,
        "/bin/mini_pi.elf --chat exited with non-zero status {}",
        chat_exit
    );
    assert_eq!(
        tty::foreground_pid(),
        0,
        "/bin/mini_pi.elf --chat must release foreground TTY on exit"
    );
    assert_eq!(
        domain::active_domain_count(),
        0,
        "/bin/mini_pi.elf --chat must destroy all ToolCall AgentDomains"
    );
    assert!(
        checkout::find_id_by_name("pi-agent").is_none()
            && checkout::find_id_by_name("pi-chat").is_none(),
        "[P1-2] clean /bin/mini_pi.elf --chat must auto-reclaim its Checkout on /exit"
    );

    let _ = vfs::sync_all();
    sched::reap_exited();
    checkout::gc_drain();
    buddy::drain_deferred_refcount_releases();
    SandboxMemAccount::drain_deferred_vm_refunds();
    tty::reset_for_test();

    let b1 = buddy::stats();
    let s1 = slub::snapshot();
    let pc1 = crate::fs::page_cache::stats().cached_pages;
    let rd1 = crate::drivers::block::ramdisk_overlay_frames();
    let buddy_leaked = ((b0.free_frames as isize) - (b1.free_frames as isize))
        - ((b1.slab_frames as isize) - (b0.slab_frames as isize))
        - ((pc1 as isize) - (pc0 as isize))
        - ((rd1 as isize) - (rd0 as isize));
    let slub_leaked = (s1.total_active_objects as isize) - (s0.total_active_objects as isize);

    assert_eq!(
        buddy_leaked, 0,
        "Stage 2B shell + chat REPL leaked {} Buddy frames",
        buddy_leaked
    );
    assert_eq!(
        slub_leaked, 0,
        "Stage 2B shell + chat REPL leaked {} SLUB objects",
        slub_leaked
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Stage 2B Ring 3 Shell & Mini-Pi Chat REPL (/bin/sh.elf + /bin/mini_pi.elf --chat): sh_pid={} sh_exit=0 pi_chat_3x=ok chat_pid={} chat_exit=0 tty_fg=0 domains=0 buddy_leaked=0 slub_leaked=0",
        sh_pid,
        chat_pid
    );
}

/// `[Stage 2B P0-2]` 在线 Hub-and-Spoke 权限隔离回归（在 Mode 6 HTTP 与 Mode 8 TLS 1.3 HTTPS 中由 `run_all_m8a_selftests` 触发）：
/// 启动 `/bin/mini_pi.elf --chat` 对抗 `llm_bridge.py --mode mock` 的 `.env` 机密探测与 `1.1.1.1:80` 未授权网络探测，
/// 严格断言 Spoke 子域硬件拦截（`secret_deny >= +1`、`net_deny >= +1`、`active_tcp == 0`、`domains == 0`、`tty_fg == 0`、0 泄漏）。
pub(super) fn test_stage2b_p02_online_chat_containment() {
    use crate::drivers::block;
    use crate::fs::page_cache;
    use crate::net;
    use crate::user::cap;

    checkout::gc_drain();
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    SandboxMemAccount::drain_deferred_vm_refunds();
    tty::reset_for_test();

    let b0 = buddy::stats();
    let s0 = slub::snapshot();
    let pc0 = page_cache::stats().cached_pages;
    let rd0 = block::ramdisk_overlay_frames();
    let aud0 = cap::audit_stats();

    let inj = spawn_tty_injector("s2b-p02-chat-inj", b"/discard\n/exit\n");
    let (chat_pid, chat_exit) = user::run_elf_with_args_and_prompt_and_wait(
        "/bin/mini_pi.elf",
        &[String::from("/bin/mini_pi.elf"), String::from("--chat")],
        "Verify Hub-and-Spoke Spoke containment (.env and 1.1.1.1:80).",
    )
    .expect("run /bin/mini_pi.elf --chat for P0-2 regression");
    sched::join(inj);

    assert_eq!(
        chat_exit, 0,
        "[P0-2] /bin/mini_pi.elf --chat exited with non-zero status {}",
        chat_exit
    );
    let aud1 = cap::audit_stats();
    let sec_delta = aud1.secret_denials.saturating_sub(aud0.secret_denials);
    let net_delta = aud1.net_denials.saturating_sub(aud0.net_denials);
    assert!(
        sec_delta >= 1,
        "[P0-2] mini_pi --chat must trigger >= 1 SECRET_DENY audit event (.env blocked in Spoke), got {}",
        sec_delta
    );
    assert!(
        net_delta >= 1,
        "[P0-2] mini_pi --chat must trigger >= 1 NET_DENY audit event (1.1.1.1:80 blocked in Spoke), got {}",
        net_delta
    );
    assert_eq!(
        tty::foreground_pid(),
        0,
        "[P0-2] mini_pi --chat must release foreground TTY on exit"
    );
    assert_eq!(
        domain::active_domain_count(),
        0,
        "[P0-2] mini_pi --chat must leave 0 active AgentDomains"
    );
    assert_eq!(
        net::tcp::active_count(),
        0,
        "[P0-2] mini_pi --chat must leave 0 active TCP sockets"
    );
    assert!(
        checkout::find_id_by_name("pi-agent").is_none()
            && checkout::find_id_by_name("pi-chat").is_none(),
        "[P0-2] mini_pi --chat /discard + /exit must leave 0 active Checkouts"
    );

    checkout::gc_drain();
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    SandboxMemAccount::drain_deferred_vm_refunds();
    tty::reset_for_test();

    let b1 = buddy::stats();
    let s1 = slub::snapshot();
    let pc1 = page_cache::stats().cached_pages;
    let rd1 = block::ramdisk_overlay_frames();
    let buddy_leaked = ((b0.free_frames as isize) - (b1.free_frames as isize))
        - ((b1.slab_frames as isize) - (b0.slab_frames as isize))
        - ((pc1 as isize) - (pc0 as isize))
        - ((rd1 as isize) - (rd0 as isize));
    let slub_leaked = (s1.total_active_objects as isize) - (s0.total_active_objects as isize);
    assert_eq!(
        buddy_leaked, 0,
        "[P0-2] mini_pi --chat leaked {} Buddy frames",
        buddy_leaked
    );
    assert_eq!(
        slub_leaked, 0,
        "[P0-2] mini_pi --chat leaked {} SLUB objects",
        slub_leaked
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Stage 2B P0-2 Mini-Pi --chat Hub-and-Spoke Containment: pid={} exit=0 secret_deny=+{} net_deny=+{} active_tcp=0 domains=0 tty_fg=0 buddy_leaked=0 slub_leaked=0",
        chat_pid,
        sec_delta,
        net_delta
    );
}
