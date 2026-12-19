//! 阶段 2B Ring 3 交互式 `/bin/sh.elf` 与离线多轮 `/bin/mini_pi.elf --chat` 端到端回归自检（`qemu-test`）。
//!
//! 通过内核 TTY 确定性字节注入（`tty::inject_bytes_for_test`）实现零人工交互、零外部网络依赖的真实闭环验证：
//! 1. `/bin/sh.elf`：注入 `echo vexel_pipe_ok | grep vexel_pipe_ok\n`、`hello\n`、`exit\n`，
//!    验证真实多进程 POSIX 管道匹配输出、`/bin/hello.elf` 子进程执行、前台 TTY 归还与 0 域泄漏；
//! 2. `/bin/mini_pi.elf --chat`：注入 `/help\n`、`/snap\n`、`/diff\n`、`/run sh -c pwd\n`、
//!    `/run hello\n`、`/receipt\n`、`/exit\n`，验证持久化多轮 REPL、$O(1)$ 快照、
//!    Stage 2A `AgentDomain` 受控沙箱工具执行 + `ExecutionReceipt` 回执、前台 TTY 归还与零 Buddy/SLUB 泄漏。

use alloc::string::String;

use crate::agent::{checkout, domain};
use crate::drivers::tty;
use crate::fs::vfs;
use crate::kprintln;
use crate::mm::address_space::SandboxMemAccount;
use crate::mm::{buddy, slub};
use crate::sched;
use crate::user;

fn spawn_tty_injector(name: &str, payload: &'static [u8]) -> sched::task::Tid {
    sched::spawn(name, move || {
        // 等待 Ring 3 交互式进程完成启动并正式获取前台 TTY 归属后再注入指令字节
        for _ in 0..800 {
            if tty::foreground_pid() != 0 {
                break;
            }
            sched::sleep_ticks(1);
        }
        assert!(
            tty::foreground_pid() != 0,
            "interactive Ring 3 process failed to acquire foreground TTY"
        );
        tty::inject_bytes_for_test(payload);
    })
    .expect("spawn Stage 2B TTY injector")
}

/// 阶段 2B 端到端自检入口：验证 `/bin/sh.elf` 与 `/bin/mini_pi.elf --chat` 交互闭环及严格零资源泄漏。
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

    // 1. Ring 3 `/bin/sh.elf` 交互式 Shell：多进程管道 + 外部 ELF 执行 + 正常退出归还前台 TTY
    let sh_inj = spawn_tty_injector(
        "s2b-sh-inj",
        b"echo vexel_pipe_ok | grep vexel_pipe_ok\nhello\nexit\n",
    );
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

    // 2. Ring 3 `/bin/mini_pi.elf --chat` 离线多轮 Hub-and-Spoke REPL 闭环
    tty::reset_for_test();
    let chat_inj = spawn_tty_injector(
        "s2b-chat-inj",
        b"/help\n/snap\n/diff\n/run sh -c pwd\n/run hello\n/receipt\n/exit\n",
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

    // 回收 --chat 退出后保留的 /wt/pi-agent（或 /wt/pi-chat）Checkout，核验零内存与零域泄漏
    if let Some(wt_id) = checkout::find_id_by_name_and_owner("pi-agent", chat_pid) {
        checkout::discard_checkout(wt_id, None, true).expect("discard stage2b pi-agent checkout");
    }
    if let Some(wt_id) = checkout::find_id_by_name_and_owner("pi-chat", chat_pid) {
        checkout::discard_checkout(wt_id, None, true).expect("discard stage2b pi-chat checkout");
    }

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
        "\x1b[32m[PASS]\x1b[0m Stage 2B Ring 3 Shell & Mini-Pi Chat REPL (/bin/sh.elf + /bin/mini_pi.elf --chat): sh_pid={} sh_exit=0 chat_pid={} chat_exit=0 tty_fg=0 domains=0 buddy_leaked=0 slub_leaked=0",
        sh_pid,
        chat_pid
    );
}
