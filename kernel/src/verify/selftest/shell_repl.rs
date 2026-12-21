//! 阶段 2B Ring 3 交互式 `/bin/sh.elf` 端到端回归自检（`qemu-test`）。
//!
//! 通过内核 TTY 确定性字节注入（`tty::inject_bytes_for_test`）实现零人工交互、零外部依赖的真实闭环验证：
//! 1. `/bin/sh.elf` 交互式会话：注入多段 POSIX 管道（`echo vexel_pipe_ok | grep vexel_pipe_ok`）、
//!    `/bin/hello.elf` 执行、连续 3 次嵌套启动交互式子 `sh` + `exit`（校验前台 TTY 移交与回收）及最终 `exit`；
//! 2. `/bin/sh.elf -c "echo quoted_pipe | grep quoted_pipe"` 非交互单条管道执行；
//! 3. 连续二次启动 `/bin/sh.elf` 校验重复 TTY 获取/归还与零 Buddy/SLUB/Domain/Checkout 泄漏。

use alloc::string::String;

use crate::agent::{checkout, domain};
use crate::drivers::tty;
use crate::fs::layerfs::cas;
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

/// 阶段 2B 端到端自检入口：验证 `/bin/sh.elf` 管道、`hello.elf` 执行、3 连嵌套 TTY 移交回收与零泄漏。
pub fn test_stage2b_shell_repl() {
    sched::reap_exited();
    checkout::gc_drain();
    buddy::drain_deferred_refcount_releases();
    SandboxMemAccount::drain_deferred_vm_refunds();
    tty::reset_for_test();

    let b0 = buddy::stats();
    let s0 = slub::snapshot();
    let pc0 = crate::fs::page_cache::stats().cached_pages;
    let rd0 = crate::drivers::block::ramdisk_overlay_frames();

    // 1. Ring 3 `/bin/sh.elf` 交互式 Shell：多段管道 + hello.elf + 连续 3 次嵌套 sh 前台 TTY 移交与回收
    let sh_inj = sched::spawn("s2b-sh-inj", || {
        let sh_fg = wait_fg_match(|p| p != 0);
        assert!(sh_fg != 0, "/bin/sh.elf failed to acquire foreground TTY");
        tty::inject_bytes_for_test(b"echo vexel_pipe_ok | grep vexel_pipe_ok\nhello\nsh\n");

        for round in 0..3u32 {
            let child_fg = wait_fg_match(|p| p != 0 && p != sh_fg);
            assert!(
                child_fg != 0 && child_fg != sh_fg,
                "nested /bin/sh.elf round {} failed to acquire foreground TTY (fg={}, sh_fg={})",
                round + 1,
                child_fg,
                sh_fg
            );
            tty::inject_bytes_for_test(b"exit\n");

            let back_fg = wait_fg_match(|p| p == sh_fg);
            assert_eq!(
                back_fg, sh_fg,
                "/bin/sh.elf failed to reclaim foreground TTY after nested sh round {}",
                round + 1
            );

            if round < 2 {
                tty::inject_bytes_for_test(b"sh\n");
            } else {
                tty::inject_bytes_for_test(b"exit\n");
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

    // 2. `/bin/sh.elf -c` 非交互单条管道执行（验证带引号多段管道且不抢占前台 TTY）
    let (_cmd_pid, cmd_exit) = user::run_elf_with_args_and_prompt_and_wait(
        "/bin/sh.elf",
        &[
            String::from("/bin/sh.elf"),
            String::from("-c"),
            String::from("echo quoted_pipe | grep quoted_pipe"),
        ],
        "",
    )
    .expect("run /bin/sh.elf -c");
    assert_eq!(
        cmd_exit, 0,
        "/bin/sh.elf -c exited with non-zero status {}",
        cmd_exit
    );
    assert_eq!(
        tty::foreground_pid(),
        0,
        "/bin/sh.elf -c must not hold foreground TTY"
    );

    // 2B. [P2-4] 校验 `wt branch <src> <dst> badid` 与超 48B 名称均返回状态码 2（绝不静默回退或丢映射）
    let (_bad_br_pid, bad_br_exit) = user::run_elf_with_args_and_prompt_and_wait(
        "/bin/sh.elf",
        &[
            String::from("/bin/sh.elf"),
            String::from("-c"),
            String::from("wt branch sh_src sh_dst badid"),
        ],
        "",
    )
    .expect("run /bin/sh.elf -c wt branch badid");
    assert_eq!(
        bad_br_exit, 2,
        "P2-4: wt branch with invalid from_commit_id must exit with status 2, got {}",
        bad_br_exit
    );
    let (_over_len_pid, over_len_exit) = user::run_elf_with_args_and_prompt_and_wait(
        "/bin/sh.elf",
        &[
            String::from("/bin/sh.elf"),
            String::from("-c"),
            String::from("wt create sh_workspace_name_intentionally_exceeding_48_bytes_xx /mnt/ext4/docs"),
        ],
        "",
    )
    .expect("run /bin/sh.elf -c wt create >48B");
    assert_eq!(
        over_len_exit, 2,
        "P2-4: wt create with >48B name must fail before kernel creation with status 2, got {}",
        over_len_exit
    );

    // 3. 连续二次交互启动 `/bin/sh.elf` 校验内置 LayerFS `wt` 命令闭环（含 P2-4 40B 长名 create/write/commit/discard 与非法 branch 参数拒收）与零泄漏
    tty::reset_for_test();
    let rerun_inj = spawn_tty_injector(
        "s2b-sh-rerun",
        b"echo sh_rerun_ok | wc\nwt create sh_wt /mnt/ext4/docs\nwt write sh_wt note.txt layerfs_sh_v1\nwt commit sh_wt\nwt log sh_wt\nwt rewind sh_wt 0\nwt diff sh_wt\nwt discard sh_wt\nwt create sh_long_workspace_name_0123456789abcdef0 /mnt/ext4/docs\nwt write sh_long_workspace_name_0123456789abcdef0 long.txt ok\nwt commit sh_long_workspace_name_0123456789abcdef0\nwt branch sh_long_workspace_name_0123456789abcdef0 sh_bad_br badid\nwt discard sh_long_workspace_name_0123456789abcdef0\nexit\n",
    );
    let (rerun_pid, rerun_exit) = user::run_elf_with_args_and_prompt_and_wait(
        "/bin/sh.elf",
        &[String::from("/bin/sh.elf")],
        "",
    )
    .expect("rerun /bin/sh.elf");
    sched::join(rerun_inj);
    assert_eq!(
        rerun_exit, 0,
        "rerun /bin/sh.elf exited with non-zero status {}",
        rerun_exit
    );
    assert_eq!(
        tty::foreground_pid(),
        0,
        "rerun /bin/sh.elf must release foreground TTY on exit"
    );
    assert_eq!(
        domain::active_domain_count(),
        0,
        "rerun /bin/sh.elf must leave 0 active AgentDomains"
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
        cas::active_blob_count(),
        0,
        "Stage 2B /bin/sh.elf wt builtin leaked CAS blobs"
    );
    assert_eq!(
        cas::active_blob_pages(),
        0,
        "Stage 2B /bin/sh.elf wt builtin leaked CAS pages"
    );
    assert_eq!(
        buddy_leaked, 0,
        "Stage 2B /bin/sh.elf REPL leaked {} Buddy frames",
        buddy_leaked
    );
    assert_eq!(
        slub_leaked, 0,
        "Stage 2B /bin/sh.elf REPL leaked {} SLUB objects",
        slub_leaked
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Stage 2B Ring 3 Shell REPL (/bin/sh.elf): sh_pid={} sh_exit=0 nested_sh_3x=ok cmd_c=ok wt_cli=ok rerun_pid={} rerun_exit=0 tty_fg=0 domains=0 cas=0 buddy_leaked=0 slub_leaked=0",
        sh_pid,
        rerun_pid
    );
    super::slice_f_audit::run_slice_f_audit_regressions();
}
