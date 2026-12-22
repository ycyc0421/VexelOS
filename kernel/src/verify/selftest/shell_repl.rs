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
use crate::fs::workspace::cas;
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

#[inline(never)]
fn test_stage2b_same_file_cp_mv_and_domrun_args() {
    // 1. `/mnt/ext4` same-file `cp` (must fail & preserve) and `mv` (must succeed & preserve),
    //    covering exact paths and lexically equivalent redundant `/` & `./` paths.
    let ext4_path = "/mnt/ext4/.sh_sf_probe.txt";
    let _ = vfs::unlink(ext4_path);
    vfs::write_all(ext4_path, b"keep_ext4_data\n").expect("stage2b seed ext4 same-file probe");

    let run_c = |cmd: &str| -> i32 {
        let (_, rc) = user::run_elf_with_args_and_prompt_and_wait(
            "/bin/sh.elf",
            &[
                String::from("/bin/sh.elf"),
                String::from("-c"),
                String::from(cmd),
            ],
            "",
        )
        .expect("run /bin/sh.elf -c same-file check");
        rc
    };

    assert_ne!(
        run_c("cp /mnt/ext4/.sh_sf_probe.txt /mnt/ext4/.sh_sf_probe.txt"),
        0,
        "P1-1: ext4 cp a a must return non-zero"
    );
    assert_eq!(
        vfs::read_to_vec(ext4_path).expect("read ext4 after cp a a").as_slice(),
        b"keep_ext4_data\n",
        "P1-1: ext4 cp a a must not truncate source file"
    );
    assert_ne!(
        run_c("cp /mnt/ext4/.sh_sf_probe.txt /mnt/ext4//./.sh_sf_probe.txt"),
        0,
        "P1-1: ext4 cp with redundant //./ must return non-zero"
    );
    assert_eq!(
        vfs::read_to_vec(ext4_path).expect("read ext4 after cp //./").as_slice(),
        b"keep_ext4_data\n",
        "P1-1: ext4 cp //./ must not truncate source file"
    );
    assert_eq!(
        run_c("mv /mnt/ext4/.sh_sf_probe.txt /mnt/ext4//./.sh_sf_probe.txt"),
        0,
        "P1-1: ext4 mv a //./a must succeed without deleting file"
    );
    assert_eq!(
        vfs::read_to_vec(ext4_path).expect("read ext4 after mv //./").as_slice(),
        b"keep_ext4_data\n",
        "P1-1: ext4 mv //./ must preserve source file contents"
    );
    vfs::unlink(ext4_path).expect("stage2b unlink ext4 same-file probe");
    checkout::clear_host_change_log_prefix(ext4_path);

    // 2. `/wt` same-file `cp`/`mv` (with redundant `//./`) + `domrun` relative
    //    same-file `cp`/`mv` + `domrun` empty `""` and spaced quoted args preservation.
    //    Create `/wt` workspaces inside `/bin/sh.elf` so `WorktreeFs` owner auth permits access.
    tty::reset_for_test();
    let sf_inj = spawn_tty_injector(
        "s2b-sh-sf",
        b"wt create sh_sf2 /mnt/ext4/var\n\
wt create sh_sflog /mnt/ext4/var\n\
echo keep_dom > /wt/sh_sf2/a.txt\n\
cp /wt/sh_sf2/a.txt /wt/sh_sf2//./a.txt > /wt/sh_sflog/wt_cp_out.txt\n\
cat /wt/sh_sf2/a.txt > /wt/sh_sflog/wt_after_cp.txt\n\
mv /wt/sh_sf2/a.txt /wt/sh_sf2//./a.txt\n\
cat /wt/sh_sf2/a.txt > /wt/sh_sflog/wt_after_mv.txt\n\
domrun sh_sf2 256 cp a.txt ./a.txt > /wt/sh_sflog/dom_cp.txt\n\
domrun sh_sf2 256 mv a.txt ./a.txt > /wt/sh_sflog/dom_mv.txt\n\
domrun sh_sf2 256 echo \"\" \"hello world\" > /wt/sh_sflog/dom_args.txt\n\
cat /wt/sh_sf2/a.txt > /wt/sh_sflog/dom_after.txt\n\
wt discard sh_sf2\n\
exit 0\n",
    );
    let (_, sf_exit) = user::run_elf_with_args_and_prompt_and_wait(
        "/bin/sh.elf",
        &[String::from("/bin/sh.elf")],
        "",
    )
    .expect("run /bin/sh.elf /wt + domrun same-file check");
    sched::join(sf_inj);
    assert_eq!(sf_exit, 0, "P1-1/P3-1 /wt + domrun same-file session exited {}", sf_exit);

    {
        let wt_after_cp = vfs::read_to_vec("/wt/sh_sflog/wt_after_cp.txt").expect("read wt_after_cp.txt");
        assert_eq!(
            wt_after_cp.as_slice(),
            b"keep_dom\n",
            "P1-1: /wt cp with redundant //./ must not truncate source file"
        );
        let wt_after_mv = vfs::read_to_vec("/wt/sh_sflog/wt_after_mv.txt").expect("read wt_after_mv.txt");
        assert_eq!(
            wt_after_mv.as_slice(),
            b"keep_dom\n",
            "P1-1: /wt mv with redundant //./ must preserve source file"
        );
        let dom_cp_raw = vfs::read_to_vec("/wt/sh_sflog/dom_cp.txt").expect("read dom_cp.txt");
        let dom_cp = core::str::from_utf8(&dom_cp_raw).expect("dom_cp utf8");
        assert!(
            dom_cp.contains("[receipt] branch=sh_sf2") && dom_cp.contains("exit=1"),
            "P1-1: domrun cp a.txt ./a.txt must fail with exit=1, got: {}",
            dom_cp
        );
        let dom_mv_raw = vfs::read_to_vec("/wt/sh_sflog/dom_mv.txt").expect("read dom_mv.txt");
        let dom_mv = core::str::from_utf8(&dom_mv_raw).expect("dom_mv utf8");
        assert!(
            dom_mv.contains("[receipt] branch=sh_sf2") && dom_mv.contains("exit=0"),
            "P1-1: domrun mv a.txt ./a.txt must succeed with exit=0, got: {}",
            dom_mv
        );
        let dom_after = vfs::read_to_vec("/wt/sh_sflog/dom_after.txt").expect("read dom_after.txt");
        assert_eq!(
            dom_after.as_slice(),
            b"keep_dom\n",
            "P1-1: domrun same-file cp/mv must preserve a.txt contents"
        );
        let dom_args_raw = vfs::read_to_vec("/wt/sh_sflog/dom_args.txt").expect("read dom_args.txt");
        let dom_args = core::str::from_utf8(&dom_args_raw).expect("dom_args utf8");
        assert!(
            dom_args.starts_with(" hello world\n") && dom_args.contains("[receipt] branch=sh_sf2"),
            "P3-1: domrun stream builtin must preserve empty \"\" and spaced args, got: {:?}",
            dom_args
        );
    }
    if let Some(log_id) = checkout::find_id_by_name("sh_sflog") {
        let _ = checkout::discard_checkout(log_id, None, true);
    }
}

#[inline(never)]
fn test_stage2b_r2_cross_prefix_same_file() {
    let run_c = |cmd: &str| -> i32 {
        let (_, rc) = user::run_elf_with_args_and_prompt_and_wait(
            "/bin/sh.elf",
            &[
                String::from("/bin/sh.elf"),
                String::from("-c"),
                String::from(cmd),
            ],
            "",
        )
        .expect("run /bin/sh.elf -c R2-P1-1 check");
        rc
    };

    // Case 1-3: host ext4 cross-prefix relative paths & missing intermediate dir `..`
    let p1_cp = "/mnt/ext4/p1_cp.txt";
    let p1_mv = "/mnt/ext4/p1_mv.txt";
    let _ = vfs::unlink(p1_cp);
    let _ = vfs::unlink(p1_mv);
    vfs::write_all(p1_cp, b"keep_p1_cp\n").expect("seed p1_cp.txt");
    vfs::write_all(p1_mv, b"keep_p1_mv\n").expect("seed p1_mv.txt");

    assert_ne!(
        run_c("cp /mnt/ext4/p1_cp.txt mnt/ext4/p1_cp.txt"),
        0,
        "R2-P1-1(1): cp /mnt/ext4/p1_cp.txt mnt/ext4/p1_cp.txt must fail"
    );
    assert_eq!(
        vfs::read_to_vec(p1_cp).expect("read p1_cp.txt").as_slice(),
        b"keep_p1_cp\n",
        "R2-P1-1(1): cp cross-prefix must preserve original bytes"
    );

    assert_eq!(
        run_c("mv /mnt/ext4/p1_mv.txt ./mnt/ext4/p1_mv.txt"),
        0,
        "R2-P1-1(2): mv /mnt/ext4/p1_mv.txt ./mnt/ext4/p1_mv.txt must succeed"
    );
    assert_eq!(
        vfs::read_to_vec(p1_mv).expect("read p1_mv.txt after ./").as_slice(),
        b"keep_p1_mv\n",
        "R2-P1-1(2): mv cross-prefix must preserve original bytes"
    );

    assert_ne!(
        run_c("mv /mnt/ext4/p1_mv.txt /mnt/ext4/no_such_dir/../p1_mv.txt"),
        0,
        "R2-P1-1(3): mv through missing_dir/.. must fail with ENOENT"
    );
    assert_eq!(
        vfs::read_to_vec(p1_mv).expect("read p1_mv.txt after missing_dir").as_slice(),
        b"keep_p1_mv\n",
        "R2-P1-1(3): failed mv through missing_dir/.. must preserve source"
    );

    vfs::unlink(p1_cp).expect("unlink p1_cp.txt");
    vfs::unlink(p1_mv).expect("unlink p1_mv.txt");
    checkout::clear_host_change_log_prefix(p1_cp);
    checkout::clear_host_change_log_prefix(p1_mv);

    // Case 4-6: domrun cross-alias same-file (overlay + unmodified base pass-through) & mixed /wt mv
    let p1_base = "/mnt/ext4/var/p1_base.txt";
    let _ = vfs::unlink(p1_base);
    vfs::write_all(p1_base, b"keep_base_pass\n").expect("seed /mnt/ext4/var/p1_base.txt");

    tty::reset_for_test();
    let r2_inj = spawn_tty_injector(
        "s2b-sh-r2",
        b"wt create sh_r2 /mnt/ext4/var\n\
wt create sh_r2log /mnt/ext4/var\n\
echo dom_ov1 > /wt/sh_r2/dom.txt\n\
echo dom_ov2 > /wt/sh_r2/dom2.txt\n\
echo wt_rel > /wt/sh_r2/rel_a.txt\n\
domrun sh_r2 256 cp dom.txt /wt/sh_r2/dom.txt > /wt/sh_r2log/c4.txt\n\
domrun sh_r2 256 mv dom2.txt /mnt/ext4/var/dom2.txt > /wt/sh_r2log/c5m.txt\n\
domrun sh_r2 256 cp p1_base.txt /mnt/ext4/var/p1_base.txt > /wt/sh_r2log/c5bc.txt\n\
domrun sh_r2 256 mv p1_base.txt /wt/sh_r2/p1_base.txt > /wt/sh_r2log/c5bm.txt\n\
mv /wt/sh_r2/rel_a.txt wt/sh_r2/rel_b.txt\n\
exit 0\n",
    );
    let (_, r2_exit) = user::run_elf_with_args_and_prompt_and_wait(
        "/bin/sh.elf",
        &[String::from("/bin/sh.elf")],
        "",
    )
    .expect("run /bin/sh.elf R2-P1-1 domrun/wt session");
    sched::join(r2_inj);
    assert_eq!(r2_exit, 0, "R2-P1-1 domrun/wt session exited {}", r2_exit);

    {
        let c4_raw = vfs::read_to_vec("/wt/sh_r2log/c4.txt").expect("read c4.txt");
        let c4 = core::str::from_utf8(&c4_raw).expect("c4 utf8");
        assert!(
            c4.contains("[receipt] branch=sh_r2") && c4.contains("exit=1"),
            "R2-P1-1(4): domrun cp dom.txt /wt/sh_r2/dom.txt must fail, got: {}",
            c4
        );
        assert_eq!(
            vfs::read_to_vec("/wt/sh_r2/dom.txt").expect("read dom.txt").as_slice(),
            b"dom_ov1\n",
            "R2-P1-1(4): dom.txt must not be truncated"
        );

        let c5m_raw = vfs::read_to_vec("/wt/sh_r2log/c5m.txt").expect("read c5m.txt");
        let c5m = core::str::from_utf8(&c5m_raw).expect("c5m utf8");
        assert!(
            c5m.contains("[receipt] branch=sh_r2") && c5m.contains("exit=0"),
            "R2-P1-1(5): domrun mv dom2.txt /mnt/ext4/var/dom2.txt must succeed, got: {}",
            c5m
        );
        assert_eq!(
            vfs::read_to_vec("/wt/sh_r2/dom2.txt").expect("read dom2.txt").as_slice(),
            b"dom_ov2\n",
            "R2-P1-1(5): dom2.txt must be preserved"
        );

        let c5bc_raw = vfs::read_to_vec("/wt/sh_r2log/c5bc.txt").expect("read c5bc.txt");
        let c5bc = core::str::from_utf8(&c5bc_raw).expect("c5bc utf8");
        assert!(
            c5bc.contains("[receipt] branch=sh_r2") && c5bc.contains("exit=1"),
            "R2-P1-1(5b): domrun cp base pass-through must fail, got: {}",
            c5bc
        );
        let c5bm_raw = vfs::read_to_vec("/wt/sh_r2log/c5bm.txt").expect("read c5bm.txt");
        let c5bm = core::str::from_utf8(&c5bm_raw).expect("c5bm utf8");
        assert!(
            c5bm.contains("[receipt] branch=sh_r2") && c5bm.contains("exit=0"),
            "R2-P1-1(5b): domrun mv base pass-through must succeed, got: {}",
            c5bm
        );
        assert_eq!(
            vfs::read_to_vec("/wt/sh_r2/p1_base.txt").expect("read branch p1_base.txt").as_slice(),
            b"keep_base_pass\n",
            "R2-P1-1(5b): branch base pass-through file must remain intact"
        );
        assert_eq!(
            vfs::read_to_vec(p1_base).expect("read host p1_base.txt").as_slice(),
            b"keep_base_pass\n",
            "R2-P1-1(5b): host base file must remain intact"
        );

        assert_eq!(
            vfs::read_to_vec("/wt/sh_r2/rel_b.txt").expect("read rel_b.txt").as_slice(),
            b"wt_rel\n",
            "R2-P1-1(6): mixed abs/rel /wt mv must move rel_a.txt to rel_b.txt"
        );
        assert!(
            vfs::stat("/wt/sh_r2/rel_a.txt").is_err(),
            "R2-P1-1(6): rel_a.txt must be removed after mixed abs/rel /wt rename"
        );
    }

    if let Some(id) = checkout::find_id_by_name("sh_r2") {
        let _ = checkout::discard_checkout(id, None, true);
    }
    if let Some(id) = checkout::find_id_by_name("sh_r2log") {
        let _ = checkout::discard_checkout(id, None, true);
    }
    vfs::unlink(p1_base).expect("unlink /mnt/ext4/var/p1_base.txt");
    checkout::clear_host_change_log_prefix(p1_base);
}

/// 阶段 2B 端到端自检入口：验证 `/bin/sh.elf` 管道、`hello.elf` 执行、3 连嵌套 TTY 移交回收与零泄漏。
pub fn test_stage2b_shell_repl() {
    sched::reap_exited();
    checkout::gc_drain();
    buddy::drain_deferred_refcount_releases();
    SandboxMemAccount::drain_deferred_vm_refunds();
    let _ = crate::mm::elf_cache::evict_unused();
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

    // 2. `/bin/sh.elf -c` 非交互单条管道执行（验证带引号多段管道、内置 clear 且不抢占前台 TTY）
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
    let (_clr_pid, clr_exit) = user::run_elf_with_args_and_prompt_and_wait(
        "/bin/sh.elf",
        &[
            String::from("/bin/sh.elf"),
            String::from("-c"),
            String::from("clear"),
        ],
        "",
    )
    .expect("run /bin/sh.elf -c clear");
    assert_eq!(clr_exit, 0, "/bin/sh.elf -c clear must exit 0");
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

    // 3. 连续二次交互启动 `/bin/sh.elf` 校验内置工作空间 `wt` 命令闭环（含 40B 长名 create/write/commit/discard 与非法 branch 参数拒收）与零泄漏
    tty::reset_for_test();
    let rerun_inj = spawn_tty_injector(
        "s2b-sh-rerun",
        b"echo sh_rerun_ok | wc\nwt create sh_wt /mnt/ext4/docs\nwt write sh_wt note.txt workspace_sh_v1\nwt commit sh_wt\nwt log sh_wt\nwt rewind sh_wt 0\nwt diff sh_wt\nwt discard sh_wt\nwt create sh_long_workspace_name_0123456789abcdef0 /mnt/ext4/docs\nwt write sh_long_workspace_name_0123456789abcdef0 long.txt ok\nwt commit sh_long_workspace_name_0123456789abcdef0\nwt branch sh_long_workspace_name_0123456789abcdef0 sh_bad_br badid\nwt discard sh_long_workspace_name_0123456789abcdef0\nexit\n",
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

    // 4. POSIX redirections (<, >, >>, tightly attached & quoted), file built-ins (touch, cp, mv, rm),
    //    and isolated `domrun` ExecutionReceipt end-to-end verification.
    tty::reset_for_test();
    let posix_inj = spawn_tty_injector(
        "s2b-sh-posix",
        b"wt create sh_io /mnt/ext4/var\n\
wt create sh_log /mnt/ext4/var\n\
echo alpha > /wt/sh_io/a.txt\n\
echo beta>>/wt/sh_io/a.txt\n\
echo 'quoted>literal' >> /wt/sh_io/a.txt\n\
cat</wt/sh_io/a.txt | grep beta > /wt/sh_log/pipe_out.txt\n\
cat < /wt/sh_io/a.txt > /wt/sh_log/all_out.txt\n\
touch /wt/sh_io/empty.txt\n\
cp /wt/sh_io/a.txt /wt/sh_io/b.txt\n\
mv /wt/sh_io/b.txt /wt/sh_io/c.txt\n\
cat /wt/sh_io/c.txt > /wt/sh_log/mv_out.txt\n\
rm /wt/sh_io/c.txt /wt/sh_io/empty.txt\n\
rm -f /wt/sh_io/nonexistent_ok.txt\n\
domrun sh_dom 256 sh -c \"echo sandbox_ok > work.txt\" > /wt/sh_log/rcpt1.txt\n\
cat /wt/sh_dom/work.txt > /wt/sh_log/dom_work.txt\n\
domrun sh_dom 256 cat .env > /wt/sh_log/rcpt2.txt\n\
wt discard sh_dom\n\
wt discard sh_io\n\
exit 0\n",
    );
    let (_posix_pid, posix_exit) = user::run_elf_with_args_and_prompt_and_wait(
        "/bin/sh.elf",
        &[String::from("/bin/sh.elf")],
        "",
    )
    .expect("run /bin/sh.elf POSIX/domrun");
    sched::join(posix_inj);
    assert_eq!(
        posix_exit, 0,
        "POSIX/domrun /bin/sh.elf session exited with non-zero status {}",
        posix_exit
    );
    assert_eq!(
        tty::foreground_pid(),
        0,
        "POSIX/domrun /bin/sh.elf must release foreground TTY on exit"
    );
    assert_eq!(
        domain::active_domain_count(),
        0,
        "POSIX/domrun /bin/sh.elf must leave 0 active AgentDomains"
    );

    {
        let all_out = vfs::read_to_vec("/wt/sh_log/all_out.txt").expect("read all_out.txt");
        assert_eq!(
            all_out.as_slice(),
            b"alpha\nbeta\nquoted>literal\n",
            "redirection > / >> / quoted '>' / < content mismatch"
        );
        let pipe_out = vfs::read_to_vec("/wt/sh_log/pipe_out.txt").expect("read pipe_out.txt");
        assert_eq!(
            pipe_out.as_slice(),
            b"beta\n",
            "combined < | grep > pipeline redirection mismatch"
        );
        let mv_out = vfs::read_to_vec("/wt/sh_log/mv_out.txt").expect("read mv_out.txt");
        assert_eq!(
            mv_out.as_slice(),
            b"alpha\nbeta\nquoted>literal\n",
            "cp + mv content mismatch"
        );
        let dom_work = vfs::read_to_vec("/wt/sh_log/dom_work.txt").expect("read dom_work.txt");
        assert_eq!(
            dom_work.as_slice(),
            b"sandbox_ok\n",
            "domrun sandbox file write mismatch"
        );
        let rcpt1_raw = vfs::read_to_vec("/wt/sh_log/rcpt1.txt").expect("read rcpt1.txt");
        let rcpt1 = core::str::from_utf8(&rcpt1_raw).expect("rcpt1 utf8");
        assert!(
            rcpt1.contains("[receipt] branch=sh_dom")
                && rcpt1.contains("exit=0")
                && rcpt1.contains("oom=0")
                && rcpt1.contains("created=1")
                && rcpt1.contains("diff_entries=1")
                && rcpt1.contains("sec_denies=0")
                && !rcpt1.contains("peak_pages=0 "),
            "domrun rcpt1 missing expected fields: {}",
            rcpt1
        );
        let rcpt2_raw = vfs::read_to_vec("/wt/sh_log/rcpt2.txt").expect("read rcpt2.txt");
        let rcpt2 = core::str::from_utf8(&rcpt2_raw).expect("rcpt2 utf8");
        assert!(
            rcpt2.contains("[receipt] branch=sh_dom")
                && rcpt2.contains("exit=1")
                && rcpt2.contains("sec_denies=1"),
            "domrun rcpt2 missing secret deny receipt fields: {}",
            rcpt2
        );
    }
    if let Some(log_id) = checkout::find_id_by_name("sh_log") {
        let _ = checkout::discard_checkout(log_id, None, true);
    }
    assert!(
        checkout::find_id_by_name("sh_dom").is_none()
            && checkout::find_id_by_name("sh_io").is_none()
            && checkout::find_id_by_name("sh_log").is_none(),
        "shell_repl POSIX/domrun branches must all be discarded"
    );

    test_stage2b_same_file_cp_mv_and_domrun_args();
    test_stage2b_r2_cross_prefix_same_file();

    let _ = vfs::sync_all();
    sched::reap_exited();
    checkout::gc_drain();
    buddy::drain_deferred_refcount_releases();
    SandboxMemAccount::drain_deferred_vm_refunds();
    let _ = crate::mm::elf_cache::evict_unused();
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
