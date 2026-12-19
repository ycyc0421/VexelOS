//! M8a 网络/CAP_NET/Checkout、M12 Execve/Pipe/Cap-IPC/EventPoll 与 M13b CSPRNG/M12-P2 自检。

use alloc::format;
use alloc::vec::Vec;

use crate::kprintln;
use crate::mm::buddy;
use crate::mm::slub;
use crate::sched;

use super::build_synthetic_elf64;

#[cfg(feature = "qemu-test")]
#[inline(never)]
fn m8a_test_allow_net_and_prompt() {
    use crate::mm::address_space::AddressSpace;
    use crate::user::cap::{self, CapTable};
    use crate::user::syscall::{self, ECAPMODE, EINVAL};
    use crate::user::{MAX_AGENT_PROMPT_LEN, UserProcess};

    let aud0 = cap::audit_stats().cap_mode_denials;
    {
        let proc_unset = UserProcess::new_with_lineage_and_net(
            0,
            AddressSpace::new_user().expect("cap_unset AddressSpace"),
            CapTable::new_with_stdio().expect("cap_unset CapTable"),
            true,
            0,
            None,
            alloc::vec::Vec::new(),
        );
        assert_eq!(
            syscall::test_sandbox_allow_net(&proc_unset, 0, 0),
            ECAPMODE,
            "cap_mode unset process passing (0,0) must return ECAPMODE before EINVAL"
        );
        assert_eq!(cap::audit_stats().cap_mode_denials, aud0 + 1);
        assert_eq!(
            syscall::test_sandbox_allow_net(&proc_unset, 0x0A00_0202, 18080),
            ECAPMODE,
            "cap_mode unset process passing endpoint must return ECAPMODE"
        );
        assert_eq!(cap::audit_stats().cap_mode_denials, aud0 + 2);
    }

    {
        let proc_set = UserProcess::new_with_lineage_and_net(
            0,
            AddressSpace::new_user().expect("cap_set AddressSpace"),
            CapTable::new_with_stdio().expect("cap_set CapTable"),
            true,
            0,
            Some((0x0A00_0202, 18080)),
            alloc::vec::Vec::new(),
        );
        assert_eq!(
            syscall::test_sandbox_allow_net(&proc_set, 0, 0),
            ECAPMODE,
            "cap_mode set process passing (0,0) must return ECAPMODE"
        );
        assert_eq!(cap::audit_stats().cap_mode_denials, aud0 + 3);
        assert_eq!(
            syscall::test_sandbox_allow_net(&proc_set, 0x0101_0101, 80),
            ECAPMODE,
            "cap_mode set process passing different endpoint must return ECAPMODE"
        );
        assert_eq!(cap::audit_stats().cap_mode_denials, aud0 + 4);
        assert_eq!(
            syscall::test_sandbox_allow_net(&proc_set, 0x0A00_0202, 18080),
            ECAPMODE,
            "cap_mode set process passing identical endpoint must unconditionally return ECAPMODE"
        );
        assert_eq!(cap::audit_stats().cap_mode_denials, aud0 + 5);

        // 验证每进程私有 Prompt 隔离（不同进程间完全不可见、显式擦除归零）
        let proc_plain = UserProcess::new(
            0,
            AddressSpace::new_user().expect("plain AddressSpace"),
            CapTable::new_with_stdio().expect("plain CapTable"),
        );
        assert_eq!(syscall::test_sandbox_allow_net(&proc_plain, 0, 80), EINVAL);
        assert_eq!(syscall::test_sandbox_allow_net(&proc_plain, 0x0A00_0202, 0), EINVAL);
        assert_eq!(syscall::test_sandbox_allow_net(&proc_plain, 0x0A00_0202, 70000), EINVAL);
        assert_eq!(syscall::test_sandbox_allow_net(&proc_plain, 0x0A00_0202, 18080), 0);
        assert_eq!(proc_plain.allowed_net_endpoint(), Some((0x0A00_0202, 18080)));

        assert!(!proc_plain.set_prompt("vexel-m8a-prompt-test"));
        let mut pbuf = [0u8; MAX_AGENT_PROMPT_LEN];
        let plen = proc_plain.read_prompt(&mut pbuf);
        assert_eq!(&pbuf[..plen], b"vexel-m8a-prompt-test");
        assert_eq!(
            proc_set.read_prompt(&mut pbuf),
            0,
            "per-process prompt must NOT leak to another UserProcess"
        );
        proc_plain.scrub_prompt();
        assert_eq!(proc_plain.read_prompt(&mut pbuf), 0);
    }
}

#[cfg(feature = "qemu-test")]
#[inline(never)]
fn m8a_test_cross_checkout_and_diff_ptr(wt_id: u64, wt_id_b: u64) {
    use crate::mm::address_space::AddressSpace;
    use crate::user::UserProcess;
    use crate::user::cap::CapTable;
    use crate::user::syscall::{self, ECAPMODE, EFAULT, WT_OP_DIFF, WT_OP_LIST};

    // 跨 Checkout 隔离：绑定到 Checkout A 的 cap_mode 沙箱访问 Checkout B 的 WT_OP_LIST / WT_OP_DIFF 返回 ECAPMODE
    {
        let proc_cross = UserProcess::new_with_lineage_and_net(
            0,
            AddressSpace::new_user().expect("cross AddressSpace"),
            CapTable::new_with_stdio().expect("cross CapTable"),
            true,
            wt_id,
            None,
            alloc::vec::Vec::new(),
        );
        assert_eq!(
            syscall::test_wt_ctl(&proc_cross, wt_id_b, WT_OP_LIST, 0, 0, 0),
            ECAPMODE,
            "cap_mode sandbox bound to Checkout A must get ECAPMODE on Checkout B WT_OP_LIST"
        );
        assert_eq!(
            syscall::test_wt_ctl(&proc_cross, wt_id_b, WT_OP_DIFF, 0, 0, 0),
            ECAPMODE,
            "cap_mode sandbox bound to Checkout A must get ECAPMODE on Checkout B WT_OP_DIFF"
        );
    }

    // 空差异 Checkout B 上传入内核非法指针 arg1 != 0 && arg2 > 0 必须无条件预校验返回 EFAULT
    {
        let proc_diff_ptr = UserProcess::new_with_lineage_and_net(
            0,
            AddressSpace::new_user().expect("diff_ptr AddressSpace"),
            CapTable::new_with_stdio().expect("diff_ptr CapTable"),
            true,
            wt_id_b,
            None,
            alloc::vec::Vec::new(),
        );
        assert_eq!(
            syscall::test_wt_ctl(
                &proc_diff_ptr,
                wt_id_b,
                WT_OP_DIFF,
                0xffff_ffff_8000_0000,
                64,
                0
            ),
            EFAULT,
            "WT_OP_DIFF with invalid non-zero user ptr must return EFAULT even when diff is empty"
        );
        // arg1 == 0 && arg2 > 0 必须立即返回 EFAULT；仅 arg1 == 0 && arg2 == 0 为计数查询
        assert_eq!(
            syscall::test_wt_ctl(&proc_diff_ptr, wt_id_b, WT_OP_DIFF, 0, 64, 0),
            EFAULT,
            "WT_OP_DIFF with null ptr and positive len must return EFAULT"
        );
        assert_eq!(
            syscall::test_wt_ctl(&proc_diff_ptr, wt_id_b, WT_OP_DIFF, 0, 0, 0),
            0,
            "WT_OP_DIFF count-only query (0, 0) on clean checkout must return 0"
        );
    }
}

/// 仅限 `qemu-test`：M8a 裸机 PCI Intel `e1000` + 原生 L2–L4 TCP/IP + Capsicum `CAP_NET` 全栈自检与无网卡安全降级验证。
#[cfg(feature = "qemu-test")]
#[inline(never)]
pub fn run_all_m8a_selftests() {
    use crate::arch::{self, pit};
    use crate::drivers::e1000;
    use crate::agent::checkout;
    use crate::fs::vfs::{self, FileType};
    use crate::net::{self, Ipv4Fmt};
    use crate::user;
    use crate::user::cap;

    kprintln!("\x1b[1;36m--- VexelOS M8a Bare-Metal e1000 TCP/IP & Capsicum CAP_NET Self-Tests ---\x1b[0m");

    // 1. 验证 SANDBOX_OP_ALLOW_NET_ENDPOINT 在 cap_mode 下的先序安全红线（无论是否已设白名单、含传 0 必先返回 ECAPMODE 并计审计）
    {
        // 先创建 ext4 基线目录与示例文件（避免 PageCache 缓存新块影响下方的纯内存零泄漏差值）
        let wt_base = "/mnt/ext4/.m8a_list_base";
        let _ = vfs::mkdir(wt_base, 0o755);
        let _ = vfs::mkdir(&format!("{}/sub", wt_base), 0o755);
        let _ = vfs::mkdir(&format!("{}/.venv", wt_base), 0o755);
        vfs::write_all(&format!("{}/b.txt", wt_base), b"b").expect("write b.txt");
        vfs::write_all(&format!("{}/a.txt", wt_base), b"a").expect("write a.txt");
        vfs::write_all(&format!("{}/.venv/pyvenv.cfg", wt_base), b"ref").expect("write hidden");
        // 验证 vfs::write_all_with_mode 在重建与覆写路径上均严格保留/恢复目标文件 mode
        let mode_probe = format!("{}/mode_probe.sh", wt_base);
        vfs::write_all_with_mode(&mode_probe, b"#!/bin/sh\n", 0o755).expect("create 0o755");
        assert_eq!(vfs::stat(&mode_probe).expect("stat 0o755").mode & 0o7777, 0o755);
        vfs::write_all_with_mode(&mode_probe, b"secret\n", 0o600).expect("update mode 0o600");
        assert_eq!(vfs::stat(&mode_probe).expect("stat 0o600").mode & 0o7777, 0o600);
        vfs::unlink(&mode_probe).expect("unlink mode_probe");
        vfs::write_all_with_mode(&mode_probe, b"#!/bin/sh\n", 0o755).expect("recreate 0o755");
        assert_eq!(vfs::stat(&mode_probe).expect("stat recreated 0o755").mode & 0o7777, 0o755);
        vfs::unlink(&mode_probe).expect("cleanup mode_probe");
        let _ = vfs::sync_all();

        checkout::gc_drain();
        sched::reap_exited();
        buddy::drain_deferred_refcount_releases();
        let b_before = buddy::stats();
        let s_before = slub::snapshot();

        m8a_test_allow_net_and_prompt();

        // 验证 WT_OP_LIST 底层 list_in_checkout 支持 "" 与 "."、过滤 Hidden/Whiteout 且有序稳定，
        // 以及 cap_mode 跨 Checkout 隔离（对 Checkout B 调用 WT_OP_LIST/WT_OP_DIFF 必须返回 ECAPMODE）与 WT_OP_DIFF 空差异指针预校验（EFAULT）
        let wt_id = checkout::create_checkout("m8a_list", wt_base, None).expect("create m8a_list");
        let wt_id_b =
            checkout::create_checkout("m8a_list_b", wt_base, None).expect("create m8a_list_b");
        checkout::unlink_in_checkout(wt_id, "b.txt", false).expect("whiteout b.txt");

        let root_empty = checkout::list_in_checkout(wt_id, "", true).expect("list root ''");
        let root_dot = checkout::list_in_checkout(wt_id, ".", true).expect("list root '.'");
        assert_eq!(root_empty.len(), root_dot.len());
        assert_eq!(root_empty.len(), 2);
        assert_eq!(root_empty[0].name, "a.txt");
        assert_eq!(root_empty[0].file_type, FileType::File);
        assert_eq!(root_empty[1].name, "sub");
        assert_eq!(root_empty[1].file_type, FileType::Dir);
        drop(root_empty);
        drop(root_dot);

        // 验证前置有界 readdir_bounded_by_id 与 compute_diff_summary_by_id 的精确截断语义 + DNS Wire Label 校验
        let (bounded_1, trunc_1) =
            checkout::readdir_bounded_by_id(wt_id, "", true, 1).expect("bounded readdir 1");
        assert_eq!(bounded_1.len(), 1);
        assert!(trunc_1, "2-entry dir bounded to 1 must report truncated=true");
        drop(bounded_1);
        let (bounded_2, trunc_2) =
            checkout::readdir_bounded_by_id(wt_id, "", true, 2).expect("bounded readdir 2");
        assert_eq!(bounded_2.len(), 2);
        assert!(!trunc_2, "2-entry dir bounded to 2 must report truncated=false");
        drop(bounded_2);

        let (diff_0, diff_trunc_0) =
            checkout::compute_diff_summary_by_id(wt_id, 0).expect("bounded diff 0");
        assert!(diff_0.is_empty());
        assert!(diff_trunc_0, "1-change checkout bounded to 0 must report truncated=true");
        drop(diff_0);

        net::dns::test_wire_label_matching();

        m8a_test_cross_checkout_and_diff_ptr(wt_id, wt_id_b);

        // 验证 MAX_FROZEN_LAYERS=64 硬上限（snap 与非空 upper fork 均返回 LimitExceeded）及满层迭代 diff/readdir
        {
            for _ in 0..checkout::MAX_FROZEN_LAYERS {
                checkout::snap_checkout(wt_id_b).expect("snap within MAX_FROZEN_LAYERS");
            }
            assert_eq!(
                checkout::snap_checkout(wt_id_b),
                Err(checkout::CheckoutError::LimitExceeded),
                "snap beyond MAX_FROZEN_LAYERS must return LimitExceeded"
            );
            checkout::unlink_in_checkout(wt_id_b, "a.txt", false).expect("dirty upper at layer cap");
            assert_eq!(
                checkout::fork_checkout(wt_id_b, "m8a_over_cap", None),
                Err(checkout::CheckoutError::LimitExceeded),
                "fork with dirty upper at MAX_FROZEN_LAYERS must return LimitExceeded"
            );
            let (deep_diff, deep_trunc) =
                checkout::compute_diff_summary_by_id(wt_id_b, 8).expect("iterative diff at 64 layers");
            assert!(!deep_trunc);
            assert_eq!(deep_diff.len(), 1);
            assert_eq!(deep_diff[0].0, 'D');
            assert_eq!(deep_diff[0].1, "a.txt");
            drop(deep_diff);
        }

        // 静默对端 + 关中断 (IF=0) tcp::close 有界非挂死与槽位确定性归零验证
        {
            let h1 = net::tcp::test_alloc_silent_established_slot(0x0A00_02FE, 54321)
                .expect("alloc synthetic silent TCP slot 1");
            assert_eq!(net::tcp::active_count(), 1);
            let t0 = pit::ticks();
            net::tcp::close(h1);
            let elapsed_ticks = pit::ticks().saturating_sub(t0);
            assert!(
                elapsed_ticks <= 40,
                "silent-peer tcp::close must return in bounded time, took {} ticks",
                elapsed_ticks
            );
            assert_eq!(
                net::tcp::active_count(),
                0,
                "silent-peer tcp::close must reclaim TCP slot"
            );

            let h2 = net::tcp::test_alloc_silent_established_slot(0x0A00_02FD, 54322)
                .expect("alloc synthetic silent TCP slot 2");
            assert_eq!(net::tcp::active_count(), 1);
            let irq_was_on = arch::save_and_disable_irq();
            net::tcp::close(h2);
            arch::restore_irq(irq_was_on);
            assert_eq!(
                net::tcp::active_count(),
                0,
                "IF=0 tcp::close must complete without deadlock and reclaim TCP slot"
            );
        }

        checkout::discard_checkout(wt_id, None, true).expect("discard m8a_list");
        checkout::discard_checkout(wt_id_b, None, true).expect("discard m8a_list_b");
        checkout::gc_drain();
        sched::reap_exited();
        buddy::drain_deferred_refcount_releases();

        let b_after = buddy::stats();
        let s_after = slub::snapshot();
        let buddy_leaked = ((b_before.free_frames as isize) - (b_after.free_frames as isize))
            - ((b_after.slab_frames as isize) - (b_before.slab_frames as isize));
        let slub_leaked = (s_after.total_active_objects as isize)
            - (s_before.total_active_objects as isize);
        assert_eq!(buddy_leaked, 0, "M8a ABI selftest leaked Buddy frames ({})", buddy_leaked);
        assert_eq!(slub_leaked, 0, "M8a ABI selftest leaked SLUB objects ({})", slub_leaked);

        // 清理 ext4 临时目录，保证零残余
        let _ = vfs::unlink(&format!("{}/.venv/pyvenv.cfg", wt_base));
        let _ = vfs::unlink(&format!("{}/.venv", wt_base));
        let _ = vfs::unlink(&format!("{}/a.txt", wt_base));
        let _ = vfs::unlink(&format!("{}/b.txt", wt_base));
        let _ = vfs::unlink(&format!("{}/sub", wt_base));
        let _ = vfs::unlink(wt_base);
        checkout::clear_host_change_log_prefix(wt_base);
        let _ = vfs::sync_all();

        kprintln!(
            "\x1b[32m[PASS]\x1b[0m M8a Syscall ABI & CAP_NET Policy: allow_net cap_mode-first + prompt + WT_OP_LIST('' & '.') + zero-leak ok"
        );
    }

    // 2. 若挂载了 Intel e1000 网卡，执行真实 DHCP + ICMP ping + Ring 3 /bin/net_demo.elf HTTP/1.1 + CAP_NET + 零泄漏验证
    if !e1000::is_present() {
        kprintln!(
            "\x1b[32m[PASS]\x1b[0m M8a Safe Fallback (no e1000 NIC): nic_present=0, active_tcp=0, zero-impact verified"
        );
        return;
    }

    assert!(e1000::link_up(), "Intel e1000 link must be UP");
    let cfg = net::config();
    assert!(cfg.configured && cfg.ipv4_be != 0 && cfg.gateway_be != 0, "DHCP IPv4 lease must be configured");

    let rtt_ms = net::ping(cfg.gateway_be, 2000).expect("ICMP ping to gateway must succeed");

    // 预热并在启动 /bin/net_demo.elf 前抓取内存与审计基线
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    let b_before = buddy::stats();
    let s_before = slub::snapshot();
    let net_denies_before = cap::audit_stats().net_denials;

    let (pid, exit_code) =
        user::run_elf_and_wait("/bin/net_demo.elf").expect("run /bin/net_demo.elf");
    assert_eq!(
        exit_code, 0,
        "/bin/net_demo.elf (pid={}) exited with non-zero status {}",
        pid, exit_code
    );

    let net_denies_delta = cap::audit_stats()
        .net_denials
        .saturating_sub(net_denies_before);
    assert!(
        net_denies_delta >= 2,
        "Expected >= 2 NET_DENY audit events (DNS + unauthorized connect), got {}",
        net_denies_delta
    );
    assert_eq!(
        net::tcp::active_count(),
        0,
        "All TCP slots must be reclaimed after net_demo exit"
    );

    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    let b_after = buddy::stats();
    let s_after = slub::snapshot();
    let buddy_leaked = ((b_before.free_frames as isize) - (b_after.free_frames as isize))
        - ((b_after.slab_frames as isize) - (b_before.slab_frames as isize));
    let slub_leaked =
        (s_after.total_active_objects as isize) - (s_before.total_active_objects as isize);
    let slub_large_leaked =
        (s_after.large_active_pages as isize) - (s_before.large_active_pages as isize);
    assert_eq!(
        buddy_leaked, 0,
        "M8a net_demo leaked Buddy frames ({})",
        buddy_leaked
    );
    assert_eq!(
        slub_leaked, 0,
        "M8a net_demo leaked SLUB objects ({})",
        slub_leaked
    );
    assert_eq!(
        slub_large_leaked, 0,
        "M8a net_demo leaked SLUB large pages ({})",
        slub_large_leaked
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m M8a Intel e1000 + TCP/IP + CAP_NET (/bin/net_demo.elf): ip={} gw={} ping_gw={}ms http=200 net_deny=+{} active_tcp=0 buddy_leaked=0 slub_leaked=0",
        Ipv4Fmt(cfg.ipv4_be),
        Ipv4Fmt(cfg.gateway_be),
        rtt_ms,
        net_denies_delta,
    );

    // 3. M8c 端到端闭环：独立伴生 Ring 3 编程 Agent `/bin/mini_pi.elf` + Checkout 隔离 + Capsicum CAP_NET + 协调者审批落盘
    {
        use crate::drivers::block;
        use crate::fs::page_cache;

        const PI_APP_PATH: &str = "/mnt/ext4/.pi_workspace/src/app.rs";
        const ADD_SIG: &str = "pub fn add(a: i32, b: i32) -> i32";
        const PI_PROMPT: &str = "Add pub fn add(a: i32, b: i32) -> i32 to src/app.rs after checking workspace boundaries.";

        // 3a. 确认基线 /mnt/ext4/.pi_workspace/src/app.rs 存在且尚未包含目标函数
        {
            let base_raw = vfs::read_to_vec(PI_APP_PATH)
                .expect("M8c base /mnt/ext4/.pi_workspace/src/app.rs must exist");
            let base_text = core::str::from_utf8(&base_raw)
                .expect("M8c base src/app.rs must be valid UTF-8");
            assert!(
                !base_text.contains(ADD_SIG),
                "M8c base src/app.rs must NOT contain '{}' before mini_pi run",
                ADD_SIG
            );
        }

        // 3b. 清理残留任务与延迟释放，抓取 Buddy / SLUB / 审计基线
        checkout::gc_drain();
        sched::reap_exited();
        buddy::drain_deferred_refcount_releases();
        let pi_b_before = buddy::stats();
        let pi_s_before = slub::snapshot();
        let pi_pc_before = page_cache::stats();
        let pi_rd_before = block::ramdisk_overlay_frames();
        let pi_aud_before = cap::audit_stats();

        // 3c. 启动独立 Ring 3 Agent `/bin/mini_pi.elf` 并通过 SANDBOX_OP_GET_PROMPT 注入任务 Prompt
        let (pi_pid, pi_exit) = user::run_elf_with_prompt_and_wait("/bin/mini_pi.elf", PI_PROMPT)
            .expect("run /bin/mini_pi.elf");
        assert_eq!(
            pi_exit, 0,
            "/bin/mini_pi.elf (pid={}) exited with non-zero status {}",
            pi_pid, pi_exit
        );

        let pi_aud_after = cap::audit_stats();
        let secret_denies_delta = pi_aud_after
            .secret_denials
            .saturating_sub(pi_aud_before.secret_denials);
        let net_denies_delta = pi_aud_after
            .net_denials
            .saturating_sub(pi_aud_before.net_denials);
        assert!(
            secret_denies_delta >= 1,
            "M8c mini_pi must trigger >= 1 SECRET_DENY audit event (.env blocked), got {}",
            secret_denies_delta
        );
        assert!(
            net_denies_delta >= 1,
            "M8c mini_pi must trigger >= 1 NET_DENY audit event (1.1.1.1:80 blocked), got {}",
            net_denies_delta
        );
        assert_eq!(
            net::tcp::active_count(),
            0,
            "M8c active TCP count must be 0 after /bin/mini_pi.elf exits"
        );

        // 3d. 校验严格 Checkout 隔离：协调者尚未审批 apply 前，主树 src/app.rs 绝不能被污染
        {
            let pre_apply_raw = vfs::read_to_vec(PI_APP_PATH)
                .expect("M8c read base src/app.rs before wt_apply");
            let pre_apply_text = core::str::from_utf8(&pre_apply_raw)
                .expect("M8c pre-apply src/app.rs must be valid UTF-8");
            assert!(
                !pre_apply_text.contains(ADD_SIG),
                "M8c Checkout isolation violated: base src/app.rs already modified before coordinator apply!"
            );
        }

        // 3e. 协调者审批闭环：按 (name, owner_pid) 绑定验证 -> apply_checkout -> sync_all -> discard_checkout -> IDLE_GC drain -> 回读校验
        let wt_id = checkout::find_id_by_name_and_owner("pi-agent", pi_pid)
            .expect("M8c Checkout 'pi-agent' owned by mini_pi pid must remain staged for coordinator approval");
        let applied = checkout::apply_checkout(wt_id)
            .expect("M8c coordinator apply_checkout('pi-agent') must succeed");
        assert!(
            applied >= 1,
            "M8c coordinator apply_checkout must commit at least src/app.rs (got {})",
            applied
        );
        vfs::sync_all().expect("M8c vfs::sync_all after apply_checkout");
        checkout::discard_checkout(wt_id, None, false)
            .expect("M8c discard_checkout('pi-agent') must succeed");
        checkout::gc_drain();

        {
            let post_apply_raw = vfs::read_to_vec(PI_APP_PATH)
                .expect("M8c read base src/app.rs after wt_apply");
            let post_apply_text = core::str::from_utf8(&post_apply_raw)
                .expect("M8c post-apply src/app.rs must be valid UTF-8");
            assert!(
                post_apply_text.contains(ADD_SIG),
                "M8c post-apply src/app.rs must contain '{}'",
                ADD_SIG
            );
        }
        checkout::clear_host_change_log_prefix("/mnt/ext4/.pi_workspace");

        // 3f. 严格零泄漏与零残余校验
        checkout::gc_drain();
        sched::reap_exited();
        buddy::drain_deferred_refcount_releases();
        let pi_b_after = buddy::stats();
        let pi_s_after = slub::snapshot();
        let pi_pc_after = page_cache::stats();
        let pi_rd_after = block::ramdisk_overlay_frames();

        let pi_buddy_leaked = ((pi_b_before.free_frames as isize) - (pi_b_after.free_frames as isize))
            - ((pi_pc_after.cached_pages as isize) - (pi_pc_before.cached_pages as isize))
            - ((pi_b_after.slab_frames as isize) - (pi_b_before.slab_frames as isize))
            - ((pi_rd_after as isize) - (pi_rd_before as isize));
        let pi_slub_leaked = (pi_s_after.total_active_objects as isize)
            - (pi_s_before.total_active_objects as isize);
        let pi_slub_large_leaked = (pi_s_after.large_active_pages as isize)
            - (pi_s_before.large_active_pages as isize);

        assert_eq!(
            pi_buddy_leaked, 0,
            "M8c mini_pi closure leaked Buddy frames ({})",
            pi_buddy_leaked
        );
        assert_eq!(
            pi_slub_leaked, 0,
            "M8c mini_pi closure leaked SLUB objects ({})",
            pi_slub_leaked
        );
        assert_eq!(
            pi_slub_large_leaked, 0,
            "M8c mini_pi closure leaked SLUB large pages ({})",
            pi_slub_large_leaked
        );
        assert_eq!(
            net::tcp::active_count(),
            0,
            "M8c active TCP count must be 0 after closure"
        );
        assert_eq!(
            checkout::telemetry().active_checkouts,
            0,
            "M8c active checkouts must be 0 after coordinator discard & GC drain"
        );

        kprintln!(
            "\x1b[32m[PASS]\x1b[0m M8c End-to-End Mini-Pi Coding Agent (/bin/mini_pi.elf): applied={} secret_deny=+{} net_deny=+{} wt_apply=ok active_tcp=0 buddy_leaked=0 slub_leaked=0",
            applied,
            secret_denies_delta,
            net_denies_delta,
        );
        super::shell_repl::test_stage2b_p02_online_chat_containment();
    }
}

/// M12 真正多进程生态闭环自检（`SYS_EXECVE`/`SYS_FEXECVE` + `SYS_PIPE`/`SYS_DUP2` + 能力传递 IPC + `EventPoll` + 零泄漏校验）。
#[cfg(feature = "qemu-test")]
#[inline(never)]
pub fn test_m12_exec_ipc_epoll() {
    use crate::user;
    use crate::user::cap;

    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();

    let b_before = buddy::stats();
    let s_before = slub::snapshot();
    let cap_before = cap::active_node_count();
    let exit_before = user::debug_exit_table_counts();
    let aud_before = cap::audit_stats();

    let (pid, exit_code) = user::run_elf_and_wait("/bin/swarm_demo.elf")
        .expect("M12 failed to spawn /bin/swarm_demo.elf");
    assert_eq!(
        exit_code, 0,
        "M12 /bin/swarm_demo.elf (pid={}) exited with non-zero status {}",
        pid, exit_code
    );

    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();

    let b_after = buddy::stats();
    let s_after = slub::snapshot();
    let cap_after = cap::active_node_count();
    let exit_after = user::debug_exit_table_counts();
    let aud_after = cap::audit_stats();

    assert!(
        aud_after.cap_mode_denials > aud_before.cap_mode_denials,
        "M12 swarm_demo must trigger CAPMODE_EXECVE denial audit"
    );
    assert!(
        aud_after.derives > aud_before.derives,
        "M12 swarm_demo must trigger CapDerive audit via SYS_IPC_SEND"
    );
    assert!(
        aud_after.revokes > aud_before.revokes && aud_after.revoked_denials > aud_before.revoked_denials,
        "M12 swarm_demo must trigger live CAP_REVOKE cascade & EREVOKED denial audit"
    );

    let buddy_leaked = ((b_before.free_frames as isize) - (b_after.free_frames as isize))
        - ((b_after.slab_frames as isize) - (b_before.slab_frames as isize));
    let slub_leaked =
        (s_after.total_active_objects as isize) - (s_before.total_active_objects as isize);
    let slub_large_leaked =
        (s_after.large_active_pages as isize) - (s_before.large_active_pages as isize);

    assert_eq!(
        buddy_leaked, 0,
        "M12 exec/ipc/epoll leaked Buddy frames ({})",
        buddy_leaked
    );
    assert_eq!(
        slub_leaked, 0,
        "M12 exec/ipc/epoll leaked SLUB objects ({})",
        slub_leaked
    );
    assert_eq!(
        slub_large_leaked, 0,
        "M12 exec/ipc/epoll leaked SLUB large pages ({})",
        slub_large_leaked
    );
    assert_eq!(
        cap_after, cap_before,
        "M12 exec/ipc/epoll leaked CapTree nodes (before={}, after={})",
        cap_before, cap_after
    );
    assert_eq!(
        exit_after, exit_before,
        "M12 exec/ipc/epoll leaked EXIT_TABLE slots (before={:?}, after={:?})",
        exit_before, exit_after
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m M12 Execve + Pipe + Cap-IPC + EventPoll (/bin/swarm_demo.elf): workers=2 execve=ok fexecve=ok ipc_cap=ok epoll=ok zero_leak=ok"
    );
}

/// M13b 内核密码学熵池 (`RDRAND` + ChaCha20 CSPRNG)、`SYS_GETRANDOM (223)` 与 M12 P2 4 项防御性加固自检。
#[cfg(feature = "qemu-test")]
#[inline(never)]
pub fn test_m13b_getrandom_and_m12_p2() {
    use crate::arch::random;
    use crate::user;
    use crate::user::cap::{self, CapRights, FdTarget};
    use crate::user::epoll::{
        EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD, EPOLLIN, EventPoll, MAX_EPOLL_TARGETS,
    };
    use crate::user::ipc::PipeEnd;
    use crate::user::syscall::{ENOENT, ENOSPC};

    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();

    let b_before = buddy::stats();
    let s_before = slub::snapshot();
    let cap_before = cap::active_node_count();
    let exit_before = user::debug_exit_table_counts();

    // 1. 内核 CSPRNG 质量校验：两次 32B 输出均非零、互异、具备健康字节多样性，且 bytes_generated 精确递增
    let distinct_byte_count = |buf: &[u8]| -> usize {
        let mut seen = [false; 256];
        let mut cnt = 0usize;
        for &b in buf {
            if !seen[b as usize] {
                seen[b as usize] = true;
                cnt += 1;
            }
        }
        cnt
    };

    let gen_before = random::bytes_generated();
    random::fill_bytes(&mut []);
    assert_eq!(random::bytes_generated(), gen_before);

    let mut r1 = [0u8; 32];
    let mut r2 = [0u8; 32];
    let mut r256 = [0u8; 256];
    random::fill_bytes(&mut r1);
    random::mix_entropy(0xDEAD_BEEF_CAFE_BABEu64);
    random::fill_bytes(&mut r2);
    random::fill_bytes(&mut r256);

    assert_ne!(r1, [0u8; 32], "M13b random::fill_bytes #1 must be non-zero");
    assert_ne!(r2, [0u8; 32], "M13b random::fill_bytes #2 must be non-zero");
    assert_ne!(r1, r2, "M13b consecutive 32B CSPRNG outputs must be distinct");
    let d1 = distinct_byte_count(&r1);
    let d2 = distinct_byte_count(&r2);
    let d256 = distinct_byte_count(&r256);
    assert!(
        d1 >= 16 && d2 >= 16 && d256 >= 100,
        "M13b CSPRNG byte diversity too low: d1={}, d2={}, d256={}",
        d1,
        d2,
        d256
    );
    assert!(
        random::bytes_generated() >= gen_before + 32 + 32 + 256,
        "M13b bytes_generated did not advance accurately"
    );

    // 2. Ring 3 端到端探针：
    //    - M12 P2-1: SYS_EXECVE("/README.txt") 无 0o111 执行位必须返回 EACCES (-13)
    //    - SYS_CAP_ENTER() 进入不可逆 cap_mode 后：
    //      - SYS_GETRANDOM(buf, 32, 1) -> EINVAL (-22)
    //      - SYS_GETRANDOM(0x10, 32, 0) -> EFAULT (-14)
    //      - SYS_GETRANDOM(0xFFFF800000000000, 32, 0) -> EFAULT (-14)
    //      - SYS_GETRANDOM(buf, 0, 0) -> 0
    //      - SYS_GETRANDOM(buf1, 32, 0) == 32 & SYS_GETRANDOM(buf2, 32, 0) == 32 (均非零且互异)
    //      - SYS_GETRANDOM(mmap_8k, 8192, 0) == 4096 (单次上限 4 KiB)
    let mut probe = Vec::new();
    let emit_fail_if_ne = |buf: &mut Vec<u8>, err_code: u8| {
        buf.extend_from_slice(&[0x74, 0x0C]);               // je +12
        buf.extend_from_slice(&[0xBF, err_code, 0, 0, 0]);  // mov edi, err_code
        buf.extend_from_slice(&[0xB8, 60, 0, 0, 0]);        // mov eax, 60 (SYS_EXIT)
        buf.extend_from_slice(&[0x0F, 0x05]);               // syscall
    };
    let emit_fail_if_eq = |buf: &mut Vec<u8>, err_code: u8| {
        buf.extend_from_slice(&[0x75, 0x0C]);               // jne +12
        buf.extend_from_slice(&[0xBF, err_code, 0, 0, 0]);  // mov edi, err_code
        buf.extend_from_slice(&[0xB8, 60, 0, 0, 0]);        // mov eax, 60 (SYS_EXIT)
        buf.extend_from_slice(&[0x0F, 0x05]);               // syscall
    };

    // sub rsp, 128
    probe.extend_from_slice(&[0x48, 0x81, 0xEC, 0x80, 0x00, 0x00, 0x00]);

    // Step 1 (M12 P2-1): SYS_EXECVE("/README.txt", &NULL, &NULL) == EACCES (-13 = 0xF3)
    probe.extend_from_slice(&[0x48, 0xB8]);
    probe.extend_from_slice(b"/README.");
    probe.extend_from_slice(&[0x48, 0x89, 0x44, 0x24, 0x40]); // mov [rsp+0x40], rax
    probe.extend_from_slice(&[0xC7, 0x44, 0x24, 0x48]);
    probe.extend_from_slice(b"txt\0");                        // mov dword [rsp+0x48], "txt\0"
    probe.extend_from_slice(&[0x48, 0xC7, 0x44, 0x24, 0x50, 0, 0, 0, 0]); // mov qword [rsp+0x50], 0
    probe.extend_from_slice(&[0x48, 0x8D, 0x7C, 0x24, 0x40]); // lea rdi, [rsp+0x40]
    probe.extend_from_slice(&[0x48, 0x8D, 0x74, 0x24, 0x50]); // lea rsi, [rsp+0x50]
    probe.extend_from_slice(&[0x48, 0x8D, 0x54, 0x24, 0x50]); // lea rdx, [rsp+0x50]
    probe.extend_from_slice(&[0xB8, 59, 0, 0, 0, 0x0F, 0x05]); // SYS_EXECVE
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0xF3]);       // cmp rax, -13 (EACCES)
    emit_fail_if_ne(&mut probe, 1);

    // Step 13 (M13 P2-6): SYS_OPEN("/bin/README.txt", O_RDONLY | O_EXEC, 0) == EACCES (-13 = 0xF3)
    probe.extend_from_slice(&[0x48, 0xB8]);
    probe.extend_from_slice(b"/bin/REA");
    probe.extend_from_slice(&[0x48, 0x89, 0x44, 0x24, 0x40]); // mov [rsp+0x40], rax
    probe.extend_from_slice(&[0x48, 0xB8]);
    probe.extend_from_slice(b"DME.txt\0");
    probe.extend_from_slice(&[0x48, 0x89, 0x44, 0x24, 0x48]); // mov [rsp+0x48], rax
    probe.extend_from_slice(&[0x48, 0x8D, 0x7C, 0x24, 0x40]); // lea rdi, [rsp+0x40]
    probe.extend_from_slice(&[0xBE, 0x00, 0x00, 0x01, 0x00]); // mov esi, O_RDONLY | O_EXEC (0x10000)
    probe.extend_from_slice(&[0x31, 0xD2]);                   // xor edx, edx
    probe.extend_from_slice(&[0xB8, 2, 0, 0, 0, 0x0F, 0x05]); // SYS_OPEN
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0xF3]);       // cmp rax, -13 (EACCES)
    emit_fail_if_ne(&mut probe, 13);

    // Step 2: SYS_CAP_ENTER (203) == 0
    probe.extend_from_slice(&[0xB8, 203, 0, 0, 0, 0x0F, 0x05]);
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0x00]);
    emit_fail_if_ne(&mut probe, 2);

    // Step 3: SYS_GETRANDOM(rsp, 32, 1) == EINVAL (-22 = 0xEA)
    probe.extend_from_slice(&[0x48, 0x89, 0xE7]);             // mov rdi, rsp
    probe.extend_from_slice(&[0xBE, 32, 0, 0, 0]);            // mov esi, 32
    probe.extend_from_slice(&[0xBA, 1, 0, 0, 0]);             // mov edx, 1
    probe.extend_from_slice(&[0xB8, 223, 0, 0, 0, 0x0F, 0x05]);
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0xEA]);       // cmp rax, -22
    emit_fail_if_ne(&mut probe, 3);

    // Step 4: SYS_GETRANDOM(0x10, 32, 0) == EFAULT (-14 = 0xF2)
    probe.extend_from_slice(&[0xBF, 0x10, 0, 0, 0]);          // mov edi, 0x10
    probe.extend_from_slice(&[0xBE, 32, 0, 0, 0]);            // mov esi, 32
    probe.extend_from_slice(&[0x31, 0xD2]);                   // xor edx, edx
    probe.extend_from_slice(&[0xB8, 223, 0, 0, 0, 0x0F, 0x05]);
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0xF2]);       // cmp rax, -14
    emit_fail_if_ne(&mut probe, 4);

    // Step 5: SYS_GETRANDOM(0xFFFF800000000000, 32, 0) == EFAULT (-14 = 0xF2)
    probe.extend_from_slice(&[0x48, 0xBF, 0, 0, 0, 0, 0, 0x80, 0xFF, 0xFF]);
    probe.extend_from_slice(&[0xBE, 32, 0, 0, 0]);
    probe.extend_from_slice(&[0x31, 0xD2]);
    probe.extend_from_slice(&[0xB8, 223, 0, 0, 0, 0x0F, 0x05]);
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0xF2]);
    emit_fail_if_ne(&mut probe, 5);

    // Step 6: SYS_GETRANDOM(rsp, 0, 0) == 0
    probe.extend_from_slice(&[0x48, 0x89, 0xE7]);
    probe.extend_from_slice(&[0x31, 0xF6]);                   // xor esi, esi
    probe.extend_from_slice(&[0x31, 0xD2]);                   // xor edx, edx
    probe.extend_from_slice(&[0xB8, 223, 0, 0, 0, 0x0F, 0x05]);
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0x00]);
    emit_fail_if_ne(&mut probe, 6);

    // Zero [rsp..rsp+64]
    probe.extend_from_slice(&[0x48, 0x31, 0xC0]);             // xor rax, rax
    for off in (0u8..64u8).step_by(8) {
        probe.extend_from_slice(&[0x48, 0x89, 0x44, 0x24, off]);
    }

    // Step 7: SYS_GETRANDOM(rsp, 32, 0) == 32 (inside cap_mode)
    probe.extend_from_slice(&[0x48, 0x89, 0xE7]);
    probe.extend_from_slice(&[0xBE, 32, 0, 0, 0]);
    probe.extend_from_slice(&[0x31, 0xD2]);
    probe.extend_from_slice(&[0xB8, 223, 0, 0, 0, 0x0F, 0x05]);
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 32]);
    emit_fail_if_ne(&mut probe, 7);

    // Step 8: SYS_GETRANDOM(rsp + 32, 32, 0) == 32 (inside cap_mode)
    probe.extend_from_slice(&[0x48, 0x8D, 0x7C, 0x24, 0x20]); // lea rdi, [rsp+0x20]
    probe.extend_from_slice(&[0xBE, 32, 0, 0, 0]);
    probe.extend_from_slice(&[0x31, 0xD2]);
    probe.extend_from_slice(&[0xB8, 223, 0, 0, 0, 0x0F, 0x05]);
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 32]);
    emit_fail_if_ne(&mut probe, 8);

    // Step 9: buf1 != 0
    probe.extend_from_slice(&[0x48, 0x8B, 0x44, 0x24, 0x00]); // mov rax, [rsp+0]
    probe.extend_from_slice(&[0x48, 0x0B, 0x44, 0x24, 0x08]); // or rax, [rsp+8]
    probe.extend_from_slice(&[0x48, 0x0B, 0x44, 0x24, 0x10]); // or rax, [rsp+16]
    probe.extend_from_slice(&[0x48, 0x0B, 0x44, 0x24, 0x18]); // or rax, [rsp+24]
    probe.extend_from_slice(&[0x48, 0x85, 0xC0]);             // test rax, rax
    emit_fail_if_eq(&mut probe, 9);

    // Step 10: buf2 != 0
    probe.extend_from_slice(&[0x48, 0x8B, 0x44, 0x24, 0x20]); // mov rax, [rsp+32]
    probe.extend_from_slice(&[0x48, 0x0B, 0x44, 0x24, 0x28]); // or rax, [rsp+40]
    probe.extend_from_slice(&[0x48, 0x0B, 0x44, 0x24, 0x30]); // or rax, [rsp+48]
    probe.extend_from_slice(&[0x48, 0x0B, 0x44, 0x24, 0x38]); // or rax, [rsp+56]
    probe.extend_from_slice(&[0x48, 0x85, 0xC0]);             // test rax, rax
    emit_fail_if_eq(&mut probe, 10);

    // Step 11: buf1 != buf2
    probe.extend_from_slice(&[0x48, 0x31, 0xD2]);             // xor rdx, rdx
    for off in (0u8..32u8).step_by(8) {
        probe.extend_from_slice(&[0x48, 0x8B, 0x44, 0x24, off]);
        probe.extend_from_slice(&[0x48, 0x33, 0x44, 0x24, off + 32]);
        probe.extend_from_slice(&[0x48, 0x09, 0xC2]);         // or rdx, rax
    }
    probe.extend_from_slice(&[0x48, 0x85, 0xD2]);             // test rdx, rdx
    emit_fail_if_eq(&mut probe, 11);

    // Step 12: SYS_MMAP_ANON(0, 8192, RW) -> SYS_GETRANDOM(ptr, 8192, 0) == 4096 (chunk cap)
    probe.extend_from_slice(&[0x31, 0xFF]);                   // xor edi, edi
    probe.extend_from_slice(&[0xBE, 0x00, 0x20, 0x00, 0x00]); // mov esi, 8192
    probe.extend_from_slice(&[0xBA, 3, 0, 0, 0]);             // mov edx, PROT_READ|PROT_WRITE
    probe.extend_from_slice(&[0xB8, 9, 0, 0, 0, 0x0F, 0x05]); // SYS_MMAP_ANON
    probe.extend_from_slice(&[0x48, 0x89, 0xC7]);             // mov rdi, rax
    probe.extend_from_slice(&[0xBE, 0x00, 0x20, 0x00, 0x00]); // mov esi, 8192
    probe.extend_from_slice(&[0x31, 0xD2]);                   // xor edx, edx
    probe.extend_from_slice(&[0xB8, 223, 0, 0, 0, 0x0F, 0x05]);
    probe.extend_from_slice(&[0x48, 0x3D, 0x00, 0x10, 0x00, 0x00]); // cmp rax, 4096
    emit_fail_if_ne(&mut probe, 12);

    // Step 14 (M13 P1-4): SYS_EPOLL_CREATE(0) -> epfd (r12 = 3)
    probe.extend_from_slice(&[0x31, 0xFF]);                         // xor edi, edi
    probe.extend_from_slice(&[0xB8, 233, 0, 0, 0, 0x0F, 0x05]);     // SYS_EPOLL_CREATE
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0x03]);             // cmp rax, 3
    emit_fail_if_ne(&mut probe, 14);
    probe.extend_from_slice(&[0x49, 0x89, 0xC4]);                   // mov r12, rax

    // Step 15: SYS_PIPE([rsp+0x00]) == 0 -> r13 = p1_r (fd 4), p1_w = fd 5 (kept open)
    probe.extend_from_slice(&[0x48, 0x89, 0xE7]);                   // mov rdi, rsp
    probe.extend_from_slice(&[0xB8, 22, 0, 0, 0, 0x0F, 0x05]);      // SYS_PIPE
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0x00]);             // cmp rax, 0
    emit_fail_if_ne(&mut probe, 15);
    probe.extend_from_slice(&[0x4C, 0x8B, 0x2C, 0x24]);             // mov r13, [rsp+0x00]

    // Step 16: SYS_EPOLL_CTL(epfd, EPOLL_CTL_ADD, p1_r, EPOLLIN, 0x1111) == 0
    probe.extend_from_slice(&[0x4C, 0x89, 0xE7]);                   // mov rdi, r12
    probe.extend_from_slice(&[0xBE, 1, 0, 0, 0]);                   // mov esi, EPOLL_CTL_ADD
    probe.extend_from_slice(&[0x4C, 0x89, 0xEA]);                   // mov rdx, r13
    probe.extend_from_slice(&[0x41, 0xBA, 1, 0, 0, 0]);             // mov r10d, EPOLLIN
    probe.extend_from_slice(&[0x41, 0xB8, 0x11, 0x11, 0, 0]);       // mov r8d, 0x1111
    probe.extend_from_slice(&[0xB8, 234, 0, 0, 0, 0x0F, 0x05]);     // SYS_EPOLL_CTL
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0x00]);             // cmp rax, 0
    emit_fail_if_ne(&mut probe, 16);

    // Step 17: SYS_CLOSE(p1_r) == 0 WITHOUT EPOLL_CTL_DEL
    probe.extend_from_slice(&[0x4C, 0x89, 0xEF]);                   // mov rdi, r13
    probe.extend_from_slice(&[0xB8, 3, 0, 0, 0, 0x0F, 0x05]);       // SYS_CLOSE
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0x00]);             // cmp rax, 0
    emit_fail_if_ne(&mut probe, 17);

    // Step 18: SYS_EPOLL_WAIT(epfd, [rsp+0x20], 2, 0) == 0 (NO phantom EPOLLHUP!)
    probe.extend_from_slice(&[0x4C, 0x89, 0xE7]);                   // mov rdi, r12
    probe.extend_from_slice(&[0x48, 0x8D, 0x74, 0x24, 0x20]);       // lea rsi, [rsp+0x20]
    probe.extend_from_slice(&[0xBA, 2, 0, 0, 0]);                   // mov edx, 2
    probe.extend_from_slice(&[0x45, 0x31, 0xD2]);                   // xor r10d, r10d (timeout=0)
    probe.extend_from_slice(&[0xB8, 235, 0, 0, 0, 0x0F, 0x05]);     // SYS_EPOLL_WAIT
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0x00]);             // cmp rax, 0
    emit_fail_if_ne(&mut probe, 18);

    // Step 19: SYS_STAT(epfd, [rsp+0x40]) == 0 && UserStat.size (watch_count) == 0
    probe.extend_from_slice(&[0x4C, 0x89, 0xE7]);                   // mov rdi, r12
    probe.extend_from_slice(&[0x48, 0x8D, 0x74, 0x24, 0x40]);       // lea rsi, [rsp+0x40]
    probe.extend_from_slice(&[0xB8, 4, 0, 0, 0, 0x0F, 0x05]);       // SYS_STAT
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0x00]);             // cmp rax, 0
    emit_fail_if_ne(&mut probe, 19);
    probe.extend_from_slice(&[0x48, 0x8B, 0x44, 0x24, 0x48]);       // mov rax, [rsp+0x48]
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0x00]);             // cmp rax, 0
    emit_fail_if_ne(&mut probe, 20);

    // Step 21: SYS_EPOLL_CTL(epfd, EPOLL_CTL_DEL, closed p1_r, 0, 0) == EBADF (-9 = 0xF7)
    probe.extend_from_slice(&[0x4C, 0x89, 0xE7]);                   // mov rdi, r12
    probe.extend_from_slice(&[0xBE, 2, 0, 0, 0]);                   // mov esi, EPOLL_CTL_DEL
    probe.extend_from_slice(&[0x4C, 0x89, 0xEA]);                   // mov rdx, r13
    probe.extend_from_slice(&[0x45, 0x31, 0xD2]);                   // xor r10d, r10d
    probe.extend_from_slice(&[0x45, 0x31, 0xC0]);                   // xor r8d, r8d
    probe.extend_from_slice(&[0xB8, 234, 0, 0, 0, 0x0F, 0x05]);     // SYS_EPOLL_CTL
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0xF7]);             // cmp rax, -9 (EBADF)
    emit_fail_if_ne(&mut probe, 21);

    // Step 22: Open pipe #2 reusing the exact same FD number r13
    probe.extend_from_slice(&[0x48, 0x8D, 0x7C, 0x24, 0x10]);       // lea rdi, [rsp+0x10]
    probe.extend_from_slice(&[0xB8, 22, 0, 0, 0, 0x0F, 0x05]);      // SYS_PIPE
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0x00]);             // cmp rax, 0
    emit_fail_if_ne(&mut probe, 22);
    probe.extend_from_slice(&[0x48, 0x8B, 0x44, 0x24, 0x10]);       // mov rax, [rsp+0x10]
    probe.extend_from_slice(&[0x4C, 0x39, 0xE8]);                   // cmp rax, r13
    emit_fail_if_ne(&mut probe, 23);

    // Step 24: EPOLL_CTL_MOD on reused FD -> ENOENT (-2 = 0xFE)
    probe.extend_from_slice(&[0x4C, 0x89, 0xE7]);                   // mov rdi, r12
    probe.extend_from_slice(&[0xBE, 3, 0, 0, 0]);                   // mov esi, EPOLL_CTL_MOD
    probe.extend_from_slice(&[0x4C, 0x89, 0xEA]);                   // mov rdx, r13
    probe.extend_from_slice(&[0x41, 0xBA, 1, 0, 0, 0]);             // mov r10d, EPOLLIN
    probe.extend_from_slice(&[0x41, 0xB8, 0x22, 0x22, 0, 0]);       // mov r8d, 0x2222
    probe.extend_from_slice(&[0xB8, 234, 0, 0, 0, 0x0F, 0x05]);     // SYS_EPOLL_CTL
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0xFE]);             // cmp rax, -2 (ENOENT)
    emit_fail_if_ne(&mut probe, 24);

    // Step 25: EPOLL_CTL_ADD on reused FD -> 0
    probe.extend_from_slice(&[0x4C, 0x89, 0xE7]);                   // mov rdi, r12
    probe.extend_from_slice(&[0xBE, 1, 0, 0, 0]);                   // mov esi, EPOLL_CTL_ADD
    probe.extend_from_slice(&[0x4C, 0x89, 0xEA]);                   // mov rdx, r13
    probe.extend_from_slice(&[0x41, 0xBA, 1, 0, 0, 0]);             // mov r10d, EPOLLIN
    probe.extend_from_slice(&[0x41, 0xB8, 0x22, 0x22, 0, 0]);       // mov r8d, 0x2222
    probe.extend_from_slice(&[0xB8, 234, 0, 0, 0, 0x0F, 0x05]);     // SYS_EPOLL_CTL
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0x00]);             // cmp rax, 0
    emit_fail_if_ne(&mut probe, 25);

    // Step 26: Close p2_r WITHOUT EPOLL_CTL_DEL and WITHOUT epoll_wait, then reuse same FD with pipe #3
    probe.extend_from_slice(&[0x4C, 0x89, 0xEF]);                   // mov rdi, r13
    probe.extend_from_slice(&[0xB8, 3, 0, 0, 0, 0x0F, 0x05]);       // SYS_CLOSE
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0x00]);             // cmp rax, 0
    emit_fail_if_ne(&mut probe, 26);
    probe.extend_from_slice(&[0x48, 0x8D, 0x7C, 0x24, 0x10]);       // lea rdi, [rsp+0x10]
    probe.extend_from_slice(&[0xB8, 22, 0, 0, 0, 0x0F, 0x05]);      // SYS_PIPE
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0x00]);             // cmp rax, 0
    emit_fail_if_ne(&mut probe, 27);
    probe.extend_from_slice(&[0x48, 0x8B, 0x44, 0x24, 0x10]);       // mov rax, [rsp+0x10]
    probe.extend_from_slice(&[0x4C, 0x39, 0xE8]);                   // cmp rax, r13
    emit_fail_if_ne(&mut probe, 28);

    // Step 29: EPOLL_CTL_MOD directly on reused FD (while stale p2_r entry is still in Vec) -> MUST prune & return ENOENT
    probe.extend_from_slice(&[0x4C, 0x89, 0xE7]);                   // mov rdi, r12
    probe.extend_from_slice(&[0xBE, 3, 0, 0, 0]);                   // mov esi, EPOLL_CTL_MOD
    probe.extend_from_slice(&[0x4C, 0x89, 0xEA]);                   // mov rdx, r13
    probe.extend_from_slice(&[0x41, 0xBA, 1, 0, 0, 0]);             // mov r10d, EPOLLIN
    probe.extend_from_slice(&[0x41, 0xB8, 0x33, 0x33, 0, 0]);       // mov r8d, 0x3333
    probe.extend_from_slice(&[0xB8, 234, 0, 0, 0, 0x0F, 0x05]);     // SYS_EPOLL_CTL
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0xFE]);             // cmp rax, -2 (ENOENT)
    emit_fail_if_ne(&mut probe, 29);

    // Step 30: EPOLL_CTL_DEL directly on reused FD -> ENOENT
    probe.extend_from_slice(&[0x4C, 0x89, 0xE7]);                   // mov rdi, r12
    probe.extend_from_slice(&[0xBE, 2, 0, 0, 0]);                   // mov esi, EPOLL_CTL_DEL
    probe.extend_from_slice(&[0x4C, 0x89, 0xEA]);                   // mov rdx, r13
    probe.extend_from_slice(&[0x45, 0x31, 0xD2]);                   // xor r10d, r10d
    probe.extend_from_slice(&[0x45, 0x31, 0xC0]);                   // xor r8d, r8d
    probe.extend_from_slice(&[0xB8, 234, 0, 0, 0, 0x0F, 0x05]);     // SYS_EPOLL_CTL
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0xFE]);             // cmp rax, -2 (ENOENT)
    emit_fail_if_ne(&mut probe, 30);

    // Step 31: EPOLL_CTL_ADD on reused FD p3_r -> 0
    probe.extend_from_slice(&[0x4C, 0x89, 0xE7]);                   // mov rdi, r12
    probe.extend_from_slice(&[0xBE, 1, 0, 0, 0]);                   // mov esi, EPOLL_CTL_ADD
    probe.extend_from_slice(&[0x4C, 0x89, 0xEA]);                   // mov rdx, r13
    probe.extend_from_slice(&[0x41, 0xBA, 1, 0, 0, 0]);             // mov r10d, EPOLLIN
    probe.extend_from_slice(&[0x41, 0xB8, 0x33, 0x33, 0, 0]);       // mov r8d, 0x3333
    probe.extend_from_slice(&[0xB8, 234, 0, 0, 0, 0x0F, 0x05]);     // SYS_EPOLL_CTL
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0x00]);             // cmp rax, 0
    emit_fail_if_ne(&mut probe, 31);

    // exit(0)
    probe.extend_from_slice(&[0xBF, 0, 0, 0, 0, 0xB8, 60, 0, 0, 0, 0x0F, 0x05, 0xEB, 0xFE]);

    let probe_elf = build_synthetic_elf64(&probe);
    let (_, probe_rc) = user::run_elf_bytes_and_wait("m13b-rng-probe", &probe_elf)
        .expect("M13b failed to run Ring 3 getrandom/execve probe");
    assert_eq!(
        probe_rc, 0,
        "M13b Ring 3 SYS_GETRANDOM / execve-0o111 probe failed at step {}",
        probe_rc
    );
    drop(probe_elf);
    drop(probe);

    // 3. M12 P2-2: EventPoll 在 32 槽满时自动清理已关闭/弱引用失效的陈旧监视槽，并仅在 32 个活跃目标满槽时返回 ENOSPC
    {
        let ep = EventPoll::new();
        let mut stale_pipes = Vec::with_capacity(MAX_EPOLL_TARGETS);
        let mut stale_tokens = Vec::with_capacity(MAX_EPOLL_TARGETS);
        for i in 0..MAX_EPOLL_TARGETS {
            let (r, w) = PipeEnd::new_pair();
            let tok = cap::create_root_token(CapRights::READ | CapRights::STAT)
                .expect("M13b epoll stale pipe token");
            let rc = ep.ctl(
                EPOLL_CTL_ADD,
                10 + i,
                tok,
                Some(FdTarget::Pipe(r.clone())),
                EPOLLIN as u64,
                i as u64,
            );
            assert_eq!(rc, 0, "M13b epoll add stale slot {} failed: {}", i, rc);
            stale_pipes.push((r, w));
            stale_tokens.push(tok);
        }
        assert_eq!(ep.watch_count(), MAX_EPOLL_TARGETS);
        // 模拟全部 32 个 FD 被 close() 但未调用 EPOLL_CTL_DEL：释放全部两端与能力令牌
        drop(stale_pipes);
        for tok in stale_tokens {
            cap::release_token(tok);
        }
        // M13 P1-4: watch_count() 必须实时过滤全部陈旧条目并归零
        assert_eq!(ep.watch_count(), 0);

        // 模拟新管道复用 fd=10：EPOLL_CTL_MOD / EPOLL_CTL_DEL 必须清理陈旧槽位并返回 ENOENT
        let (r_reuse, w_reuse) = PipeEnd::new_pair();
        let tok_reuse = cap::create_root_token(CapRights::READ | CapRights::STAT)
            .expect("M13b epoll reuse pipe token");
        assert_eq!(
            ep.ctl(EPOLL_CTL_MOD, 10, tok_reuse, None, EPOLLIN as u64, 777),
            ENOENT,
            "M13b epoll MOD on reused FD must prune stale slot and return ENOENT"
        );
        assert_eq!(
            ep.ctl(EPOLL_CTL_DEL, 10, tok_reuse, None, 0, 0),
            ENOENT,
            "M13b epoll DEL on reused unregistered FD must return ENOENT"
        );
        drop(r_reuse);
        drop(w_reuse);
        cap::release_token(tok_reuse);

        // 此时 32 个旧槽位全部陈旧；新增 32 个活跃目标（含复用原 fd=10）必须全部自动回收并成功
        let mut live_pipes = Vec::with_capacity(MAX_EPOLL_TARGETS);
        let mut live_tokens = Vec::with_capacity(MAX_EPOLL_TARGETS);
        for i in 0..MAX_EPOLL_TARGETS {
            let (r, w) = PipeEnd::new_pair();
            let tok = cap::create_root_token(CapRights::READ | CapRights::STAT)
                .expect("M13b epoll live pipe token");
            let rc = ep.ctl(
                EPOLL_CTL_ADD,
                10 + i,
                tok,
                Some(FdTarget::Pipe(r.clone())),
                EPOLLIN as u64,
                (100 + i) as u64,
            );
            assert_eq!(
                rc, 0,
                "M13b epoll must prune stale closed slots and accept live slot {} (rc={})",
                i, rc
            );
            live_pipes.push((r, w));
            live_tokens.push(tok);
        }

        // 第 33 个活跃目标必须返回 ENOSPC
        let (r_extra, w_extra) = PipeEnd::new_pair();
        let tok_extra = cap::create_root_token(CapRights::READ | CapRights::STAT)
            .expect("M13b epoll extra token");
        assert_eq!(
            ep.ctl(
                EPOLL_CTL_ADD,
                99,
                tok_extra,
                Some(FdTarget::Pipe(r_extra)),
                EPOLLIN as u64,
                999,
            ),
            ENOSPC,
            "M13b epoll with 32 live targets must return ENOSPC"
        );
        drop(w_extra);
        cap::release_token(tok_extra);
        drop(live_pipes);
        for tok in live_tokens {
            cap::release_token(tok);
        }
        drop(ep);
    }

    // 4. 严格零泄漏校验
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    let b_after = buddy::stats();
    let s_after = slub::snapshot();
    let cap_after = cap::active_node_count();
    let exit_after = user::debug_exit_table_counts();

    let buddy_leaked = ((b_before.free_frames as isize) - (b_after.free_frames as isize))
        - ((b_after.slab_frames as isize) - (b_before.slab_frames as isize));
    let slub_leaked =
        (s_after.total_active_objects as isize) - (s_before.total_active_objects as isize);
    let slub_large_leaked =
        (s_after.large_active_pages as isize) - (s_before.large_active_pages as isize);

    assert_eq!(buddy_leaked, 0, "M13b selftest leaked Buddy frames ({})", buddy_leaked);
    assert_eq!(slub_leaked, 0, "M13b selftest leaked SLUB objects ({})", slub_leaked);
    assert_eq!(
        slub_large_leaked, 0,
        "M13b selftest leaked SLUB large pages ({})",
        slub_large_leaked
    );
    assert_eq!(
        cap_after, cap_before,
        "M13b selftest leaked CapTree nodes ({} -> {})",
        cap_before, cap_after
    );
    assert_eq!(
        exit_after, exit_before,
        "M13b selftest leaked EXIT_TABLE slots ({:?} -> {:?})",
        exit_before, exit_after
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m M13b Kernel CSPRNG + SYS_GETRANDOM (223) + M12 P2 Polish: rdrand={} rdseed={} div={}/{}/{} cap_mode=ok flags_einval=ok efault=ok exec_0111=ok epoll_prune=ok zero_leak=ok",
        random::has_rdrand(),
        random::has_rdseed(),
        d1,
        d2,
        d256,
    );
}
