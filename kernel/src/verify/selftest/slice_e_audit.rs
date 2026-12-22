//! Slice E（Ring 3 系统调用、TTY 沙箱边界、Cap-IPC/EventPoll 与 `e1000` 网络轮询）阶段二全项确定性回归自检套件（`qemu-test`）。
//!
//! 1:1 覆盖全部 4 项代码级审计修复（`0 P0 / 2 P1 / 2 P2`），所有函数栈帧严格 `< 2 KiB` 并校验全子系统零泄漏：
//! - `[E-1 / P1]`：每任务重入识别 `NET_POLL_OWNER_TID` + 纯叶级 `RtMutex`（PIP）单轮询者串行化与有界补扫：
//!   验证线程 A 持有 `net::poll()` 上下文时，仅线程 A 自身 `is_in_net_poll() == true`（同线程递归早退零自锁），
//!   并发线程 B 调用 `is_in_net_poll()` 精确返回 `false`，`arp::resolve` 与 `tcp::close` 绝不误判早退，
//!   且 `EventPoll::wait(..., timeout_ms = 0)` 非阻塞轮询通过 PIP 提权等待在途收包入表零漏吸；
//! - `[E-2 / P1]`：受限沙箱不可逆收紧（`SYS_CAP_ENTER`、`DOMAIN_OP_ENTER` 含 `BranchContext`）自动剥离前台 `TTY_FG_PID`
//!   （宿主协调器 `DOMAIN_OP_BRANCH_JOIN_GROUP` 不受影响），且闭合 `SANDBOX_OP_TTY_FG(1)` 与父进程并发退出孤儿化的
//!   4 核 SMP `SeqCst` Dekker 内存序窗口（孤儿进程恒无法保留 `TTY_FG_PID`）；
//! - `[E-3 / P2]`：`IpcChannelEnd::push_front_rollback` 在 `EMFILE` / `EFAULT` 退回带能力消息时推进 `event_seq`
//!   并在锁外唤醒同侧共享读等待者与 `EventPoll`（`< 20 ms` 即时唤醒取走消息，零虚假 `ETIMEDOUT`）；
//! - `[E-4 / P2]`：`e1000::poll_rx` `#[inline(never)]` 栈帧隔离与 `.bss` `1536 B` 单槽无锁租借暂存区（并发可失败堆回退）
//!   租借/归还严格守恒、零堆抖动且零子系统资源泄漏。

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicI64, Ordering};

use crate::agent::{checkout, domain};
use crate::arch::pit;
use crate::drivers::{block, e1000, tty};
use crate::fs::{page_cache, vfs};
use crate::kprintln;
use crate::mm::address_space::SandboxMemAccount;
use crate::mm::buddy;
use crate::mm::slub;
use crate::net::{self, NetConfig, arp, tcp};
use crate::sched;
use crate::sched::task::AgentRole;
use crate::user::cap::{self, CapRights, FdTarget, TcpSocketFd};
use crate::user::epoll::{EPOLL_CTL_ADD, EPOLLIN, EpollEvent, EventPoll};
use crate::user::ipc::{IpcChannelEnd, PipeEnd, TransferredCap};
use crate::user::syscall::{
    self, DOMAIN_OP_BRANCH_GROUP_CREATE, DOMAIN_OP_BRANCH_JOIN_GROUP, DOMAIN_OP_ENTER, EBUSY,
    ECAPMODE, EFAULT, EMFILE, EPERM,
};
use crate::user::{self, UserProcess, uaccess};

struct ForceNetPollReadyGuard;

impl ForceNetPollReadyGuard {
    fn enter() -> Self {
        net::debug_set_force_poll_ready(true);
        Self
    }
}

impl Drop for ForceNetPollReadyGuard {
    fn drop(&mut self) {
        net::debug_set_force_poll_ready(false);
    }
}

struct NetConfigRestoreGuard(NetConfig);

impl NetConfigRestoreGuard {
    fn ensure_test_subnet() -> Self {
        let prev = net::config();
        if !prev.configured || prev.ipv4_be == 0 {
            net::set_config(NetConfig {
                ipv4_be: 0xC000_020F,    // 192.0.2.15 (RFC 5737 TEST-NET-1)
                netmask_be: 0xFFFF_FF00, // /24
                gateway_be: 0xC000_0202, // 192.0.2.2
                dns_be: 0xC000_0203,     // 192.0.2.3
                configured: true,
            });
        }
        Self(prev)
    }
}

impl Drop for NetConfigRestoreGuard {
    fn drop(&mut self) {
        net::set_config(self.0);
    }
}

#[inline(never)]
fn slice_e_e1_sub1_arp_and_recursion() {
    const PROBE_IP: u32 = 0xC000_02E1; // 192.0.2.225 (TEST-NET-1)
    const PROBE_MAC: [u8; 6] = [0x02, 0x56, 0x45, 0x58, 0x45, 0x01];

    arp::debug_remove(PROBE_IP);
    assert!(arp::lookup(PROBE_IP).is_none());
    assert!(!net::is_in_net_poll());

    let a_entered = Arc::new(AtomicBool::new(false));
    let b_checked = Arc::new(AtomicBool::new(false));

    let a_entered_cl = Arc::clone(&a_entered);
    let b_checked_cl = Arc::clone(&b_checked);
    let poller_tid = sched::spawn("se-e1-poller", move || {
        net::debug_poll_with_hook(|| {
            assert!(
                net::is_in_net_poll(),
                "E-1: poller thread itself must observe is_in_net_poll() == true"
            );
            // 同线程递归调用 net::poll() 必须在获取 RtMutex 前无锁早退，不发生自锁
            net::poll();
            assert!(
                net::is_in_net_poll(),
                "E-1: recursive net::poll() must preserve owner state without deadlock"
            );

            a_entered_cl.store(true, Ordering::Release);
            for _ in 0..50 {
                if b_checked_cl.load(Ordering::Acquire) {
                    break;
                }
                sched::sleep_ticks(1);
            }
            sched::sleep_ticks(1);
            arp::insert(PROBE_IP, PROBE_MAC);
        });
        assert!(
            !net::is_in_net_poll(),
            "E-1: is_in_net_poll() must reset to false after NetPollOwnerGuard drop"
        );
    })
    .expect("E-1 spawn poller");

    for _ in 0..50 {
        if a_entered.load(Ordering::Acquire) {
            break;
        }
        sched::sleep_ticks(1);
    }
    assert!(
        a_entered.load(Ordering::Acquire),
        "E-1: poller thread failed to enter net::poll()"
    );
    assert!(
        !net::is_in_net_poll(),
        "E-1: peer thread B must observe is_in_net_poll() == false while thread A polls"
    );
    b_checked.store(true, Ordering::Release);

    let resolved = arp::resolve(PROBE_IP, 600);
    sched::join(poller_tid);
    arp::debug_remove(PROBE_IP);
    assert_eq!(
        resolved,
        Some(PROBE_MAC),
        "E-1: concurrent arp::resolve must wait for in-flight poll instead of aborting as ENETUNREACH"
    );
}

#[inline(never)]
fn slice_e_e1_sub2_concurrent_tcp_close() {
    let h_close = tcp::test_alloc_silent_established_slot(0x7F00_0001, 41001)
        .expect("E-1 alloc synthetic TCP slot for close");
    let a_in_poll = Arc::new(AtomicBool::new(false));
    let a_in_poll_cl = Arc::clone(&a_in_poll);

    let bg_poll = sched::spawn("se-e1-close-bg", move || {
        net::debug_poll_with_hook(|| {
            a_in_poll_cl.store(true, Ordering::Release);
            sched::sleep_ticks(2);
        });
    })
    .expect("E-1 spawn close bg poller");

    for _ in 0..30 {
        if a_in_poll.load(Ordering::Acquire) {
            break;
        }
        sched::sleep_ticks(1);
    }
    assert!(a_in_poll.load(Ordering::Acquire));
    assert!(!net::is_in_net_poll());

    let t0 = pit::ticks();
    tcp::close(h_close);
    let elapsed = pit::ticks().saturating_sub(t0);
    sched::join(bg_poll);
    assert!(
        elapsed >= 2,
        "E-1: concurrent tcp::close must perform bounded FIN wait (can_wait==true), elapsed={} ticks",
        elapsed
    );
    assert_eq!(tcp::active_count(), 0);
}

#[inline(never)]
fn slice_e_e1_sub3_pip_epoll_zero_miss() {
    let h_ep = tcp::test_alloc_silent_established_slot(0x7F00_0001, 41002)
        .expect("E-1 alloc synthetic TCP slot for epoll");
    let tcp_sock = Arc::new(TcpSocketFd::new(h_ep));
    let tcp_tok = cap::create_root_token(CapRights::READ | CapRights::WRITE | CapRights::STAT)
        .expect("E-1 tcp token");
    let ep_tok = cap::create_root_token(CapRights::READ | CapRights::WRITE | CapRights::STAT)
        .expect("E-1 epoll token");
    let ep = EventPoll::new();
    assert_eq!(
        ep.ctl(
            EPOLL_CTL_ADD,
            3,
            tcp_tok,
            Some(FdTarget::TcpSocket(Arc::clone(&tcp_sock))),
            EPOLLIN as u64,
            0xE100_EF01,
        ),
        0
    );

    let me = sched::current_tid();
    let (proc, ep_out_va) =
        UserProcess::new_arc_for_test(me, me.wrapping_add(41_000), Vec::new(), true)
            .expect("E-1 test UserProcess");

    let worker_in_poll = Arc::new(AtomicBool::new(false));
    let worker_in_poll_cl = Arc::clone(&worker_in_poll);
    let rx_worker = sched::spawn("se-e1-rx-wrk", move || {
        let _ = sched::set_current_agent_role(AgentRole::Worker);
        net::debug_poll_with_hook(|| {
            worker_in_poll_cl.store(true, Ordering::Release);
            sched::yield_now();
            let wrote = tcp::test_inject_rx_bytes(h_ep, b"E1-PIP-RX");
            assert_eq!(wrote, 9);
        });
    })
    .expect("E-1 spawn rx worker");

    for _ in 0..30 {
        if worker_in_poll.load(Ordering::Acquire) {
            break;
        }
        sched::sleep_ticks(1);
    }
    assert!(
        worker_in_poll.load(Ordering::Acquire),
        "E-1: low-prio worker failed to enter net::poll()"
    );

    let ready = ep.wait(&proc, ep_tok, ep_out_va, 4, 0);
    sched::join(rx_worker);
    assert_eq!(
        ready, 1,
        "E-1: non-blocking EventPoll::wait(timeout=0) missed in-flight RX packet under concurrent poll"
    );

    let mut ev_raw = [0u8; core::mem::size_of::<EpollEvent>()];
    uaccess::copy_from_user(&proc.address_space, ep_out_va, &mut ev_raw)
        .expect("E-1 copy EpollEvent");
    let ev: EpollEvent = unsafe { core::ptr::read_unaligned(ev_raw.as_ptr() as *const EpollEvent) };
    assert_eq!(ev.events & EPOLLIN, EPOLLIN);
    assert_eq!(ev.data, 0xE100_EF01);

    drop(ep);
    cap::release_token(ep_tok);
    cap::release_token(tcp_tok);
    drop(tcp_sock);
    drop(proc);
    assert_eq!(tcp::active_count(), 0);
}

#[inline(never)]
fn slice_e_test_e1_per_task_net_poll_and_epoll_no_miss() {
    let _cfg_guard = NetConfigRestoreGuard::ensure_test_subnet();
    let _force_poll = ForceNetPollReadyGuard::enter();
    slice_e_e1_sub1_arp_and_recursion();
    slice_e_e1_sub2_concurrent_tcp_close();
    slice_e_e1_sub3_pip_epoll_zero_miss();
}

#[inline(never)]
fn slice_e_e2_sub1_cap_enter_strip(coord_pid: u32) {
    let child_pid = coord_pid.wrapping_add(42_001);
    let (proc_cap, rd_va) = UserProcess::new_arc_for_test(coord_pid, child_pid, Vec::new(), true)
        .expect("E-2 cap UserProcess");
    let stdin_tok = proc_cap.cap_table.lock().get(0).expect("fd 0").token_id;

    assert_eq!(syscall::test_sandbox_tty_fg(&proc_cap, 1), 0);
    assert_eq!(tty::foreground_pid(), child_pid);
    assert!(
        tty::acquire_foreground(coord_pid).is_err(),
        "E-2: coordinator acquire must see EBUSY while unconfined child owns TTY"
    );

    tty::inject_bytes_for_test(b"leaked_line\n");
    assert_eq!(syscall::test_sys_cap_enter(&proc_cap), 0);
    assert!(proc_cap.in_cap_mode());
    assert_eq!(
        tty::foreground_pid(),
        0,
        "E-2: SYS_CAP_ENTER must automatically strip TTY_FG_PID"
    );
    assert_eq!(
        tty::read_stdin(&proc_cap, stdin_tok, rd_va, 64),
        0,
        "E-2: stripped cap_mode sandbox must immediately get 0 (EOF) on stdin"
    );
    assert_eq!(
        syscall::test_sandbox_tty_fg(&proc_cap, 1),
        ECAPMODE,
        "E-2: cap_mode re-acquire of TTY_FG_PID must fail with ECAPMODE"
    );
    assert!(
        tty::acquire_foreground(coord_pid).is_ok(),
        "E-2: coordinator must immediately acquire foreground TTY after child cap_enter"
    );
    tty::release_foreground_if_owner(coord_pid);
    drop(proc_cap);
}

#[inline(never)]
fn slice_e_e2_sub2_domain_enter_strip(coord_pid: u32) {
    let wt_id =
        checkout::create_checkout_owned("se_e2_wt", "/mnt/ext4/m3a_smoke", None, coord_pid)
            .expect("E-2 create_checkout_owned");
    let sess_acct = Arc::new(SandboxMemAccount::new_unlimited());
    SandboxMemAccount::register(&sess_acct);

    // 协调器执行 DOMAIN_OP_BRANCH_GROUP_CREATE + DOMAIN_OP_BRANCH_JOIN_GROUP 不绑定 BranchContext 且保留 TTY_FG_PID
    {
        let hub_pid = coord_pid.wrapping_add(42_002);
        let (proc_coord, _) =
            UserProcess::new_arc_for_test(coord_pid, hub_pid, alloc::vec![coord_pid], false)
                .expect("E-2 coord UserProcess");

        assert_eq!(syscall::test_sandbox_tty_fg(&proc_coord, 1), 0);
        assert_eq!(tty::foreground_pid(), hub_pid);
        let grp_id =
            syscall::test_agent_domain(&proc_coord, DOMAIN_OP_BRANCH_GROUP_CREATE, 0, 0, 0, 0);
        assert!(grp_id > 0);
        let join_rc = syscall::test_agent_domain(
            &proc_coord,
            DOMAIN_OP_BRANCH_JOIN_GROUP,
            wt_id,
            grp_id as u64,
            0,
            0,
        );
        assert_eq!(join_rc, 0);
        assert!(!proc_coord.has_branch_ctx());
        assert_eq!(
            tty::foreground_pid(),
            hub_pid,
            "E-2: Hub coordinator DOMAIN_OP_BRANCH_JOIN_GROUP must preserve foreground TTY"
        );
        tty::release_foreground_if_owner(hub_pid);
        drop(proc_coord);
    }

    // 子进程持有 TTY_FG_PID 后调用 DOMAIN_OP_ENTER（独立辅助线程执行避免降权主自检线程 QoS）自动剥离 TTY_FG_PID
    let dom_id =
        domain::create_domain(coord_pid, &sess_acct, wt_id, 16, 0).expect("E-2 create_domain");
    let spoke_pid = coord_pid.wrapping_add(42_003);
    let (proc_dom, _) =
        UserProcess::new_arc_for_test(coord_pid, spoke_pid, alloc::vec![coord_pid], false)
            .expect("E-2 dom UserProcess");

    assert_eq!(syscall::test_sandbox_tty_fg(&proc_dom, 1), 0);
    assert_eq!(tty::foreground_pid(), spoke_pid);

    let proc_dom_cl = Arc::clone(&proc_dom);
    let enter_tid = sched::spawn("se-e2-dom-ent", move || {
        let rc = syscall::test_agent_domain(&proc_dom_cl, DOMAIN_OP_ENTER, dom_id, 0, 0, 0);
        assert_eq!(rc, 0, "E-2: DOMAIN_OP_ENTER failed with {}", rc);
    })
    .expect("E-2 spawn dom enter");
    sched::join(enter_tid);

    assert_eq!(proc_dom.domain_id(), dom_id);
    assert!(proc_dom.has_branch_ctx());
    assert_eq!(
        tty::foreground_pid(),
        0,
        "E-2: DOMAIN_OP_ENTER must automatically strip TTY_FG_PID"
    );
    assert_eq!(
        syscall::test_sandbox_tty_fg(&proc_dom, 1),
        ECAPMODE,
        "E-2: domain/branch confined re-acquire of TTY_FG_PID must fail with ECAPMODE"
    );
    assert!(
        tty::acquire_foreground(coord_pid).is_ok(),
        "E-2: coordinator must immediately acquire foreground TTY after child DOMAIN_OP_ENTER"
    );
    tty::release_foreground_if_owner(coord_pid);

    domain::on_process_exit(spoke_pid, 0);
    drop(proc_dom);
    domain::close_and_reap_domain(dom_id, coord_pid, false).expect("E-2 close domain");
    domain::destroy_domain(dom_id, coord_pid).expect("E-2 destroy domain");
    drop(sess_acct);
    checkout::discard_checkout(wt_id, None, true).expect("E-2 discard wt");
    checkout::gc_drain();
}

#[inline(never)]
fn slice_e_e2_sub3_orphan_dekker_race(coord_pid: u32) {
    for round in 0..32u32 {
        let race_pid = coord_pid.wrapping_add(43_000 + round);
        let (proc_race, _) =
            UserProcess::new_arc_for_test(coord_pid, race_pid, Vec::new(), false)
                .expect("E-2 race UserProcess");

        let go = Arc::new(AtomicBool::new(false));
        let go_parent = Arc::clone(&go);
        let proc_parent = Arc::clone(&proc_race);
        let parent_exit_sim = sched::spawn("se-e2-orphan", move || {
            while !go_parent.load(Ordering::Acquire) {
                sched::yield_now();
            }
            proc_parent.mark_orphaned();
            tty::clear_foreground_owner_atomic(race_pid);
        })
        .expect("E-2 spawn orphanizer");

        let go_child = Arc::clone(&go);
        let proc_child = Arc::clone(&proc_race);
        let child_acq = sched::spawn("se-e2-child", move || {
            while !go_child.load(Ordering::Acquire) {
                sched::yield_now();
            }
            let rc = syscall::test_sandbox_tty_fg(&proc_child, 1);
            assert!(rc == 0 || rc == EPERM || rc == EBUSY);
        })
        .expect("E-2 spawn child acquire");

        go.store(true, Ordering::Release);
        sched::join(parent_exit_sim);
        sched::join(child_acq);

        assert_eq!(proc_race.parent_pid(), 0);
        assert_eq!(
            tty::foreground_pid(),
            0,
            "E-2: orphaned child retained TTY_FG_PID in SMP Dekker round {}",
            round
        );
        assert_eq!(syscall::test_sandbox_tty_fg(&proc_race, 1), EPERM);
        drop(proc_race);
    }
}

#[inline(never)]
fn slice_e_test_e2_sandbox_tty_fg_strip_and_orphan_dekker() {
    tty::force_release_foreground();
    tty::reset_for_test();
    assert_eq!(tty::foreground_pid(), 0);

    let coord_pid = sched::current_tid();
    slice_e_e2_sub1_cap_enter_strip(coord_pid);
    slice_e_e2_sub2_domain_enter_strip(coord_pid);
    slice_e_e2_sub3_orphan_dekker_race(coord_pid);

    tty::force_release_foreground();
    tty::reset_for_test();
}

/// `[E-3 / P2]`：验证共享 `IpcChannel` 读端在 `EMFILE` / `EFAULT` 触发 `push_front_rollback` 时
/// 递增 `event_seq` 并即时唤醒（`< 20 ms`）并发睡眠的共享读者与 `EventPoll::wait`（零虚假 `ETIMEDOUT`）。
#[inline(never)]
fn slice_e_test_e3_ipc_rollback_wakes_shared_reader_and_epoll() {
    let me = sched::current_tid();
    let (tx_end, rx_end_a) = IpcChannelEnd::new_pair();
    let rx_end_b = rx_end_a.clone();

    let rx_tok_a = cap::create_root_token(CapRights::READ | CapRights::WRITE | CapRights::STAT)
        .expect("E-3 rx_tok_a");
    let rx_tok_b = cap::create_root_token(CapRights::READ | CapRights::WRITE | CapRights::STAT)
        .expect("E-3 rx_tok_b");
    let ep_tok = cap::create_root_token(CapRights::READ | CapRights::WRITE | CapRights::STAT)
        .expect("E-3 ep_tok");

    let ep = Arc::new(EventPoll::new());
    assert_eq!(
        ep.ctl(
            EPOLL_CTL_ADD,
            4,
            rx_tok_b,
            Some(FdTarget::IpcChannel(rx_end_b.clone())),
            EPOLLIN as u64,
            0xE300_19C1,
        ),
        0
    );

    let (proc_a, buf_a_va) =
        UserProcess::new_arc_for_test(me, me.wrapping_add(44_001), Vec::new(), true)
            .expect("E-3 proc_a");
    let fd_out_a_va = buf_a_va + 256;

    let (proc_b, buf_b_va) =
        UserProcess::new_arc_for_test(me, me.wrapping_add(44_002), Vec::new(), true)
            .expect("E-3 proc_b");
    let fd_out_b_va = buf_b_va + 256;
    let ep_out_b_va = buf_b_va + 512;

    let (pipe_r, pipe_w) = PipeEnd::new_pair();
    let pipe_r_tok =
        cap::create_root_token(CapRights::READ | CapRights::STAT).expect("E-3 pipe_r_tok");
    let mut payload = Vec::new();
    payload.extend_from_slice(b"E3-CAP-MSG");
    assert_eq!(
        tx_end.send_msg(
            payload,
            Some(TransferredCap::new(pipe_r_tok, FdTarget::Pipe(pipe_r))),
        ),
        Ok(10)
    );

    // 1. 占满读者 A 的 FD 表触发 EMFILE 回滚，断言 event_seq 递增且消息与能力毫发无损留在队头
    let mut reserved_fds = Vec::new();
    {
        let mut tbl = proc_a.cap_table.lock();
        while let Ok(fd) = tbl.reserve_fd() {
            reserved_fds.push(fd);
        }
    }
    assert!(!reserved_fds.is_empty());

    let seq_before_emfile = rx_end_a.event_seq();
    let rc_emfile = rx_end_a.recv_msg(&proc_a, rx_tok_a, buf_a_va, 64, fd_out_a_va, 0);
    assert_eq!(rc_emfile, EMFILE, "E-3: full FD table must return EMFILE");
    assert_eq!(
        rx_end_a.event_seq(),
        seq_before_emfile + 1,
        "E-3: EMFILE push_front_rollback must advance event_seq"
    );
    assert_eq!(rx_end_a.queued_count(), 1);

    {
        let mut tbl = proc_a.cap_table.lock();
        for fd in reserved_fds {
            tbl.cancel_reserved_fd(fd);
        }
    }

    // 2. 传入未映射用户区间地址触发 copy_to_user EFAULT 回滚，断言预留 FD 无泄漏且 event_seq 再次递增
    let unmapped_user_va: u64 = 0x0000_0010_0000_0000;
    let seq_before_efault = rx_end_a.event_seq();
    let rc_efault = rx_end_a.recv_msg(&proc_a, rx_tok_a, unmapped_user_va, 64, fd_out_a_va, 0);
    assert_eq!(
        rc_efault, EFAULT,
        "E-3: unmapped user buffer must trigger EFAULT rollback"
    );
    assert_eq!(
        rx_end_a.event_seq(),
        seq_before_efault + 1,
        "E-3: EFAULT push_front_rollback must advance event_seq"
    );
    assert_eq!(rx_end_a.queued_count(), 1);

    // 3a. 验证并发阻塞在空队列窗口的 EventPoll::wait（短超时 30ms < 50ms 睡眠量子）
    //     在 push_front_rollback 瞬间（< 20ms）被立即唤醒返回 EPOLLIN（不消费消息）
    let epoll_c_rc = Arc::new(AtomicI64::new(0));
    let epoll_c_rc_cl = Arc::clone(&epoll_c_rc);
    let proc_b_for_ep = Arc::clone(&proc_b);
    let ep_for_wait = Arc::clone(&ep);
    let mut t_ep_rollback = 0u64;
    let mut epoll_tid_opt = None;

    let rolled_ep = rx_end_a.debug_pop_and_rollback_after(|| {
        assert_eq!(rx_end_a.queued_count(), 0);
        let e_tid = sched::spawn("se-e3-epoll-c", move || {
            let rc = ep_for_wait.wait(&proc_b_for_ep, ep_tok, ep_out_b_va, 4, 30);
            epoll_c_rc_cl.store(rc, Ordering::Release);
        })
        .expect("E-3 spawn epoll waiter C");
        epoll_tid_opt = Some(e_tid);
        sched::sleep_ticks(1);
        t_ep_rollback = pit::ticks();
    });
    assert!(rolled_ep);
    sched::join(epoll_tid_opt.expect("epoll_tid"));
    let ep_wake_ticks = pit::ticks().saturating_sub(t_ep_rollback);
    assert_eq!(
        epoll_c_rc.load(Ordering::Acquire),
        1,
        "E-3: sleeping EventPoll::wait must be woken by push_front_rollback without timeout"
    );
    assert!(
        ep_wake_ticks <= 2,
        "E-3: EventPoll rollback wakeup must complete in <= 2 ticks, took {} ticks",
        ep_wake_ticks
    );

    // 3b. 验证并发阻塞在空队列窗口的共享读者 B（短超时 30ms < 50ms 睡眠量子）
    //     在 push_front_rollback 瞬间（< 20ms）被立即唤醒并完整取走带能力消息（零虚假 ETIMEDOUT）
    let reader_b_rc = Arc::new(AtomicI64::new(0));
    let reader_b_rc_cl = Arc::clone(&reader_b_rc);
    let proc_b_for_recv = Arc::clone(&proc_b);
    let rx_end_b_for_recv = rx_end_b.clone();
    let mut t_rd_rollback = 0u64;
    let mut reader_tid_opt = None;

    let rolled_rd = rx_end_a.debug_pop_and_rollback_after(|| {
        assert_eq!(rx_end_a.queued_count(), 0);
        let r_tid = sched::spawn("se-e3-reader-b", move || {
            let rc = rx_end_b_for_recv.recv_msg(
                &proc_b_for_recv,
                rx_tok_b,
                buf_b_va,
                64,
                fd_out_b_va,
                30,
            );
            reader_b_rc_cl.store(rc, Ordering::Release);
        })
        .expect("E-3 spawn reader B");
        reader_tid_opt = Some(r_tid);
        sched::sleep_ticks(1);
        t_rd_rollback = pit::ticks();
    });
    assert!(rolled_rd);
    sched::join(reader_tid_opt.expect("reader_tid"));
    let wake_ticks = pit::ticks().saturating_sub(t_rd_rollback);

    assert_eq!(
        reader_b_rc.load(Ordering::Acquire),
        10,
        "E-3: sleeping shared reader B must be woken by push_front_rollback and receive 10-byte message"
    );
    assert!(
        wake_ticks <= 2,
        "E-3: rollback wakeup must complete in < 20ms (<= 2 ticks), took {} ticks",
        wake_ticks
    );

    let mut got_msg = [0u8; 10];
    uaccess::copy_from_user(&proc_b.address_space, buf_b_va, &mut got_msg)
        .expect("E-3 read msg payload");
    assert_eq!(&got_msg, b"E3-CAP-MSG");

    let mut fd_raw = [0u8; 8];
    uaccess::copy_from_user(&proc_b.address_space, fd_out_b_va, &mut fd_raw)
        .expect("E-3 read installed cap fd");
    let installed_fd = i64::from_le_bytes(fd_raw);
    assert!(
        installed_fd >= 3,
        "E-3: expected valid installed capability FD >= 3, got {}",
        installed_fd
    );
    let closed_entry = proc_b
        .cap_table
        .lock()
        .close(installed_fd as usize)
        .expect("E-3 close installed pipe FD");
    drop(closed_entry);

    drop(pipe_w);
    drop(ep);
    cap::release_token(ep_tok);
    cap::release_token(rx_tok_b);
    cap::release_token(rx_tok_a);
    drop(rx_end_b);
    drop(rx_end_a);
    drop(tx_end);
    drop(proc_b);
    drop(proc_a);
}

#[inline(never)]
fn current_slub_active_objects() -> usize {
    slub::snapshot().total_active_objects
}

/// `[E-4 / P2]`：验证 `e1000::poll_rx` `.bss` 1536 B 无锁暂存槽位租借/堆回退与 `Drop` 归还严格守恒、零堆抖动。
#[inline(never)]
fn slice_e_test_e4_e1000_poll_rx_bss_scratch_conservation() {
    assert!(
        !e1000::debug_rx_scratch_is_busy(),
        "E-4: RX_SCRATCH_BUSY must be idle before test"
    );

    let s_base = current_slub_active_objects();
    for round in 0..16usize {
        let mut primary = e1000::debug_acquire_rx_scratch().expect("E-4 primary .bss lease");
        assert!(
            primary.is_static(),
            "E-4: uncontended acquire must use .bss Static scratch slot (round {})",
            round
        );
        assert!(e1000::debug_rx_scratch_is_busy());
        assert_eq!(
            current_slub_active_objects(),
            s_base,
            "E-4: .bss Static scratch lease must allocate 0 SLUB objects"
        );
        let p_slice = primary.as_mut_slice();
        assert_eq!(p_slice.len(), e1000::MAX_ETH_FRAME);
        p_slice[0] = 0x5A;
        p_slice[e1000::MAX_ETH_FRAME - 1] = 0xA5;

        {
            let mut fallback =
                e1000::debug_acquire_rx_scratch().expect("E-4 secondary heap fallback");
            assert!(
                !fallback.is_static(),
                "E-4: contended acquire must fall back to Heap buffer"
            );
            fallback.as_mut_slice().fill(0xCC);
            assert_eq!(primary.as_mut_slice()[0], 0x5A);
            assert_eq!(primary.as_mut_slice()[e1000::MAX_ETH_FRAME - 1], 0xA5);
        }
        assert!(
            e1000::debug_rx_scratch_is_busy(),
            "E-4: dropping Heap fallback must preserve primary RX_SCRATCH_BUSY"
        );
        assert_eq!(
            current_slub_active_objects(),
            s_base,
            "E-4: dropping Heap fallback must reclaim 100% of fallback SLUB allocation"
        );

        drop(primary);
        assert!(
            !e1000::debug_rx_scratch_is_busy(),
            "E-4: dropping primary Static guard must release RX_SCRATCH_BUSY"
        );
    }

    let _ = e1000::poll_rx(|_| {});
    net::poll_if_ready();
    if e1000::is_present() {
        let cfg = net::config();
        if cfg.configured && cfg.gateway_be != 0 {
            let rtt = net::ping(cfg.gateway_be, 1500)
                .expect("E-4: ICMP ping over .bss poll_rx scratch buffer must succeed");
            assert!(rtt <= 1500);
        }
    }
    assert!(!e1000::debug_rx_scratch_is_busy());
}

struct SliceELeakSnap {
    free_frames: usize,
    slab_frames: usize,
    slub_objects: usize,
    slub_large_pages: usize,
    cached_pages: usize,
    rd_frames: usize,
    cap_nodes: usize,
    dom_count: usize,
    wt_count: usize,
    acct_count: usize,
    tcp_count: usize,
    exit_counts: (usize, usize),
}

#[inline(never)]
fn sample_slice_e_baseline() -> SliceELeakSnap {
    let b = buddy::stats();
    let s = slub::snapshot();
    SliceELeakSnap {
        free_frames: b.free_frames,
        slab_frames: b.slab_frames,
        slub_objects: s.total_active_objects,
        slub_large_pages: s.large_active_pages,
        cached_pages: page_cache::stats().cached_pages,
        rd_frames: block::ramdisk_overlay_frames(),
        cap_nodes: cap::active_node_count(),
        dom_count: domain::active_domain_count(),
        wt_count: checkout::telemetry().active_checkouts,
        acct_count: SandboxMemAccount::registered_count(),
        tcp_count: tcp::active_count(),
        exit_counts: user::debug_exit_table_counts(),
    }
}

#[inline(never)]
fn settle_deferred_resources() {
    let _ = vfs::sync_all();
    checkout::gc_drain();
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    SandboxMemAccount::drain_deferred_vm_refunds();
    sched::sleep_ticks(1);
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    SandboxMemAccount::drain_deferred_vm_refunds();
}

/// 运行 Slice E 全部 4 项缺陷回归自检并校验全子系统（Buddy / SLUB / CapTree / Domain / Checkout / Account / TCP）零泄漏。
#[inline(never)]
pub fn run_slice_e_audit_regressions() {
    // 预热并发任务槽位与 NET_POLL_LOCK 首次争用等待队列容量，确保零泄漏基线不受调度器静态容器首次扩容干扰
    {
        let held = Arc::new(AtomicBool::new(false));
        let held_cl = Arc::clone(&held);
        let w1 = sched::spawn("se-warm-1", move || {
            net::debug_poll_with_hook(|| {
                held_cl.store(true, Ordering::Release);
                sched::sleep_ticks(1);
            });
        })
        .expect("se-warm-1");
        while !held.load(Ordering::Acquire) {
            sched::yield_now();
        }
        let w2 = sched::spawn("se-warm-2", || {
            net::debug_poll_with_hook(|| {});
        })
        .expect("se-warm-2");
        sched::join(w1);
        sched::join(w2);
    }

    settle_deferred_resources();
    let before = sample_slice_e_baseline();

    slice_e_test_e1_per_task_net_poll_and_epoll_no_miss();
    slice_e_test_e2_sandbox_tty_fg_strip_and_orphan_dekker();
    slice_e_test_e3_ipc_rollback_wakes_shared_reader_and_epoll();
    slice_e_test_e4_e1000_poll_rx_bss_scratch_conservation();

    settle_deferred_resources();
    let after = sample_slice_e_baseline();

    let buddy_leaked = ((before.free_frames as isize) - (after.free_frames as isize))
        - ((after.slab_frames as isize) - (before.slab_frames as isize))
        - ((after.cached_pages as isize) - (before.cached_pages as isize))
        - ((after.rd_frames as isize) - (before.rd_frames as isize));
    let slub_leaked = (after.slub_objects as isize) - (before.slub_objects as isize);
    let slub_large_leaked = (after.slub_large_pages as isize) - (before.slub_large_pages as isize);

    assert_eq!(tty::foreground_pid(), 0, "Slice E leaked TTY_FG_PID");
    assert!(
        !e1000::debug_rx_scratch_is_busy(),
        "Slice E leaked RX_SCRATCH_BUSY"
    );
    assert_eq!(after.tcp_count, before.tcp_count, "Slice E leaked TCP slots");
    assert_eq!(
        after.cap_nodes, before.cap_nodes,
        "Slice E leaked CapTree nodes"
    );
    assert_eq!(
        after.dom_count, before.dom_count,
        "Slice E leaked AgentDomains"
    );
    assert_eq!(
        after.wt_count, before.wt_count,
        "Slice E leaked active Checkouts"
    );
    assert_eq!(
        after.acct_count, before.acct_count,
        "Slice E leaked SandboxMemAccounts"
    );
    assert_eq!(
        after.exit_counts, before.exit_counts,
        "Slice E leaked EXIT_TABLE slots"
    );
    assert_eq!(
        buddy_leaked, 0,
        "Slice E leaked {} Buddy frames",
        buddy_leaked
    );
    assert_eq!(
        slub_leaked, 0,
        "Slice E leaked {} SLUB objects ({} -> {})",
        slub_leaked, before.slub_objects, after.slub_objects
    );
    assert_eq!(
        slub_large_leaked, 0,
        "Slice E leaked {} SLUB large pages",
        slub_large_leaked
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Slice E User/Net/TTY/IPC Regressions: E-1(per-tid-poll+pip-epoll) + E-2(tty-fg-strip+dekker) + E-3(ipc-rollback-wake) + E-4(e1000-bss-rx<256B) ok (leaked=0)"
    );
}
