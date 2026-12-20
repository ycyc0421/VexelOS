//! 阶段 2A 四大 AI-Native 内核契约与内核交互式 TTY 行规则全栈自检（`qemu-test`）。
//!
//! 覆盖：
//! 1. `Session -> ToolCall` 两级层级内存配额守恒、父上限拦截回滚与零漂移释放；
//! 2. `drivers/tty.rs` 规范模式行编辑（Backspace + `Enter`）、`EventPoll` (`EPOLLIN`) 阻塞唤醒、
//!    `Ctrl-C` (`-EINTR`)、`Ctrl-D` EOF 与非前台进程立即 EOF 不阻塞不变量；
//! 3. Ring 3 `/bin/contract_demo.elf` 端到端闭环（外化屏障透明 POSIX、`First-Commit-Wins`、
//!    层级配额 OOM 熔断、子域 4 核 SMP 原子收割防管道挂死、`ExecutionReceipt` 回执与 `Concord` 代数护栏），
//!    并严格校验 `active_domain_count == 0`、`buddy_leaked == 0`、`slub_leaked == 0`。

use alloc::sync::Arc;

use crate::agent::{checkout, domain, quota};
use crate::drivers::tty;
use crate::fs::layerfs::cas;
use crate::fs::vfs;
use crate::kprintln;
use crate::mm::address_space::{AddressSpace, SandboxMemAccount};
use crate::mm::vma::VmaFlags;
use crate::mm::{buddy, slub};
use crate::net::tcp::TcpHandle;
use crate::sched;
use crate::user::cap::{self, CapRights, CapTable, FdTarget, TcpSocketFd};
use crate::user::epoll::{self, EPOLL_CTL_ADD, EPOLLIN, EpollEvent, EventPoll};
use crate::user::ipc::{IpcChannelEnd, TransferredCap};
use crate::user::syscall::{
    self, ECAPMODE, EFAULT, EINTR, WT_OP_COMMIT, WT_OP_LOG, WT_OP_REWIND,
    test_epoll_ctl_in_domain, test_sandbox_allow_net, test_tcp_read_write_in_domain, test_wt_ctl,
};
use crate::user::{self, UserProcess, uaccess};

#[inline(never)]
fn test_hierarchical_quota_unit() {
    let session = Arc::new(SandboxMemAccount::new_unlimited());
    SandboxMemAccount::register(&session);
    assert_eq!(session.tighten_quota(10), Ok(10));

    // 子配额大于父配额必须被拒
    assert!(quota::derive_tool_account(&session, 11).is_err());
    // 合法派生 ToolCall 子账本 (limit=4 <= parent=10)
    let tool = quota::derive_tool_account(&session, 4).expect("derive tool quota");
    // 禁止第三级嵌套派生
    assert!(quota::derive_tool_account(&tool, 2).is_err());

    // 正常扣减 3 页 VM + 1 页 WT -> 子达上限 4，父同步计入 4
    assert!(tool.try_charge_vm(3).is_ok());
    assert!(tool.try_charge_wt(1).is_ok());
    assert_eq!(tool.used_pages(), 4);
    assert_eq!(tool.peak_pages(), 4);
    assert_eq!(session.used_pages(), 4);
    assert_eq!(session.vm_pages(), 3);
    assert_eq!(session.wt_mem_pages(), 1);

    // 再扣 1 页撞破子上限 -> 仅子拒绝，父仍可正常分配！
    assert!(tool.try_charge_vm(1).is_err());
    assert_eq!(tool.used_pages(), 4);
    assert_eq!(session.used_pages(), 4);
    assert!(session.try_charge_vm(4).is_ok());
    assert_eq!(session.used_pages(), 8);

    // 子释放 2 页后尝试扣 3 页 -> 撞破父上限 (8 - 2 + 3 = 9 <= 10 OK; 再试 2 页 -> 9 + 2 = 11 > 10 原子回滚双层!)
    tool.release_vm(2);
    assert_eq!(tool.used_pages(), 2);
    assert_eq!(session.used_pages(), 6);
    assert!(tool.try_charge_vm(2).is_ok()); // child=4, session=8
    tool.release_vm(2); // child=2, session=6
    assert!(session.try_charge_vm(3).is_ok()); // session=9
    // 此时 child=2(余2), session=9(余1)：child 请求 2 页会通过 child 检查但撞破 session 上限 -> 必须原子回滚 child!
    assert!(tool.try_charge_vm(2).is_err());
    assert_eq!(tool.used_pages(), 2, "child must roll back atomically on parent limit");
    assert_eq!(session.used_pages(), 9, "parent must remain unchanged on rollback");

    // 全部释放归零，验证 1:1 零漂移
    tool.release_vm(1);
    tool.release_wt(1);
    session.release_vm(7);
    assert_eq!(tool.used_pages(), 0);
    assert_eq!(tool.vm_pages(), 0);
    assert_eq!(tool.wt_mem_pages(), 0);
    assert_eq!(session.used_pages(), 0);
    assert_eq!(session.vm_pages(), 0);
    assert_eq!(session.wt_mem_pages(), 0);
    assert_eq!(tool.peak_pages(), 4);
    drop(tool);
    drop(session);
    SandboxMemAccount::drain_deferred_vm_refunds();

    // [P0-1] 回归测试：AddressSpace::adopt_mem_account 物理帧 PageMeta.account_id 重标与 charged_vm_pages 1:1 守恒
    // 场景 A：父 Session 未设限（独立 child_init 账本）-> 分配 2 页 + munmap 1 页 -> 切换至 ToolCall 子账本 -> 释放全归零
    {
        let sess_unlim = Arc::new(SandboxMemAccount::new_unlimited());
        SandboxMemAccount::register(&sess_unlim);
        let tool_a = quota::derive_tool_account(&sess_unlim, 4).expect("derive tool_a");
        let child_init = Arc::new(SandboxMemAccount::new_unlimited());
        SandboxMemAccount::register(&child_init);

        let mut as_a = AddressSpace::new_user_with_account(Arc::clone(&child_init), false)
            .expect("as_a");
        let va1 = as_a
            .alloc_anon_vma(4096, VmaFlags::READ | VmaFlags::WRITE, "p01.a1")
            .expect("va1");
        let va2 = as_a
            .alloc_anon_vma(4096, VmaFlags::READ | VmaFlags::WRITE, "p01.a2")
            .expect("va2");
        as_a.populate_private_page(va1, b"page1", true).expect("pop1");
        as_a.populate_private_page(va2, b"page2", true).expect("pop2");
        assert_eq!(child_init.used_pages(), 2);
        as_a.munmap_range(va2, 4096).expect("munmap va2");
        assert_eq!(child_init.used_pages(), 1);

        // 切换账本：仅 1 页存活独占帧应被重标并转移到 tool_a & sess_unlim，child_init 立即归零
        as_a.adopt_mem_account(Arc::clone(&tool_a)).expect("adopt tool_a");
        assert_eq!(child_init.used_pages(), 0, "old standalone account must be 0 after adopt");
        assert_eq!(tool_a.used_pages(), 1, "tool_a must charge exact 1 live page");
        assert_eq!(sess_unlim.used_pages(), 1, "parent session must charge exact 1 live page");

        drop(child_init);
        drop(as_a);
        buddy::drain_deferred_refcount_releases();
        SandboxMemAccount::drain_deferred_vm_refunds();
        assert_eq!(tool_a.used_pages(), 0, "tool_a must return to 0 on AddressSpace drop");
        assert_eq!(tool_a.vm_pages(), 0);
        assert_eq!(sess_unlim.used_pages(), 0, "parent session must return to 0 without leak");
        assert_eq!(sess_unlim.vm_pages(), 0);
        drop(tool_a);
        drop(sess_unlim);
    }

    // 场景 B：父 Session 已设硬限（且仅余 0 页余量！）-> 子共享父账本持有 1 页 -> 平移至 ToolCall 子账本 -> 释放全归零
    {
        let sess_lim = Arc::new(SandboxMemAccount::new_unlimited());
        SandboxMemAccount::register(&sess_lim);
        assert_eq!(sess_lim.tighten_quota(2), Ok(2));
        let tool_b = quota::derive_tool_account(&sess_lim, 2).expect("derive tool_b");

        let mut as_b = AddressSpace::new_user_with_account(Arc::clone(&sess_lim), false)
            .expect("as_b");
        let va = as_b
            .alloc_anon_vma(2 * 4096, VmaFlags::READ | VmaFlags::WRITE, "p01.b")
            .expect("va_b");
        as_b.populate_private_page(va, b"p1", true).expect("pop_b1");
        as_b.populate_private_page(va + 4096, b"p2", true).expect("pop_b2");
        assert_eq!(sess_lim.used_pages(), 2, "parent at full limit 2/2");

        // 父账本已满 2/2，但平移至其子账本 tool_b 净增为 0，必须成功且重标两页
        as_b.adopt_mem_account(Arc::clone(&tool_b)).expect("adopt tool_b at full parent");
        assert_eq!(tool_b.used_pages(), 2);
        assert_eq!(sess_lim.used_pages(), 2);

        drop(as_b);
        buddy::drain_deferred_refcount_releases();
        SandboxMemAccount::drain_deferred_vm_refunds();
        assert_eq!(tool_b.used_pages(), 0, "tool_b must return to 0 after drop");
        assert_eq!(tool_b.vm_pages(), 0);
        assert_eq!(sess_lim.used_pages(), 0, "sess_lim must return to 0 after drop");
        assert_eq!(sess_lim.vm_pages(), 0);
        drop(tool_b);
        drop(sess_lim);
    }

    // [P0-3] 回归测试：MAX_DOMAIN_MEMBERS (64) 溢出必须拒斥，绝不静默放行第 65 个成员逃逸收割
    {
        let sess = Arc::new(SandboxMemAccount::new_unlimited());
        let me = sched::current_tid();
        let dom_id = domain::create_domain(me, &sess, 0, 0, 0).expect("create cap test domain");
        for i in 0..64u32 {
            let fake_tid = 10_000 + i;
            assert!(
                domain::register_forked_member(dom_id, fake_tid),
                "member {} within 64 limit must succeed",
                i
            );
        }
        assert_eq!(
            domain::check_fork_allowed(dom_id),
            Err(domain::DomainError::SlotsFull),
            "check_fork_allowed must return SlotsFull at 64 members"
        );
        assert!(
            !domain::register_forked_member(dom_id, 20_000),
            "65th member must be rejected by register_forked_member"
        );
        for i in 0..64u32 {
            domain::on_process_exit(10_000 + i, 0);
        }
        domain::on_user_proc_dropped(dom_id, 20_000);
        domain::destroy_domain(dom_id, me).expect("destroy cap test domain");
        drop(sess);
    }
    SandboxMemAccount::drain_deferred_vm_refunds();
}

#[inline(never)]
fn test_kernel_tty_and_epoll() {
    tty::reset_for_test();

    let mut addr_space = AddressSpace::new_user().expect("tty test AddressSpace");
    let user_buf_va = addr_space
        .alloc_anon_vma(4096, VmaFlags::READ | VmaFlags::WRITE, "tty.test.buf")
        .expect("tty test anon vma");
    let ep_buf_va = addr_space
        .alloc_anon_vma(4096, VmaFlags::READ | VmaFlags::WRITE, "tty.test.ep")
        .expect("tty test epoll vma");
    let cap_table = CapTable::new_with_stdio().expect("tty test CapTable");
    let proc = UserProcess::new(0, addr_space, cap_table);
    let test_pid = sched::current_tid();
    proc.bind_pid(test_pid);

    let stdin_tok = {
        let tbl = proc.cap_table.lock();
        tbl.get(0).expect("fd 0").token_id
    };

    // 1. 非前台进程调用 SYS_READ(0) 必须立即返回 0 (EOF)，绝不阻塞
    assert_eq!(tty::foreground_pid(), 0);
    assert_eq!(tty::read_stdin(&proc, stdin_tok, user_buf_va, 64), 0);

    // 2. 获取前台 TTY 并通过 EventPoll 监视 fd=0 (EPOLLIN) + 后台注入带 Backspace 编辑的输入行
    assert!(tty::acquire_foreground(test_pid).is_ok());
    assert_eq!(tty::foreground_pid(), test_pid);

    let ep = EventPoll::new();
    let ep_tok = cap::create_root_token(CapRights::READ | CapRights::WRITE | CapRights::STAT)
        .expect("tty test epoll token");
    assert_eq!(
        ep.ctl(
            EPOLL_CTL_ADD,
            0,
            stdin_tok,
            Some(FdTarget::ConsoleStdin),
            EPOLLIN as u64,
            0x5454_5901,
        ),
        0
    );

    let inj_tid = sched::spawn("tty-inject-1", || {
        sched::sleep_ticks(2);
        // 注入 "helx<BS>lo\n"：验证规范模式 Backspace 删去 'x' 并经 Enter 提交 "hello\n"
        tty::inject_bytes_for_test(b"helx\x08lo\n");
    })
    .expect("spawn tty injector 1");

    let ready = ep.wait(&proc, ep_tok, ep_buf_va, 4, 2000);
    sched::join(inj_tid);
    assert_eq!(ready, 1, "epoll_wait must wake with 1 ready event for TTY stdin");

    let mut ev_raw = [0u8; core::mem::size_of::<EpollEvent>()];
    uaccess::copy_from_user(&proc.address_space, ep_buf_va, &mut ev_raw).expect("read epoll ev");
    let ev: EpollEvent =
        unsafe { core::ptr::read_unaligned(ev_raw.as_ptr() as *const EpollEvent) };
    assert_eq!(ev.events & EPOLLIN, EPOLLIN);
    assert_eq!(ev.data, 0x5454_5901);

    let n = tty::read_stdin(&proc, stdin_tok, user_buf_va, 64);
    assert_eq!(n, 6, "expected edited line 'hello\\n' (6 bytes)");
    let mut read_back = [0u8; 6];
    uaccess::copy_from_user(&proc.address_space, user_buf_va, &mut read_back).expect("read tty line");
    assert_eq!(&read_back, b"hello\n");

    // 3. 验证阻塞读取被 Ctrl-C (0x03) 干净唤醒并返回 -EINTR (-4)
    let inj_tid2 = sched::spawn("tty-inject-2", || {
        sched::sleep_ticks(2);
        tty::inject_bytes_for_test(b"partial\x03");
    })
    .expect("spawn tty injector 2");
    let intr_ret = tty::read_stdin(&proc, stdin_tok, user_buf_va, 64);
    sched::join(inj_tid2);
    assert_eq!(intr_ret, EINTR, "Ctrl-C must interrupt blocked TTY read with -EINTR");

    // 4. 验证 Ctrl-D (0x04) 空行提交返回干净 EOF (0)
    tty::inject_bytes_for_test(b"\x04");
    assert_eq!(tty::read_stdin(&proc, stdin_tok, user_buf_va, 64), 0);

    // 5. [P1-2] 前台隔离回归：前台由 test_pid 持有时，非前台进程不得通过 read_stdin/epoll 偷读缓冲或吞掉 Ctrl-C
    {
        let mut other_as = AddressSpace::new_user().expect("other tty AddressSpace");
        let other_buf_va = other_as
            .alloc_anon_vma(4096, VmaFlags::READ | VmaFlags::WRITE, "tty.other.buf")
            .expect("other tty buf");
        let other_caps = CapTable::new_with_stdio().expect("other CapTable");
        let other_proc = UserProcess::new(test_pid, other_as, other_caps);
        let other_pid = test_pid.wrapping_add(9000).max(1000);
        other_proc.bind_pid(other_pid);
        let other_tok = other_proc.cap_table.lock().get(0).expect("other fd 0").token_id;

        tty::inject_bytes_for_test(b"fg_only\n");
        assert_eq!(
            tty::epoll_readiness_for_pid(other_pid),
            0,
            "non-foreground process must see 0 epoll readiness"
        );
        assert_eq!(
            tty::read_stdin(&other_proc, other_tok, other_buf_va, 64),
            0,
            "non-foreground process must immediately get 0 without stealing fg input"
        );
        // 验证前台所有者仍完整读到 "fg_only\n"
        assert_eq!(tty::epoll_readiness_for_pid(test_pid), EPOLLIN);
        let fg_n = tty::read_stdin(&proc, stdin_tok, user_buf_va, 64);
        assert_eq!(fg_n, 8, "foreground input must remain intact");
        let mut fg_back = [0u8; 8];
        uaccess::copy_from_user(&proc.address_space, user_buf_va, &mut fg_back)
            .expect("read fg_only");
        assert_eq!(&fg_back, b"fg_only\n");

        // 注入 Ctrl-C：非前台读不能吞掉 intr_pending，前台读应收到 -EINTR
        tty::inject_bytes_for_test(b"\x03");
        assert_eq!(tty::epoll_readiness_for_pid(other_pid), 0);
        assert_eq!(tty::read_stdin(&other_proc, other_tok, other_buf_va, 64), 0);
        assert_eq!(tty::read_stdin(&proc, stdin_tok, user_buf_va, 64), EINTR);
        drop(other_proc);
    }

    // 6. 释放前台归属与令牌，确保零泄漏
    cap::release_token(ep_tok);
    drop(ep);
    tty::release_foreground_if_owner(test_pid);
    assert_eq!(tty::foreground_pid(), 0);
    tty::reset_for_test();
    drop(proc);
    let _ = epoll::EPOLLIN;
}

/// [P0-1] 回归测试：子域（`domain_id != 0`）全路径零网络强制封堵验证：
/// 1. 继承的 `TcpSocket` 调 `sys_tcp_read`/`sys_tcp_write`/`sys_epoll_ctl(ADD)` 全部返回 `ECAPMODE`；
/// 2. `SANDBOX_OP_ALLOW_NET_ENDPOINT` 返回 `ECAPMODE`；
/// 3. 经 `Cap-IPC` 向子域传递 `TcpSocket` 被 `recv_msg` 返回 `ECAPMODE` 且锁外干净释牌零泄漏；
/// 4. `CapTable::strip_tcp_sockets()` 剥离继承套接字零泄漏；
/// 5. 全部 5 次拦截均精确计入 `ExecutionReceipt.sec_denies >= 5`（`DOMAIN_REGISTRY.lock()` 零漏计）。
#[inline(never)]
fn test_domain_zero_net_tcp_containment() {
    let sess = Arc::new(SandboxMemAccount::new_unlimited());
    SandboxMemAccount::register(&sess);
    let me = sched::current_tid();
    let dom_id = domain::create_domain(me, &sess, 0, 0, 0).expect("p01-net create domain");

    let mut addr_space = AddressSpace::new_user().expect("p01-net AddressSpace");
    let buf_va = addr_space
        .alloc_anon_vma(4096, VmaFlags::READ | VmaFlags::WRITE, "p01.net.buf")
        .expect("p01-net buf");
    let fd_out_va = addr_space
        .alloc_anon_vma(4096, VmaFlags::READ | VmaFlags::WRITE, "p01.net.fdout")
        .expect("p01-net fdout");
    let cap_table = CapTable::new_with_stdio().expect("p01-net CapTable");
    let proc = UserProcess::new(me, addr_space, cap_table);
    let fake_pid = me.wrapping_add(12_000).max(2000);
    proc.bind_pid(fake_pid);

    let _ = domain::enter_domain(dom_id, fake_pid, |_| true).expect("p01-net enter_domain");
    assert!(proc.set_domain_id_once(dom_id));

    // 安装合成 TcpSocket FD 与 EventPoll FD（模拟 fork 继承的已打开套接字）
    let tcp_sock = Arc::new(TcpSocketFd::new(TcpHandle {
        slot: 255,
        generation: 0,
    }));
    let tcp_tok = cap::create_root_token(CapRights::READ | CapRights::WRITE | CapRights::STAT)
        .expect("p01-net tcp tok");
    let tcp_fd = {
        let mut tbl = proc.cap_table.lock();
        let fd = tbl.reserve_fd().expect("reserve tcp_fd");
        tbl.commit_reserved_fd(fd, tcp_tok, FdTarget::TcpSocket(Arc::clone(&tcp_sock)));
        fd
    };
    let ep_tok = cap::create_root_token(CapRights::READ | CapRights::WRITE | CapRights::STAT)
        .expect("p01-net ep tok");
    let ep_fd = {
        let mut tbl = proc.cap_table.lock();
        let fd = tbl.reserve_fd().expect("reserve ep_fd");
        tbl.commit_reserved_fd(fd, ep_tok, FdTarget::EventPoll(Arc::new(EventPoll::new())));
        fd
    };

    // 1. sys_tcp_read / sys_tcp_write 均被 ECAPMODE 拦截
    let (rd_rc, wr_rc) = test_tcp_read_write_in_domain(&proc, &tcp_sock, buf_va, 16);
    assert_eq!(rd_rc, ECAPMODE, "domain sys_tcp_read must fail with ECAPMODE");
    assert_eq!(wr_rc, ECAPMODE, "domain sys_tcp_write must fail with ECAPMODE");

    // 2. sys_epoll_ctl(ADD, tcp_fd) 被 ECAPMODE 拦截
    let ep_rc = test_epoll_ctl_in_domain(
        &proc,
        ep_fd as u64,
        EPOLL_CTL_ADD,
        tcp_fd as u64,
        EPOLLIN as u64,
        0x1234,
    );
    assert_eq!(ep_rc, ECAPMODE, "domain epoll_ctl on TcpSocket must fail with ECAPMODE");

    // 3. SANDBOX_OP_ALLOW_NET_ENDPOINT 被 ECAPMODE 拦截
    let allow_rc = test_sandbox_allow_net(&proc, 0x0A00_0202, 18080);
    assert_eq!(
        allow_rc, ECAPMODE,
        "domain SANDBOX_OP_ALLOW_NET_ENDPOINT must fail with ECAPMODE"
    );

    // 4. Cap-IPC 传入 TcpSocket 被 recv_msg 返回 ECAPMODE 且锁外干净释放
    let (tx_end, rx_end) = IpcChannelEnd::new_pair();
    let ipc_cap_tok = cap::create_root_token(CapRights::READ | CapRights::WRITE)
        .expect("p01-net ipc cap tok");
    let ipc_ch_tok = cap::create_root_token(CapRights::READ | CapRights::WRITE)
        .expect("p01-net ipc ch tok");
    assert_eq!(
        tx_end.send_msg(
            alloc::vec![b'P', b'0', b'1'],
            Some(TransferredCap::new(
                ipc_cap_tok,
                FdTarget::TcpSocket(Arc::clone(&tcp_sock)),
            )),
        ),
        Ok(3)
    );
    let ipc_rc = rx_end.recv_msg(&proc, ipc_ch_tok, buf_va, 32, fd_out_va, 100);
    assert_eq!(
        ipc_rc, ECAPMODE,
        "domain IPC recv of TcpSocket must fail with ECAPMODE"
    );
    cap::release_token(ipc_ch_tok);
    drop(tx_end);
    drop(rx_end);

    // 5. strip_tcp_sockets() 剥离全部 TcpSocket 句柄（模拟 DOMAIN_OP_ENTER 自动剥离）
    let stripped = proc.cap_table.lock().strip_tcp_sockets();
    assert_eq!(stripped.len(), 1, "strip_tcp_sockets must remove the 1 TcpSocket FD");
    assert!(proc.cap_table.lock().get(tcp_fd).is_none());
    drop(stripped);

    // 6. 核验 ExecutionReceipt.sec_denies 完整记录全部 5 次网络拦截
    let rcpt = domain::get_receipt(dom_id, me).expect("p01-net receipt");
    assert!(
        rcpt.sec_denies >= 5,
        "expected sec_denies >= 5 for P0-1 net blocks, got {}",
        rcpt.sec_denies
    );

    domain::on_process_exit(fake_pid, 0);
    domain::destroy_domain(dom_id, me).expect("p01-net destroy domain");
    drop(proc);
    drop(tcp_sock);
    drop(sess);
    let _ = syscall::ECAPMODE;
}

/// LayerFS 4 层核心引擎端到端回归自检：
/// 1. CAS 全局去重证明（跨双分支 + 多次提交写入相同 8 KiB，`active_blob_pages` 严格仅增 2 页且 `dedup_hits > 0`）；
/// 2. 完整时间线闭环（`branch -> write -> commit(c1) -> mutate -> commit(c2) -> branch(from c1) -> rewind(c1) ->
///    stale expected_gen rejected -> rewind(0) -> merge/discard + gc_drain`，`Session -> ToolCall` 与 CAS/Buddy/SLUB 全归零）；
/// 3. SHA-256 3-Way 同内容幂等收敛（`Theirs == Ours` 含同写与同删）及真正分歧冲突（`Conflict`）；
/// 4. 安全与边界门禁：`cap_mode` / `has_branch_ctx()` 下 `WT_OP_REWIND`/`WT_OP_COMMIT` 返 `ECAPMODE`，`WT_OP_LOG(0,4)` 返 `EFAULT`。
#[inline(never)]
fn test_layerfs_engine_regressions() {
    checkout::gc_drain();
    assert_eq!(cas::active_blob_count(), 0);
    assert_eq!(cas::active_blob_pages(), 0);

    let base = "/mnt/ext4/.lfs_reg_base";
    let _ = vfs::mkdir(base, 0o755);
    let seed_a = alloc::format!("{}/a.rs", base);
    let seed_b = alloc::format!("{}/b.rs", base);
    vfs::write_all(&seed_a, b"v0-seed-a\n").expect("lfs seed a.rs");
    vfs::write_all(&seed_b, b"v0-seed-b\n").expect("lfs seed b.rs");
    let _ = vfs::sync_all();

    // 1. CAS 全局去重证明 + Session -> ToolCall 两级配额零漂移闭环
    let session = Arc::new(SandboxMemAccount::new_unlimited());
    SandboxMemAccount::register(&session);
    assert_eq!(session.tighten_quota(32), Ok(32));
    let tool = quota::derive_tool_account(&session, 16).expect("lfs derive tool quota");

    let hits0 = cas::dedup_hits();
    let saved0 = cas::dedup_saved_pages();
    let wt1 = checkout::create_checkout("lfs_cas_1", base, Some(Arc::clone(&tool))).expect("lfs wt1");
    let wt2 = checkout::create_checkout("lfs_cas_2", base, Some(Arc::clone(&tool))).expect("lfs wt2");
    let payload_8k = alloc::vec![0xABu8; 8192]; // 2 页
    vfs::write_all("/wt/lfs_cas_1/dup.bin", &payload_8k).expect("wt1 write 8k");
    let c1 = checkout::commit_checkout(wt1, false).expect("wt1 commit c1");
    assert_eq!(cas::active_blob_pages(), 2, "first 8 KiB commit must hold exactly 2 CAS pages");
    vfs::write_all("/wt/lfs_cas_2/dup.bin", &payload_8k).expect("wt2 write same 8k");
    let _c2_other = checkout::commit_checkout(wt2, false).expect("wt2 commit same 8k");
    assert_eq!(cas::active_blob_pages(), 2, "cross-branch duplicate 8 KiB must still occupy only 2 CAS pages");
    // 同一分支再次写入完全相同内容并二次提交，也必须命中 CAS 去重
    vfs::write_all("/wt/lfs_cas_1/dup_copy.bin", &payload_8k).expect("wt1 write 2nd identical 8k");
    let _c1_dup = checkout::commit_checkout(wt1, false).expect("wt1 commit 2nd identical 8k");
    assert_eq!(cas::active_blob_pages(), 2, "multi-commit duplicate 8 KiB must remain 2 CAS pages");
    assert!(cas::dedup_hits() >= hits0 + 2, "CAS dedup_hits must increment on duplicate commits");
    assert!(cas::dedup_saved_pages() >= saved0 + 4, "CAS dedup_saved_pages must save >= 4 pages");
    let dedup_delta = cas::dedup_hits() - hits0;

    // 2. 完整时间线闭环：mutate -> commit(c2) -> branch(from c1) -> rewind(c1) -> Concord 拒陈旧写 -> rewind(0)
    let payload_mut = b"mutated-v2-content\n";
    vfs::write_all("/wt/lfs_cas_1/a.rs", payload_mut).expect("wt1 mutate a.rs");
    let c2 = checkout::commit_checkout(wt1, false).expect("wt1 commit c2");
    assert!(c2.commit_id > c1.commit_id);

    // 从历史提交 c1 直接分叉：必须看到 c1 的 dup.bin 与基线 a.rs（而非 c2 的 mutated-v2）
    let wt_from_c1 = checkout::branch_checkout_owned(wt1, "lfs_from_c1", c1.commit_id, Some(Arc::clone(&tool)), 0)
        .expect("branch from historical c1");
    assert_eq!(vfs::read_to_vec("/wt/lfs_from_c1/a.rs").expect("read c1 a.rs"), b"v0-seed-a\n");
    assert_eq!(vfs::read_to_vec("/wt/lfs_from_c1/dup.bin").expect("read c1 dup.bin"), payload_8k);

    // 在 rewind 前采样 Concord 代数，rewind(c1) 后推进单调代数必须拦截持旧 gen 的盲写
    let gen_before_rewind = checkout::effective_file_gen(wt1, "a.rs").expect("gen before rewind");
    let new_gen = checkout::rewind_checkout(wt1, c1.commit_id).expect("rewind wt1 to c1");
    assert!(new_gen > gen_before_rewind, "rewind must advance branch/file generation");
    assert_eq!(vfs::read_to_vec("/wt/lfs_cas_1/a.rs").expect("read a.rs after rewind(c1)"), b"v0-seed-a\n");
    assert!(vfs::stat("/wt/lfs_cas_1/dup_copy.bin").is_err(), "rewind(c1) must drop future dup_copy.bin");
    let (diffs_c1, _) = checkout::diff_checkout(wt1).expect("diff after rewind(c1)");
    assert!(diffs_c1.iter().any(|(t, p)| *t == 'A' && p == "dup.bin") && !diffs_c1.iter().any(|(_, p)| p == "a.rs"));
    assert_eq!(
        checkout::write_file_if_gen(wt1, "a.rs", gen_before_rewind, b"STALE", false),
        Err(checkout::CheckoutError::Conflict),
        "stale expected_gen after rewind must be rejected with Conflict"
    );

    // rewind(0) 回到干净基线 C_0：所有脏层与提交清空、diff 为空、log 为空
    let _ = checkout::rewind_checkout(wt1, 0).expect("rewind wt1 to baseline C_0");
    assert!(checkout::log_commits(wt1, 16).expect("log after rewind(0)").is_empty());
    assert!(checkout::diff_checkout(wt1).expect("diff after rewind(0)").0.is_empty());

    checkout::discard_checkout(wt_from_c1, None, true).expect("discard wt_from_c1");
    checkout::discard_checkout(wt2, None, true).expect("discard wt2");
    checkout::discard_checkout(wt1, None, true).expect("discard wt1");
    checkout::gc_drain();

    assert_eq!(cas::active_blob_count(), 0, "CAS active_blob_count must return to 0");
    assert_eq!(cas::active_blob_pages(), 0, "CAS active_blob_pages must return to 0");
    assert_eq!(checkout::telemetry().mem_tier_pages, 0, "MEM_TIER_USED_PAGES must return to 0");
    assert_eq!(tool.used_pages(), 0, "ToolCall quota used_pages must return to 0");
    assert_eq!(session.used_pages(), 0, "Session quota used_pages must return to 0");
    drop(tool);
    drop(session);

    // 3. SHA-256 3-Way 同内容幂等收敛（Theirs == Ours）vs 真正分歧冲突（Conflict）
    {
        let wt_conv = checkout::create_checkout("lfs_conv", base, None).expect("create lfs_conv");
        let wt_div = checkout::create_checkout("lfs_div", base, None).expect("create lfs_div");
        // 同内容修改收敛 + 同删除收敛（先在工作区白出删除，再由宿主并发删除同一文件）
        vfs::write_all(&seed_a, b"converged-identical-v2\n").expect("host write a.rs");
        vfs::write_all("/wt/lfs_conv/a.rs", b"converged-identical-v2\n").expect("wt write identical a.rs");
        checkout::unlink_in_checkout(wt_conv, "b.rs", false).expect("wt unlink b.rs");
        vfs::unlink(&seed_b).expect("host unlink b.rs");
        assert_eq!(
            checkout::apply_checkout(wt_conv),
            Ok(2),
            "SHA-256 3-way Theirs == Ours (same modify + same delete) must converge cleanly"
        );
        // 真正分歧必须中止并返回 Conflict
        vfs::write_all("/wt/lfs_div/a.rs", b"divergent-patch\n").expect("wt_div write divergent a.rs");
        assert_eq!(
            checkout::apply_checkout(wt_div),
            Err(checkout::CheckoutError::Conflict),
            "SHA-256 3-way genuine divergence must return CheckoutError::Conflict"
        );
        checkout::discard_checkout(wt_conv, None, true).expect("discard wt_conv");
        checkout::discard_checkout(wt_div, None, true).expect("discard wt_div");
        checkout::gc_drain();
    }

    // 4. 安全与边界门禁：cap_mode / BranchContext 下 WT_OP_REWIND & WT_OP_COMMIT 返 ECAPMODE；WT_OP_LOG(0,4) 返 EFAULT
    {
        let me = sched::current_tid();
        let wt_sec = checkout::create_checkout_owned("lfs_sec", base, None, me).expect("create lfs_sec");
        let cap_proc = UserProcess::new_with_lineage(
            0, AddressSpace::new_user().unwrap(), CapTable::new_with_stdio().unwrap(),
            true, wt_sec, alloc::vec::Vec::new(),
        );
        cap_proc.bind_pid(me);
        assert_eq!(test_wt_ctl(&cap_proc, wt_sec, WT_OP_REWIND, 0, 0, 0), ECAPMODE);
        assert_eq!(test_wt_ctl(&cap_proc, wt_sec, WT_OP_COMMIT, 0, 0, 0), ECAPMODE);
        assert_eq!(test_wt_ctl(&cap_proc, wt_sec, WT_OP_LOG, 0, 4, 0), EFAULT);
        assert_eq!(test_wt_ctl(&cap_proc, wt_sec, WT_OP_LOG, 0, 0, 0), 0);

        let br_proc = UserProcess::new_with_lineage(
            0, AddressSpace::new_user().unwrap(), CapTable::new_with_stdio().unwrap(),
            false, wt_sec, alloc::vec::Vec::new(),
        );
        br_proc.bind_pid(me);
        let br_ctx = crate::agent::branch::BranchContext::from_wt_id(wt_sec).expect("BranchContext from wt_sec");
        assert!(br_proc.bind_branch_ctx_once(br_ctx));
        assert_eq!(test_wt_ctl(&br_proc, wt_sec, WT_OP_REWIND, 0, 0, 0), ECAPMODE);
        assert_eq!(test_wt_ctl(&br_proc, wt_sec, WT_OP_COMMIT, 0, 0, 0), ECAPMODE);
        assert_eq!(test_wt_ctl(&br_proc, wt_sec, WT_OP_LOG, 0, 4, 0), EFAULT);

        drop(cap_proc);
        drop(br_proc);
        checkout::discard_checkout(wt_sec, None, true).expect("discard wt_sec");
        checkout::gc_drain();
    }

    let _ = vfs::unlink(&seed_a);
    let _ = vfs::unlink(&seed_b);
    let _ = vfs::unlink(base);
    checkout::clear_host_change_log_prefix(base);
    let _ = vfs::sync_all();

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m LayerFS 4-Layer Engine (CAS dedup + Timeline commit/branch/rewind/log + SHA-256 3-Way Idempotent Merge + ECAPMODE/EFAULT): dedup_hits=+{} cas_blobs=0 cas_pages=0 mem_tier=0",
        dedup_delta
    );
}

/// Phase 3B Carbon 审计 8 项缺陷定向内核回归（P1-1..P1-3 + P2-1..P2-3）。
#[inline(never)]
fn test_layerfs_carbon_audit_regressions() {
    checkout::gc_drain();
    assert_eq!(cas::active_blob_count(), 0);
    assert_eq!(cas::active_blob_pages(), 0);

    let base = "/mnt/ext4/.lfs_audit_reg";
    let _ = vfs::mkdir(base, 0o755);

    // 1. [P1-1] 嵌套目录重定向防僵尸复活（a -> b, unlink b/y/fy.rs & b/y, b/x -> b/y, commit & apply）
    {
        let wt = checkout::create_checkout("lfs_p1_1", base, None).expect("create lfs_p1_1");
        vfs::mkdir("/wt/lfs_p1_1/a", 0o755).expect("mkdir a");
        vfs::mkdir("/wt/lfs_p1_1/a/x", 0o755).expect("mkdir a/x");
        vfs::mkdir("/wt/lfs_p1_1/a/y", 0o755).expect("mkdir a/y");
        vfs::write_all("/wt/lfs_p1_1/a/x/fx.rs", b"fx-alive\n").expect("write fx.rs");
        vfs::write_all("/wt/lfs_p1_1/a/y/fy.rs", b"fy-deleted\n").expect("write fy.rs");
        let _c1 = checkout::commit_checkout(wt, false).expect("p1_1 commit c1");

        checkout::rename_in_checkout(wt, "a", "b", false).expect("rename a -> b");
        checkout::unlink_in_checkout(wt, "b/y/fy.rs", false).expect("unlink b/y/fy.rs");
        checkout::unlink_in_checkout(wt, "b/y", false).expect("unlink b/y");
        checkout::rename_in_checkout(wt, "b/x", "b/y", false).expect("rename b/x -> b/y");

        assert_eq!(
            vfs::stat("/wt/lfs_p1_1/b/y/fy.rs").err(),
            Some(vfs::VfsError::NotFound),
            "P1-1: b/y/fy.rs must be NotFound before c2"
        );
        let _c2 = checkout::commit_checkout(wt, false).expect("p1_1 commit c2");
        assert_eq!(
            vfs::stat("/wt/lfs_p1_1/b/y/fy.rs").err(),
            Some(vfs::VfsError::NotFound),
            "P1-1: deleted b/y/fy.rs must NOT resurrect after commit(c2)"
        );
        assert_eq!(
            vfs::read_to_vec("/wt/lfs_p1_1/b/y/fx.rs").expect("read b/y/fx.rs after c2"),
            b"fx-alive\n"
        );
        let _ = checkout::apply_checkout(wt).expect("p1_1 apply");

        let host_fx = alloc::format!("{}/b/y/fx.rs", base);
        let host_fy = alloc::format!("{}/b/y/fy.rs", base);
        let host_by = alloc::format!("{}/b/y", base);
        let host_b = alloc::format!("{}/b", base);
        assert_eq!(
            vfs::stat(&host_fy).err(),
            Some(vfs::VfsError::NotFound),
            "P1-1: deleted b/y/fy.rs must NOT appear on host ext4 after apply"
        );
        assert_eq!(vfs::read_to_vec(&host_fx).expect("read host b/y/fx.rs"), b"fx-alive\n");

        checkout::discard_checkout(wt, None, true).expect("discard lfs_p1_1");
        checkout::gc_drain();
        let _ = vfs::unlink(&host_fx);
        let _ = vfs::unlink(&host_by);
        let _ = vfs::unlink(&host_b);
    }

    // 2. [P1-2 & P2-1] 超限 truncate 保护未绑定账本与无限账本 peak_pages；紧配额基线 Copy-Up 严格受限且零漂移
    {
        // P2-1A: 未绑定账本超限 truncate 不得破坏 charged_pages
        let wt_unb = checkout::create_checkout("lfs_p2_1_unb", base, None).expect("create lfs_p2_1_unb");
        let one_page = alloc::vec![0x11u8; 4096];
        vfs::write_all("/wt/lfs_p2_1_unb/keep.bin", &one_page).expect("write keep.bin");
        assert_eq!(checkout::debug_ledger_and_logical_pages(wt_unb), Ok((1, 1)));
        assert_eq!(
            vfs::truncate("/wt/lfs_p2_1_unb/keep.bin", (u32::MAX as u64) * 4096),
            Err(vfs::VfsError::QuotaExceeded),
            "P2-1: u32::MAX-page truncate must fail with QuotaExceeded"
        );
        assert_eq!(
            vfs::truncate(
                "/wt/lfs_p2_1_unb/keep.bin",
                ((checkout::MEM_TIER_MAX_PAGES as u64) + 16) * 4096
            ),
            Err(vfs::VfsError::QuotaExceeded),
            "P2-1: >MEM_TIER_MAX_PAGES truncate must fail with QuotaExceeded"
        );
        assert_eq!(
            checkout::debug_ledger_and_logical_pages(wt_unb),
            Ok((1, 1)),
            "P2-1: unbound ledger charged_pages must stay 1 after failed truncate"
        );
        checkout::discard_checkout(wt_unb, None, true).expect("discard lfs_p2_1_unb");
        checkout::gc_drain();

        // P2-1B: 无限配额账本超限 truncate 不得虚假抬高 peak_pages
        let unlim = Arc::new(SandboxMemAccount::new_unlimited());
        SandboxMemAccount::register(&unlim);
        let wt_unl = checkout::create_checkout("lfs_p2_1_unl", base, Some(Arc::clone(&unlim)))
            .expect("create lfs_p2_1_unl");
        vfs::write_all("/wt/lfs_p2_1_unl/one.bin", &one_page).expect("write one.bin");
        let peak0 = unlim.peak_pages();
        assert_eq!(peak0, 1);
        assert_eq!(
            vfs::truncate(
                "/wt/lfs_p2_1_unl/one.bin",
                ((checkout::MEM_TIER_MAX_PAGES as u64) + 64) * 4096
            ),
            Err(vfs::VfsError::QuotaExceeded)
        );
        assert_eq!(
            unlim.peak_pages(),
            peak0,
            "P2-1: failed oversized truncate must not inflate unlimited account peak_pages"
        );
        assert_eq!(unlim.used_pages(), 1);
        assert_eq!(checkout::debug_ledger_and_logical_pages(wt_unl), Ok((1, 1)));
        checkout::discard_checkout(wt_unl, None, true).expect("discard lfs_p2_1_unl");
        checkout::gc_drain();
        assert_eq!(unlim.used_pages(), 0);
        drop(unlim);

        // P1-2: 紧配额基线 Copy-Up 严格受 SandboxMemAccount 硬拦截且 charged_pages == logical_pages
        let host_3p = alloc::format!("{}/cu_3p.bin", base);
        let host_2p = alloc::format!("{}/cu_2p.bin", base);
        let buf_3p = alloc::vec![0x33u8; 3 * 4096];
        let buf_2p = alloc::vec![0x22u8; 2 * 4096];
        vfs::write_all(&host_3p, &buf_3p).expect("seed cu_3p.bin");
        vfs::write_all(&host_2p, &buf_2p).expect("seed cu_2p.bin");
        let _ = vfs::sync_all();

        let tight = Arc::new(SandboxMemAccount::new_unlimited());
        SandboxMemAccount::register(&tight);
        assert_eq!(tight.tighten_quota(2), Ok(2));
        let wt_cu = checkout::create_checkout("lfs_p1_2_cu", base, Some(Arc::clone(&tight)))
            .expect("create lfs_p1_2_cu");
        assert_eq!(
            vfs::write_at("/wt/lfs_p1_2_cu/cu_3p.bin", 0, b"X"),
            Err(vfs::VfsError::QuotaExceeded),
            "P1-2: 3-page baseline Copy-Up must be denied under 2-page quota"
        );
        assert_eq!(checkout::debug_ledger_and_logical_pages(wt_cu), Ok((0, 0)));
        assert_eq!(tight.used_pages(), 0);

        assert_eq!(vfs::write_at("/wt/lfs_p1_2_cu/cu_2p.bin", 0, b"OK"), Ok(2));
        assert_eq!(checkout::debug_ledger_and_logical_pages(wt_cu), Ok((2, 2)));
        assert_eq!(tight.used_pages(), 2);
        assert_eq!(
            vfs::write_at("/wt/lfs_p1_2_cu/cu_2p.bin", 8192, b"OVER"),
            Err(vfs::VfsError::QuotaExceeded),
            "P1-2: write past 2-page quota must fail cleanly"
        );
        assert_eq!(checkout::debug_ledger_and_logical_pages(wt_cu), Ok((2, 2)));
        assert_eq!(tight.used_pages(), 2);

        checkout::discard_checkout(wt_cu, None, true).expect("discard lfs_p1_2_cu");
        checkout::gc_drain();
        assert_eq!(tight.used_pages(), 0);
        drop(tight);
        let _ = vfs::unlink(&host_3p);
        let _ = vfs::unlink(&host_2p);
    }

    // 3. [P1-3] 推满 64 个 Commit 后写入脏文件，commit(trim_oldest=false) 返 LimitExceeded 且脏内容与配额零损
    {
        let acct = Arc::new(SandboxMemAccount::new_unlimited());
        SandboxMemAccount::register(&acct);
        let wt_full = checkout::create_checkout("lfs_p1_3", base, Some(Arc::clone(&acct)))
            .expect("create lfs_p1_3");
        for _ in 0..checkout::MAX_COMMITS_PER_BRANCH {
            vfs::write_all("/wt/lfs_p1_3/seed.txt", b"dedup-commit-seed").expect("write seed.txt");
            let _ = checkout::commit_checkout(wt_full, false).expect("commit within 64 cap");
        }
        vfs::write_all("/wt/lfs_p1_3/dirty_keep.txt", b"must-survive-limit-exceeded")
            .expect("write dirty_keep.txt");
        let (chg0, log0) = checkout::debug_ledger_and_logical_pages(wt_full)
            .expect("ledger before limit-exceeded commit");
        assert_eq!(chg0 as usize, log0);
        assert_eq!(acct.used_pages(), chg0);
        assert!(log0 >= 2);

        assert_eq!(
            checkout::commit_checkout(wt_full, false).err(),
            Some(checkout::CheckoutError::LimitExceeded),
            "P1-3: 65th commit with trim_oldest=false must fail with LimitExceeded"
        );
        assert_eq!(
            vfs::read_to_vec("/wt/lfs_p1_3/dirty_keep.txt")
                .expect("P1-3: dirty file must remain intact after failed commit"),
            b"must-survive-limit-exceeded"
        );
        assert_eq!(
            checkout::debug_ledger_and_logical_pages(wt_full),
            Ok((chg0, log0)),
            "P1-3: failed commit must leave zero ledger drift"
        );
        assert_eq!(acct.used_pages(), chg0);

        assert_eq!(
            checkout::branch_checkout_owned(wt_full, "lfs_p1_3_fork", 0, None, 0),
            Err(checkout::CheckoutError::LimitExceeded),
            "P1-3: branch auto-commit on full history must fail with LimitExceeded"
        );
        assert_eq!(
            vfs::read_to_vec("/wt/lfs_p1_3/dirty_keep.txt")
                .expect("P1-3: dirty file must remain intact after failed branch"),
            b"must-survive-limit-exceeded"
        );
        assert_eq!(checkout::debug_ledger_and_logical_pages(wt_full), Ok((chg0, log0)));

        checkout::discard_checkout(wt_full, None, true).expect("discard lfs_p1_3");
        checkout::gc_drain();
        assert_eq!(acct.used_pages(), 0);
        drop(acct);
    }

    // 4. [P2-2] 常规文件跨 PathClass 重命名全对称拦截（Source -> Cache, Source <-> Local(false), Local(false) -> Cache）
    {
        let wt_ren = checkout::create_checkout("lfs_p2_2", base, None).expect("create lfs_p2_2");
        vfs::mkdir("/wt/lfs_p2_2/src", 0o755).expect("mkdir src");
        vfs::mkdir("/wt/lfs_p2_2/build", 0o755).expect("mkdir build");
        vfs::write_all("/wt/lfs_p2_2/src/lib.rs", b"pub fn ok() {}\n").expect("write src/lib.rs");
        vfs::write_all("/wt/lfs_p2_2/dev.local", b"local=1\n").expect("write dev.local");

        assert_eq!(
            checkout::rename_in_checkout(wt_ren, "src/lib.rs", "build/lib.rs", false),
            Err(checkout::CheckoutError::AccessDenied),
            "P2-2: Source -> Cache regular file rename must be denied"
        );
        assert_eq!(
            checkout::rename_in_checkout(wt_ren, "src/lib.rs", "src/lib.local", false),
            Err(checkout::CheckoutError::AccessDenied),
            "P2-2: Source -> Local(false) regular file rename must be denied"
        );
        assert_eq!(
            checkout::rename_in_checkout(wt_ren, "dev.local", "src/dev.rs", false),
            Err(checkout::CheckoutError::AccessDenied),
            "P2-2: Local(false) -> Source regular file rename must be denied"
        );
        assert_eq!(
            checkout::rename_in_checkout(wt_ren, "dev.local", "build/dev.o", false),
            Err(checkout::CheckoutError::AccessDenied),
            "P2-2: Local(false) -> Cache regular file rename must be denied"
        );
        assert_eq!(
            checkout::rename_in_checkout(wt_ren, "src/lib.rs", "src/mod.rs", false),
            Ok(()),
            "P2-2: same-class Source -> Source rename must remain allowed"
        );

        checkout::discard_checkout(wt_ren, None, true).expect("discard lfs_p2_2");
        checkout::gc_drain();
    }

    // 5. [P2-3] DOMAIN_OP_CLOSE 固化 frozen_diff 后，继续改写同一 wt_id 并 apply 不得篡改历史回执计数
    {
        let me = sched::current_tid();
        let sess = Arc::new(SandboxMemAccount::new_unlimited());
        SandboxMemAccount::register(&sess);
        let wt_dom = checkout::create_checkout("lfs_p2_3_dom", base, None).expect("create lfs_p2_3_dom");
        let dom_id = domain::create_domain(me, &sess, wt_dom, 16, 0).expect("create domain p2_3");

        vfs::write_all("/wt/lfs_p2_3_dom/from_dom.rs", b"dom-v1\n").expect("write from_dom.rs");
        let close_rec = domain::close_and_reap_domain(dom_id, me, false).expect("close domain p2_3");
        assert_eq!(close_rec.files_created, 1);
        assert_eq!(close_rec.files_modified, 0);
        assert_eq!(close_rec.files_deleted, 0);
        assert_eq!(close_rec.flags & crate::agent::receipt::RECEIPT_FLAG_COMMITTED, 0);

        // 子域已关闭后，协调器额外写入第二文件再 apply
        vfs::write_all("/wt/lfs_p2_3_dom/after_close.rs", b"coord-extra\n")
            .expect("write after_close.rs");
        assert_eq!(checkout::apply_checkout(wt_dom), Ok(2));

        let final_rec = domain::get_receipt(dom_id, me).expect("get receipt after apply");
        assert_ne!(
            final_rec.flags & crate::agent::receipt::RECEIPT_FLAG_COMMITTED,
            0,
            "P2-3: RECEIPT_FLAG_COMMITTED must be set after apply"
        );
        assert_eq!(
            (
                final_rec.files_created,
                final_rec.files_modified,
                final_rec.files_deleted,
                final_rec.branch_gen
            ),
            (
                close_rec.files_created,
                close_rec.files_modified,
                close_rec.files_deleted,
                close_rec.branch_gen
            ),
            "P2-3: closed domain frozen_diff must not be overwritten by post-close apply"
        );

        domain::destroy_domain(dom_id, me).expect("destroy domain p2_3");
        checkout::discard_checkout(wt_dom, None, true).expect("discard lfs_p2_3_dom");
        checkout::gc_drain();
        assert_eq!(sess.used_pages(), 0);
        drop(sess);
        let _ = vfs::unlink(&alloc::format!("{}/from_dom.rs", base));
        let _ = vfs::unlink(&alloc::format!("{}/after_close.rs", base));
    }

    let _ = vfs::unlink(base);
    checkout::clear_host_change_log_prefix(base);
    let _ = vfs::sync_all();

    assert_eq!(cas::active_blob_count(), 0);
    assert_eq!(cas::active_blob_pages(), 0);
    assert_eq!(checkout::telemetry().mem_tier_pages, 0);

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m LayerFS Carbon Audit Regressions (P1-1 nested redirect + P1-2/P2-1 quota/peak_pages + P1-3 full-commit preserve + P2-2 cross-class rename + P2-3 closed-domain receipt): cas=0 mem_tier=0"
    );
}

/// 阶段 2A 综合自检入口：验证四大 AI-Native 内核契约 + 内核交互式 TTY 行规则 + LayerFS 引擎回归，零资源泄漏。
pub fn test_stage2a_contracts_and_tty() {
    sched::reap_exited();
    checkout::gc_drain();
    buddy::drain_deferred_refcount_releases();
    SandboxMemAccount::drain_deferred_vm_refunds();
    sched::sleep_ticks(1);
    buddy::drain_deferred_refcount_releases();
    SandboxMemAccount::drain_deferred_vm_refunds();

    let b0 = buddy::stats();
    let s0 = slub::snapshot();
    let pc0 = crate::fs::page_cache::stats().cached_pages;
    let rd0 = crate::drivers::block::ramdisk_overlay_frames();

    test_hierarchical_quota_unit();
    test_kernel_tty_and_epoll();
    test_domain_zero_net_tcp_containment();
    test_layerfs_engine_regressions();
    test_layerfs_carbon_audit_regressions();

    let (pid, exit_code) =
        user::run_elf_and_wait("/bin/contract_demo.elf").expect("run /bin/contract_demo.elf");
    assert_eq!(
        exit_code, 0,
        "/bin/contract_demo.elf exited with non-zero status {}",
        exit_code
    );

    super::slice_b_audit::run_slice_b_audit_regressions();
    super::slice_d_audit::run_slice_d_audit_regressions();

    let _ = vfs::sync_all();
    sched::reap_exited();
    checkout::gc_drain();
    checkout::clear_host_change_log_prefix("/mnt/ext4/var");
    buddy::drain_deferred_refcount_releases();
    SandboxMemAccount::drain_deferred_vm_refunds();
    sched::sleep_ticks(1);
    buddy::drain_deferred_refcount_releases();
    SandboxMemAccount::drain_deferred_vm_refunds();

    assert_eq!(
        domain::active_domain_count(),
        0,
        "all AgentDomains must be destroyed with zero residue"
    );
    assert!(
        vfs::stat("/mnt/ext4/var/app.rs").is_err()
            && vfs::stat("/mnt/ext4/var/helper.rs").is_err()
            && vfs::stat("/mnt/ext4/var/.env").is_err(),
        "/mnt/ext4/var scratch files must be completely cleaned up"
    );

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
        "Stage 2A contracts + TTY leaked {} Buddy frames",
        buddy_leaked
    );
    assert_eq!(
        slub_leaked, 0,
        "Stage 2A contracts + TTY leaked {} SLUB objects",
        slub_leaked
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Stage 2A AI-Native Contracts & Interactive TTY (/bin/contract_demo.elf): pid={} exit=0 tty_epoll=ok domains=0 buddy_leaked=0 slub_leaked=0",
        pid
    );
}
