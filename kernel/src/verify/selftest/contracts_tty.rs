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
    self, ECAPMODE, EINTR, test_epoll_ctl_in_domain, test_sandbox_allow_net,
    test_tcp_read_write_in_domain,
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

/// 阶段 2A 综合自检入口：验证四大 AI-Native 内核契约 + 内核交互式 TTY 行规则，零资源泄漏。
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

    let (pid, exit_code) =
        user::run_elf_and_wait("/bin/contract_demo.elf").expect("run /bin/contract_demo.elf");
    assert_eq!(
        exit_code, 0,
        "/bin/contract_demo.elf exited with non-zero status {}",
        exit_code
    );

    super::slice_b_audit::run_slice_b_audit_regressions();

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
