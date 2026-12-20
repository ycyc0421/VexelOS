//! Slice D 阶段二审计修复（`P1-1` 与 `P2-1`）确定性零泄漏回归自检套件。
//!
//! 覆盖项：
//! - `[P1-1]` 4 核 SMP `sys_fork` 并发撞上 `AgentDomain` `Closing` 窗口或 64 成员满额（含 `reaping_pids > 64` 扩展至 256 批次收割）时，
//!   被 `register_forked_member` 拒绝并 `mark_killed(-9)` 的在途出生子进程（持有 `ToolCall`/`Session` 页帧、管道写端与 `ext4` `MAP_SHARED`
//!   文件 `mmap` 钉扎）必须纳入 `reaping_pids` 同步等待直至 `UserProcess` 彻底析构：
//!   `close_and_reap_domain` 返回瞬间双层账本 `used_pages == 0`、管道 `writers == 0`、`ext4` 映射文件立即 `unlink` 成功（非 `EBUSY`），
//!   且 `Closing` 窗口被拒子进程准确计入 `receipt.orphans_reaped` 与 `RECEIPT_FLAG_ORPHANS_REAPED`；
//! - `[P2-1]` `arch::smp::should_stop_ap_boot_wait` 在 PIT 正常走字时严格保证完整 200-tick（2 秒）等待窗口（仅 PIT 停滞时按 1 亿次自旋兜底），
//!   `sched::start_multitasking` 对全部 `smp::ap_stack_info(c).is_some()` 的已拉起 AP 均已完成 `idle-c` 锁外预建绑定且离线预建 `idle-N`
//!   跨时钟滴答、`set_policy` 热切换与 `init_ap` 快路径 100% 零锁内分配与零副作用，以及 `ap_rust_main` 跨核 TLB Shootdown 序列号单调同步不变量。

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::agent::checkout;
use crate::agent::domain::{self, DOMAIN_FLAG_AUTO_REAP, DomainError};
use crate::agent::receipt::RECEIPT_FLAG_ORPHANS_REAPED;
use crate::arch::percpu::{self, MAX_CPUS};
use crate::arch::smp;
use crate::arch::syscall::UserEntryFrame;
use crate::drivers::block;
use crate::fs::page_cache;
use crate::fs::vfs::{self, VfsError};
use crate::fs;
use crate::kprintln;
use crate::mm::address_space::SandboxMemAccount;
use crate::mm::vma::VmaFlags;
use crate::mm::{buddy, slub};
use crate::sched;
use crate::sched::task::AgentRole;
use crate::user::cap::{self, CapRights, CapTable, FdTarget};
use crate::user::ipc::PipeEnd;
use crate::user::{self, UserProcess, elf, syscall, uaccess};

use super::build_synthetic_elf64;

#[inline(never)]
fn box_stdio_caps() -> alloc::boxed::Box<CapTable> {
    let mut slot = alloc::boxed::Box::<CapTable>::new_uninit();
    match CapTable::new_with_stdio() {
        Ok(caps) => {
            // SAFETY: `slot` points to valid, uniquely owned heap memory for `CapTable`;
            // writing directly into the heap pointer avoids a second 1024 B stack copy.
            unsafe {
                slot.as_mut_ptr().write(caps);
                slot.assume_init()
            }
        }
        Err(_) => panic!("slice_d CapTable"),
    }
}

#[inline(never)]
fn alloc_domain_user_proc(
    addr_space_slot: &mut Option<crate::mm::address_space::AddressSpace>,
    caps: alloc::boxed::Box<CapTable>,
    dom_id: u64,
) -> Arc<UserProcess> {
    let addr_space = addr_space_slot.take().expect("slice_d addr_space");
    Arc::new(UserProcess::new_full(
        0,
        addr_space,
        *caps,
        false,
        0,
        dom_id,
        None,
        None,
        Vec::new(),
    ))
}

/// 构造持有 `ToolCall` 私有页、管道写端能力 FD 与 `ext4` `MAP_SHARED` 活跃文件映射钉扎的 `UserProcess` 与初始入口帧。
#[inline(never)]
fn build_pinned_domain_user_proc(
    elf_img: &[u8],
    tool_acct: &Arc<SandboxMemAccount>,
    dom_id: u64,
    pipe_w: &PipeEnd,
    mmap_path_nul: &[u8],
) -> (Arc<UserProcess>, crate::mm::addr::PhysAddr, u16, UserEntryFrame) {
    assert_eq!(
        mmap_path_nul.last().copied(),
        Some(0),
        "mmap_path_nul must be NUL-terminated"
    );
    let mut loaded = elf::load_elf64_into(elf_img, Arc::clone(tool_acct), true, &[], &[])
        .expect("slice_d load_elf64_into");
    let scratch_va = loaded
        .address_space
        .alloc_anon_vma(4096, VmaFlags::READ | VmaFlags::WRITE, "sd.p11.priv")
        .expect("slice_d alloc_anon_vma");
    loaded
        .address_space
        .populate_private_page(scratch_va, b"slice-d-p11-quota-pin", true)
        .expect("slice_d populate_private_page");

    let pml4 = loaded.address_space.pml4_phys();
    let pcid = loaded.address_space.pcid();
    let entry_rip = loaded.entry_rip;
    let user_rsp = loaded.user_rsp;
    let mut as_slot = Some(loaded.address_space);
    let proc = alloc_domain_user_proc(&mut as_slot, box_stdio_caps(), dom_id);

    {
        let pw_tok =
            cap::create_root_token(CapRights::WRITE | CapRights::STAT).expect("slice_d pw_tok");
        let mut caps = proc.cap_table.lock();
        let pw_fd = caps.reserve_fd().expect("slice_d reserve pw_fd");
        caps.commit_reserved_fd(pw_fd, pw_tok, FdTarget::Pipe(pipe_w.clone()));
    }

    uaccess::copy_to_user(&proc.address_space, scratch_va + 128, mmap_path_nul)
        .expect("slice_d copy mmap path");
    let fd = syscall::test_sys_open(&proc, scratch_va + 128, 0, 0);
    assert!(fd >= 0, "slice_d test_sys_open mmap target failed: {}", fd);
    let mapped_va = syscall::test_sys_mmap_file(
        &proc,
        fd as u64,
        0,
        4096,
        1, // PROT_READ
        1, // MAP_SHARED（增加 ext4 mmap_active_inodes 钉扎计数）
    );
    assert!(mapped_va > 0, "slice_d test_sys_mmap_file failed: {}", mapped_va);
    assert_eq!(syscall::test_sys_close(&proc, fd as u64), 0);

    let mut frame = UserEntryFrame::default();
    frame.rcx = entry_rip;
    frame.r11 = 0x0202;
    frame.user_rsp = user_rsp;

    (proc, pml4, pcid, frame)
}

/// `[P1-1]` 确定性回归子项 A：
/// 域处于 `DomainState::Closing` 窗口时，已在锁外完成地址空间/FD/`ext4` `mmap` 克隆的子进程进入
/// `spawn_user_task_with_role_and_hook` 被 `register_forked_member` 拒绝并 `mark_killed(-9)`；
/// 验证 `close_and_reap_domain` 严格阻塞等待直至该被拒子进程退出且 `UserProcess` 引用彻底归零析构，
/// 返回瞬间 `ToolCall`/`Session` `used_pages == 0`、管道 `writers == 0`、`ext4` 文件立即 `unlink`（非 `EBUSY`），
/// 且 `receipt.orphans_reaped` 精确计入该 `Closing` 窗口内被拒强杀的子进程。
#[inline(never)]
fn slice_d_test_p1_1_closing_window_rejected_child_reap() {
    // spin_elf: 循环执行 SYS_YIELD(24)
    let spin_elf = build_synthetic_elf64(&[0xb8, 0x18, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xeb, 0xf7]);
    let mmap_path = "/mnt/ext4/.slice_d_p11_closing.bin";
    let mmap_path_nul = b"/mnt/ext4/.slice_d_p11_closing.bin\0";
    let seed = alloc::vec![0x5Au8; 4096];
    vfs::write_all(mmap_path, &seed).expect("sd p11a write mmap seed");

    let me = sched::current_tid();
    let sess = Arc::new(SandboxMemAccount::new_unlimited());
    SandboxMemAccount::register(&sess);
    assert_eq!(sess.tighten_quota(64), Ok(64));

    let dom_id =
        domain::create_domain(me, &sess, 0, 48, DOMAIN_FLAG_AUTO_REAP).expect("sd p11a create_domain");
    let tool_acct = domain::debug_domain_mem_account(dom_id).expect("sd p11a tool_acct");
    let (pipe_r, pipe_w) = PipeEnd::new_pair();

    // 1. 登记合成根进程 + 1 个真实 Ring 3 持续运行成员 M1，随后触发根进程退出使域确定性进入 DomainState::Closing
    let synthetic_root_pid: u32 = 45_001;
    let _ = domain::enter_domain(dom_id, synthetic_root_pid, |_| true)
        .expect("sd p11a enter synthetic root");

    let (m1_proc, m1_pml4, m1_pcid, m1_frame) =
        build_pinned_domain_user_proc(&spin_elf, &tool_acct, dom_id, &pipe_w, mmap_path_nul);
    sched::spawn_user_task_with_role_and_hook(
        "sd-p11-m1",
        m1_pml4,
        m1_pcid,
        m1_proc,
        m1_frame,
        AgentRole::Worker,
        |tid| {
            assert!(
                domain::register_forked_member(dom_id, tid),
                "M1 must be accepted while domain is Active"
            );
        },
    )
    .expect("sd p11a spawn M1");

    // 预先在锁外构造已通过早期 check_fork_allowed 克隆完毕的在途子进程 G（持有 ToolCall 页、管道写端与 ext4 mmap）
    let (g_proc, g_pml4, g_pcid, g_frame) =
        build_pinned_domain_user_proc(&spin_elf, &tool_acct, dom_id, &pipe_w, mmap_path_nul);
    drop(pipe_w);

    assert_eq!(
        vfs::unlink(mmap_path),
        Err(VfsError::Busy),
        "ext4 mmap file must be pinned (EBUSY) while M1 and in-flight G exist"
    );

    // 合成根进程退出触发 DOMAIN_FLAG_AUTO_REAP：强杀 M1（orphans_reaped = 1）并将域状态锁定为 DomainState::Closing
    domain::on_process_exit(synthetic_root_pid, 0);
    assert_eq!(
        domain::check_fork_allowed(dom_id),
        Err(DomainError::Closing),
        "domain must deterministically enter DomainState::Closing after AUTO_REAP root exit"
    );

    // 2. 在 DomainState::Closing 窗口内让在途子进程 G 进入 spawn_user_task_with_role_and_hook：
    //    register_forked_member 必须拒绝 G 并将其压入 reaping_pids，同时计入 orphans_reaped (+1 -> 2)
    let rejected_in_hook = Arc::new(AtomicBool::new(false));
    let rej_flag = Arc::clone(&rejected_in_hook);
    let g_for_hook = Arc::clone(&g_proc);
    let g_hold_for_tail = Arc::clone(&g_proc);
    drop(g_proc);

    sched::spawn_user_task_with_role_and_hook(
        "sd-p11-rejected-closing",
        g_pml4,
        g_pcid,
        Arc::clone(&g_hold_for_tail),
        g_frame,
        AgentRole::Worker,
        move |tid| {
            let accepted = domain::register_forked_member(dom_id, tid);
            assert!(
                !accepted,
                "in-flight child G must be rejected when domain is in Closing state"
            );
            rej_flag.store(true, Ordering::Release);
            g_for_hook.mark_killed(-9);
        },
    )
    .expect("sd p11a spawn rejected child G");
    assert!(rejected_in_hook.load(Ordering::Acquire));
    assert!(
        domain::debug_domain_reaping_len(dom_id).unwrap_or(0) >= 1,
        "rejected Closing child G must be tracked in dom.reaping_pids"
    );

    // 后台线程模拟跨核父进程 sys_fork 栈尾 / 延迟回收持有 G 的 Arc<UserProcess> 2 个 tick：
    // 若未修复 P1-1，close_and_reap_domain 会在 M1 退出后立刻提前返回（此时 tail_released 仍为 false）！
    let tail_released = Arc::new(AtomicBool::new(false));
    let tail_flag = Arc::clone(&tail_released);
    let holder_tid = sched::spawn("sd-p11-tail-hold", move || {
        sched::sleep_ticks(2);
        tail_flag.store(true, Ordering::Release);
        drop(g_hold_for_tail);
    })
    .expect("sd p11a spawn holder");

    let rcpt = domain::close_and_reap_domain(dom_id, me, false).expect("sd p11a close_and_reap_domain");

    assert!(
        tail_released.load(Ordering::Acquire),
        "P1-1: close_and_reap_domain returned prematurely before rejected child UserProcess finished dropping"
    );
    assert_eq!(
        domain::debug_domain_reaping_len(dom_id),
        Some(0),
        "P1-1: reaping_pids must be completely drained on CLOSE return"
    );
    assert_eq!(
        tool_acct.used_pages(),
        0,
        "P1-1: ToolCall used_pages must be 0 immediately upon CLOSE return"
    );
    assert_eq!(
        sess.used_pages(),
        0,
        "P1-1: Session used_pages must be 0 immediately upon CLOSE return"
    );
    assert!(
        !pipe_r.core_handle().has_open_end(true),
        "P1-1: pipe writers must be 0 immediately upon CLOSE return"
    );
    assert_eq!(
        vfs::unlink(mmap_path),
        Ok(()),
        "P1-1: ext4 mmap file must unlink immediately without EBUSY upon CLOSE return"
    );
    assert_eq!(
        rcpt.orphans_reaped, 2,
        "P1-1: ExecutionReceipt.orphans_reaped must count both AUTO_REAP M1 (1) and Closing-rejected child G (+1 = 2)"
    );
    assert_ne!(
        rcpt.flags & RECEIPT_FLAG_ORPHANS_REAPED,
        0,
        "P1-1: RECEIPT_FLAG_ORPHANS_REAPED must be set"
    );

    sched::join(holder_tid);
    drop(pipe_r);
    drop(tool_acct);
    domain::destroy_domain(dom_id, me).expect("sd p11a destroy_domain");
    drop(sess);
}

/// `[P1-1]` 确定性回归子项 B：
/// 域处于 `DomainState::Active` 但已满 `MAX_DOMAIN_MEMBERS (64)` 时，并发越过早期预检的子进程在
/// `register_forked_member` 被拒，且当 `reaping_pids` 同时累积超过 64 项（验证 `PID_MAP_CAP = 256` 容量扩展
/// 及 `reap_domain_internal` 64 项局部栈缓冲分批收割无越界 Panic）时，紧随其后的 `close_and_reap_domain`
/// 依然完整等待第 65/66 个被拒子进程析构并使全部资源在返回瞬间归零。
#[inline(never)]
fn slice_d_test_p1_1_full64_and_256_reaping_batch_close() {
    let spin_elf = build_synthetic_elf64(&[0xb8, 0x18, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xeb, 0xf7]);
    let mmap_path = "/mnt/ext4/.slice_d_p11_full64.bin";
    let mmap_path_nul = b"/mnt/ext4/.slice_d_p11_full64.bin\0";
    let seed = alloc::vec![0xC3u8; 4096];
    vfs::write_all(mmap_path, &seed).expect("sd p11b write mmap seed");

    let me = sched::current_tid();
    let sess = Arc::new(SandboxMemAccount::new_unlimited());
    SandboxMemAccount::register(&sess);
    assert_eq!(sess.tighten_quota(96), Ok(96));

    let dom_id = domain::create_domain(me, &sess, 0, 64, 0).expect("sd p11b create_domain");
    let tool_acct = domain::debug_domain_mem_account(dom_id).expect("sd p11b tool_acct");
    let (pipe_r, pipe_w) = PipeEnd::new_pair();

    // 1. 填入 63 个合成成员 + 1 个真实 Ring 3 成员达到 64 满额（保持 DomainState::Active）
    for i in 0..63u32 {
        assert!(domain::register_forked_member(dom_id, 50_000 + i));
    }
    let (m_proc, m_pml4, m_pcid, m_frame) =
        build_pinned_domain_user_proc(&spin_elf, &tool_acct, dom_id, &pipe_w, mmap_path_nul);
    sched::spawn_user_task_with_role_and_hook(
        "sd-p11-64th",
        m_pml4,
        m_pcid,
        m_proc,
        m_frame,
        AgentRole::Worker,
        |tid| {
            assert!(
                domain::register_forked_member(dom_id, tid),
                "64th member must fill final MAX_DOMAIN_MEMBERS slot"
            );
        },
    )
    .expect("sd p11b spawn 64th");

    assert_eq!(
        domain::check_fork_allowed(dom_id),
        Err(DomainError::SlotsFull),
        "domain at 64 members must report SlotsFull"
    );

    // 2. 先压入 64 个合成被拒在途 PID 占满前 64 个 reaping_pids 槽位，再派生 2 个真实被拒子进程 G0、G1
    //    落入 reaping_pids[64] 与 reaping_pids[65]（reaping_len == 66 > 64）！
    for i in 0..64u32 {
        assert!(!domain::register_forked_member(dom_id, 60_000 + i));
    }
    assert_eq!(domain::debug_domain_reaping_len(dom_id), Some(64));

    let (g0_proc, g0_pml4, g0_pcid, g0_frame) =
        build_pinned_domain_user_proc(&spin_elf, &tool_acct, dom_id, &pipe_w, mmap_path_nul);
    let g0_hook = Arc::clone(&g0_proc);
    let g0_tail_hold = Arc::clone(&g0_proc);
    drop(g0_proc);
    sched::spawn_user_task_with_role_and_hook(
        "sd-p11-over65",
        g0_pml4,
        g0_pcid,
        Arc::clone(&g0_tail_hold),
        g0_frame,
        AgentRole::Worker,
        move |tid| {
            assert!(!domain::register_forked_member(dom_id, tid));
            g0_hook.mark_killed(-9);
        },
    )
    .expect("sd p11b spawn over65");

    let (g1_proc, g1_pml4, g1_pcid, g1_frame) =
        build_pinned_domain_user_proc(&spin_elf, &tool_acct, dom_id, &pipe_w, mmap_path_nul);
    drop(pipe_w);
    let g1_hook = Arc::clone(&g1_proc);
    let g1_tail_hold = Arc::clone(&g1_proc);
    drop(g1_proc);
    sched::spawn_user_task_with_role_and_hook(
        "sd-p11-over66",
        g1_pml4,
        g1_pcid,
        Arc::clone(&g1_tail_hold),
        g1_frame,
        AgentRole::Worker,
        move |tid| {
            assert!(!domain::register_forked_member(dom_id, tid));
            g1_hook.mark_killed(-9);
        },
    )
    .expect("sd p11b spawn over66");

    // 断言 PID_MAP_CAP (256) 成功接纳第 65、66 个 reaping_pids 而不溢出丢追踪
    assert_eq!(
        domain::debug_domain_reaping_len(dom_id),
        Some(66),
        "P1-1: reaping_pids must expand beyond 64 up to PID_MAP_CAP (256) without dropping entries"
    );

    let g1_dropped = Arc::new(AtomicBool::new(false));
    let g1_flag = Arc::clone(&g1_dropped);
    let cleaner_tid = sched::spawn("sd-p11-batch-clean", move || {
        sched::sleep_ticks(1);
        for i in 0..63u32 {
            domain::on_process_exit(50_000 + i, 0);
        }
        for i in 0..64u32 {
            domain::on_user_proc_dropped(dom_id, 60_000 + i);
        }
        sched::sleep_ticks(2);
        drop(g0_tail_hold);
        g1_flag.store(true, Ordering::Release);
        drop(g1_tail_hold);
    })
    .expect("sd p11b spawn cleaner");

    // 此时 reaping_len == 66 > 64：reap_domain_internal 首轮快照前 64 项（不越界 Panic），
    // 下一轮继续收割索引 64/65 处的真实被拒子进程直至 g1_tail_hold 释放完毕
    let _rcpt =
        domain::close_and_reap_domain(dom_id, me, true).expect("sd p11b close_and_reap_domain");

    assert!(
        g1_dropped.load(Ordering::Acquire),
        "P1-1: close_and_reap_domain must wait for 66th reaping_pid (G1) full UserProcess drop"
    );
    assert_eq!(domain::debug_domain_reaping_len(dom_id), Some(0));
    assert_eq!(tool_acct.used_pages(), 0, "P1-1 full64: ToolCall used_pages != 0");
    assert_eq!(sess.used_pages(), 0, "P1-1 full64: Session used_pages != 0");
    assert!(
        !pipe_r.core_handle().has_open_end(true),
        "P1-1 full64: pipe writers != 0"
    );
    assert_eq!(
        vfs::unlink(mmap_path),
        Ok(()),
        "P1-1 full64: ext4 mmap file unlink failed with EBUSY"
    );

    sched::join(cleaner_tid);
    drop(pipe_r);
    drop(tool_acct);
    domain::destroy_domain(dom_id, me).expect("sd p11b destroy_domain");
    drop(sess);
}

/// `[P1-1]` 回归子项 C：
/// 真实多核 Ring 3 `SYS_FORK` 并发派生风暴与 `close_and_reap_domain` 正面对撞压测（子进程经 `clone_cow`
/// 与 `clone_for_fork` 自动继承 `ToolCall` 页、管道写端与 `ext4` `MAP_SHARED` `inc_mmap_inode` 钉扎）。
#[inline(never)]
fn slice_d_test_p1_1_smp_real_ring3_fork_race() {
    // Ring 3 机器码（37 字节纯标量整数指令）：
    // 00: b8 39 00 00 00    mov eax, 57 (SYS_FORK)
    // 05: 0f 05             syscall
    // 07: 48 85 c0          test rax, rax
    // 0a: 74 09             jz +9 (0x15 child_exit)
    // 0c: b8 18 00 00 00    mov eax, 24 (SYS_YIELD)
    // 11: 0f 05             syscall
    // 13: eb eb             jmp -21 (0x00)
    // 15: b8 18 00 00 00    mov eax, 24 (SYS_YIELD)
    // 1a: 0f 05             syscall
    // 1c: b8 3c 00 00 00    mov eax, 60 (SYS_EXIT)
    // 21: 31 ff             xor edi, edi
    // 23: 0f 05             syscall
    let fork_loop_elf = build_synthetic_elf64(&[
        0xb8, 0x39, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x48, 0x85, 0xc0, 0x74, 0x09, 0xb8, 0x18, 0x00,
        0x00, 0x00, 0x0f, 0x05, 0xeb, 0xeb, 0xb8, 0x18, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xb8, 0x3c,
        0x00, 0x00, 0x00, 0x31, 0xff, 0x0f, 0x05,
    ]);

    let mmap_path = "/mnt/ext4/.slice_d_p11_forkrace.bin";
    let mmap_path_nul = b"/mnt/ext4/.slice_d_p11_forkrace.bin\0";
    let seed = alloc::vec![0x7Eu8; 4096];
    let me = sched::current_tid();

    for round in 0..3u32 {
        vfs::write_all(mmap_path, &seed).expect("sd p11c write mmap seed");

        let sess = Arc::new(SandboxMemAccount::new_unlimited());
        SandboxMemAccount::register(&sess);
        assert_eq!(sess.tighten_quota(192), Ok(192));
        let dom_id =
            domain::create_domain(me, &sess, 0, 128, DOMAIN_FLAG_AUTO_REAP).expect("sd p11c dom");
        let tool_acct = domain::debug_domain_mem_account(dom_id).expect("sd p11c tool_acct");
        let (pipe_r, pipe_w) = PipeEnd::new_pair();

        // 先在锁外构建全部 racer UserProcess，再统一入队启动（防止首个 racer 在他核狂 fork 抢光配额导致第二个构建失败）
        let mut racers = Vec::with_capacity(2);
        for _ in 0..2u32 {
            racers.push(build_pinned_domain_user_proc(
                &fork_loop_elf,
                &tool_acct,
                dom_id,
                &pipe_w,
                mmap_path_nul,
            ));
        }
        drop(pipe_w);
        for (proc, pml4, pcid, frame) in racers {
            let proc_hook = Arc::clone(&proc);
            sched::spawn_user_task_with_role_and_hook(
                "sd-fork-racer",
                pml4,
                pcid,
                proc,
                frame,
                AgentRole::Worker,
                move |tid| {
                    if !domain::register_forked_member(dom_id, tid) {
                        proc_hook.mark_killed(-9);
                    }
                },
            )
            .expect("sd p11c spawn fork racer");
        }

        sched::sleep_ticks(1);
        for _ in 0..(round + 1) {
            sched::yield_now();
        }

        let _rcpt = domain::close_and_reap_domain(dom_id, me, true).expect("sd p11c close");
        assert_eq!(
            domain::debug_domain_reaping_len(dom_id),
            Some(0),
            "P1-1 fork race round {}: reaping_pids not empty on CLOSE return",
            round
        );
        assert_eq!(
            tool_acct.used_pages(),
            0,
            "P1-1 fork race round {}: ToolCall used_pages != 0 on CLOSE return",
            round
        );
        assert_eq!(
            sess.used_pages(),
            0,
            "P1-1 fork race round {}: Session used_pages != 0 on CLOSE return",
            round
        );
        assert!(
            !pipe_r.core_handle().has_open_end(true),
            "P1-1 fork race round {}: pipe writers != 0 on CLOSE return",
            round
        );
        assert_eq!(
            vfs::unlink(mmap_path),
            Ok(()),
            "P1-1 fork race round {}: ext4 mmap unlink hit EBUSY on CLOSE return",
            round
        );

        drop(pipe_r);
        drop(tool_acct);
        domain::destroy_domain(dom_id, me).expect("sd p11c destroy_domain");
        drop(sess);
    }
}

fn smp_tlb_seq_probe_hook() {
    smp::poll_pending_tlb_shootdown();
    let cpu = percpu::current();
    let ack = cpu.tlb_ack_seq.load(Ordering::Acquire);
    let seq = smp::debug_shootdown_seq();
    assert!(
        ack <= seq,
        "CPU {} tlb_ack_seq ({}) exceeded global SHOOTDOWN_SEQ ({})",
        cpu.cpu_id,
        ack,
        seq
    );
}

/// `[P2-1]` 确定性回归测试：
/// 1. 校验 `arch::smp::should_stop_ap_boot_wait` 在 PIT 正常走字时绝不因 `100_000_000` 次快速自旋提前在 `< 200` ticks 跳出，
///    且在 PIT 异常停滞时于 `100_000_000` 次自旋确定性兜底跳出；
/// 2. 校验 `start_multitasking` 已为所有 `smp::ap_stack_info(c).is_some()` 的 AP 预绑定 `idle-c`（栈地址、`is_idle`、
///    `cpu_mask`、`PerCpu::idle_tid` 一一对齐且无动态 `GuardedStack` 重复分配），并通过离线槽位模拟验证锁外预分配 +
///    锁内零分配绑定跨策略热切换与滴答 100% 零副作用；
/// 3. 校验全在线核跨核 TLB Shootdown 序列号单调不回退与全量同步不变量。
#[inline(never)]
fn slice_d_test_p2_1_ap_boot_wait_prebound_idle_and_tlb_seq() {
    // 1. PIT 走字 vs PIT 停滞的等待超时谓词边界校验
    assert!(
        !smp::should_stop_ap_boot_wait(100, 135, 100_000_000),
        "P2-1: advancing PIT (35 < 200 ticks) must NOT time out early when spins reach 100M"
    );
    assert!(
        !smp::should_stop_ap_boot_wait(100, 299, 900_000_000),
        "P2-1: advancing PIT at 199 ticks must continue waiting up to full 200 ticks"
    );
    assert!(
        smp::should_stop_ap_boot_wait(100, 300, 1),
        "P2-1: advancing PIT reaching 200 ticks (~2s) must stop waiting"
    );
    assert!(
        !smp::should_stop_ap_boot_wait(100, 100, 99_999_999),
        "P2-1: stalled PIT below 100M spins must continue waiting"
    );
    assert!(
        smp::should_stop_ap_boot_wait(100, 100, 100_000_000),
        "P2-1: stalled PIT reaching 100M spins fallback must stop waiting"
    );

    // 2. 校验所有已分配核栈的 AP 均已在 start_multitasking 完成 idle-c 预绑定
    let total_cpus = smp::total_cpu_count().min(MAX_CPUS);
    for c in 1..total_cpus {
        if let Some((exp_top, exp_guard)) = smp::ap_stack_info(c) {
            let Some((idle_tid, top, guard, is_idle, mask)) = sched::debug_ap_idle_binding(c)
            else {
                panic!("P2-1: AP {} has ap_stack_info but missing prebound idle-{}", c, c);
            };
            assert!(idle_tid >= 2, "P2-1: AP {} idle_tid must be dynamic >= 2", c);
            assert_eq!(top, exp_top, "P2-1: AP {} idle stack_top mismatch", c);
            assert_eq!(guard, exp_guard, "P2-1: AP {} idle guard_va mismatch", c);
            assert!(is_idle, "P2-1: AP {} prebound task must have is_idle == true", c);
            assert_eq!(
                mask,
                1u16 << c,
                "P2-1: AP {} prebound idle cpu_mask mismatch",
                c
            );
            let pcpu = percpu::get(c).expect("P2-1: percpu slot");
            assert_eq!(
                pcpu.idle_tid.load(Ordering::Acquire),
                idle_tid,
                "P2-1: PerCpu[{}].idle_tid must match prebound idle_tid",
                c
            );
        }
    }

    // 确定性验证未上线晚到 AP 的锁外预分配 + 锁内零 SLUB/Buddy 分配绑定 + 三策略热切换零副作用
    assert!(
        sched::debug_verify_offline_ap_prebuild_zero_lock_alloc(),
        "P2-1: offline late-AP prebuilt idle-N zero-lock-alloc & hot-switch invariant check failed"
    );

    // 3. 验证单调 fetch_max 更新与跨全在线核 TLB Shootdown 序列号同步不变量
    let synth_ack = AtomicU64::new(42);
    synth_ack.fetch_max(39, Ordering::AcqRel);
    assert_eq!(
        synth_ack.load(Ordering::Acquire),
        42,
        "P2-1: fetch_max must never regress tlb_ack_seq when a newer IPI already advanced it"
    );
    synth_ack.fetch_max(45, Ordering::AcqRel);
    assert_eq!(synth_ack.load(Ordering::Acquire), 45);

    let seq_before = smp::debug_shootdown_seq();
    let mut prev_acks = [0u64; MAX_CPUS];
    for (c, slot) in prev_acks.iter_mut().enumerate().take(total_cpus) {
        if let Some(pcpu) = percpu::get(c)
            && pcpu.online.load(Ordering::Acquire)
        {
            let ack = pcpu.tlb_ack_seq.load(Ordering::Acquire);
            assert!(
                ack <= seq_before,
                "P2-1: CPU {} initial tlb_ack_seq ({}) > SHOOTDOWN_SEQ ({})",
                c,
                ack,
                seq_before
            );
            *slot = ack;
        }
    }

    for step in 0..4u64 {
        if step % 2 == 0 {
            smp::tlb_shootdown_all(true);
        } else {
            smp::tlb_shootdown_range(0, 0xFFFF_8000_0000_0000 + step * 4096, 2);
        }
        let visited = smp::run_on_all_aps_and_bsp(smp_tlb_seq_probe_hook);
        assert_eq!(visited, smp::online_cpu_count());

        let seq_now = smp::debug_shootdown_seq();
        for (c, prev_ack) in prev_acks.iter_mut().enumerate().take(total_cpus) {
            if let Some(pcpu) = percpu::get(c)
                && pcpu.online.load(Ordering::Acquire)
            {
                let ack_now = pcpu.tlb_ack_seq.load(Ordering::Acquire);
                assert!(
                    ack_now >= *prev_ack,
                    "P2-1: CPU {} tlb_ack_seq regressed ({} -> {})",
                    c,
                    *prev_ack,
                    ack_now
                );
                if smp::online_cpu_count() > 1 {
                    assert_eq!(
                        ack_now, seq_now,
                        "P2-1: online CPU {} tlb_ack_seq ({}) out of sync with SHOOTDOWN_SEQ ({})",
                        c, ack_now, seq_now
                    );
                }
                *prev_ack = ack_now;
            }
        }
    }
}

struct SliceDLeakBaseline {
    free_frames: usize,
    slab_frames: usize,
    slub_objects: usize,
    slub_large_pages: usize,
    cached_pages: usize,
    rd_frames: usize,
    dom_count: usize,
    cap_nodes: usize,
    acct_count: usize,
    wt_count: usize,
    mmap_inos: usize,
    exit_free: usize,
}

#[inline(never)]
fn sample_baseline() -> SliceDLeakBaseline {
    let b = buddy::stats();
    let s = slub::snapshot();
    let pc = page_cache::stats();
    SliceDLeakBaseline {
        free_frames: b.free_frames,
        slab_frames: b.slab_frames,
        slub_objects: s.total_active_objects,
        slub_large_pages: s.large_active_pages,
        cached_pages: pc.cached_pages,
        rd_frames: block::ramdisk_overlay_frames(),
        dom_count: domain::active_domain_count(),
        cap_nodes: cap::active_node_count(),
        acct_count: SandboxMemAccount::registered_count(),
        wt_count: checkout::telemetry().active_checkouts,
        mmap_inos: fs::mounted_ext4().map_or(0, |e| e.active_mmap_inodes_count()),
        exit_free: user::debug_exit_table_free_slots(),
    }
}

/// 运行 Slice D 全部回归自检（`P1-1` 与 `P2-1`）并严格校验全子系统零泄漏。
#[inline(never)]
pub fn run_slice_d_audit_regressions() {
    let _ = vfs::sync_all();
    sched::reap_exited();
    checkout::gc_drain();
    buddy::drain_deferred_refcount_releases();
    SandboxMemAccount::drain_deferred_vm_refunds();
    sched::sleep_ticks(1);
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    SandboxMemAccount::drain_deferred_vm_refunds();

    let before = sample_baseline();

    slice_d_test_p1_1_closing_window_rejected_child_reap();
    slice_d_test_p1_1_full64_and_256_reaping_batch_close();
    slice_d_test_p1_1_smp_real_ring3_fork_race();
    slice_d_test_p2_1_ap_boot_wait_prebound_idle_and_tlb_seq();

    let _ = vfs::sync_all();
    sched::reap_exited();
    checkout::gc_drain();
    for prefix in [
        "/mnt/ext4/.slice_d_p11_closing.bin",
        "/mnt/ext4/.slice_d_p11_full64.bin",
        "/mnt/ext4/.slice_d_p11_forkrace.bin",
    ] {
        checkout::clear_host_change_log_prefix(prefix);
    }
    buddy::drain_deferred_refcount_releases();
    SandboxMemAccount::drain_deferred_vm_refunds();
    sched::sleep_ticks(1);
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    SandboxMemAccount::drain_deferred_vm_refunds();

    let after = sample_baseline();
    let buddy_leaked = ((before.free_frames as isize) - (after.free_frames as isize))
        - ((after.slab_frames as isize) - (before.slab_frames as isize))
        - ((after.cached_pages as isize) - (before.cached_pages as isize))
        - ((after.rd_frames as isize) - (before.rd_frames as isize));
    let slub_leaked = (after.slub_objects as isize) - (before.slub_objects as isize);
    let slub_large_leaked = (after.slub_large_pages as isize) - (before.slub_large_pages as isize);

    assert_eq!(
        page_cache::mmap_pinned_pages(),
        0,
        "Slice D regressions leaked mmap_pinned_pages"
    );
    assert_eq!(
        after.mmap_inos, before.mmap_inos,
        "Slice D regressions leaked ext4 active_mmap_inodes"
    );
    assert_eq!(
        after.dom_count, before.dom_count,
        "Slice D regressions leaked active AgentDomains"
    );
    assert_eq!(
        after.cap_nodes, before.cap_nodes,
        "Slice D regressions leaked CapTree nodes"
    );
    assert_eq!(
        after.acct_count, before.acct_count,
        "Slice D regressions leaked registered SandboxMemAccounts"
    );
    assert_eq!(
        after.wt_count, before.wt_count,
        "Slice D regressions leaked active Checkouts"
    );
    assert_eq!(
        after.exit_free, before.exit_free,
        "Slice D regressions leaked EXIT_TABLE slots"
    );
    assert_eq!(
        buddy_leaked, 0,
        "Slice D regressions leaked {} Buddy frames",
        buddy_leaked
    );
    assert_eq!(
        slub_leaked, 0,
        "Slice D regressions leaked {} SLUB objects",
        slub_leaked
    );
    assert_eq!(
        slub_large_leaked, 0,
        "Slice D regressions leaked {} SLUB large pages",
        slub_large_leaked
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Slice D Stage 2 Multi-Core SMP, Scheduler & Domain Reaping Audit Regressions (P1-1, P2-1): buddy_leaked=0 slub_leaked=0 cap_leaked=0 domains=0"
    );
}
