//! Slice B（AI-Native 工作区、自治域与 Capsicum 能力沙箱）阶段二全项回归自检套件（`qemu-test`）。
//!
//! 一一对应验证 6 项代码级审计修复：
//! - `[P1-1]`：`ECAPMODE` 下 `DOMAIN_OP_ENTER`/`CLOSE`/`RECEIPT`/`DESTROY`（及非绑定 `WRITE_IF_GEN`）拒绝且绝不篡改 `bound_wt_id`，
//!   `AddressSpace::adopt_mem_account` 有效配额单调不放宽（`8p -> 96p` 拒返 `EPERM` + `RoleEscalationDenied`，`Session -> ToolCall` 正常成功）；
//! - `[P1-2]`：4 核 SMP 并发子进程退出与父协调器 `DOMAIN_OP_CLOSE` 原子收割同步（`DomainProcDropGuard` 末尾字段顺序析构保证返回瞬间
//!   `ToolCall` 与 `Session` `used_pages == 0`、管道 `writers == 0`、被映射 `ext4` 文件可立即 `unlink` 非 `EBUSY`）；
//! - `[P1-3]`：`classify_path` 全路径分量子树单调性（`credentials/api_token.txt` 在 `BranchContext`/`cap_mode` 下触发 `EACCES` + `SECRET_DENY`；
//!   `conf.d/app.rs` 与 `config.local/s.rs` 在 Checkout 内修改/删除与 `apply` 无丢删、无假冲突）；
//! - `[P1-4]`：阻塞式 `sys_tcp_read` / 多块 `sys_tcp_write` 实时响应 `SYS_CAP_REVOKE`（`< 200ms` 即刻唤醒返回 `EREVOKED` 或部分写字节数，
//!   共享接收环 `0` 字节丢失，父进程仍可完整读出后续到达报文）；
//! - `[P2-1]`：`apply_checkout` 对宿主并发「文件换目录/新建同名目录」返回 `ECONFLICT` + 审计；合法「删目录内基线文件+删目录+建同名常规文件」
//!   成功落盘；`rename("old_dir", "new_dir")` + 原位重建同指纹 `"old_dir/file.rs"` 时宿主并发篡改或删除 `"old_dir/file.rs"` 精确拦截返回 `ECONFLICT`；
//! - `[P2-2]`：`sys_read`、`sys_write`（含控制台 512B 分块与 VFS 4KiB 堆分块）与 `sys_mmap_file`（`/wt` `MAP_PRIVATE`）端到端读写映射保真与全资源 0 泄漏。

use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI64, AtomicU64, Ordering};

use crate::agent::branch::BranchContext;
use crate::agent::checkout::{self, CheckoutError, PathClass};
use crate::agent::domain::{self, DOMAIN_FLAG_AUTO_REAP};
use crate::arch::pit;
use crate::arch::syscall::UserEntryFrame;
use crate::fs::vfs::{self, FileType, VfsError};
use crate::kprintln;
use crate::mm::address_space::{AddressSpace, SandboxMemAccount};
use crate::mm::vma::VmaFlags;
use crate::mm::{buddy, slub};
use crate::net::tcp;
use crate::sched;
use crate::sched::task::AgentRole;
use crate::user::cap::{self, CapRights, CapTable, FdTarget, TcpSocketFd};
use crate::user::elf;
use crate::user::ipc::PipeEnd;
use crate::user::syscall::{
    self, DOMAIN_OP_CLOSE, DOMAIN_OP_DESTROY, DOMAIN_OP_ENTER, DOMAIN_OP_RECEIPT,
    DOMAIN_OP_WRITE_IF_GEN, EACCES, ECAPMODE, EPERM, EREVOKED, GenWriteReq, WT_OP_OPEN,
};
use crate::user::{UserProcess, uaccess};

use super::build_synthetic_elf64;

fn read_vfs_bytes(path: &str) -> Vec<u8> {
    let mut out = alloc::vec![0u8; 256];
    let n = vfs::read_at(path, 0, &mut out).expect("read_vfs_bytes");
    out.truncate(n);
    out
}

#[inline(never)]
fn slice_b_test_p1_1_domain_capmode_and_quota() {
    let base_a = "/mnt/ext4/.slice_b_p11_a";
    let base_b = "/mnt/ext4/.slice_b_p11_b";
    let _ = vfs::mkdir(base_a, 0o755);
    let _ = vfs::mkdir(base_b, 0o755);
    vfs::write_all(&format!("{}/a.rs", base_a), b"fn a() {}\n").expect("p11 write a.rs");
    vfs::write_all(&format!("{}/b.rs", base_b), b"fn b() {}\n").expect("p11 write b.rs");

    let me = sched::current_tid();
    let wt_a = checkout::create_checkout_owned("sb_p11_a", base_a, None, me).expect("p11 wt_a");
    let wt_b = checkout::create_checkout_owned("sb_p11_b", base_b, None, me).expect("p11 wt_b");

    let sess_unlim = Arc::new(SandboxMemAccount::new_unlimited());
    SandboxMemAccount::register(&sess_unlim);
    let dom_b = domain::create_domain(me, &sess_unlim, wt_b, 16, 0).expect("p11 dom_b");

    // 1. ECAPMODE 沙箱（携带创建者血缘 me 且绑定在 wt_a）调用 ENTER/CLOSE/RECEIPT/DESTROY 及非绑定 WRITE_IF_GEN
    {
        let mut as_cap = AddressSpace::new_user().expect("p11 as_cap");
        let scratch_va = as_cap
            .alloc_anon_vma(4096, VmaFlags::READ | VmaFlags::WRITE, "p11.cap.scratch")
            .expect("p11 scratch_va");
        let caps = CapTable::new_with_stdio().expect("p11 caps");
        let proc_cap = UserProcess::new_with_lineage(0, as_cap, caps, true, wt_a, alloc::vec![me]);
        proc_cap.bind_pid(me.wrapping_add(30_001));

        let cm0 = cap::audit_stats().cap_mode_denials;
        assert_eq!(
            syscall::test_agent_domain(&proc_cap, DOMAIN_OP_ENTER, dom_b, 0, 0, 0),
            ECAPMODE,
            "cap_mode DOMAIN_OP_ENTER must return ECAPMODE"
        );
        assert_eq!(
            proc_cap.bound_wt_id(),
            wt_a,
            "cap_mode rejected ENTER must never overwrite bound_wt_id"
        );
        assert_eq!(proc_cap.domain_id(), 0);
        assert!(!proc_cap.has_branch_ctx());

        assert_eq!(
            syscall::test_agent_domain(&proc_cap, DOMAIN_OP_CLOSE, dom_b, 0, scratch_va, 0),
            ECAPMODE
        );
        assert_eq!(
            syscall::test_agent_domain(&proc_cap, DOMAIN_OP_RECEIPT, dom_b, scratch_va, 0, 0),
            ECAPMODE
        );
        assert_eq!(
            syscall::test_agent_domain(&proc_cap, DOMAIN_OP_DESTROY, dom_b, 0, 0, 0),
            ECAPMODE
        );
        assert_eq!(
            syscall::test_agent_domain(&proc_cap, DOMAIN_OP_WRITE_IF_GEN, 0, 0, 0, 0),
            ECAPMODE
        );
        assert_eq!(
            syscall::test_agent_domain(&proc_cap, DOMAIN_OP_WRITE_IF_GEN, wt_b, 0, 0, 0),
            ECAPMODE
        );
        assert_eq!(cap::audit_stats().cap_mode_denials, cm0 + 6);

        // 绑定 wt_a 的合法 Concord WRITE_IF_GEN 仍零误伤放行
        let gen_a = checkout::effective_file_gen(wt_a, "a.rs").expect("p11 gen_a");
        let path_va = scratch_va + 256;
        let data_va = scratch_va + 512;
        uaccess::copy_to_user(&proc_cap.address_space, path_va, b"a.rs\0").expect("p11 path");
        uaccess::copy_to_user(&proc_cap.address_space, data_va, b"fn a_ok() {}\n")
            .expect("p11 data");
        let req = GenWriteReq {
            path_ptr: path_va,
            data_ptr: data_va,
            data_len: 13,
            expected_gen: gen_a,
        };
        let req_bytes = unsafe {
            core::slice::from_raw_parts(
                (&req as *const GenWriteReq) as *const u8,
                core::mem::size_of::<GenWriteReq>(),
            )
        };
        uaccess::copy_to_user(&proc_cap.address_space, scratch_va, req_bytes).expect("p11 req");
        assert_eq!(
            syscall::test_agent_domain(&proc_cap, DOMAIN_OP_WRITE_IF_GEN, wt_a, scratch_va, 0, 0),
            13,
            "bound cap_mode Concord WRITE_IF_GEN must continue to succeed"
        );
    }

    // 2. 非 cap_mode 但已绑定 wt_a 的进程尝试 DOMAIN_OP_ENTER 切入绑定 wt_b 的域 -> EACCES 且回滚入域槽位
    {
        let as_rebind = AddressSpace::new_user().expect("p11 as_rebind");
        let caps = CapTable::new_with_stdio().expect("p11 caps_rebind");
        let proc_rebind =
            UserProcess::new_with_lineage(0, as_rebind, caps, false, wt_a, alloc::vec![me]);
        proc_rebind.bind_pid(me.wrapping_add(30_002));
        assert_eq!(
            syscall::test_agent_domain(&proc_rebind, DOMAIN_OP_ENTER, dom_b, 0, 0, 0),
            EACCES,
            "already bound wt_a process must not rebind to wt_b via DOMAIN_OP_ENTER"
        );
        assert_eq!(proc_rebind.bound_wt_id(), wt_a);
        assert_eq!(proc_rebind.domain_id(), 0);
    }

    // 3. 低配额（8 页）进程企图借 DOMAIN_OP_ENTER 进入高配额（96 页）自治域 -> EPERM + RoleEscalationDenied
    let dom_96 = domain::create_domain(me, &sess_unlim, 0, 96, 0).expect("p11 dom_96");
    {
        let acct_8 = Arc::new(SandboxMemAccount::new_unlimited());
        SandboxMemAccount::register(&acct_8);
        assert_eq!(acct_8.tighten_quota(8), Ok(8));
        let as_low =
            AddressSpace::new_user_with_account(Arc::clone(&acct_8), false).expect("p11 as_low");
        let caps = CapTable::new_with_stdio().expect("p11 caps_low");
        let proc_low =
            UserProcess::new_with_lineage(0, as_low, caps, false, 0, alloc::vec![me]);
        proc_low.bind_pid(me.wrapping_add(30_003));

        let role0 = cap::audit_stats().role_denials;
        assert_eq!(
            syscall::test_agent_domain(&proc_low, DOMAIN_OP_ENTER, dom_96, 0, 0, 0),
            EPERM,
            "entering 96-page domain from 8-page quota must fail with EPERM"
        );
        assert_eq!(cap::audit_stats().role_denials, role0 + 1);
        assert_eq!(proc_low.domain_id(), 0);
        assert_eq!(proc_low.mem_account().effective_quota_pages(), Some(8));
    }

    // 4. 正常 Session(128p) -> ToolCall(96p) 单调不放宽入域（new_eff=96 <= old_eff=128）100% 成功
    {
        let sess_128 = Arc::new(SandboxMemAccount::new_unlimited());
        SandboxMemAccount::register(&sess_128);
        assert_eq!(sess_128.tighten_quota(128), Ok(128));
        let dom_ok = domain::create_domain(me, &sess_128, wt_a, 96, 0).expect("p11 dom_ok");

        let as_ok =
            AddressSpace::new_user_with_account(Arc::clone(&sess_128), false).expect("p11 as_ok");
        let caps = CapTable::new_with_stdio().expect("p11 caps_ok");
        let proc_ok = UserProcess::new_with_lineage(0, as_ok, caps, false, wt_a, alloc::vec![me]);
        let ok_pid = me.wrapping_add(30_004);
        proc_ok.bind_pid(ok_pid);

        assert_eq!(
            syscall::test_agent_domain(&proc_ok, DOMAIN_OP_ENTER, dom_ok, 0, 0, 0),
            0,
            "Session(128p) -> ToolCall(96p) monotonic DOMAIN_OP_ENTER must succeed"
        );
        assert_eq!(proc_ok.domain_id(), dom_ok);
        assert_eq!(proc_ok.bound_wt_id(), wt_a);
        assert_eq!(proc_ok.mem_account().effective_quota_pages(), Some(96));

        domain::on_process_exit(ok_pid, 0);
        domain::destroy_domain(dom_ok, me).expect("p11 destroy dom_ok");
    }

    domain::destroy_domain(dom_96, me).expect("p11 destroy dom_96");
    domain::destroy_domain(dom_b, me).expect("p11 destroy dom_b");
    checkout::discard_checkout(wt_a, None, true).expect("p11 discard wt_a");
    checkout::discard_checkout(wt_b, None, true).expect("p11 discard wt_b");
    let _ = vfs::unlink(&format!("{}/a.rs", base_a));
    let _ = vfs::unlink(&format!("{}/b.rs", base_b));
    let _ = vfs::unlink(base_a);
    let _ = vfs::unlink(base_b);
}

#[inline(never)]
fn slice_b_test_p1_2_smp_domain_atomic_reap() {
    // 构造两份最小纯标量 Ring 3 ELF：
    // 1. exit_elf: 立即调用 SYS_EXIT(0)，在多核 AP 上触发 on_process_exit -> finish_user_exit 并发退出窗口；
    // 2. spin_elf: 循环调用 SYS_YIELD，保持活跃成员供 close_and_reap_domain 跨核 IPI 强杀。
    let exit_elf = build_synthetic_elf64(&[0xb8, 0x3c, 0x00, 0x00, 0x00, 0x31, 0xff, 0x0f, 0x05]);
    let spin_elf = build_synthetic_elf64(&[0xb8, 0x18, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xeb, 0xf7]);

    let mmap_path = "/mnt/ext4/.slice_b_p12_mmap.bin";
    let me = sched::current_tid();

    let mmap_seed = alloc::vec![0xA5u8; 4096];
    for round in 0..6u32 {
        vfs::write_all(mmap_path, &mmap_seed).expect("p12 create mmap file");

        let sess = Arc::new(SandboxMemAccount::new_unlimited());
        SandboxMemAccount::register(&sess);
        assert_eq!(sess.tighten_quota(64), Ok(64));
        let dom_id =
            domain::create_domain(me, &sess, 0, 48, DOMAIN_FLAG_AUTO_REAP).expect("p12 dom");
        let tool_acct = domain::debug_domain_mem_account(dom_id).expect("p12 tool_acct");

        let (pipe_r, pipe_w) = PipeEnd::new_pair();

        for idx in 0..3u32 {
            let img = if idx < 2 { &exit_elf } else { &spin_elf };
            let mut loaded = elf::load_elf64_into(img, Arc::clone(&tool_acct), true, &[], &[])
                .expect("p12 load_elf64_into");
            let extra_va = loaded
                .address_space
                .alloc_anon_vma(4096, VmaFlags::READ | VmaFlags::WRITE, "p12.extra")
                .expect("p12 extra_va");
            loaded
                .address_space
                .populate_private_page(extra_va, b"p12-smp-quota", true)
                .expect("p12 populate");

            let pml4 = loaded.address_space.pml4_phys();
            let pcid = loaded.address_space.pcid();
            let mut caps = CapTable::new_with_stdio().expect("p12 caps");
            let pw_tok =
                cap::create_root_token(CapRights::WRITE | CapRights::STAT).expect("p12 pw_tok");
            let pw_fd = caps.reserve_fd().expect("p12 reserve pw_fd");
            caps.commit_reserved_fd(pw_fd, pw_tok, FdTarget::Pipe(pipe_w.clone()));

            let proc = Arc::new(UserProcess::new_full(
                0,
                loaded.address_space,
                caps,
                false,
                0,
                dom_id,
                None,
                None,
                Vec::new(),
            ));

            // 通过真实 sys_open + sys_mmap_file 建立 ext4 活跃文件映射（置位 mmap_active_inodes）
            uaccess::copy_to_user(
                &proc.address_space,
                extra_va + 128,
                b"/mnt/ext4/.slice_b_p12_mmap.bin\0",
            )
            .expect("p12 copy mmap path");
            let f_fd = syscall::test_sys_open(&proc, extra_va + 128, 0, 0);
            assert!(f_fd >= 0, "p12 sys_open mmap file failed: {}", f_fd);
            let mapped_va = syscall::test_sys_mmap_file(
                &proc,
                f_fd as u64,
                0,
                4096,
                1, // PROT_READ
                1, // MAP_SHARED
            );
            assert!(mapped_va > 0, "p12 sys_mmap_file failed: {}", mapped_va);
            assert_eq!(syscall::test_sys_close(&proc, f_fd as u64), 0);

            // 验证映射存活期间宿主机 unlink 被 EBUSY 拦截
            if idx == 2 {
                assert_eq!(
                    vfs::unlink(mmap_path),
                    Err(VfsError::Busy),
                    "active domain mmap must hold ext4 EBUSY before reap"
                );
            }

            let mut frame = UserEntryFrame::default();
            frame.rcx = loaded.entry_rip;
            frame.r11 = 0x0202;
            frame.user_rsp = loaded.user_rsp;

            let proc_for_hook = Arc::clone(&proc);
            sched::spawn_user_task_with_role_and_hook(
                "p12-dom-worker",
                pml4,
                pcid,
                proc,
                frame,
                AgentRole::Worker,
                |tid| {
                    if !domain::register_forked_member(dom_id, tid) {
                        proc_for_hook.mark_killed(-9);
                    }
                },
            )
            .expect("p12 spawn_user_task");
        }
        drop(pipe_w);

        for _ in 0..(round % 3) {
            sched::yield_now();
        }

        let _rcpt =
            domain::close_and_reap_domain(dom_id, me, true).expect("p12 close_and_reap_domain");

        assert_eq!(
            tool_acct.used_pages(),
            0,
            "P1-2 round {}: ToolCall used_pages must be 0 immediately on CLOSE return",
            round
        );
        assert_eq!(
            sess.used_pages(),
            0,
            "P1-2 round {}: Session used_pages must be 0 immediately on CLOSE return",
            round
        );
        assert!(
            !pipe_r.core_handle().has_open_end(true),
            "P1-2 round {}: pipe writers must be 0 immediately on CLOSE return",
            round
        );
        assert_eq!(
            vfs::unlink(mmap_path),
            Ok(()),
            "P1-2 round {}: ext4 mmap file must unlink immediately without EBUSY on CLOSE return",
            round
        );

        drop(pipe_r);
        drop(tool_acct);
        domain::destroy_domain(dom_id, me).expect("p12 destroy_domain");
        drop(sess);
    }
}

#[inline(never)]
fn slice_b_test_p1_3_classify_path_monotonicity() {
    // 1. 子树单调性与优先级数学校验
    assert_eq!(
        checkout::classify_path("credentials"),
        PathClass::Local { is_secret: true }
    );
    assert_eq!(
        checkout::classify_path("credentials/api_token.txt"),
        PathClass::Local { is_secret: true }
    );
    assert_eq!(
        checkout::classify_path("credentials.prod/sub/key.txt"),
        PathClass::Local { is_secret: true }
    );
    assert_eq!(
        checkout::classify_path("certs.pem/root.crt"),
        PathClass::Local { is_secret: true }
    );
    assert_eq!(
        checkout::classify_path(".env.prod/db.txt"),
        PathClass::Local { is_secret: true }
    );
    assert_eq!(checkout::classify_path(".ssh/.DS_Store"), PathClass::Hidden);
    assert_eq!(checkout::classify_path("conf.d"), PathClass::Cache);
    assert_eq!(checkout::classify_path("conf.d/app.rs"), PathClass::Cache);
    assert_eq!(
        checkout::classify_path("config.local"),
        PathClass::Local { is_secret: false }
    );
    assert_eq!(
        checkout::classify_path("config.local/s.rs"),
        PathClass::Local { is_secret: false }
    );
    // 正常源码路径零误伤（*.key 仅匹配 .key 后缀，不误伤 src/key/ 等）
    assert_eq!(checkout::classify_path("src/key/mod.rs"), PathClass::Source);
    assert_eq!(checkout::classify_path("auth_key/lib.rs"), PathClass::Source);
    assert_eq!(checkout::classify_path(".env.example"), PathClass::Source);

    // 2. 受限 BranchContext / cap_mode 下 credentials/api_token.txt 强制 EACCES + SECRET_DENY，
    //    以及 conf.d/app.rs、config.local/s.rs 修改/删除与 apply 零丢删、零假冲突
    let base = "/mnt/ext4/.slice_b_p13";
    let _ = vfs::mkdir(base, 0o755);
    let _ = vfs::mkdir(&format!("{}/credentials", base), 0o700);
    let _ = vfs::mkdir(&format!("{}/conf.d", base), 0o755);
    let _ = vfs::mkdir(&format!("{}/config.local", base), 0o755);
    let _ = vfs::mkdir(&format!("{}/src", base), 0o755);
    let _ = vfs::mkdir(&format!("{}/src/key", base), 0o755);
    vfs::write_all(&format!("{}/credentials/api_token.txt", base), b"sk-live-secret")
        .expect("p13 write secret");
    vfs::write_all(&format!("{}/conf.d/app.rs", base), b"cache_v1\n").expect("p13 write conf.d");
    vfs::write_all(&format!("{}/config.local/s.rs", base), b"local_v1\n")
        .expect("p13 write config.local");
    vfs::write_all(&format!("{}/src/key/mod.rs", base), b"pub fn k() {}\n")
        .expect("p13 write src/key/mod.rs");
    vfs::write_all(&format!("{}/src/key/del.rs", base), b"pub fn d() {}\n")
        .expect("p13 write src/key/del.rs");

    let me = sched::current_tid();
    let wt_id = checkout::create_checkout_owned("sb_p13", base, None, me).expect("p13 wt_id");

    // 2a. BranchContext 标准 POSIX SYS_OPEN 与 cap_mode WT_OP_OPEN 双路径拦截 credentials/api_token.txt
    {
        let mut as_b = AddressSpace::new_user().expect("p13 as_b");
        let p_va = as_b
            .alloc_anon_vma(4096, VmaFlags::READ | VmaFlags::WRITE, "p13.paths")
            .expect("p13 p_va");
        let caps = CapTable::new_with_stdio().expect("p13 caps");
        let bctx = BranchContext::from_wt_id(wt_id).expect("p13 bctx");
        let proc_b = UserProcess::new_full(
            0,
            as_b,
            caps,
            false,
            wt_id,
            0,
            Some(bctx),
            None,
            alloc::vec![me],
        );
        proc_b.bind_pid(me.wrapping_add(30_101));
        uaccess::copy_to_user(
            &proc_b.address_space,
            p_va,
            b"credentials/api_token.txt\0",
        )
        .expect("p13 copy secret path");

        let sec0 = cap::audit_stats().secret_denials;
        assert_eq!(
            syscall::test_sys_open(&proc_b, p_va, 0, 0),
            EACCES,
            "BranchContext SYS_OPEN on credentials/api_token.txt must fail with EACCES"
        );
        assert_eq!(cap::audit_stats().secret_denials, sec0 + 1);

        proc_b.enter_cap_mode();
        assert_eq!(
            syscall::test_wt_ctl(&proc_b, wt_id, WT_OP_OPEN, p_va, 0, 0),
            EACCES,
            "cap_mode WT_OP_OPEN on credentials/api_token.txt must fail with EACCES"
        );
        assert_eq!(cap::audit_stats().secret_denials, sec0 + 2);
    }

    // 2b. Checkout 内修改/删除 conf.d/app.rs 与 config.local/s.rs，并修改/删除真实 Source 文件后 apply
    vfs::write_all("/wt/sb_p13/conf.d/app.rs", b"cache_v2\n").expect("p13 mod conf.d");
    assert_eq!(read_vfs_bytes("/wt/sb_p13/conf.d/app.rs"), b"cache_v2\n");
    checkout::unlink_in_checkout(wt_id, "config.local/s.rs", false).expect("p13 del config.local");
    assert!(vfs::stat("/wt/sb_p13/config.local/s.rs").is_err());
    vfs::write_all("/wt/sb_p13/config.local/s.rs", b"local_v2\n").expect("p13 recreate local");

    vfs::write_all("/wt/sb_p13/src/key/mod.rs", b"pub fn k2() {}\n").expect("p13 mod src");
    checkout::unlink_in_checkout(wt_id, "src/key/del.rs", false).expect("p13 del src");

    let (diffs, trunc) = checkout::diff_checkout(wt_id).expect("p13 diff");
    assert!(!trunc);
    assert_eq!(
        diffs,
        alloc::vec![
            ('D', alloc::string::String::from("src/key/del.rs")),
            ('M', alloc::string::String::from("src/key/mod.rs")),
        ]
    );
    assert_eq!(
        checkout::apply_checkout(wt_id),
        Ok(2),
        "apply must succeed cleanly without false ECONFLICT from conf.d/ or config.local/"
    );
    assert_eq!(
        read_vfs_bytes(&format!("{}/src/key/mod.rs", base)),
        b"pub fn k2() {}\n"
    );
    assert!(vfs::stat(&format!("{}/src/key/del.rs", base)).is_err());
    // Cache 与 Local 变更严格保留在工作区，未污染宿主机
    assert_eq!(
        read_vfs_bytes(&format!("{}/conf.d/app.rs", base)),
        b"cache_v1\n"
    );
    assert_eq!(
        read_vfs_bytes(&format!("{}/config.local/s.rs", base)),
        b"local_v1\n"
    );

    checkout::discard_checkout(wt_id, None, true).expect("p13 discard");
    let _ = vfs::unlink(&format!("{}/credentials/api_token.txt", base));
    let _ = vfs::unlink(&format!("{}/credentials", base));
    let _ = vfs::unlink(&format!("{}/conf.d/app.rs", base));
    let _ = vfs::unlink(&format!("{}/conf.d", base));
    let _ = vfs::unlink(&format!("{}/config.local/s.rs", base));
    let _ = vfs::unlink(&format!("{}/config.local", base));
    let _ = vfs::unlink(&format!("{}/src/key/mod.rs", base));
    let _ = vfs::unlink(&format!("{}/src/key", base));
    let _ = vfs::unlink(&format!("{}/src", base));
    let _ = vfs::unlink(base);
}

#[inline(never)]
fn slice_b_test_p1_4_tcp_blocking_cap_revoke() {
    // 使用 127.0.0.254 静默合成对端（不发往物理网卡，杜绝 QEMU libslirp 透明 NAT 注入 TCP RST）
    let handle = tcp::test_alloc_silent_established_slot(0x7F00_00FE, 59999)
        .expect("p14 alloc synthetic TCP slot");
    let sock = Arc::new(TcpSocketFd::new(handle));

    let mut as_parent = AddressSpace::new_user().expect("p14 as_parent");
    let p_buf_va = as_parent
        .alloc_anon_vma(4096, VmaFlags::READ | VmaFlags::WRITE, "p14.parent.buf")
        .expect("p14 p_buf_va");
    let mut caps_parent = CapTable::new_with_stdio().expect("p14 caps_parent");
    let root_tok = cap::create_root_token(
        CapRights::READ
            | CapRights::WRITE
            | CapRights::STAT
            | CapRights::DERIVE
            | CapRights::REVOKE,
    )
    .expect("p14 root_tok");
    let root_fd = caps_parent.reserve_fd().expect("p14 root_fd");
    caps_parent.commit_reserved_fd(root_fd, root_tok, FdTarget::TcpSocket(Arc::clone(&sock)));
    let proc_parent = Arc::new(UserProcess::new(0, as_parent, caps_parent));
    let me = sched::current_tid();
    proc_parent.bind_pid(me);

    // 1. 阻塞式 sys_tcp_read 被父进程 SYS_CAP_REVOKE 即刻唤醒（< 200ms，返回 EREVOKED），且后续到达报文 0 字节丢失
    let sub_read_fd = syscall::test_sys_cap_derive(
        &proc_parent,
        root_fd as u64,
        (CapRights::READ | CapRights::DERIVE | CapRights::REVOKE).bits(),
    );
    assert!(sub_read_fd >= 0);
    let sub_read_tok = proc_parent
        .cap_table
        .lock()
        .get(sub_read_fd as usize)
        .expect("p14 sub_read entry")
        .token_id;
    let (child_read_tok, _) =
        cap::derive_token(sub_read_tok, CapRights::READ).expect("p14 child_read_tok");

    let mut as_child_r = AddressSpace::new_user().expect("p14 as_child_r");
    let c_rbuf_va = as_child_r
        .alloc_anon_vma(4096, VmaFlags::READ | VmaFlags::WRITE, "p14.child.rbuf")
        .expect("p14 c_rbuf_va");
    let mut caps_child_r = CapTable::new_with_stdio().expect("p14 caps_child_r");
    let child_r_fd = caps_child_r.reserve_fd().expect("p14 child_r_fd");
    caps_child_r.commit_reserved_fd(
        child_r_fd,
        child_read_tok,
        FdTarget::TcpSocket(Arc::clone(&sock)),
    );
    let proc_child_r = Arc::new(UserProcess::new(me, as_child_r, caps_child_r));
    proc_child_r.bind_pid(me.wrapping_add(30_201));

    let read_rc = Arc::new(AtomicI64::new(0));
    let read_ticks = Arc::new(AtomicU64::new(0));
    let rc_cl = Arc::clone(&read_rc);
    let ticks_cl = Arc::clone(&read_ticks);
    let proc_r_cl = Arc::clone(&proc_child_r);
    let reader_tid = sched::spawn("p14-tcp-reader", move || {
        let t0 = pit::ticks();
        let r = syscall::test_sys_read(&proc_r_cl, child_r_fd as u64, c_rbuf_va, 256);
        ticks_cl.store(pit::ticks().saturating_sub(t0), Ordering::Release);
        rc_cl.store(r, Ordering::Release);
    })
    .expect("p14 spawn reader");

    sched::sleep_ticks(2);
    let rev0 = cap::audit_stats().revoked_denials;
    assert_eq!(
        syscall::test_sys_cap_revoke(&proc_parent, sub_read_fd as u64),
        0
    );
    sched::join(reader_tid);

    assert_eq!(
        read_rc.load(Ordering::Acquire),
        EREVOKED,
        "blocked sys_tcp_read must abort with EREVOKED on SYS_CAP_REVOKE"
    );
    assert!(
        read_ticks.load(Ordering::Acquire) < 20,
        "revoked sys_tcp_read must wake in < 200ms (20 ticks), took {} ticks",
        read_ticks.load(Ordering::Acquire)
    );
    assert!(cap::audit_stats().revoked_denials >= rev0 + 1);

    // 吊销后远端到达报文：子进程再次读取仍为 EREVOKED，父进程在共享接收环中完整读出全部 22 字节（0 丢失）
    let payload = b"SENSITIVE_PAYLOAD_2026";
    assert_eq!(tcp::test_inject_rx_bytes(handle, payload), payload.len());
    assert_eq!(
        syscall::test_sys_read(&proc_child_r, child_r_fd as u64, c_rbuf_va, 256),
        EREVOKED
    );
    assert_eq!(
        syscall::test_sys_read(&proc_parent, root_fd as u64, p_buf_va, 256),
        payload.len() as i64
    );
    let mut got = [0u8; 22];
    uaccess::copy_from_user(&proc_parent.address_space, p_buf_va, &mut got)
        .expect("p14 parent readback");
    assert_eq!(&got, payload);
    drop(proc_child_r);
    assert_eq!(syscall::test_sys_close(&proc_parent, sub_read_fd as u64), 0);

    // 2. 多块 sys_tcp_write 阻塞中途吊销：
    //    (a) 零窗口 (snd_wnd=0) 尚未发出任何字节时吊销 -> 立即返回 EREVOKED；
    //    (b) 1024 B 窗口发出首块 1 KiB 后阻塞等待后续窗口/ACK 时吊销 -> 立即中止并返回已发字节数 1024！
    for &(wnd, expected_ret) in &[(0u16, EREVOKED), (1024u16, 1024i64)] {
        let sub_w_fd = syscall::test_sys_cap_derive(
            &proc_parent,
            root_fd as u64,
            (CapRights::WRITE | CapRights::DERIVE | CapRights::REVOKE).bits(),
        );
        assert!(sub_w_fd >= 0);
        let sub_w_tok = proc_parent
            .cap_table
            .lock()
            .get(sub_w_fd as usize)
            .expect("p14 sub_w")
            .token_id;
        let (child_w_tok, _) =
            cap::derive_token(sub_w_tok, CapRights::WRITE).expect("p14 child_w_tok");

        let mut as_child_w = AddressSpace::new_user().expect("p14 as_child_w");
        let c_wbuf_va = as_child_w
            .alloc_anon_vma(2 * 4096, VmaFlags::READ | VmaFlags::WRITE, "p14.child.wbuf")
            .expect("p14 c_wbuf_va");
        let mut caps_child_w = CapTable::new_with_stdio().expect("p14 caps_child_w");
        let child_w_fd = caps_child_w.reserve_fd().expect("p14 child_w_fd");
        caps_child_w.commit_reserved_fd(
            child_w_fd,
            child_w_tok,
            FdTarget::TcpSocket(Arc::clone(&sock)),
        );
        let proc_child_w = Arc::new(UserProcess::new(me, as_child_w, caps_child_w));
        proc_child_w.bind_pid(me.wrapping_add(30_210 + u32::from(wnd)));
        let wseed = alloc::vec![0x5Au8; 4096];
        uaccess::copy_to_user(&proc_child_w.address_space, c_wbuf_va, &wseed)
            .expect("p14 init wbuf");
        drop(wseed);

        tcp::test_set_snd_wnd(handle, wnd);
        let write_rc = Arc::new(AtomicI64::new(0));
        let write_ticks = Arc::new(AtomicU64::new(0));
        let wrc_cl = Arc::clone(&write_rc);
        let wt_cl = Arc::clone(&write_ticks);
        let proc_w_cl = Arc::clone(&proc_child_w);
        let writer_tid = sched::spawn("p14-tcp-writer", move || {
            let t0 = pit::ticks();
            let r = syscall::test_sys_write(&proc_w_cl, child_w_fd as u64, c_wbuf_va, 4096);
            wt_cl.store(pit::ticks().saturating_sub(t0), Ordering::Release);
            wrc_cl.store(r, Ordering::Release);
        })
        .expect("p14 spawn writer");

        sched::sleep_ticks(2);
        let rev_w0 = cap::audit_stats().revoked_denials;
        assert_eq!(
            syscall::test_sys_cap_revoke(&proc_parent, sub_w_fd as u64),
            0
        );
        sched::join(writer_tid);

        assert_eq!(
            write_rc.load(Ordering::Acquire),
            expected_ret,
            "revoked sys_tcp_write (wnd={}) expected {}, got {}",
            wnd,
            expected_ret,
            write_rc.load(Ordering::Acquire)
        );
        assert!(
            write_ticks.load(Ordering::Acquire) < 20,
            "revoked sys_tcp_write (wnd={}) must wake in < 200ms",
            wnd
        );
        assert!(cap::audit_stats().revoked_denials >= rev_w0 + 1);

        drop(proc_child_w);
        assert_eq!(syscall::test_sys_close(&proc_parent, sub_w_fd as u64), 0);
    }

    drop(proc_parent);
    drop(sock);
}

#[inline(never)]
fn slice_b_test_p2_1_merge_dir_and_redirect() {
    let base = "/mnt/ext4/.slice_b_p21";
    let _ = vfs::mkdir(base, 0o755);

    // ① 宿主机并发将基线常规文件替换为目录，以及宿主机并发新建同名目录 -> 均精确返回 Conflict (ECONFLICT) 并记审计
    {
        vfs::write_all(&format!("{}/file_to_dir.rs", base), b"v1\n").expect("p21.1 seed");
        let wt1 = checkout::create_checkout("sb_p21_1", base, None).expect("p21.1 wt");
        vfs::write_all("/wt/sb_p21_1/file_to_dir.rs", b"v2\n").expect("p21.1 mod");

        // 宿主机并发删掉常规文件并改为同名目录
        vfs::unlink(&format!("{}/file_to_dir.rs", base)).expect("p21.1 host unlink");
        vfs::mkdir(&format!("{}/file_to_dir.rs", base), 0o755).expect("p21.1 host mkdir");

        let cd0 = checkout::telemetry().conflict_denials;
        let aud0 = cap::audit_stats().conflict_denials;
        assert_eq!(
            checkout::apply_checkout(wt1),
            Err(CheckoutError::Conflict),
            "host file->dir replacement must return CheckoutError::Conflict (ECONFLICT)"
        );
        assert_eq!(checkout::telemetry().conflict_denials, cd0 + 1);
        assert_eq!(cap::audit_stats().conflict_denials, aud0 + 1);
        checkout::discard_checkout(wt1, None, true).expect("p21.1 discard");
        vfs::unlink(&format!("{}/file_to_dir.rs", base)).expect("p21.1 cleanup dir");

        // 基线不存在 new_conflict，Checkout 新建常规文件，宿主机并发新建同名空目录 -> ECONFLICT
        let wt1b = checkout::create_checkout("sb_p21_1b", base, None).expect("p21.1b wt");
        vfs::write_all("/wt/sb_p21_1b/new_conflict", b"agent_file\n").expect("p21.1b create");
        vfs::mkdir(&format!("{}/new_conflict", base), 0o755).expect("p21.1b host mkdir");
        let cd1 = checkout::telemetry().conflict_denials;
        assert_eq!(
            checkout::apply_checkout(wt1b),
            Err(CheckoutError::Conflict),
            "concurrent host mkdir colliding with new checkout file must return Conflict"
        );
        assert_eq!(checkout::telemetry().conflict_denials, cd1 + 1);
        checkout::discard_checkout(wt1b, None, true).expect("p21.1b discard");
        vfs::unlink(&format!("{}/new_conflict", base)).expect("p21.1b cleanup dir");
    }

    // ② Checkout 内合法删除目录内基线文件 + 嵌套空子目录并创建同名常规文件 -> apply 落盘成功；
    //    若宿主机在该目录下并发新增了未追踪文件 -> 精确判定 ECONFLICT
    {
        vfs::mkdir(&format!("{}/sub", base), 0o755).expect("p21.2 mkdir sub");
        vfs::mkdir(&format!("{}/sub/nested", base), 0o755).expect("p21.2 mkdir nested");
        vfs::write_all(&format!("{}/sub/a.rs", base), b"old_a\n").expect("p21.2 seed a");
        vfs::write_all(&format!("{}/sub/nested/b.rs", base), b"old_b\n").expect("p21.2 seed b");

        // 先测宿主并发在 sub 下塞入新文件 extra.rs 时被拦截为 Conflict
        let wt_bad = checkout::create_checkout("sb_p21_2bad", base, None).expect("p21.2bad wt");
        checkout::unlink_in_checkout(wt_bad, "sub/nested/b.rs", false).expect("unlink b");
        checkout::unlink_in_checkout(wt_bad, "sub/nested", false).expect("unlink nested");
        checkout::unlink_in_checkout(wt_bad, "sub/a.rs", false).expect("unlink a");
        checkout::unlink_in_checkout(wt_bad, "sub", false).expect("unlink sub");
        vfs::write_all("/wt/sb_p21_2bad/sub", b"replaced_file\n").expect("create file sub");

        vfs::write_all(&format!("{}/sub/extra.rs", base), b"sneaky\n").expect("host sneaky");
        assert_eq!(
            checkout::apply_checkout(wt_bad),
            Err(CheckoutError::Conflict),
            "untracked concurrent host file inside replaced directory must trigger Conflict"
        );
        checkout::discard_checkout(wt_bad, None, true).expect("p21.2bad discard");
        vfs::unlink(&format!("{}/sub/extra.rs", base)).expect("cleanup sneaky");

        // 再测干净无并发篡改时，合法「删目录内全部基线文件+删目录+建同名常规文件」100% 成功落盘
        let wt_ok = checkout::create_checkout("sb_p21_2ok", base, None).expect("p21.2ok wt");
        checkout::unlink_in_checkout(wt_ok, "sub/nested/b.rs", false).expect("ok unlink b");
        checkout::unlink_in_checkout(wt_ok, "sub/nested", false).expect("ok unlink nested");
        checkout::unlink_in_checkout(wt_ok, "sub/a.rs", false).expect("ok unlink a");
        checkout::unlink_in_checkout(wt_ok, "sub", false).expect("ok unlink sub");
        vfs::write_all("/wt/sb_p21_2ok/sub", b"now_regular_file\n").expect("ok write sub");

        assert_eq!(checkout::apply_checkout(wt_ok), Ok(3));
        let host_meta = vfs::stat(&format!("{}/sub", base)).expect("stat replaced sub");
        assert_eq!(host_meta.file_type, FileType::File);
        assert_eq!(
            read_vfs_bytes(&format!("{}/sub", base)),
            b"now_regular_file\n"
        );
        checkout::discard_checkout(wt_ok, None, true).expect("p21.2ok discard");
        vfs::unlink(&format!("{}/sub", base)).expect("cleanup replaced sub");
    }

    // ③ rename("old_dir", "new_dir") + 原位重建同内容 "old_dir/file.rs"：
    //    若宿主机并发篡改或并发删除 "old_dir/file.rs"，apply 均精确拦截返回 ECONFLICT
    for tamper_delete in [false, true] {
        vfs::mkdir(&format!("{}/old_dir", base), 0o755).expect("p21.3 mkdir old_dir");
        vfs::write_all(&format!("{}/old_dir/file.rs", base), b"baseline_v1\n")
            .expect("p21.3 seed file.rs");

        let wt3 = checkout::create_checkout("sb_p21_3", base, None).expect("p21.3 wt");
        checkout::rename_in_checkout(wt3, "old_dir", "new_dir", false).expect("p21.3 rename");
        vfs::mkdir("/wt/sb_p21_3/old_dir", 0o755).expect("p21.3 recreate old_dir");
        vfs::write_all("/wt/sb_p21_3/old_dir/file.rs", b"baseline_v1\n")
            .expect("p21.3 recreate identical old_dir/file.rs");

        if tamper_delete {
            vfs::unlink(&format!("{}/old_dir/file.rs", base)).expect("p21.3 host delete");
        } else {
            vfs::write_all(&format!("{}/old_dir/file.rs", base), b"host_tampered_v2\n")
                .expect("p21.3 host modify");
        }

        // 即使宿主已删除 old_dir/file.rs，diff 也不得静默吞没 new_dir/file.rs
        let (diffs, _) = checkout::diff_checkout(wt3).expect("p21.3 diff");
        assert_eq!(
            diffs,
            alloc::vec![('A', alloc::string::String::from("new_dir/file.rs"))]
        );

        let cd_before = checkout::telemetry().conflict_denials;
        assert_eq!(
            checkout::apply_checkout(wt3),
            Err(CheckoutError::Conflict),
            "BaseRedirect with concurrent host tamper (delete={}) must return Conflict",
            tamper_delete
        );
        assert_eq!(checkout::telemetry().conflict_denials, cd_before + 1);
        assert!(vfs::stat(&format!("{}/new_dir", base)).is_err());

        checkout::discard_checkout(wt3, None, true).expect("p21.3 discard");
        let _ = vfs::unlink(&format!("{}/old_dir/file.rs", base));
        let _ = vfs::unlink(&format!("{}/old_dir", base));
    }

    let _ = vfs::unlink(base);
}

#[inline(never)]
fn slice_b_test_p2_2_io_bounce_zero_leak() {
    let base = "/mnt/ext4/.slice_b_p22";
    let _ = vfs::mkdir(base, 0o755);
    let me = sched::current_tid();
    let wt_id = checkout::create_checkout_owned("sb_p22", base, None, me).expect("p22 wt");

    let mut addr_space = AddressSpace::new_user().expect("p22 as");
    let io_va = addr_space
        .alloc_anon_vma(3 * 4096, VmaFlags::READ | VmaFlags::WRITE, "p22.io")
        .expect("p22 io_va");
    let caps = CapTable::new_with_stdio().expect("p22 caps");
    let bctx = BranchContext::from_wt_id(wt_id).expect("p22 bctx");
    let proc = UserProcess::new_full(
        0,
        addr_space,
        caps,
        false,
        wt_id,
        0,
        Some(bctx),
        None,
        alloc::vec![me],
    );
    proc.bind_pid(me.wrapping_add(30_301));

    // 1. 测试跨 >4 KiB (6000 B) VFS 文件写入、读取与 `/wt` MAP_PRIVATE 两页映射（覆盖可失败堆中转缓冲全路径）
    let mut pattern = Vec::with_capacity(6000);
    for i in 0..6000usize {
        pattern.push(((i * 31 + 7) & 0xFF) as u8);
    }
    let path_va = io_va;
    let wbuf_va = io_va + 256;
    uaccess::copy_to_user(&proc.address_space, path_va, b"payload.bin\0").expect("p22 path");
    uaccess::copy_to_user(&proc.address_space, wbuf_va, &pattern).expect("p22 pattern");

    // O_RDWR | O_CREAT | O_TRUNC = 2 | 0x40 | 0x200 = 0x242
    let fd = syscall::test_sys_open(&proc, path_va, 0x242, 0o644);
    assert!(fd >= 0);
    assert_eq!(
        syscall::test_sys_write(&proc, fd as u64, wbuf_va, 6000),
        6000
    );
    assert_eq!(syscall::test_sys_close(&proc, fd as u64), 0);

    let rfd = syscall::test_sys_open(&proc, path_va, 0, 0);
    assert!(rfd >= 0);
    let zero_vec = alloc::vec![0u8; 6000];
    uaccess::copy_to_user(&proc.address_space, wbuf_va, &zero_vec).expect("p22 clear");
    drop(zero_vec);
    assert_eq!(
        syscall::test_sys_read(&proc, rfd as u64, wbuf_va, 6000),
        6000
    );
    let mut read_back = alloc::vec![0u8; 6000];
    uaccess::copy_from_user(&proc.address_space, wbuf_va, &mut read_back).expect("p22 rb");
    assert_eq!(read_back, pattern);

    // `/wt` MAP_PRIVATE (prot=PROT_READ|PROT_WRITE=3, flags=MAP_PRIVATE=2) 两页映射 + munmap
    let mva = syscall::test_sys_mmap_file(&proc, rfd as u64, 0, 8192, 3, 2);
    assert!(mva > 0, "p22 /wt MAP_PRIVATE mmap failed: {}", mva);
    let mut mmap_back = alloc::vec![0u8; 6000];
    uaccess::copy_from_user(&proc.address_space, mva as u64, &mut mmap_back).expect("p22 mrb");
    assert_eq!(mmap_back, pattern);
    assert_eq!(syscall::test_sys_munmap(&proc, mva as u64, 8192), 0);
    assert_eq!(syscall::test_sys_close(&proc, rfd as u64), 0);

    // 2. 验证 ConsoleStdout 512B 栈分块循环对跨块（700B）ASCII 输出返回精确字节数
    let mut quiet_msg = alloc::vec![b' '; 700];
    quiet_msg[699] = b'\r';
    uaccess::copy_to_user(&proc.address_space, wbuf_va, &quiet_msg).expect("p22 console buf");
    assert_eq!(syscall::test_sys_write(&proc, 1, wbuf_va, 700), 700);

    drop(read_back);
    drop(mmap_back);
    drop(quiet_msg);
    drop(pattern);
    drop(proc);
    checkout::discard_checkout(wt_id, None, true).expect("p22 discard");
    let _ = vfs::unlink(base);
}

/// 运行 Slice B 全部 6 项缺陷回归自检并校验全子系统零泄漏。
#[inline(never)]
pub fn run_slice_b_audit_regressions() {
    let _ = vfs::sync_all();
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
    let cap0 = cap::active_node_count();
    let dom0 = domain::active_domain_count();
    let wt0 = checkout::telemetry().active_checkouts;
    let acct0 = SandboxMemAccount::registered_count();

    slice_b_test_p1_1_domain_capmode_and_quota();
    slice_b_test_p1_2_smp_domain_atomic_reap();
    slice_b_test_p1_3_classify_path_monotonicity();
    slice_b_test_p1_4_tcp_blocking_cap_revoke();
    slice_b_test_p2_1_merge_dir_and_redirect();
    slice_b_test_p2_2_io_bounce_zero_leak();

    let _ = vfs::sync_all();
    sched::reap_exited();
    checkout::gc_drain();
    for prefix in [
        "/mnt/ext4/.slice_b_p11_a",
        "/mnt/ext4/.slice_b_p11_b",
        "/mnt/ext4/.slice_b_p12_mmap.bin",
        "/mnt/ext4/.slice_b_p13",
        "/mnt/ext4/.slice_b_p21",
        "/mnt/ext4/.slice_b_p22",
    ] {
        checkout::clear_host_change_log_prefix(prefix);
    }
    buddy::drain_deferred_refcount_releases();
    SandboxMemAccount::drain_deferred_vm_refunds();
    sched::sleep_ticks(1);
    buddy::drain_deferred_refcount_releases();
    SandboxMemAccount::drain_deferred_vm_refunds();

    let b1 = buddy::stats();
    let s1 = slub::snapshot();
    let pc1 = crate::fs::page_cache::stats().cached_pages;
    let rd1 = crate::drivers::block::ramdisk_overlay_frames();
    let buddy_leaked = ((b0.free_frames as isize) - (b1.free_frames as isize))
        - ((b1.slab_frames as isize) - (b0.slab_frames as isize))
        - ((pc1 as isize) - (pc0 as isize))
        - ((rd1 as isize) - (rd0 as isize));
    let slub_leaked = (s1.total_active_objects as isize) - (s0.total_active_objects as isize);

    assert_eq!(cap::active_node_count(), cap0, "Slice B leaked CapTree nodes");
    assert_eq!(domain::active_domain_count(), dom0, "Slice B leaked AgentDomains");
    assert_eq!(
        checkout::telemetry().active_checkouts,
        wt0,
        "Slice B leaked active Checkouts"
    );
    assert_eq!(
        SandboxMemAccount::registered_count(),
        acct0,
        "Slice B leaked registered SandboxMemAccounts"
    );
    assert_eq!(
        buddy_leaked, 0,
        "Slice B audit regressions leaked {} Buddy frames",
        buddy_leaked
    );
    assert_eq!(
        slub_leaked, 0,
        "Slice B audit regressions leaked {} SLUB objects",
        slub_leaked
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Slice B Stage 2 Workspace, Domain & Cap Audit Regressions (P1-1..P1-4, P2-1..P2-2): buddy_leaked=0 slub_leaked=0 cap_leaked=0 domains=0"
    );
}
