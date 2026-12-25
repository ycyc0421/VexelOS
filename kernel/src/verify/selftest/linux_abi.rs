//! M1 Linux x86_64 静态 ABI 全栈实机验证套件（`qemu-test`）。
//!
//! 在 `AgentDomain` + `BranchContext(session_view)`（`/workspace` RW `/wt` overlay + `/inputs` RO 冻结输入根）
//! 内实跑三类未修改真实 Linux x86_64 静态二进制，并逐项断言 stdout/stderr、退出码、`ExecutionReceipt` 与零泄漏：
//! 1. `musl-gcc -static`（`/usr/bin/musl_static`）：`printf`/`mallocng`/TLS `__thread`/SSE2/文件读写/`-EROFS`/`-EACCES`/`clock_gettime`/`getrandom`/拒绝 Vexel 204 返回 `-ENOSYS`/非零退出码 42；
//! 2. `musl-gcc -static-pie`（`/usr/bin/musl_pie`）：无 `PT_INTERP` 静态 PIE 自重定位 + `auxv` `AT_PHDR`/`AT_RANDOM`；
//! 3. 容器原版未修改 `/usr/bin/busybox`（`busybox-static`）：`echo`/`uname -a`/`pwd`/`ls /inputs`/`cat /inputs/...`/`mkdir /workspace/sub`/`cp`/`grep`/`wc -l`/`sha256sum`、写 `/inputs/hack` 触发 `-EROFS`、访问 `/mnt/ext4` 越界拦截且 `ExecutionReceipt.sec_denies > 0`、`peak_pages > 0`、关域零泄漏回收。

#[cfg(all(feature = "qemu-test", target_arch = "x86_64"))]
use alloc::string::String;
#[cfg(all(feature = "qemu-test", target_arch = "x86_64"))]
use alloc::sync::Arc;
#[cfg(all(feature = "qemu-test", target_arch = "x86_64"))]
use alloc::vec::Vec;

#[cfg(all(feature = "qemu-test", target_arch = "x86_64"))]
use crate::agent::branch::BranchContext;
#[cfg(all(feature = "qemu-test", target_arch = "x86_64"))]
use crate::agent::receipt::ExecutionReceipt;
#[cfg(all(feature = "qemu-test", target_arch = "x86_64"))]
use crate::agent::{checkout, domain};
#[cfg(all(feature = "qemu-test", target_arch = "x86_64"))]
use crate::arch::syscall::UserEntryFrame;
#[cfg(all(feature = "qemu-test", target_arch = "x86_64"))]
use crate::fs::vfs;
#[cfg(all(feature = "qemu-test", target_arch = "x86_64"))]
use crate::fs::workspace::cas;
#[cfg(all(feature = "qemu-test", target_arch = "x86_64"))]
use crate::kprintln;
#[cfg(all(feature = "qemu-test", target_arch = "x86_64"))]
use crate::mm::address_space::SandboxMemAccount;
#[cfg(all(feature = "qemu-test", target_arch = "x86_64"))]
use crate::mm::{buddy, slub};
#[cfg(all(feature = "qemu-test", target_arch = "x86_64"))]
use crate::sched;
#[cfg(all(feature = "qemu-test", target_arch = "x86_64"))]
use crate::user::cap::{CapTable, FdTarget};
#[cfg(all(feature = "qemu-test", target_arch = "x86_64"))]
use crate::user::elf;
#[cfg(all(feature = "qemu-test", target_arch = "x86_64"))]
use crate::user::ipc::PipeEnd;
#[cfg(all(feature = "qemu-test", target_arch = "x86_64"))]
use crate::user::{self, AbiPersonality, UserProcess};

#[cfg(all(feature = "qemu-test", target_arch = "x86_64"))]
#[inline(never)]
fn run_linux_in_session_domain(
    bin_path: &str,
    args: &[&str],
    wt_id: u64,
    inputs_root: &str,
    session_acct: &Arc<SandboxMemAccount>,
    quota_pages: u32,
) -> (i32, String, ExecutionReceipt) {
    let parent_pid = sched::current_tid();
    let domain_id = domain::create_domain(parent_pid, session_acct, wt_id, quota_pages, 0)
        .expect("M1 Linux ABI: create_domain failed");
    let tool_acct = domain::debug_domain_mem_account(domain_id)
        .expect("M1 Linux ABI: domain mem_account missing");

    let raw_slice = vfs::read_static_slice(bin_path)
        .unwrap_or_else(|| panic!("M1 Linux ABI: missing InitRD binary {}", bin_path));
    let meta = vfs::stat(bin_path).expect("M1 Linux ABI: stat binary");
    let img_id = Some(elf::ElfImageIdentity {
        image_generation: crate::mm::elf_cache::INITRD_IMAGE_GENERATION,
        object_id: meta.ino,
    });

    let argv: Vec<String> = args.iter().map(|&s| String::from(s)).collect();
    let envp: Vec<String> = alloc::vec![
        String::from("PATH=/usr/bin:/bin"),
        String::from("HOME=/workspace"),
    ];

    let loaded = elf::load_elf64_into_with_identity(
        raw_slice,
        Arc::clone(&tool_acct),
        true,
        &argv,
        &envp,
        img_id,
    )
    .unwrap_or_else(|e| panic!("M1 Linux ABI: load {} failed: {:?}", bin_path, e));
    assert_eq!(
        loaded.personality,
        AbiPersonality::Linux,
        "{} must be detected as AbiPersonality::Linux",
        bin_path
    );

    let pml4_phys = loaded.address_space.pml4_phys();
    let pcid = loaded.address_space.pcid();
    let entry_rip = loaded.entry_rip;
    let user_rsp = loaded.user_rsp;

    let (r_end, w_end) = PipeEnd::new_pair();
    let mut cap_table = CapTable::new_with_stdio().expect("M1 Linux ABI: CapTable::new_with_stdio");
    // 将子进程 fd 1 (stdout) 与 fd 2 (stderr) 重定向至内核采集管道，精确断言输出内容
    let old1 = cap_table.close(1).expect("close fd1");
    drop(old1);
    let old2 = cap_table.close(2).expect("close fd2");
    drop(old2);
    let fd1 = cap_table.reserve_fd().expect("reserve fd1");
    let fd2 = cap_table.reserve_fd().expect("reserve fd2");
    assert_eq!((fd1, fd2), (1, 2));
    let tok1 = crate::user::cap::create_root_token(
        crate::user::cap::CapRights::WRITE
            | crate::user::cap::CapRights::STAT
            | crate::user::cap::CapRights::DERIVE,
    )
    .expect("tok1");
    let tok2 = crate::user::cap::create_root_token(
        crate::user::cap::CapRights::WRITE
            | crate::user::cap::CapRights::STAT
            | crate::user::cap::CapRights::DERIVE,
    )
    .expect("tok2");
    cap_table.commit_reserved_fd(1, tok1, FdTarget::Pipe(w_end.clone()));
    cap_table.commit_reserved_fd(2, tok2, FdTarget::Pipe(w_end));

    let bctx = BranchContext::from_wt_id_session(wt_id, Some(String::from(inputs_root)))
        .expect("M1 Linux ABI: BranchContext::from_wt_id_session");

    let proc = Arc::new(UserProcess::new_full(
        parent_pid,
        loaded.address_space,
        cap_table,
        false,
        wt_id,
        domain_id,
        Some(bctx),
        None,
        alloc::vec![parent_pid],
    ));
    proc.set_personality(AbiPersonality::Linux);
    proc.set_cwd(String::from("/workspace"));
    proc.set_exe_path(String::from(bin_path));

    let initial_frame = UserEntryFrame::new_linux_user_entry(entry_rip, user_rsp);
    let mut exit_res = Some(user::reserve_exit_slot(parent_pid, false).expect("EXIT_TABLE full"));
    let child_pid = sched::spawn_user_task_with_role_and_hook(
        "m1-linux",
        pml4_phys,
        pcid,
        proc,
        initial_frame,
        crate::sched::task::AgentRole::Worker,
        |tid| {
            if let Some(res) = exit_res.take() {
                res.bind_and_commit(tid, parent_pid);
            }
            let _ = domain::register_root_member(domain_id, tid);
        },
    )
    .expect("M1 Linux ABI: spawn Linux user task failed");

    // 边运行边排空输出管道，避免 >4 KiB 输出阻塞子进程
    let mut captured = Vec::new();
    let exit_code: i32;
    loop {
        let _ = r_end.drain_to_vec(&mut captured);
        if let Ok(Some((waited, code))) =
            user::waitpid_peek_for_parent_ex(parent_pid, child_pid as i64, None, true)
        {
            user::consume_zombie(parent_pid, waited, None);
            exit_code = code;
            break;
        }
        sched::yield_now();
    }
    while !r_end.drain_to_vec(&mut captured) {
        sched::reap_exited();
        sched::yield_now();
    }
    drop(r_end);

    let receipt = domain::close_and_reap_domain(domain_id, parent_pid, false)
        .expect("M1 Linux ABI: close_and_reap_domain failed");
    domain::destroy_domain(domain_id, parent_pid).expect("M1 Linux ABI: destroy_domain failed");

    let output = String::from_utf8_lossy(&captured).into_owned();
    (exit_code, output, receipt)
}

#[cfg(all(feature = "qemu-test", target_arch = "x86_64"))]
#[inline(never)]
pub fn test_m1_linux_abi_and_busybox() {
    // 若当前 smoke 镜像未注入 /usr/bin/busybox（例如精简测试镜像），仅执行合成 Linux ELF 检查并跳过外置工具断言
    let has_linux_tools = vfs::read_static_slice("/usr/bin/musl_static").is_some()
        && vfs::read_static_slice("/usr/bin/musl_pie").is_some()
        && vfs::read_static_slice("/usr/bin/busybox").is_some();

    // 0. 合成无 PT_NOTE ELF 自动识别为 AbiPersonality::Linux + 有限 SandboxMemAccount 配额拒绝校验
    {
        let synth_linux = super::build_synthetic_linux_elf64(&[
            0xB8, 0xE7, 0x00, 0x00, 0x00, // mov eax, 231 (SYS_exit_group)
            0xBF, 0x07, 0x00, 0x00, 0x00, // mov edi, 7
            0x0F, 0x05, // syscall
        ]);
        let loaded = elf::load_elf64(&synth_linux).expect("load synthetic Linux ELF");
        assert_eq!(loaded.personality, AbiPersonality::Linux);
        assert_eq!(loaded.user_rsp % 16, 0, "Linux entry RSP must be 16-byte aligned");
        drop(loaded);
        let (_, rc) = user::run_elf_bytes_and_wait("synth-linux-exit7", &synth_linux)
            .expect("run synthetic Linux exit_group(7)");
        assert_eq!(rc, 7, "synthetic Linux exit_group(7) must exit 7");

        let mut quota_elf = super::build_synthetic_elf64(&[0x90, 0xC3]);
        quota_elf[104..112].copy_from_slice(&(16u64 * 4096).to_le_bytes()); // 16 pages > 8-page quota
        let parent_acct = Arc::new(SandboxMemAccount::new_unlimited());
        let small_quota =
            SandboxMemAccount::derive_child(&parent_acct, 8).expect("derive 8-page quota child");
        assert_eq!(
            elf::load_elf64_into(&quota_elf, small_quota, false, &[], &[]).err(),
            Some(elf::ElfError::QuotaExceeded),
            "ELF64 loader must enforce SandboxMemAccount finite quota"
        );
    }

    if !has_linux_tools {
        kprintln!(
            "\x1b[32m[PASS]\x1b[0m M1 Linux ABI (synthetic Linux ELF personality + exit_group): tools not bundled in InitRD"
        );
        return;
    }

    // 准备隔离会话测试夹具：/mnt/ext4/.linux_m1_test/{inputs,base}
    const ROOT_DIR: &str = "/mnt/ext4/.linux_m1_test";
    const INPUTS_DIR: &str = "/mnt/ext4/.linux_m1_test/inputs";
    const BASE_DIR: &str = "/mnt/ext4/.linux_m1_test/base";
    const INPUT_HELLO: &str = "/mnt/ext4/.linux_m1_test/inputs/hello.txt";
    const INPUT_LINES: &str = "/mnt/ext4/.linux_m1_test/inputs/lines.txt";
    const BASE_README: &str = "/mnt/ext4/.linux_m1_test/base/README.md";

    let _ = vfs::mkdir(ROOT_DIR, 0o755);
    let _ = vfs::mkdir(INPUTS_DIR, 0o755);
    let _ = vfs::mkdir(BASE_DIR, 0o755);
    vfs::write_all(INPUT_HELLO, b"VEXEL_FROZEN_INPUT_DATA\n").expect("write hello.txt");
    vfs::write_all(
        INPUT_LINES,
        b"alpha line 1\nVEXEL_MATCH_LINE_2\ngamma line 3\nVEXEL_MATCH_LINE_4\n",
    )
    .expect("write lines.txt");
    vfs::write_all(BASE_README, b"vexel-workspace-base\n").expect("write base README");

    let session_acct = Arc::new(SandboxMemAccount::new_unlimited());
    SandboxMemAccount::register(&session_acct);
    let wt_id = checkout::create_checkout_owned(
        "m1_linux_wt",
        BASE_DIR,
        Some(Arc::clone(&session_acct)),
        sched::current_tid(),
    )
    .expect("M1 Linux ABI: create checkout");

    // 预热一次 ELF RO 共享缓存，再记录稳态 Buddy/SLUB 基线用于零泄漏核验
    {
        let (rc, out, rcpt) = run_linux_in_session_domain(
            "/usr/bin/musl_static",
            &["/usr/bin/musl_static"],
            wt_id,
            INPUTS_DIR,
            &session_acct,
            2048,
        );
        assert_eq!(rc, 0, "musl_static failed rc={} out='{}'", rc, out);
        assert!(
            out.contains("MUSL_STATIC_OK tls=0x12345678 sse2=ok mallocng=ok rofs=ok escape=eacces enosys=ok rand=ok clock=ok"),
            "unexpected musl_static stdout: '{}'",
            out
        );
        assert!(rcpt.peak_pages > 0, "musl_static peak_pages must be > 0");
        assert!(
            rcpt.sec_denies >= 1,
            "musl_static escape attempt must increment sec_denies (got {})",
            rcpt.sec_denies
        );
        assert_eq!(rcpt.exit_code, 0);
    }

    // 1b. musl-gcc -static 非零退出码校验
    {
        let (rc, out, rcpt) = run_linux_in_session_domain(
            "/usr/bin/musl_static",
            &["/usr/bin/musl_static", "--exit-42"],
            wt_id,
            INPUTS_DIR,
            &session_acct,
            2048,
        );
        assert_eq!(rc, 42, "musl_static --exit-42 rc={} out='{}'", rc, out);
        assert_eq!(rcpt.exit_code, 42, "receipt exit_code must match 42");
        assert!(out.contains("MUSL_EXIT_42"));
    }

    // 2. musl-gcc -static-pie 静态 PIE 自重定位 + auxv 校验
    {
        let (rc, out, rcpt) = run_linux_in_session_domain(
            "/usr/bin/musl_pie",
            &["/usr/bin/musl_pie"],
            wt_id,
            INPUTS_DIR,
            &session_acct,
            2048,
        );
        assert_eq!(rc, 0, "musl_pie failed rc={} out='{}'", rc, out);
        assert!(
            out.contains("MUSL_PIE_OK reloc=ok auxv=ok") && out.contains("r=36 tls=1337"),
            "unexpected musl_pie stdout: '{}'",
            out
        );
        assert!(rcpt.peak_pages > 0, "musl_pie peak_pages must be > 0");
    }

    // 3. 容器原版未修改 /usr/bin/busybox（busybox-static）全套命令与安全边界验证
    // 3a. busybox echo
    {
        let (rc, out, rcpt) = run_linux_in_session_domain(
            "/usr/bin/busybox",
            &["busybox", "echo", "hello-vexelos-m1"],
            wt_id,
            INPUTS_DIR,
            &session_acct,
            3072,
        );
        assert_eq!(rc, 0, "busybox echo rc={} out='{}'", rc, out);
        assert_eq!(out, "hello-vexelos-m1\n");
        assert!(rcpt.peak_pages > 0);
    }

    // 3b. busybox uname -a
    {
        let (rc, out, _) = run_linux_in_session_domain(
            "/usr/bin/busybox",
            &["busybox", "uname", "-a"],
            wt_id,
            INPUTS_DIR,
            &session_acct,
            3072,
        );
        assert_eq!(rc, 0, "busybox uname rc={} out='{}'", rc, out);
        assert!(
            out.contains("Linux vexel-os 6.8.0-vexelos") && out.contains("x86_64"),
            "unexpected uname -a: '{}'",
            out
        );
    }

    // 3c. busybox pwd
    {
        let (rc, out, _) = run_linux_in_session_domain(
            "/usr/bin/busybox",
            &["busybox", "pwd"],
            wt_id,
            INPUTS_DIR,
            &session_acct,
            3072,
        );
        assert_eq!(rc, 0, "busybox pwd rc={} out='{}'", rc, out);
        assert_eq!(out, "/workspace\n");
    }

    // 3d. busybox ls /inputs & cat /inputs/hello.txt
    {
        let (rc, out, _) = run_linux_in_session_domain(
            "/usr/bin/busybox",
            &["busybox", "ls", "/inputs"],
            wt_id,
            INPUTS_DIR,
            &session_acct,
            3072,
        );
        assert_eq!(rc, 0, "busybox ls /inputs rc={} out='{}'", rc, out);
        assert!(
            out.contains("hello.txt") && out.contains("lines.txt"),
            "unexpected ls /inputs: '{}'",
            out
        );

        let (rc2, out2, _) = run_linux_in_session_domain(
            "/usr/bin/busybox",
            &["busybox", "cat", "/inputs/hello.txt"],
            wt_id,
            INPUTS_DIR,
            &session_acct,
            3072,
        );
        assert_eq!(rc2, 0, "busybox cat rc={} out='{}'", rc2, out2);
        assert_eq!(out2, "VEXEL_FROZEN_INPUT_DATA\n");
    }

    // 3e. busybox mkdir + cp + grep + wc -l + sha256sum
    {
        let (rc, out, _) = run_linux_in_session_domain(
            "/usr/bin/busybox",
            &["busybox", "mkdir", "/workspace/sub"],
            wt_id,
            INPUTS_DIR,
            &session_acct,
            3072,
        );
        assert_eq!(rc, 0, "busybox mkdir rc={} out='{}'", rc, out);

        let (rc, out, _) = run_linux_in_session_domain(
            "/usr/bin/busybox",
            &["busybox", "cp", "/inputs/lines.txt", "/workspace/sub/copied.txt"],
            wt_id,
            INPUTS_DIR,
            &session_acct,
            3072,
        );
        assert_eq!(rc, 0, "busybox cp rc={} out='{}'", rc, out);

        let (rc, out, _) = run_linux_in_session_domain(
            "/usr/bin/busybox",
            &["busybox", "grep", "VEXEL_MATCH", "/workspace/sub/copied.txt"],
            wt_id,
            INPUTS_DIR,
            &session_acct,
            3072,
        );
        assert_eq!(rc, 0, "busybox grep rc={} out='{}'", rc, out);
        assert!(
            out.contains("VEXEL_MATCH_LINE_2") && out.contains("VEXEL_MATCH_LINE_4"),
            "unexpected busybox grep: '{}'",
            out
        );

        let (rc, out, _) = run_linux_in_session_domain(
            "/usr/bin/busybox",
            &["busybox", "wc", "-l", "/workspace/sub/copied.txt"],
            wt_id,
            INPUTS_DIR,
            &session_acct,
            3072,
        );
        assert_eq!(rc, 0, "busybox wc -l rc={} out='{}'", rc, out);
        assert!(out.contains("4"), "unexpected busybox wc -l: '{}'", out);

        let (rc, out, _) = run_linux_in_session_domain(
            "/usr/bin/busybox",
            &["busybox", "sha256sum", "/workspace/sub/copied.txt"],
            wt_id,
            INPUTS_DIR,
            &session_acct,
            3072,
        );
        assert_eq!(rc, 0, "busybox sha256sum rc={} out='{}'", rc, out);
        assert!(
            out.contains("e44182143822dc4c577dae8a0cb31ec728bb2113600e674e9a5eaab4cdded34b"),
            "unexpected busybox sha256sum: '{}'",
            out
        );
    }

    // 3f. 安全隔离验证：写只读 /inputs/hack 必返 -EROFS；越界 ls /mnt/ext4 必被拒且 sec_denies > 0
    {
        let (rc_ro, out_ro, _) = run_linux_in_session_domain(
            "/usr/bin/busybox",
            &["busybox", "touch", "/inputs/hack"],
            wt_id,
            INPUTS_DIR,
            &session_acct,
            3072,
        );
        assert_ne!(rc_ro, 0, "busybox touch /inputs/hack must fail with EROFS");
        assert!(
            out_ro.contains("Read-only file system"),
            "busybox touch /inputs/hack must report Read-only file system, got '{}'",
            out_ro
        );

        // 稳态零泄漏测试：连续执行一次 busybox 越界探测并校验关域后 Buddy/SLUB 0 泄漏
        sched::reap_exited();
        buddy::drain_deferred_refcount_releases();
        SandboxMemAccount::drain_deferred_vm_refunds();
        let free_before = buddy::stats().free_frames;
        let slub_before = slub::snapshot().total_active_objects;

        let (rc_esc, _, rcpt_esc) = run_linux_in_session_domain(
            "/usr/bin/busybox",
            &["busybox", "ls", "/mnt/ext4"],
            wt_id,
            INPUTS_DIR,
            &session_acct,
            3072,
        );
        assert_ne!(rc_esc, 0, "busybox ls /mnt/ext4 must be blocked by session_view");
        assert!(
            rcpt_esc.sec_denies > 0,
            "busybox ls /mnt/ext4 must increment ExecutionReceipt.sec_denies (got {})",
            rcpt_esc.sec_denies
        );
        assert!(rcpt_esc.peak_pages > 0, "busybox peak_pages must be > 0");

        sched::reap_exited();
        buddy::drain_deferred_refcount_releases();
        SandboxMemAccount::drain_deferred_vm_refunds();
        let free_after = buddy::stats().free_frames;
        let slub_after = slub::snapshot().total_active_objects;
        assert_eq!(
            free_before, free_after,
            "M1 Linux ABI steady-state leaked Buddy frames ({} -> {})",
            free_before, free_after
        );
        assert_eq!(
            slub_before, slub_after,
            "M1 Linux ABI steady-state leaked SLUB objects ({} -> {})",
            slub_before, slub_after
        );
    }

    // 清理测试工作空间与 ext4 夹具（零残留）
    checkout::discard_checkout(wt_id, None, true).expect("discard m1_linux_wt");
    drop(session_acct);
    for p in [
        INPUT_HELLO,
        INPUT_LINES,
        BASE_README,
        INPUTS_DIR,
        BASE_DIR,
        ROOT_DIR,
    ] {
        let _ = vfs::unlink(p);
    }
    checkout::clear_host_change_log_prefix(ROOT_DIR);
    let _ = vfs::sync_all();
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    SandboxMemAccount::drain_deferred_vm_refunds();
    let _ = crate::mm::elf_cache::evict_unused();

    assert_eq!(domain::active_domain_count(), 0, "active domains leaked after M1 Linux ABI test");
    assert_eq!(cas::active_blob_count(), 0, "CAS blobs leaked after M1 Linux ABI test");

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m M1 Linux ABI (musl-static + musl-static-pie + busybox-static + session_view + zero-leak): domains=0 cas=0"
    );
}
