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
    run_linux_with_flags(bin_path, args, wt_id, inputs_root, session_acct, quota_pages, 0)
}

#[cfg(all(feature = "qemu-test", target_arch = "x86_64"))]
#[inline(never)]
fn run_linux_with_flags(
    bin_path: &str,
    args: &[&str],
    wt_id: u64,
    inputs_root: &str,
    session_acct: &Arc<SandboxMemAccount>,
    quota_pages: u32,
    flags: u64,
) -> (i32, String, ExecutionReceipt) {
    let parent_pid = sched::current_tid();
    let domain_id = domain::create_domain(parent_pid, session_acct, wt_id, quota_pages, flags)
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
    proc.linux.set_cmdline(&argv);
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
    let mut cancelled = None;
    let exit_code: i32;
    loop {
        let _ = r_end.drain_to_vec(&mut captured);
        if cancelled.is_none() && args == ["m2_linux", "cancel"] && captured == b"parked" {
            // Both the leader and the pthread must be interruptible during domain teardown.
            cancelled = Some(domain::close_and_reap_domain(domain_id, parent_pid, true)
                .expect("cancel Linux thread group"));
        }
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

    let receipt = cancelled.unwrap_or_else(|| {
        domain::close_and_reap_domain(domain_id, parent_pid, false)
            .expect("M1 Linux ABI: close_and_reap_domain failed")
    });
    if matches!(bin_path, "/usr/bin/m2_linux" | "/usr/bin/m3_pie" | "/usr/bin/m3_workspace") {
        assert_eq!(tool_acct.vm_pages(), 0, "thread or address-space charge leaked");
        assert_eq!(domain::debug_domain_reaping_len(domain_id), Some(0));
    }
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

    test_m2_linux(wt_id, INPUTS_DIR, &session_acct);

    // The main PIE fits in 16 pages, the interpreter must hit the child limit.
    {
        let limited = SandboxMemAccount::derive_child(&session_acct, 16).unwrap();
        let raw = vfs::read_static_slice("/usr/bin/m3_pie").unwrap();
        assert_eq!(
            elf::load_elf64_into(raw, Arc::clone(&limited), true, &[], &[]).err(),
            Some(elf::ElfError::QuotaExceeded)
        );
        assert_eq!(limited.vm_pages(), 0);
    }
    let run_dynamic = || {
        let (rc, out, receipt) = run_linux_in_session_domain(
            "/usr/bin/m3_pie",
            &["/usr/bin/m3_pie"],
            wt_id,
            INPUTS_DIR,
            &session_acct,
            4096,
        );
        assert_eq!(rc, 0, "M3 dynamic musl rc={} output={}", rc, out);
        assert_eq!(out.trim(), "m3-ok");
        assert!(receipt.peak_pages > 0);
        receipt.peak_pages
    };
    let usage = || {
        sched::reap_exited();
        buddy::drain_deferred_refcount_releases();
        SandboxMemAccount::drain_deferred_vm_refunds();
        (
            buddy::stats().free_frames,
            slub::snapshot().total_active_objects,
            session_acct.vm_pages(),
        )
    };
    run_dynamic(); // Warm the immutable ELF cache before measuring steady-state use.
    let before = usage();
    let peak = run_dynamic();
    assert_eq!(usage(), before, "M3 Buddy/SLUB/session leak");
    crate::serial_println!("[PASS] M3 dynamic musl ELF zero_leak=ok peak_pages={}", peak);

    for (mode, flags, quota) in [
        ("deny", 0, 1280),
        ("allow", domain::DOMAIN_FLAG_WORKSPACE_EXEC, 1280),
        ("large", 0, 6144),
    ] {
        let (rc, out, receipt) = run_linux_with_flags(
            "/usr/bin/m3_workspace",
            &["/usr/bin/m3_workspace", mode],
            wt_id,
            INPUTS_DIR,
            &session_acct,
            quota,
            flags,
        );
        assert_eq!(rc, 0, "M3-B {} rc={} output={}", mode, rc, out);
        assert_eq!(out.trim(), mode);
        assert!(receipt.peak_pages <= quota as u64);
        if mode == "large" {
            assert!(receipt.peak_pages >= 5120);
        }
        crate::serial_println!(
            "[PASS] M3-B {} peak_pages={} quota={}", mode, receipt.peak_pages, quota
        );
    }
    assert_eq!(session_acct.vm_pages(), 0);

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

    // 4. 第一阶段盲审 P0-1 / P0-2 / P1-1 / P1-2 / P1-3 确定性负向对抗回归验证
    test_phase1_audit_regressions(wt_id, INPUTS_DIR, INPUT_HELLO, &session_acct);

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

/// 独立对抗盲审 P0-1 / P0-2 / P1-1 / P1-2 / P1-3 确定性负向回归验证（零页泄漏）。
#[cfg(all(feature = "qemu-test", target_arch = "x86_64"))]
#[inline(never)]
fn test_phase1_audit_regressions(
    wt_id: u64,
    inputs_dir: &str,
    input_file: &str,
    session_acct: &Arc<SandboxMemAccount>,
) {
    use crate::mm::addr::VirtAddr;
    use crate::mm::vma::{VmaFlags, VmaKind};
    use crate::mm::vmm::{self, PageFlags, VmmError};

    // --- P0-1a: 禁止 mprotect 将共享 elf_cache 代码页 (VmaKind::UserCode) 提权为 WRITE ---
    {
        let img = vfs::read_static_slice("/usr/bin/musl_static")
            .expect("read /usr/bin/musl_static for P0-1a");
        let loaded = elf::load_elf64(img).expect("load musl_static for P0-1a");
        let code_vma = loaded
            .address_space
            .find_vma(loaded.entry_rip)
            .expect("musl_static entry_rip must reside in UserCode VMA");
        assert_eq!(code_vma.kind, VmaKind::UserCode);
        let mut aspace = loaded.address_space;
        assert_eq!(
            aspace.mprotect_range(code_vma.start, 4096, VmaFlags::READ | VmaFlags::WRITE),
            Err(VmmError::PermissionDenied),
            "P0-1a: mprotect(UserCode -> RW) must be denied to protect shared elf_cache"
        );
    }

    // --- P0-1b & P1-3b: 只读 FileShared 禁止 mprotect(RW)；只读 FilePrivate 禁止 mprotect(RX)，
    //     mprotect(RW) 强制挂载 COW 绝不写穿 PageCache；PROT_NONE -> PROT_READ 恢复 DEMAND ---
    {
        let resolved = vfs::resolve_from("/", input_file).expect("resolve input_file for P0-1b");
        let meta = vfs::stat(input_file).expect("stat input_file for P0-1b");
        let ext4 = crate::fs::mounted_ext4().expect("mounted ext4 for P0-1b");
        let (ino_u32, dev_id, dev, file_size) = ext4
            .open_and_pin_mmap_info(&resolved.rel_path, meta.ino, 0, 4096, false, false)
            .expect("open_and_pin_mmap_info for FileShared");
        let mut aspace =
            crate::mm::address_space::AddressSpace::new_user().expect("AddressSpace for P0-1b");
        let sh_va = aspace
            .alloc_file_vma_prepinned(
                &resolved.abs_path,
                Arc::clone(&ext4),
                dev_id,
                Arc::clone(&dev),
                ino_u32,
                0,
                4096,
                file_size.max(1),
                VmaFlags::READ,
                true,
            )
            .expect("alloc RO FileShared");
        assert_eq!(
            aspace.mprotect_range(sh_va, 4096, VmaFlags::READ | VmaFlags::WRITE),
            Err(VmmError::PermissionDenied),
            "P0-1b: mprotect(RO FileShared -> RW) must be denied"
        );

        let (ino_p, dev_id_p, dev_p, fsz_p) = ext4
            .open_and_pin_mmap_info(&resolved.rel_path, meta.ino, 0, 4096, false, false)
            .expect("open_and_pin_mmap_info for FilePrivate");
        let priv_va = aspace
            .alloc_file_vma_prepinned(
                &resolved.abs_path,
                Arc::clone(&ext4),
                dev_id_p,
                dev_p,
                ino_p,
                0,
                4096,
                fsz_p.max(1),
                VmaFlags::READ,
                false,
            )
            .expect("alloc RO FilePrivate");
        assert_eq!(
            aspace.mprotect_range(priv_va, 4096, VmaFlags::READ | VmaFlags::EXEC),
            Err(VmmError::PermissionDenied),
            "P0-1b: mprotect(non-exec FilePrivate -> RX) must be denied"
        );
        // P1-3b: FilePrivate 经 PROT_NONE 再恢复 PROT_READ 必须保留 DEMAND 标志
        aspace
            .mprotect_range(priv_va, 4096, VmaFlags::EMPTY)
            .expect("FilePrivate -> PROT_NONE");
        aspace
            .mprotect_range(priv_va, 4096, VmaFlags::READ)
            .expect("FilePrivate PROT_NONE -> PROT_READ");
        let priv_vma_ro = aspace.find_vma(priv_va).expect("find FilePrivate VMA");
        assert!(
            priv_vma_ro.flags.contains(VmaFlags::DEMAND),
            "P1-3b: FilePrivate PROT_NONE -> PROT_READ must restore VmaFlags::DEMAND"
        );
        // P0-1b: FilePrivate 提权 WRITE 必须强制置位 COW
        aspace
            .mprotect_range(priv_va, 4096, VmaFlags::READ | VmaFlags::WRITE)
            .expect("FilePrivate -> RW (CoW)");
        let priv_vma_rw = aspace.find_vma(priv_va).expect("find FilePrivate RW VMA");
        assert!(
            priv_vma_rw.flags.contains(VmaFlags::COW),
            "P0-1b: FilePrivate mprotect(RW) must force VmaFlags::COW to protect PageCache"
        );
    }

    // --- P0-2 & P1-3a: mprotect(RO) + clone_cow + mprotect(RW) 保持 COW 与硬件 RO；
    //     PROT_NONE 映射经 clone_cow 后 mprotect(PROT_READ) 必须成功且置位 USER ---
    {
        let mut parent_as = crate::mm::address_space::AddressSpace::new_user()
            .expect("parent AddressSpace for P0-2");
        let page = |data: &[u8], account| {
            let mut pages = crate::mm::address_space::PrivateFilePages::new(account, 4096, false)
                .expect("private snapshot");
            pages.page_mut(0)[..data.len()].copy_from_slice(data);
            pages
        };
        let snapshot = page(b"PARENT_SECRET_DATA", parent_as.mem_account());
        let va = parent_as
            .map_private_file_pages(0, VmaFlags::READ | VmaFlags::WRITE, false, false, snapshot)
            .expect("alloc parent private page");
        parent_as
            .mprotect_range(va, 4096, VmaFlags::READ)
            .expect("parent mprotect(RO)");

        let hidden = page(b"HIDDEN_DATA", parent_as.mem_account());
        let none_va = parent_as
            .map_private_file_pages(0, VmaFlags::EMPTY, false, false, hidden)
            .expect("alloc parent PROT_NONE page");

        let mut child_as = parent_as.clone_cow().expect("clone_cow for P0-2/P1-3a");

        // P0-2: 子进程将继承的 RO 映射提权为 RW 后，仍必须携带 COW 且硬件 PTE 不得置位 WRITABLE
        child_as
            .mprotect_range(va, 4096, VmaFlags::READ | VmaFlags::WRITE)
            .expect("child mprotect(RW)");
        let child_vma = child_as.find_vma(va).expect("child VMA");
        assert!(
            child_vma.flags.contains(VmaFlags::COW),
            "P0-2: child VMA must keep VmaFlags::COW after RO+fork+RW"
        );
        let walk = vmm::walk_va_in(child_as.pml4_phys(), VirtAddr::new(va));
        assert!(
            walk.mapped && !walk.flags.contains(PageFlags::WRITABLE),
            "P0-2: child hardware PTE must remain read-only until CoW #PF"
        );

        // P1-3a: 子进程继承的 PROT_NONE 页经 mprotect(PROT_READ) 必须成功（祖先 USER 位完整）且叶 PTE 置位 USER
        child_as
            .mprotect_range(none_va, 4096, VmaFlags::READ)
            .expect("P1-3a: child mprotect(PROT_NONE -> PROT_READ) must succeed");
        let walk_none = vmm::walk_va_in(child_as.pml4_phys(), VirtAddr::new(none_va));
        assert!(
            walk_none.mapped && walk_none.flags.contains(PageFlags::USER),
            "P1-3a: restored PROT_NONE page must have hardware USER bit"
        );
    }

    // --- P1-2: set_brk 中段 mprotect 分裂后继续增长 + clone_cow 不重叠 + 收缩零幽灵堆段 ---
    {
        let synth =
            super::build_synthetic_linux_elf64(&[0xB8, 0xE7, 0, 0, 0, 0x31, 0xFF, 0x0F, 0x05]);
        let mut aspace = elf::load_elf64(&synth)
            .expect("load synth Linux ELF for P1-2")
            .address_space;
        let base = aspace.set_brk(0);
        assert!(base > 0);
        assert_eq!(aspace.set_brk(base + 8192), base + 8192);
        aspace
            .mprotect_range(base + 4096, 4096, VmaFlags::READ)
            .expect("split UserHeap via mprotect");
        assert_eq!(aspace.set_brk(base + 12288), base + 12288);
        let cloned = aspace
            .clone_cow()
            .expect("P1-2: clone_cow must succeed (no overlapping VMAs after split+grow)");
        drop(cloned);
        assert_eq!(aspace.set_brk(base), base);
        assert!(
            !aspace.has_vma_overlap(base, base + 12288),
            "P1-2: shrinking brk back to base must leave zero ghost UserHeap VMAs"
        );
    }

    // --- P1-1: linux_readlinkat 在 cap_mode 下返回 ECAPMODE，且 session_view 下不吞掉 ".." 逃逸 ---
    {
        let (rc_rl, _, rcpt_rl) = run_linux_in_session_domain(
            "/usr/bin/busybox",
            &["busybox", "readlink", "/workspace/../../bin/busybox"],
            wt_id,
            inputs_dir,
            session_acct,
            3072,
        );
        assert_ne!(rc_rl, 0, "P1-1: readlink /workspace/../../bin/busybox must fail");
        assert!(
            rcpt_rl.sec_denies > 0,
            "P1-1: readlink .. escape must increment ExecutionReceipt.sec_denies (got {})",
            rcpt_rl.sec_denies
        );

        let mut cap_as = crate::mm::address_space::AddressSpace::new_user()
            .expect("AddressSpace for P1-1 cap_mode readlink");
        let scratch_va = cap_as
            .alloc_anon_vma(4096, VmaFlags::READ | VmaFlags::WRITE, "selftest.p1_1")
            .expect("alloc scratch for P1-1");
        let cap_tbl = CapTable::new_with_stdio().expect("CapTable for P1-1");
        let proc_cap = UserProcess::new(0, cap_as, cap_tbl);
        proc_cap.enter_cap_mode();
        let pbytes = b"/proc/self/exe\0";
        crate::user::uaccess::copy_to_user(&proc_cap.address_space, scratch_va, pbytes)
            .expect("copy path to user");
        let rc_cap = crate::user::syscall::test_linux_readlink_capmode(
            &proc_cap,
            scratch_va,
            scratch_va + 64,
            64,
        );
        assert_eq!(
            rc_cap,
            crate::user::syscall::ECAPMODE,
            "P1-1: readlink in cap_mode must return ECAPMODE"
        );
    }
}

#[cfg(all(feature = "qemu-test", target_arch = "x86_64"))]
#[inline(never)]
fn test_m2_linux(wt_id: u64, inputs: &str, account: &Arc<SandboxMemAccount>) {
    let cpus = crate::arch::x86_64::smp::online_cpu_count();
    let mode = if cpus > 1 { "smp" } else { "up" };
    let (rc, out, receipt) = run_linux_in_session_domain(
        "/usr/bin/m2_linux", &["m2_linux", mode], wt_id, inputs, account, 4096,
    );
    assert_eq!(rc, 0, "M2 musl rc={} output={}", rc, out);
    assert_eq!(out.trim(), "m2-ok");
    assert!(receipt.sec_denies > 0, "forked exec escape must be audited");

    let (rc, out, receipt) = run_linux_in_session_domain(
        "/usr/bin/m2_linux", &["m2_linux", "cancel"], wt_id, inputs, account, 4096,
    );
    assert_eq!(rc, -9, "M2 cancellation output={}", out);
    assert_eq!(out, "parked");
    assert_ne!(receipt.flags & crate::agent::receipt::RECEIPT_FLAG_ABORTED, 0);

    let script = "/usr/bin/busybox echo m2-data | /usr/bin/busybox cat > /workspace/m2.out; \
                  /usr/bin/busybox cat < /workspace/m2.out; \
                  /usr/bin/busybox ash -c 'exit 37'; echo status=$?";
    let (rc, out, _) = run_linux_in_session_domain(
        "/usr/bin/busybox", &["busybox", "ash", "-c", script], wt_id, inputs, account, 4096,
    );
    assert_eq!(rc, 0, "M2 ash rc={} output={}", rc, out);
    assert_eq!(out.trim(), "m2-data\nstatus=37");
    crate::serial_println!("[PASS] M2 Linux ABI (SSE fork/exec, pipe, wait4, ash, signals, pthread, futex, procfs, mmap/mprotect) cpus={}", cpus);
}
