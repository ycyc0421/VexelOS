//! M3b Ring 3 ELF64/CoW/Capsicum/错误隔离与 M10b SMP 并行调度自检。

use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::arch::{cpu, idt};
use crate::kprintln;
use crate::mm::buddy;
use crate::mm::slub;
use crate::sched;
use crate::sync::IrqSpinLock;

use super::build_synthetic_elf64;

/// M3b-1. 静态 ELF64 加载器安全边界校验（拒绝 W^X 违例、非法魔数与高半核越界段，零帧泄露）。
#[cfg(feature = "qemu-test")]
pub fn test_m3b_elf_loader_hardening() {
    use crate::user::elf::{self, ElfError};

    let free_before = buddy::stats().free_frames;

    // 1. 截断/非法魔数必须拒绝
    assert_eq!(elf::load_elf64(&[0u8; 16]).err(), Some(ElfError::Truncated));
    let mut bad = [0u8; 128];
    assert_eq!(elf::load_elf64(&bad).err(), Some(ElfError::InvalidHeader));

    // 2. 构造合法 ELF64 头 + 违反 W^X (PF_R|PF_W|PF_X = 7) 的 PT_LOAD 段，必须拒绝
    bad[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    bad[4] = 2; // ELFCLASS64
    bad[5] = 1; // ELFDATA2LSB
    bad[6] = 1; // EV_CURRENT
    bad[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    bad[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    bad[20..24].copy_from_slice(&1u32.to_le_bytes());
    bad[24..32].copy_from_slice(&0x0040_0000u64.to_le_bytes()); // e_entry
    bad[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff = 64
    bad[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    bad[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum = 1
    // PT_LOAD header @ offset 64
    bad[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    bad[68..72].copy_from_slice(&7u32.to_le_bytes()); // PF_R | PF_W | PF_X (W^X violation!)
    bad[72..80].copy_from_slice(&0u64.to_le_bytes()); // p_offset
    bad[80..88].copy_from_slice(&0x0040_0000u64.to_le_bytes()); // p_vaddr
    bad[96..104].copy_from_slice(&64u64.to_le_bytes()); // p_filesz
    bad[104..112].copy_from_slice(&4096u64.to_le_bytes()); // p_memsz
    assert_eq!(
        elf::load_elf64(&bad).err(),
        Some(ElfError::WriteExecuteViolation),
        "ELF64 loader must reject PF_W|PF_X segments"
    );

    // 3. 越界内核高半地址段必须拒绝
    bad[68..72].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    bad[80..88].copy_from_slice(&0xffff_8000_0000_0000u64.to_le_bytes()); // kernel VA!
    assert_eq!(
        elf::load_elf64(&bad).err(),
        Some(ElfError::BoundsViolation),
        "ELF64 loader must reject kernel-half PT_LOAD segments"
    );

    // 4. p_memsz == 0 但 p_filesz > 0 必须在跳过零长段之前被拒绝
    bad[80..88].copy_from_slice(&0x0040_0000u64.to_le_bytes());
    bad[96..104].copy_from_slice(&16u64.to_le_bytes()); // p_filesz = 16
    bad[104..112].copy_from_slice(&0u64.to_le_bytes()); // p_memsz = 0!
    assert_eq!(
        elf::load_elf64(&bad).err(),
        Some(ElfError::BoundsViolation),
        "ELF64 loader must validate p_filesz <= p_memsz before skipping p_memsz == 0"
    );

    // 5. PT_INTERP 与 PT_DYNAMIC 必须拒绝
    bad[64..68].copy_from_slice(&3u32.to_le_bytes()); // PT_INTERP
    assert_eq!(
        elf::load_elf64(&bad).err(),
        Some(ElfError::DynamicNotSupported),
        "ELF64 loader must reject PT_INTERP"
    );
    bad[64..68].copy_from_slice(&2u32.to_le_bytes()); // PT_DYNAMIC
    assert_eq!(
        elf::load_elf64(&bad).err(),
        Some(ElfError::DynamicNotSupported),
        "ELF64 loader must reject PT_DYNAMIC"
    );

    // 6. e_entry 落在同页但超出 [p_vaddr, p_vaddr + p_memsz) 的页填充区必须拒绝
    bad[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    bad[68..72].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    bad[72..80].copy_from_slice(&0u64.to_le_bytes()); // p_offset
    bad[80..88].copy_from_slice(&0x0040_0000u64.to_le_bytes()); // p_vaddr
    bad[96..104].copy_from_slice(&64u64.to_le_bytes()); // p_filesz = 64
    bad[104..112].copy_from_slice(&64u64.to_le_bytes()); // p_memsz = 64
    bad[24..32].copy_from_slice(&0x0040_0100u64.to_le_bytes()); // e_entry in page padding!
    assert_eq!(
        elf::load_elf64(&bad).err(),
        Some(ElfError::InvalidEntryPoint),
        "ELF64 loader must reject e_entry in page padding outside [p_vaddr, p_vaddr+p_memsz)"
    );

    // 7. 超出累计页数预算的超大 .bss 段必须拒绝
    bad[24..32].copy_from_slice(&0x0040_0000u64.to_le_bytes());
    bad[104..112].copy_from_slice(&(4u64 * 1024 * 1024).to_le_bytes()); // 4 MiB > 2 MiB budget
    assert_eq!(
        elf::load_elf64(&bad).err(),
        Some(ElfError::OutOfMemory),
        "ELF64 loader must enforce aggregate p_memsz page budget"
    );

    let free_after = buddy::stats().free_frames;
    assert_eq!(
        free_before, free_after,
        "ELF64 rejection leaked Buddy frames ({} -> {})",
        free_before, free_after
    );

    kprintln!("\x1b[32m[PASS]\x1b[0m ELF64 Loader Hardening: W^X + bounds + PT_INTERP/DYNAMIC + entry-range + budget + zero-leak verified");
}

/// M3b-2. 运行 `/bin/hello.elf` 验证 Ring 3 `iretq` 入口、`SYSCALL`/`SYSRET`、`getpid`、VFS 与 `/proc` 读取。
#[cfg(feature = "qemu-test")]
pub fn test_m3b_hello_ring3() {
    use crate::user;

    let syscalls_before = user::syscall::total_syscalls();
    let (pid, exit_code) =
        user::run_elf_and_wait("/bin/hello.elf").expect("failed to execute /bin/hello.elf");
    assert_eq!(exit_code, 0, "/bin/hello.elf exited with non-zero status {}", exit_code);
    let syscalls_delta = user::syscall::total_syscalls().saturating_sub(syscalls_before);
    assert!(syscalls_delta >= 6, "expected >= 6 Ring 3 syscalls from hello.elf");

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Ring 3 /bin/hello.elf: pid={} exit=0 syscalls={}",
        pid,
        syscalls_delta
    );
}

/// M3b-3. 运行 `/bin/bench_syscall.elf` 验证 Demand Paging + 真 CoW `fork()` 隔离与退出后 0 Buddy 帧泄露。
#[cfg(feature = "qemu-test")]
pub fn test_m3b_cow_fork_zero_leak() {
    use crate::mm::address_space;
    use crate::user;

    sched::reap_exited();
    let free_before = buddy::stats().free_frames;
    let cow_before = address_space::cow_fault_count();
    let demand_before = idt::demand_fault_count();

    let (pid, exit_code) = user::run_elf_and_wait("/bin/bench_syscall.elf")
        .expect("failed to execute /bin/bench_syscall.elf");
    assert_eq!(exit_code, 0, "/bin/bench_syscall.elf exited with non-zero status {}", exit_code);

    sched::reap_exited();
    let cow_delta = address_space::cow_fault_count().saturating_sub(cow_before);
    let demand_delta = idt::demand_fault_count().saturating_sub(demand_before);
    let free_after = buddy::stats().free_frames;

    assert!(demand_delta >= 4, "expected >= 4 user demand page faults in bench_syscall (got {})", demand_delta);
    assert!(cow_delta >= 4, "expected >= 4 CoW page faults in bench_syscall (got {})", cow_delta);
    assert_eq!(
        free_before, free_after,
        "bench_syscall leaked Buddy frames after exit/reap (before={}, after={}, leaked={})",
        free_before,
        free_after,
        free_before.saturating_sub(free_after)
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Ring 3 CoW fork() (/bin/bench_syscall.elf): pid={} exit=0 demand_pf=+{} cow_pf=+{} leaked_frames=0",
        pid,
        demand_delta,
        cow_delta
    );
}

/// M3b-4. 合成 Ring 3 探针验证 FreeBSD Capsicum 独占 scratch (`O_EXCL`/`EEXIST`)、`CAP_DERIVE` 降权拒绝 (`EACCES`)、
/// `CAP_ENTER` 不可逆能力模式 (`ECAPMODE` + 孙进程 `fork` 继承)、`CAP_REVOKE` 级联吊销 (`EREVOKED`) 与零泄漏清理。
#[cfg(feature = "qemu-test")]
pub fn test_m3b_capsicum_capabilities() {
    use crate::fs::{page_cache, vfs};
    use crate::user;

    fn emit_exit(c: &mut alloc::vec::Vec<u8>, code: u8) {
        c.extend_from_slice(&[0xBF, code, 0, 0, 0, 0xB8, 60, 0, 0, 0, 0x0F, 0x05, 0xEB, 0xFE]);
    }
    fn emit_expect_i8(c: &mut alloc::vec::Vec<u8>, expected: i8, fail_code: u8) {
        c.extend_from_slice(&[0x48, 0x83, 0xF8, expected as u8, 0x74, 14]);
        emit_exit(c, fail_code);
    }
    fn emit_expect_nonneg(c: &mut alloc::vec::Vec<u8>, fail_code: u8) {
        c.extend_from_slice(&[0x48, 0x85, 0xC0, 0x79, 14]);
        emit_exit(c, fail_code);
    }
    fn emit_sys_imm(c: &mut alloc::vec::Vec<u8>, nr: u32, a1: u32, a2: u32, a3: u32) -> usize {
        c.push(0xBF);
        let p = c.len();
        c.extend_from_slice(&a1.to_le_bytes());
        c.push(0xBE);
        c.extend_from_slice(&a2.to_le_bytes());
        c.push(0xBA);
        c.extend_from_slice(&a3.to_le_bytes());
        c.push(0xB8);
        c.extend_from_slice(&nr.to_le_bytes());
        c.extend_from_slice(&[0x0F, 0x05]);
        p
    }

    let mut code = alloc::vec::Vec::with_capacity(384);
    code.extend_from_slice(&[0x48, 0x83, 0xEC, 0x10]); // sub rsp, 16
    // 1. O_RDWR | O_CREAT | O_EXCL (0xC2) -> fd0 in r12
    let p_open1 = emit_sys_imm(&mut code, 2, 0, 0xC2, 0o644);
    emit_expect_nonneg(&mut code, 1);
    code.extend_from_slice(&[0x49, 0x89, 0xC4]); // mov r12, rax
    // 2. Duplicate O_EXCL -> EEXIST (-17)
    let p_open2 = emit_sys_imm(&mut code, 2, 0, 0xC2, 0o644);
    emit_expect_i8(&mut code, -17, 2);
    // 3. CAP_DERIVE(r12, CAP_READ|CAP_STAT=9) -> fd_ro in r13
    code.extend_from_slice(&[0x4C, 0x89, 0xE7, 0xBE, 9, 0, 0, 0, 0xB8, 200, 0, 0, 0, 0x0F, 0x05]);
    emit_expect_nonneg(&mut code, 3);
    code.extend_from_slice(&[0x49, 0x89, 0xC5]); // mov r13, rax
    // 4. SYS_WRITE(r13, rsp, 4) -> EACCES (-13)
    code.extend_from_slice(&[0x4C, 0x89, 0xEF, 0x48, 0x89, 0xE6, 0xBA, 4, 0, 0, 0, 0xB8, 1, 0, 0, 0, 0x0F, 0x05]);
    emit_expect_i8(&mut code, -13, 4);
    // 5. SYS_FORK() -> child enters cap_mode, tests ECAPMODE on open + unlink + grandchild fork() inheritance
    code.extend_from_slice(&[0xB8, 57, 0, 0, 0, 0x0F, 0x05]);
    emit_expect_nonneg(&mut code, 5);
    code.extend_from_slice(&[0x48, 0x85, 0xC0, 0x0F, 0x85]); // test rax, rax; jnz parent
    let jnz_parent = code.len();
    code.extend_from_slice(&0i32.to_le_bytes());

    // Child: SYS_CAP_ENTER() == 0
    code.extend_from_slice(&[0xB8, 203, 0, 0, 0, 0x0F, 0x05]);
    emit_expect_i8(&mut code, 0, 10);
    // Child: SYS_OPEN("/etc/hostname", 0, 0) == ECAPMODE (-94)
    let p_host1 = emit_sys_imm(&mut code, 2, 0, 0, 0);
    emit_expect_i8(&mut code, -94, 11);
    // Child: SYS_UNLINK(tmp, 0) == ECAPMODE (-94)
    let p_unlk_c = emit_sys_imm(&mut code, 87, 0, 0, 0);
    emit_expect_i8(&mut code, -94, 12);
    // Child: SYS_FORK() -> grandchild inherits cap_mode
    code.extend_from_slice(&[0xB8, 57, 0, 0, 0, 0x0F, 0x05]);
    emit_expect_nonneg(&mut code, 13);
    code.extend_from_slice(&[0x48, 0x85, 0xC0, 0x0F, 0x85]); // jnz child_wait
    let jnz_cwait = code.len();
    code.extend_from_slice(&0i32.to_le_bytes());
    // Grandchild: SYS_OPEN("/etc/hostname", 0, 0) == ECAPMODE (-94), exit(0)
    let p_host2 = emit_sys_imm(&mut code, 2, 0, 0, 0);
    emit_expect_i8(&mut code, -94, 14);
    emit_exit(&mut code, 0);

    // Child wait grandchild: waitpid(rax, rsp)
    let cwait_pos = code.len();
    let rel_cw = (cwait_pos as i32) - ((jnz_cwait + 4) as i32);
    code[jnz_cwait..jnz_cwait + 4].copy_from_slice(&rel_cw.to_le_bytes());
    code.extend_from_slice(&[0x48, 0x89, 0xC7, 0x48, 0x89, 0xE6, 0xB8, 61, 0, 0, 0, 0x0F, 0x05]);
    emit_expect_nonneg(&mut code, 15);
    code.extend_from_slice(&[0x83, 0x3C, 0x24, 0x00, 0x74, 14]);
    emit_exit(&mut code, 16);
    emit_exit(&mut code, 0);

    // Parent: waitpid(rax, rsp) -> status==0 -> CAP_REVOKE(r12) -> READ(r13)==EREVOKED(-128) -> close -> unlink -> exit(0)
    let parent_pos = code.len();
    let rel_p = (parent_pos as i32) - ((jnz_parent + 4) as i32);
    code[jnz_parent..jnz_parent + 4].copy_from_slice(&rel_p.to_le_bytes());
    code.extend_from_slice(&[0x48, 0x89, 0xC7, 0x48, 0x89, 0xE6, 0xB8, 61, 0, 0, 0, 0x0F, 0x05]);
    emit_expect_nonneg(&mut code, 20);
    code.extend_from_slice(&[0x83, 0x3C, 0x24, 0x00, 0x74, 14]);
    emit_exit(&mut code, 21);
    code.extend_from_slice(&[0x4C, 0x89, 0xE7, 0xB8, 201, 0, 0, 0, 0x0F, 0x05]); // CAP_REVOKE(r12)
    emit_expect_i8(&mut code, 0, 22);
    code.extend_from_slice(&[0x4C, 0x89, 0xEF, 0x48, 0x89, 0xE6, 0xBA, 1, 0, 0, 0, 0xB8, 0, 0, 0, 0, 0x0F, 0x05]); // READ(r13)
    emit_expect_i8(&mut code, -128, 23);
    code.extend_from_slice(&[0x4C, 0x89, 0xEF, 0xB8, 3, 0, 0, 0, 0x0F, 0x05]); // close(r13)
    code.extend_from_slice(&[0x4C, 0x89, 0xE7, 0xB8, 3, 0, 0, 0, 0x0F, 0x05]); // close(r12)
    let p_unlk_p = emit_sys_imm(&mut code, 87, 0, 0, 0);
    emit_expect_i8(&mut code, 0, 24);
    emit_exit(&mut code, 0);

    let tmp_va = 0x0040_0000u32 + (code.len() as u32);
    code.extend_from_slice(b"/mnt/ext4/.cap_demo_probe.tmp\0");
    let host_va = 0x0040_0000u32 + (code.len() as u32);
    code.extend_from_slice(b"/etc/hostname\0");
    for off in [p_open1, p_open2, p_unlk_c, p_unlk_p] {
        code[off..off + 4].copy_from_slice(&tmp_va.to_le_bytes());
    }
    for off in [p_host1, p_host2] {
        code[off..off + 4].copy_from_slice(&host_va.to_le_bytes());
    }
    let cap_elf = build_synthetic_elf64(&code);

    // 预热 1 轮稳定懒初始化容器与 PageCache/SLUB 缓存，再对实测轮次严格核验 Buddy/SLUB/CapTree 三重零泄漏
    let (_, warm_rc) = user::run_elf_bytes_and_wait("cap-probe-warm", &cap_elf)
        .expect("warmup cap-probe failed");
    assert_eq!(warm_rc, 0, "warmup cap-probe exited non-zero: {}", warm_rc);
    vfs::sync_all().expect("vfs::sync_all after cap-probe warmup");
    sched::reap_exited();

    let free_before = buddy::stats().free_frames;
    let slab_before = buddy::stats().slab_frames;
    let pc_before = page_cache::stats().cached_pages;
    let rd_before = crate::drivers::block::ramdisk_overlay_frames();
    let slub_before = slub::snapshot();
    let audit_before = user::cap::audit_stats();
    let cap_nodes_before = user::cap::active_node_count();

    let (pid, exit_code) = user::run_elf_bytes_and_wait("cap-probe", &cap_elf)
        .expect("failed to execute cap-probe");
    assert_eq!(exit_code, 0, "cap-probe exited with non-zero status {}", exit_code);

    vfs::sync_all().expect("vfs::sync_all after cap-probe");
    sched::reap_exited();
    assert_eq!(user::cap::active_node_count(), cap_nodes_before, "cap-probe leaked CAP_TREE nodes!");

    {
        let entries = vfs::readdir("/mnt/ext4").expect("readdir /mnt/ext4 after cap-probe");
        assert!(!entries.iter().any(|e| e.name.starts_with(".cap_demo_")), "cap-probe left residual scratch file!");
    }

    let free_after = buddy::stats().free_frames;
    let slab_after = buddy::stats().slab_frames;
    let pc_after = page_cache::stats().cached_pages;
    let rd_after = crate::drivers::block::ramdisk_overlay_frames();
    let slub_after = slub::snapshot();
    let net_buddy_leaked = ((free_before as isize) - (free_after as isize))
        - ((pc_after as isize) - (pc_before as isize))
        - ((slab_after as isize) - (slab_before as isize))
        - ((rd_after as isize) - (rd_before as isize));
    assert_eq!(net_buddy_leaked, 0, "cap-probe leaked {} Buddy frames", net_buddy_leaked);
    assert_eq!(slub_after.total_active_objects, slub_before.total_active_objects, "cap-probe leaked SLUB objects");
    assert_eq!(slub_after.large_active_pages, slub_before.large_active_pages, "cap-probe leaked SLUB large pages");

    let audit_after = user::cap::audit_stats();
    assert!(audit_after.derives > audit_before.derives, "expected CAP_DERIVE audit event");
    assert!(audit_after.revokes > audit_before.revokes, "expected CAP_REVOKE audit event");
    assert!(audit_after.cap_denials > audit_before.cap_denials, "expected EACCES CAP_DENIED audit event");
    assert!(audit_after.revoked_denials > audit_before.revoked_denials, "expected EREVOKED audit event");
    assert!(audit_after.cap_mode_enters > audit_before.cap_mode_enters, "expected CAP_ENTER audit event");
    assert!(
        audit_after.cap_mode_denials >= audit_before.cap_mode_denials + 3,
        "expected >= 3 ECAPMODE audit events (open + unlink + inherited fork open)"
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Capsicum Capability FD (O_EXCL+fork probe): pid={} exit=0 derives={} revokes={} EACCES={} ECAPMODE={} EREVOKED={} leaked_frames=0",
        pid,
        audit_after.derives - audit_before.derives,
        audit_after.revokes - audit_before.revokes,
        audit_after.cap_denials - audit_before.cap_denials,
        audit_after.cap_mode_denials - audit_before.cap_mode_denials,
        audit_after.revoked_denials - audit_before.revoked_denials
    );
}

/// M3b-5. 紧凑合成 Ring 3 越界读探针验证非法内核地址访问被安全捕获为 `-11` (`SIGSEGV`) 且内核健康零泄漏。
#[cfg(feature = "qemu-test")]
pub fn test_m3b_user_fault_containment() {
    use crate::user;

    sched::reap_exited();
    let free_before = buddy::stats().free_frames;
    let audit_before = user::cap::audit_stats();

    // movabs rax, 0xffff800000000000; mov rax, [rax]; jmp .
    let fault_code: [u8; 15] = [
        0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0xFF, 0xFF,
        0x48, 0x8B, 0x00,
        0xEB, 0xFE,
    ];
    let fault_elf = build_synthetic_elf64(&fault_code);
    let (pid, exit_code) = user::run_elf_bytes_and_wait("fault-probe", &fault_elf)
        .expect("failed to execute synthetic fault probe");
    assert_eq!(
        exit_code, -11,
        "synthetic fault probe must be terminated with -11 (SIGSEGV), got {}",
        exit_code
    );

    sched::reap_exited();
    let audit_after = user::cap::audit_stats();
    assert!(
        audit_after.user_faults > audit_before.user_faults,
        "expected USER_FAULT audit event for fault probe"
    );
    let free_after = buddy::stats().free_frames;
    assert_eq!(
        free_before, free_after,
        "fault probe termination leaked Buddy frames (before={}, after={})",
        free_before, free_after
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Ring 3 Fault Containment (synthetic probe): pid={} exit=-11 (SIGSEGV) user_faults={} leaked_frames=0",
        pid,
        audit_after.user_faults - audit_before.user_faults
    );
}


/// M3b-6. 重复 Ring 3 spawn 与 CoW `fork()` 压力回归：严格验证 SLUB 活跃对象数与 Buddy 空闲帧均 0 泄露（消除 128B 堆闭包泄露）。
#[cfg(feature = "qemu-test")]
pub fn test_m3b_repeated_spawn_fork_zero_leak() {
    use crate::user;

    // 预热 1 轮使懒初始化容器稳定，随后精确核对 SLUB 活跃对象与 Buddy 空闲帧回归基线
    let (_, rc_w1) = user::run_elf_and_wait("/bin/hello.elf").expect("warmup hello.elf");
    assert_eq!(rc_w1, 0);
    let (_, rc_w2) = user::run_elf_and_wait("/bin/bench_syscall.elf").expect("warmup bench_syscall.elf");
    assert_eq!(rc_w2, 0);
    sched::reap_exited();

    let buddy_before = buddy::stats().free_frames;
    let slub_before = slub::snapshot();

    const ROUNDS: usize = 4;
    for _ in 0..ROUNDS {
        let (_, rc1) = user::run_elf_and_wait("/bin/hello.elf").expect("repeat hello.elf");
        assert_eq!(rc1, 0);
        let (_, rc2) = user::run_elf_and_wait("/bin/bench_syscall.elf").expect("repeat bench_syscall.elf");
        assert_eq!(rc2, 0);
        sched::reap_exited();
    }

    let buddy_after = buddy::stats().free_frames;
    let slub_after = slub::snapshot();

    assert_eq!(
        slub_after.total_active_objects, slub_before.total_active_objects,
        "Repeated Ring 3 spawn/fork leaked SLUB objects ({} -> {})",
        slub_before.total_active_objects, slub_after.total_active_objects
    );
    assert_eq!(
        slub_after.large_active_pages, slub_before.large_active_pages,
        "Repeated Ring 3 spawn/fork leaked SLUB large pages ({} -> {})",
        slub_before.large_active_pages, slub_after.large_active_pages
    );
    assert_eq!(
        buddy_after, buddy_before,
        "Repeated Ring 3 spawn/fork leaked Buddy frames ({} -> {})",
        buddy_before, buddy_after
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Ring 3 Spawn/Fork Zero-Leak ({}x hello+cow): slub_objs {}=={}, buddy_free {}=={}",
        ROUNDS,
        slub_before.total_active_objects,
        slub_after.total_active_objects,
        buddy_before,
        buddy_after
    );
}

/// M3b-7. 验证 `waitpid` 非子进程/高位截断拒绝、通配 `waitpid(-1)` 任意子进程先退出唤醒、`EFAULT` 僵尸保留及 `PROT_NONE` 拒绝。
#[cfg(feature = "qemu-test")]
pub fn test_m3b_waitpid_and_syscall_hardening() {
    use crate::user;
    use crate::user::syscall::ECHILD;

    sched::reap_exited();
    let buddy_before = buddy::stats().free_frames;
    let my_pid = sched::current_tid();

    // 1. 通配 waitpid(-1) 唤醒验证：老子进程 A 休眠 10 ticks 后退出 11，新子进程 B 立即退出 22
    let mut sleep_code = Vec::new();
    // mov eax, 35 (SYS_SLEEP); mov edi, 10; syscall; mov eax, 60 (SYS_EXIT); mov edi, 11; syscall; jmp .
    sleep_code.extend_from_slice(&[0xB8, 35, 0, 0, 0]);
    sleep_code.extend_from_slice(&[0xBF, 10, 0, 0, 0]);
    sleep_code.extend_from_slice(&[0x0F, 0x05]);
    sleep_code.extend_from_slice(&[0xB8, 60, 0, 0, 0]);
    sleep_code.extend_from_slice(&[0xBF, 11, 0, 0, 0]);
    sleep_code.extend_from_slice(&[0x0F, 0x05, 0xEB, 0xFE]);

    let fast_code: [u8; 14] = [
        0xB8, 60, 0, 0, 0, // mov eax, 60 (SYS_EXIT)
        0xBF, 22, 0, 0, 0, // mov edi, 22
        0x0F, 0x05,        // syscall
        0xEB, 0xFE,        // jmp .
    ];

    let elf_a = build_synthetic_elf64(&sleep_code);
    let elf_b = build_synthetic_elf64(&fast_code);

    let pid_a = user::exec_elf_from_bytes("wait-slow", &elf_a).expect("spawn slow child A");
    let pid_b = user::exec_elf_from_bytes("wait-fast", &elf_b).expect("spawn fast child B");

    // 校验非子进程、错误父进程与 64-bit 高位截断 PID 均被严格拒绝 (ECHILD)
    let trunc_pid = (1i64 << 32) | (pid_a as i64);
    assert_eq!(
        user::waitpid_peek_for_parent(my_pid, trunc_pid, None),
        Err(ECHILD),
        "waitpid must reject high-bit truncated PID"
    );
    assert_eq!(
        user::waitpid_peek_for_parent(my_pid, 99_999, None),
        Err(ECHILD),
        "waitpid must reject non-child PID"
    );
    assert_eq!(
        user::waitpid_peek_for_parent(9_999, pid_a as i64, None),
        Err(ECHILD),
        "waitpid must reject non-parent caller"
    );

    // 通配 waitpid(-1) 必须被先退出的子进程 B 唤醒（而非死等老子进程 A）
    let (first_pid, first_rc) =
        user::waitpid_peek_for_parent(my_pid, -1, None).expect("wildcard waitpid(-1) #1");
    assert_eq!(
        (first_pid, first_rc),
        (pid_b, 22),
        "wildcard waitpid(-1) must wake on faster younger child B first"
    );
    // 验证未消费前僵尸记录保持存在，随后消费并等待慢子进程 A
    assert_eq!(
        user::waitpid_peek_for_parent(my_pid, pid_b as i64, None),
        Ok((pid_b, 22))
    );
    user::consume_zombie(my_pid, pid_b, None);

    let (second_pid, second_rc) =
        user::waitpid_peek_for_parent(my_pid, -1, None).expect("wildcard waitpid(-1) #2");
    assert_eq!((second_pid, second_rc), (pid_a, 11));
    user::consume_zombie(my_pid, pid_a, None);

    // 2. 端到端 Ring 3 探针：验证 mmap(PROT_NONE/unknown)->EINVAL、waitpid(non-child/trunc)->ECHILD、
    //    以及 waitpid(child, 0x10)->EFAULT 保留僵尸后重试 waitpid(child, &status) 仍精确取得退出码 42！
    let mut probe = Vec::new();
    let emit_fail_if_ne = |buf: &mut Vec<u8>, err_code: u8| {
        // je +12 (跳过 12 字节退出序列)
        buf.extend_from_slice(&[0x74, 0x0C]);
        buf.extend_from_slice(&[0xBF, err_code, 0, 0, 0]); // mov edi, err_code (5B)
        buf.extend_from_slice(&[0xB8, 60, 0, 0, 0]);       // mov eax, 60       (5B)
        buf.extend_from_slice(&[0x0F, 0x05]);              // syscall           (2B)
    };
    // (a) SYS_MMAP_ANON(0, 4096, 0) == EINVAL (-22 = 0xEA)
    probe.extend_from_slice(&[0x31, 0xFF]);                // xor edi, edi
    probe.extend_from_slice(&[0xBE, 0x00, 0x10, 0x00, 0x00]); // mov esi, 4096
    probe.extend_from_slice(&[0x31, 0xD2]);                // xor edx, edx (PROT_NONE)
    probe.extend_from_slice(&[0xB8, 9, 0, 0, 0, 0x0F, 0x05]); // SYS_MMAP_ANON
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0xEA]);    // cmp rax, -22
    emit_fail_if_ne(&mut probe, 1);

    // (b) SYS_MMAP_ANON(0, 4096, 0x80) == EINVAL (-22)
    probe.extend_from_slice(&[0x31, 0xFF]);
    probe.extend_from_slice(&[0xBE, 0x00, 0x10, 0x00, 0x00]);
    probe.extend_from_slice(&[0xBA, 0x80, 0x00, 0x00, 0x00]); // mov edx, 0x80 (unknown prot)
    probe.extend_from_slice(&[0xB8, 9, 0, 0, 0, 0x0F, 0x05]);
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0xEA]);
    emit_fail_if_ne(&mut probe, 2);

    // (c) SYS_WAITPID(1, 0) == ECHILD (-10 = 0xF6)
    probe.extend_from_slice(&[0xBF, 1, 0, 0, 0]);          // mov edi, 1
    probe.extend_from_slice(&[0x31, 0xF6]);                // xor esi, esi
    probe.extend_from_slice(&[0xB8, 61, 0, 0, 0, 0x0F, 0x05]); // SYS_WAITPID
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0xF6]);    // cmp rax, -10
    emit_fail_if_ne(&mut probe, 3);

    // (d) SYS_FORK(): child exits 42, parent stores child_pid in r12
    probe.extend_from_slice(&[0xB8, 57, 0, 0, 0, 0x0F, 0x05]); // SYS_FORK
    probe.extend_from_slice(&[0x48, 0x85, 0xC0]);          // test rax, rax
    probe.extend_from_slice(&[0x75, 0x0C]);                // jnz +12 (parent)
    probe.extend_from_slice(&[0xBF, 42, 0, 0, 0]);         // child: mov edi, 42 (5B)
    probe.extend_from_slice(&[0xB8, 60, 0, 0, 0]);         // child: mov eax, 60 (5B)
    probe.extend_from_slice(&[0x0F, 0x05]);                // child: syscall     (2B)
    probe.extend_from_slice(&[0x49, 0x89, 0xC4]);          // mov r12, rax

    // (e) SYS_WAITPID((1<<32) | child_pid, 0) == ECHILD (-10)
    probe.extend_from_slice(&[0x48, 0xBF, 0, 0, 0, 0, 1, 0, 0, 0]); // movabs rdi, 1<<32
    probe.extend_from_slice(&[0x4C, 0x09, 0xE7]);          // or rdi, r12
    probe.extend_from_slice(&[0x31, 0xF6]);                // xor esi, esi
    probe.extend_from_slice(&[0xB8, 61, 0, 0, 0, 0x0F, 0x05]);
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0xF6]);    // cmp rax, -10
    emit_fail_if_ne(&mut probe, 4);

    // (f) SYS_WAITPID(child_pid, 0x10) == EFAULT (-14 = 0xF2)，且不得丢弃僵尸退出码
    probe.extend_from_slice(&[0x4C, 0x89, 0xE7]);          // mov rdi, r12
    probe.extend_from_slice(&[0xBE, 0x10, 0, 0, 0]);       // mov esi, 0x10 (bad user ptr)
    probe.extend_from_slice(&[0xB8, 61, 0, 0, 0, 0x0F, 0x05]);
    probe.extend_from_slice(&[0x48, 0x83, 0xF8, 0xF2]);    // cmp rax, -14
    emit_fail_if_ne(&mut probe, 5);

    // (g) 重试 SYS_WAITPID(child_pid, rsp) 必须返回 child_pid 且 [rsp] == 42
    probe.extend_from_slice(&[0x48, 0x83, 0xEC, 0x10]);    // sub rsp, 16
    probe.extend_from_slice(&[0xC7, 0x04, 0x24, 0, 0, 0, 0]); // mov dword ptr [rsp], 0
    probe.extend_from_slice(&[0x4C, 0x89, 0xE7]);          // mov rdi, r12
    probe.extend_from_slice(&[0x48, 0x89, 0xE6]);          // mov rsi, rsp
    probe.extend_from_slice(&[0xB8, 61, 0, 0, 0, 0x0F, 0x05]);
    probe.extend_from_slice(&[0x4C, 0x39, 0xE0]);          // cmp rax, r12
    emit_fail_if_ne(&mut probe, 6);
    probe.extend_from_slice(&[0x83, 0x3C, 0x24, 42]);      // cmp dword ptr [rsp], 42
    emit_fail_if_ne(&mut probe, 7);

    // exit(0)
    probe.extend_from_slice(&[0xBF, 0, 0, 0, 0, 0xB8, 60, 0, 0, 0, 0x0F, 0x05, 0xEB, 0xFE]);

    let probe_elf = build_synthetic_elf64(&probe);
    let (_, probe_rc) =
        user::run_elf_bytes_and_wait("wait-probe", &probe_elf).expect("run waitpid Ring 3 probe");
    assert_eq!(
        probe_rc, 0,
        "waitpid/mmap Ring 3 hardening probe failed at step {}",
        probe_rc
    );
    drop(probe_elf);
    drop(probe);
    drop(elf_b);
    drop(elf_a);
    drop(sleep_code);

    sched::reap_exited();
    let buddy_after = buddy::stats().free_frames;
    assert_eq!(
        buddy_before, buddy_after,
        "waitpid hardening test leaked Buddy frames ({} -> {})",
        buddy_before, buddy_after
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m waitpid & Syscall Hardening: non-child/u64-trunc rejected, wildcard(-1) fast-child-first, EFAULT zombie retained, PROT_NONE->EINVAL ok"
    );
}

/// M3b-8. 验证 Capsicum 全局节点数上限 (`MAX_CAP_NODES=512`)、最大派生深度 (`MAX_CAP_DEPTH=16`) 与有界剪枝零泄露。
#[cfg(feature = "qemu-test")]
pub fn test_m3b_capsicum_quotas() {
    use crate::user::cap::{self, CapError, CapRights, MAX_CAP_DEPTH, MAX_CAP_NODES};

    let base_nodes = cap::active_node_count();

    // 1. 验证最大派生深度 MAX_CAP_DEPTH (16)
    let root = cap::create_root_token(CapRights::ALL).expect("create cap root");
    let mut chain = Vec::with_capacity((MAX_CAP_DEPTH as usize) + 1);
    chain.push(root);
    let mut cur = root;
    for _ in 0..MAX_CAP_DEPTH {
        let (child, _) = cap::derive_token(cur, CapRights::ALL).expect("derive within depth limit");
        chain.push(child);
        cur = child;
    }
    assert_eq!(
        cap::derive_token(cur, CapRights::ALL),
        Err(CapError::MaxDepth),
        "Capsicum derivation beyond MAX_CAP_DEPTH={} must fail with MaxDepth",
        MAX_CAP_DEPTH
    );
    let (revoked_cnt, _) = cap::revoke_token(root).expect("bounded cascade revoke");
    assert_eq!(revoked_cnt, (MAX_CAP_DEPTH as usize) + 1);
    for id in chain {
        cap::release_token(id);
    }
    assert_eq!(
        cap::active_node_count(),
        base_nodes,
        "Capsicum depth chain leaked nodes after revoke+release"
    );

    // 2. 验证全局节点总数配额 MAX_CAP_NODES (512)
    let avail = MAX_CAP_NODES.saturating_sub(base_nodes);
    let mut roots = Vec::with_capacity(avail);
    for _ in 0..avail {
        let id = cap::create_root_token(CapRights::ALL).expect("fill cap tree to quota");
        roots.push(id);
    }
    assert_eq!(cap::active_node_count(), MAX_CAP_NODES);
    assert_eq!(
        cap::create_root_token(CapRights::ALL),
        Err(CapError::QuotaExceeded),
        "create_root_token must reject above MAX_CAP_NODES"
    );
    assert_eq!(
        cap::derive_token(roots[0], CapRights::READ),
        Err(CapError::QuotaExceeded),
        "derive_token must reject above MAX_CAP_NODES"
    );
    for id in roots {
        cap::release_token(id);
    }
    assert_eq!(
        cap::active_node_count(),
        base_nodes,
        "Capsicum quota fill leaked nodes after release"
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Capsicum Quotas: max_depth={} & max_nodes={} enforced, bounded revoke+prune zero-leak ok",
        MAX_CAP_DEPTH,
        MAX_CAP_NODES
    );
}

/// M3b-9. 验证硬件 Ring 3 FP/SIMD 陷阱策略（`#NM`/`#UD` -> `-4 SIGILL`）与非法用户 `RIP`/`RSP` 返回帧安全隔离。
#[cfg(feature = "qemu-test")]
pub fn test_m3b_fp_nm_and_return_frame_containment() {
    use crate::arch::syscall::{
        USER_RFLAGS_ALLOW_MASK, USER_RFLAGS_FORCE_MASK, UserEntryFrame, sanitize_user_frame,
    };
    use crate::mm::addr::USER_LIMIT;
    use crate::mm::address_space::AddressSpace;
    use crate::user::{self, UserProcess, cap::CapTable};

    sched::reap_exited();
    let buddy_before = buddy::stats().free_frames;

    // 1. 校验硬件控制位 CR0.TS=1, CR0.EM=1, CR0.MP=1, CR4.OSFXSR=0, CR4.OSXMMEXCPT=0
    assert!(
        cpu::verify_fp_trap_hw(),
        "Hardware FP/SIMD trap policy (CR0.TS=1, CR4.OSFXSR=0, CR4.OSXMMEXCPT=0) must be active"
    );

    // 2. 校验统一 sanitize_user_frame：拒绝非规范/内核 RIP 与 RSP，白名单清洗 RFLAGS
    assert!(sanitize_user_frame(USER_LIMIT, 0x0000_7fff_0000_0000, 0x0202).is_err());
    assert!(sanitize_user_frame(0xffff_8000_0000_0000, 0x0000_7fff_0000_0000, 0x0202).is_err());
    assert!(sanitize_user_frame(0x0040_0000, USER_LIMIT, 0x0202).is_err());
    assert!(sanitize_user_frame(0x0040_0000, 0xffff_8000_0000_0000, 0x0202).is_err());
    let (rip_ok, rsp_ok, clean_rf) = sanitize_user_frame(
        0x0040_0000,
        0x0000_7fff_0000_0000,
        0xFFFF_FFFF_FFFF_FFFF & !(1 << 9), // 故意清 IF=0 且置位 IOPL/TF/NT/AC/高位
    )
    .expect("valid canonical user RIP/RSP must pass sanitize_user_frame");
    assert_eq!(rip_ok, 0x0040_0000);
    assert_eq!(rsp_ok, 0x0000_7fff_0000_0000);
    assert_eq!(clean_rf, USER_RFLAGS_ALLOW_MASK | USER_RFLAGS_FORCE_MASK);

    // 3. Ring 3 执行 x87 `fldz` -> 确定性触发 #NM (vector 7) 并仅终止该违规任务 (-4 SIGILL)
    let nm_before = idt::nm_trap_count();
    let x87_elf = build_synthetic_elf64(&[0xD9, 0xEE, 0xEB, 0xFE]); // fldz; jmp .
    let (_, x87_rc) = user::run_elf_bytes_and_wait("fp-nm-probe", &x87_elf)
        .expect("run Ring 3 x87 #NM probe");
    assert_eq!(
        x87_rc, -4,
        "Ring 3 x87 instruction must terminate with -4 (SIGILL), got {}",
        x87_rc
    );
    assert!(
        idt::nm_trap_count() > nm_before,
        "Expected Ring 3 x87 probe to trap #NM (vector 7)"
    );

    // 4. Ring 3 执行 SSE `xorps xmm0, xmm0` -> 确定性触发 #UD (CR4.OSFXSR=0) 并仅终止该违规任务 (-4 SIGILL)
    let sse_elf = build_synthetic_elf64(&[0x0F, 0x57, 0xC0, 0xEB, 0xFE]); // xorps xmm0, xmm0; jmp .
    let (_, sse_rc) = user::run_elf_bytes_and_wait("sse-ud-probe", &sse_elf)
        .expect("run Ring 3 SSE probe");
    assert_eq!(
        sse_rc, -4,
        "Ring 3 SSE instruction must terminate with -4 (SIGILL), got {}",
        sse_rc
    );

    // 5. Ring 3 设置内核态非法 RSP (`0xffff_8000_0000_0000`) 发起 SYSCALL -> 在 swapgs/sysretq 前安全拦截并终止 (-11)
    let audit_before = user::cap::audit_stats();
    let bad_rsp_code: [u8; 19] = [
        0x48, 0xBC, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0xFF, 0xFF, // movabs rsp, 0xffff800000000000
        0xB8, 39, 0, 0, 0, // mov eax, 39 (SYS_GETPID)
        0x0F, 0x05,        // syscall
        0xEB, 0xFE,        // jmp .
    ];
    let bad_rsp_elf = build_synthetic_elf64(&bad_rsp_code);
    let (_, bad_rsp_rc) = user::run_elf_bytes_and_wait("bad-rsp-probe", &bad_rsp_elf)
        .expect("run Ring 3 bad RSP syscall probe");
    assert_eq!(
        bad_rsp_rc, -11,
        "Bad user RSP on syscall return must be terminated with -11, got {}",
        bad_rsp_rc
    );

    // 6. 非规范用户返回地址 (`0x0000_8000_0000_0000`) 进入 `return_to_usermode_iretq` -> 在 swapgs/iretq 前安全拦截 (-11)
    let bad_as = AddressSpace::new_user().expect("alloc AS for non-canonical RIP probe");
    let bad_pml4 = bad_as.pml4_phys();
    let bad_pcid = bad_as.pcid();
    let my_pid = sched::current_tid();
    let bad_caps = CapTable::new_with_stdio().expect("alloc caps for non-canonical RIP probe");
    let bad_proc = Arc::new(UserProcess::new(my_pid, bad_as, bad_caps));
    let mut bad_frame = UserEntryFrame::default();
    bad_frame.rcx = 0x0000_8000_0000_0000; // non-canonical RIP!
    bad_frame.r11 = 0x0202;
    bad_frame.user_rsp = 0x0000_7fff_0000_0000;
    let bad_rip_tid = sched::spawn_user_task("bad-rip-probe", bad_pml4, bad_pcid, bad_proc, bad_frame)
        .expect("spawn bad RIP probe");
    let (waited_bad, bad_rip_rc) =
        user::waitpid_peek_for_parent(my_pid, bad_rip_tid as i64, None).expect("wait bad RIP probe");
    user::consume_zombie(my_pid, waited_bad, None);
    assert_eq!(
        bad_rip_rc, -11,
        "Non-canonical RIP on iretq must be terminated with -11, got {}",
        bad_rip_rc
    );

    let audit_after = user::cap::audit_stats();
    assert!(
        audit_after.sysret_blocked >= audit_before.sysret_blocked + 2,
        "Expected >= 2 SYSRET_BLK audit events (bad RSP + non-canonical RIP)"
    );
    drop(bad_rsp_elf);
    drop(sse_elf);
    drop(x87_elf);

    sched::reap_exited();
    let buddy_after = buddy::stats().free_frames;
    assert_eq!(
        buddy_before, buddy_after,
        "FP/return-frame containment test leaked Buddy frames ({} -> {})",
        buddy_before, buddy_after
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Ring 3 FP/SIMD Trap & Return-Frame Containment: CR0.TS=1 #NM(-4) + SSE(-4) + bad-RSP(-11) + non-canonical-RIP(-11) blocked cleanly (0 leaked)"
    );
}

/// M10b: 真多核 SMP 并行调度、跨核 `IPI_RESCHED`、多核并行 Ring 3 CoW 执行与零泄露自检。
#[cfg(feature = "qemu-test")]
#[inline(never)]
pub fn test_m10b_smp_parallel_sched() {
    use core::sync::atomic::{AtomicI32, AtomicU32};
    use crate::arch::{percpu, smp};

    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();

    let buddy_before = buddy::stats();
    let slub_before = slub::snapshot();
    let pc_before = crate::fs::page_cache::stats().cached_pages;
    let rd_before = crate::drivers::block::ramdisk_overlay_frames();
    let online = smp::online_cpu_count().max(1);
    let resched_before = sched::total_ipi_resched();
    let tlb_before = smp::tlb_shootdown_total();

    const ITERS_PER_WORKER: u64 = 50_000;
    let (distinct_cpus, total_work, expected_work, cow_rc, hello_rc) = {
        // 1. 全在线核并行内核工作线程（原子起点屏障确保真硬件并行）
        let started = Arc::new(AtomicUsize::new(0));
        let cpu_bitmap = Arc::new(AtomicU32::new(0));
        let work_sum = Arc::new(IrqSpinLock::new(0u64));

        let mut tids = Vec::with_capacity(online);
        let mut exp_sum = 0u64;
        for idx in 0..online {
            for k in 1..=ITERS_PER_WORKER {
                exp_sum = exp_sum.wrapping_add(k ^ (idx as u64));
            }
            let st = Arc::clone(&started);
            let bm = Arc::clone(&cpu_bitmap);
            let ws = Arc::clone(&work_sum);
            let name = format!("m10b-w{}", idx);
            let tid = sched::spawn(&name, move || {
                let c0 = percpu::current_cpu_id();
                bm.fetch_or(1u32 << (c0 & 31), Ordering::AcqRel);
                st.fetch_add(1, Ordering::AcqRel);
                let mut spin = 0u64;
                while st.load(Ordering::Acquire) < online && spin < 20_000_000 {
                    spin += 1;
                    core::hint::spin_loop();
                }
                let c1 = percpu::current_cpu_id();
                bm.fetch_or(1u32 << (c1 & 31), Ordering::AcqRel);
                let mut local = 0u64;
                for k in 1..=ITERS_PER_WORKER {
                    local = local.wrapping_add(k ^ (idx as u64));
                }
                let mut g = ws.lock();
                *g = g.wrapping_add(local);
            })
            .expect("M10b: spawn parallel kernel worker failed");
            tids.push(tid);
        }

        for tid in tids {
            sched::join(tid);
        }

        let distinct = cpu_bitmap.load(Ordering::Acquire).count_ones() as usize;
        let got_sum = *work_sum.lock();

        // 2. 并行 Ring 3 多核执行：并发运行 /bin/bench_syscall.elf (mmap+fork+CoW+TLB Shootdown) 与 /bin/hello.elf
        let r3_started = Arc::new(AtomicUsize::new(0));
        let cow_exit = Arc::new(AtomicI32::new(-1));
        let hello_exit = Arc::new(AtomicI32::new(-1));

        let s1 = Arc::clone(&r3_started);
        let ce = Arc::clone(&cow_exit);
        let t_cow = sched::spawn("m10b-r3-cow", move || {
            s1.fetch_add(1, Ordering::AcqRel);
            let mut spin = 0u64;
            while s1.load(Ordering::Acquire) < 2 && spin < 10_000_000 {
                spin += 1;
                core::hint::spin_loop();
            }
            let (_, rc) = crate::user::run_elf_and_wait("/bin/bench_syscall.elf")
                .expect("M10b: parallel /bin/bench_syscall.elf failed");
            ce.store(rc, Ordering::Release);
        })
        .expect("M10b: spawn m10b-r3-cow failed");

        let s2 = Arc::clone(&r3_started);
        let he = Arc::clone(&hello_exit);
        let t_hello = sched::spawn("m10b-r3-hello", move || {
            s2.fetch_add(1, Ordering::AcqRel);
            let mut spin = 0u64;
            while s2.load(Ordering::Acquire) < 2 && spin < 10_000_000 {
                spin += 1;
                core::hint::spin_loop();
            }
            let (_, rc) = crate::user::run_elf_and_wait("/bin/hello.elf")
                .expect("M10b: parallel /bin/hello.elf failed");
            he.store(rc, Ordering::Release);
        })
        .expect("M10b: spawn m10b-r3-hello failed");

        sched::join(t_cow);
        sched::join(t_hello);

        (
            distinct,
            got_sum,
            exp_sum,
            cow_exit.load(Ordering::Acquire),
            hello_exit.load(Ordering::Acquire),
        )
    };

    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();

    assert_eq!(
        distinct_cpus, online,
        "M10b: expected parallel workers on all {} online CPUs, observed {}",
        online, distinct_cpus
    );
    assert_eq!(
        total_work, expected_work,
        "M10b: parallel worker accumulation mismatch"
    );
    assert_eq!(cow_rc, 0, "M10b: parallel /bin/bench_syscall.elf exited {}", cow_rc);
    assert_eq!(
        hello_rc, 0,
        "M10b: parallel /bin/hello.elf exited {}",
        hello_rc
    );

    let (exit_res, exit_exited) = crate::user::debug_exit_table_counts();
    assert_eq!(
        (exit_res, exit_exited),
        (0, 0),
        "M10b: EXIT_TABLE not clean after parallel Ring 3 (reserved={}, exited={})",
        exit_res,
        exit_exited
    );

    let tlb_after = smp::tlb_shootdown_total();
    assert!(
        tlb_after > tlb_before,
        "M10b: expected tlb_shootdown_total to increase during parallel Ring 3 CoW ({} -> {})",
        tlb_before,
        tlb_after
    );

    let resched_delta = sched::total_ipi_resched().saturating_sub(resched_before);
    if online > 1 {
        assert!(
            resched_delta > 0,
            "M10b: expected IPI_RESCHED > 0 on {}-core SMP",
            online
        );
    }

    let buddy_after = buddy::stats();
    let slub_after = slub::snapshot();
    let pc_after = crate::fs::page_cache::stats().cached_pages;
    let rd_after = crate::drivers::block::ramdisk_overlay_frames();

    let raw_buddy_delta = (buddy_before.free_frames as isize) - (buddy_after.free_frames as isize);
    let pc_delta = (pc_after as isize) - (pc_before as isize);
    let slab_delta = (buddy_after.slab_frames as isize) - (buddy_before.slab_frames as isize);
    let rd_delta = (rd_after as isize) - (rd_before as isize);
    let net_buddy_leaked = raw_buddy_delta - pc_delta - slab_delta - rd_delta;
    assert_eq!(
        net_buddy_leaked, 0,
        "M10b: Buddy frame leak detected (net={}, raw={}, pc={}, slab={}, rd={})",
        net_buddy_leaked, raw_buddy_delta, pc_delta, slab_delta, rd_delta
    );
    assert_eq!(
        slub_after.total_active_objects, slub_before.total_active_objects,
        "M10b: SLUB active object leak ({} -> {})",
        slub_before.total_active_objects, slub_after.total_active_objects
    );
    assert_eq!(
        slub_after.large_active_pages, slub_before.large_active_pages,
        "M10b: SLUB large page leak ({} -> {})",
        slub_before.large_active_pages, slub_after.large_active_pages
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m M10b Multi-Core SMP Scheduler & Parallel Ring 3: cpus={} distinct_worker_cpus={} parallel_ring3=ok resched_ipi={} zero_leak=ok",
        online,
        distinct_cpus,
        resched_delta,
    );
}

/// 仅限 `qemu-test`：在多任务 TID 1 中执行 M3b Ring 3、CoW fork、ELF64 与 Capsicum 全栈自检套件。
#[cfg(feature = "qemu-test")]
pub fn run_all_m3b_selftests(_strict_smoke: bool) {
    kprintln!("\x1b[1;36m--- VexelOS M3b Ring 3 SYSCALL/SYSRET, CoW fork & Capsicum Self-Tests ---\x1b[0m");
    test_m3b_elf_loader_hardening();
    test_m3b_hello_ring3();
    test_m3b_cow_fork_zero_leak();
    test_m3b_capsicum_capabilities();
    test_m3b_user_fault_containment();
    test_m3b_repeated_spawn_fork_zero_leak();
    test_m3b_waitpid_and_syscall_hardening();
    test_m3b_capsicum_quotas();
    test_m3b_fp_nm_and_return_frame_containment();
    test_m10b_smp_parallel_sched();
}

