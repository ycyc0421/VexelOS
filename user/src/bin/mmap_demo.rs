//! `/bin/mmap_demo.elf`: M14 Ring 3 统一文件映射（`VMM <-> PageCache` 物理帧融合）端到端演示程序。
//!
//! 在不可逆 Capsicum `cap_mode` 下端到端验证：
//! 1. `W^X` 拒绝 (`PROT_WRITE | PROT_EXEC -> EACCES`) 与 Capsicum 衰减只读 FD 拒绝 `MAP_SHARED|PROT_WRITE -> EACCES`；
//! 2. `MAP_PRIVATE` 只读共享页缓存帧 + 写入触发 CoW 私有拷贝隔离（`SYS_READ` 底层文件内容纹丝不动）+ `SYS_MUNMAP`；
//! 3. `MAP_SHARED` 跨 `fork()` 实时零拷贝一致性（子进程直写映射指针，父进程直接通过映射指针与 `SYS_READ` 双向即时可见）；
//! 4. `SYS_MSYNC(MS_SYNC)` 持久化写回刷盘与 `SYS_MUNMAP` 零泄漏清理；
//! 5. `uaccess` 对尚未触发 Ring 3 `#PF` 的文件映射 VMA 自动执行按需调页。

#![no_std]
#![no_main]

use vexel_user::{
    CAP_READ, CAP_STAT, EACCES, EINVAL, ENODEV, MAP_PRIVATE, MAP_SHARED, MS_SYNC, O_CREAT,
    O_RDONLY, O_RDWR, PROT_EXEC, PROT_READ, PROT_WRITE, print, print_i64, sys_cap_derive,
    sys_cap_enter, sys_close, sys_exit, sys_fork, sys_mmap_file, sys_msync, sys_munmap, sys_open,
    sys_read, sys_waitpid, sys_write,
};

const TEST_PATH: &[u8] = b"/mnt/ext4/mmap_test.bin\0";
const BASE_STAMP: &[u8; 24] = b"VEXEL-M14-MMAP-BASE-0000";
const PRIV_STAMP: &[u8; 24] = b"PRIVATE-COW-MUTATION-999";
const SHARED_STAMP: &[u8; 24] = b"SHARED-CHILD-STAMP-M14!!";

fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0usize;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

fn fail(msg: &str, code: i64) -> ! {
    print("[mmap_demo.elf] FAIL: ");
    print(msg);
    print(" (ret=");
    print_i64(code);
    print(")\n");
    sys_exit(1);
}

#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub unsafe extern "C" fn _start() -> ! {
    core::arch::naked_asm!(
        "and rsp, -16",
        "xor rbp, rbp",
        "call {main}",
        "ud2",
        main = sym rust_main,
    );
}

#[cfg(target_arch = "riscv64")]
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub unsafe extern "C" fn _start() -> ! {
    core::arch::naked_asm!(
        "andi sp, sp, -16",
        "mv s0, zero",
        "call {main}",
        "unimp",
        main = sym rust_main,
    );
}

extern "C" fn rust_main() -> ! {
    print("[mmap_demo.elf] Starting M14 unified file-backed mmap closure...\n");

    // 0. 准备 4 KiB 基准文件（在进入 cap_mode 之前打开所需全部能力 FD）
    let seed_fd = sys_open(TEST_PATH, O_RDWR | O_CREAT, 0o644);
    if seed_fd < 0 {
        fail("open/create /mnt/ext4/mmap_test.bin", seed_fd);
    }
    let mut seed_buf = [0x20u8; 4096];
    let mut k = 0usize;
    while k < BASE_STAMP.len() {
        seed_buf[k] = BASE_STAMP[k];
        k += 1;
    }
    seed_buf[4095] = b'\n';
    let wn = sys_write(seed_fd as u64, &seed_buf);
    let _ = sys_close(seed_fd as u64);
    if wn != 4096 {
        fail("seed write 4096B", wn);
    }

    let rw_fd = sys_open(TEST_PATH, O_RDWR, 0);
    if rw_fd < 0 {
        fail("open rw_fd", rw_fd);
    }
    let ro_fd = sys_cap_derive(rw_fd as u64, CAP_READ | CAP_STAT);
    if ro_fd < 0 {
        fail("cap_derive ro_fd", ro_fd);
    }
    let verify_fd1 = sys_open(TEST_PATH, O_RDONLY, 0);
    if verify_fd1 < 0 {
        fail("open verify_fd1", verify_fd1);
    }
    let verify_fd2 = sys_open(TEST_PATH, O_RDONLY, 0);
    if verify_fd2 < 0 {
        fail("open verify_fd2", verify_fd2);
    }
    let uaccess_fd = sys_open(TEST_PATH, O_RDONLY, 0);
    if uaccess_fd < 0 {
        fail("open uaccess_fd", uaccess_fd);
    }

    // 进入不可逆 Capsicum 能力模式：后续全部 mmap / fork / msync / munmap 均在 cap_mode 下运行
    let rc_cap = sys_cap_enter();
    if rc_cap != 0 {
        fail("sys_cap_enter", rc_cap);
    }

    // 1. 校验 W^X、Capsicum 只读 FD 拦截、非对齐偏移拒绝与非文件 FD 拒绝
    let r_wx = sys_mmap_file(
        rw_fd as u64,
        0,
        4096,
        PROT_READ | PROT_WRITE | PROT_EXEC,
        MAP_SHARED,
    );
    if r_wx != EACCES {
        fail("W^X PROT_WRITE|PROT_EXEC must return EACCES", r_wx);
    }
    let r_cap = sys_mmap_file(ro_fd as u64, 0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED);
    if r_cap != EACCES {
        fail("ro_fd MAP_SHARED|PROT_WRITE must return EACCES", r_cap);
    }
    let r_unaligned = sys_mmap_file(rw_fd as u64, 128, 4096, PROT_READ, MAP_SHARED);
    if r_unaligned != EINVAL {
        fail("unaligned offset must return EINVAL", r_unaligned);
    }
    let r_nodev = sys_mmap_file(0, 0, 4096, PROT_READ, MAP_SHARED);
    if r_nodev != ENODEV {
        fail("stdin FD mmap must return ENODEV", r_nodev);
    }
    print("[mmap_demo.elf] CHECK1 ok: cap_mode W^X (EACCES) + ro_fd MAP_SHARED|W (EACCES) + EINVAL/ENODEV\n");

    // 2. MAP_PRIVATE CoW 隔离测试（只读 FD 允许 MAP_PRIVATE|PROT_WRITE，绝不污染 PageCache）
    let va_priv_ret = sys_mmap_file(ro_fd as u64, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE);
    if va_priv_ret < 0 {
        fail("MAP_PRIVATE mmap on ro_fd", va_priv_ret);
    }
    let priv_ptr = va_priv_ret as *mut u8;
    let mut read_back = [0u8; 24];
    let mut i = 0usize;
    while i < 24 {
        read_back[i] = unsafe { core::ptr::read_volatile(priv_ptr.add(i)) };
        i += 1;
    }
    if !bytes_eq(&read_back, BASE_STAMP) {
        fail("MAP_PRIVATE initial content mismatch", -1);
    }
    // 写入私有 CoW 突变（触发硬件 CoW #PF）
    i = 0;
    while i < 24 {
        unsafe { core::ptr::write_volatile(priv_ptr.add(i), PRIV_STAMP[i]) };
        i += 1;
    }
    i = 0;
    while i < 24 {
        read_back[i] = unsafe { core::ptr::read_volatile(priv_ptr.add(i)) };
        i += 1;
    }
    if !bytes_eq(&read_back, PRIV_STAMP) {
        fail("MAP_PRIVATE mutated readback mismatch", -2);
    }
    // 验证 SYS_READ(verify_fd1) 仍为原始基线内容（PageCache 零污染）
    let mut file_check = [0u8; 24];
    let rn1 = sys_read(verify_fd1 as u64, &mut file_check);
    if rn1 != 24 || !bytes_eq(&file_check, BASE_STAMP) {
        fail("MAP_PRIVATE leaked into PageCache!", rn1);
    }
    let ms_priv = sys_msync(va_priv_ret as u64, 4096, MS_SYNC);
    if ms_priv != 0 {
        fail("msync on MAP_PRIVATE must succeed as no-op", ms_priv);
    }
    let mu_priv = sys_munmap(va_priv_ret as u64, 4096);
    if mu_priv != 0 {
        fail("munmap MAP_PRIVATE", mu_priv);
    }
    print("[mmap_demo.elf] CHECK2 ok: MAP_PRIVATE CoW isolation + msync no-op + munmap verified\n");

    // 3. MAP_SHARED + fork() 跨进程实时零拷贝一致性 + SYS_READ 一致性 + SYS_MSYNC(MS_SYNC)
    let va_sh_ret = sys_mmap_file(rw_fd as u64, 0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED);
    if va_sh_ret < 0 {
        fail("MAP_SHARED mmap on rw_fd", va_sh_ret);
    }
    let sh_ptr = va_sh_ret as *mut u8;
    // 在 fork() 前先触发父进程读缺页建立 PTE，验证 fork() 严格保留 FileShared 可写位
    let first_b = unsafe { core::ptr::read_volatile(sh_ptr) };
    if first_b != BASE_STAMP[0] {
        fail("MAP_SHARED pre-fork read mismatch", first_b as i64);
    }

    let child_pid = sys_fork();
    if child_pid < 0 {
        fail("sys_fork", child_pid);
    }
    if child_pid == 0 {
        // 子进程直接写入 MAP_SHARED 映射指针（零系统调用）并退出
        let mut j = 0usize;
        while j < 24 {
            unsafe { core::ptr::write_volatile(sh_ptr.add(j), SHARED_STAMP[j]) };
            j += 1;
        }
        sys_exit(0);
    }

    let mut status: i32 = -1;
    let wp = sys_waitpid(child_pid, &mut status);
    if wp != child_pid || status != 0 {
        fail("waitpid child exit status", status as i64);
    }

    // 父进程直接从 MAP_SHARED 指针读取子进程写入（跨进程物理帧共享）
    i = 0;
    while i < 24 {
        read_back[i] = unsafe { core::ptr::read_volatile(sh_ptr.add(i)) };
        i += 1;
    }
    if !bytes_eq(&read_back, SHARED_STAMP) {
        fail("MAP_SHARED parent pointer did not see child write", -3);
    }

    // 父进程通过 SYS_READ(verify_fd2) 读取同一文件（VMM <-> PageCache 实时一致）
    let rn2 = sys_read(verify_fd2 as u64, &mut file_check);
    if rn2 != 24 || !bytes_eq(&file_check, SHARED_STAMP) {
        fail("SYS_READ did not see MAP_SHARED child write", rn2);
    }

    let ms_sh = sys_msync(va_sh_ret as u64, 4096, MS_SYNC);
    if ms_sh != 0 {
        fail("sys_msync(MS_SYNC) on MAP_SHARED", ms_sh);
    }
    let mu_sh = sys_munmap(va_sh_ret as u64, 4096);
    if mu_sh != 0 {
        fail("sys_munmap MAP_SHARED", mu_sh);
    }
    print("[mmap_demo.elf] CHECK3 ok: MAP_SHARED fork() live coherence + SYS_READ coherence + MS_SYNC + munmap\n");

    // 4. uaccess 按需调页：在未触碰新 FilePrivate VMA 时直接作为 SYS_READ 目标缓冲
    let va_ua_ret = sys_mmap_file(ro_fd as u64, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE);
    if va_ua_ret < 0 {
        fail("MAP_PRIVATE mmap for uaccess test", va_ua_ret);
    }
    let ua_slice = unsafe { core::slice::from_raw_parts_mut(va_ua_ret as *mut u8, 24) };
    let rn3 = sys_read(uaccess_fd as u64, ua_slice);
    if rn3 != 24 || !bytes_eq(ua_slice, SHARED_STAMP) {
        fail("uaccess demand page-in into FilePrivate VMA", rn3);
    }
    let mu_ua = sys_munmap(va_ua_ret as u64, 4096);
    if mu_ua != 0 {
        fail("munmap uaccess VMA", mu_ua);
    }
    print("[mmap_demo.elf] CHECK4 ok: uaccess demand page-in on untouched FilePrivate VMA verified\n");

    let _ = sys_close(uaccess_fd as u64);
    let _ = sys_close(verify_fd2 as u64);
    let _ = sys_close(verify_fd1 as u64);
    let _ = sys_close(ro_fd as u64);
    let _ = sys_close(rw_fd as u64);

    print("MMAP_DEMO PASS\n");
    sys_exit(0);
}
