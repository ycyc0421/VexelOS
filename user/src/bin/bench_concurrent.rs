//! `/bin/bench_concurrent.elf`: Ring 3 并发 A/B 实验协调器（Exp A / Exp B / Exp D）。
//!
//! 静态 `W^X` ELF64，零堆分配，零浮点/SIMD 指令：
//! - 沿真实 `domrun` 系统调用路径创建 `1 / 2 / 4` 个独立 `AgentDomain` 与显式 `fork` 工作空间分支；
//! - 使用真实管道屏障同步放行并发子进程，并采集各子进程真实起止 RDTSC 时间戳证明并发重叠；
//! - 支持 CLI 子模式：`all`（默认 30 对）、`smoke`（快速 1 对验证）、`exp-a [pairs]`、`exp-b [pairs]`、`exp-d [pairs]`、
//!   `--worker`（并发屏障工作子进程）、`--exit0`（配额边界探针）。

#![no_std]
#![no_main]

use core::arch::naked_asm;

use vexel_user::{
    ExecutionReceipt, O_CREAT, O_RDWR, O_TRUNC, O_WRONLY, UserMmAccountingStat,
    UserWtLogEntry, WT_COMMIT_TRIM_OLDEST, WT_DISCARD_SYNC_FREE, get_arg, print, print_i64,
    print_u64, rdtsc_end, rdtsc_start, read_sync_time, sys_close, sys_domain_close, sys_domain_create,
    sys_domain_destroy, sys_domain_enter, sys_dup2, sys_execve, sys_exit, sys_fork, sys_getpid,
    sys_open, sys_pipe, sys_read, sys_sandbox_get_mm_acct, sys_sandbox_perf_ctl, sys_unlink,
    sys_waitpid, sys_write, sys_wt_commit, sys_wt_create, sys_wt_discard, sys_wt_fork_at,
    sys_wt_gc_drain, sys_wt_open, sys_yield,
};

const MAX_PAIRS: usize = 64;
const WORKER_FD_READY: u64 = 10;
const WORKER_FD_GO: u64 = 11;
const WORKER_FD_TS: u64 = 12;

/// 静态 `.bss` 样本与缓冲区（避免占用 16 KiB 受保护用户栈）。
static mut SAMPLES_A: [u64; MAX_PAIRS] = [0; MAX_PAIRS];
static mut SAMPLES_B: [u64; MAX_PAIRS] = [0; MAX_PAIRS];
static mut SAMPLES_C: [u64; MAX_PAIRS] = [0; MAX_PAIRS];
static mut SAMPLES_D: [u64; MAX_PAIRS] = [0; MAX_PAIRS];
static mut IO_SCRATCH: [u8; 4096] = [0; 4096];
static mut OUT_A: [u8; 8192] = [0; 8192];
static mut OUT_B: [u8; 8192] = [0; 8192];
static mut OUT_C: [u8; 8192] = [0; 8192];

#[inline]
unsafe fn samples_mut(ptr: *mut [u64; MAX_PAIRS], len: usize) -> &'static mut [u64] {
    unsafe { core::slice::from_raw_parts_mut(ptr as *mut u64, len) }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct WorkerTs {
    pid: u64,
    t_start: u64,
    t_end: u64,
}

#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub unsafe extern "C" fn _start() -> ! {
    naked_asm!(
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
    naked_asm!(
        "andi sp, sp, -16",
        "mv s0, zero",
        "call {main}",
        "unimp",
        main = sym rust_main,
    );
}

fn parse_usize(s: &[u8]) -> Option<usize> {
    if s.is_empty() {
        return None;
    }
    let mut v = 0usize;
    let mut i = 0usize;
    while i < s.len() {
        let b = s[i];
        if !(b'0'..=b'9').contains(&b) {
            return None;
        }
        v = v.checked_mul(10)?.checked_add((b - b'0') as usize)?;
        i += 1;
    }
    Some(v)
}

fn sort_slice(arr: &mut [u64]) {
    let n = arr.len();
    let mut i = 1usize;
    while i < n {
        let key = arr[i];
        let mut j = i;
        while j > 0 && arr[j - 1] > key {
            arr[j] = arr[j - 1];
            j -= 1;
        }
        arr[j] = key;
        i += 1;
    }
}

fn median_and_p95(arr: &mut [u64]) -> (u64, u64, u64, u64) {
    let n = arr.len();
    if n == 0 {
        return (0, 0, 0, 0);
    }
    sort_slice(arr);
    let min_v = arr[0];
    let max_v = arr[n - 1];
    let med = if n % 2 == 1 {
        arr[n / 2]
    } else {
        (arr[n / 2 - 1] / 2) + (arr[n / 2] / 2)
    };
    let p95_idx = ((n * 95).saturating_sub(1)) / 100;
    let p95 = arr[p95_idx.min(n - 1)];
    (med, p95, min_v, max_v)
}

fn write_all_fd(fd: u64, data: &[u8]) -> bool {
    let mut off = 0usize;
    while off < data.len() {
        let w = sys_write(fd, &data[off..]);
        if w <= 0 {
            return false;
        }
        off += w as usize;
    }
    true
}

fn read_exact_fd(fd: u64, buf: &mut [u8]) -> bool {
    let mut off = 0usize;
    while off < buf.len() {
        let r = sys_read(fd, &mut buf[off..]);
        if r <= 0 {
            return false;
        }
        off += r as usize;
    }
    true
}

fn format_name_num(prefix: &[u8], num: usize, out: &mut [u8; 48]) -> usize {
    let mut len = 0usize;
    let mut i = 0usize;
    while i < prefix.len() && len + 1 < out.len() {
        out[len] = prefix[i];
        len += 1;
        i += 1;
    }
    let mut digits = [0u8; 20];
    let mut dlen = 0usize;
    let mut n = num;
    if n == 0 {
        digits[0] = b'0';
        dlen = 1;
    } else {
        while n > 0 {
            digits[dlen] = b'0' + (n % 10) as u8;
            dlen += 1;
            n /= 10;
        }
    }
    while dlen > 0 && len + 1 < out.len() {
        dlen -= 1;
        out[len] = digits[dlen];
        len += 1;
    }
    out[len] = 0;
    len + 1
}

/// 并发屏障工作子进程模式：向 `WORKER_FD_READY` 报告就绪 -> 阻塞等待 `WORKER_FD_GO` -> 记录起止 TSC 写回 `WORKER_FD_TS`。
fn run_worker_mode() -> ! {
    let ready = [b'R'; 1];
    let _ = write_all_fd(WORKER_FD_READY, &ready);
    let mut go = [0u8; 1];
    if !read_exact_fd(WORKER_FD_GO, &mut go) {
        sys_exit(2);
    }

    let t_start = read_sync_time();
    // 真实小规模只读计算 + 一次主动让出，使 2/4 核上并发子进程产生可观测真实执行重叠
    let mut acc: u64 = sys_getpid() as u64;
    let mut iter = 0u64;
    while iter < 4096 {
        acc = acc.wrapping_mul(6364136223846793005).wrapping_add(iter ^ 0x9e3779b9);
        if (iter & 0x3FF) == 0x200 {
            let _ = sys_yield();
        }
        iter += 1;
    }
    core::hint::black_box(acc);
    let t_end = read_sync_time();

    let rec = WorkerTs {
        pid: sys_getpid() as u64,
        t_start,
        t_end,
    };
    let raw = unsafe {
        core::slice::from_raw_parts(
            (&rec as *const WorkerTs) as *const u8,
            core::mem::size_of::<WorkerTs>(),
        )
    };
    let _ = write_all_fd(WORKER_FD_TS, raw);
    sys_exit(0);
}

/// 运行 `/bin/sh.elf -c <cmd>` 并将标准输出读入 `out_buf`，返回 `(exit_code, out_len, read_syscalls_delta, cycles)`。
#[inline(never)]
fn run_sh_cmd_capture(cmd_nul: &[u8], out_buf: &mut [u8]) -> (i32, usize, u64, u64) {
    let mut pfd = [0u64; 2];
    if sys_pipe(&mut pfd) != 0 {
        return (-1, 0, 0, 0);
    }
    let reads0 = sys_sandbox_perf_ctl(2, 0) as u64;
    let t0 = rdtsc_start();
    let pid = sys_fork();
    if pid < 0 {
        let _ = sys_close(pfd[0]);
        let _ = sys_close(pfd[1]);
        return (-2, 0, 0, 0);
    }
    if pid == 0 {
        let _ = sys_close(pfd[0]);
        let _ = sys_dup2(pfd[1], 1);
        let _ = sys_close(pfd[1]);
        let sh_path = b"/bin/sh.elf\0";
        let flag_c = b"-c\0";
        let argv: [*const u8; 4] = [
            sh_path.as_ptr(),
            flag_c.as_ptr(),
            cmd_nul.as_ptr(),
            core::ptr::null(),
        ];
        let envp: [*const u8; 1] = [core::ptr::null()];
        let _ = sys_execve(sh_path, argv.as_ptr(), envp.as_ptr());
        sys_exit(127);
    }

    let _ = sys_close(pfd[1]);
    let mut total = 0usize;
    let mut sink = [0u8; 256];
    loop {
        let n = if total < out_buf.len() {
            sys_read(pfd[0], &mut out_buf[total..])
        } else {
            sys_read(pfd[0], &mut sink)
        };
        if n <= 0 {
            break;
        }
        if total < out_buf.len() {
            total += n as usize;
        }
    }
    let _ = sys_close(pfd[0]);
    let mut status = -1i32;
    let _ = sys_waitpid(pid, &mut status);
    let t1 = rdtsc_end();
    let reads1 = sys_sandbox_perf_ctl(2, 0) as u64;
    (
        status,
        total,
        reads1.saturating_sub(reads0),
        t1.saturating_sub(t0).max(1),
    )
}

/// 生成 Exp A 固定测试文件：大文件（`big_kib` KiB）、小文件（512 B）、跨 4 KiB 边界长行 + 无换行 EOF 文件。
#[inline(never)]
fn setup_exp_a_files(big_kib: usize) -> bool {
    // 1. 大文件（64B 每行，每 16 行含 1 次 VEXEL_HIT）
    let fd = sys_open(
        b"/mnt/ext4/var/expa_big.txt\0",
        O_WRONLY | O_CREAT | O_TRUNC,
        0o644,
    );
    if fd < 0 {
        return false;
    }
    let buf = unsafe { &mut *core::ptr::addr_of_mut!(IO_SCRATCH) };
    // 填满 4096 B 块（64 行 * 64 B）
    let mut line = 0usize;
    while line < 64 {
        let base = line * 64;
        let pat: &[u8; 64] = if line == 0 {
            b"VEXEL_HIT_0001 alpha beta gamma delta epsilon zeta eta theta 01\n"
        } else {
            b"vexel_row_0000 alpha beta gamma delta epsilon zeta eta theta 00\n"
        };
        buf[base..base + 64].copy_from_slice(pat);
        line += 1;
    }
    let blocks = big_kib / 4;
    let mut b = 0usize;
    while b < blocks {
        if !write_all_fd(fd as u64, buf) {
            let _ = sys_close(fd as u64);
            return false;
        }
        b += 1;
    }
    let _ = sys_close(fd as u64);

    // 2. 小文件（512 B）
    let sfd = sys_open(
        b"/mnt/ext4/var/expa_small.txt\0",
        O_WRONLY | O_CREAT | O_TRUNC,
        0o644,
    );
    if sfd < 0 {
        return false;
    }
    let ok_s = write_all_fd(sfd as u64, &buf[..512]);
    let _ = sys_close(sfd as u64);
    if !ok_s {
        return false;
    }

    // 3. 长行跨 4 KiB 边界 + 无末尾换行 EOF 测试文件
    let lfd = sys_open(
        b"/mnt/ext4/var/expa_long.txt\0",
        O_WRONLY | O_CREAT | O_TRUNC,
        0o644,
    );
    if lfd < 0 {
        return false;
    }
    // 写入 4088 个 'A' + "CROSS_4K_NEEDLE_OK"（横跨 4096 边界）+ 1024 个 'B' + "\n" + "EOF_NO_NL_NEEDLE"
    let mut i = 0usize;
    while i < 4096 {
        buf[i] = b'A';
        i += 1;
    }
    let ok1 = write_all_fd(lfd as u64, &buf[..4088]);
    let ok2 = write_all_fd(lfd as u64, b"CROSS_4K_NEEDLE_OK");
    let mut j = 0usize;
    while j < 1024 {
        buf[j] = b'B';
        j += 1;
    }
    let ok3 = write_all_fd(lfd as u64, &buf[..1024]);
    let ok4 = write_all_fd(lfd as u64, b"\nplain_skip_line\nEOF_NO_NL_NEEDLE");
    let _ = sys_close(lfd as u64);
    ok1 && ok2 && ok3 && ok4
}

fn cleanup_exp_a_files() {
    let _ = sys_unlink(b"/mnt/ext4/var/expa_big.txt\0", 0);
    let _ = sys_unlink(b"/mnt/ext4/var/expa_small.txt\0", 0);
    let _ = sys_unlink(b"/mnt/ext4/var/expa_long.txt\0", 0);
}

#[inline(never)]
fn run_exp_a(pairs: usize, big_kib: usize) -> bool {
    let pairs = pairs.min(MAX_PAIRS).max(1);
    print("[EXP-A][BEGIN] pairs=");
    print_u64(pairs as u64);
    print(" file_kib=");
    print_u64(big_kib as u64);
    print("\n");

    if !setup_exp_a_files(big_kib) {
        print("[EXP-A][FAIL] setup files failed\n");
        return false;
    }

    // 1. 字节级一致性验证：长行跨 4 KiB 边界 + EOF 无换行 + 管道模式
    let out_a = unsafe { &mut *core::ptr::addr_of_mut!(OUT_A) };
    let out_b = unsafe { &mut *core::ptr::addr_of_mut!(OUT_B) };
    let out_c = unsafe { &mut *core::ptr::addr_of_mut!(OUT_C) };

    let (rc1, len1, _, _) =
        run_sh_cmd_capture(b"grep --buf256 NEEDLE /mnt/ext4/var/expa_long.txt\0", out_a);
    let (rc2, len2, _, _) =
        run_sh_cmd_capture(b"grep --buf4k NEEDLE /mnt/ext4/var/expa_long.txt\0", out_b);
    let (rc3, len3, _, _) = run_sh_cmd_capture(
        b"cat /mnt/ext4/var/expa_long.txt | grep NEEDLE\0",
        out_c,
    );
    if rc1 != 0 || rc2 != 0 || rc3 != 0 || len1 != len2 || len1 != len3 || len1 < 5140 {
        print("[EXP-A][FAIL] long-line/pipe grep mismatch rc=");
        print_i64(rc1 as i64);
        print("/");
        print_i64(rc2 as i64);
        print("/");
        print_i64(rc3 as i64);
        print(" len=");
        print_u64(len1 as u64);
        print("/");
        print_u64(len2 as u64);
        print("/");
        print_u64(len3 as u64);
        print("\n");
        cleanup_exp_a_files();
        return false;
    }
    let mut idx = 0usize;
    while idx < len1 {
        if out_a[idx] != out_b[idx] || out_a[idx] != out_c[idx] {
            print("[EXP-A][FAIL] byte mismatch at offset ");
            print_u64(idx as u64);
            print("\n");
            cleanup_exp_a_files();
            return false;
        }
        idx += 1;
    }

    // 2. 验证 wc 字节级一致性与大文件 SYS_READ 次数降幅
    let (wrc1, wlen1, wc_reads_256, _) =
        run_sh_cmd_capture(b"wc --buf256 /mnt/ext4/var/expa_big.txt\0", out_a);
    let (wrc2, wlen2, wc_reads_4k, _) =
        run_sh_cmd_capture(b"wc --buf4k /mnt/ext4/var/expa_big.txt\0", out_b);
    if wrc1 != 0 || wrc2 != 0 || wlen1 != wlen2 || &out_a[..wlen1] != &out_b[..wlen2] {
        print("[EXP-A][FAIL] wc output mismatch\n");
        cleanup_exp_a_files();
        return false;
    }
    print("[EXP-A][CHECK] long_line_4k_cross=ok pipe_byte_eq=ok wc_byte_eq=ok wc_reads_256=");
    print_u64(wc_reads_256);
    print(" wc_reads_4k=");
    print_u64(wc_reads_4k);
    print("\n");

    // 3. 交错 ABBA 实测：大文件 wc（256B vs 4KiB）与小文件 wc（256B vs 4KiB）
    let sa = unsafe { samples_mut(core::ptr::addr_of_mut!(SAMPLES_A), pairs) };
    let sb = unsafe { samples_mut(core::ptr::addr_of_mut!(SAMPLES_B), pairs) };
    let sc = unsafe { samples_mut(core::ptr::addr_of_mut!(SAMPLES_C), pairs) };
    let sd = unsafe { samples_mut(core::ptr::addr_of_mut!(SAMPLES_D), pairs) };

    let mut p = 0usize;
    while p < pairs {
        let (r256, r4k) = if p % 2 == 0 {
            let (c1, _, rd1, cyc1) =
                run_sh_cmd_capture(b"wc --buf256 /mnt/ext4/var/expa_big.txt\0", out_a);
            let (c2, _, rd2, cyc2) =
                run_sh_cmd_capture(b"wc --buf4k /mnt/ext4/var/expa_big.txt\0", out_b);
            if c1 != 0 || c2 != 0 {
                cleanup_exp_a_files();
                return false;
            }
            sa[p] = cyc1;
            sb[p] = cyc2;
            (rd1, rd2)
        } else {
            let (c2, _, rd2, cyc2) =
                run_sh_cmd_capture(b"wc --buf4k /mnt/ext4/var/expa_big.txt\0", out_b);
            let (c1, _, rd1, cyc1) =
                run_sh_cmd_capture(b"wc --buf256 /mnt/ext4/var/expa_big.txt\0", out_a);
            if c1 != 0 || c2 != 0 {
                cleanup_exp_a_files();
                return false;
            }
            sa[p] = cyc1;
            sb[p] = cyc2;
            (rd1, rd2)
        };
        // 小文件对照
        if p % 2 == 0 {
            let (_, _, _, s1) =
                run_sh_cmd_capture(b"wc --buf256 /mnt/ext4/var/expa_small.txt\0", out_a);
            let (_, _, _, s2) =
                run_sh_cmd_capture(b"wc --buf4k /mnt/ext4/var/expa_small.txt\0", out_b);
            sc[p] = s1;
            sd[p] = s2;
        } else {
            let (_, _, _, s2) =
                run_sh_cmd_capture(b"wc --buf4k /mnt/ext4/var/expa_small.txt\0", out_b);
            let (_, _, _, s1) =
                run_sh_cmd_capture(b"wc --buf256 /mnt/ext4/var/expa_small.txt\0", out_a);
            sc[p] = s1;
            sd[p] = s2;
        }
        if p == 0 || p + 1 == pairs {
            print("[EXP-A][PAIR] idx=");
            print_u64(p as u64);
            print(" big_256_cyc=");
            print_u64(sa[p]);
            print(" big_4k_cyc=");
            print_u64(sb[p]);
            print(" reads_256=");
            print_u64(r256);
            print(" reads_4k=");
            print_u64(r4k);
            print("\n");
        }
        p += 1;
    }

    let (med_256, p95_256, min_256, max_256) = median_and_p95(sa);
    let (med_4k, p95_4k, min_4k, max_4k) = median_and_p95(sb);
    let (smed_256, sp95_256, _, _) = median_and_p95(sc);
    let (smed_4k, sp95_4k, _, _) = median_and_p95(sd);

    print("[EXP-A][SUMMARY] big_256_med=");
    print_u64(med_256);
    print(" big_256_p95=");
    print_u64(p95_256);
    print(" big_4k_med=");
    print_u64(med_4k);
    print(" big_4k_p95=");
    print_u64(p95_4k);
    print(" big_256_min=");
    print_u64(min_256);
    print(" big_4k_min=");
    print_u64(min_4k);
    print(" big_256_max=");
    print_u64(max_256);
    print(" big_4k_max=");
    print_u64(max_4k);
    print("\n");

    print("[EXP-A][SMALL] small_256_med=");
    print_u64(smed_256);
    print(" small_256_p95=");
    print_u64(sp95_256);
    print(" small_4k_med=");
    print_u64(smed_4k);
    print(" small_4k_p95=");
    print_u64(sp95_4k);
    print("\n");

    cleanup_exp_a_files();
    true
}

/// 单次 Exp B 负载：`commits` 次提交 × 每次 `writes_per_commit` 连续小块写入，返回 `(cycles, steady_full_scans)`。
#[inline(never)]
fn run_exp_b_once(cache_on: bool, commits: usize, writes_per_commit: usize, tag: usize) -> Option<(u64, u64)> {
    let _ = sys_sandbox_perf_ctl(1, u64::from(cache_on));
    let mut name_buf = [0u8; 48];
    let nlen = format_name_num(if cache_on { b"expb_on_" } else { b"expb_off_" }, tag, &mut name_buf);
    let wt_id = sys_wt_create(&name_buf[..nlen], b"/mnt/ext4/var\0");
    if wt_id <= 0 {
        return None;
    }
    let wt_u = wt_id as u64;

    let mut payload = [b'x'; 64];
    let mut steady_scans = 0u64;
    let t0 = rdtsc_start();
    let mut c = 0usize;
    while c < commits {
        let mut fname = [0u8; 48];
        let flen = format_name_num(b"f_", c, &mut fname);
        let fd = sys_wt_open(wt_u, &fname[..flen], O_CREAT | O_RDWR | O_TRUNC, 0o644);
        if fd < 0 {
            let _ = sys_wt_discard(wt_u, WT_DISCARD_SYNC_FREE, 0);
            return None;
        }
        let s_before = sys_sandbox_perf_ctl(1, 3) as u64;
        let mut w = 0usize;
        while w < writes_per_commit {
            payload[0] = b'0' + ((c + w) % 10) as u8;
            if sys_write(fd as u64, &payload) != 64 {
                let _ = sys_close(fd as u64);
                let _ = sys_wt_discard(wt_u, WT_DISCARD_SYNC_FREE, 0);
                return None;
            }
            w += 1;
        }
        let s_after = sys_sandbox_perf_ctl(1, 3) as u64;
        steady_scans = steady_scans.saturating_add(s_after.saturating_sub(s_before));
        let _ = sys_close(fd as u64);

        let mut ent = UserWtLogEntry::default();
        if sys_wt_commit(wt_u, WT_COMMIT_TRIM_OLDEST, Some(&mut ent)) <= 0 {
            let _ = sys_wt_discard(wt_u, WT_DISCARD_SYNC_FREE, 0);
            return None;
        }
        c += 1;
    }
    let t1 = rdtsc_end();
    let _ = sys_wt_discard(wt_u, WT_DISCARD_SYNC_FREE, 0);
    let _ = sys_wt_gc_drain();
    Some((t1.saturating_sub(t0).max(1), steady_scans))
}

#[inline(never)]
fn run_exp_b(pairs: usize, commits: usize, writes_per_commit: usize) -> bool {
    let pairs = pairs.min(MAX_PAIRS).max(1);
    print("[EXP-B][BEGIN] pairs=");
    print_u64(pairs as u64);
    print(" commits=");
    print_u64(commits as u64);
    print(" writes_per_commit=");
    print_u64(writes_per_commit as u64);
    print("\n");

    let sa = unsafe { samples_mut(core::ptr::addr_of_mut!(SAMPLES_A), pairs) };
    let sb = unsafe { samples_mut(core::ptr::addr_of_mut!(SAMPLES_B), pairs) };
    let mut scans_off_total = 0u64;
    let mut scans_on_total = 0u64;

    let mut p = 0usize;
    while p < pairs {
        let (off_res, on_res) = if p % 2 == 0 {
            let a = run_exp_b_once(false, commits, writes_per_commit, p);
            let b = run_exp_b_once(true, commits, writes_per_commit, p);
            (a, b)
        } else {
            let b = run_exp_b_once(true, commits, writes_per_commit, p);
            let a = run_exp_b_once(false, commits, writes_per_commit, p);
            (a, b)
        };
        let (Some((cyc_off, sc_off)), Some((cyc_on, sc_on))) = (off_res, on_res) else {
            let _ = sys_sandbox_perf_ctl(1, 1);
            print("[EXP-B][FAIL] workspace commit/write failed at pair ");
            print_u64(p as u64);
            print("\n");
            return false;
        };
        sa[p] = cyc_off;
        sb[p] = cyc_on;
        scans_off_total = scans_off_total.saturating_add(sc_off);
        scans_on_total = scans_on_total.saturating_add(sc_on);
        if p == 0 || p + 1 == pairs {
            print("[EXP-B][PAIR] idx=");
            print_u64(p as u64);
            print(" off_cyc=");
            print_u64(cyc_off);
            print(" on_cyc=");
            print_u64(cyc_on);
            print(" scans_off=");
            print_u64(sc_off);
            print(" scans_on=");
            print_u64(sc_on);
            print("\n");
        }
        p += 1;
    }

    let _ = sys_sandbox_perf_ctl(1, 1);
    let (med_off, p95_off, min_off, max_off) = median_and_p95(sa);
    let (med_on, p95_on, min_on, max_on) = median_and_p95(sb);

    print("[EXP-B][SUMMARY] off_med=");
    print_u64(med_off);
    print(" off_p95=");
    print_u64(p95_off);
    print(" on_med=");
    print_u64(med_on);
    print(" on_p95=");
    print_u64(p95_on);
    print(" off_min=");
    print_u64(min_off);
    print(" on_min=");
    print_u64(min_on);
    print(" off_max=");
    print_u64(max_off);
    print(" on_max=");
    print_u64(max_on);
    print(" steady_scans_off_per_run=");
    print_u64(scans_off_total / (pairs as u64));
    print(" steady_scans_on_total=");
    print_u64(scans_on_total);
    print("\n");

    scans_on_total == 0 && scans_off_total > 0
}

#[derive(Clone, Copy, Default)]
struct ExpDBatchResult {
    cycles: u64,
    peak_buddy_used: u64,
    base_buddy_used: u64,
    elf_active_maps: u64,
    elf_saved_frames: u64,
    elf_meta_bytes: u64,
    elf_meta_pages: u64,
    overlapped: bool,
}

/// 沿真实 `domrun` 路径并发运行 `n`（1/2/4）个独立 `AgentDomain` + 显式 `fork` 分支，
/// 管道屏障同时放行外部 ELF `/bin/bench_concurrent.elf --worker`，完整计时建域->执行->回执->销毁。
#[inline(never)]
fn run_exp_d_batch(n: usize, cache_on: bool, cold_evict: bool, tag: usize) -> Option<ExpDBatchResult> {
    if n == 0 || n > 4 {
        return None;
    }
    let _ = sys_sandbox_perf_ctl(0, u64::from(cache_on));
    if cold_evict {
        let _ = sys_sandbox_perf_ctl(0, 3); // 逐出未使用 ELF 缓存以测纯冷启动
    }

    let mut base_acct = UserMmAccountingStat::default();
    let _ = sys_sandbox_get_mm_acct(&mut base_acct);

    let mut ready_p = [0u64; 2];
    let mut go_p = [0u64; 2];
    let mut ts_p = [0u64; 2];
    if sys_pipe(&mut ready_p) != 0 || sys_pipe(&mut go_p) != 0 || sys_pipe(&mut ts_p) != 0 {
        return None;
    }

    let mut base_name = [0u8; 48];
    let blen = format_name_num(b"expd_base_", tag, &mut base_name);
    let base_wt = sys_wt_create(&base_name[..blen], b"/mnt/ext4/var\0");
    if base_wt <= 0 {
        let _ = sys_close(ready_p[0]);
        let _ = sys_close(ready_p[1]);
        let _ = sys_close(go_p[0]);
        let _ = sys_close(go_p[1]);
        let _ = sys_close(ts_p[0]);
        let _ = sys_close(ts_p[1]);
        return None;
    }

    let mut wts = [0u64; 4];
    let mut doms = [0u64; 4];
    let mut pids = [0i64; 4];

    let t0 = rdtsc_start();
    // 1. 显式 fork N 条独立分支并建立 N 个独立 AgentDomain
    let mut i = 0usize;
    while i < n {
        let mut bname = [0u8; 48];
        let flen = format_name_num(b"expd_w_", tag * 8 + i, &mut bname);
        let wid = sys_wt_fork_at(base_wt as u64, &bname[..flen], 0);
        if wid <= 0 {
            break;
        }
        wts[i] = wid as u64;
        let did = sys_domain_create(wts[i], 128, 0);
        if did <= 0 {
            break;
        }
        doms[i] = did as u64;
        i += 1;
    }
    let ok_setup = i == n;

    // 2. 派生 N 个子进程，各自入域并 execve 不可变 InitRD 外部 ELF
    let mut spawned = 0usize;
    if ok_setup {
        let mut k = 0usize;
        while k < n {
            let pid = sys_fork();
            if pid < 0 {
                break;
            }
            if pid == 0 {
                let _ = sys_close(ready_p[0]);
                let _ = sys_close(go_p[1]);
                let _ = sys_close(ts_p[0]);
                let _ = sys_dup2(ready_p[1], WORKER_FD_READY);
                let _ = sys_dup2(go_p[0], WORKER_FD_GO);
                let _ = sys_dup2(ts_p[1], WORKER_FD_TS);
                let _ = sys_close(ready_p[1]);
                let _ = sys_close(go_p[0]);
                let _ = sys_close(ts_p[1]);
                if sys_domain_enter(doms[k]) != 0 {
                    sys_exit(11);
                }
                let elf_path = b"/bin/bench_concurrent.elf\0";
                let arg1 = b"--worker\0";
                let argv: [*const u8; 3] = [elf_path.as_ptr(), arg1.as_ptr(), core::ptr::null()];
                let envp: [*const u8; 1] = [core::ptr::null()];
                let _ = sys_execve(elf_path, argv.as_ptr(), envp.as_ptr());
                sys_exit(127);
            }
            pids[k] = pid;
            spawned += 1;
            k += 1;
        }
    }

    // 3. 等待全部 N 个外部 ELF 加载完毕到达就绪屏障 -> 采样峰值物理帧与 ELF 缓存统计 -> 同时放行
    let mut peak_acct = UserMmAccountingStat::default();
    let mut overlapped = n == 1;
    if ok_setup && spawned == n {
        let mut rbuf = [0u8; 4];
        let got_ready = read_exact_fd(ready_p[0], &mut rbuf[..n]);
        let _ = sys_sandbox_get_mm_acct(&mut peak_acct);
        let go_bytes = [b'G'; 4];
        let _ = write_all_fd(go_p[1], &go_bytes[..n]);

        if got_ready {
            let mut max_start = 0u64;
            let mut min_end = u64::MAX;
            let mut ts_ok = true;
            let mut k = 0usize;
            while k < n {
                let mut rec = WorkerTs::default();
                let raw = unsafe {
                    core::slice::from_raw_parts_mut(
                        (&mut rec as *mut WorkerTs) as *mut u8,
                        core::mem::size_of::<WorkerTs>(),
                    )
                };
                if !read_exact_fd(ts_p[0], raw) {
                    ts_ok = false;
                    break;
                }
                if rec.t_start > max_start {
                    max_start = rec.t_start;
                }
                if rec.t_end < min_end {
                    min_end = rec.t_end;
                }
                k += 1;
            }
            if ts_ok && n >= 2 {
                overlapped = max_start < min_end;
            }
        }
    }

    // 4. 等待子进程退出、拉取不可伪造 ExecutionReceipt 并销毁域与分支
    let mut k = 0usize;
    while k < spawned {
        let mut st = 0i32;
        let _ = sys_waitpid(pids[k], &mut st);
        k += 1;
    }
    let mut d = 0usize;
    while d < n {
        if doms[d] != 0 {
            let mut rcpt = ExecutionReceipt::default();
            let _ = sys_domain_close(doms[d], 0, Some(&mut rcpt));
            let _ = sys_domain_destroy(doms[d]);
        }
        d += 1;
    }
    let t1 = rdtsc_end();

    let mut w = 0usize;
    while w < n {
        if wts[w] != 0 {
            let _ = sys_wt_discard(wts[w], WT_DISCARD_SYNC_FREE, 0);
        }
        w += 1;
    }
    let _ = sys_wt_discard(base_wt as u64, WT_DISCARD_SYNC_FREE, 0);
    let _ = sys_wt_gc_drain();

    let _ = sys_close(ready_p[0]);
    let _ = sys_close(ready_p[1]);
    let _ = sys_close(go_p[0]);
    let _ = sys_close(go_p[1]);
    let _ = sys_close(ts_p[0]);
    let _ = sys_close(ts_p[1]);

    if !ok_setup || spawned != n {
        return None;
    }
    Some(ExpDBatchResult {
        cycles: t1.saturating_sub(t0).max(1),
        peak_buddy_used: peak_acct.buddy_used_frames,
        base_buddy_used: base_acct.buddy_used_frames,
        elf_active_maps: peak_acct.elf_cache_active_mappings,
        elf_saved_frames: peak_acct.elf_cache_saved_frames,
        elf_meta_bytes: peak_acct.elf_cache_meta_bytes,
        elf_meta_pages: peak_acct.elf_cache_meta_pages,
        overlapped,
    })
}

/// 探测外部 ELF 在指定 `tool_quota_pages` 下是否成功加载执行（用于验证 off vs on 配额拒绝点一致）。
#[inline(never)]
fn probe_elf_quota_threshold(cache_on: bool) -> u32 {
    let _ = sys_sandbox_perf_ctl(0, u64::from(cache_on));
    let mut q = 4u32;
    while q <= 96 {
        let dom = sys_domain_create(0, q, 0);
        if dom <= 0 {
            q += 1;
            continue;
        }
        let pid = sys_fork();
        if pid == 0 {
            if sys_domain_enter(dom as u64) != 0 {
                sys_exit(99);
            }
            let elf_path = b"/bin/bench_concurrent.elf\0";
            let arg1 = b"--exit0\0";
            let argv: [*const u8; 3] = [elf_path.as_ptr(), arg1.as_ptr(), core::ptr::null()];
            let envp: [*const u8; 1] = [core::ptr::null()];
            let _ = sys_execve(elf_path, argv.as_ptr(), envp.as_ptr());
            sys_exit(12);
        }
        let mut st = -1i32;
        if pid > 0 {
            let _ = sys_waitpid(pid, &mut st);
        }
        let _ = sys_domain_close(dom as u64, 0, None);
        let _ = sys_domain_destroy(dom as u64);
        if st == 0 {
            return q;
        }
        q += 1;
    }
    0
}

#[inline(never)]
fn run_exp_d(pairs: usize) -> bool {
    let pairs = pairs.min(MAX_PAIRS).max(1);
    print("[EXP-D][BEGIN] pairs=");
    print_u64(pairs as u64);
    print("\n");

    // 1. 配额拒绝点一致性检查（off vs on）
    let _ = sys_sandbox_perf_ctl(0, 3);
    let q_off = probe_elf_quota_threshold(false);
    let _ = sys_sandbox_perf_ctl(0, 3);
    let q_on = probe_elf_quota_threshold(true);
    let _ = sys_sandbox_perf_ctl(0, 3);
    print("[EXP-D][QUOTA] min_quota_off=");
    print_u64(q_off as u64);
    print(" min_quota_on=");
    print_u64(q_on as u64);
    print(" parity=");
    print(if q_off > 0 && q_off == q_on { "ok" } else { "FAIL" });
    print("\n");
    if q_off == 0 || q_off != q_on {
        return false;
    }

    // 2. 逐并发度 N = 1, 2, 4 实测冷暖交错 A/B（off vs on）
    let ns: [usize; 3] = [1, 2, 4];
    let mut ni = 0usize;
    while ni < ns.len() {
        let n = ns[ni];
        // 2a. 冷启动对照（每次 on 之前逐出 ELF 缓存）
        let sa = unsafe { samples_mut(core::ptr::addr_of_mut!(SAMPLES_A), pairs) };
        let sb = unsafe { samples_mut(core::ptr::addr_of_mut!(SAMPLES_B), pairs) };
        let sc = unsafe { samples_mut(core::ptr::addr_of_mut!(SAMPLES_C), pairs) };
        let sd = unsafe { samples_mut(core::ptr::addr_of_mut!(SAMPLES_D), pairs) };

        let mut last_off = ExpDBatchResult::default();
        let mut last_on_cold = ExpDBatchResult::default();
        let mut overlap_cnt = 0usize;
        let mut p = 0usize;
        while p < pairs {
            let (r_off, r_on) = if p % 2 == 0 {
                let a = run_exp_d_batch(n, false, true, ni * 200 + p * 2);
                let b = run_exp_d_batch(n, true, true, ni * 200 + p * 2 + 1);
                (a, b)
            } else {
                let b = run_exp_d_batch(n, true, true, ni * 200 + p * 2 + 1);
                let a = run_exp_d_batch(n, false, true, ni * 200 + p * 2);
                (a, b)
            };
            let (Some(a), Some(b)) = (r_off, r_on) else {
                print("[EXP-D][FAIL] cold batch failed n=");
                print_u64(n as u64);
                print("\n");
                return false;
            };
            sa[p] = a.cycles;
            sb[p] = b.cycles;
            sc[p] = a.peak_buddy_used.saturating_sub(a.base_buddy_used);
            sd[p] = b.peak_buddy_used.saturating_sub(b.base_buddy_used);
            if b.overlapped {
                overlap_cnt += 1;
            }
            last_off = a;
            last_on_cold = b;
            p += 1;
        }
        let (med_off, p95_off, _, _) = median_and_p95(sa);
        let (med_on_c, p95_on_c, _, _) = median_and_p95(sb);
        let (pdelta_off, _, _, _) = median_and_p95(sc);
        let (pdelta_on_c, _, _, _) = median_and_p95(sd);

        // 2b. 暖缓存对照（预先热身一次 on，保持缓存驻留，做 pairs 对交错 off vs on-warm）
        let _ = run_exp_d_batch(1, true, false, 900 + ni);
        let mut last_on_warm = ExpDBatchResult::default();
        let mut pw = 0usize;
        while pw < pairs {
            let (r_off, r_on) = if pw % 2 == 0 {
                let a = run_exp_d_batch(n, false, false, 1000 + ni * 200 + pw * 2);
                let b = run_exp_d_batch(n, true, false, 1000 + ni * 200 + pw * 2 + 1);
                (a, b)
            } else {
                let b = run_exp_d_batch(n, true, false, 1000 + ni * 200 + pw * 2 + 1);
                let a = run_exp_d_batch(n, false, false, 1000 + ni * 200 + pw * 2);
                (a, b)
            };
            let (Some(a), Some(b)) = (r_off, r_on) else {
                print("[EXP-D][FAIL] warm batch failed n=");
                print_u64(n as u64);
                print("\n");
                return false;
            };
            sa[pw] = a.cycles;
            sb[pw] = b.cycles;
            sc[pw] = a.peak_buddy_used.saturating_sub(a.base_buddy_used);
            sd[pw] = b.peak_buddy_used.saturating_sub(b.base_buddy_used);
            last_on_warm = b;
            pw += 1;
        }
        let (wmed_off, wp95_off, _, _) = median_and_p95(sa);
        let (wmed_on, wp95_on, _, _) = median_and_p95(sb);
        let (wpdelta_off, _, _, _) = median_and_p95(sc);
        let (wpdelta_on, _, _, _) = median_and_p95(sd);

        let h_pages = if n > 0 {
            last_on_cold.elf_active_maps / (n as u64)
        } else {
            0
        };
        print("[EXP-D][COLD] n=");
        print_u64(n as u64);
        print(" H=");
        print_u64(h_pages);
        print(" saved_frames=");
        print_u64(last_on_cold.elf_saved_frames);
        print(" meta_bytes=");
        print_u64(last_on_cold.elf_meta_bytes);
        print(" meta_pages=");
        print_u64(last_on_cold.elf_meta_pages);
        print(" peak_delta_off=");
        print_u64(pdelta_off);
        print(" peak_delta_on=");
        print_u64(pdelta_on_c);
        print(" off_med=");
        print_u64(med_off);
        print(" off_p95=");
        print_u64(p95_off);
        print(" on_med=");
        print_u64(med_on_c);
        print(" on_p95=");
        print_u64(p95_on_c);
        print(" overlaps=");
        print_u64(overlap_cnt as u64);
        print("/");
        print_u64(pairs as u64);
        print(" raw_peak_off=");
        print_u64(last_off.peak_buddy_used);
        print(" raw_peak_on=");
        print_u64(last_on_cold.peak_buddy_used);
        print("\n");

        print("[EXP-D][WARM] n=");
        print_u64(n as u64);
        print(" H=");
        print_u64(last_on_warm.elf_active_maps / (n as u64));
        print(" saved_frames=");
        print_u64(last_on_warm.elf_saved_frames);
        print(" peak_delta_off=");
        print_u64(wpdelta_off);
        print(" peak_delta_on=");
        print_u64(wpdelta_on);
        print(" off_med=");
        print_u64(wmed_off);
        print(" off_p95=");
        print_u64(wp95_off);
        print(" on_med=");
        print_u64(wmed_on);
        print(" on_p95=");
        print_u64(wp95_on);
        print(" raw_peak_off=");
        print_u64(last_off.peak_buddy_used);
        print(" raw_peak_on=");
        print_u64(last_on_warm.peak_buddy_used);
        print("\n");

        let _ = sys_sandbox_perf_ctl(0, 3);
        ni += 1;
    }

    // 3. 逐出缓存并验证归零
    let _ = sys_sandbox_perf_ctl(0, 1);
    let evicted = sys_sandbox_perf_ctl(0, 3);
    let mut after = UserMmAccountingStat::default();
    let _ = sys_sandbox_get_mm_acct(&mut after);
    print("[EXP-D][EVICT] evicted=");
    print_i64(evicted);
    print(" remaining_entries=");
    print_u64(after.elf_cache_entries);
    print(" active_mappings=");
    print_u64(after.elf_cache_active_mappings);
    print("\n");

    after.elf_cache_entries == 0 && after.elf_cache_active_mappings == 0
}

extern "C" fn rust_main(argc: usize, argv: *const *const u8, _envp: *const *const u8) -> ! {
    let mode = unsafe { get_arg(argc, argv, 1) };
    let pairs_arg = unsafe { get_arg(argc, argv, 2) }.and_then(parse_usize);

    match mode {
        Some(b"--worker") => run_worker_mode(),
        Some(b"--exit0") => sys_exit(0),
        Some(b"smoke") => {
            let ok_a = run_exp_a(1, 64);
            let ok_b = run_exp_b(1, 4, 8);
            let ok_d = run_exp_d(1);
            if ok_a && ok_b && ok_d {
                print("[BENCH_CONCURRENT] SMOKE PASS\n");
                sys_exit(0);
            }
            print("[BENCH_CONCURRENT] SMOKE FAIL\n");
            sys_exit(1);
        }
        Some(b"exp-a") => {
            let pairs = pairs_arg.unwrap_or(30);
            let ok = run_exp_a(pairs, 1024);
            sys_exit(if ok { 0 } else { 1 });
        }
        Some(b"exp-b") => {
            let pairs = pairs_arg.unwrap_or(30);
            let ok = run_exp_b(pairs, 32, 64);
            sys_exit(if ok { 0 } else { 1 });
        }
        Some(b"exp-d") => {
            let pairs = pairs_arg.unwrap_or(30);
            let ok = run_exp_d(pairs);
            sys_exit(if ok { 0 } else { 1 });
        }
        _ => {
            let pairs = pairs_arg.unwrap_or(30);
            let ok_a = run_exp_a(pairs, 1024);
            let ok_b = run_exp_b(pairs, 32, 64);
            let ok_d = run_exp_d(pairs);
            if ok_a && ok_b && ok_d {
                print("[BENCH_CONCURRENT] ALL PASS\n");
                sys_exit(0);
            }
            print("[BENCH_CONCURRENT] FAIL\n");
            sys_exit(1);
        }
    }
}
