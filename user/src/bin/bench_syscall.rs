//! `/bin/bench_syscall.elf`: M4 Ring 3 `SYSCALL` (`SYS_GETPID`) 往返延迟与 CoW `fork()` 写缺页微基准。
//!
//! 全程零外部依赖、零 XMM/x87 指令，直接于 Ring 3 使用 `lfence; rdtsc` 采集精确周期数。

#![no_std]
#![no_main]

use vexel_user::{
    PROT_READ, PROT_WRITE, print, print_i64, print_u64, rdtsc_ordered, sys_exit, sys_fork,
    sys_getpid, sys_mmap_anon, sys_waitpid,
};

const WARMUP_ITERS: u64 = 64;
const SYSCALL_ITERS: u64 = 1000;
const COW_PAGES: usize = 4;
const PAGE_SIZE: usize = 4096;

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start() -> ! {
    // 1. Ring 3 SYSCALL (SYS_GETPID) 往返延迟微基准（64 次预热 + 1000 次实测）
    let mut pid_acc: i64 = 0;
    for _ in 0..WARMUP_ITERS {
        pid_acc = pid_acc.wrapping_add(sys_getpid());
    }
    let t0 = rdtsc_ordered();
    for _ in 0..SYSCALL_ITERS {
        pid_acc = pid_acc.wrapping_add(sys_getpid());
    }
    let t1 = rdtsc_ordered();
    core::hint::black_box(pid_acc);

    let sc_total = t1.saturating_sub(t0).max(1);
    let sc_avg = sc_total / SYSCALL_ITERS;

    print("[BENCH][RING3_ELF] syscall_getpid iters=");
    print_u64(SYSCALL_ITERS);
    print(" total_cycles=");
    print_u64(sc_total);
    print(" avg_cycles=");
    print_u64(sc_avg);
    print("\n");

    // 2. Ring 3 CoW fork() + 4 页写时复制缺页延迟微基准
    let map_len = (COW_PAGES * PAGE_SIZE) as u64;
    let base = sys_mmap_anon(0, map_len, PROT_READ | PROT_WRITE);
    if base <= 0 {
        print("[BENCH][RING3_ELF] FAIL mmap_anon rc=");
        print_i64(base);
        print("\n");
        sys_exit(1);
    }

    // 父进程预先按需调页并写入哨兵值，确保 fork() 后全部 4 页处于真实 CoW 共享只读态
    for p in 0..COW_PAGES {
        let ptr = (base as usize + p * PAGE_SIZE) as *mut u64;
        unsafe {
            ptr.write_volatile(0x5645_5845_4C00_0000u64 | (p as u64));
        }
    }

    let f0 = rdtsc_ordered();
    let child = sys_fork();
    let f1 = rdtsc_ordered();
    if child < 0 {
        print("[BENCH][RING3_ELF] FAIL fork rc=");
        print_i64(child);
        print("\n");
        sys_exit(2);
    }

    if child == 0 {
        // 子进程逐页写入 4 页，触发 4 次真实 Ring 3 Copy-on-Write #PF
        let c0 = rdtsc_ordered();
        for p in 0..COW_PAGES {
            let ptr = (base as usize + p * PAGE_SIZE) as *mut u64;
            unsafe {
                ptr.write_volatile(0x434F_575F_4F4B_0000u64 | (p as u64));
            }
        }
        let c1 = rdtsc_ordered();
        let cow_total = c1.saturating_sub(c0).max(1);
        let cow_avg = cow_total / (COW_PAGES as u64);

        print("[BENCH][RING3_ELF] cow_fault pages=");
        print_u64(COW_PAGES as u64);
        print(" total_cycles=");
        print_u64(cow_total);
        print(" avg_cycles=");
        print_u64(cow_avg);
        print("\n");
        sys_exit(0);
    }

    let fork_cycles = f1.saturating_sub(f0).max(1);
    let mut status: i32 = -1;
    let waited = sys_waitpid(child, &mut status);
    if waited != child || status != 0 {
        print("[BENCH][RING3_ELF] FAIL waitpid status=");
        print_i64(status as i64);
        print("\n");
        sys_exit(3);
    }

    // 校验父进程 4 页数据在子进程 CoW 写入后毫发无损
    for p in 0..COW_PAGES {
        let ptr = (base as usize + p * PAGE_SIZE) as *const u64;
        let expected = 0x5645_5845_4C00_0000u64 | (p as u64);
        let got = unsafe { ptr.read_volatile() };
        if got != expected {
            print("[BENCH][RING3_ELF] FAIL parent CoW isolation corrupted\n");
            sys_exit(4);
        }
    }

    print("[BENCH][RING3_ELF] fork_clone cycles=");
    print_u64(fork_cycles);
    print(" isolated=ok\n");
    sys_exit(0);
}
