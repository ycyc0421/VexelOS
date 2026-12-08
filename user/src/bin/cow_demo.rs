//! `/bin/cow_demo.elf`: Demand Paging (`SYS_MMAP_ANON`) + 真 Copy-on-Write `fork()` 隔离验证程序。

#![no_std]
#![no_main]

use vexel_user::{
    PROT_READ, PROT_WRITE, print, print_hex64, print_i64, sys_exit, sys_fork, sys_getpid,
    sys_mmap_anon, sys_waitpid,
};

const PARENT_MAGIC: u64 = 0x5645_5845_4C5F_434F; // "VEXEL_CO"
const CHILD_MAGIC: u64 = 0x4348_494C_445F_4F4B;  // "CHILD_OK"

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start() -> ! {
    let my_pid = sys_getpid();
    print("[cow_demo.elf] start pid=");
    print_i64(my_pid);
    print("\n");

    // 1. 申请 8 KiB 按需调页匿名内存（此时零物理帧分配）
    let va = sys_mmap_anon(0, 8192, PROT_READ | PROT_WRITE);
    if va <= 0 {
        print("[cow_demo.elf] FAIL mmap_anon rc=");
        print_i64(va);
        print("\n");
        sys_exit(1);
    }
    let ptr = va as usize as *mut u64;

    // 2. 首次写入触发 Demand Paging #PF，写入初始魔数
    unsafe {
        ptr.write_volatile(PARENT_MAGIC);
        ptr.add(512).write_volatile(0x1122_3344_5566_7788);
    }
    let check_init = unsafe { ptr.read_volatile() };
    if check_init != PARENT_MAGIC {
        print("[cow_demo.elf] FAIL initial demand write mismatch\n");
        sys_exit(2);
    }

    // 3. CoW fork()：父子共享只读页帧（refcount += 1）
    let child_pid = sys_fork();
    if child_pid < 0 {
        print("[cow_demo.elf] FAIL fork rc=");
        print_i64(child_pid);
        print("\n");
        sys_exit(3);
    }

    if child_pid == 0 {
        let cpid = sys_getpid();
        let inherited = unsafe { ptr.read_volatile() };
        if inherited != PARENT_MAGIC {
            print("[cow_demo.elf][child] FAIL inherited magic mismatch\n");
            sys_exit(10);
        }
        // 子进程写入触发真实 Copy-on-Write #PF（分配新物理帧并拷贝 4 KiB）
        unsafe {
            ptr.write_volatile(CHILD_MAGIC);
        }
        let after = unsafe { ptr.read_volatile() };
        if after != CHILD_MAGIC {
            print("[cow_demo.elf][child] FAIL post-CoW write mismatch\n");
            sys_exit(11);
        }
        print("[cow_demo.elf][child pid=");
        print_i64(cpid);
        print("] CoW write OK val=");
        print_hex64(after);
        print("\n");
        sys_exit(0);
    }

    // 父进程等待子进程退出并校验自身缓冲区完好无损
    let mut status: i32 = -1;
    let waited = sys_waitpid(child_pid, &mut status);
    if waited != child_pid || status != 0 {
        print("[cow_demo.elf][parent] FAIL waitpid waited=");
        print_i64(waited);
        print(" status=");
        print_i64(status as i64);
        print("\n");
        sys_exit(4);
    }

    let parent_val = unsafe { ptr.read_volatile() };
    if parent_val != PARENT_MAGIC {
        print("[cow_demo.elf][parent] FAIL CoW isolation broken! val=");
        print_hex64(parent_val);
        print("\n");
        sys_exit(5);
    }

    print("[cow_demo.elf][parent pid=");
    print_i64(my_pid);
    print("] PASS isolated! parent=");
    print_hex64(parent_val);
    print(" child_pid=");
    print_i64(child_pid);
    print(" child_exit=0\n");
    sys_exit(0);
}
