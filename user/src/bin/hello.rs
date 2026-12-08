//! `/bin/hello.elf`: Ring 3 基础校验程序（`getpid` + 读取 `/README.txt` 与 `/proc/meminfo` + 退出 0）。

#![no_std]
#![no_main]

use vexel_user::{O_RDONLY, print, print_i64, sys_close, sys_exit, sys_getpid, sys_open, sys_read};

fn first_line(buf: &[u8]) -> &[u8] {
    for (i, &b) in buf.iter().enumerate() {
        if b == b'\n' || b == b'\r' {
            return &buf[..i];
        }
    }
    buf
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start() -> ! {
    let pid = sys_getpid();
    print("[hello.elf] Ring 3 hello! pid=");
    print_i64(pid);
    print("\n");

    // 1. 打开并读取 InitRD /README.txt
    let fd1 = sys_open(b"/README.txt\0", O_RDONLY, 0);
    if fd1 < 0 {
        print("[hello.elf] FAIL open /README.txt rc=");
        print_i64(fd1);
        print("\n");
        sys_exit(1);
    }
    let mut buf = [0u8; 256];
    let n1 = sys_read(fd1 as u64, &mut buf);
    let _ = sys_close(fd1 as u64);
    if n1 <= 0 {
        print("[hello.elf] FAIL read /README.txt\n");
        sys_exit(2);
    }
    print("[hello.elf] /README.txt: ");
    if let Ok(line) = core::str::from_utf8(first_line(&buf[..n1 as usize])) {
        print(line);
    }
    print("\n");

    // 2. 打开并读取动态 /proc/meminfo
    let fd2 = sys_open(b"/proc/meminfo\0", O_RDONLY, 0);
    if fd2 < 0 {
        print("[hello.elf] FAIL open /proc/meminfo rc=");
        print_i64(fd2);
        print("\n");
        sys_exit(3);
    }
    let n2 = sys_read(fd2 as u64, &mut buf);
    let _ = sys_close(fd2 as u64);
    if n2 <= 0 {
        print("[hello.elf] FAIL read /proc/meminfo\n");
        sys_exit(4);
    }
    print("[hello.elf] /proc/meminfo: ");
    if let Ok(line) = core::str::from_utf8(first_line(&buf[..n2 as usize])) {
        print(line);
    }
    print("\n");

    print("[hello.elf] PASS (Ring 3 SYSCALL/SYSRET + VFS + /proc verified)\n");
    sys_exit(0);
}
