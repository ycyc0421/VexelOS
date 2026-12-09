//! `/bin/cap_demo.elf`: FreeBSD Capsicum 能力单调衰减 (`CAP_DERIVE`)、不可逆能力模式 (`CAP_ENTER` + `fork` 继承)
//! 与跨进程级联吊销 (`CAP_REVOKE`) 验证程序（使用独占唯一 scratch 文件与 inode-bound 清理，绝不覆写既有文件）。

#![no_std]
#![no_main]

use vexel_user::{
    CAP_DERIVE, CAP_READ, CAP_REVOKE, CAP_STAT, CAP_WRITE, EACCES, ECAPMODE, EEXIST, ENOENT,
    EREVOKED, O_CREAT, O_EXCL, O_RDONLY, O_RDWR, UserStat, print, print_i64, rdtsc_start,
    sys_cap_derive, sys_cap_enter, sys_cap_revoke, sys_cap_rights, sys_close, sys_exit, sys_fork,
    sys_getpid, sys_open, sys_read, sys_sleep, sys_stat, sys_unlink, sys_waitpid, sys_write,
    sys_yield,
};

fn fmt_u64_dec(mut v: u64, dst: &mut [u8], pos: &mut usize) {
    let mut tmp = [0u8; 20];
    let mut n = 0usize;
    if v == 0 {
        tmp[0] = b'0';
        n = 1;
    } else {
        while v > 0 && n < tmp.len() {
            tmp[n] = b'0' + (v % 10) as u8;
            v /= 10;
            n += 1;
        }
    }
    while n > 0 && *pos < dst.len() {
        n -= 1;
        dst[*pos] = tmp[n];
        *pos += 1;
    }
}

fn build_scratch_path(buf: &mut [u8; 64], pid: u64, seq: u64) -> usize {
    let prefix = b"/mnt/ext4/.cap_demo_";
    let suffix = b".tmp\0";
    let mut pos = 0usize;
    buf[pos..pos + prefix.len()].copy_from_slice(prefix);
    pos += prefix.len();
    fmt_u64_dec(pid, buf, &mut pos);
    buf[pos] = b'_';
    pos += 1;
    fmt_u64_dec(seq, buf, &mut pos);
    buf[pos..pos + suffix.len()].copy_from_slice(suffix);
    pos + suffix.len()
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start() -> ! {
    print("[cap_demo.elf] Capsicum Capability FD + cap_enter() demo start\n");

    let pid = sys_getpid();
    if pid <= 0 {
        print("[cap_demo.elf] FAIL getpid\n");
        sys_exit(1);
    }

    // 1. 以 O_CREAT | O_EXCL 独占创建唯一 scratch 文件（绝不截断/覆写既有文件）
    let mut path_buf = [0u8; 64];
    let mut path_len = 0usize;
    let mut parent_fd: i64 = -1;
    let seed = rdtsc_start() & 0xFFFF;
    for attempt in 0..32u64 {
        path_len = build_scratch_path(&mut path_buf, pid as u64, seed + attempt);
        let fd = sys_open(&path_buf[..path_len], O_RDWR | O_CREAT | O_EXCL, 0o644);
        if fd >= 0 {
            parent_fd = fd;
            break;
        }
        if fd != EEXIST {
            print("[cap_demo.elf] FAIL open scratch rc=");
            print_i64(fd);
            print("\n");
            sys_exit(1);
        }
    }
    if parent_fd < 0 {
        print("[cap_demo.elf] FAIL could not create unique O_EXCL scratch\n");
        sys_exit(1);
    }

    // 验证 O_EXCL 对已存在文件严格返回 EEXIST（任何早退分支均先按 inode-bound 清理临时文件）
    let dup_rc = sys_open(&path_buf[..path_len], O_RDWR | O_CREAT | O_EXCL, 0o644);
    if dup_rc != EEXIST {
        print("[cap_demo.elf] FAIL expected EEXIST on duplicate O_EXCL, got ");
        print_i64(dup_rc);
        print("\n");
        if dup_rc >= 0 {
            let _ = sys_close(dup_rc as u64);
        }
        let mut tmp_st = UserStat::default();
        let ino = if sys_stat(parent_fd as u64, &mut tmp_st) == 0 {
            tmp_st.ino
        } else {
            0
        };
        let _ = sys_close(parent_fd as u64);
        let _ = sys_unlink(&path_buf[..path_len], ino);
        sys_exit(2);
    }

    let mut root_st = UserStat::default();
    if sys_stat(parent_fd as u64, &mut root_st) != 0 || root_st.ino == 0 {
        print("[cap_demo.elf] FAIL stat scratch root_fd\n");
        let _ = sys_close(parent_fd as u64);
        let _ = sys_unlink(&path_buf[..path_len], root_st.ino);
        sys_exit(2);
    }
    let scratch_ino = root_st.ino;

    let p_rights = sys_cap_rights(parent_fd as u64);
    let expected_parent = (CAP_READ | CAP_WRITE | CAP_STAT | CAP_DERIVE | CAP_REVOKE) as i64;
    if p_rights != expected_parent {
        print("[cap_demo.elf] FAIL unexpected parent rights=");
        print_i64(p_rights);
        print("\n");
        let _ = sys_close(parent_fd as u64);
        let _ = sys_unlink(&path_buf[..path_len], scratch_ino);
        sys_exit(3);
    }

    // 2. 通过父 FD 写入数据（应成功）
    let payload = b"VEXEL-CAPSICUM-OK\n";
    let w_rc = sys_write(parent_fd as u64, payload);
    if w_rc != payload.len() as i64 {
        print("[cap_demo.elf] FAIL parent write rc=");
        print_i64(w_rc);
        print("\n");
        let _ = sys_close(parent_fd as u64);
        let _ = sys_unlink(&path_buf[..path_len], scratch_ino);
        sys_exit(4);
    }

    // 3. 单调衰减派生只读+STAT 子 FD：SYS_CAP_DERIVE(parent_fd, READ | STAT)
    let child_fd = sys_cap_derive(parent_fd as u64, CAP_READ | CAP_STAT);
    if child_fd < 0 {
        print("[cap_demo.elf] FAIL cap_derive rc=");
        print_i64(child_fd);
        print("\n");
        let _ = sys_close(parent_fd as u64);
        let _ = sys_unlink(&path_buf[..path_len], scratch_ino);
        sys_exit(5);
    }
    let c_rights = sys_cap_rights(child_fd as u64);
    if c_rights != (CAP_READ | CAP_STAT) as i64 {
        print("[cap_demo.elf] FAIL derived rights mismatch=");
        print_i64(c_rights);
        print("\n");
        let _ = sys_close(child_fd as u64);
        let _ = sys_close(parent_fd as u64);
        let _ = sys_unlink(&path_buf[..path_len], scratch_ino);
        sys_exit(6);
    }

    // 4. 校验派生子 FD 读与 STAT 成功，写被拒绝 (EACCES)
    let mut st = UserStat::default();
    if sys_stat(child_fd as u64, &mut st) != 0 || st.size != payload.len() as u64 {
        print("[cap_demo.elf] FAIL derived stat\n");
        let _ = sys_close(child_fd as u64);
        let _ = sys_close(parent_fd as u64);
        let _ = sys_unlink(&path_buf[..path_len], scratch_ino);
        sys_exit(7);
    }
    let mut rbuf = [0u8; 32];
    let r_rc = sys_read(child_fd as u64, &mut rbuf);
    if r_rc != payload.len() as i64 || &rbuf[..payload.len()] != payload {
        print("[cap_demo.elf] FAIL derived read\n");
        let _ = sys_close(child_fd as u64);
        let _ = sys_close(parent_fd as u64);
        let _ = sys_unlink(&path_buf[..path_len], scratch_ino);
        sys_exit(8);
    }
    if sys_write(child_fd as u64, b"ILLEGAL") != EACCES {
        print("[cap_demo.elf] FAIL expected EACCES on derived write\n");
        let _ = sys_close(child_fd as u64);
        let _ = sys_close(parent_fd as u64);
        let _ = sys_unlink(&path_buf[..path_len], scratch_ino);
        sys_exit(9);
    }

    // 5. Phase A: fork() 子进程调用不可逆 SYS_CAP_ENTER()，验证关闭全局路径环境权限及孙进程继承
    let c1 = sys_fork();
    if c1 < 0 {
        print("[cap_demo.elf] FAIL fork phase A\n");
        let _ = sys_close(child_fd as u64);
        let _ = sys_close(parent_fd as u64);
        let _ = sys_unlink(&path_buf[..path_len], scratch_ino);
        sys_exit(10);
    }
    if c1 == 0 {
        if sys_cap_enter() != 0 {
            sys_exit(21);
        }
        // 全局路径 open 与 unlink 必须立即返回 ECAPMODE (-94)
        if sys_open(b"/etc/hostname\0", O_RDONLY, 0) != ECAPMODE {
            sys_exit(22);
        }
        if sys_unlink(&path_buf[..path_len], scratch_ino) != ECAPMODE {
            sys_exit(23);
        }
        // 已持有合法能力 FD 仍可正常 stat，但越权 write 仍被 EACCES 拦截
        let mut cst = UserStat::default();
        if sys_stat(child_fd as u64, &mut cst) != 0 || cst.ino != scratch_ino {
            sys_exit(24);
        }
        if sys_write(child_fd as u64, b"NO") != EACCES {
            sys_exit(25);
        }
        // 验证 fork() 后孙进程强制继承 cap_mode（无需再调 cap_enter 即拒绝全局 open）
        let gc = sys_fork();
        if gc < 0 {
            sys_exit(26);
        }
        if gc == 0 {
            if sys_open(b"/etc/hostname\0", O_RDONLY, 0) != ECAPMODE {
                sys_exit(27);
            }
            sys_exit(0);
        }
        let mut gc_status = -1i32;
        if sys_waitpid(gc, &mut gc_status) != gc || gc_status != 0 {
            sys_exit(28);
        }
        sys_exit(0);
    }
    let mut c1_status = -1i32;
    if sys_waitpid(c1, &mut c1_status) != c1 || c1_status != 0 {
        print("[cap_demo.elf] FAIL phase A cap_enter child status=");
        print_i64(c1_status as i64);
        print("\n");
        let _ = sys_close(child_fd as u64);
        let _ = sys_close(parent_fd as u64);
        let _ = sys_unlink(&path_buf[..path_len], scratch_ino);
        sys_exit(11);
    }
    print("[cap_demo.elf] cap_enter() ECAPMODE (-94) + fork inheritance verified\n");

    // 6. Phase B: 跨进程 SYS_CAP_REVOKE 级联吊销（父进程吊销 parent_fd，子进程实时观测 child_fd 变 EREVOKED）
    let c2 = sys_fork();
    if c2 < 0 {
        print("[cap_demo.elf] FAIL fork phase B\n");
        let _ = sys_close(child_fd as u64);
        let _ = sys_close(parent_fd as u64);
        let _ = sys_unlink(&path_buf[..path_len], scratch_ino);
        sys_exit(12);
    }
    if c2 == 0 {
        if sys_cap_enter() != 0 {
            sys_exit(31);
        }
        let mut cst = UserStat::default();
        let mut saw_revoked = false;
        for iter in 0..2048u32 {
            let rc = sys_stat(child_fd as u64, &mut cst);
            if rc == EREVOKED {
                saw_revoked = true;
                break;
            }
            if (iter & 0x7F) == 0x7F {
                let _ = sys_sleep(1);
            } else {
                let _ = sys_yield();
            }
        }
        if !saw_revoked {
            sys_exit(32);
        }
        let mut cbuf = [0u8; 16];
        if sys_read(child_fd as u64, &mut cbuf) != EREVOKED {
            sys_exit(33);
        }
        sys_exit(0);
    }

    let rev_rc = sys_cap_revoke(parent_fd as u64);
    if rev_rc != 0 {
        print("[cap_demo.elf] FAIL cap_revoke rc=");
        print_i64(rev_rc);
        print("\n");
        let mut c2_status = -1i32;
        let _ = sys_waitpid(c2, &mut c2_status);
        let _ = sys_close(child_fd as u64);
        let _ = sys_close(parent_fd as u64);
        let _ = sys_unlink(&path_buf[..path_len], scratch_ino);
        sys_exit(13);
    }

    let mut c2_status = -1i32;
    if sys_waitpid(c2, &mut c2_status) != c2 || c2_status != 0 {
        print("[cap_demo.elf] FAIL phase B cross-process revoke child status=");
        print_i64(c2_status as i64);
        print("\n");
        let _ = sys_close(child_fd as u64);
        let _ = sys_close(parent_fd as u64);
        let _ = sys_unlink(&path_buf[..path_len], scratch_ino);
        sys_exit(14);
    }
    if sys_read(child_fd as u64, &mut rbuf) != EREVOKED || sys_stat(child_fd as u64, &mut st) != EREVOKED {
        print("[cap_demo.elf] FAIL parent derived fd not revoked\n");
        let _ = sys_close(child_fd as u64);
        let _ = sys_close(parent_fd as u64);
        let _ = sys_unlink(&path_buf[..path_len], scratch_ino);
        sys_exit(15);
    }

    let _ = sys_close(child_fd as u64);
    let _ = sys_close(parent_fd as u64);

    // 7. Inode-bound 清理删除唯一临时文件并确认零残留
    let unl_rc = sys_unlink(&path_buf[..path_len], scratch_ino);
    if unl_rc != 0 {
        print("[cap_demo.elf] FAIL inode-bound unlink rc=");
        print_i64(unl_rc);
        print("\n");
        sys_exit(16);
    }
    if sys_open(&path_buf[..path_len], O_RDONLY, 0) != ENOENT {
        print("[cap_demo.elf] FAIL scratch still exists after unlink\n");
        sys_exit(17);
    }

    print("[cap_demo.elf] PASS (O_EXCL + CAP_DERIVE EACCES + CAP_ENTER ECAPMODE + cross-proc CAP_REVOKE + inode-bound cleanup)\n");
    sys_exit(0);
}
