//! `/bin/cap_demo.elf`: FreeBSD Capsicum 能力单调衰减 (`CAP_DERIVE`) 与级联吊销 (`CAP_REVOKE`) 验证程序。

#![no_std]
#![no_main]

use vexel_user::{
    CAP_DERIVE, CAP_READ, CAP_REVOKE, CAP_STAT, CAP_WRITE, EACCES, EREVOKED, O_CREAT, O_RDWR,
    O_TRUNC, UserStat, print, print_i64, sys_cap_derive, sys_cap_revoke, sys_cap_rights,
    sys_close, sys_exit, sys_open, sys_read, sys_stat, sys_write,
};

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start() -> ! {
    print("[cap_demo.elf] Capsicum Capability FD demo start\n");

    // 1. 在 /mnt/ext4 上以 RW 打开并创建 /mnt/ext4/cap_test.txt（获得完整能力权限）
    let parent_fd = sys_open(b"/mnt/ext4/cap_test.txt\0", O_RDWR | O_CREAT | O_TRUNC, 0o644);
    if parent_fd < 0 {
        print("[cap_demo.elf] FAIL open /mnt/ext4/cap_test.txt rc=");
        print_i64(parent_fd);
        print("\n");
        sys_exit(1);
    }
    let p_rights = sys_cap_rights(parent_fd as u64);
    let expected_parent = (CAP_READ | CAP_WRITE | CAP_STAT | CAP_DERIVE | CAP_REVOKE) as i64;
    if p_rights != expected_parent {
        print("[cap_demo.elf] FAIL unexpected parent rights=");
        print_i64(p_rights);
        print("\n");
        sys_exit(2);
    }

    // 2. 通过父 FD 写入数据（应成功）
    let payload = b"VEXEL-CAPSICUM-OK\n";
    let w_rc = sys_write(parent_fd as u64, payload);
    if w_rc != payload.len() as i64 {
        print("[cap_demo.elf] FAIL parent write rc=");
        print_i64(w_rc);
        print("\n");
        sys_exit(3);
    }
    print("[cap_demo.elf] parent fd=");
    print_i64(parent_fd);
    print(" write OK (18B)\n");

    // 3. 单调衰减派生只读+STAT 子 FD：SYS_CAP_DERIVE(parent_fd, READ | STAT)
    let child_fd = sys_cap_derive(parent_fd as u64, CAP_READ | CAP_STAT);
    if child_fd < 0 {
        print("[cap_demo.elf] FAIL cap_derive rc=");
        print_i64(child_fd);
        print("\n");
        sys_exit(4);
    }
    let c_rights = sys_cap_rights(child_fd as u64);
    if c_rights != (CAP_READ | CAP_STAT) as i64 {
        print("[cap_demo.elf] FAIL derived rights mismatch=");
        print_i64(c_rights);
        print("\n");
        sys_exit(5);
    }

    // 4. 校验派生子 FD 读与 STAT 成功
    let mut st = UserStat::default();
    let st_rc = sys_stat(child_fd as u64, &mut st);
    if st_rc != 0 || st.size != payload.len() as u64 {
        print("[cap_demo.elf] FAIL derived stat rc=");
        print_i64(st_rc);
        print("\n");
        sys_exit(6);
    }
    let mut rbuf = [0u8; 32];
    let r_rc = sys_read(child_fd as u64, &mut rbuf);
    if r_rc != payload.len() as i64 || &rbuf[..payload.len()] != payload {
        print("[cap_demo.elf] FAIL derived read rc=");
        print_i64(r_rc);
        print("\n");
        sys_exit(7);
    }
    print("[cap_demo.elf] derived fd=");
    print_i64(child_fd);
    print(" (READ|STAT) read+stat OK\n");

    // 5. 校验派生子 FD 写入被严格拒绝（EACCES = -13）
    let denied_w = sys_write(child_fd as u64, b"ILLEGAL");
    if denied_w != EACCES {
        print("[cap_demo.elf] FAIL expected EACCES on derived write, got ");
        print_i64(denied_w);
        print("\n");
        sys_exit(8);
    }
    print("[cap_demo.elf] derived write denied cleanly (EACCES=-13)\n");

    // 6. 调用 SYS_CAP_REVOKE(parent_fd) 触发级联吊销
    let rev_rc = sys_cap_revoke(parent_fd as u64);
    if rev_rc != 0 {
        print("[cap_demo.elf] FAIL cap_revoke rc=");
        print_i64(rev_rc);
        print("\n");
        sys_exit(9);
    }
    print("[cap_demo.elf] parent fd revoked -> cascading to derived child fd\n");

    // 7. 校验派生子 FD 后续读与 STAT 均被级联吊销拒绝（EREVOKED = -128）
    let rev_r = sys_read(child_fd as u64, &mut rbuf);
    if rev_r != EREVOKED {
        print("[cap_demo.elf] FAIL expected EREVOKED on child read, got ");
        print_i64(rev_r);
        print("\n");
        sys_exit(10);
    }
    let rev_st = sys_stat(child_fd as u64, &mut st);
    if rev_st != EREVOKED {
        print("[cap_demo.elf] FAIL expected EREVOKED on child stat, got ");
        print_i64(rev_st);
        print("\n");
        sys_exit(11);
    }

    let _ = sys_close(child_fd as u64);
    let _ = sys_close(parent_fd as u64);
    print("[cap_demo.elf] PASS (CAP_DERIVE EACCES + CAP_REVOKE cascade EREVOKED verified)\n");
    sys_exit(0);
}
