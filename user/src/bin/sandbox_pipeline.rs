//! `/bin/sandbox_pipeline.elf`: VexelOS 旗舰跨子系统端到端能力沙箱流水线（Ring 3 `no_std`）。
//!
//! 因果闭环：
//! `Btrfs RO 校验快照 (/mnt/btrfs/snap_ro/manifest.txt)`
//!   -> `SYS_CAP_DERIVE` 最小权限衰减 (`in: READ|STAT`, `out: WRITE|STAT`)
//!   -> `fork()` CoW 地址空间隔离（触发真实 2 页 CoW 写时复制缺页）
//!   -> 子进程 `SYS_CAP_ENTER()` 进入不可逆 Capsicum 能力模式：
//!      * 现场演练 `open("/etc/hostname") == ECAPMODE (-94)`（写入 `F4` `AUDIT_RING` `CAPMODE_OPEN`）
//!      * 现场演练向只读输入 FD 越权写入 `== EACCES (-13)`（写入 `F4` `AUDIT_RING` `CAP_DENIED`）
//!      * 合法读取 Btrfs 快照 -> 计算确定性 FNV-1a 64-bit 摘要 -> 写入 `/mnt/ext4` 独占 scratch (JBD2 WAL)
//!   -> 父进程 `waitpid()` + `SYS_CAP_REVOKE` 级联吊销 + 回读逐字节核对 + inode-bound `SYS_UNLINK` 零残留清理。

#![no_std]
#![no_main]

use vexel_user::{
    CAP_READ, CAP_STAT, CAP_WRITE, EACCES, ECAPMODE, EEXIST, ENOENT, EREVOKED, O_CREAT, O_EXCL,
    O_RDONLY, O_RDWR, PROT_READ, PROT_WRITE, UserStat, print, print_hex64, print_i64, print_u64,
    rdtsc_start, sys_cap_derive, sys_cap_enter, sys_cap_revoke, sys_cap_rights, sys_close,
    sys_exit, sys_fork, sys_getpid, sys_mmap_anon, sys_open, sys_read, sys_stat, sys_unlink,
    sys_waitpid, sys_write,
};

const FNV1A_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_PRIME: u64 = 0x0000_0100_0000_01b3;

fn fnv1a_64(data: &[u8]) -> u64 {
    let mut h = FNV1A_OFFSET;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(FNV1A_PRIME);
    }
    h
}

fn push_bytes(dst: &mut [u8], pos: &mut usize, src: &[u8]) {
    let avail = dst.len().saturating_sub(*pos);
    let n = src.len().min(avail);
    dst[*pos..*pos + n].copy_from_slice(&src[..n]);
    *pos += n;
}

fn push_u64_dec(dst: &mut [u8], pos: &mut usize, mut v: u64) {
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

fn push_hex64(dst: &mut [u8], pos: &mut usize, v: u64) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    push_bytes(dst, pos, b"0x");
    for i in 0..16 {
        let shift = (15 - i) * 4;
        let nib = HEX[((v >> shift) & 0xF) as usize];
        if *pos < dst.len() {
            dst[*pos] = nib;
            *pos += 1;
        }
    }
}

fn build_wl_scratch_path(buf: &mut [u8; 64], pid: u64, seq: u64) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"/mnt/ext4/.wl_");
    push_u64_dec(buf, &mut pos, pid);
    push_bytes(buf, &mut pos, b"_");
    push_u64_dec(buf, &mut pos, seq);
    push_bytes(buf, &mut pos, b".tmp\0");
    pos
}

fn build_expected_record(input: &[u8], out: &mut [u8; 1024]) -> (usize, u64) {
    let digest = fnv1a_64(input);
    let mut pos = 0usize;
    push_bytes(out, &mut pos, b"VEXEL-WL-V1 len=");
    push_u64_dec(out, &mut pos, input.len() as u64);
    push_bytes(out, &mut pos, b" fnv64=");
    push_hex64(out, &mut pos, digest);
    push_bytes(out, &mut pos, b"\n");
    push_bytes(out, &mut pos, input);
    (pos, digest)
}

fn read_all_fd(fd: u64, dst: &mut [u8]) -> i64 {
    let mut total = 0usize;
    while total < dst.len() {
        let n = sys_read(fd, &mut dst[total..]);
        if n < 0 {
            return n;
        }
        if n == 0 {
            break;
        }
        total += n as usize;
    }
    total as i64
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start() -> ! {
    let pid = sys_getpid();
    if pid <= 0 {
        print("[sandbox_pipeline.elf] FAIL getpid\n");
        sys_exit(1);
    }

    // 1. 申请 2 页匿名内存并写入父进程初始模式（用于 fork() 后真实触发 2 次 CoW 写时复制缺页）
    let cow_va = sys_mmap_anon(0, 8192, PROT_READ | PROT_WRITE);
    if cow_va <= 0 {
        print("[sandbox_pipeline.elf] FAIL mmap_anon rc=");
        print_i64(cow_va);
        print("\n");
        sys_exit(2);
    }
    let page0 = cow_va as *mut u8;
    let page1 = (cow_va as usize + 4096) as *mut u8;
    unsafe {
        page0.write_volatile(0x3C);
        page1.write_volatile(0xC3);
    }

    // 2. 打开只读 Btrfs 快照源文件（经 CRC32C 逐节点校验 + PageCache）
    let in_root_fd = sys_open(b"/mnt/btrfs/snap_ro/manifest.txt\0", O_RDONLY, 0);
    if in_root_fd < 0 {
        print("[sandbox_pipeline.elf] FAIL open btrfs snap_ro manifest rc=");
        print_i64(in_root_fd);
        print("\n");
        sys_exit(3);
    }

    // 3. 在 /mnt/ext4 上以 O_CREAT | O_EXCL 创建唯一 scratch 输出文件（保护既有文件零覆写）
    let mut path_buf = [0u8; 64];
    let mut path_len = 0usize;
    let mut out_root_fd: i64 = -1;
    let seed = rdtsc_start() & 0xFFFF;
    for attempt in 0..32u64 {
        path_len = build_wl_scratch_path(&mut path_buf, pid as u64, seed + attempt);
        let fd = sys_open(&path_buf[..path_len], O_RDWR | O_CREAT | O_EXCL, 0o644);
        if fd >= 0 {
            out_root_fd = fd;
            break;
        }
        if fd != EEXIST {
            print("[sandbox_pipeline.elf] FAIL open ext4 scratch rc=");
            print_i64(fd);
            print("\n");
            let _ = sys_close(in_root_fd as u64);
            sys_exit(4);
        }
    }
    if out_root_fd < 0 {
        print("[sandbox_pipeline.elf] FAIL unique O_EXCL scratch exhausted\n");
        let _ = sys_close(in_root_fd as u64);
        sys_exit(4);
    }

    let mut out_st = UserStat::default();
    if sys_stat(out_root_fd as u64, &mut out_st) != 0 || out_st.ino == 0 {
        let _ = sys_close(out_root_fd as u64);
        let _ = sys_close(in_root_fd as u64);
        let _ = sys_unlink(&path_buf[..path_len], out_st.ino);
        sys_exit(5);
    }
    let out_ino = out_st.ino;

    // 4. 通过 SYS_CAP_DERIVE 构造最小权限输入/输出能力描述符
    let in_ro_fd = sys_cap_derive(in_root_fd as u64, CAP_READ | CAP_STAT);
    let out_wo_fd = sys_cap_derive(out_root_fd as u64, CAP_WRITE | CAP_STAT);
    if in_ro_fd < 0 || out_wo_fd < 0 {
        let _ = sys_close(out_root_fd as u64);
        let _ = sys_close(in_root_fd as u64);
        let _ = sys_unlink(&path_buf[..path_len], out_ino);
        sys_exit(6);
    }
    if sys_cap_rights(in_ro_fd as u64) != (CAP_READ | CAP_STAT) as i64
        || sys_cap_rights(out_wo_fd as u64) != (CAP_WRITE | CAP_STAT) as i64
    {
        let _ = sys_close(in_ro_fd as u64);
        let _ = sys_close(out_wo_fd as u64);
        let _ = sys_close(out_root_fd as u64);
        let _ = sys_close(in_root_fd as u64);
        let _ = sys_unlink(&path_buf[..path_len], out_ino);
        sys_exit(7);
    }

    // 5. fork() 派生 CoW 沙箱子进程
    let child = sys_fork();
    if child < 0 {
        let _ = sys_close(in_ro_fd as u64);
        let _ = sys_close(out_wo_fd as u64);
        let _ = sys_close(out_root_fd as u64);
        let _ = sys_close(in_root_fd as u64);
        let _ = sys_unlink(&path_buf[..path_len], out_ino);
        sys_exit(8);
    }

    if child == 0 {
        // 子进程：修改 2 页匿名内存触发真实 CoW 缺页分离
        unsafe {
            page0.write_volatile(0x5A);
            page1.write_volatile(0xA5);
        }

        // 进入不可逆 Capsicum 能力模式
        if sys_cap_enter() != 0 {
            sys_exit(20);
        }

        // 越权探测 1：尝试通过全局路径打开 /etc/hostname -> 必须被 ECAPMODE (-94) 拦截并写入 F4 AUDIT_RING
        if sys_open(b"/etc/hostname\0", O_RDONLY, 0) != ECAPMODE {
            sys_exit(21);
        }

        // 越权探测 2：尝试往只读输入能力 FD 写入 -> 必须被 EACCES (-13) 拦截并写入 F4 AUDIT_RING
        if sys_write(in_ro_fd as u64, b"EXFIL") != EACCES {
            sys_exit(22);
        }

        // 合法数据流：读取 Btrfs RO 快照 -> 计算 FNV-1a 摘要 -> 写入降权后的 ext4 输出 FD
        let mut in_buf = [0u8; 512];
        let in_len = read_all_fd(in_ro_fd as u64, &mut in_buf);
        if in_len <= 0 {
            sys_exit(23);
        }
        let mut out_buf = [0u8; 1024];
        let (out_len, _) = build_expected_record(&in_buf[..in_len as usize], &mut out_buf);
        let w_rc = sys_write(out_wo_fd as u64, &out_buf[..out_len]);
        if w_rc != out_len as i64 {
            sys_exit(24);
        }
        sys_exit(0);
    }

    // 6. 父进程 waitpid() 回收子进程并验证 CoW 隔离未污染父进程页
    let mut status = -1i32;
    if sys_waitpid(child, &mut status) != child || status != 0 {
        print("[sandbox_pipeline.elf] FAIL child exit status=");
        print_i64(status as i64);
        print("\n");
        let _ = sys_close(in_ro_fd as u64);
        let _ = sys_close(out_wo_fd as u64);
        let _ = sys_close(out_root_fd as u64);
        let _ = sys_close(in_root_fd as u64);
        let _ = sys_unlink(&path_buf[..path_len], out_ino);
        sys_exit(9);
    }
    let (p0_after, p1_after) = unsafe { (page0.read_volatile(), page1.read_volatile()) };
    if p0_after != 0x3C || p1_after != 0xC3 {
        print("[sandbox_pipeline.elf] FAIL CoW parent page mutated\n");
        let _ = sys_close(in_ro_fd as u64);
        let _ = sys_close(out_wo_fd as u64);
        let _ = sys_close(out_root_fd as u64);
        let _ = sys_close(in_root_fd as u64);
        let _ = sys_unlink(&path_buf[..path_len], out_ino);
        sys_exit(10);
    }

    // 7. 父进程调用 SYS_CAP_REVOKE 级联吊销派生输入/输出能力并核验 EREVOKED
    if sys_cap_revoke(in_root_fd as u64) != 0 || sys_cap_revoke(out_root_fd as u64) != 0 {
        let _ = sys_close(in_ro_fd as u64);
        let _ = sys_close(out_wo_fd as u64);
        let _ = sys_close(out_root_fd as u64);
        let _ = sys_close(in_root_fd as u64);
        let _ = sys_unlink(&path_buf[..path_len], out_ino);
        sys_exit(11);
    }
    let mut tmp_st = UserStat::default();
    if sys_stat(in_ro_fd as u64, &mut tmp_st) != EREVOKED
        || sys_stat(out_wo_fd as u64, &mut tmp_st) != EREVOKED
    {
        let _ = sys_close(in_ro_fd as u64);
        let _ = sys_close(out_wo_fd as u64);
        let _ = sys_close(out_root_fd as u64);
        let _ = sys_close(in_root_fd as u64);
        let _ = sys_unlink(&path_buf[..path_len], out_ino);
        sys_exit(12);
    }
    let _ = sys_close(in_ro_fd as u64);
    let _ = sys_close(out_wo_fd as u64);
    let _ = sys_close(out_root_fd as u64);
    let _ = sys_close(in_root_fd as u64);

    // 8. 父进程回读 Btrfs 原文与 ext4 输出文件并逐字节校验一致性
    let v_in_fd = sys_open(b"/mnt/btrfs/snap_ro/manifest.txt\0", O_RDONLY, 0);
    let v_out_fd = sys_open(&path_buf[..path_len], O_RDONLY, 0);
    if v_in_fd < 0 || v_out_fd < 0 {
        if v_in_fd >= 0 {
            let _ = sys_close(v_in_fd as u64);
        }
        if v_out_fd >= 0 {
            let _ = sys_close(v_out_fd as u64);
        }
        let _ = sys_unlink(&path_buf[..path_len], out_ino);
        sys_exit(13);
    }
    let mut v_st = UserStat::default();
    if sys_stat(v_out_fd as u64, &mut v_st) != 0 || v_st.ino != out_ino {
        let _ = sys_close(v_in_fd as u64);
        let _ = sys_close(v_out_fd as u64);
        let _ = sys_unlink(&path_buf[..path_len], out_ino);
        sys_exit(14);
    }

    let mut orig_in = [0u8; 512];
    let in_len = read_all_fd(v_in_fd as u64, &mut orig_in);
    let mut actual_out = [0u8; 1024];
    let actual_len = read_all_fd(v_out_fd as u64, &mut actual_out);
    let _ = sys_close(v_in_fd as u64);
    let _ = sys_close(v_out_fd as u64);

    if in_len <= 0 || actual_len <= 0 {
        let _ = sys_unlink(&path_buf[..path_len], out_ino);
        sys_exit(15);
    }
    let mut expected_out = [0u8; 1024];
    let (exp_len, digest) = build_expected_record(&orig_in[..in_len as usize], &mut expected_out);
    if actual_len as usize != exp_len || actual_out[..exp_len] != expected_out[..exp_len] {
        print("[sandbox_pipeline.elf] FAIL ext4 readback byte-for-byte mismatch\n");
        let _ = sys_unlink(&path_buf[..path_len], out_ino);
        sys_exit(16);
    }

    // 9. 执行 inode-bound 清理删除唯一 scratch 文件并核验彻底消失
    if sys_unlink(&path_buf[..path_len], out_ino) != 0 {
        print("[sandbox_pipeline.elf] FAIL inode-bound unlink\n");
        sys_exit(17);
    }
    if sys_open(&path_buf[..path_len], O_RDONLY, 0) != ENOENT {
        print("[sandbox_pipeline.elf] FAIL scratch still exists after unlink\n");
        sys_exit(18);
    }

    print("[sandbox_pipeline.elf] PASS btrfs_in=");
    print_u64(in_len as u64);
    print("B ext4_out=");
    print_u64(exp_len as u64);
    print("B fnv64=");
    print_hex64(digest);
    print(" cow=2p ecapmode=1 eacces=1 revoked=2 cleanup=ok\n");
    sys_exit(0);
}
