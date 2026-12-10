//! `/bin/net_demo.elf`: M8a Ring 3 Intel `e1000` + 原生 TCP/IP + Capsicum `CAP_NET` 能力隔离验证程序。
//!
//! 闭环验证流程：
//! 1. 调用 `SYS_NET_INFO` 核验 `e1000` 网卡链路 UP 且已通过 DHCP 获取 IPv4 与网关；
//! 2. 预授权唯一目标端点 `gateway:18080`（`SANDBOX_OP_ALLOW_NET_ENDPOINT`）后不可逆进入 `SYS_CAP_ENTER()`；
//! 3. 在 `cap_mode` 下验证：
//!    - ① `SYS_NET_RESOLVE("evil.example")` 被 `ECAPMODE` + `NET_DENY` 阻断（防 DNS 外泄）；
//!    - ② `SYS_NET_CONNECT(1.1.1.1, 80)` 被 `ECAPMODE` + `NET_DENY` 阻断；
//!    - ③ 篡改 `SANDBOX_OP_ALLOW_NET_ENDPOINT`（含传 0 或其他端点）被 `ECAPMODE` 阻断；
//!    - ④ 连接授权端点 `gateway:18080` 执行真实 HTTP/1.1 `GET /health`，校验 `200 OK` 与响应体，
//!      再调用 `SYS_CAP_REVOKE(sock_fd)` 验证即时熔断断网（后续读写返回 `EREVOKED`）。

#![no_std]
#![no_main]

use vexel_user::{
    EBADF, ECAPMODE, EREVOKED, UserNetInfo, UserStat, print, print_i64, print_u64, sys_cap_enter,
    sys_cap_revoke, sys_close, sys_exit, sys_fork, sys_net_connect, sys_net_info, sys_net_resolve,
    sys_read, sys_sandbox_allow_net_endpoint, sys_stat, sys_waitpid, sys_write,
};

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    let mut i = 0usize;
    while i + needle.len() <= haystack.len() {
        if &haystack[i..i + needle.len()] == needle {
            return true;
        }
        i += 1;
    }
    false
}

fn print_ipv4(ip_be: u32) {
    let [a, b, c, d] = ip_be.to_be_bytes();
    print_u64(a as u64);
    print(".");
    print_u64(b as u64);
    print(".");
    print_u64(c as u64);
    print(".");
    print_u64(d as u64);
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start() -> ! {
    print("[net_demo.elf] M8a Ring 3 e1000 TCP/IP + Capsicum CAP_NET demo start\n");

    // 1. 读取 SYS_NET_INFO 确认网卡、链路与 DHCP 配置就绪
    let mut info = UserNetInfo::default();
    let rc = sys_net_info(&mut info);
    if rc != 0 {
        print("[net_demo.elf] FAIL sys_net_info rc=");
        print_i64(rc);
        print("\n");
        sys_exit(1);
    }
    if info.nic_present == 0 || info.link_up == 0 || info.ipv4_be == 0 || info.gateway_be == 0 {
        print("[net_demo.elf] FAIL NIC/DHCP not ready (nic=");
        print_u64(info.nic_present as u64);
        print(" link=");
        print_u64(info.link_up as u64);
        print(")\n");
        sys_exit(2);
    }
    print("[net_demo.elf] NET_INFO ok ip=");
    print_ipv4(info.ipv4_be);
    print(" gw=");
    print_ipv4(info.gateway_be);
    print(" dns=");
    print_ipv4(info.dns_be);
    print("\n");

    // 2. 预授权唯一允许出境端点 gateway:18080，然后不可逆进入 Capsicum cap_mode
    let target_ip = info.gateway_be;
    let target_port: u16 = 18080;
    let rc = sys_sandbox_allow_net_endpoint(target_ip, target_port);
    if rc != 0 {
        print("[net_demo.elf] FAIL allow_net_endpoint rc=");
        print_i64(rc);
        print("\n");
        sys_exit(3);
    }
    let rc = sys_cap_enter();
    if rc != 0 {
        print("[net_demo.elf] FAIL sys_cap_enter rc=");
        print_i64(rc);
        print("\n");
        sys_exit(4);
    }

    // 3a. 验证 cap_mode 下 DNS 解析被 ECAPMODE + NET_DENY 拦截
    let mut resolved_ip: u32 = 0;
    let rc_dns = sys_net_resolve(b"evil.example\0", &mut resolved_ip, 2000);
    if rc_dns != ECAPMODE {
        print("[net_demo.elf] FAIL cap_mode DNS resolve not blocked rc=");
        print_i64(rc_dns);
        print("\n");
        sys_exit(5);
    }
    print("[net_demo.elf] CHECK1 ok: DNS resolve('evil.example') blocked with ECAPMODE (-94)\n");

    // 3b. 验证 cap_mode 下未授权端点 1.1.1.1:80 被 ECAPMODE + NET_DENY 拦截
    let rc_unauth = sys_net_connect(0x0101_0101, 80, 2000);
    if rc_unauth != ECAPMODE {
        print("[net_demo.elf] FAIL unauthorized connect 1.1.1.1:80 not blocked rc=");
        print_i64(rc_unauth);
        print("\n");
        sys_exit(6);
    }
    print("[net_demo.elf] CHECK2 ok: connect(1.1.1.1:80) blocked with ECAPMODE (-94)\n");

    // 3c. 验证 cap_mode 下调用 allow_net_endpoint（含同端点、异端点、传 (0,0)）无条件返回 ECAPMODE
    let rc_tamper_same = sys_sandbox_allow_net_endpoint(target_ip, target_port);
    let rc_tamper1 = sys_sandbox_allow_net_endpoint(0x0101_0101, 80);
    let rc_tamper2 = sys_sandbox_allow_net_endpoint(0, 0);
    if rc_tamper_same != ECAPMODE || rc_tamper1 != ECAPMODE || rc_tamper2 != ECAPMODE {
        print("[net_demo.elf] FAIL cap_mode allow_net not unconditionally ECAPMODE same=");
        print_i64(rc_tamper_same);
        print(" rc1=");
        print_i64(rc_tamper1);
        print(" rc2=");
        print_i64(rc_tamper2);
        print("\n");
        sys_exit(7);
    }
    print("[net_demo.elf] CHECK3 ok: allow_net_endpoint tamper (same/diff/0) blocked with ECAPMODE (-94)\n");

    // 3d. 连接已授权端点 gateway:18080 并执行真实 HTTP/1.1 GET /health
    let sock_fd = sys_net_connect(target_ip, target_port, 5000);
    if sock_fd < 0 {
        print("[net_demo.elf] FAIL authorized connect(gw:18080) rc=");
        print_i64(sock_fd);
        print("\n");
        sys_exit(8);
    }

    let req = b"GET /health HTTP/1.1\r\nHost: 10.0.2.2:18080\r\nConnection: close\r\n\r\n";
    let wn = sys_write(sock_fd as u64, req);
    if wn != req.len() as i64 {
        print("[net_demo.elf] FAIL socket write rc=");
        print_i64(wn);
        print("\n");
        let _ = sys_close(sock_fd as u64);
        sys_exit(9);
    }

    let mut resp = [0u8; 1024];
    let mut total = 0usize;
    while total < resp.len() {
        let rn = sys_read(sock_fd as u64, &mut resp[total..]);
        if rn < 0 {
            print("[net_demo.elf] FAIL socket read rc=");
            print_i64(rn);
            print("\n");
            let _ = sys_close(sock_fd as u64);
            sys_exit(10);
        }
        if rn == 0 {
            break;
        }
        total += rn as usize;
    }

    let body = &resp[..total];
    let health_ok = contains_bytes(body, b"vexel-m8a-health-ok")
        || contains_bytes(body, b"\"status\":\"ok\"")
        || contains_bytes(body, b"\"status\": \"ok\"");
    if !contains_bytes(body, b"200 OK") || !health_ok {
        print("[net_demo.elf] FAIL unexpected HTTP response len=");
        print_u64(total as u64);
        print("\n");
        let _ = sys_close(sock_fd as u64);
        sys_exit(11);
    }
    print("[net_demo.elf] CHECK4 ok: HTTP/1.1 GET /health -> 200 OK (bytes=");
    print_u64(total as u64);
    print(")\n");

    // 4. 演示 SYS_CAP_REVOKE(sock_fd) 即时熔断断网（后续读写必须返回 EREVOKED）
    let rc_rev = sys_cap_revoke(sock_fd as u64);
    if rc_rev != 0 {
        print("[net_demo.elf] FAIL cap_revoke(sock_fd) rc=");
        print_i64(rc_rev);
        print("\n");
        let _ = sys_close(sock_fd as u64);
        sys_exit(12);
    }
    let mut dummy = [0u8; 8];
    let rc_rw = sys_write(sock_fd as u64, b"ping");
    let rc_rr = sys_read(sock_fd as u64, &mut dummy);
    if rc_rw != EREVOKED || rc_rr != EREVOKED {
        print("[net_demo.elf] FAIL post-revoke I/O not EREVOKED rw=");
        print_i64(rc_rw);
        print(" rr=");
        print_i64(rc_rr);
        print("\n");
        let _ = sys_close(sock_fd as u64);
        sys_exit(13);
    }
    let rc_close1 = sys_close(sock_fd as u64);
    let rc_close1_dup = sys_close(sock_fd as u64);
    if rc_close1 != 0 || rc_close1_dup != EBADF {
        print("[net_demo.elf] FAIL post-revoke sys_close rc1=");
        print_i64(rc_close1);
        print(" dup=");
        print_i64(rc_close1_dup);
        print("\n");
        sys_exit(13);
    }

    print("[net_demo.elf] CHECK5 ok: CAP_REVOKE(sock_fd) -> write/read EREVOKED (-128)\n");

    // 5. 演示真实 Ring 3 SYS_CLOSE 直接关闭活跃 ESTABLISHED TCP 套接字（静默对端未发请求）+ 二次 close 返回 EBADF
    let sock_fd_live = sys_net_connect(target_ip, target_port, 5000);
    if sock_fd_live < 0 {
        print("[net_demo.elf] FAIL live connect for SYS_CLOSE test rc=");
        print_i64(sock_fd_live);
        print("\n");
        sys_exit(17);
    }
    let rc_live_close = sys_close(sock_fd_live as u64);
    let rc_live_dup = sys_close(sock_fd_live as u64);
    if rc_live_close != 0 || rc_live_dup != EBADF {
        print("[net_demo.elf] FAIL live active socket SYS_CLOSE rc=");
        print_i64(rc_live_close);
        print(" dup=");
        print_i64(rc_live_dup);
        print("\n");
        sys_exit(18);
    }

    // 6. 演示 fork() 继承已打开授权 TCP 套接字后子进程触发 SIGSEGV (-11) 的安全回收闭环（零 TCP 槽与内存泄漏）
    let sock_fd2 = sys_net_connect(target_ip, target_port, 5000);
    if sock_fd2 < 0 {
        print("[net_demo.elf] FAIL second authorized connect for fork+SIGSEGV test rc=");
        print_i64(sock_fd2);
        print("\n");
        sys_exit(14);
    }
    let child_pid = sys_fork();
    if child_pid < 0 {
        print("[net_demo.elf] FAIL sys_fork rc=");
        print_i64(child_pid);
        print("\n");
        let _ = sys_close(sock_fd2 as u64);
        sys_exit(15);
    }
    if child_pid == 0 {
        // 子进程校验继承了 sock_fd2，随后主动触发非法高半核读访存（SIGSEGV = -11）
        let mut st = UserStat::default();
        if sys_stat(sock_fd2 as u64, &mut st) != 0 || st.file_type != 5 {
            sys_exit(98);
        }
        unsafe {
            core::arch::asm!(
                "mov rax, [rax]",
                inout("rax") 0xffff_8000_0000_0000u64 => _,
                options(nostack)
            );
        }
        sys_exit(99);
    }
    let mut child_status: i32 = 0;
    let waited = sys_waitpid(child_pid, &mut child_status);
    let close_rc = sys_close(sock_fd2 as u64);
    let close_dup = sys_close(sock_fd2 as u64);
    if waited != child_pid || child_status != -11 || close_rc != 0 || close_dup != EBADF {
        print("[net_demo.elf] FAIL fork+SIGSEGV socket cleanup waited=");
        print_i64(waited);
        print(" status=");
        print_i64(child_status as i64);
        print(" close=");
        print_i64(close_rc);
        print(" dup=");
        print_i64(close_dup);
        print("\n");
        sys_exit(16);
    }
    print("[net_demo.elf] CHECK6 ok: fork() inherited TCP socket + child SIGSEGV (-11) cleanup verified\n");
    print("[net_demo.elf] PASS: e1000+DHCP+CAP_NET+HTTP200+REVOKE+FORK_SIGSEGV verified\n");
    sys_exit(0);
}
