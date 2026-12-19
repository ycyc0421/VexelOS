//! `CAP_NET` 隔离网络（TCP / DNS / 网卡遥测）与内核 CSPRNG `getrandom` 系统调用。

use alloc::sync::Arc;

use crate::drivers::e1000;
use crate::net::{self, tcp};
use crate::user::cap::{self, AuditEventKind, CapRights, FdTarget, TcpSocketFd};
use crate::user::{UserProcess, uaccess};

use super::{
    ECAPMODE, EFAULT, EINVAL, GETRANDOM_SCRATCH_SIZE, MAX_GETRANDOM_BYTES, UserNetInfo,
    cap_err_to_errno, net_err_to_errno,
};

#[inline(never)]
pub(super) fn sys_tcp_read(proc: &UserProcess, sock: &TcpSocketFd, buf_ptr: u64, len: usize) -> i64 {
    if proc.domain_id() != 0 || proc.has_branch_ctx() {
        cap::record_cap_event(
            proc.pid(),
            AuditEventKind::NetDenied,
            -1,
            0,
            CapRights::EMPTY,
            CapRights::READ,
            "DOMAIN_TCP_READ_DENIED",
        );
        return ECAPMODE;
    }
    const NET_BOUNCE_SIZE: usize = 1024;
    let chunk = len.min(NET_BOUNCE_SIZE);
    if let Err(e) = uaccess::validate_user_range(buf_ptr, chunk) {
        return e;
    }
    let mut kbuf = [0u8; NET_BOUNCE_SIZE];
    // 串行化跨 fork() 共享套接字并发 sys_read（IF=1 礼让守卫，绝不在 copy_to_user 期间持有 IrqSpinLock）
    let _rd_guard = sock.lock_read();
    // 先窥视再拷贝到用户态，仅在 copy_to_user 成功后推进 TCP RX 游标，杜绝 EFAULT 丢字节
    match tcp::peek_recv(sock.handle, &mut kbuf[..chunk], 15_000) {
        Ok(0) => 0,
        Ok(n) => match uaccess::copy_to_user(&proc.address_space, buf_ptr, &kbuf[..n]) {
            Ok(()) => {
                tcp::consume_recv(sock.handle, n);
                n as i64
            }
            Err(e) => e,
        },
        Err(e) => net_err_to_errno(e),
    }
}

#[inline(never)]
pub(super) fn sys_tcp_write(proc: &UserProcess, sock: &TcpSocketFd, buf_ptr: u64, len: usize) -> i64 {
    if proc.domain_id() != 0 || proc.has_branch_ctx() {
        cap::record_cap_event(
            proc.pid(),
            AuditEventKind::NetDenied,
            -1,
            0,
            CapRights::EMPTY,
            CapRights::WRITE,
            "DOMAIN_TCP_WRITE_DENIED",
        );
        return ECAPMODE;
    }
    const NET_BOUNCE_SIZE: usize = 1024;
    let mut kbuf = [0u8; NET_BOUNCE_SIZE];
    let mut total = 0usize;
    while total < len {
        let chunk = (len - total).min(NET_BOUNCE_SIZE);
        let Some(src_va) = buf_ptr.checked_add(total as u64) else {
            return if total > 0 { total as i64 } else { EFAULT };
        };
        if let Err(e) = uaccess::copy_from_user(&proc.address_space, src_va, &mut kbuf[..chunk]) {
            return if total > 0 { total as i64 } else { e };
        }
        match tcp::send(sock.handle, &kbuf[..chunk], 15_000) {
            Ok(n) => {
                total += n;
                if n < chunk {
                    break;
                }
            }
            Err(e) => {
                return if total > 0 {
                    total as i64
                } else {
                    net_err_to_errno(e)
                };
            }
        }
    }
    total as i64
}

/// 仅限 `qemu-test`：直接验证 `sys_tcp_read` / `sys_tcp_write` 在子域/分支视图下的零网络硬件拦截。
#[cfg(feature = "qemu-test")]
pub fn test_tcp_read_write_in_domain(
    proc: &UserProcess,
    sock: &TcpSocketFd,
    buf_ptr: u64,
    len: usize,
) -> (i64, i64) {
    (
        sys_tcp_read(proc, sock, buf_ptr, len),
        sys_tcp_write(proc, sock, buf_ptr, len),
    )
}

/// M8a `SYS_NET_CONNECT(ipv4_be, port, timeout_ms) -> fd | -errno`：
/// 在 Capsicum `cap_mode` 下严格校验唯一授权端点；在工具子域或分支外化屏障内（`domain_id != 0 || has_branch_ctx()`）
/// 强制零网络权限，未授权立即记入 `NET_DENY`（同步累加域回执 `sec_denies`）并返回 `ECAPMODE`（绝不发包）。
pub(super) fn sys_net_connect(proc: &UserProcess, ipv4_be: u64, port: u64, timeout_ms: u64) -> i64 {
    if proc.domain_id() != 0 || proc.has_branch_ctx() {
        cap::record_cap_event(
            proc.pid(),
            AuditEventKind::NetDenied,
            -1,
            ipv4_be,
            CapRights::EMPTY,
            CapRights::WRITE,
            "DOMAIN_NET_CONNECT_DENIED",
        );
        return ECAPMODE;
    }
    if proc.in_cap_mode() {
        let authorized = match proc.allowed_net_endpoint() {
            Some((ip, p)) => ipv4_be == (ip as u64) && port == (p as u64),
            None => false,
        };
        if !authorized {
            cap::record_cap_event(
                proc.pid(),
                AuditEventKind::NetDenied,
                -1,
                ipv4_be,
                CapRights::EMPTY,
                CapRights::WRITE,
                "CAPMODE_NET_CONNECT",
            );
            return ECAPMODE;
        }
    }

    if ipv4_be == 0 || ipv4_be > u32::MAX as u64 || !(1..=65535).contains(&port) {
        return EINVAL;
    }

    let rights = CapRights::READ
        | CapRights::WRITE
        | CapRights::STAT
        | CapRights::DERIVE
        | CapRights::REVOKE;

    let fd = match proc.cap_table.lock().reserve_fd() {
        Ok(fd) => fd,
        Err(e) => return cap_err_to_errno(e),
    };
    let token_id = match cap::create_root_token(rights) {
        Ok(id) => id,
        Err(e) => {
            proc.cap_table.lock().cancel_reserved_fd(fd);
            return cap_err_to_errno(e);
        }
    };

    let timeout = if timeout_ms == 0 { 5000 } else { timeout_ms };
    let handle = match tcp::connect(ipv4_be as u32, port as u16, timeout) {
        Ok(h) => h,
        Err(e) => {
            cap::release_token(token_id);
            proc.cap_table.lock().cancel_reserved_fd(fd);
            return net_err_to_errno(e);
        }
    };

    let target = FdTarget::TcpSocket(Arc::new(TcpSocketFd::new(handle)));
    proc.cap_table.lock().commit_reserved_fd(fd, token_id, target);
    fd as i64
}

/// M8a `SYS_NET_RESOLVE(hostname_ptr, out_ipv4_ptr, timeout_ms) -> 0 | -errno`：
/// 在 Capsicum `cap_mode`、工具子域或分支外化屏障下无条件拦截 DNS 解析防外泄通道，记入 `NET_DENY` 并返回 `ECAPMODE`。
pub(super) fn sys_net_resolve(proc: &UserProcess, hostname_ptr: u64, out_ipv4_ptr: u64, timeout_ms: u64) -> i64 {
    if proc.in_cap_mode() || proc.domain_id() != 0 || proc.has_branch_ctx() {
        cap::record_cap_event(
            proc.pid(),
            AuditEventKind::NetDenied,
            -1,
            0,
            CapRights::EMPTY,
            CapRights::READ,
            "CAPMODE_NET_RESOLVE",
        );
        return ECAPMODE;
    }

    let host = match uaccess::copy_user_str(&proc.address_space, hostname_ptr, 255) {
        Ok(s) => s,
        Err(e) => return e,
    };
    if let Err(e) = uaccess::validate_user_range(out_ipv4_ptr, core::mem::size_of::<u32>()) {
        return e;
    }

    let timeout = if timeout_ms == 0 { 3000 } else { timeout_ms };
    let ip_be = match net::resolve(&host, timeout) {
        Ok(ip) => ip,
        Err(e) => return net_err_to_errno(e),
    };
    match uaccess::copy_to_user(&proc.address_space, out_ipv4_ptr, &ip_be.to_ne_bytes()) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

/// M8a `SYS_NET_INFO(out_info_ptr) -> 0 | -errno`：返回 48 字节 `UserNetInfo` 接口与统计快照。
pub(super) fn sys_net_info(proc: &UserProcess, out_info_ptr: u64) -> i64 {
    let cfg = net::config();
    let info = UserNetInfo {
        nic_present: u32::from(e1000::is_present()),
        link_up: u32::from(e1000::link_up()),
        ipv4_be: cfg.ipv4_be,
        netmask_be: cfg.netmask_be,
        gateway_be: cfg.gateway_be,
        dns_be: cfg.dns_be,
        mac: e1000::mac_addr(),
        _pad: [0; 2],
        tx_packets: e1000::tx_packets(),
        rx_packets: e1000::rx_packets(),
    };
    let raw = unsafe {
        core::slice::from_raw_parts(
            (&info as *const UserNetInfo) as *const u8,
            core::mem::size_of::<UserNetInfo>(),
        )
    };
    match uaccess::copy_to_user(&proc.address_space, out_info_ptr, raw) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

/// M13b `SYS_GETRANDOM(buf_ptr, buf_len, flags) -> bytes_written | -errno`（允许在 `cap_mode` 下调用）。
///
/// 严格校验 `flags == 0`、`buf_len == 0 -> 0`、单次上限 `MAX_GETRANDOM_BYTES = 4096`、用户地址合法性，
/// 并通过 `uaccess::copy_to_user` 分块写回，退出前强制以 `write_volatile` 清零内核栈中转缓冲。
#[inline(never)]
pub(super) fn sys_getrandom(proc: &UserProcess, buf_ptr: u64, buf_len: u64, flags: u64) -> i64 {
    if flags != 0 {
        return EINVAL;
    }
    if buf_len == 0 {
        return 0;
    }
    let chunk = (buf_len.min(MAX_GETRANDOM_BYTES as u64)) as usize;
    if let Err(e) = uaccess::validate_user_range(buf_ptr, chunk) {
        return e;
    }

    let mut kbuf = [0u8; GETRANDOM_SCRATCH_SIZE];
    let mut written = 0usize;
    while written < chunk {
        let step = (chunk - written).min(GETRANDOM_SCRATCH_SIZE);
        let Some(dst_va) = buf_ptr.checked_add(written as u64) else {
            crate::arch::random::zeroize_bytes(&mut kbuf);
            return if written > 0 { written as i64 } else { EFAULT };
        };
        crate::arch::random::fill_bytes(&mut kbuf[..step]);
        if let Err(e) = uaccess::copy_to_user(&proc.address_space, dst_va, &kbuf[..step]) {
            crate::arch::random::zeroize_bytes(&mut kbuf);
            return if written > 0 { written as i64 } else { e };
        }
        written += step;
    }
    crate::arch::random::zeroize_bytes(&mut kbuf);
    written as i64
}
