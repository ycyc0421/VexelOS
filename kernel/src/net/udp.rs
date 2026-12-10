//! L4 UDP (RFC 768) 精简收发与固定容量静态收件箱（零堆分配，服务 DHCPv4 与 DNS A 解析）。

use core::sync::atomic::{AtomicU16, Ordering};

use crate::arch::pit;
use crate::net::{self, eth, ipv4};
use crate::sync::IrqSpinLock;

pub const UDP_HDR_LEN: usize = 8;
/// 单个 UDP 队列报文最大载荷（覆盖标准 512B DNS 与 548B DHCPv4 报文）。
pub const UDP_MAX_PAYLOAD: usize = 600;
const UDP_INBOX_CAP: usize = 8;

static NEXT_EPHEMERAL_PORT: AtomicU16 = AtomicU16::new(49152);

/// 分配一个临时 UDP 源端口（`49152..=65534`）。
pub fn alloc_ephemeral_port() -> u16 {
    let p = NEXT_EPHEMERAL_PORT.fetch_add(1, Ordering::Relaxed);
    if p < 49152 || p == 65535 {
        NEXT_EPHEMERAL_PORT.store(49153, Ordering::Relaxed);
        49152
    } else {
        p
    }
}

#[derive(Clone, Copy)]
struct UdpSlot {
    used: bool,
    src_ip: u32,
    src_port: u16,
    dst_port: u16,
    len: usize,
    data: [u8; UDP_MAX_PAYLOAD],
}

impl UdpSlot {
    const fn empty() -> Self {
        Self {
            used: false,
            src_ip: 0,
            src_port: 0,
            dst_port: 0,
            len: 0,
            data: [0; UDP_MAX_PAYLOAD],
        }
    }
}

struct UdpInbox {
    slots: [UdpSlot; UDP_INBOX_CAP],
    next_overwrite: usize,
}

impl UdpInbox {
    const fn new() -> Self {
        Self {
            slots: [UdpSlot::empty(); UDP_INBOX_CAP],
            next_overwrite: 0,
        }
    }

    fn push(&mut self, src_ip: u32, src_port: u16, dst_port: u16, payload: &[u8]) {
        if payload.len() > UDP_MAX_PAYLOAD {
            return;
        }
        let target_idx = self
            .slots
            .iter()
            .position(|s| !s.used)
            .unwrap_or_else(|| {
                let idx = self.next_overwrite % UDP_INBOX_CAP;
                self.next_overwrite = (self.next_overwrite + 1) % UDP_INBOX_CAP;
                idx
            });
        let slot = &mut self.slots[target_idx];
        slot.used = true;
        slot.src_ip = src_ip;
        slot.src_port = src_port;
        slot.dst_port = dst_port;
        slot.len = payload.len();
        slot.data[..payload.len()].copy_from_slice(payload);
    }

    fn pop_for_port(&mut self, dst_port: u16, out: &mut [u8]) -> Option<(u32, u16, usize)> {
        for slot in &mut self.slots {
            if slot.used && slot.dst_port == dst_port {
                let n = slot.len.min(out.len());
                out[..n].copy_from_slice(&slot.data[..n]);
                let res = (slot.src_ip, slot.src_port, n);
                slot.used = false;
                return Some(res);
            }
        }
        None
    }

    fn clear_port(&mut self, dst_port: u16) {
        for slot in &mut self.slots {
            if slot.used && slot.dst_port == dst_port {
                slot.used = false;
            }
        }
    }
}

static UDP_INBOX: IrqSpinLock<UdpInbox> = IrqSpinLock::new(UdpInbox::new());

/// 清空指定本地目的端口的滞留 UDP 报文。
pub fn clear_port(dst_port: u16) {
    UDP_INBOX.lock().clear_port(dst_port);
}

/// 构造 8 字节 UDP 头部（含 IPv4 伪首部校验和，零栈中转大缓冲）。
fn build_udp_header(
    src_ip: u32,
    dst_ip: u32,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<[u8; UDP_HDR_LEN]> {
    let total = UDP_HDR_LEN + payload.len();
    if total > 1480 || total > u16::MAX as usize {
        return None;
    }
    let mut hdr = [0u8; UDP_HDR_LEN];
    hdr[0..2].copy_from_slice(&src_port.to_be_bytes());
    hdr[2..4].copy_from_slice(&dst_port.to_be_bytes());
    hdr[4..6].copy_from_slice(&(total as u16).to_be_bytes());
    hdr[6..8].copy_from_slice(&[0, 0]);

    let sum = ipv4::pseudo_header_sum(src_ip, dst_ip, ipv4::PROTO_UDP, total as u16);
    let sum = ipv4::checksum_add(sum, &hdr);
    let sum = ipv4::checksum_add(sum, payload);
    let mut csum = ipv4::checksum_finish(sum);
    if csum == 0 {
        csum = 0xFFFF;
    }
    hdr[6..8].copy_from_slice(&csum.to_be_bytes());
    Some(hdr)
}

/// 发送标准路由 UDP 数据报。
pub fn send(dst_ip: u32, src_port: u16, dst_port: u16, payload: &[u8]) -> Result<(), &'static str> {
    let src_ip = net::config().ipv4_be;
    let hdr = build_udp_header(src_ip, dst_ip, src_port, dst_port, payload)
        .ok_or("UDP payload too large")?;
    ipv4::send_parts(dst_ip, ipv4::PROTO_UDP, &[&hdr, payload])
}

/// 发送 L2 广播 UDP 数据报（源 IP 为 `0.0.0.0`、目的 IP 为 `255.255.255.255`，供 DHCPv4 使用）。
pub fn send_broadcast_unconfigured(
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Result<(), &'static str> {
    let hdr = build_udp_header(0, 0xFFFF_FFFF, src_port, dst_port, payload)
        .ok_or("UDP broadcast payload too large")?;
    ipv4::send_raw_parts(
        0,
        0xFFFF_FFFF,
        eth::BROADCAST_MAC,
        ipv4::PROTO_UDP,
        &[&hdr, payload],
    )
}

/// 处理收到的 UDP 数据报（校验长度与可选伪首部校验和后入队）。
pub fn handle_rx(src_ip: u32, dst_ip: u32, raw: &[u8]) {
    if raw.len() < UDP_HDR_LEN {
        return;
    }
    let src_port = u16::from_be_bytes([raw[0], raw[1]]);
    let dst_port = u16::from_be_bytes([raw[2], raw[3]]);
    let udp_len = u16::from_be_bytes([raw[4], raw[5]]) as usize;
    if udp_len < UDP_HDR_LEN || udp_len > raw.len() {
        return;
    }
    let csum_field = u16::from_be_bytes([raw[6], raw[7]]);
    if csum_field != 0 {
        let sum = ipv4::pseudo_header_sum(src_ip, dst_ip, ipv4::PROTO_UDP, udp_len as u16);
        let sum = ipv4::checksum_add(sum, &raw[..udp_len]);
        if ipv4::checksum_finish(sum) != 0 {
            return;
        }
    }

    // 仅保留本协议栈关心的 UDP 端口（DHCP 68 与临时端口 49152..=65535）
    if dst_port == 68 || dst_port >= 49152 {
        UDP_INBOX
            .lock()
            .push(src_ip, src_port, dst_port, &raw[UDP_HDR_LEN..udp_len]);
    }
}

/// 阻塞等待指定目的端口的下一条 UDP 数据报（带超时上限）。
pub fn recv_for_port(dst_port: u16, out: &mut [u8], timeout_ms: u64) -> Option<(u32, u16, usize)> {
    let start = pit::ticks();
    let max_ticks = (timeout_ms.max(50) + 9) / 10;
    loop {
        net::poll();
        if let Some(pkt) = UDP_INBOX.lock().pop_for_port(dst_port, out) {
            return Some(pkt);
        }
        if pit::ticks().saturating_sub(start) >= max_ticks {
            return None;
        }
        net::wait_brief();
    }
}
