//! L3 IPv4 (RFC 791) 报文解析/封装、RFC 1071 校验和与本地子网/默认网关下一跳路由。

use core::sync::atomic::{AtomicU16, Ordering};

use crate::net::{self, arp, eth, icmp, tcp, udp};

/// 最小 IPv4 头部长度（无选项，20 字节）。
pub const IPV4_HDR_LEN: usize = 20;
/// 默认 IPv4 TTL。
pub const DEFAULT_TTL: u8 = 64;

/// IPv4 协议号常量。
pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

static NEXT_IP_ID: AtomicU16 = AtomicU16::new(1);

/// 解析后的只读 IPv4 报文视图。
#[derive(Clone, Copy, Debug)]
pub struct Ipv4Packet<'a> {
    pub src_ip: u32,
    pub dst_ip: u32,
    pub proto: u8,
    #[allow(dead_code)]
    pub ttl: u8,
    pub payload: &'a [u8],
}

/// RFC 1071 标准 16-bit 反码校验和累加器（纯整数、零浮点/SIMD）。
#[inline]
pub fn checksum_add(mut sum: u32, data: &[u8]) -> u32 {
    let mut i = 0usize;
    while i + 1 < data.len() {
        let word = u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        sum = sum.wrapping_add(word);
        i += 2;
    }
    if i < data.len() {
        sum = sum.wrapping_add((data[i] as u32) << 8);
    }
    sum
}

/// 折叠 32-bit 累加和并取反，得到最终 RFC 1071 校验和。
#[inline]
pub fn checksum_finish(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// 计算单块字节切片的 RFC 1071 16-bit 校验和。
#[inline]
pub fn internet_checksum(data: &[u8]) -> u16 {
    checksum_finish(checksum_add(0, data))
}

/// 计算 UDP/TCP IPv4 伪首部校验和初始累加值。
#[inline]
pub fn pseudo_header_sum(src_ip: u32, dst_ip: u32, proto: u8, payload_len: u16) -> u32 {
    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&src_ip.to_be_bytes());
    pseudo[4..8].copy_from_slice(&dst_ip.to_be_bytes());
    pseudo[8] = 0;
    pseudo[9] = proto;
    pseudo[10..12].copy_from_slice(&payload_len.to_be_bytes());
    checksum_add(0, &pseudo)
}

/// 严格校验长度与头校验和，解析 IPv4 数据包。
pub fn parse(raw: &[u8]) -> Option<Ipv4Packet<'_>> {
    if raw.len() < IPV4_HDR_LEN {
        return None;
    }
    let ver = raw[0] >> 4;
    let ihl = ((raw[0] & 0x0F) as usize) * 4;
    if ver != 4 || ihl < IPV4_HDR_LEN || ihl > raw.len() {
        return None;
    }
    let total_len = u16::from_be_bytes([raw[2], raw[3]]) as usize;
    if total_len < ihl || total_len > raw.len() {
        return None;
    }
    // 校验 IPv4 头部校验和
    if internet_checksum(&raw[..ihl]) != 0 {
        return None;
    }
    // 丢弃分片报文（MF 或 fragment offset != 0）防止不完整解析
    let flags_frag = u16::from_be_bytes([raw[6], raw[7]]);
    if (flags_frag & 0x3FFF) != 0 {
        return None;
    }

    let ttl = raw[8];
    let proto = raw[9];
    let src_ip = u32::from_be_bytes([raw[12], raw[13], raw[14], raw[15]]);
    let dst_ip = u32::from_be_bytes([raw[16], raw[17], raw[18], raw[19]]);

    Some(Ipv4Packet {
        src_ip,
        dst_ip,
        proto,
        ttl,
        payload: &raw[ihl..total_len],
    })
}

/// 计算目标 IPv4 对应的本地链路下一跳地址（同子网直连，跨子网走默认网关）。
pub fn next_hop(dst_ip: u32) -> Option<u32> {
    if dst_ip == 0xFFFF_FFFF {
        return Some(0xFFFF_FFFF);
    }
    let cfg = net::config();
    if cfg.ipv4_be == 0 {
        return None;
    }
    if cfg.netmask_be != 0 && (dst_ip & cfg.netmask_be) == (cfg.ipv4_be & cfg.netmask_be) {
        Some(dst_ip)
    } else if cfg.gateway_be != 0 {
        Some(cfg.gateway_be)
    } else {
        Some(dst_ip)
    }
}

/// 指定源 IP 与目的 MAC 零栈拷贝封装并发送多段 IPv4 数据报（栈上仅占 20B IP 头）。
pub fn send_raw_parts(
    src_ip: u32,
    dst_ip: u32,
    dst_mac: [u8; 6],
    proto: u8,
    parts: &[&[u8]],
) -> Result<(), &'static str> {
    let mut payload_len = 0usize;
    for p in parts {
        payload_len = payload_len.saturating_add(p.len());
    }
    if payload_len + IPV4_HDR_LEN > 1500 {
        return Err("IPv4 payload exceeds Ethernet MTU");
    }
    let total_len = (IPV4_HDR_LEN + payload_len) as u16;
    let id = NEXT_IP_ID.fetch_add(1, Ordering::Relaxed);

    let mut hdr = [0u8; IPV4_HDR_LEN];
    hdr[0] = 0x45; // IPv4, IHL=5 (20 bytes)
    hdr[1] = 0; // DSCP/ECN
    hdr[2..4].copy_from_slice(&total_len.to_be_bytes());
    hdr[4..6].copy_from_slice(&id.to_be_bytes());
    hdr[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF=1
    hdr[8] = DEFAULT_TTL;
    hdr[9] = proto;
    hdr[10..12].copy_from_slice(&[0, 0]);
    hdr[12..16].copy_from_slice(&src_ip.to_be_bytes());
    hdr[16..20].copy_from_slice(&dst_ip.to_be_bytes());

    let csum = internet_checksum(&hdr);
    hdr[10..12].copy_from_slice(&csum.to_be_bytes());

    let mut slices: [&[u8]; 5] = [&[]; 5];
    if parts.len() + 1 > slices.len() {
        return Err("too many IPv4 scatter parts");
    }
    slices[0] = &hdr;
    for (i, p) in parts.iter().enumerate() {
        slices[i + 1] = p;
    }
    eth::send_parts(dst_mac, eth::ETHERTYPE_IPV4, &slices[..parts.len() + 1])
}

/// 非阻塞按路由表 + 仅查询 ARP 缓存零栈拷贝发送多段 IPv4 数据报（供 RX 回包、RTO 重传与 `close` 路径使用，绝不递归进入 `arp::resolve` 或 `net::poll`）。
pub fn try_send_parts(dst_ip: u32, proto: u8, parts: &[&[u8]]) -> Result<(), &'static str> {
    let cfg = net::config();
    let src_ip = cfg.ipv4_be;
    let hop = next_hop(dst_ip).ok_or("network unreachable")?;
    let dst_mac = if hop == 0xFFFF_FFFF {
        eth::BROADCAST_MAC
    } else if let Some(mac) = arp::lookup(hop) {
        mac
    } else {
        let _ = arp::send_request(hop);
        return Err("ARP pending");
    };
    send_raw_parts(src_ip, dst_ip, dst_mac, proto, parts)
}

/// 按路由表 + ARP 解析零栈拷贝发送多段 IPv4 数据报。
pub fn send_parts(dst_ip: u32, proto: u8, parts: &[&[u8]]) -> Result<(), &'static str> {
    let cfg = net::config();
    let src_ip = cfg.ipv4_be;
    let hop = next_hop(dst_ip).ok_or("network unreachable")?;
    let dst_mac = arp::resolve(hop, 1500).ok_or("ARP resolution timed out")?;
    send_raw_parts(src_ip, dst_ip, dst_mac, proto, parts)
}

/// 按路由表 + ARP 解析发送单段 IPv4 数据报。
#[allow(dead_code)]
pub fn send(dst_ip: u32, proto: u8, payload: &[u8]) -> Result<(), &'static str> {
    send_parts(dst_ip, proto, &[payload])
}

/// 分发收到的 IPv4 报文至 ICMP / UDP / TCP 层（严格先过滤目的地址再学习 ARP，TCP/ICMP 仅接受单播本机报文）。
pub fn handle_rx(eth_src_mac: [u8; 6], raw: &[u8]) {
    let Some(pkt) = parse(raw) else {
        return;
    };
    let cfg = net::config();

    let is_unicast_for_us = cfg.ipv4_be != 0 && pkt.dst_ip == cfg.ipv4_be;
    let is_broadcast = pkt.dst_ip == 0xFFFF_FFFF;
    let is_dhcp_rx = cfg.ipv4_be == 0 && pkt.proto == PROTO_UDP;
    if !(is_unicast_for_us || is_broadcast || is_dhcp_rx) {
        return;
    }

    // 仅在通过目的地址过滤后，学习来自同子网有效单播源主机的 ARP 映射
    if pkt.src_ip != 0
        && pkt.src_ip != 0xFFFF_FFFF
        && cfg.ipv4_be != 0
        && cfg.netmask_be != 0
        && (pkt.src_ip & cfg.netmask_be) == (cfg.ipv4_be & cfg.netmask_be)
        && eth_src_mac != [0; 6]
        && eth_src_mac != eth::BROADCAST_MAC
        && (eth_src_mac[0] & 1) == 0
    {
        arp::insert(pkt.src_ip, eth_src_mac);
    }

    match pkt.proto {
        PROTO_ICMP => {
            if is_unicast_for_us {
                icmp::handle_rx(pkt.src_ip, pkt.payload);
            }
        }
        PROTO_UDP => udp::handle_rx(pkt.src_ip, pkt.dst_ip, pkt.payload),
        PROTO_TCP => {
            if is_unicast_for_us {
                tcp::handle_rx(pkt.src_ip, pkt.dst_ip, pkt.payload);
            }
        }
        _ => {}
    }
}
