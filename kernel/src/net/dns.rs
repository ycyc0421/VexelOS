//! UDP DNS A-Record 解析器（RFC 1035，支持压缩指针安全跳数上限与 IPv4 字面量直通）。

use crate::arch::{cpu, pit};
use crate::drivers::e1000;
use crate::net::{self, NetError, udp};

const DNS_PORT: u16 = 53;
const DNS_HDR_LEN: usize = 12;
const DNS_TYPE_A: u16 = 1;
const DNS_CLASS_IN: u16 = 1;
/// 压缩指针最大跳转次数上限，杜绝畸形自环报文导致死循环。
const MAX_NAME_JUMPS: usize = 16;

/// 跳过 DNS 报文中编码的域名（处理常规标签与 `0xC0` 压缩指针，严格边界与跳数检查）。
fn skip_dns_name(pkt: &[u8], mut offset: usize) -> Option<usize> {
    let mut jumps = 0usize;
    let mut end_offset: Option<usize> = None;

    loop {
        if offset >= pkt.len() {
            return None;
        }
        let len = pkt[offset];
        if len == 0 {
            return Some(end_offset.unwrap_or(offset + 1));
        }
        if (len & 0xC0) == 0xC0 {
            if offset + 1 >= pkt.len() {
                return None;
            }
            if end_offset.is_none() {
                end_offset = Some(offset + 2);
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (pkt[offset + 1] as usize);
            if ptr >= pkt.len() {
                return None;
            }
            jumps += 1;
            if jumps > MAX_NAME_JUMPS {
                return None;
            }
            offset = ptr;
        } else if (len & 0xC0) != 0 {
            // 保留的非法标签类型
            return None;
        } else {
            let next = offset.checked_add(1)?.checked_add(len as usize)?;
            if next > pkt.len() {
                return None;
            }
            offset = next;
        }
    }
}

/// 将域名编码为 DNS QNAME 格式写入 `out`，返回写入字节数。
fn encode_qname(host: &str, out: &mut [u8]) -> Option<usize> {
    let trimmed = host.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    let mut pos = 0usize;
    for label in trimmed.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return None;
        }
        for &b in bytes {
            if !(b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
                return None;
            }
        }
        if pos + 1 + bytes.len() + 1 > out.len() {
            return None;
        }
        out[pos] = bytes.len() as u8;
        pos += 1;
        out[pos..pos + bytes.len()].copy_from_slice(bytes);
        pos += bytes.len();
    }
    out[pos] = 0;
    pos += 1;
    Some(pos)
}

/// 解析 DNS 响应报文，返回首条有效的 `IN A` 记录大端 IPv4。
fn parse_dns_response(pkt: &[u8], expected_id: u16) -> Option<u32> {
    if pkt.len() < DNS_HDR_LEN {
        return None;
    }
    let id = u16::from_be_bytes([pkt[0], pkt[1]]);
    if id != expected_id {
        return None;
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    // QR 必须为 1 (response)，RCODE 必须为 0 (NoError)
    if (flags & 0x8000) == 0 || (flags & 0x000F) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    if ancount == 0 || qdcount > 16 || ancount > 64 {
        return None;
    }

    let mut pos = DNS_HDR_LEN;
    for _ in 0..qdcount {
        pos = skip_dns_name(pkt, pos)?;
        pos = pos.checked_add(4)?; // QTYPE + QCLASS
        if pos > pkt.len() {
            return None;
        }
    }

    for _ in 0..ancount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 10 > pkt.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
        let rdlength = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlength > pkt.len() {
            return None;
        }
        if rtype == DNS_TYPE_A && rclass == DNS_CLASS_IN && rdlength == 4 {
            return Some(u32::from_be_bytes([
                pkt[pos],
                pkt[pos + 1],
                pkt[pos + 2],
                pkt[pos + 3],
            ]));
        }
        pos += rdlength;
    }
    None
}

/// 解析主机名（支持直接解析 IPv4 点分十进制字面量，或向 DHCP DNS 发起真实 UDP A 记录查询）。
pub fn resolve(hostname: &str, timeout_ms: u64) -> Result<u32, NetError> {
    let trimmed = hostname.trim();
    if trimmed.is_empty() {
        return Err(NetError::InvalidArg);
    }
    if let Some(ip) = net::parse_ipv4(trimmed) {
        return Ok(ip);
    }
    if !e1000::is_present() {
        return Err(NetError::NetUnreach);
    }
    let cfg = net::config();
    if cfg.ipv4_be == 0 || cfg.dns_be == 0 {
        return Err(NetError::NetUnreach);
    }

    let mut query = [0u8; 320];
    let qname_len = encode_qname(trimmed, &mut query[DNS_HDR_LEN..]).ok_or(NetError::InvalidArg)?;
    let total_len = DNS_HDR_LEN + qname_len + 4;
    if total_len > query.len() {
        return Err(NetError::InvalidArg);
    }

    let qid = ((cpu::rdtsc() as u16) ^ (pit::ticks() as u16) ^ 0x5658) | 1;
    query[0..2].copy_from_slice(&qid.to_be_bytes());
    query[2..4].copy_from_slice(&0x0100u16.to_be_bytes()); // Standard query, RD=1
    query[4..6].copy_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    let qtail = DNS_HDR_LEN + qname_len;
    query[qtail..qtail + 2].copy_from_slice(&DNS_TYPE_A.to_be_bytes());
    query[qtail + 2..qtail + 4].copy_from_slice(&DNS_CLASS_IN.to_be_bytes());

    let local_port = udp::alloc_ephemeral_port();
    udp::clear_port(local_port);

    let total_timeout = timeout_ms.clamp(200, 15_000);
    let deadline = pit::ticks().saturating_add((total_timeout + 9) / 10);
    let mut rx_buf = [0u8; udp::UDP_MAX_PAYLOAD];

    for _attempt in 0..2 {
        let now = pit::ticks();
        if now >= deadline {
            break;
        }
        udp::send(cfg.dns_be, local_port, DNS_PORT, &query[..total_len])
            .map_err(|_| NetError::NetUnreach)?;

        let half_ticks = ((total_timeout / 2).max(200) + 9) / 10;
        let step_deadline = deadline.min(pit::ticks().saturating_add(half_ticks));
        while pit::ticks() < step_deadline {
            let wait_ms = step_deadline.saturating_sub(pit::ticks()).max(1) * 10;
            if let Some((_, _, n)) = udp::recv_for_port(local_port, &mut rx_buf, wait_ms.min(200)) {
                if let Some(ip) = parse_dns_response(&rx_buf[..n], qid) {
                    udp::clear_port(local_port);
                    return Ok(ip);
                }
            }
        }
    }

    udp::clear_port(local_port);
    Err(NetError::TimedOut)
}
