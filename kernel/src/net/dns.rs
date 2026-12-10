//! UDP DNS A-Record 解析器（RFC 1035，支持压缩指针安全跳数上限与 IPv4 字面量直通）。

use crate::arch::{cpu, pit};
use crate::drivers::e1000;
use crate::net::{self, NetDeadline, NetError, udp};

const DNS_PORT: u16 = 53;
const DNS_HDR_LEN: usize = 12;
const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_CNAME: u16 = 5;
const DNS_CLASS_IN: u16 = 1;
/// 压缩指针最大跳转次数上限，杜绝畸形自环报文导致死循环。
const MAX_NAME_JUMPS: usize = 16;
/// CNAME 链最大追踪跳数上限。
const MAX_CNAME_HOPS: usize = 8;

/// 将 DNS 报文中编码的域名解码为小写点分 ASCII 字符串写入 `out`，返回 `(next_offset, decoded_len)`。
/// 严格校验边界、`0xC0` 压缩指针跳转上限与自环防御。
fn decode_dns_name(pkt: &[u8], mut offset: usize, out: &mut [u8; 256]) -> Option<(usize, usize)> {
    let mut jumps = 0usize;
    let mut end_offset: Option<usize> = None;
    let mut out_len = 0usize;

    loop {
        if offset >= pkt.len() {
            return None;
        }
        let len = pkt[offset];
        if len == 0 {
            return Some((end_offset.unwrap_or(offset + 1), out_len));
        }
        if (len & 0xC0) == 0xC0 {
            if offset + 1 >= pkt.len() {
                return None;
            }
            if end_offset.is_none() {
                end_offset = Some(offset + 2);
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (pkt[offset + 1] as usize);
            if ptr >= pkt.len() || ptr == offset {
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
            let label_len = len as usize;
            let start = offset.checked_add(1)?;
            let next = start.checked_add(label_len)?;
            if next > pkt.len() {
                return None;
            }
            if out_len > 0 {
                if out_len >= 253 {
                    return None;
                }
                out[out_len] = b'.';
                out_len += 1;
            }
            if out_len + label_len > 253 {
                return None;
            }
            for &b in &pkt[start..next] {
                out[out_len] = b.to_ascii_lowercase();
                out_len += 1;
            }
            offset = next;
        }
    }
}

/// 跳过 DNS 报文中编码的域名（零额外栈缓冲，处理常规标签与 `0xC0` 压缩指针，严格边界与跳数检查）。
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
            if ptr >= pkt.len() || ptr == offset {
                return None;
            }
            jumps += 1;
            if jumps > MAX_NAME_JUMPS {
                return None;
            }
            offset = ptr;
        } else if (len & 0xC0) != 0 {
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

/// 将域名规范化为小写无尾点 ASCII 字节写入 `out`，返回长度。
fn normalize_host_lower(host: &str, out: &mut [u8; 256]) -> Option<usize> {
    let trimmed = host.trim().trim_end_matches('.');
    let bytes = trimmed.as_bytes();
    if bytes.is_empty() || bytes.len() > 253 {
        return None;
    }
    for (i, &b) in bytes.iter().enumerate() {
        out[i] = b.to_ascii_lowercase();
    }
    Some(bytes.len())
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

/// 解析 DNS 响应报文：严格校验 `ID`、`QR=1`、`TC=0`、`RCODE=0`、Question QNAME/QTYPE/QCLASS 匹配，
/// 并按 `expected_name`（含最多 8 跳 CNAME 链）匹配有效 `IN A` 记录。
#[inline(never)]
fn parse_dns_response(pkt: &[u8], expected_id: u16, expected_host: &str) -> Option<u32> {
    if pkt.len() < DNS_HDR_LEN {
        return None;
    }
    let id = u16::from_be_bytes([pkt[0], pkt[1]]);
    if id != expected_id {
        return None;
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    // QR 必须为 1 (response)，TC 必须为 0 (非截断)，RCODE 必须为 0 (NoError)
    if (flags & 0x8000) == 0 || (flags & 0x0200) != 0 || (flags & 0x000F) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    if qdcount < 1 || qdcount > 16 || ancount == 0 || ancount > 64 {
        return None;
    }

    let mut expected_name = [0u8; 256];
    let mut expected_len = normalize_host_lower(expected_host, &mut expected_name)?;

    let mut name_buf = [0u8; 256];
    let mut pos = DNS_HDR_LEN;
    for q_idx in 0..qdcount {
        if q_idx == 0 {
            let (next_pos, qlen) = decode_dns_name(pkt, pos, &mut name_buf)?;
            pos = next_pos;
            if pos + 4 > pkt.len() {
                return None;
            }
            let qtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
            let qclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
            pos += 4;
            if qtype != DNS_TYPE_A
                || qclass != DNS_CLASS_IN
                || qlen != expected_len
                || name_buf[..qlen] != expected_name[..expected_len]
            {
                return None;
            }
        } else {
            pos = skip_dns_name(pkt, pos)?;
            pos = pos.checked_add(4)?;
            if pos > pkt.len() {
                return None;
            }
        }
    }

    let mut cname_hops = 0usize;
    let mut cname_target = [0u8; 256];
    for _ in 0..ancount {
        let (next_pos, owner_len) = decode_dns_name(pkt, pos, &mut name_buf)?;
        pos = next_pos;
        if pos + 10 > pkt.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
        let rdlength = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        let rdata_end = pos.checked_add(rdlength)?;
        if rdata_end > pkt.len() {
            return None;
        }

        let owner_matches =
            owner_len == expected_len && name_buf[..owner_len] == expected_name[..expected_len];
        if rclass == DNS_CLASS_IN && owner_matches {
            if rtype == DNS_TYPE_A && rdlength == 4 {
                return Some(u32::from_be_bytes([
                    pkt[pos],
                    pkt[pos + 1],
                    pkt[pos + 2],
                    pkt[pos + 3],
                ]));
            }
            if rtype == DNS_TYPE_CNAME && cname_hops < MAX_CNAME_HOPS {
                let (cname_end, target_len) = decode_dns_name(pkt, pos, &mut cname_target)?;
                if cname_end <= rdata_end && target_len > 0 {
                    expected_name[..target_len].copy_from_slice(&cname_target[..target_len]);
                    expected_len = target_len;
                    cname_hops += 1;
                }
            }
        }
        pos = rdata_end;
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
    let mut deadline = NetDeadline::new(total_timeout);
    let mut rx_buf = [0u8; udp::UDP_MAX_PAYLOAD];

    for _attempt in 0..2 {
        if deadline.expired() {
            break;
        }
        udp::send(cfg.dns_be, local_port, DNS_PORT, &query[..total_len])
            .map_err(|_| NetError::NetUnreach)?;

        let mut step_deadline = NetDeadline::new((total_timeout / 2).max(200));
        while !step_deadline.expired() && !deadline.expired() {
            let wait_ms = step_deadline
                .remaining_ms()
                .min(deadline.remaining_ms())
                .clamp(10, 200);
            if let Some((src_ip, src_port, n)) =
                udp::recv_for_port(local_port, &mut rx_buf, wait_ms)
            {
                // 严格校验响应来自配置的 DNS 服务器 53 端口
                if src_ip != cfg.dns_be || src_port != DNS_PORT {
                    continue;
                }
                if let Some(ip) = parse_dns_response(&rx_buf[..n], qid, trimmed) {
                    udp::clear_port(local_port);
                    return Ok(ip);
                }
            }
        }
    }

    udp::clear_port(local_port);
    Err(NetError::TimedOut)
}
