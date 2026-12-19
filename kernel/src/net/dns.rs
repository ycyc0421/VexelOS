//! UDP DNS A-Record 解析器（RFC 1035，支持压缩指针安全跳数上限、逐 Wire Label 比较与 IPv4 字面量直通）。

use alloc::vec::Vec;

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
/// RFC 1035 域名最大线格式字节长度（含标签长度字节与结尾 0 根标签）。
const MAX_WIRE_NAME_LEN: usize = 255;
/// RFC 1035 单个域名最多包含 127 个非空标签。
const MAX_DNS_LABELS: usize = 127;

/// 将 DNS 报文中编码的域名按原始 Wire Label 序列解码为 `Vec<Vec<u8>>`（绝不拼接 `.` 破坏标签边界）。
/// 严格校验边界、`0xC0` 压缩指针跳转上限、总长度与标签数上限并使用 `try_reserve`。
fn decode_dns_name_labels(pkt: &[u8], mut offset: usize) -> Option<(usize, Vec<Vec<u8>>)> {
    let mut jumps = 0usize;
    let mut end_offset: Option<usize> = None;
    let mut total_wire_bytes = 0usize;
    let mut labels: Vec<Vec<u8>> = Vec::new();

    loop {
        if offset >= pkt.len() {
            return None;
        }
        let len = pkt[offset];
        if len == 0 {
            if total_wire_bytes + 1 > MAX_WIRE_NAME_LEN {
                return None;
            }
            return Some((end_offset.unwrap_or(offset + 1), labels));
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
            // 为结尾根标签预留 1 字节，且限制标签总数
            if total_wire_bytes + 1 + label_len >= MAX_WIRE_NAME_LEN
                || labels.len() >= MAX_DNS_LABELS
            {
                return None;
            }
            let mut label = Vec::new();
            label.try_reserve(label_len).ok()?;
            label.extend_from_slice(&pkt[start..next]);
            labels.try_reserve(1).ok()?;
            labels.push(label);
            total_wire_bytes += 1 + label_len;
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

/// 将查询主机名按 `.` 拆分为原始 Wire Label 列表（严格拒绝空标签、超长标签及非法字符）。
fn parse_host_labels(host: &str) -> Option<Vec<Vec<u8>>> {
    let trimmed = host.trim();
    let trimmed = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    let mut labels: Vec<Vec<u8>> = Vec::new();
    for raw_label in trimmed.split('.') {
        let bytes = raw_label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 || labels.len() >= MAX_DNS_LABELS {
            return None;
        }
        for &b in bytes {
            if !(b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
                return None;
            }
        }
        let mut label = Vec::new();
        label.try_reserve(bytes.len()).ok()?;
        label.extend_from_slice(bytes);
        labels.try_reserve(1).ok()?;
        labels.push(label);
    }
    if labels.is_empty() {
        return None;
    }
    Some(labels)
}

/// 逐标签比较两个 DNS Wire 名称（标签数相等且对应标签按 ASCII 忽略大小写相等；含字面 `.` 的单标签永不匹配拆分标签）。
#[inline]
fn dns_labels_eq(a: &[Vec<u8>], b: &[Vec<u8>]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b.iter())
            .all(|(la, lb)| la.eq_ignore_ascii_case(lb))
}

/// 将域名编码为 DNS QNAME 格式写入 `out`，返回写入字节数。
fn encode_qname(host: &str, out: &mut [u8]) -> Option<usize> {
    let labels = parse_host_labels(host)?;
    let mut pos = 0usize;
    for label in &labels {
        if pos + 1 + label.len() + 1 > out.len() {
            return None;
        }
        out[pos] = label.len() as u8;
        pos += 1;
        out[pos..pos + label.len()].copy_from_slice(label);
        pos += label.len();
    }
    out[pos] = 0;
    pos += 1;
    Some(pos)
}

/// 解析 DNS 响应报文：严格校验 `ID`、`QR=1`、`TC=0`、`RCODE=0`、Question QNAME/QTYPE/QCLASS 逐标签匹配，
/// 并按 `expected_labels`（含最多 8 跳 CNAME 链逐标签追踪）匹配有效 `IN A` 记录。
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

    let mut expected_labels = parse_host_labels(expected_host)?;

    let mut pos = DNS_HDR_LEN;
    for q_idx in 0..qdcount {
        if q_idx == 0 {
            let (next_pos, q_labels) = decode_dns_name_labels(pkt, pos)?;
            pos = next_pos;
            if pos + 4 > pkt.len() {
                return None;
            }
            let qtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
            let qclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
            pos += 4;
            if qtype != DNS_TYPE_A
                || qclass != DNS_CLASS_IN
                || !dns_labels_eq(&q_labels, &expected_labels)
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
    for _ in 0..ancount {
        let (next_pos, owner_labels) = decode_dns_name_labels(pkt, pos)?;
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

        let owner_matches = dns_labels_eq(&owner_labels, &expected_labels);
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
                let (cname_end, target_labels) = decode_dns_name_labels(pkt, pos)?;
                if cname_end == rdata_end && !target_labels.is_empty() {
                    expected_labels = target_labels;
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
            if crate::sched::current_user_proc().is_some_and(|p| p.is_killed()) {
                udp::clear_port(local_port);
                return Err(NetError::TimedOut);
            }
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

/// 仅限 `qemu-test`：校验 DNS 逐 Wire Label 比较防字面 `.` 注入伪造与正常大小写不敏感匹配。
#[cfg(feature = "qemu-test")]
pub fn test_wire_label_matching() {
    // 1. 合法响应：Question = "EXAMPLE.com" (2 labels)，Answer = "example.com" -> 10.0.2.99
    let mut valid = Vec::new();
    valid.extend_from_slice(&[0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0]);
    valid.extend_from_slice(&[7, b'E', b'X', b'A', b'M', b'P', b'L', b'E', 3, b'c', b'o', b'm', 0]);
    valid.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    valid.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 10, 0, 2, 99]);
    assert_eq!(parse_dns_response(&valid, 0x1234, "example.com"), Some(0x0A00_0263));

    // 2. 伪造单标签含字面 '.'："example.com" 作为单个长度 11 的 Wire Label 绝不能匹配两段标签 ["example", "com"]
    let mut spoof_dot = Vec::new();
    spoof_dot.extend_from_slice(&[0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0]);
    spoof_dot.extend_from_slice(&[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0]);
    spoof_dot.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    // Answer owner 使用单标签 [11, "example.com", 0]
    spoof_dot.push(11);
    spoof_dot.extend_from_slice(b"example.com");
    spoof_dot.push(0);
    spoof_dot.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
    assert_eq!(parse_dns_response(&spoof_dot, 0x1234, "example.com"), None);
}
