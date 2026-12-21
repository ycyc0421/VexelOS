//! L2.5 ARP (RFC 826) 协议与固定 16 槽位 ARP 缓存表。

use crate::arch::{self, pit};
use crate::drivers::e1000;
use crate::net::{self, NetDeadline, eth};
use crate::sync::{IrqSpinLock, spinlock};

const ARP_PKT_LEN: usize = 28;
const ARP_HTYPE_ETH: u16 = 1;
const ARP_PTYPE_IPV4: u16 = 0x0800;
const ARP_OP_REQUEST: u16 = 1;
const ARP_OP_REPLY: u16 = 2;

const ARP_TABLE_CAP: usize = 16;
/// ARP 缓存条目有效时间（60 秒 = 6000 ticks @ 100 Hz）。
const ARP_TTL_TICKS: u64 = 6000;

#[derive(Clone, Copy)]
struct ArpEntry {
    valid: bool,
    ip_be: u32,
    mac: [u8; 6],
    updated_tick: u64,
}

impl ArpEntry {
    const fn empty() -> Self {
        Self {
            valid: false,
            ip_be: 0,
            mac: [0; 6],
            updated_tick: 0,
        }
    }
}

struct ArpCache {
    entries: [ArpEntry; ARP_TABLE_CAP],
    next_evict: usize,
}

impl ArpCache {
    const fn new() -> Self {
        Self {
            entries: [ArpEntry::empty(); ARP_TABLE_CAP],
            next_evict: 0,
        }
    }

    fn lookup(&self, ip_be: u32, now_tick: u64) -> Option<[u8; 6]> {
        for e in &self.entries {
            if e.valid && e.ip_be == ip_be && now_tick.saturating_sub(e.updated_tick) < ARP_TTL_TICKS {
                return Some(e.mac);
            }
        }
        None
    }

    fn insert(&mut self, ip_be: u32, mac: [u8; 6], now_tick: u64) {
        if ip_be == 0 || mac == [0; 6] {
            return;
        }
        for e in &mut self.entries {
            if e.valid && e.ip_be == ip_be {
                e.mac = mac;
                e.updated_tick = now_tick;
                return;
            }
        }
        for e in &mut self.entries {
            if !e.valid {
                *e = ArpEntry {
                    valid: true,
                    ip_be,
                    mac,
                    updated_tick: now_tick,
                };
                return;
            }
        }
        let idx = self.next_evict % ARP_TABLE_CAP;
        self.next_evict = (self.next_evict + 1) % ARP_TABLE_CAP;
        self.entries[idx] = ArpEntry {
            valid: true,
            ip_be,
            mac,
            updated_tick: now_tick,
        };
    }
}

static ARP_CACHE: IrqSpinLock<ArpCache> = IrqSpinLock::new(ArpCache::new());

/// 查询 ARP 缓存。
pub fn lookup(ip_be: u32) -> Option<[u8; 6]> {
    ARP_CACHE.lock().lookup(ip_be, pit::ticks())
}

/// 写入或刷新 ARP 缓存条目。
pub fn insert(ip_be: u32, mac: [u8; 6]) {
    ARP_CACHE.lock().insert(ip_be, mac, pit::ticks());
}

/// 仅限 `qemu-test`：移除测试用合成 ARP 条目以恢复基线缓存状态。
#[cfg(feature = "qemu-test")]
pub fn debug_remove(ip_be: u32) {
    let mut g = ARP_CACHE.lock();
    for e in &mut g.entries {
        if e.valid && e.ip_be == ip_be {
            *e = ArpEntry::empty();
        }
    }
}

fn build_arp_packet(
    op: u16,
    sha: [u8; 6],
    spa: u32,
    tha: [u8; 6],
    tpa: u32,
) -> [u8; ARP_PKT_LEN] {
    let mut pkt = [0u8; ARP_PKT_LEN];
    pkt[0..2].copy_from_slice(&ARP_HTYPE_ETH.to_be_bytes());
    pkt[2..4].copy_from_slice(&ARP_PTYPE_IPV4.to_be_bytes());
    pkt[4] = 6;
    pkt[5] = 4;
    pkt[6..8].copy_from_slice(&op.to_be_bytes());
    pkt[8..14].copy_from_slice(&sha);
    pkt[14..18].copy_from_slice(&spa.to_be_bytes());
    pkt[18..24].copy_from_slice(&tha);
    pkt[24..28].copy_from_slice(&tpa.to_be_bytes());
    pkt
}

/// 发送 ARP Request 查询目标 IPv4 的 MAC 地址。
pub fn send_request(target_ip_be: u32) -> Result<(), &'static str> {
    let my_mac = e1000::mac_addr();
    let my_ip = net::config().ipv4_be;
    let pkt = build_arp_packet(ARP_OP_REQUEST, my_mac, my_ip, [0; 6], target_ip_be);
    eth::send(eth::BROADCAST_MAC, eth::ETHERTYPE_ARP, &pkt)
}

/// 处理收到的 ARP 报文（先校验操作码与硬件/协议字段再更新缓存，并对查询本机 IP 的 Request 发送 Reply）。
pub fn handle_rx(payload: &[u8]) {
    if payload.len() < ARP_PKT_LEN {
        return;
    }
    let htype = u16::from_be_bytes([payload[0], payload[1]]);
    let ptype = u16::from_be_bytes([payload[2], payload[3]]);
    let hlen = payload[4];
    let plen = payload[5];
    if htype != ARP_HTYPE_ETH || ptype != ARP_PTYPE_IPV4 || hlen != 6 || plen != 4 {
        return;
    }

    let op = u16::from_be_bytes([payload[6], payload[7]]);
    if op != ARP_OP_REQUEST && op != ARP_OP_REPLY {
        return;
    }

    let mut sha = [0u8; 6];
    sha.copy_from_slice(&payload[8..14]);
    let spa = u32::from_be_bytes([payload[14], payload[15], payload[16], payload[17]]);
    let tpa = u32::from_be_bytes([payload[24], payload[25], payload[26], payload[27]]);

    // 仅在校验操作码、单播 MAC 与有效源 IPv4 后学习对端 (SPA -> SHA)
    if spa != 0
        && spa != 0xFFFF_FFFF
        && sha != [0; 6]
        && sha != eth::BROADCAST_MAC
        && (sha[0] & 1) == 0
    {
        insert(spa, sha);
    }

    if op == ARP_OP_REQUEST {
        let my_ip = net::config().ipv4_be;
        if my_ip != 0 && tpa == my_ip && sha != [0; 6] && (sha[0] & 1) == 0 {
            let my_mac = e1000::mac_addr();
            let reply = build_arp_packet(ARP_OP_REPLY, my_mac, my_ip, sha, spa);
            let _ = eth::send(sha, eth::ETHERTYPE_ARP, &reply);
        }
    }
}

/// 阻塞解析下一跳 IPv4 对应的 MAC 地址（带重试、PIT 停滞保护与防重入/防关中断死锁守卫）。
pub fn resolve(target_ip_be: u32, timeout_ms: u64) -> Option<[u8; 6]> {
    if target_ip_be == 0xFFFF_FFFF {
        return Some(eth::BROADCAST_MAC);
    }
    if let Some(mac) = lookup(target_ip_be) {
        return Some(mac);
    }

    // 处于关中断、持自旋锁或 `net::poll()` 重入上下文时绝不阻塞轮询，仅发单次 ARP Request 并返回 None
    if !arch::are_interrupts_enabled()
        || spinlock::irq_disable_depth() > 0
        || net::is_in_net_poll()
    {
        let _ = send_request(target_ip_be);
        return None;
    }

    let mut deadline = NetDeadline::new(timeout_ms.max(100));
    let mut last_send = 0u64;
    let mut sent = false;

    loop {
        let now = pit::ticks();
        if !sent || now.saturating_sub(last_send) >= 25 {
            let _ = send_request(target_ip_be);
            last_send = now;
            sent = true;
        }

        net::poll();
        if let Some(mac) = lookup(target_ip_be) {
            return Some(mac);
        }

        if deadline.expired() {
            return None;
        }
        net::wait_brief();
    }
}
