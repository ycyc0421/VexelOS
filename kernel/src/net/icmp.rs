//! L3.5 ICMP (RFC 792) Echo Request / Reply：支持被动回复 ping 与主动 [`ping`] 测往返 RTT。

use core::sync::atomic::{AtomicU16, Ordering};

use crate::arch::pit;
use crate::net::{self, NetDeadline, ipv4};
use crate::sync::IrqSpinLock;

const ICMP_HDR_LEN: usize = 8;
const ICMP_TYPE_ECHO_REPLY: u8 = 0;
const ICMP_TYPE_ECHO_REQUEST: u8 = 8;

#[cfg_attr(not(feature = "qemu-test"), allow(dead_code))]
static NEXT_PING_SEQ: AtomicU16 = AtomicU16::new(1);

#[derive(Clone, Copy)]
struct PendingPing {
    active: bool,
    target_ip: u32,
    ident: u16,
    seq: u16,
    received: bool,
    reply_tick: u64,
}

impl PendingPing {
    const fn empty() -> Self {
        Self {
            active: false,
            target_ip: 0,
            ident: 0,
            seq: 0,
            received: false,
            reply_tick: 0,
        }
    }
}

static PENDING_PING: IrqSpinLock<PendingPing> = IrqSpinLock::new(PendingPing::empty());

/// 处理收到的 ICMP 报文：自动回复发给本机的 Echo Request，并唤醒等待中的主动 `ping`。
pub fn handle_rx(src_ip: u32, payload: &[u8]) {
    if payload.len() < ICMP_HDR_LEN {
        return;
    }
    if ipv4::internet_checksum(payload) != 0 {
        return;
    }
    let icmp_type = payload[0];
    let icmp_code = payload[1];
    let ident = u16::from_be_bytes([payload[4], payload[5]]);
    let seq = u16::from_be_bytes([payload[6], payload[7]]);

    if icmp_type == ICMP_TYPE_ECHO_REQUEST && icmp_code == 0 {
        // 零大栈数组构造 Echo Reply 回包（栈上仅占 8B 头，载荷直引收包切片）
        let body = &payload[ICMP_HDR_LEN..payload.len().min(1480)];
        let mut hdr = [0u8; ICMP_HDR_LEN];
        hdr[0] = ICMP_TYPE_ECHO_REPLY;
        hdr[1] = 0;
        hdr[4..6].copy_from_slice(&ident.to_be_bytes());
        hdr[6..8].copy_from_slice(&seq.to_be_bytes());
        let sum = ipv4::checksum_add(ipv4::checksum_add(0, &hdr), body);
        let csum = ipv4::checksum_finish(sum);
        hdr[2..4].copy_from_slice(&csum.to_be_bytes());
        // RX 回调路径严禁阻塞 ARP，统一走非阻塞 try_send_parts
        let _ = ipv4::try_send_parts(src_ip, ipv4::PROTO_ICMP, &[&hdr, body]);
    } else if icmp_type == ICMP_TYPE_ECHO_REPLY && icmp_code == 0 {
        let mut st = PENDING_PING.lock();
        if st.active && st.target_ip == src_ip && st.ident == ident && st.seq == seq {
            st.received = true;
            st.reply_tick = pit::ticks();
        }
    }
}

/// 向目标 IPv4 发起单次 ICMP Echo Request，成功返回近似往返 RTT（毫秒，10 ms tick 精度）。
#[cfg_attr(not(feature = "qemu-test"), allow(dead_code))]
pub fn ping(target_ip_be: u32, timeout_ms: u64) -> Result<u64, &'static str> {
    if !crate::drivers::e1000::is_present() {
        return Err("no e1000 NIC");
    }
    if net::config().ipv4_be == 0 {
        return Err("network not configured (run 'net dhcp')");
    }

    let ident: u16 = 0x5658; // "VX"
    let seq = NEXT_PING_SEQ.fetch_add(1, Ordering::Relaxed);
    let data = b"VexelOS-M8a-ICMP-Echo-Payload!!";
    let total_len = ICMP_HDR_LEN + data.len();

    let mut pkt = [0u8; 64];
    pkt[0] = ICMP_TYPE_ECHO_REQUEST;
    pkt[1] = 0;
    pkt[2] = 0;
    pkt[3] = 0;
    pkt[4..6].copy_from_slice(&ident.to_be_bytes());
    pkt[6..8].copy_from_slice(&seq.to_be_bytes());
    pkt[ICMP_HDR_LEN..total_len].copy_from_slice(data);
    let csum = ipv4::internet_checksum(&pkt[..total_len]);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());

    let start_tick = pit::ticks();
    {
        let mut st = PENDING_PING.lock();
        *st = PendingPing {
            active: true,
            target_ip: target_ip_be,
            ident,
            seq,
            received: false,
            reply_tick: 0,
        };
    }

    if let Err(e) = ipv4::send(target_ip_be, ipv4::PROTO_ICMP, &pkt[..total_len]) {
        PENDING_PING.lock().active = false;
        return Err(e);
    }

    let mut deadline = NetDeadline::new(timeout_ms.max(100));
    loop {
        net::poll();
        {
            let mut st = PENDING_PING.lock();
            if st.received {
                let rtt_ticks = st.reply_tick.saturating_sub(start_tick);
                st.active = false;
                return Ok(rtt_ticks * 10);
            }
        }
        if deadline.expired() {
            PENDING_PING.lock().active = false;
            return Err("ping timed out");
        }
        net::wait_brief();
    }
}
