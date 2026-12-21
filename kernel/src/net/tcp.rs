//! RFC 9293 精简可靠 TCP 客户端状态机（固定 16 连接槽、每连接静态 16 KiB RX 环 + 4 KiB TX 重传缓冲）。
//!
//! 内存与安全保证：
//! - 全部连接槽与 RX/TX 缓冲固定静态分配（零每连接堆/Buddy 分配），关闭或进程退出后槽位立即回收，
//!   确定性满足 `buddy_leaked == 0`、`slub_leaked == 0`；
//! - 句柄携带 `(slot, generation)` 防复用串号；
//! - 严格回绕安全序号比较（`wrapping_sub as i32`）、MSS 协商（`1460 B`）、伪首部校验和校验、
//!   指数 RTO 退避重传、对端 `RST`（`ECONNREFUSED`/`ECONNRESET`）与 `FIN`（排空缓冲后 `0` EOF）。

use core::sync::atomic::{AtomicU16, AtomicU32, Ordering};

use crate::arch::{self, pit};
use crate::drivers::e1000;
use crate::net::{self, NetDeadline, NetError, arp, ipv4};
use crate::sync::{IrqSpinLock, spinlock};

/// 最大并发 TCP 连接槽位数（硬上界）。
pub const MAX_TCP_CONNS: usize = 16;
/// 每条 TCP 连接固定 RX 环形缓冲容量（16 KiB）。
pub const TCP_RX_BUF_SIZE: usize = 16 * 1024;
/// 每条 TCP 连接固定未确认 TX 重传缓冲容量（4 KiB）。
pub const TCP_TX_BUF_SIZE: usize = 4 * 1024;
/// 本地通告最大分段大小（Ethernet 1500 - 20 IPv4 - 20 TCP = 1460 B）。
pub const TCP_LOCAL_MSS: u16 = 1460;

const TCP_HDR_MIN_LEN: usize = 20;
const TCP_FLAG_FIN: u8 = 0x01;
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_RST: u8 = 0x04;
const TCP_FLAG_PSH: u8 = 0x08;
const TCP_FLAG_ACK: u8 = 0x10;

/// 初始重传超时（30 ticks = 300 ms）。
const INITIAL_RTO_TICKS: u64 = 30;
/// 最大重传退避上限（300 ticks = 3.0 s）。
const MAX_RTO_TICKS: u64 = 300;
/// 单段最大重传次数。
const MAX_RETRANSMITS: u8 = 6;

static NEXT_TCP_PORT: AtomicU16 = AtomicU16::new(49152);
static NEXT_GEN: AtomicU32 = AtomicU32::new(1);

/// 代际安全 TCP 连接句柄（封装于 Capsicum `FdTarget::TcpSocket` 中）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpHandle {
    pub slot: u8,
    pub generation: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TcpState {
    Closed,
    SynSent,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    LastAck,
    Closing,
}

#[inline]
const fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

#[inline]
const fn seq_le(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) <= 0
}

#[inline]
const fn seq_gt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

/// 锁外待发送的轻量 TCP 分段控制头（仅 28 字节，杜绝 16 KiB 任务栈深层大数组累积）。
#[derive(Clone, Copy)]
struct TcpCtrlSeg {
    dst_ip: u32,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    include_mss: bool,
}

struct TcpConn {
    in_use: bool,
    generation: u32,
    state: TcpState,
    local_ip: u32,
    local_port: u16,
    remote_ip: u32,
    remote_port: u16,
    peer_mss: u16,
    snd_una: u32,
    snd_nxt: u32,
    snd_wnd: u16,
    rcv_nxt: u32,
    last_adv_wnd: u16,
    peer_fin: bool,
    reset_by_peer: bool,
    refused: bool,
    timed_out: bool,
    // 重传状态
    rto_ticks: u64,
    last_tx_tick: u64,
    retransmits: u8,
    // 固定有界 RX 环形缓冲
    rx_buf: [u8; TCP_RX_BUF_SIZE],
    rx_head: usize,
    rx_len: usize,
    // 固定有界未确认 TX 缓冲（对应序列区间 `[snd_una, snd_una + tx_len)`）
    tx_buf: [u8; TCP_TX_BUF_SIZE],
    tx_len: usize,
}

impl TcpConn {
    const fn empty() -> Self {
        Self {
            in_use: false,
            generation: 0,
            state: TcpState::Closed,
            local_ip: 0,
            local_port: 0,
            remote_ip: 0,
            remote_port: 0,
            peer_mss: TCP_LOCAL_MSS,
            snd_una: 0,
            snd_nxt: 0,
            snd_wnd: 4096,
            rcv_nxt: 0,
            last_adv_wnd: TCP_RX_BUF_SIZE as u16,
            peer_fin: false,
            reset_by_peer: false,
            refused: false,
            timed_out: false,
            rto_ticks: INITIAL_RTO_TICKS,
            last_tx_tick: 0,
            retransmits: 0,
            rx_buf: [0; TCP_RX_BUF_SIZE],
            rx_head: 0,
            rx_len: 0,
            tx_buf: [0; TCP_TX_BUF_SIZE],
            tx_len: 0,
        }
    }

    fn reset_slot(&mut self) {
        self.in_use = false;
        self.state = TcpState::Closed;
        self.local_ip = 0;
        self.local_port = 0;
        self.remote_ip = 0;
        self.remote_port = 0;
        self.peer_mss = TCP_LOCAL_MSS;
        self.snd_una = 0;
        self.snd_nxt = 0;
        self.snd_wnd = 4096;
        self.rcv_nxt = 0;
        self.last_adv_wnd = TCP_RX_BUF_SIZE as u16;
        self.peer_fin = false;
        self.reset_by_peer = false;
        self.refused = false;
        self.timed_out = false;
        self.rto_ticks = INITIAL_RTO_TICKS;
        self.last_tx_tick = 0;
        self.retransmits = 0;
        self.rx_head = 0;
        self.rx_len = 0;
        self.tx_len = 0;
    }

    #[inline]
    fn rx_free(&self) -> usize {
        TCP_RX_BUF_SIZE.saturating_sub(self.rx_len)
    }

    #[inline]
    fn adv_window(&self) -> u16 {
        self.rx_free().min(u16::MAX as usize) as u16
    }

    fn rx_push(&mut self, data: &[u8]) -> usize {
        let space = self.rx_free();
        let n = data.len().min(space);
        for &b in &data[..n] {
            let tail = (self.rx_head + self.rx_len) % TCP_RX_BUF_SIZE;
            self.rx_buf[tail] = b;
            self.rx_len += 1;
        }
        n
    }

    fn rx_peek(&self, out: &mut [u8]) -> usize {
        let n = self.rx_len.min(out.len());
        for (i, dst) in out.iter_mut().take(n).enumerate() {
            *dst = self.rx_buf[(self.rx_head + i) % TCP_RX_BUF_SIZE];
        }
        n
    }

    fn rx_consume(&mut self, count: usize) -> usize {
        let n = count.min(self.rx_len);
        self.rx_head = (self.rx_head + n) % TCP_RX_BUF_SIZE;
        self.rx_len -= n;
        n
    }

    fn make_ctrl_seg(&mut self, flags: u8, seq: u32, include_mss: bool) -> TcpCtrlSeg {
        let wnd = self.adv_window();
        self.last_adv_wnd = wnd;
        TcpCtrlSeg {
            dst_ip: self.remote_ip,
            src_port: self.local_port,
            dst_port: self.remote_port,
            seq,
            ack: self.rcv_nxt,
            flags,
            window: wnd,
            include_mss,
        }
    }
}

struct TcpTable {
    conns: [TcpConn; MAX_TCP_CONNS],
}

impl TcpTable {
    const fn new() -> Self {
        Self {
            conns: [const { TcpConn::empty() }; MAX_TCP_CONNS],
        }
    }

    fn get(&self, h: TcpHandle) -> Option<&TcpConn> {
        let c = self.conns.get(h.slot as usize)?;
        if c.in_use && c.generation == h.generation {
            Some(c)
        } else {
            None
        }
    }

    fn get_mut(&mut self, h: TcpHandle) -> Option<&mut TcpConn> {
        let c = self.conns.get_mut(h.slot as usize)?;
        if c.in_use && c.generation == h.generation {
            Some(c)
        } else {
            None
        }
    }

    fn is_port_used(&self, port: u16) -> bool {
        self.conns.iter().any(|c| c.in_use && c.local_port == port)
    }

    fn alloc_port(&self) -> u16 {
        for _ in 0..16384 {
            let p = NEXT_TCP_PORT.fetch_add(1, Ordering::Relaxed);
            let port = if p < 49152 || p == 65535 {
                NEXT_TCP_PORT.store(49153, Ordering::Relaxed);
                49152
            } else {
                p
            };
            if !self.is_port_used(port) {
                return port;
            }
        }
        49152
    }

    fn active_count(&self) -> usize {
        self.conns.iter().filter(|c| c.in_use).count()
    }
}

static TCP_TABLE: IrqSpinLock<TcpTable> = IrqSpinLock::new(TcpTable::new());

/// 返回当前活跃的 TCP 连接槽位数（用于泄漏自检与状态遥测）。
pub fn active_count() -> usize {
    TCP_TABLE.lock().active_count()
}

/// 锁外零大栈数组序列化并发送一条 TCP 分段（栈上仅占 24B TCP 头，载荷直接切片聚合发送）。
fn transmit_seg_inner(seg: &TcpCtrlSeg, payload: &[u8], nonblocking: bool) -> Result<(), &'static str> {
    #[cfg(feature = "qemu-test")]
    if (seg.dst_ip >> 24) == 127 {
        // RFC 1122 §3.2.1.3 环回地址段：合成静默套接字黑洞吸收，严禁外发至物理网卡触发 SLiRP RST
        return Ok(());
    }
    let cfg = net::config();
    let src_ip = cfg.ipv4_be;
    let hdr_len = if seg.include_mss { 24usize } else { 20usize };
    let total_len = hdr_len + payload.len();
    if total_len > 1480 {
        return Err("TCP segment exceeds IPv4 MTU");
    }

    let mut hdr = [0u8; 24];
    hdr[0..2].copy_from_slice(&seg.src_port.to_be_bytes());
    hdr[2..4].copy_from_slice(&seg.dst_port.to_be_bytes());
    hdr[4..8].copy_from_slice(&seg.seq.to_be_bytes());
    hdr[8..12].copy_from_slice(&seg.ack.to_be_bytes());
    hdr[12] = ((hdr_len / 4) as u8) << 4;
    hdr[13] = seg.flags;
    hdr[14..16].copy_from_slice(&seg.window.to_be_bytes());
    hdr[16..18].copy_from_slice(&[0, 0]);
    hdr[18..20].copy_from_slice(&[0, 0]);
    if seg.include_mss {
        hdr[20] = 2; // Kind: MSS
        hdr[21] = 4; // Length: 4
        hdr[22..24].copy_from_slice(&TCP_LOCAL_MSS.to_be_bytes());
    }

    let sum = ipv4::pseudo_header_sum(src_ip, seg.dst_ip, ipv4::PROTO_TCP, total_len as u16);
    let sum = ipv4::checksum_add(sum, &hdr[..hdr_len]);
    let sum = ipv4::checksum_add(sum, payload);
    let csum = ipv4::checksum_finish(sum);
    hdr[16..18].copy_from_slice(&csum.to_be_bytes());

    if nonblocking {
        if payload.is_empty() {
            ipv4::try_send_parts(seg.dst_ip, ipv4::PROTO_TCP, &[&hdr[..hdr_len]])
        } else {
            ipv4::try_send_parts(seg.dst_ip, ipv4::PROTO_TCP, &[&hdr[..hdr_len], payload])
        }
    } else if payload.is_empty() {
        ipv4::send_parts(seg.dst_ip, ipv4::PROTO_TCP, &[&hdr[..hdr_len]])
    } else {
        ipv4::send_parts(seg.dst_ip, ipv4::PROTO_TCP, &[&hdr[..hdr_len], payload])
    }
}

#[inline]
fn transmit_seg(seg: &TcpCtrlSeg, payload: &[u8]) -> Result<(), &'static str> {
    transmit_seg_inner(seg, payload, false)
}

#[inline]
fn transmit_seg_nonblocking(seg: &TcpCtrlSeg, payload: &[u8]) -> Result<(), &'static str> {
    transmit_seg_inner(seg, payload, true)
}

/// 解析 TCP 选项中的 MSS（Kind=2, Len=4），未提供或异常时回退为 `TCP_LOCAL_MSS`。
fn parse_mss_option(opts: &[u8]) -> u16 {
    let mut i = 0usize;
    while i < opts.len() {
        let kind = opts[i];
        if kind == 0 {
            break;
        }
        if kind == 1 {
            i += 1;
            continue;
        }
        if i + 1 >= opts.len() {
            break;
        }
        let len = opts[i + 1] as usize;
        if len < 2 || i + len > opts.len() {
            break;
        }
        if kind == 2 && len == 4 {
            let mss = u16::from_be_bytes([opts[i + 2], opts[i + 3]]);
            return mss.clamp(536, TCP_LOCAL_MSS);
        }
        i += len;
    }
    TCP_LOCAL_MSS
}

/// 处理来自 IPv4 层的 TCP 分段（严格校验边界与伪首部校验和，锁外回包杜绝死锁）。
pub fn handle_rx(src_ip: u32, dst_ip: u32, raw: &[u8]) {
    if raw.len() < TCP_HDR_MIN_LEN {
        return;
    }
    let data_offset = ((raw[12] >> 4) as usize) * 4;
    if data_offset < TCP_HDR_MIN_LEN || data_offset > raw.len() {
        return;
    }

    // 校验 TCP 伪首部 + 头部 + 载荷校验和
    let sum = ipv4::pseudo_header_sum(src_ip, dst_ip, ipv4::PROTO_TCP, raw.len() as u16);
    let sum = ipv4::checksum_add(sum, raw);
    if ipv4::checksum_finish(sum) != 0 {
        return;
    }

    let src_port = u16::from_be_bytes([raw[0], raw[1]]);
    let dst_port = u16::from_be_bytes([raw[2], raw[3]]);
    let seq_num = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
    let ack_num = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
    let flags = raw[13];
    let peer_wnd = u16::from_be_bytes([raw[14], raw[15]]);
    let opts = &raw[TCP_HDR_MIN_LEN..data_offset];
    let payload = &raw[data_offset..];

    let mut reply_seg: Option<TcpCtrlSeg> = None;

    {
        let mut tbl = TCP_TABLE.lock();
        let Some(conn) = tbl.conns.iter_mut().find(|c| {
            c.in_use
                && c.local_ip != 0
                && c.local_ip == dst_ip
                && c.local_port == dst_port
                && c.remote_port == src_port
                && c.remote_ip == src_ip
        }) else {
            return;
        };

        let is_syn = (flags & TCP_FLAG_SYN) != 0;
        let is_ack = (flags & TCP_FLAG_ACK) != 0;
        let is_fin = (flags & TCP_FLAG_FIN) != 0;
        let is_rst = (flags & TCP_FLAG_RST) != 0;

        match conn.state {
            TcpState::SynSent => {
                if is_rst {
                    // RFC 9293 §3.10.7.3: SynSent 仅接受携带合法 ACK 且 ack_num == snd_nxt 的 RST
                    if is_ack && ack_num == conn.snd_nxt {
                        conn.refused = true;
                        conn.reset_by_peer = true;
                        conn.state = TcpState::Closed;
                    }
                } else if is_syn && is_ack && ack_num == conn.snd_nxt {
                    conn.snd_una = ack_num;
                    conn.rcv_nxt = seq_num.wrapping_add(1);
                    conn.snd_wnd = peer_wnd;
                    conn.peer_mss = parse_mss_option(opts);
                    conn.state = TcpState::Established;
                    conn.rto_ticks = INITIAL_RTO_TICKS;
                    conn.retransmits = 0;
                    reply_seg = Some(conn.make_ctrl_seg(TCP_FLAG_ACK, conn.snd_nxt, false));
                }
            }
            TcpState::Established
            | TcpState::FinWait1
            | TcpState::FinWait2
            | TcpState::CloseWait
            | TcpState::LastAck
            | TcpState::Closing => {
                if is_rst {
                    // RFC 9293 §3.10.7.4: 严格按接收窗口校验 RST 序号
                    let rcv_wnd = conn.adv_window() as u32;
                    if seq_num == conn.rcv_nxt {
                        conn.reset_by_peer = true;
                        conn.state = TcpState::Closed;
                    } else if rcv_wnd > 0
                        && seq_gt(seq_num, conn.rcv_nxt)
                        && seq_lt(seq_num, conn.rcv_nxt.wrapping_add(rcv_wnd))
                    {
                        // 窗内非精确 RST：发送 Challenge ACK
                        reply_seg = Some(conn.make_ctrl_seg(TCP_FLAG_ACK, conn.snd_nxt, false));
                    }
                    // 窗外 RST：静默丢弃
                } else {
                    // 1. 处理 ACK 推进未确认窗口与 FIN 确认
                    if is_ack {
                        if seq_le(ack_num, conn.snd_nxt) && seq_le(conn.snd_una, ack_num) {
                            conn.snd_wnd = peer_wnd;
                        }
                        if seq_gt(ack_num, conn.snd_una) && seq_le(ack_num, conn.snd_nxt) {
                            let acked = ack_num.wrapping_sub(conn.snd_una) as usize;
                            conn.snd_una = ack_num;
                            if conn.tx_len > 0 {
                                let consume = acked.min(conn.tx_len);
                                let remain = conn.tx_len - consume;
                                if remain > 0 {
                                    conn.tx_buf.copy_within(consume..conn.tx_len, 0);
                                }
                                conn.tx_len = remain;
                            }
                            conn.rto_ticks = INITIAL_RTO_TICKS;
                            conn.retransmits = 0;
                            conn.last_tx_tick = pit::ticks();
                        }

                        if conn.snd_una == conn.snd_nxt {
                            match conn.state {
                                TcpState::FinWait1 => conn.state = TcpState::FinWait2,
                                TcpState::LastAck | TcpState::Closing => {
                                    conn.state = TcpState::Closed
                                }
                                _ => {}
                            }
                        }
                    }

                    // 2. 处理重传 SYN+ACK / Keepalive 探测与顺序或部分重叠载荷数据
                    let mut need_ack = false;
                    if conn.state == TcpState::Established
                        && (is_syn
                            || (payload.is_empty()
                                && !is_fin
                                && seq_num == conn.rcv_nxt.wrapping_sub(1)))
                    {
                        need_ack = true;
                    }
                    if !payload.is_empty()
                        && matches!(
                            conn.state,
                            TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2
                        )
                    {
                        if seq_num == conn.rcv_nxt {
                            let accepted = conn.rx_push(payload);
                            conn.rcv_nxt = conn.rcv_nxt.wrapping_add(accepted as u32);
                            need_ack = true;
                        } else if seq_lt(seq_num, conn.rcv_nxt) {
                            let overlap = conn.rcv_nxt.wrapping_sub(seq_num) as usize;
                            if overlap < payload.len() {
                                let accepted = conn.rx_push(&payload[overlap..]);
                                conn.rcv_nxt = conn.rcv_nxt.wrapping_add(accepted as u32);
                            }
                            need_ack = true;
                        } else {
                            // 乱序到达：回复当前 rcv_nxt 的重复 ACK 提示对端快重传
                            need_ack = true;
                        }
                    }

                    // 3. 仅当 FIN 序号精确衔接当前 rcv_nxt 时消费 FIN
                    if is_fin {
                        let fin_seq = seq_num.wrapping_add(payload.len() as u32);
                        if fin_seq == conn.rcv_nxt {
                            conn.rcv_nxt = conn.rcv_nxt.wrapping_add(1);
                            conn.peer_fin = true;
                            need_ack = true;
                            conn.state = match conn.state {
                                TcpState::Established => TcpState::CloseWait,
                                TcpState::FinWait1 => {
                                    if conn.snd_una == conn.snd_nxt {
                                        TcpState::Closed
                                    } else {
                                        TcpState::Closing
                                    }
                                }
                                TcpState::FinWait2 => TcpState::Closed,
                                other => other,
                            };
                        }
                    }

                    if need_ack {
                        reply_seg = Some(conn.make_ctrl_seg(TCP_FLAG_ACK, conn.snd_nxt, false));
                    }
                }
            }
            TcpState::Closed => {}
        }
    }

    if let Some(seg) = reply_seg {
        // RX 回包严格走非阻塞发送，绝不进入 arp::resolve / net::poll 递归
        let _ = transmit_seg_nonblocking(&seg, &[]);
    }
}

/// 驱动所有活跃 TCP 连接的 RTO 超时重传定时器（由 `net::poll()` 协同调用；`inline(never)` 隔离重传帧栈空间）。
#[inline(never)]
pub fn poll_timers() {
    let now = pit::ticks();
    let mut to_send: Option<(TcpCtrlSeg, usize)> = None;
    let mut rtx_payload = [0u8; TCP_LOCAL_MSS as usize];

    {
        let mut tbl = TCP_TABLE.lock();
        for conn in &mut tbl.conns {
            if !conn.in_use {
                continue;
            }
            let has_unacked = conn.snd_una != conn.snd_nxt;
            if !has_unacked {
                continue;
            }
            if now.saturating_sub(conn.last_tx_tick) < conn.rto_ticks {
                continue;
            }
            if conn.retransmits >= MAX_RETRANSMITS {
                conn.timed_out = true;
                conn.state = TcpState::Closed;
                continue;
            }

            conn.retransmits = conn.retransmits.saturating_add(1);
            conn.rto_ticks = (conn.rto_ticks.saturating_mul(2)).min(MAX_RTO_TICKS);
            conn.last_tx_tick = now;

            match conn.state {
                TcpState::SynSent => {
                    to_send = Some((conn.make_ctrl_seg(TCP_FLAG_SYN, conn.snd_una, true), 0));
                    break;
                }
                TcpState::Established | TcpState::CloseWait if conn.tx_len > 0 => {
                    let chunk = conn.tx_len.min(conn.peer_mss as usize);
                    let seg = conn.make_ctrl_seg(TCP_FLAG_PSH | TCP_FLAG_ACK, conn.snd_una, false);
                    rtx_payload[..chunk].copy_from_slice(&conn.tx_buf[..chunk]);
                    to_send = Some((seg, chunk));
                    break;
                }
                TcpState::FinWait1 | TcpState::LastAck | TcpState::Closing => {
                    to_send = Some((
                        conn.make_ctrl_seg(
                            TCP_FLAG_FIN | TCP_FLAG_ACK,
                            conn.snd_nxt.wrapping_sub(1),
                            false,
                        ),
                        0,
                    ));
                    break;
                }
                _ => {}
            }
        }
    }

    if let Some((seg, plen)) = to_send {
        // 定时器重传处于 net::poll() 内部，必须走非阻塞发送绝不重入 arp::resolve
        let _ = transmit_seg_nonblocking(&seg, &rtx_payload[..plen]);
    }
}

/// 主动发起 TCP 三次握手连接（支持 PIT 停滞安全超时、RST 拒绝识别与失败零槽位泄漏）。
pub fn connect(dst_ip: u32, dst_port: u16, timeout_ms: u64) -> Result<TcpHandle, NetError> {
    if dst_ip == 0 || dst_port == 0 {
        return Err(NetError::InvalidArg);
    }
    if !e1000::is_present() {
        return Err(NetError::NetUnreach);
    }
    let cfg = net::config();
    if cfg.ipv4_be == 0 {
        return Err(NetError::NetUnreach);
    }

    let timeout = timeout_ms.clamp(200, 30_000);
    let mut deadline = NetDeadline::new(timeout);

    // 先解析下一跳 ARP，避免 SYN 在等待 ARP 时浪费重传预算
    let hop = ipv4::next_hop(dst_ip).ok_or(NetError::NetUnreach)?;
    if arp::resolve(hop, timeout.min(2000)).is_none() {
        return Err(NetError::NetUnreach);
    }

    // RFC 6528: 在获取 TCP_TABLE.lock() 之前从内核 CSPRNG 采样 32 位密码学初始序列号（严守锁序）
    let mut isn_bytes = [0u8; 4];
    crate::arch::random::fill_bytes(&mut isn_bytes);
    let isn = u32::from_ne_bytes(isn_bytes);

    let (handle, syn_seg) = {
        let mut tbl = TCP_TABLE.lock();
        let slot_idx = tbl
            .conns
            .iter()
            .position(|c| !c.in_use)
            .ok_or(NetError::NoSlots)?;
        let local_port = tbl.alloc_port();
        let mut generation = NEXT_GEN.fetch_add(1, Ordering::Relaxed);
        if generation == 0 {
            generation = NEXT_GEN.fetch_add(1, Ordering::Relaxed).max(1);
        }

        let conn = &mut tbl.conns[slot_idx];
        conn.reset_slot();
        conn.in_use = true;
        conn.generation = generation;
        conn.state = TcpState::SynSent;
        conn.local_ip = cfg.ipv4_be;
        conn.local_port = local_port;
        conn.remote_ip = dst_ip;
        conn.remote_port = dst_port;
        conn.snd_una = isn;
        conn.snd_nxt = isn.wrapping_add(1);
        conn.rto_ticks = INITIAL_RTO_TICKS;
        conn.last_tx_tick = pit::ticks();

        let seg = conn.make_ctrl_seg(TCP_FLAG_SYN, isn, true);
        (
            TcpHandle {
                slot: slot_idx as u8,
                generation,
            },
            seg,
        )
    };

    if transmit_seg(&syn_seg, &[]).is_err() {
        if let Some(c) = TCP_TABLE.lock().get_mut(handle) {
            c.reset_slot();
        }
        return Err(NetError::NetUnreach);
    }

    loop {
        if crate::sched::current_user_proc().is_some_and(|p| p.is_killed()) {
            if let Some(c) = TCP_TABLE.lock().get_mut(handle) {
                c.reset_slot();
            }
            return Err(NetError::ConnReset);
        }
        let rx_seq = net::irq_event_seq();
        net::poll();
        {
            let mut tbl = TCP_TABLE.lock();
            let Some(c) = tbl.get_mut(handle) else {
                return Err(NetError::ConnReset);
            };
            match c.state {
                TcpState::Established => return Ok(handle),
                TcpState::Closed => {
                    let err = if c.refused {
                        NetError::ConnRefused
                    } else if c.timed_out {
                        NetError::TimedOut
                    } else {
                        NetError::ConnReset
                    };
                    c.reset_slot();
                    return Err(err);
                }
                _ => {}
            }
        }
        if deadline.expired() {
            if let Some(c) = TCP_TABLE.lock().get_mut(handle) {
                c.reset_slot();
            }
            return Err(NetError::TimedOut);
        }
        net::wait_for_rx_or_timeout(rx_seq, 2);
    }
}

/// 带 Capsicum 能力令牌实时复检的 TCP I/O 错误（支持阻塞中途被 `SYS_CAP_REVOKE` 即时唤醒中止）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpCapIoError {
    Net(NetError),
    Revoked {
        transferred: usize,
        cur_rights: crate::user::cap::CapRights,
    },
}

/// 通过已建立的 TCP 连接可靠发送数据（严格遵守 `snd_wnd - in_flight` 流控、对端 MSS 分段与超时重传）。
#[allow(dead_code)]
pub fn send(handle: TcpHandle, data: &[u8], timeout_ms: u64) -> Result<usize, NetError> {
    match send_with_cap(handle, data, timeout_ms, None) {
        Ok(n) => Ok(n),
        Err(TcpCapIoError::Net(e)) => Err(e),
        Err(TcpCapIoError::Revoked { transferred, .. }) => {
            if transferred > 0 {
                Ok(transferred)
            } else {
                Err(NetError::Interrupted)
            }
        }
    }
}

/// 带可选 Capsicum `CapTokenId` 吊销复检的可靠 TCP 发送：
/// 在每轮分段入队前及阻塞等待窗口/ACK 循环每次唤醒迭代中重检 `CapRights::WRITE`，一旦吊销立即中止等待。
pub fn send_with_cap(
    handle: TcpHandle,
    data: &[u8],
    timeout_ms: u64,
    cap_token: Option<crate::user::cap::CapTokenId>,
) -> Result<usize, TcpCapIoError> {
    if data.is_empty() {
        return Ok(0);
    }
    let mut deadline = NetDeadline::new(timeout_ms.clamp(500, 30_000));
    let mut offset = 0usize;

    while offset < data.len() {
        if let Some(tok) = cap_token
            && let Err((crate::user::cap::CapError::Revoked, cur_rights)) =
                crate::user::cap::check_rights(tok, crate::user::cap::CapRights::WRITE)
        {
            return Err(TcpCapIoError::Revoked {
                transferred: offset,
                cur_rights,
            });
        }
        // 按对端通告窗口 `snd_wnd - in_flight` 与 MSS 分段发送，绝不超窗发送
        let (seg_to_send, persist_probe): (Option<(TcpCtrlSeg, usize, usize)>, Option<TcpCtrlSeg>) = {
            let mut tbl = TCP_TABLE.lock();
            let c = tbl
                .get_mut(handle)
                .ok_or(TcpCapIoError::Net(NetError::ConnReset))?;
            if c.reset_by_peer {
                return if offset > 0 {
                    Ok(offset)
                } else {
                    Err(TcpCapIoError::Net(NetError::ConnReset))
                };
            }
            if !matches!(c.state, TcpState::Established | TcpState::CloseWait) {
                return if offset > 0 {
                    Ok(offset)
                } else {
                    Err(TcpCapIoError::Net(NetError::ConnReset))
                };
            }
            let mss = (c.peer_mss as usize).clamp(536, TCP_LOCAL_MSS as usize);
            let in_flight = (c.snd_nxt.wrapping_sub(c.snd_una) as usize).max(c.tx_len);
            let avail_wnd = (c.snd_wnd as usize).saturating_sub(in_flight);
            let avail_tx = TCP_TX_BUF_SIZE.saturating_sub(c.tx_len);
            let max_send = avail_tx.min(avail_wnd);
            if max_send == 0 {
                // 零窗口持续探测：在无在途字节且超过 RTO 时发 0 字节探测 ACK 请求窗口更新
                let now = pit::ticks();
                let probe = if c.snd_wnd == 0
                    && in_flight == 0
                    && now.saturating_sub(c.last_tx_tick) >= INITIAL_RTO_TICKS
                {
                    c.last_tx_tick = now;
                    Some(c.make_ctrl_seg(TCP_FLAG_ACK, c.snd_nxt.wrapping_sub(1), false))
                } else {
                    None
                };
                (None, probe)
            } else {
                let seg_start = offset;
                let chunk = (data.len() - offset).min(mss).min(max_send);
                let seq = c.snd_nxt;
                let tx_pos = c.tx_len;
                c.tx_buf[tx_pos..tx_pos + chunk]
                    .copy_from_slice(&data[seg_start..seg_start + chunk]);
                c.tx_len += chunk;
                c.snd_nxt = c.snd_nxt.wrapping_add(chunk as u32);
                c.last_tx_tick = pit::ticks();
                c.rto_ticks = INITIAL_RTO_TICKS;
                c.retransmits = 0;

                let seg = c.make_ctrl_seg(TCP_FLAG_PSH | TCP_FLAG_ACK, seq, false);
                offset += chunk;
                (Some((seg, seg_start, seg_start + chunk)), None)
            }
        };

        if let Some((seg, s, e)) = seg_to_send {
            let _ = transmit_seg(&seg, &data[s..e]);
        } else if let Some(probe) = persist_probe {
            let _ = transmit_seg_nonblocking(&probe, &[]);
        }

        // 若已发完、TX 缓冲已满或对端接收窗口已满，等待对端 ACK / 窗口更新
        loop {
            if crate::sched::current_user_proc().is_some_and(|p| p.is_killed()) {
                return Err(TcpCapIoError::Net(NetError::ConnReset));
            }
            if let Some(tok) = cap_token
                && let Err((crate::user::cap::CapError::Revoked, cur_rights)) =
                    crate::user::cap::check_rights(tok, crate::user::cap::CapRights::WRITE)
            {
                return Err(TcpCapIoError::Revoked {
                    transferred: offset,
                    cur_rights,
                });
            }
            let rx_seq = net::irq_event_seq();
            net::poll();
            let done = {
                let tbl = TCP_TABLE.lock();
                let Some(c) = tbl.get(handle) else {
                    return if offset > 0 {
                        Ok(offset)
                    } else {
                        Err(TcpCapIoError::Net(NetError::ConnReset))
                    };
                };
                if c.reset_by_peer {
                    return Err(TcpCapIoError::Net(NetError::ConnReset));
                }
                if c.timed_out {
                    return Err(TcpCapIoError::Net(NetError::TimedOut));
                }
                if offset >= data.len() {
                    c.tx_len == 0
                } else {
                    let in_flight = (c.snd_nxt.wrapping_sub(c.snd_una) as usize).max(c.tx_len);
                    let avail_wnd = (c.snd_wnd as usize).saturating_sub(in_flight);
                    let avail_tx = TCP_TX_BUF_SIZE.saturating_sub(c.tx_len);
                    let persist_due = c.snd_wnd == 0
                        && in_flight == 0
                        && pit::ticks().saturating_sub(c.last_tx_tick) >= INITIAL_RTO_TICKS;
                    (avail_tx > 0 && avail_wnd > 0) || persist_due
                }
            };
            if done {
                break;
            }
            if deadline.expired() {
                return Err(TcpCapIoError::Net(NetError::TimedOut));
            }
            net::wait_for_rx_or_timeout(rx_seq, 2);
        }
    }

    Ok(offset)
}

/// 非阻塞窥视一次 TCP 接收环数据（不推进读游标；尚无可读数据且连接未关闭时返回 `None`）。
pub fn try_peek_recv(handle: TcpHandle, out: &mut [u8]) -> Option<Result<usize, NetError>> {
    if out.is_empty() {
        return Some(Ok(0));
    }
    net::poll();
    let tbl = TCP_TABLE.lock();
    let Some(c) = tbl.get(handle) else {
        return Some(Ok(0));
    };
    if c.rx_len > 0 {
        let n = c.rx_peek(out);
        Some(Ok(n))
    } else if c.peer_fin || matches!(c.state, TcpState::CloseWait | TcpState::LastAck) {
        Some(Ok(0))
    } else if c.reset_by_peer {
        Some(Err(NetError::ConnReset))
    } else if c.timed_out {
        Some(Err(NetError::TimedOut))
    } else if c.state == TcpState::Closed {
        Some(Ok(0))
    } else {
        None
    }
}

/// 阻塞窥视 TCP 接收环数据但不推进读游标（供 `SYS_READ` 在 `copy_to_user` 成功后再提交消费，防 `EFAULT` 丢字节）。
#[allow(dead_code)]
pub fn peek_recv(handle: TcpHandle, out: &mut [u8], timeout_ms: u64) -> Result<usize, NetError> {
    match peek_recv_with_cap(handle, out, timeout_ms, None) {
        Ok(n) => Ok(n),
        Err(TcpCapIoError::Net(e)) => Err(e),
        Err(TcpCapIoError::Revoked { .. }) => Err(NetError::Interrupted),
    }
}

/// 带可选 Capsicum `CapTokenId` 吊销复检的阻塞 TCP 接收环窥视（每轮唤醒即刻复核，绝不消费任何接收环字节）。
#[allow(dead_code)]
pub fn peek_recv_with_cap(
    handle: TcpHandle,
    out: &mut [u8],
    timeout_ms: u64,
    cap_token: Option<crate::user::cap::CapTokenId>,
) -> Result<usize, TcpCapIoError> {
    if out.is_empty() {
        return Ok(0);
    }
    let mut deadline = NetDeadline::new(timeout_ms.clamp(100, 30_000));

    loop {
        if let Some(p) = crate::sched::current_user_proc() {
            if p.is_killed() {
                return Err(TcpCapIoError::Net(NetError::ConnReset));
            }
            if crate::drivers::tty::poll_and_consume_intr_if_foreground(p.pid()) {
                return Err(TcpCapIoError::Net(NetError::Interrupted));
            }
        }
        if let Some(tok) = cap_token
            && let Err((crate::user::cap::CapError::Revoked, cur_rights)) =
                crate::user::cap::check_rights(tok, crate::user::cap::CapRights::READ)
        {
            return Err(TcpCapIoError::Revoked {
                transferred: 0,
                cur_rights,
            });
        }
        let rx_seq = net::irq_event_seq();
        if let Some(res) = try_peek_recv(handle, out) {
            if let Some(tok) = cap_token
                && let Err((crate::user::cap::CapError::Revoked, cur_rights)) =
                    crate::user::cap::check_rights(tok, crate::user::cap::CapRights::READ)
            {
                return Err(TcpCapIoError::Revoked {
                    transferred: 0,
                    cur_rights,
                });
            }
            return res.map_err(TcpCapIoError::Net);
        }
        if deadline.expired() {
            return Err(TcpCapIoError::Net(NetError::TimedOut));
        }
        net::wait_for_rx_or_timeout(rx_seq, 2);
    }
}

/// 在用户态或内核态完成拷贝后正式消费 `count` 字节并按 `last_adv_wnd` 增量主动重开接收窗口。
pub fn consume_recv(handle: TcpHandle, count: usize) {
    if count == 0 {
        return;
    }
    let win_update = {
        let mut tbl = TCP_TABLE.lock();
        let Some(c) = tbl.get_mut(handle) else {
            return;
        };
        let _ = c.rx_consume(count);
        let new_wnd = c.adv_window();
        let should_reopen = c.state == TcpState::Established
            && (new_wnd >= c.last_adv_wnd.saturating_add(2048)
                || (c.last_adv_wnd < 1024 && new_wnd >= 2048));
        if should_reopen {
            Some(c.make_ctrl_seg(TCP_FLAG_ACK, c.snd_nxt, false))
        } else {
            None
        }
    };

    if let Some(seg) = win_update {
        let _ = transmit_seg_nonblocking(&seg, &[]);
    }
}

/// 从 TCP 接收环读取数据（有已缓冲字节立即返回；对端 FIN 且缓冲读空后返回 `Ok(0)` EOF）。
#[allow(dead_code)]
pub fn recv(handle: TcpHandle, out: &mut [u8], timeout_ms: u64) -> Result<usize, NetError> {
    let n = peek_recv(handle, out, timeout_ms)?;
    if n > 0 {
        consume_recv(handle, n);
    }
    Ok(n)
}

/// 返回连接当前已缓冲待读字节数（供 `SYS_STAT` 遥测使用）。
pub fn rx_available(handle: TcpHandle) -> usize {
    TCP_TABLE.lock().get(handle).map_or(0, |c| c.rx_len)
}

/// 返回 TCP 连接的实时 `EventPoll` 就绪事件掩码（供 `SYS_EPOLL_WAIT` 使用，绝不阻塞或延长连接生命周期）。
pub fn epoll_readiness(handle: TcpHandle) -> u32 {
    use crate::user::epoll::{EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLOUT};
    let tbl = TCP_TABLE.lock();
    let Some(c) = tbl.get(handle) else {
        return EPOLLHUP;
    };
    let mut mask = 0u32;
    if c.reset_by_peer || c.refused || c.timed_out {
        mask |= EPOLLERR | EPOLLHUP;
    }
    if c.rx_len > 0 {
        mask |= EPOLLIN;
    }
    if c.peer_fin {
        mask |= EPOLLIN | EPOLLHUP;
    }
    if c.state == TcpState::Established && c.tx_len < TCP_TX_BUF_SIZE {
        mask |= EPOLLOUT;
    }
    if matches!(
        c.state,
        TcpState::Closed | TcpState::FinWait1 | TcpState::FinWait2 | TcpState::LastAck | TcpState::Closing
    ) {
        mask |= EPOLLHUP;
    }
    mask
}

/// 供 `EventPoll` 检查被监视的 TCP 连接句柄是否仍然存活（未关闭/未复用槽位）。
pub fn is_handle_alive(handle: TcpHandle) -> bool {
    TCP_TABLE.lock().get(handle).is_some()
}

/// 关闭 TCP 连接（IRQ 安全、非阻塞发送 FIN、有界等待对端挥手确认，并确定性释放槽位保证零泄漏与永不挂死）。
pub fn close(handle: TcpHandle) {
    let can_wait = arch::are_interrupts_enabled()
        && spinlock::irq_disable_depth() == 0
        && !net::is_in_net_poll();

    let fin_seg = {
        let mut tbl = TCP_TABLE.lock();
        let Some(c) = tbl.get_mut(handle) else {
            return;
        };
        match c.state {
            TcpState::Established => {
                let seq = c.snd_nxt;
                c.snd_nxt = c.snd_nxt.wrapping_add(1);
                c.state = TcpState::FinWait1;
                c.last_tx_tick = pit::ticks();
                let seg = c.make_ctrl_seg(TCP_FLAG_FIN | TCP_FLAG_ACK, seq, false);
                if !can_wait {
                    c.reset_slot();
                }
                Some(seg)
            }
            TcpState::CloseWait => {
                let seq = c.snd_nxt;
                c.snd_nxt = c.snd_nxt.wrapping_add(1);
                c.state = TcpState::LastAck;
                c.last_tx_tick = pit::ticks();
                let seg = c.make_ctrl_seg(TCP_FLAG_FIN | TCP_FLAG_ACK, seq, false);
                if !can_wait {
                    c.reset_slot();
                }
                Some(seg)
            }
            _ => {
                c.reset_slot();
                None
            }
        }
    };

    if let Some(seg) = fin_seg {
        // 绝不在 Drop / close 中阻塞于 arp::resolve()
        let _ = transmit_seg_nonblocking(&seg, &[]);
        if can_wait {
            // 仅在开中断且无锁嵌套时执行严格有界（<= 10 ticks = 100 ms + RDTSC 停滞预算）挥手等待
            let mut deadline = NetDeadline::from_ticks(10);
            while !deadline.expired() {
                let rx_seq = net::irq_event_seq();
                net::poll();
                let closed = {
                    let tbl = TCP_TABLE.lock();
                    tbl.get(handle)
                        .is_none_or(|c| matches!(c.state, TcpState::Closed | TcpState::FinWait2))
                };
                if closed {
                    break;
                }
                net::wait_for_rx_or_timeout(rx_seq, 1);
            }
        }
    }

    if let Some(c) = TCP_TABLE.lock().get_mut(handle) {
        c.reset_slot();
    }
}

/// 仅限 `qemu-test`：构造一个已建立但对端永不响应的合成连接槽，用于确定性验证静默对端与关中断场景下 `tcp::close` 永不死锁且槽位归零。
#[cfg(feature = "qemu-test")]
pub fn test_alloc_silent_established_slot(remote_ip: u32, remote_port: u16) -> Option<TcpHandle> {
    let mut tbl = TCP_TABLE.lock();
    let slot_idx = tbl.conns.iter().position(|c| !c.in_use)?;
    let local_port = tbl.alloc_port();
    let mut generation = NEXT_GEN.fetch_add(1, Ordering::Relaxed);
    if generation == 0 {
        generation = NEXT_GEN.fetch_add(1, Ordering::Relaxed).max(1);
    }
    let conn = &mut tbl.conns[slot_idx];
    conn.reset_slot();
    conn.in_use = true;
    conn.generation = generation;
    conn.state = TcpState::Established;
    conn.local_ip = net::config().ipv4_be.max(0x0A00_020F);
    conn.local_port = local_port;
    conn.remote_ip = remote_ip;
    conn.remote_port = remote_port;
    conn.snd_una = 1000;
    conn.snd_nxt = 1000;
    conn.rcv_nxt = 2000;
    conn.last_tx_tick = pit::ticks();
    Some(TcpHandle {
        slot: slot_idx as u8,
        generation,
    })
}

/// 仅限 `qemu-test`：向合成已建立 TCP 接收环注入报文并触发网络等待队列唤醒。
#[cfg(feature = "qemu-test")]
pub fn test_inject_rx_bytes(handle: TcpHandle, data: &[u8]) -> usize {
    let n = {
        let mut tbl = TCP_TABLE.lock();
        let Some(c) = tbl.get_mut(handle) else {
            return 0;
        };
        let wrote = c.rx_push(data);
        c.rcv_nxt = c.rcv_nxt.wrapping_add(wrote as u32);
        wrote
    };
    net::notify_rx_irq();
    net::wake_rx_waiters();
    n
}

/// 仅限 `qemu-test`：设置合成 TCP 连接的对端通告窗口 `snd_wnd`（用于复现零窗/半窗分块阻塞写）。
#[cfg(feature = "qemu-test")]
pub fn test_set_snd_wnd(handle: TcpHandle, wnd: u16) {
    if let Some(c) = TCP_TABLE.lock().get_mut(handle) {
        c.snd_wnd = wnd;
        c.last_tx_tick = pit::ticks();
    }
    net::notify_rx_irq();
    net::wake_rx_waiters();
}
