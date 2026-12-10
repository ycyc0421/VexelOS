//! L2 以太网 II（Ethernet II）帧解析与构造模块（零堆分配、严格边界校验）。

use crate::drivers::e1000;

/// 以太网 II 帧头固定长度（目的 MAC 6B + 源 MAC 6B + EtherType 2B）。
pub const ETH_HDR_LEN: usize = 14;
/// 广播 MAC 地址 (`ff:ff:ff:ff:ff:ff`)。
pub const BROADCAST_MAC: [u8; 6] = [0xFF; 6];

/// EtherType: IPv4 (`0x0800`)。
pub const ETHERTYPE_IPV4: u16 = 0x0800;
/// EtherType: ARP (`0x0806`)。
pub const ETHERTYPE_ARP: u16 = 0x0806;

/// 解析后的只读以太网帧视图。
#[derive(Clone, Copy, Debug)]
pub struct EthFrame<'a> {
    pub dst_mac: [u8; 6],
    pub src_mac: [u8; 6],
    pub ethertype: u16,
    pub payload: &'a [u8],
}

/// 严格校验帧长度并解析 Ethernet II 帧头。
pub fn parse(raw: &[u8]) -> Option<EthFrame<'_>> {
    if raw.len() < ETH_HDR_LEN {
        return None;
    }
    let mut dst_mac = [0u8; 6];
    let mut src_mac = [0u8; 6];
    dst_mac.copy_from_slice(&raw[0..6]);
    src_mac.copy_from_slice(&raw[6..12]);
    let ethertype = u16::from_be_bytes([raw[12], raw[13]]);
    Some(EthFrame {
        dst_mac,
        src_mac,
        ethertype,
        payload: &raw[ETH_HDR_LEN..],
    })
}

/// 构造并经由 `e1000` 发送单帧以太网数据（零栈帧拷贝，`payload.len() <= 1500`）。
pub fn send(dst_mac: [u8; 6], ethertype: u16, payload: &[u8]) -> Result<(), &'static str> {
    send_parts(dst_mac, ethertype, &[payload])
}

/// 零栈中转多段聚合并经由 `e1000` 发送单帧以太网数据（栈上仅占 14B 帧头）。
pub fn send_parts(dst_mac: [u8; 6], ethertype: u16, parts: &[&[u8]]) -> Result<(), &'static str> {
    let mut payload_len = 0usize;
    for p in parts {
        payload_len = payload_len.saturating_add(p.len());
    }
    if payload_len + ETH_HDR_LEN > e1000::MAX_ETH_FRAME {
        return Err("ethernet payload exceeds MTU");
    }
    let src_mac = e1000::mac_addr();
    let mut hdr = [0u8; ETH_HDR_LEN];
    hdr[0..6].copy_from_slice(&dst_mac);
    hdr[6..12].copy_from_slice(&src_mac);
    hdr[12..14].copy_from_slice(&ethertype.to_be_bytes());

    let mut slices: [&[u8]; 6] = [&[]; 6];
    if parts.len() + 1 > slices.len() {
        return Err("too many ethernet scatter parts");
    }
    slices[0] = &hdr;
    for (i, p) in parts.iter().enumerate() {
        slices[i + 1] = p;
    }
    e1000::send_frame_parts(&slices[..parts.len() + 1])
}
