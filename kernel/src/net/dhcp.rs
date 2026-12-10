//! DHCPv4 (RFC 2131) 轻量客户端：`DISCOVER -> OFFER -> REQUEST -> ACK`。
//!
//! 自动解析 Subnet Mask (opt 1)、Router/Gateway (opt 3)、DNS (opt 6) 与 Server ID (opt 54)，
//! 兼容 QEMU SLIRP (`10.0.2.15/24 gw 10.0.2.2 dns 10.0.2.3`) 与 VMware NAT。

use crate::arch::{cpu, pit};
use crate::drivers::e1000;
use crate::net::{self, NetConfig, NetDeadline, arp, udp};

const DHCP_CLIENT_PORT: u16 = 68;
const DHCP_SERVER_PORT: u16 = 67;
const DHCP_MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];

const DHCP_MSG_DISCOVER: u8 = 1;
const DHCP_MSG_OFFER: u8 = 2;
const DHCP_MSG_REQUEST: u8 = 3;
const DHCP_MSG_ACK: u8 = 5;

const OPT_SUBNET_MASK: u8 = 1;
const OPT_ROUTER: u8 = 3;
const OPT_DNS: u8 = 6;
const OPT_REQ_IP: u8 = 50;
const OPT_MSG_TYPE: u8 = 53;
const OPT_SERVER_ID: u8 = 54;
const OPT_PARAM_REQ_LIST: u8 = 55;
const OPT_END: u8 = 255;

#[derive(Clone, Copy, Default)]
struct DhcpReply {
    msg_type: u8,
    yiaddr: u32,
    siaddr: u32,
    netmask: u32,
    gateway: u32,
    dns: u32,
    server_id: u32,
}

fn parse_dhcp_reply(pkt: &[u8], expected_xid: u32, my_mac: [u8; 6]) -> Option<DhcpReply> {
    if pkt.len() < 240 {
        return None;
    }
    if pkt[0] != 2 || pkt[1] != 1 || pkt[2] != 6 {
        return None;
    }
    let xid = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
    if xid != expected_xid {
        return None;
    }
    if pkt[28..34] != my_mac {
        return None;
    }
    if pkt[236..240] != DHCP_MAGIC_COOKIE {
        return None;
    }

    let mut reply = DhcpReply {
        yiaddr: u32::from_be_bytes([pkt[16], pkt[17], pkt[18], pkt[19]]),
        siaddr: u32::from_be_bytes([pkt[20], pkt[21], pkt[22], pkt[23]]),
        ..DhcpReply::default()
    };

    let mut i = 240usize;
    while i < pkt.len() {
        let code = pkt[i];
        i += 1;
        if code == 0 {
            continue;
        }
        if code == OPT_END {
            break;
        }
        // 严格拒绝截断的 TLV 选项（缺少长度字节或载荷越界即返回 None）
        if i >= pkt.len() {
            return None;
        }
        let len = pkt[i] as usize;
        i += 1;
        if i.checked_add(len).is_none_or(|end| end > pkt.len()) {
            return None;
        }
        let val = &pkt[i..i + len];
        match code {
            OPT_MSG_TYPE => {
                if len != 1 {
                    return None;
                }
                reply.msg_type = val[0];
            }
            OPT_SUBNET_MASK => {
                if len != 4 {
                    return None;
                }
                reply.netmask = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
            }
            OPT_ROUTER => {
                if len < 4 || (len % 4) != 0 {
                    return None;
                }
                reply.gateway = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
            }
            OPT_DNS => {
                if len < 4 || (len % 4) != 0 {
                    return None;
                }
                reply.dns = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
            }
            OPT_SERVER_ID => {
                if len != 4 {
                    return None;
                }
                reply.server_id = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
            }
            _ => {}
        }
        i += len;
    }

    if reply.msg_type == 0 || reply.yiaddr == 0 {
        return None;
    }
    Some(reply)
}

fn send_dhcp_discover(xid: u32, mac: [u8; 6]) -> Result<(), &'static str> {
    let mut pkt = [0u8; 300];
    pkt[0] = 1; // BOOTREQUEST
    pkt[1] = 1; // Ethernet
    pkt[2] = 6; // MAC len
    pkt[4..8].copy_from_slice(&xid.to_be_bytes());
    pkt[28..34].copy_from_slice(&mac);
    pkt[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);

    let mut pos = 240usize;
    // Option 53: DHCPDISCOVER
    pkt[pos..pos + 3].copy_from_slice(&[OPT_MSG_TYPE, 1, DHCP_MSG_DISCOVER]);
    pos += 3;
    // Option 55: Parameter Request List (Subnet, Router, DNS)
    pkt[pos..pos + 5].copy_from_slice(&[OPT_PARAM_REQ_LIST, 3, OPT_SUBNET_MASK, OPT_ROUTER, OPT_DNS]);
    pos += 5;
    pkt[pos] = OPT_END;

    udp::send_broadcast_unconfigured(DHCP_CLIENT_PORT, DHCP_SERVER_PORT, &pkt)
}

fn send_dhcp_request(
    xid: u32,
    mac: [u8; 6],
    offered_ip: u32,
    server_id: u32,
) -> Result<(), &'static str> {
    let mut pkt = [0u8; 300];
    pkt[0] = 1;
    pkt[1] = 1;
    pkt[2] = 6;
    pkt[4..8].copy_from_slice(&xid.to_be_bytes());
    pkt[28..34].copy_from_slice(&mac);
    pkt[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);

    let mut pos = 240usize;
    pkt[pos..pos + 3].copy_from_slice(&[OPT_MSG_TYPE, 1, DHCP_MSG_REQUEST]);
    pos += 3;
    pkt[pos..pos + 2].copy_from_slice(&[OPT_REQ_IP, 4]);
    pkt[pos + 2..pos + 6].copy_from_slice(&offered_ip.to_be_bytes());
    pos += 6;
    if server_id != 0 {
        pkt[pos..pos + 2].copy_from_slice(&[OPT_SERVER_ID, 4]);
        pkt[pos + 2..pos + 6].copy_from_slice(&server_id.to_be_bytes());
        pos += 6;
    }
    pkt[pos..pos + 5].copy_from_slice(&[OPT_PARAM_REQ_LIST, 3, OPT_SUBNET_MASK, OPT_ROUTER, OPT_DNS]);
    pos += 5;
    pkt[pos] = OPT_END;

    udp::send_broadcast_unconfigured(DHCP_CLIENT_PORT, DHCP_SERVER_PORT, &pkt)
}

/// 执行完整 DHCPv4 租约协商（总超时不超过 `total_timeout_ms`，失败不阻断系统）。
pub fn acquire(total_timeout_ms: u64) -> Result<NetConfig, &'static str> {
    if !e1000::is_present() {
        return Err("no e1000 NIC");
    }
    if !e1000::link_up() {
        return Err("NIC link is down");
    }
    if !pit::is_healthy() {
        return Err("PIT timer degraded");
    }

    let mac = e1000::mac_addr();
    let mut total_deadline = NetDeadline::new(total_timeout_ms.max(200));
    let mut rx_buf = [0u8; udp::UDP_MAX_PAYLOAD];

    // 临时清空当前 IP 以确保 IPv4 层接收广播/未配置目的地址的 DHCP 响应
    net::clear_config();
    udp::clear_port(DHCP_CLIENT_PORT);

    let xid = ((cpu::rdtsc() as u32) ^ ((pit::ticks() as u32).wrapping_mul(0x9E37_79B9)) ^ 0x5645_584C)
        | 1;

    // 最多两轮 DISCOVER -> OFFER -> REQUEST -> ACK
    for _attempt in 0..2 {
        if total_deadline.expired() {
            break;
        }
        let rem_ms = total_deadline.remaining_ms();
        let phase_ms = (rem_ms / 2).clamp(250, 1000);

        send_dhcp_discover(xid, mac)?;

        // 等待来自服务端 67 端口的 DHCPOFFER
        let mut offer_deadline = NetDeadline::new(phase_ms);
        let mut offer: Option<(u32, DhcpReply)> = None;
        while !offer_deadline.expired() && !total_deadline.expired() {
            let wait_ms = offer_deadline
                .remaining_ms()
                .min(total_deadline.remaining_ms())
                .clamp(10, 200);
            if let Some((src_ip, src_port, n)) =
                udp::recv_for_port(DHCP_CLIENT_PORT, &mut rx_buf, wait_ms)
            {
                if src_port != DHCP_SERVER_PORT {
                    continue;
                }
                if let Some(r) = parse_dhcp_reply(&rx_buf[..n], xid, mac)
                    && r.msg_type == DHCP_MSG_OFFER
                {
                    offer = Some((src_ip, r));
                    break;
                }
            }
        }

        let Some((offer_src_ip, off)) = offer else {
            continue;
        };

        let server_id = if off.server_id != 0 {
            off.server_id
        } else if off.siaddr != 0 {
            off.siaddr
        } else {
            offer_src_ip
        };
        send_dhcp_request(xid, mac, off.yiaddr, server_id)?;

        // 等待来自选定服务端 67 端口的 DHCPACK（严格核验 yiaddr 与 server_id 一致）
        let mut ack_deadline = NetDeadline::new(phase_ms.min(total_deadline.remaining_ms().max(100)));
        while !ack_deadline.expired() && !total_deadline.expired() {
            let wait_ms = ack_deadline
                .remaining_ms()
                .min(total_deadline.remaining_ms())
                .clamp(10, 200);
            if let Some((src_ip, src_port, n)) =
                udp::recv_for_port(DHCP_CLIENT_PORT, &mut rx_buf, wait_ms)
            {
                if src_port != DHCP_SERVER_PORT {
                    continue;
                }
                if let Some(ack) = parse_dhcp_reply(&rx_buf[..n], xid, mac)
                    && ack.msg_type == DHCP_MSG_ACK
                {
                    if ack.yiaddr != off.yiaddr {
                        continue;
                    }
                    let ack_server = if ack.server_id != 0 {
                        ack.server_id
                    } else if ack.siaddr != 0 {
                        ack.siaddr
                    } else {
                        src_ip
                    };
                    if server_id != 0 && ack_server != 0 && ack_server != server_id {
                        continue;
                    }
                    let cfg = NetConfig {
                        ipv4_be: ack.yiaddr,
                        netmask_be: if ack.netmask != 0 {
                            ack.netmask
                        } else if off.netmask != 0 {
                            off.netmask
                        } else {
                            0xFFFF_FF00
                        },
                        gateway_be: if ack.gateway != 0 {
                            ack.gateway
                        } else {
                            off.gateway
                        },
                        dns_be: if ack.dns != 0 { ack.dns } else { off.dns },
                        configured: true,
                    };
                    net::set_config(cfg);
                    // 预热默认网关 ARP 缓存（最佳努力，不阻塞）
                    if cfg.gateway_be != 0 {
                        let _ = arp::resolve(cfg.gateway_be, 250);
                    }
                    return Ok(cfg);
                }
            }
        }
    }

    Err("DHCP timed out")
}
