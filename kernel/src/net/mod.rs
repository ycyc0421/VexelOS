//! VexelOS M8a 纯原生 L2–L4 TCP/IP 网络协议栈（零第三方 Crate、纯整数零浮点）。
//!
//! 分层模块：
//! - [`eth`]：Ethernet II 帧解析与构造（`0x0800` IPv4 / `0x0806` ARP）；
//! - [`arp`]：ARP Request/Reply 与 16 槽位缓存表；
//! - [`ipv4`]：IPv4 报头解析/封装、RFC 1071 16-bit 校验和与本地子网/默认网关下一跳路由；
//! - [`icmp`]：ICMP Echo Request/Reply（被动回 ping 与主动 [`ping`] 测 RTT）；
//! - [`udp`]：精简 UDP 收发与固定静态收件箱；
//! - [`dhcp`]：DHCPv4 客户端（`DISCOVER -> OFFER -> REQUEST -> ACK`）；
//! - [`dns`]：UDP DNS A 记录解析（含压缩指针安全跳数上限）；
//! - [`tcp`]：RFC 9293 客户端状态机（固定 16 槽位、16 KiB RX 环 + 4 KiB TX 重传缓冲、零堆泄漏）。

pub mod arp;
pub mod dhcp;
pub mod dns;
pub mod eth;
pub mod icmp;
pub mod ipv4;
pub mod tcp;
pub mod udp;

use core::fmt;

use crate::drivers::e1000;
use crate::sched;
use crate::serial_println;
use crate::sync::IrqSpinLock;

/// 网络栈统一错误码。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetError {
    InvalidArg,
    NetUnreach,
    ConnReset,
    TimedOut,
    ConnRefused,
    NoSlots,
}

/// 当前接口 IPv4 网络配置（所有 IP 字段采用大端语义数值 `u32::from_be_bytes([a, b, c, d])`）。
#[derive(Clone, Copy, Debug, Default)]
pub struct NetConfig {
    pub ipv4_be: u32,
    pub netmask_be: u32,
    pub gateway_be: u32,
    pub dns_be: u32,
    pub configured: bool,
}

static NET_CONFIG: IrqSpinLock<NetConfig> = IrqSpinLock::new(NetConfig {
    ipv4_be: 0,
    netmask_be: 0,
    gateway_be: 0,
    dns_be: 0,
    configured: false,
});

/// 格式化大端数值 IPv4（如 `0x0A00_020F` -> `10.0.2.15`）的辅助包装类型。
#[derive(Clone, Copy, Debug)]
pub struct Ipv4Fmt(pub u32);

impl fmt::Display for Ipv4Fmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d] = self.0.to_be_bytes();
        write!(f, "{}.{}.{}.{}", a, b, c, d)
    }
}

/// 解析点分十进制 IPv4 字符串为大端数值 `u32`（`u32::from_be_bytes([a, b, c, d])`）。
pub fn parse_ipv4(s: &str) -> Option<u32> {
    let mut parts = s.trim().split('.');
    let mut octets = [0u8; 4];
    for slot in &mut octets {
        let seg = parts.next()?;
        if seg.is_empty() || seg.len() > 3 || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let val: u16 = seg.parse().ok()?;
        if val > 255 {
            return None;
        }
        *slot = val as u8;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(u32::from_be_bytes(octets))
}

/// 读取当前全局网络配置快照。
#[inline]
pub fn config() -> NetConfig {
    *NET_CONFIG.lock()
}

/// 更新当前全局网络配置。
pub fn set_config(cfg: NetConfig) {
    *NET_CONFIG.lock() = cfg;
}

/// 清空当前全局网络配置（用于重新发起 DHCP 前的状态重置）。
pub fn clear_config() {
    *NET_CONFIG.lock() = NetConfig::default();
}

/// 在网络等待循环中短暂让出 CPU（若调度器已激活则协作 `yield_now`，否则短自旋）。
#[inline]
pub fn wait_brief() {
    if sched::is_active() {
        sched::yield_now();
    } else {
        for _ in 0..256 {
            core::hint::spin_loop();
        }
    }
}

/// 驱动网卡收包队列并运行 TCP RTO 重传定时器。
pub fn poll() {
    if !e1000::is_present() {
        return;
    }
    e1000::poll_rx(|raw| {
        let Some(frame) = eth::parse(raw) else {
            return;
        };
        let my_mac = e1000::mac_addr();
        if frame.dst_mac != my_mac && frame.dst_mac != eth::BROADCAST_MAC {
            return;
        }
        match frame.ethertype {
            eth::ETHERTYPE_ARP => arp::handle_rx(frame.payload),
            eth::ETHERTYPE_IPV4 => ipv4::handle_rx(frame.src_mac, frame.payload),
            _ => {}
        }
    });
    tcp::poll_timers();
}

/// 若网卡就绪则非阻塞轮询一轮（供 Shell 主循环后台响应 ARP/ICMP 使用）。
#[inline]
pub fn poll_if_ready() {
    if e1000::is_present() {
        poll();
    }
}

/// 启动期初始化网络子系统：探测 Intel `e1000`，若链路 UP 则尝试一次轻量 DHCP（总超时 <= 2.2s，失败不阻断）。
pub fn init() {
    if !e1000::init() {
        return;
    }
    if !e1000::link_up() {
        serial_println!("[VexelOS] NET: e1000 link DOWN; skipping boot DHCP");
        return;
    }
    match dhcp::acquire(2200) {
        Ok(cfg) => {
            serial_println!(
                "[VexelOS] NET: DHCP ok ip={} mask={} gw={} dns={}",
                Ipv4Fmt(cfg.ipv4_be),
                Ipv4Fmt(cfg.netmask_be),
                Ipv4Fmt(cfg.gateway_be),
                Ipv4Fmt(cfg.dns_be),
            );
        }
        Err(reason) => {
            serial_println!(
                "[VexelOS] NET: boot DHCP skipped/failed ({}); run 'net dhcp' in shell to retry",
                reason
            );
        }
    }
}

/// 主动发起 ICMP Echo Request 测试往返 RTT（毫秒）。
pub fn ping(ipv4_be: u32, timeout_ms: u64) -> Result<u64, &'static str> {
    icmp::ping(ipv4_be, timeout_ms)
}

/// 解析域名或 IPv4 字面量。
pub fn resolve(host: &str, timeout_ms: u64) -> Result<u32, NetError> {
    dns::resolve(host, timeout_ms)
}
