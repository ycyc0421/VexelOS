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
use core::sync::atomic::{AtomicBool, Ordering};

use crate::arch::{self, cpu, pit};
use crate::drivers::e1000;
use crate::sched;
use crate::serial_println;
use crate::sync::IrqSpinLock;
use crate::sync::spinlock;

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

/// 标记当前 CPU 是否正处于 `net::poll()` 内部（防止 RX 回包 / RTO 重传递归重入 `net::poll()`）。
static IN_NET_POLL: AtomicBool = AtomicBool::new(false);

/// 返回当前是否正处于 `net::poll()` 执行栈内部。
#[inline]
pub fn is_in_net_poll() -> bool {
    IN_NET_POLL.load(Ordering::Acquire)
}

struct NetPollGuard;

impl Drop for NetPollGuard {
    #[inline]
    fn drop(&mut self) {
        IN_NET_POLL.store(false, Ordering::Release);
    }
}

/// PIT 停滞安全网络超时计时器：结合 100 Hz `pit::ticks()` 与有界 RDTSC/迭代停滞预算，
/// 即使 IRQ0 缺失或中断受阻也绝不死循环。
pub struct NetDeadline {
    start_tick: u64,
    max_ticks: u64,
    last_tick: u64,
    prev_tsc: u64,
    stall_tsc: u64,
    stall_iters: u64,
    max_stall_tsc: u64,
    max_stall_iters: u64,
}

impl NetDeadline {
    /// 单次 RDTSC 采样增量上限（过滤跨核 TSC 跳变）。
    const MAX_TSC_STEP: u64 = 10_000_000;
    /// 无新 PIT 滴答推进时的默认最大迭代停滞预算。
    const DEFAULT_MAX_STALL_ITERS: u64 = 200_000;

    /// 创建指定毫秒超时的 PIT 停滞安全截止计时器。
    pub fn new(timeout_ms: u64) -> Self {
        let max_ticks = (timeout_ms.max(10) + 9) / 10;
        Self::from_ticks(max_ticks)
    }

    /// 创建指定 PIT 滴答数（10 ms/tick）超时的停滞安全截止计时器。
    pub fn from_ticks(max_ticks: u64) -> Self {
        let now = pit::ticks();
        let tsc_per_tick = pit::tsc_per_tick().clamp(10_000_000, 100_000_000);
        // 连续 8 个 tick 等效周期无任何新 PIT 滴答即判定时钟停滞并干净超时
        let max_stall_tsc = tsc_per_tick.saturating_mul(8);
        Self {
            start_tick: now,
            max_ticks: max_ticks.max(1),
            last_tick: now,
            prev_tsc: cpu::rdtsc(),
            stall_tsc: 0,
            stall_iters: 0,
            max_stall_tsc,
            max_stall_iters: Self::DEFAULT_MAX_STALL_ITERS,
        }
    }

    /// 检查是否已超时或时钟/中断已退化（绝不死等）。
    pub fn expired(&mut self) -> bool {
        if !arch::are_interrupts_enabled() || spinlock::irq_disable_depth() > 0 {
            return true;
        }
        let now = pit::ticks();
        if now.saturating_sub(self.start_tick) >= self.max_ticks {
            return true;
        }
        if now != self.last_tick {
            self.last_tick = now;
            self.stall_iters = 0;
            self.stall_tsc = 0;
            self.prev_tsc = cpu::rdtsc();
            return false;
        }
        self.stall_iters = self.stall_iters.saturating_add(1);
        if self.stall_iters >= self.max_stall_iters {
            return true;
        }
        if (self.stall_iters & 0x1F) == 0 || sched::is_active() {
            let now_tsc = cpu::rdtsc();
            let step = now_tsc.saturating_sub(self.prev_tsc).min(Self::MAX_TSC_STEP);
            self.prev_tsc = now_tsc;
            self.stall_tsc = self.stall_tsc.saturating_add(step);
            if self.stall_tsc >= self.max_stall_tsc {
                return true;
            }
        }
        false
    }

    /// 返回按 PIT 滴答估算的剩余毫秒数。
    #[inline]
    pub fn remaining_ms(&self) -> u64 {
        let elapsed = pit::ticks().saturating_sub(self.start_tick);
        self.max_ticks.saturating_sub(elapsed).saturating_mul(10)
    }
}

/// 驱动网卡收包队列并运行 TCP RTO 重传定时器（带不可重入守卫杜绝递归栈溢出）。
pub fn poll() {
    if !e1000::is_present() {
        return;
    }
    if IN_NET_POLL
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let _guard = NetPollGuard;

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

/// 启动期初始化网络子系统：探测 Intel `e1000`，若链路 UP 且 PIT 健康则尝试一次轻量 DHCP（总超时 <= 2.2s，失败不阻断）。
pub fn init() {
    if !e1000::init() {
        return;
    }
    if !e1000::link_up() {
        serial_println!("[VexelOS] NET: e1000 link DOWN; skipping boot DHCP");
        return;
    }
    if !pit::is_healthy() {
        serial_println!("[VexelOS] NET: PIT timer degraded; skipping boot DHCP");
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
