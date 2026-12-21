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
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::arch::{self, cpu, pit};
use crate::drivers::e1000;
use crate::sched;
use crate::serial_println;
use crate::sync::{IrqSpinLock, RtMutex, spinlock};

/// 网络栈统一错误码。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetError {
    InvalidArg,
    NetUnreach,
    ConnReset,
    TimedOut,
    ConnRefused,
    NoSlots,
    #[allow(dead_code)]
    Interrupted,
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

/// M11 硬件 RX/Link 中断事件代际号（由 `e1000::on_irq()` 原子递增，用于无锁失唤醒检测）。
static NET_IRQ_EVENT_SEQ: AtomicU64 = AtomicU64::new(0);
/// 最多 4 个并发网络等待槽位（支持多核任务同时等待网络报文，IRQ 到达即时全部唤醒）。
static NET_WAITERS: [AtomicU32; 4] = [const { AtomicU32::new(sched::IO_WAITER_NONE) }; 4];

/// 读取当前网络硬件中断事件序号（供等待循环在 `net::poll()` 之前采样，防丢失唤醒）。
#[inline]
pub fn irq_event_seq() -> u64 {
    NET_IRQ_EVENT_SEQ.load(Ordering::SeqCst)
}

/// 供 `e1000::on_irq()` 上半部调用：推进网络中断事件代际号与 `EventPoll` 唤醒序列。
#[inline]
pub fn notify_rx_irq() {
    NET_IRQ_EVENT_SEQ.fetch_add(1, Ordering::SeqCst);
    crate::user::epoll::bump_wake_seq();
}

/// 供 `arch/idt.rs` 向量 `0x45` 在 `apic::eoi()` 之后调用：即时唤醒所有正在等待 RX/Link 与 `EventPoll` 的任务。
pub fn wake_rx_waiters() {
    for slot in &NET_WAITERS {
        sched::wake_io_waiter(slot);
    }
    crate::user::epoll::wake_waiters();
}

/// 中断驱动的网络事件等待原语：当 `e1000` 硬件中断启用、调度器活跃且开中断时，
/// 在 `NET_IRQ_EVENT_SEQ` 上按 Dekker 序原子休眠至多 `max_ticks` 个 PIT 滴答（硬件 RX IRQ 到达微秒级即时唤醒）；
/// 否则自动回退协作 `yield_now()` 或短自旋，严守 PIT 停滞安全与零死锁不变式。
pub fn wait_for_rx_or_timeout(seq_before: u64, max_ticks: u64) {
    if e1000::irq_enabled()
        && sched::is_active()
        && arch::are_interrupts_enabled()
        && spinlock::irq_disable_depth() == 0
    {
        if irq_event_seq() != seq_before {
            return;
        }
        let slot_idx = (sched::current_tid_lockfree() as usize) % NET_WAITERS.len();
        sched::sleep_on_waiter_if(&NET_WAITERS[slot_idx], max_ticks.clamp(1, 5), || {
            irq_event_seq() != seq_before
        });
        return;
    }
    if sched::is_active() {
        sched::yield_now();
    } else {
        for _ in 0..256 {
            core::hint::spin_loop();
        }
    }
}

/// 在网络等待循环中短暂让出 CPU（若 `e1000` 硬件中断启用且处于开中断任务上下文则中断睡眠等待 1 tick，否则协作 `yield_now` 或短自旋）。
#[inline]
pub fn wait_brief() {
    let seq = irq_event_seq();
    wait_for_rx_or_timeout(seq, 1);
}

/// 串行化可睡眠任务上下文 `net::poll()` 的纯叶级实时互斥锁（自带 PIP 优先级继承，内部仅获取叶级 `IrqSpinLock`，严格无环）。
static NET_POLL_LOCK: RtMutex<()> = RtMutex::new(());
/// 当前持有 `net::poll()` 轮询执行栈的任务 TID（无持有者时为 `sched::IO_WAITER_NONE = u32::MAX`，安全兼容早期启动与 `IDLE_TID = 0`）。
static NET_POLL_OWNER_TID: AtomicU32 = AtomicU32::new(sched::IO_WAITER_NONE);
/// 非睡眠上下文（如 `IF=0` 或 `idle` 核）并发偶遇轮询占线时的有界补扫标志。
static NET_POLL_RERUN: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "qemu-test")]
static TEST_FORCE_POLL_READY: AtomicBool = AtomicBool::new(false);

/// 返回当前任务自身是否正处于 `net::poll()` 执行栈内部（仅同任务递归重入返回 `true`，绝不跨核/跨任务误判）。
#[inline]
pub fn is_in_net_poll() -> bool {
    let cur = sched::current_tid_lockfree();
    cur != sched::IO_WAITER_NONE && NET_POLL_OWNER_TID.load(Ordering::Acquire) == cur
}

struct NetPollOwnerGuard;

impl Drop for NetPollOwnerGuard {
    #[inline]
    fn drop(&mut self) {
        NET_POLL_OWNER_TID.store(sched::IO_WAITER_NONE, Ordering::Release);
    }
}

#[inline]
fn can_sleep_for_net_poll(me: u32) -> bool {
    if !sched::is_active()
        || !arch::are_interrupts_enabled()
        || spinlock::irq_disable_depth() > 0
    {
        return false;
    }
    let pcpu = crate::arch::percpu::current();
    let is_idle = me == sched::IDLE_TID || me == pcpu.idle_tid.load(Ordering::Acquire);
    !is_idle && !pcpu.in_irq.load(Ordering::Acquire)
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

#[inline]
fn is_poll_ready() -> bool {
    if e1000::is_present() {
        return true;
    }
    #[cfg(feature = "qemu-test")]
    {
        TEST_FORCE_POLL_READY.load(Ordering::Acquire)
    }
    #[cfg(not(feature = "qemu-test"))]
    {
        false
    }
}

fn poll_core<F: FnOnce()>(hook: Option<F>) {
    let me = sched::current_tid_lockfree();
    // 1. 同任务执行栈递归重入：必须在获取 RtMutex 前无锁早退，防止自锁与递归栈溢出
    if me != sched::IO_WAITER_NONE && NET_POLL_OWNER_TID.load(Ordering::Acquire) == me {
        return;
    }

    // 2. 可睡眠任务上下文通过纯叶级 RtMutex 串行化（自带 PIP 提权，避免 EventPoll(timeout=0) 并发空手漏吸在途帧）；
    //    注意声明顺序：`_poll_mutex_guard` 先声明后释放，确保唤醒下一等待者前 `_owner_guard` 已清空 `NET_POLL_OWNER_TID`。
    let _poll_mutex_guard = if can_sleep_for_net_poll(me) {
        NET_POLL_LOCK.lock().ok()
    } else {
        None
    };

    let max_tries = if _poll_mutex_guard.is_some() {
        4096usize
    } else {
        1usize
    };
    let mut acquired = false;
    for attempt in 0..max_tries {
        if NET_POLL_OWNER_TID
            .compare_exchange(
                sched::IO_WAITER_NONE,
                me,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            acquired = true;
            break;
        }
        NET_POLL_RERUN.store(true, Ordering::SeqCst);
        if attempt + 1 < max_tries {
            if (attempt & 0x3F) == 0x3F {
                sched::yield_now();
            } else {
                core::hint::spin_loop();
            }
        }
    }
    if !acquired {
        return;
    }
    let _owner_guard = NetPollOwnerGuard;

    if let Some(f) = hook {
        f();
    }

    if !e1000::is_present() {
        NET_POLL_RERUN.store(false, Ordering::SeqCst);
        return;
    }

    for _pass in 0..2usize {
        NET_POLL_RERUN.store(false, Ordering::SeqCst);
        let rx_cnt = e1000::poll_rx(|raw| {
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
        if rx_cnt > 0 {
            notify_rx_irq();
            wake_rx_waiters();
        }
        if !NET_POLL_RERUN.load(Ordering::SeqCst) {
            break;
        }
    }
}

/// 驱动网卡收包队列并运行 TCP RTO 重传定时器（带每任务重入识别、FIFO 单轮询者串行化与有界补扫）。
pub fn poll() {
    if !is_poll_ready() {
        return;
    }
    poll_core::<fn()>(None);
}

/// 若网卡就绪则非阻塞轮询一轮（供 Shell 主循环后台响应 ARP/ICMP 使用）。
#[inline]
pub fn poll_if_ready() {
    if is_poll_ready() {
        poll();
    }
}

/// 仅限 `qemu-test`：在真实 `net::poll()` 持有 `NET_POLL_LOCK` 与 `NET_POLL_OWNER_TID` 临界区内执行白盒钩子。
#[cfg(feature = "qemu-test")]
pub fn debug_poll_with_hook<F: FnOnce()>(hook: F) {
    poll_core(Some(hook));
}

/// 仅限 `qemu-test`：在 `-net none` 冒烟模式下临时启用 `poll_if_ready()` 进入轮询序列化路径。
#[cfg(feature = "qemu-test")]
pub fn debug_set_force_poll_ready(enable: bool) {
    TEST_FORCE_POLL_READY.store(enable, Ordering::Release);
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
#[cfg_attr(not(feature = "qemu-test"), allow(dead_code))]
pub fn ping(ipv4_be: u32, timeout_ms: u64) -> Result<u64, &'static str> {
    icmp::ping(ipv4_be, timeout_ms)
}

/// 解析域名或 IPv4 字面量。
pub fn resolve(host: &str, timeout_ms: u64) -> Result<u32, NetError> {
    dns::resolve(host, timeout_ms)
}
