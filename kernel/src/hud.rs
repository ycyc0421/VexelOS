//! VexelOS M4 克制式 4 面板 GOP 实时内核遥测 HUD (`F1`–`F4` / `hud <1..4|off>`)。
//!
//! 工程原则：
//! - 零花哨动画、零复杂窗口系统、100% 面向操作系统核心原理的实时遥测；
//! - 绝不修改 M1–M3 内核语义，完全只读消费现有遥测快照与零堆分配环形缓冲区；
//! - 帧缓冲绘制与提交全程运行于开中断 (`IF=1`) 任务态 [`console::render_hud`]，
//!   绝不在持有 `IrqSpinLock` 时刷屏，保证 PIT 100 Hz 与 PS/2 IRQ1 零丢中断；
//! - 默认适配 1280×800 GOP，且严格通过安全边界与宽度裁剪优雅兼容 1024×768 / 800×600 VMware 分辨率。

use alloc::vec::Vec;
use core::fmt::Arguments;

use crate::arch::{cpu, idt, pit};
use crate::console::{self, HUD_MIN_HEIGHT, HUD_MIN_WIDTH, HudSurface};
use crate::drivers::ps2::{self, KeyEvent};
use crate::fb::Color;
use crate::font::FONT_WIDTH;
use crate::fs::btrfs::BtrfsSubvolInfo;
use crate::agent::checkout::{self, CheckoutTelemetry};
use crate::fs::page_cache::{self, CachePolicy, PageCacheStats};
use crate::fs::vfs::{self, MountInfo};
use crate::fs;
use crate::mm::addr::{
    HUD_HUGE_DEMO_VA, PAGE_SIZE_4K, PhysAddr, VirtAddr, hhdm_offset,
};
use crate::mm::address_space;
use crate::mm::buddy::{self, BuddyStats, NUM_ORDERS, ORDER_2M};
use crate::mm::slub::{self, SlubSnapshot};
use crate::mm::vma::{self, VmaArea};
use crate::mm::vmm::{self, PageFlags, PageSize, PageWalkResult};
use crate::sched;
use crate::verify::sched_demo::{self as demo, PipTrialResult};
use crate::sched::task::{TaskSnapshot, TaskState, Tid};
use crate::sched::trace::{self, SchedEvent, SchedPolicy, SchedReason};
use crate::sched::{CpuSchedSnapshot, SchedStatus};
use crate::user::cap::{self, AuditEventKind, AuditStats, CapAuditEvent};

// ============================================================================
// 统一深石板克制配色方案（与 console.rs 保持视觉一致，高对比度无杂讯）
// ============================================================================

const BG_CANVAS: Color = Color::rgb(11, 17, 32);
const BG_HEADER: Color = Color::rgb(18, 30, 54);
const BG_CARD: Color = Color::rgb(15, 23, 42);
const BG_CARD_HDR: Color = Color::rgb(22, 35, 62);
const BG_TRACK: Color = Color::rgb(30, 41, 59);
const BG_TAB_ACTIVE: Color = Color::rgb(14, 116, 144);
const BG_TAB_IDLE: Color = Color::rgb(24, 38, 66);
const BG_BADGE_OFF: Color = Color::rgb(24, 34, 54);

const BORDER_CARD: Color = Color::rgb(42, 66, 104);
const BORDER_ACCENT: Color = Color::rgb(56, 189, 248);

const FG_BRIGHT: Color = Color::rgb(248, 250, 252);
const FG_PRIMARY: Color = Color::rgb(226, 232, 240);
const FG_MUTED: Color = Color::rgb(148, 163, 184);
const FG_DIM: Color = Color::rgb(100, 116, 139);

const ACCENT_CYAN: Color = Color::rgb(56, 189, 248);
const ACCENT_GREEN: Color = Color::rgb(52, 211, 153);
const ACCENT_AMBER: Color = Color::rgb(251, 191, 36);
const ACCENT_RED: Color = Color::rgb(248, 113, 113);
const ACCENT_BLUE: Color = Color::rgb(96, 165, 250);
const ACCENT_VIOLET: Color = Color::rgb(192, 132, 252);
const ACCENT_TEAL: Color = Color::rgb(45, 212, 191);

const GANTT_PALETTE: [Color; 6] = [
    ACCENT_CYAN,
    ACCENT_GREEN,
    ACCENT_AMBER,
    ACCENT_VIOLET,
    ACCENT_BLUE,
    ACCENT_RED,
];

/// HUD 刷新周期（20 ticks = 200 ms ≈ 5 Hz）。
#[cfg_attr(feature = "qemu-test", allow(dead_code))]
pub const HUD_REFRESH_TICKS: u64 = 20;
/// F3 面板 `[P]` Mars Pathfinder PIP 现场对比触发冷却周期（30 ticks = 300 ms），防止长按连发阻塞退出。
#[cfg_attr(feature = "qemu-test", allow(dead_code))]
const HUD_PIP_COOLDOWN_TICKS: u64 = 30;

/// 4 个核心操作系统遥测面板枚举。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HudPanel {
    /// F1: Linux Buddy (Order 0..10) + Linux SLUB (`kmalloc-16..2048`)
    Memory = 1,
    /// F2: x86_64 4-Level/3-Level `walk_va` + VMA + Demand/CoW `#PF` & 2M Splits
    Vmm = 2,
    /// F3: EEVDF / MLFQ / RR Trace Gantt Chart + Live Task Table + Mars Pathfinder PIP
    Sched = 3,
    /// F4: Page Cache (LRU/Clock) + VFS/ext4/Btrfs Subvolumes + Capsicum Security Audit
    FsSec = 4,
}

impl HudPanel {
    pub const fn from_num(n: u8) -> Option<Self> {
        match n {
            1 => Some(Self::Memory),
            2 => Some(Self::Vmm),
            3 => Some(Self::Sched),
            4 => Some(Self::FsSec),
            _ => None,
        }
    }

    pub const fn key_label(self) -> &'static str {
        match self {
            Self::Memory => "F1:Memory",
            Self::Vmm => "F2:VMM/PT",
            Self::Sched => "F3:Sched/PIP",
            Self::FsSec => "F4:FS/Audit",
        }
    }

    pub const fn key_label_compact(self) -> &'static str {
        match self {
            Self::Memory => "F1:Mem",
            Self::Vmm => "F2:VMM",
            Self::Sched => "F3:Sched",
            Self::FsSec => "F4:FS",
        }
    }

    pub const fn footer_hint(self) -> &'static str {
        match self {
            Self::Memory => "[F1-F4] Switch Panel  |  [Esc/F5/q] Return to vexel> Shell",
            Self::Vmm => "[Space/Tab] Cycle Preset VA  |  [F1-F4] Switch Panel  |  [Esc/F5/q] Exit HUD",
            Self::Sched => "[1] RR  [2] MLFQ  [3] EEVDF  |  [P] Run Mars Pathfinder PIP  |  [Esc/F5/q] Exit",
            Self::FsSec => "[C] Toggle Page Cache (LRU/Clock)  |  [F1-F4] Switch Panel  |  [Esc/F5/q] Exit",
        }
    }

    pub const fn footer_hint_compact(self) -> &'static str {
        match self {
            Self::Memory => "[F1-F4] Panel | [Esc/q] Exit",
            Self::Vmm => "[Spc] VA | [F1-F4] Panel | [Esc/q] Exit",
            Self::Sched => "[1/2/3] Pol | [P] PIP | [Esc/q] Exit",
            Self::FsSec => "[C] LRU/Clk | [F1-F4] Panel | [Esc/q] Exit",
        }
    }
}

/// F2 面板预设检查虚拟地址分类。
const VMM_PRESET_COUNT: usize = 5;

#[derive(Clone, Copy)]
struct VaPreset {
    short_label: &'static str,
    full_label: &'static str,
    va: u64,
}

/// F3 面板最近一次 Mars Pathfinder PIP 对比实测记录。
#[derive(Clone, Copy, Debug)]
struct PipCompareRecord {
    off: PipTrialResult,
    on: PipTrialResult,
    policy: SchedPolicy,
}

/// HUD 按键处理结果：将退出事件与 `CONSOLE` 锁内原子采样的后台写入脏标记一起返回给 Shell。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "qemu-test", allow(dead_code))]
pub enum HudKeyOutcome {
    StayActive,
    Exited { console_dirty: bool },
}

/// M4 HUD 控制器（由交互式 Shell 持有，单任务上下文管理，无跨核竞态）。
pub struct HudController {
    active_panel: Option<HudPanel>,
    kernel_virt_base: u64,
    vmm_preset_idx: usize,
    huge_demo_pa: Option<PhysAddr>,
    last_pip: Option<PipCompareRecord>,
    last_pip_err: Option<&'static str>,
    last_pip_tick: u64,
    last_render_tick: u64,
}

impl HudController {
    pub const fn new(kernel_virt_base: u64) -> Self {
        Self {
            active_panel: None,
            kernel_virt_base,
            vmm_preset_idx: 0,
            huge_demo_pa: None,
            last_pip: None,
            last_pip_err: None,
            last_pip_tick: 0,
            last_render_tick: 0,
        }
    }

    #[inline]
    #[cfg_attr(feature = "qemu-test", allow(dead_code))]
    pub fn is_active(&self) -> bool {
        self.active_panel.is_some()
    }

    /// 切换并激活指定 HUD 面板，立即同步渲染一帧。
    ///
    /// 若无 GOP 帧缓冲、无控制台后备缓冲、无独立 HUD 双缓冲或视口小于 `640x400`，直接返回 `Err` 且绝不进入隐形模态 HUD。
    pub fn open(&mut self, panel: HudPanel) -> Result<(bool, bool, bool), &'static str> {
        let was_active = self.active_panel.is_some();
        if !was_active {
            console::enter_hud()?;
        }
        self.active_panel = Some(panel);
        if panel == HudPanel::Vmm {
            self.ensure_huge_demo_mapped();
        } else {
            self.release_huge_demo();
        }
        Ok(self.render_now())
    }

    /// 退出 HUD 并零闪烁恢复 `vexel>` 控制台与释放临时 2 MiB 演示页；
    /// 返回 `console::exit_hud()` 在 `CONSOLE` 锁内原子判定的后台写入脏标记，并保持 `active_panel` 与 `HUD_ACTIVE` 严格同步。
    pub fn close(&mut self) -> bool {
        self.release_huge_demo();
        if self.active_panel.is_some() {
            let dirty = console::exit_hud();
            if !console::is_hud_active() {
                self.active_panel = None;
            }
            dirty
        } else if console::is_hud_active() {
            console::exit_hud()
        } else {
            false
        }
    }

    /// 在 F2 视图激活时切换至指定预设索引（供冒烟测试或按键调用）。
    #[cfg_attr(not(feature = "qemu-test"), allow(dead_code))]
    pub fn set_vmm_preset(&mut self, idx: usize) {
        self.vmm_preset_idx = idx % VMM_PRESET_COUNT;
    }

    /// 以 ~5 Hz 周期检查是否需要刷新当前 HUD 画面。
    #[cfg_attr(feature = "qemu-test", allow(dead_code))]
    pub fn maybe_refresh(&mut self, now_tick: u64) {
        if self.active_panel.is_none() {
            return;
        }
        if now_tick.saturating_sub(self.last_render_tick) >= HUD_REFRESH_TICKS {
            let _ = self.render_now();
        }
    }

    /// 交互式 HUD 退出收敛点：关闭面板并恢复控制台后，同步排空退出时刻及之前已入队的全部残留 PS/2 事件，
    /// 防止排在退出键前的历史按键或当下批次 HUD 事件回流进 `shell::readline`。
    #[cfg_attr(feature = "qemu-test", allow(dead_code))]
    fn exit_interactive(&mut self) -> HudKeyOutcome {
        let console_dirty = self.close();
        ps2::drain_pending_events();
        HudKeyOutcome::Exited { console_dirty }
    }

    /// 处理 HUD 前台模式下的键盘事件（带长按自动重复过滤、退出清队与 `P` 冷却防抖）。
    #[cfg_attr(feature = "qemu-test", allow(dead_code))]
    pub fn handle_key_ex(&mut self, ev: KeyEvent, is_repeat: bool) -> HudKeyOutcome {
        let Some(panel) = self.active_panel else {
            return HudKeyOutcome::Exited {
                console_dirty: false,
            };
        };

        // 模态 HUD 内所有快捷键均为离散状态切换/动作触发，直接忽略长按自动重复防止事件积压
        if is_repeat {
            return HudKeyOutcome::StayActive;
        }

        match ev {
            KeyEvent::Escape | KeyEvent::Function(5) => self.exit_interactive(),
            KeyEvent::Char('q') | KeyEvent::Char('Q') => self.exit_interactive(),
            KeyEvent::Function(n @ 1..=4) => {
                if let Some(target) = HudPanel::from_num(n) {
                    let _ = self.open(target);
                }
                HudKeyOutcome::StayActive
            }
            KeyEvent::Char(' ') | KeyEvent::Char('\t') if panel == HudPanel::Vmm => {
                self.vmm_preset_idx = (self.vmm_preset_idx + 1) % VMM_PRESET_COUNT;
                let _ = self.render_now();
                HudKeyOutcome::StayActive
            }
            KeyEvent::Char('1') if panel == HudPanel::Sched => {
                let _ = sched::set_policy(SchedPolicy::Rr);
                let _ = self.render_now();
                HudKeyOutcome::StayActive
            }
            KeyEvent::Char('2') if panel == HudPanel::Sched => {
                let _ = sched::set_policy(SchedPolicy::Mlfq);
                let _ = self.render_now();
                HudKeyOutcome::StayActive
            }
            KeyEvent::Char('3') if panel == HudPanel::Sched => {
                let _ = sched::set_policy(SchedPolicy::Eevdf);
                let _ = self.render_now();
                HudKeyOutcome::StayActive
            }
            KeyEvent::Char('p') | KeyEvent::Char('P') if panel == HudPanel::Sched => {
                let now = pit::ticks();
                if self.last_pip_tick != 0
                    && now.saturating_sub(self.last_pip_tick) < HUD_PIP_COOLDOWN_TICKS
                {
                    return HudKeyOutcome::StayActive;
                }
                if !pit::is_calibrated() {
                    self.last_pip_err = Some("PIT 100Hz unavailable");
                    let _ = self.render_now();
                    return HudKeyOutcome::StayActive;
                }
                let policy = sched::current_policy();
                match demo::run_pip_trial(false) {
                    Ok(off) => {
                        // 在两轮试验间隙原子检查退出键（Esc/F5/q），命中则同步清排全部积压事件并立即退出 HUD
                        if ps2::consume_hud_exit_pending() {
                            self.last_pip_tick = pit::ticks();
                            return self.exit_interactive();
                        }
                        match demo::run_pip_trial(true) {
                            Ok(on) => {
                                self.last_pip = Some(PipCompareRecord { off, on, policy });
                                self.last_pip_err = None;
                            }
                            Err(e) => {
                                self.last_pip_err = Some(e);
                            }
                        }
                    }
                    Err(e) => {
                        self.last_pip_err = Some(e);
                    }
                }
                self.last_pip_tick = pit::ticks();
                // 若在第二轮试验期间按下退出键，同样立即退出并排空全部残留 PS/2 事件
                if ps2::consume_hud_exit_pending() {
                    return self.exit_interactive();
                }
                ps2::discard_pending_char_ci('p');
                let _ = self.render_now();
                HudKeyOutcome::StayActive
            }
            KeyEvent::Char('c') | KeyEvent::Char('C') if panel == HudPanel::FsSec => {
                let next = match page_cache::current_policy() {
                    CachePolicy::Lru => CachePolicy::Clock,
                    CachePolicy::Clock => CachePolicy::Lru,
                };
                page_cache::set_policy(next);
                let _ = self.render_now();
                HudKeyOutcome::StayActive
            }
            _ => HudKeyOutcome::StayActive,
        }
    }

    fn ensure_huge_demo_mapped(&mut self) {
        if self.huge_demo_pa.is_some() {
            return;
        }
        let Some(pa) = buddy::alloc_order(ORDER_2M) else {
            return;
        };
        let rw_nx = PageFlags::PRESENT | PageFlags::WRITABLE | PageFlags::NO_EXECUTE;
        if vmm::map_2m(VirtAddr::new(HUD_HUGE_DEMO_VA), pa, rw_nx).is_ok() {
            self.huge_demo_pa = Some(pa);
        } else {
            buddy::free_order(pa, ORDER_2M);
        }
    }

    fn release_huge_demo(&mut self) {
        if let Some(pa) = self.huge_demo_pa.take() {
            let _ = vmm::unmap_2m(VirtAddr::new(HUD_HUGE_DEMO_VA));
            buddy::free_order(pa, ORDER_2M);
        }
    }

    fn build_vmm_presets(&self) -> [VaPreset; VMM_PRESET_COUNT] {
        let guard_va = vmm::ist1_guard_va().as_u64();
        let stack_va = guard_va.saturating_add(PAGE_SIZE_4K);
        let hhdm_probe = hhdm_offset().saturating_add(0x0020_0000);
        [
            VaPreset {
                short_label: "Kernel .text",
                full_label: "Kernel Higher-Half .text (4 KiB RX)",
                va: self.kernel_virt_base,
            },
            VaPreset {
                short_label: "2M HugeDemo",
                full_label: "2 MiB Huge-Page Demo VA (3-Level PS=1)",
                va: HUD_HUGE_DEMO_VA,
            },
            VaPreset {
                short_label: "HHDM Direct",
                full_label: "Limine HHDM Direct Phys Map (+2 MiB)",
                va: hhdm_probe,
            },
            VaPreset {
                short_label: "IST1 Stack",
                full_label: "IST1 #DF Guarded Stack Page (4 KiB RW+NX)",
                va: stack_va,
            },
            VaPreset {
                short_label: "IST1 Guard",
                full_label: "IST1 #DF Unmapped Guard Page (Trap)",
                va: guard_va,
            },
        ]
    }

    /// 采集当前面板只读快照并在开中断任务态下渲染一帧。
    ///
    /// 注意：所有内核子系统快照均在获取 `CONSOLE` 锁之前采集完成，严格杜绝锁序环！
    pub fn render_now(&mut self) -> (bool, bool, bool) {
        let Some(panel) = self.active_panel else {
            return (false, false, crate::arch::are_interrupts_enabled());
        };
        self.last_render_tick = pit::ticks();

        // 公共顶栏快照（全部在 CONSOLE 锁外采集）
        let ticks = pit::ticks();
        let buddy_st = buddy::stats();
        let cpu_st = cpu::active_state();
        let header = HeaderSnap {
            panel,
            ticks,
            used_mib: buddy_st.used_mib(),
            total_mib: buddy_st.total_mib(),
            policy_name: if sched::is_active() {
                sched::current_policy().short_name()
            } else {
                "BOOT"
            },
        };

        match panel {
            HudPanel::Memory => {
                let slub_snap = slub::snapshot();
                let (zpages, _) = buddy::zero_on_free_stats();
                let wt_tel = checkout::telemetry();
                let ai_mm = AiMemSnap {
                    active_quotas: address_space::active_quota_sandboxes(),
                    quota_hits: address_space::sandbox_quota_enforced_count(),
                    zero_on_free_pages: zpages,
                    cow_2m_splits: vmm::cow_2m_split_count(),
                    wt_mem_pages: wt_tel.mem_tier_pages,
                };
                console::render_hud(|fb| {
                    draw_frame_chrome(fb, &header);
                    draw_panel_memory(fb, &buddy_st, &slub_snap, &ai_mm);
                })
            }
            HudPanel::Vmm => {
                let presets = self.build_vmm_presets();
                let sel_idx = self.vmm_preset_idx % VMM_PRESET_COUNT;
                let walk = vmm::walk_va(VirtAddr::new(presets[sel_idx].va));
                let vmas = vma::snapshot();
                let vmm_snap = VmmSnap {
                    presets,
                    sel_idx,
                    walk,
                    vmas,
                    demand_pf: idt::demand_fault_count(),
                    cow_pf: address_space::cow_fault_count(),
                    splits_2m: vmm::split_2m_count(),
                    pml4_phys: vmm::active_pml4_phys().as_u64(),
                    nx_on: cpu_st.nxe_enabled,
                    pcid_on: cpu_st.pcide_enabled,
                    smep_on: cpu_st.smep_enabled,
                };
                console::render_hud(|fb| {
                    draw_frame_chrome(fb, &header);
                    draw_panel_vmm(fb, &vmm_snap);
                })
            }
            HudPanel::Sched => {
                let st = sched::status();
                let tasks = sched::task_snapshots();
                let cpus = sched::cpu_snapshots();
                let events = trace::snapshot_recent(512);
                // 全部开关切片过滤、泳道归并与时间轴范围均在 CONSOLE 锁外预采集完成（锁内零堆分配）
                let gantt = GanttPrep::from_events(&events);
                let pip = self.last_pip;
                let pip_err = self.last_pip_err;
                console::render_hud(|fb| {
                    draw_frame_chrome(fb, &header);
                    draw_panel_sched(fb, &st, &tasks, &cpus, &gantt, pip, pip_err);
                })
            }
            HudPanel::FsSec => {
                let pc = page_cache::stats();
                let mounts = vfs::list_mounts();
                let (btrfs_nodes, btrfs_crc, btrfs_subvols) = match fs::mounted_btrfs() {
                    Some(b) => {
                        let info = b.volume_info();
                        (info.verified_nodes, info.sb_crc32c, b.subvols().to_vec())
                    }
                    None => (0, 0, Vec::new()),
                };
                let audit_st = cap::audit_stats();
                let audit_events = cap::audit_snapshot();
                let wt = checkout::telemetry();
                let fs_snap = FsSecSnap {
                    pc,
                    mounts,
                    btrfs_nodes,
                    btrfs_crc,
                    btrfs_subvols,
                    audit_st,
                    audit_events,
                    wt,
                };
                console::render_hud(|fb| {
                    draw_frame_chrome(fb, &header);
                    draw_panel_fs_sec(fb, &fs_snap);
                })
            }
        }
    }
}

impl Drop for HudController {
    fn drop(&mut self) {
        self.close();
    }
}

struct HeaderSnap {
    panel: HudPanel,
    ticks: u64,
    used_mib: usize,
    total_mib: usize,
    policy_name: &'static str,
}

struct VmmSnap {
    presets: [VaPreset; VMM_PRESET_COUNT],
    sel_idx: usize,
    walk: PageWalkResult,
    vmas: Vec<VmaArea>,
    demand_pf: u64,
    cow_pf: u64,
    splits_2m: u64,
    pml4_phys: u64,
    nx_on: bool,
    pcid_on: bool,
    smep_on: bool,
}

struct AiMemSnap {
    active_quotas: u64,
    quota_hits: u64,
    zero_on_free_pages: u64,
    cow_2m_splits: u64,
    wt_mem_pages: usize,
}

struct FsSecSnap {
    pc: PageCacheStats,
    mounts: Vec<MountInfo>,
    btrfs_nodes: u64,
    btrfs_crc: u32,
    btrfs_subvols: Vec<BtrfsSubvolInfo>,
    audit_st: AuditStats,
    audit_events: Vec<CapAuditEvent>,
    wt: CheckoutTelemetry,
}

/// 锁外预采集的调度器统一单调 TSC 甘特图数据（供 `draw_gantt_body` 零堆分配渲染）。
struct GanttPrep {
    total_events: usize,
    switches: Vec<SchedEvent>,
    markers: Vec<SchedEvent>,
    lane_tids: [Tid; 6],
    lane_count: usize,
    t_min: u64,
    t_max: u64,
}

impl GanttPrep {
    fn from_events(events: &[SchedEvent]) -> Self {
        // 定位包含最近 160 次 CPU 切换事件的统一原始窗口起点，随后对同一窗口内的全部事件
        // （CPU switch 切片 + PIP/Boost 标记）执行单趟单调 TSC 归一并提取唯一精确 `(t_min, t_max)`，
        // 彻底消除切片与标记采用两套局部边界导致的时间轴错位。
        let mut switch_indices: Vec<usize> = Vec::new();
        for (i, ev) in events.iter().enumerate() {
            if ev.is_switch {
                switch_indices.push(i);
            }
        }
        let window_start = if switch_indices.len() > 160 {
            switch_indices[switch_indices.len() - 160]
        } else {
            switch_indices.first().copied().unwrap_or(events.len())
        };

        let mut switches: Vec<SchedEvent> = Vec::with_capacity(switch_indices.len().min(160));
        let mut markers: Vec<SchedEvent> = Vec::new();
        let mut mono_tsc = 0u64;
        let mut has_any = false;
        let mut t_min = u64::MAX;
        let mut t_max = 0u64;

        for &ev in &events[window_start..] {
            let mut fixed = ev;
            if has_any && fixed.tsc < mono_tsc {
                fixed.tsc = mono_tsc;
            }
            mono_tsc = fixed.tsc;
            has_any = true;

            if fixed.is_switch {
                t_min = t_min.min(fixed.tsc);
                t_max = t_max.max(fixed.tsc);
                switches.push(fixed);
            }
            if matches!(
                fixed.reason,
                SchedReason::PipInherit | SchedReason::PipRestore | SchedReason::Boost
            ) {
                t_min = t_min.min(fixed.tsc);
                t_max = t_max.max(fixed.tsc);
                markers.push(fixed);
            }
        }

        if has_any && t_min != u64::MAX {
            // 将窗口尾部的最新单调时间戳纳入统一上界，使最后一片运行区间与尾部标记精确对齐
            t_max = t_max.max(mono_tsc).max(t_min.saturating_add(1));
        } else {
            t_min = 0;
            t_max = 1;
        }

        let mut lane_tids: [Tid; 6] = [0; 6];
        let mut lane_count = 0usize;
        for ev in switches.iter().rev() {
            let tid = ev.to_tid;
            if !lane_tids[..lane_count].contains(&tid) && lane_count < 6 {
                lane_tids[lane_count] = tid;
                lane_count += 1;
            }
        }
        lane_tids[..lane_count].sort_unstable();

        Self {
            total_events: events.len(),
            switches,
            markers,
            lane_tids,
            lane_count,
            t_min,
            t_max,
        }
    }
}

// ============================================================================
// 公共绘图原语与外框（顶部导航栏 + 底部快捷键提示条）
// ============================================================================

const TOP_BAR_H: usize = 36;
const FOOTER_H: usize = 26;

fn draw_card(
    fb: &mut HudSurface<'_>,
    x: usize,
    y: usize,
    w: usize,
    h: usize,
    title: &str,
    right_tag: Option<Arguments<'_>>,
) {
    if w < 16 || h < 28 {
        return;
    }
    fb.fill_rect(x, y, w, h, BG_CARD);
    fb.fill_rect(x + 1, y + 1, w.saturating_sub(2), 24, BG_CARD_HDR);
    fb.draw_hline(x + 1, y + 25, w.saturating_sub(2), BORDER_CARD);
    fb.draw_rect_outline(x, y, w, h, BORDER_CARD);
    fb.fill_rect(x, y, 3, 25, ACCENT_CYAN);
    fb.draw_str_clipped(
        x + 10,
        y + 5,
        w.saturating_sub(20),
        title,
        FG_BRIGHT,
        Some(BG_CARD_HDR),
    );
    if let Some(args) = right_tag {
        // 右侧标注固定位于卡片右半区，绝不覆盖左侧标题
        let title_px = (title.len() + 2) * FONT_WIDTH + 16;
        if w > title_px + 48 {
            let rx = x + title_px;
            let rw = w.saturating_sub(title_px + 10);
            fb.draw_fmt_clipped(rx, y + 5, rw, FG_MUTED, Some(BG_CARD_HDR), args);
        }
    }
}

fn draw_bar(
    fb: &mut HudSurface<'_>,
    x: usize,
    y: usize,
    w: usize,
    h: usize,
    num: u64,
    den: u64,
    fill_color: Color,
) {
    if w < 4 || h < 4 {
        return;
    }
    fb.fill_rect(x, y, w, h, BG_TRACK);
    let fill_w = if den == 0 || num == 0 {
        0
    } else {
        let clamped = num.min(den);
        let px = ((clamped.saturating_mul(w as u64)) / den) as usize;
        px.max(2).min(w)
    };
    if fill_w > 0 {
        fb.fill_rect(x, y, fill_w, h, fill_color);
    }
    fb.draw_rect_outline(x, y, w, h, BORDER_CARD);
}

fn draw_frame_chrome(fb: &mut HudSurface<'_>, hdr: &HeaderSnap) {
    let w = fb.width();
    let h = fb.height();

    // 整屏清底
    fb.fill_rect(0, 0, w, h, BG_CANVAS);

    if w < HUD_MIN_WIDTH || h < HUD_MIN_HEIGHT {
        fb.draw_str_clipped(
            8,
            8,
            w.saturating_sub(16),
            "HUD requires >= 640x400 viewport [Esc/q]",
            ACCENT_RED,
            Some(BG_CANVAS),
        );
        return;
    }

    let narrow = w < 840;

    // 顶部栏
    fb.fill_rect(0, 0, w, 2, ACCENT_CYAN);
    fb.fill_rect(0, 2, w, TOP_BAR_H.saturating_sub(3), BG_HEADER);
    fb.draw_hline(0, TOP_BAR_H.saturating_sub(1), w, BORDER_CARD);

    let (brand_str, brand_x, brand_w, mut tab_x, tab_w, tab_gap) = if narrow {
        ("VexelOS HUD", 8usize, 92usize, 104usize, 78usize, 6usize)
    } else if w >= 1100 {
        ("VexelOS v0.7.0 HUD", 12usize, 176usize, 196usize, 126usize, 8usize)
    } else {
        ("VexelOS v0.7.0 HUD", 12usize, 176usize, 196usize, 104usize, 6usize)
    };
    fb.draw_str_clipped(brand_x, 10, brand_w, brand_str, ACCENT_CYAN, Some(BG_HEADER));

    // 4 个面板标签页（在 640x480 窄屏下亦完整呈现全部 4 个 Tab）
    let panels = [
        HudPanel::Memory,
        HudPanel::Vmm,
        HudPanel::Sched,
        HudPanel::FsSec,
    ];
    for &p in &panels {
        if tab_x.saturating_add(tab_w) > w.saturating_sub(8) {
            break;
        }
        let active = p == hdr.panel;
        let bg = if active { BG_TAB_ACTIVE } else { BG_TAB_IDLE };
        let fg = if active { FG_BRIGHT } else { FG_MUTED };
        fb.fill_rect(tab_x, 6, tab_w, 24, bg);
        fb.draw_rect_outline(
            tab_x,
            6,
            tab_w,
            24,
            if active { BORDER_ACCENT } else { BORDER_CARD },
        );
        let label = if narrow { p.key_label_compact() } else { p.key_label() };
        fb.draw_str_clipped(
            tab_x + 6,
            10,
            tab_w.saturating_sub(10),
            label,
            fg,
            Some(bg),
        );
        tab_x = tab_x.saturating_add(tab_w + tab_gap);
    }

    // 右侧精炼系统指标
    let secs = hdr.ticks / 100;
    let tenths = (hdr.ticks % 100) / 10;
    let right_x = tab_x + 8;
    let right_avail = w.saturating_sub(right_x + 8);
    if right_avail >= 96 {
        if narrow {
            fb.draw_fmt_clipped(
                right_x,
                10,
                right_avail,
                FG_PRIMARY,
                Some(BG_HEADER),
                format_args!("{}|{}M|{}s", hdr.policy_name, hdr.used_mib, secs),
            );
        } else {
            fb.draw_fmt_clipped(
                right_x,
                10,
                right_avail,
                FG_PRIMARY,
                Some(BG_HEADER),
                format_args!(
                    "{} | MEM {}/{}M | UP {}.{}s",
                    hdr.policy_name, hdr.used_mib, hdr.total_mib, secs, tenths
                ),
            );
        }
    }

    // 底部快捷键提示条（窄屏自动切换紧凑文案，确保 [Esc/q] Exit 始终完整可见）
    let fy = h.saturating_sub(FOOTER_H);
    fb.draw_hline(0, fy, w, BORDER_CARD);
    fb.fill_rect(0, fy + 1, w, FOOTER_H.saturating_sub(1), BG_HEADER);
    let mode_str = if narrow {
        if fb.is_double_buffered() {
            "5Hz|2xBUF"
        } else {
            "5Hz|DIR"
        }
    } else if fb.is_double_buffered() {
        "~5Hz | 2xBUF (IF=1)"
    } else {
        "~5Hz | DIRECT (IF=1)"
    };
    let mode_w = mode_str.len() * FONT_WIDTH + 12;
    let hint_max_w = w.saturating_sub(mode_w + 20);
    let hint_str = if narrow {
        hdr.panel.footer_hint_compact()
    } else {
        hdr.panel.footer_hint()
    };
    fb.draw_str_clipped(12, fy + 5, hint_max_w, hint_str, FG_MUTED, Some(BG_HEADER));
    if w > mode_w + 16 {
        fb.draw_str_clipped(
            w.saturating_sub(mode_w),
            fy + 5,
            mode_w,
            mode_str,
            ACCENT_GREEN,
            Some(BG_HEADER),
        );
    }
}

// ============================================================================
// F1 面板：Linux Buddy Allocator (Order 0..10) + Linux SLUB Kernel Heap
// ============================================================================

fn draw_panel_memory(
    fb: &mut HudSurface<'_>,
    b: &BuddyStats,
    s: &SlubSnapshot,
    ai: &AiMemSnap,
) {
    let w = fb.width();
    let h = fb.height();
    if w < HUD_MIN_WIDTH || h < HUD_MIN_HEIGHT {
        return;
    }
    let pad = 12usize;
    let content_x = pad;
    let content_w = w.saturating_sub(pad * 2);
    let content_top = TOP_BAR_H + 10;
    let content_bottom = h.saturating_sub(FOOTER_H + 8);
    let avail_h = content_bottom.saturating_sub(content_top);

    // 1. 顶部 4 格 KPI 摘要带
    let kpi_h = if avail_h >= 660 { 64 } else { 54 };
    let gap = 10usize;
    let box_w = content_w.saturating_sub(gap * 3) / 4;

    let total_mib = b.total_mib();
    let free_mib = b.free_mib();
    let used_mib = b.used_mib();
    let used_pct = if b.total_frames > 0 {
        (b.used_frames * 100) / b.total_frames
    } else {
        0
    };

    let draw_kpi = |fb: &mut HudSurface<'_>, idx: usize, label: &str, val: Arguments<'_>, sub: Arguments<'_>, accent: Color| {
        let bx = content_x + idx * (box_w + gap);
        fb.fill_rect(bx, content_top, box_w, kpi_h, BG_CARD);
        fb.draw_rect_outline(bx, content_top, box_w, kpi_h, BORDER_CARD);
        fb.fill_rect(bx, content_top, box_w, 2, accent);
        let text_w = box_w.saturating_sub(16);
        fb.draw_str_clipped(bx + 10, content_top + 6, text_w, label, FG_MUTED, Some(BG_CARD));
        fb.draw_fmt_clipped(bx + 10, content_top + 23, text_w, FG_BRIGHT, Some(BG_CARD), val);
        if kpi_h >= 58 {
            fb.draw_fmt_clipped(bx + 10, content_top + 42, text_w, FG_DIM, Some(BG_CARD), sub);
        }
    };

    draw_kpi(
        fb,
        0,
        "PHYSICAL RAM (BUDDY)",
        format_args!("Used {} / {} MiB ({}%)", used_mib, total_mib, used_pct),
        format_args!("free={}M ({}p) used={}p", free_mib, b.free_frames, b.used_frames),
        ACCENT_CYAN,
    );
    draw_kpi(
        fb,
        1,
        "BUDDY OPS (ALLOC/FREE)",
        format_args!("{} alloc / {} free", b.alloc_count, b.free_count),
        format_args!("tot={}p slab={}p meta={}p", b.total_frames, b.slab_frames, b.metadata_frames),
        ACCENT_GREEN,
    );
    draw_kpi(
        fb,
        2,
        "BUDDY SPLIT / COALESCE",
        format_args!("{} splits / {} coalesces", b.split_count, b.coalesce_count),
        format_args!("Order 0 (4K) .. Order 10 (4M)"),
        ACCENT_AMBER,
    );
    draw_kpi(
        fb,
        3,
        "SLUB KERNEL HEAP",
        format_args!("{} active objs ({} pages)", s.total_active_objects, s.total_slab_pages),
        format_args!("Large(>2K): {}/{} active={}p", s.large_alloc_count, s.large_free_count, s.large_active_pages),
        ACCENT_VIOLET,
    );

    // 2. 中部卡片：Linux Buddy Order 0..10 水平柱状图 + 1 行紧凑 AI-Native 内存摘要
    let y_buddy = content_top + kpi_h + 10;
    let compact = avail_h < 640;
    let buddy_row_h = if compact { 16 } else { 24 };
    let buddy_h = 34 + NUM_ORDERS * buddy_row_h + if compact { 22 } else { 26 };

    draw_card(
        fb,
        content_x,
        y_buddy,
        content_w,
        buddy_h,
        "Linux Buddy Allocator - Free Blocks by Order (0..=10)",
        Some(format_args!(
            "Used={}M ({}p) | Free={}M ({}p) | Total={}M ({}p)",
            used_mib, b.used_frames, free_mib, b.free_frames, total_mib, b.total_frames
        )),
    );

    // 计算各阶最大空闲 KiB 作为柱状图归一化分母
    let mut max_free_kib = 1u64;
    for order in 0..NUM_ORDERS {
        let block_kib = 4u64 << order;
        let kib = (b.free_blocks_by_order[order] as u64).saturating_mul(block_kib);
        if kib > max_free_kib {
            max_free_kib = kib;
        }
    }

    let label_w = 148usize;
    let right_stat_w = 272usize;
    let bar_x = content_x + 12 + label_w;
    let bar_w = content_w.saturating_sub(label_w + right_stat_w + 32);

    for order in 0..NUM_ORDERS {
        let ry = y_buddy + 32 + order * buddy_row_h;
        if ry + 16 > y_buddy + buddy_h {
            break;
        }
        let block_kib = 4usize << order;
        let count = b.free_blocks_by_order[order];
        let free_kib = (count as u64).saturating_mul(block_kib as u64);

        let size_label = match order {
            0 => "  4 KiB",
            1 => "  8 KiB",
            2 => " 16 KiB",
            3 => " 32 KiB",
            4 => " 64 KiB",
            5 => "128 KiB",
            6 => "256 KiB",
            7 => "512 KiB",
            8 => "  1 MiB",
            9 => "  2 MiB",
            _ => "  4 MiB",
        };
        fb.draw_fmt_clipped(
            content_x + 12,
            ry + 1,
            label_w,
            if count > 0 { FG_PRIMARY } else { FG_DIM },
            Some(BG_CARD),
            format_args!("Ord {:2} ({})", order, size_label),
        );

        let bar_color = if order >= 9 {
            ACCENT_GREEN
        } else if order >= 5 {
            ACCENT_CYAN
        } else {
            ACCENT_BLUE
        };
        if bar_w >= 24 {
            draw_bar(fb, bar_x, ry + 3, bar_w, 12, free_kib, max_free_kib, bar_color);
        }

        let sx = bar_x + bar_w + 12;
        if free_kib >= 1024 {
            fb.draw_fmt_clipped(
                sx,
                ry + 1,
                right_stat_w,
                if count > 0 { FG_BRIGHT } else { FG_DIM },
                Some(BG_CARD),
                format_args!("{:5} blk | {:6} KiB ({} MiB)", count, free_kib, free_kib / 1024),
            );
        } else {
            fb.draw_fmt_clipped(
                sx,
                ry + 1,
                right_stat_w,
                if count > 0 { FG_PRIMARY } else { FG_DIM },
                Some(BG_CARD),
                format_args!("{:5} blk | {:6} KiB", count, free_kib),
            );
        }
    }

    // M7 紧凑 AI-Native 内存遥测摘要行（兼容 1280x800 与 640x480 窄屏）
    let ai_y = y_buddy + 32 + NUM_ORDERS * buddy_row_h + 2;
    if ai_y + 16 <= y_buddy.saturating_add(buddy_h) {
        if content_w >= 860 {
            fb.draw_fmt_clipped(
                content_x + 12,
                ai_y,
                content_w.saturating_sub(24),
                ACCENT_TEAL,
                Some(BG_CARD),
                format_args!(
                    "AI-Native MM: Quota(act={} hits={}) | Zero-on-Free={}p | 2M->4K Splits={} | WT-MemTier={}p",
                    ai.active_quotas,
                    ai.quota_hits,
                    ai.zero_on_free_pages,
                    ai.cow_2m_splits,
                    ai.wt_mem_pages
                ),
            );
        } else {
            fb.draw_fmt_clipped(
                content_x + 12,
                ai_y,
                content_w.saturating_sub(24),
                ACCENT_TEAL,
                Some(BG_CARD),
                format_args!(
                    "AI-MM: Qta={}/{} | ZFree={}p | 2M->4K={} | WT={}p",
                    ai.active_quotas,
                    ai.quota_hits,
                    ai.zero_on_free_pages,
                    ai.cow_2m_splits,
                    ai.wt_mem_pages
                ),
            );
        }
    }

    // 3. 底部卡片：Linux SLUB `kmalloc-16..2048` 缓存利用率表
    let y_slub = y_buddy + buddy_h + 10;
    let slub_h = content_bottom.saturating_sub(y_slub);
    if slub_h < 60 {
        return;
    }
    draw_card(
        fb,
        content_x,
        y_slub,
        content_w,
        slub_h,
        "Linux SLUB Kernel Heap - kmalloc-16..2048 Slab Utilization",
        Some(format_args!(
            "Total Active={} | SlabPages={} | LargeBuddyPages={}",
            s.total_active_objects, s.total_slab_pages, s.large_active_pages
        )),
    );

    let th_y = y_slub + 30;
    fb.draw_str_clipped(
        content_x + 12,
        th_y,
        content_w.saturating_sub(24),
        "CACHE          OBJSZ   ACTIVE / TOTAL   UTILIZATION                   SLABS(A/P/F)   PAGES    ALLOCS / FREES",
        ACCENT_CYAN,
        Some(BG_CARD),
    );
    fb.draw_hline(content_x + 10, th_y + 18, content_w.saturating_sub(20), BORDER_CARD);

    let slub_row_h = if compact { 18 } else { 23 };
    let util_bar_x = content_x + 12 + 40 * FONT_WIDTH;
    let util_bar_w = if content_w >= 960 { 168 } else { 96 };

    for (idx, c) in s.caches.iter().enumerate() {
        let ry = th_y + 22 + idx * slub_row_h;
        if ry + 16 > y_slub.saturating_add(slub_h).saturating_sub(6) {
            break;
        }
        let util_pct = if c.total_objects > 0 {
            (c.active_objects * 100) / c.total_objects
        } else {
            0
        };
        fb.draw_fmt_clipped(
            content_x + 12,
            ry,
            40 * FONT_WIDTH,
            FG_PRIMARY,
            Some(BG_CARD),
            format_args!(
                "{:<13}  {:4}B   {:6} / {:<6}",
                c.name, c.object_size, c.active_objects, c.total_objects
            ),
        );

        let bar_col = if util_pct >= 85 {
            ACCENT_AMBER
        } else if c.active_objects > 0 {
            ACCENT_GREEN
        } else {
            FG_DIM
        };
        if util_bar_x + util_bar_w + 48 < content_x + content_w {
            draw_bar(
                fb,
                util_bar_x,
                ry + 2,
                util_bar_w,
                11,
                c.active_objects as u64,
                c.total_objects.max(1) as u64,
                bar_col,
            );
            let pct_x = util_bar_x + util_bar_w + 8;
            fb.draw_fmt_clipped(
                pct_x,
                ry,
                40,
                FG_MUTED,
                Some(BG_CARD),
                format_args!("{:3}%", util_pct),
            );
            let tail_x = pct_x + 48;
            if tail_x + 40 < content_x + content_w {
                fb.draw_fmt_clipped(
                    tail_x,
                    ry,
                    (content_x + content_w).saturating_sub(tail_x + 10),
                    FG_PRIMARY,
                    Some(BG_CARD),
                    format_args!(
                        "{:2} ({:2}/{:2})      {:5}    {:7} / {:<7}",
                        c.active_slabs,
                        c.partial_slabs,
                        c.full_slabs,
                        c.pages,
                        c.alloc_count,
                        c.free_count
                    ),
                );
            }
        }
    }
}

// ============================================================================
// F2 面板：x86_64 4-Level/3-Level Page Table Walk + VMA + #PF & 2M Split
// ============================================================================

fn draw_panel_vmm(fb: &mut HudSurface<'_>, v: &VmmSnap) {
    let w = fb.width();
    let h = fb.height();
    if w < HUD_MIN_WIDTH || h < HUD_MIN_HEIGHT {
        return;
    }
    let pad = 12usize;
    let cx = pad;
    let cw = w.saturating_sub(pad * 2);
    let top = TOP_BAR_H + 10;
    let bottom = h.saturating_sub(FOOTER_H + 8);

    // 1. 顶部预设地址选择器 + #PF / 2M Split 计数条
    let sel_h = 56usize;
    fb.fill_rect(cx, top, cw, sel_h, BG_CARD);
    fb.draw_rect_outline(cx, top, cw, sel_h, BORDER_CARD);
    fb.fill_rect(cx, top, 3, sel_h, ACCENT_CYAN);

    fb.draw_str_clipped(cx + 10, top + 6, 150, "Preset VA [Space]:", ACCENT_CYAN, Some(BG_CARD));
    let mut px = cx + 164;
    for (i, preset) in v.presets.iter().enumerate() {
        let bw = (preset.short_label.len() * FONT_WIDTH + 14).min(120);
        if px.saturating_add(bw) > cx.saturating_add(cw).saturating_sub(8) {
            break;
        }
        let active = i == v.sel_idx;
        let bg = if active { BG_TAB_ACTIVE } else { BG_TAB_IDLE };
        let fg = if active { FG_BRIGHT } else { FG_MUTED };
        fb.fill_rect(px, top + 4, bw, 20, bg);
        fb.draw_rect_outline(px, top + 4, bw, 20, if active { BORDER_ACCENT } else { BORDER_CARD });
        fb.draw_str_clipped(px + 6, top + 6, bw.saturating_sub(10), preset.short_label, fg, Some(bg));
        px += bw + 6;
    }

    fb.draw_fmt_clipped(
        cx + 10,
        top + 32,
        cw.saturating_sub(20),
        FG_PRIMARY,
        Some(BG_CARD),
        format_args!(
            "Demand #PF: {}   |   CoW #PF: {}   |   2M->4K Splits: {}   |   CR3 PML4: {:#014x}   |   NX:{} PCID:{} SMEP:{}",
            v.demand_pf,
            v.cow_pf,
            v.splits_2m,
            v.pml4_phys,
            if v.nx_on { "ON" } else { "OFF" },
            if v.pcid_on { "ON" } else { "OFF" },
            if v.smep_on { "ON" } else { "OFF" },
        ),
    );

    // 2. 中部卡片：4-Level / 3-Level `walk_va` 硬件页表可视化框图
    let diag_y = top + sel_h + 10;
    let diag_h = if bottom.saturating_sub(diag_y) >= 480 { 244 } else { 216 };
    let sel = v.presets[v.sel_idx];
    let walk = v.walk;
    let mode_tag = match walk.page_size {
        Some(PageSize::Size4K) => "4-Level Walk (4 KiB Page)",
        Some(PageSize::Size2M) => "3-Level Walk (2 MiB Huge Page)",
        Some(PageSize::Size1G) => "2-Level Walk (1 GiB Huge Page)",
        None => "Unmapped / Guard Trap",
    };

    draw_card(
        fb,
        cx,
        diag_y,
        cw,
        diag_h,
        "x86_64 Hardware Page Table Walk (walk_va)",
        Some(format_args!("{} | {}", sel.full_label, mode_tag)),
    );

    // 虚拟地址位域拆解行
    let va_u64 = sel.va;
    let off_val = match walk.page_size {
        Some(PageSize::Size2M) => va_u64 & 0x1F_FFFF,
        Some(PageSize::Size1G) => va_u64 & 0x3FFF_FFFF,
        _ => va_u64 & 0xFFF,
    };
    fb.draw_fmt_clipped(
        cx + 12,
        diag_y + 32,
        cw.saturating_sub(24),
        FG_BRIGHT,
        Some(BG_CARD),
        format_args!(
            "Target VA: {:#018x}   =>   PML4[{:3}]  |  PDPT[{:3}]  |  PD[{:3}]  |  PT[{:3}]  |  Off={:#x}",
            va_u64, walk.pml4_idx, walk.pdpt_idx, walk.pd_idx, walk.pt_idx, off_val
        ),
    );

    // 绘制 5 级横向流水框图：PML4 -> PDPT -> PD -> PT -> PHYS
    let box_y = diag_y + 56;
    let box_h = 88usize;
    let arrow_w = if cw < 760 { 12usize } else { 24usize };
    let total_arrows = arrow_w * 4;
    let stage_w = cw.saturating_sub(24 + total_arrows) / 5;

    let is_2m = walk.page_size == Some(PageSize::Size2M);
    let is_1g = walk.page_size == Some(PageSize::Size1G);

    let stages: [(&str, Option<usize>, Option<u64>, &str, Color); 5] = [
        (
            "1. PML4 (L4)",
            Some(walk.pml4_idx),
            Some(walk.pml4_entry),
            if (walk.pml4_entry & 1) != 0 { "PRESENT -> PDPT" } else { "NOT PRESENT" },
            if (walk.pml4_entry & 1) != 0 { ACCENT_CYAN } else { ACCENT_RED },
        ),
        (
            "2. PDPT (L3)",
            Some(walk.pdpt_idx),
            walk.pdpt_entry,
            if is_1g {
                "PS=1 (1 GiB LEAF)"
            } else if walk.pdpt_entry.is_some_and(|e| (e & 1) != 0) {
                "PRESENT -> PD"
            } else {
                "NOT PRESENT"
            },
            if is_1g {
                ACCENT_AMBER
            } else if walk.pdpt_entry.is_some_and(|e| (e & 1) != 0) {
                ACCENT_CYAN
            } else {
                ACCENT_RED
            },
        ),
        (
            "3. PD (L2)",
            Some(walk.pd_idx),
            walk.pd_entry,
            if is_1g {
                "BYPASSED (1G)"
            } else if is_2m {
                "PS=1 (2 MiB LEAF)"
            } else if walk.pd_entry.is_some_and(|e| (e & 1) != 0) {
                "PRESENT -> PT"
            } else {
                "NOT PRESENT"
            },
            if is_1g {
                FG_DIM
            } else if is_2m {
                ACCENT_AMBER
            } else if walk.pd_entry.is_some_and(|e| (e & 1) != 0) {
                ACCENT_CYAN
            } else {
                ACCENT_RED
            },
        ),
        (
            "4. PT (L1)",
            Some(walk.pt_idx),
            walk.pt_entry,
            if is_2m || is_1g {
                "BYPASSED (HUGE)"
            } else if walk.pt_entry.is_some_and(|e| (e & 1) != 0) {
                "4 KiB LEAF PTE"
            } else {
                "UNMAPPED / GUARD"
            },
            if is_2m || is_1g {
                ACCENT_AMBER
            } else if walk.pt_entry.is_some_and(|e| (e & 1) != 0) {
                ACCENT_GREEN
            } else {
                ACCENT_RED
            },
        ),
        (
            "5. PHYS FRAME",
            None,
            walk.phys_addr.map(|p| p.as_u64()),
            if walk.mapped {
                match walk.page_size {
                    Some(PageSize::Size4K) => "MAPPED (4 KiB)",
                    Some(PageSize::Size2M) => "MAPPED (2 MiB)",
                    Some(PageSize::Size1G) => "MAPPED (1 GiB)",
                    None => "MAPPED",
                }
            } else {
                "FAULT (#PF TRAP)"
            },
            if walk.mapped { ACCENT_GREEN } else { ACCENT_RED },
        ),
    ];

    for (i, (title, idx_opt, val_opt, status, col)) in stages.iter().enumerate() {
        let sx = cx + 12 + i * (stage_w + arrow_w);
        let stage_text_w = stage_w.saturating_sub(14);
        fb.fill_rect(sx, box_y, stage_w, box_h, BG_HEADER);
        fb.draw_rect_outline(sx, box_y, stage_w, box_h, *col);
        fb.fill_rect(sx, box_y, stage_w, 3, *col);

        fb.draw_str_clipped(sx + 8, box_y + 8, stage_text_w, title, *col, Some(BG_HEADER));
        if let Some(idx) = idx_opt {
            fb.draw_fmt_clipped(
                sx + 8,
                box_y + 27,
                stage_text_w,
                FG_MUTED,
                Some(BG_HEADER),
                format_args!("index = {}", idx),
            );
        } else {
            fb.draw_str_clipped(
                sx + 8,
                box_y + 27,
                stage_text_w,
                "translated PA:",
                FG_MUTED,
                Some(BG_HEADER),
            );
        }
        if let Some(raw) = val_opt {
            fb.draw_fmt_clipped(
                sx + 8,
                box_y + 45,
                stage_text_w,
                FG_BRIGHT,
                Some(BG_HEADER),
                format_args!("{:#018x}", raw),
            );
        } else {
            fb.draw_str_clipped(
                sx + 8,
                box_y + 45,
                stage_text_w,
                "------------------",
                FG_DIM,
                Some(BG_HEADER),
            );
        }
        fb.draw_str_clipped(sx + 8, box_y + 65, stage_text_w, status, *col, Some(BG_HEADER));

        // 级间箭头
        if i < 4 {
            let ax = sx + stage_w;
            let ay = box_y + box_h / 2;
            let arrow_col = if walk.mapped || i == 0 { ACCENT_CYAN } else { FG_DIM };
            fb.draw_hline(ax + 2, ay, arrow_w.saturating_sub(6), arrow_col);
            fb.draw_str_clipped(ax + arrow_w.saturating_sub(10), ay.saturating_sub(8), 10, ">", arrow_col, None);
        }
    }

    // 架构级标志位徽章行：P / W / U / NX / PS / PAT / G / A / D
    let flags_y = box_y + box_h + 14;
    fb.draw_str_clipped(cx + 12, flags_y + 3, 148, "Decoded PTE Flags:", FG_MUTED, Some(BG_CARD));

    let f = walk.flags;
    let is_4k = walk.page_size == Some(PageSize::Size4K);
    let ps_on = matches!(walk.page_size, Some(PageSize::Size2M | PageSize::Size1G))
        && f.contains(PageFlags::HUGE_PAGE);
    let pat_on = if is_4k {
        (f.bits() & (1 << 7)) != 0
    } else {
        (f.bits() & (1 << 12)) != 0
    };

    let badges: [(&str, bool, Color); 9] = [
        ("P", f.contains(PageFlags::PRESENT), ACCENT_GREEN),
        ("W", f.contains(PageFlags::WRITABLE), ACCENT_CYAN),
        ("U", f.contains(PageFlags::USER), ACCENT_VIOLET),
        ("NX", f.contains(PageFlags::NO_EXECUTE), ACCENT_AMBER),
        ("PS", ps_on, ACCENT_AMBER),
        ("PAT", pat_on, ACCENT_BLUE),
        ("G", f.contains(PageFlags::GLOBAL), ACCENT_TEAL),
        ("A", f.contains(PageFlags::ACCESSED), FG_PRIMARY),
        ("D", f.contains(PageFlags::DIRTY), FG_PRIMARY),
    ];

    let mut bx = cx + 166;
    for &(name, on, col) in &badges {
        let bw = name.len() * FONT_WIDTH + 16;
        if bx.saturating_add(bw) > cx.saturating_add(cw).saturating_sub(12) {
            break;
        }
        let bg = if on { BG_HEADER } else { BG_BADGE_OFF };
        let bdr = if on { col } else { BORDER_CARD };
        let fg = if on { col } else { FG_DIM };
        fb.fill_rect(bx, flags_y, bw, 22, bg);
        fb.draw_rect_outline(bx, flags_y, bw, 22, bdr);
        fb.draw_str_clipped(bx + 8, flags_y + 3, bw.saturating_sub(10), name, fg, Some(bg));
        bx += bw + 8;
    }

    // 底部结论摘要行
    let res_y = flags_y + 30;
    if res_y + 18 <= diag_y + diag_h {
        if walk.mapped {
            fb.draw_fmt_clipped(
                cx + 12,
                res_y,
                cw.saturating_sub(24),
                ACCENT_GREEN,
                Some(BG_CARD),
                format_args!(
                    "STATUS: MAPPED | Size={} | PhysAddr={:#018x} | Flags=[{}]",
                    walk.page_size.unwrap(),
                    walk.phys_addr.unwrap().as_u64(),
                    walk.display_flags()
                ),
            );
        } else {
            fb.draw_fmt_clipped(
                cx + 12,
                res_y,
                cw.saturating_sub(24),
                ACCENT_RED,
                Some(BG_CARD),
                format_args!(
                    "STATUS: UNMAPPED (Guard Page / Trap) | Canonical={} | PageAligned={}",
                    VirtAddr::new(va_u64).is_canonical(),
                    va_u64.is_multiple_of(PAGE_SIZE_4K)
                ),
            );
        }
    }

    // 3. 底部卡片：内核 VmaMap 区间摘要表
    let vma_y = diag_y + diag_h + 10;
    let vma_h = bottom.saturating_sub(vma_y);
    if vma_h < 64 {
        return;
    }
    draw_card(
        fb,
        cx,
        vma_y,
        cw,
        vma_h,
        "Kernel Virtual Memory Areas (VmaMap)",
        Some(format_args!("{} registered VMAs (BTreeMap O(log N))", v.vmas.len())),
    );

    let th_y = vma_y + 30;
    fb.draw_str_clipped(
        cx + 12,
        th_y,
        cw.saturating_sub(24),
        "START VA             END VA               SIZE(KiB)   FLAGS     KIND           NAME",
        ACCENT_CYAN,
        Some(BG_CARD),
    );
    fb.draw_hline(cx + 10, th_y + 18, cw.saturating_sub(20), BORDER_CARD);

    let row_h = 20usize;
    for (idx, a) in v.vmas.iter().enumerate() {
        let ry = th_y + 22 + idx * row_h;
        if ry + 16 > vma_y.saturating_add(vma_h).saturating_sub(6) {
            break;
        }
        let col = if a.name.contains("guard") {
            ACCENT_RED
        } else if a.name.contains("text") {
            ACCENT_GREEN
        } else {
            FG_PRIMARY
        };
        fb.draw_fmt_clipped(
            cx + 12,
            ry,
            cw.saturating_sub(24),
            col,
            Some(BG_CARD),
            format_args!(
                "{:#018x}   {:#018x}   {:9}   {}   {:<13}  {}",
                a.start,
                a.end,
                a.size() / 1024,
                a.flags,
                a.kind,
                a.name
            ),
        );
    }
}

// ============================================================================
// F3 面板：EEVDF / MLFQ / RR Trace Gantt Chart + Live Task Table + PIP
// ============================================================================

/// 640×480 窄屏下 F3 Live Task Table 单行可用最大字符宽：`((640 - 24) - 24) / 8 = 74`。
const NARROW_TASK_ROW_MAX_CHARS: usize = 74;
/// 窄屏（`cw < 840`）F3 Live Task Table 固定 72 列头（`576px <= 592px`），保证 `TICKS` 与 `SWITCHES` 完整可见。
const NARROW_TASK_HEADER: &str =
    " TID NAME      STATE      PRIO  Q         VRT        VDL  TICKS SWITCHES";

const _: () = {
    assert!(NARROW_TASK_HEADER.len() == 72);
    assert!(NARROW_TASK_HEADER.len() <= NARROW_TASK_ROW_MAX_CHARS);
};

#[inline]
const fn decimal_digits_u64(mut v: u64) -> usize {
    let mut digits = 1usize;
    while v >= 10 {
        v /= 10;
        digits += 1;
    }
    digits
}

/// 零堆分配定宽紧凑无符号整数格式化器（要求 `width >= 4`）：
/// - 若十进制位数 `<= width`，右对齐输出精确十进制值；
/// - 若超出 `width`，按 SI 千进位（`k`/`M`/`G`/`T`/`P`/`E`）紧凑缩放并右对齐至恰好 `width` 字符，
///   保证任意 `u64`（含 `u64::MAX`）均不撑破 640px 窄屏单行宽度上限。
struct CompactU64 {
    val: u64,
    width: usize,
}

impl CompactU64 {
    #[inline]
    const fn new(val: u64, width: usize) -> Self {
        Self { val, width }
    }
}

impl core::fmt::Display for CompactU64 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let w = self.width;
        if decimal_digits_u64(self.val) <= w {
            return write!(f, "{:>width$}", self.val, width = w);
        }

        const UNITS: &[(u64, char)] = &[
            (1_000, 'k'),
            (1_000_000, 'M'),
            (1_000_000_000, 'G'),
            (1_000_000_000_000, 'T'),
            (1_000_000_000_000_000, 'P'),
            (1_000_000_000_000_000_000, 'E'),
        ];

        let max_num_digits = w.saturating_sub(1);
        for &(div, suffix) in UNITS {
            let scaled = self.val / div;
            if decimal_digits_u64(scaled) <= max_num_digits {
                return write!(f, "{:>num_w$}{}", scaled, suffix, num_w = max_num_digits);
            }
        }
        write!(
            f,
            "{:>num_w$}E",
            self.val / 1_000_000_000_000_000_000,
            num_w = max_num_digits
        )
    }
}

/// 零堆分配格式化窄屏 F3 任务表数据行（严格定宽 72 字符 `<= 74` 字符，最右侧 `SWITCHES` 绝不截断）。
#[inline]
#[allow(clippy::too_many_arguments)]
fn fmt_narrow_task_fields(
    f: &mut impl core::fmt::Write,
    tid: Tid,
    name: &str,
    state_label: &str,
    base_prio: u8,
    effective_prio: u8,
    mlfq_level: u8,
    vruntime: u64,
    vdeadline: u64,
    ticks_run: u64,
    switches: u64,
) -> core::fmt::Result {
    write!(
        f,
        "{} {:<9.9} {:<8.8} {:3}/{:<3} Q{} {} {} {} {}",
        CompactU64::new(tid as u64, 4),
        name,
        state_label,
        base_prio,
        effective_prio,
        mlfq_level.min(9),
        CompactU64::new(vruntime, 10),
        CompactU64::new(vdeadline, 10),
        CompactU64::new(ticks_run, 6),
        CompactU64::new(switches, 8),
    )
}

struct NarrowTaskRow<'a>(&'a TaskSnapshot);

impl core::fmt::Display for NarrowTaskRow<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let t = self.0;
        fmt_narrow_task_fields(
            f,
            t.tid,
            t.name(),
            t.state.short_label(),
            t.base_prio,
            t.effective_prio,
            t.mlfq_level,
            t.vruntime,
            t.vdeadline,
            t.ticks_run,
            t.switches,
        )
    }
}

/// 冒烟自检辅助：核验窄屏 F3 任务表在常规与极大值（`u32::MAX`/`u64::MAX`/`u8::MAX`）下均严格满足 `len <= 74` 且 `SWITCHES` 无截断。
#[cfg(feature = "qemu-test")]
pub fn verify_narrow_task_row_bounds() {
    use core::fmt::Write as _;

    struct FixedBuf {
        buf: [u8; 96],
        len: usize,
    }
    impl FixedBuf {
        const fn new() -> Self {
            Self {
                buf: [0; 96],
                len: 0,
            }
        }
        fn as_str(&self) -> &str {
            core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
        }
    }
    impl core::fmt::Write for FixedBuf {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            for &b in s.as_bytes() {
                if self.len < self.buf.len() {
                    self.buf[self.len] = b;
                    self.len += 1;
                }
            }
            Ok(())
        }
    }

    let cases: &[(Tid, &str, &str, u8, u8, u8, u64, u64, u64, u64, &str)] = &[
        (0, "idle", "Ready", 0, 0, 0, 0, 0, 0, 0, "       0"),
        (
            1,
            "shell_very_long_name",
            "Sleeping",
            10,
            60,
            3,
            9_999_999_999,
            10_000_000_000,
            1_234_567,
            123_456_789,
            " 123456k",
        ),
        (
            u32::MAX,
            "extreme_overflow_task",
            "Sleeping",
            u8::MAX,
            u8::MAX,
            u8::MAX,
            u64::MAX,
            u64::MAX,
            u64::MAX,
            u64::MAX,
            "  18446P",
        ),
    ];

    for &(tid, name, state, bp, ep, q, vrt, vdl, ticks, sw, expected_sw) in cases {
        let mut line = FixedBuf::new();
        fmt_narrow_task_fields(&mut line, tid, name, state, bp, ep, q, vrt, vdl, ticks, sw)
            .expect("format narrow F3 task row");
        let s = line.as_str();
        let chars = s.chars().count();
        assert!(
            chars <= NARROW_TASK_ROW_MAX_CHARS,
            "narrow F3 task row exceeded 74 chars: len={} row='{}'",
            chars,
            s
        );
        assert_eq!(chars, NARROW_TASK_HEADER.len(), "narrow F3 row column misalignment");
        assert!(
            s.ends_with(expected_sw),
            "narrow F3 SWITCHES column mismatch/clipped: got '{}' expected suffix '{}'",
            s,
            expected_sw
        );
    }

    // 同时核验真实运行态所有任务快照
    for t in sched::task_snapshots() {
        let mut line = FixedBuf::new();
        let _ = write!(&mut line, "{}", NarrowTaskRow(&t));
        let chars = line.as_str().chars().count();
        assert!(
            chars <= NARROW_TASK_ROW_MAX_CHARS,
            "live narrow F3 task row exceeded 74 chars: len={}",
            chars
        );
    }
}

fn draw_panel_sched(
    fb: &mut HudSurface<'_>,
    st: &SchedStatus,
    tasks: &[TaskSnapshot],
    cpus: &[CpuSchedSnapshot],
    gantt: &GanttPrep,
    pip: Option<PipCompareRecord>,
    pip_err: Option<&'static str>,
) {
    let w = fb.width();
    let h = fb.height();
    if w < HUD_MIN_WIDTH || h < HUD_MIN_HEIGHT {
        return;
    }
    let pad = 12usize;
    let cx = pad;
    let cw = w.saturating_sub(pad * 2);
    let top = TOP_BAR_H + 10;
    let bottom = h.saturating_sub(FOOTER_H + 8);

    // 1. 顶部调度策略控制 + PIP 对比条
    let top_h = 74usize;
    let left_w = (cw * 54) / 100;
    let right_x = cx + left_w + 10;
    let right_w = cw.saturating_sub(left_w + 10);

    // 左卡：Active Policy & Hot-Switch
    fb.fill_rect(cx, top, left_w, top_h, BG_CARD);
    fb.draw_rect_outline(cx, top, left_w, top_h, BORDER_CARD);
    fb.fill_rect(cx, top, 3, top_h, ACCENT_CYAN);
    fb.draw_fmt_clipped(
        cx + 10,
        top + 6,
        left_w.saturating_sub(20),
        FG_BRIGHT,
        Some(BG_CARD),
        format_args!(
            "Active Policy: {}  |  Switches: {}  |  AvgVrt: {}",
            st.policy, st.total_switches, st.avg_vruntime
        ),
    );
    // 策略按钮标签
    let pols = [
        ("[1] RR", SchedPolicy::Rr),
        ("[2] MLFQ", SchedPolicy::Mlfq),
        ("[3] EEVDF", SchedPolicy::Eevdf),
    ];
    let mut bx = cx + 10;
    for &(label, p) in &pols {
        let bw = label.len() * FONT_WIDTH + 16;
        if bx.saturating_add(bw) > cx.saturating_add(left_w).saturating_sub(6) {
            break;
        }
        let active = st.policy == p;
        let bg = if active { BG_TAB_ACTIVE } else { BG_TAB_IDLE };
        let fg = if active { FG_BRIGHT } else { FG_MUTED };
        fb.fill_rect(bx, top + 28, bw, 20, bg);
        fb.draw_rect_outline(bx, top + 28, bw, 20, if active { BORDER_ACCENT } else { BORDER_CARD });
        fb.draw_str_clipped(bx + 8, top + 30, bw.saturating_sub(10), label, fg, Some(bg));
        bx += bw + 8;
    }
    fb.draw_fmt_clipped(
        cx + 10,
        top + 53,
        left_w.saturating_sub(20),
        FG_MUTED,
        Some(BG_CARD),
        format_args!(
            "Trace Ring: {}/{} ({} total | preempts={} boosts={} pip={}/{})",
            st.trace.buffered,
            st.trace.capacity,
            st.trace.total_events,
            st.trace.tick_preempts,
            st.trace.mlfq_boosts,
            st.trace.pip_inherits,
            st.trace.pip_restores,
        ),
    );

    // 右卡：Mars Pathfinder PIP Compare
    fb.fill_rect(right_x, top, right_w, top_h, BG_CARD);
    fb.draw_rect_outline(right_x, top, right_w, top_h, BORDER_CARD);
    fb.fill_rect(right_x, top, 3, top_h, ACCENT_AMBER);
    fb.draw_str_clipped(
        right_x + 10,
        top + 6,
        right_w.saturating_sub(20),
        "Mars Pathfinder PIP Compare (20t Trial)  [Press P]",
        ACCENT_AMBER,
        Some(BG_CARD),
    );
    if let Some(err_msg) = pip_err {
        fb.draw_fmt_clipped(
            right_x + 10,
            top + 30,
            right_w.saturating_sub(20),
            ACCENT_RED,
            Some(BG_CARD),
            format_args!("PIP trial skipped: {}", err_msg),
        );
        fb.draw_str_clipped(
            right_x + 10,
            top + 50,
            right_w.saturating_sub(20),
            "Scheduler state & priority restored safely",
            FG_MUTED,
            Some(BG_CARD),
        );
    } else if let Some(rec) = pip {
        let ratio_x10 = if rec.on.high_wait_ticks > 0 {
            (rec.off.high_wait_ticks * 10) / rec.on.high_wait_ticks
        } else {
            rec.off.high_wait_ticks * 10
        };
        fb.draw_fmt_clipped(
            right_x + 10,
            top + 28,
            right_w.saturating_sub(20),
            ACCENT_RED,
            Some(BG_CARD),
            format_args!(
                "PIP OFF: wait={} ticks ({}ms, {} cyc)",
                rec.off.high_wait_ticks,
                rec.off.high_wait_ticks * 10,
                rec.off.high_wait_cycles
            ),
        );
        fb.draw_fmt_clipped(
            right_x + 10,
            top + 50,
            right_w.saturating_sub(20),
            ACCENT_GREEN,
            Some(BG_CARD),
            format_args!(
                "PIP ON : wait={} ticks ({}ms) | ~{}.{}x faster ({})",
                rec.on.high_wait_ticks,
                rec.on.high_wait_ticks * 10,
                ratio_x10 / 10,
                ratio_x10 % 10,
                rec.policy.short_name()
            ),
        );
    } else {
        fb.draw_str_clipped(
            right_x + 10,
            top + 30,
            right_w.saturating_sub(20),
            "Press [P] to trigger live PIP OFF vs ON trial",
            FG_MUTED,
            Some(BG_CARD),
        );
        fb.draw_fmt_clipped(
            right_x + 10,
            top + 50,
            right_w.saturating_sub(20),
            FG_DIM,
            Some(BG_CARD),
            format_args!(
                "RtMutex PIP={} | Global inherits={} restores={}",
                if st.pip_enabled { "ON" } else { "OFF" },
                st.trace.pip_inherits,
                st.trace.pip_restores
            ),
        );
    }

    // 1.5 多核 SMP 每 CPU 实时状态条（兼容 1280x800 4 核卡片与 640x480 紧凑视图，零重叠）
    let smp_y = top + top_h + 8;
    let narrow_smp = cw < 840;
    let smp_h = if narrow_smp { 38usize } else { 48usize };
    fb.fill_rect(cx, smp_y, cw, smp_h, BG_CARD);
    fb.draw_rect_outline(cx, smp_y, cw, smp_h, BORDER_CARD);
    fb.fill_rect(cx, smp_y, 3, smp_h, ACCENT_TEAL);

    let shown_cpus = cpus.len().min(4).max(1);
    if narrow_smp {
        let cell_w = cw.saturating_sub(14) / shown_cpus;
        for (i, c) in cpus.iter().take(shown_cpus).enumerate() {
            let sx = cx + 8 + i * cell_w;
            let sw = cell_w.saturating_sub(4);
            let fg = if !c.online {
                FG_DIM
            } else if !c.running_is_idle {
                ACCENT_GREEN
            } else {
                FG_MUTED
            };
            fb.draw_fmt_clipped(
                sx,
                smp_y + 4,
                sw,
                fg,
                Some(BG_CARD),
                format_args!("C{}:T{} {}%", c.cpu_id, c.running_tid, c.util_pct()),
            );
            fb.draw_fmt_clipped(
                sx,
                smp_y + 20,
                sw,
                FG_DIM,
                Some(BG_CARD),
                format_args!("sw:{} r:{}", c.switches, c.ipi_resched),
            );
        }
    } else {
        let hdr_w = 112usize;
        let online_n = cpus.iter().filter(|c| c.online).count();
        fb.draw_fmt_clipped(
            cx + 10,
            smp_y + 6,
            hdr_w.saturating_sub(10),
            ACCENT_TEAL,
            Some(BG_CARD),
            format_args!("SMP {}/{} CPUs", online_n, cpus.len()),
        );
        fb.draw_fmt_clipped(
            cx + 10,
            smp_y + 26,
            hdr_w.saturating_sub(10),
            FG_DIM,
            Some(BG_CARD),
            format_args!(
                "IPI r:{}",
                cpus.iter().map(|c| c.ipi_resched).sum::<u64>()
            ),
        );
        let strip_x = cx + hdr_w + 4;
        let strip_w = cw.saturating_sub(hdr_w + 12);
        let gap = 6usize;
        let cell_w = strip_w.saturating_sub(gap * shown_cpus.saturating_sub(1)) / shown_cpus;
        for (i, c) in cpus.iter().take(shown_cpus).enumerate() {
            let sx = strip_x + i * (cell_w + gap);
            let bg = if !c.online {
                BG_BADGE_OFF
            } else if !c.running_is_idle {
                BG_HEADER
            } else {
                BG_TRACK
            };
            let bdr = if !c.online {
                BORDER_CARD
            } else if !c.running_is_idle {
                ACCENT_GREEN
            } else {
                BORDER_CARD
            };
            let title_fg = if !c.online {
                FG_DIM
            } else if !c.running_is_idle {
                ACCENT_GREEN
            } else {
                FG_PRIMARY
            };
            fb.fill_rect(sx, smp_y + 4, cell_w, smp_h.saturating_sub(8), bg);
            fb.draw_rect_outline(sx, smp_y + 4, cell_w, smp_h.saturating_sub(8), bdr);
            fb.draw_fmt_clipped(
                sx + 6,
                smp_y + 7,
                cell_w.saturating_sub(10),
                title_fg,
                Some(bg),
                format_args!(
                    "CPU{} T{}:{:<9.9} {:>3}%",
                    c.cpu_id,
                    c.running_tid,
                    c.running_name(),
                    c.util_pct()
                ),
            );
            fb.draw_fmt_clipped(
                sx + 6,
                smp_y + 24,
                cell_w.saturating_sub(10),
                FG_MUTED,
                Some(bg),
                format_args!(
                    "sw:{} tlb:{} rsch:{}",
                    c.switches, c.ipi_tlb, c.ipi_resched
                ),
            );
        }
    }

    // 2. 中部卡片：直接消费锁外预采集的跟踪环数据，在统一单调 TSC 坐标轴上绘制 CPU 切片与 PIP/Boost 事件
    let gantt_y = smp_y + smp_h + 8;
    let gantt_h = if bottom.saturating_sub(gantt_y) >= 420 {
        228
    } else {
        150
    };
    draw_card(
        fb,
        cx,
        gantt_y,
        cw,
        gantt_h,
        "Scheduler Timeline Gantt (Unified Monotonic TSC Axis)",
        Some(format_args!(
            "{} events / {} switches | Slices & PIP/Boost aligned on TSC",
            gantt.total_events,
            gantt.switches.len()
        )),
    );

    draw_gantt_body(
        fb,
        cx + 12,
        gantt_y + 32,
        cw.saturating_sub(24),
        gantt_h.saturating_sub(40),
        tasks,
        gantt,
    );

    // 3. 底部卡片：实时任务表 (`sched::task_snapshots()`)
    let tbl_y = gantt_y + gantt_h + 10;
    let tbl_h = bottom.saturating_sub(tbl_y);
    if tbl_h < 64 {
        return;
    }
    let narrow_tbl = cw < 840;
    if narrow_tbl {
        draw_card(
            fb,
            cx,
            tbl_y,
            cw,
            tbl_h,
            "Live Task Table",
            Some(format_args!(
                "n={} run={} rt={} slp={}",
                st.total_tasks, st.runnable_normal, st.runnable_rt, st.sleeping
            )),
        );
    } else {
        draw_card(
            fb,
            cx,
            tbl_y,
            cw,
            tbl_h,
            "Live Task Table (sched::task_snapshots)",
            Some(format_args!(
                "tasks={} | runnable_norm={} | runnable_rt={} | sleeping={}",
                st.total_tasks, st.runnable_normal, st.runnable_rt, st.sleeping
            )),
        );
    }

    let th_y = tbl_y + 30;
    let tbl_header = if narrow_tbl {
        // 72 chars = 576px <= 592px (74 chars) available inside 640x480 card: keeps TICKS and SWITCHES unclipped
        NARROW_TASK_HEADER
    } else {
        "TID   NAME             STATE      PRIO(B/E)  MLFQ   VRUNTIME       VDEADLINE      TICKS    SWITCHES"
    };
    fb.draw_str_clipped(
        cx + 12,
        th_y,
        cw.saturating_sub(24),
        tbl_header,
        ACCENT_CYAN,
        Some(BG_CARD),
    );
    fb.draw_hline(cx + 10, th_y + 18, cw.saturating_sub(20), BORDER_CARD);

    let row_h = 20usize;
    for (idx, t) in tasks.iter().enumerate() {
        let ry = th_y + 22 + idx * row_h;
        if ry + 16 > tbl_y.saturating_add(tbl_h).saturating_sub(6) {
            break;
        }
        let col = if t.state == TaskState::Running || t.tid == st.current_tid {
            ACCENT_GREEN
        } else if t.effective_prio > t.base_prio {
            ACCENT_AMBER
        } else {
            FG_PRIMARY
        };
        if narrow_tbl {
            fb.draw_fmt_clipped(
                cx + 12,
                ry,
                cw.saturating_sub(24),
                col,
                Some(BG_CARD),
                format_args!("{}", NarrowTaskRow(t)),
            );
        } else {
            fb.draw_fmt_clipped(
                cx + 12,
                ry,
                cw.saturating_sub(24),
                col,
                Some(BG_CARD),
                format_args!(
                    "{:3}   {:<15.15}  {:<9}  {:2}/{:<2}       Q{}     {:12}   {:12}   {:6}   {:8}",
                    t.tid,
                    t.name(),
                    t.state.short_label(),
                    t.base_prio,
                    t.effective_prio,
                    t.mlfq_level,
                    t.vruntime,
                    t.vdeadline,
                    t.ticks_run,
                    t.switches,
                ),
            );
        }
    }
}

/// 将单调 TSC 时间戳精确映射至甘特图横轴像素坐标（128 位无溢出定点运算）。
#[inline]
fn tsc_to_x(tsc: u64, t_min: u64, tsc_span: u64, chart_x: usize, chart_w: usize) -> usize {
    let rel = tsc.saturating_sub(t_min).min(tsc_span);
    let px = (((rel as u128).saturating_mul(chart_w as u128)) / (tsc_span.max(1) as u128)) as usize;
    chart_x.saturating_add(px.min(chart_w))
}

fn draw_gantt_body(
    fb: &mut HudSurface<'_>,
    x: usize,
    y: usize,
    w: usize,
    h: usize,
    tasks: &[TaskSnapshot],
    gantt: &GanttPrep,
) {
    if gantt.switches.is_empty() {
        fb.draw_str_clipped(
            x,
            y + 12,
            w,
            "(no switch events recorded in trace ring yet)",
            FG_MUTED,
            Some(BG_CARD),
        );
        return;
    }

    let window = &gantt.switches;
    let n = window.len();
    let lane_count = gantt.lane_count;
    let lane_tids = &gantt.lane_tids[..lane_count];

    let label_w = if w < 640 { 112usize } else { 132usize };
    let chart_x = x + label_w;
    let chart_w = w.saturating_sub(label_w + 8);
    if chart_w < 64 {
        return;
    }

    let t_min = gantt.t_min;
    let t_max = gantt.t_max;
    let tsc_span = t_max.saturating_sub(t_min).max(1);
    let chart_end = chart_x.saturating_add(chart_w);

    // 顶部聚合总览时间轴（18px 高）
    fb.draw_str_clipped(
        x,
        y + 1,
        label_w.saturating_sub(6),
        "ALL CPU SLICES",
        ACCENT_CYAN,
        Some(BG_CARD),
    );
    fb.fill_rect(chart_x, y, chart_w, 18, BG_TRACK);
    fb.draw_rect_outline(chart_x, y, chart_w, 18, BORDER_CARD);

    // 泳道参数
    let lanes_top = y + 26;
    let avail_lanes_h = h.saturating_sub(50);
    let lane_h = (avail_lanes_h / lane_count.max(1)).clamp(16, 28);

    // 画每个泳道底轨和标签
    for (li, &tid) in lane_tids.iter().enumerate() {
        let ly = lanes_top + li * lane_h;
        let col = GANTT_PALETTE[li % GANTT_PALETTE.len()];
        let name = tasks
            .iter()
            .find(|t| t.tid == tid)
            .map(|t| t.name())
            .unwrap_or("exited");
        fb.fill_rect(x, ly + 4, 6, 10, col);
        fb.draw_fmt_clipped(
            x + 10,
            ly + 1,
            label_w.saturating_sub(14),
            FG_PRIMARY,
            Some(BG_CARD),
            format_args!("T{:<2} {:.9}", tid, name),
        );
        fb.fill_rect(
            chart_x,
            ly + 2,
            chart_w,
            lane_h.saturating_sub(6).max(8),
            BG_TRACK,
        );
    }

    // 严格按统一单调 TSC 时间轴渲染每次派发的实际运行区间 [ev[i].tsc, ev[i+1].tsc]
    for i in 0..n {
        let ev = window[i];
        let seg_t0 = ev.tsc;
        let seg_t1 = if i + 1 < n {
            window[i + 1].tsc.max(seg_t0)
        } else {
            t_max.max(seg_t0)
        };
        let x0 = tsc_to_x(seg_t0, t_min, tsc_span, chart_x, chart_w);
        let x1 = tsc_to_x(seg_t1, t_min, tsc_span, chart_x, chart_w);
        let max_seg = chart_end.saturating_sub(x0);
        if max_seg == 0 {
            continue;
        }
        let seg_w = x1.saturating_sub(x0).max(1).min(max_seg);

        if let Some(li) = lane_tids.iter().position(|&t| t == ev.to_tid) {
            let col = GANTT_PALETTE[li % GANTT_PALETTE.len()];
            // 聚合总览条
            fb.fill_rect(x0, y + 2, seg_w, 14, col);
            // 对应 TID 泳道条
            let ly = lanes_top + li * lane_h;
            let bar_h = lane_h.saturating_sub(6).max(8);
            fb.fill_rect(x0, ly + 2, seg_w, bar_h, col);
        }
    }

    // 在完全相同的单调 TSC 时间轴上标注 PIP 继承/恢复与 MLFQ Boost 事件竖线（贯穿总览与泳道区）
    let lanes_bottom = lanes_top.saturating_add(lane_count * lane_h);
    let marker_h = lanes_bottom.saturating_sub(y).max(18);
    for ev in &gantt.markers {
        let mx = tsc_to_x(ev.tsc, t_min, tsc_span, chart_x, chart_w)
            .min(chart_end.saturating_sub(1));
        let mcol = match ev.reason {
            SchedReason::PipInherit => ACCENT_AMBER,
            SchedReason::PipRestore => ACCENT_GREEN,
            _ => ACCENT_VIOLET,
        };
        fb.draw_vline(mx, y, marker_h, mcol);
    }

    // 底部时间跨度与统一 TSC 轴注记
    let axis_y = lanes_bottom + 6;
    if axis_y + 16 <= y.saturating_add(h) {
        let tick0 = window.first().map(|e| e.tick).unwrap_or(0);
        let tick1 = window.last().map(|e| e.tick).unwrap_or(tick0);
        fb.draw_fmt_clipped(
            x,
            axis_y,
            w,
            FG_MUTED,
            Some(BG_CARD),
            format_args!(
                "TSC Axis: 0 -> +{} kcyc | {} switches | Tick {} -> {} ({}t) | Markers: {} (Amber=PipInh Grn=PipRest)",
                tsc_span / 1000,
                n,
                tick0,
                tick1,
                tick1.saturating_sub(tick0),
                gantt.markers.len()
            ),
        );
    }
}

// ============================================================================
// F4 面板：Page Cache (LRU/Clock) + VFS/ext4/Btrfs + Capsicum Security Audit
// ============================================================================

fn draw_panel_fs_sec(fb: &mut HudSurface<'_>, f: &FsSecSnap) {
    let w = fb.width();
    let h = fb.height();
    if w < HUD_MIN_WIDTH || h < HUD_MIN_HEIGHT {
        return;
    }
    let pad = 12usize;
    let cx = pad;
    let cw = w.saturating_sub(pad * 2);
    let top = TOP_BAR_H + 10;
    let bottom = h.saturating_sub(FOOTER_H + 8);

    // 1. 顶部双列：左 = Page Cache (LRU/Clock)，右 = VFS Mounts & Btrfs Subvolumes
    let top_h = if bottom.saturating_sub(top) >= 620 { 252 } else { 204 };
    let left_w = (cw * 46) / 100;
    let right_x = cx + left_w + 10;
    let right_w = cw.saturating_sub(left_w + 10);

    // 左卡：Page Cache
    draw_card(
        fb,
        cx,
        top,
        left_w,
        top_h,
        "4 KiB Page Cache [C: Toggle LRU/Clock]",
        Some(format_args!("Policy: {}", f.pc.policy)),
    );

    let pm = f.pc.hit_rate_permille();
    let total_io = f.pc.hits.saturating_add(f.pc.misses);
    let mut py = top + 34;

    fb.draw_fmt_clipped(
        cx + 12,
        py,
        left_w.saturating_sub(24),
        FG_BRIGHT,
        Some(BG_CARD),
        format_args!(
            "Active Policy : {}   (Hit Rate: {}.{}%)",
            f.pc.policy,
            pm / 10,
            pm % 10
        ),
    );
    py += 24;

    // Hit / Miss 堆叠条
    let bar_w = left_w.saturating_sub(24);
    fb.draw_fmt_clipped(
        cx + 12,
        py,
        bar_w,
        FG_MUTED,
        Some(BG_CARD),
        format_args!("Hit / Miss Ratio (Hits={}  Misses={})", f.pc.hits, f.pc.misses),
    );
    py += 18;
    fb.fill_rect(cx + 12, py, bar_w, 16, BG_TRACK);
    if total_io > 0 {
        let hit_w = ((f.pc.hits.saturating_mul(bar_w as u64)) / total_io) as usize;
        let miss_w = bar_w.saturating_sub(hit_w);
        if hit_w > 0 {
            fb.fill_rect(cx + 12, py, hit_w, 16, ACCENT_GREEN);
        }
        if miss_w > 0 {
            fb.fill_rect(cx + 12 + hit_w, py, miss_w, 16, ACCENT_AMBER);
        }
    }
    fb.draw_rect_outline(cx + 12, py, bar_w, 16, BORDER_CARD);
    py += 26;

    // Cache 占用进度条
    fb.draw_fmt_clipped(
        cx + 12,
        py,
        bar_w,
        FG_MUTED,
        Some(BG_CARD),
        format_args!(
            "Occupancy: {}/{} pages ({} KiB) | Dirty: {}",
            f.pc.cached_pages,
            f.pc.capacity,
            f.pc.cached_pages * 4,
            f.pc.dirty_pages
        ),
    );
    py += 18;
    draw_bar(
        fb,
        cx + 12,
        py,
        bar_w,
        14,
        f.pc.cached_pages as u64,
        f.pc.capacity.max(1) as u64,
        ACCENT_CYAN,
    );
    py += 26;

    fb.draw_fmt_clipped(
        cx + 12,
        py,
        bar_w,
        FG_PRIMARY,
        Some(BG_CARD),
        format_args!(
            "Evictions: {}   |   Writebacks: {}   |   Dirty: {}",
            f.pc.evictions, f.pc.writebacks, f.pc.dirty_pages
        ),
    );

    // 右卡：VFS Mounts + Real Btrfs ROOT_REF Subvolumes
    draw_card(
        fb,
        right_x,
        top,
        right_w,
        top_h,
        "VFS Mounts & Native Btrfs ROOT_REF Subvolumes",
        Some(format_args!("CRC32C={:#010x} ({} nodes)", f.btrfs_crc, f.btrfs_nodes)),
    );

    let narrow = cw < 860;
    let mut my = top + 32;
    fb.draw_str_clipped(
        right_x + 12,
        my,
        right_w.saturating_sub(24),
        "MOUNTPOINT   TYPE     MODE  SOURCE",
        ACCENT_CYAN,
        Some(BG_CARD),
    );
    my += if narrow { 18 } else { 20 };
    let mount_step = if narrow { 17 } else { 19 };
    let mut shown_mounts: [Option<&MountInfo>; 5] = [None; 5];
    let mut shown_len = 0usize;
    for m in f.mounts.iter().take(5) {
        shown_mounts[shown_len] = Some(m);
        shown_len += 1;
    }
    if f.mounts.len() > 5
        && !shown_mounts[..shown_len]
            .iter()
            .any(|m| m.is_some_and(|x| x.mountpoint == "/wt"))
        && let Some(wt_m) = f.mounts.iter().find(|m| m.mountpoint == "/wt")
    {
        shown_mounts[4] = Some(wt_m);
    }
    for m in shown_mounts[..shown_len].iter().flatten() {
        if my + 16 > top.saturating_add(top_h).saturating_sub(4) {
            break;
        }
        fb.draw_fmt_clipped(
            right_x + 12,
            my,
            right_w.saturating_sub(24),
            if m.read_only { FG_PRIMARY } else { ACCENT_GREEN },
            Some(BG_CARD),
            format_args!(
                "{:<11}  {:<7}  {:<4}  {}",
                m.mountpoint,
                m.fs_type,
                if m.read_only { "RO" } else { "RW" },
                m.source
            ),
        );
        my += mount_step;
    }

    my += if narrow { 5 } else { 6 };
    if my + 24 < top.saturating_add(top_h) {
        fb.draw_hline(right_x + 10, my, right_w.saturating_sub(20), BORDER_CARD);
        my += if narrow { 7 } else { 8 };
        fb.draw_fmt_clipped(
            right_x + 12,
            my,
            right_w.saturating_sub(24),
            ACCENT_AMBER,
            Some(BG_CARD),
            format_args!("Btrfs Subvolumes ({} ROOT_ITEM/ROOT_REF entries):", f.btrfs_subvols.len()),
        );
        my += if narrow { 18 } else { 20 };
        let sv_step = if narrow { 17 } else { 18 };
        for sv in f.btrfs_subvols.iter().take(4) {
            if my + 16 > top.saturating_add(top_h).saturating_sub(4) {
                break;
            }
            fb.draw_fmt_clipped(
                right_x + 12,
                my,
                right_w.saturating_sub(24),
                if sv.read_only { ACCENT_CYAN } else { ACCENT_GREEN },
                Some(BG_CARD),
                format_args!(
                    "id={:<3} {:<14} [{}] gen={} lvl={} phys={:#x}",
                    sv.tree_id,
                    sv.name,
                    if sv.read_only { "ro" } else { "rw" },
                    sv.generation,
                    sv.level,
                    sv.root_phys
                ),
            );
            my += sv_step;
        }
    }

    // 2. 底部卡片：64-Entry Capsicum & Ring 3 User-Fault 安全审计环形缓冲
    let aud_y = top + top_h + 10;
    let aud_h = bottom.saturating_sub(aud_y);
    if aud_h < 72 {
        return;
    }
    draw_card(
        fb,
        cx,
        aud_y,
        cw,
        aud_h,
        "Capsicum Capability FD & Ring 3 Fault Security Audit Ring (64-Entry)",
        Some(format_args!(
            "Tot={} | Drv={} Rev={} | EACCES={} ECAP={} EREV={} | Flt={}",
            f.audit_st.total_events,
            f.audit_st.derives,
            f.audit_st.revokes,
            f.audit_st.cap_denials,
            f.audit_st.cap_mode_denials,
            f.audit_st.revoked_denials,
            f.audit_st.user_faults,
        )),
    );

    // M7/M8a AI-Native Checkout & 安全拦截紧凑摘要行（严格适配 1280x800 与 640x480 窄屏零溢出）
    let wt_y = aud_y + 29;
    if cw >= 860 {
        fb.draw_fmt_clipped(
            cx + 12,
            wt_y,
            cw.saturating_sub(24),
            ACCENT_TEAL,
            Some(BG_CARD),
            format_args!(
                "Checkouts: active={} snaps={} fence={} trash={} (mem={}p) | Denials: capmode={} secret={} quota={} conflict={} role={} net={}",
                f.wt.active_checkouts,
                f.wt.total_snaps,
                f.wt.fence_masks,
                f.wt.trash_pending,
                f.wt.mem_tier_pages,
                f.audit_st.cap_mode_denials,
                f.audit_st.secret_denials,
                f.audit_st.quota_denials,
                f.audit_st.conflict_denials,
                f.audit_st.role_denials,
                f.audit_st.net_denials,
            ),
        );
    } else {
        fb.draw_fmt_clipped(
            cx + 12,
            wt_y,
            cw.saturating_sub(24),
            ACCENT_TEAL,
            Some(BG_CARD),
            format_args!(
                "WT: a={} s={} f={} t={} | Deny: cap={} sec={} qta={} cnf={} rol={} net={}",
                f.wt.active_checkouts,
                f.wt.total_snaps,
                f.wt.fence_masks,
                f.wt.trash_pending,
                f.audit_st.cap_mode_denials,
                f.audit_st.secret_denials,
                f.audit_st.quota_denials,
                f.audit_st.conflict_denials,
                f.audit_st.role_denials,
                f.audit_st.net_denials,
            ),
        );
    }

    let th_y = aud_y + 47;
    fb.draw_str_clipped(
        cx + 12,
        th_y,
        cw.saturating_sub(24),
        "SEQ   TICK    PID   EVENT         FD   RIGHTS   DETAIL",
        ACCENT_CYAN,
        Some(BG_CARD),
    );
    fb.draw_hline(cx + 10, th_y + 18, cw.saturating_sub(20), BORDER_CARD);

    if f.audit_events.is_empty() {
        fb.draw_str_clipped(
            cx + 12,
            th_y + 28,
            cw.saturating_sub(24),
            "(No security audit events yet — run 'demo agent', 'demo cap' or 'demo fault' in shell)",
            FG_MUTED,
            Some(BG_CARD),
        );
        return;
    }

    let row_h = 20usize;
    let max_rows = aud_h.saturating_sub(76) / row_h;
    let start = f.audit_events.len().saturating_sub(max_rows);
    for (idx, ev) in f.audit_events[start..].iter().enumerate() {
        let ry = th_y + 22 + idx * row_h;
        if ry + 16 > aud_y.saturating_add(aud_h).saturating_sub(4) {
            break;
        }
        let col = match ev.kind {
            AuditEventKind::CapDerive => ACCENT_GREEN,
            AuditEventKind::CapRevoke => ACCENT_CYAN,
            AuditEventKind::CapModeEnter => ACCENT_VIOLET,
            AuditEventKind::CapDenied | AuditEventKind::ConflictDenied => ACCENT_AMBER,
            AuditEventKind::CapRevokedDenied
            | AuditEventKind::CapModeDenied
            | AuditEventKind::SecretDenied
            | AuditEventKind::MemQuotaDenied
            | AuditEventKind::RoleEscalationDenied
            | AuditEventKind::NetDenied
            | AuditEventKind::UserFault
            | AuditEventKind::SysretBlocked => ACCENT_RED,
        };
        if ev.kind == AuditEventKind::UserFault
            || ev.kind == AuditEventKind::SysretBlocked
            || (ev.kind == AuditEventKind::MemQuotaDenied && ev.fault_va != 0)
        {
            fb.draw_fmt_clipped(
                cx + 12,
                ry,
                cw.saturating_sub(24),
                col,
                Some(BG_CARD),
                format_args!(
                    "{:3}   {:5}   {:3}   {:<12}  --   ------   {} (va={:#x} rip={:#x})",
                    ev.seq, ev.tick, ev.pid, ev.kind.label(), ev.detail, ev.fault_va, ev.fault_rip
                ),
            );
        } else if matches!(
            ev.kind,
            AuditEventKind::CapModeEnter
                | AuditEventKind::CapModeDenied
                | AuditEventKind::SecretDenied
                | AuditEventKind::MemQuotaDenied
                | AuditEventKind::RoleEscalationDenied
                | AuditEventKind::ConflictDenied
                | AuditEventKind::NetDenied
        ) {
            fb.draw_fmt_clipped(
                cx + 12,
                ry,
                cw.saturating_sub(24),
                col,
                Some(BG_CARD),
                format_args!(
                    "{:3}   {:5}   {:3}   {:<12}  --   ------   {}",
                    ev.seq, ev.tick, ev.pid, ev.kind.label(), ev.detail
                ),
            );
        } else {
            fb.draw_fmt_clipped(
                cx + 12,
                ry,
                cw.saturating_sub(24),
                col,
                Some(BG_CARD),
                format_args!(
                    "{:3}   {:5}   {:3}   {:<12}  {:2}   {}   {} (req={} tok={})",
                    ev.seq,
                    ev.tick,
                    ev.pid,
                    ev.kind.label(),
                    ev.fd,
                    ev.rights,
                    ev.detail,
                    ev.req_rights,
                    ev.token_id
                ),
            );
        }
    }
}
