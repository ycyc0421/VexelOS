//! VexelOS M4 克制式 4 面板 GOP 实时内核遥测 HUD (`F1`–`F4` / `hud <1..4|off>`)。
//!
//! 工程原则：
//! - 零花哨动画、零复杂窗口系统、100% 面向操作系统核心原理的实时遥测；
//! - 绝不修改 M1–M3 内核语义，完全只读消费现有遥测快照与零堆分配环形缓冲区；
//! - 帧缓冲绘制与提交全程运行于开中断 (`IF=1`) 任务态 [`console::render_hud`]，
//!   绝不在持有 `IrqSpinLock` 时刷屏，保证 PIT 100 Hz 与 PS/2 IRQ1 零丢中断；
//! - 默认适配 1280×800 GOP，且严格通过安全边界与宽度裁剪优雅兼容 1024×768 / 800×600 VMware 分辨率。


mod f1_mm;
mod f2_pt;
mod f3_sched;
mod f4_agent;

#[cfg(feature = "qemu-test")]
pub use f3_sched::verify_narrow_task_row_bounds;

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
use crate::mm::buddy::{self, ORDER_2M};
use crate::mm::slub;
use crate::mm::vma::{self, VmaArea};
use crate::mm::vmm::{self, PageFlags, PageWalkResult};
use crate::sched;
use crate::sched::task::Tid;
use crate::sched::trace::{self, SchedEvent, SchedPolicy, SchedReason};
use crate::user::cap::{self, AuditStats, CapAuditEvent};
use crate::verify::sched_demo::{self as demo, PipTrialResult};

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
                    f1_mm::draw_panel_memory(fb, &buddy_st, &slub_snap, &ai_mm);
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
                    f2_pt::draw_panel_vmm(fb, &vmm_snap);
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
                    f3_sched::draw_panel_sched(fb, &st, &tasks, &cpus, &gantt, pip, pip_err);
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
                    f4_agent::draw_panel_fs_sec(fb, &fs_snap);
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

