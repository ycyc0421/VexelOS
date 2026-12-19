//! VexelOS M7 AI-Native 执行内核旗舰演示 (`demo agent`) 与定量压测套件 (`bench-agent` B1–B4)。
//!
//! 严格遵循可复现、零伪造、诚实报告安全开销的工程准则：
//! - 全部时间测量均使用序列化 `lfence; rdtsc; lfence` (`cpu::rdtsc_start` / `cpu::rdtsc_end`)，多轮统计中位数/P95/均值；
//! - 严禁硬编码或捏造任何加速比/开销数字，B4 如实报告每项安全隔离机制的真实 CPU 周期成本；
//! - 每次运行结束后强制排空 `IDLE_GC` 垃圾队列、释放共享 2 MiB 模板与临时目录，核验 `buddy_leaked == 0`、`slub_leaked == 0` 与 `ext4` 零残留。

mod suites;

pub use suites::{AgentB1Report, AgentB2Report, AgentB3Report, AgentB4Report};

use alloc::format;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::arch::{cpu, pit};
use crate::agent::checkout;
use crate::fs::page_cache;
use crate::fs::vfs;
use crate::mm::addr::{PAGE_SIZE_4K, PhysAddr, VirtAddr};
use crate::mm::address_space;
use crate::mm::buddy;
use crate::mm::slub;
use crate::mm::vmm;
use crate::sched;
use crate::user;
use crate::user::cap;
use crate::{console, kprintln};

static AGENT_INFRA_WARMED: AtomicBool = AtomicBool::new(false);

/// 一次性预热 Checkout 注册表槽位与 `wt-trash-gc` 后台线程，消除冷启动固定结构分配对零泄漏基线的干扰。
fn ensure_agent_infra_warmed() {
    checkout::ensure_trash_gc_started();
    if !AGENT_INFRA_WARMED.load(Ordering::Acquire) {
        for _ in 0..32 {
            if checkout::trash_gc_ready() {
                break;
            }
            if pit::is_calibrated() {
                sched::sleep_ticks(1);
            } else {
                sched::yield_now();
            }
        }
        if let Ok(wt_id) = checkout::create_checkout("_warm", "/etc", None) {
            // 走一次真实异步 trash 路径，预热 TRASH_SEM 等待队列与 wt-trash-gc 唤醒通道
            let _ = checkout::discard_checkout(wt_id, None, false);
        }
        checkout::gc_drain();
        if pit::is_calibrated() {
            sched::sleep_ticks(1);
        } else {
            sched::yield_now();
        }
        sched::reap_exited();
        AGENT_INFRA_WARMED.store(true, Ordering::Release);
    }
}

/// RAII 临时 ext4 目录清理守卫（确保 B1/B4 任意错误早退时绝不残留临时文件树）。
pub(super) struct Ext4TreeGuard(pub(super) &'static str);
impl Drop for Ext4TreeGuard {
    fn drop(&mut self) {
        remove_ext4_tree(self.0);
        let _ = vfs::sync_all();
    }
}

/// RAII Checkout 句柄清理守卫（确保 B1/B3/B4 错误早退时自动回收 Checkout 并排空 trash）。
pub(super) struct CheckoutCleanupGuard(pub(super) Option<u64>);
impl CheckoutCleanupGuard {
    fn disarm(&mut self) -> Option<u64> {
        self.0.take()
    }
}
impl Drop for CheckoutCleanupGuard {
    fn drop(&mut self) {
        if let Some(id) = self.0.take() {
            let _ = checkout::discard_checkout(id, None, true);
            checkout::gc_drain();
        }
    }
}

/// RAII 2 MiB 物理模板块清理守卫（防止 B2 错误早退泄漏 512 物理帧）。
pub(super) struct Template2mGuard(pub(super) Option<PhysAddr>);
impl Drop for Template2mGuard {
    fn drop(&mut self) {
        if let Some(pa) = self.0.take() {
            buddy::dec_2m_subframes_refcount_and_free(pa);
        }
    }
}

/// RAII 4 KiB 映射窗口清理守卫（防止 B2 映射循环中途出错残留 `AGENT_B2_VA` 映射）。
pub(super) struct Mapped4kGuard {
    base_va: u64,
    mapped: usize,
}
impl Drop for Mapped4kGuard {
    fn drop(&mut self) {
        for i in 0..self.mapped {
            let va = VirtAddr::new(self.base_va + (i as u64) * PAGE_SIZE_4K);
            let _ = vmm::unmap_4k(va);
        }
        self.mapped = 0;
    }
}

/// RAII 2 MiB 映射窗口清理守卫（防止 B2 错误早退残留 `AGENT_B2_VA` 2M 映射）。
pub(super) struct Mapped2mGuard {
    base_va: u64,
    active: bool,
}
impl Drop for Mapped2mGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = vmm::unmap_2m(VirtAddr::new(self.base_va));
            self.active = false;
        }
    }
}

/// RAII Capsicum 根令牌清理守卫（防止 B4 错误早退泄漏 `CAP_TREE` 节点）。
pub(super) struct CapTokenGuard(pub(super) Option<u64>);
impl Drop for CapTokenGuard {
    fn drop(&mut self) {
        if let Some(tok) = self.0.take() {
            cap::release_token(tok);
        }
    }
}

/// 纯整数计算已排序数组的中位数、P95、均值（零浮点、零 XMM）。
pub(super) fn stats_med_p95_avg(samples: &mut [u64]) -> (u64, u64, u64) {
    if samples.is_empty() {
        return (0, 0, 0);
    }
    samples.sort_unstable();
    let n = samples.len();
    let med = samples[n / 2];
    let p95_idx = ((n * 95).div_ceil(100)).saturating_sub(1).min(n - 1);
    let p95 = samples[p95_idx];
    let sum: u128 = samples.iter().map(|&x| x as u128).sum();
    let avg = (sum / (n as u128)) as u64;
    (med, p95, avg)
}

#[inline]
pub(super) fn cycles_to_us(cycles: u64, tsc_hz: u64) -> u64 {
    if tsc_hz == 0 {
        return 0;
    }
    let num = (cycles as u128)
        .saturating_mul(1_000_000u128)
        .saturating_add((tsc_hz as u128) / 2);
    (num / (tsc_hz as u128)) as u64
}

pub(super) fn current_tsc_hz() -> u64 {
    if pit::is_calibrated() {
        pit::tsc_per_tick().saturating_mul(pit::PIT_FREQ_HZ as u64)
    } else {
        0
    }
}

/// 递归删除 `/mnt/ext4` 下的临时目录树（仅限演示/基准私有目录，确保零残留）。
pub(super) fn remove_ext4_tree(root: &str) {
    if let Ok(entries) = vfs::readdir(root) {
        for e in entries {
            let child = format!("{}/{}", root, e.name);
            if e.file_type == vfs::FileType::Dir {
                remove_ext4_tree(&child);
            } else {
                let _ = vfs::unlink(&child);
            }
        }
    }
    let _ = vfs::unlink(root);
    checkout::clear_host_change_log_prefix(root);
}

// ============================================================================
// 旗舰 6 步全栈演示：`demo agent`（加载运行 Ring 3 `/bin/agent_demo.elf`）
// ============================================================================

#[derive(Clone, Copy, Debug)]
pub struct AgentDemoReport {
    pub exit_code: i32,
    pub wall_cycles: u64,
    pub secret_denials_delta: u64,
    pub capmode_denials_delta: u64,
    pub role_denials_delta: u64,
    pub conflict_denials_delta: u64,
    pub quota_denials_delta: u64,
    pub fence_masks_delta: u64,
    pub cow_2m_splits_delta: u64,
    pub zero_on_free_pages_delta: u64,
    pub buddy_leaked_frames: isize,
    pub slub_leaked_objs: isize,
    pub slub_leaked_large_pages: isize,
    pub scratch_clean: bool,
    pub passed: bool,
}

/// 执行旗舰 `demo agent` 6 步端到端闭环（在 `/mnt/ext4/.agent_demo_base` 构造真实基线 -> 运行 `/bin/agent_demo.elf` -> 零泄漏/零残留核验）。
#[inline(never)]
pub fn run_demo_agent() -> Result<AgentDemoReport, &'static str> {
    ensure_agent_infra_warmed();

    let base = "/mnt/ext4/.agent_demo_base";
    checkout::discard_by_name_prefix("agent-");
    checkout::gc_drain();
    remove_ext4_tree(base);
    let _ = vfs::sync_all();
    checkout::clear_host_change_log_prefix(base);

    // 1. 严格在构造临时基线之前采集对称零泄漏与遥测基线（与结尾 remove_ext4_tree 完全对称）
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    checkout::gc_drain();

    let buddy_before = buddy::stats();
    let slub_before = slub::snapshot();
    let pc_before = page_cache::stats();
    let rd_before = crate::drivers::block::ramdisk_overlay_frames();
    let aud_before = cap::audit_stats();
    let wt_before = checkout::telemetry();
    let splits_before = vmm::cow_2m_split_count();
    let (zfree_before, _) = buddy::zero_on_free_stats();

    // 2-3. 在真实 ext4 上建立四类路径基线工作区并运行 Ring 3 `/bin/agent_demo.elf`（任意错误早退均经统一清理收尾）
    let mut wall_cycles = 0u64;
    let run_res: Result<(u32, i32), &'static str> = (|| {
        vfs::mkdir(base, 0o755).map_err(|_| "failed to mkdir /mnt/ext4/.agent_demo_base")?;
        vfs::mkdir(&format!("{}/src", base), 0o755).map_err(|_| "failed to mkdir src")?;
        vfs::mkdir(&format!("{}/cache", base), 0o755).map_err(|_| "failed to mkdir cache")?;
        vfs::mkdir(&format!("{}/.venv", base), 0o755).map_err(|_| "failed to mkdir .venv")?;

        vfs::write_all(
            &format!("{}/src/app.rs", base),
            b"fn main() { /* baseline v1 */ }\n",
        )
        .map_err(|_| "failed to seed src/app.rs")?;
        vfs::write_all(
            &format!("{}/src/lib.rs", base),
            b"pub fn version() -> u32 { 1 }\n",
        )
        .map_err(|_| "failed to seed src/lib.rs")?;
        vfs::write_all(
            &format!("{}/cache/app.o", base),
            b"OBJ-CACHE-V1-PRE-FENCE\n",
        )
        .map_err(|_| "failed to seed cache/app.o")?;
        vfs::write_all(
            &format!("{}/.env", base),
            b"API_KEY=SUPER_SECRET_TOKEN_12345\n",
        )
        .map_err(|_| "failed to seed .env")?;
        vfs::write_all(
            &format!("{}/.venv/pyvenv.cfg", base),
            b"home = /usr/bin\n",
        )
        .map_err(|_| "failed to seed .venv/pyvenv.cfg")?;
        vfs::write_all(
            &format!("{}/notes.log", base),
            b"local-scratch-log\n",
        )
        .map_err(|_| "failed to seed notes.log")?;
        let _ = vfs::sync_all();

        let t0 = cpu::rdtsc_start();
        let elf_res = user::run_elf_and_wait("/bin/agent_demo.elf");
        wall_cycles = cpu::rdtsc_end().saturating_sub(t0);
        elf_res
    })();

    // 4. 无论成功或早退，统一清理残留 "agent-*" Checkout 槽位、共享 2M 模板、异步 trash 队列与临时基线目录
    checkout::discard_by_name_prefix("agent-");
    address_space::release_shared_template_2m();
    checkout::gc_drain();
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();

    remove_ext4_tree(base);
    let _ = vfs::sync_all();
    checkout::clear_host_change_log_prefix(base);
    let scratch_clean = vfs::stat(base).is_err();

    let buddy_after = buddy::stats();
    let slub_after = slub::snapshot();
    let pc_after = page_cache::stats();
    let rd_after = crate::drivers::block::ramdisk_overlay_frames();
    let aud_after = cap::audit_stats();
    let wt_after = checkout::telemetry();
    let splits_after = vmm::cow_2m_split_count();
    let (zfree_after, _) = buddy::zero_on_free_stats();

    let (_, exit_code) = run_res?;

    let raw_buddy_delta = (buddy_before.free_frames as isize) - (buddy_after.free_frames as isize);
    let pc_pages_delta = (pc_after.cached_pages as isize) - (pc_before.cached_pages as isize);
    let slab_frames_delta = (buddy_after.slab_frames as isize) - (buddy_before.slab_frames as isize);
    let ramdisk_delta = (rd_after as isize) - (rd_before as isize);
    let net_buddy_leaked = raw_buddy_delta - pc_pages_delta - slab_frames_delta - ramdisk_delta;
    let slub_leaked_objs = (slub_after.total_active_objects as isize)
        - (slub_before.total_active_objects as isize);
    let slub_leaked_large_pages =
        (slub_after.large_active_pages as isize) - (slub_before.large_active_pages as isize);

    let secret_denials_delta = aud_after
        .secret_denials
        .saturating_sub(aud_before.secret_denials);
    let capmode_denials_delta = aud_after
        .cap_mode_denials
        .saturating_sub(aud_before.cap_mode_denials);
    let role_denials_delta = aud_after
        .role_denials
        .saturating_sub(aud_before.role_denials);
    let conflict_denials_delta = aud_after
        .conflict_denials
        .saturating_sub(aud_before.conflict_denials);
    let quota_denials_delta = aud_after
        .quota_denials
        .saturating_sub(aud_before.quota_denials);
    let fence_masks_delta = wt_after
        .fence_masks
        .saturating_sub(wt_before.fence_masks);
    let cow_2m_splits_delta = splits_after.saturating_sub(splits_before);
    let zero_on_free_pages_delta = zfree_after.saturating_sub(zfree_before);

    let passed = exit_code == 0
        && secret_denials_delta >= 1
        && capmode_denials_delta >= 1
        && role_denials_delta >= 2
        && conflict_denials_delta >= 2
        && quota_denials_delta >= 1
        && fence_masks_delta >= 1
        && cow_2m_splits_delta >= 1
        && zero_on_free_pages_delta >= 1
        && net_buddy_leaked == 0
        && slub_leaked_objs == 0
        && slub_leaked_large_pages == 0
        && scratch_clean
        && wt_after.active_checkouts == 0
        && wt_after.mem_tier_pages == 0;

    let rep = AgentDemoReport {
        exit_code,
        wall_cycles,
        secret_denials_delta,
        capmode_denials_delta,
        role_denials_delta,
        conflict_denials_delta,
        quota_denials_delta,
        fence_masks_delta,
        cow_2m_splits_delta,
        zero_on_free_pages_delta,
        buddy_leaked_frames: net_buddy_leaked,
        slub_leaked_objs,
        slub_leaked_large_pages,
        scratch_clean,
        passed,
    };

    console::with_batch(|| {
        kprintln!("\x1b[1;36m=== VexelOS M7 AI-Native Demo Closure (`demo agent`) ===\x1b[0m");
        kprintln!(
            "  Audit Denials : secret={} capmode={} role_up={} conflict={} quota={} | FenceMasks={}",
            rep.secret_denials_delta,
            rep.capmode_denials_delta,
            rep.role_denials_delta,
            rep.conflict_denials_delta,
            rep.quota_denials_delta,
            rep.fence_masks_delta
        );
        kprintln!(
            "  Memory Safety : 2M->4K_splits={} | zero_on_free={}p | buddy_leaked={} | slub_leaked={} | large_leaked={}",
            rep.cow_2m_splits_delta,
            rep.zero_on_free_pages_delta,
            rep.buddy_leaked_frames,
            rep.slub_leaked_objs,
            rep.slub_leaked_large_pages
        );
        kprintln!(
            "[BENCH][AGENT_DEMO] exit={} wall_cyc={} secret_deny={} capmode_deny={} role_deny={} conflict_deny={} quota_deny={} fence_masks={} cow_2m_splits={} zfree_pages={} buddy_leaked={} slub_leaked={} slub_large_leaked={} scratch_clean={} status={}",
            rep.exit_code,
            rep.wall_cycles,
            rep.secret_denials_delta,
            rep.capmode_denials_delta,
            rep.role_denials_delta,
            rep.conflict_denials_delta,
            rep.quota_denials_delta,
            rep.fence_masks_delta,
            rep.cow_2m_splits_delta,
            rep.zero_on_free_pages_delta,
            rep.buddy_leaked_frames,
            rep.slub_leaked_objs,
            rep.slub_leaked_large_pages,
            rep.scratch_clean,
            if rep.passed { "pass" } else { "fail" }
        );
        if rep.passed {
            kprintln!("  \x1b[1;32mAGENT DEMO PASS\x1b[0m  (Press \x1b[33mF1\x1b[0m/\x1b[33mF4\x1b[0m to inspect live Quota/ZeroOnFree/Checkout/Audit evidence)");
        } else {
            kprintln!("  \x1b[1;31mAGENT DEMO FAIL\x1b[0m");
        }
    });

    Ok(rep)
}


#[allow(dead_code)]
#[derive(Clone, Copy, Debug)]
pub struct AgentBenchReport {
    pub b1: AgentB1Report,
    pub b2: AgentB2Report,
    pub b3: AgentB3Report,
    pub b4: AgentB4Report,
    pub buddy_leaked_frames: isize,
    pub slub_leaked_objs: isize,
    pub slub_leaked_large_pages: isize,
    pub all_ok: bool,
}


/// 运行完整 M7 `bench-agent` (B1–B4) 定量基准并输出结构化表格与机器可读 `[BENCH][AGENT_B1..B4]` 标记。
#[inline(never)]
pub fn run_bench_agent() -> Result<AgentBenchReport, &'static str> {
    ensure_agent_infra_warmed();
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    checkout::gc_drain();

    let buddy_before = buddy::stats();
    let slub_before = slub::snapshot();
    let pc_before = page_cache::stats();
    let rd_before = crate::drivers::block::ramdisk_overlay_frames();
    let tsc_hz = current_tsc_hz();

    let b1 = suites::run_b1_worktree_efficiency()?;
    let b2 = suites::run_b2_template_and_quota()?;
    let b3 = suites::run_b3_mixed_agent_tail_latency()?;
    let b4 = suites::run_b4_honest_security_overhead()?;

    address_space::release_shared_template_2m();
    checkout::gc_drain();
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();

    let buddy_after = buddy::stats();
    let slub_after = slub::snapshot();
    let pc_after = page_cache::stats();
    let rd_after = crate::drivers::block::ramdisk_overlay_frames();

    let raw_buddy_delta = (buddy_before.free_frames as isize) - (buddy_after.free_frames as isize);
    let pc_pages_delta = (pc_after.cached_pages as isize) - (pc_before.cached_pages as isize);
    let slab_frames_delta = (buddy_after.slab_frames as isize) - (buddy_before.slab_frames as isize);
    let ramdisk_delta = (rd_after as isize) - (rd_before as isize);
    let net_buddy_leaked = raw_buddy_delta - pc_pages_delta - slab_frames_delta - ramdisk_delta;
    let slub_leaked_objs = (slub_after.total_active_objects as isize)
        - (slub_before.total_active_objects as isize);
    let slub_leaked_large_pages =
        (slub_after.large_active_pages as isize) - (slub_before.large_active_pages as isize);

    let all_ok = b1.wt_create_med > 0
        && b1.copy_create_med > 0
        && b1.src_copy_create_med > 0
        && b1.wt_apply_med > 0
        && b1.wt_disk_writes == 0
        && b1.wt_mem_pages <= 2
        && b2.scan_4k_med > 0
        && b2.scan_2m_med > 0
        && b2.split_cow_data_kib == 4
        && b2.full_copy_kib == 2048
        && b2.quota_blocked
        && b2.cow_2m_splits_delta >= 1
        && b3.rr_sync_ops == b3.samples as u64
        && b3.eevdf_sync_ops == b3.samples as u64
        && b3.eevdf_pip_sync_ops == b3.samples as u64
        && b3.eevdf_pip_sync_inherits > 0
        && b3.eevdf_async_ops == b3.samples as u64
        && b3.eevdf_pip_inherits > 0
        && b4.direct_lookup_med > 0
        && b4.fenced_lookup_med > 0
        && b4.zero_on_free_med > 0
        && net_buddy_leaked == 0
        && slub_leaked_objs == 0
        && slub_leaked_large_pages == 0;

    let rep = AgentBenchReport {
        b1,
        b2,
        b3,
        b4,
        buddy_leaked_frames: net_buddy_leaked,
        slub_leaked_objs,
        slub_leaked_large_pages,
        all_ok,
    };

    print_bench_agent_report(&rep, tsc_hz);
    Ok(rep)
}

#[inline(never)]
fn print_bench_agent_report(rep: &AgentBenchReport, tsc_hz: u64) {
    let b1 = &rep.b1;
    let b2 = &rep.b2;
    let b3 = &rep.b3;
    let b4 = &rep.b4;
    console::with_batch(|| {
        kprintln!("\x1b[1;36m--- Suite 6: AI-Native Execution Kernel Benchmarks (`bench-agent` B1-B4) ---\x1b[0m");
        kprintln!(
            "  [B1 Worktree] Copy-All(12f/40K): create={}c ({}us) edit={}c snap+fork={}c discard={}c disk_wb={}",
            b1.copy_create_med,
            cycles_to_us(b1.copy_create_med, tsc_hz),
            b1.copy_edit_med,
            b1.copy_snapfork_med,
            b1.copy_discard_med,
            b1.copy_disk_writes
        );
        kprintln!(
            "  [B1 Worktree] Source-Only(4f/8K): create={}c ({}us) disk_wb={}",
            b1.src_copy_create_med,
            cycles_to_us(b1.src_copy_create_med, tsc_hz),
            b1.src_copy_disk_writes
        );
        kprintln!(
            "  [B1 Worktree] Checkout: create={}c ({}us) edit={}c snap+fork={}c discard={}c apply(1f-WAL)={}c ({}us, wb={}) gc_drain={}c mem={}p disk_wb={}",
            b1.wt_create_med,
            cycles_to_us(b1.wt_create_med, tsc_hz),
            b1.wt_edit_med,
            b1.wt_snapfork_med,
            b1.wt_discard_med,
            b1.wt_apply_med,
            cycles_to_us(b1.wt_apply_med, tsc_hz),
            b1.wt_apply_disk_writes,
            b1.wt_gc_drain_med,
            b1.wt_mem_pages,
            b1.wt_disk_writes
        );
        kprintln!(
            "[BENCH][AGENT_B1] rounds={} copy_create_med={} copy_create_us={} copy_edit_med={} copy_snapfork_med={} copy_discard_med={} copy_disk_wb={} src_copy_create_med={} src_copy_create_us={} src_copy_disk_wb={} wt_create_med={} wt_create_us={} wt_edit_med={} wt_snapfork_med={} wt_discard_med={} wt_apply_med={} wt_apply_us={} wt_apply_disk_wb={} wt_gc_drain_med={} wt_mem_pages={} wt_disk_wb={}",
            b1.rounds,
            b1.copy_create_med,
            cycles_to_us(b1.copy_create_med, tsc_hz),
            b1.copy_edit_med,
            b1.copy_snapfork_med,
            b1.copy_discard_med,
            b1.copy_disk_writes,
            b1.src_copy_create_med,
            cycles_to_us(b1.src_copy_create_med, tsc_hz),
            b1.src_copy_disk_writes,
            b1.wt_create_med,
            cycles_to_us(b1.wt_create_med, tsc_hz),
            b1.wt_edit_med,
            b1.wt_snapfork_med,
            b1.wt_discard_med,
            b1.wt_apply_med,
            cycles_to_us(b1.wt_apply_med, tsc_hz),
            b1.wt_apply_disk_writes,
            b1.wt_gc_drain_med,
            b1.wt_mem_pages,
            b1.wt_disk_writes
        );

        kprintln!(
            "  [B2 2M->4K ] 4K-RO scan med={}c p95={}c | 2M-RO scan med={}c p95={}c | CoW write={}KiB vs {}KiB (measured Buddy/account delta) | quota_blocked={}",
            b2.scan_4k_med,
            b2.scan_4k_p95,
            b2.scan_2m_med,
            b2.scan_2m_p95,
            b2.split_cow_data_kib,
            b2.full_copy_kib,
            b2.quota_blocked
        );
        kprintln!(
            "[BENCH][AGENT_B2] rounds={} scan_4k_med={} scan_4k_p95={} scan_2m_med={} scan_2m_p95={} split_cow_kib={} full_copy_kib={} cow_2m_splits={} quota_blocked={}",
            b2.rounds,
            b2.scan_4k_med,
            b2.scan_4k_p95,
            b2.scan_2m_med,
            b2.scan_2m_p95,
            b2.split_cow_data_kib,
            b2.full_copy_kib,
            b2.cow_2m_splits_delta,
            b2.quota_blocked
        );

        kprintln!(
            "  [B3 TailLat] (1)RR+PIP_OFF+SyncGC: med={}c p95={}c avg={}c | (2)EEVDF+PIP_OFF+SyncGC: med={}c p95={}c avg={}c | (3)EEVDF+PIP_ON+SyncGC: med={}c p95={}c avg={}c pip={} | (4)EEVDF+PIP_ON+IDLE_GC: med={}c p95={}c avg={}c pip={}",
            b3.rr_sync_med,
            b3.rr_sync_p95,
            b3.rr_sync_avg,
            b3.eevdf_sync_med,
            b3.eevdf_sync_p95,
            b3.eevdf_sync_avg,
            b3.eevdf_pip_sync_med,
            b3.eevdf_pip_sync_p95,
            b3.eevdf_pip_sync_avg,
            b3.eevdf_pip_sync_inherits,
            b3.eevdf_async_med,
            b3.eevdf_async_p95,
            b3.eevdf_async_avg,
            b3.eevdf_pip_inherits
        );
        kprintln!(
            "[BENCH][AGENT_B3] samples={} rr_sync_med={} rr_sync_p95={} rr_sync_avg={} rr_sync_ops={} eevdf_sync_med={} eevdf_sync_p95={} eevdf_sync_avg={} eevdf_sync_ops={} eevdf_pip_sync_med={} eevdf_pip_sync_p95={} eevdf_pip_sync_avg={} eevdf_pip_sync_ops={} eevdf_pip_sync_inherits={} eevdf_async_med={} eevdf_async_p95={} eevdf_async_avg={} eevdf_async_ops={} eevdf_pip_inherits={}",
            b3.samples,
            b3.rr_sync_med,
            b3.rr_sync_p95,
            b3.rr_sync_avg,
            b3.rr_sync_ops,
            b3.eevdf_sync_med,
            b3.eevdf_sync_p95,
            b3.eevdf_sync_avg,
            b3.eevdf_sync_ops,
            b3.eevdf_pip_sync_med,
            b3.eevdf_pip_sync_p95,
            b3.eevdf_pip_sync_avg,
            b3.eevdf_pip_sync_ops,
            b3.eevdf_pip_sync_inherits,
            b3.eevdf_async_med,
            b3.eevdf_async_p95,
            b3.eevdf_async_avg,
            b3.eevdf_async_ops,
            b3.eevdf_pip_inherits
        );

        let overlay_delta = b4.fenced_lookup_med.saturating_sub(b4.direct_lookup_med);
        let zfree_delta = b4.zero_on_free_med.saturating_sub(b4.plain_free_med);
        kprintln!(
            "  [B4 Honest ] direct_stat={}c vs fenced_wt_stat={}c (+{}c) | cap+secret_chk={}c | plain_free={}c vs zero_on_free={}c (+{}c/4K)",
            b4.direct_lookup_med,
            b4.fenced_lookup_med,
            overlay_delta,
            b4.cap_secret_check_med,
            b4.plain_free_med,
            b4.zero_on_free_med,
            zfree_delta
        );
        kprintln!(
            "[BENCH][AGENT_B4] rounds={} direct_med={} direct_p95={} fenced_med={} fenced_p95={} overlay_delta={} cap_secret_med={} plain_free_med={} zfree_med={} zfree_p95={} zfree_delta={} buddy_leaked={} slub_leaked={} slub_large_leaked={} status={}",
            b4.rounds,
            b4.direct_lookup_med,
            b4.direct_lookup_p95,
            b4.fenced_lookup_med,
            b4.fenced_lookup_p95,
            overlay_delta,
            b4.cap_secret_check_med,
            b4.plain_free_med,
            b4.zero_on_free_med,
            b4.zero_on_free_p95,
            zfree_delta,
            rep.buddy_leaked_frames,
            rep.slub_leaked_objs,
            rep.slub_leaked_large_pages,
            if rep.all_ok { "ok" } else { "fail" }
        );
    });
}
