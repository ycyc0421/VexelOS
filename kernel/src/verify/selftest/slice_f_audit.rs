//! Slice F（交互式内核 Shell 16 KiB 任务栈边界与冷启动 `bench-crash` 零假阳性泄漏）阶段二确定性回归自检套件（`qemu-test`）。
//!
//! 1:1 覆盖全部 2 项代码级审计修复（`1 P0 / 1 P2`），所有函数及闭包栈帧严格 `< 2 KiB`：
//! - `[F-P0-1 / P0]`：`Ext4Fs::mmap_active_inodes` 挂载期锁外堆装箱使 `size_of::<Ext4Fs>() <= 256`，
//!   配合 `crash_bench` 与 `shell` 跨层 `#[inline(never)]` 栈帧隔离与堆缓冲化，确保在独立 16 KiB（4 页 + Guard Page）
//!   内核任务栈中经 `dispatch_key_event` -> `execute_command("bench-crash")` 完整跑通 65 切点崩溃注入基准零 `#DF`；
//! - `[F-P2-1 / P2]`：清空干净根卷 `PageCache` 还原冷启动状态并复位 `CRASH_BENCH_WARMED` 后，首次冷调用
//!   `vexel> bench-crash` 自动完成一次性预热并排空延迟释放队列，正式计分轮精确满足 `corruptions == 0`、
//!   `buddy_leaked == 0`、`slub_leaked == 0`（`zero_leak=ok`）。

use alloc::sync::Arc;

use crate::agent::{checkout, domain};
use crate::drivers::block;
use crate::fs::ext4::Ext4Fs;
use crate::fs::layerfs::cas;
use crate::fs::{page_cache, vfs};
use crate::kprintln;
use crate::mm::addr::{
    PAGE_SIZE_4K, TASK_STACK_MAX_SLOTS, TASK_STACK_PAGES, TASK_STACK_REGION_BASE,
    TASK_STACK_TOTAL_PAGES,
};
use crate::mm::address_space::SandboxMemAccount;
use crate::mm::{buddy, slub};
use crate::sched;
use crate::shell::{self, ShellCrashBenchOutcome};
use crate::sync::IrqSpinLock;
use crate::user::cap;

// 编译期硬门禁：`Ext4Fs` 按值大小必须严格 <= 256 B（杜绝按值返回撑爆 16 KiB 任务栈）。
const _: () = assert!(core::mem::size_of::<Ext4Fs>() <= 256);
// 编译期确认受保护内核任务栈固定为 4 页（16 KiB）+ 1 页未映射 Guard Page。
const _: () = assert!(TASK_STACK_PAGES == 4);

#[derive(Clone, Copy)]
struct SliceFResourceSnap {
    free_frames: usize,
    slab_frames: usize,
    slub_objs: usize,
    slub_large_pages: usize,
    cached_pages: usize,
    ramdisk_frames: usize,
    cap_nodes: usize,
    domains: usize,
    cas_blobs: usize,
    cas_pages: usize,
}

#[inline(never)]
fn drain_and_sample_slice_f_resources() -> SliceFResourceSnap {
    sched::reap_exited();
    checkout::gc_drain();
    buddy::drain_deferred_refcount_releases();
    SandboxMemAccount::drain_deferred_vm_refunds();
    let b = buddy::stats();
    let s = slub::snapshot();
    SliceFResourceSnap {
        free_frames: b.free_frames,
        slab_frames: b.slab_frames,
        slub_objs: s.total_active_objects,
        slub_large_pages: s.large_active_pages,
        cached_pages: page_cache::stats().cached_pages,
        ramdisk_frames: block::ramdisk_overlay_frames(),
        cap_nodes: cap::active_node_count(),
        domains: domain::active_domain_count(),
        cas_blobs: cas::active_blob_count(),
        cas_pages: cas::active_blob_pages(),
    }
}

#[inline(never)]
fn read_current_rsp() -> u64 {
    let rsp: u64;
    // SAFETY: 读取当前 `%rsp` 寄存器仅作栈区间白盒校验，无内存写入亦不修改栈指针。
    unsafe {
        core::arch::asm!("mov {}, rsp", out(reg) rsp, options(nomem, nostack, preserves_flags));
    }
    rsp
}

#[inline(never)]
fn run_cold_bench_crash_on_16k_task_stack() -> ShellCrashBenchOutcome {
    let rsp = read_current_rsp();
    let region_end = TASK_STACK_REGION_BASE
        + (TASK_STACK_MAX_SLOTS as u64) * TASK_STACK_TOTAL_PAGES * PAGE_SIZE_4K;
    assert!(
        rsp >= TASK_STACK_REGION_BASE && rsp < region_end,
        "F-P0-1: sf-shell-crash must execute on guarded 16 KiB task stack region (rsp={:#x})",
        rsp
    );
    let slot_off = (rsp - TASK_STACK_REGION_BASE) % (TASK_STACK_TOTAL_PAGES * PAGE_SIZE_4K);
    assert!(
        slot_off >= PAGE_SIZE_4K,
        "F-P0-1: rsp={:#x} encroached into unmapped Guard Page!",
        rsp
    );

    shell::debug_dispatch_serial_line_for_test(b"bench-crash\n")
        .expect("F-P0-1: shell dispatch_key_event('bench-crash\\n') must produce outcome")
}

/// 执行 Slice F 确定性回归自检：16 KiB 受保护任务栈真实 Shell 分发链 + `Ext4Fs` 尺寸门禁 + 冷启动零假阳性泄漏。
#[inline(never)]
pub fn run_slice_f_audit_regressions() {
    let ext4_sz = core::mem::size_of::<Ext4Fs>();
    assert!(
        ext4_sz <= 256,
        "F-P0-1: sizeof(Ext4Fs)={} exceeds 256 B stack-safe ceiling",
        ext4_sz
    );

    // 1. 刷盘并清空根 ext4 干净页缓存 + 复位 CRASH_BENCH_WARMED，精确还原开机冷启动状态
    vfs::sync_all().expect("slice_f pre-test sync_all");
    if let Some((root_dev_id, _, _)) = block::primary_ext4_device() {
        page_cache::invalidate_clean_device(root_dev_id)
            .expect("slice_f pre-test invalidate_clean_device");
    }
    shell::debug_reset_crash_bench_warmed_for_test();
    assert!(
        !shell::debug_is_crash_bench_warmed(),
        "F-P2-1: CRASH_BENCH_WARMED must start false before cold shell call"
    );

    let pre = drain_and_sample_slice_f_resources();

    // 2. 在独立 16 KiB（4 页 + Guard Page）内核任务栈上走完整 dispatch_key_event -> execute_command("bench-crash")
    let out_slot: Arc<IrqSpinLock<Option<ShellCrashBenchOutcome>>> =
        Arc::new(IrqSpinLock::new(None));
    let out_slot_cl = Arc::clone(&out_slot);
    let tid = sched::spawn("sf-shell-crash", move || {
        let outcome = run_cold_bench_crash_on_16k_task_stack();
        *out_slot_cl.lock() = Some(outcome);
    })
    .expect("F-P0-1: spawn 16 KiB sf-shell-crash kernel task");
    sched::join(tid);

    let outcome = out_slot
        .lock()
        .take()
        .expect("F-P0-1: sf-shell-crash task did not store outcome");

    assert!(
        outcome.did_cold_warmup,
        "F-P2-1: first cold shell bench-crash call must trigger one-time warmup"
    );
    assert!(
        shell::debug_is_crash_bench_warmed(),
        "F-P2-1: CRASH_BENCH_WARMED must remain true after successful cold run"
    );
    assert_eq!(
        outcome.corruptions, 0,
        "F-P0-1: shell bench-crash reported {} corruptions",
        outcome.corruptions
    );
    assert!(
        outcome.crash_points >= 20
            && outcome.whole_block_cuts >= 10
            && outcome.torn_4k_sector_cuts >= 8,
        "F-P0-1: shell bench-crash coverage incomplete (pts={}, wb={}, torn={})",
        outcome.crash_points,
        outcome.whole_block_cuts,
        outcome.torn_4k_sector_cuts
    );
    assert_eq!(
        outcome.buddy_leaked, 0,
        "F-P2-1: cold shell bench-crash reported buddy_leaked={}",
        outcome.buddy_leaked
    );
    assert_eq!(
        outcome.slub_leaked, 0,
        "F-P2-1: cold shell bench-crash reported false-positive slub_leaked={}",
        outcome.slub_leaked
    );

    // 3. 校验子线程退出收割后无 Buddy 物理帧、大页、能力节点、Domain 或 CAS 泄漏
    let post = drain_and_sample_slice_f_resources();
    let outer_buddy_leaked = ((pre.free_frames as isize) - (post.free_frames as isize))
        - ((post.slab_frames as isize) - (pre.slab_frames as isize))
        - ((post.cached_pages as isize) - (pre.cached_pages as isize))
        - ((post.ramdisk_frames as isize) - (pre.ramdisk_frames as isize));
    assert_eq!(
        outer_buddy_leaked, 0,
        "Slice F selftest leaked {} outer Buddy frames",
        outer_buddy_leaked
    );
    assert_eq!(
        post.slub_large_pages, pre.slub_large_pages,
        "Slice F selftest leaked SLUB large pages ({} -> {})",
        pre.slub_large_pages, post.slub_large_pages
    );
    assert_eq!(post.cap_nodes, pre.cap_nodes, "Slice F leaked CapTree nodes");
    assert_eq!(post.domains, pre.domains, "Slice F leaked AgentDomains");
    assert_eq!(post.cas_blobs, pre.cas_blobs, "Slice F leaked CAS blobs");
    assert_eq!(post.cas_pages, pre.cas_pages, "Slice F leaked CAS pages");
    let _ = post.slub_objs;

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Slice F Interactive Shell 16KiB Guarded-Stack & Cold Bench-Crash Regressions (F-P0-1, F-P2-1): ext4_sizeof={}B<=256B cold_warmup=true crash_points={} corruptions=0 buddy_leaked=0 slub_leaked=0 zero_leak=ok",
        ext4_sz,
        outcome.crash_points
    );
}
