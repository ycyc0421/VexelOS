//! M4 遥测 HUD 与全栈定量微基准、M5 VMware 控制台/串口及 M7a 审计加固回归自检。

use core::sync::atomic::{AtomicBool, Ordering};

use crate::console;
use crate::kprintln;
use crate::mm::buddy;
use crate::mm::slub;
use crate::sched;

/// M4-1. 验证 4 面板 GOP 遥测 HUD (`F1`–`F4`) 在开中断 (`IF=1`) 双缓冲模式下渲染/切换及退出零泄露。
#[cfg(feature = "qemu-test")]
#[inline(never)]
pub fn test_m4_hud_render_and_switch(kernel_virt_base: u64) {
    use crate::hud::{HudController, HudPanel};

    // 预热一次使 SLUB 小对象缓存稳定，随后严格断言 Buddy 空闲帧与 SLUB 大页/活跃对象 0 泄露
    {
        let mut warm = HudController::new(kernel_virt_base);
        let _ = warm.open(HudPanel::Memory).expect("HUD warmup open must succeed on GOP");
        warm.close();
    }
    sched::reap_exited();

    let buddy_before = buddy::stats().free_frames;
    let slub_before = slub::snapshot();

    let mut hud = HudController::new(kernel_virt_base);
    let (r1, db1, if1) = hud.open(HudPanel::Memory).expect("HUD F1 open");
    assert!(r1 && db1 && if1, "HUD F1 must render double-buffered with IF=1 under CONSOLE lock");

    let (r2a, db2a, if2a) = hud.open(HudPanel::Vmm).expect("HUD F2 open");
    assert!(r2a && db2a && if2a, "HUD F2 preset 0 must render double-buffered with IF=1");
    hud.set_vmm_preset(1); // 2M HugeDemo
    let (r2b, db2b, if2b) = hud.render_now();
    assert!(r2b && db2b && if2b, "HUD F2 2M preset must render double-buffered with IF=1");
    hud.set_vmm_preset(4); // IST1 Guard
    let (r2c, db2c, if2c) = hud.render_now();
    assert!(r2c && db2c && if2c, "HUD F2 Guard preset must render double-buffered with IF=1");

    let (r3, db3, if3) = hud.open(HudPanel::Sched).expect("HUD F3 open");
    assert!(r3 && db3 && if3, "HUD F3 must render double-buffered with IF=1");

    let (r4, db4, if4) = hud.open(HudPanel::FsSec).expect("HUD F4 open");
    assert!(r4 && db4 && if4, "HUD F4 must render double-buffered with IF=1");

    hud.close();
    assert!(!console::is_hud_active(), "HUD must deactivate cleanly on close()");

    let buddy_after = buddy::stats().free_frames;
    let slub_after = slub::snapshot();
    assert_eq!(
        slub_after.total_active_objects, slub_before.total_active_objects,
        "M4 HUD leaked SLUB objects ({} -> {})",
        slub_before.total_active_objects, slub_after.total_active_objects
    );
    assert_eq!(
        slub_after.large_active_pages, slub_before.large_active_pages,
        "M4 HUD leaked SLUB large pages ({} -> {})",
        slub_before.large_active_pages, slub_after.large_active_pages
    );
    assert_eq!(
        buddy_after, buddy_before,
        "M4 HUD leaked Buddy frames ({} -> {})",
        buddy_before, buddy_after
    );
    crate::hud::verify_narrow_task_row_bounds();

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m M4 Telemetry HUD (F1-F4): double-buffered IF=1 render/switch & zero-leak exit verified (buddy {}=={})",
        buddy_before,
        buddy_after
    );
}

/// M4-2. 验证完整 M4 `bench-all` 定量微基准套件（4 大套件、防生产文件误删、隔离缓存对比、零泄露、ext4 临时文件彻底清理）。
#[cfg(feature = "qemu-test")]
#[inline(never)]
pub fn test_m4_bench_all() {
    use crate::fs::vfs::{self, FileType, VfsError};

    // P0-1a 回归验证：绝不提前 unlink 旧固定路径 `/mnt/ext4/m4_bench.tmp`！
    // - 若路径已存在（无论文件或目录），只读快照其元信息且绝不覆盖/删除，运行 `bench-all` 后验证原对象完好无损；
    // - 若返回 `NotFound`，排他创建唯一哨兵并记录 `created_ino`，运行后验证无损且仅通过原子 `unlink_bound` 删除自建哨兵。
    const SENTINEL_PATH: &str = "/mnt/ext4/m4_bench.tmp";
    const SENTINEL_BYTES: &[u8] = b"VEXEL_M4_SENTINEL_KEEP";

    enum SentinelGuard {
        PreExisting {
            meta: vfs::Metadata,
            prefix: [u8; 32],
            prefix_len: usize,
        },
        OwnedCreated {
            ino: u64,
        },
    }

    let sentinel = match vfs::stat(SENTINEL_PATH) {
        Ok(meta) => {
            let mut prefix = [0u8; 32];
            let prefix_len = if meta.file_type == FileType::File && meta.size > 0 {
                vfs::read_bound(SENTINEL_PATH, meta.ino, 0, &mut prefix)
                    .expect("read pre-existing sentinel prefix")
            } else {
                0
            };
            SentinelGuard::PreExisting {
                meta,
                prefix,
                prefix_len,
            }
        }
        Err(VfsError::NotFound) => {
            let created = vfs::create(SENTINEL_PATH, 0o644)
                .expect("exclusively create P0-1a sentinel file");
            let wn = vfs::write_bound(SENTINEL_PATH, created.ino, 0, SENTINEL_BYTES)
                .expect("write_bound P0-1a sentinel");
            assert_eq!(wn, SENTINEL_BYTES.len());
            vfs::sync_all().expect("sync P0-1a sentinel");
            SentinelGuard::OwnedCreated { ino: created.ino }
        }
        Err(e) => panic!("unexpected vfs::stat error on P0-1a sentinel path: {}", e),
    };

    let rep = crate::verify::bench_micro::run_all_benchmarks();

    match sentinel {
        SentinelGuard::PreExisting {
            meta: orig,
            prefix,
            prefix_len,
        } => {
            let after = vfs::stat(SENTINEL_PATH)
                .expect("pre-existing object at legacy scratch path must survive bench-all intact");
            assert_eq!(after.ino, orig.ino, "bench-all replaced pre-existing inode!");
            assert_eq!(
                after.file_type, orig.file_type,
                "bench-all changed pre-existing file type!"
            );
            assert_eq!(after.size, orig.size, "bench-all modified pre-existing size!");
            assert_eq!(after.mode, orig.mode, "bench-all modified pre-existing mode!");
            assert_eq!(after.nlink, orig.nlink, "bench-all modified pre-existing nlink!");
            assert_eq!(
                after.fs_type, orig.fs_type,
                "bench-all changed pre-existing fs_type!"
            );
            assert_eq!(after, orig, "bench-all modified pre-existing stat metadata!");
            if orig.file_type == FileType::File && prefix_len > 0 {
                let mut check = [0u8; 32];
                let rn = vfs::read_bound(SENTINEL_PATH, orig.ino, 0, &mut check)
                    .expect("read_bound pre-existing file after bench-all");
                assert_eq!(
                    &check[..rn.min(prefix_len)],
                    &prefix[..prefix_len],
                    "bench-all corrupted pre-existing file contents!"
                );
            }
        }
        SentinelGuard::OwnedCreated { ino: created_ino } => {
            let after = vfs::stat_bound(SENTINEL_PATH, created_ino)
                .expect("owned P0-1a sentinel inode must survive bench-all");
            assert_eq!(after.ino, created_ino);
            assert_eq!(after.file_type, FileType::File);
            assert_eq!(after.size, SENTINEL_BYTES.len() as u64);
            let mut check_buf = [0u8; 32];
            let rn = vfs::read_bound(SENTINEL_PATH, created_ino, 0, &mut check_buf)
                .expect("read_bound owned P0-1a sentinel");
            assert_eq!(
                &check_buf[..rn],
                SENTINEL_BYTES,
                "bench-all corrupted owned sentinel file at legacy scratch path!"
            );
            vfs::unlink_bound(SENTINEL_PATH, created_ino)
                .expect("atomic unlink_bound owned P0-1a sentinel");
            vfs::sync_all().expect("sync cleanup P0-1a sentinel");
            assert!(
                matches!(vfs::stat(SENTINEL_PATH), Err(VfsError::NotFound)),
                "owned P0-1a sentinel still present after unlink_bound"
            );
        }
    }

    assert!(rep.all_ok, "M4 bench-all fail-closed all_ok gate must pass");

    let mem = rep.mem.expect("M4 bench-all Memory Suite must succeed");
    assert_eq!(mem.buddy_leaked_frames, 0, "Memory Suite leaked Buddy frames");
    assert!(mem.paging.cycles_4k_median > 0 && mem.paging.cycles_2m_median > 0);
    assert!(mem.buddy_o0_cyc_per_op > 0 && mem.buddy_o9_cyc_per_op > 0);

    let sc = rep.sched.expect("M4 bench-all Scheduler Suite must succeed");
    assert!(sc.rr.steady_switches > 0 && sc.mlfq.steady_switches > 0 && sc.eevdf.steady_switches > 0);
    assert!(
        sc.rr.wake_samples > 0 && sc.mlfq.wake_samples > 0 && sc.eevdf.wake_samples > 0,
        "All scheduler policies must record >= 1 Wake->Dispatch sample (rr={} mlfq={} eevdf={})",
        sc.rr.wake_samples,
        sc.mlfq.wake_samples,
        sc.eevdf.wake_samples
    );
    assert!(
        sc.pip_off.high_wait_ticks > sc.pip_on.high_wait_ticks,
        "PIP ON must reduce high-prio wait ticks (off={} on={})",
        sc.pip_off.high_wait_ticks,
        sc.pip_on.high_wait_ticks
    );
    assert!(sc.pip_on.pip_inherits >= 1 && sc.pip_on.pip_restores >= 1);

    let st = rep.storage.expect("M4 bench-all Storage Suite must succeed");
    assert!(st.ext4_verified, "ext4 sequential 4K read/write verification failed");
    assert!(st.ext4_cleaned, "ext4 temporary bench file was not cleaned up");
    assert!(st.ext4_write_cycles > 0 && st.ext4_read_cycles > 0 && st.ext4_unlink_cycles > 0);
    assert_eq!(
        st.cache.lru_evictions,
        st.cache.lru_misses.saturating_sub(st.cache.cache_pages as u64),
        "LRU isolated cache benchmark eviction invariant mismatch"
    );
    assert_eq!(
        st.cache.clock_evictions,
        st.cache.clock_misses.saturating_sub(st.cache.cache_pages as u64),
        "Clock isolated cache benchmark eviction invariant mismatch"
    );
    assert_ne!(
        st.cache.lru_hits, st.cache.clock_hits,
        "Isolated LRU vs Clock workload must distinguish recency vs 1-bit second-chance"
    );

    let r3 = rep.ring3.expect("M4 bench-all Ring 3 Suite must succeed");
    assert_eq!(r3.exit_code, 0, "/bin/bench_syscall.elf exited non-zero");
    assert!(r3.syscalls_delta >= 1000, "Expected >= 1000 syscalls in bench_syscall.elf");
    assert!(r3.cow_faults_delta >= 4, "Expected >= 4 CoW faults in bench_syscall.elf");
    assert_eq!(r3.buddy_leaked_frames, 0, "Ring 3 bench leaked Buddy frames");
    assert_eq!(r3.slub_leaked_objs, 0, "Ring 3 bench leaked SLUB objects");
    assert_eq!(r3.slub_leaked_large_pages, 0, "Ring 3 bench leaked SLUB large pages");

    let wl = rep.workload.expect("M6 demo workload closure must succeed");
    assert!(wl.passed, "M6 demo workload closure gate must pass");
    assert_eq!(wl.buddy_leaked_frames, 0, "demo workload leaked Buddy frames");
    assert_eq!(wl.slub_leaked_objs, 0, "demo workload leaked SLUB objects");

    let ad = rep.agent_demo.expect("M7 demo agent closure must succeed");
    assert!(ad.passed, "M7 demo agent closure gate must pass");
    assert_eq!(ad.buddy_leaked_frames, 0, "demo agent leaked Buddy frames");
    assert_eq!(ad.slub_leaked_objs, 0, "demo agent leaked SLUB objects");
    assert_eq!(ad.slub_leaked_large_pages, 0, "demo agent leaked SLUB large pages");

    let ab = rep.agent_bench.expect("M7 bench-agent suite must succeed");
    assert!(ab.all_ok, "M7 bench-agent B1-B4 fail-closed gate must pass");
    assert!(
        ab.b3.eevdf_pip_sync_inherits > 0,
        "M7 B3 EEVDF+PIP_ON+SyncGC must trigger real PIP inheritance (got {})",
        ab.b3.eevdf_pip_sync_inherits
    );
    assert!(
        ab.b3.eevdf_pip_inherits > 0,
        "M7 B3 EEVDF+PIP_ON+IDLE_GC must trigger real PIP inheritance (got {})",
        ab.b3.eevdf_pip_inherits
    );
    assert_eq!(ab.b2.split_cow_data_kib, 4);
    assert_eq!(ab.b2.full_copy_kib, 2048);
    assert_eq!(ab.buddy_leaked_frames, 0, "bench-agent leaked Buddy frames");
    assert_eq!(ab.slub_leaked_objs, 0, "bench-agent leaked SLUB objects");
    assert_eq!(ab.slub_leaked_large_pages, 0, "bench-agent leaked SLUB large pages");

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m M7 AI-Native Execution Kernel (demo agent + bench-agent B1-B4): 4 PathClasses + Fence + Secret/ECAPMODE/ECONFLICT + Quota + 2M->4K + Zero-on-Free + IDLE_GC verified (buddy_leaked=0, slub_leaked=0)"
    );
    kprintln!(
        "\x1b[32m[PASS]\x1b[0m M4 Benchmark Suite (bench-all): 4 suites + workload closure verified (mem+sched+storage+ring3+workload, zero-leak=ok, ext4-clean=ok, sentinel-safe=ok)"
    );
}

/// M5-1. 验证分片 `ScanlineBuffer`（含 >4 MiB 1920×1080 跨分片读写与滚动边界）、
/// 嵌套 `console::with_batch` 单次 MMIO 提交、状态栏 `MEM used/total` 口径，以及 COM1 TX 熔断器状态机。
#[cfg(feature = "qemu-test")]
#[inline(never)]
pub fn test_m5_vmware_console_and_serial() {
    use core::sync::atomic::AtomicU32;
    use crate::console::{
        MAX_BACKBUF_CHUNK_BYTES, MAX_BACKBUF_TOTAL_BYTES, ScanlineBuffer,
    };
    use crate::serial::{self, TX_CIRCUIT_BREAKER_THRESHOLD};

    sched::reap_exited();
    let buddy_before = buddy::stats().free_frames;

    // 1. 模拟 >4 MiB 1920x1080x32 (7.91 MiB) 分片 ScanlineBuffer：每片 <= 1 MiB、跨分片像素读写/填充/滚动无损
    {
        let width = 1920usize;
        let height = 1080usize;
        let pitch = width * 4;
        let mut sb = ScanlineBuffer::try_new(width, height, pitch, 4)
            .expect("1920x1080x32 striped ScanlineBuffer allocation must succeed");
        assert!(sb.total_bytes() > 4 * 1024 * 1024);
        assert!(sb.total_bytes() <= MAX_BACKBUF_TOTAL_BYTES);
        assert!(sb.chunk_count() >= 8, "1920x1080x32 must span >= 8 <=1MiB chunks");
        assert!(
            sb.max_chunk_bytes() <= MAX_BACKBUF_CHUNK_BYTES,
            "every ScanlineBuffer chunk must be <= 1 MiB (got {})",
            sb.max_chunk_bytes()
        );

        let rpc = sb.rows_per_chunk();
        assert!(rpc > 18 && rpc < height);

        // 跨分片边界写入哨兵像素并执行跨分片矩形填充与 18px 向上滚动
        let boundary_y = rpc;
        let px_above = 0x0011_2233u32;
        let px_at = 0x00AA_BBCCu32;
        let px_below = 0x0044_5566u32;
        sb.fill_rect(10, boundary_y - 2, 16, 4, px_above);
        sb.write_pixel(15, boundary_y, px_at);
        sb.write_pixel(15, boundary_y + 18, px_below);
        assert_eq!(sb.read_pixel(10, boundary_y - 2), Some(px_above));
        assert_eq!(sb.read_pixel(15, boundary_y), Some(px_at));
        assert_eq!(sb.read_pixel(15, boundary_y + 18), Some(px_below));

        // 向上滚动 18 行（跨分片边界将 chunk 1 的行搬入 chunk 0）
        sb.scroll_rows_up(0, height, 18);
        assert_eq!(
            sb.read_pixel(15, boundary_y - 18),
            Some(px_at),
            "cross-chunk scroll_rows_up lost pixel from chunk boundary"
        );
        assert_eq!(
            sb.read_pixel(15, boundary_y),
            Some(px_below),
            "cross-chunk scroll_rows_up lost pixel below boundary"
        );

        // 超过 16 MiB 上限时必须优雅返回 None（绝不 Panic）
        assert!(
            ScanlineBuffer::try_new(4096, 2160, 4096 * 4, 4).is_none(),
            ">16 MiB ScanlineBuffer must return None gracefully"
        );
    }

    // 校验 1920x1080 分片缓冲释放后零 Buddy 帧泄漏
    let buddy_after_sb = buddy::stats().free_frames;
    assert_eq!(
        buddy_after_sb, buddy_before,
        "1920x1080 ScanlineBuffer leaked Buddy frames ({} -> {})",
        buddy_before, buddy_after_sb
    );

    // 2. 校验嵌套 console::with_batch 提前返回仍恢复计数，且整段批处理仅触发 1 次 MMIO 提交
    assert!(!console::is_batching());
    let flushes_before = console::mmio_flush_count();
    let early_ret: usize = console::with_batch(|| {
        assert!(console::is_batching());
        let inner_val = console::with_batch(|| {
            assert!(console::is_batching());
            kprintln!("[M5-SELFTEST] nested batch line 1");
            kprintln!("[M5-SELFTEST] nested batch line 2");
            assert_eq!(
                console::mmio_flush_count(),
                flushes_before,
                "mid-batch writes must not flush GOP MMIO prematurely"
            );
            42usize
        });
        assert!(
            console::is_batching(),
            "outer batch must remain active after inner BatchGuard drops"
        );
        assert_eq!(
            console::mmio_flush_count(),
            flushes_before,
            "inner BatchGuard drop must not flush GOP MMIO while outer batch is active"
        );
        inner_val
    });
    assert_eq!(early_ret, 42);
    assert!(!console::is_batching(), "batch depth must return to 0 on exit");
    let flushes_after = console::mmio_flush_count();
    assert_eq!(
        flushes_after,
        flushes_before + 1,
        "outermost BatchGuard drop must coalesce all lines into exactly 1 MMIO flush ({} -> {})",
        flushes_before,
        flushes_after
    );

    // 3. 校验状态栏 StatusTelemetry MEM used/total 口径一致性（绝不出现 used > total 或 0/total）
    let b = buddy::stats();
    let t = console::collect_status_telemetry();
    assert_eq!(t.used_mib, b.used_mib());
    assert_eq!(t.free_mib, b.free_mib());
    assert_eq!(t.total_mib, b.total_mib());
    assert!(t.total_mib > 0, "total_mib must be > 0");
    assert!(
        t.used_mib > 0 && t.used_mib <= t.total_mib,
        "used_mib ({}) must satisfy 0 < used_mib <= total_mib ({})",
        t.used_mib,
        t.total_mib
    );
    assert!(
        t.used_mib < t.total_mib / 2,
        "sanity check: idle kernel used_mib ({}) should be small compared to total_mib ({})",
        t.used_mib,
        t.total_mib
    );

    // 4. 在完全隔离的本地原子变量上校验 COM1 TX 熔断器状态机（绝不触碰真实 COM1）
    let sim_timeouts = AtomicU32::new(0);
    let sim_avail = AtomicBool::new(true);
    for _ in 0..(TX_CIRCUIT_BREAKER_THRESHOLD - 1) {
        assert!(
            !serial::advance_tx_breaker_state(&sim_timeouts, &sim_avail, false),
            "breaker must not trip before reaching threshold"
        );
        assert!(sim_avail.load(Ordering::Acquire));
    }
    // 任意一次成功发送必须立即将连续超时计数归零
    assert!(!serial::advance_tx_breaker_state(&sim_timeouts, &sim_avail, true));
    assert_eq!(sim_timeouts.load(Ordering::Acquire), 0);
    assert!(sim_avail.load(Ordering::Acquire));

    // 连续超时达到阈值必须精确触发熔断
    for i in 1..=TX_CIRCUIT_BREAKER_THRESHOLD {
        let tripped = serial::advance_tx_breaker_state(&sim_timeouts, &sim_avail, false);
        if i < TX_CIRCUIT_BREAKER_THRESHOLD {
            assert!(!tripped && sim_avail.load(Ordering::Acquire));
        } else {
            assert!(tripped && !sim_avail.load(Ordering::Acquire));
        }
    }

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m M5 VMware Console/Scanline/Serial: 1920x1080 striped(<=1M/chunk,0-leak), nested-batch(1-flush), MEM={}/{}M, tx-breaker({}) ok",
        t.used_mib,
        t.total_mib,
        TX_CIRCUIT_BREAKER_THRESHOLD
    );
}

/// M7a 双审阻断项全量回归自检：覆盖 P0-1 (`bind_account` 配额迁移)、P0-2 (`/` 与 `/wt` 拒建)、
/// P0-3 (`PageIndex` >256 容量与移除边界)、P1-2 (53-bit `file_id` 代际 + 原子 `WorktreeFs` `ESTALE`)、
/// P1-3 (目录 rename `diff`/`apply` + 自嵌套拒绝 + `opaque` 禁复活 + 路径规范化 + 祖先目录 Fence + 二次 apply 无误报)、
/// P1-4 (`fork()` 有限配额共享账本 + `enable_zero_on_free()` 回溯标记已有私有页)、P1-5 (`AgentRole` 优先级梯度)。
#[cfg(feature = "qemu-test")]
#[inline(never)]
pub fn test_m7a_review_regressions() {
    use alloc::format;
    use alloc::sync::Arc;
    use crate::drivers::block::{BlockDevice, BlockError, SECTORS_PER_4K};
    use crate::agent::checkout::{self, CheckoutError};
    use crate::fs::page_cache::{self, DEFAULT_CACHE_CAPACITY};
    use crate::fs::vfs::{self, VfsError};
    use crate::mm::addr::{PAGE_SIZE_4K, USER_MIN_ADDR, VirtAddr};
    use crate::mm::address_space::{AddressSpace, SandboxMemAccount};
    use crate::mm::{buddy, slub};
    use crate::mm::vma::{VmaArea, VmaFlags, VmaKind};
    use crate::mm::vmm::PageFlags;
    use crate::sched;
    use crate::sched::task::{AgentRole, PRIO_RT_LOW, SpawnConfig};
    use crate::user::{
        UserProcess,
        cap::{self, CapTable},
        syscall::{self, ECAPMODE, EINVAL},
    };

    // 1. P0-2: 严禁 `/`、`/wt` 与 `/proc` 作为 Checkout 基线
    assert_eq!(
        checkout::create_checkout("m7r_bad_root", "/", None),
        Err(CheckoutError::InvalidPath)
    );
    assert_eq!(
        checkout::create_checkout("m7r_bad_wt", "/wt", None),
        Err(CheckoutError::InvalidPath)
    );
    assert_eq!(
        checkout::create_checkout("m7r_bad_proc", "/proc", None),
        Err(CheckoutError::InvalidPath)
    );

    // 2. P0-3: 验证 PageIndex 支持 >256 缓存条目（消除 256 桶满载 IF=0 死循环与 Panic）
    {
        struct SyntheticDev {
            sectors: u64,
        }
        impl BlockDevice for SyntheticDev {
            fn name(&self) -> &str {
                "m7r-pc300"
            }
            fn sector_count(&self) -> u64 {
                self.sectors
            }
            fn read_only(&self) -> bool {
                true
            }
            fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), BlockError> {
                buf.fill((lba & 0xFF) as u8);
                Ok(())
            }
            fn write_sectors(&self, _lba: u64, _buf: &[u8]) -> Result<(), BlockError> {
                Err(BlockError::ReadOnly)
            }
            fn flush(&self) -> Result<(), BlockError> {
                Ok(())
            }
        }

        let dev: Arc<dyn BlockDevice> = Arc::new(SyntheticDev {
            sectors: 320 * SECTORS_PER_4K,
        });
        let synth_dev_id: u32 = 0x7FFF_0001;
        page_cache::set_capacity(320).expect("set_capacity(320) must succeed");
        let mut blk_buf = alloc::vec![0u8; 4096];
        for blk in 0..300u64 {
            page_cache::read_block(synth_dev_id, &dev, blk, &mut blk_buf)
                .expect("read_block across >256 PageIndex entries must succeed");
        }
        // 二次读取验证全部命中，再完整 discard_device 测试 PageIndex::remove 跨越 >256 项无死循环
        for blk in 0..300u64 {
            page_cache::read_block(synth_dev_id, &dev, blk, &mut blk_buf)
                .expect("cached read_block >256 must succeed");
        }
        page_cache::discard_device(synth_dev_id);
        page_cache::set_capacity(DEFAULT_CACHE_CAPACITY)
            .expect("restore DEFAULT_CACHE_CAPACITY must succeed");
    }

    // 3. P0-1 / P1-2 / P1-3: 在临时 ext4 基线上验证 bind_account 配额迁移、53-bit ESTALE、目录 rename diff/apply、opaque 防复活与祖先 Fence
    let base = "/mnt/ext4/.m7a_reg_base";
    let clean_tree = |root: &str| {
        let mut stack = alloc::vec![alloc::string::String::from(root)];
        let mut dirs = alloc::vec::Vec::new();
        while let Some(dir) = stack.pop() {
            let Ok(entries) = vfs::readdir(&dir) else {
                continue;
            };
            dirs.push(dir.clone());
            for e in entries {
                let child = format!("{}/{}", dir, e.name);
                if e.file_type == vfs::FileType::Dir {
                    stack.push(child);
                } else {
                    let _ = vfs::unlink(&child);
                }
            }
        }
        for d in dirs.into_iter().rev() {
            let _ = vfs::unlink(&d);
        }
    };
    clean_tree(base);
    vfs::mkdir(base, 0o755).expect("mkdir m7a_reg_base");
    vfs::mkdir(&format!("{}/src", base), 0o755).expect("mkdir src");
    vfs::mkdir(&format!("{}/cache", base), 0o755).expect("mkdir cache");
    vfs::write_all(&format!("{}/src/a.rs", base), b"pub const V: u32 = 1;\n")
        .expect("seed src/a.rs");
    vfs::write_all(&format!("{}/cache/x.o", base), b"CACHE-OBJ-V1\n").expect("seed cache/x.o");
    let _ = vfs::sync_all();

    // 3a. P0-1: bind_account 原子迁移既有 MemTierFile 配额（超配额拒绑，足额精确扣费）
    {
        let wt_id = checkout::create_checkout("m7r_bind", base, None).expect("create m7r_bind");
        let payload_8k = alloc::vec![0x42u8; 8192]; // 2 页
        vfs::write_all("/wt/m7r_bind/src/a.rs", &payload_8k).expect("write 2 pages");
        let tight_acc = Arc::new(SandboxMemAccount::new_unlimited());
        let _ = tight_acc.tighten_quota(1);
        assert_eq!(
            checkout::bind_account(wt_id, Arc::clone(&tight_acc)),
            Err(CheckoutError::QuotaExceeded),
            "bind_account must reject when existing upper pages exceed new account quota"
        );
        assert_eq!(tight_acc.wt_mem_pages(), 0);

        let ok_acc = Arc::new(SandboxMemAccount::new_unlimited());
        let _ = ok_acc.tighten_quota(3);
        checkout::bind_account(wt_id, Arc::clone(&ok_acc))
            .expect("bind_account must migrate 2 existing pages into 3-page quota");
        assert_eq!(ok_acc.wt_mem_pages(), 2);
        // 再向同一文件追加写入 2 页（总计 4 页 > 3 页上限）必须命中硬配额墙
        let payload_16k = alloc::vec![0x43u8; 16384];
        assert!(
            vfs::write_all("/wt/m7r_bind/src/a.rs", &payload_16k).is_err(),
            "post-bind write exceeding migrated quota must fail"
        );
        checkout::discard_checkout(wt_id, None, true).expect("discard m7r_bind");
        assert_eq!(ok_acc.wt_mem_pages(), 0);
    }

    // 3a-2. Astra P0-2: snap() 产生 frozen_layers（独占层 + fork() 共享层）后 bind_account 必须精确覆盖冻结层页配额且零泄漏
    {
        checkout::gc_drain();
        sched::reap_exited();
        buddy::drain_deferred_refcount_releases();
        let b_before = buddy::stats();
        let s_before = slub::snapshot();

        let payload_8k = alloc::vec![0x55u8; 8192]; // 2 页
        let payload_4k = alloc::vec![0x66u8; 4096]; // 1 页

        // (i) 独占 frozen_layers：写入 2 页 -> snap() 冻结 -> upper 清空 -> bind_account 必须计入 2 页冻结层
        let wt_ex = checkout::create_checkout("m7r_fzn_ex", base, None).expect("create m7r_fzn_ex");
        vfs::write_all("/wt/m7r_fzn_ex/src/a.rs", &payload_8k).expect("write 2 pages before snap");
        let _snap = checkout::snap_checkout(wt_ex).expect("snap m7r_fzn_ex");

        let tight_ex = Arc::new(SandboxMemAccount::new_unlimited());
        let _ = tight_ex.tighten_quota(1);
        assert_eq!(
            checkout::bind_account(wt_ex, Arc::clone(&tight_ex)),
            Err(CheckoutError::QuotaExceeded),
            "bind_account must reject when exclusive frozen_layers exceed quota"
        );
        assert_eq!(tight_ex.wt_mem_pages(), 0);
        assert_eq!(tight_ex.used_pages(), 0);

        let ok_ex = Arc::new(SandboxMemAccount::new_unlimited());
        let _ = ok_ex.tighten_quota(3);
        checkout::bind_account(wt_ex, Arc::clone(&ok_ex))
            .expect("bind_account must charge 2 exclusive frozen_layers pages into 3-page quota");
        assert_eq!(ok_ex.wt_mem_pages(), 2);
        assert_eq!(ok_ex.used_pages(), 2);
        assert!(
            vfs::write_all("/wt/m7r_fzn_ex/src/extra.rs", &payload_8k).is_err(),
            "post-bind write exceeding remaining quota after frozen_layers charge must fail"
        );
        checkout::discard_checkout(wt_ex, None, false).expect("async discard m7r_fzn_ex");
        checkout::gc_drain();
        assert_eq!(ok_ex.wt_mem_pages(), 0);
        assert_eq!(ok_ex.used_pages(), 0);

        // (ii) 跨 fork() 共享 frozen_layers（Arc::strong_count > 1）：计入新账本、支持同/跨账本重绑、销毁后严丝合缝归零
        let wt_p = checkout::create_checkout("m7r_fzn_p", base, None).expect("create m7r_fzn_p");
        vfs::write_all("/wt/m7r_fzn_p/src/a.rs", &payload_8k).expect("write 2 pages in parent");
        let wt_c =
            checkout::fork_checkout(wt_p, "m7r_fzn_c", None).expect("fork m7r_fzn_p -> m7r_fzn_c");

        let tight_sh = Arc::new(SandboxMemAccount::new_unlimited());
        let _ = tight_sh.tighten_quota(1);
        assert_eq!(
            checkout::bind_account(wt_c, Arc::clone(&tight_sh)),
            Err(CheckoutError::QuotaExceeded),
            "bind_account must reject when shared frozen_layers exceed quota"
        );
        assert_eq!(tight_sh.wt_mem_pages(), 0);

        let acc_a = Arc::new(SandboxMemAccount::new_unlimited());
        let _ = acc_a.tighten_quota(3);
        checkout::bind_account(wt_c, Arc::clone(&acc_a))
            .expect("bind_account must charge 2 shared frozen_layers pages into acc_a");
        assert_eq!(acc_a.wt_mem_pages(), 2);
        // 同账本幂等重绑绝不可重复扣费或误报超额
        checkout::bind_account(wt_c, Arc::clone(&acc_a))
            .expect("idempotent re-bind to same account must succeed without double charge");
        assert_eq!(acc_a.wt_mem_pages(), 2);

        // 跨账本重绑必须释放 acc_a 并将 2 页精准转计到 acc_b
        let acc_b = Arc::new(SandboxMemAccount::new_unlimited());
        let _ = acc_b.tighten_quota(3);
        checkout::bind_account(wt_c, Arc::clone(&acc_b))
            .expect("re-bind shared frozen_layers from acc_a to acc_b");
        assert_eq!(acc_a.wt_mem_pages(), 0);
        assert_eq!(acc_a.used_pages(), 0);
        assert_eq!(acc_b.wt_mem_pages(), 2);
        assert!(
            vfs::write_all("/wt/m7r_fzn_c/src/too_big.rs", &payload_8k).is_err(),
            "post-bind write exceeding remaining quota on shared-frozen checkout must fail"
        );
        vfs::write_all("/wt/m7r_fzn_c/src/fits.rs", &payload_4k)
            .expect("1-page write fitting remaining quota must succeed");
        assert_eq!(acc_b.wt_mem_pages(), 3);

        checkout::discard_checkout(wt_p, None, false).expect("async discard m7r_fzn_p");
        checkout::discard_checkout(wt_c, None, false).expect("async discard m7r_fzn_c");
        checkout::gc_drain();
        assert_eq!(acc_a.wt_mem_pages(), 0);
        assert_eq!(acc_b.wt_mem_pages(), 0);
        assert_eq!(acc_b.used_pages(), 0);

        drop(tight_ex);
        drop(ok_ex);
        drop(tight_sh);
        drop(acc_a);
        drop(acc_b);
        drop(payload_8k);
        drop(payload_4k);
        checkout::gc_drain();
        sched::reap_exited();
        buddy::drain_deferred_refcount_releases();
        let b_after = buddy::stats();
        let s_after = slub::snapshot();
        let buddy_leaked = ((b_before.free_frames as isize) - (b_after.free_frames as isize))
            - ((b_after.slab_frames as isize) - (b_before.slab_frames as isize));
        let slub_leaked = (s_after.total_active_objects as isize)
            - (s_before.total_active_objects as isize);
        let slub_large_leaked = (s_after.large_active_pages as isize)
            - (s_before.large_active_pages as isize);
        assert_eq!(
            buddy_leaked, 0,
            "frozen_layers bind_account + gc_drain leaked Buddy frames ({})",
            buddy_leaked
        );
        assert_eq!(
            slub_leaked, 0,
            "frozen_layers bind_account + gc_drain leaked SLUB objects ({})",
            slub_leaked
        );
        assert_eq!(
            slub_large_leaked, 0,
            "frozen_layers bind_account + gc_drain leaked SLUB large pages ({})",
            slub_large_leaked
        );
    }

    // 3a-3. Astra P0-1: 已进入 cap_mode 且已绑定的进程传 arg1 == 0 必须先返回 ECAPMODE 并增加审计计数
    {
        let bound_as = AddressSpace::new_user().expect("cap_mode bound AddressSpace");
        let bound_ct = CapTable::new_with_stdio().expect("cap_mode bound CapTable");
        let bound_proc = UserProcess::new_with_lineage(
            0,
            bound_as,
            bound_ct,
            true,
            0x0001_0001,
            alloc::vec::Vec::new(),
        );
        let aud0 = cap::audit_stats().cap_mode_denials;
        assert_eq!(
            syscall::test_sandbox_bind_wt(&bound_proc, 0),
            ECAPMODE,
            "cap_mode bound process passing wt_id=0 must return ECAPMODE before EINVAL"
        );
        let aud1 = cap::audit_stats().cap_mode_denials;
        assert_eq!(
            aud1,
            aud0 + 1,
            "cap_mode bound process passing wt_id=0 must record CapModeDenied audit event"
        );
        assert_eq!(
            syscall::test_sandbox_bind_wt(&bound_proc, 0x0001_0001),
            0,
            "cap_mode bound process passing identical bound wt_id must remain idempotent Ok(0)"
        );
        assert_eq!(cap::audit_stats().cap_mode_denials, aud1);

        let unbound_as = AddressSpace::new_user().expect("cap_mode unbound AddressSpace");
        let unbound_ct = CapTable::new_with_stdio().expect("cap_mode unbound CapTable");
        let unbound_proc =
            UserProcess::new_with_lineage(0, unbound_as, unbound_ct, true, 0, alloc::vec::Vec::new());
        assert_eq!(
            syscall::test_sandbox_bind_wt(&unbound_proc, 0),
            EINVAL,
            "cap_mode unbound process (cur==0) passing wt_id=0 must return EINVAL"
        );
        assert_eq!(cap::audit_stats().cap_mode_denials, aud1);
        assert_eq!(
            syscall::test_sandbox_bind_wt(&unbound_proc, 0x0001_0001),
            ECAPMODE,
            "cap_mode unbound process passing non-zero wt_id must return ECAPMODE"
        );
        assert_eq!(cap::audit_stats().cap_mode_denials, aud1 + 1);
    }

    // 3b. P1-2: 53-bit file_id 含 generation + 同名槽位复用后旧 ino 原子返回 VfsError::Stale
    {
        let wt1 = checkout::create_checkout("m7r_gen", base, None).expect("create gen1");
        let m1 = vfs::stat("/wt/m7r_gen/src/a.rs").expect("stat gen1");
        let (s1, g1, _, _) = checkout::decode_file_id(m1.ino);
        assert!(s1 >= 1 && g1 >= 1);
        checkout::discard_checkout(wt1, None, true).expect("discard gen1");

        let wt2 = checkout::create_checkout("m7r_gen", base, None).expect("create gen2");
        let m2 = vfs::stat("/wt/m7r_gen/src/a.rs").expect("stat gen2");
        let (s2, g2, _, _) = checkout::decode_file_id(m2.ino);
        assert_eq!(s1, s2);
        assert_ne!(g1, g2, "reused slot must advance file_id generation");
        assert_ne!(m1.ino, m2.ino);
        assert_eq!(
            vfs::stat_bound("/wt/m7r_gen/src/a.rs", m1.ino),
            Err(VfsError::Stale)
        );
        let mut rbuf = [0u8; 32];
        assert_eq!(
            vfs::read_bound("/wt/m7r_gen/src/a.rs", m1.ino, 0, &mut rbuf),
            Err(VfsError::Stale)
        );
        checkout::discard_checkout(wt2, None, true).expect("discard gen2");
    }

    // 3c. P1-3: 路径规范化 + 自嵌套拒绝 + 非空目录拒删 + 目录 rename diff/apply + opaque 防复活 + 二次 apply + 祖先目录 Fence
    {
        assert_eq!(
            checkout::normalize_rel_path("./src//a.rs").as_deref(),
            Ok("src/a.rs")
        );
        assert_eq!(
            checkout::normalize_rel_path("src/../etc"),
            Err(CheckoutError::InvalidPath)
        );

        let wt = checkout::create_checkout("m7r_dir", base, None).expect("create m7r_dir");
        // 祖先目录 Fence bump 必须屏蔽下属 cache/x.o
        assert!(vfs::stat("/wt/m7r_dir/cache/x.o").is_ok());
        checkout::bump_fence_for_path(&format!("{}/cache", base)).expect("bump cache dir fence");
        assert_eq!(
            vfs::stat("/wt/m7r_dir/cache/x.o"),
            Err(VfsError::NotFound),
            "directory fence bump must mask descendant Cache files"
        );

        // 自嵌套目录重命名必须拒绝
        assert_eq!(
            checkout::rename_in_checkout(wt, "src", "src/sub", false),
            Err(CheckoutError::InvalidPath)
        );
        // 非空目录 unlink 必须拒绝
        assert_eq!(
            checkout::unlink_in_checkout(wt, "src", false),
            Err(CheckoutError::NotEmpty)
        );
        // 目录重命名 src -> src_moved
        checkout::rename_in_checkout(wt, "src", "src_moved", false)
            .expect("rename src -> src_moved");
        // 在已迁走目录路径重新 mkdir("src")：opaque=true 必须阻断下层基线 src/a.rs 幽灵复活！
        vfs::mkdir("/wt/m7r_dir/src", 0o755).expect("mkdir opaque src");
        assert_eq!(
            vfs::stat("/wt/m7r_dir/src/a.rs"),
            Err(VfsError::NotFound),
            "opaque dir must not resurrect deleted baseline files"
        );
        assert!(
            vfs::readdir("/wt/m7r_dir/src")
                .expect("readdir opaque src")
                .is_empty()
        );
        // diff 必须精确包含 ('D', "src/a.rs") 与 ('A', "src_moved/a.rs")
        let (diffs, truncated) = checkout::diff_checkout(wt).expect("diff renamed dir");
        assert!(!truncated, "2-entry diff must not be truncated");
        assert!(
            diffs.iter().any(|(t, p)| *t == 'D' && p == "src/a.rs"),
            "diff must include deleted old path src/a.rs"
        );
        assert!(
            diffs.iter().any(|(t, p)| *t == 'A' && p == "src_moved/a.rs"),
            "diff must include renamed new path src_moved/a.rs"
        );
        // apply 落盘 2 项变更（新增 src_moved/a.rs + 删除 src/a.rs），随后清空已提交层并刷新基线；
        // 即使在 1 页紧配额且已 snap 冻结下，二次 apply 也必须严格幂等返回 Ok(0)、0 diffs、目标文件完好且零 MemTier/Buddy 泄漏！
        let mem_tier_0 = checkout::telemetry().mem_tier_pages;
        let tight_apply_acc = Arc::new(SandboxMemAccount::new_unlimited());
        let _ = tight_apply_acc.tighten_quota(1);
        checkout::bind_account(wt, Arc::clone(&tight_apply_acc))
            .expect("bind 1-page account before apply");
        let _snap = checkout::snap_checkout(wt).expect("snap renamed dir before apply");
        let applied = checkout::apply_checkout(wt).expect("apply renamed dir");
        assert_eq!(applied, 2);
        assert_eq!(
            vfs::read_to_vec(&format!("{}/src_moved/a.rs", base)).expect("read committed src_moved/a.rs"),
            b"pub const V: u32 = 1;\n"
        );
        assert_eq!(
            vfs::stat(&format!("{}/src/a.rs", base)),
            Err(VfsError::NotFound)
        );
        let (post_diffs, post_trunc) = checkout::diff_checkout(wt).expect("post-apply diff");
        assert!(!post_trunc && post_diffs.is_empty(), "post-apply diff must be empty");
        let post_stat = checkout::stat_checkout(wt).expect("post-apply stat");
        assert_eq!(post_stat.mem_pages, 0, "post-apply mem_pages must be cleared to 0");
        assert_eq!(post_stat.snap_count, 0, "post-apply frozen_layers must be cleared to 0");
        assert_eq!(tight_apply_acc.wt_mem_pages(), 0, "post-apply account wt_mem_pages must be 0");
        assert_eq!(
            checkout::telemetry().mem_tier_pages,
            mem_tier_0,
            "post-apply global mem_tier_pages must return to baseline"
        );
        let b_2nd0 = buddy::stats();
        let s_2nd0 = slub::snapshot();
        assert_eq!(
            checkout::apply_checkout(wt),
            Ok(0),
            "second apply on unchanged checkout must return Ok(0), not false ECONFLICT or destination delete"
        );
        let b_2nd1 = buddy::stats();
        let s_2nd1 = slub::snapshot();
        assert_eq!(
            b_2nd1.free_frames, b_2nd0.free_frames,
            "second idempotent apply must not leak Buddy frames"
        );
        assert_eq!(
            s_2nd1.large_active_pages, s_2nd0.large_active_pages,
            "second idempotent apply must not leak SLUB large pages"
        );
        assert_eq!(
            vfs::read_to_vec(&format!("{}/src_moved/a.rs", base)).expect("src_moved/a.rs intact after 2nd apply"),
            b"pub const V: u32 = 1;\n",
            "second apply must leave renamed destination intact on base"
        );
        assert_eq!(
            vfs::read_to_vec("/wt/m7r_dir/src_moved/a.rs").expect("read src_moved/a.rs from checkout after apply"),
            b"pub const V: u32 = 1;\n"
        );

        // 同字节不同权限 mode 的覆盖重命名绝不可被去重吞掉，必须提交源 mode（0o755）且提交后零配额/零页泄漏
        vfs::write_all_with_mode(
            "/wt/m7r_dir/src_moved/mode_src.rs",
            b"pub const V: u32 = 1;\n",
            0o755,
        )
        .expect("write identical-bytes 0o755 file");
        assert_eq!(tight_apply_acc.wt_mem_pages(), 1);
        checkout::rename_in_checkout(wt, "src_moved/mode_src.rs", "src_moved/a.rs", false)
            .expect("overwrite-rename identical bytes with 0o755 mode");
        let (mode_diffs, mode_trunc) = checkout::diff_checkout(wt).expect("diff mode-only overwrite");
        assert!(!mode_trunc);
        assert!(
            mode_diffs.iter().any(|(t, p)| *t == 'M' && p == "src_moved/a.rs"),
            "identical-bytes overwrite-rename with different mode must report 'M'"
        );
        assert_eq!(
            checkout::apply_checkout(wt),
            Ok(1),
            "mode-only overwrite-rename must apply 1 change"
        );
        assert_eq!(
            vfs::stat(&format!("{}/src_moved/a.rs", base))
                .expect("stat mode-updated base file")
                .mode
                & 0o7777,
            0o755,
            "apply_checkout must commit source mode 0o755 on identical-bytes overwrite-rename"
        );
        assert_eq!(
            checkout::apply_checkout(wt),
            Ok(0),
            "second apply after mode commit must return Ok(0)"
        );
        assert_eq!(tight_apply_acc.wt_mem_pages(), 0);
        assert_eq!(checkout::telemetry().mem_tier_pages, mem_tier_0);
        checkout::discard_checkout(wt, None, true).expect("discard m7r_dir");
        checkout::gc_drain();
        assert_eq!(checkout::telemetry().mem_tier_pages, mem_tier_0);
    }

    checkout::clear_host_change_log_prefix(base);
    clean_tree(base);
    let _ = vfs::sync_all();

    // 4. P1-4: 有限配额沙箱 fork() 共享父账本；无限配额 fork() 新建独立账本；enable_zero_on_free 回溯标记已有私有页
    {
        let finite_acc = Arc::new(SandboxMemAccount::new_unlimited());
        let _ = finite_acc.tighten_quota(4);
        let mut parent_finite =
            AddressSpace::new_user_with_account(Arc::clone(&finite_acc), false)
                .expect("finite AddressSpace");
        let child_finite = parent_finite.clone_cow().expect("clone_cow finite");
        assert!(
            Arc::ptr_eq(&parent_finite.mem_account(), &child_finite.mem_account()),
            "finite-quota sandbox fork() must share parent SandboxMemAccount"
        );
        drop(child_finite);
        drop(parent_finite);

        let mut parent_unlim = AddressSpace::new_user().expect("unlimited AddressSpace");
        let child_unlim = parent_unlim.clone_cow().expect("clone_cow unlimited");
        assert!(
            !Arc::ptr_eq(&parent_unlim.mem_account(), &child_unlim.mem_account()),
            "unlimited parent fork() should allocate independent child account"
        );
        drop(child_unlim);
        drop(parent_unlim);

        // 回溯标记既有私有可写 4K 页（如栈/.bss）：先映射页，再调用 enable_zero_on_free，释放时零化计数必递增
        let zbefore = buddy::zero_on_free_stats().0;
        {
            let mut z_as = AddressSpace::new_user().expect("zero_on_free AddressSpace");
            let va_u = USER_MIN_ADDR + 0x20000;
            z_as.insert_vma(VmaArea {
                start: va_u,
                end: va_u + PAGE_SIZE_4K,
                kind: VmaKind::UserStack,
                flags: VmaFlags::USER | VmaFlags::READ | VmaFlags::WRITE,
                name: "test.priv.stack",
            })
            .expect("insert writable stack VMA");
            let frame = buddy::alloc_user_frame_zeroed(buddy::KERNEL_BUDDY_HEADROOM_FRAMES)
                .expect("alloc test stack frame");
            z_as.map_user_page(
                VirtAddr::new(va_u),
                frame,
                PageFlags::PRESENT | PageFlags::USER | PageFlags::WRITABLE | PageFlags::NO_EXECUTE,
            )
            .expect("map private stack frame");
            z_as.enable_zero_on_free();
        }
        let zafter = buddy::zero_on_free_stats().0;
        assert!(
            zafter > zbefore,
            "enable_zero_on_free must retroactively mark existing private writable 4K pages ({} -> {})",
            zbefore,
            zafter
        );
    }

    // 5. P1-5: 校验公平带内三级 AgentRole 单调优先级梯度均低于 PRIO_RT_LOW
    {
        let p_gc = SpawnConfig::for_role(AgentRole::IdleGc).base_prio;
        let p_wk = SpawnConfig::for_role(AgentRole::Worker).base_prio;
        let p_co = SpawnConfig::for_role(AgentRole::Coordinator).base_prio;
        assert!(p_gc < p_wk && p_wk < p_co && p_co < PRIO_RT_LOW);
    }

    checkout::gc_drain();
    kprintln!(
        "\x1b[32m[PASS]\x1b[0m M7a Review Hardening Regressions: bind_account-quota + root/wt-guard + PageIndex(>256) + 53b-ESTALE + dir-rename/opaque/fence + fork-shared-quota + retroactive-zero-on-free + AgentRole-PIP ok"
    );
}

/// 仅限 `qemu-test`：在多任务 TID 1 中执行 M4 遥测 HUD 与全栈定量微基准自检套件。
#[cfg(feature = "qemu-test")]
#[inline(never)]
pub fn run_all_m4_selftests(kernel_virt_base: u64) {
    kprintln!("\x1b[1;36m--- VexelOS M4 Telemetry HUD & Quantitative Microbenchmark Self-Tests ---\x1b[0m");
    test_m4_hud_render_and_switch(kernel_virt_base);
    test_m4_bench_all();
    test_m7a_review_regressions();
    super::audit_m9::test_m9a_audit_regressions();
    super::audit_m9::test_m9b_audit_regressions();
    super::slice_c_audit::run_slice_c_audit_regressions();
    test_m5_vmware_console_and_serial();
}
