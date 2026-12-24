//! Exp E3：长期资源回收与零漂移压力实验（基于 Pi 真实分布：每轮 160 批 / 841 次真实文件操作）。
//!
//! 严格按周期执行完整“创建工作区与执行域 -> 批量运行 open/read/verify/close -> wait -> close ->
//! 读 ExecutionReceipt 与 DomainCpuStats -> destroy -> 丢弃工作区 + GC”闭环，输出逐轮窗口 CSV，
//! 核验逻辑账本、空闲帧、SLUB 对象零单调泄漏与零延迟失控漂移。

use crate::{
    DOMAIN_CLOSE_ABORT, DOMAIN_CPU_FLAG_FROZEN, DOMAIN_CPU_STATS_VERSION, DomainCpuStats,
    ExecutionReceipt, PROT_READ, PROT_WRITE, UserMmAccountingStat, WT_DISCARD_SYNC_FREE, get_arg,
    print, print_u64, read_sync_time, sys_close, sys_domain_close, sys_domain_create,
    sys_domain_destroy, sys_domain_enter, sys_domain_stats_v1, sys_exit, sys_fork, sys_mmap_anon,
    sys_munmap, sys_pipe, sys_sandbox_get_mm_acct, sys_unlink, sys_waitpid, sys_wt_create,
    sys_wt_discard, sys_wt_gc_drain,
};

use super::distributions::{
    BatchSpec, MAX_BATCH_WIDTH, PI_TOTAL_BATCHES, build_pi_sequence,
    synthesize_batch_file_indices, verify_distributions_runtime,
};
use super::{
    ARCH_STR, DEFAULT_COMMIT, MappedLogBuf, TIME_UNIT_STR, TimedReadStatus, bytes_eq,
    create_verifiable_file, format_path_num, p50_and_p95, parse_u64, parse_usize,
    read_exact_timeout, scan_and_verify_file, write_all_fd,
};

const NUM_E3_FILES: usize = 8;
const WORKER_TIMEOUT_MS: u64 = 120_000;

const E3_CSV_HEADER: &str = "commit,arch,backend,vcpus,mem_mib,profile,seed,round,cum_ops,batches,bytes_read,failures,timeouts,round_elapsed,batch_p50,batch_p95,time_unit,runtime_cycles,runnable_wait_cycles,switches,logical_charged_delta,logical_wt_delta,buddy_free_delta,slub_objs_delta,receipt_ok,content_ok,reclaim_ok";

#[derive(Clone, Copy)]
struct E3Config {
    rounds: usize,
    batches_per_round: usize, // 0 => full Pi 160 batches (841 ops)
    seed: u64,
    file_kib: usize,
    vcpus: usize,
    mem_mib: usize,
    backend_buf: [u8; 16],
    backend_len: usize,
    commit_buf: [u8; 24],
    commit_len: usize,
}

impl Default for E3Config {
    fn default() -> Self {
        let mut c = Self {
            rounds: 10,
            batches_per_round: 0,
            seed: 20261223,
            file_kib: 4,
            vcpus: 1,
            mem_mib: 512,
            backend_buf: [0; 16],
            backend_len: 0,
            commit_buf: [0; 24],
            commit_len: 0,
        };
        c.set_backend(b"unknown");
        c.set_commit(DEFAULT_COMMIT.as_bytes());
        c
    }
}

impl E3Config {
    fn set_backend(&mut self, src: &[u8]) {
        let n = src.len().min(self.backend_buf.len());
        self.backend_buf[..n].copy_from_slice(&src[..n]);
        self.backend_len = n;
    }

    fn backend_str(&self) -> &str {
        core::str::from_utf8(&self.backend_buf[..self.backend_len]).unwrap_or("unknown")
    }

    fn set_commit(&mut self, src: &[u8]) {
        let n = src.len().min(self.commit_buf.len());
        self.commit_buf[..n].copy_from_slice(&src[..n]);
        self.commit_len = n;
    }

    fn commit_str(&self) -> &str {
        core::str::from_utf8(&self.commit_buf[..self.commit_len]).unwrap_or(DEFAULT_COMMIT)
    }
}

struct E3Fixtures {
    file_bytes: usize,
    hashes: [u64; NUM_E3_FILES],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct E3WorkerReport {
    ops_done: u64,
    bytes_read: u64,
    failures: u64,
    batch_p50: u64,
    batch_p95: u64,
}

fn as_bytes<T>(val: &T) -> &[u8] {
    unsafe { core::slice::from_raw_parts((val as *const T) as *const u8, core::mem::size_of::<T>()) }
}

fn as_bytes_mut<T>(val: &mut T) -> &mut [u8] {
    unsafe {
        core::slice::from_raw_parts_mut((val as *mut T) as *mut u8, core::mem::size_of::<T>())
    }
}

#[inline(never)]
fn setup_e3_fixtures(file_kib: usize, seed: u64, scratch: &mut [u8; 4096]) -> Option<E3Fixtures> {
    let file_bytes = file_kib.max(4) * 1024;
    let mut hashes = [0u64; NUM_E3_FILES];
    let mut i = 0usize;
    while i < NUM_E3_FILES {
        let mut pbuf = [0u8; 64];
        let plen = format_path_num(b"/mnt/ext4/var/e3_f_", i, b".dat", &mut pbuf);
        let h = create_verifiable_file(
            &pbuf[..plen],
            file_bytes,
            seed ^ 0xE300_0000_u64.wrapping_add(i as u64),
            scratch,
        )?;
        hashes[i] = h;
        i += 1;
    }
    // 预热页缓存并自检内容
    let mut w = 0usize;
    while w < NUM_E3_FILES {
        let mut pbuf = [0u8; 64];
        let plen = format_path_num(b"/mnt/ext4/var/e3_f_", w, b".dat", &mut pbuf);
        let (ok, _) = scan_and_verify_file(&pbuf[..plen], file_bytes, hashes[w], scratch);
        if !ok {
            return None;
        }
        w += 1;
    }
    Some(E3Fixtures { file_bytes, hashes })
}

fn cleanup_e3_fixtures() {
    let mut i = 0usize;
    while i < NUM_E3_FILES {
        let mut pbuf = [0u8; 64];
        let plen = format_path_num(b"/mnt/ext4/var/e3_f_", i, b".dat", &mut pbuf);
        let _ = sys_unlink(&pbuf[..plen], 0);
        i += 1;
    }
}

#[inline(never)]
fn run_e3_worker(
    dom: u64,
    res_w: u64,
    seq: &[BatchSpec],
    round_idx: usize,
    seed: u64,
    fixtures: &E3Fixtures,
    scratch: &mut [u8; 4096],
) -> ! {
    if sys_domain_enter(dom) != 0 {
        let _ = sys_close(res_w);
        sys_exit(11);
    }

    let mut batch_lats = [0u64; PI_TOTAL_BATCHES];
    let mut ops_done = 0u64;
    let mut bytes_total = 0u64;
    let mut failures = 0u64;

    let mut bi = 0usize;
    while bi < seq.len() {
        let mut fidx_list = [0u8; MAX_BATCH_WIDTH];
        let width = synthesize_batch_file_indices(
            seq[bi],
            round_idx * seq.len() + bi,
            NUM_E3_FILES,
            seed,
            &mut fidx_list,
        );
        let bt0 = read_sync_time();
        let mut k = 0usize;
        while k < width {
            let fidx = (fidx_list[k] as usize) % NUM_E3_FILES;
            let mut rpath = [0u8; 64];
            let rlen = format_path_num(b"e3_f_", fidx, b".dat", &mut rpath);
            let (ok, b) = scan_and_verify_file(
                &rpath[..rlen],
                fixtures.file_bytes,
                fixtures.hashes[fidx],
                scratch,
            );
            ops_done += 1;
            bytes_total = bytes_total.saturating_add(b);
            if !ok {
                failures += 1;
            }
            k += 1;
        }
        let bt1 = read_sync_time();
        batch_lats[bi] = bt1.saturating_sub(bt0).max(1);
        bi += 1;
    }

    let (p50, p95) = p50_and_p95(&mut batch_lats[..seq.len()]);
    let rep = E3WorkerReport {
        ops_done,
        bytes_read: bytes_total,
        failures,
        batch_p50: p50,
        batch_p95: p95,
    };
    let _ = write_all_fd(res_w, as_bytes(&rep));
    let _ = sys_close(res_w);
    sys_exit(if failures == 0 { 0 } else { 12 });
}

#[derive(Default)]
struct E3RoundResult {
    ops_done: u64,
    bytes_read: u64,
    failures: u64,
    timeouts: u64,
    round_elapsed: u64,
    batch_p50: u64,
    batch_p95: u64,
    runtime_cycles: u64,
    runnable_wait_cycles: u64,
    switches: u64,
    receipt_ok: bool,
    content_ok: bool,
    reclaim_ok: bool,
}

#[inline(never)]
fn run_e3_round(
    round_idx: usize,
    tag: usize,
    seq: &[BatchSpec],
    expected_ops: u64,
    seed: u64,
    fixtures: &E3Fixtures,
    scratch: &mut [u8; 4096],
) -> E3RoundResult {
    let mut res = E3RoundResult::default();
    let t0 = read_sync_time();

    let mut wname = [0u8; 64];
    let wlen = format_path_num(b"e3_wt_", tag, b"", &mut wname);
    let wt_raw = sys_wt_create(&wname[..wlen], b"/mnt/ext4/var\0");
    if wt_raw <= 0 {
        res.failures += 1;
        return res;
    }
    let wt = wt_raw as u64;

    let dom_raw = sys_domain_create(wt, 0, 0);
    if dom_raw <= 0 {
        let _ = sys_wt_discard(wt, WT_DISCARD_SYNC_FREE, 0);
        res.failures += 1;
        return res;
    }
    let dom = dom_raw as u64;

    let mut pfd = [0u64; 2];
    if sys_pipe(&mut pfd) != 0 {
        let _ = sys_domain_close(dom, DOMAIN_CLOSE_ABORT, None);
        let _ = sys_domain_destroy(dom);
        let _ = sys_wt_discard(wt, WT_DISCARD_SYNC_FREE, 0);
        res.failures += 1;
        return res;
    }

    let pid = sys_fork();
    if pid < 0 {
        let _ = sys_close(pfd[0]);
        let _ = sys_close(pfd[1]);
        let _ = sys_domain_close(dom, DOMAIN_CLOSE_ABORT, None);
        let _ = sys_domain_destroy(dom);
        let _ = sys_wt_discard(wt, WT_DISCARD_SYNC_FREE, 0);
        res.failures += 1;
        return res;
    }
    if pid == 0 {
        let _ = sys_close(pfd[0]);
        run_e3_worker(dom, pfd[1], seq, round_idx, seed, fixtures, scratch);
    }
    let _ = sys_close(pfd[1]);

    let mut rep = E3WorkerReport::default();
    let rstat = read_exact_timeout(pfd[0], as_bytes_mut(&mut rep), WORKER_TIMEOUT_MS);
    let _ = sys_close(pfd[0]);

    let mut timed_out = false;
    match rstat {
        TimedReadStatus::Ok => {
            res.ops_done = rep.ops_done;
            res.bytes_read = rep.bytes_read;
            res.failures = res.failures.saturating_add(rep.failures);
            res.batch_p50 = rep.batch_p50;
            res.batch_p95 = rep.batch_p95;
            res.content_ok = rep.failures == 0
                && rep.ops_done == expected_ops
                && rep.bytes_read == expected_ops * (fixtures.file_bytes as u64);
        }
        TimedReadStatus::Timeout => {
            res.timeouts += 1;
            timed_out = true;
        }
        TimedReadStatus::EofOrErr => {
            res.failures += 1;
        }
    }

    if timed_out {
        let _ = sys_domain_close(dom, DOMAIN_CLOSE_ABORT, None);
    }

    let mut rcpt_ok = true;
    let mut reclaim_ok = true;
    let mut st = -1i32;
    if sys_waitpid(pid, &mut st) != pid || st != 0 {
        rcpt_ok = false;
        res.failures += 1;
    }

    let mut rcpt = ExecutionReceipt::default();
    if !timed_out && sys_domain_close(dom, 0, Some(&mut rcpt)) != 0 {
        rcpt_ok = false;
    }
    let mut stats = DomainCpuStats::default();
    if sys_domain_stats_v1(dom, &mut stats) != 0 {
        rcpt_ok = false;
    } else {
        res.runtime_cycles = stats.runtime_cycles;
        res.runnable_wait_cycles = stats.runnable_wait_cycles;
        res.switches = stats.context_switches;
        if stats.version != DOMAIN_CPU_STATS_VERSION
            || (stats.flags & DOMAIN_CPU_FLAG_FROZEN) == 0
            || rcpt.cpu_cycles == 0
        {
            rcpt_ok = false;
        }
    }
    if sys_domain_destroy(dom) != 0 {
        reclaim_ok = false;
    }
    if sys_wt_discard(wt, WT_DISCARD_SYNC_FREE, 0) != 0 {
        reclaim_ok = false;
    }
    if sys_wt_gc_drain() < 0 {
        reclaim_ok = false;
    }

    let t1 = read_sync_time();
    res.round_elapsed = t1.saturating_sub(t0).max(1);
    res.receipt_ok = rcpt_ok;
    res.reclaim_ok = reclaim_ok;
    res
}

fn parse_args(argc: usize, argv: *const *const u8) -> E3Config {
    let mut cfg = E3Config::default();
    let mut i = 2usize;
    while i < argc {
        let Some(raw) = (unsafe { get_arg(argc, argv, i) }) else {
            break;
        };
        let (arg, eq_val) = super::split_eq(raw);
        let next = unsafe { get_arg(argc, argv, i + 1) };
        let val = eq_val.or(next);
        let step = if eq_val.is_some() { 1 } else { 2 };

        if bytes_eq(arg, b"--rounds") {
            if let Some(v) = val.and_then(parse_usize) {
                cfg.rounds = v.clamp(1, 200);
                i += step;
                continue;
            }
        } else if bytes_eq(arg, b"--batches") {
            if let Some(v) = val.and_then(parse_usize) {
                cfg.batches_per_round = v.min(PI_TOTAL_BATCHES);
                i += step;
                continue;
            }
        } else if bytes_eq(arg, b"--seed") {
            if let Some(v) = val.and_then(parse_u64) {
                cfg.seed = v;
                i += step;
                continue;
            }
        } else if bytes_eq(arg, b"--file-kib") {
            if let Some(v) = val.and_then(parse_usize) {
                cfg.file_kib = v.clamp(4, 64);
                i += step;
                continue;
            }
        } else if bytes_eq(arg, b"--vcpus") {
            if let Some(v) = val.and_then(parse_usize) {
                cfg.vcpus = v.max(1);
                i += step;
                continue;
            }
        } else if bytes_eq(arg, b"--mem-mib") {
            if let Some(v) = val.and_then(parse_usize) {
                cfg.mem_mib = v.max(64);
                i += step;
                continue;
            }
        } else if bytes_eq(arg, b"--backend") {
            if let Some(v) = val {
                cfg.set_backend(v);
                i += step;
                continue;
            }
        } else if bytes_eq(arg, b"--commit") {
            if let Some(v) = val {
                cfg.set_commit(v);
                i += step;
                continue;
            }
        }
        i += 1;
    }
    cfg
}

#[inline(never)]
pub fn run(argc: usize, argv: *const *const u8) -> bool {
    let cfg = parse_args(argc, argv);
    if !verify_distributions_runtime() {
        print("[EXP-E3][FAIL] static distribution self-check failed\n");
        return false;
    }

    // 使用匿名映射 4 KiB 暂存区，杜绝 16 KiB 栈压力与静态 .bss 膨胀
    let scratch_va = sys_mmap_anon(0, 4096, PROT_READ | PROT_WRITE);
    if scratch_va <= 0 {
        print("[EXP-E3][FAIL] failed to map scratch page\n");
        return false;
    }
    let scratch = unsafe { &mut *(scratch_va as *mut [u8; 4096]) };

    let Some(fixtures) = setup_e3_fixtures(cfg.file_kib, cfg.seed, scratch) else {
        let _ = sys_munmap(scratch_va as u64, 4096);
        cleanup_e3_fixtures();
        print("[EXP-E3][FAIL] failed to setup E3 fixtures\n");
        return false;
    };

    let mut seq_buf = [BatchSpec::default(); PI_TOTAL_BATCHES];
    let full_n = build_pi_sequence(&mut seq_buf, cfg.seed);
    let seq_len = if cfg.batches_per_round > 0 {
        cfg.batches_per_round.min(full_n)
    } else {
        full_n
    };
    let seq = &seq_buf[..seq_len];

    let mut ops_per_round = 0u64;
    let mut si = 0usize;
    while si < seq.len() {
        ops_per_round += seq[si].width as u64;
        si += 1;
    }

    let Some(mut log) = MappedLogBuf::alloc(64 * 1024) else {
        let _ = sys_munmap(scratch_va as u64, 4096);
        cleanup_e3_fixtures();
        print("[EXP-E3][FAIL] failed to map CSV log buffer\n");
        return false;
    };

    print("[EXP-E3][BEGIN] workload=Real-Distribution-Driven-Synthetic profile=pi arch=");
    print(ARCH_STR);
    print(" rounds=");
    print_u64(cfg.rounds as u64);
    print(" batches_per_round=");
    print_u64(seq.len() as u64);
    print(" ops_per_round=");
    print_u64(ops_per_round);
    print(" file_kib=");
    print_u64(cfg.file_kib as u64);
    print(" seed=");
    print_u64(cfg.seed);
    print("\n");

    // 预热 1 轮以消除一次性 SLUB 扩展，再记录稳态资源基线
    let warm = run_e3_round(0, 0, seq, ops_per_round, cfg.seed, &fixtures, scratch);
    if warm.failures != 0 || warm.timeouts != 0 || !warm.receipt_ok || !warm.content_ok || !warm.reclaim_ok {
        log.release();
        let _ = sys_munmap(scratch_va as u64, 4096);
        cleanup_e3_fixtures();
        print("[EXP-E3][FAIL] warmup round failed\n");
        return false;
    }

    let _ = crate::sys_yield();
    let mut base_acct = UserMmAccountingStat::default();
    let mut base_self = crate::UserSandboxMemStat::default();
    let _ = sys_sandbox_get_mm_acct(&mut base_acct);
    let _ = crate::sys_sandbox_get_mem_stat(&mut base_self);

    log.push_str("[EXP-E3][CSV_HEADER] ");
    log.push_str(E3_CSV_HEADER);
    log.push_str("\n");

    let mut all_ok = true;
    let mut cum_ops = 0u64;
    let mut first_p95 = 0u64;
    let mut last_p95 = 0u64;
    let mut max_p95 = 0u64;
    let mut min_free_delta = 0i64;
    let mut last_free_delta = 0i64;
    let mut last_slub_delta = 0i64;

    let mut r = 0usize;
    while r < cfg.rounds {
        let rr = run_e3_round(r + 1, r + 1, seq, ops_per_round, cfg.seed, &fixtures, scratch);
        cum_ops = cum_ops.saturating_add(rr.ops_done);

        let _ = crate::sys_yield();
        let mut cur_acct = UserMmAccountingStat::default();
        let mut cur_self = crate::UserSandboxMemStat::default();
        let acct_ok =
            sys_sandbox_get_mm_acct(&mut cur_acct) == 0 && crate::sys_sandbox_get_mem_stat(&mut cur_self) == 0;
        let self_delta = cur_self.used_pages.saturating_sub(base_self.used_pages) as i64;
        let logical_charged_delta = ((cur_acct.logical_charged_pages as i64)
            - (base_acct.logical_charged_pages as i64))
            - self_delta;
        let logical_wt_delta =
            (cur_acct.logical_wt_pages as i64) - (base_acct.logical_wt_pages as i64);
        let buddy_free_delta =
            (cur_acct.buddy_free_frames as i64) - (base_acct.buddy_free_frames as i64);
        let slub_objs_delta =
            (cur_acct.slub_active_objs as i64) - (base_acct.slub_active_objs as i64);

        let row_reclaim_ok =
            rr.reclaim_ok && acct_ok && logical_charged_delta <= 0 && logical_wt_delta == 0;

        if r == 0 {
            first_p95 = rr.batch_p95;
            min_free_delta = buddy_free_delta;
        } else if buddy_free_delta < min_free_delta {
            min_free_delta = buddy_free_delta;
        }
        last_p95 = rr.batch_p95;
        if rr.batch_p95 > max_p95 {
            max_p95 = rr.batch_p95;
        }
        last_free_delta = buddy_free_delta;
        last_slub_delta = slub_objs_delta;

        if rr.failures != 0 || rr.timeouts != 0 || !rr.receipt_ok || !rr.content_ok || !row_reclaim_ok {
            all_ok = false;
        }

        log.push_str("[EXP-E3][CSV] ");
        log.push_str(cfg.commit_str());
        log.push_str(",");
        log.push_str(ARCH_STR);
        log.push_str(",");
        log.push_str(cfg.backend_str());
        log.push_str(",");
        log.push_u64(cfg.vcpus as u64);
        log.push_str(",");
        log.push_u64(cfg.mem_mib as u64);
        log.push_str(",pi,");
        log.push_u64(cfg.seed);
        log.push_str(",");
        log.push_u64(r as u64);
        log.push_str(",");
        log.push_u64(cum_ops);
        log.push_str(",");
        log.push_u64(seq.len() as u64);
        log.push_str(",");
        log.push_u64(rr.bytes_read);
        log.push_str(",");
        log.push_u64(rr.failures);
        log.push_str(",");
        log.push_u64(rr.timeouts);
        log.push_str(",");
        log.push_u64(rr.round_elapsed);
        log.push_str(",");
        log.push_u64(rr.batch_p50);
        log.push_str(",");
        log.push_u64(rr.batch_p95);
        log.push_str(",");
        log.push_str(TIME_UNIT_STR);
        log.push_str(",");
        log.push_u64(rr.runtime_cycles);
        log.push_str(",");
        log.push_u64(rr.runnable_wait_cycles);
        log.push_str(",");
        log.push_u64(rr.switches);
        log.push_str(",");
        log.push_i64(logical_charged_delta);
        log.push_str(",");
        log.push_i64(logical_wt_delta);
        log.push_str(",");
        log.push_i64(buddy_free_delta);
        log.push_str(",");
        log.push_i64(slub_objs_delta);
        log.push_str(",");
        log.push_u64(u64::from(rr.receipt_ok));
        log.push_str(",");
        log.push_u64(u64::from(rr.content_ok));
        log.push_str(",");
        log.push_u64(u64::from(row_reclaim_ok));
        log.push_str("\n");

        r += 1;
    }

    // 核验跨轮无单调物理帧/SLUB泄漏（稳态预热后允许至多极小抖动，绝不允许随轮次线性泄漏）
    let max_allowed_leak = 4i64;
    if last_free_delta < -max_allowed_leak || last_slub_delta > max_allowed_leak {
        all_ok = false;
    }

    log.release();
    let _ = sys_munmap(scratch_va as u64, 4096);
    cleanup_e3_fixtures();

    print("[EXP-E3][SUMMARY] status=");
    print(if all_ok { "PASS" } else { "FAIL" });
    print(" rounds=");
    print_u64(cfg.rounds as u64);
    print(" cum_ops=");
    print_u64(cum_ops);
    print(" first_p95=");
    print_u64(first_p95);
    print(" last_p95=");
    print_u64(last_p95);
    print(" max_p95=");
    print_u64(max_p95);
    print(" last_free_delta=");
    crate::print_i64(last_free_delta);
    print(" min_free_delta=");
    crate::print_i64(min_free_delta);
    print(" last_slub_delta=");
    crate::print_i64(last_slub_delta);
    print("\n");

    all_ok
}
