//! Exp E2：跨执行域干扰实验（Flat EEVDF vs Hierarchical Stride + EEVDF）。
//!
//! 严格遵循 `03-VexelOS-agent-workload-replay.md` §5.2 与 §6.1–6.2：
//! - 域外协调者保存、校验并无条件恢复全局 `SCHED_CTL` 标志位（`flags_restored=1`）；
//! - 两个等权执行域（`100:100`）：前景域 A 顺序扫描可核验 64 KiB 文件集，背景域 B 通过 `fork` 继承
//!   让全部 `W ∈ {1, 2, 4}` 个并发背景 worker 归属于同一个 `weight=100` 执行域 B（支持最多 8 槽）；
//! - 严格 `READY`/`GO` 同步起跑、带超时 `epoll` 防死锁回收与全路径返回值检查；
//! - 支持无邻居基准（`workers_b=0`）与 `A1/B1`、`A1/B2`、`A1/B4` ABBA 交错配对，计时期间零串口输出，
//!   结束后输出 35 列完整 CSV，并内置 `--neg-corrupt` 确定性负例门禁。

use crate::{
    DOMAIN_CLOSE_ABORT, DOMAIN_CPU_FLAG_FROZEN, DOMAIN_CPU_STATS_VERSION,
    DOMAIN_SCHED_CTL_GET_FLAGS, DOMAIN_SCHED_CTL_SET_ACCOUNTING, DOMAIN_SCHED_CTL_SET_MODE,
    DomainCpuStats, ExecutionReceipt, UserMmAccountingStat, WT_DISCARD_SYNC_FREE, get_arg, print,
    print_i64, print_u64, read_sync_time, sys_close, sys_domain_close, sys_domain_create,
    sys_domain_destroy, sys_domain_enter, sys_domain_sched_ctl, sys_domain_set_cpu_weight,
    sys_domain_stats_v1, sys_exit, sys_fork, sys_pipe, sys_sandbox_get_mm_acct, sys_unlink,
    sys_waitpid, sys_wt_create, sys_wt_discard, sys_wt_gc_drain,
};

use super::distributions::{
    BatchSpec, MAX_BATCH_WIDTH, PI_TOTAL_BATCHES, WorkloadProfile, build_pi_sequence,
    build_tracelab_sample_sequence, sequence_totals, synthesize_batch_file_indices,
    verify_distributions_runtime,
};
use super::{
    ARCH_STR, DEFAULT_COMMIT, MappedLogBuf, TIME_UNIT_STR, TimedReadStatus, bytes_eq,
    create_verifiable_file, format_path_num, p50_and_p95, parse_u64, parse_usize, read_exact_fd,
    read_exact_timeout, scan_and_verify_file, write_all_fd,
};

const NUM_FILES_A: usize = 4;
const NUM_FILES_B: usize = 8;
const MAX_B_WORKERS: usize = 8;
const MAX_REQ_A: usize = 128;
const MAX_B_INTERVALS: usize = 160;
const WORKER_TIMEOUT_MS: u64 = 120_000;

#[repr(C)]
struct E2ScratchArena {
    io_scratch: [u8; 4096],
    a_ivs: [Interval; MAX_REQ_A],
    b_ivs: [Interval; MAX_B_INTERVALS],
    a_lats: [u64; MAX_REQ_A],
}

const E2_CSV_HEADER: &str = "commit,arch,backend,vcpus,mem_mib,profile,seed,pair,order,mode,workers_b,requests_a,requests_b,bytes_a,bytes_b,failures,timeouts,overlap_ratio,a_elapsed,a_p50,a_p95,b_elapsed,both_elapsed,cleanup_elapsed,time_unit,a_runtime,b_runtime,a_runnable_wait,b_runnable_wait,switches_a,switches_b,receipt_ok,content_ok,reclaim_ok,flags_restored";

#[derive(Clone, Copy)]
struct E2Config {
    profile: WorkloadProfile,
    pairs: usize,
    seed: u64,
    only_w: Option<usize>, // None => solo + W=1,2,4; Some(w) => solo + w (or solo if 0)
    include_solo: bool,
    req_a: usize,
    batches_b: usize, // 0 => full Pi (160) or TraceLab sample (160)
    reps_b: usize,
    file_kib: usize,
    vcpus: usize,
    mem_mib: usize,
    neg_corrupt: bool,
    backend_buf: [u8; 16],
    backend_len: usize,
    commit_buf: [u8; 24],
    commit_len: usize,
}

impl Default for E2Config {
    fn default() -> Self {
        let mut c = Self {
            profile: WorkloadProfile::Pi,
            pairs: 6,
            seed: 20261223,
            only_w: None,
            include_solo: true,
            req_a: 24,
            batches_b: 0,
            reps_b: 1,
            file_kib: 64,
            vcpus: 1,
            mem_mib: 512,
            neg_corrupt: false,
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

impl E2Config {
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

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Interval {
    start: u64,
    end: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct WorkerAHeader {
    requests_done: u64,
    bytes_read: u64,
    failures: u64,
    t_first_start: u64,
    t_last_end: u64,
    iv_count: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct WorkerBHeader {
    requests_done: u64,
    bytes_read: u64,
    failures: u64,
    actual_waves: u64,
    expected_waves: u64,
    t_first_start: u64,
    t_last_end: u64,
    iv_count: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct HelperReply {
    bytes: u64,
    ok: u64,
    t_start: u64,
    t_end: u64,
}

struct FileFixtures {
    file_bytes: usize,
    hashes_a: [u64; NUM_FILES_A],
    hashes_b: [u64; NUM_FILES_B],
}

fn as_bytes<T>(val: &T) -> &[u8] {
    unsafe { core::slice::from_raw_parts((val as *const T) as *const u8, core::mem::size_of::<T>()) }
}

fn as_bytes_mut<T>(val: &mut T) -> &mut [u8] {
    unsafe {
        core::slice::from_raw_parts_mut((val as *mut T) as *mut u8, core::mem::size_of::<T>())
    }
}

/// 通过 `SCHED_CTL` 切换全局记账与分层模式，检查负错误码并二次读回确认。
fn set_and_verify_sched_mode(accounting: bool, hier: bool) -> bool {
    let r1 = sys_domain_sched_ctl(DOMAIN_SCHED_CTL_SET_ACCOUNTING, u64::from(accounting));
    if r1 < 0 {
        return false;
    }
    let r2 = sys_domain_sched_ctl(DOMAIN_SCHED_CTL_SET_MODE, u64::from(hier));
    if r2 < 0 {
        return false;
    }
    let rb = sys_domain_sched_ctl(DOMAIN_SCHED_CTL_GET_FLAGS, 0);
    if rb < 0 {
        return false;
    }
    let want = (i64::from(accounting)) | (i64::from(hier) << 1);
    rb == want
}

fn restore_sched_flags(orig_flags: i64) -> bool {
    if orig_flags < 0 {
        return false;
    }
    let orig_acct = (orig_flags & 1) != 0;
    let orig_hier = (orig_flags & 2) != 0;
    set_and_verify_sched_mode(orig_acct, orig_hier)
}

#[inline(never)]
fn setup_e2_fixtures(
    file_kib: usize,
    seed: u64,
    scratch: &mut [u8; 4096],
) -> Option<FileFixtures> {
    let file_bytes = file_kib.max(4) * 1024;
    let mut hashes_a = [0u64; NUM_FILES_A];
    let mut hashes_b = [0u64; NUM_FILES_B];

    let mut i = 0usize;
    while i < NUM_FILES_A {
        let mut pbuf = [0u8; 64];
        let plen = format_path_num(b"/mnt/ext4/var/e2_a_", i, b".dat", &mut pbuf);
        let h = create_verifiable_file(
            &pbuf[..plen],
            file_bytes,
            seed ^ 0xA000_0000_u64.wrapping_add(i as u64),
            scratch,
        )?;
        hashes_a[i] = h;
        i += 1;
    }

    let mut j = 0usize;
    while j < NUM_FILES_B {
        let mut pbuf = [0u8; 64];
        let plen = format_path_num(b"/mnt/ext4/var/e2_b_", j, b".dat", &mut pbuf);
        let h = create_verifiable_file(
            &pbuf[..plen],
            file_bytes,
            seed ^ 0xB000_0000_u64.wrapping_add(j as u64),
            scratch,
        )?;
        hashes_b[j] = h;
        j += 1;
    }

    // 统一预热页缓存并校验所有夹具文件可读且内容完好
    let mut wi = 0usize;
    while wi < NUM_FILES_A {
        let mut pbuf = [0u8; 64];
        let plen = format_path_num(b"/mnt/ext4/var/e2_a_", wi, b".dat", &mut pbuf);
        let (ok, _) = scan_and_verify_file(&pbuf[..plen], file_bytes, hashes_a[wi], scratch);
        if !ok {
            return None;
        }
        wi += 1;
    }
    let mut wj = 0usize;
    while wj < NUM_FILES_B {
        let mut pbuf = [0u8; 64];
        let plen = format_path_num(b"/mnt/ext4/var/e2_b_", wj, b".dat", &mut pbuf);
        let (ok, _) = scan_and_verify_file(&pbuf[..plen], file_bytes, hashes_b[wj], scratch);
        if !ok {
            return None;
        }
        wj += 1;
    }

    Some(FileFixtures {
        file_bytes,
        hashes_a,
        hashes_b,
    })
}

fn cleanup_e2_fixtures() {
    let mut i = 0usize;
    while i < NUM_FILES_A {
        let mut pbuf = [0u8; 64];
        let plen = format_path_num(b"/mnt/ext4/var/e2_a_", i, b".dat", &mut pbuf);
        let _ = sys_unlink(&pbuf[..plen], 0);
        i += 1;
    }
    let mut j = 0usize;
    while j < NUM_FILES_B {
        let mut pbuf = [0u8; 64];
        let plen = format_path_num(b"/mnt/ext4/var/e2_b_", j, b".dat", &mut pbuf);
        let _ = sys_unlink(&pbuf[..plen], 0);
        j += 1;
    }
}

/// 前景域 A worker（单任务顺序扫描 Set A 可核验文件，记录每个请求的起止同步时间）。
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn run_worker_a(
    dom_a: u64,
    ready_w: u64,
    go_r: u64,
    res_w: u64,
    req_a: usize,
    fixtures: &FileFixtures,
    corrupt_first: bool,
    arena: &mut E2ScratchArena,
) -> ! {
    if sys_domain_enter(dom_a) != 0 {
        let _ = sys_close(ready_w);
        let _ = sys_close(go_r);
        let _ = sys_close(res_w);
        sys_exit(11);
    }

    if !write_all_fd(ready_w, b"R") {
        sys_exit(12);
    }
    let _ = sys_close(ready_w);

    let mut go = [0u8; 1];
    if !read_exact_fd(go_r, &mut go) || go[0] != b'G' {
        let _ = sys_close(go_r);
        let _ = sys_close(res_w);
        sys_exit(13);
    }
    let _ = sys_close(go_r);

    let req_n = req_a.min(MAX_REQ_A).max(1);
    let mut bytes_total = 0u64;
    let mut failures = 0u64;

    let mut i = 0usize;
    while i < req_n {
        let fidx = i % NUM_FILES_A;
        let mut rpath = [0u8; 64];
        let rlen = format_path_num(b"e2_a_", fidx, b".dat", &mut rpath);
        let mut exp_hash = fixtures.hashes_a[fidx];
        if corrupt_first && i == 0 {
            exp_hash ^= 1;
        }
        let t0 = read_sync_time();
        let (ok, bytes) = scan_and_verify_file(
            &rpath[..rlen],
            fixtures.file_bytes,
            exp_hash,
            &mut arena.io_scratch,
        );
        let t1 = read_sync_time();
        arena.a_ivs[i] = Interval {
            start: t0,
            end: if t1 >= t0 { t1 } else { t0 },
        };
        bytes_total = bytes_total.saturating_add(bytes);
        if !ok {
            failures += 1;
        }
        i += 1;
    }

    let hdr = WorkerAHeader {
        requests_done: req_n as u64,
        bytes_read: bytes_total,
        failures,
        t_first_start: arena.a_ivs[0].start,
        t_last_end: arena.a_ivs[req_n - 1].end,
        iv_count: req_n as u64,
    };
    let _ = write_all_fd(res_w, as_bytes(&hdr));
    let iv_bytes = unsafe {
        core::slice::from_raw_parts(
            arena.a_ivs.as_ptr() as *const u8,
            req_n * core::mem::size_of::<Interval>(),
        )
    };
    let _ = write_all_fd(res_w, iv_bytes);
    let _ = sys_close(res_w);
    sys_exit(if failures == 0 { 0 } else { 20 });
}

/// 背景域 B 内通过 `fork` 继承同一 `dom_b` 的辅助子 worker。
#[inline(never)]
fn run_b_helper(
    cmd_r: u64,
    done_w: u64,
    fixtures: &FileFixtures,
    scratch: &mut [u8; 4096],
) -> ! {
    let mut cmd = [0u8; 1];
    loop {
        if !read_exact_fd(cmd_r, &mut cmd) {
            break;
        }
        let fidx = (cmd[0] as usize) % NUM_FILES_B;
        let mut rpath = [0u8; 64];
        let rlen = format_path_num(b"e2_b_", fidx, b".dat", &mut rpath);
        let t0 = read_sync_time();
        let (ok, bytes) = scan_and_verify_file(
            &rpath[..rlen],
            fixtures.file_bytes,
            fixtures.hashes_b[fidx],
            scratch,
        );
        let t1 = read_sync_time();
        let rep = HelperReply {
            bytes,
            ok: u64::from(ok),
            t_start: t0,
            t_end: if t1 >= t0 { t1 } else { t0 },
        };
        if !write_all_fd(done_w, as_bytes(&rep)) {
            break;
        }
    }
    let _ = sys_close(cmd_r);
    let _ = sys_close(done_w);
    sys_exit(0);
}

/// 背景域 B 根 worker：先入域 `dom_b`，再在域内 `fork` 出 `W - 1` 个共享同一 `dom_b` 的辅助子进程。
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn run_worker_b_root(
    dom_b: u64,
    ready_w: u64,
    go_r: u64,
    res_w: u64,
    workers_b: usize,
    seq: &[BatchSpec],
    reps_b: usize,
    seed: u64,
    fixtures: &FileFixtures,
    arena: &mut E2ScratchArena,
) -> ! {
    let w_eff = workers_b.clamp(1, MAX_B_WORKERS);
    if sys_domain_enter(dom_b) != 0 {
        let _ = sys_close(ready_w);
        let _ = sys_close(go_r);
        let _ = sys_close(res_w);
        sys_exit(31);
    }

    let helpers = w_eff - 1;
    let mut cmd_w = [0u64; MAX_B_WORKERS];
    let mut done_r = [0u64; MAX_B_WORKERS];
    let mut hpids = [0i64; MAX_B_WORKERS];
    let mut spawned = 0usize;
    let mut spawn_ok = true;

    let mut h = 0usize;
    while h < helpers {
        let mut cp = [0u64; 2];
        let mut dp = [0u64; 2];
        if sys_pipe(&mut cp) != 0 {
            spawn_ok = false;
            break;
        }
        if sys_pipe(&mut dp) != 0 {
            let _ = sys_close(cp[0]);
            let _ = sys_close(cp[1]);
            spawn_ok = false;
            break;
        }
        let pid = sys_fork();
        if pid < 0 {
            let _ = sys_close(cp[0]);
            let _ = sys_close(cp[1]);
            let _ = sys_close(dp[0]);
            let _ = sys_close(dp[1]);
            spawn_ok = false;
            break;
        }
        if pid == 0 {
            // 关闭协调者通信管道与此前已派生 helper 的管道端，确保零多余写端残留
            let _ = sys_close(ready_w);
            let _ = sys_close(go_r);
            let _ = sys_close(res_w);
            let _ = sys_close(cp[1]);
            let _ = sys_close(dp[0]);
            let mut prev = 0usize;
            while prev < spawned {
                let _ = sys_close(cmd_w[prev]);
                let _ = sys_close(done_r[prev]);
                prev += 1;
            }
            run_b_helper(cp[0], dp[1], fixtures, &mut arena.io_scratch);
        }
        let _ = sys_close(cp[0]);
        let _ = sys_close(dp[1]);
        cmd_w[h] = cp[1];
        done_r[h] = dp[0];
        hpids[h] = pid;
        spawned += 1;
        h += 1;
    }

    if !spawn_ok {
        let mut k = 0usize;
        while k < spawned {
            let _ = sys_close(cmd_w[k]);
            let _ = sys_close(done_r[k]);
            let mut st = 0i32;
            let _ = sys_waitpid(hpids[k], &mut st);
            k += 1;
        }
        let _ = sys_close(ready_w);
        let _ = sys_close(go_r);
        let _ = sys_close(res_w);
        sys_exit(32);
    }

    // 所有 W 个域内成员就绪后再回报 READY
    if !write_all_fd(ready_w, b"R") {
        sys_exit(33);
    }
    let _ = sys_close(ready_w);

    let mut go = [0u8; 1];
    if !read_exact_fd(go_r, &mut go) || go[0] != b'G' {
        let mut k = 0usize;
        while k < spawned {
            let _ = sys_close(cmd_w[k]);
            let _ = sys_close(done_r[k]);
            let mut st = 0i32;
            let _ = sys_waitpid(hpids[k], &mut st);
            k += 1;
        }
        let _ = sys_close(go_r);
        let _ = sys_close(res_w);
        sys_exit(34);
    }
    let _ = sys_close(go_r);

    let (_, single_rep_waves) = sequence_totals(seq, w_eff);
    let expected_waves = (single_rep_waves as u64) * (reps_b.max(1) as u64);

    let mut iv_count = 0usize;
    let mut reqs_done = 0u64;
    let mut bytes_total = 0u64;
    let mut failures = 0u64;
    let mut actual_waves = 0u64;
    let mut t_first = u64::MAX;
    let mut t_last = 0u64;

    let reps = reps_b.max(1);
    let mut rep = 0usize;
    while rep < reps {
        let mut bi = 0usize;
        while bi < seq.len() {
            let spec = seq[bi];
            let mut fidx_list = [0u8; MAX_BATCH_WIDTH];
            let width = synthesize_batch_file_indices(
                spec,
                rep * seq.len() + bi,
                NUM_FILES_B,
                seed,
                &mut fidx_list,
            );
            let mut batch_start = u64::MAX;
            let mut batch_end = 0u64;

            let mut off = 0usize;
            while off < width {
                let wave_k = (width - off).min(w_eff);
                let sub_helpers = wave_k - 1;

                // 下发本波的 sub_helpers 项到辅助子进程
                let mut s = 0usize;
                while s < sub_helpers {
                    let b = [fidx_list[off + 1 + s]];
                    if !write_all_fd(cmd_w[s], &b) {
                        failures += 1;
                    }
                    s += 1;
                }

                // 根 worker 同步执行本波第 0 项
                let f0 = (fidx_list[off] as usize) % NUM_FILES_B;
                let mut rpath = [0u8; 64];
                let rlen = format_path_num(b"e2_b_", f0, b".dat", &mut rpath);
                let t0 = read_sync_time();
                let (ok0, b0) = scan_and_verify_file(
                    &rpath[..rlen],
                    fixtures.file_bytes,
                    fixtures.hashes_b[f0],
                    &mut arena.io_scratch,
                );
                let t1 = read_sync_time();
                let t1 = if t1 >= t0 { t1 } else { t0 };
                if t0 < batch_start {
                    batch_start = t0;
                }
                if t1 > batch_end {
                    batch_end = t1;
                }
                reqs_done += 1;
                bytes_total = bytes_total.saturating_add(b0);
                if !ok0 {
                    failures += 1;
                }

                // 回收本波所有辅助子进程回报
                let mut r = 0usize;
                while r < sub_helpers {
                    let mut hrep = HelperReply::default();
                    if read_exact_fd(done_r[r], as_bytes_mut(&mut hrep)) {
                        reqs_done += 1;
                        bytes_total = bytes_total.saturating_add(hrep.bytes);
                        if hrep.ok == 0 {
                            failures += 1;
                        }
                        if hrep.t_start < batch_start {
                            batch_start = hrep.t_start;
                        }
                        if hrep.t_end > batch_end {
                            batch_end = hrep.t_end;
                        }
                    } else {
                        failures += 1;
                    }
                    r += 1;
                }

                actual_waves += 1;
                off += wave_k;
            }

            if batch_start != u64::MAX {
                if batch_start < t_first {
                    t_first = batch_start;
                }
                if batch_end > t_last {
                    t_last = batch_end;
                }
                if iv_count < MAX_B_INTERVALS {
                    arena.b_ivs[iv_count] = Interval {
                        start: batch_start,
                        end: batch_end,
                    };
                    iv_count += 1;
                } else {
                    // 超过上限时并入末尾活跃区间
                    if batch_end > arena.b_ivs[MAX_B_INTERVALS - 1].end {
                        arena.b_ivs[MAX_B_INTERVALS - 1].end = batch_end;
                    }
                }
            }
            bi += 1;
        }
        rep += 1;
    }

    // 关闭命令管道使全部辅助子进程干净退出并逐个 waitpid 校验退出码
    let mut k = 0usize;
    while k < spawned {
        let _ = sys_close(cmd_w[k]);
        let _ = sys_close(done_r[k]);
        let mut st = -1i32;
        if sys_waitpid(hpids[k], &mut st) != hpids[k] || st != 0 {
            failures += 1;
        }
        k += 1;
    }

    if actual_waves != expected_waves {
        failures += 1;
    }

    let hdr = WorkerBHeader {
        requests_done: reqs_done,
        bytes_read: bytes_total,
        failures,
        actual_waves,
        expected_waves,
        t_first_start: if t_first == u64::MAX { 0 } else { t_first },
        t_last_end: t_last,
        iv_count: iv_count as u64,
    };
    let _ = write_all_fd(res_w, as_bytes(&hdr));
    let iv_bytes = unsafe {
        core::slice::from_raw_parts(
            arena.b_ivs.as_ptr() as *const u8,
            iv_count * core::mem::size_of::<Interval>(),
        )
    };
    let _ = write_all_fd(res_w, iv_bytes);
    let _ = sys_close(res_w);
    sys_exit(if failures == 0 { 0 } else { 35 });
}

/// 计算 A 请求区间与 B 在途区间并集的交集时长占比（返回 `(overlap_dur, a_total_dur)`）。
fn compute_overlap(a_ivs: &[Interval], b_ivs: &mut [Interval]) -> (u64, u64) {
    let mut a_total = 0u64;
    let mut i = 0usize;
    while i < a_ivs.len() {
        a_total = a_total.saturating_add(a_ivs[i].end.saturating_sub(a_ivs[i].start));
        i += 1;
    }
    if b_ivs.is_empty() || a_total == 0 {
        return (0, a_total);
    }

    // 对 b_ivs 按 start 排序
    let mut k = 1usize;
    while k < b_ivs.len() {
        let key = b_ivs[k];
        let mut j = k;
        while j > 0 && b_ivs[j - 1].start > key.start {
            b_ivs[j] = b_ivs[j - 1];
            j -= 1;
        }
        b_ivs[j] = key;
        k += 1;
    }

    // 原地合并重叠区间
    let mut mlen = 0usize;
    let mut idx = 0usize;
    while idx < b_ivs.len() {
        let cur = b_ivs[idx];
        if cur.end <= cur.start {
            idx += 1;
            continue;
        }
        if mlen == 0 || cur.start > b_ivs[mlen - 1].end {
            b_ivs[mlen] = cur;
            mlen += 1;
        } else if cur.end > b_ivs[mlen - 1].end {
            b_ivs[mlen - 1].end = cur.end;
        }
        idx += 1;
    }

    let merged = &b_ivs[..mlen];
    let mut overlap = 0u64;
    let mut ai = 0usize;
    while ai < a_ivs.len() {
        let a = a_ivs[ai];
        let mut bi = 0usize;
        while bi < merged.len() {
            let b = merged[bi];
            if b.start >= a.end {
                break;
            }
            if b.end > a.start {
                let s = if a.start > b.start { a.start } else { b.start };
                let e = if a.end < b.end { a.end } else { b.end };
                if e > s {
                    overlap = overlap.saturating_add(e - s);
                }
            }
            bi += 1;
        }
        ai += 1;
    }
    (overlap.min(a_total), a_total)
}

#[derive(Default)]
struct RunOutcome {
    requests_a: u64,
    requests_b: u64,
    bytes_a: u64,
    bytes_b: u64,
    failures: u64,
    timeouts: u64,
    overlap_num: u64,
    overlap_den: u64,
    a_elapsed: u64,
    a_p50: u64,
    a_p95: u64,
    b_elapsed: u64,
    both_elapsed: u64,
    cleanup_elapsed: u64,
    a_runtime: u64,
    b_runtime: u64,
    a_runnable_wait: u64,
    b_runnable_wait: u64,
    switches_a: u64,
    switches_b: u64,
    receipt_ok: bool,
    content_ok: bool,
    reclaim_ok: bool,
    flags_restored: bool,
}

/// 运行单次 E2 采样（`workers_b == 0` 为无邻居基准，`workers_b in {1,2,4}` 为双域竞争）。
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn run_e2_once(
    cfg: &E2Config,
    fixtures: &FileFixtures,
    seq: &[BatchSpec],
    hier: bool,
    workers_b: usize,
    tag: usize,
    orig_flags: i64,
    arena: &mut E2ScratchArena,
) -> RunOutcome {
    let mut out = RunOutcome::default();
    let has_b = workers_b > 0;

    if !set_and_verify_sched_mode(true, hier) {
        out.failures += 1;
        out.flags_restored = restore_sched_flags(orig_flags);
        return out;
    }

    let mut base_acct = UserMmAccountingStat::default();
    let mut base_self = crate::UserSandboxMemStat::default();
    let _ = sys_sandbox_get_mm_acct(&mut base_acct);
    let _ = crate::sys_sandbox_get_mem_stat(&mut base_self);

    // 1. 建立等权执行域 A（和可选执行域 B），严格检查返回值
    let mut name_a = [0u8; 64];
    let nlen_a = format_path_num(b"e2_wta_", tag, b"", &mut name_a);
    let wt_a_raw = sys_wt_create(&name_a[..nlen_a], b"/mnt/ext4/var\0");
    if wt_a_raw <= 0 {
        out.failures += 1;
        out.flags_restored = restore_sched_flags(orig_flags);
        return out;
    }
    let wt_a = wt_a_raw as u64;

    let dom_a_raw = sys_domain_create(wt_a, 0, 0);
    if dom_a_raw <= 0 {
        let _ = sys_wt_discard(wt_a, WT_DISCARD_SYNC_FREE, 0);
        out.failures += 1;
        out.flags_restored = restore_sched_flags(orig_flags);
        return out;
    }
    let dom_a = dom_a_raw as u64;
    if sys_domain_set_cpu_weight(dom_a, 100) != 0 {
        let _ = sys_domain_close(dom_a, DOMAIN_CLOSE_ABORT, None);
        let _ = sys_domain_destroy(dom_a);
        let _ = sys_wt_discard(wt_a, WT_DISCARD_SYNC_FREE, 0);
        out.failures += 1;
        out.flags_restored = restore_sched_flags(orig_flags);
        return out;
    }

    let mut wt_b = 0u64;
    let mut dom_b = 0u64;
    if has_b {
        let mut name_b = [0u8; 64];
        let nlen_b = format_path_num(b"e2_wtb_", tag, b"", &mut name_b);
        let wt_b_raw = sys_wt_create(&name_b[..nlen_b], b"/mnt/ext4/var\0");
        if wt_b_raw <= 0 {
            let _ = sys_domain_close(dom_a, DOMAIN_CLOSE_ABORT, None);
            let _ = sys_domain_destroy(dom_a);
            let _ = sys_wt_discard(wt_a, WT_DISCARD_SYNC_FREE, 0);
            out.failures += 1;
            out.flags_restored = restore_sched_flags(orig_flags);
            return out;
        }
        wt_b = wt_b_raw as u64;
        let dom_b_raw = sys_domain_create(wt_b, 0, 0);
        if dom_b_raw <= 0 || sys_domain_set_cpu_weight(dom_b_raw as u64, 100) != 0 {
            if dom_b_raw > 0 {
                let _ = sys_domain_close(dom_b_raw as u64, DOMAIN_CLOSE_ABORT, None);
                let _ = sys_domain_destroy(dom_b_raw as u64);
            }
            let _ = sys_wt_discard(wt_b, WT_DISCARD_SYNC_FREE, 0);
            let _ = sys_domain_close(dom_a, DOMAIN_CLOSE_ABORT, None);
            let _ = sys_domain_destroy(dom_a);
            let _ = sys_wt_discard(wt_a, WT_DISCARD_SYNC_FREE, 0);
            out.failures += 1;
            out.flags_restored = restore_sched_flags(orig_flags);
            return out;
        }
        dom_b = dom_b_raw as u64;
    }

    // 2. 创建 READY / GO / RESULT 同步管道（严格分域独立，杜绝写端互相卡死）
    let mut ready_a = [0u64; 2];
    let mut go_a = [0u64; 2];
    let mut res_a = [0u64; 2];
    let mut ready_b = [0u64; 2];
    let mut go_b = [0u64; 2];
    let mut res_b = [0u64; 2];

    let mut pipes_ok = sys_pipe(&mut ready_a) == 0
        && sys_pipe(&mut go_a) == 0
        && sys_pipe(&mut res_a) == 0;
    if pipes_ok && has_b {
        pipes_ok = sys_pipe(&mut ready_b) == 0
            && sys_pipe(&mut go_b) == 0
            && sys_pipe(&mut res_b) == 0;
    }

    let mut pid_a = -1i64;
    let mut pid_b = -1i64;

    if pipes_ok {
        pid_a = sys_fork();
        if pid_a == 0 {
            let _ = sys_close(ready_a[0]);
            let _ = sys_close(go_a[1]);
            let _ = sys_close(res_a[0]);
            if has_b {
                let _ = sys_close(ready_b[0]);
                let _ = sys_close(ready_b[1]);
                let _ = sys_close(go_b[0]);
                let _ = sys_close(go_b[1]);
                let _ = sys_close(res_b[0]);
                let _ = sys_close(res_b[1]);
            }
            run_worker_a(
                dom_a,
                ready_a[1],
                go_a[0],
                res_a[1],
                cfg.req_a,
                fixtures,
                cfg.neg_corrupt,
                arena,
            );
        }
        let _ = sys_close(ready_a[1]);
        ready_a[1] = 0;
        let _ = sys_close(go_a[0]);
        go_a[0] = 0;
        let _ = sys_close(res_a[1]);
        res_a[1] = 0;

        if pid_a > 0 && has_b {
            pid_b = sys_fork();
            if pid_b == 0 {
                let _ = sys_close(ready_a[0]);
                let _ = sys_close(go_a[1]);
                let _ = sys_close(res_a[0]);
                let _ = sys_close(ready_b[0]);
                let _ = sys_close(go_b[1]);
                let _ = sys_close(res_b[0]);
                run_worker_b_root(
                    dom_b,
                    ready_b[1],
                    go_b[0],
                    res_b[1],
                    workers_b,
                    seq,
                    cfg.reps_b,
                    cfg.seed,
                    fixtures,
                    arena,
                );
            }
            let _ = sys_close(ready_b[1]);
            ready_b[1] = 0;
            let _ = sys_close(go_b[0]);
            go_b[0] = 0;
            let _ = sys_close(res_b[1]);
            res_b[1] = 0;
        }
    }

    // 3. READY / GO 同步屏障（带超时与 EOF 提前退出保护）
    let mut ready_ok = pipes_ok && pid_a > 0 && (!has_b || pid_b > 0);
    if ready_ok {
        let mut r1 = [0u8; 1];
        match read_exact_timeout(ready_a[0], &mut r1, WORKER_TIMEOUT_MS) {
            TimedReadStatus::Ok if r1[0] == b'R' => {}
            TimedReadStatus::Timeout => {
                out.timeouts += 1;
                ready_ok = false;
            }
            _ => {
                out.failures += 1;
                ready_ok = false;
            }
        }
    }
    if ready_ok && has_b {
        let mut r2 = [0u8; 1];
        match read_exact_timeout(ready_b[0], &mut r2, WORKER_TIMEOUT_MS) {
            TimedReadStatus::Ok if r2[0] == b'R' => {}
            TimedReadStatus::Timeout => {
                out.timeouts += 1;
                ready_ok = false;
            }
            _ => {
                out.failures += 1;
                ready_ok = false;
            }
        }
    }

    let mut a_iv_n = 0usize;
    let mut b_iv_n = 0usize;
    let mut a_content_ok = false;
    let mut b_content_ok = !has_b;
    let mut t_go = 0u64;
    let mut a_end_ts = 0u64;
    let mut b_end_ts = 0u64;

    if ready_ok {
        t_go = read_sync_time();
        let mut go_ok = write_all_fd(go_a[1], b"G");
        if has_b {
            go_ok = write_all_fd(go_b[1], b"G") && go_ok;
        }
        let _ = sys_close(go_a[1]);
        go_a[1] = 0;
        if has_b {
            let _ = sys_close(go_b[1]);
            go_b[1] = 0;
        }

        if go_ok {
            // 读取 A 结果（payload < 2.2 KiB << PIPE_BUF 8 KiB，无死锁风险）
            let mut ah = WorkerAHeader {
                requests_done: 0,
                bytes_read: 0,
                failures: 0,
                t_first_start: 0,
                t_last_end: 0,
                iv_count: 0,
            };
            match read_exact_timeout(res_a[0], as_bytes_mut(&mut ah), WORKER_TIMEOUT_MS) {
                TimedReadStatus::Ok => {
                    a_iv_n = (ah.iv_count as usize).min(MAX_REQ_A);
                    let raw = unsafe {
                        core::slice::from_raw_parts_mut(
                            arena.a_ivs.as_mut_ptr() as *mut u8,
                            a_iv_n * core::mem::size_of::<Interval>(),
                        )
                    };
                    match read_exact_timeout(res_a[0], raw, WORKER_TIMEOUT_MS) {
                        TimedReadStatus::Ok => {
                            out.requests_a = ah.requests_done;
                            out.bytes_a = ah.bytes_read;
                            out.failures = out.failures.saturating_add(ah.failures);
                            a_end_ts = ah.t_last_end;
                            out.a_elapsed = ah.t_last_end.saturating_sub(t_go).max(1);
                            a_content_ok = ah.failures == 0
                                && ah.requests_done == (cfg.req_a.min(MAX_REQ_A).max(1) as u64)
                                && ah.bytes_read
                                    == ah.requests_done * (fixtures.file_bytes as u64);
                        }
                        TimedReadStatus::Timeout => out.timeouts += 1,
                        TimedReadStatus::EofOrErr => out.failures += 1,
                    }
                }
                TimedReadStatus::Timeout => out.timeouts += 1,
                TimedReadStatus::EofOrErr => out.failures += 1,
            }

            // 读取 B 结果
            if has_b {
                let mut bh = WorkerBHeader {
                    requests_done: 0,
                    bytes_read: 0,
                    failures: 0,
                    actual_waves: 0,
                    expected_waves: 0,
                    t_first_start: 0,
                    t_last_end: 0,
                    iv_count: 0,
                };
                match read_exact_timeout(res_b[0], as_bytes_mut(&mut bh), WORKER_TIMEOUT_MS) {
                    TimedReadStatus::Ok => {
                        b_iv_n = (bh.iv_count as usize).min(MAX_B_INTERVALS);
                        let raw = unsafe {
                            core::slice::from_raw_parts_mut(
                                arena.b_ivs.as_mut_ptr() as *mut u8,
                                b_iv_n * core::mem::size_of::<Interval>(),
                            )
                        };
                        match read_exact_timeout(res_b[0], raw, WORKER_TIMEOUT_MS) {
                            TimedReadStatus::Ok => {
                                out.requests_b = bh.requests_done;
                                out.bytes_b = bh.bytes_read;
                                out.failures = out.failures.saturating_add(bh.failures);
                                b_end_ts = bh.t_last_end;
                                out.b_elapsed = bh.t_last_end.saturating_sub(t_go).max(1);
                                b_content_ok = bh.failures == 0
                                    && bh.actual_waves == bh.expected_waves
                                    && bh.bytes_read
                                        == bh.requests_done * (fixtures.file_bytes as u64);
                            }
                            TimedReadStatus::Timeout => out.timeouts += 1,
                            TimedReadStatus::EofOrErr => out.failures += 1,
                        }
                    }
                    TimedReadStatus::Timeout => out.timeouts += 1,
                    TimedReadStatus::EofOrErr => out.failures += 1,
                }
            }
        } else {
            out.failures += 1;
        }
    }

    // 计算 A 每请求 P50/P95 延迟与竞争覆盖率 overlap_ratio
    if a_iv_n > 0 {
        let mut i = 0usize;
        while i < a_iv_n {
            arena.a_lats[i] = arena.a_ivs[i].end.saturating_sub(arena.a_ivs[i].start).max(1);
            i += 1;
        }
        let (p50, p95) = p50_and_p95(&mut arena.a_lats[..a_iv_n]);
        out.a_p50 = p50;
        out.a_p95 = p95;
        if has_b && b_iv_n > 0 {
            let (ov_n, ov_d) = compute_overlap(&arena.a_ivs[..a_iv_n], &mut arena.b_ivs[..b_iv_n]);
            out.overlap_num = ov_n;
            out.overlap_den = ov_d;
        }
    }
    let max_end = if b_end_ts > a_end_ts { b_end_ts } else { a_end_ts };
    if t_go > 0 && max_end >= t_go {
        out.both_elapsed = max_end.saturating_sub(t_go).max(1);
    }

    // 4. 全路径严格回收与返回值检查
    let t_clean0 = read_sync_time();
    let close_if_open = |fd: u64| {
        if fd != 0 {
            let _ = sys_close(fd);
        }
    };
    close_if_open(ready_a[0]);
    close_if_open(ready_a[1]);
    close_if_open(go_a[0]);
    close_if_open(go_a[1]);
    close_if_open(res_a[0]);
    close_if_open(res_a[1]);
    close_if_open(ready_b[0]);
    close_if_open(ready_b[1]);
    close_if_open(go_b[0]);
    close_if_open(go_b[1]);
    close_if_open(res_b[0]);
    close_if_open(res_b[1]);

    let need_abort = out.timeouts > 0 || !ready_ok;
    let mut rcpt_ok = true;
    let mut reclaim_ok = true;

    if need_abort {
        let _ = sys_domain_close(dom_a, DOMAIN_CLOSE_ABORT, None);
        if has_b {
            let _ = sys_domain_close(dom_b, DOMAIN_CLOSE_ABORT, None);
        }
    }

    let mut st_a = -1i32;
    if pid_a > 0 {
        let wa = sys_waitpid(pid_a, &mut st_a);
        if wa != pid_a || st_a != 0 {
            rcpt_ok = false;
            if !cfg.neg_corrupt {
                out.failures += 1;
            }
        }
    } else {
        rcpt_ok = false;
    }

    let mut st_b = -1i32;
    if has_b {
        if pid_b > 0 {
            let wb = sys_waitpid(pid_b, &mut st_b);
            if wb != pid_b || st_b != 0 {
                rcpt_ok = false;
                out.failures += 1;
            }
        } else {
            rcpt_ok = false;
        }
    }

    // 关域取回执 + 读冻结 DomainCpuStats + 销毁域
    let mut rcpt_a = ExecutionReceipt::default();
    let mut stats_a = DomainCpuStats::default();
    if !need_abort {
        if sys_domain_close(dom_a, 0, Some(&mut rcpt_a)) != 0 {
            rcpt_ok = false;
        }
    }
    if sys_domain_stats_v1(dom_a, &mut stats_a) != 0 {
        rcpt_ok = false;
    } else {
        out.a_runtime = stats_a.runtime_cycles;
        out.a_runnable_wait = stats_a.runnable_wait_cycles;
        out.switches_a = stats_a.context_switches;
        if stats_a.version != DOMAIN_CPU_STATS_VERSION
            || (stats_a.flags & DOMAIN_CPU_FLAG_FROZEN) == 0
            || rcpt_a.cpu_cycles == 0
        {
            rcpt_ok = false;
        }
    }
    if sys_domain_destroy(dom_a) != 0 {
        reclaim_ok = false;
    }

    if has_b {
        let mut rcpt_b = ExecutionReceipt::default();
        let mut stats_b = DomainCpuStats::default();
        if !need_abort {
            if sys_domain_close(dom_b, 0, Some(&mut rcpt_b)) != 0 {
                rcpt_ok = false;
            }
        }
        if sys_domain_stats_v1(dom_b, &mut stats_b) != 0 {
            rcpt_ok = false;
        } else {
            out.b_runtime = stats_b.runtime_cycles;
            out.b_runnable_wait = stats_b.runnable_wait_cycles;
            out.switches_b = stats_b.context_switches;
            if stats_b.version != DOMAIN_CPU_STATS_VERSION
                || (stats_b.flags & DOMAIN_CPU_FLAG_FROZEN) == 0
                || stats_b.active_tasks_peak < (workers_b as u32)
                || rcpt_b.cpu_cycles == 0
            {
                rcpt_ok = false;
            }
        }
        if sys_domain_destroy(dom_b) != 0 {
            reclaim_ok = false;
        }
    }

    if sys_wt_discard(wt_a, WT_DISCARD_SYNC_FREE, 0) != 0 {
        reclaim_ok = false;
    }
    if has_b && sys_wt_discard(wt_b, WT_DISCARD_SYNC_FREE, 0) != 0 {
        reclaim_ok = false;
    }
    if sys_wt_gc_drain() < 0 {
        reclaim_ok = false;
    }
    let t_clean1 = read_sync_time();
    out.cleanup_elapsed = t_clean1.saturating_sub(t_clean0).max(1);

    // 核验逻辑记账归还与全局调度开关恢复（扣除协调者自身首次 fork CoW 栈页增量，精确核验外部 0 泄漏）
    let _ = crate::sys_yield();
    let mut post_acct = UserMmAccountingStat::default();
    let mut post_self = crate::UserSandboxMemStat::default();
    let self_ok = crate::sys_sandbox_get_mem_stat(&mut post_self) == 0;
    let self_delta = post_self.used_pages.saturating_sub(base_self.used_pages) as u64;
    if !self_ok
        || sys_sandbox_get_mm_acct(&mut post_acct) != 0
        || post_acct.logical_wt_pages != base_acct.logical_wt_pages
        || post_acct.logical_charged_pages
            > base_acct.logical_charged_pages.saturating_add(self_delta)
    {
        reclaim_ok = false;
    }

    out.flags_restored = restore_sched_flags(orig_flags);
    out.receipt_ok = rcpt_ok;
    out.content_ok = a_content_ok && b_content_ok;
    out.reclaim_ok = reclaim_ok;
    out
}

#[allow(clippy::too_many_arguments)]
fn append_csv_row(
    log: &mut MappedLogBuf,
    cfg: &E2Config,
    pair: usize,
    order: &str,
    mode: &str,
    workers_b: usize,
    r: &RunOutcome,
) {
    log.push_str("[EXP-E2][CSV] ");
    log.push_str(cfg.commit_str());
    log.push_str(",");
    log.push_str(ARCH_STR);
    log.push_str(",");
    log.push_str(cfg.backend_str());
    log.push_str(",");
    log.push_u64(cfg.vcpus as u64);
    log.push_str(",");
    log.push_u64(cfg.mem_mib as u64);
    log.push_str(",");
    log.push_str(cfg.profile.as_str());
    log.push_str(",");
    log.push_u64(cfg.seed);
    log.push_str(",");
    log.push_u64(pair as u64);
    log.push_str(",");
    log.push_str(order);
    log.push_str(",");
    log.push_str(mode);
    log.push_str(",");
    log.push_u64(workers_b as u64);
    log.push_str(",");
    log.push_u64(r.requests_a);
    log.push_str(",");
    log.push_u64(r.requests_b);
    log.push_str(",");
    log.push_u64(r.bytes_a);
    log.push_str(",");
    log.push_u64(r.bytes_b);
    log.push_str(",");
    log.push_u64(r.failures);
    log.push_str(",");
    log.push_u64(r.timeouts);
    log.push_str(",");
    log.push_ratio_4dp(r.overlap_num, r.overlap_den);
    log.push_str(",");
    log.push_u64(r.a_elapsed);
    log.push_str(",");
    log.push_u64(r.a_p50);
    log.push_str(",");
    log.push_u64(r.a_p95);
    log.push_str(",");
    log.push_u64(r.b_elapsed);
    log.push_str(",");
    log.push_u64(r.both_elapsed);
    log.push_str(",");
    log.push_u64(r.cleanup_elapsed);
    log.push_str(",");
    log.push_str(TIME_UNIT_STR);
    log.push_str(",");
    log.push_u64(r.a_runtime);
    log.push_str(",");
    log.push_u64(r.b_runtime);
    log.push_str(",");
    log.push_u64(r.a_runnable_wait);
    log.push_str(",");
    log.push_u64(r.b_runnable_wait);
    log.push_str(",");
    log.push_u64(r.switches_a);
    log.push_str(",");
    log.push_u64(r.switches_b);
    log.push_str(",");
    log.push_u64(u64::from(r.receipt_ok));
    log.push_str(",");
    log.push_u64(u64::from(r.content_ok));
    log.push_str(",");
    log.push_u64(u64::from(r.reclaim_ok));
    log.push_str(",");
    log.push_u64(u64::from(r.flags_restored));
    log.push_str("\n");
}

fn parse_args(argc: usize, argv: *const *const u8) -> E2Config {
    let mut cfg = E2Config::default();
    let mut i = 2usize;
    while i < argc {
        let Some(raw) = (unsafe { get_arg(argc, argv, i) }) else {
            break;
        };
        let (arg, eq_val) = super::split_eq(raw);
        let next = unsafe { get_arg(argc, argv, i + 1) };
        let val = eq_val.or(next);
        let step = if eq_val.is_some() { 1 } else { 2 };

        if bytes_eq(arg, b"--profile") {
            if let Some(v) = val {
                cfg.profile = if bytes_eq(v, b"tracelab") {
                    WorkloadProfile::TraceLab
                } else {
                    WorkloadProfile::Pi
                };
                i += step;
                continue;
            }
        } else if bytes_eq(arg, b"--pairs") {
            if let Some(v) = val.and_then(parse_usize) {
                cfg.pairs = v.clamp(1, 64);
                i += step;
                continue;
            }
        } else if bytes_eq(arg, b"--seed") {
            if let Some(v) = val.and_then(parse_u64) {
                cfg.seed = v;
                i += step;
                continue;
            }
        } else if bytes_eq(arg, b"--workers-b") {
            if let Some(v) = val.and_then(parse_usize) {
                cfg.only_w = Some(v.min(MAX_B_WORKERS));
                i += step;
                continue;
            }
        } else if bytes_eq(arg, b"--no-solo") {
            cfg.include_solo = false;
            i += 1;
            continue;
        } else if bytes_eq(arg, b"--req-a") {
            if let Some(v) = val.and_then(parse_usize) {
                cfg.req_a = v.clamp(1, MAX_REQ_A);
                i += step;
                continue;
            }
        } else if bytes_eq(arg, b"--batches-b") {
            if let Some(v) = val.and_then(parse_usize) {
                cfg.batches_b = v.min(PI_TOTAL_BATCHES);
                i += step;
                continue;
            }
        } else if bytes_eq(arg, b"--reps-b") {
            if let Some(v) = val.and_then(parse_usize) {
                cfg.reps_b = v.clamp(1, 16);
                i += step;
                continue;
            }
        } else if bytes_eq(arg, b"--file-kib") {
            if let Some(v) = val.and_then(parse_usize) {
                cfg.file_kib = v.clamp(4, 128);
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
        } else if bytes_eq(arg, b"--neg-corrupt") {
            cfg.neg_corrupt = true;
            i += 1;
            continue;
        }
        i += 1;
    }
    cfg
}

pub fn run(argc: usize, argv: *const *const u8) -> bool {
    let cfg = parse_args(argc, argv);

    if !verify_distributions_runtime() {
        print("[EXP-E2][FAIL] static distribution self-check failed\n");
        return false;
    }

    // 域外协调者保存初始全局 SCHED_CTL 标志位（无论正常还是错误退出都必须恢复）
    let orig_flags = sys_domain_sched_ctl(DOMAIN_SCHED_CTL_GET_FLAGS, 0);
    if orig_flags < 0 {
        print("[EXP-E2][FAIL] coordinator SCHED_CTL GET_FLAGS failed ret=");
        print_i64(orig_flags);
        print("\n");
        return false;
    }

    // 映射 12 KiB 临时工作区（零静态 .bss 膨胀、避免 16 KiB 栈溢出）
    let arena_bytes = (core::mem::size_of::<E2ScratchArena>() + 4095) & !4095;
    let arena_va = crate::sys_mmap_anon(0, arena_bytes as u64, crate::PROT_READ | crate::PROT_WRITE);
    if arena_va <= 0 {
        let _ = restore_sched_flags(orig_flags);
        print("[EXP-E2][FAIL] failed to map E2 scratch arena\n");
        return false;
    }
    let arena = unsafe { &mut *(arena_va as *mut E2ScratchArena) };

    let Some(fixtures) = setup_e2_fixtures(cfg.file_kib, cfg.seed, &mut arena.io_scratch) else {
        let _ = crate::sys_munmap(arena_va as u64, arena_bytes as u64);
        let _ = restore_sched_flags(orig_flags);
        cleanup_e2_fixtures();
        print("[EXP-E2][FAIL] failed to setup verifiable 64 KiB file sets\n");
        return false;
    };

    // 生成打散后的真实分布批次序列（Pi 完整 160 批 / TraceLab 固定种子分层抽样）
    let mut seq_buf = [BatchSpec::default(); PI_TOTAL_BATCHES];
    let full_n = match cfg.profile {
        WorkloadProfile::Pi => build_pi_sequence(&mut seq_buf, cfg.seed),
        WorkloadProfile::TraceLab => {
            build_tracelab_sample_sequence(&mut seq_buf, PI_TOTAL_BATCHES, cfg.seed)
        }
    };
    let seq_len = if cfg.batches_b > 0 {
        cfg.batches_b.min(full_n)
    } else {
        full_n
    };
    let seq = &seq_buf[..seq_len];

    let Some(mut log) = MappedLogBuf::alloc(64 * 1024) else {
        let _ = crate::sys_munmap(arena_va as u64, arena_bytes as u64);
        let _ = restore_sched_flags(orig_flags);
        cleanup_e2_fixtures();
        print("[EXP-E2][FAIL] failed to map CSV log buffer\n");
        return false;
    };

    print("[EXP-E2][BEGIN] workload=Real-Distribution-Driven-Synthetic profile=");
    print(cfg.profile.as_str());
    print(" arch=");
    print(ARCH_STR);
    print(" pairs=");
    print_u64(cfg.pairs as u64);
    print(" req_a=");
    print_u64(cfg.req_a as u64);
    print(" batches_b=");
    print_u64(seq.len() as u64);
    print(" reps_b=");
    print_u64(cfg.reps_b as u64);
    print(" file_kib=");
    print_u64(cfg.file_kib as u64);
    print(" seed=");
    print_u64(cfg.seed);
    print(" neg_corrupt=");
    print_u64(u64::from(cfg.neg_corrupt));
    print("\n");

    log.push_str("[EXP-E2][CSV_HEADER] ");
    log.push_str(E2_CSV_HEADER);
    log.push_str("\n");

    // 负例门禁模式：故意改错一份期望校验和，必须确定性触发 content_ok=0 并返回非零退出码
    if cfg.neg_corrupt {
        let r = run_e2_once(&cfg, &fixtures, seq, false, 1, 9001, orig_flags, arena);
        log.push_str("[EXP-E2][NEG_ROW] content_ok=");
        log.push_u64(u64::from(r.content_ok));
        log.push_str(" failures=");
        log.push_u64(r.failures);
        log.push_str(" reclaim_ok=");
        log.push_u64(u64::from(r.reclaim_ok));
        log.push_str(" flags_restored=");
        log.push_u64(u64::from(r.flags_restored));
        log.push_str("\n");
        log.release();
        let _ = crate::sys_munmap(arena_va as u64, arena_bytes as u64);
        cleanup_e2_fixtures();
        let final_restored = restore_sched_flags(orig_flags);
        print("[EXP-E2][NEG-CORRUPT] content_ok=");
        print_u64(u64::from(r.content_ok));
        print(" failures=");
        print_u64(r.failures);
        print(" reclaim_ok=");
        print_u64(u64::from(r.reclaim_ok));
        print(" flags_restored=");
        print_u64(u64::from(r.flags_restored && final_restored));
        print(" expected_fail_exit=1\n");
        // 按规格书：刻意改错一份期望校验和必须返回非零退出码（false => exit 1）
        return false;
    }

    // 构建要测的 workers_b 列表：默认 [0 (solo), 1, 2, 4]
    let mut w_list = [0usize; 4];
    let mut w_count = 0usize;
    if let Some(ow) = cfg.only_w {
        if cfg.include_solo && ow != 0 {
            w_list[w_count] = 0;
            w_count += 1;
        }
        w_list[w_count] = ow;
        w_count += 1;
    } else {
        if cfg.include_solo {
            w_list[w_count] = 0;
            w_count += 1;
        }
        w_list[w_count] = 1;
        w_count += 1;
        w_list[w_count] = 2;
        w_count += 1;
        w_list[w_count] = 4;
        w_count += 1;
    }

    let mut all_ok = true;
    let mut tag_counter = 1usize;
    let mut wi = 0usize;
    while wi < w_count {
        let wb = w_list[wi];
        let mut p = 0usize;
        while p < cfg.pairs {
            let flat_first = (p % 2) == 0;
            let order_str = if flat_first { "flat_first" } else { "hier_first" };
            let (r_first, r_second, m_first, m_second) = if flat_first {
                let f = run_e2_once(&cfg, &fixtures, seq, false, wb, tag_counter, orig_flags, arena);
                tag_counter += 1;
                let h = run_e2_once(&cfg, &fixtures, seq, true, wb, tag_counter, orig_flags, arena);
                tag_counter += 1;
                (f, h, "flat", "hier")
            } else {
                let h = run_e2_once(&cfg, &fixtures, seq, true, wb, tag_counter, orig_flags, arena);
                tag_counter += 1;
                let f = run_e2_once(&cfg, &fixtures, seq, false, wb, tag_counter, orig_flags, arena);
                tag_counter += 1;
                (h, f, "hier", "flat")
            };

            append_csv_row(&mut log, &cfg, p, order_str, m_first, wb, &r_first);
            append_csv_row(&mut log, &cfg, p, order_str, m_second, wb, &r_second);

            for r in [&r_first, &r_second] {
                if r.failures != 0
                    || r.timeouts != 0
                    || !r.receipt_ok
                    || !r.content_ok
                    || !r.reclaim_ok
                    || !r.flags_restored
                {
                    all_ok = false;
                }
            }
            p += 1;
        }
        wi += 1;
    }

    let final_restored = restore_sched_flags(orig_flags);
    if !final_restored {
        all_ok = false;
    }

    // 全部计时与清理结束后，一次性刷出 CSV 缓冲区到串口
    log.release();
    let _ = crate::sys_munmap(arena_va as u64, arena_bytes as u64);
    cleanup_e2_fixtures();

    print("[EXP-E2][END] status=");
    print(if all_ok { "PASS" } else { "FAIL" });
    print(" flags_restored=");
    print_u64(u64::from(final_restored));
    print("\n");
    all_ok
}
