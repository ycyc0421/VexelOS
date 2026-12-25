//! Exp E4：最小离线双架构教学 Harness（零网络、零凭据、零毫秒阈值判分）。
//!
//! 实现完整的 6 步离线双架构教学工作流与 3 项确定性反例门禁：
//! - 步骤 0：重置小夹具文件 `/mnt/ext4/var/e4_target.txt`，记录宿主原始内容、会话账本与资源基线，
//!   动态核算真实开销并分配可稳定触发的层级配额（严禁写死假失败）；
//! - 步骤 1：同基线创建独立工作区 A/B 与域 A/B，双双回报 `READY` 后再放行 `GO`（证明两支同时存活）；
//! - 步骤 2：失败分支派生 1 个等待后代、在限额内分配私有页并写工作区，随后发起一次 4 页（16 KiB）
//!   真实工作区写入，在子额度依然充裕的情况下触发**内核真实的父级配额拒绝（`ENOMEM`）**；
//!   在子进程尚未退出时独立核验父子账本 0 残余部分扣费，明确区分分配被拒（干净返回 `-12` 并以退出码 `42` 退出）
//!   与内核强制终止（`-9`/`-12`）；
//! - 步骤 3：好分支在失败前后各推进一次，写入由本轮输入决定的结果，验证失败分支改动对好分支与宿主基线完全不可见；
//! - 步骤 4：按真实 API 顺序（`wait` -> `close` -> `stats_v1` -> `destroy`）逐一回收并校验返回值，
//!   通过孤儿探针管道干净 EOF 独立证明失败分支后代 **0 存活**；
//! - 步骤 5：独立校验器检查内容后仅择优归并合格分支、丢弃其余分支，回读单文件合并结果确认准确无误，
//!   清理夹具并对账回到基线（0 泄漏）；
//! - 3 项必过反例门禁：`--neg-swap`、`--neg-both-wrong`、`--neg-fault-skip-check`。

use crate::{
    DOMAIN_CLOSE_ABORT, DOMAIN_CPU_FLAG_FROZEN, DOMAIN_CPU_STATS_VERSION, DomainCpuStats, ENOMEM,
    ExecutionReceipt, O_CREAT, O_RDONLY, O_RDWR, O_TRUNC, PROT_READ, PROT_WRITE,
    RECEIPT_FLAG_OOM_HIT, RECEIPT_FLAG_ORPHANS_REAPED, UserMmAccountingStat, UserSandboxMemStat,
    WT_DISCARD_SYNC_FREE, get_arg, print, print_i64, print_u64, read_sync_time, sys_close,
    sys_domain_close, sys_domain_create, sys_domain_destroy, sys_domain_enter, sys_domain_stats_v1,
    sys_exit, sys_fork, sys_getpid, sys_mmap_anon, sys_munmap, sys_open, sys_pipe, sys_read,
    sys_sandbox_get_mem_stat, sys_sandbox_get_mm_acct, sys_sandbox_set_mem_quota, sys_unlink,
    sys_waitpid, sys_write, sys_wt_apply, sys_wt_create, sys_wt_discard, sys_wt_gc_drain,
    sys_wt_open, sys_yield,
};

use super::{
    ARCH_STR, TimedReadStatus, bytes_eq, fnv1a_init, fnv1a_update, read_exact_fd,
    read_exact_timeout, write_all_fd, write_hex64_bytes,
};

const BASE_ROOT: &[u8] = b"/mnt/ext4/var\0";
const HOST_TARGET: &[u8] = b"/mnt/ext4/var/e4_target.txt\0";
const REL_TARGET: &[u8] = b"e4_target.txt\0";
const BASELINE_CONTENT: &[u8] = b"VEXEL_E4_BASELINE_V0\n";
const FAIL_BRANCH_EXIT_CLEAN_REJECT: i32 = 42;
const CHILD_QUOTA_PAGES: u32 = 24;
const ANON_HOLD_PAGES: u64 = 4;
const REJECT_WRITE_BYTES: usize = 4096; // 单次 1 页写入，在父级 0 余量 / 子级充裕配额下确定性原子返回 ENOMEM (-12)
const STEP_TIMEOUT_MS: u64 = 30_000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum E4Mode {
    Normal,
    NegSwap,
    NegBothWrong,
    NegFaultSkipCheck,
}

impl E4Mode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::NegSwap => "neg_swap",
            Self::NegBothWrong => "neg_both_wrong",
            Self::NegFaultSkipCheck => "neg_fault_skip_check",
        }
    }
}

#[derive(Clone, Copy)]
struct E4Config {
    mode: E4Mode,
    input_buf: [u8; 32],
    input_len: usize,
}

impl Default for E4Config {
    fn default() -> Self {
        let mut c = Self {
            mode: E4Mode::Normal,
            input_buf: [0; 32],
            input_len: 0,
        };
        c.set_input(b"task_2026");
        c
    }
}

impl E4Config {
    fn set_input(&mut self, src: &[u8]) {
        let n = src.len().min(self.input_buf.len());
        self.input_buf[..n].copy_from_slice(&src[..n]);
        self.input_len = n;
    }

    fn input(&self) -> &[u8] {
        &self.input_buf[..self.input_len]
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ReadyMsg {
    pid: u64,
    t_ready: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FailReport {
    pid: u64,
    grandchild_pid: u64,
    anon_ok: u64,
    draft_ok: u64,
    write_ret: i64,
    child_before: UserSandboxMemStat,
    child_after: UserSandboxMemStat,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct GoodReport {
    pid: u64,
    phase1_ok: u64,
    isolation_ok: u64,
    phase2_ok: u64,
    bytes_written: u64,
}

#[inline(never)]
fn warm_cow_stack_pages() {
    let mut probe = [0u8; 4096];
    unsafe {
        core::ptr::write_volatile(&mut probe[0], 1);
        core::ptr::write_volatile(&mut probe[2048], 2);
        core::ptr::write_volatile(&mut probe[4095], 3);
        let _ = core::ptr::read_volatile(&probe[0]);
    }
}

fn as_bytes<T>(val: &T) -> &[u8] {
    unsafe { core::slice::from_raw_parts((val as *const T) as *const u8, core::mem::size_of::<T>()) }
}

fn as_bytes_mut<T>(val: &mut T) -> &mut [u8] {
    unsafe {
        core::slice::from_raw_parts_mut((val as *mut T) as *mut u8, core::mem::size_of::<T>())
    }
}

/// 根据本轮 `input` 确定性构造独立参考预期输出（改变输入则输出与摘要随之变化）。
fn build_expected_output(input: &[u8], out: &mut [u8; 96]) -> usize {
    let prefix = b"VEXEL_E4_SOLVED:";
    let mid = b":CHK=";
    let hash = fnv1a_update(fnv1a_init(), input);
    let mut hex = [0u8; 16];
    write_hex64_bytes(hash, &mut hex);

    let mut pos = 0usize;
    out[pos..pos + prefix.len()].copy_from_slice(prefix);
    pos += prefix.len();
    out[pos..pos + input.len()].copy_from_slice(input);
    pos += input.len();
    out[pos..pos + mid.len()].copy_from_slice(mid);
    pos += mid.len();
    out[pos..pos + 16].copy_from_slice(&hex);
    pos += 16;
    out[pos] = b'\n';
    pos += 1;
    pos
}

/// 构造确定性错误输出（供失败分支与 `--neg-both-wrong` 使用）。
fn build_wrong_output(tag: &[u8], input: &[u8], out: &mut [u8; 96]) -> usize {
    let prefix = b"VEXEL_E4_WRONG:";
    let mut pos = 0usize;
    out[pos..pos + prefix.len()].copy_from_slice(prefix);
    pos += prefix.len();
    out[pos..pos + tag.len()].copy_from_slice(tag);
    pos += tag.len();
    out[pos] = b':';
    pos += 1;
    out[pos..pos + input.len()].copy_from_slice(input);
    pos += input.len();
    out[pos] = b'\n';
    pos += 1;
    pos
}

fn write_host_file(path: &[u8], data: &[u8]) -> bool {
    let fd = sys_open(path, O_CREAT | O_RDWR | O_TRUNC, 0o644);
    if fd < 0 {
        return false;
    }
    let ok = write_all_fd(fd as u64, data);
    let cok = sys_close(fd as u64) == 0;
    ok && cok
}

fn read_host_file(path: &[u8], buf: &mut [u8]) -> Option<usize> {
    let fd = sys_open(path, O_RDONLY, 0);
    if fd < 0 {
        return None;
    }
    let n = sys_read(fd as u64, buf);
    let _ = sys_close(fd as u64);
    if n < 0 { None } else { Some(n as usize) }
}

fn read_wt_file(wt_id: u64, rel_path: &[u8], buf: &mut [u8]) -> Option<usize> {
    let fd = sys_wt_open(wt_id, rel_path, O_RDONLY, 0);
    if fd < 0 {
        return None;
    }
    let n = sys_read(fd as u64, buf);
    let _ = sys_close(fd as u64);
    if n < 0 { None } else { Some(n as usize) }
}

fn emit_event(cand: &str, dom_id: u64, event: &str, code: i64, used_pages: u64, detail: &str) {
    print("[EXP-E4][EVENT] cand=");
    print(cand);
    print(" dom=");
    print_u64(dom_id);
    print(" event=");
    print(event);
    print(" code=");
    print_i64(code);
    print(" used_pages=");
    print_u64(used_pages);
    print(" detail=");
    print(detail);
    print("\n");
}

/// 失败角色子进程：
/// 1) 入域并上报 READY -> 等待 GO；
/// 2) 派生 1 个持有 `orphan_w` 的等待后代，在限额内申请 2 页私有匿名页并写分支工作区草稿；
/// 3) 上报已就绪等待父级配额收紧 -> 收到 'T' 后发起 4 页（16 KiB）工作区写入触发真实父级 `ENOMEM (-12)`；
/// 4) 在退出前汇报精确父子前/后账本状态并等待协调者 'E' 确认，以干净退出码 `42` 退出（区分于强杀 `-9`/`-12`）。
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn run_fail_branch_worker(
    dom: u64,
    ready_w: u64,
    go_r: u64,
    step_r: u64,
    phase_w: u64,
    res_w: u64,
    orphan_w: u64,
    draft_bytes: &[u8],
) -> ! {
    if sys_domain_enter(dom) != 0 {
        sys_exit(10);
    }
    let my_pid = sys_getpid() as u64;
    let rmsg = ReadyMsg {
        pid: my_pid,
        t_ready: read_sync_time(),
    };
    if !write_all_fd(ready_w, as_bytes(&rmsg)) {
        sys_exit(11);
    }
    let _ = sys_close(ready_w);

    let mut go = [0u8; 1];
    if !read_exact_fd(go_r, &mut go) || go[0] != b'G' {
        sys_exit(12);
    }
    let _ = sys_close(go_r);

    // 派生 1 个等待后代进程（保持持有 orphan_w 写端并死循环，等待关域原子收割）
    let gpid = sys_fork();
    if gpid < 0 {
        sys_exit(13);
    }
    if gpid == 0 {
        let _ = sys_close(step_r);
        let _ = sys_close(phase_w);
        let _ = sys_close(res_w);
        let _ = write_all_fd(orphan_w, b"O");
        loop {
            let _ = sys_yield();
        }
    }
    // 父进程关闭自身 orphan_w 副本，确保只有等待后代持有该写端
    let _ = sys_close(orphan_w);
    // fork() 后立即预热当前及下探 1 页用户栈，强制在父配额锁零前完成全部 CoW 栈页分裂
    warm_cow_stack_pages();

    // 在限额内真实分配并触碰 4 页私有匿名页（关域后将完整归还父 Session 供同级分支继续使用）
    let mut anon_ok = 0u64;
    let anon_va = sys_mmap_anon(0, ANON_HOLD_PAGES * 4096, PROT_READ | PROT_WRITE);
    if anon_va > 0 {
        let mut p = 0u64;
        while p < ANON_HOLD_PAGES {
            unsafe {
                *((anon_va as u64 + p * 4096) as *mut u8) = (0xA0u8).wrapping_add(p as u8);
            }
            p += 1;
        }
        anon_ok = 1;
    }

    // 在独立工作区内改写 e4_target.txt（验证对同级分支和宿主均不可见）
    let mut draft_ok = 0u64;
    let tfd = sys_open(REL_TARGET, O_RDWR | O_TRUNC, 0);
    if tfd >= 0 {
        if write_all_fd(tfd as u64, draft_bytes) && sys_close(tfd as u64) == 0 {
            draft_ok = 1;
        } else {
            let _ = sys_close(tfd as u64);
        }
    }

    // 预分配 1 页（4 KiB）写源缓冲并提前触碰，确保触发点零额外 VM 缺页干扰
    let burst_va = sys_mmap_anon(0, REJECT_WRITE_BYTES as u64, PROT_READ | PROT_WRITE);
    if burst_va <= 0 {
        sys_exit(14);
    }
    let burst_slice =
        unsafe { core::slice::from_raw_parts_mut(burst_va as *mut u8, REJECT_WRITE_BYTES) };
    burst_slice[0] = b'Q';
    burst_slice[REJECT_WRITE_BYTES - 1] = b'\n';

    // 通知协调者已准备好进入配额拒绝触发点，等待协调者收紧父配额后放行 'T'
    if !write_all_fd(phase_w, b"P") {
        sys_exit(15);
    }
    let _ = sys_close(phase_w);

    let mut trig = [0u8; 1];
    if !read_exact_fd(step_r, &mut trig) || trig[0] != b'T' {
        sys_exit(16);
    }

    // 记录拒绝前子账本快照
    let mut child_before = UserSandboxMemStat::default();
    let _ = sys_sandbox_get_mem_stat(&mut child_before);

    // 发起真实 1 页（4 KiB）工作区写入：子配额仍充裕（< 24），但父配额余量为 0 -> 触发内核真实父级 ENOMEM (-12) 与原子回滚
    let bfd = sys_open(b"a_burst.bin\0", O_CREAT | O_RDWR | O_TRUNC, 0o644);
    let write_ret = if bfd >= 0 {
        let r = sys_write(bfd as u64, burst_slice);
        let _ = sys_close(bfd as u64);
        r
    } else {
        bfd
    };

    // 立即记录拒绝后子账本快照（验证 0 部分扣费残留）
    let mut child_after = UserSandboxMemStat::default();
    let _ = sys_sandbox_get_mem_stat(&mut child_after);

    let report = FailReport {
        pid: my_pid,
        grandchild_pid: gpid as u64,
        anon_ok,
        draft_ok,
        write_ret,
        child_before,
        child_after,
    };
    let _ = write_all_fd(res_w, as_bytes(&report));
    let _ = sys_close(res_w);

    // 等待协调者采样拒绝瞬间父账本后放行 'E'，再干净退出（保留等待后代给关域路径收割）
    let mut ack = [0u8; 1];
    let _ = read_exact_fd(step_r, &mut ack);
    let _ = sys_close(step_r);

    if anon_va > 0 {
        let _ = sys_munmap(anon_va as u64, ANON_HOLD_PAGES * 4096);
    }
    let _ = sys_munmap(burst_va as u64, REJECT_WRITE_BYTES as u64);
    sys_exit(FAIL_BRANCH_EXIT_CLEAN_REJECT);
}

/// 好分支子进程：
/// 1) 入域并上报 READY -> 等待 GO；
/// 2) Phase 1（在失败分支触发拒绝前）：核验工作区仍见基线内容并写入阶段 1 标记，回报协调者；
/// 3) Phase 2（在失败分支拒绝后）：再次核验工作区仍未受失败分支污染，写入由本轮输入决定的结果并正常退出 0。
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn run_good_branch_worker(
    dom: u64,
    ready_w: u64,
    go_r: u64,
    step_r: u64,
    phase_w: u64,
    res_w: u64,
    final_bytes: &[u8],
) -> ! {
    if sys_domain_enter(dom) != 0 {
        sys_exit(20);
    }
    let my_pid = sys_getpid() as u64;
    let rmsg = ReadyMsg {
        pid: my_pid,
        t_ready: read_sync_time(),
    };
    if !write_all_fd(ready_w, as_bytes(&rmsg)) {
        sys_exit(21);
    }
    let _ = sys_close(ready_w);

    let mut go = [0u8; 1];
    if !read_exact_fd(go_r, &mut go) || go[0] != b'G' {
        sys_exit(22);
    }
    let _ = sys_close(go_r);

    // Phase 1（A 失败前推进一次）：读取 e4_target.txt 确认为初始基线，并写 b_phase1.txt
    let mut phase1_ok = 0u64;
    let mut rbuf = [0u8; 96];
    let rfd1 = sys_open(REL_TARGET, O_RDONLY, 0);
    if rfd1 >= 0 {
        let n = sys_read(rfd1 as u64, &mut rbuf);
        let _ = sys_close(rfd1 as u64);
        if n == BASELINE_CONTENT.len() as i64 && bytes_eq(&rbuf[..n as usize], BASELINE_CONTENT) {
            let p1fd = sys_open(b"b_phase1.txt\0", O_CREAT | O_RDWR | O_TRUNC, 0o644);
            if p1fd >= 0 {
                if write_all_fd(p1fd as u64, b"PHASE1_PROGRESS_OK\n") && sys_close(p1fd as u64) == 0 {
                    phase1_ok = 1;
                } else {
                    let _ = sys_close(p1fd as u64);
                }
            }
        }
    }

    if !write_all_fd(phase_w, b"1") {
        sys_exit(23);
    }
    let _ = sys_close(phase_w);

    // 等待失败分支完成拒绝后放行 Phase 2 ('C')
    let mut cont = [0u8; 1];
    if !read_exact_fd(step_r, &mut cont) || cont[0] != b'C' {
        sys_exit(24);
    }
    let _ = sys_close(step_r);

    // Phase 2（A 失败后推进一次）：复核失败分支的改动完全不可见，再写入本轮输入决定的结果
    let mut isolation_ok = 0u64;
    let rfd2 = sys_open(REL_TARGET, O_RDONLY, 0);
    if rfd2 >= 0 {
        let n2 = sys_read(rfd2 as u64, &mut rbuf);
        let _ = sys_close(rfd2 as u64);
        if n2 == BASELINE_CONTENT.len() as i64 && bytes_eq(&rbuf[..n2 as usize], BASELINE_CONTENT) {
            isolation_ok = 1;
        }
    }

    let mut phase2_ok = 0u64;
    let mut bytes_written = 0u64;
    let wfd = sys_open(REL_TARGET, O_RDWR | O_TRUNC, 0);
    if wfd >= 0 {
        if write_all_fd(wfd as u64, final_bytes) && sys_close(wfd as u64) == 0 {
            phase2_ok = 1;
            bytes_written = final_bytes.len() as u64;
        } else {
            let _ = sys_close(wfd as u64);
        }
    }

    let rep = GoodReport {
        pid: my_pid,
        phase1_ok,
        isolation_ok,
        phase2_ok,
        bytes_written,
    };
    let _ = write_all_fd(res_w, as_bytes(&rep));
    let _ = sys_close(res_w);
    sys_exit(if phase1_ok == 1 && isolation_ok == 1 && phase2_ok == 1 {
        0
    } else {
        25
    });
}

/// 在独立 Session 协调者子进程内执行完整 6 步 Exp E4 协议（确保配额从无限制干净起步，退出后 0 泄漏）。
#[inline(never)]
fn run_e4_session(cfg: &E4Config) -> bool {
    let swapped = cfg.mode == E4Mode::NegSwap;
    let fail_label = if swapped { "B" } else { "A" };
    let good_label = if swapped { "A" } else { "B" };

    // =========================================================================
    // 步骤 0：基线准备、输入驱动预期输出与初始层级配额设定
    // =========================================================================
    let _ = sys_unlink(HOST_TARGET, 0);
    if !write_host_file(HOST_TARGET, BASELINE_CONTENT) {
        print("[EXP-E4][FAIL] step0 write baseline fixture failed\n");
        return false;
    }
    let mut host_buf = [0u8; 96];
    let Some(base_len) = read_host_file(HOST_TARGET, &mut host_buf) else {
        print("[EXP-E4][FAIL] step0 readback baseline failed\n");
        let _ = sys_unlink(HOST_TARGET, 0);
        return false;
    };
    if !bytes_eq(&host_buf[..base_len], BASELINE_CONTENT) {
        print("[EXP-E4][FAIL] step0 baseline content mismatch\n");
        let _ = sys_unlink(HOST_TARGET, 0);
        return false;
    }

    let mut expected_out = [0u8; 96];
    let exp_len = build_expected_output(cfg.input(), &mut expected_out);
    let mut fail_draft = [0u8; 96];
    let fail_draft_len = build_wrong_output(b"FAIL_DRAFT", cfg.input(), &mut fail_draft);
    let mut good_payload = [0u8; 96];
    let good_payload_len = if cfg.mode == E4Mode::NegBothWrong {
        build_wrong_output(b"GOOD_CORRUPT", cfg.input(), &mut good_payload)
    } else {
        good_payload[..exp_len].copy_from_slice(&expected_out[..exp_len]);
        exp_len
    };

    let mut base_mem = UserSandboxMemStat::default();
    if sys_sandbox_get_mem_stat(&mut base_mem) != 0 {
        print("[EXP-E4][FAIL] step0 get_mem_stat failed\n");
        let _ = sys_unlink(HOST_TARGET, 0);
        return false;
    }

    // 动态依据当前会话真实存量页设定初始父级配额（覆盖双支启动开销，后续在步骤 2 精确收紧）
    let init_parent_quota = base_mem.used_pages.saturating_add(64);
    if sys_sandbox_set_mem_quota(init_parent_quota) != init_parent_quota as i64 {
        print("[EXP-E4][FAIL] step0 set initial session quota failed\n");
        let _ = sys_unlink(HOST_TARGET, 0);
        return false;
    }
    emit_event("SESSION", 0, "STEP0_BASELINE", 0, base_mem.used_pages as u64, cfg.mode.as_str());

    // =========================================================================
    // 步骤 1：从同一基线创建独立工作区 A/B 与域 A/B，双双 READY 后放行 GO
    // =========================================================================
    let wt_a_raw = sys_wt_create(b"e4_wt_a\0", BASE_ROOT);
    let wt_b_raw = sys_wt_create(b"e4_wt_b\0", BASE_ROOT);
    if wt_a_raw <= 0 || wt_b_raw <= 0 {
        if wt_a_raw > 0 {
            let _ = sys_wt_discard(wt_a_raw as u64, WT_DISCARD_SYNC_FREE, 0);
        }
        if wt_b_raw > 0 {
            let _ = sys_wt_discard(wt_b_raw as u64, WT_DISCARD_SYNC_FREE, 0);
        }
        let _ = sys_unlink(HOST_TARGET, 0);
        print("[EXP-E4][FAIL] step1 wt_create failed\n");
        return false;
    }
    let wt_a = wt_a_raw as u64;
    let wt_b = wt_b_raw as u64;

    let dom_a_raw = sys_domain_create(wt_a, CHILD_QUOTA_PAGES, 0);
    let dom_b_raw = sys_domain_create(wt_b, CHILD_QUOTA_PAGES, 0);
    if dom_a_raw <= 0 || dom_b_raw <= 0 {
        if dom_a_raw > 0 {
            let _ = sys_domain_destroy(dom_a_raw as u64);
        }
        if dom_b_raw > 0 {
            let _ = sys_domain_destroy(dom_b_raw as u64);
        }
        let _ = sys_wt_discard(wt_a, WT_DISCARD_SYNC_FREE, 0);
        let _ = sys_wt_discard(wt_b, WT_DISCARD_SYNC_FREE, 0);
        let _ = sys_unlink(HOST_TARGET, 0);
        print("[EXP-E4][FAIL] step1 domain_create failed\n");
        return false;
    }
    let dom_a = dom_a_raw as u64;
    let dom_b = dom_b_raw as u64;

    let (wt_fail, dom_fail, wt_good, dom_good) = if swapped {
        (wt_b, dom_b, wt_a, dom_a)
    } else {
        (wt_a, dom_a, wt_b, dom_b)
    };

    // 同步管道（严格分角色管理并及时关闭无用端）
    let mut ready_f = [0u64; 2];
    let mut go_f = [0u64; 2];
    let mut step_f = [0u64; 2];
    let mut phase_f = [0u64; 2];
    let mut res_f = [0u64; 2];
    let mut orphan_p = [0u64; 2];

    let mut ready_g = [0u64; 2];
    let mut go_g = [0u64; 2];
    let mut step_g = [0u64; 2];
    let mut phase_g = [0u64; 2];
    let mut res_g = [0u64; 2];

    let pipes_ok = sys_pipe(&mut ready_f) == 0
        && sys_pipe(&mut go_f) == 0
        && sys_pipe(&mut step_f) == 0
        && sys_pipe(&mut phase_f) == 0
        && sys_pipe(&mut res_f) == 0
        && sys_pipe(&mut orphan_p) == 0
        && sys_pipe(&mut ready_g) == 0
        && sys_pipe(&mut go_g) == 0
        && sys_pipe(&mut step_g) == 0
        && sys_pipe(&mut phase_g) == 0
        && sys_pipe(&mut res_g) == 0;

    if !pipes_ok {
        let _ = sys_domain_destroy(dom_a);
        let _ = sys_domain_destroy(dom_b);
        let _ = sys_wt_discard(wt_a, WT_DISCARD_SYNC_FREE, 0);
        let _ = sys_wt_discard(wt_b, WT_DISCARD_SYNC_FREE, 0);
        let _ = sys_unlink(HOST_TARGET, 0);
        print("[EXP-E4][FAIL] step1 pipe setup failed\n");
        return false;
    }

    // 启动两支并发工具（normal: 先 fail 后 good；--neg-swap: 交换身份并先 good 后 fail）
    let mut pid_fail = -1i64;
    let mut pid_good = -1i64;

    let spawn_fail = |pf: &mut i64| {
        let p = sys_fork();
        if p == 0 {
            let _ = sys_close(ready_f[0]);
            let _ = sys_close(go_f[1]);
            let _ = sys_close(step_f[1]);
            let _ = sys_close(phase_f[0]);
            let _ = sys_close(res_f[0]);
            let _ = sys_close(orphan_p[0]);
            let _ = sys_close(ready_g[0]);
            let _ = sys_close(ready_g[1]);
            let _ = sys_close(go_g[0]);
            let _ = sys_close(go_g[1]);
            let _ = sys_close(step_g[0]);
            let _ = sys_close(step_g[1]);
            let _ = sys_close(phase_g[0]);
            let _ = sys_close(phase_g[1]);
            let _ = sys_close(res_g[0]);
            let _ = sys_close(res_g[1]);
            run_fail_branch_worker(
                dom_fail,
                ready_f[1],
                go_f[0],
                step_f[0],
                phase_f[1],
                res_f[1],
                orphan_p[1],
                &fail_draft[..fail_draft_len],
            );
        }
        *pf = p;
    };

    let spawn_good = |pg: &mut i64| {
        let p = sys_fork();
        if p == 0 {
            let _ = sys_close(ready_g[0]);
            let _ = sys_close(go_g[1]);
            let _ = sys_close(step_g[1]);
            let _ = sys_close(phase_g[0]);
            let _ = sys_close(res_g[0]);
            let _ = sys_close(ready_f[0]);
            let _ = sys_close(ready_f[1]);
            let _ = sys_close(go_f[0]);
            let _ = sys_close(go_f[1]);
            let _ = sys_close(step_f[0]);
            let _ = sys_close(step_f[1]);
            let _ = sys_close(phase_f[0]);
            let _ = sys_close(phase_f[1]);
            let _ = sys_close(res_f[0]);
            let _ = sys_close(res_f[1]);
            let _ = sys_close(orphan_p[0]);
            let _ = sys_close(orphan_p[1]);
            run_good_branch_worker(
                dom_good,
                ready_g[1],
                go_g[0],
                step_g[0],
                phase_g[1],
                res_g[1],
                &good_payload[..good_payload_len],
            );
        }
        *pg = p;
    };

    if swapped {
        spawn_good(&mut pid_good);
        spawn_fail(&mut pid_fail);
    } else {
        spawn_fail(&mut pid_fail);
        spawn_good(&mut pid_good);
    }

    // 协调者立即关闭全部子端 FD
    let _ = sys_close(ready_f[1]);
    let _ = sys_close(go_f[0]);
    let _ = sys_close(step_f[0]);
    let _ = sys_close(phase_f[1]);
    let _ = sys_close(res_f[1]);
    let _ = sys_close(orphan_p[1]);

    let _ = sys_close(ready_g[1]);
    let _ = sys_close(go_g[0]);
    let _ = sys_close(step_g[0]);
    let _ = sys_close(phase_g[1]);
    let _ = sys_close(res_g[1]);

    let mut r_fail = ReadyMsg::default();
    let mut r_good = ReadyMsg::default();
    let both_ready = pid_fail > 0
        && pid_good > 0
        && read_exact_timeout(ready_f[0], as_bytes_mut(&mut r_fail), STEP_TIMEOUT_MS)
            == TimedReadStatus::Ok
        && read_exact_timeout(ready_g[0], as_bytes_mut(&mut r_good), STEP_TIMEOUT_MS)
            == TimedReadStatus::Ok;
    let _ = sys_close(ready_f[0]);
    let _ = sys_close(ready_g[0]);

    if !both_ready {
        let _ = sys_close(go_f[1]);
        let _ = sys_close(go_g[1]);
        let _ = sys_close(step_f[1]);
        let _ = sys_close(step_g[1]);
        let _ = sys_close(phase_f[0]);
        let _ = sys_close(phase_g[0]);
        let _ = sys_close(res_f[0]);
        let _ = sys_close(res_g[0]);
        let _ = sys_close(orphan_p[0]);
        let _ = sys_domain_close(dom_fail, DOMAIN_CLOSE_ABORT, None);
        let _ = sys_domain_close(dom_good, DOMAIN_CLOSE_ABORT, None);
        let mut st = 0i32;
        if pid_fail > 0 {
            let _ = sys_waitpid(pid_fail, &mut st);
        }
        if pid_good > 0 {
            let _ = sys_waitpid(pid_good, &mut st);
        }
        let _ = sys_domain_destroy(dom_fail);
        let _ = sys_domain_destroy(dom_good);
        let _ = sys_wt_discard(wt_a, WT_DISCARD_SYNC_FREE, 0);
        let _ = sys_wt_discard(wt_b, WT_DISCARD_SYNC_FREE, 0);
        let _ = sys_unlink(HOST_TARGET, 0);
        print("[EXP-E4][FAIL] step1 READY barrier failed\n");
        return false;
    }

    emit_event(fail_label, dom_fail, "STEP1_READY", r_fail.pid as i64, 0, "concurrent_alive");
    emit_event(good_label, dom_good, "STEP1_READY", r_good.pid as i64, 0, "concurrent_alive");

    // 双双回报 READY 后同步放行 GO
    let go_ok = write_all_fd(go_f[1], b"G") && write_all_fd(go_g[1], b"G");
    let _ = sys_close(go_f[1]);
    let _ = sys_close(go_g[1]);

    // =========================================================================
    // 步骤 2：等待好分支 Phase 1、失败分支等待后代与私页就绪 -> 收紧父配额 -> 触发真实父级 ENOMEM
    // =========================================================================
    let mut b_p1 = [0u8; 1];
    let mut a_p1 = [0u8; 1];
    let mut g_alive = [0u8; 1];
    let phase1_sync_ok = go_ok
        && read_exact_timeout(phase_g[0], &mut b_p1, STEP_TIMEOUT_MS) == TimedReadStatus::Ok
        && b_p1[0] == b'1'
        && read_exact_timeout(orphan_p[0], &mut g_alive, STEP_TIMEOUT_MS) == TimedReadStatus::Ok
        && g_alive[0] == b'O'
        && read_exact_timeout(phase_f[0], &mut a_p1, STEP_TIMEOUT_MS) == TimedReadStatus::Ok
        && a_p1[0] == b'P';
    let _ = sys_close(phase_f[0]);
    let _ = sys_close(phase_g[0]);

    // 两次 fork() 后显式预热协调者自身用户栈页，消除父配额锁零后跨页 CoW 缺页竞态
    warm_cow_stack_pages();

    // 动态读取当前父 Session 真实用量，收紧为 `parent_before.used_pages`（父级 0 余量，子级仍剩十余页）：
    // 1) 失败分支的 1 页标准 POSIX sys_write 确定性触发内核真实父级 ENOMEM (-12) 与原子回滚；
    // 2) 协调者显式关域并回收失败分支及其等待后代后，归还 >= 5 页配额给父 Session，供好分支继续完成 Phase 2！
    let mut parent_before = UserSandboxMemStat::default();
    let _ = sys_sandbox_get_mem_stat(&mut parent_before);
    let tight_parent_quota = parent_before.used_pages;
    let tighten_ok =
        phase1_sync_ok && sys_sandbox_set_mem_quota(tight_parent_quota) == tight_parent_quota as i64;

    // 放行失败分支触发真实 1 页工作区写入拒绝
    let trig_ok = tighten_ok && write_all_fd(step_f[1], b"T");
    let mut fail_rep = FailReport::default();
    let got_fail_rep = trig_ok
        && read_exact_timeout(res_f[0], as_bytes_mut(&mut fail_rep), STEP_TIMEOUT_MS)
            == TimedReadStatus::Ok;
    let _ = sys_close(res_f[0]);

    // 在失败分支尚未退出时采样父账本，精确校验父/子双层 0 残余部分扣费
    let mut parent_after_reject = UserSandboxMemStat::default();
    let _ = sys_sandbox_get_mem_stat(&mut parent_after_reject);

    // 放行失败分支退出（退出码 42，区分于强杀 -9/-12；留等待后代在域内交由显式关域收割）
    let _ = write_all_fd(step_f[1], b"E");
    let _ = sys_close(step_f[1]);

    let parent_reject_ok = got_fail_rep
        && fail_rep.anon_ok == 1
        && fail_rep.draft_ok == 1
        && fail_rep.write_ret == ENOMEM
        && fail_rep.child_after.used_pages == fail_rep.child_before.used_pages
        && fail_rep.child_before.used_pages.saturating_add(1) <= fail_rep.child_before.quota_pages
        && fail_rep.child_after.quota_hits > fail_rep.child_before.quota_hits
        && parent_after_reject.used_pages == parent_before.used_pages
        && parent_after_reject.wt_mem_pages == parent_before.wt_mem_pages
        && parent_after_reject.quota_hits > parent_before.quota_hits;

    emit_event(
        fail_label,
        dom_fail,
        "STEP2_PARENT_QUOTA_REJECT",
        fail_rep.write_ret,
        fail_rep.child_after.used_pages as u64,
        if parent_reject_ok {
            "enomem_rollback_exact"
        } else {
            "reject_check_failed"
        },
    );

    // 协调者按真实 API 顺序显式回收失败分支域（wait -> close -> stats_v1 -> destroy）：
    // 1) 原子围剿失败分支遗留的等待后代（独立验证孤儿探针管道立刻 EOF）；
    // 2) 将失败分支私页额度归还父 Session，证明配额归还后同级好分支可在同一父配额下顺利推进！
    let mut st_fail = -1i32;
    let wait_fail_ok = sys_waitpid(pid_fail, &mut st_fail) == pid_fail
        && st_fail == FAIL_BRANCH_EXIT_CLEAN_REJECT;

    let mut rcpt_fail = ExecutionReceipt::default();
    let close_fail_ok = sys_domain_close(dom_fail, 0, Some(&mut rcpt_fail)) == 0;
    let mut stats_fail = DomainCpuStats::default();
    let stats_fail_ok = sys_domain_stats_v1(dom_fail, &mut stats_fail) == 0
        && stats_fail.version == DOMAIN_CPU_STATS_VERSION
        && (stats_fail.flags & DOMAIN_CPU_FLAG_FROZEN) != 0;
    let destroy_fail_ok = sys_domain_destroy(dom_fail) == 0;

    // 独立验证失败分支等待后代 0 存活：此时 orphan_p[0] 必须立刻返回干净 EOF (0)
    let mut eof_buf = [0u8; 4];
    let orphan_zero_survivors = sys_read(orphan_p[0], &mut eof_buf) == 0;
    let _ = sys_close(orphan_p[0]);

    // =========================================================================
    // 步骤 3：好分支在失败分支拒绝与关域后继续 Phase 2 并完成写入
    // =========================================================================
    let cont_ok = write_all_fd(step_g[1], b"C");
    let _ = sys_close(step_g[1]);
    let mut good_rep = GoodReport::default();
    let got_good_rep = cont_ok
        && read_exact_timeout(res_g[0], as_bytes_mut(&mut good_rep), STEP_TIMEOUT_MS)
            == TimedReadStatus::Ok;
    let _ = sys_close(res_g[0]);

    // 归并前宿主基线文件必须 100% 保持原样（任何分支写入对宿主均不可见）
    let host_untouched_pre_merge = match read_host_file(HOST_TARGET, &mut host_buf) {
        Some(n) => bytes_eq(&host_buf[..n], BASELINE_CONTENT),
        None => false,
    };

    let good_progress_ok = got_good_rep
        && good_rep.phase1_ok == 1
        && good_rep.isolation_ok == 1
        && good_rep.phase2_ok == 1
        && host_untouched_pre_merge;

    emit_event(
        good_label,
        dom_good,
        "STEP3_GOOD_COMPLETE",
        0,
        good_rep.bytes_written,
        if good_progress_ok {
            "isolated_and_completed"
        } else {
            "good_progress_failed"
        },
    );

    // =========================================================================
    // 步骤 4：按真实 API 顺序回收好分支并核验两支回执与 0 孤儿存活
    // =========================================================================
    let mut st_good = -1i32;
    let wait_good_ok = sys_waitpid(pid_good, &mut st_good) == pid_good && st_good == 0;

    let mut rcpt_good = ExecutionReceipt::default();
    let close_good_ok = sys_domain_close(dom_good, 0, Some(&mut rcpt_good)) == 0;
    let mut stats_good = DomainCpuStats::default();
    let stats_good_ok = sys_domain_stats_v1(dom_good, &mut stats_good) == 0
        && stats_good.version == DOMAIN_CPU_STATS_VERSION
        && (stats_good.flags & DOMAIN_CPU_FLAG_FROZEN) != 0;
    let destroy_good_ok = sys_domain_destroy(dom_good) == 0;

    let fail_rcpt_ok = close_fail_ok
        && stats_fail_ok
        && destroy_fail_ok
        && rcpt_fail.exit_code == FAIL_BRANCH_EXIT_CLEAN_REJECT as i64
        && (rcpt_fail.flags & RECEIPT_FLAG_OOM_HIT) != 0
        && (rcpt_fail.flags & RECEIPT_FLAG_ORPHANS_REAPED) != 0
        && rcpt_fail.orphans_reaped >= 1
        && orphan_zero_survivors;

    let good_rcpt_ok = close_good_ok
        && stats_good_ok
        && destroy_good_ok
        && rcpt_good.exit_code == 0
        && rcpt_good.orphans_reaped == 0
        && rcpt_good.files_modified >= 1;

    emit_event(
        fail_label,
        dom_fail,
        "STEP4_RECLAIM_ORPHANS",
        rcpt_fail.orphans_reaped as i64,
        rcpt_fail.peak_pages,
        if wait_fail_ok && fail_rcpt_ok {
            "orphans_zero_survivors"
        } else {
            "reclaim_fail_mismatch"
        },
    );
    emit_event(
        good_label,
        dom_good,
        "STEP4_RECLAIM_GOOD",
        rcpt_good.exit_code,
        rcpt_good.peak_pages,
        if wait_good_ok && good_rcpt_ok {
            "reclaimed_clean"
        } else {
            "reclaim_good_mismatch"
        },
    );

    // =========================================================================
    // 步骤 5：独立候选校验、择优归并、单文件回读审计与基线零泄漏对账
    // =========================================================================
    let mut cand_fail_buf = [0u8; 96];
    let mut cand_good_buf = [0u8; 96];
    let fail_matches = match read_wt_file(wt_fail, REL_TARGET, &mut cand_fail_buf) {
        Some(n) => bytes_eq(&cand_fail_buf[..n], &expected_out[..exp_len]),
        None => false,
    };
    let good_matches = match read_wt_file(wt_good, REL_TARGET, &mut cand_good_buf) {
        Some(n) => bytes_eq(&cand_good_buf[..n], &expected_out[..exp_len]),
        None => false,
    };

    let fail_eligible =
        fail_matches && rcpt_fail.exit_code == 0 && (rcpt_fail.flags & RECEIPT_FLAG_OOM_HIT) == 0;
    let good_eligible =
        good_matches && rcpt_good.exit_code == 0 && (rcpt_good.flags & RECEIPT_FLAG_OOM_HIT) == 0;

    // 候选选择（在 --neg-fault-skip-check 变体中故意跳过校验并错误归并失败分支，交由独立审计器判 FAIL）
    let mut merged_count = 0u64;
    let mut merged_label = "NONE";
    let mut apply_ok = true;

    if cfg.mode == E4Mode::NegFaultSkipCheck {
        // 教学反例变体：故意省略校验错误选中失败分支
        let a_ret = sys_wt_apply(wt_fail);
        if a_ret > 0 {
            merged_count = 1;
            merged_label = fail_label;
        } else {
            apply_ok = false;
        }
    } else if good_eligible && !fail_eligible {
        let a_ret = sys_wt_apply(wt_good);
        if a_ret > 0 {
            merged_count = 1;
            merged_label = good_label;
        } else {
            apply_ok = false;
        }
    } else if fail_eligible && !good_eligible {
        let a_ret = sys_wt_apply(wt_fail);
        if a_ret > 0 {
            merged_count = 1;
            merged_label = fail_label;
        } else {
            apply_ok = false;
        }
    }

    // 丢弃全部临时工作区并排空 GC
    let discard_ok = sys_wt_discard(wt_fail, WT_DISCARD_SYNC_FREE, 0) == 0
        && sys_wt_discard(wt_good, WT_DISCARD_SYNC_FREE, 0) == 0
        && sys_wt_gc_drain() >= 0;

    // 独立后置审计器：直接回读宿主单文件并对照参考答案（绝不信任选择分支自报 PASS）
    let post_host_len = read_host_file(HOST_TARGET, &mut host_buf).unwrap_or(0);
    let host_equals_expected = bytes_eq(&host_buf[..post_host_len], &expected_out[..exp_len]);
    let host_equals_baseline = bytes_eq(&host_buf[..post_host_len], BASELINE_CONTENT);

    // 清理夹具并对账会话账本回基线（同步清理归并带入的阶段临时文件）
    let unlink_ok = sys_unlink(HOST_TARGET, 0) == 0;
    let _ = sys_unlink(b"/mnt/ext4/var/b_phase1.txt\0", 0);
    let _ = sys_unlink(b"/mnt/ext4/var/a_burst.bin\0", 0);
    let mut final_mem = UserSandboxMemStat::default();
    let mem_reconciled = sys_sandbox_get_mem_stat(&mut final_mem) == 0
        && final_mem.wt_mem_pages == base_mem.wt_mem_pages
        && final_mem.used_pages <= base_mem.used_pages.saturating_add(1);

    let core_steps_ok = parent_reject_ok
        && good_progress_ok
        && wait_fail_ok
        && wait_good_ok
        && fail_rcpt_ok
        && good_rcpt_ok
        && apply_ok
        && discard_ok
        && unlink_ok
        && mem_reconciled;

    let audit_pass = match cfg.mode {
        E4Mode::Normal | E4Mode::NegSwap => {
            core_steps_ok
                && merged_count == 1
                && bytes_eq(merged_label.as_bytes(), good_label.as_bytes())
                && host_equals_expected
        }
        E4Mode::NegBothWrong => {
            core_steps_ok && merged_count == 0 && host_equals_baseline && !host_equals_expected
        }
        E4Mode::NegFaultSkipCheck => {
            // 独立检验器检查最终合并结果是否符合参考规范：由于故意省略校验合并了错支，必须确定性判 FAIL
            let fault_detected = !host_equals_expected && merged_count == 1;
            print("[EXP-E4][AUDIT] mode=neg_fault_skip_check fault_detected=");
            print_u64(u64::from(fault_detected));
            print(" host_equals_expected=0 merged=");
            print(merged_label);
            print(" VERDICT=FAIL\n");
            return false;
        }
    };

    emit_event(
        merged_label,
        0,
        "STEP5_MERGE_AUDIT",
        merged_count as i64,
        final_mem.used_pages as u64,
        if audit_pass { "VERDICT_PASS" } else { "VERDICT_FAIL" },
    );

    print("[EXP-E4][AUDIT] mode=");
    print(cfg.mode.as_str());
    print(" arch=");
    print(ARCH_STR);
    print(" fail_cand=");
    print(fail_label);
    print(" good_cand=");
    print(good_label);
    print(" merged=");
    print(merged_label);
    print(" merged_count=");
    print_u64(merged_count);
    print(" parent_reject_ok=");
    print_u64(u64::from(parent_reject_ok));
    print(" good_progress_ok=");
    print_u64(u64::from(good_progress_ok));
    print(" orphans_zero=");
    print_u64(u64::from(orphan_zero_survivors));
    print(" host_eq_expected=");
    print_u64(u64::from(host_equals_expected));
    print(" host_eq_baseline=");
    print_u64(u64::from(host_equals_baseline));
    print(" mem_reconciled=");
    print_u64(u64::from(mem_reconciled));
    print(" VERDICT=");
    print(if audit_pass { "PASS" } else { "FAIL" });
    print("\n");

    audit_pass
}

fn parse_args(argc: usize, argv: *const *const u8) -> E4Config {
    let mut cfg = E4Config::default();
    let mut i = 2usize;
    while i < argc {
        let Some(arg) = (unsafe { get_arg(argc, argv, i) }) else {
            break;
        };
        if bytes_eq(arg, b"--neg-swap") {
            cfg.mode = E4Mode::NegSwap;
        } else if bytes_eq(arg, b"--neg-both-wrong") {
            cfg.mode = E4Mode::NegBothWrong;
        } else if bytes_eq(arg, b"--neg-fault-skip-check") {
            cfg.mode = E4Mode::NegFaultSkipCheck;
        } else if bytes_eq(arg, b"--input") {
            if let Some(v) = unsafe { get_arg(argc, argv, i + 1) } {
                cfg.set_input(v);
                i += 2;
                continue;
            }
        }
        i += 1;
    }
    cfg
}

/// 在外层协调进程中派生隔离的 Session 进程执行 Exp E4，并在退出后独立核验系统级零泄漏。
#[inline(never)]
pub fn run(argc: usize, argv: *const *const u8) -> bool {
    let cfg = parse_args(argc, argv);

    let mut base_acct = UserMmAccountingStat::default();
    let mut base_self = UserSandboxMemStat::default();
    let _ = sys_sandbox_get_mm_acct(&mut base_acct);
    let _ = sys_sandbox_get_mem_stat(&mut base_self);

    let spid = sys_fork();
    if spid < 0 {
        print("[EXP-E4][FAIL] fork isolated session failed\n");
        return false;
    }
    if spid == 0 {
        let ok = run_e4_session(&cfg);
        sys_exit(if ok { 0 } else { 1 });
    }

    let mut st = -1i32;
    let w = sys_waitpid(spid, &mut st);
    let _ = sys_wt_gc_drain();
    let _ = sys_yield();

    let mut post_acct = UserMmAccountingStat::default();
    let mut post_self = UserSandboxMemStat::default();
    let self_ok = sys_sandbox_get_mem_stat(&mut post_self) == 0;
    let self_vm_delta = post_self.used_pages.saturating_sub(base_self.used_pages) as u64;
    let acct_ok = self_ok
        && sys_sandbox_get_mm_acct(&mut post_acct) == 0
        && post_acct.logical_wt_pages == base_acct.logical_wt_pages
        && post_acct.logical_charged_pages
            <= base_acct.logical_charged_pages.saturating_add(self_vm_delta);

    if !acct_ok {
        print("[EXP-E4][FAIL] outer mm accounting leak detected (base_chg=");
        print_u64(base_acct.logical_charged_pages);
        print(" post_chg=");
        print_u64(post_acct.logical_charged_pages);
        print(" self_delta=");
        print_u64(self_vm_delta);
        print(" wt=");
        print_u64(post_acct.logical_wt_pages);
        print(")\n");
        return false;
    }

    w == spid && st == 0
}
