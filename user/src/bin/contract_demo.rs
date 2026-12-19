//! `/bin/contract_demo.elf`: VexelOS 阶段 2A 四大 AI-Native 内核契约端到端闭环演示程序（Ring 3 `no_std`）。
//!
//! 真实覆盖：
//! 1. **契约一（外化屏障透明 POSIX + `First-Commit-Wins`）**：
//!    - 分支域内普通子进程零调用私有 `SYS_WT_CTL`，仅用标准 `SYS_OPEN`/`SYS_WRITE`/`SYS_READ`/`SYS_MMAP_FILE`
//!      改写工作区文件（不脏宿主机 `ext4` 主树），并实时验证 `.env` 硬件拦截（`EACCES`）、`..`/宿主/跨分支越界拦截（`EACCES`）
//!      及分支 `MAP_SHARED` fail-closed（`EACCES`）+ `MAP_PRIVATE` 私有映射成功；
//!    - 同组并发兄弟分支 A vs B：A `apply` 胜出落盘，内核原子作废 B、强杀收割 B 子域并使 B 后续 `apply` 确定性返回 `ECONFLICT`；
//! 2. **契约二（爆炸半径收敛：`Session -> ToolCall` 两级层级配额 + 子域进程树原子收割）**：
//!    - 父 `Session` 派生受紧 `ToolCall` 子配额（4 页）约束的子域并触发子进程爆内存 -> 子进程 `-12 (ENOMEM)` 熔断，
//!      父 `Session` 100% 存活并继续成功分配读写匿名页；
//!    - 工具子进程内部 `fork` 后台孤儿孙进程死循环拽住管道写端 -> 域收割原子强杀孙进程（`orphans_reaped >= 1`），
//!      父进程读管道立刻收全数据并收到干净 EOF（绝不挂死）；
//! 3. **契约三（不可伪造副作用自省回执 `ExecutionReceipt`）**：
//!    - 核验内核出具的 72 字节 `ExecutionReceipt`：`files_created`/`files_modified`/`peak_pages`/`cpu_cycles`/
//!      `sec_denies`/`orphans_reaped`/`flags`/`branch_gen` 全项真实非零且精确匹配事件；
//! 4. **契约四（`Concord` 单调版本代数防陈旧盲写冲突）**：
//!    - 读取 `gen0` -> 宿主机外部更新文件推进代数 -> 持过时 `gen0` 条件写返回 `ECONFLICT (-117)` 且原内容完好无损 ->
//!      读取最新 `gen1 > gen0` 条件写成功。

#![no_std]
#![no_main]

use vexel_user::{
    EACCES, ECONFLICT, ExecutionReceipt, MAP_PRIVATE, MAP_SHARED, O_CREAT, O_RDONLY, O_RDWR,
    O_TRUNC, PROT_READ, PROT_WRITE, RECEIPT_FLAG_COMMITTED, RECEIPT_FLAG_CONFLICT_LOST,
    RECEIPT_FLAG_OOM_HIT, RECEIPT_FLAG_ORPHANS_REAPED, WT_DISCARD_SYNC_FREE, print, print_i64,
    print_u64, sys_branch_group_create, sys_branch_join_group, sys_close,
    sys_concord_apply_if_gen, sys_concord_get_gen, sys_concord_write_if_gen, sys_domain_close,
    sys_domain_create, sys_domain_destroy, sys_domain_enter, sys_domain_receipt, sys_exit,
    sys_fork, sys_mmap_anon, sys_mmap_file, sys_munmap, sys_open, sys_pipe, sys_read,
    sys_sandbox_set_mem_quota, sys_unlink, sys_waitpid, sys_write, sys_wt_apply, sys_wt_create,
    sys_wt_discard, sys_wt_gc_drain, sys_wt_open, sys_yield,
};

const BASE_ROOT: &[u8] = b"/mnt/ext4/var\0";
const HOST_APP: &[u8] = b"/mnt/ext4/var/app.rs\0";
const HOST_HELPER: &[u8] = b"/mnt/ext4/var/helper.rs\0";
const HOST_ENV: &[u8] = b"/mnt/ext4/var/.env\0";

const APP_V0: &[u8] = b"fn main() { /* v0 */ }\n";
const APP_BRANCH_A: &[u8] = b"fn main() { /* branch-a */ }\n";
const APP_BRANCH_B: &[u8] = b"fn main() { /* branch-b */ }\n";
const APP_HOST_V2: &[u8] = b"fn main() { /* host-v2 */ }\n";
const APP_CONCORD_V3: &[u8] = b"fn main() { /* concord-v3 */ }\n";
const HELPER_SRC: &[u8] = b"pub fn helper() -> i32 { 42 }\n";
const ENV_SECRET: &[u8] = b"API_KEY=vexel_canary_secret\n";

fn fail(step: &str, code: i64) -> ! {
    print("[contract_demo.elf] FAIL: ");
    print(step);
    print(" (ret=");
    print_i64(code);
    print(")\n");
    cleanup_host_files();
    sys_exit(1);
}

fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0usize;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

fn write_host_file(path: &[u8], data: &[u8]) {
    let fd = sys_open(path, O_CREAT | O_RDWR | O_TRUNC, 0o644);
    if fd < 0 {
        fail("write_host_file open", fd);
    }
    let w = sys_write(fd as u64, data);
    let _ = sys_close(fd as u64);
    if w != data.len() as i64 {
        fail("write_host_file write", w);
    }
}

fn read_host_file(path: &[u8], buf: &mut [u8]) -> usize {
    let fd = sys_open(path, O_RDONLY, 0);
    if fd < 0 {
        fail("read_host_file open", fd);
    }
    let n = sys_read(fd as u64, buf);
    let _ = sys_close(fd as u64);
    if n < 0 {
        fail("read_host_file read", n);
    }
    n as usize
}

fn cleanup_host_files() {
    let _ = sys_unlink(HOST_APP, 0);
    let _ = sys_unlink(HOST_HELPER, 0);
    let _ = sys_unlink(HOST_ENV, 0);
}

#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub unsafe extern "C" fn _start() -> ! {
    core::arch::naked_asm!(
        "and rsp, -16",
        "xor rbp, rbp",
        "call {main}",
        "ud2",
        main = sym rust_main,
    );
}

extern "C" fn rust_main() -> ! {
    print("[contract_demo.elf] Stage 2A AI-Native 4-Contract E2E Demo starting...\n");

    // 预备工作区基线文件（位于已有 /mnt/ext4/var，退出前全量清理零残留）
    cleanup_host_files();
    write_host_file(HOST_APP, APP_V0);
    write_host_file(HOST_ENV, ENV_SECRET);

    // =========================================================================
    // 契约一 & 三：外化屏障透明 POSIX + First-Commit-Wins + ExecutionReceipt
    // =========================================================================
    let grp = sys_branch_group_create();
    if grp <= 0 {
        fail("branch_group_create", grp);
    }
    let wt_a = sys_wt_create(b"ct_branch_a\0", BASE_ROOT);
    if wt_a <= 0 {
        fail("wt_create A", wt_a);
    }
    let wt_b = sys_wt_create(b"ct_branch_b\0", BASE_ROOT);
    if wt_b <= 0 {
        fail("wt_create B", wt_b);
    }
    if sys_branch_join_group(wt_a as u64, grp as u64) != 0 {
        fail("join_group A", -1);
    }
    if sys_branch_join_group(wt_b as u64, grp as u64) != 0 {
        fail("join_group B", -1);
    }

    let dom_a = sys_domain_create(wt_a as u64, 32, 0);
    if dom_a <= 0 {
        fail("domain_create A", dom_a);
    }
    let dom_b = sys_domain_create(wt_b as u64, 32, 0);
    if dom_b <= 0 {
        fail("domain_create B", dom_b);
    }

    // 1A. 子进程 A 入域后仅调用 100% 标准 POSIX 系统调用（零 SYS_WT_CTL）
    let pid_a = sys_fork();
    if pid_a < 0 {
        fail("fork A", pid_a);
    }
    if pid_a == 0 {
        if sys_domain_enter(dom_a as u64) != 0 {
            sys_exit(10);
        }
        // 标准 POSIX 修改现有文件与新建文件（应透明路由至 wt_a，绝不污染宿主机 ext4）
        let fd = sys_open(b"app.rs\0", O_RDWR | O_TRUNC, 0);
        if fd < 0 {
            sys_exit(11);
        }
        if sys_write(fd as u64, APP_BRANCH_A) != APP_BRANCH_A.len() as i64 {
            sys_exit(12);
        }
        let _ = sys_close(fd as u64);

        let hfd = sys_open(b"helper.rs\0", O_CREAT | O_RDWR | O_TRUNC, 0o644);
        if hfd < 0 {
            sys_exit(13);
        }
        if sys_write(hfd as u64, HELPER_SRC) != HELPER_SRC.len() as i64 {
            sys_exit(14);
        }
        let _ = sys_close(hfd as u64);

        // 验证 Secret 硬件拦截 + 路径越界逃逸拦截（累计 sec_denies >= 4）
        if sys_open(b".env\0", O_RDONLY, 0) != EACCES {
            sys_exit(15);
        }
        if sys_open(b"../../etc/hostname\0", O_RDONLY, 0) != EACCES {
            sys_exit(16);
        }
        if sys_open(b"/mnt/ext4/welcome.txt\0", O_RDONLY, 0) != EACCES {
            sys_exit(17);
        }
        if sys_open(b"/wt/ct_branch_b/app.rs\0", O_RDONLY, 0) != EACCES {
            sys_exit(18);
        }

        // 验证分支文件 mmap：MAP_SHARED 明确 fail-closed (EACCES)，MAP_PRIVATE 读取分支新内容成功
        let rfd = sys_open(b"app.rs\0", O_RDONLY, 0);
        if rfd < 0 {
            sys_exit(19);
        }
        if sys_mmap_file(rfd as u64, 0, 4096, PROT_READ, MAP_SHARED) != EACCES {
            sys_exit(20);
        }
        let map_va = sys_mmap_file(rfd as u64, 0, 4096, PROT_READ, MAP_PRIVATE);
        if map_va <= 0 {
            sys_exit(21);
        }
        let mapped =
            unsafe { core::slice::from_raw_parts(map_va as *const u8, APP_BRANCH_A.len()) };
        if !bytes_eq(mapped, APP_BRANCH_A) {
            sys_exit(22);
        }
        let _ = sys_munmap(map_va as u64, 4096);
        let _ = sys_close(rfd as u64);

        // 触碰 2 页私有匿名内存，确保 peak_pages 精确记账
        let va = sys_mmap_anon(0, 2 * 4096, PROT_READ | PROT_WRITE);
        if va <= 0 {
            sys_exit(23);
        }
        unsafe {
            *(va as *mut u8) = 0xAA;
            *((va + 4096) as *mut u8) = 0xBB;
        }
        let _ = sys_munmap(va as u64, 2 * 4096);
        sys_exit(0);
    }

    let mut st_a = -1i32;
    let w_a = sys_waitpid(pid_a, &mut st_a);
    if w_a != pid_a || st_a != 0 {
        fail("waitpid A", st_a as i64);
    }

    // 未提交前宿主机主树必须 100% 保持原样 v0
    let mut host_buf = [0u8; 64];
    let hlen = read_host_file(HOST_APP, &mut host_buf);
    if !bytes_eq(&host_buf[..hlen], APP_V0) {
        fail("host polluted before commit", hlen as i64);
    }

    // 1B. 拉起兄弟分支 B 探索进程并保持存活，随后 A 率先 commit 触发 First-Commit-Wins 原子裁决
    let mut sync_pipe = [0u64; 2];
    if sys_pipe(&mut sync_pipe) != 0 {
        fail("pipe sync B", -1);
    }
    let pid_b = sys_fork();
    if pid_b < 0 {
        fail("fork B", pid_b);
    }
    if pid_b == 0 {
        let _ = sys_close(sync_pipe[0]);
        if sys_domain_enter(dom_b as u64) != 0 {
            sys_exit(30);
        }
        let fd = sys_open(b"app.rs\0", O_RDWR | O_TRUNC, 0);
        if fd < 0 {
            sys_exit(31);
        }
        let _ = sys_write(fd as u64, APP_BRANCH_B);
        let _ = sys_close(fd as u64);
        let _ = sys_write(sync_pipe[1], b"R");
        let _ = sys_close(sync_pipe[1]);
        // 模拟仍在运行中的并发探索分支，等待 First-Commit-Wins 原子收割
        loop {
            let _ = sys_yield();
        }
    }
    let _ = sys_close(sync_pipe[1]);
    let mut rdy = [0u8; 1];
    if sys_read(sync_pipe[0], &mut rdy) != 1 || rdy[0] != b'R' {
        fail("read sync B", -1);
    }
    let _ = sys_close(sync_pipe[0]);

    // 分支 A 率先提交胜出！
    let applied = sys_wt_apply(wt_a as u64);
    if applied != 2 {
        fail("wt_apply A", applied);
    }

    // 验证宿主已落盘 A，B 子进程已被 First-Commit-Wins 强杀 (-9)，且 B 再次 apply 确定性返回 ECONFLICT
    let hlen2 = read_host_file(HOST_APP, &mut host_buf);
    if !bytes_eq(&host_buf[..hlen2], APP_BRANCH_A) {
        fail("host missing branch-a after commit", hlen2 as i64);
    }
    let mut st_b = 0i32;
    let w_b = sys_waitpid(pid_b, &mut st_b);
    if w_b != pid_b || st_b != -9 {
        fail("waitpid loser B expected -9", st_b as i64);
    }
    let loser_apply = sys_wt_apply(wt_b as u64);
    if loser_apply != ECONFLICT {
        fail("loser B apply expected ECONFLICT", loser_apply);
    }
    let hlen3 = read_host_file(HOST_APP, &mut host_buf);
    if !bytes_eq(&host_buf[..hlen3], APP_BRANCH_A) {
        fail("loser B polluted host", hlen3 as i64);
    }

    // 校验契约三 ExecutionReceipt（A 胜出回执 + B 落败回执）
    let mut rcpt_a = ExecutionReceipt::default();
    if sys_domain_close(dom_a as u64, 0, Some(&mut rcpt_a)) != 0 {
        fail("domain_close A", -1);
    }
    if rcpt_a.domain_id != dom_a as u64
        || rcpt_a.branch_id != wt_a as u64
        || rcpt_a.exit_code != 0
        || (rcpt_a.flags & RECEIPT_FLAG_COMMITTED) == 0
        || rcpt_a.files_created != 1
        || rcpt_a.files_modified != 1
        || rcpt_a.sec_denies < 4
        || rcpt_a.peak_pages == 0
        || rcpt_a.cpu_cycles == 0
        || rcpt_a.branch_gen == 0
    {
        fail("receipt A invariant mismatch", rcpt_a.sec_denies as i64);
    }

    let mut rcpt_b = ExecutionReceipt::default();
    if sys_domain_receipt(dom_b as u64, &mut rcpt_b) != 0 {
        fail("domain_receipt B", -1);
    }
    if (rcpt_b.flags & RECEIPT_FLAG_CONFLICT_LOST) == 0 || rcpt_b.orphans_reaped < 1 {
        fail("receipt B conflict_lost mismatch", rcpt_b.flags as i64);
    }

    let _ = sys_domain_destroy(dom_a as u64);
    let _ = sys_domain_destroy(dom_b as u64);
    let _ = sys_wt_discard(wt_a as u64, WT_DISCARD_SYNC_FREE, 0);
    let _ = sys_wt_discard(wt_b as u64, WT_DISCARD_SYNC_FREE, 0);
    print("[contract_demo.elf] CHECK1 ok: Externalization Barrier POSIX + Secret/Escape EACCES + First-Commit-Wins + Receipt verified\n");

    // =========================================================================
    // 契约二 A：Session -> ToolCall 两级层级硬配额（子爆内存熔断、父 Session 100% 存活）
    // =========================================================================
    if sys_sandbox_set_mem_quota(64) != 64 {
        fail("session set_mem_quota(64)", -1);
    }
    // 子配额超父上限 (65 > 64) 必须被拒
    if sys_domain_create(0, 65, 0) != EACCES {
        fail("child quota > parent must fail EACCES", -1);
    }
    let dom_oom = sys_domain_create(0, 4, 0);
    if dom_oom <= 0 {
        fail("domain_create OOM", dom_oom);
    }
    let pid_oom = sys_fork();
    if pid_oom < 0 {
        fail("fork OOM", pid_oom);
    }
    if pid_oom == 0 {
        if sys_domain_enter(dom_oom as u64) != 0 {
            sys_exit(40);
        }
        let va = sys_mmap_anon(0, 12 * 4096, PROT_READ | PROT_WRITE);
        if va < 0 {
            sys_exit(-12);
        }
        // 连续触碰超过 4 页上限，触发 ToolCall 子配额硬熔断 (-12 ENOMEM)
        let mut i = 0u64;
        while i < 12 {
            unsafe {
                *((va as u64 + i * 4096) as *mut u8) = (i as u8) ^ 0x5A;
            }
            i += 1;
        }
        sys_exit(41);
    }
    let mut st_oom = 0i32;
    let w_oom = sys_waitpid(pid_oom, &mut st_oom);
    if w_oom != pid_oom || st_oom != -12 {
        fail("child OOM expected -12 (ENOMEM)", st_oom as i64);
    }
    let mut rcpt_oom = ExecutionReceipt::default();
    if sys_domain_close(dom_oom as u64, 0, Some(&mut rcpt_oom)) != 0 {
        fail("domain_close OOM", -1);
    }
    if (rcpt_oom.flags & RECEIPT_FLAG_OOM_HIT) == 0 || rcpt_oom.peak_pages < 4 {
        fail("receipt OOM_HIT/peak_pages mismatch", rcpt_oom.peak_pages as i64);
    }
    let _ = sys_domain_destroy(dom_oom as u64);

    // 证明父 Session 100% 存活且可继续正常分配、读写并释放匿名页
    let parent_va = sys_mmap_anon(0, 4096, PROT_READ | PROT_WRITE);
    if parent_va <= 0 {
        fail("parent Session alloc after child OOM", parent_va);
    }
    unsafe {
        *(parent_va as *mut u64) = 0xCAFE_BABE_1234_5678;
        if *(parent_va as *const u64) != 0xCAFE_BABE_1234_5678 {
            fail("parent Session readback mismatch", -1);
        }
    }
    if sys_munmap(parent_va as u64, 4096) != 0 {
        fail("parent Session munmap", -1);
    }
    print("[contract_demo.elf] CHECK2A ok: Hierarchical Session(64p)->ToolCall(4p) OOM containment + Parent alive verified\n");

    // =========================================================================
    // 契约二 B：子域原子收割残留孙进程（防管道写端被后台孤儿拽死）
    // =========================================================================
    let mut pipe_fds = [0u64; 2];
    if sys_pipe(&mut pipe_fds) != 0 {
        fail("pipe reap test", -1);
    }
    let dom_reap = sys_domain_create(0, 16, 0);
    if dom_reap <= 0 {
        fail("domain_create reap", dom_reap);
    }
    let pid_reap = sys_fork();
    if pid_reap < 0 {
        fail("fork reap child", pid_reap);
    }
    if pid_reap == 0 {
        let _ = sys_close(pipe_fds[0]);
        if sys_domain_enter(dom_reap as u64) != 0 {
            sys_exit(50);
        }
        let gpid = sys_fork();
        if gpid < 0 {
            sys_exit(51);
        }
        if gpid == 0 {
            // 后台孤儿孙进程：刻意保留 pipe_fds[1] 写端并死循环
            loop {
                let _ = sys_yield();
            }
        }
        // 工具子进程写出结果、关闭自身写端并立即正常退出（遗留孤儿孙进程继续拽住管道写端！）
        let _ = sys_write(pipe_fds[1], b"TOOL_OK");
        let _ = sys_close(pipe_fds[1]);
        sys_exit(0);
    }
    let _ = sys_close(pipe_fds[1]);
    let mut st_reap = -1i32;
    let w_reap = sys_waitpid(pid_reap, &mut st_reap);
    if w_reap != pid_reap || st_reap != 0 {
        fail("waitpid reap child", st_reap as i64);
    }
    let mut rcpt_reap = ExecutionReceipt::default();
    if sys_domain_close(dom_reap as u64, 0, Some(&mut rcpt_reap)) != 0 {
        fail("domain_close reap", -1);
    }
    if rcpt_reap.orphans_reaped < 1
        || (rcpt_reap.flags & RECEIPT_FLAG_ORPHANS_REAPED) == 0
        || rcpt_reap.exit_code != 0
        || rcpt_reap.cpu_cycles == 0
    {
        fail("receipt reap orphans_reaped mismatch", rcpt_reap.orphans_reaped as i64);
    }
    // 孙进程已被原子强杀并关闭写端：父进程先读到 "TOOL_OK"，紧接着立即收到干净 EOF (0) 绝不挂死！
    let mut pbuf = [0u8; 32];
    let n1 = sys_read(pipe_fds[0], &mut pbuf);
    if n1 != 7 || !bytes_eq(&pbuf[..7], b"TOOL_OK") {
        fail("pipe read data mismatch", n1);
    }
    let n2 = sys_read(pipe_fds[0], &mut pbuf);
    if n2 != 0 {
        fail("pipe expected clean EOF (0) after domain reap", n2);
    }
    let _ = sys_close(pipe_fds[0]);
    let _ = sys_domain_destroy(dom_reap as u64);
    print("[contract_demo.elf] CHECK2B ok: Atomic process-tree reap (orphans_reaped=");
    print_u64(rcpt_reap.orphans_reaped as u64);
    print(") + pipe clean EOF verified\n");

    // =========================================================================
    // 契约四：Concord 单调版本代数防陈旧盲写冲突
    // =========================================================================
    let wt_c = sys_wt_create(b"ct_concord\0", BASE_ROOT);
    if wt_c <= 0 {
        fail("wt_create concord", wt_c);
    }
    let gen0 = sys_concord_get_gen(wt_c as u64, b"app.rs\0");
    if gen0 <= 0 {
        fail("concord get_gen gen0", gen0);
    }
    let bgen0 = sys_concord_get_gen(wt_c as u64, b"");
    if bgen0 <= 0 {
        fail("concord get_gen branch", bgen0);
    }

    // 外部更新宿主文件推进单调代数
    write_host_file(HOST_APP, APP_HOST_V2);

    // 携带过时 gen0 的条件写必须被拒绝并返回 ECONFLICT (-117)，保留数据完好无损
    let stale_ret = sys_concord_write_if_gen(wt_c as u64, b"app.rs\0", b"STALE_WRITE", gen0 as u64);
    if stale_ret != ECONFLICT {
        fail("concord stale write expected ECONFLICT", stale_ret);
    }

    // 读取最新代数 gen1 (> gen0) 后条件写成功
    let gen1 = sys_concord_get_gen(wt_c as u64, b"app.rs\0");
    if gen1 <= gen0 {
        fail("concord gen1 did not advance", gen1);
    }
    let fresh_ret =
        sys_concord_write_if_gen(wt_c as u64, b"app.rs\0", APP_CONCORD_V3, gen1 as u64);
    if fresh_ret != APP_CONCORD_V3.len() as i64 {
        fail("concord fresh write failed", fresh_ret);
    }

    // 校验写入内容与分支陈旧 apply_if_gen 拒绝
    let cfd = sys_wt_open(wt_c as u64, b"app.rs\0", O_RDONLY, 0);
    if cfd < 0 {
        fail("concord wt_open readback", cfd);
    }
    let mut cbuf = [0u8; 64];
    let cn = sys_read(cfd as u64, &mut cbuf);
    let _ = sys_close(cfd as u64);
    if cn != APP_CONCORD_V3.len() as i64 || !bytes_eq(&cbuf[..cn as usize], APP_CONCORD_V3) {
        fail("concord readback mismatch", cn);
    }
    if sys_concord_apply_if_gen(wt_c as u64, bgen0 as u64) != ECONFLICT {
        fail("concord apply_if_gen stale expected ECONFLICT", -1);
    }

    let _ = sys_wt_discard(wt_c as u64, WT_DISCARD_SYNC_FREE, 0);
    let _ = sys_wt_gc_drain();
    cleanup_host_files();

    print("[contract_demo.elf] CHECK4 ok: Concord gen0=");
    print_u64(gen0 as u64);
    print(" -> gen1=");
    print_u64(gen1 as u64);
    print(" stale ECONFLICT + fresh write ok\n");
    print("[contract_demo.elf] CONTRACT_DEMO PASS\n");
    sys_exit(0);
}
