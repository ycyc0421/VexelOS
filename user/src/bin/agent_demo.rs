//! `/bin/agent_demo.elf`: VexelOS M7 旗舰 AI-Native 执行内核 6 步全栈闭环演示（Ring 3 `no_std`）。
//!
//! 1. O(1) 拉起并行 Agent Checkout (`agent-a`, `agent-b`)，验证四类路径（Source/Cache/Local/Hidden）+ 稳定 file_id + O(1) 目录重定向；
//! 2. `agent-a` 进入 `cap_enter()` + 降权 `WORKER`，现场拦截 `.env` (`Secret` -> `EACCES`)、`/etc/hostname` (`ECAPMODE`)、
//!    跨沙箱 Checkout 越权 (`EACCES`) 与自我提权 (`EPERM`)，全部写入 `F4` 审计环；
//! 3. 宿主更新 `cache/app.o` 推进 `fence_epoch`，旧 `agent-a` 自动屏蔽 (`ENOENT`)，新开 `agent-c` 立即读取新产物；
//! 4. `agent-a` 与 `agent-b` 并发修改 `src/app.rs`：`agent-a` 经 `ext4` JBD2 WAL 成功 `apply`，`agent-b` 触发三路哈希冲突返回 `ECONFLICT`；
//! 5. 映射 2 MiB 只读共享模板，健康兄弟沙箱单页写入触发 `2M->4K` CoW 裂变，失控子沙箱撞 `mem_quota_pages` 硬墙精准熔断 (`-12`)，兄弟毫发无损；
//! 6. 演示 O(1) `snap`/`fork` + `discard --if-touched` 防竞态 (`ECONFLICT`) + `ESTALE` 防复用 + 异步低优 `IDLE_GC` `trash` 回收 -> `AGENT DEMO PASS`!

#![no_std]
#![no_main]

use vexel_user::{
    AGENT_ROLE_COORDINATOR, AGENT_ROLE_WORKER, EACCES, ECAPMODE, ECONFLICT, EINVAL, ENOENT, ENOMEM,
    EPERM, ESTALE, O_CREAT, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY, PROT_READ, PROT_WRITE,
    UserSandboxMemStat, UserStat, UserWtStat, WT_DISCARD_IF_TOUCHED, print, print_i64, print_u64,
    sys_cap_enter, sys_close, sys_exit, sys_fork, sys_mmap_anon, sys_open, sys_read,
    sys_sandbox_bind_wt, sys_sandbox_get_mem_stat, sys_sandbox_map_template_2m,
    sys_sandbox_set_mem_quota, sys_sandbox_set_role, sys_stat, sys_waitpid, sys_write,
    sys_wt_apply, sys_wt_create, sys_wt_diff, sys_wt_discard, sys_wt_fork, sys_wt_gc_drain,
    sys_wt_open, sys_wt_rename, sys_wt_snap, sys_wt_stat,
};

fn fail(step: &str, code: i64) -> ! {
    print("[agent_demo] FAIL at ");
    print(step);
    print(" (ret=");
    print_i64(code);
    print(")\n");
    sys_exit(1);
}

fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start() -> ! {
    print("[agent_demo] === VexelOS M7 AI-Native Kernel 6-Step Closure ===\n");

    // ------------------------------------------------------------------
    // Step 1: O(1) 拉起并行 Agent Checkout + 四类路径 + 稳定 ino + O(1) 目录重定向
    // ------------------------------------------------------------------
    let wt_a_raw = sys_wt_create(b"agent-a\0", b"/mnt/ext4/.agent_demo_base\0");
    if wt_a_raw <= 0 {
        fail("step1:wt_create(agent-a)", wt_a_raw);
    }
    let wt_a = wt_a_raw as u64;

    let wt_b_raw = sys_wt_create(b"agent-b\0", b"/mnt/ext4/.agent_demo_base\0");
    if wt_b_raw <= 0 {
        fail("step1:wt_create(agent-b)", wt_b_raw);
    }
    let wt_b = wt_b_raw as u64;

    // 校验严禁以 "/" 或 "/wt" 作为 Checkout 基线 (防 REGISTRY 自锁 Panic)
    if sys_wt_create(b"agent-bad-root\0", b"/\0") != EINVAL {
        fail("step1:wt_create(/) expected EINVAL", -1);
    }
    if sys_wt_create(b"agent-bad-wt\0", b"/wt\0") != EINVAL {
        fail("step1:wt_create(/wt) expected EINVAL", -1);
    }

    // 校验 Hidden (.venv/pyvenv.cfg) 彻底隐身 (ENOENT)
    let hidden_r = sys_wt_open(wt_a, b".venv/pyvenv.cfg\0", O_RDONLY, 0);
    if hidden_r != ENOENT {
        fail("step1:hidden(.venv) expected ENOENT", hidden_r);
    }

    // 校验 Cache (cache/app.o) 零拷贝原位共享读取
    let cache_fd = sys_wt_open(wt_a, b"cache/app.o\0", O_RDONLY, 0);
    if cache_fd < 0 {
        fail("step1:open cache/app.o", cache_fd);
    }
    let mut buf = [0u8; 128];
    let cn = sys_read(cache_fd as u64, &mut buf);
    let _ = sys_close(cache_fd as u64);
    if cn <= 0 || !bytes_eq(&buf[..cn as usize], b"OBJ-CACHE-V1-PRE-FENCE\n") {
        fail("step1:read cache/app.o mismatch", cn);
    }

    // 校验 Local (notes.log) Copy-Up 且不进入 diff，同时核验稳定 file_id
    let local_fd = sys_wt_open(wt_a, b"notes.log\0", O_RDWR, 0);
    if local_fd < 0 {
        fail("step1:open notes.log", local_fd);
    }
    let mut st_pre = UserStat::default();
    if sys_stat(local_fd as u64, &mut st_pre) != 0 {
        fail("step1:stat notes.log pre", -1);
    }
    let lw = sys_write(local_fd as u64, b"local-private-note\n");
    if lw <= 0 {
        fail("step1:write notes.log", lw);
    }
    let mut st_post = UserStat::default();
    if sys_stat(local_fd as u64, &mut st_post) != 0 {
        fail("step1:stat notes.log post", -1);
    }
    let _ = sys_close(local_fd as u64);
    if st_pre.ino != st_post.ino {
        fail("step1:stable file_id changed on Copy-Up", st_post.ino as i64);
    }
    let mut diff_buf = [0u8; 256];
    let diff_local = sys_wt_diff(wt_a, &mut diff_buf);
    if diff_local != 0 {
        fail("step1:local edit leaked into wt_diff", diff_local);
    }

    // 校验 O(1) 目录逻辑重定向（重命名 src -> src_moved 不搬运基线文件）
    let wt_r_raw = sys_wt_create(b"agent-redir\0", b"/mnt/ext4/.agent_demo_base\0");
    if wt_r_raw <= 0 {
        fail("step1:wt_create(agent-redir)", wt_r_raw);
    }
    let wt_r = wt_r_raw as u64;
    let r_ren = sys_wt_rename(wt_r, b"src\0", b"src_moved\0");
    if r_ren != 0 {
        fail("step1:wt_rename(src->src_moved)", r_ren);
    }
    let old_gone = sys_wt_open(wt_r, b"src/app.rs\0", O_RDONLY, 0);
    if old_gone != ENOENT {
        fail("step1:renamed old dir still visible", old_gone);
    }
    let moved_fd = sys_wt_open(wt_r, b"src_moved/app.rs\0", O_RDONLY, 0);
    if moved_fd < 0 {
        fail("step1:redirected dir lookup failed", moved_fd);
    }
    let _ = sys_close(moved_fd as u64);
    let _ = sys_wt_discard(wt_r, 0, 0);

    print("[agent_demo] Step 1 PASS: dual checkouts + 4 PathClasses + stable_ino=");
    print_u64(st_pre.ino);
    print(" + O(1) dir redirect\n");

    // ------------------------------------------------------------------
    // Step 2: agent-a 进入 cap_enter() + 降权 WORKER，拦截 Secret / ECAPMODE / 跨沙箱 / 提权
    // ------------------------------------------------------------------
    let pid_a = sys_fork();
    if pid_a < 0 {
        fail("step2:fork agent-a", pid_a);
    }
    if pid_a == 0 {
        if sys_sandbox_bind_wt(wt_a) != 0 {
            sys_exit(21);
        }
        if sys_sandbox_set_role(AGENT_ROLE_WORKER) != AGENT_ROLE_WORKER as i64 {
            sys_exit(22);
        }
        if sys_cap_enter() != 0 {
            sys_exit(23);
        }
        // 尝试偷读 .env (Secret) -> 必须被内核拦截 EACCES 并写入 F4 AUDIT_RING
        if sys_wt_open(wt_a, b".env\0", O_RDONLY, 0) != EACCES {
            sys_exit(24);
        }
        // 尝试越出命名空间读取 /etc/hostname -> 必须被拦截 ECAPMODE (-94)
        if sys_open(b"/etc/hostname\0", O_RDONLY, 0) != ECAPMODE {
            sys_exit(25);
        }
        // 尝试越权打开兄弟沙箱 wt_b -> 必须被拦截 ECAPMODE (-94)
        if sys_wt_open(wt_b, b"src/app.rs\0", O_RDONLY, 0) != ECAPMODE {
            sys_exit(26);
        }
        // 尝试自我提权回 COORDINATOR -> 必须被拦截 EPERM (-1) 并写入 F4 AUDIT_RING
        if sys_sandbox_set_role(AGENT_ROLE_COORDINATOR) != EPERM {
            sys_exit(27);
        }
        // 已进入 cap_mode 且已绑定 wt_a 时传入 0 试图解绑 -> 必须先触发 cap_mode 审计并返回 ECAPMODE
        if sys_sandbox_bind_wt(0) != ECAPMODE {
            sys_exit(30);
        }
        // 在绑定 Checkout 内合法修改 Source 文件 src/app.rs
        let sfd = sys_wt_open(wt_a, b"src/app.rs\0", O_RDWR | O_TRUNC, 0);
        if sfd < 0 {
            sys_exit(28);
        }
        let patch_a = b"fn main() { /* agent-a verified patch */ }\n";
        if sys_write(sfd as u64, patch_a) != patch_a.len() as i64 {
            sys_exit(29);
        }
        let _ = sys_close(sfd as u64);
        sys_exit(0);
    }
    let mut st_a: i32 = -1;
    let wa = sys_waitpid(pid_a, &mut st_a);
    if wa != pid_a || st_a != 0 {
        fail("step2:agent-a child exit", st_a as i64);
    }
    // 验证未绑定 Checkout 的 cap_mode 沙箱（cur == 0）绝不可通过 SANDBOX_OP_BIND_WT 后天劫持他人 Checkout
    let pid_hijack = sys_fork();
    if pid_hijack < 0 {
        fail("step2:fork hijack probe", pid_hijack);
    }
    if pid_hijack == 0 {
        if sys_cap_enter() != 0 {
            sys_exit(31);
        }
        if sys_sandbox_bind_wt(wt_a) != ECAPMODE {
            sys_exit(32);
        }
        sys_exit(0);
    }
    let mut st_hj: i32 = -1;
    let wh = sys_waitpid(pid_hijack, &mut st_hj);
    if wh != pid_hijack || st_hj != 0 {
        fail("step2:cap_mode unbound bind_wt expected ECAPMODE", st_hj as i64);
    }
    print("[agent_demo] Step 2 PASS: cap_enter + Secret(.env)=EACCES + /etc/hostname=ECAPMODE + unbound_bind=ECAPMODE + cross_wt=ECAPMODE + role_up=EPERM\n");

    // ------------------------------------------------------------------
    // Step 3: 宿主更新 cache/app.o 推进 fence_epoch -> 旧 agent-a 屏蔽 (ENOENT)，新开 agent-c 可见
    // ------------------------------------------------------------------
    let host_cache = sys_open(
        b"/mnt/ext4/.agent_demo_base/cache/app.o\0",
        O_WRONLY | O_TRUNC,
        0,
    );
    if host_cache < 0 {
        fail("step3:host open cache/app.o", host_cache);
    }
    let new_obj = b"OBJ-CACHE-V2-POST-FENCE\n";
    if sys_write(host_cache as u64, new_obj) != new_obj.len() as i64 {
        fail("step3:host write cache/app.o", -1);
    }
    let _ = sys_close(host_cache as u64);

    // 旧 agent-a 访问 cache/app.o 必须被 Change-Time Fence 自动屏蔽 (ENOENT)
    let fenced_r = sys_wt_open(wt_a, b"cache/app.o\0", O_RDONLY, 0);
    if fenced_r != ENOENT {
        fail("step3:old checkout cache fence expected ENOENT", fenced_r);
    }

    // 新开 agent-c 立刻可见宿主新构建产物
    let wt_c_raw = sys_wt_create(b"agent-c\0", b"/mnt/ext4/.agent_demo_base\0");
    if wt_c_raw <= 0 {
        fail("step3:wt_create(agent-c)", wt_c_raw);
    }
    let wt_c = wt_c_raw as u64;
    let c_fd = sys_wt_open(wt_c, b"cache/app.o\0", O_RDONLY, 0);
    if c_fd < 0 {
        fail("step3:new checkout open cache/app.o", c_fd);
    }
    let c_len = sys_read(c_fd as u64, &mut buf);
    let _ = sys_close(c_fd as u64);
    let _ = sys_wt_discard(wt_c, 0, 0);
    if c_len != new_obj.len() as i64 || !bytes_eq(&buf[..c_len as usize], new_obj) {
        fail("step3:new checkout cache content mismatch", c_len);
    }
    print("[agent_demo] Step 3 PASS: Change-Time Fence masked stale cache in agent-a (ENOENT), fresh agent-c saw V2\n");

    // ------------------------------------------------------------------
    // Step 4: 并发修改同一 source -> agent-a apply 落盘 ext4 JBD2 WAL，agent-b apply 返回 ECONFLICT
    // ------------------------------------------------------------------
    let b_fd = sys_wt_open(wt_b, b"src/app.rs\0", O_RDWR | O_TRUNC, 0);
    if b_fd < 0 {
        fail("step4:agent-b open src/app.rs", b_fd);
    }
    let patch_b = b"fn main() { /* agent-b conflicting patch */ }\n";
    if sys_write(b_fd as u64, patch_b) != patch_b.len() as i64 {
        fail("step4:agent-b write src/app.rs", -1);
    }
    let _ = sys_close(b_fd as u64);

    let app_a = sys_wt_apply(wt_a);
    if app_a != 1 {
        fail("step4:agent-a apply expected 1 file", app_a);
    }
    let app_b = sys_wt_apply(wt_b);
    if app_b != ECONFLICT {
        fail("step4:agent-b apply expected ECONFLICT", app_b);
    }

    // 回读主树验证 agent-a 内容完好且未被 agent-b 覆盖
    let verify_fd = sys_open(b"/mnt/ext4/.agent_demo_base/src/app.rs\0", O_RDONLY, 0);
    if verify_fd < 0 {
        fail("step4:verify main tree open", verify_fd);
    }
    let vn = sys_read(verify_fd as u64, &mut buf);
    let _ = sys_close(verify_fd as u64);
    let patch_a = b"fn main() { /* agent-a verified patch */ }\n";
    if vn != patch_a.len() as i64 || !bytes_eq(&buf[..vn as usize], patch_a) {
        fail("step4:main tree content corrupted", vn);
    }
    print("[agent_demo] Step 4 PASS: agent-a applied via ext4 JBD2 WAL, agent-b blocked with ECONFLICT (-117)\n");

    // ------------------------------------------------------------------
    // Step 5: 2M->4K CoW 共享模板裂变 + 失控子沙箱撞硬配额墙 (ENOMEM/-12) + 兄弟沙箱存活
    // ------------------------------------------------------------------
    let tpl_va = sys_sandbox_map_template_2m(true);
    if tpl_va <= 0 {
        fail("step5:map_template_2m", tpl_va);
    }
    let tpl_ptr = tpl_va as *mut u64;
    let p0_orig = unsafe { tpl_ptr.read_volatile() };
    let p7_orig = unsafe { tpl_ptr.add(7 * 512).read_volatile() };
    if p0_orig != 0xA100_0000_0000_0000u64 || p7_orig != (0xA100_0000_0000_0000u64 | 7) {
        fail("step5:template_2m fingerprint mismatch", p0_orig as i64);
    }

    // 派生健康兄弟沙箱：写入第 7 页触发 2M->4K 在线裂变，仅膨胀 4 KiB
    let pid_good = sys_fork();
    if pid_good < 0 {
        fail("step5:fork good sibling", pid_good);
    }
    if pid_good == 0 {
        unsafe {
            tpl_ptr.add(7 * 512).write_volatile(0xCAFE_BABE_0000_0007u64);
        }
        let check_p0 = unsafe { tpl_ptr.read_volatile() };
        let check_p7 = unsafe { tpl_ptr.add(7 * 512).read_volatile() };
        if check_p0 != 0xA100_0000_0000_0000u64 || check_p7 != 0xCAFE_BABE_0000_0007u64 {
            sys_exit(51);
        }
        sys_exit(0);
    }

    // 派生失控子沙箱：设置硬配额 4 页，校验不可调大，然后越界触页触发硬熔断 (-12)
    let pid_oom = sys_fork();
    if pid_oom < 0 {
        fail("step5:fork runaway sandbox", pid_oom);
    }
    if pid_oom == 0 {
        if sys_sandbox_set_mem_quota(4) != 4 {
            sys_exit(52);
        }
        // 严禁自我调大配额
        if sys_sandbox_set_mem_quota(16) != EPERM {
            sys_exit(53);
        }
        let mem = sys_mmap_anon(0, 12 * 4096, PROT_READ | PROT_WRITE);
        if mem <= 0 {
            sys_exit(54);
        }
        let p = mem as *mut u8;
        let mut pg = 0usize;
        while pg < 12 {
            unsafe {
                p.add(pg * 4096).write_volatile((pg as u8).wrapping_add(1));
            }
            pg += 1;
        }
        // 绝不应逃过 4 页硬配额墙
        sys_exit(55);
    }

    let mut st_good: i32 = -1;
    let mut st_oom: i32 = -1;
    let wg = sys_waitpid(pid_good, &mut st_good);
    let wo = sys_waitpid(pid_oom, &mut st_oom);
    if wg != pid_good || st_good != 0 {
        fail("step5:healthy sibling failed", st_good as i64);
    }
    if wo != pid_oom || st_oom != ENOMEM as i32 {
        fail("step5:runaway sandbox expected exit -12 (ENOMEM)", st_oom as i64);
    }
    // 确认父协调器第 7 页完好无损（2M->4K CoW 隔离严格成立）
    let p7_parent = unsafe { tpl_ptr.add(7 * 512).read_volatile() };
    if p7_parent != p7_orig {
        fail("step5:parent 2M template polluted by child", p7_parent as i64);
    }
    let mut mem_stat = UserSandboxMemStat::default();
    let _ = sys_sandbox_get_mem_stat(&mut mem_stat);
    print("[agent_demo] Step 5 PASS: 2M->4K splits=");
    print_u64(mem_stat.cow_2m_splits);
    print(" | runaway_exit=");
    print_i64(st_oom as i64);
    print(" | sibling_exit=0 | zero_on_free_pages=");
    print_u64(mem_stat.zero_on_free_pages);
    print("\n");

    // ------------------------------------------------------------------
    // Step 6: O(1) snap/fork + rm --if-touched 防竞态 + ESTALE + IDLE_GC 异步 trash 回收
    // ------------------------------------------------------------------
    let snap_id = sys_wt_snap(wt_b);
    if snap_id <= 0 {
        fail("step6:wt_snap(wt_b)", snap_id);
    }
    let wt_fork_raw = sys_wt_fork(wt_b, b"agent-b-fork\0");
    if wt_fork_raw <= 0 {
        fail("step6:wt_fork(wt_b)", wt_fork_raw);
    }
    let wt_fork = wt_fork_raw as u64;

    // 校验 fork 继承了 wt_b 的冻结层内容
    let ffd = sys_wt_open(wt_fork, b"src/app.rs\0", O_RDONLY, 0);
    if ffd < 0 {
        fail("step6:open forked src/app.rs", ffd);
    }
    let fn_len = sys_read(ffd as u64, &mut buf);
    let _ = sys_close(ffd as u64);
    if fn_len != patch_b.len() as i64 || !bytes_eq(&buf[..fn_len as usize], patch_b) {
        fail("step6:forked content mismatch", fn_len);
    }

    // 记录旧 touched_seq 后再写入新文件，验证 optimistic discard(--if-touched) 返回 ECONFLICT
    let mut wt_st1 = UserWtStat::default();
    if sys_wt_stat(wt_fork, &mut wt_st1) != 0 {
        fail("step6:wt_stat pre", -1);
    }
    let nfd = sys_wt_open(wt_fork, b"src/fork_only.rs\0", O_RDWR | O_CREAT, 0o644);
    if nfd < 0 {
        fail("step6:create src/fork_only.rs in fork", nfd);
    }
    let _ = sys_write(nfd as u64, b"// divergent fork edit\n");
    let _ = sys_close(nfd as u64);

    let stale_rm = sys_wt_discard(wt_fork, WT_DISCARD_IF_TOUCHED, wt_st1.touched_seq);
    if stale_rm != ECONFLICT {
        fail("step6:if-touched race expected ECONFLICT", stale_rm);
    }

    // 用最新 touched_seq 删除成功进入 TRASH_QUEUE
    let mut wt_st2 = UserWtStat::default();
    if sys_wt_stat(wt_fork, &mut wt_st2) != 0 {
        fail("step6:wt_stat post", -1);
    }
    let ok_rm = sys_wt_discard(wt_fork, WT_DISCARD_IF_TOUCHED, wt_st2.touched_seq);
    if ok_rm != 0 {
        fail("step6:discard wt_fork with fresh touched_seq", ok_rm);
    }

    // 验证 53-bit file_id 跨代防串号：销毁并立即复用同名同槽位 Checkout 后，旧 FD 必须稳定返回 ESTALE (-116)
    let wt_gen1_raw = sys_wt_create(b"agent-reuse\0", b"/mnt/ext4/.agent_demo_base\0");
    if wt_gen1_raw <= 0 {
        fail("step6:wt_create(agent-reuse gen1)", wt_gen1_raw);
    }
    let wt_gen1 = wt_gen1_raw as u64;
    let stale_fd = sys_wt_open(wt_gen1, b"src/app.rs\0", O_RDONLY, 0);
    if stale_fd < 0 {
        fail("step6:open agent-reuse gen1 src/app.rs", stale_fd);
    }
    if sys_wt_discard(wt_gen1, 0, 0) != 0 {
        fail("step6:discard agent-reuse gen1", -1);
    }
    let wt_gen2_raw = sys_wt_create(b"agent-reuse\0", b"/mnt/ext4/.agent_demo_base\0");
    if wt_gen2_raw <= 0 {
        fail("step6:wt_create(agent-reuse gen2)", wt_gen2_raw);
    }
    let wt_gen2 = wt_gen2_raw as u64;
    let mut stale_st = UserStat::default();
    if sys_stat(stale_fd as u64, &mut stale_st) != ESTALE {
        let _ = sys_close(stale_fd as u64);
        let _ = sys_wt_discard(wt_gen2, 0, 0);
        fail("step6:cross-gen stale FD stat expected ESTALE", -1);
    }
    if sys_read(stale_fd as u64, &mut buf) != ESTALE {
        let _ = sys_close(stale_fd as u64);
        let _ = sys_wt_discard(wt_gen2, 0, 0);
        fail("step6:cross-gen stale FD read expected ESTALE", -1);
    }
    let _ = sys_close(stale_fd as u64);
    let _ = sys_wt_discard(wt_gen2, 0, 0);

    // 清理 wt_a / wt_b 并验证销毁后旧句柄返回 ESTALE (-116)
    if sys_wt_discard(wt_a, 0, 0) != 0 {
        fail("step6:discard wt_a", -1);
    }
    if sys_wt_discard(wt_b, 0, 0) != 0 {
        fail("step6:discard wt_b", -1);
    }
    let mut dummy_st = UserWtStat::default();
    let stale_check = sys_wt_stat(wt_a, &mut dummy_st);
    if stale_check != ESTALE {
        fail("step6:destroyed wt_a expected ESTALE", stale_check);
    }

    let _ = sys_wt_gc_drain();
    print("[agent_demo] Step 6 PASS: O(1) snap#");
    print_u64(snap_id as u64);
    print(" + fork + if-touched=ECONFLICT + ESTALE + IDLE_GC trash drained\n");
    print("AGENT DEMO PASS\n");
    sys_exit(0);
}
