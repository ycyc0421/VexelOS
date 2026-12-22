//! `/bin/swarm_demo.elf`: M12 旗舰 Ring 3 双模多进程生态演示程序（Coordinator + Worker）。
//!
//! 端到端验证：
//! 1. `SYS_PIPE` + `SYS_DUP2` + `SYS_IPC_PAIR` + `SYS_EPOLL_CREATE/CTL/WAIT`；
//! 2. Worker 1 经 `fork()` + `SYS_DUP2` + `SYS_EXECVE("/bin/swarm_demo.elf", argv, envp)` 替换映像并传入 System V `argv`/`envp`；
//! 3. Worker 2 经 `fork()` + `SYS_DUP2` + `SYS_CAP_ENTER` 后证明 `SYS_EXECVE == ECAPMODE`，随后以 `CapRights::EXEC` FD 执行 `SYS_FEXECVE`；
//! 4. Coordinator 经 `SYS_IPC_SEND` 向 2 个 Worker 传递单调衰减只读能力 FD（`CAP_READ | CAP_STAT`），并验证防循环保护（禁止自监 `EventPoll` 与通道内传通道/Epoll）；
//! 5. 两名 Worker 在不可逆 `cap_mode` 下验证 `argv`/`envp`、验证接收能力可读且不可写/不可再派生，经 Pipe 与 IPC 通道并发回传；
//! 6. Coordinator 经 `SYS_EPOLL_WAIT` 事件驱动多路复用汇总全部回复，触发在线 `SYS_CAP_REVOKE` 级联吊销（两 Worker 实时验证 `EREVOKED`），`waitpid` 回收子进程并检验 Pipe EOF/`EPIPE`。

#![no_std]
#![no_main]

use vexel_user::{
    CAP_EXEC, CAP_READ, CAP_STAT, EACCES, ECAPMODE, EINVAL, EPIPE, EPOLL_CTL_ADD, EPOLL_CTL_DEL,
    EPOLLIN, EREVOKED, EpollEvent, O_EXEC, O_RDONLY, get_arg, get_env, print, print_i64, print_u64,
    sys_cap_derive, sys_cap_enter, sys_cap_revoke, sys_cap_rights, sys_close, sys_dup2,
    sys_epoll_create, sys_epoll_ctl, sys_epoll_wait, sys_execve, sys_exit, sys_fexecve, sys_fork,
    sys_getpid, sys_ipc_pair, sys_ipc_recv, sys_ipc_send, sys_open, sys_pipe, sys_read,
    sys_waitpid, sys_write,
};

const WORKER_CH_FD: u64 = 20;
const WORKER_PIPE_W_FD: u64 = 21;
const WORKER_ELF_FD: u64 = 22;

const TAG_PIPE_1: u64 = 0x101;
const TAG_PIPE_2: u64 = 0x102;
const TAG_IPC_1: u64 = 0x201;
const TAG_IPC_2: u64 = 0x202;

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

fn contains_subslice(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > hay.len() {
        return false;
    }
    let mut i = 0;
    while i + needle.len() <= hay.len() {
        if bytes_eq(&hay[i..i + needle.len()], needle) {
            return true;
        }
        i += 1;
    }
    false
}

fn close_other_fds(keep_a: u64, keep_b: u64, keep_c: u64) {
    let mut fd = 3u64;
    while fd < 32 {
        if fd != keep_a && fd != keep_b && fd != keep_c {
            let _ = sys_close(fd);
        }
        fd += 1;
    }
}

fn run_worker(worker_id: u8, envp: *const *const u8) -> ! {
    // 1. 验证 System V envp 传递
    let role = unsafe { get_env(envp, b"VEXEL_ROLE") };
    if role != Some(b"worker") {
        print("[swarm_demo.elf] WORKER FAIL: missing VEXEL_ROLE=worker\n");
        sys_exit(10);
    }
    let mode = unsafe { get_env(envp, b"VEXEL_MODE") };
    if worker_id == 1 {
        if mode != Some(b"execve") {
            print("[swarm_demo.elf] WORKER1 FAIL: expected VEXEL_MODE=execve\n");
            sys_exit(11);
        }
        // Worker 1 进入不可逆 Capsicum 能力模式
        if sys_cap_enter() != 0 {
            sys_exit(12);
        }
    } else {
        if mode != Some(b"fexecve") {
            print("[swarm_demo.elf] WORKER2 FAIL: expected VEXEL_MODE=fexecve\n");
            sys_exit(13);
        }
        // Worker 2 经 fexecve 继承 cap_mode，先关闭自身 elf_fd
        let _ = sys_close(WORKER_ELF_FD);
    }

    // 2. 验证不可逆 cap_mode 下 SYS_EXECVE 必须返回 ECAPMODE
    let empty_ptrs: [*const u8; 1] = [core::ptr::null()];
    let exec_rc = sys_execve(b"/bin/hello.elf\0", empty_ptrs.as_ptr(), empty_ptrs.as_ptr());
    if exec_rc != ECAPMODE {
        print("[swarm_demo.elf] WORKER FAIL: execve in cap_mode rc=");
        print_i64(exec_rc);
        print("\n");
        sys_exit(14);
    }

    // 3. 从 IPC 通道接收任务载荷 + 单调衰减只读能力 FD
    let mut msg = [0u8; 64];
    let mut recv_fd: i64 = -1;
    let n = sys_ipc_recv(WORKER_CH_FD, &mut msg, Some(&mut recv_fd), 5000);
    let expected_task: &[u8] = if worker_id == 1 {
        b"TASK:worker1"
    } else {
        b"TASK:worker2"
    };
    if n != expected_task.len() as i64 || !bytes_eq(&msg[..n as usize], expected_task) || recv_fd < 0
    {
        print("[swarm_demo.elf] WORKER FAIL: bad task or recv_fd\n");
        sys_exit(15);
    }

    // 4. 校验转移能力权限严格单调衰减为 CAP_READ | CAP_STAT
    let got_rights = sys_cap_rights(recv_fd as u64);
    if got_rights != (CAP_READ | CAP_STAT) as i64 {
        print("[swarm_demo.elf] WORKER FAIL: unexpected recv_fd rights=");
        print_i64(got_rights);
        print("\n");
        sys_exit(16);
    }

    // 证明 read(recv_fd) 成功且读到真实 /README.txt 内容
    let mut file_buf = [0u8; 128];
    let r_n = sys_read(recv_fd as u64, &mut file_buf);
    if r_n <= 0 || !contains_subslice(&file_buf[..r_n as usize], b"VexelOS") {
        print("[swarm_demo.elf] WORKER FAIL: read(transferred_fd) failed\n");
        sys_exit(17);
    }

    // 证明 write(recv_fd) 与 cap_derive(recv_fd) 均被严格拒绝 (EACCES)
    if sys_write(recv_fd as u64, b"mutate") != EACCES {
        print("[swarm_demo.elf] WORKER FAIL: write(transferred_fd) not EACCES\n");
        sys_exit(18);
    }
    if sys_cap_derive(recv_fd as u64, CAP_READ) != EACCES {
        print("[swarm_demo.elf] WORKER FAIL: derive(transferred_fd) not EACCES\n");
        sys_exit(19);
    }

    // 5. 同时经由 Pipe 与 IPC 通道向 Coordinator 回复
    let pipe_reply: &[u8] = if worker_id == 1 {
        b"PIPE_OK:1"
    } else {
        b"PIPE_OK:2"
    };
    if sys_write(WORKER_PIPE_W_FD, pipe_reply) != pipe_reply.len() as i64 {
        sys_exit(20);
    }
    let ipc_reply: &[u8] = if worker_id == 1 {
        b"IPC_OK:1"
    } else {
        b"IPC_OK:2"
    };
    if sys_ipc_send(WORKER_CH_FD, ipc_reply, -1, 0) != ipc_reply.len() as i64 {
        sys_exit(21);
    }

    // 6. 等待 Coordinator 触发在线 SYS_CAP_REVOKE 后的核验指令
    let mut rev_msg = [0u8; 32];
    let rn = sys_ipc_recv(WORKER_CH_FD, &mut rev_msg, None, 5000);
    if rn != 13 || !bytes_eq(&rev_msg[..13], b"REVOKED_CHECK") {
        print("[swarm_demo.elf] WORKER FAIL: missing REVOKED_CHECK\n");
        sys_exit(22);
    }

    // 证明父令牌吊销后，跨进程传递的派生能力句柄实时失效返回 EREVOKED (-128)
    let mut probe = [0u8; 16];
    let rev_rc = sys_read(recv_fd as u64, &mut probe);
    if rev_rc != EREVOKED {
        print("[swarm_demo.elf] WORKER FAIL: expected EREVOKED after parent revoke, got ");
        print_i64(rev_rc);
        print("\n");
        sys_exit(23);
    }

    if sys_ipc_send(WORKER_CH_FD, b"REVOKE_OK", -1, 0) != 9 {
        sys_exit(24);
    }

    let _ = sys_close(recv_fd as u64);
    let _ = sys_close(WORKER_PIPE_W_FD);
    let _ = sys_close(WORKER_CH_FD);
    sys_exit(0);
}

fn run_coordinator() -> ! {
    let pid = sys_getpid();
    print("[swarm_demo.elf] Coordinator start pid=");
    print_i64(pid);
    print("\n");

    // 1. 打开只读数据文件 /README.txt 及带 CAP_EXEC 权限的 /bin/swarm_demo.elf
    let readme_fd = sys_open(b"/README.txt\0", O_RDONLY, 0);
    if readme_fd < 0 {
        print("[swarm_demo.elf] FAIL open /README.txt\n");
        sys_exit(1);
    }
    let self_elf_fd = sys_open(b"/bin/swarm_demo.elf\0", O_RDONLY | O_EXEC, 0);
    if self_elf_fd < 0 {
        print("[swarm_demo.elf] FAIL open /bin/swarm_demo.elf\n");
        sys_exit(2);
    }
    let self_rights = sys_cap_rights(self_elf_fd as u64);
    if self_rights < 0 || ((self_rights as u32) & CAP_EXEC) == 0 {
        print("[swarm_demo.elf] FAIL self_elf_fd missing CAP_EXEC\n");
        sys_exit(3);
    }
    // 反向校验：不具备 CAP_EXEC 的常规文件 FD 尝试 fexecve 必须返回 EACCES 且原进程不受损
    let empty_ptrs: [*const u8; 1] = [core::ptr::null()];
    if sys_fexecve(readme_fd as u64, empty_ptrs.as_ptr(), empty_ptrs.as_ptr()) != EACCES {
        print("[swarm_demo.elf] FAIL fexecve on non-EXEC fd did not return EACCES\n");
        sys_exit(4);
    }

    // 2. 创建 2 对双向能力 IPC 通道、2 条匿名管道与 1 个 EventPoll 实例
    let mut ch1 = [0u64; 2];
    let mut ch2 = [0u64; 2];
    let mut p1 = [0u64; 2];
    let mut p2 = [0u64; 2];
    if sys_ipc_pair(&mut ch1) != 0
        || sys_ipc_pair(&mut ch2) != 0
        || sys_pipe(&mut p1) != 0
        || sys_pipe(&mut p2) != 0
    {
        print("[swarm_demo.elf] FAIL create ipc_pair / pipe\n");
        sys_exit(5);
    }
    let epfd_raw = sys_epoll_create(0);
    if epfd_raw < 0 {
        print("[swarm_demo.elf] FAIL epoll_create\n");
        sys_exit(6);
    }
    let epfd = epfd_raw as u64;

    // 防循环引用安全红线校验
    if sys_epoll_ctl(epfd, EPOLL_CTL_ADD, epfd, EPOLLIN, 0) != EINVAL {
        print("[swarm_demo.elf] FAIL epoll self-watch not rejected\n");
        sys_exit(7);
    }
    if sys_ipc_send(ch1[0], b"cyc", ch1[0] as i64, CAP_READ) != EINVAL {
        print("[swarm_demo.elf] FAIL ipc passing IpcChannel not rejected\n");
        sys_exit(8);
    }
    if sys_ipc_send(ch1[0], b"cyc", epfd as i64, CAP_READ) != EINVAL {
        print("[swarm_demo.elf] FAIL ipc passing EventPoll not rejected\n");
        sys_exit(9);
    }

    // 注册 4 个多路复用监视目标（2 条管道读端 + 2 条 IPC 协调者端）
    if sys_epoll_ctl(epfd, EPOLL_CTL_ADD, p1[0], EPOLLIN, TAG_PIPE_1) != 0
        || sys_epoll_ctl(epfd, EPOLL_CTL_ADD, p2[0], EPOLLIN, TAG_PIPE_2) != 0
        || sys_epoll_ctl(epfd, EPOLL_CTL_ADD, ch1[0], EPOLLIN, TAG_IPC_1) != 0
        || sys_epoll_ctl(epfd, EPOLL_CTL_ADD, ch2[0], EPOLLIN, TAG_IPC_2) != 0
    {
        print("[swarm_demo.elf] FAIL epoll_ctl ADD\n");
        sys_exit(10);
    }

    // 3. fork Worker 1 -> dup2 -> SYS_EXECVE("/bin/swarm_demo.elf", ...)
    let w1_pid = sys_fork();
    if w1_pid < 0 {
        print("[swarm_demo.elf] FAIL fork worker1\n");
        sys_exit(11);
    }
    if w1_pid == 0 {
        if sys_dup2(ch1[1], WORKER_CH_FD) != WORKER_CH_FD as i64 {
            sys_exit(30);
        }
        if sys_dup2(p1[1], WORKER_PIPE_W_FD) != WORKER_PIPE_W_FD as i64 {
            sys_exit(31);
        }
        close_other_fds(WORKER_CH_FD, WORKER_PIPE_W_FD, 999);
        let argv1: [*const u8; 4] = [
            b"/bin/swarm_demo.elf\0".as_ptr(),
            b"--worker\0".as_ptr(),
            b"1\0".as_ptr(),
            core::ptr::null(),
        ];
        let envp1: [*const u8; 3] = [
            b"VEXEL_ROLE=worker\0".as_ptr(),
            b"VEXEL_MODE=execve\0".as_ptr(),
            core::ptr::null(),
        ];
        let _ = sys_execve(b"/bin/swarm_demo.elf\0", argv1.as_ptr(), envp1.as_ptr());
        sys_exit(32);
    }

    // 4. fork Worker 2 -> dup2 -> cap_enter() -> 校验 SYS_EXECVE==ECAPMODE -> SYS_FEXECVE(elf_fd, ...)
    let w2_pid = sys_fork();
    if w2_pid < 0 {
        print("[swarm_demo.elf] FAIL fork worker2\n");
        sys_exit(12);
    }
    if w2_pid == 0 {
        if sys_dup2(ch2[1], WORKER_CH_FD) != WORKER_CH_FD as i64 {
            sys_exit(40);
        }
        if sys_dup2(p2[1], WORKER_PIPE_W_FD) != WORKER_PIPE_W_FD as i64 {
            sys_exit(41);
        }
        if sys_dup2(self_elf_fd as u64, WORKER_ELF_FD) != WORKER_ELF_FD as i64 {
            sys_exit(42);
        }
        close_other_fds(WORKER_CH_FD, WORKER_PIPE_W_FD, WORKER_ELF_FD);
        if sys_cap_enter() != 0 {
            sys_exit(43);
        }
        let argv2: [*const u8; 4] = [
            b"/bin/swarm_demo.elf\0".as_ptr(),
            b"--worker\0".as_ptr(),
            b"2\0".as_ptr(),
            core::ptr::null(),
        ];
        let envp2: [*const u8; 3] = [
            b"VEXEL_ROLE=worker\0".as_ptr(),
            b"VEXEL_MODE=fexecve\0".as_ptr(),
            core::ptr::null(),
        ];
        // 在 cap_mode 内严格拒绝路径 SYS_EXECVE
        if sys_execve(b"/bin/swarm_demo.elf\0", argv2.as_ptr(), envp2.as_ptr()) != ECAPMODE {
            sys_exit(44);
        }
        // 在 cap_mode 内经由 CapRights::EXEC FD 成功执行 SYS_FEXECVE
        let _ = sys_fexecve(WORKER_ELF_FD, argv2.as_ptr(), envp2.as_ptr());
        sys_exit(45);
    }

    // Coordinator 关闭子进程侧端点，确保 Pipe/IPC EOF 语义精确
    let _ = sys_close(ch1[1]);
    let _ = sys_close(ch2[1]);
    let _ = sys_close(p1[1]);
    let _ = sys_close(p2[1]);
    let _ = sys_close(self_elf_fd as u64);

    // 5. 向两名 Worker 派发任务 + 单调衰减只读能力 FD（CAP_READ | CAP_STAT）
    if sys_ipc_send(ch1[0], b"TASK:worker1", readme_fd, CAP_READ | CAP_STAT) != 12
        || sys_ipc_send(ch2[0], b"TASK:worker2", readme_fd, CAP_READ | CAP_STAT) != 12
    {
        print("[swarm_demo.elf] FAIL ipc_send task+cap\n");
        sys_exit(13);
    }

    // 6. 通过 SYS_EPOLL_WAIT 事件驱动多路复用汇总全部 4 条回复（2 Pipe + 2 IPC）
    let mut got_pipe1 = false;
    let mut got_pipe2 = false;
    let mut got_ipc1 = false;
    let mut got_ipc2 = false;
    let mut total_epoll_events: u64 = 0;
    let mut evs = [EpollEvent::default(); 8];
    let mut rounds = 0u32;

    while !(got_pipe1 && got_pipe2 && got_ipc1 && got_ipc2) {
        rounds += 1;
        if rounds > 128 {
            print("[swarm_demo.elf] FAIL epoll_wait timeout waiting worker replies\n");
            sys_exit(14);
        }
        let n = sys_epoll_wait(epfd, &mut evs, 5000);
        if n <= 0 {
            print("[swarm_demo.elf] FAIL epoll_wait rc=");
            print_i64(n);
            print("\n");
            sys_exit(15);
        }
        total_epoll_events += n as u64;
        let mut i = 0usize;
        while i < n as usize {
            let ev = evs[i];
            i += 1;
            if (ev.events & EPOLLIN) == 0 {
                continue;
            }
            let mut rbuf = [0u8; 32];
            match ev.data {
                TAG_PIPE_1 if !got_pipe1 => {
                    let rn = sys_read(p1[0], &mut rbuf);
                    if rn == 9 && bytes_eq(&rbuf[..9], b"PIPE_OK:1") {
                        got_pipe1 = true;
                        let _ = sys_epoll_ctl(epfd, EPOLL_CTL_DEL, p1[0], 0, 0);
                    }
                }
                TAG_PIPE_2 if !got_pipe2 => {
                    let rn = sys_read(p2[0], &mut rbuf);
                    if rn == 9 && bytes_eq(&rbuf[..9], b"PIPE_OK:2") {
                        got_pipe2 = true;
                        let _ = sys_epoll_ctl(epfd, EPOLL_CTL_DEL, p2[0], 0, 0);
                    }
                }
                TAG_IPC_1 if !got_ipc1 => {
                    let rn = sys_ipc_recv(ch1[0], &mut rbuf, None, 0);
                    if rn == 8 && bytes_eq(&rbuf[..8], b"IPC_OK:1") {
                        got_ipc1 = true;
                    }
                }
                TAG_IPC_2 if !got_ipc2 => {
                    let rn = sys_ipc_recv(ch2[0], &mut rbuf, None, 0);
                    if rn == 8 && bytes_eq(&rbuf[..8], b"IPC_OK:2") {
                        got_ipc2 = true;
                    }
                }
                _ => {}
            }
        }
    }

    // 7. 触发在线 SYS_CAP_REVOKE 级联吊销父令牌，并通知两名 Worker 验证跨进程 EREVOKED
    if sys_cap_revoke(readme_fd as u64) != 0 {
        print("[swarm_demo.elf] FAIL cap_revoke(readme_fd)\n");
        sys_exit(16);
    }
    let mut rev_probe = [0u8; 8];
    if sys_read(readme_fd as u64, &mut rev_probe) != EREVOKED {
        print("[swarm_demo.elf] FAIL parent readme_fd not EREVOKED\n");
        sys_exit(17);
    }

    if sys_ipc_send(ch1[0], b"REVOKED_CHECK", -1, 0) != 13
        || sys_ipc_send(ch2[0], b"REVOKED_CHECK", -1, 0) != 13
    {
        print("[swarm_demo.elf] FAIL send REVOKED_CHECK\n");
        sys_exit(18);
    }

    let mut rev_ok1 = false;
    let mut rev_ok2 = false;
    let mut rev_rounds = 0u32;
    while !(rev_ok1 && rev_ok2) {
        rev_rounds += 1;
        if rev_rounds > 128 {
            print("[swarm_demo.elf] FAIL epoll_wait timeout waiting REVOKE_OK\n");
            sys_exit(19);
        }
        let n = sys_epoll_wait(epfd, &mut evs, 5000);
        if n <= 0 {
            sys_exit(20);
        }
        total_epoll_events += n as u64;
        let mut i = 0usize;
        while i < n as usize {
            let ev = evs[i];
            i += 1;
            if (ev.events & EPOLLIN) == 0 {
                continue;
            }
            let mut rbuf = [0u8; 32];
            if ev.data == TAG_IPC_1 && !rev_ok1 {
                let rn = sys_ipc_recv(ch1[0], &mut rbuf, None, 0);
                if rn == 9 && bytes_eq(&rbuf[..9], b"REVOKE_OK") {
                    rev_ok1 = true;
                    let _ = sys_epoll_ctl(epfd, EPOLL_CTL_DEL, ch1[0], 0, 0);
                }
            } else if ev.data == TAG_IPC_2 && !rev_ok2 {
                let rn = sys_ipc_recv(ch2[0], &mut rbuf, None, 0);
                if rn == 9 && bytes_eq(&rbuf[..9], b"REVOKE_OK") {
                    rev_ok2 = true;
                    let _ = sys_epoll_ctl(epfd, EPOLL_CTL_DEL, ch2[0], 0, 0);
                }
            }
        }
    }

    // 8. 回收两名 Worker 并校验退出码均为 0
    let mut st1: i32 = -1;
    let mut st2: i32 = -1;
    if sys_waitpid(w1_pid, &mut st1) != w1_pid || st1 != 0 {
        print("[swarm_demo.elf] FAIL waitpid worker1 st=");
        print_i64(st1 as i64);
        print("\n");
        sys_exit(21);
    }
    if sys_waitpid(w2_pid, &mut st2) != w2_pid || st2 != 0 {
        print("[swarm_demo.elf] FAIL waitpid worker2 st=");
        print_i64(st2 as i64);
        print("\n");
        sys_exit(22);
    }

    // 9. 验证 Pipe EOF（写端全关读返 0）与 Pipe EPIPE（读端全关写返 -32）
    let mut eof_buf = [0u8; 8];
    if sys_read(p1[0], &mut eof_buf) != 0 {
        print("[swarm_demo.elf] FAIL pipe EOF expected 0\n");
        sys_exit(23);
    }
    let mut ep_pipe = [0u64; 2];
    if sys_pipe(&mut ep_pipe) != 0 {
        sys_exit(24);
    }
    let _ = sys_close(ep_pipe[0]);
    if sys_write(ep_pipe[1], b"x") != EPIPE {
        print("[swarm_demo.elf] FAIL pipe EPIPE expected -32\n");
        sys_exit(25);
    }
    let _ = sys_close(ep_pipe[1]);

    // 关闭所有 FD 确保零 CapTree/SLUB/Buddy 泄漏
    let _ = sys_close(epfd);
    let _ = sys_close(p1[0]);
    let _ = sys_close(p2[0]);
    let _ = sys_close(ch1[0]);
    let _ = sys_close(ch2[0]);
    let _ = sys_close(readme_fd as u64);

    print("[swarm_demo.elf] SWARM_DEMO PASS: workers=2 execve=ok fexecve=ok ipc_cap_pass=ok epoll_events=");
    print_u64(total_epoll_events);
    print(" revoke=ok\n");
    sys_exit(0);
}

/// M12 P2-4: 严格遵循 System V AMD64 16 字节栈对齐规范的裸汇编 `_start` CRT 桩：
/// 从初始用户栈顶读取 `argc = [rsp]` 与 `argv = rsp + 8`，强制 `rsp &= -16` 后 `call rust_main`
/// （确保 `rust_main` 入口严格满足 `rsp % 16 == 8`）。
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub unsafe extern "C" fn _start() -> ! {
    core::arch::naked_asm!(
        "mov rdi, [rsp]",
        "lea rsi, [rsp + 8]",
        "and rsp, -16",
        "xor rbp, rbp",
        "call {main}",
        "ud2",
        main = sym rust_main,
    );
}

#[cfg(target_arch = "riscv64")]
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub unsafe extern "C" fn _start() -> ! {
    core::arch::naked_asm!(
        "ld a0, 0(sp)",
        "addi a1, sp, 8",
        "andi sp, sp, -16",
        "mv s0, zero",
        "call {main}",
        "unimp",
        main = sym rust_main,
    );
}

extern "C" fn rust_main(argc: usize, argv: *const *const u8) -> ! {
    let envp = if argv.is_null() {
        core::ptr::null()
    } else {
        unsafe { argv.add(argc + 1) }
    };
    if argc >= 3 {
        if let Some(flag) = unsafe { get_arg(argc, argv, 1) } {
            if bytes_eq(flag, b"--worker") {
                if let Some(id_str) = unsafe { get_arg(argc, argv, 2) } {
                    if bytes_eq(id_str, b"1") {
                        run_worker(1, envp);
                    } else if bytes_eq(id_str, b"2") {
                        run_worker(2, envp);
                    }
                }
            }
        }
    }
    run_coordinator();
}
