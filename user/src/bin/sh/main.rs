//! `/bin/sh.elf`: VexelOS Ring 3 interactive POSIX shell (static `W^X`, zero-heap, zero-FP/SSE).
//!
//! Features:
//! - Foreground TTY lifecycle management (`SANDBOX_OP_TTY_FG`, `Ctrl-C` `-EINTR` recovery, `Ctrl-D` EOF);
//! - Multi-stage POSIX pipelines (`|`) and `<`, `>`, `>>` I/O redirections on built-ins and ELFs;
//! - Stream/file built-ins (`help`, `echo`, `cat`, `grep`, `wc`, `ls`, `pwd`, `rm`, `cp`, `mv`, `touch`, `exit`),
//!   Workspace `wt` CLI, and `domrun` isolated `AgentDomain` receipt runner;
//! - `-c <command>` non-interactive execution mode.

#![no_std]
#![no_main]

mod builtins;
mod parse;
mod wt_dom;

use core::arch::naked_asm;

use vexel_user::{
    EINTR, get_arg, print, sys_close, sys_dup2, sys_execve, sys_exit, sys_fork, sys_pipe, sys_read,
    sys_sandbox_tty_fg, sys_waitpid,
};

use builtins::{SavedStdio, apply_child_redirs, is_stream_builtin, run_stream_builtin};
use parse::{
    MAX_ARGS, MAX_LINE, MAX_PATH, MAX_STAGES, Pipeline, parse_i32, resolve_bin_path, write_all,
    write_i64,
};
use wt_dom::{WtTable, builtin_domrun, builtin_wt};

fn is_interactive_child(cmd: &[u8]) -> bool {
    let mut norm = [0u8; MAX_PATH];
    let Some(n) = resolve_bin_path(cmd, &mut norm) else {
        return false;
    };
    &norm[..n - 1] == b"/bin/sh.elf"
}

fn exec_stage_in_child(pipe: &Pipeline, st_idx: usize) -> ! {
    if let Err(rc) = apply_child_redirs(pipe, st_idx) {
        sys_exit(rc);
    }
    let Some(cmd) = pipe.arg(st_idx, 0) else {
        sys_exit(0);
    };
    if is_stream_builtin(cmd) {
        let rc = run_stream_builtin(pipe, st_idx, None);
        sys_exit(rc);
    }

    let mut path_buf = [0u8; MAX_PATH];
    let Some(path_len) = resolve_bin_path(cmd, &mut path_buf) else {
        write_all(2, b"vexel-sh: invalid command path\n");
        sys_exit(127);
    };

    let mut arg_storage = [0u8; MAX_LINE + MAX_ARGS + 2];
    let mut argv_ptrs: [*const u8; MAX_ARGS + 1] = [core::ptr::null(); MAX_ARGS + 1];
    let mut off = 0usize;

    let argv0_len = path_len - 1;
    if argv0_len + 1 > arg_storage.len() {
        sys_exit(127);
    }
    arg_storage[..argv0_len].copy_from_slice(&path_buf[..argv0_len]);
    arg_storage[argv0_len] = 0;
    argv_ptrs[0] = arg_storage.as_ptr();
    off += argv0_len + 1;

    let argc = pipe.stages[st_idx].argc;
    let mut ptr_idx = 1usize;
    let mut i = 1usize;
    while i < argc && ptr_idx < MAX_ARGS {
        if let Some(a) = pipe.arg(st_idx, i) {
            if off + a.len() + 1 > arg_storage.len() {
                break;
            }
            arg_storage[off..off + a.len()].copy_from_slice(a);
            arg_storage[off + a.len()] = 0;
            argv_ptrs[ptr_idx] = unsafe { arg_storage.as_ptr().add(off) };
            off += a.len() + 1;
            ptr_idx += 1;
        }
        i += 1;
    }
    argv_ptrs[ptr_idx] = core::ptr::null();

    let envp: [*const u8; 1] = [core::ptr::null()];
    let rc = sys_execve(&path_buf[..path_len], argv_ptrs.as_ptr(), envp.as_ptr());
    write_all(2, b"vexel-sh: ");
    write_all(2, cmd);
    write_all(2, b": exec failed (rc=");
    write_i64(2, rc);
    write_all(2, b")\n");
    sys_exit(127);
}

fn execute_pipeline(
    pipe: &Pipeline,
    acquired_fg: bool,
    wts: &mut WtTable,
    last_status: &mut i32,
    should_exit: &mut bool,
) {
    let n = pipe.stage_count;
    if n == 0 {
        return;
    }

    if n == 1 {
        let Some(cmd) = pipe.arg(0, 0) else {
            return;
        };
        if cmd == b"exit" {
            if let Some(code_arg) = pipe.arg(0, 1)
                && let Some(code) = parse_i32(code_arg)
            {
                *last_status = code;
            } else {
                *last_status = 0;
            }
            *should_exit = true;
            return;
        }
        if cmd == b"wt" || cmd == b"domrun" || is_stream_builtin(cmd) {
            let _saved = match SavedStdio::apply(pipe, 0) {
                Ok(g) => g,
                Err(rc) => {
                    *last_status = rc;
                    return;
                }
            };
            *last_status = if cmd == b"wt" {
                builtin_wt(pipe, 0, wts)
            } else if cmd == b"domrun" {
                builtin_domrun(pipe, 0, wts)
            } else {
                run_stream_builtin(pipe, 0, Some(wts))
            };
            return;
        }

        let handoff_tty = acquired_fg && is_interactive_child(cmd);
        if handoff_tty {
            let _ = sys_sandbox_tty_fg(0);
        }
        let pid = sys_fork();
        if pid < 0 {
            write_all(2, b"vexel-sh: fork failed (rc=");
            write_i64(2, pid);
            write_all(2, b")\n");
            if handoff_tty {
                let _ = sys_sandbox_tty_fg(1);
            }
            *last_status = 1;
            return;
        }
        if pid == 0 {
            exec_stage_in_child(pipe, 0);
        }
        let mut st = 0i32;
        let _ = sys_waitpid(pid, &mut st);
        if handoff_tty {
            let _ = sys_sandbox_tty_fg(1);
        }
        *last_status = st;
        return;
    }

    let mut pipes = [[0u64; 2]; MAX_STAGES];
    let mut created_pipes = 0usize;
    while created_pipes < n - 1 {
        let rc = sys_pipe(&mut pipes[created_pipes]);
        if rc != 0 {
            write_all(2, b"vexel-sh: pipe failed\n");
            let mut k = 0usize;
            while k < created_pipes {
                let _ = sys_close(pipes[k][0]);
                let _ = sys_close(pipes[k][1]);
                k += 1;
            }
            *last_status = 1;
            return;
        }
        created_pipes += 1;
    }

    let mut pids = [0i64; MAX_STAGES];
    let mut spawned = 0usize;
    let mut idx = 0usize;
    while idx < n {
        let pid = sys_fork();
        if pid < 0 {
            write_all(2, b"vexel-sh: fork failed in pipeline\n");
            break;
        }
        if pid == 0 {
            if idx > 0 {
                let _ = sys_dup2(pipes[idx - 1][0], 0);
            }
            if idx + 1 < n {
                let _ = sys_dup2(pipes[idx][1], 1);
            }
            let mut k = 0usize;
            while k < created_pipes {
                let _ = sys_close(pipes[k][0]);
                let _ = sys_close(pipes[k][1]);
                k += 1;
            }
            exec_stage_in_child(pipe, idx);
        }
        pids[spawned] = pid;
        spawned += 1;
        idx += 1;
    }

    let mut k = 0usize;
    while k < created_pipes {
        let _ = sys_close(pipes[k][0]);
        let _ = sys_close(pipes[k][1]);
        k += 1;
    }

    let mut final_st = 0i32;
    let mut w = 0usize;
    while w < spawned {
        let mut st = 0i32;
        let _ = sys_waitpid(pids[w], &mut st);
        if w + 1 == spawned {
            final_st = st;
        }
        w += 1;
    }
    *last_status = final_st;
}

fn run_command_line(
    line: &[u8],
    acquired_fg: bool,
    wts: &mut WtTable,
    last_status: &mut i32,
    should_exit: &mut bool,
) {
    let mut pipe = Pipeline::new();
    match pipe.parse(line) {
        Ok(0) => {}
        Ok(_) => execute_pipeline(&pipe, acquired_fg, wts, last_status, should_exit),
        Err(msg) => {
            write_all(2, b"vexel-sh: ");
            write_all(2, msg.as_bytes());
            write_all(2, b"\n");
            *last_status = 2;
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub unsafe extern "C" fn _start() -> ! {
    naked_asm!(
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
    naked_asm!(
        "andi sp, sp, -16",
        "mv s0, zero",
        "call {main}",
        "unimp",
        main = sym rust_main,
    );
}

extern "C" fn rust_main(argc: usize, argv: *const *const u8, _envp: *const *const u8) -> ! {
    if argc >= 3 {
        let arg1 = unsafe { get_arg(argc, argv, 1) };
        let arg2 = unsafe { get_arg(argc, argv, 2) };
        if arg1 == Some(b"-c")
            && let Some(cmd_bytes) = arg2
        {
            let mut last_status = 0i32;
            let mut should_exit = false;
            let mut wts = WtTable::new();
            run_command_line(cmd_bytes, false, &mut wts, &mut last_status, &mut should_exit);
            sys_exit(last_status);
        }
    }

    let acquired_fg = sys_sandbox_tty_fg(1) == 0;
    if acquired_fg {
        print("[vexel-sh] VexelOS Ring 3 Interactive Shell (/bin/sh.elf) — type 'help' or 'exit'\n");
    }

    let mut line = [0u8; MAX_LINE];
    let mut wts = WtTable::new();
    let mut last_status = 0i32;
    let mut should_exit = false;

    loop {
        if acquired_fg {
            print("vexel-sh> ");
        }

        let mut len = 0usize;
        let mut too_long = false;
        let mut got_eof = false;
        let mut got_intr = false;

        loop {
            let mut b = [0u8; 1];
            let n = sys_read(0, &mut b);
            if n == 1 {
                if b[0] == b'\n' {
                    break;
                }
                if b[0] == b'\r' {
                    continue;
                }
                if len < MAX_LINE {
                    line[len] = b[0];
                    len += 1;
                } else {
                    too_long = true;
                }
            } else if n == EINTR {
                got_intr = true;
                break;
            } else {
                got_eof = true;
                break;
            }
        }

        if got_intr {
            print("^C\n");
            continue;
        }

        if too_long {
            write_all(2, b"sh: command line too long\n");
            last_status = 2;
            if got_eof {
                break;
            }
            continue;
        }

        if len > 0 {
            run_command_line(&line[..len], acquired_fg, &mut wts, &mut last_status, &mut should_exit);
        }

        if should_exit || got_eof {
            if got_eof && len == 0 && acquired_fg {
                print("\n");
            }
            break;
        }
    }

    if acquired_fg {
        let _ = sys_sandbox_tty_fg(0);
    }
    sys_exit(last_status);
}
