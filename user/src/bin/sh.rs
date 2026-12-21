//! `/bin/sh.elf`: VexelOS 阶段 2B Ring 3 交互式用户态 Shell（静态 `W^X`，零堆分配、零 FP/SSE）。
//!
//! 特性：
//! - 前台 TTY 生命周期管理（`SANDBOX_OP_TTY_FG(1/0)`、`Ctrl-C` `-EINTR` 优雅恢复、`Ctrl-D` EOF 退出）；
//! - 支持多段 POSIX 管道（`cmd1 | cmd2 | ...`，基于 `SYS_PIPE` + `SYS_DUP2` + `SYS_FORK` + `SYS_EXECVE` + `SYS_WAITPID`）；
//! - 内置轻量命令（可独立运行亦可参与任意管道段）：`help`、`echo`、`cat`、`grep`、`wc`、`ls`、`pwd`、`exit`；
//! - 支持按名或绝对路径执行 InitRD `/bin/*.elf` 并传递 System V `argv`；
//! - 支持 `-c <command>` 非交互单条执行模式。

#![no_std]
#![no_main]

use core::arch::naked_asm;

use vexel_user::{
    EINTR, O_CREAT, O_RDONLY, O_RDWR, O_TRUNC, UserStat, UserWtLogEntry, WT_DISCARD_SYNC_FREE,
    get_arg, print, print_i64, sys_close, sys_dup2, sys_execve, sys_exit, sys_fork, sys_open,
    sys_pipe, sys_read, sys_sandbox_tty_fg, sys_stat, sys_waitpid, sys_write, sys_wt_apply,
    sys_wt_commit, sys_wt_create, sys_wt_diff, sys_wt_discard, sys_wt_fork_at, sys_wt_gc_drain,
    sys_wt_log, sys_wt_open, sys_wt_rewind,
};

const MAX_LINE: usize = 512;
const MAX_STAGES: usize = 6;
const MAX_ARGS: usize = 16;
const MAX_PATH: usize = 256;

#[derive(Clone, Copy)]
struct TokSpan {
    off: u16,
    len: u16,
}

impl TokSpan {
    const fn empty() -> Self {
        Self { off: 0, len: 0 }
    }
}

#[derive(Clone, Copy)]
struct Stage {
    args: [TokSpan; MAX_ARGS],
    argc: usize,
}

impl Stage {
    const fn empty() -> Self {
        Self {
            args: [TokSpan::empty(); MAX_ARGS],
            argc: 0,
        }
    }
}

struct Pipeline {
    buf: [u8; MAX_LINE],
    buf_len: usize,
    stages: [Stage; MAX_STAGES],
    stage_count: usize,
}

impl Pipeline {
    fn new() -> Self {
        Self {
            buf: [0; MAX_LINE],
            buf_len: 0,
            stages: [Stage::empty(); MAX_STAGES],
            stage_count: 0,
        }
    }

    fn arg<'a>(&'a self, stage_idx: usize, arg_idx: usize) -> Option<&'a [u8]> {
        let st = self.stages.get(stage_idx)?;
        if arg_idx >= st.argc {
            return None;
        }
        let sp = st.args[arg_idx];
        let start = sp.off as usize;
        let end = start + sp.len as usize;
        self.buf.get(start..end)
    }

    fn parse(&mut self, line: &[u8]) -> Result<usize, &'static str> {
        self.buf_len = 0;
        self.stage_count = 0;
        let mut cur = Stage::empty();
        let mut i = 0usize;

        while i < line.len() {
            while i < line.len() && is_space(line[i]) {
                i += 1;
            }
            if i >= line.len() || line[i] == b'#' {
                break;
            }
            if line[i] == b'|' {
                if cur.argc == 0 {
                    return Err("syntax error near '|'");
                }
                if self.stage_count >= MAX_STAGES {
                    return Err("too many pipeline stages");
                }
                self.stages[self.stage_count] = cur;
                self.stage_count += 1;
                cur = Stage::empty();
                i += 1;
                continue;
            }

            if cur.argc >= MAX_ARGS {
                return Err("too many arguments");
            }
            let start = self.buf_len;
            while i < line.len() && !is_space(line[i]) && line[i] != b'|' {
                let b = line[i];
                if b == b'\'' || b == b'"' {
                    let quote = b;
                    i += 1;
                    while i < line.len() && line[i] != quote {
                        if self.buf_len >= MAX_LINE {
                            return Err("command line too long");
                        }
                        self.buf[self.buf_len] = line[i];
                        self.buf_len += 1;
                        i += 1;
                    }
                    if i < line.len() && line[i] == quote {
                        i += 1;
                    }
                } else {
                    if self.buf_len >= MAX_LINE {
                        return Err("command line too long");
                    }
                    self.buf[self.buf_len] = b;
                    self.buf_len += 1;
                    i += 1;
                }
            }
            let len = self.buf_len - start;
            cur.args[cur.argc] = TokSpan {
                off: start as u16,
                len: len as u16,
            };
            cur.argc += 1;
        }

        if cur.argc > 0 {
            if self.stage_count >= MAX_STAGES {
                return Err("too many pipeline stages");
            }
            self.stages[self.stage_count] = cur;
            self.stage_count += 1;
        } else if self.stage_count > 0 {
            return Err("trailing '|'");
        }
        Ok(self.stage_count)
    }
}

#[inline]
fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

fn write_all(fd: u64, data: &[u8]) {
    let mut off = 0usize;
    while off < data.len() {
        let n = sys_write(fd, &data[off..]);
        if n <= 0 {
            break;
        }
        off += n as usize;
    }
}

fn write_u64(fd: u64, mut v: u64) {
    let mut buf = [0u8; 20];
    let mut idx = buf.len();
    if v == 0 {
        write_all(fd, b"0");
        return;
    }
    while v > 0 {
        idx -= 1;
        buf[idx] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    write_all(fd, &buf[idx..]);
}

fn parse_i32(s: &[u8]) -> Option<i32> {
    if s.is_empty() {
        return None;
    }
    let (neg, digits) = if s[0] == b'-' {
        (true, &s[1..])
    } else {
        (false, s)
    };
    if digits.is_empty() {
        return None;
    }
    let mut val: i32 = 0;
    for &b in digits {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add((b - b'0') as i32)?;
    }
    if neg { val.checked_neg() } else { Some(val) }
}

fn parse_u64(s: &[u8]) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let mut val: u64 = 0;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add((b - b'0') as u64)?;
    }
    Some(val)
}

const MAX_WT_NAME: usize = 48;

#[derive(Clone, Copy)]
struct WtEntry {
    name: [u8; MAX_WT_NAME],
    len: usize,
    wt_id: u64,
}

impl WtEntry {
    const fn empty() -> Self {
        Self { name: [0; MAX_WT_NAME], len: 0, wt_id: 0 }
    }
}

struct WtTable {
    slots: [WtEntry; 8],
}

impl WtTable {
    const fn new() -> Self {
        Self { slots: [WtEntry::empty(); 8] }
    }

    fn check_insertable(&self, name: &[u8]) -> Result<(), &'static [u8]> {
        if name.is_empty() || name.len() > MAX_WT_NAME {
            return Err(b"wt: workspace name must be 1..=48 bytes\n");
        }
        for s in &self.slots {
            if s.wt_id == 0 || (s.len == name.len() && &s.name[..s.len] == name) {
                return Ok(());
            }
        }
        Err(b"wt: shell workspace table full (max 8)\n")
    }

    fn insert(&mut self, name: &[u8], wt_id: u64) {
        if name.is_empty() || name.len() > MAX_WT_NAME {
            return;
        }
        for s in &mut self.slots {
            if s.wt_id != 0 && s.len == name.len() && &s.name[..s.len] == name {
                s.wt_id = wt_id;
                return;
            }
        }
        for s in &mut self.slots {
            if s.wt_id == 0 {
                s.name[..name.len()].copy_from_slice(name);
                s.len = name.len();
                s.wt_id = wt_id;
                return;
            }
        }
    }

    fn lookup(&self, key: &[u8]) -> Option<u64> {
        for s in &self.slots {
            if s.wt_id != 0 && s.len == key.len() && &s.name[..s.len] == key {
                return Some(s.wt_id);
            }
        }
        parse_u64(key).filter(|&id| id > 0)
    }

    fn remove(&mut self, key: &[u8], wt_id: u64) {
        for s in &mut self.slots {
            if s.wt_id == wt_id || (s.wt_id != 0 && s.len == key.len() && &s.name[..s.len] == key) {
                s.wt_id = 0;
                s.len = 0;
            }
        }
    }
}

fn write_hex4(fd: u64, bytes: &[u8; 16]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 8];
    let mut i = 0usize;
    while i < 4 {
        out[i * 2] = HEX[(bytes[i] >> 4) as usize];
        out[i * 2 + 1] = HEX[(bytes[i] & 0xF) as usize];
        i += 1;
    }
    write_all(fd, &out);
}

fn builtin_wt(pipe: &Pipeline, st_idx: usize, wts: &mut WtTable) -> i32 {
    let Some(sub) = pipe.arg(st_idx, 1) else {
        write_all(2, b"Usage: wt <create|write|commit|log|rewind|diff|branch|merge|discard> ...\n");
        return 2;
    };
    let mut p1 = [0u8; MAX_PATH];
    let mut p2 = [0u8; MAX_PATH];
    match sub {
        b"create" => {
            let (Some(name), Some(base)) = (pipe.arg(st_idx, 2), pipe.arg(st_idx, 3)) else {
                write_all(2, b"Usage: wt create <name> <base_path>\n");
                return 2;
            };
            if let Err(msg) = wts.check_insertable(name) {
                write_all(2, msg);
                return 2;
            }
            let (Some(n1), Some(n2)) = (make_nul_path(name, &mut p1), make_nul_path(base, &mut p2)) else {
                return 1;
            };
            let id = sys_wt_create(&p1[..n1], &p2[..n2]);
            if id <= 0 {
                write_all(2, b"wt create failed rc=");
                print_i64(id);
                write_all(2, b"\n");
                return 1;
            }
            wts.insert(name, id as u64);
            write_all(1, b"[wt] created ");
            write_all(1, name);
            write_all(1, b" id=");
            write_u64(1, id as u64);
            write_all(1, b"\n");
            0
        }
        b"write" => {
            let (Some(name), Some(rel), Some(text)) =
                (pipe.arg(st_idx, 2), pipe.arg(st_idx, 3), pipe.arg(st_idx, 4))
            else {
                write_all(2, b"Usage: wt write <name> <rel_path> <text>\n");
                return 2;
            };
            let Some(wt_id) = wts.lookup(name) else { write_all(2, b"wt: unknown workspace\n"); return 1; };
            let Some(nr) = make_nul_path(rel, &mut p1) else { return 1; };
            let fd = sys_wt_open(wt_id, &p1[..nr], O_CREAT | O_RDWR | O_TRUNC, 0o644);
            if fd < 0 {
                write_all(2, b"wt write open failed rc=");
                print_i64(fd);
                write_all(2, b"\n");
                return 1;
            }
            let wn = sys_write(fd as u64, text);
            let _ = sys_close(fd as u64);
            if wn < 0 { return 1; }
            write_all(1, b"[wt] wrote ");
            write_u64(1, wn as u64);
            write_all(1, b"B to ");
            write_all(1, rel);
            write_all(1, b"\n");
            0
        }
        b"commit" => {
            let Some(name) = pipe.arg(st_idx, 2) else { write_all(2, b"Usage: wt commit <name>\n"); return 2; };
            let Some(wt_id) = wts.lookup(name) else { write_all(2, b"wt: unknown workspace\n"); return 1; };
            let mut ent = UserWtLogEntry::default();
            let cid = sys_wt_commit(wt_id, 0, Some(&mut ent));
            if cid <= 0 {
                write_all(2, b"wt commit failed rc=");
                print_i64(cid);
                write_all(2, b"\n");
                return 1;
            }
            write_all(1, b"[wt] commit #");
            write_u64(1, ent.commit_id);
            write_all(1, b" parent=#");
            write_u64(1, ent.parent_id);
            write_all(1, b" changed=");
            write_u64(1, ent.changed_entries as u64);
            write_all(1, b" pages=");
            write_u64(1, ent.blob_pages as u64);
            write_all(1, b" hash=");
            write_hex4(1, &ent.manifest_hash);
            write_all(1, b"\n");
            0
        }
        b"log" => {
            let Some(name) = pipe.arg(st_idx, 2) else { write_all(2, b"Usage: wt log <name>\n"); return 2; };
            let Some(wt_id) = wts.lookup(name) else { write_all(2, b"wt: unknown workspace\n"); return 1; };
            let mut entries = [UserWtLogEntry::default(); 16];
            let cnt = sys_wt_log(wt_id, &mut entries);
            if cnt < 0 {
                write_all(2, b"wt log failed rc=");
                print_i64(cnt);
                write_all(2, b"\n");
                return 1;
            }
            if cnt == 0 {
                write_all(1, b"[wt] log: (baseline C_0)\n");
                return 0;
            }
            let mut i = 0usize;
            while i < cnt as usize {
                let e = &entries[i];
                write_all(1, b"  #");
                write_u64(1, e.commit_id);
                write_all(1, b" parent=#");
                write_u64(1, e.parent_id);
                write_all(1, b" changed=");
                write_u64(1, e.changed_entries as u64);
                write_all(1, b" pages=");
                write_u64(1, e.blob_pages as u64);
                write_all(1, b" hash=");
                write_hex4(1, &e.manifest_hash);
                write_all(1, b"\n");
                i += 1;
            }
            0
        }
        b"rewind" => {
            let (Some(name), Some(cid_s)) = (pipe.arg(st_idx, 2), pipe.arg(st_idx, 3)) else {
                write_all(2, b"Usage: wt rewind <name> <commit_id>\n");
                return 2;
            };
            let Some(wt_id) = wts.lookup(name) else { write_all(2, b"wt: unknown workspace\n"); return 1; };
            let Some(cid) = parse_u64(cid_s) else { write_all(2, b"wt rewind: invalid commit_id\n"); return 2; };
            let rc = sys_wt_rewind(wt_id, cid);
            if rc != 0 {
                write_all(2, b"wt rewind failed rc=");
                print_i64(rc);
                write_all(2, b"\n");
                return 1;
            }
            write_all(1, b"[wt] rewound ");
            write_all(1, name);
            write_all(1, b" to #");
            write_u64(1, cid);
            write_all(1, b"\n");
            0
        }
        b"diff" => {
            let Some(name) = pipe.arg(st_idx, 2) else { write_all(2, b"Usage: wt diff <name>\n"); return 2; };
            let Some(wt_id) = wts.lookup(name) else { write_all(2, b"wt: unknown workspace\n"); return 1; };
            let mut dbuf = [0u8; 512];
            let cnt = sys_wt_diff(wt_id, &mut dbuf);
            if cnt < 0 {
                write_all(2, b"wt diff failed rc=");
                print_i64(cnt);
                write_all(2, b"\n");
                return 1;
            }
            if cnt == 0 {
                write_all(1, b"[wt] diff: (clean)\n");
            } else {
                let mut len = 0usize;
                while len < dbuf.len() && dbuf[len] != 0 { len += 1; }
                write_all(1, &dbuf[..len]);
            }
            0
        }
        b"branch" => {
            let (Some(src), Some(dst)) = (pipe.arg(st_idx, 2), pipe.arg(st_idx, 3)) else {
                write_all(2, b"Usage: wt branch <src> <new_name> [from_commit_id]\n");
                return 2;
            };
            let from_cid = match pipe.arg(st_idx, 4) {
                None => 0,
                Some(s) => match parse_u64(s) {
                    Some(v) => v,
                    None => {
                        write_all(2, b"wt branch: invalid from_commit_id\n");
                        return 2;
                    }
                },
            };
            if let Err(msg) = wts.check_insertable(dst) {
                write_all(2, msg);
                return 2;
            }
            let Some(src_id) = wts.lookup(src) else { write_all(2, b"wt: unknown source workspace\n"); return 1; };
            let Some(nd) = make_nul_path(dst, &mut p1) else { return 1; };
            let cid = sys_wt_fork_at(src_id, &p1[..nd], from_cid);
            if cid <= 0 {
                write_all(2, b"wt branch failed rc=");
                print_i64(cid);
                write_all(2, b"\n");
                return 1;
            }
            wts.insert(dst, cid as u64);
            write_all(1, b"[wt] branched ");
            write_all(1, dst);
            write_all(1, b" id=");
            write_u64(1, cid as u64);
            write_all(1, b"\n");
            0
        }
        b"merge" => {
            let Some(name) = pipe.arg(st_idx, 2) else { write_all(2, b"Usage: wt merge <name>\n"); return 2; };
            let Some(wt_id) = wts.lookup(name) else { write_all(2, b"wt: unknown workspace\n"); return 1; };
            let n = sys_wt_apply(wt_id);
            if n < 0 {
                write_all(2, b"wt merge failed rc=");
                print_i64(n);
                write_all(2, b"\n");
                return 1;
            }
            write_all(1, b"[wt] merged ");
            write_all(1, name);
            write_all(1, b" applied=");
            write_u64(1, n as u64);
            write_all(1, b"\n");
            0
        }
        b"discard" => {
            let Some(name) = pipe.arg(st_idx, 2) else { write_all(2, b"Usage: wt discard <name>\n"); return 2; };
            let Some(wt_id) = wts.lookup(name) else { write_all(2, b"wt: unknown workspace\n"); return 1; };
            let rc = sys_wt_discard(wt_id, WT_DISCARD_SYNC_FREE, 0);
            let _ = sys_wt_gc_drain();
            if rc != 0 {
                write_all(2, b"wt discard failed rc=");
                print_i64(rc);
                write_all(2, b"\n");
                return 1;
            }
            wts.remove(name, wt_id);
            write_all(1, b"[wt] discarded ");
            write_all(1, name);
            write_all(1, b"\n");
            0
        }
        _ => {
            write_all(2, b"Usage: wt <create|write|commit|log|rewind|diff|branch|merge|discard> ...\n");
            2
        }
    }
}

fn contains_subslice(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > hay.len() {
        return false;
    }
    let mut i = 0usize;
    while i + needle.len() <= hay.len() {
        if &hay[i..i + needle.len()] == needle {
            return true;
        }
        i += 1;
    }
    false
}

fn make_nul_path(src: &[u8], dst: &mut [u8; MAX_PATH]) -> Option<usize> {
    if src.is_empty() || src.len() + 1 > dst.len() {
        return None;
    }
    for &b in src {
        if b == 0 {
            return None;
        }
    }
    dst[..src.len()].copy_from_slice(src);
    dst[src.len()] = 0;
    Some(src.len() + 1)
}

fn resolve_bin_path(cmd: &[u8], out: &mut [u8; MAX_PATH]) -> Option<usize> {
    if cmd.is_empty() {
        return None;
    }
    if cmd[0] == b'/' {
        let mut len = 0usize;
        let mut prev_slash = false;
        for &b in cmd {
            if b == 0 {
                return None;
            }
            if b == b'/' {
                if prev_slash {
                    continue;
                }
                prev_slash = true;
            } else {
                prev_slash = false;
            }
            if len + 1 >= out.len() {
                return None;
            }
            out[len] = b;
            len += 1;
        }
        if len == 0 {
            return None;
        }
        out[len] = 0;
        return Some(len + 1);
    }
    let prefix = b"/bin/";
    let suffix: &[u8] = if cmd.len() >= 4 && &cmd[cmd.len() - 4..] == b".elf" {
        b""
    } else {
        b".elf"
    };
    let total = prefix.len() + cmd.len() + suffix.len();
    if total + 1 > out.len() {
        return None;
    }
    out[..prefix.len()].copy_from_slice(prefix);
    out[prefix.len()..prefix.len() + cmd.len()].copy_from_slice(cmd);
    out[prefix.len() + cmd.len()..total].copy_from_slice(suffix);
    out[total] = 0;
    Some(total + 1)
}

fn is_interactive_child(cmd: &[u8]) -> bool {
    let mut norm = [0u8; MAX_PATH];
    let Some(n) = resolve_bin_path(cmd, &mut norm) else {
        return false;
    };
    let path = &norm[..n - 1];
    path == b"/bin/sh.elf"
}

fn is_stream_builtin(cmd: &[u8]) -> bool {
    matches!(
        cmd,
        b"help" | b"echo" | b"cat" | b"grep" | b"wc" | b"ls" | b"pwd"
    )
}

fn builtin_help() -> i32 {
    write_all(
        1,
        b"VexelOS Ring 3 Shell (/bin/sh.elf) built-ins (pipeline-capable):\n\
  help                Show this help message\n\
  echo [args...]      Write arguments to stdout (fd=1)\n\
  cat [path...]       Concatenate files or stdin (fd=0) to stdout\n\
  grep <pat> [path]   Filter lines matching substring from file or stdin\n\
  wc [path]           Count lines, words, and bytes from file or stdin\n\
  ls [path]           List standard VexelOS directories or stat a path\n\
  pwd                 Print current working directory (/)\n\
  wt <subcmd> ...     LayerFS workspace CLI (create|write|commit|log|rewind|diff|branch|merge|discard)\n\
  exit [code]         Release foreground TTY and exit shell\n\
Ring 3 /bin/*.elf programs (run by name or full path, supports 'a | b | c'):\n\
  hello, bench_syscall, agent_demo, net_demo, swarm_demo,\n\
  mmap_demo, contract_demo, sh\n",
    );
    0
}

fn builtin_echo(pipe: &Pipeline, st_idx: usize) -> i32 {
    let argc = pipe.stages[st_idx].argc;
    let mut i = 1usize;
    while i < argc {
        if i > 1 {
            write_all(1, b" ");
        }
        if let Some(a) = pipe.arg(st_idx, i) {
            write_all(1, a);
        }
        i += 1;
    }
    write_all(1, b"\n");
    0
}

fn cat_fd(fd: u64) -> i32 {
    let mut buf = [0u8; 512];
    loop {
        let n = sys_read(fd, &mut buf);
        if n < 0 {
            return 1;
        }
        if n == 0 {
            return 0;
        }
        write_all(1, &buf[..n as usize]);
    }
}

fn builtin_cat(pipe: &Pipeline, st_idx: usize) -> i32 {
    let argc = pipe.stages[st_idx].argc;
    if argc <= 1 {
        return cat_fd(0);
    }
    let mut rc = 0i32;
    let mut path_buf = [0u8; MAX_PATH];
    let mut i = 1usize;
    while i < argc {
        if let Some(arg) = pipe.arg(st_idx, i) {
            if let Some(n) = make_nul_path(arg, &mut path_buf) {
                let fd = sys_open(&path_buf[..n], O_RDONLY, 0);
                if fd < 0 {
                    write_all(2, b"cat: cannot open ");
                    write_all(2, arg);
                    write_all(2, b"\n");
                    rc = 1;
                } else {
                    if cat_fd(fd as u64) != 0 {
                        rc = 1;
                    }
                    let _ = sys_close(fd as u64);
                }
            } else {
                rc = 1;
            }
        }
        i += 1;
    }
    rc
}

fn grep_fd(fd: u64, pattern: &[u8]) -> i32 {
    let mut chunk = [0u8; 256];
    let mut line = [0u8; 512];
    let mut line_len = 0usize;
    let mut matched = false;

    loop {
        let n = sys_read(fd, &mut chunk);
        if n < 0 {
            return 2;
        }
        if n == 0 {
            if line_len > 0 && contains_subslice(&line[..line_len], pattern) {
                write_all(1, &line[..line_len]);
                write_all(1, b"\n");
                matched = true;
            }
            break;
        }
        let mut i = 0usize;
        while i < n as usize {
            let b = chunk[i];
            if b == b'\n' {
                if contains_subslice(&line[..line_len], pattern) {
                    write_all(1, &line[..line_len]);
                    write_all(1, b"\n");
                    matched = true;
                }
                line_len = 0;
            } else if line_len < line.len() {
                line[line_len] = b;
                line_len += 1;
            }
            i += 1;
        }
    }
    if matched { 0 } else { 1 }
}

fn builtin_grep(pipe: &Pipeline, st_idx: usize) -> i32 {
    let Some(pattern) = pipe.arg(st_idx, 1) else {
        write_all(2, b"Usage: grep <pattern> [path]\n");
        return 2;
    };
    if let Some(path) = pipe.arg(st_idx, 2) {
        let mut path_buf = [0u8; MAX_PATH];
        let Some(n) = make_nul_path(path, &mut path_buf) else {
            return 2;
        };
        let fd = sys_open(&path_buf[..n], O_RDONLY, 0);
        if fd < 0 {
            write_all(2, b"grep: cannot open ");
            write_all(2, path);
            write_all(2, b"\n");
            return 2;
        }
        let rc = grep_fd(fd as u64, pattern);
        let _ = sys_close(fd as u64);
        rc
    } else {
        grep_fd(0, pattern)
    }
}

fn wc_fd(fd: u64) -> i32 {
    let mut chunk = [0u8; 256];
    let mut lines: u64 = 0;
    let mut words: u64 = 0;
    let mut bytes: u64 = 0;
    let mut in_word = false;

    loop {
        let n = sys_read(fd, &mut chunk);
        if n < 0 {
            return 1;
        }
        if n == 0 {
            break;
        }
        bytes += n as u64;
        let mut i = 0usize;
        while i < n as usize {
            let b = chunk[i];
            if b == b'\n' {
                lines += 1;
            }
            if is_space(b) {
                in_word = false;
            } else if !in_word {
                words += 1;
                in_word = true;
            }
            i += 1;
        }
    }
    write_u64(1, lines);
    write_all(1, b" ");
    write_u64(1, words);
    write_all(1, b" ");
    write_u64(1, bytes);
    write_all(1, b"\n");
    0
}

fn builtin_wc(pipe: &Pipeline, st_idx: usize) -> i32 {
    if let Some(path) = pipe.arg(st_idx, 1) {
        let mut path_buf = [0u8; MAX_PATH];
        let Some(n) = make_nul_path(path, &mut path_buf) else {
            return 1;
        };
        let fd = sys_open(&path_buf[..n], O_RDONLY, 0);
        if fd < 0 {
            write_all(2, b"wc: cannot open ");
            write_all(2, path);
            write_all(2, b"\n");
            return 1;
        }
        let rc = wc_fd(fd as u64);
        let _ = sys_close(fd as u64);
        rc
    } else {
        wc_fd(0)
    }
}

fn ls_probe_entries(entries: &[(&[u8], &[u8])]) -> i32 {
    for &(label, path_nul) in entries {
        let fd = sys_open(path_nul, O_RDONLY, 0);
        if fd >= 0 {
            let mut st = UserStat::default();
            let ok = sys_stat(fd as u64, &mut st) == 0;
            let _ = sys_close(fd as u64);
            if ok {
                let tag: &[u8] = if st.file_type == 2 { b"D " } else { b"F " };
                write_all(1, tag);
                write_all(1, label);
                write_all(1, b"  (");
                write_u64(1, st.size);
                write_all(1, b" B)\n");
            }
        }
    }
    0
}

fn builtin_ls(pipe: &Pipeline, st_idx: usize) -> i32 {
    let target = pipe.arg(st_idx, 1).unwrap_or(b"/");
    match target {
        b"/" | b"." => {
            const ROOT_ENTRIES: &[(&[u8], &[u8])] = &[
                (b"README.txt", b"/README.txt\0"),
                (b"bin/README.txt", b"/bin/README.txt\0"),
                (b"etc/hostname", b"/etc/hostname\0"),
                (b"etc/motd", b"/etc/motd\0"),
                (b"proc/meminfo", b"/proc/meminfo\0"),
                (b"proc/mounts", b"/proc/mounts\0"),
                (b"mnt/ext4/welcome.txt", b"/mnt/ext4/welcome.txt\0"),
            ];
            write_all(1, b"D bin\nD etc\nD proc\nD mnt/ext4\n");
            ls_probe_entries(ROOT_ENTRIES)
        }
        b"/bin" | b"bin" => {
            const BIN_ENTRIES: &[(&[u8], &[u8])] = &[
                (b"hello.elf", b"/bin/hello.elf\0"),
                (b"bench_syscall.elf", b"/bin/bench_syscall.elf\0"),
                (b"agent_demo.elf", b"/bin/agent_demo.elf\0"),
                (b"net_demo.elf", b"/bin/net_demo.elf\0"),
                (b"swarm_demo.elf", b"/bin/swarm_demo.elf\0"),
                (b"mmap_demo.elf", b"/bin/mmap_demo.elf\0"),
                (b"contract_demo.elf", b"/bin/contract_demo.elf\0"),
                (b"sh.elf", b"/bin/sh.elf\0"),
                (b"README.txt", b"/bin/README.txt\0"),
            ];
            ls_probe_entries(BIN_ENTRIES)
        }
        b"/etc" | b"etc" => {
            const ETC_ENTRIES: &[(&[u8], &[u8])] = &[
                (b"hostname", b"/etc/hostname\0"),
                (b"motd", b"/etc/motd\0"),
            ];
            ls_probe_entries(ETC_ENTRIES)
        }
        b"/proc" | b"proc" => {
            const PROC_ENTRIES: &[(&[u8], &[u8])] = &[
                (b"meminfo", b"/proc/meminfo\0"),
                (b"buddyinfo", b"/proc/buddyinfo\0"),
                (b"slabinfo", b"/proc/slabinfo\0"),
                (b"schedstat", b"/proc/schedstat\0"),
                (b"mounts", b"/proc/mounts\0"),
                (b"cacheinfo", b"/proc/cacheinfo\0"),
            ];
            ls_probe_entries(PROC_ENTRIES)
        }
        b"/mnt/ext4" | b"mnt/ext4" => {
            const EXT4_ENTRIES: &[(&[u8], &[u8])] = &[
                (b"welcome.txt", b"/mnt/ext4/welcome.txt\0"),
                (b"docs/m3a-ext4.txt", b"/mnt/ext4/docs/m3a-ext4.txt\0"),
            ];
            ls_probe_entries(EXT4_ENTRIES)
        }
        other => {
            let mut path_buf = [0u8; MAX_PATH];
            let Some(n) = make_nul_path(other, &mut path_buf) else {
                return 1;
            };
            let fd = sys_open(&path_buf[..n], O_RDONLY, 0);
            if fd < 0 {
                write_all(2, b"ls: cannot access ");
                write_all(2, other);
                write_all(2, b"\n");
                return 1;
            }
            let mut st = UserStat::default();
            let rc = sys_stat(fd as u64, &mut st);
            let _ = sys_close(fd as u64);
            if rc != 0 {
                return 1;
            }
            write_all(1, other);
            write_all(1, b"  ino=");
            write_u64(1, st.ino);
            write_all(1, b" size=");
            write_u64(1, st.size);
            write_all(1, b"\n");
            0
        }
    }
}

fn run_stream_builtin(pipe: &Pipeline, st_idx: usize) -> i32 {
    let Some(cmd) = pipe.arg(st_idx, 0) else {
        return 0;
    };
    match cmd {
        b"help" => builtin_help(),
        b"echo" => builtin_echo(pipe, st_idx),
        b"cat" => builtin_cat(pipe, st_idx),
        b"grep" => builtin_grep(pipe, st_idx),
        b"wc" => builtin_wc(pipe, st_idx),
        b"ls" => builtin_ls(pipe, st_idx),
        b"pwd" => {
            write_all(1, b"/\n");
            0
        }
        _ => 127,
    }
}

fn exec_stage_in_child(pipe: &Pipeline, st_idx: usize) -> ! {
    let Some(cmd) = pipe.arg(st_idx, 0) else {
        sys_exit(0);
    };
    if is_stream_builtin(cmd) {
        let rc = run_stream_builtin(pipe, st_idx);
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

    // argv[0] = resolved ELF path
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
    print_i64(rc);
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
        if cmd == b"wt" {
            *last_status = builtin_wt(pipe, 0, wts);
            return;
        }
        if is_stream_builtin(cmd) {
            *last_status = run_stream_builtin(pipe, 0);
            return;
        }

        let handoff_tty = acquired_fg && is_interactive_child(cmd);
        if handoff_tty {
            let _ = sys_sandbox_tty_fg(0);
        }
        let pid = sys_fork();
        if pid < 0 {
            write_all(2, b"vexel-sh: fork failed (rc=");
            print_i64(pid);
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

    // Multi-stage POSIX pipeline: create (n - 1) pipes, fork n children, close all extra ends cleanly.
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

    // Parent closes ALL pipe ends immediately so downstream readers receive clean EOF.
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

extern "C" fn rust_main(argc: usize, argv: *const *const u8, _envp: *const *const u8) -> ! {
    // Non-interactive `-c <command>` mode (no foreground TTY acquisition)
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
                }
            } else if n == EINTR {
                got_intr = true;
                break;
            } else if n == 0 {
                got_eof = true;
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
