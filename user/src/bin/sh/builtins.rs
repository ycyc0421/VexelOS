//! Stream/file built-in commands and POSIX `<`, `>`, `>>` redirection helpers for `/bin/sh.elf`.

use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, Ordering};

use vexel_user::{
    EBADF, ENOENT, O_CREAT, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY, UserStat, sys_close, sys_dup2,
    sys_open, sys_read, sys_stat, sys_unlink, sys_write, sys_wt_rename,
};

use crate::parse::{
    BufOut, MAX_LINE, MAX_PATH, Pipeline, RedirOutMode, contains_subslice, is_space, make_nul_path,
    normalize_root_path, same_host_mount_domain, same_normalized_root_path, write_all, write_i64,
    write_u64,
};
use crate::wt_dom::WtTable;

const SAVE_FD_IN: u64 = 30;
const SAVE_FD_OUT: u64 = 31;

/// 普通文件读块大小（4 KiB）与管道/TTY 低延迟小块大小（256 B / 512 B）。
const READ_BUF_REG_4K: usize = 4096;
const READ_BUF_STREAM_256: usize = 256;
const READ_BUF_CAT_STREAM_512: usize = 512;
const GREP_LINE_CAP: usize = 8192;

/// `sh.elf` 单线程进程 `.bss` 静态 4 KiB I/O 缓冲与 8 KiB 长行缓冲（零 16 KiB 用户栈压力），
/// 配合 `AtomicBool` RAII 借用守卫杜绝未来嵌套/重入造成可变别名 UB。
static mut SH_IO_BUF: [u8; READ_BUF_REG_4K] = [0u8; READ_BUF_REG_4K];
static mut SH_GREP_LINE_BUF: [u8; GREP_LINE_CAP] = [0u8; GREP_LINE_CAP];
static SH_IO_BUF_IN_USE: AtomicBool = AtomicBool::new(false);
static SH_GREP_LINE_BUF_IN_USE: AtomicBool = AtomicBool::new(false);

struct StaticBufGuard {
    lock: &'static AtomicBool,
    ptr: *mut u8,
    len: usize,
}

impl Deref for StaticBufGuard {
    type Target = [u8];
    #[inline]
    fn deref(&self) -> &[u8] {
        unsafe { core::slice::from_raw_parts(self.ptr as *const u8, self.len) }
    }
}

impl DerefMut for StaticBufGuard {
    #[inline]
    fn deref_mut(&mut self) -> &mut [u8] {
        unsafe { core::slice::from_raw_parts_mut(self.ptr, self.len) }
    }
}

impl Drop for StaticBufGuard {
    #[inline]
    fn drop(&mut self) {
        self.lock.store(false, Ordering::Release);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadChunkPref {
    Auto,
    Force256,
    Force4k,
}

#[inline]
fn acquire_io_buf(len: usize) -> StaticBufGuard {
    let clamped = len.min(READ_BUF_REG_4K);
    assert!(
        SH_IO_BUF_IN_USE
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok(),
        "reentrant mutable borrow of SH_IO_BUF"
    );
    StaticBufGuard {
        lock: &SH_IO_BUF_IN_USE,
        ptr: core::ptr::addr_of_mut!(SH_IO_BUF) as *mut u8,
        len: clamped,
    }
}

#[inline]
fn acquire_grep_line_buf() -> StaticBufGuard {
    assert!(
        SH_GREP_LINE_BUF_IN_USE
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok(),
        "reentrant mutable borrow of SH_GREP_LINE_BUF"
    );
    StaticBufGuard {
        lock: &SH_GREP_LINE_BUF_IN_USE,
        ptr: core::ptr::addr_of_mut!(SH_GREP_LINE_BUF) as *mut u8,
        len: GREP_LINE_CAP,
    }
}

#[inline]
fn regular_file_read_chunk(fd: u64, stream_default: usize) -> usize {
    let mut st = UserStat::default();
    if sys_stat(fd, &mut st) != 0 || st.file_type != 1 {
        return stream_default;
    }
    // 普通文件（file_type == 1）：大文件（>= 4 KiB）维持完整 4 KiB 读块以最大化 SYS_READ 缩减（16×）；
    // 小文件（< 4 KiB）按文件体积自适应收窄至 SLUB 快速路径档位（256/512/1024/2048 B），
    // 既保证单次数据 SYS_READ 读完整个小文件，又避免内核 bounce 缓冲触发 4 KiB Buddy 整页分配与清零。
    if st.size >= (READ_BUF_REG_4K as u64) {
        READ_BUF_REG_4K
    } else if st.size <= (READ_BUF_STREAM_256 as u64) {
        READ_BUF_STREAM_256
    } else if st.size <= 512 {
        512
    } else if st.size <= 1024 {
        1024
    } else if st.size <= 2048 {
        2048
    } else {
        READ_BUF_REG_4K
    }
}

#[inline]
fn select_read_chunk_size(fd: u64, pref: ReadChunkPref, stream_default: usize) -> usize {
    match pref {
        ReadChunkPref::Force256 => READ_BUF_STREAM_256,
        ReadChunkPref::Force4k | ReadChunkPref::Auto => regular_file_read_chunk(fd, stream_default),
    }
}

#[inline]
fn parse_buf_flag(arg: &[u8]) -> Option<ReadChunkPref> {
    if arg == b"--buf256" {
        Some(ReadChunkPref::Force256)
    } else if arg == b"--buf4k" {
        Some(ReadChunkPref::Force4k)
    } else {
        None
    }
}

/// Restores saved parent `stdin`/`stdout` descriptors after an in-process built-in with redirections.
pub struct SavedStdio {
    saved_in: bool,
    saved_out: bool,
    stdin_was_closed: bool,
    stdout_was_closed: bool,
}

impl SavedStdio {
    #[inline(never)]
    pub fn apply(pipe: &Pipeline, st_idx: usize) -> Result<Self, i32> {
        let redir_in = pipe.redir_in(st_idx);
        let redir_out = pipe.redir_out(st_idx);
        let mut guard = Self {
            saved_in: false,
            saved_out: false,
            stdin_was_closed: false,
            stdout_was_closed: false,
        };
        if redir_in.is_none() && redir_out.is_none() {
            return Ok(guard);
        }

        // Save original stdin/stdout into SAVE_FD_IN/SAVE_FD_OUT BEFORE opening any redirection
        // targets so open() can never land on 30/31 and get overwritten, nor capture a newly
        // opened target fd when parent fd 0/1 started closed (-EBADF).
        if redir_in.is_some() {
            let rc = sys_dup2(0, SAVE_FD_IN);
            if rc >= 0 {
                guard.saved_in = true;
            } else if rc == EBADF {
                guard.stdin_was_closed = true;
            } else {
                write_all(2, b"vexel-sh: failed to save stdin\n");
                return Err(1);
            }
        }
        if redir_out.is_some() {
            let rc = sys_dup2(1, SAVE_FD_OUT);
            if rc >= 0 {
                guard.saved_out = true;
            } else if rc == EBADF {
                guard.stdout_was_closed = true;
            } else {
                guard.restore();
                write_all(2, b"vexel-sh: failed to save stdout\n");
                return Err(1);
            }
        }

        let in_fd = match redir_in {
            Some(path) => match open_redir_in(path) {
                Ok(fd) => Some(fd),
                Err(rc) => {
                    guard.restore();
                    report_redir_error(path, rc);
                    return Err(1);
                }
            },
            None => None,
        };
        let out_fd = match redir_out {
            Some((path, mode)) => match open_redir_out(path, mode) {
                Ok(fd) => Some(fd),
                Err(rc) => {
                    if let Some(fd) = in_fd {
                        let _ = sys_close(fd);
                    }
                    guard.restore();
                    report_redir_error(path, rc);
                    return Err(1);
                }
            },
            None => None,
        };

        if let Some(fd) = in_fd
            && fd != 0
        {
            if sys_dup2(fd, 0) < 0 {
                let _ = sys_close(fd);
                if let Some(ofd) = out_fd {
                    let _ = sys_close(ofd);
                }
                guard.restore();
                write_all(2, b"vexel-sh: failed to redirect stdin\n");
                return Err(1);
            }
            let _ = sys_close(fd);
        }
        if let Some(fd) = out_fd
            && fd != 1
        {
            if sys_dup2(fd, 1) < 0 {
                let _ = sys_close(fd);
                guard.restore();
                write_all(2, b"vexel-sh: failed to redirect stdout\n");
                return Err(1);
            }
            let _ = sys_close(fd);
        }
        Ok(guard)
    }

    pub fn restore(&mut self) {
        if self.saved_out {
            let _ = sys_dup2(SAVE_FD_OUT, 1);
            let _ = sys_close(SAVE_FD_OUT);
            self.saved_out = false;
        } else if self.stdout_was_closed {
            let _ = sys_close(1);
            self.stdout_was_closed = false;
        }
        if self.saved_in {
            let _ = sys_dup2(SAVE_FD_IN, 0);
            let _ = sys_close(SAVE_FD_IN);
            self.saved_in = false;
        } else if self.stdin_was_closed {
            let _ = sys_close(0);
            self.stdin_was_closed = false;
        }
    }
}

impl Drop for SavedStdio {
    fn drop(&mut self) {
        self.restore();
    }
}

pub fn apply_child_redirs(pipe: &Pipeline, st_idx: usize) -> Result<(), i32> {
    if let Some(path) = pipe.redir_in(st_idx) {
        match open_redir_in(path) {
            Ok(fd) => {
                if fd != 0 {
                    let _ = sys_dup2(fd, 0);
                    let _ = sys_close(fd);
                }
            }
            Err(rc) => {
                report_redir_error(path, rc);
                return Err(1);
            }
        }
    }
    if let Some((path, mode)) = pipe.redir_out(st_idx) {
        match open_redir_out(path, mode) {
            Ok(fd) => {
                if fd != 1 {
                    let _ = sys_dup2(fd, 1);
                    let _ = sys_close(fd);
                }
            }
            Err(rc) => {
                report_redir_error(path, rc);
                return Err(1);
            }
        }
    }
    Ok(())
}

fn report_redir_error(path: &[u8], rc: i64) {
    write_all(2, b"vexel-sh: ");
    write_all(2, path);
    write_all(2, b": open failed (rc=");
    write_i64(2, rc);
    write_all(2, b")\n");
}

fn open_redir_in(path: &[u8]) -> Result<u64, i64> {
    let mut path_buf = [0u8; MAX_PATH];
    let Some(n) = make_nul_path(path, &mut path_buf) else {
        return Err(-22);
    };
    let fd = sys_open(&path_buf[..n], O_RDONLY, 0);
    if fd < 0 { Err(fd) } else { Ok(fd as u64) }
}

fn open_redir_out(path: &[u8], mode: RedirOutMode) -> Result<u64, i64> {
    let mut path_buf = [0u8; MAX_PATH];
    let Some(n) = make_nul_path(path, &mut path_buf) else {
        return Err(-22);
    };
    match mode {
        RedirOutMode::Trunc => {
            let fd = sys_open(&path_buf[..n], O_WRONLY | O_CREAT | O_TRUNC, 0o644);
            if fd < 0 { Err(fd) } else { Ok(fd as u64) }
        }
        RedirOutMode::Append => {
            // Advance the shared open-file offset to EOF before redirecting writes.
            let fd = sys_open(&path_buf[..n], O_RDWR | O_CREAT, 0o644);
            if fd < 0 {
                return Err(fd);
            }
            let mut drain = [0u8; 512];
            loop {
                let r = sys_read(fd as u64, &mut drain);
                if r < 0 {
                    let _ = sys_close(fd as u64);
                    return Err(r);
                }
                if r == 0 {
                    break;
                }
            }
            Ok(fd as u64)
        }
    }
}

pub fn is_stream_builtin(cmd: &[u8]) -> bool {
    matches!(
        cmd,
        b"help" | b"/help" | b"clear" | b"echo" | b"cat" | b"grep" | b"wc" | b"ls" | b"pwd"
            | b"rm" | b"cp" | b"touch" | b"mv"
    )
}

pub fn run_stream_builtin(pipe: &Pipeline, st_idx: usize, wts: Option<&WtTable>) -> i32 {
    let Some(cmd) = pipe.arg(st_idx, 0) else {
        return 0;
    };
    match cmd {
        b"help" | b"/help" => builtin_help(),
        b"clear" => {
            write_all(1, b"\x1b[2J\x1b[H");
            0
        }
        b"echo" => builtin_echo(pipe, st_idx),
        b"cat" => builtin_cat(pipe, st_idx),
        b"grep" => builtin_grep(pipe, st_idx),
        b"wc" => builtin_wc(pipe, st_idx),
        b"ls" => builtin_ls(pipe, st_idx),
        b"pwd" => {
            write_all(1, b"/\n");
            0
        }
        b"rm" => builtin_rm(pipe, st_idx),
        b"cp" => builtin_cp(pipe, st_idx),
        b"touch" => builtin_touch(pipe, st_idx),
        b"mv" => builtin_mv(pipe, st_idx, wts),
        _ => 127,
    }
}

fn builtin_help() -> i32 {
    write_all(
        1,
        b"VexelOS Ring 3 Shell (/bin/sh.elf) built-ins (pipes '|', redirections '<', '>', '>>'):\n\
  help | /help        Show this help message\n\
  clear               Clear terminal screen (ANSI CSI 2J + H)\n\
  echo [args...]      Write arguments to stdout\n\
  cat [path...]       Concatenate files or stdin to stdout\n\
  grep <pat> [path]   Filter lines matching substring from file or stdin\n\
  wc [path]           Count lines, words, and bytes from file or stdin\n\
  ls [path]           List standard VexelOS directories or stat a path\n\
  pwd                 Print current working directory (/)\n\
  rm [-f] <path>...   Unlink one or more files (-f ignores missing files)\n\
  cp <src> <dst>      Copy a file using bounded streaming buffers\n\
  mv <src> <dst>      Move/rename a file (atomic inside same /wt branch)\n\
  touch <path>...     Create empty file(s) if absent\n\
  wt <subcmd> ...     Workspace CLI (create|write|commit|log|rewind|diff|branch|merge|discard)\n\
  domrun <br> <kb> <cmd> [args...]  Run command in isolated AgentDomain and print 72B ExecutionReceipt\n\
  exit [code]         Release foreground TTY and exit shell\n\
Ring 3 /bin/*.elf programs: hello, bench_syscall, bench_concurrent, agent_demo, net_demo, swarm_demo, mmap_demo, contract_demo, sh\n",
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

fn cat_fd(fd: u64, pref: ReadChunkPref) -> i32 {
    let chunk_sz = select_read_chunk_size(fd, pref, READ_BUF_CAT_STREAM_512);
    let mut buf = acquire_io_buf(chunk_sz);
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
    let mut pref = ReadChunkPref::Auto;
    let mut i = 1usize;
    if i < argc
        && let Some(arg) = pipe.arg(st_idx, i)
        && let Some(p) = parse_buf_flag(arg)
    {
        pref = p;
        i += 1;
    }
    if i >= argc {
        return cat_fd(0, pref);
    }
    let mut rc = 0i32;
    let mut path_buf = [0u8; MAX_PATH];
    while i < argc {
        if let Some(arg) = pipe.arg(st_idx, i) {
            if let Some(n) = make_nul_path(arg, &mut path_buf) {
                let fd = sys_open(&path_buf[..n], O_RDONLY, 0);
                if fd < 0 {
                    write_all(2, b"cat: cannot open ");
                    write_all(2, arg);
                    write_all(2, b" (rc=");
                    write_i64(2, fd);
                    write_all(2, b")\n");
                    rc = 1;
                } else {
                    if cat_fd(fd as u64, pref) != 0 {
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

fn grep_fd(fd: u64, pattern: &[u8], pref: ReadChunkPref) -> i32 {
    let chunk_sz = select_read_chunk_size(fd, pref, READ_BUF_STREAM_256);
    let mut chunk = acquire_io_buf(chunk_sz);
    let mut line = acquire_grep_line_buf();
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
        let mut pos = 0usize;
        let total = n as usize;
        while pos < total {
            // 扫描当前 4 KiB 块内下一个 '\n'，按段批量拷入行缓冲，避免逐字节分支开销
            let mut nl = pos;
            while nl < total && chunk[nl] != b'\n' {
                nl += 1;
            }
            let seg_len = nl - pos;
            if seg_len > 0 && line_len < line.len() {
                let copy_len = seg_len.min(line.len() - line_len);
                line[line_len..line_len + copy_len].copy_from_slice(&chunk[pos..pos + copy_len]);
                line_len += copy_len;
            }
            if nl < total {
                if contains_subslice(&line[..line_len], pattern) {
                    write_all(1, &line[..line_len]);
                    write_all(1, b"\n");
                    matched = true;
                }
                line_len = 0;
                pos = nl + 1;
            } else {
                pos = total;
            }
        }
    }
    if matched { 0 } else { 1 }
}

fn builtin_grep(pipe: &Pipeline, st_idx: usize) -> i32 {
    let mut pref = ReadChunkPref::Auto;
    let mut idx = 1usize;
    if let Some(arg) = pipe.arg(st_idx, idx)
        && let Some(p) = parse_buf_flag(arg)
    {
        pref = p;
        idx += 1;
    }
    let Some(pattern) = pipe.arg(st_idx, idx) else {
        write_all(2, b"Usage: grep [--buf256|--buf4k] <pattern> [path]\n");
        return 2;
    };
    if let Some(path) = pipe.arg(st_idx, idx + 1) {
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
        let rc = grep_fd(fd as u64, pattern, pref);
        let _ = sys_close(fd as u64);
        rc
    } else {
        grep_fd(0, pattern, pref)
    }
}

fn wc_fd(fd: u64, pref: ReadChunkPref) -> i32 {
    let chunk_sz = select_read_chunk_size(fd, pref, READ_BUF_STREAM_256);
    let mut chunk = acquire_io_buf(chunk_sz);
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
    let mut out = BufOut::new(1);
    out.push_u64(lines);
    out.push_bytes(b" ");
    out.push_u64(words);
    out.push_bytes(b" ");
    out.push_u64(bytes);
    out.push_bytes(b"\n");
    out.flush();
    0
}

fn builtin_wc(pipe: &Pipeline, st_idx: usize) -> i32 {
    let mut pref = ReadChunkPref::Auto;
    let mut idx = 1usize;
    if let Some(arg) = pipe.arg(st_idx, idx)
        && let Some(p) = parse_buf_flag(arg)
    {
        pref = p;
        idx += 1;
    }
    if let Some(path) = pipe.arg(st_idx, idx) {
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
        let rc = wc_fd(fd as u64, pref);
        let _ = sys_close(fd as u64);
        rc
    } else {
        wc_fd(0, pref)
    }
}

fn builtin_rm(pipe: &Pipeline, st_idx: usize) -> i32 {
    let argc = pipe.stages[st_idx].argc;
    let mut idx = 1usize;
    let mut force = false;
    while idx < argc {
        if let Some(arg) = pipe.arg(st_idx, idx) {
            if arg == b"-f" {
                force = true;
                idx += 1;
                continue;
            }
        }
        break;
    }
    if idx >= argc {
        write_all(2, b"Usage: rm [-f] <path>...\n");
        return 2;
    }
    let mut rc = 0i32;
    let mut path_buf = [0u8; MAX_PATH];
    while idx < argc {
        if let Some(path) = pipe.arg(st_idx, idx) {
            let Some(n) = make_nul_path(path, &mut path_buf) else {
                write_all(2, b"rm: invalid path\n");
                rc = 1;
                idx += 1;
                continue;
            };
            let ret = sys_unlink(&path_buf[..n], 0);
            if ret < 0 && !(force && ret == ENOENT) {
                write_all(2, b"rm: cannot remove ");
                write_all(2, path);
                write_all(2, b" (rc=");
                write_i64(2, ret);
                write_all(2, b")\n");
                rc = 1;
            }
        }
        idx += 1;
    }
    rc
}

/// Same-file detector via real `open(O_RDONLY)` + `stat` inode comparison:
/// Workspace 53-bit `FileId` (`> u32::MAX`) is globally unique across all `/wt` and `domrun` aliases;
/// host VFS inodes (`<= u32::MAX`) additionally require matching root-anchored mount domains.
#[inline(never)]
fn is_same_file(src: &[u8], dst: &[u8], sfd: u64, dst_nul: &[u8]) -> bool {
    let mut s_st = UserStat::default();
    if sys_stat(sfd, &mut s_st) != 0 {
        return false;
    }
    let dfd = sys_open(dst_nul, O_RDONLY, 0);
    if dfd < 0 {
        return false;
    }
    let mut d_st = UserStat::default();
    let dr = sys_stat(dfd as u64, &mut d_st);
    let _ = sys_close(dfd as u64);
    if dr != 0 {
        return false;
    }
    if s_st.ino != 0 && d_st.ino == s_st.ino {
        if s_st.ino > (u32::MAX as u64) {
            return true;
        }
        return same_host_mount_domain(src, dst);
    }
    s_st.ino == 0 && d_st.ino == 0 && same_normalized_root_path(src, dst)
}

#[inline(never)]
fn copy_file_paths(src: &[u8], dst: &[u8], pref: ReadChunkPref) -> i32 {
    let mut src_buf = [0u8; MAX_PATH];
    let mut dst_buf = [0u8; MAX_PATH];
    let (Some(sn), Some(dn)) = (make_nul_path(src, &mut src_buf), make_nul_path(dst, &mut dst_buf)) else {
        write_all(2, b"cp: invalid path\n");
        return 1;
    };
    let sfd = sys_open(&src_buf[..sn], O_RDONLY, 0);
    if sfd < 0 {
        write_all(2, b"cp: cannot open ");
        write_all(2, src);
        write_all(2, b" (rc=");
        write_i64(2, sfd);
        write_all(2, b")\n");
        return 1;
    }
    if is_same_file(src, dst, sfd as u64, &dst_buf[..dn]) {
        let _ = sys_close(sfd as u64);
        write_all(2, b"cp: source and destination are the same file\n");
        return 1;
    }
    let dfd = sys_open(&dst_buf[..dn], O_WRONLY | O_CREAT | O_TRUNC, 0o644);
    if dfd < 0 {
        let _ = sys_close(sfd as u64);
        write_all(2, b"cp: cannot create ");
        write_all(2, dst);
        write_all(2, b" (rc=");
        write_i64(2, dfd);
        write_all(2, b")\n");
        return 1;
    }
    let chunk_sz = select_read_chunk_size(sfd as u64, pref, READ_BUF_CAT_STREAM_512);
    let mut buf = acquire_io_buf(chunk_sz);
    let mut rc = 0i32;
    loop {
        let n = sys_read(sfd as u64, &mut buf);
        if n < 0 {
            write_all(2, b"cp: read failed (rc=");
            write_i64(2, n);
            write_all(2, b")\n");
            rc = 1;
            break;
        }
        if n == 0 {
            break;
        }
        let mut off = 0usize;
        while off < n as usize {
            let w = sys_write(dfd as u64, &buf[off..n as usize]);
            if w <= 0 {
                write_all(2, b"cp: write failed (rc=");
                write_i64(2, w);
                write_all(2, b")\n");
                rc = 1;
                break;
            }
            off += w as usize;
        }
        if rc != 0 {
            break;
        }
    }
    let _ = sys_close(dfd as u64);
    let _ = sys_close(sfd as u64);
    rc
}

fn builtin_cp(pipe: &Pipeline, st_idx: usize) -> i32 {
    let mut pref = ReadChunkPref::Auto;
    let mut idx = 1usize;
    if let Some(arg) = pipe.arg(st_idx, idx)
        && let Some(p) = parse_buf_flag(arg)
    {
        pref = p;
        idx += 1;
    }
    let (Some(src), Some(dst)) = (pipe.arg(st_idx, idx), pipe.arg(st_idx, idx + 1)) else {
        write_all(2, b"Usage: cp [--buf256|--buf4k] <src> <dst>\n");
        return 2;
    };
    copy_file_paths(src, dst, pref)
}

fn builtin_touch(pipe: &Pipeline, st_idx: usize) -> i32 {
    let argc = pipe.stages[st_idx].argc;
    if argc <= 1 {
        write_all(2, b"Usage: touch <path>...\n");
        return 2;
    }
    let mut rc = 0i32;
    let mut path_buf = [0u8; MAX_PATH];
    let mut i = 1usize;
    while i < argc {
        if let Some(path) = pipe.arg(st_idx, i) {
            if let Some(n) = make_nul_path(path, &mut path_buf) {
                let fd = sys_open(&path_buf[..n], O_WRONLY | O_CREAT, 0o644);
                if fd < 0 {
                    write_all(2, b"touch: cannot open ");
                    write_all(2, path);
                    write_all(2, b" (rc=");
                    write_i64(2, fd);
                    write_all(2, b")\n");
                    rc = 1;
                } else {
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

fn split_wt_abs(path: &[u8]) -> Option<(&[u8], &[u8])> {
    if path.len() <= 4 || &path[..4] != b"/wt/" {
        return None;
    }
    let rest = &path[4..];
    let mut slash = 0usize;
    while slash < rest.len() && rest[slash] != b'/' {
        slash += 1;
    }
    if slash == 0 || slash + 1 >= rest.len() {
        return None;
    }
    Some((&rest[..slash], &rest[slash + 1..]))
}

#[inline(never)]
fn try_wt_same_branch_rename(src: &[u8], dst: &[u8], wts: &WtTable) -> Option<i32> {
    let mut ns = [0u8; MAX_LINE];
    let mut nd = [0u8; MAX_LINE];
    let sl = normalize_root_path(src, &mut ns);
    let dl = normalize_root_path(dst, &mut nd);
    let (b1, r1) = split_wt_abs(&ns[..sl])?;
    let (b2, r2) = split_wt_abs(&nd[..dl])?;
    if b1 != b2 {
        return None;
    }
    let wt_id = wts.lookup(b1)?;
    let mut p1 = [0u8; MAX_PATH];
    let mut p2 = [0u8; MAX_PATH];
    let (n1, n2) = (make_nul_path(r1, &mut p1)?, make_nul_path(r2, &mut p2)?);
    let ret = sys_wt_rename(wt_id, &p1[..n1], &p2[..n2]);
    if ret == 0 {
        return Some(0);
    }
    write_all(2, b"mv: rename failed (rc=");
    write_i64(2, ret);
    write_all(2, b")\n");
    Some(1)
}

#[inline(never)]
fn builtin_mv(pipe: &Pipeline, st_idx: usize, wts: Option<&WtTable>) -> i32 {
    let (Some(src), Some(dst)) = (pipe.arg(st_idx, 1), pipe.arg(st_idx, 2)) else {
        write_all(2, b"Usage: mv <src> <dst>\n");
        return 2;
    };
    let mut src_buf = [0u8; MAX_PATH];
    let mut dst_buf = [0u8; MAX_PATH];
    let (Some(sn), Some(dn)) = (make_nul_path(src, &mut src_buf), make_nul_path(dst, &mut dst_buf)) else {
        write_all(2, b"mv: invalid path\n");
        return 1;
    };
    let sfd = sys_open(&src_buf[..sn], O_RDONLY, 0);
    if sfd < 0 {
        write_all(2, b"mv: cannot open ");
        write_all(2, src);
        write_all(2, b" (rc=");
        write_i64(2, sfd);
        write_all(2, b")\n");
        return 1;
    }
    let same = is_same_file(src, dst, sfd as u64, &dst_buf[..dn]);
    let _ = sys_close(sfd as u64);
    if same {
        return 0;
    }

    if let Some(tbl) = wts
        && let Some(rc) = try_wt_same_branch_rename(src, dst, tbl)
    {
        return rc;
    }
    if copy_file_paths(src, dst, ReadChunkPref::Auto) != 0 {
        return 1;
    }
    let ret = sys_unlink(&src_buf[..sn], 0);
    if ret < 0 {
        write_all(2, b"mv: unlink source failed (rc=");
        write_i64(2, ret);
        write_all(2, b")\n");
        return 1;
    }
    0
}

#[inline(never)]
fn ls_probe_entries(prefix: &[u8], entries: &[(&[u8], &[u8])]) -> i32 {
    let mut out = BufOut::new(1);
    if !prefix.is_empty() {
        out.push_bytes(prefix);
    }
    for &(label, path_nul) in entries {
        let fd = sys_open(path_nul, O_RDONLY, 0);
        if fd >= 0 {
            let mut st = UserStat::default();
            let ok = sys_stat(fd as u64, &mut st) == 0;
            let _ = sys_close(fd as u64);
            if ok {
                out.push_bytes(if st.file_type == 2 { b"D " } else { b"F " });
                out.push_bytes(label);
                out.push_bytes(b"  (");
                out.push_u64(st.size);
                out.push_bytes(b" B)\n");
            }
        }
    }
    out.flush();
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
            ls_probe_entries(b"D bin\nD etc\nD proc\nD mnt/ext4\n", ROOT_ENTRIES)
        }
        b"/bin" | b"bin" => {
            const BIN_ENTRIES: &[(&[u8], &[u8])] = &[
                (b"hello.elf", b"/bin/hello.elf\0"),
                (b"bench_syscall.elf", b"/bin/bench_syscall.elf\0"),
                (b"bench_concurrent.elf", b"/bin/bench_concurrent.elf\0"),
                (b"agent_demo.elf", b"/bin/agent_demo.elf\0"),
                (b"net_demo.elf", b"/bin/net_demo.elf\0"),
                (b"swarm_demo.elf", b"/bin/swarm_demo.elf\0"),
                (b"mmap_demo.elf", b"/bin/mmap_demo.elf\0"),
                (b"contract_demo.elf", b"/bin/contract_demo.elf\0"),
                (b"sh.elf", b"/bin/sh.elf\0"),
                (b"README.txt", b"/bin/README.txt\0"),
            ];
            ls_probe_entries(b"", BIN_ENTRIES)
        }
        b"/etc" | b"etc" => {
            const ETC_ENTRIES: &[(&[u8], &[u8])] = &[
                (b"hostname", b"/etc/hostname\0"),
                (b"motd", b"/etc/motd\0"),
            ];
            ls_probe_entries(b"", ETC_ENTRIES)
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
            ls_probe_entries(b"", PROC_ENTRIES)
        }
        b"/mnt/ext4" | b"mnt/ext4" => {
            const EXT4_ENTRIES: &[(&[u8], &[u8])] = &[
                (b"welcome.txt", b"/mnt/ext4/welcome.txt\0"),
                (b"docs/m3a-ext4.txt", b"/mnt/ext4/docs/m3a-ext4.txt\0"),
            ];
            ls_probe_entries(b"", EXT4_ENTRIES)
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
