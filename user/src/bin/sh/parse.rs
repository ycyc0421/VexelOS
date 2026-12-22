//! Command-line tokenizer, pipeline/redirection parser, and low-level I/O helpers for `/bin/sh.elf`.

use vexel_user::sys_write;

pub const MAX_LINE: usize = 512;
pub const MAX_STAGES: usize = 6;
pub const MAX_ARGS: usize = 16;
pub const MAX_PATH: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RedirOutMode {
    Trunc,
    Append,
}

#[derive(Clone, Copy)]
pub struct TokSpan {
    pub off: u16,
    pub len: u16,
}

impl TokSpan {
    pub const fn empty() -> Self {
        Self { off: 0, len: 0 }
    }
}

#[derive(Clone, Copy)]
pub struct Stage {
    pub args: [TokSpan; MAX_ARGS],
    pub argc: usize,
    pub redir_in: Option<TokSpan>,
    pub redir_out: Option<(TokSpan, RedirOutMode)>,
}

impl Stage {
    pub const fn empty() -> Self {
        Self {
            args: [TokSpan::empty(); MAX_ARGS],
            argc: 0,
            redir_in: None,
            redir_out: None,
        }
    }
}

pub struct Pipeline {
    buf: [u8; MAX_LINE],
    buf_len: usize,
    pub stages: [Stage; MAX_STAGES],
    pub stage_count: usize,
}

impl Pipeline {
    pub fn new() -> Self {
        Self {
            buf: [0; MAX_LINE],
            buf_len: 0,
            stages: [Stage::empty(); MAX_STAGES],
            stage_count: 0,
        }
    }

    pub fn span_bytes<'a>(&'a self, sp: TokSpan) -> Option<&'a [u8]> {
        let start = sp.off as usize;
        let end = start + sp.len as usize;
        self.buf.get(start..end)
    }

    pub fn arg<'a>(&'a self, stage_idx: usize, arg_idx: usize) -> Option<&'a [u8]> {
        let st = self.stages.get(stage_idx)?;
        if arg_idx >= st.argc {
            return None;
        }
        self.span_bytes(st.args[arg_idx])
    }

    pub fn redir_in<'a>(&'a self, stage_idx: usize) -> Option<&'a [u8]> {
        let st = self.stages.get(stage_idx)?;
        let sp = st.redir_in?;
        self.span_bytes(sp)
    }

    pub fn redir_out<'a>(&'a self, stage_idx: usize) -> Option<(&'a [u8], RedirOutMode)> {
        let st = self.stages.get(stage_idx)?;
        let (sp, mode) = st.redir_out?;
        Some((self.span_bytes(sp)?, mode))
    }

    /// Populates `self` as a single-stage pipeline from `src`'s already-parsed arguments starting
    /// at `start_arg`, preserving empty (`""`) and space/quote-containing arguments verbatim.
    #[inline(never)]
    pub fn populate_from_subargs(&mut self, src: &Pipeline, st_idx: usize, start_arg: usize) {
        self.buf_len = 0;
        self.stage_count = 0;
        let Some(st) = src.stages.get(st_idx) else {
            return;
        };
        if start_arg >= st.argc {
            return;
        }
        let mut cur = Stage::empty();
        let mut i = start_arg;
        while i < st.argc && cur.argc < MAX_ARGS {
            if let Some(tok) = src.arg(st_idx, i)
                && self.buf_len + tok.len() <= MAX_LINE
            {
                let off = self.buf_len;
                self.buf[off..off + tok.len()].copy_from_slice(tok);
                self.buf_len += tok.len();
                cur.args[cur.argc] = TokSpan {
                    off: off as u16,
                    len: tok.len() as u16,
                };
                cur.argc += 1;
            }
            i += 1;
        }
        if cur.argc > 0 {
            self.stages[0] = cur;
            self.stage_count = 1;
        }
    }

    fn read_word(&mut self, line: &[u8], i: &mut usize) -> Result<TokSpan, &'static str> {
        let start = self.buf_len;
        let mut had_quote = false;
        while *i < line.len() {
            let b = line[*i];
            if is_space(b) || b == b'|' || b == b'<' || b == b'>' {
                break;
            }
            if b == b'\'' || b == b'"' {
                had_quote = true;
                let quote = b;
                *i += 1;
                while *i < line.len() && line[*i] != quote {
                    if self.buf_len >= MAX_LINE {
                        return Err("command line too long");
                    }
                    self.buf[self.buf_len] = line[*i];
                    self.buf_len += 1;
                    *i += 1;
                }
                if *i < line.len() && line[*i] == quote {
                    *i += 1;
                }
            } else {
                if self.buf_len >= MAX_LINE {
                    return Err("command line too long");
                }
                self.buf[self.buf_len] = b;
                self.buf_len += 1;
                *i += 1;
            }
        }
        let len = self.buf_len - start;
        if len == 0 && !had_quote {
            return Err("unexpected token");
        }
        Ok(TokSpan {
            off: start as u16,
            len: len as u16,
        })
    }

    pub fn parse(&mut self, line: &[u8]) -> Result<usize, &'static str> {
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
            let b = line[i];
            if b == b'|' {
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
            if b == b'<' || b == b'>' {
                let is_in = b == b'<';
                let mode = if !is_in && i + 1 < line.len() && line[i + 1] == b'>' {
                    i += 2;
                    RedirOutMode::Append
                } else {
                    i += 1;
                    RedirOutMode::Trunc
                };
                while i < line.len() && is_space(line[i]) {
                    i += 1;
                }
                if i >= line.len() || matches!(line[i], b'|' | b'<' | b'>' | b'#') {
                    return Err("missing redirection target");
                }
                let target = self.read_word(line, &mut i)?;
                if target.len == 0 {
                    return Err("empty redirection target");
                }
                if is_in {
                    cur.redir_in = Some(target);
                } else {
                    cur.redir_out = Some((target, mode));
                }
                continue;
            }

            if cur.argc >= MAX_ARGS {
                return Err("too many arguments");
            }
            let tok = self.read_word(line, &mut i)?;
            cur.args[cur.argc] = tok;
            cur.argc += 1;
        }

        if cur.argc > 0 {
            if self.stage_count >= MAX_STAGES {
                return Err("too many pipeline stages");
            }
            self.stages[self.stage_count] = cur;
            self.stage_count += 1;
        } else if cur.redir_in.is_some() || cur.redir_out.is_some() {
            return Err("redirection without command");
        } else if self.stage_count > 0 {
            return Err("trailing '|'");
        }
        Ok(self.stage_count)
    }
}

#[inline]
pub fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

pub fn write_all(fd: u64, data: &[u8]) {
    let mut off = 0usize;
    while off < data.len() {
        let n = sys_write(fd, &data[off..]);
        if n <= 0 {
            break;
        }
        off += n as usize;
    }
}

/// Fixed 512 B buffered writer for multi-line built-in output (coalesces `ls` into 1-2 `SYS_WRITE`s).
pub struct BufOut {
    fd: u64,
    buf: [u8; 512],
    len: usize,
}

impl BufOut {
    pub const fn new(fd: u64) -> Self {
        Self {
            fd,
            buf: [0; 512],
            len: 0,
        }
    }

    pub fn flush(&mut self) {
        if self.len > 0 {
            write_all(self.fd, &self.buf[..self.len]);
            self.len = 0;
        }
    }

    pub fn push_bytes(&mut self, data: &[u8]) {
        if data.len() >= self.buf.len() {
            self.flush();
            write_all(self.fd, data);
            return;
        }
        if self.len + data.len() > self.buf.len() {
            self.flush();
        }
        self.buf[self.len..self.len + data.len()].copy_from_slice(data);
        self.len += data.len();
    }

    pub fn push_u64(&mut self, mut v: u64) {
        if v == 0 {
            self.push_bytes(b"0");
            return;
        }
        let mut tmp = [0u8; 20];
        let mut idx = tmp.len();
        while v > 0 {
            idx -= 1;
            tmp[idx] = b'0' + (v % 10) as u8;
            v /= 10;
        }
        self.push_bytes(&tmp[idx..]);
    }
}

pub fn write_u64(fd: u64, mut v: u64) {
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

pub fn write_i64(fd: u64, v: i64) {
    if v < 0 {
        write_all(fd, b"-");
        write_u64(fd, v.unsigned_abs());
    } else {
        write_u64(fd, v as u64);
    }
}

pub fn parse_i32(s: &[u8]) -> Option<i32> {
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

pub fn parse_u64(s: &[u8]) -> Option<u64> {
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

pub fn contains_subslice(hay: &[u8], needle: &[u8]) -> bool {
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

pub fn make_nul_path(src: &[u8], dst: &mut [u8; MAX_PATH]) -> Option<usize> {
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

pub const DOMAIN_ROOT: u8 = 0;
pub const DOMAIN_EXT4: u8 = 1;
pub const DOMAIN_PROC: u8 = 2;
pub const DOMAIN_WT: u8 = 3;

/// Lexically normalizes `raw` anchored at host root `"/"`, collapsing repeated `/`, `.`, and `..`
/// (clamped at `"/"`). Uses a 256-entry segment stack so any `<= 512 B` command-line path fits.
#[inline(never)]
pub fn normalize_root_path(raw: &[u8], out: &mut [u8; MAX_LINE]) -> usize {
    let mut segs = [(0u16, 0u16); 256];
    let mut seg_cnt = 0usize;
    let mut i = 0usize;
    let limit = raw.len().min(u16::MAX as usize);
    while i < limit {
        while i < limit && raw[i] == b'/' {
            i += 1;
        }
        if i >= limit {
            break;
        }
        let start = i;
        while i < limit && raw[i] != b'/' {
            i += 1;
        }
        let seg = &raw[start..i];
        if seg == b"." {
            continue;
        }
        if seg == b".." {
            if seg_cnt > 0 {
                seg_cnt -= 1;
            }
            continue;
        }
        if seg_cnt < segs.len() {
            segs[seg_cnt] = (start as u16, seg.len() as u16);
            seg_cnt += 1;
        }
    }

    out[0] = b'/';
    let mut pos = 1usize;
    let mut k = 0usize;
    while k < seg_cnt {
        if k > 0 {
            if pos >= out.len() {
                break;
            }
            out[pos] = b'/';
            pos += 1;
        }
        let (off, len) = segs[k];
        let seg = &raw[off as usize..(off + len) as usize];
        let copy_len = seg.len().min(out.len() - pos);
        out[pos..pos + copy_len].copy_from_slice(&seg[..copy_len]);
        pos += copy_len;
        k += 1;
    }
    pos
}

/// Classifies a root-anchored normalized path into its host VFS mount domain by exact component
/// boundaries (`/mnt/ext4`, `/proc`, `/wt`, or root InitRD).
#[inline(never)]
pub fn host_mount_domain(norm_abs_path: &[u8]) -> u8 {
    if norm_abs_path == b"/mnt/ext4" || norm_abs_path.starts_with(b"/mnt/ext4/") {
        DOMAIN_EXT4
    } else if norm_abs_path == b"/proc" || norm_abs_path.starts_with(b"/proc/") {
        DOMAIN_PROC
    } else if norm_abs_path == b"/wt" || norm_abs_path.starts_with(b"/wt/") {
        DOMAIN_WT
    } else {
        DOMAIN_ROOT
    }
}

/// Returns `true` when `src` and `dst` belong to the same host mount domain after root anchoring.
#[inline(never)]
pub fn same_host_mount_domain(src: &[u8], dst: &[u8]) -> bool {
    let mut buf = [0u8; MAX_LINE];
    let sl = normalize_root_path(src, &mut buf);
    let ds = host_mount_domain(&buf[..sl]);
    let dl = normalize_root_path(dst, &mut buf);
    ds == host_mount_domain(&buf[..dl])
}

/// Returns `true` when `src` and `dst` normalize to the exact same root-anchored path.
#[inline(never)]
pub fn same_normalized_root_path(src: &[u8], dst: &[u8]) -> bool {
    let mut ns = [0u8; MAX_LINE];
    let mut nd = [0u8; MAX_LINE];
    let sl = normalize_root_path(src, &mut ns);
    let dl = normalize_root_path(dst, &mut nd);
    &ns[..sl] == &nd[..dl]
}

pub fn resolve_bin_path(cmd: &[u8], out: &mut [u8; MAX_PATH]) -> Option<usize> {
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
