//! `/bin/vexel_brokerd.elf`：VexelOS 特权宿主机协议守护进程（锁版 `VXCR v1` 跨仓契约）。
//!
//! 核心职责：
//! - 通过 `SANDBOX_OP_OPEN_BROKER_COM2` 独占打开 `COM2 (0x2F8, IRQ 3)` 128 KiB 中断驱动双工通道；
//! - 严格逐字节实现 `VXCR v1` 40B 小端帧头 + 载荷 + 4B IEEE 802.3 CRC32：
//!   - 每次合法 HELLO 握手后双向 1-based 严格递增 `seq`（包含 `0x010F FRAME_ACK` 在内零特例豁免）；
//!   - 非零随机 `guest_boot_id`（`SYS_GETRANDOM`）握手锁定；
//!   - 单片消息绝不单独置 `STREAM_EOF`，多片大消息支持至 `524_292` B / `512` 片并逐片 `ACK_REQ` + `0x010F FRAME_ACK`（方案 A：`session_domain_id=0, payload_len=8, ack_seq:u64_le`）；
//!   - 任何魔数/版本/未知类型/CRC32/seq/boot_id/分片违规或 COM2 RX overrun (`-EIO`) 立即 Fail-Closed；
//! - 单 VM 多并发独立会话（`MAX_SESSIONS = 8`）：每个会话独立父 `Session` 账本、独立 `/wt` 工作空间分支、
//!   独立只读冻结 `/inputs` 目录与独立 `AgentDomain`，单会话 `SESSION_CANCEL` 跨核强杀进程树对其他并发会话零波及；
//! - 向子进程注入收窄能力句柄 `FD 3`（`CR_BROKER_FD=3`，仅 `READ|WRITE|STAT`）与 stdout/stderr 管道，
//!   在 `EventPoll` 循环中无阻塞双向中继 `[u32_le len][utf8_json]` (`0x0201`) 与 `0x0210/0x0211`（绝不混入 `COM1`），
//!   关域后立即推送 196B 统一二进制回执 `0x0110 RECEIPT_SNAPSHOT`（`72B ExecutionReceipt + 56B DomainCpuStats + 64B DomainQuotaSnapshot + 4B clock_khz`）与 `0x0111 SESSION_EXITED`。

#![no_std]
#![no_main]

use core::ptr;

use vexel_user::{
    CAP_EXEC, CAP_READ, CAP_STAT, CAP_WRITE, DOMAIN_CLOSE_ABORT, DOMAIN_FLAG_WORKSPACE_EXEC,
    DOMAIN_OOM_SCOPE_SESSION,
    DOMAIN_OOM_SCOPE_TOOL_SUBDOMAIN, DomainCpuStats, DomainQuotaSnapshot, EPOLL_CTL_ADD,
    EPOLL_CTL_DEL, EPOLL_CTL_MOD, EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLOUT, EpollEvent,
    ExecutionReceipt, IPC_PAIR_NONBLOCK_A, O_CREAT, O_EXEC, O_RDONLY, O_RDWR, O_TRUNC, PROT_READ,
    PROT_WRITE, UserClockInfo, WT_DISCARD_SYNC_FREE, print, print_i64, print_u64, sys_cap_derive,
    sys_close, sys_domain_close, sys_domain_create_ex, sys_domain_destroy,
    sys_domain_enter_session, sys_domain_quota_snapshot, sys_domain_set_cpu_weight,
    sys_domain_stats_v1, sys_dup2, sys_epoll_create, sys_epoll_ctl, sys_epoll_wait, sys_exit,
    sys_fexecve, sys_fork, sys_getrandom, sys_ipc_pair_ex, sys_mkdir, sys_mmap_anon, sys_munmap,
    sys_open, sys_pipe, sys_read, sys_rmdir, sys_sandbox_get_clock_info,
    sys_sandbox_open_broker_com2, sys_unlink, sys_waitpid_nohang, sys_write, sys_wt_create,
    sys_wt_discard,
};

// ============================================================================
// VXCR v1 协议常量与定长布局
// ============================================================================

const VXCR_MAGIC: u32 = 0x5658_4352; // "VXCR"
const VXCR_VERSION: u16 = 1;
const VXCR_HEADER_LEN: usize = 40;
const VXCR_CRC_LEN: usize = 4;
const VXCR_MAX_FRAME_PAYLOAD: usize = 65_536;
const VXCR_MAX_REASM_BYTES: usize = 524_292; // 4B len + 524_288B JSON
const VXCR_MAX_REASM_CHUNKS: usize = 512;
const BROKER_MAX_JSON_LEN: usize = 524_288;

const VXCR_FLAG_ACK_REQ: u32 = 1 << 0;
const VXCR_FLAG_STREAM_CHUNK: u32 = 1 << 1;
const VXCR_FLAG_STREAM_EOF: u32 = 1 << 2;
const VXCR_FLAGS_KNOWN: u32 = VXCR_FLAG_ACK_REQ | VXCR_FLAG_STREAM_CHUNK | VXCR_FLAG_STREAM_EOF;

const MSG_HELLO_REQ: u16 = 0x0100;
const MSG_HELLO_ACK: u16 = 0x0101;
const MSG_SESSION_PREPARE: u16 = 0x0102;
const MSG_SESSION_START: u16 = 0x0103;
const MSG_SESSION_STARTED: u16 = 0x0104;
const MSG_SESSION_CANCEL: u16 = 0x0105;
const MSG_SESSION_CANCEL_ACK: u16 = 0x0106;
const MSG_INPUT_FILE_PUT: u16 = 0x0108;
const MSG_INPUT_FILE_PUT_ACK: u16 = 0x0109;
const MSG_FRAME_ACK: u16 = 0x010F;
const MSG_RECEIPT_SNAPSHOT: u16 = 0x0110;
const MSG_SESSION_EXITED: u16 = 0x0111;
const MSG_SESSION_DESTROY: u16 = 0x0112;
const MSG_DESTROY_CONFIRMED: u16 = 0x0113;
const MSG_SESSION_QUERY: u16 = 0x0114;
const MSG_QUERY_ACK: u16 = 0x0115;

const MSG_BROKER_IPC: u16 = 0x0201;
const MSG_STDOUT_CHUNK: u16 = 0x0210;
const MSG_STDERR_CHUNK: u16 = 0x0211;

const MAX_SESSIONS: usize = 8;
const MIN_SESSION_QUOTA_PAGES: u32 = 16;
const MAX_SESSION_QUOTA_PAGES: u32 = 32_768;
const DEFAULT_SESSION_QUOTA_PAGES: u32 = 4096;
const MAX_INPUT_FILES: usize = 16;
const MAX_INPUT_DIRS: usize = 32;
const MAX_ARGS: usize = 12;
const MAX_ENVS: usize = 10;
const DESTROYED_HISTORY_CAP: usize = 16;

const RECEIPT_FLAG_ABORTED: u32 = 1 << 1;
const ENOENT: i64 = -2;
const EAGAIN: i64 = -11;
const EEXIST: i64 = -17;

// Arena 分区尺寸（经 sys_mmap_anon 按需分配，零静态 .bss 膨胀、零 16 KiB 栈溢）
const COM2_RX_ACC_CAP: usize = 131_072; // 128 KiB
const COM2_TX_FRAME_CAP: usize = 73_728; // 72 KiB (>= 40 + 65536 + 4)
const REASM_BUF_CAP: usize = 532_480; // 520 KiB (>= 524_292)
const IPC_BUF_CAP: usize = 532_480; // 520 KiB (>= 4 + 524_288)
const SINGLE_FRAME_CAP: usize = VXCR_MAX_FRAME_PAYLOAD; // 64 KiB 独立单帧缓冲，不复用 vm_reasm_ptr
const DEFERRED_MSG_SLOTS: usize = 16;
const DEFERRED_DATA_CAP: usize = REASM_BUF_CAP + SINGLE_FRAME_CAP; // 584 KiB 延迟分发区

// Epoll user_data 编码：高 32 位为 kind，低 32 位为 slot_idx
const EV_KIND_COM2: u64 = 1;
const EV_KIND_BROKER_IPC: u64 = 2;
const EV_KIND_STDOUT: u64 = 3;
const EV_KIND_STDERR: u64 = 4;
const COM2_SLOT: usize = u32::MAX as usize;
const SESSION_KINDS: [u64; 3] = [EV_KIND_BROKER_IPC, EV_KIND_STDOUT, EV_KIND_STDERR];
const MAX_EVENTS: usize = 1 + MAX_SESSIONS * SESSION_KINDS.len();

#[inline]
const fn encode_ev(kind: u64, slot: usize) -> u64 {
    (kind << 32) | (slot as u64)
}

#[inline]
const fn decode_ev(data: u64) -> (u64, usize) {
    (data >> 32, (data & 0xFFFF_FFFF) as usize)
}

// ============================================================================
// IEEE 802.3 CRC32 (0xEDB88320) & 纯 Rust SHA-256
// ============================================================================

fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc ^= b as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
    }
    crc
}

fn crc32_ieee_parts(hdr: &[u8], payload: &[u8]) -> u32 {
    let c = crc32_update(0xFFFF_FFFF, hdr);
    crc32_update(c, payload) ^ 0xFFFF_FFFF
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    let mut i = 0;
    while i < 16 {
        let o = i * 4;
        w[i] = u32::from_be_bytes([block[o], block[o + 1], block[o + 2], block[o + 3]]);
        i += 1;
    }
    while i < 64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
        i += 1;
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    let mut j = 0;
    while j < 64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[j])
            .wrapping_add(w[j]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
        j += 1;
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

#[inline(never)]
fn sha256_digest(data: &[u8]) -> [u8; 32] {
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut off = 0usize;
    while off + 64 <= data.len() {
        let mut blk = [0u8; 64];
        blk.copy_from_slice(&data[off..off + 64]);
        sha256_compress(&mut state, &blk);
        off += 64;
    }
    let rem = data.len() - off;
    let mut pad = [0u8; 128];
    pad[..rem].copy_from_slice(&data[off..]);
    pad[rem] = 0x80;
    let total_bits = (data.len() as u64) * 8;
    let blocks = if rem + 9 <= 64 { 1 } else { 2 };
    let len_pos = blocks * 64 - 8;
    pad[len_pos..len_pos + 8].copy_from_slice(&total_bits.to_be_bytes());
    let mut b0 = [0u8; 64];
    b0.copy_from_slice(&pad[0..64]);
    sha256_compress(&mut state, &b0);
    if blocks == 2 {
        let mut b1 = [0u8; 64];
        b1.copy_from_slice(&pad[64..128]);
        sha256_compress(&mut state, &b1);
    }
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&state[i].to_be_bytes());
        i += 1;
    }
    out
}

// ============================================================================
// 轻量零分配缓冲构造器与极简 JSON 解析辅助（无浮点、无堆分配）
// ============================================================================

struct BufWriter<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl<'a> BufWriter<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, len: 0 }
    }

    fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    fn push_bytes(&mut self, s: &[u8]) {
        let rem = self.buf.len().saturating_sub(self.len);
        let n = s.len().min(rem);
        self.buf[self.len..self.len + n].copy_from_slice(&s[..n]);
        self.len += n;
    }

    fn push_byte(&mut self, b: u8) {
        if self.len < self.buf.len() {
            self.buf[self.len] = b;
            self.len += 1;
        }
    }

    fn push_u64(&mut self, mut v: u64) {
        if v == 0 {
            self.push_byte(b'0');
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

    fn push_i64(&mut self, v: i64) {
        if v < 0 {
            self.push_byte(b'-');
            self.push_u64(v.unsigned_abs());
        } else {
            self.push_u64(v as u64);
        }
    }

    fn push_hex64(&mut self, v: u64) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut tmp = [0u8; 16];
        let mut i = 0;
        while i < 16 {
            tmp[i] = HEX[((v >> ((15 - i) * 4)) & 0xF) as usize];
            i += 1;
        }
        self.push_bytes(&tmp);
    }

    fn push_bool(&mut self, b: bool) {
        self.push_bytes(if b { b"true" } else { b"false" });
    }
}

fn find_json_key(json: &[u8], key: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    let n = json.len();
    while i < n {
        if json[i] == b'"' {
            let start = i + 1;
            let mut end = start;
            while end < n {
                if json[end] == b'\\' {
                    end += 2;
                    continue;
                }
                if json[end] == b'"' {
                    break;
                }
                end += 1;
            }
            if end >= n {
                return None;
            }
            let slice = &json[start..end];
            let mut j = end + 1;
            while j < n && matches!(json[j], b' ' | b'\t' | b'\r' | b'\n') {
                j += 1;
            }
            if j < n && json[j] == b':' {
                j += 1;
                while j < n && matches!(json[j], b' ' | b'\t' | b'\r' | b'\n') {
                    j += 1;
                }
                if slice == key {
                    return Some(j);
                }
            }
            i = end + 1;
        } else {
            i += 1;
        }
    }
    None
}

fn json_get_u64(json: &[u8], key: &[u8]) -> Option<u64> {
    let mut pos = find_json_key(json, key)?;
    let mut val = 0u64;
    let mut digits = 0usize;
    while pos < json.len() && json[pos].is_ascii_digit() {
        val = val
            .checked_mul(10)?
            .checked_add((json[pos] - b'0') as u64)?;
        pos += 1;
        digits += 1;
    }
    if digits > 0 { Some(val) } else { None }
}

// Missing and zero quotas request defaults. A malformed or overflowing value
// must never fall back to a different budget or be parsed as a numeric prefix.
fn quota_pages(json: &[u8], key: &[u8]) -> Option<u32> {
    let Some(start) = find_json_key(json, key) else {
        return Some(0);
    };
    let rest = &json[start..];
    let end = rest.iter().position(|&b| matches!(b, b',' | b'}'))?;
    let digits = rest[..end].trim_ascii_end();
    if digits.is_empty() || (digits.len() > 1 && digits[0] == b'0')
        || !digits.iter().all(u8::is_ascii_digit)
        || find_json_key(&rest[end..], key).is_some()
    {
        return None;
    }
    core::str::from_utf8(digits).ok()?.parse().ok()
}

fn session_quotas(payload: &[u8]) -> Option<(u32, u32)> {
    let session = match quota_pages(payload, b"session_quota_pages")? {
        0 => DEFAULT_SESSION_QUOTA_PAGES,
        pages @ MIN_SESSION_QUOTA_PAGES..=MAX_SESSION_QUOTA_PAGES => pages,
        _ => return None,
    };
    let tool = quota_pages(payload, b"tool_quota_pages")?;
    (tool <= session).then_some((session, tool))
}

// Only a unique top-level boolean may grant execution. Skip strings and
// nested extension values without allocating or recursing on the user stack.
fn workspace_exec_policy(payload: &[u8]) -> Option<bool> {
    let object = payload.trim_ascii().strip_prefix(b"{")?.strip_suffix(b"}")?;
    let mut rest = object.trim_ascii_start();
    let mut policy = None;
    let mut escaped_key = false;
    while !rest.is_empty() {
        let (_, end) = json_parse_string_at(rest, 0, &mut [])?;
        let key = &rest[1..end - 1];
        escaped_key |= key.contains(&b'\\');
        rest = rest[end..].trim_ascii_start().strip_prefix(b":")?.trim_ascii_start();
        let mut pos = 0;
        let mut depth = 0usize;
        while pos < rest.len() {
            match rest[pos] {
                b'"' => {
                    (_, pos) = json_parse_string_at(rest, pos, &mut [])?;
                    continue;
                }
                b'[' | b'{' => depth += 1,
                b']' | b'}' => depth = depth.checked_sub(1)?,
                b',' if depth == 0 => break,
                _ => {}
            }
            pos += 1;
        }
        if depth != 0 || pos == 0 {
            return None;
        }
        if key == b"workspace_exec" {
            if policy.is_some() {
                return None;
            }
            policy = Some(match rest[..pos].trim_ascii_end() {
                b"true" => true,
                b"false" => false,
                _ => return None,
            });
        }
        if pos == rest.len() {
            break;
        }
        rest = rest[pos + 1..].trim_ascii_start();
        if rest.is_empty() {
            return None;
        }
    }
    // The v1 parser does not decode Unicode escapes in keys. Avoid aliases.
    let enabled = policy.unwrap_or(false);
    (!enabled || !escaped_key).then_some(enabled)
}

fn json_parse_string_at(json: &[u8], start_quote: usize, out: &mut [u8]) -> Option<(usize, usize)> {
    if start_quote >= json.len() || json[start_quote] != b'"' {
        return None;
    }
    let mut i = start_quote + 1;
    let mut out_len = 0usize;
    while i < json.len() {
        let c = json[i];
        if c == b'"' {
            return Some((out_len, i + 1));
        }
        if c == b'\\' {
            i += 1;
            if i >= json.len() {
                return None;
            }
            let esc = match json[i] {
                b'"' => b'"',
                b'\\' => b'\\',
                b'/' => b'/',
                b'n' => b'\n',
                b'r' => b'\r',
                b't' => b'\t',
                other => other,
            };
            if out_len < out.len() {
                out[out_len] = esc;
                out_len += 1;
            }
            i += 1;
        } else {
            if out_len < out.len() {
                out[out_len] = c;
                out_len += 1;
            }
            i += 1;
        }
    }
    None
}

fn json_get_str(json: &[u8], key: &[u8], out: &mut [u8]) -> Option<usize> {
    let pos = find_json_key(json, key)?;
    let (len, _) = json_parse_string_at(json, pos, out)?;
    Some(len)
}

fn json_get_str_array<const N: usize, const S: usize>(
    json: &[u8],
    key: &[u8],
    items: &mut [[u8; S]; N],
    lens: &mut [usize; N],
) -> usize {
    let Some(mut pos) = find_json_key(json, key) else {
        return 0;
    };
    if pos >= json.len() || json[pos] != b'[' {
        return 0;
    }
    pos += 1;
    let mut count = 0usize;
    while pos < json.len() && count < N {
        while pos < json.len() && matches!(json[pos], b' ' | b'\t' | b'\r' | b'\n' | b',') {
            pos += 1;
        }
        if pos >= json.len() || json[pos] == b']' {
            break;
        }
        if json[pos] != b'"' {
            break;
        }
        let Some((slen, next_pos)) = json_parse_string_at(json, pos, &mut items[count][..S - 1])
        else {
            break;
        };
        items[count][slen] = 0;
        lens[count] = slen;
        count += 1;
        pos = next_pos;
    }
    count
}

fn oom_scope_str(code: u32) -> &'static [u8] {
    match code {
        DOMAIN_OOM_SCOPE_TOOL_SUBDOMAIN => b"tool_subdomain",
        DOMAIN_OOM_SCOPE_SESSION => b"session",
        _ => b"none",
    }
}

// Only the payload length varies within a fresh HELLO header.
fn hello_prefix(bytes: &[u8]) -> bool {
    let mut header = [0u8; VXCR_HEADER_LEN];
    header[..4].copy_from_slice(&VXCR_MAGIC.to_le_bytes());
    header[4..6].copy_from_slice(&VXCR_VERSION.to_le_bytes());
    header[6..8].copy_from_slice(&MSG_HELLO_REQ.to_le_bytes());
    header[32..40].copy_from_slice(&1u64.to_le_bytes());
    bytes.iter().zip(header).enumerate().all(|(i, (&actual, expected))| {
        (12..16).contains(&i) || actual == expected
    })
}

// None means incomplete. Length and CRC must both pass before resynchronizing.
fn frame_crc_valid(bytes: &[u8]) -> Option<bool> {
    let header = bytes.get(..VXCR_HEADER_LEN)?;
    let len = u32::from_le_bytes(header[12..16].try_into().ok()?) as usize;
    if len > VXCR_MAX_FRAME_PAYLOAD {
        return Some(false);
    }
    let end = VXCR_HEADER_LEN + len;
    let crc = u32::from_le_bytes(bytes.get(end..end + VXCR_CRC_LEN)?.try_into().ok()?);
    Some(crc32_ieee_parts(header, &bytes[VXCR_HEADER_LEN..end]) == crc)
}

fn is_known_msg_type(mt: u16) -> bool {
    matches!(
        mt,
        MSG_HELLO_REQ
            | MSG_HELLO_ACK
            | MSG_SESSION_PREPARE
            | MSG_SESSION_START
            | MSG_SESSION_STARTED
            | MSG_SESSION_CANCEL
            | MSG_SESSION_CANCEL_ACK
            | MSG_INPUT_FILE_PUT
            | MSG_INPUT_FILE_PUT_ACK
            | MSG_FRAME_ACK
            | MSG_RECEIPT_SNAPSHOT
            | MSG_SESSION_EXITED
            | MSG_SESSION_DESTROY
            | MSG_DESTROY_CONFIRMED
            | MSG_SESSION_QUERY
            | MSG_QUERY_ACK
            | MSG_BROKER_IPC
            | MSG_STDOUT_CHUNK
            | MSG_STDERR_CHUNK
    )
}

fn is_data_plane_msg(mt: u16) -> bool {
    (mt & 0xFF00) == 0x0200
}

// ============================================================================
// 会话槽位与按需映射的工作区 Arena
// ============================================================================

#[derive(Clone, Copy, PartialEq, Eq)]
enum SessionState {
    Empty,
    Prepared,
    Running,
    Stopped,
}

#[derive(Clone, Copy)]
struct SessionSlot {
    state: SessionState,
    domain_id: u64,
    wt_id: u64,
    child_pid: i64,
    fd_broker: i64,
    fd_stdout: i64,
    fd_stderr: i64,
    broker_epoll_out: bool,
    fd_rr_cursor: usize,
    readable: [bool; SESSION_KINDS.len()],
    broker_writable: bool,
    inputs_frozen: bool,
    workspace_exec: bool,

    inputs_dir: [u8; 64],
    inputs_dir_len: usize,
    input_files: [[u8; 160]; MAX_INPUT_FILES],
    input_file_lens: [usize; MAX_INPUT_FILES],
    input_file_count: usize,
    input_dirs: [[u8; 160]; MAX_INPUT_DIRS],
    input_dir_lens: [usize; MAX_INPUT_DIRS],
    input_dir_count: usize,

    bin_path: [u8; 128],
    bin_path_len: usize,
    argv_bufs: [[u8; 96]; MAX_ARGS],
    argv_lens: [usize; MAX_ARGS],
    argc: usize,
    env_bufs: [[u8; 96]; MAX_ENVS],
    env_lens: [usize; MAX_ENVS],
    envc: usize,

    // 指向 Arena 切片（按需缺页）
    ipc_rx_ptr: *mut u8,
    ipc_rx_len: usize,
    ipc_tx_ptr: *mut u8,
    ipc_tx_off: usize,
    ipc_tx_len: usize,

    // 分片重组状态（禁止同会话并发交错多流）
    reasm_active: bool,
    reasm_msg_type: u16,
    reasm_chunks: usize,
    reasm_ptr: *mut u8,
    reasm_len: usize,

    // 冻结回执快照与延迟收尾状态
    has_receipt: bool,
    finalize_pending: bool,
    finalize_abort: bool,
    domain_closed: bool,
    has_reaped_exit: bool,
    reaped_exit_status: i32,
    domain_destroyed: bool,
    receipt: ExecutionReceipt,
    cpu_stats: DomainCpuStats,
    quota_snap: DomainQuotaSnapshot,
}

impl SessionSlot {
    fn reset_reassembly(&mut self) {
        self.reasm_active = false;
        self.reasm_msg_type = 0;
        self.reasm_chunks = 0;
        self.reasm_len = 0;
    }

    fn reset_runtime(&mut self) {
        self.state = SessionState::Empty;
        self.domain_id = 0;
        self.wt_id = 0;
        self.child_pid = -1;
        self.fd_broker = -1;
        self.fd_stdout = -1;
        self.fd_stderr = -1;
        self.broker_epoll_out = false;
        self.fd_rr_cursor = 0;
        self.readable = [false; SESSION_KINDS.len()];
        self.broker_writable = false;
        self.inputs_frozen = false;
        self.workspace_exec = false;
        self.inputs_dir_len = 0;
        self.input_file_count = 0;
        self.input_dir_count = 0;
        self.bin_path_len = 0;
        self.argc = 0;
        self.envc = 0;
        self.ipc_rx_len = 0;
        self.ipc_tx_off = 0;
        self.ipc_tx_len = 0;
        self.reset_reassembly();
        self.has_receipt = false;
        self.finalize_pending = false;
        self.finalize_abort = false;
        self.domain_closed = false;
        self.has_reaped_exit = false;
        self.reaped_exit_status = 0;
        self.domain_destroyed = false;
        self.receipt = ExecutionReceipt::default();
        self.cpu_stats = DomainCpuStats::default();
        self.quota_snap = DomainQuotaSnapshot::default();
    }
}

#[derive(Clone, Copy)]
struct DestroyedRecord {
    domain_id: u64,
    used_pages_after: u32,
    sandbox_destroyed: bool,
}

#[derive(Clone, Copy)]
struct DeferredMsg {
    msg_type: u16,
    session_domain_id: u64,
    off: usize,
    len: usize,
}

struct BrokerDaemon {
    com2_fd: u64,
    epfd: u64,
    com2_epfd: u64,
    self_va: u64,
    self_len: u64,
    arena_va: u64,
    arena_len: u64,

    boot_id: u64,
    clock_khz: u64,
    clock_calibrated: bool,
    connection_epoch: u64,
    protocol_failed: bool,
    in_send_ack_wait: bool,

    tx_seq: u64,
    rx_expected_seq: u64,
    last_rx_ack_seq: u64,
    // 数据面轮转游标；控制面仍在每轮 epoll 的第一阶段处理。
    tx_rr_cursor: usize,

    // Arena pointers
    com2_rx_ptr: *mut u8,
    com2_rx_len: usize,
    idle_rx_len: usize,
    com2_tx_ptr: *mut u8,
    vm_reasm_ptr: *mut u8,
    vm_reasm_active: bool,
    vm_reasm_msg_type: u16,
    vm_reasm_chunks: usize,
    vm_reasm_len: usize,
    single_frame_ptr: *mut u8,
    deferred_data_ptr: *mut u8,
    deferred_data_len: usize,
    deferred_msgs: [DeferredMsg; DEFERRED_MSG_SLOTS],
    deferred_count: usize,

    // 已销毁会话环形历史表（供重复 SESSION_DESTROY 精确幂等重放真实测量结果）
    destroyed_history: [DestroyedRecord; DESTROYED_HISTORY_CAP],
    destroyed_next: usize,

    sessions: [SessionSlot; MAX_SESSIONS],
}

fn write_all_raw(fd: u64, mut data: &[u8]) -> bool {
    while !data.is_empty() {
        let n = sys_write(fd, data);
        if n <= 0 {
            return false;
        }
        data = &data[n as usize..];
    }
    true
}

impl BrokerDaemon {
    /// 直接在已 `mmap` 的内存上原地初始化 `BrokerDaemon`（绝不在 16 KiB 用户栈上构造 20+ KiB 结构体）。
    fn init_in_place(
        dst: *mut Self,
        self_va: u64,
        self_len: u64,
        com2_fd: u64,
        epfd: u64,
        com2_epfd: u64,
    ) -> bool {
        let per_slot_bytes = REASM_BUF_CAP + IPC_BUF_CAP * 2;
        let total_bytes = COM2_RX_ACC_CAP
            + COM2_TX_FRAME_CAP
            + REASM_BUF_CAP
            + SINGLE_FRAME_CAP
            + DEFERRED_DATA_CAP
            + per_slot_bytes * MAX_SESSIONS;
        let aligned = (total_bytes + 4095) & !4095;
        let va = sys_mmap_anon(0, aligned as u64, PROT_READ | PROT_WRITE);
        if va <= 0 {
            return false;
        }
        unsafe {
            ptr::write_bytes(dst, 0, 1);
            let d = &mut *dst;
            let base = va as *mut u8;
            let mut off = 0usize;
            d.com2_fd = com2_fd;
            d.epfd = epfd;
            d.com2_epfd = com2_epfd;
            d.self_va = self_va;
            d.self_len = self_len;
            d.arena_va = va as u64;
            d.arena_len = aligned as u64;
            d.com2_rx_ptr = base.add(off);
            off += COM2_RX_ACC_CAP;
            d.com2_tx_ptr = base.add(off);
            off += COM2_TX_FRAME_CAP;
            d.vm_reasm_ptr = base.add(off);
            off += REASM_BUF_CAP;
            d.single_frame_ptr = base.add(off);
            off += SINGLE_FRAME_CAP;
            d.deferred_data_ptr = base.add(off);
            off += DEFERRED_DATA_CAP;

            let mut i = 0;
            while i < MAX_SESSIONS {
                d.sessions[i].reset_runtime();
                d.sessions[i].reasm_ptr = base.add(off);
                off += REASM_BUF_CAP;
                d.sessions[i].ipc_rx_ptr = base.add(off);
                off += IPC_BUF_CAP;
                d.sessions[i].ipc_tx_ptr = base.add(off);
                off += IPC_BUF_CAP;
                i += 1;
            }

            // 生成非零 64-bit guest_boot_id
            let mut rnd = [0u8; 8];
            let _ = sys_getrandom(&mut rnd, 0);
            let mut boot_id = u64::from_le_bytes(rnd);
            if boot_id == 0 {
                boot_id = 1;
            }

            let mut clk = UserClockInfo::default();
            let _ = sys_sandbox_get_clock_info(&mut clk);
            d.boot_id = boot_id;
            d.clock_khz = if clk.clock_khz > 0 { clk.clock_khz } else { 1_000_000 };
            d.clock_calibrated = clk.calibrated != 0;
            d.tx_seq = 1;
            d.rx_expected_seq = 1;
            d.tx_rr_cursor = 0;
        }
        true
    }

    fn record_destroyed(&mut self, domain_id: u64, used_pages_after: u32, sandbox_destroyed: bool) {
        let slot = self.destroyed_next % DESTROYED_HISTORY_CAP;
        self.destroyed_history[slot] = DestroyedRecord {
            domain_id,
            used_pages_after,
            sandbox_destroyed,
        };
        self.destroyed_next = (slot + 1) % DESTROYED_HISTORY_CAP;
    }

    fn find_destroyed(&self, domain_id: u64) -> Option<DestroyedRecord> {
        if domain_id == 0 {
            return None;
        }
        let mut i = 0;
        while i < DESTROYED_HISTORY_CAP {
            if self.destroyed_history[i].domain_id == domain_id {
                return Some(self.destroyed_history[i]);
            }
            i += 1;
        }
        None
    }

    fn find_slot_by_domain(&self, domain_id: u64) -> Option<usize> {
        let mut i = 0;
        while i < MAX_SESSIONS {
            if self.sessions[i].state != SessionState::Empty
                && self.sessions[i].domain_id == domain_id
            {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    fn alloc_slot(&self) -> Option<usize> {
        let mut i = 0;
        while i < MAX_SESSIONS {
            if self.sessions[i].state == SessionState::Empty {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    fn enter_fail_closed(&mut self, reason: &str) {
        if self.protocol_failed {
            return;
        }
        self.protocol_failed = true;
        print("[vexel_brokerd] FAIL-CLOSED: ");
        print(reason);
        print("\n");
        let mut i = 0;
        while i < MAX_SESSIONS {
            if self.sessions[i].state == SessionState::Running {
                let dom = self.sessions[i].domain_id;
                let _ = sys_domain_close(dom, DOMAIN_CLOSE_ABORT, None);
                self.close_session_fds(i);
                self.sessions[i].state = SessionState::Stopped;
            }
            i += 1;
        }
    }

    /// 发送单帧（严格分配 1-based 递增 seq，覆盖 header[0..40]+payload 的 IEEE CRC32）。
    #[inline(never)]
    fn send_single_frame(
        &mut self,
        msg_type: u16,
        flags: u32,
        session_domain_id: u64,
        payload: &[u8],
    ) -> Option<u64> {
        if payload.len() > VXCR_MAX_FRAME_PAYLOAD {
            return None;
        }
        let seq = self.tx_seq;
        self.tx_seq = self.tx_seq.wrapping_add(1);

        let tx_buf = unsafe { core::slice::from_raw_parts_mut(self.com2_tx_ptr, COM2_TX_FRAME_CAP) };
        tx_buf[0..4].copy_from_slice(&VXCR_MAGIC.to_le_bytes());
        tx_buf[4..6].copy_from_slice(&VXCR_VERSION.to_le_bytes());
        tx_buf[6..8].copy_from_slice(&msg_type.to_le_bytes());
        tx_buf[8..12].copy_from_slice(&flags.to_le_bytes());
        tx_buf[12..16].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        tx_buf[16..24].copy_from_slice(&self.boot_id.to_le_bytes());
        tx_buf[24..32].copy_from_slice(&session_domain_id.to_le_bytes());
        tx_buf[32..40].copy_from_slice(&seq.to_le_bytes());
        tx_buf[40..40 + payload.len()].copy_from_slice(payload);
        let crc = crc32_ieee_parts(&tx_buf[0..40], payload);
        tx_buf[40 + payload.len()..44 + payload.len()].copy_from_slice(&crc.to_le_bytes());

        if !write_all_raw(self.com2_fd, &tx_buf[..44 + payload.len()]) {
            self.enter_fail_closed("com2 write failed");
            return None;
        }
        Some(seq)
    }

    /// 锁版方案 A：`0x010F FRAME_ACK`（`session_domain_id=0, flags=0, payload_len=8, ack_seq:u64_le`，自身占用下一个 tx_seq）。
    fn send_frame_ack(&mut self, ack_seq: u64) {
        let payload = ack_seq.to_le_bytes();
        let _ = self.send_single_frame(MSG_FRAME_ACK, 0, 0, &payload);
    }

    /// 发送逻辑消息：<= 64 KiB 单片直发（不置 STREAM_CHUNK/STREAM_EOF），> 64 KiB 逐片带 ACK_REQ 发送并等待对端 FRAME_ACK。
    #[inline(never)]
    fn send_message(&mut self, msg_type: u16, session_domain_id: u64, payload: &[u8]) {
        if self.protocol_failed {
            return;
        }
        if payload.len() <= VXCR_MAX_FRAME_PAYLOAD {
            let _ = self.send_single_frame(msg_type, 0, session_domain_id, payload);
            return;
        }
        let mut off = 0usize;
        while off < payload.len() && !self.protocol_failed {
            let end = (off + VXCR_MAX_FRAME_PAYLOAD).min(payload.len());
            let is_last = end == payload.len();
            let mut flags = VXCR_FLAG_STREAM_CHUNK | VXCR_FLAG_ACK_REQ;
            if is_last {
                flags |= VXCR_FLAG_STREAM_EOF;
            }
            let Some(chunk_seq) =
                self.send_single_frame(msg_type, flags, session_domain_id, &payload[off..end])
            else {
                return;
            };
            // 等待对端 0x010F FRAME_ACK(ack_seq >= chunk_seq)：
            // 使用仅注册 com2_fd 的专用 com2_epfd，彻底杜绝并发会话水平触发 FD 0ms 惊群唤醒打满 spin 或饿死 COM2；
            // 等待期间仅实时处理 FRAME_ACK，其余完整逻辑消息暂存至 deferred 队列待外层循环分发。
            let mut spin = 0u32;
            let epoch = self.connection_epoch;
            self.in_send_ack_wait = true;
            while !self.protocol_failed && self.last_rx_ack_seq < chunk_seq {
                let ack_before = self.last_rx_ack_seq;
                let mut evs = [EpollEvent::default(); 2];
                let n = sys_epoll_wait(self.com2_epfd, &mut evs, 20);
                if n == 0 {
                    self.note_rx_idle();
                }
                if n > 0 {
                    let mut k = 0usize;
                    while k < n as usize && !self.protocol_failed {
                        let (kind, _) = decode_ev(evs[k].data);
                        if kind == EV_KIND_COM2 {
                            if (evs[k].events & EPOLLERR) != 0 {
                                self.in_send_ack_wait = false;
                                self.enter_fail_closed("COM2 EPOLLERR waiting for FRAME_ACK");
                                return;
                            }
                            if (evs[k].events & EPOLLIN) != 0 {
                                self.on_com2_readable();
                                if self.connection_epoch != epoch {
                                    // The new peer never saw the old stream's first chunk.
                                    self.in_send_ack_wait = false;
                                    return;
                                }
                            }
                        }
                        k += 1;
                    }
                }
                if self.last_rx_ack_seq == ack_before {
                    spin += 1;
                    if spin > 1000 {
                        self.in_send_ack_wait = false;
                        self.enter_fail_closed("timeout waiting for host FRAME_ACK");
                        return;
                    }
                } else {
                    spin = 0;
                }
            }
            self.in_send_ack_wait = false;
            off = end;
        }
    }

    fn close_session_fds(&mut self, idx: usize) {
        let s = &mut self.sessions[idx];
        if s.fd_broker >= 0 {
            let _ = sys_epoll_ctl(self.epfd, EPOLL_CTL_DEL, s.fd_broker as u64, 0, 0);
            let _ = sys_close(s.fd_broker as u64);
            s.fd_broker = -1;
            s.broker_epoll_out = false;
        }
        if s.fd_stdout >= 0 {
            let _ = sys_epoll_ctl(self.epfd, EPOLL_CTL_DEL, s.fd_stdout as u64, 0, 0);
            let _ = sys_close(s.fd_stdout as u64);
            s.fd_stdout = -1;
        }
        if s.fd_stderr >= 0 {
            let _ = sys_epoll_ctl(self.epfd, EPOLL_CTL_DEL, s.fd_stderr as u64, 0, 0);
            let _ = sys_close(s.fd_stderr as u64);
            s.fd_stderr = -1;
        }
    }

    fn update_broker_epoll(&mut self, idx: usize) {
        let fd = self.sessions[idx].fd_broker;
        if fd < 0 {
            return;
        }
        let want_out = self.sessions[idx].ipc_tx_off < self.sessions[idx].ipc_tx_len;
        if want_out != self.sessions[idx].broker_epoll_out {
            let mask = if want_out { EPOLLIN | EPOLLOUT } else { EPOLLIN };
            let _ = sys_epoll_ctl(
                self.epfd,
                EPOLL_CTL_MOD,
                fd as u64,
                mask,
                encode_ev(EV_KIND_BROKER_IPC, idx),
            );
            self.sessions[idx].broker_epoll_out = want_out;
        }
    }

    fn flush_session_ipc_tx(&mut self, idx: usize) {
        let fd = self.sessions[idx].fd_broker;
        if fd < 0 {
            return;
        }
        while self.sessions[idx].ipc_tx_off < self.sessions[idx].ipc_tx_len {
            let off = self.sessions[idx].ipc_tx_off;
            let len = self.sessions[idx].ipc_tx_len;
            let chunk_len = (len - off).min(1024);
            let slice = unsafe {
                core::slice::from_raw_parts(self.sessions[idx].ipc_tx_ptr.add(off), chunk_len)
            };
            let n = sys_write(fd as u64, slice);
            if n < 0 {
                if n != EAGAIN {
                    // 对端已关闭或出错：关闭本槽位 fd_broker 并丢弃未发缓冲，绝不拖累其他会话
                    let _ = sys_epoll_ctl(self.epfd, EPOLL_CTL_DEL, fd as u64, 0, 0);
                    let _ = sys_close(fd as u64);
                    self.sessions[idx].fd_broker = -1;
                    self.sessions[idx].broker_epoll_out = false;
                    self.sessions[idx].ipc_tx_off = 0;
                    self.sessions[idx].ipc_tx_len = 0;
                    return;
                }
                break;
            }
            if n == 0 {
                break;
            }
            self.sessions[idx].ipc_tx_off += n as usize;
            if (n as usize) < chunk_len {
                break;
            }
        }
        if self.sessions[idx].ipc_tx_off >= self.sessions[idx].ipc_tx_len {
            self.sessions[idx].ipc_tx_off = 0;
            self.sessions[idx].ipc_tx_len = 0;
        }
        self.update_broker_epoll(idx);
    }

    fn drain_pipe_to_host(&mut self, idx: usize, is_stderr: bool) -> bool {
        let fd = if is_stderr {
            self.sessions[idx].fd_stderr
        } else {
            self.sessions[idx].fd_stdout
        };
        if fd < 0 {
            return false;
        }
        let dom_id = self.sessions[idx].domain_id;
        let msg_type = if is_stderr {
            MSG_STDERR_CHUNK
        } else {
            MSG_STDOUT_CHUNK
        };
        let mut buf = [0u8; 1024];
        let n = sys_read(fd as u64, &mut buf);
        if n > 0 {
            self.send_message(msg_type, dom_id, &buf[..n as usize]);
            true
        } else {
            // EOF 或错误：摘除该管道 FD
            let _ = sys_epoll_ctl(self.epfd, EPOLL_CTL_DEL, fd as u64, 0, 0);
            let _ = sys_close(fd as u64);
            if is_stderr {
                self.sessions[idx].fd_stderr = -1;
            } else {
                self.sessions[idx].fd_stdout = -1;
            }
            false
        }
    }

    fn on_broker_ipc_readable(&mut self, idx: usize, isolate_on_err: bool) -> bool {
        let fd = self.sessions[idx].fd_broker;
        if fd < 0 {
            return false;
        }
        let dom_id = self.sessions[idx].domain_id;
        let mut tmp = [0u8; 1024];
        let n = sys_read(fd as u64, &mut tmp);
        if n < 0 {
            if n == EAGAIN {
                return false;
            }
            let _ = sys_epoll_ctl(self.epfd, EPOLL_CTL_DEL, fd as u64, 0, 0);
            let _ = sys_close(fd as u64);
            self.sessions[idx].fd_broker = -1;
            self.sessions[idx].broker_epoll_out = false;
            return false;
        }
        if n == 0 {
            let _ = sys_epoll_ctl(self.epfd, EPOLL_CTL_DEL, fd as u64, 0, 0);
            let _ = sys_close(fd as u64);
            self.sessions[idx].fd_broker = -1;
            self.sessions[idx].broker_epoll_out = false;
            return false;
        }
        let cur_len = self.sessions[idx].ipc_rx_len;
        let add = n as usize;
        if cur_len + add > IPC_BUF_CAP {
            if isolate_on_err {
                // 单会话沙箱违规仅隔离终止该槽位，严禁触发全局 enter_fail_closed 造成跨租户 DoS
                print("[vexel_brokerd] isolating session due to broker_fd rx overflow dom=");
                print_u64(dom_id);
                print("\n");
                let _ = self.finalize_session(idx, true, None);
            } else {
                let _ = sys_epoll_ctl(self.epfd, EPOLL_CTL_DEL, fd as u64, 0, 0);
                let _ = sys_close(fd as u64);
                self.sessions[idx].fd_broker = -1;
                self.sessions[idx].broker_epoll_out = false;
            }
            return false;
        }
        unsafe {
            ptr::copy_nonoverlapping(tmp.as_ptr(), self.sessions[idx].ipc_rx_ptr.add(cur_len), add);
        }
        self.sessions[idx].ipc_rx_len = cur_len + add;

        // 拆解完整内层帧 [u32_le json_len][utf8_json] 并原封不动转发为 0x0201 BROKER_IPC_MSG
        loop {
            if self.protocol_failed
                || self.sessions[idx].state == SessionState::Empty
                || self.sessions[idx].domain_id != dom_id
            {
                return false;
            }
            let avail = self.sessions[idx].ipc_rx_len;
            if avail < 4 {
                break;
            }
            let hdr = unsafe { core::slice::from_raw_parts(self.sessions[idx].ipc_rx_ptr, 4) };
            let json_len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
            if json_len == 0 || json_len > BROKER_MAX_JSON_LEN {
                if isolate_on_err {
                    // 单会话沙箱发送非法帧长仅隔离终止该槽位，绝不拖垮同 VM 兄弟会话
                    print("[vexel_brokerd] isolating session due to invalid broker_fd frame len dom=");
                    print_u64(dom_id);
                    print("\n");
                    let _ = self.finalize_session(idx, true, None);
                } else {
                    // 尾排空期间遇畸形帧仅关闭 fd_broker，严禁重入 finalize_session
                    let _ = sys_epoll_ctl(self.epfd, EPOLL_CTL_DEL, fd as u64, 0, 0);
                    let _ = sys_close(fd as u64);
                    self.sessions[idx].fd_broker = -1;
                    self.sessions[idx].broker_epoll_out = false;
                }
                return false;
            }
            let frame_len = 4 + json_len;
            if avail < frame_len {
                break;
            }
            let raw_ptr = self.sessions[idx].ipc_rx_ptr;
            let msg_slice = unsafe { core::slice::from_raw_parts(raw_ptr, frame_len) };
            self.send_message(MSG_BROKER_IPC, dom_id, msg_slice);
            if self.protocol_failed
                || self.sessions[idx].state == SessionState::Empty
                || self.sessions[idx].domain_id != dom_id
            {
                return false;
            }
            let rem = avail - frame_len;
            if rem > 0 {
                unsafe {
                    ptr::copy(raw_ptr.add(frame_len), raw_ptr, rem);
                }
            }
            self.sessions[idx].ipc_rx_len = rem;
        }
        true
    }

    fn build_receipt_196(&self, idx: usize, out: &mut [u8; 196]) {
        let s = &self.sessions[idx];
        let r_bytes = unsafe {
            core::slice::from_raw_parts(
                (&s.receipt as *const ExecutionReceipt) as *const u8,
                72,
            )
        };
        let c_bytes = unsafe {
            core::slice::from_raw_parts((&s.cpu_stats as *const DomainCpuStats) as *const u8, 56)
        };
        let q_bytes = unsafe {
            core::slice::from_raw_parts(
                (&s.quota_snap as *const DomainQuotaSnapshot) as *const u8,
                64,
            )
        };
        out[0..72].copy_from_slice(r_bytes);
        out[72..128].copy_from_slice(c_bytes);
        out[128..192].copy_from_slice(q_bytes);
        let khz_u32 = self.clock_khz.min(u32::MAX as u64) as u32;
        out[192..196].copy_from_slice(&khz_u32.to_le_bytes());
    }

    #[inline(never)]
    fn finalize_session(&mut self, idx: usize, abort: bool, mut reaped_exit: Option<i32>) -> bool {
        if self.sessions[idx].state != SessionState::Running
            && !(self.sessions[idx].state == SessionState::Stopped && self.sessions[idx].finalize_pending)
        {
            return false;
        }
        // 首次进入收尾时锁定原始 abort 语义，后续重试严格沿用，绝不被 DESTROY/后台轮询篡改
        if !self.sessions[idx].finalize_pending {
            self.sessions[idx].finalize_abort = abort;
        }
        let effective_abort = self.sessions[idx].finalize_abort;
        let dom_id = self.sessions[idx].domain_id;
        let cpid = self.sessions[idx].child_pid;
        if reaped_exit.is_none() && self.sessions[idx].has_reaped_exit {
            reaped_exit = Some(self.sessions[idx].reaped_exit_status);
        }

        // 1. 先关域强杀所有残留孤儿进程（确保管道与 IPC 写端 writers == 0），已关闭的域在重试时跳过重复 close 并保留原回执
        let (close_rc, mut receipt) = if !self.sessions[idx].domain_closed {
            let flags = if effective_abort { DOMAIN_CLOSE_ABORT } else { 0 };
            let mut r = ExecutionReceipt::default();
            let rc = sys_domain_close(dom_id, flags, Some(&mut r));
            if rc == 0 {
                self.sessions[idx].domain_closed = true;
                self.sessions[idx].receipt = r;
            }
            (rc, r)
        } else {
            (0, self.sessions[idx].receipt)
        };

        if cpid > 0 {
            let mut st = 0i32;
            let w = sys_waitpid_nohang(cpid, &mut st);
            if w == cpid {
                if reaped_exit.is_none() {
                    reaped_exit = Some(st);
                }
                self.sessions[idx].has_reaped_exit = true;
                self.sessions[idx].reaped_exit_status = st;
                self.sessions[idx].child_pid = -1;
            }
        }

        // 若子进程在 sys_domain_enter_session 前失败退出（内核域未记录到 root_pid 退出码），回填 waitpid 退出码
        if !effective_abort && self.sessions[idx].domain_closed && receipt.exit_code == 0 {
            if let Some(st) = reaped_exit {
                if st != 0 {
                    receipt.exit_code = st as i64;
                    self.sessions[idx].receipt.exit_code = receipt.exit_code;
                }
            }
        }

        // 2. 域已关闭且所有写端已退出：完整排空 stdout、stderr、fd_broker 至 EOF（不截断在 16 KiB，尾排空禁重入）
        if !effective_abort && self.sessions[idx].domain_closed {
            while !self.protocol_failed && self.sessions[idx].fd_stdout >= 0 {
                if !self.drain_pipe_to_host(idx, false) {
                    break;
                }
            }
            while !self.protocol_failed && self.sessions[idx].fd_stderr >= 0 {
                if !self.drain_pipe_to_host(idx, true) {
                    break;
                }
            }
            while !self.protocol_failed && self.sessions[idx].fd_broker >= 0 {
                if !self.on_broker_ipc_readable(idx, false) {
                    break;
                }
            }
        }
        // 自然退出且 sys_domain_close 失败时保留输出 FD，待重试关域成功并完成排空后再关闭
        if effective_abort || self.sessions[idx].domain_closed {
            self.close_session_fds(idx);
        }

        let mut cpu_stats = DomainCpuStats::default();
        let stats_rc = if self.sessions[idx].domain_closed {
            sys_domain_stats_v1(dom_id, &mut cpu_stats)
        } else {
            close_rc
        };
        let mut quota_snap = DomainQuotaSnapshot::default();
        let quota_rc = if self.sessions[idx].domain_closed {
            sys_domain_quota_snapshot(dom_id, &mut quota_snap)
        } else {
            close_rc
        };

        if close_rc != 0 || stats_rc != 0 || quota_rc != 0 {
            print("[vexel_brokerd] finalize_session syscall failed dom=");
            print_u64(dom_id);
            print(" close=");
            print_i64(close_rc);
            print(" stats=");
            print_i64(stats_rc);
            print(" quota=");
            print_i64(quota_rc);
            print("\n");
            if self.sessions[idx].domain_closed {
                self.sessions[idx].state = SessionState::Stopped;
            }
            self.sessions[idx].has_receipt = false;
            self.sessions[idx].finalize_pending = true;
            return false;
        }

        self.sessions[idx].receipt = receipt;
        self.sessions[idx].cpu_stats = cpu_stats;
        self.sessions[idx].quota_snap = quota_snap;
        self.sessions[idx].has_receipt = true;
        self.sessions[idx].finalize_pending = false;
        self.sessions[idx].state = SessionState::Stopped;

        let mut bin_rcpt = [0u8; 196];
        self.build_receipt_196(idx, &mut bin_rcpt);
        self.send_message(MSG_RECEIPT_SNAPSHOT, dom_id, &bin_rcpt);

        if !effective_abort {
            let mut jbuf = [0u8; 256];
            let mut w = BufWriter::new(&mut jbuf);
            w.push_bytes(b"{\"session_domain_id\":");
            w.push_u64(dom_id);
            w.push_bytes(b",\"exit_code\":");
            w.push_i64(receipt.exit_code);
            w.push_bytes(b",\"flags\":");
            w.push_u64(receipt.flags as u64);
            w.push_bytes(b",\"oom_scope\":\"");
            w.push_bytes(oom_scope_str(quota_snap.oom_scope));
            w.push_bytes(b"\",\"clock_khz\":");
            w.push_u64(self.clock_khz);
            w.push_bytes(b",\"orphans_reaped\":");
            w.push_u64(receipt.orphans_reaped as u64);
            w.push_bytes(b",\"sec_denies\":");
            w.push_u64(receipt.sec_denies as u64);
            w.push_bytes(b"}");
            self.send_message(MSG_SESSION_EXITED, dom_id, w.as_slice());
        }
        true
    }

    fn poll_exited_children(&mut self) {
        let mut i = 0;
        while i < MAX_SESSIONS {
            if self.sessions[i].finalize_pending
                && (self.sessions[i].state == SessionState::Running
                    || self.sessions[i].state == SessionState::Stopped)
            {
                let st = if self.sessions[i].has_reaped_exit {
                    Some(self.sessions[i].reaped_exit_status)
                } else {
                    None
                };
                let orig_abort = self.sessions[i].finalize_abort;
                let _ = self.finalize_session(i, orig_abort, st);
            } else if self.sessions[i].state == SessionState::Running
                && self.sessions[i].child_pid > 0
            {
                let mut st = 0i32;
                let w = sys_waitpid_nohang(self.sessions[i].child_pid, &mut st);
                if w == self.sessions[i].child_pid {
                    self.sessions[i].child_pid = -1;
                    self.sessions[i].has_reaped_exit = true;
                    self.sessions[i].reaped_exit_status = st;
                    if !self.finalize_session(i, false, Some(st)) {
                        self.sessions[i].finalize_pending = true;
                    }
                }
            }
            i += 1;
        }
    }

    // ========================================================================
    // COM2 帧解析与分片重组
    // ========================================================================

    // UART has no socket EOF. Remember a possible disconnect only at an idle
    // boundary with an unfinished frame. Never scan arbitrary payload offsets.
    fn note_rx_idle(&mut self) {
        if self.connection_epoch != 0 && self.idle_rx_len == 0 {
            self.idle_rx_len = self.com2_rx_len;
        }
    }

    // Keep any bytes pipelined after this frame, including a partial next header.
    fn consume_frame(&mut self, len: usize) {
        self.idle_rx_len = 0;
        self.com2_rx_len -= len;
        unsafe {
            ptr::copy(self.com2_rx_ptr.add(len), self.com2_rx_ptr, self.com2_rx_len);
        }
    }

    #[inline(never)]
    fn on_com2_readable(&mut self) {
        if self.protocol_failed {
            return;
        }
        let mut tmp = [0u8; 2048];
        let n = sys_read(self.com2_fd, &mut tmp);
        if n < 0 {
            self.enter_fail_closed("COM2 RX overrun or I/O error");
            return;
        }
        if n == 0 {
            return;
        }
        let add = n as usize;
        if self.com2_rx_len + add > COM2_RX_ACC_CAP {
            self.enter_fail_closed("COM2 RX accumulator overflow");
            return;
        }
        unsafe {
            ptr::copy_nonoverlapping(tmp.as_ptr(), self.com2_rx_ptr.add(self.com2_rx_len), add);
        }
        self.com2_rx_len += add;

        if self.idle_rx_len > 0 {
            let bytes = unsafe { core::slice::from_raw_parts(self.com2_rx_ptr, self.com2_rx_len) };
            // A complete valid original frame always takes precedence, even
            // when its payload contains another encoded frame.
            if !matches!(frame_crc_valid(bytes), Some(true)) {
                let fresh = &bytes[self.idle_rx_len..];
                if hello_prefix(fresh) {
                    match frame_crc_valid(fresh) {
                        None => return,
                        Some(false) => {
                            self.enter_fail_closed("CRC32 mismatch");
                            return;
                        }
                        Some(true) => self.consume_frame(self.idle_rx_len),
                    }
                }
            }
            self.idle_rx_len = 0;
        }

        loop {
            if self.protocol_failed || self.com2_rx_len < VXCR_HEADER_LEN {
                break;
            }
            let rx_slice = unsafe { core::slice::from_raw_parts(self.com2_rx_ptr, self.com2_rx_len) };
            let magic = u32::from_le_bytes([rx_slice[0], rx_slice[1], rx_slice[2], rx_slice[3]]);
            let version = u16::from_le_bytes([rx_slice[4], rx_slice[5]]);
            let msg_type = u16::from_le_bytes([rx_slice[6], rx_slice[7]]);
            let flags = u32::from_le_bytes([rx_slice[8], rx_slice[9], rx_slice[10], rx_slice[11]]);
            let payload_len =
                u32::from_le_bytes([rx_slice[12], rx_slice[13], rx_slice[14], rx_slice[15]])
                    as usize;
            let boot_id = u64::from_le_bytes([
                rx_slice[16],
                rx_slice[17],
                rx_slice[18],
                rx_slice[19],
                rx_slice[20],
                rx_slice[21],
                rx_slice[22],
                rx_slice[23],
            ]);
            let session_domain_id = u64::from_le_bytes([
                rx_slice[24],
                rx_slice[25],
                rx_slice[26],
                rx_slice[27],
                rx_slice[28],
                rx_slice[29],
                rx_slice[30],
                rx_slice[31],
            ]);
            let seq = u64::from_le_bytes([
                rx_slice[32],
                rx_slice[33],
                rx_slice[34],
                rx_slice[35],
                rx_slice[36],
                rx_slice[37],
                rx_slice[38],
                rx_slice[39],
            ]);

            if magic != VXCR_MAGIC {
                self.enter_fail_closed("bad magic");
                return;
            }
            if version != VXCR_VERSION {
                self.enter_fail_closed("unsupported version");
                return;
            }
            if !is_known_msg_type(msg_type) {
                self.enter_fail_closed("unknown msg_type");
                return;
            }
            if (flags & !VXCR_FLAGS_KNOWN) != 0 {
                self.enter_fail_closed("unknown flags");
                return;
            }
            if payload_len > VXCR_MAX_FRAME_PAYLOAD {
                self.enter_fail_closed("payload_len > 65536");
                return;
            }

            let total_frame = VXCR_HEADER_LEN + payload_len + VXCR_CRC_LEN;
            if self.com2_rx_len < total_frame {
                break;
            }

            if frame_crc_valid(rx_slice) != Some(true) {
                self.enter_fail_closed("CRC32 mismatch");
                return;
            }
            // Only a fully validated, standalone HELLO can start a new sequence
            // space. Handle it immediately, even inside a previous FRAME_ACK wait.
            if msg_type == MSG_HELLO_REQ {
                if flags != 0 || session_domain_id != 0 || boot_id != 0 || seq != 1 {
                    self.enter_fail_closed("invalid HELLO_REQ envelope");
                    return;
                }
                self.consume_frame(total_frame);
                self.handle_hello_req();
                continue;
            }
            if self.connection_epoch == 0 {
                self.enter_fail_closed("non-HELLO frame before handshake");
                return;
            }
            if seq != self.rx_expected_seq {
                self.enter_fail_closed("non-consecutive host seq");
                return;
            }
            if boot_id != self.boot_id {
                self.enter_fail_closed("boot_id mismatch after handshake");
                return;
            }
            self.rx_expected_seq = self.rx_expected_seq.wrapping_add(1);

            let is_chunk = (flags & VXCR_FLAG_STREAM_CHUNK) != 0;
            let is_eof = (flags & VXCR_FLAG_STREAM_EOF) != 0;
            let ack_req = (flags & VXCR_FLAG_ACK_REQ) != 0;

            if is_eof && !is_chunk {
                self.enter_fail_closed("STREAM_EOF without STREAM_CHUNK");
                return;
            }
            if is_data_plane_msg(msg_type) && session_domain_id == 0 {
                self.enter_fail_closed("data-plane 0x02xx frame with session_domain_id=0");
                return;
            }
            if msg_type == MSG_FRAME_ACK && (session_domain_id != 0 || flags != 0 || payload_len != 8)
            {
                self.enter_fail_closed("invalid FRAME_ACK format");
                return;
            }

            // 同域分片流活跃时禁止非 FRAME_ACK 普通单帧插队（严格对齐 vexelos-codec.ts）
            if !is_chunk && msg_type != MSG_FRAME_ACK {
                if session_domain_id == 0 {
                    if self.vm_reasm_active {
                        self.enter_fail_closed("non-chunk frame interleaved with VM chunk stream");
                        return;
                    }
                } else if let Some(sidx) = self.find_slot_by_domain(session_domain_id) {
                    if self.sessions[sidx].reasm_active {
                        self.enter_fail_closed(
                            "non-chunk frame interleaved with session chunk stream",
                        );
                        return;
                    }
                }
            }

            // 单帧统一拷贝至独立 64 KiB single_frame_ptr，永不复用 vm_reasm_ptr
            let mut single_payload_len = 0usize;
            let single_buf_ptr = self.single_frame_ptr;
            if !is_chunk {
                if payload_len > 0 {
                    unsafe {
                        ptr::copy_nonoverlapping(
                            self.com2_rx_ptr.add(40),
                            self.single_frame_ptr,
                            payload_len,
                        );
                    }
                }
                single_payload_len = payload_len;
            }

            // 如果是分片帧，先追加到对应会话/VM 重组区
            let mut dispatch_reasm_slot: Option<usize> = None;
            let mut dispatch_vm_reasm = false;
            if is_chunk {
                let chunk_src = unsafe { self.com2_rx_ptr.add(40) };
                if session_domain_id == 0 {
                    if !self.vm_reasm_active {
                        self.vm_reasm_active = true;
                        self.vm_reasm_msg_type = msg_type;
                        self.vm_reasm_chunks = 0;
                        self.vm_reasm_len = 0;
                    } else if self.vm_reasm_msg_type != msg_type {
                        self.enter_fail_closed("interleaved VM chunked stream");
                        return;
                    }
                    if self.vm_reasm_chunks >= VXCR_MAX_REASM_CHUNKS
                        || self.vm_reasm_len + payload_len > VXCR_MAX_REASM_BYTES
                    {
                        self.enter_fail_closed("VM reassembly limit exceeded");
                        return;
                    }
                    unsafe {
                        ptr::copy_nonoverlapping(
                            chunk_src,
                            self.vm_reasm_ptr.add(self.vm_reasm_len),
                            payload_len,
                        );
                    }
                    self.vm_reasm_len += payload_len;
                    self.vm_reasm_chunks += 1;
                    if is_eof {
                        dispatch_vm_reasm = true;
                    }
                } else {
                    let Some(sidx) = self.find_slot_by_domain(session_domain_id) else {
                        self.enter_fail_closed("chunk for unknown session_domain_id");
                        return;
                    };
                    let s = &mut self.sessions[sidx];
                    if !s.reasm_active {
                        s.reasm_active = true;
                        s.reasm_msg_type = msg_type;
                        s.reasm_chunks = 0;
                        s.reasm_len = 0;
                    } else if s.reasm_msg_type != msg_type {
                        self.enter_fail_closed("interleaved session chunked stream");
                        return;
                    }
                    if s.reasm_chunks >= VXCR_MAX_REASM_CHUNKS
                        || s.reasm_len + payload_len > VXCR_MAX_REASM_BYTES
                    {
                        self.enter_fail_closed("session reassembly limit exceeded");
                        return;
                    }
                    unsafe {
                        ptr::copy_nonoverlapping(
                            chunk_src,
                            s.reasm_ptr.add(s.reasm_len),
                            payload_len,
                        );
                    }
                    s.reasm_len += payload_len;
                    s.reasm_chunks += 1;
                    if is_eof {
                        dispatch_reasm_slot = Some(sidx);
                    }
                }
            }

            self.consume_frame(total_frame);

            // 收到带 ACK_REQ 或 STREAM_CHUNK 的合法帧立即回复锁版方案 A 0x010F FRAME_ACK
            if msg_type != MSG_FRAME_ACK && (ack_req || is_chunk) {
                self.send_frame_ack(seq);
            }

            if !is_chunk {
                self.dispatch_complete_msg(msg_type, session_domain_id, single_buf_ptr, single_payload_len);
            } else if dispatch_vm_reasm {
                let mt = self.vm_reasm_msg_type;
                let len = self.vm_reasm_len;
                let p = self.vm_reasm_ptr;
                self.vm_reasm_active = false;
                self.vm_reasm_len = 0;
                self.vm_reasm_chunks = 0;
                self.dispatch_complete_msg(mt, 0, p, len);
            } else if let Some(sidx) = dispatch_reasm_slot {
                let mt = self.sessions[sidx].reasm_msg_type;
                let len = self.sessions[sidx].reasm_len;
                let p = self.sessions[sidx].reasm_ptr;
                self.sessions[sidx].reset_reassembly();
                self.dispatch_complete_msg(mt, session_domain_id, p, len);
            }
        }
    }

    // ========================================================================
    // 协议消息处理器
    // ========================================================================

    #[inline(never)]
    fn dispatch_complete_msg(
        &mut self,
        msg_type: u16,
        session_domain_id: u64,
        payload_ptr: *const u8,
        payload_len: usize,
    ) {
        let payload = unsafe { core::slice::from_raw_parts(payload_ptr, payload_len) };
        if msg_type == MSG_FRAME_ACK {
            if payload.len() != 8 {
                self.enter_fail_closed("invalid FRAME_ACK payload length");
                return;
            }
            let ack_seq = u64::from_le_bytes([
                payload[0], payload[1], payload[2], payload[3], payload[4], payload[5],
                payload[6], payload[7],
            ]);
            if ack_seq == 0 || ack_seq >= self.tx_seq {
                self.enter_fail_closed("invalid FRAME_ACK ack_seq");
                return;
            }
            if ack_seq > self.last_rx_ack_seq {
                self.last_rx_ack_seq = ack_seq;
            }
            return;
        }
        if self.in_send_ack_wait {
            // 正在等待 FRAME_ACK 期间严禁同步重入执行控制/数据消息，暂存至 deferred 队列待外层循环有序分发
            if self.deferred_count >= DEFERRED_MSG_SLOTS
                || self.deferred_data_len + payload_len > DEFERRED_DATA_CAP
            {
                self.enter_fail_closed("deferred queue overflow during FRAME_ACK wait");
                return;
            }
            let off = self.deferred_data_len;
            if payload_len > 0 {
                unsafe {
                    ptr::copy_nonoverlapping(
                        payload_ptr,
                        self.deferred_data_ptr.add(off),
                        payload_len,
                    );
                }
            }
            self.deferred_msgs[self.deferred_count] = DeferredMsg {
                msg_type,
                session_domain_id,
                off,
                len: payload_len,
            };
            self.deferred_count += 1;
            self.deferred_data_len += payload_len;
            return;
        }
        self.dispatch_logical_msg(msg_type, session_domain_id, payload);
    }

    #[inline(never)]
    fn dispatch_logical_msg(&mut self, msg_type: u16, session_domain_id: u64, payload: &[u8]) {
        match msg_type {
            MSG_SESSION_PREPARE => self.handle_session_prepare(payload),
            MSG_INPUT_FILE_PUT => self.handle_input_file_put(session_domain_id, payload),
            MSG_SESSION_START => self.handle_session_start(session_domain_id),
            MSG_SESSION_CANCEL => self.handle_session_cancel(session_domain_id),
            MSG_SESSION_DESTROY => self.handle_session_destroy(session_domain_id),
            MSG_SESSION_QUERY => self.handle_session_query(session_domain_id),
            MSG_BROKER_IPC => self.handle_host_broker_ipc(session_domain_id, payload),
            _ => {}
        }
    }

    fn flush_deferred_msgs(&mut self) {
        let epoch = self.connection_epoch;
        let mut idx = 0usize;
        while idx < self.deferred_count && !self.protocol_failed {
            let m = self.deferred_msgs[idx];
            let slice =
                unsafe { core::slice::from_raw_parts(self.deferred_data_ptr.add(m.off), m.len) };
            self.dispatch_logical_msg(m.msg_type, m.session_domain_id, slice);
            if self.connection_epoch != epoch {
                // The queue now belongs to the new peer. Start at its first entry.
                return;
            }
            idx += 1;
        }
        self.deferred_count = 0;
        self.deferred_data_len = 0;
    }

    fn handle_hello_req(&mut self) {
        // Reset only VXCR transport state. The VM identity, domain lifetimes,
        // guest IPC buffers and destroy receipts survive supervisor restarts.
        self.connection_epoch = self.connection_epoch.wrapping_add(1).max(1);
        self.rx_expected_seq = 2;
        self.tx_seq = 1;
        self.last_rx_ack_seq = 0;
        self.deferred_count = 0;
        self.deferred_data_len = 0;
        self.vm_reasm_active = false;
        self.vm_reasm_msg_type = 0;
        self.vm_reasm_chunks = 0;
        self.vm_reasm_len = 0;
        for session in &mut self.sessions {
            session.reset_reassembly();
        }

        let mut out = [0u8; 512];
        let mut w = BufWriter::new(&mut out);
        w.push_bytes(b"{\"v\":1,\"boot_id\":\"");
        w.push_hex64(self.boot_id);
        w.push_bytes(b"\",\"boot_id_u64\":");
        w.push_u64(self.boot_id);
        w.push_bytes(b",\"abi_profile\":\"vexelos-x86_64-musl-abi-v1\",\"clock_khz\":");
        w.push_u64(self.clock_khz);
        w.push_bytes(b",\"clock_calibrated\":");
        w.push_bool(self.clock_calibrated);
        w.push_bytes(b",\"max_concurrent_sessions\":");
        w.push_u64(MAX_SESSIONS as u64);
        w.push_bytes(b",\"max_sessions\":");
        w.push_u64(MAX_SESSIONS as u64);
        w.push_bytes(b",\"min_session_quota_pages\":");
        w.push_u64(MIN_SESSION_QUOTA_PAGES as u64);
        w.push_bytes(b",\"max_session_quota_pages\":");
        w.push_u64(MAX_SESSION_QUOTA_PAGES as u64);
        w.push_bytes(b",\"workspace_exec_supported\":true");
        w.push_bytes(
            b",\"capabilities\":[\"multi_session_shared_host\",\"execution_receipt_v1\",\"domain_cpu_stats_v1\",\"reconcile_after_restart\",\"broker_fd_v1\"]}",
        );
        self.send_message(MSG_HELLO_ACK, 0, w.as_slice());
    }

    #[inline(never)]
    fn handle_session_prepare(&mut self, payload: &[u8]) {
        let Some((session_quota_pages, tool_quota_pages)) = session_quotas(payload) else {
            self.send_message(
                MSG_SESSION_PREPARE,
                0,
                b"{\"ok\":false,\"error\":\"quota_out_of_range\"}",
            );
            return;
        };
        let Some(workspace_exec) = workspace_exec_policy(payload) else {
            self.send_message(
                MSG_SESSION_PREPARE,
                0,
                b"{\"ok\":false,\"error\":\"invalid_workspace_exec\"}",
            );
            return;
        };
        let Some(slot_idx) = self.alloc_slot() else {
            self.send_message(
                MSG_SESSION_PREPARE,
                0,
                b"{\"ok\":false,\"error\":\"slots_full\"}",
            );
            return;
        };

        let cpu_weight = json_get_u64(payload, b"cpu_weight")
            .unwrap_or(100)
            .clamp(10, 1000) as u32;

        // 确保共享宿主暂存目录存在（忽略 EEXIST）
        let _ = sys_mkdir(b"/mnt/ext4/.cr_ws\0", 0o755);
        let _ = sys_mkdir(b"/mnt/ext4/.cr_inputs\0", 0o755);

        let mut wt_name = [0u8; 32];
        let mut wn = BufWriter::new(&mut wt_name);
        wn.push_bytes(b"cr_s");
        wn.push_u64(slot_idx as u64);
        wn.push_byte(b'_');
        wn.push_u64(self.tx_seq);
        wn.push_byte(0);
        let wt_raw = sys_wt_create(wn.as_slice(), b"/mnt/ext4/.cr_ws\0");
        if wt_raw <= 0 {
            self.send_message(
                MSG_SESSION_PREPARE,
                0,
                b"{\"ok\":false,\"error\":\"wt_create_failed\"}",
            );
            return;
        }
        let wt_id = wt_raw as u64;

        let flags = if workspace_exec { DOMAIN_FLAG_WORKSPACE_EXEC } else { 0 };
        let dom_raw = sys_domain_create_ex(wt_id, tool_quota_pages, flags, session_quota_pages);
        if dom_raw <= 0 {
            let _ = sys_wt_discard(wt_id, WT_DISCARD_SYNC_FREE, 0);
            self.send_message(
                MSG_SESSION_PREPARE,
                0,
                b"{\"ok\":false,\"error\":\"domain_create_failed\"}",
            );
            return;
        }
        let domain_id = dom_raw as u64;
        if cpu_weight != 100 {
            let _ = sys_domain_set_cpu_weight(domain_id, cpu_weight);
        }

        let mut in_dir = [0u8; 64];
        let mut idw = BufWriter::new(&mut in_dir);
        idw.push_bytes(b"/mnt/ext4/.cr_inputs/s");
        idw.push_u64(domain_id);
        idw.push_byte(0);
        let in_dir_len = idw.len - 1;
        let _ = sys_mkdir(idw.as_slice(), 0o755);

        let s = &mut self.sessions[slot_idx];
        s.reset_runtime();
        s.state = SessionState::Prepared;
        s.workspace_exec = workspace_exec;
        s.domain_id = domain_id;
        s.wt_id = wt_id;
        s.inputs_dir[..in_dir_len + 1].copy_from_slice(&in_dir[..in_dir_len + 1]);
        s.inputs_dir_len = in_dir_len;

        // 解析 bin_path / argv / env
        let bin_len = json_get_str(payload, b"bin_path", &mut s.bin_path[..127]).unwrap_or(0);
        if bin_len > 0 {
            s.bin_path[bin_len] = 0;
            s.bin_path_len = bin_len;
        } else {
            let def = b"/usr/bin/cr_mock_agent";
            s.bin_path[..def.len()].copy_from_slice(def);
            s.bin_path[def.len()] = 0;
            s.bin_path_len = def.len();
        }
        s.argc = json_get_str_array(payload, b"argv", &mut s.argv_bufs, &mut s.argv_lens);
        if s.argc == 0 {
            let n = s.bin_path_len.min(95);
            s.argv_bufs[0][..n].copy_from_slice(&s.bin_path[..n]);
            s.argv_bufs[0][n] = 0;
            s.argv_lens[0] = n;
            s.argc = 1;
        }
        s.envc = json_get_str_array(payload, b"env", &mut s.env_bufs, &mut s.env_lens);

        let mut resp = [0u8; 160];
        let mut w = BufWriter::new(&mut resp);
        w.push_bytes(b"{\"ok\":true,\"session_domain_id\":");
        w.push_u64(domain_id);
        w.push_bytes(b",\"wt_id\":");
        w.push_u64(wt_id);
        w.push_bytes(b",\"workspace_exec\":");
        w.push_bool(s.workspace_exec);
        w.push_bytes(b"}");
        self.send_message(MSG_SESSION_PREPARE, domain_id, w.as_slice());
    }

    #[inline(never)]
    fn handle_input_file_put(&mut self, session_domain_id: u64, payload: &[u8]) {
        let Some(idx) = self.find_slot_by_domain(session_domain_id) else {
            self.send_message(
                MSG_INPUT_FILE_PUT_ACK,
                session_domain_id,
                b"{\"ok\":false,\"error\":\"not_found\"}",
            );
            return;
        };
        if self.sessions[idx].state != SessionState::Prepared || self.sessions[idx].inputs_frozen {
            self.send_message(
                MSG_INPUT_FILE_PUT_ACK,
                session_domain_id,
                b"{\"ok\":false,\"error\":\"inputs_frozen\"}",
            );
            return;
        }
        // 二进制自描述头：[u16_le rel_path_len][u32_le mode][32B expected_sha256][rel_path][file_bytes]
        if payload.len() < 38 {
            self.send_message(
                MSG_INPUT_FILE_PUT_ACK,
                session_domain_id,
                b"{\"ok\":false,\"error\":\"truncated\"}",
            );
            return;
        }
        let path_len = u16::from_le_bytes([payload[0], payload[1]]) as usize;
        let mode = u32::from_le_bytes([payload[2], payload[3], payload[4], payload[5]]) as u16;
        if path_len == 0 || path_len > 90 || 38 + path_len > payload.len() {
            self.send_message(
                MSG_INPUT_FILE_PUT_ACK,
                session_domain_id,
                b"{\"ok\":false,\"error\":\"invalid_path_len\"}",
            );
            return;
        }
        let expected_sha = &payload[6..38];
        let rel_path = &payload[38..38 + path_len];
        let file_bytes = &payload[38 + path_len..];

        // 严格防路径穿越：禁止前导 '/'、NUL、'..' 组件
        if rel_path[0] == b'/' || rel_path.contains(&0) {
            self.send_message(
                MSG_INPUT_FILE_PUT_ACK,
                session_domain_id,
                b"{\"ok\":false,\"error\":\"path_traversal\"}",
            );
            return;
        }
        let mut seg_start = 0usize;
        let mut p = 0usize;
        while p <= rel_path.len() {
            if p == rel_path.len() || rel_path[p] == b'/' {
                let seg = &rel_path[seg_start..p];
                if seg.is_empty() || seg == b"." || seg == b".." {
                    self.send_message(
                        MSG_INPUT_FILE_PUT_ACK,
                        session_domain_id,
                        b"{\"ok\":false,\"error\":\"path_traversal\"}",
                    );
                    return;
                }
                seg_start = p + 1;
            }
            p += 1;
        }

        if self.sessions[idx].input_file_count >= MAX_INPUT_FILES {
            self.send_message(
                MSG_INPUT_FILE_PUT_ACK,
                session_domain_id,
                b"{\"ok\":false,\"error\":\"too_many_input_files\"}",
            );
            return;
        }

        // SHA-256 完整性校验
        let actual_sha = sha256_digest(file_bytes);
        if actual_sha.as_slice() != expected_sha {
            self.send_message(
                MSG_INPUT_FILE_PUT_ACK,
                session_domain_id,
                b"{\"ok\":false,\"error\":\"sha256_mismatch\"}",
            );
            return;
        }

        // 拼接完整路径 /mnt/ext4/.cr_inputs/s<domain_id>/<rel_path> 并逐级 mkdir（记录子目录以便销毁时逆序 rmdir）
        let mut full_path = [0u8; 160];
        let dir_len = self.sessions[idx].inputs_dir_len;
        let mut w = BufWriter::new(&mut full_path);
        w.push_bytes(&self.sessions[idx].inputs_dir[..dir_len]);
        w.push_byte(b'/');
        let prefix_len = w.len;
        w.push_bytes(rel_path);
        w.push_byte(0);
        let full_len = w.len - 1;

        // 预检新建子目录数是否会超过 MAX_INPUT_DIRS，超限在 mkdir 前即拒绝（不留半建目录）
        let mut new_dirs_needed = 0usize;
        let mut scan_chk = prefix_len;
        while scan_chk < full_len {
            if full_path[scan_chk] == b'/' {
                let s = &self.sessions[idx];
                let mut seen = false;
                let mut d_i = 0;
                while d_i < s.input_dir_count {
                    if s.input_dir_lens[d_i] == scan_chk
                        && &s.input_dirs[d_i][..scan_chk] == &full_path[..scan_chk]
                    {
                        seen = true;
                        break;
                    }
                    d_i += 1;
                }
                if !seen {
                    new_dirs_needed += 1;
                }
            }
            scan_chk += 1;
        }
        if self.sessions[idx].input_dir_count + new_dirs_needed > MAX_INPUT_DIRS {
            self.send_message(
                MSG_INPUT_FILE_PUT_ACK,
                session_domain_id,
                b"{\"ok\":false,\"error\":\"too_many_input_dirs\"}",
            );
            return;
        }

        // 若 rel_path 含子目录，创建中间目录并校验 sys_mkdir 返回值（仅接受 0 或 -EEXIST），成功即登记
        let mut scan = prefix_len;
        while scan < full_len {
            if full_path[scan] == b'/' {
                let saved = full_path[scan];
                full_path[scan] = 0;
                let mk_rc = sys_mkdir(&full_path[..scan + 1], 0o755);
                if mk_rc != 0 && mk_rc != EEXIST {
                    self.send_message(
                        MSG_INPUT_FILE_PUT_ACK,
                        session_domain_id,
                        b"{\"ok\":false,\"error\":\"mkdir_failed\"}",
                    );
                    return;
                }
                let s = &mut self.sessions[idx];
                let mut seen = false;
                let mut d_i = 0;
                while d_i < s.input_dir_count {
                    if s.input_dir_lens[d_i] == scan
                        && &s.input_dirs[d_i][..scan] == &full_path[..scan]
                    {
                        seen = true;
                        break;
                    }
                    d_i += 1;
                }
                if !seen && s.input_dir_count < MAX_INPUT_DIRS {
                    let dslot = s.input_dir_count;
                    s.input_dirs[dslot][..scan + 1].copy_from_slice(&full_path[..scan + 1]);
                    s.input_dir_lens[dslot] = scan;
                    s.input_dir_count += 1;
                }
                full_path[scan] = saved;
            }
            scan += 1;
        }

        let fd = sys_open(
            &full_path[..full_len + 1],
            O_CREAT | O_RDWR | O_TRUNC,
            if mode == 0 { 0o644 } else { mode & 0o777 },
        );
        if fd < 0 {
            self.send_message(
                MSG_INPUT_FILE_PUT_ACK,
                session_domain_id,
                b"{\"ok\":false,\"error\":\"open_failed\"}",
            );
            return;
        }

        // 文件一旦创建立即登记清理责任（去重覆盖同路径）；写失败时尝试 unlink，仅 unlink 成功/ENOENT 才撤销登记
        let mut newly_registered = false;
        {
            let s = &mut self.sessions[idx];
            let mut seen_file = false;
            let mut f_i = 0;
            while f_i < s.input_file_count {
                if s.input_file_lens[f_i] == full_len
                    && &s.input_files[f_i][..full_len] == &full_path[..full_len]
                {
                    seen_file = true;
                    break;
                }
                f_i += 1;
            }
            if !seen_file && s.input_file_count < MAX_INPUT_FILES {
                let slot = s.input_file_count;
                s.input_files[slot][..full_len + 1].copy_from_slice(&full_path[..full_len + 1]);
                s.input_file_lens[slot] = full_len;
                s.input_file_count += 1;
                newly_registered = true;
            }
        }

        let ok = write_all_raw(fd as u64, file_bytes);
        let _ = sys_close(fd as u64);
        if !ok {
            let ul_rc = sys_unlink(&full_path[..full_len + 1], 0);
            if newly_registered && (ul_rc == 0 || ul_rc == ENOENT) {
                self.sessions[idx].input_file_count -= 1;
            }
            self.send_message(
                MSG_INPUT_FILE_PUT_ACK,
                session_domain_id,
                b"{\"ok\":false,\"error\":\"write_failed\"}",
            );
            return;
        }

        let mut resp = [0u8; 96];
        let mut rw = BufWriter::new(&mut resp);
        rw.push_bytes(b"{\"ok\":true,\"bytes\":");
        rw.push_u64(file_bytes.len() as u64);
        rw.push_bytes(b"}");
        self.send_message(MSG_INPUT_FILE_PUT_ACK, session_domain_id, rw.as_slice());
    }

    #[inline(never)]
    fn handle_session_start(&mut self, session_domain_id: u64) {
        let Some(idx) = self.find_slot_by_domain(session_domain_id) else {
            self.send_message(
                MSG_SESSION_STARTED,
                session_domain_id,
                b"{\"ok\":false,\"error\":\"not_found\"}",
            );
            return;
        };
        if self.sessions[idx].state != SessionState::Prepared {
            self.send_message(
                MSG_SESSION_STARTED,
                session_domain_id,
                b"{\"ok\":false,\"error\":\"invalid_state\"}",
            );
            return;
        }

        // 冻结 /inputs（不再允许任何 INPUT_FILE_PUT）
        self.sessions[idx].inputs_frozen = true;

        let mut ipc_fds = [0u64; 2];
        // 为守护进程侧 fd_broker (ipc_fds[0]) 启用非阻塞字节流读写，彻底消除单个停读租户阻塞事件循环
        if sys_ipc_pair_ex(&mut ipc_fds, IPC_PAIR_NONBLOCK_A) != 0 {
            self.send_message(
                MSG_SESSION_STARTED,
                session_domain_id,
                b"{\"ok\":false,\"error\":\"ipc_pair_failed\"}",
            );
            return;
        }
        let fd_broker = ipc_fds[0];
        let fd_agent_raw = ipc_fds[1];
        // 将 Agent 侧 FD 3 权限收窄为 READ | WRITE | STAT（无 DERIVE/REVOKE/CAP_NET）
        let fd_agent = sys_cap_derive(fd_agent_raw, CAP_READ | CAP_WRITE | CAP_STAT);
        let _ = sys_close(fd_agent_raw);
        if fd_agent < 0 {
            let _ = sys_close(fd_broker);
            self.send_message(
                MSG_SESSION_STARTED,
                session_domain_id,
                b"{\"ok\":false,\"error\":\"cap_derive_failed\"}",
            );
            return;
        }

        let mut out_pipe = [0u64; 2];
        let mut err_pipe = [0u64; 2];
        if sys_pipe(&mut out_pipe) != 0 {
            let _ = sys_close(fd_broker);
            let _ = sys_close(fd_agent as u64);
            self.send_message(
                MSG_SESSION_STARTED,
                session_domain_id,
                b"{\"ok\":false,\"error\":\"pipe_failed\"}",
            );
            return;
        }
        if sys_pipe(&mut err_pipe) != 0 {
            let _ = sys_close(out_pipe[0]);
            let _ = sys_close(out_pipe[1]);
            let _ = sys_close(fd_broker);
            let _ = sys_close(fd_agent as u64);
            self.send_message(
                MSG_SESSION_STARTED,
                session_domain_id,
                b"{\"ok\":false,\"error\":\"pipe_failed\"}",
            );
            return;
        }

        // 在 fork 前将子进程启动所需元数据拷贝到紧凑局部变量，子进程 fork 后立刻 munmap 父守护进程 Arena 与状态页防干扰低配额入域
        let self_va = self.self_va;
        let self_len = self.self_len;
        let arena_va = self.arena_va;
        let arena_len = self.arena_len;
        let epfd = self.epfd;
        let com2_epfd = self.com2_epfd;
        let dom_id = self.sessions[idx].domain_id;
        let mut inputs_dir = [0u8; 64];
        let in_len = self.sessions[idx].inputs_dir_len;
        inputs_dir[..in_len + 1].copy_from_slice(&self.sessions[idx].inputs_dir[..in_len + 1]);
        let mut bin_path = [0u8; 128];
        let bin_len = self.sessions[idx].bin_path_len;
        bin_path[..bin_len + 1].copy_from_slice(&self.sessions[idx].bin_path[..bin_len + 1]);
        let argc = self.sessions[idx].argc;
        let argv_bufs = self.sessions[idx].argv_bufs;
        let envc = self.sessions[idx].envc;
        let env_bufs = self.sessions[idx].env_bufs;

        // 收集其余并发会话已打开 FD 供子进程关闭，杜绝跨会话 FD 泄露
        let mut other_fds = [-1i64; MAX_SESSIONS * 3];
        let mut other_cnt = 0usize;
        let mut j = 0;
        while j < MAX_SESSIONS {
            if self.sessions[j].fd_broker >= 0 {
                other_fds[other_cnt] = self.sessions[j].fd_broker;
                other_cnt += 1;
            }
            if self.sessions[j].fd_stdout >= 0 {
                other_fds[other_cnt] = self.sessions[j].fd_stdout;
                other_cnt += 1;
            }
            if self.sessions[j].fd_stderr >= 0 {
                other_fds[other_cnt] = self.sessions[j].fd_stderr;
                other_cnt += 1;
            }
            j += 1;
        }

        let pid = sys_fork();
        if pid < 0 {
            let _ = sys_close(fd_broker);
            let _ = sys_close(fd_agent as u64);
            let _ = sys_close(out_pipe[0]);
            let _ = sys_close(out_pipe[1]);
            let _ = sys_close(err_pipe[0]);
            let _ = sys_close(err_pipe[1]);
            self.send_message(
                MSG_SESSION_STARTED,
                session_domain_id,
                b"{\"ok\":false,\"error\":\"fork_failed\"}",
            );
            return;
        }

        if pid == 0 {
            // === 子进程 ===
            // 1. 立即卸载父守护进程的 Arena 与状态页，确保低配额 OOM 测试入域时子进程仅占极小常驻页
            let _ = sys_munmap(arena_va, arena_len);
            let _ = sys_munmap(self_va, self_len);
            // 2. 关闭 epfd、com2_epfd、父端通道与其他会话 FD（COM2 已被内核 clone_for_fork 跳过）
            let _ = sys_close(epfd);
            let _ = sys_close(com2_epfd);
            let _ = sys_close(fd_broker);
            let _ = sys_close(out_pipe[0]);
            let _ = sys_close(err_pipe[0]);
            let mut k = 0;
            while k < other_cnt {
                if other_fds[k] >= 0 {
                    let _ = sys_close(other_fds[k] as u64);
                }
                k += 1;
            }

            // 3. 绑定 FD 1 (stdout)、FD 2 (stderr)、FD 3 (CR_BROKER_FD)
            let _ = sys_dup2(out_pipe[1], 1);
            let _ = sys_dup2(err_pipe[1], 2);
            let _ = sys_dup2(fd_agent as u64, 3);
            if out_pipe[1] > 3 {
                let _ = sys_close(out_pipe[1]);
            }
            if err_pipe[1] > 3 {
                let _ = sys_close(err_pipe[1]);
            }
            if fd_agent as u64 > 3 {
                let _ = sys_close(fd_agent as u64);
            }

            // 4. 在入域前以 O_EXEC 预打开受信任目标可执行文件并收窄至 CAP_EXEC|CAP_STAT（支持 InitRD /usr/bin 与测试 ext4 /mnt/ext4/usr/bin）
            let mut exec_fd_raw = sys_open(&bin_path[..bin_len + 1], O_RDONLY | O_EXEC, 0);
            if exec_fd_raw < 0 && bin_len > 9 && &bin_path[..9] == b"/usr/bin/" {
                let mut alt = [0u8; 144];
                let mut aw = BufWriter::new(&mut alt);
                aw.push_bytes(b"/mnt/ext4");
                aw.push_bytes(&bin_path[..bin_len]);
                aw.push_byte(0);
                exec_fd_raw = sys_open(aw.as_slice(), O_RDONLY | O_EXEC, 0);
            }
            if exec_fd_raw < 0 {
                let _ = sys_write(2, b"[brokerd-child] open exec failed\n");
                sys_exit(125);
            }
            let exec_fd = sys_cap_derive(exec_fd_raw as u64, CAP_EXEC | CAP_STAT);
            let _ = sys_close(exec_fd_raw as u64);
            if exec_fd < 0 {
                let _ = sys_write(2, b"[brokerd-child] cap_derive exec failed\n");
                sys_exit(125);
            }

            // 5. 不可逆入域并绑定 session_view（/inputs RO + /workspace RW /wt overlay）
            let enter_rc = sys_domain_enter_session(dom_id, &inputs_dir[..in_len + 1]);
            if enter_rc != 0 {
                let _ = sys_write(2, b"[brokerd-child] domain_enter_session failed\n");
                sys_exit(126);
            }

            // 6. 组装 argv / envp（强制注入 CR_BROKER_FD=3 与 PATH），通过 Capsicum 能力安全的 fexecve 启动目标 Linux 二进制
            let mut argv_ptrs = [ptr::null::<u8>(); MAX_ARGS + 1];
            let mut a = 0;
            while a < argc && a < MAX_ARGS {
                argv_ptrs[a] = argv_bufs[a].as_ptr();
                a += 1;
            }
            argv_ptrs[a] = ptr::null();

            let mut env_ptrs = [ptr::null::<u8>(); MAX_ENVS + 3];
            let mut e_idx = 0usize;
            env_ptrs[e_idx] = b"CR_BROKER_FD=3\0".as_ptr();
            e_idx += 1;
            env_ptrs[e_idx] = b"PATH=/usr/bin:/bin\0".as_ptr();
            e_idx += 1;
            let mut u = 0;
            while u < envc && e_idx < MAX_ENVS + 2 {
                env_ptrs[e_idx] = env_bufs[u].as_ptr();
                e_idx += 1;
                u += 1;
            }
            env_ptrs[e_idx] = ptr::null();

            // 关闭继承自父守护进程的 FD 0 (COM1 stdin)，防止沙箱子进程读取控制台
            let _ = sys_close(0);
            let _ = sys_fexecve(exec_fd as u64, argv_ptrs.as_ptr(), env_ptrs.as_ptr());
            let _ = sys_write(2, b"[brokerd-child] fexecve failed\n");
            sys_exit(127);
        }

        // === 父守护进程 ===
        let _ = sys_close(fd_agent as u64);
        let _ = sys_close(out_pipe[1]);
        let _ = sys_close(err_pipe[1]);

        let s = &mut self.sessions[idx];
        s.state = SessionState::Running;
        s.child_pid = pid;
        s.fd_broker = fd_broker as i64;
        s.fd_stdout = out_pipe[0] as i64;
        s.fd_stderr = err_pipe[0] as i64;
        s.broker_epoll_out = false;

        let _ = sys_epoll_ctl(
            self.epfd,
            EPOLL_CTL_ADD,
            fd_broker,
            EPOLLIN,
            encode_ev(EV_KIND_BROKER_IPC, idx),
        );
        let _ = sys_epoll_ctl(
            self.epfd,
            EPOLL_CTL_ADD,
            out_pipe[0],
            EPOLLIN,
            encode_ev(EV_KIND_STDOUT, idx),
        );
        let _ = sys_epoll_ctl(
            self.epfd,
            EPOLL_CTL_ADD,
            err_pipe[0],
            EPOLLIN,
            encode_ev(EV_KIND_STDERR, idx),
        );

        let mut resp = [0u8; 160];
        let mut w = BufWriter::new(&mut resp);
        w.push_bytes(b"{\"ok\":true,\"session_domain_id\":");
        w.push_u64(session_domain_id);
        w.push_bytes(b",\"pid\":");
        w.push_i64(pid);
        w.push_bytes(b"}");
        self.send_message(MSG_SESSION_STARTED, session_domain_id, w.as_slice());
    }

    fn handle_session_cancel(&mut self, session_domain_id: u64) {
        let Some(idx) = self.find_slot_by_domain(session_domain_id) else {
            self.send_message(
                MSG_SESSION_CANCEL_ACK,
                session_domain_id,
                b"{\"ok\":false,\"error\":\"not_found\"}",
            );
            return;
        };
        let mut aborted = true;
        match self.sessions[idx].state {
            SessionState::Prepared => {
                // Prepared 取消后立即关闭域、采集回执并进入不可再 SESSION_START 的终态 Stopped
                let mut receipt = ExecutionReceipt::default();
                let close_rc =
                    sys_domain_close(session_domain_id, DOMAIN_CLOSE_ABORT, Some(&mut receipt));
                let mut cpu_stats = DomainCpuStats::default();
                let stats_rc = sys_domain_stats_v1(session_domain_id, &mut cpu_stats);
                let mut quota_snap = DomainQuotaSnapshot::default();
                let quota_rc = sys_domain_quota_snapshot(session_domain_id, &mut quota_snap);
                if close_rc == 0 {
                    self.sessions[idx].domain_closed = true;
                    self.sessions[idx].inputs_frozen = true;
                    self.sessions[idx].state = SessionState::Stopped;
                }
                if close_rc != 0 || stats_rc != 0 || quota_rc != 0 {
                    self.sessions[idx].has_receipt = false;
                    self.send_message(
                        MSG_SESSION_CANCEL_ACK,
                        session_domain_id,
                        b"{\"ok\":false,\"error\":\"cancel_prepared_failed\"}",
                    );
                    return;
                }
                self.sessions[idx].receipt = receipt;
                self.sessions[idx].cpu_stats = cpu_stats;
                self.sessions[idx].quota_snap = quota_snap;
                self.sessions[idx].has_receipt = true;
                let mut bin_rcpt = [0u8; 196];
                self.build_receipt_196(idx, &mut bin_rcpt);
                self.send_message(MSG_RECEIPT_SNAPSHOT, session_domain_id, &bin_rcpt);
            }
            SessionState::Running => {
                if !self.finalize_session(idx, true, None) {
                    self.send_message(
                        MSG_SESSION_CANCEL_ACK,
                        session_domain_id,
                        b"{\"ok\":false,\"error\":\"cancel_failed\"}",
                    );
                    return;
                }
                aborted = (self.sessions[idx].receipt.flags & RECEIPT_FLAG_ABORTED) != 0;
            }
            SessionState::Stopped => {
                // Stopped 幂等返回：先核验 has_receipt，避免读取未就绪回执
                if !self.sessions[idx].has_receipt {
                    self.send_message(
                        MSG_SESSION_CANCEL_ACK,
                        session_domain_id,
                        b"{\"ok\":false,\"error\":\"receipt_unavailable\"}",
                    );
                    return;
                }
                aborted = (self.sessions[idx].receipt.flags & RECEIPT_FLAG_ABORTED) != 0;
            }
            SessionState::Empty => {
                self.send_message(
                    MSG_SESSION_CANCEL_ACK,
                    session_domain_id,
                    b"{\"ok\":false,\"error\":\"not_found\"}",
                );
                return;
            }
        }
        let orphans = self.sessions[idx].receipt.orphans_reaped;
        let mut resp = [0u8; 160];
        let mut w = BufWriter::new(&mut resp);
        w.push_bytes(b"{\"ok\":true,\"aborted\":");
        w.push_bool(aborted);
        w.push_bytes(b",\"session_domain_id\":");
        w.push_u64(session_domain_id);
        w.push_bytes(b",\"orphans_reaped\":");
        w.push_u64(orphans as u64);
        w.push_bytes(b"}");
        self.send_message(MSG_SESSION_CANCEL_ACK, session_domain_id, w.as_slice());
    }

    #[inline(never)]
    fn handle_session_destroy(&mut self, session_domain_id: u64) {
        let Some(idx) = self.find_slot_by_domain(session_domain_id) else {
            // 仅对已销毁历史表中的 domain_id 幂等重放真实测量结果；未知 domain_id 显式报错
            if let Some(rec) = self.find_destroyed(session_domain_id) {
                let mut resp = [0u8; 192];
                let mut w = BufWriter::new(&mut resp);
                w.push_bytes(b"{\"confirmed\":true,\"domain_destroyed\":true,\"sandbox_destroyed\":");
                w.push_bool(rec.sandbox_destroyed);
                w.push_bytes(b",\"used_pages_after\":");
                w.push_u64(rec.used_pages_after as u64);
                w.push_bytes(b"}");
                self.send_message(MSG_DESTROY_CONFIRMED, session_domain_id, w.as_slice());
            } else {
                self.send_message(
                    MSG_DESTROY_CONFIRMED,
                    session_domain_id,
                    b"{\"confirmed\":false,\"domain_destroyed\":false,\"sandbox_destroyed\":false,\"error\":\"unknown_domain\"}",
                );
            }
            return;
        };
        if self.sessions[idx].state == SessionState::Running || self.sessions[idx].finalize_pending
        {
            let target_abort = if self.sessions[idx].finalize_pending {
                self.sessions[idx].finalize_abort
            } else {
                true
            };
            if !self.finalize_session(idx, target_abort, None) {
                self.send_message(
                    MSG_DESTROY_CONFIRMED,
                    session_domain_id,
                    b"{\"confirmed\":false,\"domain_destroyed\":false,\"sandbox_destroyed\":false,\"error\":\"finalize_failed\"}",
                );
                return;
            }
        } else if self.sessions[idx].state == SessionState::Prepared {
            let close_rc = sys_domain_close(session_domain_id, DOMAIN_CLOSE_ABORT, None);
            if close_rc != 0 {
                self.send_message(
                    MSG_DESTROY_CONFIRMED,
                    session_domain_id,
                    b"{\"confirmed\":false,\"domain_destroyed\":false,\"sandbox_destroyed\":false,\"error\":\"close_failed\"}",
                );
                return;
            }
            self.sessions[idx].domain_closed = true;
            self.sessions[idx].state = SessionState::Stopped;
        }
        let wt_id = self.sessions[idx].wt_id;
        if wt_id != 0 {
            let wt_rc = sys_wt_discard(wt_id, WT_DISCARD_SYNC_FREE, 0);
            if wt_rc != 0 {
                self.send_message(
                    MSG_DESTROY_CONFIRMED,
                    session_domain_id,
                    b"{\"confirmed\":false,\"domain_destroyed\":false,\"sandbox_destroyed\":false,\"error\":\"wt_discard_failed\"}",
                );
                return;
            }
            self.sessions[idx].wt_id = 0;
        }

        // 在 destroy_domain 前读取实时 session_used_pages（wt_discard 后应精确归零）
        let used_after = if !self.sessions[idx].domain_destroyed {
            let mut post_snap = DomainQuotaSnapshot::default();
            let snap_rc = sys_domain_quota_snapshot(session_domain_id, &mut post_snap);
            if snap_rc != 0 {
                self.send_message(
                    MSG_DESTROY_CONFIRMED,
                    session_domain_id,
                    b"{\"confirmed\":false,\"domain_destroyed\":false,\"sandbox_destroyed\":false,\"error\":\"quota_snapshot_failed\"}",
                );
                return;
            }
            let dest_rc = sys_domain_destroy(session_domain_id);
            if dest_rc != 0 {
                self.send_message(
                    MSG_DESTROY_CONFIRMED,
                    session_domain_id,
                    b"{\"confirmed\":false,\"domain_destroyed\":false,\"sandbox_destroyed\":false,\"error\":\"domain_destroy_failed\"}",
                );
                return;
            }
            self.sessions[idx].domain_destroyed = true;
            self.sessions[idx].quota_snap.session_used_pages = post_snap.session_used_pages;
            post_snap.session_used_pages
        } else {
            self.sessions[idx].quota_snap.session_used_pages
        };

        // 清理该会话所有暂存 /inputs 文件、子目录与根目录（非 ENOENT 失败保留槽位供重试）
        while self.sessions[idx].input_file_count > 0 {
            let k = self.sessions[idx].input_file_count - 1;
            let flen = self.sessions[idx].input_file_lens[k];
            let rc = sys_unlink(&self.sessions[idx].input_files[k][..flen + 1], 0);
            if rc != 0 && rc != ENOENT {
                self.send_message(
                    MSG_DESTROY_CONFIRMED,
                    session_domain_id,
                    b"{\"confirmed\":false,\"domain_destroyed\":true,\"sandbox_destroyed\":false,\"error\":\"inputs_unlink_failed\"}",
                );
                return;
            }
            self.sessions[idx].input_file_count -= 1;
        }
        while self.sessions[idx].input_dir_count > 0 {
            let d = self.sessions[idx].input_dir_count - 1;
            let sdlen = self.sessions[idx].input_dir_lens[d];
            let rc = sys_rmdir(&self.sessions[idx].input_dirs[d][..sdlen + 1]);
            if rc != 0 && rc != ENOENT {
                self.send_message(
                    MSG_DESTROY_CONFIRMED,
                    session_domain_id,
                    b"{\"confirmed\":false,\"domain_destroyed\":true,\"sandbox_destroyed\":false,\"error\":\"inputs_subdir_rmdir_failed\"}",
                );
                return;
            }
            self.sessions[idx].input_dir_count -= 1;
        }
        let dlen = self.sessions[idx].inputs_dir_len;
        if dlen > 0 {
            let rc = sys_rmdir(&self.sessions[idx].inputs_dir[..dlen + 1]);
            if rc != 0 && rc != ENOENT {
                self.send_message(
                    MSG_DESTROY_CONFIRMED,
                    session_domain_id,
                    b"{\"confirmed\":false,\"domain_destroyed\":true,\"sandbox_destroyed\":false,\"error\":\"inputs_dir_rmdir_failed\"}",
                );
                return;
            }
            self.sessions[idx].inputs_dir_len = 0;
        }

        self.record_destroyed(session_domain_id, used_after, false);
        self.sessions[idx].reset_runtime();

        let mut resp = [0u8; 192];
        let mut w = BufWriter::new(&mut resp);
        w.push_bytes(
            b"{\"confirmed\":true,\"domain_destroyed\":true,\"sandbox_destroyed\":false,\"used_pages_after\":",
        );
        w.push_u64(used_after as u64);
        w.push_bytes(b"}");
        self.send_message(MSG_DESTROY_CONFIRMED, session_domain_id, w.as_slice());
    }

    fn handle_session_query(&mut self, session_domain_id: u64) {
        let mut resp = [0u8; 256];
        let mut w = BufWriter::new(&mut resp);
        match self.find_slot_by_domain(session_domain_id) {
            Some(idx) => {
                let s = &self.sessions[idx];
                let st_str: &[u8] = match s.state {
                    SessionState::Prepared | SessionState::Running => b"alive",
                    SessionState::Stopped => b"stopped",
                    SessionState::Empty => b"not_found",
                };
                w.push_bytes(b"{\"state\":\"");
                w.push_bytes(st_str);
                w.push_bytes(b"\",\"boot_id\":\"");
                w.push_hex64(self.boot_id);
                w.push_bytes(b"\",\"session_domain_id\":");
                w.push_u64(session_domain_id);
                w.push_bytes(b",\"workspace_exec\":");
                w.push_bool(s.workspace_exec);
                if s.state == SessionState::Stopped && s.has_receipt {
                    w.push_bytes(b",\"exit_code\":");
                    w.push_i64(s.receipt.exit_code);
                    w.push_bytes(b",\"flags\":");
                    w.push_u64(s.receipt.flags as u64);
                    w.push_bytes(b",\"oom_scope\":\"");
                    w.push_bytes(oom_scope_str(s.quota_snap.oom_scope));
                    w.push_bytes(b"\"");
                }
                w.push_bytes(b"}");
            }
            None => {
                w.push_bytes(b"{\"state\":\"not_found\",\"boot_id\":\"");
                w.push_hex64(self.boot_id);
                w.push_bytes(b"\",\"session_domain_id\":");
                w.push_u64(session_domain_id);
                w.push_bytes(b"}");
            }
        }
        self.send_message(MSG_QUERY_ACK, session_domain_id, w.as_slice());
    }

    fn handle_host_broker_ipc(&mut self, session_domain_id: u64, payload: &[u8]) {
        let Some(idx) = self.find_slot_by_domain(session_domain_id) else {
            return;
        };
        if self.sessions[idx].state != SessionState::Running || self.sessions[idx].fd_broker < 0 {
            return;
        }
        // 校验内层帧 [u32_le len][utf8_json]
        if payload.len() < 4 {
            self.enter_fail_closed("host BROKER_IPC_MSG shorter than 4B");
            return;
        }
        let inner_len =
            u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
        if inner_len == 0 || inner_len > BROKER_MAX_JSON_LEN || 4 + inner_len != payload.len() {
            self.enter_fail_closed("host BROKER_IPC_MSG inner len mismatch");
            return;
        }
        // 若 tx 缓冲前方已有已消费偏移，压缩腾出空间
        let s = &mut self.sessions[idx];
        if s.ipc_tx_off > 0 {
            let rem = s.ipc_tx_len - s.ipc_tx_off;
            if rem > 0 {
                unsafe {
                    ptr::copy(s.ipc_tx_ptr.add(s.ipc_tx_off), s.ipc_tx_ptr, rem);
                }
            }
            s.ipc_tx_off = 0;
            s.ipc_tx_len = rem;
        }
        if s.ipc_tx_len + payload.len() > IPC_BUF_CAP {
            // 停读租户导致单会话发送队列满：仅隔离终止该槽位，严禁拖垮整个 VM 守护进程
            print("[vexel_brokerd] isolating session due to broker_fd tx queue overflow dom=");
            print_u64(session_domain_id);
            print("\n");
            let _ = self.finalize_session(idx, true, None);
            return;
        }
        unsafe {
            ptr::copy_nonoverlapping(payload.as_ptr(), s.ipc_tx_ptr.add(s.ipc_tx_len), payload.len());
        }
        s.ipc_tx_len += payload.len();
        self.flush_session_ipc_tx(idx);
    }

    fn service_ready_fd(&mut self, slot: usize) {
        let session = &mut self.sessions[slot];
        let fds = [session.fd_broker, session.fd_stdout, session.fd_stderr];
        for offset in 0..SESSION_KINDS.len() {
            let index = (session.fd_rr_cursor + offset) % SESSION_KINDS.len();
            let kind = SESSION_KINDS[index];
            let read = session.readable[index];
            let write = kind == EV_KIND_BROKER_IPC && session.broker_writable
                && session.ipc_tx_off < session.ipc_tx_len;
            if fds[index] < 0 || !(read || write) {
                continue;
            }

            // Advance before callbacks so a slot reset always wins.
            session.fd_rr_cursor = (index + 1) % SESSION_KINDS.len();
            if kind == EV_KIND_BROKER_IPC {
                if write {
                    self.flush_session_ipc_tx(slot);
                }
                if read && self.sessions[slot].fd_broker >= 0 {
                    let _ = self.on_broker_ipc_readable(slot, true);
                }
            } else {
                let _ = self.drain_pipe_to_host(slot, kind == EV_KIND_STDERR);
            }
            return;
        }
    }

    #[inline(never)]
    fn run_loop(&mut self) -> ! {
        let mut events = [EpollEvent::default(); MAX_EVENTS];
        while !self.protocol_failed {
            let n = sys_epoll_wait(self.epfd, &mut events, 50);
            if n == 0 {
                self.note_rx_idle();
            }
            if n > 0 {
                // Snapshot before control dispatch. Destroy/recreate clears the
                // old readiness through reset_runtime, even during deferred work.
                for session in &mut self.sessions {
                    session.readable.fill(false);
                    session.broker_writable = false;
                }
                let mut control = 0;
                for ev in &events[..n as usize] {
                    let (kind, slot) = decode_ev(ev.data);
                    if kind == EV_KIND_COM2 {
                        control |= ev.events;
                    } else if slot < MAX_SESSIONS {
                        if let Some(index) = SESSION_KINDS.iter().position(|&k| k == kind) {
                            let session = &mut self.sessions[slot];
                            session.readable[index] |= ev.events & (EPOLLIN | EPOLLHUP | EPOLLERR) != 0;
                            if kind == EV_KIND_BROKER_IPC {
                                session.broker_writable |= ev.events & EPOLLOUT != 0;
                            }
                        }
                    }
                }
                // Phase 1 handles control before any tenant I/O.
                if control & EPOLLERR != 0 {
                    self.enter_fail_closed("COM2 EPOLLERR (overrun)");
                } else if control & EPOLLIN != 0 {
                    self.on_com2_readable();
                }
                // Phase 2 gives each ready domain exactly one bounded quantum,
                // beginning at the rotating cursor.  A noisy domain therefore
                // cannot monopolize COM2 with repeated stdout/stderr reads.
                let start = self.tx_rr_cursor % MAX_SESSIONS;
                let mut step = 0usize;
                while step < MAX_SESSIONS && !self.protocol_failed {
                    let slot = (start + step) % MAX_SESSIONS;
                    self.service_ready_fd(slot);
                    if !self.protocol_failed && self.deferred_count > 0 { self.flush_deferred_msgs(); }
                    step += 1;
                }
                self.tx_rr_cursor = (start + 1) % MAX_SESSIONS;
            }
            if !self.protocol_failed && self.deferred_count > 0 {
                self.flush_deferred_msgs();
            }
            if !self.protocol_failed {
                self.poll_exited_children();
            }
        }
        print("[vexel_brokerd] exiting due to protocol fail-closed\n");
        sys_exit(1);
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start() -> ! {
    let com2_raw = sys_sandbox_open_broker_com2();
    if com2_raw < 0 {
        print("[vexel_brokerd] COM2 unavailable rc=");
        print_i64(com2_raw);
        print("\n");
        sys_exit(2);
    }
    let epfd_raw = sys_epoll_create(0);
    if epfd_raw < 0 {
        print("[vexel_brokerd] epoll_create failed rc=");
        print_i64(epfd_raw);
        print("\n");
        sys_exit(3);
    }
    let com2_epfd_raw = sys_epoll_create(0);
    if com2_epfd_raw < 0 {
        print("[vexel_brokerd] epoll_create com2_epfd failed rc=");
        print_i64(com2_epfd_raw);
        print("\n");
        sys_exit(3);
    }
    let com2_fd = com2_raw as u64;
    let epfd = epfd_raw as u64;
    let com2_epfd = com2_epfd_raw as u64;
    if sys_epoll_ctl(epfd, EPOLL_CTL_ADD, com2_fd, EPOLLIN, encode_ev(EV_KIND_COM2, COM2_SLOT)) != 0 {
        print("[vexel_brokerd] epoll_ctl COM2 failed\n");
        sys_exit(4);
    }
    if sys_epoll_ctl(com2_epfd, EPOLL_CTL_ADD, com2_fd, EPOLLIN, encode_ev(EV_KIND_COM2, COM2_SLOT)) != 0 {
        print("[vexel_brokerd] epoll_ctl com2_epfd failed\n");
        sys_exit(4);
    }

    // 堆（mmap）原地初始化 BrokerDaemon 状态机，零 16 KiB 用户栈大对象
    let st_size = ((core::mem::size_of::<BrokerDaemon>() + 4095) & !4095) as u64;
    let st_va = sys_mmap_anon(0, st_size, PROT_READ | PROT_WRITE);
    if st_va <= 0 {
        print("[vexel_brokerd] mmap daemon state failed\n");
        sys_exit(5);
    }
    let daemon_ptr = st_va as *mut BrokerDaemon;
    if !BrokerDaemon::init_in_place(daemon_ptr, st_va as u64, st_size, com2_fd, epfd, com2_epfd) {
        print("[vexel_brokerd] mmap daemon arena failed\n");
        sys_exit(6);
    }
    let daemon = unsafe { &mut *daemon_ptr };

    print("[vexel_brokerd] READY boot_id=");
    vexel_user::print_hex64(daemon.boot_id);
    print(" clock_khz=");
    print_u64(daemon.clock_khz);
    print("\n");

    daemon.run_loop();
}
