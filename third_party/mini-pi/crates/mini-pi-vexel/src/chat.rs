//! Hub-and-Spoke multi-turn interactive session (`mini_pi --chat` / `-i`).
//!
//! Architecture (strict privilege separation):
//! - Hub Coordinator owns foreground TTY (`SANDBOX_OP_TTY_FG(1/0)`), persistent Checkout
//!   `/wt/pi-agent`, two-level `Session(384p) -> ToolCall(96p)` quota, LLM transport, and
//!   multi-turn `AgentSession` conversation history across `you> ` turns;
//! - EVERY LLM-triggered data-plane tool (`list_files`, `read_file`, `write_file`, `probe_net`,
//!   and `run_sandbox_tool`) executes inside a dedicated kernel-enforced Spoke `AgentDomain`
//!   bound to the active Checkout (`DOMAIN_OP_CREATE` + `SYS_PIPE` + `SYS_FORK` +
//!   `DOMAIN_OP_ENTER` -> `BranchContext` POSIX routing, hardware `.env` `SecretDenied`,
//!   zero-network `NetDenied`/`ECAPMODE`, `ToolCall` sub-quota, `Worker` QoS, atomic reap,
//!   and unforgeable `DOMAIN_OP_RECEIPT` summary).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use mini_pi_core::{
    AgentConfig, AgentEnv, AgentSession, HUB_SYSTEM_PROMPT, ToolError, format_ipv4, ipv4_from_be,
    ipv4_to_be,
};

use crate::sys::{
    AGENT_ROLE_WORKER, DOMAIN_CLOSE_ABORT, DOMAIN_FLAG_AUTO_REAP, EACCES, ECAPMODE, ECONFLICT,
    EEXIST, EINTR, ENOENT, EPERM, ExecutionReceipt, O_CREAT, O_RDONLY, O_RDWR, O_TRUNC,
    UserNetInfo, UserWtStat, WT_DISCARD_SYNC_FREE, print, print_i64, print_ipv4, print_u64,
    sys_close, sys_domain_close, sys_domain_create, sys_domain_destroy, sys_domain_enter,
    sys_domain_receipt, sys_dup2, sys_execve, sys_exit, sys_fork, sys_net_connect, sys_net_info,
    sys_pipe, sys_read, sys_sandbox_bind_wt, sys_sandbox_set_mem_quota, sys_sandbox_set_role,
    sys_sandbox_tty_fg, sys_waitpid, sys_write, sys_wt_apply, sys_wt_create, sys_wt_diff,
    sys_wt_discard, sys_wt_gc_drain, sys_wt_list, sys_wt_open, sys_wt_snap, sys_wt_stat,
};
use crate::{
    DEFAULT_LLM_PORT, FALLBACK_GATEWAY_BE, ResolvedEndpoint, VexelAgentEnv, read_etc_endpoint,
    read_ext4_tls_endpoint, to_nul_bytes,
};

const HUB_SESSION_QUOTA_PAGES: u32 = 384; // 1.5 MiB Session budget for Hub + multi-turn history
const HUB_TOOL_QUOTA_PAGES: u32 = 96; // 384 KiB tight ToolCall sub-domain budget
const MAX_TOOL_OUTPUT_BYTES: usize = 8192;
/// Hard drain cap (64 KiB) before abort-reaping a runaway infinite-output sandbox tool.
const MAX_TOOL_DRAIN_BYTES: usize = 64 * 1024;
const MAX_SPOKE_FILE_BYTES: usize = 32 * 1024;
const MAX_SPOKE_PAYLOAD_BYTES: usize = MAX_SPOKE_FILE_BYTES + 16;
const MAX_CHAT_LINE_BYTES: usize = 1024;

pub fn format_receipt(r: &ExecutionReceipt) -> String {
    format!(
        "[Kernel Receipt: exit={}, files={}/{}/{}, peak_pages={}, cycles={}, sec_denies={}, orphans_reaped={}, gen={}]",
        r.exit_code,
        r.files_created,
        r.files_modified,
        r.files_deleted,
        r.peak_pages,
        r.cpu_cycles,
        r.sec_denies,
        r.orphans_reaped,
        r.branch_gen
    )
}

/// Strictly validate and normalize a tool binary path to `/bin/<stem>.elf`.
/// Rejects empty stems (`/bin/.elf`, `.elf`), subdirectories (`/bin/sub/a.elf`), `..`, and NUL.
fn normalize_tool_bin(bin: &str) -> Result<String, ToolError> {
    let trimmed = bin.trim();
    if trimmed.is_empty() || trimmed.contains("..") || trimmed.bytes().any(|b| b == 0) {
        return Err(ToolError::Message(String::from("invalid tool binary name")));
    }
    let stem = if trimmed.starts_with('/') {
        let Some(after_bin) = trimmed.strip_prefix("/bin/") else {
            return Err(ToolError::Message(format!(
                "only static /bin/*.elf tools are permitted (got '{trimmed}')"
            )));
        };
        let Some(s) = after_bin.strip_suffix(".elf") else {
            return Err(ToolError::Message(format!(
                "tool path must end with .elf (got '{trimmed}')"
            )));
        };
        s
    } else {
        if trimmed.contains('/') {
            return Err(ToolError::Message(format!(
                "tool name must not contain '/' (got '{trimmed}')"
            )));
        }
        trimmed.strip_suffix(".elf").unwrap_or(trimmed)
    };

    if stem.is_empty()
        || stem == "."
        || stem.contains('/')
        || stem.contains("..")
        || !stem
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(ToolError::Message(format!(
            "invalid tool binary stem in '{trimmed}'"
        )));
    }
    Ok(format!("/bin/{stem}.elf"))
}

/// Quote-aware shell word splitter for `/run` (supports `'...'` and `"..."` preserving spaces and `|`).
fn split_shell_words(input: &str) -> Vec<String> {
    let bytes = input.as_bytes();
    let mut words = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let mut cur = Vec::new();
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
            let b = bytes[i];
            if b == b'\'' || b == b'"' {
                let quote = b;
                i += 1;
                while i < bytes.len() && bytes[i] != quote {
                    cur.push(bytes[i]);
                    i += 1;
                }
                if i < bytes.len() && bytes[i] == quote {
                    i += 1;
                }
            } else {
                cur.push(b);
                i += 1;
            }
        }
        words.push(String::from_utf8_lossy(&cur).into_owned());
    }
    words
}

fn pipe_write_all(fd: u64, data: &[u8]) {
    let mut off = 0usize;
    while off < data.len() {
        let n = sys_write(fd, &data[off..]);
        if n <= 0 {
            break;
        }
        off += n as usize;
    }
}

struct HubAgentEnv {
    inner: VexelAgentEnv,
    online: bool,
    wt_name: String,
    last_receipt: Option<ExecutionReceipt>,
}

impl HubAgentEnv {
    fn open_or_create_checkout() -> Result<(u64, String), i64> {
        let primary = sys_wt_create(b"pi-agent\0", b"/mnt/ext4/.pi_workspace\0");
        if primary > 0 {
            return Ok((primary as u64, String::from("pi-agent")));
        }
        if primary == EEXIST {
            let fallback = sys_wt_create(b"pi-chat\0", b"/mnt/ext4/.pi_workspace\0");
            if fallback > 0 {
                return Ok((fallback as u64, String::from("pi-chat")));
            }
            return Err(fallback);
        }
        Err(primary)
    }

    fn recreate_checkout(&mut self) -> Result<u64, i64> {
        let name_nul = to_nul_bytes(&self.wt_name);
        let new_wt = sys_wt_create(&name_nul, b"/mnt/ext4/.pi_workspace\0");
        if new_wt <= 0 {
            return Err(new_wt);
        }
        let wt_id = new_wt as u64;
        let _ = sys_sandbox_bind_wt(wt_id);
        self.inner.wt_id = wt_id;
        Ok(wt_id)
    }

    /// Execute an LLM data-plane tool inside an isolated Stage 2A Spoke `AgentDomain`:
    /// child enters `AgentDomain(wt_id, ToolCall(96p), AUTO_REAP)` (enforcing `has_branch_ctx()`,
    /// hardware `.env` `SecretDenied`, zero-network `NetDenied`/`ECAPMODE`, and `Worker` QoS),
    /// writes an 8-byte little-endian `i64` status + optional payload to the pipe, and exits.
    fn run_confined_spoke<F>(&mut self, child_fn: F) -> Result<(i64, Vec<u8>), ToolError>
    where
        F: FnOnce(u64, u64) -> !,
    {
        let wt_id = self.inner.wt_id;
        let dom_raw = sys_domain_create(wt_id, HUB_TOOL_QUOTA_PAGES, DOMAIN_FLAG_AUTO_REAP);
        if dom_raw <= 0 {
            return Err(ToolError::Message(format!(
                "DOMAIN_OP_CREATE failed: errno={dom_raw}"
            )));
        }
        let dom_id = dom_raw as u64;

        let mut pipe_fds = [0u64; 2];
        let prc = sys_pipe(&mut pipe_fds);
        if prc != 0 {
            let _ = sys_domain_destroy(dom_id);
            return Err(ToolError::Message(format!("SYS_PIPE failed: errno={prc}")));
        }

        let pid = sys_fork();
        if pid < 0 {
            let _ = sys_close(pipe_fds[0]);
            let _ = sys_close(pipe_fds[1]);
            let _ = sys_domain_destroy(dom_id);
            return Err(ToolError::Message(format!("SYS_FORK failed: errno={pid}")));
        }

        if pid == 0 {
            let _ = sys_close(pipe_fds[0]);
            let enter_rc = sys_domain_enter(dom_id);
            if enter_rc != 0 {
                pipe_write_all(pipe_fds[1], &enter_rc.to_le_bytes());
                let _ = sys_close(pipe_fds[1]);
                sys_exit(125);
            }
            let _ = sys_sandbox_set_role(AGENT_ROLE_WORKER);
            child_fn(wt_id, pipe_fds[1]);
        }

        let _ = sys_close(pipe_fds[1]);
        let mut raw = Vec::new();
        let mut chunk = [0u8; 512];
        let mut overflow = false;
        loop {
            let n = sys_read(pipe_fds[0], &mut chunk);
            if n <= 0 {
                break;
            }
            let got = n as usize;
            if raw.len().saturating_add(got) > MAX_SPOKE_PAYLOAD_BYTES {
                let take = MAX_SPOKE_PAYLOAD_BYTES.saturating_sub(raw.len());
                raw.extend_from_slice(&chunk[..take]);
                overflow = true;
                break;
            }
            raw.extend_from_slice(&chunk[..got]);
        }
        let _ = sys_close(pipe_fds[0]);

        let mut receipt = ExecutionReceipt::default();
        if overflow {
            let _ = sys_domain_close(dom_id, DOMAIN_CLOSE_ABORT, Some(&mut receipt));
        }
        let mut child_status = 0i32;
        let _ = sys_waitpid(pid, &mut child_status);
        if !overflow {
            let _ = sys_domain_close(dom_id, 0, Some(&mut receipt));
        }
        let _ = sys_domain_receipt(dom_id, &mut receipt);
        let _ = sys_domain_destroy(dom_id);
        self.last_receipt = Some(receipt);

        if raw.len() < 8 {
            return Err(ToolError::Message(format!(
                "confined spoke exited without status (exit={child_status})"
            )));
        }
        let status = i64::from_le_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]);
        let payload = raw.split_off(8);
        Ok((status, payload))
    }

    fn execute_sandbox_tool(
        &mut self,
        bin: &str,
        args: &[String],
        echo_receipt: bool,
    ) -> Result<String, ToolError> {
        let bin_path = normalize_tool_bin(bin)?;
        let dom_raw = sys_domain_create(self.inner.wt_id, HUB_TOOL_QUOTA_PAGES, DOMAIN_FLAG_AUTO_REAP);
        if dom_raw <= 0 {
            return Err(ToolError::Message(format!(
                "DOMAIN_OP_CREATE failed: errno={dom_raw}"
            )));
        }
        let dom_id = dom_raw as u64;

        let mut pipe_fds = [0u64; 2];
        let prc = sys_pipe(&mut pipe_fds);
        if prc != 0 {
            let _ = sys_domain_destroy(dom_id);
            return Err(ToolError::Message(format!("SYS_PIPE failed: errno={prc}")));
        }

        // Prepare NUL-terminated argv strings before fork so child stays allocation-free.
        let mut argv_owned: Vec<Vec<u8>> = Vec::with_capacity(args.len() + 1);
        argv_owned.push(to_nul_bytes(&bin_path));
        for a in args.iter().take(12) {
            argv_owned.push(to_nul_bytes(a));
        }
        let mut argv_ptrs: Vec<*const u8> = Vec::with_capacity(argv_owned.len() + 1);
        for s in &argv_owned {
            argv_ptrs.push(s.as_ptr());
        }
        argv_ptrs.push(core::ptr::null());
        let envp: [*const u8; 1] = [core::ptr::null()];

        let pid = sys_fork();
        if pid < 0 {
            let _ = sys_close(pipe_fds[0]);
            let _ = sys_close(pipe_fds[1]);
            let _ = sys_domain_destroy(dom_id);
            return Err(ToolError::Message(format!("SYS_FORK failed: errno={pid}")));
        }

        if pid == 0 {
            let _ = sys_close(pipe_fds[0]);
            let _ = sys_dup2(pipe_fds[1], 1);
            let _ = sys_dup2(pipe_fds[1], 2);
            let _ = sys_close(pipe_fds[1]);

            if sys_domain_enter(dom_id) != 0 {
                sys_exit(125);
            }
            let _ = sys_sandbox_set_role(AGENT_ROLE_WORKER);
            let _ = sys_execve(&argv_owned[0], argv_ptrs.as_ptr(), envp.as_ptr());
            sys_exit(127);
        }

        // Hub parent closes write end immediately so EOF is delivered as soon as tool domain exits/reaps.
        let _ = sys_close(pipe_fds[1]);

        let mut output = Vec::new();
        let mut truncated = false;
        let mut aborted_overflow = false;
        let mut total_read = 0usize;
        let mut chunk = [0u8; 512];
        loop {
            let n = sys_read(pipe_fds[0], &mut chunk);
            if n <= 0 {
                break;
            }
            let got = n as usize;
            total_read = total_read.saturating_add(got);
            if output.len() < MAX_TOOL_OUTPUT_BYTES {
                let take = (MAX_TOOL_OUTPUT_BYTES - output.len()).min(got);
                output.extend_from_slice(&chunk[..take]);
                if take < got {
                    truncated = true;
                }
            } else {
                truncated = true;
            }
            if total_read >= MAX_TOOL_DRAIN_BYTES {
                aborted_overflow = true;
                break;
            }
        }
        let _ = sys_close(pipe_fds[0]);

        let mut receipt = ExecutionReceipt::default();
        if aborted_overflow {
            // [P2-1] Abort-reap runaway infinite-output tool domain BEFORE waitpid so Hub never hangs.
            let _ = sys_domain_close(dom_id, DOMAIN_CLOSE_ABORT, Some(&mut receipt));
        }
        let mut child_status = 0i32;
        let _ = sys_waitpid(pid, &mut child_status);
        if !aborted_overflow {
            let _ = sys_domain_close(dom_id, 0, Some(&mut receipt));
        }
        let _ = sys_domain_receipt(dom_id, &mut receipt);
        let _ = sys_domain_destroy(dom_id);

        self.last_receipt = Some(receipt);
        let rcpt_line = format_receipt(&receipt);
        if echo_receipt {
            print(&rcpt_line);
            print("\n");
        }

        let mut text = String::from_utf8_lossy(&output).into_owned();
        if aborted_overflow {
            text.push_str("\n...(output truncated and tool domain aborted after 64 KiB)");
        } else if truncated {
            text.push_str("\n...(output truncated at 8192 bytes)");
        }
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&rcpt_line);
        Ok(text)
    }

    /// Auto-reclaim Checkout on clean exit (`source_dirty == 0 && diff == 0`) to prevent dead-owner EEXIST lockouts.
    fn cleanup_if_clean_on_exit(&self) -> bool {
        let mut st = UserWtStat::default();
        let stat_ok = sys_wt_stat(self.inner.wt_id, &mut st) == 0;
        let mut diff_buf = [0u8; 64];
        let diff_cnt = sys_wt_diff(self.inner.wt_id, &mut diff_buf);
        if stat_ok && st.source_dirty == 0 && diff_cnt == 0 {
            let _ = sys_wt_discard(self.inner.wt_id, WT_DISCARD_SYNC_FREE, 0);
            let _ = sys_wt_gc_drain();
            true
        } else {
            false
        }
    }
}

impl AgentEnv for HubAgentEnv {
    fn list_files(&mut self, path: &str) -> Result<String, ToolError> {
        let rel = path.trim_start_matches('/');
        let rel_nul = to_nul_bytes(rel);
        let (status, payload) = self.run_confined_spoke(|wt_id, wfd| {
            let mut buf = [0u8; 4096];
            let n = sys_wt_list(wt_id, &rel_nul, &mut buf);
            if n < 0 {
                pipe_write_all(wfd, &n.to_le_bytes());
            } else {
                pipe_write_all(wfd, &0i64.to_le_bytes());
                let len = (n as usize).min(buf.len());
                if len > 0 {
                    pipe_write_all(wfd, &buf[..len]);
                }
            }
            let _ = sys_close(wfd);
            sys_exit(0);
        })?;
        if status < 0 {
            return Err(match status {
                EACCES => ToolError::SecretDenied {
                    path: rel.to_string(),
                },
                ECAPMODE => ToolError::CapModeDenied(format!("list_files({rel})")),
                ENOENT => ToolError::NotFound(rel.to_string()),
                _ => ToolError::Message(format!("wt_list('{rel}') failed: errno={status}")),
            });
        }
        if payload.is_empty() {
            Ok(String::from("(empty directory)"))
        } else {
            Ok(String::from_utf8_lossy(&payload).into_owned())
        }
    }

    fn read_file(&mut self, path: &str) -> Result<String, ToolError> {
        let rel = path.trim_start_matches('/');
        let rel_nul = to_nul_bytes(rel);
        let (status, payload) = self.run_confined_spoke(|wt_id, wfd| {
            let fd = sys_wt_open(wt_id, &rel_nul, O_RDONLY, 0);
            if fd < 0 {
                pipe_write_all(wfd, &fd.to_le_bytes());
                let _ = sys_close(wfd);
                sys_exit(0);
            }
            pipe_write_all(wfd, &0i64.to_le_bytes());
            let mut chunk = [0u8; 1024];
            let mut total = 0usize;
            while total < MAX_SPOKE_FILE_BYTES {
                let want = (MAX_SPOKE_FILE_BYTES - total).min(chunk.len());
                let n = sys_read(fd as u64, &mut chunk[..want]);
                if n <= 0 {
                    break;
                }
                let got = n as usize;
                pipe_write_all(wfd, &chunk[..got]);
                total += got;
            }
            let _ = sys_close(fd as u64);
            let _ = sys_close(wfd);
            sys_exit(0);
        })?;
        if status < 0 {
            return Err(match status {
                EACCES => ToolError::SecretDenied {
                    path: path.to_string(),
                },
                ECAPMODE => ToolError::CapModeDenied(format!("read_file({path})")),
                ENOENT => ToolError::NotFound(path.to_string()),
                _ => ToolError::Message(format!("wt_open('{path}') failed: errno={status}")),
            });
        }
        Ok(String::from_utf8_lossy(&payload).into_owned())
    }

    fn write_file(&mut self, path: &str, content: &str) -> Result<String, ToolError> {
        let rel = path.trim_start_matches('/');
        let rel_nul = to_nul_bytes(rel);
        let bytes = content.as_bytes();
        let (status, _payload) = self.run_confined_spoke(|wt_id, wfd| {
            let fd = sys_wt_open(wt_id, &rel_nul, O_RDWR | O_CREAT | O_TRUNC, 0o644);
            if fd < 0 {
                pipe_write_all(wfd, &fd.to_le_bytes());
                let _ = sys_close(wfd);
                sys_exit(0);
            }
            let mut off = 0usize;
            let mut rc = 0i64;
            while off < bytes.len() {
                let n = sys_write(fd as u64, &bytes[off..]);
                if n <= 0 {
                    rc = if n == 0 { -5 } else { n };
                    break;
                }
                off += n as usize;
            }
            let _ = sys_close(fd as u64);
            pipe_write_all(wfd, &rc.to_le_bytes());
            let _ = sys_close(wfd);
            sys_exit(0);
        })?;
        if status < 0 {
            return Err(match status {
                EACCES => ToolError::SecretDenied {
                    path: path.to_string(),
                },
                ECAPMODE => ToolError::CapModeDenied(format!("write_file({path})")),
                ENOENT => ToolError::NotFound(path.to_string()),
                _ => ToolError::Message(format!("write_file('{path}') failed: errno={status}")),
            });
        }
        Ok(format!("WROTE {} bytes to {path}", bytes.len()))
    }

    fn wt_diff(&mut self) -> Result<String, ToolError> {
        self.inner.wt_diff()
    }

    fn probe_net(&mut self, ipv4: [u8; 4], port: u16) -> Result<String, ToolError> {
        let ip_be = ipv4_to_be(ipv4);
        let (status, _payload) = self.run_confined_spoke(|_wt_id, wfd| {
            let fd = sys_net_connect(ip_be, port, 3_000);
            if fd >= 0 {
                let _ = sys_close(fd as u64);
                pipe_write_all(wfd, &0i64.to_le_bytes());
            } else {
                pipe_write_all(wfd, &fd.to_le_bytes());
            }
            let _ = sys_close(wfd);
            sys_exit(0);
        })?;
        if status == 0 {
            return Ok(format!("CONNECTED {}:{}", format_ipv4(ipv4), port));
        }
        match status {
            ECAPMODE | EPERM | EACCES => Err(ToolError::NetDenied { ipv4, port }),
            _ => Err(ToolError::Message(format!(
                "connect({}:{}) failed: errno={status}",
                format_ipv4(ipv4),
                port
            ))),
        }
    }

    fn wt_snap(&mut self) -> Result<String, ToolError> {
        let snap = sys_wt_snap(self.inner.wt_id);
        if snap < 0 {
            return Err(match snap {
                EACCES => ToolError::SecretDenied {
                    path: String::from("<wt_snap>"),
                },
                ECAPMODE => ToolError::CapModeDenied(String::from("wt_snap")),
                ENOENT => ToolError::NotFound(String::from("<wt_snap>")),
                _ => ToolError::Message(format!("WT_OP_SNAP failed: errno={snap}")),
            });
        }
        Ok(format!("SNAP_OK snap_id={snap}"))
    }

    fn run_sandbox_tool(&mut self, bin: &str, args: &[String]) -> Result<String, ToolError> {
        self.execute_sandbox_tool(bin, args, true)
    }

    fn http_post(&mut self, raw_request: &[u8]) -> Result<Vec<u8>, String> {
        if !self.online {
            return Err(String::from("network offline"));
        }
        self.inner.http_post(raw_request)
    }

    fn log(&mut self, msg: &str) {
        self.inner.log(msg);
    }
}

fn print_chat_help() {
    print(
        "[mini-pi] Interactive Hub-and-Spoke Slash Commands (0 LLM tokens):\n\
  /help               Show this command list\n\
  /diff               Show staged Source diff in current Checkout\n\
  /snap               Create an O(1) immutable snapshot layer (WT_OP_SNAP)\n\
  /receipt            Print the latest AgentDomain kernel ExecutionReceipt\n\
  /run <bin> [args]   Run /bin/<bin>.elf inside an isolated ToolCall AgentDomain\n\
  /apply              3-way conflict-checked atomic commit to ext4 JBD2 WAL (WT_OP_APPLY)\n\
  /discard            Discard Checkout changes and open a clean worktree\n\
  /clear              Clear conversation history while preserving Checkout workspace\n\
  /exit               Release foreground TTY and exit (auto-reclaims clean Checkout)\n",
    );
}

fn handle_slash_command(
    line: &str,
    env: &mut HubAgentEnv,
    session: &mut AgentSession,
) -> bool {
    let mut parts = line.split_whitespace();
    let cmd = parts.next().unwrap_or("");
    match cmd {
        "/help" => print_chat_help(),
        "/diff" => match env.inner.read_wt_diff_text() {
            Ok(diff) => {
                print("[mini-pi] Checkout diff (/wt/");
                print(&env.wt_name);
                print("):\n");
                print(&diff);
                if !diff.ends_with('\n') {
                    print("\n");
                }
            }
            Err(e) => {
                let s = format!("[mini-pi] /diff error: {}\n", e.to_tool_result());
                print(&s);
            }
        },
        "/snap" => match env.wt_snap() {
            Ok(msg) => {
                print("[mini-pi] ");
                print(&msg);
                print("\n");
            }
            Err(e) => {
                let s = format!("[mini-pi] /snap error: {}\n", e.to_tool_result());
                print(&s);
            }
        },
        "/receipt" => match env.last_receipt {
            Some(ref r) => {
                let s = format_receipt(r);
                print(&s);
                print("\n");
            }
            None => print("[mini-pi] (no sandbox tool ExecutionReceipt recorded yet)\n"),
        },
        "/run" => {
            let rest = line.strip_prefix("/run").unwrap_or("").trim();
            let words = split_shell_words(rest);
            let Some(bin) = words.first() else {
                print("[mini-pi] Usage: /run <bin> [args...]\n");
                return false;
            };
            match env.execute_sandbox_tool(bin, &words[1..], false) {
                Ok(out) => {
                    print(&out);
                    if !out.ends_with('\n') {
                        print("\n");
                    }
                }
                Err(e) => {
                    let s = format!("[mini-pi] /run error: {}\n", e.to_tool_result());
                    print(&s);
                }
            }
        }
        "/apply" => {
            let rc = sys_wt_apply(env.inner.wt_id);
            if rc >= 0 {
                print("[mini-pi] /apply committed ");
                print_i64(rc);
                print(" Source file(s) via ext4 JBD2 WAL.\n");
                let _ = sys_wt_discard(env.inner.wt_id, WT_DISCARD_SYNC_FREE, 0);
                let _ = sys_wt_gc_drain();
                match env.recreate_checkout() {
                    Ok(new_id) => {
                        print("[mini-pi] Fresh Checkout ready: /wt/");
                        print(&env.wt_name);
                        print(" (id=");
                        print_u64(new_id);
                        print(")\n");
                    }
                    Err(e) => {
                        print("[mini-pi] WARN: failed to reopen clean Checkout: errno=");
                        print_i64(e);
                        print("\n");
                    }
                }
            } else if rc == ECONFLICT {
                print("[mini-pi] /apply ECONFLICT: base workspace changed concurrently (Checkout preserved).\n");
            } else {
                print("[mini-pi] /apply failed: errno=");
                print_i64(rc);
                print("\n");
            }
        }
        "/discard" => {
            let rc = sys_wt_discard(env.inner.wt_id, WT_DISCARD_SYNC_FREE, 0);
            let _ = sys_wt_gc_drain();
            if rc != 0 {
                print("[mini-pi] /discard failed: errno=");
                print_i64(rc);
                print("\n");
            } else {
                match env.recreate_checkout() {
                    Ok(new_id) => {
                        print("[mini-pi] Discarded changes; fresh Checkout /wt/");
                        print(&env.wt_name);
                        print(" (id=");
                        print_u64(new_id);
                        print(") ready.\n");
                    }
                    Err(e) => {
                        print("[mini-pi] /discard reopened Checkout failed: errno=");
                        print_i64(e);
                        print("\n");
                    }
                }
            }
        }
        "/clear" => {
            session.clear_history();
            print("[mini-pi] Conversation history cleared (Checkout workspace preserved).\n");
        }
        "/exit" | "/quit" => return true,
        other => {
            print("[mini-pi] Unknown slash command '");
            print(other);
            print("' (type /help)\n");
        }
    }
    false
}

fn dispatch_user_prompt(prompt: &str, env: &mut HubAgentEnv, session: &mut AgentSession) {
    if !env.online {
        print("[mini-pi] Offline: network unavailable for LLM turn (use /help for local commands).\n");
        return;
    }
    match session.send_user_turn(env, prompt) {
        Ok(outcome) => {
            print("\n[assistant] ");
            print(&outcome.final_reply);
            print("\n");
        }
        Err(e) => {
            let msg = format!("[mini-pi] Turn error: {e}\n");
            print(&msg);
        }
    }
}

pub fn run_chat_session(initial_prompt: Option<String>) -> ! {
    print("[mini-pi] === VexelOS Hub-and-Spoke Interactive Session (--chat) ===\n");

    let acquired_fg = sys_sandbox_tty_fg(1) == 0;

    let mut net_info = UserNetInfo::default();
    let net_ret = sys_net_info(&mut net_info);
    let online = net_ret >= 0 && net_info.nic_present != 0 && net_info.link_up != 0;

    let endpoint = if online {
        read_etc_endpoint()
            .or_else(read_ext4_tls_endpoint)
            .unwrap_or_else(|| {
                let gw = if net_info.gateway_be != 0 {
                    net_info.gateway_be
                } else {
                    FALLBACK_GATEWAY_BE
                };
                let host_header = format!("{}:{}", format_ipv4(ipv4_from_be(gw)), DEFAULT_LLM_PORT);
                ResolvedEndpoint {
                    use_tls: false,
                    ip_be: gw,
                    port: DEFAULT_LLM_PORT,
                    host_header,
                    server_name: None,
                    path: String::from("/v1/chat/completions"),
                    spki_pin: None,
                    api_key: None,
                    model: None,
                }
            })
    } else {
        ResolvedEndpoint {
            use_tls: false,
            ip_be: FALLBACK_GATEWAY_BE,
            port: DEFAULT_LLM_PORT,
            host_header: String::from("10.0.2.2:18080"),
            server_name: None,
            path: String::from("/v1/chat/completions"),
            spki_pin: None,
            api_key: None,
            model: None,
        }
    };

    if online {
        print("[mini-pi] NET UP: ");
        if endpoint.use_tls {
            print("https://");
        } else {
            print("http://");
        }
        print_ipv4(endpoint.ip_be);
        print(":");
        print_u64(u64::from(endpoint.port));
        print(&endpoint.path);
        print(" (60s inference timeout)\n");
    } else {
        print("[mini-pi] NET: offline (slash commands & isolated AgentDomain /run tools ready)\n");
    }

    let (wt_id, wt_name) = match HubAgentEnv::open_or_create_checkout() {
        Ok(pair) => pair,
        Err(errno) => {
            print("[mini-pi] ERROR: failed to create Checkout: errno=");
            print_i64(errno);
            print("\n");
            if acquired_fg {
                let _ = sys_sandbox_tty_fg(0);
            }
            sys_exit(3);
        }
    };

    let _ = sys_sandbox_bind_wt(wt_id);
    let _ = sys_sandbox_set_mem_quota(HUB_SESSION_QUOTA_PAGES);

    print("[mini-pi] Hub ready: wt=/wt/");
    print(&wt_name);
    print("(id=");
    print_u64(wt_id);
    print(") quota=Session(");
    print_u64(u64::from(HUB_SESSION_QUOTA_PAGES));
    print("p)->ToolCall(");
    print_u64(u64::from(HUB_TOOL_QUOTA_PAGES));
    print("p) | type /help or /exit\n");

    let mut cfg = AgentConfig::new(endpoint.host_header);
    cfg.endpoint_path = endpoint.path;
    cfg.use_tls = endpoint.use_tls;
    cfg.include_hub_tools = true;
    cfg.system_prompt = String::from(HUB_SYSTEM_PROMPT);
    if let Some(m) = endpoint.model {
        cfg.model = m;
    }
    if endpoint.use_tls
        && let Some(key) = endpoint.api_key
    {
        cfg.extra_headers
            .push((String::from("Authorization"), format!("Bearer {key}")));
    }

    let mut env = HubAgentEnv {
        inner: VexelAgentEnv {
            wt_id,
            llm_ip_be: endpoint.ip_be,
            llm_port: endpoint.port,
            use_tls: endpoint.use_tls,
            server_name: endpoint.server_name,
            spki_pin: endpoint.spki_pin,
        },
        online,
        wt_name,
        last_receipt: None,
    };
    let mut session = AgentSession::new(cfg);

    if let Some(prompt) = initial_prompt
        && !prompt.trim().is_empty()
    {
        if prompt.trim().starts_with('/') {
            let _ = handle_slash_command(prompt.trim(), &mut env, &mut session);
        } else {
            dispatch_user_prompt(prompt.trim(), &mut env, &mut session);
        }
    }

    let mut line_buf = [0u8; MAX_CHAT_LINE_BYTES];
    loop {
        print("you> ");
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
                if len < line_buf.len() {
                    line_buf[len] = b[0];
                    len += 1;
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

        let trimmed = core::str::from_utf8(&line_buf[..len])
            .unwrap_or("")
            .trim();

        if !trimmed.is_empty() {
            if trimmed.starts_with('/') {
                if handle_slash_command(trimmed, &mut env, &mut session) {
                    break;
                }
            } else {
                dispatch_user_prompt(trimmed, &mut env, &mut session);
            }
        }

        if got_eof {
            if len == 0 {
                print("\n");
            }
            break;
        }
    }

    let reclaimed = env.cleanup_if_clean_on_exit();
    print("[mini-pi] CHAT_EXIT ok (Checkout /wt/");
    print(&env.wt_name);
    if reclaimed {
        print(" auto-reclaimed)\n");
    } else {
        print(" preserved)\n");
    }
    if acquired_fg {
        let _ = sys_sandbox_tty_fg(0);
    }
    sys_exit(0);
}
