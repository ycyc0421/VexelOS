//! Hub-and-Spoke multi-turn interactive session (`mini_pi --chat` / `-i`).
//!
//! Architecture:
//! - Hub Coordinator retains foreground TTY ownership (`SANDBOX_OP_TTY_FG(1/0)`),
//!   persistent Checkout `/wt/pi-agent`, two-level `Session(384p) -> ToolCall(96p)` quota,
//!   and multi-turn `AgentSession` conversation history across `you> ` turns;
//! - Every `run_sandbox_tool` invocation executes inside a dedicated Stage 2A `AgentDomain`
//!   bound to the current Checkout (`DOMAIN_OP_CREATE` + `SYS_PIPE` + `SYS_FORK` +
//!   `DOMAIN_OP_ENTER` + `SYS_DUP2` + `SYS_EXECVE` -> `BranchContext` POSIX routing,
//!   hardware `.env` Secret blocking, zero network, `Worker` QoS, atomic reap on close,
//!   and unforgeable `DOMAIN_OP_RECEIPT` summary returned to both terminal and LLM).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use mini_pi_core::{
    AgentConfig, AgentEnv, AgentSession, HUB_SYSTEM_PROMPT, ToolError, format_ipv4, ipv4_from_be,
};

use crate::sys::{
    AGENT_ROLE_WORKER, DOMAIN_FLAG_AUTO_REAP, EACCES, ECAPMODE, ECONFLICT, EEXIST, EINTR, ENOENT,
    ExecutionReceipt, UserNetInfo, WT_DISCARD_SYNC_FREE, print, print_i64, print_ipv4, print_u64,
    sys_close, sys_domain_close, sys_domain_create, sys_domain_destroy, sys_domain_enter,
    sys_domain_receipt, sys_dup2, sys_execve, sys_exit, sys_fork, sys_net_info, sys_pipe, sys_read,
    sys_sandbox_bind_wt, sys_sandbox_set_mem_quota, sys_sandbox_set_role, sys_sandbox_tty_fg,
    sys_waitpid, sys_wt_apply, sys_wt_create, sys_wt_discard, sys_wt_gc_drain, sys_wt_snap,
};
use crate::{
    DEFAULT_LLM_PORT, FALLBACK_GATEWAY_BE, ResolvedEndpoint, VexelAgentEnv, read_etc_endpoint,
    read_ext4_tls_endpoint, to_nul_bytes,
};

const HUB_SESSION_QUOTA_PAGES: u32 = 384; // 1.5 MiB Session budget for Hub + multi-turn history
const HUB_TOOL_QUOTA_PAGES: u32 = 96; // 384 KiB tight ToolCall sub-domain budget
const MAX_TOOL_OUTPUT_BYTES: usize = 8192;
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

fn normalize_tool_bin(bin: &str) -> Result<String, ToolError> {
    let trimmed = bin.trim();
    if trimmed.is_empty() || trimmed.contains("..") || trimmed.bytes().any(|b| b == 0) {
        return Err(ToolError::Message(String::from("invalid tool binary name")));
    }
    if trimmed.starts_with('/') {
        if !trimmed.starts_with("/bin/") || !trimmed.ends_with(".elf") {
            return Err(ToolError::Message(format!(
                "only static /bin/*.elf tools are permitted (got '{trimmed}')"
            )));
        }
        return Ok(trimmed.to_string());
    }
    if trimmed.contains('/') {
        return Err(ToolError::Message(format!(
            "tool name must not contain '/' (got '{trimmed}')"
        )));
    }
    if trimmed.ends_with(".elf") {
        Ok(format!("/bin/{trimmed}"))
    } else {
        Ok(format!("/bin/{trimmed}.elf"))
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
        let mut chunk = [0u8; 512];
        loop {
            let n = sys_read(pipe_fds[0], &mut chunk);
            if n <= 0 {
                break;
            }
            let got = n as usize;
            if output.len() < MAX_TOOL_OUTPUT_BYTES {
                let take = (MAX_TOOL_OUTPUT_BYTES - output.len()).min(got);
                output.extend_from_slice(&chunk[..take]);
                if take < got {
                    truncated = true;
                }
            } else {
                truncated = true;
            }
        }
        let _ = sys_close(pipe_fds[0]);

        let mut child_status = 0i32;
        let _ = sys_waitpid(pid, &mut child_status);

        let mut receipt = ExecutionReceipt::default();
        let _ = sys_domain_close(dom_id, 0, Some(&mut receipt));
        let _ = sys_domain_receipt(dom_id, &mut receipt);
        let _ = sys_domain_destroy(dom_id);

        self.last_receipt = Some(receipt);
        let rcpt_line = format_receipt(&receipt);
        if echo_receipt {
            print(&rcpt_line);
            print("\n");
        }

        let mut text = String::from_utf8_lossy(&output).into_owned();
        if truncated {
            text.push_str("\n...(output truncated at 8192 bytes)");
        }
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&rcpt_line);
        Ok(text)
    }
}

impl AgentEnv for HubAgentEnv {
    fn list_files(&mut self, path: &str) -> Result<String, ToolError> {
        self.inner.list_files(path)
    }

    fn read_file(&mut self, path: &str) -> Result<String, ToolError> {
        self.inner.read_file(path)
    }

    fn write_file(&mut self, path: &str, content: &str) -> Result<String, ToolError> {
        self.inner.write_file(path, content)
    }

    fn wt_diff(&mut self) -> Result<String, ToolError> {
        self.inner.wt_diff()
    }

    fn probe_net(&mut self, ipv4: [u8; 4], port: u16) -> Result<String, ToolError> {
        self.inner.probe_net(ipv4, port)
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
  /exit               Release foreground TTY and exit (preserves uncommitted Checkout)\n",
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
            let Some(bin) = parts.next() else {
                print("[mini-pi] Usage: /run <bin> [args...]\n");
                return false;
            };
            let args: Vec<String> = parts.map(ToString::to_string).collect();
            match env.execute_sandbox_tool(bin, &args, false) {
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

    print("[mini-pi] CHAT_EXIT ok (Checkout /wt/");
    print(&env.wt_name);
    print(" preserved)\n");
    if acquired_fg {
        let _ = sys_sandbox_tty_fg(0);
    }
    sys_exit(0);
}
