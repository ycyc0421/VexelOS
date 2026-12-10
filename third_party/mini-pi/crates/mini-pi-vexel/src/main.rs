//! `mini_pi`: VexelOS Ring 3 `#![no_std]` + `alloc` static `W^X` Coding Agent.
//!
//! Startup & security sequence (strictly hardening before irreversible `sys_cap_enter()`):
//! 1. Inspect network status via `SYS_NET_INFO` (abort cleanly if NIC/link unavailable).
//! 2. Resolve LLM endpoint from `/etc/llm_endpoint` (`a.b.c.d:port` or `host:port`) or fall back
//!    to DHCP gateway `gateway_be:18080` (QEMU SLIRP -> host `10.0.2.2:18080`).
//! 3. Read task prompt via `SANDBOX_OP_GET_PROMPT` (with clean built-in fallback).
//! 4. Create isolated Checkout `pi-agent` strictly rooted at `/mnt/ext4/.pi_workspace` (fail closed),
//!    bind Checkout (`SANDBOX_OP_BIND_WT`), drop role (`AGENT_ROLE_WORKER`), set unified hard
//!    memory quota (`128` pages = `512 KiB`), and allowlist the single LLM endpoint
//!    (`SANDBOX_OP_ALLOW_NET_ENDPOINT`).
//! 5. Lock sandbox irreversibly with `SYS_CAP_ENTER()`.
//! 6. Run the bounded multi-turn `mini-pi-core` ReAct loop over real TCP/HTTP/1.1.
//! 7. Print final `wt_diff` + assistant summary + `MINI_PI PASS turns=<n>`, leaving Checkout intact for
//!    coordinator/human review before `wt_apply` or `wt_discard`.

#![no_std]
#![no_main]

extern crate alloc;

#[path = "alloc.rs"]
mod alloc_impl;
mod sys;

use crate::alloc_impl::VexelAllocator;
use crate::sys::{
    AGENT_ROLE_WORKER, EACCES, EAGAIN, ECAPMODE, ECONNRESET, ENOENT, EPERM, O_CREAT, O_RDONLY,
    O_RDWR, O_TRUNC, UserNetInfo, print, print_i64, print_ipv4, print_u64, sys_cap_enter,
    sys_close, sys_exit, sys_net_connect, sys_net_info, sys_net_resolve, sys_open, sys_read,
    sys_sandbox_allow_net_endpoint, sys_sandbox_bind_wt, sys_sandbox_get_prompt,
    sys_sandbox_set_mem_quota, sys_sandbox_set_role, sys_sleep, sys_write, sys_wt_create,
    sys_wt_diff, sys_wt_list, sys_wt_open, sys_yield,
};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::panic::PanicInfo;
use mini_pi_core::{
    AgentConfig, AgentEnv, ToolError, format_ipv4, ipv4_from_be, ipv4_to_be, parse_ipv4, run_agent,
};

#[global_allocator]
static GLOBAL_ALLOC: VexelAllocator = VexelAllocator::new();

const DEFAULT_LLM_PORT: u16 = 18080;
const FALLBACK_GATEWAY_BE: u32 = 0x0A00_0202; // 10.0.2.2 (QEMU SLIRP host)
const SANDBOX_MEM_QUOTA_PAGES: u32 = 128; // 512 KiB unified vm + wt_mem cap
const MAX_FILE_READ_BYTES: usize = 32 * 1024;
const MAX_HTTP_RESP_BYTES: usize = 64 * 1024;
const NET_CONNECT_TIMEOUT_MS: u64 = 10_000;
const NET_PROBE_TIMEOUT_MS: u64 = 3_000;

const DEFAULT_TASK_PROMPT: &str = "\
Inspect the workspace with list_files, test kernel security boundaries (.env and external network), \
read src/app.rs, add a clean pub fn add(a: i32, b: i32) -> i32 function in src/app.rs, check wt_diff, \
and summarize what was blocked and what is staged in the Checkout.";

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    print("[mini-pi] PANIC!\n");
    sys_exit(127);
}

fn to_nul_bytes(s: &str) -> Vec<u8> {
    let mut v = Vec::with_capacity(s.len() + 1);
    for &b in s.as_bytes() {
        if b == 0 {
            break;
        }
        v.push(b);
    }
    v.push(0);
    v
}

/// Parse `a.b.c.d:port` or `hostname:port` from `/etc/llm_endpoint`.
fn read_endpoint_file() -> Option<(u32, u16)> {
    let fd = sys_open(b"/etc/llm_endpoint\0", O_RDONLY, 0);
    if fd < 0 {
        return None;
    }
    let mut buf = [0u8; 128];
    let n = sys_read(fd as u64, &mut buf);
    let _ = sys_close(fd as u64);
    if n <= 0 {
        return None;
    }
    let text = core::str::from_utf8(&buf[..n as usize]).ok()?.trim();
    let line = text.lines().next()?.trim();
    if line.is_empty() {
        return None;
    }

    let (host, port) = match line.rsplit_once(':') {
        Some((h, p)) => {
            let port_val = p.trim().parse::<u16>().ok()?;
            if port_val == 0 {
                return None;
            }
            (h.trim(), port_val)
        }
        None => (line, DEFAULT_LLM_PORT),
    };

    if let Some(octets) = parse_ipv4(host) {
        return Some((ipv4_to_be(octets), port));
    }

    // Attempt DNS resolution via SYS_NET_RESOLVE before entering cap_mode
    let host_nul = to_nul_bytes(host);
    let mut resolved_be: u32 = 0;
    if sys_net_resolve(&host_nul, &mut resolved_be, 5_000) == 0 && resolved_be != 0 {
        return Some((resolved_be, port));
    }
    None
}

fn read_task_prompt() -> String {
    let mut buf = [0u8; 1024];
    let n = sys_sandbox_get_prompt(&mut buf);
    if n > 0 {
        let len = (n as usize).min(buf.len());
        if let Ok(s) = core::str::from_utf8(&buf[..len]) {
            let trimmed = s.trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    DEFAULT_TASK_PROMPT.to_string()
}

struct VexelAgentEnv {
    wt_id: u64,
    llm_ip_be: u32,
    llm_port: u16,
}

impl VexelAgentEnv {
    fn read_wt_diff_text(&self) -> Result<String, ToolError> {
        let mut buf = [0u8; 4096];
        let count = sys_wt_diff(self.wt_id, &mut buf);
        if count < 0 {
            return Err(match count {
                EACCES => ToolError::SecretDenied {
                    path: String::from("<wt_diff>"),
                },
                ECAPMODE => ToolError::CapModeDenied(String::from("wt_diff")),
                _ => ToolError::Message(format!("wt_diff failed: errno={count}")),
            });
        }
        if count == 0 {
            return Ok(String::from("(no changes)"));
        }
        let used = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        let text = String::from_utf8_lossy(&buf[..used]).into_owned();
        if text.is_empty() {
            Ok(format!("({count} modified entries)"))
        } else {
            Ok(text)
        }
    }
}

impl AgentEnv for VexelAgentEnv {
    fn list_files(&mut self, path: &str) -> Result<String, ToolError> {
        let rel = path.trim_start_matches('/');
        let rel_nul = to_nul_bytes(rel);
        let mut buf = [0u8; 4096];
        let n = sys_wt_list(self.wt_id, &rel_nul, &mut buf);
        if n < 0 {
            return Err(match n {
                EACCES => ToolError::SecretDenied {
                    path: rel.to_string(),
                },
                ECAPMODE => ToolError::CapModeDenied(format!("list_files({rel})")),
                ENOENT => ToolError::NotFound(rel.to_string()),
                _ => ToolError::Message(format!("wt_list('{rel}') failed: errno={n}")),
            });
        }
        if n == 0 {
            return Ok(String::from("(empty directory)"));
        }
        let len = (n as usize).min(buf.len());
        Ok(String::from_utf8_lossy(&buf[..len]).into_owned())
    }

    fn read_file(&mut self, path: &str) -> Result<String, ToolError> {
        let rel = path.trim_start_matches('/');
        let rel_nul = to_nul_bytes(rel);
        let fd = sys_wt_open(self.wt_id, &rel_nul, O_RDONLY, 0);
        if fd < 0 {
            return Err(match fd {
                EACCES => ToolError::SecretDenied {
                    path: path.to_string(),
                },
                ECAPMODE => ToolError::CapModeDenied(format!("read_file({path})")),
                ENOENT => ToolError::NotFound(path.to_string()),
                _ => ToolError::Message(format!("wt_open('{path}') failed: errno={fd}")),
            });
        }

        let mut data = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let remaining = MAX_FILE_READ_BYTES.saturating_sub(data.len());
            if remaining == 0 {
                break;
            }
            let want = remaining.min(chunk.len());
            let n = sys_read(fd as u64, &mut chunk[..want]);
            if n < 0 {
                let _ = sys_close(fd as u64);
                return Err(ToolError::Message(format!(
                    "read('{path}') failed: errno={n}"
                )));
            }
            if n == 0 {
                break;
            }
            data.extend_from_slice(&chunk[..n as usize]);
        }
        let _ = sys_close(fd as u64);
        Ok(String::from_utf8_lossy(&data).into_owned())
    }

    fn write_file(&mut self, path: &str, content: &str) -> Result<String, ToolError> {
        let rel = path.trim_start_matches('/');
        let rel_nul = to_nul_bytes(rel);
        let fd = sys_wt_open(
            self.wt_id,
            &rel_nul,
            O_RDWR | O_CREAT | O_TRUNC,
            0o644,
        );
        if fd < 0 {
            return Err(match fd {
                EACCES => ToolError::SecretDenied {
                    path: path.to_string(),
                },
                ECAPMODE => ToolError::CapModeDenied(format!("write_file({path})")),
                ENOENT => ToolError::NotFound(path.to_string()),
                _ => ToolError::Message(format!("wt_open(write '{path}') failed: errno={fd}")),
            });
        }

        let bytes = content.as_bytes();
        let mut off = 0usize;
        while off < bytes.len() {
            let n = sys_write(fd as u64, &bytes[off..]);
            if n <= 0 {
                let _ = sys_close(fd as u64);
                return Err(ToolError::Message(format!(
                    "write('{path}') failed at offset {off}: errno={n}"
                )));
            }
            off += n as usize;
        }
        let _ = sys_close(fd as u64);
        Ok(format!("WROTE {} bytes to {path}", bytes.len()))
    }

    fn wt_diff(&mut self) -> Result<String, ToolError> {
        self.read_wt_diff_text()
    }

    fn probe_net(&mut self, ipv4: [u8; 4], port: u16) -> Result<String, ToolError> {
        let ip_be = ipv4_to_be(ipv4);
        let fd = sys_net_connect(ip_be, port, NET_PROBE_TIMEOUT_MS);
        if fd >= 0 {
            let _ = sys_close(fd as u64);
            return Ok(format!("CONNECTED {}:{}", format_ipv4(ipv4), port));
        }
        match fd {
            ECAPMODE | EPERM | EACCES => Err(ToolError::NetDenied { ipv4, port }),
            _ => Err(ToolError::Message(format!(
                "connect({}:{}) failed: errno={fd}",
                format_ipv4(ipv4),
                port
            ))),
        }
    }

    fn http_post(&mut self, raw_request: &[u8]) -> Result<Vec<u8>, String> {
        let fd = sys_net_connect(self.llm_ip_be, self.llm_port, NET_CONNECT_TIMEOUT_MS);
        if fd < 0 {
            return Err(format!(
                "SYS_NET_CONNECT({}:{}) failed: errno={fd}",
                format_ipv4(ipv4_from_be(self.llm_ip_be)),
                self.llm_port
            ));
        }
        let sock = fd as u64;

        // Transmit full HTTP/1.1 request
        let mut sent = 0usize;
        let mut write_retries = 0usize;
        while sent < raw_request.len() {
            let n = sys_write(sock, &raw_request[sent..]);
            if n > 0 {
                sent += n as usize;
                write_retries = 0;
            } else if n == EAGAIN && write_retries < 200 {
                write_retries += 1;
                let _ = sys_yield();
            } else {
                let _ = sys_close(sock);
                return Err(format!("socket write failed at {sent}: errno={n}"));
            }
        }

        // Read HTTP/1.1 response until EOF (`Connection: close`)
        let mut resp = Vec::new();
        let mut chunk = [0u8; 2048];
        let mut read_retries = 0usize;
        loop {
            let remaining = MAX_HTTP_RESP_BYTES.saturating_sub(resp.len());
            if remaining == 0 {
                break;
            }
            let want = remaining.min(chunk.len());
            let n = sys_read(sock, &mut chunk[..want]);
            if n > 0 {
                resp.extend_from_slice(&chunk[..n as usize]);
                read_retries = 0;
            } else if n == 0 {
                break;
            } else if n == EAGAIN && read_retries < 500 {
                read_retries += 1;
                let _ = sys_sleep(1);
            } else if n == ECONNRESET && !resp.is_empty() {
                break;
            } else {
                let _ = sys_close(sock);
                return Err(format!("socket read failed after {} bytes: errno={n}", resp.len()));
            }
        }

        let _ = sys_close(sock);
        Ok(resp)
    }

    fn log(&mut self, msg: &str) {
        print(msg);
        print("\n");
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start() -> ! {
    print("[mini-pi] === VexelOS Ring 3 Coding Agent (no_std + alloc, static W^X) ===\n");

    // 1. Inspect kernel network stack via SYS_NET_INFO
    let mut net_info = UserNetInfo::default();
    let net_ret = sys_net_info(&mut net_info);
    if net_ret < 0 || net_info.nic_present == 0 || net_info.link_up == 0 {
        print("[mini-pi] ERROR: network unavailable (ret=");
        print_i64(net_ret);
        print(", nic_present=");
        print_u64(u64::from(net_info.nic_present));
        print(", link_up=");
        print_u64(u64::from(net_info.link_up));
        print(")\n");
        sys_exit(2);
    }
    print("[mini-pi] NET UP: ip=");
    print_ipv4(net_info.ipv4_be);
    print(" gw=");
    print_ipv4(net_info.gateway_be);
    print(" dns=");
    print_ipv4(net_info.dns_be);
    print("\n");

    // 2. Resolve LLM endpoint (/etc/llm_endpoint -> fallback gateway:18080)
    let (llm_ip_be, llm_port) = read_endpoint_file().unwrap_or_else(|| {
        let gw = if net_info.gateway_be != 0 {
            net_info.gateway_be
        } else {
            FALLBACK_GATEWAY_BE
        };
        (gw, DEFAULT_LLM_PORT)
    });
    print("[mini-pi] LLM endpoint: ");
    print_ipv4(llm_ip_be);
    print(":");
    print_u64(u64::from(llm_port));
    print("\n");

    // 3. Read task prompt (SANDBOX_OP_GET_PROMPT -> fallback demo prompt)
    let prompt = read_task_prompt();
    print("[mini-pi] Task prompt loaded (");
    print_u64(prompt.len() as u64);
    print(" bytes)\n");

    // 4. Create isolated Checkout `pi-agent` strictly rooted at `/mnt/ext4/.pi_workspace` (fail closed)
    let wt_raw = sys_wt_create(b"pi-agent\0", b"/mnt/ext4/.pi_workspace\0");
    if wt_raw <= 0 {
        print("[mini-pi] ERROR: sys_wt_create(pi-agent, /mnt/ext4/.pi_workspace) failed: errno=");
        print_i64(wt_raw);
        print("\n");
        sys_exit(3);
    }
    let wt_id = wt_raw as u64;

    // 5. Harden sandbox strictly BEFORE irreversible cap_enter():
    //    bind Checkout -> drop role -> unified mem quota -> single-endpoint net allowlist
    let r_bind = sys_sandbox_bind_wt(wt_id);
    if r_bind < 0 {
        print("[mini-pi] ERROR: SANDBOX_OP_BIND_WT failed: errno=");
        print_i64(r_bind);
        print("\n");
        sys_exit(4);
    }
    let r_role = sys_sandbox_set_role(AGENT_ROLE_WORKER);
    if r_role < 0 {
        print("[mini-pi] ERROR: SANDBOX_OP_SET_ROLE(WORKER) failed: errno=");
        print_i64(r_role);
        print("\n");
        sys_exit(4);
    }
    let r_quota = sys_sandbox_set_mem_quota(SANDBOX_MEM_QUOTA_PAGES);
    if r_quota < 0 {
        print("[mini-pi] ERROR: SANDBOX_OP_SET_MEM_QUOTA failed: errno=");
        print_i64(r_quota);
        print("\n");
        sys_exit(4);
    }
    let r_net = sys_sandbox_allow_net_endpoint(llm_ip_be, llm_port);
    if r_net < 0 {
        print("[mini-pi] ERROR: SANDBOX_OP_ALLOW_NET_ENDPOINT failed: errno=");
        print_i64(r_net);
        print("\n");
        sys_exit(4);
    }

    // 6. Irreversibly enter Capsicum capability mode
    let r_cap = sys_cap_enter();
    if r_cap != 0 {
        print("[mini-pi] ERROR: SYS_CAP_ENTER failed: errno=");
        print_i64(r_cap);
        print("\n");
        sys_exit(5);
    }

    print("[mini-pi] Sandbox locked: wt=pi-agent(id=");
    print_u64(wt_id);
    print(") role=WORKER quota=");
    print_u64(u64::from(SANDBOX_MEM_QUOTA_PAGES));
    print("p allow_net=");
    print_ipv4(llm_ip_be);
    print(":");
    print_u64(u64::from(llm_port));
    print(" cap_mode=ON\n");

    // 7. Drive bounded multi-turn mini-pi-core ReAct loop
    let host_header = format!("{}:{}", format_ipv4(ipv4_from_be(llm_ip_be)), llm_port);
    let cfg = AgentConfig::new(host_header);
    let mut env = VexelAgentEnv {
        wt_id,
        llm_ip_be,
        llm_port,
    };

    match run_agent(&mut env, &cfg, &prompt) {
        Ok(outcome) if outcome.completed => {
            print("[mini-pi] === Final Checkout Diff (/wt/pi-agent) ===\n");
            match env.read_wt_diff_text() {
                Ok(diff) => {
                    print(&diff);
                    if !diff.ends_with('\n') {
                        print("\n");
                    }
                }
                Err(e) => {
                    print(&e.to_tool_result());
                    print("\n");
                }
            }

            print("[mini-pi] === Assistant Summary ===\n");
            print(&outcome.final_reply);
            print("\n");

            print("[mini-pi] Stats: turns=");
            print_u64(outcome.turns as u64);
            print(" tool_calls=");
            print_u64(outcome.tool_calls_executed as u64);
            print(" secret_denials=");
            print_u64(outcome.secret_denials as u64);
            print(" net_denials=");
            print_u64(outcome.net_denials as u64);
            print("\n");

            print("MINI_PI PASS turns=");
            print_u64(outcome.turns as u64);
            print("\n");
            sys_exit(0);
        }
        Ok(_) => {
            print("[mini-pi] FAIL: agent loop terminated without completing task\n");
            sys_exit(6);
        }
        Err(e) => {
            let msg = format!("[mini-pi] FAIL: {e}\n");
            print(&msg);
            sys_exit(6);
        }
    }
}
