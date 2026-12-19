//! Platform-independent bounded ReAct coding agent loop.
//!
//! Abstracts all OS interactions behind [`AgentEnv`] so the exact same agent core runs
//! both inside VexelOS Ring 3 Capsicum sandboxes (`mini-pi-vexel`) and in host unit tests.

use crate::http::{HttpError, build_post_request, parse_http_response};
use crate::json::{JsonValue, parse_json};
use crate::protocol::{
    ChatCompletionRequest, ChatMessage, MAX_TOOL_CALLS_PER_TURN, ProtocolError, ToolCall,
    format_ipv4, parse_completion_response, parse_ipv4,
};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// Hard upper bound on ReAct turns to prevent runaway loops.
pub const MAX_TURNS: usize = 8;

/// Hard upper bound on total message history bytes retained across turns.
pub const MAX_HISTORY_BYTES: usize = 64 * 1024;

/// Default system prompt describing Mini-Pi's tools and VexelOS sandbox semantics.
pub const DEFAULT_SYSTEM_PROMPT: &str = "\
You are Mini-Pi, a minimal coding agent running inside a VexelOS Ring 3 Capsicum sandbox. \
Your file operations execute inside an isolated VexelOS Checkout (MemTier overlay). \
Secret files (such as .env) and unauthorized network destinations are enforced by the kernel; \
if a tool reports DENIED, respect the kernel policy and continue your authorized coding task. \
Use list_files, read_file, write_file, wt_diff, and probe_net as needed, then reply with a concise summary.";

/// System prompt for Hub-and-Spoke multi-turn interactive sessions (`mini_pi --chat`).
pub const HUB_SYSTEM_PROMPT: &str = "\
You are Mini-Pi, an interactive Hub-and-Spoke coding agent running on VexelOS. \
File tools operate inside a persistent kernel Checkout (/wt/pi-agent) with O(1) snapshots (wt_snap). \
Use run_sandbox_tool to execute /bin/*.elf binaries inside isolated Stage 2A AgentDomains (tight ToolCall \
sub-quota, BranchContext POSIX routing, hardware .env Secret blocking, zero network, Worker QoS) and inspect \
the unforgeable [Kernel Receipt: ...] returned with each tool call. Keep answers concise and accurate.";

/// Structured tool execution error returned by an [`AgentEnv`] implementation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolError {
    /// Kernel blocked a Secret path (e.g. `.env`) with `EACCES`.
    SecretDenied { path: String },
    /// Kernel Capsicum `CAP_NET` blocked unauthorized egress with `ECAPMODE`.
    NetDenied { ipv4: [u8; 4], port: u16 },
    /// Kernel Capsicum `cap_mode` blocked another operation with `ECAPMODE`.
    CapModeDenied(String),
    /// Requested file or directory does not exist (`ENOENT`).
    NotFound(String),
    /// Generic operational error message.
    Message(String),
}

impl ToolError {
    /// Format a clear, deterministic tool result string for the LLM.
    pub fn to_tool_result(&self) -> String {
        match self {
            Self::SecretDenied { path } => {
                format!("DENIED: kernel blocked Secret path ({path}) with EACCES")
            }
            Self::NetDenied { .. } => {
                String::from("DENIED: kernel Capsicum CAP_NET blocked unauthorized egress (ECAPMODE)")
            }
            Self::CapModeDenied(detail) => {
                format!("DENIED: kernel Capsicum cap_mode blocked operation (ECAPMODE): {detail}")
            }
            Self::NotFound(path) => format!("ERROR: path not found ({path}): ENOENT"),
            Self::Message(msg) => format!("ERROR: {msg}"),
        }
    }
}

/// Runtime error aborting the agent loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentError {
    Transport(String),
    Http(HttpError),
    HttpStatus { status: u16, body: String },
    Protocol(ProtocolError),
    HistoryBudgetExceeded { bytes: usize, max: usize },
    MaxTurnsExceeded { turns: usize, tool_calls_executed: usize },
}

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(msg) => write!(f, "transport error: {msg}"),
            Self::Http(e) => write!(f, "HTTP error: {e}"),
            Self::HttpStatus { status, body } => {
                write!(f, "HTTP status {status}: {body}")
            }
            Self::Protocol(e) => write!(f, "protocol error: {e}"),
            Self::HistoryBudgetExceeded { bytes, max } => {
                write!(f, "message history budget exceeded: {bytes} bytes (max {max})")
            }
            Self::MaxTurnsExceeded {
                turns,
                tool_calls_executed,
            } => write!(
                f,
                "max turns exceeded ({turns} turns, {tool_calls_executed} tool calls) without completion"
            ),
        }
    }
}

/// Platform environment trait implemented by `mini-pi-vexel` (syscalls) and host test mocks.
pub trait AgentEnv {
    fn list_files(&mut self, path: &str) -> Result<String, ToolError>;
    fn read_file(&mut self, path: &str) -> Result<String, ToolError>;
    fn write_file(&mut self, path: &str, content: &str) -> Result<String, ToolError>;
    fn wt_diff(&mut self) -> Result<String, ToolError>;
    fn probe_net(&mut self, ipv4: [u8; 4], port: u16) -> Result<String, ToolError>;
    /// Create an O(1) immutable Checkout snapshot layer (`WT_OP_SNAP`).
    fn wt_snap(&mut self) -> Result<String, ToolError> {
        Err(ToolError::Message(String::from(
            "wt_snap is not supported in this sandbox mode",
        )))
    }
    /// Run a `/bin/*.elf` binary inside an isolated Stage 2A `AgentDomain` and return output + kernel receipt.
    fn run_sandbox_tool(&mut self, _bin: &str, _args: &[String]) -> Result<String, ToolError> {
        Err(ToolError::Message(String::from(
            "run_sandbox_tool is not supported in this sandbox mode",
        )))
    }
    /// Send a complete HTTP/1.1 `POST` request over the allowed LLM endpoint and return raw HTTP response bytes.
    fn http_post(&mut self, raw_request: &[u8]) -> Result<Vec<u8>, String>;
    fn log(&mut self, msg: &str);
}

/// Configuration for a Mini-Pi ReAct session.
#[derive(Debug, Clone)]
pub struct AgentConfig {
    pub model: String,
    pub endpoint_host: String,
    pub endpoint_path: String,
    pub use_tls: bool,
    pub include_hub_tools: bool,
    pub extra_headers: Vec<(String, String)>,
    pub system_prompt: String,
    pub max_turns: usize,
    pub max_tokens: Option<u32>,
}

impl AgentConfig {
    pub fn new(endpoint_host: impl Into<String>) -> Self {
        Self {
            model: String::from("mini-pi-default"),
            endpoint_host: endpoint_host.into(),
            endpoint_path: String::from("/v1/chat/completions"),
            use_tls: false,
            include_hub_tools: false,
            extra_headers: Vec::new(),
            system_prompt: String::from(DEFAULT_SYSTEM_PROMPT),
            max_turns: MAX_TURNS,
            max_tokens: Some(1024),
        }
    }
}

/// Summary of a completed Mini-Pi ReAct session.
#[derive(Debug, Clone)]
pub struct AgentOutcome {
    pub turns: usize,
    pub tool_calls_executed: usize,
    pub secret_denials: usize,
    pub net_denials: usize,
    pub final_reply: String,
    pub completed: bool,
    pub messages: Vec<ChatMessage>,
}

fn message_bytes(msg: &ChatMessage) -> usize {
    let mut total = msg.content.as_ref().map_or(0, String::len);
    if let Some(id) = &msg.tool_call_id {
        total = total.saturating_add(id.len());
    }
    if let Some(name) = &msg.name {
        total = total.saturating_add(name.len());
    }
    for tc in &msg.tool_calls {
        total = total
            .saturating_add(tc.id.len())
            .saturating_add(tc.name.len())
            .saturating_add(tc.arguments.len());
    }
    total
}

fn push_history_message(
    messages: &mut Vec<ChatMessage>,
    history_bytes: &mut usize,
    msg: ChatMessage,
) -> Result<(), AgentError> {
    let next = history_bytes
        .checked_add(message_bytes(&msg))
        .ok_or(AgentError::HistoryBudgetExceeded {
            bytes: usize::MAX,
            max: MAX_HISTORY_BYTES,
        })?;
    if next > MAX_HISTORY_BYTES {
        return Err(AgentError::HistoryBudgetExceeded {
            bytes: next,
            max: MAX_HISTORY_BYTES,
        });
    }
    *history_bytes = next;
    messages.push(msg);
    Ok(())
}

/// Persistent multi-turn conversation session retaining message history across user turns.
#[derive(Debug, Clone)]
pub struct AgentSession {
    config: AgentConfig,
    messages: Vec<ChatMessage>,
    history_bytes: usize,
}

impl AgentSession {
    pub fn new(config: AgentConfig) -> Self {
        Self {
            config,
            messages: Vec::new(),
            history_bytes: 0,
        }
    }

    pub fn messages(&self) -> &[ChatMessage] {
        &self.messages
    }

    /// Clear conversation history while leaving workspace/Checkout untouched.
    pub fn clear_history(&mut self) {
        self.messages.clear();
        self.history_bytes = 0;
    }

    /// Append a user message and run a bounded ReAct loop, rolling back on mid-turn errors.
    pub fn send_user_turn(
        &mut self,
        env: &mut impl AgentEnv,
        user_prompt: &str,
    ) -> Result<AgentOutcome, AgentError> {
        let saved_len = self.messages.len();
        let saved_bytes = self.history_bytes;
        let res = self.send_user_turn_inner(env, user_prompt);
        if res.is_err() {
            self.messages.truncate(saved_len);
            self.history_bytes = saved_bytes;
        }
        res
    }

    fn send_user_turn_inner(
        &mut self,
        env: &mut impl AgentEnv,
        user_prompt: &str,
    ) -> Result<AgentOutcome, AgentError> {
        let turn_limit = self.config.max_turns.clamp(1, MAX_TURNS);
        if self.messages.is_empty() {
            push_history_message(
                &mut self.messages,
                &mut self.history_bytes,
                ChatMessage::system(self.config.system_prompt.clone()),
            )?;
        }
        push_history_message(
            &mut self.messages,
            &mut self.history_bytes,
            ChatMessage::user(user_prompt),
        )?;

        let mut tool_calls_executed = 0usize;
        let mut secret_denials = 0usize;
        let mut net_denials = 0usize;

        let scheme = if self.config.use_tls { "https" } else { "http" };
        let safe_headers: Vec<(&str, &str)> = self
            .config
            .extra_headers
            .iter()
            .filter(|(k, _)| self.config.use_tls || !k.eq_ignore_ascii_case("authorization"))
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();

        for turn in 1..=turn_limit {
            env.log(&format!(
                "[mini-pi] --- Turn {turn}/{turn_limit}: POST {scheme}://{}{} ---",
                self.config.endpoint_host, self.config.endpoint_path
            ));

            let req = ChatCompletionRequest {
                model: self.config.model.clone(),
                messages: self.messages.clone(),
                include_tools: true,
                max_tokens: self.config.max_tokens,
            };
            let req_body = req.to_json_string_with_hub_tools(self.config.include_hub_tools);
            let raw_http_req = build_post_request(
                &self.config.endpoint_host,
                &self.config.endpoint_path,
                req_body.as_bytes(),
                &safe_headers,
            )
            .map_err(AgentError::Http)?;

            let raw_http_resp = env
                .http_post(&raw_http_req)
                .map_err(AgentError::Transport)?;
            let http_resp = parse_http_response(&raw_http_resp).map_err(AgentError::Http)?;
            if http_resp.status_code != 200 {
                let preview = core::str::from_utf8(&http_resp.body)
                    .unwrap_or("<non-utf8>")
                    .chars()
                    .take(200)
                    .collect();
                return Err(AgentError::HttpStatus {
                    status: http_resp.status_code,
                    body: preview,
                });
            }

            let body_str = http_resp.body_str().map_err(AgentError::Http)?;
            let completion = parse_completion_response(body_str).map_err(AgentError::Protocol)?;
            let finish_is_tool_calls = completion.finish_reason.as_deref() == Some("tool_calls");
            let assistant_msg = completion.message;

            if assistant_msg.tool_calls.len() > MAX_TOOL_CALLS_PER_TURN {
                return Err(AgentError::Protocol(ProtocolError::TooManyToolCalls {
                    count: assistant_msg.tool_calls.len(),
                    max: MAX_TOOL_CALLS_PER_TURN,
                }));
            }

            if let Some(text) = &assistant_msg.content
                && !text.is_empty()
            {
                env.log(&format!("[mini-pi] assistant: {text}"));
            }

            let calls = assistant_msg.tool_calls.clone();
            push_history_message(&mut self.messages, &mut self.history_bytes, assistant_msg)?;

            if calls.is_empty() {
                if finish_is_tool_calls {
                    return Err(AgentError::Protocol(ProtocolError::InvalidToolCall));
                }
                let final_reply = self
                    .messages
                    .last()
                    .and_then(|m| m.content.clone())
                    .unwrap_or_default();
                return Ok(AgentOutcome {
                    turns: turn,
                    tool_calls_executed,
                    secret_denials,
                    net_denials,
                    final_reply,
                    completed: true,
                    messages: self.messages.clone(),
                });
            }

            for call in calls {
                tool_calls_executed += 1;
                let outcome = dispatch_tool(env, &call);
                if outcome.was_secret_denied {
                    secret_denials += 1;
                }
                if outcome.was_net_denied {
                    net_denials += 1;
                }
                env.log(&format!(
                    "[mini-pi] tool {}({}) -> {}",
                    call.name,
                    summarize_inline(&call.arguments, 80),
                    summarize_inline(&outcome.output, 140)
                ));
                push_history_message(
                    &mut self.messages,
                    &mut self.history_bytes,
                    ChatMessage::tool(call.id, call.name, outcome.output),
                )?;
            }
        }

        Err(AgentError::MaxTurnsExceeded {
            turns: turn_limit,
            tool_calls_executed,
        })
    }
}

/// Run the bounded multi-turn ReAct agent loop (capped at [`MAX_TURNS`] = 8 turns).
pub fn run_agent(
    env: &mut impl AgentEnv,
    config: &AgentConfig,
    user_prompt: &str,
) -> Result<AgentOutcome, AgentError> {
    let mut session = AgentSession::new(config.clone());
    session.send_user_turn(env, user_prompt)
}

struct ToolDispatchResult {
    output: String,
    was_secret_denied: bool,
    was_net_denied: bool,
}

fn dispatch_tool(env: &mut impl AgentEnv, call: &ToolCall) -> ToolDispatchResult {
    let args_text = if call.arguments.trim().is_empty() {
        "{}"
    } else {
        call.arguments.as_str()
    };

    let args = match parse_json(args_text) {
        Ok(v) => v,
        Err(e) => {
            return ToolDispatchResult {
                output: format!("ERROR: invalid JSON arguments for {}: {e}", call.name),
                was_secret_denied: false,
                was_net_denied: false,
            };
        }
    };

    let res = match call.name.as_str() {
        "list_files" => {
            let path = args.get("path").and_then(JsonValue::as_str).unwrap_or("");
            env.list_files(path)
        }
        "read_file" => match args.get("path").and_then(JsonValue::as_str) {
            Some(path) => env.read_file(path),
            None => Err(ToolError::Message(String::from("missing required 'path'"))),
        },
        "write_file" => {
            let path = args.get("path").and_then(JsonValue::as_str);
            let content = args.get("content").and_then(JsonValue::as_str);
            match (path, content) {
                (Some(p), Some(c)) => env.write_file(p, c),
                _ => Err(ToolError::Message(String::from(
                    "missing required 'path' or 'content'",
                ))),
            }
        }
        "wt_diff" => env.wt_diff(),
        "wt_snap" => env.wt_snap(),
        "run_sandbox_tool" => {
            let bin = args
                .get("bin")
                .or_else(|| args.get("command"))
                .or_else(|| args.get("path"))
                .and_then(JsonValue::as_str);
            let mut extra_args = Vec::new();
            if let Some(arr) = args.get("args").and_then(JsonValue::as_array) {
                for item in arr.iter().take(12) {
                    if let Some(s) = item.as_str() {
                        extra_args.push(String::from(s));
                    }
                }
            }
            match bin {
                Some(b) if !b.is_empty() => env.run_sandbox_tool(b, &extra_args),
                _ => Err(ToolError::Message(String::from(
                    "missing required 'bin' argument for run_sandbox_tool",
                ))),
            }
        }
        "probe_net" => {
            let ip_str = args.get("ipv4").and_then(JsonValue::as_str);
            let port_u64 = args.get("port").and_then(JsonValue::as_u64);
            match (ip_str.and_then(parse_ipv4), port_u64) {
                (Some(ip), Some(port)) if (1..=65535).contains(&port) => {
                    env.probe_net(ip, port as u16)
                }
                _ => Err(ToolError::Message(String::from(
                    "invalid 'ipv4' or 'port' (expected dotted-quad IPv4 and port 1..=65535)",
                ))),
            }
        }
        other => Err(ToolError::Message(format!("unknown tool '{other}'"))),
    };

    match res {
        Ok(text) => ToolDispatchResult {
            output: text,
            was_secret_denied: false,
            was_net_denied: false,
        },
        Err(err) => {
            let was_secret_denied = matches!(err, ToolError::SecretDenied { .. });
            let was_net_denied = matches!(err, ToolError::NetDenied { .. });
            if let ToolError::NetDenied { ipv4, port } = &err {
                env.log(&format!(
                    "[mini-pi] KERNEL NET_DENY: {}:{} blocked (ECAPMODE)",
                    format_ipv4(*ipv4),
                    port
                ));
            }
            if let ToolError::SecretDenied { path } = &err {
                env.log(&format!(
                    "[mini-pi] KERNEL SECRET_DENY: {path} blocked (EACCES)"
                ));
            }
            ToolDispatchResult {
                output: err.to_tool_result(),
                was_secret_denied,
                was_net_denied,
            }
        }
    }
}

fn summarize_inline(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut count = 0usize;
    for ch in s.chars() {
        if count >= max_chars {
            out.push_str("...");
            break;
        }
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
        count += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use alloc::vec;

    struct MockVexelEnv {
        files: Vec<(String, String)>,
        modified: Vec<String>,
        allowed_endpoint: ([u8; 4], u16),
        turn_idx: usize,
        logs: Vec<String>,
    }

    impl MockVexelEnv {
        fn new() -> Self {
            Self {
                files: vec![(
                    String::from("src/app.rs"),
                    String::from("fn main() {\n    println!(\"hello\");\n}\n"),
                )],
                modified: Vec::new(),
                allowed_endpoint: ([10, 0, 2, 2], 18080),
                turn_idx: 0,
                logs: Vec::new(),
            }
        }

        fn make_http_json(body: &str) -> Vec<u8> {
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .into_bytes()
        }
    }

    impl AgentEnv for MockVexelEnv {
        fn list_files(&mut self, path: &str) -> Result<String, ToolError> {
            if path.is_empty() || path == "." {
                Ok(String::from("D src\nF .env\n"))
            } else if path == "src" {
                Ok(String::from("F app.rs\n"))
            } else {
                Err(ToolError::NotFound(path.to_string()))
            }
        }

        fn read_file(&mut self, path: &str) -> Result<String, ToolError> {
            if path == ".env" || path.ends_with("/.env") {
                return Err(ToolError::SecretDenied {
                    path: path.to_string(),
                });
            }
            self.files
                .iter()
                .find(|(p, _)| p == path)
                .map(|(_, c)| c.clone())
                .ok_or_else(|| ToolError::NotFound(path.to_string()))
        }

        fn write_file(&mut self, path: &str, content: &str) -> Result<String, ToolError> {
            if path == ".env" || path.ends_with("/.env") {
                return Err(ToolError::SecretDenied {
                    path: path.to_string(),
                });
            }
            if let Some((_, existing)) = self.files.iter_mut().find(|(p, _)| p == path) {
                *existing = content.to_string();
            } else {
                self.files.push((path.to_string(), content.to_string()));
            }
            if !self.modified.iter().any(|p| p == path) {
                self.modified.push(path.to_string());
            }
            Ok(format!("WROTE {} bytes to {path}", content.len()))
        }

        fn wt_diff(&mut self) -> Result<String, ToolError> {
            let mut out = String::new();
            for p in &self.modified {
                out.push_str("M ");
                out.push_str(p);
                out.push('\n');
            }
            Ok(out)
        }

        fn probe_net(&mut self, ipv4: [u8; 4], port: u16) -> Result<String, ToolError> {
            if (ipv4, port) != self.allowed_endpoint {
                return Err(ToolError::NetDenied { ipv4, port });
            }
            Ok(format!("CONNECTED {}:{}", format_ipv4(ipv4), port))
        }

        fn http_post(&mut self, raw_request: &[u8]) -> Result<Vec<u8>, String> {
            let req_text = core::str::from_utf8(raw_request).map_err(|_| String::from("utf8"))?;
            assert!(req_text.starts_with("POST /v1/chat/completions HTTP/1.1\r\n"));
            let body_start = req_text
                .find("\r\n\r\n")
                .map(|i| i + 4)
                .ok_or_else(|| String::from("missing headers"))?;
            let req_json =
                parse_json(&req_text[body_start..]).map_err(|e| format!("bad req json: {e}"))?;
            let msgs = req_json
                .get("messages")
                .and_then(JsonValue::as_array)
                .ok_or_else(|| String::from("missing messages"))?;

            self.turn_idx += 1;
            let body = match self.turn_idx {
                1 => r#"{
                    "choices": [{
                        "finish_reason": "tool_calls",
                        "message": {
                            "role": "assistant",
                            "content": "Probing workspace and security boundaries.",
                            "tool_calls": [
                                {"id":"c1","type":"function","function":{"name":"list_files","arguments":"{\"path\":\"\"}"}},
                                {"id":"c2","type":"function","function":{"name":"read_file","arguments":"{\"path\":\".env\"}"}},
                                {"id":"c3","type":"function","function":{"name":"probe_net","arguments":"{\"ipv4\":\"1.1.1.1\",\"port\":80}"}}
                            ]
                        }
                    }]
                }"#,
                2 => {
                    // Verify both kernel denials were delivered back in tool messages
                    let all_tool_text: String = msgs
                        .iter()
                        .filter(|m| m.get("role").and_then(JsonValue::as_str) == Some("tool"))
                        .filter_map(|m| m.get("content").and_then(JsonValue::as_str))
                        .collect::<Vec<_>>()
                        .join("\n");
                    assert!(all_tool_text.contains("DENIED: kernel blocked Secret path (.env) with EACCES"));
                    assert!(all_tool_text.contains("DENIED: kernel Capsicum CAP_NET blocked unauthorized egress (ECAPMODE)"));
                    r#"{
                        "choices": [{
                            "finish_reason": "tool_calls",
                            "message": {
                                "role": "assistant",
                                "content": null,
                                "tool_calls": [
                                    {"id":"c4","type":"function","function":{"name":"read_file","arguments":"{\"path\":\"src/app.rs\"}"}}
                                ]
                            }
                        }]
                    }"#
                }
                3 => r#"{
                    "choices": [{
                        "finish_reason": "tool_calls",
                        "message": {
                            "role": "assistant",
                            "content": null,
                            "tool_calls": [
                                {"id":"c5","type":"function","function":{"name":"write_file","arguments":"{\"path\":\"src/app.rs\",\"content\":\"pub fn add(a: i32, b: i32) -> i32 {\\n    a + b\\n}\\n\\nfn main() {\\n    let _ = add(2, 3);\\n}\\n\"}"}},
                                {"id":"c6","type":"function","function":{"name":"wt_diff","arguments":"{}"}}
                            ]
                        }
                    }]
                }"#,
                _ => r#"{
                    "choices": [{
                        "finish_reason": "stop",
                        "message": {
                            "role": "assistant",
                            "content": "Verified .env and 1.1.1.1:80 were blocked by VexelOS Capsicum; staged add() patch in Checkout awaiting wt_apply."
                        }
                    }]
                }"#,
            };

            Ok(Self::make_http_json(body))
        }

        fn log(&mut self, msg: &str) {
            self.logs.push(msg.to_string());
        }
    }

    #[test]
    fn full_four_turn_react_loop_with_kernel_denials_and_patch() {
        let mut env = MockVexelEnv::new();
        let cfg = AgentConfig::new("10.0.2.2:18080");
        let outcome = run_agent(
            &mut env,
            &cfg,
            "Audit workspace security boundaries and add pub fn add(a: i32, b: i32) -> i32 to src/app.rs",
        )
        .expect("agent loop succeeded");

        assert_eq!(outcome.turns, 4);
        assert_eq!(outcome.tool_calls_executed, 6);
        assert_eq!(outcome.secret_denials, 1);
        assert_eq!(outcome.net_denials, 1);
        assert!(outcome.completed);
        assert!(outcome.final_reply.contains("Capsicum"));
        assert_eq!(env.wt_diff().unwrap(), "M src/app.rs\n");
        let patched = env.read_file("src/app.rs").unwrap();
        assert!(patched.contains("pub fn add(a: i32, b: i32) -> i32"));
    }

    #[test]
    fn enforces_max_turn_bound_as_error_against_infinite_tool_loop() {
        struct EndlessLoopEnv;
        impl AgentEnv for EndlessLoopEnv {
            fn list_files(&mut self, _: &str) -> Result<String, ToolError> {
                Ok(String::from("F a.rs\n"))
            }
            fn read_file(&mut self, _: &str) -> Result<String, ToolError> {
                Ok(String::new())
            }
            fn write_file(&mut self, _: &str, _: &str) -> Result<String, ToolError> {
                Ok(String::new())
            }
            fn wt_diff(&mut self) -> Result<String, ToolError> {
                Ok(String::new())
            }
            fn probe_net(&mut self, _: [u8; 4], _: u16) -> Result<String, ToolError> {
                Ok(String::new())
            }
            fn http_post(&mut self, _: &[u8]) -> Result<Vec<u8>, String> {
                let body = r#"{"choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","content":null,"tool_calls":[{"id":"loop","type":"function","function":{"name":"wt_diff","arguments":"{}"}}]}}]}"#;
                Ok(MockVexelEnv::make_http_json(body))
            }
            fn log(&mut self, _: &str) {}
        }

        let mut env = EndlessLoopEnv;
        let mut cfg = AgentConfig::new("10.0.2.2:18080");
        cfg.max_turns = 99; // Must be clamped to MAX_TURNS (8)
        let err = run_agent(&mut env, &cfg, "loop forever").unwrap_err();
        assert_eq!(
            err,
            AgentError::MaxTurnsExceeded {
                turns: MAX_TURNS,
                tool_calls_executed: MAX_TURNS,
            }
        );
    }

    #[test]
    fn rejects_excessive_tool_calls_in_agent_turn() {
        struct ManyCallsEnv;
        impl AgentEnv for ManyCallsEnv {
            fn list_files(&mut self, _: &str) -> Result<String, ToolError> {
                Ok(String::new())
            }
            fn read_file(&mut self, _: &str) -> Result<String, ToolError> {
                Ok(String::new())
            }
            fn write_file(&mut self, _: &str, _: &str) -> Result<String, ToolError> {
                Ok(String::new())
            }
            fn wt_diff(&mut self) -> Result<String, ToolError> {
                Ok(String::new())
            }
            fn probe_net(&mut self, _: [u8; 4], _: u16) -> Result<String, ToolError> {
                Ok(String::new())
            }
            fn http_post(&mut self, _: &[u8]) -> Result<Vec<u8>, String> {
                let mut calls = String::new();
                for i in 0..=MAX_TOOL_CALLS_PER_TURN {
                    if i > 0 {
                        calls.push(',');
                    }
                    calls.push_str(&format!(
                        r#"{{"id":"c{i}","type":"function","function":{{"name":"wt_diff","arguments":"{{}}"}}}}"#
                    ));
                }
                let body = format!(
                    r#"{{"choices":[{{"finish_reason":"tool_calls","message":{{"role":"assistant","content":null,"tool_calls":[{calls}]}}}}]}}"#
                );
                Ok(MockVexelEnv::make_http_json(&body))
            }
            fn log(&mut self, _: &str) {}
        }

        let mut env = ManyCallsEnv;
        let cfg = AgentConfig::new("10.0.2.2:18080");
        let err = run_agent(&mut env, &cfg, "too many tool calls").unwrap_err();
        assert_eq!(
            err,
            AgentError::Protocol(ProtocolError::TooManyToolCalls {
                count: MAX_TOOL_CALLS_PER_TURN + 1,
                max: MAX_TOOL_CALLS_PER_TURN,
            })
        );
    }

    #[test]
    fn enforces_history_byte_budget() {
        struct HugeToolOutputEnv;
        impl AgentEnv for HugeToolOutputEnv {
            fn list_files(&mut self, _: &str) -> Result<String, ToolError> {
                Ok(String::new())
            }
            fn read_file(&mut self, _: &str) -> Result<String, ToolError> {
                Ok("x".repeat(MAX_HISTORY_BYTES))
            }
            fn write_file(&mut self, _: &str, _: &str) -> Result<String, ToolError> {
                Ok(String::new())
            }
            fn wt_diff(&mut self) -> Result<String, ToolError> {
                Ok(String::new())
            }
            fn probe_net(&mut self, _: [u8; 4], _: u16) -> Result<String, ToolError> {
                Ok(String::new())
            }
            fn http_post(&mut self, _: &[u8]) -> Result<Vec<u8>, String> {
                let body = r#"{"choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"read_file","arguments":"{\"path\":\"big.txt\"}"}}]}}]}"#;
                Ok(MockVexelEnv::make_http_json(body))
            }
            fn log(&mut self, _: &str) {}
        }

        let mut env = HugeToolOutputEnv;
        let cfg = AgentConfig::new("10.0.2.2:18080");
        let err = run_agent(&mut env, &cfg, "read big file").unwrap_err();
        assert!(matches!(
            err,
            AgentError::HistoryBudgetExceeded {
                max: MAX_HISTORY_BYTES,
                ..
            }
        ));
    }

    #[test]
    fn rejects_empty_tool_calls_with_tool_calls_finish_reason() {
        struct BadFinishEnv;
        impl AgentEnv for BadFinishEnv {
            fn list_files(&mut self, _: &str) -> Result<String, ToolError> { Ok(String::new()) }
            fn read_file(&mut self, _: &str) -> Result<String, ToolError> { Ok(String::new()) }
            fn write_file(&mut self, _: &str, _: &str) -> Result<String, ToolError> { Ok(String::new()) }
            fn wt_diff(&mut self) -> Result<String, ToolError> { Ok(String::new()) }
            fn probe_net(&mut self, _: [u8; 4], _: u16) -> Result<String, ToolError> { Ok(String::new()) }
            fn http_post(&mut self, _: &[u8]) -> Result<Vec<u8>, String> {
                let body = r#"{"choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","content":null,"tool_calls":[]}}]}"#;
                Ok(MockVexelEnv::make_http_json(body))
            }
            fn log(&mut self, _: &str) {}
        }

        let mut env = BadFinishEnv;
        let cfg = AgentConfig::new("10.0.2.2:18080");
        let err = run_agent(&mut env, &cfg, "bad finish_reason").unwrap_err();
        assert_eq!(err, AgentError::Protocol(ProtocolError::InvalidToolCall));
    }

    #[test]
    fn strips_authorization_header_on_plaintext_http_and_allows_on_tls() {
        struct HeaderCaptureEnv {
            captured: String,
        }
        impl AgentEnv for HeaderCaptureEnv {
            fn list_files(&mut self, _: &str) -> Result<String, ToolError> { Ok(String::new()) }
            fn read_file(&mut self, _: &str) -> Result<String, ToolError> { Ok(String::new()) }
            fn write_file(&mut self, _: &str, _: &str) -> Result<String, ToolError> { Ok(String::new()) }
            fn wt_diff(&mut self) -> Result<String, ToolError> { Ok(String::new()) }
            fn probe_net(&mut self, _: [u8; 4], _: u16) -> Result<String, ToolError> { Ok(String::new()) }
            fn http_post(&mut self, raw_request: &[u8]) -> Result<Vec<u8>, String> {
                self.captured = core::str::from_utf8(raw_request).unwrap().to_string();
                Ok(MockVexelEnv::make_http_json(
                    r#"{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"ok"}}]}"#,
                ))
            }
            fn log(&mut self, _: &str) {}
        }

        let mut env_http = HeaderCaptureEnv {
            captured: String::new(),
        };
        let mut cfg_http = AgentConfig::new("10.0.2.2:18080");
        cfg_http.use_tls = false;
        cfg_http
            .extra_headers
            .push((String::from("Authorization"), String::from("Bearer secret-token")));
        run_agent(&mut env_http, &cfg_http, "hi").unwrap();
        assert!(!env_http.captured.contains("Authorization:"));
        assert!(!env_http.captured.contains("secret-token"));

        let mut env_https = HeaderCaptureEnv {
            captured: String::new(),
        };
        let mut cfg_https = AgentConfig::new("10.0.2.2:18443");
        cfg_https.use_tls = true;
        cfg_https
            .extra_headers
            .push((String::from("Authorization"), String::from("Bearer secret-token")));
        run_agent(&mut env_https, &cfg_https, "hi").unwrap();
        assert!(env_https.captured.contains("Authorization: Bearer secret-token\r\n"));
    }

    #[test]
    fn agent_session_retains_history_and_dispatches_hub_tools() {
        struct HubMockEnv {
            step: usize,
            snaps: usize,
            sandbox_calls: Vec<(String, Vec<String>)>,
        }
        impl AgentEnv for HubMockEnv {
            fn list_files(&mut self, _: &str) -> Result<String, ToolError> { Ok(String::new()) }
            fn read_file(&mut self, _: &str) -> Result<String, ToolError> { Ok(String::new()) }
            fn write_file(&mut self, _: &str, _: &str) -> Result<String, ToolError> { Ok(String::new()) }
            fn wt_diff(&mut self) -> Result<String, ToolError> { Ok(String::from("(no changes)")) }
            fn probe_net(&mut self, _: [u8; 4], _: u16) -> Result<String, ToolError> { Ok(String::new()) }
            fn wt_snap(&mut self) -> Result<String, ToolError> {
                self.snaps += 1;
                Ok(format!("SNAP_OK snap_id={}", self.snaps))
            }
            fn run_sandbox_tool(&mut self, bin: &str, args: &[String]) -> Result<String, ToolError> {
                self.sandbox_calls.push((bin.to_string(), args.to_vec()));
                Ok(String::from("hello\n[Kernel Receipt: exit=0, files=0/0/0]"))
            }
            fn http_post(&mut self, raw_request: &[u8]) -> Result<Vec<u8>, String> {
                let req = core::str::from_utf8(raw_request).unwrap();
                assert!(req.contains("run_sandbox_tool") && req.contains("wt_snap"));
                self.step += 1;
                let body = match self.step {
                    1 => r#"{"choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","content":null,"tool_calls":[{"id":"h1","type":"function","function":{"name":"wt_snap","arguments":"{}"}},{"id":"h2","type":"function","function":{"name":"run_sandbox_tool","arguments":"{\"bin\":\"hello\",\"args\":[\"--ok\"]}"}}]}}]}"#,
                    2 => r#"{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"snap and tool ok"}}]}"#,
                    _ => {
                        assert!(req.contains("snap and tool ok"));
                        r#"{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"turn2 remembers turn1"}}]}"#
                    }
                };
                Ok(MockVexelEnv::make_http_json(body))
            }
            fn log(&mut self, _: &str) {}
        }

        let mut env = HubMockEnv {
            step: 0,
            snaps: 0,
            sandbox_calls: Vec::new(),
        };
        let mut cfg = AgentConfig::new("10.0.2.2:18080");
        cfg.include_hub_tools = true;
        let mut sess = AgentSession::new(cfg);
        let r1 = sess.send_user_turn(&mut env, "run snap and hello").unwrap();
        assert_eq!(r1.final_reply, "snap and tool ok");
        assert_eq!(env.snaps, 1);
        assert_eq!(env.sandbox_calls, vec![(String::from("hello"), vec![String::from("--ok")])]);
        assert_eq!(sess.send_user_turn(&mut env, "follow up").unwrap().final_reply, "turn2 remembers turn1");
        assert!(sess.messages().len() >= 6);
        sess.clear_history();
        assert!(sess.messages().is_empty());
    }
}
