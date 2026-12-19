//! OpenAI Chat Completions (`/v1/chat/completions`) wire protocol codec.
//!
//! Encodes tool schemas and conversation history (`system`/`user`/`assistant`/`tool` messages)
//! and decodes `choices[0].message` including multi-tool `tool_calls`.

use crate::json::{JsonError, JsonValue, parse_json};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

/// Hard upper bound on tool calls accepted in a single assistant turn.
pub const MAX_TOOL_CALLS_PER_TURN: usize = 8;

/// Protocol encode/decode error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    Json(JsonError),
    ApiError(String),
    MissingChoices,
    MissingMessage,
    InvalidToolCall,
    TooManyToolCalls { count: usize, max: usize },
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(e) => write!(f, "JSON error: {e}"),
            Self::ApiError(msg) => write!(f, "LLM API error: {msg}"),
            Self::MissingChoices => write!(f, "completion response missing choices[0]"),
            Self::MissingMessage => write!(f, "completion choice missing message object"),
            Self::InvalidToolCall => write!(f, "malformed tool_call entry in completion"),
            Self::TooManyToolCalls { count, max } => {
                write!(f, "too many tool calls in one turn: {count} (max {max})")
            }
        }
    }
}

/// Conversation message role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    System,
    User,
    Assistant,
    Tool,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::User => "user",
            Self::Assistant => "assistant",
            Self::Tool => "tool",
        }
    }
}

/// A single function tool call requested by the model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    /// Raw JSON argument string (e.g. `{"path":"src/app.rs"}`).
    pub arguments: String,
}

/// OpenAI Chat Completions message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatMessage {
    pub role: Role,
    pub content: Option<String>,
    pub tool_calls: Vec<ToolCall>,
    pub tool_call_id: Option<String>,
    pub name: Option<String>,
}

impl ChatMessage {
    pub fn system(content: impl Into<String>) -> Self {
        Self {
            role: Role::System,
            content: Some(content.into()),
            tool_calls: Vec::new(),
            tool_call_id: None,
            name: None,
        }
    }

    pub fn user(content: impl Into<String>) -> Self {
        Self {
            role: Role::User,
            content: Some(content.into()),
            tool_calls: Vec::new(),
            tool_call_id: None,
            name: None,
        }
    }

    pub fn assistant(content: Option<String>, tool_calls: Vec<ToolCall>) -> Self {
        Self {
            role: Role::Assistant,
            content,
            tool_calls,
            tool_call_id: None,
            name: None,
        }
    }

    pub fn tool(
        tool_call_id: impl Into<String>,
        name: impl Into<String>,
        content: impl Into<String>,
    ) -> Self {
        Self {
            role: Role::Tool,
            content: Some(content.into()),
            tool_calls: Vec::new(),
            tool_call_id: Some(tool_call_id.into()),
            name: Some(name.into()),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut fields = Vec::new();
        fields.push((
            String::from("role"),
            JsonValue::from_str(self.role.as_str()),
        ));

        match &self.content {
            Some(text) => fields.push((String::from("content"), JsonValue::Str(text.clone()))),
            None => fields.push((String::from("content"), JsonValue::Null)),
        }

        if !self.tool_calls.is_empty() {
            let mut calls_json = Vec::with_capacity(self.tool_calls.len());
            for tc in &self.tool_calls {
                calls_json.push(JsonValue::Object(vec![
                    (String::from("id"), JsonValue::Str(tc.id.clone())),
                    (String::from("type"), JsonValue::from_str("function")),
                    (
                        String::from("function"),
                        JsonValue::Object(vec![
                            (String::from("name"), JsonValue::Str(tc.name.clone())),
                            (
                                String::from("arguments"),
                                JsonValue::Str(tc.arguments.clone()),
                            ),
                        ]),
                    ),
                ]));
            }
            fields.push((String::from("tool_calls"), JsonValue::Array(calls_json)));
        }

        if let Some(id) = &self.tool_call_id {
            fields.push((String::from("tool_call_id"), JsonValue::Str(id.clone())));
        }

        if let Some(name) = &self.name {
            fields.push((String::from("name"), JsonValue::Str(name.clone())));
        }

        JsonValue::Object(fields)
    }
}

/// Request payload for `POST /v1/chat/completions`.
#[derive(Debug, Clone)]
pub struct ChatCompletionRequest {
    pub model: String,
    pub messages: Vec<ChatMessage>,
    pub include_tools: bool,
    pub max_tokens: Option<u32>,
}

impl ChatCompletionRequest {
    pub fn to_json(&self) -> JsonValue {
        self.to_json_with_hub_tools(false)
    }

    pub fn to_json_with_hub_tools(&self, include_hub_tools: bool) -> JsonValue {
        let mut fields = vec![
            (String::from("model"), JsonValue::Str(self.model.clone())),
            (String::from("stream"), JsonValue::Bool(false)),
            (
                String::from("messages"),
                JsonValue::Array(self.messages.iter().map(ChatMessage::to_json).collect()),
            ),
        ];

        if let Some(max_tok) = self.max_tokens {
            fields.push((
                String::from("max_tokens"),
                JsonValue::from_u64(u64::from(max_tok)),
            ));
        }

        if self.include_tools {
            let schema = if include_hub_tools {
                hub_tools_schema()
            } else {
                builtin_tools_schema()
            };
            fields.push((String::from("tools"), schema));
            fields.push((String::from("tool_choice"), JsonValue::from_str("auto")));
        }

        JsonValue::Object(fields)
    }

    pub fn to_json_string(&self) -> String {
        self.to_json().to_json_string()
    }

    pub fn to_json_string_with_hub_tools(&self, include_hub_tools: bool) -> String {
        self.to_json_with_hub_tools(include_hub_tools)
            .to_json_string()
    }
}

/// Parsed response from `POST /v1/chat/completions`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatCompletionResponse {
    pub finish_reason: Option<String>,
    pub message: ChatMessage,
}

/// Build the OpenAI `tools` JSON schema for Mini-Pi's 5 native VexelOS agent tools:
/// `list_files`, `read_file`, `write_file`, `wt_diff`, and `probe_net`.
pub fn builtin_tools_schema() -> JsonValue {
    JsonValue::Array(vec![
        tool_def(
            "list_files",
            "List directory entries inside the isolated VexelOS Checkout (WT_OP_LIST). Pass empty string \"\" for workspace root.",
            vec![(
                "path",
                prop_schema("string", "Relative directory path inside Checkout (\"\" for root)"),
            )],
            &["path"],
        ),
        tool_def(
            "read_file",
            "Read a UTF-8 text file inside the isolated VexelOS Checkout (WT_OP_OPEN O_RDONLY + SYS_READ).",
            vec![(
                "path",
                prop_schema("string", "Relative file path inside Checkout (e.g. \"src/app.rs\")"),
            )],
            &["path"],
        ),
        tool_def(
            "write_file",
            "Create or overwrite a UTF-8 text file in the Checkout MemTier overlay (WT_OP_OPEN O_RDWR|O_CREAT|O_TRUNC + SYS_WRITE).",
            vec![
                ("path", prop_schema("string", "Relative file path to write")),
                ("content", prop_schema("string", "Full file content to write")),
            ],
            &["path", "content"],
        ),
        tool_def(
            "wt_diff",
            "Return the list of modified Source files in the current VexelOS Checkout (WT_OP_DIFF).",
            vec![],
            &[],
        ),
        tool_def(
            "probe_net",
            "Attempt a TCP connection to an IPv4 address and port (subject to kernel Capsicum CAP_NET allowlist).",
            vec![
                ("ipv4", prop_schema("string", "Dotted-quad IPv4 address (e.g. \"1.1.1.1\")")),
                ("port", prop_schema("integer", "TCP destination port (1-65535)")),
            ],
            &["ipv4", "port"],
        ),
    ])
}

/// Build the extended Hub-and-Spoke `tools` JSON schema (7 native VexelOS tools):
/// the 5 classic Checkout/CAP_NET tools plus `wt_snap` and `run_sandbox_tool`.
pub fn hub_tools_schema() -> JsonValue {
    let mut tools = match builtin_tools_schema() {
        JsonValue::Array(v) => v,
        _ => Vec::new(),
    };
    tools.push(tool_def(
        "wt_snap",
        "Create an O(1) immutable snapshot layer of the current VexelOS Checkout (WT_OP_SNAP) for safe rollback checkpoints.",
        vec![],
        &[],
    ));
    tools.push(tool_def(
        "run_sandbox_tool",
        "Execute a static /bin/*.elf binary inside an isolated Stage 2A AgentDomain bound to the current Checkout (tight ToolCall sub-quota, BranchContext POSIX routing, hardware .env Secret blocking, zero network, Worker QoS) and return stdout plus the unforgeable kernel ExecutionReceipt.",
        vec![
            (
                "bin",
                prop_schema(
                    "string",
                    "Binary name or path under /bin/ (e.g. \"hello\", \"sh\", \"/bin/contract_demo.elf\")",
                ),
            ),
            (
                "args",
                JsonValue::Object(vec![
                    (String::from("type"), JsonValue::from_str("array")),
                    (
                        String::from("description"),
                        JsonValue::from_str("Optional array of string arguments passed as argv[1..]"),
                    ),
                    (
                        String::from("items"),
                        JsonValue::Object(vec![(
                            String::from("type"),
                            JsonValue::from_str("string"),
                        )]),
                    ),
                ]),
            ),
        ],
        &["bin"],
    ));
    JsonValue::Array(tools)
}

fn prop_schema(ty: &str, desc: &str) -> JsonValue {
    JsonValue::Object(vec![
        (String::from("type"), JsonValue::from_str(ty)),
        (String::from("description"), JsonValue::from_str(desc)),
    ])
}

fn tool_def(
    name: &str,
    description: &str,
    properties: Vec<(&str, JsonValue)>,
    required: &[&str],
) -> JsonValue {
    let prop_entries = properties
        .into_iter()
        .map(|(k, v)| (String::from(k), v))
        .collect();
    let req_entries = required.iter().map(|r| JsonValue::from_str(r)).collect();

    JsonValue::Object(vec![
        (String::from("type"), JsonValue::from_str("function")),
        (
            String::from("function"),
            JsonValue::Object(vec![
                (String::from("name"), JsonValue::from_str(name)),
                (
                    String::from("description"),
                    JsonValue::from_str(description),
                ),
                (
                    String::from("parameters"),
                    JsonValue::Object(vec![
                        (String::from("type"), JsonValue::from_str("object")),
                        (String::from("properties"), JsonValue::Object(prop_entries)),
                        (String::from("required"), JsonValue::Array(req_entries)),
                    ]),
                ),
            ]),
        ),
    ])
}

/// Parse an OpenAI `/v1/chat/completions` JSON response body.
pub fn parse_completion_response(json_text: &str) -> Result<ChatCompletionResponse, ProtocolError> {
    let root = parse_json(json_text).map_err(ProtocolError::Json)?;

    if let Some(err_obj) = root.get("error")
        && !err_obj.is_null()
    {
        let msg = err_obj
            .get("message")
            .and_then(JsonValue::as_str)
            .map(ToString::to_string)
            .unwrap_or_else(|| err_obj.to_json_string());
        return Err(ProtocolError::ApiError(msg));
    }

    let choices = root
        .get("choices")
        .and_then(JsonValue::as_array)
        .ok_or(ProtocolError::MissingChoices)?;
    let first = choices.first().ok_or(ProtocolError::MissingChoices)?;

    let finish_reason = first
        .get("finish_reason")
        .and_then(JsonValue::as_str)
        .map(ToString::to_string);

    let msg = first
        .get("message")
        .ok_or(ProtocolError::MissingMessage)?;

    let content = match msg.get("content") {
        Some(JsonValue::Str(s)) => Some(s.clone()),
        _ => None,
    };

    let mut tool_calls = Vec::new();
    if let Some(calls_val) = msg.get("tool_calls")
        && !calls_val.is_null()
    {
        let arr = calls_val
            .as_array()
            .ok_or(ProtocolError::InvalidToolCall)?;
        if arr.len() > MAX_TOOL_CALLS_PER_TURN {
            return Err(ProtocolError::TooManyToolCalls {
                count: arr.len(),
                max: MAX_TOOL_CALLS_PER_TURN,
            });
        }
        for (idx, item) in arr.iter().enumerate() {
            let id = item
                .get("id")
                .and_then(JsonValue::as_str)
                .map(ToString::to_string)
                .unwrap_or_else(|| format!("call_{idx}"));
            let func = item
                .get("function")
                .ok_or(ProtocolError::InvalidToolCall)?;
            let name = func
                .get("name")
                .and_then(JsonValue::as_str)
                .ok_or(ProtocolError::InvalidToolCall)?
                .to_string();
            let arguments = match func.get("arguments") {
                Some(JsonValue::Str(s)) => s.clone(),
                Some(obj @ JsonValue::Object(_)) => obj.to_json_string(),
                None | Some(JsonValue::Null) => String::from("{}"),
                _ => return Err(ProtocolError::InvalidToolCall),
            };
            tool_calls.push(ToolCall {
                id,
                name,
                arguments,
            });
        }
    }

    Ok(ChatCompletionResponse {
        finish_reason,
        message: ChatMessage::assistant(content, tool_calls),
    })
}

/// Parse a dotted-quad IPv4 string such as `"10.0.2.2"`.
pub fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let mut octets = [0u8; 4];
    let mut count = 0usize;
    for part in s.trim().split('.') {
        if count >= 4 || part.is_empty() || part.len() > 3 {
            return None;
        }
        if !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let val = part.parse::<u16>().ok()?;
        if val > 255 {
            return None;
        }
        octets[count] = val as u8;
        count += 1;
    }
    if count == 4 { Some(octets) } else { None }
}

/// Convert IPv4 octets `[a, b, c, d]` to VexelOS `ipv4_be` numeric representation
/// `u32::from_be_bytes([a, b, c, d]) == ((a<<24)|(b<<16)|(c<<8)|d)`.
pub fn ipv4_to_be(octets: [u8; 4]) -> u32 {
    u32::from_be_bytes(octets)
}

/// Extract IPv4 octets `[a, b, c, d]` from VexelOS `ipv4_be`.
pub fn ipv4_from_be(ipv4_be: u32) -> [u8; 4] {
    ipv4_be.to_be_bytes()
}

/// Format IPv4 octets as dotted-quad ASCII string.
pub fn format_ipv4(octets: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", octets[0], octets[1], octets[2], octets[3])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_request_with_five_native_tools() {
        let req = ChatCompletionRequest {
            model: String::from("mock-llm"),
            messages: vec![
                ChatMessage::system("You are mini-pi."),
                ChatMessage::user("Inspect src/app.rs"),
            ],
            include_tools: true,
            max_tokens: Some(512),
        };
        let raw = req.to_json_string();
        let parsed = parse_json(&raw).expect("valid request json");
        assert_eq!(parsed.get("model").and_then(JsonValue::as_str), Some("mock-llm"));
        assert_eq!(parsed.get("stream").and_then(JsonValue::as_bool), Some(false));
        let tools = parsed
            .get("tools")
            .and_then(JsonValue::as_array)
            .expect("tools array");
        assert_eq!(tools.len(), 5);
        let names: Vec<&str> = tools
            .iter()
            .filter_map(|t| t.get("function")?.get("name")?.as_str())
            .collect();
        assert_eq!(
            names,
            vec!["list_files", "read_file", "write_file", "wt_diff", "probe_net"]
        );
    }

    #[test]
    fn parses_multi_tool_calls_response() {
        let resp_json = r#"{
            "id": "chatcmpl-1",
            "object": "chat.completion",
            "created": 1700000000,
            "choices": [{
                "index": 0,
                "finish_reason": "tool_calls",
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "type": "function",
                            "function": {
                                "name": "list_files",
                                "arguments": "{\"path\":\"\"}"
                            }
                        },
                        {
                            "id": "call_2",
                            "type": "function",
                            "function": {
                                "name": "probe_net",
                                "arguments": {"ipv4": "1.1.1.1", "port": 80}
                            }
                        }
                    ]
                }
            }]
        }"#;
        let parsed = parse_completion_response(resp_json).expect("valid completion");
        assert_eq!(parsed.finish_reason.as_deref(), Some("tool_calls"));
        assert_eq!(parsed.message.tool_calls.len(), 2);
        assert_eq!(parsed.message.tool_calls[0].id, "call_1");
        assert_eq!(parsed.message.tool_calls[0].name, "list_files");
        assert_eq!(parsed.message.tool_calls[1].name, "probe_net");
        assert_eq!(
            parsed.message.tool_calls[1].arguments,
            r#"{"ipv4":"1.1.1.1","port":80}"#
        );
    }

    #[test]
    fn ipv4_be_matches_vexel_abi() {
        let octets = parse_ipv4("10.0.2.2").expect("valid ipv4");
        assert_eq!(octets, [10, 0, 2, 2]);
        let be = ipv4_to_be(octets);
        assert_eq!(be, 0x0A00_0202);
        assert_eq!(ipv4_from_be(be), [10, 0, 2, 2]);
        assert_eq!(format_ipv4(octets), "10.0.2.2");
        assert_eq!(parse_ipv4("256.0.0.1"), None);
        assert_eq!(parse_ipv4("10.0.2"), None);
    }

    #[test]
    fn rejects_too_many_tool_calls_per_turn() {
        let make_resp = |n: usize| {
            let mut calls = String::new();
            for i in 0..n {
                if i > 0 {
                    calls.push(',');
                }
                calls.push_str(&format!(
                    r#"{{"id":"c{i}","type":"function","function":{{"name":"wt_diff","arguments":"{{}}"}}}}"#
                ));
            }
            format!(
                r#"{{"choices":[{{"finish_reason":"tool_calls","message":{{"role":"assistant","content":null,"tool_calls":[{calls}]}}}}]}}"#
            )
        };

        let ok = parse_completion_response(&make_resp(MAX_TOOL_CALLS_PER_TURN))
            .expect("exact tool call limit accepted");
        assert_eq!(ok.message.tool_calls.len(), MAX_TOOL_CALLS_PER_TURN);

        let err = parse_completion_response(&make_resp(MAX_TOOL_CALLS_PER_TURN + 1));
        assert_eq!(
            err,
            Err(ProtocolError::TooManyToolCalls {
                count: MAX_TOOL_CALLS_PER_TURN + 1,
                max: MAX_TOOL_CALLS_PER_TURN,
            })
        );
    }
}
