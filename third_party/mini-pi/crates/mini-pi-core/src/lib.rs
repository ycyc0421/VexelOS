//! `mini-pi-core`: Zero-dependency `#![no_std]` + `alloc` coding agent core.
//!
//! Designed for VexelOS AI-Native Ring 3 execution (`x86_64-unknown-none`, static `W^X`,
//! zero FP/SIMD/CRC32 instructions) as well as host unit testing and standalone research.

#![no_std]

extern crate alloc;

pub mod agent;
pub mod crypto;
pub mod http;
pub mod json;
pub mod protocol;
pub mod tls13;

pub use agent::{
    AgentConfig, AgentEnv, AgentError, AgentOutcome, AgentSession, DEFAULT_SYSTEM_PROMPT,
    HUB_SYSTEM_PROMPT, MAX_HISTORY_BYTES, MAX_TURNS, ToolError, run_agent,
};
pub use http::{
    HttpError, HttpResponse, ParsedEndpoint, build_get_request, build_post_request,
    parse_endpoint_spec, parse_http_response,
};
pub use json::{
    JsonError, JsonValue, MAX_JSON_DEPTH, MAX_JSON_NODES, escape_json_string, parse_json,
    parse_json_with_depth, parse_json_with_limits,
};
pub use protocol::{
    ChatCompletionRequest, ChatCompletionResponse, ChatMessage, MAX_TOOL_CALLS_PER_TURN,
    ProtocolError, Role, ToolCall, builtin_tools_schema, format_ipv4, hub_tools_schema,
    ipv4_from_be, ipv4_to_be, parse_completion_response, parse_ipv4,
};
pub use tls13::{Tls13Client, TlsConfig, TlsError, TlsTransport};
