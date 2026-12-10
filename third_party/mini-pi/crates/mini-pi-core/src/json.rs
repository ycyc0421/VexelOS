//! Safe, zero-dependency, integer-only recursive-descent JSON parser and encoder.
//!
//! - Supports full RFC 8259 syntax including `\n`, `\"`, `\\`, `\/`, `\b`, `\f`, `\r`, `\t`,
//!   and `\uXXXX` (including UTF-16 surrogate pairs).
//! - Stores validated raw JSON numbers as `String` so floating-point fields in OpenAI responses
//!   parse cleanly with zero hardware or software floating-point instructions.
//! - Enforces a strict nesting depth limit (`MAX_JSON_DEPTH`) to prevent stack exhaustion on
//!   constrained Ring 3 stacks.
//! - Never panics on malformed or adversarial inputs.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

/// Default maximum nesting depth for JSON arrays and objects.
pub const MAX_JSON_DEPTH: usize = 32;

/// Default maximum total JSON value nodes parsed in a single document.
pub const MAX_JSON_NODES: usize = 1024;

/// JSON parse error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonError {
    UnexpectedEof,
    UnexpectedByte { offset: usize, byte: u8 },
    InvalidEscape { offset: usize },
    InvalidUnicode { offset: usize },
    UnescapedControlChar { offset: usize, byte: u8 },
    InvalidNumber { offset: usize },
    InvalidLiteral { offset: usize },
    MaxDepthExceeded,
    MaxNodesExceeded,
    TrailingData { offset: usize },
    InvalidUtf8,
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof => write!(f, "unexpected end of JSON input"),
            Self::UnexpectedByte { offset, byte } => {
                write!(f, "unexpected byte 0x{byte:02x} at offset {offset}")
            }
            Self::InvalidEscape { offset } => write!(f, "invalid string escape at offset {offset}"),
            Self::InvalidUnicode { offset } => {
                write!(f, "invalid unicode escape at offset {offset}")
            }
            Self::UnescapedControlChar { offset, byte } => {
                write!(
                    f,
                    "unescaped control byte 0x{byte:02x} in string at offset {offset}"
                )
            }
            Self::InvalidNumber { offset } => write!(f, "invalid number at offset {offset}"),
            Self::InvalidLiteral { offset } => write!(f, "invalid literal at offset {offset}"),
            Self::MaxDepthExceeded => write!(f, "JSON nesting depth limit exceeded"),
            Self::MaxNodesExceeded => write!(f, "JSON node count limit exceeded"),
            Self::TrailingData { offset } => {
                write!(f, "trailing data after JSON value at offset {offset}")
            }
            Self::InvalidUtf8 => write!(f, "invalid UTF-8 in JSON string"),
        }
    }
}

/// Ordered JSON value representation (zero HashMap, zero floating point).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    /// Validated RFC 8259 numeric lexeme (e.g. `42`, `-7`, `0.0`, `1e5`).
    Number(String),
    Str(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    /// Construct a JSON integer value.
    pub fn from_i64(n: i64) -> Self {
        Self::Number(format!("{n}"))
    }

    /// Construct a JSON unsigned integer value.
    pub fn from_u64(n: u64) -> Self {
        Self::Number(format!("{n}"))
    }

    /// Construct a JSON string value.
    pub fn from_str(s: &str) -> Self {
        Self::Str(s.to_string())
    }

    /// Look up a field on a JSON object (last key wins, matching ECMA-262 / Python `json.loads`).
    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            Self::Object(entries) => entries.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_number_str(&self) -> Option<&str> {
        match self {
            Self::Number(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Number(s) => s.parse::<i64>().ok(),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Number(s) => s.parse::<u64>().ok(),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&[(String, JsonValue)]> {
        match self {
            Self::Object(entries) => Some(entries.as_slice()),
            _ => None,
        }
    }

    /// Serialize this value into a compact JSON string.
    pub fn to_json_string(&self) -> String {
        let mut out = String::new();
        self.write_json(&mut out);
        out
    }

    /// Append compact JSON serialization of this value into `out`.
    pub fn write_json(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(true) => out.push_str("true"),
            Self::Bool(false) => out.push_str("false"),
            Self::Number(raw) => out.push_str(raw),
            Self::Str(s) => {
                out.push('"');
                escape_json_string(s, out);
                out.push('"');
            }
            Self::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_json(out);
                }
                out.push(']');
            }
            Self::Object(entries) => {
                out.push('{');
                for (i, (k, v)) in entries.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push('"');
                    escape_json_string(k, out);
                    out.push_str("\":");
                    v.write_json(out);
                }
                out.push('}');
            }
        }
    }
}

/// Escape `s` for inclusion inside a JSON double-quoted string (without surrounding quotes).
pub fn escape_json_string(s: &str, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let b = c as u8;
                out.push_str("\\u00");
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0x0f) as usize] as char);
            }
            c => out.push(c),
        }
    }
}

/// Parse a JSON document with the default nesting depth (`MAX_JSON_DEPTH`) and node cap (`MAX_JSON_NODES`).
pub fn parse_json(input: &str) -> Result<JsonValue, JsonError> {
    parse_json_with_limits(input, MAX_JSON_DEPTH, MAX_JSON_NODES)
}

/// Parse a JSON document with an explicit maximum nesting depth and default node cap (`MAX_JSON_NODES`).
pub fn parse_json_with_depth(input: &str, max_depth: usize) -> Result<JsonValue, JsonError> {
    parse_json_with_limits(input, max_depth, MAX_JSON_NODES)
}

/// Parse a JSON document with explicit maximum nesting depth and maximum node count.
pub fn parse_json_with_limits(
    input: &str,
    max_depth: usize,
    max_nodes: usize,
) -> Result<JsonValue, JsonError> {
    let mut parser = Parser {
        bytes: input.as_bytes(),
        pos: 0,
        max_depth,
        max_nodes,
        nodes: 0,
    };
    parser.skip_ws();
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(JsonError::TrailingData { offset: parser.pos });
    }
    Ok(val)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    max_depth: usize,
    max_nodes: usize,
    nodes: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next_byte(&mut self) -> Result<u8, JsonError> {
        let b = self.peek().ok_or(JsonError::UnexpectedEof)?;
        self.pos += 1;
        Ok(b)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        self.nodes = self.nodes.checked_add(1).ok_or(JsonError::MaxNodesExceeded)?;
        if self.nodes > self.max_nodes {
            return Err(JsonError::MaxNodesExceeded);
        }
        self.skip_ws();
        let b = self.peek().ok_or(JsonError::UnexpectedEof)?;
        match b {
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'"' => self.parse_string().map(JsonValue::Str),
            b'[' => self.parse_array(depth),
            b'{' => self.parse_object(depth),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(JsonError::UnexpectedByte {
                offset: self.pos,
                byte: other,
            }),
        }
    }

    fn parse_literal(&mut self, expected: &[u8], val: JsonValue) -> Result<JsonValue, JsonError> {
        let start = self.pos;
        if self.bytes.get(start..start + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(val)
        } else {
            Err(JsonError::InvalidLiteral { offset: start })
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        if depth >= self.max_depth {
            return Err(JsonError::MaxDepthExceeded);
        }
        let _ = self.next_byte()?; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let item = self.parse_value(depth + 1)?;
            items.push(item);
            self.skip_ws();
            match self.next_byte()? {
                b',' => {
                    self.skip_ws();
                }
                b']' => return Ok(JsonValue::Array(items)),
                other => {
                    return Err(JsonError::UnexpectedByte {
                        offset: self.pos.saturating_sub(1),
                        byte: other,
                    });
                }
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        if depth >= self.max_depth {
            return Err(JsonError::MaxDepthExceeded);
        }
        let _ = self.next_byte()?; // '{'
        self.skip_ws();
        let mut entries = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(entries));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return match self.peek() {
                    Some(byte) => Err(JsonError::UnexpectedByte {
                        offset: self.pos,
                        byte,
                    }),
                    None => Err(JsonError::UnexpectedEof),
                };
            }
            let key = self.parse_string()?;
            self.skip_ws();
            match self.next_byte()? {
                b':' => {}
                other => {
                    return Err(JsonError::UnexpectedByte {
                        offset: self.pos.saturating_sub(1),
                        byte: other,
                    });
                }
            }
            let val = self.parse_value(depth + 1)?;
            entries.push((key, val));
            self.skip_ws();
            match self.next_byte()? {
                b',' => continue,
                b'}' => return Ok(JsonValue::Object(entries)),
                other => {
                    return Err(JsonError::UnexpectedByte {
                        offset: self.pos.saturating_sub(1),
                        byte: other,
                    });
                }
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, JsonError> {
        let quote = self.next_byte()?;
        if quote != b'"' {
            return Err(JsonError::UnexpectedByte {
                offset: self.pos.saturating_sub(1),
                byte: quote,
            });
        }
        let mut buf = Vec::new();
        loop {
            let b = self.next_byte()?;
            match b {
                b'"' => {
                    return String::from_utf8(buf).map_err(|_| JsonError::InvalidUtf8);
                }
                b'\\' => {
                    let esc_offset = self.pos;
                    let esc = self.next_byte()?;
                    match esc {
                        b'"' => buf.push(b'"'),
                        b'\\' => buf.push(b'\\'),
                        b'/' => buf.push(b'/'),
                        b'b' => buf.push(0x08),
                        b'f' => buf.push(0x0c),
                        b'n' => buf.push(b'\n'),
                        b'r' => buf.push(b'\r'),
                        b't' => buf.push(b'\t'),
                        b'u' => {
                            let code = self.parse_hex4(esc_offset)?;
                            let ch = if (0xD800..=0xDBFF).contains(&code) {
                                // High surrogate: must be followed by \uDC00..=\uDFFF
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err(JsonError::InvalidUnicode { offset: esc_offset });
                                }
                                self.pos += 2;
                                let low = self.parse_hex4(self.pos)?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(JsonError::InvalidUnicode { offset: esc_offset });
                                }
                                let cp = 0x10000
                                    + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                char::from_u32(cp)
                                    .ok_or(JsonError::InvalidUnicode { offset: esc_offset })?
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(JsonError::InvalidUnicode { offset: esc_offset });
                            } else {
                                char::from_u32(code as u32)
                                    .ok_or(JsonError::InvalidUnicode { offset: esc_offset })?
                            };
                            let mut tmp = [0u8; 4];
                            let encoded = ch.encode_utf8(&mut tmp);
                            buf.extend_from_slice(encoded.as_bytes());
                        }
                        _ => return Err(JsonError::InvalidEscape { offset: esc_offset }),
                    }
                }
                0x00..=0x1F => {
                    return Err(JsonError::UnescapedControlChar {
                        offset: self.pos.saturating_sub(1),
                        byte: b,
                    });
                }
                other => buf.push(other),
            }
        }
    }

    fn parse_hex4(&mut self, err_offset: usize) -> Result<u16, JsonError> {
        let mut val: u16 = 0;
        for _ in 0..4 {
            let b = self.next_byte().map_err(|_| JsonError::InvalidUnicode {
                offset: err_offset,
            })?;
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err(JsonError::InvalidUnicode { offset: err_offset }),
            };
            val = (val << 4) | digit;
        }
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<JsonValue, JsonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(JsonError::InvalidNumber { offset: start }),
        }
        // Optional fractional part
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError::InvalidNumber { offset: start });
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        // Optional exponent
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError::InvalidNumber { offset: start });
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let raw = core::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| JsonError::InvalidUtf8)?;
        Ok(JsonValue::Number(raw.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn parses_and_escapes_strings_and_unicode() {
        let input = r#"{"msg":"line1\n\"quoted\"\\path\t\u0041\u4e2d\uD83D\uDE80","ok":true}"#;
        let val = parse_json(input).expect("valid json");
        assert_eq!(
            val.get("msg").and_then(JsonValue::as_str),
            Some("line1\n\"quoted\"\\path\tA中🚀")
        );
        assert_eq!(val.get("ok").and_then(JsonValue::as_bool), Some(true));

        let reencoded = val.to_json_string();
        let reparsed = parse_json(&reencoded).expect("roundtrip json");
        assert_eq!(val, reparsed);
    }

    #[test]
    fn parses_integers_and_floats_without_fp_instructions() {
        let input = r#"{"int": -42, "zero": 0, "float": 0.25, "exp": 1.5e-3}"#;
        let val = parse_json(input).expect("valid numbers");
        assert_eq!(val.get("int").and_then(JsonValue::as_i64), Some(-42));
        assert_eq!(val.get("zero").and_then(JsonValue::as_u64), Some(0));
        assert_eq!(
            val.get("float").and_then(JsonValue::as_number_str),
            Some("0.25")
        );
        assert_eq!(
            val.get("exp").and_then(JsonValue::as_number_str),
            Some("1.5e-3")
        );
    }

    #[test]
    fn rejects_excessive_nesting_depth() {
        let mut deep = String::new();
        for _ in 0..40 {
            deep.push('[');
        }
        for _ in 0..40 {
            deep.push(']');
        }
        assert_eq!(parse_json(&deep), Err(JsonError::MaxDepthExceeded));

        let mut ok_depth = String::new();
        for _ in 0..MAX_JSON_DEPTH {
            ok_depth.push('[');
        }
        for _ in 0..MAX_JSON_DEPTH {
            ok_depth.push(']');
        }
        assert!(parse_json(&ok_depth).is_ok());
    }

    #[test]
    fn rejects_malformed_inputs_without_panicking() {
        let bad_cases = [
            "",
            "{",
            "[1, 2,]",
            r#"{"a": }"#,
            r#"{"a": 01}"#,
            r#"{"a": 1.}"#,
            r#"{"a": 1e}"#,
            r#""unterminated"#,
            "\"raw\nnewline\"",
            r#""\x41""#,
            r#""\u123""#,
            r#""\uD800""#,
            r#""\uDC00""#,
            "tru",
            "null extra",
            r#"{"k" 1}"#,
        ];
        for case in bad_cases {
            assert!(parse_json(case).is_err(), "expected error for: {case:?}");
        }
    }

    #[test]
    fn encodes_control_chars_cleanly() {
        let v = JsonValue::Array(vec![JsonValue::Str(String::from("\x00\x07\x08\x0c\n\r\t"))]);
        let s = v.to_json_string();
        assert_eq!(s, r#"["\u0000\u0007\b\f\n\r\t"]"#);
        let reparsed = parse_json(&s).expect("control char roundtrip");
        assert_eq!(reparsed, v);
    }

    #[test]
    fn rejects_excessive_json_nodes() {
        // Array of MAX_JSON_NODES - 1 primitives => 1 array + (MAX_JSON_NODES - 1) elements == MAX_JSON_NODES.
        let mut at_limit = String::from("[");
        for i in 0..(MAX_JSON_NODES - 1) {
            if i > 0 {
                at_limit.push(',');
            }
            at_limit.push('0');
        }
        at_limit.push(']');
        assert!(parse_json(&at_limit).is_ok());

        // One more element exceeds MAX_JSON_NODES.
        let mut over_limit = String::from("[");
        for i in 0..MAX_JSON_NODES {
            if i > 0 {
                over_limit.push(',');
            }
            over_limit.push('0');
        }
        over_limit.push(']');
        assert_eq!(parse_json(&over_limit), Err(JsonError::MaxNodesExceeded));

        // Wide object exceeding MAX_JSON_NODES must also fail cleanly.
        let mut wide_obj = String::from("{");
        for i in 0..MAX_JSON_NODES {
            if i > 0 {
                wide_obj.push(',');
            }
            wide_obj.push_str(&format!("\"k{i}\":0"));
        }
        wide_obj.push('}');
        assert_eq!(parse_json(&wide_obj), Err(JsonError::MaxNodesExceeded));
    }
}
