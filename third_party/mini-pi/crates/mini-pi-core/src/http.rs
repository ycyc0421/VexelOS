//! Minimal HTTP/1.1 POST builder and response parser (`Content-Length` + `chunked`).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

/// HTTP parsing error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpError {
    MissingHeaderTerminator,
    InvalidStatusLine,
    InvalidStatusCode,
    InvalidHeader,
    InvalidContentLength,
    IncompleteBody { expected: usize, actual: usize },
    InvalidChunkedEncoding,
    InvalidUtf8,
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingHeaderTerminator => write!(f, "HTTP response missing CRLFCRLF terminator"),
            Self::InvalidStatusLine => write!(f, "invalid HTTP status line"),
            Self::InvalidStatusCode => write!(f, "invalid HTTP status code"),
            Self::InvalidHeader => write!(f, "malformed HTTP header"),
            Self::InvalidContentLength => write!(f, "invalid Content-Length header"),
            Self::IncompleteBody { expected, actual } => {
                write!(f, "incomplete HTTP body: expected {expected} bytes, got {actual}")
            }
            Self::InvalidChunkedEncoding => write!(f, "invalid HTTP chunked transfer encoding"),
            Self::InvalidUtf8 => write!(f, "HTTP body is not valid UTF-8"),
        }
    }
}

/// Parsed HTTP/1.1 response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status_code: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Look up a response header by ASCII case-insensitive name.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Interpret the decoded response body as UTF-8.
    pub fn body_str(&self) -> Result<&str, HttpError> {
        core::str::from_utf8(&self.body).map_err(|_| HttpError::InvalidUtf8)
    }
}

#[inline]
fn has_crlf_or_nul(s: &str) -> bool {
    s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

#[inline]
fn has_ctrl_or_space(s: &str) -> bool {
    s.bytes().any(|b| b <= 0x20 || b == 0x7f)
}

fn validate_request_parts(
    host: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
) -> Result<(), HttpError> {
    if host.is_empty() || has_ctrl_or_space(host) {
        return Err(HttpError::InvalidHeader);
    }
    if path.is_empty() || !path.starts_with('/') || has_ctrl_or_space(path) {
        return Err(HttpError::InvalidHeader);
    }
    for (k, v) in extra_headers {
        if k.is_empty() || has_ctrl_or_space(k) || k.contains(':') {
            return Err(HttpError::InvalidHeader);
        }
        if has_crlf_or_nul(v) {
            return Err(HttpError::InvalidHeader);
        }
    }
    Ok(())
}

/// Build a canonical HTTP/1.1 `GET` request with `Connection: close`.
pub fn build_get_request(
    host: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
) -> Result<Vec<u8>, HttpError> {
    validate_request_parts(host, path, extra_headers)?;
    let mut head = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         User-Agent: mini-pi/0.1\r\n\
         Accept: application/json\r\n\
         Connection: close\r\n"
    );
    for (k, v) in extra_headers {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    Ok(head.into_bytes())
}

/// Parsed LLM endpoint specification (`http://`, `https://`, or legacy `host[:port]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedEndpoint {
    pub use_tls: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl ParsedEndpoint {
    /// Format an RFC 9110 `Host` header value (eliding default 80/443 ports).
    pub fn host_header(&self) -> String {
        let is_default = (!self.use_tls && self.port == 80) || (self.use_tls && self.port == 443);
        if is_default {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// Parse an endpoint string supporting:
/// - `https://host[:port][/path]` (default port `443`)
/// - `http://host[:port][/path]` (default port `80`)
/// - legacy `host[:port][/path]` (plaintext HTTP, default port `default_legacy_port`)
pub fn parse_endpoint_spec(raw: &str, default_legacy_port: u16) -> Option<ParsedEndpoint> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }

    let (use_tls, default_port, rest) = if let Some(r) = s.strip_prefix("https://") {
        (true, 443u16, r)
    } else if let Some(r) = s.strip_prefix("http://") {
        (false, 80u16, r)
    } else if s.contains("://") {
        // Reject unsupported schemes
        return None;
    } else {
        (false, default_legacy_port, s)
    };

    let (authority, path_raw) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    let authority = authority.trim();
    if authority.is_empty() {
        return None;
    }

    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => {
            let port_val = p.trim().parse::<u16>().ok()?;
            if port_val == 0 {
                return None;
            }
            (h.trim(), port_val)
        }
        None => (authority, default_port),
    };
    if host.is_empty() || has_ctrl_or_space(host) {
        return None;
    }

    let path = if path_raw.is_empty() || path_raw == "/" {
        String::from("/v1/chat/completions")
    } else {
        let p = path_raw.trim();
        if has_ctrl_or_space(p) {
            return None;
        }
        p.to_string()
    };

    Some(ParsedEndpoint {
        use_tls,
        host: host.to_string(),
        port,
        path,
    })
}

/// Build a canonical HTTP/1.1 `POST` request with `Content-Type: application/json`
/// and `Connection: close`.
pub fn build_post_request(
    host: &str,
    path: &str,
    body: &[u8],
    extra_headers: &[(&str, &str)],
) -> Result<Vec<u8>, HttpError> {
    validate_request_parts(host, path, extra_headers)?;
    let mut head = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         User-Agent: mini-pi/0.1\r\n\
         Accept: application/json\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");

    let mut out = Vec::with_capacity(head.len() + body.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

/// Parse a complete HTTP/1.x response supporting both `Content-Length` and
/// `Transfer-Encoding: chunked` (as well as EOF-delimited `Connection: close`).
pub fn parse_http_response(raw: &[u8]) -> Result<HttpResponse, HttpError> {
    let (head_end, sep_len) = find_header_end(raw).ok_or(HttpError::MissingHeaderTerminator)?;
    let head_str = core::str::from_utf8(&raw[..head_end]).map_err(|_| HttpError::InvalidUtf8)?;
    let body_raw = &raw[head_end + sep_len..];

    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().ok_or(HttpError::InvalidStatusLine)?;
    let status_code = parse_status_line(status_line)?;

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let colon = line.find(':').ok_or(HttpError::InvalidHeader)?;
        let name = line[..colon].trim();
        let value = line[colon + 1..].trim();
        if name.is_empty() {
            return Err(HttpError::InvalidHeader);
        }
        headers.push((name.to_string(), value.to_string()));
    }

    let is_chunked = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && contains_ascii_ci(v, "chunked")
    });

    let body = if is_chunked {
        decode_chunked(body_raw)?
    } else if let Some((_, cl_val)) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
    {
        let expected = cl_val
            .parse::<usize>()
            .map_err(|_| HttpError::InvalidContentLength)?;
        if body_raw.len() < expected {
            return Err(HttpError::IncompleteBody {
                expected,
                actual: body_raw.len(),
            });
        }
        body_raw[..expected].to_vec()
    } else {
        body_raw.to_vec()
    };

    Ok(HttpResponse {
        status_code,
        headers,
        body,
    })
}

fn find_header_end(raw: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0;
    while i + 3 < raw.len() {
        if &raw[i..i + 4] == b"\r\n\r\n" {
            return Some((i, 4));
        }
        i += 1;
    }
    None
}

fn parse_status_line(line: &str) -> Result<u16, HttpError> {
    let mut parts = line.split_ascii_whitespace();
    let version = parts.next().ok_or(HttpError::InvalidStatusLine)?;
    if !version.starts_with("HTTP/1.") {
        return Err(HttpError::InvalidStatusLine);
    }
    let code_str = parts.next().ok_or(HttpError::InvalidStatusCode)?;
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(HttpError::InvalidStatusCode);
    }
    code_str
        .parse::<u16>()
        .map_err(|_| HttpError::InvalidStatusCode)
}

fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || h.len() < n.len() {
        return false;
    }
    for i in 0..=(h.len() - n.len()) {
        if h[i..i + n.len()].eq_ignore_ascii_case(n) {
            return true;
        }
    }
    false
}

fn decode_chunked(raw: &[u8]) -> Result<Vec<u8>, HttpError> {
    let mut out = Vec::new();
    let mut pos = 0usize;

    loop {
        let crlf = find_crlf(raw, pos).ok_or(HttpError::InvalidChunkedEncoding)?;
        let size_line =
            core::str::from_utf8(&raw[pos..crlf]).map_err(|_| HttpError::InvalidChunkedEncoding)?;
        // Strip optional chunk extensions `;name=val`
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        if size_hex.is_empty() {
            return Err(HttpError::InvalidChunkedEncoding);
        }
        let chunk_len =
            usize::from_str_radix(size_hex, 16).map_err(|_| HttpError::InvalidChunkedEncoding)?;
        pos = crlf + 2;

        if chunk_len == 0 {
            // Consume optional trailer lines terminated by CRLF
            return Ok(out);
        }

        let end = pos
            .checked_add(chunk_len)
            .ok_or(HttpError::InvalidChunkedEncoding)?;
        let end_crlf = end
            .checked_add(2)
            .ok_or(HttpError::InvalidChunkedEncoding)?;
        if end_crlf > raw.len() {
            return Err(HttpError::InvalidChunkedEncoding);
        }
        if &raw[end..end_crlf] != b"\r\n" {
            return Err(HttpError::InvalidChunkedEncoding);
        }
        out.extend_from_slice(&raw[pos..end]);
        pos = end_crlf;
    }
}

fn find_crlf(buf: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    while i + 1 < buf.len() {
        if buf[i] == b'\r' && buf[i + 1] == b'\n' {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_post_request() {
        let body = br#"{"hello":"world"}"#;
        let req = build_post_request(
            "10.0.2.2:18080",
            "/v1/chat/completions",
            body,
            &[("X-Trace", "m8")],
        )
        .expect("valid request");
        let text = core::str::from_utf8(&req).expect("utf8");
        assert!(text.starts_with("POST /v1/chat/completions HTTP/1.1\r\n"));
        assert!(text.contains("Host: 10.0.2.2:18080\r\n"));
        assert!(text.contains("Content-Length: 17\r\n"));
        assert!(text.contains("Connection: close\r\n"));
        assert!(text.contains("X-Trace: m8\r\n"));
        assert!(text.ends_with("\r\n\r\n{\"hello\":\"world\"}"));
    }

    #[test]
    fn parses_content_length_response() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\n\r\n{\"status\":\"ok\"}";
        let resp = parse_http_response(raw).expect("valid response");
        assert_eq!(resp.status_code, 200);
        assert_eq!(resp.header("content-type"), Some("application/json"));
        assert_eq!(resp.body_str().unwrap(), r#"{"status":"ok"}"#);
    }

    #[test]
    fn parses_chunked_response_with_extensions() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7;ext=1\r\n{\"a\":1,\r\n7\r\n\"b\":22}\r\n0\r\n\r\n";
        let resp = parse_http_response(raw).expect("chunked ok");
        assert_eq!(resp.status_code, 200);
        assert_eq!(resp.body_str().unwrap(), r#"{"a":1,"b":22}"#);
    }

    #[test]
    fn rejects_truncated_body_and_bad_headers() {
        let truncated = b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nshort";
        assert_eq!(
            parse_http_response(truncated),
            Err(HttpError::IncompleteBody {
                expected: 50,
                actual: 5
            })
        );

        let no_end = b"HTTP/1.1 200 OK\r\nContent-Length: 0";
        assert_eq!(
            parse_http_response(no_end),
            Err(HttpError::MissingHeaderTerminator)
        );

        let bad_chunk = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\nabc\r\n0\r\n\r\n";
        assert_eq!(
            parse_http_response(bad_chunk),
            Err(HttpError::InvalidChunkedEncoding)
        );
    }

    #[test]
    fn rejects_chunk_size_overflow_without_panic() {
        // On 64-bit: "ffffffffffffffed\r\n" puts pos at 18 (0x12), so pos + chunk_len == usize::MAX
        // and end + 2 overflows without checked arithmetic.
        let max_wrap = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffed\r\nhello\r\n0\r\n\r\n";
        assert_eq!(
            parse_http_response(max_wrap),
            Err(HttpError::InvalidChunkedEncoding)
        );

        // pos + chunk_len == usize::MAX - 1: end + 2 also overflows.
        let max_minus_one = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffec\r\nhello\r\n0\r\n\r\n";
        assert_eq!(
            parse_http_response(max_minus_one),
            Err(HttpError::InvalidChunkedEncoding)
        );
    }

    #[test]
    fn parses_http_https_and_legacy_endpoint_specs() {
        let legacy = parse_endpoint_spec("10.0.2.2:18080", 18080).unwrap();
        assert!(!legacy.use_tls);
        assert_eq!(legacy.host, "10.0.2.2");
        assert_eq!(legacy.port, 18080);
        assert_eq!(legacy.path, "/v1/chat/completions");
        assert_eq!(legacy.host_header(), "10.0.2.2:18080");

        let https_custom =
            parse_endpoint_spec("https://10.0.2.2:18443/v1/chat/completions", 18080).unwrap();
        assert!(https_custom.use_tls);
        assert_eq!(https_custom.host, "10.0.2.2");
        assert_eq!(https_custom.port, 18443);
        assert_eq!(https_custom.path, "/v1/chat/completions");
        assert_eq!(https_custom.host_header(), "10.0.2.2:18443");

        let https_default = parse_endpoint_spec("https://api.openai.com", 18080).unwrap();
        assert!(https_default.use_tls);
        assert_eq!(https_default.host, "api.openai.com");
        assert_eq!(https_default.port, 443);
        assert_eq!(https_default.path, "/v1/chat/completions");
        assert_eq!(https_default.host_header(), "api.openai.com");

        let http_custom = parse_endpoint_spec("http://127.0.0.1:9000/custom", 18080).unwrap();
        assert!(!http_custom.use_tls);
        assert_eq!(http_custom.port, 9000);
        assert_eq!(http_custom.path, "/custom");

        assert!(parse_endpoint_spec("ftp://example.com", 18080).is_none());
        assert!(parse_endpoint_spec("https://10.0.2.2:0", 18080).is_none());
        assert!(parse_endpoint_spec("", 18080).is_none());

        // Reject whitespace and control bytes in path or host (P2-4)
        assert!(parse_endpoint_spec("https://10.0.2.2:18443/v1/chat completions", 18080).is_none());
        assert!(parse_endpoint_spec("https://10.0.2.2:18443/v1\r\nX-Inject: 1", 18080).is_none());
        assert!(parse_endpoint_spec("https://10.0.2.2:18443/v1\x7f", 18080).is_none());
        assert!(parse_endpoint_spec("https://10.0.2.2\x00:18443/v1", 18080).is_none());
    }

    #[test]
    fn request_builders_reject_crlf_and_control_injection() {
        assert!(build_get_request("example.com", "/health", &[]).is_ok());
        assert_eq!(
            build_get_request("example.com\r\nX-Evil: 1", "/health", &[]),
            Err(HttpError::InvalidHeader)
        );
        assert_eq!(
            build_get_request("example.com", "/health HTTP/1.1\r\n", &[]),
            Err(HttpError::InvalidHeader)
        );
        assert_eq!(
            build_post_request("example.com", "/v1", b"{}", &[("X-Ok", "val\r\nEvil: 1")]),
            Err(HttpError::InvalidHeader)
        );
        assert_eq!(
            build_post_request("example.com", "/v1", b"{}", &[("Bad\nName", "val")]),
            Err(HttpError::InvalidHeader)
        );
        assert_eq!(
            build_post_request("example.com", "/v1", b"{}", &[("X-Nul", "a\0b")]),
            Err(HttpError::InvalidHeader)
        );
    }
}
