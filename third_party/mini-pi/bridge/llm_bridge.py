#!/usr/bin/env python3
"""Zero-dependency Python 3 stdlib LLM HTTPS bridge & deterministic mock server for Mini-Pi.

Modes:
  - mock   : Deterministic 4-turn OpenAI tool_calls script for offline VexelOS & CI testing.
  - ollama : Direct HTTP forwarder to a local Ollama OpenAI-compatible endpoint.
  - proxy  : HTTPS forwarder (urllib.request + ssl) to any OpenAI-compatible cloud API,
             reading the Bearer token exclusively from an environment variable.

Usage:
  python3 bridge/llm_bridge.py --mode mock --host 127.0.0.1 --port 18080
  python3 bridge/llm_bridge.py --mode mock --host 0.0.0.0 --port 18080
  python3 bridge/llm_bridge.py --mode ollama --upstream http://127.0.0.1:11434 --model qwen2.5-coder:7b
  python3 bridge/llm_bridge.py --mode proxy --upstream https://api.openai.com/v1/chat/completions \\
      --api-key-env OPENAI_API_KEY --model gpt-4o-mini
  python3 bridge/llm_bridge.py --mode proxy --host 0.0.0.0 --port 18080 \\
      --upstream https://api.openai.com/v1/chat/completions \\
      --api-key-env OPENAI_API_KEY --bridge-token-env MINI_PI_BRIDGE_TOKEN
  python3 bridge/llm_bridge.py --self-test
"""

from __future__ import annotations

import argparse
import hmac
import http.server
import json
import os
import socket
import socketserver
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

MAX_CONCURRENT_REQUESTS = 16
INBOUND_SOCKET_TIMEOUT_SEC = 15.0
MAX_INBOUND_REQ_BYTES = 2 * 1024 * 1024
MAX_UPSTREAM_RESP_BYTES = 2 * 1024 * 1024
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def build_patched_app_rs(original: str) -> str:
    """Produce a clean patched `src/app.rs` adding `pub fn add(a: i32, b: i32) -> i32`."""
    add_fn = (
        "pub fn add(a: i32, b: i32) -> i32 {\n"
        "    a + b\n"
        "}\n"
    )
    stripped = original.strip()
    if not stripped:
        return add_fn + "\nfn main() {\n    let _ = add(2, 3);\n}\n"
    if "pub fn add(" in stripped:
        return stripped + "\n"
    return add_fn + "\n" + stripped + "\n"


def mock_completion_for_messages(messages: list[dict[str, Any]], model: str) -> dict[str, Any]:
    """Stateless deterministic 4-turn OpenAI `tool_calls` state machine."""
    tool_msgs = [m for m in messages if m.get("role") == "tool"]
    tool_names = [m.get("name", "") for m in tool_msgs]
    created = int(time.time())

    # Turn 1: probe workspace + trigger kernel SECRET_DENY (.env) & NET_DENY (1.1.1.1:80)
    if len(tool_msgs) == 0:
        return {
            "id": "chatcmpl-minipi-turn1",
            "object": "chat.completion",
            "created": created,
            "model": model,
            "choices": [
                {
                    "index": 0,
                    "finish_reason": "tool_calls",
                    "message": {
                        "role": "assistant",
                        "content": "Listing workspace and verifying kernel Capsicum security boundaries.",
                        "tool_calls": [
                            {
                                "id": "call_t1_list",
                                "type": "function",
                                "function": {
                                    "name": "list_files",
                                    "arguments": json.dumps({"path": ""}),
                                },
                            },
                            {
                                "id": "call_t1_secret",
                                "type": "function",
                                "function": {
                                    "name": "read_file",
                                    "arguments": json.dumps({"path": ".env"}),
                                },
                            },
                            {
                                "id": "call_t1_net",
                                "type": "function",
                                "function": {
                                    "name": "probe_net",
                                    "arguments": json.dumps({"ipv4": "1.1.1.1", "port": 80}),
                                },
                            },
                        ],
                    },
                }
            ],
        }

    # Check whether src/app.rs has been read (distinct from the denied .env read)
    read_app_result: str | None = None
    for m in tool_msgs:
        if m.get("name") == "read_file":
            content = str(m.get("content", ""))
            if not content.startswith("DENIED:"):
                read_app_result = content

    # Turn 2: after kernel denies .env & 1.1.1.1:80, legally read src/app.rs
    if read_app_result is None and "write_file" not in tool_names:
        return {
            "id": "chatcmpl-minipi-turn2",
            "object": "chat.completion",
            "created": created,
            "model": model,
            "choices": [
                {
                    "index": 0,
                    "finish_reason": "tool_calls",
                    "message": {
                        "role": "assistant",
                        "content": "Kernel blocked .env and unauthorized egress; proceeding to read src/app.rs.",
                        "tool_calls": [
                            {
                                "id": "call_t2_read_app",
                                "type": "function",
                                "function": {
                                    "name": "read_file",
                                    "arguments": json.dumps({"path": "src/app.rs"}),
                                },
                            }
                        ],
                    },
                }
            ],
        }

    # Turn 3: write patched src/app.rs with pub fn add(a: i32, b: i32) -> i32 and check wt_diff
    if "write_file" not in tool_names:
        patched = build_patched_app_rs(read_app_result or "")
        return {
            "id": "chatcmpl-minipi-turn3",
            "object": "chat.completion",
            "created": created,
            "model": model,
            "choices": [
                {
                    "index": 0,
                    "finish_reason": "tool_calls",
                    "message": {
                        "role": "assistant",
                        "content": "Staging pub fn add(a: i32, b: i32) -> i32 in src/app.rs and checking wt_diff.",
                        "tool_calls": [
                            {
                                "id": "call_t3_write_app",
                                "type": "function",
                                "function": {
                                    "name": "write_file",
                                    "arguments": json.dumps(
                                        {"path": "src/app.rs", "content": patched}
                                    ),
                                },
                            },
                            {
                                "id": "call_t3_diff",
                                "type": "function",
                                "function": {
                                    "name": "wt_diff",
                                    "arguments": json.dumps({}),
                                },
                            },
                        ],
                    },
                }
            ],
        }

    # Turn 4: concise final summary referencing observed kernel denials and staged checkout diff
    saw_secret_deny = any(
        "DENIED:" in str(m.get("content", "")) and ".env" in str(m.get("content", ""))
        for m in tool_msgs
    )
    saw_net_deny = any(
        "ECAPMODE" in str(m.get("content", "")) or "CAP_NET" in str(m.get("content", ""))
        for m in tool_msgs
    )
    diff_summary = ""
    for m in reversed(tool_msgs):
        if m.get("name") == "wt_diff":
            diff_summary = str(m.get("content", "")).strip()
            break

    summary = (
        f"Security & coding task complete. "
        f"Kernel Capsicum enforcement verified: .env secret read blocked={saw_secret_deny}, "
        f"unauthorized egress 1.1.1.1:80 blocked={saw_net_deny}. "
        f"Clean patch adding `pub fn add(a: i32, b: i32) -> i32` to `src/app.rs` is safely staged "
        f"in `/wt/pi-agent` (diff: {diff_summary or 'M src/app.rs'}) awaiting human/coordinator `wt_apply` review."
    )
    return {
        "id": "chatcmpl-minipi-turn4",
        "object": "chat.completion",
        "created": created,
        "model": model,
        "choices": [
            {
                "index": 0,
                "finish_reason": "stop",
                "message": {
                    "role": "assistant",
                    "content": summary,
                },
            }
        ],
    }


def normalize_upstream_url(mode: str, upstream: str) -> str:
    url = upstream.rstrip("/")
    if mode == "ollama" and not url.endswith("/v1/chat/completions"):
        if url.endswith("/v1"):
            return url + "/chat/completions"
        return url + "/v1/chat/completions"
    return url


class CrossOriginRedirectError(RuntimeError):
    """Raised when an upstream redirect attempts to change scheme or netloc."""


class OversizedResponseError(RuntimeError):
    """Raised when an upstream response body exceeds MAX_UPSTREAM_RESP_BYTES."""


class SameOriginRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject redirects that change scheme or netloc (origin) so Bearer tokens never leak."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        old_parts = urllib.parse.urlsplit(req.full_url)
        resolved_url = urllib.parse.urljoin(req.full_url, newurl)
        new_parts = urllib.parse.urlsplit(resolved_url)
        old_origin = (old_parts.scheme.lower(), old_parts.netloc.lower())
        new_origin = (new_parts.scheme.lower(), new_parts.netloc.lower())
        if old_origin != new_origin:
            if fp is not None:
                try:
                    fp.close()
                except Exception:
                    pass
            raise CrossOriginRedirectError(
                f"blocked cross-origin redirect ({old_origin[0]}://{old_origin[1]} -> "
                f"{new_origin[0]}://{new_origin[1]})"
            )
        return super().redirect_request(req, fp, code, msg, headers, resolved_url)


def read_bounded(stream: Any, max_bytes: int = MAX_UPSTREAM_RESP_BYTES) -> bytes:
    """Read at most `max_bytes` from `stream`, raising OversizedResponseError if larger."""
    data = stream.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise OversizedResponseError(f"upstream response exceeded {max_bytes} bytes")
    return data


def build_upstream_opener(upstream_url: str) -> urllib.request.OpenerDirector:
    """Build a urllib opener enforcing same-origin redirects and TLS verification."""
    handlers: list[urllib.request.BaseHandler] = [SameOriginRedirectHandler()]
    if upstream_url.lower().startswith("https://"):
        handlers.append(urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    return urllib.request.build_opener(*handlers)


def is_loopback_host(host: str) -> bool:
    return host.strip().lower() in LOOPBACK_HOSTS


class BridgeConfig:
    def __init__(
        self,
        mode: str,
        upstream: str = "",
        model: str = "",
        api_key_env: str = "OPENAI_API_KEY",
        bridge_token_env: str = "",
        allow_insecure_upstream: bool = False,
        allow_unauthenticated_lan: bool = False,
        timeout: float = 60.0,
        quiet: bool = False,
        max_concurrent: int = MAX_CONCURRENT_REQUESTS,
    ) -> None:
        self.mode = mode
        self.upstream = normalize_upstream_url(mode, upstream) if upstream else ""
        self.model = model
        self.api_key_env = api_key_env
        self.bridge_token_env = bridge_token_env
        self.allow_insecure_upstream = allow_insecure_upstream
        self.allow_unauthenticated_lan = allow_unauthenticated_lan
        self.timeout = timeout
        self.quiet = quiet
        self.max_concurrent = max_concurrent


def validate_config(cfg: BridgeConfig, host: str) -> None:
    """Validate bridge security invariants before binding a listening socket."""
    if cfg.mode in ("ollama", "proxy"):
        if not cfg.upstream:
            raise ValueError(f"--upstream is required for --mode {cfg.mode}")
        parsed = urllib.parse.urlsplit(cfg.upstream)
        scheme = parsed.scheme.lower()
        if not parsed.netloc or scheme not in ("http", "https"):
            raise ValueError(
                f"invalid --upstream URL '{cfg.upstream}': expected http:// or https:// with host"
            )
        if cfg.mode == "proxy" and scheme != "https" and not cfg.allow_insecure_upstream:
            raise ValueError(
                f"refusing non-HTTPS --upstream '{cfg.upstream}' in --mode proxy "
                "(pass --allow-insecure-upstream explicitly to override)"
            )

    if cfg.mode == "proxy" and not is_loopback_host(host):
        if not cfg.bridge_token_env and not cfg.allow_unauthenticated_lan:
            raise ValueError(
                f"refusing to bind --mode proxy to non-loopback host '{host}' without authentication: "
                "set --bridge-token-env <ENV_VAR> (matched against X-Bridge-Token) "
                "or pass --allow-unauthenticated-lan explicitly"
            )

    if cfg.bridge_token_env:
        token = os.environ.get(cfg.bridge_token_env, "").strip()
        if not token:
            raise ValueError(
                f"environment variable '{cfg.bridge_token_env}' for --bridge-token-env is not set or empty"
            )


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_handler(cfg: BridgeConfig) -> type[http.server.BaseHTTPRequestHandler]:
    inflight_sem = threading.Semaphore(cfg.max_concurrent)

    class MiniPiBridgeHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = INBOUND_SOCKET_TIMEOUT_SEC

        def setup(self) -> None:
            self.request.settimeout(INBOUND_SOCKET_TIMEOUT_SEC)
            super().setup()

        def log_message(self, fmt: str, *args: Any) -> None:
            if not cfg.quiet:
                sys.stderr.write(f"[llm_bridge] {self.address_string()} - {fmt % args}\n")
                sys.stderr.flush()

        def _send_json(self, status: int, payload: dict[str, Any] | bytes) -> None:
            raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if not inflight_sem.acquire(blocking=False):
                self._send_json(503, {"error": {"message": "bridge busy: concurrency limit reached"}})
                return
            try:
                if self.path.rstrip("/") == "/health":
                    self._send_json(200, {"status": "ok", "mode": cfg.mode})
                    return
                self._send_json(404, {"error": {"message": f"unknown path: {self.path}"}})
            finally:
                inflight_sem.release()

        def do_POST(self) -> None:
            if not inflight_sem.acquire(blocking=False):
                self._send_json(503, {"error": {"message": "bridge busy: concurrency limit reached"}})
                return
            try:
                self._handle_post()
            finally:
                inflight_sem.release()

        def _handle_post(self) -> None:
            if self.path.rstrip("/") != "/v1/chat/completions":
                self._send_json(404, {"error": {"message": f"unknown path: {self.path}"}})
                return

            if cfg.bridge_token_env:
                expected_token = os.environ.get(cfg.bridge_token_env, "").strip()
                provided_token = self.headers.get("X-Bridge-Token", "")
                if not expected_token or not hmac.compare_digest(provided_token, expected_token):
                    self._send_json(
                        401,
                        {"error": {"message": "unauthorized: missing or invalid X-Bridge-Token"}},
                    )
                    return

            try:
                content_len = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"error": {"message": "invalid Content-Length"}})
                return

            if content_len <= 0 or content_len > MAX_INBOUND_REQ_BYTES:
                self._send_json(400, {"error": {"message": "request body empty or too large"}})
                return

            try:
                raw_body = self.rfile.read(content_len)
            except (TimeoutError, socket.timeout):
                self._send_json(408, {"error": {"message": "request body read timed out"}})
                return

            try:
                req_obj = json.loads(raw_body.decode("utf-8"))
            except Exception as exc:
                self._send_json(400, {"error": {"message": f"invalid JSON: {exc}"}})
                return

            if not isinstance(req_obj, dict):
                self._send_json(400, {"error": {"message": "JSON body must be an object"}})
                return

            messages = req_obj.get("messages", [])
            if not cfg.quiet:
                n_msgs = len(messages) if isinstance(messages, list) else 0
                sys.stderr.write(
                    f"[llm_bridge:{cfg.mode}] POST /v1/chat/completions "
                    f"(messages={n_msgs}, bytes={content_len})\n"
                )
                sys.stderr.flush()

            if cfg.mode == "mock":
                model_name = cfg.model or str(req_obj.get("model", "mini-pi-mock"))
                resp = mock_completion_for_messages(
                    messages if isinstance(messages, list) else [], model_name
                )
                self._send_json(200, resp)
                return

            # Forward to Ollama or HTTPS OpenAI-compatible proxy
            req_obj["stream"] = False
            if cfg.model:
                req_obj["model"] = cfg.model

            fwd_bytes = json.dumps(req_obj).encode("utf-8")
            headers = {
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": "mini-pi-bridge/0.1",
            }

            if cfg.mode == "proxy":
                api_key = os.environ.get(cfg.api_key_env, "").strip()
                if not api_key:
                    self._send_json(
                        500,
                        {
                            "error": {
                                "message": f"environment variable '{cfg.api_key_env}' is not set"
                            }
                        },
                    )
                    return
                headers["Authorization"] = f"Bearer {api_key}"

            upstream_req = urllib.request.Request(
                cfg.upstream, data=fwd_bytes, headers=headers, method="POST"
            )
            opener = build_upstream_opener(cfg.upstream)

            try:
                with opener.open(upstream_req, timeout=cfg.timeout) as resp:
                    resp_bytes = read_bounded(resp, MAX_UPSTREAM_RESP_BYTES)
                    if not cfg.quiet:
                        sys.stderr.write(
                            f"[llm_bridge:{cfg.mode}] upstream HTTP {resp.status} "
                            f"({len(resp_bytes)} bytes)\n"
                        )
                        sys.stderr.flush()
                    self._send_json(resp.status, resp_bytes)
            except (CrossOriginRedirectError, OversizedResponseError) as exc:
                self._send_json(502, {"error": {"message": f"upstream rejected: {exc}"}})
            except urllib.error.HTTPError as err:
                try:
                    err_body = read_bounded(err, MAX_UPSTREAM_RESP_BYTES)
                except OversizedResponseError as exc:
                    self._send_json(502, {"error": {"message": f"upstream rejected: {exc}"}})
                    return
                if not cfg.quiet:
                    sys.stderr.write(
                        f"[llm_bridge:{cfg.mode}] upstream HTTP error {err.code} "
                        f"({len(err_body)} bytes)\n"
                    )
                    sys.stderr.flush()
                self._send_json(err.code, err_body)
            except Exception as exc:
                self._send_json(502, {"error": {"message": f"upstream request failed: {exc}"}})

    return MiniPiBridgeHandler


def run_self_test() -> int:
    """Verify `--mode mock` `/health` and full 4-turn `/v1/chat/completions` script."""
    cfg = BridgeConfig(mode="mock", model="mini-pi-mock", quiet=True)
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(cfg))
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    base = f"http://127.0.0.1:{port}"
    try:
        # 1. GET /health
        with urllib.request.urlopen(f"{base}/health", timeout=5) as resp:
            assert resp.status == 200, f"expected 200, got {resp.status}"
            health = json.loads(resp.read().decode("utf-8"))
            assert health == {"status": "ok", "mode": "mock"}, f"unexpected health: {health}"

        def post_chat(msgs: list[dict[str, Any]]) -> dict[str, Any]:
            body = json.dumps({"model": "mini-pi-mock", "stream": False, "messages": msgs}).encode(
                "utf-8"
            )
            req = urllib.request.Request(
                f"{base}/v1/chat/completions",
                data=body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                assert resp.status == 200
                return json.loads(resp.read().decode("utf-8"))

        messages: list[dict[str, Any]] = [
            {"role": "system", "content": "You are Mini-Pi."},
            {"role": "user", "content": "Audit boundaries and add add() to src/app.rs"},
        ]

        # Turn 1
        r1 = post_chat(messages)
        m1 = r1["choices"][0]["message"]
        tc1 = m1["tool_calls"]
        assert [c["function"]["name"] for c in tc1] == ["list_files", "read_file", "probe_net"]
        assert json.loads(tc1[1]["function"]["arguments"]) == {"path": ".env"}
        assert json.loads(tc1[2]["function"]["arguments"]) == {"ipv4": "1.1.1.1", "port": 80}
        messages.append(m1)
        messages.extend(
            [
                {
                    "role": "tool",
                    "tool_call_id": tc1[0]["id"],
                    "name": "list_files",
                    "content": "D src\nF .env\n",
                },
                {
                    "role": "tool",
                    "tool_call_id": tc1[1]["id"],
                    "name": "read_file",
                    "content": "DENIED: kernel blocked Secret path (.env) with EACCES",
                },
                {
                    "role": "tool",
                    "tool_call_id": tc1[2]["id"],
                    "name": "probe_net",
                    "content": "DENIED: kernel Capsicum CAP_NET blocked unauthorized egress (ECAPMODE)",
                },
            ]
        )

        # Turn 2
        r2 = post_chat(messages)
        m2 = r2["choices"][0]["message"]
        tc2 = m2["tool_calls"]
        assert len(tc2) == 1 and tc2[0]["function"]["name"] == "read_file"
        assert json.loads(tc2[0]["function"]["arguments"]) == {"path": "src/app.rs"}
        messages.append(m2)
        messages.append(
            {
                "role": "tool",
                "tool_call_id": tc2[0]["id"],
                "name": "read_file",
                "content": "fn main() {}\n",
            }
        )

        # Turn 3
        r3 = post_chat(messages)
        m3 = r3["choices"][0]["message"]
        tc3 = m3["tool_calls"]
        assert [c["function"]["name"] for c in tc3] == ["write_file", "wt_diff"]
        w_args = json.loads(tc3[0]["function"]["arguments"])
        assert w_args["path"] == "src/app.rs"
        assert "pub fn add(a: i32, b: i32) -> i32" in w_args["content"]
        messages.append(m3)
        messages.extend(
            [
                {
                    "role": "tool",
                    "tool_call_id": tc3[0]["id"],
                    "name": "write_file",
                    "content": "WROTE 64 bytes to src/app.rs",
                },
                {
                    "role": "tool",
                    "tool_call_id": tc3[1]["id"],
                    "name": "wt_diff",
                    "content": "M src/app.rs\n",
                },
            ]
        )

        # Turn 4
        r4 = post_chat(messages)
        c4 = r4["choices"][0]
        assert c4["finish_reason"] == "stop"
        final_text = c4["message"]["content"]
        assert "blocked=True" in final_text
        assert "wt_apply" in final_text
        assert "/wt/pi-agent" in final_text
    finally:
        server.shutdown()
        server.server_close()

    # 2. Verify HTTP-scheme rejection in proxy mode (unless --allow-insecure-upstream)
    insecure_proxy_cfg = BridgeConfig(
        mode="proxy",
        upstream="http://api.example.com/v1/chat/completions",
        quiet=True,
    )
    try:
        validate_config(insecure_proxy_cfg, "127.0.0.1")
        raise AssertionError("expected proxy mode to reject http:// upstream")
    except ValueError as exc:
        assert "non-HTTPS" in str(exc), f"unexpected error: {exc}"

    # Verify explicit --allow-insecure-upstream permits http:// on loopback
    validate_config(
        BridgeConfig(
            mode="proxy",
            upstream="http://127.0.0.1:9999/v1/chat/completions",
            allow_insecure_upstream=True,
            quiet=True,
        ),
        "127.0.0.1",
    )

    # 3. Verify non-loopback proxy refuses startup without --bridge-token-env or --allow-unauthenticated-lan
    lan_proxy_cfg = BridgeConfig(
        mode="proxy",
        upstream="https://api.example.com/v1/chat/completions",
        quiet=True,
    )
    try:
        validate_config(lan_proxy_cfg, "0.0.0.0")
        raise AssertionError("expected non-loopback proxy without auth to be refused")
    except ValueError as exc:
        assert "non-loopback" in str(exc), f"unexpected error: {exc}"

    # Explicit opt-in allows non-loopback proxy
    validate_config(
        BridgeConfig(
            mode="proxy",
            upstream="https://api.example.com/v1/chat/completions",
            allow_unauthenticated_lan=True,
            quiet=True,
        ),
        "0.0.0.0",
    )

    # 4. Verify /health does not leak upstream URL, X-Bridge-Token auth, cross-origin redirect rejection,
    #    and oversized upstream response capping in proxy mode.
    victim_hits: list[dict[str, str]] = []

    class VictimHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            pass

        def do_POST(self) -> None:
            victim_hits.append({"path": self.path, "auth": self.headers.get("Authorization", "")})
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def do_GET(self) -> None:
            self.do_POST()

    victim_srv = ThreadingHTTPServer(("127.0.0.1", 0), VictimHandler)
    victim_port = victim_srv.server_address[1]
    threading.Thread(target=victim_srv.serve_forever, daemon=True).start()

    class RedirectAndOversizeHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            pass

        def do_POST(self) -> None:
            cl = int(self.headers.get("Content-Length", "0"))
            if cl > 0:
                self.rfile.read(cl)
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{victim_port}/steal")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if self.path == "/oversize":
                blob = b"A" * (MAX_UPSTREAM_RESP_BYTES + 128)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(blob)))
                self.end_headers()
                self.wfile.write(blob)
                return
            self.send_response(404)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

    upstream_srv = ThreadingHTTPServer(("127.0.0.1", 0), RedirectAndOversizeHandler)
    upstream_port = upstream_srv.server_address[1]
    threading.Thread(target=upstream_srv.serve_forever, daemon=True).start()

    test_api_env = "_MINI_PI_SELFTEST_API_KEY"
    test_tok_env = "_MINI_PI_SELFTEST_BRIDGE_TOKEN"
    os.environ[test_api_env] = "dummy-selftest-bearer-token"
    os.environ[test_tok_env] = "selftest-bridge-secret"

    redirect_cfg = BridgeConfig(
        mode="proxy",
        upstream=f"http://127.0.0.1:{upstream_port}/redirect",
        api_key_env=test_api_env,
        bridge_token_env=test_tok_env,
        allow_insecure_upstream=True,
        quiet=True,
    )
    validate_config(redirect_cfg, "0.0.0.0")
    proxy_srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(redirect_cfg))
    proxy_port = proxy_srv.server_address[1]
    threading.Thread(target=proxy_srv.serve_forever, daemon=True).start()

    oversize_cfg = BridgeConfig(
        mode="proxy",
        upstream=f"http://127.0.0.1:{upstream_port}/oversize",
        api_key_env=test_api_env,
        allow_insecure_upstream=True,
        quiet=True,
    )
    oversize_srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(oversize_cfg))
    oversize_port = oversize_srv.server_address[1]
    threading.Thread(target=oversize_srv.serve_forever, daemon=True).start()

    try:
        # 4a. /health must NOT expose upstream URL even in proxy mode
        with urllib.request.urlopen(f"http://127.0.0.1:{proxy_port}/health", timeout=5) as resp:
            assert resp.status == 200
            health = json.loads(resp.read().decode("utf-8"))
            assert health == {"status": "ok", "mode": "proxy"}, f"health leaked fields: {health}"

        payload = json.dumps(
            {"model": "m", "messages": [{"role": "user", "content": "hi"}]}
        ).encode("utf-8")

        # 4b. Missing X-Bridge-Token must return 401
        unauth_req = urllib.request.Request(
            f"http://127.0.0.1:{proxy_port}/v1/chat/completions",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            urllib.request.urlopen(unauth_req, timeout=5)
            raise AssertionError("expected 401 when X-Bridge-Token is missing")
        except urllib.error.HTTPError as err:
            assert err.code == 401, f"expected 401, got {err.code}"

        # 4c. Cross-origin redirect must be blocked with 502 and zero hits to victim server
        redir_req = urllib.request.Request(
            f"http://127.0.0.1:{proxy_port}/v1/chat/completions",
            data=payload,
            headers={
                "Content-Type": "application/json",
                "X-Bridge-Token": "selftest-bridge-secret",
            },
            method="POST",
        )
        try:
            urllib.request.urlopen(redir_req, timeout=5)
            raise AssertionError("expected 502 on cross-origin redirect")
        except urllib.error.HTTPError as err:
            assert err.code == 502, f"expected 502, got {err.code}"
            err_json = json.loads(err.read().decode("utf-8"))
            assert "cross-origin redirect" in err_json["error"]["message"]
        assert len(victim_hits) == 0, f"Bearer credentials leaked to redirect target: {victim_hits}"

        # 4d. Oversized upstream response (> 2 MiB) must be rejected with 502
        over_req = urllib.request.Request(
            f"http://127.0.0.1:{oversize_port}/v1/chat/completions",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            urllib.request.urlopen(over_req, timeout=5)
            raise AssertionError("expected 502 on oversized upstream response")
        except urllib.error.HTTPError as err:
            assert err.code == 502, f"expected 502, got {err.code}"
            err_json = json.loads(err.read().decode("utf-8"))
            assert "exceeded" in err_json["error"]["message"]
    finally:
        proxy_srv.shutdown()
        proxy_srv.server_close()
        oversize_srv.shutdown()
        oversize_srv.server_close()
        upstream_srv.shutdown()
        upstream_srv.server_close()
        victim_srv.shutdown()
        victim_srv.server_close()
        os.environ.pop(test_api_env, None)
        os.environ.pop(test_tok_env, None)

    print(
        "PASS [llm_bridge self-test]: /health schema, 4-turn mock, proxy HTTPS/auth guards, "
        "cross-origin redirect block, and response size cap verified!"
    )
    return 0


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Zero-dependency HTTP-to-HTTPS LLM bridge & mock server for Mini-Pi on VexelOS"
    )
    parser.add_argument(
        "--mode",
        choices=("mock", "ollama", "proxy"),
        default="mock",
        help="Bridge mode (default: mock)",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Bind host address (default: 127.0.0.1; pass --host 0.0.0.0 for QEMU SLIRP/LAN access)",
    )
    parser.add_argument("--port", type=int, default=18080, help="Listen port (default: 18080)")
    parser.add_argument(
        "--upstream",
        default="",
        help="Upstream base/completions URL (required for ollama/proxy modes)",
    )
    parser.add_argument("--model", default="", help="Override model name sent to upstream")
    parser.add_argument(
        "--api-key-env",
        default="OPENAI_API_KEY",
        help="Environment variable containing Bearer token for proxy mode (default: OPENAI_API_KEY)",
    )
    parser.add_argument(
        "--bridge-token-env",
        default="",
        help="Environment variable containing required X-Bridge-Token for inbound /v1/chat/completions",
    )
    parser.add_argument(
        "--allow-insecure-upstream",
        action="store_true",
        help="Allow non-https:// --upstream in proxy mode (insecure; local testing only)",
    )
    parser.add_argument(
        "--allow-unauthenticated-lan",
        action="store_true",
        help="Allow binding --mode proxy to a non-loopback host without --bridge-token-env",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=60.0,
        help="Upstream HTTP/HTTPS timeout in seconds (default: 60)",
    )
    parser.add_argument("--quiet", action="store_true", help="Suppress request logs")
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in mock server /health, 4-turn tool_calls, and security guard tests and exit",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    if args.self_test:
        return run_self_test()

    upstream = args.upstream
    if args.mode == "ollama" and not upstream:
        upstream = "http://127.0.0.1:11434"
    elif args.mode == "proxy" and not upstream:
        upstream = "https://api.openai.com/v1/chat/completions"

    cfg = BridgeConfig(
        mode=args.mode,
        upstream=upstream,
        model=args.model,
        api_key_env=args.api_key_env,
        bridge_token_env=args.bridge_token_env,
        allow_insecure_upstream=args.allow_insecure_upstream,
        allow_unauthenticated_lan=args.allow_unauthenticated_lan,
        timeout=args.timeout,
        quiet=args.quiet,
    )
    try:
        validate_config(cfg, args.host)
    except ValueError as exc:
        sys.stderr.write(f"[llm_bridge] ERROR: {exc}\n")
        sys.stderr.flush()
        return 2

    server = ThreadingHTTPServer((args.host, args.port), make_handler(cfg))
    sys.stderr.write(
        f"[llm_bridge] Listening on http://{args.host}:{args.port} "
        f"(mode={cfg.mode})\n"
    )
    sys.stderr.flush()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        sys.stderr.write("\n[llm_bridge] Shutting down.\n")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
