#!/usr/bin/env python3
"""
VexelOS M1 Host UDS E2E Verification Suite (VXCR v1 + CR_BROKER_FD=3).

Boots unmodified production MIT ISO `build/vexel-os.iso` in 4-core UEFI QEMU with:
  - COM1 (0x3F8) -> stdio (launches `/bin/vexel_brokerd.elf` & verifies zero stdout/stderr cross-talk)
  - COM2 (0x2F8, IRQ 3) -> Unix Domain Socket (`-chardev socket,id=cr_mux,... -device isa-serial,chardev=cr_mux,iobase=0x2f8,irq=3`)
  - Disposable AHCI SATA ext4 test disk carrying on-the-fly `musl-gcc -static` `/usr/bin/cr_mock_agent`

Validates 5 end-to-end scenarios against locked VXCR v1 & ContestReplay `broker-fd.ts` schemas:
  E2E-1: Handshake, >80 KiB chunked INPUT_FILE_PUT + SHA-256, 6-msg offline contest with ~100 KiB
         chunked judge.submit + Option A 0x010F FRAME_ACK, 0x0210/0x0211 stdout/stderr separation,
         196B RECEIPT_SNAPSHOT (72B ExecutionReceipt + 56B DomainCpuStats + 64B DomainQuotaSnapshot
         + 4B clock_khz), SESSION_DESTROY (used_pages_after == 0), and SESSION_QUERY reconcile.
  E2E-2: Shared-VM dual concurrent independent sessions (Session A hang-with-child vs Session B
         normal contest): SESSION_CANCEL + DESTROY on Session A reaps process tree (orphans_reaped >= 1)
         with zero interference or data cross-talk on Session B.
  E2E-3: Quota OOM attribution: tool_subdomain OOM (`oom_scope == 1`), session OOM (`oom_scope == 2`),
         RECEIPT_FLAG_OOM_HIT set, followed by healthy follow-up session on the same VM/broker.
  E2E-4: Protocol violation Fail-Closed: corrupted CRC32 and non-consecutive seq both trigger immediate
         `FAIL-CLOSED` termination.
  E2E-5: Reconnect to the same COM2 socket with a fresh supervisor, reconcile an active domain,
         and reject malformed attempts to reset the transport.
  E2E-6: Native M4 Coding Agent Harness with two model.infer rounds, real `/usr/bin/tcc`
         compilation, local `/workspace/sol` execution and sample correction, followed by
         submit/status/finish; also verifies workspace-exec-disabled EACCES and clean teardown.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zlib
from dataclasses import dataclass, field
from typing import Any

VXCR_MAGIC = 0x56584352
VXCR_VERSION = 1
VXCR_HEADER_FMT = "<IHHIIQQQ"
VXCR_HEADER_LEN = 40
VXCR_MAX_CHUNK = 65536

FLAG_ACK_REQ = 1 << 0
FLAG_STREAM_CHUNK = 1 << 1
FLAG_STREAM_EOF = 1 << 2
FLAGS_KNOWN = FLAG_ACK_REQ | FLAG_STREAM_CHUNK | FLAG_STREAM_EOF

HAS_KVM = os.access("/dev/kvm", os.R_OK | os.W_OK)
TIMEOUT_SCALE = 1.0 if HAS_KVM else 3.0

MSG_HELLO_REQ = 0x0100
MSG_HELLO_ACK = 0x0101
MSG_SESSION_PREPARE = 0x0102
MSG_SESSION_START = 0x0103
MSG_SESSION_STARTED = 0x0104
MSG_SESSION_CANCEL = 0x0105
MSG_SESSION_CANCEL_ACK = 0x0106
MSG_INPUT_FILE_PUT = 0x0108
MSG_INPUT_FILE_PUT_ACK = 0x0109
MSG_FRAME_ACK = 0x010F
MSG_RECEIPT_SNAPSHOT = 0x0110
MSG_SESSION_EXITED = 0x0111
MSG_SESSION_DESTROY = 0x0112
MSG_DESTROY_CONFIRMED = 0x0113
MSG_SESSION_QUERY = 0x0114
MSG_QUERY_ACK = 0x0115

MSG_BROKER_IPC = 0x0201
MSG_STDOUT_CHUNK = 0x0210
MSG_STDERR_CHUNK = 0x0211

RECEIPT_FLAG_OOM_HIT = 1 << 0
RECEIPT_FLAG_ABORTED = 1 << 1
RECEIPT_FLAG_ORPHANS_REAPED = 1 << 4
RECEIPT_FLAG_EXITED = 1 << 5

RECEIPT_FMT = "<QQqIIIIQQIIQ"  # 72 bytes
CPU_STATS_FMT = "<IIQQQQIIII"  # 56 bytes
QUOTA_SNAP_FMT = "<IIIIIIIIQQQQ"  # 64 bytes
assert struct.calcsize(RECEIPT_FMT) == 72
assert struct.calcsize(CPU_STATS_FMT) == 56
assert struct.calcsize(QUOTA_SNAP_FMT) == 64


def crc32_ieee(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def encode_inner_ipc(obj: dict[str, Any]) -> bytes:
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return struct.pack("<I", len(raw)) + raw


def decode_inner_ipc(payload: bytes) -> dict[str, Any]:
    assert len(payload) >= 4, f"inner IPC too short: {len(payload)}"
    (n,) = struct.unpack("<I", payload[:4])
    assert 1 <= n <= 524288 and 4 + n == len(payload), (
        f"inner IPC len mismatch: declared={n} actual={len(payload) - 4}"
    )
    return json.loads(payload[4:].decode("utf-8"))


def parse_receipt_196(payload: bytes) -> dict[str, Any]:
    assert len(payload) == 196, f"expected 196B RECEIPT_SNAPSHOT, got {len(payload)}"
    r = struct.unpack(RECEIPT_FMT, payload[0:72])
    c = struct.unpack(CPU_STATS_FMT, payload[72:128])
    q = struct.unpack(QUOTA_SNAP_FMT, payload[128:192])
    (clock_khz,) = struct.unpack("<I", payload[192:196])
    return {
        "receipt": {
            "domain_id": r[0],
            "branch_id": r[1],
            "exit_code": r[2],
            "flags": r[3],
            "files_created": r[4],
            "files_modified": r[5],
            "files_deleted": r[6],
            "peak_pages": r[7],
            "cpu_cycles": r[8],
            "sec_denies": r[9],
            "orphans_reaped": r[10],
            "branch_gen": r[11],
        },
        "cpu_stats": {
            "version": c[0],
            "runtime_cycles": c[2],
            "runnable_wait_cycles": c[3],
            "context_switches": c[4],
            "migrations": c[5],
            "cpu_weight": c[6],
            "flags": c[9],
        },
        "quota_snap": {
            "version": q[0],
            "oom_scope": q[1],
            "tool_limit_pages": q[2],
            "tool_used_pages": q[3],
            "tool_peak_pages": q[4],
            "session_limit_pages": q[5],
            "session_used_pages": q[6],
            "session_peak_pages": q[7],
            "tool_quota_hits": q[8],
            "session_quota_hits_total": q[9],
            "session_quota_hits_delta": q[10],
        },
        "clock_khz": clock_khz,
    }


@dataclass
class LogicalMsg:
    msg_type: int
    session_domain_id: int
    payload: bytes
    chunks: int = 1
    received_at: float = field(default_factory=time.monotonic, compare=False)


class Com1Monitor:
    """Thread-safe COM1 console monitor for launching vexel_brokerd and auditing zero cross-talk."""

    def __init__(self, proc: subprocess.Popen[bytes]) -> None:
        self.proc = proc
        self.lock = threading.Lock()
        self.buf = bytearray()
        self._stop = False
        self._thread = threading.Thread(target=self._reader, daemon=True)
        self._thread.start()

    def _reader(self) -> None:
        assert self.proc.stdout is not None
        fd = self.proc.stdout.fileno()
        while not self._stop:
            r, _, _ = select.select([fd], [], [], 0.1)
            if not r:
                if self.proc.poll() is not None:
                    break
                continue
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            with self.lock:
                self.buf.extend(chunk)

    def snapshot(self) -> str:
        with self.lock:
            return self.buf.decode("utf-8", errors="replace")

    def wait_for(self, needle: str, timeout_s: float = 30.0, start_pos: int = 0) -> int:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            text = self.snapshot()
            idx = text.find(needle, start_pos)
            if idx >= 0:
                return idx + len(needle)
            if self.proc.poll() is not None:
                raise RuntimeError(
                    f"QEMU exited early (rc={self.proc.returncode}) waiting for {needle!r}\n"
                    f"COM1 tail:\n{text[-1500:]}"
                )
            time.sleep(0.05)
        text = self.snapshot()
        raise TimeoutError(
            f"Timed out after {timeout_s}s waiting for {needle!r} on COM1.\n"
            f"COM1 tail:\n{text[-1500:]}"
        )

    def send_cmd(self, cmd: str) -> None:
        assert self.proc.stdin is not None
        raw = (cmd + "\n").encode("utf-8")
        # 8B 分片 + 0.01s 节流防止 TCG 16B UART FIFO 丢字
        for i in range(0, len(raw), 8):
            self.proc.stdin.write(raw[i : i + 8])
            self.proc.stdin.flush()
            time.sleep(0.01)

    def stop(self) -> None:
        self._stop = True


class VxCrClient:
    """Strict VXCR v1 host codec matching ContestReplay `vexelos-codec.ts`."""

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self.sock.setblocking(False)
        self.rx_buf = bytearray()
        self.tx_seq = 1
        self.rx_expected_seq = 1
        self.locked_boot_id: int | None = None
        self.last_guest_ack_seq = 0
        self.auto_ack = True
        self.ack_frames_sent = 0
        self.ack_frames_received = 0
        self.active_streams: dict[int, tuple[int, bytearray, int]] = {}
        self.msg_queue: list[LogicalMsg] = []

    def _send_all(self, data: bytes) -> None:
        view = memoryview(data)
        sent = 0
        deadline = time.monotonic() + 30.0
        while sent < len(data):
            _, w, _ = select.select([], [self.sock], [], 0.2)
            if w:
                n = self.sock.send(view[sent:])
                if n <= 0:
                    raise ConnectionError("UDS closed on write")
                sent += n
            elif time.monotonic() > deadline:
                raise TimeoutError("UDS write timeout")

    def send_raw_frame(
        self,
        msg_type: int,
        flags: int,
        session_domain_id: int,
        payload: bytes,
        *,
        corrupt_crc: bool = False,
        override_seq: int | None = None,
    ) -> int:
        seq = override_seq if override_seq is not None else self.tx_seq
        if override_seq is None:
            self.tx_seq += 1
        boot_id = self.locked_boot_id if self.locked_boot_id is not None else 0
        hdr = struct.pack(
            VXCR_HEADER_FMT,
            VXCR_MAGIC,
            VXCR_VERSION,
            msg_type,
            flags,
            len(payload),
            boot_id,
            session_domain_id,
            seq,
        )
        crc = crc32_ieee(hdr + payload)
        if corrupt_crc:
            crc ^= 0xDEADBEEF
        self._send_all(hdr + payload + struct.pack("<I", crc))
        return seq

    def send_frame_ack(self, ack_seq: int) -> None:
        self.ack_frames_sent += 1
        self.send_raw_frame(MSG_FRAME_ACK, 0, 0, struct.pack("<Q", ack_seq))

    def send_message(self, msg_type: int, session_domain_id: int, payload: bytes) -> None:
        if len(payload) <= VXCR_MAX_CHUNK:
            # Single-chunk message MUST NOT set STREAM_CHUNK or STREAM_EOF
            self.send_raw_frame(msg_type, 0, session_domain_id, payload)
            return

        off = 0
        while off < len(payload):
            end = min(off + VXCR_MAX_CHUNK, len(payload))
            is_last = end == len(payload)
            flags = FLAG_STREAM_CHUNK | FLAG_ACK_REQ | (FLAG_STREAM_EOF if is_last else 0)
            chunk_seq = self.send_raw_frame(msg_type, flags, session_domain_id, payload[off:end])
            # Wait for Guest Option A 0x010F FRAME_ACK(ack_seq >= chunk_seq)
            deadline = time.monotonic() + 30.0
            while self.last_guest_ack_seq < chunk_seq:
                if time.monotonic() > deadline:
                    raise TimeoutError(
                        f"Timed out waiting for guest FRAME_ACK for seq={chunk_seq} "
                        f"(last_ack={self.last_guest_ack_seq})"
                    )
                self.poll_once(0.1)
            off = end

    def poll_once(self, timeout_s: float = 0.05) -> None:
        r, _, _ = select.select([self.sock], [], [], timeout_s)
        if r:
            try:
                data = self.sock.recv(65536)
                if not data:
                    raise ConnectionError("UDS closed by peer (EOF)")
                self.rx_buf.extend(data)
            except BlockingIOError:
                pass
        self._decode_frames()

    def _decode_frames(self) -> None:
        while len(self.rx_buf) >= VXCR_HEADER_LEN:
            magic, ver, mtype, flags, plen, boot_id, dom_id, seq = struct.unpack(
                VXCR_HEADER_FMT, self.rx_buf[:VXCR_HEADER_LEN]
            )
            assert magic == VXCR_MAGIC, f"guest bad magic {magic:#x}"
            assert ver == VXCR_VERSION, f"guest bad version {ver}"
            assert plen <= VXCR_MAX_CHUNK, f"guest payload too big {plen}"
            total = VXCR_HEADER_LEN + plen + 4
            if len(self.rx_buf) < total:
                break
            raw = bytes(self.rx_buf[:total])
            del self.rx_buf[:total]
            hdr = raw[:VXCR_HEADER_LEN]
            payload = raw[VXCR_HEADER_LEN : VXCR_HEADER_LEN + plen]
            (expected_crc,) = struct.unpack("<I", raw[-4:])
            assert crc32_ieee(hdr + payload) == expected_crc, "guest CRC32 mismatch"

            # Strict 1-based consecutive guest seq (zero exemptions including 0x010F FRAME_ACK)
            assert seq == self.rx_expected_seq, (
                f"guest seq discontinuity: expected {self.rx_expected_seq}, got {seq} (msg={mtype:#x})"
            )
            self.rx_expected_seq += 1

            # Strict non-zero boot_id lock on first guest frame
            assert boot_id != 0, "guest boot_id must be non-zero"
            if self.locked_boot_id is None:
                self.locked_boot_id = boot_id
            else:
                assert boot_id == self.locked_boot_id, (
                    f"guest boot_id changed: {self.locked_boot_id:#x} -> {boot_id:#x}"
                )

            assert (flags & ~FLAGS_KNOWN) == 0, f"guest unknown flags {flags:#x}"
            is_chunk = bool(flags & FLAG_STREAM_CHUNK)
            is_eof = bool(flags & FLAG_STREAM_EOF)
            ack_req = bool(flags & FLAG_ACK_REQ)
            assert not (is_eof and not is_chunk), "guest set STREAM_EOF without STREAM_CHUNK"
            if (mtype & 0xFF00) == 0x0200:
                assert dom_id != 0, f"guest data-plane frame {mtype:#x} with session_domain_id=0"

            if mtype == MSG_FRAME_ACK:
                assert dom_id == 0 and flags == 0 and plen == 8, (
                    f"invalid guest FRAME_ACK: dom={dom_id} flags={flags:#x} plen={plen}"
                )
                (ack_seq,) = struct.unpack("<Q", payload)
                assert ack_seq > 0 and ack_seq < self.tx_seq, (
                    f"invalid guest FRAME_ACK ack_seq={ack_seq} tx_seq={self.tx_seq}"
                )
                self.ack_frames_received += 1
                if ack_seq > self.last_guest_ack_seq:
                    self.last_guest_ack_seq = ack_seq
                continue

            if not is_chunk:
                assert dom_id not in self.active_streams, (
                    f"guest non-chunk frame {mtype:#x} interleaved with active chunk stream on dom={dom_id}"
                )

            if self.auto_ack and (ack_req or is_chunk):
                self.send_frame_ack(seq)

            if not is_chunk:
                self.msg_queue.append(LogicalMsg(mtype, dom_id, payload, chunks=1))
            else:
                if dom_id not in self.active_streams:
                    self.active_streams[dom_id] = (mtype, bytearray(), 0)
                cur_type, acc, cnt = self.active_streams[dom_id]
                assert cur_type == mtype, (
                    f"guest interleaved chunk streams on dom={dom_id}: {cur_type:#x} vs {mtype:#x}"
                )
                acc.extend(payload)
                cnt += 1
                assert len(acc) <= 524292 and cnt <= 512, "guest reassembly exceeded limit"
                if is_eof:
                    del self.active_streams[dom_id]
                    self.msg_queue.append(LogicalMsg(mtype, dom_id, bytes(acc), chunks=cnt))
                else:
                    self.active_streams[dom_id] = (cur_type, acc, cnt)

    def recv_matching(
        self,
        pred,
        timeout_s: float = 30.0,
    ) -> LogicalMsg:
        deadline = time.monotonic() + timeout_s
        while True:
            for i, msg in enumerate(self.msg_queue):
                if pred(msg):
                    return self.msg_queue.pop(i)
            if time.monotonic() > deadline:
                queued = [(hex(m.msg_type), m.session_domain_id, len(m.payload)) for m in self.msg_queue]
                raise TimeoutError(f"Timed out waiting for expected VXCR message; queued={queued}")
            self.poll_once(0.05)


def build_input_put_payload(rel_path: str, data: bytes, mode: int = 0o644) -> bytes:
    path_bytes = rel_path.encode("utf-8")
    digest = hashlib.sha256(data).digest()
    return struct.pack("<HI", len(path_bytes), mode) + digest + path_bytes + data


def build_mock_agent_ext4(work_dir: str, repo_root: str) -> str:
    # Both broker suites gate image creation on the host-side harness tests.
    with tempfile.TemporaryDirectory(dir=work_dir) as unit_dir:
        unit_src = os.path.join(repo_root, "tests", "cr_agent_harness_unit.c")
        unit_bin = os.path.join(unit_dir, "cr_agent_harness_unit")
        subprocess.run(
            ["musl-gcc", "-static", "-O2", "-Wall", "-Wextra", "-Werror", "-o", unit_bin, unit_src],
            check=True,
        )
        subprocess.run([unit_bin], cwd=unit_dir, check=True, timeout=15)

    agent_src = os.path.join(repo_root, "tests", "cr_mock_agent.c")
    agent_bin = os.path.join(work_dir, "cr_mock_agent")
    subprocess.run(
        ["musl-gcc", "-static", "-O2", "-Wall", "-Werror", "-o", agent_bin, agent_src],
        check=True,
    )
    print(f"==> [test-m1-broker] Compiled static musl cr_mock_agent ({os.path.getsize(agent_bin)} bytes)")

    ext4_root = os.path.join(work_dir, "ext4_root")
    os.makedirs(os.path.join(ext4_root, "usr", "bin"), exist_ok=True)
    os.makedirs(os.path.join(ext4_root, "var"), exist_ok=True)
    shutil.copy2(agent_bin, os.path.join(ext4_root, "usr", "bin", "cr_mock_agent"))
    os.chmod(os.path.join(ext4_root, "usr", "bin", "cr_mock_agent"), 0o755)
    with open(os.path.join(ext4_root, "README.txt"), "w") as f:
        f.write("VexelOS M1 Broker E2E ext4 fixture\n")

    ext4_img = os.path.join(work_dir, "ext4-broker.img")
    with open(ext4_img, "wb") as f:
        f.truncate(16 * 1024 * 1024)
    subprocess.run(
        [
            "mkfs.ext4",
            "-q",
            "-F",
            "-b",
            "4096",
            "-I",
            "256",
            "-O",
            "extent,has_journal,filetype,sparse_super,^metadata_csum,^64bit,^dir_index,^orphan_file,^flex_bg",
            "-E",
            "lazy_itable_init=0,lazy_journal_init=0",
            "-L",
            "VEXEL_EXT4",
            "-d",
            ext4_root,
            ext4_img,
        ],
        check=True,
    )
    subprocess.run(["e2fsck", "-fn", ext4_img], check=True)
    return ext4_img


@dataclass
class HostSessionTracker:
    domain_id: int
    stdout: bytearray = field(default_factory=bytearray)
    stderr: bytearray = field(default_factory=bytearray)
    guest_seq_expected: int = 1
    host_res_seq: int = 1
    ops_seen: list[str] = field(default_factory=list)
    events_seen: list[dict[str, Any]] = field(default_factory=list)
    model_responses: list[str] = field(default_factory=list)
    harness_init: dict[str, Any] | None = None
    verdicts: tuple[str, ...] = ("AcCePtEd",)
    model_requests: list[dict[str, Any]] = field(default_factory=list)
    submitted_source: str | None = None
    submitted_language: str | None = None
    submitted_problem_id: str | None = None
    judge_status_calls: int = 0
    large_submit_chunks: int = 0
    large_submit_source_len: int = 0
    submission_id: str | None = None
    receipt_196: dict[str, Any] | None = None
    exited_json: dict[str, Any] | None = None


def handle_broker_ipc_for_tracker(client: VxCrClient, tr: HostSessionTracker, msg: LogicalMsg) -> None:
    env = decode_inner_ipc(msg.payload)
    assert env.get("v") == 1, f"bad inner v: {env}"
    assert env.get("seq") == tr.guest_seq_expected, (
        f"dom={tr.domain_id} inner seq discontinuity: expected {tr.guest_seq_expected}, got {env.get('seq')}"
    )
    tr.guest_seq_expected += 1
    kind = env.get("kind")
    op = env.get("op")
    if kind == "evt":
        assert op == "diag.event", f"unexpected evt op: {op}"
        tr.events_seen.append(env)
        return
    assert kind == "req", f"unexpected guest inner kind: {kind}"
    req_id = env.get("req_id")
    assert isinstance(req_id, str) and len(req_id) > 0, f"req_id must be non-empty string: {req_id!r}"
    tr.ops_seen.append(op)
    params = env["params"]
    assert isinstance(params, dict)

    if op == "session.init":
        if tr.harness_init is not None:
            assert params == {"agent_name": "cr-agent-harness", "agent_version": "1.0.0"}
            assert tr.ops_seen == ["session.init"]
            result = tr.harness_init
        else:
            result = {"accepted": True, "session_domain_id": tr.domain_id}
    elif op == "model.infer":
        assert set(params) == {"messages", "max_output_tokens"}
        assert isinstance(params["messages"], list) and 1 <= len(params["messages"]) <= 1024
        tokens = params["max_output_tokens"]
        assert type(tokens) is int and 1 <= tokens <= 1_000_000
        tr.model_requests.append(params)
        if tr.model_responses:
            model_index = len(tr.model_requests) - 1
            assert model_index < len(tr.model_responses), (
                f"unexpected extra model.infer round {model_index + 1}"
            )
            model_text = tr.model_responses[model_index]
            assert len(params["messages"]) == 1
            message = params["messages"][0]
            assert message["role"] == "user" and isinstance(message["content"], str)
            result = {
                "turn": model_index + 1, "model": "offline-c", "text": model_text,
                "finish_reason": "stop", "duration_ms": 1,
                "usage": {"input_tokens": 100, "output_tokens": max(1, len(model_text) // 4)},
            }
        else:
            result = {"text": "42", "tokens": 1}
    elif op == "judge.submit":
        assert set(params.keys()) == {"idempotency_key", "problem_id", "language", "source"}, (
            f"judge.submit params violated strictObject schema: {list(params.keys())}"
        )
        if tr.harness_init is not None:
            key = params["idempotency_key"]
            assert isinstance(key, str) and 1 <= len(key) <= 64
            assert all(33 <= ord(ch) <= 126 for ch in key)
            assert params["problem_id"] == tr.harness_init["problems"][0]["id"]
            assert params["language"] in tr.harness_init["allowed_languages"]
        tr.submitted_source = params["source"]
        tr.submitted_language = params["language"]
        tr.submitted_problem_id = params["problem_id"]
        tr.large_submit_chunks = max(tr.large_submit_chunks, msg.chunks)
        tr.large_submit_source_len = len(params["source"])
        assert 1 <= len(params["source"].encode()) <= 200_000
        tr.submission_id = f"host-{tr.domain_id}"
        verdict = "pending" if tr.harness_init is not None else "accepted"
        result = {"submission_id": tr.submission_id, "verdict": verdict, "deduplicated": False}
    elif op == "judge.status":
        assert tr.submission_id and params == {"submission_id": tr.submission_id}
        verdict = tr.verdicts[tr.judge_status_calls] if tr.harness_init is not None else "AcCePtEd"
        tr.judge_status_calls += 1
        result = {"submission_id": params["submission_id"], "verdict": verdict}
    elif op == "contest.finish":
        assert params == {}
        result = {"status": "finished"} if tr.harness_init is not None else {"finalized": True}
    else:
        raise AssertionError(f"unexpected guest op: {op}")

    res_env = {
        "v": 1,
        "kind": "res",
        "req_id": req_id,
        "seq": tr.host_res_seq,
        "op": op,
        "ok": True,
        "result": result,
    }
    tr.host_res_seq += 1
    client.send_message(MSG_BROKER_IPC, tr.domain_id, encode_inner_ipc(res_env))


def launch_brokerd_and_connect(com1: Com1Monitor, uds_path: str, start_pos: int) -> tuple[VxCrClient, int]:
    com1.send_cmd("exec /bin/vexel_brokerd.elf")
    next_pos = com1.wait_for("[vexel_brokerd] READY", timeout_s=20.0, start_pos=start_pos)
    return connect_com2(uds_path), next_pos


def connect_com2(uds_path: str) -> VxCrClient:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    deadline = time.monotonic() + 10.0
    while True:
        try:
            sock.connect(uds_path)
            break
        except OSError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.05)
    return VxCrClient(sock)


def do_handshake(client: VxCrClient) -> dict[str, Any]:
    client.send_message(MSG_HELLO_REQ, 0, b'{"v":1,"client":"vexel-m1-e2e"}')
    ack_msg = client.recv_matching(lambda m: m.msg_type == MSG_HELLO_ACK, timeout_s=15.0)
    assert ack_msg.session_domain_id == 0
    ack = json.loads(ack_msg.payload.decode("utf-8"))
    assert ack["v"] == 1
    assert client.locked_boot_id is not None
    expected_boot_hex = f"{client.locked_boot_id:016x}"
    assert ack.get("boot_id") == expected_boot_hex, (
        f"HELLO_ACK boot_id mismatch: {ack.get('boot_id')!r} != {expected_boot_hex!r}"
    )
    assert ack.get("boot_id_u64") == client.locked_boot_id
    assert ack["abi_profile"] == "vexelos-x86_64-musl-abi-v1"
    assert ack["clock_khz"] > 0
    assert ack["max_concurrent_sessions"] >= 4
    assert ack["min_session_quota_pages"] == 16
    assert ack["max_session_quota_pages"] == 32768
    assert ack["workspace_exec_supported"] is True
    assert "reconcile_after_restart" in ack["capabilities"]
    assert "broker_fd_v1" in ack["capabilities"]
    assert "execution_receipt_v1" in ack["capabilities"]
    return ack


def prepare_session(client: VxCrClient, cfg: dict[str, Any]) -> int:
    client.send_message(MSG_SESSION_PREPARE, 0, json.dumps(cfg).encode("utf-8"))
    msg = client.recv_matching(lambda m: m.msg_type == MSG_SESSION_PREPARE, timeout_s=15.0)
    body = json.loads(msg.payload.decode("utf-8"))
    assert body.get("ok") is True, f"SESSION_PREPARE failed: {body}"
    assert body["workspace_exec"] is cfg.get("workspace_exec", False), body
    dom_id = body["session_domain_id"]
    assert dom_id > 0 and msg.session_domain_id == dom_id
    return dom_id


def put_input_file(client: VxCrClient, dom_id: int, rel_path: str, data: bytes) -> None:
    client.send_message(MSG_INPUT_FILE_PUT, dom_id, build_input_put_payload(rel_path, data))
    msg = client.recv_matching(
        lambda m: m.msg_type == MSG_INPUT_FILE_PUT_ACK and m.session_domain_id == dom_id,
        timeout_s=20.0,
    )
    body = json.loads(msg.payload.decode("utf-8"))
    assert body.get("ok") is True and body.get("bytes") == len(data), f"INPUT_FILE_PUT failed: {body}"


def start_session(client: VxCrClient, dom_id: int) -> int:
    client.send_message(MSG_SESSION_START, dom_id, b"{}")
    msg = client.recv_matching(
        lambda m: m.msg_type == MSG_SESSION_STARTED and m.session_domain_id == dom_id,
        timeout_s=15.0,
    )
    body = json.loads(msg.payload.decode("utf-8"))
    assert body.get("ok") is True and body.get("pid", 0) > 0, f"SESSION_START failed: {body}"
    return int(body["pid"])


def destroy_session(client: VxCrClient, dom_id: int) -> dict[str, Any]:
    client.send_message(MSG_SESSION_DESTROY, dom_id, b"{}")
    msg = client.recv_matching(
        lambda m: m.msg_type == MSG_DESTROY_CONFIRMED and m.session_domain_id == dom_id,
        timeout_s=15.0,
    )
    body = json.loads(msg.payload.decode("utf-8"))
    assert body.get("confirmed") is True and body.get("domain_destroyed") is True, (
        f"SESSION_DESTROY failed: {body}"
    )
    return body


def query_session(client: VxCrClient, dom_id: int) -> dict[str, Any]:
    client.send_message(MSG_SESSION_QUERY, dom_id, b"{}")
    msg = client.recv_matching(
        lambda m: m.msg_type == MSG_QUERY_ACK and m.session_domain_id == dom_id,
        timeout_s=10.0,
    )
    return json.loads(msg.payload.decode("utf-8"))


def cancel_session(client: VxCrClient, dom_id: int) -> dict[str, Any]:
    client.send_message(MSG_SESSION_CANCEL, dom_id, b"{}")
    prep_rcpt_msg = client.recv_matching(
        lambda m: m.msg_type == MSG_RECEIPT_SNAPSHOT and m.session_domain_id == dom_id,
        timeout_s=15.0 * TIMEOUT_SCALE,
    )
    prep_rcpt = parse_receipt_196(prep_rcpt_msg.payload)
    assert (prep_rcpt["receipt"]["flags"] & RECEIPT_FLAG_ABORTED) != 0
    prep_cack = json.loads(
        client.recv_matching(
            lambda m: m.msg_type == MSG_SESSION_CANCEL_ACK and m.session_domain_id == dom_id,
            timeout_s=10.0 * TIMEOUT_SCALE,
        ).payload.decode("utf-8")
    )
    assert prep_cack.get("ok") is True and prep_cack.get("aborted") is True
    return prep_rcpt["quota_snap"]


def check_workspace_exec(client: VxCrClient, agent: bytes) -> None:
    for payload in (
        b'{"workspace_exec":"true"}', b'{"workspace_exec":1}', b'{"workspace_exec":null}',
        b'{"workspace_exec":true,"workspace_exec":false}', b'{"workspace_exec":trueX}',
        br'{"workspace_exec":true,"workspace\u005fexec":false}',
    ):
        client.send_message(MSG_SESSION_PREPARE, 0, payload)
        msg = client.recv_matching(lambda m: m.msg_type == MSG_SESSION_PREPARE, timeout_s=15.0)
        assert msg.session_domain_id == 0
        assert json.loads(msg.payload) == {"ok": False, "error": "invalid_workspace_exec"}

    # Reuse the enabled slot with a legacy request and an explicit denial.
    for cfg in ({"workspace_exec": True}, {}, {"workspace_exec": False}, {"meta": {"workspace_exec": True}}):
        enabled = cfg.get("workspace_exec", False)
        dom = prepare_session(client, dict(cfg, argv=["/usr/bin/cr_mock_agent", "--mode", "workspace-exec"]))
        assert query_session(client, dom)["workspace_exec"] is enabled
        put_input_file(client, dom, "agent.elf", agent)
        start_session(client, dom)
        receipt = client.recv_matching(
            lambda m: m.session_domain_id == dom and m.msg_type == MSG_RECEIPT_SNAPSHOT,
            timeout_s=30.0 * TIMEOUT_SCALE,
        )
        result = parse_receipt_196(receipt.payload)["receipt"]
        assert result["exit_code"] == (0 if enabled else 13), (cfg, result)
        client.recv_matching(lambda m: m.session_domain_id == dom and m.msg_type == MSG_SESSION_EXITED)
        stopped = query_session(client, dom)
        assert stopped["state"] == "stopped" and stopped["workspace_exec"] is enabled
        assert destroy_session(client, dom)["used_pages_after"] == 0
        assert query_session(client, dom)["state"] == "not_found"
    print("PASS [workspace_exec]: true -> exec, omitted/false/nested -> EACCES, 6 rejected, used_after=0")


M4_PROBLEM = (
    b"Read two integers from standard input and print their sum to standard output.\n"
)
M4_SAMPLE_IN = b"20 22\n"
M4_SAMPLE_OUT = b"42\n"
M4_BUGGY_SOURCE = (
    "#include <stdio.h>\n"
    "\n"
    "int main(void) {\n"
    "    int left = 0, right = 0;\n"
    "    int round;\n"
    "    if (scanf(\"%d%d\", &left, &right) != 2) return 1;\n"
    "    putchar('4');\n"
    "    for (round = 0; round < 1024; ++round) {\n"
    "        fputs(\"DIAGNOSTIC-FEEDBACK-0123456789\\n\", stderr);\n"
    "    }\n"
    "    return 0;\n"
    "}\n"
)
M4_FIXED_SOURCE = (
    "#include <stdio.h>\n"
    "\n"
    "int main(void) {\n"
    "    int left = 0, right = 0;\n"
    "    if (scanf(\"%d%d\", &left, &right) != 2) return 1;\n"
    "    printf(\"%d\\n\", left + right);\n"
    "    return 0;\n"
    "}\n"
)


def harness_session(problem_id: str, language: str, text: bool) -> dict[str, Any]:
    attachments = ["sample.in", "sample.out"]
    if text:
        attachments.append("problem.txt")
    return {
        "run_id": "e2e-6-" + problem_id, "session_id": "session-" + problem_id,
        "contest_id": "offline", "data_version": 1, "scoring_mode": "icpc",
        "judge_kind": "codeforces", "problems": [{"id": problem_id, "max_points": 100}],
        "allowed_languages": ["cpp17", language],
        "rules": {"time_limit_ms": 120000, "remaining_ms": 119999,
                  "max_submissions": 3, "max_turns": 2},
        "materials": {"pdf_path": "/inputs/problems.pdf",
                      "attachments": ["/inputs/attachments/" + name for name in attachments]},
    }


def run_harness_case(client: VxCrClient, problem_id: str, language: str, *,
                     text: bool, responses: list[str], verdicts: tuple[str, ...]) -> HostSessionTracker:
    init = harness_session(problem_id, language, text)
    domain = prepare_session(
        client,
        {
            "run_id": init["run_id"],
            "session_quota_pages": 4096,
            "tool_quota_pages": 3072,
            "workspace_exec": True,
            "bin_path": "/usr/bin/cr_agent_harness",
            "argv": ["/usr/bin/cr_agent_harness"],
        },
    )
    pdf = b"%PDF-1.7\x00\xffbinary-problem" + bytes(65536)
    put_input_file(client, domain, "problems.pdf", pdf)
    if text:
        put_input_file(client, domain, "attachments/problem.txt", M4_PROBLEM + "合法�".encode())
    put_input_file(client, domain, "attachments/sample.in", M4_SAMPLE_IN)
    put_input_file(client, domain, "attachments/sample.out", M4_SAMPLE_OUT)
    start_session(client, domain)

    tracker = HostSessionTracker(
        domain,
        harness_init=init, model_responses=responses, verdicts=verdicts,
    )
    deadline = time.monotonic() + 120.0 * TIMEOUT_SCALE
    while tracker.exited_json is None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(
                f"E2E-6 timed out; ops={tracker.ops_seen}, "
                f"stdout={tracker.stdout.decode(errors='replace')!r}, "
                f"stderr={tracker.stderr.decode(errors='replace')!r}"
            )
        message = client.recv_matching(
            lambda item: item.session_domain_id == domain,
            timeout_s=remaining,
        )
        if message.msg_type == MSG_BROKER_IPC:
            handle_broker_ipc_for_tracker(client, tracker, message)
        elif message.msg_type == MSG_STDOUT_CHUNK:
            tracker.stdout.extend(message.payload)
        elif message.msg_type == MSG_STDERR_CHUNK:
            tracker.stderr.extend(message.payload)
        elif message.msg_type == MSG_RECEIPT_SNAPSHOT:
            tracker.receipt_196 = parse_receipt_196(message.payload)
        elif message.msg_type == MSG_SESSION_EXITED:
            tracker.exited_json = json.loads(message.payload.decode("utf-8"))

    return tracker


def run_e2e6(client: VxCrClient) -> None:
    tracker = run_harness_case(client, "M4-TCC-SUM", "c", text=False,
                               responses=[M4_BUGGY_SOURCE, M4_FIXED_SOURCE], verdicts=("AcCePtEd",))
    domain = tracker.domain_id
    assert tracker.ops_seen == [
        "session.init",
        "model.infer",
        "model.infer",
        "judge.submit",
        "judge.status",
        "contest.finish",
    ], (
        f"E2E-6 unexpected broker ops={tracker.ops_seen}; "
        f"stdout={tracker.stdout.decode(errors='replace')!r}; "
        f"stderr={tracker.stderr.decode(errors='replace')!r}"
    )
    assert len(tracker.model_requests) == 2
    first_prompt = tracker.model_requests[0]["messages"][0]["content"]
    second_prompt = tracker.model_requests[1]["messages"][0]["content"]
    assert "Problem statement unavailable as text: /inputs/problems.pdf" in first_prompt
    assert "binary-problem" not in first_prompt
    assert M4_SAMPLE_OUT.decode().strip() in first_prompt
    assert "Compile succeeded" in second_prompt
    assert "Sample matched: no" in second_prompt
    assert "Expected stdout" in second_prompt and "Actual stdout" in second_prompt
    assert "Expected stdout:\n42\n" in second_prompt
    assert "Actual stdout:\n4\n" in second_prompt
    program_stderr = second_prompt.split("Program stderr:\n", 1)[1].split(
        "\nPrevious source:\n", 1
    )[0]
    diagnostic_count = program_stderr.count("DIAGNOSTIC-FEEDBACK-0123456789")
    assert diagnostic_count == 1024, (
        f"expected 1024 captured diagnostic lines, got {diagnostic_count} "
        f"(prompt_bytes={len(second_prompt.encode())})"
    )
    assert tracker.submitted_source == M4_FIXED_SOURCE
    assert tracker.submitted_language == "c"
    assert tracker.submitted_problem_id == "M4-TCC-SUM"
    assert tracker.judge_status_calls == 1

    stdout = tracker.stdout.decode("utf-8")
    stderr = tracker.stderr.decode("utf-8")
    assert "M4_ROUND1_COMPILE_RC=0" in stdout
    assert "M4_ROUND1_LOCAL_RC=0" in stdout
    assert "M4_ROUND1_MATCH=0" in stdout
    assert "M4_ROUND1_ACTUAL=4\n" in stdout
    assert "M4_ROUND2_COMPILE_RC=0" in stdout
    assert "M4_ROUND2_LOCAL_RC=0" in stdout
    assert "M4_ROUND2_MATCH=1" in stdout
    assert "M4_ROUND2_ACTUAL=42\n" in stdout
    assert "M4_ROUNDS=2" in stdout
    assert "M4_LOCAL_PASS=1" in stdout
    assert "M4_SUBMISSION_ID=host-" in stdout
    assert "M4_STATUS_VERDICT=AcCePtEd" in stdout
    assert "M4_JUDGE_OUTCOME=accepted" in stdout
    assert "M4_HARNESS_DONE=1" in stdout
    assert stderr == "", f"E2E-6 unexpected harness stderr: {stderr!r}"
    assert tracker.receipt_196 is not None
    assert tracker.receipt_196["receipt"]["exit_code"] == 0

    positive_destroy = destroy_session(client, domain)
    assert positive_destroy["used_pages_after"] == 0, positive_destroy
    assert query_session(client, domain)["state"] == "not_found"

    for problem_id, verdicts in [("A", ("pending", "pending", "AC")), ("B", ("",))]:
        one = run_harness_case(client, problem_id, "C11", text=True,
                               responses=[M4_FIXED_SOURCE], verdicts=verdicts)
        expected_ops = ["session.init", "model.infer", "judge.submit"] + ["judge.status"] * len(verdicts)
        assert one.receipt_196 is not None
        exit_code = one.receipt_196["receipt"]["exit_code"]
        assert one.submitted_source == M4_FIXED_SOURCE
        assert one.submitted_problem_id == problem_id and one.submitted_language == "C11"
        prompt = one.model_requests[0]["messages"][0]["content"]
        assert f"Problem ID: {problem_id}\n" in prompt
        assert M4_PROBLEM.decode() + "合法�" in prompt and "problems.pdf" not in prompt
        assert b"M4_ROUNDS=1\n" in one.stdout and b"M4_ROUND1_MATCH=1\n" in one.stdout
        if verdicts[-1]:
            expected_ops.append("contest.finish")
            assert exit_code == 0 and not one.stderr
            assert one.stdout.count(b"M4_STATUS_VERDICT=pending\n") == 2
            assert b"M4_STATUS_POLLS=3\n" in one.stdout and b"M4_HARNESS_DONE=1\n" in one.stdout
        else:
            assert exit_code != 0 and b"empty judge verdict" in one.stderr
            assert b"M4_HARNESS_DONE" not in one.stdout
        assert one.ops_seen == expected_ops
        assert destroy_session(client, one.domain_id)["used_pages_after"] == 0
        assert query_session(client, one.domain_id)["state"] == "not_found"

    denied_domain = prepare_session(
        client,
        {
            "run_id": "e2e-6-workspace-exec-denied",
            "session_quota_pages": 4096,
            "tool_quota_pages": 3072,
            "workspace_exec": False,
            "bin_path": "/usr/bin/cr_agent_harness",
            "argv": ["/usr/bin/cr_agent_harness", "--verify-eacces"],
        },
    )
    start_session(client, denied_domain)
    denied_tracker = HostSessionTracker(denied_domain)
    deadline = time.monotonic() + 60.0 * TIMEOUT_SCALE
    while denied_tracker.exited_json is None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("E2E-6 denied-exec probe timed out")
        message = client.recv_matching(
            lambda item: item.session_domain_id == denied_domain,
            timeout_s=remaining,
        )
        if message.msg_type == MSG_BROKER_IPC:
            handle_broker_ipc_for_tracker(client, denied_tracker, message)
        elif message.msg_type == MSG_STDOUT_CHUNK:
            denied_tracker.stdout.extend(message.payload)
        elif message.msg_type == MSG_STDERR_CHUNK:
            denied_tracker.stderr.extend(message.payload)
        elif message.msg_type == MSG_RECEIPT_SNAPSHOT:
            denied_tracker.receipt_196 = parse_receipt_196(message.payload)
        elif message.msg_type == MSG_SESSION_EXITED:
            denied_tracker.exited_json = json.loads(message.payload.decode("utf-8"))

    denied_stdout = denied_tracker.stdout.decode("utf-8")
    denied_stderr = denied_tracker.stderr.decode("utf-8")
    assert denied_tracker.ops_seen == []
    assert "M4_WORKSPACE_EXEC_EACCES=1\n" in denied_stdout, denied_stdout
    assert denied_tracker.receipt_196 is not None
    denied_receipt = denied_tracker.receipt_196["receipt"]
    assert denied_receipt["exit_code"] == 0, denied_receipt
    assert denied_receipt["sec_denies"] >= 1, denied_receipt
    assert denied_stderr == "", denied_stderr
    denied_destroy = destroy_session(client, denied_domain)
    assert denied_destroy["used_pages_after"] == 0, denied_destroy
    assert query_session(client, denied_domain)["state"] == "not_found"

    quota = tracker.receipt_196["quota_snap"]
    print(
        f"PASS [E2E-6]: real tcc 2-round edit/compile/run/fix/submit "
        f"({len(tracker.stdout)}B logs, source={len(M4_FIXED_SOURCE)}B, "
        f"peak_session={quota['session_peak_pages']}p, "
        f"used_after=0); workspace_exec=false compile then exec -> EACCES "
        f"(sec_denies={denied_receipt['sec_denies']}, used_after=0)"
    )


def check_quota_contract(client: VxCrClient) -> None:
    # Keep one live domain across rejections, then fill every remaining slot.
    first = prepare_session(client, {})
    invalid = [
        {"session_quota_pages": pages}
        for pages in (4, 15, 32769, 65536, -1, 1 << 64, 16.5)
    ] + [
        {"session_quota_pages": 512, "tool_quota_pages": 513},
        {"session_quota_pages": 32768, "tool_quota_pages": 65536},
        {"tool_quota_pages": 4097},
        {"tool_quota_pages": -1},
    ]
    for cfg in invalid:
        client.send_message(MSG_SESSION_PREPARE, 0, json.dumps(cfg).encode())
        msg = client.recv_matching(lambda m: m.msg_type == MSG_SESSION_PREPARE, timeout_s=15.0)
        body = json.loads(msg.payload)
        assert msg.session_domain_id == 0 and body == {"ok": False, "error": "quota_out_of_range"}, (
            f"unexpected quota rejection for {cfg}: domain={msg.session_domain_id}, reply={body}"
        )

    domains = [first]
    for session, tool in [(16, 1), (32768, 32768), (0, 0)]:
        domains.append(prepare_session(client, {"session_quota_pages": session, "tool_quota_pages": tool}))
    # This isolated VM issues consecutive IDs on each domain creation attempt.
    assert domains == list(range(first, first + 4)), f"rejected request consumed a domain ID: {domains}"
    unlimited = (1 << 32) - 1
    expected = [(4096, unlimited), (16, 1), (32768, 32768), (4096, unlimited)]
    for dom_id, limits in zip(domains, expected):
        snap = cancel_session(client, dom_id)
        assert (snap["session_limit_pages"], snap["tool_limit_pages"]) == limits, snap
        assert destroy_session(client, dom_id)["used_pages_after"] == 0
    print(f"PASS [quota]: session=16..32768, {len(invalid)} rejected, 4/4 slots usable, receipts exact, used_after=0")


def reconnect_and_reconcile(client: VxCrClient, uds_path: str) -> VxCrClient:
    boot_id = client.locked_boot_id
    agent = "/usr/bin/cr_mock_agent"
    dom = prepare_session(client, {
        "run_id": "e2e-5-reconnect",
        "workspace_exec": True,
        "argv": [agent, "--mode", "contest", "--problem-id", "RESTART", "--large-submit", "100000"],
    })
    put_input_file(client, dom, "problem.txt", b"RESTART")
    start_session(client, dom)
    tracker = HostSessionTracker(dom)
    while "model.infer" not in tracker.ops_seen:
        msg = client.recv_matching(lambda m: m.msg_type == MSG_BROKER_IPC and m.session_domain_id == dom)
        handle_broker_ipc_for_tracker(client, tracker, msg)

    # Crash during the first outbound judge.submit chunk. Leave an old CANCEL
    # queued behind its missing ACK, plus unfinished inbound VM and domain streams.
    client.auto_ack = False
    deadline = time.monotonic() + 30 * TIMEOUT_SCALE
    while dom not in client.active_streams:
        assert time.monotonic() < deadline, "missing outbound IPC chunk"
        client.poll_once()
    assert client.active_streams[dom][0] == MSG_BROKER_IPC
    client.send_message(MSG_SESSION_CANCEL, dom, b"{}")
    client.send_raw_frame(MSG_SESSION_PREPARE, FLAG_STREAM_CHUNK, 0, b"{")
    last = client.send_raw_frame(MSG_INPUT_FILE_PUT, FLAG_STREAM_CHUNK, dom, b"partial")
    while client.last_guest_ack_seq < last:
        assert time.monotonic() < deadline, "missing ACK for partial input"
        client.poll_once()
    client.sock.close()

    client = connect_com2(uds_path)
    assert do_handshake(client)["boot_id_u64"] == boot_id
    assert client.tx_seq == client.rx_expected_seq == 2
    alive = query_session(client, dom)
    assert alive["state"] == "alive" and alive["workspace_exec"] is True
    assert query_session(client, 0)["state"] == "not_found"

    # A second restart leaves a truncated physical header in the UART.
    client._send_all(struct.pack("<IHH", VXCR_MAGIC, VXCR_VERSION, MSG_SESSION_QUERY))
    client.sock.close()
    time.sleep(0.2 * TIMEOUT_SCALE)
    client = connect_com2(uds_path)
    assert do_handshake(client)["boot_id_u64"] == boot_id
    assert client.tx_seq == client.rx_expected_seq == 2
    alive = query_session(client, dom)
    assert alive["state"] == "alive" and alive["workspace_exec"] is True
    cancel_session(client, dom)
    stopped = query_session(client, dom)
    assert stopped["workspace_exec"] is True
    assert stopped["state"] == "stopped" and stopped["flags"] & RECEIPT_FLAG_ABORTED
    assert destroy_session(client, dom)["used_pages_after"] == 0
    assert query_session(client, dom)["state"] == "not_found"
    print(f"PASS [E2E-5]: Reconnect & Reconcile boot_id={boot_id:016x}, seq=1/2, "
          "ACK wait + partial streams/header cleared, alive -> stopped -> not_found, used_after=0")
    return client


def run_m4_only(iso_path: str, repo_root: str) -> None:
    work_dir = tempfile.mkdtemp(prefix="vexel-m4-harness-")
    proc: subprocess.Popen[bytes] | None = None
    com1: Com1Monitor | None = None
    try:
        ext4_img = build_mock_agent_ext4(work_dir, repo_root)
        uds_path = os.path.join(work_dir, "cr_mux.sock")
        ovmf = "/usr/share/OVMF/OVMF_CODE_4M.fd"
        assert os.path.exists(ovmf), f"OVMF not found at {ovmf}"
        qemu_cmd = [
            "qemu-system-x86_64",
            "-M",
            "q35",
            "-smp",
            "4",
            "-m",
            "256M",
            "-display",
            "none",
            "-monitor",
            "none",
            "-no-reboot",
            "-no-shutdown",
            "-net",
            "none",
            "-drive",
            f"if=pflash,unit=0,format=raw,file={ovmf},readonly=on",
            "-cdrom",
            iso_path,
            "-drive",
            f"id=sataext4,file={ext4_img},format=raw,if=none",
            "-device",
            "ide-hd,drive=sataext4,bus=ide.0",
            "-serial",
            "stdio",
            "-chardev",
            f"socket,id=cr_mux,path={uds_path},server=on,wait=off",
            "-device",
            "isa-serial,chardev=cr_mux,iobase=0x2f8,irq=3",
        ]
        if os.access("/dev/kvm", os.R_OK | os.W_OK):
            qemu_cmd.append("-enable-kvm")

        print("==> [test-m4-harness] Booting 4-core UEFI VexelOS with COM2 UDS channel...")
        proc = subprocess.Popen(
            qemu_cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        com1 = Com1Monitor(proc)
        pos = com1.wait_for("vexel> ", timeout_s=60.0)
        assert "COM2: 16550A @ 0x2f8 IRQ3" in com1.snapshot()
        assert "ext4=RW(ahci-dma)" in com1.snapshot()
        client, pos = launch_brokerd_and_connect(com1, uds_path, pos)
        do_handshake(client)
        run_e2e6(client)

        client.send_raw_frame(MSG_SESSION_QUERY, 0, 0, b"{}", corrupt_crc=True)
        pos = com1.wait_for("[vexel_brokerd] FAIL-CLOSED: CRC32 mismatch",
                            start_pos=pos)
        pos = com1.wait_for("vexel> ", start_pos=pos)
        client.sock.close()

        com1.send_cmd("demo contracts")
        pos = com1.wait_for("| dom=0 tcp=", start_pos=pos)
        pos = com1.wait_for("vexel> ", start_pos=pos)
        print("PASS [E2E-6 audit]: kernel active domains=0 after session teardown")

        com1.send_cmd("halt")
        com1.wait_for("Syncing filesystems and halting CPU...",
                      timeout_s=15.0 * TIMEOUT_SCALE,
                      start_pos=pos)
        time.sleep(0.3)
        com1.stop()
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        proc = None

        subprocess.run(["e2fsck", "-fn", ext4_img], check=True)
        print("============================================================")
        print("M4 NATIVE HARNESS E2E PASSED (2-round TCC loop + EACCES control + domains=0 + e2fsck=0)!")
        print("============================================================")
    finally:
        if com1 is not None:
            com1.stop()
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait()
        shutil.rmtree(work_dir, ignore_errors=True)


def run_all_tests(iso_path: str, repo_root: str) -> None:
    work_dir = tempfile.mkdtemp(prefix="vexel-m1-broker-")
    proc: subprocess.Popen[bytes] | None = None
    com1: Com1Monitor | None = None
    try:
        ext4_img = build_mock_agent_ext4(work_dir, repo_root)
        uds_path = os.path.join(work_dir, "cr_mux.sock")
        ovmf = "/usr/share/OVMF/OVMF_CODE_4M.fd"
        assert os.path.exists(ovmf), f"OVMF not found at {ovmf}"

        qemu_cmd = [
            "qemu-system-x86_64",
            "-M",
            "q35",
            "-smp",
            "4",
            "-m",
            "256M",
            "-display",
            "none",
            "-monitor",
            "none",
            "-no-reboot",
            "-no-shutdown",
            "-net",
            "none",
            "-drive",
            f"if=pflash,unit=0,format=raw,file={ovmf},readonly=on",
            "-cdrom",
            iso_path,
            "-drive",
            f"id=sataext4,file={ext4_img},format=raw,if=none",
            "-device",
            "ide-hd,drive=sataext4,bus=ide.0",
            "-serial",
            "stdio",
            "-chardev",
            f"socket,id=cr_mux,path={uds_path},server=on,wait=off",
            "-device",
            "isa-serial,chardev=cr_mux,iobase=0x2f8,irq=3",
        ]
        if os.access("/dev/kvm", os.R_OK | os.W_OK):
            qemu_cmd.append("-enable-kvm")

        print("==> [test-m1-broker] Booting 4-core UEFI VexelOS with COM2 UDS channel...")
        proc = subprocess.Popen(
            qemu_cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        com1 = Com1Monitor(proc)
        pos = com1.wait_for("vexel> ", timeout_s=60.0)
        assert "COM2: 16550A @ 0x2f8 IRQ3" in com1.snapshot(), "COM2 IRQ3 not detected at boot"
        assert "ext4=RW(ahci-dma)" in com1.snapshot(), "Expected AHCI SATA test ext4 mounted"
        print("PASS [boot]: 4-core UEFI VexelOS booted to vexel> with COM2 (0x2F8 IRQ 3) + ext4=RW(ahci-dma)")

        client, pos = launch_brokerd_and_connect(com1, uds_path, pos)
        hello = do_handshake(client)
        print(
            f"PASS [E2E-1a]: HELLO_REQ/ACK boot_id={hello['boot_id']} "
            f"clock_khz={hello['clock_khz']} max_sessions={hello['max_concurrent_sessions']}"
        )

        check_quota_contract(client)
        with open(os.path.join(work_dir, "cr_mock_agent"), "rb") as agent:
            check_workspace_exec(client, agent.read())
        run_e2e6(client)

        # =====================================================================
        # E2E-1: Single session full offline contest + >80 KiB chunked INPUT + ~100 KiB chunked judge.submit
        # =====================================================================
        dom1 = prepare_session(
            client,
            {
                "run_id": "e2e-1",
                "session_quota_pages": 4096,
                "tool_quota_pages": 3072,
                "cpu_weight": 200,
                "bin_path": "/usr/bin/cr_mock_agent",
                "argv": [
                    "/usr/bin/cr_mock_agent",
                    "--mode",
                    "contest",
                    "--problem-id",
                    "PROB_E2E1",
                    "--large-submit",
                    "100000",
                ],
            },
        )
        put_input_file(client, dom1, "problem.txt", b"E2E1_SECRET_FREE_PROBLEM_ALPHA")
        large_in_bytes = bytes((i * 31 + 7) & 0xFF for i in range(86000))  # >80 KiB chunked PUT
        acks_before = client.ack_frames_received
        put_input_file(client, dom1, "large_input.bin", large_in_bytes)
        assert client.ack_frames_received > acks_before, (
            "E2E-1: >80 KiB INPUT_FILE_PUT must receive Guest 0x010F FRAME_ACK"
        )
        start_session(client, dom1)

        tr1 = HostSessionTracker(dom1)
        deadline = time.monotonic() + 60.0 * TIMEOUT_SCALE
        while tr1.exited_json is None:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError(f"E2E-1 timed out; ops_seen={tr1.ops_seen}")
            msg = client.recv_matching(
                lambda m: m.session_domain_id == dom1, timeout_s=rem
            )
            if msg.msg_type == MSG_BROKER_IPC:
                handle_broker_ipc_for_tracker(client, tr1, msg)
            elif msg.msg_type == MSG_STDOUT_CHUNK:
                tr1.stdout.extend(msg.payload)
            elif msg.msg_type == MSG_STDERR_CHUNK:
                tr1.stderr.extend(msg.payload)
            elif msg.msg_type == MSG_RECEIPT_SNAPSHOT:
                tr1.receipt_196 = parse_receipt_196(msg.payload)
            elif msg.msg_type == MSG_SESSION_EXITED:
                tr1.exited_json = json.loads(msg.payload.decode("utf-8"))

        assert any(
            e.get("params", {}).get("message") == "inputs_verified"
            and e.get("params", {}).get("fields", {}).get("large_input_bytes") == len(large_in_bytes)
            and e.get("params", {}).get("fields", {}).get("large_input_verified") is True
            for e in tr1.events_seen
        ), f"E2E-1 missing large_input byte-by-byte verification event: {tr1.events_seen}"

        assert tr1.ops_seen == [
            "session.init",
            "model.infer",
            "judge.submit",
            "judge.status",
            "contest.finish",
        ], (
            f"E2E-1 unexpected ops: {tr1.ops_seen}; exited={tr1.exited_json}; "
            f"stdout={tr1.stdout.decode(errors='replace')!r}; "
            f"stderr={tr1.stderr.decode(errors='replace')!r}; "
            f"com1_tail={com1.snapshot()[-600:]!r}"
        )
        assert tr1.large_submit_chunks >= 2 and tr1.large_submit_source_len >= 100000, (
            f"E2E-1 judge.submit must span >=2 COM2 chunks (chunks={tr1.large_submit_chunks}, len={tr1.large_submit_source_len})"
        )
        assert client.ack_frames_sent >= 2, "E2E-1 host must send 0x010F FRAME_ACK for guest chunks"
        out1 = tr1.stdout.decode("utf-8")
        err1 = tr1.stderr.decode("utf-8")
        assert "CONTEST_STDOUT_TAG=E2E1_SECRET_FREE_PROBLEM_ALPHA" in out1 and "CONTEST_DONE=1" in out1
        assert "CONTEST_STDERR_TAG=PROB_E2E1" in err1
        # Verify agent stdout/stderr NEVER leaked into COM1
        com1_now = com1.snapshot()
        assert "CONTEST_STDOUT_TAG=E2E1_SECRET_FREE_PROBLEM_ALPHA" not in com1_now
        assert "CONTEST_STDERR_TAG=PROB_E2E1" not in com1_now

        assert tr1.receipt_196 is not None
        r1 = tr1.receipt_196["receipt"]
        c1 = tr1.receipt_196["cpu_stats"]
        q1 = tr1.receipt_196["quota_snap"]
        assert r1["exit_code"] == 0, f"E2E-1 exit_code != 0: {r1}"
        assert r1["files_created"] >= 1, f"E2E-1 expected files_created>=1: {r1}"
        assert r1["sec_denies"] >= 1, f"E2E-1 expected sec_denies>=1: {r1}"
        assert c1["version"] == 1 and c1["runtime_cycles"] > 0, f"E2E-1 bad cpu_stats: {c1}"
        assert q1["oom_scope"] == 0 and tr1.receipt_196["clock_khz"] > 0, f"E2E-1 bad quota/clock: {q1}"

        # Reconcile query before destroy -> stopped
        q_stopped = query_session(client, dom1)
        assert q_stopped["state"] == "stopped" and q_stopped["exit_code"] == 0

        dest1 = destroy_session(client, dom1)
        assert dest1["used_pages_after"] == 0, f"E2E-1 destroy leaked pages: {dest1}"
        # Duplicate SESSION_DESTROY on destroyed domain replays exact cached result; unknown domain fails
        dest1_dup = destroy_session(client, dom1)
        assert dest1_dup["used_pages_after"] == 0
        client.send_message(MSG_SESSION_DESTROY, 999999, b"{}")
        unk_dest = json.loads(
            client.recv_matching(
                lambda m: m.msg_type == MSG_DESTROY_CONFIRMED and m.session_domain_id == 999999,
                timeout_s=10.0 * TIMEOUT_SCALE,
            ).payload.decode("utf-8")
        )
        assert unk_dest.get("confirmed") is False and unk_dest.get("error") == "unknown_domain", (
            f"E2E-1 unknown SESSION_DESTROY must fail explicitly: {unk_dest}"
        )
        q_gone = query_session(client, dom1)
        assert q_gone["state"] == "not_found"
        print(
            f"PASS [E2E-1]: full contest + 86KiB PUT + 100KiB judge.submit ({tr1.large_submit_chunks} chunks, "
            f"acks_rx={client.ack_frames_received}, acks_tx={client.ack_frames_sent}) + "
            f"rcpt(files={r1['files_created']}, sec_denies={r1['sec_denies']}, rt_cyc={c1['runtime_cycles']}, "
            f"oom=none, used_after=0)"
        )

        # =====================================================================
        # E2E-2: Shared VM dual concurrent sessions + cancel A (with orphan child) zero impact on B
        # =====================================================================
        dom_a = prepare_session(
            client,
            {
                "run_id": "e2e-2a-hang",
                "session_quota_pages": 2048,
                "tool_quota_pages": 1536,
                "bin_path": "/usr/bin/cr_mock_agent",
                "argv": ["/usr/bin/cr_mock_agent", "--mode", "hang-with-child"],
            },
        )
        dom_b = prepare_session(
            client,
            {
                "run_id": "e2e-2b-normal",
                "session_quota_pages": 2048,
                "tool_quota_pages": 1536,
                "bin_path": "/usr/bin/cr_mock_agent",
                "argv": [
                    "/usr/bin/cr_mock_agent",
                    "--mode",
                    "contest",
                    "--problem-id",
                    "PROB_B",
                ],
            },
        )
        put_input_file(client, dom_a, "problem.txt", b"PROBLEM_X_ALPHA")
        put_input_file(client, dom_b, "problem.txt", b"PROBLEM_Y_BETA")
        pid_a = start_session(client, dom_a)
        put_input_file(client, dom_b, "foreign.pid", str(pid_a).encode())
        start_session(client, dom_b)

        tr_a = HostSessionTracker(dom_a)
        tr_b = HostSessionTracker(dom_b)
        canceled_a = False
        cancel_ack_a: dict[str, Any] | None = None

        deadline = time.monotonic() + 60.0 * TIMEOUT_SCALE
        while not (canceled_a and cancel_ack_a is not None and tr_b.exited_json is not None):
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError(
                    f"E2E-2 timed out; canceled_a={canceled_a} b_ops={tr_b.ops_seen} b_exited={tr_b.exited_json}"
                )
            msg = client.recv_matching(
                lambda m: m.session_domain_id in (dom_a, dom_b),
                timeout_s=rem,
            )
            tr = tr_a if msg.session_domain_id == dom_a else tr_b
            if msg.msg_type == MSG_BROKER_IPC:
                handle_broker_ipc_for_tracker(client, tr, msg)
                if (
                    "session.init" in tr_b.ops_seen
                    and not canceled_a
                    and any(
                        e.get("params", {}).get("message") == "hanging_with_child"
                        for e in tr_a.events_seen
                    )
                ):
                    # Abort Session A mid-flight while Session B is running concurrently!
                    client.send_message(MSG_SESSION_CANCEL, dom_a, b"{}")
                    canceled_a = True
            elif msg.msg_type == MSG_STDOUT_CHUNK:
                tr.stdout.extend(msg.payload)
            elif msg.msg_type == MSG_STDERR_CHUNK:
                tr.stderr.extend(msg.payload)
            elif msg.msg_type == MSG_RECEIPT_SNAPSHOT:
                tr.receipt_196 = parse_receipt_196(msg.payload)
            elif msg.msg_type == MSG_SESSION_EXITED:
                tr.exited_json = json.loads(msg.payload.decode("utf-8"))
            elif msg.msg_type == MSG_SESSION_CANCEL_ACK and msg.session_domain_id == dom_a:
                cancel_ack_a = json.loads(msg.payload.decode("utf-8"))

        assert cancel_ack_a is not None and cancel_ack_a.get("ok") is True
        assert tr_a.receipt_196 is not None
        ra = tr_a.receipt_196["receipt"]
        assert (ra["flags"] & RECEIPT_FLAG_ABORTED) != 0, f"E2E-2 Session A missing ABORTED flag: {ra}"
        assert ra["orphans_reaped"] >= 1, f"E2E-2 Session A must reap orphan child: {ra}"

        dest_a = destroy_session(client, dom_a)
        assert dest_a["used_pages_after"] == 0, f"E2E-2 Session A leaked pages: {dest_a}"

        out_b = tr_b.stdout.decode("utf-8")
        assert "PROC_ISOLATED=1" in out_b
        assert "PROBLEM_Y_BETA" in out_b and "CONTEST_DONE=1" in out_b
        assert "PROBLEM_X_ALPHA" not in out_b, "E2E-2 cross-talk detected in Session B stdout!"
        assert tr_b.receipt_196 is not None and tr_b.receipt_196["receipt"]["exit_code"] == 0
        dest_b = destroy_session(client, dom_b)
        assert dest_b["used_pages_after"] == 0, f"E2E-2 Session B leaked pages: {dest_b}"
        print(
            f"PASS [E2E-2]: dual concurrent sessions + foreign /proc hidden + Session A cancel (ABORTED, orphans_reaped={ra['orphans_reaped']}, "
            f"used_after=0) + Session B uninterrupted contest finish (0 cross-talk, used_after=0)"
        )

        # =====================================================================
        # E2E-2b: Audit hardening regressions:
        #   (1) SESSION_CANCEL on Prepared enters Stopped (rejects subsequent SESSION_START)
        #   (2) Orphan holding stdout open while parent exits 0 -> no deadlock, orphans_reaped >= 1
        #   (3) Malformed inner IPC frame from Session Bad isolates ONLY Session Bad (0 impact on Session Good)
        # =====================================================================
        dom_prep = prepare_session(
            client,
            {
                "run_id": "e2e-2b-prep-cancel",
                "session_quota_pages": 1024,
                "tool_quota_pages": 512,
                "bin_path": "/usr/bin/cr_mock_agent",
                "argv": ["/usr/bin/cr_mock_agent", "--mode", "contest"],
            },
        )
        cancel_session(client, dom_prep)
        # Attempting SESSION_START after Prepared cancel MUST fail with invalid_state
        client.send_message(MSG_SESSION_START, dom_prep, b"{}")
        prep_start_resp = json.loads(
            client.recv_matching(
                lambda m: m.msg_type == MSG_SESSION_STARTED and m.session_domain_id == dom_prep,
                timeout_s=10.0 * TIMEOUT_SCALE,
            ).payload.decode("utf-8")
        )
        assert prep_start_resp.get("ok") is False and prep_start_resp.get("error") == "invalid_state", (
            f"E2E-2b: Prepared-canceled session must reject SESSION_START: {prep_start_resp}"
        )
        assert destroy_session(client, dom_prep)["used_pages_after"] == 0

        # (2) Orphan holding stdout while parent exits 0 -> must not deadlock finalize_session
        dom_orph = prepare_session(
            client,
            {
                "run_id": "e2e-2b-orphan-stdout",
                "session_quota_pages": 1024,
                "tool_quota_pages": 512,
                "bin_path": "/usr/bin/cr_mock_agent",
                "argv": ["/usr/bin/cr_mock_agent", "--mode", "orphan-stdout"],
            },
        )
        start_session(client, dom_orph)
        tr_orph = HostSessionTracker(dom_orph)
        deadline = time.monotonic() + 30.0 * TIMEOUT_SCALE
        while tr_orph.exited_json is None:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError("E2E-2b orphan-stdout deadlocked waiting for exit!")
            msg = client.recv_matching(
                lambda m: m.session_domain_id == dom_orph, timeout_s=rem
            )
            if msg.msg_type == MSG_STDOUT_CHUNK:
                tr_orph.stdout.extend(msg.payload)
            elif msg.msg_type == MSG_RECEIPT_SNAPSHOT:
                tr_orph.receipt_196 = parse_receipt_196(msg.payload)
            elif msg.msg_type == MSG_SESSION_EXITED:
                tr_orph.exited_json = json.loads(msg.payload.decode("utf-8"))
        assert "ORPHAN_STDOUT_PARENT_EXIT=1" in tr_orph.stdout.decode("utf-8")
        assert tr_orph.receipt_196 is not None and tr_orph.receipt_196["receipt"]["orphans_reaped"] >= 1
        assert destroy_session(client, dom_orph)["used_pages_after"] == 0

        # (3) Malformed inner IPC frame in Session Bad must isolate ONLY Session Bad (0 impact on Session Good)
        dom_bad = prepare_session(
            client,
            {
                "run_id": "e2e-2b-bad-ipc",
                "session_quota_pages": 1024,
                "tool_quota_pages": 512,
                "bin_path": "/usr/bin/cr_mock_agent",
                "argv": ["/usr/bin/cr_mock_agent", "--mode", "bad-ipc"],
            },
        )
        dom_good = prepare_session(
            client,
            {
                "run_id": "e2e-2b-good-sibling",
                "session_quota_pages": 2048,
                "tool_quota_pages": 1536,
                "bin_path": "/usr/bin/cr_mock_agent",
                "argv": ["/usr/bin/cr_mock_agent", "--mode", "contest", "--problem-id", "GOOD_SIB"],
            },
        )
        put_input_file(client, dom_good, "problem.txt", b"GOOD_SIBLING_ALIVE")
        start_session(client, dom_bad)
        start_session(client, dom_good)
        tr_bad = HostSessionTracker(dom_bad)
        tr_good = HostSessionTracker(dom_good)
        deadline = time.monotonic() + 45.0 * TIMEOUT_SCALE
        while not (tr_bad.receipt_196 is not None and tr_good.exited_json is not None):
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError(
                    f"E2E-2b bad-ipc isolation timed out: bad_rcpt={tr_bad.receipt_196 is not None} good_ops={tr_good.ops_seen}"
                )
            msg = client.recv_matching(
                lambda m: m.session_domain_id in (dom_bad, dom_good),
                timeout_s=rem,
            )
            tr = tr_bad if msg.session_domain_id == dom_bad else tr_good
            if msg.msg_type == MSG_BROKER_IPC:
                handle_broker_ipc_for_tracker(client, tr, msg)
            elif msg.msg_type == MSG_STDOUT_CHUNK:
                tr.stdout.extend(msg.payload)
            elif msg.msg_type == MSG_STDERR_CHUNK:
                tr.stderr.extend(msg.payload)
            elif msg.msg_type == MSG_RECEIPT_SNAPSHOT:
                tr.receipt_196 = parse_receipt_196(msg.payload)
            elif msg.msg_type == MSG_SESSION_EXITED:
                tr.exited_json = json.loads(msg.payload.decode("utf-8"))
        assert (tr_bad.receipt_196["receipt"]["flags"] & RECEIPT_FLAG_ABORTED) != 0
        assert tr_good.receipt_196 is not None and tr_good.receipt_196["receipt"]["exit_code"] == 0
        assert tr_good.ops_seen == ["session.init", "model.infer", "judge.submit", "judge.status", "contest.finish"]
        assert destroy_session(client, dom_bad)["used_pages_after"] == 0
        assert destroy_session(client, dom_good)["used_pages_after"] == 0
        print("PASS [E2E-2b]: Prepared-cancel terminal + orphan-stdout no-deadlock + bad-ipc per-session isolation")

        # =====================================================================
        # E2E-3: Quota OOM attribution (tool_subdomain & session) + healthy follow-up session
        # =====================================================================
        for label, sess_q, tool_q, expected_scope in [
            ("tool_subdomain", 512, 96, 1),
            ("session", 96, 0, 2),
        ]:
            dom_oom = prepare_session(
                client,
                {
                    "run_id": f"e2e-3-{label}",
                    "session_quota_pages": sess_q,
                    "tool_quota_pages": tool_q,
                    "bin_path": "/usr/bin/cr_mock_agent",
                    "argv": ["/usr/bin/cr_mock_agent", "--mode", "oom"],
                },
            )
            start_session(client, dom_oom)
            tr_o = HostSessionTracker(dom_oom)
            deadline = time.monotonic() + 30.0 * TIMEOUT_SCALE
            while tr_o.exited_json is None:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise TimeoutError(f"E2E-3 ({label}) timed out waiting for OOM exit")
                msg = client.recv_matching(
                    lambda m: m.session_domain_id == dom_oom,
                    timeout_s=rem,
                )
                if msg.msg_type == MSG_BROKER_IPC:
                    handle_broker_ipc_for_tracker(client, tr_o, msg)
                elif msg.msg_type == MSG_RECEIPT_SNAPSHOT:
                    tr_o.receipt_196 = parse_receipt_196(msg.payload)
                elif msg.msg_type == MSG_SESSION_EXITED:
                    tr_o.exited_json = json.loads(msg.payload.decode("utf-8"))
            assert tr_o.receipt_196 is not None
            ro = tr_o.receipt_196["receipt"]
            qo = tr_o.receipt_196["quota_snap"]
            assert ro["exit_code"] != 0, f"E2E-3 ({label}) expected non-zero exit_code on OOM: {ro}"
            assert (ro["flags"] & RECEIPT_FLAG_OOM_HIT) != 0, f"E2E-3 ({label}) missing OOM_HIT: {ro}"
            assert qo["oom_scope"] == expected_scope, (
                f"E2E-3 ({label}) expected oom_scope={expected_scope}, got {qo}"
            )
            dest_o = destroy_session(client, dom_oom)
            assert dest_o["used_pages_after"] == 0, f"E2E-3 ({label}) leaked pages: {dest_o}"

        # Follow-up healthy session on same VM/broker after OOM
        dom_ok = prepare_session(
            client,
            {
                "run_id": "e2e-3-post-oom-ok",
                "session_quota_pages": 2048,
                "tool_quota_pages": 1536,
                "bin_path": "/usr/bin/cr_mock_agent",
                "argv": ["/usr/bin/cr_mock_agent", "--mode", "contest", "--problem-id", "POST_OOM"],
            },
        )
        put_input_file(client, dom_ok, "problem.txt", b"HEALTHY_AFTER_OOM")
        start_session(client, dom_ok)
        tr_ok = HostSessionTracker(dom_ok)
        deadline = time.monotonic() + 45.0 * TIMEOUT_SCALE
        while tr_ok.exited_json is None:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError(f"E2E-3 post-OOM healthy session timed out; ops={tr_ok.ops_seen}")
            msg = client.recv_matching(
                lambda m: m.session_domain_id == dom_ok, timeout_s=rem
            )
            if msg.msg_type == MSG_BROKER_IPC:
                handle_broker_ipc_for_tracker(client, tr_ok, msg)
            elif msg.msg_type == MSG_RECEIPT_SNAPSHOT:
                tr_ok.receipt_196 = parse_receipt_196(msg.payload)
            elif msg.msg_type == MSG_SESSION_EXITED:
                tr_ok.exited_json = json.loads(msg.payload.decode("utf-8"))
        assert tr_ok.ops_seen == [
            "session.init",
            "model.infer",
            "judge.submit",
            "judge.status",
            "contest.finish",
        ], f"E2E-3 post-OOM healthy session unexpected ops: {tr_ok.ops_seen}"
        assert tr_ok.receipt_196 is not None and tr_ok.receipt_196["receipt"]["exit_code"] == 0
        assert destroy_session(client, dom_ok)["used_pages_after"] == 0
        print("PASS [E2E-3]: tool_subdomain OOM (scope=1) + session OOM (scope=2) + healthy follow-up session (0 leak)")

        # =====================================================================
        # E2E-4: Protocol violation Fail-Closed (corrupted CRC32 + bad seq)
        # =====================================================================
        # 4a: Corrupted CRC32
        client.send_raw_frame(MSG_SESSION_QUERY, 0, 999, b"{}", corrupt_crc=True)
        pos = com1.wait_for("[vexel_brokerd] FAIL-CLOSED: CRC32 mismatch", timeout_s=15.0, start_pos=pos)
        pos = com1.wait_for("vexel> ", timeout_s=15.0, start_pos=pos)
        client.sock.close()

        # 4b: Relaunch vexel_brokerd cleanly and inject non-consecutive seq
        client2, pos = launch_brokerd_and_connect(com1, uds_path, pos)
        do_handshake(client2)
        client2.send_raw_frame(MSG_SESSION_QUERY, 0, 999, b"{}", override_seq=client2.tx_seq + 5)
        pos = com1.wait_for(
            "[vexel_brokerd] FAIL-CLOSED: non-consecutive host seq", timeout_s=15.0, start_pos=pos
        )
        pos = com1.wait_for("vexel> ", timeout_s=15.0, start_pos=pos)
        client2.sock.close()
        print("PASS [E2E-4]: corrupted CRC32 & non-consecutive seq both triggered immediate FAIL-CLOSED")

        # E2E-5 uses one broker instance across both real UDS disconnects.
        client, pos = launch_brokerd_and_connect(com1, uds_path, pos)
        do_handshake(client)
        client = reconnect_and_reconcile(client, uds_path)

        # Each invalid reset must terminate that broker. In particular, a HELLO
        # carrying the *current* boot and expected seq is invalid too.
        for case in ("crc", "flags", "domain", "boot", "seq", "ordinary", "non-hello"):
            if case != "crc":
                client, pos = launch_brokerd_and_connect(com1, uds_path, pos)
                do_handshake(client)
            if case not in ("boot", "ordinary"):
                client.locked_boot_id = None
            client.send_raw_frame(
                MSG_SESSION_QUERY if case == "non-hello" else MSG_HELLO_REQ,
                FLAG_STREAM_CHUNK if case == "flags" else 0,
                1 if case == "domain" else 0,
                b'{"v":1}',
                corrupt_crc=case == "crc",
                override_seq=client.tx_seq if case in ("seq", "ordinary") else 1,
            )
            reason = {
                "crc": "CRC32 mismatch",
                "non-hello": "non-consecutive host seq",
            }.get(case, "invalid HELLO_REQ envelope")
            pos = com1.wait_for(f"[vexel_brokerd] FAIL-CLOSED: {reason}", start_pos=pos)
            pos = com1.wait_for("vexel> ", start_pos=pos)
            client.sock.close()
        print("PASS [E2E-5]: malformed HELLO and non-HELLO sequence resets rejected")

        # The shell's demo footer reports the kernel-wide active_domain_count().
        com1.send_cmd("demo contracts")
        pos = com1.wait_for("| dom=0 tcp=", start_pos=pos)
        pos = com1.wait_for("vexel> ", start_pos=pos)
        print("PASS [E2E-5]: kernel audit domains=0")

        # Sync filesystems via COM1 `halt` before terminating QEMU so e2fsck -fn is deterministic
        com1.send_cmd("halt")
        com1.wait_for("Syncing filesystems and halting CPU...", timeout_s=15.0 * TIMEOUT_SCALE, start_pos=pos)
        time.sleep(0.3)

        com1.stop()
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        proc = None

        subprocess.run(["e2fsck", "-fn", ext4_img], check=True)
        print("============================================================")
        print("ALL VEXEL-CR v1 BROKER E2E TESTS PASSED (E2E-1..E2E-6 + e2fsck=0)!")
        print("============================================================")
    finally:
        if com1 is not None:
            com1.stop()
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait()
        shutil.rmtree(work_dir, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser(description="VexelOS M1 Broker VXCR v1 UDS E2E test suite")
    ap.add_argument("--iso", default="build/vexel-os.iso", help="Path to VexelOS production ISO")
    ap.add_argument("--m4-only", action="store_true",
                    help="Run only E2E-6 M4 native Coding Agent harness coverage")
    args = ap.parse_args()
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    iso_path = args.iso if os.path.isabs(args.iso) else os.path.join(repo_root, args.iso)
    if not os.path.exists(iso_path):
        print(f"ERROR: ISO not found at {iso_path}", file=sys.stderr)
        return 1
    if args.m4_only:
        run_m4_only(iso_path, repo_root)
    else:
        run_all_tests(iso_path, repo_root)
    return 0


if __name__ == "__main__":
    sys.exit(main())
