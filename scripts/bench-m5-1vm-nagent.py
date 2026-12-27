#!/usr/bin/env python3
"""Measure concurrent harness sessions on one VXCR connection."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
QEMU = "qemu-system-x86_64"
MATRIX = (1, 2, 4, 8)
OPS = ["session.init", "model.infer", "model.infer", "judge.submit",
       "judge.status", "contest.finish"]


def m1(root):
    spec = importlib.util.spec_from_file_location(
        "m1", Path(root) / "scripts/test-m1-vexel-cr-v1.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["m1"] = module
    spec.loader.exec_module(module)
    return module


def config(run_id, role):
    if role == "oom":
        # Same session-level probe as M1 E2E-3. Disable the tool limit.
        binary = "/usr/bin/cr_mock_agent"
        return dict(run_id=run_id, session_quota_pages=96, tool_quota_pages=0,
                    bin_path=binary, argv=[binary, "--mode", "oom"])
    if role == "cancel":
        binary = "/usr/bin/cr_mock_agent"
        return dict(run_id=run_id, session_quota_pages=2048, tool_quota_pages=1536,
                    bin_path=binary, argv=[binary, "--mode", "hang-with-child"])
    binary = "/usr/bin/cr_agent_harness"
    return dict(run_id=run_id, session_quota_pages=4096, tool_quota_pages=3072,
                workspace_exec=True, bin_path=binary, argv=[binary])


def inputs(x):
    yield "attachments/problem.txt", x.M4_PROBLEM
    yield "attachments/sample.in", x.M4_SAMPLE_IN
    yield "attachments/sample.out", x.M4_SAMPLE_OUT
    yield "problems.pdf", b"%PDF-1.7\x00\xffbinary-problem"


def receive(x, client, trackers, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("M5 batch deadline exceeded")
    msg = client.recv_matching(lambda m: m.session_domain_id in trackers, timeout_s=remaining)
    tr = trackers[msg.session_domain_id]
    if msg.msg_type == x.MSG_STDOUT_CHUNK:
        tr.stdout.extend(msg.payload)
    elif msg.msg_type == x.MSG_STDERR_CHUNK:
        tr.stderr.extend(msg.payload)
    return msg


class HeldReplies:
    """Let M1 validate complete requests while delaying only the outbound replies."""

    def __init__(self):
        self.replies = {}

    def send_message(self, kind, domain, payload):
        if domain in self.replies:
            raise ValueError(f"duplicate held reply for {domain}")
        self.replies[domain] = (kind, payload)


def wait_for_progress(x, client, trackers, roles, deadline, events):
    held = HeldReplies()
    child = None
    while len(held.replies) < 6 or child is None:
        msg = receive(x, client, trackers, deadline)
        domain = msg.session_domain_id
        tr = trackers[domain]
        if msg.msg_type in (x.MSG_STDOUT_CHUNK, x.MSG_STDERR_CHUNK):
            continue
        if (msg.msg_type != x.MSG_BROKER_IPC or roles[domain] == "oom"
                or domain in held.replies):
            raise ValueError(f"unexpected early message {msg.msg_type} from {domain}")

        if roles[domain] == "cancel":
            x.handle_broker_ipc_for_tracker(client, tr, msg)
            if not tr.events_seen:
                continue
            params = tr.events_seen[-1]["params"]
            pid = params.get("fields", {}).get("child_pid")
            if (tr.ops_seen != ["session.init"] or params.get("message") != "hanging_with_child"
                    or type(pid) is not int or pid <= 0 or child is not None):
                raise ValueError(f"invalid child readiness for {domain}")
            child = pid
            events.append(dict(stage="child_ready", domain=domain, child_pid=pid, at=msg.received_at))
            continue

        # Both model requests use the same op. Only divert the second one.
        second = tr.ops_seen == OPS[:2]
        x.handle_broker_ipc_for_tracker(held if second else client, tr, msg)
        if tr.ops_seen != OPS[:len(tr.ops_seen)]:
            raise ValueError(f"unexpected harness sequence for {domain}")
        if domain in held.replies:
            prompt = tr.model_requests[1]["messages"][0]["content"]
            if not all(marker in prompt for marker in (
                    "Compile succeeded. Local run exit code: 0. Sample matched: no.",
                    "Expected stdout:\n42\n", "Actual stdout:\n4\n")):
                raise ValueError(f"missing first-round sample feedback for {domain}")
            events.append(dict(stage="round2_held", domain=domain, at=msg.received_at))
    return held.replies


def collect(x, client, trackers, roles, deadline, allowed_from, events):
    ends = {}
    cancel_ack = None
    pending = set(allowed_from)
    while pending:
        msg = receive(x, client, trackers, deadline)
        domain = msg.session_domain_id
        tr = trackers[domain]
        kind = msg.msg_type
        if kind in (x.MSG_STDOUT_CHUNK, x.MSG_STDERR_CHUNK):
            continue
        if domain not in allowed_from or msg.received_at < allowed_from[domain]:
            raise ValueError(f"out-of-phase message {kind} from {domain}")
        if kind == x.MSG_BROKER_IPC:
            x.handle_broker_ipc_for_tracker(client, tr, msg)
            continue
        if kind == x.MSG_RECEIPT_SNAPSHOT:
            if tr.receipt_196 is not None:
                raise ValueError(f"duplicate receipt for {domain}")
            tr.receipt_196 = x.parse_receipt_196(msg.payload)
            stage = "receipt"
        elif kind in (x.MSG_SESSION_EXITED, x.MSG_SESSION_CANCEL_ACK):
            if domain in ends or (kind == x.MSG_SESSION_CANCEL_ACK) != (roles[domain] == "cancel"):
                raise ValueError(f"unexpected terminal message for {domain}")
            ends[domain] = msg.received_at
            if kind == x.MSG_SESSION_CANCEL_ACK:
                stage = "cancel_ack"
                cancel_ack = json.loads(msg.payload)
            else:
                stage = "exited"
                tr.exited_json = json.loads(msg.payload)
        else:
            raise ValueError(f"unexpected message {kind} from {domain}")
        events.append(dict(stage=stage, domain=domain, at=msg.received_at))
        if domain in ends and tr.receipt_196 is not None:
            pending.discard(domain)
    return ends, cancel_ack


def check_held_queue(x, client, roles):
    # Synchronous START/QUERY calls may enqueue other domains' frames.
    for msg in client.msg_queue:
        if msg.session_domain_id in roles and msg.msg_type not in (
                x.MSG_STDOUT_CHUNK, x.MSG_STDERR_CHUNK):
            raise ValueError(f"unexpected queued message {msg.msg_type} from {msg.session_domain_id}")


def run_chaos(x, client, trackers, roles, starts, deadline, events):
    probes = {role: d for d, role in roles.items() if role != "healthy"}
    oom, cancel = probes["oom"], probes["cancel"]
    replies = wait_for_progress(x, client, trackers, roles, deadline, events)
    check_held_queue(x, client, roles)
    starts[oom] = time.monotonic()
    if any(not starts[event["domain"]] <= event["at"] <= starts[oom] for event in events):
        raise ValueError("fault before readiness")
    events.append(dict(stage="start_oom", domain=oom, at=starts[oom]))
    x.start_session(client, oom)
    cancel_at = time.monotonic()
    events.append(dict(stage="send_cancel", domain=cancel, at=cancel_at))
    client.send_message(x.MSG_SESSION_CANCEL, cancel, b"{}")
    ends, ack = collect(x, client, trackers, roles, deadline,
                        {oom: starts[oom], cancel: cancel_at}, events)
    for domain in (oom, cancel):
        stopped = x.query_session(client, domain)
        if not valid(x, trackers[domain], roles[domain], stopped, ack):
            raise ValueError(f"invalid {roles[domain]} evidence for {domain}")
    for domain in replies:
        state = x.query_session(client, domain)
        if state.get("state") != "alive" or state.get("session_domain_id") != domain:
            raise ValueError(f"healthy domain {domain} stopped before release")
    check_held_queue(x, client, roles)
    verified_at = time.monotonic()
    if any(e["at"] > verified_at for e in events) or min(ends.values()) <= max(starts.values()):
        raise ValueError("invalid chaos time intersection")
    events.append(dict(stage="faults_verified", at=verified_at, alive=list(replies),
                       orphans_reaped=ack["orphans_reaped"]))

    released = {}
    for domain, (kind, payload) in replies.items():
        released[domain] = time.monotonic()
        client.send_message(kind, domain, payload)
        events.append(dict(stage="round2_release", domain=domain, at=released[domain]))
    healthy_ends, _ = collect(x, client, trackers, roles, deadline, released, events)
    ends.update(healthy_ends)
    return ends, ack


def valid(x, tr, role, stopped, ack):
    snapshot = tr.receipt_196
    if (snapshot["clock_khz"] <= 0 or snapshot["cpu_stats"]["version"] != 1
            or snapshot["quota_snap"]["version"] != 1):
        return False
    receipt = snapshot["receipt"]
    scope = snapshot["quota_snap"]["oom_scope"]
    flags = receipt["flags"]
    aborted = bool(flags & x.RECEIPT_FLAG_ABORTED)
    oom = bool(flags & x.RECEIPT_FLAG_OOM_HIT)
    if receipt["domain_id"] != tr.domain_id or stopped.get("state") != "stopped":
        return False
    expected = dict(session_domain_id=tr.domain_id, exit_code=receipt["exit_code"],
                    flags=flags, oom_scope="session" if role == "oom" else "none")
    if not expected.items() <= stopped.items():
        return False
    if role == "cancel":
        return (aborted and not oom and scope == 0 and ack.get("ok") is True
                and receipt["orphans_reaped"] >= 1
                and type(ack.get("orphans_reaped")) is int
                and ack["orphans_reaped"] == receipt["orphans_reaped"]
                and ack.get("aborted") is True and ack.get("session_domain_id") == tr.domain_id)
    if aborted or not expected.items() <= tr.exited_json.items():
        return False
    if role == "oom":
        return oom and scope == 2 and receipt["exit_code"] != 0

    lines = tr.stdout.decode(errors="replace").splitlines()
    verdicts = [line.partition("=")[2].casefold() for line in lines
                if line.startswith("M4_STATUS_VERDICT=")]
    return (not oom and scope == 0 and receipt["exit_code"] == 0
            and bool(flags & x.RECEIPT_FLAG_EXITED)
            and tr.ops_seen == OPS and len(tr.model_requests) == 2
            and tr.submitted_source == x.M4_FIXED_SOURCE
            and tr.submitted_language == "c" and tr.submitted_problem_id == "M4-TCC-SUM"
            and tr.judge_status_calls == 1 and not tr.stderr
            and verdicts == ["accepted"]
            and {"M4_ROUND1_MATCH=0", "M4_ROUND2_MATCH=1",
                 "M4_ROUNDS=2", "M4_LOCAL_PASS=1", "M4_HARNESS_DONE=1",
                 f"M4_SUBMISSION_ID=host-{tr.domain_id}"} <= set(lines))


def summarize(records):
    # Fault probes affect elapsed wall time, but are not harness completions.
    healthy = [r for r in records if r["role"] == "healthy"]
    latencies = sorted(r["latency_seconds"] for r in healthy)
    passed = sum(r["ok"] for r in healthy)
    wall = max(r["end"] for r in records) - min(r["start"] for r in records)
    overlap = max(0.0, min(r["end"] for r in records) - max(r["start"] for r in records))
    require_overlap = len(records) == 8
    return {
        "common_overlap_seconds": overlap,
        "overlap_required": require_overlap,
        "agents": len(records), "wall_seconds": wall,
        "latencies_seconds": latencies,
        "p50_latency_seconds": statistics.median(latencies),
        "p95_latency_seconds": latencies[math.ceil(.95 * len(latencies)) - 1],
        "throughput_agents_per_second": passed / wall,
        "peak_pages": max(r["receipt"]["peak_pages"] for r in records),
        "passed": passed,
        "all_pass": all(r["ok"] for r in records) and (not require_overlap or overlap > 0),
        "receipts": [r["receipt"] for r in records], "domains": records,
        "canceled": any(r["role"] == "cancel" and r["ok"] for r in records),
        "oom_verified": any(r["role"] == "oom" and r["ok"] for r in records),
    }


def cleanup(x, client, domains):
    errors = []
    for domain in domains:
        try:
            result = x.destroy_session(client, domain)
            if (result.get("confirmed") is not True or result.get("domain_destroyed") is not True
                    or result.get("used_pages_after") != 0):
                errors.append(f"{domain} destroy {result}")
        except Exception as exc:
            errors.append(f"{domain} destroy {exc!r}")
        try:
            state = x.query_session(client, domain)
            if state.get("state") != "not_found":
                errors.append(f"{domain} after destroy {state}")
        except Exception as exc:
            errors.append(f"{domain} query {exc!r}")
    if errors:
        raise RuntimeError(", ".join(errors))


def make_tracker(x, domain, role, run_id):
    if role != "healthy":
        return x.HostSessionTracker(domain)
    init = x.harness_session("M4-TCC-SUM", "c", text=True)
    init.update(run_id=run_id, session_id=f"session-{run_id}")
    return x.HostSessionTracker(
        domain, harness_init=init, model_responses=[x.M4_BUGGY_SOURCE, x.M4_FIXED_SOURCE],
        verdicts=("accepted",),
    )


def batch(x, c, n, chaos=False, *, recovery=False, events=None):
    if n not in MATRIX or (chaos and n != 8) or (recovery and (chaos or n not in (1, 8))):
        raise ValueError("invalid M5 batch size")
    group = str(n)
    if chaos:
        group = "chaos"
    elif recovery:
        group = f"recovery-{n}"
    roles = {}
    trackers = {}
    starts = {}
    records = []
    try:
        for i in range(n):
            role = ("oom", "cancel")[i] if chaos and i < 2 else "healthy"
            run_id = f"m5-{group}-{i}"
            domain = x.prepare_session(c, config(run_id, role))
            if domain in roles:
                raise ValueError(f"duplicate domain {domain}")
            roles[domain] = role
            trackers[domain] = make_tracker(x, domain, role, run_id)
            if role == "cancel":
                x.put_input_file(c, domain, "problem.txt", x.M4_PROBLEM)
            elif role == "healthy":
                for path, data in inputs(x):
                    x.put_input_file(c, domain, path, data)

        if events is None:
            events = []
        for domain, role in roles.items():
            if role == "oom":
                continue
            starts[domain] = time.monotonic()
            x.start_session(c, domain)
        budget = 300 if chaos else 180
        deadline = min(starts.values()) + budget * x.TIMEOUT_SCALE
        if chaos:
            ends, ack = run_chaos(x, c, trackers, roles, starts, deadline, events)
        else:
            ends, ack = collect(x, c, trackers, roles, deadline, starts, events)
        stopped_states = {domain: x.query_session(c, domain) for domain in roles}
        for domain, tr in trackers.items():
            role = roles[domain]
            stopped = stopped_states[domain]
            if ends[domain] <= starts[domain]:
                raise ValueError(f"invalid terminal timestamp for {domain}")
            records.append(dict(
                domain_id=domain, role=role, start=starts[domain], end=ends[domain],
                latency_seconds=ends[domain] - starts[domain],
                receipt=tr.receipt_196["receipt"], quota_snap=tr.receipt_196["quota_snap"],
                terminal=ack if role == "cancel" else tr.exited_json,
                stopped=stopped, ops=tr.ops_seen, ok=valid(x, tr, role, stopped, ack)))
    finally:
        cleanup(x, c, roles)
    for msg in c.msg_queue:
        if msg.session_domain_id in roles and msg.msg_type in (
                x.MSG_SESSION_EXITED, x.MSG_SESSION_CANCEL_ACK, x.MSG_RECEIPT_SNAPSHOT):
            raise ValueError(f"extra terminal message for {msg.session_domain_id}")
    row = summarize(records)
    if chaos:
        row["events"] = events
    return row


def command(iso, img, uds, backend):
    args = [
        QEMU, "-M", "q35", "-smp", "4", "-m", "1024M",
        "-display", "none", "-monitor", "none", "-no-reboot", "-no-shutdown", "-net", "none",
        "-drive", "if=pflash,unit=0,format=raw,file=/usr/share/OVMF/OVMF_CODE_4M.fd,readonly=on",
        "-cdrom", str(iso), "-drive", f"id=sataext4,file={img},format=raw,if=none",
        "-device", "ide-hd,drive=sataext4,bus=ide.0", "-serial", "stdio",
        "-chardev", f"socket,id=cr_mux,path={uds},server=on,wait=off",
        "-device", "isa-serial,chardev=cr_mux,iobase=0x2f8,irq=3",
    ]
    if backend == "KVM":
        args.append("-enable-kvm")
    return args


def run_batches(x, client, result):
    for n in MATRIX:
        row = batch(x, client, n)
        result["matrix"].append(row)
        print(f'{n:>2} agents PASS={row["all_pass"]} wall={row["wall_seconds"]:.3f}s '
              f'p95={row["p95_latency_seconds"]:.3f}s')
    events = []
    try:
        chaos = batch(x, client, 8, True, events=events)
    except Exception as exc:
        result["chaos_isolation"] = dict(all_pass=False, events=events, error=repr(exc))
        raise
    result["chaos_isolation"] = dict(
        healthy_passed=chaos["passed"], row=chaos,
        all_pass=chaos["all_pass"] and chaos["passed"] == 6
        and chaos["oom_verified"] and chaos["canceled"] and chaos["common_overlap_seconds"] > 0)
    for key, count in (("recovery", 1), ("slot_reuse", 8)):
        try:
            result[key] = batch(x, client, count, recovery=True)
        except Exception as exc:
            result[key] = dict(agents=count, all_pass=False, error=repr(exc))
            raise


def fingerprint(iso):
    digest = hashlib.sha256()
    with iso.open("rb") as image:
        for chunk in iter(lambda: image.read(1024 * 1024), b""):
            digest.update(chunk)
    version = subprocess.check_output([QEMU, "--version"], text=True, timeout=10)
    return dict(iso_sha256=digest.hexdigest(), qemu_version=version.splitlines()[0])


def run(x, iso, wd, result):
    result["environment"].update(fingerprint(iso))
    img = x.build_mock_agent_ext4(wd, str(ROOT))
    uds = os.path.join(wd, "cr_mux.sock")
    args = command(iso, img, uds, result["environment"]["backend"])
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT) as proc:
        mon = None
        try:
            mon = x.Com1Monitor(proc)
            pos = mon.wait_for("vexel> ", 60)
            client, pos = x.launch_brokerd_and_connect(mon, uds, pos)
            try:
                if x.do_handshake(client)["max_concurrent_sessions"] < 8:
                    raise RuntimeError("broker requires eight session slots")
                run_batches(x, client, result)

                # Follow M4's fail-closed broker exit before issuing shell commands.
                client.send_raw_frame(x.MSG_SESSION_QUERY, 0, 0, b"{}", corrupt_crc=True)
                pos = mon.wait_for("[vexel_brokerd] FAIL-CLOSED: CRC32 mismatch", start_pos=pos)
                pos = mon.wait_for("vexel> ", start_pos=pos)
            finally:
                client.sock.close()
            mon.send_cmd("demo contracts")
            pos = mon.wait_for("| dom=0 tcp=", start_pos=pos)
            pos = mon.wait_for("vexel> ", start_pos=pos)
            mon.send_cmd("halt")
            mon.wait_for("Syncing filesystems and halting CPU...", 60 * x.TIMEOUT_SCALE, pos)
            time.sleep(.3)
            proc.terminate()
            if proc.wait(timeout=5) not in (0, -15):
                raise RuntimeError(f"QEMU exit {proc.returncode}")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            if mon:
                mon.stop()
    subprocess.run(["e2fsck", "-fn", img], check=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--iso", default="build/vexel-os.iso")
    parser.add_argument("--json-out", default="build/m5-bench.json")
    args = parser.parse_args()
    backend = "KVM" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "TCG"
    result = dict(schema="vexel.m5.bench.v1", all_pass=False, matrix=[],
                  timing=dict(clock="host monotonic seconds",
                              start="before SESSION_START request",
                              end="SESSION_EXITED or cancellation ACK received by host",
                              scope="Host-observed intervals include transport and scheduling. "
                                    "Guest execution latency is not measured."),
                  environment=dict(backend=backend, vcpus=4, memory_mib=1024))
    try:
        with tempfile.TemporaryDirectory(prefix="vexel-m5-") as wd:
            run(m1(ROOT), ROOT / args.iso, wd, result)
        result["all_pass"] = (tuple(r["agents"] for r in result["matrix"]) == MATRIX
                              and all(r["all_pass"] and r["passed"] == r["agents"]
                                      for r in result["matrix"])
                              and result["matrix"][-1]["common_overlap_seconds"] > 0
                              and result["chaos_isolation"]["all_pass"]
                              and result["recovery"]["agents"] == 1
                              and result["recovery"]["passed"] == 1
                              and result["recovery"]["all_pass"]
                              and result["slot_reuse"]["agents"] == 8
                              and result["slot_reuse"]["passed"] == 8
                              and result["slot_reuse"]["common_overlap_seconds"] > 0
                              and result["slot_reuse"]["all_pass"])
    except Exception as exc:
        result["error"] = repr(exc)
        print(result["error"], file=sys.stderr)

    out = ROOT / args.json_out
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False) + "\n",
                   encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result["all_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
