#!/usr/bin/env python3
"""Offline regression using the real VXCR receipt decoder and IPC handler."""
import contextlib
import io
import json
from pathlib import Path
import runpy
import struct
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

bench = runpy.run_path(str(Path(__file__).with_name("bench-m5-1vm-nagent.py")))
x = bench["m1"](bench["ROOT"])


class BatchTest(unittest.TestCase):
    def setUp(self):
        self.queue = []
        self.chaos = False
        self.bad = None
        self.stopped = {}
        self.client = Mock(msg_queue=self.queue)
        self.client.recv_matching.side_effect = self.receive
        self.api = Mock(wraps=x)
        for name in dir(x):
            if name.isupper():
                setattr(self.api, name, getattr(x, name))
        self.api.prepare_session.side_effect = iter(range(1, 9))
        self.api.start_session.side_effect = self.start
        self.api.put_input_file.return_value = None
        self.api.destroy_session.return_value = dict(
            confirmed=True, domain_destroyed=True, used_pages_after=0)
        self.api.destroy_session.side_effect = self.destroy
        self.api.query_session.side_effect = lambda c, d: self.stopped.get(d, {"state": "not_found"})

    def destroy(self, client, domain):
        self.stopped.pop(domain, None)
        return self.api.destroy_session.return_value

    def receive(self, pred, timeout_s):
        if not self.queue:
            raise TimeoutError("missing message")
        msg = self.queue.pop(0)
        self.assertTrue(pred(msg))
        return msg

    def start(self, client, d):
        oom = self.chaos and d == 1
        cancel = self.chaos and d == 2
        flags = x.RECEIPT_FLAG_EXITED
        if oom and self.bad != "oom":
            flags |= x.RECEIPT_FLAG_OOM_HIT
        if cancel:
            flags |= x.RECEIPT_FLAG_ABORTED
        code = 137 if oom else 0
        self.stopped[d] = dict(state="stopped", session_domain_id=d, flags=flags,
                               exit_code=code, oom_scope="session" if oom else "none")
        messages = []

        def add(kind, payload):
            messages.append(x.LogicalMsg(kind, d, payload, received_at=30 - d))

        if not (oom or cancel):
            for seq, op in enumerate(bench["OPS"], 1):
                params = {}
                if op == "model.infer":
                    params = dict(messages=[{}], max_output_tokens=10)
                if op == "judge.submit":
                    params = dict(idempotency_key="k", problem_id="M4-TCC-SUM",
                                  language="c", source=x.M4_FIXED_SOURCE)
                if op == "judge.status":
                    params = dict(submission_id=f"host-{d}")
                add(x.MSG_BROKER_IPC, x.encode_inner_ipc(dict(
                    v=1, kind="req", seq=seq, req_id=str(seq), op=op, params=params)))
            verdict = "AC" if d % 2 else "AcCePtEd"
            if self.bad == "judge" and d == 8:
                verdict = "WA"
            add(x.MSG_STDOUT_CHUNK, (
                "M4_ROUND1_MATCH=0\nM4_ROUND2_MATCH=1\n"
                f"M4_ROUNDS=2\nM4_LOCAL_PASS=1\nM4_SUBMISSION_ID=host-{d}\n"
                f"M4_STATUS_VERDICT={verdict}\nM4_HARNESS_DONE=1\n").encode())

        if cancel:
            add(x.MSG_SESSION_CANCEL_ACK, json.dumps(dict(
                ok=True, aborted=self.bad != "cancel", session_domain_id=d)).encode())
        else:
            add(x.MSG_SESSION_EXITED, json.dumps(self.stopped[d]).encode())
        if self.bad != "missing":
            domain = 99 if self.bad == "identity" and d == 1 else d
            add(x.MSG_RECEIPT_SNAPSHOT,
                struct.pack(x.RECEIPT_FMT, domain, 1, code, flags, 0, 0, 0, 42, 1, 0, 0, 0)
                + struct.pack("<I52x", 1)
                + struct.pack("<II56x", 1, 2 if oom else 0)
                + struct.pack("<I", 1000))
        self.queue[:0] = messages  # Reverse domain order, receipt after exit.

    def batch(self, n=8):
        times = list(range(1, n + 1)) + [10] * 100
        with patch("time.monotonic", side_effect=times):
            return bench["batch"](self.api, self.client, n, self.chaos)

    def test_matrix(self):
        for n in bench["MATRIX"]:
            with self.subTest(n=n):
                self.api.prepare_session.side_effect = iter(range(1, n + 1))
                row = self.batch(n)
                self.assertTrue(row["all_pass"])
                self.assertEqual(row["passed"], n)
                self.assertEqual(row["p50_latency_seconds"], 29 - n)
                self.assertEqual(row["p95_latency_seconds"], 28)
                self.assertEqual(row["latencies_seconds"], list(range(30 - 2*n, 29, 2)))
        paths = {call.args[2] for call in self.api.put_input_file.call_args_list}
        self.assertTrue({"problems.pdf", "sample.in", "attachments/sample.in",
                         "sample.out", "attachments/sample.out", "problem.txt"} <= paths)

    def test_failed_receipt(self):
        self.bad = "identity"
        row = self.batch()
        self.assertFalse(row["all_pass"])
        self.assertEqual(row["throughput_agents_per_second"], 7 / 28)

    def test_chaos(self):
        self.chaos = True
        for bad in (None, "oom", "cancel", "judge"):
            with self.subTest(bad=bad):
                self.api.prepare_session.side_effect = iter(range(1, 9))
                self.bad = bad
                row = self.batch()
                self.assertEqual(row["all_pass"], bad is None)
                self.assertEqual(row["passed"], 5 if bad == "judge" else 6)
                self.assertEqual(len(row["receipts"]), 8)
        self.assertEqual(self.api.destroy_session.call_count, 32)
        self.assertEqual(self.api.query_session.call_count, 64)

    def test_missing_receipt(self):
        self.bad = "missing"
        with self.assertRaises(TimeoutError):
            self.batch()
        self.assertEqual(self.api.destroy_session.call_count, 8)

    def test_leak(self):
        self.api.destroy_session.return_value["used_pages_after"] = 1
        with self.assertRaisesRegex(RuntimeError, "used_pages_after"):
            self.batch(2)
        self.assertEqual(self.api.query_session.call_count, 4)

    def test_partial_setup(self):
        self.api.prepare_session.side_effect = [1, 2, RuntimeError("prepare")]
        with self.assertRaisesRegex(RuntimeError, "prepare"):
            self.batch()
        self.assertEqual([call.args[1] for call in self.api.destroy_session.call_args_list],
                         [1, 2])

    def test_still_present(self):
        self.api.destroy_session.side_effect = None
        with self.assertRaisesRegex(RuntimeError, "after destroy"):
            self.batch(2)
        self.assertEqual(self.api.destroy_session.call_count, 2)

    def test_report(self):
        def fake_run(x, iso, wd, result):
            result["matrix"] = [dict(agents=n, passed=n, all_pass=True) for n in bench["MATRIX"]]
            result["chaos_isolation"] = dict(all_pass=True)
            if fail:
                raise TimeoutError("halt")

        main = bench["main"]
        with tempfile.TemporaryDirectory() as wd:
            path = Path(wd) / "report.json"
            for fail in (False, True):
                with (
                    patch.dict(main.__globals__, run=fake_run),
                    patch.object(sys, "argv", ["bench", "--json-out", str(path)]),
                    contextlib.redirect_stdout(io.StringIO()),
                    contextlib.redirect_stderr(io.StringIO()),
                ):
                    self.assertEqual(main(), int(fail))
                self.assertEqual(json.loads(path.read_text())["all_pass"], not fail)


if __name__ == "__main__":
    unittest.main()
