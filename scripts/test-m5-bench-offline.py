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
from unittest.mock import Mock, call, patch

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
            end = 8 if d == 1 and self.bad == "no_overlap" else 30 - d
            messages.append(x.LogicalMsg(kind, d, payload, received_at=end))

        if not (oom or cancel):
            for seq, op in enumerate(bench["OPS"], 1):
                params = {}
                if op == "session.init":
                    params = dict(agent_name="cr-agent-harness", agent_version="1.0.0")
                if op == "model.infer":
                    params = dict(messages=[dict(role="user", content="sum")], max_output_tokens=10)
                if op == "judge.submit":
                    params = dict(idempotency_key="k", problem_id="M4-TCC-SUM",
                                  language="c", source=x.M4_FIXED_SOURCE)
                if op == "judge.status":
                    params = dict(submission_id=f"host-{d}")
                add(x.MSG_BROKER_IPC, x.encode_inner_ipc(dict(
                    v=1, kind="req", seq=seq, req_id=str(seq), op=op, params=params)))
            verdict = "AC" if self.bad == "legacy" else "AcCePtEd"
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
                self.assertEqual(row["common_overlap_seconds"], 30 - 2 * n)
                self.assertEqual(row["p50_latency_seconds"], 29 - n)
                self.assertEqual(row["p95_latency_seconds"], 28)
                self.assertEqual(row["latencies_seconds"], list(range(30 - 2*n, 29, 2)))
        paths = {call.args[2] for call in self.api.put_input_file.call_args_list}
        self.assertEqual(paths, {"problems.pdf", "attachments/problem.txt",
                                 "attachments/sample.in", "attachments/sample.out"})

    def test_reject_legacy_verdict(self):
        self.bad = "legacy"
        row = self.batch(1)
        self.assertFalse(row["all_pass"])
        self.assertEqual(row["passed"], 0)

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
                self.assertEqual(row["common_overlap_seconds"], 14)
                self.assertFalse(row["overlap_required"])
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

    def test_no_overlap(self):
        self.bad = "no_overlap"
        row = self.batch()
        self.assertEqual(row["passed"], 8)
        self.assertEqual(row["common_overlap_seconds"], 0)
        self.assertFalse(row["all_pass"])
        row["domains"][0]["end"] = 7
        self.assertEqual(bench["summarize"](row["domains"])["common_overlap_seconds"], 0)

    def test_no_overlap_in_chaos(self):
        self.chaos = True
        self.bad = "no_overlap"
        row = self.batch()
        self.assertEqual(row["common_overlap_seconds"], 0)
        self.assertTrue(row["all_pass"])

    def test_harness_metadata(self):
        tracker = bench["make_tracker"](x, 23, "healthy", "m5-recovery-0")
        expected = x.harness_session("M4-TCC-SUM", "c", text=True)
        expected.update(run_id="m5-recovery-0", session_id="session-m5-recovery-0")
        self.assertEqual(tracker.harness_init, expected)
        self.assertEqual(tracker.model_responses, [x.M4_BUGGY_SOURCE, x.M4_FIXED_SOURCE])
        self.assertEqual(tracker.verdicts, ("accepted",))

    def test_fingerprint(self):
        with tempfile.TemporaryDirectory() as wd:
            iso = Path(wd) / "mock.iso"
            iso.write_bytes(b"abc")
            with patch("subprocess.check_output", return_value="mock version\ncopyright") as probe:
                info = bench["fingerprint"](iso)
            probe.assert_called_once_with([bench["QEMU"], "--version"], text=True, timeout=10)
            self.assertEqual(info["qemu_version"], "mock version")
            self.assertEqual(info["iso_sha256"],
                             "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

    def test_report(self):
        def fake_batch(api, client, n, chaos=False, *, recovery=False):
            passed = 6 if chaos else n
            if recovery and failure == "slot":
                raise RuntimeError("no free slot")
            if recovery and failure == "recovery":
                passed = 0
            overlap = 0 if failure == "overlap" and n == 8 and not chaos else 1
            return dict(agents=n, passed=passed, all_pass=passed > 0, common_overlap_seconds=overlap,
                        wall_seconds=1, p95_latency_seconds=1, canceled=chaos, oom_verified=chaos)

        def fake_run(api, iso, wd, result):
            batches = bench["run_batches"]
            mock_batch = Mock(side_effect=fake_batch)
            with patch.dict(batches.__globals__, batch=mock_batch):
                batches(api, self.client, result)
            self.assertEqual(mock_batch.call_args_list, [call(api, self.client, n) for n in (1, 2, 4, 8)] + [
                call(api, self.client, 8, True), call(api, self.client, 1, recovery=True)])
            if failure == "halt":
                raise TimeoutError("halt")

        main = bench["main"]
        with tempfile.TemporaryDirectory() as wd:
            path = Path(wd) / "report.json"
            for failure in (None, "recovery", "slot", "overlap", "halt"):
                with (
                    patch.dict(main.__globals__, run=fake_run),
                    patch.object(sys, "argv", ["bench", "--json-out", str(path)]),
                    contextlib.redirect_stdout(io.StringIO()),
                    contextlib.redirect_stderr(io.StringIO()),
                ):
                    self.assertEqual(main(), int(failure is not None))
                report = json.loads(path.read_text())
                self.assertEqual(report["all_pass"], failure is None)
                self.assertEqual([r["agents"] for r in report["matrix"]], [1, 2, 4, 8])
                if failure == "slot":
                    self.assertIn("no free slot", report["recovery"]["error"])
                else:
                    self.assertEqual(report["recovery"]["passed"], int(failure != "recovery"))
                self.assertEqual("error" in report, failure in ("slot", "halt"))


if __name__ == "__main__":
    unittest.main()
