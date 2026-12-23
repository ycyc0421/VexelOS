#!/usr/bin/env python3
"""Reproducible UW SyFi TraceLab v0.0.2 distribution extractor & static table verifier.

Dataset attribution (CC BY 4.0):
  - Source: UW SyFi TraceLab v0.0.2 (`syfi_coding_trace.jsonl.gz`, 100,939,722 bytes)
  - Release: https://github.com/uw-syfi/TraceLab/releases/tag/v0.0.2
  - Dataset license: CC BY 4.0 (https://github.com/uw-syfi/TraceLab/blob/v0.0.2/LICENSE-DATASET.md,
    https://creativecommons.org/licenses/by/4.0/)
  - Tooling license: Apache-2.0
  - Transformation: Filtered to non-empty successful pure-Read turns with valid timestamps,
    aggregated into n=1..15 batch-width histograms, and mapped to anonymous test files for
    Real-Distribution-Driven Synthetic Workload execution in VexelOS (`user/src/exp_e/`).

Usage:
  # Verify embedded static arrays & theoretical wave counts offline (zero network):
  python3 scripts/extract_tracelab_dist.py --verify-static

  # Recompute exact statistics from a local copy of syfi_coding_trace.jsonl.gz:
  python3 scripts/extract_tracelab_dist.py /path/to/syfi_coding_trace.jsonl.gz

  # Download v0.0.2 into memory, verify SHA-256, and recompute statistics:
  python3 scripts/extract_tracelab_dist.py --fetch
"""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime
import gzip
import hashlib
import io
import json
from pathlib import Path
import sys
from urllib.request import urlopen

TRACELAB_URL = (
    "https://github.com/uw-syfi/TraceLab/releases/download/"
    "v0.0.2/syfi_coding_trace.jsonl.gz"
)
TRACELAB_SHA256 = (
    "11ce51ec0a25e3d1d95b025bca2f7d1647e47571eb7cc968acd5fc64d4b4fb65"
)
TRACELAB_EXPECTED_BYTES = 100_939_722

# Verified static n=1..15 pure-Read histograms compiled into user/src/exp_e/distributions.rs
EXPECTED_TRACELAB_WIDTHS: list[int] = [
    39977, 3622, 1423, 575, 128, 64, 26, 12, 3, 11, 0, 3, 2, 4, 0
]
EXPECTED_PI_WIDTHS: list[int] = [
    16, 19, 15, 15, 21, 19, 20, 19, 8, 2, 1, 1, 1, 2, 1
]

# Appendix B: Compact joint distribution of (width n, intra-batch duplicate count -> batch count)
# for the aggregated local Pi pure-read batches (no raw paths, prompts, or session contents).
EXPECTED_PI_JOINT_DUPS: list[tuple[int, int, int]] = [
    (1, 0, 16),
    (2, 0, 17), (2, 1, 2),
    (3, 0, 11), (3, 1, 3), (3, 2, 1),
    (4, 0, 11), (4, 1, 3), (4, 2, 1),
    (5, 0, 10), (5, 1, 4), (5, 2, 4), (5, 3, 2), (5, 4, 1),
    (6, 0, 6), (6, 1, 8), (6, 2, 4), (6, 4, 1),
    (7, 0, 9), (7, 1, 6), (7, 2, 4), (7, 3, 1),
    (8, 0, 5), (8, 1, 5), (8, 2, 5), (8, 3, 2), (8, 4, 1), (8, 5, 1),
    (9, 0, 3), (9, 1, 1), (9, 2, 1), (9, 4, 1), (9, 5, 1), (9, 6, 1),
    (10, 0, 1), (10, 5, 1),
    (11, 3, 1),
    (12, 1, 1),
    (13, 4, 1),
    (14, 0, 2),
    (15, 0, 1),
]


def has_overlap(intervals: list[tuple[datetime, datetime]]) -> bool:
    """Return True if any two positive-length half-open [start, stop) intervals intersect."""
    end = None
    for start, stop in sorted(intervals):
        if start == stop:
            continue
        if end is not None and start < end:
            return True
        end = stop
    return False


def theoretical_waves(width_counts: list[int], concurrency_w: int) -> int:
    """Compute sum_{n=1..15} count[n] * ceil(n / W)."""
    if concurrency_w <= 0:
        raise ValueError("concurrency_w must be >= 1")
    return sum(
        count * ((n + concurrency_w - 1) // concurrency_w)
        for n, count in enumerate(width_counts, start=1)
    )


def verify_static_tables() -> None:
    """Self-check static TraceLab & Pi tables, totals, waves, and Appendix B joint sums."""
    tl_batches = sum(EXPECTED_TRACELAB_WIDTHS)
    tl_reads = sum(n * c for n, c in enumerate(EXPECTED_TRACELAB_WIDTHS, start=1))
    assert tl_batches == 45_850, f"TraceLab batches={tl_batches}"
    assert tl_reads == 55_347, f"TraceLab reads={tl_reads}"
    assert theoretical_waves(EXPECTED_TRACELAB_WIDTHS, 1) == 55_347
    assert theoretical_waves(EXPECTED_TRACELAB_WIDTHS, 2) == 48_453
    assert theoretical_waves(EXPECTED_TRACELAB_WIDTHS, 4) == 46_132

    pi_batches = sum(EXPECTED_PI_WIDTHS)
    pi_reads = sum(n * c for n, c in enumerate(EXPECTED_PI_WIDTHS, start=1))
    assert pi_batches == 160, f"Pi batches={pi_batches}"
    assert pi_reads == 841, f"Pi reads={pi_reads}"
    assert theoretical_waves(EXPECTED_PI_WIDTHS, 1) == 841
    assert theoretical_waves(EXPECTED_PI_WIDTHS, 2) == 462
    assert theoretical_waves(EXPECTED_PI_WIDTHS, 4) == 275

    per_width = [0] * 15
    dup_batches = 0
    dup_reqs = 0
    for width, dup_count, batches in EXPECTED_PI_JOINT_DUPS:
        assert 1 <= width <= 15
        assert 0 <= dup_count < width
        per_width[width - 1] += batches
        if dup_count > 0:
            dup_batches += batches
            dup_reqs += dup_count * batches

    assert per_width == EXPECTED_PI_WIDTHS, f"Pi joint mismatch: {per_width}"
    assert dup_batches == 68, f"Pi dup_batches={dup_batches}"
    assert dup_reqs == 132, f"Pi dup_reqs={dup_reqs}"

    print("[extract_tracelab_dist] STATIC VERIFY PASS:")
    print(f"  TraceLab (CC BY 4.0): batches={tl_batches}, reads={tl_reads}, "
          f"waves(W=1,2,4)=({theoretical_waves(EXPECTED_TRACELAB_WIDTHS, 1)}, "
          f"{theoretical_waves(EXPECTED_TRACELAB_WIDTHS, 2)}, "
          f"{theoretical_waves(EXPECTED_TRACELAB_WIDTHS, 4)})")
    print(f"  Pi (local aggregate): batches={pi_batches}, reads={pi_reads}, "
          f"dup_batches={dup_batches}, dup_reqs={dup_reqs}, "
          f"waves(W=1,2,4)=({theoretical_waves(EXPECTED_PI_WIDTHS, 1)}, "
          f"{theoretical_waves(EXPECTED_PI_WIDTHS, 2)}, "
          f"{theoretical_waves(EXPECTED_PI_WIDTHS, 4)})")


def extract_from_bytes(data: bytes) -> dict[str, object]:
    """Verify SHA-256 of TraceLab v0.0.2 gzip archive and compute exact line-by-line stats."""
    digest = hashlib.sha256(data).hexdigest()
    if digest != TRACELAB_SHA256:
        raise ValueError(
            f"Unexpected TraceLab release checksum: got {digest}, expected {TRACELAB_SHA256}"
        )
    if len(data) != TRACELAB_EXPECTED_BYTES:
        raise ValueError(
            f"Unexpected TraceLab release size: got {len(data)}, expected {TRACELAB_EXPECTED_BYTES}"
        )

    stats: Counter[str] = Counter()
    widths: Counter[int] = Counter()
    sessions: set[tuple[str, str, str]] = set()
    read_sessions: set[tuple[str, str, str]] = set()

    with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
        for line in stream:
            row = json.loads(line)
            key = (row["user"], row["provider"], row["session_id"])
            sessions.add(key)
            tools = row["tools"]
            stats["rounds"] += 1
            stats["calls"] += len(tools)
            if len(tools) > 1:
                stats["multi"] += 1

            valid: list[tuple[datetime, datetime]] = []
            initial: list[tuple[datetime, datetime]] = []
            for tool in tools:
                if not tool.get("emitted_at") or not tool.get("result_at"):
                    continue
                start = datetime.fromisoformat(tool["emitted_at"])
                stop = datetime.fromisoformat(tool["result_at"])
                if stop < start:
                    continue
                valid.append((start, stop))
                if not tool.get("continuation_of_tool_call_id"):
                    initial.append((start, stop))

            stats["timed"] += len(valid)
            if len(initial) > 1:
                stats["multi_initial"] += 1
            if has_overlap(initial):
                stats["overlap"] += 1

            if not tools or len(valid) != len(tools):
                continue
            if all(t["tool_name"] == "Read" and t.get("is_error") is False for t in tools):
                read_sessions.add(key)
                widths[len(tools)] += 1
                if has_overlap(valid):
                    stats["read_overlap"] += 1

    width_vec = [widths.get(n, 0) for n in range(1, 16)]
    if max(widths.keys(), default=0) > 15:
        raise ValueError(f"Found pure-Read batch width > 15: max={max(widths.keys())}")
    if width_vec != EXPECTED_TRACELAB_WIDTHS:
        raise ValueError(
            f"Extracted widths {width_vec} do not match expected {EXPECTED_TRACELAB_WIDTHS}"
        )

    return {
        "bytes": len(data),
        "sha256": digest,
        "sessions": len(sessions),
        "read_sessions": len(read_sessions),
        "stats": dict(stats),
        "widths_1_to_15": width_vec,
        "pure_read_rounds": sum(width_vec),
        "pure_read_calls": sum(n * c for n, c in enumerate(width_vec, start=1)),
        "waves_w1": theoretical_waves(width_vec, 1),
        "waves_w2": theoretical_waves(width_vec, 2),
        "waves_w4": theoretical_waves(width_vec, 4),
    }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Recompute UW SyFi TraceLab v0.0.2 pure-Read batch distribution."
    )
    parser.add_argument(
        "trace_file",
        nargs="?",
        help="Path to local syfi_coding_trace.jsonl.gz (omit with --fetch or --verify-static).",
    )
    parser.add_argument(
        "--fetch",
        action="store_true",
        help="Download syfi_coding_trace.jsonl.gz from GitHub release v0.0.2 into memory.",
    )
    parser.add_argument(
        "--verify-static",
        action="store_true",
        help="Verify embedded static TraceLab & Pi tables offline without reading the 100 MB archive.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit extracted summary as JSON.",
    )
    args = parser.parse_args(argv)

    if args.verify_static:
        verify_static_tables()
        return 0

    if args.trace_file:
        data = Path(args.trace_file).read_bytes()
    elif args.fetch:
        with urlopen(TRACELAB_URL, timeout=60) as response:
            data = response.read()
    else:
        parser.print_help(sys.stderr)
        return 2

    result = extract_from_bytes(data)
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(f"TraceLab v0.0.2 verified: bytes={result['bytes']} sha256={result['sha256']}")
        print(f"sessions={result['sessions']} read_sessions={result['read_sessions']} stats={result['stats']}")
        print(f"TraceLab_1_to_15 = {result['widths_1_to_15']}")
        print(
            f"pure_read_rounds={result['pure_read_rounds']} "
            f"pure_read_calls={result['pure_read_calls']} "
            f"waves(W=1,2,4)=({result['waves_w1']}, {result['waves_w2']}, {result['waves_w4']})"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
