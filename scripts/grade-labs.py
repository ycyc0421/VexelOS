#!/usr/bin/env python3
"""Fine-grained 5-lab teaching kit auto-grader & solution verifier for VexelOS (Python 3 stdlib only).

Supports:
  --list                  List all 5 labs, anchors, HUD panels, and checkpoint point breakdown (500 pts)
  --prepare labN          Apply labs/labN_*/exercise.patch to start a student exercise
  --restore labN          Reverse labs/labN_*/exercise.patch back to reference solution
  --verify-exercises      Validate all 5 exercise.patch files cleanly via `git apply --check`
  --lab <1..5|all>        Grade a single lab (100 pts) or all 5 labs (500 pts, default: all)
  --arch <x86_64|riscv64> Target architecture to grade (default: x86_64)
  --json <file>           Write structured per-checkpoint grading JSON report
  --check-solutions       Run isolated /tmp proof: Ref 500/500 PASS + 5/5 stubbed patches deterministic FAIL
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
EXPECTED_EXIT_CODE_X86_64 = 33  # isa-debug-exit: (0x10 << 1) | 1
EXPECTED_EXIT_CODE_RISCV64 = 0  # sifive_test PASS (0x5555 -> exit 0)

LABS: list[dict[str, Any]] = [
    {
        "id": "lab1",
        "num": 1,
        "title": "Dual-Arch Huge-Page 2M->4K CoW Split",
        "dir": "labs/lab1_dual_arch_hugepage_cow",
        "patch": "labs/lab1_dual_arch_hugepage_cow/exercise.patch",
        "hud": "F2 (x86_64 4-level CR2 / RV64 Sv39 scause+stval)",
        "anchors": [
            "kernel/src/mm/address_space.rs",
            "kernel/src/mm/vmm/x86_64/fault.rs",
            "kernel/src/mm/vmm/sv39/fault.rs",
        ],
        "panic_markers": (
            "TODO(Lab 1",
            "address_space.rs",
            "fault.rs",
            "split_user_2m",
            "HugePage",
            "2M->4K",
            "cow_2m",
            "template",
            "AGENT_DEMO",
            "ABLATION_G3",
        ),
        "hint": "Check quota pre-charge & rollback in AddressSpace::split_cow_2m_with_quota (address_space.rs) and 2M->512x4K leaf PTE split + TLB shootdown in split_user_2m_in_locked (vmm/x86_64/fault.rs & vmm/sv39/fault.rs).",
        "max_score": 100,
    },
    {
        "id": "lab2",
        "num": 2,
        "title": "Domain CPU Accounting, Stride+EEVDF & PIP",
        "dir": "labs/lab2_domain_cpu_sched",
        "patch": "labs/lab2_domain_cpu_sched/exercise.patch",
        "hud": "F3 (Domain CPU share & PIP Gantt)",
        "anchors": [
            "kernel/src/sched/eevdf.rs",
            "kernel/src/sched/pip.rs",
        ],
        "panic_markers": (
            "TODO(Lab 2",
            "eevdf.rs",
            "pip.rs",
            "rt_mutex.rs",
            "sched_demo.rs",
            "smp_sched.rs",
            "domain_cpu_sched",
            "Mars Pathfinder",
            "PIP",
            "RtMutex",
            "Deadlock",
            "deadlock cycle",
            "pip_inherits",
            "A1/B8",
            "settle_domain_runtime",
            "pick_next_domain",
            "wakeup pass clamp",
            "same-timestamp",
            "backward clock",
        ),
        "hint": "Check settle_domain_runtime_ex / pick_next_domain in kernel/src/sched/eevdf.rs and cycle detection + transitive PIP propagation in kernel/src/sched/pip.rs.",
        "max_score": 100,
    },
    {
        "id": "lab3",
        "num": 3,
        "title": "ext4 + JBD2 WAL Crash Recovery",
        "dir": "labs/lab3_ext4_jbd2_recovery",
        "patch": "labs/lab3_ext4_jbd2_recovery/exercise.patch",
        "hud": "F4 (Storage, Page Cache & JBD2)",
        "anchors": ["kernel/src/fs/ext4/jbd2.rs"],
        "panic_markers": (
            "TODO(Lab 3)",
            "jbd2.rs",
            "JBD2",
            "TxGuard",
            "replay_journal",
            "ext4 JBD2",
            "BENCH-CRASH",
        ),
        "hint": "Check Pass 2 committed-transaction replay, revoke dominance (seq_le), and JBD2_FLAG_ESCAPE un-escaping in Ext4Inner::replay_journal (kernel/src/fs/ext4/jbd2.rs).",
        "max_score": 100,
    },
    {
        "id": "lab4",
        "num": 4,
        "title": "Workspace CAS, Fence & History Page Cache",
        "dir": "labs/lab4_workspace_cache",
        "patch": "labs/lab4_workspace_cache/exercise.patch",
        "hud": "F4 (Workspace CAS & Security Audit)",
        "anchors": [
            "kernel/src/fs/workspace/cas.rs",
            "kernel/src/fs/workspace/policy.rs",
            "kernel/src/fs/workspace/history.rs",
        ],
        "panic_markers": (
            "TODO(Lab 4",
            "workspace",
            "cas.rs",
            "policy.rs",
            "history.rs",
            "secret_deny",
            "dedup",
            "CONTRACT_DEMO",
            "history cache",
            "steady-state writes",
        ),
        "hint": "Check SHA-256 dedup in kernel/src/fs/workspace/cas.rs, secret path classification in policy.rs, and CommitHistory cache lookup/sync (unique_cas_pages/commit/fork_prefix/rewind) in history.rs.",
        "max_score": 100,
    },
    {
        "id": "lab5",
        "num": 5,
        "title": "Hierarchical Quota Rollback & Shared Domain Env",
        "dir": "labs/lab5_domain_mem_quota",
        "patch": "labs/lab5_domain_mem_quota/exercise.patch",
        "hud": "F1 (Logical vs Physical Memory Accounting)",
        "anchors": [
            "kernel/src/mm/address_space.rs",
            "kernel/src/agent/domain.rs",
        ],
        "panic_markers": (
            "TODO(Lab 5",
            "mem_perf_audit",
            "rollback",
            "roll back",
            "parent limit",
            "Session=8",
            "SlotsFull",
            "write lease",
            "DomainCreateTx",
            "elf_cache",
            "bench_concurrent",
            "common-parent",
            "exceed new account quota",
            "contracts_tty.rs",
        ),
        "hint": "Check atomic CAS quota enforcement and parent-reject rollback in SandboxMemAccount::{try_charge_self_only, try_charge_common_inner} (address_space.rs) and reverse-order unwind in DomainCreateTx::drop (domain.rs).",
        "max_score": 100,
    },
]

OVMF_CANDIDATES = [
    "/usr/share/OVMF/OVMF_CODE_4M.fd",
    "/usr/share/OVMF/OVMF_CODE.fd",
    "/usr/share/edk2/x64/OVMF_CODE.4m.fd",
    "/usr/share/edk2/ovmf/OVMF_CODE.fd",
    "/usr/share/ovmf/OVMF.fd",
    "/usr/share/qemu/OVMF.fd",
]

RV64_EDK2_CANDIDATES = [
    "/usr/share/qemu-efi-riscv64/RISCV_VIRT_CODE.fd",
    "/usr/share/edk2/riscv64/RISCV_VIRT_CODE.fd",
    "/usr/share/OVMF/RISCV_VIRT_CODE.fd",
]


def find_lab(lab_id: str) -> dict[str, Any]:
    norm = lab_id.strip().lower()
    for lab in LABS:
        if norm in (lab["id"], str(lab["num"])):
            return lab
    raise SystemExit(f"ERROR: Unknown lab '{lab_id}' (expected lab1..lab5 or 1..5)")


def resolve_selected_labs(lab_arg: str) -> list[dict[str, Any]]:
    norm = lab_arg.strip().lower()
    if norm == "all":
        return list(LABS)
    return [find_lab(norm)]


def find_first_readable(candidates: list[str]) -> str | None:
    for p in candidates:
        if os.path.isfile(p) and os.access(p, os.R_OK):
            return p
    return None


def cmd_list() -> int:
    print("VexelOS Teaching Labs (5 x 100 = 500 points, normalized to 100.0%):")
    for lab in LABS:
        anchors = ", ".join(lab["anchors"])
        print(f"  {lab['id']}  {lab['title']} ({lab['max_score']} pts)")
        print(f"        Guide  : {lab['dir']}/README.md")
        print(f"        Patch  : {lab['patch']}")
        print(f"        Anchors: {anchors}")
        print(f"        HUD    : {lab['hud']}")
    return 0


def find_active_todo_stubs(repo_root: pathlib.Path) -> list[tuple[str, list[str]]]:
    """Scan kernel/src for any active TODO(Lab ...) exercise markers before preparing a lab."""
    kernel_src = repo_root / "kernel" / "src"
    if not kernel_src.is_dir():
        return []
    hits: list[tuple[str, list[str]]] = []
    marker_re = re.compile(r"TODO\(Lab\s+[1-5][A-Za-z]?\)")
    for rs_path in sorted(kernel_src.rglob("*.rs")):
        try:
            text = rs_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        found = sorted(set(marker_re.findall(text)))
        if found:
            rel = str(rs_path.relative_to(repo_root))
            hits.append((rel, found))
    return hits


def cmd_prepare(lab_id: str, repo_root: pathlib.Path = REPO_ROOT) -> int:
    lab = find_lab(lab_id)
    patch_file = repo_root / lab["patch"]
    if not patch_file.is_file():
        print(f"ERROR: Patch not found: {patch_file}", file=sys.stderr)
        return 1
    existing_stubs = find_active_todo_stubs(repo_root)
    if existing_stubs:
        print(
            f"ERROR: Refusing to prepare {lab['id']} because kernel/src already contains active exercise stub(s):",
            file=sys.stderr,
        )
        for rel, markers in existing_stubs:
            print(f"  - {rel}: {', '.join(markers)}", file=sys.stderr)
        print(
            "Hint: Restore the previous lab first via `python3 scripts/grade-labs.py --restore <lab>` "
            "or `git checkout -- kernel/src` to avoid stacking multiple exercise patches.",
            file=sys.stderr,
        )
        return 1
    chk = subprocess.run(
        ["git", "apply", "--check", str(patch_file)],
        cwd=repo_root,
        capture_output=True,
        text=True,
    )
    if chk.returncode != 0:
        print(
            f"ERROR: Cannot apply {lab['patch']} cleanly (already prepared or modified?):\n{chk.stderr.strip()}",
            file=sys.stderr,
        )
        return 1
    subprocess.run(["git", "apply", str(patch_file)], cwd=repo_root, check=True)
    print(f"[prepare] Applied {lab['patch']} ({lab['title']}).")
    print(f"          Edit {', '.join(lab['anchors'])}, then run: make iso-smoke && python3 scripts/grade-labs.py --lab {lab['num']} --no-build")
    return 0


def cmd_restore(lab_id: str, repo_root: pathlib.Path = REPO_ROOT) -> int:
    lab = find_lab(lab_id)
    patch_file = repo_root / lab["patch"]
    if not patch_file.is_file():
        print(f"ERROR: Patch not found: {patch_file}", file=sys.stderr)
        return 1
    chk = subprocess.run(
        ["git", "apply", "-R", "--check", str(patch_file)],
        cwd=repo_root,
        capture_output=True,
        text=True,
    )
    if chk.returncode != 0:
        anchors_cmd = " ".join(lab["anchors"])
        print(
            f"ERROR: Cannot reverse {lab['patch']} cleanly (likely because you edited the TODO lines):\n"
            f"{chk.stderr.strip()}\n"
            f"Hint: To discard your local edits and restore the reference solution, run:\n"
            f"      git checkout -- {anchors_cmd}",
            file=sys.stderr,
        )
        return 1
    subprocess.run(["git", "apply", "-R", str(patch_file)], cwd=repo_root, check=True)
    print(f"[restore] Restored {lab['patch']} ({lab['title']}).")
    return 0


def cmd_verify_exercises(repo_root: pathlib.Path = REPO_ROOT) -> int:
    ok = True
    for lab in LABS:
        patch_file = repo_root / lab["patch"]
        readme_file = repo_root / lab["dir"] / "README.md"
        if not readme_file.is_file():
            print(f"[FAIL] {lab['id']}: missing {readme_file}", file=sys.stderr)
            ok = False
            continue
        if not patch_file.is_file():
            print(f"[FAIL] {lab['id']}: missing {patch_file}", file=sys.stderr)
            ok = False
            continue
        missing_anchors = [a for a in lab["anchors"] if not (repo_root / a).is_file()]
        if missing_anchors:
            print(f"[FAIL] {lab['id']}: missing anchor file(s): {', '.join(missing_anchors)}", file=sys.stderr)
            ok = False
            continue
        patch_text = patch_file.read_text(encoding="utf-8", errors="replace")
        patched_files = re.findall(r"^diff --git a/(\S+) b/(\S+)$", patch_text, flags=re.MULTILINE)
        patched_set = {a for a, _ in patched_files}
        if patched_set != set(lab["anchors"]):
            print(
                f"[FAIL] {lab['id']}: patch target mismatch (patch={sorted(patched_set)}, expected={sorted(lab['anchors'])})",
                file=sys.stderr,
            )
            ok = False
            continue
        todo_tag = f"TODO(Lab {lab['num']}"
        if todo_tag not in patch_text:
            print(f"[FAIL] {lab['id']}: patch missing '{todo_tag}' stub marker", file=sys.stderr)
            ok = False
            continue
        chk = subprocess.run(
            ["git", "apply", "--check", str(patch_file)],
            cwd=repo_root,
            capture_output=True,
            text=True,
        )
        if chk.returncode != 0:
            print(
                f"[FAIL] {lab['id']}: git apply --check failed for {lab['patch']}:\n{chk.stderr.strip()}",
                file=sys.stderr,
            )
            ok = False
        else:
            print(f"[PASS] {lab['id']}: {lab['patch']} applies cleanly (README + anchors + {todo_tag} verified)")
    if not ok:
        return 1
    print(f"PASS: All {len(LABS)}/{len(LABS)} teaching exercise patches verified cleanly.")
    return 0


def latest_source_mtime(repo_root: pathlib.Path = REPO_ROOT) -> float:
    latest = 0.0
    for rel_file in ("Cargo.toml", "Cargo.lock", "Makefile", "scripts/build-iso.sh", "scripts/build-iso-rv64.sh"):
        p = repo_root / rel_file
        if p.is_file():
            latest = max(latest, p.stat().st_mtime)
    for rel_dir in ("kernel", "user", "boot"):
        root = repo_root / rel_dir
        if not root.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in ("target", ".git")]
            for fname in filenames:
                fpath = os.path.join(dirpath, fname)
                try:
                    latest = max(latest, os.stat(fpath).st_mtime)
                except OSError:
                    pass
    return latest


def iso_needs_rebuild(iso_path: pathlib.Path, do_build: bool, no_build: bool, repo_root: pathlib.Path = REPO_ROOT) -> bool:
    if no_build:
        return False
    if do_build or not iso_path.is_file():
        return True
    return latest_source_mtime(repo_root) >= iso_path.stat().st_mtime


def rebuild_smoke_iso(arch: str, repo_root: pathlib.Path = REPO_ROOT) -> int:
    print(f"==> [grade] Rebuilding {arch} smoke ISO (missing, --build, or workspace sources newer than ISO)...")
    script = "scripts/build-iso-rv64.sh" if arch == "riscv64" else "scripts/build-iso.sh"
    make_target = "iso-smoke-rv64" if arch == "riscv64" else "iso-smoke"
    if os.path.exists("/.dockerenv") and shutil.which("cargo"):
        res = subprocess.run(["bash", script, "--mode", "smoke"], cwd=repo_root)
    else:
        res = subprocess.run(["make", make_target], cwd=repo_root)
    if res.returncode != 0:
        print(f"ERROR: {arch} smoke ISO build failed with exit code {res.returncode}", file=sys.stderr)
    return res.returncode


def parse_kv(line: str) -> dict[str, str]:
    return {m.group(1): m.group(2) for m in re.finditer(r"([A-Za-z0-9_]+)=([^\s,\)]+)", line)}


def parse_int(kv: dict[str, str], key: str, default: int = -1) -> int:
    raw = kv.get(key)
    if raw is None:
        return default
    raw = raw.lstrip("+")
    try:
        return int(raw)
    except ValueError:
        return default


def make_checkpoint(
    cid: str,
    name: str,
    max_points: int,
    passed: bool,
    missing: bool,
    expected: str,
    observed: str,
    hint: str,
    early_abort: bool,
    panic_implicates: bool,
) -> dict[str, Any]:
    if passed:
        status = "PASS"
        points = max_points
    elif missing and early_abort and not panic_implicates:
        status = "BLOCKED"
        points = 0
    else:
        status = "FAIL"
        points = 0
    return {
        "id": cid,
        "name": name,
        "points": points,
        "max_points": max_points,
        "status": status,
        "expected": expected,
        "observed": observed,
        "hint": hint,
    }


def evaluate_log(
    log_text: str,
    qemu_rc: int,
    e2fsck_rc: int | None,
    arch: str,
    selected_labs: list[dict[str, Any]],
) -> dict[str, Any]:
    lines = [l.rstrip("\r\n") for l in log_text.splitlines()]
    expected_exit = EXPECTED_EXIT_CODE_RISCV64 if arch == "riscv64" else EXPECTED_EXIT_CODE_X86_64

    def find_line(needle: str) -> str | None:
        for l in lines:
            if needle in l:
                return l
        return None

    def is_interleaved(needle: str, haystack: str, max_gap: int = 4) -> bool:
        if not needle:
            return False
        pat = (f".{{0,{max_gap}}}").join(re.escape(ch) for ch in needle)
        return re.search(pat, haystack) is not None

    panic_lines: list[str] = []
    for idx, l in enumerate(lines):
        if (
            "KERNEL PANIC" in l
            or "panicked at" in l
            or "TODO(Lab" in l
            or "FATAL RV64 EXCEPTION" in l
            or "FATAL SV39 PAGE FAULT" in l
            or "assertion failed:" in l
            or "assertion `left == right` failed" in l
        ):
            panic_lines.append(l)
            # Capture the panic message lines immediately following a Rust panic location header
            if "KERNEL PANIC" in l or "panicked at" in l:
                for nxt in lines[idx + 1 : idx + 3]:
                    if nxt.strip() and nxt not in panic_lines:
                        panic_lines.append(nxt)
    # Multi-core simultaneous panics can interleave bytes on unlocked COM1 (`[[VeVexxeellOOSS]]...`).
    # When QEMU exits abnormally without an unbroken panic header, recover interleaved panic tail lines.
    smp_interleaved_panic = False
    if qemu_rc != expected_exit and not panic_lines:
        tail_nonempty = [l for l in lines if l.strip()][-10:]
        if any(is_interleaved("KERNEL PANIC", l) or is_interleaved("panicked at", l) for l in tail_nonempty):
            smp_interleaved_panic = True
            panic_lines.extend(tail_nonempty)
    panic_blob = "\n".join(panic_lines)
    early_abort = (qemu_rc != expected_exit) or bool(panic_lines)

    def implicates(lab: dict[str, Any]) -> bool:
        if any(tok in panic_blob for tok in lab["panic_markers"]):
            return True
        if smp_interleaved_panic:
            return any(
                len(tok) >= 6 and any(is_interleaved(tok, l) for l in panic_lines)
                for tok in lab["panic_markers"]
            )
        return False

    demo_line = find_line("[BENCH][AGENT_DEMO]")
    demo_kv = parse_kv(demo_line) if demo_line else {}
    bench_end_line = find_line("[BENCH][END]")
    bench_end_kv = parse_kv(bench_end_line) if bench_end_line else {}
    bench_end_ok = bench_end_line is not None and bench_end_kv.get("status") == "ok"
    g1_line = find_line("[BENCH][ABLATION_G1]")
    g1_kv = parse_kv(g1_line) if g1_line else {}
    g3_line = find_line("[BENCH][ABLATION_G3]")
    g3_kv = parse_kv(g3_line) if g3_line else {}
    crash_line = find_line("[BENCH-CRASH] ext4 JBD2 WAL Power-Loss Fault Injection:")
    crash_kv = parse_kv(crash_line) if crash_line else {}
    l2_det_line = find_line("[LAB_CHK][L2_DET]")
    l2_det_kv = parse_kv(l2_det_line) if l2_det_line else {}
    l2_acct_line = find_line("[LAB_CHK][L2_ACCT]")
    l2_acct_kv = parse_kv(l2_acct_line) if l2_acct_line else {}
    l2_live_line = find_line("[LAB_CHK][L2_LIVE]")
    l2_live_kv = parse_kv(l2_live_line) if l2_live_line else {}
    l4_hist_line = find_line("[LAB_CHK][L4_HIST_CACHE]")
    l4_hist_kv = parse_kv(l4_hist_line) if l4_hist_line else {}
    l5_quota_line = find_line("[LAB_CHK][L5_QUOTA]")
    l5_quota_kv = parse_kv(l5_quota_line) if l5_quota_line else {}
    l5_dom_line = find_line("[LAB_CHK][L5_DOM_TX]")
    l5_dom_kv = parse_kv(l5_dom_line) if l5_dom_line else {}
    l5_elf_line = find_line("[LAB_CHK][L5_ELF_SHARE]")
    l5_elf_kv = parse_kv(l5_elf_line) if l5_elf_line else {}

    selected_nums = {lab["num"] for lab in selected_labs}
    lab_reports: list[dict[str, Any]] = []

    # ------------------------------------------------------------------
    # Lab 1: Cross-Arch Huge-Page 2M->4K CoW Split (5 x 20 = 100 pts)
    # ------------------------------------------------------------------
    if 1 in selected_nums:
        lab = LABS[0]
        imp = implicates(lab)
        cps = []

        hp_line = find_line("[PASS] HugePage 2M->4K Split:")
        cps.append(make_checkpoint(
            "L1.1", "2 MiB huge-page mapping & online split primitive", 20,
            passed=hp_line is not None and "full reclaim" in hp_line,
            missing=hp_line is None,
            expected="[PASS] HugePage 2M->4K Split: ... full reclaim",
            observed=hp_line.strip() if hp_line else "<missing marker>",
            hint="Verify vmm::split_2m_to_4k in boot_mm selftest (mm/vmm).",
            early_abort=early_abort, panic_implicates=imp,
        ))

        cow_splits = parse_int(demo_kv, "cow_2m_splits", 0)
        cps.append(make_checkpoint(
            "L1.2", "Write-protection #PF triggers 2M->4K online CoW split", 20,
            passed=demo_line is not None and cow_splits >= 1,
            missing=demo_line is None,
            expected="[BENCH][AGENT_DEMO] cow_2m_splits >= 1",
            observed=f"cow_2m_splits={demo_kv.get('cow_2m_splits', '<missing>')}" if demo_line else "<missing AGENT_DEMO>",
            hint=lab["hint"],
            early_abort=early_abort, panic_implicates=imp,
        ))

        tpl_p = parse_int(g3_kv, "tpl_pages", 999999)
        priv_p = parse_int(g3_kv, "priv_pages", 0)
        parent_ok = g3_kv.get("parent_alive") == "true"
        cps.append(make_checkpoint(
            "L1.3", "Sibling worker CoW isolation & shared 2M frame savings", 20,
            passed=g3_line is not None and tpl_p < priv_p and parent_ok,
            missing=g3_line is None,
            expected="ABLATION_G3: tpl_pages < priv_pages and parent_alive=true",
            observed=f"tpl_pages={g3_kv.get('tpl_pages')} priv_pages={g3_kv.get('priv_pages')} parent_alive={g3_kv.get('parent_alive')}" if g3_line else "<missing ABLATION_G3>",
            hint="Ensure 2M shared template splits cleanly into 512x4K RO PTEs without duplicating untouched pages.",
            early_abort=early_abort, panic_implicates=imp,
        ))

        quota_ok = g3_kv.get("unified_quota_ok") == "true"
        q_deny = parse_int(demo_kv, "quota_deny", 0)
        cps.append(make_checkpoint(
            "L1.4", "Quota pre-charge & error rollback conservation", 20,
            passed=g3_line is not None and demo_line is not None and quota_ok and q_deny >= 1,
            missing=(g3_line is None or demo_line is None),
            expected="ABLATION_G3 unified_quota_ok=true & AGENT_DEMO quota_deny>=1",
            observed=f"unified_quota_ok={g3_kv.get('unified_quota_ok')} quota_deny={demo_kv.get('quota_deny')}",
            hint="Pre-charge via self.mem_account.try_charge_vm_from_pf(1) before split and call release_vm(1) on every error path.",
            early_abort=early_abort, panic_implicates=imp,
        ))

        leaked_g3 = parse_int(g3_kv, "leaked_pages", -1)
        b_leak = parse_int(demo_kv, "buddy_leaked", -1)
        s_leak = parse_int(demo_kv, "slub_leaked", -1)
        cps.append(make_checkpoint(
            "L1.5", "Zero Buddy/SLUB frame leak after teardown", 20,
            passed=(
                g3_line is not None
                and demo_line is not None
                and bench_end_ok
                and cow_splits >= 1
                and leaked_g3 == 0
                and b_leak == 0
                and s_leak == 0
            ),
            missing=(g3_line is None or demo_line is None or bench_end_line is None),
            expected="[BENCH][END] status=ok, cow_2m_splits>=1, leaked_pages=0, buddy_leaked=0, slub_leaked=0",
            observed=(
                f"bench_status={bench_end_kv.get('status', '<missing>')} cow_2m_splits={cow_splits} "
                f"leaked_pages={g3_kv.get('leaked_pages')} buddy_leaked={demo_kv.get('buddy_leaked')} slub_leaked={demo_kv.get('slub_leaked')}"
            ),
            hint="Ensure 2M->4K CoW split succeeds ([BENCH][END] status=ok, cow_2m_splits>=1) and all split page-table/4K frames are reclaimed on AddressSpace::drop.",
            early_abort=early_abort, panic_implicates=imp,
        ))
        lab_reports.append(_summarize_lab(lab, cps))

    # ------------------------------------------------------------------
    # Lab 2: Domain CPU Accounting, Stride+EEVDF & PIP (20+20+20+15+15+10)
    # ------------------------------------------------------------------
    if 2 in selected_nums:
        lab = LABS[1]
        imp = implicates(lab)
        cps = []

        sleep_rt = parse_int(l2_acct_kv, "sleep_rt", -1)
        sleep_wall = parse_int(l2_acct_kv, "sleep_wall", 0)
        abi_rt = parse_int(l2_acct_kv, "abi_rt", 0)
        frozen_ok = l2_acct_kv.get("frozen") == "true"
        gen_ok = l2_acct_kv.get("gen_bump") == "ok"
        cps.append(make_checkpoint(
            "L2.1", "Real on-CPU domain accounting & generation isolation", 20,
            passed=l2_acct_line is not None and sleep_rt >= 0 and sleep_rt < sleep_wall and abi_rt > 0 and frozen_ok and gen_ok,
            missing=l2_acct_line is None,
            expected="sleep_rt < sleep_wall, abi_rt > 0, frozen=true, gen_bump=ok",
            observed=f"sleep_rt={sleep_rt} sleep_wall={sleep_wall} abi_rt={abi_rt} frozen={l2_acct_kv.get('frozen')} gen_bump={l2_acct_kv.get('gen_bump')}" if l2_acct_line else "<missing L2_ACCT>",
            hint="Check settle_domain_runtime_ex in kernel/src/sched/eevdf.rs to credit only on-CPU delta cycles into slot.runtime_cycles.",
            early_abort=early_abort, panic_implicates=imp,
        ))

        eq_a = parse_int(l2_det_kv, "eq_a", -1)
        eq_b = parse_int(l2_det_kv, "eq_b", -1)
        flat_x10 = parse_int(l2_live_kv, "flat_a_x10", -1)
        hier_x10 = parse_int(l2_live_kv, "hier_a_x10", -1)
        cps.append(make_checkpoint(
            "L2.2", "Single-core equal-weight A1/B8 fairness (det 100/100 + live)", 20,
            passed=l2_det_line is not None and l2_live_line is not None and eq_a == 100 and eq_b == 100 and 380 <= hier_x10 <= 620 and hier_x10 > flat_x10 + 150,
            missing=(l2_det_line is None or l2_live_line is None),
            expected="eq_a=100, eq_b=100, hier_a_x10 in [380,620], hier_a_x10 > flat_a_x10 + 150",
            observed=f"eq={eq_a}/{eq_b} flat_x10={flat_x10} hier_x10={hier_x10}",
            hint="Check pick_next_domain in kernel/src/sched/eevdf.rs to select minimum effective_pass().",
            early_abort=early_abort, panic_implicates=imp,
        ))

        w13_a = parse_int(l2_det_kv, "w13_a", -1)
        w13_b = parse_int(l2_det_kv, "w13_b", -1)
        cps.append(make_checkpoint(
            "L2.3", "1:3 fixed domain weight ratio (det 50/150)", 20,
            passed=l2_det_line is not None and w13_a == 50 and w13_b == 150,
            missing=l2_det_line is None,
            expected="w13_a=50, w13_b=150",
            observed=f"w13={w13_a}/{w13_b}" if l2_det_line else "<missing L2_DET>",
            hint="Advance slot.pass/pass_rem via calc_stride_pass_delta(delta, slot.weight, slot.pass_rem).",
            early_abort=early_abort, panic_implicates=imp,
        ))

        swapped_ok = l2_det_kv.get("swapped_tid") == "ok"
        b8_fair_ok = l2_det_kv.get("b8_fair") == "ok"
        cps.append(make_checkpoint(
            "L2.4", "Fork share invariance & intra-domain 8-worker EEVDF fairness", 15,
            passed=l2_det_line is not None and swapped_ok and b8_fair_ok,
            missing=l2_det_line is None,
            expected="swapped_tid=ok, b8_fair=ok",
            observed=f"swapped_tid={l2_det_kv.get('swapped_tid')} b8_fair={l2_det_kv.get('b8_fair')}" if l2_det_line else "<missing L2_DET>",
            hint="Ensure tie-breaking uses (effective_pass, pass, idx) and does not bias by TID or task count.",
            early_abort=early_abort, panic_implicates=imp,
        ))

        blk_ok = (
            parse_int(l2_det_kv, "blk10_a", -1) == 10
            and parse_int(l2_det_kv, "blk10_b", -1) == 0
            and parse_int(l2_det_kv, "post_wake_a", -1) == 10
            and parse_int(l2_det_kv, "post_wake_b", -1) == 10
            and parse_int(l2_det_kv, "same_tsc_dup", -1) == 0
            and l2_det_kv.get("back_clk") == "anom"
        )
        cps.append(make_checkpoint(
            "L2.5", "Blocked borrowing, wakeup clamp, same-TSC dedup & clock anomaly", 15,
            passed=l2_det_line is not None and blk_ok,
            missing=l2_det_line is None,
            expected="blk10=10/0, post_wake=10/10, same_tsc_dup=0, back_clk=anom",
            observed=f"blk10={l2_det_kv.get('blk10_a')}/{l2_det_kv.get('blk10_b')} post_wake={l2_det_kv.get('post_wake_a')}/{l2_det_kv.get('post_wake_b')} same_tsc_dup={l2_det_kv.get('same_tsc_dup')} back_clk={l2_det_kv.get('back_clk')}" if l2_det_line else "<missing L2_DET>",
            hint="Update *last_tsc = now_tsc unconditionally and increment slot.clock_anomalies when now_tsc < *last_tsc.",
            early_abort=early_abort, panic_implicates=imp,
        ))

        mp_pip = find_line("[PASS] Mars Pathfinder PIP:")
        dyn_pip = find_line("[PASS] Dynamic PIP Rebuild & Defer:")
        pip_boosts = parse_int(l2_live_kv, "pip_boosts", 0)
        l2_zero = l2_live_kv.get("zero_leak") == "ok"
        cps.append(make_checkpoint(
            "L2.6", "Cross-domain RtMutex PIP inheritance, restore & zero leak", 10,
            passed=mp_pip is not None and dyn_pip is not None and l2_live_line is not None and pip_boosts >= 1 and l2_zero,
            missing=(mp_pip is None or dyn_pip is None or l2_live_line is None),
            expected="Mars Pathfinder PIP PASS + Dynamic PIP PASS + pip_boosts>=1 + zero_leak=ok",
            observed=f"mars_pip={'ok' if mp_pip else 'miss'} dyn_pip={'ok' if dyn_pip else 'miss'} pip_boosts={pip_boosts} zero_leak={l2_live_kv.get('zero_leak')}",
            hint="Check wait-for cycle detection, transitive PIP propagation, and fixed-point rebuild in kernel/src/sched/pip.rs.",
            early_abort=early_abort, panic_implicates=imp,
        ))
        lab_reports.append(_summarize_lab(lab, cps))

    # ------------------------------------------------------------------
    # Lab 3: ext4 + JBD2 WAL Crash Recovery (5 x 20 = 100 pts)
    # ------------------------------------------------------------------
    if 3 in selected_nums:
        lab = LABS[2]
        imp = implicates(lab)
        cps = []

        jbd_rec = find_line("[PASS] ext4 JBD2 Recovery:")
        cps.append(make_checkpoint(
            "L3.1", "JBD2 journal recognition & mount-time recovery", 20,
            passed=jbd_rec is not None,
            missing=jbd_rec is None,
            expected="[PASS] ext4 JBD2 Recovery:",
            observed=jbd_rec.strip() if jbd_rec else "<missing marker>",
            hint=lab["hint"],
            early_abort=early_abort, panic_implicates=imp,
        ))

        tx_guard = find_line("[PASS] ext4 TxGuard & Checkpoint Safety:")
        cps.append(make_checkpoint(
            "L3.2", "TxGuard transaction protection & checkpoint safety", 20,
            passed=tx_guard is not None,
            missing=tx_guard is None,
            expected="[PASS] ext4 TxGuard & Checkpoint Safety:",
            observed=tx_guard.strip() if tx_guard else "<missing marker>",
            hint="Ensure Pass 2 replays committed blocks through page_cache::write_block and updates replayed_blks.",
            early_abort=early_abort, panic_implicates=imp,
        ))

        c_pts = parse_int(crash_kv, "crash_points", 0)
        c_corr = parse_int(crash_kv, "corruptions", -1)
        cps.append(make_checkpoint(
            "L3.3", "65-scenario power-loss & torn-sector fault injection (0 corruptions)", 20,
            passed=crash_line is not None and c_pts == 65 and c_corr == 0,
            missing=crash_line is None,
            expected="crash_points=65, corruptions=0",
            observed=f"crash_points={crash_kv.get('crash_points')} corruptions={crash_kv.get('corruptions')}" if crash_line else "<missing BENCH-CRASH>",
            hint=lab["hint"],
            early_abort=early_abort, panic_implicates=imp,
        ))

        cps.append(make_checkpoint(
            "L3.4", "Host external e2fsck -fn == 0 integrity verification", 20,
            passed=(e2fsck_rc == 0) and not early_abort,
            missing=(e2fsck_rc is None or (e2fsck_rc == 0 and early_abort)),
            expected="e2fsck -fn exit code == 0 (after clean QEMU boot)",
            observed=f"e2fsck_rc={e2fsck_rc}, qemu_rc={qemu_rc}",
            hint="Verify JBD2 clears EXT4_INCOMPAT_RECOVER cleanly and leaves ext4 metadata consistent on disk.",
            early_abort=early_abort, panic_implicates=imp,
        ))

        replays = parse_int(crash_kv, "jbd2_replays", 0)
        rollbacks = parse_int(crash_kv, "torn_rollbacks", 0)
        c_zero = crash_kv.get("zero_leak") == "ok"
        cps.append(make_checkpoint(
            "L3.5", "Committed transaction replay & torn-transaction rollback", 20,
            passed=crash_line is not None and replays >= 1 and rollbacks >= 1 and c_zero,
            missing=crash_line is None,
            expected="jbd2_replays>=1, torn_rollbacks>=1, zero_leak=ok",
            observed=f"jbd2_replays={crash_kv.get('jbd2_replays')} torn_rollbacks={crash_kv.get('torn_rollbacks')} zero_leak={crash_kv.get('zero_leak')}" if crash_line else "<missing BENCH-CRASH>",
            hint="Check revoke_map dominance (seq_le) and JBD2_FLAG_ESCAPE magic restoration in replay_journal.",
            early_abort=early_abort, panic_implicates=imp,
        ))
        lab_reports.append(_summarize_lab(lab, cps))

    # ------------------------------------------------------------------
    # Lab 4: Workspace CAS, Fence & History Cache (5 x 20 = 100 pts)
    # ------------------------------------------------------------------
    if 4 in selected_nums:
        lab = LABS[3]
        imp = implicates(lab)
        cps = []

        ws_line = find_line("[PASS] Workspace 4-Layer Engine")
        m_hits = re.search(r"dedup_hits=\+(\d+)", ws_line) if ws_line else None
        dedup_hits = int(m_hits.group(1)) if m_hits else 0
        cas_saved = parse_int(g1_kv, "lfs_cas_saved", 0)
        lfs_wb = parse_int(g1_kv, "lfs_wb", -1)
        l41_explicit_fail = (ws_line is not None and dedup_hits < 1) or (
            g1_line is not None and (cas_saved < 1 or lfs_wb != 0)
        )
        cps.append(make_checkpoint(
            "L4.1", "Whole-file SHA-256 CAS deduplication & zero writeback", 20,
            passed=ws_line is not None and g1_line is not None and dedup_hits >= 1 and cas_saved >= 1 and lfs_wb == 0,
            missing=(not l41_explicit_fail and (ws_line is None or g1_line is None)),
            expected="dedup_hits>=+1, lfs_cas_saved>=1, lfs_wb=0",
            observed=f"dedup_hits=+{dedup_hits} lfs_cas_saved={g1_kv.get('lfs_cas_saved')} lfs_wb={g1_kv.get('lfs_wb')}",
            hint="Check SHA-256 lookup & refcount bump in put_write_buffer (kernel/src/fs/workspace/cas.rs).",
            early_abort=early_abort, panic_implicates=imp,
        ))

        sec_deny = parse_int(demo_kv, "secret_deny", 0)
        cd_pass = find_line("CONTRACT_DEMO PASS")
        l42_explicit_fail = demo_line is not None and sec_deny < 1
        cps.append(make_checkpoint(
            "L4.2", "Sensitive credential path security fence interception", 20,
            passed=demo_line is not None and cd_pass is not None and sec_deny >= 1,
            missing=(not l42_explicit_fail and (demo_line is None or cd_pass is None)),
            expected="AGENT_DEMO secret_deny>=1 & CONTRACT_DEMO PASS",
            observed=f"secret_deny={demo_kv.get('secret_deny')} contract_demo={'PASS' if cd_pass else 'missing'}",
            hint="Check Secret segment classification in is_secret_segment (kernel/src/fs/workspace/policy.rs).",
            early_abort=early_abort, panic_implicates=imp,
        ))

        g_diff = parse_int(l4_hist_kv, "golden_diff", -1)
        f_ok = l4_hist_kv.get("fork_ok") == "true"
        r_ok = l4_hist_kv.get("rewind_ok") == "true"
        cps.append(make_checkpoint(
            "L4.3", "History unique page cache matches slow golden baseline (0 error)", 20,
            passed=l4_hist_line is not None and g_diff == 0 and f_ok and r_ok,
            missing=l4_hist_line is None,
            expected="golden_diff=0, fork_ok=true, rewind_ok=true",
            observed=f"golden_diff={l4_hist_kv.get('golden_diff')} fork_ok={l4_hist_kv.get('fork_ok')} rewind_ok={l4_hist_kv.get('rewind_ok')}" if l4_hist_line else "<missing L4_HIST_CACHE>",
            hint="Maintain cached_history_unique_pages across commit/fork/rewind in kernel/src/fs/workspace/history.rs.",
            early_abort=early_abort, panic_implicates=imp,
        ))

        steady_scans = parse_int(l4_hist_kv, "steady_full_scans", -1)
        off_scans = parse_int(l4_hist_kv, "off_full_scans", 0)
        cps.append(make_checkpoint(
            "L4.4", "Quantitative perf gate: steady-state writes full rescans == 0", 20,
            passed=l4_hist_line is not None and steady_scans == 0 and off_scans >= 1,
            missing=l4_hist_line is None,
            expected="steady_full_scans == 0 (and cache-OFF reverse check off_full_scans >= 1)",
            observed=f"steady_full_scans={l4_hist_kv.get('steady_full_scans')} off_full_scans={l4_hist_kv.get('off_full_scans')}" if l4_hist_line else "<missing L4_HIST_CACHE>",
            hint="Return cached_history_unique_pages in CommitHistory::unique_cas_pages when HISTORY_PAGE_CACHE_ENABLED is true.",
            early_abort=early_abort, panic_implicates=imp,
        ))

        ws_audit = find_line("[PASS] Workspace Audit Regressions")
        ws_clean = ws_line is not None and "cas_blobs=0 cas_pages=0 mem_tier=0" in ws_line
        aud_clean = ws_audit is not None and "cas=0 mem_tier=0" in ws_audit
        hist_zero = l4_hist_kv.get("zero_drift") == "ok"
        cps.append(make_checkpoint(
            "L4.5", "Rewind & discard zero CAS blob / physical page leak", 20,
            passed=ws_clean and aud_clean and l4_hist_line is not None and hist_zero,
            missing=(ws_line is None or ws_audit is None or l4_hist_line is None),
            expected="cas_blobs=0 cas_pages=0 mem_tier=0 & zero_drift=ok",
            observed=f"ws_clean={ws_clean} audit_clean={aud_clean} zero_drift={l4_hist_kv.get('zero_drift')}",
            hint="Free duplicate pages via free_pages_outside_lock(dups) outside CAS_STORE lock.",
            early_abort=early_abort, panic_implicates=imp,
        ))
        lab_reports.append(_summarize_lab(lab, cps))

    # ------------------------------------------------------------------
    # Lab 5: Hierarchical Quota Rollback & Shared Env (15+20+20+20+15+10)
    # ------------------------------------------------------------------
    if 5 in selected_nums:
        lab = LABS[4]
        imp = implicates(lab)
        cps = []

        cap_q = find_line("[PASS] Capsicum Quotas:")
        q_deny = parse_int(demo_kv, "quota_deny", 0)
        cps.append(make_checkpoint(
            "L5.1", "Child ToolCall hard quota enforcement", 15,
            passed=cap_q is not None and demo_line is not None and q_deny >= 1,
            missing=(cap_q is None or demo_line is None),
            expected="[PASS] Capsicum Quotas: & AGENT_DEMO quota_deny>=1",
            observed=f"capsicum_quotas={'ok' if cap_q else 'miss'} quota_deny={demo_kv.get('quota_deny')}",
            hint="Verify ToolCall child quota bounds in SandboxMemAccount::try_charge_self_only.",
            early_abort=early_abort, panic_implicates=imp,
        ))

        cd_pass = find_line("CONTRACT_DEMO PASS")
        p_ok = (
            parse_int(l5_quota_kv, "sess_limit", -1) == 8
            and parse_int(l5_quota_kv, "a_limit", -1) == 6
            and parse_int(l5_quota_kv, "b_limit", -1) == 6
            and l5_quota_kv.get("retry_after_release") == "ok"
        )
        cps.append(make_checkpoint(
            "L5.2", "Parent Session aggregate cap & two-level isolation", 20,
            passed=l5_quota_line is not None and cd_pass is not None and p_ok,
            missing=(l5_quota_line is None or cd_pass is None),
            expected="sess_limit=8 a_limit=6 b_limit=6 retry_after_release=ok & CONTRACT_DEMO PASS",
            observed=f"sess={l5_quota_kv.get('sess_limit')} retry={l5_quota_kv.get('retry_after_release')} contract_demo={'PASS' if cd_pass else 'miss'}",
            hint=lab["hint"],
            early_abort=early_abort, panic_implicates=imp,
        ))

        dom_unified_ok = (
            l5_dom_kv.get("net_transfer") == "ok"
            and parse_int(l5_dom_kv, "double_charge", -1) == 0
            and l5_dom_kv.get("busy_lease") == "ok"
        )
        cps.append(make_checkpoint(
            "L5.3", "Unified VM + workspace billing & exclusive branch write lease", 20,
            passed=l5_dom_line is not None and dom_unified_ok,
            missing=l5_dom_line is None,
            expected="net_transfer=ok, double_charge=0, busy_lease=ok",
            observed=f"net_transfer={l5_dom_kv.get('net_transfer')} double_charge={l5_dom_kv.get('double_charge')} busy_lease={l5_dom_kv.get('busy_lease')}" if l5_dom_line else "<missing L5_DOM_TX>",
            hint="Verify common-parent net transfer and write-lease EBUSY exclusion in kernel/src/agent/domain.rs.",
            early_abort=early_abort, panic_implicates=imp,
        ))

        rb_ok = (
            parse_int(l5_quota_kv, "b_after_reject", -1) == 3
            and parse_int(l5_quota_kv, "sess_after_reject", -1) == 8
            and l5_quota_kv.get("zero_drift") == "ok"
        )
        cps.append(make_checkpoint(
            "L5.4", "Atomic rollback on parent rejection (Session=8/A=6/B=6)", 20,
            passed=l5_quota_line is not None and rb_ok,
            missing=l5_quota_line is None,
            expected="b_after_reject=3, sess_after_reject=8, zero_drift=ok",
            observed=f"b_after_reject={l5_quota_kv.get('b_after_reject')} sess_after_reject={l5_quota_kv.get('sess_after_reject')} zero_drift={l5_quota_kv.get('zero_drift')}" if l5_quota_line else "<missing L5_QUOTA>",
            hint="Call self.rollback_used_self_only(pages) in SandboxMemAccount::try_charge_common_inner when parent rejects.",
            early_abort=early_abort, panic_implicates=imp,
        ))

        tx_ok = (
            l5_dom_kv.get("slots_full_rollback") == "ok"
            and l5_dom_kv.get("fork_inherit") == "ok"
            and l5_dom_kv.get("close_transfer") == "ok"
            and l5_dom_kv.get("zero_drift") == "ok"
        )
        cps.append(make_checkpoint(
            "L5.5", "Quota fork inheritance, SlotsFull reverse unwind & close drain", 15,
            passed=l5_dom_line is not None and tx_ok,
            missing=l5_dom_line is None,
            expected="slots_full_rollback=ok, fork_inherit=ok, close_transfer=ok, zero_drift=ok",
            observed=f"slots_full_rollback={l5_dom_kv.get('slots_full_rollback')} fork_inherit={l5_dom_kv.get('fork_inherit')} close_transfer={l5_dom_kv.get('close_transfer')}" if l5_dom_line else "<missing L5_DOM_TX>",
            hint="Unwind cpu_stats_slot, workspace account, write lease, and Creating slot in reverse order in DomainCreateTx::drop.",
            early_abort=early_abort, panic_implicates=imp,
        ))

        shared_ro = parse_int(l5_elf_kv, "shared_ro_pages", 0)
        saved_fr = parse_int(l5_elf_kv, "saved_frames", 0)
        q_off = parse_int(l5_elf_kv, "q_off", -1)
        q_on = parse_int(l5_elf_kv, "q_on", -2)
        elf_bl = parse_int(l5_elf_kv, "buddy_leaked", -1)
        elf_sl = parse_int(l5_elf_kv, "slub_leaked", -1)
        bc_pass = find_line("[BENCH_CONCURRENT] SMOKE PASS")
        cps.append(make_checkpoint(
            "L5.6", "Zero-drift cleanup & immutable InitRD ELF RO page sharing", 10,
            passed=(
                l5_elf_line is not None
                and bc_pass is not None
                and shared_ro >= 1
                and saved_fr >= 1
                and q_off > 0
                and q_off == q_on
                and elf_bl == 0
                and elf_sl == 0
            ),
            missing=(l5_elf_line is None or bc_pass is None),
            expected="shared_ro_pages>=1, saved_frames>=1, q_off==q_on, leaked=0, BENCH_CONCURRENT SMOKE PASS",
            observed=f"shared={shared_ro} saved={saved_fr} q_off={q_off} q_on={q_on} leaked={elf_bl}/{elf_sl} bc={'PASS' if bc_pass else 'miss'}",
            hint="Check mm::elf_cache shared RO mapping, quota parity, and zero-leak eviction.",
            early_abort=early_abort, panic_implicates=imp,
        ))
        lab_reports.append(_summarize_lab(lab, cps))

    total_score = sum(r["score"] for r in lab_reports)
    max_score = sum(r["max_score"] for r in lab_reports)
    pct = (total_score * 100.0 / max_score) if max_score > 0 else 0.0
    all_pass = (
        total_score == max_score
        and max_score > 0
        and qemu_rc == expected_exit
        and not panic_lines
    )

    return {
        "arch": arch,
        "qemu_rc": qemu_rc,
        "expected_qemu_rc": expected_exit,
        "e2fsck_rc": e2fsck_rc,
        "total_score": total_score,
        "max_score": max_score,
        "percentage": round(pct, 1),
        "status": "PASS" if all_pass else "FAIL",
        "panic_lines": panic_lines[:6],
        "labs": lab_reports,
    }


def _summarize_lab(lab: dict[str, Any], cps: list[dict[str, Any]]) -> dict[str, Any]:
    score = sum(c["points"] for c in cps)
    max_score = sum(c["max_points"] for c in cps)
    if score == max_score:
        status = "PASS"
    elif any(c["status"] == "FAIL" for c in cps):
        status = "FAIL"
    else:
        status = "BLOCKED"
    return {
        "id": lab["id"],
        "num": lab["num"],
        "title": lab["title"],
        "dir": lab["dir"],
        "hud": lab["hud"],
        "score": score,
        "max_score": max_score,
        "status": status,
        "hint": lab["hint"],
        "checkpoints": cps,
    }


def print_report(report: dict[str, Any], timed_out: bool, timeout_s: int) -> None:
    print("========================================================================")
    print(f"VexelOS Teaching Labs Fine-Grained Scoreboard (arch={report['arch']})")
    print("========================================================================")
    for lab in report["labs"]:
        print(f"Lab {lab['num']} | {lab['title']}  [{lab['score']:3d}/{lab['max_score']} {lab['status']}]  (HUD: {lab['hud']})")
        for cp in lab["checkpoints"]:
            tag = f"[{cp['status']:^7}]"
            print(f"  {tag} {cp['id']:<4} ({cp['points']:2d}/{cp['max_points']:2d}) {cp['name']}")
            if cp["status"] == "FAIL":
                print(f"            Expected: {cp['expected']}")
                print(f"            Observed: {cp['observed']}")
                print(f"            Hint    : {cp['hint']}")
            elif cp["status"] == "BLOCKED":
                print(f"            Blocked : earlier boot/selftest failure prevented this checkpoint from running")
    print("------------------------------------------------------------------------")
    if timed_out:
        print(f"  QEMU timed out after {timeout_s}s (exit={report['qemu_rc']})")
    elif report["qemu_rc"] != report["expected_qemu_rc"]:
        print(f"  QEMU exited with code {report['qemu_rc']} (expected {report['expected_qemu_rc']})")
        for pl in report["panic_lines"][:4]:
            print(f"    {pl.strip()}")
    if report["e2fsck_rc"] is not None:
        print(f"  Post-QEMU e2fsck -fn exit code: {report['e2fsck_rc']}")
    print(
        f"TOTAL: {report['total_score']}/{report['max_score']} "
        f"({report['percentage']:.1f}%) {report['status']}"
    )
    print("========================================================================")


def delegate_to_docker(argv: list[str]) -> int:
    docker_cmd = [
        "docker",
        "run",
        "--rm",
        "-u",
        f"{os.getuid()}:{os.getgid()}",
        "-v",
        f"{REPO_ROOT}:/workspace",
        "-v",
        "vexelos-cargo-cache:/cargo-cache",
        "-w",
        "/workspace",
    ]
    if os.access("/dev/kvm", os.R_OK | os.W_OK):
        kvm_gid = os.stat("/dev/kvm").st_gid
        docker_cmd.extend(["--device", "/dev/kvm", "--group-add", str(kvm_gid)])
    docker_cmd.extend(["vexelos-builder:latest", "python3", "scripts/grade-labs.py", *argv])
    return subprocess.run(docker_cmd, cwd=REPO_ROOT).returncode


def run_qemu_and_collect(
    iso_path: pathlib.Path,
    arch: str,
    timeout_s: int,
    smp_cores: int,
    repo_root: pathlib.Path = REPO_ROOT,
) -> tuple[str, int, bool, int | None]:
    if arch == "riscv64":
        qemu_bin = shutil.which("qemu-system-riscv64")
        fw_code = find_first_readable(RV64_EDK2_CANDIDATES)
        if qemu_bin is None or fw_code is None:
            raise RuntimeError("Missing qemu-system-riscv64 or RISCV_VIRT_CODE.fd")
        fw_vars_src = fw_code[:-len("CODE.fd")] + "VARS.fd" if fw_code.endswith("CODE.fd") else ""
    else:
        qemu_bin = shutil.which("qemu-system-x86_64")
        fw_code = find_first_readable(OVMF_CANDIDATES)
        if qemu_bin is None or fw_code is None:
            raise RuntimeError("Missing qemu-system-x86_64 or OVMF firmware")
        fw_vars_src = ""

    e2fsck_bin = shutil.which("e2fsck")

    with tempfile.TemporaryDirectory(prefix=f"vexel-grade-{arch}-") as work_dir:
        img_dir = pathlib.Path(work_dir) / "imgs"
        env = os.environ.copy()
        if arch == "riscv64":
            rv_bins = repo_root / "target/user-rv64/riscv64imac-unknown-none-elf/release"
            if rv_bins.is_dir():
                env["USER_BIN_DIR"] = str(rv_bins)
        else:
            x86_bins = repo_root / "target/user/x86_64-unknown-none/release"
            if x86_bins.is_dir():
                env["USER_BIN_DIR"] = str(x86_bins)

        subprocess.run(
            ["bash", str(repo_root / "scripts/gen-disk-images.sh"), str(img_dir)],
            cwd=repo_root,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=True,
        )
        ext4_img = img_dir / "ext4.img"

        if arch == "riscv64":
            vars_copy = pathlib.Path(work_dir) / "vars.fd"
            if fw_vars_src and os.path.isfile(fw_vars_src):
                shutil.copy2(fw_vars_src, vars_copy)
            else:
                with open(vars_copy, "wb") as f:
                    f.truncate(32 * 1024 * 1024)
            cmd = [
                qemu_bin,
                "-machine", "virt",
                "-cpu", "rv64",
                "-smp", str(smp_cores),
                "-m", "512M",
                "-drive", f"if=pflash,unit=0,format=raw,file={fw_code},readonly=on",
                "-drive", f"if=pflash,unit=1,format=raw,file={vars_copy}",
                "-device", "ramfb",
                "-device", "ich9-ahci,id=cdahci",
                "-drive", f"id=cdrom0,file={iso_path},format=raw,readonly=on,if=none",
                "-device", "ide-cd,drive=cdrom0,bus=cdahci.0",
                "-drive", f"id=ahciext4,file={ext4_img},format=raw,if=none",
                "-device", "ide-hd,drive=ahciext4,bus=cdahci.1",
                "-display", "none",
                "-serial", "stdio",
                "-monitor", "none",
                "-no-reboot",
                "-net", "none",
            ]
        else:
            cmd = [
                qemu_bin,
                "-M", "q35",
                "-smp", str(smp_cores),
                "-m", "256M",
                "-vga", "std",
                "-drive", f"if=pflash,unit=0,format=raw,file={fw_code},readonly=on",
                "-cdrom", str(iso_path),
                "-drive", f"id=sataext4,file={ext4_img},format=raw,if=none",
                "-device", "ide-hd,drive=sataext4,bus=ide.0",
                "-display", "none",
                "-serial", "stdio",
                "-monitor", "none",
                "-no-reboot",
                "-no-shutdown",
                "-net", "none",
                "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
            ]
            if os.access("/dev/kvm", os.R_OK | os.W_OK):
                cmd.append("-enable-kvm")

        print(f"==> [grade] Running headless {smp_cores}-core {arch} UEFI QEMU ({iso_path.name}, timeout={timeout_s}s)...")
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
        )
        timed_out = False
        try:
            log_text, _ = proc.communicate(timeout=timeout_s)
            rc = proc.returncode
        except subprocess.TimeoutExpired:
            timed_out = True
            proc.kill()
            log_text, _ = proc.communicate()
            rc = 124
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

        e2fsck_rc: int | None = None
        if e2fsck_bin and ext4_img.is_file():
            chk = subprocess.run(
                [e2fsck_bin, "-fn", str(ext4_img)],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            e2fsck_rc = chk.returncode

    return log_text, rc, timed_out, e2fsck_rc


def run_grade(
    iso_path: pathlib.Path,
    arch: str,
    selected_labs: list[dict[str, Any]],
    do_build: bool,
    no_build: bool,
    timeout_s: int,
    smp_cores: int,
    verbose: bool,
    json_out: str | None,
) -> int:
    if iso_needs_rebuild(iso_path, do_build, no_build):
        build_rc = rebuild_smoke_iso(arch)
        if build_rc != 0:
            return build_rc

    need_qemu = "qemu-system-riscv64" if arch == "riscv64" else "qemu-system-x86_64"
    need_fw = RV64_EDK2_CANDIDATES if arch == "riscv64" else OVMF_CANDIDATES
    if (
        (shutil.which(need_qemu) is None or find_first_readable(need_fw) is None or shutil.which("e2fsck") is None)
        and shutil.which("docker")
        and not os.path.exists("/.dockerenv")
    ):
        fwd = [
            "--iso",
            str(iso_path.relative_to(REPO_ROOT) if iso_path.is_relative_to(REPO_ROOT) else iso_path),
            "--arch",
            arch,
            "--lab",
            "all" if len(selected_labs) == len(LABS) else str(selected_labs[0]["num"]),
            "--no-build",
            "--timeout",
            str(timeout_s),
            "--smp",
            str(smp_cores),
        ]
        if verbose:
            fwd.append("--verbose")
        if json_out:
            fwd.extend(["--json", json_out])
        return delegate_to_docker(fwd)

    if not iso_path.is_file():
        print(f"ERROR: Smoke ISO not found: {iso_path}", file=sys.stderr)
        return 1

    log_text, rc, timed_out, e2fsck_rc = run_qemu_and_collect(
        iso_path, arch, timeout_s, smp_cores, REPO_ROOT
    )
    if verbose:
        print(log_text)

    report = evaluate_log(log_text, rc, e2fsck_rc, arch, selected_labs)
    print_report(report, timed_out, timeout_s)

    if json_out:
        out_path = pathlib.Path(json_out)
        if not out_path.is_absolute():
            out_path = REPO_ROOT / out_path
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"==> [grade] Wrote JSON report to {out_path}")

    return 0 if (report["status"] == "PASS" and not timed_out) else 1


def run_check_solutions(
    arch: str,
    timeout_s: int,
    smp_cores: int,
    verbose: bool,
    selected_labs: list[dict[str, Any]] | None = None,
) -> int:
    """Verify in an isolated /tmp copy (never mutating the real Git workspace):
    1. All 5 exercise.patch files apply cleanly.
    2. Reference HEAD builds for `arch` with 0 warnings and passes 5/5 labs (500/500 = 100%).
    3. Applying each selected Lab 1..5 exercise.patch compiles for `arch` with 0 warnings and deterministically FAILS that lab (zero false greens).
    """
    labs_to_check = list(LABS) if selected_labs is None else list(selected_labs)
    need_qemu = "qemu-system-riscv64" if arch == "riscv64" else "qemu-system-x86_64"
    need_fw = RV64_EDK2_CANDIDATES if arch == "riscv64" else OVMF_CANDIDATES
    required_tools: tuple[str, ...] = ("cargo", need_qemu, "e2fsck", "xorriso", "git")
    if arch == "riscv64":
        required_tools += ("mformat", "mmd", "mcopy")
    missing_local = (
        any(shutil.which(t) is None for t in required_tools)
        or find_first_readable(need_fw) is None
    )
    if missing_local and shutil.which("docker") and not os.path.exists("/.dockerenv"):
        fwd = [
            "--check-solutions",
            "--arch",
            arch,
            "--lab",
            "all" if len(labs_to_check) == len(LABS) else str(labs_to_check[0]["num"]),
            "--timeout",
            str(timeout_s),
            "--smp",
            str(smp_cores),
        ]
        if verbose:
            fwd.append("--verbose")
        return delegate_to_docker(fwd)

    build_script = "scripts/build-iso-rv64.sh" if arch == "riscv64" else "scripts/build-iso.sh"
    iso_rel = "build/vexel-os-smoke-riscv64.iso" if arch == "riscv64" else "build/vexel-os-smoke.iso"
    user_target_rel = "target/user-rv64" if arch == "riscv64" else "target/user"

    t0 = time.monotonic()
    print("========================================================================")
    print(f"VexelOS check-solutions (arch={arch}): Isolated Reference + 5-Lab Negative Proof Suite")
    print("========================================================================")

    with tempfile.TemporaryDirectory(prefix=f"vexel-check-solutions-{arch}-") as tmp_root:
        iso_repo = pathlib.Path(tmp_root) / "repo"

        def ignore_dirs(_src: str, names: list[str]) -> set[str]:
            return {n for n in names if n in (".git", "target", "build", ".private")}

        print(f"==> [check-solutions] Creating isolated workspace copy in {iso_repo} (never touches {REPO_ROOT})...")
        shutil.copytree(REPO_ROOT, iso_repo, ignore=ignore_dirs)

        # Initialize clean local git repo inside /tmp so git apply / checkout are isolated (works even in Docker worktrees)
        subprocess.run(["git", "init", "-q"], cwd=iso_repo, check=True)
        subprocess.run(["git", "config", "user.email", "grader@vexel.local"], cwd=iso_repo, check=True)
        subprocess.run(["git", "config", "user.name", "VexelOS Grader"], cwd=iso_repo, check=True)
        subprocess.run(["git", "add", "-A"], cwd=iso_repo, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "isolated-ref"], cwd=iso_repo, check=True)

        if cmd_verify_exercises(iso_repo) != 0:
            return 1

        # Seed prebuilt user ELFs for the target architecture if present to avoid redundant userland rebuilds
        src_user_target = REPO_ROOT / user_target_rel
        if src_user_target.is_dir():
            shutil.copytree(src_user_target, iso_repo / user_target_rel)

        def build_isolated_smoke(label: str) -> tuple[bool, int]:
            print(f"==> [check-solutions] Building {arch} smoke ISO ({label})...")
            res = subprocess.run(
                ["bash", build_script, "--mode", "smoke"],
                cwd=iso_repo,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
            )
            if verbose or res.returncode != 0:
                print(res.stdout)
            warnings = re.findall(r"^warning(?:\[[^\]]+\])?:", res.stdout, flags=re.MULTILINE)
            if res.returncode != 0:
                print(f"[FAIL] Build failed for {label} ({arch}, rc={res.returncode})", file=sys.stderr)
                return False, len(warnings)
            if warnings:
                print(f"[FAIL] Build for {label} ({arch}) emitted {len(warnings)} compiler warning(s)!", file=sys.stderr)
                print(res.stdout, file=sys.stderr)
                return False, len(warnings)
            return True, 0

        # 1. Verify reference HEAD = 5/5 labs, 500/500 (100%) PASS
        ok_ref_build, _ = build_isolated_smoke("reference-HEAD")
        if not ok_ref_build:
            return 1
        iso_file = iso_repo / iso_rel
        ref_log, ref_rc, ref_to, ref_fsck = run_qemu_and_collect(
            iso_file, arch, timeout_s, smp_cores, iso_repo
        )
        if verbose:
            print(ref_log)
        ref_report = evaluate_log(ref_log, ref_rc, ref_fsck, arch, list(LABS))
        print_report(ref_report, ref_to, timeout_s)
        if ref_report["status"] != "PASS" or ref_report["total_score"] != 500 or ref_to:
            print(f"[FAIL] Reference HEAD ({arch}) did not achieve 500/500 PASS!", file=sys.stderr)
            return 1

        # 2. Verify each Lab 1..5 exercise.patch applies cleanly, compiles with 0 warnings, and deterministically FAILS
        summary_rows: list[tuple[str, str, str]] = [
            ("Reference HEAD", "500/500 (100.0%)", "PASS"),
        ]
        all_neg_ok = True

        for lab in labs_to_check:
            lid = lab["id"]
            patch_path = iso_repo / lab["patch"]
            print(f"------------------------------------------------------------------------")
            print(f"==> [check-solutions] Negative proof for {lid} ({arch}): applying {lab['patch']}...")
            ap = subprocess.run(
                ["git", "apply", str(patch_path)],
                cwd=iso_repo,
                capture_output=True,
                text=True,
            )
            if ap.returncode != 0:
                print(f"[FAIL] {lid}: git apply failed:\n{ap.stderr}", file=sys.stderr)
                all_neg_ok = False
                summary_rows.append((f"{lid} stub", "apply-err", "FAIL"))
                break

            ok_b, warn_cnt = build_isolated_smoke(f"{lid}-stub")
            if not ok_b:
                all_neg_ok = False
                summary_rows.append((f"{lid} stub", f"build-err(w={warn_cnt})", "FAIL"))
                subprocess.run(["git", "checkout", "--", "."], cwd=iso_repo, check=True)
                continue

            neg_log, neg_rc, neg_to, neg_fsck = run_qemu_and_collect(
                iso_file, arch, timeout_s, smp_cores, iso_repo
            )
            if verbose:
                print(neg_log)
            neg_rep = evaluate_log(neg_log, neg_rc, neg_fsck, arch, [lab])
            lab_res = neg_rep["labs"][0]
            failed_cps = [c["id"] for c in lab_res["checkpoints"] if c["status"] == "FAIL"]

            # Strict anti-false-green & anti-misattribution check:
            # The stubbed lab MUST fail (status == FAIL, score < 100, and at least one checkpoint FAIL, not BLOCKED!)
            if lab_res["status"] == "FAIL" and lab_res["score"] < lab_res["max_score"] and failed_cps and not neg_to:
                print(
                    f"[PASS] {lid} ({arch}) negative proof confirmed: score={lab_res['score']}/{lab_res['max_score']} "
                    f"status=FAIL (failed checkpoints: {', '.join(failed_cps)}; zero false green!)"
                )
                summary_rows.append(
                    (f"{lid} stub", f"{lab_res['score']}/{lab_res['max_score']} ({','.join(failed_cps)})", "EXPECTED-FAIL (OK)")
                )
            else:
                print(
                    f"[FAIL] {lid} ({arch}) negative proof VIOLATED! status={lab_res['status']} "
                    f"score={lab_res['score']}/{lab_res['max_score']} timed_out={neg_to}",
                    file=sys.stderr,
                )
                print_report(neg_rep, neg_to, timeout_s)
                all_neg_ok = False
                summary_rows.append(
                    (f"{lid} stub", f"{lab_res['score']}/{lab_res['max_score']} {lab_res['status']}", "BAD")
                )

            subprocess.run(["git", "checkout", "--", "."], cwd=iso_repo, check=True)

    elapsed = time.monotonic() - t0
    print("========================================================================")
    print(f"VexelOS check-solutions Summary (arch={arch}, elapsed={elapsed:.1f}s)")
    print("========================================================================")
    for name, detail, verdict in summary_rows:
        print(f"  {name:<16} | {detail:<38} | {verdict}")
    print("========================================================================")
    if all_neg_ok:
        print(
            f"PASS ({arch}): Reference 5/5 (500/500) + {len(labs_to_check)}/{len(labs_to_check)} "
            f"stubbed exercises deterministic FAIL (zero false green)!"
        )
        return 0
    print(f"FAIL ({arch}): One or more check-solutions proofs failed!", file=sys.stderr)
    return 1


def main() -> int:
    parser = argparse.ArgumentParser(description="VexelOS 5-Lab Fine-Grained Offline Auto-Grader")
    parser.add_argument("--list", action="store_true", help="List all 5 labs, anchors, and HUD panels")
    parser.add_argument("--prepare", metavar="LAB", help="Apply exercise.patch for lab1..lab5")
    parser.add_argument("--restore", metavar="LAB", help="Reverse exercise.patch for lab1..lab5")
    parser.add_argument(
        "--verify-exercises",
        action="store_true",
        help="Verify all 5 exercise.patch files apply cleanly with git apply --check",
    )
    parser.add_argument(
        "--check-solutions",
        action="store_true",
        help="Run isolated /tmp verification: Reference 500/500 PASS + all 5 exercise patches deterministic FAIL",
    )
    parser.add_argument(
        "--lab",
        default="all",
        help="Lab to grade: 1, 2, 3, 4, 5, lab1..lab5, or all (default: all)",
    )
    parser.add_argument(
        "--arch",
        choices=("x86_64", "riscv64"),
        default="x86_64",
        help="Target architecture to grade (default: x86_64)",
    )
    parser.add_argument("--json", metavar="FILE", help="Write structured per-checkpoint grading JSON report")
    parser.add_argument("--iso", default=None, help="Path to smoke ISO (auto-selected by --arch if omitted)")
    parser.add_argument("--build", action="store_true", help="Force rebuild of smoke ISO before grading")
    parser.add_argument(
        "--no-build",
        action="store_true",
        help="Skip automatic source freshness check and smoke ISO rebuild (read-only grading)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=None,
        help="QEMU timeout in seconds (default: 240 for x86_64, 420 for riscv64)",
    )
    parser.add_argument("--smp", type=int, default=4, help="Number of vCPUs (default: 4)")
    parser.add_argument("--verbose", action="store_true", help="Print full QEMU serial output")
    args = parser.parse_args()

    if args.timeout is None:
        args.timeout = 420 if args.arch == "riscv64" else 240

    if args.build and args.no_build:
        parser.error("--build and --no-build are mutually exclusive")

    if args.list:
        return cmd_list()
    if args.prepare:
        return cmd_prepare(args.prepare)
    if args.restore:
        return cmd_restore(args.restore)
    if args.verify_exercises:
        return cmd_verify_exercises()
    selected_labs = resolve_selected_labs(args.lab)
    if args.check_solutions:
        return run_check_solutions(args.arch, args.timeout, args.smp, args.verbose, selected_labs)
    default_iso = "build/vexel-os-smoke-riscv64.iso" if args.arch == "riscv64" else "build/vexel-os-smoke.iso"
    iso_path = pathlib.Path(args.iso or default_iso)
    if not iso_path.is_absolute():
        iso_path = REPO_ROOT / iso_path

    return run_grade(
        iso_path=iso_path,
        arch=args.arch,
        selected_labs=selected_labs,
        do_build=args.build,
        no_build=args.no_build,
        timeout_s=args.timeout,
        smp_cores=args.smp,
        verbose=args.verbose,
        json_out=args.json,
    )


if __name__ == "__main__":
    sys.exit(main())
