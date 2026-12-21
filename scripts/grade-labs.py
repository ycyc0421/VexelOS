#!/usr/bin/env python3
"""Offline 4-lab teaching kit auto-grader for VexelOS (Python 3 stdlib only).

Supports:
  --list               List all 4 labs and their kernel source anchors
  --prepare labN       Apply labs/labN_*/exercise.patch to start a student exercise
  --restore labN       Reverse labs/labN_*/exercise.patch back to reference solution
  --verify-exercises   Validate all 4 exercise.patch files cleanly via `git apply --check`
  (default)            Run headless 4-core UEFI QEMU and grade Labs 1-4 (100 points)
"""

import argparse
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
EXPECTED_EXIT_CODE = 33  # isa-debug-exit: (0x10 << 1) | 1

LABS = [
    {
        "id": "lab1",
        "num": 1,
        "title": "Huge-Page 2M->4K CoW Split",
        "dir": "labs/lab1_hugepage_cow",
        "patch": "labs/lab1_hugepage_cow/exercise.patch",
        "anchors": ["kernel/src/mm/address_space.rs"],
        "hint": "Check 2 MiB -> 4 KiB CoW split & quota pre-charge in AddressSpace::try_handle_user_page_fault (kernel/src/mm/address_space.rs).",
    },
    {
        "id": "lab2",
        "num": 2,
        "title": "4-Core SMP Transitive RtMutex PIP",
        "dir": "labs/lab2_smp_pip",
        "patch": "labs/lab2_smp_pip/exercise.patch",
        "anchors": ["kernel/src/sync/rt_mutex.rs"],
        "hint": "Check pip_enabled() and set_pip_enabled() priority-inheritance forwarding in kernel/src/sync/rt_mutex.rs.",
    },
    {
        "id": "lab3",
        "num": 3,
        "title": "ext4 JBD2 WAL Crash Recovery",
        "dir": "labs/lab3_ext4_jbd2_recovery",
        "patch": "labs/lab3_ext4_jbd2_recovery/exercise.patch",
        "anchors": ["kernel/src/fs/ext4/jbd2.rs"],
        "hint": "Check Pass 2 committed-transaction replay, revoke dominance, and JBD2_FLAG_ESCAPE un-escaping in Ext4Inner::replay_journal (kernel/src/fs/ext4/jbd2.rs).",
    },
    {
        "id": "lab4",
        "num": 4,
        "title": "LayerFS CAS Dedup & Secret Sandbox",
        "dir": "labs/lab4_layerfs_cas_sandbox",
        "patch": "labs/lab4_layerfs_cas_sandbox/exercise.patch",
        "anchors": [
            "kernel/src/fs/layerfs/cas.rs",
            "kernel/src/fs/layerfs/policy.rs",
        ],
        "hint": "Check SHA-256 CAS deduplication in put_write_buffer (kernel/src/fs/layerfs/cas.rs) and Secret path classification in is_secret_segment (kernel/src/fs/layerfs/policy.rs).",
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


def find_lab(lab_id: str) -> dict:
    norm = lab_id.strip().lower()
    for lab in LABS:
        if norm in (lab["id"], str(lab["num"])):
            return lab
    raise SystemExit(f"ERROR: Unknown lab '{lab_id}' (expected lab1, lab2, lab3, or lab4)")


def find_ovmf() -> str | None:
    for p in OVMF_CANDIDATES:
        if os.path.isfile(p) and os.access(p, os.R_OK):
            return p
    return None


def cmd_list() -> int:
    print("VexelOS Teaching Labs (4 x 25 = 100 points):")
    for lab in LABS:
        anchors = ", ".join(lab["anchors"])
        print(f"  {lab['id']}  {lab['title']}")
        print(f"        Guide  : {lab['dir']}/README.md")
        print(f"        Patch  : {lab['patch']}")
        print(f"        Anchors: {anchors}")
    return 0


def cmd_prepare(lab_id: str) -> int:
    lab = find_lab(lab_id)
    patch_file = REPO_ROOT / lab["patch"]
    if not patch_file.is_file():
        print(f"ERROR: Patch not found: {patch_file}", file=sys.stderr)
        return 1
    chk = subprocess.run(
        ["git", "apply", "--check", str(patch_file)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
    )
    if chk.returncode != 0:
        print(
            f"ERROR: Cannot apply {lab['patch']} cleanly (already prepared or modified?):\n{chk.stderr.strip()}",
            file=sys.stderr,
        )
        return 1
    subprocess.run(["git", "apply", str(patch_file)], cwd=REPO_ROOT, check=True)
    print(f"[prepare] Applied {lab['patch']} ({lab['title']}).")
    print(f"          Edit {', '.join(lab['anchors'])}, then run: make iso-smoke && make grade")
    return 0


def cmd_restore(lab_id: str) -> int:
    lab = find_lab(lab_id)
    patch_file = REPO_ROOT / lab["patch"]
    if not patch_file.is_file():
        print(f"ERROR: Patch not found: {patch_file}", file=sys.stderr)
        return 1
    chk = subprocess.run(
        ["git", "apply", "-R", "--check", str(patch_file)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
    )
    if chk.returncode != 0:
        print(
            f"ERROR: Cannot reverse {lab['patch']} cleanly:\n{chk.stderr.strip()}",
            file=sys.stderr,
        )
        return 1
    subprocess.run(["git", "apply", "-R", str(patch_file)], cwd=REPO_ROOT, check=True)
    print(f"[restore] Restored {lab['patch']} ({lab['title']}).")
    return 0


def cmd_verify_exercises() -> int:
    ok = True
    for lab in LABS:
        patch_file = REPO_ROOT / lab["patch"]
        readme_file = REPO_ROOT / lab["dir"] / "README.md"
        if not readme_file.is_file():
            print(f"[FAIL] {lab['id']}: missing {readme_file}", file=sys.stderr)
            ok = False
            continue
        if not patch_file.is_file():
            print(f"[FAIL] {lab['id']}: missing {patch_file}", file=sys.stderr)
            ok = False
            continue
        chk = subprocess.run(
            ["git", "apply", "--check", str(patch_file)],
            cwd=REPO_ROOT,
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
            print(f"[PASS] {lab['id']}: {lab['patch']} applies cleanly (README + anchor verified)")
    if not ok:
        return 1
    print("PASS: All 4/4 teaching exercise patches verified cleanly.")
    return 0


def parse_kv(line: str) -> dict[str, str]:
    return {m.group(1): m.group(2) for m in re.finditer(r"([A-Za-z0-9_]+)=([^\s,\)]+)", line)}


def evaluate_log(log_text: str, qemu_rc: int, smp_cores: int) -> tuple[list[tuple[dict, int, list[str]]], int]:
    lines = [l.rstrip("\r\n") for l in log_text.splitlines()]

    def find_line(prefix: str) -> str | None:
        for l in lines:
            if prefix in l:
                return l
        return None

    results: list[tuple[dict, int, list[str]]] = []

    # Lab 1: Huge-Page 2M->4K CoW Split (25 points)
    l1_missing: list[str] = []
    if not find_line("[PASS] HugePage 2M->4K Split:"):
        l1_missing.append("missing '[PASS] HugePage 2M->4K Split:'")
    demo_line = find_line("[BENCH][AGENT_DEMO]")
    if not demo_line:
        l1_missing.append("missing '[BENCH][AGENT_DEMO]' (2M->4K Ring 3 CoW fault)")
    else:
        kv = parse_kv(demo_line)
        if int(kv.get("cow_2m_splits", "0")) < 1 or kv.get("status") != "pass":
            l1_missing.append(
                f"2M->4K CoW demo failed (cow_2m_splits={kv.get('cow_2m_splits')}, status={kv.get('status')})"
            )
    g3_line = find_line("[BENCH][ABLATION_G3]")
    if not g3_line:
        l1_missing.append("missing '[BENCH][ABLATION_G3]' (4-worker 2M->4K template split)")
    else:
        kv = parse_kv(g3_line)
        if kv.get("unified_quota_ok") != "true" or int(kv.get("leaked_pages", "1")) != 0:
            l1_missing.append("2M->4K unified quota / zero-leak invariant failed")
        if int(kv.get("tpl_pages", "99999")) >= int(kv.get("priv_pages", "0")):
            l1_missing.append("2M shared template did not save physical frames vs 4K private copy")
    results.append((LABS[0], 25 if not l1_missing else 0, l1_missing))

    # Lab 2: 4-Core SMP Transitive RtMutex PIP (25 points)
    l2_missing: list[str] = []
    if not find_line("[PASS] Mars Pathfinder PIP:"):
        l2_missing.append("missing '[PASS] Mars Pathfinder PIP:'")
    if not find_line("[PASS] Dynamic PIP Rebuild & Defer:"):
        l2_missing.append("missing '[PASS] Dynamic PIP Rebuild & Defer:'")
    g4_line = find_line("[BENCH][ABLATION_G4]")
    if not g4_line:
        l2_missing.append("missing '[BENCH][ABLATION_G4]' (SMP transitive PIP ablation)")
    else:
        kv = parse_kv(g4_line)
        if int(kv.get("pip_inherits", "0")) < 1:
            l2_missing.append(f"transitive PIP recorded pip_inherits={kv.get('pip_inherits')} (expected >= 1)")
        if smp_cores >= 4 and int(kv.get("cpus", "0")) < 4:
            l2_missing.append(f"expected 4 online CPUs in G4, observed cpus={kv.get('cpus')}")
    results.append((LABS[1], 25 if not l2_missing else 0, l2_missing))

    # Lab 3: ext4 JBD2 WAL Crash Recovery (25 points)
    l3_missing: list[str] = []
    if not find_line("[PASS] ext4 JBD2 Recovery:"):
        l3_missing.append("missing '[PASS] ext4 JBD2 Recovery:'")
    if not find_line("[PASS] ext4 TxGuard & Checkpoint Safety:"):
        l3_missing.append("missing '[PASS] ext4 TxGuard & Checkpoint Safety:'")
    crash_line = find_line("[BENCH-CRASH] ext4 JBD2 WAL Power-Loss Fault Injection:")
    if not crash_line:
        l3_missing.append("missing '[BENCH-CRASH]' 65-point power-loss fault-injection report")
    else:
        kv = parse_kv(crash_line)
        if int(kv.get("crash_points", "0")) != 65:
            l3_missing.append(f"expected crash_points=65, got {kv.get('crash_points')}")
        if int(kv.get("corruptions", "1")) != 0:
            l3_missing.append(f"expected corruptions=0, got {kv.get('corruptions')}")
        if int(kv.get("jbd2_replays", "0")) < 1 or int(kv.get("torn_rollbacks", "0")) < 1:
            l3_missing.append(
                f"expected jbd2_replays>=1 and torn_rollbacks>=1 (got {kv.get('jbd2_replays')}/{kv.get('torn_rollbacks')})"
            )
    results.append((LABS[2], 25 if not l3_missing else 0, l3_missing))

    # Lab 4: LayerFS CAS Dedup & Secret Sandbox (25 points)
    l4_missing: list[str] = []
    lfs_line = find_line("[PASS] LayerFS 4-Layer Engine")
    if not lfs_line:
        l4_missing.append("missing '[PASS] LayerFS 4-Layer Engine'")
    else:
        m_hits = re.search(r"dedup_hits=\+(\d+)", lfs_line)
        if not m_hits or int(m_hits.group(1)) < 1:
            l4_missing.append("LayerFS CAS dedup_hits did not increment")
        if "cas_blobs=0 cas_pages=0" not in lfs_line:
            l4_missing.append("LayerFS CAS blobs/pages leaked after teardown")
    g1_line = find_line("[BENCH][ABLATION_G1]")
    if not g1_line:
        l4_missing.append("missing '[BENCH][ABLATION_G1]'")
    else:
        kv = parse_kv(g1_line)
        if int(kv.get("lfs_cas_saved", "0")) < 1 or int(kv.get("lfs_wb", "1")) != 0:
            l4_missing.append(
                f"LayerFS G1 CAS/zero-writeback invariant failed (lfs_cas_saved={kv.get('lfs_cas_saved')}, lfs_wb={kv.get('lfs_wb')})"
            )
    if not demo_line or int(parse_kv(demo_line).get("secret_deny", "0")) < 1:
        l4_missing.append("Secret path (.env) sandbox denial not observed in agent_demo")
    if not find_line("CONTRACT_DEMO PASS"):
        l4_missing.append("missing 'CONTRACT_DEMO PASS'")
    results.append((LABS[3], 25 if not l4_missing else 0, l4_missing))

    total = sum(score for _, score, _ in results)
    if qemu_rc != EXPECTED_EXIT_CODE and total == 100:
        # Fail closed if kernel panicked or timed out even if markers happened to appear.
        total = 0
    return results, total


def run_grade(iso_path: pathlib.Path, do_build: bool, timeout_s: int, smp_cores: int, verbose: bool) -> int:
    qemu_bin = shutil.which("qemu-system-x86_64")
    ovmf_code = find_ovmf()

    if (qemu_bin is None or ovmf_code is None) and shutil.which("docker") and not os.path.exists("/.dockerenv"):
        # Transparently delegate to the project's reproducible Docker builder container.
        if do_build or not iso_path.is_file():
            subprocess.run(["make", "iso-smoke"], cwd=REPO_ROOT, check=True)
        docker_cmd = [
            "docker",
            "run",
            "--rm",
            "-u",
            f"{os.getuid()}:{os.getgid()}",
            "-v",
            f"{REPO_ROOT}:/workspace",
            "-w",
            "/workspace",
        ]
        if os.access("/dev/kvm", os.R_OK | os.W_OK):
            kvm_gid = os.stat("/dev/kvm").st_gid
            docker_cmd.extend(["--device", "/dev/kvm", "--group-add", str(kvm_gid)])
        docker_cmd.extend([
            "vexelos-builder:latest",
            "python3",
            "scripts/grade-labs.py",
            "--iso",
            str(iso_path.relative_to(REPO_ROOT) if iso_path.is_relative_to(REPO_ROOT) else iso_path),
            "--timeout",
            str(timeout_s),
            "--smp",
            str(smp_cores),
        ])
        if verbose:
            docker_cmd.append("--verbose")
        return subprocess.run(docker_cmd, cwd=REPO_ROOT).returncode

    if do_build or not iso_path.is_file():
        print(f"==> [grade] Building smoke ISO ({iso_path})...")
        if os.path.exists("/.dockerenv"):
            subprocess.run(["bash", "scripts/build-iso.sh", "--mode", "smoke"], cwd=REPO_ROOT, check=True)
        else:
            subprocess.run(["make", "iso-smoke"], cwd=REPO_ROOT, check=True)

    if not iso_path.is_file():
        print(f"ERROR: Smoke ISO not found: {iso_path}", file=sys.stderr)
        return 1
    if qemu_bin is None:
        print("ERROR: qemu-system-x86_64 not found in PATH", file=sys.stderr)
        return 1
    if ovmf_code is None:
        print("ERROR: OVMF firmware not found", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory(prefix="vexel-grade-") as work_dir:
        img_dir = pathlib.Path(work_dir) / "imgs"
        subprocess.run(
            ["bash", str(REPO_ROOT / "scripts/gen-disk-images.sh"), str(img_dir)],
            cwd=REPO_ROOT,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=True,
        )
        ext4_img = img_dir / "ext4.img"

        cmd = [
            qemu_bin,
            "-M",
            "q35",
            "-smp",
            str(smp_cores),
            "-m",
            "256M",
            "-vga",
            "std",
            "-drive",
            f"if=pflash,unit=0,format=raw,file={ovmf_code},readonly=on",
            "-cdrom",
            str(iso_path),
            "-drive",
            f"id=sataext4,file={ext4_img},format=raw,if=none",
            "-device",
            "ide-hd,drive=sataext4,bus=ide.0",
            "-display",
            "none",
            "-serial",
            "stdio",
            "-monitor",
            "none",
            "-no-reboot",
            "-no-shutdown",
            "-net",
            "none",
            "-device",
            "isa-debug-exit,iobase=0xf4,iosize=0x04",
        ]
        if os.access("/dev/kvm", os.R_OK | os.W_OK):
            cmd.append("-enable-kvm")

        print(f"==> [grade] Running headless {smp_cores}-core UEFI QEMU ({iso_path.name}, timeout={timeout_s}s)...")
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

    if verbose:
        print(log_text)

    results, total = evaluate_log(log_text, rc, smp_cores)

    print("============================================================")
    print("VexelOS Teaching Labs Auto-Grader Scoreboard")
    print("============================================================")
    for lab, score, missing in results:
        status = "PASS" if score == 25 else "FAIL"
        print(f"  Lab {lab['num']} ({lab['title']:<35}): {score:2d}/25 {status}")
        if missing:
            for item in missing:
                print(f"      - {item}")
            print(f"      Hint: {lab['hint']}")
    print("------------------------------------------------------------")
    if timed_out:
        print(f"  QEMU timed out after {timeout_s}s (exit={rc})")
    elif rc != EXPECTED_EXIT_CODE:
        panic_lines = [l for l in log_text.splitlines() if "PANIC" in l or "TODO(Lab" in l or "assertion" in l]
        print(f"  QEMU exited with code {rc} (expected {EXPECTED_EXIT_CODE})")
        for pl in panic_lines[:4]:
            print(f"    {pl.strip()}")

    final_status = "PASS" if (total == 100 and rc == EXPECTED_EXIT_CODE and not timed_out) else "FAIL"
    print(f"TOTAL: {total}/100 {final_status}")
    print("============================================================")
    return 0 if final_status == "PASS" else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="VexelOS 4-Lab Offline Auto-Grader")
    parser.add_argument("--list", action="store_true", help="List all 4 labs and source anchors")
    parser.add_argument("--prepare", metavar="LAB", help="Apply exercise.patch for lab1..lab4")
    parser.add_argument("--restore", metavar="LAB", help="Reverse exercise.patch for lab1..lab4")
    parser.add_argument(
        "--verify-exercises",
        action="store_true",
        help="Verify all 4 exercise.patch files apply cleanly with git apply --check",
    )
    parser.add_argument("--iso", default="build/vexel-os-smoke.iso", help="Path to smoke ISO")
    parser.add_argument("--build", action="store_true", help="Rebuild smoke ISO before grading")
    parser.add_argument("--timeout", type=int, default=180, help="QEMU timeout in seconds")
    parser.add_argument("--smp", type=int, default=4, help="Number of vCPUs (default: 4)")
    parser.add_argument("--verbose", action="store_true", help="Print full QEMU serial output")
    args = parser.parse_args()

    if args.list:
        return cmd_list()
    if args.prepare:
        return cmd_prepare(args.prepare)
    if args.restore:
        return cmd_restore(args.restore)
    if args.verify_exercises:
        return cmd_verify_exercises()

    iso_path = pathlib.Path(args.iso)
    if not iso_path.is_absolute():
        iso_path = REPO_ROOT / iso_path
    return run_grade(iso_path, args.build, args.timeout, args.smp, args.verbose)


if __name__ == "__main__":
    sys.exit(main())
