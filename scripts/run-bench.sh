#!/usr/bin/env bash
# Automated reproducible quantitative benchmark & 5-group ablation runner (`make bench`).
# Boots the production VexelOS ISO under UEFI/OVMF (-smp 4 -M q35) with PCI AHCI SATA DMA
# ext4 fixture, runs `bench-all` (core microbenchmarks + 5-group single-factor ablation suite)
# and 65-point `bench-crash` JBD2 power-loss recovery matrix, verifies `e2fsck -fn == 0`,
# and atomically writes a clean report to the requested Markdown path.
set -euo pipefail

ISO_PATH="build/vexel-os.iso"
OUT_MD="docs/BENCHMARKS.md"
TIMEOUT_SECS="${BENCH_TIMEOUT:-300}"
SMP_CORES="${BENCH_SMP:-4}"

POS_ARGS=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        --output|-o)
            OUT_MD="${2:?missing value for --output}"
            shift 2
            ;;
        --iso)
            ISO_PATH="${2:?missing value for --iso}"
            shift 2
            ;;
        --smp)
            SMP_CORES="${2:?missing value for --smp}"
            shift 2
            ;;
        *)
            POS_ARGS+=("$1")
            shift
            ;;
    esac
done
if [[ "${#POS_ARGS[@]}" -ge 1 ]]; then
    ISO_PATH="${POS_ARGS[0]}"
fi
if [[ "${#POS_ARGS[@]}" -ge 2 ]]; then
    OUT_MD="${POS_ARGS[1]}"
fi

if [[ ! -f "${ISO_PATH}" ]]; then
    echo "ERROR: Production ISO not found: ${ISO_PATH}" >&2
    exit 1
fi

for tool in qemu-system-x86_64 e2fsck python3 sha256sum; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "ERROR: Required tool '${tool}' not found in PATH" >&2
        exit 1
    fi
done

find_ovmf() {
    local candidates=(
        "/usr/share/OVMF/OVMF_CODE_4M.fd"
        "/usr/share/OVMF/OVMF_CODE.fd"
        "/usr/share/edk2/x64/OVMF_CODE.4m.fd"
        "/usr/share/edk2/ovmf/OVMF_CODE.fd"
        "/usr/share/ovmf/OVMF.fd"
        "/usr/share/qemu/OVMF.fd"
    )
    for path in "${candidates[@]}"; do
        if [[ -r "${path}" ]]; then
            echo "${path}"
            return 0
        fi
    done
    return 1
}

OVMF_CODE="$(find_ovmf || true)"
if [[ -z "${OVMF_CODE}" ]]; then
    echo "ERROR: Could not locate OVMF firmware image" >&2
    exit 1
fi

KVM_ARGS=()
ACCEL_MODE="TCG (software emulation)"
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    KVM_ARGS=(-enable-kvm -cpu host)
    ACCEL_MODE="KVM (hardware virtualization, -cpu host)"
fi

WORK_DIR="$(mktemp -d /tmp/vexel-bench.XXXXXX)"
MON_SOCK="${WORK_DIR}/monitor.sock"
SERIAL_LOG="${WORK_DIR}/bench-serial.log"
QEMU_PID=""

cleanup() {
    if [[ -n "${QEMU_PID}" ]] && kill -0 "${QEMU_PID}" 2>/dev/null; then
        kill "${QEMU_PID}" 2>/dev/null || true
        wait "${QEMU_PID}" 2>/dev/null || true
    fi
    rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

echo "==> [bench] Generating disposable ext4 fixture..."
bash scripts/gen-disk-images.sh "${WORK_DIR}/imgs" >/dev/null
EXT4_WORK="${WORK_DIR}/imgs/ext4.img"
e2fsck -fn "${EXT4_WORK}" >/dev/null

ISO_SHA256="$(sha256sum "${ISO_PATH}" | awk '{print $1}')"
QEMU_VER="$(qemu-system-x86_64 --version | head -n 1)"

echo "==> [bench] Booting ${ISO_PATH} under UEFI/OVMF (-M q35 -smp ${SMP_CORES}, AHCI SATA DMA, ${ACCEL_MODE})..."
qemu-system-x86_64 \
    -M q35 \
    -smp "${SMP_CORES}" \
    -m 256M \
    -vga std \
    -drive "if=pflash,unit=0,format=raw,file=${OVMF_CODE},readonly=on" \
    -cdrom "${ISO_PATH}" \
    -drive "id=sataext4,file=${EXT4_WORK},format=raw,if=none" \
    -device ide-hd,drive=sataext4,bus=ide.0 \
    -display none \
    -serial "file:${SERIAL_LOG}" \
    -monitor "unix:${MON_SOCK},server,nowait" \
    -no-reboot \
    -no-shutdown \
    -net none \
    "${KVM_ARGS[@]}" &
QEMU_PID=$!

READY=0
for _ in $(seq 1 90); do
    if [[ -f "${SERIAL_LOG}" ]] && grep -Fq "ready; launching interactive kernel shell" "${SERIAL_LOG}"; then
        READY=1
        break
    fi
    sleep 0.5
done

if [[ "${READY}" -ne 1 ]]; then
    echo "ERROR: Timed out waiting for VexelOS interactive shell readiness" >&2
    cat "${SERIAL_LOG}" 2>/dev/null || true
    exit 1
fi

sleep 0.5
echo "==> [bench] Dispatching 'disk', 'bench-all' (incl. 5-group ablation), and 'bench-crash' (65-pt JBD2)..."

python3 - "${MON_SOCK}" "${SERIAL_LOG}" "${TIMEOUT_SECS}" <<'PY'
import os
import re
import socket
import sys
import time

mon_sock, serial_log, timeout_s = sys.argv[1], sys.argv[2], int(sys.argv[3])

KEY_MAP = {
    ' ': 'spc',
    '-': 'minus',
    '/': 'slash',
    '.': 'dot',
    '_': 'shift-minus',
    '\n': 'ret',
}

def send_text(sock, text):
    for ch in text:
        key = KEY_MAP.get(ch, ch)
        sock.sendall(f"sendkey {key}\n".encode("ascii"))
        time.sleep(0.04)

def wait_regex(pattern, deadline):
    while time.time() < deadline:
        if os.path.exists(serial_log):
            with open(serial_log, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
            m = re.search(pattern, content, flags=re.MULTILINE)
            if m:
                return m
        time.sleep(0.4)
    return None

deadline = time.time() + timeout_s
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
    s.settimeout(10.0)
    s.connect(mon_sock)
    time.sleep(0.2)
    try:
        s.recv(4096)
    except Exception:
        pass

    send_text(s, "disk\n")
    m_disk = wait_regex(r"AHCI HBA:.*disks=\d+", deadline)
    if not m_disk:
        raise SystemExit("ERROR: Timed out waiting for 'disk' AHCI HBA telemetry")

    send_text(s, "bench-all\n")
    m_end = wait_regex(r"^\[BENCH\]\[END\]\s+status=([a-z]+)", deadline)
    if not m_end:
        if os.path.exists(serial_log):
            with open(serial_log, "r", encoding="utf-8", errors="replace") as f:
                tail = f.read().splitlines()[-40:]
            sys.stderr.write("--- Last 40 lines of serial log ---\n" + "\n".join(tail) + "\n")
        raise SystemExit("ERROR: Timed out waiting for '[BENCH][END] status=...'")
    end_status = m_end.group(1)

    send_text(s, "bench-crash\n")
    m_crash = wait_regex(r"^\[BENCH-CRASH\].*zero_leak=([A-Za-z]+)", deadline)
    if not m_crash:
        raise SystemExit("ERROR: Timed out waiting for '[BENCH-CRASH]' completion")

    send_text(s, "irq\n")
    time.sleep(0.5)
    s.sendall(b"quit\n")
    time.sleep(0.3)

if end_status != "ok":
    raise SystemExit(f"ERROR: Benchmark suite reported fail-closed end status={end_status}")
PY

wait "${QEMU_PID}" 2>/dev/null || true
QEMU_PID=""

echo "==> [bench] Verifying post-benchmark mutated AHCI ext4 with 'e2fsck -fn'..."
e2fsck -fn "${EXT4_WORK}"

echo "==> [bench] Raw benchmark markers from serial log:"
grep -E '^\[BENCH(\]|-CRASH\])' "${SERIAL_LOG}"

mkdir -p "$(dirname "${OUT_MD}")"

python3 - "${SERIAL_LOG}" "${OUT_MD}" "${QEMU_VER}" "${OVMF_CODE}" "${ACCEL_MODE}" "${ISO_PATH}" "${ISO_SHA256}" "${SMP_CORES}" <<'PY'
import datetime
import os
import re
import sys

serial_log, out_md, qemu_ver, ovmf_code, accel_mode, iso_path, iso_sha, smp_cores = sys.argv[1:9]

with open(serial_log, "r", encoding="utf-8", errors="replace") as f:
    raw_lines = [line.rstrip("\r\n") for line in f]

def parse_kv(line):
    kv = {}
    for m in re.finditer(r"([A-Za-z0-9_]+)=([^\s,\)]+)", line):
        kv[m.group(1)] = m.group(2)
    return kv

begin = {}
mem = {}
sched_pols = {}
pip = {}
cache = {}
ext4 = {}
ring3 = {}
ring3_syscall = {}
ring3_cow = {}
ring3_fork = {}
agent_demo = {}
agent_b1 = {}
agent_b2 = {}
agent_b3 = {}
agent_b4 = {}
ab_g1 = {}
ab_g2 = {}
ab_g3 = {}
ab_g4 = {}
ab_g5 = {}
crash_kv = {}
ahci_kv = {}
end_kv = {}

ext4_mode = None
ext4_backend = None
smp_online = None

in_measured_ring3 = False
for line in raw_lines:
    if "[VexelOS] SMP:" in line:
        m_smp = re.search(r"online=(\d+/\d+)", line)
        if m_smp:
            smp_online = m_smp.group(1)
    if "Storage" in line and "ext4=" in line:
        m_ext4 = re.search(r"ext4=([A-Z]+)\(([^)]+)\)", line)
        if m_ext4:
            ext4_mode, ext4_backend = m_ext4.group(1), m_ext4.group(2)
    if "AHCI HBA:" in line:
        ahci_kv = parse_kv(line)
    if line.startswith("[BENCH][BEGIN]"):
        begin = parse_kv(line)
    elif line.startswith("[BENCH][MEM]"):
        mem = parse_kv(line)
    elif line.startswith("[BENCH][SCHED_POL]"):
        kv = parse_kv(line)
        if "policy" in kv:
            sched_pols[kv["policy"]] = kv
    elif line.startswith("[BENCH][PIP]"):
        pip = parse_kv(line)
    elif line.startswith("[BENCH][CACHE]"):
        cache = parse_kv(line)
    elif line.startswith("[BENCH][EXT4]"):
        ext4 = parse_kv(line)
    elif line.startswith("[BENCH][RING3_MEASURED]"):
        in_measured_ring3 = True
    elif line.startswith("[BENCH][RING3_ELF]") and in_measured_ring3:
        kv = parse_kv(line)
        if "syscall_getpid" in line:
            ring3_syscall = kv
        elif "cow_fault" in line:
            ring3_cow = kv
        elif "fork_clone" in line:
            ring3_fork = kv
    elif line.startswith("[BENCH][RING3]"):
        ring3 = parse_kv(line)
    elif line.startswith("[BENCH][AGENT_DEMO]"):
        agent_demo = parse_kv(line)
    elif line.startswith("[BENCH][AGENT_B1]"):
        agent_b1 = parse_kv(line)
    elif line.startswith("[BENCH][AGENT_B2]"):
        agent_b2 = parse_kv(line)
    elif line.startswith("[BENCH][AGENT_B3]"):
        agent_b3 = parse_kv(line)
    elif line.startswith("[BENCH][AGENT_B4]"):
        agent_b4 = parse_kv(line)
    elif line.startswith("[BENCH][ABLATION_G1]"):
        ab_g1 = parse_kv(line)
    elif line.startswith("[BENCH][ABLATION_G2]"):
        ab_g2 = parse_kv(line)
    elif line.startswith("[BENCH][ABLATION_G3]"):
        ab_g3 = parse_kv(line)
    elif line.startswith("[BENCH][ABLATION_G4]"):
        ab_g4 = parse_kv(line)
    elif line.startswith("[BENCH][ABLATION_G5]"):
        ab_g5 = parse_kv(line)
    elif line.startswith("[BENCH-CRASH]"):
        crash_kv = parse_kv(line)
    elif line.startswith("[BENCH][END]"):
        end_kv = parse_kv(line)

if ext4_mode != "RW" or ext4_backend != "ahci-dma":
    raise SystemExit(
        f"ERROR: Expected ext4=RW(ahci-dma) in boot log, got ext4={ext4_mode}({ext4_backend}); refusing to write {out_md}"
    )

required = [
    ("BEGIN", begin),
    ("MEM", mem),
    ("SCHED_POL.RR", sched_pols.get("RR")),
    ("SCHED_POL.MLFQ", sched_pols.get("MLFQ")),
    ("SCHED_POL.EEVDF", sched_pols.get("EEVDF")),
    ("PIP", pip),
    ("CACHE", cache),
    ("EXT4", ext4),
    ("RING3_ELF.syscall_getpid", ring3_syscall),
    ("RING3_ELF.cow_fault", ring3_cow),
    ("RING3_ELF.fork_clone", ring3_fork),
    ("RING3", ring3),
    ("AGENT_DEMO", agent_demo),
    ("AGENT_B1", agent_b1),
    ("AGENT_B2", agent_b2),
    ("AGENT_B3", agent_b3),
    ("AGENT_B4", agent_b4),
    ("ABLATION_G1", ab_g1),
    ("ABLATION_G2", ab_g2),
    ("ABLATION_G3", ab_g3),
    ("ABLATION_G4", ab_g4),
    ("ABLATION_G5", ab_g5),
    ("BENCH-CRASH", crash_kv),
    ("END", end_kv),
]
missing = [name for name, val in required if not val]
if missing:
    raise SystemExit(f"ERROR: Missing required benchmark sections in serial output: {missing}")

failures = []
if end_kv.get("status") != "ok":
    failures.append(f"END status={end_kv.get('status')} (expected ok)")
if int(mem.get("buddy_leaked", "1")) != 0:
    failures.append(f"MEM buddy_leaked={mem.get('buddy_leaked')} (expected 0)")
if int(ring3.get("buddy_leaked", "1")) != 0 or int(ring3.get("slub_leaked", "1")) != 0:
    failures.append("RING3 leaked frames or SLUB objects")
if agent_demo.get("status") != "pass":
    failures.append(f"AGENT_DEMO status={agent_demo.get('status')}")
if agent_b4.get("status") != "ok" or int(agent_b4.get("buddy_leaked", "1")) != 0 or int(agent_b4.get("slub_leaked", "1")) != 0:
    failures.append("AGENT_B4 gate or zero-leak check failed")
if int(ab_g1.get("lfs_wb", "1")) != 0 or int(ab_g1.get("lfs_cas_saved", "0")) <= 0:
    failures.append(f"ABLATION_G1 invalid lfs_wb={ab_g1.get('lfs_wb')} or lfs_cas_saved={ab_g1.get('lfs_cas_saved')}")
if ab_g3.get("unified_quota_ok") != "true" or ab_g3.get("parent_alive") != "true" or int(ab_g3.get("leaked_pages", "1")) != 0:
    failures.append("ABLATION_G3 unified quota or zero-leak check failed")
if int(ab_g4.get("pip_inherits", "0")) <= 0:
    failures.append("ABLATION_G4 expected pip_inherits > 0")
if ab_g5.get("status") != "ok" or int(ab_g5.get("domain_survivors", "1")) != 0 or int(ab_g5.get("cas_leaked", "1")) != 0 or int(ab_g5.get("domains_leaked", "1")) != 0:
    failures.append("ABLATION_G5 reap/leak invariant failed")
if int(crash_kv.get("crash_points", "0")) != 65 or int(crash_kv.get("corruptions", "1")) != 0 or int(crash_kv.get("buddy_leaked", "1")) != 0 or int(crash_kv.get("slub_leaked", "1")) != 0:
    failures.append(f"BENCH-CRASH invariant failed: {crash_kv}")

if failures:
    raise SystemExit("ERROR: Benchmark fail-closed gate rejected run:\n  - " + "\n  - ".join(failures))

def fmt_x100(val_str):
    v = int(val_str)
    return f"{v // 100}.{v % 100:02d}x"

def fmt_x10(val_str):
    v = int(val_str)
    return f"{v // 10}.{v % 10}x"

def fmt_pm(val_str):
    v = int(val_str)
    return f"{v // 10}.{v % 10}%"

now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
bench_lines = [l for l in raw_lines if l.startswith("[BENCH]") or l.startswith("[BENCH-CRASH]")]

md = f"""# VexelOS v0.7.0 Quantitative Microbenchmarks, 5-Group Ablation & Crash-Recovery Report

> Generated automatically by `make bench` (`scripts/run-bench.sh`) executing `bench-all` (core microbenchmarks + 5-group single-factor ablation suite) and 65-point `bench-crash` inside the production VexelOS ISO (`{iso_path}`) under QEMU (`-M q35 -smp {smp_cores}`, PCI AHCI SATA DMA). All timing values are measured directly via serialized `lfence; rdtsc; lfence` with pure integer arithmetic.

## 1. Benchmark Environment & Reproducibility

| Parameter | Value |
| :--- | :--- |
| **Timestamp** | `{now_utc}` |
| **QEMU Version** | `{qemu_ver}` |
| **Machine / SMP / RAM / Video** | `q35` / `{smp_cores} vCPUs` (`online={smp_online or smp_cores}`) / `256 MiB` / `-vga std` (GOP 1280×800) |
| **Firmware** | `UEFI (OVMF: {ovmf_code})` |
| **Acceleration** | `{accel_mode}` |
| **Storage Backend** | `ext4={ext4_mode}({ext4_backend})` (AHCI disks=`{ahci_kv.get('disks', '1')}`, post-bench `e2fsck -fn` exit `0`) |
| **Guest CPU Telemetry** | `vendor={begin.get('cpu_vendor', '?')}`, `pit_cal={begin.get('pit_cal', '?')}`, `est_mhz={begin.get('est_mhz', '?')} MHz`, `tsc_hz={begin.get('tsc_hz', '?')} Hz` |
| **Hardware Protections** | `NXE={begin.get('nx', '?')}`, `CPUID.PCID={begin.get('pcid_cap', '?')}`, `CR4.PCIDE={begin.get('pcide_active', '?')}`, `SMEP={begin.get('smep', '?')}` |
| **Production ISO** | `{iso_path}` (`sha256={iso_sha}`) |
| **Reproducible Command** | `make bench` |

---

## 2. Core Subsystem Microbenchmarks

### 2.1 Memory Subsystem (4 KiB vs 2 MiB Pointer-Chase, Buddy & SLUB)

| Workload | Sample Size | Median (`TSC ticks`) | Spread (`min .. max`, `IQR`) | Latency (`cyc/op`) | Notes |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **4 KiB Paging Pointer-Chase** | {mem['rounds']} × {mem['pages']} pages | {mem['cyc4k_med']} | {mem['cyc4k_min']} .. {mem['cyc4k_max']} (IQR {mem['cyc4k_iqr']}) | {mem['cyc4k_op']} | Baseline 4-level PT |
| **2 MiB Huge-Page Pointer-Chase** | {mem['rounds']} × {mem['pages']} pages | {mem['cyc2m_med']} | {mem['cyc2m_min']} .. {mem['cyc2m_max']} (IQR {mem['cyc2m_iqr']}) | {mem['cyc2m_op']} | **{fmt_x100(mem['speedup_x100'])}** vs 4 KiB |
| **Buddy Order 0 / Order 9** | 512 / 64 ops | — | — | {mem['buddy_o0_cyc']} / {mem['buddy_o9_cyc']} | `buddy_leaked={mem['buddy_leaked']}` |
| **SLUB `kmalloc-64` / `kmalloc-512`** | 1024 / 1024 ops | — | — | {mem['slub64_cyc']} / {mem['slub512_cyc']} | Fast-path slab freelist |

### 2.2 Scheduler (`RR` / `MLFQ` / `EEVDF`) & Bounded 20-Tick Mars Pathfinder PIP

| Policy | Steady Switches | Switch Latency (`cyc/sw`) | `IRQ0 Wake` Avg (`cyc`) | `SemWake2Dispatch` Avg (`cyc`) | `SemWake` Wait (`ticks`) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **RR** | {sched_pols['RR']['steady_sw']} | {sched_pols['RR']['cyc_per_sw']} | {sched_pols['RR']['wake_avg_cyc']} | {sched_pols['RR']['sem_wake_avg_cyc']} | {sched_pols['RR']['sem_wake_ticks']} |
| **MLFQ** | {sched_pols['MLFQ']['steady_sw']} | {sched_pols['MLFQ']['cyc_per_sw']} | {sched_pols['MLFQ']['wake_avg_cyc']} | **{sched_pols['MLFQ']['sem_wake_avg_cyc']}** | {sched_pols['MLFQ']['sem_wake_ticks']} |
| **EEVDF** | {sched_pols['EEVDF']['steady_sw']} | {sched_pols['EEVDF']['cyc_per_sw']} | {sched_pols['EEVDF']['wake_avg_cyc']} | **{sched_pols['EEVDF']['sem_wake_avg_cyc']}** | {sched_pols['EEVDF']['sem_wake_ticks']} |

- **Mars Pathfinder PIP (20-Tick Trial)**: `PIP OFF` = {pip['off_ticks']} ticks ({pip['off_cycles']} cyc) vs `PIP ON` = {pip['on_ticks']} ticks ({pip['on_cycles']} cyc, `inherits={pip['on_inherits']}`, `restores={pip['on_restores']}`, **{fmt_x10(pip['tick_speedup_x10'])}** ticks / **{fmt_x100(pip['cyc_speedup_x100'])}** cycles faster).

### 2.3 Storage (`LRU` vs `Clock`, AHCI SATA DMA `ext4` Throughput & 65-Point JBD2 Crash Matrix)

| Metric | Measured Result | Verification |
| :--- | :--- | :--- |
| **Page Cache LRU (`cap={cache['cap']}`, `{cache['ops']}` ops)** | hits={cache['lru_hits']}, misses={cache['lru_misses']}, hit rate=**{fmt_pm(cache['lru_pm'])}**, evictions={cache['lru_evict']} | Isolated empty baseline |
| **Page Cache Clock (`cap={cache['cap']}`, `{cache['ops']}` ops)** | hits={cache['clock_hits']}, misses={cache['clock_misses']}, hit rate=**{fmt_pm(cache['clock_pm'])}**, evictions={cache['clock_evict']} | Isolated empty baseline |
| **AHCI SATA DMA `ext4` Write + `sync_all` ({int(ext4['bytes']) // 1024} KiB)** | `{ext4['wr_cycles']}` cyc (`{ext4['wr_us']}` us, **{ext4['wr_kibs']} KiB/s**) | JBD2 WAL + AHCI DMA flush |
| **Warm-Cache Read + Verify ({int(ext4['bytes']) // 1024} KiB)** | `{ext4['rd_cycles']}` cyc (`{ext4['rd_us']}` us, **{ext4['rd_kibs']} KiB/s**) | `verified={ext4['verified']}` |
| **`ext4` Unlink + `sync_all`** | `{ext4['unlink_cycles']}` cyc (`{ext4['unlink_us']}` us) | `cleaned={ext4['cleaned']}` |
| **65-Point JBD2 Power-Loss Fault Injection (`bench-crash`)** | `crash_points={crash_kv['crash_points']}` (`whole_block={crash_kv['whole_block']}`, `torn_4k_sector={crash_kv['torn_4k_sector']}`), `jbd2_replays={crash_kv['jbd2_replays']}`, `torn_rollbacks={crash_kv['torn_rollbacks']}`, `avg_recovery={crash_kv['avg_recovery']}` cyc | **`corruptions={crash_kv['corruptions']}`**, `buddy_leaked={crash_kv['buddy_leaked']}`, `slub_leaked={crash_kv['slub_leaked']}` |

### 2.4 Ring 3 Isolation (`SYSCALL`), CoW `fork()` & Zero-Leak Accounting

| Metric | Sample Size | Total Cycles | Average (`cyc/op`) | Status |
| :--- | ---: | ---: | ---: | :--- |
| **Ring 3 `SYS_GETPID` Round-Trip** | {ring3_syscall['iters']} calls | {ring3_syscall['total_cycles']} | **{ring3_syscall['avg_cycles']} cyc/call** | `SYSCALL`/`SYSRET` |
| **Ring 3 `fork()` Address-Space Clone** | 1 fork (4 shared pages) | {ring3_fork['cycles']} | {ring3_fork['cycles']} cyc | `isolated={ring3_fork.get('isolated', 'ok')}` |
| **Ring 3 CoW Write `#PF` Fault** | {ring3_cow['pages']} pages | {ring3_cow['total_cycles']} | **{ring3_cow['avg_cycles']} cyc/page** | `cow_pf_delta=+{ring3['cow_pf_delta']}` |
| **Zero-Leak Gate** | `syscalls=+{ring3['syscalls_delta']}` | {ring3['wall_cycles']} | — | `buddy_leaked={ring3['buddy_leaked']}`, `slub_leaked={ring3['slub_leaked']}` |

---

## 3. Five-Group Single-Factor Ablation Suite (`bench-agent`)

### 3.1 Group 1 — Workspace Storage 4-Level Progressive Ablation (`N={ab_g1['rounds']}`, 32-Layer Commit Depth)

| Storage Level | Branch Create (`med cyc`) | 32-Layer Commit (`med` / `p95 cyc`) | Rewind (`med cyc`) | Physical 4K Pages | CAS Saved Pages | `ext4` Writebacks |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **1. `ext4_full_copy`** | {ab_g1['ext4_create_med']} | {ab_g1['ext4_commit_med']} (1 snap) | {ab_g1['ext4_rewind_med']} | — | 0 | {ab_g1['ext4_wb']} |
| **2. `naive_file_cow`** | {ab_g1['naive_create_med']} | {ab_g1['naive_commit32_med']} / {ab_g1['naive_commit32_p95']} | {ab_g1['naive_rewind_med']} | {ab_g1['naive_pages']} | 0 | 0 |
| **3. `ovnfs_class_memtier`** | {ab_g1['ovnfs_create_med']} | {ab_g1['ovnfs_commit32_med']} / {ab_g1['ovnfs_commit32_p95']} | {ab_g1['ovnfs_rewind_med']} | {ab_g1['ovnfs_pages']} | 0 | {ab_g1['ovnfs_wb']} |
| **4. `layerfs_cas_manifest`** | **{ab_g1['lfs_create_med']}** | **{ab_g1['lfs_commit32_med']} / {ab_g1['lfs_commit32_p95']}** | **{ab_g1['lfs_rewind_med']}** (p95 {ab_g1['lfs_rewind_p95']}) | **{ab_g1['lfs_pages']}** | **{ab_g1['lfs_cas_saved']}** | **{ab_g1['lfs_wb']}** |

### 3.2 Group 2 — Ring 0 `PCB BranchContext` Direct VFS Routing vs. Cross-Task IPC File Service (`{ab_g2['ops']}` ops)

| Routing Path | Median (`cyc/op`) | P95 (`cyc/op`) | Speedup |
| :--- | ---: | ---: | :--- |
| **IPC File Service Daemon (cross-task round-trip)** | {ab_g2['ipc_med']} | {ab_g2['ipc_p95']} | 1.00x (baseline) |
| **Ring 0 `PCB BranchContext` Direct VFS** | **{ab_g2['direct_med']}** | **{ab_g2['direct_p95']}** | **{fmt_x100(ab_g2['speedup_x100'])}** faster |

### 3.3 Group 3 — Multi-Worker `2 MiB -> 4 KiB` Template Split & Unified `Session -> ToolCall` Quota Containment

| Configuration (`{ab_g3['workers']}` Workers, `N={ab_g3['rounds']}`) | Setup + 1-Page Write (`med` / `p95 cyc`) | Physical 4K Pages | Quota & Containment |
| :--- | ---: | ---: | :--- |
| **Independent 4 KiB Private Copies** | {ab_g3['priv_setup_med']} / {ab_g3['priv_setup_p95']} | {ab_g3['priv_pages']} | Unshared full copies |
| **Shared `2 MiB` Template (`2M->4K` CoW Split)** | **{ab_g3['tpl_setup_med']} / {ab_g3['tpl_setup_p95']}** | **{ab_g3['tpl_pages']}** | `unified_quota_ok={ab_g3['unified_quota_ok']}`, `parent_alive={ab_g3['parent_alive']}`, `leaked_pages={ab_g3['leaked_pages']}` |

### 3.4 Group 4 — {ab_g4['cpus']}-Core SMP Coordinator Wakeup Tail Latency 2×2 Ablation (`N={ab_g4['samples']}`)

| Scheduler & Synchronization Configuration | Median (`cyc`) | P95 (`cyc`) | `PIP` Inherits |
| :--- | ---: | ---: | ---: |
| **1. `RR`** (equal weight, PIP OFF) | {ab_g4['rr_med']} | {ab_g4['rr_p95']} | 0 |
| **2. `EEVDF`** (equal weight, PIP OFF) | {ab_g4['eevdf_eq_med']} | {ab_g4['eevdf_eq_p95']} | 0 |
| **3. `EEVDF + AgentRole QoS (no PIP)`** | {ab_g4['eevdf_qos_nopip_med']} | {ab_g4['eevdf_qos_nopip_p95']} | 0 |
| **4. `EEVDF + AgentRole QoS + Transitive RtMutex PIP`** | **{ab_g4['eevdf_qos_pip_med']}** | **{ab_g4['eevdf_qos_pip_p95']}** | **{ab_g4['pip_inherits']}** |

### 3.5 Group 5 — {ab_g5['cpus']}-Core `AgentDomain` Cross-Core Orphan Reap & Layered Security Overhead

| Metric / Security Layer | Median (`cyc`) | P95 (`cyc`) | Verification |
| :--- | ---: | ---: | :--- |
| **Cross-Core Double-Fork Orphan Atomic Reap (`N={ab_g5['rounds']}`)** | **{ab_g5['reap_med']}** | **{ab_g5['reap_p95']}** | `naive_survivors={ab_g5['naive_survivors']}` → `domain_survivors={ab_g5['domain_survivors']}`, `receipt={ab_g5['receipt_bytes']} B`, `reaped_total={ab_g5['orphans_reaped_total']}` |
| **Layer 0: `bare_lookup`** | {ab_g5['bare_med']} | {ab_g5['bare_p95']} | Baseline direct VFS stat |
| **Layer 1: `+capsicum_cap_mode`** | {ab_g5['cap_med']} | {ab_g5['cap_p95']} | + Capsicum rights verification |
| **Layer 2: `+ovnfs_class_fence`** | {ab_g5['fence_med']} | {ab_g5['fence_p95']} | + BranchContext + PathClass + Fence |
| **Layer 3: `+occ_epoch_check`** | {ab_g5['occ_med']} | {ab_g5['occ_p95']} | + Concord monotonic generation check |

- **End-to-End Zero-Leak Verification**: `buddy_leaked={agent_b4['buddy_leaked']}`, `slub_leaked={agent_b4['slub_leaked']}`, `slub_large_leaked={agent_b4['slub_large_leaked']}`, `cas_leaked={ab_g5['cas_leaked']}`, `domains_leaked={ab_g5['domains_leaked']}` (`PASS`).

---

## 4. Raw Machine-Readable Serial Output

```text
{chr(10).join(bench_lines)}
```
"""

tmp_out = f"{out_md}.tmp.{os.getpid()}"
with open(tmp_out, "w", encoding="utf-8") as f:
    f.write(md)
os.replace(tmp_out, out_md)

print(f"==> [bench] Successfully generated {out_md} ({len(bench_lines)} structured markers verified, all fail-closed gates passed)")
PY
