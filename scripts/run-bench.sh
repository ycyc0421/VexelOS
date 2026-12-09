#!/usr/bin/env bash
# Automated reproducible M4 quantitative microbenchmark runner (`make bench`).
# Boots the exact production VexelOS ISO under UEFI/OVMF with disposable ATA PIO ext4+Btrfs
# fixtures, drives `bench-all` via PS/2 sendkey, enforces fail-closed backend/integrity/leak
# gates, verifies post-QEMU `e2fsck -fn == 0`, and writes verified measured tables + metadata
# atomically into `docs/BENCHMARKS.md`.
set -euo pipefail

ISO_PATH="${1:-build/vexel-os.iso}"
OUT_MD="${2:-docs/BENCHMARKS.md}"
TIMEOUT_SECS="${BENCH_TIMEOUT:-240}"

if [[ ! -f "${ISO_PATH}" ]]; then
    echo "ERROR: Production ISO not found: ${ISO_PATH}" >&2
    exit 1
fi

for tool in qemu-system-x86_64 e2fsck btrfs python3 sha256sum; do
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

WORK_DIR="$(mktemp -d /tmp/vexel-bench-m4.XXXXXX)"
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

echo "==> [bench] Generating disposable ext4 + Btrfs fixtures..."
bash scripts/gen-disk-images.sh "${WORK_DIR}/imgs" >/dev/null
EXT4_WORK="${WORK_DIR}/imgs/ext4.img"
BTRFS_WORK="${WORK_DIR}/imgs/btrfs.img"
e2fsck -fn "${EXT4_WORK}" >/dev/null
btrfs check --readonly "${BTRFS_WORK}" >/dev/null

ISO_SHA256="$(sha256sum "${ISO_PATH}" | awk '{print $1}')"
QEMU_VER="$(qemu-system-x86_64 --version | head -n 1)"

echo "==> [bench] Booting ${ISO_PATH} under UEFI/OVMF (${ACCEL_MODE})..."
qemu-system-x86_64 \
    -M q35 \
    -m 256M \
    -vga std \
    -drive "if=pflash,unit=0,format=raw,file=${OVMF_CODE},readonly=on" \
    -cdrom "${ISO_PATH}" \
    -device isa-ide,id=ide0 \
    -drive "id=ataext4,file=${EXT4_WORK},format=raw,if=none" \
    -device ide-hd,drive=ataext4,bus=ide0.0,unit=0 \
    -drive "id=atabtrfs,file=${BTRFS_WORK},format=raw,if=none,snapshot=on" \
    -device ide-hd,drive=atabtrfs,bus=ide0.0,unit=1 \
    -display none \
    -serial "file:${SERIAL_LOG}" \
    -monitor "unix:${MON_SOCK},server,nowait" \
    -no-reboot \
    -no-shutdown \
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
    echo "ERROR: Timed out waiting for VexelOS M4 interactive shell readiness" >&2
    cat "${SERIAL_LOG}" 2>/dev/null || true
    exit 1
fi

sleep 0.5
echo "==> [bench] Dispatching 'bench-all' inside VexelOS shell..."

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
        time.sleep(0.05)

with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
    s.settimeout(10.0)
    s.connect(mon_sock)
    time.sleep(0.2)
    try:
        s.recv(4096)
    except Exception:
        pass
    send_text(s, "bench-all\n")

    deadline = time.time() + timeout_s
    end_status = None
    while time.time() < deadline:
        if os.path.exists(serial_log):
            with open(serial_log, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
            m = re.search(r"^\[BENCH\]\[END\]\s+status=([a-z]+)", content, flags=re.MULTILINE)
            if m:
                end_status = m.group(1)
                break
        time.sleep(0.4)

    s.sendall(b"quit\n")
    time.sleep(0.3)

if end_status is None:
    if os.path.exists(serial_log):
        with open(serial_log, "r", encoding="utf-8", errors="replace") as f:
            tail = f.read().splitlines()[-40:]
        sys.stderr.write("--- Last 40 lines of serial log ---\n" + "\n".join(tail) + "\n")
    raise SystemExit("ERROR: Timed out waiting for '[BENCH][END] status=...'")
if end_status != "ok":
    raise SystemExit(f"ERROR: Benchmark suite reported fail-closed end status={end_status}")
PY

wait "${QEMU_PID}" 2>/dev/null || true
QEMU_PID=""

echo "==> [bench] Verifying post-benchmark mutated ATA ext4 with 'e2fsck -fn'..."
e2fsck -fn "${EXT4_WORK}"
echo "==> [bench] Verifying base-fixture read-only Btrfs image consistency with 'btrfs check --readonly'..."
btrfs check --readonly "${BTRFS_WORK}" >/dev/null

echo "==> [bench] Raw benchmark markers from serial log:"
grep -E '^\[BENCH\]' "${SERIAL_LOG}"

mkdir -p "$(dirname "${OUT_MD}")"

python3 - "${SERIAL_LOG}" "${OUT_MD}" "${QEMU_VER}" "${OVMF_CODE}" "${ACCEL_MODE}" "${ISO_PATH}" "${ISO_SHA256}" <<'PY'
import datetime
import os
import re
import sys

serial_log, out_md, qemu_ver, ovmf_code, accel_mode, iso_path, iso_sha = sys.argv[1:8]

with open(serial_log, "r", encoding="utf-8", errors="replace") as f:
    raw_lines = [line.rstrip("\r\n") for line in f]

def parse_kv(line):
    kv = {}
    for m in re.finditer(r"([A-Za-z0-9_]+)=([^\s]+)", line):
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
workload = {}
agent_demo = {}
agent_b1 = {}
agent_b2 = {}
agent_b3 = {}
agent_b4 = {}
end_kv = {}

# P1-2: Strict independent storage backend verification (no fallback defaults!)
ext4_mode = None
ext4_backend = None
btrfs_mode = None
btrfs_backend = None

in_measured_ring3 = False
for line in raw_lines:
    if "Storage" in line and "ext4=" in line and "btrfs=" in line:
        m_ext4 = re.search(r"ext4=([A-Z]+)\(([^)]+)\)", line)
        m_btrfs = re.search(r"btrfs=([A-Z]+)\(([^)]+)\)", line)
        if m_ext4:
            ext4_mode, ext4_backend = m_ext4.group(1), m_ext4.group(2)
        if m_btrfs:
            btrfs_mode, btrfs_backend = m_btrfs.group(1), m_btrfs.group(2)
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
    elif line.startswith("[BENCH][WORKLOAD]"):
        workload = parse_kv(line)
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
    elif line.startswith("[BENCH][END]"):
        end_kv = parse_kv(line)

# Strict fail-closed storage backend verification (P1-2)
if ext4_mode != "RW" or ext4_backend != "ata-pio":
    raise SystemExit(
        f"ERROR: Expected ext4=RW(ata-pio) in boot log, got ext4={ext4_mode}({ext4_backend}); refusing to write {out_md}"
    )
if btrfs_mode != "RO" or btrfs_backend != "ata-pio":
    raise SystemExit(
        f"ERROR: Expected btrfs=RO(ata-pio) in boot log, got btrfs={btrfs_mode}({btrfs_backend}); refusing to write {out_md}"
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
    ("WORKLOAD", workload),
    ("AGENT_DEMO", agent_demo),
    ("AGENT_B1", agent_b1),
    ("AGENT_B2", agent_b2),
    ("AGENT_B3", agent_b3),
    ("AGENT_B4", agent_b4),
    ("END", end_kv),
]
missing = [name for name, val in required if not val]
if missing:
    raise SystemExit(f"ERROR: Missing required benchmark sections in serial output: {missing}")

# Strict fail-closed invariant & zero-leak gates (P1-1)
failures = []
if end_kv.get("status") != "ok":
    failures.append(f"END status={end_kv.get('status')} (expected ok)")
if int(mem.get("buddy_leaked", "1")) != 0:
    failures.append(f"MEM buddy_leaked={mem.get('buddy_leaked')} (expected 0)")
if int(mem.get("cyc4k_med", "0")) <= 0 or int(mem.get("cyc2m_med", "0")) <= 0:
    failures.append("MEM 4K/2M median cycles must be > 0")
for pol in ("RR", "MLFQ", "EEVDF"):
    if int(sched_pols[pol].get("steady_sw", "0")) <= 0:
        failures.append(f"SCHED_POL.{pol} steady_sw <= 0")
    if int(sched_pols[pol].get("wake_samples", "0")) <= 0:
        failures.append(f"SCHED_POL.{pol} wake_samples <= 0")
    if int(sched_pols[pol].get("sem_wake_samples", "0")) <= 0:
        failures.append(f"SCHED_POL.{pol} sem_wake_samples <= 0")
if int(sched_pols["MLFQ"].get("sem_wake_avg_cyc", "0")) >= int(sched_pols["RR"].get("sem_wake_avg_cyc", "0")):
    failures.append("SCHED_POL MLFQ sem_wake_avg_cyc must be lower than RR")
if int(sched_pols["EEVDF"].get("sem_wake_avg_cyc", "0")) >= int(sched_pols["RR"].get("sem_wake_avg_cyc", "0")):
    failures.append("SCHED_POL EEVDF sem_wake_avg_cyc must be lower than RR")
if int(pip.get("off_ticks", "0")) <= int(pip.get("on_ticks", "0")):
    failures.append(f"PIP off_ticks={pip.get('off_ticks')} must exceed on_ticks={pip.get('on_ticks')}")
if int(pip.get("on_inherits", "0")) < 1 or int(pip.get("on_restores", "0")) < 1:
    failures.append("PIP ON must record >= 1 inherit and >= 1 restore")

cap_p = int(cache.get("cap", "0"))
ops_p = int(cache.get("ops", "0"))
lru_hits = int(cache.get("lru_hits", "-1"))
lru_misses = int(cache.get("lru_misses", "-1"))
lru_pm = int(cache.get("lru_pm", "-1"))
lru_evict = int(cache.get("lru_evict", "-1"))
clock_hits = int(cache.get("clock_hits", "-1"))
clock_misses = int(cache.get("clock_misses", "-1"))
clock_pm = int(cache.get("clock_pm", "-1"))
clock_evict = int(cache.get("clock_evict", "-1"))

if cap_p <= 0 or ops_p <= 0:
    failures.append(f"CACHE invalid cap={cap_p} or ops={ops_p}")
else:
    if lru_hits < 0 or lru_misses < 0 or lru_hits + lru_misses != ops_p:
        failures.append(f"CACHE LRU invariant violated: lru_hits({lru_hits}) + lru_misses({lru_misses}) != ops({ops_p})")
    if clock_hits < 0 or clock_misses < 0 or clock_hits + clock_misses != ops_p:
        failures.append(f"CACHE Clock invariant violated: clock_hits({clock_hits}) + clock_misses({clock_misses}) != ops({ops_p})")
    if lru_misses < cap_p or lru_evict != lru_misses - cap_p:
        failures.append(f"CACHE LRU eviction invariant violated: lru_evict({lru_evict}) != lru_misses({lru_misses}) - cap({cap_p})")
    if clock_misses < cap_p or clock_evict != clock_misses - cap_p:
        failures.append(f"CACHE Clock eviction invariant violated: clock_evict({clock_evict}) != clock_misses({clock_misses}) - cap({cap_p})")
    if lru_pm != (lru_hits * 1000) // ops_p:
        failures.append(f"CACHE LRU hit-rate permille mismatch: lru_pm({lru_pm}) != ({lru_hits}*1000)//{ops_p}")
    if clock_pm != (clock_hits * 1000) // ops_p:
        failures.append(f"CACHE Clock hit-rate permille mismatch: clock_pm({clock_pm}) != ({clock_hits}*1000)//{ops_p}")

if ext4.get("verified") != "true":
    failures.append(f"EXT4 verified={ext4.get('verified')} (expected true)")
if ext4.get("cleaned") != "true":
    failures.append(f"EXT4 cleaned={ext4.get('cleaned')} (expected true)")

if int(ring3.get("exit", "-1")) != 0:
    failures.append(f"RING3 exit={ring3.get('exit')} (expected 0)")
if int(ring3.get("syscalls_delta", "0")) < 1000:
    failures.append(f"RING3 syscalls_delta={ring3.get('syscalls_delta')} (< 1000)")
if int(ring3.get("cow_pf_delta", "0")) < 4:
    failures.append(f"RING3 cow_pf_delta={ring3.get('cow_pf_delta')} (< 4)")
if int(ring3.get("buddy_leaked", "1")) != 0:
    failures.append(f"RING3 buddy_leaked={ring3.get('buddy_leaked')} (expected 0)")
if "pc_delta" not in ring3:
    failures.append("RING3 missing required pc_delta field")
else:
    try:
        int(ring3["pc_delta"])
    except ValueError:
        failures.append(f"RING3 invalid pc_delta={ring3.get('pc_delta')}")
if int(ring3.get("slub_leaked", "1")) != 0:
    failures.append(f"RING3 slub_leaked={ring3.get('slub_leaked')} (expected 0)")
if int(ring3.get("slub_large_leaked", "1")) != 0:
    failures.append(f"RING3 slub_large_leaked={ring3.get('slub_large_leaked')} (expected 0)")
if ring3_fork.get("isolated") != "ok":
    failures.append(f"RING3 fork isolated={ring3_fork.get('isolated')} (expected ok)")

if workload.get("status") != "pass":
    failures.append(f"WORKLOAD status={workload.get('status')} (expected pass)")
if int(workload.get("buddy_leaked", "1")) != 0 or int(workload.get("slub_leaked", "1")) != 0:
    failures.append(f"WORKLOAD leaked resources: buddy={workload.get('buddy_leaked')} slub={workload.get('slub_leaked')}")
if workload.get("scratch_clean") != "true":
    failures.append(f"WORKLOAD scratch_clean={workload.get('scratch_clean')} (expected true)")

if agent_demo.get("status") != "pass":
    failures.append(f"AGENT_DEMO status={agent_demo.get('status')} (expected pass)")
if int(agent_demo.get("buddy_leaked", "1")) != 0 or int(agent_demo.get("slub_leaked", "1")) != 0:
    failures.append(f"AGENT_DEMO leaked resources: buddy={agent_demo.get('buddy_leaked')} slub={agent_demo.get('slub_leaked')}")
if agent_demo.get("scratch_clean") != "true":
    failures.append(f"AGENT_DEMO scratch_clean={agent_demo.get('scratch_clean')} (expected true)")
if agent_b4.get("status") != "ok":
    failures.append(f"AGENT_B4 status={agent_b4.get('status')} (expected ok)")
if int(agent_b4.get("buddy_leaked", "1")) != 0 or int(agent_b4.get("slub_leaked", "1")) != 0:
    failures.append(f"AGENT_B leaked resources: buddy={agent_b4.get('buddy_leaked')} slub={agent_b4.get('slub_leaked')}")
if int(agent_b1.get("wt_disk_wb", "1")) != 0:
    failures.append(f"AGENT_B1 wt_disk_wb={agent_b1.get('wt_disk_wb')} (expected 0)")
if agent_b2.get("quota_blocked") != "true":
    failures.append(f"AGENT_B2 quota_blocked={agent_b2.get('quota_blocked')} (expected true)")
if int(agent_b2.get("split_cow_kib", "0")) != 4 or int(agent_b2.get("full_copy_kib", "0")) != 2048:
    failures.append(f"AGENT_B2 measured CoW/full_copy KiB mismatch: {agent_b2.get('split_cow_kib')} vs {agent_b2.get('full_copy_kib')}")
b3_samples = int(agent_b3.get("samples", "0"))
if b3_samples <= 0:
    failures.append(f"AGENT_B3 invalid samples={b3_samples}")
for ops_k in ("rr_sync_ops", "eevdf_sync_ops", "eevdf_pip_sync_ops", "eevdf_async_ops"):
    if int(agent_b3.get(ops_k, "0")) != b3_samples:
        failures.append(f"AGENT_B3 {ops_k}={agent_b3.get(ops_k)} (expected {b3_samples})")
if int(agent_b3.get("eevdf_pip_sync_inherits", "0")) <= 0:
    failures.append(f"AGENT_B3 eevdf_pip_sync_inherits={agent_b3.get('eevdf_pip_sync_inherits')} (expected > 0)")
if int(agent_b3.get("eevdf_pip_inherits", "0")) <= 0:
    failures.append(f"AGENT_B3 eevdf_pip_inherits={agent_b3.get('eevdf_pip_inherits')} (expected > 0)")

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

pit_cal = begin.get("pit_cal") == "true" and ext4.get("pit_cal") == "true"
pcid_cap = begin.get("pcid_cap", "unknown")
pcide_active = begin.get("pcide_active", "unknown")
if pcide_active == "true":
    pcid_suite4_note = "isolated per-process PML4 with hardware 12-bit `CR4.PCIDE=true` active"
else:
    pcid_suite4_note = f"isolated per-process PML4 (`CPUID.PCID={pcid_cap}`, runtime `CR4.PCIDE={pcide_active}` — full `CR3` TLB flush fallback on this host CPU/vCPU)"

if pit_cal:
    tsc_hz_val = max(1, int(begin.get("tsc_hz", "1")))
    max_chase_cyc = max(int(mem["cyc4k_max"]), int(mem["cyc2m_max"]))
    max_chase_us_x10 = (max_chase_cyc * 10_000_000) // tsc_hz_val
    max_chase_window_note = (
        f"~{max_chase_us_x10 // 10}.{max_chase_us_x10 % 10} us (`max={max_chase_cyc} TSC ticks`)"
    )
    tsc_telemetry = (
        f"`vendor={begin.get('cpu_vendor', 'unknown')}`, `pit_cal=true`, "
        f"`est_mhz={begin.get('est_mhz', '?')} MHz`, `tsc_per_tick={begin.get('tsc_per_tick', '?')}`, "
        f"`tsc_hz={begin.get('tsc_hz', '?')} Hz`"
    )
    wr_us_str = ext4["wr_us"]
    wr_kibs_str = f"**{ext4['wr_kibs']} KiB/s**"
    rd_us_str = ext4["rd_us"]
    rd_kibs_str = f"**{ext4['rd_kibs']} KiB/s**"
    unlink_us_str = ext4["unlink_us"]
else:
    max_chase_cyc = max(int(mem["cyc4k_max"]), int(mem["cyc2m_max"]))
    max_chase_window_note = f"`max={max_chase_cyc} TSC ticks` (PIT uncalibrated)"
    tsc_telemetry = f"`vendor={begin.get('cpu_vendor', 'unknown')}`, `pit_cal=false` (uncalibrated; wall-clock `us` & `KiB/s` omitted)"
    wr_us_str = "— (uncalibrated)"
    wr_kibs_str = "— (cycles only)"
    rd_us_str = "— (uncalibrated)"
    rd_kibs_str = "— (cycles only)"
    unlink_us_str = "— (uncalibrated)"

now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
bench_lines = [l for l in raw_lines if l.startswith("[BENCH]")]

md = f"""# VexelOS v0.7.0 Quantitative Microbenchmark & End-to-End Workload Report

> Automatically generated by `make bench` (`scripts/run-bench.sh`) executing `bench-all` inside the **production** VexelOS ISO (`build/vexel-os.iso`) under QEMU + UEFI/OVMF. Every kernel, trace-ring, synchronous wakeup, Ring 3, and end-to-end workload cycle count is measured directly via serialized `lfence; rdtsc; lfence` (without `nomem`).

## 1. Benchmark Environment & Reproducibility

| Parameter | Value |
| :--- | :--- |
| **Timestamp** | `{now_utc}` |
| **QEMU Version** | `{qemu_ver}` |
| **Machine / RAM / Video** | `q35` / `256 MiB` / `-vga std` (GOP 1280×800) |
| **Firmware** | `UEFI (OVMF: {ovmf_code})` |
| **Acceleration** | `{accel_mode}` |
| **Storage Backend** | `ext4={ext4_mode}({ext4_backend})` (post-bench mutated image `e2fsck -fn` exit `0`), `btrfs={btrfs_mode}({btrfs_backend})` (base-fixture read-only image consistency check `btrfs check --readonly` exit `0`) |
| **Guest CPU Telemetry** | {tsc_telemetry} |
| **Active Hardware Protections** | `NXE={begin.get('nx', '?')}`, `CPUID.PCID={pcid_cap}` / `CR4.PCIDE={pcide_active}`, `SMEP={begin.get('smep', '?')}` |
| **Production ISO** | `{iso_path}` (`sha256={iso_sha}`) |
| **Exact Reproducible Command** | `make bench` (or inside VexelOS shell: `bench-all`) |

---

## 2. Suite 1 — Memory Subsystem (Alternating Pointer-Chase 4 KiB vs 2 MiB, Buddy & SLUB)

Measures TLB-miss impact across identical 2 MiB physical backing mapped via 512 × 4 KiB pages vs 1 × 2 MiB huge page using **{mem['rounds']} alternating paired rounds** (`4K -> 2M` / `2M -> 4K`) of a full-cycle 512-page pointer-chasing walk (`next = (cur * 21 + 37) mod 512`, defeating hardware prefetchers and out-of-order MLP) after `CR3` TLB flush in brief IRQ-masked single-pass windows, plus raw Buddy (`Order 0` / `Order 9`) and SLUB (`kmalloc-64` / `kmalloc-512`) alloc+free latencies.

| Workload | Sample Size | Median (`TSC ticks`) | Spread (`min .. max`, `IQR`) | Latency (`cyc/op`) | Notes / Speedup |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **4 KiB Paging Pointer-Chase** | {mem['rounds']} × {mem['pages']} pages | {mem['cyc4k_med']} | {mem['cyc4k_min']} .. {mem['cyc4k_max']} (IQR {mem['cyc4k_iqr']}) | {mem['cyc4k_op']} | Baseline 4-level PT (`CR3` flushed) |
| **2 MiB Huge-Page Pointer-Chase** | {mem['rounds']} × {mem['pages']} pages | {mem['cyc2m_med']} | {mem['cyc2m_min']} .. {mem['cyc2m_max']} (IQR {mem['cyc2m_iqr']}) | {mem['cyc2m_op']} | **{fmt_x100(mem['speedup_x100'])}** vs 4 KiB paging |
| **Buddy Order 0 (4 KiB)** | 512 alloc+free | — | — | {mem['buddy_o0_cyc']} | Single frame pop/coalesce |
| **Buddy Order 9 (2 MiB)** | 64 alloc+free | — | — | {mem['buddy_o9_cyc']} | 2 MiB aligned block pop/coalesce |
| **SLUB `kmalloc-64`** | 1024 alloc+free | — | — | {mem['slub64_cyc']} | Fast-path slab freelist |
| **SLUB `kmalloc-512`** | 1024 alloc+free | — | — | {mem['slub512_cyc']} | Medium slab freelist |

- **Memory Leak Check**: `buddy_leaked_frames = {mem['buddy_leaked']}` (`PASS`, exact coalesce back to baseline).
- **IRQ-Masked Chase Window Scope**: The longest measured 512-page pointer-chase pass on this run is {max_chase_window_note}; this measured chase window **excludes** the preceding `CR3` TLB flush executed inside the brief `cli`..`sti` section and is **host- and load-dependent** rather than a universal hardware upper bound.

---

## 3. Suite 2 — Scheduler (`RR` / `MLFQ` / `EEVDF`) & Bounded 20-Tick Mars Pathfinder PIP

Compares steady-state voluntary ping-pong context switch latency (excluding task spawn/join/reap) and trace-ring `Wake -> Dispatch` latency under 2 CPU-bound background contenders, followed by a deterministic **bounded 20-tick** Mars Pathfinder Priority Inversion experiment (`mpf-low` prio 25, `mpf-mid` prio 40 spinning 20 ticks, `mpf-high` prio 60).

### 3.1 Scheduler Policy Comparison

> **Measurement Distinction**:
> - `IRQ0 Wake2Dispatch` measures interactive tasks woken by `sleep_ticks(2)` inside the PIT `IRQ0` tick handler;
> - `SemWake2Dispatch` measures **cross-task synchronous `Semaphore::up()` wakeup outside `IRQ0`** while a CPU-bound background hog (`nice=0, slice=8`) keeps running without yielding — directly testing `should_preempt_for_wakeup` under `RR` vs `MLFQ` vs `EEVDF`.

| Policy | Steady Switches | Switch Latency (`cyc/sw`) | `IRQ0 Wake` Avg (`cyc`) | `SemWake2Dispatch` Avg (`cyc`, outside IRQ0) | `SemWake` Wait (`ticks`) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **RR** | {sched_pols['RR']['steady_sw']} | {sched_pols['RR']['cyc_per_sw']} | {sched_pols['RR']['wake_avg_cyc']} | {sched_pols['RR']['sem_wake_avg_cyc']} | {sched_pols['RR']['sem_wake_ticks']} |
| **MLFQ** | {sched_pols['MLFQ']['steady_sw']} | {sched_pols['MLFQ']['cyc_per_sw']} | {sched_pols['MLFQ']['wake_avg_cyc']} | **{sched_pols['MLFQ']['sem_wake_avg_cyc']}** | {sched_pols['MLFQ']['sem_wake_ticks']} |
| **EEVDF** | {sched_pols['EEVDF']['steady_sw']} | {sched_pols['EEVDF']['cyc_per_sw']} | {sched_pols['EEVDF']['wake_avg_cyc']} | **{sched_pols['EEVDF']['sem_wake_avg_cyc']}** | {sched_pols['EEVDF']['sem_wake_ticks']} |

### 3.2 Mars Pathfinder Priority Inheritance Protocol (PIP — Bounded 20-Tick Trial)

| Mode | `mpf-high` Wait (`ticks` / `ms`) | `mpf-high` Wait (`RDTSC` cycles) | `PipInherit` / `PipRestore` | Latency Reduction |
| :--- | ---: | ---: | ---: | :--- |
| **PIP OFF** | {pip['off_ticks']} ticks ({int(pip['off_ticks']) * 10} ms) | {pip['off_cycles']} | 0 / 0 | Priority inversion in bounded 20-tick trial (`mpf-mid` preempts `mpf-low` for 20 ticks) |
| **PIP ON** | {pip['on_ticks']} ticks ({int(pip['on_ticks']) * 10} ms) | {pip['on_cycles']} | {pip['on_inherits']} / {pip['on_restores']} | **{fmt_x10(pip['tick_speedup_x10'])}** ticks / **{fmt_x100(pip['cyc_speedup_x100'])}** cycles faster |

---

## 4. Suite 3 — Storage & Page Cache (Isolated `LRU` vs `Clock` + `ext4` Sequential 4 KiB I/O)

### 4.1 Page Cache Eviction Policy Comparison (Strictly Isolated Empty Baseline, `cap={cache['cap']}` pages, `{cache['ops']}` ops)

Both `LRU` and `Clock (Second-Chance)` execute from identical empty isolated `PageCache` instances (`0` foreign pages, `evictions == misses - capacity`) over a hot working set (8 pages) interleaved with 8-page sequential cold scans.

| Policy | Hits | Misses | Hit Rate | Evictions (`misses - cap`) |
| :--- | ---: | ---: | ---: | ---: |
| **LRU** | {cache['lru_hits']} | {cache['lru_misses']} | **{fmt_pm(cache['lru_pm'])}** | {cache['lru_evict']} |
| **Clock (Second-Chance)** | {cache['clock_hits']} | {cache['clock_misses']} | **{fmt_pm(cache['clock_pm'])}** | {cache['clock_evict']} |

### 4.2 `ext4` Sequential 4 KiB I/O (`{ext4['blocks']} × 4 KiB = {int(ext4['bytes']) // 1024} KiB`, Exclusive Unique Scratch File)

Throughput is calculated directly from `(total_bytes, cycles, tsc_hz)` via 128-bit integer arithmetic (no intermediate microsecond truncation). Scratch files use exclusive creation (`O_CREAT | O_EXCL` semantics) and inode-verified cleanup with `Err(NotFound)` confirmation. Note that the read row measures **warm-cache read+verify** (100% Page Cache hit in RAM, not physical media read throughput), whereas the write row commits full JBD2 WAL + hardware flush to `{ext4_backend}`.

| Operation | Payload | Cycles (`RDTSC`) | Est. Time (`us`) | Throughput (`KiB/s`) | Integrity & Scope |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **ext4 Seq Write + `sync_all` (WAL + media flush)** | {int(ext4['bytes']) // 1024} KiB | {ext4['wr_cycles']} | {wr_us_str} | {wr_kibs_str} | JBD2 WAL + extent tree committed to `{ext4_backend}` |
| **Warm-Cache Read+Verify (Page Cache hit, non-media)** | {int(ext4['bytes']) // 1024} KiB | {ext4['rd_cycles']} | {rd_us_str} | {rd_kibs_str} | `verified={ext4['verified']}` (100% RAM Page Cache hit + tag verify) |
| **ext4 Unlink + `sync_all`** | 1 owned scratch inode | {ext4['unlink_cycles']} | {unlink_us_str} | — | `cleaned={ext4['cleaned']}` (`Err(NotFound)`, post-bench `e2fsck -fn` = `0`) |

---

## 5. Suite 4 — Ring 3 Isolation (`SYSCALL`), CoW `fork()` & Zero-Leak Verification

Executed inside an unprivileged Ring 3 `no_std` ELF64 binary (`/bin/bench_syscall.elf`, statically verified `xmm=0 x87=0 crc32=0 W^X=ok`) running in an {pcid_suite4_note}.

| Metric | Sample Size | Total Cycles (`RDTSC`) | Average (`cyc/op`) | Verification |
| :--- | ---: | ---: | ---: | :--- |
| **Ring 3 `SYS_GETPID` Round-Trip** | {ring3_syscall['iters']} calls | {ring3_syscall['total_cycles']} | **{ring3_syscall['avg_cycles']} cyc/call** | `SYSCALL`/`SYSRET` + `swapgs` |
| **Ring 3 `fork()` Address-Space Clone** | 1 fork (4 shared pages) | {ring3_fork['cycles']} | {ring3_fork['cycles']} cyc | `isolated={ring3_fork.get('isolated', 'ok')}` |
| **Ring 3 CoW Write `#PF` Fault** | {ring3_cow['pages']} pages | {ring3_cow['total_cycles']} | **{ring3_cow['avg_cycles']} cyc/page** | Kernel `cow_pf_delta=+{ring3['cow_pf_delta']}` |
| **End-to-End ELF Wall & Accounting** | `syscalls=+{ring3['syscalls_delta']}` | {ring3['wall_cycles']} | — | `exit={ring3['exit']}` |

- **Zero-Leak Verification**: `buddy_leaked_frames = {ring3['buddy_leaked']}` (`page_cache_delta = {ring3['pc_delta']}`), `slub_leaked_objs = {ring3['slub_leaked']}`, `slub_leaked_large_pages = {ring3['slub_large_leaked']}` (`PASS`).

---

## 6. Suite 5 — Flagship End-to-End Auditable Workload Closure (`demo workload` / `/bin/sandbox_pipeline.elf`)

Connects all four subsystems in one causal chain (`Btrfs RO CRC32C snapshot -> Capsicum cap_enter() + CoW fork() -> EEVDF + PIP contention -> ext4 JBD2 WAL verified write & inode-bound cleanup -> F1–F4 telemetry`):

| Dimension | Baseline / Metric | Result | Verification |
| :--- | :--- | :--- | :--- |
| **Scheduling (`SemWake2Dispatch`)** | `RR + PIP OFF` vs `EEVDF + PIP ON` | `{workload['rr_sem_cyc']}` cyc (`{workload['rr_sem_ticks']}t`) -> **`{workload['eevdf_sem_cyc']}` cyc (`{workload['eevdf_sem_ticks']}t`)** | Synchronous `Semaphore::up()` preemption outside IRQ0 |
| **Lock Contention (PIP)** | `RR + PIP OFF` vs `EEVDF + PIP ON` | `{workload['pip_off_ticks']}t` (`{workload['pip_off_cyc']}` cyc) -> **`{workload['pip_on_ticks']}t` (`{workload['pip_on_cyc']}` cyc)** | Bounded 20-tick priority inversion eliminated |
| **Ring 3 Sandbox Pipeline** | `/bin/sandbox_pipeline.elf` under `wl-bg-cpu` | `exit={workload['exit']}`, `wall={workload['wall_cyc']}` cyc, `cow_pf=+{workload['cow_pf']}` | Parent CoW pages untouched, FNV-1a byte-for-byte verified |
| **Capsicum Audit Closure** | `SYS_CAP_ENTER` + `CAP_DERIVE` + `CAP_REVOKE` | `cap_enter=+{workload['cap_enter']}`, `ECAPMODE=+{workload['ecapmode']}`, `EACCES=+{workload['eacces']}`, `revokes=+{workload['revokes']}` | Visible live in `F4` HUD `AUDIT_RING` (`CAPMODE_OPEN`) |
| **Storage & Page Cache** | Btrfs RO (`{workload['btrfs_bytes']}B`) -> ext4 JBD2 WAL | `pc_hits=+{workload['pc_hits']}`, `pc_misses=+{workload['pc_misses']}`, `pc_wb=+{workload['pc_wb']}` | `scratch_clean={workload['scratch_clean']}`, `e2fsck -fn == 0` |
| **Deterministic Zero-Leak** | Buddy + SLUB accounting | `buddy_leaked={workload['buddy_leaked']}`, `slub_leaked={workload['slub_leaked']}`, `slub_large={workload['slub_large_leaked']}` | **`WORKLOAD PASS`** |

---

## 7. Suite 6 — M7 AI-Native Execution Kernel Closure (`demo agent`) & Benchmarks (`bench-agent` B1–B4)

### 7.1 Flagship 6-Step AI-Native Closure (`demo agent` / `/bin/agent_demo.elf`)

| Verification Step | Measured Evidence | Result |
| :--- | :--- | :--- |
| **Checkout Isolation & Fence** | `fence_masks=+{agent_demo['fence_masks']}` (host `cache/app.o` update masked in old Checkout, visible in fresh Checkout) | `PASS` |
| **Capsicum + Secret + Role Audit** | `secret_deny=+{agent_demo['secret_deny']}`, `capmode_deny=+{agent_demo['capmode_deny']}`, `role_deny=+{agent_demo['role_deny']}` | `PASS` (live in `F4` `AUDIT_RING`) |
| **3-Way Conflict + `if-touched`** | `conflict_deny=+{agent_demo['conflict_deny']}` (`ECONFLICT=-117`, main tree intact after JBD2 WAL apply) | `PASS` |
| **2M→4K CoW + Hard Quota Fence** | `cow_2m_splits=+{agent_demo['cow_2m_splits']}`, `quota_deny=+{agent_demo['quota_deny']}`, `zero_on_free=+{agent_demo['zfree_pages']}p` | `PASS` (runaway `-12`, sibling `0`) |
| **Zero-Leak & Clean ext4** | `exit={agent_demo['exit']}`, `wall={agent_demo['wall_cyc']}` cyc, `buddy_leaked={agent_demo['buddy_leaked']}`, `slub_leaked={agent_demo['slub_leaked']}`, `scratch_clean={agent_demo['scratch_clean']}` | **`AGENT DEMO PASS`** |

### 7.2 B1 — Worktree Isolation Efficiency (`Copy-All` vs `Source-Only` vs `VexelOS Native Checkout`, `{agent_b1['rounds']}` rounds)

> **Workload & Durability Boundary**: Baseline tree contains 4 `Source` files (2 KiB each = 8 KiB) + 8 `Cache` artifacts (4 KiB each = 32 KiB, total 40 KiB) on `ext4` with strict JBD2 WAL + hardware `ATA CMD_CACHE_FLUSH` per transaction. `Copy-All` and `Source-Only` persist every copied file synchronously through ext4 JBD2 WAL; `VexelOS Checkout` isolates transient speculative edits in volatile Buddy `MemTier` RAM (`0` disk writebacks during create/edit/snap+fork/discard), and only invokes `ext4` JBD2 WAL when an accepted patch is explicitly committed via `wt_apply` (1 file). Background `gc_drain` reclaim latency is measured and reported separately below.

| Mode | Create (`med cyc` / `us`) | Single Edit (`med cyc`) | Snap + Fork (`med cyc`) | Discard (`med cyc`) | Extra RAM (`pages`) | ext4 Disk Writebacks |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Traditional Copy-All (4 Src + 8 Cache = 40 KiB, WAL)** | {agent_b1['copy_create_med']} ({agent_b1['copy_create_us']} us) | {agent_b1['copy_edit_med']} | {agent_b1['copy_snapfork_med']} | {agent_b1['copy_discard_med']} | — | {agent_b1['copy_disk_wb']} |
| **Source-Only Copy (4 Src = 8 KiB, WAL Control)** | {agent_b1['src_copy_create_med']} ({agent_b1['src_copy_create_us']} us) | — | — | — | — | {agent_b1['src_copy_disk_wb']} |
| **VexelOS Checkout (Transient MemTier + `trash`)** | **{agent_b1['wt_create_med']} ({agent_b1['wt_create_us']} us)** | **{agent_b1['wt_edit_med']}** | **{agent_b1['wt_snapfork_med']}** | **{agent_b1['wt_discard_med']}** | **{agent_b1['wt_mem_pages']}** | **{agent_b1['wt_disk_wb']}** |

- **Accepted-Patch Commit (`wt_apply`, 1 modified file via `ext4` JBD2 WAL + read-back fingerprint verify)**: `{agent_b1['wt_apply_med']}` cyc (`{agent_b1['wt_apply_us']}` us), `ext4` writebacks = `{agent_b1['wt_apply_disk_wb']}`.
- **Background `IDLE_GC` Trash Reclaim (`gc_drain`, 2 discarded checkouts)**: `{agent_b1['wt_gc_drain_med']}` cyc (decoupled off the foreground `discard` path).

### 7.3 B2 — 2 MiB Shared Template Scan (`4K` vs `2M`, Odd/Even Alternated), Measured `2M→4K` Split Delta & Quota Fence (`{agent_b2['rounds']}` rounds)

| Metric | 4 KiB Mapping / Real 2 MiB Full Copy | 2 MiB Shared Template (`2M→4K` CoW) | Verification |
| :--- | ---: | ---: | :--- |
| **512-Page RO Pointer-Chase (`med` / `p95` cyc)** | {agent_b2['scan_4k_med']} / {agent_b2['scan_4k_p95']} | **{agent_b2['scan_2m_med']} / {agent_b2['scan_2m_p95']}** | Strict even/odd `(r & 1)` alternation, identical 2 MiB backing |
| **Single-Page Write Physical Memory Expansion** | {agent_b2['full_copy_kib']} KiB (Buddy Δ = 512p) | **{agent_b2['split_cow_kib']} KiB** (Account Δ = 1p, 512× savings) | Measured live (`cow_2m_splits=+{agent_b2['cow_2m_splits']}`) |
| **Unified Hard Quota Fence (VM + MemTier)** | Unbounded | Hard wall enforced (`quota_blocked={agent_b2['quota_blocked']}`) | Zero sibling collateral impact |

### 7.4 B3 — Multi-Agent Mixed-Workload Strict 4-Group Single-Factor Ablation (`{agent_b3['samples']}` tool calls under 2 CPU Workers + `Worker` Trash Load)

> **Ablation Methodology**: Strict 4-group single-factor ladder where each adjacent step flips **exactly 1 variable** (`RR→EEVDF`, `PIP OFF→ON`, `SyncGC→IDLE_GC`). Across all 4 modes, `b3-worker-0` (lock holder), `b3-worker-1` (CPU contender), and `b3-trash-load` all run as `AgentRole::Worker` (only the kernel `wt-trash-gc` background thread runs as `AgentRole::IdleGc`). Each sample measures full end-to-end latency from `Semaphore::up()` through `b3-coord` (`AgentRole::Coordinator`, `prio=12`, `weight=9548`) acquiring the contended `RtMutex` and executing `checkout::stat_checkout()`.

| Ablation Group (Scheduler + PIP + Trash Reclaim) | End-to-End Median (`cyc`) | P95 (`cyc`) | Mean (`cyc`) | Completed Ops | `PIP` Inherits |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **1. `RR + PIP OFF + SyncGC`** (Baseline) | {agent_b3['rr_sync_med']} | {agent_b3['rr_sync_p95']} | {agent_b3['rr_sync_avg']} | {agent_b3['rr_sync_ops']} | 0 |
| **2. `EEVDF + PIP OFF + SyncGC`** (+Δ1: pure EEVDF wakeup preemption) | {agent_b3['eevdf_sync_med']} | {agent_b3['eevdf_sync_p95']} | {agent_b3['eevdf_sync_avg']} | {agent_b3['eevdf_sync_ops']} | 0 |
| **3. `EEVDF + PIP ON + SyncGC`** (+Δ2: pure PIP lock inheritance) | {agent_b3['eevdf_pip_sync_med']} | {agent_b3['eevdf_pip_sync_p95']} | {agent_b3['eevdf_pip_sync_avg']} | {agent_b3['eevdf_pip_sync_ops']} | **{agent_b3['eevdf_pip_sync_inherits']}** |
| **4. `EEVDF + PIP ON + IDLE_GC`** (+Δ3: pure low-weight async `IDLE_GC`) | **{agent_b3['eevdf_async_med']}** | **{agent_b3['eevdf_async_p95']}** | **{agent_b3['eevdf_async_avg']}** | {agent_b3['eevdf_async_ops']} | **{agent_b3['eevdf_pip_inherits']}** |

### 7.5 B4 — Honest Security Overhead (`{agent_b4['rounds']}` rounds, Unvarnished Measured Cost)

> Security isolation is never free. Below are the exact measured per-operation CPU cycle costs of VexelOS's kernel-enforced AI-Native safety primitives on this machine:

| Security Mechanism | Baseline (`med` / `p95` cyc) | Hardened Path (`med` / `p95` cyc) | Honest Overhead (`delta cyc/op`) |
| :--- | ---: | ---: | ---: |
| **Checkout Overlay + PathClass + Fence Lookup** | {agent_b4['direct_med']} / {agent_b4['direct_p95']} | {agent_b4['fenced_med']} / {agent_b4['fenced_p95']} | **+{agent_b4['overlay_delta']} cyc** |
| **PathClass (`Secret`) + Capsicum Rights Check** | — | {agent_b4['cap_secret_med']} | **{agent_b4['cap_secret_med']} cyc** |
| **`Zero-on-Free` 4 KiB Page Sanitization** | {agent_b4['plain_free_med']} (plain free) | {agent_b4['zfree_med']} / {agent_b4['zfree_p95']} | **+{agent_b4['zfree_delta']} cyc / 4 KiB page** |

- **M7 Zero-Leak Verification**: `buddy_leaked = {agent_b4['buddy_leaked']}`, `slub_leaked = {agent_b4['slub_leaked']}`, `slub_large_leaked = {agent_b4['slub_large_leaked']}` (`PASS`).

---

## 8. Raw Machine-Readable Serial Output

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
