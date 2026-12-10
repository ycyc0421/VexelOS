#!/usr/bin/env bash
# Capture all 4 1280x800 UEFI GOP Telemetry HUD screenshots from the production VexelOS ISO
# and verify live interactive F1/F2/F3/F4/Esc switching via QEMU PS/2 sendkey.
#
# Usage:
#   scripts/capture-screenshot.sh [ISO_PATH] [OUT_DIR] [IMG_DIR]
# Outputs:
#   <OUT_DIR>/m4-hud-mem.png       & <IMG_DIR>/hud-f1-memory.png    (F1: Buddy + SLUB + AI-Native MM)
#   <OUT_DIR>/m4-hud-vmm.png       & <IMG_DIR>/hud-f2-vmm.png       (F2: 4-Level/3-Level walk_va + VMA + #PF/2M Split)
#   <OUT_DIR>/m4-hud-sched.png     & <IMG_DIR>/hud-f3-sched-pip.png (F3: EEVDF/MLFQ/RR Gantt + Live Tasks + Mars Pathfinder PIP)
#   <OUT_DIR>/m4-hud-fs-sec.png    & <IMG_DIR>/hud-f4-fs-audit.png  (F4: Page Cache + VFS/Btrfs /wt + AI-Native Audit)
set -euo pipefail

ISO_PATH="${1:-build/vexel-os.iso}"
OUT_DIR="${2:-docs/assets}"
IMG_DIR="${3:-docs/images}"

if [[ ! -f "${ISO_PATH}" ]]; then
    echo "ERROR: Default ISO not found: ${ISO_PATH}" >&2
    exit 1
fi

find_ovmf() {
    local candidates=(
        "/usr/share/OVMF/OVMF_CODE_4M.fd"
        "/usr/share/OVMF/OVMF_CODE.fd"
        "/usr/share/edk2/x64/OVMF_CODE.4m.fd"
        "/usr/share/edk2/ovmf/OVMF_CODE.fd"
        "/usr/share/ovmf/OVMF.fd"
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

TMP_DIR="$(mktemp -d /tmp/vexel-shot-m4.XXXXXX)"
MON_SOCK="${TMP_DIR}/monitor.sock"
SERIAL_LOG="${TMP_DIR}/serial.log"
QEMU_PID=""
BRIDGE_PID=""

cleanup() {
    if [[ -n "${QEMU_PID}" ]] && kill -0 "${QEMU_PID}" 2>/dev/null; then
        kill "${QEMU_PID}" 2>/dev/null || true
        wait "${QEMU_PID}" 2>/dev/null || true
    fi
    if [[ -n "${BRIDGE_PID}" ]] && kill -0 "${BRIDGE_PID}" 2>/dev/null; then
        kill "${BRIDGE_PID}" 2>/dev/null || true
        wait "${BRIDGE_PID}" 2>/dev/null || true
    fi
    rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

mkdir -p "${OUT_DIR}" "${IMG_DIR}"

KVM_ARGS=()
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    KVM_ARGS=(-enable-kvm -cpu host)
fi

# Start local zero-dependency mock LLM bridge for live M8 `demo net` & `pi` telemetry
if [[ -f "third_party/mini-pi/bridge/llm_bridge.py" ]]; then
    PYTHONDONTWRITEBYTECODE=1 python3 third_party/mini-pi/bridge/llm_bridge.py \
        --mode mock --host 127.0.0.1 --port 18080 --quiet >/dev/null 2>&1 &
    BRIDGE_PID=$!
    python3 -c '
import socket, sys, time
for _ in range(50):
    try:
        with socket.create_connection(("127.0.0.1", 18080), timeout=0.1):
            sys.exit(0)
    except OSError:
        time.sleep(0.05)
sys.exit(1)
' || {
        echo "ERROR: llm_bridge.py --mode mock failed to bind 127.0.0.1:18080" >&2
        exit 1
    }
fi

qemu-system-x86_64 \
    -M q35 \
    -m 256M \
    -vga std \
    -drive "if=pflash,unit=0,format=raw,file=${OVMF_CODE},readonly=on" \
    -cdrom "${ISO_PATH}" \
    -netdev user,id=n0 \
    -device e1000,netdev=n0 \
    -display none \
    -serial "file:${SERIAL_LOG}" \
    -monitor "unix:${MON_SOCK},server,nowait" \
    -no-reboot \
    -no-shutdown \
    "${KVM_ARGS[@]}" &
QEMU_PID=$!

# Wait for kernel to reach interactive shell readiness
READY=0
for _ in $(seq 1 90); do
    if [[ -f "${SERIAL_LOG}" ]] && grep -Fq "ready; launching interactive kernel shell" "${SERIAL_LOG}"; then
        READY=1
        break
    fi
    sleep 0.5
done

if [[ "${READY}" -ne 1 ]]; then
    echo "ERROR: Timed out waiting for VexelOS M4 boot readiness" >&2
    cat "${SERIAL_LOG}" 2>/dev/null || true
    exit 1
fi

sleep 0.8

python3 - "${MON_SOCK}" "${TMP_DIR}" "${OUT_DIR}" "${SERIAL_LOG}" "${IMG_DIR}" <<'PY'
import os
import shutil
import socket
import sys
import time
from PIL import Image

mon_sock, tmp_dir, out_dir, serial_log, img_dir = sys.argv[1:6]

KEY_MAP = {
    ' ': 'spc',
    '-': 'minus',
    '/': 'slash',
    '.': 'dot',
    '_': 'shift-minus',
    '\n': 'ret',
}

def send_key(sock, key, delay=0.08):
    sock.sendall(f"sendkey {key}\n".encode("ascii"))
    time.sleep(delay)

def send_text(sock, text):
    for ch in text:
        send_key(sock, KEY_MAP.get(ch, ch), delay=0.05)

def capture(sock, name, out_png, alt_png=None):
    ppm = os.path.join(tmp_dir, f"{name}.ppm")
    sock.sendall(f"screendump {ppm}\n".encode("ascii"))
    time.sleep(0.8)
    if not os.path.exists(ppm) or os.path.getsize(ppm) == 0:
        raise SystemExit(f"ERROR: QEMU screendump produced empty/missing PPM for {name}")
    with Image.open(ppm) as img:
        img.save(out_png, format="PNG")
        print(f"==> [screenshot] Saved {out_png} ({img.width}x{img.height})")
        if alt_png:
            shutil.copyfile(out_png, alt_png)
            print(f"==> [screenshot] Synced {alt_png}")
        if img.width != 1280 or img.height != 800:
            print(f"WARN [screenshot]: expected 1280x800, got {img.width}x{img.height}")

with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
    s.settimeout(10.0)
    s.connect(mon_sock)
    time.sleep(0.2)
    try:
        s.recv(4096)
    except Exception:
        pass

    # 1. Populate real live telemetry via flagship `demo workload` + 2M split + Ring 3 fault containment
    send_text(s, "test-hugepage\n")
    time.sleep(0.9)
    send_text(s, "demo fault\n")
    time.sleep(0.9)
    send_text(s, "demo workload\n")
    wl_deadline = time.time() + 30.0
    wl_ok = False
    while time.time() < wl_deadline:
        if os.path.exists(serial_log):
            with open(serial_log, "r", encoding="utf-8", errors="replace") as sf:
                if "WORKLOAD PASS" in sf.read():
                    wl_ok = True
                    break
        time.sleep(0.4)
    if not wl_ok:
        raise SystemExit("ERROR: Timed out waiting for 'demo workload' WORKLOAD PASS before HUD screenshots!")
    time.sleep(0.4)

    # 1b. Run M7 AI-Native 6-step closure (`demo agent`) so F1/F4 show live Quota/Zero-on-Free/2M->4K/Checkout/Denials telemetry
    send_text(s, "demo agent\n")
    ag_deadline = time.time() + 30.0
    ag_ok = False
    while time.time() < ag_deadline:
        if os.path.exists(serial_log):
            with open(serial_log, "r", encoding="utf-8", errors="replace") as sf:
                if "AGENT DEMO PASS" in sf.read():
                    ag_ok = True
                    break
        time.sleep(0.4)
    if not ag_ok:
        raise SystemExit("ERROR: Timed out waiting for 'demo agent' AGENT DEMO PASS before HUD screenshots!")
    time.sleep(0.5)

    # 1c. Run live M8 network + CAP_NET + Mini-Pi Coding Agent commands so F1/F4 showcase
    #     real e1000 SLIRP link/IP, NET_DENY, SECRET_DENY, and active /wt/pi-agent telemetry
    send_text(s, "net info\n")
    ni_deadline = time.time() + 15.0
    ni_ok = False
    while time.time() < ni_deadline:
        if os.path.exists(serial_log):
            with open(serial_log, "r", encoding="utf-8", errors="replace") as sf:
                if "10.0.2.15" in sf.read():
                    ni_ok = True
                    break
        time.sleep(0.3)
    if not ni_ok:
        raise SystemExit("ERROR: Timed out waiting for 'net info' DHCP 10.0.2.15 output before HUD screenshots!")
    time.sleep(0.3)

    send_text(s, "demo net\n")
    dn_deadline = time.time() + 30.0
    dn_ok = False
    while time.time() < dn_deadline:
        if os.path.exists(serial_log):
            with open(serial_log, "r", encoding="utf-8", errors="replace") as sf:
                if "[DEMO NET]" in sf.read():
                    dn_ok = True
                    break
        time.sleep(0.4)
    if not dn_ok:
        raise SystemExit("ERROR: Timed out waiting for 'demo net' completion before HUD screenshots!")
    time.sleep(0.4)

    send_text(s, "pi\n")
    pi_deadline = time.time() + 30.0
    pi_ok = False
    while time.time() < pi_deadline:
        if os.path.exists(serial_log):
            with open(serial_log, "r", encoding="utf-8", errors="replace") as sf:
                content = sf.read()
                if "[PI]" in content and "exit=0" in content and "MINI_PI PASS" in content:
                    pi_ok = True
                    break
        time.sleep(0.4)
    if not pi_ok:
        raise SystemExit("ERROR: Timed out waiting for 'pi' MINI_PI PASS before HUD screenshots!")
    time.sleep(0.5)

    # 2. F1: Memory Panel (Buddy + SLUB + AI-Native MM Quota/Zero-on-Free/2M->4K/WT-MemTier)
    send_key(s, "f1", delay=1.0)
    capture(s, "mem", os.path.join(out_dir, "m4-hud-mem.png"), os.path.join(img_dir, "hud-f1-memory.png"))

    # 3. F2: VMM & Page Table Panel (Space -> 2M HugeDemo showing PS=1 3-level walk!)
    send_key(s, "f2", delay=0.8)
    send_key(s, "spc", delay=0.8)
    capture(s, "vmm", os.path.join(out_dir, "m4-hud-vmm.png"), os.path.join(img_dir, "hud-f2-vmm.png"))

    # 4. F3: Scheduler & Sync Panel (press 'p' to run live Mars Pathfinder PIP comparison & populate Gantt chart!)
    send_key(s, "f3", delay=0.7)
    send_key(s, "p", delay=0.9)
    capture(s, "sched", os.path.join(out_dir, "m4-hud-sched.png"), os.path.join(img_dir, "hud-f3-sched-pip.png"))

    # 5. F4: Storage & Security Audit Panel (Page Cache + VFS/Btrfs /wt + AI-Native Checkouts/NET_DENY/SECRET_DENY)
    send_key(s, "f4", delay=0.9)
    capture(s, "fs-sec", os.path.join(out_dir, "m4-hud-fs-sec.png"), os.path.join(img_dir, "hud-f4-fs-audit.png"))

    # 6. Press Esc to exit HUD back to vexel> shell and prove interactive responsiveness + staged pi diff
    send_key(s, "esc", delay=0.8)
    send_text(s, "pi diff\n")
    time.sleep(0.6)
    send_text(s, "sysinfo\n")
    time.sleep(0.8)

    s.sendall(b"quit\n")
    time.sleep(0.3)

with open(serial_log, "r", encoding="utf-8", errors="replace") as f:
    log_text = f.read()

if "=== VexelOS" not in log_text or "Timer/Traps:" not in log_text:
    raise SystemExit("ERROR: Post-Esc interactive 'sysinfo' response missing in serial log!")
if "=== Checkout Diff (/wt/pi-agent" not in log_text:
    raise SystemExit("ERROR: Post-Esc 'pi diff' staged /wt/pi-agent output missing in serial log!")
print("==> [screenshot] Verified live UEFI F1/F2/F3/F4/Esc HUD switching + M8 e1000/CAP_NET/Mini-Pi + interactive shell return!")
PY

wait "${QEMU_PID}" 2>/dev/null || true
QEMU_PID=""
