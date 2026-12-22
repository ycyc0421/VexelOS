#!/usr/bin/env bash
# Capture all 4 1280x800 UEFI GOP Telemetry HUD screenshots from the production VexelOS ISO
# under 4-core SMP (-M q35 -smp 4) with live Workspace activity and isolation contracts.
#
# Usage:
#   scripts/capture-screenshot.sh [ISO_PATH] [OUT_DIR] [IMG_DIR]
set -euo pipefail

ISO_PATH="${1:-build/vexel-os.iso}"
OUT_DIR="${2:-docs/assets}"
IMG_DIR="${3:-docs/images}"
SMP_CORES="${HUD_SMP:-4}"

if [[ ! -f "${ISO_PATH}" ]]; then
    echo "ERROR: Production ISO not found: ${ISO_PATH}" >&2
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

TMP_DIR="$(mktemp -d /tmp/vexel-shot.XXXXXX)"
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

bash scripts/gen-disk-images.sh "${TMP_DIR}/imgs" >/dev/null
EXT4_WORK="${TMP_DIR}/imgs/ext4.img"

# Start local zero-dependency Python 3 HTTP/1.1 stub for live CAP_NET telemetry
python3 -c '
import http.server
class ReusableHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
class HealthHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 2.0
    def log_message(self, fmt, *args): pass
    def do_GET(self):
        self.close_connection = True
        body = b"{\"status\":\"ok\",\"service\":\"vexel-m8a-health-ok\"}\n"
        status = 200 if self.path == "/health" else 404
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
        except OSError:
            pass
ReusableHTTPServer(("127.0.0.1", 18080), HealthHandler).serve_forever()
' >/dev/null 2>&1 &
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
    echo "ERROR: local HTTP/1.1 stub failed to bind 127.0.0.1:18080" >&2
    exit 1
}

qemu-system-x86_64 \
    -M q35 \
    -smp "${SMP_CORES}" \
    -m 256M \
    -vga std \
    -drive "if=pflash,unit=0,format=raw,file=${OVMF_CODE},readonly=on" \
    -cdrom "${ISO_PATH}" \
    -drive "id=sataext4,file=${EXT4_WORK},format=raw,if=none" \
    -device ide-hd,drive=sataext4,bus=ide.0 \
    -netdev user,id=n0 \
    -device e1000,netdev=n0 \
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
    echo "ERROR: Timed out waiting for VexelOS boot readiness" >&2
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
        send_key(sock, KEY_MAP.get(ch, ch), delay=0.04)

def wait_for(marker, timeout_s=30.0):
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        if os.path.exists(serial_log):
            with open(serial_log, "r", encoding="utf-8", errors="replace") as sf:
                if marker in sf.read():
                    return True
        time.sleep(0.3)
    return False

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

    # 1. Populate live telemetry via AI-Native contracts + agent closure + CAP_NET
    send_text(s, "demo contracts\n")
    if not wait_for("CONTRACT_DEMO PASS", 30.0):
        raise SystemExit("ERROR: Timed out waiting for 'demo contracts' PASS")
    time.sleep(0.3)

    send_text(s, "demo agent\n")
    if not wait_for("AGENT DEMO PASS", 30.0):
        raise SystemExit("ERROR: Timed out waiting for 'demo agent' PASS")
    time.sleep(0.3)

    send_text(s, "net info\n")
    if not wait_for("10.0.2.15", 15.0):
        raise SystemExit("ERROR: Timed out waiting for 'net info' DHCP 10.0.2.15")
    time.sleep(0.2)

    send_text(s, "demo net\n")
    if not wait_for("[DEMO NET]", 30.0):
        raise SystemExit("ERROR: Timed out waiting for 'demo net'")
    time.sleep(0.3)

    # 2. Drive real 4-layer Workspace branch/write/commit/CAS activity via /bin/sh.elf
    send_text(s, "sh\n")
    if not wait_for("vexel-sh>", 15.0):
        raise SystemExit("ERROR: Timed out waiting for /bin/sh.elf prompt")
    send_text(s, "wt create hud_ws /mnt/ext4/var\n")
    send_text(s, "wt write hud_ws app.rs workspace_v1\n")
    send_text(s, "wt commit hud_ws\n")
    send_text(s, "wt write hud_ws dup.rs workspace_v1\n")
    send_text(s, "wt commit hud_ws\n")
    send_text(s, "wt branch hud_ws hud_alt\n")
    send_text(s, "exit\n")
    if not wait_for("returned to vexel>", 20.0):
        raise SystemExit("ERROR: Timed out waiting for /bin/sh.elf exit")
    time.sleep(0.3)

    # 3. F1: Memory Panel (Buddy + SLUB + AI-Native MM Quota/Zero-on-Free/2M->4K/MemTier)
    send_key(s, "f1", delay=1.0)
    capture(s, "mem", os.path.join(out_dir, "m4-hud-mem.png"), os.path.join(img_dir, "hud-f1-memory.png"))

    # 4. F2: VMM & Page Table Panel (Space -> 2M HugeDemo showing PS=1 3-level walk)
    send_key(s, "f2", delay=0.8)
    send_key(s, "spc", delay=0.8)
    capture(s, "vmm", os.path.join(out_dir, "m4-hud-vmm.png"), os.path.join(img_dir, "hud-f2-vmm.png"))

    # 5. F3: 4-Core SMP Scheduler & Sync Panel (press 'p' for live Mars Pathfinder PIP Gantt)
    send_key(s, "f3", delay=0.7)
    send_key(s, "p", delay=1.0)
    capture(s, "sched", os.path.join(out_dir, "m4-hud-sched.png"), os.path.join(img_dir, "hud-f3-sched-pip.png"))

    # 6. F4: 4-Layer Workspace (branches/commits/CAS + 4 VFS mounts) & Security Audit Panel
    send_key(s, "f4", delay=0.9)
    capture(s, "fs-sec", os.path.join(out_dir, "m4-hud-fs-sec.png"), os.path.join(img_dir, "hud-f4-fs-audit.png"))

    # 7. Exit HUD back to vexel> shell and verify interactive responsiveness
    send_key(s, "esc", delay=0.8)
    send_text(s, "sysinfo\n")
    time.sleep(0.8)

    s.sendall(b"quit\n")
    time.sleep(0.3)

with open(serial_log, "r", encoding="utf-8", errors="replace") as f:
    log_text = f.read()

if "=== VexelOS" not in log_text or "Timer/Traps:" not in log_text:
    raise SystemExit("ERROR: Post-Esc interactive 'sysinfo' response missing in serial log!")
if "[VexelOS] SMP: online=4/4 cpus" not in log_text:
    raise SystemExit("ERROR: Expected 4-core SMP online=4/4 in HUD screenshot run!")
print("==> [screenshot] Verified live 4-core SMP UEFI F1/F2/F3/F4/Esc HUD + Workspace + CAP_NET capture!")
PY

wait "${QEMU_PID}" 2>/dev/null || true
QEMU_PID=""
