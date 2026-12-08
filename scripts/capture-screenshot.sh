#!/usr/bin/env bash
# Capture a headless QEMU UEFI GOP Framebuffer screenshot of the default VexelOS M3a ISO.
set -euo pipefail

ISO_PATH="${1:-build/vexel-os.iso}"
OUT_PNG="${2:-docs/assets/m3a-fs-preview.png}"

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

TMP_DIR="$(mktemp -d /tmp/vexel-shot.XXXXXX)"
MON_SOCK="${TMP_DIR}/monitor.sock"
SERIAL_LOG="${TMP_DIR}/serial.log"
RAW_PPM="${TMP_DIR}/boot.ppm"
QEMU_PID=""

cleanup() {
    if [[ -n "${QEMU_PID}" ]] && kill -0 "${QEMU_PID}" 2>/dev/null; then
        kill "${QEMU_PID}" 2>/dev/null || true
        wait "${QEMU_PID}" 2>/dev/null || true
    fi
    rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

mkdir -p "$(dirname "${OUT_PNG}")"

qemu-system-x86_64 \
    -M q35 \
    -m 256M \
    -vga std \
    -drive "if=pflash,unit=0,format=raw,file=${OVMF_CODE},readonly=on" \
    -cdrom "${ISO_PATH}" \
    -display none \
    -serial "file:${SERIAL_LOG}" \
    -monitor "unix:${MON_SOCK},server,nowait" \
    -no-reboot \
    -no-shutdown &
QEMU_PID=$!

# Wait for kernel to finish rendering the M3a console & prompt
READY=0
for _ in $(seq 1 90); do
    if [[ -f "${SERIAL_LOG}" ]] && grep -Fq "[VexelOS] M3a ready" "${SERIAL_LOG}"; then
        READY=1
        break
    fi
    sleep 0.5
done

if [[ "${READY}" -ne 1 ]]; then
    echo "ERROR: Timed out waiting for VexelOS M3a boot readiness" >&2
    cat "${SERIAL_LOG}" 2>/dev/null || true
    exit 1
fi

# Give QEMU VGA device a moment to flush framebuffer scanout, then drive M3a demo commands via PS/2 sendkey
sleep 0.8

python3 - "${MON_SOCK}" "${RAW_PPM}" "${OUT_PNG}" <<'PY'
import os
import socket
import sys
import time
from PIL import Image

mon_sock, raw_ppm, out_png = sys.argv[1], sys.argv[2], sys.argv[3]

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
    # Showcase /proc, ext4, JBD2, Btrfs CRC32C/B-Tree inspect, and Page Cache LRU vs Clock on GOP console
    send_text(s, "clear\n")
    time.sleep(0.4)
    send_text(s, "cache bench\n")
    time.sleep(0.8)
    send_text(s, "cat /proc/mounts\n")
    time.sleep(0.6)
    send_text(s, "ls /mnt/ext4\n")
    time.sleep(0.6)
    send_text(s, "ext4-journal-demo\n")
    time.sleep(0.8)
    send_text(s, "btrfs inspect /docs/large-extent.txt\n")
    time.sleep(0.8)
    send_text(s, "cat /proc/cacheinfo\n")
    time.sleep(0.8)
    s.sendall(f"screendump {raw_ppm}\n".encode("ascii"))
    time.sleep(0.8)
    s.sendall(b"quit\n")
    time.sleep(0.3)

if not os.path.exists(raw_ppm) or os.path.getsize(raw_ppm) == 0:
    raise SystemExit("ERROR: QEMU screendump produced empty or missing PPM file")

with Image.open(raw_ppm) as img:
    img.save(out_png, format="PNG")
    print(f"==> [screenshot] Saved {out_png} ({img.width}x{img.height})")
PY

wait "${QEMU_PID}" 2>/dev/null || true
QEMU_PID=""
