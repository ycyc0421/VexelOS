#!/usr/bin/env bash
# Automated dual-architecture runner for VexelOS Exp E (E2 interference / E3 reclaim / E4 teaching harness).
# Boots the frozen production ISO (x86_64 UEFI/KVM or riscv64 UEFI/TCG) with a clean disposable ext4 disk,
# enters Ring 3 /bin/sh.elf over serial/monitor, executes requested `/bin/bench_concurrent.elf exp-e*` commands,
# verifies post-run `e2fsck -fn == 0`, and optionally exports raw E2/E3 CSV files.
set -euo pipefail
export PATH="${PATH}:/usr/sbin:/sbin"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
if [[ -z "${VEXEL_COMMIT_SHA:-}" ]]; then
    VEXEL_COMMIT_SHA="$(git -C "${REPO_ROOT}" rev-parse --short=8 HEAD 2>/dev/null || echo unknown)"
fi

ORIG_ARGS=("$@")

ARCH="x86_64"
EXP="all"
SMP="1"
MEM_MIB="512"
PAIRS="6"
ROUNDS="10"
PROFILE="pi"
SEED="20261223"
REQ_A="24"
BATCHES_B="0"
REPS_B="1"
FILE_KIB_E2="64"
FILE_KIB_E3="4"
E3_BATCHES="0"
WORKERS_B=""
TIMEOUT_SECS="360"
ISO_PATH=""
OUT_LOG=""
CSV_E2=""
CSV_E3=""
RUN_NEG="1"

usage() {
    cat <<'EOF'
Usage: scripts/run-exp-e.sh [options]
  --arch x86_64|riscv64   Target architecture (default: x86_64)
  --exp e2|e3|e4|all      Which experiment(s) to run (default: all)
  --smp N                 vCPU count (default: 1)
  --mem-mib M             Guest RAM in MiB (default: 512)
  --pairs N               Exp E2 ABBA pairs per concurrency level (default: 6)
  --profile pi|tracelab   Exp E2 workload distribution (default: pi)
  --workers-b W           Optional single workers_b for E2 (default: solo+1,2,4)
  --req-a N               Exp E2 foreground requests per run (default: 24)
  --batches-b N           Exp E2 batches per B rep, 0=full 160 (default: 0)
  --reps-b R              Exp E2 B repetitions per run (default: 1)
  --file-kib-e2 K         Exp E2 file size in KiB (default: 64)
  --rounds N              Exp E3 rounds (default: 10; 10 rounds = 8,410 ops)
  --e3-batches N          Exp E3 batches per round, 0=full 160 (default: 0)
  --file-kib-e3 K         Exp E3 file size in KiB (default: 4)
  --seed S                Deterministic PRNG seed (default: 20261223)
  --no-neg                Skip negative self-test gates (default: run all negative gates)
  --iso PATH              Override ISO path
  --log PATH              Save full serial log to PATH
  --csv-e2 PATH           Extract Exp E2 CSV rows to PATH
  --csv-e3 PATH           Extract Exp E3 CSV rows to PATH
  --timeout SEC           QEMU timeout in seconds (default: 360)
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --arch) ARCH="${2:?}"; shift 2 ;;
        --exp) EXP="${2:?}"; shift 2 ;;
        --smp) SMP="${2:?}"; shift 2 ;;
        --mem-mib) MEM_MIB="${2:?}"; shift 2 ;;
        --pairs) PAIRS="${2:?}"; shift 2 ;;
        --profile) PROFILE="${2:?}"; shift 2 ;;
        --workers-b) WORKERS_B="${2:?}"; shift 2 ;;
        --req-a) REQ_A="${2:?}"; shift 2 ;;
        --batches-b) BATCHES_B="${2:?}"; shift 2 ;;
        --reps-b) REPS_B="${2:?}"; shift 2 ;;
        --file-kib-e2) FILE_KIB_E2="${2:?}"; shift 2 ;;
        --rounds) ROUNDS="${2:?}"; shift 2 ;;
        --e3-batches) E3_BATCHES="${2:?}"; shift 2 ;;
        --file-kib-e3) FILE_KIB_E3="${2:?}"; shift 2 ;;
        --seed) SEED="${2:?}"; shift 2 ;;
        --no-neg) RUN_NEG="0"; shift ;;
        --iso) ISO_PATH="${2:?}"; shift 2 ;;
        --log) OUT_LOG="${2:?}"; shift 2 ;;
        --csv-e2) CSV_E2="${2:?}"; shift 2 ;;
        --csv-e3) CSV_E3="${2:?}"; shift 2 ;;
        --timeout) TIMEOUT_SECS="${2:?}"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "ERROR: unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

case "${ARCH}" in
    x86_64)
        ISO_PATH="${ISO_PATH:-build/vexel-os.iso}"
        USER_BIN_DIR="target/user/x86_64-unknown-none/release"
        ;;
    riscv64)
        ISO_PATH="${ISO_PATH:-build/vexel-os-riscv64.iso}"
        USER_BIN_DIR="target/user-rv64/riscv64imac-unknown-none-elf/release"
        ;;
    *)
        echo "ERROR: unsupported --arch '${ARCH}' (expected x86_64 or riscv64)" >&2
        exit 2
        ;;
esac

if [[ ! -f "${ISO_PATH}" ]]; then
    echo "ERROR: ISO not found: ${ISO_PATH}" >&2
    exit 1
fi

COMMIT_SHA="${VEXEL_COMMIT_SHA:-$(git -C "${REPO_ROOT}" rev-parse --short=8 HEAD 2>/dev/null || echo unknown)}"

find_ovmf_x86() {
    local c
    for c in \
        /usr/share/OVMF/OVMF_CODE_4M.fd \
        /usr/share/OVMF/OVMF_CODE.fd \
        /usr/share/edk2/x64/OVMF_CODE.4m.fd \
        /usr/share/edk2/ovmf/OVMF_CODE.fd \
        /usr/share/ovmf/OVMF.fd \
        /usr/share/qemu/OVMF.fd; do
        if [[ -r "${c}" ]]; then
            echo "${c}"
            return 0
        fi
    done
    return 1
}

find_edk2_rv64() {
    local c
    for c in \
        /usr/share/qemu-efi-riscv64/RISCV_VIRT_CODE.fd \
        /usr/share/edk2/riscv64/RISCV_VIRT_CODE.fd \
        /usr/share/OVMF/RISCV_VIRT_CODE.fd; do
        if [[ -r "${c}" ]]; then
            echo "${c}"
            return 0
        fi
    done
    return 1
}

# Auto-delegate to vexelos-builder:latest when outside a container and host lacks target QEMU, UEFI firmware, or ext4 disk tools
if [[ ! -f /.dockerenv && -z "${VEXEL_IN_DOCKER:-}" ]]; then
    NEED_DOCKER=0
    if ! command -v mkfs.ext4 >/dev/null 2>&1 || ! command -v e2fsck >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1; then
        NEED_DOCKER=1
    elif [[ "${ARCH}" == "x86_64" ]]; then
        if ! command -v qemu-system-x86_64 >/dev/null 2>&1 || ! find_ovmf_x86 >/dev/null 2>&1; then
            NEED_DOCKER=1
        fi
    elif [[ "${ARCH}" == "riscv64" ]]; then
        if ! command -v qemu-system-riscv64 >/dev/null 2>&1 || ! find_edk2_rv64 >/dev/null 2>&1; then
            NEED_DOCKER=1
        fi
    fi
    if [[ "${NEED_DOCKER}" -eq 1 ]] && command -v docker >/dev/null 2>&1; then
        DOCKER_KVM=()
        if [[ -r /dev/kvm && -w /dev/kvm ]]; then
            KVM_GID="$(stat -c '%g' /dev/kvm 2>/dev/null || true)"
            if [[ -n "${KVM_GID}" ]]; then
                DOCKER_KVM=(--device /dev/kvm --group-add "${KVM_GID}")
            else
                DOCKER_KVM=(--device /dev/kvm)
            fi
        fi
        exec docker run --rm \
            -u "$(id -u):$(id -g)" \
            -e VEXEL_IN_DOCKER=1 \
            -e VEXEL_COMMIT_SHA="${VEXEL_COMMIT_SHA}" \
            "${DOCKER_KVM[@]}" \
            -v "${REPO_ROOT}:/workspace" \
            -v "/tmp:/tmp" \
            -w /workspace \
            "${DOCKER_IMAGE:-vexelos-builder:latest}" \
            bash scripts/run-exp-e.sh "${ORIG_ARGS[@]}"
    fi
fi

WORK_DIR="$(mktemp -d /tmp/vexel-run-exp-e.XXXXXX)"
SERIAL_LOG="${WORK_DIR}/serial.log"
QEMU_PID=""

cleanup() {
    if [[ -n "${QEMU_PID}" ]] && kill -0 "${QEMU_PID}" 2>/dev/null; then
        kill "${QEMU_PID}" 2>/dev/null || true
        wait "${QEMU_PID}" 2>/dev/null || true
    fi
    if [[ -n "${OUT_LOG}" && -f "${SERIAL_LOG}" ]]; then
        mkdir -p "$(dirname "${OUT_LOG}")"
        cp "${SERIAL_LOG}" "${OUT_LOG}"
    fi
    rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

echo "==> [run-exp-e] Generating clean disposable ext4 fixture..."
USER_BIN_DIR="${USER_BIN_DIR}" bash scripts/gen-disk-images.sh "${WORK_DIR}/imgs" >/dev/null
EXT4_WORK="${WORK_DIR}/imgs/ext4.img"
e2fsck -fn "${EXT4_WORK}" >/dev/null

BACKEND="tcg"
if [[ "${ARCH}" == "x86_64" ]]; then
    OVMF_CODE="$(find_ovmf_x86 || true)"
    if [[ -z "${OVMF_CODE}" ]]; then
        echo "ERROR: OVMF firmware not found" >&2
        exit 1
    fi
    KVM_ARGS=()
    if [[ -r /dev/kvm && -w /dev/kvm ]]; then
        KVM_ARGS=(-enable-kvm -cpu host)
        BACKEND="kvm"
    fi
    QEMU_CMD=(
        qemu-system-x86_64
        -M q35
        -smp "${SMP}"
        -m "${MEM_MIB}M"
        -vga std
        -drive "if=pflash,unit=0,format=raw,file=${OVMF_CODE},readonly=on"
        -cdrom "${ISO_PATH}"
        -drive "id=sataext4,file=${EXT4_WORK},format=raw,if=none"
        -device ide-hd,drive=sataext4,bus=ide.0
        -display none
        -no-reboot
        -no-shutdown
        -net none
        "${KVM_ARGS[@]}"
    )
else
    EDK2_CODE="$(find_edk2_rv64 || true)"
    if [[ -z "${EDK2_CODE}" ]]; then
        echo "ERROR: RISCV_VIRT_CODE.fd not found" >&2
        exit 1
    fi
    EDK2_VARS_SRC="${EDK2_CODE%CODE.fd}VARS.fd"
    VARS_COPY="${WORK_DIR}/rv64-vars.fd"
    if [[ -r "${EDK2_VARS_SRC}" ]]; then
        cp "${EDK2_VARS_SRC}" "${VARS_COPY}"
    else
        truncate -s 32M "${VARS_COPY}"
    fi
    QEMU_CMD=(
        qemu-system-riscv64
        -machine virt
        -cpu rv64
        -smp "${SMP}"
        -m "${MEM_MIB}M"
        -drive "if=pflash,unit=0,format=raw,file=${EDK2_CODE},readonly=on"
        -drive "if=pflash,unit=1,format=raw,file=${VARS_COPY}"
        -device ramfb
        -device ich9-ahci,id=cdahci
        -drive "id=cdrom0,file=${ISO_PATH},format=raw,readonly=on,if=none"
        -device ide-cd,drive=cdrom0,bus=cdahci.0
        -drive "id=ahciext4,file=${EXT4_WORK},format=raw,if=none"
        -device ide-hd,drive=ahciext4,bus=cdahci.1
        -display none
        -no-reboot
        -no-shutdown
        -net none
    )
fi

# Build command list to execute inside Ring 3 /bin/sh.elf
CMDS=()
EXPECT_CODES=()

add_cmd() {
    CMDS+=("$1")
    EXPECT_CODES+=("$2")
}

if [[ "${EXP}" == "e2" || "${EXP}" == "all" ]]; then
    E2_CMD="/bin/bench_concurrent.elf exp-e2 --profile=${PROFILE} --pairs=${PAIRS} --seed=${SEED} --req-a=${REQ_A} --batches-b=${BATCHES_B} --reps-b=${REPS_B} --file-kib=${FILE_KIB_E2} --vcpus=${SMP} --mem-mib=${MEM_MIB} --backend=${BACKEND} --commit=${COMMIT_SHA}"
    if [[ -n "${WORKERS_B}" ]]; then
        E2_CMD="${E2_CMD} --workers-b=${WORKERS_B}"
    fi
    add_cmd "${E2_CMD}" "0"
    if [[ "${RUN_NEG}" == "1" ]]; then
        add_cmd "/bin/bench_concurrent.elf exp-e2 --neg-corrupt --req-a=4 --batches-b=4 --file-kib=4 --vcpus=${SMP} --mem-mib=${MEM_MIB} --backend=${BACKEND} --commit=${COMMIT_SHA}" "1"
    fi
fi

if [[ "${EXP}" == "e3" || "${EXP}" == "all" ]]; then
    E3_CMD="/bin/bench_concurrent.elf exp-e3 --rounds=${ROUNDS} --batches=${E3_BATCHES} --seed=${SEED} --file-kib=${FILE_KIB_E3} --vcpus=${SMP} --mem-mib=${MEM_MIB} --backend=${BACKEND} --commit=${COMMIT_SHA}"
    add_cmd "${E3_CMD}" "0"
fi

if [[ "${EXP}" == "e4" || "${EXP}" == "all" ]]; then
    add_cmd "/bin/bench_concurrent.elf exp-e4" "0"
    add_cmd "/bin/bench_concurrent.elf exp-e4 --input alt_seed_99" "0"
    if [[ "${RUN_NEG}" == "1" ]]; then
        add_cmd "/bin/bench_concurrent.elf exp-e4 --neg-swap" "0"
        add_cmd "/bin/bench_concurrent.elf exp-e4 --neg-both-wrong" "0"
        add_cmd "/bin/bench_concurrent.elf exp-e4 --neg-fault-skip-check" "1"
    fi
fi

echo "==> [run-exp-e] Launching ${ARCH} (${BACKEND}, smp=${SMP}, mem=${MEM_MIB}MiB, exp=${EXP}, cmds=${#CMDS[@]})..."

python3 - "${SERIAL_LOG}" "${TIMEOUT_SECS}" "${#CMDS[@]}" "${CMDS[@]}" "${EXPECT_CODES[@]}" -- "${QEMU_CMD[@]}" <<'PY'
import os
import re
import select
import subprocess
import sys
import time

serial_log = sys.argv[1]
timeout_s = int(sys.argv[2])
n_cmds = int(sys.argv[3])
cmds = sys.argv[4:4 + n_cmds]
expect_codes = [int(x) for x in sys.argv[4 + n_cmds:4 + 2 * n_cmds]]
sep = sys.argv.index("--", 4 + 2 * n_cmds)
qemu_cmd = sys.argv[sep + 1:] + ["-serial", "stdio", "-monitor", "none"]

proc = subprocess.Popen(
    qemu_cmd,
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
    bufsize=0,
)

buf = bytearray()
deadline = time.time() + timeout_s
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

def read_until(regex_str, start_pos=0):
    pat = re.compile(regex_str, re.MULTILINE)
    while time.time() < deadline:
        text = ANSI_RE.sub("", buf[start_pos:].decode("utf-8", errors="replace"))
        m = pat.search(text)
        if m:
            return m, len(buf)
        if proc.poll() is not None:
            break
        r, _, _ = select.select([proc.stdout], [], [], 0.25)
        if r:
            chunk = os.read(proc.stdout.fileno(), 4096)
            if not chunk:
                break
            buf.extend(chunk)
    return None, len(buf)

def send_line(line):
    for ch in (line + "\n").encode("ascii"):
        proc.stdin.write(bytes([ch]))
        proc.stdin.flush()
        time.sleep(0.008)

try:
    m_boot, pos = read_until(r"ready; launching interactive kernel shell")
    if not m_boot:
        raise SystemExit("ERROR: Timed out waiting for interactive kernel shell")
    time.sleep(0.3)

    # Launch Ring 3 /bin/sh.elf
    send_line("sh")
    m_sh, pos = read_until(r"vexel-sh>", pos)
    if not m_sh:
        raise SystemExit("ERROR: Timed out waiting for vexel-sh> prompt")
    time.sleep(0.2)

    for idx, (cmd, exp_rc) in enumerate(zip(cmds, expect_codes)):
        start_pos = len(buf)
        send_line(cmd)
        m_prompt, pos = read_until(r"vexel-sh>", start_pos)
        if not m_prompt:
            raise SystemExit(f"ERROR: Timed out waiting for command #{idx}: {cmd}")
        out_seg = ANSI_RE.sub("", buf[start_pos:].decode("utf-8", errors="replace"))
        # Determine exit status from explicit Exp E markers (and verify via sub-shell exit if needed)
        m_exit = re.search(r"\[EXP-E\]\[EXIT\]\s+rc=(-?\d+)", out_seg)
        if m_exit:
            actual_rc = int(m_exit.group(1))
        elif "[EXP-E2][NEG-CORRUPT]" in out_seg and "expected_fail_exit=1" in out_seg:
            actual_rc = 1
        elif "VERDICT=FAIL" in out_seg or "[EXP-E2][END] status=FAIL" in out_seg or "[EXP-E3][SUMMARY] status=FAIL" in out_seg or "[EXP-E2][FAIL]" in out_seg or "[EXP-E3][FAIL]" in out_seg or "[EXP-E4][FAIL]" in out_seg:
            actual_rc = 1
        elif "VERDICT=PASS" in out_seg or "[EXP-E2][END] status=PASS" in out_seg or "[EXP-E3][SUMMARY] status=PASS" in out_seg:
            actual_rc = 0
        else:
            raise SystemExit(f"ERROR: Command #{idx} produced no recognized verdict marker: {cmd}\n{out_seg[-1500:]}")
        if actual_rc != exp_rc:
            raise SystemExit(
                f"ERROR: Command #{idx} exit mismatch (got {actual_rc}, expected {exp_rc}): {cmd}\n{out_seg[-1500:]}"
            )
        if exp_rc == 1:
            if "--neg-corrupt" in cmd:
                if (
                    "[EXP-E2][NEG-CORRUPT]" not in out_seg
                    or "content_ok=0" not in out_seg
                    or "flags_restored=1" not in out_seg
                ):
                    raise SystemExit(
                        f"ERROR: Command #{idx} returned rc=1 without required NEG-CORRUPT diagnostic markers: {cmd}\n{out_seg[-1500:]}"
                    )
            elif "--neg-fault-skip-check" in cmd:
                if "mode=neg_fault_skip_check" not in out_seg or "fault_detected=1" not in out_seg:
                    raise SystemExit(
                        f"ERROR: Command #{idx} returned rc=1 without required neg_fault_skip_check diagnostic markers: {cmd}\n{out_seg[-1500:]}"
                    )
        print(f"==> [run-exp-e] PASS cmd #{idx} (rc={actual_rc}, expected={exp_rc}): {cmd}")

    send_line("exit")
    read_until(r"returned to vexel>", pos)
    time.sleep(0.2)
    send_line("halt")
    time.sleep(0.5)
finally:
    with open(serial_log, "wb") as f:
        f.write(buf)
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
PY

echo "==> [run-exp-e] Checking post-run ext4 integrity with 'e2fsck -fn'..."
e2fsck -fn "${EXT4_WORK}"

if [[ -n "${CSV_E2}" ]]; then
    mkdir -p "$(dirname "${CSV_E2}")"
    python3 - "${SERIAL_LOG}" "${CSV_E2}" <<'PY'
import re, sys
ansi = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
hdr = None
rows = []
with open(sys.argv[1], "r", encoding="utf-8", errors="replace") as f:
    for raw in f:
        line = ansi.sub("", raw).strip()
        if line.startswith("[EXP-E2][CSV_HEADER] "):
            hdr = line.split("[EXP-E2][CSV_HEADER] ", 1)[1]
        elif line.startswith("[EXP-E2][CSV] "):
            rows.append(line.split("[EXP-E2][CSV] ", 1)[1])
if hdr:
    with open(sys.argv[2], "w", encoding="utf-8") as out:
        out.write(hdr + "\n")
        for r in rows:
            out.write(r + "\n")
    print(f"==> [run-exp-e] Wrote {len(rows)} E2 CSV rows to {sys.argv[2]}")
PY
fi

if [[ -n "${CSV_E3}" ]]; then
    mkdir -p "$(dirname "${CSV_E3}")"
    python3 - "${SERIAL_LOG}" "${CSV_E3}" <<'PY'
import re, sys
ansi = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
hdr = None
rows = []
with open(sys.argv[1], "r", encoding="utf-8", errors="replace") as f:
    for raw in f:
        line = ansi.sub("", raw).strip()
        if line.startswith("[EXP-E3][CSV_HEADER] "):
            hdr = line.split("[EXP-E3][CSV_HEADER] ", 1)[1]
        elif line.startswith("[EXP-E3][CSV] "):
            rows.append(line.split("[EXP-E3][CSV] ", 1)[1])
if hdr:
    with open(sys.argv[2], "w", encoding="utf-8") as out:
        out.write(hdr + "\n")
        for r in rows:
            out.write(r + "\n")
    print(f"==> [run-exp-e] Wrote {len(rows)} E3 CSV rows to {sys.argv[2]}")
PY
fi

echo "==> [run-exp-e] Summary markers:"
grep -aE '\[(EXP-E2|EXP-E3|EXP-E4)\]\[(BEGIN|END|SUMMARY|AUDIT|NEG-CORRUPT|FAIL)\]' "${SERIAL_LOG}" || true
