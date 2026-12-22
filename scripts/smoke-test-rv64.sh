#!/usr/bin/env bash
# Headless QEMU RISC-V 64 (`-machine virt`) UEFI + OpenSBI smoke test for VexelOS.
# Verifies:
# 1. UEFI 1-core RAMDisk fallback (Sv39, PLIC, SBI Timer, 9/9 EM_RISCV Ring 3 ELFs, 0 leaks);
# 2. UEFI 4-core SMP + PCIe `ich9-ahci` (ext4+JBD2 + post-QEMU `e2fsck -fn == 0`) +
#    PCIe `e1000` (DHCP + local HTTP /health + net_demo.elf) + `-device ramfb` 1280x800 HUD!
set -euo pipefail

ISO_PATH="${1:-build/vexel-os-smoke-riscv64.iso}"
TIMEOUT_SECS="${SMOKE_TIMEOUT:-420}"

if [[ ! -f "${ISO_PATH}" ]]; then
    echo "ERROR: RV64 smoke ISO not found: ${ISO_PATH}" >&2
    exit 1
fi

for tool in qemu-system-riscv64 e2fsck mkfs.ext4 python3; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "ERROR: required tool '${tool}' is not installed in PATH" >&2
        exit 1
    fi
done

find_rv64_edk2() {
    local candidates=(
        "/usr/share/qemu-efi-riscv64/RISCV_VIRT_CODE.fd"
        "/usr/share/edk2/riscv64/RISCV_VIRT_CODE.fd"
        "/usr/share/OVMF/RISCV_VIRT_CODE.fd"
    )
    for path in "${candidates[@]}"; do
        if [[ -r "${path}" ]]; then
            echo "${path}"
            return 0
        fi
    done
    return 1
}

EDK2_CODE="$(find_rv64_edk2 || true)"
if [[ -z "${EDK2_CODE}" ]]; then
    echo "ERROR: Could not locate RISCV_VIRT_CODE.fd EDK2 UEFI firmware" >&2
    exit 1
fi
EDK2_VARS_SRC="${EDK2_CODE%CODE.fd}VARS.fd"

WORK_DIR="$(mktemp -d /tmp/vexel-smoke-rv64.XXXXXX)"
HTTP_SERVER_PID=""
cleanup() {
    if [[ -n "${HTTP_SERVER_PID}" ]]; then
        kill "${HTTP_SERVER_PID}" >/dev/null 2>&1 || true
        wait "${HTTP_SERVER_PID}" >/dev/null 2>&1 || true
    fi
    rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

start_local_http_stub() {
    local mode="$1"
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
    HTTP_SERVER_PID=$!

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
        echo "FAIL [${mode}]: local HTTP/1.1 stub failed to bind 127.0.0.1:18080" >&2
        return 1
    }
}

stop_local_http_stub() {
    if [[ -n "${HTTP_SERVER_PID}" ]]; then
        kill "${HTTP_SERVER_PID}" >/dev/null 2>&1 || true
        wait "${HTTP_SERVER_PID}" >/dev/null 2>&1 || true
        HTTP_SERVER_PID=""
    fi
}

echo "==> [smoke-test-rv64] Generating clean baseline ext4 test disk fixture..."
USER_BIN_DIR="target/user-rv64/riscv64imac-unknown-none-elf/release" \
    bash scripts/gen-disk-images.sh "${WORK_DIR}/base"
e2fsck -fn "${WORK_DIR}/base/ext4.img"

run_rv64_case() {
    local mode="$1"
    local smp="$2"
    local storage="$3"
    local with_net="$4"

    local log_file="${WORK_DIR}/smoke-${mode}.log"
    local vars_copy="${WORK_DIR}/vars-${mode}.fd"
    if [[ -r "${EDK2_VARS_SRC}" ]]; then
        cp "${EDK2_VARS_SRC}" "${vars_copy}"
    else
        truncate -s 32M "${vars_copy}"
    fi

    local extra_args=(
        -device ramfb
        -device ich9-ahci,id=cdahci
        -drive "id=cdrom0,file=${ISO_PATH},format=raw,readonly=on,if=none"
        -device ide-cd,drive=cdrom0,bus=cdahci.0
    )

    local ext4_work=""
    local expected_src="limine-ramdisk"
    if [[ "${storage}" == "ahci" ]]; then
        ext4_work="${WORK_DIR}/ext4-${mode}.img"
        cp "${WORK_DIR}/base/ext4.img" "${ext4_work}"
        extra_args+=(
            -drive "id=ahciext4,file=${ext4_work},format=raw,if=none"
            -device ide-hd,drive=ahciext4,bus=cdahci.1
        )
        expected_src="ahci-dma"
    fi

    if [[ "${with_net}" == "net" ]]; then
        extra_args+=(-netdev user,id=n0 -device e1000,netdev=n0)
        start_local_http_stub "${mode}"
    else
        extra_args+=(-net none)
    fi

    echo "============================================================"
    echo "==> [smoke-test-rv64] Running ${mode^^} (smp=${smp}, storage=${expected_src}, net=${with_net}, edk2=${EDK2_CODE})"
    echo "============================================================"

    set +e
    timeout "${TIMEOUT_SECS}" qemu-system-riscv64 \
        -machine virt \
        -cpu rv64 \
        -smp "${smp}" \
        -m 512M \
        -drive "if=pflash,unit=0,format=raw,file=${EDK2_CODE},readonly=on" \
        -drive "if=pflash,unit=1,format=raw,file=${vars_copy}" \
        -display none \
        -serial stdio \
        -monitor none \
        -no-reboot \
        "${extra_args[@]}" \
        >"${log_file}" 2>&1
    local rc=$?
    set -e

    stop_local_http_stub

    if [[ "${rc}" -eq 124 ]]; then
        echo "FAIL [${mode}]: QEMU timed out after ${TIMEOUT_SECS}s" >&2
        tail -n 60 "${log_file}" >&2 || true
        return 1
    fi
    if [[ "${rc}" -ne 0 ]]; then
        echo "FAIL [${mode}]: Unexpected QEMU exit code ${rc} (expected 0 from sifive_test PASS 0x5555)" >&2
        tail -n 80 "${log_file}" >&2 || true
        return 1
    fi

    if grep -Fq "KERNEL PANIC" "${log_file}" || grep -Fq "FATAL RV64 EXCEPTION" "${log_file}" || grep -Fq "FATAL SV39 PAGE FAULT" "${log_file}"; then
        echo "FAIL [${mode}]: Kernel panic or fatal exception detected!" >&2
        tail -n 60 "${log_file}" >&2 || true
        return 1
    fi

    local required_markers=(
        "[VexelOS] Firmware: UEFI64"
        "[VexelOS] SMP: online=${smp}/${smp} cpus"
        "[SMOKE] PASS: M1 assertions verified"
        "[SMOKE] PASS: M2 assertions verified"
        "[SMOKE] PASS: M3a assertions verified"
        "ext4=${expected_src}"
        "[SMOKE] PASS: M3b assertions verified"
        "[SMOKE] PASS: M4 assertions verified"
        "db_gfx=true"
        "[hello.elf] PASS"
        "SWARM_DEMO PASS"
        "MMAP_DEMO PASS"
        "CONTRACT_DEMO PASS"
        "[PASS] Stage 2B Ring 3 Shell REPL (/bin/sh.elf):"
        "[PASS] Domain CPU Accounting & Hierarchical Stride+EEVDF Scheduler:"
        "[BENCH_CONCURRENT] SMOKE PASS"
        "[PASS] Mem & Perf Audit (quota rollback + domain tx/lease + history cache=0 scan + ELF RO cache + bench_concurrent smoke): domains=0 cas=0 elf_cache=0 buddy_leaked=0 slub_leaked=0"
    )
    for marker in "${required_markers[@]}"; do
        if ! grep -Fq "${marker}" "${log_file}"; then
            echo "FAIL [${mode}]: Missing expected marker: ${marker}" >&2
            tail -n 80 "${log_file}" >&2 || true
            return 1
        fi
    done

    if [[ "${with_net}" == "net" ]]; then
        for nmarker in "[VexelOS] NET: Intel e1000" "[net_demo.elf] PASS:"; do
            if ! grep -Fq "${nmarker}" "${log_file}"; then
                echo "FAIL [${mode}]: Missing expected network marker: ${nmarker}" >&2
                tail -n 60 "${log_file}" >&2 || true
                return 1
            fi
        done
    fi

    if [[ "${storage}" == "ahci" ]]; then
        echo "==> [smoke-test-rv64] Running post-QEMU e2fsck -fn on ${ext4_work}..."
        e2fsck -fn "${ext4_work}"
    fi

    echo "PASS [${mode}]: RV64 UEFI smp=${smp} storage=${expected_src} net=${with_net} all assertions green!"
}

# Case 1: UEFI 1-core RAMDisk fallback
run_rv64_case "rv64-uefi-1c-ramdisk" 1 "ramdisk" "none"

# Case 2: UEFI 4-core SMP + PCIe ich9-ahci (ext4+JBD2 + e2fsck==0) + PCIe e1000 + ramfb 1280x800 HUD
run_rv64_case "rv64-uefi-4c-smp-ahci-net" 4 "ahci" "net"

echo "============================================================"
echo "ALL RV64 SMOKE TESTS PASSED!"
echo "============================================================"
