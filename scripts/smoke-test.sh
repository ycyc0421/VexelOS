#!/usr/bin/env bash
# Headless QEMU BIOS + UEFI (OVMF) serial smoke test for VexelOS M0.
set -euo pipefail

ISO_PATH="${1:-build/vexel-os-smoke.iso}"
TIMEOUT_SECS="${SMOKE_TIMEOUT:-30}"
EXPECTED_EXIT_CODE=33 # isa-debug-exit: (0x10 << 1) | 1

if [[ ! -f "${ISO_PATH}" ]]; then
    echo "ERROR: Smoke test ISO not found: ${ISO_PATH}" >&2
    exit 1
fi

if ! command -v qemu-system-x86_64 >/dev/null 2>&1; then
    echo "ERROR: qemu-system-x86_64 is not installed in PATH" >&2
    exit 1
fi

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
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    KVM_ARGS=(-enable-kvm)
fi

run_case() {
    local mode="$1"
    local expected_fw="$2"
    shift 2
    local extra_args=("$@")

    local log_file
    log_file="$(mktemp /tmp/vexel-smoke-${mode}.XXXXXX.log)"
    trap 'rm -f "${log_file}"' RETURN

    echo "============================================================"
    echo "==> [smoke-test] Running ${mode^^} boot test (${ISO_PATH})"
    echo "============================================================"

    set +e
    timeout "${TIMEOUT_SECS}" qemu-system-x86_64 \
        -M q35 \
        -m 256M \
        -vga std \
        -cdrom "${ISO_PATH}" \
        -display none \
        -serial stdio \
        -monitor none \
        -no-reboot \
        -no-shutdown \
        -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
        "${KVM_ARGS[@]}" \
        "${extra_args[@]}" >"${log_file}" 2>&1
    local rc=$?
    set -e

    cat "${log_file}"

    if [[ "${rc}" -ne "${EXPECTED_EXIT_CODE}" ]]; then
        echo "FAIL [${mode}]: unexpected QEMU exit code ${rc} (expected ${EXPECTED_EXIT_CODE})" >&2
        return 1
    fi

    local required_markers=(
        "[VexelOS]"
        "Bootloader:"
        "Firmware: ${expected_fw}"
        "BaseRevision: supported"
        "Framebuffer:"
        "HHDM:"
        "KernelAddr:"
        "MemoryMap:"
        "[PASS] GDT/TSS/IST1 + IDT #BP:"
        "[PASS] CPU Features"
        "[PASS] PIT 100Hz + TSC:"
        "[PASS] Buddy Allocator:"
        "[PASS] SLUB + alloc: 16B..8192B + align>size + align>4K"
        "[PASS] HugePage 2M->4K Split:"
        "[PASS] Demand Paging #PF:"
        "[PASS] Bench-Mem RDTSC:"
        "[PASS] Input & Console: PS/2=ready"
        "[PASS] Scheduler Preempt (RR/MLFQ/EEVDF):"
        "[PASS] Sync Producer-Consumer:"
        "[PASS] Mars Pathfinder PIP:"
        "[PASS] Guarded Task Stacks:"
        "[PASS] RT-Mutex Deadlock & Spurious Wake:"
        "[PASS] Dynamic PIP Rebuild & Defer:"
        "[PASS] EEVDF Precision & Lag:"
        "[PASS] TSS.RSP0 Tracking:"
        "[PASS] Steady-State Bench-Sched (EEVDF):"
        "[SMOKE] PASS: M1 assertions verified"
        "[SMOKE] PASS: M2 assertions verified"
    )

    for marker in "${required_markers[@]}"; do
        if ! grep -Fq "${marker}" "${log_file}"; then
            echo "FAIL [${mode}]: missing required serial marker '${marker}'" >&2
            return 1
        fi
    done

    echo "PASS [${mode^^}]: exit code ${rc}, all ${#required_markers[@]} serial markers verified."
}

run_case "bios" "X86BIOS" -boot d
run_case "uefi" "UEFI" -drive "if=pflash,unit=0,format=raw,file=${OVMF_CODE},readonly=on"

echo "============================================================"
echo "==> ALL SMOKE TESTS PASSED (BIOS + UEFI)"
echo "============================================================"
