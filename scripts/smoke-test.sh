#!/usr/bin/env bash
# Headless QEMU BIOS + UEFI (OVMF) serial smoke test for VexelOS M3a
# Includes real ATA PIO ext4 mutation + post-QEMU e2fsck -fn validation,
# real Btrfs CRC32C/B-Tree check + btrfs check --readonly, and zero-ATA VMware fallback check.
set -euo pipefail

ISO_PATH="${1:-build/vexel-os-smoke.iso}"
TIMEOUT_SECS="${SMOKE_TIMEOUT:-45}"
EXPECTED_EXIT_CODE=33 # isa-debug-exit: (0x10 << 1) | 1

if [[ ! -f "${ISO_PATH}" ]]; then
    echo "ERROR: Smoke test ISO not found: ${ISO_PATH}" >&2
    exit 1
fi

for tool in qemu-system-x86_64 e2fsck btrfs mkfs.ext4 mkfs.btrfs; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "ERROR: required tool '${tool}' is not installed in PATH" >&2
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
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    KVM_ARGS=(-enable-kvm)
fi

WORK_DIR="$(mktemp -d /tmp/vexel-smoke-m3a.XXXXXX)"
cleanup() {
    rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

echo "==> [smoke-test] Generating fresh ATA ext4 & Btrfs test disk images..."
bash scripts/gen-disk-images.sh "${WORK_DIR}/base"

echo "==> [smoke-test] Verifying baseline btrfs.img via 'btrfs check --readonly'..."
btrfs check --readonly "${WORK_DIR}/base/btrfs.img"

run_case() {
    local mode="$1"
    local expected_fw="$2"
    local attach_ata="$3"
    shift 3
    local extra_args=("$@")

    local log_file="${WORK_DIR}/smoke-${mode}.log"
    local ata_args=()
    local ext4_work=""
    local expected_src="limine-ramdisk"

    if [[ "${attach_ata}" == "ata" ]]; then
        ext4_work="${WORK_DIR}/ext4-${mode}.img"
        cp "${WORK_DIR}/base/ext4.img" "${ext4_work}"
        ata_args=(
            -device isa-ide,id=ide0
            -drive "id=ataext4,file=${ext4_work},format=raw,if=none"
            -device ide-hd,drive=ataext4,bus=ide0.0,unit=0
            -drive "id=atabtrfs,file=${WORK_DIR}/base/btrfs.img,format=raw,if=none,snapshot=on"
            -device ide-hd,drive=atabtrfs,bus=ide0.0,unit=1
        )
        expected_src="ata-pio"
    fi

    echo "============================================================"
    echo "==> [smoke-test] Running ${mode^^} boot test (storage=${expected_src}, iso=${ISO_PATH})"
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
        "${ata_args[@]}" \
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
        "[PASS] VFS + InitRD + /proc:"
        "[PASS] Page Cache (LRU vs Clock):"
        "[PASS] ext4 RW + Extent Tree:"
        "[PASS] ext4 JBD2 Recovery:"
        "[PASS] Btrfs CRC32C + B-Tree:"
        "[SMOKE] PASS: M1 assertions verified"
        "[SMOKE] PASS: M2 assertions verified"
        "[SMOKE] PASS: M3a assertions verified"
        "ext4=${expected_src}, btrfs=${expected_src}"
    )

    for marker in "${required_markers[@]}"; do
        if ! grep -Fq "${marker}" "${log_file}"; then
            echo "FAIL [${mode}]: missing required serial marker '${marker}'" >&2
            return 1
        fi
    done

    if [[ "${attach_ata}" == "ata" ]]; then
        echo "==> [smoke-test] Running post-QEMU 'e2fsck -fn' on VexelOS-mutated ATA ext4 image (${mode})..."
        e2fsck -fn "${ext4_work}"
        echo "==> [smoke-test] Verifying persisted files on ATA ext4 via debugfs..."
        debugfs -R "stat /m3a_smoke/verified.txt" "${ext4_work}" | grep -Fq "Type: regular"
        debugfs -R "stat /m3a_smoke/extent_depth1_a.bin" "${ext4_work}" | grep -Fq "Size: 24576"
        echo "PASS [${mode^^}]: post-QEMU e2fsck -fn exited 0 & persisted ext4 extents verified!"
    fi

    echo "PASS [${mode^^}]: exit code ${rc}, all ${#required_markers[@]} serial markers verified."
}

run_case "bios" "X86BIOS" "ata" -boot d
run_case "uefi" "UEFI" "ata" -drive "if=pflash,unit=0,format=raw,file=${OVMF_CODE},readonly=on"
run_case "uefi-iso-only" "UEFI" "iso-only" -drive "if=pflash,unit=0,format=raw,file=${OVMF_CODE},readonly=on"

echo "============================================================"
echo "==> ALL M3a SMOKE TESTS PASSED (BIOS+ATA, UEFI+ATA, UEFI ISO-Only, e2fsck=0, btrfs check=0)"
echo "============================================================"
