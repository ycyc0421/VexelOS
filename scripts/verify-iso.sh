#!/usr/bin/env bash
# Read-only ISO, ELF, opcode, and notices hygiene verification for production VexelOS ISO.
set -euo pipefail

ISO_PATH="${1:-build/vexel-os.iso}"
if [[ ! -f "${ISO_PATH}" ]]; then
    echo "ERROR: Production ISO not found: ${ISO_PATH}" >&2
    exit 1
fi

for tool in xorriso objdump readelf strings tar sha256sum cmp grep awk; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "ERROR: Required verification tool '${tool}' not found in PATH" >&2
        exit 1
    fi
done

WORK_DIR="$(mktemp -d /tmp/vexel-verify-iso.XXXXXX)"
cleanup() {
    rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

echo "==> [verify-iso] Inspecting El Torito BIOS + UEFI boot entries (${ISO_PATH})..."
EL_TORITO="$(xorriso -indev "${ISO_PATH}" -report_el_torito plain 2>/dev/null)"
echo "${EL_TORITO}"

echo "${EL_TORITO}" | grep -Eq "El Torito boot img *:.*BIOS" || {
    echo "FAIL [verify-iso]: Missing BIOS El Torito boot image" >&2
    exit 1
}
echo "${EL_TORITO}" | grep -Eq "El Torito boot img *:.*UEFI" || {
    echo "FAIL [verify-iso]: Missing UEFI El Torito boot image" >&2
    exit 1
}

echo "==> [verify-iso] Extracting /notices/, /boot/vexel-os, and /boot/initrd.tar read-only..."
mkdir -p "${WORK_DIR}/notices" "${WORK_DIR}/boot" "${WORK_DIR}/initrd"
xorriso -osirrox on -indev "${ISO_PATH}" \
    -extract /notices "${WORK_DIR}/notices" \
    -extract /boot/vexel-os "${WORK_DIR}/boot/vexel-os" \
    -extract /boot/initrd.tar "${WORK_DIR}/boot/initrd.tar" >/dev/null 2>&1

# 1. Verify /notices/ files exist and match repository notices byte-for-byte
for pair in "LICENSE:LICENSE" "LICENSE-DOCS.md:docs/LICENSE-DOCS.md" "THIRD_PARTY.md:docs/THIRD_PARTY.md"; do
    iso_name="${pair%%:*}"
    repo_path="${pair##*:}"
    if [[ ! -s "${WORK_DIR}/notices/${iso_name}" ]]; then
        echo "FAIL [verify-iso]: Missing or empty /notices/${iso_name} in ISO" >&2
        exit 1
    fi
    cmp -s "${WORK_DIR}/notices/${iso_name}" "${repo_path}" || {
        echo "FAIL [verify-iso]: /notices/${iso_name} differs from ${repo_path}" >&2
        exit 1
    }
done
echo "PASS [verify-iso]: /notices/ (LICENSE, LICENSE-DOCS.md, THIRD_PARTY.md) intact"

# 2. Verify production kernel ELF opcode & smoke-marker hygiene
KERNEL_ELF="${WORK_DIR}/boot/vexel-os"
KDISASM="${WORK_DIR}/kernel.asm"
objdump -d -M intel "${KERNEL_ELF}" >"${KDISASM}"

K_XMM=$(grep -Eic '\b[xyz]mm[0-9]+' "${KDISASM}" || true)
K_CRC32=$(grep -Eic '\tcrc32\b' "${KDISASM}" || true)
K_OUT_F4=$(grep -Eic '\tout[[:space:]]+0xf4\b' "${KDISASM}" || true)
K_MOV_F4=$(grep -Eic '\tmov[[:space:]]+(e?dx|r?dx),[[:space:]]*0xf4\b' "${KDISASM}" || true)
K_SMOKE=$(strings "${KERNEL_ELF}" | grep -Ec '\[SMOKE\]|qemu_exit' || true)

echo "INFO [verify-iso]: prod kernel ELF checks: xmm=${K_XMM} crc32=${K_CRC32} out_f4=${K_OUT_F4} mov_f4=${K_MOV_F4} smoke=${K_SMOKE}"
if [[ "${K_XMM}" -ne 0 || "${K_CRC32}" -ne 0 || "${K_OUT_F4}" -ne 0 || "${K_MOV_F4}" -ne 0 || "${K_SMOKE}" -ne 0 ]]; then
    echo "FAIL [verify-iso]: Production kernel ELF failed hygiene check!" >&2
    exit 1
fi
echo "PASS [verify-iso]: prod kernel ELF clean (xmm=0 crc32=0 out_f4=0 mov_f4=0 smoke=0)"

# 3. Verify all Ring 3 user ELFs inside /boot/initrd.tar
tar -xf "${WORK_DIR}/boot/initrd.tar" -C "${WORK_DIR}/initrd"
X87_REGEX='\t(f(add|sub|mul|div|ld|st|com|chs|abs|sqrt|sin|cos|init|ninit|wait|save|rstor|env|cw|sw|incstp|decstp|free|xch|scale|prem|ptan|patan|xtract|yl2x|2xm1|cmov|ucom|iadd|isub|imul|idiv|ild|ist|icom|bld|bstp)|wait|fxsave|fxrstor|ldmxcsr|stmxcsr)\b'

USER_COUNT=0
for elf_name in hello.elf cow_demo.elf cap_demo.elf fault_demo.elf bench_syscall.elf; do
    USER_ELF="${WORK_DIR}/initrd/bin/${elf_name}"
    if [[ ! -f "${USER_ELF}" ]]; then
        echo "FAIL [verify-iso]: Missing /bin/${elf_name} inside initrd.tar" >&2
        exit 1
    fi
    PHDRS="$(readelf -lW "${USER_ELF}")"
    if echo "${PHDRS}" | grep -Eq '\b(INTERP|DYNAMIC)\b'; then
        echo "FAIL [verify-iso]: /bin/${elf_name} contains disallowed INTERP/DYNAMIC segment" >&2
        exit 1
    fi
    if echo "${PHDRS}" | grep -E 'LOAD' | grep -Eq 'RWE'; then
        echo "FAIL [verify-iso]: /bin/${elf_name} violates W^X (RWE PT_LOAD)" >&2
        exit 1
    fi
    UDISASM="${WORK_DIR}/${elf_name}.asm"
    objdump -d -M intel "${USER_ELF}" >"${UDISASM}"
    U_XMM=$(grep -Eic '\b[xyz]mm[0-9]+' "${UDISASM}" || true)
    U_X87=$(grep -Eic "${X87_REGEX}" "${UDISASM}" || true)
    echo "INFO [verify-iso]: /bin/${elf_name}: xmm=${U_XMM} x87=${U_X87} static=ok W^X=ok"
    if [[ "${U_XMM}" -ne 0 || "${U_X87}" -ne 0 ]]; then
        echo "FAIL [verify-iso]: /bin/${elf_name} contains disallowed FP/SIMD instructions!" >&2
        exit 1
    fi
    USER_COUNT=$((USER_COUNT + 1))
done

ISO_SHA256="$(sha256sum "${ISO_PATH}" | awk '{print $1}')"
ISO_SIZE="$(stat -c '%s' "${ISO_PATH}")"
echo "PASS [verify-iso]: All ${USER_COUNT} user ELFs clean (xmm=0 x87=0), BIOS+UEFI El Torito & /notices/ verified!"
echo "INFO [verify-iso]: ${ISO_PATH} size=${ISO_SIZE} bytes sha256=${ISO_SHA256}"
