#!/usr/bin/env bash
# Read-only ISO, ELF (EM_RISCV), zero-FP/SIMD opcode, and notices hygiene verification for VexelOS RV64 ISOs.
set -euo pipefail

ISO_PATH="${1:-build/vexel-os-riscv64.iso}"
SMOKE_ISO_PATH="${2:-build/vexel-os-smoke-riscv64.iso}"

if [[ ! -f "${ISO_PATH}" ]]; then
    echo "ERROR: Production RV64 ISO not found: ${ISO_PATH}" >&2
    exit 1
fi

OBJDUMP_RV64="${OBJDUMP_RV64:-riscv64-linux-gnu-objdump}"
for tool in xorriso "${OBJDUMP_RV64}" readelf strings tar sha256sum cmp grep awk; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "ERROR: Required verification tool '${tool}' not found in PATH" >&2
        exit 1
    fi
done

WORK_DIR="$(mktemp -d /tmp/vexel-verify-iso-rv64.XXXXXX)"
cleanup() {
    rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

# Parse `riscv64-linux-gnu-objdump -d` strictly via tab-delimited columns, checking for any
# RISC-V F/D/Q/V floating-point or vector instruction or FP register (`ft*`, `fs*`, `fa*`, `f0..31`, `v0..31`, `fcsr`, `frm`, `fflags`).
# Outputs two space-separated integers: `fp_insns vec_insns`.
scan_rv64_objdump_asm() {
    local asm_file="$1"
    awk -F'\t' '
    BEGIN {
        fp = 0; vec = 0;
        # RISC-V F/D/Q floating-point mnemonics (including compressed c.flw/c.fld/c.fsw/c.fsd)
        fp_mnem_re = "^(c\\.)?f(add|sub|mul|div|sqrt|min|max|madd|msub|nmadd|nmsub|sgnj|cvt|mv|eq|lt|le|class|lw|ld|lq|sw|sd|sq|rflags|sflags|rrm|srm|rcsr|scsr)";
        # RISC-V V vector mnemonics
        vec_mnem_re = "^v(set|le|se|lse|sse|lxei|sxei|add|sub|mul|div|rem|and|or|xor|sll|srl|sra|min|max|madd|msub|merge|mv|slide|rgather|compress|red|popc|first|iota|id|f)";
    }
    NF >= 3 && $1 ~ /^[[:space:]]*[0-9a-fA-F]+:/ {
        mnem = tolower($3);
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", mnem);
        ops = (NF >= 4) ? tolower($4) : "";
        sub(/#.*$/, "", ops);

        if (mnem ~ fp_mnem_re || ops ~ /(^|[^a-z0-9_])(f[ast][0-9]+|f[0-9]+|fcsr|fflags|frm)([^a-z0-9_]|$)/) {
            fp++;
        }
        if (mnem ~ vec_mnem_re || ops ~ /(^|[^a-z0-9_])v([0-9]|[12][0-9]|3[01])([^a-z0-9_]|$)/) {
            vec++;
        }
    }
    END {
        printf "%d %d\n", fp, vec;
    }
    ' "${asm_file}"
}

# Built-in positive & negative unit test fixture proving the RV64 scanner catches disallowed FP/V opcodes.
run_scanner_selftest() {
    local clean_asm="${WORK_DIR}/selftest_clean.asm"
    local bad_fp="${WORK_DIR}/selftest_fp.asm"
    local bad_vec="${WORK_DIR}/selftest_vec.asm"

    printf '0000000000400000 <fadd_s_ft0_vadd_symbol>:\n' >"${clean_asm}"
    printf '  400000:\t00000073\tecall\n' >>"${clean_asm}"
    printf '  400004:\t00008067\tret\n' >>"${clean_asm}"
    printf '  400008:\t0ff0000f\tfence\tiorw,iorw\n' >>"${clean_asm}"
    printf '  40000c:\t12000073\tsfence.vma\n' >>"${clean_asm}"

    printf '  400010:\t00000053\tfadd.s\tft0,ft0,ft0\n' >"${bad_fp}"
    printf '  400014:\t2002    \tc.fld\tfa0,0(sp)\n' >>"${bad_fp}"
    printf '  400018:\t00302573\tcsrr\ta0,fcsr\n' >>"${bad_fp}"

    printf '  400020:\t02000057\tvadd.vv\tv0,v0,v0\n' >"${bad_vec}"

    read -r c_fp c_vec < <(scan_rv64_objdump_asm "${clean_asm}")
    if [[ "${c_fp}" -ne 0 || "${c_vec}" -ne 0 ]]; then
        echo "FAIL [verify-iso-rv64]: scanner false positive on clean RV64 fixture (fp=${c_fp} vec=${c_vec})" >&2
        exit 1
    fi
    read -r t_fp _ < <(scan_rv64_objdump_asm "${bad_fp}")
    if [[ "${t_fp}" -ne 3 ]]; then
        echo "FAIL [verify-iso-rv64]: scanner failed to detect RV64 FP fixture (got fp=${t_fp}, expected 3)" >&2
        exit 1
    fi
    read -r _ t_vec < <(scan_rv64_objdump_asm "${bad_vec}")
    if [[ "${t_vec}" -ne 1 ]]; then
        echo "FAIL [verify-iso-rv64]: scanner failed to detect RV64 Vector fixture (got vec=${t_vec}, expected 1)" >&2
        exit 1
    fi
    echo "PASS [verify-iso-rv64]: RV64 objdump scanner self-tests verified (clean=0, fp=3/3, vec=1/1)"
}

run_scanner_selftest

echo "==> [verify-iso-rv64] Inspecting UEFI El Torito & BOOTRISCV64.EFI (${ISO_PATH})..."
EL_TORITO="$(xorriso -indev "${ISO_PATH}" -report_el_torito plain 2>/dev/null)"
echo "${EL_TORITO}"
echo "${EL_TORITO}" | grep -Eq "El Torito boot img *:.*UEFI" || {
    echo "FAIL [verify-iso-rv64]: Missing UEFI El Torito boot image" >&2
    exit 1
}

mkdir -p "${WORK_DIR}/notices" "${WORK_DIR}/boot" "${WORK_DIR}/efi" "${WORK_DIR}/initrd"
xorriso -osirrox on -indev "${ISO_PATH}" \
    -extract /EFI/BOOT/BOOTRISCV64.EFI "${WORK_DIR}/efi/BOOTRISCV64.EFI" \
    -extract /notices "${WORK_DIR}/notices" \
    -extract /boot/vexel-os "${WORK_DIR}/boot/vexel-os" \
    -extract /boot/initrd.tar "${WORK_DIR}/boot/initrd.tar" >/dev/null 2>&1

if [[ ! -s "${WORK_DIR}/efi/BOOTRISCV64.EFI" ]]; then
    echo "FAIL [verify-iso-rv64]: Missing or empty /EFI/BOOT/BOOTRISCV64.EFI" >&2
    exit 1
fi
echo "PASS [verify-iso-rv64]: /EFI/BOOT/BOOTRISCV64.EFI present ($(stat -c '%s' "${WORK_DIR}/efi/BOOTRISCV64.EFI") bytes)"

# 1. Verify /notices/ match repository byte-for-byte
for pair in "LICENSE:LICENSE" "LICENSE-DOCS.md:docs/LICENSE-DOCS.md" "THIRD_PARTY.md:docs/THIRD_PARTY.md"; do
    iso_name="${pair%%:*}"
    repo_path="${pair##*:}"
    if [[ ! -s "${WORK_DIR}/notices/${iso_name}" ]]; then
        echo "FAIL [verify-iso-rv64]: Missing or empty /notices/${iso_name} in ISO" >&2
        exit 1
    fi
    cmp -s "${WORK_DIR}/notices/${iso_name}" "${repo_path}" || {
        echo "FAIL [verify-iso-rv64]: /notices/${iso_name} differs from ${repo_path}" >&2
        exit 1
    }
done
echo "PASS [verify-iso-rv64]: /notices/ (LICENSE, LICENSE-DOCS.md, THIRD_PARTY.md) intact"

# 2. Verify production kernel ELF machine=RISC-V, zero FP/SIMD, zero smoke markers
KERNEL_ELF="${WORK_DIR}/boot/vexel-os"
KEHDR="$(readelf -hW "${KERNEL_ELF}")"
if ! echo "${KEHDR}" | grep -Eq 'Machine:[[:space:]]+RISC-V'; then
    echo "FAIL [verify-iso-rv64]: Production kernel ELF is not EM_RISCV!" >&2
    exit 1
fi
KDISASM="${WORK_DIR}/kernel-rv64.asm"
"${OBJDUMP_RV64}" -d "${KERNEL_ELF}" >"${KDISASM}"
read -r K_FP K_VEC < <(scan_rv64_objdump_asm "${KDISASM}")
K_SMOKE=$(strings "${KERNEL_ELF}" | grep -Ec '\[SMOKE\]|qemu_exit' || true)
echo "INFO [verify-iso-rv64]: prod kernel ELF checks: machine=RISC-V fp=${K_FP} vec=${K_VEC} smoke=${K_SMOKE}"
if [[ "${K_FP}" -ne 0 || "${K_VEC}" -ne 0 || "${K_SMOKE}" -ne 0 ]]; then
    echo "FAIL [verify-iso-rv64]: Production RV64 kernel ELF failed hygiene check!" >&2
    exit 1
fi
echo "PASS [verify-iso-rv64]: prod RV64 kernel ELF clean (EM_RISCV, fp=0, vec=0, smoke=0)"

# 2b. If smoke RV64 ISO exists, also verify smoke kernel ELF has zero FP/SIMD instructions
if [[ -f "${SMOKE_ISO_PATH}" ]]; then
    mkdir -p "${WORK_DIR}/smoke_boot"
    xorriso -osirrox on -indev "${SMOKE_ISO_PATH}" \
        -extract /boot/vexel-os "${WORK_DIR}/smoke_boot/vexel-os" >/dev/null 2>&1
    SDISASM="${WORK_DIR}/smoke-kernel-rv64.asm"
    "${OBJDUMP_RV64}" -d "${WORK_DIR}/smoke_boot/vexel-os" >"${SDISASM}"
    read -r S_FP S_VEC < <(scan_rv64_objdump_asm "${SDISASM}")
    echo "INFO [verify-iso-rv64]: smoke kernel ELF checks (${SMOKE_ISO_PATH}): fp=${S_FP} vec=${S_VEC}"
    if [[ "${S_FP}" -ne 0 || "${S_VEC}" -ne 0 ]]; then
        echo "FAIL [verify-iso-rv64]: Smoke RV64 kernel ELF failed zero-FP/SIMD hygiene check!" >&2
        exit 1
    fi
    echo "PASS [verify-iso-rv64]: smoke RV64 kernel ELF clean (fp=0, vec=0)"
fi

# 3. Verify all 9 Ring 3 RV64 user ELFs inside /boot/initrd.tar
tar -xf "${WORK_DIR}/boot/initrd.tar" -C "${WORK_DIR}/initrd"

EXPECTED_ELFS=(hello.elf bench_syscall.elf bench_concurrent.elf agent_demo.elf net_demo.elf swarm_demo.elf mmap_demo.elf contract_demo.elf sh.elf vexel_brokerd.elf)
ACTUAL_ELF_COUNT="$(find "${WORK_DIR}/initrd/bin" -maxdepth 1 -type f -name '*.elf' | wc -l | tr -d '[:space:]')"
if [[ "${ACTUAL_ELF_COUNT}" -ne "${#EXPECTED_ELFS[@]}" ]]; then
    echo "FAIL [verify-iso-rv64]: Expected exactly ${#EXPECTED_ELFS[@]} user ELFs in /bin/, found ${ACTUAL_ELF_COUNT}" >&2
    exit 1
fi

USER_COUNT=0
for elf_name in "${EXPECTED_ELFS[@]}"; do
    USER_ELF="${WORK_DIR}/initrd/bin/${elf_name}"
    if [[ ! -f "${USER_ELF}" ]]; then
        echo "FAIL [verify-iso-rv64]: Missing /bin/${elf_name} inside initrd.tar" >&2
        exit 1
    fi
    EHDR="$(readelf -hW "${USER_ELF}")"
    if ! echo "${EHDR}" | grep -Eq 'Type:[[:space:]]+EXEC'; then
        echo "FAIL [verify-iso-rv64]: /bin/${elf_name} is not static ET_EXEC" >&2
        exit 1
    fi
    if ! echo "${EHDR}" | grep -Eq 'Machine:[[:space:]]+RISC-V'; then
        echo "FAIL [verify-iso-rv64]: /bin/${elf_name} is not EM_RISCV" >&2
        exit 1
    fi
    PHDRS="$(readelf -lW "${USER_ELF}")"
    if echo "${PHDRS}" | grep -Eq '\b(INTERP|DYNAMIC)\b'; then
        echo "FAIL [verify-iso-rv64]: /bin/${elf_name} contains disallowed INTERP/DYNAMIC segment" >&2
        exit 1
    fi
    if ! readelf -nW "${USER_ELF}" | grep -q "VexelOS"; then
        echo "FAIL [verify-iso-rv64]: /bin/${elf_name} is missing native VexelOS PT_NOTE" >&2
        exit 1
    fi
    if ! echo "${PHDRS}" | awk '
        function parse_hex(s,    i, c, v, n) {
            gsub(/^0[xX]/, "", s);
            n = length(s);
            v = 0;
            for (i = 1; i <= n; i++) {
                c = tolower(substr(s, i, 1));
                v = v * 16 + index("0123456789abcdef", c) - 1;
            }
            return v;
        }
        $1 == "LOAD" {
            vaddr = parse_hex($3);
            memsz = parse_hex($6);
            flg = "";
            for (k = 7; k < NF; k++) {
                flg = flg $k;
            }
            has_w = (index(flg, "W") > 0) ? 1 : 0;
            has_e = (index(flg, "E") > 0) ? 1 : 0;
            if (has_w && has_e) {
                printf "W^X segment violation: flags=%s vaddr=%s\n", flg, $3 > "/dev/stderr";
                bad = 1;
            }
            if (memsz > 0) {
                idx++;
                sp[idx] = int(vaddr / 4096);
                ep[idx] = int((vaddr + memsz - 1) / 4096);
                sw[idx] = has_w;
                se[idx] = has_e;
            }
        }
        END {
            if (idx == 0) {
                printf "No PT_LOAD segments found\n" > "/dev/stderr";
                exit 1;
            }
            for (i = 1; i <= idx; i++) {
                for (j = i + 1; j <= idx; j++) {
                    if ((sw[i] && se[j]) || (se[i] && sw[j])) {
                        if (sp[i] <= ep[j] && sp[j] <= ep[i]) {
                            printf "W^X 4 KiB page overlap between PT_LOAD %d and %d\n", i, j > "/dev/stderr";
                            bad = 1;
                        }
                    }
                }
            }
            if (bad) exit 1;
        }
    '; then
        echo "FAIL [verify-iso-rv64]: /bin/${elf_name} violates W^X" >&2
        exit 1
    fi
    UDISASM="${WORK_DIR}/${elf_name}.asm"
    "${OBJDUMP_RV64}" -d "${USER_ELF}" >"${UDISASM}"
    read -r U_FP U_VEC < <(scan_rv64_objdump_asm "${UDISASM}")
    echo "INFO [verify-iso-rv64]: /bin/${elf_name}: machine=RISC-V type=ET_EXEC fp=${U_FP} vec=${U_VEC} static=ok W^X=ok"
    if [[ "${U_FP}" -ne 0 || "${U_VEC}" -ne 0 ]]; then
        echo "FAIL [verify-iso-rv64]: /bin/${elf_name} contains disallowed FP/SIMD instructions!" >&2
        exit 1
    fi
    USER_COUNT=$((USER_COUNT + 1))
done

ISO_SHA256="$(sha256sum "${ISO_PATH}" | awk '{print $1}')"
ISO_SIZE="$(stat -c '%s' "${ISO_PATH}")"
echo "PASS [verify-iso-rv64]: All ${USER_COUNT}/${#EXPECTED_ELFS[@]} EM_RISCV W^X user ELFs clean (fp=0, vec=0), UEFI BOOTRISCV64.EFI & /notices/ verified!"
echo "INFO [verify-iso-rv64]: ${ISO_PATH} size=${ISO_SIZE} bytes sha256=${ISO_SHA256}"
