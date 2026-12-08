#!/usr/bin/env bash
# Read-only ISO, ELF, opcode, and notices hygiene verification for VexelOS ISOs.
# Includes a built-in positive/negative self-test fixture for the awk objdump scanner.
set -euo pipefail

ISO_PATH="${1:-build/vexel-os.iso}"
SMOKE_ISO_PATH="${2:-build/vexel-os-smoke.iso}"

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

# Parse `objdump -d -M intel` disassembly strictly via tab-delimited columns (`-F'\t'`),
# inspecting ONLY instruction lines (`NF >= 3 && $1 ~ /^[[:space:]]*[0-9a-fA-F]+:/`) and
# extracting the first mnemonic token + operands from `$3` (eliminating false matches in
# symbol names/hex bytes and avoiding single-quoted `grep -E '\t'` bugs).
# Outputs five space-separated integers: `xmm x87 crc32 out_f4 mov_f4`.
scan_objdump_asm() {
    local asm_file="$1"
    awk -F'\t' '
    BEGIN {
        xmm = 0; x87 = 0; crc32 = 0; out_f4 = 0; mov_f4 = 0;
        x87_re = "^(f(2xm1|abs|add|addp|bld|bstp|chs|clex|cmov[a-z]+|com|comp|compp|comi|comip|cos|decstp|div|divp|divr|divrp|free|freep|iadd|icom|icomp|idiv|idivr|ild|imul|incstp|init|ist|istp|isttp|isub|isubr|ld|ld1|ldcw|ldenv|ldl2e|ldl2t|ldlg2|ldln2|ldpi|ldz|mul|mulp|nclex|ndisi|neni|ninit|nop|nsave|nsetpm|nstcw|nstenv|nstsw|patan|prem|prem1|ptan|rndint|rstor|save|scale|sin|sincos|sqrt|st|stcw|stenv|stp|stsw|sub|subp|subr|subrp|tst|ucom|ucomp|ucompp|ucomi|ucomip|wait|xam|xch|xtract|yl2x|yl2xp1)|wait|fxsave|fxsave64|fxrstor|fxrstor64|ldmxcsr|stmxcsr)$";
        simd_mnem_re = "^(v(mov|add|sub|mul|div|xor|and|or|p|zero|broadcast|fm|cvt|cmp|comi|shuf|perm|blend|extract|insert|pack|unpack|test|mask|min|max|sqrt|rcp|rsqrt|round)|mova?ps|movu?ps|mova?pd|movu?pd|movss|movdqa|movdqu|pxor|por|pand|padd[a-z]*|psub[a-z]*|pmul[a-z]*|fxsave|fxsave64|fxrstor|fxrstor64|ldmxcsr|stmxcsr|xsave|xsave64|xrstor|xrstor64)$";
    }
    NF >= 3 && $1 ~ /^[[:space:]]*[0-9a-fA-F]+:/ {
        ins = $3;
        sub(/#.*$/, "", ins);
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", ins);
        if (ins == "") next;

        # Strip optional x86 instruction prefixes (lock/rep/repz/repnz/notrack/data16/rex*)
        mnem = "";
        ops = "";
        n = split(ins, tok, /[[:space:]]+/);
        idx = 1;
        while (idx <= n) {
            t = tolower(tok[idx]);
            if (t == "lock" || t == "rep" || t == "repz" || t == "repe" || t == "repnz" || t == "repne" || t == "notrack" || t == "data16" || t == "addr32" || t == "bnd" || t ~ /^rex(\.[a-z]+)?$/) {
                idx++;
                continue;
            }
            mnem = t;
            break;
        }
        if (mnem == "") next;

        # Reconstruct lowercase operand string after mnemonic
        if (idx < n) {
            ops = tolower(tok[idx + 1]);
            for (k = idx + 2; k <= n; k++) {
                ops = ops " " tolower(tok[k]);
            }
        }

        if (ops ~ /(^|[^a-z0-9_])[xyz]mm[0-9]+([^a-z0-9_]|$)/ || mnem ~ simd_mnem_re) {
            xmm++;
        }
        if (mnem ~ x87_re) {
            x87++;
        }
        if (mnem == "crc32") {
            crc32++;
        }
        if (mnem == "out" && ops ~ /^0xf4([[:space:]]*,|$)/) {
            out_f4++;
        }
        if (mnem == "mov" && ops ~ /^(dx|edx|rdx)[[:space:]]*,[[:space:]]*0xf4$/) {
            mov_f4++;
        }
    }
    END {
        printf "%d %d %d %d %d\n", xmm, x87, crc32, out_f4, mov_f4;
    }
    ' "${asm_file}"
}

# Built-in positive & negative unit test fixture proving the scanner actually catches disallowed opcodes.
run_scanner_selftest() {
    local clean_asm="${WORK_DIR}/selftest_clean.asm"
    local bad_xmm="${WORK_DIR}/selftest_xmm.asm"
    local bad_x87="${WORK_DIR}/selftest_x87.asm"
    local bad_crc="${WORK_DIR}/selftest_crc32.asm"
    local bad_f4="${WORK_DIR}/selftest_f4.asm"

    printf '0000000000400000 <xmm0_fstp_crc32_out_0xf4_symbol>:\n' >"${clean_asm}"
    printf '  400000:\t48 89 d8             \tmov    rax,rbx\n' >>"${clean_asm}"
    printf '  400003:\tf3 a5                \trep movs DWORD PTR es:[rdi],DWORD PTR ds:[rsi]\n' >>"${clean_asm}"
    printf '  400005:\t0f ae e8             \tlfence \n' >>"${clean_asm}"
    printf '  400008:\t0f 31                \trdtsc  \n' >>"${clean_asm}"
    printf '  40000a:\tc3                   \tret    \n' >>"${clean_asm}"

    printf '  400010:\t0f 28 c1             \tmovaps xmm0,xmm1\n' >"${bad_xmm}"
    printf '  400013:\tc5 fc 57 c0          \tvxorps ymm0,ymm0,ymm0\n' >>"${bad_xmm}"

    printf '  400020:\tdd 1c 24             \tfstp   QWORD PTR [rsp]\n' >"${bad_x87}"
    printf '  400023:\td9 ee                \tfldz   \n' >>"${bad_x87}"
    printf '  400025:\tde c1                \tfaddp  st(1),st\n' >>"${bad_x87}"
    printf '  400027:\tdb e3                \tfninit \n' >>"${bad_x87}"
    printf '  400029:\t9b db e2             \tfclex  \n' >>"${bad_x87}"

    printf '  400030:\tf2 0f 38 f1 c3       \tcrc32  eax,ebx\n' >"${bad_crc}"

    printf '  400040:\te7 f4                \tout    0xf4,eax\n' >"${bad_f4}"
    printf '  400042:\t66 ba f4 00          \tmov    dx,0xf4\n' >>"${bad_f4}"

    read -r c_xmm c_x87 c_crc c_out c_mov < <(scan_objdump_asm "${clean_asm}")
    if [[ "${c_xmm}" -ne 0 || "${c_x87}" -ne 0 || "${c_crc}" -ne 0 || "${c_out}" -ne 0 || "${c_mov}" -ne 0 ]]; then
        echo "FAIL [verify-iso]: scanner self-test false positive on clean fixture (${c_xmm} ${c_x87} ${c_crc} ${c_out} ${c_mov})" >&2
        exit 1
    fi

    read -r t_xmm _ _ _ _ < <(scan_objdump_asm "${bad_xmm}")
    if [[ "${t_xmm}" -ne 2 ]]; then
        echo "FAIL [verify-iso]: scanner self-test failed to detect XMM/AVX fixture (got xmm=${t_xmm}, expected 2)" >&2
        exit 1
    fi

    read -r _ t_x87 _ _ _ < <(scan_objdump_asm "${bad_x87}")
    if [[ "${t_x87}" -ne 5 ]]; then
        echo "FAIL [verify-iso]: scanner self-test failed to detect suffixed x87 fixture (got x87=${t_x87}, expected 5)" >&2
        exit 1
    fi

    read -r _ _ t_crc _ _ < <(scan_objdump_asm "${bad_crc}")
    if [[ "${t_crc}" -ne 1 ]]; then
        echo "FAIL [verify-iso]: scanner self-test failed to detect crc32 fixture (got crc32=${t_crc}, expected 1)" >&2
        exit 1
    fi

    read -r _ _ _ t_out t_mov < <(scan_objdump_asm "${bad_f4}")
    if [[ "${t_out}" -ne 1 || "${t_mov}" -ne 1 ]]; then
        echo "FAIL [verify-iso]: scanner self-test failed to detect 0xf4 fixture (got out_f4=${t_out} mov_f4=${t_mov}, expected 1 1)" >&2
        exit 1
    fi

    echo "PASS [verify-iso]: awk objdump scanner self-tests verified (clean=0, xmm=2/2, x87=5/5, crc32=1/1, f4=2/2)"
}

run_scanner_selftest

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

read -r K_XMM K_X87 K_CRC32 K_OUT_F4 K_MOV_F4 < <(scan_objdump_asm "${KDISASM}")
K_SMOKE=$(strings "${KERNEL_ELF}" | grep -Ec '\[SMOKE\]|qemu_exit' || true)

echo "INFO [verify-iso]: prod kernel ELF checks: xmm=${K_XMM} x87=${K_X87} crc32=${K_CRC32} out_f4=${K_OUT_F4} mov_f4=${K_MOV_F4} smoke=${K_SMOKE}"
if [[ "${K_XMM}" -ne 0 || "${K_X87}" -ne 0 || "${K_CRC32}" -ne 0 || "${K_OUT_F4}" -ne 0 || "${K_MOV_F4}" -ne 0 || "${K_SMOKE}" -ne 0 ]]; then
    echo "FAIL [verify-iso]: Production kernel ELF failed hygiene check!" >&2
    exit 1
fi
echo "PASS [verify-iso]: prod kernel ELF clean (xmm=0 x87=0 crc32=0 out_f4=0 mov_f4=0 smoke=0)"

# 2b. If smoke ISO exists, also verify smoke kernel ELF has zero XMM/x87/crc32 instructions
if [[ -f "${SMOKE_ISO_PATH}" ]]; then
    mkdir -p "${WORK_DIR}/smoke_boot"
    xorriso -osirrox on -indev "${SMOKE_ISO_PATH}" \
        -extract /boot/vexel-os "${WORK_DIR}/smoke_boot/vexel-os" >/dev/null 2>&1
    SDISASM="${WORK_DIR}/smoke-kernel.asm"
    objdump -d -M intel "${WORK_DIR}/smoke_boot/vexel-os" >"${SDISASM}"
    read -r S_XMM S_X87 S_CRC32 _ _ < <(scan_objdump_asm "${SDISASM}")
    echo "INFO [verify-iso]: smoke kernel ELF checks (${SMOKE_ISO_PATH}): xmm=${S_XMM} x87=${S_X87} crc32=${S_CRC32}"
    if [[ "${S_XMM}" -ne 0 || "${S_X87}" -ne 0 || "${S_CRC32}" -ne 0 ]]; then
        echo "FAIL [verify-iso]: Smoke kernel ELF failed XMM/x87/crc32 hygiene check!" >&2
        exit 1
    fi
    echo "PASS [verify-iso]: smoke kernel ELF clean (xmm=0 x87=0 crc32=0)"
fi

# 3. Verify all Ring 3 user ELFs inside /boot/initrd.tar
tar -xf "${WORK_DIR}/boot/initrd.tar" -C "${WORK_DIR}/initrd"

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
    read -r U_XMM U_X87 U_CRC32 _ _ < <(scan_objdump_asm "${UDISASM}")
    echo "INFO [verify-iso]: /bin/${elf_name}: xmm=${U_XMM} x87=${U_X87} crc32=${U_CRC32} static=ok W^X=ok"
    if [[ "${U_XMM}" -ne 0 || "${U_X87}" -ne 0 || "${U_CRC32}" -ne 0 ]]; then
        echo "FAIL [verify-iso]: /bin/${elf_name} contains disallowed FP/SIMD/CRC32 instructions!" >&2
        exit 1
    fi
    USER_COUNT=$((USER_COUNT + 1))
done

ISO_SHA256="$(sha256sum "${ISO_PATH}" | awk '{print $1}')"
ISO_SIZE="$(stat -c '%s' "${ISO_PATH}")"
echo "PASS [verify-iso]: All ${USER_COUNT} user ELFs clean (xmm=0 x87=0 crc32=0), BIOS+UEFI El Torito & /notices/ verified!"
echo "INFO [verify-iso]: ${ISO_PATH} size=${ISO_SIZE} bytes sha256=${ISO_SHA256}"
