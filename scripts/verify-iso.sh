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
    chmod -R u+w "${WORK_DIR}" 2>/dev/null || true
    rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

# Parse `objdump -d -M intel` disassembly strictly via tab-delimited columns (`-F'\t'`),
# inspecting ONLY instruction lines (`NF >= 3 && $1 ~ /^[[:space:]]*[0-9a-fA-F]+:/`) and
# extracting the first mnemonic token + operands from `$3` (eliminating false matches in
# symbol names/hex bytes, stripping parenthetical suffixes such as `(287 only)`, and
# avoiding single-quoted `grep -E '\t'` bugs).
# Outputs six space-separated integers: `xmm x87 crc32 out_f4 in_f4 mov_f4`.
scan_objdump_asm() {
    local asm_file="$1"
    awk -F'\t' '
    BEGIN {
        xmm = 0; x87 = 0; crc32 = 0; out_f4 = 0; in_f4 = 0; mov_f4 = 0;
        cur_sym = "";
        # Every x86-64 mnemonic beginning with "f" is x87/FP/3DNow! (after stripping x86 segment/lock/rep/rex prefixes),
        # plus explicit x87/SSE control mnemonics (wait, fxsave*, fxrstor*, ldmxcsr, stmxcsr, emms).
        x87_re = "^(f[a-z0-9]+|wait|fxsave|fxsave64|fxrstor|fxrstor64|ldmxcsr|stmxcsr|emms)$";
        # AVX/SSE/MMX mnemonics including zero-operand AVX vector instructions (vzeroupper, vzeroall)
        # while avoiding false positives on integer string instruction `movsd`.
        simd_mnem_re = "^(v(zeroupper|zeroall|mov[a-z0-9]*|add[a-z0-9]*|sub[a-z0-9]*|mul[a-z0-9]*|div[a-z0-9]*|xor[a-z0-9]*|and[a-z0-9]*|or[a-z0-9]*|p[a-z0-9]+|broadcast[a-z0-9]*|fm[a-z0-9]*|cvt[a-z0-9]*|cmp[a-z0-9]*|comi[a-z0-9]*|shuf[a-z0-9]*|perm[a-z0-9]*|blend[a-z0-9]*|extract[a-z0-9]*|insert[a-z0-9]*|pack[a-z0-9]*|unpack[a-z0-9]*|test[a-z0-9]*|mask[a-z0-9]*|min[a-z0-9]*|max[a-z0-9]*|sqrt[a-z0-9]*|rcp[a-z0-9]*|rsqrt[a-z0-9]*|round[a-z0-9]*)|mova?ps|movu?ps|mova?pd|movu?pd|movss|movdqa|movdqu|pxor|por|pand|padd[a-z0-9]*|psub[a-z0-9]*|pmul[a-z0-9]*|fxsave|fxsave64|fxrstor|fxrstor64|ldmxcsr|stmxcsr|xsave|xsave64|xsaveopt|xsaveopt64|xsavec|xsavec64|xsaves|xsaves64|xrstor|xrstor64|xrstors|xrstors64|emms|femms)$";
    }
    NF == 1 && $1 ~ /^[0-9a-fA-F]+[[:space:]]+<[^>]+>:/ {
        cur_sym = $1;
        sub(/^[0-9a-fA-F]+[[:space:]]+</, "", cur_sym);
        sub(/>:.*$/, "", cur_sym);
        next;
    }
    NF >= 3 && $1 ~ /^[[:space:]]*[0-9a-fA-F]+:/ {
        ins = $3;
        sub(/#.*$/, "", ins);
        # Strip parenthetical objdump annotations like "(287 only)" without stripping register operands like "st(1)"
        gsub(/\([^)]*only[^)]*\)/, " ", ins);
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", ins);
        if (ins == "") next;

        # Strip optional x86 instruction prefixes (lock/rep/repz/repnz/notrack/data16/addr32/bnd/segment overrides/rex*)
        mnem = "";
        ops = "";
        n = split(ins, tok, /[[:space:]]+/);
        idx = 1;
        while (idx <= n) {
            t = tolower(tok[idx]);
            if (t == "lock" || t == "rep" || t == "repz" || t == "repe" || t == "repnz" || t == "repne" || t == "notrack" || t == "data16" || t == "addr32" || t == "bnd" || t == "cs" || t == "ds" || t == "es" || t == "fs" || t == "gs" || t == "ss" || t ~ /^rex(\.[a-z]+)?$/) {
                idx++;
                continue;
            }
            # Strip any remaining parenthetical suffix directly attached to a mnemonic token
            sub(/\(.*/, "", t);
            mnem = t;
            break;
        }
        if (mnem == "") next;

        # Allowlist ONLY the two dedicated per-task Linux Ring 3 FPU context-switch stubs for fxsave64/fxrstor64.
        if ((cur_sym == "vexel_fpu_fxsave64" && (mnem == "fxsave64" || mnem == "fxsave")) ||
            (cur_sym == "vexel_fpu_fxrstor64" && (mnem == "fxrstor64" || mnem == "fxrstor"))) {
            next;
        }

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
        if (mnem == "out" && ops ~ /(^|[,[:space:]])0xf4($|[,[:space:]])/) {
            out_f4++;
        }
        if (mnem == "in" && ops ~ /(^|[,[:space:]])0xf4($|[,[:space:]])/) {
            in_f4++;
        }
        if (mnem == "mov" && ops ~ /^dx[[:space:]]*,[[:space:]]*0xf4$/) {
            mov_f4++;
        }
    }
    END {
        printf "%d %d %d %d %d %d\n", xmm, x87, crc32, out_f4, in_f4, mov_f4;
    }
    ' "${asm_file}"
}

# Verify no PT_LOAD is W+X and no executable segment shares a 4 KiB page with
# a writable segment. The caller passes a cached `readelf -lW` listing.
verify_elf_wx() {
    local phdrs="$1"
    local label="$2"

    if ! printf '%s\n' "${phdrs}" | awk '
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
        echo "FAIL [verify-iso]: ${label} violates W^X (segment or shared 4 KiB page)" >&2
        return 1
    fi
}

# Built-in positive & negative unit test fixture proving the scanner actually catches disallowed opcodes.
run_scanner_selftest() {
    local clean_asm="${WORK_DIR}/selftest_clean.asm"
    local bad_xmm="${WORK_DIR}/selftest_xmm.asm"
    local bad_x87="${WORK_DIR}/selftest_x87.asm"
    local bad_crc="${WORK_DIR}/selftest_crc32.asm"
    local bad_f4="${WORK_DIR}/selftest_f4.asm"

    printf '0000000000400000 <xmm0_fstp_crc32_out_0xf4_vzeroupper_symbol>:\n' >"${clean_asm}"
    printf '  400000:\t48 89 d8             \tmov    rax,rbx\n' >>"${clean_asm}"
    printf '  400003:\tf3 a5                \trep movs DWORD PTR es:[rdi],DWORD PTR ds:[rsi]\n' >>"${clean_asm}"
    printf '  400005:\t64 90                \tfs nop \n' >>"${clean_asm}"
    printf '  400007:\t65 48 8b 04 25 00 00 \tgs mov rax,QWORD PTR gs:0x0\n' >>"${clean_asm}"
    printf '  40000e:\t0f ae e8             \tlfence \n' >>"${clean_asm}"
    printf '  400011:\t0f 31                \trdtsc  \n' >>"${clean_asm}"
    printf '  400013:\tb2 f4                \tmov    dl,0xf4\n' >>"${clean_asm}"
    printf '  400015:\tba f4 00 00 00       \tmov    edx,0xf4\n' >>"${clean_asm}"
    printf '  40001a:\t48 c7 c2 f4 00 00 00 \tmov    rdx,0xf4\n' >>"${clean_asm}"
    printf '  400021:\tc3                   \tret    \n' >>"${clean_asm}"
    printf '0000000000400030 <vexel_fpu_fxsave64>:\n' >>"${clean_asm}"
    printf '  400030:\t48 0f ae 07          \tfxsave64 [rdi]\n' >>"${clean_asm}"
    printf '  400034:\tc3                   \tret    \n' >>"${clean_asm}"
    printf '0000000000400040 <vexel_fpu_fxrstor64>:\n' >>"${clean_asm}"
    printf '  400040:\t48 0f ae 0f          \tfxrstor64 [rdi]\n' >>"${clean_asm}"
    printf '  400044:\tc3                   \tret    \n' >>"${clean_asm}"

    printf '0000000000400010 <regular_kernel_fn>:\n' >"${bad_xmm}"
    printf '  400010:\t0f 28 c1             \tmovaps xmm0,xmm1\n' >>"${bad_xmm}"
    printf '  400013:\tc5 fc 57 c0          \tvxorps ymm0,ymm0,ymm0\n' >>"${bad_xmm}"
    printf '  400017:\tc5 f8 77             \tvzeroupper \n' >>"${bad_xmm}"
    printf '  40001a:\tc5 fc 77             \tvzeroall \n' >>"${bad_xmm}"
    printf '  40001d:\t48 0f ae 07          \tfxsave64 [rdi]\n' >>"${bad_xmm}"

    printf '  400020:\tdd 1c 24             \tfstp   QWORD PTR [rsp]\n' >"${bad_x87}"
    printf '  400023:\td9 ee                \tfldz   \n' >>"${bad_x87}"
    printf '  400025:\tde c1                \tfaddp  st(1),st\n' >>"${bad_x87}"
    printf '  400027:\tdb e3                \tfninit \n' >>"${bad_x87}"
    printf '  400029:\t9b db e2             \tfclex  \n' >>"${bad_x87}"
    printf '  40002c:\tdb e5                \tfrstpm(287 only)\n' >>"${bad_x87}"
    printf '  40002e:\tdb e4                \tfnsetpm(287 only)\n' >>"${bad_x87}"

    printf '  400030:\tf2 0f 38 f1 c3       \tcrc32  eax,ebx\n' >"${bad_crc}"

    printf '  400040:\te7 f4                \tout    0xf4,eax\n' >"${bad_f4}"
    printf '  400042:\te4 f4                \tin     al,0xf4\n' >>"${bad_f4}"
    printf '  400044:\t66 ba f4 00          \tmov    dx,0xf4\n' >>"${bad_f4}"

    read -r c_xmm c_x87 c_crc c_out c_in c_mov < <(scan_objdump_asm "${clean_asm}")
    if [[ "${c_xmm}" -ne 0 || "${c_x87}" -ne 0 || "${c_crc}" -ne 0 || "${c_out}" -ne 0 || "${c_in}" -ne 0 || "${c_mov}" -ne 0 ]]; then
        echo "FAIL [verify-iso]: scanner self-test false positive on clean fixture (${c_xmm} ${c_x87} ${c_crc} ${c_out} ${c_in} ${c_mov})" >&2
        exit 1
    fi

    read -r t_xmm _ _ _ _ _ < <(scan_objdump_asm "${bad_xmm}")
    if [[ "${t_xmm}" -ne 5 ]]; then
        echo "FAIL [verify-iso]: scanner self-test failed to detect XMM/AVX/vzeroupper/non-stub-fxsave64 fixture (got xmm=${t_xmm}, expected 5)" >&2
        exit 1
    fi

    read -r _ t_x87 _ _ _ _ < <(scan_objdump_asm "${bad_x87}")
    if [[ "${t_x87}" -ne 7 ]]; then
        echo "FAIL [verify-iso]: scanner self-test failed to detect x87 + frstpm/fnsetpm(287 only) fixture (got x87=${t_x87}, expected 7)" >&2
        exit 1
    fi

    read -r _ _ t_crc _ _ _ < <(scan_objdump_asm "${bad_crc}")
    if [[ "${t_crc}" -ne 1 ]]; then
        echo "FAIL [verify-iso]: scanner self-test failed to detect crc32 fixture (got crc32=${t_crc}, expected 1)" >&2
        exit 1
    fi

    read -r _ _ _ t_out t_in t_mov < <(scan_objdump_asm "${bad_f4}")
    if [[ "${t_out}" -ne 1 || "${t_in}" -ne 1 || "${t_mov}" -ne 1 ]]; then
        echo "FAIL [verify-iso]: scanner self-test failed to detect 0xf4 fixture (got out_f4=${t_out} in_f4=${t_in} mov_f4=${t_mov}, expected 1 1 1)" >&2
        exit 1
    fi

    echo "PASS [verify-iso]: awk objdump scanner self-tests verified (clean[incl. fs nop/gs mov/mov dl,edx,rdx 0xf4]=0, xmm/avx+vzeroupper=4/4, x87+frstpm/fnsetpm(287 only)=7/7, crc32=1/1, f4(out+in+mov dx)=3/3)"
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
for pair in \
    "LICENSE:LICENSE" \
    "LICENSE-DOCS.md:docs/LICENSE-DOCS.md" \
    "THIRD_PARTY.md:docs/THIRD_PARTY.md" \
    "TCC-COPYING.txt:/opt/tcc-musl/share/licenses/tcc/COPYING"; do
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
echo "PASS [verify-iso]: /notices/ (LICENSE, LICENSE-DOCS.md, THIRD_PARTY.md, TCC-COPYING.txt) intact"

# 2. Verify production kernel ELF opcode & smoke-marker hygiene
KERNEL_ELF="${WORK_DIR}/boot/vexel-os"
KDISASM="${WORK_DIR}/kernel.asm"
objdump -d -M intel "${KERNEL_ELF}" >"${KDISASM}"

read -r K_XMM K_X87 K_CRC32 K_OUT_F4 K_IN_F4 K_MOV_F4 < <(scan_objdump_asm "${KDISASM}")
K_SMOKE=$(strings "${KERNEL_ELF}" | grep -Ec '\[SMOKE\]|qemu_exit' || true)

echo "INFO [verify-iso]: prod kernel ELF checks: xmm=${K_XMM} x87=${K_X87} crc32=${K_CRC32} out_f4=${K_OUT_F4} in_f4=${K_IN_F4} mov_f4=${K_MOV_F4} smoke=${K_SMOKE}"
if [[ "${K_XMM}" -ne 0 || "${K_X87}" -ne 0 || "${K_CRC32}" -ne 0 || "${K_OUT_F4}" -ne 0 || "${K_IN_F4}" -ne 0 || "${K_MOV_F4}" -ne 0 || "${K_SMOKE}" -ne 0 ]]; then
    echo "FAIL [verify-iso]: Production kernel ELF failed hygiene check!" >&2
    exit 1
fi
echo "PASS [verify-iso]: prod kernel ELF clean (xmm=0 x87=0 crc32=0 out_f4=0 in_f4=0 mov_f4=0 smoke=0)"

# 2b. If smoke ISO exists, also verify smoke kernel ELF has zero XMM/x87/crc32 instructions
if [[ -f "${SMOKE_ISO_PATH}" ]]; then
    mkdir -p "${WORK_DIR}/smoke_boot"
    xorriso -osirrox on -indev "${SMOKE_ISO_PATH}" \
        -extract /boot/vexel-os "${WORK_DIR}/smoke_boot/vexel-os" >/dev/null 2>&1
    SDISASM="${WORK_DIR}/smoke-kernel.asm"
    objdump -d -M intel "${WORK_DIR}/smoke_boot/vexel-os" >"${SDISASM}"
    read -r S_XMM S_X87 S_CRC32 _ _ _ < <(scan_objdump_asm "${SDISASM}")
    echo "INFO [verify-iso]: smoke kernel ELF checks (${SMOKE_ISO_PATH}): xmm=${S_XMM} x87=${S_X87} crc32=${S_CRC32}"
    if [[ "${S_XMM}" -ne 0 || "${S_X87}" -ne 0 || "${S_CRC32}" -ne 0 ]]; then
        echo "FAIL [verify-iso]: Smoke kernel ELF failed XMM/x87/crc32 hygiene check!" >&2
        exit 1
    fi
    echo "PASS [verify-iso]: smoke kernel ELF clean (xmm=0 x87=0 crc32=0)"
fi

# 3. Verify all Ring 3 user ELFs inside /boot/initrd.tar
tar -xf "${WORK_DIR}/boot/initrd.tar" -C "${WORK_DIR}/initrd"

if find "${WORK_DIR}/initrd" -iname '*busybox*' | grep -q .; then
    echo "FAIL [verify-iso]: Production MIT ISO must NOT contain GPLv2 busybox!" >&2
    exit 1
fi

# M4 native Coding Agent toolchain: static-musl tcc/harness plus read-only musl
# headers, crt objects, archives, shared runtime, and interpreter.
for m4_tool in tcc cr_agent_harness; do
    M4_ELF="${WORK_DIR}/initrd/usr/bin/${m4_tool}"
    if [[ ! -s "${M4_ELF}" ]]; then
        echo "FAIL [verify-iso]: Missing /usr/bin/${m4_tool} in M4 InitRD" >&2
        exit 1
    fi
    if ! readelf -hW "${M4_ELF}" | grep -Eq 'Type:[[:space:]]+EXEC'; then
        echo "FAIL [verify-iso]: /usr/bin/${m4_tool} is not static ET_EXEC" >&2
        exit 1
    fi
    M4_PHDRS="$(readelf -lW "${M4_ELF}")"
    if echo "${M4_PHDRS}" | grep -Eq '\b(INTERP|DYNAMIC)\b'; then
        echo "FAIL [verify-iso]: /usr/bin/${m4_tool} unexpectedly has INTERP/DYNAMIC" >&2
        exit 1
    fi
    if ! verify_elf_wx "${M4_PHDRS}" "/usr/bin/${m4_tool}"; then
        exit 1
    fi
    echo "INFO [verify-iso]: /usr/bin/${m4_tool}: type=ET_EXEC static=ok W^X=ok"
done
for m4_runtime in \
    usr/include/stdio.h \
    usr/include/stdint.h \
    usr/lib/crt1.o \
    usr/lib/crti.o \
    usr/lib/crtn.o \
    usr/lib/libc.a \
    usr/lib/libc.so \
    usr/lib/tcc/libtcc1.a \
    usr/lib/tcc/include/stdarg.h \
    lib/ld-musl-x86_64.so.1 \
    etc/ld-musl-x86_64.path; do
    if [[ ! -s "${WORK_DIR}/initrd/${m4_runtime}" ]]; then
        echo "FAIL [verify-iso]: Missing M4 read-only runtime /${m4_runtime}" >&2
        exit 1
    fi
done
WRITABLE_M4_INCLUDE="$(find "${WORK_DIR}/initrd/usr/include" -perm /0222 -print -quit)"
if [[ -n "${WRITABLE_M4_INCLUDE}" ]]; then
    echo "FAIL [verify-iso]: writable M4 musl header artifact: ${WRITABLE_M4_INCLUDE}" >&2
    exit 1
fi
M4_TCC_VV="$("${WORK_DIR}/initrd/usr/bin/tcc" -vv 2>&1)"
for tcc_path in \
    "  /usr/include" \
    "  /usr/lib" \
    "  /usr/lib/tcc/libtcc1.a" \
    "  /lib/ld-musl-x86_64.so.1"; do
    if [[ "${M4_TCC_VV}" != *"${tcc_path}"* ]]; then
        echo "FAIL [verify-iso]: /usr/bin/tcc is missing configured search path ${tcc_path}" >&2
        exit 1
    fi
done
echo "PASS [verify-iso]: M4 static-musl tcc/harness W^X + read-only musl headers/crt/libc verified"

EXPECTED_ELFS=(hello.elf bench_syscall.elf bench_concurrent.elf agent_demo.elf net_demo.elf swarm_demo.elf mmap_demo.elf contract_demo.elf sh.elf vexel_brokerd.elf)
ACTUAL_ELF_COUNT="$(find "${WORK_DIR}/initrd/bin" -maxdepth 1 -type f -name '*.elf' | wc -l | tr -d '[:space:]')"
if [[ "${ACTUAL_ELF_COUNT}" -ne "${#EXPECTED_ELFS[@]}" ]]; then
    echo "FAIL [verify-iso]: Expected exactly ${#EXPECTED_ELFS[@]} user ELFs in /bin/, found ${ACTUAL_ELF_COUNT}" >&2
    ls -la "${WORK_DIR}/initrd/bin" >&2
    exit 1
fi

USER_COUNT=0
for elf_name in "${EXPECTED_ELFS[@]}"; do
    USER_ELF="${WORK_DIR}/initrd/bin/${elf_name}"
    if [[ ! -f "${USER_ELF}" ]]; then
        echo "FAIL [verify-iso]: Missing /bin/${elf_name} inside initrd.tar" >&2
        exit 1
    fi
    EHDR="$(readelf -hW "${USER_ELF}")"
    if ! echo "${EHDR}" | grep -Eq 'Type:[[:space:]]+EXEC'; then
        echo "FAIL [verify-iso]: /bin/${elf_name} is not static ET_EXEC" >&2
        exit 1
    fi
    PHDRS="$(readelf -lW "${USER_ELF}")"
    if echo "${PHDRS}" | grep -Eq '\b(INTERP|DYNAMIC)\b'; then
        echo "FAIL [verify-iso]: /bin/${elf_name} contains disallowed INTERP/DYNAMIC segment" >&2
        exit 1
    fi
    if ! readelf -nW "${USER_ELF}" | grep -q "VexelOS"; then
        echo "FAIL [verify-iso]: /bin/${elf_name} is missing native VexelOS PT_NOTE" >&2
        exit 1
    fi
    if ! verify_elf_wx "${PHDRS}" "/bin/${elf_name}"; then
        exit 1
    fi
    UDISASM="${WORK_DIR}/${elf_name}.asm"
    objdump -d -M intel "${USER_ELF}" >"${UDISASM}"
    read -r U_XMM U_X87 U_CRC32 _ _ _ < <(scan_objdump_asm "${UDISASM}")
    echo "INFO [verify-iso]: /bin/${elf_name}: type=ET_EXEC xmm=${U_XMM} x87=${U_X87} crc32=${U_CRC32} static=ok W^X=ok"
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
