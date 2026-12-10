#!/usr/bin/env bash
# Build the VexelOS Ring 3 static W^X ELF64 binary (`mini_pi`) and verify ELF/opcode hygiene.
# Works seamlessly both inside `vexelos-builder:latest` and directly from a Docker host.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
DOCKER_IMAGE="${DOCKER_IMAGE:-vexelos-builder:latest}"

# If cargo/rustc is unavailable on host, transparently re-exec inside vexelos-builder container.
if ! command -v cargo >/dev/null 2>&1 || ! command -v readelf >/dev/null 2>&1 || ! command -v objdump >/dev/null 2>&1; then
    if ! command -v docker >/dev/null 2>&1; then
        echo "ERROR: cargo/readelf/objdump not found and docker is unavailable" >&2
        exit 1
    fi
    exec docker run --rm \
        -u "$(id -u):$(id -g)" \
        -v "${REPO_ROOT}:/work" \
        -w /work \
        "${DOCKER_IMAGE}" \
        bash scripts/build-vexel-elf.sh "$@"
fi

cd "${REPO_ROOT}"

echo "==> [build-vexel-elf] Compiling crates/mini-pi-vexel (x86_64-unknown-none, static W^X)..."
CARGO_PROFILE_RELEASE_LTO="false" \
    RUSTFLAGS="-C relocation-model=static -C code-model=small -C link-arg=-z -C link-arg=max-page-size=0x1000" \
    CARGO_TARGET_DIR="target/vexel" \
    cargo build \
        --manifest-path crates/mini-pi-vexel/Cargo.toml \
        --release \
        --target x86_64-unknown-none

ELF_PATH="target/vexel/x86_64-unknown-none/release/mini_pi"
if [[ ! -f "${ELF_PATH}" ]]; then
    echo "FAIL [build-vexel-elf]: Expected ELF not found at ${ELF_PATH}" >&2
    exit 1
fi

echo "==> [build-vexel-elf] Verifying ELF header, static layout, and strict W^X segments..."
ELF_HDR="$(readelf -hW "${ELF_PATH}")"
ELF_PHDRS="$(readelf -lW "${ELF_PATH}")"

if ! echo "${ELF_HDR}" | grep -Eq 'Type:[[:space:]]+EXEC'; then
    echo "FAIL [build-vexel-elf]: Expected ET_EXEC static ELF" >&2
    echo "${ELF_HDR}" >&2
    exit 1
fi

if echo "${ELF_PHDRS}" | grep -Eq '\b(INTERP|DYNAMIC)\b'; then
    echo "FAIL [build-vexel-elf]: Disallowed INTERP/DYNAMIC segment detected" >&2
    echo "${ELF_PHDRS}" >&2
    exit 1
fi

if echo "${ELF_PHDRS}" | grep -E 'LOAD' | grep -Eq 'RWE'; then
    echo "FAIL [build-vexel-elf]: W^X violation (RWE PT_LOAD segment)" >&2
    echo "${ELF_PHDRS}" >&2
    exit 1
fi

echo "==> [build-vexel-elf] Auditing disassembly for zero FP/SIMD/CRC32 instructions..."
DISASM_TMP="$(mktemp /tmp/mini-pi-disasm.XXXXXX)"
trap 'rm -f "${DISASM_TMP}"' EXIT
objdump -d -M intel "${ELF_PATH}" > "${DISASM_TMP}"

read -r XMM_CNT X87_CNT CRC32_CNT < <(
    awk -F'\t' '
    BEGIN {
        xmm = 0; x87 = 0; crc32 = 0;
        x87_re = "^(f[a-z0-9]+|wait|fxsave|fxsave64|fxrstor|fxrstor64|ldmxcsr|stmxcsr|emms)$";
        simd_mnem_re = "^(v(zeroupper|zeroall|mov[a-z0-9]*|add[a-z0-9]*|sub[a-z0-9]*|mul[a-z0-9]*|div[a-z0-9]*|xor[a-z0-9]*|and[a-z0-9]*|or[a-z0-9]*|p[a-z0-9]+|broadcast[a-z0-9]*|fm[a-z0-9]*|cvt[a-z0-9]*|cmp[a-z0-9]*|comi[a-z0-9]*|shuf[a-z0-9]*|perm[a-z0-9]*|blend[a-z0-9]*|extract[a-z0-9]*|insert[a-z0-9]*|pack[a-z0-9]*|unpack[a-z0-9]*|test[a-z0-9]*|mask[a-z0-9]*|min[a-z0-9]*|max[a-z0-9]*|sqrt[a-z0-9]*|rcp[a-z0-9]*|rsqrt[a-z0-9]*|round[a-z0-9]*)|mova?ps|movu?ps|mova?pd|movu?pd|movss|movdqa|movdqu|pxor|por|pand|padd[a-z0-9]*|psub[a-z0-9]*|pmul[a-z0-9]*|fxsave|fxsave64|fxrstor|fxrstor64|ldmxcsr|stmxcsr|xsave|xsave64|xsaveopt|xsaveopt64|xsavec|xsavec64|xsaves|xsaves64|xrstor|xrstor64|xrstors|xrstors64|emms|femms)$";
    }
    NF >= 3 && $1 ~ /^[[:space:]]*[0-9a-fA-F]+:/ {
        ins = $3;
        sub(/#.*$/, "", ins);
        gsub(/\([^)]*only[^)]*\)/, " ", ins);
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", ins);
        if (ins == "") next;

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
            sub(/\(.*/, "", t);
            mnem = t;
            break;
        }
        if (mnem == "") next;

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
    }
    END {
        printf "%d %d %d\n", xmm, x87, crc32;
    }
    ' "${DISASM_TMP}"
)

ELF_SIZE="$(stat -c '%s' "${ELF_PATH}")"
ELF_SHA256="$(sha256sum "${ELF_PATH}" | awk '{print $1}')"
ENTRY_ADDR="$(echo "${ELF_HDR}" | awk '/Entry point address:/ {print $4}')"

echo "INFO [build-vexel-elf]: ${ELF_PATH}"
echo "INFO [build-vexel-elf]: type=ET_EXEC entry=${ENTRY_ADDR} size=${ELF_SIZE} bytes sha256=${ELF_SHA256}"
echo "INFO [build-vexel-elf]: xmm=${XMM_CNT} x87=${X87_CNT} crc32=${CRC32_CNT} static=ok W^X=ok"

if [[ "${XMM_CNT}" -ne 0 || "${X87_CNT}" -ne 0 || "${CRC32_CNT}" -ne 0 ]]; then
    echo "FAIL [build-vexel-elf]: Disallowed FP/SIMD/CRC32 instructions detected!" >&2
    exit 1
fi

echo "PASS [build-vexel-elf]: mini_pi static W^X ELF64 verified clean!"
