#!/usr/bin/env bash
# Dual-architecture (x86_64 + riscv64imac) static ELF hygiene & real-guest QEMU
# verification for external MIT suckless sbase 0.1 cmp.c on unmodified VexelOS.
set -euo pipefail

export LC_ALL=C

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
BUILD_DIR="${BUILD_DIR:-/tmp/vexel-ext-c-build}"
DOCKER_IMAGE="${DOCKER_IMAGE:-vexelos-builder:latest}"
ISO_X86="${ISO_X86:-${REPO_ROOT}/build/vexel-os.iso}"
ISO_RV64="${ISO_RV64:-${REPO_ROOT}/build/vexel-os-riscv64.iso}"
STATIC_ONLY=0
RUN_X86=1
RUN_RV64=1

while [[ $# -gt 0 ]]; do
    case "$1" in
        --static-only)
            STATIC_ONLY=1
            shift
            ;;
        --x86-only)
            RUN_X86=1
            RUN_RV64=0
            shift
            ;;
        --rv64-only)
            RUN_X86=0
            RUN_RV64=1
            shift
            ;;
        *)
            echo "Usage: $0 [--static-only|--x86-only|--rv64-only]" >&2
            exit 2
            ;;
    esac
done

# ---------------------------------------------------------------------------
# 1. Build requested architecture(s) into BUILD_DIR (/tmp/vexel-ext-c-build by default)
# ---------------------------------------------------------------------------
MAKE_TARGETS=()
if [[ "${RUN_X86}" -eq 1 ]]; then
    MAKE_TARGETS+=("x86_64")
fi
if [[ "${RUN_RV64}" -eq 1 ]]; then
    MAKE_TARGETS+=("riscv64")
fi
make -C "${SCRIPT_DIR}" BUILD_DIR="${BUILD_DIR}" "${MAKE_TARGETS[@]}"

# ---------------------------------------------------------------------------
# 2. Static ELF64 gate: ET_EXEC, no INTERP/DYNAMIC, strict W^X, 0 FP/SIMD/V
# ---------------------------------------------------------------------------
WORK_DIR="$(mktemp -d /tmp/vexel-ext-c-test.XXXXXX)"
cleanup() {
    rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

check_elf_wx_and_static() {
    local elf="$1"
    local expected_machine="$2"

    local ehdr phdrs
    ehdr="$(readelf -hW "${elf}")"
    phdrs="$(readelf -lW "${elf}")"

    if ! grep -Eq 'Class:[[:space:]]+ELF64' <<<"${ehdr}"; then
        echo "FAIL [static]: ${elf} is not ELF64" >&2
        exit 1
    fi
    if ! grep -Eq 'Type:[[:space:]]+EXEC' <<<"${ehdr}"; then
        echo "FAIL [static]: ${elf} is not static ET_EXEC" >&2
        exit 1
    fi
    if ! grep -Fq "${expected_machine}" <<<"${ehdr}"; then
        echo "FAIL [static]: ${elf} machine mismatch (expected ${expected_machine})" >&2
        exit 1
    fi
    if grep -Eq '\b(INTERP|DYNAMIC)\b' <<<"${phdrs}"; then
        echo "FAIL [static]: ${elf} contains disallowed INTERP/DYNAMIC segment" >&2
        exit 1
    fi

    awk '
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
            for (k = 7; k < NF; k++) flg = flg $k;
            has_w = (index(flg, "W") > 0) ? 1 : 0;
            has_e = (index(flg, "E") > 0) ? 1 : 0;
            if (has_w && has_e) {
                printf "FAIL [static]: W^X segment violation flags=%s vaddr=%s\n", flg, $3 > "/dev/stderr";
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
                printf "FAIL [static]: no PT_LOAD segments\n" > "/dev/stderr";
                exit 1;
            }
            for (i = 1; i <= idx; i++) {
                for (j = i + 1; j <= idx; j++) {
                    if ((sw[i] && se[j]) || (se[i] && sw[j])) {
                        if (sp[i] <= ep[j] && sp[j] <= ep[i]) {
                            printf "FAIL [static]: W^X 4 KiB page overlap between PT_LOAD %d and %d\n", i, j > "/dev/stderr";
                            bad = 1;
                        }
                    }
                }
            }
            if (bad) exit 1;
        }
    ' <<<"${phdrs}"
}

scan_x86_objdump() {
    local asm_file="$1"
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
        mnem = ""; ops = "";
        n = split(ins, tok, /[[:space:]]+/);
        idx = 1;
        while (idx <= n) {
            t = tolower(tok[idx]);
            if (t == "lock" || t == "rep" || t == "repz" || t == "repe" || t == "repnz" || t == "repne" || t == "notrack" || t == "data16" || t == "addr32" || t == "bnd" || t == "cs" || t == "ds" || t == "es" || t == "fs" || t == "gs" || t == "ss" || t ~ /^rex(\.[a-z]+)?$/) {
                idx++; continue;
            }
            sub(/\(.*/, "", t);
            mnem = t; break;
        }
        if (mnem == "") next;
        if (idx < n) {
            ops = tolower(tok[idx + 1]);
            for (k = idx + 2; k <= n; k++) ops = ops " " tolower(tok[k]);
        }
        if (ops ~ /(^|[^a-z0-9_])[xyz]mm[0-9]+([^a-z0-9_]|$)/ || mnem ~ simd_mnem_re) xmm++;
        if (mnem ~ x87_re) x87++;
        if (mnem == "crc32") crc32++;
    }
    END { printf "%d %d %d\n", xmm, x87, crc32; }
    ' "${asm_file}"
}

scan_rv64_objdump() {
    local asm_file="$1"
    awk -F'\t' '
    BEGIN {
        fp = 0; vec = 0;
        fp_mnem_re = "^(c\\.)?f(add|sub|mul|div|sqrt|min|max|madd|msub|nmadd|nmsub|sgnj|cvt|mv|eq|lt|le|class|lw|ld|lq|sw|sd|sq|rflags|sflags|rrm|srm|rcsr|scsr)";
        vec_mnem_re = "^v(set|le|se|lse|sse|lxei|sxei|add|sub|mul|div|rem|and|or|xor|sll|srl|sra|min|max|madd|msub|merge|mv|slide|rgather|compress|red|popc|first|iota|id|f)";
    }
    NF >= 3 && $1 ~ /^[[:space:]]*[0-9a-fA-F]+:/ {
        mnem = tolower($3);
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", mnem);
        ops = (NF >= 4) ? tolower($4) : "";
        sub(/#.*$/, "", ops);
        if (mnem ~ fp_mnem_re || ops ~ /(^|[^a-z0-9_])(f[ast][0-9]+|f[0-9]+|fcsr|fflags|frm)([^a-z0-9_]|$)/) fp++;
        if (mnem ~ vec_mnem_re || ops ~ /(^|[^a-z0-9_])v([0-9]|[12][0-9]|3[01])([^a-z0-9_]|$)/) vec++;
    }
    END { printf "%d %d\n", fp, vec; }
    ' "${asm_file}"
}

if [[ "${RUN_X86}" -eq 1 ]]; then
    echo "==> [static] Checking x86_64 ELFs (ET_EXEC, W^X, 0 XMM/x87/CRC32)..."
    for name in cmp-x86_64.elf domain_runner-x86_64.elf; do
        elf="${BUILD_DIR}/${name}"
        check_elf_wx_and_static "${elf}" "Advanced Micro Devices X86-64"
        objdump -d -M intel "${elf}" >"${WORK_DIR}/${name}.asm"
        read -r xmm x87 crc < <(scan_x86_objdump "${WORK_DIR}/${name}.asm")
        sz="$(stat -c '%s' "${elf}")"
        echo "PASS [static] ${name}: size=${sz}B ET_EXEC EM_X86_64 W^X=ok xmm=${xmm} x87=${x87} crc32=${crc}"
        if [[ "${xmm}" -ne 0 || "${x87}" -ne 0 || "${crc}" -ne 0 ]]; then
            echo "FAIL [static]: ${name} contains disallowed FP/SIMD/CRC32 instructions!" >&2
            exit 1
        fi
    done
fi

if [[ "${RUN_RV64}" -eq 1 ]]; then
    OBJDUMP_RV64=""
    for cand in riscv64-elf-objdump riscv64-unknown-elf-objdump riscv64-linux-gnu-objdump; do
        if command -v "${cand}" >/dev/null 2>&1; then
            OBJDUMP_RV64="${cand}"
            break
        fi
    done
    if [[ -z "${OBJDUMP_RV64}" ]]; then
        echo "FAIL [static]: no riscv64 objdump found (tried riscv64-elf / riscv64-unknown-elf / riscv64-linux-gnu)" >&2
        exit 1
    fi

    echo "==> [static] Checking riscv64imac ELFs (ET_EXEC, W^X, 0 FP/V)..."
    for name in cmp-riscv64.elf domain_runner-riscv64.elf; do
        elf="${BUILD_DIR}/${name}"
        check_elf_wx_and_static "${elf}" "RISC-V"
        "${OBJDUMP_RV64}" -d "${elf}" >"${WORK_DIR}/${name}.asm"
        read -r fp vec < <(scan_rv64_objdump "${WORK_DIR}/${name}.asm")
        sz="$(stat -c '%s' "${elf}")"
        echo "PASS [static] ${name}: size=${sz}B ET_EXEC EM_RISCV W^X=ok fp=${fp} vec=${vec}"
        if [[ "${fp}" -ne 0 || "${vec}" -ne 0 ]]; then
            echo "FAIL [static]: ${name} contains disallowed FP/Vector instructions!" >&2
            exit 1
        fi
    done
fi

if [[ "${STATIC_ONLY}" -eq 1 ]]; then
    echo "PASS: Static ELF hygiene checks passed for requested C binaries."
    exit 0
fi

# ---------------------------------------------------------------------------
# 3. Verify requested unmodified VexelOS ISO(s) exist & create 5-case fixtures + ext4 disks
# ---------------------------------------------------------------------------
if [[ "${RUN_X86}" -eq 1 && ! -f "${ISO_X86}" ]]; then
    echo "ERROR: Missing x86_64 VexelOS ISO: ${ISO_X86} (build first via 'make iso')." >&2
    exit 1
fi
if [[ "${RUN_RV64}" -eq 1 && ! -f "${ISO_RV64}" ]]; then
    echo "ERROR: Missing riscv64 VexelOS ISO: ${ISO_RV64} (build first via 'make iso-rv64')." >&2
    exit 1
fi

FIX_DIR="${WORK_DIR}/fixtures"
mkdir -p "${FIX_DIR}"

python3 - "${FIX_DIR}" <<'PY'
import os, sys

d = sys.argv[1]

# Case 1: Identical 5120-byte files (crosses 4 KiB buffer boundary)
eq = bytes((i * 37 + 11) & 0xFF for i in range(5120))
open(os.path.join(d, "eq_a.bin"), "wb").write(eq)
open(os.path.join(d, "eq_b.bin"), "wb").write(eq)

# Case 2: 8192-byte files differing at single byte 4097 (0-indexed 4096, right across 4 KiB boundary)
# Use printable lines (64 bytes per line, newline every 64th byte) so line numbers are deterministic.
base_line = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde\n"
assert len(base_line) == 64
diff4k_a = bytearray(base_line * 128)  # 8192 bytes, 128 lines
diff4k_b = bytearray(diff4k_a)
assert len(diff4k_a) == 8192
assert diff4k_a[4096] == ord('0')
diff4k_b[4096] = ord('X')  # 1-indexed byte 4097, line 65
open(os.path.join(d, "diff4k_a.bin"), "wb").write(diff4k_a)
open(os.path.join(d, "diff4k_b.bin"), "wb").write(diff4k_b)

# Case 3: Short-tail file (identical 4200-byte prefix, second file 5000 bytes)
short_b = bytes((i * 19 + 3) & 0xFF for i in range(5000))
short_a = short_b[:4200]
open(os.path.join(d, "short_a.bin"), "wb").write(short_a)
open(os.path.join(d, "short_b.bin"), "wb").write(short_b)

# Case 4: Binary files containing NUL (0x00) and 0xFF bytes, differing AFTER NUL at byte 129 (0-indexed 128)
nul_a = bytearray([0x00] * 16 + [0xFF, 0xFE, 0x00, 0x7F] * 12 + [0x00] * 64 + [0x41] + [0x00, 0xAB] * 63 + [0xCD])
nul_b = bytearray(nul_a)
assert len(nul_a) == 256
assert nul_a[0] == 0x00 and nul_a[16] == 0xFF and nul_a[127] == 0x00 and nul_a[128] == 0x41
nul_b[128] = 0x42
open(os.path.join(d, "nul_a.bin"), "wb").write(nul_a)
open(os.path.join(d, "nul_b.bin"), "wb").write(nul_b)
PY

echo "==> [host-ref] Computing host GNU cmp -s / cmp reference results..."
python3 - "${FIX_DIR}" "${WORK_DIR}/host_ref.json" <<'PY'
import json, os, subprocess, sys

d, out_path = sys.argv[1], sys.argv[2]
cases = [
    ("case1_equal",   ["-s", "eq_a.bin",     "eq_b.bin"],     0),
    ("case2_diff4k",  ["-s", "diff4k_a.bin", "diff4k_b.bin"], 1),
    ("case3_short",   ["-s", "short_a.bin",  "short_b.bin"],  1),
    ("case4_nul",     ["-s", "nul_a.bin",    "nul_b.bin"],    1),
    ("case5_missing", ["-s", "eq_a.bin",     "missing.bin"],  2),
    ("case2_nos",     ["diff4k_a.bin",       "diff4k_b.bin"], 1),
    ("case3_nos",     ["short_a.bin",        "short_b.bin"],  1),
    ("case4_nos",     ["nul_a.bin",          "nul_b.bin"],    1),
    ("case5_nos",     ["eq_a.bin",           "missing.bin"],  2),
]

ref = {}
for name, args, expected_rc in cases:
    cmd = ["cmp"] + [a if a.startswith("-") else os.path.join(d, a) for a in args]
    p = subprocess.run(cmd, capture_output=True, text=True, env={**os.environ, "LC_ALL": "C"})
    assert p.returncode == expected_rc, f"Host cmp {name}: got rc={p.returncode}, expected {expected_rc}"
    if "-s" in args:
        assert p.stdout == "" and p.stderr == "", f"Host cmp -s {name} produced unexpected output: {p.stdout!r} {p.stderr!r}"
    ref[name] = {"rc": p.returncode, "stdout": p.stdout.strip(), "stderr": p.stderr.strip()}
    print(f"  HOST {name:14s}: rc={p.returncode} out={p.stdout.strip()!r} err={p.stderr.strip()!r}")

with open(out_path, "w") as f:
    json.dump(ref, f, indent=2)
PY

make_ext4_image() {
    local arch="$1"
    local img_path="$2"
    local root_dir="${WORK_DIR}/ext4_root_${arch}"
    rm -rf "${root_dir}"
    mkdir -p "${root_dir}/fixtures" "${root_dir}/var"
    cp "${BUILD_DIR}/cmp-${arch}.elf" "${root_dir}/cmp.elf"
    cp "${BUILD_DIR}/domain_runner-${arch}.elf" "${root_dir}/domain_runner.elf"
    chmod 0755 "${root_dir}/cmp.elf" "${root_dir}/domain_runner.elf"
    cp "${FIX_DIR}"/*.bin "${root_dir}/fixtures/"
    chmod 0644 "${root_dir}/fixtures/"*.bin

    rm -f "${img_path}"
    truncate -s 8M "${img_path}"
    mkfs.ext4 -q -F \
        -b 4096 -I 256 \
        -O extent,has_journal,filetype,sparse_super,^metadata_csum,^64bit,^dir_index,^orphan_file,^flex_bg \
        -E lazy_itable_init=0,lazy_journal_init=0 \
        -L "VEXEL_CMP" \
        -d "${root_dir}" \
        "${img_path}"
    e2fsck -fn "${img_path}" >/dev/null
}

EXT4_X86="${WORK_DIR}/ext4-x86_64.img"
EXT4_RV64="${WORK_DIR}/ext4-riscv64.img"
EXT4_BUILT=()
if [[ "${RUN_X86}" -eq 1 ]]; then
    make_ext4_image "x86_64" "${EXT4_X86}"
    EXT4_BUILT+=("${EXT4_X86}")
fi
if [[ "${RUN_RV64}" -eq 1 ]]; then
    make_ext4_image "riscv64" "${EXT4_RV64}"
    EXT4_BUILT+=("${EXT4_RV64}")
fi
echo "PASS [ext4]: Generated & e2fsck-verified test disk(s): ${EXT4_BUILT[*]}"

# ---------------------------------------------------------------------------
# 4. Boot unmodified x86_64 and riscv64 VexelOS ISOs in QEMU & verify 5/5 + domain
# ---------------------------------------------------------------------------
run_guest_suite() {
    local arch="$1"
    local iso_path="$2"
    local ext4_img="$3"
    local log_file="${WORK_DIR}/guest-${arch}.log"

    echo "============================================================"
    echo "==> [guest-${arch}] Booting unmodified ${iso_path} with ${ext4_img}"
    echo "============================================================"

    python3 - "${arch}" "${iso_path}" "${ext4_img}" "${WORK_DIR}/host_ref.json" "${DOCKER_IMAGE}" "${REPO_ROOT}" "${WORK_DIR}" "${log_file}" <<'PY'
import json, os, re, select, shutil, subprocess, sys, time

arch, iso_path, ext4_img, ref_path, docker_img, repo_root, work_dir, log_file = sys.argv[1:]
ref = json.load(open(ref_path))

ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
def strip_ansi(s):
    return ANSI_RE.sub("", s)

in_docker = os.path.exists("/.dockerenv")
uid_gid = f"{os.getuid()}:{os.getgid()}"
docker_cmd = [
    "docker", "run", "--rm", "-i",
    "-u", uid_gid,
    "-v", f"{repo_root}:/workspace:ro",
    "-v", f"{work_dir}:{work_dir}",
    "-w", "/workspace",
]
if arch == "x86_64" and os.access("/dev/kvm", os.R_OK | os.W_OK):
    st = os.stat("/dev/kvm")
    docker_cmd += ["--device", "/dev/kvm", "--group-add", str(st.st_gid)]

iso_in_container = iso_path if in_docker else ("/workspace/" + os.path.relpath(iso_path, repo_root))

if arch == "x86_64":
    qemu_cmd = [
        "qemu-system-x86_64",
        "-M", "q35", "-smp", "2", "-m", "256M", "-vga", "std",
        "-drive", "if=pflash,unit=0,format=raw,file=/usr/share/OVMF/OVMF_CODE_4M.fd,readonly=on",
        "-cdrom", iso_in_container,
        "-drive", f"id=sataext4,file={ext4_img},format=raw,if=none",
        "-device", "ide-hd,drive=sataext4,bus=ide.0",
        "-display", "none", "-serial", "stdio", "-monitor", "none",
        "-no-reboot", "-net", "none",
    ]
    if os.access("/dev/kvm", os.R_OK | os.W_OK):
        qemu_cmd.append("-enable-kvm")
else:
    vars_fd = os.path.join(work_dir, "rv64-vars.fd")
    if in_docker:
        shutil.copy2("/usr/share/qemu-efi-riscv64/RISCV_VIRT_VARS.fd", vars_fd)
    else:
        subprocess.run(
            ["docker", "run", "--rm", "-u", uid_gid, "-v", f"{work_dir}:{work_dir}",
             docker_img, "cp", "/usr/share/qemu-efi-riscv64/RISCV_VIRT_VARS.fd", vars_fd],
            check=True
        )
    qemu_cmd = [
        "qemu-system-riscv64",
        "-machine", "virt", "-cpu", "rv64", "-smp", "2", "-m", "512M",
        "-drive", "if=pflash,unit=0,format=raw,file=/usr/share/qemu-efi-riscv64/RISCV_VIRT_CODE.fd,readonly=on",
        "-drive", f"if=pflash,unit=1,format=raw,file={vars_fd}",
        "-device", "ich9-ahci,id=cdahci",
        "-drive", f"id=cdrom0,file={iso_in_container},format=raw,readonly=on,if=none",
        "-device", "ide-cd,drive=cdrom0,bus=cdahci.0",
        "-drive", f"id=ahciext4,file={ext4_img},format=raw,if=none",
        "-device", "ide-hd,drive=ahciext4,bus=cdahci.1",
        "-display", "none", "-serial", "stdio", "-monitor", "none",
        "-no-reboot", "-net", "none",
    ]

full_cmd = qemu_cmd if in_docker else (docker_cmd + [docker_img] + qemu_cmd)
proc = subprocess.Popen(
    full_cmd,
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
    bufsize=0,
)

log_fp = open(log_file, "wb")
buf = ""

def read_until(marker, timeout=120.0):
    global buf
    deadline = time.monotonic() + timeout
    fd = proc.stdout.fileno()
    while True:
        clean = strip_ansi(buf)
        idx = clean.find(marker)
        if idx != -1:
            end_pos = idx + len(marker)
            out = clean[:end_pos]
            buf = clean[end_pos:]
            return out
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError(f"[{arch}] Timeout waiting for {marker!r}; tail={clean[-600:]!r}")
        r, _, _ = select.select([fd], [], [], min(rem, 0.5))
        if r:
            chunk = os.read(fd, 4096)
            if not chunk:
                raise RuntimeError(f"[{arch}] QEMU EOF before {marker!r}; tail={clean[-600:]!r}")
            log_fp.write(chunk)
            log_fp.flush()
            buf += chunk.decode("utf-8", errors="replace")

def send_slow(data: bytes):
    # Pace serial bytes slightly so polled/16550 UART FIFO never overflows on TCG
    for i in range(0, len(data), 8):
        proc.stdin.write(data[i:i+8])
        proc.stdin.flush()
        time.sleep(0.01)

def run_kernel_cmd(cmd: str, timeout=30.0) -> str:
    send_slow((cmd + "\n").encode("ascii"))
    return read_until("vexel> ", timeout=timeout)

def run_sh_cmd_get_rc(cmd: str, timeout=30.0):
    send_slow(b"sh\n")
    read_until("vexel-sh> ", timeout=timeout)
    send_slow((cmd + "\n").encode("ascii"))
    raw = read_until("vexel-sh> ", timeout=timeout)
    # Exit sh with Ctrl-D so kernel reports exact last_status!
    send_slow(b"\x04")
    exit_block = read_until("vexel> ", timeout=timeout)
    m = re.search(r"\[SH\] /bin/sh\.elf \(pid=\d+\) exited with status (-?\d+)", exit_block)
    if not m:
        raise RuntimeError(f"[{arch}] Could not parse sh exit status for {cmd!r}: {exit_block!r}")
    rc = int(m.group(1))
    # Strip echoed command line and trailing prompt from raw
    lines = [ln.rstrip("\r") for ln in raw.splitlines()]
    # First line is echoed command; last line is "vexel-sh> "
    body_lines = []
    for idx, ln in enumerate(lines):
        if idx == 0 and cmd in ln:
            continue
        if ln.strip() == "vexel-sh>":
            continue
        body_lines.append(ln)
    body = "\n".join(body_lines).strip()
    return rc, body

try:
    boot_out = read_until("vexel> ", timeout=120.0)
    if "KERNEL PANIC" in boot_out or "FATAL" in boot_out:
        raise RuntimeError(f"[{arch}] Fatal error during boot")
    if "ext4=RW(ahci-dma)" not in boot_out:
        raise RuntimeError(f"[{arch}] Expected ext4=RW(ahci-dma) in boot banner!")
    print(f"PASS [{arch}] Booted unmodified ISO -> interactive vexel> shell (ext4=RW(ahci-dma))")

    # Sanity check files on /mnt/ext4
    ls_out = run_kernel_cmd("ls /mnt/ext4")
    assert "cmp.elf" in ls_out and "domain_runner.elf" in ls_out, f"Missing ELFs on /mnt/ext4: {ls_out}"

    # ------------------------------------------------------------------
    # A. Direct SYS_EXECVE via /bin/sh.elf on all 5 fixtures (-s & non-s)
    # ------------------------------------------------------------------
    direct_tests = [
        ("case1_equal",   "/mnt/ext4/cmp.elf -s /mnt/ext4/fixtures/eq_a.bin /mnt/ext4/fixtures/eq_b.bin",         True,  ""),
        ("case2_diff4k",  "/mnt/ext4/cmp.elf -s /mnt/ext4/fixtures/diff4k_a.bin /mnt/ext4/fixtures/diff4k_b.bin", True,  ""),
        ("case3_short",   "/mnt/ext4/cmp.elf -s /mnt/ext4/fixtures/short_a.bin /mnt/ext4/fixtures/short_b.bin",   True,  ""),
        ("case4_nul",     "/mnt/ext4/cmp.elf -s /mnt/ext4/fixtures/nul_a.bin /mnt/ext4/fixtures/nul_b.bin",       True,  ""),
        ("case5_missing", "/mnt/ext4/cmp.elf -s /mnt/ext4/fixtures/eq_a.bin /mnt/ext4/fixtures/missing.bin",      True,  ""),
        ("case2_nos",     "/mnt/ext4/cmp.elf /mnt/ext4/fixtures/diff4k_a.bin /mnt/ext4/fixtures/diff4k_b.bin",    False, "differ: byte 4097, line 65"),
        ("case3_nos",     "/mnt/ext4/cmp.elf /mnt/ext4/fixtures/short_a.bin /mnt/ext4/fixtures/short_b.bin",      False, "EOF on /mnt/ext4/fixtures/short_a.bin"),
        ("case4_nos",     "/mnt/ext4/cmp.elf /mnt/ext4/fixtures/nul_a.bin /mnt/ext4/fixtures/nul_b.bin",          False, "differ: byte 129, line 1"),
        ("case5_nos",     "/mnt/ext4/cmp.elf /mnt/ext4/fixtures/eq_a.bin /mnt/ext4/fixtures/missing.bin",         False, "fopen /mnt/ext4/fixtures/missing.bin: No such file or directory"),
    ]

    for name, cmd, is_silent, expected_substr in direct_tests:
        rc, body = run_sh_cmd_get_rc(cmd)
        host_rc = ref[name]["rc"]
        if rc != host_rc:
            raise AssertionError(f"[{arch}] DIRECT {name}: guest rc={rc} != host rc={host_rc}; body={body!r}")
        if is_silent:
            if body != "":
                raise AssertionError(f"[{arch}] DIRECT {name}: expected empty output for -s, got {body!r}")
        else:
            if expected_substr not in body:
                raise AssertionError(f"[{arch}] DIRECT {name}: missing {expected_substr!r} in {body!r}")
        print(f"PASS [{arch}] DIRECT {name:14s}: guest_rc={rc} == host_rc={host_rc} out={body!r}")

    def parse_mem(mem_out: str):
        mb = re.search(r"Free:\s+(\d+)f", mem_out)
        ms = re.search(r"Totals:\s+active_objs=(\d+)", mem_out)
        if not mb or not ms:
            raise RuntimeError(f"[{arch}] Could not parse 'mem' output: {mem_out!r}")
        return int(mb.group(1)), int(ms.group(1))

    # ------------------------------------------------------------------
    # B. Confined AgentDomain execution (SYS_WT_CREATE + SYS_AGENT_DOMAIN + SYS_FEXECVE)
    # ------------------------------------------------------------------
    domain_tests = [
        ("case1_equal",   "/mnt/ext4/domain_runner.elf /mnt/ext4/fixtures /mnt/ext4/cmp.elf cmp -s eq_a.bin eq_b.bin",         ""),
        ("case2_diff4k",  "/mnt/ext4/domain_runner.elf /mnt/ext4/fixtures /mnt/ext4/cmp.elf cmp -s diff4k_a.bin diff4k_b.bin", ""),
        ("case3_short",   "/mnt/ext4/domain_runner.elf /mnt/ext4/fixtures /mnt/ext4/cmp.elf cmp -s short_a.bin short_b.bin",   ""),
        ("case4_nul",     "/mnt/ext4/domain_runner.elf /mnt/ext4/fixtures /mnt/ext4/cmp.elf cmp -s nul_a.bin nul_b.bin",       ""),
        ("case5_nos",     "/mnt/ext4/domain_runner.elf /mnt/ext4/fixtures /mnt/ext4/cmp.elf cmp eq_a.bin missing.bin",         "fopen missing.bin: No such file or directory"),
    ]

    for name, cmd, expected_substr in domain_tests:
        rc, body = run_sh_cmd_get_rc(cmd)
        host_rc = ref[name]["rc"]
        m = re.search(
            r"\[DOMRUN_C\] dom=(\d+) exit=(-?\d+) receipt_exit=(-?\d+) oom=(\d+) reaped=(\d+) peak_pages=(\d+) sec_denies=(\d+) cycles=(\d+) free_delta=(-?\d+) slub_delta=(-?\d+) log_delta=(-?\d+)",
            body,
        )
        if not m:
            raise AssertionError(f"[{arch}] DOMAIN {name}: missing [DOMRUN_C] receipt line in {body!r}")
        dom_id, dom_exit, rcpt_exit, oom, reaped, peak_pages, sec_denies, cycles, free_delta, slub_delta, log_delta = map(int, m.groups())
        assert rc == host_rc and dom_exit == host_rc and rcpt_exit == host_rc, \
            f"[{arch}] DOMAIN {name}: rc={rc} dom_exit={dom_exit} rcpt_exit={rcpt_exit} != host={host_rc}"
        assert oom == 0 and reaped == 0 and sec_denies == 0 and peak_pages > 0 and cycles > 0, \
            f"[{arch}] DOMAIN {name}: unexpected receipt fields {m.group(0)}"
        if expected_substr and expected_substr not in body:
            raise AssertionError(f"[{arch}] DOMAIN {name}: missing diagnostic {expected_substr!r} in {body!r}")
        print(f"PASS [{arch}] DOMAIN {name:14s}: rc={rc} rcpt_exit={rcpt_exit} peak={peak_pages}p cycles={cycles} free_delta={free_delta}")

    # Steady-state zero-leak check: run 2 back-to-back domains in one process so parent Vec<Tid> & caches
    # are warmed on iteration 1 and iteration 2 measures exact Buddy/SLUB/logical delta = 0/0/0!
    free_before, _ = parse_mem(run_kernel_cmd("mem"))
    rc_ss, body_ss = run_sh_cmd_get_rc("/mnt/ext4/domain_runner.elf --verify-leak /mnt/ext4/fixtures /mnt/ext4/cmp.elf cmp -s eq_a.bin eq_b.bin")
    free_after, _ = parse_mem(run_kernel_cmd("mem"))
    assert rc_ss == 0, f"[{arch}] steady-state domain run failed: rc={rc_ss} body={body_ss!r}"
    m_ss = re.search(r"free_delta=(-?\d+) slub_delta=(-?\d+) log_delta=(-?\d+)", body_ss)
    assert m_ss, f"[{arch}] steady-state output missing deltas: {body_ss!r}"
    fd_ss, sd_ss, ld_ss = map(int, m_ss.groups())
    assert fd_ss == 0 and sd_ss == 0 and ld_ss == 0, \
        f"[{arch}] Steady-state AgentDomain leak: free_delta={fd_ss} slub_delta={sd_ss} log_delta={ld_ss}"
    assert free_after >= free_before, \
        f"[{arch}] Kernel Buddy frames dropped after domain exit: before={free_before}f after={free_after}f"
    print(f"PASS [{arch}] DOMAIN steady0       : free_delta=0f slub_delta=0objs log_delta=0p (kernel buddy free: {free_before}f -> {free_after}f)")

    # ------------------------------------------------------------------
    # C. Verify Contract 1 security invariant: un-delegated domrun execve
    #    of /mnt/ext4/cmp.elf is blocked with EACCES (-13)
    # ------------------------------------------------------------------
    rc_deny, body_deny = run_sh_cmd_get_rc("domrun ext_deny 256 /mnt/ext4/cmp.elf -s /mnt/ext4/fixtures/eq_a.bin /mnt/ext4/fixtures/eq_b.bin")
    assert rc_deny == 127 and "exec failed (rc=-13)" in body_deny and "sec_denies=1" in body_deny, \
        f"[{arch}] Expected Contract 1 EACCES (-13) on un-delegated domrun execve, got rc={rc_deny} body={body_deny!r}"
    # Clean up the auto-created ext_deny workspace via kernel wt discard
    run_kernel_cmd("wt discard ext_deny")
    print(f"PASS [{arch}] CONTRACT1_GUARD: un-delegated domrun execve('/mnt/ext4/cmp.elf') properly denied with EACCES (-13), sec_denies=1")

    # ------------------------------------------------------------------
    # D. Verify zero residual workspaces, CAS pages, or memory leaks
    # ------------------------------------------------------------------
    wt_out = run_kernel_cmd("wt status")
    assert "Branches=0" in wt_out and "CAS=0b/0p" in wt_out and "MemTier=0p" in wt_out and "Trash=0" in wt_out, \
        f"[{arch}] Residual workspace state found: {wt_out!r}"
    print(f"PASS [{arch}] ZERO_LEAK_WT  : Branches=0 CAS=0b/0p MemTier=0p Trash=0")

    # Sync filesystems cleanly before halting QEMU
    send_slow(b"halt\n")
    read_until("Syncing filesystems and halting CPU...", timeout=15.0)
    time.sleep(0.3)
finally:
    try:
        proc.terminate()
        proc.wait(timeout=5)
    except Exception:
        proc.kill()
        proc.wait()
    log_fp.close()
PY

    echo "==> [guest-${arch}] Verifying post-QEMU ext4 cleanliness (e2fsck -fn)..."
    e2fsck -fn "${ext4_img}" >/dev/null
    echo "PASS [guest-${arch}]: 5/5 direct + 5/5 AgentDomain + steady-state 0-leak + Contract1 guard + e2fsck=0!"
}

if [[ "${RUN_X86}" -eq 1 ]]; then
    run_guest_suite "x86_64" "${ISO_X86}" "${EXT4_X86}"
fi
if [[ "${RUN_RV64}" -eq 1 ]]; then
    run_guest_suite "riscv64" "${ISO_RV64}" "${EXT4_RV64}"
fi

echo "============================================================"
echo "EXTERNAL C (suckless sbase 0.1 cmp.c) VERIFICATION SUMMARY:"
if [[ "${RUN_X86}" -eq 1 ]]; then
    echo "  - x86_64  (gcc + ld, 0 XMM/x87/CRC32, strict W^X): 5/5 direct + 5/5 AgentDomain + 0-leak PASS"
else
    echo "  - x86_64  : SKIPPED (--rv64-only)"
fi
if [[ "${RUN_RV64}" -eq 1 ]]; then
    echo "  - riscv64 (rv64imac 0 FP/V, strict W^X)          : 5/5 direct + 5/5 AgentDomain + 0-leak PASS"
else
    echo "  - riscv64 : SKIPPED (--x86-only)"
fi
echo "============================================================"
