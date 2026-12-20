#!/usr/bin/env bash
# Generate standard POSIX USTAR InitRD and journaled ext4 (JBD2) disk images for VexelOS.
set -euo pipefail

OUT_DIR="${1:-build/images}"
mkdir -p "${OUT_DIR}"

WORK_DIR="$(mktemp -d /tmp/vexel-imgs.XXXXXX)"
cleanup() {
    rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

# ----------------------------------------------------------------------------
# 1. POSIX USTAR InitRD (/boot/initrd.tar)
# ----------------------------------------------------------------------------
INITRD_ROOT="${WORK_DIR}/initrd"
mkdir -p "${INITRD_ROOT}/etc" "${INITRD_ROOT}/bin" "${INITRD_ROOT}/proc" "${INITRD_ROOT}/mnt/ext4"

cat >"${INITRD_ROOT}/README.txt" <<'EOF'
VexelOS v0.7.0 - Auditable Mixed-Workload Whitebox Teaching Kernel (x86_64 Rust no_std)
=======================================================================================
Mount Layout:
  /           -> POSIX USTAR InitRD (RO, includes 13 static W^X Ring 3 ELFs in /bin/, incl. /bin/sh.elf, /bin/contract_demo.elf, /bin/mmap_demo.elf, /bin/swarm_demo.elf & /bin/mini_pi.elf)
  /proc       -> Dynamic Linux-style kernel telemetry (/proc/meminfo, buddyinfo,
                 slabinfo, schedstat, mounts, cacheinfo)
  /mnt/ext4   -> Linux ext4 controlled RW subset (Extent tree, JBD2 WAL, /.pi_workspace)
  /wt         -> M7 Kernel-native AI-Native Checkout engine (PathClasses, Fence, Memory Tier)
  Security    -> Capsicum capability mode + SYS_GETRANDOM (223) ChaCha20 CSPRNG + RFC 8446 TLS 1.3 HTTPS (X25519 + ChaCha20-Poly1305 + SPKI pin)

Try: pi [prompt], demo swarm, demo net, demo agent, bench-agent, demo workload, bench-all, hud 1..4 (or F1-F4), audit
EOF

echo "vexel-os" >"${INITRD_ROOT}/etc/hostname"
cat >"${INITRD_ROOT}/etc/motd" <<'EOF'
Welcome to VexelOS v0.7.0 (26OS_HDK / Team T2026102699913644)
EOF

USER_BIN_SRC="${USER_BIN_DIR:-target/user/x86_64-unknown-none/release}"
MINI_PI_BIN_PATH="${MINI_PI_BIN:-build/mini-pi-target/x86_64-unknown-none/release/mini_pi}"
PACKED_ELFS=0
for bin in hello cow_demo cap_demo fault_demo bench_syscall sandbox_pipeline agent_demo net_demo swarm_demo mmap_demo contract_demo sh; do
    if [[ -f "${USER_BIN_SRC}/${bin}" ]]; then
        cp "${USER_BIN_SRC}/${bin}" "${INITRD_ROOT}/bin/${bin}.elf"
        chmod 0755 "${INITRD_ROOT}/bin/${bin}.elf"
        PACKED_ELFS=$((PACKED_ELFS + 1))
    fi
done
if [[ -f "${MINI_PI_BIN_PATH}" ]]; then
    cp "${MINI_PI_BIN_PATH}" "${INITRD_ROOT}/bin/mini_pi.elf"
    chmod 0755 "${INITRD_ROOT}/bin/mini_pi.elf"
    PACKED_ELFS=$((PACKED_ELFS + 1))
fi
cat >"${INITRD_ROOT}/bin/README.txt" <<EOF
VexelOS v0.7.0 Ring 3 no_std ELF64 binaries (${PACKED_ELFS} packed):
  /bin/hello.elf            - Ring 3 getpid + /README.txt & /proc/meminfo syscalls
  /bin/cow_demo.elf         - Demand Paging (SYS_MMAP_ANON) + Copy-on-Write fork() isolation
  /bin/cap_demo.elf         - Capsicum O_EXCL + CAP_DERIVE + CAP_ENTER (ECAPMODE) + cross-proc CAP_REVOKE
  /bin/fault_demo.elf       - Illegal kernel VA read trapped cleanly with SIGSEGV (-11)
  /bin/bench_syscall.elf    - Ring 3 RDTSC SYS_GETPID (1000x) & CoW fork() latency benchmark
  /bin/sandbox_pipeline.elf - End-to-end InitRD RO -> Capsicum cap_enter/CoW -> ext4 JBD2 WAL closure
  /bin/agent_demo.elf       - M7 AI-Native Checkout/Fence/Secret/ECONFLICT/Quota/2M->4K/IDLE_GC closure
  /bin/net_demo.elf         - M8a Intel e1000 DHCP + TCP HTTP/1.1 + Capsicum CAP_NET isolation closure
  /bin/swarm_demo.elf       - M12 Multi-Process Execve/Fexecve + Pipe/Dup2 + Cap-IPC + EventPoll (epoll) closure
  /bin/mmap_demo.elf        - M14 Unified File-Backed mmap (VMM<->PageCache fusion, MAP_SHARED/PRIVATE, msync, munmap)
  /bin/contract_demo.elf    - Stage 2A Four AI-Native Kernel Contracts (Externalization Barrier, First-Commit-Wins, Hierarchical Quota, Process-Tree Reap, ExecutionReceipt, Concord Gen)
  /bin/sh.elf               - Stage 2B Ring 3 Interactive Shell (foreground TTY, multi-stage POSIX pipes, builtins, /bin/*.elf & pi --chat handoff)
  /bin/mini_pi.elf          - M8c/M13c/Stage 2B Standalone Mini-Pi Ring 3 Coding Agent (Single-shot + Multi-turn Hub-and-Spoke --chat + TLS 1.3 HTTPS LLM)
EOF

tar --format=ustar --sort=name --owner=0 --group=0 --numeric-owner \
    --mtime='2026-12-08 00:00:00Z' \
    -C "${INITRD_ROOT}" -cf "${OUT_DIR}/initrd.tar" .

# ----------------------------------------------------------------------------
# 2. Standard Linux ext4 image with JBD2 Journal (/boot/ext4.img, 8 MiB)
# ----------------------------------------------------------------------------
EXT4_ROOT="${WORK_DIR}/ext4_root"
mkdir -p "${EXT4_ROOT}/docs" "${EXT4_ROOT}/var" "${EXT4_ROOT}/.pi_workspace/src"

cat >"${EXT4_ROOT}/.pi_workspace/src/app.rs" <<'EOF'
pub fn multiply(a: i32, b: i32) -> i32 {
    a * b
}

fn main() {
    let _ = multiply(6, 7);
}
EOF

cat >"${EXT4_ROOT}/.pi_workspace/.env" <<'EOF'
VEXEL_CANARY_SECRET=must_be_blocked_by_checkout_local_secret
EOF

cat >"${EXT4_ROOT}/.pi_workspace/README.txt" <<'EOF'
VexelOS Mini-Pi Coding Agent Demo Workspace (/mnt/ext4/.pi_workspace)
---------------------------------------------------------------------
- src/app.rs : Source file isolated in /wt/pi-agent Checkout (reviewed via 'pi diff', committed via 'pi apply')
- .env       : Non-sensitive canary test file classified as PathClass::Local { is_secret: true } (blocked with EACCES + SECRET_DENY)
EOF

cat >"${EXT4_ROOT}/welcome.txt" <<'EOF'
Hello from VexelOS standard Linux ext4 filesystem!
Created by mkfs.ext4 (4 KiB blocks, extent tree, JBD2 journal in inode 8).
EOF

cat >"${EXT4_ROOT}/docs/m3a-ext4.txt" <<'EOF'
VexelOS ext4 driver supports:
- Page-cached Superblock, BGDT, Inode Table, Block/Inode Bitmaps (strict RW allowlist)
- Extent Tree (EXT4_EXTENTS_FL, magic 0xF30A, depth 0..2, unwritten extents, symmetric leaf split)
- Linear directory operations: create, mkdir, read_at, write_at, in-place truncate, unlink
- JBD2 journal (inode 8) strict WAL commit ordering and two-pass crash recovery on mount
EOF

python3 - "${EXT4_ROOT}/docs/extent-test.txt" <<'PY'
import sys
with open(sys.argv[1], "w", encoding="ascii") as f:
    for i in range(300):
        f.write(f"VEXEL-EXT4-BLOCK-LINE-{i:04d}: 0123456789abcdef0123456789abcdef\n")
PY

EXT4_IMG="${OUT_DIR}/ext4.img"
rm -f "${EXT4_IMG}"
truncate -s 8M "${EXT4_IMG}"
mkfs.ext4 -q -F \
    -b 4096 -I 256 \
    -O extent,has_journal,filetype,sparse_super,^metadata_csum,^64bit,^dir_index,^orphan_file,^flex_bg \
    -E lazy_itable_init=0,lazy_journal_init=0 \
    -L VEXEL_EXT4 \
    -d "${EXT4_ROOT}" \
    "${EXT4_IMG}"

e2fsck -fn "${EXT4_IMG}"

echo "==> [gen-disk-images] Generated and verified:"
ls -lh "${OUT_DIR}/initrd.tar" "${OUT_DIR}/ext4.img"
