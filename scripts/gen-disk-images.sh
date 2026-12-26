#!/usr/bin/env bash
# Generate standard POSIX USTAR InitRD and journaled ext4 (JBD2) disk images for VexelOS.
set -euo pipefail

OUT_DIR="${1:-build/images}"
mkdir -p "${OUT_DIR}"

WORK_DIR="$(mktemp -d /tmp/vexel-imgs.XXXXXX)"
cleanup() {
    chmod -R u+w "${WORK_DIR}" 2>/dev/null || true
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
  /           -> POSIX USTAR InitRD (RO, includes 9 static W^X Ring 3 ELFs in /bin/, incl. /bin/sh.elf, /bin/contract_demo.elf, /bin/bench_concurrent.elf, /bin/mmap_demo.elf & /bin/swarm_demo.elf)
  /proc       -> Dynamic Linux-style kernel telemetry (/proc/meminfo, buddyinfo,
                 slabinfo, schedstat, mounts, cacheinfo)
  /mnt/ext4   -> Linux ext4 controlled RW subset (Extent tree, JBD2 WAL)
  /wt         -> M7 Kernel-native AI-Native Checkout engine (PathClasses, Fence, Memory Tier)
  Security    -> Capsicum capability mode + SYS_GETRANDOM (223) ChaCha20 CSPRNG + CAP_NET isolation

Try: sh, wt, demo contracts, demo agent, demo swarm, demo mmap, demo net, bench-agent, bench-all, bench-crash, hud 1..4 (or F1-F4), audit
EOF

echo "vexel-os" >"${INITRD_ROOT}/etc/hostname"
cat >"${INITRD_ROOT}/etc/motd" <<'EOF'
Welcome to VexelOS v0.7.0 (26OS_HDK / Team T2026102699913644)
EOF

USER_BIN_SRC="${USER_BIN_DIR:-target/user/x86_64-unknown-none/release}"
PACKED_ELFS=0
for bin in hello bench_syscall bench_concurrent agent_demo net_demo swarm_demo mmap_demo contract_demo sh vexel_brokerd; do
    if [[ -f "${USER_BIN_SRC}/${bin}" ]]; then
        cp "${USER_BIN_SRC}/${bin}" "${INITRD_ROOT}/bin/${bin}.elf"
        chmod 0755 "${INITRD_ROOT}/bin/${bin}.elf"
        PACKED_ELFS=$((PACKED_ELFS + 1))
    fi
done
cat >"${INITRD_ROOT}/bin/README.txt" <<EOF
VexelOS v0.7.0 Ring 3 no_std ELF64 binaries (${PACKED_ELFS} packed):
  /bin/hello.elf            - Ring 3 getpid + /README.txt & /proc/meminfo syscalls
  /bin/bench_syscall.elf    - Ring 3 RDTSC SYS_GETPID (1000x) & CoW fork() latency benchmark
  /bin/bench_concurrent.elf - Ring 3 Concurrent Domain A/B Coordinator (Exp A 4KiB read / Exp B history cache / Exp D ELF RO sharing)
  /bin/agent_demo.elf       - M7 AI-Native Checkout/Fence/Secret/ECONFLICT/Quota/2M->4K/IDLE_GC closure
  /bin/net_demo.elf         - M8a Intel e1000 DHCP + TCP HTTP/1.1 + Capsicum CAP_NET isolation closure
  /bin/swarm_demo.elf       - M12 Multi-Process Execve/Fexecve + Pipe/Dup2 + Cap-IPC + EventPoll (epoll) closure
  /bin/mmap_demo.elf        - M14 Unified File-Backed mmap (VMM<->PageCache fusion, MAP_SHARED/PRIVATE, msync, munmap)
  /bin/contract_demo.elf    - Four Kernel Execution Contracts (Externalization Barrier, First-Commit-Wins, Hierarchical Quota, Process-Tree Reap, ExecutionReceipt, OCC Gen)
  /bin/sh.elf               - Stage 2B Ring 3 Interactive Shell (foreground TTY, multi-stage POSIX pipes, builtins & /bin/*.elf execution)
EOF

# Optional test/smoke-only Linux ABI verification fixtures (NEVER included in production MIT ISO):
# Dynamically packs container /bin/busybox and on-the-fly musl-gcc -static / -static-pie binaries into /usr/bin/.
if [[ "${INCLUDE_LINUX_TOOLS:-0}" == "1" ]]; then
    mkdir -p "${INITRD_ROOT}/usr/bin"
    if [[ -x /bin/busybox ]]; then
        cp /bin/busybox "${INITRD_ROOT}/usr/bin/busybox"
        chmod 0755 "${INITRD_ROOT}/usr/bin/busybox"
    else
        echo "ERROR: INCLUDE_LINUX_TOOLS=1 requires /bin/busybox (busybox-static)" >&2
        exit 1
    fi
    if ! command -v musl-gcc >/dev/null 2>&1; then
        echo "ERROR: INCLUDE_LINUX_TOOLS=1 requires musl-gcc (musl-tools)" >&2
        exit 1
    fi

    musl-gcc -static -O2 -Wall -Wextra -Werror -pthread tests/m2-linux.c -o "${INITRD_ROOT}/usr/bin/m2_linux"
    mkdir -p "${INITRD_ROOT}/lib"
    echo '/lib:/usr/lib' >"${INITRD_ROOT}/etc/ld-musl-x86_64.path"
    install -m 0755 /lib/ld-musl-x86_64.so.1 "${INITRD_ROOT}/lib/"
    dyn_flags=(-O2 -Wall -Wextra -Werror -Wl,-z,relro,-z,now)
    musl-gcc "${dyn_flags[@]}" -shared -fPIC -Wl,-soname,libvexeltest.so \
        tests/libvexeltest.c -o "${INITRD_ROOT}/lib/libvexeltest.so"
    mkdir -p "${INITRD_ROOT}/usr/"{lib,include,libexec}
    echo 'm3' >"${INITRD_ROOT}/usr/include/m3.h"
    truncate -s 3145727 "${INITRD_ROOT}/usr/lib/m3.dat"
    printf Z >>"${INITRD_ROOT}/usr/lib/m3.dat"
    musl-gcc "${dyn_flags[@]}" -fPIE -pie tests/m3-workspace.c -o "${INITRD_ROOT}/usr/bin/m3_workspace"
    for kind in pie exec; do
        flags=(-fPIE -pie)
        if [[ "$kind" == exec ]]; then flags=(-fno-pie -no-pie); fi
        musl-gcc "${dyn_flags[@]}" "${flags[@]}" -pthread tests/m3-dyn.c \
            -L"${INITRD_ROOT}/lib" -lvexeltest -o "${INITRD_ROOT}/usr/bin/m3_$kind"
    done

    cat >"${WORK_DIR}/musl_static.c" <<'CEOF'
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static __thread uint32_t g_tls_val = 0x12345678u;

static double compute_sse2(int n) {
    volatile double acc = 0.25;
    for (int i = 1; i <= n; i++) {
        acc = (acc * 1.0001) + ((double)i * 0.5);
    }
    return acc;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--exit-42") == 0) {
        printf("MUSL_EXIT_42\n");
        fflush(stdout);
        return 42;
    }

    // 1. TLS (__thread via IA32_FS_BASE)
    uint32_t tls_before = g_tls_val;
    g_tls_val ^= 0x00FF00FFu;
    g_tls_val ^= 0x00FF00FFu;
    if (tls_before != 0x12345678u || g_tls_val != 0x12345678u) {
        fprintf(stderr, "tls mismatch: %x\n", g_tls_val);
        return 10;
    }

    // 2. SSE2 floating-point + large memcpy/memset across sched_yield
    double v1 = compute_sse2(64);
    syscall(SYS_sched_yield);
    double v2 = compute_sse2(64);
    if (v1 != v2 || v1 < 1000.0) {
        fprintf(stderr, "sse2 mismatch: %f vs %f\n", v1, v2);
        return 11;
    }

    // 3. musl mallocng (malloc + realloc + free across multiple size classes)
    char *buf = (char *)malloc(64);
    if (!buf) return 12;
    memset(buf, 'A', 64);
    buf = (char *)realloc(buf, 8192);
    if (!buf) return 13;
    memset(buf + 64, 'B', 8192 - 64);
    for (int i = 0; i < 64; i++) if (buf[i] != 'A') return 14;
    for (int i = 64; i < 8192; i++) if (buf[i] != 'B') return 15;
    char *big = (char *)malloc(160 * 1024);
    if (!big) return 16;
    memcpy(big, buf, 8192);
    if (memcmp(big, buf, 8192) != 0) return 17;
    free(big);
    free(buf);

    // 4. Session view: /workspace RW + /inputs RO (-EROFS) + /mnt/ext4 escape (-EACCES)
    int fd = open("/workspace/musl_io.txt", O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) { fprintf(stderr, "open rw failed errno=%d\n", errno); return 18; }
    const char *msg = "hello-musl-workspace";
    if (write(fd, msg, strlen(msg)) != (ssize_t)strlen(msg)) return 19;
    if (lseek(fd, 0, SEEK_SET) != 0) return 20;
    char rbuf[64] = {0};
    if (read(fd, rbuf, sizeof(rbuf) - 1) != (ssize_t)strlen(msg)) return 21;
    close(fd);
    if (strcmp(rbuf, msg) != 0) return 22;
    if (unlink("/workspace/musl_io.txt") != 0) return 23;

    int ifd = open("/inputs/hello.txt", O_RDONLY);
    if (ifd < 0) { fprintf(stderr, "open inputs ro failed errno=%d\n", errno); return 24; }
    char ibuf[64] = {0};
    ssize_t in = read(ifd, ibuf, sizeof(ibuf) - 1);
    close(ifd);
    if (in <= 0 || strstr(ibuf, "VEXEL_FROZEN_INPUT_DATA") == NULL) return 25;

    errno = 0;
    int rofd = open("/inputs/hack.txt", O_WRONLY | O_CREAT, 0644);
    if (rofd >= 0 || errno != EROFS) {
        fprintf(stderr, "inputs rofs check failed: fd=%d errno=%d\n", rofd, errno);
        return 26;
    }

    errno = 0;
    int escfd = open("/mnt/ext4/welcome.txt", O_RDONLY);
    if (escfd >= 0 || errno != EACCES) {
        fprintf(stderr, "escape check failed: fd=%d errno=%d\n", escfd, errno);
        return 27;
    }

    // 5. clock_gettime + getrandom
    struct timespec ts = {0, 0};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0 || (ts.tv_sec == 0 && ts.tv_nsec == 0)) {
        return 28;
    }
    unsigned char rnd[16] = {0};
    if (getrandom(rnd, sizeof(rnd), 0) != 16) return 29;
    unsigned char or_acc = 0;
    for (int i = 0; i < 16; i++) or_acc |= rnd[i];
    if (or_acc == 0) return 30;

    // 6. VexelOS native privileged syscall 204 must return -ENOSYS for Linux personality
    errno = 0;
    long vrc = syscall(204, 2, 0, 0);
    if (vrc != -1 || errno != ENOSYS) {
        fprintf(stderr, "vexel 204 leak: rc=%ld errno=%d\n", vrc, errno);
        return 31;
    }

    printf("MUSL_STATIC_OK tls=0x%08x sse2=ok mallocng=ok rofs=ok escape=eacces enosys=ok rand=ok clock=ok\n",
           g_tls_val);
    fflush(stdout);
    return 0;
}
CEOF

    cat >"${WORK_DIR}/musl_pie.c" <<'CEOF'
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>

typedef int (*fn_t)(int);
static int add_seven(int x) { return x + 7; }
static int mul_three(int x) { return x * 3; }

// Global function pointer table requiring R_X86_64_RELATIVE self-relocation in static PIE
static fn_t g_fn_table[2] = { add_seven, mul_three };
static __thread int g_pie_tls = 1337;

int main(void) {
    unsigned long phdr = getauxval(AT_PHDR);
    unsigned long phent = getauxval(AT_PHENT);
    unsigned long phnum = getauxval(AT_PHNUM);
    unsigned long pagesz = getauxval(AT_PAGESZ);
    unsigned long rnd = getauxval(AT_RANDOM);
    if (phdr == 0 || phent != 56 || phnum == 0 || pagesz != 4096 || rnd == 0) {
        fprintf(stderr, "bad auxv phdr=%lx phent=%lu phnum=%lu pagesz=%lu rnd=%lx\n",
                phdr, phent, phnum, pagesz, rnd);
        return 10;
    }
    int r = g_fn_table[1](g_fn_table[0](5)); // (5 + 7) * 3 = 36
    if (r != 36 || g_pie_tls != 1337) {
        fprintf(stderr, "pie reloc/tls failed r=%d tls=%d\n", r, g_pie_tls);
        return 11;
    }
    char *p = (char *)malloc(256);
    if (!p) return 12;
    snprintf(p, 256, "MUSL_PIE_OK reloc=ok auxv=ok phdr=0x%lx r=%d tls=%d\n", phdr, r, g_pie_tls);
    fputs(p, stdout);
    free(p);
    fflush(stdout);
    return 0;
}
CEOF

    musl-gcc -static -O2 -Wall -Wextra "${WORK_DIR}/musl_static.c" -o "${INITRD_ROOT}/usr/bin/musl_static"
    musl-gcc -static-pie -O2 -Wall -Wextra "${WORK_DIR}/musl_pie.c" -o "${INITRD_ROOT}/usr/bin/musl_pie"
    chmod 0755 "${INITRD_ROOT}/usr/bin/musl_static" "${INITRD_ROOT}/usr/bin/musl_pie"
fi

# M4 native Coding Agent toolchain: a static-musl TinyCC plus minimal musl
# headers/crt/runtime and the loader required by binaries generated in-guest.
# Everything under /usr and /lib is read-only because the InitRD is immutable.
if [[ "${INCLUDE_M4_TOOLCHAIN:-0}" == "1" ]]; then
    TCC_INSTALL="${TCC_INSTALL:-/opt/tcc-musl}"
    if [[ ! -x "${TCC_INSTALL}/usr/bin/tcc" ]]; then
        echo "ERROR: INCLUDE_M4_TOOLCHAIN=1 requires ${TCC_INSTALL}/usr/bin/tcc" >&2
        exit 1
    fi
    if ! command -v musl-gcc >/dev/null 2>&1; then
        echo "ERROR: INCLUDE_M4_TOOLCHAIN=1 requires musl-gcc (musl-tools)" >&2
        exit 1
    fi
    for musl_probe in \
        /usr/include/x86_64-linux-musl/stdio.h \
        /usr/lib/x86_64-linux-musl/crt1.o \
        /usr/lib/x86_64-linux-musl/libc.a \
        /usr/lib/x86_64-linux-musl/libc.so \
        /usr/lib/ld-musl-x86_64.so.1; do
        if [[ ! -e "${musl_probe}" ]]; then
            echo "ERROR: missing musl runtime component ${musl_probe}" >&2
            exit 1
        fi
    done

    install -d \
        "${INITRD_ROOT}/usr/bin" \
        "${INITRD_ROOT}/usr/include" \
        "${INITRD_ROOT}/usr/lib/tcc/include" \
        "${INITRD_ROOT}/lib"
    install -m 0555 "${TCC_INSTALL}/usr/bin/tcc" "${INITRD_ROOT}/usr/bin/tcc"
    install -m 0444 "${TCC_INSTALL}/usr/lib/tcc/libtcc1.a" "${INITRD_ROOT}/usr/lib/tcc/libtcc1.a"
    install -m 0444 "${TCC_INSTALL}/usr/lib/tcc/include/"*.h \
        "${INITRD_ROOT}/usr/lib/tcc/include/"
    cp -a /usr/include/x86_64-linux-musl/. "${INITRD_ROOT}/usr/include/"
    chmod -R a+rX "${INITRD_ROOT}/usr/include" "${INITRD_ROOT}/usr/lib/tcc"
    chmod -R a-w "${INITRD_ROOT}/usr/include"

    for and_runtime in crt1.o crti.o crtn.o libc.a libc.so; do
        install -m 0444 "/usr/lib/x86_64-linux-musl/${and_runtime}" \
            "${INITRD_ROOT}/usr/lib/${and_runtime}"
    done
    install -m 0555 /usr/lib/ld-musl-x86_64.so.1 \
        "${INITRD_ROOT}/lib/ld-musl-x86_64.so.1"
    echo '/lib:/usr/lib' >"${INITRD_ROOT}/etc/ld-musl-x86_64.path"

    musl-gcc -static -O2 -Wall -Wextra -Werror \
        tests/cr_agent_harness.c -o "${INITRD_ROOT}/usr/bin/cr_agent_harness"
    chmod 0555 "${INITRD_ROOT}/usr/bin/cr_agent_harness"
fi

tar --format=ustar --sort=name --owner=0 --group=0 --numeric-owner \
    --mtime='2026-12-08 00:00:00Z' \
    -C "${INITRD_ROOT}" -cf "${OUT_DIR}/initrd.tar" .

# ----------------------------------------------------------------------------
# 2. Standard Linux ext4 image with JBD2 Journal (/boot/ext4.img, 8 MiB)
# ----------------------------------------------------------------------------
EXT4_ROOT="${WORK_DIR}/ext4_root"
mkdir -p "${EXT4_ROOT}/docs" "${EXT4_ROOT}/var"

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
