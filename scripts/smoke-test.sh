#!/usr/bin/env bash
# Headless QEMU BIOS + UEFI (OVMF) serial & -serial none smoke test for VexelOS M3a
# Covers:
# - Disposable-media ATA PIO ext4 persistence + post-QEMU e2fsck -fn (separate from clean fixture)
# - Unwritten extent zero-read/write, 340->341 interior full-leaf split, in-place truncate, JBD2 replay/torn rejection
# - Streaming 4 KiB cat, VFS intermediate dir & confined resolve checks, InitRD hardening
# - UEFI ISO-Only RAMDisk fallback + BIOS/UEFI -serial none verification
set -euo pipefail

ISO_PATH="${1:-build/vexel-os-smoke.iso}"
TIMEOUT_SECS="${SMOKE_TIMEOUT:-600}"
EXPECTED_EXIT_CODE=33 # isa-debug-exit: (0x10 << 1) | 1

if [[ ! -f "${ISO_PATH}" ]]; then
    echo "ERROR: Smoke test ISO not found: ${ISO_PATH}" >&2
    exit 1
fi

for tool in qemu-system-x86_64 e2fsck debugfs mkfs.ext4 python3; do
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
HTTP_SERVER_PID=""
cleanup() {
    if [[ -n "${HTTP_SERVER_PID}" ]]; then
        kill "${HTTP_SERVER_PID}" >/dev/null 2>&1 || true
        wait "${HTTP_SERVER_PID}" >/dev/null 2>&1 || true
    fi
    rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

start_local_http_stub() {
    local mode="$1"
    python3 -c '
import http.server
class ReusableHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
class HealthHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 2.0
    def log_message(self, fmt, *args): pass
    def do_GET(self):
        self.close_connection = True
        body = b"{\"status\":\"ok\",\"service\":\"vexel-m8a-health-ok\"}\n"
        status = 200 if self.path == "/health" else 404
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
        except OSError:
            pass
ReusableHTTPServer(("127.0.0.1", 18080), HealthHandler).serve_forever()
' >/dev/null 2>&1 &
    HTTP_SERVER_PID=$!

    python3 -c '
import socket, sys, time
for _ in range(50):
    try:
        with socket.create_connection(("127.0.0.1", 18080), timeout=0.1):
            sys.exit(0)
    except OSError:
        time.sleep(0.05)
sys.exit(1)
' || {
        echo "FAIL [${mode}]: local HTTP/1.1 stub failed to bind 127.0.0.1:18080" >&2
        return 1
    }
}

stop_local_http_stub() {
    if [[ -n "${HTTP_SERVER_PID}" ]]; then
        kill "${HTTP_SERVER_PID}" >/dev/null 2>&1 || true
        wait "${HTTP_SERVER_PID}" >/dev/null 2>&1 || true
        HTTP_SERVER_PID=""
    fi
}

echo "==> [smoke-test] Generating clean baseline ext4 test disk fixture..."
bash scripts/gen-disk-images.sh "${WORK_DIR}/base"

echo "==> [smoke-test] Verifying clean baseline ext4 fixture (e2fsck -fn)..."
e2fsck -fn "${WORK_DIR}/base/ext4.img"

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
        -net none \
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
        "[PASS] M10a SMP + xAPIC/IOAPIC + IPI TLB Shootdown:"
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
        "streaming cat"
        "[PASS] Page Cache (LRU vs Clock):"
        "[PASS] ext4 RW + Extent Tree:"
        "unwritten-zero + 340->341 interior leaf split ok"
        "[PASS] ext4 JBD2 Recovery:"
        "[PASS] ext4 TxGuard & Checkpoint Safety:"
        "[SMOKE] PASS: M1 assertions verified"
        "[SMOKE] PASS: M2 assertions verified"
        "[SMOKE] PASS: M3a assertions verified"
        "ext4=${expected_src},"
        "[PASS] ELF64 Loader Hardening: W^X + bounds + PT_INTERP/DYNAMIC + entry-range + budget + zero-leak verified"
        "[PASS] Ring 3 /bin/hello.elf:"
        "[PASS] Ring 3 CoW fork() (/bin/bench_syscall.elf):"
        "leaked_frames=0"
        "[PASS] Capsicum Capability FD (O_EXCL+fork probe):"
        "ECAPMODE="
        "[PASS] Ring 3 Fault Containment (synthetic probe):"
        "exit=-11 (SIGSEGV)"
        "[PASS] Ring 3 Spawn/Fork Zero-Leak ("
        "[PASS] waitpid & Syscall Hardening:"
        "[PASS] Capsicum Quotas:"
        "[PASS] Ring 3 FP/SIMD Trap & Return-Frame Containment:"
        "[PASS] M10b Multi-Core SMP Scheduler & Parallel Ring 3:"
        "[SMOKE] PASS: M3b assertions verified"
        "[PASS] M4 Telemetry HUD (F1-F4):"
        "[BENCH][BEGIN]"
        "[BENCH][MEM]"
        "[BENCH][SCHED_POL] policy=RR"
        "[BENCH][SCHED_POL] policy=MLFQ"
        "[BENCH][SCHED_POL] policy=EEVDF"
        "[BENCH][PIP]"
        "[BENCH][CACHE]"
        "[BENCH][EXT4]"
        "[BENCH][RING3_ELF] syscall_getpid iters=1000"
        "[BENCH][RING3_ELF] cow_fault pages=4"
        "[BENCH][RING3]"
        "[BENCH][AGENT_DEMO]"
        "AGENT DEMO PASS"
        "[BENCH][AGENT_B1]"
        "[BENCH][AGENT_B2]"
        "[BENCH][AGENT_B3]"
        "[BENCH][AGENT_B4]"
        "[BENCH][END] status=ok"
        "[PASS] M7 AI-Native Execution Kernel (demo agent + bench-agent B1-B4):"
        "[PASS] M4 Benchmark Suite (bench-all): 5 suites verified (mem+sched+storage+ring3+agent, zero-leak=ok, ext4-clean=ok, sentinel-safe=ok)"
        "[PASS] M7a Review Hardening Regressions:"
        "[PASS] M9a Audit Regressions:"
        "[PASS] M9b Audit Regressions:"
        "[PASS] M5 VMware Console/Scanline/Serial:"
        "[PASS] M12 Execve + Pipe + Cap-IPC + EventPoll (/bin/swarm_demo.elf):"
        "[PASS] M13b Kernel CSPRNG + SYS_GETRANDOM (223) + M12 P2 Polish:"
        "[PASS] Slice E User/Net/TTY/IPC Regressions: E-1(per-tid-poll+pip-epoll) + E-2(tty-fg-strip+dekker) + E-3(ipc-rollback-wake) + E-4(e1000-bss-rx<256B) ok (leaked=0)"
        "MMAP_DEMO PASS"
        "[PASS] Slice A Stage 2 Storage & Merge Regressions:"
        "[BENCH-CRASH] ext4 JBD2 WAL Power-Loss Fault Injection:"
        "[SELFTEST][M14] PASS"
        "[PASS] Workspace 4-Layer Engine (CAS dedup + Timeline commit/branch/rewind/log + SHA-256 3-Way Idempotent Merge + ECAPMODE/EFAULT):"
        "[PASS] Workspace Audit Regressions (nested redirect + quota/peak_pages + full-commit preserve + cross-class rename + closed-domain receipt): cas=0 mem_tier=0"
        "[contract_demo.elf] CHECK5 ok: Workspace commit/log/fork_at/rewind/efault verified"
        "CONTRACT_DEMO PASS"
        "[PASS] Slice D Stage 2 Multi-Core SMP, Scheduler & Domain Reaping Audit Regressions (P1-1, P2-1): buddy_leaked=0 slub_leaked=0 cap_leaked=0 domains=0"
        "[PASS] Stage 2A AI-Native Contracts & Interactive TTY (/bin/contract_demo.elf):"
        "vexel_pipe_ok"
        "quoted_pipe"
        "[wt] rewound sh_wt to #0"
        "[PASS] Stage 2B Ring 3 Shell REPL (/bin/sh.elf):"
        "[PASS] Slice F Interactive Shell 16KiB Guarded-Stack & Cold Bench-Crash Regressions (F-P0-1, F-P2-1):"
        "[PASS] Domain CPU Accounting & Hierarchical Stride+EEVDF Scheduler:"
        "[BENCH_CONCURRENT] SMOKE PASS"
        "[PASS] Mem & Perf Audit (quota rollback + domain tx/lease + history cache=0 scan + ELF RO cache + bench_concurrent smoke): domains=0 cas=0 elf_cache=0 buddy_leaked=0 slub_leaked=0"
        "[PASS] M2 Linux ABI"
        "[PASS] M3 dynamic musl ELF zero_leak=ok"
        "[PASS] M3-B deny peak_pages="
        "[PASS] M3-B allow peak_pages="
        "[PASS] M3-B large peak_pages="
        "[PASS] M1 Linux ABI (musl-static + musl-static-pie + busybox-static + session_view + zero-leak): domains=0 cas=0"
        "[SMOKE] PASS: M4 assertions verified"
    )

    for marker in "${required_markers[@]}"; do
        if ! grep -Fq "${marker}" "${log_file}"; then
            echo "FAIL [${mode}]: missing required serial marker '${marker}'" >&2
            return 1
        fi
    done

    if [[ "${attach_ata}" == "ata" ]]; then
        echo "==> [smoke-test] Running post-QEMU 'e2fsck -fn' on disposable VexelOS-mutated ATA ext4 (${mode})..."
        e2fsck -fn "${ext4_work}"
        echo "==> [smoke-test] Verifying persisted files & extents on disposable ATA ext4 via debugfs..."
        DBG_STAT_1="$(debugfs -R "stat /m3a_smoke/verified.txt" "${ext4_work}")"
        grep -Fq "Type: regular" <<<"${DBG_STAT_1}"
        DBG_STAT_2="$(debugfs -R "stat /m3a_smoke/extent_depth1_a.bin" "${ext4_work}")"
        grep -Fq "Size: 24576" <<<"${DBG_STAT_2}"
        DBG_STAT_3="$(debugfs -R "stat /m3a_smoke/unwritten.bin" "${ext4_work}")"
        grep -Fq "Size: 12288" <<<"${DBG_STAT_3}"
        DBG_STAT_4="$(debugfs -R "stat /m3a_smoke/interior_split.bin" "${ext4_work}")"
        grep -Fq "Size: 2777096" <<<"${DBG_STAT_4}"
        DBG_ROOT_LS="$(debugfs -R "ls /" "${ext4_work}")"
        if grep -Eq '\.(cap_demo|wl|agent_demo_base|b1_base|b1_copy|b1_fork|b1_srccopy|b4_base|m7a_reg_base|m8a_list_base|m9b_reg_base|m14_probe|lfs_reg_base)|m4b_[^[:space:]]*\.tmp|m4_bench\.tmp|mmap_test\.bin' <<<"${DBG_ROOT_LS}"; then
            echo "FAIL [${mode}]: residual scratch file/dir found on ext4!" >&2
            return 1
        fi
        echo "PASS [${mode^^}]: post-QEMU e2fsck -fn exited 0 & persisted ext4 extents verified (zero scratch residue)!"
    fi

    if [[ "${mode}" == "uefi-smp4" ]]; then
        local smp4_markers=(
            "[PASS] M2 Linux ABI (SSE fork/exec, pipe, wait4, ash, signals, pthread, futex, procfs, mmap/mprotect) cpus=4"
            "[VexelOS] SMP: online=4/4 cpus"
            "[PASS] M10a SMP + xAPIC/IOAPIC + IPI TLB Shootdown: cpus=4 apic=on ioapic=on"
            "ticket_sum=40000"
            "[PASS] M10b Multi-Core SMP Scheduler & Parallel Ring 3: cpus=4 distinct_worker_cpus=4 parallel_ring3=ok"
            "zero_leak=ok"
        )
        for marker in "${smp4_markers[@]}"; do
            if ! grep -Fq "${marker}" "${log_file}"; then
                echo "FAIL [${mode}]: missing required M10a/M10b SMP4 marker '${marker}'" >&2
                return 1
            fi
        done
        if ! grep -Eq 'M10b Multi-Core SMP Scheduler & Parallel Ring 3: cpus=4 distinct_worker_cpus=4 parallel_ring3=ok resched_ipi=[1-9][0-9]* zero_leak=ok' "${log_file}"; then
            echo "FAIL [${mode}]: M10b SMP4 marker missing non-zero resched_ipi or zero_leak=ok" >&2
            return 1
        fi
    else
        if ! grep -Fq "[PASS] M10b Multi-Core SMP Scheduler & Parallel Ring 3: cpus=1 distinct_worker_cpus=1 parallel_ring3=ok" "${log_file}"; then
            echo "FAIL [${mode}]: missing required M10b -smp 1 marker" >&2
            return 1
        fi
    fi

    echo "PASS [${mode^^}]: exit code ${rc}, all ${#required_markers[@]} serial markers verified."
}

run_net_case() {
    local mode="uefi-e1000-net"
    local log_file="${WORK_DIR}/smoke-${mode}.log"
    local ext4_work="${WORK_DIR}/ext4-${mode}.img"
    cp "${WORK_DIR}/base/ext4.img" "${ext4_work}"

    echo "============================================================"
    echo "==> [smoke-test] Starting inline Python HTTP/1.1 stub on 127.0.0.1:18080 for Mode 6 (${mode})..."
    echo "============================================================"
    start_local_http_stub "${mode}"

    echo "============================================================"
    echo "==> [smoke-test] Running ${mode^^} boot test (UEFI + ATA + Intel e1000 SLIRP, iso=${ISO_PATH})"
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
        -drive "if=pflash,unit=0,format=raw,file=${OVMF_CODE},readonly=on" \
        -device isa-ide,id=ide0 \
        -drive "id=ataext4,file=${ext4_work},format=raw,if=none" \
        -device ide-hd,drive=ataext4,bus=ide0.0,unit=0 \
        -netdev user,id=n0 \
        -device e1000,netdev=n0 >"${log_file}" 2>&1
    local rc=$?
    set -e

    stop_local_http_stub

    cat "${log_file}"

    if [[ "${rc}" -ne "${EXPECTED_EXIT_CODE}" ]]; then
        echo "FAIL [${mode}]: unexpected QEMU exit code ${rc} (expected ${EXPECTED_EXIT_CODE})" >&2
        return 1
    fi

    local net_markers=(
        "[VexelOS] NET: Intel e1000"
        "[VexelOS] NET: DHCP ok ip=10.0.2.15"
        "[PASS] M10b Multi-Core SMP Scheduler & Parallel Ring 3: cpus=1 distinct_worker_cpus=1 parallel_ring3=ok"
        "[PASS] M8a Syscall ABI & CAP_NET Policy:"
        "[net_demo.elf] CHECK1 ok: DNS resolve('evil.example') blocked with ECAPMODE (-94)"
        "[net_demo.elf] CHECK2 ok: connect(1.1.1.1:80) blocked with ECAPMODE (-94)"
        "[net_demo.elf] CHECK3 ok: allow_net_endpoint tamper (same/diff/0) blocked with ECAPMODE (-94)"
        "[net_demo.elf] CHECK4 ok: HTTP/1.1 GET /health -> 200 OK"
        "[net_demo.elf] CHECK5 ok: CAP_REVOKE(sock_fd) -> write/read EREVOKED (-128)"
        "[net_demo.elf] CHECK6 ok: fork() inherited TCP socket + child SIGSEGV (-11) cleanup verified"
        "[net_demo.elf] PASS: e1000+DHCP+CAP_NET+HTTP200+REVOKE+FORK_SIGSEGV verified"
        "[PASS] M8a Intel e1000 + TCP/IP + CAP_NET (/bin/net_demo.elf):"
        "active_tcp=0 buddy_leaked=0 slub_leaked=0"
        "[PASS] M11 DMA & Hardware IRQ I/O:"
        "[PASS] M12 Execve + Pipe + Cap-IPC + EventPoll (/bin/swarm_demo.elf):"
        "[PASS] M13b Kernel CSPRNG + SYS_GETRANDOM (223) + M12 P2 Polish:"
        "[PASS] Slice E User/Net/TTY/IPC Regressions: E-1(per-tid-poll+pip-epoll) + E-2(tty-fg-strip+dekker) + E-3(ipc-rollback-wake) + E-4(e1000-bss-rx<256B) ok (leaked=0)"
        "MMAP_DEMO PASS"
        "[PASS] Slice A Stage 2 Storage & Merge Regressions:"
        "[BENCH-CRASH] ext4 JBD2 WAL Power-Loss Fault Injection:"
        "[SELFTEST][M14] PASS"
        "[PASS] Workspace 4-Layer Engine (CAS dedup + Timeline commit/branch/rewind/log + SHA-256 3-Way Idempotent Merge + ECAPMODE/EFAULT):"
        "[PASS] Workspace Audit Regressions (nested redirect + quota/peak_pages + full-commit preserve + cross-class rename + closed-domain receipt): cas=0 mem_tier=0"
        "[contract_demo.elf] CHECK5 ok: Workspace commit/log/fork_at/rewind/efault verified"
        "CONTRACT_DEMO PASS"
        "[PASS] Slice D Stage 2 Multi-Core SMP, Scheduler & Domain Reaping Audit Regressions (P1-1, P2-1): buddy_leaked=0 slub_leaked=0 cap_leaked=0 domains=0"
        "[PASS] Stage 2A AI-Native Contracts & Interactive TTY (/bin/contract_demo.elf):"
        "vexel_pipe_ok"
        "quoted_pipe"
        "[wt] rewound sh_wt to #0"
        "[PASS] Stage 2B Ring 3 Shell REPL (/bin/sh.elf):"
        "[PASS] Slice F Interactive Shell 16KiB Guarded-Stack & Cold Bench-Crash Regressions (F-P0-1, F-P2-1):"
        "[PASS] Domain CPU Accounting & Hierarchical Stride+EEVDF Scheduler:"
        "[BENCH_CONCURRENT] SMOKE PASS"
        "[PASS] Mem & Perf Audit (quota rollback + domain tx/lease + history cache=0 scan + ELF RO cache + bench_concurrent smoke): domains=0 cas=0 elf_cache=0 buddy_leaked=0 slub_leaked=0"
        "[PASS] M1 Linux ABI (musl-static + musl-static-pie + busybox-static + session_view + zero-leak): domains=0 cas=0"
        "[SMOKE] PASS: M4 assertions verified"
    )

    for marker in "${net_markers[@]}"; do
        if ! grep -Fq "${marker}" "${log_file}"; then
            echo "FAIL [${mode}]: missing required M8a network marker '${marker}'" >&2
            return 1
        fi
    done

    if ! grep -Eq '\[PASS\] M11 DMA & Hardware IRQ I/O:.*e1000_irq=[1-9][0-9]*\([^)]+\) zero_leak=ok' "${log_file}"; then
        echo "FAIL [${mode}]: missing non-zero e1000_irq or zero_leak=ok in M11 marker" >&2
        return 1
    fi

    echo "==> [smoke-test] Running post-QEMU 'e2fsck -fn' & ext4 cleanliness check (${mode})..."
    e2fsck -fn "${ext4_work}"
    DBG_NET_LS="$(debugfs -R "ls /" "${ext4_work}")"
    if grep -Eq '\.(cap_demo|wl|agent_demo_base|b1_base|b1_copy|b1_fork|b1_srccopy|b4_base|m7a_reg_base|m8a_list_base|m9b_reg_base|m14_probe|lfs_reg_base)|m4b_[^[:space:]]*\.tmp|m4_bench\.tmp|mmap_test\.bin' <<<"${DBG_NET_LS}"; then
        echo "FAIL [${mode}]: residual scratch file/dir found on ext4!" >&2
        return 1
    fi
    echo "PASS [${mode^^}]: exit code ${rc}, all ${#net_markers[@]} M8a e1000/DHCP/ping/HTTP/CAP_NET/e1000_irq markers + e2fsck -fn=0 verified!"
}

run_serial_none_case() {
    local mode="$1"
    shift
    local extra_args=("$@")

    echo "============================================================"
    echo "==> [smoke-test] Running ${mode^^} -serial none boot test (iso=${ISO_PATH})"
    echo "============================================================"

    set +e
    timeout "${TIMEOUT_SECS}" qemu-system-x86_64 \
        -M q35 \
        -m 256M \
        -vga std \
        -cdrom "${ISO_PATH}" \
        -display none \
        -serial none \
        -monitor none \
        -no-reboot \
        -no-shutdown \
        -net none \
        -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
        "${KVM_ARGS[@]}" \
        "${extra_args[@]}" >/dev/null 2>&1
    local rc=$?
    set -e

    if [[ "${rc}" -ne "${EXPECTED_EXIT_CODE}" ]]; then
        echo "FAIL [${mode}-serial-none]: unexpected QEMU exit code ${rc} (expected ${EXPECTED_EXIT_CODE})" >&2
        return 1
    fi
    echo "PASS [${mode^^} -serial none]: exit code ${rc} / no-hang verified (UART disabled; serial markers not applicable)."
}

run_ahci_smp4_net_case() {
    local mode="uefi-smp4-ahci-e1000-irq"
    local log_file="${WORK_DIR}/smoke-${mode}.log"
    local ext4_work="${WORK_DIR}/ext4-${mode}.img"
    cp "${WORK_DIR}/base/ext4.img" "${ext4_work}"

    echo "============================================================"
    echo "==> [smoke-test] Starting inline Python HTTP/1.1 stub on 127.0.0.1:18080 for Mode 8 (${mode})..."
    echo "============================================================"
    start_local_http_stub "${mode}"

    echo "============================================================"
    echo "==> [smoke-test] Running ${mode^^} boot test (UEFI + -smp 4 + AHCI SATA DMA + Intel e1000 IRQ, iso=${ISO_PATH})"
    echo "============================================================"

    truncate -s 64K "${WORK_DIR}/ahci-scratch.raw"

    set +e
    timeout "${TIMEOUT_SECS}" qemu-system-x86_64 \
        -M q35 \
        -smp 4 \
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
        -drive "if=pflash,unit=0,format=raw,file=${OVMF_CODE},readonly=on" \
        -drive "id=sataext4,file=${ext4_work},format=raw,if=none" \
        -device ide-hd,drive=sataext4,bus=ide.0 \
        -drive "id=satascratch,file=${WORK_DIR}/ahci-scratch.raw,format=raw,if=none" \
        -device ide-hd,drive=satascratch,bus=ide.1 \
        -netdev user,id=n0 \
        -device e1000,netdev=n0 >"${log_file}" 2>&1
    local rc=$?
    set -e

    stop_local_http_stub

    cat "${log_file}"

    if [[ "${rc}" -ne "${EXPECTED_EXIT_CODE}" ]]; then
        echo "FAIL [${mode}]: unexpected QEMU exit code ${rc} (expected ${EXPECTED_EXIT_CODE})" >&2
        return 1
    fi

    local m11_markers=(
        "[VexelOS] SMP: online=4/4 cpus"
        "[VexelOS] AHCI:"
        "[VexelOS] AHCI SATA DMA detected:"
        "ext4=ahci-dma,"
        "[VexelOS] NET: Intel e1000"
        "[VexelOS] NET: DHCP ok ip=10.0.2.15"
        "[PASS] M10a SMP + xAPIC/IOAPIC + IPI TLB Shootdown: cpus=4 apic=on ioapic=on"
        "[PASS] M10b Multi-Core SMP Scheduler & Parallel Ring 3: cpus=4 distinct_worker_cpus=4 parallel_ring3=ok"
        "[PASS] M8a Syscall ABI & CAP_NET Policy:"
        "[net_demo.elf] CHECK1 ok: DNS resolve('evil.example') blocked with ECAPMODE (-94)"
        "[net_demo.elf] CHECK4 ok: HTTP/1.1 GET /health -> 200 OK"
        "[net_demo.elf] CHECK5 ok: CAP_REVOKE(sock_fd) -> write/read EREVOKED (-128)"
        "[net_demo.elf] CHECK6 ok: fork() inherited TCP socket + child SIGSEGV (-11) cleanup verified"
        "[net_demo.elf] PASS: e1000+DHCP+CAP_NET+HTTP200+REVOKE+FORK_SIGSEGV verified"
        "[PASS] M8a Intel e1000 + TCP/IP + CAP_NET (/bin/net_demo.elf):"
        "active_tcp=0 buddy_leaked=0 slub_leaked=0"
        "[PASS] M11 DMA & Hardware IRQ I/O: storage=ahci-dma"
        "[PASS] M12 Execve + Pipe + Cap-IPC + EventPoll (/bin/swarm_demo.elf):"
        "[PASS] M13b Kernel CSPRNG + SYS_GETRANDOM (223) + M12 P2 Polish:"
        "[PASS] Slice E User/Net/TTY/IPC Regressions: E-1(per-tid-poll+pip-epoll) + E-2(tty-fg-strip+dekker) + E-3(ipc-rollback-wake) + E-4(e1000-bss-rx<256B) ok (leaked=0)"
        "MMAP_DEMO PASS"
        "[PASS] Slice A Stage 2 Storage & Merge Regressions:"
        "[BENCH-CRASH] ext4 JBD2 WAL Power-Loss Fault Injection:"
        "corruptions=0"
        "[SELFTEST][M14] PASS"
        "[PASS] Workspace 4-Layer Engine (CAS dedup + Timeline commit/branch/rewind/log + SHA-256 3-Way Idempotent Merge + ECAPMODE/EFAULT):"
        "[PASS] Workspace Audit Regressions (nested redirect + quota/peak_pages + full-commit preserve + cross-class rename + closed-domain receipt): cas=0 mem_tier=0"
        "[contract_demo.elf] CHECK5 ok: Workspace commit/log/fork_at/rewind/efault verified"
        "CONTRACT_DEMO PASS"
        "[PASS] Slice D Stage 2 Multi-Core SMP, Scheduler & Domain Reaping Audit Regressions (P1-1, P2-1): buddy_leaked=0 slub_leaked=0 cap_leaked=0 domains=0"
        "[PASS] Stage 2A AI-Native Contracts & Interactive TTY (/bin/contract_demo.elf):"
        "vexel_pipe_ok"
        "quoted_pipe"
        "[wt] rewound sh_wt to #0"
        "[PASS] Stage 2B Ring 3 Shell REPL (/bin/sh.elf):"
        "[PASS] Slice F Interactive Shell 16KiB Guarded-Stack & Cold Bench-Crash Regressions (F-P0-1, F-P2-1):"
        "[PASS] Domain CPU Accounting & Hierarchical Stride+EEVDF Scheduler:"
        "[BENCH_CONCURRENT] SMOKE PASS"
        "[PASS] Mem & Perf Audit (quota rollback + domain tx/lease + history cache=0 scan + ELF RO cache + bench_concurrent smoke): domains=0 cas=0 elf_cache=0 buddy_leaked=0 slub_leaked=0"
        "[PASS] M1 Linux ABI (musl-static + musl-static-pie + busybox-static + session_view + zero-leak): domains=0 cas=0"
        "[SMOKE] PASS: M4 assertions verified"
    )

    for marker in "${m11_markers[@]}"; do
        if ! grep -Fq "${marker}" "${log_file}"; then
            echo "FAIL [${mode}]: missing required Mode 8 M11 marker '${marker}'" >&2
            return 1
        fi
    done

    if ! grep -Eq 'M10b Multi-Core SMP Scheduler & Parallel Ring 3: cpus=4 distinct_worker_cpus=4 parallel_ring3=ok resched_ipi=[1-9][0-9]* zero_leak=ok' "${log_file}"; then
        echo "FAIL [${mode}]: M10b SMP4 marker missing non-zero resched_ipi or zero_leak=ok" >&2
        return 1
    fi

    if ! grep -Eq '\[PASS\] M11 DMA & Hardware IRQ I/O: storage=ahci-dma ahci_disks=2 ahci_irq=[1-9][0-9]*\([^)]+\) e1000_irq=[1-9][0-9]*\([^)]+\) zero_leak=ok' "${log_file}"; then
        echo "FAIL [${mode}]: M11 marker missing ahci_disks=2 or non-zero ahci_irq/e1000_irq or zero_leak=ok" >&2
        return 1
    fi

    echo "==> [smoke-test] Running post-QEMU 'e2fsck -fn' & debugfs M11 AHCI DMA persistence verification (${mode})..."
    e2fsck -fn "${ext4_work}"
    DBG_STAT_1="$(debugfs -R "stat /m3a_smoke/verified.txt" "${ext4_work}")"
    grep -Fq "Type: regular" <<<"${DBG_STAT_1}"
    DBG_STAT_4="$(debugfs -R "stat /m3a_smoke/interior_split.bin" "${ext4_work}")"
    grep -Fq "Size: 2777096" <<<"${DBG_STAT_4}"
    DBG_AHCI_LS="$(debugfs -R "ls /" "${ext4_work}")"
    if grep -Eq '\.(cap_demo|wl|agent_demo_base|b1_base|b1_copy|b1_fork|b1_srccopy|b4_base|m7a_reg_base|m8a_list_base|m9b_reg_base|m14_probe|lfs_reg_base)|m4b_[^[:space:]]*\.tmp|m4_bench\.tmp|mmap_test\.bin' <<<"${DBG_AHCI_LS}"; then
        echo "FAIL [${mode}]: residual scratch file/dir found on AHCI ext4!" >&2
        return 1
    fi
    echo "PASS [${mode^^}]: exit code ${rc}, SMP4 + AHCI SATA DMA (2 ports) + e1000 IRQ + net_demo + 65-pt bench-crash + e2fsck -fn=0 verified!"
}

if [[ "${2:-}" == "--m2" || "${2:-}" == "--m3" ]]; then
    run_case "uefi-smp4" "UEFI" "iso-only" -smp 4 -drive "if=pflash,unit=0,format=raw,file=${OVMF_CODE},readonly=on"
    exit 0
fi

run_case "bios" "X86BIOS" "ata" -boot d
run_case "uefi" "UEFI" "ata" -drive "if=pflash,unit=0,format=raw,file=${OVMF_CODE},readonly=on"
run_case "uefi-iso-only" "UEFI" "iso-only" -drive "if=pflash,unit=0,format=raw,file=${OVMF_CODE},readonly=on"
run_serial_none_case "bios" -boot d
run_serial_none_case "uefi" -drive "if=pflash,unit=0,format=raw,file=${OVMF_CODE},readonly=on"
run_net_case
run_case "uefi-smp4" "UEFI" "ata" -smp 4 -drive "if=pflash,unit=0,format=raw,file=${OVMF_CODE},readonly=on"
run_ahci_smp4_net_case

# Confirm clean baseline ext4 fixture remained untouched
e2fsck -fn "${WORK_DIR}/base/ext4.img" >/dev/null

echo "============================================================"
echo "==> ALL 8 SMOKE TESTS PASSED: 3 -smp 1 serial modes (BIOS+ATA, UEFI+ATA, UEFI ISO-Only) + 2 -serial none modes (BIOS, UEFI) + 1 M8a UEFI+ATA+e1000 SLIRP HTTP mode + 1 M10a+M10b UEFI+ATA -smp 4 multi-core SMP mode + 1 M11 UEFI -smp 4 AHCI SATA DMA (2 ports) + Intel e1000 Hardware IRQ mode (online=4/4, ahci-dma, ahci_disks=2, ahci_irq>0, e1000_irq>0, e2fsck=0, zero-leak)"
echo "============================================================"
