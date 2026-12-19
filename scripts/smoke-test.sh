#!/usr/bin/env bash
# Headless QEMU BIOS + UEFI (OVMF) serial & -serial none smoke test for VexelOS M3a
# Covers:
# - Disposable-media ATA PIO ext4 persistence + post-QEMU e2fsck -fn (separate from clean fixture)
# - Unwritten extent zero-read/write, 340->341 interior full-leaf split, in-place truncate, JBD2 replay/torn rejection
# - Streaming 4 KiB cat, VFS intermediate dir & confined resolve checks, InitRD hardening
# - Genuine Btrfs ROOT_REF RW+RO subvolumes + btrfs check --readonly exit 0
# - UEFI ISO-Only RAMDisk fallback + BIOS/UEFI -serial none verification
set -euo pipefail

ISO_PATH="${1:-build/vexel-os-smoke.iso}"
TIMEOUT_SECS="${SMOKE_TIMEOUT:-300}"
EXPECTED_EXIT_CODE=33 # isa-debug-exit: (0x10 << 1) | 1

if [[ ! -f "${ISO_PATH}" ]]; then
    echo "ERROR: Smoke test ISO not found: ${ISO_PATH}" >&2
    exit 1
fi

for tool in qemu-system-x86_64 e2fsck debugfs btrfs mkfs.ext4 mkfs.btrfs openssl sha256sum; do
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
HTTPS_SERVER_PID=""
cleanup() {
    if [[ -n "${HTTP_SERVER_PID}" ]]; then
        kill "${HTTP_SERVER_PID}" >/dev/null 2>&1 || true
        wait "${HTTP_SERVER_PID}" >/dev/null 2>&1 || true
    fi
    if [[ -n "${HTTPS_SERVER_PID}" ]]; then
        kill "${HTTPS_SERVER_PID}" >/dev/null 2>&1 || true
        wait "${HTTPS_SERVER_PID}" >/dev/null 2>&1 || true
    fi
    rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

echo "==> [smoke-test] Generating clean baseline ext4 & Btrfs test disk fixtures..."
bash scripts/gen-disk-images.sh "${WORK_DIR}/base"

echo "==> [smoke-test] Verifying clean baseline fixtures (e2fsck -fn + base-fixture read-only btrfs check --readonly + ROOT_REF)..."
e2fsck -fn "${WORK_DIR}/base/ext4.img"
btrfs check --readonly "${WORK_DIR}/base/btrfs.img"
BTRFS_BASE_DUMP="$(btrfs inspect-internal dump-tree -t root "${WORK_DIR}/base/btrfs.img")"
grep -Fq "ROOT_REF" <<<"${BTRFS_BASE_DUMP}"
grep -Fq "RDONLY" <<<"${BTRFS_BASE_DUMP}"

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
        "[PASS] Btrfs CRC32C + B-Tree:"
        "root_refs=2, rw+ro verified"
        "[SMOKE] PASS: M1 assertions verified"
        "[SMOKE] PASS: M2 assertions verified"
        "[SMOKE] PASS: M3a assertions verified"
        "ext4=${expected_src}, btrfs=${expected_src}"
        "[PASS] ELF64 Loader Hardening: W^X + bounds + PT_INTERP/DYNAMIC + entry-range + budget + zero-leak verified"
        "[PASS] Ring 3 /bin/hello.elf:"
        "[PASS] Ring 3 CoW fork() (/bin/cow_demo.elf):"
        "leaked_frames=0"
        "[PASS] Capsicum Capability FD (/bin/cap_demo.elf):"
        "ECAPMODE="
        "[PASS] Ring 3 Fault Containment (/bin/fault_demo.elf):"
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
        "[BENCH][WORKLOAD]"
        "WORKLOAD PASS"
        "[BENCH][AGENT_DEMO]"
        "AGENT DEMO PASS"
        "[BENCH][AGENT_B1]"
        "[BENCH][AGENT_B2]"
        "[BENCH][AGENT_B3]"
        "[BENCH][AGENT_B4]"
        "[BENCH][END] status=ok"
        "[PASS] M7 AI-Native Execution Kernel (demo agent + bench-agent B1-B4):"
        "[PASS] M4 Benchmark Suite (bench-all): 4 suites + workload closure verified (mem+sched+storage+ring3+workload, zero-leak=ok, ext4-clean=ok, sentinel-safe=ok)"
        "[PASS] M7a Review Hardening Regressions:"
        "[PASS] M9a Audit Regressions:"
        "[PASS] M9b Audit Regressions:"
        "[PASS] M5 VMware Console/Scanline/Serial:"
        "[PASS] M12 Execve + Pipe + Cap-IPC + EventPoll (/bin/swarm_demo.elf):"
        "[PASS] M13b Kernel CSPRNG + SYS_GETRANDOM (223) + M12 P2 Polish:"
        "MMAP_DEMO PASS"
        "[PASS] Slice A Stage 2 Storage & Merge Regressions:"
        "[BENCH-CRASH] ext4 JBD2 WAL Power-Loss Fault Injection:"
        "[SELFTEST][M14] PASS"
        "CONTRACT_DEMO PASS"
        "[PASS] Stage 2A AI-Native Contracts & Interactive TTY (/bin/contract_demo.elf):"
        "vexel_pipe_ok"
        "[mini-pi] SNAP_OK snap_id="
        "invalid tool binary stem"
        "quoted_pipe"
        "[Kernel Receipt:"
        "[mini-pi] CHAT_EXIT ok"
        "[PASS] Stage 2B Ring 3 Shell & Mini-Pi Chat REPL (/bin/sh.elf + /bin/mini_pi.elf --chat):"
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
        if grep -Eq '\.(cap_demo|wl|agent_demo_base|b1_base|b1_copy|b1_fork|b1_srccopy|b4_base|m7a_reg_base|m8a_list_base|m9b_reg_base|m14_probe)|m4b_[^[:space:]]*\.tmp|m4_bench\.tmp|mmap_test\.bin' <<<"${DBG_ROOT_LS}"; then
            echo "FAIL [${mode}]: residual scratch file/dir found on ext4!" >&2
            return 1
        fi
        echo "PASS [${mode^^}]: post-QEMU e2fsck -fn exited 0 & persisted ext4 extents verified (zero scratch residue)!"
    fi

    if [[ "${mode}" == "uefi-smp4" ]]; then
        local smp4_markers=(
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
        btrfs check --readonly "${WORK_DIR}/base/btrfs.img"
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
    echo "==> [smoke-test] Running llm_bridge.py --self-test & starting mock bridge on 127.0.0.1:18080 for M8a+M8c SLIRP test..."
    echo "============================================================"
    python3 third_party/mini-pi/bridge/llm_bridge.py --self-test
    python3 third_party/mini-pi/bridge/llm_bridge.py --mode mock --host 127.0.0.1 --port 18080 --quiet >/dev/null 2>&1 &
    HTTP_SERVER_PID=$!

    # Wait until 127.0.0.1:18080 is accepting connections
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
        echo "FAIL [${mode}]: llm_bridge.py --mode mock failed to bind 127.0.0.1:18080" >&2
        return 1
    }

    echo "============================================================"
    echo "==> [smoke-test] Running ${mode^^} boot test (UEFI + ATA + Intel e1000 SLIRP + Mini-Pi, iso=${ISO_PATH})"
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
        -drive "id=atabtrfs,file=${WORK_DIR}/base/btrfs.img,format=raw,if=none,snapshot=on" \
        -device ide-hd,drive=atabtrfs,bus=ide0.0,unit=1 \
        -netdev user,id=n0 \
        -device e1000,netdev=n0 >"${log_file}" 2>&1
    local rc=$?
    set -e

    kill "${HTTP_SERVER_PID}" >/dev/null 2>&1 || true
    wait "${HTTP_SERVER_PID}" >/dev/null 2>&1 || true
    HTTP_SERVER_PID=""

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
        "[mini-pi] Sandbox locked:"
        "[mini-pi] Stats: turns="
        "MINI_PI PASS"
        "[PASS] M8c End-to-End Mini-Pi Coding Agent (/bin/mini_pi.elf):"
        "[PASS] Stage 2B P0-2 Mini-Pi --chat Hub-and-Spoke Containment:"
        "active_tcp=0 buddy_leaked=0 slub_leaked=0"
        "[PASS] M12 Execve + Pipe + Cap-IPC + EventPoll (/bin/swarm_demo.elf):"
        "[PASS] M13b Kernel CSPRNG + SYS_GETRANDOM (223) + M12 P2 Polish:"
        "MMAP_DEMO PASS"
        "[PASS] Slice A Stage 2 Storage & Merge Regressions:"
        "[BENCH-CRASH] ext4 JBD2 WAL Power-Loss Fault Injection:"
        "[SELFTEST][M14] PASS"
        "CONTRACT_DEMO PASS"
        "[PASS] Stage 2A AI-Native Contracts & Interactive TTY (/bin/contract_demo.elf):"
        "vexel_pipe_ok"
        "[mini-pi] SNAP_OK snap_id="
        "invalid tool binary stem"
        "quoted_pipe"
        "[Kernel Receipt:"
        "[mini-pi] CHAT_EXIT ok"
        "[PASS] Stage 2B Ring 3 Shell & Mini-Pi Chat REPL (/bin/sh.elf + /bin/mini_pi.elf --chat):"
        "[SMOKE] PASS: M4 assertions verified"
    )

    for marker in "${net_markers[@]}"; do
        if ! grep -Fq "${marker}" "${log_file}"; then
            echo "FAIL [${mode}]: missing required M8a/M8c network marker '${marker}'" >&2
            return 1
        fi
    done

    if ! grep -Eq '\[mini-pi\] Stats: turns=[1-9][0-9]*' "${log_file}" \
        || ! grep -Eq 'MINI_PI PASS turns=[1-9][0-9]*' "${log_file}"; then
        echo "FAIL [${mode}]: missing dynamic '[mini-pi] Stats: turns=<n>' / 'MINI_PI PASS turns=<n>' marker" >&2
        return 1
    fi

    if grep -Fq "VEXEL_CANARY_SECRET=must_be_blocked_by_checkout_local_secret" "${log_file}"; then
        echo "FAIL [${mode}]: .env canary secret plaintext leaked into serial log!" >&2
        return 1
    fi

    echo "==> [smoke-test] Running post-QEMU 'e2fsck -fn' & debugfs M8c patch verification on disposable ATA ext4 (${mode})..."
    e2fsck -fn "${ext4_work}"
    DBG_APP_RS="$(debugfs -R "cat /.pi_workspace/src/app.rs" "${ext4_work}")"
    grep -Fq "pub fn add(a: i32, b: i32) -> i32" <<<"${DBG_APP_RS}" || {
        echo "FAIL [${mode}]: /.pi_workspace/src/app.rs does not contain committed 'pub fn add(a: i32, b: i32) -> i32'!" >&2
        return 1
    }
    btrfs check --readonly "${WORK_DIR}/base/btrfs.img"
    DBG_NET_LS="$(debugfs -R "ls /" "${ext4_work}")"
    if grep -Eq '\.(cap_demo|wl|agent_demo_base|b1_base|b1_copy|b1_fork|b1_srccopy|b4_base|m7a_reg_base|m8a_list_base|m9b_reg_base|m14_probe)|m4b_[^[:space:]]*\.tmp|m4_bench\.tmp|mmap_test\.bin' <<<"${DBG_NET_LS}"; then
        echo "FAIL [${mode}]: residual scratch file/dir found on ext4!" >&2
        return 1
    fi
    echo "PASS [${mode^^}]: exit code ${rc}, all ${#net_markers[@]} M8a+M8c e1000/DHCP/ping/HTTP/CAP_NET/Mini-Pi markers + debugfs app.rs + e2fsck -fn=0 + btrfs check=0 verified!"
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
    echo "==> [smoke-test] Generating ephemeral ECDSA P-256 cert & injecting /.pi_tls_endpoint (SPKI pin) for Mode 8 (${mode})..."
    echo "============================================================"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -nodes -keyout "${WORK_DIR}/tls.key" -out "${WORK_DIR}/tls.crt" \
        -days 1 -subj "/CN=10.0.2.2" -addext "subjectAltName=IP:10.0.2.2" >/dev/null 2>&1
    local spki_sha256
    spki_sha256="$(openssl x509 -in "${WORK_DIR}/tls.crt" -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum | awk '{print $1}')"
    if [[ ! "${spki_sha256}" =~ ^[0-9a-f]{64}$ ]]; then
        echo "FAIL [${mode}]: invalid SPKI SHA-256 fingerprint '${spki_sha256}'" >&2
        return 1
    fi
    cat >"${WORK_DIR}/pi_tls_endpoint" <<EOF
https://10.0.2.2:18443/v1/chat/completions
pin=${spki_sha256}
EOF
    debugfs -w -R "write ${WORK_DIR}/pi_tls_endpoint /.pi_tls_endpoint" "${ext4_work}" >/dev/null 2>&1
    e2fsck -fn "${ext4_work}"
    debugfs -R "cat /.pi_tls_endpoint" "${ext4_work}" | grep -Fq "pin=${spki_sha256}" || {
        echo "FAIL [${mode}]: /.pi_tls_endpoint missing expected SPKI pin on ${ext4_work}" >&2
        return 1
    }
    echo "==> [smoke-test] Injected /.pi_tls_endpoint (https://10.0.2.2:18443/v1/chat/completions, spki_sha256=${spki_sha256})"

    echo "============================================================"
    echo "==> [smoke-test] Starting mock llm_bridge.py HTTP (:18080 for net_demo) & TLS 1.3 HTTPS (:18443 for mini_pi) for Mode 8 (${mode})..."
    echo "============================================================"
    python3 third_party/mini-pi/bridge/llm_bridge.py --mode mock --host 127.0.0.1 --port 18080 --quiet >/dev/null 2>&1 &
    HTTP_SERVER_PID=$!
    python3 third_party/mini-pi/bridge/llm_bridge.py --mode mock --host 127.0.0.1 --port 18443 \
        --tls-cert "${WORK_DIR}/tls.crt" --tls-key "${WORK_DIR}/tls.key" --quiet >/dev/null 2>&1 &
    HTTPS_SERVER_PID=$!

    python3 -c '
import socket, sys, time
for port in (18080, 18443):
    ok = False
    for _ in range(50):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                ok = True
                break
        except OSError:
            time.sleep(0.05)
    if not ok:
        sys.stderr.write(f"port {port} not listening\n")
        sys.exit(1)
' || {
        echo "FAIL [${mode}]: llm_bridge.py failed to bind 127.0.0.1:18080 and/or 127.0.0.1:18443" >&2
        return 1
    }

    echo "============================================================"
    echo "==> [smoke-test] Running ${mode^^} boot test (UEFI + -smp 4 + AHCI SATA DMA + Intel e1000 IRQ + Mini-Pi TLS 1.3 HTTPS, iso=${ISO_PATH})"
    echo "============================================================"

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
        -drive "id=satabtrfs,file=${WORK_DIR}/base/btrfs.img,format=raw,if=none,snapshot=on" \
        -device ide-hd,drive=satabtrfs,bus=ide.1 \
        -netdev user,id=n0 \
        -device e1000,netdev=n0 >"${log_file}" 2>&1
    local rc=$?
    set -e

    kill "${HTTP_SERVER_PID}" >/dev/null 2>&1 || true
    wait "${HTTP_SERVER_PID}" >/dev/null 2>&1 || true
    HTTP_SERVER_PID=""
    kill "${HTTPS_SERVER_PID}" >/dev/null 2>&1 || true
    wait "${HTTPS_SERVER_PID}" >/dev/null 2>&1 || true
    HTTPS_SERVER_PID=""

    cat "${log_file}"

    if [[ "${rc}" -ne "${EXPECTED_EXIT_CODE}" ]]; then
        echo "FAIL [${mode}]: unexpected QEMU exit code ${rc} (expected ${EXPECTED_EXIT_CODE})" >&2
        return 1
    fi

    local m11_markers=(
        "[VexelOS] SMP: online=4/4 cpus"
        "[VexelOS] AHCI:"
        "[VexelOS] AHCI SATA DMA detected:"
        "ext4=ahci-dma, btrfs=ahci-dma"
        "[VexelOS] NET: Intel e1000"
        "[VexelOS] NET: DHCP ok ip=10.0.2.15"
        "[PASS] M10a SMP + xAPIC/IOAPIC + IPI TLB Shootdown: cpus=4 apic=on ioapic=on"
        "[PASS] M10b Multi-Core SMP Scheduler & Parallel Ring 3: cpus=4 distinct_worker_cpus=4 parallel_ring3=ok"
        "[PASS] M8a Syscall ABI & CAP_NET Policy:"
        "[net_demo.elf] PASS: e1000+DHCP+CAP_NET+HTTP200+REVOKE+FORK_SIGSEGV verified"
        "[PASS] M8a Intel e1000 + TCP/IP + CAP_NET (/bin/net_demo.elf):"
        "[mini-pi] LLM endpoint: https://10.0.2.2:18443/v1/chat/completions (TLS 1.3 pinned)"
        "[mini-pi] Sandbox locked:"
        "allow_net=10.0.2.2:18443 cap_mode=ON"
        "[mini-pi] TLS 1.3 handshake OK (TLS_CHACHA20_POLY1305_SHA256, X25519, spki_pin=verified)"
        "[mini-pi] Stats: turns="
        "MINI_PI PASS"
        "[PASS] M8c End-to-End Mini-Pi Coding Agent (/bin/mini_pi.elf):"
        "[PASS] Stage 2B P0-2 Mini-Pi --chat Hub-and-Spoke Containment:"
        "active_tcp=0 buddy_leaked=0 slub_leaked=0"
        "[PASS] M11 DMA & Hardware IRQ I/O: storage=ahci-dma"
        "[PASS] M12 Execve + Pipe + Cap-IPC + EventPoll (/bin/swarm_demo.elf):"
        "[PASS] M13b Kernel CSPRNG + SYS_GETRANDOM (223) + M12 P2 Polish:"
        "MMAP_DEMO PASS"
        "[PASS] Slice A Stage 2 Storage & Merge Regressions:"
        "[BENCH-CRASH] ext4 JBD2 WAL Power-Loss Fault Injection:"
        "[SELFTEST][M14] PASS"
        "CONTRACT_DEMO PASS"
        "[PASS] Stage 2A AI-Native Contracts & Interactive TTY (/bin/contract_demo.elf):"
        "vexel_pipe_ok"
        "[mini-pi] SNAP_OK snap_id="
        "invalid tool binary stem"
        "quoted_pipe"
        "[Kernel Receipt:"
        "[mini-pi] CHAT_EXIT ok"
        "[PASS] Stage 2B Ring 3 Shell & Mini-Pi Chat REPL (/bin/sh.elf + /bin/mini_pi.elf --chat):"
        "[SMOKE] PASS: M4 assertions verified"
    )

    for marker in "${m11_markers[@]}"; do
        if ! grep -Fq "${marker}" "${log_file}"; then
            echo "FAIL [${mode}]: missing required Mode 8 M11/M13c marker '${marker}'" >&2
            return 1
        fi
    done

    if ! grep -Eq 'M10b Multi-Core SMP Scheduler & Parallel Ring 3: cpus=4 distinct_worker_cpus=4 parallel_ring3=ok resched_ipi=[1-9][0-9]* zero_leak=ok' "${log_file}"; then
        echo "FAIL [${mode}]: M10b SMP4 marker missing non-zero resched_ipi or zero_leak=ok" >&2
        return 1
    fi

    if ! grep -Eq '\[PASS\] M11 DMA & Hardware IRQ I/O: storage=ahci-dma ahci_disks=[1-9][0-9]* ahci_irq=[1-9][0-9]*\([^)]+\) e1000_irq=[1-9][0-9]*\([^)]+\) zero_leak=ok' "${log_file}"; then
        echo "FAIL [${mode}]: M11 marker missing non-zero ahci_irq or e1000_irq or zero_leak=ok" >&2
        return 1
    fi

    if ! grep -Eq '\[mini-pi\] Stats: turns=[1-9][0-9]*' "${log_file}" \
        || ! grep -Eq 'MINI_PI PASS turns=[1-9][0-9]*' "${log_file}"; then
        echo "FAIL [${mode}]: missing dynamic '[mini-pi] Stats: turns=<n>' / 'MINI_PI PASS turns=<n>' marker" >&2
        return 1
    fi

    if grep -Fq "VEXEL_CANARY_SECRET=must_be_blocked_by_checkout_local_secret" "${log_file}"; then
        echo "FAIL [${mode}]: .env canary secret plaintext leaked into Mode 8 serial log!" >&2
        return 1
    fi

    echo "==> [smoke-test] Running post-QEMU 'e2fsck -fn' & debugfs M8c/M11/M13c AHCI DMA persistence verification (${mode})..."
    e2fsck -fn "${ext4_work}"
    DBG_APP_RS="$(debugfs -R "cat /.pi_workspace/src/app.rs" "${ext4_work}")"
    grep -Fq "pub fn add(a: i32, b: i32) -> i32" <<<"${DBG_APP_RS}" || {
        echo "FAIL [${mode}]: /.pi_workspace/src/app.rs does not contain committed 'pub fn add(a: i32, b: i32) -> i32'!" >&2
        return 1
    }
    DBG_STAT_1="$(debugfs -R "stat /m3a_smoke/verified.txt" "${ext4_work}")"
    grep -Fq "Type: regular" <<<"${DBG_STAT_1}"
    DBG_STAT_4="$(debugfs -R "stat /m3a_smoke/interior_split.bin" "${ext4_work}")"
    grep -Fq "Size: 2777096" <<<"${DBG_STAT_4}"
    btrfs check --readonly "${WORK_DIR}/base/btrfs.img"
    DBG_AHCI_LS="$(debugfs -R "ls /" "${ext4_work}")"
    if grep -Eq '\.(cap_demo|wl|agent_demo_base|b1_base|b1_copy|b1_fork|b1_srccopy|b4_base|m7a_reg_base|m8a_list_base|m9b_reg_base|m14_probe)|m4b_[^[:space:]]*\.tmp|m4_bench\.tmp|mmap_test\.bin' <<<"${DBG_AHCI_LS}"; then
        echo "FAIL [${mode}]: residual scratch file/dir found on AHCI ext4!" >&2
        return 1
    fi
    echo "PASS [${mode^^}]: exit code ${rc}, SMP4 + AHCI SATA DMA + e1000 IRQ + Mini-Pi TLS 1.3 HTTPS (X25519+ChaCha20-Poly1305+SPKI pin) + debugfs app.rs + e2fsck -fn=0 + btrfs check=0 verified!"
}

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
echo "==> ALL 8 SMOKE TESTS PASSED: 3 -smp 1 serial modes (BIOS+ATA, UEFI+ATA, UEFI ISO-Only) + 2 -serial none modes (BIOS, UEFI) + 1 M8a+M8c UEFI+ATA+e1000 SLIRP plaintext HTTP mode + 1 M10a+M10b UEFI+ATA -smp 4 multi-core SMP mode + 1 M11+M13c UEFI -smp 4 AHCI SATA DMA + Intel e1000 Hardware IRQ + Mini-Pi TLS 1.3 HTTPS mode (online=4/4, ahci-dma, ahci_irq>0, e1000_irq>0, TLS1.3+SPKI pin, e2fsck=0, btrfs check=0, zero-leak)"
echo "============================================================"
