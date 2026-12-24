#!/usr/bin/env bash
# Automated reproducible quantitative benchmark & 5-group ablation runner (`make bench`).
# Boots the production VexelOS ISO under UEFI/OVMF (-smp 4 -M q35) with PCI AHCI SATA DMA
# ext4 fixture, runs `bench-all` (core microbenchmarks + 5-group single-factor ablation suite)
# and 65-point `bench-crash` JBD2 power-loss recovery matrix, verifies `e2fsck -fn == 0`,
# and atomically writes a clean report to the requested Markdown path.
set -euo pipefail
export PATH="${PATH}:/usr/sbin:/sbin"

ISO_PATH="build/vexel-os.iso"
if [[ "${BENCH_UPDATE_DOCS:-0}" =~ ^(1|true|yes|on)$ ]]; then
    echo "NOTE: BENCH_UPDATE_DOCS=1 is disabled to preserve docs/BENCHMARKS.md; writing microbenchmark report to /tmp/vexel-microbench-report.md instead." >&2
    OUT_MD="/tmp/vexel-microbench-report.md"
else
    OUT_MD="build/bench-report.md"
fi
TIMEOUT_SECS="${BENCH_TIMEOUT:-300}"
SMP_CORES="${BENCH_SMP:-4}"

POS_ARGS=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        --output|-o)
            OUT_MD="${2:?missing value for --output}"
            shift 2
            ;;
        --iso)
            ISO_PATH="${2:?missing value for --iso}"
            shift 2
            ;;
        --smp)
            SMP_CORES="${2:?missing value for --smp}"
            shift 2
            ;;
        *)
            POS_ARGS+=("$1")
            shift
            ;;
    esac
done
if [[ "${#POS_ARGS[@]}" -ge 1 ]]; then
    ISO_PATH="${POS_ARGS[0]}"
fi
if [[ "${#POS_ARGS[@]}" -ge 2 ]]; then
    OUT_MD="${POS_ARGS[1]}"
fi
if [[ "${BENCH_UPDATE_DOCS:-0}" =~ ^(1|true|yes|on)$ && "${OUT_MD}" != "/tmp/vexel-microbench-report.md" ]]; then
    OUT_MD="/tmp/vexel-microbench-report.md"
fi
if [[ "$(realpath -m "${OUT_MD}" 2>/dev/null || echo "${OUT_MD}")" == "$(realpath -m "docs/BENCHMARKS.md" 2>/dev/null || echo "docs/BENCHMARKS.md")" ]]; then
    echo "NOTE: Refusing to overwrite curated docs/BENCHMARKS.md; writing microbenchmark report to /tmp/vexel-microbench-report.md instead." >&2
    OUT_MD="/tmp/vexel-microbench-report.md"
fi

if [[ ! -f "${ISO_PATH}" ]]; then
    echo "ERROR: Production ISO not found: ${ISO_PATH}" >&2
    exit 1
fi

for tool in qemu-system-x86_64 e2fsck python3 sha256sum; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "ERROR: Required tool '${tool}' not found in PATH" >&2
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
ACCEL_MODE="TCG (software emulation)"
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    KVM_ARGS=(-enable-kvm -cpu host)
    ACCEL_MODE="KVM (hardware virtualization, -cpu host)"
fi

WORK_DIR="$(mktemp -d /tmp/vexel-bench.XXXXXX)"
MON_SOCK="${WORK_DIR}/monitor.sock"
SERIAL_LOG="${WORK_DIR}/bench-serial.log"
QEMU_PID=""

cleanup() {
    if [[ -n "${QEMU_PID}" ]] && kill -0 "${QEMU_PID}" 2>/dev/null; then
        kill "${QEMU_PID}" 2>/dev/null || true
        wait "${QEMU_PID}" 2>/dev/null || true
    fi
    rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

echo "==> [bench] Generating disposable ext4 fixture..."
bash scripts/gen-disk-images.sh "${WORK_DIR}/imgs" >/dev/null
EXT4_WORK="${WORK_DIR}/imgs/ext4.img"
e2fsck -fn "${EXT4_WORK}" >/dev/null

ISO_SHA256="$(sha256sum "${ISO_PATH}" | awk '{print $1}')"
QEMU_VER="$(qemu-system-x86_64 --version | head -n 1)"

echo "==> [bench] Booting ${ISO_PATH} under UEFI/OVMF (-M q35 -smp ${SMP_CORES}, AHCI SATA DMA, ${ACCEL_MODE})..."
qemu-system-x86_64 \
    -M q35 \
    -smp "${SMP_CORES}" \
    -m 256M \
    -vga std \
    -drive "if=pflash,unit=0,format=raw,file=${OVMF_CODE},readonly=on" \
    -cdrom "${ISO_PATH}" \
    -drive "id=sataext4,file=${EXT4_WORK},format=raw,if=none" \
    -device ide-hd,drive=sataext4,bus=ide.0 \
    -display none \
    -serial "file:${SERIAL_LOG}" \
    -monitor "unix:${MON_SOCK},server,nowait" \
    -no-reboot \
    -no-shutdown \
    -net none \
    "${KVM_ARGS[@]}" &
QEMU_PID=$!

READY=0
for _ in $(seq 1 90); do
    if [[ -f "${SERIAL_LOG}" ]] && grep -Fq "ready; launching interactive kernel shell" "${SERIAL_LOG}"; then
        READY=1
        break
    fi
    sleep 0.5
done

if [[ "${READY}" -ne 1 ]]; then
    echo "ERROR: Timed out waiting for VexelOS interactive shell readiness" >&2
    cat "${SERIAL_LOG}" 2>/dev/null || true
    exit 1
fi

sleep 0.5
echo "==> [bench] Dispatching 'disk', 'bench-all' (incl. 5-group ablation), and 'bench-crash' (65-pt JBD2)..."

python3 - "${MON_SOCK}" "${SERIAL_LOG}" "${TIMEOUT_SECS}" <<'PY'
import os
import re
import socket
import sys
import time

mon_sock, serial_log, timeout_s = sys.argv[1], sys.argv[2], int(sys.argv[3])

KEY_MAP = {
    ' ': 'spc',
    '-': 'minus',
    '/': 'slash',
    '.': 'dot',
    '_': 'shift-minus',
    '\n': 'ret',
}

def send_text(sock, text):
    for ch in text:
        key = KEY_MAP.get(ch, ch)
        sock.sendall(f"sendkey {key}\n".encode("ascii"))
        time.sleep(0.04)

def wait_regex(pattern, deadline):
    while time.time() < deadline:
        if os.path.exists(serial_log):
            with open(serial_log, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
            m = re.search(pattern, content, flags=re.MULTILINE)
            if m:
                return m
        time.sleep(0.4)
    return None

deadline = time.time() + timeout_s
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
    s.settimeout(10.0)
    s.connect(mon_sock)
    time.sleep(0.2)
    try:
        s.recv(4096)
    except Exception:
        pass

    send_text(s, "disk\n")
    m_disk = wait_regex(r"AHCI HBA:.*disks=\d+", deadline)
    if not m_disk:
        raise SystemExit("ERROR: Timed out waiting for 'disk' AHCI HBA telemetry")

    send_text(s, "bench-all\n")
    m_end = wait_regex(r"^\[BENCH\]\[END\]\s+status=([a-z]+)", deadline)
    if not m_end:
        if os.path.exists(serial_log):
            with open(serial_log, "r", encoding="utf-8", errors="replace") as f:
                tail = f.read().splitlines()[-40:]
            sys.stderr.write("--- Last 40 lines of serial log ---\n" + "\n".join(tail) + "\n")
        raise SystemExit("ERROR: Timed out waiting for '[BENCH][END] status=...'")
    end_status = m_end.group(1)

    send_text(s, "bench-crash\n")
    m_crash = wait_regex(r"^\[BENCH-CRASH\].*zero_leak=([A-Za-z]+)", deadline)
    if not m_crash:
        raise SystemExit("ERROR: Timed out waiting for '[BENCH-CRASH]' completion")

    send_text(s, "irq\n")
    time.sleep(0.5)
    s.sendall(b"quit\n")
    time.sleep(0.3)

if end_status != "ok":
    raise SystemExit(f"ERROR: Benchmark suite reported fail-closed end status={end_status}")
PY

wait "${QEMU_PID}" 2>/dev/null || true
QEMU_PID=""

echo "==> [bench] Verifying post-benchmark mutated AHCI ext4 with 'e2fsck -fn'..."
e2fsck -fn "${EXT4_WORK}"

echo "==> [bench] Raw benchmark markers from serial log:"
grep -E '^\[BENCH(\]|-CRASH\])' "${SERIAL_LOG}"

mkdir -p "$(dirname "${OUT_MD}")"

python3 - "${SERIAL_LOG}" "${OUT_MD}" "${QEMU_VER}" "${OVMF_CODE}" "${ACCEL_MODE}" "${ISO_PATH}" "${ISO_SHA256}" "${SMP_CORES}" <<'PY'
import datetime
import os
import re
import sys

serial_log, out_md, qemu_ver, ovmf_code, accel_mode, iso_path, iso_sha, smp_cores = sys.argv[1:9]

with open(serial_log, "r", encoding="utf-8", errors="replace") as f:
    raw_lines = [line.rstrip("\r\n") for line in f]

def parse_kv(line):
    kv = {}
    for m in re.finditer(r"([A-Za-z0-9_]+)=([^\s,\)]+)", line):
        kv[m.group(1)] = m.group(2)
    return kv

begin = {}
mem = {}
sched_pols = {}
pip = {}
cache = {}
ext4 = {}
ring3 = {}
ring3_syscall = {}
ring3_cow = {}
ring3_fork = {}
agent_demo = {}
agent_b1 = {}
agent_b2 = {}
agent_b3 = {}
agent_b4 = {}
ab_g1 = {}
ab_g2 = {}
ab_g3 = {}
ab_g4 = {}
ab_g5 = {}
crash_kv = {}
ahci_kv = {}
end_kv = {}

ext4_mode = None
ext4_backend = None
smp_online = None

in_measured_ring3 = False
for line in raw_lines:
    if "[VexelOS] SMP:" in line:
        m_smp = re.search(r"online=(\d+/\d+)", line)
        if m_smp:
            smp_online = m_smp.group(1)
    if "Storage" in line and "ext4=" in line:
        m_ext4 = re.search(r"ext4=([A-Z]+)\(([^)]+)\)", line)
        if m_ext4:
            ext4_mode, ext4_backend = m_ext4.group(1), m_ext4.group(2)
    if "AHCI HBA:" in line:
        ahci_kv = parse_kv(line)
    if line.startswith("[BENCH][BEGIN]"):
        begin = parse_kv(line)
    elif line.startswith("[BENCH][MEM]"):
        mem = parse_kv(line)
    elif line.startswith("[BENCH][SCHED_POL]"):
        kv = parse_kv(line)
        if "policy" in kv:
            sched_pols[kv["policy"]] = kv
    elif line.startswith("[BENCH][PIP]"):
        pip = parse_kv(line)
    elif line.startswith("[BENCH][CACHE]"):
        cache = parse_kv(line)
    elif line.startswith("[BENCH][EXT4]"):
        ext4 = parse_kv(line)
    elif line.startswith("[BENCH][RING3_MEASURED]"):
        in_measured_ring3 = True
    elif line.startswith("[BENCH][RING3_ELF]") and in_measured_ring3:
        kv = parse_kv(line)
        if "syscall_getpid" in line:
            ring3_syscall = kv
        elif "cow_fault" in line:
            ring3_cow = kv
        elif "fork_clone" in line:
            ring3_fork = kv
    elif line.startswith("[BENCH][RING3]"):
        ring3 = parse_kv(line)
    elif line.startswith("[BENCH][AGENT_DEMO]"):
        agent_demo = parse_kv(line)
    elif line.startswith("[BENCH][AGENT_B1]"):
        agent_b1 = parse_kv(line)
    elif line.startswith("[BENCH][AGENT_B2]"):
        agent_b2 = parse_kv(line)
    elif line.startswith("[BENCH][AGENT_B3]"):
        agent_b3 = parse_kv(line)
    elif line.startswith("[BENCH][AGENT_B4]"):
        agent_b4 = parse_kv(line)
    elif line.startswith("[BENCH][ABLATION_G1]"):
        ab_g1 = parse_kv(line)
    elif line.startswith("[BENCH][ABLATION_G2]"):
        ab_g2 = parse_kv(line)
    elif line.startswith("[BENCH][ABLATION_G3]"):
        ab_g3 = parse_kv(line)
    elif line.startswith("[BENCH][ABLATION_G4]"):
        ab_g4 = parse_kv(line)
    elif line.startswith("[BENCH][ABLATION_G5]"):
        ab_g5 = parse_kv(line)
    elif line.startswith("[BENCH-CRASH]"):
        crash_kv = parse_kv(line)
    elif line.startswith("[BENCH][END]"):
        end_kv = parse_kv(line)

if ext4_mode != "RW" or ext4_backend != "ahci-dma":
    raise SystemExit(
        f"ERROR: Expected ext4=RW(ahci-dma) in boot log, got ext4={ext4_mode}({ext4_backend}); refusing to write {out_md}"
    )

required = [
    ("BEGIN", begin),
    ("MEM", mem),
    ("SCHED_POL.RR", sched_pols.get("RR")),
    ("SCHED_POL.MLFQ", sched_pols.get("MLFQ")),
    ("SCHED_POL.EEVDF", sched_pols.get("EEVDF")),
    ("PIP", pip),
    ("CACHE", cache),
    ("EXT4", ext4),
    ("RING3_ELF.syscall_getpid", ring3_syscall),
    ("RING3_ELF.cow_fault", ring3_cow),
    ("RING3_ELF.fork_clone", ring3_fork),
    ("RING3", ring3),
    ("AGENT_DEMO", agent_demo),
    ("AGENT_B1", agent_b1),
    ("AGENT_B2", agent_b2),
    ("AGENT_B3", agent_b3),
    ("AGENT_B4", agent_b4),
    ("ABLATION_G1", ab_g1),
    ("ABLATION_G2", ab_g2),
    ("ABLATION_G3", ab_g3),
    ("ABLATION_G4", ab_g4),
    ("ABLATION_G5", ab_g5),
    ("BENCH-CRASH", crash_kv),
    ("END", end_kv),
]
missing = [name for name, val in required if not val]
if missing:
    raise SystemExit(f"ERROR: Missing required benchmark sections in serial output: {missing}")

failures = []
if end_kv.get("status") != "ok":
    failures.append(f"END status={end_kv.get('status')} (expected ok)")
if int(mem.get("buddy_leaked", "1")) != 0:
    failures.append(f"MEM buddy_leaked={mem.get('buddy_leaked')} (expected 0)")
if int(ring3.get("buddy_leaked", "1")) != 0 or int(ring3.get("slub_leaked", "1")) != 0:
    failures.append("RING3 leaked frames or SLUB objects")
if agent_demo.get("status") != "pass":
    failures.append(f"AGENT_DEMO status={agent_demo.get('status')}")
if agent_b4.get("status") != "ok" or int(agent_b4.get("buddy_leaked", "1")) != 0 or int(agent_b4.get("slub_leaked", "1")) != 0:
    failures.append("AGENT_B4 gate or zero-leak check failed")
if int(ab_g1.get("lfs_wb", "1")) != 0 or int(ab_g1.get("lfs_cas_saved", "0")) <= 0:
    failures.append(f"ABLATION_G1 invalid lfs_wb={ab_g1.get('lfs_wb')} or lfs_cas_saved={ab_g1.get('lfs_cas_saved')}")
if ab_g3.get("unified_quota_ok") != "true" or ab_g3.get("parent_alive") != "true" or int(ab_g3.get("leaked_pages", "1")) != 0:
    failures.append("ABLATION_G3 unified quota or zero-leak check failed")
if int(ab_g4.get("pip_inherits", "0")) <= 0:
    failures.append("ABLATION_G4 expected pip_inherits > 0")
if ab_g5.get("status") != "ok" or int(ab_g5.get("domain_survivors", "1")) != 0 or int(ab_g5.get("cas_leaked", "1")) != 0 or int(ab_g5.get("domains_leaked", "1")) != 0:
    failures.append("ABLATION_G5 reap/leak invariant failed")
if int(crash_kv.get("crash_points", "0")) != 65 or int(crash_kv.get("corruptions", "1")) != 0 or int(crash_kv.get("buddy_leaked", "1")) != 0 or int(crash_kv.get("slub_leaked", "1")) != 0:
    failures.append(f"BENCH-CRASH invariant failed: {crash_kv}")

if failures:
    raise SystemExit("ERROR: Benchmark fail-closed gate rejected run:\n  - " + "\n  - ".join(failures))

def fmt_x100(val_str):
    v = int(val_str)
    return f"{v // 100}.{v % 100:02d}x"

def fmt_x10(val_str):
    v = int(val_str)
    return f"{v // 10}.{v % 10}x"

def fmt_pm(val_str):
    v = int(val_str)
    return f"{v // 10}.{v % 10}%"

now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
bench_lines = [l for l in raw_lines if l.startswith("[BENCH]") or l.startswith("[BENCH-CRASH]")]

md = f"""# VexelOS v0.7.0 定量微基准、5 组单因素消融与 65 点掉电恢复实测报告

> 本报告由 `make bench`（`scripts/run-bench.sh`）自动驱动冻结生产镜像 `{iso_path}`，在 QEMU（`-M q35 -smp {smp_cores}`，UEFI/OVMF，PCI AHCI SATA DMA）环境下运行全栈微基准、5 组单因素消融（`bench-all`）与 65 点块层掉电恢复矩阵（`bench-crash`）生成。全部时间开销均通过全序列化 `lfence; rdtsc; lfence` 指令与纯整数运算直接采集，测试后突变 ext4 镜像经宿主机 `e2fsck -fn` 验证退出码为 0。

## 1. 测试环境指纹与复现口径

| 环境参数 | 实测配置值 |
| :--- | :--- |
| 采集时间戳（UTC） | `{now_utc}` |
| QEMU 版本 | `{qemu_ver}` |
| 机型 / 核数 / 内存 / 显卡 | `q35` / {smp_cores} vCPUs（`online={smp_online or smp_cores}`） / 256 MiB / `-vga std`（GOP 1280×800） |
| 引导固件 | UEFI（OVMF `{ovmf_code}`） |
| 虚拟化加速 | `{accel_mode}` |
| 持久化存储后端 | `ext4={ext4_mode}({ext4_backend})`（AHCI 磁盘数 {ahci_kv.get('disks', '1')}，测后 `e2fsck -fn` 退出码 0） |
| 客户机 CPU 遥测 | `vendor={begin.get('cpu_vendor', '?')}`，`pit_cal={begin.get('pit_cal', '?')}`，`est_mhz={begin.get('est_mhz', '?')} MHz`，`tsc_hz={begin.get('tsc_hz', '?')} Hz` |
| 硬件安全特性 | `NXE={begin.get('nx', '?')}`，`CPUID.PCID={begin.get('pcid_cap', '?')}`，`CR4.PCIDE={begin.get('pcide_active', '?')}`，`SMEP={begin.get('smep', '?')}` |
| 冻结生产 ISO | `{iso_path}`（SHA-256 `{iso_sha}`） |
| 一键复现命令 | `make bench` |

## 2. 核心内核子系统微基准

### 2.1 内存管理子系统（4 KiB 对比 2 MiB 指针追逐、Buddy 与 SLUB）

- **负载定义**：4 KiB 与 2 MiB 分页测试采用 {mem['rounds']} 轮交替配对指针追逐，每轮冷 TLB 遍历 {mem['pages']} 页；Buddy Order 0 与 Order 9 分别执行 512 次与 64 次分配释放闭环；SLUB 对 `kmalloc-64` 与 `kmalloc-512` 预热后各执行 1024 次热路径分配释放。

| 测试负载 | 样本规模 | 中位数（TSC 周期） | 分布范围（min .. max，IQR） | 单次延迟（cyc/op） | 说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| 4 KiB 分页指针追逐 | {mem['rounds']} × {mem['pages']} 页 | {int(mem['cyc4k_med']):,} | {int(mem['cyc4k_min']):,} .. {int(mem['cyc4k_max']):,}（IQR {mem['cyc4k_iqr']}） | {mem['cyc4k_op']} | 4 级页表基线 |
| 2 MiB 大页指针追逐 | {mem['rounds']} × {mem['pages']} 页 | {int(mem['cyc2m_med']):,} | {int(mem['cyc2m_min']):,} .. {int(mem['cyc2m_max']):,}（IQR {mem['cyc2m_iqr']}） | {mem['cyc2m_op']} | 较 4 KiB 加速 **{fmt_x100(mem['speedup_x100'])}** |
| Buddy Order 0 / Order 9 | 512 / 64 次 | — | — | {mem['buddy_o0_cyc']} / {mem['buddy_o9_cyc']} | `buddy_leaked={mem['buddy_leaked']}` |
| SLUB `kmalloc-64` / `kmalloc-512` | 1024 / 1024 次 | — | — | {mem['slub64_cyc']} / {mem['slub512_cyc']} | 无锁外扩容快速路径 |

### 2.2 调度策略对比（RR / MLFQ / EEVDF）与 20-Tick 火星探路者 PIP

- **负载定义**：稳态切换统计连续 200 次上下文切换均摊周期；`SemWake2Dispatch` 在 CPU 0 上由后台计算任务 `sem-hog` 在任务态连续 5 轮调用 `Semaphore::up()` 唤醒交互任务 `sem-inter` 并继续占用 CPU；火星探路者试验在 20-tick 有界窗口内对比开启与关闭 PIP 的等待延迟。

| 调度策略 | 稳态切换次数 | 切换延迟（cyc/sw） | IRQ0 唤醒均值（cyc） | `SemWake2Dispatch` 均值（cyc） | 信号量累计等待（ticks） |
| :--- | ---: | ---: | ---: | ---: | ---: |
| RR | {sched_pols['RR']['steady_sw']} | {sched_pols['RR']['cyc_per_sw']} | {int(sched_pols['RR']['wake_avg_cyc']):,} | {int(sched_pols['RR']['sem_wake_avg_cyc']):,} | {sched_pols['RR']['sem_wake_ticks']} |
| MLFQ | {sched_pols['MLFQ']['steady_sw']} | {sched_pols['MLFQ']['cyc_per_sw']} | {int(sched_pols['MLFQ']['wake_avg_cyc']):,} | **{int(sched_pols['MLFQ']['sem_wake_avg_cyc']):,}** | {sched_pols['MLFQ']['sem_wake_ticks']} |
| EEVDF | {sched_pols['EEVDF']['steady_sw']} | {sched_pols['EEVDF']['cyc_per_sw']} | {int(sched_pols['EEVDF']['wake_avg_cyc']):,} | **{int(sched_pols['EEVDF']['sem_wake_avg_cyc']):,}** | {sched_pols['EEVDF']['sem_wake_ticks']} |

- **火星探路者 PIP 对比（20-Tick 试验）**：PIP 关闭时等待 {pip['off_ticks']} ticks（{int(pip['off_cycles']):,} cyc），PIP 开启后降至 **{pip['on_ticks']} ticks（{int(pip['on_cycles']):,} cyc）**，`inherits={pip['on_inherits']}`、`restores={pip['on_restores']}`，节拍加速 **{fmt_x10(pip['tick_speedup_x10'])}**、周期加速 **{fmt_x100(pip['cyc_speedup_x100'])}**。

### 2.3 存储栈（LRU 对比 Clock、AHCI SATA DMA 吞吐与 65 点掉电矩阵）

- **负载定义**：Page Cache 在独立空白内存盘（容量 {cache['cap']} 页）上执行 {cache['ops']} 次相同工作集轨迹访问对比 LRU 与 Clock；ext4 测试经 PCI AHCI SATA DMA 顺序写入 {int(ext4['bytes']) // 1024} KiB 并刷盘，随后执行热缓存读回校验与删除；65 点掉电矩阵对两笔原子事务的整块与跨扇区撕裂切面逐一重启两趟 JBD2 恢复。

| 评测指标 | 实测结果 | 核验状态 |
| :--- | :--- | :--- |
| Page Cache LRU（容量 {cache['cap']} 页、{cache['ops']} 次访问） | 命中 {cache['lru_hits']}、缺失 {cache['lru_misses']}、命中率 **{fmt_pm(cache['lru_pm'])}**、淘汰 {cache['lru_evict']} | 独立空白基线 |
| Page Cache Clock（容量 {cache['cap']} 页、{cache['ops']} 次访问） | 命中 {cache['clock_hits']}、缺失 {cache['clock_misses']}、命中率 **{fmt_pm(cache['clock_pm'])}**、淘汰 {cache['clock_evict']} | 独立空白基线 |
| AHCI SATA DMA ext4 写入并刷盘（{int(ext4['bytes']) // 1024} KiB） | {int(ext4['wr_cycles']):,} cyc（{int(ext4['wr_us']):,} us，**{int(ext4['wr_kibs']):,} KiB/s**） | JBD2 WAL 加 AHCI DMA 刷盘 |
| 热缓存读回并逐字节校验（{int(ext4['bytes']) // 1024} KiB） | {int(ext4['rd_cycles']):,} cyc（{int(ext4['rd_us']):,} us，**{int(ext4['rd_kibs']):,} KiB/s**） | `verified={ext4['verified']}` |
| ext4 删除文件并刷盘 | {int(ext4['unlink_cycles']):,} cyc（{int(ext4['unlink_us']):,} us） | `cleaned={ext4['cleaned']}` |
| 65 点 JBD2 掉电与撕裂故障注入（`bench-crash`） | `crash_points={crash_kv['crash_points']}`（整块 {crash_kv['whole_block']}、跨扇区撕裂 {crash_kv['torn_4k_sector']}），`jbd2_replays={crash_kv['jbd2_replays']}`，`torn_rollbacks={crash_kv['torn_rollbacks']}`，平均恢复 {int(crash_kv['avg_recovery']):,} cyc | **`corruptions={crash_kv['corruptions']}`**，零泄漏，`e2fsck -fn == 0` |

### 2.4 Ring 3 隔离（SYSCALL）、写时复制 fork 与零泄漏核算

| 评测指标 | 样本规模 | 总周期 | 均值（cyc/op） | 状态 |
| :--- | ---: | ---: | ---: | :--- |
| Ring 3 `SYS_GETPID` 往返 | {ring3_syscall['iters']} 次 | {int(ring3_syscall['total_cycles']):,} | **{ring3_syscall['avg_cycles']} cyc/call** | SYSCALL / SYSRET |
| Ring 3 `fork` 地址空间克隆 | 1 次（4 共享页） | {int(ring3_fork['cycles']):,} | {int(ring3_fork['cycles']):,} cyc | `isolated={ring3_fork.get('isolated', 'ok')}` |
| Ring 3 CoW 写保护缺页 | {ring3_cow['pages']} 页 | {int(ring3_cow['total_cycles']):,} | **{int(ring3_cow['avg_cycles']):,} cyc/page** | `cow_pf_delta=+{ring3['cow_pf_delta']}` |
| 全路径零泄漏门禁 | `syscalls=+{ring3['syscalls_delta']}` | {int(ring3['wall_cycles']):,} | — | `buddy_leaked={ring3['buddy_leaked']}`，`slub_leaked={ring3['slub_leaked']}` |

## 3. 五组单因素消融实验（`bench-agent`）

### 3.1 消融组 1：工作区存储 4 级递进对比（N={ab_g1['rounds']}，32 层提交深度）

| 存储层级 | 分支创建中位数（cyc） | 32 层提交（med / p95 cyc） | 回滚中位数（cyc） | 物理 4K 页 | CAS 省页 | ext4 盘回写 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1. `ext4_full_copy` | {int(ab_g1['ext4_create_med']):,} | {int(ab_g1['ext4_commit_med']):,}（单快照） | {int(ab_g1['ext4_rewind_med']):,} | — | 0 | {ab_g1['ext4_wb']} |
| 2. `naive_file_cow` | {int(ab_g1['naive_create_med']):,} | {int(ab_g1['naive_commit32_med']):,} / {int(ab_g1['naive_commit32_p95']):,} | {int(ab_g1['naive_rewind_med']):,} | {ab_g1['naive_pages']} | 0 | 0 |
| 3. `mem_snapshot_copy` | {int(ab_g1['mem_snapshot_copy_create_med']):,} | {int(ab_g1['mem_snapshot_copy_commit32_med']):,} / {int(ab_g1['mem_snapshot_copy_commit32_p95']):,} | {int(ab_g1['mem_snapshot_copy_rewind_med']):,} | {ab_g1['mem_snapshot_copy_pages']} | 0 | {ab_g1['mem_snapshot_copy_wb']} |
| 4. `workspace_cas_manifest` | **{int(ab_g1['lfs_create_med']):,}** | **{int(ab_g1['lfs_commit32_med']):,} / {int(ab_g1['lfs_commit32_p95']):,}** | **{int(ab_g1['lfs_rewind_med']):,}**（p95 {int(ab_g1['lfs_rewind_p95']):,}） | **{ab_g1['lfs_pages']}** | **{ab_g1['lfs_cas_saved']}** | **{ab_g1['lfs_wb']}** |

### 3.2 消融组 2：Ring 0 `PCB BranchContext` 直接路由对比跨任务 IPC 文件服务（{ab_g2['ops']} 次操作）

| 路径路由方式 | 中位数（cyc/op） | P95（cyc/op） | 加速比 |
| :--- | ---: | ---: | :--- |
| 跨任务 IPC 文件服务守护进程 | {int(ab_g2['ipc_med']):,} | {int(ab_g2['ipc_p95']):,} | 1.00×（基线） |
| Ring 0 `PCB BranchContext` 直接 VFS 路由 | **{int(ab_g2['direct_med']):,}** | **{int(ab_g2['direct_p95']):,}** | **{fmt_x100(ab_g2['speedup_x100'])}** |

### 3.3 消融组 3：{ab_g3['workers']} Worker 共享 2 MiB 模板写时裂变与双路统一配额（N={ab_g3['rounds']}）

| 内存配置（{ab_g3['workers']} Workers，N={ab_g3['rounds']}） | 准备与单页写（med / p95 cyc） | 物理 4K 页 | 配额与零连坐验证 |
| :--- | ---: | ---: | :--- |
| 独立 4 KiB 私有拷贝 | {int(ab_g3['priv_setup_med']):,} / {int(ab_g3['priv_setup_p95']):,} | {int(ab_g3['priv_pages']):,} | 4 份全量副本 |
| 共享 2 MiB 模板（2M→4K 写时裂变） | **{int(ab_g3['tpl_setup_med']):,} / {int(ab_g3['tpl_setup_p95']):,}** | **{int(ab_g3['tpl_pages']):,}** | `unified_quota_ok={ab_g3['unified_quota_ok']}`，`parent_alive={ab_g3['parent_alive']}`，`leaked_pages={ab_g3['leaked_pages']}` |

### 3.4 消融组 4：{ab_g4['cpus']} 核 SMP 协调者唤醒尾延迟 2×2 消融（N={ab_g4['samples']}）

| 调度与同步配置 | 中位数（cyc） | P95（cyc） | PIP 继承次数 |
| :--- | ---: | ---: | ---: |
| 1. RR（等权，PIP 关闭） | {int(ab_g4['rr_med']):,} | {int(ab_g4['rr_p95']):,} | 0 |
| 2. EEVDF（等权，PIP 关闭） | {int(ab_g4['eevdf_eq_med']):,} | {int(ab_g4['eevdf_eq_p95']):,} | 0 |
| 3. EEVDF + AgentRole QoS（PIP 关闭） | {int(ab_g4['eevdf_qos_nopip_med']):,} | {int(ab_g4['eevdf_qos_nopip_p95']):,} | 0 |
| 4. EEVDF + AgentRole QoS + 传递性 RtMutex PIP | **{int(ab_g4['eevdf_qos_pip_med']):,}** | **{int(ab_g4['eevdf_qos_pip_p95']):,}** | **{ab_g4['pip_inherits']}** |

### 3.5 消融组 5：{ab_g5['cpus']} 核 `AgentDomain` 跨核孤儿收割与分层安全开销（N={ab_g5['rounds']} / N={ab_g5['sec_rounds']}）

| 评测项 / 安全叠加层 | 中位数（cyc） | P95（cyc） | 核验结论 |
| :--- | ---: | ---: | :--- |
| 4 核双层 fork 孤儿原子收割（N={ab_g5['rounds']}） | **{int(ab_g5['reap_med']):,}** | **{int(ab_g5['reap_p95']):,}** | `naive_survivors={ab_g5['naive_survivors']}` → `domain_survivors={ab_g5['domain_survivors']}`，`receipt={ab_g5['receipt_bytes']} B`，`reaped_total={ab_g5['orphans_reaped_total']}` |
| Layer 0：`bare_lookup`（直查基线） | {int(ab_g5['bare_med']):,} | {int(ab_g5['bare_p95']):,} | VFS 基础 `stat` |
| Layer 1：`+capsicum_cap_mode` | {int(ab_g5['cap_med']):,} | {int(ab_g5['cap_p95']):,} | Capsicum 能力位核验（近似零开销） |
| Layer 2：`+path_class_fence` | {int(ab_g5['fence_med']):,} | {int(ab_g5['fence_p95']):,} | 增加 BranchContext 规范化、路径分类与围栏校验 |
| Layer 3：`+occ_epoch_check` | {int(ab_g5['occ_med']):,} | {int(ab_g5['occ_p95']):,} | 增加单调纪元 OCC 校验 |

- **全栈零泄漏门禁**：`buddy_leaked={agent_b4['buddy_leaked']}`、`slub_leaked={agent_b4['slub_leaked']}`、`slub_large_leaked={agent_b4['slub_large_leaked']}`、`cas_leaked={ab_g5['cas_leaked']}`、`domains_leaked={ab_g5['domains_leaked']}`（PASS）。

## 4. 机器可读原始串口输出归档

```text
{chr(10).join(bench_lines)}
```
"""

out_dir = os.path.dirname(os.path.abspath(out_md))
if out_dir:
    os.makedirs(out_dir, exist_ok=True)
tmp_out = f"{out_md}.tmp.{os.getpid()}"
with open(tmp_out, "w", encoding="utf-8") as f:
    f.write(md)
os.replace(tmp_out, out_md)

print(f"==> [bench] Successfully generated {out_md} ({len(bench_lines)} structured markers verified, all fail-closed gates passed)")
PY
