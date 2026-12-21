# VexelOS v0.7.0 Quantitative Microbenchmarks, 5-Group Ablation & Crash-Recovery Report

> Generated automatically by `make bench` (`scripts/run-bench.sh`) executing `bench-all` (core microbenchmarks + 5-group single-factor ablation suite) and 65-point `bench-crash` inside the production VexelOS ISO (`build/vexel-os.iso`) under QEMU (`-M q35 -smp 4`, PCI AHCI SATA DMA). All timing values are measured directly via serialized `lfence; rdtsc; lfence` with pure integer arithmetic.

## 1. Benchmark Environment & Reproducibility

| Parameter | Value |
| :--- | :--- |
| **Timestamp** | `2026-12-21 19:46:33 UTC` |
| **QEMU Version** | `QEMU emulator version 8.2.2 (Debian 1:8.2.2+ds-0ubuntu1.20)` |
| **Machine / SMP / RAM / Video** | `q35` / `4 vCPUs` (`online=4/4`) / `256 MiB` / `-vga std` (GOP 1280×800) |
| **Firmware** | `UEFI (OVMF: /usr/share/OVMF/OVMF_CODE_4M.fd)` |
| **Acceleration** | `KVM (hardware virtualization, -cpu host)` |
| **Storage Backend** | `ext4=RW(ahci-dma)` (AHCI disks=`1`, post-bench `e2fsck -fn` exit `0`) |
| **Guest CPU Telemetry** | `vendor=AuthenticAMD`, `pit_cal=true`, `est_mhz=2494 MHz`, `tsc_hz=2494941900 Hz` |
| **Hardware Protections** | `NXE=true`, `CPUID.PCID=false`, `CR4.PCIDE=false`, `SMEP=true` |
| **Production ISO** | `build/vexel-os.iso` (`sha256=d61429f3b6db497023cc5aa841e279f8987f8e9721c3c23817d4f75edc92edf1`) |
| **Reproducible Command** | `make bench` |

---

## 2. Core Subsystem Microbenchmarks

### 2.1 Memory Subsystem (4 KiB vs 2 MiB Pointer-Chase, Buddy & SLUB)

| Workload | Sample Size | Median (`TSC ticks`) | Spread (`min .. max`, `IQR`) | Latency (`cyc/op`) | Notes |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **4 KiB Paging Pointer-Chase** | 16 × 512 pages | 17937 | 17900 .. 41325 (IQR 25) | 35 | Baseline 4-level PT |
| **2 MiB Huge-Page Pointer-Chase** | 16 × 512 pages | 15425 | 15425 .. 15450 (IQR 25) | 30 | **1.16x** vs 4 KiB |
| **Buddy Order 0 / Order 9** | 512 / 64 ops | — | — | 63 / 67 | `buddy_leaked=0` |
| **SLUB `kmalloc-64` / `kmalloc-512`** | 1024 / 1024 ops | — | — | 124 / 124 | Fast-path slab freelist |

### 2.2 Scheduler (`RR` / `MLFQ` / `EEVDF`) & Bounded 20-Tick Mars Pathfinder PIP

| Policy | Steady Switches | Switch Latency (`cyc/sw`) | `IRQ0 Wake` Avg (`cyc`) | `SemWake2Dispatch` Avg (`cyc`) | `SemWake` Wait (`ticks`) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **RR** | 200 | 446 | 149711612 | 64871297 | 13 |
| **MLFQ** | 200 | 355 | 508 | **2620** | 0 |
| **EEVDF** | 200 | 403 | 1283 | **4989505** | 1 |

- **Mars Pathfinder PIP (20-Tick Trial)**: `PIP OFF` = 22 ticks (548539362 cyc) vs `PIP ON` = 2 ticks (49521075 cyc, `inherits=1`, `restores=1`, **11.0x** ticks / **11.07x** cycles faster).

### 2.3 Storage (`LRU` vs `Clock`, AHCI SATA DMA `ext4` Throughput & 65-Point JBD2 Crash Matrix)

| Metric | Measured Result | Verification |
| :--- | :--- | :--- |
| **Page Cache LRU (`cap=16`, `160` ops)** | hits=96, misses=64, hit rate=**60.0%**, evictions=48 | Isolated empty baseline |
| **Page Cache Clock (`cap=16`, `160` ops)** | hits=72, misses=88, hit rate=**45.0%**, evictions=72 | Isolated empty baseline |
| **AHCI SATA DMA `ext4` Write + `sync_all` (128 KiB)** | `877576214` cyc (`351742` us, **364 KiB/s**) | JBD2 WAL + AHCI DMA flush |
| **Warm-Cache Read + Verify (128 KiB)** | `192050` cyc (`77` us, **1662862 KiB/s**) | `verified=true` |
| **`ext4` Unlink + `sync_all`** | `45975365` cyc (`18427` us) | `cleaned=true` |
| **65-Point JBD2 Power-Loss Fault Injection (`bench-crash`)** | `crash_points=65` (`whole_block=41`, `torn_4k_sector=24`), `jbd2_replays=26`, `torn_rollbacks=4`, `avg_recovery=3340515` cyc | **`corruptions=0`**, `buddy_leaked=0`, `slub_leaked=0` |

### 2.4 Ring 3 Isolation (`SYSCALL`), CoW `fork()` & Zero-Leak Accounting

| Metric | Sample Size | Total Cycles | Average (`cyc/op`) | Status |
| :--- | ---: | ---: | ---: | :--- |
| **Ring 3 `SYS_GETPID` Round-Trip** | 1000 calls | 118175 | **118 cyc/call** | `SYSCALL`/`SYSRET` |
| **Ring 3 `fork()` Address-Space Clone** | 1 fork (4 shared pages) | 146275 | 146275 cyc | `isolated=ok` |
| **Ring 3 CoW Write `#PF` Fault** | 4 pages | 204475 | **51118 cyc/page** | `cow_pf_delta=+6` |
| **Zero-Leak Gate** | `syscalls=+1086` | 13261628 | — | `buddy_leaked=0`, `slub_leaked=0` |

---

## 3. Five-Group Single-Factor Ablation Suite (`bench-agent`)

### 3.1 Group 1 — Workspace Storage 4-Level Progressive Ablation (`N=9`, 32-Layer Commit Depth)

| Storage Level | Branch Create (`med cyc`) | 32-Layer Commit (`med` / `p95 cyc`) | Rewind (`med cyc`) | Physical 4K Pages | CAS Saved Pages | `ext4` Writebacks |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **1. `ext4_full_copy`** | 625082712 | 593158566 (1 snap) | 82096673 | — | 0 | 741 |
| **2. `naive_file_cow`** | 144850 | 199775 / 273275 | 10350 | 546 | 0 | 0 |
| **3. `ovnfs_class_memtier`** | 1562125 | 1859125 / 1918925 | 82575 | 542 | 0 | 0 |
| **4. `layerfs_cas_manifest`** | **1560875** | **4314550 / 4376225** | **30275** (p95 32525) | **26** | **36** | **0** |

### 3.2 Group 2 — Ring 0 `PCB BranchContext` Direct VFS Routing vs. Cross-Task IPC File Service (`288` ops)

| Routing Path | Median (`cyc/op`) | P95 (`cyc/op`) | Speedup |
| :--- | ---: | ---: | :--- |
| **IPC File Service Daemon (cross-task round-trip)** | 17659 | 19403 | 1.00x (baseline) |
| **Ring 0 `PCB BranchContext` Direct VFS** | **5814** | **7253** | **3.03x** faster |

### 3.3 Group 3 — Multi-Worker `2 MiB -> 4 KiB` Template Split & Unified `Session -> ToolCall` Quota Containment

| Configuration (`4` Workers, `N=9`) | Setup + 1-Page Write (`med` / `p95 cyc`) | Physical 4K Pages | Quota & Containment |
| :--- | ---: | ---: | :--- |
| **Independent 4 KiB Private Copies** | 662375 / 713025 | 2048 | Unshared full copies |
| **Shared `2 MiB` Template (`2M->4K` CoW Split)** | **452550 / 455775** | **516** | `unified_quota_ok=true`, `parent_alive=true`, `leaked_pages=0` |

### 3.4 Group 4 — 4-Core SMP Coordinator Wakeup Tail Latency 2×2 Ablation (`N=15`)

| Scheduler & Synchronization Configuration | Median (`cyc`) | P95 (`cyc`) | `PIP` Inherits |
| :--- | ---: | ---: | ---: |
| **1. `RR`** (equal weight, PIP OFF) | 299411975 | 598831925 | 0 |
| **2. `EEVDF`** (equal weight, PIP OFF) | 74876275 | 149705800 | 0 |
| **3. `EEVDF + AgentRole QoS (no PIP)`** | 74892200 | 124777125 | 0 |
| **4. `EEVDF + AgentRole QoS + Transitive RtMutex PIP`** | **36700** | **25014900** | **23** |

### 3.5 Group 5 — 4-Core `AgentDomain` Cross-Core Orphan Reap & Layered Security Overhead

| Metric / Security Layer | Median (`cyc`) | P95 (`cyc`) | Verification |
| :--- | ---: | ---: | :--- |
| **Cross-Core Double-Fork Orphan Atomic Reap (`N=9`)** | **242400** | **20606409** | `naive_survivors=1` → `domain_survivors=0`, `receipt=72 B`, `reaped_total=9` |
| **Layer 0: `bare_lookup`** | 14249 | 14408 | Baseline direct VFS stat |
| **Layer 1: `+capsicum_cap_mode`** | 13889 | 14422 | + Capsicum rights verification |
| **Layer 2: `+ovnfs_class_fence`** | 40885 | 41586 | + BranchContext + PathClass + Fence |
| **Layer 3: `+occ_epoch_check`** | 43143 | 44588 | + Concord monotonic generation check |

- **End-to-End Zero-Leak Verification**: `buddy_leaked=0`, `slub_leaked=0`, `slub_large_leaked=0`, `cas_leaked=0`, `domains_leaked=0` (`PASS`).

---

## 4. Raw Machine-Readable Serial Output

```text
[BENCH][BEGIN] cpu_vendor=AuthenticAMD pit_cal=true est_mhz=2494 tsc_per_tick=24949419 tsc_hz=2494941900 nx=true pcid_cap=false pcide_active=false smep=true
[BENCH][MEM] rounds=16 pages=512 cyc4k_med=17937 cyc4k_min=17900 cyc4k_max=41325 cyc4k_iqr=25 cyc4k_op=35 cyc2m_med=15425 cyc2m_min=15425 cyc2m_max=15450 cyc2m_iqr=25 cyc2m_op=30 speedup_x100=116 buddy_o0_cyc=63 buddy_o9_cyc=67 slub64_cyc=124 slub512_cyc=124 buddy_leaked=0
[BENCH][SCHED_POL] policy=RR steady_sw=200 cyc_per_sw=446 wake_samples=3 wake_avg_cyc=149711612 wake_ticks=18 sem_wake_samples=5 sem_wake_avg_cyc=64871297 sem_wake_ticks=13
[BENCH][SCHED_POL] policy=MLFQ steady_sw=200 cyc_per_sw=355 wake_samples=3 wake_avg_cyc=508 wake_ticks=0 sem_wake_samples=5 sem_wake_avg_cyc=2620 sem_wake_ticks=0
[BENCH][SCHED_POL] policy=EEVDF steady_sw=200 cyc_per_sw=403 wake_samples=3 wake_avg_cyc=1283 wake_ticks=0 sem_wake_samples=5 sem_wake_avg_cyc=4989505 sem_wake_ticks=1
[BENCH][PIP] off_ticks=22 off_cycles=548539362 on_ticks=2 on_cycles=49521075 on_inherits=1 on_restores=1 tick_speedup_x10=110 cyc_speedup_x100=1107
[BENCH][EXT4] blocks=32 bytes=131072 pit_cal=true wr_cycles=877576214 wr_us=351742 wr_kibs=364 rd_cycles=192050 rd_us=77 rd_kibs=1662862 unlink_cycles=45975365 unlink_us=18427 verified=true cleaned=true
[BENCH][CACHE] cap=16 ops=160 lru_hits=96 lru_misses=64 lru_pm=600 lru_evict=48 clock_hits=72 clock_misses=88 clock_pm=450 clock_evict=72
[BENCH][RING3_WARMUP] warming up Ring 3 ELF & slab caches...
[BENCH][RING3_ELF] syscall_getpid iters=1000 total_cycles=116725 avg_cycles=116
[BENCH][RING3_ELF] cow_fault pages=4 total_cycles=231225 avg_cycles=57806
[BENCH][RING3_ELF] fork_clone cycles=135450 isolated=ok
[BENCH][RING3_MEASURED] running /bin/bench_syscall.elf (1000x SYS_GETPID + 4-page CoW fork)...
[BENCH][RING3_ELF] syscall_getpid iters=1000 total_cycles=118175 avg_cycles=118
[BENCH][RING3_ELF] cow_fault pages=4 total_cycles=204475 avg_cycles=51118
[BENCH][RING3_ELF] fork_clone cycles=146275 isolated=ok
[BENCH][RING3] exit=0 syscalls_delta=1086 cow_pf_delta=6 wall_cycles=13261628 buddy_leaked=0 pc_delta=0 slub_leaked=0 slub_large_leaked=0
[BENCH][AGENT_DEMO] exit=0 wall_cyc=173472165 secret_deny=1 capmode_deny=4 role_deny=2 conflict_deny=2 quota_deny=1 fence_masks=1 cow_2m_splits=1 zfree_pages=262 buddy_leaked=0 slub_leaked=0 slub_large_leaked=0 scratch_clean=true status=pass
[BENCH][ABLATION_G1] rounds=9 ext4_create_med=625082712 ext4_create_p95=675985165 ext4_commit_med=593158566 ext4_rewind_med=82096673 ext4_wb=741 naive_create_med=144850 naive_commit32_med=199775 naive_commit32_p95=273275 naive_rewind_med=10350 naive_pages=546 ovnfs_create_med=1562125 ovnfs_commit32_med=1859125 ovnfs_commit32_p95=1918925 ovnfs_rewind_med=82575 ovnfs_pages=542 ovnfs_wb=0 lfs_create_med=1560875 lfs_commit32_med=4314550 lfs_commit32_p95=4376225 lfs_rewind_med=30275 lfs_rewind_p95=32525 lfs_pages=26 lfs_cas_saved=36 lfs_wb=0
[BENCH][ABLATION_G2] ops=288 rounds=9 direct_med=5814 direct_p95=7253 ipc_med=17659 ipc_p95=19403 speedup_x100=303
[BENCH][ABLATION_G3] rounds=9 workers=4 tpl_setup_med=452550 tpl_setup_p95=455775 priv_setup_med=662375 priv_setup_p95=713025 tpl_pages=516 priv_pages=2048 unified_quota_ok=true parent_alive=true leaked_pages=0
[BENCH][ABLATION_G4] cpus=4 samples=15 rr_med=299411975 rr_p95=598831925 eevdf_eq_med=74876275 eevdf_eq_p95=149705800 eevdf_qos_nopip_med=74892200 eevdf_qos_nopip_p95=124777125 eevdf_qos_pip_med=36700 eevdf_qos_pip_p95=25014900 pip_inherits=23
[BENCH][ABLATION_G5] cpus=4 rounds=9 naive_survivors=1 domain_survivors=0 reap_med=242400 reap_p95=20606409 receipt_bytes=72 orphans_reaped_total=9 sec_rounds=15 bare_med=14249 bare_p95=14408 cap_med=13889 cap_p95=14422 fence_med=40885 fence_p95=41586 occ_med=43143 occ_p95=44588 cas_leaked=0 domains_leaked=0 status=ok
[BENCH][AGENT_B1] rounds=3 copy_create_med=722389307 copy_create_us=289542 copy_edit_med=54158201 copy_snapfork_med=814728212 copy_discard_med=888347709 copy_disk_wb=854 src_copy_create_med=312904938 src_copy_create_us=125416 src_copy_disk_wb=165 wt_create_med=347200 wt_create_us=139 wt_edit_med=139375 wt_snapfork_med=14575 wt_discard_med=49400 wt_apply_med=83244400 wt_apply_us=33365 wt_apply_disk_wb=34 wt_gc_drain_med=4900 wt_mem_pages=1 wt_disk_wb=0
[BENCH][AGENT_B2] rounds=9 scan_4k_med=41325 scan_4k_p95=41350 scan_2m_med=15150 scan_2m_p95=15200 split_cow_kib=4 full_copy_kib=2048 cow_2m_splits=1 quota_blocked=true
[BENCH][AGENT_B3] samples=16 rr_sync_med=299340342 rr_sync_p95=299356925 rr_sync_avg=299331743 rr_sync_ops=16 eevdf_sync_med=74868566 eevdf_sync_p95=74878800 eevdf_sync_avg=54598191 eevdf_sync_ops=16 eevdf_pip_sync_med=29425 eevdf_pip_sync_p95=291375 eevdf_pip_sync_avg=88556 eevdf_pip_sync_ops=16 eevdf_pip_sync_inherits=16 eevdf_async_med=27450 eevdf_async_p95=279350 eevdf_async_avg=86850 eevdf_async_ops=16 eevdf_pip_inherits=16
[BENCH][AGENT_B4] rounds=32 direct_med=24300 direct_p95=25675 fenced_med=67825 fenced_p95=79450 overlay_delta=43525 cap_secret_med=650 plain_free_med=125 zfree_med=450 zfree_p95=500 zfree_delta=325 buddy_leaked=0 slub_leaked=0 slub_large_leaked=0 status=ok
[BENCH][END] status=ok
[BENCH-CRASH] ext4 JBD2 WAL Power-Loss Fault Injection: crash_points=65 (whole_block=41, torn_4k_sector=24, traced_writes=40, traced_flushes=12) | state_S0=24 state_S1=32 state_S2=9 | jbd2_replays=26 torn_rollbacks=4 | corruptions=0 | avg_recovery=3340515 cyc | buddy_leaked=0 slub_leaked=0 zero_leak=ok
```
