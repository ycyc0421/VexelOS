# VexelOS v0.7.0 定量微基准、5 组单因素消融与 65 点掉电恢复实测报告

> 本报告由 `make bench`（`scripts/run-bench.sh`）自动驱动冻结生产镜像 `build/vexel-os.iso`，在 QEMU（`-M q35 -smp 4`，UEFI/OVMF + KVM，PCI AHCI SATA DMA）环境下运行全栈微基准、5 组单因素消融（`bench-all`）与 65 点块层掉电恢复矩阵（`bench-crash`）生成。全部时间开销均通过全序列化 `lfence; rdtsc; lfence` 指令与纯整数运算直接采集，测试后突变 ext4 镜像经宿主机 `e2fsck -fn` 验证退出码为 0。

## 1. 测试环境指纹与复现口径

| 环境参数 | 实测配置值 |
| :--- | :--- |
| 采集时间戳（UTC） | `2026-12-21 19:46:33 UTC` |
| QEMU 版本 | `QEMU emulator version 8.2.2 (Debian 1:8.2.2+ds-0ubuntu1.20)` |
| 机型 / 核数 / 内存 / 显卡 | `q35` / 4 vCPUs（`online=4/4`） / 256 MiB / `-vga std`（GOP 1280×800） |
| 引导固件 | UEFI（OVMF `/usr/share/OVMF/OVMF_CODE_4M.fd`） |
| 虚拟化加速 | KVM 硬件虚拟化（`-cpu host`） |
| 持久化存储后端 | `ext4=RW(ahci-dma)`（AHCI 磁盘数 1，测后 `e2fsck -fn` 退出码 0） |
| 客户机 CPU 遥测 | `vendor=AuthenticAMD`，`pit_cal=true`，`est_mhz=2494 MHz`，`tsc_hz=2494941900 Hz` |
| 硬件安全特性 | `NXE=true`，`CPUID.PCID=false`，`CR4.PCIDE=false`，`SMEP=true` |
| 冻结生产 ISO | `build/vexel-os.iso`（SHA-256 `e97b163074741b857525011a85ba1405f875f50072cb1ce4a656d30c3945ddb0`） |
| 一键复现命令 | `make bench` |

## 2. 核心内核子系统微基准

### 2.1 内存管理子系统（4 KiB 对比 2 MiB 指针追逐、Buddy 与 SLUB）

- **负载定义**：4 KiB 与 2 MiB 分页测试采用 16 轮交替配对指针追逐，每轮冷 TLB 遍历 512 页以消除测试顺序与预热偏差；Buddy Order 0 与 Order 9 分别执行 512 次与 64 次分配释放闭环；SLUB 对 `kmalloc-64` 与 `kmalloc-512` 预热后各执行 1024 次热路径分配释放。

| 测试负载 | 样本规模 | 中位数（TSC 周期） | 分布范围（min .. max，IQR） | 单次延迟（cyc/op） | 说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| 4 KiB 分页指针追逐 | 16 × 512 页 | 17,937 | 17,900 .. 41,325（IQR 25） | 35 | 4 级页表基线 |
| 2 MiB 大页指针追逐 | 16 × 512 页 | 15,425 | 15,425 .. 15,450（IQR 25） | 30 | 较 4 KiB 加速 **1.16×** |
| Buddy Order 0 / Order 9 | 512 / 64 次 | — | — | 63 / 67 | `buddy_leaked=0` |
| SLUB `kmalloc-64` / `kmalloc-512` | 1024 / 1024 次 | — | — | 124 / 124 | 无锁外扩容快速路径 |

### 2.2 调度策略对比（RR / MLFQ / EEVDF）与 20-Tick 火星探路者 PIP

- **负载定义**：稳态切换统计连续 200 次上下文切换均摊周期；`SemWake2Dispatch` 在 CPU 0 上由后台计算任务 `sem-hog`（nice 0、slice 8，先预热消耗 10 ticks）在非中断任务态连续 5 轮调用 `Semaphore::up()` 唤醒阻塞中的交互任务 `sem-inter`（nice -2、slice 2）并继续占用 CPU；火星探路者试验在 20-tick 有界窗口内对比开启与关闭 PIP 时高优先级任务的等待延迟。

| 调度策略 | 稳态切换次数 | 切换延迟（cyc/sw） | IRQ0 唤醒均值（cyc） | `SemWake2Dispatch` 均值（cyc） | 信号量累计等待（ticks） |
| :--- | ---: | ---: | ---: | ---: | ---: |
| RR | 200 | 446 | 149,711,612 | 64,871,297 | 13 |
| MLFQ | 200 | 355 | 508 | **2,620** | 0 |
| EEVDF | 200 | 403 | 1,283 | **4,989,505** | 1 |

- **火星探路者 PIP 对比（20-Tick 试验）**：PIP 关闭时等待 22 ticks（548,539,362 cyc），PIP 开启后降至 **2 ticks（49,521,075 cyc）**，`inherits=1`、`restores=1`，节拍加速 **11.0×**、周期加速 **11.07×**。
- **机理简析（EEVDF 与 MLFQ 唤醒均值差异）**：2.495 GHz 100 Hz 时钟下单 tick 为 24,949,419 周期，其五分之一恰好为 4,989,884 周期。EEVDF 在 5 轮样本中有 4 轮在 `Semaphore::up()` 内完成微秒级即时抢占，仅 1 轮因运行中的 `sem-hog` 仍满足公平资格与虚拟截止期条件而延至下一个 tick 切换；MLFQ 只要队列级别更高即无条件抢占，故 5 轮均为 0 tick，而 RR 累计等待 13 ticks。

### 2.3 存储栈（LRU 对比 Clock、AHCI SATA DMA 吞吐与 65 点掉电矩阵）

- **负载定义**：Page Cache 在独立空白内存盘（64 块空间、缓存容量 16 页）上执行 160 次相同工作集访问轨迹对比 LRU 与 Clock；ext4 吞吐测试通过 PCI AHCI SATA DMA 顺序写入 32 块（128 KiB）并调用 `sync_all` 刷盘，随后执行热缓存读回校验与删除刷盘；65 点掉电矩阵在两笔原子写时分配事务（40 次块写、12 次硬件刷盘）的 41 个整块写切面与 24 个 4 KiB 跨扇区撕裂切面逐一截断磁盘，重启两趟 JBD2 恢复并校验文件系统收敛至合法原子状态 S0、S1 或 S2。

| 评测指标 | 实测结果 | 核验状态 |
| :--- | :--- | :--- |
| Page Cache LRU（容量 16 页、160 次访问） | 命中 96、缺失 64、命中率 **60.0%**、淘汰 48 | 独立空白基线 |
| Page Cache Clock（容量 16 页、160 次访问） | 命中 72、缺失 88、命中率 **45.0%**、淘汰 72 | 独立空白基线 |
| AHCI SATA DMA ext4 写入并刷盘（128 KiB） | 877,576,214 cyc（351,742 us，**364 KiB/s**） | JBD2 WAL 加 AHCI DMA 刷盘 |
| 热缓存读回并逐字节校验（128 KiB） | 192,050 cyc（77 us，**1,662,862 KiB/s**） | `verified=true` |
| ext4 删除文件并刷盘 | 45,975,365 cyc（18,427 us） | `cleaned=true` |
| 65 点 JBD2 掉电与撕裂故障注入（`bench-crash`） | `crash_points=65`（整块 41、跨扇区撕裂 24），`state_S0=24 / S1=32 / S2=9`，`jbd2_replays=26`，`torn_rollbacks=4`，平均恢复 3,340,515 cyc | **`corruptions=0`**，零泄漏，`e2fsck -fn == 0` |

### 2.4 Ring 3 隔离（SYSCALL）、写时复制 fork 与零泄漏核算

- **负载定义**：先执行一次完整预热以排除冷页表与 Slab 首次分配干扰，随后运行 `/bin/bench_syscall.elf` 采集 1000 次 `SYS_GETPID` 往返、1 次 4 共享页 `fork` 地址空间克隆与 4 页 CoW 写保护缺页。

| 评测指标 | 样本规模 | 总周期 | 均值（cyc/op） | 状态 |
| :--- | ---: | ---: | ---: | :--- |
| Ring 3 `SYS_GETPID` 往返 | 1000 次 | 118,175 | **118 cyc/call** | SYSCALL / SYSRET |
| Ring 3 `fork` 地址空间克隆 | 1 次（4 共享页） | 146,275 | 146,275 cyc | `isolated=ok` |
| Ring 3 CoW 写保护缺页 | 4 页 | 204,475 | **51,118 cyc/page** | `cow_pf_delta=+6` |
| 全路径零泄漏门禁 | `syscalls=+1086` | 13,261,628 | — | `buddy_leaked=0`，`slub_leaked=0` |

## 3. 五组单因素消融实验（`bench-agent`）

### 3.1 消融组 1：工作区存储 4 级递进对比（N=9，32 层提交深度）

- **负载定义**：基线工作区包含 4 个 2 KiB 源码文件、1 个 64 KiB 大源码文件 `big.rs` 与 4 个 4 KiB 缓存对象；每轮先执行 1 轮预热再测 9 轮，深度 32 层提交中前 2 步向 `big.rs` 写入 4 KiB 补丁，后 30 步更新 `mod_0.rs` 并提交，最后回滚至首个提交节点。

| 存储层级 | 分支创建中位数（cyc） | 32 层提交（med / p95 cyc） | 回滚中位数（cyc） | 物理 4K 页 | CAS 省页 | ext4 盘回写 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1. `ext4_full_copy` | 625,082,712 | 593,158,566（单快照） | 82,096,673 | — | 0 | 741 |
| 2. `naive_file_cow` | 144,850 | 199,775 / 273,275 | 10,350 | 546 | 0 | 0 |
| 3. `ovnfs_class_memtier` | 1,562,125 | 1,859,125 / 1,918,925 | 82,575 | 542 | 0 | 0 |
| 4. `layerfs_cas_manifest` | **1,560,875** | **4,314,550 / 4,376,225** | **30,275**（p95 32,525） | **26** | **36** | **0** |

- **机理简析**：相比全盘拷贝，内存态页级 CAS 工作区层（`fs/layerfs`）将分支创建加速 **400×** 且探索期盘回写归零。第 4 级 32 层提交耗时（约 1.73 ms）高于无哈希去重方案，源于零 SIMD 约束下纯 32 位整型 SHA-256 与每层扁平 Manifest 复合计算；用 1.73 ms 一次性算力换取常驻物理页从 542–546 页压缩至 **26 页（21× 省页，CAS 去重省 36 页）** 并令回滚比第 3 级快 **2.7×**，是高密度多沙箱防 OOM 的核心权衡。

### 3.2 消融组 2：Ring 0 `PCB BranchContext` 直接路由对比跨任务 IPC 文件服务（288 次操作）

- **负载定义**：9 轮 × 32 次打开并读取工作区文件（共 288 ops），对比内核进程控制块直通 VFS 与双信号量跨任务文件服务守护进程。

| 路径路由方式 | 中位数（cyc/op） | P95（cyc/op） | 加速比 |
| :--- | ---: | ---: | :--- |
| 跨任务 IPC 文件服务守护进程 | 17,659 | 19,403 | 1.00×（基线） |
| Ring 0 `PCB BranchContext` 直接 VFS 路由 | **5,814** | **7,253** | **3.03×** |

### 3.3 消融组 3：4 Worker 共享 2 MiB 模板写时裂变与双路统一配额（N=9）

- **负载定义**：4 个并发 Worker 分别映射共享只读 2 MiB 模板并各自写入 1 个不同 4 KiB 页，与 4 份独立 2 MiB 私有拷贝对比；随后构建 Session（32 页）派生 ToolCall（8 页）两级账本，先占 4 页 VM 再连续写 `/wt` 4 KiB 文件验证统一撞限与父账本存活。

| 内存配置（4 Workers，N=9） | 准备与单页写（med / p95 cyc） | 物理 4K 页 | 配额与零连坐验证 |
| :--- | ---: | ---: | :--- |
| 独立 4 KiB 私有拷贝 | 662,375 / 713,025 | 2,048 | 4 份全量副本 |
| 共享 2 MiB 模板（2M→4K 写时裂变） | **452,550 / 455,775** | **516** | `unified_quota_ok=true`，`parent_alive=true`，`leaked_pages=0` |

### 3.4 消融组 4：4 核 SMP 协调者唤醒尾延迟 2×2 消融（N=15）

- **负载定义**：4 核全在线，CPU 0 部署两级嵌套锁持有者 `g4-hold-b` / `g4-hold-a`、CPU 竞争者 `g4-hog-0` 与被测协调者 `g4-coord`，CPU 1–3 各部署 1 个并发背景任务；每组配置采样 15 次协调者从信号量唤醒到成功获取外层锁的总周期。

| 调度与同步配置 | 中位数（cyc） | P95（cyc） | PIP 继承次数 |
| :--- | ---: | ---: | ---: |
| 1. RR（等权，PIP 关闭） | 299,411,975 | 598,831,925 | 0 |
| 2. EEVDF（等权，PIP 关闭） | 74,876,275 | 149,705,800 | 0 |
| 3. EEVDF + AgentRole QoS（PIP 关闭） | 74,892,200 | 124,777,125 | 0 |
| 4. EEVDF + AgentRole QoS + 传递性 RtMutex PIP | **36,700** | **25,014,900** | **23** |

- **机理简析**：开启跨核传递性 PIP 后，中位数从 74.89M cyc 骤降至 **36,700 cyc（较 RR 降延 8,158×）**；P95 为 25,014,900 cyc，恰好对应 2.495 GHz 100 Hz 时钟下 1 个 tick（24.95M cyc），说明 N=15 样本中最慢的 1–2 次采样恰好撞上跨核节拍边界，仍较 RR 的 24 ticks P95 压低 **23.9×**。

### 3.5 消融组 5：4 核 `AgentDomain` 跨核孤儿收割与分层安全开销（N=9 / N=15）

- **负载定义**：9 轮运行动态构造的静态 Ring 3 ELF 执行双层 fork 产生脱管孙进程，对比直系 `waitpid` 残留与 `DOMAIN_OP_CLOSE` 原子围剿收割耗时；分层安全开销对 4 层叠加路径各执行 15 轮 × 64 次元数据查询。

| 评测项 / 安全叠加层 | 中位数（cyc） | P95（cyc） | 核验结论 |
| :--- | ---: | ---: | :--- |
| 4 核双层 fork 孤儿原子收割（N=9） | **242,400** | **20,606,409** | `naive_survivors=1` → `domain_survivors=0`，`receipt=72 B`，`reaped_total=9` |
| Layer 0：`bare_lookup`（直查基线） | 14,249 | 14,408 | VFS 基础 `stat` |
| Layer 1：`+capsicum_cap_mode` | 13,889 | 14,422 | 位于 `< 2.5%` 测量噪声带内，受 Capsicum 启发的能力位核验近似零开销 |
| Layer 2：`+ovnfs_class_fence` | 40,885 | 41,586 | 增加 BranchContext 规范化、路径分类与围栏校验 |
| Layer 3：`+occ_epoch_check` | 43,143 | 44,588 | 仅增约 2.3k cyc 单调纪元 OCC 校验 |

- **全栈零泄漏门禁**：`buddy_leaked=0`、`slub_leaked=0`、`slub_large_leaked=0`、`cas_leaked=0`、`domains_leaked=0`（PASS）。

## 4. 机器可读原始串口输出归档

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
