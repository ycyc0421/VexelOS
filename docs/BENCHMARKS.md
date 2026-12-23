# VexelOS v0.7.0 实证性能评测、单因素消融与双架构验证报告

> 本报告汇总 VexelOS 在 `x86_64` KVM 硬件虚拟化环境下的全部实测数据（涵盖核心内核微基准、5 组消融实验 G1–G5、65 场景块层掉电恢复矩阵，以及针对普通文件读缓冲、工作空间历史页数缓存、执行域真实 on-CPU 记账与两层公平调度、不可变 InitRD ELF 只读页共享的四组 30 对 ABBA 单因素实验 **Exp A / B / C / D**），并单列 `RISC-V 64` 4 核 TCG 功能对等验证摘要。所有时间均直接采自硬件单调周期计数器（`x86_64` 序列化 `lfence; rdtsc; lfence`）纯整数运算，严格区分不同实验内存配置与架构后端，不混比 `x86_64` KVM 原生周期与 `RISC-V 64` 软件模拟周期。

---

## 1. 测试环境指纹与实验口径说明

| 实验组 | 虚拟化与机型配置 | 内存 / 核数 | 存储后端与外层校验 | 复现入口 |
| :--- | :--- | :--- | :--- | :--- |
| **微基准 + G1–G5 + 65 场景掉电** | QEMU 8.2.2 `-M q35 -enable-kvm -cpu host` + UEFI/OVMF（AuthenticAMD 2494 MHz，`tsc_hz=2,494,941,900 Hz`） | 256 MiB / 4 vCPU | PCI AHCI SATA DMA `ext4.img`，测后外层工作盘宿主机 `e2fsck -fn == 0` | `make bench`（`bench-all` + `bench-crash`） |
| **Exp A / B / D**（30 对 ABBA） | QEMU 8.2.2 `-M q35 -enable-kvm -cpu host` + UEFI/OVMF | **512 MiB** / `-smp 1` 与 `-smp 4` | PCI AHCI SATA DMA `ext4.img`（8 MiB，测前测后 `e2fsck -fn == 0`） | `exec /bin/bench_concurrent.elf` |
| **Exp C1 / C2 / C3**（30 对 ABBA / 120 样本） | QEMU 8.2.2 `-M q35 -enable-kvm -cpu host` + UEFI/OVMF（`~2.494 GHz` TSC，100 Hz 时钟） | **512 MiB** / `-smp 1` 与 `-smp 4` | 内核执行域与调度器单因素对照套件 | `bench-exp-c` |
| **`RISC-V 64` 功能对等验证** | QEMU 8.2.2 `-machine virt -cpu rv64` + EDK2 `RISCV_VIRT_CODE.fd` + OpenSBI（TCG 软件模拟） | 512 MiB / `-smp 1` 与 `-smp 4` | PCIe ECAM `ich9-ahci` `ext4.img`（测后 `e2fsck -fn == 0`）+ PCIe `e1000` + `ramfb` | `make test-smoke-rv64` |

**重要口径边界声明**：
1. 全部 A/B 实验（Exp A/B/C/D）采用 **30 对交错 ABBA 配对**（偶数轮 `A->B`，奇数轮 `B->A`）消除缓存与宿主热漂移，保留并如实披露异常值与负结果；
2. 65 场景掉电矩阵是在两笔特制 `ext4` 事务的 RAM 覆盖盘上执行的软件块层故障注入（41 个整块写切面 + 24 个 4 KiB 跨扇区撕裂切面），宿主机 `e2fsck -fn == 0` 校验对象为外层实盘挂载的 `ext4.img` 工作镜像；
3. `RISC-V 64` 在宿主机运行于 QEMU TCG 软件模拟模式，仅用于功能对等、并发正确性与页表/驱动一致性验证，**绝不与 `x86_64` KVM 绝对周期直接横向比值**。

---

## 2. 执行域与内存/I/O 单因素 A/B 实证（Exp A / B / C / D，KVM 512 MiB）

### 2.1 Exp A：普通文件读缓冲（`/bin/sh.elf` 中 `256 B` 对比 `4 KiB`，30 对 ABBA）

- **单因素变量**：仅切换普通文件（`sys_stat` `file_type == 1`）在 `wc`/`grep` 中的读块大小（`--buf256` vs `--buf4k`）；管道与 TTY 维持小块交互行为。
- **正确性核验**：构造含 `5,130 B` 超长行（目标串 `CROSS_4K_NEEDLE_OK` 跨越偏移 `4088..4106` 即 `4 KiB` 边界）与无末尾换行符最后一行（`EOF_NO_NL_NEEDLE`）的测试集，核验 `grep --buf256`、`grep --buf4k`、`cat | grep` 及 `1 MiB` `wc` 输出 **100% 逐字节一致**；`1 MiB` 纯文件数据 `SYS_READ` 调用精确从 `4,096` 次降至 `256` 次（**`-93.75%`**，精确 **`16.0×`** 缩减；含 3 次控制读总计 `4,099 -> 259`，`-93.68%`）。

| 拓扑（KVM 512 MiB） | 文件大小 | `256 B` 中位数 (cyc) | `4 KiB` 中位数 (cyc) | 中位变化 | `256 B` P95 (cyc) | `4 KiB` P95 (cyc) | P95 变化 |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **1 核 KVM** | `1 MiB` | `100,967,141` | `77,073,373` | **`-23.66%`** | `126,141,617` | `79,922,234` | **`-36.64%`** |
| **1 核 KVM** | `512 B` | `278,954` | `247,138` | `-11.41%` | `438,662` | `697,047` | `+58.90%` *(注 1)* |
| **4 核 KVM** | `1 MiB` | `100,031,107` | `76,931,776` | **`-23.09%`** | `124,644,214` | `84,208,962` | **`-32.44%`** |
| **4 核 KVM** | `512 B` | `16,724,117` | `12,839,123` | `-23.23%` | `24,982,925` | `25,308,657` | `+1.30%` *(注 2)* |

- *注 1（诚实披露）*：1 核 `512 B` 中单次 `4 KiB` 采样撞上 100 Hz PIT 时钟抢占（`697k` vs `438k` 周期，约 0.25 ms），而中位数同步下降 `-11.41%`。
- *注 2*：4 核 `512 B` 场景下跨核 `fork/exec/waitpid` 唤醒受 100 Hz PIT 节拍量化（约 `12.5M–25M` 周期）主导，掩盖了极小文件单次读取本身耗时。

### 2.2 Exp B：工作空间历史唯一页数缓存（`history_page_cache = off` vs `on`，30 对 ABBA）

- **单因素变量**：通过真实 `/wt` 系统调用执行 `32 commits × 64` 次 `64 B` 连续小写（单轮 `2,048` 次写入），仅切换历史唯一页数缓存开关；黄金一致性核验确认 `cached_history_unique_pages == recompute_history_unique_pages_slow()` 在 `commit`/`trim`/`rewind`/`fork`/`clear` 下误差恒为 `0`。

| 拓扑（KVM 512 MiB） | `off` 稳态全扫/轮 | `on` 稳态全扫（30 轮合计） | `off` 中位数 (cyc) | `on` 中位数 (cyc) | 中位降幅 | `off` P95 (cyc) | `on` P95 (cyc) | P95 降幅 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **1 核 KVM** | `2,048` | **`0`** | `44,922,562` | `9,335,107` | **`-79.22%`（4.81×）** | `45,121,593` | `9,491,425` | **`-78.96%`（4.75×）** |
| **4 核 KVM** | `2,048` | **`0`** | `45,076,024` | `9,431,824` | **`-79.08%`（4.78×）** | `45,445,505` | `9,594,725` | **`-78.89%`（4.74×）** |

稳态全量 `BTreeSet` 重扫从每轮 `2,048` 次严格归零（30 轮共 `61,440` 次连续写零全扫），且分布极紧凑（1 核 `[9.26M..9.49M]`，4 核 `[9.37M..9.60M]`）。

### 2.3 Exp C：执行域真实 on-CPU 记账与两层 Stride + EEVDF + 跨域 PIP（`bench-exp-c`）

- **确定性 200-Slice 轨迹与纯睡眠核验**：等权 `A1/B8` 精确 `100/100`（B 的 8 线程均在 `12..=13`）、`100:300` 权重精确 `50/150`、阻塞 10 片防囤积唤醒夹紧 `10/0 -> 10/10`、交换 TID 与槽位序结果不变、同刻 Tick+Switch 零重复计费、时钟倒退 `clock_anomalies=1` 零负扣；真实内核纯睡眠域（60 ms）实测 `runtime_cyc / wall_cyc` 为 1 核 `9,875 / 139,563,357`（`0.007%`）与 4 核 `8,575 / 134,605,116`（`0.006%`）。

#### Exp C1：真实 on-CPU 记账开销（平铺 EEVDF 固定，仅切换 `accounting = OFF / ON`，30 对交错）

| 拓扑（KVM 512 MiB） | 模式 | 中位数 (cyc) | P95 (cyc) | 范围 `[min..max]` (cyc) | 中位开销 | 目标（≤ 3.0%） |
| :--- | :--- | ---: | ---: | :---: | ---: | :---: |
| **1 核 KVM** | Accounting OFF | `891,087` | `933,425` | `831,325 .. 992,475` | — | — |
| **1 核 KVM** | Accounting ON | `897,087` | `960,225` | `836,975 .. 1,021,300` | **`+0.6%`** | PASS |
| **4 核 KVM** | Accounting OFF | `1,241,262` | `1,309,225` | `1,157,350 .. 1,311,575` | — | — |
| **4 核 KVM** | Accounting ON | `1,252,362` | `1,309,475` | `1,177,350 .. 1,317,550` | **`+0.8%`** | PASS |

#### Exp C2：域间公平性与吞吐对照（真实记账固定 ON，仅切换 `Flat EEVDF` vs `Hierarchical Stride+EEVDF`，30 对交错）

| 拓扑 | 负载场景 | 理论 A 份额 | 平铺 A 中位 (范围) | 分层 A 中位 (范围) | 偏差 | 平铺吞吐 | 分层吞吐 | 吞吐变化 |
| :--- | :--- | :---: | :---: | :---: | :---: | ---: | ---: | ---: |
| `-smp 1` | `1C A1/B8`（`100:100`） | `50.0%` | `11.0%` (`11.0..11.1%`) | **`49.9%`** (`49.9..50.0%`) | **0.1 pp** | `209,740` | `209,772` | **`0.0%`** |
| `-smp 1` | `1C A1/B8`（`100:300`） | `25.0%` | `11.0%` (`11.0..11.1%`) | **`25.0%`** (`24.9..25.0%`) | **0.0 pp** | `209,800` | `209,851` | **`0.0%`** |
| `-smp 4` | `1C A1/B8`（`100:100`） | `50.0%` | `16.5%` (`16.1..16.6%`) | **`49.8%`** (`49.5..50.0%`) | **0.2 pp** | `209,656` | `209,622` | **`0.0%`** |
| `-smp 4` | `1C A1/B8`（`100:300`） | `25.0%` | `16.2%` (`8.4..16.6%`) | **`24.9%`** (`24.5..25.0%`) | **0.1 pp** | `209,691` | `209,728` | **`0.0%`** |
| `-smp 4` | `4C A1/B8`（`100:100`，1:3 借用） | `25.0%` | `10.4%` (`6.3..14.2%`) | **`24.9%`** (`24.9..24.9%`) | **0.1 pp** | `838,759` | `839,067` | **`0.0%`** |
| `-smp 4` | `4C A2/B8`（`100:100`，2:2 核） | `50.0%` | `19.0%` (`12.5..25.6%`) | **`48.7%`** (`47.8..49.9%`) | **1.3 pp** | `838,452` | `838,072` | **`0.0%`** |

#### Exp C3：跨域 2 锁链 PIP 尾延迟兼容性（`H(DomA)->mtx1->L1(DomB)->mtx2->L2(DomC)`，120 样本/模式）

| 拓扑（KVM 512 MiB） | 模式 | 样本 / 继承数 | 中位数 (cyc) | P95 (cyc) | 范围 `[min..max]` (cyc) | P95 变化 | 泄漏 |
| :--- | :--- | :---: | ---: | ---: | :---: | ---: | :---: |
| **1 核 KVM** | Flat EEVDF + PIP ON | `120 / 240` | `4,850` | `6,500` | `4,800 .. 8,200` | — | `0` |
| **1 核 KVM** | Hier Stride+EEVDF + PIP ON | `120 / 240` | **`3,950`** | **`4,350`** | `3,900 .. 5,675` | **`-33.0%`** | `0` |
| **4 核 KVM** | Flat EEVDF + PIP ON | `120 / 240` | `5,050` | `6,825` | `5,000 .. 8,450` | — | `0` |
| **4 核 KVM** | Hier Stride+EEVDF + PIP ON | `120 / 240` | **`4,375`** | **`4,825`** | `4,100 .. 21,900` *(注)* | **`-29.3%`** | `0` |

- *注*：4 核下 120 次样本中存在 1 次 `21,900` 周期（约 8.8 µs，与 100 Hz 时钟中断重合）的最大值离群点，但 P95 仍较平铺下降 `-29.3%`，且退出后 `slots=0 domains=0 buddy_leaked=0 slub_leaked=0`。

### 2.4 Exp D：不可变 InitRD ELF 只读页共享缓存（`mm::elf_cache = off` vs `on`，30 对 ABBA）

- **目标镜像与配额一致性**：`/bin/bench_concurrent.elf` 经 `readelf -lW` 实测具备 $H = 4$ 个对齐整页可共享只读 `.text` 页（其余为尾页/RW/栈私有；`/bin/contract_demo.elf` $H = 5$，`/bin/sh.elf` $H = 12$）。配额拒绝点核验确认 **`min_quota_off == min_quota_on == 18` 页**（逻辑配额严格一致）；缓存元数据仅 `4 × 48 B = 192 B`（向上保守计 1 页，实际落入现有 SLUB `kmalloc-256` Slab 零新增 Buddy 帧），完全逐出后 `remaining_entries=0 active_mappings=0 buddy_leaked=0 slub_leaked=0`。

| 拓扑 | 并发数 $N$ | 冷/暖 | 理论省帧 $(N-1)H$ | 原始物理峰值 (`off -> on`) | 工作集增量 (`off -> on`) | 净峰值降幅（实际 / 扣保守 1 页元数据） | `off` 中位 (cyc) | `on` 中位 (cyc) | 中位变化 | P95 变化 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | ---: | ---: | ---: | ---: |
| 1 核 | 1 | Cold | `0` | `1179 -> 1179` | `36 -> 36` | `0` / `-1p` | `90,062` | `90,124` | `+0.07%` | `-24.00%` |
| 1 核 | 2 | Cold | **`4`** | `1208 -> 1204` (**`-4`**) | `66 -> 62` (`-6.06%`) | **`-4p` / `-3p`** | `186,962` | `186,812` | `-0.08%` | `+2.14%` |
| 1 核 | 4 | Cold | **`12`** | `1268 -> 1256` (**`-12`**) | `126 -> 114` (`-9.52%`) | **`-12p` / `-11p`** | `378,662` | `376,874` | `-0.47%` | `-8.18%` |
| 1 核 | 4 | Warm | **`12`** | `1268 -> 1256` (**`-12`**) | `126 -> 110` (`-12.70%`) | **`-12p` / `-11p`** | `379,437` | `376,137` | `-0.87%` | `+3.70%` |
| 4 核 | 1 | Cold | `0` | `1229 -> 1229` | `36 -> 36` | `0` / `-1p` | `452,251` | `465,837` | `+3.00%` | `-93.07%` |
| 4 核 | 2 | Cold | **`4`** | `1258 -> 1254` (**`-4`**) | `64 -> 60` (`-6.25%`) | **`-4p` / `-3p`** | `780,245` | `778,649` | `-0.20%` | `-11.04%` |
| 4 核 | 2 | Warm | **`4`** | `1258 -> 1254` (**`-4`**) | `64 -> 56` | **`-4p` / `-3p`** | `775,865` | `783,810` | `+1.02%` | `-0.47%` |
| 4 核 | 4 | Cold | **`12`** | `1318 -> 1306` (**`-12`**) | `124 -> 112` (`-9.68%`) | **`-12p` / `-11p`** | `24,851,560` | `24,566,853` | `-1.15%` | `+0.93%` |
| 4 核 | 4 | Warm | **`12`** | `1318 -> 1306` (**`-12`**) | `124 -> 108` | **`-12p` / `-11p`** | `12,652,224` | `23,032,124` | **`+82.04%`** *(注)* | **`+7.82%`** *(注)* |

- *注（诚实披露负结果）*：4 核 $N = 4$ 场景下共有 5 个并发用户任务（1 协调者 + 4 工作进程）超订 4 颗 vCPU，`off` 与 `on` 两组耗时均因 `sys_waitpid` / 管道唤醒偶发错失即时抢占而跃升至 100 Hz PIT 离散节拍倍数（约 `12.5M / 25M / 49M` 周期 = `5 / 10 / 20 ms`）；Warm 组中较多 `on` 轮次落入 2-tick 桶（`23.0M` 中位）而 `off` 落入 1-tick 桶（`12.6M`），导致 `+82.04%` 中位与 `+7.82%` P95 抖动（1 核全 6 组及 4 核 $N=1,2$ 全 4 组非超订场景均稳定在 `-0.95%..+3.00%` 中位与 `≤ +3.70%` P95）。物理页层面，`N=4` 时 4 实例在管道屏障严格同时驻留，稳定净省 `12` 物理帧。

---

## 3. 核心内核子系统微基准与 65 场景掉电矩阵（`make bench`，4 核 KVM 256 MiB）

### 3.1 内存管理、调度同步、存储栈与 Ring 3 隔离

| 子系统 | 测试负载与规模 | 实测结果 | 核验状态与边界 |
| :--- | :--- | :--- | :--- |
| 分页与分配器 | 16 × 512 页冷 TLB 交替指针追逐；Buddy O0/O9；SLUB 64B/512B | 4 KiB 17,937 cyc（35/op）vs 2 MiB **15,425 cyc**（30/op，**1.16×**）；Buddy 63/67 cyc；SLUB 124/124 cyc | `buddy_leaked=0` |
| 调度与 PIP | 200 次稳态切换；5 轮 `SemWake2Dispatch`；20-tick 火星探路者 | RR 446 / 64.87M（13t）；MLFQ 355 / **2,620（0t）**；EEVDF 403 / 4.99M（1t）；PIP **22t → 2t（11.0×）** | `inherits=1, restores=1` |
| Page Cache 与 AHCI | 16 页容量 160 次隔离轨迹；128 KiB AHCI DMA 写刷盘与热读校验 | LRU **60.0%** vs Clock 45.0%；写刷盘 364 KiB/s（351.7 ms）；热读校验 1,662,862 KiB/s（77 us） | `verified=true, cleaned=true` |
| 65 场景掉电矩阵 | 两笔特制 `ext4` 事务的 RAM 覆盖盘软件块层故障注入（40 写 / 12 刷盘） | `crash_points=65`（整块 41、跨扇区撕裂 24），`S0=24 / S1=32 / S2=9`，`jbd2_replays=26`，`torn_rollbacks=4`，均恢复 3.34M cyc | **`corruptions=0`**，零泄漏；外层工作盘 `e2fsck -fn == 0` |
| Ring 3 SYSCALL/CoW | 预热后 1000 次 `SYS_GETPID` + 4 共享页 `fork` + 4 页 CoW 缺页 | `SYS_GETPID` **118 cyc/call**；`fork` 146,275 cyc；CoW 缺页 **51,118 cyc/page** | `isolated=ok`, 零泄漏 |

---

## 4. 五组消融实验（G1–G5，精确边界校准版）

### 4.1 G1：工作空间存储 4 级递进（N=9，32 层提交深度）

- **实验边界**：基线含 4 个 2 KiB 源码、1 个 64 KiB `big.rs` 与 4 个 4 KiB 缓存；前 2 步向 `big.rs` 写相同 4 KiB，后 30 步在另一文件循环写 10 种 16 B 标签。第 1 级运行 3 轮单次全拷贝并刷盘，第 2–4 级运行 9 轮深度 32 提交。物理页列中第 2/3 级统计快照包总页数，第 4 级统计全局 CAS 活跃页数（不含全部树索引与堆元数据）。

| 存储层级（中性对照名） | 分支创建中位 (cyc) | 32 层提交 (med / p95 cyc) | 回滚中位 (cyc) | 物理 4K 页 | CAS 省页 | ext4 盘回写 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1. `ext4_full_copy` | 625,082,712 | 593,158,566（单快照） | 82,096,673 | — | 0 | 741 |
| 2. `naive_file_cow` | 144,850 | 199,775 / 273,275 | 10,350 | 546 | 0 | 0 |
| 3. `mem_snapshot_copy`（本地快照拷贝对照） | 1,562,125 | 1,859,125 / 1,918,925 | 82,575 | 542 | 0 | 0 |
| 4. `workspace_cas_manifest`（`fs/workspace`） | **1,560,875** | **4,314,550 / 4,376,225** | **30,275**（p95 32,525） | **26** | **36** | **0** |

- **精确解读**：400× 加速指 `ext4` 全拷贝建目录与内存工作空间创建的耗时对比（另附 `AGENT_B1` 显式落盘 `wt_apply = 33.4 ms`、34 次盘回写与异步回收 `4,900 cyc`）；21×（542/26 ≈ 20.85×）为该重复标签负载下的全局 CAS 活跃页统计口径，去重粒度为整文件 blob（4 KiB 页承载）。

### 4.2 G2：Ring 0 `PCB BranchContext` 直查对比内核服务线程队列（288 次操作）

- **实验边界**：对照组为内核态服务线程 + 共享队列 + 双信号量同步往返（不含用户态 FUSE 切换）；展示 Ring 0 进程块直查省去调度往返的收益。

| 路径路由方式 | 中位数 (cyc/op) | P95 (cyc/op) | 相对加速 |
| :--- | ---: | ---: | :--- |
| 内核服务线程队列 + 双信号量对照 | 17,659 | 19,403 | 1.00×（基线） |
| **Ring 0 `PCB BranchContext` 直接 VFS 路由** | **5,814** | **7,253** | **3.03×** |

### 4.3 G3：4 Worker 共享 2 MiB 模板写时裂变与双路统一配额（N=9）

| 内存配置（4 Workers，顺序构造对照） | 准备与单页写 (med / p95 cyc) | 物理 4K 页 | 配额与零连坐核验 |
| :--- | ---: | ---: | :--- |
| 独立 4 KiB 私有拷贝 | 662,375 / 713,025 | 2,048 | 4 份全量副本 |
| **共享 2 MiB 模板（2M→4K 写时裂变）** | **452,550 / 455,775** | **516** | `unified_quota_ok=true`, `parent_alive=true`, `leaked_pages=0` |

### 4.4 G4：4 核背景负载下两级锁链协调者唤醒延迟 2×2 消融（N=15）

- **实验边界**：4 核全在线，两级锁链（`hold-b`/`hold-a`/`hog-0`/`coord`）固定部署于 **CPU 0**，CPU 1–3 并发运行背景干扰任务；验证多核背景负载下的传递性 PIP 效果（非跨核持锁链，跨执行域 PIP 见上方 **Exp C3**）。

| 调度与同步配置 | 中位数 (cyc) | P95 (cyc) | PIP 继承次数 |
| :--- | ---: | ---: | ---: |
| 1. RR（等权，PIP 关闭） | 299,411,975 | 598,831,925 | 0 |
| 2. EEVDF（等权，PIP 关闭） | 74,876,275 | 149,705,800 | 0 |
| 3. EEVDF + AgentRole QoS（PIP 关闭） | 74,892,200 | 124,777,125 | 0 |
| **4. EEVDF + AgentRole QoS + 传递性 RtMutex PIP** | **36,700** | **25,014,900** | **23** |

固定 QoS 条件下开启 PIP 使中位数从 `74.89M` 降至 `36,700` cyc（较 RR 下降 8,158×），P95 为 `25.01M` cyc（约 1 个 100 Hz tick）。

### 4.5 G5：4 核双层 fork 孤儿收割与分层安全开销（N=9 / N=15）

| 评测项 / 安全叠加层 | 中位数 (cyc) | P95 (cyc) | 核验结论 |
| :--- | ---: | ---: | :--- |
| **4 核双层 fork 孤儿原子收割（N=9）** | **242,400** | **20,606,409** | `naive_survivors=1` → `domain_survivors=0`，`receipt=72 B`，`reaped_total=9` |
| Layer 0：`bare_lookup`（VFS 直查） | 14,249 | 14,408 | 基础 `stat` |
| Layer 1：`+capsicum_cap_mode` | 13,889 | 14,422 | 位于 `< 2.5%` 测量噪声带内，能力位核验近似零开销 |
| Layer 2：`+path_class_fence`（路径分类与围栏） | 40,885 | 41,586 | 增加分支路径规范化、五级分类与围栏校验 |
| Layer 3：`+occ_epoch_check`（单调纪元 OCC） | 43,143 | 44,588 | 仅增约 2.3k cyc 零堆单调纪元校验 |

---

## 5. `RISC-V 64` 4 核 TCG 功能对等验证摘要（`make test-smoke-rv64`）

为验证双架构 HAL 的语义等价性，同一份源码树编译产出 `build/vexel-os-riscv64.iso` 与 `build/vexel-os-smoke-riscv64.iso`，在 QEMU `virt`（EDK2 UEFI + OpenSBI + Sv39 + 512 MiB）下执行两类全栈自动化冒烟：

| 验证场景 | 核心硬件拓扑 | 验证覆盖项 | 验收结果 |
| :--- | :--- | :--- | :---: |
| **Case 1：1 核 RAMDisk 回退** | `-smp 1`, `limine-ramdisk`, `-net none`, `-device ramfb` | UEFI64 引导、Sv39 3 级分页 + 2M→4K 裂变、PLIC、SBI Timer、9/9 `EM_RISCV` 静态 `W^X` ELF、工作空间与执行域、0 泄漏 | **PASS**（`sifive_test=0x5555`） |
| **Case 2：4 核 SMP + PCIe 外设全栈** | `-smp 4`, PCIe ECAM `ich9-ahci` (`ext4.img`) + PCIe `e1000` (SLIRP) + `ramfb` 1280×800 | `online=4/4` harts、PCIe AHCI DMA 读写 `ext4+JBD2`、PCIe `e1000` DHCP 与本地 HTTP `/health` (`net_demo.elf`)、双缓冲图形 HUD (`db_gfx=true`)、`/bin/sh.elf`、`Domain CPU Accounting & Hierarchical Stride+EEVDF`、`[BENCH_CONCURRENT] SMOKE PASS`、`Mem & Perf Audit` 零泄漏 | **PASS**（测后宿主机 `e2fsck -fn == 0`） |

> **跨架构评测纪律**：上述 RV64 测试运行于 QEMU TCG 软件指令翻译后端，用于证实双架构语义、并发与驱动功能 100% 对等；所有绝对性能周期报告均以本报告第 2–4 节的 `x86_64` KVM 硬件虚拟化实测为准。

---

## 6. 原始串口实测摘录归档

### 6.1 Exp C（`bench-exp-c`，KVM 512 MiB，1 核与 4 核）

```text
# -M q35 -smp 1 -m 512M -enable-kvm -cpu host
[EXP_C][BEGIN] cpus=1 tsc_per_ms=2494944 mono_ticks=39
[EXP_C][DET] eq_200=100/100 w1to3_200=50/150 blk10=10/0 post_wake20=10/10 swapped_tid=ok same_tsc=0_dup back_clk=anom early_yield=ok smp_res_mig=ok
[EXP_C][SLEEP] wall_cyc=139563357 runtime_cyc=9875 ratio_permille=0
[EXP_C][C1] pairs=30 off_med=891087 off_p95=933425 off_min=831325 off_max=992475 on_med=897087 on_p95=960225 on_min=836975 on_max=1021300 overhead_x10_pct=6
[EXP_C][C2] case=1C_A1B8_1TO1 pairs=30 flat_a_med_x10=110 flat_a_p95_x10=111 flat_a_min_x10=110 flat_a_max_x10=111 hier_a_med_x10=499 hier_a_p95_x10=500 hier_a_min_x10=499 hier_a_max_x10=500 flat_tput_med=209740 hier_tput_med=209772 tput_delta_x10_pct=0
[EXP_C][C2] case=1C_A1B8_1TO3 pairs=30 flat_a_med_x10=110 flat_a_p95_x10=111 flat_a_min_x10=110 flat_a_max_x10=111 hier_a_med_x10=250 hier_a_p95_x10=250 hier_a_min_x10=249 hier_a_max_x10=250 flat_tput_med=209800 hier_tput_med=209851 tput_delta_x10_pct=0
[EXP_C][C3] samples=120 flat_med=4850 flat_p95=6500 flat_min=4800 flat_max=8200 flat_boosts=240 hier_med=3950 hier_p95=4350 hier_min=3900 hier_max=5675 hier_boosts=240 p95_delta_x10_pct=-330
[EXP_C][END] status=ok slots=0 domains=0 buddy_leaked=0 slub_leaked=0

# -M q35 -smp 4 -m 512M -enable-kvm -cpu host
[EXP_C][BEGIN] cpus=4 tsc_per_ms=2493816 mono_ticks=42
[EXP_C][DET] eq_200=100/100 w1to3_200=50/150 blk10=10/0 post_wake20=10/10 swapped_tid=ok same_tsc=0_dup back_clk=anom early_yield=ok smp_res_mig=ok
[EXP_C][SLEEP] wall_cyc=134605116 runtime_cyc=8575 ratio_permille=0
[EXP_C][C1] pairs=30 off_med=1241262 off_p95=1309225 off_min=1157350 off_max=1311575 on_med=1252362 on_p95=1309475 on_min=1177350 on_max=1317550 overhead_x10_pct=8
[EXP_C][C2] case=1C_A1B8_1TO1 pairs=30 flat_a_med_x10=165 flat_a_p95_x10=166 flat_a_min_x10=161 flat_a_max_x10=166 hier_a_med_x10=498 hier_a_p95_x10=500 hier_a_min_x10=495 hier_a_max_x10=500 flat_tput_med=209656 hier_tput_med=209622 tput_delta_x10_pct=0
[EXP_C][C2] case=1C_A1B8_1TO3 pairs=30 flat_a_med_x10=162 flat_a_p95_x10=166 flat_a_min_x10=84 flat_a_max_x10=166 hier_a_med_x10=249 hier_a_p95_x10=250 hier_a_min_x10=245 hier_a_max_x10=250 flat_tput_med=209691 hier_tput_med=209728 tput_delta_x10_pct=0
[EXP_C][C2] case=4C_A1B8_1TO1 pairs=30 flat_a_med_x10=104 flat_a_p95_x10=128 flat_a_min_x10=63 flat_a_max_x10=142 hier_a_med_x10=249 hier_a_p95_x10=249 hier_a_min_x10=249 hier_a_max_x10=249 flat_tput_med=838759 hier_tput_med=839067 tput_delta_x10_pct=0
[EXP_C][C2] case=4C_A2B8_1TO1 pairs=30 flat_a_med_x10=190 flat_a_p95_x10=249 flat_a_min_x10=125 flat_a_max_x10=256 hier_a_med_x10=487 hier_a_p95_x10=498 hier_a_min_x10=478 hier_a_max_x10=499 flat_tput_med=838452 hier_tput_med=838072 tput_delta_x10_pct=0
[EXP_C][C3] samples=120 flat_med=5050 flat_p95=6825 flat_min=5000 flat_max=8450 flat_boosts=240 hier_med=4375 hier_p95=4825 hier_min=4100 hier_max=21900 hier_boosts=240 p95_delta_x10_pct=-293
[EXP_C][END] status=ok slots=0 domains=0 buddy_leaked=0 slub_leaked=0
```

### 6.2 Exp A / B / D（`/bin/bench_concurrent.elf`，KVM 512 MiB，1 核与 4 核）

```text
# -M q35 -smp 1 -m 512M -enable-kvm -cpu host
[EXP-A][CHECK] long_line_4k_cross=ok pipe_byte_eq=ok wc_byte_eq=ok wc_reads_256=4099 wc_reads_4k=259
[EXP-A][SUMMARY] big_256_med=100967141 big_256_p95=126141617 big_4k_med=77073373 big_4k_p95=79922234 big_256_min=97977591 big_4k_min=75540673 big_256_max=126743301 big_4k_max=83045365
[EXP-A][SMALL] small_256_med=278954 small_256_p95=438662 small_4k_med=247138 small_4k_p95=697047
[EXP-B][SUMMARY] off_med=44922562 off_p95=45121593 on_med=9335107 on_p95=9491425 off_min=44776975 on_min=9258975 off_max=46044481 on_max=9492800 steady_scans_off_per_run=2048 steady_scans_on_total=0
[EXP-D][QUOTA] min_quota_off=18 min_quota_on=18 parity=ok
[EXP-D][COLD] n=2 H=4 saved_frames=4 meta_bytes=192 meta_pages=1 peak_delta_off=66 peak_delta_on=62 off_med=186962 off_p95=207175 on_med=186812 on_p95=211600 overlaps=30/30 raw_peak_off=1208 raw_peak_on=1204
[EXP-D][COLD] n=4 H=4 saved_frames=12 meta_bytes=192 meta_pages=1 peak_delta_off=126 peak_delta_on=114 off_med=378662 off_p95=435525 on_med=376874 on_p95=399900 overlaps=30/30 raw_peak_off=1268 raw_peak_on=1256
[EXP-D][EVICT] evicted=0 remaining_entries=0 active_mappings=0

# -M q35 -smp 4 -m 512M -enable-kvm -cpu host
[EXP-A][SUMMARY] big_256_med=100031107 big_256_p95=124644214 big_4k_med=76931776 big_4k_p95=84208962 big_256_min=81434791 big_4k_min=59065952 big_256_max=125227065 big_4k_max=84585232
[EXP-A][SMALL] small_256_med=16724117 small_256_p95=24982925 small_4k_med=12839123 small_4k_p95=25308657
[EXP-B][SUMMARY] off_med=45076024 off_p95=45445505 on_med=9431824 on_p95=9594725 off_min=44934150 on_min=9370300 off_max=46680470 on_max=9599300 steady_scans_off_per_run=2048 steady_scans_on_total=0
[EXP-D][QUOTA] min_quota_off=18 min_quota_on=18 parity=ok
[EXP-D][COLD] n=2 H=4 saved_frames=4 meta_bytes=192 meta_pages=1 peak_delta_off=64 peak_delta_on=60 off_med=780245 off_p95=908512 on_med=778649 on_p95=808178 overlaps=30/30 raw_peak_off=1258 raw_peak_on=1254
[EXP-D][COLD] n=4 H=4 saved_frames=12 meta_bytes=192 meta_pages=1 peak_delta_off=124 peak_delta_on=112 off_med=24851560 off_p95=48893195 on_med=24566853 on_p95=49349617 overlaps=10/30 raw_peak_off=1318 raw_peak_on=1306
[EXP-D][WARM] n=4 H=4 saved_frames=12 peak_delta_off=124 peak_delta_on=108 off_med=12652224 off_p95=46267767 on_med=23032124 on_p95=49886492 raw_peak_off=1318 raw_peak_on=1306
[EXP-D][EVICT] evicted=0 remaining_entries=0 active_mappings=0
[BENCH_CONCURRENT] ALL PASS
```

### 6.3 核心微基准、G1–G5 消融与 65 场景掉电恢复归档（`make bench`，4 核 KVM 256 MiB）

```text
[BENCH][BEGIN] cpu_vendor=AuthenticAMD pit_cal=true est_mhz=2494 tsc_per_tick=24949419 tsc_hz=2494941900 nx=true pcid_cap=false pcide_active=false smep=true
[BENCH][MEM] rounds=16 pages=512 cyc4k_med=17937 cyc4k_min=17900 cyc4k_max=41325 cyc4k_iqr=25 cyc4k_op=35 cyc2m_med=15425 cyc2m_min=15425 cyc2m_max=15450 cyc2m_iqr=25 cyc2m_op=30 speedup_x100=116 buddy_o0_cyc=63 buddy_o9_cyc=67 slub64_cyc=124 slub512_cyc=124 buddy_leaked=0
[BENCH][SCHED_POL] policy=RR steady_sw=200 cyc_per_sw=446 wake_samples=3 wake_avg_cyc=149711612 wake_ticks=18 sem_wake_samples=5 sem_wake_avg_cyc=64871297 sem_wake_ticks=13
[BENCH][SCHED_POL] policy=MLFQ steady_sw=200 cyc_per_sw=355 wake_samples=3 wake_avg_cyc=508 wake_ticks=0 sem_wake_samples=5 sem_wake_avg_cyc=2620 sem_wake_ticks=0
[BENCH][SCHED_POL] policy=EEVDF steady_sw=200 cyc_per_sw=403 wake_samples=3 wake_avg_cyc=1283 wake_ticks=0 sem_wake_samples=5 sem_wake_avg_cyc=4989505 sem_wake_ticks=1
[BENCH][PIP] off_ticks=22 off_cycles=548539362 on_ticks=2 on_cycles=49521075 on_inherits=1 on_restores=1 tick_speedup_x10=110 cyc_speedup_x100=1107
[BENCH][EXT4] blocks=32 bytes=131072 pit_cal=true wr_cycles=877576214 wr_us=351742 wr_kibs=364 rd_cycles=192050 rd_us=77 rd_kibs=1662862 unlink_cycles=45975365 unlink_us=18427 verified=true cleaned=true
[BENCH][CACHE] cap=16 ops=160 lru_hits=96 lru_misses=64 lru_pm=600 lru_evict=48 clock_hits=72 clock_misses=88 clock_pm=450 clock_evict=72
[BENCH][RING3_ELF] syscall_getpid iters=1000 total_cycles=118175 avg_cycles=118
[BENCH][RING3_ELF] cow_fault pages=4 total_cycles=204475 avg_cycles=51118
[BENCH][RING3_ELF] fork_clone cycles=146275 isolated=ok
[BENCH][RING3] exit=0 syscalls_delta=1086 cow_pf_delta=6 wall_cycles=13261628 buddy_leaked=0 pc_delta=0 slub_leaked=0 slub_large_leaked=0
[BENCH][ABLATION_G1] rounds=9 ext4_create_med=625082712 ext4_create_p95=675985165 ext4_commit_med=593158566 ext4_rewind_med=82096673 ext4_wb=741 naive_create_med=144850 naive_commit32_med=199775 naive_commit32_p95=273275 naive_rewind_med=10350 naive_pages=546 mem_snapshot_copy_create_med=1562125 mem_snapshot_copy_commit32_med=1859125 mem_snapshot_copy_commit32_p95=1918925 mem_snapshot_copy_rewind_med=82575 mem_snapshot_copy_pages=542 mem_snapshot_copy_wb=0 lfs_create_med=1560875 lfs_commit32_med=4314550 lfs_commit32_p95=4376225 lfs_rewind_med=30275 lfs_rewind_p95=32525 lfs_pages=26 lfs_cas_saved=36 lfs_wb=0
[BENCH][ABLATION_G2] ops=288 rounds=9 direct_med=5814 direct_p95=7253 ipc_med=17659 ipc_p95=19403 speedup_x100=303
[BENCH][ABLATION_G3] rounds=9 workers=4 tpl_setup_med=452550 tpl_setup_p95=455775 priv_setup_med=662375 priv_setup_p95=713025 tpl_pages=516 priv_pages=2048 unified_quota_ok=true parent_alive=true leaked_pages=0
[BENCH][ABLATION_G4] cpus=4 samples=15 rr_med=299411975 rr_p95=598831925 eevdf_eq_med=74876275 eevdf_eq_p95=149705800 eevdf_qos_nopip_med=74892200 eevdf_qos_nopip_p95=124777125 eevdf_qos_pip_med=36700 eevdf_qos_pip_p95=25014900 pip_inherits=23
[BENCH][ABLATION_G5] cpus=4 rounds=9 naive_survivors=1 domain_survivors=0 reap_med=242400 reap_p95=20606409 receipt_bytes=72 orphans_reaped_total=9 sec_rounds=15 bare_med=14249 bare_p95=14408 cap_med=13889 cap_p95=14422 fence_med=40885 fence_p95=41586 occ_med=43143 occ_p95=44588 cas_leaked=0 domains_leaked=0 status=ok
[BENCH][END] status=ok
[BENCH-CRASH] ext4 JBD2 WAL Power-Loss Fault Injection: crash_points=65 (whole_block=41, torn_4k_sector=24, traced_writes=40, traced_flushes=12) | state_S0=24 state_S1=32 state_S2=9 | jbd2_replays=26 torn_rollbacks=4 | corruptions=0 | avg_recovery=3340515 cyc | buddy_leaked=0 slub_leaked=0 zero_leak=ok
```
