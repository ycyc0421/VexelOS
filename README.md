<div align="center">

# VexelOS

**面向 AI Agent 并行工具调用的双架构白盒教学内核（v0.7.0 · `x86_64` & `RISC-V 64`）**

`no_std Rust` · `双架构同源 · 103.1K 行 / 1 外部依赖` · `两层公平调度 · 11.0% → 49.9%` · `65 场景掉电 · e2fsck=0` · `500 分双架构实验 · 双向防假绿`

</div>

| 双架构同源纯 `no_std` | 两层公平与真实分布隔离 | 持久底座与长期零泄漏 | 教学闭环与外部 C 验证 |
| :---: | :---: | :---: | :---: |
| **`103,055` Raw / `1` 外部依赖**<br>`x86_64` + `RISC-V 64 Sv39` | **`11.0% → 49.9%` 域公平**<br>真实分布 1C 前台降 **`64.0%–74.8%`** | **`65` 场景掉电 `0` 损坏**<br>100 轮 `84,100` ops 零泄漏 | **`500/500` + `5/5 FAIL`**<br>零改 `sbase 0.1 cmp` 双端全绿 |

---

## 核心问题与 Ring 0 破局

当多个 AI Agent 或并行构建工具在同一代码仓上同时试错时，操作系统必须直面三个经典原理级难题：**一个候选运行 1 个进程、另一个派生 8 个进程，后者该拿 8 倍 CPU 吗？工具向工作区写入数据，内存由谁付账？放弃候选后，谁来彻底回收它经双层 `fork` 留下的孤儿进程？**

传统方案靠用户态胶水层拼接 `git worktree`、`fuse-overlayfs` 与 `cgroups`，在高频短命沙箱负载下放大拷贝与切换成本，且难以原子协同 CPU、内存与进程树。VexelOS 从零构建双架构多核通用内核，将**执行域（Execution Domain）**作为一等内核资源对象直接下沉至 Ring 0：

| AI / 多工具并发沙箱痛点 | 传统用户态拼接短板 | VexelOS Ring 0 原生机制 | KVM 实测核心收益 |
| :--- | :--- | :--- | :--- |
| **工作区拷贝与 FUSE 切换** | 全量目录拷贝或每次 I/O 穿越 FUSE 双上下文切换 | 4 层内存态工作空间（`fs/workspace`）+ Ring 0 `BranchContext` 直查 | 建分支快 **400×**，直查快 **3.03×**，历史写提速 **4.8×**（全扫归 `0`） |
| **`fork` 洪泛抢占 CPU** | 平铺线程调度下多进程域凭线程数抢占单线程兄弟 | 外层确定性 Stride（域固定权重 + 多核预留）+ 内层 EEVDF + 跨域 PIP | `1C A1/B8` **`11.0% → 49.9%`**；真实分布 1C 前台总耗降 **`64.0%–74.8%`** |
| **VM 与工作区脏页连坐 OOM** | 匿名页、CoW 与覆盖层脏页分账核算，缺乏原子父拒回滚 | `Session → ToolCall` 统一无锁账本 + 两级延迟退费不变量 $I_{\text{pending}}$ | `Session=8/A=6/B=6` 父拒精确回滚零漂移；100 轮 `84,100` ops **0 泄漏** |
| **重复加载工具镜像占帧** | 多沙箱重复映射只读代码页，或后台扫描引入侧信道 | `mm::elf_cache` 共享不可变 InitRD 只读整页 + 逻辑配额按域独立计费 | `N=4`（$H=25$）净省 **`100` 物理帧**，逻辑配额拒绝点 **`39==39`** 一致 |
| **双层 `fork` 孤儿逃逸与残留** | 用户态 `kill -9` 存在竞态窗口，脱管孙进程滞留远端核 | `AgentDomain` 五态机置 `Closing` + `reaping_pids[256]` + `IPI_RESCHED` | 4 核双层 `fork` 残留 **`1 → 0`**，冻结不可伪造 `72B + 56B` 双回执 |

![VexelOS 双架构四层模块化多核内核总体架构图](./docs/images/vexelos-arch.svg)

---

## 评委 3 分钟速验路径

VexelOS 通过容器锁定双架构工具链（Rust `nightly-2026-12-08`，`x86_64-unknown-none` + `riscv64imac-unknown-none-elf`、Limine v9.6.7、QEMU、EDK2/OpenSBI、`e2fsprogs`）实现 100% 离线复现。评委仅需 **3 条命令**即可端到端核验双架构运行、65 场景掉电与 500 分双向教学门禁：

```bash
# 1. 首次构建离线锁定双架构工具链容器（若宿主机已预置 vexelos-builder:latest 可跳过）
make docker-image

# 2. 双架构全栈冒烟验证（x86_64 8 模式 + 65 场景掉电 + RV64 4 核 PCIe AHCI/e1000/ramfb）
make test-smoke && make test-smoke-rv64
# 预期关键输出：8/8 PASS + 2/2 PASS · crash_points=65 corruptions=0 · Post-QEMU e2fsck -fn == 0

# 3. 5 套 100 分教学实验正反双向防假绿校验（隔离临时副本验证参考解 PASS + 挖空反例 FAIL）
make check-solutions
# 预期关键输出：参考解 500/500 PASS + 5 份挖空反例 5/5 EXPECTED-FAIL（Lab1:20 Lab2:0 Lab3:0 Lab4:0 Lab5:15）
```

<details>
<summary><strong>展开：完整双架构构建、真实分布实验（Exp E2/E3/E4）、外部 C 验证与内核交互台命令清单</strong></summary>

```bash
# 双架构生产 ISO 构建与静态洁净度审计（9/9 W^X、0 FP/SIMD、/notices/ 逐字节一致）
make iso && make verify-iso
make iso-rv64 && make verify-iso-rv64

# 交互式启动 x86_64 4 核 UEFI/OVMF + Intel e1000（按 F1–F4 打开实时白盒 HUD）
make run

# 双架构 500 分自动判分（支持 --arch riscv64）
make grade
python3 scripts/grade-labs.py --arch riscv64 --no-build

# 真实分布静态表离线核验 & 双架构 Exp E2/E3/E4 实测（含正反例与 e2fsck）
python3 scripts/extract_tracelab_dist.py --verify-static
bash scripts/run-exp-e.sh --arch x86_64 --exp all
bash scripts/run-exp-e.sh --arch riscv64 --exp e4

# 独立仓外标准 C 程序（零修改 MIT suckless sbase 0.1 cmp.c）双架构编译与 AgentDomain 实测
make -C examples/external-c-cmp test
```

在 `vexel>` 内核交互台中还可直接体验：
1. **硬件与存储巡检**：`sysinfo`、`smp`、`disk`、`mem`、`net info` 查看 4 核 SMP、PCI AHCI SATA DMA、Intel e1000、PAT WC 双缓冲帧缓冲与四大 VFS 挂载点。
2. **内核隔离与并发实测**：`demo contracts`、`demo agent`、`demo mmap`、`demo swarm`、`demo net`、`exec /bin/bench_concurrent.elf smoke`、`bench-exp-c`、`bench-crash`。
3. **白盒实时教学 HUD**：任意时刻按 `F1`–`F4` 切入开中断（`IF=1`）四面板图形遥测界面，按 `Esc`、`F5` 或 `q` 瞬时返回并归还临时缓冲。

</details>

进入 `vexel>` 后键入 `sh`，即可在零堆 Ring 3 `/bin/sh.elf` 中直观体验工作空间提交、真实 `on_cpu_cyc` 回执、`.env` 硬拦截与瞬时回退：

```text
vexel-sh> wt create fix_bug /mnt/ext4/var
[wt] created fix_bug id=65537
vexel-sh> echo fn_fix_v1 > /wt/fix_bug/patch.rs
vexel-sh> wt commit fix_bug
[wt] commit #1 parent=#0 changed=1 pages=1 hash=6ae91716
vexel-sh> domrun fix_bug 256 cat patch.rs
fn_fix_v1
[receipt] branch=fix_bug domain=1 exit=0 oom=0 reaped=0 peak_pages=1 sec_denies=0 created=1 modified=0 deleted=0 diff_entries=1 gen=103 cycles=412850 on_cpu_cyc=184220 ctx_sw=4 weight=100
vexel-sh> domrun fix_bug 256 cat .env
cat: cannot open .env (rc=-13)
[receipt] branch=fix_bug domain=2 exit=1 oom=0 reaped=0 peak_pages=1 sec_denies=1 created=1 modified=0 deleted=0 diff_entries=1 gen=103 cycles=318400 on_cpu_cyc=129510 ctx_sw=3 weight=100
vexel-sh> wt rewind fix_bug 1
[wt] rewound fix_bug to #1
vexel-sh> wt discard fix_bug
[wt] discarded fix_bug
```

> **3 处现场亮点**：① `[receipt]` 融合 **72B 不可伪造执行回执 + 56B `DomainCpuStats` 真实 `on_cpu_cyc`**，区分墙钟与实际算力；② `cat .env` 触发 Layer 0 路径分类硬拦截 **`rc=-13 (EACCES)`** 并递增 `sec_denies=1`；③ `wt rewind` 在有界扁平清单上即时回退且零磁盘回写。

---

## 四大核心架构设计

### 1. `x86_64` & `RISC-V 64` 双架构对称 HAL 与跨架构零 VirtIO 驱动栈

**一套源码树经编译期窄接口 HAL 正式支持双架构，上层 86%+ 内核、驱动与 9 个静态 `W^X` ELF 双端同源复用。**

- **双架构对称 HAL**：`x86_64` 覆盖 Limine BIOS/UEFI 双模引导、4 核 APIC/IOAPIC、4 级 PML4+PCID 与 `SYSCALL/SYSRET`；`RISC-V 64` 覆盖 UEFI `BOOTRISCV64.EFI`、OpenSBI HSM/Timer/RFENCE、PLIC、3 级 Sv39+硬件位宽收敛 ASID+软件 `A/D` 与 `ecall/sret`。
- **防活锁多核同步**：FIFO Ticket `IrqSpinLock` 在关中断自旋内主动轮询刷页根治 ABBA 活锁；`tlb_ack_seq` 闭合慢核上线漏刷窗口；RV64 严格分离本核 `rdcycle` 与全核 `rdtime`。
- **零 VirtIO 原生硬件栈**：借助 PCIe ECAM 与 `PCI_IRQ_CHAIN` 共享 INTx 防误断护栏，双架构零分叉复用 `ich9-ahci` SATA DMA、Intel `e1000` 与 PAT WC / `ramfb` 2D 脏矩形双缓冲 GOP。

### 2. 以执行域为轴的真实 CPU 记账、两层公平调度与事务化归属

**将执行域作为 CPU、内存、工作空间与进程树的统一调度和治理单元，彻底消除 `fork` 洪泛抢占与双层 `fork` 孤儿逃逸。**

- **双结构记账 ABI**：保留 72 字节 `ExecutionReceipt` 向后兼容，新增 56 字节版本化 `DomainCpuStats` 采集真实 on-CPU 周期（同刻防重计、非单调倒退容错不负扣）。
- **两层公平与跨域 PIP**：外层确定性 Stride（固定权重 + 多核在途预留 `reserved_pass_delta` + 唤醒防囤积夹紧）+ 内层 EEVDF + 跨域传递性 `RtMutex` PIP（越组提权期间费用仍归持锁原域）。
- **事务化状态机与围剿**：`Creating → Active → Closing → Draining → Closed` 配合 RAII `DomainCreateTx` `4→3→2→1` 逆序回滚、分支独占写租约（`EBUSY`）与跨 4 核 `IPI_RESCHED` 孤儿强制收割。

![以执行域为核心的统一资源治理、两层公平调度与跨核收割闭环](./docs/images/execution-domain-arch.svg)

### 3. 混合分页、双口径资源账本与不可变 ELF 只读页共享

**打通虚拟内存与工作空间统一硬配额，在严守 14 级单向锁序前提下实现物理共享、逻辑独立与零断档延迟退费。**

- **混合分页与在线裂变**：双架构统一 4K/2M 分页与唯一入口 `split_cow_2m_with_quota`（`2M→512×4K` 五步在线写时裂变，其余 511 页保持零拷贝只读共享）及 VMM ↔ Page Cache 可睡眠 `#PF` 文件 `mmap`。
- **统一层次账本与 $I_{\text{pending}}$**：`Session → ToolCall` 无锁 `child → parent` 扣费、父拒原子回滚（`Session=8/A=6/B=6` 零漂移），并通过 $R_1 \to R_2$ 先增后减两级延迟退费根治 4 核紧配额幻象 `ENOMEM`。
- **双口径分账与 `mm::elf_cache`**：物理层共享不可变 InitRD 只读 `RX`/`R` 整页（$N=4$ 省 `100` 帧），逻辑配额层独立计费确保拒绝点完全一致（`x86_64: 39==39`、`RV64: 31==31`）。

### 4. `ext4 + JBD2` 持久底座、内存态工作空间（`fs/workspace`）与能力隔离

**探索期零磁盘回写，显式合并经 `ext4 + JBD2` 崩溃一致持久化，叠加受 Capsicum 启发的能力围栏与单端点网络熔断。**

- **崩溃一致持久底座**：与宿主机 `e2fsck -fn` 互认的 `ext4` Extent + `JBD2` 两趟撤销支配恢复（`seq_le` 防回绕 + `JBD2_MAGIC` 反转义），通过 65 场景软件块层故障注入矩阵 **0 损坏**。
- **4 层内存态工作空间（`fs/workspace`）**：五级单调路径分类、整文件 SHA-256（4 KiB 物理页承载）锁外去重、扁平 Manifest + 历史唯一页数缓存（稳态全量重扫 `= 0`）、53-bit `Slot+Gen` 句柄与文件级三路冲突预检（4 MiB 前像尽力补偿）。
- **能力沙箱与外部 C 验证**：不可逆 `SYS_CAP_ENTER`、`CAP_NET` 单端点白名单（吊销 ≤ 20 ticks 熔断 TCP）、Contract 1 拦截未委托域内 `SYS_EXECVE`，并经零修改 MIT `suckless sbase 0.1 cmp.c` 双架构 `SYS_FEXECVE` 隔离实测验证。

![内存态工作空间引擎（fs/workspace）与双路统一资源账本拓扑](./docs/images/workspace-isolation-arch.svg)

---

## 核心实测对比速览（官方空载 KVM 实测与精确口径）

> **科研口径声明**：下表绝对性能数据均采集自空载 32 核宿主机 `x86_64` KVM 硬件虚拟化（统一合流基线 `520a1dae`，512 MiB 1C/4C 交错 ABBA 串行实测；G1–G5 与核心微基准采自 256 MiB 4C AHCI DMA）。**Exp E2/E3 严格标注为基于真实工具调用分布的合成负载**（UW SyFi TraceLab v0.0.2 CC BY 4.0 + 本机 Pi 聚合直方图）；**`RISC-V 64` 仅运行于 QEMU TCG 做功能一致性与零泄漏核验，绝不与 `x86_64` KVM 混比绝对耗时**；4C VFS 锁主导区间与 100 Hz PIT 节拍桶均如实披露。完整分布见 [docs/BENCHMARKS.md](./docs/BENCHMARKS.md)。

| 评测维度 | 基线对照 | VexelOS 机制 | 实测核心收益 | 精确边界与核验 |
| :--- | :--- | :--- | :--- | :--- |
| **Exp A** 普通文件读缓冲（30 对） | `256 B` 读块（`1 MiB` 4,096 读；旧 `512 B` P95 `+58.90%`） | `4 KiB` + 小文件自适应 SLUB 快路径 | `1 MiB` 1C 中位 **`-27.39%`** / P95 **`-40.12%`**；`512 B` P95 **`-11.73%`** | `SYS_READ` 降 **16.0×**；`512 B` 绝对 P95 降 **7.70×**（`697k → 90.5k`） |
| **Exp B** 历史唯一页数缓存（30 对） | 每次写入全量重扫历史（2,048 扫/轮） | `cached_history_unique_pages` | 中位提速 **4.78×–4.81×**（`-79.1%`） | 稳态全量重扫 **`2,048 → 0`**，黄金差 `0` |
| **Exp C1–C3** 执行域调度（30 对/120） | Flat EEVDF：`1C A1/B8` 仅占 `11.0%` | 真实记账 + 外层 Stride + 内层 EEVDF + PIP | 记账开销 **`+0.6% / +0.8%`**；A 份额 **`49.9%`**；PIP P95 **`-33.0% / -29.3%`** | `4C A1/B8` `24.9%`、`A2/B8` `48.7%`，吞吐 **`0.0%`** 损耗 |
| **Exp D** ELF 只读页共享（30 对 × 4） | `elf_cache = off`（$H=25$） | `mm::elf_cache` 物理共享 + 逻辑独立 | `N=4` 净省 **`100` 帧**；1C 全面加速 **`-4.45%..-5.79%`**；4C Warm `N=4` **`-0.53% / -1.69%`** | 4C `exec/barrier` ≥5M 尖刺 **`0/480`**；`min_quota` **`39==39`**（RV64 **`31==31`**） |
| **Exp E2** 真实分布干扰（Pi 30/15 对 + TraceLab 10 对） | Flat EEVDF 下前台被压制 `5.2×–8.2×` | 分层 Stride + EEVDF 执行域隔离 | Pi 1C 总耗 **`-64.0%..-74.8%`** / P95 **`-40.0%..-64.0%`**；TraceLab 1C **`-47.6%..-61.0%`** | 4C 揭示共享 VFS 锁主导（仍降 `1.9%–2.9%` / P95 `6.4%–9.5%`）；`--neg-corrupt` 双端必败 |
| **Exp E3** 100 轮长期回收 | 100 轮 × 160 批 = **84,100** 次真实读写 | 完整建域/关域/工作空间 GC 闭环 | 稳态 `batch_p50` 漂移 **`-0.12%`**（`458.2k → 457.7k`） | 100 轮四项泄漏 delta 恒 **`[0..0]`**，`e2fsck -fn == 0` |
| **Exp E4 & 外部 `sbase 0.1 cmp`** | 双架构离线正反例 & 零修改 MIT C 程序 | `AgentDomain` + `SYS_FEXECVE` + Contract 1 | Exp E4 **5/5** 正反例双端全绿；`cmp.elf` **9/9** 直跑 + **5/5** 域跑全绿 | `e2fsck=0`、0 泄漏、Contract 1 未委托直跑硬拦 `EACCES (-13)` |
| **G1–G5 & 65 场景掉电**（4C 256M） | `ext4` 全拷贝 / 内核队列 / CPU 0 锁链 | `fs/workspace` + `BranchContext` + JBD2 | 建分支快 **400×**、特定负载 CAS 省页 **21×**、直查快 **3.03×**、PIP 降 **2,040×** | 65 场景掉电 **`corruptions = 0`**，外层 `e2fsck -fn == 0` |

---

## 白盒教学 HUD 与五套 500 分双架构自动判分实验

在 4 核 SMP 1280×800 环境下按 `F1`–`F4` 可实时透视内核内部状态，所有遥测快照均在获取显示锁前锁外分步采集，双缓冲提交边界保持开中断（`IF=1`）：

| `F1 · Memory（Buddy / 双口径分账 / ELF-ROCache）` | `F2 · VMM/PT（x86 四级 / RV64 Sv39 / 2M 演示）` |
| :---: | :---: |
| ![F1 Memory HUD](./docs/images/hud-f1-memory.png) | ![F2 VMM/PT HUD](./docs/images/hud-f2-vmm.png) |
| `F3 · Sched/PIP（4 核负载 / 域份额 / PIP 甘特）` | `F4 · FS/Audit（PageCache / CAS 去重 / 审计环）` |
| ![F3 Sched/PIP HUD](./docs/images/hud-f3-sched-pip.png) | ![F4 FS/Audit HUD](./docs/images/hud-f4-fs-audit.png) |

项目内置 **5 套零核心侵入、每题 100 分（总分 500 分）** 的细粒度原理实验及 **Exp E4 最小离线双架构教学 Harness**，全部支持 `x86_64` 与 `RISC-V 64` 同源判分及 `make check-solutions` 双向防假绿校验：

| 实验目录 | 分值 | 核心内核原理与源码锚点 | 观测界面 |
| :--- | :---: | :--- | :--- |
| [labs/lab1_dual_arch_hugepage_cow](./labs/lab1_dual_arch_hugepage_cow/README.md) | 100 | 跨架构（x86_64 四级 vs RV64 Sv39 三级）2M→4K 写时裂变与配额回滚（`mm/address_space.rs`） | `F1` / `F2` |
| [labs/lab2_domain_cpu_sched](./labs/lab2_domain_cpu_sched/README.md) | 100 | 执行域真实 on-CPU 记账、外层 Stride 选域与跨域 `RtMutex` PIP（`sched/eevdf.rs`、`sync/rt_mutex.rs`） | `F3` / `bench-exp-c` |
| [labs/lab3_ext4_jbd2_recovery](./labs/lab3_ext4_jbd2_recovery/README.md) | 100 | `ext4` JBD2 WAL 两趟崩溃恢复、撤销支配、魔数反转义与 65 场景掉电（`fs/ext4/jbd2.rs`） | `F4` / `bench-crash` |
| [labs/lab4_workspace_cache](./labs/lab4_workspace_cache/README.md) | 100 | 整文件 SHA-256 去重、Secret 零信任围栏与历史唯一页数缓存零全扫（`fs/workspace/{cas,policy,history}.rs`） | `F4` / `bench_concurrent` |
| [labs/lab5_domain_mem_quota](./labs/lab5_domain_mem_quota/README.md) | 100 | 层级内存配额父拒原子回滚（`Session=8/A=6/B=6`）与事务化执行域逆序回滚（`mm/address_space.rs`、`agent/domain.rs`） | `F1` / `bench_concurrent` |

---

## 文档导航、透明代码规模与开源许可

**按角色快速阅读**：
- **评委快速核验**：[docs/VexelOS-系统设计文档.pdf](./docs/VexelOS-系统设计文档.pdf)（或 [docs/DESIGN.md](./docs/DESIGN.md)）→ [docs/BENCHMARKS.md](./docs/BENCHMARKS.md) → [docs/EVOLUTION.md](./docs/EVOLUTION.md)
- **教学与实验复现**：[docs/TEACHING_MANUAL.md](./docs/TEACHING_MANUAL.md) → `labs/lab{1..5}_*/README.md` → `scripts/run-exp-e.sh --exp e4`
- **实机演示、外部 C 验证与合规审查**：[docs/VMWARE_CHECKLIST.md](./docs/VMWARE_CHECKLIST.md) → [examples/external-c-cmp/README.md](./examples/external-c-cmp/README.md) → [docs/AI_USAGE.md](./docs/AI_USAGE.md) / [docs/THIRD_PARTY.md](./docs/THIRD_PARTY.md)

| 文档 | 内容说明 |
| :--- | :--- |
| [docs/DESIGN.md](./docs/DESIGN.md) | 《VexelOS 系统设计文档》学术专著，含 13 张原创白底矢量 SVG、4 张实机 HUD、端到端走查与五大缺陷攻关实录 |
| [docs/VexelOS-系统设计文档.pdf](./docs/VexelOS-系统设计文档.pdf) | 100% 离线纯开源字体 `XeLaTeX` 出版级 A4 正式交付版（0 Type 3 字体对象、0 专有字体、0 本地文件 URI） |
| [docs/BENCHMARKS.md](./docs/BENCHMARKS.md) | Exp A/B/C/D/E2/E3/E4 空载 KVM 官方正式数据、G1–G5 消融、65 场景掉电、外部 C 实测与 RV64 功能对等报告 |
| [docs/EVOLUTION.md](./docs/EVOLUTION.md) | 《VexelOS 架构演进与关键工程决策记录》，梳理架构跃迁、主动做减法与高危并发缺陷攻关复盘 |
| [docs/TEACHING_MANUAL.md](./docs/TEACHING_MANUAL.md) | 《VexelOS 操作系统原理教学实验指导书》，涵盖 5 套 100 分实验、Exp E4 课堂 3 分钟演示与双架构排障阶梯 |
| [docs/VMWARE_CHECKLIST.md](./docs/VMWARE_CHECKLIST.md) | VMware Workstation 4 vCPU / 512 MiB 8 项实机复验清单、空白实录表与 4–5 分钟 1080p 演示分镜脚本 |
| [docs/AI_USAGE.md](./docs/AI_USAGE.md) | AI 辅助开发合规披露台账、人工否决决策、跨模型独立只读审查与自动化门禁验证记录 |
| [docs/THIRD_PARTY.md](./docs/THIRD_PARTY.md) | 第三方组件、UW SyFi TraceLab v0.0.2（CC BY 4.0）、`suckless sbase 0.1`（MIT）与上游许可证全文 |

- **透明分层代码规模（基线 `f19300c9`）与极简依赖**：全仓受跟踪 Rust 源码共 **166 个文件、103,055 Raw 行 / 88,660 净 SLOC**（13 项严格互斥分层详见 `docs/DESIGN.md` §1.4）：
  - **非验证内核源码**（`kernel/src/` 除 `verify/`）：**119 文件、69,844 Raw / 59,650 SLOC**（`arch/` 9,031、`mm/` 11,503、`sched/`+`sync/` 8,581、`fs/ext4/`+`page_cache` 7,041、`fs/workspace/` 4,183、`fs/` 其余 2,034、`drivers/`+`net/` 8,860、`agent/`+`user/` 10,346、`hud/`+顶层 8,265）；
  - **内核验证与评测套件**（`kernel/src/verify/`）：**27 文件、20,809 Raw / 18,031 SLOC**；
  - **Ring 3 用户态工程**（`user/src/`）：**18 文件、12,370 Raw / 10,951 SLOC**（主体 13 文件 8,130 Raw + `user/src/exp_e/` 5 文件 4,240 Raw，产出 9 个同源双架构静态 `W^X` ELF）；
  - **宿主构建脚本**（`kernel/build.rs`、`user/build.rs`）：**2 文件、32 Raw / 28 SLOC**（目标侧纯 `no_std` 共 164 文件 / 103,023 Raw / 88,632 SLOC）；
  - **仓外独立标准 C 验证工程**（`examples/external-c-cmp/`，不计入 Rust 行数）：**16 个 C/H/Asm/LD 文件（1,224 Raw / 1,080 SLOC）** + 双架构测试脚本 `test_dual_arch.sh`（605 Raw）；
  - **单一外部 Crate 依赖**：仅直接依赖 **`limine 0.5.0`**（传递依赖 `bitflags 2.13.2`），生产 ISO 为 `build/vexel-os.iso`（`17,031,168 B`）与 `build/vexel-os-riscv64.iso`（`16,033,792 B`）。
- **赛事归属与开源许可**：面向 2026 全国大学生计算机系统能力大赛操作系统设计赛华东区域赛 OS 原理赛道（`26OS_HDK`，队伍 ID：`T2026102699913644`）。源代码与构建脚本采用 [MIT License](./LICENSE)，全部文档与插图采用 [CC BY-SA 4.0](./docs/LICENSE-DOCS.md)。
