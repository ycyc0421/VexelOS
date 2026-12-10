# VexelOS 操作系统原理教学实验指导书

> **适用对象**：本科《操作系统原理》《系统级编程》《计算机系统能力综合实验》课程实验与课堂现场演示  
> **配套系统版本**：VexelOS `v0.7.0`（M0–M8 全栈闭环 · 冻结内核基线 `7c3f3e7`，`build/vexel-os.iso`，SHA-256 `23aca531d005e43c6e16ad97c5bbc30a3cb2bbfe9b8eb2ce1e6c313ca1ea20a0`，UEFI + Legacy BIOS 双模；已完成 QEMU 6 模式自动化冒烟验证；VMware 实机 `35d529f` 修复版已由项目所有者确认，`7c3f3e7` 终版待按清单完成含 `e1000` NAT 在内的最终实机点验）  
> **文档许可协议**：[Creative Commons Attribution-ShareAlike 4.0 International (CC BY-SA 4.0)](./LICENSE-DOCS.md)  
> **前置参考文档**：[VexelOS 系统设计文档](./DESIGN.md) · [VMware 实机验收手册](./VMWARE_CHECKLIST.md) · [量化微基准报告](./BENCHMARKS.md)

---

## 实验环境快速准备

本指导书全部 9 个实验均基于统一的 **VexelOS 生产镜像 `build/vexel-os.iso`** 完成，无需修改内核源码或安装特殊宿主机驱动（实验九联网 Coding Agent 仅需在宿主机启动零外部依赖的 `third_party/mini-pi/bridge/llm_bridge.py`）：

1. **Docker 构建与 QEMU 一键启动（Linux / macOS / WSL2）**：
   ```bash
   make docker-image  # 首次使用前构建固定工具链与 QEMU/OVMF 容器镜像（仅需执行一次）
   make build         # 编译并打包 build/vexel-os.iso（需 Docker 与 Make）
   make run           # UEFI/OVMF 模式启动（推荐）；或 make run-bios 使用 Legacy BIOS
   ```
   > **图形显示与 HUD 前提说明**：`make run` / `make run-bios` 在宿主机已安装图形版 QEMU（及 OVMF）时会以 `-vga std` 弹出宿主机图形窗口；若经由 Docker 回退至 `-display none -serial stdio` 无头模式，虽然虚机内仍保留 `-vga std` 后台帧缓冲（`scripts/capture-screenshot.sh` 即从该后台帧缓冲读出 HUD 截图），但**没有宿主机图形交互窗口供学生实时按键观察 HUD**，仅可通过 COM1 串口操作 `vexel>` 文本 Shell（若显式以 `-vga none` 禁用显卡，内核则会直接拒绝进入 HUD）。如需实时按 `F1`–`F4` / `[P]` 上机交互体验 4 面板 GOP HUD，请使用带图形显示窗口的宿主机 QEMU（`-vga std`）或 VMware 虚拟机控制台。
2. **VMware Workstation / Intel x86_64 宿主 Fusion 实机启动**：直接新建 64 位虚拟机挂载 `build/vexel-os.iso`（注：Apple Silicon / ARM 宿主 VMware Fusion 不适用 x86_64 客户机；详细参数与 10 项实机点验见 [VMWARE_CHECKLIST.md](./VMWARE_CHECKLIST.md)）。
3. **全局交互快捷键速查**：
   - 在 `vexel>` Shell 中随时按 **`F1` / `F2` / `F3` / `F4`**（或输入 `hud 1` ~ `hud 4`）进入 4 面板实时遥测 HUD；
   - 按 **`Esc` / `F5` / `q`** 瞬时退出 HUD 返回 `vexel>` 提示符；
   - 控制台支持 **`↑`/`↓`** 历史命令、**`Ctrl+L`** 清屏、**`Ctrl+C`** 中断当前输入行。

---

## 实验一：Linux Buddy 与 SLUB 分配器及 4K/2M 页表在线拆分观测

### 1.1 实验目的
1. 理解 Linux 物理页帧伙伴系统（Buddy Allocator, Order `0..=10`）的二进制伙伴分裂与合并机制。
2. 理解 Linux SLUB 内核堆（`kmalloc-16..2048`）如何叠加于 Buddy `PageMeta` 实现零头部开销的小对象分配与空页回收。
3. 掌握 x86_64 四级页表（4 KiB）与三级大页（2 MiB, `PD.PS=1`）地址翻译差异，实机观测在线大页分裂（`split_2m_page`）与按需调页（Demand Paging `#PF`）。

### 1.2 前置原理
- **Buddy 系统**：将连续物理页帧按 $2^k \times 4\text{ KiB}$（$k \in [0, 10]$，覆盖 `4 KiB ~ 4 MiB`）分阶管理；释放块 `pfn` 时检查伙伴 `pfn ^ (1 << order)` 是否同阶空闲，若空闲则向上递归合并。
- **SLUB 分配器**：面向 `16B ~ 2048B` 小对象，每 Slab 占用 1 帧 4 KiB 页并在页内空闲对象首部嵌入 `u16` 偏移构成空闲链；对象全部释放归零时立即归还 Buddy。
- **2 MiB 大页与在线拆分**：x86_64 页目录项 `PD[idx]` 置位 `PS (bit 7) = 1` 时跳过 `PT` 直接映射连续 2 MiB 物理帧（3 级翻译）；当需单独修改其中某一 4 KiB 页权限时，内核必须分配新 4 KiB `PT`，填满 512 个 4 KiB 项并转换 `PAT` 位后替换 `PD` 项并刷新 TLB。

### 1.3 操作步骤与精确指令

1. **查看物理页与堆快照**：在 `vexel>` 提示符下依次执行：
   ```text
   sysinfo
   buddyinfo
   slabinfo
   cat /proc/meminfo
   ```
2. **使用 F1 HUD 图形化观察 Buddy 与 SLUB**：
   - 按 **`F1`**（或输入 `hud 1`）打开 `F1:Memory` 面板；
   - 观察上方 4 张 KPI 卡中的 `splits / coalesces`、中部 `Ord 0..10` 水平柱状图以及底部 `kmalloc-16..2048` 利用率表；
   - 按 **`Esc`** 返回 Shell。
3. **手工遍历四级页表与内核 VMA**：
   ```text
   vma
   walk 0xffffffff80000000
   walk 0xfffff00000000000
   ```
4. **实测 2 MiB 大页在线分裂与按需调页 `#PF`**：
   ```text
   test-hugepage
   test-demand
   ```
5. **使用 F2 HUD 交互观测 4 级 / 3 级页表流水图**：
   - 按 **`F2`**（或输入 `hud 2`）打开 `F2:VMM/PT` 面板；
   - 连续按 **`[Space]`**（或 **`[Tab]`**）在 5 个预设虚拟地址间轮换：`Kernel .text` -> `2M HugeDemo` -> `HHDM Direct` -> `IST1 Stack` -> `IST1 Guard`；
   - 重点对比 `2M HugeDemo`（`PD` 显示 `PS=1 (2 MiB LEAF)`、`PT` 显示 `BYPASSED (HUGE)`）与 `IST1 Guard`（显示 `UNMAPPED` 保护页），并核对上方 `Demand #PF` 与 `2M->4K Splits` 计数器增量；
   - 按 **`Esc`** 返回 Shell。

### 1.4 预期观察现象
- `buddyinfo` 与 `F1` 面板显示 256 MiB 虚拟机下约 `174 ~ 184 MiB` 可用物理内存，高阶 `Ord 10 (4 MiB)` 保留大量连续大块；
- `walk 0xffffffff80000000` 显示 `MAPPED` 且具备内核代码段标志（无 `W`、`NX=0`），`walk 0xfffff00000000000` 显示 `UNMAPPED`（`ist1.guard` 栈溢出保护页）；
- `test-hugepage` 报告 2 MiB 大页映射 -> `split_2m_page` -> 局部 `protect_4k` -> 数据校验无损 -> 全部帧回收；执行后 F2 顶栏 `2M->4K Splits` 计数递增 `+1`；
- `test-demand` 触发真实 `#PF` 补页并使 `Demand #PF` 计数递增。

### 1.5 思考题
1. 在 `F2:VMM/PT` 面板中，为什么 `ist1.guard` 与 `task.guard` 的 VMA 标志为 `---k---` 且页表显示 `UNMAPPED`？当内核递归过深触碰该页时会触发什么异常，为何不会引发三重故障（Triple Fault）？
2. 执行 `split_2m_page` 将 2 MiB 大页拆分为 512 个 4 KiB 页时，为什么必须额外把 `PD` 中的 `PAT (bit 12)` 转换映射到 `PT` 中的 `PAT (bit 7)`？

---

## 实验二：TLB 大页加速原理与 `RDTSC` 硬件序列化微基准测试

### 2.1 实验目的
1. 理解 CPU TLB（转译后备缓冲）容量限制与 4 KiB 分页 vs 2 MiB 大页对 TLB 命中率及页表遍历开销的影响。
2. 掌握使用硬件 `lfence; rdtsc; lfence` 全序列化屏障、交替配对采样与指针追逐（Pointer-Chasing）消除预取器与乱序执行干扰的微基准方法论。

### 2.2 前置原理
- 访问连续 2 MiB 内存时，4 KiB 分页需占据 **512 个 TLB 表项**（冷 TLB 下最多触发 512 次 4 级页表遍历），而 2 MiB 大页仅需 **1 个大页 TLB 表项**。
- 现代超标量 CPU 具备硬件流式预取器与乱序内存级并行（MLP），若顺序访问内存会掩盖 TLB 缺失延迟。VexelOS `bench-all` Suite 1 采用全周期伪随机步进 `next = (cur * 21 + 37) mod 512` 构造数据依赖指针链，并以 **16 轮交替配对**（`4K -> 2M` / `2M -> 4K`）配合冷 `CR3` 刷新统计中位数与四分位距（IQR）。

### 2.3 操作步骤与精确指令

1. **查看 CPU 硬件能力与时钟标定**：
   ```text
   sysinfo
   ```
   记录输出中的 `CPU Vendor`、`Est. Clock`（`tsc_per_tick`）以及 `PCIDE`、`SMEP`、`NXE` 状态。
2. **运行快速单轮内存微基准**：
   ```text
   bench-mem
   ```
3. **运行完整硬件序列化微基准套件（Suite 1–6）**：
   ```text
   bench-all
   ```
   等待全部 6 个 Suite 运行完成（在 KVM 下约数秒，纯 TCG 下需约 15–30 秒），重点记录 `[BENCH][MEM]` 行。

### 2.4 预期观察现象
- `bench-mem` 输出 4 KiB 与 2 MiB 访存周期及 SLUB 64B/512B 分配释放周期；
- `bench-all` 的 `[BENCH][MEM]` 在冻结镜像 KVM 宿主机（`AuthenticAMD 2494 MHz`，对齐 [`docs/BENCHMARKS.md`](./BENCHMARKS.md) Suite 1）下呈现稳定可复现参考值：
  - **4 KiB 指针追逐（16 × 512 页）**：中位数 `38,250 TSC ticks`（`74 cyc/op`，IQR `25`）；
  - **2 MiB 大页指针追逐（16 × 512 页）**：中位数 `33,125 TSC ticks`（`64 cyc/op`，IQR `25`），稳定加速 **`1.15x`**；
  - **Buddy Order 0 / Order 9**：`218 cyc/op` / `108 cyc/op`；**SLUB `kmalloc-64` / `kmalloc-512`**：`223 cyc/op` / `221 cyc/op`；
  - 结尾必须出现 `buddy_leaked=0` 与 `[BENCH][END] status=ok`。

### 2.5 思考题
1. 为什么不能仅用单条 `rdtsc`（不加前后 `lfence`）测量几十个时钟周期的 Buddy/SLUB 函数开销？
2. 为什么将 4K 与 2M 基准改为“16 轮交替配对 + 中位数/IQR”比“先跑完 16 轮 4K 再跑 16 轮 2M 取均值”更具统计严谨性？

---

## 实验三：Linux EEVDF / MLFQ / RR 调度对比与「火星探路者」优先级反转 (PIP)

### 3.1 实验目的
1. 对比 Round-Robin (RR)、Unix 多级反馈队列 (MLFQ) 与 Linux 6.6+ EEVDF 三种调度策略在稳态切换开销与交互任务唤醒延迟（`Wake -> Dispatch`）上的本质差异。
2. 亲手复现经典的 1997 年「火星探路者（Mars Pathfinder）」优先级反转故障，并量化验证 RT-Mutex 优先级继承协议（PIP）如何消除无界/有界饥饿。

### 3.2 前置原理
- **RR**：固定 `4 ticks` FIFO 轮转，当存在 CPU 密集型后台任务时，刚被唤醒的交互任务需排在队尾承受严重队头阻塞。
- **MLFQ**：4 级队列 `Q0..Q3`（时间片 `2/4/8/16 ticks`），交互任务因频繁阻塞停留在高优先级 `Q0`，唤醒时可即时抢占；每 `100 ticks` 执行全局 Boost 防止低优先级饿死。
- **EEVDF**：基于权重维护虚拟运行时间 `vruntime` 与系统加权平均虚拟时钟 $V$，仅当任务具备资格（$ve_i \le V$，跨休眠保留有界符号 `vlag`）时按最早虚拟截止时间 $vd_i$ 调度。
- **优先级反转与 PIP**：当低优先级任务 `mpf-low (P25)` 持有共享互斥锁且被中优先级计算任务 `mpf-mid (P40)` 抢占时，等待该锁的高优先级任务 `mpf-high (P60)` 将被迫等待 `mpf-mid` 完成；启用 PIP 后，`mpf-low` 瞬时继承 `P60` 抢占 `mpf-mid` 并快速释放锁。

### 3.3 操作步骤与精确指令

1. **查看当前活跃任务与调度器状态**：
   ```text
   ps
   sched status
   ```
2. **体验运行时无损策略热切换与轨迹环**：
   ```text
   sched rr
   sched mlfq
   sched eevdf
   sched trace
   ```
3. **运行多任务同步（Producer-Consumer）与三策略量化对比基准**：
   ```text
   demo lock
   bench-sched
   ```
4. **命令行复现火星探路者优先级反转对比**：
   ```text
   demo pip compare
   ```
5. **在 F3 HUD 中进行可视化甘特图实时演示**：
   - 按 **`F3`**（或输入 `hud 3`）打开 `F3:Sched/PIP` 面板；
   - 依次按 **`[1]`**（切换 RR）、**`[2]`**（切换 MLFQ）、**`[3]`**（切回 EEVDF），观察顶部 `Active Policy` 与策略高亮按钮即时变化；
   - 按 **`[P]`** 现场触发 20-tick 火星探路者对比试验，观察右上角卡片刷新对比数据以及中部统一单调 TSC 甘特图中出现的琥珀色 `PipInherit` 竖线与翠绿色 `PipRestore` 竖线；
   - 按 **`Esc`** 返回 Shell。

### 3.4 预期观察现象
- `demo lock` 完成 128 项有界缓冲生产者-消费者同步且总和与异或校验和完全匹配；
- `bench-sched` 呈现极显著的唤醒派发延迟分化（冻结镜像 KVM 参考实测，对齐 [`docs/BENCHMARKS.md`](./BENCHMARKS.md) Suite 2）：
  - **RR**：`3` 次 `IRQ0 Wake` 样本合计 `wake_ticks = 18 ticks`（均值 `149,672,307 cyc`）；非 `IRQ0` 同步 `SemWake2Dispatch` `64,846,619 cyc`（`13 ticks`）；
  - **MLFQ**：`IRQ0 Wake` `wake_ticks = 0 ticks`（均值 `525 cyc`）；非 `IRQ0` 同步 `SemWake2Dispatch` **`1,510 cyc`**（`0 ticks`）；
  - **EEVDF**：`IRQ0 Wake` `wake_ticks = 0 ticks`（均值 `1,258 cyc`）；非 `IRQ0` 同步 `SemWake2Dispatch` **`4,990,465 cyc`**（`1 tick`）；
- `demo pip compare` 与 F3 HUD `[P]` 稳定复现：
  - **PIP OFF**：`mpf-high` 等待 **`22 ticks (220 ms)`**，`PipInherit=0 / PipRestore=0`；
  - **PIP ON**：`mpf-high` 等待 **`2 ticks (20 ms)`**，`PipInherit=1 / PipRestore=1`，延迟缩短约 **`11.0x`**。

### 3.5 思考题
1. 在 `F3:Sched/PIP` 甘特图中，`mpf-low` 释放 `bus_mutex` 触发 `PipRestore` 后，它的有效优先级是直接降回 `base_prio (25)` 还是需要综合检查它持有的其他锁？为什么？
2. EEVDF 为什么必须采用纯整数定点运算（`VTIME_SCALE = 1024`）并在每任务保留余数 `vtime_rem`，而不是直接使用 `f64` 浮点数计算虚拟时间？

---

## 实验四：Page Cache (`LRU` vs `Clock`) 扫描抵抗特性实测

### 4.1 实验目的
1. 理解内核 4 KiB 页缓存（Page Cache）如何在块设备与 VFS 之间充当内存缓存层，区分热读命中与脏页写回（Writeback）。
2. 通过严格隔离的确定性负载实验，对比经典 **LRU（最近最少使用）** 与 **Clock（二次机会算法）** 在“热工作集 + 顺序冷扫描”混合场景下的命中率差异。

### 4.2 前置原理
- VexelOS 页缓存（`kernel/src/fs/page_cache.rs`）默认管理 `128` 帧（`512 KiB`）来自 Buddy 的真实 4 KiB 物理页，支持运行时在 `LRU` 与 `Clock` 间无损热切换。
- 当执行 `cache bench` 时，内核分别构造两个**完全空白、互不污染的独立 `PageCache` 实例**（容量 `cap = 16` 页），运行完全相同的 `160` 次页访问序列（8 页热工作集与 8 页顺序冷扫描交替），并在实验结束后将全部物理帧精确归还 Buddy。

### 4.3 操作步骤与精确指令

1. **查看当前全局页缓存遥测状态**：
   ```text
   cache status
   cat /proc/cacheinfo
   ```
2. **执行严格隔离的 `LRU` vs `Clock` 对比基准**：
   ```text
   cache bench
   ```
3. **热切换全局页缓存策略并观测 `ext4` 同步写回（JBD2 提交）与 `sync`**：
   ```text
   cache clock
   write /mnt/ext4/lab4_note.txt PageCache-Clock-Writeback-Test
   cache status
   sync
   cache status
   cache lru
   ```
4. **在 F4 HUD 中动态切换并观察命中率柱状图**：
   - 按 **`F4`**（或输入 `hud 4`）打开 `F4:FS/Audit` 面板；
   - 按 **`[C]`** 键在 `LRU` 与 `Clock` 间切换，观察左上卡片中 `Active Policy`、`Hit / Miss Ratio`、`Occupancy` 与 `Writebacks` 实时状态；
   - 按 **`Esc`** 返回 Shell。

### 4.4 预期观察现象
- `cache bench` 在任意平台稳定复现以下精确数学结果（满足 `hits + misses == 160` 且 `evictions == misses - 16`）：
  - **LRU**：`hits=96, misses=64, hit_rate=60.0%, evictions=48`；
  - **Clock**：`hits=72, misses=88, hit_rate=45.0%, evictions=72`；
- 由于 VexelOS 当前 `ext4` 写入路径（`write_at` / `write_bound` -> `commit_tx()`）在接口返回前即同步执行 `data=ordered` 数据写回、JBD2 日志提交与元数据主页刷盘，因此 `write` 返回后即可在 `cache status` 中观察到 `Writebacks` 已立即递增且 `Dirty` 已归零（不会像延迟写回系统那样将脏页滞留至后续 `sync` 才落盘）；随后执行 `sync` 可确认全局块设备无残留脏页（`Dirty == 0`）。

### 4.5 思考题
1. 为什么在“8 页热工作集 + 8 页顺序冷扫描”的 16 页缓存负载下，Clock 算法的命中率（45.0%）显著低于精确 LRU（60.0%）？提示：追踪刚换入的冷页引用位（Reference Bit）与时钟指针扫描位置。
2. 为什么 VexelOS 页缓存在执行慢速块设备读写时必须释放 `IrqSpinLock`、钉扎目标页帧并在开中断的 `TaskMutex` 下执行磁盘 I/O？

---

## 实验五：标准 `ext4` 日志文件系统与原生只读 `Btrfs` 磁盘结构及宿主机互操作

### 5.1 实验目的
1. 掌握统一 VFS 5 大挂载树（`/` InitRD、`/proc`、`/mnt/ext4`、`/mnt/btrfs`、`/wt` Checkout）与遵循 Linux 磁盘格式受控子集的文件读写互操作流程。
2. 深入理解 `ext4` 的 **Extent Tree** 与 **JBD2 预写日志（WAL）** 崩溃恢复机制（已提交事务重放 vs 撕裂未提交事务回滚）。
3. 掌握现代 CoW 文件系统 **Btrfs** 的 Superblock 校验、Chunk 逻辑-物理地址映射、Root Tree 子卷枚举（`ROOT_REF` + `RDONLY`）与多级 B-Tree CRC32C 逐节点验证。
4. 验证 VexelOS 写入的真实 `ext4` 磁盘镜像可被宿主机标准 `e2fsck -fn` 零错误校验。

### 5.2 前置原理
- **`ext4`**：采用 4 KiB 块与 Extent 树替代传统间接块指针——在 inode 标志字段置位 **inode flag `EXT4_EXTENTS_FL` (`0x0008_0000`)** 表明该 inode 启用 Extent 布局，在 `i_block` 及外部树节点的 Extent 头部写入 **extent header magic `EXT4_EXT_MAGIC` (`0xF30A`)** 校验结构合法性（两者分别位于 inode flags 与 extent header，不可混淆）；所有元数据修改经 `inode 8` JBD2 日志严格按 `data=ordered -> 日志块+flush -> Commit+flush -> s_start+flush -> 主页 Checkpoint+flush -> 清零 s_start` 顺序落盘。
- **`Btrfs`**：一切元数据组织为写时复制 B-Tree，Superblock 位于 `0x10000` (`_BHRfS_M`)，每个 B-Tree 节点均带 Castagnoli CRC32C 校验和；逻辑地址经 Chunk Tree 翻译为物理地址，子卷与只读快照通过 `ROOT_ITEM` + `ROOT_REF` 挂载。

### 5.3 操作步骤与精确指令

1. **检查挂载点、块设备与初始文件树**：
   ```text
   mount
   ls /
   ls /mnt/ext4
   ls /mnt/btrfs
   ```
2. **在标准 `ext4` 上执行创建目录、读写、属性查询、落盘与删除**：
   ```text
   mkdir /mnt/ext4/lab5
   write /mnt/ext4/lab5/hello.txt Hello Standard Linux ext4 with JBD2!
   stat /mnt/ext4/lab5/hello.txt
   cat /mnt/ext4/lab5/hello.txt
   sync
   rm /mnt/ext4/lab5/hello.txt
   ```
3. **演练 `ext4` JBD2 崩溃恢复（已提交重放 vs 撕裂事务回滚）**：
   ```text
   ext4-journal-demo
   ```
4. **深度剖析原生 `Btrfs` 卷、真实 RW/RO 子卷与多级 B-Tree 轨迹**：
   ```text
   btrfs info
   btrfs subvols
   cat /mnt/btrfs/subvol_rw/manifest.txt
   cat /mnt/btrfs/snap_ro/manifest.txt
   btrfs inspect /docs/large-extent.txt
   ```
5. **（进阶 · 宿主机工具互操作核验）** 在宿主机终端执行自动化冒烟脚本，观察 VexelOS 通过物理 ATA PIO 修改 `ext4` 磁盘后被宿主机 `e2fsck -fn`、`debugfs` 与 `btrfs check --readonly` 独立校验的全过程：
   ```bash
   make test-smoke
   ```

### 5.4 预期观察现象
- `mount` 明确显示 5 个挂载点：`/` (`initrd`, `ro`)、`/proc` (`procfs`, `ro`)、`/mnt/ext4` (`ext4`, `rw`)、`/mnt/btrfs` (`btrfs`, `ro`) 与 `/wt` (`checkout`, `rw`)；
- `ext4-journal-demo` 在隔离 `OverlayBlockDevice` 上输出：`Committed Txn: replayed=1 txn ... data verified=true`、`Uncommitted/Torn Txn: ignored=1 txn -> rolled_back=true`、`journal_clean (s_start==0) = true`；
- `btrfs info` 显示 `Superblock CRC32C: ... [MATCH]`；`btrfs subvols` 列出 3 项真实树/子卷（`5 FS_TREE [rw]`、`256 subvol_rw [rw]`、`257 snap_ro [ro]`）；`btrfs inspect /docs/large-extent.txt` 清晰打印 `B-Tree Depth=2`（`lvl=1 -> lvl=0`）每个经过 CRC32C 校验的节点及 `REG` 物理 Extent 映射；
- `make test-smoke` 后置 `e2fsck -fn` 与 `btrfs check --readonly` 均以退出码 **`0`** 通过。

### 5.5 思考题
1. 在 `ext4` JBD2 提交过程中，为什么必须在 `page_cache` 中对当前事务涉及的脏元数据主页设置 `wal_pinned`？如果不钉扎，在内存紧张触发淘汰时会破坏什么崩溃一致性保证？
2. 对比 `btrfs inspect /README.txt` 与 `btrfs inspect /docs/large-extent.txt` 的输出，解释 Btrfs 如何区分 `INLINE` 内联小文件与 `REG` 常规大文件 Extent？

---

## 实验六：Ring 3 `SYSCALL`、CoW `fork()` 缺页异常与 Capsicum 最小权限能力派生/撤销

### 6.1 实验目的
1. 理解 x86_64 特权级隔离（Ring 0 vs Ring 3）、`SYSCALL`/`SYSRET` 切换机制及每进程独立 PML4 地址空间隔离。
2. 观察静态 `W^X` ELF64 加载、按需调页（`SYS_MMAP_ANON`）与写时复制 `fork()`（Copy-on-Write）缺页异常的完整生命周期。
3. 掌握 FreeBSD Capsicum 能力安全模型：权限单调衰减（`CAP_DERIVE`）、级联吊销（`CAP_REVOKE`）与不可绕过的安全审计日志，并验证非法 Ring 3 访存故障隔离。

### 6.2 前置原理
- **特权隔离与 `SYSCALL`**：用户进程位于低半规范地址空间（`0x0040_0000` 起），仅能通过 `SYSCALL` 发起内核受控系统调用（全系统共 **23** 个受控系统调用，本实验聚焦基础进程/I/O/内存及 Capsicum `CAP_DERIVE`/`CAP_REVOKE`/`CAP_RIGHTS`/`CAP_ENTER` 能力原语，实验八、九将进一步展开 `/wt` 与 `CAP_NET` 扩展调用）；任何直接读取高半核地址（如 `0xffff_8000_0000_0000`）或执行被 `CR0.TS/EM` 封禁的浮点/SIMD 指令的行为，均由内核捕获并仅终止违规进程（`-11 SIGSEGV` / `-4 SIGILL`）。
- **Copy-on-Write `fork()`**：`SYS_FORK` 不立即拷贝全部用户物理页，而是将父子可写页降级为只读并递增 `PageMeta.refcount`；待子进程写入时触发 `#PF (P=1, W=1)`，内核按需分配新 4 KiB 帧拷贝并重映射，确保父子内存严格隔离。
- **Capsicum 能力描述符与不可逆能力模式**：文件描述符携带细粒度权限掩码 `RWXSDV`（`READ|WRITE|EXEC|STAT|DERIVE|REVOKE`）；派生新 FD 时权限只能单调衰减（`parent & mask`），对父 FD 执行 `CAP_REVOKE` 会沿全局派生树迭代级联吊销同进程及跨 `fork()` 后代；调用不可逆 **`SYS_CAP_ENTER (203)`** 后，进程（及其后续 `fork()` 子进程）永久关闭全局路径环境权限，任何 `sys_open`/`sys_unlink` 均被立即拒绝并返回 `ECAPMODE (-94)` 且写入 `F4` 安全审计环。

### 6.3 操作步骤与精确指令

1. **查看 InitRD 内全部 9 个 Ring 3 静态页级 `W^X` ELF64 程序并运行 `hello.elf`**：
   ```text
   ls /bin
   cat /bin/README.txt
   exec /bin/hello.elf
   ```
2. **实测 Demand Paging + Copy-on-Write `fork()` 进程隔离**：
   ```text
   demo cow
   ```
3. **实测 FreeBSD Capsicum 独占 `O_EXCL` 创建、权限衰减、`cap_enter()` 能力模式与跨进程级联吊销**：
   ```text
   demo cap
   ls /mnt/ext4
   ```
4. **实测 Ring 3 非法内核地址访存故障隔离（验证内核不崩溃）**：
   ```text
   demo fault
   ```
5. **查看安全审计日志并在 F4 HUD 中联合观测**：
   ```text
   audit
   ```
   随后按 **`F4`** 进入 `F4:FS/Audit` 面板，在底部 `Capsicum Capability FD & Ring 3 Fault Security Audit Ring (64-Entry)` 区域核对 `CAP_DERIVE`、`CAP_ENTER`、`CAPMODE_DENY (CAPMODE_OPEN)`、`CAP_DENIED`、`CAP_REVOKE`、`CAP_REVOKED` 与 `USER_FAULT` 彩色结构化事件；再按 **`F2`** 确认顶栏 `CoW #PF` 计数已递增；最后按 **`Esc`** 返回 Shell。
6. **（可选）单独运行 Ring 3 `RDTSC` 系统调用与 CoW 微基准程序**：
   ```text
   exec /bin/bench_syscall.elf
   ```

### 6.4 预期观察现象
- `exec /bin/hello.elf` 打印自身 Ring 3 PID、读取 `/README.txt` 与 `/proc/meminfo` 并以状态 `0` 正常退出；
- `demo cow` 输出子进程 CoW 写入值 `0x4348494c445f4f4b`（`"CHILD_OK"`）而父进程保留原值 `0x564558454c5f434f`（`"VEXEL_CO"`），底部报告 `demand_pf=+2 cow_pf=+3` 且以状态 `0` 退出；
- `demo cap` 使用唯一 `O_CREAT | O_EXCL` scratch 文件，完整验证 `CAP_DERIVE(READ|STAT)` 写拒绝 (`EACCES=-13`)、子进程 `SYS_CAP_ENTER()` 后 `open("/etc/hostname") == ECAPMODE (-94)` 及孙进程 `fork()` 继承、父进程跨进程 `CAP_REVOKE` 使子进程观测到 `EREVOKED=-128`，并在退出前通过 inode-bound `SYS_UNLINK` 彻底清理临时文件（`ls /mnt/ext4` 确认无 `.cap_demo_*` 残留）；
- `demo fault` 精确在 `rip=0x400020` 触发非法访存，内核将其安全终止为 `-11 (SIGSEGV)` 且立即返回健康的 `vexel>` 提示符；
- `audit` 完整列出 64 条安全审计环内的保留记录；`F4` 面板底部按当前视口空间动态展示最近**最多 `20` 条**（`1280×800`）或**最多 `6` 条**（`640×480`）审计记录；
- `exec /bin/bench_syscall.elf` 在冻结镜像 KVM（`AuthenticAMD 2494 MHz`，对齐 [`docs/BENCHMARKS.md`](./BENCHMARKS.md) Suite 4）下参考实测：`1000` 次 `SYS_GETPID` 平均 **`235 cyc/call`**，`fork()` 地址空间克隆 `102,375 cyc`，4 页 CoW `#PF` 平均 **`2,406 cyc/page`**。

### 6.5 思考题
1. 在 `demo cap` 中，为什么仅凭 `CAP_DERIVE` 降权仍不足以构成完整的最小权限沙箱，必须配合不可逆的 `SYS_CAP_ENTER` 关闭 `SYS_OPEN` / `SYS_UNLINK` 全局路径环境权限？
2. 当 `fault_demo.elf` 在 Ring 3 试图读取 `0xffff_8000_0000_0000` 时，x86_64 硬件压入的 `#PF` 错误码中 `P`、`W`、`U` 位分别是什么值？内核为何必须先校验返回帧（`sanitize_user_frame`）再执行 `swapgs` 与 `sysretq`？

---

## 实验七：跨子系统端到端能力沙箱与混合负载综合实验（`demo workload`）

### 7.1 实验目的
1. 打破单模块孤立验证的局限，在 256–512 MiB 单核虚拟机约束下，完整串联 **不可变快照读取（`Btrfs RO` CRC32C）→ 能力沙箱受限计算（`Capsicum SYS_CAP_ENTER` + CoW `fork()`）→ 混合负载调度与防反转（`EEVDF` 同步唤醒抢占 + `PIP`）→ 崩溃一致持久化与核验（`ext4 JBD2 WAL` + inode-bound 清理）→ 全栈零泄漏核算与 `F1–F4` 实时钻取** 的因果闭环。
2. 通过对比 **`RR + PIP OFF`** 与 **`EEVDF + PIP ON`** 两组实测指标及 Capsicum 反例拦截记录，理解资源受限多任务环境下响应性、隔离性与存储一致性之间的权衡。

### 7.2 前置原理
- **数据流与安全边界**：`/bin/sandbox_pipeline.elf` 的父进程打开 `/mnt/btrfs/snap_ro/manifest.txt`（经 Btrfs 标量 Castagnoli CRC32C 逐节点校验 + Page Cache 缓存）并以 `O_CREAT | O_EXCL` 在 `/mnt/ext4` 创建唯一 scratch 输出文件，通过 `SYS_CAP_DERIVE` 将输入衰减为 `READ|STAT`、输出衰减为 `WRITE|STAT` 后 `fork()` CoW 子进程；子进程写入 2 页匿名内存触发 CoW 分离后立刻调用不可逆 `SYS_CAP_ENTER()`，随后故意尝试越权 `open("/etc/hostname")`（触发 `ECAPMODE=-94` 与 `CAPMODE_OPEN` 审计）及越权写只读输入句柄（触发 `EACCES=-13`），再合法计算输入内容的 FNV-1a 64-bit 摘要写入 ext4 输出句柄；父进程 `waitpid` 后执行 `SYS_CAP_REVOKE` 级联吊销、逐字节回读核验并通过 inode-bound `SYS_UNLINK` 彻底清理临时文件。
- **混合负载调度对照**：`demo workload` 同场叠加后台 CPU 竞争与低优先级持锁干扰，分别测量基线组（`RR + PIP OFF`）与优化组（`EEVDF + PIP ON`）的跨任务同步信号量唤醒派发延迟（`SemWake2Dispatch`，严格在 `IRQ0` 之外由 `Semaphore::up()` 触发）与有界 20-tick 优先级反转阻塞时长，并在后台 CPU 竞争线程 `wl-bg-cpu` 并发运行时执行 `/bin/sandbox_pipeline.elf`。

### 7.3 操作步骤与精确指令

1. **查看初始内存与页缓存状态，并一键执行旗舰端到端闭环**：
   ```text
   sysinfo
   demo workload
   ```
2. **立即切换 `F1`–`F4` HUD 钻取本次闭环留下的真实遥测证据**：
   - 按 **`F1`** 核验 Buddy 空闲块与 SLUB 活跃对象在闭环结束后精确归还（零泄漏）；
   - 按 **`F2`** 核验顶栏 `CoW #PF` 计数增长；
   - 按 **`F3`** 观察统一单调 TSC 甘特图上的任务切换轨迹与 `PipInherit` / `PipRestore` 竖线；
   - 按 **`F4`** 在底部安全审计环中定位刚刚产生的 **`CAP_DERIVE`** → **`CAP_ENTER`** → **`CAPMODE_DENY (CAPMODE_OPEN)`** → **`CAP_DENIED`** → **`CAP_REVOKE`** → **`CAP_REVOKED`** 完整审计链，同时观察顶部 `Page Cache` 命中/回写与 `Btrfs` `snap_ro [ro]` 子卷状态；
   - 按 **`Esc`** 返回 `vexel>`。
3. **对照反例验证（调度策略与 PIP 开关独立对照）**：
   ```text
   bench-sched
   demo pip off
   demo pip on
   ls /mnt/ext4
   ```
4. **（可选）执行全量微基准与宿主机磁盘一致性核验**：
   ```text
   bench-all
   ```
   或在宿主机执行 `make test-smoke` / `make bench`，检查结束后的 `e2fsck -fn == 0`、`btrfs check --readonly == 0` 与零 `.wl_*` / `.cap_demo_*` 临时文件残留。

### 7.4 预期输出对照基线（QEMU + UEFI/OVMF + KVM 参考实测）
- **调度与锁反转对照**：
  - `RR + PIP OFF` 基线：`SemWake2Dispatch` **`64,864,353 cyc (13 ticks)`**，`PIP_Wait` **`22 ticks (548,889,429 cyc)`**；
  - `EEVDF + PIP ON` 优化组：`SemWake2Dispatch` 降至 **`4,992,140 cyc (1 tick)`**（降低约 **13.0×**；在 `bench-sched` 中 `MLFQ` 更可达 **`1,510 cyc / 0 ticks`**），`PIP_Wait` 降至 **`2 ticks (49,873,450 cyc)`**（降低 **11.0×**）；
- **隔离与安全审计闭环**：
  - `/bin/sandbox_pipeline.elf` 正常退出（`exit=0`），记录 `cow_pf=+4`、`cap_enter=+1`、`ECAPMODE=+1`、`EACCES=+1`、`revokes=+2`；
- **存储、缓存与零泄漏收口**：
  - Btrfs RO `84B` 校验读取 -> ext4 JBD2 WAL 逐字节一致回读 -> inode-bound 清理（`scratch_clean=true`，`ls /mnt/ext4` 无 `.wl_*` 残留）；
  - `buddy_leaked=0 frames`、`slub_leaked=0 objs`、`slub_large_leaked=0 pages`；
  - 末行明确输出 **`WORKLOAD PASS`**。

### 7.5 验收标准与思考题
- **自检验收标准**：① `demo workload` 输出 `WORKLOAD PASS` 且全部零泄漏字段严格为 `0`；② `F4` HUD 审计环可见 `CAPMODE_OPEN` 与 `CAP_DENIED`；③ 退出后 `/mnt/ext4` 无临时文件残留且宿主机 `e2fsck -fn` 退出码为 `0`。
- **思考题**：
  1. 在 `demo workload` 中，若移除子进程对 `SYS_CAP_ENTER()` 的调用，子进程仅持有降权后的只读输入句柄时仍可通过何种系统调用绕过最小权限边界？为什么必须将 `cap_mode` 设为单向不可逆且在 `fork()` 中强制继承？
  2. 对比 `bench-sched` 中的 `Irq0Wake`（在 `IRQ0` 内部唤醒）与 `SemWake2Dispatch`（在任务态由 `Semaphore::up()` 同步唤醒）两组指标，解释为何若仅依赖 `IRQ0` 内部测试会掩盖同步唤醒路径缺失抢占判定的调度缺陷？

---

## 实验八：AI-Native 多 Agent 并发 Checkout、内存配额防连坐与四组单因子调度消融综合实验（`demo agent` & `bench-agent`）

### 8.1 实验目的
1. 理解为什么传统用户态工作树（`git worktree` / `fuse-overlayfs` / 仅隔离文件的用户态虚拟文件系统）无法统一解决进程权限隔离、跨 VM 与工作树内存硬配额防 OOM 连坐以及多 Agent 混合调度尾延迟问题。
2. 通过执行 **`demo agent`**（`/bin/agent_demo.elf`），亲手验证 `/wt` 原生 Checkout 四类路径（`Source` / `Cache` / `Local{is_secret}` / `Hidden`）、`Change-Time Fence` 变更围栏、不可逆 `Capsicum cap_enter` 血缘绑定、三路哈希合并冲突（`ECONFLICT=-117`）、`2M→4K` 在线模板裂变、统一 `SandboxMemAccount` 硬配额与 `PG_ZERO_ON_FREE` 回溯擦除。
3. 通过执行 **`bench-agent`**，复现 B1–B4 定量评测并剖析 **B3 四组严格单因子调度消融**（`RR→EEVDF`、`PIP OFF→ON`、`SyncGC→IDLE_GC`）的逐层因果贡献，客观审视 **B4 安全隔离诚实周期开销**。

### 8.2 前置原理
- **内核原生 `/wt` Checkout 引擎**：将探索期 `Source` 编辑保存在受配额约束的易失性 Buddy `MemTier` 中（零磁盘回写），`Cache` 零拷贝直通并受单调 `Change-Time Fence` 屏蔽创建后宿主机修改，`Secret` 路径在 `cap_mode` 下由内核强制拒绝（`EACCES` + `SECRET_DENY`），仅在显式 `wt_apply` 通过三路哈希检查时才经 `ext4` JBD2 WAL 原子落盘，丢弃分支交给后台低权重 `wt-trash-gc`（`AgentRole::IdleGc`，`PRIO=8`、`MLFQ Q3`）异步擦除回收。
- **统一 `SandboxMemAccount` 与 `2M→4K` CoW**：同一沙箱的用户态 Demand/CoW 页与 `/wt` Upper/`frozen_layers` 页记入同一原子账本（跨 `fork()` 共享、仅可单调收紧），失控 Worker 越限即被 `-12 ENOMEM` 截断而兄弟沙箱零连坐；2 MiB 共享只读模板写缺页仅裂变复制 1 页（`4 KiB` vs 整块 `2048 KiB` = `512×` 节省）。
- **四组严格单因子消融（B3）**：相邻实验组严格只翻转 1 个变量，固定全部并发 Worker 与垃圾生成负载的角色为 `AgentRole::Worker`，端到端计时覆盖 `Semaphore::up()` 唤醒 `Coordinator (prio=12, w=9548)` → 竞争 `RtMutex` → 完成 `checkout::stat_checkout()`。

### 8.3 操作步骤与精确指令

1. **检查挂载点（确认 `/wt` 已挂载）并运行 6 步 AI-Native 闭环**：
   ```text
   mount
   demo agent
   ```
2. **立即打开 `F1`、`F3`、`F4` HUD 钻取本次闭环留下的真实遥测证据**：
   - 按 **`F1`** 观察 Buddy 柱状图底部绿字 **`AI-Native MM: Quota(act=0 hits=1) | Zero-on-Free=...p | 2M->4K Splits=... | WT-MemTier=0p`**；
   - 按 **`F3`** 观察底部实时任务表中的 **`wt-trash-gc`**（`PRIO 8/8`、`MLFQ Q3`）；
   - 按 **`F4`** 观察右上 5 大挂载点中的 **`/wt checkout RW`**、中段 **`Checkouts / Denials`** 汇总栏，以及底部安全审计环里的 `CAP_ENTER`、`SECRET_DENY`、`CAPMODE_DENY (CAPMODE_BIND_WT)`、`CAP_DENIED (wt cross-sandbox denied)`、`ROLE_DENY (role self-escalation / mem_quota raise)`、`WT_CONFLICT` 与 `MEM_QUOTA`；
   - 按 **`Esc`** 返回 `vexel>`。
3. **运行 B1–B4 全量 AI-Native 定量微基准与四组单因子消融**：
   ```text
   bench-agent
   ```
4. **复核审计日志与零残留状态**：
   ```text
   audit
   ls /mnt/ext4
   ```

### 8.4 预期参考实测输出（冻结 ISO `23aca531...`，QEMU + OVMF/KVM `AuthenticAMD 2494 MHz`）

- **`demo agent`（`/bin/agent_demo.elf`）**：
  - 全部 6 项反例与隔离检查命中：`fence_masks=+1`、`secret_deny=+1`、`capmode_deny=+4`、`role_deny=+2`、`conflict_deny=+2`、`cow_2m_splits=+1`、`quota_deny=+1`、`zero_on_free=+13p`；
  - 失控 Worker 被精确以 `-12 (ENOMEM)` 截断，兄弟 Worker 正常以 `0` 退出；
  - 末行输出 `buddy_leaked=0 slub_leaked=0 slub_large_leaked=0 scratch_clean=true` 与 **`AGENT DEMO PASS`**。
- **`bench-agent`（B1–B4）**：
  - **B1（3 轮，4 Src 8 KiB + 8 Cache 32 KiB）**：`Copy-All` Create `9,346,448 us (791 wb)` / `Source-Only` Create `3,697,397 us (152 wb)` vs **`VexelOS Checkout` Create `222 us (0 wb)`**、Snap+Fork **`4,750 cyc`**、Discard **`20,900 cyc`**（1 额外页）；显式提交 `wt_apply`（1 文件 `ext4` JBD2 WAL）`787,268 us (31 wb)`；异步 `gc_drain` `2,150 cyc`；
  - **B2（9 轮奇偶 `(r & 1)` 交替）**：512 页 RO 追逐 `66,200` (4K) vs **`26,650 cyc`** (2M)；单页写物理增量 **`4 KiB (1p)`** vs `2048 KiB (512p)`（**512×** 节省，`cow_2m_splits=+1`），硬配额拦截 `quota_blocked=true`；
  - **B3（16 样本四组单因子消融）**：
    1. `RR + PIP OFF + SyncGC`：Med `1.20B cyc` / P95 `3.29B cyc` / Mean `1.27B cyc` (`pip=0`)；
    2. `EEVDF + PIP OFF + SyncGC`（+Δ1）：Med **`48,800 cyc`** / P95 **`24,979,425 cyc`** / Mean `4.72M cyc` (`pip=0`)；
    3. `EEVDF + PIP ON + SyncGC`（+Δ2）：Med **`49,050 cyc`** / P95 **`55,775 cyc`**（**448×** P95 压平）/ Mean `49,212 cyc` (`pip=16`)；
    4. `EEVDF + PIP ON + IDLE_GC`（+Δ3）：Med **`48,125 cyc`** / P95 `58,925 cyc` / Mean **`48,443 cyc`** (`pip=16`)；
  - **B4（32 轮诚实安全开销）**：Overlay+PathClass+Fence **`+53,700 cyc`**；`Secret`+Capsicum **`725 cyc`**；`Zero-on-Free` **`+400 cyc / 4 KiB 页`**；结尾断言 `buddy_leaked=0 slub_leaked=0 slub_large_leaked=0 status=ok`。

### 8.5 自检验收项与思考题
- **自检验收标准**：① `demo agent` 输出 `AGENT DEMO PASS` 且全部反例计数器非零；② `F1` 可见 `Quota hits >= 1` / `Zero-on-Free >= 13p` / `2M->4K Splits >= 1`，`F4` 可见 `/wt` 挂载与 `SECRET_DENY` / `ROLE_DENY` / `MEM_QUOTA` / `WT_CONFLICT`；③ `bench-agent` B3 第 3、4 组实测 `pip_inherits == 16` 且全套结束 `buddy_leaked == 0`、`slub_leaked == 0`。
- **思考题**：
  1. 在 B1 中，为什么必须同时报告 `Copy-All`、`Source-Only`、`VexelOS Checkout (MemTier)` 以及显式 `wt_apply`（`ext4` JBD2 WAL）与 `gc_drain`？若只对比 `Copy-All Create` 与 `Checkout Create` 会遗漏哪项关键系统边界？
  2. 在 B3 四组单因子消融中，第 2 组（`EEVDF + PIP OFF + SyncGC`）已经把中位数从 `1.20B cyc` 降到 `48.8K cyc`，为何 P95 尾延迟仍高达 `25.0M cyc`，直到第 3 组开启公平带 `PIP` 后才骤降至 `55.8K cyc`？

---

## 实验九：裸机 Intel `e1000` 网络、`CAP_NET` 单端点防外泄与 `mini-pi` 联网 Coding Agent 沙箱实验

### 9.1 实验目的
1. 理解零 VirtIO 裸机网卡驱动（PCI Mechanism #1 枚举、全物理内存图 BAR 重叠校验、`UC` MMIO 映射与 Buddy 物理连续 DMA 收发环）及零外部依赖 L2–L4 TCP/IP 协议栈（Ethernet / ARP / IPv4 / ICMP / UDP / DHCPv4 / DNS / RFC 9293 TCP）的工作机理。
2. 掌握 Capsicum `CAP_NET` 单端点网络能力模型：在不可逆 `SYS_CAP_ENTER` 前登记唯一允许通信的 `(IP, Port)`，并在沙箱内彻底阻断 DNS 隧道外泄、未授权 IP 外连与白名单篡改，验证 `CAP_REVOKE` 跨进程即时熔断。
3. 通过运行伴生独立开源仓 [`ycyc0421/mini-pi`](https://github.com/ycyc0421/mini-pi) 编译的 Ring 3 Coding Agent（`/bin/mini_pi.elf`），亲手演练「联网多轮 ReAct 改码 → 内核实时拦截 `.env` (`SECRET_DENY`) 与 `1.1.1.1:80` (`NET_DENY`) → 协调者 `pi diff` 审阅 → `pi apply` 原子落盘 `ext4` JBD2 WAL → `F2`/`F4` HUD 现场核验」的完整生产级闭环。

### 9.2 前置原理
- **PCI Intel `e1000` 与 `UC` MMIO**：内核启动时通过 PCI `0xCF8`/`0xCFC` 枚举识别 `82540EM` (`0x100E`, QEMU) 或 `82545EM` (`0x100F`, VMware)，经 `buddy::overlaps_ram_or_reserved` 核验 BAR0 不与任何物理 RAM/保留区重叠后以 `UC`（不可缓存）属性映射至高半 VMA（`pci.e1000.mmio`，`128 KiB`，可在 `F2` HUD 直观看到），并建立 `32 × 2048B` DMA 收发环；开机自动经 DHCPv4（核验非零 Option 54）获取 IPv4（QEMU SLIRP 默认 `10.0.2.15/24`，网关 `10.0.2.2`）。
- **`CAP_NET` 单端点防外泄**：进程先调用 `SYS_SANDBOX_CTL(SANDBOX_OP_ALLOW_NET_ENDPOINT, gw_be, 18080)` 再调用 `SYS_CAP_ENTER (203)` 后，进入双锁态：仅允许向 `10.0.2.2:18080` 发起 `SYS_NET_CONNECT (220)`，且 `SYS_NET_RESOLVE (221)` 永久返回 `ECAPMODE (-94)`（杜绝 DNS 隧道外泄），非法外连或篡改白名单全部记入 `F4` 安全审计环（`NET_DENY` / `CAPMODE_DENY`）。
- **`mini-pi` 与宿主机 `llm_bridge.py`**：`/bin/mini_pi.elf`（`no_std + alloc`，0 外部 Crate）将工作树严格绑定至 `/mnt/ext4/.pi_workspace` 并只写易失性 `/wt/pi-agent`；宿主机 `third_party/mini-pi/bridge/llm_bridge.py` 承担 HTTP→HTTPS 桥接与 API 密钥隔离（支持离线 `--mode mock`、本地 `--mode ollama` 与真实 HTTPS `--mode proxy`，内置 `NoRedirectHandler` 与线程前并发上限 `16`）。

### 9.3 操作步骤与精确指令

1. **在宿主机终端 1 启动零依赖 `llm_bridge.py`（默认离线 `--mode mock`，无需外网与 API Key）**：
   ```bash
   python3 third_party/mini-pi/bridge/llm_bridge.py --self-test
   python3 third_party/mini-pi/bridge/llm_bridge.py --mode mock --host 127.0.0.1 --port 18080
   ```
   > 若希望接入真实本地大模型或云端 LLM，可改用 `--mode ollama --upstream http://127.0.0.1:11434 --model qwen2.5-coder:7b` 或 `OPENAI_API_KEY="sk-..." ... --mode proxy --upstream https://api.openai.com/v1 --model gpt-4o-mini`。
2. **在宿主机终端 2 启动带 Intel `e1000` SLIRP 网卡的 VexelOS**：
   ```bash
   make run
   ```
3. **检查网卡、DHCP 租约与网络连通性，并运行 `CAP_NET` 专项对抗演示**：
   ```text
   net info
   ping 10.0.2.2
   demo net
   ```
4. **启动真实 Ring 3 Coding Agent (`/bin/mini_pi.elf`) 并在落盘前通过 HUD 钻取实时遥测**：
   ```text
   pi
   ```
   待终端输出 `MINI_PI PASS`（此时 `/wt/pi-agent` 处于挂起待审态，尚未污染主树 `/mnt/ext4/.pi_workspace`）：
   - 按 **`F1`** 确认绿字状态条中 **`WT-MemTier=1p`** 与 `Quota(act=1 ...)` 正在实时占管挂起的 `pi-agent` 内存层；
   - 按 **`F2`** 在底部 VMA 列表中找到 **`pci.e1000.mmio (128 KiB, mmio)`**；
   - 按 **`F4`** 在底部审计面板核验 `Checkouts: active=1 ... | Denials: ... secret>=1 ... net>=3` 以及审计环中的 **`NET_DENY (CAPMODE_NET_RESOLVE / CAPMODE_NET_CONNECT)`**、**`CAP_REVOKE`**、**`CAP_REVOKED`** 与 **`SECRET_DENY (SECRET_PATH_BLOCKED)`**；
   - 按 **`Esc`** 返回 `vexel>`。
5. **以协调者身份审阅补丁并原子提交至 `ext4` JBD2 WAL（随后复核修改与零泄漏）**：
   ```text
   pi diff
   cat /mnt/ext4/.pi_workspace/src/app.rs
   pi apply
   cat /mnt/ext4/.pi_workspace/src/app.rs
   net info
   ```
6. **（可选 · 宿主机全栈 Mode 6 自动化复核）**：
   ```bash
   make test-smoke
   ```

### 9.4 预期观察现象
- `net info` 显示 `Intel e1000 (dev=0x100e) Link: UP`、`IPv4: 10.0.2.15 (DHCP) Mask: 255.255.255.0 GW: 10.0.2.2 DNS: 10.0.2.3`；
- `demo net`（`/bin/net_demo.elf`）依次通过 CHECK1–CHECK6（DNS 解析拦截 `-94`、外连 `1.1.1.1:80` 拦截 `-94`、白名单篡改拒绝 `-94`、授权 `HTTP/1.1 GET /health -> 200 OK`、`CAP_REVOKE` 后读写返回 `EREVOKED=-128`、`fork()` 继承套接字 + 子进程 `SIGSEGV (-11)` 回收）并输出 `exit=0 active_tcp=0`；
- `pi` 运行 4 轮 ReAct（`--mode mock`）期间，沙箱内尝试读取 `.env` 与外连 `1.1.1.1:80` 均被内核当场拦截，输出 `secret_deny=+1 net_deny=+1 active_tcp=0`；
- `pi apply` 之前，`cat /mnt/ext4/.pi_workspace/src/app.rs` 仍保持原始未修复内容；执行 `pi diff` 可见 `M src/app.rs`；执行 `pi apply` 后经 `ext4` JBD2 WAL 落盘并排空 `IDLE_GC`，再次 `cat /mnt/ext4/.pi_workspace/src/app.rs` 可见已修复的 `pub fn add(a: i32, b: i32) -> i32`，且 `F1` 中 `WT-MemTier` 归零、`F4` 中 `active=0`。

### 9.5 自检验收项与思考题
- **自检验收标准**：① `demo net` 与 `pi` 均以 `exit=0`、`active_tcp=0` 结束；② `F4` HUD 审计环清晰可见 `NET_DENY`（DNS 与 `1.1.1.1:80`）和 `SECRET_DENY`（`.env`）；③ `pi apply` 前主树未变、`pi apply` 后主树含正确补丁且 `make test-smoke` Mode 6 宿主机 `debugfs` + `e2fsck -fn == 0` 通过。
- **思考题**：
  1. 为什么 `CAP_NET` 沙箱在进入 `SYS_CAP_ENTER` 后必须**永久禁用 `SYS_NET_RESOLVE`（DNS 解析）**，仅允许连接事先锁定的单个 `(IP, Port)`？如果保留 DNS 解析权限，恶意提示词注入会如何利用它实施隐蔽数据外泄？
  2. 在 `SYS_CLOSE` 关闭一个处于 `ESTABLISHED` 状态的 TCP 能力句柄时，为什么内核必须先在 `IrqSpinLock` 内摘除 `CapFdEntry`、释放锁并恢复开中断 `IF=1` 后再执行 `tcp::close()`？若在关中断持锁状态下直接等待对端 FIN/ACK 会引发什么致命后果？

---

*本实验指导书依据 [CC BY-SA 4.0](./LICENSE-DOCS.md) 协议发布 · Copyright © 2026 VexelOS Team (`T2026102699913644`).*
