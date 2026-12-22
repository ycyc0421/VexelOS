# VexelOS 操作系统原理教学实验指导书

> **适用课程**：本科《操作系统原理》《系统级编程》《计算机系统能力综合实验》课程实验与课堂白盒演示  
> **配套系统版本**：VexelOS `v0.7.0`（生产混合 ISO `build/vexel-os.iso`，`15,165,440` 字节，SHA-256 `e97b163074741b857525011a85ba1405f875f50072cb1ce4a656d30c3945ddb0`）  
> **教学体系特点**：100% 离线零外部依赖 · **4 套零核心侵入补丁实验（`labs/lab1..lab4`）** · **4 核无头 100 分制一键自动判分（`make grade`）** · **开中断 (`IF=1`) 4 面板 GOP 实时教学 HUD（`F1–F4`）**  
> **文档许可协议**：[Creative Commons Attribution-ShareAlike 4.0 International (CC BY-SA 4.0)](./LICENSE-DOCS.md)  
> **配套文档**：[VexelOS 系统设计文档](./DESIGN.md) · [量化微基准与消融报告](./BENCHMARKS.md) · [VMware 实机验收手册](./VMWARE_CHECKLIST.md)

---

## 一、实验环境准备与显示模式说明

VexelOS 将锁定版本 Rust Nightly 工具链（`nightly-2026-12-08`）、Limine `v9.6.7`、`e2fsprogs`、`xorriso`、QEMU 与 OVMF 固件统一封装于容器镜像中，确保不同宿主机（Linux / WSL2 / macOS）下的编译与判分结果高度一致。

### 1.1 首次构建与启动命令

```bash
# 1. 首次使用前构建容器化工具链与 QEMU/OVMF 环境（仅需执行一次）
make docker-image

# 2. 编译生产混合 ISO（build/vexel-os.iso）与实验判分冒烟 ISO（build/vexel-os-smoke.iso）
make iso && make iso-smoke

# 3. 交互式启动（默认 4 核 UEFI/OVMF + Intel e1000；Legacy BIOS 用 make run-bios）
make run
```

> **无头模式与图形帧缓冲区分说明**：
> - `make run` / `make run-bios` 在宿主机安装了图形版 QEMU 时，会以 `-vga std` 弹出宿主机图形窗口，学生可直接按 **`F1`–`F4`** 交互操作实时 HUD（按 **`Esc`/`F5`/`q`** 瞬时返回 `vexel>`）。
> - 当回退至 Docker 内的 `-display none -serial stdio` 无头模式，或运行 `make grade` / `make screenshot` 时，虚拟机内**依然挂载 `-vga std` 后台 GOP 帧缓冲**（`scripts/capture-screenshot.sh` 正是通过 QEMU `screendump` 从该后台帧缓冲截取 `1280×800` 实机 HUD PNG），仅缺少宿主机实时交互窗口，学生可通过串口操作全部文本命令；只有显式传入 `-vga none` 禁用显卡时，内核才会拒绝进入图形 HUD 并纯串口运行。
> - 若需在 VMware Workstation 或 Intel x86_64 宿主 VMware Fusion 中进行实机上机观测，直接挂载 `build/vexel-os.iso`（推荐 4 vCPU / 512 MiB RAM / UEFI 关闭 Secure Boot），详见 [VMWARE_CHECKLIST.md](./VMWARE_CHECKLIST.md)。

---

## 二、零核心侵入四实验工作流与 `make grade` 自动判分

VexelOS 采用**零核心侵入补丁式教学框架**：主干内核代码保持完整参考实现，全部 4 个实验的题目桩代码以标准 Git 补丁形式独立存放于 `labs/lab{1..4}_*/exercise.patch`，由零外部依赖的 Python 3 自动判分器 [`scripts/grade-labs.py`](../scripts/grade-labs.py) 统一调度。

### 2.1 四实验总览（4 × 25 = 100 分）

| 实验编号 | 目录与实验指导 | 分值 | 核心源码锚点 | 关键观测界面 |
| :---: | :--- | :---: | :--- | :--- |
| **Lab 1** | [`labs/lab1_hugepage_cow`](../labs/lab1_hugepage_cow/README.md) | 25 | `kernel/src/mm/address_space.rs` | `F1:Memory` / `F2:VMM/PT`、`demo agent` |
| **Lab 2** | [`labs/lab2_smp_pip`](../labs/lab2_smp_pip/README.md) | 25 | `kernel/src/sync/rt_mutex.rs` | `F3:Sched/PIP`（`[P]` 键）、`smp` |
| **Lab 3** | [`labs/lab3_ext4_jbd2_recovery`](../labs/lab3_ext4_jbd2_recovery/README.md) | 25 | `kernel/src/fs/ext4/jbd2.rs` | `bench-crash`、`disk`、`e2fsck -fn` |
| **Lab 4** | [`labs/lab4_layerfs_cas_sandbox`](../labs/lab4_layerfs_cas_sandbox/README.md) | 25 | `kernel/src/fs/layerfs/{cas,policy}.rs` | `F4:FS/Audit`、`/bin/sh.elf` `wt`/`domrun` |

### 2.2 标准学生实验闭环命令

```bash
# Step 1：查看全部 4 个实验目录与锚点，并校验 4 份补丁均可干净应用
python3 scripts/grade-labs.py --list
python3 scripts/grade-labs.py --verify-exercises

# Step 2：下发指定实验（以 Lab 1 为例），自动注入零警告 TODO(Lab N) 题目桩
python3 scripts/grade-labs.py --prepare lab1

# Step 3：编译冒烟镜像并运行 4 核无头判分，确认对应实验当前为 0/25 FAIL
make iso-smoke && make grade

# Step 4：打开对应内核源码锚点，根据 TODO(Lab N) 注释完成实验实现后重新判分
make iso-smoke && make grade     # 别名：make check-labs；全部通过输出 TOTAL: 100/100 PASS

# Step 5：实验结束后还原参考实现
python3 scripts/grade-labs.py --restore lab1
# （若已修改 TODO 行导致 git apply -R 无法直接反向应用，使用 git checkout -- <锚点文件> 还原）
```

> **判分机制说明**：`make grade`（`make check-labs`）自动重编并启动 **4 核无头 UEFI QEMU**（挂载临时 `ext4.img` 与 `isa-debug-exit`），依次收集内核自检断言、Ring 3 `demo agent`/`demo contracts`、4 核 5 组消融指标（`ABLATION_G1/G3/G4`）与 65 点 `bench-crash` 掉电矩阵的真实串口标记，按 4 × 25 分独立计分；若某个实验引发内核 panic，自动区分该实验 `FAIL` 与受前置中断阻断的 `BLOCKED`，并打印精准排障提示（`Hint`）。

---

## 三、Lab 1（25 分）：2 MiB 大页共享模板写时 4 KiB 裂变 CoW 与配额守恒

- **实验目录**：[`labs/lab1_hugepage_cow/README.md`](../labs/lab1_hugepage_cow/README.md)
- **源码锚点**：`kernel/src/mm/address_space.rs` 中的 `AddressSpace::try_handle_user_page_fault`（2 MiB 共享模板写保护 `#PF` 分支），协同调用 `kernel/src/mm/vmm/` 中的 `vmm::try_split_user_2m_in_from_pf`

### 3.1 实验原理

在多 Agent 并发沙箱场景中，多个 Worker 进程共享只读 2 MiB 运行时大页模板时仅消耗 1 个大页 TLB 表项（3 级页表遍历 `PML4 -> PDPT -> PD(PS=1)`），可显著提升访存效率。当其中某个 Worker 首次尝试向该只读 2 MiB 区域执行写操作时，CPU 触发用户态写保护页错误（`#PF`，错误码 `P=1, W=1, U=1`）：

1. **先记账后分配（配额守恒）**：内核必须在分配新的 4 KiB `PT` 页表帧前，先向统一层次配额账本 `SandboxMemAccount` 调用 `self.mem_account.try_charge_vm_from_pf(1)` 预扣 1 页；若后续大页裂变因锁竞争（`LockContended`）或物理内存不足（`OutOfMemory`）失败，必须立即调用 `self.mem_account.release_vm(1)` 精确回滚，杜绝配额永久虚高。
2. **属性无损继承**：将 `PD` 中的只读 `2 MiB` 巨页表项（`PRESENT | USER | NO_EXECUTE`）在线裂变为 512 个 `4 KiB` `PT` 表项时，所有 512 项必须完整继承 `USER` 与 `NO_EXECUTE` 且保持只读，随后仅对触发写入的那 **1 个 4 KiB 故障页**执行物理页私有化拷贝（相比整块 2 MiB 私有拷贝节省 **512×** 物理内存，4 Worker 消融组 3 实测物理页从 `2,048` 页降至 `516` 页）。

### 3.2 观测方法与现象对照

1. **串口交互观测**：在 `vexel>` 下运行 `demo agent` 与 `bench-agent`，观察输出中的 `cow_2m_splits=1`、`split_cow_kib=4` vs `full_copy_kib=2048` 以及 `unified_quota_ok=true`、`leaked_pages=0`。
2. **GOP HUD 白盒观测**：
   - 按 **`F1`** 打开 `F1:Memory` 面板，查看中部绿色 `AI-Native MM` 状态条中的 `Quota(act=... hits=...)`、`Zero-on-Free` 与 `2M->4K Splits` 实时增量；
   - 按 **`F2`** 打开 `F2:VMM/PT` 面板，按 **`[Space]`** 切换至 `2M HugeDemo`，直观对比 `PD` 显示 `PS=1 (2 MiB LEAF)`、`PT` 显示 `BYPASSED (HUGE)` 的 3 级遍历路径，并观察顶栏 `CoW #PF` 与 `2M->4K Splits` 计数器。

### 3.3 自动判分标准（25 分）

`scripts/grade-labs.py` 同时核验以下全部硬断言，缺一不可：
1. 内核自检输出 `[PASS] HugePage 2M->4K Split:`；
2. `[BENCH][AGENT_DEMO]` 记录 Ring 3 写时裂变 `cow_2m_splits >= 1`；
3. `[BENCH][ABLATION_G3]` 满足 `unified_quota_ok=true`、`leaked_pages=0`，且共享模板物理页数 `tpl_pages < priv_pages`（实测 `516 < 2048`）。

---

## 四、Lab 2（25 分）：4 核 SMP 优先级反转复现与传递性 `RtMutex` 优先级继承（PIP）

- **实验目录**：[`labs/lab2_smp_pip/README.md`](../labs/lab2_smp_pip/README.md)
- **源码锚点**：`kernel/src/sync/rt_mutex.rs` 中的 `pip_enabled()` 与 `set_pip_enabled(enabled: bool)`（联动 `sched::rt_mutex_lock`、`sched::rt_mutex_unlock` 与 `sched::set_pip_enabled`）

### 4.1 实验原理

在多核抢占式调度下，若高优先级协调者任务 $T_H$ 阻塞在低优先级任务 $T_L$ 持有的互斥锁上，而中优先级 CPU 密集型 Worker 任务 $T_M$ 持续抢占 CPU，便会出现经典的「火星探路者（Mars Pathfinder）」无界优先级反转。在多锁嵌套场景中，更会形成多级依赖链（$T_H \rightarrow \text{Lock}_A \rightarrow T_{A} \rightarrow \text{Lock}_B \rightarrow T_{B}$）：

1. **传递性优先级捐赠**：当高优先级任务阻塞于 `RtMutex` 时，调度器沿无环 `owner -> waiting_on -> owner` 锁链向上传递有效优先级，使整条阻塞链上的所有持锁者临时提升至等待者的有效优先级，迅速抢占中优先级干扰者并释放锁。
2. **动态切换与精确恢复**：`set_pip_enabled(enabled)` 必须在调度器保护下原子更新全局开关 `PIP_ENABLED`，并对当前全部活跃持锁链动态重算有效优先级；当持锁者释放锁时，其有效优先级必须精确回退至 $\max(\text{base\_prio}, \max_{L \in \text{owned}} \text{waiter\_prio}(L))$，保持 `pip_inherits == pip_restores`。

### 4.2 观测方法与现象对照

1. **串口交互观测**：在 `vexel>` 下运行 `smp`、`ps` 与 `bench-agent`，观察 4 核 `online=4/4`、`[BENCH][PIP]`（`PIP OFF: 22 ticks` vs `PIP ON: 2 ticks`，**11.0×** 加速）以及 4 核 2×2 消融组 4（`ABLATION_G4`）中启用传递性 PIP 后协调者唤醒中位数延迟从 `74.89M cyc` 骤降至 `36,700 cyc`（`pip_inherits=23`）。
2. **GOP HUD 白盒观测**：
   - 按 **`F3`** 打开 `F3:Sched/PIP` 面板；
   - 按 **`[1]`/`[2]`/`[3]`** 在线热切 `RR` / `MLFQ` / `EEVDF` 策略，观察中部 `SMP 4/4 CPUs` 每核负载与 `tlb`/`rsch` IPI 计数条；
   - 按 **`[P]`** 现场触发 20-tick 火星探路者对比试验，右上角卡片实时打印 `PIP OFF: wait=22 ticks (220ms)` vs `PIP ON: wait=2 ticks (20ms) | ~11.0x faster`，甘特图时间轴上同步绘出琥珀色 `PipInh` 与绿色 `PipRest` 竖线标记。

### 4.3 自动判分标准（25 分）

1. 内核自检输出 `[PASS] Mars Pathfinder PIP:` 与 `[PASS] Dynamic PIP Rebuild & Defer:`；
2. 4 核消融组 4（`[BENCH][ABLATION_G4]`）确认 `cpus >= 4` 且真实触发传递性优先级继承 `pip_inherits >= 1`。

---

## 五、Lab 3（25 分）：`ext4` JBD2 WAL 两趟崩溃恢复与 65 点掉电故障注入

- **实验目录**：[`labs/lab3_ext4_jbd2_recovery/README.md`](../labs/lab3_ext4_jbd2_recovery/README.md)
- **源码锚点**：`kernel/src/fs/ext4/jbd2.rs` 中的 `Ext4Inner::replay_journal`（Pass 2 已提交事务重放循环）

### 5.1 实验原理

VexelOS 的持久化存储底座采用标准 Linux `ext4` Extent 文件系统配合 JBD2 Write-Ahead Log（WAL）日志区，通过 RAII 事务守卫 `Ext4TxGuard` 保证元数据更新满足原子性（All-or-Nothing）。当突发掉电发生时，内核挂载阶段执行严格两趟（Two-Pass）日志恢复：

1. **Pass 1（事务扫描与撤销表收集）**：从日志超级块 `s_start` 顺序扫描日志块，仅将具备完整 `JBD2_DESCRIPTOR_BLOCK` 与对应 `JBD2_COMMIT_BLOCK` 的事务记录为「已提交事务」，并收集所有 `JBD2_REVOKE_BLOCK` 撤销记录（`block_nr -> max_revoke_seq`）；任何缺少提交块或中途撕裂的事务均在 Pass 1 被安全截断丢弃。
2. **Pass 2（已提交事务重放）**：按事务序列号顺序重放 Pass 1 确认的事务块，必须严格遵守两条一致性不变式：
   - **撤销支配（Revoke Dominance）**：若某目标物理块在 `rev_seq >= txn.seq` 被标记撤销（或带 `JBD2_FLAG_DELETED` 标记），严禁使用更早事务的陈旧日志副本覆盖它；
   - **魔数反转义（Magic Un-escaping）**：若描述符标签置位 `JBD2_FLAG_ESCAPE`，表明原始用户数据块前 4 字节恰好与 `JBD2_MAGIC` 冲突而在入志时被清零，重放写回目标块前必须将前 4 字节精准还原为 `JBD2_MAGIC`。

### 5.2 观测方法与现象对照

1. **串口交互观测**：
   - 运行 `disk` 查看 PCI AHCI SATA DMA 控制器状态与 `/mnt/ext4` 挂载信息；
   - 运行 `bench-crash` 启动内置 `FaultInjectBlockDevice` 65 点掉电故障注入矩阵（涵盖 41 个整块写前/写后掉电点与 24 个 4 KiB 跨扇区撕裂点），核对输出：`crash_points=65`、`state_S0=24`、`state_S1=32`、`state_S2=9`、`jbd2_replays=26`、`torn_rollbacks=4`、**`corruptions=0`**、`zero_leak=ok`。
2. **宿主机客观互验**：运行 `make bench` 或 `make test-smoke`，系统在虚拟机退出后自动对被高频写入的 `ext4.img` 执行标准 Linux `e2fsck -fn`，强制要求退出码为 `0`（0 元数据错误）。

### 5.3 自动判分标准（25 分）

1. 内核自检输出 `[PASS] ext4 JBD2 Recovery:` 与 `[PASS] ext4 TxGuard & Checkpoint Safety:`；
2. `[BENCH-CRASH]` 满足 `crash_points == 65`、`corruptions == 0`、`jbd2_replays >= 1` 且 `torn_rollbacks >= 1`。

---

## 六、Lab 4（25 分）：4 层 `LayerFS` 页级 SHA-256 CAS 去重与 `Secret` 零信任路径拦截

- **实验目录**：[`labs/lab4_layerfs_cas_sandbox/README.md`](../labs/lab4_layerfs_cas_sandbox/README.md)
- **源码锚点**：
  - `kernel/src/fs/layerfs/cas.rs` 中的 `put_write_buffer`（`TODO(Lab 4A)`）
  - `kernel/src/fs/layerfs/policy.rs` 中的 `is_secret_segment`（`TODO(Lab 4B)`）

### 6.1 实验原理

AI Agent 在并行探索代码方案时会产生大量重复文件内容，且工作区目录下往往夹杂 `.env`、`.ssh`、`*.key` 等敏感凭据。VexelOS 的 4 层内核原生 `LayerFS` 在 Layer 0 同时提供页级内容寻址去重与路径安全分类：

1. **无浮点纯整型 SHA-256 CAS 去重（`cas.rs`）**：提交文件修改时，`put_write_buffer` 在锁外计算页级支撑 `WriteBuffer` 的 FIPS 180-4 SHA-256 摘要，再短持叶锁 `CAS_STORE` 查表。若命中已有 `BlobHash`，则直接递增其 `refcount`、累加 `CAS_DEDUP_HITS` 与 `CAS_DEDUP_SAVED_PAGES` 计数，并**在释放 `CAS_STORE` 自旋锁之后**再释放多余的 `WriteBuffer` 物理页回 Buddy（严格遵守内核锁序防死锁与释放清零）。
2. **`local(secret)` 零信任路径分类（`policy.rs`）**：路径分类器对规范化路径的每一级分量执行五级单调分类。凡匹配 `.env`（排除 `.env.example` / `.env.sample` / `.env.template` / `.env.dist` 公开模板）、`.ssh`、`.gnupg`、`.aws`、`.kube`、`.docker`、`*.pem`、`*.key`、`credentials*` 的分量，必须归类为 `PathClass::Local { is_secret: true }`，使受限沙箱内的访问被确定性拦截返回 `EACCES` 并写入 64 条安全审计环。

### 6.2 观测方法与现象对照

1. **Ring 3 `/bin/sh.elf` 交互实操**：在 `vexel>` 输入 `sh` 进入用户态 Shell，依次执行：
   ```text
   wt create lab_ws /mnt/ext4/var
   wt write lab_ws a.rs hello_layerfs
   wt commit lab_ws
   wt write lab_ws b.rs hello_layerfs
   wt commit lab_ws
   wt log lab_ws
   wt branch lab_ws lab_alt
   domrun lab_ws 256 /bin/hello.elf
   exit
   ```
   随后在 `vexel>` 运行 `demo contracts` 与 `demo agent`，观察 `CONTRACT_DEMO PASS` 与 `secret_deny=1`。
2. **GOP HUD 白盒观测**：
   - 按 **`F4`** 打开 `F4:FS/Audit` 面板；
   - 右上卡片实时显示 4 大挂载点（`/`、`/mnt/ext4`、`/proc`、`/wt`）以及 **`LayerFS: branches=... commits=... forks=... rewinds=... applies=...`** 与 **`CAS=...b/...p dedup=... (...p saved)`**；
   - 底部 64 条安全审计环实时高亮红色 `SECRET_DENY`、`CAPMODE_DENY`、`WT_CONFLICT` 与 `NET_DENY` 拦截记录。

### 6.3 自动判分标准（25 分）

1. 内核自检输出 `[PASS] LayerFS 4-Layer Engine` 且满足 `dedup_hits >= +1` 与清理后 `cas_blobs=0 cas_pages=0`；
2. 消融组 1（`[BENCH][ABLATION_G1]`）满足 `lfs_cas_saved >= 1` 且会话期 `lfs_wb == 0`；
3. `[BENCH][AGENT_DEMO]` 捕获到 `secret_deny >= 1`（`.env` 凭据拦截）；
4. 四大契约端到端验证输出 `CONTRACT_DEMO PASS`。

---

## 七、思考与拓展实验建议

1. **跨层协同分析（Lab 1 + Lab 4）**：为什么 VexelOS 坚持让用户态 VM 匿名页、2 MiB 裂变页与 LayerFS CAS 物理页共用同一个 `SandboxMemAccount` 层次账本？如果将两者分开记账，恶意 Agent 可以通过哪种写文件手段绕过内存限制？
2. **锁序与多核死锁防线（Lab 2 + Lab 4）**：在 `put_write_buffer` 中，如果把重复 `WriteBuffer` 的 Buddy 页释放动作放进 `CAS_STORE.lock()` 临界区内执行，在 4 核并发与配额退费路径下会违反哪一条内核锁序规则？
3. **持久性边界（Lab 3 + Lab 4）**：在 `LayerFS` 中，探索期的 `commit`/`branch`/`rewind` 全部驻留在会话内存态 CAS（零磁盘回写），只有显式 `merge`（`wt_apply`）才经由 `ext4` JBD2 WAL 落盘。请结合消融组 1 与 65 点 `bench-crash` 实测数据，权衡「会话期低延迟零写放大」与「提交期强崩溃一致性」的工程设计。

---

*本指导书依据 [CC BY-SA 4.0](./LICENSE-DOCS.md) 协议发布 · Copyright © 2026 VexelOS Team (`T2026102699913644`).*
