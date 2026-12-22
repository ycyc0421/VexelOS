# VexelOS 操作系统原理教学实验指导书

> **适用课程**：本科《操作系统原理》《系统级编程》《计算机系统能力综合实验》课程实验与课堂白盒演示  
> **配套系统**：VexelOS v0.7.0（生产镜像 `build/vexel-os.iso` 与判分镜像 `build/vexel-os-smoke.iso`）  
> **教学体系**：100% 离线构建 · 4 套零核心侵入补丁实验（`labs/lab1..lab4`）· 4 核无头 100 分制自动判分（`make grade`）· 开中断四面板实时教学 HUD  
> **开源协议**：[CC BY-SA 4.0](./LICENSE-DOCS.md) · **配套文档**：[系统设计文档](./DESIGN.md) · [量化评测报告](./BENCHMARKS.md) · [VMware 验收手册](./VMWARE_CHECKLIST.md)

## 一、实验环境准备与显示模式

VexelOS 将锁定版本 Rust Nightly 工具链（`nightly-2026-12-08`）、Limine v9.6.7、`e2fsprogs`、`xorriso`、QEMU 与 OVMF 固件统一封装于容器镜像中，确保不同宿主机下的编译与判分结果完全一致。

```bash
# 1. 首次使用前构建容器化工具链与 QEMU/OVMF 环境
make docker-image

# 2. 编译生产混合 ISO 与实验判分冒烟 ISO
make iso && make iso-smoke

# 3. 交互式启动（默认 4 核 UEFI/OVMF + Intel e1000；Legacy BIOS 用 make run-bios）
make run
```

关于图形窗口与无头模式的说明：
- 在具备图形环境的宿主机上运行 `make run`，QEMU 会弹出 `-vga std` 图形窗口，可直接按 `F1`–`F4` 交互式观测实时教学 HUD，按 `Esc`、`F5` 或 `q` 瞬时返回 `vexel>`。
- 在 Docker 容器无头模式或执行 `make grade`、`make screenshot` 时，虚拟机依然挂载后台 GOP 帧缓冲，仅不弹出宿主机窗口，全部命令均可通过串口执行。
- 若在 VMware Workstation 或 Intel x86_64 宿主 VMware Fusion 上进行实机实验，直接挂载 `build/vexel-os.iso` 即可（推荐 4 vCPU、512 MiB RAM、UEFI 并关闭 Secure Boot），配置细则见 [VMWARE_CHECKLIST.md](./VMWARE_CHECKLIST.md)。

## 二、零侵入四实验工作流与自动判分

VexelOS 主干内核始终保持完整参考实现，4 套实验题目桩代码以可逆 Git 补丁形式独立存放于 `labs/lab{1..4}_*/exercise.patch`，由零外部依赖的 Python 3 判分器 [scripts/grade-labs.py](../scripts/grade-labs.py) 统一管理。

| 实验编号 | 目录与实验导读 | 分值 | 核心源码锚点 | 观测界面 |
| :---: | :--- | :---: | :--- | :--- |
| Lab 1 | [labs/lab1_hugepage_cow](../labs/lab1_hugepage_cow/README.md) | 25 | `kernel/src/mm/address_space.rs` | `F1` / `F2`、`demo agent` |
| Lab 2 | [labs/lab2_smp_pip](../labs/lab2_smp_pip/README.md) | 25 | `kernel/src/sync/rt_mutex.rs` | `F3`（按 `P` 键）、`smp` |
| Lab 3 | [labs/lab3_ext4_jbd2_recovery](../labs/lab3_ext4_jbd2_recovery/README.md) | 25 | `kernel/src/fs/ext4/jbd2.rs` | `bench-crash`、`disk`、`e2fsck -fn` |
| Lab 4 | [labs/lab4_layerfs_cas_sandbox](../labs/lab4_layerfs_cas_sandbox/README.md) | 25 | `kernel/src/fs/layerfs/{cas,policy}.rs` | `F4`、`/bin/sh.elf` `wt` 与 `domrun` |

标准学生实验闭环命令：

```bash
python3 scripts/grade-labs.py --list              # 查看全部实验与源码锚点
python3 scripts/grade-labs.py --verify-exercises  # 校验 4 份 exercise.patch 干净可用
python3 scripts/grade-labs.py --prepare lab1      # 注入 Lab 1 零警告 TODO(Lab 1) 桩代码
make iso-smoke && make grade                      # 编译并在 4 核无头 QEMU 自动判分
python3 scripts/grade-labs.py --restore lab1      # 还原参考实现（已改 TODO 时用 git checkout -- <文件>）
```

判分器内置源码新鲜度检测（`iso_needs_rebuild`），若修改源码后直接运行 `make grade` 会自动重编冒烟镜像，防止旧镜像误报通过；同时自动区分引发崩溃的 `FAIL` 与前置中断导致的 `BLOCKED` 状态，并输出精准排障提示。

## 三、Lab 1（25 分）：2 MiB 大页共享模板写时 4 KiB 裂变与配额守恒

### 3.1 挖空目标与函数上下文走读

- **目标文件**：`kernel/src/mm/address_space.rs`
- **目标方法**：`AddressSpace::try_handle_user_page_fault(&mut self, fault_va: u64, err_code: u64) -> Result<UserPfOutcome, &'static str>`，具体位置为 2 MiB 大页写保护分支 `if walk.page_size == Some(PageSize::Size2M)`
- **持锁与执行上下文**：该函数在持有单进程 `AddressSpace` 自旋锁（`IF=0`）的 `#PF` 异常快速路径中被调用，**严禁执行任何阻塞 I/O 或可能阻塞的加锁操作**，遇到底层 `VMM_LOCK` 争用或延迟退费队列非空时必须返回 `Ok(UserPfOutcome::Retry)` 交由外层开中断排空后重试。

### 3.2 解题所需内核辅助 API 速查

| 内核辅助函数 / 常量 | 所属模块与签名 | 作用与返回值说明 |
| :--- | :--- | :--- |
| `MAX_USER_RESIDENT_PAGES` | `mm::address_space` 常量 | 单地址空间用户常驻页硬上限；`template_vma` 命中时须先检查 `self.resident_pages` |
| `self.mem_account.try_charge_vm_from_pf(1)` | `SandboxMemAccount -> Result<(), PfQuotaChargeError>` | `#PF` 非阻塞预扣 1 页配额；返回 `RetryDeferredDrain` 时转 `Retry`，返回 `QuotaExceeded` 时转 `UserPfOutcome::QuotaExceeded` |
| `self.mem_account.release_vm(1)` | `SandboxMemAccount` | 裂变或重遍历失败时精确回滚先前预扣的 1 页配额 |
| `vmm::try_split_user_2m_in_from_pf(pml4, va)` | `mm::vmm::fault -> Result<PhysAddr, VmmError>` | 非阻塞将 2 MiB PDE 裂变为 512 个只读 4 KiB PTE（保留 USER/NX 并迁移 PAT 位）；可能返回 `LockContended` 或 `OutOfMemory` |
| `vmm::try_walk_va_in(pml4, va)` | `mm::vmm -> Option<PageWalk>` | 裂变成功后重新遍历 `page_va`，更新 `walk` 进入后续 4 KiB CoW 私有化拷贝逻辑 |

### 3.3 典型错误写法与排障对照

| 典型错误写法 | 触发的内核故障现象 | 排障思路 |
| :--- | :--- | :--- |
| 先调用 `try_split_user_2m_in_from_pf` 再扣配额 | `ABLATION_G3` 或紧配额测试下出现物理页超限未拦截或 `leaked_pages > 0` | 严格遵守“先记账、后分配”：先通过 `try_charge_vm_from_pf(1)` 置 `precharged = true`，再执行大页裂变 |
| `try_split_user_2m_in_from_pf` 返回 `LockContended`/`OutOfMemory` 时忘记退费 | 重复触发缺页后配额永久虚高，最终在合法内存范围内误报 `QuotaExceeded` | 在全部错误分支与 `try_walk_va_in` 返回 `None` 的分支中，立即调用 `self.mem_account.release_vm(1)` |
| 裂变后未用 `try_walk_va_in` 刷新 `walk` | 落入下方 `if walk.page_size != Some(PageSize::Size4K)` 保护分支直接拒绝写入 | 裂变成功后必须用新的 4 KiB 遍历结果覆盖 `walk`，让故障页继续完成 1 页 CoW 私有化 |

### 3.4 HUD 观测与判分点

- 在 `vexel>` 执行 `demo agent` 与 `bench-agent` 后，按 `F1` 查看 `2M->4K Splits` 与 `Quota` 计数，按 `F2` 再按空格键切换 `2M HugeDemo` 观察 3 级 `PS=1` 大页表项。
- **自动判分硬断言**：`[PASS] HugePage 2M->4K Split:`、`cow_2m_splits >= 1`、`unified_quota_ok=true`、`leaked_pages=0` 且 `tpl_pages < priv_pages`（516 < 2048）。

## 四、Lab 2（25 分）：4 核 SMP 优先级反转与传递性 `RtMutex` 优先级继承

### 4.1 挖空目标与函数上下文走读

- **目标文件**：`kernel/src/sync/rt_mutex.rs`
- **目标函数**：`pub fn pip_enabled() -> bool` 与 `pub fn set_pip_enabled(enabled: bool)`
- **持锁与执行上下文**：`pip_enabled()` 会被调度器在持有 `SCHED` 锁（`IF=0`）的临界区内高频调用，必须采用纯无锁原子读取（`Ordering::Acquire`）；`set_pip_enabled(enabled)` 在任务上下文调用，需转发给 `sched::set_pip_enabled(enabled)` 在单次 `SCHED` 锁内原子更新标志并对全部活跃互斥锁执行不动点优先级重算。

### 4.2 解题所需内核辅助 API 速查

| 内核辅助函数 / 静态量 | 所属模块与签名 | 作用与说明 |
| :--- | :--- | :--- |
| `PIP_ENABLED` | `sync::rt_mutex` 中的 `AtomicBool` | 全局 PIP 开关原子标志 |
| `sched::set_pip_enabled(enabled)` | `sched::pip -> ()` | 在 `SCHED` 锁保护下写入标志、重置各任务优先级并执行多锁链不动点捐赠传播、同步 EEVDF 权重与重排就绪队列 |
| `store_pip_enabled_raw(enabled)` | `sync::rt_mutex` 内部函数 | 仅允许由 `sched::set_pip_enabled` 在持 `SCHED` 锁期间调用，禁止绕过调度器直接写入 |

### 4.3 典型错误写法与排障对照

| 典型错误写法 | 触发的内核故障现象 | 排障思路 |
| :--- | :--- | :--- |
| `set_pip_enabled` 直接调用 `PIP_ENABLED.store(enabled, ...)` 而不通知调度器 | `[PASS] Dynamic PIP Rebuild & Defer` 失败，已阻塞在锁上的高优先级任务无法触发即时捐赠 | 必须转发给 `sched::set_pip_enabled(enabled)`，由调度器统一完成不动点重算与跨核 `IPI_RESCHED` |
| `pip_enabled()` 使用 `Relaxed` 或硬编码返回 `false` | 火星探路者试验退化为 22 ticks，`ABLATION_G4` 中 `pip_inherits=0` 且协调者中位数停留在 74.89M cyc | 使用 `PIP_ENABLED.load(Ordering::Acquire)` 与 `store_pip_enabled_raw` 的 `Release` 配对同步 |

### 4.4 HUD 观测与判分点

- 在 `vexel>` 按 `F3` 进入调度面板，按 `1/2/3` 热切 RR/MLFQ/EEVDF，按 `P` 现场触发 20-tick 火星探路者试验，观察右上角 `22t -> 2t (~11.0x)` 与甘特图中的 `PipInh`/`PipRest` 标记。
- **自动判分硬断言**：`[PASS] Mars Pathfinder PIP:`、`[PASS] Dynamic PIP Rebuild & Defer:`、`ABLATION_G4` 满足 `cpus >= 4` 且 `pip_inherits >= 1`。

## 五、Lab 3（25 分）：ext4 JBD2 WAL 两趟崩溃恢复与 65 点掉电检验

### 5.1 挖空目标与函数上下文走读

- **目标文件**：`kernel/src/fs/ext4/jbd2.rs`
- **目标方法**：`Ext4Inner::replay_journal(&mut self) -> Result<(), VfsError>` 中的 Pass 2 已提交事务重放循环
- **持锁与执行上下文**：在挂载恢复阶段持有 `Ext4Fs::inner`（`TaskMutex`，开中断任务上下文）调用，可安全通过 `self.read_block` 读取日志物理块并通过 `page_cache::write_block` 写回目标磁盘块。Pass 1 已完成扫描并填充好 `committed_txns`（含 `txn.seq` 与 `txn.writes`）和 `revoke_map`（`target_blk -> max_rev_seq`）。

### 5.2 解题所需内核辅助 API 速查

| 内核辅助函数 / 常量 | 所属模块与签名 | 作用与说明 |
| :--- | :--- | :--- |
| `seq_le(a: u32, b: u32) -> bool` | `fs::ext4::jbd2` | 处理 32 位日志序列号回绕的有符号差值比较 `a <= b` |
| `self.jbd2.journal_blocks[data_jblk]` | `Jbd2Info` | 将日志内逻辑块索引 `data_jblk` 映射为磁盘物理块号 `src_phys` |
| `self.read_block(src_phys, &mut payload)` | `Ext4Inner -> Result<(), VfsError>` | 从底层块设备读出 4 KiB 日志载荷块 |
| `put_be32(&mut payload, 0, JBD2_MAGIC)` | `fs::ext4::layout` | 当 `escaped == true` 时将载荷块首 4 字节大端还原为 `JBD2_MAGIC` |
| `page_cache::write_block(dev_id, &dev, target_blk, &payload)` | `fs::page_cache` | 将重放载荷写入目标 ext4 物理块，返回错误时用 `VfsError::from` 转换 |

### 5.3 典型错误写法与排障对照

| 典型错误写法 | 触发的内核故障现象 | 排障思路 |
| :--- | :--- | :--- |
| 忘记检查 `revoke_map` 或直接用 `txn.seq <= rev_seq` 忽略 32 位回绕 | 已删除或被后续事务覆盖的元数据块被旧事务日志回写污染，`bench-crash` 报 `corruptions > 0` 或 `e2fsck -fn` 报错 | 先查 `revoke_map.get(&target_blk)`，若存在且 `seq_le(txn.seq, rev_seq)` 为真则 `continue` 跳过重放 |
| 漏处理 `escaped` 标志（`JBD2_FLAG_ESCAPE`） | 前 4 字节恰好等于 `0xC03B3998` 的数据或目录块恢复后首 4 字节保持全零导致校验失配 | 写入前判断 `if escaped { put_be32(&mut payload, 0, JBD2_MAGIC); }` |
| 忘记将 `replayed_blks` 设为 `mut` 并递增 | 日志恢复统计字段 `replayed_blocks` 恒为 0，自检断言失败 | 每成功调用一次 `page_cache::write_block` 即执行 `replayed_blks += 1` |

### 5.4 观测与判分点

- 在 `vexel>` 执行 `disk` 与 `bench-crash`，核对 65 点掉电结果：`state_S0=24 state_S1=32 state_S2=9`、`jbd2_replays=26`、`torn_rollbacks=4`、`corruptions=0`。
- **自动判分硬断言**：`[PASS] ext4 JBD2 Recovery:`、`[PASS] ext4 TxGuard & Checkpoint Safety:`、`crash_points == 65`、`corruptions == 0`、`jbd2_replays >= 1`、`torn_rollbacks >= 1`。

## 六、Lab 4（25 分）：内存态页级 CAS 工作区去重与 Secret 零信任拦截（`fs/layerfs`）

### 6.1 挖空目标与函数上下文走读

- **目标文件 1（Lab 4A）**：`kernel/src/fs/layerfs/cas.rs` 中的 `pub(super) fn put_write_buffer(mut wb: WriteBuffer) -> Result<CasBlobRef, CheckoutError>`
- **目标文件 2（Lab 4B）**：`kernel/src/fs/layerfs/policy.rs` 中的 `fn is_secret_segment(seg: &str) -> bool`
- **持锁与执行上下文**：`CAS_STORE` 属于第 12 级叶级 `IrqSpinLock`，其持锁临界区内**严禁执行 SHA-256 计算，严禁调用 `buddy::free_frame` 或 `free_pages_outside_lock`**。必须先在锁外算完 `hash = wb.sha256()`，锁内仅查表并取回待释放的重复页列表 `Option<Vec<PhysAddr>>`，释锁后再释放重复页。

### 6.2 解题所需内核辅助 API 速查

| 内核辅助函数 / 静态量 | 所属模块与签名 | 作用与说明 |
| :--- | :--- | :--- |
| `CAS_STORE` | `fs::layerfs::cas` 中的 `IrqSpinLock<BTreeMap<BlobHash, CasBlob>>` | 全局 SHA-256 去重内容表 |
| `CAS_DEDUP_HITS` / `CAS_DEDUP_SAVED_PAGES` | `AtomicU64` | 去重命中次数与节省的 4 KiB 物理页计数（均使用 `Ordering::AcqRel` 累加） |
| `CAS_ACTIVE_BLOBS` / `CAS_ACTIVE_PAGES` | `AtomicUsize` | 当前活跃去重对象数与物理页数，新插入时同步更新 |
| `free_pages_outside_lock(pages)` | `fs::layerfs::cas` | 在 `CAS_STORE` 锁外归还重复 Buddy 帧（自动执行 `PG_ZERO_ON_FREE`）并扣减 `MEM_TIER_USED_PAGES` |
| `is_secret_basename(seg)` | `fs::layerfs::policy -> bool` | 已实现的文件名级凭据匹配（覆盖 `.env` 且排除 `.env.example` 等模板、`*.pem`、`*.key`、`credentials*` 等） |

### 6.3 典型错误写法与排障对照

| 典型错误写法 | 触发的内核故障现象 | 排障思路 |
| :--- | :--- | :--- |
| 在 `CAS_STORE.lock()` 作用域内部调用 `free_pages_outside_lock(pages)` | 违反第 12 级 `CAS_STORE` 不得持锁调 `BUDDY` 锁序，4 核并发下存在死锁风险且延长关中断窗口 | 将 `Some(pages)` 从锁块返回值带出，在花括号结束释放 `store` 守卫后再调用 `free_pages_outside_lock` |
| 去重命中时忘记 `existing.refcount += 1` | 首个引用析构时提前把共享 CAS 页释放，后续引用读取触发 UAF 或 `cas_blobs` 统计异常 | 命中已有 `hash` 时使用 `saturating_add(1)` 递增 `refcount` 并返回同一 `hash` 的 `CasBlobRef` |
| `is_secret_segment` 遗漏目录名（如 `.ssh`、`.aws`）或漏调 `is_secret_basename` | `demo agent` 报 `secret_deny=0`，敏感目录或 `.env` 文件被沙箱读取 | 同时匹配 `.ssh`、`.gnupg`、`.aws`、`.kube`、`.docker` 与 `is_secret_basename(seg)` |

### 6.4 沙箱实操与判分点

在 `vexel>` 输入 `sh` 进入 Ring 3 Shell，运行以下完整时间线与沙箱实操序列，然后按 `F4` 观察 `LayerFS` 去重计数与安全审计环：

```text
wt create lab_ws /mnt/ext4/var
echo hello_layerfs > /wt/lab_ws/a.rs
wt commit lab_ws
echo hello_layerfs > /wt/lab_ws/b.rs
wt commit lab_ws
wt log lab_ws
wt branch lab_ws lab_alt
domrun lab_ws 256 cat a.rs
domrun lab_ws 256 cat .env
wt discard lab_alt
wt discard lab_ws
exit
```

- **自动判分硬断言**：`[PASS] LayerFS 4-Layer Engine` 且 `dedup_hits >= +1`、`cas_blobs=0 cas_pages=0`；`ABLATION_G1` 满足 `lfs_cas_saved >= 1` 与 `lfs_wb == 0`；`AGENT_DEMO` 满足 `secret_deny >= 1`；输出 `CONTRACT_DEMO PASS`。

## 七、拓展思考题

1. **跨层配额协同（Lab 1 + Lab 4）**：若用户态虚拟内存与内存态工作区层（`fs/layerfs`）物理页分开记账，失控进程可以通过哪种写入模式绕过内存限制？两级延迟退费不变量 $I_{\text{pending}}$ 如何避免紧配额下的假阳性 `ENOMEM`？
2. **多核锁序设计（Lab 2 + Lab 4）**：为什么 `put_write_buffer` 必须先在锁外算哈希、释锁后再归还重复页？在 4 核高并发提交场景下，这对系统吞吐和中断延迟有何影响？
3. **内存态快照与持久化边界（Lab 3 + Lab 4）**：结合消融组 1（400× 建分支、21× 省页、0 盘回写）与 65 点掉电矩阵（`corruptions=0`），分析将探索期工作树驻留内存态而仅在显式三路合并时经 JBD2 落盘的系统工程权衡。
