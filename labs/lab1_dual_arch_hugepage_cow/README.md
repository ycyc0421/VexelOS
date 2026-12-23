# Lab 1：跨架构混合大页裂变与写时复制（Dual-Arch Huge-Page CoW Split）

## 1. 实验目的

1. 掌握混合页表（2 MiB 共享只读大页模板 + 4 KiB 私有写时复制页）在降低多进程/多沙箱物理内存占用与 TLB 缺失率中的核心作用。
2. 在缺页异常处理路径中实现 **2 MiB → 512 × 4 KiB 在线裂变**、沙箱内存配额先预扣后裂变以及失败精确回滚不变量。
3. 对比 **x86_64 四级分页（`PML4 -> PDPT -> PD(2M) -> PT(4K)` + `CR2`）** 与 **RISC-V 64 Sv39 三级分页（`L2 -> L1(2M) -> L0(4K)` + `scause/stval`）** 的跨架构硬件缺页抽象。

## 2. 操作系统原理背景

### 2.1 2 MiB 大页共享模板与 4 KiB CoW 在线裂变
在多沙箱或多工作进程并发启动场景下，只读共享模板区可通过单个 2 MiB 大页映射共享给所有工作进程（仅占 1 条大页表项，无需为每个进程预分配 512 个 4 KiB 叶子页表项）。当某进程首次向该大页内任意 4 KiB 写入时，硬件触发写保护缺页异常：
1. **配额前置守卫**：在分配 4 KiB 页表帧或私有数据帧前，先向 `SandboxMemAccount` 预扣 1 页 VM 配额，若遇延迟退费队列非空则返回 `Retry` 协助排空，绝不制造假 OOM 或锁内阻塞；
2. **2 MiB → 512 × 4 KiB 在线裂变**：分配下级 4 KiB 页表页，将原 2 MiB 大页拆分为 512 条指向连续 4 KiB 物理帧的只读 `USER` 页表项，完整保留 `NO_EXECUTE` / `PAT`（x86_64）或 `R/X/U/A`（Sv39）属性，并执行本地与跨核 TLB 失效；
3. **4 KiB CoW 私有化**：重新遍历该虚拟地址并进入标准 4 KiB CoW 分支，拷贝目标 4 KiB 帧并切换为可写映射，其他 511 个 4 KiB 仍保持共享只读。

### 2.2 跨架构对照实验（x86_64 vs RISC-V 64 Sv39）

| 硬件维度 | x86_64 (4-Level Paging) | RISC-V 64 (`Sv39`, 3-Level Paging) | VexelOS 统一抽象 |
| :--- | :--- | :--- | :--- |
| **页表层级** | `PML4(L4) -> PDPT(L3) -> PD(L2, PS=1) -> PT(L1)` | `L2(1GiB) -> L1(2MiB Leaf) -> L0(4KiB Leaf)` | `mm::vmm::{try_walk_va_in, try_split_user_2m_in_from_pf}` |
| **缺页地址寄存器** | `CR2` | `stval` | 统一传参 `fault_va: u64` |
| **缺页原因编码** | `#PF` Error Code (`P=1, W=1, U=1`) | `scause = 15` (`Store/AMO Page Fault`) | 统一编码 `error_code`（`present\|write\|insn_fetch`） |
| **TLB 局部失效** | `invlpg` + APIC `IPI_TLB_SHOOTDOWN` | `sfence.vma va, asid` + SBI `RFENCE` | `vmm::invalidate_page` / SMP shootdown |

## 3. 靶点函数签名与持锁上下文

- **目标文件**：[`kernel/src/mm/address_space.rs`](../../kernel/src/mm/address_space.rs)
- **目标函数**：
  ```rust
  fn split_cow_2m_with_quota(
      &mut self,
      template_vma: bool,
      page_va: VirtAddr,
      nonblocking: bool,
  ) -> Result<vmm::PageWalkResult, SplitCow2mError>
  ```
- **靶点位置**：`AddressSpace::split_cow_2m_with_quota` 函数体（供 `try_handle_user_page_fault` 与 `resolve_user_page_for_uaccess_or_file` 统一复用的唯一 2M→4K CoW 入口，标记 `TODO(Lab 1)`）。
- **持锁与中断上下文**：
  - 当 `nonblocking == true`（`#PF` 路径）时，当前持有单进程 `AddressSpace` 自旋锁且处于关中断状态（`IF=0` / `SIE=0`），**严禁阻塞、严禁睡眠、严禁调用会自旋等待的锁接口**；
  - `nonblocking == true` 时必须调用非阻塞 `try_*` 原语：若遇 `PfQuotaChargeError::RetryDeferredDrain` 或 `VmmError::LockContended`，须退还已预扣的配额并返回 `Err(SplitCow2mError::Retry)`；
  - `nonblocking == false`（`uaccess` 路径）时可调用 `try_charge_vm_blocking(1)` 与 `vmm::split_user_2m_in` / `vmm::walk_va_in`；
  - 任何错误出口（`OutOfMemory`、裂变失败、重新 `try_walk_va_in` 锁争用）都必须先调用 `self.mem_account.release_vm(1)` 撤销预扣费，保证零配额漂移。
- **核心辅助 API**：
  - `self.mem_account.try_charge_vm_from_pf(1)` / `self.mem_account.try_charge_vm_blocking(1)` / `self.mem_account.release_vm(1)`
  - `vmm::try_split_user_2m_in_from_pf(self.pml4_phys, page_va)` / `vmm::split_user_2m_in(self.pml4_phys, page_va)`
  - `vmm::try_walk_va_in(self.pml4_phys, page_va)` / `vmm::walk_va_in(self.pml4_phys, page_va)`

## 4. 操作步骤

```bash
# 1. 下发 Lab 1 题目桩代码
python3 scripts/grade-labs.py --prepare lab1

# 2. 编译冒烟镜像并运行 Lab 1 细粒度判分（预期 FAIL）
make iso-smoke && python3 scripts/grade-labs.py --lab 1 --no-build

# 3. 编辑 kernel/src/mm/address_space.rs 补全 TODO(Lab 1)

# 4. 重新编译并在 x86_64 与 RISC-V 64 双架构上验证满分
make iso-smoke && python3 scripts/grade-labs.py --lab 1 --no-build
make iso-smoke-rv64 && python3 scripts/grade-labs.py --lab 1 --arch riscv64 --no-build

# 5. 还原参考答案（若已修改文件请用 git checkout -- kernel/src/mm/address_space.rs）
python3 scripts/grade-labs.py --restore lab1
```

## 5. 细粒度评分标准（100 分）

| 检查点 | 分值 | 判分依据与验证目标 |
| :--- | :---: | :--- |
| **L1.1 2 MiB 大页映射与裂变基元** | 20 | `[PASS] HugePage 2M->4K Split:` 完成 `map_2m -> split -> protect_4k(RO) -> full reclaim` |
| **L1.2 写保护触发 2M→4K CoW 裂变** | 20 | `[BENCH][AGENT_DEMO]` 观测到 Ring 3 写保护触发 `cow_2m_splits >= 1` |
| **L1.3 兄弟进程写时隔离与省页** | 20 | `[BENCH][ABLATION_G3]` 4 工作进程共享模板 `tpl_pages < priv_pages` 且 `parent_alive=true` |
| **L1.4 配额预扣与失败退款守恒** | 20 | `[BENCH][ABLATION_G3]` `unified_quota_ok=true` 且 `[BENCH][AGENT_DEMO]` `quota_deny >= 1` |
| **L1.5 清理零物理帧与对象泄漏** | 20 | `[BENCH][ABLATION_G3]` `leaked_pages=0` 且 `buddy_leaked=0, slub_leaked=0` |

## 6. HUD 观测指南

- 启动交互镜像（`make run-uefi`）后按 **`F2`** 切换至 **页表与地址转换视图（Page Table HUD）**：
  - x86_64 展示四级页表链路 `PML4 -> PDPT -> PD(2M) -> PT(4K) -> PHYS`；
  - RISC-V 64 展示 Sv39 三级页表链路 `L2 -> L1(2M) -> L0(4K) -> PHYS`；
- 在内核 Shell 执行 `test-hugepage` 或 `demo agent`，可在 `F2` 实时观察 `splits_2m` 计数递增以及裂变后 4 KiB 私有页属性变化。

## 7. 思考题

1. 为什么必须在调用 `vmm::try_split_user_2m_in_from_pf` **之前**就完成 `try_charge_vm_from_pf(1)` 预扣费？如果先裂变再扣费，在配额刚好耗尽时会导致什么后果？
2. 在多核 SMP 环境下，Core 0 完成 2 MiB 大页向 512 × 4 KiB 裂变后，若未对正在运行同一地址空间其他线程的 Core 1 执行 TLB Shootdown，可能发生什么数据一致性问题？
3. 对比 x86_64 与 RISC-V 64 Sv39：为什么 Sv39 在处理软件 `A/D`（Accessed/Dirty）位与 `SUM=0` 隔离时需要额外的陷阱处理逻辑？
