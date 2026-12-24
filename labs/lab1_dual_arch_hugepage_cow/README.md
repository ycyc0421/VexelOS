# Lab 1：双架构混合大页拆分与写时复制

## 1. 实验目的

1. 掌握混合页表（2 MiB 共享只读大页模板 + 4 KiB 私有写时复制页）在降低多进程/多沙箱物理内存占用与 TLB 缺失率中的核心作用。
2. 在缺页异常处理路径中实现 **2 MiB → 512 × 4 KiB 大页拆分**、沙箱内存配额先预扣后拆分以及失败准确回滚不变量。
3. 对比 **x86_64 四级分页（`PML4 -> PDPT -> PD(2M) -> PT(4K)` + `CR2`）** 与 **RISC-V 64 Sv39 三级分页（`L2 -> L1(2M) -> L0(4K)` + `scause/stval`）** 的跨架构硬件缺页抽象。

## 2. 操作系统原理背景

### 2.1 2 MiB 共享模板与 4 KiB 拆分
多个工作进程可以共用一份 2 MiB 的只读模板。每个进程只需用一个大页表项映射这份模板，起初无需建立 512 个 4 KiB 页表项。哪怕某个进程只想改其中一个字节，第一次写入也会触发写保护异常。内核随即按下面三步处理：
1. **配额前置守卫。** 缺页时先尝试预扣 1 页。若首次预扣失败且仍有退费在途，拆分函数就返回 `Retry`，由调用方在锁外尝试处理退费后重试，不制造假 OOM，也不在锁内阻塞。
2. **2 MiB → 512 × 4 KiB 大页拆分。** 分配下级 4 KiB 页表页，将原 2 MiB 大页拆分为 512 条指向连续 4 KiB 物理帧的只读 `USER` 页表项，完整保留 `NO_EXECUTE` / `PAT`（x86_64）或 `R/X/U/A`（Sv39）属性，并执行本地与跨核 TLB 失效。
3. **4 KiB CoW 私有化。** 重新遍历该虚拟地址并进入标准 4 KiB CoW 分支，拷贝目标 4 KiB 帧并切换为可写映射，其他 511 个 4 KiB 仍保持共享只读。

### 2.2 双架构缺页对照

| 硬件维度 | x86_64 (4-Level Paging) | RISC-V 64 (`Sv39`, 3-Level Paging) | VexelOS 统一抽象 |
| :--- | :--- | :--- | :--- |
| **页表层级** | `PML4(L4) -> PDPT(L3) -> PD(L2, PS=1) -> PT(L1)` | `L2(1GiB) -> L1(2MiB Leaf) -> L0(4KiB Leaf)` | `mm::vmm::{try_walk_va_in, try_split_user_2m_in_from_pf}` |
| **缺页地址寄存器** | `CR2` | `stval` | 统一传参 `fault_va: u64` |
| **缺页原因编码** | `#PF` Error Code (`P=1, W=1, U=1`) | `scause = 15` (`Store/AMO Page Fault`) | 统一编码 `error_code`（`present\|write\|insn_fetch`） |
| **TLB 局部失效** | `invlpg` + APIC `IPI_TLB_SHOOTDOWN` | `sfence.vma va, asid` + SBI `RFENCE` | `vmm::invalidate_page` / SMP shootdown |

## 3. 靶点函数签名与持锁上下文

- **目标文件 1（架构无关 CoW 配额驱动）**：[`kernel/src/mm/address_space.rs`](../../kernel/src/mm/address_space.rs)
  ```rust
  fn split_cow_2m_with_quota(
      &mut self,
      template_vma: bool,
      page_va: VirtAddr,
      nonblocking: bool,
  ) -> Result<vmm::PageWalkResult, SplitCow2mError>
  ```
  - 靶点：`TODO(Lab 1A)` —— 校验模板 VMA 常驻页上限、先向沙箱内存账本预扣 1 页（区分 `#PF` 非阻塞与 `uaccess` 阻塞路径）、调用双架构 2 MiB → 512 × 4 KiB 大页拆分原语。拆分成功后重新遍历 `page_va`；预扣成功后若拆分或重新遍历失败，须先退还这 1 页配额再返回错误或请求重试；预扣本身失败时直接返回相应结果。
- **目标文件 2（x86_64 四级页表 2M→4K 拆分核心）**：[`kernel/src/mm/vmm/x86_64/fault.rs`](../../kernel/src/mm/vmm/x86_64/fault.rs)
  ```rust
  fn split_user_2m_in_locked(
      pml4_phys: PhysAddr,
      va: VirtAddr,
      from_pf: bool,
  ) -> Result<PhysAddr, VmmError>
  ```
  - 靶点：`TODO(Lab 1B - x86_64)` —— 从 2 MiB 叶 PDE 解析对齐物理基址，保留常规只读属性并清除 `WRITABLE`/`GLOBAL`，将 PDE bit 12 的 `PAT` 位迁移至 4 KiB PTE bit 7，按 `from_pf` 语义分配已清零的 4 KiB 页表帧并写入全部 512 条只读叶 PTE，以 Release 屏障原子发布新 PDE，随后执行 PCID、本地 TLB 与跨核 512 页范围 TLB Shootdown 并更新拆分计数器。
- **目标文件 3（RISC-V 64 Sv39 三级页表 2M→4K 拆分核心）**：[`kernel/src/mm/vmm/sv39/fault.rs`](../../kernel/src/mm/vmm/sv39/fault.rs)
  ```rust
  fn split_user_2m_in_locked(
      root_phys: PhysAddr,
      va: VirtAddr,
      from_pf: bool,
  ) -> Result<PhysAddr, VmmError>
  ```
  - 靶点：`TODO(Lab 1C - RISC-V 64 Sv39)` —— 从 L1 2 MiB 叶 PTE 解码物理基址，保留 `V|R|X|U|A` 并强制剥离 `W|D|G`，分配 4 KiB L0 页表并写入 512 条叶 PTE，以 Release 屏障原子安装非叶 L1 指针（`V=1, R=W=X=0`），完成本地与跨核 SBI TLB 刷新并更新计数。
- **持锁与中断上下文**：
  - 当 `nonblocking == true` / `from_pf == true`（`#PF` 路径）时，处于关中断状态（`IF=0` / `SIE=0`），**严禁阻塞、严禁睡眠、严禁调用会自旋等待的分配或锁接口**；
  - 预扣成功后，任何错误或重试出口（锁争用、OOM、重新 `walk` 失败）都必须确保退还已预扣的 1 页配额，保证零配额漂移与零页帧泄漏。

## 4. 操作步骤

```bash
# 1. 下发 Lab 1 题目桩代码
python3 scripts/grade-labs.py --prepare lab1

# 2. 编译冒烟镜像并运行 Lab 1 细粒度判分（预期 FAIL）
make iso-smoke && python3 scripts/grade-labs.py --lab 1 --no-build

# 3. 补全 address_space.rs、vmm/x86_64/fault.rs 与 vmm/sv39/fault.rs 中的 TODO(Lab 1A/1B/1C)

# 4. 重新编译并在 x86_64 与 RISC-V 64 双架构上验证满分
make iso-smoke && python3 scripts/grade-labs.py --lab 1 --no-build
make iso-smoke-rv64 && python3 scripts/grade-labs.py --lab 1 --arch riscv64 --no-build

# 5. 仅当补丁仍能反向应用时，用下列命令撤销挖空。改过 TODO 后，请先保存自己的实现。
python3 scripts/grade-labs.py --restore lab1
```

## 5. 细粒度评分标准（100 分）

| 检查点 | 分值 | 判分依据与验证目标 |
| :--- | :---: | :--- |
| **L1.1 2 MiB 大页映射与拆分基元** | 20 | `[PASS] HugePage 2M->4K Split:` 完成 `map_2m -> split -> protect_4k(RO) -> full reclaim` |
| **L1.2 写保护触发 2M→4K CoW 拆分** | 20 | `[BENCH][AGENT_DEMO]` 观测到用户态写保护触发 `cow_2m_splits >= 1` |
| **L1.3 兄弟进程写时隔离与省页** | 20 | `[BENCH][ABLATION_G3]` 4 工作进程共享模板 `tpl_pages < priv_pages` 且 `parent_alive=true` |
| **L1.4 配额预扣与失败退款守恒** | 20 | `[BENCH][ABLATION_G3]` `unified_quota_ok=true` 且 `[BENCH][AGENT_DEMO]` `quota_deny >= 1` |
| **L1.5 清理零物理帧与对象泄漏** | 20 | `[BENCH][ABLATION_G3]` `leaked_pages=0` 且 `buddy_leaked=0, slub_leaked=0` |

## 6. HUD 观测指南

- 启动交互镜像（`make run`）后按 **`F2`** 切换至 **页表与地址转换视图（Page Table HUD）**：
  - x86_64 展示四级页表链路 `PML4 -> PDPT -> PD(2M) -> PT(4K) -> PHYS`；
  - RISC-V 64 展示 Sv39 三级页表链路 `L2 -> L1(2M) -> L0(4K) -> PHYS`；
- 在内核控制台 `vexel>` 执行 `demo agent` 或 `bench-all`，可在 `F2`（按空格切换 2M 大页演示）与 `F1` 实时观察 `2M->4K Splits` 计数递增以及拆分后 4 KiB 私有页属性变化。

## 7. 思考题

1. 为什么必须在调用 `vmm::try_split_user_2m_in_from_pf` **之前**就完成 `try_charge_vm_from_pf(1)` 预扣费？如果先拆分再扣费，在配额刚好耗尽时会导致什么后果？
2. 在多核 SMP 环境下，Core 0 完成 2 MiB 大页向 512 × 4 KiB 拆分后，若未对正在运行同一地址空间其他线程的 Core 1 执行 TLB Shootdown，可能发生什么数据一致性问题？
3. 对比 x86_64 与 RISC-V 64 Sv39：为什么 Sv39 在处理软件 `A/D`（Accessed/Dirty）位与 `SUM=0` 隔离时需要额外的陷阱处理逻辑？
