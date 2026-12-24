# Lab 1：双架构混合大页拆分与写时复制

## 1. 实验目的

几个工具同时启动时，可以共用一份只读运行时模板。如果其中一个工具只改一个字节，需要复制整个 2 MiB 大页吗？

1. 在首次写入时预扣 1 页配额，将大页映射拆成 512 个 4 KiB 映射，只复制被写的那一页。
2. 分别实现 x86_64 四级页表和 RISC-V 64 Sv39 三级页表的属性迁移与 TLB 刷新。
3. 验证其他进程仍能读取原模板，检查拆分失败后的配额和物理页数。

## 2. 操作系统原理背景

### 2.1 2 MiB 共享模板与 4 KiB 拆分
并发工具执行域中的多个工作进程可以共用一份 2 MiB 的只读运行时模板。每个进程只需用一个大页表项映射这份模板，起初无需建立 512 个 4 KiB 页表项。哪怕某个进程只想改其中一个字节，第一次写入也会触发写保护异常。内核随即按下面三步处理：
1. **预扣配额。** 缺页时先尝试预扣 1 页。若首次预扣失败且仍有退费在途，拆分函数就返回 `Retry`，由调用方在锁外尝试处理退费后重试，避免把尚未入账的退费误判为内存耗尽。
2. **2 MiB → 512 × 4 KiB 大页拆分。** 分配下级 4 KiB 页表页，将原 2 MiB 大页拆分为 512 条指向连续 4 KiB 物理帧的只读 `USER` 页表项，完整保留 `NO_EXECUTE` / `PAT`（x86_64）或 `R/X/U/A`（Sv39）属性，并执行本地与跨核 TLB 失效。
3. **4 KiB CoW 私有化。** 重新遍历该虚拟地址并进入标准 4 KiB CoW 分支，拷贝目标 4 KiB 帧并切换为可写映射，其他 511 个 4 KiB 仍保持共享只读。

### 2.2 双架构缺页对照

| 硬件维度 | x86_64 (4-Level Paging) | RISC-V 64 (`Sv39`, 3-Level Paging) | VexelOS 统一抽象 |
| :--- | :--- | :--- | :--- |
| **页表层级** | `PML4(L4) -> PDPT(L3) -> PD(L2, PS=1) -> PT(L1)` | `L2(1GiB) -> L1(2MiB Leaf) -> L0(4KiB Leaf)` | `mm::vmm::{try_walk_va_in, try_split_user_2m_in_from_pf}` |
| **缺页地址寄存器** | `CR2` | `stval` | 统一传参 `fault_va: u64` |
| **缺页原因编码** | `#PF` Error Code (`P=1, W=1, U=1`) | `scause = 15` (`Store/AMO Page Fault`) | 统一编码 `error_code`（`present\|write\|insn_fetch`） |
| **TLB 局部失效** | `invlpg` + APIC `IPI_TLB_SHOOTDOWN` | `sfence.vma va, asid` + SBI `RFENCE` | `arch::smp::tlb_shootdown_range` |

## 3. 待补函数与持锁条件

- **目标文件 1（架构无关 CoW 配额驱动）**：[`kernel/src/mm/address_space.rs`](../../kernel/src/mm/address_space.rs)
  ```rust
  fn split_cow_2m_with_quota(
      &mut self,
      template_vma: bool,
      page_va: VirtAddr,
      nonblocking: bool,
  ) -> Result<vmm::PageWalkResult, SplitCow2mError>
  ```
  - `TODO(Lab 1A)`　校验模板 VMA 常驻页上限、先向沙箱内存账本预扣 1 页（区分 `#PF` 非阻塞与 `uaccess` 阻塞路径）、调用双架构 2 MiB → 512 × 4 KiB 大页拆分原语。拆分成功后重新遍历 `page_va`；预扣成功后若拆分或重新遍历失败，须先退还这 1 页配额再返回错误或请求重试；预扣本身失败时直接返回相应结果。
- **目标文件 2（x86_64 四级页表 2M→4K 拆分核心）**：[`kernel/src/mm/vmm/x86_64/fault.rs`](../../kernel/src/mm/vmm/x86_64/fault.rs)
  ```rust
  fn split_user_2m_in_locked(
      pml4_phys: PhysAddr,
      va: VirtAddr,
      from_pf: bool,
  ) -> Result<PhysAddr, VmmError>
  ```
  - `TODO(Lab 1B - x86_64)`　从 2 MiB 叶 PDE 解析对齐的物理基址。新叶表项清除 `WRITABLE`/`GLOBAL`，将 PDE bit 12 的 `PAT` 位迁移至 4 KiB PTE bit 7，按 `from_pf` 语义分配已清零的 4 KiB 页表帧并写入全部 512 条只读叶 PTE，以 Release 屏障原子发布新 PDE，随后执行 PCID、本地 TLB 与跨核 512 页范围 TLB Shootdown 并更新拆分计数器。
- **目标文件 3（RISC-V 64 Sv39 三级页表 2M→4K 拆分核心）**：[`kernel/src/mm/vmm/sv39/fault.rs`](../../kernel/src/mm/vmm/sv39/fault.rs)
  ```rust
  fn split_user_2m_in_locked(
      root_phys: PhysAddr,
      va: VirtAddr,
      from_pf: bool,
  ) -> Result<PhysAddr, VmmError>
  ```
  - `TODO(Lab 1C - RISC-V 64 Sv39)`　从 L1 2 MiB 叶 PTE 解码物理基址，保留 `V|R|X|U|A` 并强制剥离 `W|D|G`，分配 4 KiB L0 页表并写入 512 条叶 PTE，以 Release 屏障原子安装非叶 L1 指针（`V=1, R=W=X=0`），完成本地与跨核 SBI TLB 刷新并更新计数。
- **持锁与中断上下文**：
  - 当 `nonblocking == true` / `from_pf == true`（`#PF` 路径）时，处于关中断状态（`IF=0` / `SIE=0`），请使用非阻塞分配和尝试加锁接口，遇到争用就返回重试；
  - 预扣成功后，若拆分或重新遍历失败，先调用 `release_vm(1)` 再返回。

## 4. 操作步骤

```bash
# 1. 应用 Lab 1 挖空补丁
python3 scripts/grade-labs.py --prepare lab1

# 2. 编译冒烟镜像并运行 Lab 1 细粒度判分（预期 FAIL）
make iso-smoke && python3 scripts/grade-labs.py --lab 1 --no-build

# 3. 补全 address_space.rs、vmm/x86_64/fault.rs 与 vmm/sv39/fault.rs 中的 TODO(Lab 1A/1B/1C)

# 4. 重新编译并在 x86_64 与 RISC-V 64 双架构上验证满分
make iso-smoke && python3 scripts/grade-labs.py --lab 1 --no-build
make iso-smoke-rv64 && python3 scripts/grade-labs.py --lab 1 --arch riscv64 --no-build

# 5. 仅当补丁仍能反向应用时，用下列命令撤销挖空。改过 TODO 后，请先保存自己的实现。
# python3 scripts/grade-labs.py --restore lab1
```

## 5. 细粒度评分标准（100 分）

| 检查点 | 分值 | 判分依据与验证目标 |
| :--- | :---: | :--- |
| **L1.1 2 MiB 大页映射与拆分基元** | 20 | `[PASS] HugePage 2M->4K Split:` 完成 `map_2m -> split -> protect_4k(RO) -> full reclaim` |
| **L1.2 写保护触发 2M→4K CoW 拆分** | 20 | `[BENCH][AGENT_DEMO]` 观测到用户态写保护触发 `cow_2m_splits >= 1` |
| **L1.3 兄弟进程写时隔离与省页** | 20 | `[BENCH][ABLATION_G3]` 4 工作进程共享模板 `tpl_pages < priv_pages` 且 `parent_alive=true` |
| **L1.4 配额预扣与失败退款守恒** | 20 | `[BENCH][ABLATION_G3]` `unified_quota_ok=true` 且 `[BENCH][AGENT_DEMO]` `quota_deny >= 1` |
| **L1.5 清理后检查页帧和对象** | 20 | `[BENCH][ABLATION_G3]` 的 `leaked_pages=0`，`[BENCH][AGENT_DEMO]` 的 `cow_2m_splits >= 1`、`buddy_leaked=0, slub_leaked=0`，`[BENCH][END]` 的 `status=ok` |

## 6. 观测与验证

在图形模式下，按 `F2` 查看本机的页表层级，按空格切换 2 MiB 大页演示。`make run` 启动 x86_64，显示四级页表。RISC-V 64 客户机显示 Sv39 三级页表。

按 `Esc` 返回 `vexel>`，运行 `demo agent` 或 `bench-all`。用 `F1` 查看拆分计数，再从串口核对 `cow_2m_splits`、`tpl_pages` 和 `priv_pages`。

## 7. 思考题

1. 为什么必须在调用 `vmm::try_split_user_2m_in_from_pf` **之前**就完成 `try_charge_vm_from_pf(1)` 预扣费？如果先拆分再扣费，在配额刚好耗尽时会导致什么后果？
2. 在多核 SMP 环境下，Core 0 完成 2 MiB 大页向 512 × 4 KiB 拆分后，若未对曾缓存该地址空间映射的 Core 1 执行 TLB Shootdown，可能发生什么数据一致性问题？
3. 对比 x86_64 与 RISC-V 64 Sv39：为什么 Sv39 在处理软件 `A/D`（Accessed/Dirty）位与 `SUM=0` 隔离时需要额外的陷阱处理逻辑？
