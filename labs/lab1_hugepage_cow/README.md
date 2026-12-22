# Lab 1：2 MiB 大页写时 4 KiB 裂变 CoW 与配额守恒（Huge-Page CoW Split）

## 实验目标

1. 理解 x86_64 四级分页（`PML4 -> PDPT -> PD -> PT`）与三级 2 MiB 大页（`PD.PS = 1`）的硬件转换与 TLB 覆盖差异。
2. 在 Ring 3 写保护 `#PF` 异常路径中实现 2 MiB 共享只读大页模板向 512 个只读 4 KiB PTE 的在线裂变。
3. 严格落实“先预扣配额、后分配裂变、失败精确回滚”的 `SandboxMemAccount` 守恒不变量。

## 源码锚点与上下文

- **目标文件**：[`kernel/src/mm/address_space.rs`](../../kernel/src/mm/address_space.rs)
- **目标方法**：`AddressSpace::try_handle_user_page_fault` 中的 2 MiB 共享大页分支 `if walk.page_size == Some(PageSize::Size2M)`，对应 `TODO(Lab 1)` 桩代码
- **持锁上下文**：持有单进程 `AddressSpace` 自旋锁（`IF=0`），严禁阻塞；遇锁争用或延迟退费队列非空须返回 `Ok(UserPfOutcome::Retry)`。
- **关键辅助 API**：
  - `self.mem_account.try_charge_vm_from_pf(1)` / `self.mem_account.release_vm(1)`
  - `vmm::try_split_user_2m_in_from_pf(self.pml4_phys, page_va)`（自动保留 `USER | NO_EXECUTE` 并迁移 `PAT` 位）
  - `vmm::try_walk_va_in(self.pml4_phys, page_va)`（裂变后刷新 `walk` 进入 4 KiB CoW 分支）

## 实验步骤与判分命令

```bash
python3 scripts/grade-labs.py --prepare lab1   # 下发 Lab 1 题目 TODO 桩
make iso-smoke && make grade                   # 确认 Lab 1 当前为 0/25 FAIL
# 编辑 kernel/src/mm/address_space.rs 完成 TODO(Lab 1)
make iso-smoke && make grade                   # 验证 Lab 1 25/25 与 TOTAL: 100/100 PASS
python3 scripts/grade-labs.py --restore lab1   # 还原参考实现（已编辑 TODO 时用 git checkout -- kernel/src/mm/address_space.rs）
```

> 详细函数走读、排障指南与 F1/F2 HUD 观测说明见 [`docs/TEACHING_MANUAL.md`](../../docs/TEACHING_MANUAL.md)。
