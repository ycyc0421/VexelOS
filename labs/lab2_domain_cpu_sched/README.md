# Lab 2：执行域 CPU 记账与两层调度

## 1. 实验目的

1. 消除传统墙钟计时（Wall-Clock）把睡眠时间误算作 CPU 消耗的失真问题，实现基于单调硬件周期计数器的**执行域真实 on-CPU 记账**（含同刻防重计与时钟倒退异常容错）。
2. 实现**两层确定性公平调度**（外层按执行域固定权重执行 Stride 公平调度、内层按任务权重执行 EEVDF 虚拟截止时间调度），防止多任务域靠反复 `fork` 挤占单任务域的 CPU 份额。
3. 实现跨执行域 `RtMutex` 传递性**优先级继承协议（PIP）**与动态重建，保证锁链尾延迟受控且解锁后准确恢复原域归属与份额。

## 2. 操作系统原理背景

### 2.1 真实 on-CPU 记账与同刻防重计
当任务被调度上核时，每核记录本核起始硬件时间戳 `last_tsc`（x86_64 `rdtsc` / RV64 每核 `rdcycle`；跨核就绪等待时间差与并发重叠区间则使用跨核同步的 `rdtime`）。在时钟滴答（Tick）或上下文切换（Switch-Out）结算时：
- 计算 `delta = now_tsc - *last_tsc` 并**立即刷新 `*last_tsc = now_tsc`**，确保同一时刻先 Tick 结算再 Switch-Out 结算时第二次 `delta == 0`、绝不重复计费；
- 若检测到硬件时钟倒退（`now_tsc < *last_tsc`），仅更新游标并累加 `clock_anomalies`，绝不对 `runtime_cycles` 或 `pass` 做负扣减；
- 仅在任务真正占用 CPU 期间累加 `runtime_cycles`，睡眠/阻塞期间不增加任何运行周期。

### 2.2 外层 Stride 与内层 EEVDF
平铺调度器（Flat EEVDF）下，若 A 域运行 1 个进程，B 域运行 8 个进程，等权时 A 仅获得约 $1/9 \approx 11.1\%$ 的 CPU。引入执行域外层 Stride 调度后：
- 每个执行域维护独立槽位 `DomainSchedSlot`（带 `generation` 代次防复用污染）、固定权重 $w \in [10, 1000]$ 与定点累计行程 `pass`（余数 `pass_rem` 跨切片进位以消除整数截断漂移）：
  $$\Delta \text{pass} = \left\lfloor \frac{\Delta \text{cycles} \cdot K + \text{pass\_rem}}{w} \right\rfloor,\quad K = 6000$$
- 为当前核选择下一个进程时，先选域，再选进程。`pick_next_domain` 只考虑 `eligible_mask` 标出的活跃且未冻结的域，选取 `effective_pass = pass + reserved_pass_delta` 最小的一个。预留量把其他核已分配、尚未结算的运行时间也考虑在内。若有效行程相同，依次比较 `pass` 和槽号 `idx`，取较小者。随后，`EevdfRunQueue` 从该域有资格运行的进程中选出虚拟截止期最早的一个。
- 当休眠域重新唤醒时，通过 `clamp_domain_wakeup_pass` 将其 `pass` 向上夹紧至当前其余活跃域的最小 `pass`，防止长期阻塞囤积信用后独占 CPU。

### 2.3 跨域 `RtMutex` 传递性 PIP
当高优先级任务阻塞于被低优先级（或另一执行域）任务持有的 `RtMutex` 时，若 `pip_enabled() == true`，调度器沿无环等待图传递性提升持锁者的 `effective_prio` 并允许其临时越组提权运行（`pip_domain_bypass`），但真实 CPU 消耗仍计入持锁者原归属域；解锁时精确重算优先级并恢复常态。

## 3. 靶点函数签名与持锁上下文

- **目标文件 1**：[`kernel/src/sched/eevdf.rs`](../../kernel/src/sched/eevdf.rs)
  ```rust
  pub fn settle_domain_runtime_ex(
      slot: &mut DomainSchedSlot,
      last_tsc: &mut u64,
      now_tsc: u64,
      record_stats: bool,
      advance_stride: bool,
  ) -> (u64, u64, bool)

  pub fn pick_next_domain(
      slots: &[DomainSchedSlot],
      eligible_mask: u128,
  ) -> Option<usize>
  ```
- **目标文件 2（传递性 `RtMutex` PIP 与死锁环路检测核心）**：[`kernel/src/sched/pip.rs`](../../kernel/src/sched/pip.rs)
  ```rust
  fn would_create_cycle_locked(sched: &Scheduler, waiter_tid: Tid, target_mutex: u64) -> bool
  fn propagate_pip_chain_locked(
      sched: &mut Scheduler,
      self_cpu: usize,
      trigger_tid: Tid,
      start_mutex: u64,
      donor_prio: u8,
      kick_mask: &mut u16,
  ) -> bool
  pub(crate) fn set_pip_enabled(enabled: bool) // 不动点重建循环
  ```
- **持锁上下文**：
  - `settle_domain_runtime_ex` 与 `pick_next_domain` 为**纯整数无硬件依赖核心函数**，在持有 `SCHED` 自旋锁（关中断）时被高频调用，**严禁堆分配、严禁浮点/SIMD 指令、严禁获取其他锁**；
  - `would_create_cycle_locked`、`propagate_pip_chain_locked` 与 `set_pip_enabled` 不动点传播均在 `SCHED` 自旋锁内执行，**必须有界终止且零堆分配**：
    - `would_create_cycle_locked` 沿 `target_mutex -> owner -> waiting_on -> ...` 遍历等待图（上界 `tasks.len().min(MAX_TASKS) + 1`），精确拦截自锁与任意多任务 AB-BA 死锁环；
    - `propagate_pip_chain_locked` 沿无环所有权链（上界 `MAX_PI_CHAIN_DEPTH`）传递性提升 `effective_prio`，对阻塞不同域等待者的公平带持锁者设置 `pip_domain_bypass`，并同步更新公平带提权、就绪队列位置、跨核重调度掩码与跟踪事件；
    - `set_pip_enabled` 启用分支需对全部已持有互斥锁执行有界不动点迭代，传播最大等待者优先级与跨域越组标记直至收敛。

## 4. 操作步骤

```bash
# 1. 下发 Lab 2 题目桩代码（TODO(Lab 2A/2B/2C)）
python3 scripts/grade-labs.py --prepare lab2

# 2. 编译冒烟镜像并运行 Lab 2 细粒度判分（预期 FAIL）
make iso-smoke && python3 scripts/grade-labs.py --lab 2 --no-build

# 3. 编辑 kernel/src/sched/eevdf.rs 与 kernel/src/sched/pip.rs 完成 TODO(Lab 2A/2B/2C)

# 4. 重新编译并在双架构验证 100/100 PASS
make iso-smoke && python3 scripts/grade-labs.py --lab 2 --no-build
make iso-smoke-rv64 && python3 scripts/grade-labs.py --lab 2 --arch riscv64 --no-build

# 5. 仅当补丁仍能反向应用时，用下列命令撤销挖空。改过 TODO 后，请先保存自己的实现。
python3 scripts/grade-labs.py --restore lab2
```

## 5. 细粒度评分标准（100 分）

| 检查点 | 分值 | 判分依据与验证目标 |
| :--- | :---: | :--- |
| **L2.1 真实 on-CPU 记账与代次防污染** | 20 | `[LAB_CHK][L2_ACCT]` 纯睡眠任务 `sleep_rt < sleep_wall`，活跃域 `abi_rt > 0`，`frozen=true`，`gen_bump=ok` |
| **L2.2 单核等权 `A1/B8` 公平性** | 20 | `[LAB_CHK][L2_DET]` `eq_a=100, eq_b=100` 且 `[LAB_CHK][L2_LIVE]` 实核 `hier_a_x10 ∈ [380, 620]` 且 A 域份额之差严格大于 15 个百分点（`hier_a_x10 > flat_a_x10 + 150`） |
| **L2.3 `1:3` 固定权重精确比例** | 20 | `[LAB_CHK][L2_DET]` 200 等长片轨迹 `w13_a=50, w13_b=150` |
| **L2.4 `fork` 份额不变性与域内均衡** | 15 | `[LAB_CHK][L2_DET]` 交换槽位与 TID 顺序仍恒定 `100/100` 与 `50/150`（`swapped_tid=ok, b8_fair=ok`） |
| **L2.5 阻塞借用防囤积与同刻防重计** | 15 | `[LAB_CHK][L2_DET]` `blk10_a=10, blk10_b=0, post_wake_a=10, post_wake_b=10, same_tsc_dup=0, back_clk=anom` |
| **L2.6 跨域 PIP 继承恢复与零泄漏** | 10 | `[PASS] Mars Pathfinder PIP:` + `[PASS] Dynamic PIP Rebuild & Defer:` + `[LAB_CHK][L2_LIVE]` `pip_boosts>=1, zero_leak=ok` |

## 6. HUD 观测指南

- 启动交互镜像后按 **`F3`** 打开 **调度器与执行域视图（Scheduler & Domain HUD）**：
  - 顶部区域展示当前策略（`RR/MLFQ/EEVDF`）、多核运行状态、全局 `PIP` 状态（按 `P` 依次运行关闭和开启 PIP 的两次测试）与两层执行域 CPU 份额表（`dom_id / weight / pass / runtime_cyc / share% / pip_boosts`）；
  - 下半区甘特图实时绘制各核上下文切换与 `PIP Inherit / Restore` 事件切片；
  - 在内核控制台 `vexel>` 运行 `bench-exp-c` 可观测平铺 vs 分层 `A1/B8`、`1:3` 及跨域锁链尾延迟对比。

## 7. 思考题

1. 为什么外层 Stride 计算 `calc_stride_pass_delta` 需要维护余数 `pass_rem` 跨切片进位？如果每次直接整除截断，在高频小切片或 `weight=300` 时会产生什么累积偏差？
2. 在 4 核 SMP 上，为什么 `DomainSchedSlot` 引入了 `reserved_pass_delta`（多核在途虚拟服务预留）并在 `effective_pass()` 中纳入选域比较？如果去掉该预留字段，4 核同时唤醒调度时会出现什么现象？
3. 为什么跨域 PIP 提权期间虽然允许持锁任务越组运行，但记账周期仍必须记入持锁者原归属执行域，而不能转嫁给阻塞的高优域？
