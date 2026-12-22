# Lab 2：4 核 SMP 优先级反转与传递性 `RtMutex` 优先级继承（SMP Transitive PIP）

## 实验目标

1. 复现多核抢占式调度下的“火星探路者”无界优先级反转问题。
2. 启用并贯通 `RtMutex` 阻塞互斥锁的跨核传递性优先级继承协议（PIP）。
3. 在 4 核 SMP 上验证多锁依赖链（`Coordinator -> Lock A -> Holder A -> Lock B -> Holder B`）捐赠传播、动态开关重算与精确优先级恢复。

## 源码锚点与上下文

- **目标文件**：[`kernel/src/sync/rt_mutex.rs`](../../kernel/src/sync/rt_mutex.rs)
- **目标函数**：`pip_enabled() -> bool` 与 `set_pip_enabled(enabled: bool)`，对应 `TODO(Lab 2)` 桩代码
- **持锁上下文**：`pip_enabled()` 在 `SCHED` 锁内无锁高频读取，须使用 `PIP_ENABLED.load(Ordering::Acquire)`；`set_pip_enabled(enabled)` 须转发给 `sched::set_pip_enabled(enabled)` 在调度器锁保护下执行全局不动点重算与跨核 `IPI_RESCHED` 唤醒。
- **核心不变量**：动态切换后有效优先级实时重排，解锁精确还原至基础优先级与剩余持锁最大等待者优先级之较大者，保持 `pip_inherits == pip_restores`。

## 实验步骤与判分命令

```bash
python3 scripts/grade-labs.py --prepare lab2   # 下发 Lab 2 题目 TODO 桩
make iso-smoke && make grade                   # 确认 Lab 2 暴露优先级反转并 FAIL
# 编辑 kernel/src/sync/rt_mutex.rs 完成 TODO(Lab 2)
make iso-smoke && make grade                   # 验证 Lab 2 25/25 与 TOTAL: 100/100 PASS
python3 scripts/grade-labs.py --restore lab2   # 还原参考实现（已编辑 TODO 时用 git checkout -- kernel/src/sync/rt_mutex.rs）
```

> 详细函数走读、排障指南与 F3 HUD `[P]` 键实测说明见 [`docs/TEACHING_MANUAL.md`](../../docs/TEACHING_MANUAL.md)。
