# Lab 2: Multicore Synchronization & Transitive `RtMutex` PIP

## Learning Objectives

1. Diagnose unbounded priority inversion (Mars Pathfinder scenario) under preemptive multicore scheduling.
2. Enable and verify the Priority Inheritance Protocol (PIP) in VexelOS's blocking `RtMutex` synchronization primitive.
3. Observe transitive priority donation across multi-lock chains (`Coordinator -> Lock A -> Holder A -> Lock B -> Holder B`) and confirm latency collapse on 4-core SMP.

## Source Code Anchor

- Primary file: [`kernel/src/sync/rt_mutex.rs`](../../kernel/src/sync/rt_mutex.rs)
- Target functions: `pip_enabled()` and `set_pip_enabled(enabled: bool)`
- Scheduler integration: `sched::rt_mutex_lock`, `sched::rt_mutex_unlock`, and `sched::set_pip_enabled`

## Core Invariants

- **Transitive donation**: When a high-priority task blocks on a held `RtMutex`, its effective priority propagates along the acyclic `owner -> waiting_on -> owner` chain so every transitive lock holder preempts medium-priority CPU contenders.
- **Dynamic rebuild on toggle**: Toggling `set_pip_enabled(enabled)` atomically updates `PIP_ENABLED` under scheduler protection and recomputes effective priorities for all active lock chains.
- **Exact restoration**: Upon releasing a lock, the holder's effective priority is restored to `max(base_prio, max_waiter_prio_across_remaining_owned_locks)` with `pip_inherits == pip_restores`.

## Student Workflow

1. Apply the starter exercise patch:
   ```bash
   python3 scripts/grade-labs.py --prepare lab2
   ```
2. Build and confirm Lab 2 fails with priority inversion exposed:
   ```bash
   make iso-smoke && make grade
   ```
3. Complete the `// TODO(Lab 2)` sections in `kernel/src/sync/rt_mutex.rs`.
4. Rebuild and verify `Lab 2 (25/25)` and `TOTAL: 100/100 PASS`:
   ```bash
   make iso-smoke && make grade
   ```
5. To restore the reference solution at any time:
   ```bash
   python3 scripts/grade-labs.py --restore lab2
   ```
   *(If you already edited the `TODO` lines and `git apply -R` rejects the reverse patch, discard local edits with `git checkout -- kernel/src/sync/rt_mutex.rs`.)*
