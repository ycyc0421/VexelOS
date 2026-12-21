# Lab 1: Huge-Page Copy-on-Write (`2 MiB -> 4 KiB` Split)

## Learning Objectives

1. Understand x86-64 4-level (`PML4 -> PDPT -> PD -> PT`) vs. 3-level (`PS=1` 2 MiB PDE) page-table translation and TLB reach.
2. Implement online `2 MiB -> 4 KiB` copy-on-write (CoW) page splitting on Ring 3 write protection faults (`#PF`, `P=1, W=1`).
3. Enforce unified memory quota pre-charging (`SandboxMemAccount`) and zero-leak rollback before allocating intermediate page-table frames.

## Source Code Anchor

- Primary file: [`kernel/src/mm/address_space.rs`](../../kernel/src/mm/address_space.rs)
- Target method: `AddressSpace::try_handle_user_page_fault` (2 MiB shared template CoW branch)
- Supporting page-table helper: `vmm::try_split_user_2m_in_from_pf` in `kernel/src/mm/vmm/`

## Core Invariants

- **Attribute inheritance**: Splitting a read-only `2 MiB` PDE (`PRESENT | USER | NO_EXECUTE`) into 512 `4 KiB` PTEs must preserve `USER` and `NO_EXECUTE` on all 512 entries and keep every entry read-only until the faulting page is privatized.
- **Quota before allocation**: Charge 1 VM page via `self.mem_account.try_charge_vm_from_pf(1)` *before* allocating a `4 KiB` PT frame; on any split failure (`LockContended`, `OutOfMemory`, or error), immediately call `self.mem_account.release_vm(1)`.
- **Minimal physical expansion**: Writing a single byte inside a shared `2 MiB` template must privatize only **1 × 4 KiB page** (512× memory savings vs. copying the full 2 MiB region) with zero leaked frames on exit.

## Student Workflow

1. Apply the starter exercise patch (zero-warning stub):
   ```bash
   python3 scripts/grade-labs.py --prepare lab1
   ```
2. Build and confirm Lab 1 fails before your implementation:
   ```bash
   make iso-smoke && make grade
   ```
3. Implement the `// TODO(Lab 1)` block in `kernel/src/mm/address_space.rs`.
4. Rebuild and verify `Lab 1 (25/25)` and `TOTAL: 100/100 PASS`:
   ```bash
   make iso-smoke && make grade
   ```
5. To restore the reference solution at any time:
   ```bash
   python3 scripts/grade-labs.py --restore lab1
   ```
   *(If you already edited the `TODO` lines and `git apply -R` rejects the reverse patch, discard local edits with `git checkout -- kernel/src/mm/address_space.rs`.)*
