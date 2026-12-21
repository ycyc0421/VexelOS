# Lab 3: `ext4` JBD2 Write-Ahead Log Validation & Crash Recovery

## Learning Objectives

1. Understand strict two-pass JBD2 write-ahead log (WAL) crash recovery on standard Linux `ext4` filesystems.
2. Distinguish fully committed transactions (matching `JBD2_DESCRIPTOR_BLOCK` + `JBD2_COMMIT_BLOCK`) from torn/uncommitted writes after sudden power loss.
3. Replay committed data blocks to their target disk locations while honoring `JBD2_REVOKE_BLOCK` records and `JBD2_FLAG_ESCAPE` magic restoration.

## Source Code Anchor

- Primary file: [`kernel/src/fs/ext4/jbd2.rs`](../../kernel/src/fs/ext4/jbd2.rs)
- Target method: `Ext4Inner::replay_journal` (Pass 2 committed-transaction replay loop)
- Verification harness: `Ext4Fs::run_journal_recovery_demo` and the 65-point power-loss fault injection sweep (`bench-crash`)

## Core Invariants

- **Atomicity (All-or-Nothing)**: Only transactions validated with an intact descriptor chain and matching `JBD2_COMMIT_BLOCK` in Pass 1 are replayed in Pass 2; torn or uncommitted transactions are discarded without corrupting on-disk metadata.
- **Revoke dominance**: If a block is revoked at sequence `rev_seq >= txn.seq`, Pass 2 must skip replaying stale copies of that block from earlier transactions.
- **Magic un-escaping**: When `JBD2_FLAG_ESCAPE` is set on a descriptor tag, the first 4 bytes of the replayed payload must be restored to `JBD2_MAGIC` before writing to the target block.
- **Zero corruption**: Across all 65 whole-block and torn-4K-sector crash points, recovery must reach a consistent filesystem state (`corruptions=0`) and pass host `e2fsck -fn`.

## Student Workflow

1. Apply the starter exercise patch:
   ```bash
   python3 scripts/grade-labs.py --prepare lab3
   ```
2. Build and confirm Lab 3 fails on JBD2 recovery and crash-injection checks:
   ```bash
   make iso-smoke && make grade
   ```
3. Implement the `// TODO(Lab 3)` Pass 2 replay loop in `kernel/src/fs/ext4/jbd2.rs`.
4. Rebuild and verify `Lab 3 (25/25)` and `TOTAL: 100/100 PASS`:
   ```bash
   make iso-smoke && make grade
   ```
5. To restore the reference solution at any time:
   ```bash
   python3 scripts/grade-labs.py --restore lab3
   ```
   *(If you already edited the `TODO` lines and `git apply -R` rejects the reverse patch, discard local edits with `git checkout -- kernel/src/fs/ext4/jbd2.rs`.)*
