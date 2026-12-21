# Lab 4: `LayerFS` Page-Backed SHA-256 CAS Deduplication & `Secret` Path Sandbox

## Learning Objectives

1. Implement content-addressed storage (CAS) deduplication for immutable page-backed WriteBuffer blobs indexed by pure-integer FIPS 180-4 SHA-256 digests.
2. Respect kernel lock ordering by releasing duplicate Buddy frames strictly *outside* the leaf `CAS_STORE` spinlock.
3. Enforce kernel-level `Secret` path classification (`PathClass::Local { is_secret: true }`) so sandboxed workspaces deterministically block credential reads with `EACCES`.

## Source Code Anchors

- CAS store: [`kernel/src/fs/layerfs/cas.rs`](../../kernel/src/fs/layerfs/cas.rs) (`put_write_buffer`)
- Path policy: [`kernel/src/fs/layerfs/policy.rs`](../../kernel/src/fs/layerfs/policy.rs) (`is_secret_segment`)

## Core Invariants

- **Content deduplication**: When `put_write_buffer` encounters an existing `BlobHash` in `CAS_STORE`, it must increment `existing.refcount`, record `CAS_DEDUP_HITS` and `CAS_DEDUP_SAVED_PAGES`, and free the redundant `WriteBuffer` pages *after* releasing `CAS_STORE`.
- **Zero-leak reference counting**: Dropping all `CasBlobRef` handles to a hash must drop `CAS_ACTIVE_BLOBS` and `CAS_ACTIVE_PAGES` cleanly back to `0`.
- **Mandatory Secret blocking**: Sensitive paths (`.env`, `.ssh`, `.gnupg`, `.aws`, `.kube`, `.docker`, `*.pem`, `*.key`, `credentials*`, excluding `.env.example`/`.env.sample`/`.env.template`/`.env.dist`) must classify as `Secret` and be rejected with `EACCES` inside confined workspaces.

## Student Workflow

1. Apply the starter exercise patch:
   ```bash
   python3 scripts/grade-labs.py --prepare lab4
   ```
2. Build and confirm Lab 4 fails on CAS deduplication and Secret path blocking:
   ```bash
   make iso-smoke && make grade
   ```
3. Complete `// TODO(Lab 4A)` in `kernel/src/fs/layerfs/cas.rs` and `// TODO(Lab 4B)` in `kernel/src/fs/layerfs/policy.rs`.
4. Rebuild and verify `Lab 4 (25/25)` and `TOTAL: 100/100 PASS`:
   ```bash
   make iso-smoke && make grade
   ```
5. To restore the reference solution at any time:
   ```bash
   python3 scripts/grade-labs.py --restore lab4
   ```
   *(If you already edited the `TODO` lines and `git apply -R` rejects the reverse patch, discard local edits with `git checkout -- kernel/src/fs/layerfs/cas.rs kernel/src/fs/layerfs/policy.rs`.)*
