//! VexelOS 深度 4 层内核 LayerFS（`/wt` 工作区引擎）。
//!
//! 严格向下 4 层无环架构（下层绝不反向 `use` 上层）：
//! - **Layer 0**（[`policy`], [`cas`]）：四类路径策略、纯 32 位整型 SHA-256、全局去重物理页 CAS 与 `WriteBuffer`；
//! - **Layer 1**（[`history`]）：不可变扁平 `Manifest`（单层重定向函数复合）与 `commit`/`branch`/`rewind`/`log` 时间线；
//! - **Layer 2**（[`fence`], [`overlay`]）：`Change-Time Fence`、53-bit `file_id`、唯一配额总账 `WorkspaceQuotaLedger` 与两层叠加视图；
//! - **Layer 3**（[`merge`], [`vfs_adapter`], `mod`）：SHA-256 3-Way 合并、`/wt` VFS 适配、`IDLE_GC` 与全局注册表。

pub mod cas;
mod fence;
mod history;
mod merge;
mod overlay;
mod policy;
mod vfs_adapter;

#[allow(unused_imports)]
pub use cas::{BlobHash, CasBlobRef, Sha256};
#[allow(unused_imports)]
pub use fence::{
    CheckoutStat, CheckoutTelemetry, IdSpace, bump_fence_for_path, clear_host_change_log_prefix,
    decode_file_id, decode_wt_id, encode_file_id, encode_wt_id, host_path_gen,
    note_host_path_change, telemetry,
};
#[allow(unused_imports)]
pub use history::{CommitId, CommitLogEntry};
pub use merge::{
    apply_checkout, apply_checkout_checked, compute_diff_summary_by_id, diff_checkout,
    lock_apply_gate,
};
pub use overlay::BranchStatus;
#[allow(unused_imports)]
pub use policy::{
    CheckoutError, MAX_CHECKOUT_SLOTS, MAX_COMMITS_PER_BRANCH, MAX_FROZEN_LAYERS,
    MAX_REVIEWABLE_DIFFS, MEM_TIER_MAX_PAGES, PathClass, WT_COMMIT_TRIM_OLDEST, classify_path,
    normalize_rel_path, normalize_rel_path_allow_root,
};
#[cfg(feature = "qemu-test")]
pub use vfs_adapter::debug_verify_worktree_auth;
#[allow(unused_imports)]
pub use vfs_adapter::{
    OpenedCheckoutFile, WorktreeFs, find_id_by_name, list_formatted_in_checkout, list_in_checkout,
    name_for_id, open_file_by_id, readdir_bounded_by_id, rename_in_checkout, unlink_in_checkout,
};

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::arch::pit;
use crate::fs::vfs::{self, FileType, Filesystem};
use crate::mm::address_space::SandboxMemAccount;
use crate::sched;
use crate::sched::task::{AgentRole, SpawnConfig};
use crate::sync::{IrqSpinLock, Semaphore, TaskMutex};
use crate::user::cap::{self, AuditEventKind, CapRights};

use cas::{MEM_TIER_USED_PAGES, vfs_file_sha256_streaming};
use fence::{
    ACTIVE_CHECKOUT_COUNT, STAT_CONFLICT_DENIALS, STAT_TOTAL_CREATED, STAT_TOTAL_FORKS,
    STAT_TOTAL_REWINDS, STAT_TOTAL_SNAPS, STAT_TRASH_PENDING, STAT_TRASH_RECLAIMED_ITEMS,
    STAT_TRASH_RECLAIMED_PAGES, WorkspaceQuotaLedger, bump_norm_host_path, current_change_epoch,
    next_generation,
};
use history::{Commit, CommitHistory, DirtyOverlay};
use overlay::{BaseCapture, CapturedSourceEntry, Checkout};
use policy::validate_checkout_name;

#[allow(dead_code)]
struct TrashItem {
    dirty: DirtyOverlay,
    commits: Vec<Arc<Commit>>,
    base: Arc<BaseCapture>,
    ledger: WorkspaceQuotaLedger,
}

fn drop_trash_item_and_count(item: TrashItem) {
    let before = MEM_TIER_USED_PAGES.load(Ordering::Acquire);
    drop(item);
    let reclaimed = before.saturating_sub(MEM_TIER_USED_PAGES.load(Ordering::Acquire));
    STAT_TRASH_RECLAIMED_ITEMS.fetch_add(1, Ordering::AcqRel);
    STAT_TRASH_RECLAIMED_PAGES.fetch_add(reclaimed as u64, Ordering::AcqRel);
}

const TRASH_QUEUE_BASE_CAP: usize = 32;
const TRASH_QUEUE_MAX_PENDING: usize = 128;

static TRASH_QUEUE: IrqSpinLock<VecDeque<TrashItem>> = IrqSpinLock::new(VecDeque::new());
static TRASH_SEM: Semaphore = Semaphore::new(0);
static TRASH_GC_STARTED: AtomicBool = AtomicBool::new(false);
static TRASH_GC_READY: AtomicBool = AtomicBool::new(false);
static TRASH_GC_IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

pub fn trash_gc_ready() -> bool { TRASH_GC_READY.load(Ordering::Acquire) }

pub fn ensure_trash_gc_started() {
    if !sched::is_active() || TRASH_GC_STARTED.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_err() {
        return;
    }
    TRASH_QUEUE.lock().reserve(TRASH_QUEUE_BASE_CAP);
    if sched::spawn_with_config("wt-trash-gc", SpawnConfig::for_role(AgentRole::IdleGc), || {
        TRASH_GC_READY.store(true, Ordering::Release);
        loop {
            TRASH_SEM.down();
            while let Some(item) = {
                let mut q = TRASH_QUEUE.lock();
                let popped = q.pop_front();
                if popped.is_some() {
                    TRASH_GC_IN_FLIGHT.fetch_add(1, Ordering::AcqRel);
                    STAT_TRASH_PENDING.store(q.len(), Ordering::Release);
                }
                popped
            } {
                drop_trash_item_and_count(item);
                TRASH_GC_IN_FLIGHT.fetch_sub(1, Ordering::AcqRel);
                sched::yield_now();
            }
        }
    }).is_err() {
        TRASH_GC_STARTED.store(false, Ordering::Release);
    }
}

fn enqueue_trash(item: TrashItem) {
    ensure_trash_gc_started();
    let overflow = {
        let mut q = TRASH_QUEUE.lock();
        let old = if q.len() >= TRASH_QUEUE_MAX_PENDING { q.pop_front() } else { None };
        q.push_back(item);
        STAT_TRASH_PENDING.store(q.len(), Ordering::Release);
        old
    };
    if let Some(old) = overflow { drop_trash_item_and_count(old); } else { TRASH_SEM.up(); }
}

pub fn gc_drain() {
    loop {
        let popped = {
            let mut q = TRASH_QUEUE.lock();
            let item = q.pop_front();
            STAT_TRASH_PENDING.store(q.len(), Ordering::Release);
            item
        };
        if let Some(item) = popped {
            drop_trash_item_and_count(item);
        } else if TRASH_GC_IN_FLIGHT.load(Ordering::Acquire) > 0 {
            sched::yield_now();
        } else {
            let need_shrink = { let q = TRASH_QUEUE.lock(); q.is_empty() && q.capacity() > TRASH_QUEUE_BASE_CAP };
            if need_shrink {
                let fresh = VecDeque::with_capacity(TRASH_QUEUE_BASE_CAP);
                let old = {
                    let mut q = TRASH_QUEUE.lock();
                    if q.is_empty() && q.capacity() > TRASH_QUEUE_BASE_CAP { core::mem::replace(&mut *q, fresh) } else { fresh }
                };
                drop(old);
            }
            break;
        }
    }
}

struct SlotState {
    generation: u32,
    checkout: Option<Checkout>,
}

struct CheckoutRegistry {
    slots: Vec<SlotState>,
    by_name: BTreeMap<String, u16>,
    next_commit_id: u64,
}

impl CheckoutRegistry {
    const fn new() -> Self {
        Self { slots: Vec::new(), by_name: BTreeMap::new(), next_commit_id: 1 }
    }

    fn ensure_init(&mut self) {
        if self.slots.is_empty() {
            self.slots.reserve(MAX_CHECKOUT_SLOTS + 1);
            for _ in 0..=MAX_CHECKOUT_SLOTS {
                self.slots.push(SlotState { generation: 1, checkout: None });
            }
        }
    }

    fn alloc_slot(&mut self) -> Option<(u16, u32)> {
        self.ensure_init();
        (1..=MAX_CHECKOUT_SLOTS)
            .find(|&idx| self.slots[idx].checkout.is_none())
            .map(|idx| (idx as u16, self.slots[idx].generation))
    }

    fn get_by_id_mut(&mut self, wt_id: u64) -> Result<&mut Checkout, CheckoutError> {
        self.ensure_init();
        let (slot, generation) = decode_wt_id(wt_id);
        let idx = slot as usize;
        if idx == 0 || idx > MAX_CHECKOUT_SLOTS || self.slots[idx].generation != generation {
            return Err(CheckoutError::Stale);
        }
        self.slots[idx].checkout.as_mut().ok_or(CheckoutError::Stale)
    }

    fn get_by_name_mut(&mut self, name: &str) -> Result<&mut Checkout, CheckoutError> {
        self.ensure_init();
        let &slot = self.by_name.get(name).ok_or(CheckoutError::NotFound)?;
        self.slots.get_mut(slot as usize).and_then(|s| s.checkout.as_mut()).ok_or(CheckoutError::NotFound)
    }
}

static REGISTRY: TaskMutex<CheckoutRegistry> = TaskMutex::new(CheckoutRegistry::new());
static MOUNTED_WORKTREE_FS: IrqSpinLock<Option<Arc<WorktreeFs>>> = IrqSpinLock::new(None);

pub fn register_mounted_fs(fs: Arc<WorktreeFs>) {
    *MOUNTED_WORKTREE_FS.lock() = Some(fs);
}

fn mounted_worktree_fs() -> Arc<dyn Filesystem> {
    MOUNTED_WORKTREE_FS
        .lock()
        .as_ref()
        .map_or_else(|| Arc::new(WorktreeFs) as Arc<dyn Filesystem>, |fs| Arc::clone(fs) as Arc<dyn Filesystem>)
}

fn capture_base_sources(base_root: &str) -> Result<BaseCapture, CheckoutError> {
    let norm = vfs::normalize_path(base_root).map_err(|_| CheckoutError::InvalidPath)?;
    if norm == "/" || norm == "/wt" || norm.starts_with("/wt/") || "/wt".starts_with(&alloc::format!("{}/", norm))
        || norm == "/proc" || norm.starts_with("/proc/")
    {
        return Err(CheckoutError::InvalidPath);
    }
    if vfs::stat(&norm).map_err(CheckoutError::from)?.file_type != FileType::Dir {
        return Err(CheckoutError::InvalidPath);
    }

    let mut sources = BTreeMap::new();
    let mut stack = alloc::vec![String::new()];
    let mut visited = 0usize;
    while let Some(rel_dir) = stack.pop() {
        if visited >= 512 { break; }
        let abs_dir = if rel_dir.is_empty() { norm.clone() } else { alloc::format!("{}/{}", norm, rel_dir) };
        let Ok(entries) = vfs::readdir(&abs_dir) else { continue };
        for e in entries {
            if visited >= 512 { break; }
            let child_rel = if rel_dir.is_empty() { e.name.clone() } else { alloc::format!("{}/{}", rel_dir, e.name) };
            if !classify_path(&child_rel).is_source() { continue; }
            visited += 1;
            let child_abs = alloc::format!("{}/{}", norm, child_rel);
            if e.file_type == FileType::Dir {
                stack.push(child_rel);
            } else if e.file_type == FileType::File
                && let Ok(meta) = vfs::stat(&child_abs)
                && let Ok((size, sha256)) = vfs_file_sha256_streaming(&child_abs)
            {
                sources.insert(child_rel, CapturedSourceEntry { base_ino: e.ino, size, mode: meta.mode & 0o7777, sha256 });
            }
        }
    }
    Ok(BaseCapture { base_root: norm, sources })
}

struct ActiveCountGuard(bool);
impl ActiveCountGuard {
    fn enter() -> Self { ACTIVE_CHECKOUT_COUNT.fetch_add(1, Ordering::SeqCst); Self(true) }
    fn disarm(&mut self) { self.0 = false; }
}
impl Drop for ActiveCountGuard {
    fn drop(&mut self) { if self.0 { ACTIVE_CHECKOUT_COUNT.fetch_sub(1, Ordering::SeqCst); } }
}

pub fn create_checkout(name: &str, base_root: &str, owner_account: Option<Arc<SandboxMemAccount>>) -> Result<u64, CheckoutError> {
    create_checkout_owned(name, base_root, owner_account, 0)
}

pub fn create_checkout_owned(
    name: &str, base_root: &str, owner_account: Option<Arc<SandboxMemAccount>>, owner_pid: u32,
) -> Result<u64, CheckoutError> {
    validate_checkout_name(name)?;
    let mut guard = ActiveCountGuard::enter();
    let capture = Arc::new(capture_base_sources(base_root)?);
    let fence_epoch = current_change_epoch();
    let mut reg = REGISTRY.lock();
    reg.ensure_init();
    if reg.by_name.contains_key(name) { return Err(CheckoutError::AlreadyExists); }
    let (slot, generation) = reg.alloc_slot().ok_or(CheckoutError::SlotsFull)?;
    let wt_id = encode_wt_id(slot, generation);
    reg.slots[slot as usize].checkout = Some(Checkout {
        name: String::from(name), slot, generation, wt_id, owner_pid, fence_epoch,
        touched_seq: 1, next_synth_id: 1000, branch_group_id: 0, status: BranchStatus::Active,
        branch_gen: fence_epoch, file_gen_floor: fence_epoch, file_gens: BTreeMap::new(),
        base: capture, history: CommitHistory::new(), dirty: DirtyOverlay::new(),
        ledger: WorkspaceQuotaLedger::new(owner_account), cache_fence_masks: 0, secret_denials: 0,
    });
    reg.by_name.insert(String::from(name), slot);
    guard.disarm();
    STAT_TOTAL_CREATED.fetch_add(1, Ordering::AcqRel);
    Ok(wt_id)
}

pub fn owner_pid(wt_id: u64) -> Result<u32, CheckoutError> { Ok(REGISTRY.lock().get_by_id_mut(wt_id)?.owner_pid) }

pub fn bump_fence_for_checkout_path(wt_id: u64, abs_path: &str) -> Result<u64, CheckoutError> {
    let norm = vfs::normalize_path(abs_path).map_err(|_| CheckoutError::InvalidPath)?;
    if norm == "/wt" || norm.starts_with("/wt/") { return Err(CheckoutError::InvalidPath); }
    let base_root = REGISTRY.lock().get_by_id_mut(wt_id)?.base.base_root.clone();
    if !norm.strip_prefix(base_root.as_str()).is_some_and(|r| r.starts_with('/')) { return Err(CheckoutError::AccessDenied); }
    Ok(bump_norm_host_path(norm))
}

pub fn tighten_quota_and_bind_account(wt_id: u64, account: Arc<SandboxMemAccount>, new_limit: u32) -> Result<u32, CheckoutError> {
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id)?;
    let pages = wt.logical_pages();
    wt.ledger.rebind_and_optionally_tighten(account, pages, Some(new_limit), wt_id)
}

pub fn bind_account(wt_id: u64, account: Arc<SandboxMemAccount>) -> Result<(), CheckoutError> {
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id)?;
    let pages = wt.logical_pages();
    wt.ledger.rebind_and_optionally_tighten(account, pages, None, wt_id).map(|_| ())
}

pub fn commit_checkout(wt_id: u64, trim_oldest: bool) -> Result<CommitLogEntry, CheckoutError> {
    let tick = pit::ticks();
    let (entry, trimmed) = {
        let mut reg = REGISTRY.lock();
        let mut next_cid = reg.next_commit_id;
        let res = {
            let wt = reg.get_by_id_mut(wt_id)?;
            if wt.status == BranchStatus::ConflictLost || wt.status == BranchStatus::Aborted {
                return Err(CheckoutError::Conflict);
            }
            let commit_res = wt.history.commit(&mut next_cid, &mut wt.dirty, tick, wt.branch_gen, trim_oldest);
            wt.reconcile_ledger();
            commit_res?
        };
        reg.next_commit_id = next_cid;
        res
    };
    drop(trimmed);
    STAT_TOTAL_SNAPS.fetch_add(1, Ordering::AcqRel);
    Ok(entry)
}

pub fn snap_checkout(wt_id: u64) -> Result<u64, CheckoutError> { commit_checkout(wt_id, false).map(|e| e.commit_id) }

#[allow(dead_code)]
pub fn rewind_checkout(wt_id: u64, target_commit_id: CommitId) -> Result<u64, CheckoutError> {
    let (next_gen, old_dirty, dropped) = {
        let mut reg = REGISTRY.lock();
        let wt = reg.get_by_id_mut(wt_id)?;
        if wt.status == BranchStatus::ConflictLost || wt.status == BranchStatus::Aborted { return Err(CheckoutError::Conflict); }
        let dropped = wt.history.rewind(target_commit_id)?;
        let old_dirty = core::mem::replace(&mut wt.dirty, DirtyOverlay::new());
        wt.reconcile_ledger();
        wt.touched_seq = wt.touched_seq.saturating_add(1);
        let next_gen = current_change_epoch();
        wt.branch_gen = next_gen;
        wt.file_gen_floor = next_gen;
        wt.file_gens.clear();
        (next_gen, old_dirty, dropped)
    };
    drop(old_dirty);
    drop(dropped);
    STAT_TOTAL_REWINDS.fetch_add(1, Ordering::AcqRel);
    Ok(next_gen)
}

#[allow(dead_code)]
pub fn log_commits(wt_id: u64, max_entries: usize) -> Result<Vec<CommitLogEntry>, CheckoutError> {
    REGISTRY.lock().get_by_id_mut(wt_id)?.history.log_entries(max_entries)
}

pub fn fork_checkout(src_wt_id: u64, new_name: &str, owner_account: Option<Arc<SandboxMemAccount>>) -> Result<u64, CheckoutError> {
    branch_checkout_owned(src_wt_id, new_name, 0, owner_account, 0)
}
#[allow(dead_code)]
pub fn fork_checkout_owned(src_wt_id: u64, new_name: &str, owner_account: Option<Arc<SandboxMemAccount>>, owner_pid: u32) -> Result<u64, CheckoutError> {
    branch_checkout_owned(src_wt_id, new_name, 0, owner_account, owner_pid)
}

pub fn branch_checkout_owned(
    src_wt_id: u64,
    new_name: &str,
    from_commit_id: CommitId,
    owner_account: Option<Arc<SandboxMemAccount>>,
    owner_pid: u32,
) -> Result<u64, CheckoutError> {
    validate_checkout_name(new_name)?;
    let tick = pit::ticks();
    let mut reg = REGISTRY.lock();
    reg.ensure_init();
    if reg.by_name.contains_key(new_name) {
        return Err(CheckoutError::AlreadyExists);
    }
    let (slot, generation) = reg.alloc_slot().ok_or(CheckoutError::SlotsFull)?;

    {
        let src = reg.get_by_id_mut(src_wt_id)?;
        if src.status == BranchStatus::ConflictLost || src.status == BranchStatus::Aborted {
            return Err(CheckoutError::Conflict);
        }
        if from_commit_id == 0 && !src.dirty.is_empty() && src.history.len() >= MAX_COMMITS_PER_BRANCH {
            return Err(CheckoutError::LimitExceeded);
        }
        if from_commit_id == 0
            && src.history.len() == 0
            && let Some(ref acct) = owner_account
            && acct.quota_pages().is_some_and(|q| acct.used_pages().saturating_add(src.dirty.dirty_pages() as u32) > q)
        {
            cap::record_cap_event(
                sched::current_tid_lockfree(), AuditEventKind::MemQuotaDenied, -1, src_wt_id,
                CapRights::EMPTY, CapRights::WRITE, "wt_fork frozen layers quota exceeded",
            );
            return Err(CheckoutError::QuotaExceeded);
        }
    }

    let mut next_cid = reg.next_commit_id;
    let (base, child_history, fence_epoch, src_synth, src_group) = {
        let src = reg.get_by_id_mut(src_wt_id)?;
        if from_commit_id == 0 && !src.dirty.is_empty() {
            let commit_res = src.history.commit(&mut next_cid, &mut src.dirty, tick, src.branch_gen, false);
            src.reconcile_ledger();
            let _ = commit_res?;
            STAT_TOTAL_SNAPS.fetch_add(1, Ordering::AcqRel);
        }
        (Arc::clone(&src.base), src.history.fork_prefix(from_commit_id)?, src.fence_epoch, src.next_synth_id, src.branch_group_id)
    };
    reg.next_commit_id = next_cid;

    let wt_id = encode_wt_id(slot, generation);
    let mut child_ledger = WorkspaceQuotaLedger::new(owner_account);
    child_ledger.try_charge_delta(child_history.unique_cas_pages(), wt_id, "wt_fork frozen layers quota exceeded")?;

    let init_gen = current_change_epoch();
    reg.slots[slot as usize].checkout = Some(Checkout {
        name: String::from(new_name), slot, generation, wt_id, owner_pid, fence_epoch,
        touched_seq: 1, next_synth_id: src_synth, branch_group_id: src_group, status: BranchStatus::Active,
        branch_gen: init_gen, file_gen_floor: init_gen, file_gens: BTreeMap::new(),
        base, history: child_history, dirty: DirtyOverlay::new(), ledger: child_ledger,
        cache_fence_masks: 0, secret_denials: 0,
    });
    reg.by_name.insert(String::from(new_name), slot);
    ACTIVE_CHECKOUT_COUNT.fetch_add(1, Ordering::SeqCst);
    STAT_TOTAL_CREATED.fetch_add(1, Ordering::AcqRel);
    STAT_TOTAL_FORKS.fetch_add(1, Ordering::AcqRel);
    Ok(wt_id)
}

pub fn discard_checkout(wt_id: u64, expected_touched: Option<u64>, sync_free: bool) -> Result<(), CheckoutError> {
    let (trash_item, discard_diff) = {
        let mut reg = REGISTRY.lock();
        reg.ensure_init();
        let (slot, generation) = decode_wt_id(wt_id);
        let idx = slot as usize;
        if idx == 0 || idx > MAX_CHECKOUT_SLOTS || reg.slots[idx].generation != generation {
            return Err(CheckoutError::Stale);
        }
        let st = &mut reg.slots[idx];
        let wt = st.checkout.as_mut().ok_or(CheckoutError::Stale)?;
        if expected_touched.is_some_and(|exp| wt.touched_seq != exp) {
            STAT_CONFLICT_DENIALS.fetch_add(1, Ordering::AcqRel);
            cap::record_cap_event(
                sched::current_tid_lockfree(), AuditEventKind::ConflictDenied, -1, wt_id,
                CapRights::EMPTY, CapRights::WRITE, "wt_discard if_touched mismatch",
            );
            return Err(CheckoutError::Conflict);
        }
        let diff_snap = wt.collect_source_diff_summary(MAX_REVIEWABLE_DIFFS).ok().map(|(s, _)| {
            let (c, m, d) = Checkout::tally_diff_tags(&s);
            (c, m, d, wt.branch_gen)
        });
        let mut removed = st.checkout.take().unwrap();
        st.generation = next_generation(st.generation);
        reg.by_name.remove(&removed.name);
        if reg.by_name.is_empty() {
            reg.by_name.clear();
        }
        ACTIVE_CHECKOUT_COUNT.fetch_sub(1, Ordering::SeqCst);
        let commits = removed.history.take_all();
        (TrashItem { dirty: removed.dirty, commits, base: removed.base, ledger: removed.ledger }, diff_snap)
    };
    if let Some((c, m, d, g)) = discard_diff {
        crate::agent::domain::on_branch_discarded(wt_id, c, m, d, g);
    }
    if sync_free { drop_trash_item_and_count(trash_item); } else { enqueue_trash(trash_item); }
    Ok(())
}

pub fn discard_by_name_prefix(prefix: &str) {
    let ids: Vec<u64> = {
        let mut reg = REGISTRY.lock();
        reg.ensure_init();
        reg.by_name.iter()
            .filter(|(n, _)| n.starts_with(prefix))
            .filter_map(|(_, &slot)| reg.slots.get(slot as usize).and_then(|s| s.checkout.as_ref()).map(|w| w.wt_id))
            .collect()
    };
    for id in ids {
        let _ = discard_checkout(id, None, true);
    }
}

pub fn stat_checkout(wt_id: u64) -> Result<CheckoutStat, CheckoutError> {
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id)?;
    let (summary, _) = wt.collect_source_diff_summary(MAX_REVIEWABLE_DIFFS)?;
    Ok(CheckoutStat {
        wt_id: wt.wt_id, slot: wt.slot as u32, generation: wt.generation, fence_epoch: wt.fence_epoch,
        touched_seq: wt.touched_seq, mem_pages: wt.logical_pages() as u32, snap_count: wt.history.len() as u32,
        source_dirty: summary.len() as u32, cache_fence_masks: wt.cache_fence_masks, secret_denials: wt.secret_denials,
    })
}

pub fn checkout_branch_meta(wt_id: u64) -> Result<(String, String, u64, u64, BranchStatus), CheckoutError> {
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id)?;
    Ok((wt.name.clone(), wt.base.base_root.clone(), wt.branch_group_id, wt.branch_gen, wt.status))
}

pub fn set_branch_group(wt_id: u64, group_id: u64) -> Result<(), CheckoutError> {
    let mut reg = REGISTRY.lock();
    if reg.slots.iter().any(|st| st.checkout.as_ref().is_some_and(|c| c.branch_group_id == group_id && c.status == BranchStatus::Committed)) {
        STAT_CONFLICT_DENIALS.fetch_add(1, Ordering::AcqRel);
        return Err(CheckoutError::Conflict);
    }
    let wt = reg.get_by_id_mut(wt_id)?;
    if wt.status != BranchStatus::Active {
        return Err(CheckoutError::Conflict);
    }
    wt.branch_group_id = group_id;
    Ok(())
}

pub fn effective_file_gen(wt_id: u64, rel_path: &str) -> Result<u64, CheckoutError> {
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id)?;
    if rel_path.is_empty() {
        return Ok(wt.branch_gen);
    }
    let norm = normalize_rel_path(rel_path)?;
    let abs = wt.safe_base_abs_path(&norm)?;
    Ok(wt.file_gens.get(&norm).copied().unwrap_or(0).max(fence::host_path_gen(&abs)).max(wt.file_gen_floor).max(wt.fence_epoch))
}

pub fn write_file_if_gen(wt_id: u64, rel_path: &str, expected_gen: u64, data: &[u8], enforce_secret: bool) -> Result<usize, CheckoutError> {
    let norm = normalize_rel_path(rel_path)?;
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id)?;
    if wt.status == BranchStatus::ConflictLost || wt.status == BranchStatus::Aborted {
        STAT_CONFLICT_DENIALS.fetch_add(1, Ordering::AcqRel);
        return Err(CheckoutError::Conflict);
    }
    let abs = wt.safe_base_abs_path(&norm)?;
    let cur = wt.file_gens.get(&norm).copied().unwrap_or(0).max(fence::host_path_gen(&abs)).max(wt.file_gen_floor).max(wt.fence_epoch);
    if cur != expected_gen {
        STAT_CONFLICT_DENIALS.fetch_add(1, Ordering::AcqRel);
        cap::record_cap_event(
            sched::current_tid_lockfree(), AuditEventKind::ConflictDenied, -1, wt_id,
            CapRights::EMPTY, CapRights::WRITE, "concord write_if_gen stale generation",
        );
        return Err(CheckoutError::Conflict);
    }
    wt.replace_file_atomic(&norm, data, enforce_secret)
}

pub fn diff_counts_and_gen(wt_id: u64) -> Result<(u32, u32, u32, u64), CheckoutError> {
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id)?;
    let (summary, _) = wt.collect_source_diff_summary(MAX_REVIEWABLE_DIFFS)?;
    let (c, m, d) = Checkout::tally_diff_tags(&summary);
    Ok((c, m, d, wt.branch_gen))
}

#[cfg(feature = "qemu-test")]
pub fn debug_ledger_and_logical_pages(wt_id: u64) -> Result<(u32, usize), CheckoutError> {
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id)?;
    Ok((wt.ledger.charged_pages, wt.logical_pages()))
}
