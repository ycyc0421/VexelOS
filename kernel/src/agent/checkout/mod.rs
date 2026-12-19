//! VexelOS M7 内核原生 AI-Native Checkout 隔离引擎（`/wt`）。
//!
//! 架构理念启发自 `stencil-hq/ovnfs` 的路径分类、Change-Time Fence、稳定文件身份、Memory Tier、
//! $O(1)$ 不可变层冻结与异步低优 `trash` 回收哲学，全部代码 100% 由本仓原生 Rust `no_std` 实现，
//! 并在内核层彻底突破用户态 FUSE/NFS 守护进程局限——将文件系统隔离与进程 Capsicum 能力模式、
//! 统一沙箱硬内存配额（`SandboxMemAccount`）及 EEVDF `IDLE_GC` 调度器强制合一：
//!
//! 1. **四类路径语义策略引擎（[`PathClass`]）**：
//!    - `Source`：源码主树（CoW 隔离、纯标量 FNV-1a + Castagnoli CRC32C 确定性指纹、`diff`、`snap`/`fork`、三路冲突合并 `apply`）；
//!    - `Cache`：`target/`、`build/`、`cache/`、`node_modules/`、`*.o` 等，零拷贝原位共享，经 **Change-Time Fence** 隔离宿主更新；
//!    - `Local`（含 `Secret` 规则：`.env`、`.env.*`、`*.key`、`*.pem`、`credentials*`、`id_ed25519` 等）：
//!      写时 Copy-Up 到本 Checkout Upper、永不进入 `diff`/`apply`/快照；且在 `cap_mode` 沙箱内由内核强制拒读并写入 `F4` `AUDIT_RING`；
//!    - `Hidden`（`.venv/`、`.tox/`、`.DS_Store`、`._*` 等）：在 Checkout 视图中彻底隐身（`ENOENT`）；
//! 2. **单调时钟 `Change-Time Fence`**：创建 Checkout 瞬间记录 `fence_epoch`，原位透传读取 `change_epoch < fence_epoch`
//!    的基线 `Cache` 文件；宿主更新任意缓存产物推进 `change_epoch >= fence_epoch` 后，旧 Checkout 自动屏蔽（`ENOENT`）；
//! 3. **稳定文件身份（`Slot + Generation + Identity`）+ Whiteout + $O(1)$ 目录逻辑重定向（Redirect）**；
//! 4. **Buddy 页帧承载的有界 `Memory Tier`**（直接记入所属沙箱 `SandboxMemAccount` 硬配额并打 `PG_ZERO_ON_FREE` 敏感清零标记）；
//! 5. **$O(1)$ `snap`/`fork` + 三路哈希冲突检测 `apply`（冲突返回 `ECONFLICT`，无冲突经 `ext4` JBD2 WAL 原子落盘）+ 乐观并发 `discard(if_touched)` + `IDLE_GC` 异步 `trash` 回收**。


mod fence;
mod mem_tier;
mod merge;
mod overlay;
mod policy;
mod vfs_adapter;

#[allow(unused_imports)]
pub use fence::{
    CheckoutStat, CheckoutTelemetry, IdSpace, bump_fence_for_checkout_path, bump_fence_for_path,
    clear_host_change_log_prefix, decode_file_id, decode_wt_id, encode_file_id, encode_wt_id,
    host_path_gen, note_host_path_change, telemetry,
};
pub use mem_tier::{ensure_trash_gc_started, gc_drain, trash_gc_ready};
pub use merge::{
    apply_checkout, apply_checkout_checked, compute_diff_summary_by_id, diff_checkout,
    lock_apply_gate,
};
#[allow(unused_imports)]
pub use policy::{
    CheckoutError, MAX_CHECKOUT_SLOTS, MAX_FROZEN_LAYERS, MAX_REVIEWABLE_DIFFS,
    MEM_TIER_MAX_PAGES, PathClass, classify_path, normalize_rel_path, normalize_rel_path_allow_root,
};
#[cfg(feature = "qemu-test")]
pub use vfs_adapter::debug_verify_worktree_auth;
#[allow(unused_imports)]
pub use vfs_adapter::{
    OpenedCheckoutFile, WorktreeFs, find_id_by_name, find_id_by_name_and_owner,
    list_formatted_in_checkout, list_in_checkout, name_for_id, open_file_by_id,
    readdir_bounded_by_id, rename_in_checkout, unlink_in_checkout, verify_id_and_owner,
};

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::fs::vfs::{self, FileType, Filesystem};
use crate::mm::address_space::SandboxMemAccount;
use crate::sched;
use crate::sync::{IrqSpinLock, TaskMutex};
use crate::user::cap::{self, AuditEventKind, CapRights};

use fence::{
    ACTIVE_CHECKOUT_COUNT, STAT_CONFLICT_DENIALS, STAT_TOTAL_CREATED, STAT_TOTAL_FORKS,
    STAT_TRASH_RECLAIMED_ITEMS, STAT_TRASH_RECLAIMED_PAGES, current_change_epoch, next_generation,
};
use mem_tier::{
    BaseCapture, CapturedSourceEntry, FrozenLayer, LayerEntry, SharedFrozenCharge, TrashItem,
    UpperLayer, enqueue_trash, vfs_file_fingerprint_streaming,
};
use policy::validate_checkout_name;

/// Checkout 分支生命周期状态（支撑 `First-Commit-Wins` 并发探索裁决）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BranchStatus {
    Active,
    Committed,
    ConflictLost,
    Aborted,
}

/// 单个活跃 Checkout 实例。
pub(super) struct Checkout {
    name: String,
    slot: u16,
    generation: u32,
    wt_id: u64,
    owner_pid: u32,
    fence_epoch: u64,
    touched_seq: u64,
    next_synth_id: u64,
    branch_group_id: u64,
    status: BranchStatus,
    branch_gen: u64,
    file_gen_floor: u64,
    file_gens: BTreeMap<String, u64>,
    base: Arc<BaseCapture>,
    frozen_layers: Vec<Arc<FrozenLayer>>,
    upper: UpperLayer,
    owner_account: Option<Arc<SandboxMemAccount>>,
    shared_frozen_charge: SharedFrozenCharge,
    cache_fence_masks: u64,
    secret_denials: u64,
}

/// 单次 `apply_checkout` 可在内存中保留的 before-image 与自覆盖重定向快照字节总上限（4 MiB，4 KiB 分块可失败分配）。

// ============================================================================

struct SlotState {
    generation: u32,
    checkout: Option<Checkout>,
}

struct CheckoutRegistry {
    slots: Vec<SlotState>,
    by_name: BTreeMap<String, u16>,
    next_snap_id: u64,
}

impl CheckoutRegistry {
    const fn new() -> Self {
        Self {
            slots: Vec::new(),
            by_name: BTreeMap::new(),
            next_snap_id: 1,
        }
    }

    fn ensure_init(&mut self) {
        if self.slots.is_empty() {
            self.slots.reserve(MAX_CHECKOUT_SLOTS + 1);
            for _ in 0..=MAX_CHECKOUT_SLOTS {
                self.slots.push(SlotState {
                    generation: 1,
                    checkout: None,
                });
            }
        }
    }

    fn alloc_slot(&mut self) -> Option<(u16, u32)> {
        self.ensure_init();
        for idx in 1..=MAX_CHECKOUT_SLOTS {
            if self.slots[idx].checkout.is_none() {
                let generation = self.slots[idx].generation;
                return Some((idx as u16, generation));
            }
        }
        None
    }

    fn get_by_id_mut(&mut self, wt_id: u64) -> Result<&mut Checkout, CheckoutError> {
        self.ensure_init();
        let (slot, generation) = decode_wt_id(wt_id);
        let idx = slot as usize;
        if idx == 0 || idx > MAX_CHECKOUT_SLOTS {
            return Err(CheckoutError::Stale);
        }
        let st = &mut self.slots[idx];
        if st.generation != generation {
            return Err(CheckoutError::Stale);
        }
        st.checkout.as_mut().ok_or(CheckoutError::Stale)
    }

    fn get_by_name_mut(&mut self, name: &str) -> Result<&mut Checkout, CheckoutError> {
        self.ensure_init();
        let &slot = self.by_name.get(name).ok_or(CheckoutError::NotFound)?;
        let idx = slot as usize;
        self.slots
            .get_mut(idx)
            .and_then(|s| s.checkout.as_mut())
            .ok_or(CheckoutError::NotFound)
    }
}


static REGISTRY: TaskMutex<CheckoutRegistry> = TaskMutex::new(CheckoutRegistry::new());
static MOUNTED_WORKTREE_FS: IrqSpinLock<Option<Arc<WorktreeFs>>> = IrqSpinLock::new(None);


/// 注册挂载于 `/wt` 的 [`WorktreeFs`] 单例，供 [`open_file_by_id`] 零分配复用。
pub fn register_mounted_fs(fs: Arc<WorktreeFs>) {
    *MOUNTED_WORKTREE_FS.lock() = Some(fs);
}

fn mounted_worktree_fs() -> Arc<dyn Filesystem> {
    if let Some(ref fs) = *MOUNTED_WORKTREE_FS.lock() {
        Arc::clone(fs) as Arc<dyn Filesystem>
    } else {
        Arc::new(WorktreeFs) as Arc<dyn Filesystem>
    }
}


/// 捕获基线目录中的 `Source` 类常规文件指纹（跳过 `Cache`、`Local`、`Hidden` 目录，确保 `Cache` 零扫描零拷贝！）。
fn capture_base_sources(base_root: &str) -> Result<BaseCapture, CheckoutError> {
    let norm = vfs::normalize_path(base_root).map_err(|_| CheckoutError::InvalidPath)?;
    if norm == "/"
        || norm == "/wt"
        || norm.starts_with("/wt/")
        || "/wt".starts_with(&alloc::format!("{}/", norm))
        || norm == "/proc"
        || norm.starts_with("/proc/")
    {
        // 严禁以 `/`、`/wt` 祖先目录或虚拟文件系统作为基线（彻底杜绝同线程重入 `REGISTRY.lock()` 死锁 Panic）
        return Err(CheckoutError::InvalidPath);
    }
    let meta = vfs::stat(&norm).map_err(CheckoutError::from)?;
    if meta.file_type != FileType::Dir {
        return Err(CheckoutError::InvalidPath);
    }

    let mut sources = BTreeMap::new();
    let mut stack: Vec<String> = Vec::new();
    stack.push(String::new());

    // 有界目录遍历（最多捕获 512 项 `Source` 条目，严格跳过 Cache/Local/Hidden 子树且不消耗配额！）
    let mut visited = 0usize;
    while let Some(rel_dir) = stack.pop() {
        if visited >= 512 {
            break;
        }
        let abs_dir = if rel_dir.is_empty() {
            norm.clone()
        } else if norm == "/" {
            alloc::format!("/{}", rel_dir)
        } else {
            alloc::format!("{}/{}", norm, rel_dir)
        };
        let Ok(entries) = vfs::readdir(&abs_dir) else {
            continue;
        };
        for e in entries {
            if visited >= 512 {
                break;
            }
            let child_rel = if rel_dir.is_empty() {
                e.name.clone()
            } else {
                alloc::format!("{}/{}", rel_dir, e.name)
            };
            let class = classify_path(&child_rel);
            // 关键优化：Cache / Local / Hidden 目录与文件彻底跳过，零扫描、零读取、零拷贝、不占用 512 上限！
            if !class.is_source() {
                continue;
            }
            visited += 1;
            let child_abs = if norm == "/" {
                alloc::format!("/{}", child_rel)
            } else {
                alloc::format!("{}/{}", norm, child_rel)
            };
            match e.file_type {
                FileType::Dir => {
                    stack.push(child_rel);
                }
                FileType::File => {
                    if let Ok(meta) = vfs::stat(&child_abs)
                        && let Ok((size, fnv64, crc)) = vfs_file_fingerprint_streaming(&child_abs)
                    {
                        let mode = meta.mode & 0o7777;
                        sources.insert(
                            child_rel,
                            CapturedSourceEntry {
                                base_ino: e.ino,
                                size,
                                mode,
                                fnv64,
                                crc32c: crc,
                            },
                        );
                    }
                }
                _ => {}
            }
        }
    }

    Ok(BaseCapture {
        base_root: norm,
        sources,
    })
}

/// 在指定基线目录（`/mnt/ext4/...`、`/mnt/btrfs/...` 等）上创建一个新 Checkout，返回句柄 `wt_id`。
pub fn create_checkout(
    name: &str,
    base_root: &str,
    owner_account: Option<Arc<SandboxMemAccount>>,
) -> Result<u64, CheckoutError> {
    create_checkout_owned(name, base_root, owner_account, 0)
}

struct ActiveCheckoutCountGuard {
    armed: bool,
}

impl ActiveCheckoutCountGuard {
    #[inline]
    fn enter() -> Self {
        ACTIVE_CHECKOUT_COUNT.fetch_add(1, Ordering::SeqCst);
        Self { armed: true }
    }

    #[inline]
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ActiveCheckoutCountGuard {
    fn drop(&mut self) {
        if self.armed {
            ACTIVE_CHECKOUT_COUNT.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// 带属主 PID 的 Checkout 创建入口（供 Ring 3 `SYS_WT_CREATE` 绑定创建者血缘）。
pub fn create_checkout_owned(
    name: &str,
    base_root: &str,
    owner_account: Option<Arc<SandboxMemAccount>>,
    owner_pid: u32,
) -> Result<u64, CheckoutError> {
    validate_checkout_name(name)?;
    // 严格先以 SeqCst 递增 ACTIVE_CHECKOUT_COUNT 再采样 fence_epoch，闭合首个 Checkout 0->1 栅栏丢失窗口
    let mut active_guard = ActiveCheckoutCountGuard::enter();
    let capture = Arc::new(capture_base_sources(base_root)?);
    let fence_epoch = current_change_epoch();

    let mut reg = REGISTRY.lock();
    reg.ensure_init();
    if reg.by_name.contains_key(name) {
        return Err(CheckoutError::AlreadyExists);
    }
    let (slot, generation) = reg.alloc_slot().ok_or(CheckoutError::SlotsFull)?;
    let wt_id = encode_wt_id(slot, generation);

    let wt = Checkout {
        name: String::from(name),
        slot,
        generation,
        wt_id,
        owner_pid,
        fence_epoch,
        touched_seq: 1,
        next_synth_id: 1000,
        branch_group_id: 0,
        status: BranchStatus::Active,
        branch_gen: fence_epoch,
        file_gen_floor: fence_epoch,
        file_gens: BTreeMap::new(),
        base: capture,
        frozen_layers: Vec::new(),
        upper: UpperLayer::new(),
        owner_account,
        shared_frozen_charge: SharedFrozenCharge::empty(),
        cache_fence_masks: 0,
        secret_denials: 0,
    };

    reg.slots[slot as usize].checkout = Some(wt);
    reg.by_name.insert(String::from(name), slot);
    active_guard.disarm();
    STAT_TOTAL_CREATED.fetch_add(1, Ordering::AcqRel);
    Ok(wt_id)
}

/// 查询指定活跃 Checkout 的创建者 PID（已销毁或失效返回 `CheckoutError::Stale`）。
pub fn owner_pid(wt_id: u64) -> Result<u32, CheckoutError> {
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id)?;
    Ok(wt.owner_pid)
}

/// 在单次 `REGISTRY.lock()` 临界区内原子完成 Checkout 配额账本迁移（可选同步单调收紧 `account` 配额上限）：
/// 1. 严禁将已绑定到更严格有限配额账本的 Checkout 重绑到更宽松或无配额账本（返回 `AccessDenied`）；
/// 2. 统计 `upper.entries` 与全部 `frozen_layers`（独占层与共享层）中尚未记在 `account` 名下的额外页数；
/// 3. 原子校验并预扣额外页数（若指定 `tighten_limit` 则同步原子收紧配额，任意失败完整回滚，绝不遗留半提交状态）；
/// 4. 不可失败地迁移 `upper.entries`、独占 `frozen_layers`、`shared_frozen_charge` 与 `wt.owner_account`。
fn bind_account_locked(
    wt: &mut Checkout,
    wt_id: u64,
    account: Arc<SandboxMemAccount>,
    tighten_limit: Option<u32>,
) -> Result<u32, CheckoutError> {
    let effective_limit = tighten_limit.or_else(|| account.quota_pages());

    // 单调收紧保护：禁止用无配额或更宽松配额的账本覆写已绑定有限配额的 Checkout
    if let Some(ref old_acc) = wt.owner_account
        && !Arc::ptr_eq(old_acc, &account)
        && let Some(old_q) = old_acc.quota_pages()
    {
        match effective_limit {
            None => return Err(CheckoutError::AccessDenied),
            Some(new_q) if new_q > old_q => return Err(CheckoutError::AccessDenied),
            _ => {}
        }
    }

    // 1. 统计 upper.entries 中尚未记在 `account` 名下的全部既有物理页数
    let mut upper_pages: usize = 0;
    for entry in wt.upper.entries.values() {
        if let LayerEntry::File(mf) = entry {
            let already_same = mf
                .account
                .as_ref()
                .is_some_and(|old| Arc::ptr_eq(old, &account));
            if !already_same {
                upper_pages = upper_pages.saturating_add(mf.page_count());
            }
        }
    }

    // 2. 统计 frozen_layers 中尚未记在 `account` 名下的既有物理页数，并锁定本轮各层是否独占
    //    （持有 REGISTRY.lock() 期间独占层强引用数不可能增长，保证阶段 1 与阶段 2 严格一致）
    let mut layer_exclusive: Vec<bool> = Vec::new();
    layer_exclusive
        .try_reserve_exact(wt.frozen_layers.len())
        .map_err(|_| CheckoutError::QuotaExceeded)?;
    let mut excl_frozen_pages: usize = 0;
    let mut shared_frozen_pages: usize = 0;
    for layer in wt.frozen_layers.iter_mut() {
        let is_excl = Arc::get_mut(layer).is_some();
        layer_exclusive.push(is_excl);
        let mut layer_unbilled: usize = 0;
        for entry in layer.entries.values() {
            if let LayerEntry::File(mf) = entry {
                let already_same = mf
                    .account
                    .as_ref()
                    .is_some_and(|old| Arc::ptr_eq(old, &account));
                if !already_same {
                    layer_unbilled = layer_unbilled.saturating_add(mf.page_count());
                }
            }
        }
        if is_excl {
            excl_frozen_pages = excl_frozen_pages.saturating_add(layer_unbilled);
        } else {
            shared_frozen_pages = shared_frozen_pages.saturating_add(layer_unbilled);
        }
    }

    let desired_total = upper_pages
        .saturating_add(excl_frozen_pages)
        .saturating_add(shared_frozen_pages);
    let old_shared_same = wt
        .shared_frozen_charge
        .account
        .as_ref()
        .is_some_and(|old| Arc::ptr_eq(old, &account));
    let old_shared_pages = wt.shared_frozen_charge.pages as usize;
    let net_charge = if old_shared_same {
        desired_total.saturating_sub(old_shared_pages)
    } else {
        desired_total
    };

    // 3. 单点提交：原子校验/收紧配额并预扣净增 Memory Tier 页数（失败时对 account 与 wt 均零副作用）
    let charge_u32 = u32::try_from(net_charge).unwrap_or(u32::MAX);
    let final_limit = if let Some(new_limit) = tighten_limit {
        match account.try_tighten_quota_with_wt_charge(new_limit, charge_u32) {
            Ok(q) => q,
            Err(crate::mm::address_space::TightenChargeError::InvalidOrLoosening) => {
                return Err(CheckoutError::AccessDenied);
            }
            Err(crate::mm::address_space::TightenChargeError::QuotaExceeded) => {
                let pid = sched::current_tid_lockfree();
                cap::record_cap_event(
                    pid,
                    AuditEventKind::MemQuotaDenied,
                    -1,
                    wt_id,
                    CapRights::EMPTY,
                    CapRights::WRITE,
                    "set_mem_quota bound wt exceeds limit",
                );
                return Err(CheckoutError::QuotaExceeded);
            }
        }
    } else {
        if net_charge > 0 && account.try_charge_wt(charge_u32).is_err() {
            let pid = sched::current_tid_lockfree();
            cap::record_cap_event(
                pid,
                AuditEventKind::MemQuotaDenied,
                -1,
                wt_id,
                CapRights::EMPTY,
                CapRights::WRITE,
                "wt_bind_account quota exceeded",
            );
            return Err(CheckoutError::QuotaExceeded);
        }
        account
            .quota_pages()
            .unwrap_or(crate::mm::address_space::MEM_QUOTA_UNLIMITED)
    };

    // 4. 原子扣费/收紧成功后，逐文件迁移 upper.entries 归属
    for entry in wt.upper.entries.values_mut() {
        if let LayerEntry::File(mf) = entry {
            let already_same = mf
                .account
                .as_ref()
                .is_some_and(|old| Arc::ptr_eq(old, &account));
            if !already_same {
                let p = mf.page_count() as u32;
                if p > 0
                    && let Some(ref old_acc) = mf.account
                {
                    old_acc.release_wt(p);
                }
                mf.account = Some(Arc::clone(&account));
            }
        }
    }

    // 5. 迁移独占 frozen_layers 内部 MemTierFile 归属；跨 fork() 共享层由 shared_frozen_charge 精准追踪
    for (layer, is_excl) in wt.frozen_layers.iter_mut().zip(layer_exclusive.into_iter()) {
        if !is_excl {
            continue;
        }
        if let Some(layer_mut) = Arc::get_mut(layer) {
            for entry in layer_mut.entries.values_mut() {
                if let LayerEntry::File(mf) = entry {
                    let already_same = mf
                        .account
                        .as_ref()
                        .is_some_and(|old| Arc::ptr_eq(old, &account));
                    if !already_same {
                        let p = mf.page_count() as u32;
                        if p > 0
                            && let Some(ref old_acc) = mf.account
                        {
                            old_acc.release_wt(p);
                        }
                        mf.account = Some(Arc::clone(&account));
                    }
                }
            }
        }
    }

    // 6. 更新共享层配额守卫（同账本重绑归还多扣差额，跨账本重绑释放旧账本记账）
    let new_shared_u32 = u32::try_from(shared_frozen_pages).unwrap_or(u32::MAX);
    if old_shared_same {
        if old_shared_pages > desired_total {
            account.release_wt((old_shared_pages - desired_total) as u32);
        }
        if new_shared_u32 > 0 {
            wt.shared_frozen_charge
                .replace_without_release(Some(Arc::clone(&account)), new_shared_u32);
        } else {
            wt.shared_frozen_charge.replace_without_release(None, 0);
        }
    } else {
        wt.shared_frozen_charge.release_and_clear();
        if new_shared_u32 > 0 {
            wt.shared_frozen_charge
                .replace_without_release(Some(Arc::clone(&account)), new_shared_u32);
        }
    }

    wt.owner_account = Some(account);
    Ok(final_limit)
}

/// 单锁原子事务：在单次 `REGISTRY.lock()` 临界区内校验、将 `account` 配额单调收紧至 `new_limit_pages`、
/// 并同步迁移指定 Checkout 的全部既有 Memory Tier 页记账（彻底消除 `SET_MEM_QUOTA` 与 `bind_account` 间的 TOCTOU）。
pub fn tighten_quota_and_bind_account(
    wt_id: u64,
    account: Arc<SandboxMemAccount>,
    new_limit_pages: u32,
) -> Result<u32, CheckoutError> {
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id)?;
    bind_account_locked(wt, wt_id, account, Some(new_limit_pages))
}

/// 将指定 Checkout 绑定到调用方沙箱的统一内存配额账本，并原子迁移 `upper.entries` 与全部 `frozen_layers` 中
/// 既有 `MemTierFile` 配额记账。若新账本配额不足以承接既有页数，直接拒绝绑定并返回 `CheckoutError::QuotaExceeded`；
/// 严禁将已绑定到更严格有限配额账本的 Checkout 重绑到更宽松或无配额账本（防兄弟进程解绑逃逸）。
pub fn bind_account(wt_id: u64, account: Arc<SandboxMemAccount>) -> Result<(), CheckoutError> {
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id)?;
    let _ = bind_account_locked(wt, wt_id, account, None)?;
    Ok(())
}

/// $O(1)$ 冻结指定 Checkout 当前可写 Upper 为不可变快照层，返回 `snap_id`。
pub fn snap_checkout(wt_id: u64) -> Result<u64, CheckoutError> {
    let mut reg = REGISTRY.lock();
    let mut next_snap = reg.next_snap_id;
    let snap_id = {
        let wt = reg.get_by_id_mut(wt_id)?;
        wt.snap(&mut next_snap)?
    };
    reg.next_snap_id = next_snap;
    Ok(snap_id)
}

/// $O(1)$ 基于指定 Checkout 派生第二个独立 Checkout（零字节拷贝共享不可变层与基线捕获）。
pub fn fork_checkout(
    src_wt_id: u64,
    new_name: &str,
    owner_account: Option<Arc<SandboxMemAccount>>,
) -> Result<u64, CheckoutError> {
    fork_checkout_owned(src_wt_id, new_name, owner_account, 0)
}

/// 带属主 PID 的 Checkout 派生入口（供 Ring 3 `WT_OP_FORK` 绑定派生者血缘）。
pub fn fork_checkout_owned(
    src_wt_id: u64,
    new_name: &str,
    owner_account: Option<Arc<SandboxMemAccount>>,
    owner_pid: u32,
) -> Result<u64, CheckoutError> {
    validate_checkout_name(new_name)?;
    let mut reg = REGISTRY.lock();
    reg.ensure_init();
    if reg.by_name.contains_key(new_name) {
        return Err(CheckoutError::AlreadyExists);
    }
    let (slot, generation) = reg.alloc_slot().ok_or(CheckoutError::SlotsFull)?;

    // 在冻结/修改源 Checkout 之前，先计算继承的 Upper + FrozenLayers 中尚未计入 `owner_account` 的 Memory Tier 页数并原子预扣
    let mut shared_frozen_charge = SharedFrozenCharge::empty();
    if let Some(ref acct) = owner_account {
        let src = reg.get_by_id_mut(src_wt_id)?;
        let mut unbilled_pages: usize = 0;
        for entry in src.upper.entries.values() {
            if let LayerEntry::File(mf) = entry {
                let same = mf.account.as_ref().is_some_and(|old| Arc::ptr_eq(old, acct));
                if !same {
                    unbilled_pages = unbilled_pages.saturating_add(mf.page_count());
                }
            }
        }
        for layer in &src.frozen_layers {
            for entry in layer.entries.values() {
                if let LayerEntry::File(mf) = entry {
                    let same = mf.account.as_ref().is_some_and(|old| Arc::ptr_eq(old, acct));
                    if !same {
                        unbilled_pages = unbilled_pages.saturating_add(mf.page_count());
                    }
                }
            }
        }
        if unbilled_pages > 0 {
            let charge_u32 = u32::try_from(unbilled_pages).unwrap_or(u32::MAX);
            if acct.try_charge_wt(charge_u32).is_err() {
                let pid = sched::current_tid_lockfree();
                cap::record_cap_event(
                    pid,
                    AuditEventKind::MemQuotaDenied,
                    -1,
                    src_wt_id,
                    CapRights::EMPTY,
                    CapRights::WRITE,
                    "wt_fork frozen layers quota exceeded",
                );
                return Err(CheckoutError::QuotaExceeded);
            }
            shared_frozen_charge.replace_without_release(Some(Arc::clone(acct)), charge_u32);
        }
    }

    // 先将源 Checkout 的非空 Upper 在 O(1) 内冻结为不可变层（严格执行 MAX_FROZEN_LAYERS 硬上限）
    let mut next_snap = reg.next_snap_id;
    let (base, frozen_layers, fence_epoch, src_next_synth_id, src_group_id) = {
        let src = reg.get_by_id_mut(src_wt_id)?;
        if src.status == BranchStatus::ConflictLost || src.status == BranchStatus::Aborted {
            return Err(CheckoutError::Conflict);
        }
        if !src.upper.is_empty() {
            src.snap(&mut next_snap)?;
        }
        let mut cloned_layers = Vec::new();
        cloned_layers
            .try_reserve(src.frozen_layers.len())
            .map_err(|_| CheckoutError::QuotaExceeded)?;
        for layer in &src.frozen_layers {
            cloned_layers.push(Arc::clone(layer));
        }
        (
            Arc::clone(&src.base),
            cloned_layers,
            src.fence_epoch,
            src.next_synth_id,
            src.branch_group_id,
        )
    };
    reg.next_snap_id = next_snap;

    let wt_id = encode_wt_id(slot, generation);
    let init_gen = current_change_epoch();
    let child = Checkout {
        name: String::from(new_name),
        slot,
        generation,
        wt_id,
        owner_pid,
        fence_epoch,
        touched_seq: 1,
        next_synth_id: src_next_synth_id,
        branch_group_id: src_group_id,
        status: BranchStatus::Active,
        branch_gen: init_gen,
        file_gen_floor: init_gen,
        file_gens: BTreeMap::new(),
        base,
        frozen_layers,
        upper: UpperLayer::new(),
        owner_account,
        shared_frozen_charge,
        cache_fence_masks: 0,
        secret_denials: 0,
    };

    reg.slots[slot as usize].checkout = Some(child);
    reg.by_name.insert(String::from(new_name), slot);
    ACTIVE_CHECKOUT_COUNT.fetch_add(1, Ordering::SeqCst);
    STAT_TOTAL_CREATED.fetch_add(1, Ordering::AcqRel);
    STAT_TOTAL_FORKS.fetch_add(1, Ordering::AcqRel);
    Ok(wt_id)
}


/// 销毁指定 Checkout：
/// - 校验 `slot + generation`（已销毁或复用槽位返回 `CheckoutError::Stale`）；
/// - 若 `expected_touched` 为 `Some(seq)`，校验 `wt.touched_seq == seq`（不符则拒删返回 `CheckoutError::Conflict`，消除 TOCTOU）；
/// - 将 Upper 与引用层在 $O(1)$ 内移入 `TRASH_QUEUE` 交由 `IDLE_GC` 异步释放（或按 `sync_free` 立即同步释放，供 B3 对照）。
pub fn discard_checkout(
    wt_id: u64,
    expected_touched: Option<u64>,
    sync_free: bool,
) -> Result<(), CheckoutError> {
    let (trash_item, discard_diff) = {
        let mut reg = REGISTRY.lock();
        reg.ensure_init();
        let (slot, generation) = decode_wt_id(wt_id);
        let idx = slot as usize;
        if idx == 0 || idx > MAX_CHECKOUT_SLOTS {
            return Err(CheckoutError::Stale);
        }
        let st = &mut reg.slots[idx];
        if st.generation != generation {
            return Err(CheckoutError::Stale);
        }
        let Some(wt) = st.checkout.as_mut() else {
            return Err(CheckoutError::Stale);
        };
        if let Some(exp) = expected_touched
            && wt.touched_seq != exp
        {
            STAT_CONFLICT_DENIALS.fetch_add(1, Ordering::AcqRel);
            let pid = sched::current_tid_lockfree();
            cap::record_cap_event(
                pid,
                AuditEventKind::ConflictDenied,
                -1,
                wt_id,
                CapRights::EMPTY,
                CapRights::WRITE,
                "wt_discard if_touched mismatch",
            );
            return Err(CheckoutError::Conflict);
        }

        // [P1-4] 在销毁槽位前汇总真实变更统计与 branch_gen，释锁后冻结到绑定 AgentDomain
        let diff_snap = wt
            .collect_source_diff_summary(MAX_REVIEWABLE_DIFFS)
            .ok()
            .map(|(summary, _)| {
                let mut created = 0u32;
                let mut modified = 0u32;
                let mut deleted = 0u32;
                for (tag, _) in summary {
                    match tag {
                        'A' => created = created.saturating_add(1),
                        'M' => modified = modified.saturating_add(1),
                        'D' => deleted = deleted.saturating_add(1),
                        _ => {}
                    }
                }
                (created, modified, deleted, wt.branch_gen)
            });

        let removed = st.checkout.take().unwrap();
        st.generation = next_generation(st.generation);
        reg.by_name.remove(&removed.name);
        if reg.by_name.is_empty() {
            reg.by_name.clear();
        }
        ACTIVE_CHECKOUT_COUNT.fetch_sub(1, Ordering::SeqCst);

        (
            TrashItem {
                upper: removed.upper,
                frozen_layers: removed.frozen_layers,
                base: removed.base,
                shared_frozen_charge: removed.shared_frozen_charge,
            },
            diff_snap,
        )
    };

    if let Some((created, modified, deleted, branch_gen)) = discard_diff {
        crate::agent::domain::on_branch_discarded(
            wt_id,
            created,
            modified,
            deleted,
            branch_gen,
        );
    }

    if sync_free {
        let pages = trash_item.reclaimable_pages();
        drop(trash_item);
        STAT_TRASH_RECLAIMED_ITEMS.fetch_add(1, Ordering::AcqRel);
        STAT_TRASH_RECLAIMED_PAGES.fetch_add(pages as u64, Ordering::AcqRel);
    } else {
        enqueue_trash(trash_item);
    }
    Ok(())
}

/// 销毁所有名称以 `prefix` 开头的活跃 Checkout 槽位（供演示/测试早退确定性清理残留槽位）。
pub fn discard_by_name_prefix(prefix: &str) {
    let ids: Vec<u64> = {
        let mut reg = REGISTRY.lock();
        reg.ensure_init();
        let mut out = Vec::new();
        for (name, &slot) in reg.by_name.iter() {
            if name.starts_with(prefix)
                && let Some(wt) = reg.slots.get(slot as usize).and_then(|s| s.checkout.as_ref())
            {
                out.push(wt.wt_id);
            }
        }
        out
    };
    for id in ids {
        let _ = discard_checkout(id, None, true);
    }
}

/// 查询指定 Checkout 的统计与元数据（用于 `WT_OP_STAT`，采用零拷贝流式哈希计算 `source_dirty`）。
pub fn stat_checkout(wt_id: u64) -> Result<CheckoutStat, CheckoutError> {
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id)?;
    let (summary, _truncated) = wt.collect_source_diff_summary(MAX_REVIEWABLE_DIFFS)?;
    let source_dirty = summary.len() as u32;
    Ok(CheckoutStat {
        wt_id: wt.wt_id,
        slot: wt.slot as u32,
        generation: wt.generation,
        fence_epoch: wt.fence_epoch,
        touched_seq: wt.touched_seq,
        mem_pages: wt.mem_pages() as u32,
        snap_count: wt.frozen_layers.len() as u32,
        source_dirty,
        cache_fence_masks: wt.cache_fence_masks,
        secret_denials: wt.secret_denials,
    })
}

/// 查询 Checkout 分支元数据 `(name, base_root, branch_group_id, branch_gen, status)`。
pub fn checkout_branch_meta(
    wt_id: u64,
) -> Result<(String, String, u64, u64, BranchStatus), CheckoutError> {
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id)?;
    Ok((
        wt.name.clone(),
        wt.base.base_root.clone(),
        wt.branch_group_id,
        wt.branch_gen,
        wt.status,
    ))
}

/// 将指定活跃 Checkout 关联至并发探索兄弟组 `branch_group_id`（`First-Commit-Wins`）。
/// 若同组已存在 `BranchStatus::Committed` 胜出分支，则确定性返回 `CheckoutError::Conflict`。
pub fn set_branch_group(wt_id: u64, group_id: u64) -> Result<(), CheckoutError> {
    let mut reg = REGISTRY.lock();
    let has_winner = reg.slots.iter().any(|st| {
        st.checkout
            .as_ref()
            .is_some_and(|c| c.branch_group_id == group_id && c.status == BranchStatus::Committed)
    });
    if has_winner {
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

/// 查询 Checkout 或其内部单个相对路径的 Concord 当前有效单调版本代数。
pub fn effective_file_gen(wt_id: u64, rel_path: &str) -> Result<u64, CheckoutError> {
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id)?;
    if rel_path.is_empty() {
        return Ok(wt.branch_gen);
    }
    let norm = normalize_rel_path(rel_path)?;
    let local_gen = wt.file_gens.get(&norm).copied().unwrap_or(0);
    let abs = wt.safe_base_abs_path(&norm)?;
    let host_gen = fence::host_path_gen(&abs);
    Ok(local_gen
        .max(host_gen)
        .max(wt.file_gen_floor)
        .max(wt.fence_epoch))
}

/// 在单次 `REGISTRY.lock()` 临界区内原子执行 Concord 条件写入（`current_gen == expected_gen` 时覆写，否则返回 `Conflict` 且零修改）；
/// 采用先构造并填满新 `MemTierFile` 后原子替换策略，确保配额超限时绝不预先截断清空原文件。
pub fn write_file_if_gen(
    wt_id: u64,
    rel_path: &str,
    expected_gen: u64,
    data: &[u8],
    enforce_secret: bool,
) -> Result<usize, CheckoutError> {
    let norm = normalize_rel_path(rel_path)?;
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id)?;
    if wt.status == BranchStatus::ConflictLost || wt.status == BranchStatus::Aborted {
        STAT_CONFLICT_DENIALS.fetch_add(1, Ordering::AcqRel);
        return Err(CheckoutError::Conflict);
    }
    let local_gen = wt.file_gens.get(&norm).copied().unwrap_or(0);
    let abs = wt.safe_base_abs_path(&norm)?;
    let cur_gen = local_gen
        .max(fence::host_path_gen(&abs))
        .max(wt.file_gen_floor)
        .max(wt.fence_epoch);
    if cur_gen != expected_gen {
        STAT_CONFLICT_DENIALS.fetch_add(1, Ordering::AcqRel);
        let pid = sched::current_tid_lockfree();
        cap::record_cap_event(
            pid,
            AuditEventKind::ConflictDenied,
            -1,
            wt_id,
            CapRights::EMPTY,
            CapRights::WRITE,
            "concord write_if_gen stale generation",
        );
        return Err(CheckoutError::Conflict);
    }
    wt.replace_file_atomic(&norm, data, enforce_secret)
}

/// 统计指定 Checkout 当前真实的 `(files_created, files_modified, files_deleted, branch_gen)`，供 `ExecutionReceipt` 回执汇总。
pub fn diff_counts_and_gen(wt_id: u64) -> Result<(u32, u32, u32, u64), CheckoutError> {
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id)?;
    let (summary, _) = wt.collect_source_diff_summary(MAX_REVIEWABLE_DIFFS)?;
    let mut created = 0u32;
    let mut modified = 0u32;
    let mut deleted = 0u32;
    for (tag, _) in summary {
        match tag {
            'A' => created = created.saturating_add(1),
            'M' => modified = modified.saturating_add(1),
            'D' => deleted = deleted.saturating_add(1),
            _ => {}
        }
    }
    Ok((created, modified, deleted, wt.branch_gen))
}

