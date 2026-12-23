//! Layer 2: `Change-Time Fence` 传播、53-bit `Slot+Gen` 文件身份、OCC 宿主代数表与全局遥测。

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use crate::fs::vfs;
use crate::mm::address_space::{MEM_QUOTA_UNLIMITED, SandboxMemAccount, TightenChargeError};
use crate::sched;
use crate::sync::IrqSpinLock;
use crate::user::cap::{self, AuditEventKind, CapRights};

use super::cas::{self, MEM_TIER_USED_PAGES};
use super::policy::CheckoutError;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub enum IdSpace {
    Base = 0,
    Upper = 1,
    Frozen = 2,
}

#[inline]
pub const fn encode_file_id(slot: u16, generation: u32, space: IdSpace, value: u64) -> u64 {
    (((slot as u64) & 0x7F) << 46)
        | (((generation as u64) & 0x3FFF) << 32)
        | (((space as u64) & 0x3) << 30)
        | (value & 0x3FFF_FFFF)
}

#[inline]
pub const fn decode_file_id(file_id: u64) -> (u16, u32, u8, u64) {
    (
        ((file_id >> 46) & 0x7F) as u16,
        ((file_id >> 32) & 0x3FFF) as u32,
        ((file_id >> 30) & 0x3) as u8,
        file_id & 0x3FFF_FFFF,
    )
}

#[inline]
pub(super) const fn next_generation(cur: u32) -> u32 {
    let next = cur.wrapping_add(1) & 0x3FFF;
    if next == 0 { 1 } else { next }
}

#[inline]
pub const fn encode_wt_id(slot: u16, generation: u32) -> u64 {
    ((generation as u64) << 16) | (slot as u64)
}

#[inline]
pub const fn decode_wt_id(wt_id: u64) -> (u16, u32) {
    ((wt_id & 0xFFFF) as u16, ((wt_id >> 16) & 0xFFFF_FFFF) as u32)
}

#[derive(Clone, Copy, Debug, Default)]
#[allow(dead_code)]
pub struct CheckoutTelemetry {
    pub active_checkouts: usize,
    pub total_created: u64,
    pub total_snaps: u64,
    pub total_forks: u64,
    pub total_applies: u64,
    pub total_rewinds: u64,
    pub conflict_denials: u64,
    pub secret_denials: u64,
    pub fence_masks: u64,
    pub mem_tier_pages: usize,
    pub cas_blobs: usize,
    pub cas_pages: usize,
    pub cas_dedup_hits: u64,
    pub cas_dedup_saved_pages: u64,
    pub trash_pending: usize,
    pub trash_reclaimed_items: u64,
    pub trash_reclaimed_pages: u64,
    pub change_epoch: u64,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CheckoutStat {
    pub wt_id: u64,
    pub slot: u32,
    pub generation: u32,
    pub fence_epoch: u64,
    pub touched_seq: u64,
    pub mem_pages: u32,
    pub snap_count: u32,
    pub source_dirty: u32,
    pub cache_fence_masks: u64,
    pub secret_denials: u64,
}

pub(super) static CHANGE_EPOCH: AtomicU64 = AtomicU64::new(100);
pub(super) static HOST_CHANGE_LOG: IrqSpinLock<BTreeMap<String, u64>> = IrqSpinLock::new(BTreeMap::new());
pub(super) static HOST_CHANGE_EVICTED_FLOOR: AtomicU64 = AtomicU64::new(0);
pub(super) static ACTIVE_CHECKOUT_COUNT: AtomicUsize = AtomicUsize::new(0);

const HOST_GEN_SLOTS: usize = 256;

#[derive(Clone, Copy)]
struct HostGenSlot {
    path_hash: u64,
    epoch: u64,
}

struct HostGenTable {
    slots: [HostGenSlot; HOST_GEN_SLOTS],
    evicted_floor: u64,
}

impl HostGenTable {
    const fn new() -> Self {
        Self {
            slots: [HostGenSlot { path_hash: 0, epoch: 0 }; HOST_GEN_SLOTS],
            evicted_floor: 1,
        }
    }

    fn record(&mut self, hash: u64, epoch: u64) {
        if hash == 0 {
            return;
        }
        let (mut empty_idx, mut oldest_idx, mut oldest_gen) = (None, 0usize, u64::MAX);
        for (i, s) in self.slots.iter_mut().enumerate() {
            if s.path_hash == hash {
                s.epoch = s.epoch.max(epoch);
                return;
            }
            if s.path_hash == 0 {
                if empty_idx.is_none() {
                    empty_idx = Some(i);
                }
            } else if s.epoch < oldest_gen {
                oldest_gen = s.epoch;
                oldest_idx = i;
            }
        }
        if let Some(idx) = empty_idx {
            self.slots[idx] = HostGenSlot { path_hash: hash, epoch };
        } else {
            if oldest_gen > self.evicted_floor && oldest_gen != u64::MAX {
                self.evicted_floor = oldest_gen;
            }
            self.slots[oldest_idx] = HostGenSlot { path_hash: hash, epoch };
        }
    }

    fn query(&self, hash: u64) -> u64 {
        for s in &self.slots {
            if s.path_hash == hash && s.epoch != 0 {
                return s.epoch.max(self.evicted_floor);
            }
        }
        self.evicted_floor
    }
}

static HOST_GEN_TABLE: IrqSpinLock<HostGenTable> = IrqSpinLock::new(HostGenTable::new());

fn hash_abs_path_zero_alloc(path: &str) -> u64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut segs: [&str; 32] = [""; 32];
    let mut depth = 0usize;
    for seg in path.split('/') {
        match seg {
            "" | "." => continue,
            ".." => depth = depth.saturating_sub(1),
            other if depth < segs.len() => {
                segs[depth] = other;
                depth += 1;
            }
            _ => {}
        }
    }
    let mut h = OFFSET;
    if depth == 0 {
        h = (h ^ (b'/' as u64)).wrapping_mul(PRIME);
    } else {
        for s in &segs[..depth] {
            h = (h ^ (b'/' as u64)).wrapping_mul(PRIME);
            for &b in s.as_bytes() {
                h = (h ^ (b as u64)).wrapping_mul(PRIME);
            }
        }
    }
    if h == 0 { 1 } else { h }
}

pub fn host_path_gen(abs_path: &str) -> u64 {
    HOST_GEN_TABLE.lock().query(hash_abs_path_zero_alloc(abs_path))
}

pub(super) static STAT_TOTAL_CREATED: AtomicU64 = AtomicU64::new(0);
pub(super) static STAT_TOTAL_SNAPS: AtomicU64 = AtomicU64::new(0);
pub(super) static STAT_TOTAL_FORKS: AtomicU64 = AtomicU64::new(0);
pub(super) static STAT_TOTAL_APPLIES: AtomicU64 = AtomicU64::new(0);
pub(super) static STAT_TOTAL_REWINDS: AtomicU64 = AtomicU64::new(0);
pub(super) static STAT_CONFLICT_DENIALS: AtomicU64 = AtomicU64::new(0);
pub(super) static STAT_SECRET_DENIALS: AtomicU64 = AtomicU64::new(0);
pub(super) static STAT_FENCE_MASKS: AtomicU64 = AtomicU64::new(0);
pub(super) static STAT_TRASH_PENDING: AtomicUsize = AtomicUsize::new(0);
pub(super) static STAT_TRASH_RECLAIMED_ITEMS: AtomicU64 = AtomicU64::new(0);
pub(super) static STAT_TRASH_RECLAIMED_PAGES: AtomicU64 = AtomicU64::new(0);
pub(super) static NEXT_WRITE_LEASE_GEN: AtomicU64 = AtomicU64::new(1);

pub(super) fn record_host_change_bounded(norm: String, epoch: u64) {
    let mut log = HOST_CHANGE_LOG.lock();
    if log.len() >= 1024 && !log.contains_key(&norm) {
        let mut oldest: Vec<(u64, String)> = log.iter().map(|(k, &v)| (v, k.clone())).collect();
        oldest.sort_by_key(|(v, _)| *v);
        let mut max_evicted = 0u64;
        for (ep, k) in oldest.into_iter().take(256) {
            max_evicted = max_evicted.max(ep);
            log.remove(&k);
        }
        if max_evicted > 0 {
            HOST_CHANGE_EVICTED_FLOOR.fetch_max(max_evicted, Ordering::AcqRel);
        }
    }
    log.insert(norm, epoch);
}

#[inline]
pub(super) fn current_change_epoch() -> u64 {
    CHANGE_EPOCH.fetch_add(1, Ordering::SeqCst) + 1
}

pub(super) fn bump_norm_host_path(norm: String) -> u64 {
    let epoch = CHANGE_EPOCH.fetch_add(1, Ordering::AcqRel) + 1;
    HOST_GEN_TABLE.lock().record(hash_abs_path_zero_alloc(&norm), epoch);
    record_host_change_bounded(norm, epoch);
    epoch
}

pub fn note_host_path_change(abs_path: &str) -> u64 {
    if abs_path == "/wt" || abs_path.starts_with("/wt/") {
        return CHANGE_EPOCH.load(Ordering::SeqCst);
    }
    let epoch = CHANGE_EPOCH.fetch_add(1, Ordering::SeqCst) + 1;
    HOST_GEN_TABLE.lock().record(hash_abs_path_zero_alloc(abs_path), epoch);
    if ACTIVE_CHECKOUT_COUNT.load(Ordering::SeqCst) > 0
        && let Ok(norm) = vfs::normalize_path(abs_path)
    {
        record_host_change_bounded(norm, epoch);
    }
    epoch
}

#[cfg_attr(not(feature = "qemu-test"), allow(dead_code))]
pub fn bump_fence_for_path(abs_path: &str) -> Result<u64, CheckoutError> {
    let norm = vfs::normalize_path(abs_path).map_err(|_| CheckoutError::InvalidPath)?;
    if norm == "/wt" || norm.starts_with("/wt/") {
        return Err(CheckoutError::InvalidPath);
    }
    Ok(bump_norm_host_path(norm))
}

pub fn clear_host_change_log_prefix(prefix: &str) {
    let Ok(norm) = vfs::normalize_path(prefix) else {
        return;
    };
    let mut log = HOST_CHANGE_LOG.lock();
    log.retain(|k, _| k != &norm && !k.starts_with(&alloc::format!("{}/", norm)));
    if log.is_empty() {
        log.clear();
    }
}

#[inline]
pub(super) fn host_path_epoch(abs_path: &str) -> u64 {
    let floor = HOST_CHANGE_EVICTED_FLOOR.load(Ordering::Acquire);
    let log = HOST_CHANGE_LOG.lock();
    let mut max_ep = log.get(abs_path).copied().unwrap_or(0).max(floor);
    let mut cur = abs_path;
    while let Some(slash) = cur.rfind('/') {
        if slash == 0 {
            break;
        }
        cur = &cur[..slash];
        if let Some(&ep) = log.get(cur) {
            max_ep = max_ep.max(ep);
        }
    }
    max_ep
}

pub fn telemetry() -> CheckoutTelemetry {
    CheckoutTelemetry {
        active_checkouts: ACTIVE_CHECKOUT_COUNT.load(Ordering::Acquire),
        total_created: STAT_TOTAL_CREATED.load(Ordering::Acquire),
        total_snaps: STAT_TOTAL_SNAPS.load(Ordering::Acquire),
        total_forks: STAT_TOTAL_FORKS.load(Ordering::Acquire),
        total_applies: STAT_TOTAL_APPLIES.load(Ordering::Acquire),
        total_rewinds: STAT_TOTAL_REWINDS.load(Ordering::Acquire),
        conflict_denials: STAT_CONFLICT_DENIALS.load(Ordering::Acquire),
        secret_denials: STAT_SECRET_DENIALS.load(Ordering::Acquire),
        fence_masks: STAT_FENCE_MASKS.load(Ordering::Acquire),
        mem_tier_pages: MEM_TIER_USED_PAGES.load(Ordering::Acquire),
        cas_blobs: cas::active_blob_count(),
        cas_pages: cas::active_blob_pages(),
        cas_dedup_hits: cas::dedup_hits(),
        cas_dedup_saved_pages: cas::dedup_saved_pages(),
        trash_pending: STAT_TRASH_PENDING.load(Ordering::Acquire),
        trash_reclaimed_items: STAT_TRASH_RECLAIMED_ITEMS.load(Ordering::Acquire),
        trash_reclaimed_pages: STAT_TRASH_RECLAIMED_PAGES.load(Ordering::Acquire),
        change_epoch: CHANGE_EPOCH.load(Ordering::Acquire),
    }
}

/// 工作区唯一配额账本：始终维护 `charged_pages == wt.logical_pages()`，并在 `Drop` 时精确归还至 0。
pub(super) struct WorkspaceQuotaLedger {
    pub(super) account: Option<Arc<SandboxMemAccount>>,
    pub(super) charged_pages: u32,
}

impl WorkspaceQuotaLedger {
    pub(super) const fn empty() -> Self {
        Self { account: None, charged_pages: 0 }
    }

    pub(super) fn new(account: Option<Arc<SandboxMemAccount>>) -> Self {
        Self { account, charged_pages: 0 }
    }

    fn audit_denied(wt_id: u64, reason: &'static str) {
        cap::record_cap_event(
            sched::current_tid_lockfree(), AuditEventKind::MemQuotaDenied,
            -1, wt_id, CapRights::EMPTY, CapRights::WRITE, reason,
        );
    }

    pub(super) fn try_charge_delta(&mut self, delta: usize, wt_id: u64, reason: &'static str) -> Result<(), CheckoutError> {
        if delta == 0 { return Ok(()); }
        let add = u32::try_from(delta).map_err(|_| {
            Self::audit_denied(wt_id, reason);
            CheckoutError::QuotaExceeded
        })?;
        let next = self.charged_pages.checked_add(add).ok_or_else(|| {
            Self::audit_denied(wt_id, reason);
            CheckoutError::QuotaExceeded
        })?;
        if (next as usize) > super::policy::MEM_TIER_MAX_PAGES {
            Self::audit_denied(wt_id, reason);
            return Err(CheckoutError::QuotaExceeded);
        }
        if let Some(ref acc) = self.account && acc.try_charge_wt(add).is_err() {
            Self::audit_denied(wt_id, reason);
            return Err(CheckoutError::QuotaExceeded);
        }
        self.charged_pages = next;
        Ok(())
    }

    pub(super) fn release_delta(&mut self, delta: usize) {
        let sub = u32::try_from(delta).unwrap_or(u32::MAX).min(self.charged_pages);
        if sub > 0 {
            if let Some(ref acc) = self.account { acc.release_wt(sub); }
            self.charged_pages -= sub;
        }
    }

    pub(super) fn reconcile(&mut self, actual_logical_pages: usize) {
        let actual = u32::try_from(actual_logical_pages).unwrap_or(u32::MAX);
        if self.charged_pages > actual {
            let diff = self.charged_pages - actual;
            if let Some(ref acc) = self.account { acc.release_wt(diff); }
            self.charged_pages = actual;
        }
    }

    pub(super) fn rebind_and_optionally_tighten(
        &mut self,
        new_account: Arc<SandboxMemAccount>,
        actual_logical_pages: usize,
        tighten_limit: Option<u32>,
        wt_id: u64,
    ) -> Result<u32, CheckoutError> {
        let effective_limit = tighten_limit.or_else(|| new_account.quota_pages());
        if let Some(ref old_acc) = self.account
            && !Arc::ptr_eq(old_acc, &new_account)
            && let Some(old_q) = old_acc.quota_pages()
            && effective_limit.is_none_or(|new_q| new_q > old_q)
        {
            return Err(CheckoutError::AccessDenied);
        }
        let desired = u32::try_from(actual_logical_pages).unwrap_or(u32::MAX);
        let same = self.account.as_ref().is_some_and(|old| Arc::ptr_eq(old, &new_account));

        // 共同父级净额转移：若旧账本即新账本的父 Session，或两者共享同一父 Session，
        // 则 `covered = min(old_charged, desired)` 已在父级扣过费，仅需在子账本层平移记账，绝不双倍扣费父级。
        let old_is_parent = !same
            && self
                .account
                .as_ref()
                .is_some_and(|old| new_account.parent().is_some_and(|p| Arc::ptr_eq(p, old)));
        let shared_parent = !same
            && !old_is_parent
            && self.account.as_ref().is_some_and(|old| {
                old.parent().is_some_and(|op| {
                    new_account.parent().is_some_and(|np| Arc::ptr_eq(op, np))
                })
            });

        if (old_is_parent || shared_parent) && tighten_limit.is_none() {
            let covered = self.charged_pages.min(desired);
            let extra = desired.saturating_sub(self.charged_pages);
            let excess = self.charged_pages.saturating_sub(desired);
            if covered > 0 && new_account.try_charge_wt_self_only(covered).is_err() {
                Self::audit_denied(wt_id, "wt_bind_account child quota exceeded");
                return Err(CheckoutError::QuotaExceeded);
            }
            if extra > 0 && new_account.try_charge_wt(extra).is_err() {
                if covered > 0 {
                    new_account.release_wt_self_only(covered);
                }
                Self::audit_denied(wt_id, "wt_bind_account net quota exceeded");
                return Err(CheckoutError::QuotaExceeded);
            }
            if let Some(ref old_acc) = self.account {
                if shared_parent {
                    old_acc.release_wt_self_only(self.charged_pages);
                    if excess > 0 && let Some(p) = old_acc.parent() {
                        p.release_wt(excess);
                    }
                } else if excess > 0 {
                    old_acc.release_wt(excess);
                }
            }
            let final_limit = new_account.quota_pages().unwrap_or(MEM_QUOTA_UNLIMITED);
            self.account = Some(new_account);
            self.charged_pages = desired;
            return Ok(final_limit);
        }

        let net = if same { desired.saturating_sub(self.charged_pages) } else { desired };

        let final_limit = if let Some(limit) = tighten_limit {
            match new_account.try_tighten_quota_with_wt_charge(limit, net) {
                Ok(q) => q,
                Err(TightenChargeError::InvalidOrLoosening) => return Err(CheckoutError::AccessDenied),
                Err(TightenChargeError::QuotaExceeded) => {
                    Self::audit_denied(wt_id, "set_mem_quota bound wt exceeds limit");
                    return Err(CheckoutError::QuotaExceeded);
                }
            }
        } else {
            if net > 0 && new_account.try_charge_wt(net).is_err() {
                Self::audit_denied(wt_id, "wt_bind_account quota exceeded");
                return Err(CheckoutError::QuotaExceeded);
            }
            new_account.quota_pages().unwrap_or(MEM_QUOTA_UNLIMITED)
        };

        if same {
            if self.charged_pages > desired { new_account.release_wt(self.charged_pages - desired); }
        } else {
            if self.charged_pages > 0 && let Some(ref old_acc) = self.account {
                old_acc.release_wt(self.charged_pages);
            }
            self.account = Some(new_account);
        }
        self.charged_pages = desired;
        Ok(final_limit)
    }

    /// 事务化改绑工作空间账本，成功时返回改绑前的原账本句柄（供域创建失败逆序回滚）。
    pub(super) fn bind_transactional(
        &mut self,
        new_account: Arc<SandboxMemAccount>,
        actual_logical_pages: usize,
        wt_id: u64,
    ) -> Result<Option<Arc<SandboxMemAccount>>, CheckoutError> {
        let prev = self.account.clone();
        self.rebind_and_optionally_tighten(new_account, actual_logical_pages, None, wt_id)?;
        Ok(prev)
    }

    /// 将工作空间账本从 `expected_current` 安全归还至 `target_account`（用于域创建失败逆序回滚或域关闭后归属转回父 Session）。
    ///
    /// 若 `target_account` 为 `expected_current` 的父 `Session`，仅在子账本层扣减 `charged_pages` 而不扣父级，
    /// 保留的工作空间存量页继续由父 `Session` 承接，直至显式 `discard` 时退回。
    pub(super) fn restore_or_transfer_from(
        &mut self,
        expected_current: &Arc<SandboxMemAccount>,
        target_account: Option<Arc<SandboxMemAccount>>,
        actual_logical_pages: usize,
    ) {
        if !self
            .account
            .as_ref()
            .is_some_and(|cur| Arc::ptr_eq(cur, expected_current))
        {
            return;
        }
        let Some(old_acc) = self.account.take() else {
            return;
        };
        let old_charged = self.charged_pages;
        let desired = u32::try_from(actual_logical_pages).unwrap_or(u32::MAX);

        match target_account {
            None => {
                if old_charged > 0 {
                    old_acc.release_wt(old_charged);
                }
                self.charged_pages = 0;
                self.account = None;
            }
            Some(target) if Arc::ptr_eq(&old_acc, &target) => {
                self.account = Some(old_acc);
                self.reconcile(actual_logical_pages);
            }
            Some(target)
                if old_acc
                    .parent()
                    .is_some_and(|p| Arc::ptr_eq(p, &target)) =>
            {
                // 子 ToolCall -> 父 Session：父级已承担 old_charged，仅清退子层并按需对齐净差；
                // 若扩容时父级配额已满，严禁把未扣成功的差额写入 self.charged_pages 防止后续释放逃逸。
                let final_charged = if desired > old_charged {
                    if target.try_charge_wt(desired - old_charged).is_ok() {
                        desired
                    } else {
                        old_charged
                    }
                } else {
                    if old_charged > desired {
                        target.release_wt(old_charged - desired);
                    }
                    desired
                };
                if old_charged > 0 {
                    old_acc.release_wt_self_only(old_charged);
                }
                self.account = Some(target);
                self.charged_pages = final_charged;
            }
            Some(target) => {
                // 非父子转移：优先向目标账本扣费成功后再释放旧账本；若因共享祖先限额导致先扣失败，
                // 释放旧账本后再重试一次；若目标账本仍已满，严格记 charged_pages = 0 杜绝欠扣逃逸。
                let final_charged = if desired == 0 {
                    if old_charged > 0 {
                        old_acc.release_wt(old_charged);
                    }
                    0
                } else if target.try_charge_wt(desired).is_ok() {
                    if old_charged > 0 {
                        old_acc.release_wt(old_charged);
                    }
                    desired
                } else {
                    if old_charged > 0 {
                        old_acc.release_wt(old_charged);
                    }
                    if target.try_charge_wt(desired).is_ok() {
                        desired
                    } else {
                        0
                    }
                };
                self.account = Some(target);
                self.charged_pages = final_charged;
            }
        }
    }

    pub(super) fn release_and_clear(&mut self) {
        if self.charged_pages > 0 && let Some(ref acc) = self.account {
            acc.release_wt(self.charged_pages);
        }
        self.charged_pages = 0;
        self.account = None;
    }
}

impl Drop for WorkspaceQuotaLedger {
    fn drop(&mut self) {
        self.release_and_clear();
    }
}
