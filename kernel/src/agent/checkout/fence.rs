//! `Change-Time Fence` 传播、53-bit `Slot+Gen` 文件身份编解码与 Checkout 遥测统计。

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use crate::fs::vfs;
use crate::sync::IrqSpinLock;

use super::policy::CheckoutError;
use super::REGISTRY;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub enum IdSpace {
    Base = 0,
    Upper = 1,
    Frozen = 2,
}

/// 编码 53-bit 带代际稳定虚拟 `file_id`：
/// `((slot & 0x7F) << 46) | ((generation & 0x3FFF) << 32) | ((space & 0x3) << 30) | (value & 0x3FFF_FFFF)`。
#[inline]
pub const fn encode_file_id(slot: u16, generation: u32, space: IdSpace, value: u64) -> u64 {
    let s = ((slot as u64) & 0x7F) << 46;
    let g = ((generation as u64) & 0x3FFF) << 32;
    let sp = ((space as u64) & 0x3) << 30;
    let val = value & 0x3FFF_FFFF;
    s | g | sp | val
}

/// 解码 53-bit 稳定虚拟 `file_id` 为 `(slot, generation_14b, space, value)`。
#[inline]
pub const fn decode_file_id(file_id: u64) -> (u16, u32, u8, u64) {
    let slot = ((file_id >> 46) & 0x7F) as u16;
    let generation = ((file_id >> 32) & 0x3FFF) as u32;
    let space = ((file_id >> 30) & 0x3) as u8;
    let value = file_id & 0x3FFF_FFFF;
    (slot, generation, space, value)
}

/// 将 14-bit 代际号递增并跳过 0（`1..=0x3FFF`），确保 `wt_id` 与 53-bit `file_id` 代际完全一致。
#[inline]
pub(super) const fn next_generation(cur: u32) -> u32 {
    let next = cur.wrapping_add(1) & 0x3FFF;
    if next == 0 { 1 } else { next }
}

/// 编码包含槽位与单调代际的防复用句柄 `wt_id = (generation << 16) | slot`。
#[inline]
pub const fn encode_wt_id(slot: u16, generation: u32) -> u64 {
    ((generation as u64) << 16) | (slot as u64)
}

#[inline]
pub const fn decode_wt_id(wt_id: u64) -> (u16, u32) {
    ((wt_id & 0xFFFF) as u16, ((wt_id >> 16) & 0xFFFF_FFFF) as u32)
}


/// 面向 HUD F4、`demo agent` 与 `bench-agent` 的只读遥测快照。
#[derive(Clone, Copy, Debug, Default)]
#[allow(dead_code)]
pub struct CheckoutTelemetry {
    pub active_checkouts: usize,
    pub total_created: u64,
    pub total_snaps: u64,
    pub total_forks: u64,
    pub total_applies: u64,
    pub conflict_denials: u64,
    pub secret_denials: u64,
    pub fence_masks: u64,
    pub mem_tier_pages: usize,
    pub trash_pending: usize,
    pub trash_reclaimed_items: u64,
    pub trash_reclaimed_pages: u64,
    pub change_epoch: u64,
}

/// 单个 Checkout 实例统计摘要（供 `WT_OP_STAT` 导出至用户态）。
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

/// 单调 `Change-Time Fence` 世代时钟（初始 100，保证早于任何 Checkout 打开的基线文件默认 `epoch=0 < fence`）。
pub(super) static CHANGE_EPOCH: AtomicU64 = AtomicU64::new(100);
/// 宿主路径最近变更世代表（仅当宿主修改/创建/删除或显式 `bump` 路径时记录）。
pub(super) static HOST_CHANGE_LOG: IrqSpinLock<BTreeMap<String, u64>> = IrqSpinLock::new(BTreeMap::new());
/// Fail-closed 淘汰水位：每当 `HOST_CHANGE_LOG` 满载淘汰最老记录时单调推进，杜绝被淘汰路径回退到 `0` 静默解除 Fence。
pub(super) static HOST_CHANGE_EVICTED_FLOOR: AtomicU64 = AtomicU64::new(0);
/// 当前是否存在活跃 Checkout（无活跃 Checkout 时 `note_host_path_change` 为 O(1) 零分配快路径）。
pub(super) static ACTIVE_CHECKOUT_COUNT: AtomicUsize = AtomicUsize::new(0);
/// 全局 Memory Tier 当前占用的真实 Buddy 4 KiB 物理页帧数。
pub(super) static MEM_TIER_USED_PAGES: AtomicUsize = AtomicUsize::new(0);

/// Concord 零 SLUB 分配定长 `.bss` 宿主路径单调版本代数表（256 槽，满载淘汰最老槽位并推进 `evicted_floor`）。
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
            slots: [HostGenSlot {
                path_hash: 0,
                epoch: 0,
            }; HOST_GEN_SLOTS],
            evicted_floor: 1,
        }
    }

    fn record(&mut self, hash: u64, epoch: u64) {
        if hash == 0 {
            return;
        }
        let mut empty_idx: Option<usize> = None;
        let mut oldest_idx = 0usize;
        let mut oldest_gen = u64::MAX;
        for (i, s) in self.slots.iter_mut().enumerate() {
            if s.path_hash == hash {
                if epoch > s.epoch {
                    s.epoch = epoch;
                }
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
            self.slots[idx] = HostGenSlot {
                path_hash: hash,
                epoch,
            };
        } else {
            if oldest_gen > self.evicted_floor && oldest_gen != u64::MAX {
                self.evicted_floor = oldest_gen;
            }
            self.slots[oldest_idx] = HostGenSlot {
                path_hash: hash,
                epoch,
            };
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

/// 零堆分配计算已规范化 POSIX 绝对路径的 64-bit FNV-1a 摘要（自动跳过多余 `/` 与 `.`）。
fn hash_abs_path_zero_alloc(path: &str) -> u64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut segs: [&str; 32] = [""; 32];
    let mut depth = 0usize;
    for seg in path.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                depth = depth.saturating_sub(1);
            }
            other => {
                if depth < segs.len() {
                    segs[depth] = other;
                    depth += 1;
                }
            }
        }
    }
    let mut h = OFFSET;
    if depth == 0 {
        h ^= b'/' as u64;
        h = h.wrapping_mul(PRIME);
    } else {
        for s in &segs[..depth] {
            h ^= b'/' as u64;
            h = h.wrapping_mul(PRIME);
            for &b in s.as_bytes() {
                h ^= b as u64;
                h = h.wrapping_mul(PRIME);
            }
        }
    }
    if h == 0 { 1 } else { h }
}

/// 查询指定宿主绝对路径当前的 Concord 单调版本代数（零堆分配，O(1)）。
pub fn host_path_gen(abs_path: &str) -> u64 {
    let h = hash_abs_path_zero_alloc(abs_path);
    HOST_GEN_TABLE.lock().query(h)
}

// 全局原子遥测计数器（供 HUD F4 零锁读取）
pub(super) static STAT_TOTAL_CREATED: AtomicU64 = AtomicU64::new(0);
pub(super) static STAT_TOTAL_SNAPS: AtomicU64 = AtomicU64::new(0);
pub(super) static STAT_TOTAL_FORKS: AtomicU64 = AtomicU64::new(0);
pub(super) static STAT_TOTAL_APPLIES: AtomicU64 = AtomicU64::new(0);
pub(super) static STAT_CONFLICT_DENIALS: AtomicU64 = AtomicU64::new(0);
pub(super) static STAT_SECRET_DENIALS: AtomicU64 = AtomicU64::new(0);
pub(super) static STAT_FENCE_MASKS: AtomicU64 = AtomicU64::new(0);
pub(super) static STAT_TRASH_PENDING: AtomicUsize = AtomicUsize::new(0);
pub(super) static STAT_TRASH_RECLAIMED_ITEMS: AtomicU64 = AtomicU64::new(0);
pub(super) static STAT_TRASH_RECLAIMED_PAGES: AtomicU64 = AtomicU64::new(0);

/// 有界写入 `HOST_CHANGE_LOG`：超过 1024 条时淘汰最老 256 条并推进 fail-closed `HOST_CHANGE_EVICTED_FLOOR`。
fn record_host_change_bounded(norm: String, epoch: u64) {
    let mut log = HOST_CHANGE_LOG.lock();
    if log.len() >= 1024 && !log.contains_key(&norm) {
        let mut oldest: Vec<(u64, String)> = log
            .iter()
            .map(|(k, &v)| (v, k.clone()))
            .collect();
        oldest.sort_by_key(|(v, _)| *v);
        let mut max_evicted = 0u64;
        for (ep, k) in oldest.into_iter().take(256) {
            if ep > max_evicted {
                max_evicted = ep;
            }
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

/// 推进全局 `CHANGE_EPOCH` 并记录宿主路径 `abs_path` 的最新变更世代（供 VFS 写路径、`MAP_SHARED` 可写映射与 `WT_OP_FENCE_BUMP` 调用）。
pub fn note_host_path_change(abs_path: &str) -> u64 {
    if abs_path == "/wt" || abs_path.starts_with("/wt/") {
        return CHANGE_EPOCH.load(Ordering::SeqCst);
    }
    let epoch = CHANGE_EPOCH.fetch_add(1, Ordering::SeqCst) + 1;
    // 无条件零堆分配更新 Concord 宿主路径单调版本代数表（0 SLUB 分配，不影响零泄漏基线）
    let hash = hash_abs_path_zero_alloc(abs_path);
    HOST_GEN_TABLE.lock().record(hash, epoch);
    // 与 create_checkout_owned 的 SeqCst 递增形成严格 Dekker 序，消除首个 Checkout 0->1 栅栏采样竞态
    if ACTIVE_CHECKOUT_COUNT.load(Ordering::SeqCst) > 0
        && let Ok(norm) = vfs::normalize_path(abs_path)
    {
        record_host_change_bounded(norm, epoch);
    }
    epoch
}

/// 强制推进指定宿主路径的变更世代（有界裁剪，供内核自检与授权 `WT_OP_FENCE_BUMP` 调用）。
#[cfg_attr(not(feature = "qemu-test"), allow(dead_code))]
pub fn bump_fence_for_path(abs_path: &str) -> Result<u64, CheckoutError> {
    let norm = vfs::normalize_path(abs_path).map_err(|_| CheckoutError::InvalidPath)?;
    if norm == "/wt" || norm.starts_with("/wt/") {
        return Err(CheckoutError::InvalidPath);
    }
    let epoch = CHANGE_EPOCH.fetch_add(1, Ordering::AcqRel) + 1;
    HOST_GEN_TABLE
        .lock()
        .record(hash_abs_path_zero_alloc(&norm), epoch);
    record_host_change_bounded(norm, epoch);
    Ok(epoch)
}

/// 校验目标路径严格落在指定 Checkout 的 `base_root` 子树内后再推进其 Change-Time Fence（防止跨 Checkout 致盲或全局 `/mnt` 屏蔽）。
pub fn bump_fence_for_checkout_path(wt_id: u64, abs_path: &str) -> Result<u64, CheckoutError> {
    let norm = vfs::normalize_path(abs_path).map_err(|_| CheckoutError::InvalidPath)?;
    if norm == "/wt" || norm.starts_with("/wt/") {
        return Err(CheckoutError::InvalidPath);
    }
    let base_root = {
        let mut reg = REGISTRY.lock();
        let wt = reg.get_by_id_mut(wt_id)?;
        wt.base.base_root.clone()
    };
    let in_base = norm
        .strip_prefix(base_root.as_str())
        .is_some_and(|rest| rest.starts_with('/'));
    if !in_base {
        return Err(CheckoutError::AccessDenied);
    }
    let epoch = CHANGE_EPOCH.fetch_add(1, Ordering::AcqRel) + 1;
    HOST_GEN_TABLE
        .lock()
        .record(hash_abs_path_zero_alloc(&norm), epoch);
    record_host_change_bounded(norm, epoch);
    Ok(epoch)
}

/// 清除指定前缀下的宿主变更记录（用于测试/演练清理完毕后消除 SLUB 残留）。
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
        if let Some(&ep) = log.get(cur)
            && ep > max_ep
        {
            max_ep = ep;
        }
    }
    max_ep
}

/// 返回全局 AI-Native Checkout 引擎实时遥测快照（无阻塞，供 HUD F4 与 `bench-agent` 读取）。
pub fn telemetry() -> CheckoutTelemetry {
    CheckoutTelemetry {
        active_checkouts: ACTIVE_CHECKOUT_COUNT.load(Ordering::Acquire),
        total_created: STAT_TOTAL_CREATED.load(Ordering::Acquire),
        total_snaps: STAT_TOTAL_SNAPS.load(Ordering::Acquire),
        total_forks: STAT_TOTAL_FORKS.load(Ordering::Acquire),
        total_applies: STAT_TOTAL_APPLIES.load(Ordering::Acquire),
        conflict_denials: STAT_CONFLICT_DENIALS.load(Ordering::Acquire),
        secret_denials: STAT_SECRET_DENIALS.load(Ordering::Acquire),
        fence_masks: STAT_FENCE_MASKS.load(Ordering::Acquire),
        mem_tier_pages: MEM_TIER_USED_PAGES.load(Ordering::Acquire),
        trash_pending: STAT_TRASH_PENDING.load(Ordering::Acquire),
        trash_reclaimed_items: STAT_TRASH_RECLAIMED_ITEMS.load(Ordering::Acquire),
        trash_reclaimed_pages: STAT_TRASH_RECLAIMED_PAGES.load(Ordering::Acquire),
        change_epoch: CHANGE_EPOCH.load(Ordering::Acquire),
    }
}

