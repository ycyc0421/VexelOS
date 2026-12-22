//! Layer 1: 不可变扁平 [`Manifest`]、单层目录重定向函数复合与时间线 [`CommitHistory`]。
//!
//! 严格仅依赖 Layer 0（`cas`, `policy`）。彻底消除 64 层 Delta 线性爬栈。

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use super::cas::{BlobHash, CasBlobRef, Sha256, WriteBuffer, put_write_buffer};
use super::policy::{CheckoutError, MAX_COMMITS_PER_BRANCH};

/// 历史唯一 blob 页数全量 `BTreeSet` 扫描原子计数器（稳态写入期间启用缓存时应恒为 0 增量）。
static HISTORY_FULL_SCAN_COUNT: AtomicU64 = AtomicU64::new(0);
/// 历史唯一 blob 页数缓存 A/B 开关（默认开启 `true`；关闭时每次回退至慢速全量重扫以便 Exp B 对照）。
static HISTORY_PAGE_CACHE_ENABLED: AtomicBool = AtomicBool::new(true);

/// 读取累计历史唯一页数全量扫描次数。
#[inline]
pub fn history_full_scan_count() -> u64 {
    HISTORY_FULL_SCAN_COUNT.load(Ordering::Acquire)
}

/// 重置历史唯一页数全量扫描计数（供基准/自检分段计数）。
#[inline]
pub fn reset_history_full_scan_count() {
    HISTORY_FULL_SCAN_COUNT.store(0, Ordering::Release);
}

/// 查询历史唯一页数缓存是否启用。
#[inline]
pub fn history_page_cache_enabled() -> bool {
    HISTORY_PAGE_CACHE_ENABLED.load(Ordering::Acquire)
}

/// 切换历史唯一页数缓存 A/B 开关。
#[inline]
pub fn set_history_page_cache_enabled(enabled: bool) {
    HISTORY_PAGE_CACHE_ENABLED.store(enabled, Ordering::Release);
}

pub type CommitId = u64;

#[derive(Clone, Debug)]
pub(super) enum TreeEntry {
    File { blob: CasBlobRef, mode: u16, stable_ino: u64 },
    Dir { mode: u16, stable_ino: u64, opaque: bool },
    Whiteout,
}

pub(super) enum DirtyEntry {
    File { buf: WriteBuffer, mode: u16, stable_ino: u64 },
    Dir { mode: u16, stable_ino: u64, opaque: bool },
    Whiteout,
}

/// 统一阻断语义判定（消除 `DirtyEntry` 与 `TreeEntry` 重复阻断代码）。
pub(super) trait LayerBlocker {
    fn blocks_lower(&self, path_len: usize, min_opaque_len: usize) -> bool;
}

impl LayerBlocker for TreeEntry {
    #[inline]
    fn blocks_lower(&self, path_len: usize, min_opaque_len: usize) -> bool {
        match self {
            Self::Whiteout | Self::File { .. } => true,
            Self::Dir { opaque: true, .. } => path_len >= min_opaque_len,
            Self::Dir { opaque: false, .. } => false,
        }
    }
}

impl LayerBlocker for DirtyEntry {
    #[inline]
    fn blocks_lower(&self, path_len: usize, min_opaque_len: usize) -> bool {
        match self {
            Self::Whiteout | Self::File { .. } => true,
            Self::Dir { opaque: true, .. } => path_len >= min_opaque_len,
            Self::Dir { opaque: false, .. } => false,
        }
    }
}

impl DirtyEntry {
    #[inline]
    pub(super) fn page_count(&self) -> usize {
        match self {
            Self::File { buf, .. } => buf.page_count(),
            Self::Dir { .. } | Self::Whiteout => 0,
        }
    }
}

pub(super) struct DirtyOverlay {
    pub(super) entries: BTreeMap<String, DirtyEntry>,
    pub(super) redirects: BTreeMap<String, String>,
}

impl DirtyOverlay {
    pub(super) fn new() -> Self {
        Self { entries: BTreeMap::new(), redirects: BTreeMap::new() }
    }
    #[inline] pub(super) fn is_empty(&self) -> bool { self.entries.is_empty() && self.redirects.is_empty() }
    #[inline] pub(super) fn dirty_pages(&self) -> usize { self.entries.values().map(DirtyEntry::page_count).sum() }
    #[inline] pub(super) fn touched_entry_count(&self) -> u32 { (self.entries.len() + self.redirects.len()) as u32 }
}

pub(super) fn find_longest_redirect<'a>(rel: &str, redirects: &'a BTreeMap<String, String>) -> Option<(&'a str, &'a str)> {
    let mut best: Option<(&str, &str)> = None;
    for (new_dir, old_dir) in redirects.iter() {
        let matched = rel == new_dir.as_str()
            || rel.strip_prefix(new_dir.as_str()).is_some_and(|rest| rest.starts_with('/'));
        if matched && best.is_none_or(|(prev, _)| new_dir.len() > prev.len()) {
            best = Some((new_dir.as_str(), old_dir.as_str()));
        }
    }
    best
}

#[inline]
pub(super) fn rewrite_with_redirect(rel: &str, new_dir: &str, old_dir: &str) -> String {
    if rel == new_dir {
        String::from(old_dir)
    } else {
        alloc::format!("{}{}", old_dir, &rel[new_dir.len()..])
    }
}

pub(super) fn apply_redirects(rel: &str, redirects: &BTreeMap<String, String>) -> String {
    match find_longest_redirect(rel, redirects) {
        Some((n, o)) => rewrite_with_redirect(rel, n, o),
        None => String::from(rel),
    }
}

pub(super) fn is_blocked_by_ancestor<T: LayerBlocker>(
    entries: &BTreeMap<String, T>,
    path: &str,
    redir_new_dir: Option<&str>,
) -> bool {
    let min_opaque_len = redir_new_dir.map_or(0, str::len);
    let mut cur = path;
    while let Some(idx) = cur.rfind('/') {
        cur = &cur[..idx];
        if entries.get(cur).is_some_and(|e| e.blocks_lower(cur.len(), min_opaque_len)) {
            return true;
        }
    }
    false
}

pub(super) fn is_dir_blocked_in_layer<T: LayerBlocker>(
    entries: &BTreeMap<String, T>,
    dir_rel: &str,
    redir_new_dir: Option<&str>,
) -> bool {
    let min_opaque_len = redir_new_dir.map_or(0, str::len);
    if !dir_rel.is_empty()
        && entries.get(dir_rel).is_some_and(|e| e.blocks_lower(dir_rel.len(), min_opaque_len))
    {
        return true;
    }
    is_blocked_by_ancestor(entries, dir_rel, redir_new_dir)
}

#[derive(Clone)]
pub(super) struct Manifest {
    pub(super) entries: BTreeMap<String, TreeEntry>,
    pub(super) redirects: BTreeMap<String, String>,
}

impl Manifest {
    pub(super) fn compute_hash(&self) -> BlobHash {
        let mut h = Sha256::new();
        h.update(b"WORKSPACE-MANIFEST-V1\0");
        for (k, v) in &self.entries {
            h.update(&(k.len() as u32).to_le_bytes());
            h.update(k.as_bytes());
            match v {
                TreeEntry::File { blob, mode, .. } => {
                    h.update(&[b'F']);
                    h.update(&mode.to_le_bytes());
                    h.update(&(blob.size() as u64).to_le_bytes());
                    h.update(blob.hash().as_bytes());
                }
                TreeEntry::Dir { mode, opaque, .. } => {
                    h.update(&[b'D', u8::from(*opaque)]);
                    h.update(&mode.to_le_bytes());
                }
                TreeEntry::Whiteout => h.update(&[b'W']),
            }
        }
        h.update(b"REDIRECTS\0");
        for (k, v) in &self.redirects {
            h.update(&(k.len() as u32).to_le_bytes());
            h.update(k.as_bytes());
            h.update(&(v.len() as u32).to_le_bytes());
            h.update(v.as_bytes());
        }
        h.finalize()
    }

    pub(super) fn unique_blob_pages(&self) -> u32 {
        let mut seen: BTreeSet<BlobHash> = BTreeSet::new();
        let mut pages = 0usize;
        for entry in self.entries.values() {
            if let TreeEntry::File { blob, .. } = entry && seen.insert(blob.hash()) {
                pages = pages.saturating_add(blob.page_count());
            }
        }
        u32::try_from(pages).unwrap_or(u32::MAX)
    }

    /// 将 `DirtyOverlay` 单层函数复合到 `lower` 扁平清单之上并晋升脏页至 CAS。
    pub(super) fn compose_from_dirty(lower: Option<&Manifest>, dirty: DirtyOverlay) -> Result<Self, CheckoutError> {
        let DirtyOverlay { entries: dirty_entries, redirects: dirty_redirects } = dirty;
        let mut out_entries: BTreeMap<String, TreeEntry> = BTreeMap::new();
        let mut out_redirects: BTreeMap<String, String> = BTreeMap::new();
        let mut force_opaque: Vec<String> = Vec::new();

        if let Some(low) = lower {
            for (k, v) in &low.entries {
                if !dirty_entries.contains_key(k)
                    && find_longest_redirect(k, &dirty_redirects).is_none()
                    && !is_blocked_by_ancestor(&dirty_entries, k, None)
                {
                    out_entries.insert(k.clone(), v.clone());
                }
            }
            for (l_new, l_base) in &low.redirects {
                if find_longest_redirect(l_new, &dirty_redirects).is_none()
                    && !is_dir_blocked_in_layer(&dirty_entries, l_new, None)
                {
                    out_redirects.insert(l_new.clone(), l_base.clone());
                }
            }
            for (d_new, l_origin) in &dirty_redirects {
                let origin_prefix = alloc::format!("{}/", l_origin);
                for (lk, lv) in &low.entries {
                    if let Some(tail) = lk.strip_prefix(&origin_prefix) {
                        let proj_k = alloc::format!("{}/{}", d_new, tail);
                        if !dirty_entries.contains_key(&proj_k)
                            && find_longest_redirect(&proj_k, &dirty_redirects)
                                .is_some_and(|(best, _)| best == d_new.as_str())
                            && !is_blocked_by_ancestor(&dirty_entries, &proj_k, Some(d_new.as_str()))
                        {
                            out_entries.insert(proj_k, lv.clone());
                        }
                    }
                }
                for (l_new, l_base) in &low.redirects {
                    if let Some(tail) = l_new.strip_prefix(&origin_prefix) {
                        let proj_new = alloc::format!("{}/{}", d_new, tail);
                        if find_longest_redirect(&proj_new, &dirty_redirects)
                            .is_some_and(|(best, _)| best == d_new.as_str())
                            && !is_dir_blocked_in_layer(&dirty_entries, &proj_new, Some(d_new.as_str()))
                        {
                            out_redirects.insert(proj_new, l_base.clone());
                        }
                    }
                }
                let lower_redir = find_longest_redirect(l_origin, &low.redirects);
                if is_dir_blocked_in_layer(&low.entries, l_origin, lower_redir.map(|(n, _)| n)) {
                    force_opaque.push(d_new.clone());
                } else {
                    let base_origin = match lower_redir {
                        Some((ln, lb)) => rewrite_with_redirect(l_origin, ln, lb),
                        None => l_origin.clone(),
                    };
                    out_redirects.insert(d_new.clone(), base_origin);
                }
            }
        } else {
            out_redirects = dirty_redirects;
        }

        for (k, v) in dirty_entries {
            let tree_ent = match v {
                DirtyEntry::File { buf, mode, stable_ino } => TreeEntry::File {
                    blob: put_write_buffer(buf)?,
                    mode,
                    stable_ino,
                },
                DirtyEntry::Dir { mode, stable_ino, opaque } => TreeEntry::Dir { mode, stable_ino, opaque },
                DirtyEntry::Whiteout => TreeEntry::Whiteout,
            };
            out_entries.insert(k, tree_ent);
        }
        for d_new in force_opaque {
            if let Some(TreeEntry::Dir { opaque, .. }) = out_entries.get_mut(&d_new) {
                *opaque = true;
            }
        }
        Ok(Self { entries: out_entries, redirects: out_redirects })
    }
}

pub(super) struct Commit {
    pub(super) id: CommitId,
    pub(super) parent_id: Option<CommitId>,
    pub(super) tick: u64,
    pub(super) branch_gen: u64,
    pub(super) manifest_hash: BlobHash,
    pub(super) changed_entries: u32,
    pub(super) blob_pages: u32,
    pub(super) manifest: Manifest,
}

#[derive(Clone, Copy, Debug, Default)]
#[allow(dead_code)]
pub struct CommitLogEntry {
    pub commit_id: u64,
    pub parent_id: u64,
    pub tick: u64,
    pub branch_gen: u64,
    pub manifest_hash: [u8; 16],
    pub changed_entries: u32,
    pub entry_count: u32,
    pub blob_pages: u32,
    pub flags: u32,
}

impl Commit {
    pub(super) fn to_log_entry(&self) -> CommitLogEntry {
        CommitLogEntry {
            commit_id: self.id,
            parent_id: self.parent_id.unwrap_or(0),
            tick: self.tick,
            branch_gen: self.branch_gen,
            manifest_hash: self.manifest_hash.prefix16(),
            changed_entries: self.changed_entries,
            entry_count: u32::try_from(self.manifest.entries.len()).unwrap_or(u32::MAX),
            blob_pages: self.blob_pages,
            flags: 0,
        }
    }
}

pub(super) struct CommitHistory {
    commits: Vec<Arc<Commit>>,
    cached_history_unique_pages: usize,
}

impl CommitHistory {
    pub(super) const fn new() -> Self {
        Self {
            commits: Vec::new(),
            cached_history_unique_pages: 0,
        }
    }
    #[inline] pub(super) fn len(&self) -> usize { self.commits.len() }
    #[inline] pub(super) fn head_manifest(&self) -> Option<&Manifest> { self.commits.last().map(|c| &c.manifest) }

    /// 慢速全量遍历所有历史提交的 `Manifest` 计算唯一 CAS blob 页数（黄金校验基准，递增 `HISTORY_FULL_SCAN_COUNT`）。
    pub(super) fn recompute_history_unique_pages_slow(&self) -> usize {
        HISTORY_FULL_SCAN_COUNT.fetch_add(1, Ordering::AcqRel);
        self.compute_unique_cas_pages_raw()
    }

    fn compute_unique_cas_pages_raw(&self) -> usize {
        let mut seen: BTreeSet<BlobHash> = BTreeSet::new();
        let mut total = 0usize;
        for c in &self.commits {
            for ent in c.manifest.entries.values() {
                if let TreeEntry::File { blob, .. } = ent && seen.insert(blob.hash()) {
                    total = total.saturating_add(blob.page_count());
                }
            }
        }
        total
    }

    #[cfg(feature = "qemu-test")]
    #[inline]
    pub(super) fn cached_unique_pages(&self) -> usize {
        self.cached_history_unique_pages
    }

    #[inline]
    pub(super) fn unique_cas_pages(&self) -> usize {
        if HISTORY_PAGE_CACHE_ENABLED.load(Ordering::Acquire) {
            self.cached_history_unique_pages
        } else {
            self.recompute_history_unique_pages_slow()
        }
    }

    pub(super) fn commit(
        &mut self,
        next_commit_id: &mut u64,
        dirty: &mut DirtyOverlay,
        tick: u64,
        branch_gen: u64,
        trim_oldest: bool,
    ) -> Result<(CommitLogEntry, Option<Arc<Commit>>), CheckoutError> {
        if self.commits.len() >= MAX_COMMITS_PER_BRANCH && !trim_oldest {
            return Err(CheckoutError::LimitExceeded);
        }
        self.commits.try_reserve(1).map_err(|_| CheckoutError::QuotaExceeded)?;
        let taken = core::mem::replace(dirty, DirtyOverlay::new());
        let changed_entries = taken.touched_entry_count();
        let manifest = Manifest::compose_from_dirty(self.head_manifest(), taken)?;
        let manifest_hash = manifest.compute_hash();
        let blob_pages = manifest.unique_blob_pages();
        let parent_id = self.commits.last().map(|c| c.id);
        let id = *next_commit_id;
        *next_commit_id = next_commit_id.saturating_add(1);
        let node = Arc::new(Commit {
            id, parent_id, tick, branch_gen, manifest_hash, changed_entries, blob_pages, manifest,
        });
        let entry = node.to_log_entry();
        let trimmed = if self.commits.len() >= MAX_COMMITS_PER_BRANCH {
            Some(self.commits.remove(0))
        } else {
            None
        };
        self.commits.push(node);
        self.cached_history_unique_pages = self.compute_unique_cas_pages_raw();
        Ok((entry, trimmed))
    }

    pub(super) fn fork_prefix(&self, from_commit_id: CommitId) -> Result<Self, CheckoutError> {
        let slice = if from_commit_id == 0 {
            self.commits.as_slice()
        } else {
            let pos = self.commits.iter().position(|c| c.id == from_commit_id).ok_or(CheckoutError::NotFound)?;
            &self.commits[..=pos]
        };
        let mut cloned = Vec::new();
        cloned.try_reserve_exact(slice.len()).map_err(|_| CheckoutError::QuotaExceeded)?;
        for c in slice {
            cloned.push(Arc::clone(c));
        }
        let mut forked = Self {
            commits: cloned,
            cached_history_unique_pages: 0,
        };
        forked.cached_history_unique_pages = if from_commit_id == 0 {
            self.cached_history_unique_pages
        } else {
            forked.compute_unique_cas_pages_raw()
        };
        Ok(forked)
    }

    pub(super) fn rewind(&mut self, target_commit_id: CommitId) -> Result<Vec<Arc<Commit>>, CheckoutError> {
        if target_commit_id == 0 {
            self.cached_history_unique_pages = 0;
            return Ok(core::mem::take(&mut self.commits));
        }
        let pos = self.commits.iter().position(|c| c.id == target_commit_id).ok_or(CheckoutError::NotFound)?;
        let dropped = self.commits.split_off(pos + 1);
        self.cached_history_unique_pages = self.compute_unique_cas_pages_raw();
        Ok(dropped)
    }

    pub(super) fn take_all(&mut self) -> Vec<Arc<Commit>> {
        self.cached_history_unique_pages = 0;
        core::mem::take(&mut self.commits)
    }

    pub(super) fn log_entries(&self, max_entries: usize) -> Result<Vec<CommitLogEntry>, CheckoutError> {
        let count = self.commits.len().min(max_entries);
        let mut out = Vec::new();
        out.try_reserve_exact(count).map_err(|_| CheckoutError::QuotaExceeded)?;
        for c in self.commits.iter().rev().take(count) {
            out.push(c.to_log_entry());
        }
        Ok(out)
    }
}
