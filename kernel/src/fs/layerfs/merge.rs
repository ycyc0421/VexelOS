//! Layer 3: 基于 CAS SHA-256 的 3-Way 合并（含 `Theirs == Ours` 同内容幂等收敛）、
//! 活跃 `mmap` 预检、JBD2 原子落盘回滚与 `First-Commit-Wins` 兄弟裁决。

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::fs::vfs::{self, FileType, VfsError};
use crate::sched;
use crate::sync::TaskMutex;
use crate::user::cap::{self, AuditEventKind, CapRights};

use super::cas::{self, BlobHash, ChunkedBytes, vfs_copy_streaming, vfs_file_sha256_streaming};
use super::fence::{
    STAT_CONFLICT_DENIALS, STAT_TOTAL_APPLIES, WorkspaceQuotaLedger, current_change_epoch,
    host_path_epoch, note_host_path_change,
};
use super::history::DirtyOverlay;
use super::overlay::{BranchStatus, CapturedSourceEntry, Checkout, ResolvedEntry};
use super::policy::{CheckoutError, MAX_APPLY_SNAPSHOT_BYTES, MAX_REVIEWABLE_DIFFS, classify_path};
use super::{CheckoutRegistry, REGISTRY, TrashItem};

enum SourceChangeSource {
    CheckoutBlob,
    BaseRedirect(String),
    BufferedRedirect(ChunkedBytes),
}

enum SourceChangeKind {
    ModifyOrCreate { source: SourceChangeSource, size: u64, mode: u16, sha256: BlobHash },
    Delete { replaced_by_dir: bool },
}

struct SourceChange {
    rel_path: String,
    kind: SourceChangeKind,
}

fn match_redirect_tail<'a>(path: &'a str, old_dir: &str) -> Option<&'a str> {
    if path == old_dir {
        Some("")
    } else if path.len() > old_dir.len() && path.starts_with(old_dir) && path.as_bytes()[old_dir.len()] == b'/' {
        Some(&path[old_dir.len()..])
    } else {
        None
    }
}

fn visit_single_redirect_map<F: FnMut(&str, &mut bool) -> Result<(), CheckoutError>>(
    path: &str, redirects: &BTreeMap<String, String>, truncated: &mut bool, consider: &mut F,
) -> Result<(), CheckoutError> {
    for (new_dir, old_dir) in redirects.iter() {
        if *truncated { return Ok(()); }
        if let Some(tail) = match_redirect_tail(path, old_dir.as_str()) {
            let mut proj = String::new();
            proj.try_reserve(new_dir.len() + tail.len()).map_err(|_| CheckoutError::QuotaExceeded)?;
            proj.push_str(new_dir);
            proj.push_str(tail);
            consider(&proj, truncated)?;
        }
    }
    Ok(())
}

impl Checkout {
    fn eval_source_diff_candidate(&self, rel: &str) -> Result<Option<char>, CheckoutError> {
        if !classify_path(rel).is_source() {
            return Ok(None);
        }
        let compare = |size: u64, mode: u16, hash: BlobHash| -> Option<char> {
            let unchanged = self.base.sources.get(rel).is_some_and(|b| {
                b.size == size && b.mode == (mode & 0o7777) && b.sha256 == hash
            });
            if unchanged { None } else if self.base.sources.contains_key(rel) { Some('M') } else { Some('A') }
        };
        match self.resolve_view(rel) {
            ResolvedEntry::DirtyFile { buf, mode, .. } => Ok(compare(buf.size as u64, mode, buf.sha256())),
            ResolvedEntry::CommittedFile { blob, mode, .. } => Ok(compare(blob.size() as u64, mode, blob.hash())),
            ResolvedEntry::Base(base_rel) if base_rel != rel => {
                if !classify_path(&base_rel).is_source() {
                    return Ok(None);
                }
                if let Some(sb) = self.base.sources.get(&base_rel) {
                    return Ok(compare(sb.size, sb.mode, sb.sha256));
                }
                let abs = self.safe_base_abs_path(&base_rel)?;
                match vfs::stat(&abs) {
                    Ok(meta) if meta.file_type == FileType::File => {
                        let (len, hash) = vfs_file_sha256_streaming(&abs)?;
                        Ok(compare(len, meta.mode, hash))
                    }
                    Ok(_) => Ok(None),
                    Err(VfsError::NotFound) => Ok(self.base.sources.contains_key(rel).then_some('D')),
                    Err(e) => Err(CheckoutError::from(e)),
                }
            }
            ResolvedEntry::Base(_) => Ok(None),
            ResolvedEntry::Missing | ResolvedEntry::LayerDir { .. } => {
                Ok(self.base.sources.contains_key(rel).then_some('D'))
            }
        }
    }

    fn visit_base_projected<F>(&self, base_key: &str, truncated: &mut bool, consider: &mut F) -> Result<(), CheckoutError>
    where
        F: FnMut(&str, &mut bool) -> Result<(), CheckoutError>,
    {
        if *truncated {
            return Ok(());
        }
        if !self.dirty.redirects.is_empty() {
            visit_single_redirect_map(base_key, &self.dirty.redirects, truncated, consider)?;
        }
        if !*truncated && let Some(head) = self.history.head_manifest() && !head.redirects.is_empty() {
            for (h_new, h_old) in head.redirects.iter() {
                if *truncated {
                    return Ok(());
                }
                if let Some(tail) = match_redirect_tail(base_key, h_old.as_str()) {
                    let mut h_proj = String::new();
                    h_proj.try_reserve(h_new.len() + tail.len()).map_err(|_| CheckoutError::QuotaExceeded)?;
                    h_proj.push_str(h_new);
                    h_proj.push_str(tail);
                    consider(&h_proj, truncated)?;
                    if !*truncated && !self.dirty.redirects.is_empty() {
                        visit_single_redirect_map(&h_proj, &self.dirty.redirects, truncated, consider)?;
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn collect_source_diff_summary(&self, max_entries: usize) -> Result<(Vec<(char, String)>, bool), CheckoutError> {
        let mut found: BTreeMap<String, char> = BTreeMap::new();
        let mut truncated = false;

        let mut consider = |rel: &str, trunc: &mut bool| -> Result<(), CheckoutError> {
            if *trunc || found.contains_key(rel) {
                return Ok(());
            }
            let Some(tag) = self.eval_source_diff_candidate(rel)? else { return Ok(()) };
            if found.len() >= max_entries {
                *trunc = true;
                return Ok(());
            }
            let mut owned = String::new();
            owned.try_reserve(rel.len()).map_err(|_| CheckoutError::QuotaExceeded)?;
            owned.push_str(rel);
            found.insert(owned, tag);
            Ok(())
        };

        for k in self.dirty.entries.keys() {
            consider(k.as_str(), &mut truncated)?;
            if truncated { break; }
        }
        if !truncated && let Some(head) = self.history.head_manifest() {
            let has_dirty_redir = !self.dirty.redirects.is_empty();
            for k in head.entries.keys() {
                if !self.dirty.entries.contains_key(k) {
                    consider(k.as_str(), &mut truncated)?;
                }
                if !truncated && has_dirty_redir {
                    visit_single_redirect_map(k.as_str(), &self.dirty.redirects, &mut truncated, &mut consider)?;
                }
                if truncated { break; }
            }
        }
        let any_redir = !self.dirty.redirects.is_empty()
            || self.history.head_manifest().is_some_and(|m| !m.redirects.is_empty());
        if !truncated {
            let head_entries = self.history.head_manifest().map(|m| &m.entries);
            for k in self.base.sources.keys() {
                if !self.dirty.entries.contains_key(k) && !head_entries.is_some_and(|he| he.contains_key(k)) {
                    consider(k.as_str(), &mut truncated)?;
                }
                if !truncated && any_redir {
                    self.visit_base_projected(k.as_str(), &mut truncated, &mut consider)?;
                }
                if truncated { break; }
            }
        }

        let mut summary = Vec::new();
        summary.try_reserve(found.len()).map_err(|_| CheckoutError::QuotaExceeded)?;
        for (rel, tag) in found {
            summary.push((tag, rel));
        }
        Ok((summary, truncated))
    }

    pub(super) fn tally_diff_tags(summary: &[(char, String)]) -> (u32, u32, u32) {
        let (mut c, mut m, mut d) = (0u32, 0u32, 0u32);
        for (tag, _) in summary {
            match tag {
                'A' => c = c.saturating_add(1),
                'M' => m = m.saturating_add(1),
                'D' => d = d.saturating_add(1),
                _ => {}
            }
        }
        (c, m, d)
    }

    fn materialize_source_changes(&self, summary: Vec<(char, String)>) -> Result<Vec<SourceChange>, CheckoutError> {
        let mut changes = Vec::new();
        changes.try_reserve(summary.len()).map_err(|_| CheckoutError::QuotaExceeded)?;
        for (tag, rel) in summary {
            let kind = match self.resolve_view(&rel) {
                ResolvedEntry::DirtyFile { buf, mode, .. } => SourceChangeKind::ModifyOrCreate {
                    source: SourceChangeSource::CheckoutBlob, size: buf.size as u64, mode, sha256: buf.sha256(),
                },
                ResolvedEntry::CommittedFile { blob, mode, .. } => SourceChangeKind::ModifyOrCreate {
                    source: SourceChangeSource::CheckoutBlob, size: blob.size() as u64, mode, sha256: blob.hash(),
                },
                ResolvedEntry::Base(base_rel) if base_rel != rel && classify_path(&base_rel).is_source() => {
                    let abs = self.safe_base_abs_path(&base_rel)?;
                    match vfs::stat(&abs) {
                        Ok(meta) if meta.file_type == FileType::File => {
                            let (len, hash) = vfs_file_sha256_streaming(&abs)?;
                            SourceChangeKind::ModifyOrCreate {
                                source: SourceChangeSource::BaseRedirect(abs), size: len, mode: meta.mode, sha256: hash,
                            }
                        }
                        Ok(_) => return Err(CheckoutError::InvalidPath),
                        Err(VfsError::NotFound) if tag == 'D' && self.base.sources.contains_key(&rel) => {
                            SourceChangeKind::Delete { replaced_by_dir: false }
                        }
                        Err(e) => return Err(CheckoutError::from(e)),
                    }
                }
                ResolvedEntry::Base(_) => continue,
                ResolvedEntry::Missing if self.base.sources.contains_key(&rel) => {
                    SourceChangeKind::Delete { replaced_by_dir: false }
                }
                ResolvedEntry::LayerDir { .. } if self.base.sources.contains_key(&rel) => {
                    SourceChangeKind::Delete { replaced_by_dir: true }
                }
                ResolvedEntry::Missing | ResolvedEntry::LayerDir { .. } => continue,
            };
            changes.push(SourceChange { rel_path: rel, kind });
        }
        Ok(changes)
    }

    fn verify_redirected_base_sources(&self, wt_id: u64) -> Result<(), CheckoutError> {
        let any_redir = !self.dirty.redirects.is_empty()
            || self.history.head_manifest().is_some_and(|m| !m.redirects.is_empty());
        if !any_redir {
            return Ok(());
        }
        let mut redirected_srcs: Vec<String> = Vec::new();
        for k in self.base.sources.keys() {
            let mut dummy = false;
            let mut collect = |proj_rel: &str, _: &mut bool| -> Result<(), CheckoutError> {
                if classify_path(proj_rel).is_source()
                    && let ResolvedEntry::Base(base_rel) = self.resolve_view(proj_rel)
                    && base_rel != proj_rel
                    && classify_path(&base_rel).is_source()
                    && !redirected_srcs.iter().any(|s| s == &base_rel)
                {
                    redirected_srcs.try_reserve(1).map_err(|_| CheckoutError::QuotaExceeded)?;
                    redirected_srcs.push(base_rel);
                }
                Ok(())
            };
            self.visit_base_projected(k.as_str(), &mut dummy, &mut collect)?;
        }
        for base_rel in &redirected_srcs {
            let Some(exp) = self.base.sources.get(base_rel.as_str()) else {
                return Err(record_apply_conflict(wt_id, "wt_apply redirect uncaptured base conflict"));
            };
            let src_abs = self.safe_base_abs_path(base_rel)?;
            match vfs::stat(&src_abs) {
                Ok(meta) if meta.file_type == FileType::File => {
                    let (len, hash) = vfs_file_sha256_streaming(&src_abs)?;
                    if exp.size != len || exp.mode != (meta.mode & 0o7777) || exp.sha256 != hash {
                        return Err(record_apply_conflict(wt_id, "wt_apply redirect source hash conflict"));
                    }
                }
                Ok(_) | Err(VfsError::NotFound) | Err(VfsError::NotDir) => {
                    return Err(record_apply_conflict(wt_id, "wt_apply redirect source missing/type conflict"));
                }
                Err(e) => return Err(CheckoutError::from(e)),
            }
        }
        Ok(())
    }
}

fn record_apply_conflict(wt_id: u64, reason: &'static str) -> CheckoutError {
    STAT_CONFLICT_DENIALS.fetch_add(1, Ordering::AcqRel);
    cap::record_cap_event(
        sched::current_tid_lockfree(), AuditEventKind::ConflictDenied,
        -1, wt_id, CapRights::EMPTY, CapRights::WRITE, reason,
    );
    CheckoutError::Conflict
}

fn validate_and_plan_dir_replacement(
    wt: &Checkout, wt_id: u64, ch: &SourceChange, abs: &str, base_was_file: bool, changes: &[SourceChange],
) -> Result<Vec<(String, u16)>, CheckoutError> {
    if base_was_file || matches!(ch.kind, SourceChangeKind::Delete { .. }) || host_path_epoch(abs) >= wt.fence_epoch {
        return Err(record_apply_conflict(wt_id, "wt_apply 3-way dir target conflict"));
    }
    let (mut dirs_top_down, mut worklist, mut scanned) = (Vec::new(), Vec::new(), 0usize);
    worklist.try_reserve(1).map_err(|_| CheckoutError::QuotaExceeded)?;
    worklist.push((ch.rel_path.clone(), String::from(abs)));

    while let Some((cur_rel, cur_abs)) = worklist.pop() {
        if scanned >= MAX_REVIEWABLE_DIFFS.saturating_mul(2) { return Err(CheckoutError::TooManyChanges); }
        scanned += 1;
        let meta = match vfs::stat(&cur_abs) {
            Ok(m) if m.file_type == FileType::Dir && host_path_epoch(&cur_abs) < wt.fence_epoch => m,
            Ok(_) | Err(VfsError::NotFound) | Err(VfsError::NotDir) => {
                return Err(record_apply_conflict(wt_id, "wt_apply 3-way dir subtree conflict"));
            }
            Err(e) => return Err(CheckoutError::from(e)),
        };
        dirs_top_down.try_reserve(1).map_err(|_| CheckoutError::QuotaExceeded)?;
        dirs_top_down.push((cur_abs.clone(), meta.mode & 0o7777));

        for e in vfs::readdir(&cur_abs).map_err(CheckoutError::from)? {
            if e.name == "." || e.name == ".." { continue; }
            let child_rel = alloc::format!("{}/{}", cur_rel, e.name);
            let child_abs = alloc::format!("{}/{}", cur_abs, e.name);
            let child_meta = match vfs::stat(&child_abs) {
                Ok(m) => m,
                Err(VfsError::NotFound) | Err(VfsError::NotDir) => {
                    return Err(record_apply_conflict(wt_id, "wt_apply 3-way dir child race"));
                }
                Err(e) => return Err(CheckoutError::from(e)),
            };
            match child_meta.file_type {
                FileType::Dir => {
                    worklist.try_reserve(1).map_err(|_| CheckoutError::QuotaExceeded)?;
                    worklist.push((child_rel, child_abs));
                }
                FileType::File => {
                    if !changes.iter().any(|o| matches!(o.kind, SourceChangeKind::Delete { .. }) && o.rel_path == child_rel) {
                        return Err(record_apply_conflict(wt_id, "wt_apply 3-way non-empty dir conflict"));
                    }
                }
                _ => return Err(record_apply_conflict(wt_id, "wt_apply 3-way special entry conflict")),
            }
        }
    }
    Ok(dirs_top_down)
}

static APPLY_LOCK: TaskMutex<()> = TaskMutex::new(());
pub fn lock_apply_gate() -> crate::sync::rt_mutex::TaskMutexGuard<'static, ()> { APPLY_LOCK.lock() }
pub fn compute_diff_summary_by_id(wt_id: u64, max_entries: usize) -> Result<(Vec<(char, String)>, bool), CheckoutError> {
    REGISTRY.lock().get_by_id_mut(wt_id)?.collect_source_diff_summary(max_entries)
}
pub fn diff_checkout(wt_id: u64) -> Result<(Vec<(char, String)>, bool), CheckoutError> {
    compute_diff_summary_by_id(wt_id, MAX_REVIEWABLE_DIFFS)
}
pub fn apply_checkout(wt_id: u64) -> Result<usize, CheckoutError> { apply_checkout_checked(wt_id, None) }

fn ensure_host_parent_dirs(wt: &Checkout, rel_path: &str, created_dirs: &mut Vec<String>) -> Result<(), CheckoutError> {
    let Some(slash) = rel_path.rfind('/') else { return Ok(()) };
    let mut prefix = String::new();
    for seg in rel_path[..slash].split('/').filter(|s| !s.is_empty()) {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(seg);
        let p_abs = wt.safe_base_abs_path(&prefix)?;
        if vfs::stat(&p_abs).is_err() {
            vfs::mkdir(&p_abs, 0o755).map_err(CheckoutError::from)?;
            created_dirs.push(p_abs);
        }
    }
    Ok(())
}

/// 带可选 Concord 预期代数护栏与 `First-Commit-Wins` 兄弟裁决的 3-Way SHA-256 原子合并。
pub fn apply_checkout_checked(wt_id: u64, expected_gen: Option<u64>) -> Result<usize, CheckoutError> {
    let _apply_guard = APPLY_LOCK.lock();
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id)?;
    if wt.status == BranchStatus::ConflictLost || wt.status == BranchStatus::Aborted {
        return Err(record_apply_conflict(wt_id, "wt_apply conflict_lost sibling rejected"));
    }
    if expected_gen.is_some_and(|exp| wt.branch_gen != exp) {
        return Err(record_apply_conflict(wt_id, "concord apply_if_gen stale generation"));
    }
    let (summary, truncated) = wt.collect_source_diff_summary(MAX_REVIEWABLE_DIFFS)?;
    if truncated {
        return Err(CheckoutError::TooManyChanges);
    }
    wt.verify_redirected_base_sources(wt_id)?;

    let (files_created, files_modified, files_deleted) = Checkout::tally_diff_tags(&summary);
    let mut changes = if summary.is_empty() { Vec::new() } else { wt.materialize_source_changes(summary)? };
    if changes.is_empty() {
        if wt.branch_group_id != 0 && wt.status == BranchStatus::Active {
            let group_id = wt.branch_group_id;
            let new_gen = current_change_epoch();
            wt.status = BranchStatus::Committed;
            wt.branch_gen = new_gen;
            wt.file_gen_floor = new_gen;
            wt.file_gens.clear();
            let (losers, trash) = reap_conflict_lost_siblings(&mut reg, group_id, wt_id, new_gen);
            drop(reg);
            drop(_apply_guard);
            drop(trash);
            crate::agent::domain::on_branch_committed(wt_id, 0, 0, 0, new_gen);
            for lid in losers {
                crate::agent::domain::on_branch_conflict_lost(lid);
            }
        }
        return Ok(0);
    }

    // 四阶段排序：文件被目录替换删 -> 目录被文件替换清空 -> 新增/修改 -> 常规删除
    let mut file_targets: Vec<String> = Vec::new();
    for c in &changes {
        if matches!(c.kind, SourceChangeKind::ModifyOrCreate { .. }) {
            file_targets.try_reserve(1).map_err(|_| CheckoutError::QuotaExceeded)?;
            file_targets.push(c.rel_path.clone());
        }
    }
    changes.sort_by_key(|c| match c.kind {
        SourceChangeKind::Delete { replaced_by_dir: true } => 0u8,
        SourceChangeKind::Delete { replaced_by_dir: false }
            if file_targets.iter().any(|m| !m.is_empty() && c.rel_path.len() > m.len()
                && c.rel_path.starts_with(m.as_str()) && c.rel_path.as_bytes()[m.len()] == b'/') => 1u8,
        SourceChangeKind::ModifyOrCreate { .. } => 2u8,
        SourceChangeKind::Delete { replaced_by_dir: false } => 3u8,
    });

    struct BeforeImage {
        abs: String,
        old_data: Option<ChunkedBytes>,
        old_mode: u16,
        dirs_to_remove: Vec<(String, u16)>,
        already_converged: bool,
    }

    // 阶段一：零落盘 3-Way SHA-256 冲突核验 + mmap EBUSY 预检 + 有界 4 KiB 回滚快照
    let mut snapshot_budget = MAX_APPLY_SNAPSHOT_BYTES;
    let mut before_images = Vec::new();
    before_images.try_reserve(changes.len()).map_err(|_| CheckoutError::QuotaExceeded)?;

    for ch in &changes {
        let abs = wt.safe_base_abs_path(&ch.rel_path)?;
        let base_cap = wt.base.sources.get(&ch.rel_path);
        let mut dirs_to_remove = Vec::new();
        let (live_fp, live_mode) = match vfs::stat(&abs) {
            Ok(meta) if meta.file_type == FileType::Dir => {
                dirs_to_remove = validate_and_plan_dir_replacement(wt, wt_id, ch, &abs, base_cap.is_some(), &changes)?;
                (None, 0o644)
            }
            Ok(meta) => {
                if (abs == "/mnt/ext4" || abs.starts_with("/mnt/ext4/"))
                    && let Some(ext4) = crate::fs::mounted_ext4()
                    && let Ok(ino_u32) = u32::try_from(meta.ino)
                    && ext4.is_inode_mmap_active(ino_u32)
                {
                    return Err(CheckoutError::Busy);
                }
                let (len, hash) = vfs_file_sha256_streaming(&abs)?;
                (Some((len, hash)), meta.mode)
            }
            Err(VfsError::NotFound) => (None, 0o644),
            Err(VfsError::NotDir) => {
                let replaced_anc = changes.iter().any(|o| {
                    matches!(o.kind, SourceChangeKind::Delete { replaced_by_dir: true })
                        && !o.rel_path.is_empty()
                        && ch.rel_path.len() > o.rel_path.len()
                        && ch.rel_path.starts_with(o.rel_path.as_str())
                        && ch.rel_path.as_bytes()[o.rel_path.len()] == b'/'
                });
                if replaced_anc { (None, 0o644) } else { return Err(record_apply_conflict(wt_id, "wt_apply 3-way notdir conflict")); }
            }
            Err(e) => return Err(CheckoutError::from(e)),
        };

        let theirs_eq_base = match (base_cap, live_fp) {
            (Some(b), Some((l_len, l_hash))) => b.size == l_len && b.sha256 == l_hash && b.mode == (live_mode & 0o7777),
            (None, None) => true,
            _ => false,
        };
        let theirs_eq_ours = dirs_to_remove.is_empty() && match (&ch.kind, live_fp) {
            (SourceChangeKind::ModifyOrCreate { size, mode, sha256, .. }, Some((l_len, l_hash))) => {
                *size == l_len && *sha256 == l_hash && (*mode & 0o7777) == (live_mode & 0o7777)
            }
            (SourceChangeKind::Delete { replaced_by_dir: false }, None) => true,
            _ => false,
        };
        if !theirs_eq_base && !theirs_eq_ours {
            return Err(record_apply_conflict(wt_id, "wt_apply 3-way sha256 conflict"));
        }
        let already_converged = !theirs_eq_base && theirs_eq_ours;
        let old_data = if !already_converged && live_fp.is_some() {
            Some(ChunkedBytes::read_from_vfs(&abs, &mut snapshot_budget)?)
        } else {
            None
        };
        before_images.push(BeforeImage { abs, old_data, old_mode: live_mode, dirs_to_remove, already_converged });
    }

    for ch in &mut changes {
        if let SourceChangeKind::ModifyOrCreate { source, .. } = &mut ch.kind
            && let SourceChangeSource::BaseRedirect(src_abs) = source
            && before_images.iter().any(|bi| !bi.already_converged && bi.abs == *src_abs)
        {
            *source = SourceChangeSource::BufferedRedirect(ChunkedBytes::read_from_vfs(src_abs, &mut snapshot_budget)?);
        }
    }

    // 阶段二：JBD2 WAL 流式落盘、SHA-256 回读核验与全量回滚保障
    let (mut created_files, mut created_dirs, mut replaced_dirs) = (Vec::new(), Vec::new(), Vec::new());
    let (mut applied, mut touched, mut apply_err) = (0usize, 0usize, None);

    for (idx, ch) in changes.iter().enumerate() {
        let abs = &before_images[idx].abs;
        touched = idx + 1;
        if before_images[idx].already_converged {
            applied += 1;
            continue;
        }
        let step_res: Result<(), CheckoutError> = match &ch.kind {
            SourceChangeKind::ModifyOrCreate { source, size, mode, sha256 } => (|| {
                for (dir_abs, dir_mode) in before_images[idx].dirs_to_remove.iter().rev() {
                    vfs::unlink(dir_abs).map_err(CheckoutError::from)?;
                    replaced_dirs.push((dir_abs.clone(), *dir_mode));
                }
                ensure_host_parent_dirs(wt, &ch.rel_path, &mut created_dirs)?;
                if before_images[idx].old_data.is_none() {
                    created_files.push(abs.clone());
                }
                match source {
                    SourceChangeSource::CheckoutBlob => match wt.resolve_view(&ch.rel_path) {
                        ResolvedEntry::DirtyFile { buf, .. } => buf.write_to_vfs(abs, *mode)?,
                        ResolvedEntry::CommittedFile { blob, .. } => {
                            cas::pin_blob(blob.hash())?.write_to_vfs(abs, *mode)?;
                        }
                        _ => return Err(CheckoutError::IoError),
                    },
                    SourceChangeSource::BaseRedirect(src_abs) => vfs_copy_streaming(src_abs, abs, *mode)?,
                    SourceChangeSource::BufferedRedirect(buf) => buf.write_to_vfs(abs, *mode)?,
                }
                let (v_len, v_hash) = vfs_file_sha256_streaming(abs)?;
                if v_len != *size || v_hash != *sha256 {
                    return Err(CheckoutError::IoError);
                }
                Ok(())
            })(),
            SourceChangeKind::Delete { .. } => vfs::unlink(abs).map_err(CheckoutError::from),
        };
        if let Err(e) = step_res {
            apply_err = Some(e);
            break;
        }
        applied += 1;
    }

    if apply_err.is_none() && let Err(e) = vfs::sync_all() {
        apply_err = Some(CheckoutError::from(e));
    }
    if let Some(err) = apply_err {
        for f in created_files.iter().rev() { let _ = vfs::unlink(f); }
        for d in created_dirs.iter().rev() { let _ = vfs::unlink(d); }
        for (d, m) in replaced_dirs.iter().rev() { let _ = vfs::mkdir(d, *m); }
        for bi in before_images[..touched].iter().rev() {
            if !bi.already_converged && let Some(ref old) = bi.old_data {
                let _ = old.write_to_vfs(&bi.abs, bi.old_mode);
            }
        }
        let _ = vfs::sync_all();
        return Err(err);
    }

    let mut new_base = (*wt.base).clone();
    for (idx, ch) in changes.iter().enumerate() {
        match &ch.kind {
            SourceChangeKind::ModifyOrCreate { size, mode, sha256, .. } => {
                let bm = vfs::stat(&before_images[idx].abs).ok();
                new_base.sources.insert(
                    ch.rel_path.clone(),
                    CapturedSourceEntry {
                        base_ino: bm.as_ref().map_or(0, |m| m.ino),
                        size: *size,
                        mode: bm.as_ref().map_or(*mode & 0o7777, |m| m.mode & 0o7777),
                        sha256: *sha256,
                    },
                );
            }
            SourceChangeKind::Delete { .. } => { new_base.sources.remove(&ch.rel_path); }
        }
    }
    for (d, _) in &replaced_dirs { let _ = note_host_path_change(d); }
    for bi in &before_images {
        if !bi.already_converged {
            let _ = note_host_path_change(&bi.abs);
        }
    }

    let new_gen = current_change_epoch();
    let group_id = wt.branch_group_id;
    wt.base = Arc::new(new_base);
    wt.status = BranchStatus::Committed;
    wt.branch_gen = new_gen;
    wt.file_gen_floor = new_gen;
    wt.file_gens.clear();
    let old_dirty = core::mem::replace(&mut wt.dirty, DirtyOverlay::new());
    let old_commits = wt.history.take_all();
    wt.reconcile_ledger();

    let (losers, loser_trash) = if group_id != 0 {
        reap_conflict_lost_siblings(&mut reg, group_id, wt_id, new_gen)
    } else {
        (Vec::new(), Vec::new())
    };
    STAT_TOTAL_APPLIES.fetch_add(1, Ordering::AcqRel);
    drop(reg);
    drop(_apply_guard);
    drop(old_dirty);
    drop(old_commits);
    drop(loser_trash);

    crate::agent::domain::on_branch_committed(wt_id, files_created, files_modified, files_deleted, new_gen);
    for lid in losers {
        crate::agent::domain::on_branch_conflict_lost(lid);
    }
    Ok(applied)
}

fn reap_conflict_lost_siblings(
    reg: &mut CheckoutRegistry,
    group_id: u64,
    winner_wt_id: u64,
    new_gen: u64,
) -> (Vec<u64>, Vec<TrashItem>) {
    let (mut loser_ids, mut trash) = (Vec::new(), Vec::new());
    for st in reg.slots.iter_mut() {
        if let Some(other) = st.checkout.as_mut()
            && other.branch_group_id == group_id
            && other.wt_id != winner_wt_id
            && other.status == BranchStatus::Active
        {
            other.status = BranchStatus::ConflictLost;
            other.branch_gen = new_gen;
            other.file_gen_floor = new_gen;
            other.file_gens.clear();
            trash.push(TrashItem {
                dirty: core::mem::replace(&mut other.dirty, DirtyOverlay::new()),
                commits: other.history.take_all(),
                base: Arc::clone(&other.base),
                ledger: core::mem::replace(&mut other.ledger, WorkspaceQuotaLedger::empty()),
            });
            loser_ids.push(other.wt_id);
        }
    }
    (loser_ids, trash)
}
