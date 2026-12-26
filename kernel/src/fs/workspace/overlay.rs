//! Layer 2: 工作区唯一配额总账（[`WorkspaceQuotaLedger`]）、[`Checkout`] 状态与 $O(1)$ 两层叠加视图解析。
//!
//! 严格仅依赖 Layer 0（`cas`, `policy`）、Layer 1（`history`）与同层 `fence`。

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::fs::vfs::{self, DirEntry, FileType, Metadata, VfsError};
use crate::mm::addr::PAGE_SIZE_4K;

use super::cas::{BlobHash, CasBlobRef, WriteBuffer, vfs_stream_4k};
use super::fence::{
    IdSpace, STAT_FENCE_MASKS, STAT_SECRET_DENIALS, WorkspaceQuotaLedger, current_change_epoch,
    decode_file_id, encode_file_id, host_path_epoch,
};
use super::history::{
    CommitHistory, DirtyEntry, DirtyOverlay, TreeEntry, apply_redirects, find_longest_redirect,
    is_blocked_by_ancestor, is_dir_blocked_in_layer, rewrite_with_redirect,
};
use super::policy::{
    CheckoutError, PathClass, checkout_err_to_vfs, classify_path, normalize_rel_path,
    normalize_rel_path_allow_root,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BranchStatus {
    Active,
    Committed,
    ConflictLost,
    Aborted,
}

#[derive(Clone, Debug)]
pub(super) struct CapturedSourceEntry {
    #[allow(dead_code)]
    pub(super) base_ino: u64,
    pub(super) size: u64,
    pub(super) mode: u16,
    pub(super) sha256: BlobHash,
}

#[derive(Clone)]
pub(super) struct BaseCapture {
    pub(super) base_root: String,
    pub(super) sources: BTreeMap<String, CapturedSourceEntry>,
}

pub(super) struct Checkout {
    pub(super) name: String,
    pub(super) slot: u16,
    pub(super) generation: u32,
    pub(super) wt_id: u64,
    pub(super) owner_pid: u32,
    pub(super) fence_epoch: u64,
    pub(super) touched_seq: u64,
    pub(super) next_synth_id: u64,
    pub(super) branch_group_id: u64,
    pub(super) status: BranchStatus,
    pub(super) branch_gen: u64,
    pub(super) file_gen_floor: u64,
    pub(super) file_gens: BTreeMap<String, u64>,
    pub(super) base: Arc<BaseCapture>,
    pub(super) history: CommitHistory,
    pub(super) dirty: DirtyOverlay,
    pub(super) ledger: WorkspaceQuotaLedger,
    pub(super) write_lease_domain: u64,
    pub(super) write_lease_gen: u64,
    pub(super) cache_fence_masks: u64,
    pub(super) secret_denials: u64,
}

pub(super) enum ResolvedEntry<'a> {
    DirtyFile { buf: &'a WriteBuffer, mode: u16, stable_ino: u64 },
    CommittedFile { blob: &'a CasBlobRef, mode: u16, stable_ino: u64 },
    LayerDir { mode: u16, stable_ino: u64 },
    Base(String),
    Missing,
}

impl Checkout {
    pub(super) fn alloc_synth_ino(&mut self, space: IdSpace) -> u64 {
        let val = self.next_synth_id;
        self.next_synth_id = self.next_synth_id.saturating_add(1);
        encode_file_id(self.slot, self.generation, space, val)
    }
    #[inline] pub(super) fn retag_file_id(&self, raw_ino: u64) -> u64 { retag_raw_ino(self.slot, self.generation, raw_ino) }
    pub(super) fn logical_pages(&self) -> usize { self.history.unique_cas_pages().saturating_add(self.dirty.dirty_pages()) }
    pub(super) fn reconcile_ledger(&mut self) { let p = self.logical_pages(); self.ledger.reconcile(p); }

    pub(super) fn safe_base_abs_path(&self, rel: &str) -> Result<String, CheckoutError> {
        let abs = if rel.is_empty() { self.base.base_root.clone() }
            else if self.base.base_root == "/" { alloc::format!("/{}", rel) }
            else { alloc::format!("{}/{}", self.base.base_root, rel) };
        let norm = vfs::normalize_path(&abs).map_err(|_| CheckoutError::InvalidPath)?;
        if norm == "/wt" || norm.starts_with("/wt/") { return Err(CheckoutError::InvalidPath); }
        Ok(norm)
    }

    fn check_rel_policy(&mut self, rel: &str, enforce_secret: bool) -> Result<PathClass, CheckoutError> {
        let class = classify_path(rel);
        if class.is_hidden() { return Err(CheckoutError::NotFound); }
        if class.is_secret() && enforce_secret {
            self.secret_denials = self.secret_denials.saturating_add(1);
            STAT_SECRET_DENIALS.fetch_add(1, Ordering::AcqRel);
            return Err(CheckoutError::AccessDenied);
        }
        Ok(class)
    }

    fn resolve_base_abs(&mut self, rel_class: PathClass, base_rel: &str, enforce_secret: bool) -> Result<String, CheckoutError> {
        let base_class = self.check_rel_policy(base_rel, enforce_secret)?;
        let abs = self.safe_base_abs_path(base_rel)?;
        if (rel_class.is_cache() || base_class.is_cache()) && host_path_epoch(&abs) >= self.fence_epoch {
            self.cache_fence_masks = self.cache_fence_masks.saturating_add(1);
            STAT_FENCE_MASKS.fetch_add(1, Ordering::AcqRel);
            return Err(CheckoutError::NotFound);
        }
        Ok(abs)
    }

    fn ensure_parent_dir_exists(&mut self, rel: &str, enforce_secret: bool) -> Result<(), CheckoutError> {
        if let Some(parent) = rel.rfind('/').map(|i| &rel[..i]) && self.lookup(parent, enforce_secret)?.file_type != FileType::Dir {
            return Err(CheckoutError::InvalidPath);
        }
        Ok(())
    }

    #[inline]
    fn ensure_mutable_branch(&self) -> Result<(), CheckoutError> {
        if self.status == BranchStatus::ConflictLost || self.status == BranchStatus::Aborted { Err(CheckoutError::Conflict) } else { Ok(()) }
    }

    fn record_file_gen_bounded(&mut self, rel: &str, next_gen: u64) {
        if rel.is_empty() {
            self.file_gen_floor = self.file_gen_floor.max(next_gen);
            return;
        }
        if self.file_gens.len() >= 1024 && !self.file_gens.contains_key(rel) {
            let mut oldest: Vec<(u64, String)> = self.file_gens.iter().map(|(k, &v)| (v, k.clone())).collect();
            oldest.sort_by_key(|(v, _)| *v);
            let mut max_evicted = next_gen;
            for (g, k) in oldest.into_iter().take(256) {
                max_evicted = max_evicted.max(g);
                self.file_gens.remove(&k);
            }
            self.file_gen_floor = self.file_gen_floor.max(max_evicted);
        }
        self.file_gens.insert(String::from(rel), next_gen);
    }

    #[inline]
    pub(super) fn note_branch_mutation(&mut self, rel: &str) {
        self.touched_seq = self.touched_seq.saturating_add(1);
        let next_gen = current_change_epoch();
        self.branch_gen = next_gen;
        self.record_file_gen_bounded(rel, next_gen);
    }

    /// $O(1)$ 两层视图解析：`DirtyOverlay` -> `HEAD Manifest` -> `Base`。
    pub(super) fn resolve_view<'a>(&'a self, rel: &str) -> ResolvedEntry<'a> {
        let mut cur = String::from(rel);
        if let Some(entry) = self.dirty.entries.get(&cur) {
            return match entry {
                DirtyEntry::File { buf, mode, stable_ino } => ResolvedEntry::DirtyFile { buf, mode: *mode, stable_ino: *stable_ino },
                DirtyEntry::Dir { mode, stable_ino, .. } => ResolvedEntry::LayerDir { mode: *mode, stable_ino: *stable_ino },
                DirtyEntry::Whiteout => ResolvedEntry::Missing,
            };
        }
        let dirty_redir = find_longest_redirect(&cur, &self.dirty.redirects);
        if is_blocked_by_ancestor(&self.dirty.entries, &cur, dirty_redir.map(|(n, _)| n)) {
            return ResolvedEntry::Missing;
        }
        if let Some((n, o)) = dirty_redir {
            cur = rewrite_with_redirect(&cur, n, o);
        }

        if let Some(head) = self.history.head_manifest() {
            if let Some(entry) = head.entries.get(&cur) {
                return match entry {
                    TreeEntry::File { blob, mode, stable_ino } => ResolvedEntry::CommittedFile { blob, mode: *mode, stable_ino: *stable_ino },
                    TreeEntry::Dir { mode, stable_ino, .. } => ResolvedEntry::LayerDir { mode: *mode, stable_ino: *stable_ino },
                    TreeEntry::Whiteout => ResolvedEntry::Missing,
                };
            }
            let head_redir = find_longest_redirect(&cur, &head.redirects);
            if is_blocked_by_ancestor(&head.entries, &cur, head_redir.map(|(n, _)| n)) {
                return ResolvedEntry::Missing;
            }
            if let Some((n, o)) = head_redir {
                cur = rewrite_with_redirect(&cur, n, o);
            }
        }
        ResolvedEntry::Base(cur)
    }

    pub(super) fn lookup(&mut self, rel: &str, enforce_secret: bool) -> Result<Metadata, CheckoutError> {
        let norm = normalize_rel_path_allow_root(rel)?;
        let rel = norm.as_str();
        if rel.is_empty() {
            return Ok(Metadata {
                ino: encode_file_id(self.slot, self.generation, IdSpace::Base, 1),
                file_type: FileType::Dir,
                size: 0,
                mode: 0o755,
                nlink: 2,
                fs_type: "checkout",
            });
        }
        let class = self.check_rel_policy(rel, enforce_secret)?;
        match self.resolve_view(rel) {
            ResolvedEntry::DirtyFile { buf, mode, stable_ino } => Ok(Metadata {
                ino: self.retag_file_id(stable_ino), file_type: FileType::File, size: buf.size as u64, mode, nlink: 1, fs_type: "checkout",
            }),
            ResolvedEntry::CommittedFile { blob, mode, stable_ino } => Ok(Metadata {
                ino: self.retag_file_id(stable_ino), file_type: FileType::File, size: blob.size() as u64, mode, nlink: 1, fs_type: "checkout",
            }),
            ResolvedEntry::LayerDir { mode, stable_ino } => Ok(Metadata {
                ino: self.retag_file_id(stable_ino), file_type: FileType::Dir, size: 0, mode, nlink: 2, fs_type: "checkout",
            }),
            ResolvedEntry::Missing => Err(CheckoutError::NotFound),
            ResolvedEntry::Base(base_rel) => {
                let abs = self.resolve_base_abs(class, &base_rel, enforce_secret)?;
                let mut m = vfs::stat(&abs).map_err(CheckoutError::from)?;
                m.ino = encode_file_id(self.slot, self.generation, IdSpace::Base, m.ino);
                m.fs_type = "checkout";
                Ok(m)
            }
        }
    }

    pub(super) fn read_at(&mut self, rel: &str, offset: u64, buf: &mut [u8], enforce_secret: bool) -> Result<usize, CheckoutError> {
        let norm = normalize_rel_path(rel)?;
        let class = self.check_rel_policy(&norm, enforce_secret)?;
        match self.resolve_view(&norm) {
            ResolvedEntry::DirtyFile { buf: wb, .. } => Ok(wb.read_at(offset as usize, buf)),
            ResolvedEntry::CommittedFile { blob, .. } => Ok(blob.read_at(offset as usize, buf)),
            ResolvedEntry::LayerDir { .. } => Err(CheckoutError::InvalidPath),
            ResolvedEntry::Missing => Err(CheckoutError::NotFound),
            ResolvedEntry::Base(base_rel) => {
                let abs = self.resolve_base_abs(class, &base_rel, enforce_secret)?;
                vfs::read_at(&abs, offset, buf).map_err(CheckoutError::from)
            }
        }
    }

    fn ensure_dirty_file_for_write(&mut self, rel_s: &str, enforce_secret: bool) -> Result<(), CheckoutError> {
        if matches!(self.dirty.entries.get(rel_s), Some(DirtyEntry::File { .. })) {
            return Ok(());
        }
        enum Plan {
            Committed(CasBlobRef, u16, u64),
            Base(String, u16, u64, usize),
        }
        let plan = match self.resolve_view(rel_s) {
            ResolvedEntry::DirtyFile { .. } => return Ok(()),
            ResolvedEntry::CommittedFile { blob, mode, stable_ino } => {
                Plan::Committed(blob.clone(), mode, self.retag_file_id(stable_ino))
            }
            ResolvedEntry::LayerDir { .. } => return Err(CheckoutError::InvalidPath),
            ResolvedEntry::Missing => return Err(CheckoutError::NotFound),
            ResolvedEntry::Base(base_rel) => {
                let class = self.check_rel_policy(rel_s, enforce_secret)?;
                let abs = self.resolve_base_abs(class, &base_rel, enforce_secret)?;
                let meta = vfs::stat(&abs).map_err(CheckoutError::from)?;
                if meta.file_type == FileType::Dir {
                    return Err(CheckoutError::InvalidPath);
                }
                let ino = encode_file_id(self.slot, self.generation, IdSpace::Base, meta.ino);
                Plan::Base(abs, meta.mode, ino, meta.size as usize)
            }
        };

        let entry = match plan {
            Plan::Committed(blob, mode, stable_ino) => {
                let needed = blob.page_count();
                self.ledger.try_charge_delta(needed, self.wt_id, "wt_copy_up quota exceeded")?;
                let wb = blob.copy_to_write_buffer().inspect_err(|_| self.ledger.release_delta(needed))?;
                DirtyEntry::File { buf: wb, mode, stable_ino }
            }
            Plan::Base(abs, mode, stable_ino, size) => {
                let needed = size.div_ceil(PAGE_SIZE_4K as usize);
                self.ledger.try_charge_delta(needed, self.wt_id, "wt_copy_up quota exceeded")?;
                let mut charged = needed;
                let mut wb = WriteBuffer::new();
                let ledger = &mut self.ledger;
                let wt_id = self.wt_id;
                let res = vfs_stream_4k(&abs, |off, slice| {
                    let end = (off as usize)
                        .checked_add(slice.len())
                        .ok_or(CheckoutError::QuotaExceeded)?;
                    let req_pages = if slice.is_empty() {
                        charged
                    } else {
                        end.div_ceil(PAGE_SIZE_4K as usize)
                    };
                    if req_pages > charged {
                        ledger.try_charge_delta(
                            req_pages - charged,
                            wt_id,
                            "wt_copy_up quota exceeded",
                        )?;
                        charged = req_pages;
                    }
                    wb.write_at(off as usize, slice).map(|_| ())
                });
                if let Err(e) = res {
                    ledger.release_delta(charged);
                    return Err(e);
                }
                DirtyEntry::File { buf: wb, mode, stable_ino }
            }
        };
        self.dirty.entries.insert(String::from(rel_s), entry);
        self.reconcile_ledger();
        Ok(())
    }

    pub(super) fn replace_file_atomic(&mut self, norm: &str, data: &[u8], enforce_secret: bool) -> Result<usize, CheckoutError> {
        self.ensure_mutable_branch()?;
        let _ = self.check_rel_policy(norm, enforce_secret)?;
        let (mode, stable_ino) = match self.lookup(norm, enforce_secret) {
            Ok(meta) if meta.file_type == FileType::Dir => return Err(CheckoutError::InvalidPath),
            Ok(meta) => (meta.mode, meta.ino),
            Err(_) => {
                self.ensure_parent_dir_exists(norm, enforce_secret)?;
                (0o644, self.alloc_synth_ino(IdSpace::Upper))
            }
        };
        let old_pages = match self.dirty.entries.get(norm) {
            Some(DirtyEntry::File { buf, .. }) => buf.page_count(),
            _ => 0,
        };
        let extra = data.len().div_ceil(PAGE_SIZE_4K as usize).saturating_sub(old_pages);
        self.ledger.try_charge_delta(extra, self.wt_id, "wt_mem_tier quota exceeded")?;

        let mut wb = WriteBuffer::new();
        let written = if data.is_empty() {
            0
        } else {
            wb.write_at(0, data).inspect_err(|_| self.ledger.release_delta(extra))?
        };
        self.dirty.entries.insert(String::from(norm), DirtyEntry::File { buf: wb, mode, stable_ino });
        self.reconcile_ledger();
        self.note_branch_mutation(norm);
        Ok(written)
    }

    pub(super) fn chmod_file(&mut self, rel: &str, mode: u16) -> Result<(), CheckoutError> {
        self.ensure_mutable_branch()?;
        let norm = normalize_rel_path(rel)?;
        self.check_rel_policy(&norm, true)?;
        self.ensure_dirty_file_for_write(&norm, true)?;
        let Some(DirtyEntry::File { mode: current, .. }) = self.dirty.entries.get_mut(&norm) else {
            return Err(CheckoutError::InvalidPath);
        };
        *current = mode & 0o777;
        self.note_branch_mutation(&norm);
        Ok(())
    }

    pub(super) fn write_at(&mut self, rel: &str, offset: u64, data: &[u8], enforce_secret: bool) -> Result<usize, CheckoutError> {
        self.ensure_mutable_branch()?;
        let norm = normalize_rel_path(rel)?;
        let _ = self.check_rel_policy(&norm, enforce_secret)?;
        self.ensure_dirty_file_for_write(&norm, enforce_secret)?;

        let old_pages = match self.dirty.entries.get(&norm) {
            Some(DirtyEntry::File { buf, .. }) => buf.page_count(),
            _ => return Err(CheckoutError::InvalidPath),
        };
        let end = (offset as usize).checked_add(data.len()).ok_or(CheckoutError::QuotaExceeded)?;
        let needed = if data.is_empty() { old_pages } else { end.div_ceil(PAGE_SIZE_4K as usize) };
        let extra = needed.saturating_sub(old_pages);
        self.ledger.try_charge_delta(extra, self.wt_id, "wt_mem_tier quota exceeded")?;

        let res = match self.dirty.entries.get_mut(&norm) {
            Some(DirtyEntry::File { buf, .. }) => buf.write_at(offset as usize, data),
            _ => Err(CheckoutError::InvalidPath),
        };
        let n = res.inspect_err(|_| self.ledger.release_delta(extra))?;
        self.reconcile_ledger();
        self.note_branch_mutation(&norm);
        Ok(n)
    }

    fn prepare_new_entry(&mut self, norm: &str, enforce_secret: bool) -> Result<u64, CheckoutError> {
        self.ensure_mutable_branch()?;
        let _ = self.check_rel_policy(norm, enforce_secret)?;
        self.ensure_parent_dir_exists(norm, enforce_secret)?;
        if self.lookup(norm, enforce_secret).is_ok() {
            return Err(CheckoutError::AlreadyExists);
        }
        Ok(self.alloc_synth_ino(IdSpace::Upper))
    }

    pub(super) fn create(&mut self, rel: &str, mode: u16, enforce_secret: bool) -> Result<Metadata, CheckoutError> {
        let norm = normalize_rel_path(rel)?;
        let stable_ino = self.prepare_new_entry(&norm, enforce_secret)?;
        let key = norm.clone();
        self.dirty.entries.insert(norm, DirtyEntry::File { buf: WriteBuffer::new(), mode, stable_ino });
        self.note_branch_mutation(&key);
        Ok(Metadata { ino: stable_ino, file_type: FileType::File, size: 0, mode, nlink: 1, fs_type: "checkout" })
    }

    pub(super) fn mkdir(&mut self, rel: &str, mode: u16, enforce_secret: bool) -> Result<Metadata, CheckoutError> {
        let norm = normalize_rel_path_allow_root(rel)?;
        if norm.is_empty() {
            return Err(CheckoutError::AlreadyExists);
        }
        let stable_ino = self.prepare_new_entry(&norm, enforce_secret)?;
        let prefix = alloc::format!("{}/", norm);
        self.dirty.redirects.retain(|k, _| k.as_str() != norm && !k.starts_with(&prefix));
        let key = norm.clone();
        self.dirty.entries.insert(norm, DirtyEntry::Dir { mode, stable_ino, opaque: true });
        self.note_branch_mutation(&key);
        Ok(Metadata { ino: stable_ino, file_type: FileType::Dir, size: 0, mode, nlink: 2, fs_type: "checkout" })
    }

    pub(super) fn truncate(&mut self, rel: &str, new_size: u64, enforce_secret: bool) -> Result<(), CheckoutError> {
        self.ensure_mutable_branch()?;
        let norm = normalize_rel_path(rel)?;
        let _ = self.check_rel_policy(&norm, enforce_secret)?;
        self.ensure_dirty_file_for_write(&norm, enforce_secret)?;

        let old_pages = match self.dirty.entries.get(&norm) {
            Some(DirtyEntry::File { buf, .. }) => buf.page_count(),
            _ => return Err(CheckoutError::InvalidPath),
        };
        let extra = (new_size as usize).div_ceil(PAGE_SIZE_4K as usize).saturating_sub(old_pages);
        self.ledger.try_charge_delta(extra, self.wt_id, "wt_mem_tier quota exceeded")?;

        let res = match self.dirty.entries.get_mut(&norm) {
            Some(DirtyEntry::File { buf, .. }) => buf.truncate(new_size as usize),
            _ => Err(CheckoutError::InvalidPath),
        };
        res.inspect_err(|_| self.ledger.release_delta(extra))?;
        self.reconcile_ledger();
        self.note_branch_mutation(&norm);
        Ok(())
    }

    pub(super) fn unlink(&mut self, rel: &str, enforce_secret: bool) -> Result<(), CheckoutError> {
        self.ensure_mutable_branch()?;
        let norm = normalize_rel_path(rel)?;
        let _ = self.check_rel_policy(&norm, enforce_secret)?;
        let meta = self.lookup(&norm, enforce_secret)?;
        if meta.file_type == FileType::Dir {
            if !self.readdir(&norm, false)?.is_empty() {
                return Err(CheckoutError::NotEmpty);
            }
            let prefix = alloc::format!("{}/", norm);
            self.dirty.redirects.retain(|k, _| k.as_str() != norm && !k.starts_with(&prefix));
            self.dirty.entries.retain(|k, _| !k.starts_with(&prefix));
        }
        let key = norm.clone();
        self.dirty.entries.insert(norm, DirtyEntry::Whiteout);
        self.reconcile_ledger();
        self.note_branch_mutation(&key);
        Ok(())
    }

    pub(super) fn rename(&mut self, old_rel: &str, new_rel: &str, enforce_secret: bool) -> Result<(), CheckoutError> {
        self.ensure_mutable_branch()?;
        let old_norm = normalize_rel_path(old_rel)?;
        let new_norm = normalize_rel_path(new_rel)?;
        let (old_rel, new_rel) = (old_norm.as_str(), new_norm.as_str());
        let old_prefix = alloc::format!("{}/", old_rel);
        if old_rel == new_rel || new_rel.starts_with(&old_prefix) {
            return Err(CheckoutError::InvalidPath);
        }
        let old_class = self.check_rel_policy(old_rel, enforce_secret)?;
        let new_class = self.check_rel_policy(new_rel, enforce_secret)?;
        if old_class != new_class {
            return Err(CheckoutError::AccessDenied);
        }
        let old_meta = self.lookup(old_rel, enforce_secret)?;
        self.ensure_parent_dir_exists(new_rel, enforce_secret)?;

        if old_meta.file_type == FileType::Dir {
            if self.lookup(new_rel, enforce_secret).is_ok() {
                return Err(CheckoutError::AlreadyExists);
            }
            let old_was_opaque = matches!(self.dirty.entries.get(old_rel), Some(DirtyEntry::Dir { opaque: true, .. }));
            let origin = apply_redirects(old_rel, &self.dirty.redirects);
            let new_prefix = alloc::format!("{}/", new_rel);
            self.dirty.redirects.retain(|k, _| k.as_str() != new_rel && !k.starts_with(&new_prefix));
            self.dirty.entries.retain(|k, _| k.as_str() != new_rel && !k.starts_with(&new_prefix));

            let moved_entries: Vec<String> = self.dirty.entries.keys()
                .filter(|k| k.as_str() == old_rel || k.starts_with(&old_prefix)).cloned().collect();
            for k in moved_entries {
                if let Some(v) = self.dirty.entries.remove(&k) {
                    let dst = if k == old_rel { new_norm.clone() } else { alloc::format!("{}{}", new_rel, &k[old_rel.len()..]) };
                    self.dirty.entries.insert(dst, v);
                }
            }
            let moved_redirs: Vec<String> = self.dirty.redirects.keys()
                .filter(|k| k.as_str() == old_rel || k.starts_with(&old_prefix)).cloned().collect();
            let mut had_exact = false;
            for k in moved_redirs {
                if let Some(t) = self.dirty.redirects.remove(&k) {
                    let dst = if k == old_rel { had_exact = true; new_norm.clone() } else { alloc::format!("{}{}", new_rel, &k[old_rel.len()..]) };
                    self.dirty.redirects.insert(dst, t);
                }
            }
            if !old_was_opaque && !had_exact { self.dirty.redirects.insert(new_norm.clone(), origin); }
            if !matches!(self.dirty.entries.get(&new_norm), Some(DirtyEntry::Dir { .. })) {
                self.dirty.entries.insert(new_norm, DirtyEntry::Dir { mode: old_meta.mode, stable_ino: old_meta.ino, opaque: old_was_opaque });
            }
            self.dirty.entries.insert(old_norm, DirtyEntry::Whiteout);
            self.reconcile_ledger();
            self.note_branch_mutation("");
            return Ok(());
        }

        if self.lookup(new_rel, enforce_secret).is_ok_and(|m| m.file_type == FileType::Dir) {
            return Err(CheckoutError::InvalidPath);
        }
        self.ensure_dirty_file_for_write(old_rel, enforce_secret)?;
        let new_prefix = alloc::format!("{}/", new_rel);
        self.dirty.redirects.retain(|k, _| k.as_str() != new_rel && !k.starts_with(&new_prefix));
        let entry = self.dirty.entries.remove(old_rel).ok_or(CheckoutError::NotFound)?;
        self.touched_seq = self.touched_seq.saturating_add(1);
        let next_gen = current_change_epoch();
        self.branch_gen = next_gen;
        self.record_file_gen_bounded(old_rel, next_gen);
        self.record_file_gen_bounded(new_rel, next_gen);
        self.dirty.entries.insert(new_norm, entry);
        self.dirty.entries.insert(old_norm, DirtyEntry::Whiteout);
        self.reconcile_ledger();
        Ok(())
    }

    pub(super) fn readdir(&mut self, rel: &str, enforce_secret: bool) -> Result<Vec<DirEntry>, CheckoutError> {
        self.readdir_bounded(rel, enforce_secret, usize::MAX).map(|(v, _)| v)
    }

    pub(super) fn readdir_bounded(
        &mut self,
        rel: &str,
        enforce_secret: bool,
        max_entries: usize,
    ) -> Result<(Vec<DirEntry>, bool), CheckoutError> {
        let norm = normalize_rel_path_allow_root(rel)?;
        let rel = norm.as_str();
        if !rel.is_empty() && self.lookup(rel, enforce_secret)?.file_type != FileType::Dir {
            return Err(CheckoutError::InvalidPath);
        }

        let mut merged: BTreeMap<String, (u64, FileType)> = BTreeMap::new();
        let mut scratch = String::new();
        let mut truncated = false;

        collect_layer_children_bounded(
            &self.dirty.entries, rel, self.slot, self.generation, None, "", &mut scratch,
            &mut merged, max_entries, &mut truncated,
            |v| match v {
                DirtyEntry::File { stable_ino, .. } => Some((*stable_ino, FileType::File)),
                DirtyEntry::Dir { stable_ino, .. } => Some((*stable_ino, FileType::Dir)),
                DirtyEntry::Whiteout => None,
            },
        )?;
        let dirty_redir = find_longest_redirect(rel, &self.dirty.redirects);
        let mut stop_lower = truncated || is_dir_blocked_in_layer(&self.dirty.entries, rel, dirty_redir.map(|(n, _)| n));
        let head_dir = dirty_redir.map_or_else(|| String::from(rel), |(n, o)| rewrite_with_redirect(rel, n, o));

        let mut base_dir = head_dir.clone();
        if !stop_lower && let Some(head) = self.history.head_manifest() {
            collect_layer_children_bounded(
                &head.entries, &head_dir, self.slot, self.generation,
                Some(&self.dirty.entries), rel, &mut scratch, &mut merged, max_entries, &mut truncated,
                |v| match v {
                    TreeEntry::File { stable_ino, .. } => Some((*stable_ino, FileType::File)),
                    TreeEntry::Dir { stable_ino, .. } => Some((*stable_ino, FileType::Dir)),
                    TreeEntry::Whiteout => None,
                },
            )?;
            let head_redir = find_longest_redirect(&head_dir, &head.redirects);
            if truncated || is_dir_blocked_in_layer(&head.entries, &head_dir, head_redir.map(|(n, _)| n)) {
                stop_lower = true;
            } else if let Some((n, o)) = head_redir {
                base_dir = rewrite_with_redirect(&head_dir, n, o);
            }
        }

        if !stop_lower {
            let base_abs = self.safe_base_abs_path(&base_dir)?;
            let (slot, generation, fence_epoch) = (self.slot, self.generation, self.fence_epoch);
            let dirty_entries = &self.dirty.entries;
            let head_entries = self.history.head_manifest().map(|m| &m.entries);
            let mut fence_masks = 0u64;
            let (mut c_rel, mut b_rel, mut c_abs) = (String::new(), String::new(), String::new());

            let visit_res = vfs::readdir_visit(&base_abs, &mut |name, ino, file_type| {
                if merged.contains_key(name) || classify_path(name).is_hidden()
                    || key_exists_in_dir(dirty_entries, rel, name, &mut scratch).map_err(checkout_err_to_vfs)?
                    || head_entries.is_some_and(|he| key_exists_in_dir(he, &head_dir, name, &mut scratch).unwrap_or(true))
                {
                    return Ok(true);
                }
                build_child_path(&mut c_rel, rel, name).map_err(checkout_err_to_vfs)?;
                build_child_path(&mut b_rel, &base_dir, name).map_err(checkout_err_to_vfs)?;
                let (class, base_class) = (classify_path(&c_rel), classify_path(&b_rel));
                if class.is_hidden() || base_class.is_hidden() { return Ok(true); }
                if class.is_cache() || base_class.is_cache() {
                    build_child_path(&mut c_abs, if base_abs == "/" { "" } else { &base_abs }, name).map_err(checkout_err_to_vfs)?;
                    if base_abs == "/" { c_abs.insert(0, '/'); }
                    if host_path_epoch(&c_abs) >= fence_epoch {
                        fence_masks = fence_masks.saturating_add(1);
                        STAT_FENCE_MASKS.fetch_add(1, Ordering::AcqRel);
                        return Ok(true);
                    }
                }
                if merged.len() >= max_entries { truncated = true; return Ok(false); }
                let mut owned = String::new();
                owned.try_reserve(name.len()).map_err(|_| VfsError::QuotaExceeded)?;
                owned.push_str(name);
                merged.insert(owned, (encode_file_id(slot, generation, IdSpace::Base, ino), file_type));
                Ok(true)
            });
            self.cache_fence_masks = self.cache_fence_masks.saturating_add(fence_masks);
            if matches!(visit_res, Err(VfsError::QuotaExceeded)) {
                return Err(CheckoutError::QuotaExceeded);
            }
        }

        let mut out = Vec::new();
        out.try_reserve(merged.len()).map_err(|_| CheckoutError::QuotaExceeded)?;
        for (name, (ino, file_type)) in merged {
            out.push(DirEntry { name, ino, file_type });
        }
        Ok((out, truncated))
    }
}

fn build_child_path(buf: &mut String, dir: &str, name: &str) -> Result<(), CheckoutError> {
    buf.clear();
    let need = if dir.is_empty() { name.len() } else { dir.len() + 1 + name.len() };
    buf.try_reserve(need).map_err(|_| CheckoutError::QuotaExceeded)?;
    if !dir.is_empty() {
        buf.push_str(dir);
        buf.push('/');
    }
    buf.push_str(name);
    Ok(())
}

fn key_exists_in_dir<V>(entries: &BTreeMap<String, V>, dir_rel: &str, name: &str, scratch: &mut String) -> Result<bool, CheckoutError> {
    if entries.is_empty() {
        return Ok(false);
    }
    build_child_path(scratch, dir_rel, name)?;
    Ok(entries.contains_key(scratch.as_str()))
}

fn retag_raw_ino(slot: u16, generation: u32, raw_ino: u64) -> u64 {
    let (_, _, sp, val) = decode_file_id(raw_ino);
    let space = match sp { 0 => IdSpace::Base, 1 => IdSpace::Upper, _ => IdSpace::Frozen };
    encode_file_id(slot, generation, space, val)
}

#[allow(clippy::too_many_arguments)]
fn collect_layer_children_bounded<T, F>(
    entries: &BTreeMap<String, T>,
    dir_rel: &str,
    slot: u16,
    generation: u32,
    shadow: Option<&BTreeMap<String, DirtyEntry>>,
    shadow_dir: &str,
    scratch: &mut String,
    merged: &mut BTreeMap<String, (u64, FileType)>,
    max_entries: usize,
    truncated: &mut bool,
    extract: F,
) -> Result<(), CheckoutError>
where
    F: Fn(&T) -> Option<(u64, FileType)>,
{
    let prefix = if dir_rel.is_empty() { String::new() } else { alloc::format!("{}/", dir_rel) };
    let iter = if prefix.is_empty() {
        entries.range::<str, _>((core::ops::Bound::Unbounded, core::ops::Bound::Unbounded))
    } else {
        entries.range::<str, _>((core::ops::Bound::Included(prefix.as_str()), core::ops::Bound::Unbounded))
    };
    for (k, v) in iter {
        let rest = if prefix.is_empty() { k.as_str() } else if let Some(r) = k.strip_prefix(&prefix) { r } else { break };
        if rest.is_empty() || rest.contains('/') {
            continue;
        }
        let Some((raw_ino, ft)) = extract(v) else { continue };
        if merged.contains_key(rest) || classify_path(rest).is_hidden() {
            continue;
        }
        if let Some(sh) = shadow && key_exists_in_dir(sh, shadow_dir, rest, scratch)? {
            continue;
        }
        if merged.len() >= max_entries {
            *truncated = true;
            return Ok(());
        }
        let mut owned = String::new();
        owned.try_reserve(rest.len()).map_err(|_| CheckoutError::QuotaExceeded)?;
        owned.push_str(rest);
        merged.insert(owned, (retag_raw_ino(slot, generation, raw_ino), ft));
    }
    Ok(())
}
