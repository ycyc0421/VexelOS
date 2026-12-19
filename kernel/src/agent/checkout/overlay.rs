//! Checkout 叠加视图解析（Whiteout / `opaque` / Redirect）、目录遍历与文件读写操作。

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::fs::vfs::{self, DirEntry, FileType, Metadata, VfsError};
use crate::mm::addr::PAGE_SIZE_4K;

use super::{BranchStatus, Checkout};
use super::fence::{
    IdSpace, STAT_FENCE_MASKS, STAT_SECRET_DENIALS, current_change_epoch, decode_file_id,
    encode_file_id, host_path_epoch,
};
use super::mem_tier::{FrozenLayer, LayerEntry, MemTierFile};
use super::policy::{
    CheckoutError, checkout_err_to_vfs, classify_path, normalize_rel_path,
    normalize_rel_path_allow_root,
};


pub(super) enum ResolvedEntry<'a> {
    UpperFile(&'a MemTierFile),
    FrozenFile(&'a MemTierFile),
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

    /// 将来自 `FrozenLayer`（可能由父 Checkout 经 `fork` 继承）的 `stable_ino` 重标为本 Checkout 的 `(slot, generation)`，
    /// 保留 `(space, value)` 不变，确保 Copy-Up 与销毁后 `ESTALE` 严格绑定到本 Checkout 代际。
    #[inline]
    pub(super) fn retag_file_id(&self, raw_ino: u64) -> u64 {
        let (_, _, space_u8, val) = decode_file_id(raw_ino);
        let space = match space_u8 {
            0 => IdSpace::Base,
            1 => IdSpace::Upper,
            _ => IdSpace::Frozen,
        };
        encode_file_id(self.slot, self.generation, space, val)
    }

    pub(super) fn mem_pages(&self) -> usize {
        let upper_p = self.upper.mem_pages();
        let frozen_p: usize = self.frozen_layers.iter().map(|l| l.mem_pages()).sum();
        upper_p + frozen_p
    }

    pub(super) fn base_abs_path(&self, rel: &str) -> String {
        if rel.is_empty() {
            self.base.base_root.clone()
        } else if self.base.base_root == "/" {
            alloc::format!("/{}", rel)
        } else {
            alloc::format!("{}/{}", self.base.base_root, rel)
        }
    }

    /// 构造并防御校验基线绝对路径：严禁回落至 `/wt` 或 `/wt/...`（杜绝同线程重入 `REGISTRY.lock()` 死锁 Panic）。
    pub(super) fn safe_base_abs_path(&self, rel: &str) -> Result<String, CheckoutError> {
        let abs = self.base_abs_path(rel);
        let norm = vfs::normalize_path(&abs).map_err(|_| CheckoutError::InvalidPath)?;
        if norm == "/wt" || norm.starts_with("/wt/") {
            return Err(CheckoutError::InvalidPath);
        }
        Ok(norm)
    }

    #[inline]
    pub(super) fn parent_rel(rel: &str) -> Option<&str> {
        rel.rfind('/').map(|idx| &rel[..idx])
    }

    pub(super) fn ensure_parent_dir_exists(
        &mut self,
        rel: &str,
        enforce_secret: bool,
    ) -> Result<(), CheckoutError> {
        if let Some(parent) = Self::parent_rel(rel) {
            let pm = self.lookup(parent, enforce_secret)?;
            if pm.file_type != FileType::Dir {
                return Err(CheckoutError::InvalidPath);
            }
        }
        Ok(())
    }

    /// 在单层 `redirects` 中查找最长前缀匹配 `(new_dir, old_dir)`。
    pub(super) fn find_longest_redirect<'a>(
        rel: &str,
        redirects: &'a BTreeMap<String, String>,
    ) -> Option<(&'a str, &'a str)> {
        let mut best: Option<(&str, &str)> = None;
        for (new_dir, old_dir) in redirects.iter() {
            let matched = rel == new_dir.as_str()
                || rel
                    .strip_prefix(new_dir.as_str())
                    .is_some_and(|rest| rest.starts_with('/'));
            if matched {
                match best {
                    None => best = Some((new_dir.as_str(), old_dir.as_str())),
                    Some((prev_new, _)) if new_dir.len() > prev_new.len() => {
                        best = Some((new_dir.as_str(), old_dir.as_str()));
                    }
                    _ => {}
                }
            }
        }
        best
    }

    /// 沿单层 redirects 重写逻辑路径（支持 $O(1)$ 目录改名后无缝透传下层基线树）。
    pub(super) fn apply_redirects(rel: &str, redirects: &BTreeMap<String, String>) -> String {
        if let Some((new_dir, old_dir)) = Self::find_longest_redirect(rel, redirects) {
            Self::rewrite_with_redirect(rel, new_dir, old_dir)
        } else {
            String::from(rel)
        }
    }

    #[inline]
    pub(super) fn rewrite_with_redirect(rel: &str, new_dir: &str, old_dir: &str) -> String {
        if rel == new_dir {
            String::from(old_dir)
        } else {
            let tail = &rel[new_dir.len()..];
            alloc::format!("{}{}", old_dir, tail)
        }
    }

    /// 检查给定路径的真祖先是否在当前层阻断下层穿透：
    /// - 任何 `Whiteout` 或 `LayerEntry::File(_)` 祖先始终阻断（杜绝文件覆盖旧目录后幽灵复活下层子文件）；
    /// - 若存在显式重定向前缀 `redir_new_dir`，仅对 `redir_new_dir` 自身及严格位于其下的祖先检查 `opaque: true`，
    ///   绝不让位于 `redir_new_dir` 之上的 `opaque` 父目录阻断已显式重定向的子树（如 `mkdir("newdir"); rename("src", "newdir/src")`）。
    pub(super) fn is_blocked_by_ancestor(
        entries: &BTreeMap<String, LayerEntry>,
        path: &str,
        redir_new_dir: Option<&str>,
    ) -> bool {
        let min_opaque_len = redir_new_dir.map_or(0, str::len);
        let mut cur = path;
        while let Some(idx) = cur.rfind('/') {
            cur = &cur[..idx];
            match entries.get(cur) {
                Some(LayerEntry::Whiteout) | Some(LayerEntry::File(_)) => return true,
                Some(LayerEntry::Dir { opaque: true, .. }) if cur.len() >= min_opaque_len => {
                    return true;
                }
                _ => {}
            }
        }
        false
    }

    /// 检查目录自身或其祖先是否在当前层阻断 `readdir` 向下层穿透（遵循与 `is_blocked_by_ancestor` 相同的重定向豁免语义）。
    pub(super) fn is_dir_blocked_in_layer(
        entries: &BTreeMap<String, LayerEntry>,
        dir_rel: &str,
        redir_new_dir: Option<&str>,
    ) -> bool {
        let min_opaque_len = redir_new_dir.map_or(0, str::len);
        if !dir_rel.is_empty() {
            match entries.get(dir_rel) {
                Some(LayerEntry::Whiteout) | Some(LayerEntry::File(_)) => return true,
                Some(LayerEntry::Dir { opaque: true, .. }) if dir_rel.len() >= min_opaque_len => {
                    return true;
                }
                _ => {}
            }
        }
        Self::is_blocked_by_ancestor(entries, dir_rel, redir_new_dir)
    }

    /// 解析已规范化 `rel` 跨越 Upper -> Frozen(top..bottom) -> Base 的视图归属。
    pub(super) fn resolve_view<'a>(&'a self, rel: &str) -> ResolvedEntry<'a> {
        let mut cur = String::from(rel);

        // 1. 先查可写 Upper（先查精确命中，再匹配最长 redirect 并仅在 redirect 之下/自身检查 opaque）
        if let Some(entry) = self.upper.entries.get(&cur) {
            return match entry {
                LayerEntry::File(f) => ResolvedEntry::UpperFile(f),
                LayerEntry::Dir {
                    mode, stable_ino, ..
                } => ResolvedEntry::LayerDir {
                    mode: *mode,
                    stable_ino: *stable_ino,
                },
                LayerEntry::Whiteout => ResolvedEntry::Missing,
            };
        }
        let upper_redir = Self::find_longest_redirect(&cur, &self.upper.redirects);
        if Self::is_blocked_by_ancestor(
            &self.upper.entries,
            &cur,
            upper_redir.map(|(n, _)| n),
        ) {
            return ResolvedEntry::Missing;
        }
        if let Some((new_dir, old_dir)) = upper_redir {
            cur = Self::rewrite_with_redirect(&cur, new_dir, old_dir);
        }

        // 2. 自顶向下遍历不可变 Frozen 层
        for layer in self.frozen_layers.iter().rev() {
            if let Some(entry) = layer.entries.get(&cur) {
                return match entry {
                    LayerEntry::File(f) => ResolvedEntry::FrozenFile(f),
                    LayerEntry::Dir {
                        mode, stable_ino, ..
                    } => ResolvedEntry::LayerDir {
                        mode: *mode,
                        stable_ino: *stable_ino,
                    },
                    LayerEntry::Whiteout => ResolvedEntry::Missing,
                };
            }
            let layer_redir = Self::find_longest_redirect(&cur, &layer.redirects);
            if Self::is_blocked_by_ancestor(
                &layer.entries,
                &cur,
                layer_redir.map(|(n, _)| n),
            ) {
                return ResolvedEntry::Missing;
            }
            if let Some((new_dir, old_dir)) = layer_redir {
                cur = Self::rewrite_with_redirect(&cur, new_dir, old_dir);
            }
        }

        // 3. 落回基线文件系统（传递重映射后的基线相对路径 `cur`）
        ResolvedEntry::Base(cur)
    }

    /// 查询条目元数据（严格执行路径规范化 + 四类路径语义 + Change-Time Fence + 53-bit 带代际稳定 file_id）。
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
        let class = classify_path(rel);
        if class.is_hidden() {
            return Err(CheckoutError::NotFound);
        }
        if class.is_secret() && enforce_secret {
            self.secret_denials = self.secret_denials.saturating_add(1);
            STAT_SECRET_DENIALS.fetch_add(1, Ordering::AcqRel);
            return Err(CheckoutError::AccessDenied);
        }

        match self.resolve_view(rel) {
            ResolvedEntry::UpperFile(f) | ResolvedEntry::FrozenFile(f) => Ok(Metadata {
                ino: self.retag_file_id(f.stable_ino),
                file_type: FileType::File,
                size: f.size as u64,
                mode: f.mode,
                nlink: 1,
                fs_type: "checkout",
            }),
            ResolvedEntry::LayerDir { mode, stable_ino } => Ok(Metadata {
                ino: self.retag_file_id(stable_ino),
                file_type: FileType::Dir,
                size: 0,
                mode,
                nlink: 2,
                fs_type: "checkout",
            }),
            ResolvedEntry::Missing => Err(CheckoutError::NotFound),
            ResolvedEntry::Base(base_rel) => {
                let base_class = classify_path(&base_rel);
                if base_class.is_hidden() {
                    return Err(CheckoutError::NotFound);
                }
                if base_class.is_secret() && enforce_secret {
                    self.secret_denials = self.secret_denials.saturating_add(1);
                    STAT_SECRET_DENIALS.fetch_add(1, Ordering::AcqRel);
                    return Err(CheckoutError::AccessDenied);
                }
                let abs = self.safe_base_abs_path(&base_rel)?;
                if (class.is_cache() || base_class.is_cache())
                    && host_path_epoch(&abs) >= self.fence_epoch
                {
                    self.cache_fence_masks = self.cache_fence_masks.saturating_add(1);
                    STAT_FENCE_MASKS.fetch_add(1, Ordering::AcqRel);
                    return Err(CheckoutError::NotFound);
                }
                let mut m = vfs::stat(&abs).map_err(CheckoutError::from)?;
                m.ino = encode_file_id(self.slot, self.generation, IdSpace::Base, m.ino);
                m.fs_type = "checkout";
                Ok(m)
            }
        }
    }

    pub(super) fn read_at(
        &mut self,
        rel: &str,
        offset: u64,
        buf: &mut [u8],
        enforce_secret: bool,
    ) -> Result<usize, CheckoutError> {
        let norm = normalize_rel_path(rel)?;
        let rel = norm.as_str();
        let class = classify_path(rel);
        if class.is_hidden() {
            return Err(CheckoutError::NotFound);
        }
        if class.is_secret() && enforce_secret {
            self.secret_denials = self.secret_denials.saturating_add(1);
            STAT_SECRET_DENIALS.fetch_add(1, Ordering::AcqRel);
            return Err(CheckoutError::AccessDenied);
        }

        match self.resolve_view(rel) {
            ResolvedEntry::UpperFile(f) | ResolvedEntry::FrozenFile(f) => {
                Ok(f.read_at(offset as usize, buf))
            }
            ResolvedEntry::LayerDir { .. } => Err(CheckoutError::InvalidPath),
            ResolvedEntry::Missing => Err(CheckoutError::NotFound),
            ResolvedEntry::Base(base_rel) => {
                let base_class = classify_path(&base_rel);
                if base_class.is_hidden() {
                    return Err(CheckoutError::NotFound);
                }
                if base_class.is_secret() && enforce_secret {
                    self.secret_denials = self.secret_denials.saturating_add(1);
                    STAT_SECRET_DENIALS.fetch_add(1, Ordering::AcqRel);
                    return Err(CheckoutError::AccessDenied);
                }
                let abs = self.safe_base_abs_path(&base_rel)?;
                if (class.is_cache() || base_class.is_cache())
                    && host_path_epoch(&abs) >= self.fence_epoch
                {
                    self.cache_fence_masks = self.cache_fence_masks.saturating_add(1);
                    STAT_FENCE_MASKS.fetch_add(1, Ordering::AcqRel);
                    return Err(CheckoutError::NotFound);
                }
                vfs::read_at(&abs, offset, buf).map_err(CheckoutError::from)
            }
        }
    }

    /// 写时 Copy-Up 到本 Checkout Upper（保持本 Checkout 带代际的 `stable_ino` 严格不变！）。
    pub(super) fn ensure_upper_file_for_write(
        &mut self,
        rel: &str,
        enforce_secret: bool,
    ) -> Result<&mut MemTierFile, CheckoutError> {
        let rel_s = normalize_rel_path(rel)?;
        if !matches!(self.upper.entries.get(&rel_s), Some(LayerEntry::File(_))) {
            // 判定是否需要从 Frozen 或 Base 执行 Copy-Up
            let copy_src = match self.resolve_view(&rel_s) {
                ResolvedEntry::UpperFile(_) => unreachable!(),
                ResolvedEntry::FrozenFile(f) => {
                    let mut cloned = f.clone_into(self.owner_account.clone())?;
                    cloned.stable_ino = self.retag_file_id(f.stable_ino);
                    Some(cloned)
                }
                ResolvedEntry::LayerDir { .. } => return Err(CheckoutError::InvalidPath),
                ResolvedEntry::Missing => return Err(CheckoutError::NotFound),
                ResolvedEntry::Base(base_rel) => {
                    let class = classify_path(&rel_s);
                    let base_class = classify_path(&base_rel);
                    if class.is_hidden() || base_class.is_hidden() {
                        return Err(CheckoutError::NotFound);
                    }
                    if (class.is_secret() || base_class.is_secret()) && enforce_secret {
                        self.secret_denials = self.secret_denials.saturating_add(1);
                        STAT_SECRET_DENIALS.fetch_add(1, Ordering::AcqRel);
                        return Err(CheckoutError::AccessDenied);
                    }
                    let abs = self.safe_base_abs_path(&base_rel)?;
                    if (class.is_cache() || base_class.is_cache())
                        && host_path_epoch(&abs) >= self.fence_epoch
                    {
                        self.cache_fence_masks = self.cache_fence_masks.saturating_add(1);
                        STAT_FENCE_MASKS.fetch_add(1, Ordering::AcqRel);
                        return Err(CheckoutError::NotFound);
                    }
                    let base_meta = vfs::stat(&abs).map_err(CheckoutError::from)?;
                    if base_meta.file_type == FileType::Dir {
                        return Err(CheckoutError::InvalidPath);
                    }
                    let stable_ino =
                        encode_file_id(self.slot, self.generation, IdSpace::Base, base_meta.ino);
                    let mut mf =
                        MemTierFile::new(base_meta.mode, stable_ino, self.owner_account.clone());
                    let mut chunk = Vec::new();
                    chunk
                        .try_reserve_exact(PAGE_SIZE_4K as usize)
                        .map_err(|_| CheckoutError::QuotaExceeded)?;
                    chunk.resize(PAGE_SIZE_4K as usize, 0);
                    let mut off = 0u64;
                    loop {
                        let n = vfs::read_at(&abs, off, &mut chunk).map_err(CheckoutError::from)?;
                        if n == 0 {
                            break;
                        }
                        mf.write_at(off as usize, &chunk[..n])?;
                        off = off.saturating_add(n as u64);
                        if n < chunk.len() {
                            break;
                        }
                    }
                    Some(mf)
                }
            };
            if let Some(mf) = copy_src {
                self.upper.entries.insert(rel_s.clone(), LayerEntry::File(mf));
            }
        }
        match self.upper.entries.get_mut(&rel_s) {
            Some(LayerEntry::File(f)) => Ok(f),
            _ => Err(CheckoutError::InvalidPath),
        }
    }

    #[inline]
    fn ensure_mutable_branch(&self) -> Result<(), CheckoutError> {
        if self.status == BranchStatus::ConflictLost || self.status == BranchStatus::Aborted {
            return Err(CheckoutError::Conflict);
        }
        Ok(())
    }

    fn record_file_gen_bounded(&mut self, rel: &str, next_gen: u64) {
        if rel.is_empty() {
            self.file_gen_floor = self.file_gen_floor.max(next_gen);
            return;
        }
        if self.file_gens.len() >= 1024 && !self.file_gens.contains_key(rel) {
            let mut oldest: Vec<(u64, String)> = self
                .file_gens
                .iter()
                .map(|(k, &v)| (v, k.clone()))
                .collect();
            oldest.sort_by_key(|(v, _)| *v);
            let mut max_evicted = next_gen;
            for (g, k) in oldest.into_iter().take(256) {
                if g > max_evicted {
                    max_evicted = g;
                }
                self.file_gens.remove(&k);
            }
            self.file_gen_floor = self.file_gen_floor.max(max_evicted);
        }
        self.file_gens.insert(String::from(rel), next_gen);
    }

    #[inline]
    fn note_branch_mutation(&mut self, rel: &str) {
        self.touched_seq = self.touched_seq.saturating_add(1);
        let next_gen = current_change_epoch();
        self.branch_gen = next_gen;
        self.record_file_gen_bounded(rel, next_gen);
    }

    #[inline]
    fn note_branch_rename_files(&mut self, old_rel: &str, new_rel: &str) {
        self.touched_seq = self.touched_seq.saturating_add(1);
        let next_gen = current_change_epoch();
        self.branch_gen = next_gen;
        self.record_file_gen_bounded(old_rel, next_gen);
        self.record_file_gen_bounded(new_rel, next_gen);
    }

    /// 原子覆写分支内常规文件：先构造并写满新 `MemTierFile`（配额满直接失败且原文件完好无损），
    /// 写入全部成功后再原子替换 `upper.entries` 并推进单调版本代数。
    pub(super) fn replace_file_atomic(
        &mut self,
        norm: &str,
        data: &[u8],
        enforce_secret: bool,
    ) -> Result<usize, CheckoutError> {
        self.ensure_mutable_branch()?;
        let class = classify_path(norm);
        if class.is_hidden() {
            return Err(CheckoutError::NotFound);
        }
        if class.is_secret() && enforce_secret {
            self.secret_denials = self.secret_denials.saturating_add(1);
            STAT_SECRET_DENIALS.fetch_add(1, Ordering::AcqRel);
            return Err(CheckoutError::AccessDenied);
        }
        let (mode, stable_ino) = match self.lookup(norm, enforce_secret) {
            Ok(meta) => {
                if meta.file_type == FileType::Dir {
                    return Err(CheckoutError::InvalidPath);
                }
                (meta.mode, meta.ino)
            }
            Err(_) => {
                self.ensure_parent_dir_exists(norm, enforce_secret)?;
                (0o644, self.alloc_synth_ino(IdSpace::Upper))
            }
        };
        let mut mf = MemTierFile::new(mode, stable_ino, self.owner_account.clone());
        let written = if data.is_empty() {
            0
        } else {
            mf.write_at(0, data)?
        };
        self.upper
            .entries
            .insert(String::from(norm), LayerEntry::File(mf));
        self.note_branch_mutation(norm);
        Ok(written)
    }

    pub(super) fn write_at(
        &mut self,
        rel: &str,
        offset: u64,
        data: &[u8],
        enforce_secret: bool,
    ) -> Result<usize, CheckoutError> {
        self.ensure_mutable_branch()?;
        let norm = normalize_rel_path(rel)?;
        let rel = norm.as_str();
        let class = classify_path(rel);
        if class.is_hidden() {
            return Err(CheckoutError::NotFound);
        }
        if class.is_secret() && enforce_secret {
            self.secret_denials = self.secret_denials.saturating_add(1);
            STAT_SECRET_DENIALS.fetch_add(1, Ordering::AcqRel);
            return Err(CheckoutError::AccessDenied);
        }
        let f = self.ensure_upper_file_for_write(rel, enforce_secret)?;
        let n = f.write_at(offset as usize, data)?;
        self.note_branch_mutation(rel);
        Ok(n)
    }

    pub(super) fn create(&mut self, rel: &str, mode: u16, enforce_secret: bool) -> Result<Metadata, CheckoutError> {
        self.ensure_mutable_branch()?;
        let norm = normalize_rel_path(rel)?;
        let rel = norm.as_str();
        let class = classify_path(rel);
        if class.is_hidden() {
            return Err(CheckoutError::NotFound);
        }
        if class.is_secret() && enforce_secret {
            self.secret_denials = self.secret_denials.saturating_add(1);
            STAT_SECRET_DENIALS.fetch_add(1, Ordering::AcqRel);
            return Err(CheckoutError::AccessDenied);
        }
        self.ensure_parent_dir_exists(rel, enforce_secret)?;
        if self.lookup(rel, enforce_secret).is_ok() {
            return Err(CheckoutError::AlreadyExists);
        }
        let stable_ino = self.alloc_synth_ino(IdSpace::Upper);
        let mf = MemTierFile::new(mode, stable_ino, self.owner_account.clone());
        let rel_key = norm.clone();
        self.upper.entries.insert(norm, LayerEntry::File(mf));
        self.note_branch_mutation(&rel_key);
        Ok(Metadata {
            ino: stable_ino,
            file_type: FileType::File,
            size: 0,
            mode,
            nlink: 1,
            fs_type: "checkout",
        })
    }

    pub(super) fn mkdir(&mut self, rel: &str, mode: u16, enforce_secret: bool) -> Result<Metadata, CheckoutError> {
        self.ensure_mutable_branch()?;
        let norm = normalize_rel_path_allow_root(rel)?;
        let rel = norm.as_str();
        if rel.is_empty() {
            return Err(CheckoutError::AlreadyExists);
        }
        let class = classify_path(rel);
        if class.is_hidden() {
            return Err(CheckoutError::NotFound);
        }
        if class.is_secret() && enforce_secret {
            self.secret_denials = self.secret_denials.saturating_add(1);
            STAT_SECRET_DENIALS.fetch_add(1, Ordering::AcqRel);
            return Err(CheckoutError::AccessDenied);
        }
        self.ensure_parent_dir_exists(rel, enforce_secret)?;
        if self.lookup(rel, enforce_secret).is_ok() {
            return Err(CheckoutError::AlreadyExists);
        }
        // 新建目录在当前视图中必为空目录：强制 opaque=true 并清理可能残存的重定向，杜绝覆盖 Whiteout 后幽灵复活下层旧文件
        let prefix = alloc::format!("{}/", rel);
        self.upper
            .redirects
            .retain(|k, _| k.as_str() != rel && !k.starts_with(&prefix));
        let stable_ino = self.alloc_synth_ino(IdSpace::Upper);
        let rel_key = norm.clone();
        self.upper.entries.insert(
            norm,
            LayerEntry::Dir {
                mode,
                stable_ino,
                opaque: true,
            },
        );
        self.note_branch_mutation(&rel_key);
        Ok(Metadata {
            ino: stable_ino,
            file_type: FileType::Dir,
            size: 0,
            mode,
            nlink: 2,
            fs_type: "checkout",
        })
    }

    pub(super) fn truncate(&mut self, rel: &str, new_size: u64, enforce_secret: bool) -> Result<(), CheckoutError> {
        self.ensure_mutable_branch()?;
        let norm = normalize_rel_path(rel)?;
        let rel = norm.as_str();
        let class = classify_path(rel);
        if class.is_hidden() {
            return Err(CheckoutError::NotFound);
        }
        if class.is_secret() && enforce_secret {
            self.secret_denials = self.secret_denials.saturating_add(1);
            STAT_SECRET_DENIALS.fetch_add(1, Ordering::AcqRel);
            return Err(CheckoutError::AccessDenied);
        }
        let f = self.ensure_upper_file_for_write(rel, enforce_secret)?;
        f.truncate(new_size as usize)?;
        self.note_branch_mutation(rel);
        Ok(())
    }

    pub(super) fn unlink(&mut self, rel: &str, enforce_secret: bool) -> Result<(), CheckoutError> {
        self.ensure_mutable_branch()?;
        let norm = normalize_rel_path(rel)?;
        let rel = norm.as_str();
        let class = classify_path(rel);
        if class.is_hidden() {
            return Err(CheckoutError::NotFound);
        }
        if class.is_secret() && enforce_secret {
            self.secret_denials = self.secret_denials.saturating_add(1);
            STAT_SECRET_DENIALS.fetch_add(1, Ordering::AcqRel);
            return Err(CheckoutError::AccessDenied);
        }
        // 确认目标在当前视图中存在；若为非空目录则严格拒绝删除
        let meta = self.lookup(rel, enforce_secret)?;
        if meta.file_type == FileType::Dir {
            let children = self.readdir(rel, false)?;
            if !children.is_empty() {
                return Err(CheckoutError::NotEmpty);
            }
            let prefix = alloc::format!("{}/", rel);
            self.upper
                .redirects
                .retain(|k, _| k.as_str() != rel && !k.starts_with(&prefix));
            self.upper
                .entries
                .retain(|k, _| !k.starts_with(&prefix));
        }
        // 写入 Whiteout 墓碑（不伤基线；若 Upper 原本持有文件则在此直接释放其 Memory Tier 帧）
        let rel_key = norm.clone();
        self.upper.entries.insert(norm, LayerEntry::Whiteout);
        self.note_branch_mutation(&rel_key);
        Ok(())
    }

    /// $O(1)$ 目录逻辑重定向（重命名包含基线文件的目录无需搬运整棵子树）或文件重命名（保留 `stable_ino`）。
    pub(super) fn rename(&mut self, old_rel: &str, new_rel: &str, enforce_secret: bool) -> Result<(), CheckoutError> {
        self.ensure_mutable_branch()?;
        let old_norm = normalize_rel_path(old_rel)?;
        let new_norm = normalize_rel_path(new_rel)?;
        let old_rel = old_norm.as_str();
        let new_rel = new_norm.as_str();
        if old_rel == new_rel {
            return Err(CheckoutError::InvalidPath);
        }
        // 严禁将目录重命名至自身子树（防自嵌套破坏视图）
        let old_prefix = alloc::format!("{}/", old_rel);
        if new_rel.starts_with(&old_prefix) {
            return Err(CheckoutError::InvalidPath);
        }
        let old_class = classify_path(old_rel);
        let new_class = classify_path(new_rel);
        if old_class.is_hidden() || new_class.is_hidden() {
            return Err(CheckoutError::NotFound);
        }
        if enforce_secret && (old_class.is_secret() || new_class.is_secret()) {
            self.secret_denials = self.secret_denials.saturating_add(1);
            STAT_SECRET_DENIALS.fetch_add(1, Ordering::AcqRel);
            return Err(CheckoutError::AccessDenied);
        }

        let old_meta = self.lookup(old_rel, enforce_secret)?;
        self.ensure_parent_dir_exists(new_rel, enforce_secret)?;

        if old_meta.file_type == FileType::Dir {
            // 严禁跨 PathClass 目录重命名（如把 Cache/Secret/Hidden 目录重命名为 Source 绕过 Fence/Secret 策略）
            if old_class != new_class {
                return Err(CheckoutError::AccessDenied);
            }
            if self.lookup(new_rel, enforce_secret).is_ok() {
                return Err(CheckoutError::AlreadyExists);
            }
            // $O(1)$ 目录逻辑重定向：
            // 1. 记录 old_rel 的原始 opaque 标志与重定向原点；
            // 2. 清理目标路径 `new_norm` / `new_norm/*` 上可能残留的旧 Whiteout 与旧重定向；
            // 3. 迁移 Upper 中位于 old_rel 与 old_rel/* 的 entries 与 redirects；
            // 4. 非 opaque 目录在 redirects 中登记 new_rel -> lower_origin（不搬运任何基线文件）；
            // 5. 无条件确保 `new_norm` 为 `LayerEntry::Dir`（绝不用 `.or_insert()` 残留旧 Whiteout），并在 old_rel 放置 Whiteout。
            let old_was_opaque = matches!(
                self.upper.entries.get(old_rel),
                Some(LayerEntry::Dir { opaque: true, .. })
            );
            let origin = Self::apply_redirects(old_rel, &self.upper.redirects);

            let new_prefix = alloc::format!("{}/", new_rel);
            self.upper
                .redirects
                .retain(|k, _| k.as_str() != new_rel && !k.starts_with(&new_prefix));
            self.upper
                .entries
                .retain(|k, _| k.as_str() != new_rel && !k.starts_with(&new_prefix));

            let moved_keys: Vec<String> = self
                .upper
                .entries
                .keys()
                .filter(|k| k.as_str() == old_rel || k.starts_with(&old_prefix))
                .cloned()
                .collect();
            for k in moved_keys {
                if let Some(v) = self.upper.entries.remove(&k) {
                    if k == old_rel {
                        self.upper.entries.insert(new_norm.clone(), v);
                    } else {
                        let tail = &k[old_rel.len()..];
                        self.upper
                            .entries
                            .insert(alloc::format!("{}{}", new_rel, tail), v);
                    }
                }
            }

            // 同步迁移 upper.redirects 中的 old_rel 与 old_rel/* 嵌套子目录重定向键
            let moved_redir_keys: Vec<String> = self
                .upper
                .redirects
                .keys()
                .filter(|k| k.as_str() == old_rel || k.starts_with(&old_prefix))
                .cloned()
                .collect();
            let mut had_exact_redirect = false;
            for k in moved_redir_keys {
                if let Some(target) = self.upper.redirects.remove(&k) {
                    if k == old_rel {
                        had_exact_redirect = true;
                        self.upper.redirects.insert(new_norm.clone(), target);
                    } else {
                        let tail = &k[old_rel.len()..];
                        self.upper
                            .redirects
                            .insert(alloc::format!("{}{}", new_rel, tail), target);
                    }
                }
            }
            if !old_was_opaque && !had_exact_redirect {
                self.upper.redirects.insert(new_norm.clone(), origin);
            }

            if !matches!(
                self.upper.entries.get(&new_norm),
                Some(LayerEntry::Dir { .. })
            ) {
                self.upper.entries.insert(
                    new_norm,
                    LayerEntry::Dir {
                        mode: old_meta.mode,
                        stable_ino: old_meta.ino,
                        opaque: old_was_opaque,
                    },
                );
            }
            self.upper
                .entries
                .insert(old_norm, LayerEntry::Whiteout);
            self.note_branch_mutation("");
            return Ok(());
        }

        // 文件重命名：禁止将 Secret/Cache/Hidden 跨类别改名为其他类别绕过策略
        if old_class != new_class
            && (old_class.is_secret()
                || new_class.is_secret()
                || old_class.is_cache()
                || old_class.is_hidden()
                || new_class.is_hidden())
        {
            return Err(CheckoutError::AccessDenied);
        }
        // 文件重命名：禁止覆盖目录，触发 Copy-Up（若尚未在 Upper）并连同原 stable_ino 迁移至新路径 + 旧路径放 Whiteout
        if let Ok(dst_meta) = self.lookup(new_rel, enforce_secret)
            && dst_meta.file_type == FileType::Dir
        {
            return Err(CheckoutError::InvalidPath);
        }
        let _ = self.ensure_upper_file_for_write(old_rel, enforce_secret)?;
        let new_prefix = alloc::format!("{}/", new_rel);
        self.upper
            .redirects
            .retain(|k, _| k.as_str() != new_rel && !k.starts_with(&new_prefix));
        if let Some(entry) = self.upper.entries.remove(old_rel) {
            self.note_branch_rename_files(old_rel, new_rel);
            self.upper.entries.insert(new_norm, entry);
            self.upper
                .entries
                .insert(old_norm, LayerEntry::Whiteout);
            Ok(())
        } else {
            Err(CheckoutError::NotFound)
        }
    }

    /// 合并列出指定目录的可见子项（无界包装，供 VFS `WorktreeFs::readdir` 复用）。
    pub(super) fn readdir(&mut self, rel: &str, enforce_secret: bool) -> Result<Vec<DirEntry>, CheckoutError> {
        let (entries, _) = self.readdir_bounded(rel, enforce_secret, usize::MAX)?;
        Ok(entries)
    }

    /// 合并列出指定目录的可见子项，并在扫描循环内严格按 `max_entries` 前置截断（绝不先无界分配再截断）。
    /// 不预收集无界 Whiteout 集合或基线全量目录 `Vec`，通过更高层直接查表 + 流式 `vfs::readdir_visit`
    /// 将内存占用严格约束在 `O(max_entries)`。
    /// 自动过滤 `Hidden`、Whiteout、`opaque` 下层阻断、以及越过 `Change-Time Fence` 的宿主新 `Cache` 项，
    /// 返回 `(entries, truncated)`。
    pub(super) fn readdir_bounded(
        &mut self,
        rel: &str,
        enforce_secret: bool,
        max_entries: usize,
    ) -> Result<(Vec<DirEntry>, bool), CheckoutError> {
        let norm = normalize_rel_path_allow_root(rel)?;
        let rel = norm.as_str();
        if !rel.is_empty() {
            let m = self.lookup(rel, enforce_secret)?;
            if m.file_type != FileType::Dir {
                return Err(CheckoutError::InvalidPath);
            }
        }

        let mut merged: BTreeMap<String, (u64, FileType)> = BTreeMap::new();
        let mut higher_dirs: Vec<String> = Vec::new();
        higher_dirs
            .try_reserve(self.frozen_layers.len().saturating_add(1))
            .map_err(|_| CheckoutError::QuotaExceeded)?;
        let mut scratch = String::new();
        let mut truncated = false;

        // 1. 扫描 Upper 直接子项；先匹配最长 redirect，仅在 redirect 之下/自身检查 opaque（防 opaque 父目录阻断重定向子树）
        Self::collect_layer_children_bounded(
            &self.upper.entries,
            rel,
            self.slot,
            self.generation,
            &self.upper.entries,
            &self.frozen_layers,
            &higher_dirs,
            &mut scratch,
            &mut merged,
            max_entries,
            &mut truncated,
        )?;
        let upper_redir = Self::find_longest_redirect(rel, &self.upper.redirects);
        let mut stop_lower = truncated
            || Self::is_dir_blocked_in_layer(
                &self.upper.entries,
                rel,
                upper_redir.map(|(n, _)| n),
            );

        // 2. 扫描 Frozen 层（自顶向下，经过 redirects 映射，遇 opaque/Whiteout/File 或达到上限立即停止）
        let mut cur_dir = match upper_redir {
            Some((new_dir, old_dir)) => Self::rewrite_with_redirect(rel, new_dir, old_dir),
            None => String::from(rel),
        };
        if !stop_lower {
            let mut upper_dir_owned = String::new();
            upper_dir_owned
                .try_reserve(rel.len())
                .map_err(|_| CheckoutError::QuotaExceeded)?;
            upper_dir_owned.push_str(rel);
            higher_dirs.push(upper_dir_owned);

            for layer in self.frozen_layers.iter().rev() {
                Self::collect_layer_children_bounded(
                    &layer.entries,
                    &cur_dir,
                    self.slot,
                    self.generation,
                    &self.upper.entries,
                    &self.frozen_layers,
                    &higher_dirs,
                    &mut scratch,
                    &mut merged,
                    max_entries,
                    &mut truncated,
                )?;
                let layer_redir = Self::find_longest_redirect(&cur_dir, &layer.redirects);
                if truncated
                    || Self::is_dir_blocked_in_layer(
                        &layer.entries,
                        &cur_dir,
                        layer_redir.map(|(n, _)| n),
                    )
                {
                    stop_lower = true;
                    break;
                }
                let next_dir = match layer_redir {
                    Some((new_dir, old_dir)) => {
                        Self::rewrite_with_redirect(&cur_dir, new_dir, old_dir)
                    }
                    None => cur_dir.clone(),
                };
                higher_dirs.push(cur_dir);
                cur_dir = next_dir;
            }
        }

        // 3. 仅当未被 opaque/Whiteout/File/上限阻断时通过流式 `vfs::readdir_visit` 合并基线目录子项
        if !stop_lower {
            let base_abs = self.safe_base_abs_path(&cur_dir)?;
            let slot = self.slot;
            let generation = self.generation;
            let fence_epoch = self.fence_epoch;
            let upper_entries = &self.upper.entries;
            let frozen_layers = &self.frozen_layers;
            let mut fence_masks = 0u64;
            let mut child_rel_buf = String::new();
            let mut base_child_rel_buf = String::new();
            let mut child_abs_buf = String::new();
            let visit_res = vfs::readdir_visit(&base_abs, &mut |name, ino, file_type| {
                if merged.contains_key(name) {
                    return Ok(true);
                }
                // 仅靠末级目录项名即可零分配过滤 Hidden（父目录已通过 lookup 排除 Hidden）
                if classify_path(name).is_hidden() {
                    return Ok(true);
                }
                if Self::is_shadowed_by_higher_layers(
                    upper_entries,
                    frozen_layers,
                    &higher_dirs,
                    name,
                    &mut scratch,
                )
                .map_err(checkout_err_to_vfs)?
                {
                    return Ok(true);
                }
                child_rel_buf.clear();
                let need_rel = if rel.is_empty() {
                    name.len()
                } else {
                    rel.len() + 1 + name.len()
                };
                child_rel_buf
                    .try_reserve(need_rel)
                    .map_err(|_| VfsError::QuotaExceeded)?;
                if !rel.is_empty() {
                    child_rel_buf.push_str(rel);
                    child_rel_buf.push('/');
                }
                child_rel_buf.push_str(name);

                base_child_rel_buf.clear();
                let need_base_rel = if cur_dir.is_empty() {
                    name.len()
                } else {
                    cur_dir.len() + 1 + name.len()
                };
                base_child_rel_buf
                    .try_reserve(need_base_rel)
                    .map_err(|_| VfsError::QuotaExceeded)?;
                if !cur_dir.is_empty() {
                    base_child_rel_buf.push_str(&cur_dir);
                    base_child_rel_buf.push('/');
                }
                base_child_rel_buf.push_str(name);

                let class = classify_path(&child_rel_buf);
                let base_class = classify_path(&base_child_rel_buf);
                if class.is_hidden() || base_class.is_hidden() {
                    return Ok(true);
                }
                if class.is_cache() || base_class.is_cache() {
                    child_abs_buf.clear();
                    let need_abs = if base_abs == "/" {
                        1 + name.len()
                    } else {
                        base_abs.len() + 1 + name.len()
                    };
                    child_abs_buf
                        .try_reserve(need_abs)
                        .map_err(|_| VfsError::QuotaExceeded)?;
                    if base_abs != "/" {
                        child_abs_buf.push_str(&base_abs);
                    }
                    child_abs_buf.push('/');
                    child_abs_buf.push_str(name);
                    if host_path_epoch(&child_abs_buf) >= fence_epoch {
                        fence_masks = fence_masks.saturating_add(1);
                        STAT_FENCE_MASKS.fetch_add(1, Ordering::AcqRel);
                        return Ok(true);
                    }
                }
                if merged.len() >= max_entries {
                    truncated = true;
                    return Ok(false);
                }
                let mut owned = String::new();
                owned
                    .try_reserve(name.len())
                    .map_err(|_| VfsError::QuotaExceeded)?;
                owned.push_str(name);
                merged.insert(
                    owned,
                    (encode_file_id(slot, generation, IdSpace::Base, ino), file_type),
                );
                Ok(true)
            });
            self.cache_fence_masks = self.cache_fence_masks.saturating_add(fence_masks);
            match visit_res {
                Ok(()) | Err(VfsError::NotFound) => {}
                Err(VfsError::QuotaExceeded) => return Err(CheckoutError::QuotaExceeded),
                Err(_) => {}
            }
        }

        let mut out = Vec::new();
        out.try_reserve(merged.len())
            .map_err(|_| CheckoutError::QuotaExceeded)?;
        for (name, (ino, file_type)) in merged {
            out.push(DirEntry {
                name,
                ino,
                file_type,
            });
        }
        Ok((out, truncated))
    }

    /// 检查目录子项 `child_name` 是否已被更高层（`upper` 或更上层 `frozen_layers`）中的任意条目（含 `Whiteout`）屏蔽，
    /// 复用单个 `scratch` 缓冲，绝不预分配无界白出集合。
    pub(super) fn is_shadowed_by_higher_layers(
        upper_entries: &BTreeMap<String, LayerEntry>,
        frozen_layers: &[Arc<FrozenLayer>],
        higher_dirs: &[String],
        child_name: &str,
        scratch: &mut String,
    ) -> Result<bool, CheckoutError> {
        for (depth, dir_rel) in higher_dirs.iter().enumerate() {
            let entries = if depth == 0 {
                upper_entries
            } else {
                let frozen_idx = frozen_layers.len() - depth;
                &frozen_layers[frozen_idx].entries
            };
            if entries.is_empty() {
                continue;
            }
            scratch.clear();
            let need = if dir_rel.is_empty() {
                child_name.len()
            } else {
                dir_rel.len() + 1 + child_name.len()
            };
            scratch
                .try_reserve(need)
                .map_err(|_| CheckoutError::QuotaExceeded)?;
            if !dir_rel.is_empty() {
                scratch.push_str(dir_rel);
                scratch.push('/');
            }
            scratch.push_str(child_name);
            if entries.contains_key(scratch.as_str()) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn collect_layer_children_bounded(
        entries: &BTreeMap<String, LayerEntry>,
        dir_rel: &str,
        slot: u16,
        generation: u32,
        upper_entries: &BTreeMap<String, LayerEntry>,
        frozen_layers: &[Arc<FrozenLayer>],
        higher_dirs: &[String],
        scratch: &mut String,
        merged: &mut BTreeMap<String, (u64, FileType)>,
        max_entries: usize,
        truncated: &mut bool,
    ) -> Result<(), CheckoutError> {
        let prefix = if dir_rel.is_empty() {
            String::new()
        } else {
            let mut p = String::new();
            p.try_reserve(dir_rel.len() + 1)
                .map_err(|_| CheckoutError::QuotaExceeded)?;
            p.push_str(dir_rel);
            p.push('/');
            p
        };
        let iter: alloc::collections::btree_map::Range<'_, String, LayerEntry> =
            if prefix.is_empty() {
                entries.range::<str, _>((core::ops::Bound::Unbounded, core::ops::Bound::Unbounded))
            } else {
                entries.range::<str, _>((
                    core::ops::Bound::Included(prefix.as_str()),
                    core::ops::Bound::Unbounded,
                ))
            };
        for (k, v) in iter {
            let rest = if prefix.is_empty() {
                k.as_str()
            } else if let Some(r) = k.strip_prefix(&prefix) {
                r
            } else {
                break;
            };
            if rest.is_empty() || rest.contains('/') {
                continue;
            }
            if matches!(v, LayerEntry::Whiteout) {
                // Whiteout 仅在查表下层时由 `is_shadowed_by_higher_layers` 按需判定，此处零分配跳过
                continue;
            }
            if merged.contains_key(rest)
                || Self::is_shadowed_by_higher_layers(
                    upper_entries,
                    frozen_layers,
                    higher_dirs,
                    rest,
                    scratch,
                )?
            {
                continue;
            }
            if classify_path(rest).is_hidden() {
                continue;
            }
            if merged.len() >= max_entries {
                *truncated = true;
                return Ok(());
            }
            let (raw_ino, file_type) = match v {
                LayerEntry::File(f) => (f.stable_ino, FileType::File),
                LayerEntry::Dir { stable_ino, .. } => (*stable_ino, FileType::Dir),
                LayerEntry::Whiteout => unreachable!(),
            };
            let (_, _, sp, val) = decode_file_id(raw_ino);
            let space = match sp {
                0 => IdSpace::Base,
                1 => IdSpace::Upper,
                _ => IdSpace::Frozen,
            };
            let ino = encode_file_id(slot, generation, space, val);
            let mut owned = String::new();
            owned
                .try_reserve(rest.len())
                .map_err(|_| CheckoutError::QuotaExceeded)?;
            owned.push_str(rest);
            merged.insert(owned, (ino, file_type));
        }
        Ok(())
    }
}
