//! Checkout 三路冲突校验、活跃 `mmap` 预检、JBD2 原子落盘回滚与 `O(1)` `snap` 冻结。

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::fs::vfs::{self, FileType, VfsError};
use crate::sched;
use crate::sync::TaskMutex;
use crate::user::cap::{self, AuditEventKind, CapRights};

use super::{BranchStatus, Checkout, REGISTRY};
use super::fence::{
    STAT_CONFLICT_DENIALS, STAT_TOTAL_APPLIES, STAT_TOTAL_SNAPS, current_change_epoch,
    host_path_epoch, note_host_path_change,
};
use super::mem_tier::{
    CapturedSourceEntry, ChunkedBytes, FrozenLayer, SharedFrozenCharge, TrashItem, UpperLayer,
    vfs_copy_streaming, vfs_file_fingerprint_streaming,
};
use super::overlay::ResolvedEntry;
use super::policy::{
    CheckoutError, MAX_APPLY_SNAPSHOT_BYTES, MAX_FROZEN_LAYERS, MAX_REVIEWABLE_DIFFS,
    classify_path,
};


enum SourceChangeSource {
    CheckoutMemTier,
    BaseRedirect(String),
    BufferedRedirect(ChunkedBytes),
}

enum SourceChangeKind {
    ModifyOrCreate {
        source: SourceChangeSource,
        size: u64,
        mode: u16,
        fnv64: u64,
        crc32c: u32,
    },
    Delete {
        replaced_by_dir: bool,
    },
}

struct SourceChange {
    rel_path: String,
    kind: SourceChangeKind,
}


impl Checkout {
    /// 评估单条相对路径是否产生 `Source` 变更，返回 `Ok(Some('A' | 'M' | 'D'))`（零 `String` 克隆、零文件内容拷贝）。
    /// 对经目录重定向回落至基线的文件，严禁静默吞没 `stat` / 流式哈希读取错误，防止 `apply` 丢失重定向目标却提交旧路径删除。
    fn eval_source_diff_candidate(&self, rel: &str) -> Result<Option<char>, CheckoutError> {
        if !classify_path(rel).is_source() {
            return Ok(None);
        }
        match self.resolve_view(rel) {
            ResolvedEntry::UpperFile(f) | ResolvedEntry::FrozenFile(f) => {
                let (fnv, crc) = f.fingerprint_streaming();
                let src_mode = f.mode & 0o7777;
                let unchanged = self.base.sources.get(rel).is_some_and(|b| {
                    b.size == f.size as u64
                        && b.mode == src_mode
                        && b.fnv64 == fnv
                        && b.crc32c == crc
                });
                if unchanged {
                    Ok(None)
                } else if self.base.sources.contains_key(rel) {
                    Ok(Some('M'))
                } else {
                    Ok(Some('A'))
                }
            }
            ResolvedEntry::Base(base_rel) => {
                if base_rel != rel {
                    if !classify_path(&base_rel).is_source() {
                        return Ok(None);
                    }
                    if let Some(src_base) = self.base.sources.get(&base_rel) {
                        let unchanged = self.base.sources.get(rel).is_some_and(|b| {
                            b.size == src_base.size
                                && b.mode == src_base.mode
                                && b.fnv64 == src_base.fnv64
                                && b.crc32c == src_base.crc32c
                        });
                        if !unchanged {
                            return Ok(Some(if self.base.sources.contains_key(rel) {
                                'M'
                            } else {
                                'A'
                            }));
                        }
                        return Ok(None);
                    }
                    let abs = self.safe_base_abs_path(&base_rel)?;
                    match vfs::stat(&abs) {
                        Ok(meta) => {
                            if meta.file_type == FileType::File {
                                let (len, fnv, crc) = vfs_file_fingerprint_streaming(&abs)?;
                                let src_mode = meta.mode & 0o7777;
                                let unchanged = self.base.sources.get(rel).is_some_and(|b| {
                                    b.size == len
                                        && b.mode == src_mode
                                        && b.fnv64 == fnv
                                        && b.crc32c == crc
                                });
                                if !unchanged {
                                    return Ok(Some(if self.base.sources.contains_key(rel) {
                                        'M'
                                    } else {
                                        'A'
                                    }));
                                }
                            }
                        }
                        Err(VfsError::NotFound) => {
                            if self.base.sources.contains_key(rel) {
                                return Ok(Some('D'));
                            }
                        }
                        Err(e) => return Err(CheckoutError::from(e)),
                    }
                }
                Ok(None)
            }
            ResolvedEntry::Missing => {
                if self.base.sources.contains_key(rel) {
                    Ok(Some('D'))
                } else {
                    Ok(None)
                }
            }
            ResolvedEntry::LayerDir { .. } => {
                if self.base.sources.contains_key(rel) {
                    Ok(Some('D'))
                } else {
                    Ok(None)
                }
            }
        }
    }

    /// 将单条下层路径沿 `frozen_layers[start_layer..]` 与 `upper` 的 `redirects` 迭代正向投影，
    /// 逐条调用 `consider`，一旦 `truncated` 置位立即停止（无递归、O(1) 内核栈占用，工作队列使用 `try_reserve`）。
    fn visit_projected_layers<F>(
        &self,
        path: &str,
        start_layer: usize,
        truncated: &mut bool,
        consider: &mut F,
    ) -> Result<(), CheckoutError>
    where
        F: FnMut(&str, &mut bool) -> Result<(), CheckoutError>,
    {
        if *truncated || start_layer > self.frozen_layers.len() {
            return Ok(());
        }
        let max_layer = self.frozen_layers.len();
        let mut worklist: Vec<(String, usize)> = Vec::new();

        // 先直接遍历初始借用 `path`，仅当确实命中 redirect 时才分配投影路径并按需入队
        for layer_idx in start_layer..=max_layer {
            if *truncated {
                return Ok(());
            }
            let redirects = if layer_idx < max_layer {
                &self.frozen_layers[layer_idx].redirects
            } else {
                &self.upper.redirects
            };
            if redirects.is_empty() {
                continue;
            }
            for (new_dir, old_dir) in redirects.iter() {
                if *truncated {
                    return Ok(());
                }
                let tail = if path == old_dir.as_str() {
                    Some("")
                } else if path.len() > old_dir.len()
                    && path.starts_with(old_dir.as_str())
                    && path.as_bytes()[old_dir.len()] == b'/'
                {
                    Some(&path[old_dir.len()..])
                } else {
                    None
                };
                if let Some(tail) = tail {
                    let mut proj = String::new();
                    proj.try_reserve(new_dir.len() + tail.len())
                        .map_err(|_| CheckoutError::QuotaExceeded)?;
                    proj.push_str(new_dir);
                    proj.push_str(tail);
                    consider(&proj, truncated)?;
                    if *truncated {
                        return Ok(());
                    }
                    if layer_idx < max_layer {
                        worklist
                            .try_reserve(1)
                            .map_err(|_| CheckoutError::QuotaExceeded)?;
                        worklist.push((proj, layer_idx + 1));
                    }
                }
            }
        }

        // 迭代展开链式跨层目录重命名投影（严格 O(1) 内核栈深度）
        while let Some((cur_path, cur_start)) = worklist.pop() {
            if *truncated {
                return Ok(());
            }
            for layer_idx in cur_start..=max_layer {
                if *truncated {
                    return Ok(());
                }
                let redirects = if layer_idx < max_layer {
                    &self.frozen_layers[layer_idx].redirects
                } else {
                    &self.upper.redirects
                };
                if redirects.is_empty() {
                    continue;
                }
                for (new_dir, old_dir) in redirects.iter() {
                    if *truncated {
                        return Ok(());
                    }
                    let tail = if cur_path.as_str() == old_dir.as_str() {
                        Some("")
                    } else if cur_path.len() > old_dir.len()
                        && cur_path.starts_with(old_dir.as_str())
                        && cur_path.as_bytes()[old_dir.len()] == b'/'
                    {
                        Some(&cur_path[old_dir.len()..])
                    } else {
                        None
                    };
                    if let Some(tail) = tail {
                        let mut proj = String::new();
                        proj.try_reserve(new_dir.len() + tail.len())
                            .map_err(|_| CheckoutError::QuotaExceeded)?;
                        proj.push_str(new_dir);
                        proj.push_str(tail);
                        consider(&proj, truncated)?;
                        if *truncated {
                            return Ok(());
                        }
                        if layer_idx < max_layer {
                            worklist
                                .try_reserve(1)
                                .map_err(|_| CheckoutError::QuotaExceeded)?;
                            worklist.push((proj, layer_idx + 1));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// 前置有界、零拷贝流式汇总 `Source` 变更标签列表：
    /// 在扫描 `upper`/`frozen_layers`/`base.sources` 借用键时直接校验 `max_entries`（达到上限前绝不克隆所有候选路径，
    /// 全部容器/字符串分配均使用 `try_reserve`），返回 `(sorted_summary, truncated)`。
    pub(super) fn collect_source_diff_summary(
        &self,
        max_entries: usize,
    ) -> Result<(Vec<(char, String)>, bool), CheckoutError> {
        let mut found: BTreeMap<String, char> = BTreeMap::new();
        let mut truncated = false;

        let mut consider = |rel: &str, trunc: &mut bool| -> Result<(), CheckoutError> {
            if *trunc || found.contains_key(rel) {
                return Ok(());
            }
            let Some(tag) = self.eval_source_diff_candidate(rel)? else {
                return Ok(());
            };
            if found.len() >= max_entries {
                *trunc = true;
                return Ok(());
            }
            let mut owned = String::new();
            owned
                .try_reserve(rel.len())
                .map_err(|_| CheckoutError::QuotaExceeded)?;
            owned.push_str(rel);
            found.insert(owned, tag);
            Ok(())
        };

        // 1. 扫描 Upper 层键（已处于最终顶层命名空间，无需投影）
        for k in self.upper.entries.keys() {
            consider(k.as_str(), &mut truncated)?;
            if truncated {
                break;
            }
        }

        // 2. 自顶向下扫描 Frozen 层键（若更高层已含相同键则跳过直接评估，若有上层 redirects 则正向投影）
        let any_redirects = !self.upper.redirects.is_empty()
            || self.frozen_layers.iter().any(|l| !l.redirects.is_empty());
        if !truncated {
            for idx in (0..self.frozen_layers.len()).rev() {
                let higher_has_redirects = !self.upper.redirects.is_empty()
                    || self.frozen_layers[idx + 1..]
                        .iter()
                        .any(|l| !l.redirects.is_empty());
                for k in self.frozen_layers[idx].entries.keys() {
                    let shadowed = self.upper.entries.contains_key(k)
                        || self.frozen_layers[idx + 1..]
                            .iter()
                            .any(|l| l.entries.contains_key(k));
                    if !shadowed {
                        consider(k.as_str(), &mut truncated)?;
                        if truncated {
                            break;
                        }
                    }
                    if higher_has_redirects {
                        self.visit_projected_layers(
                            k.as_str(),
                            idx + 1,
                            &mut truncated,
                            &mut consider,
                        )?;
                        if truncated {
                            break;
                        }
                    }
                }
                if truncated {
                    break;
                }
            }
        }

        // 3. 扫描 Base 捕获键（若上层已显式覆盖则跳过直接评估；若有 redirects 则逐层正向投影）
        if !truncated {
            for k in self.base.sources.keys() {
                let shadowed = self.upper.entries.contains_key(k)
                    || self.frozen_layers.iter().any(|l| l.entries.contains_key(k));
                if !shadowed {
                    consider(k.as_str(), &mut truncated)?;
                    if truncated {
                        break;
                    }
                }
                if any_redirects {
                    self.visit_projected_layers(k.as_str(), 0, &mut truncated, &mut consider)?;
                    if truncated {
                        break;
                    }
                }
            }
        }

        let mut summary: Vec<(char, String)> = Vec::new();
        summary
            .try_reserve(found.len())
            .map_err(|_| CheckoutError::QuotaExceeded)?;
        for (rel, tag) in found {
            summary.push((tag, rel));
        }
        Ok((summary, truncated))
    }

    /// 将已经过 `MAX_REVIEWABLE_DIFFS` 硬上限校验的变更摘要构造成零内容拷贝的流式 `SourceChange` 计划。
    /// 严禁物化整文件 `Vec<u8>`（彻底杜绝 >4 MiB OOM Panic），对重定向源严格传播错误并拦截非 `Source` 类别。
    fn materialize_source_changes(
        &self,
        summary: Vec<(char, String)>,
    ) -> Result<Vec<SourceChange>, CheckoutError> {
        let mut changes = Vec::new();
        changes
            .try_reserve(summary.len())
            .map_err(|_| CheckoutError::QuotaExceeded)?;
        for (tag, rel) in summary {
            match self.resolve_view(&rel) {
                ResolvedEntry::UpperFile(f) | ResolvedEntry::FrozenFile(f) => {
                    let (fnv, crc) = f.fingerprint_streaming();
                    changes.push(SourceChange {
                        rel_path: rel,
                        kind: SourceChangeKind::ModifyOrCreate {
                            source: SourceChangeSource::CheckoutMemTier,
                            size: f.size as u64,
                            mode: f.mode,
                            fnv64: fnv,
                            crc32c: crc,
                        },
                    });
                }
                ResolvedEntry::Base(base_rel) => {
                    if base_rel != rel {
                        if !classify_path(&base_rel).is_source() {
                            continue;
                        }
                        let abs = self.safe_base_abs_path(&base_rel)?;
                        match vfs::stat(&abs) {
                            Ok(meta) if meta.file_type == FileType::File => {
                                let (len, fnv, crc) = vfs_file_fingerprint_streaming(&abs)?;
                                changes.push(SourceChange {
                                    rel_path: rel,
                                    kind: SourceChangeKind::ModifyOrCreate {
                                        source: SourceChangeSource::BaseRedirect(abs),
                                        size: len,
                                        mode: meta.mode,
                                        fnv64: fnv,
                                        crc32c: crc,
                                    },
                                });
                            }
                            Ok(_) => return Err(CheckoutError::InvalidPath),
                            Err(VfsError::NotFound)
                                if tag == 'D' && self.base.sources.contains_key(&rel) =>
                            {
                                changes.push(SourceChange {
                                    rel_path: rel,
                                    kind: SourceChangeKind::Delete {
                                        replaced_by_dir: false,
                                    },
                                });
                            }
                            Err(e) => return Err(CheckoutError::from(e)),
                        }
                    }
                }
                ResolvedEntry::Missing => {
                    if self.base.sources.contains_key(&rel) {
                        changes.push(SourceChange {
                            rel_path: rel,
                            kind: SourceChangeKind::Delete {
                                replaced_by_dir: false,
                            },
                        });
                    }
                }
                ResolvedEntry::LayerDir { .. } => {
                    if self.base.sources.contains_key(&rel) {
                        changes.push(SourceChange {
                            rel_path: rel,
                            kind: SourceChangeKind::Delete {
                                replaced_by_dir: true,
                            },
                        });
                    }
                }
            }
        }
        Ok(changes)
    }

    /// 在 `APPLY_LOCK` 保护下核验所有经目录 `Redirect` 回落至宿主机基线的 `ResolvedEntry::Base(base_rel)`（`base_rel != rel`）：
    /// 即使旧路径 `base_rel` 在 Upper 中被原位重建了同指纹文件而未出现在 `changes` 中，
    /// 仍强制核验宿主机实时 `base_rel` 为常规文件且四元组指纹与 `self.base.sources[base_rel]` 完全相等。
    fn verify_redirected_base_sources(&self, wt_id: u64) -> Result<(), CheckoutError> {
        let any_redirects = !self.upper.redirects.is_empty()
            || self.frozen_layers.iter().any(|l| !l.redirects.is_empty());
        if !any_redirects {
            return Ok(());
        }
        let mut redirected_srcs: Vec<String> = Vec::new();
        for k in self.base.sources.keys() {
            let mut dummy_trunc = false;
            let mut collect_src = |proj_rel: &str, _trunc: &mut bool| -> Result<(), CheckoutError> {
                if !classify_path(proj_rel).is_source() {
                    return Ok(());
                }
                if let ResolvedEntry::Base(base_rel) = self.resolve_view(proj_rel)
                    && base_rel != proj_rel
                    && classify_path(&base_rel).is_source()
                    && !redirected_srcs.iter().any(|s| s == &base_rel)
                {
                    redirected_srcs
                        .try_reserve(1)
                        .map_err(|_| CheckoutError::QuotaExceeded)?;
                    redirected_srcs.push(base_rel);
                }
                Ok(())
            };
            self.visit_projected_layers(k.as_str(), 0, &mut dummy_trunc, &mut collect_src)?;
        }

        for base_rel in &redirected_srcs {
            let Some(exp) = self.base.sources.get(base_rel.as_str()) else {
                return Err(record_apply_conflict(
                    wt_id,
                    "wt_apply redirect uncaptured base conflict",
                ));
            };
            let src_abs = self.safe_base_abs_path(base_rel)?;
            match vfs::stat(&src_abs) {
                Ok(meta) if meta.file_type == FileType::File => {
                    let (live_len, l_fnv, l_crc) = vfs_file_fingerprint_streaming(&src_abs)?;
                    if exp.size != live_len
                        || exp.mode != (meta.mode & 0o7777)
                        || exp.fnv64 != l_fnv
                        || exp.crc32c != l_crc
                    {
                        return Err(record_apply_conflict(
                            wt_id,
                            "wt_apply redirect source hash conflict",
                        ));
                    }
                }
                Ok(_) | Err(VfsError::NotFound) | Err(VfsError::NotDir) => {
                    return Err(record_apply_conflict(
                        wt_id,
                        "wt_apply redirect source missing/type conflict",
                    ));
                }
                Err(e) => return Err(CheckoutError::from(e)),
            }
        }
        Ok(())
    }

    /// $O(1)$ 冻结当前 Upper 为不可变层并开启新空 Upper（受 `MAX_FROZEN_LAYERS` 硬上限保护）。
    pub(super) fn snap(&mut self, next_snap_id: &mut u64) -> Result<u64, CheckoutError> {
        if self.frozen_layers.len() >= MAX_FROZEN_LAYERS {
            return Err(CheckoutError::LimitExceeded);
        }
        self.frozen_layers
            .try_reserve(1)
            .map_err(|_| CheckoutError::QuotaExceeded)?;
        let snap_id = *next_snap_id;
        *next_snap_id = next_snap_id.saturating_add(1);
        let frozen_upper = core::mem::replace(&mut self.upper, UpperLayer::new());
        self.frozen_layers
            .push(Arc::new(FrozenLayer::from_upper(snap_id, frozen_upper)));
        STAT_TOTAL_SNAPS.fetch_add(1, Ordering::AcqRel);
        Ok(snap_id)
    }
}

fn record_apply_conflict(wt_id: u64, reason: &'static str) -> CheckoutError {
    STAT_CONFLICT_DENIALS.fetch_add(1, Ordering::AcqRel);
    let pid = sched::current_tid_lockfree();
    cap::record_cap_event(
        pid,
        AuditEventKind::ConflictDenied,
        -1,
        wt_id,
        CapRights::EMPTY,
        CapRights::WRITE,
        reason,
    );
    CheckoutError::Conflict
}

/// 迭代核验宿主机目录目标 `abs` 是否属于合法的「清空目录内基线文件后替换为同名常规文件」：
/// - 若基线原本是常规文件（宿主并发换成了目录）、当前变更为 `Delete`、或目录及任一子目录 `host_path_epoch >= wt.fence_epoch`
///   （宿主在 Checkout 创建后并发新建/改动）、或目录子树下存在任何未被本次 `changes` 中 `Delete` 覆盖的现存宿主文件，
///   立即记录 `ConflictDenied` 并返回 `CheckoutError::Conflict` (`ECONFLICT`)；
/// - 合法时按自顶向下顺序返回待移除目录列表 `(dir_abs, dir_mode)`（Phase 2 逆序自底向上 `unlink`，回滚时逆序自顶向下 `mkdir`）。
fn validate_and_plan_dir_replacement(
    wt: &Checkout,
    wt_id: u64,
    ch: &SourceChange,
    abs: &str,
    base_was_file: bool,
    changes: &[SourceChange],
) -> Result<Vec<(String, u16)>, CheckoutError> {
    if base_was_file
        || matches!(ch.kind, SourceChangeKind::Delete { .. })
        || host_path_epoch(abs) >= wt.fence_epoch
    {
        return Err(record_apply_conflict(
            wt_id,
            "wt_apply 3-way dir target conflict",
        ));
    }

    let mut dirs_top_down: Vec<(String, u16)> = Vec::new();
    let mut worklist: Vec<(String, String)> = Vec::new();
    worklist
        .try_reserve(1)
        .map_err(|_| CheckoutError::QuotaExceeded)?;
    worklist.push((ch.rel_path.clone(), String::from(abs)));

    let mut scanned = 0usize;
    while let Some((cur_rel, cur_abs)) = worklist.pop() {
        if scanned >= MAX_REVIEWABLE_DIFFS.saturating_mul(2) {
            return Err(CheckoutError::TooManyChanges);
        }
        scanned += 1;
        let meta = match vfs::stat(&cur_abs) {
            Ok(m) => m,
            Err(VfsError::NotFound) | Err(VfsError::NotDir) => {
                return Err(record_apply_conflict(
                    wt_id,
                    "wt_apply 3-way dir subtree race",
                ));
            }
            Err(e) => return Err(CheckoutError::from(e)),
        };
        if meta.file_type != FileType::Dir || host_path_epoch(&cur_abs) >= wt.fence_epoch {
            return Err(record_apply_conflict(
                wt_id,
                "wt_apply 3-way dir subtree epoch conflict",
            ));
        }
        dirs_top_down
            .try_reserve(1)
            .map_err(|_| CheckoutError::QuotaExceeded)?;
        dirs_top_down.push((cur_abs.clone(), meta.mode & 0o7777));

        let entries = vfs::readdir(&cur_abs).map_err(CheckoutError::from)?;
        for e in entries {
            if e.name == "." || e.name == ".." {
                continue;
            }
            let child_rel = alloc::format!("{}/{}", cur_rel, e.name);
            let child_abs = alloc::format!("{}/{}", cur_abs, e.name);
            let child_meta = match vfs::stat(&child_abs) {
                Ok(m) => m,
                Err(VfsError::NotFound) | Err(VfsError::NotDir) => {
                    return Err(record_apply_conflict(
                        wt_id,
                        "wt_apply 3-way dir child race",
                    ));
                }
                Err(e) => return Err(CheckoutError::from(e)),
            };
            match child_meta.file_type {
                FileType::Dir => {
                    worklist
                        .try_reserve(1)
                        .map_err(|_| CheckoutError::QuotaExceeded)?;
                    worklist.push((child_rel, child_abs));
                }
                FileType::File => {
                    let scheduled_delete = changes.iter().any(|other| {
                        matches!(other.kind, SourceChangeKind::Delete { .. })
                            && other.rel_path == child_rel
                    });
                    if !scheduled_delete {
                        return Err(record_apply_conflict(
                            wt_id,
                            "wt_apply 3-way non-empty dir conflict",
                        ));
                    }
                }
                _ => {
                    return Err(record_apply_conflict(
                        wt_id,
                        "wt_apply 3-way special entry conflict",
                    ));
                }
            }
        }
    }

    Ok(dirs_top_down)
}

/// 全局 `apply` 串行化互斥锁（锁序严格在 `REGISTRY` 与 `AddressSpace` 之前，消除并发 `apply` / `SYS_MMAP_FILE` TOCTOU）。
static APPLY_LOCK: TaskMutex<()> = TaskMutex::new(());

/// 获取全局 `APPLY_LOCK` 门闩守卫（供 `SYS_MMAP_FILE` 与 `apply_checkout` 序列化，严格遵守 `APPLY_LOCK -> AddressSpace -> mmap_active_inodes` 锁序）。
pub fn lock_apply_gate() -> crate::sync::rt_mutex::TaskMutexGuard<'static, ()> {
    APPLY_LOCK.lock()
}


/// 统计指定 Checkout 中 `Source` 类的改动路径列表（前置有界、零拷贝逐页哈希，返回 `(entries, truncated)`，绝不包含 `Cache`、`Local`/`Secret` 或 `Hidden`）。
pub fn compute_diff_summary_by_id(
    wt_id: u64,
    max_entries: usize,
) -> Result<(Vec<(char, String)>, bool), CheckoutError> {
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id)?;
    wt.collect_source_diff_summary(max_entries)
}

/// 统计指定 Checkout 中 `Source` 类的改动路径列表（统一受 `MAX_REVIEWABLE_DIFFS = 512` 硬上限约束，返回 `(entries, truncated)`）。
pub fn diff_checkout(wt_id: u64) -> Result<(Vec<(char, String)>, bool), CheckoutError> {
    compute_diff_summary_by_id(wt_id, MAX_REVIEWABLE_DIFFS)
}

/// 三路哈希冲突检测原子 Compare-and-Apply：
/// 1. 获取全局 `APPLY_LOCK` 串行化三路校验与落盘（消除并发 `apply` TOCTOU）；
/// 2. 强制执行与 `diff` 相同的 `MAX_REVIEWABLE_DIFFS (512)` 硬上限：超出直接返回 `CheckoutError::TooManyChanges`，杜绝未审查变更静默提交；
/// 3. 阶段一（零写入冲突核验 + Before-Image 记录）：逐路径对比 `Base` 捕获指纹 vs 当前主树实时指纹；
///    任一路径冲突立即拒绝返回 `CheckoutError::Conflict` (`ECONFLICT`) 并写入 `F4` 审计环；
/// 4. 阶段二（先写新路径再删旧路径 + 含 `vfs::sync_all()` 在内的任一步失败自动全量回滚 + 刷新 `wt.base`）：
///    经 VFS / `ext4` JBD2 WAL 落盘并回读校验 FNV-1a + CRC32C，任一步（含 `sync_all`）失败立即按 before-image 恢复主树并保持 `wt.base` 不变。
pub fn apply_checkout(wt_id: u64) -> Result<usize, CheckoutError> {
    apply_checkout_checked(wt_id, None)
}

/// 带可选 Concord 预期代数护栏与 `First-Commit-Wins` 兄弟裁决的原子 Compare-and-Apply。
pub fn apply_checkout_checked(
    wt_id: u64,
    expected_gen: Option<u64>,
) -> Result<usize, CheckoutError> {
    let _apply_guard = APPLY_LOCK.lock();
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id)?;
    if wt.status == BranchStatus::ConflictLost || wt.status == BranchStatus::Aborted {
        STAT_CONFLICT_DENIALS.fetch_add(1, Ordering::AcqRel);
        let pid = sched::current_tid_lockfree();
        cap::record_cap_event(
            pid,
            AuditEventKind::ConflictDenied,
            -1,
            wt_id,
            CapRights::EMPTY,
            CapRights::WRITE,
            "wt_apply conflict_lost sibling rejected",
        );
        return Err(CheckoutError::Conflict);
    }
    if let Some(exp) = expected_gen
        && wt.branch_gen != exp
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
            "concord apply_if_gen stale generation",
        );
        return Err(CheckoutError::Conflict);
    }
    let (summary, truncated) = wt.collect_source_diff_summary(MAX_REVIEWABLE_DIFFS)?;
    if truncated {
        return Err(CheckoutError::TooManyChanges);
    }
    wt.verify_redirected_base_sources(wt_id)?;
    let mut files_created = 0u32;
    let mut files_modified = 0u32;
    let mut files_deleted = 0u32;
    for &(tag, _) in &summary {
        match tag {
            'A' => files_created = files_created.saturating_add(1),
            'M' => files_modified = files_modified.saturating_add(1),
            'D' => files_deleted = files_deleted.saturating_add(1),
            _ => {}
        }
    }
    let mut changes = if summary.is_empty() {
        Vec::new()
    } else {
        wt.materialize_source_changes(summary)?
    };
    if changes.is_empty() {
        // [P2-2] 若属并发探索兄弟组且首次由 Active -> Committed 进行 0 差异提交，仍完成 First-Commit-Wins 胜出裁决
        if wt.branch_group_id != 0 && wt.status == BranchStatus::Active {
            let group_id = wt.branch_group_id;
            let new_branch_gen = current_change_epoch();
            wt.status = BranchStatus::Committed;
            wt.branch_gen = new_branch_gen;
            wt.file_gen_floor = new_branch_gen;
            wt.file_gens.clear();
            let mut loser_wt_ids: Vec<u64> = Vec::new();
            let mut loser_trash: Vec<TrashItem> = Vec::new();
            for st in reg.slots.iter_mut() {
                if let Some(other) = st.checkout.as_mut()
                    && other.branch_group_id == group_id
                    && other.wt_id != wt_id
                    && other.status == BranchStatus::Active
                {
                    other.status = BranchStatus::ConflictLost;
                    other.branch_gen = new_branch_gen;
                    other.file_gen_floor = new_branch_gen;
                    other.file_gens.clear();
                    let u = core::mem::replace(&mut other.upper, UpperLayer::new());
                    let f = core::mem::take(&mut other.frozen_layers);
                    let sfc = core::mem::replace(
                        &mut other.shared_frozen_charge,
                        SharedFrozenCharge::empty(),
                    );
                    let b = Arc::clone(&other.base);
                    loser_trash.push(TrashItem {
                        upper: u,
                        frozen_layers: f,
                        base: b,
                        shared_frozen_charge: sfc,
                    });
                    loser_wt_ids.push(other.wt_id);
                }
            }
            drop(reg);
            drop(_apply_guard);
            drop(loser_trash);
            crate::agent::domain::on_branch_committed(wt_id, 0, 0, 0, new_branch_gen);
            for loser_id in loser_wt_ids {
                crate::agent::domain::on_branch_conflict_lost(loser_id);
            }
        }
        return Ok(0);
    }

    // 四阶段排序：
    // 0: 被同名目录替换的旧基线常规文件删除（确保先删文件再建同名目录及子文件）
    // 1: 被同名常规文件替换的旧基线目录内子文件删除（确保先清空旧目录再删目录并建同名常规文件）
    // 2: 新增/修改（优先安全落盘新路径，保证普通目录重命名时基线旧文件仍可读）
    // 3: 其余常规删除
    let mut file_target_paths: Vec<String> = Vec::new();
    for c in &changes {
        if matches!(c.kind, SourceChangeKind::ModifyOrCreate { .. }) {
            file_target_paths
                .try_reserve(1)
                .map_err(|_| CheckoutError::QuotaExceeded)?;
            file_target_paths.push(c.rel_path.clone());
        }
    }
    changes.sort_by_key(|c| match c.kind {
        SourceChangeKind::Delete {
            replaced_by_dir: true,
        } => 0u8,
        SourceChangeKind::Delete {
            replaced_by_dir: false,
        } if file_target_paths.iter().any(|m| {
            !m.is_empty()
                && c.rel_path.len() > m.len()
                && c.rel_path.starts_with(m.as_str())
                && c.rel_path.as_bytes()[m.len()] == b'/'
        }) =>
        {
            1u8
        }
        SourceChangeKind::ModifyOrCreate { .. } => 2u8,
        SourceChangeKind::Delete {
            replaced_by_dir: false,
        } => 3u8,
    });

    struct BeforeImage {
        abs: String,
        old_data: Option<ChunkedBytes>,
        old_mode: u16,
        dirs_to_remove: Vec<(String, u16)>,
    }

    // 阶段一：严格流式三路冲突检测 + 有界 4 KiB 分块采集每条受影响路径的 before-image（绝不 OOM Panic）
    let mut snapshot_budget = MAX_APPLY_SNAPSHOT_BYTES;
    let mut before_images: Vec<BeforeImage> = Vec::new();
    before_images
        .try_reserve(changes.len())
        .map_err(|_| CheckoutError::QuotaExceeded)?;
    for ch in &changes {
        let abs = wt.safe_base_abs_path(&ch.rel_path)?;
        let base_cap = wt.base.sources.get(&ch.rel_path);
        let mut dirs_to_remove: Vec<(String, u16)> = Vec::new();
        let (live_fp, live_mode) = match vfs::stat(&abs) {
            Ok(meta) if meta.file_type == FileType::Dir => {
                dirs_to_remove = validate_and_plan_dir_replacement(
                    wt,
                    wt_id,
                    ch,
                    &abs,
                    base_cap.is_some(),
                    &changes,
                )?;
                (None, 0o644)
            }
            Ok(meta) => {
                // Phase 1 活跃 mmap 预检（持 APPLY_LOCK 且未改写任何磁盘块前）：严禁覆写/截断/删除正被 mmap 钉扎的 ext4 文件
                if (abs == "/mnt/ext4" || abs.starts_with("/mnt/ext4/"))
                    && let Some(ext4) = crate::fs::mounted_ext4()
                    && let Ok(ino_u32) = u32::try_from(meta.ino)
                    && ext4.is_inode_mmap_active(ino_u32)
                {
                    return Err(CheckoutError::Busy);
                }
                let (live_len, l_fnv, l_crc) = vfs_file_fingerprint_streaming(&abs)?;
                (Some((live_len, (l_fnv, l_crc))), meta.mode)
            }
            Err(VfsError::NotFound) => (None, 0o644),
            Err(VfsError::NotDir) => {
                let replaced_by_dir_anc = changes.iter().any(|other| {
                    matches!(
                        other.kind,
                        SourceChangeKind::Delete {
                            replaced_by_dir: true,
                        }
                    ) && !other.rel_path.is_empty()
                        && ch.rel_path.len() > other.rel_path.len()
                        && ch.rel_path.starts_with(other.rel_path.as_str())
                        && ch.rel_path.as_bytes()[other.rel_path.len()] == b'/'
                });
                if replaced_by_dir_anc {
                    (None, 0o644)
                } else {
                    STAT_CONFLICT_DENIALS.fetch_add(1, Ordering::AcqRel);
                    let pid = sched::current_tid_lockfree();
                    cap::record_cap_event(
                        pid,
                        AuditEventKind::ConflictDenied,
                        -1,
                        wt_id,
                        CapRights::EMPTY,
                        CapRights::WRITE,
                        "wt_apply 3-way notdir conflict",
                    );
                    return Err(CheckoutError::Conflict);
                }
            }
            Err(e) => return Err(CheckoutError::from(e)),
        };

        let conflict = match (base_cap, live_fp) {
            (Some(b), Some((live_len, (l_fnv, l_crc)))) => {
                b.size != live_len
                    || b.fnv64 != l_fnv
                    || b.crc32c != l_crc
                    || b.mode != (live_mode & 0o7777)
            }
            (Some(_), None) => true,  // 主树已删除该文件
            (None, Some(_)) => true,  // 主树已并发创建同名文件
            (None, None) => false,    // 双方均无，新建安全
        };

        if conflict {
            STAT_CONFLICT_DENIALS.fetch_add(1, Ordering::AcqRel);
            let pid = sched::current_tid_lockfree();
            cap::record_cap_event(
                pid,
                AuditEventKind::ConflictDenied,
                -1,
                wt_id,
                CapRights::EMPTY,
                CapRights::WRITE,
                "wt_apply 3-way hash conflict",
            );
            return Err(CheckoutError::Conflict);
        }

        let old_data = if live_fp.is_some() {
            Some(ChunkedBytes::read_from_vfs(&abs, &mut snapshot_budget)?)
        } else {
            None
        };
        before_images.push(BeforeImage {
            abs,
            old_data,
            old_mode: live_mode,
            dirs_to_remove,
        });
    }

    // 若存在 `BaseRedirect(src_abs)` 其 `src_abs` 同时是本次 apply 另一条变更的目标路径（如目录互换），
    // 提前在写入前分块快照至 `BufferedRedirect`，防止被先写入的变更覆写。
    for ch in &mut changes {
        if let SourceChangeKind::ModifyOrCreate { source, .. } = &mut ch.kind
            && let SourceChangeSource::BaseRedirect(src_abs) = source
        {
            let will_be_modified = before_images.iter().any(|bi| bi.abs == *src_abs);
            if will_be_modified {
                let snap = ChunkedBytes::read_from_vfs(src_abs, &mut snapshot_budget)?;
                *source = SourceChangeSource::BufferedRedirect(snap);
            }
        }
    }

    // 阶段二：无冲突，经 VFS / ext4 JBD2 WAL 逐 4 KiB 块流式落盘并流式回读核验完整性；任一步失败立即全量回滚
    let mut created_files: Vec<String> = Vec::new();
    let mut created_dirs: Vec<String> = Vec::new();
    let mut replaced_host_dirs: Vec<(String, u16)> = Vec::new();
    let mut applied = 0usize;
    let mut touched_count = 0usize;
    let mut apply_err: Option<CheckoutError> = None;

    for (idx, ch) in changes.iter().enumerate() {
        let abs = &before_images[idx].abs;
        touched_count = idx + 1;
        match &ch.kind {
            SourceChangeKind::ModifyOrCreate {
                source,
                size: exp_size,
                mode,
                fnv64: exp_fnv,
                crc32c: exp_crc,
            } => {
                if !before_images[idx].dirs_to_remove.is_empty() {
                    for (dir_abs, dir_mode) in before_images[idx].dirs_to_remove.iter().rev() {
                        if let Err(e) = vfs::unlink(dir_abs) {
                            apply_err = Some(CheckoutError::from(e));
                            break;
                        }
                        replaced_host_dirs.push((dir_abs.clone(), *dir_mode));
                    }
                    if apply_err.is_some() {
                        break;
                    }
                }
                if let Some(slash) = ch.rel_path.rfind('/') {
                    let parent_rel = &ch.rel_path[..slash];
                    let mut prefix = String::new();
                    for seg in parent_rel.split('/') {
                        if seg.is_empty() {
                            continue;
                        }
                        if !prefix.is_empty() {
                            prefix.push('/');
                        }
                        prefix.push_str(seg);
                        let p_abs = match wt.safe_base_abs_path(&prefix) {
                            Ok(p) => p,
                            Err(e) => {
                                apply_err = Some(e);
                                break;
                            }
                        };
                        if vfs::stat(&p_abs).is_err() {
                            if let Err(e) = vfs::mkdir(&p_abs, 0o755) {
                                apply_err = Some(CheckoutError::from(e));
                                break;
                            }
                            created_dirs.push(p_abs);
                        }
                    }
                    if apply_err.is_some() {
                        break;
                    }
                }
                if before_images[idx].old_data.is_none() {
                    created_files.push(abs.clone());
                }
                let write_res = match source {
                    SourceChangeSource::CheckoutMemTier => match wt.resolve_view(&ch.rel_path) {
                        ResolvedEntry::UpperFile(f) | ResolvedEntry::FrozenFile(f) => {
                            f.write_to_vfs(abs, *mode)
                        }
                        _ => Err(CheckoutError::IoError),
                    },
                    SourceChangeSource::BaseRedirect(src_abs) => {
                        vfs_copy_streaming(src_abs, abs, *mode)
                    }
                    SourceChangeSource::BufferedRedirect(buf) => buf.write_to_vfs(abs, *mode),
                };
                if let Err(e) = write_res {
                    apply_err = Some(e);
                    break;
                }
                match vfs_file_fingerprint_streaming(abs) {
                    Ok((v_len, v_fnv, v_crc)) => {
                        if v_len != *exp_size || v_fnv != *exp_fnv || v_crc != *exp_crc {
                            apply_err = Some(CheckoutError::IoError);
                            break;
                        }
                    }
                    Err(e) => {
                        apply_err = Some(e);
                        break;
                    }
                }
                applied += 1;
            }
            SourceChangeKind::Delete { .. } => {
                if let Err(e) = vfs::unlink(abs) {
                    apply_err = Some(CheckoutError::from(e));
                    break;
                }
                applied += 1;
            }
        }
    }

    // 将 vfs::sync_all() 纳入同一事务错误路径：一旦刷盘失败必须完整执行 before-image 回滚，
    // 先删新建文件 -> 再删新建目录 -> 最后恢复原有文件内容（兼容文件被同名目录替换的回滚顺序）
    if apply_err.is_none()
        && let Err(e) = vfs::sync_all()
    {
        apply_err = Some(CheckoutError::from(e));
    }

    if let Some(err) = apply_err {
        for f_abs in created_files.iter().rev() {
            let _ = vfs::unlink(f_abs);
        }
        for dir in created_dirs.iter().rev() {
            let _ = vfs::unlink(dir);
        }
        for (dir_abs, dir_mode) in replaced_host_dirs.iter().rev() {
            let _ = vfs::mkdir(dir_abs, *dir_mode);
        }
        for i in (0..touched_count).rev() {
            let bi = &before_images[i];
            if let Some(ref old) = bi.old_data {
                let _ = old.write_to_vfs(&bi.abs, bi.old_mode);
            }
        }
        let _ = vfs::sync_all();
        return Err(err);
    }

    // 落盘成功后同步推进本 Checkout 的 base 指纹映射（不影响其他 Checkout 持有的旧 Arc<BaseCapture>），
    // 并清空已提交的 upper（含 entries/redirects/whiteout/opaque）与 frozen_layers，
    // 确定性归还全部 Memory Tier 与共享冻结层配额记账，使二次 apply 严格幂等返回 Ok(0) 且绝不因旧 redirect 误删目标。
    let mut new_base = (*wt.base).clone();
    for (idx, ch) in changes.iter().enumerate() {
        match &ch.kind {
            SourceChangeKind::ModifyOrCreate {
                size,
                mode,
                fnv64,
                crc32c,
                ..
            } => {
                let base_meta = vfs::stat(&before_images[idx].abs).ok();
                let base_ino = base_meta.as_ref().map_or(0, |m| m.ino);
                let base_mode = base_meta
                    .as_ref()
                    .map_or(*mode & 0o7777, |m| m.mode & 0o7777);
                new_base.sources.insert(
                    ch.rel_path.clone(),
                    CapturedSourceEntry {
                        base_ino,
                        size: *size,
                        mode: base_mode,
                        fnv64: *fnv64,
                        crc32c: *crc32c,
                    },
                );
            }
            SourceChangeKind::Delete { .. } => {
                new_base.sources.remove(&ch.rel_path);
            }
        }
    }
    for (dir_abs, _) in &replaced_host_dirs {
        let _ = note_host_path_change(dir_abs);
    }
    for bi in &before_images {
        let _ = note_host_path_change(&bi.abs);
    }
    let new_branch_gen = current_change_epoch();
    let group_id = wt.branch_group_id;
    wt.base = Arc::new(new_base);
    wt.status = BranchStatus::Committed;
    wt.branch_gen = new_branch_gen;
    wt.file_gen_floor = new_branch_gen;
    wt.file_gens.clear();
    let old_upper = core::mem::replace(&mut wt.upper, UpperLayer::new());
    let old_frozen = core::mem::take(&mut wt.frozen_layers);
    wt.shared_frozen_charge.release_and_clear();

    // First-Commit-Wins：同组内其余兄弟分支立即原子标记 ConflictLost 并回收其 MemTier 层
    let mut loser_wt_ids: Vec<u64> = Vec::new();
    let mut loser_trash: Vec<TrashItem> = Vec::new();
    if group_id != 0 {
        for st in reg.slots.iter_mut() {
            if let Some(other) = st.checkout.as_mut()
                && other.branch_group_id == group_id
                && other.wt_id != wt_id
                && other.status == BranchStatus::Active
            {
                other.status = BranchStatus::ConflictLost;
                other.branch_gen = new_branch_gen;
                other.file_gen_floor = new_branch_gen;
                other.file_gens.clear();
                let u = core::mem::replace(&mut other.upper, UpperLayer::new());
                let f = core::mem::take(&mut other.frozen_layers);
                let sfc = core::mem::replace(
                    &mut other.shared_frozen_charge,
                    SharedFrozenCharge::empty(),
                );
                let b = Arc::clone(&other.base);
                loser_trash.push(TrashItem {
                    upper: u,
                    frozen_layers: f,
                    base: b,
                    shared_frozen_charge: sfc,
                });
                loser_wt_ids.push(other.wt_id);
            }
        }
    }

    STAT_TOTAL_APPLIES.fetch_add(1, Ordering::AcqRel);
    drop(reg);
    drop(_apply_guard);
    drop(old_upper);
    drop(old_frozen);
    drop(loser_trash);

    crate::agent::domain::on_branch_committed(
        wt_id,
        files_created,
        files_modified,
        files_deleted,
        new_branch_gen,
    );
    for loser_id in loser_wt_ids {
        crate::agent::domain::on_branch_conflict_lost(loser_id);
    }
    Ok(applied)
}
