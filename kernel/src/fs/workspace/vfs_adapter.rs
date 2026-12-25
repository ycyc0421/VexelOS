//! Layer 3: `/wt` VFS 适配层（[`WorktreeFs`]）与按 `(slot, generation)` 绑定的工作区文件/目录操作。

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::fs::vfs::{DirEntry, FileType, Filesystem, Metadata, StatFs, VfsError};
use crate::mm::addr::PAGE_SIZE_4K;
use crate::sched;

use super::cas::MEM_TIER_USED_PAGES;
use super::fence::{
    ACTIVE_CHECKOUT_COUNT, IdSpace, STAT_SECRET_DENIALS, decode_file_id, encode_file_id,
};
use super::overlay::Checkout;
use super::policy::{
    CheckoutError, MAX_CHECKOUT_SLOTS, MEM_TIER_MAX_PAGES, checkout_err_to_vfs, classify_path,
    normalize_rel_path,
};
use super::{CheckoutRegistry, REGISTRY, mounted_worktree_fs};

pub struct OpenedCheckoutFile {
    pub fs: Arc<dyn Filesystem>,
    pub rel_path: String,
    pub meta: Metadata,
}

#[allow(clippy::too_many_arguments)]
pub fn open_file_by_id(
    wt_id: u64,
    rel_path: &str,
    want_write: bool,
    want_creat: bool,
    want_excl: bool,
    want_trunc: bool,
    mode: u16,
    enforce_secret: bool,
) -> Result<OpenedCheckoutFile, CheckoutError> {
    let norm = normalize_rel_path(rel_path)?;
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id)?;
    let class = classify_path(&norm);
    if class.is_hidden() {
        return Err(CheckoutError::NotFound);
    }
    if class.is_secret() && enforce_secret {
        wt.secret_denials = wt.secret_denials.saturating_add(1);
        STAT_SECRET_DENIALS.fetch_add(1, Ordering::AcqRel);
        return Err(CheckoutError::AccessDenied);
    }
    let meta = match wt.lookup(&norm, enforce_secret) {
        Ok(mut m) => {
            if want_creat && want_excl {
                return Err(CheckoutError::AlreadyExists);
            }
            if m.file_type == FileType::Dir {
                return Err(CheckoutError::IsDir);
            }
            if want_write && want_trunc {
                wt.truncate(&norm, 0, enforce_secret)?;
                m.size = 0;
            }
            m
        }
        Err(CheckoutError::NotFound) if want_creat => {
            wt.create(&norm, if mode == 0 { 0o644 } else { mode & 0o777 }, enforce_secret)?
        }
        Err(e) => return Err(e),
    };
    Ok(OpenedCheckoutFile {
        fs: mounted_worktree_fs(),
        rel_path: alloc::format!("{}/{}", wt.name, norm),
        meta,
    })
}

/// 打开 Checkout 内的文件或目录（支持 `rel_path == ""` 表示分支根目录 `/workspace`；目录仅允许只读打开）。
#[allow(clippy::too_many_arguments)]
#[allow(dead_code)]
pub fn open_node_by_id(
    wt_id: u64,
    rel_path: &str,
    want_write: bool,
    want_creat: bool,
    want_excl: bool,
    want_trunc: bool,
    allow_dir: bool,
    mode: u16,
    enforce_secret: bool,
) -> Result<OpenedCheckoutFile, CheckoutError> {
    let norm = super::policy::normalize_rel_path_allow_root(rel_path)?;
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id)?;
    if !norm.is_empty() {
        let class = classify_path(&norm);
        if class.is_hidden() {
            return Err(CheckoutError::NotFound);
        }
        if class.is_secret() && enforce_secret {
            wt.secret_denials = wt.secret_denials.saturating_add(1);
            STAT_SECRET_DENIALS.fetch_add(1, Ordering::AcqRel);
            return Err(CheckoutError::AccessDenied);
        }
    }
    let meta = match wt.lookup(&norm, enforce_secret) {
        Ok(mut m) => {
            if want_creat && want_excl {
                return Err(CheckoutError::AlreadyExists);
            }
            if m.file_type == FileType::Dir {
                if !allow_dir || want_write || want_creat || want_trunc {
                    return Err(CheckoutError::IsDir);
                }
            } else if want_write && want_trunc {
                wt.truncate(&norm, 0, enforce_secret)?;
                m.size = 0;
            }
            m
        }
        Err(CheckoutError::NotFound) if want_creat && !norm.is_empty() => {
            wt.create(&norm, if mode == 0 { 0o644 } else { mode & 0o777 }, enforce_secret)?
        }
        Err(e) => return Err(e),
    };
    let full_rel = if norm.is_empty() {
        wt.name.clone()
    } else {
        alloc::format!("{}/{}", wt.name, norm)
    };
    Ok(OpenedCheckoutFile {
        fs: mounted_worktree_fs(),
        rel_path: full_rel,
        meta,
    })
}

#[allow(dead_code)]
pub fn stat_in_checkout(
    wt_id: u64,
    rel: &str,
    enforce_secret: bool,
) -> Result<Metadata, CheckoutError> {
    let norm = super::policy::normalize_rel_path_allow_root(rel)?;
    REGISTRY.lock().get_by_id_mut(wt_id)?.lookup(&norm, enforce_secret)
}

#[allow(dead_code)]
pub fn mkdir_in_checkout(
    wt_id: u64,
    rel: &str,
    mode: u16,
    enforce_secret: bool,
) -> Result<Metadata, CheckoutError> {
    let norm = normalize_rel_path(rel)?;
    REGISTRY
        .lock()
        .get_by_id_mut(wt_id)?
        .mkdir(&norm, if mode == 0 { 0o755 } else { mode & 0o777 }, enforce_secret)
}

#[allow(dead_code)]
pub fn truncate_in_checkout(
    wt_id: u64,
    rel: &str,
    new_size: u64,
    enforce_secret: bool,
) -> Result<(), CheckoutError> {
    let norm = normalize_rel_path(rel)?;
    REGISTRY
        .lock()
        .get_by_id_mut(wt_id)?
        .truncate(&norm, new_size, enforce_secret)
}

#[allow(dead_code)]
pub fn name_for_id(wt_id: u64) -> Result<String, CheckoutError> {
    Ok(REGISTRY.lock().get_by_id_mut(wt_id)?.name.clone())
}

#[allow(dead_code)]
pub fn find_id_by_name(name: &str) -> Option<u64> {
    let mut reg = REGISTRY.lock();
    reg.ensure_init();
    let &slot = reg.by_name.get(name)?;
    reg.slots.get(slot as usize).and_then(|s| s.checkout.as_ref()).map(|wt| wt.wt_id)
}

#[cfg(feature = "qemu-test")]
pub fn debug_verify_worktree_auth(wt_id: u64, proc: &crate::user::UserProcess) -> Result<(), VfsError> {
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id).map_err(checkout_err_to_vfs)?;
    WorktreeFs::check_user_proc_auth(wt, proc)
}

pub fn rename_in_checkout(wt_id: u64, old_rel: &str, new_rel: &str, enforce_secret: bool) -> Result<(), CheckoutError> {
    REGISTRY.lock().get_by_id_mut(wt_id)?.rename(old_rel, new_rel, enforce_secret)
}

pub fn unlink_in_checkout(wt_id: u64, rel: &str, enforce_secret: bool) -> Result<(), CheckoutError> {
    REGISTRY.lock().get_by_id_mut(wt_id)?.unlink(rel, enforce_secret)
}

pub fn readdir_bounded_by_id(
    wt_id: u64,
    rel_dir: &str,
    enforce_secret: bool,
    max_entries: usize,
) -> Result<(Vec<DirEntry>, bool), CheckoutError> {
    REGISTRY.lock().get_by_id_mut(wt_id)?.readdir_bounded(rel_dir, enforce_secret, max_entries)
}

#[allow(dead_code)]
pub fn list_in_checkout(wt_id: u64, rel_dir: &str, enforce_secret: bool) -> Result<Vec<DirEntry>, CheckoutError> {
    readdir_bounded_by_id(wt_id, rel_dir, enforce_secret, 1024).map(|(e, _)| e)
}

pub fn list_formatted_in_checkout(
    wt_id: u64,
    rel_dir: &str,
    enforce_secret: bool,
    max_bytes: usize,
) -> Result<Vec<u8>, CheckoutError> {
    let cap = max_bytes.min(16 * 1024);
    let mut out = Vec::new();
    if cap == 0 {
        return Ok(out);
    }
    let max_entries = (cap / 4).saturating_add(1).min(1024);
    let (entries, _) = readdir_bounded_by_id(wt_id, rel_dir, enforce_secret, max_entries)?;
    for entry in &entries {
        let rem = cap.saturating_sub(out.len());
        if rem == 0 {
            break;
        }
        let need = (2 + entry.name.len() + 1).min(rem);
        out.try_reserve(need).map_err(|_| CheckoutError::QuotaExceeded)?;
        let tag = if entry.file_type == FileType::Dir { b'D' } else { b'F' };
        let mut pushed = 0usize;
        for &b in &[tag, b' '] {
            if pushed < need { out.push(b); pushed += 1; }
        }
        for &b in entry.name.as_bytes() {
            if pushed < need { out.push(b); pushed += 1; }
        }
        if pushed < need {
            out.push(b'\n');
        }
    }
    Ok(out)
}

pub struct WorktreeFs;

impl WorktreeFs {
    fn split_checkout_path(rel_path: &str) -> (&str, &str) {
        let trimmed = rel_path.trim_matches('/');
        if trimmed.is_empty() {
            return ("", "");
        }
        match trimmed.find('/') {
            Some(idx) => (&trimmed[..idx], &trimmed[idx + 1..]),
            None => (trimmed, ""),
        }
    }

    fn current_enforce_secret() -> bool {
        sched::current_user_proc().is_some_and(|p| p.in_cap_mode() || p.has_branch_ctx())
    }

    fn check_user_proc_auth(wt: &Checkout, proc: &crate::user::UserProcess) -> Result<(), VfsError> {
        if !proc.is_authorized_for_wt_owner(wt.owner_pid) && proc.bound_wt_id() != wt.wt_id {
            return Err(VfsError::PermissionDenied);
        }
        Ok(())
    }

    fn check_current_user_auth(wt: &Checkout) -> Result<(), VfsError> {
        if let Some(proc) = sched::current_user_proc() {
            Self::check_user_proc_auth(wt, &proc)?;
        }
        Ok(())
    }

    fn get_bound_wt_mut<'a>(reg: &'a mut CheckoutRegistry, wt_name: &str, expected_ino: u64) -> Result<&'a mut Checkout, VfsError> {
        let (slot, gen14, _, _) = decode_file_id(expected_ino);
        let idx = slot as usize;
        if idx == 0 || idx > MAX_CHECKOUT_SLOTS || gen14 == 0 {
            return Err(VfsError::Stale);
        }
        reg.ensure_init();
        let st = &mut reg.slots[idx];
        if (st.generation & 0x3FFF) != gen14 {
            return Err(VfsError::Stale);
        }
        let wt = st.checkout.as_mut().ok_or(VfsError::Stale)?;
        if !wt_name.is_empty() && wt.name != wt_name {
            return Err(VfsError::Stale);
        }
        Ok(wt)
    }

    fn with_wt<R>(&self, rel_path: &str, require_sub: bool, empty_err: VfsError, f: impl FnOnce(&mut Checkout, &str, bool) -> Result<R, CheckoutError>) -> Result<R, VfsError> {
        let (wt_name, sub) = Self::split_checkout_path(rel_path);
        if wt_name.is_empty() || (require_sub && sub.is_empty()) {
            return Err(empty_err);
        }
        let enforce = Self::current_enforce_secret();
        let mut reg = REGISTRY.lock();
        let wt = reg.get_by_name_mut(wt_name).map_err(checkout_err_to_vfs)?;
        Self::check_current_user_auth(wt)?;
        f(wt, sub, enforce).map_err(checkout_err_to_vfs)
    }

    fn with_bound<R>(&self, rel_path: &str, expected_ino: u64, empty_err: VfsError, f: impl FnOnce(&mut Checkout, &str, bool, Metadata) -> Result<R, VfsError>) -> Result<R, VfsError> {
        let (wt_name, sub) = Self::split_checkout_path(rel_path);
        if wt_name.is_empty() || sub.is_empty() {
            return Err(empty_err);
        }
        let enforce = Self::current_enforce_secret();
        let mut reg = REGISTRY.lock();
        let wt = Self::get_bound_wt_mut(&mut reg, wt_name, expected_ino)?;
        Self::check_current_user_auth(wt)?;
        let meta = wt.lookup(sub, enforce).map_err(checkout_err_to_vfs)?;
        if meta.ino != expected_ino {
            return Err(VfsError::Stale);
        }
        f(wt, sub, enforce, meta)
    }
}

impl Filesystem for WorktreeFs {
    fn fs_type(&self) -> &'static str { "checkout" }
    fn read_only(&self) -> bool { false }

    fn statfs(&self) -> Result<StatFs, VfsError> {
        let used = MEM_TIER_USED_PAGES.load(Ordering::Acquire) as u64;
        let total = MEM_TIER_MAX_PAGES as u64;
        Ok(StatFs {
            fs_type: "checkout",
            block_size: PAGE_SIZE_4K as u32,
            total_blocks: total,
            free_blocks: total.saturating_sub(used),
            total_inodes: MAX_CHECKOUT_SLOTS as u64 * 1024,
            free_inodes: (MAX_CHECKOUT_SLOTS - ACTIVE_CHECKOUT_COUNT.load(Ordering::Acquire)) as u64 * 1024,
            read_only: false,
        })
    }

    fn lookup(&self, rel_path: &str) -> Result<Metadata, VfsError> {
        let (wt_name, _) = Self::split_checkout_path(rel_path);
        if wt_name.is_empty() {
            return Ok(Metadata { ino: 1, file_type: FileType::Dir, size: 0, mode: 0o755, nlink: 2, fs_type: "checkout" });
        }
        self.with_wt(rel_path, false, VfsError::NotFound, |wt, sub, enf| wt.lookup(sub, enf))
    }

    fn readdir(&self, rel_path: &str) -> Result<Vec<DirEntry>, VfsError> {
        let (wt_name, sub) = Self::split_checkout_path(rel_path);
        let mut reg = REGISTRY.lock();
        reg.ensure_init();
        if wt_name.is_empty() {
            let cur_proc = sched::current_user_proc();
            let mut list = Vec::new();
            for (name, &slot) in reg.by_name.iter() {
                if let Some(ref proc) = cur_proc {
                    let ok = reg.slots.get(slot as usize).and_then(|s| s.checkout.as_ref())
                        .is_some_and(|wt| proc.is_authorized_for_wt_owner(wt.owner_pid) || proc.bound_wt_id() == wt.wt_id);
                    if !ok {
                        continue;
                    }
                }
                let generation = reg.slots.get(slot as usize).map_or(1, |s| s.generation);
                list.push(DirEntry {
                    name: name.clone(),
                    ino: encode_file_id(slot, generation, IdSpace::Base, 1),
                    file_type: FileType::Dir,
                });
            }
            return Ok(list);
        }
        let enforce = Self::current_enforce_secret();
        let wt = reg.get_by_name_mut(wt_name).map_err(checkout_err_to_vfs)?;
        Self::check_current_user_auth(wt)?;
        wt.readdir(sub, enforce).map_err(checkout_err_to_vfs)
    }

    fn read_at(&self, rel_path: &str, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        self.with_wt(rel_path, true, VfsError::IsDir, |wt, sub, enf| wt.read_at(sub, offset, buf, enf))
    }

    fn write_at(&self, rel_path: &str, offset: u64, data: &[u8]) -> Result<usize, VfsError> {
        self.with_wt(rel_path, true, VfsError::IsDir, |wt, sub, enf| wt.write_at(sub, offset, data, enf))
    }

    fn create(&self, rel_path: &str, mode: u16) -> Result<Metadata, VfsError> {
        self.with_wt(rel_path, true, VfsError::InvalidPath, |wt, sub, enf| wt.create(sub, mode, enf))
    }

    fn mkdir(&self, rel_path: &str, mode: u16) -> Result<Metadata, VfsError> {
        self.with_wt(rel_path, true, VfsError::InvalidPath, |wt, sub, enf| wt.mkdir(sub, mode, enf))
    }

    fn unlink(&self, rel_path: &str) -> Result<(), VfsError> {
        self.with_wt(rel_path, true, VfsError::InvalidPath, |wt, sub, enf| wt.unlink(sub, enf))
    }

    fn truncate(&self, rel_path: &str, new_size: u64) -> Result<(), VfsError> {
        self.with_wt(rel_path, true, VfsError::IsDir, |wt, sub, enf| wt.truncate(sub, new_size, enf))
    }

    fn stat_bound(&self, rel_path: &str, expected_ino: u64) -> Result<Metadata, VfsError> {
        let (wt_name, sub) = Self::split_checkout_path(rel_path);
        if wt_name.is_empty() {
            return if expected_ino == 1 {
                Ok(Metadata { ino: 1, file_type: FileType::Dir, size: 0, mode: 0o755, nlink: 2, fs_type: "checkout" })
            } else {
                Err(VfsError::Stale)
            };
        }
        let enforce = Self::current_enforce_secret();
        let mut reg = REGISTRY.lock();
        let wt = Self::get_bound_wt_mut(&mut reg, wt_name, expected_ino)?;
        Self::check_current_user_auth(wt)?;
        let meta = wt.lookup(sub, enforce).map_err(checkout_err_to_vfs)?;
        if meta.ino != expected_ino { Err(VfsError::Stale) } else { Ok(meta) }
    }

    fn read_bound(&self, rel_path: &str, expected_ino: u64, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        self.with_bound(rel_path, expected_ino, VfsError::IsDir, |wt, sub, enf, _| {
            wt.read_at(sub, offset, buf, enf).map_err(checkout_err_to_vfs)
        })
    }

    fn write_bound(&self, rel_path: &str, expected_ino: u64, offset: u64, data: &[u8]) -> Result<usize, VfsError> {
        self.with_bound(rel_path, expected_ino, VfsError::IsDir, |wt, sub, enf, _| {
            wt.write_at(sub, offset, data, enf).map_err(checkout_err_to_vfs)
        })
    }

    fn unlink_bound(&self, rel_path: &str, expected_ino: u64) -> Result<(), VfsError> {
        self.with_bound(rel_path, expected_ino, VfsError::InvalidPath, |wt, sub, enf, meta| {
            if meta.file_type != FileType::File {
                return Err(VfsError::Stale);
            }
            wt.unlink(sub, enf).map_err(checkout_err_to_vfs)
        })
    }
}
