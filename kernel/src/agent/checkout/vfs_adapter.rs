//! `/wt` VFS 适配层（`WorktreeFs`）与按 `(slot, generation)` 绑定的 Checkout 文件/目录操作入口。

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::fs::vfs::{DirEntry, FileType, Filesystem, Metadata, StatFs, VfsError};
use crate::mm::addr::PAGE_SIZE_4K;
use crate::sched;

use super::{Checkout, CheckoutRegistry, REGISTRY, mounted_worktree_fs};
use super::fence::{
    ACTIVE_CHECKOUT_COUNT, IdSpace, MEM_TIER_USED_PAGES, STAT_SECRET_DENIALS, decode_file_id,
    encode_file_id,
};
use super::policy::{
    CheckoutError, MAX_CHECKOUT_SLOTS, MEM_TIER_MAX_PAGES, checkout_err_to_vfs, classify_path,
    normalize_rel_path,
};

/// 单锁原子按 `(slot, generation)` 打开 Checkout 内文件的绑定句柄结果。
pub struct OpenedCheckoutFile {
    pub fs: Arc<dyn Filesystem>,
    pub rel_path: String,
    pub meta: Metadata,
}

/// 单锁原子按 `(slot, generation)` 直接在目标 Checkout 内打开/创建/截断文件（零名称重解析 TOCTOU）。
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
            let create_mode = if mode == 0 { 0o644 } else { mode & 0o777 };
            wt.create(&norm, create_mode, enforce_secret)?
        }
        Err(e) => return Err(e),
    };

    let vfs_rel = alloc::format!("{}/{}", wt.name, norm);
    Ok(OpenedCheckoutFile {
        fs: mounted_worktree_fs(),
        rel_path: vfs_rel,
        meta,
    })
}

/// 根据 `wt_id` 解析当前 Checkout 名称。
#[allow(dead_code)]
pub fn name_for_id(wt_id: u64) -> Result<String, CheckoutError> {
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id)?;
    Ok(wt.name.clone())
}

/// 按名称查找当前活跃的 Checkout 句柄 `wt_id`（不存在时返回 `None`）。
#[allow(dead_code)]
pub fn find_id_by_name(name: &str) -> Option<u64> {
    let mut reg = REGISTRY.lock();
    reg.ensure_init();
    let &slot = reg.by_name.get(name)?;
    reg.slots
        .get(slot as usize)
        .and_then(|s| s.checkout.as_ref())
        .map(|wt| wt.wt_id)
}

/// 按名称与精确属主 PID 查找活跃 Checkout 句柄 `wt_id`（防止 Shell 误匹配无关进程的同名 Checkout）。
pub fn find_id_by_name_and_owner(name: &str, expected_owner_pid: u32) -> Option<u64> {
    let mut reg = REGISTRY.lock();
    reg.ensure_init();
    let &slot = reg.by_name.get(name)?;
    reg.slots
        .get(slot as usize)
        .and_then(|s| s.checkout.as_ref())
        .filter(|wt| wt.owner_pid == expected_owner_pid)
        .map(|wt| wt.wt_id)
}

/// 校验 `wt_id` 的 `(slot, generation)` 仍活跃且属主 PID 严格匹配。
pub fn verify_id_and_owner(wt_id: u64, expected_owner_pid: u32) -> Result<(), CheckoutError> {
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id)?;
    if wt.owner_pid != expected_owner_pid {
        return Err(CheckoutError::Stale);
    }
    Ok(())
}

/// 仅限 `qemu-test` 自检：使用 `WorktreeFs` 同款鉴权逻辑校验给定 Ring 3 进程对目标 Checkout 的访问权限。
#[cfg(feature = "qemu-test")]
pub fn debug_verify_worktree_auth(
    wt_id: u64,
    proc: &crate::user::UserProcess,
) -> Result<(), VfsError> {
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id).map_err(checkout_err_to_vfs)?;
    WorktreeFs::check_user_proc_auth(wt, proc)
}

/// 直接在指定 `wt_id` 内执行文件/目录重命名（$O(1)$ 目录逻辑重定向）。
pub fn rename_in_checkout(
    wt_id: u64,
    old_rel: &str,
    new_rel: &str,
    enforce_secret: bool,
) -> Result<(), CheckoutError> {
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id)?;
    wt.rename(old_rel, new_rel, enforce_secret)
}

/// 直接在指定 `wt_id` 内执行白出删除（Whiteout）。
pub fn unlink_in_checkout(
    wt_id: u64,
    rel: &str,
    enforce_secret: bool,
) -> Result<(), CheckoutError> {
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id)?;
    wt.unlink(rel, enforce_secret)
}

/// 前置有界列出指定 `wt_id` 内相对目录的可见目录项（在扫描循环内按 `max_entries` 截断并使用 `try_reserve`，绝不先无界分配）。
pub fn readdir_bounded_by_id(
    wt_id: u64,
    rel_dir: &str,
    enforce_secret: bool,
    max_entries: usize,
) -> Result<(Vec<DirEntry>, bool), CheckoutError> {
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id)?;
    wt.readdir_bounded(rel_dir, enforce_secret, max_entries)
}

/// 直接列出指定 `wt_id` 内相对目录的可见目录项（严格过滤 `Hidden` / `Whiteout` / `opaque` / 过期 `Fence` 并应用 `Redirect`，按字典序稳定排序）。
#[allow(dead_code)]
pub fn list_in_checkout(
    wt_id: u64,
    rel_dir: &str,
    enforce_secret: bool,
) -> Result<Vec<DirEntry>, CheckoutError> {
    let (entries, _) = readdir_bounded_by_id(wt_id, rel_dir, enforce_secret, 1024)?;
    Ok(entries)
}

/// 有界格式化输出指定 `wt_id` 内目录项列表（先经 `readdir_bounded_by_id` 前置限流，再受 `max_bytes <= 16 KiB` 与 `try_reserve` 保护，杜绝大目录触发内核 OOM）。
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
    // 每行最少 4 字节（"F x\n"），按字节预算换算前置目录项硬上限，绝不先执行无界 readdir
    let max_entries = (cap / 4).saturating_add(1).min(1024);
    let (entries, _truncated) = readdir_bounded_by_id(wt_id, rel_dir, enforce_secret, max_entries)?;
    for entry in &entries {
        let line_len = 2 + entry.name.len() + 1;
        let rem = cap.saturating_sub(out.len());
        if rem == 0 {
            break;
        }
        let need = line_len.min(rem);
        out.try_reserve(need)
            .map_err(|_| CheckoutError::QuotaExceeded)?;
        let tag = if entry.file_type == FileType::Dir {
            b'D'
        } else {
            b'F'
        };
        let mut pushed = 0usize;
        for &b in &[tag, b' '] {
            if pushed < need {
                out.push(b);
                pushed += 1;
            }
        }
        for &b in entry.name.as_bytes() {
            if pushed < need {
                out.push(b);
                pushed += 1;
            }
        }
        if pushed < need {
            out.push(b'\n');
        }
    }
    Ok(out)
}

// ============================================================================
// VFS `Filesystem` 适配器：挂载于 `/wt` (`/wt/<checkout_name>/<rel_path>`)
// ============================================================================

/// 挂载于 `/wt` 的内核原生 Checkout VFS 文件系统。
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

    /// 校验当前 Ring 3 进程是否对指定 Checkout 具备属主/血缘或显式绑定权限（内核态调用直接放行）。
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

    /// 在单次 `REGISTRY.lock()` 持有期内从 53-bit `expected_ino` 解码 `(slot, generation)` 并严格核验槽位活跃与代际匹配，
    /// 彻底杜绝槽位复用跨代串号与 bound I/O TOCTOU。
    fn get_bound_wt_mut<'a>(
        reg: &'a mut CheckoutRegistry,
        wt_name: &str,
        expected_ino: u64,
    ) -> Result<&'a mut Checkout, VfsError> {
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
        let Some(wt) = st.checkout.as_mut() else {
            return Err(VfsError::Stale);
        };
        if !wt_name.is_empty() && wt.name != wt_name {
            return Err(VfsError::Stale);
        }
        Ok(wt)
    }
}


impl Filesystem for WorktreeFs {
    fn fs_type(&self) -> &'static str {
        "checkout"
    }

    fn read_only(&self) -> bool {
        false
    }

    fn statfs(&self) -> Result<StatFs, VfsError> {
        let used = MEM_TIER_USED_PAGES.load(Ordering::Acquire) as u64;
        let total = MEM_TIER_MAX_PAGES as u64;
        Ok(StatFs {
            fs_type: "checkout",
            block_size: PAGE_SIZE_4K as u32,
            total_blocks: total,
            free_blocks: total.saturating_sub(used),
            total_inodes: MAX_CHECKOUT_SLOTS as u64 * 1024,
            free_inodes: (MAX_CHECKOUT_SLOTS - ACTIVE_CHECKOUT_COUNT.load(Ordering::Acquire)) as u64
                * 1024,
            read_only: false,
        })
    }

    fn lookup(&self, rel_path: &str) -> Result<Metadata, VfsError> {
        let (wt_name, sub) = Self::split_checkout_path(rel_path);
        if wt_name.is_empty() {
            return Ok(Metadata {
                ino: 1,
                file_type: FileType::Dir,
                size: 0,
                mode: 0o755,
                nlink: 2,
                fs_type: "checkout",
            });
        }
        let enforce = Self::current_enforce_secret();
        let mut reg = REGISTRY.lock();
        let wt = reg
            .get_by_name_mut(wt_name)
            .map_err(checkout_err_to_vfs)?;
        Self::check_current_user_auth(wt)?;
        wt.lookup(sub, enforce).map_err(checkout_err_to_vfs)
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
                    let authorized = reg
                        .slots
                        .get(slot as usize)
                        .and_then(|s| s.checkout.as_ref())
                        .is_some_and(|wt| {
                            proc.is_authorized_for_wt_owner(wt.owner_pid)
                                || proc.bound_wt_id() == wt.wt_id
                        });
                    if !authorized {
                        continue;
                    }
                }
                let generation = reg
                    .slots
                    .get(slot as usize)
                    .map_or(1, |s| s.generation);
                list.push(DirEntry {
                    name: name.clone(),
                    ino: encode_file_id(slot, generation, IdSpace::Base, 1),
                    file_type: FileType::Dir,
                });
            }
            return Ok(list);
        }
        let enforce = Self::current_enforce_secret();
        let wt = reg
            .get_by_name_mut(wt_name)
            .map_err(checkout_err_to_vfs)?;
        Self::check_current_user_auth(wt)?;
        wt.readdir(sub, enforce).map_err(checkout_err_to_vfs)
    }

    fn read_at(&self, rel_path: &str, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        let (wt_name, sub) = Self::split_checkout_path(rel_path);
        if wt_name.is_empty() || sub.is_empty() {
            return Err(VfsError::IsDir);
        }
        let enforce = Self::current_enforce_secret();
        let mut reg = REGISTRY.lock();
        let wt = reg
            .get_by_name_mut(wt_name)
            .map_err(checkout_err_to_vfs)?;
        Self::check_current_user_auth(wt)?;
        wt.read_at(sub, offset, buf, enforce)
            .map_err(checkout_err_to_vfs)
    }

    fn write_at(&self, rel_path: &str, offset: u64, data: &[u8]) -> Result<usize, VfsError> {
        let (wt_name, sub) = Self::split_checkout_path(rel_path);
        if wt_name.is_empty() || sub.is_empty() {
            return Err(VfsError::IsDir);
        }
        let enforce = Self::current_enforce_secret();
        let mut reg = REGISTRY.lock();
        let wt = reg
            .get_by_name_mut(wt_name)
            .map_err(checkout_err_to_vfs)?;
        Self::check_current_user_auth(wt)?;
        wt.write_at(sub, offset, data, enforce)
            .map_err(checkout_err_to_vfs)
    }

    fn create(&self, rel_path: &str, mode: u16) -> Result<Metadata, VfsError> {
        let (wt_name, sub) = Self::split_checkout_path(rel_path);
        if wt_name.is_empty() || sub.is_empty() {
            return Err(VfsError::InvalidPath);
        }
        let enforce = Self::current_enforce_secret();
        let mut reg = REGISTRY.lock();
        let wt = reg
            .get_by_name_mut(wt_name)
            .map_err(checkout_err_to_vfs)?;
        Self::check_current_user_auth(wt)?;
        wt.create(sub, mode, enforce).map_err(checkout_err_to_vfs)
    }

    fn mkdir(&self, rel_path: &str, mode: u16) -> Result<Metadata, VfsError> {
        let (wt_name, sub) = Self::split_checkout_path(rel_path);
        if wt_name.is_empty() || sub.is_empty() {
            return Err(VfsError::InvalidPath);
        }
        let enforce = Self::current_enforce_secret();
        let mut reg = REGISTRY.lock();
        let wt = reg
            .get_by_name_mut(wt_name)
            .map_err(checkout_err_to_vfs)?;
        Self::check_current_user_auth(wt)?;
        wt.mkdir(sub, mode, enforce).map_err(checkout_err_to_vfs)
    }

    fn unlink(&self, rel_path: &str) -> Result<(), VfsError> {
        let (wt_name, sub) = Self::split_checkout_path(rel_path);
        if wt_name.is_empty() || sub.is_empty() {
            return Err(VfsError::InvalidPath);
        }
        let enforce = Self::current_enforce_secret();
        let mut reg = REGISTRY.lock();
        let wt = reg
            .get_by_name_mut(wt_name)
            .map_err(checkout_err_to_vfs)?;
        Self::check_current_user_auth(wt)?;
        wt.unlink(sub, enforce).map_err(checkout_err_to_vfs)
    }

    fn truncate(&self, rel_path: &str, new_size: u64) -> Result<(), VfsError> {
        let (wt_name, sub) = Self::split_checkout_path(rel_path);
        if wt_name.is_empty() || sub.is_empty() {
            return Err(VfsError::IsDir);
        }
        let enforce = Self::current_enforce_secret();
        let mut reg = REGISTRY.lock();
        let wt = reg
            .get_by_name_mut(wt_name)
            .map_err(checkout_err_to_vfs)?;
        Self::check_current_user_auth(wt)?;
        wt.truncate(sub, new_size, enforce)
            .map_err(checkout_err_to_vfs)
    }

    fn stat_bound(&self, rel_path: &str, expected_ino: u64) -> Result<Metadata, VfsError> {
        let (wt_name, sub) = Self::split_checkout_path(rel_path);
        if wt_name.is_empty() {
            return if expected_ino == 1 {
                Ok(Metadata {
                    ino: 1,
                    file_type: FileType::Dir,
                    size: 0,
                    mode: 0o755,
                    nlink: 2,
                    fs_type: "checkout",
                })
            } else {
                Err(VfsError::Stale)
            };
        }
        let enforce = Self::current_enforce_secret();
        let mut reg = REGISTRY.lock();
        let wt = Self::get_bound_wt_mut(&mut reg, wt_name, expected_ino)?;
        Self::check_current_user_auth(wt)?;
        let meta = wt.lookup(sub, enforce).map_err(checkout_err_to_vfs)?;
        if meta.ino != expected_ino {
            return Err(VfsError::Stale);
        }
        Ok(meta)
    }

    fn read_bound(
        &self,
        rel_path: &str,
        expected_ino: u64,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, VfsError> {
        let (wt_name, sub) = Self::split_checkout_path(rel_path);
        if wt_name.is_empty() || sub.is_empty() {
            return Err(VfsError::IsDir);
        }
        let enforce = Self::current_enforce_secret();
        let mut reg = REGISTRY.lock();
        let wt = Self::get_bound_wt_mut(&mut reg, wt_name, expected_ino)?;
        Self::check_current_user_auth(wt)?;
        let meta = wt.lookup(sub, enforce).map_err(checkout_err_to_vfs)?;
        if meta.ino != expected_ino {
            return Err(VfsError::Stale);
        }
        wt.read_at(sub, offset, buf, enforce)
            .map_err(checkout_err_to_vfs)
    }

    fn write_bound(
        &self,
        rel_path: &str,
        expected_ino: u64,
        offset: u64,
        data: &[u8],
    ) -> Result<usize, VfsError> {
        let (wt_name, sub) = Self::split_checkout_path(rel_path);
        if wt_name.is_empty() || sub.is_empty() {
            return Err(VfsError::IsDir);
        }
        let enforce = Self::current_enforce_secret();
        let mut reg = REGISTRY.lock();
        let wt = Self::get_bound_wt_mut(&mut reg, wt_name, expected_ino)?;
        Self::check_current_user_auth(wt)?;
        let meta = wt.lookup(sub, enforce).map_err(checkout_err_to_vfs)?;
        if meta.ino != expected_ino {
            return Err(VfsError::Stale);
        }
        wt.write_at(sub, offset, data, enforce)
            .map_err(checkout_err_to_vfs)
    }

    fn unlink_bound(&self, rel_path: &str, expected_ino: u64) -> Result<(), VfsError> {
        let (wt_name, sub) = Self::split_checkout_path(rel_path);
        if wt_name.is_empty() || sub.is_empty() {
            return Err(VfsError::InvalidPath);
        }
        let enforce = Self::current_enforce_secret();
        let mut reg = REGISTRY.lock();
        let wt = Self::get_bound_wt_mut(&mut reg, wt_name, expected_ino)?;
        Self::check_current_user_auth(wt)?;
        let meta = wt.lookup(sub, enforce).map_err(checkout_err_to_vfs)?;
        if meta.ino != expected_ino || meta.file_type != FileType::File {
            return Err(VfsError::Stale);
        }
        wt.unlink(sub, enforce).map_err(checkout_err_to_vfs)
    }
}
