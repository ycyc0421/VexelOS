//! 虚拟内存映射类系统调用（`mmap_anon` / `mmap_file` / `munmap` / `msync`）。

use alloc::string::String;
use alloc::vec::Vec;

use crate::agent::checkout;
use crate::fs::vfs::{self, FileType, Filesystem};
use crate::mm::address_space;
use crate::mm::vma::VmaFlags;
use crate::mm::vmm::VmmError;
use crate::user::cap::{self, AuditEventKind, CapRights, FdTarget};
use crate::user::UserProcess;

use super::{
    EACCES, EINVAL, EIO, ENODEV, ENOMEM, EROFS, IO_BOUNCE_SIZE, MAP_PRIVATE, MAP_SHARED,
    MS_ASYNC, MS_SYNC, O_ACCMODE, O_RDWR, PROT_ALLOWED, PROT_EXEC, PROT_READ, PROT_WRITE,
    lookup_and_check_fd, vfs_err_to_errno,
};

pub(super) fn sys_mmap_anon(proc: &UserProcess, _hint: u64, len: u64, prot: u64) -> i64 {
    // 严格拒绝 PROT_NONE (0) 与未知保护位，绝不静默转为可读映射
    if prot == 0 || (prot & !PROT_ALLOWED) != 0 {
        return EINVAL;
    }
    let mut flags = VmaFlags::EMPTY;
    if (prot & PROT_READ) != 0 {
        flags |= VmaFlags::READ;
    }
    if (prot & PROT_WRITE) != 0 {
        flags |= VmaFlags::WRITE;
    }
    if (prot & PROT_EXEC) != 0 {
        flags |= VmaFlags::EXEC;
    }
    // 严格 W^X 校验
    if flags.contains(VmaFlags::WRITE | VmaFlags::EXEC) {
        return EACCES;
    }

    let mut as_guard = proc.address_space.lock();
    match as_guard.alloc_anon_vma(len, flags, "user.mmap.anon") {
        Ok(va) => va as i64,
        Err(VmmError::InvalidFlags) => EINVAL,
        Err(VmmError::PermissionDenied) => EACCES,
        Err(VmmError::OutOfMemory) => {
            drop(as_guard);
            if proc.mem_account().has_effective_quota() {
                cap::record_cap_event(
                    proc.pid(),
                    AuditEventKind::MemQuotaDenied,
                    -1,
                    0,
                    CapRights::EMPTY,
                    CapRights::WRITE,
                    "sys_mmap_anon quota wall",
                );
            }
            ENOMEM
        }
        Err(_) => ENOMEM,
    }
}

#[inline(never)]
pub(super) fn sys_mmap_file(
    proc: &UserProcess,
    fd: u64,
    offset: u64,
    len: u64,
    prot: u64,
    flags: u64,
) -> i64 {
    // 1. 严格校验 prot、W^X、flags、offset 与 len
    if prot == 0 || (prot & !PROT_ALLOWED) != 0 {
        return EINVAL;
    }
    if (prot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC) {
        return EACCES;
    }
    if flags != MAP_SHARED && flags != MAP_PRIVATE {
        return EINVAL;
    }
    if !offset.is_multiple_of(crate::mm::addr::PAGE_SIZE_4K) {
        return EINVAL;
    }
    if len == 0 || len > address_space::MAX_FILE_MMAP_BYTES {
        return EINVAL;
    }

    let is_shared = flags == MAP_SHARED;
    let want_write = (prot & PROT_WRITE) != 0;
    let want_exec = (prot & PROT_EXEC) != 0;

    // 2. Capsicum 能力校验（cap_mode 下允许操作已持有 FD，拒绝权限不足并记录审计）
    let mut req = CapRights::READ;
    if is_shared && want_write {
        req |= CapRights::WRITE;
    }
    if want_exec {
        req |= CapRights::EXEC;
    }
    let (_, target) = match lookup_and_check_fd(proc, fd, req, "sys_mmap_file") {
        Ok(v) => v,
        Err(e) => return e,
    };

    // 3. 仅支持直接映射 `/mnt/ext4` 常规文件（拒绝管道/IPC/TCP/epoll/目录/Checkout/procfs/initrd/btrfs）
    let FdTarget::VfsFile(file_arc) = target else {
        return ENODEV;
    };
    let (mountpoint, rel_path, ino, file_type, open_flags, fs_ro) = {
        let f = file_arc.lock();
        (
            f.mountpoint.clone(),
            f.rel_path.clone(),
            f.ino,
            f.file_type,
            f.open_flags,
            f.fs.read_only(),
        )
    };
    if file_type != FileType::File {
        return ENODEV;
    }
    // 分支外化屏障 `/wt` 文件映射：
    // - 严禁 `MAP_SHARED`（绕过外化屏障污染主树，fail-closed 返回 EACCES）与 `PROT_EXEC`（Item #78 W^X，返回 EACCES）；
    // - 支持 `MAP_PRIVATE` 只读/读写私有快照映射（逐 4 KiB 零堆分块填充至匿名私有 VMA，1:1 记账与零泄漏）。
    if mountpoint == "/wt" {
        if is_shared || want_exec {
            cap::record_cap_event(
                proc.pid(),
                AuditEventKind::CapDenied,
                fd as i32,
                proc.bound_wt_id(),
                CapRights::EMPTY,
                if want_exec {
                    CapRights::EXEC
                } else {
                    CapRights::WRITE
                },
                "BRANCH_MMAP_SHARED_OR_EXEC_DENIED",
            );
            return EACCES;
        }
        let mut vma_prot = VmaFlags::READ;
        if want_write {
            vma_prot |= VmaFlags::WRITE;
        }
        let mem_acct = proc.mem_account();
        let hits_before = mem_acct.quota_hits();
        let meta = {
            let f = file_arc.lock();
            match f.fs.stat_bound(&f.rel_path, f.ino) {
                Ok(m) => m,
                Err(e) => return vfs_err_to_errno(e),
            }
        };
        if meta.size == 0 {
            return EINVAL;
        }
        let max_aligned = crate::mm::addr::align_up(meta.size, crate::mm::addr::PAGE_SIZE_4K);
        let Some(req_end) = offset.checked_add(len) else {
            return EINVAL;
        };
        if req_end > max_aligned {
            return EINVAL;
        }
        let mut kbuf = Vec::new();
        if kbuf.try_reserve_exact(IO_BOUNCE_SIZE).is_err() {
            return ENOMEM;
        }
        kbuf.resize(IO_BOUNCE_SIZE, 0);
        let va = match proc
            .address_space
            .lock()
            .alloc_anon_vma(len, vma_prot, "user.mmap.wt.priv")
        {
            Ok(v) => v,
            Err(VmmError::OutOfMemory) => {
                return record_wt_mmap_quota_oom(proc, &mem_acct, hits_before, fd);
            }
            Err(VmmError::PermissionDenied) => return EACCES,
            Err(_) => return EINVAL,
        };
        let page_sz = crate::mm::addr::PAGE_SIZE_4K as usize;
        let num_pages = crate::mm::addr::align_up(len, crate::mm::addr::PAGE_SIZE_4K) as usize
            / page_sz;
        for p in 0..num_pages {
            kbuf.fill(0);
            let file_pos = offset + (p as u64) * (page_sz as u64);
            let read_res = {
                let f = file_arc.lock();
                f.fs.read_bound(&f.rel_path, f.ino, file_pos, &mut kbuf)
            };
            let n = match read_res {
                Ok(n) => n,
                Err(e) => {
                    let _ = proc.address_space.lock().munmap_range(va, len);
                    return vfs_err_to_errno(e);
                }
            };
            let page_va = va + (p as u64) * (page_sz as u64);
            let pop_res = proc
                .address_space
                .lock()
                .populate_private_page(page_va, &kbuf[..n], want_write);
            if let Err(e) = pop_res {
                let _ = proc.address_space.lock().munmap_range(va, len);
                return match e {
                    VmmError::OutOfMemory => {
                        record_wt_mmap_quota_oom(proc, &mem_acct, hits_before, fd)
                    }
                    VmmError::PermissionDenied => EACCES,
                    _ => EINVAL,
                };
            }
        }
        return va as i64;
    }
    if mountpoint != "/mnt/ext4" {
        return ENODEV;
    }
    if is_shared && want_write {
        if fs_ro {
            return EROFS;
        }
        let acc = open_flags & O_ACCMODE;
        if acc != O_RDWR {
            return EACCES;
        }
    }

    let Some(ext4) = crate::fs::mounted_ext4() else {
        return ENODEV;
    };
    if is_shared && want_write && ext4.read_only() {
        return EROFS;
    }

    // 4. 在全局 APPLY_LOCK (TaskMutex) 门闩内完成元数据校验与活跃 mmap 注册，
    //    严格服从 APPLY_LOCK -> Ext4Fs::inner -> AddressSpace -> mmap_active_inodes 锁序，
    //    杜绝并发 apply_checkout 多文件写回半途被 SYS_MMAP_FILE 钉扎导致回滚撕裂。
    let _apply_gate = checkout::lock_apply_gate();

    let (ino_u32, dev_id, dev, file_size) = match ext4.open_and_pin_mmap_info(
        &rel_path,
        ino,
        offset,
        len,
        is_shared && want_write,
        want_exec,
    ) {
        Ok(info) => info,
        Err(crate::fs::vfs::VfsError::NoSpace) => return ENOMEM,
        Err(e) => return vfs_err_to_errno(e),
    };

    let raw_abs = if rel_path.is_empty() {
        String::from("/mnt/ext4")
    } else {
        alloc::format!("/mnt/ext4/{}", rel_path)
    };
    let norm_abs = vfs::normalize_path(&raw_abs).unwrap_or(raw_abs);

    let mut vma_prot = VmaFlags::EMPTY;
    if (prot & PROT_READ) != 0 {
        vma_prot |= VmaFlags::READ;
    }
    if want_write {
        vma_prot |= VmaFlags::WRITE;
    }
    if want_exec {
        vma_prot |= VmaFlags::EXEC;
    }

    let mut as_guard = proc.address_space.lock();
    match as_guard.alloc_file_vma_prepinned(
        &norm_abs,
        ext4,
        dev_id,
        dev,
        ino_u32,
        offset,
        len,
        file_size,
        vma_prot,
        is_shared,
    ) {
        Ok(va) => {
            drop(as_guard);
            if is_shared && want_write {
                checkout::note_host_path_change(&norm_abs);
            }
            va as i64
        }
        Err(VmmError::PermissionDenied) => EACCES,
        Err(VmmError::InvalidFlags | VmmError::UnalignedAddress) => EINVAL,
        Err(VmmError::OutOfMemory) => {
            drop(as_guard);
            if proc.mem_account().has_effective_quota() {
                cap::record_cap_event(
                    proc.pid(),
                    AuditEventKind::MemQuotaDenied,
                    fd as i32,
                    0,
                    CapRights::EMPTY,
                    CapRights::WRITE,
                    "sys_mmap_file quota wall",
                );
            }
            ENOMEM
        }
        Err(_) => ENOMEM,
    }
}

fn record_wt_mmap_quota_oom(
    proc: &UserProcess,
    mem_acct: &address_space::SandboxMemAccount,
    hits_before: u64,
    fd: u64,
) -> i64 {
    if mem_acct.has_effective_quota() && mem_acct.quota_hits() > hits_before {
        cap::record_cap_event(
            proc.pid(),
            AuditEventKind::MemQuotaDenied,
            fd as i32,
            proc.bound_wt_id(),
            CapRights::EMPTY,
            CapRights::WRITE,
            "sys_mmap_file /wt quota wall",
        );
    }
    ENOMEM
}

pub(super) fn sys_munmap(proc: &UserProcess, addr: u64, len: u64) -> i64 {
    match proc.address_space.lock().munmap_range(addr, len) {
        Ok(()) => 0,
        Err(_) => EINVAL,
    }
}

pub(super) fn sys_msync(proc: &UserProcess, addr: u64, len: u64, flags: u64) -> i64 {
    if flags != MS_ASYNC && flags != MS_SYNC {
        return EINVAL;
    }
    let prep = {
        let mut as_guard = proc.address_space.lock();
        as_guard.prepare_msync(addr, len, flags == MS_SYNC)
    };
    let Some((dev_id, dev, dirty_blks)) = (match prep {
        Ok(v) => v,
        Err(VmmError::NotMapped) => return ENOMEM,
        Err(_) => return EINVAL,
    }) else {
        // FilePrivate: POSIX 合法无操作
        return 0;
    };

    if flags == MS_SYNC {
        match crate::fs::page_cache::writeback_blocks_and_flush(dev_id, dev.as_ref(), &dirty_blks) {
            Ok(_) => 0,
            Err(crate::drivers::block::BlockError::ReadOnly) => EROFS,
            Err(_) => EIO,
        }
    } else {
        0
    }
}

#[cfg(feature = "qemu-test")]
pub fn test_sys_mmap_file(
    proc: &UserProcess,
    fd: u64,
    offset: u64,
    len: u64,
    prot: u64,
    flags: u64,
) -> i64 {
    sys_mmap_file(proc, fd, offset, len, prot, flags)
}

#[cfg(feature = "qemu-test")]
pub fn test_sys_munmap(proc: &UserProcess, addr: u64, len: u64) -> i64 {
    sys_munmap(proc, addr, len)
}
