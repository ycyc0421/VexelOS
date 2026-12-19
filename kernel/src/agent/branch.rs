//! 契约一 & 四：进程树级不可逃逸 `BranchContext` 透明 POSIX 路由、`First-Commit-Wins` 兄弟组与 `Concord` 代数护栏。
//!
//! 核心职责：
//! 1. [`BranchContext`]：绑定于 `UserProcess`，跨 `fork()` 与 `execve()`/`fexecve()` 自动继承且不可脱离；
//! 2. [`route_posix_path`]：将分支域内普通 Ring 3 ELF 发起的标准 `SYS_OPEN`/`SYS_UNLINK` 路径透明路由至绑定 `/wt/<id>`
//!    Checkout 层，并严格阻断 `..` 穿越、宿主机 `/mnt/ext4` 主树越界及其他 `/wt/<other>` 逃逸；
//! 3. [`alloc_branch_group`] / [`join_branch_group`]：`First-Commit-Wins` 并发探索兄弟组管理；
//! 4. [`get_gen`] / [`write_if_gen`]：`Concord` 单调版本代数查询与防盲写冲突条件写（分支与宿主双路径统一）。

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::agent::checkout::{self, BranchStatus, CheckoutError};
use crate::fs::vfs;
use crate::sched;
use crate::user::cap::{self, AuditEventKind, CapRights};

/// 全局单调递增的 `First-Commit-Wins` 并发探索兄弟组 ID 分配器。
static NEXT_BRANCH_GROUP_ID: AtomicU64 = AtomicU64::new(1);

/// 分配一个全局唯一的并发探索兄弟组 ID（`>= 1`）。
pub fn alloc_branch_group() -> u64 {
    NEXT_BRANCH_GROUP_ID.fetch_add(1, Ordering::AcqRel)
}

/// 将指定活跃 Checkout 关联到并发探索兄弟组 `group_id`。
pub fn join_branch_group(wt_id: u64, group_id: u64) -> Result<(), CheckoutError> {
    if group_id == 0 {
        return Err(CheckoutError::InvalidPath);
    }
    checkout::set_branch_group(wt_id, group_id)
}

/// 绑定在 `UserProcess` 上的不可逃逸分支视图上下文（跨 `fork()`/`execve()` 强制继承）。
#[derive(Clone, Debug)]
pub struct BranchContext {
    pub branch_id: u64,
    #[allow(dead_code)]
    pub branch_group_id: u64,
    pub base_root: String,
    pub wt_name: String,
}

impl BranchContext {
    /// 基于活跃 Checkout `wt_id` 构造不可逃逸分支上下文。
    pub fn from_wt_id(wt_id: u64) -> Result<Self, CheckoutError> {
        let (wt_name, base_root, branch_group_id, _gen, status) =
            checkout::checkout_branch_meta(wt_id)?;
        if status == BranchStatus::ConflictLost || status == BranchStatus::Aborted {
            return Err(CheckoutError::Conflict);
        }
        Ok(Self {
            branch_id: wt_id,
            branch_group_id,
            base_root,
            wt_name,
        })
    }
}

/// 分支域内标准 POSIX 路径路由结果。
#[derive(Debug)]
pub enum BranchRoute {
    /// 透明落入绑定 Checkout 内的规范相对路径（如 `"src/app.rs"`）。
    BranchRel { branch_id: u64, rel_path: String },
    /// 仅允许只读执行系统 `/bin/*.elf` 静态工具镜像（不可写、不可删）。
    ReadOnlySysBin,
    /// 企图逃逸出分支视图（越界 `..`、宿主机主树或其他 `/wt/<other>`），须拒绝并计入 `sec_denies` 与审计环。
    EscapeDenied(&'static str),
    /// 路径格式非法（如空串、NUL 字节或指向分支根目录本身）。
    Invalid,
}

/// 将分支域内普通 POSIX 路径解析为严格受限于本分支的相对路径，或拦截越界逃逸。
///
/// 规则：
/// 1. 相对路径（不以 `/` 开头）：逐分量解析 `.` / `..`，一旦企图跳出分支根立即判 `EscapeDenied`；
/// 2. 绝对路径落于 `ctx.base_root/...`：逐分量解析且不得越过 `ctx.base_root` 边界，剥离前缀后落入分支；
/// 3. 绝对路径落于 `/wt/<ctx.wt_name>/...`：逐分量解析且不得越过该分支根，剥离前缀后落入分支；
/// 4. 当 `allow_ro_sys_bin == true` 且为规范只读 `/bin/<name>.elf` 路径：放行只读工具二进制；
/// 5. 其余所有宿主机路径（含 `/mnt/ext4` 主树其他路径、`/wt/<other>`、`/etc`、`/` 等）：一律 `EscapeDenied`！
pub fn route_posix_path(
    ctx: &BranchContext,
    raw_path: &str,
    allow_ro_sys_bin: bool,
) -> BranchRoute {
    if raw_path.is_empty() || raw_path.bytes().any(|b| b == 0) {
        return BranchRoute::Invalid;
    }

    if !raw_path.starts_with('/') {
        // 相对路径：严格留在分支工作区内部，绝不允许 `..` 弹出根层
        let mut parts: Vec<&str> = Vec::new();
        for seg in raw_path.split('/') {
            match seg {
                "" | "." => continue,
                ".." => {
                    if parts.pop().is_none() {
                        return BranchRoute::EscapeDenied("branch relative .. escape");
                    }
                }
                other => parts.push(other),
            }
        }
        if parts.is_empty() {
            return BranchRoute::Invalid;
        }
        let rel = join_segments(&parts);
        return BranchRoute::BranchRel {
            branch_id: ctx.branch_id,
            rel_path: rel,
        };
    }

    // 绝对路径：逐分量规范化（禁止以任何中间 `..` 绕出分支边界后再折回）
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw_path.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                if parts.pop().is_none() {
                    return BranchRoute::EscapeDenied("branch absolute .. escape");
                }
            }
            other => parts.push(other),
        }
    }
    let norm_abs = if parts.is_empty() {
        String::from("/")
    } else {
        let mut s = String::new();
        for p in &parts {
            s.push('/');
            s.push_str(p);
        }
        s
    };

    // 额外防范 `..` 穿越检查：若原始绝对路径包含 `..` 且最终未留在分支基准或 `/wt/<self>` 内，立即拒斥
    if let Some(rest) = norm_abs.strip_prefix(ctx.base_root.as_str()) {
        if rest.is_empty() {
            return BranchRoute::Invalid;
        }
        if let Some(rel) = rest.strip_prefix('/') {
            if !rel.is_empty() {
                return BranchRoute::BranchRel {
                    branch_id: ctx.branch_id,
                    rel_path: String::from(rel),
                };
            }
            return BranchRoute::Invalid;
        }
    }

    let own_wt_prefix = alloc::format!("/wt/{}", ctx.wt_name);
    if let Some(rest) = norm_abs.strip_prefix(own_wt_prefix.as_str()) {
        if rest.is_empty() {
            return BranchRoute::Invalid;
        }
        if let Some(rel) = rest.strip_prefix('/') {
            if !rel.is_empty() {
                return BranchRoute::BranchRel {
                    branch_id: ctx.branch_id,
                    rel_path: String::from(rel),
                };
            }
            return BranchRoute::Invalid;
        }
    }

    if allow_ro_sys_bin
        && norm_abs.starts_with("/bin/")
        && norm_abs.ends_with(".elf")
        && !raw_path.contains("..")
    {
        return BranchRoute::ReadOnlySysBin;
    }

    if norm_abs == "/wt" || norm_abs.starts_with("/wt/") {
        BranchRoute::EscapeDenied("branch cross-worktree escape")
    } else {
        BranchRoute::EscapeDenied("branch host-tree escape")
    }
}

fn join_segments(parts: &[&str]) -> String {
    let mut out = String::new();
    for (i, seg) in parts.iter().enumerate() {
        if i > 0 {
            out.push('/');
        }
        out.push_str(seg);
    }
    out
}

/// 查询 Concord 当前版本代数：
/// - `wt_id != 0`：查询分支（`path` 为空）或分支内相对路径的当前代数；
/// - `wt_id == 0`：查询宿主绝对路径（如 `/mnt/ext4/...`）的当前代数。
pub fn get_gen(wt_id: u64, path: &str) -> Result<u64, CheckoutError> {
    if wt_id != 0 {
        checkout::effective_file_gen(wt_id, path)
    } else {
        let norm = vfs::normalize_path(path).map_err(|_| CheckoutError::InvalidPath)?;
        if norm == "/wt" || norm.starts_with("/wt/") {
            return Err(CheckoutError::InvalidPath);
        }
        Ok(checkout::host_path_gen(&norm))
    }
}

/// 执行 Concord 预期代数护栏条件写入（`current_gen == expected_gen` 时原子覆写，否则返回 `Conflict` 且零修改）：
/// - `wt_id != 0`：对指定 Checkout 内相对路径执行条件写；
/// - `wt_id == 0`：在 `APPLY_LOCK` 串行保护下对宿主路径执行条件写并推进其单调代数。
pub fn write_if_gen(
    wt_id: u64,
    path: &str,
    expected_gen: u64,
    data: &[u8],
    enforce_secret: bool,
) -> Result<usize, CheckoutError> {
    if wt_id != 0 {
        return checkout::write_file_if_gen(wt_id, path, expected_gen, data, enforce_secret);
    }

    let norm = vfs::normalize_path(path).map_err(|_| CheckoutError::InvalidPath)?;
    if norm == "/wt" || norm.starts_with("/wt/") || norm == "/proc" || norm.starts_with("/proc/") {
        return Err(CheckoutError::AccessDenied);
    }
    let _apply_gate = checkout::lock_apply_gate();
    let cur_gen = checkout::host_path_gen(&norm);
    if cur_gen != expected_gen {
        let pid = sched::current_tid_lockfree();
        cap::record_cap_event(
            pid,
            AuditEventKind::ConflictDenied,
            -1,
            0,
            CapRights::EMPTY,
            CapRights::WRITE,
            "concord host write_if_gen stale generation",
        );
        return Err(CheckoutError::Conflict);
    }
    vfs::write_all(&norm, data).map_err(CheckoutError::from)?;
    let _ = checkout::note_host_path_change(&norm);
    Ok(data.len())
}
