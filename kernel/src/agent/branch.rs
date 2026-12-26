//! 契约一 & 四：进程树级不可逃逸 `BranchContext` 透明 POSIX 路由、`First-Commit-Wins` 兄弟组与 OCC 代数护栏。
//!
//! 核心职责：
//! 1. [`BranchContext`]：绑定于 `UserProcess`，跨 `fork()` 与 `execve()`/`fexecve()` 自动继承且不可脱离；
//! 2. [`route_posix_path`]：将分支域内普通 Ring 3 ELF 发起的标准 `SYS_OPEN`/`SYS_UNLINK` 路径透明路由至绑定 `/wt/<id>`
//!    Checkout 层，并严格阻断 `..` 穿越、宿主机 `/mnt/ext4` 主树越界及其他 `/wt/<other>` 逃逸；
//! 3. [`alloc_branch_group`] / [`join_branch_group`]：`First-Commit-Wins` 并发探索兄弟组管理；
//! 4. [`get_gen`] / [`write_if_gen`]：OCC 单调版本代数查询与防盲写冲突条件写（分支与宿主双路径统一）。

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
    /// 是否启用标准会话路径视图（`/workspace` -> `/wt` RW overlay、`/inputs` -> 只读冻结输入根、`/tmp` -> `.tmp` RW）。
    pub session_view: bool,
    /// 可选只读冻结输入资产根路径（如 `"/mnt/ext4/sessions/<id>/inputs"`）。
    pub inputs_root: Option<String>,
}

impl BranchContext {
    /// 基于活跃 Checkout `wt_id` 构造不可逃逸分支上下文（传统分支视图）。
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
            session_view: false,
            inputs_root: None,
        })
    }

    /// 基于活跃 Checkout `wt_id` 与可选只读冻结输入根构造标准会话隔离视图上下文（`/workspace` + `/inputs` + `/tmp`）。
    #[allow(dead_code)]
    pub fn from_wt_id_session(
        wt_id: u64,
        inputs_root: Option<String>,
    ) -> Result<Self, CheckoutError> {
        let mut ctx = Self::from_wt_id(wt_id)?;
        ctx.session_view = true;
        ctx.inputs_root = inputs_root.map(|r| {
            let trimmed = r.trim_end_matches('/');
            if trimmed.is_empty() {
                String::from("/")
            } else {
                String::from(trimmed)
            }
        });
        Ok(ctx)
    }
}

/// 分支域内标准 POSIX 路径路由结果。
#[derive(Debug)]
pub enum BranchRoute {
    /// 透明落入绑定 Checkout 内的规范相对路径（如 `"src/app.rs"`；`""` 表示分支根 `/workspace`）。
    BranchRel { branch_id: u64, rel_path: String },
    /// 只读冻结输入与系统库路径（仅允许只读打开/stat/readdir，任何写/创建/删除/改名必须返回 `-EROFS`）。
    ReadOnlyInputs { abs_path: String },
    /// 只读系统工具（不可写、不可删）。
    ReadOnlySysBin,
    /// 安全无副作用伪字符设备（`/dev/null`, `/dev/zero`, `/dev/urandom`）。
    PseudoDev(crate::user::cap::PseudoDevKind),
    /// 只读 `/proc/self/exe`（供 `readlink`/`readlinkat` 返回当前可执行路径）。
    ProcSelfExe,
    /// Linux scoped procfs entries, including process directories.
    ReadOnlyProc,
    /// 企图逃逸出分支视图（越界 `..`、宿主机主树或其他 `/wt/<other>`），须拒绝并计入 `sec_denies` 与审计环。
    EscapeDenied(&'static str),
    /// 路径格式非法（如空串、NUL 字节或传统模式下指向分支根目录本身）。
    Invalid,
}

/// 将分支域内普通 POSIX 路径解析为严格受限于本分支的相对路径，或拦截越界逃逸。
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
            return if ctx.session_view {
                BranchRoute::BranchRel {
                    branch_id: ctx.branch_id,
                    rel_path: String::new(),
                }
            } else {
                BranchRoute::Invalid
            };
        }
        let rel = join_segments(&parts);
        return BranchRoute::BranchRel {
            branch_id: ctx.branch_id,
            rel_path: rel,
        };
    }

    // System trees must never normalize into writable session paths.
    if ctx.session_view
        && matches!(raw_path.split('/').find(|s| !s.is_empty() && *s != "."), Some("usr" | "lib" | "bin"))
        && raw_path.split('/').any(|s| s == "..")
    {
        return BranchRoute::EscapeDenied("system path traversal");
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

    // 标准会话视图（`/workspace` RW + `/inputs` RO + `/tmp` RW + `/dev/{null,zero,urandom}` + `/proc/self/exe` + 系统工具与库 RO）
    if ctx.session_view {
        // Never let VFS walk host directories on the way to a proc entry.
        if (norm_abs == "/proc" || norm_abs.starts_with("/proc/"))
            && raw_path.split('/').any(|part| part == "..")
        {
            return BranchRoute::EscapeDenied("session proc traversal");
        }
        match norm_abs.as_str() {
            "/dev/null" => return BranchRoute::PseudoDev(crate::user::cap::PseudoDevKind::Null),
            "/dev/zero" => return BranchRoute::PseudoDev(crate::user::cap::PseudoDevKind::Zero),
            "/dev/urandom" | "/dev/random" => {
                return BranchRoute::PseudoDev(crate::user::cap::PseudoDevKind::Urandom);
            }
            "/proc/self/exe" => return BranchRoute::ProcSelfExe,
            "/proc" => return BranchRoute::ReadOnlyProc,
            _ if norm_abs.starts_with("/proc/") => return BranchRoute::ReadOnlyProc,
            "/workspace" => {
                return BranchRoute::BranchRel {
                    branch_id: ctx.branch_id,
                    rel_path: String::new(),
                };
            }
            "/tmp" => {
                return BranchRoute::BranchRel {
                    branch_id: ctx.branch_id,
                    rel_path: String::from(".tmp"),
                };
            }
            _ => {}
        }
        if let Some(rel) = norm_abs.strip_prefix("/workspace/") {
            return BranchRoute::BranchRel {
                branch_id: ctx.branch_id,
                rel_path: String::from(rel),
            };
        }
        if let Some(rel) = norm_abs.strip_prefix("/tmp/") {
            return BranchRoute::BranchRel {
                branch_id: ctx.branch_id,
                rel_path: alloc::format!(".tmp/{}", rel),
            };
        }
        if norm_abs == "/inputs" || norm_abs.starts_with("/inputs/") {
            if let Some(ref root) = ctx.inputs_root {
                let rel = norm_abs.strip_prefix("/inputs").unwrap_or("");
                let abs_path = if rel.is_empty() {
                    root.clone()
                } else {
                    alloc::format!("{}{}", root, rel)
                };
                return BranchRoute::ReadOnlyInputs { abs_path };
            }
            return BranchRoute::EscapeDenied("session inputs_root not configured");
        }
        // Permit loader reads and stat without granting direct execve of library paths.
        if (norm_abs == "/etc/ld-musl-x86_64.path"
            || ["/lib", "/usr/lib", "/usr/include"].iter().any(|root| {
                norm_abs == *root || norm_abs.strip_prefix(*root).is_some_and(|s| s.starts_with('/'))
            }))
            && !raw_path.contains("..")
        {
            return BranchRoute::ReadOnlyInputs { abs_path: norm_abs };
        }
        if (norm_abs == "/bin"
            || norm_abs.starts_with("/bin/")
            || norm_abs == "/usr/libexec"
            || norm_abs.starts_with("/usr/libexec/")
            || norm_abs == "/usr/bin"
            || norm_abs.starts_with("/usr/bin/"))
            && !raw_path.contains("..")
        {
            if allow_ro_sys_bin {
                return BranchRoute::ReadOnlySysBin;
            }
            return BranchRoute::EscapeDenied("session sysbin write denied");
        }
        if norm_abs == "/wt" || norm_abs.starts_with("/wt/") {
            return BranchRoute::EscapeDenied("session cross-worktree escape");
        }
        return BranchRoute::EscapeDenied("session host-tree escape");
    }

    // 传统分支视图：额外防范 `..` 穿越检查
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

/// 查询 OCC 当前版本代数：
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

/// 执行 OCC 预期代数护栏条件写入（`current_gen == expected_gen` 时原子覆写，否则返回 `Conflict` 且零修改）：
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
            "occ host write_if_gen stale generation",
        );
        return Err(CheckoutError::Conflict);
    }
    vfs::write_all(&norm, data).map_err(CheckoutError::from)?;
    let _ = checkout::note_host_path_change(&norm);
    Ok(data.len())
}
