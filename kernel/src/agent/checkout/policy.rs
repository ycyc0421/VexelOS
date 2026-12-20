//! Checkout 四类路径语义策略（`Source`/`Cache`/`Local(Secret)`/`Hidden`）、路径安全校验与错误码。

use alloc::string::String;
use alloc::vec::Vec;

use crate::fs::vfs::VfsError;

/// Checkout 最大并发槽位数（Slot `1..=64`，槽位 0 保留给 `/wt` 虚拟根）。
pub const MAX_CHECKOUT_SLOTS: usize = 64;

/// 全局 Memory Tier 物理页预算硬上限（2048 页 = 8 MiB），防止短命写缓冲耗尽内核物理 RAM。
pub const MEM_TIER_MAX_PAGES: usize = 2048;

/// 单次可审查与可提交的 `Source` 变更条数硬上限（`diff` 审查与 `apply` 落盘强制统一，杜绝未审查变更静默提交）。
pub const MAX_REVIEWABLE_DIFFS: usize = 512;

/// 单个 Checkout 允许堆叠的不可变 `FrozenLayer` 硬上限（限制快照深度与查询开销，超限返回 `LimitExceeded` / `ENOSPC`）。
pub const MAX_FROZEN_LAYERS: usize = 64;

/// FNV-1a 64-bit 常量（纯标量确定性内容摘要，内核零 SIMD/浮点）。
pub(super) const FNV1A_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
pub(super) const FNV1A_PRIME: u64 = 0x0000_0100_0000_01b3;

/// 四类路径语义策略（借鉴 `ovnfs` 四分法并扩展内核级 `Secret` 强制访问控制）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathClass {
    Source,
    Cache,
    Local { is_secret: bool },
    Hidden,
}

impl PathClass {
    #[inline]
    pub const fn is_source(self) -> bool {
        matches!(self, Self::Source)
    }

    #[inline]
    pub const fn is_cache(self) -> bool {
        matches!(self, Self::Cache)
    }

    #[inline]
    pub const fn is_secret(self) -> bool {
        matches!(self, Self::Local { is_secret: true })
    }

    #[inline]
    pub const fn is_hidden(self) -> bool {
        matches!(self, Self::Hidden)
    }
}

/// 稳定文件身份空间编码（2 bit）。

/// 判断基文件名是否命中内置 `Secret` 凭据规则。
fn is_secret_basename(name: &str) -> bool {
    if name == ".env" {
        return true;
    }
    if let Some(suffix) = name.strip_prefix(".env.") {
        // 模板样例文件放行（对齐常见工程惯例）
        return !matches!(suffix, "example" | "sample" | "template" | "dist");
    }
    if matches!(
        name,
        ".netrc"
            | ".npmrc"
            | ".pypirc"
            | ".git-credentials"
            | "credentials"
            | "credentials.json"
            | "credentials.toml"
            | "id_rsa"
            | "id_dsa"
            | "id_ecdsa"
            | "id_ed25519"
    ) {
        return true;
    }
    if name.starts_with("credentials") {
        return true;
    }
    name.ends_with(".pem")
        || name.ends_with(".key")
        || name.ends_with(".p12")
        || name.ends_with(".pfx")
}

/// 规范化 Checkout 相对路径（折叠 `.` 与连续 `/`、拒绝 NUL 与 `..`，允许返回 `""` 表示根目录）。
pub fn normalize_rel_path_allow_root(rel: &str) -> Result<String, CheckoutError> {
    if rel.bytes().any(|b| b == 0) {
        return Err(CheckoutError::InvalidPath);
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in rel.split('/') {
        match seg {
            "" | "." => continue,
            ".." => return Err(CheckoutError::InvalidPath),
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        return Ok(String::new());
    }
    let mut out = String::new();
    for (i, seg) in parts.iter().enumerate() {
        if i > 0 {
            out.push('/');
        }
        out.push_str(seg);
    }
    Ok(out)
}

/// 规范化非空 Checkout 相对路径（折叠 `.` 与连续 `/`、拒绝空路径、NUL 与 `..`）。
pub fn normalize_rel_path(rel: &str) -> Result<String, CheckoutError> {
    let norm = normalize_rel_path_allow_root(rel)?;
    if norm.is_empty() {
        return Err(CheckoutError::InvalidPath);
    }
    Ok(norm)
}

#[inline]
fn is_hidden_segment(seg: &str) -> bool {
    matches!(
        seg,
        ".venv" | ".tox" | ".nox" | ".DS_Store" | "Thumbs.db" | "desktop.ini"
    ) || seg.starts_with("._")
}

#[inline]
fn is_secret_segment(seg: &str) -> bool {
    matches!(seg, ".ssh" | ".gnupg" | ".aws" | ".kube" | ".docker") || is_secret_basename(seg)
}

#[inline]
fn is_cache_segment(seg: &str) -> bool {
    matches!(
        seg,
        "target"
            | "build"
            | "cache"
            | "node_modules"
            | "__pycache__"
            | ".next"
            | ".nuxt"
            | ".turbo"
            | ".gradle"
            | ".pytest_cache"
            | ".mypy_cache"
            | ".ruff_cache"
    ) || seg.ends_with(".o")
        || seg.ends_with(".a")
        || seg.ends_with(".d")
        || seg.ends_with(".rlib")
        || seg.ends_with(".pyc")
}

#[inline]
fn is_local_non_secret_segment(seg: &str) -> bool {
    seg.ends_with(".local") || seg.ends_with(".log")
}

/// 内置路径语义分类器（对规范化相对路径的全部非空分量按严格优先级单调求值，目录级非 Source 规则 100% 覆盖整棵子树）。
pub fn classify_path(rel_path: &str) -> PathClass {
    let norm = match normalize_rel_path_allow_root(rel_path) {
        Ok(s) => s,
        Err(_) => return PathClass::Hidden,
    };
    if norm.is_empty() {
        return PathClass::Source;
    }

    let mut has_secret = false;
    let mut has_cache = false;
    let mut has_local = false;

    for seg in norm.split('/') {
        if seg.is_empty() {
            continue;
        }
        // 1. Hidden 规则最高优先（虚拟环境与系统元数据彻底隐身）
        if is_hidden_segment(seg) {
            return PathClass::Hidden;
        }
        // 2. Secret 目录与凭据名规则（整棵子树划入 Local { is_secret: true }）
        if is_secret_segment(seg) {
            has_secret = true;
        } else if is_cache_segment(seg) {
            // 3. Cache 目录与构建产物后缀规则（零拷贝原位共享 + Change-Time Fence）
            has_cache = true;
        } else if is_local_non_secret_segment(seg) {
            // 4. 普通 Local 忽略规则（不进 diff/apply/snap）
            has_local = true;
        }
    }

    if has_secret {
        PathClass::Local { is_secret: true }
    } else if has_cache {
        PathClass::Cache
    } else if has_local {
        PathClass::Local { is_secret: false }
    } else {
        // 5. 默认归为 Source 主源码树
        PathClass::Source
    }
}

/// Checkout 引擎错误码。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckoutError {
    NotFound,
    AlreadyExists,
    InvalidPath,
    IsDir,
    NotEmpty,
    AccessDenied,
    QuotaExceeded,
    Stale,
    Conflict,
    Busy,
    ReadOnly,
    SlotsFull,
    LimitExceeded,
    TooManyChanges,
    IoError,
}

impl From<VfsError> for CheckoutError {
    fn from(e: VfsError) -> Self {
        match e {
            VfsError::NotFound => Self::NotFound,
            VfsError::AlreadyExists => Self::AlreadyExists,
            VfsError::NotEmpty => Self::NotEmpty,
            VfsError::IsDir => Self::IsDir,
            VfsError::InvalidPath | VfsError::NotDir => Self::InvalidPath,
            VfsError::ReadOnly => Self::ReadOnly,
            VfsError::NoSpace | VfsError::QuotaExceeded => Self::QuotaExceeded,
            VfsError::PermissionDenied => Self::AccessDenied,
            VfsError::Stale => Self::Stale,
            VfsError::Busy => Self::Busy,
            VfsError::IoError | VfsError::Unsupported | VfsError::Corrupt(_) => Self::IoError,
        }
    }
}


/// 单次 `apply` 回滚快照总字节上限（4 MiB）。
pub(super) const MAX_APPLY_SNAPSHOT_BYTES: usize = 4 * 1024 * 1024;

/// 校验 Checkout 名称合法性（禁止 `/`、`..`、`.`、空串或超长名称）。
pub(super) fn validate_checkout_name(name: &str) -> Result<(), CheckoutError> {
    if name.is_empty() || name.len() > 48 || name == "." || name == ".." {
        return Err(CheckoutError::InvalidPath);
    }
    if name
        .bytes()
        .any(|b| b == b'/' || b == 0 || !b.is_ascii_graphic())
    {
        return Err(CheckoutError::InvalidPath);
    }
    Ok(())
}


pub(super) fn checkout_err_to_vfs(e: CheckoutError) -> VfsError {
    match e {
        CheckoutError::NotFound => VfsError::NotFound,
        CheckoutError::Stale => VfsError::Stale,
        CheckoutError::AlreadyExists => VfsError::AlreadyExists,
        CheckoutError::InvalidPath => VfsError::InvalidPath,
        CheckoutError::IsDir => VfsError::IsDir,
        CheckoutError::NotEmpty => VfsError::NotEmpty,
        CheckoutError::AccessDenied => VfsError::PermissionDenied,
        CheckoutError::ReadOnly => VfsError::ReadOnly,
        CheckoutError::QuotaExceeded
        | CheckoutError::SlotsFull
        | CheckoutError::TooManyChanges => VfsError::QuotaExceeded,
        CheckoutError::LimitExceeded => VfsError::NoSpace,
        CheckoutError::Busy => VfsError::Busy,
        CheckoutError::Conflict | CheckoutError::IoError => VfsError::IoError,
    }
}
