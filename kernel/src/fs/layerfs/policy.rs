//! Layer 0: LayerFS 四类路径语义策略（`Source`/`Cache`/`Local(Secret)`/`Hidden`）、路径校验与错误码。

use alloc::string::String;
use alloc::vec::Vec;

use crate::fs::vfs::VfsError;

pub const MAX_CHECKOUT_SLOTS: usize = 64;
pub const MEM_TIER_MAX_PAGES: usize = 2048;
pub const MAX_REVIEWABLE_DIFFS: usize = 512;
pub const MAX_COMMITS_PER_BRANCH: usize = 64;
#[allow(dead_code)]
pub const MAX_FROZEN_LAYERS: usize = MAX_COMMITS_PER_BRANCH;
#[allow(dead_code)]
pub const WT_COMMIT_TRIM_OLDEST: u64 = 1 << 0;
pub(super) const MAX_APPLY_SNAPSHOT_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathClass {
    Source,
    Cache,
    Local { is_secret: bool },
    Hidden,
}

impl PathClass {
    #[inline] pub const fn is_source(self) -> bool { matches!(self, Self::Source) }
    #[inline] pub const fn is_cache(self) -> bool { matches!(self, Self::Cache) }
    #[inline] pub const fn is_secret(self) -> bool { matches!(self, Self::Local { is_secret: true }) }
    #[inline] pub const fn is_hidden(self) -> bool { matches!(self, Self::Hidden) }
}

fn is_secret_basename(name: &str) -> bool {
    if name == ".env" {
        return true;
    }
    if let Some(suffix) = name.strip_prefix(".env.") {
        return !matches!(suffix, "example" | "sample" | "template" | "dist");
    }
    matches!(
        name,
        ".netrc" | ".npmrc" | ".pypirc" | ".git-credentials" | "credentials"
            | "credentials.json" | "credentials.toml" | "id_rsa" | "id_dsa"
            | "id_ecdsa" | "id_ed25519"
    ) || name.starts_with("credentials")
        || name.ends_with(".pem")
        || name.ends_with(".key")
        || name.ends_with(".p12")
        || name.ends_with(".pfx")
}

/// 规范化相对路径（折叠 `.` 与连续 `/`、拒绝 NUL 与 `..`，允许返回 `""`）。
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
    let mut out = String::new();
    for (i, seg) in parts.iter().enumerate() {
        if i > 0 {
            out.push('/');
        }
        out.push_str(seg);
    }
    Ok(out)
}

/// 规范化非空相对路径（拒绝空串、NUL 与 `..`）。
pub fn normalize_rel_path(rel: &str) -> Result<String, CheckoutError> {
    let norm = normalize_rel_path_allow_root(rel)?;
    if norm.is_empty() {
        return Err(CheckoutError::InvalidPath);
    }
    Ok(norm)
}

#[inline]
fn is_hidden_segment(seg: &str) -> bool {
    matches!(seg, ".venv" | ".tox" | ".nox" | ".DS_Store" | "Thumbs.db" | "desktop.ini")
        || seg.starts_with("._")
}

#[inline]
fn is_secret_segment(seg: &str) -> bool {
    matches!(seg, ".ssh" | ".gnupg" | ".aws" | ".kube" | ".docker") || is_secret_basename(seg)
}

#[inline]
fn is_cache_segment(seg: &str) -> bool {
    matches!(
        seg,
        "target" | "build" | "cache" | "node_modules" | "__pycache__" | ".next" | ".nuxt"
            | ".turbo" | ".gradle" | ".pytest_cache" | ".mypy_cache" | ".ruff_cache"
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

/// 路径分类器：按严格优先级 `Hidden > Secret > Cache > Local > Source` 对全分量单调求值。
pub fn classify_path(rel_path: &str) -> PathClass {
    let Ok(norm) = normalize_rel_path_allow_root(rel_path) else {
        return PathClass::Hidden;
    };
    if norm.is_empty() {
        return PathClass::Source;
    }
    let (mut has_secret, mut has_cache, mut has_local) = (false, false, false);
    for seg in norm.split('/').filter(|s| !s.is_empty()) {
        if is_hidden_segment(seg) {
            return PathClass::Hidden;
        }
        if is_secret_segment(seg) {
            has_secret = true;
        } else if is_cache_segment(seg) {
            has_cache = true;
        } else if is_local_non_secret_segment(seg) {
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
        PathClass::Source
    }
}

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

pub(super) fn validate_checkout_name(name: &str) -> Result<(), CheckoutError> {
    if name.is_empty()
        || name.len() > 48
        || name == "."
        || name == ".."
        || name.bytes().any(|b| b == b'/' || b == 0 || !b.is_ascii_graphic())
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
        CheckoutError::QuotaExceeded | CheckoutError::SlotsFull | CheckoutError::TooManyChanges => {
            VfsError::QuotaExceeded
        }
        CheckoutError::LimitExceeded => VfsError::NoSpace,
        CheckoutError::Busy => VfsError::Busy,
        CheckoutError::Conflict | CheckoutError::IoError => VfsError::IoError,
    }
}
