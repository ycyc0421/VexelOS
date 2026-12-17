//! VexelOS M7 内核原生 AI-Native Checkout 隔离引擎（`/wt`）。
//!
//! 架构理念启发自 `stencil-hq/ovnfs` 的路径分类、Change-Time Fence、稳定文件身份、Memory Tier、
//! $O(1)$ 不可变层冻结与异步低优 `trash` 回收哲学，全部代码 100% 由本仓原生 Rust `no_std` 实现，
//! 并在内核层彻底突破用户态 FUSE/NFS 守护进程局限——将文件系统隔离与进程 Capsicum 能力模式、
//! 统一沙箱硬内存配额（`SandboxMemAccount`）及 EEVDF `IDLE_GC` 调度器强制合一：
//!
//! 1. **四类路径语义策略引擎（[`PathClass`]）**：
//!    - `Source`：源码主树（CoW 隔离、纯标量 FNV-1a + Castagnoli CRC32C 确定性指纹、`diff`、`snap`/`fork`、三路冲突合并 `apply`）；
//!    - `Cache`：`target/`、`build/`、`cache/`、`node_modules/`、`*.o` 等，零拷贝原位共享，经 **Change-Time Fence** 隔离宿主更新；
//!    - `Local`（含 `Secret` 规则：`.env`、`.env.*`、`*.key`、`*.pem`、`credentials*`、`id_ed25519` 等）：
//!      写时 Copy-Up 到本 Checkout Upper、永不进入 `diff`/`apply`/快照；且在 `cap_mode` 沙箱内由内核强制拒读并写入 `F4` `AUDIT_RING`；
//!    - `Hidden`（`.venv/`、`.tox/`、`.DS_Store`、`._*` 等）：在 Checkout 视图中彻底隐身（`ENOENT`）；
//! 2. **单调时钟 `Change-Time Fence`**：创建 Checkout 瞬间记录 `fence_epoch`，原位透传读取 `change_epoch < fence_epoch`
//!    的基线 `Cache` 文件；宿主更新任意缓存产物推进 `change_epoch >= fence_epoch` 后，旧 Checkout 自动屏蔽（`ENOENT`）；
//! 3. **稳定文件身份（`Slot + Generation + Identity`）+ Whiteout + $O(1)$ 目录逻辑重定向（Redirect）**；
//! 4. **Buddy 页帧承载的有界 `Memory Tier`**（直接记入所属沙箱 `SandboxMemAccount` 硬配额并打 `PG_ZERO_ON_FREE` 敏感清零标记）；
//! 5. **$O(1)$ `snap`/`fork` + 三路哈希冲突检测 `apply`（冲突返回 `ECONFLICT`，无冲突经 `ext4` JBD2 WAL 原子落盘）+ 乐观并发 `discard(if_touched)` + `IDLE_GC` 异步 `trash` 回收**。

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use crate::fs::crc32c;
use crate::fs::vfs::{self, DirEntry, FileType, Filesystem, Metadata, StatFs, VfsError};
use crate::mm::addr::{PAGE_SIZE_4K, PhysAddr};
use crate::mm::address_space::SandboxMemAccount;
use crate::mm::buddy::{self, KERNEL_BUDDY_HEADROOM_FRAMES};
use crate::sched;
use crate::sched::task::{AgentRole, SpawnConfig};
use crate::sync::{IrqSpinLock, Semaphore, TaskMutex};
use crate::user::cap::{self, AuditEventKind, CapRights};

/// Checkout 最大并发槽位数（Slot `1..=64`，槽位 0 保留给 `/wt` 虚拟根）。
pub const MAX_CHECKOUT_SLOTS: usize = 64;

/// 全局 Memory Tier 物理页预算硬上限（2048 页 = 8 MiB），防止短命写缓冲耗尽内核物理 RAM。
pub const MEM_TIER_MAX_PAGES: usize = 2048;

/// 单次可审查与可提交的 `Source` 变更条数硬上限（`diff` 审查与 `apply` 落盘强制统一，杜绝未审查变更静默提交）。
pub const MAX_REVIEWABLE_DIFFS: usize = 512;

/// 单个 Checkout 允许堆叠的不可变 `FrozenLayer` 硬上限（限制快照深度与查询开销，超限返回 `LimitExceeded` / `ENOSPC`）。
pub const MAX_FROZEN_LAYERS: usize = 64;

/// FNV-1a 64-bit 常量（纯标量确定性内容摘要，内核零 SIMD/浮点）。
const FNV1A_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_PRIME: u64 = 0x0000_0100_0000_01b3;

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
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub enum IdSpace {
    Base = 0,
    Upper = 1,
    Frozen = 2,
}

/// 编码 53-bit 带代际稳定虚拟 `file_id`：
/// `((slot & 0x7F) << 46) | ((generation & 0x3FFF) << 32) | ((space & 0x3) << 30) | (value & 0x3FFF_FFFF)`。
#[inline]
pub const fn encode_file_id(slot: u16, generation: u32, space: IdSpace, value: u64) -> u64 {
    let s = ((slot as u64) & 0x7F) << 46;
    let g = ((generation as u64) & 0x3FFF) << 32;
    let sp = ((space as u64) & 0x3) << 30;
    let val = value & 0x3FFF_FFFF;
    s | g | sp | val
}

/// 解码 53-bit 稳定虚拟 `file_id` 为 `(slot, generation_14b, space, value)`。
#[inline]
pub const fn decode_file_id(file_id: u64) -> (u16, u32, u8, u64) {
    let slot = ((file_id >> 46) & 0x7F) as u16;
    let generation = ((file_id >> 32) & 0x3FFF) as u32;
    let space = ((file_id >> 30) & 0x3) as u8;
    let value = file_id & 0x3FFF_FFFF;
    (slot, generation, space, value)
}

/// 将 14-bit 代际号递增并跳过 0（`1..=0x3FFF`），确保 `wt_id` 与 53-bit `file_id` 代际完全一致。
#[inline]
const fn next_generation(cur: u32) -> u32 {
    let next = cur.wrapping_add(1) & 0x3FFF;
    if next == 0 { 1 } else { next }
}

/// 编码包含槽位与单调代际的防复用句柄 `wt_id = (generation << 16) | slot`。
#[inline]
pub const fn encode_wt_id(slot: u16, generation: u32) -> u64 {
    ((generation as u64) << 16) | (slot as u64)
}

#[inline]
pub const fn decode_wt_id(wt_id: u64) -> (u16, u32) {
    ((wt_id & 0xFFFF) as u16, ((wt_id >> 16) & 0xFFFF_FFFF) as u32)
}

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

/// 内置路径语义分类器（先基于规范化相对路径判定，首条命中生效，目录级非 Source 规则自动覆盖整棵子树）。
pub fn classify_path(rel_path: &str) -> PathClass {
    let norm = match normalize_rel_path_allow_root(rel_path) {
        Ok(s) => s,
        Err(_) => return PathClass::Hidden,
    };
    if norm.is_empty() {
        return PathClass::Source;
    }

    let mut last_seg = "";
    for seg in norm.split('/') {
        if seg.is_empty() {
            continue;
        }
        last_seg = seg;
        // 1. Hidden 规则优先（虚拟环境与系统元数据彻底隐身）
        if matches!(
            seg,
            ".venv" | ".tox" | ".nox" | ".DS_Store" | "Thumbs.db" | "desktop.ini"
        ) || seg.starts_with("._")
        {
            return PathClass::Hidden;
        }
        // 2. Secret 目录规则（整棵凭据目录划入 Local{is_secret: true}）
        if matches!(seg, ".ssh" | ".gnupg" | ".aws" | ".kube" | ".docker") {
            return PathClass::Local { is_secret: true };
        }
    }

    // 3. Secret 文件名规则
    if is_secret_basename(last_seg) {
        return PathClass::Local { is_secret: true };
    }

    // 4. Cache 目录与构建产物后缀规则（零拷贝原位共享 + Change-Time Fence）
    for seg in norm.split('/') {
        if matches!(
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
        ) {
            return PathClass::Cache;
        }
    }
    if last_seg.ends_with(".o")
        || last_seg.ends_with(".a")
        || last_seg.ends_with(".d")
        || last_seg.ends_with(".rlib")
        || last_seg.ends_with(".pyc")
    {
        return PathClass::Cache;
    }

    // 5. 普通 Local 忽略规则（不进 diff/apply/snap）
    if last_seg.ends_with(".local") || last_seg.ends_with(".log") {
        return PathClass::Local { is_secret: false };
    }

    // 6. 默认归为 Source 主源码树
    PathClass::Source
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

/// 面向 HUD F4、`demo agent` 与 `bench-agent` 的只读遥测快照。
#[derive(Clone, Copy, Debug, Default)]
#[allow(dead_code)]
pub struct CheckoutTelemetry {
    pub active_checkouts: usize,
    pub total_created: u64,
    pub total_snaps: u64,
    pub total_forks: u64,
    pub total_applies: u64,
    pub conflict_denials: u64,
    pub secret_denials: u64,
    pub fence_masks: u64,
    pub mem_tier_pages: usize,
    pub trash_pending: usize,
    pub trash_reclaimed_items: u64,
    pub trash_reclaimed_pages: u64,
    pub change_epoch: u64,
}

/// 单个 Checkout 实例统计摘要（供 `WT_OP_STAT` 导出至用户态）。
#[derive(Clone, Copy, Debug, Default)]
pub struct CheckoutStat {
    pub wt_id: u64,
    pub slot: u32,
    pub generation: u32,
    pub fence_epoch: u64,
    pub touched_seq: u64,
    pub mem_pages: u32,
    pub snap_count: u32,
    pub source_dirty: u32,
    pub cache_fence_masks: u64,
    pub secret_denials: u64,
}

/// 单调 `Change-Time Fence` 世代时钟（初始 100，保证早于任何 Checkout 打开的基线文件默认 `epoch=0 < fence`）。
static CHANGE_EPOCH: AtomicU64 = AtomicU64::new(100);
/// 宿主路径最近变更世代表（仅当宿主修改/创建/删除或显式 `bump` 路径时记录）。
static HOST_CHANGE_LOG: IrqSpinLock<BTreeMap<String, u64>> = IrqSpinLock::new(BTreeMap::new());
/// Fail-closed 淘汰水位：每当 `HOST_CHANGE_LOG` 满载淘汰最老记录时单调推进，杜绝被淘汰路径回退到 `0` 静默解除 Fence。
static HOST_CHANGE_EVICTED_FLOOR: AtomicU64 = AtomicU64::new(0);
/// 当前是否存在活跃 Checkout（无活跃 Checkout 时 `note_host_path_change` 为 O(1) 零分配快路径）。
static ACTIVE_CHECKOUT_COUNT: AtomicUsize = AtomicUsize::new(0);
/// 全局 Memory Tier 当前占用的真实 Buddy 4 KiB 物理页帧数。
static MEM_TIER_USED_PAGES: AtomicUsize = AtomicUsize::new(0);

// 全局原子遥测计数器（供 HUD F4 零锁读取）
static STAT_TOTAL_CREATED: AtomicU64 = AtomicU64::new(0);
static STAT_TOTAL_SNAPS: AtomicU64 = AtomicU64::new(0);
static STAT_TOTAL_FORKS: AtomicU64 = AtomicU64::new(0);
static STAT_TOTAL_APPLIES: AtomicU64 = AtomicU64::new(0);
static STAT_CONFLICT_DENIALS: AtomicU64 = AtomicU64::new(0);
static STAT_SECRET_DENIALS: AtomicU64 = AtomicU64::new(0);
static STAT_FENCE_MASKS: AtomicU64 = AtomicU64::new(0);
static STAT_TRASH_PENDING: AtomicUsize = AtomicUsize::new(0);
static STAT_TRASH_RECLAIMED_ITEMS: AtomicU64 = AtomicU64::new(0);
static STAT_TRASH_RECLAIMED_PAGES: AtomicU64 = AtomicU64::new(0);

/// 有界写入 `HOST_CHANGE_LOG`：超过 1024 条时淘汰最老 256 条并推进 fail-closed `HOST_CHANGE_EVICTED_FLOOR`。
fn record_host_change_bounded(norm: String, epoch: u64) {
    let mut log = HOST_CHANGE_LOG.lock();
    if log.len() >= 1024 && !log.contains_key(&norm) {
        let mut oldest: Vec<(u64, String)> = log
            .iter()
            .map(|(k, &v)| (v, k.clone()))
            .collect();
        oldest.sort_by_key(|(v, _)| *v);
        let mut max_evicted = 0u64;
        for (ep, k) in oldest.into_iter().take(256) {
            if ep > max_evicted {
                max_evicted = ep;
            }
            log.remove(&k);
        }
        if max_evicted > 0 {
            HOST_CHANGE_EVICTED_FLOOR.fetch_max(max_evicted, Ordering::AcqRel);
        }
    }
    log.insert(norm, epoch);
}

#[inline]
fn current_change_epoch() -> u64 {
    CHANGE_EPOCH.fetch_add(1, Ordering::SeqCst) + 1
}

/// 推进全局 `CHANGE_EPOCH` 并记录宿主路径 `abs_path` 的最新变更世代（供 VFS 写路径、`MAP_SHARED` 可写映射与 `WT_OP_FENCE_BUMP` 调用）。
pub fn note_host_path_change(abs_path: &str) -> u64 {
    if abs_path == "/wt" || abs_path.starts_with("/wt/") {
        return CHANGE_EPOCH.load(Ordering::SeqCst);
    }
    let epoch = CHANGE_EPOCH.fetch_add(1, Ordering::SeqCst) + 1;
    // 与 create_checkout_owned 的 SeqCst 递增形成严格 Dekker 序，消除首个 Checkout 0->1 栅栏采样竞态
    if ACTIVE_CHECKOUT_COUNT.load(Ordering::SeqCst) > 0
        && let Ok(norm) = vfs::normalize_path(abs_path)
    {
        record_host_change_bounded(norm, epoch);
    }
    epoch
}

/// 强制推进指定宿主路径的变更世代（有界裁剪，供内核自检与授权 `WT_OP_FENCE_BUMP` 调用）。
#[cfg_attr(not(feature = "qemu-test"), allow(dead_code))]
pub fn bump_fence_for_path(abs_path: &str) -> Result<u64, CheckoutError> {
    let norm = vfs::normalize_path(abs_path).map_err(|_| CheckoutError::InvalidPath)?;
    if norm == "/wt" || norm.starts_with("/wt/") {
        return Err(CheckoutError::InvalidPath);
    }
    let epoch = CHANGE_EPOCH.fetch_add(1, Ordering::AcqRel) + 1;
    record_host_change_bounded(norm, epoch);
    Ok(epoch)
}

/// 校验目标路径严格落在指定 Checkout 的 `base_root` 子树内后再推进其 Change-Time Fence（防止跨 Checkout 致盲或全局 `/mnt` 屏蔽）。
pub fn bump_fence_for_checkout_path(wt_id: u64, abs_path: &str) -> Result<u64, CheckoutError> {
    let norm = vfs::normalize_path(abs_path).map_err(|_| CheckoutError::InvalidPath)?;
    if norm == "/wt" || norm.starts_with("/wt/") {
        return Err(CheckoutError::InvalidPath);
    }
    let base_root = {
        let mut reg = REGISTRY.lock();
        let wt = reg.get_by_id_mut(wt_id)?;
        wt.base.base_root.clone()
    };
    let in_base = norm
        .strip_prefix(base_root.as_str())
        .is_some_and(|rest| rest.starts_with('/'));
    if !in_base {
        return Err(CheckoutError::AccessDenied);
    }
    let epoch = CHANGE_EPOCH.fetch_add(1, Ordering::AcqRel) + 1;
    record_host_change_bounded(norm, epoch);
    Ok(epoch)
}

/// 清除指定前缀下的宿主变更记录（用于测试/演练清理完毕后消除 SLUB 残留）。
pub fn clear_host_change_log_prefix(prefix: &str) {
    let Ok(norm) = vfs::normalize_path(prefix) else {
        return;
    };
    let mut log = HOST_CHANGE_LOG.lock();
    log.retain(|k, _| k != &norm && !k.starts_with(&alloc::format!("{}/", norm)));
    if log.is_empty() {
        log.clear();
    }
}

#[inline]
fn host_path_epoch(abs_path: &str) -> u64 {
    let floor = HOST_CHANGE_EVICTED_FLOOR.load(Ordering::Acquire);
    let log = HOST_CHANGE_LOG.lock();
    let mut max_ep = log.get(abs_path).copied().unwrap_or(0).max(floor);
    let mut cur = abs_path;
    while let Some(slash) = cur.rfind('/') {
        if slash == 0 {
            break;
        }
        cur = &cur[..slash];
        if let Some(&ep) = log.get(cur)
            && ep > max_ep
        {
            max_ep = ep;
        }
    }
    max_ep
}

/// 返回全局 AI-Native Checkout 引擎实时遥测快照（无阻塞，供 HUD F4 与 `bench-agent` 读取）。
pub fn telemetry() -> CheckoutTelemetry {
    CheckoutTelemetry {
        active_checkouts: ACTIVE_CHECKOUT_COUNT.load(Ordering::Acquire),
        total_created: STAT_TOTAL_CREATED.load(Ordering::Acquire),
        total_snaps: STAT_TOTAL_SNAPS.load(Ordering::Acquire),
        total_forks: STAT_TOTAL_FORKS.load(Ordering::Acquire),
        total_applies: STAT_TOTAL_APPLIES.load(Ordering::Acquire),
        conflict_denials: STAT_CONFLICT_DENIALS.load(Ordering::Acquire),
        secret_denials: STAT_SECRET_DENIALS.load(Ordering::Acquire),
        fence_masks: STAT_FENCE_MASKS.load(Ordering::Acquire),
        mem_tier_pages: MEM_TIER_USED_PAGES.load(Ordering::Acquire),
        trash_pending: STAT_TRASH_PENDING.load(Ordering::Acquire),
        trash_reclaimed_items: STAT_TRASH_RECLAIMED_ITEMS.load(Ordering::Acquire),
        trash_reclaimed_pages: STAT_TRASH_RECLAIMED_PAGES.load(Ordering::Acquire),
        change_epoch: CHANGE_EPOCH.load(Ordering::Acquire),
    }
}

// ============================================================================
// Buddy 页帧承载的 Memory Tier 写缓冲（与沙箱统一配额 + Zero-on-Free 深度融合）
// ============================================================================

/// 单个由 Buddy 4 KiB 物理页帧承载的 Memory Tier 文件缓冲。
///
/// 每分配 1 页均：
/// 1. 计入全局 `MEM_TIER_USED_PAGES` 硬上限与所属沙箱 `SandboxMemAccount` 硬配额；
/// 2. 标记 `PG_ZERO_ON_FREE`（释放回 Buddy 前确定性清零 4096 字节，防敏感上下文残留）；
/// 3. `Drop` 时确定性归还全部物理页帧与配额账本，确保 `buddy_leaked == 0`。
struct MemTierFile {
    pages: Vec<PhysAddr>,
    size: usize,
    mode: u16,
    stable_ino: u64,
    account: Option<Arc<SandboxMemAccount>>,
}

impl MemTierFile {
    fn new(mode: u16, stable_ino: u64, account: Option<Arc<SandboxMemAccount>>) -> Self {
        Self {
            pages: Vec::new(),
            size: 0,
            mode,
            stable_ino,
            account,
        }
    }

    #[inline]
    fn page_count(&self) -> usize {
        self.pages.len()
    }

    fn ensure_pages(&mut self, needed: usize) -> Result<(), CheckoutError> {
        let old_len = self.pages.len();
        let rollback = |pages: &mut Vec<PhysAddr>, account: &Option<Arc<SandboxMemAccount>>| {
            let mut freed = 0usize;
            while pages.len() > old_len {
                if let Some(pa) = pages.pop() {
                    buddy::free_frame(pa);
                    freed += 1;
                }
            }
            if freed > 0 {
                MEM_TIER_USED_PAGES.fetch_sub(freed, Ordering::AcqRel);
                if let Some(acc) = account {
                    acc.release_wt(freed as u32);
                }
            }
        };
        while self.pages.len() < needed {
            // 1. 先检查全局 Memory Tier 预算上限
            let prev = MEM_TIER_USED_PAGES.fetch_add(1, Ordering::AcqRel);
            if prev >= MEM_TIER_MAX_PAGES {
                MEM_TIER_USED_PAGES.fetch_sub(1, Ordering::AcqRel);
                rollback(&mut self.pages, &self.account);
                return Err(CheckoutError::QuotaExceeded);
            }
            // 2. 检查所属沙箱统一硬内存配额（与虚存按需/CoW 页共享同一笔账！）
            if let Some(ref acc) = self.account
                && acc.try_charge_wt(1).is_err()
            {
                MEM_TIER_USED_PAGES.fetch_sub(1, Ordering::AcqRel);
                let pid = sched::current_tid_lockfree();
                cap::record_cap_event(
                    pid,
                    AuditEventKind::MemQuotaDenied,
                    -1,
                    0,
                    CapRights::EMPTY,
                    CapRights::WRITE,
                    "wt_mem_tier quota exceeded",
                );
                rollback(&mut self.pages, &self.account);
                return Err(CheckoutError::QuotaExceeded);
            }
            // 3. 分配已清零且带 PG_ZERO_ON_FREE 标记的真实 4 KiB Buddy 帧
            let Some(pa) = buddy::alloc_frame_sensitive(KERNEL_BUDDY_HEADROOM_FRAMES) else {
                if let Some(ref acc) = self.account {
                    acc.release_wt(1);
                }
                MEM_TIER_USED_PAGES.fetch_sub(1, Ordering::AcqRel);
                rollback(&mut self.pages, &self.account);
                return Err(CheckoutError::QuotaExceeded);
            };
            self.pages.push(pa);
        }
        Ok(())
    }

    fn write_at(&mut self, offset: usize, data: &[u8]) -> Result<usize, CheckoutError> {
        if data.is_empty() {
            return Ok(0);
        }
        let end = offset
            .checked_add(data.len())
            .ok_or(CheckoutError::QuotaExceeded)?;
        let needed_pages = end.div_ceil(PAGE_SIZE_4K as usize);
        self.ensure_pages(needed_pages)?;

        let mut written = 0usize;
        while written < data.len() {
            let pos = offset + written;
            let page_idx = pos / (PAGE_SIZE_4K as usize);
            let page_off = pos % (PAGE_SIZE_4K as usize);
            let chunk = ((PAGE_SIZE_4K as usize) - page_off).min(data.len() - written);
            let pa = self.pages[page_idx];
            unsafe {
                core::ptr::copy_nonoverlapping(
                    data.as_ptr().add(written),
                    pa.as_mut_ptr::<u8>().add(page_off),
                    chunk,
                );
            }
            written += chunk;
        }
        if end > self.size {
            self.size = end;
        }
        Ok(written)
    }

    fn read_at(&self, offset: usize, buf: &mut [u8]) -> usize {
        if offset >= self.size || buf.is_empty() {
            return 0;
        }
        let avail = (self.size - offset).min(buf.len());
        let mut done = 0usize;
        while done < avail {
            let pos = offset + done;
            let page_idx = pos / (PAGE_SIZE_4K as usize);
            let page_off = pos % (PAGE_SIZE_4K as usize);
            let chunk = ((PAGE_SIZE_4K as usize) - page_off).min(avail - done);
            let pa = self.pages[page_idx];
            unsafe {
                core::ptr::copy_nonoverlapping(
                    pa.as_mut_ptr::<u8>().add(page_off) as *const u8,
                    buf.as_mut_ptr().add(done),
                    chunk,
                );
            }
            done += chunk;
        }
        done
    }

    /// 零堆分配逐 4 KiB 页流式将内容写入目标 VFS 路径（替代多 MiB `to_vec()`，彻底杜绝大文件 OOM Panic）。
    fn write_to_vfs(&self, abs: &str, mode: u16) -> Result<(), CheckoutError> {
        vfs::write_all_with_mode(abs, &[], mode).map_err(CheckoutError::from)?;
        let mut offset = 0usize;
        for &pa in &self.pages {
            if offset >= self.size {
                break;
            }
            let chunk_len = (self.size - offset).min(PAGE_SIZE_4K as usize);
            let slice = unsafe {
                core::slice::from_raw_parts(pa.as_mut_ptr::<u8>() as *const u8, chunk_len)
            };
            vfs::write_at(abs, offset as u64, slice).map_err(CheckoutError::from)?;
            offset += chunk_len;
        }
        Ok(())
    }

    /// 零堆分配逐页流式计算 `(fnv1a_64, crc32c)` 内容双指纹（用于 `diff` / `stat`，绝不克隆整文件 `Vec<u8>`）。
    fn fingerprint_streaming(&self) -> (u64, u32) {
        let mut fnv = FNV1A_OFFSET;
        let mut crc = 0xFFFF_FFFFu32;
        let mut remain = self.size;
        for &pa in &self.pages {
            if remain == 0 {
                break;
            }
            let chunk = remain.min(PAGE_SIZE_4K as usize);
            let slice =
                unsafe { core::slice::from_raw_parts(pa.as_mut_ptr::<u8>() as *const u8, chunk) };
            for &b in slice {
                fnv ^= b as u64;
                fnv = fnv.wrapping_mul(FNV1A_PRIME);
            }
            crc = crc32c::crc32c_raw(crc, slice);
            remain -= chunk;
        }
        (fnv, crc ^ 0xFFFF_FFFF)
    }

    fn truncate(&mut self, new_size: usize) -> Result<(), CheckoutError> {
        if new_size > self.size {
            let needed = new_size.div_ceil(PAGE_SIZE_4K as usize);
            self.ensure_pages(needed)?;
            self.size = new_size;
            return Ok(());
        }
        let keep_pages = new_size.div_ceil(PAGE_SIZE_4K as usize);
        // 清零尾页截断后的残余字节
        if keep_pages > 0 {
            let tail_off = new_size % (PAGE_SIZE_4K as usize);
            if tail_off != 0 {
                let pa = self.pages[keep_pages - 1];
                unsafe {
                    core::ptr::write_bytes(
                        pa.as_mut_ptr::<u8>().add(tail_off),
                        0,
                        (PAGE_SIZE_4K as usize) - tail_off,
                    );
                }
            }
        }
        let mut freed = 0usize;
        while self.pages.len() > keep_pages {
            if let Some(pa) = self.pages.pop() {
                buddy::free_frame(pa);
                freed += 1;
            }
        }
        if freed > 0 {
            MEM_TIER_USED_PAGES.fetch_sub(freed, Ordering::AcqRel);
            if let Some(ref acc) = self.account {
                acc.release_wt(freed as u32);
            }
        }
        self.size = new_size;
        Ok(())
    }

    /// 零连续堆分配逐 4 KiB 物理页帧拷贝（彻底消除 >4 MiB `to_vec()` OOM Panic）。
    fn clone_into(&self, new_account: Option<Arc<SandboxMemAccount>>) -> Result<Self, CheckoutError> {
        let mut dst = Self::new(self.mode, self.stable_ino, new_account);
        if self.size > 0 {
            let needed_pages = self.size.div_ceil(PAGE_SIZE_4K as usize);
            dst.ensure_pages(needed_pages)?;
            for (i, &src_pa) in self.pages.iter().take(needed_pages).enumerate() {
                let dst_pa = dst.pages[i];
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        src_pa.as_mut_ptr::<u8>() as *const u8,
                        dst_pa.as_mut_ptr::<u8>(),
                        PAGE_SIZE_4K as usize,
                    );
                }
            }
            dst.size = self.size;
        }
        Ok(dst)
    }
}

impl Drop for MemTierFile {
    fn drop(&mut self) {
        let count = self.pages.len();
        for pa in self.pages.drain(..) {
            buddy::free_frame(pa);
        }
        if count > 0 {
            MEM_TIER_USED_PAGES.fetch_sub(count, Ordering::AcqRel);
            if let Some(ref acc) = self.account {
                acc.release_wt(count as u32);
            }
        }
    }
}

/// Upper / Frozen 层中的单个路径条目（支持常规文件、目录（含 `opaque` 禁穿透标记）与 Whiteout 墓碑）。
enum LayerEntry {
    File(MemTierFile),
    Dir {
        mode: u16,
        stable_ino: u64,
        opaque: bool,
    },
    Whiteout,
}

impl LayerEntry {
    fn mem_pages(&self) -> usize {
        match self {
            Self::File(f) => f.page_count(),
            Self::Dir { .. } | Self::Whiteout => 0,
        }
    }
}

/// 可写 Upper 层（含 Memory Tier 条目与 $O(1)$ 目录逻辑重定向映射 `new_dir -> lower_origin_dir`）。
struct UpperLayer {
    entries: BTreeMap<String, LayerEntry>,
    redirects: BTreeMap<String, String>,
}

impl UpperLayer {
    fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            redirects: BTreeMap::new(),
        }
    }

    fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.redirects.is_empty()
    }

    fn mem_pages(&self) -> usize {
        self.entries.values().map(LayerEntry::mem_pages).sum()
    }
}

/// 经 `snap` 在 $O(1)$ 内冻结的不可变只读层（被 `fork` 跨 Checkout 零拷贝 `Arc` 共享）。
struct FrozenLayer {
    #[allow(dead_code)]
    snap_id: u64,
    entries: BTreeMap<String, LayerEntry>,
    redirects: BTreeMap<String, String>,
}

impl FrozenLayer {
    fn from_upper(snap_id: u64, upper: UpperLayer) -> Self {
        Self {
            snap_id,
            entries: upper.entries,
            redirects: upper.redirects,
        }
    }

    fn mem_pages(&self) -> usize {
        self.entries.values().map(LayerEntry::mem_pages).sum()
    }
}

/// 打开 Checkout 时捕获的基线 `Source` 文件指纹表（用于三路冲突检测 `apply`）。
#[derive(Clone, Debug)]
struct CapturedSourceEntry {
    #[allow(dead_code)]
    base_ino: u64,
    size: u64,
    mode: u16,
    fnv64: u64,
    crc32c: u32,
}

#[derive(Clone)]
struct BaseCapture {
    base_root: String,
    sources: BTreeMap<String, CapturedSourceEntry>,
}

/// 绑定到指定 `SandboxMemAccount` 的共享 `frozen_layers` 配额记账守卫。
/// 随 `Checkout` 转移至 `TrashItem`，并在析构或 `bind_account` 重绑时确定性归还 `release_wt`，
/// 保证任何跨 `fork()` 共享的不可变层页帧都被计入硬配额且销毁后严丝合缝归零（无泄漏、无下溢、无双释）。
struct SharedFrozenCharge {
    account: Option<Arc<SandboxMemAccount>>,
    pages: u32,
}

impl SharedFrozenCharge {
    const fn empty() -> Self {
        Self {
            account: None,
            pages: 0,
        }
    }

    fn release_and_clear(&mut self) {
        if self.pages > 0
            && let Some(ref acc) = self.account
        {
            acc.release_wt(self.pages);
        }
        self.pages = 0;
        self.account = None;
    }

    fn replace_without_release(&mut self, account: Option<Arc<SandboxMemAccount>>, pages: u32) {
        self.account = account;
        self.pages = pages;
    }
}

impl Drop for SharedFrozenCharge {
    fn drop(&mut self) {
        self.release_and_clear();
    }
}

/// 单个活跃 Checkout 实例。
struct Checkout {
    name: String,
    slot: u16,
    generation: u32,
    wt_id: u64,
    owner_pid: u32,
    fence_epoch: u64,
    touched_seq: u64,
    next_synth_id: u64,
    base: Arc<BaseCapture>,
    frozen_layers: Vec<Arc<FrozenLayer>>,
    upper: UpperLayer,
    owner_account: Option<Arc<SandboxMemAccount>>,
    shared_frozen_charge: SharedFrozenCharge,
    cache_fence_masks: u64,
    secret_denials: u64,
}

/// 单次 `apply_checkout` 可在内存中保留的 before-image 与自覆盖重定向快照字节总上限（4 MiB，4 KiB 分块可失败分配）。
const MAX_APPLY_SNAPSHOT_BYTES: usize = 4 * 1024 * 1024;

/// 4 KiB 分块可失败字节缓冲（绝不做 >4 KiB 连续堆分配，用于 `apply_checkout` 回滚与自覆盖重定向快照）。
struct ChunkedBytes {
    chunks: Vec<Vec<u8>>,
}

impl ChunkedBytes {
    fn read_from_vfs(abs: &str, budget_remaining: &mut usize) -> Result<Self, CheckoutError> {
        let mut chunks: Vec<Vec<u8>> = Vec::new();
        let mut offset = 0u64;
        loop {
            let mut buf = Vec::new();
            buf.try_reserve_exact(PAGE_SIZE_4K as usize)
                .map_err(|_| CheckoutError::QuotaExceeded)?;
            buf.resize(PAGE_SIZE_4K as usize, 0);
            let n = vfs::read_at(abs, offset, &mut buf).map_err(CheckoutError::from)?;
            if n == 0 {
                break;
            }
            if n > *budget_remaining {
                return Err(CheckoutError::QuotaExceeded);
            }
            *budget_remaining -= n;
            buf.truncate(n);
            chunks
                .try_reserve(1)
                .map_err(|_| CheckoutError::QuotaExceeded)?;
            chunks.push(buf);
            offset = offset.saturating_add(n as u64);
            if n < PAGE_SIZE_4K as usize {
                break;
            }
        }
        Ok(Self { chunks })
    }

    fn write_to_vfs(&self, abs: &str, mode: u16) -> Result<(), CheckoutError> {
        vfs::write_all_with_mode(abs, &[], mode).map_err(CheckoutError::from)?;
        let mut offset = 0u64;
        for c in &self.chunks {
            if !c.is_empty() {
                vfs::write_at(abs, offset, c).map_err(CheckoutError::from)?;
                offset = offset.saturating_add(c.len() as u64);
            }
        }
        Ok(())
    }
}

/// 逐 4 KiB 块流式拷贝基线 VFS 文件（无多 MiB 连续分配，供目录重定向 `apply` 使用）。
#[inline(never)]
fn vfs_copy_streaming(src_abs: &str, dst_abs: &str, mode: u16) -> Result<(), CheckoutError> {
    vfs::write_all_with_mode(dst_abs, &[], mode).map_err(CheckoutError::from)?;
    let mut buf = Vec::new();
    buf.try_reserve_exact(PAGE_SIZE_4K as usize)
        .map_err(|_| CheckoutError::QuotaExceeded)?;
    buf.resize(PAGE_SIZE_4K as usize, 0);
    let mut offset = 0u64;
    loop {
        let n = vfs::read_at(src_abs, offset, &mut buf).map_err(CheckoutError::from)?;
        if n == 0 {
            break;
        }
        vfs::write_at(dst_abs, offset, &buf[..n]).map_err(CheckoutError::from)?;
        offset = offset.saturating_add(n as u64);
        if n < buf.len() {
            break;
        }
    }
    Ok(())
}

/// 以单个可失败 4 KiB 块缓冲逐块流式计算基线 VFS 文件长度与双指纹 `(size, fnv1a_64, crc32c)`（支持 >2 MiB 文件，绝不 OOM Panic）。
#[inline(never)]
fn vfs_file_fingerprint_streaming(abs: &str) -> Result<(u64, u64, u32), CheckoutError> {
    let mut fnv = FNV1A_OFFSET;
    let mut crc = 0xFFFF_FFFFu32;
    let mut buf = Vec::new();
    buf.try_reserve_exact(PAGE_SIZE_4K as usize)
        .map_err(|_| CheckoutError::QuotaExceeded)?;
    buf.resize(PAGE_SIZE_4K as usize, 0);
    let mut offset = 0u64;
    loop {
        let n = vfs::read_at(abs, offset, &mut buf).map_err(CheckoutError::from)?;
        if n == 0 {
            break;
        }
        let slice = &buf[..n];
        for &b in slice {
            fnv ^= b as u64;
            fnv = fnv.wrapping_mul(FNV1A_PRIME);
        }
        crc = crc32c::crc32c_raw(crc, slice);
        offset = offset.saturating_add(n as u64);
        if n < buf.len() {
            break;
        }
    }
    Ok((offset, fnv, crc ^ 0xFFFF_FFFF))
}

impl Checkout {
    fn alloc_synth_ino(&mut self, space: IdSpace) -> u64 {
        let val = self.next_synth_id;
        self.next_synth_id = self.next_synth_id.saturating_add(1);
        encode_file_id(self.slot, self.generation, space, val)
    }

    /// 将来自 `FrozenLayer`（可能由父 Checkout 经 `fork` 继承）的 `stable_ino` 重标为本 Checkout 的 `(slot, generation)`，
    /// 保留 `(space, value)` 不变，确保 Copy-Up 与销毁后 `ESTALE` 严格绑定到本 Checkout 代际。
    #[inline]
    fn retag_file_id(&self, raw_ino: u64) -> u64 {
        let (_, _, space_u8, val) = decode_file_id(raw_ino);
        let space = match space_u8 {
            0 => IdSpace::Base,
            1 => IdSpace::Upper,
            _ => IdSpace::Frozen,
        };
        encode_file_id(self.slot, self.generation, space, val)
    }

    fn mem_pages(&self) -> usize {
        let upper_p = self.upper.mem_pages();
        let frozen_p: usize = self.frozen_layers.iter().map(|l| l.mem_pages()).sum();
        upper_p + frozen_p
    }

    fn base_abs_path(&self, rel: &str) -> String {
        if rel.is_empty() {
            self.base.base_root.clone()
        } else if self.base.base_root == "/" {
            alloc::format!("/{}", rel)
        } else {
            alloc::format!("{}/{}", self.base.base_root, rel)
        }
    }

    /// 构造并防御校验基线绝对路径：严禁回落至 `/wt` 或 `/wt/...`（杜绝同线程重入 `REGISTRY.lock()` 死锁 Panic）。
    fn safe_base_abs_path(&self, rel: &str) -> Result<String, CheckoutError> {
        let abs = self.base_abs_path(rel);
        let norm = vfs::normalize_path(&abs).map_err(|_| CheckoutError::InvalidPath)?;
        if norm == "/wt" || norm.starts_with("/wt/") {
            return Err(CheckoutError::InvalidPath);
        }
        Ok(norm)
    }

    #[inline]
    fn parent_rel(rel: &str) -> Option<&str> {
        rel.rfind('/').map(|idx| &rel[..idx])
    }

    fn ensure_parent_dir_exists(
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
    fn find_longest_redirect<'a>(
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
    fn apply_redirects(rel: &str, redirects: &BTreeMap<String, String>) -> String {
        if let Some((new_dir, old_dir)) = Self::find_longest_redirect(rel, redirects) {
            Self::rewrite_with_redirect(rel, new_dir, old_dir)
        } else {
            String::from(rel)
        }
    }

    #[inline]
    fn rewrite_with_redirect(rel: &str, new_dir: &str, old_dir: &str) -> String {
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
    fn is_blocked_by_ancestor(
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
    fn is_dir_blocked_in_layer(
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
    fn resolve_view<'a>(&'a self, rel: &str) -> ResolvedEntry<'a> {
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
    fn lookup(&mut self, rel: &str, enforce_secret: bool) -> Result<Metadata, CheckoutError> {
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

    fn read_at(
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
    fn ensure_upper_file_for_write(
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

    fn write_at(
        &mut self,
        rel: &str,
        offset: u64,
        data: &[u8],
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
        let f = self.ensure_upper_file_for_write(rel, enforce_secret)?;
        let n = f.write_at(offset as usize, data)?;
        self.touched_seq = self.touched_seq.saturating_add(1);
        Ok(n)
    }

    fn create(&mut self, rel: &str, mode: u16, enforce_secret: bool) -> Result<Metadata, CheckoutError> {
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
        self.upper.entries.insert(norm, LayerEntry::File(mf));
        self.touched_seq = self.touched_seq.saturating_add(1);
        Ok(Metadata {
            ino: stable_ino,
            file_type: FileType::File,
            size: 0,
            mode,
            nlink: 1,
            fs_type: "checkout",
        })
    }

    fn mkdir(&mut self, rel: &str, mode: u16, enforce_secret: bool) -> Result<Metadata, CheckoutError> {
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
        self.upper.entries.insert(
            norm,
            LayerEntry::Dir {
                mode,
                stable_ino,
                opaque: true,
            },
        );
        self.touched_seq = self.touched_seq.saturating_add(1);
        Ok(Metadata {
            ino: stable_ino,
            file_type: FileType::Dir,
            size: 0,
            mode,
            nlink: 2,
            fs_type: "checkout",
        })
    }

    fn truncate(&mut self, rel: &str, new_size: u64, enforce_secret: bool) -> Result<(), CheckoutError> {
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
        self.touched_seq = self.touched_seq.saturating_add(1);
        Ok(())
    }

    fn unlink(&mut self, rel: &str, enforce_secret: bool) -> Result<(), CheckoutError> {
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
        self.upper.entries.insert(norm, LayerEntry::Whiteout);
        self.touched_seq = self.touched_seq.saturating_add(1);
        Ok(())
    }

    /// $O(1)$ 目录逻辑重定向（重命名包含基线文件的目录无需搬运整棵子树）或文件重命名（保留 `stable_ino`）。
    fn rename(&mut self, old_rel: &str, new_rel: &str, enforce_secret: bool) -> Result<(), CheckoutError> {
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
            self.touched_seq = self.touched_seq.saturating_add(1);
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
            self.upper.entries.insert(new_norm, entry);
            self.upper
                .entries
                .insert(old_norm, LayerEntry::Whiteout);
            self.touched_seq = self.touched_seq.saturating_add(1);
            Ok(())
        } else {
            Err(CheckoutError::NotFound)
        }
    }

    /// 合并列出指定目录的可见子项（无界包装，供 VFS `WorktreeFs::readdir` 复用）。
    fn readdir(&mut self, rel: &str, enforce_secret: bool) -> Result<Vec<DirEntry>, CheckoutError> {
        let (entries, _) = self.readdir_bounded(rel, enforce_secret, usize::MAX)?;
        Ok(entries)
    }

    /// 合并列出指定目录的可见子项，并在扫描循环内严格按 `max_entries` 前置截断（绝不先无界分配再截断）。
    /// 不预收集无界 Whiteout 集合或基线全量目录 `Vec`，通过更高层直接查表 + 流式 `vfs::readdir_visit`
    /// 将内存占用严格约束在 `O(max_entries)`。
    /// 自动过滤 `Hidden`、Whiteout、`opaque` 下层阻断、以及越过 `Change-Time Fence` 的宿主新 `Cache` 项，
    /// 返回 `(entries, truncated)`。
    fn readdir_bounded(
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
    fn is_shadowed_by_higher_layers(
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
    fn collect_layer_children_bounded(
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
    fn collect_source_diff_summary(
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

    /// $O(1)$ 冻结当前 Upper 为不可变层并开启新空 Upper（受 `MAX_FROZEN_LAYERS` 硬上限保护）。
    fn snap(&mut self, next_snap_id: &mut u64) -> Result<u64, CheckoutError> {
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

enum ResolvedEntry<'a> {
    UpperFile(&'a MemTierFile),
    FrozenFile(&'a MemTierFile),
    LayerDir { mode: u16, stable_ino: u64 },
    Base(String),
    Missing,
}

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

// ============================================================================
// 异步低优 `IDLE_GC` Trash 回收队列
// ============================================================================

struct TrashItem {
    upper: UpperLayer,
    frozen_layers: Vec<Arc<FrozenLayer>>,
    #[allow(dead_code)]
    base: Arc<BaseCapture>,
    #[allow(dead_code)]
    shared_frozen_charge: SharedFrozenCharge,
}

impl TrashItem {
    /// 统计本次析构将实际归还的 Buddy Memory Tier 页数（含 Upper 与即将归零释放的独占 FrozenLayer）。
    fn reclaimable_pages(&self) -> usize {
        let mut pages = self.upper.mem_pages();
        for layer in &self.frozen_layers {
            if Arc::strong_count(layer) == 1 {
                pages += layer.mem_pages();
            }
        }
        pages
    }
}

const TRASH_QUEUE_BASE_CAP: usize = 32;
const TRASH_QUEUE_MAX_PENDING: usize = 128;

static TRASH_QUEUE: IrqSpinLock<VecDeque<TrashItem>> = IrqSpinLock::new(VecDeque::new());
static TRASH_SEM: Semaphore = Semaphore::new(0);
static TRASH_GC_STARTED: AtomicBool = AtomicBool::new(false);
static TRASH_GC_READY: AtomicBool = AtomicBool::new(false);
static TRASH_GC_IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

#[inline]
pub fn trash_gc_ready() -> bool {
    TRASH_GC_READY.load(Ordering::Acquire)
}

/// 启动运行于 EEVDF 最低权重 `AgentRole::IdleGc` 的后台异步 `trash` GC 内核线程（幂等，仅启动一次）。
pub fn ensure_trash_gc_started() {
    if !sched::is_active() {
        return;
    }
    if TRASH_GC_STARTED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    // 预分配 TRASH_QUEUE 基础容量（32 槽），避免常规异步丢弃触发动态扩容
    TRASH_QUEUE.lock().reserve(TRASH_QUEUE_BASE_CAP);
    let cfg = SpawnConfig::for_role(AgentRole::IdleGc);
    if sched::spawn_with_config("wt-trash-gc", cfg, || {
        TRASH_GC_READY.store(true, Ordering::Release);
        loop {
            TRASH_SEM.down();
            while let Some(item) = {
                let mut q = TRASH_QUEUE.lock();
                let popped = q.pop_front();
                if popped.is_some() {
                    TRASH_GC_IN_FLIGHT.fetch_add(1, Ordering::AcqRel);
                    STAT_TRASH_PENDING.store(q.len(), Ordering::Release);
                }
                popped
            } {
                let pages = item.reclaimable_pages();
                drop(item);
                STAT_TRASH_RECLAIMED_ITEMS.fetch_add(1, Ordering::AcqRel);
                STAT_TRASH_RECLAIMED_PAGES.fetch_add(pages as u64, Ordering::AcqRel);
                TRASH_GC_IN_FLIGHT.fetch_sub(1, Ordering::AcqRel);
                // 每释放一项主动让出，确保绝不干扰前台 Coordinator/Worker 尾延迟
                sched::yield_now();
            }
        }
    })
    .is_err()
    {
        TRASH_GC_STARTED.store(false, Ordering::Release);
    }
}

/// 将已移除的 Checkout 层在 $O(1)$ 内推入异步 `trash` 队列并立即返回（超过背压上限时同步回收最老项防止堆失控）。
fn enqueue_trash(item: TrashItem) {
    ensure_trash_gc_started();
    let overflow_old = {
        let mut q = TRASH_QUEUE.lock();
        let old = if q.len() >= TRASH_QUEUE_MAX_PENDING {
            q.pop_front()
        } else {
            None
        };
        q.push_back(item);
        // 在持锁临界区内原子更新待回收计数，杜绝与 wt-trash-gc / gc_drain 写 0 产生竞态覆盖
        STAT_TRASH_PENDING.store(q.len(), Ordering::Release);
        old
    };
    if let Some(old) = overflow_old {
        let pages = old.reclaimable_pages();
        drop(old);
        STAT_TRASH_RECLAIMED_ITEMS.fetch_add(1, Ordering::AcqRel);
        STAT_TRASH_RECLAIMED_PAGES.fetch_add(pages as u64, Ordering::AcqRel);
    } else {
        TRASH_SEM.up();
    }
}

/// 同步排空 `TRASH_QUEUE`（供确定性零泄漏自检与 `bench-agent` 收尾校验 `buddy_leaked == 0`）。
pub fn gc_drain() {
    loop {
        let popped = {
            let mut q = TRASH_QUEUE.lock();
            let item = q.pop_front();
            STAT_TRASH_PENDING.store(q.len(), Ordering::Release);
            item
        };
        if let Some(item) = popped {
            let pages = item.reclaimable_pages();
            drop(item);
            STAT_TRASH_RECLAIMED_ITEMS.fetch_add(1, Ordering::AcqRel);
            STAT_TRASH_RECLAIMED_PAGES.fetch_add(pages as u64, Ordering::AcqRel);
        } else if TRASH_GC_IN_FLIGHT.load(Ordering::Acquire) > 0 {
            sched::yield_now();
        } else {
            // 若高峰期突发扩容超过基础 32 槽，先在锁外预分配基础缓冲再替换，归还多余堆缓冲
            let need_shrink = {
                let q = TRASH_QUEUE.lock();
                q.is_empty() && q.capacity() > TRASH_QUEUE_BASE_CAP
            };
            if need_shrink {
                let fresh = VecDeque::with_capacity(TRASH_QUEUE_BASE_CAP);
                let old_buf = {
                    let mut q = TRASH_QUEUE.lock();
                    if q.is_empty() && q.capacity() > TRASH_QUEUE_BASE_CAP {
                        Some(core::mem::replace(&mut *q, fresh))
                    } else {
                        Some(fresh)
                    }
                };
                drop(old_buf);
            }
            break;
        }
    }
}

// ============================================================================
// Checkout 全局注册表
// ============================================================================

struct SlotState {
    generation: u32,
    checkout: Option<Checkout>,
}

struct CheckoutRegistry {
    slots: Vec<SlotState>,
    by_name: BTreeMap<String, u16>,
    next_snap_id: u64,
}

impl CheckoutRegistry {
    const fn new() -> Self {
        Self {
            slots: Vec::new(),
            by_name: BTreeMap::new(),
            next_snap_id: 1,
        }
    }

    fn ensure_init(&mut self) {
        if self.slots.is_empty() {
            self.slots.reserve(MAX_CHECKOUT_SLOTS + 1);
            for _ in 0..=MAX_CHECKOUT_SLOTS {
                self.slots.push(SlotState {
                    generation: 1,
                    checkout: None,
                });
            }
        }
    }

    fn alloc_slot(&mut self) -> Option<(u16, u32)> {
        self.ensure_init();
        for idx in 1..=MAX_CHECKOUT_SLOTS {
            if self.slots[idx].checkout.is_none() {
                let generation = self.slots[idx].generation;
                return Some((idx as u16, generation));
            }
        }
        None
    }

    fn get_by_id_mut(&mut self, wt_id: u64) -> Result<&mut Checkout, CheckoutError> {
        self.ensure_init();
        let (slot, generation) = decode_wt_id(wt_id);
        let idx = slot as usize;
        if idx == 0 || idx > MAX_CHECKOUT_SLOTS {
            return Err(CheckoutError::Stale);
        }
        let st = &mut self.slots[idx];
        if st.generation != generation {
            return Err(CheckoutError::Stale);
        }
        st.checkout.as_mut().ok_or(CheckoutError::Stale)
    }

    fn get_by_name_mut(&mut self, name: &str) -> Result<&mut Checkout, CheckoutError> {
        self.ensure_init();
        let &slot = self.by_name.get(name).ok_or(CheckoutError::NotFound)?;
        let idx = slot as usize;
        self.slots
            .get_mut(idx)
            .and_then(|s| s.checkout.as_mut())
            .ok_or(CheckoutError::NotFound)
    }
}

/// 全局 `apply` 串行化互斥锁（锁序严格在 `REGISTRY` 与 `AddressSpace` 之前，消除并发 `apply` / `SYS_MMAP_FILE` TOCTOU）。
static APPLY_LOCK: TaskMutex<()> = TaskMutex::new(());
static REGISTRY: TaskMutex<CheckoutRegistry> = TaskMutex::new(CheckoutRegistry::new());
static MOUNTED_WORKTREE_FS: IrqSpinLock<Option<Arc<WorktreeFs>>> = IrqSpinLock::new(None);

/// 获取全局 `APPLY_LOCK` 门闩守卫（供 `SYS_MMAP_FILE` 与 `apply_checkout` 序列化，严格遵守 `APPLY_LOCK -> AddressSpace -> mmap_active_inodes` 锁序）。
pub fn lock_apply_gate() -> crate::sync::rt_mutex::TaskMutexGuard<'static, ()> {
    APPLY_LOCK.lock()
}

/// 注册挂载于 `/wt` 的 [`WorktreeFs`] 单例，供 [`open_file_by_id`] 零分配复用。
pub fn register_mounted_fs(fs: Arc<WorktreeFs>) {
    *MOUNTED_WORKTREE_FS.lock() = Some(fs);
}

fn mounted_worktree_fs() -> Arc<dyn Filesystem> {
    if let Some(ref fs) = *MOUNTED_WORKTREE_FS.lock() {
        Arc::clone(fs) as Arc<dyn Filesystem>
    } else {
        Arc::new(WorktreeFs) as Arc<dyn Filesystem>
    }
}

/// 校验 Checkout 名称合法性（禁止 `/`、`..`、`.`、空串或超长名称）。
fn validate_checkout_name(name: &str) -> Result<(), CheckoutError> {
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

/// 捕获基线目录中的 `Source` 类常规文件指纹（跳过 `Cache`、`Local`、`Hidden` 目录，确保 `Cache` 零扫描零拷贝！）。
fn capture_base_sources(base_root: &str) -> Result<BaseCapture, CheckoutError> {
    let norm = vfs::normalize_path(base_root).map_err(|_| CheckoutError::InvalidPath)?;
    if norm == "/"
        || norm == "/wt"
        || norm.starts_with("/wt/")
        || "/wt".starts_with(&alloc::format!("{}/", norm))
        || norm == "/proc"
        || norm.starts_with("/proc/")
    {
        // 严禁以 `/`、`/wt` 祖先目录或虚拟文件系统作为基线（彻底杜绝同线程重入 `REGISTRY.lock()` 死锁 Panic）
        return Err(CheckoutError::InvalidPath);
    }
    let meta = vfs::stat(&norm).map_err(CheckoutError::from)?;
    if meta.file_type != FileType::Dir {
        return Err(CheckoutError::InvalidPath);
    }

    let mut sources = BTreeMap::new();
    let mut stack: Vec<String> = Vec::new();
    stack.push(String::new());

    // 有界目录遍历（最多捕获 512 项 `Source` 条目，严格跳过 Cache/Local/Hidden 子树且不消耗配额！）
    let mut visited = 0usize;
    while let Some(rel_dir) = stack.pop() {
        if visited >= 512 {
            break;
        }
        let abs_dir = if rel_dir.is_empty() {
            norm.clone()
        } else if norm == "/" {
            alloc::format!("/{}", rel_dir)
        } else {
            alloc::format!("{}/{}", norm, rel_dir)
        };
        let Ok(entries) = vfs::readdir(&abs_dir) else {
            continue;
        };
        for e in entries {
            if visited >= 512 {
                break;
            }
            let child_rel = if rel_dir.is_empty() {
                e.name.clone()
            } else {
                alloc::format!("{}/{}", rel_dir, e.name)
            };
            let class = classify_path(&child_rel);
            // 关键优化：Cache / Local / Hidden 目录与文件彻底跳过，零扫描、零读取、零拷贝、不占用 512 上限！
            if !class.is_source() {
                continue;
            }
            visited += 1;
            let child_abs = if norm == "/" {
                alloc::format!("/{}", child_rel)
            } else {
                alloc::format!("{}/{}", norm, child_rel)
            };
            match e.file_type {
                FileType::Dir => {
                    stack.push(child_rel);
                }
                FileType::File => {
                    if let Ok(meta) = vfs::stat(&child_abs)
                        && let Ok((size, fnv64, crc)) = vfs_file_fingerprint_streaming(&child_abs)
                    {
                        let mode = meta.mode & 0o7777;
                        sources.insert(
                            child_rel,
                            CapturedSourceEntry {
                                base_ino: e.ino,
                                size,
                                mode,
                                fnv64,
                                crc32c: crc,
                            },
                        );
                    }
                }
                _ => {}
            }
        }
    }

    Ok(BaseCapture {
        base_root: norm,
        sources,
    })
}

/// 在指定基线目录（`/mnt/ext4/...`、`/mnt/btrfs/...` 等）上创建一个新 Checkout，返回句柄 `wt_id`。
pub fn create_checkout(
    name: &str,
    base_root: &str,
    owner_account: Option<Arc<SandboxMemAccount>>,
) -> Result<u64, CheckoutError> {
    create_checkout_owned(name, base_root, owner_account, 0)
}

struct ActiveCheckoutCountGuard {
    armed: bool,
}

impl ActiveCheckoutCountGuard {
    #[inline]
    fn enter() -> Self {
        ACTIVE_CHECKOUT_COUNT.fetch_add(1, Ordering::SeqCst);
        Self { armed: true }
    }

    #[inline]
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ActiveCheckoutCountGuard {
    fn drop(&mut self) {
        if self.armed {
            ACTIVE_CHECKOUT_COUNT.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// 带属主 PID 的 Checkout 创建入口（供 Ring 3 `SYS_WT_CREATE` 绑定创建者血缘）。
pub fn create_checkout_owned(
    name: &str,
    base_root: &str,
    owner_account: Option<Arc<SandboxMemAccount>>,
    owner_pid: u32,
) -> Result<u64, CheckoutError> {
    validate_checkout_name(name)?;
    // 严格先以 SeqCst 递增 ACTIVE_CHECKOUT_COUNT 再采样 fence_epoch，闭合首个 Checkout 0->1 栅栏丢失窗口
    let mut active_guard = ActiveCheckoutCountGuard::enter();
    let capture = Arc::new(capture_base_sources(base_root)?);
    let fence_epoch = current_change_epoch();

    let mut reg = REGISTRY.lock();
    reg.ensure_init();
    if reg.by_name.contains_key(name) {
        return Err(CheckoutError::AlreadyExists);
    }
    let (slot, generation) = reg.alloc_slot().ok_or(CheckoutError::SlotsFull)?;
    let wt_id = encode_wt_id(slot, generation);

    let wt = Checkout {
        name: String::from(name),
        slot,
        generation,
        wt_id,
        owner_pid,
        fence_epoch,
        touched_seq: 1,
        next_synth_id: 1000,
        base: capture,
        frozen_layers: Vec::new(),
        upper: UpperLayer::new(),
        owner_account,
        shared_frozen_charge: SharedFrozenCharge::empty(),
        cache_fence_masks: 0,
        secret_denials: 0,
    };

    reg.slots[slot as usize].checkout = Some(wt);
    reg.by_name.insert(String::from(name), slot);
    active_guard.disarm();
    STAT_TOTAL_CREATED.fetch_add(1, Ordering::AcqRel);
    Ok(wt_id)
}

/// 查询指定活跃 Checkout 的创建者 PID（已销毁或失效返回 `CheckoutError::Stale`）。
pub fn owner_pid(wt_id: u64) -> Result<u32, CheckoutError> {
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id)?;
    Ok(wt.owner_pid)
}

/// 在单次 `REGISTRY.lock()` 临界区内原子完成 Checkout 配额账本迁移（可选同步单调收紧 `account` 配额上限）：
/// 1. 严禁将已绑定到更严格有限配额账本的 Checkout 重绑到更宽松或无配额账本（返回 `AccessDenied`）；
/// 2. 统计 `upper.entries` 与全部 `frozen_layers`（独占层与共享层）中尚未记在 `account` 名下的额外页数；
/// 3. 原子校验并预扣额外页数（若指定 `tighten_limit` 则同步原子收紧配额，任意失败完整回滚，绝不遗留半提交状态）；
/// 4. 不可失败地迁移 `upper.entries`、独占 `frozen_layers`、`shared_frozen_charge` 与 `wt.owner_account`。
fn bind_account_locked(
    wt: &mut Checkout,
    wt_id: u64,
    account: Arc<SandboxMemAccount>,
    tighten_limit: Option<u32>,
) -> Result<u32, CheckoutError> {
    let effective_limit = tighten_limit.or_else(|| account.quota_pages());

    // 单调收紧保护：禁止用无配额或更宽松配额的账本覆写已绑定有限配额的 Checkout
    if let Some(ref old_acc) = wt.owner_account
        && !Arc::ptr_eq(old_acc, &account)
        && let Some(old_q) = old_acc.quota_pages()
    {
        match effective_limit {
            None => return Err(CheckoutError::AccessDenied),
            Some(new_q) if new_q > old_q => return Err(CheckoutError::AccessDenied),
            _ => {}
        }
    }

    // 1. 统计 upper.entries 中尚未记在 `account` 名下的全部既有物理页数
    let mut upper_pages: usize = 0;
    for entry in wt.upper.entries.values() {
        if let LayerEntry::File(mf) = entry {
            let already_same = mf
                .account
                .as_ref()
                .is_some_and(|old| Arc::ptr_eq(old, &account));
            if !already_same {
                upper_pages = upper_pages.saturating_add(mf.page_count());
            }
        }
    }

    // 2. 统计 frozen_layers 中尚未记在 `account` 名下的既有物理页数，并锁定本轮各层是否独占
    //    （持有 REGISTRY.lock() 期间独占层强引用数不可能增长，保证阶段 1 与阶段 2 严格一致）
    let mut layer_exclusive: Vec<bool> = Vec::new();
    layer_exclusive
        .try_reserve_exact(wt.frozen_layers.len())
        .map_err(|_| CheckoutError::QuotaExceeded)?;
    let mut excl_frozen_pages: usize = 0;
    let mut shared_frozen_pages: usize = 0;
    for layer in wt.frozen_layers.iter_mut() {
        let is_excl = Arc::get_mut(layer).is_some();
        layer_exclusive.push(is_excl);
        let mut layer_unbilled: usize = 0;
        for entry in layer.entries.values() {
            if let LayerEntry::File(mf) = entry {
                let already_same = mf
                    .account
                    .as_ref()
                    .is_some_and(|old| Arc::ptr_eq(old, &account));
                if !already_same {
                    layer_unbilled = layer_unbilled.saturating_add(mf.page_count());
                }
            }
        }
        if is_excl {
            excl_frozen_pages = excl_frozen_pages.saturating_add(layer_unbilled);
        } else {
            shared_frozen_pages = shared_frozen_pages.saturating_add(layer_unbilled);
        }
    }

    let desired_total = upper_pages
        .saturating_add(excl_frozen_pages)
        .saturating_add(shared_frozen_pages);
    let old_shared_same = wt
        .shared_frozen_charge
        .account
        .as_ref()
        .is_some_and(|old| Arc::ptr_eq(old, &account));
    let old_shared_pages = wt.shared_frozen_charge.pages as usize;
    let net_charge = if old_shared_same {
        desired_total.saturating_sub(old_shared_pages)
    } else {
        desired_total
    };

    // 3. 单点提交：原子校验/收紧配额并预扣净增 Memory Tier 页数（失败时对 account 与 wt 均零副作用）
    let charge_u32 = u32::try_from(net_charge).unwrap_or(u32::MAX);
    let final_limit = if let Some(new_limit) = tighten_limit {
        match account.try_tighten_quota_with_wt_charge(new_limit, charge_u32) {
            Ok(q) => q,
            Err(crate::mm::address_space::TightenChargeError::InvalidOrLoosening) => {
                return Err(CheckoutError::AccessDenied);
            }
            Err(crate::mm::address_space::TightenChargeError::QuotaExceeded) => {
                let pid = sched::current_tid_lockfree();
                cap::record_cap_event(
                    pid,
                    AuditEventKind::MemQuotaDenied,
                    -1,
                    wt_id,
                    CapRights::EMPTY,
                    CapRights::WRITE,
                    "set_mem_quota bound wt exceeds limit",
                );
                return Err(CheckoutError::QuotaExceeded);
            }
        }
    } else {
        if net_charge > 0 && account.try_charge_wt(charge_u32).is_err() {
            let pid = sched::current_tid_lockfree();
            cap::record_cap_event(
                pid,
                AuditEventKind::MemQuotaDenied,
                -1,
                wt_id,
                CapRights::EMPTY,
                CapRights::WRITE,
                "wt_bind_account quota exceeded",
            );
            return Err(CheckoutError::QuotaExceeded);
        }
        account
            .quota_pages()
            .unwrap_or(crate::mm::address_space::MEM_QUOTA_UNLIMITED)
    };

    // 4. 原子扣费/收紧成功后，逐文件迁移 upper.entries 归属
    for entry in wt.upper.entries.values_mut() {
        if let LayerEntry::File(mf) = entry {
            let already_same = mf
                .account
                .as_ref()
                .is_some_and(|old| Arc::ptr_eq(old, &account));
            if !already_same {
                let p = mf.page_count() as u32;
                if p > 0
                    && let Some(ref old_acc) = mf.account
                {
                    old_acc.release_wt(p);
                }
                mf.account = Some(Arc::clone(&account));
            }
        }
    }

    // 5. 迁移独占 frozen_layers 内部 MemTierFile 归属；跨 fork() 共享层由 shared_frozen_charge 精准追踪
    for (layer, is_excl) in wt.frozen_layers.iter_mut().zip(layer_exclusive.into_iter()) {
        if !is_excl {
            continue;
        }
        if let Some(layer_mut) = Arc::get_mut(layer) {
            for entry in layer_mut.entries.values_mut() {
                if let LayerEntry::File(mf) = entry {
                    let already_same = mf
                        .account
                        .as_ref()
                        .is_some_and(|old| Arc::ptr_eq(old, &account));
                    if !already_same {
                        let p = mf.page_count() as u32;
                        if p > 0
                            && let Some(ref old_acc) = mf.account
                        {
                            old_acc.release_wt(p);
                        }
                        mf.account = Some(Arc::clone(&account));
                    }
                }
            }
        }
    }

    // 6. 更新共享层配额守卫（同账本重绑归还多扣差额，跨账本重绑释放旧账本记账）
    let new_shared_u32 = u32::try_from(shared_frozen_pages).unwrap_or(u32::MAX);
    if old_shared_same {
        if old_shared_pages > desired_total {
            account.release_wt((old_shared_pages - desired_total) as u32);
        }
        if new_shared_u32 > 0 {
            wt.shared_frozen_charge
                .replace_without_release(Some(Arc::clone(&account)), new_shared_u32);
        } else {
            wt.shared_frozen_charge.replace_without_release(None, 0);
        }
    } else {
        wt.shared_frozen_charge.release_and_clear();
        if new_shared_u32 > 0 {
            wt.shared_frozen_charge
                .replace_without_release(Some(Arc::clone(&account)), new_shared_u32);
        }
    }

    wt.owner_account = Some(account);
    Ok(final_limit)
}

/// 单锁原子事务：在单次 `REGISTRY.lock()` 临界区内校验、将 `account` 配额单调收紧至 `new_limit_pages`、
/// 并同步迁移指定 Checkout 的全部既有 Memory Tier 页记账（彻底消除 `SET_MEM_QUOTA` 与 `bind_account` 间的 TOCTOU）。
pub fn tighten_quota_and_bind_account(
    wt_id: u64,
    account: Arc<SandboxMemAccount>,
    new_limit_pages: u32,
) -> Result<u32, CheckoutError> {
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id)?;
    bind_account_locked(wt, wt_id, account, Some(new_limit_pages))
}

/// 将指定 Checkout 绑定到调用方沙箱的统一内存配额账本，并原子迁移 `upper.entries` 与全部 `frozen_layers` 中
/// 既有 `MemTierFile` 配额记账。若新账本配额不足以承接既有页数，直接拒绝绑定并返回 `CheckoutError::QuotaExceeded`；
/// 严禁将已绑定到更严格有限配额账本的 Checkout 重绑到更宽松或无配额账本（防兄弟进程解绑逃逸）。
pub fn bind_account(wt_id: u64, account: Arc<SandboxMemAccount>) -> Result<(), CheckoutError> {
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id)?;
    let _ = bind_account_locked(wt, wt_id, account, None)?;
    Ok(())
}

/// $O(1)$ 冻结指定 Checkout 当前可写 Upper 为不可变快照层，返回 `snap_id`。
pub fn snap_checkout(wt_id: u64) -> Result<u64, CheckoutError> {
    let mut reg = REGISTRY.lock();
    let mut next_snap = reg.next_snap_id;
    let snap_id = {
        let wt = reg.get_by_id_mut(wt_id)?;
        wt.snap(&mut next_snap)?
    };
    reg.next_snap_id = next_snap;
    Ok(snap_id)
}

/// $O(1)$ 基于指定 Checkout 派生第二个独立 Checkout（零字节拷贝共享不可变层与基线捕获）。
pub fn fork_checkout(
    src_wt_id: u64,
    new_name: &str,
    owner_account: Option<Arc<SandboxMemAccount>>,
) -> Result<u64, CheckoutError> {
    fork_checkout_owned(src_wt_id, new_name, owner_account, 0)
}

/// 带属主 PID 的 Checkout 派生入口（供 Ring 3 `WT_OP_FORK` 绑定派生者血缘）。
pub fn fork_checkout_owned(
    src_wt_id: u64,
    new_name: &str,
    owner_account: Option<Arc<SandboxMemAccount>>,
    owner_pid: u32,
) -> Result<u64, CheckoutError> {
    validate_checkout_name(new_name)?;
    let mut reg = REGISTRY.lock();
    reg.ensure_init();
    if reg.by_name.contains_key(new_name) {
        return Err(CheckoutError::AlreadyExists);
    }
    let (slot, generation) = reg.alloc_slot().ok_or(CheckoutError::SlotsFull)?;

    // 在冻结/修改源 Checkout 之前，先计算继承的 Upper + FrozenLayers 中尚未计入 `owner_account` 的 Memory Tier 页数并原子预扣
    let mut shared_frozen_charge = SharedFrozenCharge::empty();
    if let Some(ref acct) = owner_account {
        let src = reg.get_by_id_mut(src_wt_id)?;
        let mut unbilled_pages: usize = 0;
        for entry in src.upper.entries.values() {
            if let LayerEntry::File(mf) = entry {
                let same = mf.account.as_ref().is_some_and(|old| Arc::ptr_eq(old, acct));
                if !same {
                    unbilled_pages = unbilled_pages.saturating_add(mf.page_count());
                }
            }
        }
        for layer in &src.frozen_layers {
            for entry in layer.entries.values() {
                if let LayerEntry::File(mf) = entry {
                    let same = mf.account.as_ref().is_some_and(|old| Arc::ptr_eq(old, acct));
                    if !same {
                        unbilled_pages = unbilled_pages.saturating_add(mf.page_count());
                    }
                }
            }
        }
        if unbilled_pages > 0 {
            let charge_u32 = u32::try_from(unbilled_pages).unwrap_or(u32::MAX);
            if acct.try_charge_wt(charge_u32).is_err() {
                let pid = sched::current_tid_lockfree();
                cap::record_cap_event(
                    pid,
                    AuditEventKind::MemQuotaDenied,
                    -1,
                    src_wt_id,
                    CapRights::EMPTY,
                    CapRights::WRITE,
                    "wt_fork frozen layers quota exceeded",
                );
                return Err(CheckoutError::QuotaExceeded);
            }
            shared_frozen_charge.replace_without_release(Some(Arc::clone(acct)), charge_u32);
        }
    }

    // 先将源 Checkout 的非空 Upper 在 O(1) 内冻结为不可变层（严格执行 MAX_FROZEN_LAYERS 硬上限）
    let mut next_snap = reg.next_snap_id;
    let (base, frozen_layers, fence_epoch, src_next_synth_id) = {
        let src = reg.get_by_id_mut(src_wt_id)?;
        if !src.upper.is_empty() {
            src.snap(&mut next_snap)?;
        }
        let mut cloned_layers = Vec::new();
        cloned_layers
            .try_reserve(src.frozen_layers.len())
            .map_err(|_| CheckoutError::QuotaExceeded)?;
        for layer in &src.frozen_layers {
            cloned_layers.push(Arc::clone(layer));
        }
        (
            Arc::clone(&src.base),
            cloned_layers,
            src.fence_epoch,
            src.next_synth_id,
        )
    };
    reg.next_snap_id = next_snap;

    let wt_id = encode_wt_id(slot, generation);
    let child = Checkout {
        name: String::from(new_name),
        slot,
        generation,
        wt_id,
        owner_pid,
        fence_epoch,
        touched_seq: 1,
        next_synth_id: src_next_synth_id,
        base,
        frozen_layers,
        upper: UpperLayer::new(),
        owner_account,
        shared_frozen_charge,
        cache_fence_masks: 0,
        secret_denials: 0,
    };

    reg.slots[slot as usize].checkout = Some(child);
    reg.by_name.insert(String::from(new_name), slot);
    ACTIVE_CHECKOUT_COUNT.fetch_add(1, Ordering::SeqCst);
    STAT_TOTAL_CREATED.fetch_add(1, Ordering::AcqRel);
    STAT_TOTAL_FORKS.fetch_add(1, Ordering::AcqRel);
    Ok(wt_id)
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
    let _apply_guard = APPLY_LOCK.lock();
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id)?;
    let (summary, truncated) = wt.collect_source_diff_summary(MAX_REVIEWABLE_DIFFS)?;
    if truncated {
        return Err(CheckoutError::TooManyChanges);
    }
    if summary.is_empty() {
        return Ok(0);
    }
    let mut changes = wt.materialize_source_changes(summary)?;
    if changes.is_empty() {
        return Ok(0);
    }

    // 三阶段排序：
    // 0: 被同名目录替换的旧基线常规文件删除（确保先删文件再建同名目录及子文件）
    // 1: 新增/修改（优先安全落盘新路径，保证普通目录重命名时基线旧文件仍可读）
    // 2: 其余常规删除
    changes.sort_by_key(|c| match c.kind {
        SourceChangeKind::Delete {
            replaced_by_dir: true,
        } => 0u8,
        SourceChangeKind::ModifyOrCreate { .. } => 1u8,
        SourceChangeKind::Delete {
            replaced_by_dir: false,
        } => 2u8,
    });

    struct BeforeImage {
        abs: String,
        old_data: Option<ChunkedBytes>,
        old_mode: u16,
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
        let (live_fp, live_mode) = match vfs::stat(&abs) {
            Ok(meta) => {
                if meta.file_type == FileType::Dir {
                    return Err(CheckoutError::IsDir);
                }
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
    let mut created_dirs: Vec<String> = Vec::new();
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
        for i in (0..touched_count).rev() {
            let bi = &before_images[i];
            if bi.old_data.is_none() {
                let _ = vfs::unlink(&bi.abs);
            }
        }
        for dir in created_dirs.iter().rev() {
            let _ = vfs::unlink(dir);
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
    wt.base = Arc::new(new_base);
    let old_upper = core::mem::replace(&mut wt.upper, UpperLayer::new());
    let old_frozen = core::mem::take(&mut wt.frozen_layers);
    wt.shared_frozen_charge.release_and_clear();

    STAT_TOTAL_APPLIES.fetch_add(1, Ordering::AcqRel);
    drop(reg);
    drop(old_upper);
    drop(old_frozen);
    Ok(applied)
}

/// 销毁指定 Checkout：
/// - 校验 `slot + generation`（已销毁或复用槽位返回 `CheckoutError::Stale`）；
/// - 若 `expected_touched` 为 `Some(seq)`，校验 `wt.touched_seq == seq`（不符则拒删返回 `CheckoutError::Conflict`，消除 TOCTOU）；
/// - 将 Upper 与引用层在 $O(1)$ 内移入 `TRASH_QUEUE` 交由 `IDLE_GC` 异步释放（或按 `sync_free` 立即同步释放，供 B3 对照）。
pub fn discard_checkout(
    wt_id: u64,
    expected_touched: Option<u64>,
    sync_free: bool,
) -> Result<(), CheckoutError> {
    let trash_item = {
        let mut reg = REGISTRY.lock();
        reg.ensure_init();
        let (slot, generation) = decode_wt_id(wt_id);
        let idx = slot as usize;
        if idx == 0 || idx > MAX_CHECKOUT_SLOTS {
            return Err(CheckoutError::Stale);
        }
        let st = &mut reg.slots[idx];
        if st.generation != generation {
            return Err(CheckoutError::Stale);
        }
        let Some(wt) = st.checkout.as_ref() else {
            return Err(CheckoutError::Stale);
        };
        if let Some(exp) = expected_touched
            && wt.touched_seq != exp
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
                "wt_discard if_touched mismatch",
            );
            return Err(CheckoutError::Conflict);
        }

        let removed = st.checkout.take().unwrap();
        st.generation = next_generation(st.generation);
        reg.by_name.remove(&removed.name);
        if reg.by_name.is_empty() {
            reg.by_name.clear();
        }
        ACTIVE_CHECKOUT_COUNT.fetch_sub(1, Ordering::SeqCst);

        TrashItem {
            upper: removed.upper,
            frozen_layers: removed.frozen_layers,
            base: removed.base,
            shared_frozen_charge: removed.shared_frozen_charge,
        }
    };

    if sync_free {
        let pages = trash_item.reclaimable_pages();
        drop(trash_item);
        STAT_TRASH_RECLAIMED_ITEMS.fetch_add(1, Ordering::AcqRel);
        STAT_TRASH_RECLAIMED_PAGES.fetch_add(pages as u64, Ordering::AcqRel);
    } else {
        enqueue_trash(trash_item);
    }
    Ok(())
}

/// 销毁所有名称以 `prefix` 开头的活跃 Checkout 槽位（供演示/测试早退确定性清理残留槽位）。
pub fn discard_by_name_prefix(prefix: &str) {
    let ids: Vec<u64> = {
        let mut reg = REGISTRY.lock();
        reg.ensure_init();
        let mut out = Vec::new();
        for (name, &slot) in reg.by_name.iter() {
            if name.starts_with(prefix)
                && let Some(wt) = reg.slots.get(slot as usize).and_then(|s| s.checkout.as_ref())
            {
                out.push(wt.wt_id);
            }
        }
        out
    };
    for id in ids {
        let _ = discard_checkout(id, None, true);
    }
}

/// 查询指定 Checkout 的统计与元数据（用于 `WT_OP_STAT`，采用零拷贝流式哈希计算 `source_dirty`）。
pub fn stat_checkout(wt_id: u64) -> Result<CheckoutStat, CheckoutError> {
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id)?;
    let (summary, _truncated) = wt.collect_source_diff_summary(MAX_REVIEWABLE_DIFFS)?;
    let source_dirty = summary.len() as u32;
    Ok(CheckoutStat {
        wt_id: wt.wt_id,
        slot: wt.slot as u32,
        generation: wt.generation,
        fence_epoch: wt.fence_epoch,
        touched_seq: wt.touched_seq,
        mem_pages: wt.mem_pages() as u32,
        snap_count: wt.frozen_layers.len() as u32,
        source_dirty,
        cache_fence_masks: wt.cache_fence_masks,
        secret_denials: wt.secret_denials,
    })
}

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
        sched::current_user_proc().is_some_and(|p| p.in_cap_mode())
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

fn checkout_err_to_vfs(e: CheckoutError) -> VfsError {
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
