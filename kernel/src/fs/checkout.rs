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

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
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

/// 编码 53-bit 稳定虚拟 `file_id = (slot << 41) | (space << 39) | (value & 0x7F_FFFF_FFFF)`。
#[inline]
pub const fn encode_file_id(slot: u16, space: IdSpace, value: u64) -> u64 {
    let s = ((slot as u64) & 0x0FFF) << 41;
    let sp = ((space as u64) & 0x3) << 39;
    let val = value & 0x0000_007F_FFFF_FFFF;
    s | sp | val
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

/// 计算纯标量 64-bit FNV-1a 内容摘要。
#[inline]
pub fn fnv1a_64(data: &[u8]) -> u64 {
    let mut h = FNV1A_OFFSET;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(FNV1A_PRIME);
    }
    h
}

/// 计算确定性双指纹 `(fnv1a_64, crc32c)`（用于 `Source` 捕获与三路合并冲突检测）。
#[inline]
pub fn content_fingerprint(data: &[u8]) -> (u64, u32) {
    (fnv1a_64(data), crc32c::crc32c(data))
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

/// 内置路径语义分类器（首条命中生效，目录级非 Source 规则自动覆盖整棵子树）。
pub fn classify_path(rel_path: &str) -> PathClass {
    let trimmed = rel_path.trim_matches('/');
    if trimmed.is_empty() {
        return PathClass::Source;
    }

    let mut last_seg = "";
    for seg in trimmed.split('/') {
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
    for seg in trimmed.split('/') {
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
    AccessDenied,
    QuotaExceeded,
    Stale,
    Conflict,
    ReadOnly,
    SlotsFull,
    IoError,
}

impl From<VfsError> for CheckoutError {
    fn from(e: VfsError) -> Self {
        match e {
            VfsError::NotFound => Self::NotFound,
            VfsError::AlreadyExists => Self::AlreadyExists,
            VfsError::InvalidPath | VfsError::NotDir | VfsError::IsDir | VfsError::NotEmpty => {
                Self::InvalidPath
            }
            VfsError::ReadOnly => Self::ReadOnly,
            VfsError::NoSpace | VfsError::QuotaExceeded => Self::QuotaExceeded,
            VfsError::PermissionDenied => Self::AccessDenied,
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

/// 推进全局 `CHANGE_EPOCH` 并记录宿主路径 `abs_path` 的最新变更世代（供 VFS 写路径与 `WT_OP_FENCE_BUMP` 调用）。
pub fn note_host_path_change(abs_path: &str) -> u64 {
    if abs_path == "/wt" || abs_path.starts_with("/wt/") {
        return CHANGE_EPOCH.load(Ordering::Acquire);
    }
    let epoch = CHANGE_EPOCH.fetch_add(1, Ordering::AcqRel) + 1;
    // 仅在存在活跃 Checkout 或显式追踪时写入变更表，避免启动早期无谓堆分配
    if ACTIVE_CHECKOUT_COUNT.load(Ordering::Acquire) > 0 {
        if let Ok(norm) = vfs::normalize_path(abs_path) {
            let mut log = HOST_CHANGE_LOG.lock();
            if log.len() >= 1024 && !log.contains_key(&norm) {
                // 有界裁剪最老的 256 条记录防止无限增长
                let mut oldest: Vec<(u64, String)> = log
                    .iter()
                    .map(|(k, &v)| (v, k.clone()))
                    .collect();
                oldest.sort_by_key(|(v, _)| *v);
                for (_, k) in oldest.into_iter().take(256) {
                    log.remove(&k);
                }
            }
            log.insert(norm, epoch);
        }
    }
    epoch
}

/// 强制推进指定宿主路径的变更世代（即使此时尚无 Checkout 或用于 `WT_OP_FENCE_BUMP` 演练）。
pub fn bump_fence_for_path(abs_path: &str) -> Result<u64, CheckoutError> {
    let norm = vfs::normalize_path(abs_path).map_err(|_| CheckoutError::InvalidPath)?;
    if norm == "/wt" || norm.starts_with("/wt/") {
        return Err(CheckoutError::InvalidPath);
    }
    let epoch = CHANGE_EPOCH.fetch_add(1, Ordering::AcqRel) + 1;
    HOST_CHANGE_LOG.lock().insert(norm, epoch);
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
    HOST_CHANGE_LOG.lock().get(abs_path).copied().unwrap_or(0)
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
        while self.pages.len() < needed {
            // 1. 先检查全局 Memory Tier 预算上限
            let prev = MEM_TIER_USED_PAGES.fetch_add(1, Ordering::AcqRel);
            if prev >= MEM_TIER_MAX_PAGES {
                MEM_TIER_USED_PAGES.fetch_sub(1, Ordering::AcqRel);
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
                return Err(CheckoutError::QuotaExceeded);
            }
            // 3. 分配已清零且带 PG_ZERO_ON_FREE 标记的真实 4 KiB Buddy 帧
            let Some(pa) = buddy::alloc_frame_sensitive(KERNEL_BUDDY_HEADROOM_FRAMES) else {
                if let Some(ref acc) = self.account {
                    acc.release_wt(1);
                }
                MEM_TIER_USED_PAGES.fetch_sub(1, Ordering::AcqRel);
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

    fn to_vec(&self) -> Vec<u8> {
        let mut out = alloc::vec![0u8; self.size];
        let _ = self.read_at(0, &mut out);
        out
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

    fn clone_into(&self, new_account: Option<Arc<SandboxMemAccount>>) -> Result<Self, CheckoutError> {
        let mut dst = Self::new(self.mode, self.stable_ino, new_account);
        if self.size > 0 {
            let data = self.to_vec();
            dst.write_at(0, &data)?;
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

/// Upper / Frozen 层中的单个路径条目（支持常规文件、目录与 Whiteout 墓碑）。
enum LayerEntry {
    File(MemTierFile),
    Dir { mode: u16, stable_ino: u64 },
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
    #[allow(dead_code)]
    size: u64,
    fnv64: u64,
    crc32c: u32,
}

struct BaseCapture {
    base_root: String,
    sources: BTreeMap<String, CapturedSourceEntry>,
}

/// 单个活跃 Checkout 实例。
struct Checkout {
    name: String,
    slot: u16,
    generation: u32,
    wt_id: u64,
    fence_epoch: u64,
    touched_seq: u64,
    next_synth_id: u64,
    base: Arc<BaseCapture>,
    frozen_layers: Vec<Arc<FrozenLayer>>,
    upper: UpperLayer,
    owner_account: Option<Arc<SandboxMemAccount>>,
    cache_fence_masks: u64,
    secret_denials: u64,
}

impl Checkout {
    fn alloc_synth_ino(&mut self, space: IdSpace) -> u64 {
        let val = self.next_synth_id;
        self.next_synth_id = self.next_synth_id.saturating_add(1);
        encode_file_id(self.slot, space, val)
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

    /// 沿单层 redirects 重写逻辑路径（支持 $O(1)$ 目录改名后无缝透传下层基线树）。
    fn apply_redirects(rel: &str, redirects: &BTreeMap<String, String>) -> String {
        // 最长前缀匹配（兼容嵌套目录改名）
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
        if let Some((new_dir, old_dir)) = best {
            if rel == new_dir {
                String::from(old_dir)
            } else {
                let tail = &rel[new_dir.len()..];
                alloc::format!("{}{}", old_dir, tail)
            }
        } else {
            String::from(rel)
        }
    }

    /// 检查给定路径或其任一祖先是否在指定层中被 Whiteout 屏蔽。
    fn is_whiteout_in(entries: &BTreeMap<String, LayerEntry>, path: &str) -> bool {
        if matches!(entries.get(path), Some(LayerEntry::Whiteout)) {
            return true;
        }
        let mut cur = path;
        while let Some(idx) = cur.rfind('/') {
            cur = &cur[..idx];
            if matches!(entries.get(cur), Some(LayerEntry::Whiteout)) {
                return true;
            }
        }
        false
    }

    /// 解析 `rel` 跨越 Upper -> Frozen(top..bottom) -> Base 的视图归属。
    fn resolve_view<'a>(&'a self, rel: &str) -> ResolvedEntry<'a> {
        let mut cur = String::from(rel);

        // 1. 先查可写 Upper
        if let Some(entry) = self.upper.entries.get(&cur) {
            return match entry {
                LayerEntry::File(f) => ResolvedEntry::UpperFile(f),
                LayerEntry::Dir { mode, stable_ino } => ResolvedEntry::LayerDir {
                    mode: *mode,
                    stable_ino: *stable_ino,
                },
                LayerEntry::Whiteout => ResolvedEntry::Missing,
            };
        }
        if Self::is_whiteout_in(&self.upper.entries, &cur) {
            return ResolvedEntry::Missing;
        }
        cur = Self::apply_redirects(&cur, &self.upper.redirects);

        // 2. 自顶向下遍历不可变 Frozen 层
        for layer in self.frozen_layers.iter().rev() {
            if let Some(entry) = layer.entries.get(&cur) {
                return match entry {
                    LayerEntry::File(f) => ResolvedEntry::FrozenFile(f),
                    LayerEntry::Dir { mode, stable_ino } => ResolvedEntry::LayerDir {
                        mode: *mode,
                        stable_ino: *stable_ino,
                    },
                    LayerEntry::Whiteout => ResolvedEntry::Missing,
                };
            }
            if Self::is_whiteout_in(&layer.entries, &cur) {
                return ResolvedEntry::Missing;
            }
            cur = Self::apply_redirects(&cur, &layer.redirects);
        }

        // 3. 落回基线文件系统（传递重映射后的基线相对路径 `cur`）
        ResolvedEntry::Base(cur)
    }

    /// 查询条目元数据（严格执行四类路径语义 + Change-Time Fence + 稳定 file_id）。
    fn lookup(&mut self, rel: &str, enforce_secret: bool) -> Result<Metadata, CheckoutError> {
        let rel = rel.trim_matches('/');
        if rel.is_empty() {
            return Ok(Metadata {
                ino: encode_file_id(self.slot, IdSpace::Base, 1),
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
                ino: f.stable_ino,
                file_type: FileType::File,
                size: f.size as u64,
                mode: f.mode,
                nlink: 1,
                fs_type: "checkout",
            }),
            ResolvedEntry::LayerDir { mode, stable_ino } => Ok(Metadata {
                ino: stable_ino,
                file_type: FileType::Dir,
                size: 0,
                mode,
                nlink: 2,
                fs_type: "checkout",
            }),
            ResolvedEntry::Missing => Err(CheckoutError::NotFound),
            ResolvedEntry::Base(base_rel) => {
                let abs = self.base_abs_path(&base_rel);
                if class.is_cache() && host_path_epoch(&abs) >= self.fence_epoch {
                    self.cache_fence_masks = self.cache_fence_masks.saturating_add(1);
                    STAT_FENCE_MASKS.fetch_add(1, Ordering::AcqRel);
                    return Err(CheckoutError::NotFound);
                }
                let mut m = vfs::stat(&abs).map_err(CheckoutError::from)?;
                m.ino = encode_file_id(self.slot, IdSpace::Base, m.ino);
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
        let rel = rel.trim_matches('/');
        if rel.is_empty() {
            return Err(CheckoutError::InvalidPath);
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
            ResolvedEntry::UpperFile(f) | ResolvedEntry::FrozenFile(f) => {
                Ok(f.read_at(offset as usize, buf))
            }
            ResolvedEntry::LayerDir { .. } => Err(CheckoutError::InvalidPath),
            ResolvedEntry::Missing => Err(CheckoutError::NotFound),
            ResolvedEntry::Base(base_rel) => {
                let abs = self.base_abs_path(&base_rel);
                if class.is_cache() && host_path_epoch(&abs) >= self.fence_epoch {
                    self.cache_fence_masks = self.cache_fence_masks.saturating_add(1);
                    STAT_FENCE_MASKS.fetch_add(1, Ordering::AcqRel);
                    return Err(CheckoutError::NotFound);
                }
                vfs::read_at(&abs, offset, buf).map_err(CheckoutError::from)
            }
        }
    }

    /// 写时 Copy-Up 到本 Checkout Upper（保持 `stable_ino` 严格不变！）。
    fn ensure_upper_file_for_write(
        &mut self,
        rel: &str,
        enforce_secret: bool,
    ) -> Result<&mut MemTierFile, CheckoutError> {
        let rel_s = String::from(rel);
        if !matches!(self.upper.entries.get(&rel_s), Some(LayerEntry::File(_))) {
            // 判定是否需要从 Frozen 或 Base 执行 Copy-Up
            let copy_src = match self.resolve_view(rel) {
                ResolvedEntry::UpperFile(_) => unreachable!(),
                ResolvedEntry::FrozenFile(f) => {
                    let cloned = f.clone_into(self.owner_account.clone())?;
                    Some(cloned)
                }
                ResolvedEntry::LayerDir { .. } => return Err(CheckoutError::InvalidPath),
                ResolvedEntry::Missing => return Err(CheckoutError::NotFound),
                ResolvedEntry::Base(base_rel) => {
                    let class = classify_path(rel);
                    if class.is_secret() && enforce_secret {
                        self.secret_denials = self.secret_denials.saturating_add(1);
                        STAT_SECRET_DENIALS.fetch_add(1, Ordering::AcqRel);
                        return Err(CheckoutError::AccessDenied);
                    }
                    let abs = self.base_abs_path(&base_rel);
                    if class.is_cache() && host_path_epoch(&abs) >= self.fence_epoch {
                        self.cache_fence_masks = self.cache_fence_masks.saturating_add(1);
                        STAT_FENCE_MASKS.fetch_add(1, Ordering::AcqRel);
                        return Err(CheckoutError::NotFound);
                    }
                    let base_meta = vfs::stat(&abs).map_err(CheckoutError::from)?;
                    if base_meta.file_type == FileType::Dir {
                        return Err(CheckoutError::InvalidPath);
                    }
                    let stable_ino = encode_file_id(self.slot, IdSpace::Base, base_meta.ino);
                    let raw = vfs::read_to_vec(&abs).map_err(CheckoutError::from)?;
                    let mut mf =
                        MemTierFile::new(base_meta.mode, stable_ino, self.owner_account.clone());
                    mf.write_at(0, &raw)?;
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
        let rel = rel.trim_matches('/');
        if rel.is_empty() {
            return Err(CheckoutError::InvalidPath);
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
        let f = self.ensure_upper_file_for_write(rel, enforce_secret)?;
        let n = f.write_at(offset as usize, data)?;
        self.touched_seq = self.touched_seq.saturating_add(1);
        Ok(n)
    }

    fn create(&mut self, rel: &str, mode: u16, enforce_secret: bool) -> Result<Metadata, CheckoutError> {
        let rel = rel.trim_matches('/');
        if rel.is_empty() {
            return Err(CheckoutError::InvalidPath);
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
        if self.lookup(rel, enforce_secret).is_ok() {
            return Err(CheckoutError::AlreadyExists);
        }
        let stable_ino = self.alloc_synth_ino(IdSpace::Upper);
        let mf = MemTierFile::new(mode, stable_ino, self.owner_account.clone());
        self.upper
            .entries
            .insert(String::from(rel), LayerEntry::File(mf));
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
        let rel = rel.trim_matches('/');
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
        if self.lookup(rel, enforce_secret).is_ok() {
            return Err(CheckoutError::AlreadyExists);
        }
        let stable_ino = self.alloc_synth_ino(IdSpace::Upper);
        self.upper.entries.insert(
            String::from(rel),
            LayerEntry::Dir {
                mode,
                stable_ino,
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
        let rel = rel.trim_matches('/');
        if rel.is_empty() {
            return Err(CheckoutError::InvalidPath);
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
        let f = self.ensure_upper_file_for_write(rel, enforce_secret)?;
        f.truncate(new_size as usize)?;
        self.touched_seq = self.touched_seq.saturating_add(1);
        Ok(())
    }

    fn unlink(&mut self, rel: &str, enforce_secret: bool) -> Result<(), CheckoutError> {
        let rel = rel.trim_matches('/');
        if rel.is_empty() {
            return Err(CheckoutError::InvalidPath);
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
        // 确认目标在当前视图中存在
        let _ = self.lookup(rel, enforce_secret)?;
        // 写入 Whiteout 墓碑（不伤基线；若 Upper 原本持有文件则在此直接释放其 Memory Tier 帧）
        self.upper
            .entries
            .insert(String::from(rel), LayerEntry::Whiteout);
        self.touched_seq = self.touched_seq.saturating_add(1);
        Ok(())
    }

    /// $O(1)$ 目录逻辑重定向（重命名包含基线文件的目录无需搬运整棵子树）或文件重命名（保留 `stable_ino`）。
    fn rename(&mut self, old_rel: &str, new_rel: &str, enforce_secret: bool) -> Result<(), CheckoutError> {
        let old_rel = old_rel.trim_matches('/');
        let new_rel = new_rel.trim_matches('/');
        if old_rel.is_empty() || new_rel.is_empty() || old_rel == new_rel {
            return Err(CheckoutError::InvalidPath);
        }
        if classify_path(old_rel).is_hidden() || classify_path(new_rel).is_hidden() {
            return Err(CheckoutError::NotFound);
        }
        if enforce_secret
            && (classify_path(old_rel).is_secret() || classify_path(new_rel).is_secret())
        {
            self.secret_denials = self.secret_denials.saturating_add(1);
            STAT_SECRET_DENIALS.fetch_add(1, Ordering::AcqRel);
            return Err(CheckoutError::AccessDenied);
        }

        let old_meta = self.lookup(old_rel, enforce_secret)?;
        if old_meta.file_type == FileType::Dir {
            // $O(1)$ 目录逻辑重定向：
            // 1. 迁移 Upper 中已位于 old_rel/ 下的少量条目至 new_rel/；
            // 2. 在 redirects 中登记 new_rel -> lower_origin（不搬运任何基线文件！）；
            // 3. 在 old_rel 放置 Whiteout 墓碑。
            let origin = Self::apply_redirects(old_rel, &self.upper.redirects);
            let old_prefix = alloc::format!("{}/", old_rel);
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
                        self.upper.entries.insert(String::from(new_rel), v);
                    } else {
                        let tail = &k[old_rel.len()..];
                        self.upper
                            .entries
                            .insert(alloc::format!("{}{}", new_rel, tail), v);
                    }
                }
            }
            self.upper.entries.entry(String::from(new_rel)).or_insert(
                LayerEntry::Dir {
                    mode: old_meta.mode,
                    stable_ino: old_meta.ino,
                },
            );
            self.upper
                .redirects
                .insert(String::from(new_rel), origin);
            self.upper
                .entries
                .insert(String::from(old_rel), LayerEntry::Whiteout);
            self.touched_seq = self.touched_seq.saturating_add(1);
            return Ok(());
        }

        // 文件重命名：触发 Copy-Up（若尚未在 Upper）并连同原 stable_ino 迁移至新路径 + 旧路径放 Whiteout
        let _ = self.ensure_upper_file_for_write(old_rel, enforce_secret)?;
        if let Some(entry) = self.upper.entries.remove(old_rel) {
            self.upper.entries.insert(String::from(new_rel), entry);
            self.upper
                .entries
                .insert(String::from(old_rel), LayerEntry::Whiteout);
            self.touched_seq = self.touched_seq.saturating_add(1);
            Ok(())
        } else {
            Err(CheckoutError::NotFound)
        }
    }

    /// 合并列出指定目录的可见子项（自动过滤 `Hidden`、Whiteout、以及越过 `Change-Time Fence` 的宿主新 `Cache` 项）。
    fn readdir(&mut self, rel: &str, enforce_secret: bool) -> Result<Vec<DirEntry>, CheckoutError> {
        let rel = rel.trim_matches('/');
        if !rel.is_empty() {
            let m = self.lookup(rel, enforce_secret)?;
            if m.file_type != FileType::Dir {
                return Err(CheckoutError::InvalidPath);
            }
        }

        let mut merged: BTreeMap<String, (u64, FileType)> = BTreeMap::new();
        let mut whiteouts: BTreeSet<String> = BTreeSet::new();

        // 1. 扫描 Upper 直接子项
        Self::collect_layer_children(
            &self.upper.entries,
            rel,
            &mut merged,
            &mut whiteouts,
        );

        // 2. 扫描 Frozen 层（自顶向下，经过 redirects 映射）
        let mut cur_dir = Self::apply_redirects(rel, &self.upper.redirects);
        for layer in self.frozen_layers.iter().rev() {
            Self::collect_layer_children(
                &layer.entries,
                &cur_dir,
                &mut merged,
                &mut whiteouts,
            );
            cur_dir = Self::apply_redirects(&cur_dir, &layer.redirects);
        }

        // 3. 合并基线目录子项
        let base_abs = self.base_abs_path(&cur_dir);
        if let Ok(base_entries) = vfs::readdir(&base_abs) {
            for be in base_entries {
                if whiteouts.contains(&be.name) || merged.contains_key(&be.name) {
                    continue;
                }
                let child_rel = if rel.is_empty() {
                    be.name.clone()
                } else {
                    alloc::format!("{}/{}", rel, be.name)
                };
                let class = classify_path(&child_rel);
                if class.is_hidden() {
                    continue;
                }
                if class.is_cache() {
                    let child_base_abs = if base_abs == "/" {
                        alloc::format!("/{}", be.name)
                    } else {
                        alloc::format!("{}/{}", base_abs, be.name)
                    };
                    if host_path_epoch(&child_base_abs) >= self.fence_epoch {
                        self.cache_fence_masks = self.cache_fence_masks.saturating_add(1);
                        STAT_FENCE_MASKS.fetch_add(1, Ordering::AcqRel);
                        continue;
                    }
                }
                merged.insert(
                    be.name,
                    (encode_file_id(self.slot, IdSpace::Base, be.ino), be.file_type),
                );
            }
        }

        let mut out = Vec::with_capacity(merged.len());
        for (name, (ino, file_type)) in merged {
            let child_rel = if rel.is_empty() {
                name.clone()
            } else {
                alloc::format!("{}/{}", rel, name)
            };
            if classify_path(&child_rel).is_hidden() {
                continue;
            }
            out.push(DirEntry {
                name,
                ino,
                file_type,
            });
        }
        Ok(out)
    }

    fn collect_layer_children(
        entries: &BTreeMap<String, LayerEntry>,
        dir_rel: &str,
        merged: &mut BTreeMap<String, (u64, FileType)>,
        whiteouts: &mut BTreeSet<String>,
    ) {
        let prefix = if dir_rel.is_empty() {
            String::new()
        } else {
            alloc::format!("{}/", dir_rel)
        };
        for (k, v) in entries.iter() {
            let rest = if prefix.is_empty() {
                k.as_str()
            } else if let Some(r) = k.strip_prefix(&prefix) {
                r
            } else {
                continue;
            };
            if rest.is_empty() || rest.contains('/') {
                continue;
            }
            if whiteouts.contains(rest) || merged.contains_key(rest) {
                continue;
            }
            match v {
                LayerEntry::Whiteout => {
                    whiteouts.insert(String::from(rest));
                }
                LayerEntry::File(f) => {
                    merged.insert(String::from(rest), (f.stable_ino, FileType::File));
                }
                LayerEntry::Dir { stable_ino, .. } => {
                    merged.insert(String::from(rest), (*stable_ino, FileType::Dir));
                }
            }
        }
    }

    /// 收集全部已改动的 `Source` 类路径变更集（严格排除 `Cache`、`Local`/`Secret` 与 `Hidden`）。
    fn collect_source_changes(&self) -> Vec<SourceChange> {
        let mut touched_paths: BTreeSet<String> = BTreeSet::new();
        for layer in &self.frozen_layers {
            for k in layer.entries.keys() {
                if classify_path(k).is_source() {
                    touched_paths.insert(k.clone());
                }
            }
        }
        for k in self.upper.entries.keys() {
            if classify_path(k).is_source() {
                touched_paths.insert(k.clone());
            }
        }

        let mut changes = Vec::new();
        for rel in touched_paths {
            match self.resolve_view(&rel) {
                ResolvedEntry::UpperFile(f) | ResolvedEntry::FrozenFile(f) => {
                    let bytes = f.to_vec();
                    let (fnv, crc) = content_fingerprint(&bytes);
                    let unchanged = self
                        .base
                        .sources
                        .get(&rel)
                        .is_some_and(|b| b.fnv64 == fnv && b.crc32c == crc);
                    if !unchanged {
                        changes.push(SourceChange {
                            rel_path: rel,
                            kind: SourceChangeKind::ModifyOrCreate(bytes, f.mode, fnv, crc),
                        });
                    }
                }
                ResolvedEntry::Missing => {
                    if self.base.sources.contains_key(&rel) {
                        changes.push(SourceChange {
                            rel_path: rel,
                            kind: SourceChangeKind::Delete,
                        });
                    }
                }
                ResolvedEntry::LayerDir { .. } | ResolvedEntry::Base(_) => {}
            }
        }
        changes
    }

    /// $O(1)$ 冻结当前 Upper 为不可变层并开启新空 Upper。
    fn snap(&mut self, next_snap_id: &mut u64) -> u64 {
        let snap_id = *next_snap_id;
        *next_snap_id = next_snap_id.saturating_add(1);
        let frozen_upper = core::mem::replace(&mut self.upper, UpperLayer::new());
        self.frozen_layers
            .push(Arc::new(FrozenLayer::from_upper(snap_id, frozen_upper)));
        STAT_TOTAL_SNAPS.fetch_add(1, Ordering::AcqRel);
        snap_id
    }
}

enum ResolvedEntry<'a> {
    UpperFile(&'a MemTierFile),
    FrozenFile(&'a MemTierFile),
    LayerDir { mode: u16, stable_ino: u64 },
    Base(String),
    Missing,
}

enum SourceChangeKind {
    ModifyOrCreate(Vec<u8>, u16, u64, u32),
    Delete,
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
    #[allow(dead_code)]
    frozen_layers: Vec<Arc<FrozenLayer>>,
    #[allow(dead_code)]
    base: Arc<BaseCapture>,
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
                let pages = item.upper.mem_pages();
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
    let (overflow_old, pending) = {
        let mut q = TRASH_QUEUE.lock();
        let old = if q.len() >= TRASH_QUEUE_MAX_PENDING {
            q.pop_front()
        } else {
            None
        };
        q.push_back(item);
        (old, q.len())
    };
    STAT_TRASH_PENDING.store(pending, Ordering::Release);
    if let Some(old) = overflow_old {
        let pages = old.upper.mem_pages();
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
            let pages = item.upper.mem_pages();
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

static REGISTRY: TaskMutex<CheckoutRegistry> = TaskMutex::new(CheckoutRegistry::new());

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
    if norm == "/wt" || norm.starts_with("/wt/") {
        // 严禁在 `/wt` 自身挂载点上打开 Checkout（消除递归死锁）
        return Err(CheckoutError::InvalidPath);
    }
    let meta = vfs::stat(&norm).map_err(CheckoutError::from)?;
    if meta.file_type != FileType::Dir {
        return Err(CheckoutError::InvalidPath);
    }

    let mut sources = BTreeMap::new();
    let mut stack: Vec<String> = Vec::new();
    stack.push(String::new());

    // 有界目录遍历（最多 512 项，严格跳过 Cache/Local/Hidden 子树！）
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
            visited += 1;
            let child_rel = if rel_dir.is_empty() {
                e.name.clone()
            } else {
                alloc::format!("{}/{}", rel_dir, e.name)
            };
            let class = classify_path(&child_rel);
            // 关键优化：Cache / Local / Hidden 目录与文件彻底跳过，零扫描、零读取、零拷贝！
            if !class.is_source() {
                continue;
            }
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
                    if let Ok(bytes) = vfs::read_to_vec(&child_abs) {
                        let (fnv64, crc) = content_fingerprint(&bytes);
                        sources.insert(
                            child_rel,
                            CapturedSourceEntry {
                                base_ino: e.ino,
                                size: bytes.len() as u64,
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
    validate_checkout_name(name)?;
    let capture = Arc::new(capture_base_sources(base_root)?);
    let fence_epoch = CHANGE_EPOCH.fetch_add(1, Ordering::AcqRel) + 1;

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
        fence_epoch,
        touched_seq: 1,
        next_synth_id: 1000,
        base: capture,
        frozen_layers: Vec::new(),
        upper: UpperLayer::new(),
        owner_account,
        cache_fence_masks: 0,
        secret_denials: 0,
    };

    reg.slots[slot as usize].checkout = Some(wt);
    reg.by_name.insert(String::from(name), slot);
    ACTIVE_CHECKOUT_COUNT.fetch_add(1, Ordering::AcqRel);
    STAT_TOTAL_CREATED.fetch_add(1, Ordering::AcqRel);
    Ok(wt_id)
}

/// 将指定 Checkout 绑定到调用方沙箱的统一内存配额账本（后续 Memory Tier 分配直接计入该沙箱配额）。
pub fn bind_account(wt_id: u64, account: Arc<SandboxMemAccount>) -> Result<(), CheckoutError> {
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id)?;
    wt.owner_account = Some(account);
    Ok(())
}

/// $O(1)$ 冻结指定 Checkout 当前可写 Upper 为不可变快照层，返回 `snap_id`。
pub fn snap_checkout(wt_id: u64) -> Result<u64, CheckoutError> {
    let mut reg = REGISTRY.lock();
    let mut next_snap = reg.next_snap_id;
    let snap_id = {
        let wt = reg.get_by_id_mut(wt_id)?;
        wt.snap(&mut next_snap)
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
    validate_checkout_name(new_name)?;
    let mut reg = REGISTRY.lock();
    reg.ensure_init();
    if reg.by_name.contains_key(new_name) {
        return Err(CheckoutError::AlreadyExists);
    }

    // 先将源 Checkout 的非空 Upper 在 O(1) 内冻结为不可变层
    let mut next_snap = reg.next_snap_id;
    let (base, frozen_layers, fence_epoch) = {
        let src = reg.get_by_id_mut(src_wt_id)?;
        if !src.upper.is_empty() {
            let _ = src.snap(&mut next_snap);
        }
        (
            Arc::clone(&src.base),
            src.frozen_layers.clone(),
            src.fence_epoch,
        )
    };
    reg.next_snap_id = next_snap;

    let (slot, generation) = reg.alloc_slot().ok_or(CheckoutError::SlotsFull)?;
    let wt_id = encode_wt_id(slot, generation);
    let child = Checkout {
        name: String::from(new_name),
        slot,
        generation,
        wt_id,
        fence_epoch,
        touched_seq: 1,
        next_synth_id: 1000,
        base,
        frozen_layers,
        upper: UpperLayer::new(),
        owner_account,
        cache_fence_masks: 0,
        secret_denials: 0,
    };

    reg.slots[slot as usize].checkout = Some(child);
    reg.by_name.insert(String::from(new_name), slot);
    ACTIVE_CHECKOUT_COUNT.fetch_add(1, Ordering::AcqRel);
    STAT_TOTAL_CREATED.fetch_add(1, Ordering::AcqRel);
    STAT_TOTAL_FORKS.fetch_add(1, Ordering::AcqRel);
    Ok(wt_id)
}

/// 统计指定 Checkout 中 `Source` 类的改动路径列表（绝不包含 `Cache`、`Local`/`Secret` 或 `Hidden`）。
pub fn diff_checkout(wt_id: u64) -> Result<Vec<(char, String)>, CheckoutError> {
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id)?;
    let changes = wt.collect_source_changes();
    let mut out = Vec::with_capacity(changes.len());
    for ch in changes {
        let tag = match ch.kind {
            SourceChangeKind::ModifyOrCreate(_, _, _, _) => {
                if wt.base.sources.contains_key(&ch.rel_path) {
                    'M'
                } else {
                    'A'
                }
            }
            SourceChangeKind::Delete => 'D',
        };
        out.push((tag, ch.rel_path));
    }
    Ok(out)
}

/// 三路哈希冲突检测 `apply`：
/// 1. 阶段一（零写入冲突核验）：逐路径对比 `Base` 捕获指纹 vs 当前主树实时指纹；
///    若任一路径已被其他 Agent 或宿主并发修改，立即拒绝覆盖返回 `CheckoutError::Conflict` (`ECONFLICT`) 并写入 `F4` 审计环；
/// 2. 阶段二（原子落盘）：全部路径无冲突后，经 VFS / `ext4` JBD2 WAL 写入主树并回读校验 FNV-1a + CRC32C 完整性。
pub fn apply_checkout(wt_id: u64) -> Result<usize, CheckoutError> {
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id)?;
    let changes = wt.collect_source_changes();
    if changes.is_empty() {
        return Ok(0);
    }

    // 阶段一：严格三路冲突检测（对比 Base 捕获指纹 vs 当前主树实时指纹）
    for ch in &changes {
        let abs = wt.base_abs_path(&ch.rel_path);
        let base_cap = wt.base.sources.get(&ch.rel_path);
        let live_fp = match vfs::read_to_vec(&abs) {
            Ok(bytes) => Some(content_fingerprint(&bytes)),
            Err(VfsError::NotFound) => None,
            Err(e) => return Err(CheckoutError::from(e)),
        };

        let conflict = match (base_cap, live_fp) {
            (Some(b), Some((l_fnv, l_crc))) => b.fnv64 != l_fnv || b.crc32c != l_crc,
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
    }

    // 阶段二：无冲突，经 VFS / ext4 JBD2 WAL 落盘并核验完整性
    let mut applied = 0usize;
    for ch in changes {
        let abs = wt.base_abs_path(&ch.rel_path);
        match ch.kind {
            SourceChangeKind::ModifyOrCreate(bytes, _mode, exp_fnv, exp_crc) => {
                // 按需创建中间父目录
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
                        let p_abs = wt.base_abs_path(&prefix);
                        if vfs::stat(&p_abs).is_err() {
                            let _ = vfs::mkdir(&p_abs, 0o755);
                        }
                    }
                }
                vfs::write_all(&abs, &bytes).map_err(CheckoutError::from)?;
                // 写后回读校验确定性指纹（防静默损坏）
                let verify = vfs::read_to_vec(&abs).map_err(CheckoutError::from)?;
                let (v_fnv, v_crc) = content_fingerprint(&verify);
                if v_fnv != exp_fnv || v_crc != exp_crc {
                    return Err(CheckoutError::IoError);
                }
                applied += 1;
            }
            SourceChangeKind::Delete => {
                vfs::unlink(&abs).map_err(CheckoutError::from)?;
                applied += 1;
            }
        }
    }

    let _ = vfs::sync_all();
    STAT_TOTAL_APPLIES.fetch_add(1, Ordering::AcqRel);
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
        st.generation = st.generation.wrapping_add(1).max(1);
        reg.by_name.remove(&removed.name);
        if reg.by_name.is_empty() {
            reg.by_name.clear();
        }
        ACTIVE_CHECKOUT_COUNT.fetch_sub(1, Ordering::AcqRel);

        TrashItem {
            upper: removed.upper,
            frozen_layers: removed.frozen_layers,
            base: removed.base,
        }
    };

    if sync_free {
        let pages = trash_item.upper.mem_pages();
        drop(trash_item);
        STAT_TRASH_RECLAIMED_ITEMS.fetch_add(1, Ordering::AcqRel);
        STAT_TRASH_RECLAIMED_PAGES.fetch_add(pages as u64, Ordering::AcqRel);
    } else {
        enqueue_trash(trash_item);
    }
    Ok(())
}

/// 查询指定 Checkout 的统计与元数据（用于 `WT_OP_STAT`）。
pub fn stat_checkout(wt_id: u64) -> Result<CheckoutStat, CheckoutError> {
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id)?;
    let source_dirty = wt.collect_source_changes().len() as u32;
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

/// 根据 `wt_id` 解析当前 Checkout 名称（供 `SYS_WT_CTL(WT_OP_OPEN)` 构造 `/wt/<name>/<rel>` 稳定句柄）。
pub fn name_for_id(wt_id: u64) -> Result<String, CheckoutError> {
    let mut reg = REGISTRY.lock();
    let wt = reg.get_by_id_mut(wt_id)?;
    Ok(wt.name.clone())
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
}

fn checkout_err_to_vfs(e: CheckoutError) -> VfsError {
    match e {
        CheckoutError::NotFound | CheckoutError::Stale => VfsError::NotFound,
        CheckoutError::AlreadyExists => VfsError::AlreadyExists,
        CheckoutError::InvalidPath => VfsError::InvalidPath,
        CheckoutError::AccessDenied => VfsError::PermissionDenied,
        CheckoutError::ReadOnly => VfsError::ReadOnly,
        CheckoutError::QuotaExceeded | CheckoutError::SlotsFull => VfsError::QuotaExceeded,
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
        wt.lookup(sub, enforce).map_err(checkout_err_to_vfs)
    }

    fn readdir(&self, rel_path: &str) -> Result<Vec<DirEntry>, VfsError> {
        let (wt_name, sub) = Self::split_checkout_path(rel_path);
        let mut reg = REGISTRY.lock();
        reg.ensure_init();
        if wt_name.is_empty() {
            let mut list = Vec::new();
            for (name, &slot) in reg.by_name.iter() {
                list.push(DirEntry {
                    name: name.clone(),
                    ino: encode_file_id(slot, IdSpace::Base, 1),
                    file_type: FileType::Dir,
                });
            }
            return Ok(list);
        }
        let enforce = Self::current_enforce_secret();
        let wt = reg
            .get_by_name_mut(wt_name)
            .map_err(checkout_err_to_vfs)?;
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
        wt.truncate(sub, new_size, enforce)
            .map_err(checkout_err_to_vfs)
    }

    fn unlink_bound(&self, rel_path: &str, expected_ino: u64) -> Result<(), VfsError> {
        let meta = self.lookup(rel_path)?;
        if meta.ino != expected_ino || meta.file_type != FileType::File {
            return Err(VfsError::NotFound);
        }
        self.unlink(rel_path)
    }
}
