//! 每进程隔离用户虚拟地址空间（Per-Process PML4 + PCID + VmaMap + CoW）。
//!
//! 架构要点：
//! - 每个用户进程独占一个 4 KiB 用户 PML4 根页表：低半用户空间 (`0..256`) 完全隔离，
//!   高半核空间 (`256..512`) 从主内核 PML4 克隆以共享内核代码、HHDM、页表与受保护内核栈；
//! - 每个用户地址空间分配独立 12-bit PCID (`1..=4095`，PCID `0` 保留给内核线程)，
//!   分配与释放时均通过 [`vmm::invalidate_pcid`] 强制下次切换执行 `NOFLUSH=0` 刷新；
//! - 支持 Copy-on-Write [`AddressSpace::clone_cow`]（父子可写页降级只读 + `PageMeta.refcount += 1` + 刷新父 TLB）
//!   及无泄露安全销毁（仅遍历 `0..256` 递减引用计数、归零释放叶帧、先失效 PCID/TLB 再回收页表与 PML4）。

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

use crate::arch::cpu;
use crate::mm::addr::{
    PAGE_SIZE_2M, PAGE_SIZE_4K, PhysAddr, USER_LIMIT, USER_MIN_ADDR, USER_MMAP_BASE,
    USER_MMAP_LIMIT, VirtAddr, align_up,
};
use crate::mm::buddy::{self, KERNEL_BUDDY_HEADROOM_FRAMES};
use crate::mm::vma::{VmaArea, VmaError, VmaFlags, VmaKind, VmaMap};
use crate::mm::vmm::{self, PageFlags, PageSize, VmmError};
use crate::sync::IrqSpinLock;

/// 单用户进程最大 VMA 数量配额（128 槽位，支持静态 PIE + musl `mallocng` 分段映射）。
pub const MAX_USER_VMAS: usize = 128;
/// 单进程常驻页安全上限（128 MiB）；实际分配还需通过域和会话两级实时配额。
pub const MAX_USER_RESIDENT_PAGES: usize = 32768;
/// 单用户进程最大并发 2 MiB 共享模板 VMA 数（防止反复映射模板消耗页表帧）。
const MAX_USER_TEMPLATE_VMAS: usize = 4;
/// 单次文件 `SYS_MMAP_FILE` 允许映射的最大字节数（32 MiB）。
pub const MAX_FILE_MMAP_BYTES: u64 = 32 * 1024 * 1024;
/// 全局单调递增的沙箱内存配额账本唯一 ID（避开 `0` 与 `buddy::PFN_NONE`）。
static NEXT_SANDBOX_ACCOUNT_ID: AtomicU32 = AtomicU32::new(1);

#[inline]
fn alloc_sandbox_account_id() -> u32 {
    loop {
        let id = NEXT_SANDBOX_ACCOUNT_ID.fetch_add(1, Ordering::AcqRel);
        if id != 0 && id != buddy::PFN_NONE {
            return id;
        }
    }
}

#[inline]
fn is_template_vma(area: &VmaArea) -> bool {
    area.name == "user.tpl.2m" || area.name == "user.tpl.4k"
}

/// 全局 Copy-on-Write 写时复制缺页处理成功次数。
static COW_FAULT_COUNT: AtomicU64 = AtomicU64::new(0);
/// 全局沙箱硬内存配额拦截次数（#PF / mmap / Checkout Memory Tier 统一计数）。
static SANDBOX_QUOTA_ENFORCED_COUNT: AtomicU64 = AtomicU64::new(0);
/// 当前设置有限硬配额的活跃沙箱数。
static ACTIVE_QUOTA_SANDBOXES: AtomicU64 = AtomicU64::new(0);

/// 无硬配额哨兵值（受限于系统级 `MAX_USER_RESIDENT_PAGES`）。
pub const MEM_QUOTA_UNLIMITED: u32 = u32::MAX;

/// 返回累计 Copy-on-Write 缺页处理次数。
#[inline]
pub fn cow_fault_count() -> u64 {
    COW_FAULT_COUNT.load(Ordering::Acquire)
}

/// 递增 Copy-on-Write 缺页计数。
#[inline]
pub fn inc_cow_fault_count() -> u64 {
    COW_FAULT_COUNT.fetch_add(1, Ordering::AcqRel) + 1
}

/// 返回全局沙箱硬内存配额拦截累计次数。
#[inline]
pub fn sandbox_quota_enforced_count() -> u64 {
    SANDBOX_QUOTA_ENFORCED_COUNT.load(Ordering::Acquire)
}

/// 返回当前活跃的有限配额沙箱数。
#[inline]
pub fn active_quota_sandboxes() -> u64 {
    ACTIVE_QUOTA_SANDBOXES.load(Ordering::Acquire)
}

/// 轻量零堆分配全局账本注册表（`account_id -> Weak<SandboxMemAccount>`），
/// 供跨地址空间物理帧归零释放（如无限配额父进程 `fork()` + CoW 后子进程退出）精准扣减原归属账本 `vm_pages`/`used_pages`。
const ACCOUNT_REGISTRY_CAP: usize = 512;

struct AccountRegistry {
    slots: [Option<(u32, Weak<SandboxMemAccount>)>; ACCOUNT_REGISTRY_CAP],
}

impl AccountRegistry {
    const fn new() -> Self {
        Self {
            slots: [const { None }; ACCOUNT_REGISTRY_CAP],
        }
    }

    fn register(
        &mut self,
        id: u32,
        weak: Weak<SandboxMemAccount>,
    ) -> Option<Weak<SandboxMemAccount>> {
        if id == 0 || id == buddy::PFN_NONE {
            return Some(weak);
        }
        let mut free_idx: Option<usize> = None;
        for (idx, slot) in self.slots.iter().enumerate() {
            match slot {
                Some((slot_id, w)) if *slot_id == id => {
                    if w.strong_count() > 0 {
                        return Some(weak);
                    }
                    free_idx = Some(idx);
                    break;
                }
                Some((_, w)) if w.strong_count() == 0 => {
                    if free_idx.is_none() {
                        free_idx = Some(idx);
                    }
                }
                None => {
                    if free_idx.is_none() {
                        free_idx = Some(idx);
                    }
                }
                _ => {}
            }
        }
        if let Some(idx) = free_idx {
            self.slots[idx].replace((id, weak)).map(|(_, old_w)| old_w)
        } else {
            Some(weak)
        }
    }

    fn unregister(&mut self, id: u32) -> Option<Weak<SandboxMemAccount>> {
        if id == 0 || id == buddy::PFN_NONE {
            return None;
        }
        for slot in &mut self.slots {
            if let Some((slot_id, _)) = slot
                && *slot_id == id
            {
                return slot.take().map(|(_, w)| w);
            }
        }
        None
    }

    fn upgrade(&self, id: u32) -> Option<Arc<SandboxMemAccount>> {
        if id == 0 || id == buddy::PFN_NONE {
            return None;
        }
        for slot in &self.slots {
            if let Some((slot_id, weak)) = slot
                && *slot_id == id
            {
                return weak.upgrade();
            }
        }
        None
    }

    #[cfg(feature = "qemu-test")]
    fn active_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| matches!(s, Some((_, w)) if w.strong_count() > 0))
            .count()
    }

    /// 汇总全局活跃账本的逻辑计费与父子账本数量（仅累加根账本避免双计子->父）。
    fn logical_summary(&self) -> (u64, u64, u64, u64, u64) {
        let mut total_used = 0u64;
        let mut total_vm = 0u64;
        let mut total_wt = 0u64;
        let mut roots = 0u64;
        let mut children = 0u64;
        for (_, weak) in self.slots.iter().flatten() {
            if let Some(acct) = weak.upgrade() {
                if acct.parent.is_none() {
                    roots = roots.saturating_add(1);
                    total_used = total_used.saturating_add(acct.used_pages.load(Ordering::Acquire) as u64);
                    total_vm = total_vm.saturating_add(acct.vm_pages.load(Ordering::Acquire) as u64);
                    total_wt = total_wt.saturating_add(acct.wt_mem_pages.load(Ordering::Acquire) as u64);
                } else {
                    children = children.saturating_add(1);
                }
            }
        }
        (total_used, total_vm, total_wt, roots, children)
    }
}

static ACCOUNT_REGISTRY: IrqSpinLock<AccountRegistry> = IrqSpinLock::new(AccountRegistry::new());

/// 单调收紧配额并原子预扣绑定 Checkout 额外页数时的错误分类。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TightenChargeError {
    /// 企图设为 0、解除限制或放宽既有有限配额。
    InvalidOrLoosening,
    /// `used_pages + extra_wt_pages > new_limit`（已记录 `quota_hits`）。
    QuotaExceeded,
}

/// `#PF` 非阻塞路径配额预扣失败分类（区分两级延迟释放队列待排空与真实超配额）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PfQuotaChargeError {
    /// 第一级 `buddy::DEFERRED_REF_RELEASES` 或第二级 `DEFERRED_VM_REFUNDS` 非空，应返回 `Retry` 协助排空（不记 `quota_hits`）。
    RetryDeferredDrain,
    /// 两级延迟队列均为空且复核仍超限（已精确记录 `quota_hits`）。
    QuotaExceeded,
}

const DEFERRED_VM_REFUND_SLOTS: usize = 512;
const MAX_DEFERRED_QUOTA_WAIT_SPINS: u32 = 5_000_000;

struct LocalIrqGuard;

impl LocalIrqGuard {
    #[inline]
    fn new() -> Self {
        crate::sync::irq_disable_push();
        Self
    }
}

impl Drop for LocalIrqGuard {
    #[inline]
    fn drop(&mut self) {
        crate::sync::irq_disable_pop();
    }
}

#[cfg(feature = "qemu-test")]
static TEST_STAGE1_PAUSE_ACCT_ID: AtomicU32 = AtomicU32::new(0);
#[cfg(feature = "qemu-test")]
static TEST_STAGE1_PAUSE_TID: AtomicU32 = AtomicU32::new(0);
#[cfg(feature = "qemu-test")]
static TEST_STAGE1_ALLOW_YIELD: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(true);
#[cfg(feature = "qemu-test")]
static TEST_STAGE1_IN_TAIL_WINDOW: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "qemu-test")]
static TEST_STAGE1_WAS_HIT: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "qemu-test")]
static TEST_STAGE1_RELEASE_GATE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(true);

#[cfg(feature = "qemu-test")]
static TEST_STAGE2_PAUSE_ACCT_ID: AtomicU32 = AtomicU32::new(0);
#[cfg(feature = "qemu-test")]
static TEST_STAGE2_PAUSE_TID: AtomicU32 = AtomicU32::new(0);
#[cfg(feature = "qemu-test")]
static TEST_STAGE2_ALLOW_YIELD: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(true);
#[cfg(feature = "qemu-test")]
static TEST_STAGE2_IN_TAIL_WINDOW: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "qemu-test")]
static TEST_STAGE2_WAS_HIT: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "qemu-test")]
static TEST_STAGE2_RELEASE_GATE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(true);

#[derive(Clone, Copy)]
struct DeferredVmRefund {
    account_id: u32,
    pages: u32,
}

struct DeferredVmRefundQueue {
    buf: [DeferredVmRefund; DEFERRED_VM_REFUND_SLOTS],
    len: usize,
}

impl DeferredVmRefundQueue {
    const fn new() -> Self {
        Self {
            buf: [DeferredVmRefund {
                account_id: 0,
                pages: 0,
            }; DEFERRED_VM_REFUND_SLOTS],
            len: 0,
        }
    }
}

static DEFERRED_VM_REFUNDS: IrqSpinLock<DeferredVmRefundQueue> =
    IrqSpinLock::new(DeferredVmRefundQueue::new());
/// 已预留与已入队的延迟跨账本 VM 退费槽位总数（严格满足 `q.len + active_reservations == DEFERRED_VM_REFUND_RESERVED <= DEFERRED_VM_REFUND_SLOTS`）。
static DEFERRED_VM_REFUND_RESERVED: AtomicUsize = AtomicUsize::new(0);

/// 每沙箱无锁统一内存配额账本（将虚拟内存匿名页/CoW 私有页与 Checkout Memory Tier 写缓冲页纳入同一笔硬账，
/// 并支持 `Session -> ToolCall` 两级层级账本：严格固定 `child -> parent` 原子检查、扣减与双层回滚）。
///
/// 全程采用原子 CAS/FetchAdd，支持在 `#PF` 关中断路径、系统调用与 VFS Checkout 写入路径中零锁争用校验。
pub struct SandboxMemAccount {
    account_id: u32,
    parent: Option<Arc<SandboxMemAccount>>,
    quota_pages: AtomicU32,
    used_pages: AtomicU32,
    peak_pages: AtomicU32,
    vm_pages: AtomicU32,
    wt_mem_pages: AtomicU32,
    quota_hits: AtomicU64,
    /// 本子账本在向父 `Session` 账本扣费时触发的父级配额拒绝次数（精确每域归因，防误伤兄弟域）。
    parent_quota_hits: AtomicU64,
}

impl SandboxMemAccount {
    pub fn new_unlimited() -> Self {
        Self {
            account_id: alloc_sandbox_account_id(),
            parent: None,
            quota_pages: AtomicU32::new(MEM_QUOTA_UNLIMITED),
            used_pages: AtomicU32::new(0),
            peak_pages: AtomicU32::new(0),
            vm_pages: AtomicU32::new(0),
            wt_mem_pages: AtomicU32::new(0),
            quota_hits: AtomicU64::new(0),
            parent_quota_hits: AtomicU64::new(0),
        }
    }

    /// 派生受父 `Session` 账本约束、自身不设额外子上限的轻量域级账本（精确隔离每域 `parent_quota_hits` 归因）。
    pub fn derive_unlimited_child(parent: &Arc<Self>) -> Result<Arc<Self>, ()> {
        if parent.parent.is_some() {
            return Err(());
        }
        let child = Arc::new(Self {
            account_id: alloc_sandbox_account_id(),
            parent: Some(Arc::clone(parent)),
            quota_pages: AtomicU32::new(MEM_QUOTA_UNLIMITED),
            used_pages: AtomicU32::new(0),
            peak_pages: AtomicU32::new(0),
            vm_pages: AtomicU32::new(0),
            wt_mem_pages: AtomicU32::new(0),
            quota_hits: AtomicU64::new(0),
            parent_quota_hits: AtomicU64::new(0),
        });
        Self::register(&child);
        Ok(child)
    }

    /// 派生受父 `Session` 账本约束的短命 `ToolCall` 子账本（严格校验 `child_limit <= parent.limit` 且最多两级）。
    pub fn derive_child(parent: &Arc<Self>, child_limit: u32) -> Result<Arc<Self>, ()> {
        if child_limit == 0 || child_limit == MEM_QUOTA_UNLIMITED {
            return Err(());
        }
        // 严格限制为 Session -> ToolCall 两级层级，避免深链嵌套
        if parent.parent.is_some() {
            return Err(());
        }
        if let Some(parent_q) = parent.quota_pages()
            && child_limit > parent_q
        {
            return Err(());
        }
        ACTIVE_QUOTA_SANDBOXES.fetch_add(1, Ordering::AcqRel);
        let child = Arc::new(Self {
            account_id: alloc_sandbox_account_id(),
            parent: Some(Arc::clone(parent)),
            quota_pages: AtomicU32::new(child_limit),
            used_pages: AtomicU32::new(0),
            peak_pages: AtomicU32::new(0),
            vm_pages: AtomicU32::new(0),
            wt_mem_pages: AtomicU32::new(0),
            quota_hits: AtomicU64::new(0),
            parent_quota_hits: AtomicU64::new(0),
        });
        Self::register(&child);
        Ok(child)
    }

    /// 供 `fork()` 继承父沙箱硬配额（子沙箱初始私有增量为 0，继承相同的 `quota_pages` 上限且不可调大）。
    pub fn fork_inherit(&self) -> Self {
        let q = self.quota_pages.load(Ordering::Acquire);
        if q != MEM_QUOTA_UNLIMITED {
            ACTIVE_QUOTA_SANDBOXES.fetch_add(1, Ordering::AcqRel);
        }
        Self {
            account_id: alloc_sandbox_account_id(),
            parent: self.parent.clone(),
            quota_pages: AtomicU32::new(q),
            used_pages: AtomicU32::new(0),
            peak_pages: AtomicU32::new(0),
            vm_pages: AtomicU32::new(0),
            wt_mem_pages: AtomicU32::new(0),
            quota_hits: AtomicU64::new(0),
            parent_quota_hits: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn id(&self) -> u32 {
        self.account_id
    }

    #[inline]
    #[allow(dead_code)]
    pub fn parent(&self) -> Option<&Arc<SandboxMemAccount>> {
        self.parent.as_ref()
    }

    #[inline]
    pub fn peak_pages(&self) -> u32 {
        self.peak_pages.load(Ordering::Acquire)
    }

    /// 返回本账本或其父 `Session` 账本是否施加了有效硬内存配额。
    #[inline]
    pub fn has_effective_quota(&self) -> bool {
        self.effective_quota_pages().is_some()
    }

    /// 计算本账本叠加父 `Session` 账本后的真实有效硬内存配额上限页数（两者皆未设限才返回 `None`，否则取较小值）。
    #[inline]
    pub fn effective_quota_pages(&self) -> Option<usize> {
        let self_q = self.quota_pages().map(|q| q as usize);
        let parent_q = self
            .parent
            .as_ref()
            .and_then(|p| p.quota_pages().map(|q| q as usize));
        match (self_q, parent_q) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    /// 检查本账本或其父 `Session` 账本是否已触及/超过硬配额上限。
    #[inline]
    pub fn is_at_or_over_quota(&self) -> bool {
        if let Some(q) = self.quota_pages()
            && self.used_pages() >= q
        {
            return true;
        }
        if let Some(ref p) = self.parent
            && let Some(pq) = p.quota_pages()
            && p.used_pages() >= pq
        {
            return true;
        }
        false
    }

    /// 将 `Arc<SandboxMemAccount>` 幂等登记至全局弱引用表，支持跨进程释放 `PG_VM_QUOTA_CHARGED` 页帧时精准归还。
    pub fn register(account: &Arc<Self>) {
        Self::drain_and_wait_deferred_quota_refunds_blocking();
        let id = account.account_id;
        let weak = Arc::downgrade(account);
        let old = ACCOUNT_REGISTRY.lock().register(id, weak);
        drop(old);
    }

    /// 查询当前是否存在待排空或正由 `#PF` 预留提交的第二级跨账本延迟 VM 退费项。
    #[inline]
    pub fn has_pending_deferred_vm_refunds() -> bool {
        DEFERRED_VM_REFUND_RESERVED.load(Ordering::Acquire) > 0
    }

    #[inline]
    fn step_deferred_wait_spin(spins: u32) {
        crate::arch::smp::poll_pending_tlb_shootdown();
        if (spins & 0xFFF) == 0
            && crate::arch::are_interrupts_enabled()
            && crate::sync::spinlock::irq_disable_depth() == 0
            && crate::sched::is_active()
        {
            let pcpu = crate::arch::percpu::current();
            if pcpu.current_tid.load(Ordering::Acquire)
                != pcpu.idle_tid.load(Ordering::Acquire)
            {
                crate::sched::sleep_ticks(1);
                return;
            }
        }
        core::hint::spin_loop();
    }

    /// 循环排空两级延迟释放队列并在他核仍有在途退费（`q.len == 0` 但 `RESERVED > 0`）时有界等待，
    /// 直至 `try_op()` 成功返回 `true` 或两级 `has_pending_*()` 均归零返回 `false`。
    #[cold]
    #[inline(never)]
    fn wait_until_deferred_drained_or<F>(mut try_op: F) -> bool
    where
        F: FnMut() -> bool,
    {
        let mut spins = 0u32;
        while (buddy::has_pending_deferred_ref_releases()
            || Self::has_pending_deferred_vm_refunds())
            && spins < MAX_DEFERRED_QUOTA_WAIT_SPINS
        {
            #[cfg(feature = "qemu-test")]
            buddy::drain_deferred_for_quota();
            #[cfg(not(feature = "qemu-test"))]
            buddy::drain_deferred_refcount_releases();
            Self::drain_deferred_vm_refunds();
            if try_op() {
                return true;
            }
            if !buddy::has_pending_deferred_ref_releases()
                && !Self::has_pending_deferred_vm_refunds()
            {
                break;
            }
            spins += 1;
            Self::step_deferred_wait_spin(spins);
        }
        false
    }

    /// 任务上下文阻塞排空两级延迟队列并有界等待他核在途退费彻底落地至 `used_pages`。
    pub fn drain_and_wait_deferred_quota_refunds_blocking() {
        let _ = Self::wait_until_deferred_drained_or(|| false);
    }

    /// 任务态（未持 `VMM_LOCK` / `BUDDY` / `PAGE_CACHE`）配额上限检查：
    /// 若首次非阻塞检查超限且两级延迟释放队列（含他核在途退费）非空，执行阻塞排空与等待后复核，消除 SMP 幻象满配额。
    #[inline]
    pub fn is_at_or_over_quota_blocking(&self) -> bool {
        if !self.is_at_or_over_quota() {
            return false;
        }
        if Self::wait_until_deferred_drained_or(|| !self.is_at_or_over_quota()) {
            return false;
        }
        self.is_at_or_over_quota()
    }

    /// 供 `#PF` CoW 在修改 PTE 前原子预留 1 个延迟账本退费槽位（满队返回 `false`，交由调用方返回 `Retry`）。
    pub fn try_reserve_deferred_vm_refund() -> bool {
        DEFERRED_VM_REFUND_RESERVED
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                (cur < DEFERRED_VM_REFUND_SLOTS).then_some(cur + 1)
            })
            .is_ok()
    }

    /// `#PF` CoW 未用到先前预留的延迟账本退费槽位时归还预留计数。
    pub fn cancel_deferred_vm_refund_reservation() {
        let prev = DEFERRED_VM_REFUND_RESERVED.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(prev > 0);
    }

    /// 在已持有 1 个预留槽位的前提下，将因 `ACCOUNT_REGISTRY` 锁争用未能立即退还的跨账本配额提交入队（零丢弃）。
    pub fn commit_deferred_vm_refund_from_pf(account_id: u32, pages: u32) {
        if account_id == 0 || account_id == buddy::PFN_NONE || pages == 0 {
            Self::cancel_deferred_vm_refund_reservation();
            return;
        }
        let mut q = DEFERRED_VM_REFUNDS.lock();
        debug_assert!(q.len < DEFERRED_VM_REFUND_SLOTS);
        if q.len < DEFERRED_VM_REFUND_SLOTS {
            let idx = q.len;
            q.buf[idx] = DeferredVmRefund { account_id, pages };
            q.len += 1;
        } else {
            DEFERRED_VM_REFUND_RESERVED.fetch_sub(1, Ordering::Release);
        }
    }

    #[cfg(feature = "qemu-test")]
    pub fn test_arm_stage1_inflight_pause(account_id: u32, pause_tid: u32, allow_yield: bool) {
        TEST_STAGE1_IN_TAIL_WINDOW.store(false, Ordering::SeqCst);
        TEST_STAGE1_WAS_HIT.store(false, Ordering::SeqCst);
        TEST_STAGE1_ALLOW_YIELD.store(allow_yield, Ordering::SeqCst);
        TEST_STAGE1_RELEASE_GATE.store(false, Ordering::SeqCst);
        TEST_STAGE1_PAUSE_TID.store(pause_tid, Ordering::SeqCst);
        TEST_STAGE1_PAUSE_ACCT_ID.store(account_id, Ordering::SeqCst);
    }

    #[cfg(feature = "qemu-test")]
    pub fn test_stage1_in_tail_window() -> bool {
        TEST_STAGE1_IN_TAIL_WINDOW.load(Ordering::SeqCst)
    }

    #[cfg(feature = "qemu-test")]
    pub fn test_stage1_was_hit() -> bool {
        TEST_STAGE1_WAS_HIT.load(Ordering::SeqCst)
    }

    #[cfg(feature = "qemu-test")]
    pub fn test_release_stage1_inflight_pause() {
        TEST_STAGE1_PAUSE_ACCT_ID.store(0, Ordering::SeqCst);
        TEST_STAGE1_PAUSE_TID.store(0, Ordering::SeqCst);
        TEST_STAGE1_RELEASE_GATE.store(true, Ordering::SeqCst);
    }

    #[cfg(feature = "qemu-test")]
    #[inline(never)]
    pub(crate) fn maybe_pause_stage1_inflight_for_test(refunds: &[u32]) {
        let target = TEST_STAGE1_PAUSE_ACCT_ID.load(Ordering::Relaxed);
        if target == 0
            || crate::sched::current_tid_lockfree() != TEST_STAGE1_PAUSE_TID.load(Ordering::Acquire)
            || !refunds.contains(&target)
        {
            return;
        }
        TEST_STAGE1_PAUSE_ACCT_ID.store(0, Ordering::SeqCst);
        TEST_STAGE1_WAS_HIT.store(true, Ordering::SeqCst);
        let can_reenable_irq = TEST_STAGE1_ALLOW_YIELD.load(Ordering::Acquire)
            && crate::sync::spinlock::irq_disable_depth() == 1
            && crate::sync::spinlock::read_outermost_irq_enabled();
        if can_reenable_irq {
            crate::sync::irq_disable_pop();
        }
        TEST_STAGE1_IN_TAIL_WINDOW.store(true, Ordering::SeqCst);
        let mut spins = 0u32;
        while !TEST_STAGE1_RELEASE_GATE.load(Ordering::Acquire)
            && spins < MAX_DEFERRED_QUOTA_WAIT_SPINS
        {
            spins += 1;
            if can_reenable_irq {
                Self::step_deferred_wait_spin(spins);
            } else {
                crate::arch::smp::poll_pending_tlb_shootdown();
                core::hint::spin_loop();
            }
        }
        TEST_STAGE1_IN_TAIL_WINDOW.store(false, Ordering::SeqCst);
        if can_reenable_irq {
            crate::sync::irq_disable_push();
        }
    }

    #[cfg(feature = "qemu-test")]
    pub fn test_arm_stage2_inflight_pause(account_id: u32, pause_tid: u32, allow_yield: bool) {
        TEST_STAGE2_IN_TAIL_WINDOW.store(false, Ordering::SeqCst);
        TEST_STAGE2_WAS_HIT.store(false, Ordering::SeqCst);
        TEST_STAGE2_ALLOW_YIELD.store(allow_yield, Ordering::SeqCst);
        TEST_STAGE2_RELEASE_GATE.store(false, Ordering::SeqCst);
        TEST_STAGE2_PAUSE_TID.store(pause_tid, Ordering::SeqCst);
        TEST_STAGE2_PAUSE_ACCT_ID.store(account_id, Ordering::SeqCst);
    }

    #[cfg(feature = "qemu-test")]
    pub fn test_stage2_in_tail_window() -> bool {
        TEST_STAGE2_IN_TAIL_WINDOW.load(Ordering::SeqCst)
    }

    #[cfg(feature = "qemu-test")]
    pub fn test_stage2_was_hit() -> bool {
        TEST_STAGE2_WAS_HIT.load(Ordering::SeqCst)
    }

    #[cfg(feature = "qemu-test")]
    pub fn test_release_stage2_inflight_pause() {
        TEST_STAGE2_PAUSE_ACCT_ID.store(0, Ordering::SeqCst);
        TEST_STAGE2_PAUSE_TID.store(0, Ordering::SeqCst);
        TEST_STAGE2_RELEASE_GATE.store(true, Ordering::SeqCst);
    }

    #[cfg(feature = "qemu-test")]
    #[inline(never)]
    fn maybe_pause_stage2_inflight_for_test(targets: &[Option<(Arc<Self>, u32)>]) {
        let target = TEST_STAGE2_PAUSE_ACCT_ID.load(Ordering::Relaxed);
        if target == 0
            || crate::sched::current_tid_lockfree() != TEST_STAGE2_PAUSE_TID.load(Ordering::Acquire)
            || !targets
                .iter()
                .flatten()
                .any(|(acct, _)| acct.account_id == target)
        {
            return;
        }
        TEST_STAGE2_PAUSE_ACCT_ID.store(0, Ordering::SeqCst);
        TEST_STAGE2_WAS_HIT.store(true, Ordering::SeqCst);
        let can_reenable_irq = TEST_STAGE2_ALLOW_YIELD.load(Ordering::Acquire)
            && crate::sync::spinlock::irq_disable_depth() == 1
            && crate::sync::spinlock::read_outermost_irq_enabled();
        if can_reenable_irq {
            crate::sync::irq_disable_pop();
        }
        TEST_STAGE2_IN_TAIL_WINDOW.store(true, Ordering::SeqCst);
        let mut spins = 0u32;
        while !TEST_STAGE2_RELEASE_GATE.load(Ordering::Acquire)
            && spins < MAX_DEFERRED_QUOTA_WAIT_SPINS
        {
            spins += 1;
            if can_reenable_irq {
                Self::step_deferred_wait_spin(spins);
            } else {
                crate::arch::smp::poll_pending_tlb_shootdown();
                core::hint::spin_loop();
            }
        }
        TEST_STAGE2_IN_TAIL_WINDOW.store(false, Ordering::SeqCst);
        if can_reenable_irq {
            crate::sync::irq_disable_push();
        }
    }

    /// 非阻塞协助排空延迟跨账本退费队列（供 `#PF` `Retry` 及账本原子查询/扣费快路径调用，零自旋阻塞）。
    ///
    /// 严格维护不变量 $I_{\text{pending}}$：在锁外完成全部 `acct.release_vm` 更新 `used_pages` 之后
    /// 才扣减 `DEFERRED_VM_REFUND_RESERVED`，且在全部自旋锁与关中断守卫之外安全 `drop` `Arc<SandboxMemAccount>`。
    #[inline]
    pub fn try_drain_deferred_vm_refunds_nonblocking() {
        if DEFERRED_VM_REFUND_RESERVED.load(Ordering::Acquire) != 0 {
            Self::try_drain_deferred_vm_refunds_slow();
        }
    }

    #[inline(never)]
    fn try_drain_deferred_vm_refunds_slow() {
        let mut targets: [Option<(Arc<Self>, u32)>; 16] = [const { None }; 16];
        let irq_guard = LocalIrqGuard::new();
        let take = {
            let Some(reg) = ACCOUNT_REGISTRY.try_lock() else {
                return;
            };
            let Some(mut q) = DEFERRED_VM_REFUNDS.try_lock() else {
                return;
            };
            let take = q.len.min(targets.len());
            if take == 0 {
                return;
            }
            for slot in targets.iter_mut().take(take) {
                q.len -= 1;
                let item = q.buf[q.len];
                if let Some(acct) = reg.upgrade(item.account_id) {
                    *slot = Some((acct, item.pages));
                }
            }
            take
        };

        #[cfg(feature = "qemu-test")]
        Self::maybe_pause_stage2_inflight_for_test(&targets[..take]);

        for (acct, pages) in targets.iter().take(take).flatten() {
            acct.release_vm(*pages);
        }
        DEFERRED_VM_REFUND_RESERVED.fetch_sub(take, Ordering::Release);
        drop(irq_guard);
        drop(targets);
    }

    /// 在任务上下文完整排空所有延迟的跨账本虚存页退费记录。
    ///
    /// 严格在 `ACCOUNT_REGISTRY` 锁外执行 `release_vm` 并在全部退费落地之后扣减 `DEFERRED_VM_REFUND_RESERVED`，
    /// 最后在自旋锁与关中断守卫之外安全释放临时 `Arc<SandboxMemAccount>`。
    #[inline]
    pub fn drain_deferred_vm_refunds() {
        if DEFERRED_VM_REFUND_RESERVED.load(Ordering::Acquire) != 0 {
            Self::drain_deferred_vm_refunds_slow();
        }
    }

    #[inline(never)]
    fn drain_deferred_vm_refunds_slow() {
        loop {
            let mut batch = [DeferredVmRefund {
                account_id: 0,
                pages: 0,
            }; 8];
            let mut targets: [Option<(Arc<Self>, u32)>; 8] = [const { None }; 8];
            let irq_guard = LocalIrqGuard::new();
            let count = {
                let mut q = DEFERRED_VM_REFUNDS.lock();
                if q.len == 0 {
                    return;
                }
                let take = q.len.min(batch.len());
                for item in batch.iter_mut().take(take) {
                    q.len -= 1;
                    *item = q.buf[q.len];
                }
                take
            };
            {
                let reg = ACCOUNT_REGISTRY.lock();
                for (i, item) in batch.iter().take(count).enumerate() {
                    if let Some(acct) = reg.upgrade(item.account_id) {
                        targets[i] = Some((acct, item.pages));
                    }
                }
            }

            #[cfg(feature = "qemu-test")]
            Self::maybe_pause_stage2_inflight_for_test(&targets[..count]);

            for (acct, pages) in targets.iter().take(count).flatten() {
                acct.release_vm(*pages);
            }
            DEFERRED_VM_REFUND_RESERVED.fetch_sub(count, Ordering::Release);
            drop(irq_guard);
            drop(targets);
        }
    }

    /// 按原始 `account_id` 跨进程归还已释放的 `PG_VM_QUOTA_CHARGED` 虚存页（若目标账本已销毁则静默忽略）。
    pub fn release_vm_by_id(account_id: u32, pages: u32) {
        Self::drain_deferred_vm_refunds();
        if account_id == 0 || account_id == buddy::PFN_NONE || pages == 0 {
            return;
        }
        let target = ACCOUNT_REGISTRY.lock().upgrade(account_id);
        if let Some(acct) = target {
            acct.release_vm(pages);
        }
    }

    /// 非阻塞版本（供 `#PF` 路径使用）：仅在未发生锁争用时查找并归还跨账本虚存页。
    pub fn try_release_vm_by_id(account_id: u32, pages: u32) -> bool {
        if account_id == 0 || account_id == buddy::PFN_NONE || pages == 0 {
            return true;
        }
        let target = {
            let Some(guard) = ACCOUNT_REGISTRY.try_lock() else {
                return false;
            };
            guard.upgrade(account_id)
        };
        if let Some(acct) = target {
            acct.release_vm(pages);
        }
        true
    }

    #[cfg(feature = "qemu-test")]
    pub fn registered_count() -> usize {
        ACCOUNT_REGISTRY.lock().active_count()
    }

    /// 无阻塞快照全系统活跃根账本的逻辑总计费、VM 页数、工作空间逻辑页数以及根/子账本计数。
    pub fn logical_accounting_summary() -> (u64, u64, u64, u64, u64) {
        ACCOUNT_REGISTRY.lock().logical_summary()
    }

    /// 仅记录当前账本自身上限拒绝（绝不触碰父 `Session` 账本，杜绝多页申请被子配额拦截时误报 `SESSION` OOM）。
    #[inline]
    pub fn record_self_quota_hit(&self) {
        self.quota_hits.fetch_add(1, Ordering::AcqRel);
        SANDBOX_QUOTA_ENFORCED_COUNT.fetch_add(1, Ordering::AcqRel);
    }

    /// 同步递增本账本与全局沙箱硬配额拦截计数（用于 `is_at_or_over_quota_blocking()` 预检拦截路径，按实际超限层归因）。
    #[inline]
    pub fn record_quota_hit(&self) {
        self.quota_hits.fetch_add(1, Ordering::AcqRel);
        let self_q = self.quota_pages.load(Ordering::Acquire);
        let self_over =
            self_q != MEM_QUOTA_UNLIMITED && self.used_pages.load(Ordering::Acquire) >= self_q;
        if !self_over
            && let Some(ref p) = self.parent
            && let Some(pq) = p.quota_pages()
            && p.used_pages.load(Ordering::Acquire) >= pq
        {
            p.quota_hits.fetch_add(1, Ordering::AcqRel);
            self.parent_quota_hits.fetch_add(1, Ordering::AcqRel);
        }
        SANDBOX_QUOTA_ENFORCED_COUNT.fetch_add(1, Ordering::AcqRel);
    }

    #[inline]
    pub fn parent_quota_hits(&self) -> u64 {
        self.parent_quota_hits.load(Ordering::Acquire)
    }

    #[inline]
    pub fn quota_pages(&self) -> Option<u32> {
        let q = self.quota_pages.load(Ordering::Acquire);
        if q == MEM_QUOTA_UNLIMITED {
            None
        } else {
            Some(q)
        }
    }

    #[inline]
    pub fn used_pages(&self) -> u32 {
        buddy::try_drain_deferred_ref_releases_nonblocking();
        Self::try_drain_deferred_vm_refunds_nonblocking();
        self.used_pages.load(Ordering::Acquire)
    }

    #[inline]
    pub fn vm_pages(&self) -> u32 {
        buddy::try_drain_deferred_ref_releases_nonblocking();
        Self::try_drain_deferred_vm_refunds_nonblocking();
        self.vm_pages.load(Ordering::Acquire)
    }

    #[inline]
    pub fn wt_mem_pages(&self) -> u32 {
        self.wt_mem_pages.load(Ordering::Acquire)
    }

    #[inline]
    pub fn quota_hits(&self) -> u64 {
        self.quota_hits.load(Ordering::Acquire)
    }

    /// 单调收紧沙箱硬内存配额（只紧不松：若尝试调大配额、解除限制或超过父账本上限则返回 `Err(())`）。
    pub fn tighten_quota(&self, new_limit: u32) -> Result<u32, ()> {
        buddy::try_drain_deferred_ref_releases_nonblocking();
        Self::try_drain_deferred_vm_refunds_nonblocking();
        if new_limit == 0 || new_limit == MEM_QUOTA_UNLIMITED {
            return Err(());
        }
        if let Some(ref p) = self.parent
            && let Some(pq) = p.quota_pages()
            && new_limit > pq
        {
            return Err(());
        }
        loop {
            let cur = self.quota_pages.load(Ordering::Acquire);
            if cur != MEM_QUOTA_UNLIMITED && new_limit > cur {
                return Err(());
            }
            if self
                .quota_pages
                .compare_exchange(cur, new_limit, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                if cur == MEM_QUOTA_UNLIMITED {
                    ACTIVE_QUOTA_SANDBOXES.fetch_add(1, Ordering::AcqRel);
                }
                return Ok(new_limit);
            }
        }
    }

    fn try_tighten_charge_step(
        &self,
        new_limit: u32,
        extra_wt_pages: u32,
        record_hit: bool,
    ) -> Result<bool, TightenChargeError> {
        buddy::try_drain_deferred_ref_releases_nonblocking();
        Self::try_drain_deferred_vm_refunds_nonblocking();
        if extra_wt_pages > 0 {
            let next_self = loop {
                let cur_q = self.quota_pages.load(Ordering::Acquire);
                if cur_q != MEM_QUOTA_UNLIMITED && new_limit > cur_q {
                    return Err(TightenChargeError::InvalidOrLoosening);
                }
                let cur_used = self.used_pages.load(Ordering::Acquire);
                let Some(next_used) = cur_used.checked_add(extra_wt_pages) else {
                    if record_hit {
                        self.record_self_quota_hit();
                    }
                    return Err(TightenChargeError::QuotaExceeded);
                };
                if next_used > new_limit {
                    if record_hit {
                        self.record_self_quota_hit();
                    }
                    return Err(TightenChargeError::QuotaExceeded);
                };
                if self
                    .used_pages
                    .compare_exchange(cur_used, next_used, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    break next_used;
                }
            };
            if let Some(ref p) = self.parent
                && p.try_charge_common_inner(extra_wt_pages, record_hit).is_err()
            {
                self.rollback_used_self_only(extra_wt_pages);
                if record_hit {
                    self.quota_hits.fetch_add(1, Ordering::AcqRel);
                    self.parent_quota_hits.fetch_add(1, Ordering::AcqRel);
                }
                return Err(TightenChargeError::QuotaExceeded);
            }
            self.peak_pages.fetch_max(next_self, Ordering::AcqRel);
            Ok(true)
        } else {
            let cur_q = self.quota_pages.load(Ordering::Acquire);
            if cur_q != MEM_QUOTA_UNLIMITED && new_limit > cur_q {
                return Err(TightenChargeError::InvalidOrLoosening);
            }
            if self.used_pages.load(Ordering::Acquire) > new_limit {
                if record_hit {
                    self.record_self_quota_hit();
                }
                return Err(TightenChargeError::QuotaExceeded);
            }
            Ok(false)
        }
    }

    /// 原子校验 `used_pages + extra_wt_pages <= new_limit`、预扣 `extra_wt_pages`（严格 `child -> parent`）并将配额单调收紧至 `new_limit`；
    /// 任意条件失败时完整回滚双层，绝不遗留半收紧或半扣费状态（供 `checkout::tighten_quota_and_bind_account` 在单锁内调用）。
    pub fn try_tighten_quota_with_wt_charge(
        &self,
        new_limit: u32,
        extra_wt_pages: u32,
    ) -> Result<u32, TightenChargeError> {
        if new_limit == 0 || new_limit == MEM_QUOTA_UNLIMITED {
            return Err(TightenChargeError::InvalidOrLoosening);
        }
        if let Some(ref p) = self.parent
            && let Some(pq) = p.quota_pages()
            && new_limit > pq
        {
            return Err(TightenChargeError::InvalidOrLoosening);
        }

        let charged = match self.try_tighten_charge_step(new_limit, extra_wt_pages, false) {
            Ok(c) => c,
            Err(TightenChargeError::InvalidOrLoosening) => {
                return Err(TightenChargeError::InvalidOrLoosening);
            }
            Err(TightenChargeError::QuotaExceeded) => {
                let mut outcome: Option<Result<bool, TightenChargeError>> = None;
                let resolved = Self::wait_until_deferred_drained_or(|| {
                    match self.try_tighten_charge_step(new_limit, extra_wt_pages, false) {
                        Ok(c) => {
                            outcome = Some(Ok(c));
                            true
                        }
                        Err(TightenChargeError::InvalidOrLoosening) => {
                            outcome = Some(Err(TightenChargeError::InvalidOrLoosening));
                            true
                        }
                        Err(TightenChargeError::QuotaExceeded) => false,
                    }
                });
                if resolved && let Some(res) = outcome {
                    res?
                } else {
                    self.try_tighten_charge_step(new_limit, extra_wt_pages, true)?
                }
            }
        };

        loop {
            let cur_q = self.quota_pages.load(Ordering::Acquire);
            if cur_q != MEM_QUOTA_UNLIMITED && new_limit > cur_q {
                if charged {
                    if let Some(ref p) = self.parent {
                        p.rollback_used_self_only(extra_wt_pages);
                    }
                    self.rollback_used_self_only(extra_wt_pages);
                }
                return Err(TightenChargeError::InvalidOrLoosening);
            }
            if self
                .quota_pages
                .compare_exchange(cur_q, new_limit, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                if cur_q == MEM_QUOTA_UNLIMITED {
                    ACTIVE_QUOTA_SANDBOXES.fetch_add(1, Ordering::AcqRel);
                }
                if charged {
                    self.wt_mem_pages.fetch_add(extra_wt_pages, Ordering::AcqRel);
                    if let Some(ref p) = self.parent {
                        p.wt_mem_pages.fetch_add(extra_wt_pages, Ordering::AcqRel);
                    }
                }
                return Ok(new_limit);
            }
        }
    }

    #[inline]
    fn rollback_used_self_only(&self, pages: u32) {
        if pages == 0 {
            return;
        }
        let _ = self.used_pages.try_update(Ordering::AcqRel, Ordering::Acquire, |v| {
            Some(v.saturating_sub(pages))
        });
    }

    /// 仅在当前账本层执行原子配额检查与扣减（供 `try_charge_common_inner` 按严格 `child -> parent` 序调用）。
    fn try_charge_self_only(&self, pages: u32, record_hit: bool) -> Result<u32, ()> {
        let quota = self.quota_pages.load(Ordering::Acquire);
        loop {
            let cur = self.used_pages.load(Ordering::Acquire);
            let Some(next) = cur.checked_add(pages) else {
                if record_hit {
                    self.record_self_quota_hit();
                }
                return Err(());
            };
            if quota != MEM_QUOTA_UNLIMITED && next > quota {
                if record_hit {
                    self.record_self_quota_hit();
                }
                return Err(());
            }
            if self
                .used_pages
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Ok(next);
            }
        }
    }

    /// 原子记账检查：按严格 `child -> parent` 顺序尝试向两级账本预扣 `pages` 页；
    /// 任一层超限即原子回滚本层并保留零脏记账，成功后同步更新 `peak_pages`。
    fn try_charge_common_inner(&self, pages: u32, record_hit: bool) -> Result<(), ()> {
        if pages == 0 {
            return Ok(());
        }
        buddy::try_drain_deferred_ref_releases_nonblocking();
        Self::try_drain_deferred_vm_refunds_nonblocking();
        let next_self = self.try_charge_self_only(pages, record_hit)?;
        if let Some(ref parent) = self.parent
            && parent.try_charge_common_inner(pages, record_hit).is_err()
        {
            self.rollback_used_self_only(pages);
            if record_hit {
                self.quota_hits.fetch_add(1, Ordering::AcqRel);
                self.parent_quota_hits.fetch_add(1, Ordering::AcqRel);
            }
            return Err(());
        }
        self.peak_pages.fetch_max(next_self, Ordering::AcqRel);
        Ok(())
    }

    #[inline]
    fn try_charge_common(&self, pages: u32) -> Result<(), ()> {
        self.try_charge_common_inner(pages, true)
    }

    #[inline]
    fn commit_vm_pages_counter(&self, pages: u32) {
        if pages == 0 {
            return;
        }
        self.vm_pages.fetch_add(pages, Ordering::AcqRel);
        if let Some(ref parent) = self.parent {
            parent.vm_pages.fetch_add(pages, Ordering::AcqRel);
        }
    }

    /// 为虚拟内存按需页 / CoW 私有页记账（同步记入子/父两级账本；非阻塞，可在持 `VMM_LOCK` 下调用）。
    #[inline]
    pub fn try_charge_vm(&self, pages: u32) -> Result<(), ()> {
        self.try_charge_common(pages)?;
        self.commit_vm_pages_counter(pages);
        Ok(())
    }

    /// 专供 `#PF` 非阻塞路径的 VM 配额预扣：
    /// 若首次非阻塞扣费未过且两级延迟队列任一非空，不递增 `quota_hits` 并返回 `RetryDeferredDrain`；
    /// 仅当两级延迟队列均为空且复核仍超限时，精确递增 1 次 `quota_hits` 并返回 `QuotaExceeded`。
    pub fn try_charge_vm_from_pf(&self, pages: u32) -> Result<(), PfQuotaChargeError> {
        if self.try_charge_common_inner(pages, false).is_ok() {
            self.commit_vm_pages_counter(pages);
            return Ok(());
        }
        if buddy::has_pending_deferred_ref_releases() || Self::has_pending_deferred_vm_refunds() {
            return Err(PfQuotaChargeError::RetryDeferredDrain);
        }
        if self.try_charge_common_inner(pages, true).is_ok() {
            self.commit_vm_pages_counter(pages);
            return Ok(());
        }
        Err(PfQuotaChargeError::QuotaExceeded)
    }

    /// 任务上下文（未持 `VMM_LOCK` / `BUDDY` / `PAGE_CACHE`）VM 配额扣费：
    /// 若首次非阻塞扣费失败且两级延迟队列（含他核在途退费）非空，执行阻塞排空与有界等待后复核，仅在最终真实超限时计 1 次 `quota_hits`。
    pub fn try_charge_vm_blocking(&self, pages: u32) -> Result<(), ()> {
        if self.try_charge_common_inner(pages, false).is_err()
            && !Self::wait_until_deferred_drained_or(|| {
                self.try_charge_common_inner(pages, false).is_ok()
            })
        {
            self.try_charge_common_inner(pages, true)?;
        }
        self.commit_vm_pages_counter(pages);
        Ok(())
    }

    /// 仅在当前 `ToolCall` 子账本层记入已由父 `Session` 账本承担的存量 VM 页（用于 `Session -> ToolCall` 无损平移）。
    #[inline]
    pub fn try_charge_vm_self_only(&self, pages: u32) -> Result<(), ()> {
        if pages == 0 {
            return Ok(());
        }
        buddy::try_drain_deferred_ref_releases_nonblocking();
        Self::try_drain_deferred_vm_refunds_nonblocking();
        let next_self = self.try_charge_self_only(pages, true)?;
        self.peak_pages.fetch_max(next_self, Ordering::AcqRel);
        self.vm_pages.fetch_add(pages, Ordering::AcqRel);
        Ok(())
    }

    /// 归还虚拟内存页记账（进程退出物理帧真正归零释放或分配回滚；严格按实际可扣减量向本层与父层对称归还）。
    #[inline]
    pub fn release_vm(&self, pages: u32) {
        if pages == 0 {
            return;
        }
        let mut actual = 0u32;
        let _ = self.vm_pages.try_update(Ordering::AcqRel, Ordering::Acquire, |v| {
            actual = v.min(pages);
            Some(v - actual)
        });
        if actual > 0 {
            let _ = self.used_pages.try_update(Ordering::AcqRel, Ordering::Acquire, |v| {
                Some(v.saturating_sub(actual))
            });
            if let Some(ref parent) = self.parent {
                parent.release_vm(actual);
            }
        }
    }

    /// 为 Checkout Memory Tier 写缓冲页记账（与虚存共享同一 `quota_pages` 上限并同步计入父账本！）。
    #[inline]
    pub fn try_charge_wt(&self, pages: u32) -> Result<(), ()> {
        if self.try_charge_common_inner(pages, false).is_err()
            && !Self::wait_until_deferred_drained_or(|| {
                self.try_charge_common_inner(pages, false).is_ok()
            })
        {
            self.try_charge_common_inner(pages, true)?;
        }
        if pages > 0 {
            self.wt_mem_pages.fetch_add(pages, Ordering::AcqRel);
            if let Some(ref parent) = self.parent {
                parent.wt_mem_pages.fetch_add(pages, Ordering::AcqRel);
            }
        }
        Ok(())
    }

    /// 仅在当前子账本层记入已由共同父 `Session` 账本承担的存量 Checkout 页（避免父级双倍扣费）。
    #[inline]
    pub fn try_charge_wt_self_only(&self, pages: u32) -> Result<(), ()> {
        if pages == 0 {
            return Ok(());
        }
        buddy::try_drain_deferred_ref_releases_nonblocking();
        Self::try_drain_deferred_vm_refunds_nonblocking();
        let next_self = self.try_charge_self_only(pages, true)?;
        self.peak_pages.fetch_max(next_self, Ordering::AcqRel);
        self.wt_mem_pages.fetch_add(pages, Ordering::AcqRel);
        Ok(())
    }

    /// 仅在当前子账本层归还 Checkout 页记账（不递减父 `Session` 账本，供保留工作空间归属转回父级时使用）。
    #[inline]
    pub fn release_wt_self_only(&self, pages: u32) {
        if pages == 0 {
            return;
        }
        let mut actual = 0u32;
        let _ = self
            .wt_mem_pages
            .try_update(Ordering::AcqRel, Ordering::Acquire, |v| {
                actual = v.min(pages);
                Some(v - actual)
            });
        if actual > 0 {
            let _ = self.used_pages.try_update(Ordering::AcqRel, Ordering::Acquire, |v| {
                Some(v.saturating_sub(actual))
            });
        }
    }

    /// 归还 Checkout Memory Tier 页记账（文件删除 / Checkout 销毁 / `trash` GC 回收；严格按实际可扣减量向本层与父层对称归还）。
    #[inline]
    pub fn release_wt(&self, pages: u32) {
        if pages == 0 {
            return;
        }
        let mut actual = 0u32;
        let _ = self
            .wt_mem_pages
            .try_update(Ordering::AcqRel, Ordering::Acquire, |v| {
                actual = v.min(pages);
                Some(v - actual)
            });
        if actual > 0 {
            let _ = self.used_pages.try_update(Ordering::AcqRel, Ordering::Acquire, |v| {
                Some(v.saturating_sub(actual))
            });
            if let Some(ref parent) = self.parent {
                parent.release_wt(actual);
            }
        }
    }
}

impl Drop for SandboxMemAccount {
    fn drop(&mut self) {
        Self::drain_deferred_vm_refunds();
        let old = ACCOUNT_REGISTRY.lock().unregister(self.account_id);
        drop(old);
        if self.quota_pages.load(Ordering::Acquire) != MEM_QUOTA_UNLIMITED {
            ACTIVE_QUOTA_SANDBOXES.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// 12-bit PCID 分配器（`0` 保留给内核线程，`1..=4095` 分配给用户进程）。
struct PcidAllocator {
    bitmap: [u64; 64],
    cursor: u16,
}

impl PcidAllocator {
    const fn new() -> Self {
        let mut bitmap = [0u64; 64];
        bitmap[0] = 1; // PCID 0 永久保留给内核 PML4
        Self { bitmap, cursor: 1 }
    }

    fn alloc(&mut self) -> u16 {
        let max_id = vmm::max_hw_pcid().min(4095);
        if max_id == 0 {
            vmm::invalidate_pcid(0);
            return 0;
        }
        let span = max_id;
        let start = if self.cursor == 0 || self.cursor > max_id {
            1
        } else {
            self.cursor
        };
        for offset in 0u16..span {
            let cand = 1 + ((start - 1 + offset) % span);
            let word = (cand as usize) / 64;
            let bit = (cand as usize) % 64;
            if (self.bitmap[word] & (1u64 << bit)) == 0 {
                self.bitmap[word] |= 1u64 << bit;
                self.cursor = if cand >= max_id { 1 } else { cand + 1 };
                vmm::invalidate_pcid(cand);
                return cand;
            }
        }
        // 极端回退（MAX_TASKS=256 下不会触发）：回退 PCID/ASID 0 并强制刷新
        vmm::invalidate_pcid(0);
        0
    }

    fn free(&mut self, pcid: u16) {
        if pcid == 0 || pcid >= 4096 {
            return;
        }
        vmm::invalidate_pcid(pcid);
        let word = (pcid as usize) / 64;
        let bit = (pcid as usize) % 64;
        self.bitmap[word] &= !(1u64 << bit);
    }
}

static PCID_ALLOC: IrqSpinLock<PcidAllocator> = IrqSpinLock::new(PcidAllocator::new());

/// 2 MiB -> 512×4 KiB 共享模板 CoW 在线裂变错误分类。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SplitCow2mError {
    Retry,
    QuotaExceeded(&'static str),
    Oom(&'static str),
    Denied(&'static str),
}

/// 用户态 `#PF` 处理结果分类。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserPfOutcome {
    /// 按需调页分配并映射了零页。
    DemandPaged,
    /// Copy-on-Write 写时复制（就地晋升、2M->4K 在线裂变或拷贝新帧）成功。
    CowResolved,
    /// 文件映射（`FileShared`/`FilePrivate`）缺页需在释放 `AddressSpace` 锁并开中断 (`IF=1`) 后执行休眠调入。
    NeedFilePageIn { page_va: u64, is_write: bool },
    /// 触及沙箱硬内存配额墙（需写入 `MEM_QUOTA` 审计记录并精准熔断越界子沙箱，不牵连兄弟进程）。
    QuotaExceeded(&'static str),
    /// 多核并发锁竞争（VMM/Buddy/AddressSpace 瞬态被他核持有）：调用方应轮询 TLB Shootdown 后重试。
    Retry,
    /// 非法用户态内存访问（需终止当前进程 `-11` `SIGSEGV`，绝不停机内核）。
    Denied(&'static str),
}

/// 休眠态文件映射调页错误分类（区分硬配额越界 `-12` 与非法/I/O 错误 `-11`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilePfError {
    QuotaExceeded(&'static str),
    Denied(&'static str),
}

/// `uaccess` 逐页地址解析结果（支持按需文件映射在锁外开中断调入后重试）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UaccessResolve {
    Ready(PhysAddr),
    NeedFilePageIn(u64),
}

/// 单个文件映射 VMA 的后端元数据（绑定规范化宿主路径、`Ext4Fs`、块设备、Inode、文件偏移、权限属性与已钉扎页缓存块映射）。
#[derive(Clone)]
pub struct FileVmaMeta {
    pub start: u64,
    pub abs_path: Arc<str>,
    pub ext4: Arc<crate::fs::ext4::Ext4Fs>,
    pub dev_id: u32,
    pub dev: Arc<dyn crate::drivers::block::BlockDevice>,
    pub ino: u32,
    pub file_offset: u64,
    pub shared: bool,
    pub writable: bool,
    pub executable: bool,
    /// 记录当前已建立 PTE 并钉扎 `PageCache.mmap_pinned` 的 `page_va -> phys_blk`。
    pub pinned_blocks: BTreeMap<u64, u64>,
}

/// 共享不可变 ELF 只读页的逻辑配额租约：
/// 跨 `fork()` 经 `Arc` 共享，仅在最后一个引用地址空间销毁时向原 `SandboxMemAccount` 对称归还逻辑 VM 计费，
/// 确保 `elf_cache=on` 与 `elf_cache=off` 拥有 100% 一致的配额拒绝点与零漂移退费语义。
struct SharedElfChargeLease {
    account: Arc<SandboxMemAccount>,
    pages: AtomicU32,
}

impl SharedElfChargeLease {
    fn new(account: Arc<SandboxMemAccount>, initial_pages: u32) -> Self {
        Self {
            account,
            pages: AtomicU32::new(initial_pages),
        }
    }

    #[inline]
    fn pages(&self) -> u32 {
        self.pages.load(Ordering::Acquire)
    }

    #[inline]
    fn add_page(&self) {
        self.pages.fetch_add(1, Ordering::AcqRel);
    }

    #[inline]
    fn take_pages(&self) -> u32 {
        self.pages.swap(0, Ordering::AcqRel)
    }
}

impl Drop for SharedElfChargeLease {
    fn drop(&mut self) {
        let p = self.pages.swap(0, Ordering::AcqRel);
        if p > 0 {
            self.account.release_vm(p);
        }
    }
}

/// Charge the complete snapshot before reading the file or replacing a MAP_FIXED range.
/// Frames stay private until installed, so file I/O needs no address-space lock.
pub struct PrivateFilePages {
    account: Arc<SandboxMemAccount>,
    frames: Vec<PhysAddr>,
}

impl PrivateFilePages {
    pub fn new(account: Arc<SandboxMemAccount>, len: u64, sensitive: bool) -> Result<Self, VmmError> {
        if len == 0 || len > MAX_FILE_MMAP_BYTES {
            return Err(VmmError::InvalidFlags);
        }
        let pages = len.div_ceil(PAGE_SIZE_4K) as u32;
        let mut frames = Vec::new();
        frames.try_reserve_exact(pages as usize).map_err(|_| VmmError::OutOfMemory)?;
        account.try_charge_vm_blocking(pages).map_err(|_| VmmError::OutOfMemory)?;
        let mut snapshot = Self { account, frames };
        for i in 0..pages {
            let Some(frame) = buddy::alloc_user_frame_for_account(
                KERNEL_BUDDY_HEADROOM_FRAMES,
                sensitive,
                snapshot.account.id(),
            ) else {
                snapshot.account.release_vm(pages - i);
                return Err(VmmError::OutOfMemory);
            };
            snapshot.frames.push(frame);
        }
        Ok(snapshot)
    }

    pub fn page_mut(&mut self, index: usize) -> &mut [u8] {
        // SAFETY: each frame is uniquely owned and has no user mapping yet.
        unsafe {
            core::slice::from_raw_parts_mut(self.frames[index].as_mut_ptr(), PAGE_SIZE_4K as usize)
        }
    }
}

impl Drop for PrivateFilePages {
    fn drop(&mut self) {
        let unused = self.frames.len() as u32;
        for frame in self.frames.drain(..) {
            buddy::free_frame(frame);
        }
        self.account.release_vm(unused);
    }
}

/// 单进程隔离用户地址空间（独占用户半区 PML4 + PCID + 进程私有 VMA 表 + 统一沙箱内存配额账本）。
pub struct AddressSpace {
    pml4_phys: PhysAddr,
    pcid: u16,
    vmas: VmaMap,
    file_mappings: BTreeMap<u64, FileVmaMeta>,
    next_mmap_va: u64,
    brk_base: u64,
    brk_current: u64,
    brk_max: u64,
    resident_pages: usize,
    mem_account: Arc<SandboxMemAccount>,
    charged_vm_pages: u32,
    shared_elf_pages: u32,
    shared_elf_charge: Option<Arc<SharedElfChargeLease>>,
    zero_on_free: bool,
    template_bases: [u64; MAX_USER_TEMPLATE_VMAS],
}

impl AddressSpace {
    /// 创建全新的隔离用户地址空间（强校验硬件 `EFER.NXE` 开启、遵守 Buddy 1 MiB 内核余量、克隆高半核 `256..512`、分配 PCID）。
    #[allow(dead_code)]
    pub fn new_user() -> Result<Self, VmmError> {
        Self::new_user_with_account(Arc::new(SandboxMemAccount::new_unlimited()), false)
    }

    pub fn new_user_with_account(
        mem_account: Arc<SandboxMemAccount>,
        zero_on_free: bool,
    ) -> Result<Self, VmmError> {
        // Fail-closed：若硬件不支持或未激活 NX，禁止创建 Ring 3 进程（无法保证 W^X 硬件不可执行边界）
        if !cpu::nxe_enabled() {
            return Err(VmmError::PermissionDenied);
        }
        let pml4_phys = buddy::alloc_user_frame_zeroed(KERNEL_BUDDY_HEADROOM_FRAMES)
            .ok_or(VmmError::OutOfMemory)?;
        vmm::clone_higher_half_into(pml4_phys);
        let pcid = PCID_ALLOC.lock().alloc();
        SandboxMemAccount::register(&mem_account);
        Ok(Self {
            pml4_phys,
            pcid,
            vmas: VmaMap::new(),
            file_mappings: BTreeMap::new(),
            next_mmap_va: USER_MMAP_BASE,
            brk_base: 0,
            brk_current: 0,
            brk_max: USER_MMAP_BASE,
            resident_pages: 0,
            mem_account,
            charged_vm_pages: 0,
            shared_elf_pages: 0,
            shared_elf_charge: None,
            zero_on_free,
            template_bases: [0; MAX_USER_TEMPLATE_VMAS],
        })
    }

    #[inline]
    pub fn mem_account(&self) -> Arc<SandboxMemAccount> {
        Arc::clone(&self.mem_account)
    }

    /// 初始化用户态 `brk` 堆边界（由 ELF 加载器在映射完全部 `PT_LOAD` 与可选 `AT_PHDR` 段后调用）。
    pub fn init_brk(&mut self, base: u64, max: u64) {
        const MAX_USER_BRK_BYTES: u64 = 32 * 1024 * 1024;
        let aligned = align_up(base, PAGE_SIZE_4K);
        self.brk_base = aligned;
        self.brk_current = aligned;
        self.brk_max = max.min(aligned.saturating_add(MAX_USER_BRK_BYTES)).max(aligned);
    }

    #[inline]
    #[allow(dead_code)]
    pub fn brk_current(&self) -> u64 {
        self.brk_current
    }

    /// 在 `ToolCall` 子域入域时将本地址空间原子切换至域专属子账本：
    /// 持 `VMM_LOCK` 精确扫描用户半区 `pml4[0..256]` 中归属旧账本的独占 4K 私有帧（叠加已钉扎文件映射页），
    /// 先向新账本原子扣费（若旧账本即新账本的父 `Session`，仅对子账本平移记账免除瞬时双倍余量），
    /// 扣费成功后再将上述独占帧的 Buddy `PageMeta.account_id` 原地重标为 `new_account.id()` 并对称退还旧账本，
    /// 精确同步 `charged_vm_pages` 并启用 `zero_on_free`。
    pub fn adopt_mem_account(&mut self, new_account: Arc<SandboxMemAccount>) -> Result<(), VmmError> {
        if Arc::ptr_eq(&self.mem_account, &new_account) {
            self.enable_zero_on_free();
            return Ok(());
        }
        // 单调不放宽硬不变量：若旧账本已有有效配额上限，新账本有效配额上限必须存在且 <= 旧有效配额上限
        if let Some(old_q) = self.mem_account.effective_quota_pages() {
            match new_account.effective_quota_pages() {
                Some(new_q) if new_q <= old_q => {}
                _ => return Err(VmmError::PermissionDenied),
            }
        }
        SandboxMemAccount::register(&new_account);
        let pinned_file_pages_usize: usize = self
            .file_mappings
            .values()
            .map(|m| m.pinned_blocks.len())
            .sum();
        let pinned_file_pages =
            u32::try_from(pinned_file_pages_usize).map_err(|_| VmmError::OutOfMemory)?;
        let old_id = self.mem_account.id();
        let new_id = new_account.id();
        let old_is_parent = new_account
            .parent()
            .is_some_and(|p| Arc::ptr_eq(p, &self.mem_account));

        let exclusive_shared_elf = match self.shared_elf_charge {
            Some(ref lease)
                if Arc::strong_count(lease) == 1
                    && Arc::ptr_eq(&lease.account, &self.mem_account) =>
            {
                lease.pages()
            }
            _ => 0,
        };
        let extra_fixed_pages = pinned_file_pages
            .checked_add(exclusive_shared_elf)
            .ok_or(VmmError::OutOfMemory)?;

        let exclusive_pages = vmm::transfer_exclusive_account_pages(
            self.pml4_phys,
            old_id,
            new_id,
            |excl| {
                let total = excl.checked_add(extra_fixed_pages).ok_or(())?;
                if total == 0 {
                    return Ok(());
                }
                if old_is_parent {
                    new_account.try_charge_vm_self_only(total)
                } else {
                    new_account.try_charge_vm(total)
                }
            },
        )
        .map_err(|_| VmmError::OutOfMemory)?;

        let total_transferred = exclusive_pages.saturating_add(extra_fixed_pages);
        if !old_is_parent && total_transferred > 0 {
            self.mem_account.release_vm(total_transferred);
        }
        if exclusive_shared_elf > 0 {
            if let Some(lease) = self.shared_elf_charge.take() {
                let _ = lease.take_pages();
            }
            self.shared_elf_charge = Some(Arc::new(SharedElfChargeLease::new(
                Arc::clone(&new_account),
                exclusive_shared_elf,
            )));
        }
        self.mem_account = new_account;
        self.charged_vm_pages = total_transferred;
        self.enable_zero_on_free();
        Ok(())
    }

    /// 向已分配的私有匿名 VMA 单页填入数据并按目标权限（只读或读写 + NX）建立 4K 映射，1:1 计入 `mem_account`。
    pub fn populate_private_page(
        &mut self,
        page_va: u64,
        data: &[u8],
        writable: bool,
    ) -> Result<(), VmmError> {
        if (page_va & (PAGE_SIZE_4K - 1)) != 0 || data.len() > PAGE_SIZE_4K as usize {
            return Err(VmmError::InvalidFlags);
        }
        if self.resident_pages >= MAX_USER_RESIDENT_PAGES {
            return Err(VmmError::OutOfMemory);
        }
        if self.mem_account.try_charge_vm_blocking(1).is_err() {
            return Err(VmmError::OutOfMemory);
        }
        let Some(frame_pa) = buddy::alloc_user_frame_for_account(
            KERNEL_BUDDY_HEADROOM_FRAMES,
            self.zero_on_free,
            self.mem_account.id(),
        ) else {
            self.mem_account.release_vm(1);
            return Err(VmmError::OutOfMemory);
        };
        if !data.is_empty() {
            unsafe {
                core::ptr::copy_nonoverlapping(
                    data.as_ptr(),
                    frame_pa.as_mut_ptr::<u8>(),
                    data.len(),
                );
            }
        }
        let mut pflags = PageFlags::PRESENT | PageFlags::USER | PageFlags::NO_EXECUTE;
        if writable {
            pflags |= PageFlags::WRITABLE;
        }
        if let Err(e) = vmm::map_4k_in(self.pml4_phys, VirtAddr::new(page_va), frame_pa, pflags) {
            buddy::free_frame(frame_pa);
            self.mem_account.release_vm(1);
            return Err(e);
        }
        self.resident_pages += 1;
        self.charged_vm_pages = self.charged_vm_pages.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn matches_template_bases(bases: &[u64; MAX_USER_TEMPLATE_VMAS], pa: PhysAddr) -> bool {
        let addr = pa.as_u64();
        let mut i = 0;
        while i < MAX_USER_TEMPLATE_VMAS {
            let b = bases[i];
            if b != 0 && addr >= b && addr < b + PAGE_SIZE_2M {
                return true;
            }
            i += 1;
        }
        false
    }

    #[inline]
    fn is_template_backing_frame(&self, pa: PhysAddr) -> bool {
        is_shared_template_2m_frame(pa) || Self::matches_template_bases(&self.template_bases, pa)
    }

    /// 启用敏感页帧 Zero-on-Free 策略（幂等早退），并仅沿 `PRESENT=1` 页表子树回溯标记全部用户私有/CoW 4K 叶帧
    ///（覆盖 `refcount >= 2` 的 `fork()` CoW 共享敏感页与预映射只读 `/wt` `MAP_PRIVATE` 快照页，精确跳过共享模板帧与 `PageCache` 帧）。
    pub fn enable_zero_on_free(&mut self) {
        if self.zero_on_free {
            return;
        }
        self.zero_on_free = true;
        let tpl_bases = self.template_bases;
        for &area in self.vmas.iter() {
            if matches!(area.kind, VmaKind::FileShared | VmaKind::Guard) {
                continue;
            }
            if !area.flags.contains(VmaFlags::USER) {
                continue;
            }
            let is_wt_priv = area.name == "user.mmap.wt.priv";
            if !area.flags.contains(VmaFlags::WRITE) && !is_wt_priv {
                continue;
            }
            let tpl_vma = is_template_vma(&area);
            let file_priv_meta = if area.kind == VmaKind::FilePrivate {
                let Some(meta) = self.file_mappings.get(&area.start) else {
                    continue;
                };
                Some(meta)
            } else {
                None
            };
            vmm::mark_user_private_pages_zero_on_free(
                self.pml4_phys,
                area.start,
                area.end,
                |va, pa| {
                    if tpl_vma
                        && (is_shared_template_2m_frame(pa)
                            || Self::matches_template_bases(&tpl_bases, pa))
                    {
                        return false;
                    }
                    if let Some(meta) = file_priv_meta
                        && meta.pinned_blocks.contains_key(&va)
                    {
                        return false;
                    }
                    true
                },
            );
        }
    }

    #[inline]
    #[allow(dead_code)]
    pub fn zero_on_free_enabled(&self) -> bool {
        self.zero_on_free
    }

    pub(crate) fn user_vmas(&self) -> impl Iterator<Item = &VmaArea> {
        self.vmas.iter().filter(|v| v.flags.contains(VmaFlags::USER))
    }

    #[inline]
    pub const fn resident_pages(&self) -> usize {
        self.resident_pages
    }

    #[inline]
    pub const fn pml4_phys(&self) -> PhysAddr {
        self.pml4_phys
    }

    #[inline]
    pub const fn pcid(&self) -> u16 {
        self.pcid
    }

    /// 注册一个用户 VMA 区间（严格要求位于 `[USER_MIN_ADDR, USER_LIMIT)` 且未超出每进程 VMA 配额）。
    pub fn insert_vma(&mut self, area: VmaArea) -> Result<(), VmaError> {
        if area.start < USER_MIN_ADDR || area.end > USER_LIMIT {
            return Err(VmaError::InvalidRange);
        }
        if self.vmas.len() >= MAX_USER_VMAS {
            return Err(VmaError::QuotaExceeded);
        }
        self.vmas.insert(area)
    }

    /// 查找包含用户虚拟地址 `va` 的 VMA。
    #[inline]
    pub fn find_vma(&self, va: u64) -> Option<VmaArea> {
        self.vmas.find(va)
    }

    /// 检查给定半开区间 `[start, end)` 是否与本地址空间已有 VMA 重叠。
    #[inline]
    pub fn has_vma_overlap(&self, start: u64, end: u64) -> bool {
        self.vmas.has_overlap(start, end)
    }

    /// 在本地址空间用户半区映射单个 4 KiB 物理页（并强制计入每进程常驻页配额）。
    pub fn map_user_page(
        &mut self,
        va: VirtAddr,
        pa: PhysAddr,
        flags: PageFlags,
    ) -> Result<(), VmmError> {
        if va.as_u64() < USER_MIN_ADDR || va.as_u64() >= USER_LIMIT {
            return Err(VmmError::PermissionDenied);
        }
        if !flags.contains(PageFlags::USER) || flags.contains(PageFlags::GLOBAL) {
            return Err(VmmError::InvalidFlags);
        }
        if self.resident_pages >= MAX_USER_RESIDENT_PAGES {
            return Err(VmmError::OutOfMemory);
        }
        vmm::map_4k_in(self.pml4_phys, va, pa, flags)?;
        self.resident_pages += 1;
        Ok(())
    }

    /// 记录一页已在 `SandboxMemAccount` 预扣并标记 `PG_VM_QUOTA_CHARGED` 的用户页（供 `elf::load_elf64_into` 有限配额路径使用）。
    #[inline]
    pub fn record_charged_vm_page(&mut self) {
        self.charged_vm_pages = self.charged_vm_pages.saturating_add(1);
    }

    /// 记录一页来自 `mm::elf_cache` 的不可变共享只读 ELF 页；若已扣逻辑配额则绑定至 `SharedElfChargeLease`。
    #[inline]
    pub fn record_shared_elf_page(&mut self, charged_quota: bool) {
        self.shared_elf_pages = self.shared_elf_pages.saturating_add(1);
        if charged_quota {
            self.charged_vm_pages = self.charged_vm_pages.saturating_add(1);
            if let Some(ref lease) = self.shared_elf_charge {
                lease.add_page();
            } else {
                self.shared_elf_charge = Some(Arc::new(SharedElfChargeLease::new(
                    Arc::clone(&self.mem_account),
                    1,
                )));
            }
        }
    }

    /// 返回当前地址空间映射的不可变 ELF 只读共享页数。
    #[inline]
    #[allow(dead_code)]
    pub const fn shared_elf_pages(&self) -> u32 {
        self.shared_elf_pages
    }

    /// 为 `SYS_MMAP_ANON` 注册按需调页匿名用户 VMA（懒分配物理页，首次访问触发 `#PF`）。
    pub fn alloc_anon_vma(
        &mut self,
        len: u64,
        prot_flags: VmaFlags,
        name: &'static str,
    ) -> Result<u64, VmmError> {
        const MAX_ANON_MMAP_BYTES: u64 = (MAX_USER_RESIDENT_PAGES as u64) * PAGE_SIZE_4K;
        if len == 0 || len > MAX_ANON_MMAP_BYTES {
            return Err(VmmError::InvalidFlags);
        }
        if prot_flags == VmaFlags::EMPTY {
            return Err(VmmError::InvalidFlags);
        }
        // 强制 W^X：严禁匿名映射同时具备 WRITE 与 EXEC
        if prot_flags.contains(VmaFlags::WRITE | VmaFlags::EXEC) {
            return Err(VmmError::PermissionDenied);
        }
        if self.vmas.len() >= MAX_USER_VMAS {
            return Err(VmmError::OutOfMemory);
        }
        // 若沙箱或其父 Session 账本已触及硬内存配额上限，直接拒绝新匿名映射并返回 OutOfMemory (ENOMEM)
        if self.mem_account.is_at_or_over_quota_blocking() {
            self.mem_account.record_quota_hit();
            return Err(VmmError::OutOfMemory);
        }
        let aligned_len = align_up(len, PAGE_SIZE_4K);
        if aligned_len < len {
            return Err(VmmError::NoVirtualSpace);
        }

        let mut cand = self.next_mmap_va.max(USER_MMAP_BASE);
        let mut wrapped = false;
        loop {
            let Some(end) = cand.checked_add(aligned_len) else {
                if wrapped {
                    return Err(VmmError::NoVirtualSpace);
                }
                cand = USER_MMAP_BASE;
                wrapped = true;
                continue;
            };
            if end > USER_MMAP_LIMIT {
                if wrapped {
                    return Err(VmmError::NoVirtualSpace);
                }
                cand = USER_MMAP_BASE;
                wrapped = true;
                continue;
            }
            if !self.vmas.has_overlap(cand, end) {
                let flags = prot_flags | VmaFlags::READ | VmaFlags::USER | VmaFlags::DEMAND;
                self.vmas
                    .insert(VmaArea {
                        start: cand,
                        end,
                        kind: VmaKind::Anonymous,
                        flags,
                        name,
                    })
                    .map_err(|_| VmmError::NoVirtualSpace)?;
                // 保留 1 页虚拟间隙便于越界检测
                self.next_mmap_va = end.saturating_add(PAGE_SIZE_4K);
                return Ok(cand);
            }
            cand = end.saturating_add(PAGE_SIZE_4K);
        }
    }

    /// 为 `SYS_MMAP_FILE` 注册统一页缓存文件映射 VMA（`FileShared` 或 `FilePrivate`，懒调入）。
    #[allow(clippy::too_many_arguments)]
    #[cfg_attr(not(feature = "qemu-test"), allow(dead_code))]
    pub fn alloc_file_vma(
        &mut self,
        abs_path: &str,
        ext4: Arc<crate::fs::ext4::Ext4Fs>,
        dev_id: u32,
        dev: Arc<dyn crate::drivers::block::BlockDevice>,
        ino: u32,
        file_offset: u64,
        len: u64,
        file_size: u64,
        prot_flags: VmaFlags,
        shared: bool,
    ) -> Result<u64, VmmError> {
        self.alloc_file_vma_inner(
            abs_path,
            ext4,
            dev_id,
            dev,
            ino,
            file_offset,
            len,
            file_size,
            prot_flags,
            shared,
            false,
        )
    }

    /// 供已通过 `Ext4Fs::open_and_pin_mmap_info` 在 `Ext4Fs::inner` 临界区内原子完成 `inc_mmap_inode` 钉扎的调用方
    /// 注册文件映射 VMA：成功则由 `FileVmaMeta` 接管钉扎所有权；任何前置/配额/虚拟空间错误均精确回滚一次 `dec_mmap_inode`。
    #[allow(clippy::too_many_arguments)]
    pub fn alloc_file_vma_prepinned(
        &mut self,
        abs_path: &str,
        ext4: Arc<crate::fs::ext4::Ext4Fs>,
        dev_id: u32,
        dev: Arc<dyn crate::drivers::block::BlockDevice>,
        ino: u32,
        file_offset: u64,
        len: u64,
        file_size: u64,
        prot_flags: VmaFlags,
        shared: bool,
    ) -> Result<u64, VmmError> {
        let shared_write = shared && prot_flags.contains(VmaFlags::WRITE);
        let executable = prot_flags.contains(VmaFlags::EXEC);
        let rollback_ext4 = Arc::clone(&ext4);
        let res = self.alloc_file_vma_inner(
            abs_path,
            ext4,
            dev_id,
            dev,
            ino,
            file_offset,
            len,
            file_size,
            prot_flags,
            shared,
            true,
        );
        if res.is_err() {
            rollback_ext4.dec_mmap_inode(ino, shared_write, executable);
        }
        res
    }

    #[allow(clippy::too_many_arguments)]
    fn alloc_file_vma_inner(
        &mut self,
        abs_path: &str,
        ext4: Arc<crate::fs::ext4::Ext4Fs>,
        dev_id: u32,
        dev: Arc<dyn crate::drivers::block::BlockDevice>,
        ino: u32,
        file_offset: u64,
        len: u64,
        file_size: u64,
        prot_flags: VmaFlags,
        shared: bool,
        inode_already_pinned: bool,
    ) -> Result<u64, VmmError> {
        if len == 0 || len > MAX_FILE_MMAP_BYTES || file_size == 0 {
            return Err(VmmError::InvalidFlags);
        }
        if !file_offset.is_multiple_of(PAGE_SIZE_4K) {
            return Err(VmmError::UnalignedAddress);
        }
        let max_file_end = align_up(file_size, PAGE_SIZE_4K);
        let Some(req_file_end) = file_offset.checked_add(len) else {
            return Err(VmmError::InvalidFlags);
        };
        if req_file_end > max_file_end {
            return Err(VmmError::InvalidFlags);
        }
        if prot_flags == VmaFlags::EMPTY {
            return Err(VmmError::InvalidFlags);
        }
        if prot_flags.contains(VmaFlags::WRITE | VmaFlags::EXEC) {
            return Err(VmmError::PermissionDenied);
        }
        if self.vmas.len() >= MAX_USER_VMAS {
            return Err(VmmError::OutOfMemory);
        }
        if self.mem_account.is_at_or_over_quota_blocking() {
            self.mem_account.record_quota_hit();
            return Err(VmmError::OutOfMemory);
        }

        let aligned_len = align_up(len, PAGE_SIZE_4K);
        if aligned_len < len {
            return Err(VmmError::NoVirtualSpace);
        }

        let mut cand = self.next_mmap_va.max(USER_MMAP_BASE);
        let mut wrapped = false;
        loop {
            let Some(end) = cand.checked_add(aligned_len) else {
                if wrapped {
                    return Err(VmmError::NoVirtualSpace);
                }
                cand = USER_MMAP_BASE;
                wrapped = true;
                continue;
            };
            if end > USER_MMAP_LIMIT {
                if wrapped {
                    return Err(VmmError::NoVirtualSpace);
                }
                cand = USER_MMAP_BASE;
                wrapped = true;
                continue;
            }
            if !self.vmas.has_overlap(cand, end) {
                let writable = prot_flags.contains(VmaFlags::WRITE);
                let executable = prot_flags.contains(VmaFlags::EXEC);
                let mut flags = prot_flags | VmaFlags::READ | VmaFlags::USER | VmaFlags::DEMAND;
                if !shared && writable {
                    flags |= VmaFlags::COW;
                }
                let (kind, name) = if shared {
                    (VmaKind::FileShared, "user.mmap.shared")
                } else {
                    (VmaKind::FilePrivate, "user.mmap.private")
                };
                if !inode_already_pinned {
                    // 严格在插入 VMA/file_mappings 之前完成 Fail-Closed Inode 跟踪与双 VMA W^X 反别名检查
                    ext4.inc_mmap_inode(ino, shared && writable, executable)
                        .map_err(|e| match e {
                            crate::fs::vfs::VfsError::PermissionDenied => {
                                VmmError::PermissionDenied
                            }
                            _ => VmmError::OutOfMemory,
                        })?;
                }
                if self
                    .vmas
                    .insert(VmaArea {
                        start: cand,
                        end,
                        kind,
                        flags,
                        name,
                    })
                    .is_err()
                {
                    if !inode_already_pinned {
                        ext4.dec_mmap_inode(ino, shared && writable, executable);
                    }
                    return Err(VmmError::NoVirtualSpace);
                }
                self.file_mappings.insert(
                    cand,
                    FileVmaMeta {
                        start: cand,
                        abs_path: Arc::from(abs_path),
                        ext4,
                        dev_id,
                        dev,
                        ino,
                        file_offset,
                        shared,
                        writable,
                        executable,
                        pinned_blocks: BTreeMap::new(),
                    },
                );
                self.next_mmap_va = end.saturating_add(PAGE_SIZE_4K);
                return Ok(cand);
            }
            cand = end.saturating_add(PAGE_SIZE_4K);
        }
    }

    /// 供 `SYS_MUNMAP` 精确解除完整用户 `Anonymous` / `FileShared` / `FilePrivate` VMA 映射，
    /// 执行跨核 TLB Shootdown、更新 `PageCache` 脏页与 `mmap_pinned`、归还 VM 配额并解除 `Ext4Fs` Inode 钉扎。
    pub fn munmap_range(&mut self, addr: u64, len: u64) -> Result<(), VmmError> {
        if len == 0 || !addr.is_multiple_of(PAGE_SIZE_4K) {
            return Err(VmmError::InvalidFlags);
        }
        let aligned_len = align_up(len, PAGE_SIZE_4K);
        if aligned_len < len {
            return Err(VmmError::InvalidFlags);
        }
        let Some(end) = addr.checked_add(aligned_len) else {
            return Err(VmmError::InvalidFlags);
        };
        let Some(area) = self.vmas.find(addr) else {
            return Err(VmmError::NotMapped);
        };
        if area.start != addr || area.end != end {
            return Err(VmmError::InvalidFlags);
        }
        if is_template_vma(&area)
            || !matches!(
                area.kind,
                VmaKind::Anonymous | VmaKind::FileShared | VmaKind::FilePrivate
            )
        {
            return Err(VmmError::PermissionDenied);
        }

        let mut file_meta = self.file_mappings.remove(&addr);
        let _ = self.vmas.remove(addr);
        let mut harvested_shared_dirty = false;

        let mut va = addr;
        while va < end {
            let vaddr = VirtAddr::new(va);
            let walk = vmm::walk_va_in(self.pml4_phys, vaddr);
            if walk.mapped {
                let pte_dirty = walk.flags.contains(PageFlags::DIRTY);
                if let Ok(old_pa) = vmm::unmap_4k_in(self.pml4_phys, vaddr) {
                    self.resident_pages = self.resident_pages.saturating_sub(1);
                    if let Some(ref mut meta) = file_meta
                        && let Some(phys_blk) = meta.pinned_blocks.remove(&va)
                    {
                        let shared_dirty = meta.shared && meta.writable && pte_dirty;
                        if shared_dirty {
                            harvested_shared_dirty = true;
                        }
                        crate::fs::page_cache::unpin_mmap_only(
                            meta.dev_id,
                            phys_blk,
                            shared_dirty,
                        );
                        self.mem_account.release_vm(1);
                        self.charged_vm_pages = self.charged_vm_pages.saturating_sub(1);
                    }
                    let (rem_rc, freed_acct) = buddy::dec_page_refcount_and_free_tagged(old_pa);
                    if rem_rc == 0
                        && let Some(acct_id) = freed_acct
                    {
                        if acct_id == self.mem_account.id() {
                            self.mem_account.release_vm(1);
                            self.charged_vm_pages = self.charged_vm_pages.saturating_sub(1);
                        } else {
                            SandboxMemAccount::release_vm_by_id(acct_id, 1);
                        }
                    }
                }
            }
            va += PAGE_SIZE_4K;
        }

        if let Some(meta) = file_meta {
            for (_, phys_blk) in meta.pinned_blocks {
                crate::fs::page_cache::unpin_mmap_only(meta.dev_id, phys_blk, false);
                self.mem_account.release_vm(1);
                self.charged_vm_pages = self.charged_vm_pages.saturating_sub(1);
            }
            if harvested_shared_dirty {
                crate::agent::checkout::note_host_path_change(&meta.abs_path);
            }
            meta.ext4
                .dec_mmap_inode(meta.ino, meta.shared && meta.writable, meta.executable);
        }
        Ok(())
    }

    /// 供 `SYS_MSYNC` 在 `AddressSpace` 锁内校验区间、采集脏 `FileShared` 物理块并清除硬件 PTE `DIRTY` 位；
    /// 返回 `Ok(None)` 表示 `FilePrivate` 无操作，返回 `Ok(Some((dev_id, dev, dirty_blks)))` 供锁外开中断落盘。
    pub fn prepare_msync(
        &mut self,
        addr: u64,
        len: u64,
        is_sync: bool,
    ) -> Result<Option<(u32, Arc<dyn crate::drivers::block::BlockDevice>, Vec<u64>)>, VmmError> {
        if len == 0 || !addr.is_multiple_of(PAGE_SIZE_4K) {
            return Err(VmmError::InvalidFlags);
        }
        let aligned_len = align_up(len, PAGE_SIZE_4K);
        if aligned_len < len {
            return Err(VmmError::InvalidFlags);
        }
        let Some(end) = addr.checked_add(aligned_len) else {
            return Err(VmmError::InvalidFlags);
        };
        let Some(area) = self.vmas.find(addr) else {
            return Err(VmmError::NotMapped);
        };
        if end > area.end {
            return Err(VmmError::NotMapped);
        }
        match area.kind {
            VmaKind::FilePrivate => Ok(None),
            VmaKind::Anonymous if area.name == "user.mmap.wt.priv" => Ok(None),
            VmaKind::FileShared => {
                let Some(meta) = self.file_mappings.get(&area.start) else {
                    return Err(VmmError::NotMapped);
                };
                let mut dirty_blks = Vec::new();
                let mut saw_hw_dirty = false;
                for (&page_va, &phys_blk) in meta.pinned_blocks.range(addr..end) {
                    let hw_dirty = if meta.writable {
                        vmm::test_and_clear_dirty_4k_in(self.pml4_phys, VirtAddr::new(page_va))
                    } else {
                        false
                    };
                    if hw_dirty {
                        saw_hw_dirty = true;
                    }
                    let cache_dirty = crate::fs::page_cache::is_block_dirty(meta.dev_id, phys_blk);
                    let shared_live_peers = is_sync
                        && crate::fs::page_cache::block_mmap_pin_count(meta.dev_id, phys_blk) > 1;
                    if hw_dirty || cache_dirty || shared_live_peers {
                        let _ = crate::fs::page_cache::mark_block_dirty(meta.dev_id, phys_blk);
                        dirty_blks.push(phys_blk);
                    }
                }
                if saw_hw_dirty {
                    crate::agent::checkout::note_host_path_change(&meta.abs_path);
                }
                Ok(Some((meta.dev_id, Arc::clone(&meta.dev), dirty_blks)))
            }
            _ => Err(VmmError::NotMapped),
        }
    }

    /// 将 2 MiB 只读共享模板物理区映射至本地址空间 2 MiB 对齐虚拟地址：
    /// - `as_huge_2m == true`：以单条 2 MiB 只读大页 PDE (`PS=1`) 映射，只读扫描享极低 TLB 缺失，
    ///   写入单页时在线触发 `2M -> 4K` 裂变并仅对被写的 1×4 KiB 页执行 CoW 拷贝（512× 节省）；
    /// - `as_huge_2m == false`：以 512 条 4 KiB 只读 PTE 映射（用于 B2 基准对照）。
    pub fn map_shared_2m_template(
        &mut self,
        base_pa: PhysAddr,
        as_huge_2m: bool,
    ) -> Result<u64, VmmError> {
        if !base_pa.is_aligned(PAGE_SIZE_2M) {
            return Err(VmmError::UnalignedAddress);
        }
        if self.vmas.len() >= MAX_USER_VMAS || self.resident_pages >= MAX_USER_RESIDENT_PAGES {
            return Err(VmmError::OutOfMemory);
        }
        let tpl_count = self
            .vmas
            .iter()
            .filter(|a| is_template_vma(a))
            .count();
        if tpl_count >= MAX_USER_TEMPLATE_VMAS {
            return Err(VmmError::OutOfMemory);
        }
        // 在分配任何页表帧前先校验沙箱及父 Session 硬内存配额，防止满配额沙箱通过模板映射消耗页表帧
        if self.mem_account.is_at_or_over_quota_blocking() {
            self.mem_account.record_quota_hit();
            return Err(VmmError::OutOfMemory);
        }
        let mut cand = align_up(self.next_mmap_va.max(USER_MMAP_BASE), PAGE_SIZE_2M);
        let mut found = None;
        for _ in 0..256 {
            let Some(end) = cand.checked_add(PAGE_SIZE_2M) else {
                break;
            };
            if end > USER_MMAP_LIMIT {
                cand = align_up(USER_MMAP_BASE, PAGE_SIZE_2M);
                continue;
            }
            if !self.vmas.has_overlap(cand, end) {
                found = Some((cand, end));
                break;
            }
            cand = end;
        }
        let (start, end) = found.ok_or(VmmError::NoVirtualSpace)?;
        let vma_flags = VmaFlags::READ | VmaFlags::WRITE | VmaFlags::USER | VmaFlags::COW;
        let ro_page_flags = PageFlags::PRESENT | PageFlags::USER | PageFlags::NO_EXECUTE;

        if as_huge_2m {
            vmm::map_user_2m_in(self.pml4_phys, VirtAddr::new(start), base_pa, ro_page_flags)?;
            buddy::inc_2m_subframes_refcount(base_pa);
        } else {
            for i in 0..512usize {
                let va = VirtAddr::new(start + (i as u64) * PAGE_SIZE_4K);
                let pa = PhysAddr::new(base_pa.as_u64() + (i as u64) * PAGE_SIZE_4K);
                if let Err(e) = vmm::map_4k_in(self.pml4_phys, va, pa, ro_page_flags) {
                    // 真正清零已映射的前 i 条 PTE 并刷新 TLB/PCID（杜绝残留 PRESENT=1 引发共享帧 UAF）
                    for j in 0..i {
                        let undo_va = VirtAddr::new(start + (j as u64) * PAGE_SIZE_4K);
                        let _ = vmm::unmap_4k_in(self.pml4_phys, undo_va);
                    }
                    return Err(e);
                }
            }
            buddy::inc_2m_subframes_refcount(base_pa);
        }

        if self
            .vmas
            .insert(VmaArea {
                start,
                end,
                kind: VmaKind::Anonymous,
                flags: vma_flags,
                name: if as_huge_2m {
                    "user.tpl.2m"
                } else {
                    "user.tpl.4k"
                },
            })
            .is_err()
        {
            if as_huge_2m {
                let _ = vmm::unmap_user_2m_in(self.pml4_phys, VirtAddr::new(start));
            } else {
                for j in 0..512usize {
                    let undo_va = VirtAddr::new(start + (j as u64) * PAGE_SIZE_4K);
                    let _ = vmm::unmap_4k_in(self.pml4_phys, undo_va);
                }
            }
            buddy::dec_2m_subframes_refcount_and_free(base_pa);
            return Err(VmmError::NoVirtualSpace);
        }
        let raw_base = base_pa.as_u64();
        if !self.template_bases.contains(&raw_base)
            && let Some(slot) = self.template_bases.iter_mut().find(|s| **s == 0)
        {
            *slot = raw_base;
        }
        self.next_mmap_va = end.saturating_add(PAGE_SIZE_4K);
        Ok(start)
    }

    /// Copy-on-Write `fork()` 克隆整个用户地址空间：
    /// 1. 分配子地址空间（新 PML4 + 高半核克隆 + 新 PCID + 继承父沙箱硬配额与 Zero-on-Free 策略）；
    /// 2. 标记父子双方全部可写用户 VMA 为 `VmaFlags::COW`，直接迭代 `VmaMap::iter()`（零 `Vec` 快照分配）；
    /// 3. 将父进程用户区所有已映射叶页（含 4K 与 2M 共享模板大页）以只读共享方式克隆至子 PML4 并递增引用计数，
    ///    同步降级父进程可写项为只读并刷新父 TLB。
    pub fn clone_cow(&mut self) -> Result<Self, VmmError> {
        if self.vmas.len() > MAX_USER_VMAS || self.resident_pages > MAX_USER_RESIDENT_PAGES {
            return Err(VmmError::OutOfMemory);
        }
        let total_pinned_usize: usize = self
            .file_mappings
            .values()
            .map(|m| m.pinned_blocks.len())
            .sum();
        let total_pinned =
            u32::try_from(total_pinned_usize).map_err(|_| VmmError::OutOfMemory)?;

        let child_account = if self.mem_account.has_effective_quota() {
            // 已受有限配额（或层级子配额）约束的沙箱 fork() 共享同一配额账本，杜绝借 fork() 倍增绕过硬上限
            Arc::clone(&self.mem_account)
        } else {
            // 无限配额父进程（如协调器）派生独立子沙箱，创建独立账本以便后续单独施加配额
            Arc::new(self.mem_account.fork_inherit())
        };
        let mut child = Self::new_user_with_account(child_account, self.zero_on_free)?;

        // 先收割父进程所有可写 FileShared PTE 的硬件 DIRTY 位到 PageCache，防止子进程克隆清零 DIRTY 后丢失写回
        for meta in self.file_mappings.values() {
            if meta.shared && meta.writable {
                let mut any_dirty = false;
                for (&page_va, &phys_blk) in &meta.pinned_blocks {
                    if vmm::test_and_clear_dirty_4k_in(self.pml4_phys, VirtAddr::new(page_va)) {
                        let _ = crate::fs::page_cache::mark_block_dirty(meta.dev_id, phys_blk);
                        any_dirty = true;
                    }
                }
                if any_dirty {
                    crate::agent::checkout::note_host_path_change(&meta.abs_path);
                }
            }
        }

        // 在克隆页表与文件映射前，先完成子进程 pinned_blocks 1:1 VM 配额预扣与 Ext4Fs Inode 计数递增（任一步失败均完整回滚）
        if total_pinned > 0
            && child
                .mem_account
                .try_charge_vm_blocking(total_pinned)
                .is_err()
        {
            return Err(VmmError::OutOfMemory);
        }

        let mut inced_inodes: Vec<(Arc<crate::fs::ext4::Ext4Fs>, u32, bool, bool)> =
            Vec::with_capacity(self.file_mappings.len());
        for meta in self.file_mappings.values() {
            let sw = meta.shared && meta.writable;
            if meta.ext4.inc_mmap_inode(meta.ino, sw, meta.executable).is_err() {
                for (ext4, ino, prev_sw, prev_exec) in inced_inodes {
                    ext4.dec_mmap_inode(ino, prev_sw, prev_exec);
                }
                if total_pinned > 0 {
                    child.mem_account.release_vm(total_pinned);
                }
                return Err(VmmError::OutOfMemory);
            }
            inced_inodes.push((Arc::clone(&meta.ext4), meta.ino, sw, meta.executable));
        }

        self.vmas.mark_writable_user_cow();
        for &area in self.vmas.iter() {
            if child.vmas.insert(area).is_err() {
                for (ext4, ino, prev_sw, prev_exec) in inced_inodes {
                    ext4.dec_mmap_inode(ino, prev_sw, prev_exec);
                }
                if total_pinned > 0 {
                    child.mem_account.release_vm(total_pinned);
                }
                return Err(VmmError::AlreadyMapped);
            }
        }
        let shared_ranges: Vec<(u64, u64)> = self
            .vmas
            .iter()
            .filter(|a| a.kind == VmaKind::FileShared)
            .map(|a| (a.start, a.end))
            .collect();
        child.next_mmap_va = self.next_mmap_va;
        child.brk_base = self.brk_base;
        child.brk_current = self.brk_current;
        child.brk_max = self.brk_max;
        child.resident_pages = self.resident_pages;
        child.shared_elf_pages = self.shared_elf_pages;
        child.shared_elf_charge = self.shared_elf_charge.clone();
        child.template_bases = self.template_bases;
        if let Err(e) =
            vmm::clone_user_pages_cow_with_shared(self.pml4_phys, child.pml4_phys, &shared_ranges)
        {
            for (ext4, ino, prev_sw, prev_exec) in inced_inodes {
                ext4.dec_mmap_inode(ino, prev_sw, prev_exec);
            }
            if total_pinned > 0 {
                child.mem_account.release_vm(total_pinned);
            }
            return Err(e);
        }
        for (&start, meta) in &self.file_mappings {
            for &phys_blk in meta.pinned_blocks.values() {
                let _ = crate::fs::page_cache::inc_mmap_pin_only(meta.dev_id, phys_blk);
            }
            child.file_mappings.insert(start, meta.clone());
        }
        child.charged_vm_pages = child.charged_vm_pages.saturating_add(total_pinned);
        Ok(child)
    }

    /// 供 `uaccess` 在常规内核上下文调用：校验用户虚拟页权限并解析其物理页帧，
    /// 按需自动触发匿名 Demand Paging 或 CoW 写时复制，返回可直接经 HHDM 读写的物理帧基址。
    pub fn resolve_user_page_for_uaccess(
        &mut self,
        va: u64,
        is_write: bool,
    ) -> Result<PhysAddr, &'static str> {
        match self.resolve_user_page_for_uaccess_or_file(va, is_write)? {
            UaccessResolve::Ready(pa) => Ok(pa),
            UaccessResolve::NeedFilePageIn(_) => {
                Err("file-backed user page requires sleepable page-in")
            }
        }
    }

    /// 支持文件映射（`FileShared`/`FilePrivate`）按需调入的 `uaccess` 单页解析入口：
    /// 若命中未映射文件页，返回 `Ok(UaccessResolve::NeedFilePageIn(page_va))` 提示调用方释放 `AddressSpace` 锁后执行休眠调入。
    pub fn resolve_user_page_for_uaccess_or_file(
        &mut self,
        va: u64,
        is_write: bool,
    ) -> Result<UaccessResolve, &'static str> {
        if !(USER_MIN_ADDR..USER_LIMIT).contains(&va) {
            return Err("user address out of bounds");
        }
        let area = self.vmas.find(va).ok_or("unmapped user VMA")?;
        if !area.flags.contains(VmaFlags::USER | VmaFlags::READ) {
            return Err("user VMA not readable");
        }
        if is_write && !area.flags.contains(VmaFlags::WRITE) {
            return Err("user VMA not writable");
        }

        let page_va = VirtAddr::new(va).align_down(PAGE_SIZE_4K);
        let walk = vmm::walk_va_in(self.pml4_phys, page_va);

        if !walk.mapped {
            if !area.flags.contains(VmaFlags::DEMAND) {
                return Err("user page not present and not demand-paged");
            }
            if matches!(area.kind, VmaKind::FileShared | VmaKind::FilePrivate) {
                return Ok(UaccessResolve::NeedFilePageIn(page_va.as_u64()));
            }
            if self.resident_pages >= MAX_USER_RESIDENT_PAGES {
                return Err("user resident page quota exceeded on uaccess");
            }
            if self.mem_account.try_charge_vm_blocking(1).is_err() {
                return Err("sandbox mem_quota_pages exceeded on uaccess");
            }
            let frame_pa = buddy::alloc_user_frame_for_account(
                KERNEL_BUDDY_HEADROOM_FRAMES,
                self.zero_on_free,
                self.mem_account.id(),
            );
            let Some(frame_pa) = frame_pa else {
                self.mem_account.release_vm(1);
                return Err("OOM/headroom on uaccess demand page");
            };
            let page_flags = vma_to_page_flags(area.flags);
            if vmm::map_4k_in(self.pml4_phys, page_va, frame_pa, page_flags).is_err() {
                buddy::free_frame(frame_pa);
                self.mem_account.release_vm(1);
                return Err("failed to map demand page in uaccess");
            }
            self.resident_pages += 1;
            self.charged_vm_pages = self.charged_vm_pages.saturating_add(1);
            crate::arch::idt::inc_demand_fault_count();
            return Ok(UaccessResolve::Ready(frame_pa));
        }

        let template_vma = is_template_vma(&area);
        let mut precharged = false;
        let mut walk = walk;
        if walk.page_size == Some(PageSize::Size2M)
            && walk.flags.contains(PageFlags::USER)
            && is_write
            && !walk.flags.contains(PageFlags::WRITABLE)
            && area.flags.contains(VmaFlags::COW | VmaFlags::WRITE)
        {
            match self.split_cow_2m_with_quota(template_vma, page_va, false) {
                Ok(w2) => {
                    precharged = true;
                    walk = w2;
                }
                Err(SplitCow2mError::QuotaExceeded(msg))
                | Err(SplitCow2mError::Oom(msg))
                | Err(SplitCow2mError::Denied(msg)) => {
                    return Err(msg);
                }
                Err(SplitCow2mError::Retry) => {
                    return Err("uaccess 2M->4K CoW split contended");
                }
            }
        }

        if !matches!(walk.page_size, Some(PageSize::Size4K | PageSize::Size2M))
            || !walk.flags.contains(PageFlags::USER)
        {
            if precharged {
                self.mem_account.release_vm(1);
            }
            return Err("invalid user page mapping");
        }
        let Some(cur_pa) = walk.phys_addr else {
            if precharged {
                self.mem_account.release_vm(1);
            }
            return Err("missing phys_addr");
        };

        if is_write && !walk.flags.contains(PageFlags::WRITABLE) {
            if !area.flags.contains(VmaFlags::COW | VmaFlags::WRITE) {
                if precharged {
                    self.mem_account.release_vm(1);
                }
                return Err("write to read-only user page");
            }
            let new_flags = vma_to_page_flags(area.flags) | PageFlags::WRITABLE;
            let rc = buddy::page_refcount(cur_pa);
            if rc == 0 {
                if precharged {
                    self.mem_account.release_vm(1);
                }
                crate::serial_println!(
                    "[MM][ERROR] uaccess CoW on pa={:#018x} (va={:#018x}) observed invalid refcount==0!",
                    cur_pa.as_u64(),
                    page_va.as_u64()
                );
                return Err("corrupt zero refcount on CoW page");
            }
            let is_file_pinned = area.kind == VmaKind::FilePrivate
                && self
                    .file_mappings
                    .get(&area.start)
                    .is_some_and(|m| m.pinned_blocks.contains_key(&page_va.as_u64()));
            if rc == 1 && !is_file_pinned {
                if precharged {
                    self.mem_account.release_vm(1);
                }
                if self.zero_on_free {
                    buddy::mark_zero_on_free(cur_pa);
                }
                vmm::remap_cow_4k_in(self.pml4_phys, page_va, None, new_flags)
                    .map_err(|_| "uaccess CoW promote failed")?;
                inc_cow_fault_count();
                return Ok(UaccessResolve::Ready(cur_pa));
            }
            // FilePrivate 已钉扎页已为 pinned_blocks 支付过 1 页 VM 配额：CoW 替换时无缝将配额所有权转移给新帧 PG_VM_QUOTA_CHARGED，绝不重复扣费
            let first_tpl_privatize = template_vma && self.is_template_backing_frame(cur_pa);
            let need_charge = !precharged && !is_file_pinned;
            if need_charge {
                if first_tpl_privatize && self.resident_pages >= MAX_USER_RESIDENT_PAGES {
                    return Err("user resident page quota exceeded on uaccess CoW");
                }
                if self.mem_account.try_charge_vm_blocking(1).is_err() {
                    return Err("sandbox mem_quota_pages exceeded on uaccess CoW");
                }
            }
            let new_pa = buddy::alloc_user_frame_for_account(
                KERNEL_BUDDY_HEADROOM_FRAMES,
                self.zero_on_free,
                self.mem_account.id(),
            );
            let Some(new_pa) = new_pa else {
                if precharged || need_charge {
                    self.mem_account.release_vm(1);
                }
                return Err("OOM/headroom on uaccess CoW copy");
            };
            unsafe {
                core::ptr::copy_nonoverlapping(
                    cur_pa.as_mut_ptr::<u8>() as *const u8,
                    new_pa.as_mut_ptr::<u8>(),
                    PAGE_SIZE_4K as usize,
                );
            }
            if vmm::remap_cow_4k_in(self.pml4_phys, page_va, Some(new_pa), new_flags).is_err() {
                buddy::free_frame(new_pa);
                if precharged || need_charge {
                    self.mem_account.release_vm(1);
                }
                return Err("uaccess CoW remap failed");
            }
            if first_tpl_privatize {
                self.resident_pages += 1;
            }
            if precharged || need_charge {
                self.charged_vm_pages = self.charged_vm_pages.saturating_add(1);
            }
            if area.kind == VmaKind::FilePrivate
                && let Some(meta) = self.file_mappings.get_mut(&area.start)
                && let Some(phys_blk) = meta.pinned_blocks.remove(&page_va.as_u64())
            {
                crate::fs::page_cache::unpin_mmap_only(meta.dev_id, phys_blk, false);
            }
            let (rem_rc, freed_acct) = buddy::dec_page_refcount_and_free_tagged(cur_pa);
            if rem_rc == 0
                && let Some(acct_id) = freed_acct
            {
                if acct_id == self.mem_account.id() {
                    self.mem_account.release_vm(1);
                    self.charged_vm_pages = self.charged_vm_pages.saturating_sub(1);
                } else {
                    SandboxMemAccount::release_vm_by_id(acct_id, 1);
                }
            }
            inc_cow_fault_count();
            return Ok(UaccessResolve::Ready(new_pa));
        }

        if precharged {
            self.mem_account.release_vm(1);
        }
        // `uaccess` 经 HHDM 直写 `FileShared` 帧不经过用户 PTE，需主动将页缓存块标脏并推进宿主变更栅栏以确保 `msync`/`sync`/`/wt` 一致
        if is_write
            && area.kind == VmaKind::FileShared
            && let Some(meta) = self.file_mappings.get(&area.start)
            && let Some(&phys_blk) = meta.pinned_blocks.get(&page_va.as_u64())
        {
            let _ = crate::fs::page_cache::mark_block_dirty(meta.dev_id, phys_blk);
            crate::agent::checkout::note_host_path_change(&meta.abs_path);
        }
        Ok(UaccessResolve::Ready(cur_pa))
    }

    /// 唯一 2 MiB -> 512×4 KiB 共享模板 CoW 在线裂变入口（供 `#PF` 与 `uaccess` 统一复用）：
    /// 严格先校验常驻页上限并预扣 1 页沙箱 VM 配额，再在线裂变 2 MiB 大页并在任何失败路径原子回滚配额。
    fn split_cow_2m_with_quota(
        &mut self,
        template_vma: bool,
        page_va: VirtAddr,
        nonblocking: bool,
    ) -> Result<vmm::PageWalkResult, SplitCow2mError> {
        if template_vma && self.resident_pages >= MAX_USER_RESIDENT_PAGES {
            return Err(SplitCow2mError::Denied(
                "user resident page quota exceeded on 2M->4K CoW",
            ));
        }
        if nonblocking {
            match self.mem_account.try_charge_vm_from_pf(1) {
                Ok(()) => {}
                Err(PfQuotaChargeError::RetryDeferredDrain) => {
                    return Err(SplitCow2mError::Retry);
                }
                Err(PfQuotaChargeError::QuotaExceeded) => {
                    return Err(SplitCow2mError::QuotaExceeded(
                        "mem_quota_pages exceeded on 2M->4K CoW",
                    ));
                }
            }
        } else if self.mem_account.try_charge_vm_blocking(1).is_err() {
            return Err(SplitCow2mError::QuotaExceeded(
                "sandbox mem_quota_pages exceeded on uaccess 2M->4K CoW",
            ));
        }

        let split_res = if nonblocking {
            vmm::try_split_user_2m_in_from_pf(self.pml4_phys, page_va)
        } else {
            vmm::split_user_2m_in(self.pml4_phys, page_va)
        };
        match split_res {
            Ok(_) => {}
            Err(VmmError::LockContended) => {
                self.mem_account.release_vm(1);
                return Err(SplitCow2mError::Retry);
            }
            Err(VmmError::OutOfMemory) => {
                self.mem_account.release_vm(1);
                return Err(SplitCow2mError::Oom(
                    "OOM allocating PT during 2M->4K CoW split",
                ));
            }
            Err(_) => {
                self.mem_account.release_vm(1);
                return Err(SplitCow2mError::Denied("2M->4K CoW split failed"));
            }
        }

        let walked = if nonblocking {
            vmm::try_walk_va_in(self.pml4_phys, page_va)
        } else {
            Some(vmm::walk_va_in(self.pml4_phys, page_va))
        };
        match walked {
            Some(w2) => Ok(w2),
            None => {
                self.mem_account.release_vm(1);
                Err(SplitCow2mError::Retry)
            }
        }
    }

    /// 供 `#PF` 异常处理程序非阻塞调用：处理用户态 CoW 写缺页与 Demand Paging 缺页。
    ///
    /// 全程仅调用非阻塞 `try_*` 接口，绝不在 Buddy 或 VMM 锁上自旋。
    #[inline(never)]
    pub fn try_handle_user_page_fault(
        &mut self,
        cr2: u64,
        error_code: u64,
    ) -> Result<UserPfOutcome, &'static str> {
        let fault_va = VirtAddr::new(cr2);
        if !fault_va.is_canonical() || !(USER_MIN_ADDR..USER_LIMIT).contains(&cr2) {
            return Ok(UserPfOutcome::Denied("illegal kernel or null VA access from user"));
        }

        let present = (error_code & (1 << 0)) != 0;
        let write = (error_code & (1 << 1)) != 0;
        let reserved = (error_code & (1 << 3)) != 0;
        let insn_fetch = (error_code & (1 << 4)) != 0;

        if reserved {
            return Ok(UserPfOutcome::Denied("reserved PTE bit violation"));
        }

        let Some(area) = self.vmas.find(cr2) else {
            return Ok(UserPfOutcome::Denied("unmapped user address"));
        };

        if !area.flags.contains(VmaFlags::USER | VmaFlags::READ) {
            return Ok(UserPfOutcome::Denied("user access to non-user/guard VMA"));
        }
        if write && !area.flags.contains(VmaFlags::WRITE) {
            return Ok(UserPfOutcome::Denied("write to read-only user VMA"));
        }
        if insn_fetch && !area.flags.contains(VmaFlags::EXEC) {
            return Ok(UserPfOutcome::Denied("instruction fetch on NX user VMA"));
        }

        let page_va = fault_va.align_down(PAGE_SIZE_4K);

        // 1. Copy-on-Write 写缺页（P=1 && W=1 且 VMA 允许 COW | WRITE，支持 2M->4K 在线裂变与 4K CoW）
        if present && write && area.flags.contains(VmaFlags::COW | VmaFlags::WRITE) {
            let Some(mut walk) = vmm::try_walk_va_in(self.pml4_phys, page_va) else {
                return Ok(UserPfOutcome::Retry);
            };
            if !walk.mapped || !walk.flags.contains(PageFlags::USER) {
                return Ok(UserPfOutcome::Denied("unexpected protection fault on mapped page"));
            }
            // A sibling can complete CoW between the hardware fault and this lock.
            if walk.flags.contains(PageFlags::WRITABLE) {
                return Ok(UserPfOutcome::CowResolved);
            }

            let template_vma = is_template_vma(&area);
            let mut precharged = false;

            // 若命中 2 MiB 共享只读模板大页：通过唯一辅助方法执行配额预扣、在线裂变与失败回滚
            if walk.page_size == Some(PageSize::Size2M) {
                match self.split_cow_2m_with_quota(template_vma, page_va, true) {
                    Ok(w2) => {
                        precharged = true;
                        walk = w2;
                    }
                    Err(SplitCow2mError::Retry) => return Ok(UserPfOutcome::Retry),
                    Err(SplitCow2mError::QuotaExceeded(msg)) => {
                        return Ok(UserPfOutcome::QuotaExceeded(msg));
                    }
                    Err(SplitCow2mError::Oom(msg)) => return Err(msg),
                    Err(SplitCow2mError::Denied(msg)) => return Ok(UserPfOutcome::Denied(msg)),
                }
            }

            if walk.page_size != Some(PageSize::Size4K) {
                if precharged {
                    self.mem_account.release_vm(1);
                }
                return Ok(UserPfOutcome::Denied("unexpected non-4K page on CoW #PF"));
            }
            let Some(old_pa) = walk.phys_addr else {
                if precharged {
                    self.mem_account.release_vm(1);
                }
                return Ok(UserPfOutcome::Denied("missing physical address on CoW #PF"));
            };
            let refcount = match buddy::try_page_refcount(old_pa) {
                Ok(rc) => rc,
                Err(()) => {
                    if precharged {
                        self.mem_account.release_vm(1);
                    }
                    return Ok(UserPfOutcome::Retry);
                }
            };
            if refcount == 0 {
                if precharged {
                    self.mem_account.release_vm(1);
                }
                crate::serial_println!(
                    "[MM][ERROR] CoW #PF on pa={:#018x} (va={:#018x}) observed invalid refcount==0!",
                    old_pa.as_u64(),
                    page_va.as_u64()
                );
                return Ok(UserPfOutcome::Denied("corrupt zero refcount on CoW #PF"));
            }

            let new_flags = vma_to_page_flags(area.flags) | PageFlags::WRITABLE;
            let is_file_pinned = area.kind == VmaKind::FilePrivate
                && self
                    .file_mappings
                    .get(&area.start)
                    .is_some_and(|m| m.pinned_blocks.contains_key(&page_va.as_u64()));
            if refcount == 1 && !is_file_pinned {
                if precharged {
                    self.mem_account.release_vm(1);
                }
                // 仅当严格 refcount == 1（唯一独占引用）时就地将 PTE 晋升为可写并 invlpg；敏感沙箱同步补标 PG_ZERO_ON_FREE
                if self.zero_on_free && buddy::try_mark_zero_on_free(old_pa).is_err() {
                    return Ok(UserPfOutcome::Retry);
                }
                match vmm::try_remap_cow_4k_in_from_pf(self.pml4_phys, page_va, None, new_flags) {
                    Ok(_) => {
                        inc_cow_fault_count();
                        return Ok(UserPfOutcome::CowResolved);
                    }
                    Err(VmmError::LockContended) => return Ok(UserPfOutcome::Retry),
                    Err(_) => return Ok(UserPfOutcome::Denied("CoW in-place promote failed")),
                }
            }

            let first_tpl_privatize = template_vma && self.is_template_backing_frame(old_pa);
            let need_charge = !precharged && !is_file_pinned;
            if need_charge {
                if first_tpl_privatize && self.resident_pages >= MAX_USER_RESIDENT_PAGES {
                    return Ok(UserPfOutcome::Denied(
                        "user resident page quota exceeded on CoW #PF",
                    ));
                }
                match self.mem_account.try_charge_vm_from_pf(1) {
                    Ok(()) => {}
                    Err(PfQuotaChargeError::RetryDeferredDrain) => {
                        return Ok(UserPfOutcome::Retry);
                    }
                    Err(PfQuotaChargeError::QuotaExceeded) => {
                        return Ok(UserPfOutcome::QuotaExceeded(
                            "mem_quota_pages exceeded on CoW #PF",
                        ));
                    }
                }
            }

            // 在改写硬件 PTE 之前，统一原子预留所有可能触发的延迟队列槽位（PageCache 解钉 + Buddy 帧引用释放 + 跨账本退费）：
            // 若任一队列已满则不改 PTE、退回预扣并返回 Retry 协助排空，数学上彻底根绝 SMP 争用丢页/丢配额。
            if is_file_pinned && !crate::fs::page_cache::try_reserve_deferred_mmap_unpin() {
                if precharged || need_charge {
                    self.mem_account.release_vm(1);
                }
                return Ok(UserPfOutcome::Retry);
            }
            if !buddy::try_reserve_deferred_ref_release() {
                if is_file_pinned {
                    crate::fs::page_cache::cancel_deferred_mmap_unpin_reservation();
                }
                if precharged || need_charge {
                    self.mem_account.release_vm(1);
                }
                return Ok(UserPfOutcome::Retry);
            }
            if !SandboxMemAccount::try_reserve_deferred_vm_refund() {
                buddy::cancel_deferred_ref_release_reservation();
                if is_file_pinned {
                    crate::fs::page_cache::cancel_deferred_mmap_unpin_reservation();
                }
                if precharged || need_charge {
                    self.mem_account.release_vm(1);
                }
                return Ok(UserPfOutcome::Retry);
            }
            let cancel_all_cow_reservations = |file_pinned: bool| {
                SandboxMemAccount::cancel_deferred_vm_refund_reservation();
                buddy::cancel_deferred_ref_release_reservation();
                if file_pinned {
                    crate::fs::page_cache::cancel_deferred_mmap_unpin_reservation();
                }
            };
            let alloc_res = buddy::try_alloc_user_frame_for_account(
                KERNEL_BUDDY_HEADROOM_FRAMES,
                self.zero_on_free,
                self.mem_account.id(),
            );
            let new_pa = match alloc_res {
                Ok(Some(pa)) => pa,
                Ok(None) => {
                    cancel_all_cow_reservations(is_file_pinned);
                    if precharged || need_charge {
                        self.mem_account.release_vm(1);
                    }
                    return Err("out of memory/headroom during CoW #PF");
                }
                Err(()) => {
                    cancel_all_cow_reservations(is_file_pinned);
                    if precharged || need_charge {
                        self.mem_account.release_vm(1);
                    }
                    return Ok(UserPfOutcome::Retry);
                }
            };
            unsafe {
                core::ptr::copy_nonoverlapping(
                    old_pa.as_mut_ptr::<u8>() as *const u8,
                    new_pa.as_mut_ptr::<u8>(),
                    PAGE_SIZE_4K as usize,
                );
            }
            if let Err(err) =
                vmm::try_remap_cow_4k_in_from_pf(self.pml4_phys, page_va, Some(new_pa), new_flags)
            {
                SandboxMemAccount::cancel_deferred_vm_refund_reservation();
                if is_file_pinned {
                    crate::fs::page_cache::cancel_deferred_mmap_unpin_reservation();
                    if buddy::try_free_frame(new_pa) {
                        buddy::cancel_deferred_ref_release_reservation();
                    } else {
                        buddy::commit_deferred_frame_free_untagged_from_pf(new_pa);
                    }
                } else if buddy::try_free_frame(new_pa) {
                    self.mem_account.release_vm(1);
                    buddy::cancel_deferred_ref_release_reservation();
                } else {
                    buddy::commit_deferred_ref_release_from_pf(new_pa);
                }
                return match err {
                    VmmError::LockContended => Ok(UserPfOutcome::Retry),
                    _ => Ok(UserPfOutcome::Denied("CoW remap failed")),
                };
            }
            if first_tpl_privatize {
                self.resident_pages += 1;
            }
            if precharged || need_charge {
                self.charged_vm_pages = self.charged_vm_pages.saturating_add(1);
            }
            if is_file_pinned
                && let Some(meta) = self.file_mappings.get_mut(&area.start)
                && let Some(phys_blk) = meta.pinned_blocks.remove(&page_va.as_u64())
            {
                crate::fs::page_cache::commit_deferred_mmap_unpin_from_pf(meta.dev_id, phys_blk);
            } else if is_file_pinned {
                crate::fs::page_cache::cancel_deferred_mmap_unpin_reservation();
            }
            match buddy::try_dec_page_refcount_and_free_tagged(old_pa) {
                Ok((0, Some(acct))) => {
                    if acct == self.mem_account.id() {
                        self.mem_account.release_vm(1);
                        self.charged_vm_pages = self.charged_vm_pages.saturating_sub(1);
                        SandboxMemAccount::cancel_deferred_vm_refund_reservation();
                    } else if SandboxMemAccount::try_release_vm_by_id(acct, 1) {
                        SandboxMemAccount::cancel_deferred_vm_refund_reservation();
                    } else {
                        SandboxMemAccount::commit_deferred_vm_refund_from_pf(acct, 1);
                    }
                    buddy::cancel_deferred_ref_release_reservation();
                }
                Ok(_) => {
                    SandboxMemAccount::cancel_deferred_vm_refund_reservation();
                    buddy::cancel_deferred_ref_release_reservation();
                }
                Err(()) => {
                    buddy::commit_deferred_ref_release_from_pf(old_pa);
                    SandboxMemAccount::cancel_deferred_vm_refund_reservation();
                }
            }
            inc_cow_fault_count();
            return Ok(UserPfOutcome::CowResolved);
        }

        // 2. 用户态按需调页（P=0 且 VMA 标记 DEMAND，严格遵守统一沙箱硬配额与 Buddy 内核余量）
        if !present && area.flags.contains(VmaFlags::DEMAND) {
            // Recheck after acquiring the shared address space. A concurrent
            // first touch must not allocate or charge the same VA twice.
            let Some(walk) = vmm::try_walk_va_in(self.pml4_phys, page_va) else {
                return Ok(UserPfOutcome::Retry);
            };
            if walk.mapped && walk.flags.contains(PageFlags::USER) {
                return Ok(UserPfOutcome::DemandPaged);
            }
            if matches!(area.kind, VmaKind::FileShared | VmaKind::FilePrivate) {
                return Ok(UserPfOutcome::NeedFilePageIn {
                    page_va: page_va.as_u64(),
                    is_write: write,
                });
            }
            if self.resident_pages >= MAX_USER_RESIDENT_PAGES {
                return Ok(UserPfOutcome::Denied("user resident page quota exceeded"));
            }
            match self.mem_account.try_charge_vm_from_pf(1) {
                Ok(()) => {}
                Err(PfQuotaChargeError::RetryDeferredDrain) => {
                    return Ok(UserPfOutcome::Retry);
                }
                Err(PfQuotaChargeError::QuotaExceeded) => {
                    return Ok(UserPfOutcome::QuotaExceeded(
                        "mem_quota_pages exceeded on demand #PF",
                    ));
                }
            }
            if !buddy::try_reserve_deferred_ref_release() {
                self.mem_account.release_vm(1);
                return Ok(UserPfOutcome::Retry);
            }
            let alloc_res = buddy::try_alloc_user_frame_for_account(
                KERNEL_BUDDY_HEADROOM_FRAMES,
                self.zero_on_free,
                self.mem_account.id(),
            );
            let frame_pa = match alloc_res {
                Ok(Some(pa)) => pa,
                Ok(None) => {
                    buddy::cancel_deferred_ref_release_reservation();
                    self.mem_account.release_vm(1);
                    return Err("out of memory/headroom during user demand #PF");
                }
                Err(()) => {
                    buddy::cancel_deferred_ref_release_reservation();
                    self.mem_account.release_vm(1);
                    return Ok(UserPfOutcome::Retry);
                }
            };
            let page_flags = vma_to_page_flags(area.flags);
            if let Err(err) =
                vmm::try_map_4k_in_from_pf(self.pml4_phys, page_va, frame_pa, page_flags)
            {
                if buddy::try_free_frame(frame_pa) {
                    self.mem_account.release_vm(1);
                    buddy::cancel_deferred_ref_release_reservation();
                } else {
                    buddy::commit_deferred_ref_release_from_pf(frame_pa);
                }
                return match err {
                    VmmError::LockContended => Ok(UserPfOutcome::Retry),
                    VmmError::OutOfMemory => Err("OOM allocating user page table during demand #PF"),
                    _ => Ok(UserPfOutcome::Denied("user demand map failed")),
                };
            }
            buddy::cancel_deferred_ref_release_reservation();
            self.resident_pages += 1;
            self.charged_vm_pages = self.charged_vm_pages.saturating_add(1);
            return Ok(UserPfOutcome::DemandPaged);
        }

        Ok(UserPfOutcome::Denied("illegal user page fault"))
    }
}

impl Drop for AddressSpace {
    fn drop(&mut self) {
        // 先于 destroy_user_address_space 解钉全部文件映射页缓存条目（保留脏位）、归还 1:1 VM 配额并释放 Ext4Fs 活跃 Inode 钉扎；
        // 物理页帧的 Buddy refcount 递减统一由下方 destroy_user_address_space 遍历叶 PTE 完成，绝不双减。
        let mut pinned_released: u32 = 0;
        for (_, meta) in core::mem::take(&mut self.file_mappings) {
            let mut harvested_shared_dirty = false;
            for (page_va, phys_blk) in meta.pinned_blocks {
                let pte_dirty = if meta.shared && meta.writable {
                    let walk = vmm::walk_va_in(self.pml4_phys, VirtAddr::new(page_va));
                    walk.mapped && walk.flags.contains(PageFlags::DIRTY)
                } else {
                    false
                };
                if pte_dirty {
                    harvested_shared_dirty = true;
                }
                crate::fs::page_cache::unpin_mmap_only(meta.dev_id, phys_blk, pte_dirty);
                pinned_released = pinned_released.saturating_add(1);
            }
            if harvested_shared_dirty {
                crate::agent::checkout::note_host_path_change(&meta.abs_path);
            }
            meta.ext4
                .dec_mmap_inode(meta.ino, meta.shared && meta.writable, meta.executable);
        }
        if pinned_released > 0 {
            self.mem_account.release_vm(pinned_released);
        }
        // 释放本地址空间对不可变 ELF 共享页的逻辑配额租约（若未 fork 共享则立即归还逻辑 VM 计费）
        let _ = self.shared_elf_charge.take();
        // 将 VM 配额释放严格绑定到物理页帧 refcount 真正归零释放之时（杜绝 fork() + 父退出绕过共享配额）
        let freed_charged = vmm::destroy_user_address_space(
            self.pml4_phys,
            self.pcid,
            self.mem_account.id(),
        );
        self.mem_account.release_vm(freed_charged);
        self.charged_vm_pages = 0;
        self.shared_elf_pages = 0;
        PCID_ALLOC.lock().free(self.pcid);
    }
}

/// 休眠态文件映射调页处理（由开中断 `#PF` 与 `uaccess` 共用）：
/// 严格遵循锁序：短锁 `AddressSpace` 快照元数据 -> 释放锁 -> 开中断执行 `Ext4Fs::resolve_mmap_block` 与
/// `page_cache::pin_block_frame` -> 重获 `AddressSpace` 锁并复检完整 VMA/FileVmaMeta 身份、配额与并发竞态后安装 PTE。
pub fn handle_file_page_in(
    as_lock: &IrqSpinLock<AddressSpace>,
    page_va: u64,
    is_write: bool,
) -> Result<(), FilePfError> {
    let page_va = page_va & !(PAGE_SIZE_4K - 1);
    let (
        area,
        abs_path,
        ext4,
        dev_id,
        dev,
        ino,
        file_offset,
        shared,
        writable,
        executable,
        logical_blk,
    ) = {
        let as_guard = as_lock.lock();
        let Some(area) = as_guard.vmas.find(page_va) else {
            return Err(FilePfError::Denied("file VMA disappeared before page-in"));
        };
        if !matches!(area.kind, VmaKind::FileShared | VmaKind::FilePrivate) {
            return Err(FilePfError::Denied("non-file VMA in file page-in"));
        };
        if !area.flags.contains(VmaFlags::USER | VmaFlags::READ) {
            return Err(FilePfError::Denied("file VMA not readable"));
        }
        if is_write && !area.flags.contains(VmaFlags::WRITE) {
            return Err(FilePfError::Denied("write to read-only file VMA"));
        }
        if vmm::walk_va_in(as_guard.pml4_phys, VirtAddr::new(page_va)).mapped {
            return Ok(());
        }
        // 满配额快速拦截：在任何磁盘稀疏块分配或 PageCache 钉扎之前立即止损
        if as_guard.mem_account.is_at_or_over_quota_blocking() {
            as_guard.mem_account.record_quota_hit();
            return Err(FilePfError::QuotaExceeded(
                "mem_quota_pages exceeded on file mmap #PF",
            ));
        }
        let Some(meta) = as_guard.file_mappings.get(&area.start) else {
            return Err(FilePfError::Denied("missing file VMA metadata"));
        };
        let page_idx = (page_va - meta.start) / PAGE_SIZE_4K;
        let logical_blk_u64 = (meta.file_offset / PAGE_SIZE_4K).saturating_add(page_idx);
        let Ok(logical_blk) = u32::try_from(logical_blk_u64) else {
            return Err(FilePfError::Denied("logical block overflow"));
        };
        (
            area,
            Arc::clone(&meta.abs_path),
            Arc::clone(&meta.ext4),
            meta.dev_id,
            Arc::clone(&meta.dev),
            meta.ino,
            meta.file_offset,
            meta.shared,
            meta.writable,
            meta.executable,
            logical_blk,
        )
    };

    let meta_matches = |as_guard: &AddressSpace| -> bool {
        as_guard.vmas.find(page_va) == Some(area)
            && as_guard.file_mappings.get(&area.start).is_some_and(|m| {
                m.dev_id == dev_id
                    && m.ino == ino
                    && m.file_offset == file_offset
                    && m.shared == shared
                    && m.writable == writable
                    && m.executable == executable
                    && m.abs_path.as_ref() == abs_path.as_ref()
            })
    };

    if shared {
        let for_shared_write = is_write || area.flags.contains(VmaFlags::WRITE);
        let phys_blk_opt = ext4
            .resolve_mmap_block(ino, logical_blk, for_shared_write)
            .map_err(|_| FilePfError::Denied("ext4 resolve_mmap_block failed"))?;

        if let Some(phys_blk) = phys_blk_opt {
            let frame_pa = crate::fs::page_cache::pin_block_frame(dev_id, &dev, phys_blk)
                .map_err(|e| match e {
                    crate::drivers::block::BlockError::QuotaExceeded => FilePfError::QuotaExceeded(
                        "page cache mmap pin quota or headroom exceeded",
                    ),
                    _ => FilePfError::Denied("page_cache pin_block_frame failed"),
                })?;
            let mut as_guard = as_lock.lock();
            if !meta_matches(&as_guard) {
                drop(as_guard);
                crate::fs::page_cache::unpin_mmap_block(dev_id, phys_blk, false);
                return Err(FilePfError::Denied("file VMA removed or replaced concurrently"));
            }
            if vmm::walk_va_in(as_guard.pml4_phys, VirtAddr::new(page_va)).mapped {
                drop(as_guard);
                crate::fs::page_cache::unpin_mmap_block(dev_id, phys_blk, false);
                return Ok(());
            }
            if as_guard.resident_pages >= MAX_USER_RESIDENT_PAGES {
                drop(as_guard);
                crate::fs::page_cache::unpin_mmap_block(dev_id, phys_blk, false);
                return Err(FilePfError::Denied("resident page quota exceeded on file mmap"));
            }
            if as_guard.mem_account.try_charge_vm_blocking(1).is_err() {
                drop(as_guard);
                crate::fs::page_cache::unpin_mmap_block(dev_id, phys_blk, false);
                return Err(FilePfError::QuotaExceeded(
                    "mem_quota_pages exceeded on file mmap #PF",
                ));
            }
            let page_flags = vma_to_page_flags(area.flags);
            if vmm::map_4k_in(as_guard.pml4_phys, VirtAddr::new(page_va), frame_pa, page_flags)
                .is_err()
            {
                as_guard.mem_account.release_vm(1);
                drop(as_guard);
                crate::fs::page_cache::unpin_mmap_block(dev_id, phys_blk, false);
                return Err(FilePfError::Denied("vmm map_4k_in failed on FileShared"));
            }
            as_guard.resident_pages += 1;
            as_guard.charged_vm_pages = as_guard.charged_vm_pages.saturating_add(1);
            if let Some(meta) = as_guard.file_mappings.get_mut(&area.start) {
                meta.pinned_blocks.insert(page_va, phys_blk);
            }
            drop(as_guard);
            if writable || for_shared_write {
                crate::agent::checkout::note_host_path_change(&abs_path);
            }
            return Ok(());
        }

        // 只读 FileShared 命中稀疏空洞：映射受控只读零页（私有 Buddy 帧，不计入 pinned_blocks）
        let mut as_guard = as_lock.lock();
        if !meta_matches(&as_guard) {
            return Err(FilePfError::Denied("file VMA removed or replaced concurrently"));
        }
        if vmm::walk_va_in(as_guard.pml4_phys, VirtAddr::new(page_va)).mapped {
            return Ok(());
        }
        if as_guard.resident_pages >= MAX_USER_RESIDENT_PAGES {
            return Err(FilePfError::Denied("resident page quota exceeded on sparse mmap"));
        }
        if as_guard.mem_account.try_charge_vm_blocking(1).is_err() {
            return Err(FilePfError::QuotaExceeded(
                "mem_quota_pages exceeded on sparse file mmap",
            ));
        }
        let Some(frame_pa) = buddy::alloc_user_frame_for_account(
            KERNEL_BUDDY_HEADROOM_FRAMES,
            as_guard.zero_on_free,
            as_guard.mem_account.id(),
        ) else {
            as_guard.mem_account.release_vm(1);
            return Err(FilePfError::Denied("OOM on sparse file mmap"));
        };
        let ro_flags = PageFlags::from_bits_truncate(
            vma_to_page_flags(area.flags).bits() & !PageFlags::WRITABLE.bits(),
        );
        if vmm::map_4k_in(as_guard.pml4_phys, VirtAddr::new(page_va), frame_pa, ro_flags).is_err() {
            buddy::free_frame(frame_pa);
            as_guard.mem_account.release_vm(1);
            return Err(FilePfError::Denied("vmm map_4k_in failed on sparse file mmap"));
        }
        as_guard.resident_pages += 1;
        as_guard.charged_vm_pages = as_guard.charged_vm_pages.saturating_add(1);
        return Ok(());
    }

    // FilePrivate 路径
    let phys_blk_opt = ext4
        .resolve_mmap_block(ino, logical_blk, false)
        .map_err(|_| FilePfError::Denied("ext4 resolve_mmap_block failed"))?;

    if !is_write
        && let Some(phys_blk) = phys_blk_opt
    {
        // 只读访问 FilePrivate：零拷贝共享页缓存物理帧并强制只读映射（后续写入自然触发 CoW）
        let frame_pa = crate::fs::page_cache::pin_block_frame(dev_id, &dev, phys_blk)
            .map_err(|e| match e {
                crate::drivers::block::BlockError::QuotaExceeded => FilePfError::QuotaExceeded(
                    "page cache mmap pin quota or headroom exceeded",
                ),
                _ => FilePfError::Denied("page_cache pin_block_frame failed"),
            })?;
        let mut as_guard = as_lock.lock();
        if !meta_matches(&as_guard) {
            drop(as_guard);
            crate::fs::page_cache::unpin_mmap_block(dev_id, phys_blk, false);
            return Err(FilePfError::Denied("file VMA removed or replaced concurrently"));
        }
        if vmm::walk_va_in(as_guard.pml4_phys, VirtAddr::new(page_va)).mapped {
            drop(as_guard);
            crate::fs::page_cache::unpin_mmap_block(dev_id, phys_blk, false);
            return Ok(());
        }
        if as_guard.resident_pages >= MAX_USER_RESIDENT_PAGES {
            drop(as_guard);
            crate::fs::page_cache::unpin_mmap_block(dev_id, phys_blk, false);
            return Err(FilePfError::Denied("resident page quota exceeded on FilePrivate"));
        }
        if as_guard.mem_account.try_charge_vm_blocking(1).is_err() {
            drop(as_guard);
            crate::fs::page_cache::unpin_mmap_block(dev_id, phys_blk, false);
            return Err(FilePfError::QuotaExceeded(
                "mem_quota_pages exceeded on file mmap #PF",
            ));
        }
        let ro_flags = PageFlags::from_bits_truncate(
            vma_to_page_flags(area.flags).bits() & !PageFlags::WRITABLE.bits(),
        );
        if vmm::map_4k_in(as_guard.pml4_phys, VirtAddr::new(page_va), frame_pa, ro_flags).is_err() {
            as_guard.mem_account.release_vm(1);
            drop(as_guard);
            crate::fs::page_cache::unpin_mmap_block(dev_id, phys_blk, false);
            return Err(FilePfError::Denied("vmm map_4k_in failed on FilePrivate"));
        }
        as_guard.resident_pages += 1;
        as_guard.charged_vm_pages = as_guard.charged_vm_pages.saturating_add(1);
        if let Some(meta) = as_guard.file_mappings.get_mut(&area.start) {
            meta.pinned_blocks.insert(page_va, phys_blk);
        }
        return Ok(());
    }

    // 直接写入尚未映射的 FilePrivate 页，或读取稀疏空洞：直接分配私有 Buddy 帧并从 PageCache 拷贝初值
    let file_data = if let Some(phys_blk) = phys_blk_opt {
        let mut buf = alloc::vec![0u8; PAGE_SIZE_4K as usize];
        crate::fs::page_cache::read_block(dev_id, &dev, phys_blk, &mut buf)
            .map_err(|_| FilePfError::Denied("page_cache read_block failed on FilePrivate"))?;
        Some(buf)
    } else {
        None
    };

    let mut as_guard = as_lock.lock();
    if !meta_matches(&as_guard) {
        return Err(FilePfError::Denied("file VMA removed or replaced concurrently"));
    }
    if vmm::walk_va_in(as_guard.pml4_phys, VirtAddr::new(page_va)).mapped {
        return Ok(());
    }
    if as_guard.resident_pages >= MAX_USER_RESIDENT_PAGES {
        return Err(FilePfError::Denied("resident page quota exceeded on FilePrivate write"));
    }
    if as_guard.mem_account.try_charge_vm_blocking(1).is_err() {
        return Err(FilePfError::QuotaExceeded(
            "mem_quota_pages exceeded on FilePrivate write",
        ));
    }
    let Some(frame_pa) = buddy::alloc_user_frame_for_account(
        KERNEL_BUDDY_HEADROOM_FRAMES,
        as_guard.zero_on_free,
        as_guard.mem_account.id(),
    ) else {
        as_guard.mem_account.release_vm(1);
        return Err(FilePfError::Denied("OOM on FilePrivate private frame"));
    };
    if let Some(ref buf) = file_data {
        unsafe {
            core::ptr::copy_nonoverlapping(
                buf.as_ptr(),
                frame_pa.as_mut_ptr::<u8>(),
                PAGE_SIZE_4K as usize,
            );
        }
    }
    let page_flags = vma_to_page_flags(area.flags);
    if vmm::map_4k_in(as_guard.pml4_phys, VirtAddr::new(page_va), frame_pa, page_flags).is_err() {
        buddy::free_frame(frame_pa);
        as_guard.mem_account.release_vm(1);
        return Err(FilePfError::Denied("vmm map_4k_in failed on FilePrivate write"));
    }
    as_guard.resident_pages += 1;
    as_guard.charged_vm_pages = as_guard.charged_vm_pages.saturating_add(1);
    Ok(())
}

/// 全局共享 2 MiB 只读模板区句柄（支持多沙箱共享映射与零泄露按需释放）。
static SHARED_TEMPLATE_2M: IrqSpinLock<Option<PhysAddr>> = IrqSpinLock::new(None);
/// 无锁缓存 `SHARED_TEMPLATE_2M` 物理基址（`0` 表示未初始化），供 `#PF` / `VMM_LOCK` 零锁判定共享模板帧。
static SHARED_TEMPLATE_2M_BASE: AtomicU64 = AtomicU64::new(0);

/// 判断给定 4 KiB 物理帧是否仍属于全局 `2 MiB` 共享只读模板物理区 `[base, base + 2 MiB)`。
#[inline]
pub fn is_shared_template_2m_frame(pa: PhysAddr) -> bool {
    let base = SHARED_TEMPLATE_2M_BASE.load(Ordering::Acquire);
    base != 0 && pa.as_u64() >= base && pa.as_u64() < base + PAGE_SIZE_2M
}

/// 获取或初始化 2 MiB 共享只读模板物理区（写入确定性校验指纹，供多 Agent 共享映射与 B2 压测使用）。
pub fn get_or_init_shared_template_2m() -> Result<PhysAddr, VmmError> {
    let mut guard = SHARED_TEMPLATE_2M.lock();
    if let Some(pa) = *guard {
        return Ok(pa);
    }
    let base_pa = buddy::alloc_2m_template_frames().ok_or(VmmError::OutOfMemory)?;
    // 为全部 512 页写入确定性页首指纹，便于只读扫描与 2M->4K CoW 单页隔离校验
    unsafe {
        let base_ptr = base_pa.as_mut_ptr::<u8>();
        for page_idx in 0..512usize {
            let off = page_idx * (PAGE_SIZE_4K as usize);
            let tag = 0xA100_0000_0000_0000u64 | (page_idx as u64);
            (base_ptr.add(off) as *mut u64).write(tag);
            (base_ptr.add(off + 8) as *mut u64).write(tag ^ 0x5A5A_5A5A_5A5A_5A5A);
        }
    }
    SHARED_TEMPLATE_2M_BASE.store(base_pa.as_u64(), Ordering::Release);
    *guard = Some(base_pa);
    Ok(base_pa)
}

/// 释放内核持有的 2 MiB 共享只读模板区基础引用（若所有用户进程已退出，全部 512 帧归零合并回 Buddy Order 9）。
pub fn release_shared_template_2m() {
    let pa = {
        let mut guard = SHARED_TEMPLATE_2M.lock();
        let taken = guard.take();
        if taken.is_some() {
            SHARED_TEMPLATE_2M_BASE.store(0, Ordering::Release);
        }
        taken
    };
    if let Some(base_pa) = pa {
        buddy::dec_2m_subframes_refcount_and_free(base_pa);
    }
}

/// 将用户 VMA 标志严格转换为遵循 `W^X` 的 4 KiB 硬件页表项标志。
#[inline]
pub fn vma_to_page_flags(flags: VmaFlags) -> PageFlags {
    let mut pf = PageFlags::PRESENT | PageFlags::USER;
    if flags.contains(VmaFlags::WRITE) {
        pf |= PageFlags::WRITABLE;
    }
    if !flags.contains(VmaFlags::EXEC) {
        pf |= PageFlags::NO_EXECUTE;
    }
    pf
}

#[allow(dead_code)]
impl AddressSpace {
    /// 供 Linux `brk (12)` 调整用户堆顶：
    /// - 增长时按需扩展 `VmaKind::UserHeap`（`USER | READ | WRITE | DEMAND`，强制 `NX`）；
    /// - 收缩时逐页解映射并精确退还 `SandboxMemAccount`（兼容 CoW 跨账本退费与 `Zero-on-Free`）；
    /// - 失败或超界按 Linux ABI 语义返回当前未变更的 `brk_current`。
    pub fn set_brk(&mut self, req_brk: u64) -> u64 {
        if self.brk_base == 0 || req_brk == 0 || req_brk < self.brk_base || req_brk > self.brk_max {
            return self.brk_current;
        }
        let old_end = align_up(self.brk_current, PAGE_SIZE_4K);
        let new_end = align_up(req_brk, PAGE_SIZE_4K);
        if new_end < req_brk || new_end > self.brk_max {
            return self.brk_current;
        }

        let default_heap_flags =
            VmaFlags::USER | VmaFlags::READ | VmaFlags::WRITE | VmaFlags::DEMAND;

        if new_end > old_end {
            if self.mem_account.is_at_or_over_quota_blocking() {
                self.mem_account.record_quota_hit();
                return self.brk_current;
            }
            if self.vmas.has_overlap(old_end, new_end) {
                return self.brk_current;
            }
            // 仅当紧邻 old_end 的前驱 VMA 仍为完整默认属性的 UserHeap 时原地扩展，
            // 若中段已被 mprotect/munmap 分裂则追加独立非重叠 UserHeap 段，严守 VmaMap 非重叠不变量。
            if old_end > self.brk_base
                && let Some(mut tail_heap) = self.vmas.find(old_end - PAGE_SIZE_4K)
                && tail_heap.kind == VmaKind::UserHeap
                && tail_heap.end == old_end
                && tail_heap.flags == default_heap_flags
            {
                tail_heap.end = new_end;
                self.vmas.replace_at(tail_heap);
            } else {
                if self.vmas.len() >= MAX_USER_VMAS {
                    return self.brk_current;
                }
                if self
                    .vmas
                    .insert(VmaArea {
                        start: old_end,
                        end: new_end,
                        kind: VmaKind::UserHeap,
                        flags: default_heap_flags,
                        name: "user.heap",
                    })
                    .is_err()
                {
                    return self.brk_current;
                }
            }
            self.brk_current = req_brk;
            return self.brk_current;
        }

        if new_end < old_end {
            // 仅裁剪并解映射落于 [new_end, old_end) 内的 UserHeap 段，绝不误拆 MAP_FIXED 覆盖的非堆 VMA，也不留幽灵堆段
            let overlaps = self.vmas.overlapping(new_end, old_end);
            for area in overlaps {
                if area.kind != VmaKind::UserHeap {
                    continue;
                }
                let cut_start = area.start.max(new_end);
                let cut_end = area.end.min(old_end);
                if cut_end > cut_start {
                    let _ = self.munmap_partial_range(cut_start, cut_end - cut_start);
                }
            }
            self.brk_current = req_brk;
            return self.brk_current;
        }

        self.brk_current = req_brk;
        self.brk_current
    }

    fn pick_linux_mmap_va(
        &mut self,
        hint: u64,
        aligned_len: u64,
        fixed: bool,
        fixed_noreplace: bool,
    ) -> Result<u64, VmmError> {
        if fixed || fixed_noreplace {
            if !hint.is_multiple_of(PAGE_SIZE_4K) || hint < USER_MIN_ADDR {
                return Err(VmmError::InvalidFlags);
            }
            let Some(end) = hint.checked_add(aligned_len) else {
                return Err(VmmError::InvalidFlags);
            };
            if end > USER_MMAP_LIMIT {
                return Err(VmmError::InvalidFlags);
            }
            if fixed_noreplace {
                if self.vmas.len() >= MAX_USER_VMAS {
                    return Err(VmmError::OutOfMemory);
                }
                if self.vmas.has_overlap(hint, end) {
                    return Err(VmmError::AlreadyMapped);
                }
                return Ok(hint);
            }
            // MAP_FIXED 预检：计算裁剪区间 + 插入新 VMA 后的精确净槽位数，严禁超过 MAX_USER_VMAS
            let overlaps = self.vmas.overlapping(hint, end);
            let mut post_count = self.vmas.len();
            for area in &overlaps {
                if !area.flags.contains(VmaFlags::USER)
                    || is_template_vma(area)
                    || area.kind == VmaKind::Guard
                {
                    return Err(VmmError::PermissionDenied);
                }
                if area.start >= hint && area.end <= end {
                    post_count = post_count.saturating_sub(1);
                } else if area.start < hint && area.end > end {
                    post_count = post_count.saturating_add(1);
                }
            }
            if post_count.saturating_add(1) > MAX_USER_VMAS {
                return Err(VmmError::OutOfMemory);
            }
            // MAP_FIXED: 先安全裁剪清除区间内已有用户 VMA（拒绝覆盖 Guard/模板）
            self.munmap_partial_range(hint, aligned_len)?;
            return Ok(hint);
        }

        if self.vmas.len() >= MAX_USER_VMAS {
            return Err(VmmError::OutOfMemory);
        }

        // 若用户提供了合理页对齐提示且区间无重叠，优先满足提示地址
        if hint >= USER_MMAP_BASE && hint.is_multiple_of(PAGE_SIZE_4K)
            && let Some(end) = hint.checked_add(aligned_len)
            && end <= USER_MMAP_LIMIT
            && !self.vmas.has_overlap(hint, end)
        {
            return Ok(hint);
        }

        let mut cand = self.next_mmap_va.max(USER_MMAP_BASE);
        let mut wrapped = false;
        loop {
            let Some(end) = cand.checked_add(aligned_len) else {
                if wrapped {
                    return Err(VmmError::NoVirtualSpace);
                }
                cand = USER_MMAP_BASE;
                wrapped = true;
                continue;
            };
            if end > USER_MMAP_LIMIT {
                if wrapped {
                    return Err(VmmError::NoVirtualSpace);
                }
                cand = USER_MMAP_BASE;
                wrapped = true;
                continue;
            }
            if !self.vmas.has_overlap(cand, end) {
                self.next_mmap_va = end.saturating_add(PAGE_SIZE_4K);
                return Ok(cand);
            }
            cand = end.saturating_add(PAGE_SIZE_4K);
        }
    }

    /// 供 Linux 6 参数 `mmap` 分配匿名映射（支持 `PROT_NONE`、`MAP_FIXED` / `MAP_FIXED_NOREPLACE` 与严苛 `W^X`）。
    pub fn alloc_anon_vma_linux(
        &mut self,
        addr: u64,
        len: u64,
        prot_flags: VmaFlags,
        fixed: bool,
        fixed_noreplace: bool,
        name: &'static str,
    ) -> Result<u64, VmmError> {
        const MAX_LINUX_ANON_BYTES: u64 = (MAX_USER_RESIDENT_PAGES as u64) * PAGE_SIZE_4K;
        if len == 0 || len > MAX_LINUX_ANON_BYTES {
            return Err(VmmError::InvalidFlags);
        }
        if prot_flags.contains(VmaFlags::WRITE | VmaFlags::EXEC) {
            return Err(VmmError::PermissionDenied);
        }
        if !fixed && self.vmas.len() >= MAX_USER_VMAS {
            return Err(VmmError::OutOfMemory);
        }
        if prot_flags != VmaFlags::EMPTY && self.mem_account.is_at_or_over_quota_blocking() {
            self.mem_account.record_quota_hit();
            return Err(VmmError::OutOfMemory);
        }
        let aligned_len = align_up(len, PAGE_SIZE_4K);
        if aligned_len < len {
            return Err(VmmError::NoVirtualSpace);
        }

        let start = self.pick_linux_mmap_va(addr, aligned_len, fixed, fixed_noreplace)?;
        let end = start + aligned_len;
        let flags = if prot_flags == VmaFlags::EMPTY {
            // PROT_NONE: 仅 USER 标记，无 READ/WRITE/EXEC/DEMAND，任何 Ring 3 访存确定性触发 #PF
            VmaFlags::USER
        } else {
            prot_flags | VmaFlags::READ | VmaFlags::USER | VmaFlags::DEMAND
        };
        self.vmas
            .insert(VmaArea {
                start,
                end,
                kind: VmaKind::Anonymous,
                flags,
                name,
            })
            .map_err(|_| VmmError::NoVirtualSpace)?;
        Ok(start)
    }

    /// Install a precharged private snapshot. Only mapped pages transfer to the address space.
    pub fn map_private_file_pages(
        &mut self,
        addr: u64,
        prot_flags: VmaFlags,
        fixed: bool,
        fixed_noreplace: bool,
        mut snapshot: PrivateFilePages,
    ) -> Result<u64, VmmError> {
        if !Arc::ptr_eq(&self.mem_account, &snapshot.account) {
            return Err(VmmError::PermissionDenied);
        }
        if prot_flags.contains(VmaFlags::WRITE | VmaFlags::EXEC) {
            return Err(VmmError::PermissionDenied);
        }
        if !fixed && self.vmas.len() >= MAX_USER_VMAS {
            return Err(VmmError::OutOfMemory);
        }
        let pages = snapshot.frames.len();
        let aligned_len = pages as u64 * PAGE_SIZE_4K;
        if self.resident_pages.saturating_add(pages) > MAX_USER_RESIDENT_PAGES {
            return Err(VmmError::OutOfMemory);
        }
        let start = self.pick_linux_mmap_va(addr, aligned_len, fixed, fixed_noreplace)?;
        let end = start + aligned_len;
        let vma_flags = if prot_flags == VmaFlags::EMPTY {
            VmaFlags::USER
        } else {
            prot_flags | VmaFlags::READ | VmaFlags::USER
        };
        self.vmas
            .insert(VmaArea {
                start,
                end,
                kind: VmaKind::Anonymous,
                flags: vma_flags,
                name: "user.mmap.filepriv",
            })
            .map_err(|_| VmmError::NoVirtualSpace)?;

        let hw_flags = if prot_flags == VmaFlags::EMPTY {
            PageFlags::PRESENT | PageFlags::NO_EXECUTE
        } else {
            vma_to_page_flags(vma_flags)
        };
        while let Some(&frame) = snapshot.frames.last() {
            let index = snapshot.frames.len() - 1;
            let page_va = VirtAddr::new(start + index as u64 * PAGE_SIZE_4K);
            if vmm::map_4k_in(self.pml4_phys, page_va, frame, hw_flags).is_err() {
                let _ = self.munmap_partial_range(start, aligned_len);
                return Err(VmmError::OutOfMemory);
            }
            snapshot.frames.pop();
            self.resident_pages += 1;
            self.charged_vm_pages += 1;
        }
        Ok(start)
    }

    /// 供 Linux `munmap (11)` 与 `MAP_FIXED` 解除任意页对齐区间 `[addr, addr + align_up(len))`：
    /// 支持跨多段与部分区间裁剪（按需分裂头/尾残段，兼容 musl `mallocng`），空洞返回 `Ok(())`。
    pub fn munmap_partial_range(&mut self, addr: u64, len: u64) -> Result<(), VmmError> {
        if len == 0 || !addr.is_multiple_of(PAGE_SIZE_4K) {
            return Err(VmmError::InvalidFlags);
        }
        let aligned_len = align_up(len, PAGE_SIZE_4K);
        if aligned_len < len {
            return Err(VmmError::InvalidFlags);
        }
        let Some(end) = addr.checked_add(aligned_len) else {
            return Err(VmmError::InvalidFlags);
        };
        if end > USER_LIMIT {
            return Err(VmmError::InvalidFlags);
        }

        let overlaps = self.vmas.overlapping(addr, end);
        if overlaps.is_empty() {
            return Ok(());
        }
        for area in &overlaps {
            if !area.flags.contains(VmaFlags::USER)
                || is_template_vma(area)
                || matches!(area.kind, VmaKind::Guard | VmaKind::UserStack)
            {
                return Err(VmmError::PermissionDenied);
            }
        }

        for area in overlaps {
            let cut_start = area.start.max(addr);
            let cut_end = area.end.min(end);
            let has_left = area.start < cut_start;
            let has_right = cut_end < area.end;
            if has_left && has_right && self.vmas.len() >= MAX_USER_VMAS {
                return Err(VmmError::OutOfMemory);
            }

            let mut file_meta = self.file_mappings.remove(&area.start);
            let _ = self.vmas.remove(area.start);

            let mut harvested_shared_dirty = false;
            let mut va = cut_start;
            while va < cut_end {
                let vaddr = VirtAddr::new(va);
                let walk = vmm::walk_va_in(self.pml4_phys, vaddr);
                if walk.mapped {
                    let pte_dirty = walk.flags.contains(PageFlags::DIRTY);
                    if let Ok(old_pa) = vmm::unmap_4k_in(self.pml4_phys, vaddr) {
                        self.resident_pages = self.resident_pages.saturating_sub(1);
                        if let Some(ref mut meta) = file_meta
                            && let Some(phys_blk) = meta.pinned_blocks.remove(&va)
                        {
                            let shared_dirty = meta.shared && meta.writable && pte_dirty;
                            if shared_dirty {
                                harvested_shared_dirty = true;
                            }
                            crate::fs::page_cache::unpin_mmap_only(
                                meta.dev_id,
                                phys_blk,
                                shared_dirty,
                            );
                            self.mem_account.release_vm(1);
                            self.charged_vm_pages = self.charged_vm_pages.saturating_sub(1);
                        }
                        let (rem_rc, freed_acct) = buddy::dec_page_refcount_and_free_tagged(old_pa);
                        if rem_rc == 0
                            && let Some(acct_id) = freed_acct
                        {
                            if acct_id == self.mem_account.id() {
                                self.mem_account.release_vm(1);
                                self.charged_vm_pages = self.charged_vm_pages.saturating_sub(1);
                            } else {
                                SandboxMemAccount::release_vm_by_id(acct_id, 1);
                            }
                        }
                    }
                }
                va += PAGE_SIZE_4K;
            }

            // 放回左/右残段 VMA 与对应拆分的 FileVmaMeta
            if let Some(mut meta) = file_meta {
                if harvested_shared_dirty {
                    crate::agent::checkout::note_host_path_change(&meta.abs_path);
                }
                if !has_left && !has_right {
                    for (_, phys_blk) in meta.pinned_blocks {
                        crate::fs::page_cache::unpin_mmap_only(meta.dev_id, phys_blk, false);
                        self.mem_account.release_vm(1);
                        self.charged_vm_pages = self.charged_vm_pages.saturating_sub(1);
                    }
                    meta.ext4
                        .dec_mmap_inode(meta.ino, meta.shared && meta.writable, meta.executable);
                } else if has_left && !has_right {
                    let _ = self.vmas.insert(VmaArea {
                        start: area.start,
                        end: cut_start,
                        ..area
                    });
                    self.file_mappings.insert(area.start, meta);
                } else if !has_left && has_right {
                    meta.file_offset = meta.file_offset.saturating_add(cut_end - area.start);
                    meta.start = cut_end;
                    let _ = self.vmas.insert(VmaArea {
                        start: cut_end,
                        end: area.end,
                        ..area
                    });
                    self.file_mappings.insert(cut_end, meta);
                } else {
                    // 两端均保留：拆分 pinned_blocks 并为右段递增一次 ext4 mmap_inode 引用
                    let sw = meta.shared && meta.writable;
                    let _ = meta.ext4.inc_mmap_inode(meta.ino, sw, meta.executable);
                    let right_pinned = meta.pinned_blocks.split_off(&cut_end);
                    let right_meta = FileVmaMeta {
                        start: cut_end,
                        abs_path: Arc::clone(&meta.abs_path),
                        ext4: Arc::clone(&meta.ext4),
                        dev_id: meta.dev_id,
                        dev: Arc::clone(&meta.dev),
                        ino: meta.ino,
                        file_offset: meta.file_offset.saturating_add(cut_end - area.start),
                        shared: meta.shared,
                        writable: meta.writable,
                        executable: meta.executable,
                        pinned_blocks: right_pinned,
                    };
                    let _ = self.vmas.insert(VmaArea {
                        start: area.start,
                        end: cut_start,
                        ..area
                    });
                    let _ = self.vmas.insert(VmaArea {
                        start: cut_end,
                        end: area.end,
                        ..area
                    });
                    self.file_mappings.insert(area.start, meta);
                    self.file_mappings.insert(cut_end, right_meta);
                }
            } else {
                if has_left {
                    let _ = self.vmas.insert(VmaArea {
                        start: area.start,
                        end: cut_start,
                        ..area
                    });
                }
                if has_right {
                    let _ = self.vmas.insert(VmaArea {
                        start: cut_end,
                        end: area.end,
                        ..area
                    });
                }
            }
        }
        Ok(())
    }

    /// 供 Linux `mprotect (10)` 修改页对齐区间权限（严格维护 `W^X` 与 `VmaFlags::COW` 硬件只读不变量，支持区间分裂与跨核 TLB Shootdown）。
    pub fn mprotect_range(
        &mut self,
        addr: u64,
        len: u64,
        prot_flags: VmaFlags,
    ) -> Result<(), VmmError> {
        if !addr.is_multiple_of(PAGE_SIZE_4K) {
            return Err(VmmError::InvalidFlags);
        }
        if len == 0 {
            return Ok(());
        }
        if prot_flags.contains(VmaFlags::WRITE | VmaFlags::EXEC) {
            return Err(VmmError::PermissionDenied);
        }
        let aligned_len = align_up(len, PAGE_SIZE_4K);
        if aligned_len < len {
            return Err(VmmError::InvalidFlags);
        }
        let Some(end) = addr.checked_add(aligned_len) else {
            return Err(VmmError::InvalidFlags);
        };
        if end > USER_LIMIT {
            return Err(VmmError::InvalidFlags);
        }

        // 1. 预检区间完整性与安全约束（绝不半途修改）
        let overlaps = self.vmas.overlapping(addr, end);
        if overlaps.is_empty() {
            return Err(VmmError::NotMapped);
        }
        let mut covered = addr;
        let mut extra_splits = 0usize;
        for area in &overlaps {
            if area.start > covered {
                return Err(VmmError::NotMapped);
            }
            if !area.flags.contains(VmaFlags::USER)
                || is_template_vma(area)
                || area.kind == VmaKind::Guard
            {
                return Err(VmmError::PermissionDenied);
            }
            // P0-1: 严格禁止 mprotect 向全局共享 elf_cache 代码/只读段或只读 FileShared 提权 WRITE，
            // 也禁止向非原始可执行 FilePrivate 提权 EXEC 绕过双 VMA W^X 计数与 Capsicum 权限
            if prot_flags.contains(VmaFlags::WRITE) {
                if area.kind == VmaKind::UserCode
                    || area.name == "elf.rodata"
                    || area.name == "elf.phdr"
                {
                    return Err(VmmError::PermissionDenied);
                }
                if area.kind == VmaKind::FileShared
                    && self
                        .file_mappings
                        .get(&area.start)
                        .map_or(true, |m| !m.writable)
                {
                    return Err(VmmError::PermissionDenied);
                }
            }
            if prot_flags.contains(VmaFlags::EXEC) {
                if matches!(
                    area.kind,
                    VmaKind::UserHeap | VmaKind::UserStack | VmaKind::FileShared
                ) || matches!(area.name, "user.mmap.wt.priv" | "user.mmap.filepriv")
                {
                    return Err(VmmError::PermissionDenied);
                }
                if area.kind == VmaKind::FilePrivate
                    && self
                        .file_mappings
                        .get(&area.start)
                        .map_or(true, |m| !m.executable)
                {
                    return Err(VmmError::PermissionDenied);
                }
            }
            if area.start < addr {
                extra_splits += 1;
            }
            if area.end > end {
                extra_splits += 1;
            }
            covered = area.end.min(end);
        }
        if covered < end {
            return Err(VmmError::NotMapped);
        }
        if self.vmas.len().saturating_add(extra_splits) > MAX_USER_VMAS {
            return Err(VmmError::OutOfMemory);
        }

        // 2. 分裂边界 VMA（同步拆分关联的 FileVmaMeta）
        for split_va in [addr, end] {
            if let Some(area) = self.vmas.find(split_va)
                && area.start < split_va
                && split_va < area.end
            {
                let _ = self.vmas.split(split_va);
                if let Some(mut meta) = self.file_mappings.remove(&area.start) {
                    let sw = meta.shared && meta.writable;
                    let _ = meta.ext4.inc_mmap_inode(meta.ino, sw, meta.executable);
                    let right_pinned = meta.pinned_blocks.split_off(&split_va);
                    let right_meta = FileVmaMeta {
                        start: split_va,
                        abs_path: Arc::clone(&meta.abs_path),
                        ext4: Arc::clone(&meta.ext4),
                        dev_id: meta.dev_id,
                        dev: Arc::clone(&meta.dev),
                        ino: meta.ino,
                        file_offset: meta.file_offset.saturating_add(split_va - area.start),
                        shared: meta.shared,
                        writable: meta.writable,
                        executable: meta.executable,
                        pinned_blocks: right_pinned,
                    };
                    self.file_mappings.insert(area.start, meta);
                    self.file_mappings.insert(split_va, right_meta);
                }
            }
        }

        // 3. 逐个更新目标区间内的已映射 4 KiB 硬件 PTE 与 VMA 标志（硬件修改全部成功后再落盘 VMA 标志，杜绝脱节）
        let targets = self.vmas.overlapping(addr, end);
        for mut area in targets {
            let preserve_cow = area.flags & VmaFlags::COW;
            let preserve_demand = area.flags & VmaFlags::DEMAND;
            let mut new_flags = if prot_flags == VmaFlags::EMPTY {
                // PROT_NONE
                VmaFlags::USER | preserve_cow
            } else {
                let mut f =
                    prot_flags | VmaFlags::READ | VmaFlags::USER | preserve_cow | preserve_demand;
                // P1-3: 恢复文件映射与匿名/堆/栈 VMA 的 DEMAND 标志，防止 PROT_NONE -> PROT_READ 后未缺页区域 SIGSEGV
                if matches!(
                    area.kind,
                    VmaKind::Anonymous
                        | VmaKind::UserHeap
                        | VmaKind::UserStack
                        | VmaKind::FileShared
                        | VmaKind::FilePrivate
                ) {
                    f |= VmaFlags::DEMAND;
                }
                // P0-1: 对 FilePrivate 赋予 WRITE 必须强制挂载 VmaFlags::COW，绝不直接写穿共享 PageCache 物理帧
                if area.kind == VmaKind::FilePrivate && prot_flags.contains(VmaFlags::WRITE) {
                    f |= VmaFlags::COW;
                }
                f
            };

            // P0-1 & P0-2 纵深防线：对非 FileShared VMA 提权 WRITE 前扫描已映射 4 KiB 帧，
            // 若任一物理帧 refcount > 1（共享帧/CoW 帧），强制置位 VmaFlags::COW 保持硬件只读走 #PF 私有化！
            if area.kind != VmaKind::FileShared
                && new_flags.contains(VmaFlags::WRITE)
                && !new_flags.contains(VmaFlags::COW)
            {
                let mut check_va = area.start;
                while check_va < area.end {
                    let walk = vmm::walk_va_in(self.pml4_phys, VirtAddr::new(check_va));
                    if walk.mapped
                        && walk.page_size == Some(PageSize::Size4K)
                        && let Some(pa) = walk.phys_addr
                        && buddy::page_refcount(pa) > 1
                    {
                        new_flags |= VmaFlags::COW;
                        break;
                    }
                    check_va += PAGE_SIZE_4K;
                }
            }

            let hw_flags = if prot_flags == VmaFlags::EMPTY {
                // 清零 USER 位禁止 Ring 3 访存，同时保留 PRESENT 与底层物理页数据
                PageFlags::PRESENT | PageFlags::NO_EXECUTE
            } else {
                let mut pf = vma_to_page_flags(new_flags);
                // 关键不变量：携带 VmaFlags::COW 时硬件 PTE 绝不可直接置位 WRITABLE，必须走 CoW #PF 私有化！
                if new_flags.contains(VmaFlags::COW) {
                    pf = PageFlags::from_bits_truncate(pf.bits() & !PageFlags::WRITABLE.bits());
                }
                pf
            };

            let fs_downgrade_write = area.kind == VmaKind::FileShared
                && area.flags.contains(VmaFlags::WRITE)
                && (prot_flags == VmaFlags::EMPTY || !new_flags.contains(VmaFlags::WRITE));
            let fs_upgrade_write = area.kind == VmaKind::FileShared
                && !area.flags.contains(VmaFlags::WRITE)
                && prot_flags != VmaFlags::EMPTY
                && new_flags.contains(VmaFlags::WRITE);

            // P1: FileShared 降权去写前将硬件 PTE.DIRTY 刷入 PageCache 并触发 Change-Time Fence
            if fs_downgrade_write
                && let Some(meta) = self.file_mappings.get(&area.start)
            {
                let mut saw_hw_dirty = false;
                for (&page_va, &phys_blk) in meta.pinned_blocks.range(area.start..area.end) {
                    if vmm::test_and_clear_dirty_4k_in(self.pml4_phys, VirtAddr::new(page_va)) {
                        let _ = crate::fs::page_cache::mark_block_dirty(meta.dev_id, phys_blk);
                        saw_hw_dirty = true;
                    }
                }
                if saw_hw_dirty {
                    crate::agent::checkout::note_host_path_change(&meta.abs_path);
                }
            }

            let mut va = area.start;
            while va < area.end {
                let vaddr = VirtAddr::new(va);
                let walk = vmm::walk_va_in(self.pml4_phys, vaddr);
                if walk.mapped && walk.page_size == Some(PageSize::Size4K) {
                    // P1: FileShared 升权加写时，解映射不在 pinned_blocks 中的稀疏零页，强制走写缺页分配 ext4 块
                    let is_sparse_zero = fs_upgrade_write
                        && self
                            .file_mappings
                            .get(&area.start)
                            .is_some_and(|meta| !meta.pinned_blocks.contains_key(&va));
                    if is_sparse_zero {
                        if let Ok(old_pa) = vmm::unmap_4k_in(self.pml4_phys, vaddr) {
                            self.resident_pages = self.resident_pages.saturating_sub(1);
                            let (rem_rc, freed_acct) =
                                buddy::dec_page_refcount_and_free_tagged(old_pa);
                            if rem_rc == 0
                                && let Some(acct_id) = freed_acct
                            {
                                if acct_id == self.mem_account.id() {
                                    self.mem_account.release_vm(1);
                                    self.charged_vm_pages =
                                        self.charged_vm_pages.saturating_sub(1);
                                } else {
                                    SandboxMemAccount::release_vm_by_id(acct_id, 1);
                                }
                            }
                        }
                        va += PAGE_SIZE_4K;
                        continue;
                    }
                    vmm::protect_4k_in(self.pml4_phys, vaddr, hw_flags)?;
                }
                va += PAGE_SIZE_4K;
            }
            area.flags = new_flags;
            self.vmas.replace_at(area);
        }
        Ok(())
    }
}
