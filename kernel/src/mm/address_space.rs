//! 每进程隔离用户虚拟地址空间（Per-Process PML4 + PCID + VmaMap + CoW）。
//!
//! 架构要点：
//! - 每个用户进程独占一个 4 KiB 用户 PML4 根页表：低半用户空间 (`0..256`) 完全隔离，
//!   高半核空间 (`256..512`) 从主内核 PML4 克隆以共享内核代码、HHDM、页表与受保护内核栈；
//! - 每个用户地址空间分配独立 12-bit PCID (`1..=4095`，PCID `0` 保留给内核线程)，
//!   分配与释放时均通过 [`vmm::invalidate_pcid`] 强制下次切换执行 `NOFLUSH=0` 刷新；
//! - 支持 Copy-on-Write [`AddressSpace::clone_cow`]（父子可写页降级只读 + `PageMeta.refcount += 1` + 刷新父 TLB）
//!   及无泄露安全销毁（仅遍历 `0..256` 递减引用计数、归零释放叶帧、先失效 PCID/TLB 再回收页表与 PML4）。

use core::sync::atomic::{AtomicU64, Ordering};

use crate::arch::cpu;
use crate::mm::addr::{
    PAGE_SIZE_4K, PhysAddr, USER_LIMIT, USER_MIN_ADDR, USER_MMAP_BASE, USER_MMAP_LIMIT, VirtAddr,
    align_up,
};
use crate::mm::buddy::{self, KERNEL_BUDDY_HEADROOM_FRAMES};
use crate::mm::vma::{VmaArea, VmaError, VmaFlags, VmaKind, VmaMap};
use crate::mm::vmm::{self, PageFlags, PageSize, VmmError};
use crate::sync::IrqSpinLock;

/// 单用户进程最大 VMA 数量配额（防止恶意无限 mmap 耗尽内核堆）。
pub const MAX_USER_VMAS: usize = 64;
/// 单用户进程最大常驻物理页数配额（2048 页 = 8 MiB）。
pub const MAX_USER_RESIDENT_PAGES: usize = 2048;

/// 全局 Copy-on-Write 写时复制缺页处理成功次数。
static COW_FAULT_COUNT: AtomicU64 = AtomicU64::new(0);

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
        let start = if self.cursor == 0 || self.cursor >= 4096 {
            1
        } else {
            self.cursor
        };
        for offset in 0u16..4095u16 {
            let cand = 1 + ((start - 1 + offset) % 4095);
            let word = (cand as usize) / 64;
            let bit = (cand as usize) % 64;
            if (self.bitmap[word] & (1u64 << bit)) == 0 {
                self.bitmap[word] |= 1u64 << bit;
                self.cursor = if cand >= 4095 { 1 } else { cand + 1 };
                vmm::invalidate_pcid(cand);
                return cand;
            }
        }
        // 极端回退（MAX_TASKS=256 下不会触发）：回退 PCID 0 并强制刷新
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

/// 用户态 `#PF` 处理结果分类。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserPfOutcome {
    /// 按需调页分配并映射了零页。
    DemandPaged,
    /// Copy-on-Write 写时复制（就地晋升或拷贝新帧）成功。
    CowResolved,
    /// 非法用户态内存访问（需终止当前进程 `-11` `SIGSEGV`，绝不停机内核）。
    Denied(&'static str),
}

/// 单进程隔离用户地址空间（独占用户半区 PML4 + PCID + 进程私有 VMA 表 + 常驻页配额计数）。
pub struct AddressSpace {
    pml4_phys: PhysAddr,
    pcid: u16,
    vmas: VmaMap,
    next_mmap_va: u64,
    resident_pages: usize,
}

impl AddressSpace {
    /// 创建全新的隔离用户地址空间（强校验硬件 `EFER.NXE` 开启、遵守 Buddy 1 MiB 内核余量、克隆高半核 `256..512`、分配 PCID）。
    pub fn new_user() -> Result<Self, VmmError> {
        // Fail-closed：若硬件不支持或未激活 NX，禁止创建 Ring 3 进程（无法保证 W^X 硬件不可执行边界）
        if !cpu::nxe_enabled() {
            return Err(VmmError::PermissionDenied);
        }
        let pml4_phys = buddy::alloc_user_frame_zeroed(KERNEL_BUDDY_HEADROOM_FRAMES)
            .ok_or(VmmError::OutOfMemory)?;
        vmm::clone_higher_half_into(pml4_phys);
        let pcid = PCID_ALLOC.lock().alloc();
        Ok(Self {
            pml4_phys,
            pcid,
            vmas: VmaMap::new(),
            next_mmap_va: USER_MMAP_BASE,
            resident_pages: 0,
        })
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

    /// 为 `SYS_MMAP_ANON` 注册按需调页匿名用户 VMA（懒分配物理页，首次访问触发 `#PF`）。
    pub fn alloc_anon_vma(
        &mut self,
        len: u64,
        prot_flags: VmaFlags,
        name: &'static str,
    ) -> Result<u64, VmmError> {
        const MAX_ANON_MMAP_BYTES: u64 = (MAX_USER_RESIDENT_PAGES as u64) * PAGE_SIZE_4K; // 8 MiB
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

    /// Copy-on-Write `fork()` 克隆整个用户地址空间：
    /// 1. 分配子地址空间（新 PML4 + 高半核克隆 + 新 PCID，强校验 NX 与 Buddy 余量）；
    /// 2. 标记父子双方全部可写用户 VMA 为 `VmaFlags::COW`，直接迭代 `VmaMap::iter()`（零 `Vec` 快照分配）；
    /// 3. 将父进程用户区所有已映射叶页以只读共享方式克隆至子 PML4 并递增 `PageMeta.refcount`，
    ///    同步降级父进程可写 PTE 为只读并刷新父 TLB。
    pub fn clone_cow(&mut self) -> Result<Self, VmmError> {
        if self.vmas.len() > MAX_USER_VMAS || self.resident_pages > MAX_USER_RESIDENT_PAGES {
            return Err(VmmError::OutOfMemory);
        }
        let mut child = Self::new_user()?;
        self.vmas.mark_writable_user_cow();
        for &area in self.vmas.iter() {
            child
                .vmas
                .insert(area)
                .map_err(|_| VmmError::AlreadyMapped)?;
        }
        child.next_mmap_va = self.next_mmap_va;
        child.resident_pages = self.resident_pages;
        vmm::clone_user_pages_cow(self.pml4_phys, child.pml4_phys)?;
        Ok(child)
    }

    /// 供 `uaccess` 在常规内核上下文调用：校验用户虚拟页权限并解析其物理页帧，
    /// 按需自动触发 Demand Paging 或 CoW 写时复制，返回可直接经 HHDM 读写的物理帧基址。
    pub fn resolve_user_page_for_uaccess(
        &mut self,
        va: u64,
        is_write: bool,
    ) -> Result<PhysAddr, &'static str> {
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
            if self.resident_pages >= MAX_USER_RESIDENT_PAGES {
                return Err("user resident page quota exceeded on uaccess");
            }
            let frame_pa = buddy::alloc_user_frame_zeroed(KERNEL_BUDDY_HEADROOM_FRAMES)
                .ok_or("OOM/headroom on uaccess demand page")?;
            let page_flags = vma_to_page_flags(area.flags);
            if vmm::map_4k_in(self.pml4_phys, page_va, frame_pa, page_flags).is_err() {
                buddy::free_frame(frame_pa);
                return Err("failed to map demand page in uaccess");
            }
            self.resident_pages += 1;
            crate::arch::idt::inc_demand_fault_count();
            return Ok(frame_pa);
        }

        if walk.page_size != Some(PageSize::Size4K) || !walk.flags.contains(PageFlags::USER) {
            return Err("invalid user page mapping");
        }
        let cur_pa = walk.phys_addr.ok_or("missing phys_addr")?;

        if is_write && !walk.flags.contains(PageFlags::WRITABLE) {
            if !area.flags.contains(VmaFlags::COW | VmaFlags::WRITE) {
                return Err("write to read-only user page");
            }
            let new_flags = vma_to_page_flags(area.flags) | PageFlags::WRITABLE;
            let rc = buddy::page_refcount(cur_pa);
            if rc == 0 {
                crate::serial_println!(
                    "[MM][ERROR] uaccess CoW on pa={:#018x} (va={:#018x}) observed invalid refcount==0!",
                    cur_pa.as_u64(),
                    page_va.as_u64()
                );
                return Err("corrupt zero refcount on CoW page");
            }
            if rc == 1 {
                vmm::remap_cow_4k_in(self.pml4_phys, page_va, None, new_flags)
                    .map_err(|_| "uaccess CoW promote failed")?;
                inc_cow_fault_count();
                return Ok(cur_pa);
            }
            let new_pa = buddy::alloc_user_frame_zeroed(KERNEL_BUDDY_HEADROOM_FRAMES)
                .ok_or("OOM/headroom on uaccess CoW copy")?;
            unsafe {
                core::ptr::copy_nonoverlapping(
                    cur_pa.as_mut_ptr::<u8>() as *const u8,
                    new_pa.as_mut_ptr::<u8>(),
                    PAGE_SIZE_4K as usize,
                );
            }
            if vmm::remap_cow_4k_in(self.pml4_phys, page_va, Some(new_pa), new_flags).is_err() {
                buddy::free_frame(new_pa);
                return Err("uaccess CoW remap failed");
            }
            let _ = buddy::dec_page_refcount_and_free(cur_pa);
            inc_cow_fault_count();
            return Ok(new_pa);
        }

        Ok(cur_pa)
    }

    /// 供 `#PF` 异常处理程序非阻塞调用：处理用户态 CoW 写缺页与 Demand Paging 缺页。
    ///
    /// 全程仅调用非阻塞 `try_*` 接口，绝不在 Buddy 或 VMM 锁上自旋。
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

        // 1. Copy-on-Write 写缺页（P=1 && W=1 且 VMA 允许 COW | WRITE）
        if present && write && area.flags.contains(VmaFlags::COW | VmaFlags::WRITE) {
            let Some(walk) = vmm::try_walk_va_in(self.pml4_phys, page_va) else {
                return Err("VMM lock contended during CoW #PF");
            };
            if !walk.mapped
                || walk.page_size != Some(PageSize::Size4K)
                || !walk.flags.contains(PageFlags::USER)
                || walk.flags.contains(PageFlags::WRITABLE)
            {
                return Ok(UserPfOutcome::Denied("unexpected protection fault on mapped page"));
            }
            let Some(old_pa) = walk.phys_addr else {
                return Ok(UserPfOutcome::Denied("missing physical address on CoW #PF"));
            };
            let refcount = match buddy::try_page_refcount(old_pa) {
                Ok(rc) => rc,
                Err(()) => return Err("Buddy lock contended during CoW #PF"),
            };
            if refcount == 0 {
                crate::serial_println!(
                    "[MM][ERROR] CoW #PF on pa={:#018x} (va={:#018x}) observed invalid refcount==0!",
                    old_pa.as_u64(),
                    page_va.as_u64()
                );
                return Ok(UserPfOutcome::Denied("corrupt zero refcount on CoW #PF"));
            }

            let new_flags = vma_to_page_flags(area.flags) | PageFlags::WRITABLE;
            if refcount == 1 {
                // 仅当严格 refcount == 1（唯一独占引用）时就地将 PTE 晋升为可写并 invlpg
                match vmm::try_remap_cow_4k_in_from_pf(self.pml4_phys, page_va, None, new_flags) {
                    Ok(_) => {
                        inc_cow_fault_count();
                        return Ok(UserPfOutcome::CowResolved);
                    }
                    Err(VmmError::LockContended) => return Err("VMM lock contended during CoW promote"),
                    Err(_) => return Ok(UserPfOutcome::Denied("CoW in-place promote failed")),
                }
            }

            // 共享引用（refcount > 1）：保留内核余量后分配新 4 KiB 帧、拷贝 4 KiB、重映射 PTE + invlpg、递减旧帧引用
            let new_pa = match buddy::try_alloc_user_frame_zeroed(KERNEL_BUDDY_HEADROOM_FRAMES) {
                Ok(Some(pa)) => pa,
                Ok(None) => return Err("out of memory/headroom during CoW #PF"),
                Err(()) => return Err("Buddy lock contended during CoW #PF alloc"),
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
                if !buddy::try_free_frame(new_pa) {
                    let _ = buddy::defer_page_refcount_release(new_pa);
                }
                return match err {
                    VmmError::LockContended => Err("VMM lock contended during CoW remap"),
                    _ => Ok(UserPfOutcome::Denied("CoW remap failed")),
                };
            }
            if buddy::try_dec_page_refcount_and_free(old_pa).is_err() {
                crate::serial_println!(
                    "[MM][WARN] CoW #PF deferred refcount release for pa={:#018x} due to Buddy contention",
                    old_pa.as_u64()
                );
                let _ = buddy::defer_page_refcount_release(old_pa);
            }
            inc_cow_fault_count();
            return Ok(UserPfOutcome::CowResolved);
        }

        // 2. 用户态按需调页（P=0 且 VMA 标记 DEMAND，严格遵守常驻页配额与 Buddy 内核余量）
        if !present && area.flags.contains(VmaFlags::DEMAND) {
            if self.resident_pages >= MAX_USER_RESIDENT_PAGES {
                return Ok(UserPfOutcome::Denied("user resident page quota exceeded"));
            }
            let frame_pa = match buddy::try_alloc_user_frame_zeroed(KERNEL_BUDDY_HEADROOM_FRAMES) {
                Ok(Some(pa)) => pa,
                Ok(None) => return Err("out of memory/headroom during user demand #PF"),
                Err(()) => return Err("Buddy lock contended during user demand #PF"),
            };
            let page_flags = vma_to_page_flags(area.flags);
            if let Err(err) =
                vmm::try_map_4k_in_from_pf(self.pml4_phys, page_va, frame_pa, page_flags)
            {
                if !buddy::try_free_frame(frame_pa) {
                    let _ = buddy::defer_page_refcount_release(frame_pa);
                }
                return match err {
                    VmmError::LockContended => Err("VMM/Buddy lock contended during user demand #PF"),
                    VmmError::OutOfMemory => Err("OOM allocating user page table during demand #PF"),
                    _ => Ok(UserPfOutcome::Denied("user demand map failed")),
                };
            }
            self.resident_pages += 1;
            return Ok(UserPfOutcome::DemandPaged);
        }

        Ok(UserPfOutcome::Denied("illegal user page fault"))
    }
}

impl Drop for AddressSpace {
    fn drop(&mut self) {
        vmm::destroy_user_address_space(self.pml4_phys, self.pcid);
        PCID_ALLOC.lock().free(self.pcid);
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
