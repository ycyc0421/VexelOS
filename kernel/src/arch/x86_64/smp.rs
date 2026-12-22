//! 多核 SMP（Limine `MpRequest` AP 启动）与无死锁跨核 IPI TLB Shootdown 子系统。
//!
//! 关键工程设计：
//! - **AP 核引导**：遍历 `boot::mp_response().cpus()`（上限 [`MAX_CPUS`]），跳过 BSP；
//!   为每个 AP 在永久钉扎的 `PML4[480]` 窗口 [`SMP_AP_STACK_REGION_BASE`] 分配受 Guard Page 保护的
//!   16 KiB 内核栈及独立 IST1/IST2/IST3 异常栈（无泄露、按实际发现的 AP 按需分配）；
//!   向 `cpu.goto_address` 写入 `ap_entry` 后，AP 依次同步 BSP 的 `EFER.NXE`/`CR0`/`CR4`/`CR3`/`IA32_PAT`，
//!   切换至受保护核栈、加载本核 GDT/TSS 与共享 IDT、初始化 `PerCpu`/`SYSCALL`/xAPIC/LAPIC Timer，
//!   随后进入 `cli -> poll_pending_tlb_shootdown -> sti; hlt` 无丢唤醒服务循环；
//! - **无死锁跨核 TLB Shootdown**：
//!   在获取 `SHOOTDOWN_LOCK` 与 `IrqSpinLock` 自旋循环中均调用 [`poll_pending_tlb_shootdown`]，
//!   彻底杜绝两核并发发起 Shootdown 或持锁核等待 `IF=0` 等锁核的 ABBA 死锁；
//!   单核 (`online_cpu_count() <= 1`) 时零锁零 IPI 立即快速返回。

use core::ptr::{addr_of, addr_of_mut};
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering, compiler_fence};

use crate::arch::{self, apic, cpu, gdt, idt, percpu, pit, syscall};
use crate::arch::percpu::MAX_CPUS;
use crate::boot;
use crate::mm::addr::{
    PAGE_SIZE_4K, SMP_AP_STACK_REGION_BASE, TASK_STACK_PAGES, TASK_STACK_SLOT_STRIDE,
    TASK_STACK_TOTAL_PAGES, VirtAddr,
};
use crate::mm::vma::{self, VmaArea, VmaFlags, VmaKind};
use crate::mm::{buddy, vmm};
use crate::mm::vmm::PageFlags;
use crate::serial_println;

/// 跨核 TLB Shootdown 单次请求等待上限（有界防永久挂死）。
const SHOOTDOWN_WAIT_MAX_ITERS: u64 = 50_000_000;
/// 超过该页数时在远端直接刷新整个上下文 TLB，优于大量连续 `invlpg`。
const SHOOTDOWN_MAX_INVLPG_PAGES: u64 = 32;
/// `IPI_FUNC_TEST` 等待上限。
const FUNC_TEST_WAIT_MAX_ITERS: u64 = 50_000_000;

/// 跨核 TLB Shootdown 共享请求载荷（仅在持有 `SHOOTDOWN_LOCK` 且推进 `SHOOTDOWN_SEQ` 前写入）。
struct ShootdownRequest {
    /// 目标 PML4 物理地址；`0` 表示全局/内核高半区（所有核均须失效）。
    target_pml4: AtomicU64,
    va_start: AtomicU64,
    page_count: AtomicU64,
    flush_all: AtomicBool,
    flush_global: AtomicBool,
}

impl ShootdownRequest {
    const fn new() -> Self {
        Self {
            target_pml4: AtomicU64::new(0),
            va_start: AtomicU64::new(0),
            page_count: AtomicU64::new(0),
            flush_all: AtomicBool::new(false),
            flush_global: AtomicBool::new(false),
        }
    }
}

static SHOOTDOWN_LOCK: AtomicBool = AtomicBool::new(false);
static SHOOTDOWN_SEQ: AtomicU64 = AtomicU64::new(0);
static SHOOTDOWN_REQ: ShootdownRequest = ShootdownRequest::new();
static TLB_SHOOTDOWN_TOTAL: AtomicU64 = AtomicU64::new(0);

static SMP_ACTIVE: AtomicBool = AtomicBool::new(false);
static ONLINE_CPUS: AtomicUsize = AtomicUsize::new(1);
static TOTAL_CPUS: AtomicUsize = AtomicUsize::new(1);

/// `IPI_FUNC_TEST (0xF2)` 多核自检回调槽与确认计数。
static FUNC_TEST_HOOK: AtomicUsize = AtomicUsize::new(0);
static FUNC_TEST_ACKS: AtomicUsize = AtomicUsize::new(0);

/// 每个 AP 核启动所需的静态受保护栈元数据槽。
#[derive(Clone, Copy)]
struct ApBootSlot {
    kstack_top: u64,
    ist1_top: u64,
    ist2_top: u64,
    ist3_top: u64,
}

impl ApBootSlot {
    const fn empty() -> Self {
        Self {
            kstack_top: 0,
            ist1_top: 0,
            ist2_top: 0,
            ist3_top: 0,
        }
    }
}

static mut AP_BOOT_SLOTS: [ApBootSlot; MAX_CPUS] = [ApBootSlot::empty(); MAX_CPUS];

/// 返回当前在线 CPU 总数（至少为 1）。
#[inline]
pub fn online_cpu_count() -> usize {
    ONLINE_CPUS.load(Ordering::Acquire)
}

/// 返回 Limine `MpRequest` 发现的 CPU 总数（截断至 [`MAX_CPUS`]，至少为 1）。
#[inline]
pub fn total_cpu_count() -> usize {
    TOTAL_CPUS.load(Ordering::Acquire)
}

/// 返回系统累计触发的 TLB Shootdown 总次数。
#[inline]
pub fn tlb_shootdown_total() -> u64 {
    TLB_SHOOTDOWN_TOTAL.load(Ordering::Acquire)
}

/// 仅限 `qemu-test`：读取当前全局跨核 TLB Shootdown 序列号 `SHOOTDOWN_SEQ`。
#[cfg(feature = "qemu-test")]
#[inline]
pub fn debug_shootdown_seq() -> u64 {
    SHOOTDOWN_SEQ.load(Ordering::SeqCst)
}

/// 返回指定 AP (`cpu_id in 1..MAX_CPUS`) 已分配受保护核栈的 `(kstack_top, guard_va)`。
#[inline]
pub fn ap_stack_info(cpu_id: usize) -> Option<(u64, u64)> {
    if cpu_id == 0 || cpu_id >= MAX_CPUS {
        return None;
    }
    let top = unsafe { addr_of!(AP_BOOT_SLOTS[cpu_id]).read().kstack_top };
    if top == 0 {
        return None;
    }
    let guard_va = top.saturating_sub(TASK_STACK_TOTAL_PAGES * PAGE_SIZE_4K);
    Some((top, guard_va))
}

/// 在当前 CPU 上执行本地 TLB 失效动作（绝不再入 `tlb_shootdown_*`）。
#[inline]
fn execute_local_tlb_flush(
    target_pml4: u64,
    va_start: u64,
    page_count: u64,
    flush_all: bool,
    flush_global: bool,
) {
    if flush_global {
        vmm::flush_tlb_global_local();
        return;
    }

    let cur_pml4 = vmm::active_pml4_phys().as_u64();
    let matches_space = target_pml4 == 0 || target_pml4 == cur_pml4;
    if !matches_space {
        return;
    }

    if flush_all || page_count == 0 || page_count > SHOOTDOWN_MAX_INVLPG_PAGES {
        vmm::flush_tlb_current();
    } else {
        for i in 0..page_count {
            vmm::invlpg(VirtAddr::new(va_start.wrapping_add(i * PAGE_SIZE_4K)));
        }
    }
}

/// 非阻塞轮询并处理挂起的跨核 TLB Shootdown 请求。
///
/// 供 `IrqSpinLock` 自旋等待循环、`SHOOTDOWN_LOCK` 获取循环、AP 空闲循环及 `0xF0` IPI 处理程序共享调用，
/// 保证即使某核心在 `IF=0` 下自旋等锁也能即时响应并确认 TLB Shootdown，根除 ABBA 死锁。
#[inline]
pub fn poll_pending_tlb_shootdown() {
    if !SMP_ACTIVE.load(Ordering::Acquire) {
        return;
    }
    // 严格先关中断再读取 percpu::current()，杜绝关中断前抢占迁移导致读取陈旧 CPU 的 PerCpu
    let was_irq = arch::save_and_disable_irq();
    let cpu = percpu::current();
    let seq_now = SHOOTDOWN_SEQ.load(Ordering::Acquire);
    let ack_now = cpu.tlb_ack_seq.load(Ordering::Relaxed);
    if seq_now > ack_now {
        let target_pml4 = SHOOTDOWN_REQ.target_pml4.load(Ordering::Relaxed);
        let va_start = SHOOTDOWN_REQ.va_start.load(Ordering::Relaxed);
        let page_count = SHOOTDOWN_REQ.page_count.load(Ordering::Relaxed);
        let flush_all = SHOOTDOWN_REQ.flush_all.load(Ordering::Relaxed);
        let flush_global = SHOOTDOWN_REQ.flush_global.load(Ordering::Relaxed);

        execute_local_tlb_flush(target_pml4, va_start, page_count, flush_all, flush_global);
        cpu.tlb_ack_seq.store(seq_now, Ordering::Release);
    }
    arch::restore_irq(was_irq);
}

/// IDT 向量 `0xF0` (`IPI_TLB_SHOOTDOWN`) 中断服务程序。
pub fn handle_tlb_shootdown_ipi() {
    percpu::current()
        .ipi_tlb_count
        .fetch_add(1, Ordering::Relaxed);
    poll_pending_tlb_shootdown();
    apic::eoi();
}

/// 跨核 TLB Shootdown 核心实现（支持指定范围失效或全量/全局失效）。
fn do_tlb_shootdown(
    target_pml4: u64,
    va_start: u64,
    page_count: u64,
    flush_all: bool,
    flush_global: bool,
) {
    TLB_SHOOTDOWN_TOTAL.fetch_add(1, Ordering::Relaxed);

    // 单核或 SMP 尚未上线时零锁零 IPI 立即快速返回
    if !SMP_ACTIVE.load(Ordering::Acquire) || online_cpu_count() <= 1 || !apic::is_enabled() {
        return;
    }

    crate::sync::irq_disable_push();

    // 获取 SHOOTDOWN_LOCK：等待期间持续轮询挂起请求，彻底杜绝并发 Shootdown ABBA 死锁
    while SHOOTDOWN_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        poll_pending_tlb_shootdown();
        core::hint::spin_loop();
    }

    // 多核 PCID 安全：推进全局 PCID 代际号，防止未处于 target_pml4 的远端核稍后以 NOFLUSH=1 复用陈旧 PCID TLB
    if cpu::pcide_enabled() {
        vmm::invalidate_all_pcids();
    }

    // 写入请求载荷并通过 AcqRel 递增序列号发布给所有远端 CPU
    SHOOTDOWN_REQ
        .target_pml4
        .store(target_pml4, Ordering::Relaxed);
    SHOOTDOWN_REQ.va_start.store(va_start, Ordering::Relaxed);
    SHOOTDOWN_REQ
        .page_count
        .store(page_count, Ordering::Relaxed);
    SHOOTDOWN_REQ.flush_all.store(flush_all, Ordering::Relaxed);
    SHOOTDOWN_REQ
        .flush_global
        .store(flush_global, Ordering::Relaxed);

    let target_seq = SHOOTDOWN_SEQ.fetch_add(1, Ordering::AcqRel) + 1;

    // 向除本核外的全部在线 CPU 广播 IPI_TLB_SHOOTDOWN (0xF0)
    apic::send_ipi_all_excluding_self(idt::VEC_IPI_TLB_SHOOTDOWN);

    // 与远端 IPI 飞行并行执行本核 TLB 刷新并标记本核确认
    execute_local_tlb_flush(target_pml4, va_start, page_count, flush_all, flush_global);
    let self_id = percpu::current_cpu_id();
    percpu::current()
        .tlb_ack_seq
        .store(target_seq, Ordering::Release);

    // 有界等待所有其他已纳管在线 CPU 完成本地失效并推进 tlb_ack_seq >= target_seq
    let mut iters: u64 = 0;
    'wait_all: loop {
        let mut all_acked = true;
        for cpu_id in 0..MAX_CPUS {
            if cpu_id == self_id {
                continue;
            }
            if let Some(other) = percpu::get(cpu_id)
                && other.online.load(Ordering::Acquire)
                && other.tlb_ack_seq.load(Ordering::Acquire) < target_seq
            {
                all_acked = false;
                break;
            }
        }
        if all_acked {
            break 'wait_all;
        }
        iters = iters.saturating_add(1);
        if iters >= SHOOTDOWN_WAIT_MAX_ITERS {
            serial_println!(
                "[SMP] WARNING: TLB shootdown timeout (seq={}, self_cpu={})",
                target_seq,
                self_id
            );
            break 'wait_all;
        }
        core::hint::spin_loop();
    }

    SHOOTDOWN_LOCK.store(false, Ordering::Release);
    crate::sync::irq_disable_pop();
}

/// 对指定地址空间 `[va, va + pages * 4096)` 发起跨核 TLB Shootdown（`pml4_phys == 0` 表示内核/全局高半区）。
#[inline]
pub fn tlb_shootdown_range(pml4_phys: u64, va: u64, pages: u64) {
    do_tlb_shootdown(pml4_phys, va, pages, false, false);
}

/// 发起全量跨核 TLB Shootdown（`flush_global == true` 时翻转 `CR4.PGE` 清除全局页 TLB）。
#[inline]
pub fn tlb_shootdown_all(flush_global: bool) {
    do_tlb_shootdown(0, 0, 0, true, flush_global);
}

/// IDT 向量 `0xF2` (`IPI_FUNC_TEST`) 中断服务程序：执行已注册的自检函数并原子确认。
pub fn handle_func_test_ipi() {
    let fn_ptr = FUNC_TEST_HOOK.load(Ordering::Acquire);
    if fn_ptr != 0 {
        let func: fn() = unsafe { core::mem::transmute(fn_ptr) };
        func();
    }
    FUNC_TEST_ACKS.fetch_add(1, Ordering::AcqRel);
    apic::eoi();
}

/// 在全部在线 AP（经由 `IPI_FUNC_TEST 0xF2`）与 BSP 上并发执行测试函数 `f`，返回实际执行该函数的总 CPU 数。
pub fn run_on_all_aps_and_bsp(f: fn()) -> usize {
    let online = online_cpu_count();
    let expected_aps = online.saturating_sub(1);
    if expected_aps == 0 || !apic::is_enabled() {
        f();
        return 1;
    }

    FUNC_TEST_ACKS.store(0, Ordering::Release);
    FUNC_TEST_HOOK.store(f as usize, Ordering::Release);

    apic::send_ipi_all_excluding_self(idt::VEC_IPI_FUNC_TEST);
    // BSP 与所有 AP 真正并行执行同一负载函数（例如并发锤击公平 Ticket Spinlock）
    f();

    let mut iters: u64 = 0;
    while FUNC_TEST_ACKS.load(Ordering::Acquire) < expected_aps {
        iters = iters.saturating_add(1);
        if iters >= FUNC_TEST_WAIT_MAX_ITERS {
            serial_println!(
                "[SMP] WARNING: IPI_FUNC_TEST timeout (acks={}/{})",
                FUNC_TEST_ACKS.load(Ordering::Acquire),
                expected_aps
            );
            break;
        }
        core::hint::spin_loop();
    }

    let acks = FUNC_TEST_ACKS.load(Ordering::Acquire);
    FUNC_TEST_HOOK.store(0, Ordering::Release);
    1 + acks
}

/// 在永久钉扎的 `PML4[480]` AP 栈窗口中为 AP 分配单个带底端 Guard Page 的 16 KiB 内核/IST 栈。
fn alloc_ap_guarded_stack(slot_index: usize, guard_name: &'static str, stack_name: &'static str) -> Option<u64> {
    let guard_addr = SMP_AP_STACK_REGION_BASE + (slot_index as u64) * TASK_STACK_SLOT_STRIDE;
    let stack_base = guard_addr + PAGE_SIZE_4K;
    let stack_top = guard_addr + TASK_STACK_TOTAL_PAGES * PAGE_SIZE_4K;
    let flags = PageFlags::PRESENT | PageFlags::WRITABLE | PageFlags::NO_EXECUTE;
    let k_pml4 = vmm::kernel_pml4_phys();

    let mut mapped = 0u64;
    for i in 0..TASK_STACK_PAGES {
        let va = VirtAddr::new(stack_base + i * PAGE_SIZE_4K);
        let Some(pa) = buddy::alloc_frame_zeroed() else {
            for j in 0..mapped {
                if let Ok(undo_pa) = vmm::unmap_4k_in(k_pml4, VirtAddr::new(stack_base + j * PAGE_SIZE_4K)) {
                    buddy::free_frame(undo_pa);
                }
            }
            return None;
        };
        if vmm::map_4k_in(k_pml4, va, pa, flags).is_err() {
            buddy::free_frame(pa);
            for j in 0..mapped {
                if let Ok(undo_pa) = vmm::unmap_4k_in(k_pml4, VirtAddr::new(stack_base + j * PAGE_SIZE_4K)) {
                    buddy::free_frame(undo_pa);
                }
            }
            return None;
        }
        mapped += 1;
    }

    let _ = vma::insert(VmaArea {
        start: guard_addr,
        end: stack_base,
        kind: VmaKind::Guard,
        flags: VmaFlags::EMPTY,
        name: guard_name,
    });
    let _ = vma::insert(VmaArea {
        start: stack_base,
        end: stack_top,
        kind: VmaKind::KernelStack,
        flags: VmaFlags::READ | VmaFlags::WRITE,
        name: stack_name,
    });
    Some(stack_top)
}

/// 回滚释放指定槽位已分配的 AP 受保护栈映射、VMA 记录与 Buddy 物理帧（用于 AP 多栈分配中途 OOM 清理）。
fn free_ap_guarded_stack(slot_index: usize) {
    let guard_addr = SMP_AP_STACK_REGION_BASE + (slot_index as u64) * TASK_STACK_SLOT_STRIDE;
    let stack_base = guard_addr + PAGE_SIZE_4K;
    let k_pml4 = vmm::kernel_pml4_phys();
    let _ = vma::remove(stack_base);
    let _ = vma::remove(guard_addr);
    for i in 0..TASK_STACK_PAGES {
        let va = VirtAddr::new(stack_base + i * PAGE_SIZE_4K);
        if let Ok(pa) = vmm::unmap_4k_in(k_pml4, va) {
            buddy::free_frame(pa);
        }
    }
}

/// Limine `MpRequest` AP 裸入口：同步 BSP 控制寄存器与 `CR3`，随后切换至受保护核栈进入 [`ap_rust_main`]。
unsafe extern "C" fn ap_entry(limine_cpu: &limine::mp::Cpu) -> ! {
    arch::cli();

    let cpu_id = limine_cpu.extra.load(Ordering::Acquire) as usize;
    let lapic_id = limine_cpu.lapic_id;
    let slot = unsafe { addr_of!(AP_BOOT_SLOTS[cpu_id]).read() };

    // 1. 同步 EFER.NXE / CR0 / CR4 (PGE/SMEP/PCIDE) / IA32_PAT 并加载主内核 CR3
    let k_pml4 = vmm::kernel_pml4_phys().as_u64();
    unsafe {
        cpu::init_ap(k_pml4);
    }

    // 2. 切换 RSP 至本 AP 专属受保护内核栈并跳转 ap_rust_main（保持 System V 16 字节对齐）
    unsafe {
        core::arch::asm!(
            "mov rsp, {stack_top}",
            "xor rbp, rbp",
            "mov rdi, {cpu_id}",
            "mov rsi, {lapic_id}",
            "call {entry}",
            "2: cli; hlt; jmp 2b",
            stack_top = in(reg) slot.kstack_top,
            cpu_id = in(reg) cpu_id as u64,
            lapic_id = in(reg) lapic_id as u64,
            entry = sym ap_rust_main,
            options(noreturn)
        );
    }
}

/// AP 核在专属受保护内核栈上执行的完整初始化与服务空闲循环。
extern "C" fn ap_rust_main(cpu_id: usize, lapic_id_u64: u64) -> ! {
    let lapic_id = lapic_id_u64 as u32;
    let slot = unsafe { addr_of!(AP_BOOT_SLOTS[cpu_id]).read() };
    let k_pml4 = vmm::kernel_pml4_phys().as_u64();

    // 2. 加载本 AP 独立 GDT + TSS (0x28) 与共享 256 项 IDT
    unsafe {
        gdt::init_ap(
            cpu_id,
            slot.kstack_top,
            slot.ist1_top,
            slot.ist2_top,
            slot.ist3_top,
        );
    }
    idt::load_idt();

    // 3. 初始化本 AP 的 PerCpu (IA32_GS_BASE) 与 SYSCALL/SYSRET MSR
    unsafe {
        percpu::init_ap(cpu_id, lapic_id, slot.kstack_top, k_pml4);
    }
    syscall::init_ap(cpu_id);

    // 4. 启用本 AP 的 xAPIC 与周期性 LAPIC 定时器 (0x40, ~100Hz)，并注入 AP LAPIC ID 启动熵
    apic::init_ap(cpu_id);
    crate::arch::random::mix_entropy(((lapic_id as u64) << 32) | (cpu_id as u64));

    // 5. 按严格无空窗四步顺序发布本 AP 上线并同步跨核 TLB Shootdown 基线：
    //    ① 先发布 online / ONLINE_CPUS / SMP_ACTIVE（确保此后任何他核发起的新一轮 Shootdown 必覆盖本核并发送 0xF0 IPI）；
    //    ② 在本地刷新 TLB 之前快照 SHOOTDOWN_SEQ；
    //    ③ 执行本地全量 TLB 刷新（含 Global 页，清除 ap_entry 装载 CR3 以来可能预取的一切旧 TLB 条目）；
    //    ④ 单调不回退发布 tlb_ack_seq 并立即轮询一次挂起 Shootdown 请求。
    let me = percpu::current();
    me.online.store(true, Ordering::SeqCst);
    ONLINE_CPUS.fetch_add(1, Ordering::AcqRel);
    // 即使慢速 AP 晚于 BSP 200-tick 等待窗口才完成上线，也必须立即置位 SMP_ACTIVE 以启用跨核 TLB Shootdown
    SMP_ACTIVE.store(true, Ordering::SeqCst);
    let seq_snap = SHOOTDOWN_SEQ.load(Ordering::SeqCst);
    vmm::flush_tlb_global_local();
    me.tlb_ack_seq.fetch_max(seq_snap, Ordering::AcqRel);
    poll_pending_tlb_shootdown();

    while !crate::sched::is_active() {
        arch::cli();
        poll_pending_tlb_shootdown();
        if crate::sched::is_active() {
            arch::sti();
            break;
        }
        compiler_fence(Ordering::SeqCst);
        unsafe {
            core::arch::asm!("sti; hlt", options(nostack));
        }
    }

    crate::sched::init_ap(cpu_id);
}

/// 判定 BSP 等待 AP 上线循环是否已达到超时边界：
/// - 当 PIT 正常走字（`now_tick > start_tick`）时，严格以 `200` 个 PIT tick（完整 2 秒）为准；
/// - 仅当 PIT 异常停滞未走字（`now_tick == start_tick`）时，使用 `spins >= 100_000_000` 兜底跳出。
#[inline]
pub(crate) fn should_stop_ap_boot_wait(start_tick: u64, now_tick: u64, spins: u64) -> bool {
    now_tick.saturating_sub(start_tick) >= 200 || (now_tick == start_tick && spins >= 100_000_000)
}

/// 枚举 Limine `MpRequest` 并启动全部 AP 核（兼容 `-smp 1` 与 `-smp N`）。
pub fn init() {
    ONLINE_CPUS.store(1, Ordering::Release);

    if !apic::is_enabled() {
        TOTAL_CPUS.store(1, Ordering::Release);
        SMP_ACTIVE.store(false, Ordering::Release);
        serial_println!("[VexelOS] SMP: online=1/1 cpus (8259A PIC fallback)");
        return;
    }

    let Some(mp) = boot::mp_response() else {
        TOTAL_CPUS.store(1, Ordering::Release);
        SMP_ACTIVE.store(false, Ordering::Release);
        serial_println!(
            "[VexelOS] SMP: online=1/1 cpus (xAPIC+IOAPIC, LAPIC timer 100Hz)"
        );
        return;
    };

    let bsp_lapic_id = mp.bsp_lapic_id();
    let cpus = mp.cpus();
    let discovered = cpus.len().clamp(1, MAX_CPUS);
    TOTAL_CPUS.store(discovered, Ordering::Release);

    let mut launched: usize = 0;
    let mut next_cpu_id: usize = 1;

    for &limine_cpu in cpus {
        if limine_cpu.lapic_id == bsp_lapic_id {
            continue;
        }
        if limine_cpu.lapic_id > 0xFF {
            serial_println!(
                "[SMP] Skipping AP with lapic_id={:#x} (> 0xFF; x2APIC required for >8-bit APIC ID)",
                limine_cpu.lapic_id
            );
            continue;
        }
        if next_cpu_id >= MAX_CPUS {
            break;
        }
        let cpu_id = next_cpu_id;
        let base_slot = (cpu_id - 1) * 4;

        let Some(kstack_top) =
            alloc_ap_guarded_stack(base_slot, "ap.kstack.guard", "ap.kstack")
        else {
            serial_println!("[SMP] Failed to allocate guarded kernel stack for AP {}", cpu_id);
            break;
        };
        let Some(ist1_top) = alloc_ap_guarded_stack(base_slot + 1, "ap.ist1.guard", "ap.ist1") else {
            serial_println!("[SMP] Failed to allocate IST1 stack for AP {}", cpu_id);
            free_ap_guarded_stack(base_slot);
            break;
        };
        let Some(ist2_top) = alloc_ap_guarded_stack(base_slot + 2, "ap.ist2.guard", "ap.ist2") else {
            serial_println!("[SMP] Failed to allocate IST2 stack for AP {}", cpu_id);
            free_ap_guarded_stack(base_slot + 1);
            free_ap_guarded_stack(base_slot);
            break;
        };
        let Some(ist3_top) = alloc_ap_guarded_stack(base_slot + 3, "ap.ist3.guard", "ap.ist3") else {
            serial_println!("[SMP] Failed to allocate IST3 stack for AP {}", cpu_id);
            free_ap_guarded_stack(base_slot + 2);
            free_ap_guarded_stack(base_slot + 1);
            free_ap_guarded_stack(base_slot);
            break;
        };

        unsafe {
            addr_of_mut!(AP_BOOT_SLOTS[cpu_id]).write(ApBootSlot {
                kstack_top,
                ist1_top,
                ist2_top,
                ist3_top,
            });
        }
        limine_cpu.extra.store(cpu_id as u64, Ordering::Release);
        limine_cpu.goto_address.write(ap_entry);

        launched += 1;
        next_cpu_id += 1;
    }

    let expected_online = 1 + launched;
    if launched > 0 {
        // 有界等待所有已唤醒 AP 完成上线（PIT 正常走字时等待最多 200 ticks ≈ 2 秒；PIT 停滞时按自旋上限兜底）
        let start_tick = pit::ticks();
        let mut spins: u64 = 0;
        while ONLINE_CPUS.load(Ordering::Acquire) < expected_online {
            let now_tick = pit::ticks();
            if should_stop_ap_boot_wait(start_tick, now_tick, spins) {
                break;
            }
            spins = spins.saturating_add(1);
            core::hint::spin_loop();
        }
    }

    let online = ONLINE_CPUS.load(Ordering::Acquire);
    if online > 1 {
        SMP_ACTIVE.store(true, Ordering::Release);
    }

    serial_println!(
        "[VexelOS] SMP: online={}/{} cpus (xAPIC+IOAPIC, LAPIC timer 100Hz)",
        online,
        discovered
    );
}
