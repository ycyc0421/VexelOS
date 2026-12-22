//! RISC-V 64 多核 SMP（Limine `MpRequest` AP 唤醒）、多路复用 SSIP IPI 与无死锁跨核 TLB Shootdown。
//!
//! 关键工程设计：
//! - **单一 SSIP 向量多路复用**：RISC-V 仅提供一个 S-mode 软件中断 (SSIP, `scause = 1<<63|1`)；
//!   发送方先在目标 `PerCpu.pending_ipi_mask` 原子置位（`RESCHED`/`TLB_SHOOTDOWN`/`FUNC_TEST`/`HALT`），
//!   随后经 OpenSBI `sbi::send_ipi` 触发 SSIP；接收方清除 `sip.SSIP` 并 `swap(0)` 按位分发；
//! - **AP 核唤醒**：遍历 `boot::mp_response().cpus()`，在永久钉扎的 `L2[496]` 窗口分配带 Guard Page 的
//!   16 KiB 受保护核栈，向 `limine_cpu.goto_address` 写入 `ap_entry`，同步 Sv39 `satp`、`scounteren=7`、
//!   `sstatus.FS=0`、`stvec`、`tp/sscratch`、100 Hz SBI Timer 后进入四步无空窗上线协议；
//! - **无死锁跨核 TLB Shootdown**：完全复用经验证的 `SHOOTDOWN_SEQ` + `poll_pending_tlb_shootdown` 协议。

use core::ptr::{addr_of, addr_of_mut};
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering, compiler_fence};

use crate::arch::percpu::{self, MAX_CPUS};
use crate::arch::riscv64::{csr, plic, sbi, timer, trap};
use crate::boot;
use crate::mm::addr::{
    PAGE_SIZE_4K, SMP_AP_STACK_REGION_BASE, TASK_STACK_PAGES, TASK_STACK_SLOT_STRIDE,
    TASK_STACK_TOTAL_PAGES, VirtAddr,
};
use crate::mm::vma::{self, VmaArea, VmaFlags, VmaKind};
use crate::mm::vmm::{self, PageFlags};
use crate::mm::buddy;
use crate::serial_println;

/// `PerCpu.pending_ipi_mask` 原子位定义。
pub const IPI_BIT_TLB_SHOOTDOWN: u8 = 1 << 0;
pub const IPI_BIT_RESCHED: u8 = 1 << 1;
pub const IPI_BIT_FUNC_TEST: u8 = 1 << 2;
pub const IPI_BIT_HALT: u8 = 1 << 3;

const SHOOTDOWN_WAIT_MAX_ITERS: u64 = 50_000_000;
const SHOOTDOWN_MAX_INVLPG_PAGES: u64 = 32;
const FUNC_TEST_WAIT_MAX_ITERS: u64 = 50_000_000;

struct ShootdownRequest {
    target_root: AtomicU64,
    va_start: AtomicU64,
    page_count: AtomicU64,
    flush_all: AtomicBool,
    flush_global: AtomicBool,
}

impl ShootdownRequest {
    const fn new() -> Self {
        Self {
            target_root: AtomicU64::new(0),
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

static FUNC_TEST_HOOK: AtomicUsize = AtomicUsize::new(0);
static FUNC_TEST_ACKS: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Copy)]
struct ApBootSlot {
    kstack_top: u64,
}

impl ApBootSlot {
    const fn empty() -> Self {
        Self { kstack_top: 0 }
    }
}

static mut AP_BOOT_SLOTS: [ApBootSlot; MAX_CPUS] = [ApBootSlot::empty(); MAX_CPUS];

#[inline]
pub fn online_cpu_count() -> usize {
    ONLINE_CPUS.load(Ordering::Acquire)
}

#[inline]
pub fn total_cpu_count() -> usize {
    TOTAL_CPUS.load(Ordering::Acquire)
}

#[inline]
pub fn tlb_shootdown_total() -> u64 {
    TLB_SHOOTDOWN_TOTAL.load(Ordering::Acquire)
}

#[cfg(feature = "qemu-test")]
#[inline]
pub fn debug_shootdown_seq() -> u64 {
    SHOOTDOWN_SEQ.load(Ordering::SeqCst)
}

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

#[inline]
const fn vector_to_ipi_bit(vector: u8) -> u8 {
    match vector {
        trap::VEC_IPI_TLB_SHOOTDOWN => IPI_BIT_TLB_SHOOTDOWN,
        trap::VEC_IPI_RESCHED => IPI_BIT_RESCHED,
        trap::VEC_IPI_FUNC_TEST => IPI_BIT_FUNC_TEST,
        trap::VEC_IPI_HALT => IPI_BIT_HALT,
        _ => 0,
    }
}

/// 向单个目标逻辑 CPU 发送指定位图的软件 IPI（写入 `pending_ipi_mask` 后调 `sbi::send_ipi`）。
#[inline]
pub fn send_ipi_to_cpu(target_cpu: usize, ipi_bit: u8) {
    if ipi_bit == 0 {
        return;
    }
    if let Some(pcpu) = percpu::get(target_cpu)
        && pcpu.online.load(Ordering::Acquire)
    {
        pcpu.pending_ipi_mask.fetch_or(ipi_bit, Ordering::Release);
        let hart_id = pcpu.lapic_id as u64;
        let _ = sbi::send_ipi(1u64, hart_id);
    }
}

/// 向除当前 CPU 外的所有在线 CPU 广播指定向量的软件 IPI。
pub fn send_ipi_all_excluding_self(vector: u8) {
    let bit = vector_to_ipi_bit(vector);
    if bit == 0 {
        return;
    }
    let self_id = percpu::current_cpu_id();
    let mut hart_mask: u64 = 0;
    let mut any_high_hart = false;

    for cpu_id in 0..MAX_CPUS {
        if cpu_id == self_id {
            continue;
        }
        if let Some(other) = percpu::get(cpu_id)
            && other.online.load(Ordering::Acquire)
        {
            other.pending_ipi_mask.fetch_or(bit, Ordering::Release);
            let h = other.lapic_id as u64;
            if h < 64 {
                hart_mask |= 1u64 << h;
            } else {
                any_high_hart = true;
                let _ = sbi::send_ipi(1u64, h);
            }
        }
    }
    if hart_mask != 0 {
        let _ = sbi::send_ipi(hart_mask, 0);
    } else if !any_high_hart {
        // 无在线兄弟核
    }
}

/// SSIP (`scause = 1<<63 | 1`) 软件中断处理程序：先清 `sip.SSIP`，再原子取走并按位分发 `pending_ipi_mask`。
pub fn handle_software_ipi() {
    unsafe {
        csr::clear_sip(csr::SIE_SSIE);
    }
    let cur = percpu::current();
    let mask = cur.pending_ipi_mask.swap(0, Ordering::AcqRel);

    if (mask & IPI_BIT_HALT) != 0 {
        crate::hlt_loop();
    }
    if (mask & IPI_BIT_TLB_SHOOTDOWN) != 0 {
        cur.ipi_tlb_count.fetch_add(1, Ordering::Relaxed);
        poll_pending_tlb_shootdown();
    }
    if (mask & IPI_BIT_FUNC_TEST) != 0 {
        let fn_ptr = FUNC_TEST_HOOK.load(Ordering::Acquire);
        if fn_ptr != 0 {
            let func: fn() = unsafe { core::mem::transmute(fn_ptr) };
            func();
        }
        FUNC_TEST_ACKS.fetch_add(1, Ordering::AcqRel);
    }
    if (mask & IPI_BIT_RESCHED) != 0 {
        cur.ipi_resched_count.fetch_add(1, Ordering::Relaxed);
        cur.need_resched.store(true, Ordering::Release);
        if crate::sched::is_active()
            && cur.sched_ready.load(Ordering::Acquire)
            && crate::sync::spinlock::irq_disable_depth() == 0
        {
            crate::sched::preempt_from_irq();
        }
    }
}

#[inline]
fn execute_local_tlb_flush(
    target_root: u64,
    va_start: u64,
    page_count: u64,
    flush_all: bool,
    flush_global: bool,
) {
    if flush_global {
        vmm::flush_tlb_global_local();
        return;
    }

    let cur_root = vmm::active_pml4_phys().as_u64();
    let matches_space = target_root == 0 || target_root == cur_root;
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

/// 非阻塞轮询并响应挂起的跨核 TLB Shootdown 请求（供 `IrqSpinLock` 与等锁循环调用，根除 ABBA 死锁）。
#[inline]
pub fn poll_pending_tlb_shootdown() {
    if !SMP_ACTIVE.load(Ordering::Acquire) {
        return;
    }
    let was_irq = crate::arch::save_and_disable_irq();
    let cpu = percpu::current();
    let seq_now = SHOOTDOWN_SEQ.load(Ordering::Acquire);
    let ack_now = cpu.tlb_ack_seq.load(Ordering::Relaxed);
    if seq_now > ack_now {
        let target_root = SHOOTDOWN_REQ.target_root.load(Ordering::Relaxed);
        let va_start = SHOOTDOWN_REQ.va_start.load(Ordering::Relaxed);
        let page_count = SHOOTDOWN_REQ.page_count.load(Ordering::Relaxed);
        let flush_all = SHOOTDOWN_REQ.flush_all.load(Ordering::Relaxed);
        let flush_global = SHOOTDOWN_REQ.flush_global.load(Ordering::Relaxed);

        execute_local_tlb_flush(target_root, va_start, page_count, flush_all, flush_global);
        cpu.tlb_ack_seq.store(seq_now, Ordering::Release);
    }
    crate::arch::restore_irq(was_irq);
}

fn do_tlb_shootdown(
    target_root: u64,
    va_start: u64,
    page_count: u64,
    flush_all: bool,
    flush_global: bool,
) {
    TLB_SHOOTDOWN_TOTAL.fetch_add(1, Ordering::Relaxed);

    if !SMP_ACTIVE.load(Ordering::Acquire) || online_cpu_count() <= 1 {
        return;
    }

    crate::sync::irq_disable_push();

    while SHOOTDOWN_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        poll_pending_tlb_shootdown();
        core::hint::spin_loop();
    }

    if csr::pcide_enabled() {
        vmm::invalidate_all_pcids();
    }

    SHOOTDOWN_REQ.target_root.store(target_root, Ordering::Relaxed);
    SHOOTDOWN_REQ.va_start.store(va_start, Ordering::Relaxed);
    SHOOTDOWN_REQ.page_count.store(page_count, Ordering::Relaxed);
    SHOOTDOWN_REQ.flush_all.store(flush_all, Ordering::Relaxed);
    SHOOTDOWN_REQ.flush_global.store(flush_global, Ordering::Relaxed);

    let target_seq = SHOOTDOWN_SEQ.fetch_add(1, Ordering::AcqRel) + 1;

    send_ipi_all_excluding_self(trap::VEC_IPI_TLB_SHOOTDOWN);

    execute_local_tlb_flush(target_root, va_start, page_count, flush_all, flush_global);
    let self_id = percpu::current_cpu_id();
    percpu::current()
        .tlb_ack_seq
        .store(target_seq, Ordering::Release);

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
                "[SMP] WARNING: RV64 TLB shootdown timeout (seq={}, self_cpu={})",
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

#[inline]
pub fn tlb_shootdown_range(root_phys: u64, va: u64, pages: u64) {
    do_tlb_shootdown(root_phys, va, pages, false, false);
}

#[inline]
pub fn tlb_shootdown_all(flush_global: bool) {
    do_tlb_shootdown(0, 0, 0, true, flush_global);
}

/// 在全部在线 AP（经由 SSIP `IPI_BIT_FUNC_TEST`）与 BSP 上并发执行函数 `f`。
pub fn run_on_all_aps_and_bsp(f: fn()) -> usize {
    let online = online_cpu_count();
    let expected_aps = online.saturating_sub(1);
    if expected_aps == 0 {
        f();
        return 1;
    }

    FUNC_TEST_ACKS.store(0, Ordering::Release);
    FUNC_TEST_HOOK.store(f as usize, Ordering::Release);

    send_ipi_all_excluding_self(trap::VEC_IPI_FUNC_TEST);
    f();

    let mut iters: u64 = 0;
    while FUNC_TEST_ACKS.load(Ordering::Acquire) < expected_aps {
        iters = iters.saturating_add(1);
        if iters >= FUNC_TEST_WAIT_MAX_ITERS {
            serial_println!(
                "[SMP] WARNING: RV64 IPI_FUNC_TEST timeout (acks={}/{})",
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

fn alloc_ap_guarded_stack(
    slot_index: usize,
    guard_name: &'static str,
    stack_name: &'static str,
) -> Option<u64> {
    let guard_addr = SMP_AP_STACK_REGION_BASE + (slot_index as u64) * TASK_STACK_SLOT_STRIDE;
    let stack_base = guard_addr + PAGE_SIZE_4K;
    let stack_top = guard_addr + TASK_STACK_TOTAL_PAGES * PAGE_SIZE_4K;
    let flags = PageFlags::PRESENT | PageFlags::WRITABLE | PageFlags::NO_EXECUTE;
    let k_root = vmm::kernel_pml4_phys();

    let mut mapped = 0u64;
    for i in 0..TASK_STACK_PAGES {
        let va = VirtAddr::new(stack_base + i * PAGE_SIZE_4K);
        let Some(pa) = buddy::alloc_frame_zeroed() else {
            for j in 0..mapped {
                if let Ok(undo_pa) =
                    vmm::unmap_4k_in(k_root, VirtAddr::new(stack_base + j * PAGE_SIZE_4K))
                {
                    buddy::free_frame(undo_pa);
                }
            }
            return None;
        };
        if vmm::map_4k_in(k_root, va, pa, flags).is_err() {
            buddy::free_frame(pa);
            for j in 0..mapped {
                if let Ok(undo_pa) =
                    vmm::unmap_4k_in(k_root, VirtAddr::new(stack_base + j * PAGE_SIZE_4K))
                {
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

/// Limine `MpRequest` AP 入口：同步 Sv39 `satp` 与 CSR 加固，切换至受保护核栈进入 `ap_rust_main`。
unsafe extern "C" fn ap_entry(limine_cpu: &limine::mp::Cpu) -> ! {
    crate::arch::cli();

    let cpu_id = limine_cpu.extra.load(Ordering::Acquire) as usize;
    let hart_id = limine_cpu.hartid;
    let slot = unsafe { addr_of!(AP_BOOT_SLOTS[cpu_id]).read() };
    let k_root = vmm::kernel_pml4_phys().as_u64();

    unsafe {
        csr::init_ap(k_root);
        core::arch::asm!(
            "mv sp, t0",
            "mv s0, zero",
            "call {entry}",
            "2: csrc sstatus, 2; wfi; j 2b",
            in("t0") slot.kstack_top,
            in("a0") cpu_id as u64,
            in("a1") hart_id,
            entry = sym ap_rust_main,
            options(noreturn)
        );
    }
}

extern "C" fn ap_rust_main(cpu_id: usize, hart_id_u64: u64) -> ! {
    let hart_id = hart_id_u64 as u32;
    let slot = unsafe { addr_of!(AP_BOOT_SLOTS[cpu_id]).read() };
    let k_root = vmm::kernel_pml4_phys().as_u64();

    // 1. 安装共享 stvec 陷阱入口并建立本 AP 的 PerCpu (tp = &PER_CPU[cpu_id], sscratch = 0)
    trap::init();
    unsafe {
        crate::arch::riscv64::percpu::init_ap(cpu_id, hart_id, slot.kstack_top, k_root);
    }

    // 2. 配置 PLIC（屏蔽 AP 外部设备中断，集中至 BSP）与启用 SSIE + 100 Hz SBI Timer
    plic::init_ap(hart_id);
    unsafe {
        csr::set_sie(csr::SIE_SSIE);
    }
    timer::init_ap(cpu_id);
    crate::arch::random::mix_entropy(((hart_id as u64) << 32) | (cpu_id as u64));

    // 3. 四步无空窗上线协议并同步跨核 TLB Shootdown 基线
    let me = percpu::current();
    me.online.store(true, Ordering::SeqCst);
    ONLINE_CPUS.fetch_add(1, Ordering::AcqRel);
    SMP_ACTIVE.store(true, Ordering::SeqCst);
    let seq_snap = SHOOTDOWN_SEQ.load(Ordering::SeqCst);
    vmm::flush_tlb_global_local();
    me.tlb_ack_seq.fetch_max(seq_snap, Ordering::AcqRel);
    poll_pending_tlb_shootdown();

    while !crate::sched::is_active() {
        crate::arch::cli();
        poll_pending_tlb_shootdown();
        if crate::sched::is_active() {
            crate::arch::sti();
            break;
        }
        compiler_fence(Ordering::SeqCst);
        crate::arch::enable_irq_and_halt();
    }

    crate::sched::init_ap(cpu_id);
}

#[inline]
pub(crate) fn should_stop_ap_boot_wait(start_tick: u64, now_tick: u64, spins: u64) -> bool {
    now_tick.saturating_sub(start_tick) >= 200 || (now_tick == start_tick && spins >= 100_000_000)
}

/// 枚举 Limine `MpRequest` 并唤醒全部 RISC-V AP harts。
pub fn init() {
    ONLINE_CPUS.store(1, Ordering::Release);

    // BSP 开启 SSIE 以接收跨核软件 IPI
    unsafe {
        csr::set_sie(csr::SIE_SSIE);
    }

    let Some(mp) = boot::mp_response() else {
        TOTAL_CPUS.store(1, Ordering::Release);
        SMP_ACTIVE.store(false, Ordering::Release);
        serial_println!("[VexelOS] SMP: online=1/1 cpus (OpenSBI+PLIC, SBI Timer 100Hz)");
        return;
    };

    let bsp_hartid = mp.bsp_hartid();
    let cpus = mp.cpus();
    let discovered = cpus.len().clamp(1, MAX_CPUS);
    TOTAL_CPUS.store(discovered, Ordering::Release);

    let mut launched: usize = 0;
    let mut next_cpu_id: usize = 1;

    for &limine_cpu in cpus {
        if limine_cpu.hartid == bsp_hartid {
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

        unsafe {
            addr_of_mut!(AP_BOOT_SLOTS[cpu_id]).write(ApBootSlot { kstack_top });
        }
        limine_cpu.extra.store(cpu_id as u64, Ordering::Release);
        limine_cpu.goto_address.write(ap_entry);

        launched += 1;
        next_cpu_id += 1;
    }

    let expected_online = 1 + launched;
    if launched > 0 {
        let start_tick = timer::ticks();
        let mut spins: u64 = 0;
        while ONLINE_CPUS.load(Ordering::Acquire) < expected_online {
            let now_tick = timer::ticks();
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
        "[VexelOS] SMP: online={}/{} cpus (OpenSBI+PLIC, SBI Timer 100Hz)",
        online,
        discovered
    );
}
