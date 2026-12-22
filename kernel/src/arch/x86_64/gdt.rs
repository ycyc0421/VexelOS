//! x86_64 每 CPU 全局描述符表（GDT）与任务状态段（TSS / IST）模块。
//!
//! 本模块严格按照 x86_64 `SYSCALL` / `SYSRET` 硬件规范为每个逻辑核 (`0..MAX_CPUS`) 维护独立 GDT 与 TSS：
//! - `0x00`: Null 描述符
//! - `0x08`: Kernel Code64 (DPL 0, `L=1`, RX)
//! - `0x10`: Kernel Data   (DPL 0, RW)
//! - `0x18`: User Data     (DPL 3, RW)   — 配合 `STAR[63:48] = 0x10` 时 `SYSRET` 加载 `SS = 0x18 | 3`
//! - `0x20`: User Code64   (DPL 3, `L=1`, RX) — `SYSRET` 加载 `CS = 0x20 | 3`
//! - `0x28`: 16 字节 64-bit TSS 系统描述符（指向本核 `TSS[cpu_id]`，占用索引 5 与 6）
//!
//! 每个 CPU 的 TSS 独立配置三个专用异常栈：
//! - `IST1` (`#DF` Double Fault) — BSP 在 VMM 就绪后动态迁移至带底端 Guard Page 的 20 KiB 区域；AP 由 SMP 启动分配
//! - `IST2` (`#NMI` Non-Maskable Interrupt)
//! - `IST3` (`#MC` Machine Check)

use core::arch::asm;
use core::mem::size_of;
use core::ptr::{addr_of, addr_of_mut};
use core::sync::atomic::{AtomicU64, Ordering};

use crate::arch::percpu::{self, MAX_CPUS};

/// 内核 64-bit 代码段选择子（索引 1，RPL 0）。
pub const KERNEL_CS: u16 = 0x08;
/// 内核数据段选择子（索引 2，RPL 0）。
pub const KERNEL_DS: u16 = 0x10;
/// 用户数据段选择子（索引 3，RPL 3）。
#[allow(dead_code)]
pub const USER_DS: u16 = 0x18 | 3;
/// 用户 64-bit 代码段选择子（索引 4，RPL 3）。
#[allow(dead_code)]
pub const USER_CS: u16 = 0x20 | 3;
/// 64-bit TSS 描述符选择子（索引 5..=6，RPL 0）。
pub const TSS_SELECTOR: u16 = 0x28;

/// IST1 索引（`#DF` Double Fault）。
pub const IST_DOUBLE_FAULT: u8 = 1;
/// IST2 索引（`#NMI` Non-Maskable Interrupt）。
pub const IST_NMI: u8 = 2;
/// IST3 索引（`#MC` Machine Check）。
pub const IST_MACHINE_CHECK: u8 = 3;

/// 每个早期静态 IST 异常栈的容量（16 KiB）。
pub const IST_STACK_SIZE: usize = 16 * 1024;

/// 16 字节对齐的静态异常栈容器（仅用于 BSP 早期启动，AP 动态按需分配带 Guard Page 的栈）。
#[repr(C, align(16))]
struct AlignedStack([u8; IST_STACK_SIZE]);

static mut IST1_BOOT_STACK: AlignedStack = AlignedStack([0; IST_STACK_SIZE]);
static mut IST2_STACK: AlignedStack = AlignedStack([0; IST_STACK_SIZE]);
static mut IST3_STACK: AlignedStack = AlignedStack([0; IST_STACK_SIZE]);

/// 64-bit x86_64 任务状态段（TSS，精确 104 字节硬件布局）。
#[repr(C, packed)]
struct TaskStateSegment {
    reserved1: u32,
    rsp: [u64; 3],
    reserved2: u64,
    ist: [u64; 7],
    reserved3: u64,
    reserved4: u16,
    iomap_base: u16,
}

impl TaskStateSegment {
    const fn new() -> Self {
        Self {
            reserved1: 0,
            rsp: [0; 3],
            reserved2: 0,
            ist: [0; 7],
            reserved3: 0,
            reserved4: 0,
            iomap_base: size_of::<TaskStateSegment>() as u16,
        }
    }
}

/// GDT 精确条目数（7 个 `u64`：Null + 4 个段描述符 + 16 字节 TSS 占 2 槽，共 56 字节，无填充空槽）。
const GDT_ENTRY_COUNT: usize = 7;
/// GDT 有效字节长度（`7 * 8 = 56` 字节，GDTR limit = `55`）。
const GDT_BYTE_LEN: usize = GDT_ENTRY_COUNT * size_of::<u64>();

/// 7 槽位 GDT 表（0..4 为标准 8 字节段描述符，5..6 共同构成 16 字节 TSS 描述符）。
#[repr(C, align(16))]
struct GdtTable([u64; GDT_ENTRY_COUNT]);

impl GdtTable {
    const fn new() -> Self {
        Self([
            0x0000_0000_0000_0000, // 0x00: Null
            0x00AF_9A00_0000_FFFF, // 0x08: Kernel Code64 (DPL=0, L=1, P=1, RX)
            0x00CF_9200_0000_FFFF, // 0x10: Kernel Data   (DPL=0, P=1, RW)
            0x00CF_F200_0000_FFFF, // 0x18: User Data     (DPL=3, P=1, RW)
            0x00AF_FA00_0000_FFFF, // 0x20: User Code64   (DPL=3, L=1, P=1, RX)
            0x0000_0000_0000_0000, // 0x28: TSS low  (filled at runtime)
            0x0000_0000_0000_0000, // 0x30: TSS high (filled at runtime)
        ])
    }
}

/// `lgdt` 指令使用的 10 字节 GDTR 描述符指针。
#[repr(C, packed)]
struct DescriptorTablePointer {
    limit: u16,
    base: u64,
}

static mut TSS: [TaskStateSegment; MAX_CPUS] = [const { TaskStateSegment::new() }; MAX_CPUS];
static mut GDT: [GdtTable; MAX_CPUS] = [const { GdtTable::new() }; MAX_CPUS];

/// 记录每个 CPU 当前活跃的 `TSS[cpu_id].ist[0]` (`#DF`) 栈顶地址供诊断与自检读取。
static ACTIVE_IST1_TOP: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
/// 记录每个 CPU 当前活跃的 `TSS[cpu_id].rsp[0]`（内核栈顶）供诊断与自检读取。
static ACTIVE_RSP0_TOP: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

/// 构造 16 字节 64-bit Available TSS 系统描述符（Type = `0x9`, `P=1`, `S=0`, `DPL=0`）。
const fn encode_tss_descriptor(base: u64, limit: u32) -> (u64, u64) {
    let lim = limit as u64;
    let low = (lim & 0xFFFF)
        | ((base & 0x00FF_FFFF) << 16)
        | (0x89u64 << 40)
        | (((lim >> 16) & 0xF) << 48)
        | (((base >> 24) & 0xFF) << 56);
    let high = base >> 32;
    (low, high)
}

/// 为指定逻辑 CPU 装填 `TSS[cpu_id]` 与 `GDT[cpu_id]` 并执行 `lgdt` + 段重载 + `ltr 0x28`。
///
/// 注意：`mov gs, 0` 会清零 `IA32_GS_BASE`，因此必须先于 `percpu::init_bsp` / `percpu::init_ap` 调用。
unsafe fn load_cpu_gdt_tss(
    cpu_id: usize,
    rsp0: u64,
    ist1_top: u64,
    ist2_top: u64,
    ist3_top: u64,
) {
    assert!(cpu_id < MAX_CPUS, "gdt: cpu_id out of range");
    assert!(rsp0.is_multiple_of(16), "gdt: rsp0 must be 16-byte aligned");
    assert!(ist1_top.is_multiple_of(16), "gdt: ist1 must be 16-byte aligned");
    assert!(ist2_top.is_multiple_of(16), "gdt: ist2 must be 16-byte aligned");
    assert!(ist3_top.is_multiple_of(16), "gdt: ist3 must be 16-byte aligned");

    unsafe {
        let tss_ptr = addr_of_mut!(TSS[cpu_id]);
        (*tss_ptr).rsp[0] = rsp0;
        (*tss_ptr).ist[0] = ist1_top;
        (*tss_ptr).ist[1] = ist2_top;
        (*tss_ptr).ist[2] = ist3_top;
        (*tss_ptr).iomap_base = size_of::<TaskStateSegment>() as u16;

        let tss_base = tss_ptr as u64;
        let tss_limit = (size_of::<TaskStateSegment>() - 1) as u32;
        let (tss_low, tss_high) = encode_tss_descriptor(tss_base, tss_limit);

        let gdt_ptr = addr_of_mut!(GDT[cpu_id]);
        (*gdt_ptr).0[5] = tss_low;
        (*gdt_ptr).0[6] = tss_high;

        let gdtr = DescriptorTablePointer {
            limit: (GDT_BYTE_LEN - 1) as u16,
            base: addr_of!((*gdt_ptr).0) as u64,
        };

        // 1. 加载本核 GDTR
        asm!(
            "lgdt [{}]",
            in(reg) &gdtr,
            options(readonly, nostack, preserves_flags)
        );

        // 2. 通过 retfq 远返回重载 CS = 0x08，重载 DS/ES/SS = 0x10，清零 FS/GS
        //    注意：`tmp` 与 `zero` 使用 `out(reg)` 而非 `lateout(reg)`，防止与 `kdata` 复用同一寄存器。
        asm!(
            "push {kcode}",
            "lea {tmp}, [rip + 2f]",
            "push {tmp}",
            "retfq",
            "2:",
            "mov ds, {kdata:x}",
            "mov es, {kdata:x}",
            "mov ss, {kdata:x}",
            "xor {zero:e}, {zero:e}",
            "mov fs, {zero:x}",
            "mov gs, {zero:x}",
            kcode = const KERNEL_CS as u64,
            kdata = in(reg) KERNEL_DS as u16,
            tmp = out(reg) _,
            zero = out(reg) _,
        );

        // 3. 加载本核 64-bit TSS 选择子 (0x28)
        asm!(
            "ltr ax",
            in("ax") TSS_SELECTOR,
            options(nostack, preserves_flags)
        );
    }

    ACTIVE_IST1_TOP[cpu_id].store(ist1_top, Ordering::Release);
    ACTIVE_RSP0_TOP[cpu_id].store(rsp0, Ordering::Release);
}

/// 初始化 BSP (`cpu_id = 0`) 的 64-bit GDT 与 TSS。
pub fn init() {
    let ist1_top = (addr_of!(IST1_BOOT_STACK) as u64) + (IST_STACK_SIZE as u64);
    let ist2_top = (addr_of!(IST2_STACK) as u64) + (IST_STACK_SIZE as u64);
    let ist3_top = (addr_of!(IST3_STACK) as u64) + (IST_STACK_SIZE as u64);

    unsafe {
        load_cpu_gdt_tss(0, 0, ist1_top, ist2_top, ist3_top);
    }
}

/// 初始化指定 AP (`cpu_id > 0`) 的独立 GDT + TSS (`0x28`) 并装填带 Guard Page 的内核栈与 IST1/IST2/IST3 栈。
///
/// # Safety
/// 必须在目标 AP 上执行且所有栈顶均已 16 字节对齐并映射到受保护核栈空间。
pub unsafe fn init_ap(cpu_id: usize, rsp0: u64, ist1_top: u64, ist2_top: u64, ist3_top: u64) {
    assert!(cpu_id > 0 && cpu_id < MAX_CPUS, "gdt::init_ap: invalid cpu_id");
    unsafe {
        load_cpu_gdt_tss(cpu_id, rsp0, ist1_top, ist2_top, ist3_top);
    }
}

/// 在 VMM 初始化完成后，将当前 CPU 的 `TSS[cpu_id].ist[0]` (`#DF` Double Fault 栈) 切换为带底端 Guard Page 的新栈顶。
///
/// # Safety
/// 调用方必须保证 `new_top` 16 字节对齐且其下方至少 16 KiB 为已映射可读写不可执行页。
pub unsafe fn set_ist1_stack_top(new_top: u64) {
    assert!(
        new_top.is_multiple_of(16),
        "IST1 stack top must be 16-byte aligned"
    );
    crate::sync::irq_disable_push();
    let cpu_id = percpu::current_cpu_id();
    unsafe {
        let tss_ptr = addr_of_mut!(TSS[cpu_id]);
        (*tss_ptr).ist[0] = new_top;
    }
    ACTIVE_IST1_TOP[cpu_id].store(new_top, Ordering::Release);
    crate::sync::irq_disable_pop();
}

/// 更新当前 CPU 的 `TSS[current_cpu_id()].rsp[0]`，并同步更新 `PerCpu.kernel_rsp0`。
///
/// # Safety
/// 调用方必须保证 `rsp0` 16 字节对齐且指向当前任务的合法已映射内核栈顶。
pub unsafe fn set_kernel_rsp0(rsp0: u64) {
    assert!(
        rsp0.is_multiple_of(16),
        "TSS.RSP0 kernel stack top must be 16-byte aligned"
    );
    crate::sync::irq_disable_push();
    let cpu_id = percpu::current_cpu_id();
    unsafe {
        let tss_ptr = addr_of_mut!(TSS[cpu_id]);
        (*tss_ptr).rsp[0] = rsp0;
        percpu::set_kernel_rsp0(rsp0);
    }
    ACTIVE_RSP0_TOP[cpu_id].store(rsp0, Ordering::Release);
    crate::sync::irq_disable_pop();
}

/// 兼容别名：更新当前 CPU 的内核栈顶 `TSS[cpu_id].rsp[0]` 与 `PerCpu.kernel_rsp0`。
///
/// # Safety
/// 同 [`set_kernel_rsp0`]。
#[inline]
pub unsafe fn set_kernel_stack(stack_top: u64) {
    unsafe {
        set_kernel_rsp0(stack_top);
    }
}

/// 返回当前 CPU 生效的 `TSS[cpu_id].rsp[0]` 内核栈顶虚拟地址（从硬件 TSS 结构体读取核验）。
#[inline]
pub fn kernel_stack_top() -> u64 {
    crate::sync::irq_disable_push();
    let cpu_id = percpu::current_cpu_id();
    // SAFETY: 在关中断本核临界区内读取本核静态 TSS 字段副本（`#[repr(C, packed)]` 使用 unaligned copy）。
    let hw_rsp0 = unsafe { addr_of!(TSS[cpu_id].rsp).read_unaligned()[0] };
    let cached = ACTIVE_RSP0_TOP[cpu_id].load(Ordering::Acquire);
    crate::sync::irq_disable_pop();
    debug_assert_eq!(hw_rsp0, cached);
    hw_rsp0
}

/// 返回当前 CPU 生效的 `TSS[cpu_id].ist[0]` 栈顶虚拟地址。
#[inline]
pub fn ist1_stack_top() -> u64 {
    let cpu_id = percpu::current_cpu_id();
    ACTIVE_IST1_TOP[cpu_id].load(Ordering::Acquire)
}
