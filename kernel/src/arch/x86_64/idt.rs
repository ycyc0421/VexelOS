//! x86_64 中断描述符表（256 项 64-bit IDT）、统一 `TrapFrame` 裸汇编桩与异常/中断分发模块。
//!
//! 关键工程特性：
//! - 全部 256 个中断/异常向量经由 `core::arch::naked_asm!` 统一压入标准 [`TrapFrame`]，
//!   帧布局与 System V AMD64 16 字节栈对齐严格兼容，可直接服务于 M2 抢占式上下文切换；
//! - 硬件严重异常绑定独立 TSS IST 栈：`#DF` -> `IST1`（带 Guard Page）、`#NMI` -> `IST2`、`#MC` -> `IST3`；
//! - `#BP` (Vector 3) 干净记录并返回，支持启动自检；
//! - `#PF` (Vector 14) 读取 `CR2`、解码 `P/W/U/R/I` 错误码并查询 [`crate::mm::vma`]：
//!   命中未映射的按需调页匿名 VMA 且权限合法时，自动分配清零 4 KiB 物理帧、建立映射、刷新 `invlpg`
//!   并递增按需缺页计数后无损恢复执行；否则输出完整页表 walk 与 VMA 诊断信息后安全停机。

use core::arch::{asm, naked_asm};
use core::mem::size_of;
use core::ptr::addr_of;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use crate::arch::{apic, cpu, gdt, percpu, pic, pit, smp};
use crate::{drivers, mm, serial_println};

/// APIC 周期定时器向量 (`0x40`)。
pub const VEC_LAPIC_TIMER: u8 = 0x40;
/// M11 PCI AHCI SATA DMA 硬件中断向量 (`0x44`，支持 MSI 与 IOAPIC INTx)。
pub const VEC_IRQ_AHCI: u8 = 0x44;
/// M11 Intel `e1000` 网卡硬件中断向量 (`0x45`，支持 MSI 与 IOAPIC INTx)。
pub const VEC_IRQ_E1000: u8 = 0x45;
/// 跨核 TLB Shootdown IPI 向量 (`0xF0`)。
pub const VEC_IPI_TLB_SHOOTDOWN: u8 = 0xF0;
/// 跨核重调度 IPI 向量 (`0xF1`)。
pub const VEC_IPI_RESCHED: u8 = 0xF1;
/// 跨核自检函数调用 IPI 向量 (`0xF2`)。
pub const VEC_IPI_FUNC_TEST: u8 = 0xF2;
/// 致命异常/Panic 冻结兄弟核 IPI 向量 (`0xFE`)。
pub const VEC_IPI_HALT: u8 = 0xFE;
/// xAPIC 伪中断向量 (`0xFF`，严禁发送 EOI)。
pub const VEC_APIC_SPURIOUS: u8 = 0xFF;

/// 64-bit 中断门类型属性字节：`P=1, DPL=0, S=0, Type=0xE (64-bit Interrupt Gate)`。
const IDT_ATTR_INTERRUPT_GATE: u8 = 0x8E;

/// 统一中断/异常上下文保存帧（按栈顶从低地址到高地址排列，兼容 M2 任务切换）。
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct TrapFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rbp: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rbx: u64,
    pub rax: u64,
    pub vector: u64,
    pub error_code: u64,
    // 以下 5 项由 x86_64 硬件自动压栈
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

/// 单个 16 字节 64-bit IDT 门描述符。
#[repr(C)]
#[derive(Clone, Copy)]
struct IdtEntry {
    offset_low: u16,
    selector: u16,
    ist: u8,
    type_attr: u8,
    offset_mid: u16,
    offset_high: u32,
    zero: u32,
}

impl IdtEntry {
    const fn missing() -> Self {
        Self {
            offset_low: 0,
            selector: 0,
            ist: 0,
            type_attr: 0,
            offset_mid: 0,
            offset_high: 0,
            zero: 0,
        }
    }

    const fn new(handler: u64, selector: u16, ist: u8, type_attr: u8) -> Self {
        Self {
            offset_low: handler as u16,
            selector,
            ist: ist & 0x07,
            type_attr,
            offset_mid: (handler >> 16) as u16,
            offset_high: (handler >> 32) as u32,
            zero: 0,
        }
    }
}

/// 256 项 64-bit IDT 表。
#[repr(C, align(16))]
struct IdtTable([IdtEntry; 256]);

/// `lidt` 指令使用的 10 字节 IDTR 描述符。
#[repr(C, packed)]
struct IdtPointer {
    limit: u16,
    base: u64,
}

static mut IDT: IdtTable = IdtTable([IdtEntry::missing(); 256]);

static BREAKPOINT_COUNT: AtomicU64 = AtomicU64::new(0);
static DEMAND_FAULT_COUNT: AtomicU64 = AtomicU64::new(0);
/// Ring 3 `#NM` (vector 7) 浮点/SIMD 硬件陷阱拦截计数。
static NM_TRAP_COUNT: AtomicU64 = AtomicU64::new(0);
/// `#NMI` (IST2)、`#MC` (IST3) 与 xAPIC 伪中断 (`0xFF`) 独立诊断计数。
static NMI_COUNT: AtomicU64 = AtomicU64::new(0);
static MC_COUNT: AtomicU64 = AtomicU64::new(0);
static APIC_SPURIOUS_COUNT: AtomicU64 = AtomicU64::new(0);
/// 每 CPU `#PF` 异常重入/递归深度守卫，防止缺页处理或诊断路径自身触发嵌套 `#PF` 导致无限递归或死锁。
static PF_DEPTH: [AtomicUsize; percpu::MAX_CPUS] = [const { AtomicUsize::new(0) }; percpu::MAX_CPUS];

struct PfDepthGuard {
    cpu_id: usize,
}

impl PfDepthGuard {
    #[inline]
    fn enter() -> (usize, Self) {
        let cpu_id = percpu::current_cpu_id();
        let depth = PF_DEPTH[cpu_id].fetch_add(1, Ordering::AcqRel) + 1;
        (depth, Self { cpu_id })
    }
}

impl Drop for PfDepthGuard {
    #[inline]
    fn drop(&mut self) {
        PF_DEPTH[self.cpu_id].fetch_sub(1, Ordering::AcqRel);
    }
}

/// 公共汇编陷阱入口：若源自 Ring 3 (`(cs & 3) == 3`) 则对称执行 `swapgs`，
/// 保存全部 15 个通用寄存器，按 System V AMD64 ABI 传入 `&mut TrapFrame` 调用 [`trap_dispatch`]，
/// 返回前再次校验返回目标特权级对称执行 `swapgs` 并执行 `iretq`。
#[unsafe(naked)]
#[unsafe(no_mangle)]
extern "C" fn trap_common_stub() {
    naked_asm!(
        // 栈布局：[rsp+0]=vector, [rsp+8]=error_code, [rsp+16]=rip, [rsp+24]=cs
        "test qword ptr [rsp + 24], 3",
        "jz 2f",
        "swapgs",
        "2:",
        "push rax",
        "push rbx",
        "push rcx",
        "push rdx",
        "push rsi",
        "push rdi",
        "push rbp",
        "push r8",
        "push r9",
        "push r10",
        "push r11",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "mov rdi, rsp",
        "cld",
        "call {dispatch}",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop r11",
        "pop r10",
        "pop r9",
        "pop r8",
        "pop rbp",
        "pop rdi",
        "pop rsi",
        "pop rdx",
        "pop rcx",
        "pop rbx",
        "pop rax",
        "add rsp, 16",
        // 栈布局：[rsp+0]=rip, [rsp+8]=cs
        "cli",
        "test qword ptr [rsp + 8], 3",
        "jz 3f",
        "swapgs",
        "3:",
        "iretq",
        dispatch = sym trap_dispatch,
    );
}

/// 专用于 `#NMI` (IST2)、`#DF` (IST1) 与 `#MC` (IST3) 的非调度诊断陷阱桩：
/// - 绝不执行 `swapgs`（无论打断 Ring 3、Ring 0 还是 `swapgs` 切换窗口，均严格保持 `GS_BASE`/`KERNEL_GS_BASE` 不变）；
/// - 绝不在 IST 栈上调度或调用任务终止。
#[unsafe(naked)]
#[unsafe(no_mangle)]
extern "C" fn ist_diag_stub() {
    naked_asm!(
        "push rax",
        "push rbx",
        "push rcx",
        "push rdx",
        "push rsi",
        "push rdi",
        "push rbp",
        "push r8",
        "push r9",
        "push r10",
        "push r11",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "mov rdi, rsp",
        "cld",
        "call {diag_dispatch}",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop r11",
        "pop r10",
        "pop r9",
        "pop r8",
        "pop rbp",
        "pop rdi",
        "pop rsi",
        "pop rdx",
        "pop rcx",
        "pop rbx",
        "pop rax",
        "add rsp, 16",
        "iretq",
        diag_dispatch = sym ist_diag_dispatch,
    );
}

/// 生成使用独立非调度诊断桩的 IST 异常桩（无硬件错误码：`#NMI`, `#MC`）。
macro_rules! define_ist_diag_no_err {
    ($name:ident, $vec:expr) => {
        #[unsafe(naked)]
        extern "C" fn $name() {
            naked_asm!(
                "push 0",
                "push {vec}",
                "jmp {common}",
                vec = const $vec,
                common = sym ist_diag_stub,
            );
        }
    };
}

/// 生成使用独立非调度诊断桩的 IST 异常桩（带硬件错误码：`#DF`）。
macro_rules! define_ist_diag_err {
    ($name:ident, $vec:expr) => {
        #[unsafe(naked)]
        extern "C" fn $name() {
            naked_asm!(
                "push {vec}",
                "jmp {common}",
                vec = const $vec,
                common = sym ist_diag_stub,
            );
        }
    };
}

/// 生成无硬件错误码的中断/异常桩（压入伪错误码 0 与向量号）。
macro_rules! define_isr_no_err {
    ($name:ident, $vec:expr) => {
        #[unsafe(naked)]
        extern "C" fn $name() {
            naked_asm!(
                "push 0",
                "push {vec}",
                "jmp {common}",
                vec = const $vec,
                common = sym trap_common_stub,
            );
        }
    };
}

/// 生成带硬件错误码的异常桩（硬件已压入错误码，仅压入向量号）。
macro_rules! define_isr_err {
    ($name:ident, $vec:expr) => {
        #[unsafe(naked)]
        extern "C" fn $name() {
            naked_asm!(
                "push {vec}",
                "jmp {common}",
                vec = const $vec,
                common = sym trap_common_stub,
            );
        }
    };
}

// 0..31: x86_64 架构异常向量
define_isr_no_err!(isr_0, 0);          // #DE Divide Error
define_isr_no_err!(isr_1, 1);          // #DB Debug
define_ist_diag_no_err!(isr_2, 2);     // #NMI Non-Maskable Interrupt (IST2, no-swapgs, non-scheduling)
define_isr_no_err!(isr_3, 3);          // #BP Breakpoint
define_isr_no_err!(isr_4, 4);          // #OF Overflow
define_isr_no_err!(isr_5, 5);          // #BR Bound Range Exceeded
define_isr_no_err!(isr_6, 6);          // #UD Invalid Opcode
define_isr_no_err!(isr_7, 7);          // #NM Device Not Available
define_ist_diag_err!(isr_8, 8);        // #DF Double Fault (IST1, no-swapgs, non-scheduling)
define_isr_no_err!(isr_9, 9);          // Coprocessor Segment Overrun
define_isr_err!(isr_10, 10);           // #TS Invalid TSS
define_isr_err!(isr_11, 11);           // #NP Segment Not Present
define_isr_err!(isr_12, 12);           // #SS Stack-Segment Fault
define_isr_err!(isr_13, 13);           // #GP General Protection Fault
define_isr_err!(isr_14, 14);           // #PF Page Fault
define_isr_no_err!(isr_15, 15);        // Reserved
define_isr_no_err!(isr_16, 16);        // #MF x87 FPU Floating-Point Error
define_isr_err!(isr_17, 17);           // #AC Alignment Check
define_ist_diag_no_err!(isr_18, 18);   // #MC Machine Check (IST3, no-swapgs, non-scheduling)
define_isr_no_err!(isr_19, 19); // #XM SIMD Floating-Point Exception
define_isr_no_err!(isr_20, 20); // #VE Virtualization Exception
define_isr_err!(isr_21, 21);    // #CP Control Protection Exception
define_isr_no_err!(isr_22, 22);
define_isr_no_err!(isr_23, 23);
define_isr_no_err!(isr_24, 24);
define_isr_no_err!(isr_25, 25);
define_isr_no_err!(isr_26, 26);
define_isr_no_err!(isr_27, 27);
define_isr_no_err!(isr_28, 28); // #HV Hypervisor Injection
define_isr_err!(isr_29, 29);    // #VC VMM Communication
define_isr_err!(isr_30, 30);    // #SX Security Exception
define_isr_no_err!(isr_31, 31);

// 32..47: 重映射后的双 8259A PIC 外部硬件中断 (IRQ0..IRQ15)
define_isr_no_err!(isr_32, 32);
define_isr_no_err!(isr_33, 33);
define_isr_no_err!(isr_34, 34);
define_isr_no_err!(isr_35, 35);
define_isr_no_err!(isr_36, 36);
define_isr_no_err!(isr_37, 37);
define_isr_no_err!(isr_38, 38);
define_isr_no_err!(isr_39, 39);
define_isr_no_err!(isr_40, 40);
define_isr_no_err!(isr_41, 41);
define_isr_no_err!(isr_42, 42);
define_isr_no_err!(isr_43, 43);
define_isr_no_err!(isr_44, 44);
define_isr_no_err!(isr_45, 45);
define_isr_no_err!(isr_46, 46);
define_isr_no_err!(isr_47, 47);

// M10a SMP / xAPIC 与 M11 PCI MSI/IOAPIC 专用中断与 IPI 向量
define_isr_no_err!(isr_lapic_timer, 0x40);
define_isr_no_err!(isr_irq_ahci, 0x44);
define_isr_no_err!(isr_irq_e1000, 0x45);
define_isr_no_err!(isr_ipi_tlb_shootdown, 0xF0);
define_isr_no_err!(isr_ipi_resched, 0xF1);
define_isr_no_err!(isr_ipi_func_test, 0xF2);
define_isr_no_err!(isr_ipi_halt, 0xFE);
define_isr_no_err!(isr_apic_spurious, 0xFF);

// 48..255: 保留/未分配软件及 APIC 向量公共兜底桩（使用未占用标记号 0xFD，避免与 0xFF 伪中断混淆）
define_isr_no_err!(isr_unhandled, 0xFD);

/// 全部 0..=47 号中断桩函数地址表。
const ISR_STUBS_0_47: [extern "C" fn(); 48] = [
    isr_0, isr_1, isr_2, isr_3, isr_4, isr_5, isr_6, isr_7,
    isr_8, isr_9, isr_10, isr_11, isr_12, isr_13, isr_14, isr_15,
    isr_16, isr_17, isr_18, isr_19, isr_20, isr_21, isr_22, isr_23,
    isr_24, isr_25, isr_26, isr_27, isr_28, isr_29, isr_30, isr_31,
    isr_32, isr_33, isr_34, isr_35, isr_36, isr_37, isr_38, isr_39,
    isr_40, isr_41, isr_42, isr_43, isr_44, isr_45, isr_46, isr_47,
];

/// 初始化 256 项 64-bit IDT 并加载至 `IDTR`。
pub fn init() {
    unsafe {
        for (vec, &stub) in ISR_STUBS_0_47.iter().enumerate() {
            let ist = match vec {
                2 => gdt::IST_NMI,
                8 => gdt::IST_DOUBLE_FAULT,
                18 => gdt::IST_MACHINE_CHECK,
                _ => 0,
            };
            IDT.0[vec] = IdtEntry::new(
                stub as *const () as usize as u64,
                gdt::KERNEL_CS,
                ist,
                IDT_ATTR_INTERRUPT_GATE,
            );
        }

        let fallback_addr = isr_unhandled as *const () as usize as u64;
        for vec in 48..256 {
            IDT.0[vec] = IdtEntry::new(
                fallback_addr,
                gdt::KERNEL_CS,
                0,
                IDT_ATTR_INTERRUPT_GATE,
            );
        }

        // 注册 M10a SMP / xAPIC 与 M11 AHCI/e1000 专用向量（统一经 trap_common_stub 保持 Ring 3 swapgs 对称性）
        let smp_gates: [(u8, extern "C" fn()); 8] = [
            (VEC_LAPIC_TIMER, isr_lapic_timer),
            (VEC_IRQ_AHCI, isr_irq_ahci),
            (VEC_IRQ_E1000, isr_irq_e1000),
            (VEC_IPI_TLB_SHOOTDOWN, isr_ipi_tlb_shootdown),
            (VEC_IPI_RESCHED, isr_ipi_resched),
            (VEC_IPI_FUNC_TEST, isr_ipi_func_test),
            (VEC_IPI_HALT, isr_ipi_halt),
            (VEC_APIC_SPURIOUS, isr_apic_spurious),
        ];
        for (vec, stub) in smp_gates {
            IDT.0[vec as usize] = IdtEntry::new(
                stub as *const () as usize as u64,
                gdt::KERNEL_CS,
                0,
                IDT_ATTR_INTERRUPT_GATE,
            );
        }
    }

    load_idt();
}

/// 在当前 CPU 上加载共享的 256 项 64-bit `IDT`（供 BSP 与所有 AP 共用）。
pub fn load_idt() {
    unsafe {
        let idtr = IdtPointer {
            limit: (size_of::<IdtTable>() - 1) as u16,
            base: addr_of!(IDT) as u64,
        };

        asm!(
            "lidt [{}]",
            in(reg) &idtr,
            options(readonly, nostack, preserves_flags)
        );
    }
}

/// 触发一次软件断点 (`int3`)，用于验证 IDT 向量 3 (`#BP`) 分发与无损恢复。
///
/// 注意：严禁附加 `nomem` 或 `nostack`，因为硬件会在当前栈上压入中断帧且处理程序会更新全局原子计数。
pub fn trigger_breakpoint() {
    unsafe {
        asm!("int3", options(preserves_flags));
    }
}

/// 返回 `#BP` 断点异常成功处理的总次数。
#[inline]
pub fn breakpoint_count() -> u64 {
    BREAKPOINT_COUNT.load(Ordering::Acquire)
}

/// 返回 `#PF` 按需调页自动补页成功的总次数。
#[inline]
pub fn demand_fault_count() -> u64 {
    DEMAND_FAULT_COUNT.load(Ordering::Acquire)
}

/// 供 `uaccess` 按需调页路径递增全局按需缺页计数。
#[inline]
pub fn inc_demand_fault_count() {
    DEMAND_FAULT_COUNT.fetch_add(1, Ordering::AcqRel);
}

/// 返回 Ring 3 `#NM` (Vector 7) 浮点/SIMD 硬件陷阱拦截总次数。
#[inline]
#[allow(dead_code)]
pub fn nm_trap_count() -> u64 {
    NM_TRAP_COUNT.load(Ordering::Acquire)
}

/// 返回 xAPIC 伪中断 (`0xFF`) 累计次数。
#[inline]
#[allow(dead_code)]
pub fn apic_spurious_count() -> u64 {
    APIC_SPURIOUS_COUNT.load(Ordering::Acquire)
}

/// 专用于 `#NMI` (IST2)、`#DF` (IST1) 与 `#MC` (IST3) 的非调度、无锁诊断分发器：
/// 绝不调用 `terminate_current_user_task` / 调度器，绝不获取自旋锁或修改 `GS_BASE`。
extern "C" fn ist_diag_dispatch(frame: &TrapFrame) {
    match frame.vector {
        2 => {
            let count = NMI_COUNT.fetch_add(1, Ordering::AcqRel) + 1;
            crate::serial::write_diag_raw(core::format_args!(
                "[IDT][IST2] #NMI diagnostic (count={}, cs={:#x}, rip={:#018x}, rsp={:#018x}, rflags={:#018x})\n",
                count,
                frame.cs,
                frame.rip,
                frame.rsp,
                frame.rflags
            ));
        }
        18 => {
            freeze_sibling_cpus_on_fatal();
            let count = MC_COUNT.fetch_add(1, Ordering::AcqRel) + 1;
            crate::serial::write_diag_raw(core::format_args!(
                "[IDT][IST3] FATAL #MC Machine Check (count={}, cs={:#x}, rip={:#018x}, rsp={:#018x}, rflags={:#018x})\n",
                count,
                frame.cs,
                frame.rip,
                frame.rsp,
                frame.rflags
            ));
            crate::fb::write_emergency_panic_banner(
                "IST3 #MC",
                core::format_args!(
                    "Exception: #MC Machine Check (vec=18, count={}) CS={:#x}",
                    count, frame.cs
                ),
                core::format_args!(
                    "RIP={:#018x} RSP={:#018x} RFLAGS={:#018x}",
                    frame.rip, frame.rsp, frame.rflags
                ),
            );
            fatal_exception_halt();
        }
        8 => {
            freeze_sibling_cpus_on_fatal();
            crate::serial::write_diag_raw(core::format_args!(
                "[IDT][IST1] FATAL #DF Double Fault: err={:#x} cs={:#x} rip={:#018x} rsp={:#018x} rflags={:#018x}\n",
                frame.error_code,
                frame.cs,
                frame.rip,
                frame.rsp,
                frame.rflags
            ));
            crate::fb::write_emergency_panic_banner(
                "IST1 #DF",
                core::format_args!(
                    "Exception: #DF Double Fault (vec=8) ERR={:#x} CS={:#x}",
                    frame.error_code, frame.cs
                ),
                core::format_args!(
                    "RIP={:#018x} RSP={:#018x} RFLAGS={:#018x}",
                    frame.rip, frame.rsp, frame.rflags
                ),
            );
            fatal_exception_halt();
        }
        other => {
            freeze_sibling_cpus_on_fatal();
            crate::serial::write_diag_raw(core::format_args!(
                "[IDT][IST] FATAL unexpected IST vector={} rip={:#018x}\n",
                other,
                frame.rip
            ));
            crate::fb::write_emergency_panic_banner(
                "IST FATAL",
                core::format_args!(
                    "Exception: Unexpected IST vector={} ERR={:#x}",
                    other, frame.error_code
                ),
                core::format_args!(
                    "RIP={:#018x} RSP={:#018x} CS={:#x}",
                    frame.rip, frame.rsp, frame.cs
                ),
            );
            fatal_exception_halt();
        }
    }
}

/// 异常向量名称辅助映射。
fn exception_name(vec: u64) -> &'static str {
    match vec {
        0 => "#DE Divide Error",
        1 => "#DB Debug",
        2 => "#NMI Non-Maskable Interrupt",
        3 => "#BP Breakpoint",
        4 => "#OF Overflow",
        5 => "#BR Bound Range Exceeded",
        6 => "#UD Invalid Opcode",
        7 => "#NM Device Not Available",
        8 => "#DF Double Fault",
        10 => "#TS Invalid TSS",
        11 => "#NP Segment Not Present",
        12 => "#SS Stack-Segment Fault",
        13 => "#GP General Protection Fault",
        14 => "#PF Page Fault",
        16 => "#MF x87 FPU Error",
        17 => "#AC Alignment Check",
        18 => "#MC Machine Check",
        19 => "#XM SIMD Floating-Point",
        20 => "#VE Virtualization",
        21 => "#CP Control Protection",
        _ => "Unknown/Reserved Exception",
    }
}

/// Rust 顶层中断与异常统一分发入口。
extern "C" fn trap_dispatch(frame: &mut TrapFrame) {
    match frame.vector {
        // #BP Breakpoint: 记录计数并干净返回
        3 => {
            let count = BREAKPOINT_COUNT.fetch_add(1, Ordering::AcqRel) + 1;
            serial_println!(
                "[IDT] #BP Breakpoint handled cleanly (count={}, rip={:#018x}, rsp={:#018x})",
                count,
                frame.rip,
                frame.rsp
            );
        }
        // #PF Page Fault: 先尝试按需调页，否则输出完整诊断信息并停机
        14 => handle_page_fault(frame),
        0 | 16 | 19 if frame.cs & 3 == 3 => {
            let vector = frame.vector;
            let result = crate::sched::current_user_proc()
                .filter(|p| p.personality() == crate::user::AbiPersonality::Linux)
                .map_or(Err(-8), |p| crate::user::linux::signal::trap_return(&p, frame, Some(vector)));
            if let Err(code) = result {
                crate::user::terminate_current_user_task(code);
            }
        }
        // #UD (6) / #NM (7) Ring 3 浮点/SIMD 硬件陷阱与非法指令：仅终止违规用户任务 (-4 SIGILL)
        6 | 7 => {
            if (frame.cs & 3) == 3 {
                if frame.vector == 7 {
                    NM_TRAP_COUNT.fetch_add(1, Ordering::AcqRel);
                }
                let pid = crate::sched::current_tid_lockfree();
                let name = exception_name(frame.vector);
                serial_println!(
                    "[USER] Trapped Ring 3 FP/SIMD/Illegal exception [{}] (pid={}, vec={}, rip={:#018x}); terminating task (-4 SIGILL)",
                    name,
                    pid,
                    frame.vector,
                    frame.rip
                );
                crate::user::cap::try_record_user_fault(pid, 0, frame.rip, name);
                crate::user::terminate_current_user_task(-4);
            }
            freeze_sibling_cpus_on_fatal();
            serial_println!(
                "[IDT] FATAL CPU EXCEPTION [{}] (vec={}): err={:#x} rip={:#018x} cs={:#x} rsp={:#018x} ss={:#x} rflags={:#018x}",
                exception_name(frame.vector),
                frame.vector,
                frame.error_code,
                frame.rip,
                frame.cs,
                frame.rsp,
                frame.ss,
                frame.rflags
            );
            crate::fb::write_emergency_panic_banner(
                "CPU EXCEPTION",
                core::format_args!(
                    "Exception: {} (vec={}) ERR={:#x} CS={:#x}",
                    exception_name(frame.vector),
                    frame.vector,
                    frame.error_code,
                    frame.cs
                ),
                core::format_args!(
                    "RIP={:#018x} RSP={:#018x} RFLAGS={:#018x}",
                    frame.rip, frame.rsp, frame.rflags
                ),
            );
            fatal_exception_halt();
        }
        // 0..31 其余 CPU 异常（#NMI/#DF/#MC 已由独立 ist_diag_stub 接管，绝不进入此处）
        0..=31 => {
            if (frame.cs & 3) == 3 {
                let pid = crate::sched::current_tid_lockfree();
                let name = exception_name(frame.vector);
                serial_println!(
                    "[USER] Trapped Ring 3 CPU exception [{}] (pid={}, vec={}, err={:#x}, rip={:#018x}); terminating task (-11)",
                    name,
                    pid,
                    frame.vector,
                    frame.error_code,
                    frame.rip
                );
                crate::user::cap::try_record_user_fault(
                    pid,
                    0,
                    frame.rip,
                    name,
                );
                crate::user::terminate_current_user_task(-11);
            }
            freeze_sibling_cpus_on_fatal();
            serial_println!(
                "[IDT] FATAL CPU EXCEPTION [{}] (vec={}): err={:#x} rip={:#018x} cs={:#x} rsp={:#018x} ss={:#x} rflags={:#018x}",
                exception_name(frame.vector),
                frame.vector,
                frame.error_code,
                frame.rip,
                frame.cs,
                frame.rsp,
                frame.ss,
                frame.rflags
            );
            crate::fb::write_emergency_panic_banner(
                "CPU EXCEPTION",
                core::format_args!(
                    "Exception: {} (vec={}) ERR={:#x} CS={:#x}",
                    exception_name(frame.vector),
                    frame.vector,
                    frame.error_code,
                    frame.cs
                ),
                core::format_args!(
                    "RIP={:#018x} RSP={:#018x} RFLAGS={:#018x}",
                    frame.rip, frame.rsp, frame.rflags
                ),
            );
            fatal_exception_halt();
        }
        // 32..47: 外部硬件 IRQ0..IRQ15（IOAPIC + xAPIC 优先，缺失时自动回退双 8259A PIC）
        32..=47 => {
            let irq = (frame.vector - pic::PIC1_OFFSET as u64) as u8;
            let use_apic = apic::is_enabled();
            if use_apic || !pic::handle_spurious(irq) {
                match irq {
                    0 => {
                        pit::on_tick();
                        crate::arch::random::mix_entropy(pit::ticks());
                        // 严格在可能触发抢占式上下文切换之前发送 EOI，防止切入新任务后 IRQ0 永久屏蔽
                        if use_apic {
                            apic::eoi();
                        } else {
                            pic::send_eoi(0);
                        }
                        crate::sched::on_timer_tick();
                    }
                    1 => {
                        drivers::ps2::on_irq1();
                        crate::arch::random::mix_entropy(0x5053_3200_0000_0000 ^ frame.rip);
                        if use_apic {
                            apic::eoi();
                        } else {
                            pic::send_eoi(1);
                        }
                        if drivers::tty::has_foreground() {
                            drivers::tty::on_ps2_irq();
                        } else {
                            crate::sched::on_input_irq();
                        }
                    }
                    3 => {
                        let (rx_ev, tx_ev) = drivers::com2::on_irq();
                        // 严格在唤醒等待者与 EventPoll 之前发送 EOI，防止切入新任务后 IRQ3 永久屏蔽
                        if use_apic {
                            apic::eoi();
                        } else {
                            pic::send_eoi(3);
                        }
                        drivers::com2::after_irq_wake(rx_ev, tx_ev);
                    }
                    12 => {
                        let got_kbd = drivers::ps2::on_irq12();
                        if use_apic {
                            apic::eoi();
                        } else {
                            pic::send_eoi(12);
                        }
                        if got_kbd {
                            if drivers::tty::has_foreground() {
                                drivers::tty::on_ps2_irq();
                            } else {
                                crate::sched::on_input_irq();
                            }
                        }
                    }
                    _ => {
                        if use_apic {
                            apic::eoi();
                        } else {
                            pic::send_eoi(irq);
                        }
                    }
                }
            }
        }
        // 0x40: 每核周期性 LAPIC 定时器（BSP 由 PIT IRQ0 驱动 100Hz 记账；AP 由本向量驱动 100Hz 记账与抢占）
        0x40 => {
            let cur = percpu::current();
            let lapic_ticks = cur.lapic_ticks.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
            let cpu_id = cur.cpu_id as usize;
            crate::arch::random::mix_entropy(((cpu_id as u64) << 48) ^ lapic_ticks);
            apic::eoi();
            if crate::sched::is_active() && cur.sched_ready.load(Ordering::Acquire) {
                if cpu_id != 0 {
                    crate::sched::on_apic_timer_tick(cpu_id);
                } else if cur.need_resched.load(Ordering::Acquire)
                    && crate::sync::spinlock::irq_disable_depth() == 0
                {
                    crate::sched::preempt_from_irq();
                }
            }
        }
        // 0x44: M11 PCI AHCI SATA DMA 硬件中断（先清设备 PxIS/IS，再发 EOI，最后唤醒等待任务）
        0x44 => {
            let serviced = drivers::ahci::on_irq();
            if serviced != 0 {
                crate::arch::random::mix_entropy(0x4148_4349_0000_0000 | (serviced as u64));
            }
            apic::eoi();
            if serviced != 0 {
                drivers::ahci::wake_waiters(serviced);
            }
        }
        // 0x45: M11 Intel e1000 硬件中断（先读 ICR 清电平中断源，再发 EOI，最后唤醒等待任务）
        0x45 => {
            let wake = drivers::e1000::on_irq();
            if wake {
                crate::arch::random::mix_entropy(
                    0xE100_0000_0000_0000 | drivers::e1000::irq_count(),
                );
            }
            apic::eoi();
            if wake {
                crate::net::wake_rx_waiters();
            }
        }
        // 0xF0: 跨核 TLB Shootdown IPI
        0xF0 => {
            smp::handle_tlb_shootdown_ipi();
        }
        // 0xF1: 跨核重调度 IPI
        0xF1 => {
            let cur = percpu::current();
            cur.ipi_resched_count.fetch_add(1, Ordering::Relaxed);
            cur.need_resched.store(true, Ordering::Release);
            apic::eoi();
            if crate::sched::is_active()
                && cur.sched_ready.load(Ordering::Acquire)
                && crate::sync::spinlock::irq_disable_depth() == 0
            {
                crate::sched::preempt_from_irq();
            }
        }
        // 0xF2: 跨核 SMP 自检函数 IPI
        0xF2 => {
            smp::handle_func_test_ipi();
        }
        // 0xFE: 致命 Panic 冻结兄弟 CPU IPI
        0xFE => {
            apic::eoi();
            crate::hlt_loop();
        }
        // 0xFF: xAPIC 伪中断（严禁发送 EOI）
        0xFF => {
            APIC_SPURIOUS_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        // 其余未注册向量
        _ => {
            serial_println!(
                "[IDT] WARNING: Unhandled interrupt vector {} at rip={:#018x}",
                frame.vector,
                frame.rip
            );
        }
    }

    // 统一 Ring 3 IDT 返回帧校验与清洗（在受信任内核栈、swapgs 与 iretq 之前执行）：
    // 若当前用户进程已被所属 AgentDomain 强杀，立即在安全内核栈退出离核；
    // 若用户返回 RIP 或 RSP 非规范/越界，绝不执行 swapgs/iretq，仅安全终止违规 Ring 3 任务。
    if (frame.cs & 3) == 3 {
        let proc_ptr = percpu::current_user_proc_ptr();
        if proc_ptr != 0 {
            let proc_ref = unsafe { &*(proc_ptr as *const crate::user::UserProcess) };
            if proc_ref.is_killed() {
                let code = proc_ref.kill_exit_code();
                crate::user::terminate_current_user_task(code);
            }
            if proc_ref.personality() == crate::user::AbiPersonality::Linux
                && crate::user::linux::interrupted(proc_ref)
                && let Err(code) = crate::user::linux::signal::trap_return(proc_ref, frame, None)
            {
                crate::user::terminate_current_user_task(code);
            }
        }
        match crate::arch::syscall::sanitize_user_frame(frame.rip, frame.rsp, frame.rflags) {
            Ok((rip, rsp, clean_rflags)) => {
                frame.rip = rip;
                frame.rsp = rsp;
                frame.rflags = clean_rflags;
                frame.cs = gdt::USER_CS as u64;
                frame.ss = gdt::USER_DS as u64;
            }
            Err(reason) => {
                let pid = crate::sched::current_tid_lockfree();
                serial_println!(
                    "[IDT][SECURITY] Blocked invalid Ring 3 iretq frame (pid={}, vec={}, rip={:#018x}, rsp={:#018x}, reason={}); terminating (-11)",
                    pid,
                    frame.vector,
                    frame.rip,
                    frame.rsp,
                    reason
                );
                crate::user::cap::record_sysret_blocked(pid, frame.rip, reason);
                crate::user::terminate_current_user_task(-11);
            }
        }
    }
}

/// `#PF` (Vector 14) 缺页异常处理程序：
/// - Ring 3 缺页优先处理 CoW 写时复制与用户态按需调页；非法用户访问绝不停机内核，
///   而是记录审计事件并仅终止违规用户进程（退出码 `-11` `SIGSEGV`）；
/// - Ring 0 缺页保留既有 M1 内核匿名按需调页与详尽诊断转储。
fn handle_page_fault(frame: &TrapFrame) {
    let (depth, pf_guard) = PfDepthGuard::enter();
    let cr2 = cpu::read_cr2();
    let err = frame.error_code;
    let from_user = (frame.cs & 3) == 3;

    // 检测到嵌套/重入 #PF：绝不再尝试获取 VMA/VMM/Buddy 锁，避免递归与死锁
    if depth > 1 {
        freeze_sibling_cpus_on_fatal();
        if depth == 2 {
            serial_println!(
                "[IDT] FATAL RECURSIVE #PF (depth={}): cr2={:#018x} err={:#x} rip={:#018x} rsp={:#018x}",
                depth,
                cr2,
                err,
                frame.rip,
                frame.rsp
            );
            crate::fb::write_emergency_panic_banner(
                "RECURSIVE #PF",
                core::format_args!(
                    "Exception: Recursive #PF (vec=14, depth={}) CR2={:#018x} ERR={:#x}",
                    depth, cr2, err
                ),
                core::format_args!(
                    "RIP={:#018x} RSP={:#018x} CS={:#x}",
                    frame.rip, frame.rsp, frame.cs
                ),
            );
        }
        fatal_exception_halt();
    }

    if from_user {
        use crate::mm::address_space::UserPfOutcome;
        let mut retries = 0u32;
        loop {
            match crate::sched::try_handle_current_user_pf(cr2, err) {
                Ok(UserPfOutcome::DemandPaged) => {
                    DEMAND_FAULT_COUNT.fetch_add(1, Ordering::AcqRel);
                    return;
                }
                Ok(UserPfOutcome::CowResolved) => {
                    return;
                }
                Ok(UserPfOutcome::NeedFilePageIn { page_va, is_write }) => {
                    if crate::sync::spinlock::irq_disable_depth() != 0 {
                        let pid = crate::sched::current_tid_lockfree();
                        serial_println!(
                            "[USER #PF] Refused sleepable file page-in with non-zero irq_disable_depth (pid={}, cr2={:#018x})",
                            pid,
                            cr2
                        );
                        drop(pf_guard);
                        crate::user::terminate_current_user_task(-11);
                    }
                    drop(pf_guard);
                    crate::arch::sti();
                    let res = crate::sched::handle_current_user_file_pf(page_va, is_write);
                    crate::arch::cli();
                    match res {
                        Ok(()) => {
                            DEMAND_FAULT_COUNT.fetch_add(1, Ordering::AcqRel);
                            return;
                        }
                        Err(crate::mm::address_space::FilePfError::QuotaExceeded(reason)) => {
                            let pid = crate::sched::current_tid_lockfree();
                            serial_println!(
                                "[USER #PF] Trapped MEM_QUOTA breach on file mmap (pid={}, cr2={:#018x}, rip={:#018x}, reason={}); terminating with -12 (ENOMEM)",
                                pid,
                                cr2,
                                frame.rip,
                                reason
                            );
                            crate::user::cap::try_record_quota_fault(pid, cr2, frame.rip, reason);
                            crate::user::terminate_current_user_task(-12);
                        }
                        Err(crate::mm::address_space::FilePfError::Denied(reason)) => {
                            let pid = crate::sched::current_tid_lockfree();
                            serial_println!(
                                "[USER #PF] Trapped file mmap fault (pid={}, cr2={:#018x}, rip={:#018x}, reason={}); terminating with -11 (SIGSEGV)",
                                pid,
                                cr2,
                                frame.rip,
                                reason
                            );
                            crate::user::cap::try_record_user_fault(pid, cr2, frame.rip, reason);
                            crate::user::terminate_current_user_task(-11);
                        }
                    }
                }
                Ok(UserPfOutcome::Retry) if retries < 5_000_000 => {
                    retries += 1;
                    crate::fs::page_cache::try_drain_deferred_mmap_unpins_nonblocking();
                    mm::address_space::SandboxMemAccount::try_drain_deferred_vm_refunds_nonblocking();
                    mm::buddy::try_drain_deferred_ref_releases_nonblocking();
                    smp::poll_pending_tlb_shootdown();
                    core::hint::spin_loop();
                    continue;
                }
                Ok(UserPfOutcome::QuotaExceeded(reason)) => {
                    let pid = crate::sched::current_tid_lockfree();
                    serial_println!(
                        "[USER #PF] Trapped MEM_QUOTA breach (pid={}, cr2={:#018x}, err={:#x}, rip={:#018x}, reason={}); terminating runaway sandbox with -12 (ENOMEM)",
                        pid,
                        cr2,
                        err,
                        frame.rip,
                        reason
                    );
                    crate::user::cap::try_record_quota_fault(pid, cr2, frame.rip, reason);
                    drop(pf_guard);
                    crate::user::terminate_current_user_task(-12);
                }
                outcome => {
                    let reason = match outcome {
                        Ok(UserPfOutcome::Denied(r)) | Err(r) => r,
                        Ok(UserPfOutcome::Retry) => "lock contention timeout during user #PF",
                        _ => "illegal user page fault",
                    };
                    let pid = crate::sched::current_tid_lockfree();
                    serial_println!(
                        "[USER #PF] Trapped illegal Ring 3 fault (pid={}, cr2={:#018x}, err={:#x}, rip={:#018x}, reason={}); terminating with -11 (SIGSEGV)",
                        pid,
                        cr2,
                        err,
                        frame.rip,
                        reason
                    );
                    crate::user::cap::try_record_user_fault(pid, cr2, frame.rip, reason);
                    // 必须在永不返回的 `terminate_current_user_task` 之前显式释放 PF 递归守卫！
                    drop(pf_guard);
                    crate::user::terminate_current_user_task(-11);
                }
            }
        }
    }

    // Ring 0 内核态：尝试查询内核 VMA 并自动补页（严格校验权限且全程仅使用非阻塞 try_lock）
    match mm::try_handle_demand_page_fault(cr2, err) {
        Ok(true) => {
            DEMAND_FAULT_COUNT.fetch_add(1, Ordering::AcqRel);
            return;
        }
        Ok(false) => {
            dump_page_fault_diagnostics(frame, cr2, "not eligible for demand paging");
            fatal_exception_halt();
        }
        Err(reason) => {
            dump_page_fault_diagnostics(frame, cr2, reason);
            fatal_exception_halt();
        }
    }
}

/// 输出详尽的 `#PF` 诊断信息（CR2、解码的 P/W/U/R/I、VMA 查询、`walk_va` 四级跟踪与寄存器现场），并同步绘制 GOP 紧急崩溃横幅。
fn dump_page_fault_diagnostics(frame: &TrapFrame, cr2: u64, reason: &str) {
    freeze_sibling_cpus_on_fatal();
    let err = frame.error_code;
    let p = (err & (1 << 0)) != 0;
    let w = (err & (1 << 1)) != 0;
    let u = (err & (1 << 2)) != 0;
    let r = (err & (1 << 3)) != 0;
    let i = (err & (1 << 4)) != 0;

    serial_println!("============================================================");
    serial_println!("[IDT] FATAL #PF PAGE FAULT ({})", reason);
    serial_println!("  Faulting VA (CR2): {:#018x}", cr2);
    serial_println!(
        "  Error Code:        {:#06x} [P={} W={} U={} R={} I={}] ({}, {}, {})",
        err,
        p as u8,
        w as u8,
        u as u8,
        r as u8,
        i as u8,
        if p { "protection-violation" } else { "non-present" },
        if i { "insn-fetch" } else if w { "write" } else { "read" },
        if u { "user" } else { "kernel" },
    );
    serial_println!(
        "  CPU Context:       RIP={:#018x} RSP={:#018x} CS={:#x} SS={:#x} RFLAGS={:#018x}",
        frame.rip,
        frame.rsp,
        frame.cs,
        frame.ss,
        frame.rflags
    );

    match mm::vma::try_find(cr2) {
        Ok(Some(area)) => {
            serial_println!(
                "  VMA Lookup:        MATCH [{:#018x}..{:#018x}) kind={:?} flags={} name={}",
                area.start,
                area.end,
                area.kind,
                area.flags,
                area.name
            );
        }
        Ok(None) => {
            serial_println!("  VMA Lookup:        NONE (untracked virtual address)");
        }
        Err(()) => {
            serial_println!("  VMA Lookup:        SKIPPED (VMA lock held on interrupted stack)");
        }
    }

    if let Some(walk) = mm::vmm::try_walk_va(mm::addr::VirtAddr::new(cr2)) {
        serial_println!(
            "  Page Walk:         mapped={} size={:?} phys={:?} flags=[{}]",
            walk.mapped,
            walk.page_size,
            walk.phys_addr,
            walk.display_flags()
        );
        serial_println!(
            "    PML4[{:3}]={:#018x}  PDPT[{:3}]={:?}",
            walk.pml4_idx,
            walk.pml4_entry,
            walk.pdpt_idx,
            walk.pdpt_entry
        );
        serial_println!(
            "    PD  [{:3}]={:?}  PT  [{:3}]={:?}",
            walk.pd_idx,
            walk.pd_entry,
            walk.pt_idx,
            walk.pt_entry
        );
    } else {
        serial_println!("  Page Walk:         SKIPPED (VMM lock held on interrupted stack)");
    }
    serial_println!("============================================================");
    crate::fb::write_emergency_panic_banner(
        "KERNEL #PF",
        core::format_args!(
            "Exception: #PF Page Fault (vec=14) CR2={:#018x} ERR={:#06x} ({})",
            cr2, err, reason
        ),
        core::format_args!(
            "RIP={:#018x} RSP={:#018x} CS={:#x} RFLAGS={:#018x}",
            frame.rip, frame.rsp, frame.cs, frame.rflags
        ),
    );
}

static FATAL_SIBLINGS_HALTED: AtomicBool = AtomicBool::new(false);

/// 在输出致命异常诊断与绘制紧急 GOP 横幅前一次性冻结全部已纳管兄弟核，防止兄弟核并发刷屏覆盖崩溃横幅。
#[inline]
fn freeze_sibling_cpus_on_fatal() {
    crate::arch::cli();
    if FATAL_SIBLINGS_HALTED
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_ok()
        && smp::online_cpu_count() > 1
        && apic::is_enabled()
    {
        apic::send_ipi_all_excluding_self_panic(VEC_IPI_HALT);
    }
}

/// 不可恢复异常的安全停机处理（多核时先向已纳管兄弟核单播 `IPI_HALT`；`qemu-test` 下立即返回失败码 35）。
fn fatal_exception_halt() -> ! {
    freeze_sibling_cpus_on_fatal();
    #[cfg(feature = "qemu-test")]
    {
        crate::qemu_exit(0x11);
    }
    #[cfg(not(feature = "qemu-test"))]
    {
        crate::hlt_loop();
    }
}
