//! VexelOS 全栈白盒自检与回归套件（按子系统垂直拆解）。
//!
//! 同时服务于：
//! 1. `qemu-test` BIOS/UEFI 自动化冒烟模式下的严格全量断言；
//! 2. 生产启动阶段的无 Panic 韧性诊断；
//! 3. 交互式内核控制台命令：`test-hugepage`、`test-demand`、`bench-mem`。

#[cfg(feature = "qemu-test")]
mod slice_f_audit;
#[cfg(feature = "qemu-test")]
mod slice_e_audit;
#[cfg(feature = "qemu-test")]
mod slice_c_audit;
#[cfg(feature = "qemu-test")]
mod slice_c_r2_audit;
#[cfg(feature = "qemu-test")]
mod audit_m9;
mod boot_mm;
#[cfg(feature = "qemu-test")]
mod contracts_tty;
mod domain_cpu_sched;
#[cfg(feature = "qemu-test")]
mod fs_crash;
#[cfg(feature = "qemu-test")]
mod hud_m7;
#[cfg(all(feature = "qemu-test", target_arch = "x86_64"))]
mod linux_abi;
#[cfg(feature = "qemu-test")]
mod mem_perf_audit;
#[cfg(feature = "qemu-test")]
mod mmap_audit;
#[cfg(feature = "qemu-test")]
mod net_ipc;
#[cfg(feature = "qemu-test")]
mod shell_repl;
#[cfg(feature = "qemu-test")]
mod slice_b_audit;
#[cfg(feature = "qemu-test")]
mod slice_d_audit;
mod smp_sched;
#[cfg(feature = "qemu-test")]
mod user_ring3;

pub use boot_mm::run_all_boot_selftests;
#[cfg(feature = "qemu-test")]
pub use contracts_tty::test_stage2a_contracts_and_tty;
pub use domain_cpu_sched::run_exp_c_suite;
#[cfg(feature = "qemu-test")]
pub use domain_cpu_sched::test_domain_cpu_accounting_and_sched;
#[cfg(feature = "qemu-test")]
pub use shell_repl::test_stage2b_shell_repl;
#[cfg(feature = "qemu-test")]
pub use fs_crash::{
    run_all_m3a_selftests, test_m11_ahci_dma_and_e1000_irq, test_m14_file_mmap_and_crash_inject,
};
#[cfg(feature = "qemu-test")]
pub use hud_m7::run_all_m4_selftests;
#[cfg(all(feature = "qemu-test", target_arch = "x86_64"))]
pub use linux_abi::test_m1_linux_abi_and_busybox;
#[cfg(feature = "qemu-test")]
pub use mem_perf_audit::test_mem_perf_audit;
#[cfg(feature = "qemu-test")]
pub use net_ipc::{
    run_all_m8a_selftests, test_m12_exec_ipc_epoll, test_m13b_getrandom_and_m12_p2,
};
pub use smp_sched::run_all_m2_selftests;
#[cfg(feature = "qemu-test")]
pub use user_ring3::run_all_m3b_selftests;

#[cfg(feature = "qemu-test")]
use alloc::vec::Vec;

/// 构造最小合法静态 ELF64 探测镜像（含 `PT_LOAD` @ `0x0040_0000` 与原生 `VexelOS` `PT_NOTE` @ `0x200`）。
#[cfg(feature = "qemu-test")]
pub(super) fn build_synthetic_elf64(code: &[u8]) -> Vec<u8> {
    build_synthetic_elf64_inner(code, true)
}

/// 构造不含 `VexelOS` `PT_NOTE` 的最小静态 ELF64 探测镜像（用于验证 `AbiPersonality::Linux` 自动分流）。
#[cfg(feature = "qemu-test")]
#[allow(dead_code)]
pub(super) fn build_synthetic_linux_elf64(code: &[u8]) -> Vec<u8> {
    build_synthetic_elf64_inner(code, false)
}

#[cfg(feature = "qemu-test")]
fn build_synthetic_elf64_inner(code: &[u8], with_vexel_note: bool) -> Vec<u8> {
    assert!(!code.is_empty() && code.len() <= 4096);
    let mut img = alloc::vec![0u8; 0x1000 + code.len()];
    img[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    img[4] = 2; // ELFCLASS64
    img[5] = 1; // ELFDATA2LSB
    img[6] = 1; // EV_CURRENT
    img[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    #[cfg(target_arch = "x86_64")]
    const EM_MACHINE: u16 = 62; // EM_X86_64
    #[cfg(target_arch = "riscv64")]
    const EM_MACHINE: u16 = 243; // EM_RISCV
    img[18..20].copy_from_slice(&EM_MACHINE.to_le_bytes());
    img[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    img[24..32].copy_from_slice(&0x0040_0000u64.to_le_bytes()); // e_entry
    img[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    img[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    img[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    let phnum: u16 = if with_vexel_note { 2 } else { 1 };
    img[56..58].copy_from_slice(&phnum.to_le_bytes()); // e_phnum

    // Program header 0: PT_LOAD (PF_R | PF_X)
    img[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    img[68..72].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    img[72..80].copy_from_slice(&0x1000u64.to_le_bytes()); // p_offset
    img[80..88].copy_from_slice(&0x0040_0000u64.to_le_bytes()); // p_vaddr
    img[88..96].copy_from_slice(&0x0040_0000u64.to_le_bytes()); // p_paddr
    img[96..104].copy_from_slice(&(code.len() as u64).to_le_bytes()); // p_filesz
    img[104..112].copy_from_slice(&(code.len() as u64).to_le_bytes()); // p_memsz
    img[112..120].copy_from_slice(&0x1000u64.to_le_bytes()); // p_align

    if with_vexel_note {
        // Program header 1: PT_NOTE @ offset 0x200 (24-byte VexelOS ABI Note)
        img[120..124].copy_from_slice(&4u32.to_le_bytes()); // PT_NOTE
        img[124..128].copy_from_slice(&4u32.to_le_bytes()); // PF_R
        img[128..136].copy_from_slice(&0x200u64.to_le_bytes()); // p_offset
        img[152..160].copy_from_slice(&24u64.to_le_bytes()); // p_filesz
        img[160..168].copy_from_slice(&24u64.to_le_bytes()); // p_memsz
        img[168..176].copy_from_slice(&4u64.to_le_bytes()); // p_align
        // Note payload @ 0x200: namesz=8, descsz=4, type=1, "VexelOS\0", abi_ver=1
        img[0x200..0x204].copy_from_slice(&8u32.to_le_bytes());
        img[0x204..0x208].copy_from_slice(&4u32.to_le_bytes());
        img[0x208..0x20c].copy_from_slice(&1u32.to_le_bytes());
        img[0x20c..0x214].copy_from_slice(b"VexelOS\0");
        img[0x214..0x218].copy_from_slice(&1u32.to_le_bytes());
    }

    img[0x1000..0x1000 + code.len()].copy_from_slice(code);
    img
}

/// 跨架构标准探测 ELF：立即调用 `SYS_EXIT(code)`。
#[cfg(feature = "qemu-test")]
pub(super) fn probe_exit_elf(code: u8) -> Vec<u8> {
    let mut b = AsmProbeBuilder::new();
    b.exit(code);
    b.finish_elf()
}

/// 跨架构标准探测 ELF：无限循环调用 `SYS_YIELD(24)`。
#[cfg(feature = "qemu-test")]
pub(super) fn probe_yield_loop_elf() -> Vec<u8> {
    #[cfg(target_arch = "x86_64")]
    {
        build_synthetic_elf64(&[0xb8, 0x18, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xeb, 0xf7])
    }
    #[cfg(target_arch = "riscv64")]
    {
        // addi a7, x0, 24; ecall; j -8
        let mut code = Vec::with_capacity(12);
        for w in [0x0180_0893u32, 0x0000_0073u32, 0xFF9F_F06Fu32] {
            code.extend_from_slice(&w.to_le_bytes());
        }
        build_synthetic_elf64(&code)
    }
}

/// 跨架构标准探测 ELF：休眠 `ticks` 滴答后以 `code` 退出。
#[cfg(feature = "qemu-test")]
pub(super) fn probe_sleep_then_exit_elf(ticks: u8, code: u8) -> Vec<u8> {
    let mut b = AsmProbeBuilder::new();
    b.syscall(35, &[Arg::Imm(ticks as u32)]);
    b.exit(code);
    b.finish_elf()
}

/// 跨架构标准探测 ELF：父进程循环 `SYS_FORK + SYS_YIELD`，子进程 `SYS_YIELD + SYS_EXIT(0)`。
#[cfg(feature = "qemu-test")]
pub(super) fn probe_fork_loop_elf() -> Vec<u8> {
    #[cfg(target_arch = "x86_64")]
    {
        build_synthetic_elf64(&[
            0xb8, 0x39, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x48, 0x85, 0xc0, 0x74, 0x09, 0xb8, 0x18,
            0x00, 0x00, 0x00, 0x0f, 0x05, 0xeb, 0xeb, 0xb8, 0x18, 0x00, 0x00, 0x00, 0x0f, 0x05,
            0xb8, 0x3c, 0x00, 0x00, 0x00, 0x31, 0xff, 0x0f, 0x05,
        ])
    }
    #[cfg(target_arch = "riscv64")]
    {
        // 0x00: addi a7, x0, 57 (SYS_FORK)
        // 0x04: ecall
        // 0x08: beq  a0, x0, +16 (to 0x18 child)
        // 0x0c: addi a7, x0, 24 (SYS_YIELD)
        // 0x10: ecall
        // 0x14: j    -20 (back to 0x00)
        // 0x18: addi a7, x0, 24 (SYS_YIELD)
        // 0x1c: ecall
        // 0x20: addi a0, x0, 0
        // 0x24: addi a7, x0, 60 (SYS_EXIT)
        // 0x28: ecall
        // 0x2c: j    0
        let insns: [u32; 12] = [
            0x0390_0893,
            0x0000_0073,
            0x0005_0863, // beq a0, x0, +16
            0x0180_0893,
            0x0000_0073,
            0xFEDF_F06F, // jal x0, -20
            0x0180_0893,
            0x0000_0073,
            0x0000_0513,
            0x03C0_0893,
            0x0000_0073,
            0x0000_006F,
        ];
        let mut code = Vec::with_capacity(insns.len() * 4);
        for w in insns {
            code.extend_from_slice(&w.to_le_bytes());
        }
        build_synthetic_elf64(&code)
    }
}

/// 跨架构标准探测 ELF：Ring 3 故意读取高半核虚拟地址触发确定性 `-11 (SIGSEGV)`。
#[cfg(feature = "qemu-test")]
pub(super) fn probe_kernel_read_fault_elf() -> Vec<u8> {
    #[cfg(target_arch = "x86_64")]
    {
        build_synthetic_elf64(&[
            0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0xFF, 0xFF, 0x48, 0x8B, 0x00, 0xEB,
            0xFE,
        ])
    }
    #[cfg(target_arch = "riscv64")]
    {
        // lui t0, 0x80000 (0xffff_ffff_8000_0000); ld t0, 0(t0); j .
        let mut code = Vec::with_capacity(12);
        for w in [0x8000_02B7u32, 0x0002_B283u32, 0x0000_006Fu32] {
            code.extend_from_slice(&w.to_le_bytes());
        }
        build_synthetic_elf64(&code)
    }
}

/// 跨架构标准探测 ELF：Ring 3 执行被硬件禁用的浮点指令触发 `-4 (SIGILL)`。
#[cfg(feature = "qemu-test")]
pub(super) fn probe_fp_trap_elf(variant: u8) -> Vec<u8> {
    #[cfg(target_arch = "x86_64")]
    {
        if variant == 0 {
            build_synthetic_elf64(&[0xD9, 0xEE, 0xEB, 0xFE]) // fldz; jmp .
        } else {
            build_synthetic_elf64(&[0x0F, 0x57, 0xC0, 0xEB, 0xFE]) // xorps xmm0, xmm0; jmp .
        }
    }
    #[cfg(target_arch = "riscv64")]
    {
        // fadd.s f0, f0, f0 (0x0000_0053) / fadd.d f0, f0, f0 (0x0200_0053); j .
        let fp_op = if variant == 0 { 0x0000_0053u32 } else { 0x0200_0053u32 };
        let mut code = Vec::with_capacity(8);
        code.extend_from_slice(&fp_op.to_le_bytes());
        code.extend_from_slice(&0x0000_006Fu32.to_le_bytes());
        build_synthetic_elf64(&code)
    }
}

/// 跨架构标准探测 ELF：Ring 3 将栈指针设为内核高半核地址后发起 `SYS_GETPID` -> 被返回帧校验拦截 (`-11`)。
#[cfg(feature = "qemu-test")]
pub(super) fn probe_bad_rsp_syscall_elf() -> Vec<u8> {
    #[cfg(target_arch = "x86_64")]
    {
        build_synthetic_elf64(&[
            0x48, 0xBC, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0xFF, 0xFF, 0xB8, 39, 0, 0, 0, 0x0F,
            0x05, 0xEB, 0xFE,
        ])
    }
    #[cfg(target_arch = "riscv64")]
    {
        // lui sp, 0x80000 (0xffff_ffff_8000_0000); addi a7, x0, 39; ecall; j .
        let mut code = Vec::with_capacity(16);
        for w in [0x8000_0137u32, 0x0270_0893u32, 0x0000_0073u32, 0x0000_006Fu32] {
            code.extend_from_slice(&w.to_le_bytes());
        }
        build_synthetic_elf64(&code)
    }
}

/// Ring 3 合成 ELF64 探测程序轻量汇编构造器（支持 x86_64 与 RV64I 32-bit 定长指令编码）。
#[cfg(feature = "qemu-test")]
#[derive(Clone, Copy)]
#[allow(dead_code)]
pub(super) enum Reg {
    Rax,
    Rdx,
    Rsp,
    Rsi,
    Rdi,
    R12,
    R13,
    R14,
    R15,
}

#[cfg(all(feature = "qemu-test", target_arch = "x86_64"))]
impl Reg {
    const fn enc(self) -> (u8, u8) {
        match self {
            Self::Rax => (0, 0),
            Self::Rdx => (0, 2),
            Self::Rsp => (0, 4),
            Self::Rsi => (0, 6),
            Self::Rdi => (0, 7),
            Self::R12 => (1, 4),
            Self::R13 => (1, 5),
            Self::R14 => (1, 6),
            Self::R15 => (1, 7),
        }
    }
}

#[cfg(all(feature = "qemu-test", target_arch = "riscv64"))]
impl Reg {
    const fn rv(self) -> u32 {
        match self {
            Self::Rax => 10, // a0
            Self::Rdx => 12, // a2
            Self::Rsp => 2,  // sp
            Self::Rsi => 11, // a1
            Self::Rdi => 10, // a0
            Self::R12 => 18, // s2
            Self::R13 => 19, // s3
            Self::R14 => 20, // s4
            Self::R15 => 21, // s5
        }
    }
}

#[cfg(feature = "qemu-test")]
#[derive(Clone, Copy)]
#[allow(dead_code)]
pub(super) enum Arg {
    Imm(u32),
    Imm64(u64),
    Reg(Reg),
    RspOff(u8),
    Str(usize),
}

#[cfg(feature = "qemu-test")]
pub(super) struct AsmProbeBuilder {
    code: Vec<u8>,
    strings: Vec<&'static [u8]>,
    str_patches: Vec<(usize, usize)>,
}

#[cfg(all(feature = "qemu-test", target_arch = "x86_64"))]
impl AsmProbeBuilder {
    pub fn new() -> Self {
        Self {
            code: Vec::with_capacity(256),
            strings: Vec::new(),
            str_patches: Vec::new(),
        }
    }

    pub fn raw(&mut self, bytes: &[u8]) {
        self.code.extend_from_slice(bytes);
    }

    pub fn sub_rsp(&mut self, bytes: u8) {
        if bytes <= 127 {
            self.raw(&[0x48, 0x83, 0xEC, bytes]);
        } else {
            self.raw(&[0x48, 0x81, 0xEC]);
            self.raw(&(bytes as u32).to_le_bytes());
        }
    }

    pub fn intern(&mut self, s: &'static [u8]) -> usize {
        let idx = self.strings.len();
        self.strings.push(s);
        idx
    }

    fn load_arg(&mut self, slot: usize, arg: Arg) {
        const DST: [(u8, u8); 5] = [(0, 7), (0, 6), (0, 2), (1, 2), (1, 0)];
        match arg {
            Arg::Imm(v) => {
                match slot {
                    0 => self.code.push(0xBF),
                    1 => self.code.push(0xBE),
                    2 => self.code.push(0xBA),
                    3 => self.raw(&[0x41, 0xBA]),
                    4 => self.raw(&[0x41, 0xB8]),
                    _ => panic!("unsupported syscall arg slot"),
                }
                self.raw(&v.to_le_bytes());
            }
            Arg::Imm64(v) => {
                match slot {
                    0 => self.raw(&[0x48, 0xBF]),
                    1 => self.raw(&[0x48, 0xBE]),
                    2 => self.raw(&[0x48, 0xBA]),
                    3 => self.raw(&[0x49, 0xBA]),
                    4 => self.raw(&[0x49, 0xB8]),
                    _ => panic!("unsupported syscall arg slot"),
                }
                self.raw(&v.to_le_bytes());
            }
            Arg::Str(idx) => {
                match slot {
                    0 => self.code.push(0xBF),
                    1 => self.code.push(0xBE),
                    2 => self.code.push(0xBA),
                    3 => self.raw(&[0x41, 0xBA]),
                    4 => self.raw(&[0x41, 0xB8]),
                    _ => panic!("unsupported syscall arg slot"),
                }
                let patch_off = self.code.len();
                self.raw(&[0, 0, 0, 0]);
                self.str_patches.push((patch_off, idx));
            }
            Arg::RspOff(off) => match slot {
                0 => self.raw(&[0x48, 0x8D, 0x7C, 0x24, off]),
                1 => self.raw(&[0x48, 0x8D, 0x74, 0x24, off]),
                2 => self.raw(&[0x48, 0x8D, 0x54, 0x24, off]),
                3 => self.raw(&[0x4C, 0x8D, 0x54, 0x24, off]),
                4 => self.raw(&[0x4C, 0x8D, 0x44, 0x24, off]),
                _ => panic!("unsupported syscall arg slot"),
            },
            Arg::Reg(r) => {
                let (sh, sl) = r.enc();
                let (dh, dl) = DST[slot];
                self.raw(&[0x48 | (sh << 2) | dh, 0x89, 0xC0 | (sl << 3) | dl]);
            }
        }
    }

    pub fn syscall(&mut self, nr: u32, args: &[Arg]) {
        for (slot, &arg) in args.iter().enumerate() {
            self.load_arg(slot, arg);
        }
        self.code.push(0xB8);
        self.raw(&nr.to_le_bytes());
        self.raw(&[0x0F, 0x05]);
    }

    pub fn save_rax(&mut self, dst: Reg) {
        let (dh, dl) = dst.enc();
        self.raw(&[0x48 | dh, 0x89, 0xC0 | dl]);
    }

    fn emit_cond_exit(&mut self, skip_jcc: u8, fail_code: u8) {
        self.raw(&[
            skip_jcc, 12, 0xBF, fail_code, 0, 0, 0, 0xB8, 60, 0, 0, 0, 0x0F, 0x05,
        ]);
    }

    pub fn expect_eq(&mut self, expected: i32, fail_code: u8) {
        self.raw(&[0x48, 0x3D]);
        self.raw(&expected.to_le_bytes());
        self.emit_cond_exit(0x74, fail_code);
    }

    pub fn expect_nonneg(&mut self, fail_code: u8) {
        self.raw(&[0x48, 0x85, 0xC0]);
        self.emit_cond_exit(0x79, fail_code);
    }

    pub fn expect_pos(&mut self, fail_code: u8) {
        self.raw(&[0x48, 0x85, 0xC0]);
        self.emit_cond_exit(0x7F, fail_code);
    }

    pub fn expect_stack_i32_eq(&mut self, off: u8, val: i8, fail_code: u8) {
        if off == 0 {
            self.raw(&[0x83, 0x3C, 0x24, val as u8]);
        } else {
            self.raw(&[0x83, 0x7C, 0x24, off, val as u8]);
        }
        self.fail_if_ne(fail_code);
    }

    pub fn fail_if_ne(&mut self, fail_code: u8) {
        self.emit_cond_exit(0x74, fail_code);
    }

    pub fn fail_if_eq(&mut self, fail_code: u8) {
        self.emit_cond_exit(0x75, fail_code);
    }

    pub fn jnz_rax_placeholder(&mut self) -> usize {
        self.raw(&[0x48, 0x85, 0xC0, 0x0F, 0x85]);
        let pos = self.code.len();
        self.raw(&[0, 0, 0, 0]);
        pos
    }

    pub fn patch_jnz(&mut self, placeholder: usize) {
        let rel = (self.code.len() as i32) - ((placeholder + 4) as i32);
        self.code[placeholder..placeholder + 4].copy_from_slice(&rel.to_le_bytes());
    }

    pub fn exit(&mut self, code: u8) {
        self.raw(&[
            0xBF, code, 0, 0, 0, 0xB8, 60, 0, 0, 0, 0x0F, 0x05, 0xEB, 0xFE,
        ]);
    }

    pub fn finish_elf(mut self) -> Vec<u8> {
        let mut vas = Vec::with_capacity(self.strings.len());
        for s in &self.strings {
            let va = 0x0040_0000u32 + (self.code.len() as u32);
            self.code.extend_from_slice(s);
            vas.push(va);
        }
        for (off, idx) in self.str_patches {
            self.code[off..off + 4].copy_from_slice(&vas[idx].to_le_bytes());
        }
        build_synthetic_elf64(&self.code)
    }
}

/// RISC-V 64I 32-bit 定长探测指令编码器（零压缩指令，所有跳转偏移精确按 4 字节对齐）。
#[cfg(all(feature = "qemu-test", target_arch = "riscv64"))]
#[allow(dead_code)]
impl AsmProbeBuilder {
    pub fn new() -> Self {
        Self {
            code: Vec::with_capacity(512),
            strings: Vec::new(),
            str_patches: Vec::new(),
        }
    }

    fn emit(&mut self, insn: u32) {
        self.code.extend_from_slice(&insn.to_le_bytes());
    }

    fn emit_addi(&mut self, rd: u32, rs1: u32, imm: i32) {
        let imm12 = (imm as u32) & 0xFFF;
        self.emit((imm12 << 20) | (rs1 << 15) | (rd << 7) | 0x13);
    }

    fn emit_lui(&mut self, rd: u32, imm20_shifted: u32) {
        self.emit((imm20_shifted & 0xFFFF_F000) | (rd << 7) | 0x37);
    }

    fn emit_branch(&mut self, funct3: u32, rs1: u32, rs2: u32, imm: i32) {
        let u = imm as u32;
        let b12 = (u >> 12) & 1;
        let b11 = (u >> 11) & 1;
        let b10_5 = (u >> 5) & 0x3F;
        let b4_1 = (u >> 1) & 0xF;
        self.emit(
            (b12 << 31)
                | (b10_5 << 25)
                | (rs2 << 20)
                | (rs1 << 15)
                | (funct3 << 12)
                | (b4_1 << 8)
                | (b11 << 7)
                | 0x63,
        );
    }

    fn emit_li_i32(&mut self, rd: u32, val: i32) {
        if (-2048..=2047).contains(&val) {
            self.emit_addi(rd, 0, val);
        } else {
            let lo = (val << 20) >> 20;
            let hi = (val - lo) as u32;
            self.emit_lui(rd, hi);
            if lo != 0 {
                self.emit_addi(rd, rd, lo);
            }
        }
    }

    pub fn sub_rsp(&mut self, bytes: u8) {
        let aligned = ((bytes as i32) + 15) & !15;
        self.emit_addi(2, 2, -aligned);
    }

    pub fn intern(&mut self, s: &'static [u8]) -> usize {
        let idx = self.strings.len();
        self.strings.push(s);
        idx
    }

    fn load_arg(&mut self, slot: usize, arg: Arg) {
        let rd = 10u32 + (slot as u32); // a0..a4
        match arg {
            Arg::Imm(v) => self.emit_li_i32(rd, v as i32),
            Arg::Imm64(v) => {
                // 简洁 64-bit 常量装载（支持高半核 0xffff... 及任意 64-bit）
                let hi32 = ((v >> 32) as u32) as i32;
                let lo32 = (v as u32) as i32;
                if hi32 == 0 && lo32 >= 0 {
                    self.emit_li_i32(rd, lo32);
                } else {
                    self.emit_li_i32(rd, hi32);
                    // slli rd, rd, 32
                    self.emit((32u32 << 20) | (rd << 15) | (1 << 12) | (rd << 7) | 0x13);
                    if lo32 != 0 {
                        // t1(6) = lo32 (zero-extended if negative), or rd, rd, t1
                        let lo_u = v as u32;
                        let hi16 = (lo_u >> 16) as i32;
                        let lo16 = (lo_u & 0xFFFF) as i32;
                        self.emit_li_i32(6, hi16);
                        self.emit((16u32 << 20) | (6u32 << 15) | (1 << 12) | (6u32 << 7) | 0x13);
                        self.emit_li_i32(7, lo16);
                        self.emit((7u32 << 20) | (6u32 << 15) | (6 << 12) | (6u32 << 7) | 0x33);
                        self.emit((6u32 << 20) | (rd << 15) | (6 << 12) | (rd << 7) | 0x33);
                    }
                }
            }
            Arg::Str(idx) => {
                let patch_off = self.code.len();
                // 预留 2 条指令：lui rd, hi20; addi rd, rd, lo12
                self.emit_lui(rd, 0);
                self.emit_addi(rd, rd, 0);
                self.str_patches.push((patch_off, idx));
            }
            Arg::RspOff(off) => self.emit_addi(rd, 2, off as i32),
            Arg::Reg(r) => {
                let rs = r.rv();
                if rs != rd {
                    self.emit_addi(rd, rs, 0);
                }
            }
        }
    }

    pub fn syscall(&mut self, nr: u32, args: &[Arg]) {
        // 先装载所有非 a0 源或按逆序/安全顺序：若后续参数引用 Reg::Rax (a0)，先暂存至 t0(5)
        let uses_a0_later = args
            .iter()
            .enumerate()
            .any(|(i, a)| i > 0 && matches!(a, Arg::Reg(Reg::Rax | Reg::Rdi)));
        if uses_a0_later {
            self.emit_addi(5, 10, 0); // t0 = a0
        }
        for (slot, &arg) in args.iter().enumerate() {
            if uses_a0_later && matches!(arg, Arg::Reg(Reg::Rax | Reg::Rdi)) {
                self.emit_addi(10 + (slot as u32), 5, 0);
            } else {
                self.load_arg(slot, arg);
            }
        }
        self.emit_li_i32(17, nr as i32); // a7 = nr
        self.emit(0x0000_0073); // ecall
    }

    pub fn save_rax(&mut self, dst: Reg) {
        self.emit_addi(dst.rv(), 10, 0);
    }

    fn emit_fail_block(&mut self, fail_code: u8) {
        // 3 条指令 = 12 字节：addi a0, x0, fail_code; addi a7, x0, 60; ecall
        self.emit_addi(10, 0, fail_code as i32);
        self.emit_addi(17, 0, 60);
        self.emit(0x0000_0073);
    }

    pub fn expect_eq(&mut self, expected: i32, fail_code: u8) {
        self.emit_li_i32(5, expected); // t0 = expected
        self.emit_branch(0b000, 10, 5, 16); // beq a0, t0, +16 (skip 12B fail block)
        self.emit_fail_block(fail_code);
    }

    pub fn expect_nonneg(&mut self, fail_code: u8) {
        self.emit_branch(0b101, 10, 0, 16); // bge a0, x0, +16
        self.emit_fail_block(fail_code);
    }

    pub fn expect_pos(&mut self, fail_code: u8) {
        self.emit_branch(0b100, 0, 10, 16); // blt x0, a0, +16 (0 < a0)
        self.emit_fail_block(fail_code);
    }

    pub fn expect_stack_i32_eq(&mut self, off: u8, val: i8, fail_code: u8) {
        // lw t0, off(sp)
        let imm12 = (off as u32) & 0xFFF;
        self.emit((imm12 << 20) | (2u32 << 15) | (0b010 << 12) | (5u32 << 7) | 0x03);
        self.emit_addi(6, 0, val as i32); // t1 = val
        self.emit_branch(0b000, 5, 6, 16); // beq t0, t1, +16
        self.emit_fail_block(fail_code);
    }

    pub fn jnz_rax_placeholder(&mut self) -> usize {
        // beq a0, x0, +8; jal x0, target (patched in patch_jnz, supports ±1 MiB)
        self.emit_branch(0b000, 10, 0, 8);
        let pos = self.code.len();
        self.emit(0x0000_006F);
        pos
    }

    pub fn patch_jnz(&mut self, placeholder: usize) {
        let rel = (self.code.len() as i32) - (placeholder as i32);
        let u = rel as u32;
        let b20 = (u >> 20) & 1;
        let b10_1 = (u >> 1) & 0x3FF;
        let b11 = (u >> 11) & 1;
        let b19_12 = (u >> 12) & 0xFF;
        let jal = (b20 << 31) | (b10_1 << 21) | (b11 << 20) | (b19_12 << 12) | 0x6F;
        self.code[placeholder..placeholder + 4].copy_from_slice(&jal.to_le_bytes());
    }

    pub fn exit(&mut self, code: u8) {
        self.emit_addi(10, 0, code as i32);
        self.emit_addi(17, 0, 60);
        self.emit(0x0000_0073); // ecall
        self.emit(0x0000_006F); // j .
    }

    pub fn finish_elf(mut self) -> Vec<u8> {
        let mut vas = Vec::with_capacity(self.strings.len());
        for s in &self.strings {
            let va = 0x0040_0000u32 + (self.code.len() as u32);
            self.code.extend_from_slice(s);
            vas.push(va);
        }
        for (off, idx) in self.str_patches {
            let va = vas[idx] as i32;
            let lo = (va << 20) >> 20;
            let hi = (va - lo) as u32;
            let orig_lui = u32::from_le_bytes(self.code[off..off + 4].try_into().unwrap());
            let rd = (orig_lui >> 7) & 0x1F;
            let lui = (hi & 0xFFFF_F000) | (rd << 7) | 0x37;
            let addi = (((lo as u32) & 0xFFF) << 20) | (rd << 15) | (rd << 7) | 0x13;
            self.code[off..off + 4].copy_from_slice(&lui.to_le_bytes());
            self.code[off + 4..off + 8].copy_from_slice(&addi.to_le_bytes());
        }
        build_synthetic_elf64(&self.code)
    }
}
