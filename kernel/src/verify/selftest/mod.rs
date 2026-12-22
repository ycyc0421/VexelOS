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
#[cfg(feature = "qemu-test")]
pub use net_ipc::{
    run_all_m8a_selftests, test_m12_exec_ipc_epoll, test_m13b_getrandom_and_m12_p2,
};
pub use smp_sched::run_all_m2_selftests;
#[cfg(feature = "qemu-test")]
pub use user_ring3::run_all_m3b_selftests;

#[cfg(feature = "qemu-test")]
use alloc::vec::Vec;

/// 构造最小合法静态 ELF64 探测镜像（1 个 R|X `PT_LOAD` 段于 `0x0040_0000`，`e_entry = 0x0040_0000`）。
#[cfg(feature = "qemu-test")]
pub(super) fn build_synthetic_elf64(code: &[u8]) -> Vec<u8> {
    assert!(!code.is_empty() && code.len() <= 4096);
    let mut img = alloc::vec![0u8; 0x1000 + code.len()];
    img[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    img[4] = 2; // ELFCLASS64
    img[5] = 1; // ELFDATA2LSB
    img[6] = 1; // EV_CURRENT
    img[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    img[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    img[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    img[24..32].copy_from_slice(&0x0040_0000u64.to_le_bytes()); // e_entry
    img[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    img[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    img[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    img[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

    // Program header 0: PT_LOAD (PF_R | PF_X)
    img[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    img[68..72].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    img[72..80].copy_from_slice(&0x1000u64.to_le_bytes()); // p_offset
    img[80..88].copy_from_slice(&0x0040_0000u64.to_le_bytes()); // p_vaddr
    img[88..96].copy_from_slice(&0x0040_0000u64.to_le_bytes()); // p_paddr
    img[96..104].copy_from_slice(&(code.len() as u64).to_le_bytes()); // p_filesz
    img[104..112].copy_from_slice(&(code.len() as u64).to_le_bytes()); // p_memsz
    img[112..120].copy_from_slice(&0x1000u64.to_le_bytes()); // p_align

    img[0x1000..0x1000 + code.len()].copy_from_slice(code);
    img
}

/// Ring 3 合成 ELF64 探测程序轻量 x86_64 汇编构造器（供自检复用，消除手工十六进制样板）。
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

#[cfg(feature = "qemu-test")]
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

#[cfg(feature = "qemu-test")]
#[derive(Clone, Copy)]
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

#[cfg(feature = "qemu-test")]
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
            Arg::RspOff(off) => {
                match slot {
                    0 => self.raw(&[0x48, 0x8D, 0x7C, 0x24, off]),
                    1 => self.raw(&[0x48, 0x8D, 0x74, 0x24, off]),
                    2 => self.raw(&[0x48, 0x8D, 0x54, 0x24, off]),
                    3 => self.raw(&[0x4C, 0x8D, 0x54, 0x24, off]),
                    4 => self.raw(&[0x4C, 0x8D, 0x44, 0x24, off]),
                    _ => panic!("unsupported syscall arg slot"),
                }
            }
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
        self.raw(&[skip_jcc, 12, 0xBF, fail_code, 0, 0, 0, 0xB8, 60, 0, 0, 0, 0x0F, 0x05]);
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
        self.raw(&[0xBF, code, 0, 0, 0, 0xB8, 60, 0, 0, 0, 0x0F, 0x05, 0xEB, 0xFE]);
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
