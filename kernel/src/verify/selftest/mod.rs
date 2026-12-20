//! VexelOS 全栈白盒自检与回归套件（按子系统垂直拆解）。
//!
//! 同时服务于：
//! 1. `qemu-test` BIOS/UEFI 自动化冒烟模式下的严格全量断言；
//! 2. 生产启动阶段的无 Panic 韧性诊断；
//! 3. 交互式内核控制台命令：`test-hugepage`、`test-demand`、`bench-mem`。

#[cfg(feature = "qemu-test")]
mod slice_c_audit;
#[cfg(feature = "qemu-test")]
mod audit_m9;
mod boot_mm;
#[cfg(feature = "qemu-test")]
mod contracts_tty;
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
mod smp_sched;
#[cfg(feature = "qemu-test")]
mod user_ring3;

pub use boot_mm::{
    run_all_boot_selftests, test_demand_paging, test_hugepage_split, try_run_bench_mem,
};
#[cfg(feature = "qemu-test")]
pub use contracts_tty::test_stage2a_contracts_and_tty;
#[cfg(feature = "qemu-test")]
pub use shell_repl::test_stage2b_shell_and_chat;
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
