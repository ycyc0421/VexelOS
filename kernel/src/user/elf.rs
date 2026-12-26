//! ELF64 可执行文件解析与加载器（严格 `W^X` 与溢出边界校验）。
//!
//! 安全校验清单：
//! - 验证 `\x7fELF` 魔数、64-bit (`ELFCLASS64`)、小端 (`ELFDATA2LSB`)、`ET_EXEC` / `ET_DYN`、目标架构；
//! - 全程使用溢出检查算术校验 Program Header 表与每个 `PT_LOAD` 段的 `p_offset + p_filesz <= len`、
//!   `p_filesz <= p_memsz` 及虚拟地址范围严格落入 `[USER_MIN_ADDR, USER_STACK_GUARD_VA)`；
//! - 严格强制 **`W^X`**（拒绝同时携带 `PF_W | PF_X` 的段，非可执行段强制置位 `NX`）；
//! - 自动零填充 `.bss` 及页内对齐填充区；
//! - 核验入口 `e_entry` 落于已加载的可执行 `PT_LOAD` 段内；
//! - 映射带底端 4 KiB 未映射 Guard Page 的用户态栈（`USER | WRITABLE | NX`）。

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::arch::cpu;
use crate::mm::addr::{
    LINUX_USER_STACK_GUARD_VA, LINUX_USER_STACK_PREMAP_PAGES, PAGE_SIZE_4K, USER_MIN_ADDR,
    USER_MMAP_BASE, USER_PIE_LOAD_BASE, USER_STACK_GUARD_VA, USER_STACK_PAGES, USER_STACK_TOP,
    VirtAddr, align_down, align_up,
};
use crate::mm::address_space::{
    AddressSpace, MAX_USER_RESIDENT_PAGES, SandboxMemAccount, vma_to_page_flags,
};
use crate::mm::buddy::{self, KERNEL_BUDDY_HEADROOM_FRAMES};
use crate::mm::elf_cache::{self, ELF_PERM_EXEC, ELF_PERM_READ, ImagePageKey};
use crate::mm::vma::{VmaArea, VmaFlags, VmaKind};
use crate::mm::vmm::{self, PageFlags};
use crate::user::AbiPersonality;

const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const EV_CURRENT: u8 = 1;
const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
#[cfg(target_arch = "x86_64")]
const EM_TARGET: u16 = 62; // EM_X86_64
#[cfg(target_arch = "riscv64")]
const EM_TARGET: u16 = 243; // EM_RISCV
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_NOTE: u32 = 4;
const PT_GNU_STACK: u32 = 0x6474_e551;

const NT_VEXEL_ABI: u32 = 1;
const VEXEL_NOTE_NAME: &[u8; 8] = b"VexelOS\0";

// Linux ELF Auxiliary Vector (auxv) 常量
const AT_NULL: u64 = 0;
const AT_PHDR: u64 = 3;
const AT_PHENT: u64 = 4;
const AT_PHNUM: u64 = 5;
const AT_PAGESZ: u64 = 6;
const AT_BASE: u64 = 7;
const AT_FLAGS: u64 = 8;
const AT_ENTRY: u64 = 9;
const AT_UID: u64 = 11;
const AT_EUID: u64 = 12;
const AT_GID: u64 = 13;
const AT_EGID: u64 = 14;
const AT_CLKTCK: u64 = 17;
const AT_SECURE: u64 = 23;
const AT_RANDOM: u64 = 25;
const AT_EXECFN: u64 = 31;
const MUSL_INTERP: &str = "/lib/ld-musl-x86_64.so.1";

const PF_X: u32 = 1 << 0;
const PF_W: u32 = 1 << 1;
const PF_R: u32 = 1 << 2;

const ELF64_EHDR_SIZE: usize = 64;
const ELF64_PHDR_SIZE: usize = 56;
const MAX_ELF_PHDRS: usize = 64;

/// ELF64 加载失败错误分类。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElfError {
    Truncated,
    InvalidHeader,
    UnsupportedArchOrType,
    DynamicNotSupported,
    NxRequired,
    BoundsViolation,
    WriteExecuteViolation,
    OverlappingSegments,
    InvalidEntryPoint,
    QuotaExceeded,
    OutOfMemory,
    MapFailed,
}

impl ElfError {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Truncated => "ELF binary truncated",
            Self::InvalidHeader => "invalid ELF64 header",
            Self::UnsupportedArchOrType => "unsupported ELF type or machine (expected ET_EXEC x86_64)",
            Self::DynamicNotSupported => "unsupported dynamic ELF configuration",
            Self::NxRequired => "hardware NXE required to launch Ring 3 ELF64",
            Self::BoundsViolation => "ELF segment bounds or arithmetic overflow",
            Self::WriteExecuteViolation => "ELF segment violates strict W^X (PF_W|PF_X)",
            Self::OverlappingSegments => "ELF PT_LOAD segments overlap",
            Self::InvalidEntryPoint => "ELF entry point outside executable PT_LOAD byte range",
            Self::QuotaExceeded => "sandbox memory quota exceeded while loading ELF64",
            Self::OutOfMemory => "out of physical memory or ELF page budget exceeded",
            Self::MapFailed => "page table mapping failed loading ELF64",
        }
    }
}

/// 可信不可变镜像来源标识（仅由只读 InitRD `execve`/`fexecve` 传入，用于跨执行域共享只读页）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElfImageIdentity {
    pub image_generation: u64,
    pub object_id: u64,
}

/// 加载完毕的 ELF64 进程映像（持有隔离 `AddressSpace` 与 System V AMD64 初始入口上下文）。
pub struct LoadedElf {
    pub address_space: AddressSpace,
    pub personality: crate::user::AbiPersonality,
    pub entry_rip: u64,
    pub user_rsp: u64,
    pub argc: u64,
    pub argv_ptr: u64,
    pub envp_ptr: u64,
    #[allow(dead_code)]
    pub segments_loaded: usize,
    #[allow(dead_code)]
    pub pages_mapped: usize,
    #[allow(dead_code)]
    pub shared_ro_pages: usize,
}

fn has_vexel_abi_note(bytes: &[u8], p_offset: u64, p_filesz: u64) -> bool {
    let Ok(start) = usize::try_from(p_offset) else {
        return false;
    };
    let Ok(len) = usize::try_from(p_filesz) else {
        return false;
    };
    let Some(end) = start.checked_add(len) else {
        return false;
    };
    if end > bytes.len() {
        return false;
    }
    let mut cur = start;
    while cur + 12 <= end {
        let namesz = read_u32_le(bytes, cur) as usize;
        let descsz = read_u32_le(bytes, cur + 4) as usize;
        let note_type = read_u32_le(bytes, cur + 8);
        let Some(name_start) = cur.checked_add(12) else {
            break;
        };
        let Some(name_aligned) = namesz.checked_add(3).map(|n| n & !3) else {
            break;
        };
        let Some(desc_start) = name_start.checked_add(name_aligned) else {
            break;
        };
        let Some(desc_aligned) = descsz.checked_add(3).map(|n| n & !3) else {
            break;
        };
        let Some(next) = desc_start.checked_add(desc_aligned) else {
            break;
        };
        if name_start.checked_add(namesz).is_none_or(|e| e > end)
            || desc_start.checked_add(descsz).is_none_or(|e| e > end)
        {
            break;
        }
        if namesz == VEXEL_NOTE_NAME.len()
            && note_type == NT_VEXEL_ABI
            && descsz >= 4
            && &bytes[name_start..name_start + VEXEL_NOTE_NAME.len()] == VEXEL_NOTE_NAME
        {
            return true;
        }
        if next <= cur {
            break;
        }
        cur = next;
    }
    false
}

#[inline]
fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

/// 将内核字节切片直接写入新建隔离 [`AddressSpace`] 已映射的用户栈页（通过 HHDM 物理直映，绝不切换 CR3）。
fn write_stack_bytes(addr_space: &AddressSpace, mut va: u64, data: &[u8]) -> Result<(), ElfError> {
    let pml4 = addr_space.pml4_phys();
    let mut off = 0usize;
    while off < data.len() {
        let page_va = align_down(va, PAGE_SIZE_4K);
        let page_off = (va - page_va) as usize;
        let chunk = ((PAGE_SIZE_4K as usize) - page_off).min(data.len() - off);
        let walk = vmm::walk_va_in(pml4, VirtAddr::new(page_va));
        let Some(phys) = walk.phys_addr else {
            return Err(ElfError::MapFailed);
        };
        let dst = (phys.to_virt().as_u64() as *mut u8).wrapping_add(page_off);
        unsafe {
            core::ptr::copy_nonoverlapping(data.as_ptr().add(off), dst, chunk);
        }
        off += chunk;
        va += chunk as u64;
    }
    Ok(())
}

struct AuxvInfo {
    at_phdr: u64,
    at_phent: u64,
    at_phnum: u64,
    at_entry: u64,
    at_base: u64,
}

/// 在用户栈顶按 System V AMD64 ABI 布局写入
/// `[argc][argv_ptrs...][0][envp_ptrs...][0][auxv... (Linux)][strings...][AT_RANDOM (Linux)]`，
/// 返回 16 字节严格对齐的 `(user_rsp, argc, argv_ptr, envp_ptr)`。
fn setup_sysv_stack(
    addr_space: &AddressSpace,
    premap_base: u64,
    argv: &[String],
    envp: &[String],
    auxv_info: Option<AuxvInfo>,
    execfn: &str,
) -> Result<(u64, u64, u64, u64), ElfError> {
    let mut str_cursor = USER_STACK_TOP;
    let mut argv_addrs = Vec::with_capacity(argv.len());
    let mut envp_addrs = Vec::with_capacity(envp.len());

    // 若为 Linux ABI，在栈最高处写入 16 字节内核 ChaCha20 CSPRNG AT_RANDOM
    let random_va = if auxv_info.is_some() {
        if str_cursor < premap_base + 16 {
            return Err(ElfError::BoundsViolation);
        }
        str_cursor -= 16;
        let mut rand_bytes = [0u8; 16];
        crate::arch::random::fill_bytes(&mut rand_bytes);
        write_stack_bytes(addr_space, str_cursor, &rand_bytes)?;
        str_cursor
    } else {
        0
    };

    let execfn_va = if auxv_info.is_some() {
        let need = execfn.len() as u64 + 1;
        if need > str_cursor - premap_base {
            return Err(ElfError::BoundsViolation);
        }
        str_cursor -= need;
        write_stack_bytes(addr_space, str_cursor, execfn.as_bytes())?;
        write_stack_bytes(addr_space, str_cursor + need - 1, &[0])?;
        str_cursor
    } else {
        0
    };

    // 先写入 envp 字符串（末尾含 NUL），再写入 argv 字符串
    for s in envp.iter().rev() {
        let bytes = s.as_bytes();
        let need = (bytes.len() + 1) as u64;
        if str_cursor < premap_base + need {
            return Err(ElfError::BoundsViolation);
        }
        str_cursor -= need;
        write_stack_bytes(addr_space, str_cursor, bytes)?;
        write_stack_bytes(addr_space, str_cursor + bytes.len() as u64, &[0u8])?;
        envp_addrs.push(str_cursor);
    }
    envp_addrs.reverse();

    for s in argv.iter().rev() {
        let bytes = s.as_bytes();
        let need = (bytes.len() + 1) as u64;
        if str_cursor < premap_base + need {
            return Err(ElfError::BoundsViolation);
        }
        str_cursor -= need;
        write_stack_bytes(addr_space, str_cursor, bytes)?;
        write_stack_bytes(addr_space, str_cursor + bytes.len() as u64, &[0u8])?;
        argv_addrs.push(str_cursor);
    }
    argv_addrs.reverse();

    let auxv_entries: [(u64, u64); 16] = if let Some(info) = auxv_info.as_ref() {
        [
            (AT_PHDR, info.at_phdr),
            (AT_PHENT, info.at_phent),
            (AT_PHNUM, info.at_phnum),
            (AT_PAGESZ, PAGE_SIZE_4K),
            (AT_BASE, info.at_base),
            (AT_FLAGS, 0),
            (AT_ENTRY, info.at_entry),
            (AT_UID, 0),
            (AT_EUID, 0),
            (AT_GID, 0),
            (AT_EGID, 0),
            (AT_CLKTCK, 100),
            (AT_SECURE, 0),
            (AT_RANDOM, random_va),
            (AT_EXECFN, execfn_va),
            (AT_NULL, 0),
        ]
    } else {
        [(AT_NULL, 0); 16]
    };
    let auxv_qwords = if auxv_info.is_some() {
        auxv_entries.len() * 2
    } else {
        0
    };

    // 对齐字符串区下界，再构造 `[argc][argv...][0][envp...][0][auxv...]` 并强制 RSP 16 字节对齐
    str_cursor &= !0xFu64;
    let qwords = 1usize + argv.len() + 1 + envp.len() + 1 + auxv_qwords;
    let table_bytes = (qwords as u64) * 8;
    if str_cursor < premap_base + table_bytes + 512 {
        return Err(ElfError::BoundsViolation);
    }
    let rsp = (str_cursor - table_bytes) & !0xFu64;

    let mut cur = rsp;
    let argc = argv.len() as u64;
    write_stack_bytes(addr_space, cur, &argc.to_le_bytes())?;
    cur += 8;

    let argv_ptr = cur;
    for &ptr in &argv_addrs {
        write_stack_bytes(addr_space, cur, &ptr.to_le_bytes())?;
        cur += 8;
    }
    write_stack_bytes(addr_space, cur, &0u64.to_le_bytes())?;
    cur += 8;

    let envp_ptr = cur;
    for &ptr in &envp_addrs {
        write_stack_bytes(addr_space, cur, &ptr.to_le_bytes())?;
        cur += 8;
    }
    write_stack_bytes(addr_space, cur, &0u64.to_le_bytes())?;
    cur += 8;

    if auxv_info.is_some() {
        for &(key, val) in &auxv_entries {
            write_stack_bytes(addr_space, cur, &key.to_le_bytes())?;
            cur += 8;
            write_stack_bytes(addr_space, cur, &val.to_le_bytes())?;
            cur += 8;
        }
    }

    Ok((rsp, argc, argv_ptr, envp_ptr))
}

/// 严格解析并加载 ELF64 可执行镜像至新建的隔离 [`AddressSpace`] 中（无额外参数）。
pub fn load_elf64(bytes: &[u8]) -> Result<LoadedElf, ElfError> {
    let mem_account = Arc::new(SandboxMemAccount::new_unlimited());
    load_elf64_into(bytes, mem_account, false, &[], &[])
}

/// 严格解析并加载 ELF64 可执行镜像至继承指定 `mem_account` 与 `zero_on_free` 策略的新建隔离 [`AddressSpace`] 中，
/// 同时按 System V AMD64 ABI 在用户栈顶写入 `argc`/`argv`/`envp`（供 `SYS_EXECVE` / `SYS_FEXECVE` 与内核加载共用）。
pub fn load_elf64_into(
    bytes: &[u8],
    mem_account: Arc<SandboxMemAccount>,
    zero_on_free: bool,
    argv: &[String],
    envp: &[String],
) -> Result<LoadedElf, ElfError> {
    load_elf64_into_with_identity(bytes, mem_account, zero_on_free, argv, envp, None)
}

/// 带可选不可变镜像来源 [`ElfImageIdentity`] 的 ELF64 加载器：
/// 当 `image_identity.is_some()` 且只读页共享缓存启用时，仅对对齐、完整覆盖、权限一致的 `RX`/`R` 整页
/// 调用 [`elf_cache::get_or_load`] 共享映射；可写段、BSS、栈、非整页尾部及非 InitRD 来源一律保持严格私有。
pub fn load_elf64_into_with_identity(
    bytes: &[u8],
    mem_account: Arc<SandboxMemAccount>,
    zero_on_free: bool,
    argv: &[String],
    envp: &[String],
    image_identity: Option<ElfImageIdentity>,
) -> Result<LoadedElf, ElfError> {
    load_exec_image(
        bytes,
        mem_account,
        zero_on_free,
        argv,
        envp,
        image_identity,
        argv.first().map_or("", String::as_str),
        true,
    )
}

struct MappedImage {
    personality: AbiPersonality,
    entry: u64,
    bias: u64,
    end: u64,
    phdr: u64,
    phnum: u64,
    needs_interp: bool,
    segments: usize,
    pages: usize,
    shared: usize,
}

fn alloc_elf_frame(as_ref: &AddressSpace) -> Result<crate::mm::addr::PhysAddr, ElfError> {
    let mem_account = as_ref.mem_account();
    if mem_account.has_effective_quota() {
        mem_account
            .try_charge_vm_blocking(1)
            .map_err(|_| ElfError::QuotaExceeded)?;
        match buddy::alloc_user_frame_for_account(KERNEL_BUDDY_HEADROOM_FRAMES, false, mem_account.id()) {
            Some(pa) => Ok(pa),
            None => {
                mem_account.release_vm(1);
                Err(ElfError::OutOfMemory)
            }
        }
    } else {
        buddy::alloc_user_frame_zeroed(KERNEL_BUDDY_HEADROOM_FRAMES).ok_or(ElfError::OutOfMemory)
    }
}

#[inline(never)]
fn map_image(
    addr_space: &mut AddressSpace,
    bytes: &[u8],
    image_identity: Option<ElfImageIdentity>,
    is_interp: bool,
) -> Result<MappedImage, ElfError> {
    if bytes.len() < ELF64_EHDR_SIZE {
        return Err(ElfError::Truncated);
    }
    if bytes[0..4] != ELF_MAGIC
        || bytes[4] != ELFCLASS64
        || bytes[5] != ELFDATA2LSB
        || bytes[6] != EV_CURRENT
    {
        return Err(ElfError::InvalidHeader);
    }

    let e_type = read_u16_le(bytes, 16);
    let e_machine = read_u16_le(bytes, 18);
    let e_version = read_u32_le(bytes, 20);
    let e_entry = read_u64_le(bytes, 24);
    let e_phoff = read_u64_le(bytes, 32);
    let e_phentsize = read_u16_le(bytes, 54) as usize;
    let e_phnum = read_u16_le(bytes, 56) as usize;

    if (e_type != ET_EXEC && e_type != ET_DYN) || e_machine != EM_TARGET || e_version != 1 {
        return Err(ElfError::UnsupportedArchOrType);
    }
    if e_phentsize != ELF64_PHDR_SIZE || e_phnum == 0 || e_phnum > MAX_ELF_PHDRS {
        return Err(ElfError::InvalidHeader);
    }

    let ph_table_bytes = e_phnum
        .checked_mul(ELF64_PHDR_SIZE)
        .ok_or(ElfError::BoundsViolation)?;
    let ph_off_usize = usize::try_from(e_phoff).map_err(|_| ElfError::BoundsViolation)?;
    let ph_end = ph_off_usize
        .checked_add(ph_table_bytes)
        .ok_or(ElfError::BoundsViolation)?;
    if ph_end > bytes.len() {
        return Err(ElfError::BoundsViolation);
    }

    if !cpu::nxe_enabled() {
        return Err(ElfError::NxRequired);
    }

    let mut needs_interp = false;
    let mut dynamic = None;
    let mut personality = AbiPersonality::Linux;
    let mut min_load_vaddr: Option<u64> = None;

    for i in 0..e_phnum {
        let ph = ph_off_usize + i * ELF64_PHDR_SIZE;
        let p_type = read_u32_le(bytes, ph);
        let p_flags = read_u32_le(bytes, ph + 4);
        let p_offset = read_u64_le(bytes, ph + 8);
        let p_vaddr = read_u64_le(bytes, ph + 16);
        let p_filesz = read_u64_le(bytes, ph + 32);
        let p_memsz = read_u64_le(bytes, ph + 40);

        match p_type {
            PT_INTERP => {
                let end = p_offset.checked_add(p_filesz).ok_or(ElfError::BoundsViolation)?;
                let path = bytes.get(p_offset as usize..end as usize)
                    .ok_or(ElfError::BoundsViolation)?;
                // Only the immutable system loader is reachable via implicit VFS lookup.
                if !cfg!(target_arch = "x86_64") || is_interp || needs_interp
                    || path.strip_suffix(&[0]) != Some(MUSL_INTERP.as_bytes())
                {
                    return Err(ElfError::DynamicNotSupported);
                }
                needs_interp = true;
            }
            PT_DYNAMIC => {
                if dynamic.replace((p_offset, p_vaddr, p_filesz, p_memsz)).is_some() {
                    return Err(ElfError::InvalidHeader);
                }
            }
            PT_NOTE => {
                if has_vexel_abi_note(bytes, p_offset, p_filesz) {
                    personality = AbiPersonality::VexelNative;
                }
            }
            PT_GNU_STACK => {
                if (p_flags & PF_X) != 0 {
                    return Err(ElfError::WriteExecuteViolation);
                }
            }
            PT_LOAD => {
                if p_filesz > p_memsz {
                    return Err(ElfError::BoundsViolation);
                }
                if p_memsz > 0 {
                    min_load_vaddr = Some(match min_load_vaddr {
                        Some(m) => m.min(p_vaddr),
                        None => p_vaddr,
                    });
                }
            }
            _ => {}
        }
    }

    let has_dynamic = dynamic.is_some();
    if (has_dynamic && e_type == ET_EXEC && !needs_interp)
        || ((needs_interp || is_interp) && (!has_dynamic || personality != AbiPersonality::Linux))
        || (is_interp && e_type != ET_DYN)
    {
        return Err(ElfError::DynamicNotSupported);
    }
    let Some(min_vaddr) = min_load_vaddr else {
        return Err(ElfError::InvalidHeader);
    };

    let load_bias = if is_interp {
        // Keep the loader above the mmap arena and below the Linux stack.
        crate::mm::addr::USER_MMAP_LIMIT
    } else if e_type == ET_DYN {
        let min_page = align_down(min_vaddr, PAGE_SIZE_4K);
        if min_page <= USER_PIE_LOAD_BASE {
            USER_PIE_LOAD_BASE - min_page
        } else {
            0
        }
    } else {
        0
    };
    let entry_rip = e_entry
        .checked_add(load_bias)
        .ok_or(ElfError::BoundsViolation)?;

    let (stack_guard_va, stack_premap_pages) = match personality {
        AbiPersonality::VexelNative => (USER_STACK_GUARD_VA, USER_STACK_PAGES),
        AbiPersonality::Linux => (LINUX_USER_STACK_GUARD_VA, LINUX_USER_STACK_PREMAP_PAGES),
    };

    if !(USER_MIN_ADDR..stack_guard_va).contains(&entry_rip) {
        return Err(ElfError::InvalidEntryPoint);
    }

    let charge_quota = addr_space.mem_account().has_effective_quota();
    let mut segments_loaded = 0usize;
    let mut pages_mapped = 0usize;
    let mut shared_ro_pages = 0usize;
    let mut total_budget_pages = addr_space.resident_pages();
    let mut entry_in_exec_segment = false;
    let mut dynamic_mapped = false;
    let mut max_load_page_end = USER_MIN_ADDR;
    let mut at_phdr: Option<u64> = None;

    for i in 0..e_phnum {
        let ph = ph_off_usize + i * ELF64_PHDR_SIZE;
        let p_type = read_u32_le(bytes, ph);
        if p_type != PT_LOAD {
            continue;
        }
        let p_flags = read_u32_le(bytes, ph + 4);
        let p_offset = read_u64_le(bytes, ph + 8);
        let raw_vaddr = read_u64_le(bytes, ph + 16);
        let p_filesz = read_u64_le(bytes, ph + 32);
        let p_memsz = read_u64_le(bytes, ph + 40);

        // 严格在跳过 p_memsz == 0 之前校验 p_filesz <= p_memsz，防止畸形段绕过检查
        if p_filesz > p_memsz {
            return Err(ElfError::BoundsViolation);
        }
        if p_memsz == 0 {
            continue;
        }

        // 严格 W^X 校验：绝不允许同时具备可写与可执行权限
        if (p_flags & PF_W) != 0 && (p_flags & PF_X) != 0 {
            return Err(ElfError::WriteExecuteViolation);
        }
        if (p_flags & (PF_R | PF_W | PF_X)) == 0 {
            return Err(ElfError::BoundsViolation);
        }

        // 严格文件边界与虚拟地址范围溢出检查
        let file_end_u64 = p_offset
            .checked_add(p_filesz)
            .ok_or(ElfError::BoundsViolation)?;
        if file_end_u64 > bytes.len() as u64 {
            return Err(ElfError::BoundsViolation);
        }
        let p_vaddr = raw_vaddr
            .checked_add(load_bias)
            .ok_or(ElfError::BoundsViolation)?;
        if p_vaddr < USER_MIN_ADDR {
            return Err(ElfError::BoundsViolation);
        }
        let seg_end = p_vaddr
            .checked_add(p_memsz)
            .ok_or(ElfError::BoundsViolation)?;
        if seg_end > stack_guard_va {
            return Err(ElfError::BoundsViolation);
        }

        let page_start = align_down(p_vaddr, PAGE_SIZE_4K);
        let page_end = align_up(seg_end, PAGE_SIZE_4K);
        if page_end <= page_start || page_end > stack_guard_va {
            return Err(ElfError::BoundsViolation);
        }
        if addr_space.has_vma_overlap(page_start, page_end) {
            return Err(ElfError::OverlappingSegments);
        }

        // 由单进程常驻页上限（MAX_USER_RESIDENT_PAGES）+ 沙箱配额 + Buddy 余量联合管控，防止超大 .bss DoS
        let seg_pages = ((page_end - page_start) / PAGE_SIZE_4K) as usize;
        total_budget_pages = total_budget_pages
            .checked_add(seg_pages)
            .ok_or(ElfError::BoundsViolation)?;
        if total_budget_pages.saturating_add(stack_premap_pages as usize) > MAX_USER_RESIDENT_PAGES {
            return Err(ElfError::OutOfMemory);
        }
        max_load_page_end = max_load_page_end.max(page_end);

        // The runtime linker reads Elf64_Dyn entries directly from this PT_LOAD.
        if let Some((off, va, size, mem_size)) = dynamic
            && size >= 16 && size.is_multiple_of(16) && size <= mem_size
            && off >= p_offset && off.checked_add(size).is_some_and(|end| end <= file_end_u64)
            && raw_vaddr.checked_add(off - p_offset) == Some(va)
        {
            dynamic_mapped = true;
        }

        // Derive the address from the actual file-backed bytes, never an unchecked PT_PHDR.
        if at_phdr.is_none()
            && p_offset <= e_phoff
            && e_phoff.saturating_add(ph_table_bytes as u64) <= file_end_u64
        {
            at_phdr = p_vaddr.checked_add(e_phoff - p_offset);
        }

        // 精确核验入口点 entry_rip 落于某可执行 PT_LOAD 的字节区间 [p_vaddr, p_vaddr + p_memsz)（排除页对齐填充区）
        if (p_flags & PF_X) != 0 && (p_vaddr..seg_end).contains(&entry_rip) {
            entry_in_exec_segment = true;
        }

        let mut vma_flags = VmaFlags::USER | VmaFlags::READ;
        if (p_flags & PF_W) != 0 {
            vma_flags |= VmaFlags::WRITE;
        }
        if (p_flags & PF_X) != 0 {
            vma_flags |= VmaFlags::EXEC;
        }
        let (vma_kind, vma_name) = if (p_flags & PF_X) != 0 {
            (VmaKind::UserCode, "elf.text")
        } else if (p_flags & PF_W) != 0 {
            (VmaKind::UserData, "elf.data+bss")
        } else {
            (VmaKind::UserData, "elf.rodata")
        };

        addr_space
            .insert_vma(VmaArea {
                start: page_start,
                end: page_end,
                kind: vma_kind,
                flags: vma_flags,
                name: vma_name,
            })
            .map_err(|_| ElfError::OverlappingSegments)?;

        let page_flags = vma_to_page_flags(vma_flags);
        let file_seg_end = p_vaddr + p_filesz;
        let seg_is_ro = (p_flags & PF_W) == 0;
        let cache_perms = if (p_flags & PF_X) != 0 {
            ELF_PERM_READ | ELF_PERM_EXEC
        } else {
            ELF_PERM_READ
        };

        let mut page_va = page_start;
        while page_va < page_end {
            let page_next = page_va + PAGE_SIZE_4K;

            // 仅对不可变 InitRD 来源、严格只读（RX/R）、对齐且完整覆盖 4 KiB 文件内容的整页尝试共享缓存；
            // 任何非整页头尾、RW/BSS 段、或缓存失败自动降级回私有分配，且保持逻辑配额拒绝点 100% 一致。
            if seg_is_ro
                && let Some(id) = image_identity
                && elf_cache::is_enabled()
                && page_va >= p_vaddr
                && page_next <= file_seg_end
            {
                let file_off_u64 = p_offset + (page_va - p_vaddr);
                let src_off = file_off_u64 as usize;
                if file_off_u64.is_multiple_of(PAGE_SIZE_4K)
                    && src_off + (PAGE_SIZE_4K as usize) <= bytes.len()
                {
                    if charge_quota {
                        addr_space
                            .mem_account()
                            .try_charge_vm_blocking(1)
                            .map_err(|_| ElfError::QuotaExceeded)?;
                    }
                    let key = ImagePageKey {
                        image_generation: id.image_generation,
                        object_id: id.object_id,
                        page_offset: file_off_u64,
                        permissions: cache_perms,
                    };
                    match elf_cache::get_or_load(
                        key,
                        &bytes[src_off..src_off + (PAGE_SIZE_4K as usize)],
                    ) {
                        Ok((shared_pa, _hit)) => {
                            if addr_space
                                .map_user_page(VirtAddr::new(page_va), shared_pa, page_flags)
                                .is_err()
                            {
                                let _ = buddy::dec_page_refcount_and_free(shared_pa);
                                if charge_quota {
                                    addr_space.mem_account().release_vm(1);
                                }
                                return Err(ElfError::MapFailed);
                            }
                            addr_space.record_shared_elf_page(charge_quota);
                            shared_ro_pages += 1;
                            pages_mapped += 1;
                            page_va = page_next;
                            continue;
                        }
                        Err(()) => {
                            // 缓存未命中/分配失败时自动降级回私有加载（先归还刚预扣的逻辑配额再由私有路径扣费）
                            if charge_quota {
                                addr_space.mem_account().release_vm(1);
                            }
                        }
                    }
                }
            }

            let frame_pa = alloc_elf_frame(addr_space)?;

            // 计算该页与文件初始化内容 `[p_vaddr, p_vaddr + p_filesz)` 的交集（其余自动保持全零，涵盖 .bss）
            let copy_start = page_va.max(p_vaddr);
            let copy_end = page_next.min(file_seg_end);
            if copy_end > copy_start {
                let dst_off = (copy_start - page_va) as usize;
                let src_off = (p_offset + (copy_start - p_vaddr)) as usize;
                let copy_len = (copy_end - copy_start) as usize;
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        bytes.as_ptr().add(src_off),
                        frame_pa.as_mut_ptr::<u8>().add(dst_off),
                        copy_len,
                    );
                }
            }

            if addr_space
                .map_user_page(VirtAddr::new(page_va), frame_pa, page_flags)
                .is_err()
            {
                buddy::free_frame(frame_pa);
                if charge_quota {
                    addr_space.mem_account().release_vm(1);
                }
                return Err(ElfError::MapFailed);
            }
            if charge_quota {
                addr_space.record_charged_vm_page();
            }
            pages_mapped += 1;
            page_va = page_next;
        }

        segments_loaded += 1;
    }

    if segments_loaded == 0 || ((needs_interp || is_interp) && !dynamic_mapped) {
        return Err(ElfError::InvalidHeader);
    }

    // 严格核验入口点 entry_rip 落于已加载的可执行 PT_LOAD 字节区间（而非页对齐填充区）
    if !entry_in_exec_segment {
        return Err(ElfError::InvalidEntryPoint);
    }
    let Some(entry_vma) = addr_space.find_vma(entry_rip) else {
        return Err(ElfError::InvalidEntryPoint);
    };
    if !entry_vma.flags.contains(VmaFlags::USER | VmaFlags::EXEC) {
        return Err(ElfError::InvalidEntryPoint);
    }

    // Linux ABI AT_PHDR 兜底映射：当无任何 PT_LOAD 覆盖 [e_phoff, ph_end) 时，映射只读 "elf.phdr" 页并计入配额
    let final_at_phdr = if personality == AbiPersonality::Linux {
        if let Some(va) = at_phdr {
            va
        } else if needs_interp || is_interp {
            return Err(ElfError::InvalidHeader);
        } else {
            let phdr_bytes_u64 = ph_table_bytes as u64;
            let phdr_pages = align_up(phdr_bytes_u64, PAGE_SIZE_4K) / PAGE_SIZE_4K;
            let phdr_va = align_up(max_load_page_end, PAGE_SIZE_4K);
            let phdr_end_va = phdr_va
                .checked_add(phdr_pages * PAGE_SIZE_4K)
                .ok_or(ElfError::BoundsViolation)?;
            if phdr_end_va > stack_guard_va || addr_space.has_vma_overlap(phdr_va, phdr_end_va) {
                return Err(ElfError::BoundsViolation);
            }
            addr_space
                .insert_vma(VmaArea {
                    start: phdr_va,
                    end: phdr_end_va,
                    kind: VmaKind::UserData,
                    flags: VmaFlags::USER | VmaFlags::READ,
                    name: "elf.phdr",
                })
                .map_err(|_| ElfError::MapFailed)?;
            let ro_flags = PageFlags::PRESENT | PageFlags::USER | PageFlags::NO_EXECUTE;
            let mut copied = 0usize;
            for p in 0..phdr_pages {
                let page_va = VirtAddr::new(phdr_va + p * PAGE_SIZE_4K);
                let frame_pa = alloc_elf_frame(addr_space)?;
                let chunk = (ph_table_bytes - copied).min(PAGE_SIZE_4K as usize);
                if chunk > 0 {
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            bytes.as_ptr().add(ph_off_usize + copied),
                            frame_pa.as_mut_ptr::<u8>(),
                            chunk,
                        );
                    }
                    copied += chunk;
                }
                if addr_space.map_user_page(page_va, frame_pa, ro_flags).is_err() {
                    buddy::free_frame(frame_pa);
                    if charge_quota {
                        addr_space.mem_account().release_vm(1);
                    }
                    return Err(ElfError::MapFailed);
                }
                if charge_quota {
                    addr_space.record_charged_vm_page();
                }
                pages_mapped += 1;
            }
            max_load_page_end = phdr_end_va;
            phdr_va
        }
    } else {
        0
    };

    Ok(MappedImage {
        personality,
        entry: entry_rip,
        bias: load_bias,
        end: max_load_page_end,
        phdr: final_at_phdr,
        phnum: e_phnum as u64,
        needs_interp,
        segments: segments_loaded,
        pages: pages_mapped,
        shared: shared_ro_pages,
    })
}

pub fn load_exec_image(
    bytes: &[u8],
    mem_account: Arc<SandboxMemAccount>,
    zero_on_free: bool,
    argv: &[String],
    envp: &[String],
    image_identity: Option<ElfImageIdentity>,
    execfn: &str,
    allow_interp: bool,
) -> Result<LoadedElf, ElfError> {
    let charge_quota = mem_account.has_effective_quota();
    let mut addr_space = AddressSpace::new_user_with_account(mem_account, false)
        .map_err(|_| ElfError::OutOfMemory)?;
    let main = map_image(&mut addr_space, bytes, image_identity, false)?;
    let personality = main.personality;
    let mut pages_mapped = main.pages;
    let mut segments_loaded = main.segments;
    let mut shared_ro_pages = main.shared;
    let (entry_rip, at_base) = if main.needs_interp {
        if !allow_interp {
            return Err(ElfError::DynamicNotSupported);
        }
        let file = crate::fs::vfs::resolve_from("/", MUSL_INTERP)
            .map_err(|_| ElfError::DynamicNotSupported)?;
        let meta = file.fs.lookup(&file.rel_path)
            .map_err(|_| ElfError::DynamicNotSupported)?;
        if file.fs.fs_type() != "initrd" || meta.mode & 0o111 == 0 {
            return Err(ElfError::DynamicNotSupported);
        }
        let raw = file.fs.static_slice(&file.rel_path).ok_or(ElfError::DynamicNotSupported)?;
        let identity = (meta.ino != 0).then_some(ElfImageIdentity {
            image_generation: elf_cache::INITRD_IMAGE_GENERATION,
            object_id: meta.ino,
        });
        let interp = map_image(&mut addr_space, raw, identity, true)?;
        pages_mapped += interp.pages;
        segments_loaded += interp.segments;
        shared_ro_pages += interp.shared;
        (interp.entry, interp.bias)
    } else {
        (main.entry, 0)
    };
    let (stack_guard_va, stack_premap_pages) = match personality {
        AbiPersonality::VexelNative => (USER_STACK_GUARD_VA, USER_STACK_PAGES),
        AbiPersonality::Linux => (LINUX_USER_STACK_GUARD_VA, LINUX_USER_STACK_PREMAP_PAGES),
    };

    // 初始化进程 brk 堆基址与上界（紧接主映像之后，限制虚拟跨度 <= 32 MiB 且不超过 USER_MMAP_BASE / stack_guard_va）
    let brk_base = align_up(main.end, PAGE_SIZE_4K).max(USER_MIN_ADDR);
    let brk_cap = brk_base.saturating_add(32 * 1024 * 1024);
    let mut brk_max = if brk_base < USER_MMAP_BASE {
        brk_cap.min(USER_MMAP_BASE).min(stack_guard_va)
    } else {
        brk_cap.min(stack_guard_va)
    };
    if main.needs_interp && brk_base < crate::mm::addr::USER_MMAP_LIMIT {
        brk_max = brk_max.min(crate::mm::addr::USER_MMAP_LIMIT);
    }
    addr_space.init_brk(brk_base, brk_max);

    // 映射带底端 4 KiB 未映射 Guard Page 的用户栈：
    // - VexelNative：16 KiB（4 页全量预映射）
    // - Linux：256 KiB（64 页 DEMAND VMA，仅预映射顶部 4 页装载 argv/envp/auxv，下方 60 页按需调页 1:1 计费）
    let stack_base = stack_guard_va + PAGE_SIZE_4K;
    addr_space
        .insert_vma(VmaArea {
            start: stack_guard_va,
            end: stack_base,
            kind: VmaKind::Guard,
            flags: VmaFlags::EMPTY,
            name: "user.stack.guard",
        })
        .map_err(|_| ElfError::MapFailed)?;

    let stack_vma_flags = match personality {
        AbiPersonality::VexelNative => VmaFlags::USER | VmaFlags::READ | VmaFlags::WRITE,
        AbiPersonality::Linux => {
            VmaFlags::USER | VmaFlags::READ | VmaFlags::WRITE | VmaFlags::DEMAND
        }
    };
    addr_space
        .insert_vma(VmaArea {
            start: stack_base,
            end: USER_STACK_TOP,
            kind: VmaKind::UserStack,
            flags: stack_vma_flags,
            name: "user.stack",
        })
        .map_err(|_| ElfError::MapFailed)?;

    let premap_base = USER_STACK_TOP - stack_premap_pages * PAGE_SIZE_4K;
    let stack_flags =
        PageFlags::PRESENT | PageFlags::USER | PageFlags::WRITABLE | PageFlags::NO_EXECUTE;
    for i in 0..stack_premap_pages {
        let page_va = VirtAddr::new(premap_base + i * PAGE_SIZE_4K);
        let frame_pa = alloc_elf_frame(&addr_space)?;
        if addr_space
            .map_user_page(page_va, frame_pa, stack_flags)
            .is_err()
        {
            buddy::free_frame(frame_pa);
            if charge_quota {
                addr_space.mem_account().release_vm(1);
            }
            return Err(ElfError::MapFailed);
        }
        if charge_quota {
            addr_space.record_charged_vm_page();
        }
        pages_mapped += 1;
    }

    // 若父进程已启用 Zero-on-Free，确保新映像所有可写私有页同样强制继承 PG_ZERO_ON_FREE（单调不可降级）
    if zero_on_free {
        addr_space.enable_zero_on_free();
    }

    // 按 System V AMD64 ABI 在预映射栈顶写入参数与（Linux）auxv/AT_RANDOM（严格 16B 对齐）
    let auxv_info = if personality == AbiPersonality::Linux {
        Some(AuxvInfo {
            at_phdr: main.phdr,
            at_phent: ELF64_PHDR_SIZE as u64,
            at_phnum: main.phnum,
            at_entry: main.entry,
            at_base,
        })
    } else {
        None
    };
    let (user_rsp, argc, argv_ptr, envp_ptr) =
        setup_sysv_stack(&addr_space, premap_base, argv, envp, auxv_info, execfn)?;

    Ok(LoadedElf {
        address_space: addr_space,
        personality,
        entry_rip,
        user_rsp,
        argc,
        argv_ptr,
        envp_ptr,
        segments_loaded,
        pages_mapped,
        shared_ro_pages,
    })
}
