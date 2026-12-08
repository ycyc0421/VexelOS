//! 静态 ELF64 可执行文件解析与加载器（严格 `W^X` 与溢出边界校验）。
//!
//! 安全校验清单：
//! - 验证 `\x7fELF` 魔数、64-bit (`ELFCLASS64`)、小端 (`ELFDATA2LSB`)、`ET_EXEC`、`EM_X86_64`；
//! - 全程使用溢出检查算术校验 Program Header 表与每个 `PT_LOAD` 段的 `p_offset + p_filesz <= len`、
//!   `p_filesz <= p_memsz` 及虚拟地址范围严格落入 `[USER_MIN_ADDR, USER_STACK_GUARD_VA)`；
//! - 严格强制 **`W^X`**（拒绝同时携带 `PF_W | PF_X` 的段，非可执行段强制置位 `NX`）；
//! - 自动零填充 `.bss` 及页内对齐填充区；
//! - 核验入口 `e_entry` 落于已加载的可执行 `PT_LOAD` 段内；
//! - 映射带底端 4 KiB 未映射 Guard Page 的 16 KiB 用户态栈（`USER | WRITABLE | NX`）。

use crate::arch::cpu;
use crate::mm::addr::{
    PAGE_SIZE_4K, USER_MIN_ADDR, USER_STACK_GUARD_VA, USER_STACK_PAGES, USER_STACK_TOP, VirtAddr,
    align_down, align_up,
};
use crate::mm::address_space::{AddressSpace, vma_to_page_flags};
use crate::mm::buddy::{self, KERNEL_BUDDY_HEADROOM_FRAMES};
use crate::mm::vma::{VmaArea, VmaFlags, VmaKind};
use crate::mm::vmm::PageFlags;

const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const EV_CURRENT: u8 = 1;
const ET_EXEC: u16 = 2;
const EM_X86_64: u16 = 62;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;

const PF_X: u32 = 1 << 0;
const PF_W: u32 = 1 << 1;
const PF_R: u32 = 1 << 2;

const ELF64_EHDR_SIZE: usize = 64;
const ELF64_PHDR_SIZE: usize = 56;
const MAX_ELF_PHDRS: usize = 64;
/// 单个静态 ELF64 镜像全部 `PT_LOAD` 段累计映射页数预算上限（512 页 = 2 MiB）。
const MAX_ELF_TOTAL_PAGES: usize = 512;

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
    OutOfMemory,
    MapFailed,
}

impl ElfError {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Truncated => "ELF binary truncated",
            Self::InvalidHeader => "invalid ELF64 header",
            Self::UnsupportedArchOrType => "unsupported ELF type or machine (expected ET_EXEC x86_64)",
            Self::DynamicNotSupported => "dynamic ELF (PT_INTERP/PT_DYNAMIC) is not supported",
            Self::NxRequired => "hardware NXE required to launch Ring 3 ELF64",
            Self::BoundsViolation => "ELF segment bounds or arithmetic overflow",
            Self::WriteExecuteViolation => "ELF segment violates strict W^X (PF_W|PF_X)",
            Self::OverlappingSegments => "ELF PT_LOAD segments overlap",
            Self::InvalidEntryPoint => "ELF entry point outside executable PT_LOAD byte range",
            Self::OutOfMemory => "out of physical memory or ELF page budget exceeded",
            Self::MapFailed => "page table mapping failed loading ELF64",
        }
    }
}

/// 加载完毕的静态 ELF64 进程映像（持有隔离 `AddressSpace` 与初始 Ring 3 入口上下文）。
pub struct LoadedElf {
    pub address_space: AddressSpace,
    pub entry_rip: u64,
    pub user_rsp: u64,
    #[allow(dead_code)]
    pub segments_loaded: usize,
    #[allow(dead_code)]
    pub pages_mapped: usize,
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

/// 严格解析并加载静态 ELF64 可执行镜像至新建的隔离 [`AddressSpace`] 中。
pub fn load_elf64(bytes: &[u8]) -> Result<LoadedElf, ElfError> {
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

    if e_type != ET_EXEC || e_machine != EM_X86_64 || e_version != 1 {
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

    if !(USER_MIN_ADDR..USER_STACK_GUARD_VA).contains(&e_entry) {
        return Err(ElfError::InvalidEntryPoint);
    }

    let mut addr_space = AddressSpace::new_user().map_err(|_| ElfError::OutOfMemory)?;
    let mut segments_loaded = 0usize;
    let mut pages_mapped = 0usize;
    let mut total_budget_pages = 0usize;
    let mut entry_in_exec_segment = false;

    for i in 0..e_phnum {
        let ph = ph_off_usize + i * ELF64_PHDR_SIZE;
        let p_type = read_u32_le(bytes, ph);
        // 拒绝动态链接器/解释器段（仅支持静态 ELF64）
        if p_type == PT_INTERP || p_type == PT_DYNAMIC {
            return Err(ElfError::DynamicNotSupported);
        }
        if p_type != PT_LOAD {
            continue;
        }
        let p_flags = read_u32_le(bytes, ph + 4);
        let p_offset = read_u64_le(bytes, ph + 8);
        let p_vaddr = read_u64_le(bytes, ph + 16);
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
        if p_vaddr < USER_MIN_ADDR {
            return Err(ElfError::BoundsViolation);
        }
        let seg_end = p_vaddr
            .checked_add(p_memsz)
            .ok_or(ElfError::BoundsViolation)?;
        if seg_end > USER_STACK_GUARD_VA {
            return Err(ElfError::BoundsViolation);
        }

        let page_start = align_down(p_vaddr, PAGE_SIZE_4K);
        let page_end = align_up(seg_end, PAGE_SIZE_4K);
        if page_end <= page_start || page_end > USER_STACK_GUARD_VA {
            return Err(ElfError::BoundsViolation);
        }
        if addr_space.has_vma_overlap(page_start, page_end) {
            return Err(ElfError::OverlappingSegments);
        }

        // 强校验全部 PT_LOAD 段累计映射页预算上限，防止超大 .bss 耗尽物理内存
        let seg_pages = ((page_end - page_start) / PAGE_SIZE_4K) as usize;
        total_budget_pages = total_budget_pages
            .checked_add(seg_pages)
            .ok_or(ElfError::BoundsViolation)?;
        if total_budget_pages > MAX_ELF_TOTAL_PAGES {
            return Err(ElfError::OutOfMemory);
        }

        // 精确核验入口点 e_entry 落于某可执行 PT_LOAD 的字节区间 [p_vaddr, p_vaddr + p_memsz)（排除页对齐填充区）
        if (p_flags & PF_X) != 0 && (p_vaddr..seg_end).contains(&e_entry) {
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

        let mut page_va = page_start;
        while page_va < page_end {
            let frame_pa = buddy::alloc_user_frame_zeroed(KERNEL_BUDDY_HEADROOM_FRAMES)
                .ok_or(ElfError::OutOfMemory)?;
            let page_next = page_va + PAGE_SIZE_4K;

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
                return Err(ElfError::MapFailed);
            }
            pages_mapped += 1;
            page_va = page_next;
        }

        segments_loaded += 1;
    }

    if segments_loaded == 0 {
        return Err(ElfError::InvalidHeader);
    }

    // 严格核验入口点 e_entry 落于已加载的可执行 PT_LOAD 字节区间（而非页对齐填充区）
    if !entry_in_exec_segment {
        return Err(ElfError::InvalidEntryPoint);
    }
    let Some(entry_vma) = addr_space.find_vma(e_entry) else {
        return Err(ElfError::InvalidEntryPoint);
    };
    if !entry_vma.flags.contains(VmaFlags::USER | VmaFlags::EXEC) {
        return Err(ElfError::InvalidEntryPoint);
    }

    // 映射带底端 4 KiB 未映射 Guard Page 的 16 KiB 用户栈（USER | WRITABLE | NX）
    let stack_base = USER_STACK_GUARD_VA + PAGE_SIZE_4K;
    addr_space
        .insert_vma(VmaArea {
            start: USER_STACK_GUARD_VA,
            end: stack_base,
            kind: VmaKind::Guard,
            flags: VmaFlags::EMPTY,
            name: "user.stack.guard",
        })
        .map_err(|_| ElfError::MapFailed)?;

    addr_space
        .insert_vma(VmaArea {
            start: stack_base,
            end: USER_STACK_TOP,
            kind: VmaKind::UserStack,
            flags: VmaFlags::USER | VmaFlags::READ | VmaFlags::WRITE,
            name: "user.stack",
        })
        .map_err(|_| ElfError::MapFailed)?;

    let stack_flags =
        PageFlags::PRESENT | PageFlags::USER | PageFlags::WRITABLE | PageFlags::NO_EXECUTE;
    for i in 0..USER_STACK_PAGES {
        let page_va = VirtAddr::new(stack_base + i * PAGE_SIZE_4K);
        let frame_pa = buddy::alloc_user_frame_zeroed(KERNEL_BUDDY_HEADROOM_FRAMES)
            .ok_or(ElfError::OutOfMemory)?;
        if addr_space
            .map_user_page(page_va, frame_pa, stack_flags)
            .is_err()
        {
            buddy::free_frame(frame_pa);
            return Err(ElfError::MapFailed);
        }
        pages_mapped += 1;
    }

    // System V AMD64 初始栈顶对齐（USER_STACK_TOP - 8，满足 _start 进入前 16B 对齐约定）
    let user_rsp = USER_STACK_TOP - 8;

    Ok(LoadedElf {
        address_space: addr_space,
        entry_rip: e_entry,
        user_rsp,
        segments_loaded,
        pages_mapped,
    })
}
