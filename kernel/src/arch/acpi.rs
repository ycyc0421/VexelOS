//! ACPI RSDP (v1/v2) -> RSDT/XSDT -> MADT (`"APIC"`) 最小化零依赖只读解析器。
//!
//! 严格安全边界：
//! - 使用 `PML4[480]` 内的 RAII 只读+NX 临时映射窗口 [`ACPI_TEMP_VA`] 安全读取任意合法 48-bit 物理地址上的 ACPI 表
//!   （全面兼容 Limine Rev 3 下未映射入 HHDM 的 Legacy BIOS `0xE0000..0xFFFFF` ROM RSDP 及 UEFI ACPI Reclaimable/NVS 表），
//!   解析完毕自动解除映射并零泄露回收临时页表；
//! - 严格校验 `"RSD PTR "` 签名与 RSDP v1/v2、XSDT/RSDT、MADT 全量 ACPI 字节校验和；
//! - 提取 Local APIC 物理地址（含 MADT Type 5 64-bit 覆盖项）、IOAPIC 物理地址与 GSI 基址、
//!   ISA IRQ `0..16` Interrupt Source Overrides（Type 2，例如 QEMU Q35/VMware 上 IRQ0 -> GSI 2）与 MADT Local APIC 数量；
//! - 对 `lapic_phys` / `ioapic_phys` 执行页对齐、<= 48-bit 物理地址空间与不与 `Usable` RAM 重叠校验；
//!   任何损坏或缺失均安全返回 `None`，触发 8259A PIC 兼容回退。

use crate::boot::{self, MemoryRegion, MemoryRegionKind};
use crate::mm::addr::{ACPI_TEMP_VA, PAGE_SIZE_4K, PhysAddr, VirtAddr};
use crate::mm::vmm::{self, PageFlags};
use crate::serial_println;

/// 48-bit 物理地址上限（`256 TiB`）。
const MAX_PHYS_ADDR: u64 = 1u64 << 48;
/// 单张 ACPI 表合法字节长度上限（不超过临时窗口 256 KiB 减去页内最大偏移 4 KiB）。
const MAX_ACPI_TABLE_LEN: usize = 252 * 1024;
/// 临时窗口最大映射页数（64 页 = 256 KiB）。
const ACPI_TEMP_MAX_PAGES: usize = 64;
/// 标准 ACPI SDT 表头长度（36 字节）。
const ACPI_SDT_HDR_LEN: usize = 36;
/// XSDT/RSDT 最大扫描条目数（栈上定长缓冲，零堆分配）。
const MAX_SDT_ENTRIES: usize = 64;

/// MADT Type 2: ISA 中断源覆盖描述符（如 ISA IRQ 0 -> GSI 2）。
#[derive(Clone, Copy, Debug)]
pub struct IsaOverride {
    pub gsi: u32,
    pub flags: u16,
}

/// 解析并通过校验的 ACPI MADT 核心拓扑信息。
#[derive(Clone, Copy, Debug)]
pub struct MadtInfo {
    pub lapic_phys: u64,
    pub ioapic_phys: u64,
    pub ioapic_gsi_base: u32,
    pub ioapic_id: u8,
    pub madt_lapic_count: u32,
    pub iso: [Option<IsaOverride>; 16],
}

impl MadtInfo {
    /// 将 ISA IRQ (`0..16`) 解析为目标 `(GSI, MPS_INTI_flags)`（无覆盖时保持 1:1 映射与默认 ISA 极性/边沿触发）。
    #[inline]
    pub fn resolve_isa_irq(&self, irq: u8) -> (u32, u16) {
        if (irq as usize) < self.iso.len()
            && let Some(ov) = self.iso[irq as usize]
        {
            return (ov.gsi, ov.flags);
        }
        (irq as u32, 0)
    }
}

/// RAII 只读物理窗口映射：将任意合法物理区间 `[phys, phys + len)` 临时映射至 `ACPI_TEMP_VA`，离开作用域自动解除。
struct AcpiWindow {
    pages: usize,
    offset: usize,
    len: usize,
}

impl AcpiWindow {
    fn map(phys: u64, len: usize) -> Option<Self> {
        if phys == 0 || len == 0 || len > MAX_ACPI_TABLE_LEN {
            return None;
        }
        let end = phys.checked_add(len as u64)?;
        if end > MAX_PHYS_ADDR {
            return None;
        }

        let pa_base = phys & !(PAGE_SIZE_4K - 1);
        let offset = (phys - pa_base) as usize;
        let pages = (offset + len).div_ceil(PAGE_SIZE_4K as usize);
        if pages == 0 || pages > ACPI_TEMP_MAX_PAGES {
            return None;
        }

        let ro_nx = PageFlags::PRESENT | PageFlags::NO_EXECUTE;
        let k_pml4 = vmm::kernel_pml4_phys();

        for i in 0..pages {
            let va = VirtAddr::new(ACPI_TEMP_VA + (i as u64) * PAGE_SIZE_4K);
            let pa = PhysAddr::new(pa_base + (i as u64) * PAGE_SIZE_4K);
            if vmm::map_4k_in(k_pml4, va, pa, ro_nx).is_err() {
                for j in 0..i {
                    let _ = vmm::unmap_4k_in(
                        k_pml4,
                        VirtAddr::new(ACPI_TEMP_VA + (j as u64) * PAGE_SIZE_4K),
                    );
                }
                return None;
            }
        }

        Some(Self { pages, offset, len })
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        let ptr = (ACPI_TEMP_VA as usize + self.offset) as *const u8;
        unsafe { core::slice::from_raw_parts(ptr, self.len) }
    }
}

impl Drop for AcpiWindow {
    fn drop(&mut self) {
        let k_pml4 = vmm::kernel_pml4_phys();
        for i in 0..self.pages {
            let va = VirtAddr::new(ACPI_TEMP_VA + (i as u64) * PAGE_SIZE_4K);
            let _ = vmm::unmap_4k_in(k_pml4, va);
        }
    }
}

/// 计算 ACPI 字节累加和是否 mod 256 == 0。
#[inline]
fn acpi_checksum_ok(bytes: &[u8]) -> bool {
    let mut sum: u8 = 0;
    for &b in bytes {
        sum = sum.wrapping_add(b);
    }
    sum == 0
}

/// 校验 MMIO 物理基址（4 KiB 页对齐、非零、<= 48-bit 物理地址且不与任何 `Usable` RAM 区域重叠）。
fn validate_mmio_phys(pa: u64, memory_regions: &[MemoryRegion]) -> bool {
    if pa == 0 || (pa & (PAGE_SIZE_4K - 1)) != 0 {
        return false;
    }
    let Some(end) = pa.checked_add(PAGE_SIZE_4K) else {
        return false;
    };
    if end > MAX_PHYS_ADDR {
        return false;
    }
    for reg in memory_regions {
        if reg.kind != MemoryRegionKind::Usable || reg.length == 0 {
            continue;
        }
        let reg_start = reg.base;
        let reg_end = reg.base.saturating_add(reg.length);
        if pa < reg_end && end > reg_start {
            return false;
        }
    }
    true
}

/// 校验指定物理地址上的 ACPI SDT 表（签名、长度与完整校验和），返回已校验表长。
fn validate_sdt_header(phys: u64, expected_sig: &[u8; 4]) -> Option<usize> {
    let length = {
        let win = AcpiWindow::map(phys, ACPI_SDT_HDR_LEN)?;
        let hdr = win.as_slice();
        if &hdr[0..4] != expected_sig {
            return None;
        }
        u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize
    };
    if !(ACPI_SDT_HDR_LEN..=MAX_ACPI_TABLE_LEN).contains(&length) {
        return None;
    }
    let full = AcpiWindow::map(phys, length)?;
    if !acpi_checksum_ok(full.as_slice()) {
        return None;
    }
    Some(length)
}

/// 从 XSDT（64-bit 条目）或 RSDT（32-bit 条目）中定位并校验 `"APIC"` (MADT) 的物理地址与表长。
fn find_madt_phys_in_sdt(sdt_phys: u64, is_xsdt: bool) -> Option<(u64, usize)> {
    let expected_sig = if is_xsdt { b"XSDT" } else { b"RSDT" };
    let sdt_len = validate_sdt_header(sdt_phys, expected_sig)?;
    let entry_size = if is_xsdt { 8 } else { 4 };

    // 将 SDT 中的表指针拷贝至栈上数组后立即释放 SDT 映射窗口，避免重叠使用 ACPI_TEMP_VA
    let mut entries = [0u64; MAX_SDT_ENTRIES];
    let mut entry_count = 0usize;
    {
        let sdt_win = AcpiWindow::map(sdt_phys, sdt_len)?;
        let payload = &sdt_win.as_slice()[ACPI_SDT_HDR_LEN..];
        let count = (payload.len() / entry_size).min(MAX_SDT_ENTRIES);
        for i in 0..count {
            let off = i * entry_size;
            let table_phys = if is_xsdt {
                u64::from_le_bytes([
                    payload[off],
                    payload[off + 1],
                    payload[off + 2],
                    payload[off + 3],
                    payload[off + 4],
                    payload[off + 5],
                    payload[off + 6],
                    payload[off + 7],
                ])
            } else {
                u32::from_le_bytes([
                    payload[off],
                    payload[off + 1],
                    payload[off + 2],
                    payload[off + 3],
                ]) as u64
            };
            if table_phys != 0 {
                entries[entry_count] = table_phys;
                entry_count += 1;
            }
        }
    }

    for &table_phys in &entries[..entry_count] {
        if let Some(madt_len) = validate_sdt_header(table_phys, b"APIC") {
            return Some((table_phys, madt_len));
        }
    }
    None
}

/// 解析 ACPI RSDP -> XSDT/RSDT -> MADT (`"APIC"`) 并验证物理地址合法性。
///
/// 失败时打印诊断日志并返回 `None`，由调用方优雅回退至 8259A PIC。
pub fn parse_madt(memory_regions: &[MemoryRegion]) -> Option<MadtInfo> {
    let rsdp_pa = boot::rsdp_phys()?;

    // 1. 读取并校验 RSDP v1 (20B) 与可选 v2 扩展头（及时释放映射窗口）
    let (revision, rsdt_addr) = {
        let win = AcpiWindow::map(rsdp_pa, 20)?;
        let rsdp_v1 = win.as_slice();
        if &rsdp_v1[0..8] != b"RSD PTR " {
            serial_println!("[ACPI] Invalid RSDP signature at phys={:#x}", rsdp_pa);
            return None;
        }
        if !acpi_checksum_ok(rsdp_v1) {
            serial_println!("[ACPI] RSDP v1 checksum mismatch at phys={:#x}", rsdp_pa);
            return None;
        }
        let rev = rsdp_v1[15];
        let rsdt = u32::from_le_bytes([rsdp_v1[16], rsdp_v1[17], rsdp_v1[18], rsdp_v1[19]]) as u64;
        (rev, rsdt)
    };

    let mut xsdt_addr: u64 = 0;
    if revision >= 2 {
        let ext_len = {
            if let Some(win) = AcpiWindow::map(rsdp_pa, 36) {
                let hdr = win.as_slice();
                u32::from_le_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]) as usize
            } else {
                0
            }
        };
        if (36..=4096).contains(&ext_len)
            && let Some(win) = AcpiWindow::map(rsdp_pa, ext_len)
        {
            let full = win.as_slice();
            if acpi_checksum_ok(full) {
                xsdt_addr = u64::from_le_bytes([
                    full[24], full[25], full[26], full[27], full[28], full[29], full[30], full[31],
                ]);
            }
        }
    }

    // 2. 优先查找 XSDT (64-bit)，缺失或失败回退至 RSDT (32-bit)
    let mut madt_loc: Option<(u64, usize)> = None;
    if xsdt_addr != 0 {
        madt_loc = find_madt_phys_in_sdt(xsdt_addr, true);
    }
    if madt_loc.is_none() && rsdt_addr != 0 {
        madt_loc = find_madt_phys_in_sdt(rsdt_addr, false);
    }

    let (madt_phys, madt_len) = match madt_loc {
        Some((pa, len)) if len >= 44 => (pa, len),
        _ => {
            serial_println!("[ACPI] MADT ('APIC') table not found or truncated");
            return None;
        }
    };

    // 3. 映射并解析 MADT 头部与全部中断控制器条目
    let madt_win = AcpiWindow::map(madt_phys, madt_len)?;
    let madt = madt_win.as_slice();

    let mut lapic_phys = u32::from_le_bytes([madt[36], madt[37], madt[38], madt[39]]) as u64;
    let mut ioapic_phys: u64 = 0;
    let mut ioapic_gsi_base: u32 = 0;
    let mut ioapic_id: u8 = 0;
    let mut found_ioapic = false;
    let mut madt_lapic_count: u32 = 0;
    let mut iso: [Option<IsaOverride>; 16] = [None; 16];

    let mut offset = 44usize;
    while offset + 2 <= madt.len() {
        let entry_type = madt[offset];
        let entry_len = madt[offset + 1] as usize;
        if entry_len < 2 || offset + entry_len > madt.len() {
            serial_println!(
                "[ACPI] Corrupt MADT entry at offset={} type={} len={}",
                offset,
                entry_type,
                entry_len
            );
            return None;
        }
        let ent = &madt[offset..offset + entry_len];
        match entry_type {
            // Type 0: Processor Local APIC
            0 if entry_len >= 8 => {
                let flags = u32::from_le_bytes([ent[4], ent[5], ent[6], ent[7]]);
                // Bit 0: Enabled, Bit 1: Online Capable (ACPI 6.3+)
                if (flags & 0x03) != 0 {
                    madt_lapic_count = madt_lapic_count.saturating_add(1);
                }
            }
            // Type 1: I/O APIC
            1 if entry_len >= 12 => {
                let id = ent[2];
                let addr = u32::from_le_bytes([ent[4], ent[5], ent[6], ent[7]]) as u64;
                let gsi_base = u32::from_le_bytes([ent[8], ent[9], ent[10], ent[11]]);
                // 优先选择覆盖 GSI 0 的主 IOAPIC
                if !found_ioapic || gsi_base == 0 {
                    ioapic_phys = addr;
                    ioapic_gsi_base = gsi_base;
                    ioapic_id = id;
                    found_ioapic = true;
                }
            }
            // Type 2: Interrupt Source Override
            2 if entry_len >= 10 => {
                let bus = ent[2];
                let source = ent[3];
                let gsi = u32::from_le_bytes([ent[4], ent[5], ent[6], ent[7]]);
                let flags = u16::from_le_bytes([ent[8], ent[9]]);
                if bus == 0 && (source as usize) < iso.len() {
                    iso[source as usize] = Some(IsaOverride { gsi, flags });
                }
            }
            // Type 5: 64-bit Local APIC Address Override
            5 if entry_len >= 12 => {
                lapic_phys = u64::from_le_bytes([
                    ent[4], ent[5], ent[6], ent[7], ent[8], ent[9], ent[10], ent[11],
                ]);
            }
            _ => {}
        }
        offset += entry_len;
    }

    drop(madt_win);

    if !found_ioapic {
        serial_println!("[ACPI] MADT contains no I/O APIC entry");
        return None;
    }

    if !validate_mmio_phys(lapic_phys, memory_regions) {
        serial_println!(
            "[ACPI] Rejecting invalid LAPIC physical address {:#x}",
            lapic_phys
        );
        return None;
    }
    if !validate_mmio_phys(ioapic_phys, memory_regions) {
        serial_println!(
            "[ACPI] Rejecting invalid IOAPIC physical address {:#x}",
            ioapic_phys
        );
        return None;
    }

    Some(MadtInfo {
        lapic_phys,
        ioapic_phys,
        ioapic_gsi_base,
        ioapic_id,
        madt_lapic_count,
        iso,
    })
}
