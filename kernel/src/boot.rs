//! Limine 启动协议请求定义与启动信息解析模块。
//!
//! 本模块声明并固定放置在 `.limine_requests` 独立段中的 Limine 协议请求，
//! 配合 `kernel/linker.ld` 的 `KEEP(...)` 规则防止链接器垃圾回收丢弃请求。
//!
//! 覆盖的核心请求：
//! - [`BaseRevision`]（Base Revision 3）
//! - [`FramebufferRequest`]（GOP / VBE 线性帧缓冲）
//! - [`HhdmRequest`]（Higher-Half Direct Map 物理内存直映偏移）
//! - [`MemoryMapRequest`]（完整物理内存区域分布表，为 M1 PMM/VMM 提供无损基础）
//! - [`KernelAddressRequest`]（Limine v9 / `limine` 0.5 对应 `ExecutableAddressRequest`）
//! - [`BootloaderInfoRequest`]、[`FirmwareTypeRequest`] 与 [`StackSizeRequest`]

use limine::BaseRevision;
use limine::firmware_type::FirmwareType;
use limine::framebuffer::Framebuffer;
use limine::memory_map::{Entry, EntryType};
#[cfg(target_arch = "riscv64")]
use limine::paging::Mode;
#[cfg(target_arch = "riscv64")]
use limine::request::{BspHartidRequest, PagingModeRequest};
use limine::request::{
    BootloaderInfoRequest, ExecutableAddressRequest, FirmwareTypeRequest, FramebufferRequest,
    HhdmRequest, MemoryMapRequest, ModuleRequest, MpRequest, RequestsEndMarker,
    RequestsStartMarker, RsdpRequest, StackSizeRequest,
};

/// Limine v9 与 `limine` 0.5 crate 将原 `KernelAddressRequest` 重命名为 `ExecutableAddressRequest`。
/// 提供类型别名以与内核设计文档术语保持一致。
pub type KernelAddressRequest = ExecutableAddressRequest;

/// 请求 Limine 为内核入口分配的安全栈大小（256 KiB）。
const KERNEL_STACK_SIZE: u64 = 256 * 1024;

/// 内核静态保留的完整物理内存映射表最大条目容量（面向 M1 PMM/VMM）。
pub const MAX_MEMORY_REGIONS: usize = 256;

/// 内核静态保留的 Limine 启动模块最大条目容量（面向 M3 InitRD / RAMDisk 镜像）。
pub const MAX_BOOT_MODULES: usize = 8;

// --- Limine 请求段起止标记 ---

#[used]
#[unsafe(link_section = ".limine_requests_start_marker")]
static REQUESTS_START_MARKER: RequestsStartMarker = RequestsStartMarker::new();

#[used]
#[unsafe(link_section = ".limine_requests_end_marker")]
static REQUESTS_END_MARKER: RequestsEndMarker = RequestsEndMarker::new();

// --- 核心 Limine 协议请求 ---

#[used]
#[unsafe(link_section = ".limine_requests")]
static BASE_REVISION: BaseRevision = BaseRevision::new();

#[used]
#[unsafe(link_section = ".limine_requests")]
static STACK_SIZE_REQUEST: StackSizeRequest = StackSizeRequest::new().with_size(KERNEL_STACK_SIZE);

#[used]
#[unsafe(link_section = ".limine_requests")]
static BOOTLOADER_INFO_REQUEST: BootloaderInfoRequest = BootloaderInfoRequest::new();

#[used]
#[unsafe(link_section = ".limine_requests")]
static FIRMWARE_TYPE_REQUEST: FirmwareTypeRequest = FirmwareTypeRequest::new();

#[used]
#[unsafe(link_section = ".limine_requests")]
static FRAMEBUFFER_REQUEST: FramebufferRequest = FramebufferRequest::new();

#[used]
#[unsafe(link_section = ".limine_requests")]
static HHDM_REQUEST: HhdmRequest = HhdmRequest::new();

#[used]
#[unsafe(link_section = ".limine_requests")]
static MEMORY_MAP_REQUEST: MemoryMapRequest = MemoryMapRequest::new();

#[used]
#[unsafe(link_section = ".limine_requests")]
static KERNEL_ADDRESS_REQUEST: KernelAddressRequest = KernelAddressRequest::new();

#[used]
#[unsafe(link_section = ".limine_requests")]
static MODULE_REQUEST: ModuleRequest = ModuleRequest::new();

#[used]
#[unsafe(link_section = ".limine_requests")]
static MP_REQUEST: MpRequest = MpRequest::new();

#[used]
#[unsafe(link_section = ".limine_requests")]
static RSDP_REQUEST: RsdpRequest = RsdpRequest::new();

#[cfg(target_arch = "riscv64")]
#[used]
#[unsafe(link_section = ".limine_requests")]
static PAGING_MODE_REQUEST: PagingModeRequest = PagingModeRequest::new().with_mode(Mode::SV39);

#[cfg(target_arch = "riscv64")]
#[used]
#[unsafe(link_section = ".limine_requests")]
static BSP_HARTID_REQUEST: BspHartidRequest = BspHartidRequest::new();

/// Limine 物理内存区域类型分类（完整覆盖全部协议条目类型）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MemoryRegionKind {
    /// 可供内核物理帧分配器自由分配的常规 RAM。
    Usable,
    /// 固件或硬件永久保留的内存区域（亦作为未知类型的保守默认项）。
    #[default]
    Reserved,
    /// ACPI 表占用的可回收内存区域。
    AcpiReclaimable,
    /// ACPI NVS 永久保留区域。
    AcpiNvs,
    /// 硬件标记的坏内存区域。
    BadMemory,
    /// 引导器占用的可回收内存区域（解析完响应后可回收）。
    BootloaderReclaimable,
    /// 内核镜像与启动模块占用的保留区域。
    ExecutableAndModules,
    /// 帧缓冲设备映射的保留区域。
    Framebuffer,
}

impl MemoryRegionKind {
    /// 将 Limine [`EntryType`] 映射为强类型 [`MemoryRegionKind`]。
    #[inline]
    fn from_limine(entry_type: EntryType) -> Self {
        match entry_type {
            EntryType::USABLE => Self::Usable,
            EntryType::RESERVED => Self::Reserved,
            EntryType::ACPI_RECLAIMABLE => Self::AcpiReclaimable,
            EntryType::ACPI_NVS => Self::AcpiNvs,
            EntryType::BAD_MEMORY => Self::BadMemory,
            EntryType::BOOTLOADER_RECLAIMABLE => Self::BootloaderReclaimable,
            EntryType::EXECUTABLE_AND_MODULES => Self::ExecutableAndModules,
            EntryType::FRAMEBUFFER => Self::Framebuffer,
            // 对未来协议扩展的未知条目类型保守按 Reserved 处理，避免误分配。
            _ => Self::Reserved,
        }
    }
}

/// 单条物理内存区域描述（保留起止地址、长度与类型）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemoryRegion {
    /// 物理起始地址。
    pub base: u64,
    /// 区域字节长度。
    pub length: u64,
    /// 物理内存区域类型。
    pub kind: MemoryRegionKind,
}

/// 完整物理内存映射表（定长无堆存储，支持截断检测与统计访问）。
#[derive(Clone, Copy, Debug)]
pub struct MemoryMap {
    entries: [MemoryRegion; MAX_MEMORY_REGIONS],
    stored_entries: usize,
    /// Limine 实际返回的物理内存映射表总条目数。
    pub total_entries: usize,
    /// 若 Limine 返回的条目数超过 [`MAX_MEMORY_REGIONS`] 则为 `true`。
    pub truncated: bool,
    usable_bytes: u64,
    usable_region_count: usize,
}

impl MemoryMap {
    /// 返回已保留的全部物理内存区域切片（包含全部区域类型）。
    #[inline]
    pub fn memory_regions(&self) -> &[MemoryRegion] {
        &self.entries[..self.stored_entries]
    }

    /// 返回所有类型为 [`MemoryRegionKind::Usable`] 的物理内存区域迭代器。
    #[inline]
    #[allow(dead_code)]
    pub fn usable_regions(&self) -> impl Iterator<Item = &MemoryRegion> {
        self.memory_regions()
            .iter()
            .filter(|region| region.kind == MemoryRegionKind::Usable)
    }

    /// 返回所有 `Usable` 区域的累计字节数。
    #[inline]
    pub fn usable_bytes(&self) -> u64 {
        self.usable_bytes
    }

    /// 返回 `Usable` 区域的总数量。
    #[inline]
    pub fn usable_region_count(&self) -> usize {
        self.usable_region_count
    }
}

/// Limine 随 ISO 加载的单个启动模块描述符（位于 `ExecutableAndModules` 保留区，生命周期 `'static`）。
///
/// 原始地址与长度字段严格私有化，切片仅在 `boot::init()` 可信 Limine 协议边界校验后构造，
/// 杜绝外部代码伪造或篡改指针/长度构造非法静态切片。
#[derive(Clone, Copy, Debug)]
pub struct BootModule {
    addr: u64,
    data: &'static [u8],
    /// Limine 模块路径（如 `"/boot/initrd.tar"`）。
    pub path: &'static str,
    /// Limine 模块附加字符串（`module_string` / `cmdline`）。
    pub cmdline: &'static str,
}

impl BootModule {
    const fn empty() -> Self {
        Self {
            addr: 0,
            data: &[],
            path: "",
            cmdline: "",
        }
    }

    /// 返回该模块在 HHDM 虚拟空间中的起始地址（只读诊断视图）。
    #[inline]
    pub fn addr(&self) -> u64 {
        self.addr
    }

    /// 返回该模块的已校验字节长度。
    #[inline]
    pub fn size(&self) -> usize {
        self.data.len()
    }

    /// 返回该模块对应的只读静态字节切片（已在 Limine 边界完成校验）。
    #[inline]
    pub fn as_bytes(&self) -> &'static [u8] {
        self.data
    }
}

/// 解析后的内核启动上下文。
pub struct BootInfo<'a> {
    /// 引导器名称（如 `"Limine"`）。
    pub bootloader_name: &'a str,
    /// 引导器版本字符串。
    pub bootloader_version: &'a str,
    /// 固件类型标识（`"UEFI64"` / `"UEFI32"` / `"X86BIOS"` / `"SBI"` / `"UNKNOWN"`）。
    pub firmware_name: &'static str,
    /// HHDM（Higher-Half Direct Map）虚拟基址偏移。
    pub hhdm_offset: u64,
    /// 内核物理加载基址。
    pub kernel_phys_base: u64,
    /// 内核虚拟映射基址（预期为 `0xffffffff80000000`）。
    pub kernel_virt_base: u64,
    /// 完整物理内存映射表。
    pub memory_map: MemoryMap,
    /// 首个可用的线性帧缓冲设备（若固件未提供则为 `None`）。
    pub framebuffer: Option<Framebuffer<'a>>,
    /// Limine 加载的启动模块表（InitRD、ext4 回退镜像等）。
    modules: [BootModule; MAX_BOOT_MODULES],
    module_count: usize,
}

impl BootInfo<'_> {
    /// 返回完整保留的物理内存区域切片（覆盖全部 Limine 内存类型）。
    #[inline]
    pub fn memory_regions(&self) -> &[MemoryRegion] {
        self.memory_map.memory_regions()
    }

    /// 返回 Limine 物理内存映射表是否因超出 [`MAX_MEMORY_REGIONS`] 而发生截断。
    #[inline]
    pub fn memmap_truncated(&self) -> bool {
        self.memory_map.truncated
    }

    /// 返回全部 `Usable` 物理内存区域的迭代器。
    #[inline]
    #[allow(dead_code)]
    pub fn usable_regions(&self) -> impl Iterator<Item = &MemoryRegion> {
        self.memory_map.usable_regions()
    }

    /// 返回 `Usable` 物理内存累计字节数。
    #[inline]
    pub fn usable_bytes(&self) -> u64 {
        self.memory_map.usable_bytes()
    }

    /// 返回 `Usable` 物理内存区域数量。
    #[inline]
    pub fn usable_region_count(&self) -> usize {
        self.memory_map.usable_region_count()
    }

    /// 返回 Limine 加载的全部启动模块切片。
    #[inline]
    pub fn modules(&self) -> &[BootModule] {
        &self.modules[..self.module_count]
    }
}

/// 返回 Limine `MpRequest` 多核引导响应（若引导器未提供则返回 `None`）。
#[inline]
pub fn mp_response() -> Option<&'static limine::response::MpResponse> {
    MP_REQUEST.get_response()
}

/// 在 `boot::init()` 之前早期查询 Limine HHDM 虚拟基址偏移（供 RV64 早期 MMIO 串口探测使用）。
#[inline]
#[allow(dead_code)]
pub fn hhdm_offset_early() -> Option<u64> {
    HHDM_REQUEST.get_response().map(|r| r.offset())
}

/// 返回 RISC-V 64 BSP 的硬件 Hart ID（优先 `BspHartidRequest`，缺失时回退 `MpRequest`）。
#[cfg(target_arch = "riscv64")]
#[inline]
pub fn bsp_hartid() -> u64 {
    if let Some(resp) = BSP_HARTID_REQUEST.get_response() {
        return resp.bsp_hartid();
    }
    if let Some(mp) = MP_REQUEST.get_response() {
        return mp.bsp_hartid();
    }
    0
}

/// 返回 ACPI RSDP 物理地址（自动兼容 Limine Rev 3 物理地址与早期 Rev HHDM 虚拟地址）。
#[inline]
#[allow(dead_code)]
pub fn rsdp_phys() -> Option<u64> {
    let resp = RSDP_REQUEST.get_response()?;
    let raw = resp.address() as u64;
    if raw == 0 {
        return None;
    }
    if let Some(hhdm) = HHDM_REQUEST.get_response().map(|r| r.offset())
        && hhdm != 0
        && raw >= hhdm
    {
        return Some(raw - hhdm);
    }
    Some(raw)
}

/// 校验 Limine 基础协议版本并解析全部启动响应。
///
/// # Panics
/// 若 `BASE_REVISION.is_supported()` 为 `false`，或缺失关键的 HHDM、内存映射、
/// 内核地址响应时触发 panic。
pub fn init() -> BootInfo<'static> {
    // 显式引用起止标记，确保编译器不会在任何优化级别下将其视为死符号
    let _ = core::hint::black_box(&REQUESTS_START_MARKER);
    let _ = core::hint::black_box(&REQUESTS_END_MARKER);
    let _ = core::hint::black_box(&STACK_SIZE_REQUEST);
    let _ = core::hint::black_box(&MP_REQUEST);
    let _ = core::hint::black_box(&RSDP_REQUEST);
    #[cfg(target_arch = "riscv64")]
    {
        let _ = core::hint::black_box(&PAGING_MODE_REQUEST);
        let _ = core::hint::black_box(&BSP_HARTID_REQUEST);
    }

    assert!(
        BASE_REVISION.is_supported(),
        "Limine BaseRevision 3 is not supported by the active bootloader"
    );

    let (bootloader_name, bootloader_version) = match BOOTLOADER_INFO_REQUEST.get_response() {
        Some(info) => (info.name(), info.version()),
        None => ("Unknown", "0.0.0"),
    };

    let firmware_name = match FIRMWARE_TYPE_REQUEST
        .get_response()
        .map(|r| r.firmware_type())
    {
        Some(FirmwareType::X86_BIOS) => "X86BIOS",
        Some(FirmwareType::UEFI_32) => "UEFI32",
        Some(FirmwareType::UEFI_64) => "UEFI64",
        Some(FirmwareType::SBI) => "SBI",
        _ => "UNKNOWN",
    };

    let hhdm_offset = HHDM_REQUEST
        .get_response()
        .expect("Missing Limine HHDM response")
        .offset();

    #[cfg(target_arch = "riscv64")]
    {
        if let Some(pm) = PAGING_MODE_REQUEST.get_response() {
            assert!(
                pm.mode() == Mode::SV39,
                "Limine RV64 paging mode must be SV39"
            );
        }
        assert!(
            hhdm_offset >= 0xffff_ffc0_0000_0000,
            "Limine RV64 HHDM offset {:#018x} is outside Sv39 higher-half",
            hhdm_offset
        );
    }

    let kernel_addr = KERNEL_ADDRESS_REQUEST
        .get_response()
        .expect("Missing Limine ExecutableAddress/KernelAddress response");

    let memmap_resp = MEMORY_MAP_REQUEST
        .get_response()
        .expect("Missing Limine MemoryMap response");
    let memory_map = parse_memory_map(memmap_resp.entries());

    let framebuffer = FRAMEBUFFER_REQUEST
        .get_response()
        .and_then(|resp| resp.framebuffers().next());

    let mut modules = [BootModule::empty(); MAX_BOOT_MODULES];
    let mut module_count = 0usize;
    if let Some(mod_resp) = MODULE_REQUEST.get_response() {
        for file in mod_resp.modules() {
            if module_count >= MAX_BOOT_MODULES {
                break;
            }
            let path = file.path().to_str().unwrap_or("");
            let cmdline = file.string().to_str().unwrap_or("");
            let raw_ptr = file.addr();
            let raw_addr = raw_ptr as u64;
            let raw_size = file.size();
            let valid_slice: &'static [u8] = if !raw_ptr.is_null()
                && raw_size > 0
                && raw_addr >= hhdm_offset
                && raw_size <= isize::MAX as u64
                && raw_addr.checked_add(raw_size).is_some()
            {
                // SAFETY: 仅在可信 Limine 协议边界经非空、HHDM 高半区与无回绕边界校验后构造一次；
                // Limine 将模块置于 `ExecutableAndModules` 保留物理内存，Buddy 永不回收。
                unsafe { core::slice::from_raw_parts(raw_ptr as *const u8, raw_size as usize) }
            } else {
                &[]
            };
            modules[module_count] = BootModule {
                addr: if valid_slice.is_empty() { 0 } else { raw_addr },
                data: valid_slice,
                path,
                cmdline,
            };
            module_count += 1;
        }
    }

    BootInfo {
        bootloader_name,
        bootloader_version,
        firmware_name,
        hhdm_offset,
        kernel_phys_base: kernel_addr.physical_base(),
        kernel_virt_base: kernel_addr.virtual_base(),
        memory_map,
        framebuffer,
        modules,
        module_count,
    }
}

/// 完整解析 Limine 物理内存映射表，无损保留全部区域类型并统计可用内存。
fn parse_memory_map(raw_entries: &[&Entry]) -> MemoryMap {
    let mut entries = [MemoryRegion::default(); MAX_MEMORY_REGIONS];
    let mut stored_entries: usize = 0;
    let mut usable_bytes: u64 = 0;
    let mut usable_region_count: usize = 0;

    for entry in raw_entries {
        let kind = MemoryRegionKind::from_limine(entry.entry_type);
        if stored_entries < MAX_MEMORY_REGIONS {
            if kind == MemoryRegionKind::Usable {
                usable_bytes = usable_bytes.saturating_add(entry.length);
                usable_region_count += 1;
            }
            entries[stored_entries] = MemoryRegion {
                base: entry.base,
                length: entry.length,
                kind,
            };
            stored_entries += 1;
        }
    }

    let total_entries = raw_entries.len();
    let truncated = total_entries > MAX_MEMORY_REGIONS;

    MemoryMap {
        entries,
        stored_entries,
        total_entries,
        truncated,
        usable_bytes,
        usable_region_count,
    }
}
