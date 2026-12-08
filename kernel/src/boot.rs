//! Limine 启动协议请求定义与启动信息解析模块。
//!
//! 本模块声明并固定放置在 `.limine_requests` 独立段中的 Limine 协议请求，
//! 配合 `kernel/linker.ld` 的 `KEEP(...)` 规则防止链接器垃圾回收丢弃请求。
//!
//! 覆盖的核心请求：
//! - [`BaseRevision`]（Base Revision 3）
//! - [`FramebufferRequest`]（GOP / VBE 线性帧缓冲）
//! - [`HhdmRequest`]（Higher-Half Direct Map 物理内存直映偏移）
//! - [`MemoryMapRequest`]（物理内存区域分布表）
//! - [`KernelAddressRequest`]（Limine v9 / `limine` 0.5 对应 `ExecutableAddressRequest`）
//! - [`BootloaderInfoRequest`]、[`FirmwareTypeRequest`] 与 [`StackSizeRequest`]

use limine::BaseRevision;
use limine::firmware_type::FirmwareType;
use limine::framebuffer::Framebuffer;
use limine::memory_map::{Entry, EntryType};
use limine::request::{
    BootloaderInfoRequest, ExecutableAddressRequest, FirmwareTypeRequest, FramebufferRequest,
    HhdmRequest, MemoryMapRequest, RequestsEndMarker, RequestsStartMarker, StackSizeRequest,
};

/// Limine v9 与 `limine` 0.5 crate 将原 `KernelAddressRequest` 重命名为 `ExecutableAddressRequest`。
/// 提供类型别名以与内核设计文档术语保持一致。
pub type KernelAddressRequest = ExecutableAddressRequest;

/// 请求 Limine 为内核入口分配的安全栈大小（256 KiB）。
const KERNEL_STACK_SIZE: u64 = 256 * 1024;

/// 看板与日志汇总中保留的可用物理内存段最大预览数量。
pub const MAX_USABLE_PREVIEW: usize = 6;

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

/// 单条可用物理内存区域摘要。
#[derive(Clone, Copy, Debug, Default)]
pub struct MemoryRegion {
    /// 物理起始地址。
    pub base: u64,
    /// 区域字节长度。
    pub length: u64,
}

/// 物理内存映射统计摘要。
#[derive(Clone, Copy, Debug)]
pub struct MemorySummary {
    /// 所有 `USABLE` 区域累计字节数。
    pub usable_bytes: u64,
    /// `USABLE` 区域数量。
    pub usable_regions: usize,
    /// 内存映射表总条目数。
    pub total_regions: usize,
    /// 最多前 `MAX_USABLE_PREVIEW` 条可用内存区域，供看板展示。
    pub preview: [MemoryRegion; MAX_USABLE_PREVIEW],
    /// `preview` 中有效条目数。
    pub preview_len: usize,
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
    /// 物理内存统计信息。
    pub memory: MemorySummary,
    /// 首个可用的线性帧缓冲设备（若固件未提供则为 `None`）。
    pub framebuffer: Option<Framebuffer<'a>>,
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

    let kernel_addr = KERNEL_ADDRESS_REQUEST
        .get_response()
        .expect("Missing Limine ExecutableAddress/KernelAddress response");

    let memmap_resp = MEMORY_MAP_REQUEST
        .get_response()
        .expect("Missing Limine MemoryMap response");
    let memory = summarize_memory(memmap_resp.entries());

    let framebuffer = FRAMEBUFFER_REQUEST
        .get_response()
        .and_then(|resp| resp.framebuffers().next());

    BootInfo {
        bootloader_name,
        bootloader_version,
        firmware_name,
        hhdm_offset,
        kernel_phys_base: kernel_addr.physical_base(),
        kernel_virt_base: kernel_addr.virtual_base(),
        memory,
        framebuffer,
    }
}

/// 汇总 Limine 提供的物理内存映射表，提取可用总容量与预览段。
fn summarize_memory(entries: &[&Entry]) -> MemorySummary {
    let mut usable_bytes: u64 = 0;
    let mut usable_regions: usize = 0;
    let mut preview = [MemoryRegion::default(); MAX_USABLE_PREVIEW];
    let mut preview_len: usize = 0;

    for entry in entries {
        if entry.entry_type == EntryType::USABLE {
            usable_bytes = usable_bytes.saturating_add(entry.length);
            if preview_len < MAX_USABLE_PREVIEW {
                preview[preview_len] = MemoryRegion {
                    base: entry.base,
                    length: entry.length,
                };
                preview_len += 1;
            }
            usable_regions += 1;
        }
    }

    MemorySummary {
        usable_bytes,
        usable_regions,
        total_regions: entries.len(),
        preview,
        preview_len,
    }
}
