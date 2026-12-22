//! OpenSBI v2.0 ECALL 封装（Base / Timer / IPI / RFENCE / SRST / Debug Console）。
//!
//! 遵循 RISC-V SBI Specification v2.0 调用约定：
//! - `a7 = EID`, `a6 = FID`, `a0..a5 = 参数`；
//! - 返回 `a0 = error (isize)`, `a1 = value (usize)`。

use core::arch::asm;

/// SBI Base Extension (`EID = 0x10`)。
pub const EID_BASE: usize = 0x10;
/// SBI Timer Extension (`EID = 0x54494D45`, `"TIME"`)。
pub const EID_TIME: usize = 0x5449_4D45;
/// SBI IPI Extension (`EID = 0x735049`, `"sPI"`)。
pub const EID_SPI: usize = 0x0073_5049;
/// SBI RFENCE Extension (`EID = 0x52464E43`, `"RFNC"`)。
pub const EID_RFNC: usize = 0x5246_4E43;
/// SBI System Reset Extension (`EID = 0x53525354`, `"SRST"`)。
pub const EID_SRST: usize = 0x5352_5354;
/// SBI Debug Console Extension (`EID = 0x4442434E`, `"DBCN"`)。
pub const EID_DBCN: usize = 0x4442_434E;
/// SBI Legacy Console Putchar (`EID = 0x01`)。
const EID_LEGACY_PUTCHAR: usize = 0x01;

pub const SBI_SUCCESS: isize = 0;

#[allow(dead_code)]
pub const RESET_TYPE_SHUTDOWN: u32 = 0;
pub const RESET_TYPE_COLD_REBOOT: u32 = 1;
pub const RESET_REASON_NONE: u32 = 0;
#[allow(dead_code)]
pub const RESET_REASON_SYSTEM_FAILURE: u32 = 1;

/// SBI 调用返回值。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SbiRet {
    pub error: isize,
    pub value: usize,
}

impl SbiRet {
    #[inline]
    pub const fn is_ok(self) -> bool {
        self.error == SBI_SUCCESS
    }
}

/// 底层 OpenSBI `ecall` 原语。
#[inline]
pub fn sbi_call(
    eid: usize,
    fid: usize,
    a0: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
) -> SbiRet {
    let error: isize;
    let value: usize;
    unsafe {
        asm!(
            "ecall",
            inlateout("a0") a0 => error,
            inlateout("a1") a1 => value,
            in("a2") a2,
            in("a3") a3,
            in("a4") a4,
            in("a5") a5,
            in("a6") fid,
            in("a7") eid,
            options(nostack)
        );
    }
    SbiRet { error, value }
}

/// 查询 SBI 规范版本（Base FID 0）。
#[inline]
#[allow(dead_code)]
pub fn get_spec_version() -> usize {
    sbi_call(EID_BASE, 0, 0, 0, 0, 0, 0, 0).value
}

/// 查询 SBI 实现 ID（Base FID 1）。
#[inline]
#[allow(dead_code)]
pub fn get_impl_id() -> usize {
    sbi_call(EID_BASE, 1, 0, 0, 0, 0, 0, 0).value
}

/// 探测指定 SBI 扩展是否受支持（Base FID 3）。
#[inline]
#[allow(dead_code)]
pub fn probe_extension(eid: usize) -> bool {
    let ret = sbi_call(EID_BASE, 3, eid, 0, 0, 0, 0, 0);
    ret.is_ok() && ret.value != 0
}

/// 查询硬件 `mvendorid`（Base FID 4）。
#[inline]
pub fn get_mvendorid() -> usize {
    sbi_call(EID_BASE, 4, 0, 0, 0, 0, 0, 0).value
}

/// 查询硬件 `marchid`（Base FID 5）。
#[inline]
#[allow(dead_code)]
pub fn get_marchid() -> usize {
    sbi_call(EID_BASE, 5, 0, 0, 0, 0, 0, 0).value
}

/// 编程当前 hart 下一次 S-mode 定时器中断绝对时间点（TIME FID 0）。
#[inline]
pub fn set_timer(stime_value: u64) {
    let _ = sbi_call(EID_TIME, 0, stime_value as usize, 0, 0, 0, 0, 0);
}

/// 向目标 hart 掩码集合发送 S-mode 软件中断 SSIP（sPI FID 0）。
#[inline]
pub fn send_ipi(hart_mask: u64, hart_mask_base: u64) -> SbiRet {
    sbi_call(
        EID_SPI,
        0,
        hart_mask as usize,
        hart_mask_base as usize,
        0,
        0,
        0,
        0,
    )
}

/// 向目标 hart 掩码集合广播远端 `sfence.vma`（RFNC FID 1）。
#[inline]
#[allow(dead_code)]
pub fn remote_sfence_vma(hart_mask: u64, hart_mask_base: u64, start_addr: u64, size: u64) -> SbiRet {
    sbi_call(
        EID_RFNC,
        1,
        hart_mask as usize,
        hart_mask_base as usize,
        start_addr as usize,
        size as usize,
        0,
        0,
    )
}

/// 执行系统关机或冷重启（SRST FID 0）。
#[inline]
pub fn system_reset(reset_type: u32, reset_reason: u32) -> SbiRet {
    sbi_call(
        EID_SRST,
        0,
        reset_type as usize,
        reset_reason as usize,
        0,
        0,
        0,
        0,
    )
}

/// 早期调试串口单字节输出（优先 SBI v2.0 DBCN FID 2，回退 Legacy Putchar EID 0x01）。
#[inline]
pub fn debug_console_write_byte(byte: u8) {
    let ret = sbi_call(EID_DBCN, 2, byte as usize, 0, 0, 0, 0, 0);
    if !ret.is_ok() {
        let _ = sbi_call(EID_LEGACY_PUTCHAR, 0, byte as usize, 0, 0, 0, 0, 0);
    }
}
