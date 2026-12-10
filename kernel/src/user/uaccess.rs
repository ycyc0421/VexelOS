//! 安全用户态内存访问辅助模块（`copy_from_user` / `copy_to_user` / `copy_user_str`）。
//!
//! 绝不直接裸解引用不可信的用户态虚拟指针：
//! 1. 严格校验 `[user_ptr, user_ptr + len)` 落入 `[USER_MIN_ADDR, USER_LIMIT)` 且无整数溢出；
//! 2. 逐 4 KiB 页通过进程 [`AddressSpace::resolve_user_page_for_uaccess`] 核验 VMA 与页表权限
//!    （自动、安全地处理用户态 Demand Paging 与 CoW 写时复制）；
//! 3. 经由内核 HHDM 物理直映完成字节拷贝，天然 immune 于 SMAP/SMEP 与无效用户指针崩溃。

use alloc::string::String;

use crate::mm::addr::{PAGE_SIZE_4K, USER_LIMIT, USER_MIN_ADDR};
use crate::mm::address_space::{self, AddressSpace, UaccessResolve};
use crate::sync::IrqSpinLock;
use crate::user::syscall::{EFAULT, EINVAL};

/// 路径字符串最大拷贝长度（含 NUL 字节上限）。
pub const MAX_USER_STR_LEN: usize = 256;

/// 校验用户态缓冲区 `[user_ptr, user_ptr + len)` 的地址边界（零长度直接允许）。
#[inline]
pub fn validate_user_range(user_ptr: u64, len: usize) -> Result<u64, i64> {
    if len == 0 {
        return Ok(user_ptr);
    }
    if user_ptr < USER_MIN_ADDR {
        return Err(EFAULT);
    }
    let end = user_ptr.checked_add(len as u64).ok_or(EFAULT)?;
    if end > USER_LIMIT {
        return Err(EFAULT);
    }
    Ok(end)
}

/// 从用户虚拟地址 `user_ptr` 安全拷贝 `dst.len()` 字节至内核切片 `dst`。
pub fn copy_from_user(
    as_lock: &IrqSpinLock<AddressSpace>,
    user_ptr: u64,
    dst: &mut [u8],
) -> Result<(), i64> {
    if dst.is_empty() {
        return Ok(());
    }
    let _ = validate_user_range(user_ptr, dst.len())?;

    let mut copied = 0usize;
    let mut cur_va = user_ptr;
    while copied < dst.len() {
        let page_off = (cur_va & (PAGE_SIZE_4K - 1)) as usize;
        let chunk = ((PAGE_SIZE_4K as usize) - page_off).min(dst.len() - copied);

        // 全程在持有 `AddressSpace` 锁的临界区内完成单页解析与 HHDM 拷贝，确保目标物理页被严格钉住（pin）；
        // 若命中未调入文件映射页，先释放 `AddressSpace` 锁在开中断环境下完成调页再重试。
        let mut done = false;
        for _ in 0..4 {
            let mut as_guard = as_lock.lock();
            match as_guard
                .resolve_user_page_for_uaccess_or_file(cur_va, false)
                .map_err(|_| EFAULT)?
            {
                UaccessResolve::Ready(pa) => {
                    let src_ptr = (pa.to_virt().as_u64() as *const u8).wrapping_add(page_off);
                    unsafe {
                        core::ptr::copy_nonoverlapping(src_ptr, dst.as_mut_ptr().add(copied), chunk);
                    }
                    drop(as_guard);
                    done = true;
                    break;
                }
                UaccessResolve::NeedFilePageIn(page_va) => {
                    drop(as_guard);
                    address_space::handle_file_page_in(as_lock, page_va, false)
                        .map_err(|_| EFAULT)?;
                }
            }
        }
        if !done {
            return Err(EFAULT);
        }

        copied += chunk;
        cur_va += chunk as u64;
    }
    Ok(())
}

/// 将内核切片 `src` 安全拷贝至用户虚拟地址 `user_ptr`（自动触发用户缓冲区按需调页与 CoW）。
pub fn copy_to_user(
    as_lock: &IrqSpinLock<AddressSpace>,
    user_ptr: u64,
    src: &[u8],
) -> Result<(), i64> {
    if src.is_empty() {
        return Ok(());
    }
    let _ = validate_user_range(user_ptr, src.len())?;

    let mut copied = 0usize;
    let mut cur_va = user_ptr;
    while copied < src.len() {
        let page_off = (cur_va & (PAGE_SIZE_4K - 1)) as usize;
        let chunk = ((PAGE_SIZE_4K as usize) - page_off).min(src.len() - copied);

        // 全程在持有 `AddressSpace` 锁的临界区内完成单页 CoW/按需解析与写入，防止跨步竞态解除映射；
        // 若命中未调入文件映射页，先释放 `AddressSpace` 锁在开中断环境下完成调页再重试。
        let mut done = false;
        for _ in 0..4 {
            let mut as_guard = as_lock.lock();
            match as_guard
                .resolve_user_page_for_uaccess_or_file(cur_va, true)
                .map_err(|_| EFAULT)?
            {
                UaccessResolve::Ready(pa) => {
                    let dst_ptr = (pa.to_virt().as_u64() as *mut u8).wrapping_add(page_off);
                    unsafe {
                        core::ptr::copy_nonoverlapping(src.as_ptr().add(copied), dst_ptr, chunk);
                    }
                    drop(as_guard);
                    done = true;
                    break;
                }
                UaccessResolve::NeedFilePageIn(page_va) => {
                    drop(as_guard);
                    address_space::handle_file_page_in(as_lock, page_va, true)
                        .map_err(|_| EFAULT)?;
                }
            }
        }
        if !done {
            return Err(EFAULT);
        }

        copied += chunk;
        cur_va += chunk as u64;
    }
    Ok(())
}

/// 从用户虚拟地址安全读取以 `\0` 结尾的 UTF-8 字符串（最长 `max_len` 字节）。
pub fn copy_user_str(
    as_lock: &IrqSpinLock<AddressSpace>,
    user_ptr: u64,
    max_len: usize,
) -> Result<String, i64> {
    if user_ptr < USER_MIN_ADDR || user_ptr >= USER_LIMIT {
        return Err(EFAULT);
    }
    let limit = max_len.min(MAX_USER_STR_LEN);
    let mut stack_buf = [0u8; MAX_USER_STR_LEN];
    let mut len = 0usize;
    let mut cur_va = user_ptr;

    while len < limit {
        if cur_va >= USER_LIMIT {
            return Err(EFAULT);
        }
        let page_off = (cur_va & (PAGE_SIZE_4K - 1)) as usize;
        let avail = ((PAGE_SIZE_4K as usize) - page_off).min(limit - len);

        let mut done = false;
        for _ in 0..4 {
            let mut as_guard = as_lock.lock();
            match as_guard
                .resolve_user_page_for_uaccess_or_file(cur_va, false)
                .map_err(|_| EFAULT)?
            {
                UaccessResolve::Ready(pa) => {
                    let src = unsafe {
                        core::slice::from_raw_parts(
                            (pa.to_virt().as_u64() as *const u8).wrapping_add(page_off),
                            avail,
                        )
                    };
                    if let Some(nul_pos) = src.iter().position(|&b| b == 0) {
                        stack_buf[len..len + nul_pos].copy_from_slice(&src[..nul_pos]);
                        len += nul_pos;
                        drop(as_guard);
                        let s = core::str::from_utf8(&stack_buf[..len]).map_err(|_| EINVAL)?;
                        return Ok(String::from(s));
                    }
                    stack_buf[len..len + avail].copy_from_slice(src);
                    len += avail;
                    drop(as_guard);
                    done = true;
                    break;
                }
                UaccessResolve::NeedFilePageIn(page_va) => {
                    drop(as_guard);
                    address_space::handle_file_page_in(as_lock, page_va, false)
                        .map_err(|_| EFAULT)?;
                }
            }
        }
        if !done {
            return Err(EFAULT);
        }
        cur_va = cur_va.checked_add(avail as u64).ok_or(EFAULT)?;
    }

    Err(EINVAL)
}
