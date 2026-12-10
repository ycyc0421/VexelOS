//! Bounded free-list heap allocator for VexelOS Ring 3 (`SYS_MMAP_ANON`-backed).
//!
//! Grows on demand in 16 KiB (4-page) chunks via `SYS_MMAP_ANON`, reusing and coalescing
//! freed blocks so multi-turn JSON/HTTP workloads stay well within the sandbox's hard
//! kernel memory quota (`SANDBOX_OP_SET_MEM_QUOTA`).

use crate::sys::{PROT_READ, PROT_WRITE, sys_mmap_anon};
use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

const PAGE_SIZE: usize = 4096;
const DEFAULT_CHUNK_BYTES: usize = 4 * PAGE_SIZE; // 16 KiB per expansion
const HEADER_SIZE: usize = core::mem::size_of::<BlockHeader>();
const MIN_BLOCK_SIZE: usize = 32;

#[repr(C, align(16))]
struct BlockHeader {
    /// Total byte size of this block including the 16-byte header (always a multiple of 16).
    size: usize,
    /// Next free block in ascending-address order (unused while allocated).
    next: *mut BlockHeader,
}

const _: () = assert!(HEADER_SIZE == 16);

struct HeapInner {
    free_head: *mut BlockHeader,
}

/// Global spin-locked free-list allocator backed by VexelOS `SYS_MMAP_ANON`.
pub struct VexelAllocator {
    lock: AtomicBool,
    inner: UnsafeCell<HeapInner>,
}

unsafe impl Sync for VexelAllocator {}

impl VexelAllocator {
    pub const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            inner: UnsafeCell::new(HeapInner {
                free_head: ptr::null_mut(),
            }),
        }
    }

    #[inline]
    fn acquire(&self) {
        while self
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
    }

    #[inline]
    fn release(&self) {
        self.lock.store(false, Ordering::Release);
    }
}

#[inline]
fn align_up(val: usize, align: usize) -> Option<usize> {
    let mask = align.checked_sub(1)?;
    val.checked_add(mask).map(|v| v & !mask)
}

impl HeapInner {
    unsafe fn insert_and_coalesce(&mut self, block: *mut BlockHeader) {
        let block_addr = block as usize;
        let mut prev: *mut BlockHeader = ptr::null_mut();
        let mut curr = self.free_head;

        while !curr.is_null() && (curr as usize) < block_addr {
            prev = curr;
            curr = unsafe { (*curr).next };
        }

        // Link `block` between `prev` and `curr`
        unsafe {
            (*block).next = curr;
        }
        if prev.is_null() {
            self.free_head = block;
        } else {
            unsafe {
                (*prev).next = block;
            }
        }

        // Coalesce with `curr` if physically adjacent in VA space
        if !curr.is_null() {
            let block_end = block_addr.saturating_add(unsafe { (*block).size });
            if block_end == curr as usize {
                unsafe {
                    (*block).size = (*block).size.saturating_add((*curr).size);
                    (*block).next = (*curr).next;
                }
            }
        }

        // Coalesce with `prev` if physically adjacent in VA space
        if !prev.is_null() {
            let prev_end = (prev as usize).saturating_add(unsafe { (*prev).size });
            if prev_end == block_addr {
                unsafe {
                    (*prev).size = (*prev).size.saturating_add((*block).size);
                    (*prev).next = (*block).next;
                }
            }
        }
    }

    unsafe fn grow(&mut self, min_bytes: usize) -> bool {
        let req_bytes = match align_up(min_bytes.max(DEFAULT_CHUNK_BYTES), PAGE_SIZE) {
            Some(v) => v,
            None => return false,
        };
        let va = sys_mmap_anon(0, req_bytes as u64, PROT_READ | PROT_WRITE);
        if va <= 0 {
            return false;
        }
        let block = va as usize as *mut BlockHeader;
        unsafe {
            (*block).size = req_bytes;
            (*block).next = ptr::null_mut();
            self.insert_and_coalesce(block);
        }
        true
    }

    unsafe fn alloc_block(&mut self, layout: Layout) -> *mut u8 {
        let align = layout.align().max(16);
        let extra_align = align.saturating_sub(16);
        let size = layout.size().max(1);
        let Some(raw_need) = HEADER_SIZE
            .checked_add(extra_align)
            .and_then(|v| v.checked_add(size))
        else {
            return ptr::null_mut();
        };
        let Some(need) = align_up(raw_need, 16) else {
            return ptr::null_mut();
        };
        let need = need.max(MIN_BLOCK_SIZE);

        for attempt in 0..2 {
            let mut prev: *mut BlockHeader = ptr::null_mut();
            let mut curr = self.free_head;

            while !curr.is_null() {
                let curr_size = unsafe { (*curr).size };
                if curr_size >= need {
                    let remainder = curr_size - need;
                    let next_free = if remainder >= MIN_BLOCK_SIZE {
                        let split = ((curr as usize) + need) as *mut BlockHeader;
                        unsafe {
                            (*split).size = remainder;
                            (*split).next = (*curr).next;
                            (*curr).size = need;
                        }
                        split
                    } else {
                        unsafe { (*curr).next }
                    };

                    if prev.is_null() {
                        self.free_head = next_free;
                    } else {
                        unsafe {
                            (*prev).next = next_free;
                        }
                    }

                    let Some(user_addr) = align_up((curr as usize) + HEADER_SIZE, align) else {
                        return ptr::null_mut();
                    };
                    // Store pointer back to `BlockHeader` immediately preceding `user_addr`.
                    unsafe {
                        *((user_addr - core::mem::size_of::<usize>()) as *mut usize) =
                            curr as usize;
                    }
                    return user_addr as *mut u8;
                }
                prev = curr;
                curr = unsafe { (*curr).next };
            }

            if attempt == 0 && unsafe { !self.grow(need) } {
                return ptr::null_mut();
            }
        }

        ptr::null_mut()
    }

    unsafe fn dealloc_block(&mut self, ptr: *mut u8) {
        if ptr.is_null() {
            return;
        }
        let hdr_addr = unsafe { *((ptr as usize - core::mem::size_of::<usize>()) as *const usize) };
        let hdr = hdr_addr as *mut BlockHeader;
        unsafe {
            self.insert_and_coalesce(hdr);
        }
    }
}

unsafe impl GlobalAlloc for VexelAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.acquire();
        let res = unsafe { (*self.inner.get()).alloc_block(layout) };
        self.release();
        res
    }

    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        self.acquire();
        unsafe {
            (*self.inner.get()).dealloc_block(ptr);
        }
        self.release();
    }
}
