//! Layer 0: 纯 32 位整型 FIPS 180-4 SHA-256、全局去重物理页 CAS 与薄脏写缓冲（`WriteBuffer`）。
//!
//! 锁纪律：`CAS_STORE` 为叶级 `IrqSpinLock`，绝不跨 SHA-256、磁盘 VFS I/O 或 `buddy::free_frame` 持有。

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use crate::fs::vfs;
use crate::mm::addr::{PAGE_SIZE_4K, PhysAddr};
use crate::mm::buddy::{self, KERNEL_BUDDY_HEADROOM_FRAMES};
use crate::sync::IrqSpinLock;

use super::policy::{CheckoutError, MEM_TIER_MAX_PAGES};

const SHA256_H0: [u32; 8] = [
    0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a,
    0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5,
    0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174,
    0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
    0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7, 0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967,
    0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85,
    0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
    0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
];

/// 256-bit 内容寻址摘要（FIPS 180-4 SHA-256）。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Default)]
pub struct BlobHash(pub [u8; 32]);

impl BlobHash {
    #[inline] pub const fn as_bytes(&self) -> &[u8; 32] { &self.0 }
    #[inline] pub fn prefix16(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out.copy_from_slice(&self.0[..16]);
        out
    }
}

/// 100% 纯 32 位标量整型流式 SHA-256 摘要器（零浮点/零 SIMD）。
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    pub const fn new() -> Self { Self { state: SHA256_H0, buf: [0u8; 64], buf_len: 0, total_len: 0 } }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            let b = i * 4;
            w[i] = u32::from_be_bytes([block[b], block[b + 1], block[b + 2], block[b + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for r in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA256_K[r]).wrapping_add(w[r]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let t2 = s0.wrapping_add((a & b) ^ (a & c) ^ (b & c));
            h = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) { *s = s.wrapping_add(v); }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let blk = self.buf;
                Self::compress(&mut self.state, &blk);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut blk = [0u8; 64];
            blk.copy_from_slice(&data[..64]);
            Self::compress(&mut self.state, &blk);
            data = &data[64..];
        }
        if !data.is_empty() { self.buf[..data.len()].copy_from_slice(data); self.buf_len = data.len(); }
    }

    pub fn finalize(mut self) -> BlobHash {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let blk = self.buf;
            Self::compress(&mut self.state, &blk);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let blk = self.buf;
        Self::compress(&mut self.state, &blk);
        let mut out = [0u8; 32];
        for (i, &w) in self.state.iter().enumerate() { out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes()); }
        BlobHash(out)
    }
}

// ============================================================================
// 全局 CAS 物理页存储与 RAII 守卫（CasBlobRef / PinnedBlobFrames）
// ============================================================================

pub(super) static MEM_TIER_USED_PAGES: AtomicUsize = AtomicUsize::new(0);
static CAS_ACTIVE_BLOBS: AtomicUsize = AtomicUsize::new(0);
static CAS_ACTIVE_PAGES: AtomicUsize = AtomicUsize::new(0);
static CAS_DEDUP_HITS: AtomicU64 = AtomicU64::new(0);
static CAS_DEDUP_SAVED_PAGES: AtomicU64 = AtomicU64::new(0);

struct CasBlob {
    pages: Vec<PhysAddr>,
    size: usize,
    refcount: usize,
}

static CAS_STORE: IrqSpinLock<BTreeMap<BlobHash, CasBlob>> = IrqSpinLock::new(BTreeMap::new());

#[inline] pub fn active_blob_count() -> usize { CAS_ACTIVE_BLOBS.load(Ordering::Acquire) }
#[inline] pub fn active_blob_pages() -> usize { CAS_ACTIVE_PAGES.load(Ordering::Acquire) }
#[inline] pub fn dedup_hits() -> u64 { CAS_DEDUP_HITS.load(Ordering::Acquire) }
#[inline] pub fn dedup_saved_pages() -> u64 { CAS_DEDUP_SAVED_PAGES.load(Ordering::Acquire) }

fn free_pages_outside_lock(pages: Vec<PhysAddr>) {
    let count = pages.len();
    for pa in pages { buddy::free_frame(pa); }
    if count > 0 { MEM_TIER_USED_PAGES.fetch_sub(count, Ordering::AcqRel); }
}

fn release_blob_hash(hash: &BlobHash) {
    let freed_pages = {
        let mut store = CAS_STORE.lock();
        let zero = store.get_mut(hash).is_some_and(|blob| {
            blob.refcount = blob.refcount.saturating_sub(1);
            blob.refcount == 0
        });
        if zero {
            let removed = store.remove(hash).unwrap();
            if store.is_empty() {
                store.clear();
            }
            CAS_ACTIVE_BLOBS.store(store.len(), Ordering::Release);
            CAS_ACTIVE_PAGES.fetch_sub(removed.pages.len(), Ordering::AcqRel);
            Some(removed.pages)
        } else {
            None
        }
    };
    if let Some(pages) = freed_pages { free_pages_outside_lock(pages); }
}

/// 强类型 RAII CAS 不可变数据块引用（`Clone` 自动 `retain +1`，`Drop` 在锁外释放归零页帧）。
#[derive(Debug)]
pub struct CasBlobRef {
    hash: BlobHash,
    size: usize,
    page_count: usize,
}

impl CasBlobRef {
    #[inline] pub const fn hash(&self) -> BlobHash { self.hash }
    #[inline] pub const fn size(&self) -> usize { self.size }
    #[inline] pub const fn page_count(&self) -> usize { self.page_count }

    pub fn read_at(&self, offset: usize, buf: &mut [u8]) -> usize {
        if offset >= self.size || buf.is_empty() { return 0; }
        let avail = (self.size - offset).min(buf.len());
        let first_pg = offset / (PAGE_SIZE_4K as usize);
        let span = (offset + avail - 1) / (PAGE_SIZE_4K as usize) - first_pg + 1;
        if span <= 16 {
            let mut stack_pages = [PhysAddr::new(0); 16];
            let copied = CAS_STORE.lock().get(&self.hash).map_or(0, |blob| {
                let actual = span.min(blob.pages.len().saturating_sub(first_pg));
                stack_pages[..actual].copy_from_slice(&blob.pages[first_pg..first_pg + actual]);
                actual
            });
            return if copied == 0 { 0 } else { read_from_page_slice(&stack_pages[..copied], first_pg, self.size, offset, buf) };
        }
        pin_blob(self.hash).map_or(0, |p| p.read_at(offset, buf))
    }

    pub(super) fn copy_to_write_buffer(&self) -> Result<WriteBuffer, CheckoutError> {
        if self.size == 0 { return Ok(WriteBuffer::new()); }
        pin_blob(self.hash)?.copy_to_write_buffer()
    }
}

impl Clone for CasBlobRef {
    fn clone(&self) -> Self {
        if let Some(blob) = CAS_STORE.lock().get_mut(&self.hash) { blob.refcount = blob.refcount.saturating_add(1); }
        Self { hash: self.hash, size: self.size, page_count: self.page_count }
    }
}
impl Drop for CasBlobRef { fn drop(&mut self) { release_blob_hash(&self.hash); } }

/// 锁外流式 VFS 读写钉扎守卫：短暂持 `CAS_STORE` 递增 `refcount` 并拷贝页表后立即释锁。
pub(super) struct PinnedBlobFrames {
    hash: BlobHash,
    pages: Vec<PhysAddr>,
    size: usize,
}

impl PinnedBlobFrames {
    pub(super) fn read_at(&self, offset: usize, buf: &mut [u8]) -> usize {
        read_from_page_slice(&self.pages, 0, self.size, offset, buf)
    }
    pub(super) fn write_to_vfs(&self, abs: &str, mode: u16) -> Result<(), CheckoutError> {
        write_pages_to_vfs(&self.pages, self.size, abs, mode)
    }
    pub(super) fn copy_to_write_buffer(&self) -> Result<WriteBuffer, CheckoutError> {
        let mut dst = WriteBuffer::new();
        if self.size > 0 {
            let needed = self.size.div_ceil(PAGE_SIZE_4K as usize);
            dst.ensure_pages(needed)?;
            for (i, &src_pa) in self.pages.iter().take(needed).enumerate() {
                unsafe { core::ptr::copy_nonoverlapping(src_pa.as_mut_ptr::<u8>() as *const u8, dst.pages[i].as_mut_ptr::<u8>(), PAGE_SIZE_4K as usize); }
            }
            dst.size = self.size;
        }
        Ok(dst)
    }
}
impl Drop for PinnedBlobFrames { fn drop(&mut self) { release_blob_hash(&self.hash); } }

pub(super) fn pin_blob(hash: BlobHash) -> Result<PinnedBlobFrames, CheckoutError> {
    let (pages, size) = {
        let mut store = CAS_STORE.lock();
        let blob = store.get_mut(&hash).ok_or(CheckoutError::IoError)?;
        let mut pages = Vec::new();
        pages.try_reserve_exact(blob.pages.len()).map_err(|_| CheckoutError::QuotaExceeded)?;
        pages.extend_from_slice(&blob.pages);
        blob.refcount = blob.refcount.saturating_add(1);
        (pages, blob.size)
    };
    Ok(PinnedBlobFrames { hash, pages, size })
}

/// 锁外计算 SHA-256，短暂持 `CAS_STORE` 查重或移交页帧，去重命中则在锁外释放重复页。
pub(super) fn put_write_buffer(mut wb: WriteBuffer) -> Result<CasBlobRef, CheckoutError> {
    let hash = wb.sha256();
    let (size, page_count) = (wb.size, wb.pages.len());
    let pages = core::mem::take(&mut wb.pages);
    wb.size = 0;

    let dup_pages = {
        let mut store = CAS_STORE.lock();
        if let Some(existing) = store.get_mut(&hash) {
            existing.refcount = existing.refcount.saturating_add(1);
            CAS_DEDUP_HITS.fetch_add(1, Ordering::AcqRel);
            CAS_DEDUP_SAVED_PAGES.fetch_add(page_count as u64, Ordering::AcqRel);
            Some(pages)
        } else {
            CAS_ACTIVE_PAGES.fetch_add(page_count, Ordering::AcqRel);
            store.insert(hash, CasBlob { pages, size, refcount: 1 });
            CAS_ACTIVE_BLOBS.store(store.len(), Ordering::Release);
            None
        }
    };
    if let Some(dups) = dup_pages {
        free_pages_outside_lock(dups);
    }
    Ok(CasBlobRef { hash, size, page_count })
}

// ============================================================================
// 薄脏写页缓冲（WriteBuffer，敏感 PG_ZERO_ON_FREE 帧，配额由 Layer 2 总账管理）
// ============================================================================

pub(super) struct WriteBuffer {
    pub(super) pages: Vec<PhysAddr>,
    pub(super) size: usize,
}

impl WriteBuffer {
    pub(super) const fn new() -> Self {
        Self { pages: Vec::new(), size: 0 }
    }

    #[inline] pub(super) fn page_count(&self) -> usize { self.pages.len() }

    fn pop_pages_to(&mut self, keep: usize) {
        let mut freed = 0usize;
        while self.pages.len() > keep {
            if let Some(pa) = self.pages.pop() { buddy::free_frame(pa); freed += 1; }
        }
        if freed > 0 { MEM_TIER_USED_PAGES.fetch_sub(freed, Ordering::AcqRel); }
    }

    pub(super) fn ensure_pages(&mut self, needed: usize) -> Result<(), CheckoutError> {
        let old_len = self.pages.len();
        while self.pages.len() < needed {
            if MEM_TIER_USED_PAGES.fetch_add(1, Ordering::AcqRel) >= MEM_TIER_MAX_PAGES {
                MEM_TIER_USED_PAGES.fetch_sub(1, Ordering::AcqRel);
                self.pop_pages_to(old_len);
                return Err(CheckoutError::QuotaExceeded);
            }
            let Some(pa) = buddy::alloc_frame_sensitive(KERNEL_BUDDY_HEADROOM_FRAMES) else {
                MEM_TIER_USED_PAGES.fetch_sub(1, Ordering::AcqRel);
                self.pop_pages_to(old_len);
                return Err(CheckoutError::QuotaExceeded);
            };
            if self.pages.try_reserve(1).is_err() {
                buddy::free_frame(pa);
                MEM_TIER_USED_PAGES.fetch_sub(1, Ordering::AcqRel);
                self.pop_pages_to(old_len);
                return Err(CheckoutError::QuotaExceeded);
            }
            self.pages.push(pa);
        }
        Ok(())
    }

    pub(super) fn write_at(&mut self, offset: usize, data: &[u8]) -> Result<usize, CheckoutError> {
        if data.is_empty() {
            return Ok(0);
        }
        let end = offset.checked_add(data.len()).ok_or(CheckoutError::QuotaExceeded)?;
        self.ensure_pages(end.div_ceil(PAGE_SIZE_4K as usize))?;
        let mut written = 0usize;
        while written < data.len() {
            let pos = offset + written;
            let page_idx = pos / (PAGE_SIZE_4K as usize);
            let page_off = pos % (PAGE_SIZE_4K as usize);
            let chunk = ((PAGE_SIZE_4K as usize) - page_off).min(data.len() - written);
            unsafe {
                core::ptr::copy_nonoverlapping(
                    data.as_ptr().add(written),
                    self.pages[page_idx].as_mut_ptr::<u8>().add(page_off),
                    chunk,
                );
            }
            written += chunk;
        }
        if end > self.size {
            self.size = end;
        }
        Ok(written)
    }

    pub(super) fn read_at(&self, offset: usize, buf: &mut [u8]) -> usize {
        read_from_page_slice(&self.pages, 0, self.size, offset, buf)
    }

    pub(super) fn truncate(&mut self, new_size: usize) -> Result<(), CheckoutError> {
        if new_size > self.size {
            self.ensure_pages(new_size.div_ceil(PAGE_SIZE_4K as usize))?;
            self.size = new_size;
            return Ok(());
        }
        let keep_pages = new_size.div_ceil(PAGE_SIZE_4K as usize);
        if keep_pages > 0 {
            let tail_off = new_size % (PAGE_SIZE_4K as usize);
            if tail_off != 0 {
                unsafe {
                    core::ptr::write_bytes(
                        self.pages[keep_pages - 1].as_mut_ptr::<u8>().add(tail_off),
                        0,
                        (PAGE_SIZE_4K as usize) - tail_off,
                    );
                }
            }
        }
        self.pop_pages_to(keep_pages);
        self.size = new_size;
        Ok(())
    }

    pub(super) fn sha256(&self) -> BlobHash {
        let mut hasher = Sha256::new();
        let mut remain = self.size;
        for &pa in &self.pages {
            if remain == 0 {
                break;
            }
            let chunk = remain.min(PAGE_SIZE_4K as usize);
            let slice = unsafe { core::slice::from_raw_parts(pa.as_mut_ptr::<u8>() as *const u8, chunk) };
            hasher.update(slice);
            remain -= chunk;
        }
        hasher.finalize()
    }

    pub(super) fn write_to_vfs(&self, abs: &str, mode: u16) -> Result<(), CheckoutError> {
        write_pages_to_vfs(&self.pages, self.size, abs, mode)
    }
}

impl Drop for WriteBuffer {
    fn drop(&mut self) {
        free_pages_outside_lock(core::mem::take(&mut self.pages));
    }
}

// ============================================================================
// 流式 VFS I/O 与 4 KiB 分块回滚缓冲工具
// ============================================================================

fn read_from_page_slice(pages: &[PhysAddr], base_pg: usize, total: usize, offset: usize, buf: &mut [u8]) -> usize {
    if offset >= total || buf.is_empty() {
        return 0;
    }
    let avail = (total - offset).min(buf.len());
    let mut done = 0usize;
    while done < avail {
        let pos = offset + done;
        let rel_idx = (pos / (PAGE_SIZE_4K as usize)).saturating_sub(base_pg);
        if rel_idx >= pages.len() {
            break;
        }
        let page_off = pos % (PAGE_SIZE_4K as usize);
        let chunk = ((PAGE_SIZE_4K as usize) - page_off).min(avail - done);
        unsafe {
            core::ptr::copy_nonoverlapping(
                pages[rel_idx].as_mut_ptr::<u8>().add(page_off) as *const u8,
                buf.as_mut_ptr().add(done),
                chunk,
            );
        }
        done += chunk;
    }
    done
}

fn write_pages_to_vfs(pages: &[PhysAddr], size: usize, abs: &str, mode: u16) -> Result<(), CheckoutError> {
    vfs::write_all_with_mode(abs, &[], mode).map_err(CheckoutError::from)?;
    let mut offset = 0usize;
    for &pa in pages {
        if offset >= size {
            break;
        }
        let chunk_len = (size - offset).min(PAGE_SIZE_4K as usize);
        let slice = unsafe { core::slice::from_raw_parts(pa.as_mut_ptr::<u8>() as *const u8, chunk_len) };
        vfs::write_at(abs, offset as u64, slice).map_err(CheckoutError::from)?;
        offset += chunk_len;
    }
    Ok(())
}

/// 共享 4 KiB 可失败分块流式读取器（供 SHA-256、Copy-Up、重定向拷贝与回滚快照复用）。
pub(super) fn vfs_stream_4k(
    abs: &str,
    mut on_chunk: impl FnMut(u64, &[u8]) -> Result<(), CheckoutError>,
) -> Result<u64, CheckoutError> {
    let mut buf = Vec::new();
    buf.try_reserve_exact(PAGE_SIZE_4K as usize).map_err(|_| CheckoutError::QuotaExceeded)?;
    buf.resize(PAGE_SIZE_4K as usize, 0);
    let mut offset = 0u64;
    loop {
        let n = vfs::read_at(abs, offset, &mut buf).map_err(CheckoutError::from)?;
        if n == 0 {
            break;
        }
        on_chunk(offset, &buf[..n])?;
        offset = offset.saturating_add(n as u64);
        if n < buf.len() {
            break;
        }
    }
    Ok(offset)
}

pub(super) struct ChunkedBytes {
    chunks: Vec<Vec<u8>>,
}

impl ChunkedBytes {
    pub(super) fn read_from_vfs(abs: &str, budget_remaining: &mut usize) -> Result<Self, CheckoutError> {
        let mut chunks = Vec::new();
        vfs_stream_4k(abs, |_, slice| {
            if slice.len() > *budget_remaining {
                return Err(CheckoutError::QuotaExceeded);
            }
            *budget_remaining -= slice.len();
            let mut copy = Vec::new();
            copy.try_reserve_exact(slice.len()).map_err(|_| CheckoutError::QuotaExceeded)?;
            copy.extend_from_slice(slice);
            chunks.try_reserve(1).map_err(|_| CheckoutError::QuotaExceeded)?;
            chunks.push(copy);
            Ok(())
        })?;
        Ok(Self { chunks })
    }

    pub(super) fn write_to_vfs(&self, abs: &str, mode: u16) -> Result<(), CheckoutError> {
        vfs::write_all_with_mode(abs, &[], mode).map_err(CheckoutError::from)?;
        let mut offset = 0u64;
        for c in &self.chunks {
            if !c.is_empty() {
                vfs::write_at(abs, offset, c).map_err(CheckoutError::from)?;
                offset = offset.saturating_add(c.len() as u64);
            }
        }
        Ok(())
    }
}

#[inline(never)]
pub(super) fn vfs_copy_streaming(src_abs: &str, dst_abs: &str, mode: u16) -> Result<(), CheckoutError> {
    vfs::write_all_with_mode(dst_abs, &[], mode).map_err(CheckoutError::from)?;
    vfs_stream_4k(src_abs, |off, slice| {
        vfs::write_at(dst_abs, off, slice).map_err(CheckoutError::from).map(|_| ())
    })?;
    Ok(())
}

#[inline(never)]
pub(super) fn vfs_file_sha256_streaming(abs: &str) -> Result<(u64, BlobHash), CheckoutError> {
    let mut hasher = Sha256::new();
    let len = vfs_stream_4k(abs, |_, slice| {
        hasher.update(slice);
        Ok(())
    })?;
    Ok((len, hasher.finalize()))
}
