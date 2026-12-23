//! VexelOS Exp E 统一用户态实验框架（Exp E2 跨执行域干扰 / Exp E3 长期资源回收 / Exp E4 最小离线教学 Harness）。
//!
//! 设计原则：
//! - 零新增 Agent 专用内核系统调用，完全复用 `SCHED_CTL`、`DOMAIN_OP_STATS_V1`、`ExecutionReceipt`、
//!   `BranchContext`、`pipe`/`fork`/`open`/`read`/`write`/`close`/`epoll` 等通用内核接口；
//! - 零浮点/SIMD 指令，零堆分配，大缓冲区使用 `sys_mmap_anon` / `sys_munmap` 按需映射，避免撑大静态 `.bss` 或触发 16 KiB 栈溢出；
//! - 诚实标注为“基于真实工具调用分布的合成负载（Real-Distribution-Driven Synthetic Workload）”。

pub mod distributions;
pub mod e2_interference;
pub mod e3_reclaim;
pub mod e4_harness;

use crate::{
    EAGAIN, EINTR, EPOLL_CTL_ADD, EPOLLHUP, EPOLLIN, EpollEvent, O_CREAT, O_RDONLY, O_TRUNC,
    O_WRONLY, PROT_READ, PROT_WRITE, get_arg, print, sys_close, sys_epoll_create, sys_epoll_ctl,
    sys_epoll_wait, sys_mmap_anon, sys_munmap, sys_open, sys_read, sys_write,
};

#[cfg(target_arch = "x86_64")]
pub const ARCH_STR: &str = "x86_64";
#[cfg(target_arch = "riscv64")]
pub const ARCH_STR: &str = "riscv64";

#[cfg(target_arch = "x86_64")]
pub const TIME_UNIT_STR: &str = "tsc_cycles";
#[cfg(target_arch = "riscv64")]
pub const TIME_UNIT_STR: &str = "rdtime_ticks";

pub const DEFAULT_COMMIT: &str = "1f9059ae";

/// 64-bit FNV-1a 初始偏置。
#[inline]
pub const fn fnv1a_init() -> u64 {
    0xcbf2_9ce4_8422_2325
}

/// 64-bit FNV-1a 增量更新（纯整数，零浮点/CRC32 指令）。
#[inline]
pub fn fnv1a_update(mut h: u64, data: &[u8]) -> u64 {
    let mut i = 0usize;
    while i < data.len() {
        h ^= data[i] as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
        i += 1;
    }
    h
}

/// 字节切片相等比较。
#[inline]
pub fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0usize;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// 若参数形如 `--key=val`，拆分为 `(--key, Some(val))`，否则返回 `(arg, None)`。
pub fn split_eq(arg: &[u8]) -> (&[u8], Option<&[u8]>) {
    let mut i = 0usize;
    while i < arg.len() {
        if arg[i] == b'=' {
            return (&arg[..i], Some(&arg[i + 1..]));
        }
        i += 1;
    }
    (arg, None)
}

/// 解析十进制 `u64`。
pub fn parse_u64(s: &[u8]) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let mut v = 0u64;
    let mut i = 0usize;
    while i < s.len() {
        let b = s[i];
        if !(b'0'..=b'9').contains(&b) {
            return None;
        }
        v = v.checked_mul(10)?.checked_add((b - b'0') as u64)?;
        i += 1;
    }
    Some(v)
}

/// 解析十进制 `usize`。
pub fn parse_usize(s: &[u8]) -> Option<usize> {
    parse_u64(s).and_then(|v| usize::try_from(v).ok())
}

/// 格式化 `prefix + num + suffix + '\0'` 到固定栈缓冲区，返回含 NUL 终止符的总长度。
pub fn format_path_num(prefix: &[u8], num: usize, suffix: &[u8], out: &mut [u8; 64]) -> usize {
    let mut len = 0usize;
    let mut i = 0usize;
    while i < prefix.len() && len + 1 < out.len() {
        out[len] = prefix[i];
        len += 1;
        i += 1;
    }
    let mut digits = [0u8; 20];
    let mut dlen = 0usize;
    let mut n = num;
    if n == 0 {
        digits[0] = b'0';
        dlen = 1;
    } else {
        while n > 0 {
            digits[dlen] = b'0' + (n % 10) as u8;
            dlen += 1;
            n /= 10;
        }
    }
    while dlen > 0 && len + 1 < out.len() {
        dlen -= 1;
        out[len] = digits[dlen];
        len += 1;
    }
    let mut j = 0usize;
    while j < suffix.len() && len + 1 < out.len() {
        out[len] = suffix[j];
        len += 1;
        j += 1;
    }
    out[len] = 0;
    len + 1
}

/// 完整写入 `data` 到 `fd`（容忍短写与 `EINTR`/`EAGAIN`）。
pub fn write_all_fd(fd: u64, data: &[u8]) -> bool {
    let mut off = 0usize;
    while off < data.len() {
        let w = sys_write(fd, &data[off..]);
        if w == EINTR || w == EAGAIN {
            continue;
        }
        if w <= 0 {
            return false;
        }
        off += w as usize;
    }
    true
}

/// 阻塞精确读取 `buf.len()` 字节（对端提前关闭返回 `false`）。
pub fn read_exact_fd(fd: u64, buf: &mut [u8]) -> bool {
    let mut off = 0usize;
    while off < buf.len() {
        let r = sys_read(fd, &mut buf[off..]);
        if r == EINTR || r == EAGAIN {
            continue;
        }
        if r <= 0 {
            return false;
        }
        off += r as usize;
    }
    true
}

/// 带毫秒超时的管道/FD 精确读取状态。
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TimedReadStatus {
    Ok,
    EofOrErr,
    Timeout,
}

/// 使用 `EventPoll` (`SYS_EPOLL_WAIT`) 实现带毫秒超时的精确读取，彻底防止 worker 异常挂死导致协调者死锁。
pub fn read_exact_timeout(fd: u64, buf: &mut [u8], timeout_ms: u64) -> TimedReadStatus {
    let epfd = sys_epoll_create(0);
    if epfd < 0 {
        return if read_exact_fd(fd, buf) {
            TimedReadStatus::Ok
        } else {
            TimedReadStatus::EofOrErr
        };
    }
    let ep = epfd as u64;
    if sys_epoll_ctl(ep, EPOLL_CTL_ADD, fd, EPOLLIN | EPOLLHUP, 1) != 0 {
        let _ = sys_close(ep);
        return TimedReadStatus::EofOrErr;
    }

    let mut off = 0usize;
    let mut evs = [EpollEvent::default(); 2];
    let mut status = TimedReadStatus::Ok;

    while off < buf.len() {
        let n = sys_epoll_wait(ep, &mut evs, timeout_ms);
        if n == EINTR {
            continue;
        }
        if n == 0 {
            status = TimedReadStatus::Timeout;
            break;
        }
        if n < 0 {
            status = TimedReadStatus::EofOrErr;
            break;
        }
        let r = sys_read(fd, &mut buf[off..]);
        if r == EINTR || r == EAGAIN {
            continue;
        }
        if r <= 0 {
            status = TimedReadStatus::EofOrErr;
            break;
        }
        off += r as usize;
    }
    let _ = sys_close(ep);
    status
}

/// 生成固定大小、确定性内容的可核验普通文件，并返回其精确 FNV-1a 64-bit 校验和。
pub fn create_verifiable_file(
    abs_path_nul: &[u8],
    file_bytes: usize,
    seed: u64,
    scratch: &mut [u8; 4096],
) -> Option<u64> {
    let fd = sys_open(abs_path_nul, O_WRONLY | O_CREAT | O_TRUNC, 0o644);
    if fd < 0 {
        return None;
    }
    let mut hash = fnv1a_init();
    let mut written = 0usize;
    let mut block_idx = 0u64;
    while written < file_bytes {
        let chunk = (file_bytes - written).min(scratch.len());
        let mut st = seed ^ block_idx.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let mut i = 0usize;
        while i < chunk {
            st = st.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let ch = b'!' + ((st >> 56) as u8 % 90);
            scratch[i] = if (i & 63) == 63 { b'\n' } else { ch };
            i += 1;
        }
        hash = fnv1a_update(hash, &scratch[..chunk]);
        if !write_all_fd(fd as u64, &scratch[..chunk]) {
            let _ = sys_close(fd as u64);
            return None;
        }
        written += chunk;
        block_idx += 1;
    }
    if sys_close(fd as u64) != 0 {
        return None;
    }
    Some(hash)
}

/// 通过标准 `open`/`read`/`close` 顺序扫描文件并核验精确字节数与 FNV-1a 校验和。
///
/// 返回 `(ok, bytes_read)`。
pub fn scan_and_verify_file(
    path_nul: &[u8],
    expected_bytes: usize,
    expected_hash: u64,
    scratch: &mut [u8; 4096],
) -> (bool, u64) {
    let fd = sys_open(path_nul, O_RDONLY, 0);
    if fd < 0 {
        return (false, 0);
    }
    let mut total = 0usize;
    let mut hash = fnv1a_init();
    let mut read_ok = true;
    loop {
        let r = sys_read(fd as u64, scratch);
        if r == EINTR {
            continue;
        }
        if r < 0 {
            read_ok = false;
            break;
        }
        if r == 0 {
            break;
        }
        let n = r as usize;
        hash = fnv1a_update(hash, &scratch[..n]);
        total += n;
    }
    let close_ok = sys_close(fd as u64) == 0;
    let ok = read_ok && close_ok && total == expected_bytes && hash == expected_hash;
    (ok, total as u64)
}

/// 原地插入排序（零递归、零堆分配、栈占用恒定）。
pub fn sort_u64(arr: &mut [u64]) {
    let n = arr.len();
    let mut i = 1usize;
    while i < n {
        let key = arr[i];
        let mut j = i;
        while j > 0 && arr[j - 1] > key {
            arr[j] = arr[j - 1];
            j -= 1;
        }
        arr[j] = key;
        i += 1;
    }
}

/// 计算中位数 `P50` 与第 `ceil(0.95 * N)` 项 `P95`（严格遵循规格书 §6.2 定义）。
pub fn p50_and_p95(arr: &mut [u64]) -> (u64, u64) {
    let n = arr.len();
    if n == 0 {
        return (0, 0);
    }
    sort_u64(arr);
    let p50 = if n % 2 == 1 {
        arr[n / 2]
    } else {
        (arr[n / 2 - 1] / 2) + (arr[n / 2] / 2) + ((arr[n / 2 - 1] & 1) & (arr[n / 2] & 1))
    };
    let p95_rank = (95 * n + 99) / 100; // ceil(0.95 * n), 1-based
    let p95_idx = p95_rank.saturating_sub(1).min(n - 1);
    (p50, arr[p95_idx])
}

/// 匿名映射的可释放内存缓冲（用于在计时窗口外缓写 CSV 行，杜绝计时期间串口输出干扰与 `.bss` 膨胀）。
pub struct MappedLogBuf {
    va: u64,
    cap: usize,
    len: usize,
}

impl MappedLogBuf {
    pub fn alloc(bytes: usize) -> Option<Self> {
        let aligned = (bytes + 4095) & !4095;
        let va = sys_mmap_anon(0, aligned as u64, PROT_READ | PROT_WRITE);
        if va <= 0 {
            return None;
        }
        // 预触碰每页，避免计时/采样阶段因延迟调页引入 1 帧基线偏移
        let mut off = 0usize;
        while off < aligned {
            unsafe {
                *((va as usize + off) as *mut u8) = 0;
            }
            off += 4096;
        }
        Some(Self {
            va: va as u64,
            cap: aligned,
            len: 0,
        })
    }

    #[inline]
    pub fn remaining(&self) -> usize {
        self.cap.saturating_sub(self.len)
    }

    pub fn push_bytes(&mut self, data: &[u8]) {
        if self.len + data.len() > self.cap {
            self.flush_stdout();
        }
        if data.len() > self.cap {
            let _ = write_all_fd(1, data);
            return;
        }
        unsafe {
            let dst = (self.va as *mut u8).add(self.len);
            core::ptr::copy_nonoverlapping(data.as_ptr(), dst, data.len());
        }
        self.len += data.len();
    }

    #[inline]
    pub fn push_str(&mut self, s: &str) {
        self.push_bytes(s.as_bytes());
    }

    pub fn push_u64(&mut self, mut v: u64) {
        let mut buf = [0u8; 20];
        let mut idx = buf.len();
        if v == 0 {
            self.push_bytes(b"0");
            return;
        }
        while v > 0 {
            idx -= 1;
            buf[idx] = b'0' + (v % 10) as u8;
            v /= 10;
        }
        self.push_bytes(&buf[idx..]);
    }

    pub fn push_i64(&mut self, v: i64) {
        if v < 0 {
            self.push_bytes(b"-");
            self.push_u64(v.unsigned_abs());
        } else {
            self.push_u64(v as u64);
        }
    }

    /// 以纯整数格式输出 4 位小数比率 `num / den`（例如 `0.9425` 或 `1.0000`）。
    pub fn push_ratio_4dp(&mut self, num: u64, den: u64) {
        let bp = if den == 0 {
            0u64
        } else {
            ((num as u128 * 10_000) / (den as u128)) as u64
        };
        let whole = bp / 10_000;
        let frac = bp % 10_000;
        self.push_u64(whole);
        self.push_bytes(b".");
        let d0 = b'0' + ((frac / 1000) % 10) as u8;
        let d1 = b'0' + ((frac / 100) % 10) as u8;
        let d2 = b'0' + ((frac / 10) % 10) as u8;
        let d3 = b'0' + (frac % 10) as u8;
        let digits = [d0, d1, d2, d3];
        self.push_bytes(&digits);
    }

    pub fn flush_stdout(&mut self) {
        if self.len > 0 {
            let slice = unsafe { core::slice::from_raw_parts(self.va as *const u8, self.len) };
            let _ = write_all_fd(1, slice);
            self.len = 0;
        }
    }

    pub fn release(mut self) {
        self.flush_stdout();
        let _ = sys_munmap(self.va, self.cap as u64);
        self.va = 0;
        self.cap = 0;
    }
}

/// 从 `bench_concurrent` 转发的 Exp E 子命令统一入口。
///
/// 返回 `Some(exit_code)` 表示已匹配 `exp-e2` / `exp-e3` / `exp-e4`，否则返回 `None` 交由原入口继续分发。
pub fn try_dispatch(argc: usize, argv: *const *const u8) -> Option<i32> {
    let sub = unsafe { get_arg(argc, argv, 1) }?;
    let rc = if bytes_eq(sub, b"exp-e2") {
        if e2_interference::run(argc, argv) { 0 } else { 1 }
    } else if bytes_eq(sub, b"exp-e3") {
        if e3_reclaim::run(argc, argv) { 0 } else { 1 }
    } else if bytes_eq(sub, b"exp-e4") {
        if e4_harness::run(argc, argv) { 0 } else { 1 }
    } else {
        return None;
    };
    print("[EXP-E][EXIT] rc=");
    crate::print_i64(rc as i64);
    print("\n");
    Some(rc)
}

/// 辅助打印 16 位十六进制数（不带 `0x` 前缀，供校验摘要输出）。
pub fn write_hex64_bytes(v: u64, out: &mut [u8; 16]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut i = 0usize;
    while i < 16 {
        let shift = (15 - i) * 4;
        out[i] = HEX[((v >> shift) & 0xF) as usize];
        i += 1;
    }
}

#[allow(dead_code)]
pub fn print_kv_u64(k: &str, v: u64) {
    print(k);
    print("=");
    crate::print_u64(v);
}
