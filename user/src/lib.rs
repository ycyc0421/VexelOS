//! VexelOS M3b Ring 3 `no_std` 用户态运行时与 `SYSCALL` 封装库（零外部依赖、零 FP/SSE）。

#![no_std]

pub mod exp_e;

use core::arch::asm;
use core::panic::PanicInfo;

/// 原生 VexelOS ABI 标识 ELF Note（24 字节，4 字节对齐，`.note.vexelos` -> `PT_NOTE`）。
/// 内核 ELF 加载器据此将原生用户态程序识别为 `AbiPersonality::VexelNative`；
/// 不含此 Note 的静态 ELF64（如 musl / BusyBox）自动分流至 `AbiPersonality::Linux`。
#[repr(C, align(4))]
pub struct VexelAbiNote {
    pub namesz: u32,
    pub descsz: u32,
    pub note_type: u32,
    pub name: [u8; 8],
    pub abi_version: u32,
}

#[used]
#[unsafe(link_section = ".note.vexelos")]
pub static VEXEL_ABI_NOTE: VexelAbiNote = VexelAbiNote {
    namesz: 8,
    descsz: 4,
    note_type: 1,
    name: *b"VexelOS\0",
    abi_version: 1,
};

// 系统调用号（与 kernel/src/user/syscall/mod.rs 严格对齐，共 38 个）
pub const SYS_READ: u64 = 0;
pub const SYS_WRITE: u64 = 1;
pub const SYS_OPEN: u64 = 2;
pub const SYS_CLOSE: u64 = 3;
pub const SYS_STAT: u64 = 4;
pub const SYS_MMAP_ANON: u64 = 9;
pub const SYS_MUNMAP: u64 = 11;
pub const SYS_PIPE: u64 = 22;
pub const SYS_YIELD: u64 = 24;
pub const SYS_MSYNC: u64 = 26;
pub const SYS_DUP2: u64 = 33;
pub const SYS_SLEEP: u64 = 35;
pub const SYS_GETPID: u64 = 39;
pub const SYS_FORK: u64 = 57;
pub const SYS_EXECVE: u64 = 59;
pub const SYS_EXIT: u64 = 60;
pub const SYS_WAITPID: u64 = 61;
pub const SYS_UNLINK: u64 = 87;
pub const SYS_CAP_DERIVE: u64 = 200;
pub const SYS_CAP_REVOKE: u64 = 201;
pub const SYS_CAP_RIGHTS: u64 = 202;
pub const SYS_CAP_ENTER: u64 = 203;
pub const SYS_SANDBOX_CTL: u64 = 204;
pub const SYS_MKDIR: u64 = 83;
pub const SYS_RMDIR: u64 = 84;
pub const WNOHANG: u64 = 1;
pub const SYS_FEXECVE: u64 = 205;
pub const SYS_MMAP_FILE: u64 = 206;
pub const SYS_WT_CREATE: u64 = 210;
pub const SYS_WT_CTL: u64 = 211;
pub const SYS_AGENT_DOMAIN: u64 = 212;
pub const SYS_NET_CONNECT: u64 = 220;
pub const SYS_NET_RESOLVE: u64 = 221;
pub const SYS_NET_INFO: u64 = 222;
pub const SYS_GETRANDOM: u64 = 223;
pub const SYS_IPC_PAIR: u64 = 230;
pub const SYS_IPC_SEND: u64 = 231;
pub const SYS_IPC_RECV: u64 = 232;
pub const SYS_EPOLL_CREATE: u64 = 233;
pub const SYS_EPOLL_CTL: u64 = 234;
pub const SYS_EPOLL_WAIT: u64 = 235;
pub const SYS_IPC_PAIR_EX: u64 = 236;

// `SYS_SANDBOX_CTL` 子操作码
pub const SANDBOX_OP_SET_ROLE: u64 = 1;
pub const SANDBOX_OP_GET_ROLE: u64 = 2;
pub const SANDBOX_OP_SET_MEM_QUOTA: u64 = 3;
pub const SANDBOX_OP_GET_MEM_STAT: u64 = 4;
pub const SANDBOX_OP_MAP_TEMPLATE_2M: u64 = 5;
pub const SANDBOX_OP_ENABLE_ZERO_ON_FREE: u64 = 6;
pub const SANDBOX_OP_BIND_WT: u64 = 7;
pub const SANDBOX_OP_ALLOW_NET_ENDPOINT: u64 = 8;
pub const SANDBOX_OP_GET_PROMPT: u64 = 9;
pub const SANDBOX_OP_TTY_FG: u64 = 10;
pub const SANDBOX_OP_PERF_CTL: u64 = 11;
pub const SANDBOX_OP_GET_MM_ACCT: u64 = 12;
pub const SANDBOX_OP_OPEN_BROKER_COM2: u64 = 13;
pub const SANDBOX_OP_GET_CLOCK_INFO: u64 = 14;
pub const SANDBOX_OP_WAITPID_NOHANG: u64 = 15;

// `SYS_AGENT_DOMAIN` 子操作码
pub const DOMAIN_OP_CREATE: u64 = 1;
pub const DOMAIN_OP_ENTER: u64 = 2;
pub const DOMAIN_OP_CLOSE: u64 = 3;
pub const DOMAIN_OP_RECEIPT: u64 = 4;
pub const DOMAIN_OP_DESTROY: u64 = 5;
pub const DOMAIN_OP_BRANCH_GROUP_CREATE: u64 = 6;
pub const DOMAIN_OP_BRANCH_JOIN_GROUP: u64 = 7;
pub const DOMAIN_OP_GET_GEN: u64 = 8;
pub const DOMAIN_OP_WRITE_IF_GEN: u64 = 9;
pub const DOMAIN_OP_APPLY_IF_GEN: u64 = 10;
pub const DOMAIN_OP_STATS_V1: u64 = 11;
pub const DOMAIN_OP_SET_CPU_WEIGHT: u64 = 12;
pub const DOMAIN_OP_SCHED_CTL: u64 = 13;
pub const DOMAIN_OP_QUOTA_SNAPSHOT: u64 = 14;

pub const DOMAIN_QUOTA_SNAPSHOT_VERSION: u32 = 1;
pub const DOMAIN_OOM_SCOPE_NONE: u32 = 0;
pub const DOMAIN_OOM_SCOPE_TOOL_SUBDOMAIN: u32 = 1;
pub const DOMAIN_OOM_SCOPE_SESSION: u32 = 2;

pub const DOMAIN_CPU_STATS_VERSION: u32 = 1;
pub const DOMAIN_CPU_WEIGHT_MIN: u32 = 10;
pub const DOMAIN_CPU_WEIGHT_DEFAULT: u32 = 100;
pub const DOMAIN_CPU_WEIGHT_MAX: u32 = 1000;

pub const DOMAIN_CPU_FLAG_FROZEN: u32 = 1 << 0;
pub const DOMAIN_CPU_FLAG_ACCOUNTING_ENABLED: u32 = 1 << 1;
pub const DOMAIN_CPU_FLAG_HIERARCHICAL_SCHED: u32 = 1 << 2;
pub const DOMAIN_CPU_FLAG_CLOCK_ANOMALY: u32 = 1 << 3;

pub const DOMAIN_SCHED_CTL_GET_FLAGS: u64 = 0;
pub const DOMAIN_SCHED_CTL_SET_ACCOUNTING: u64 = 1;
pub const DOMAIN_SCHED_CTL_SET_MODE: u64 = 2;

pub const DOMAIN_FLAG_AUTO_REAP: u64 = 1 << 0;
/// Opt in to Linux execve of executable files in this domain's leased /workspace.
pub const DOMAIN_FLAG_WORKSPACE_EXEC: u64 = 1 << 1;
pub const DOMAIN_CLOSE_ABORT: u64 = 1 << 0;

// `ExecutionReceipt.flags` 标志位
pub const RECEIPT_FLAG_OOM_HIT: u32 = 1 << 0;
pub const RECEIPT_FLAG_ABORTED: u32 = 1 << 1;
pub const RECEIPT_FLAG_CONFLICT_LOST: u32 = 1 << 2;
pub const RECEIPT_FLAG_COMMITTED: u32 = 1 << 3;
pub const RECEIPT_FLAG_ORPHANS_REAPED: u32 = 1 << 4;
pub const RECEIPT_FLAG_EXITED: u32 = 1 << 5;

// 三级 AI Agent QoS 角色
pub const AGENT_ROLE_COORDINATOR: u64 = 0;
pub const AGENT_ROLE_WORKER: u64 = 1;
pub const AGENT_ROLE_IDLE_GC: u64 = 2;

// `SYS_WT_CTL` 子操作码
pub const WT_OP_OPEN: u64 = 1;
pub const WT_OP_SNAP: u64 = 2;
pub const WT_OP_COMMIT: u64 = 2;
pub const WT_OP_FORK: u64 = 3;
pub const WT_OP_DIFF: u64 = 4;
pub const WT_OP_APPLY: u64 = 5;
pub const WT_OP_DISCARD: u64 = 6;
pub const WT_OP_STAT: u64 = 7;
pub const WT_OP_FENCE_BUMP: u64 = 8;
pub const WT_OP_RENAME: u64 = 9;
pub const WT_OP_UNLINK: u64 = 10;
pub const WT_OP_GC_DRAIN: u64 = 11;
pub const WT_OP_LIST: u64 = 12;
pub const WT_OP_REWIND: u64 = 13;
pub const WT_OP_LOG: u64 = 14;

// `WT_OP_COMMIT` 标志位
pub const WT_COMMIT_TRIM_OLDEST: u64 = 1 << 0;

// `WT_OP_DISCARD` 标志位
pub const WT_DISCARD_IF_TOUCHED: u64 = 1 << 0;
pub const WT_DISCARD_SYNC_FREE: u64 = 1 << 1;

// 错误码常量
pub const EPERM: i64 = -1;
pub const ENOENT: i64 = -2;
pub const EINTR: i64 = -4;
pub const EBADF: i64 = -9;
pub const EAGAIN: i64 = -11;
pub const ENOMEM: i64 = -12;
pub const EACCES: i64 = -13;
pub const EFAULT: i64 = -14;
pub const EBUSY: i64 = -16;
pub const EEXIST: i64 = -17;
pub const ENODEV: i64 = -19;
pub const EINVAL: i64 = -22;
pub const EROFS: i64 = -30;
pub const EPIPE: i64 = -32;
pub const ELOOP: i64 = -40;
pub const EMSGSIZE: i64 = -90;
pub const ECAPMODE: i64 = -94;
pub const ENETUNREACH: i64 = -101;
pub const ECONNRESET: i64 = -104;
pub const ETIMEDOUT: i64 = -110;
pub const ECONNREFUSED: i64 = -111;
pub const ESTALE: i64 = -116;
pub const ECONFLICT: i64 = -117;
pub const EREVOKED: i64 = -128;

// 打开标志
pub const O_RDONLY: u32 = 0;
pub const O_WRONLY: u32 = 1;
pub const O_RDWR: u32 = 2;
pub const O_CREAT: u32 = 0x40;
pub const O_EXCL: u32 = 0x80;
pub const O_TRUNC: u32 = 0x200;
pub const O_EXEC: u32 = 0x10000;

// EventPoll 控制码与就绪掩码（与 kernel/src/user/epoll.rs 严格对齐）
pub const EPOLL_CTL_ADD: u64 = 1;
pub const EPOLL_CTL_DEL: u64 = 2;
pub const EPOLL_CTL_MOD: u64 = 3;
pub const EPOLLIN: u32 = 0x001;
pub const EPOLLOUT: u32 = 0x004;
pub const EPOLLERR: u32 = 0x008;
pub const EPOLLHUP: u32 = 0x010;

// 映射权限与标志
pub const PROT_READ: u64 = 1 << 0;
pub const PROT_WRITE: u64 = 1 << 1;
pub const PROT_EXEC: u64 = 1 << 2;
pub const MAP_SHARED: u64 = 1;
pub const MAP_PRIVATE: u64 = 2;
pub const MS_ASYNC: u64 = 1;
pub const MS_SYNC: u64 = 4;

// Capsicum 能力权限位
pub const CAP_READ: u32 = 1 << 0;
pub const CAP_WRITE: u32 = 1 << 1;
pub const CAP_EXEC: u32 = 1 << 2;
pub const CAP_STAT: u32 = 1 << 3;
pub const CAP_DERIVE: u32 = 1 << 4;
pub const CAP_REVOKE: u32 = 1 << 5;

/// 与内核 `UserStat` 严格对齐的 24 字节元数据结构体。
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct UserStat {
    pub ino: u64,
    pub size: u64,
    pub mode: u32,
    pub file_type: u32,
}

/// 与内核 `UserSandboxMemStat` 严格对齐的 48 字节沙箱统一内存配额统计。
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct UserSandboxMemStat {
    pub quota_pages: u32,
    pub used_pages: u32,
    pub vm_pages: u32,
    pub wt_mem_pages: u32,
    pub quota_hits: u64,
    pub zero_on_free_pages: u64,
    pub cow_2m_splits: u64,
    pub role: u32,
    pub _pad: u32,
}

/// 与内核 `UserMmAccountingStat` 严格对齐的 128 字节逻辑/物理内存与缓存遥测快照。
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct UserMmAccountingStat {
    pub logical_charged_pages: u64,
    pub logical_vm_pages: u64,
    pub logical_wt_pages: u64,
    pub buddy_used_frames: u64,
    pub buddy_free_frames: u64,
    pub buddy_slab_frames: u64,
    pub slub_active_objs: u64,
    pub elf_cache_entries: u64,
    pub elf_cache_active_mappings: u64,
    pub elf_cache_saved_frames: u64,
    pub elf_cache_hits: u64,
    pub elf_cache_misses: u64,
    pub elf_cache_meta_bytes: u64,
    pub elf_cache_meta_pages: u64,
    pub history_full_scans: u64,
    pub flags: u64,
}

const _: () = assert!(core::mem::size_of::<UserMmAccountingStat>() == 128);

/// 与内核 `UserWtStat` 严格对齐的 64 字节 Checkout 状态摘要。
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct UserWtStat {
    pub wt_id: u64,
    pub fence_epoch: u64,
    pub touched_seq: u64,
    pub cache_fence_masks: u64,
    pub secret_denials: u64,
    pub slot: u32,
    pub generation: u32,
    pub mem_pages: u32,
    pub snap_count: u32,
    pub source_dirty: u32,
    pub _pad: u32,
}

/// 与内核 `UserWtLogEntry` 严格对齐的 64 字节工作空间提交日志摘要。
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct UserWtLogEntry {
    pub commit_id: u64,
    pub parent_id: u64,
    pub tick: u64,
    pub branch_gen: u64,
    pub manifest_hash: [u8; 16],
    pub changed_entries: u32,
    pub entry_count: u32,
    pub blob_pages: u32,
    pub flags: u32,
}

const _: () = assert!(core::mem::size_of::<UserWtLogEntry>() == 64);

/// 与内核 `UserNetInfo` 严格对齐的 48 字节网络接口与统计快照。
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct UserNetInfo {
    pub nic_present: u32,
    pub link_up: u32,
    pub ipv4_be: u32,
    pub netmask_be: u32,
    pub gateway_be: u32,
    pub dns_be: u32,
    pub mac: [u8; 6],
    pub _pad: [u8; 2],
    pub tx_packets: u64,
    pub rx_packets: u64,
}

const _: () = assert!(core::mem::size_of::<UserNetInfo>() == 48);

/// 与内核 `EpollEvent` 严格对齐的 16 字节事件就绪结构。
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct EpollEvent {
    pub events: u32,
    pub _pad: u32,
    pub data: u64,
}

const _: () = assert!(core::mem::size_of::<EpollEvent>() == 16);

/// 与内核 `ExecutionReceipt` 严格对齐的 72 字节不可伪造工具子域执行回执。
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ExecutionReceipt {
    pub domain_id: u64,
    pub branch_id: u64,
    pub exit_code: i64,
    pub flags: u32,
    pub files_created: u32,
    pub files_modified: u32,
    pub files_deleted: u32,
    pub peak_pages: u64,
    pub cpu_cycles: u64,
    pub sec_denies: u32,
    pub orphans_reaped: u32,
    pub branch_gen: u64,
}

const _: () = assert!(core::mem::size_of::<ExecutionReceipt>() == 72);

/// 与内核 `DomainCpuStats` 严格对齐的 56 字节执行域真实 on-CPU 运行与调度统计。
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DomainCpuStats {
    pub version: u32,
    pub reserved: u32,
    pub runtime_cycles: u64,
    pub runnable_wait_cycles: u64,
    pub context_switches: u64,
    pub migrations: u64,
    pub cpu_weight: u32,
    pub pip_boost_events: u32,
    pub active_tasks_peak: u32,
    pub flags: u32,
}

const _: () = assert!(core::mem::size_of::<DomainCpuStats>() == 56);

/// 与内核 `GenWriteReq` 严格对齐的 32 字节 OCC 条件写请求结构。
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct GenWriteReq {
    pub path_ptr: u64,
    pub data_ptr: u64,
    pub data_len: u64,
    pub expected_gen: u64,
}

const _: () = assert!(core::mem::size_of::<GenWriteReq>() == 32);

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub unsafe fn syscall0(nr: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret,
            out("rcx") _,
            out("r11") _,
            options(nostack)
        );
    }
    ret
}

#[cfg(target_arch = "riscv64")]
#[inline(always)]
pub unsafe fn syscall0(nr: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "ecall",
            in("a7") nr,
            out("a0") ret,
            options(nostack)
        );
    }
    ret
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub unsafe fn syscall1(nr: u64, a1: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a1,
            out("rcx") _,
            out("r11") _,
            options(nostack)
        );
    }
    ret
}

#[cfg(target_arch = "riscv64")]
#[inline(always)]
pub unsafe fn syscall1(nr: u64, a1: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "ecall",
            in("a7") nr,
            inlateout("a0") a1 => ret,
            options(nostack)
        );
    }
    ret
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub unsafe fn syscall2(nr: u64, a1: u64, a2: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a1,
            in("rsi") a2,
            out("rcx") _,
            out("r11") _,
            options(nostack)
        );
    }
    ret
}

#[cfg(target_arch = "riscv64")]
#[inline(always)]
pub unsafe fn syscall2(nr: u64, a1: u64, a2: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "ecall",
            in("a7") nr,
            inlateout("a0") a1 => ret,
            in("a1") a2,
            options(nostack)
        );
    }
    ret
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub unsafe fn syscall3(nr: u64, a1: u64, a2: u64, a3: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            out("rcx") _,
            out("r11") _,
            options(nostack)
        );
    }
    ret
}

#[cfg(target_arch = "riscv64")]
#[inline(always)]
pub unsafe fn syscall3(nr: u64, a1: u64, a2: u64, a3: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "ecall",
            in("a7") nr,
            inlateout("a0") a1 => ret,
            in("a1") a2,
            in("a2") a3,
            options(nostack)
        );
    }
    ret
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub unsafe fn syscall4(nr: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            in("r10") a4,
            out("rcx") _,
            out("r11") _,
            options(nostack)
        );
    }
    ret
}

#[cfg(target_arch = "riscv64")]
#[inline(always)]
pub unsafe fn syscall4(nr: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "ecall",
            in("a7") nr,
            inlateout("a0") a1 => ret,
            in("a1") a2,
            in("a2") a3,
            in("a3") a4,
            options(nostack)
        );
    }
    ret
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub unsafe fn syscall5(nr: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            in("r10") a4,
            in("r8") a5,
            out("rcx") _,
            out("r11") _,
            options(nostack)
        );
    }
    ret
}

#[cfg(target_arch = "riscv64")]
#[inline(always)]
pub unsafe fn syscall5(nr: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "ecall",
            in("a7") nr,
            inlateout("a0") a1 => ret,
            in("a1") a2,
            in("a2") a3,
            in("a3") a4,
            in("a4") a5,
            options(nostack)
        );
    }
    ret
}

#[inline]
pub fn sys_read(fd: u64, buf: &mut [u8]) -> i64 {
    unsafe { syscall3(SYS_READ, fd, buf.as_mut_ptr() as u64, buf.len() as u64) }
}

#[inline]
pub fn sys_write(fd: u64, buf: &[u8]) -> i64 {
    unsafe { syscall3(SYS_WRITE, fd, buf.as_ptr() as u64, buf.len() as u64) }
}

/// 校验传递给内核 `copy_user_str` 的字节切片包含尾随 NUL 终止符（防止越界读取邻近内存）。
#[inline]
fn is_nul_terminated(bytes: &[u8]) -> bool {
    bytes.last() == Some(&0)
}

#[inline]
pub fn sys_open(path_nul: &[u8], flags: u32, mode: u16) -> i64 {
    if !is_nul_terminated(path_nul) {
        return EINVAL;
    }
    unsafe { syscall3(SYS_OPEN, path_nul.as_ptr() as u64, flags as u64, mode as u64) }
}

#[inline]
pub fn sys_close(fd: u64) -> i64 {
    unsafe { syscall1(SYS_CLOSE, fd) }
}

#[inline]
pub fn sys_stat(fd: u64, st: &mut UserStat) -> i64 {
    unsafe { syscall2(SYS_STAT, fd, (st as *mut UserStat) as u64) }
}

#[inline]
pub fn sys_mmap_anon(hint: u64, len: u64, prot: u64) -> i64 {
    unsafe { syscall3(SYS_MMAP_ANON, hint, len, prot) }
}

#[inline]
pub fn sys_yield() -> i64 {
    unsafe { syscall0(SYS_YIELD) }
}

#[inline]
pub fn sys_sleep(ticks: u64) -> i64 {
    unsafe { syscall1(SYS_SLEEP, ticks) }
}

#[inline]
pub fn sys_getpid() -> i64 {
    unsafe { syscall0(SYS_GETPID) }
}

#[inline]
pub fn sys_fork() -> i64 {
    unsafe { syscall0(SYS_FORK) }
}

#[inline]
pub fn sys_exit(status: i32) -> ! {
    unsafe {
        let _ = syscall1(SYS_EXIT, status as i64 as u64);
    }
    loop {
        core::hint::spin_loop();
    }
}

#[inline]
pub fn sys_waitpid(pid: i64, status: &mut i32) -> i64 {
    unsafe { syscall2(SYS_WAITPID, pid as u64, (status as *mut i32) as u64) }
}

#[inline]
pub fn sys_cap_derive(fd: u64, mask: u32) -> i64 {
    unsafe { syscall2(SYS_CAP_DERIVE, fd, mask as u64) }
}

#[inline]
pub fn sys_cap_revoke(fd: u64) -> i64 {
    unsafe { syscall1(SYS_CAP_REVOKE, fd) }
}

#[inline]
pub fn sys_cap_rights(fd: u64) -> i64 {
    unsafe { syscall1(SYS_CAP_RIGHTS, fd) }
}

#[inline]
pub fn sys_cap_enter() -> i64 {
    unsafe { syscall0(SYS_CAP_ENTER) }
}

/// 从内核密码学 CSPRNG 获取随机字节（支持在 Capsicum `cap_mode` 内调用，`flags` 必须为 0，单次上限 4096 字节）。
#[inline]
pub fn sys_getrandom(buf: &mut [u8], flags: u64) -> i64 {
    unsafe { syscall3(SYS_GETRANDOM, buf.as_mut_ptr() as u64, buf.len() as u64, flags) }
}

/// 删除路径文件；当 `expected_ino != 0` 时内核在单文件系统锁内校验 inode 绑定后再删除。
#[inline]
pub fn sys_unlink(path_nul: &[u8], expected_ino: u64) -> i64 {
    if !is_nul_terminated(path_nul) {
        return EINVAL;
    }
    unsafe { syscall2(SYS_UNLINK, path_nul.as_ptr() as u64, expected_ino) }
}

#[inline]
pub fn sys_sandbox_set_role(role: u64) -> i64 {
    unsafe { syscall3(SYS_SANDBOX_CTL, SANDBOX_OP_SET_ROLE, role, 0) }
}

#[inline]
pub fn sys_sandbox_get_role() -> i64 {
    unsafe { syscall3(SYS_SANDBOX_CTL, SANDBOX_OP_GET_ROLE, 0, 0) }
}

#[inline]
pub fn sys_sandbox_set_mem_quota(max_pages: u32) -> i64 {
    unsafe { syscall3(SYS_SANDBOX_CTL, SANDBOX_OP_SET_MEM_QUOTA, max_pages as u64, 0) }
}

#[inline]
pub fn sys_sandbox_get_mem_stat(st: &mut UserSandboxMemStat) -> i64 {
    unsafe {
        syscall3(
            SYS_SANDBOX_CTL,
            SANDBOX_OP_GET_MEM_STAT,
            (st as *mut UserSandboxMemStat) as u64,
            0,
        )
    }
}

#[inline]
pub fn sys_sandbox_map_template_2m(as_huge_2m: bool) -> i64 {
    unsafe {
        syscall3(
            SYS_SANDBOX_CTL,
            SANDBOX_OP_MAP_TEMPLATE_2M,
            u64::from(as_huge_2m),
            0,
        )
    }
}

#[inline]
pub fn sys_sandbox_enable_zero_on_free() -> i64 {
    unsafe { syscall3(SYS_SANDBOX_CTL, SANDBOX_OP_ENABLE_ZERO_ON_FREE, 0, 0) }
}

#[inline]
pub fn sys_sandbox_bind_wt(wt_id: u64) -> i64 {
    unsafe { syscall3(SYS_SANDBOX_CTL, SANDBOX_OP_BIND_WT, wt_id, 0) }
}

#[inline]
pub fn sys_sandbox_allow_net_endpoint(ipv4_be: u32, port: u16) -> i64 {
    unsafe {
        syscall3(
            SYS_SANDBOX_CTL,
            SANDBOX_OP_ALLOW_NET_ENDPOINT,
            ipv4_be as u64,
            port as u64,
        )
    }
}

#[inline]
pub fn sys_sandbox_get_prompt(buf: &mut [u8]) -> i64 {
    unsafe {
        syscall3(
            SYS_SANDBOX_CTL,
            SANDBOX_OP_GET_PROMPT,
            buf.as_mut_ptr() as u64,
            buf.len() as u64,
        )
    }
}

#[inline]
pub fn sys_wt_create(name_nul: &[u8], base_path_nul: &[u8]) -> i64 {
    if !is_nul_terminated(name_nul) || !is_nul_terminated(base_path_nul) {
        return EINVAL;
    }
    unsafe {
        syscall3(
            SYS_WT_CREATE,
            name_nul.as_ptr() as u64,
            base_path_nul.as_ptr() as u64,
            0,
        )
    }
}

#[inline]
pub fn sys_wt_open(wt_id: u64, rel_nul: &[u8], flags: u32, mode: u16) -> i64 {
    if !is_nul_terminated(rel_nul) {
        return EINVAL;
    }
    unsafe {
        syscall5(
            SYS_WT_CTL,
            wt_id,
            WT_OP_OPEN,
            rel_nul.as_ptr() as u64,
            flags as u64,
            mode as u64,
        )
    }
}

#[inline]
pub fn sys_wt_snap(wt_id: u64) -> i64 {
    unsafe { syscall5(SYS_WT_CTL, wt_id, WT_OP_SNAP, 0, 0, 0) }
}

#[inline]
pub fn sys_wt_commit(wt_id: u64, flags: u64, out_entry: Option<&mut UserWtLogEntry>) -> i64 {
    let out_ptr = out_entry.map_or(0u64, |e| (e as *mut UserWtLogEntry) as u64);
    unsafe { syscall5(SYS_WT_CTL, wt_id, WT_OP_COMMIT, flags, out_ptr, 0) }
}

#[inline]
pub fn sys_wt_fork(wt_id: u64, new_name_nul: &[u8]) -> i64 {
    sys_wt_fork_at(wt_id, new_name_nul, 0)
}

#[inline]
pub fn sys_wt_fork_at(wt_id: u64, new_name_nul: &[u8], from_commit_id: u64) -> i64 {
    if !is_nul_terminated(new_name_nul) {
        return EINVAL;
    }
    unsafe {
        syscall5(
            SYS_WT_CTL,
            wt_id,
            WT_OP_FORK,
            new_name_nul.as_ptr() as u64,
            from_commit_id,
            0,
        )
    }
}

#[inline]
pub fn sys_wt_rewind(wt_id: u64, target_commit_id: u64) -> i64 {
    unsafe { syscall5(SYS_WT_CTL, wt_id, WT_OP_REWIND, target_commit_id, 0, 0) }
}

#[inline]
pub fn sys_wt_log(wt_id: u64, out_entries: &mut [UserWtLogEntry]) -> i64 {
    unsafe {
        syscall5(
            SYS_WT_CTL,
            wt_id,
            WT_OP_LOG,
            out_entries.as_mut_ptr() as u64,
            out_entries.len() as u64,
            0,
        )
    }
}

#[inline]
pub fn sys_wt_log_raw(wt_id: u64, entries_out_ptr: u64, max_entries: u64) -> i64 {
    unsafe { syscall5(SYS_WT_CTL, wt_id, WT_OP_LOG, entries_out_ptr, max_entries, 0) }
}

#[inline]
pub fn sys_wt_diff(wt_id: u64, out_buf: &mut [u8]) -> i64 {
    unsafe {
        syscall5(
            SYS_WT_CTL,
            wt_id,
            WT_OP_DIFF,
            out_buf.as_mut_ptr() as u64,
            out_buf.len() as u64,
            0,
        )
    }
}

#[inline]
pub fn sys_wt_apply(wt_id: u64) -> i64 {
    unsafe { syscall5(SYS_WT_CTL, wt_id, WT_OP_APPLY, 0, 0, 0) }
}

#[inline]
pub fn sys_wt_discard(wt_id: u64, flags: u64, expected_touched: u64) -> i64 {
    unsafe { syscall5(SYS_WT_CTL, wt_id, WT_OP_DISCARD, flags, expected_touched, 0) }
}

#[inline]
pub fn sys_wt_stat(wt_id: u64, st: &mut UserWtStat) -> i64 {
    unsafe {
        syscall5(
            SYS_WT_CTL,
            wt_id,
            WT_OP_STAT,
            (st as *mut UserWtStat) as u64,
            0,
            0,
        )
    }
}

#[inline]
pub fn sys_wt_fence_bump(wt_id: u64, abs_path_nul: &[u8]) -> i64 {
    if !is_nul_terminated(abs_path_nul) {
        return EINVAL;
    }
    unsafe {
        syscall5(
            SYS_WT_CTL,
            wt_id,
            WT_OP_FENCE_BUMP,
            abs_path_nul.as_ptr() as u64,
            0,
            0,
        )
    }
}

#[inline]
pub fn sys_wt_rename(wt_id: u64, old_rel_nul: &[u8], new_rel_nul: &[u8]) -> i64 {
    if !is_nul_terminated(old_rel_nul) || !is_nul_terminated(new_rel_nul) {
        return EINVAL;
    }
    unsafe {
        syscall5(
            SYS_WT_CTL,
            wt_id,
            WT_OP_RENAME,
            old_rel_nul.as_ptr() as u64,
            new_rel_nul.as_ptr() as u64,
            0,
        )
    }
}

#[inline]
pub fn sys_wt_unlink(wt_id: u64, rel_nul: &[u8]) -> i64 {
    if !is_nul_terminated(rel_nul) {
        return EINVAL;
    }
    unsafe {
        syscall5(
            SYS_WT_CTL,
            wt_id,
            WT_OP_UNLINK,
            rel_nul.as_ptr() as u64,
            0,
            0,
        )
    }
}

#[inline]
pub fn sys_wt_gc_drain() -> i64 {
    unsafe { syscall5(SYS_WT_CTL, 0, WT_OP_GC_DRAIN, 0, 0, 0) }
}

#[inline]
pub fn sys_wt_list(wt_id: u64, rel_dir_nul: &[u8], out_buf: &mut [u8]) -> i64 {
    if !is_nul_terminated(rel_dir_nul) {
        return EINVAL;
    }
    unsafe {
        syscall5(
            SYS_WT_CTL,
            wt_id,
            WT_OP_LIST,
            rel_dir_nul.as_ptr() as u64,
            out_buf.as_mut_ptr() as u64,
            out_buf.len() as u64,
        )
    }
}

#[inline]
pub fn sys_net_connect(ipv4_be: u32, port: u16, timeout_ms: u64) -> i64 {
    unsafe { syscall3(SYS_NET_CONNECT, ipv4_be as u64, port as u64, timeout_ms) }
}

#[inline]
pub fn sys_net_resolve(hostname_nul: &[u8], out_ipv4_be: &mut u32, timeout_ms: u64) -> i64 {
    if !is_nul_terminated(hostname_nul) {
        return EINVAL;
    }
    unsafe {
        syscall3(
            SYS_NET_RESOLVE,
            hostname_nul.as_ptr() as u64,
            (out_ipv4_be as *mut u32) as u64,
            timeout_ms,
        )
    }
}

#[inline]
pub fn sys_net_info(out_info: &mut UserNetInfo) -> i64 {
    unsafe { syscall1(SYS_NET_INFO, (out_info as *mut UserNetInfo) as u64) }
}

#[inline]
pub fn sys_pipe(fds_out: &mut [u64; 2]) -> i64 {
    unsafe { syscall1(SYS_PIPE, fds_out.as_mut_ptr() as u64) }
}

#[inline]
pub fn sys_dup2(old_fd: u64, new_fd: u64) -> i64 {
    unsafe { syscall2(SYS_DUP2, old_fd, new_fd) }
}

#[inline]
pub fn sys_execve(
    path_nul: &[u8],
    argv: *const *const u8,
    envp: *const *const u8,
) -> i64 {
    if !is_nul_terminated(path_nul) {
        return EINVAL;
    }
    unsafe { syscall3(SYS_EXECVE, path_nul.as_ptr() as u64, argv as u64, envp as u64) }
}

#[inline]
pub fn sys_fexecve(
    elf_fd: u64,
    argv: *const *const u8,
    envp: *const *const u8,
) -> i64 {
    unsafe { syscall3(SYS_FEXECVE, elf_fd, argv as u64, envp as u64) }
}

pub const IPC_PAIR_NONBLOCK_A: u64 = 1 << 0;
pub const IPC_PAIR_NONBLOCK_B: u64 = 1 << 1;

#[inline]
pub fn sys_ipc_pair(fds_out: &mut [u64; 2]) -> i64 {
    unsafe { syscall1(SYS_IPC_PAIR, fds_out.as_mut_ptr() as u64) }
}

#[inline]
pub fn sys_ipc_pair_ex(fds_out: &mut [u64; 2], flags: u64) -> i64 {
    unsafe { syscall2(SYS_IPC_PAIR_EX, fds_out.as_mut_ptr() as u64, flags) }
}

#[inline]
pub fn sys_ipc_send(ch_fd: u64, buf: &[u8], send_fd_opt: i64, rights_mask: u32) -> i64 {
    unsafe {
        syscall5(
            SYS_IPC_SEND,
            ch_fd,
            buf.as_ptr() as u64,
            buf.len() as u64,
            send_fd_opt as u64,
            rights_mask as u64,
        )
    }
}

#[inline]
pub fn sys_ipc_recv(
    ch_fd: u64,
    buf: &mut [u8],
    recv_fd_out: Option<&mut i64>,
    timeout_ms: u64,
) -> i64 {
    let out_ptr = match recv_fd_out {
        Some(r) => (r as *mut i64) as u64,
        None => 0u64,
    };
    unsafe {
        syscall5(
            SYS_IPC_RECV,
            ch_fd,
            buf.as_mut_ptr() as u64,
            buf.len() as u64,
            out_ptr,
            timeout_ms,
        )
    }
}

#[inline]
pub fn sys_epoll_create(flags: u64) -> i64 {
    unsafe { syscall1(SYS_EPOLL_CREATE, flags) }
}

#[inline]
pub fn sys_epoll_ctl(
    epfd: u64,
    op: u64,
    target_fd: u64,
    events_mask: u32,
    user_data: u64,
) -> i64 {
    unsafe {
        syscall5(
            SYS_EPOLL_CTL,
            epfd,
            op,
            target_fd,
            events_mask as u64,
            user_data,
        )
    }
}

#[inline]
pub fn sys_epoll_wait(epfd: u64, events_out: &mut [EpollEvent], timeout_ms: u64) -> i64 {
    unsafe {
        syscall4(
            SYS_EPOLL_WAIT,
            epfd,
            events_out.as_mut_ptr() as u64,
            events_out.len() as u64,
            timeout_ms,
        )
    }
}

#[inline]
pub fn sys_mmap_file(fd: u64, offset: u64, len: u64, prot: u64, flags: u64) -> i64 {
    unsafe { syscall5(SYS_MMAP_FILE, fd, offset, len, prot, flags) }
}

#[inline]
pub fn sys_munmap(addr: u64, len: u64) -> i64 {
    unsafe { syscall2(SYS_MUNMAP, addr, len) }
}

#[inline]
pub fn sys_msync(addr: u64, len: u64, flags: u64) -> i64 {
    unsafe { syscall3(SYS_MSYNC, addr, len, flags) }
}

/// 前台交互 TTY 归属控制（`mode=1` 获取前台、`mode=0` 释放前台、`mode=2` 查询当前前台 PID）。
#[inline]
pub fn sys_sandbox_tty_fg(mode: u64) -> i64 {
    unsafe { syscall3(SYS_SANDBOX_CTL, SANDBOX_OP_TTY_FG, mode, 0) }
}

/// 性能 A/B 开关与计数器查询（`target=0`: ELF 缓存，`target=1`: 历史页数缓存，`target=2`: 系统调用计数）。
#[inline]
pub fn sys_sandbox_perf_ctl(target: u64, action: u64) -> i64 {
    unsafe { syscall3(SYS_SANDBOX_CTL, SANDBOX_OP_PERF_CTL, target, action) }
}

/// 采集逻辑/物理内存分账、Buddy/SLUB 与 ELF 缓存实时快照（128 字节）。
#[inline]
pub fn sys_sandbox_get_mm_acct(out: &mut UserMmAccountingStat) -> i64 {
    unsafe {
        syscall3(
            SYS_SANDBOX_CTL,
            SANDBOX_OP_GET_MM_ACCT,
            (out as *mut UserMmAccountingStat) as u64,
            0,
        )
    }
}

#[inline]
pub fn sys_domain_create(branch_id: u64, tool_quota_pages: u32, flags: u64) -> i64 {
    unsafe {
        syscall5(
            SYS_AGENT_DOMAIN,
            DOMAIN_OP_CREATE,
            branch_id,
            tool_quota_pages as u64,
            flags,
            0,
        )
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct UserClockInfo {
    pub clock_khz: u64,
    pub mono_ticks: u64,
    pub pit_hz: u32,
    pub calibrated: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DomainQuotaSnapshot {
    pub version: u32,
    pub oom_scope: u32,
    pub tool_limit_pages: u32,
    pub tool_used_pages: u32,
    pub tool_peak_pages: u32,
    pub session_limit_pages: u32,
    pub session_used_pages: u32,
    pub session_peak_pages: u32,
    pub tool_quota_hits: u64,
    pub session_quota_hits_total: u64,
    pub session_quota_hits_delta: u64,
    pub reserved: u64,
}

#[inline]
pub fn sys_mkdir(path_nul: &[u8], mode: u16) -> i64 {
    if !is_nul_terminated(path_nul) {
        return EINVAL;
    }
    unsafe { syscall2(SYS_MKDIR, path_nul.as_ptr() as u64, mode as u64) }
}

#[inline]
pub fn sys_rmdir(path_nul: &[u8]) -> i64 {
    if !is_nul_terminated(path_nul) {
        return EINVAL;
    }
    unsafe { syscall1(SYS_RMDIR, path_nul.as_ptr() as u64) }
}

#[inline]
pub fn sys_waitpid_nohang(pid: i64, status: &mut i32) -> i64 {
    unsafe {
        syscall3(
            SYS_SANDBOX_CTL,
            SANDBOX_OP_WAITPID_NOHANG,
            pid as u64,
            (status as *mut i32) as u64,
        )
    }
}

#[inline]
pub fn sys_sandbox_open_broker_com2() -> i64 {
    unsafe { syscall3(SYS_SANDBOX_CTL, SANDBOX_OP_OPEN_BROKER_COM2, 0, 0) }
}

#[inline]
pub fn sys_sandbox_get_clock_info(info: &mut UserClockInfo) -> i64 {
    unsafe {
        syscall3(
            SYS_SANDBOX_CTL,
            SANDBOX_OP_GET_CLOCK_INFO,
            (info as *mut UserClockInfo) as u64,
            0,
        )
    }
}

#[inline]
pub fn sys_domain_create_ex(
    branch_id: u64,
    tool_quota_pages: u32,
    flags: u64,
    session_quota_pages: u32,
) -> i64 {
    unsafe {
        syscall5(
            SYS_AGENT_DOMAIN,
            DOMAIN_OP_CREATE,
            branch_id,
            tool_quota_pages as u64,
            flags,
            session_quota_pages as u64,
        )
    }
}

#[inline]
pub fn sys_domain_enter_session(domain_id: u64, inputs_root_nul: &[u8]) -> i64 {
    if !is_nul_terminated(inputs_root_nul) {
        return EINVAL;
    }
    unsafe {
        syscall5(
            SYS_AGENT_DOMAIN,
            DOMAIN_OP_ENTER,
            domain_id,
            inputs_root_nul.as_ptr() as u64,
            0,
            0,
        )
    }
}

#[inline]
pub fn sys_domain_quota_snapshot(domain_id: u64, snap: &mut DomainQuotaSnapshot) -> i64 {
    unsafe {
        syscall5(
            SYS_AGENT_DOMAIN,
            DOMAIN_OP_QUOTA_SNAPSHOT,
            domain_id,
            (snap as *mut DomainQuotaSnapshot) as u64,
            0,
            0,
        )
    }
}

#[inline]
pub fn sys_domain_enter(domain_id: u64) -> i64 {
    unsafe { syscall5(SYS_AGENT_DOMAIN, DOMAIN_OP_ENTER, domain_id, 0, 0, 0) }
}

#[inline]
pub fn sys_domain_close(domain_id: u64, flags: u64, receipt: Option<&mut ExecutionReceipt>) -> i64 {
    let ptr = match receipt {
        Some(r) => (r as *mut ExecutionReceipt) as u64,
        None => 0u64,
    };
    unsafe { syscall5(SYS_AGENT_DOMAIN, DOMAIN_OP_CLOSE, domain_id, flags, ptr, 0) }
}

#[inline]
pub fn sys_domain_receipt(domain_id: u64, receipt: &mut ExecutionReceipt) -> i64 {
    unsafe {
        syscall5(
            SYS_AGENT_DOMAIN,
            DOMAIN_OP_RECEIPT,
            domain_id,
            (receipt as *mut ExecutionReceipt) as u64,
            0,
            0,
        )
    }
}

#[inline]
pub fn sys_domain_destroy(domain_id: u64) -> i64 {
    unsafe { syscall5(SYS_AGENT_DOMAIN, DOMAIN_OP_DESTROY, domain_id, 0, 0, 0) }
}

#[inline]
pub fn sys_domain_stats_v1(domain_id: u64, stats: &mut DomainCpuStats) -> i64 {
    unsafe {
        syscall5(
            SYS_AGENT_DOMAIN,
            DOMAIN_OP_STATS_V1,
            domain_id,
            (stats as *mut DomainCpuStats) as u64,
            0,
            0,
        )
    }
}

#[inline]
pub fn sys_domain_set_cpu_weight(domain_id: u64, weight: u32) -> i64 {
    unsafe {
        syscall5(
            SYS_AGENT_DOMAIN,
            DOMAIN_OP_SET_CPU_WEIGHT,
            domain_id,
            weight as u64,
            0,
            0,
        )
    }
}

#[inline]
pub fn sys_domain_sched_ctl(subcmd: u64, val: u64) -> i64 {
    unsafe { syscall5(SYS_AGENT_DOMAIN, DOMAIN_OP_SCHED_CTL, subcmd, val, 0, 0) }
}

#[inline]
pub fn sys_branch_group_create() -> i64 {
    unsafe { syscall5(SYS_AGENT_DOMAIN, DOMAIN_OP_BRANCH_GROUP_CREATE, 0, 0, 0, 0) }
}

#[inline]
pub fn sys_branch_join_group(wt_id: u64, group_id: u64) -> i64 {
    unsafe {
        syscall5(
            SYS_AGENT_DOMAIN,
            DOMAIN_OP_BRANCH_JOIN_GROUP,
            wt_id,
            group_id,
            0,
            0,
        )
    }
}

#[inline]
pub fn sys_occ_get_gen(wt_id: u64, path_nul: &[u8]) -> i64 {
    if !path_nul.is_empty() && !is_nul_terminated(path_nul) {
        return EINVAL;
    }
    let ptr = if path_nul.is_empty() {
        0u64
    } else {
        path_nul.as_ptr() as u64
    };
    unsafe { syscall5(SYS_AGENT_DOMAIN, DOMAIN_OP_GET_GEN, wt_id, ptr, 0, 0) }
}

#[inline]
pub fn sys_occ_write_if_gen(
    wt_id: u64,
    path_nul: &[u8],
    data: &[u8],
    expected_gen: u64,
) -> i64 {
    if !is_nul_terminated(path_nul) {
        return EINVAL;
    }
    let req = GenWriteReq {
        path_ptr: path_nul.as_ptr() as u64,
        data_ptr: data.as_ptr() as u64,
        data_len: data.len() as u64,
        expected_gen,
    };
    unsafe {
        syscall5(
            SYS_AGENT_DOMAIN,
            DOMAIN_OP_WRITE_IF_GEN,
            wt_id,
            (&req as *const GenWriteReq) as u64,
            0,
            0,
        )
    }
}

#[inline]
pub fn sys_occ_apply_if_gen(wt_id: u64, expected_gen: u64) -> i64 {
    unsafe {
        syscall5(
            SYS_AGENT_DOMAIN,
            DOMAIN_OP_APPLY_IF_GEN,
            wt_id,
            expected_gen,
            0,
            0,
        )
    }
}

/// 从以 NUL 结尾的 System V AMD64 `argv` / `envp` C 字符串指针读取字节切片（有界扫描上限 256B）。
///
/// # Safety
/// 调用方必须保证 `ptr` 来自内核构造的合法 `argv`/`envp` 栈区。
pub unsafe fn cstr_bytes<'a>(ptr: *const u8) -> &'a [u8] {
    if ptr.is_null() {
        return b"";
    }
    let mut len = 0usize;
    while len < 256 {
        let b = unsafe { *ptr.add(len) };
        if b == 0 {
            break;
        }
        len += 1;
    }
    unsafe { core::slice::from_raw_parts(ptr, len) }
}

/// 读取 System V AMD64 `argv[idx]` 字节切片（越界或空指针返回 `None`）。
///
/// # Safety
/// `argc` 与 `argv` 必须来自 `_start(argc, argv, envp)`。
pub unsafe fn get_arg<'a>(argc: usize, argv: *const *const u8, idx: usize) -> Option<&'a [u8]> {
    if argv.is_null() || idx >= argc {
        return None;
    }
    let p = unsafe { *argv.add(idx) };
    if p.is_null() {
        return None;
    }
    Some(unsafe { cstr_bytes(p) })
}

/// 在 System V AMD64 `envp` 数组中查找指定 `key`（如 `b"VEXEL_ROLE"`）对应的值切片。
///
/// # Safety
/// `envp` 必须来自 `_start(argc, argv, envp)` 且以空指针结尾。
pub unsafe fn get_env<'a>(envp: *const *const u8, key: &[u8]) -> Option<&'a [u8]> {
    if envp.is_null() {
        return None;
    }
    for i in 0..32usize {
        let p = unsafe { *envp.add(i) };
        if p.is_null() {
            break;
        }
        let entry = unsafe { cstr_bytes(p) };
        if entry.len() > key.len()
            && &entry[..key.len()] == key
            && entry[key.len()] == b'='
        {
            return Some(&entry[key.len() + 1..]);
        }
    }
    None
}

/// 在 Ring 3 读取串行化硬件时间戳起始边界（x86_64 `rdtsc` / RV64 `rdcycle`，无 `nomem`，零 FP/SIMD）。
#[inline(always)]
pub fn rdtsc_start() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        let low: u32;
        let high: u32;
        unsafe {
            asm!(
                "lfence",
                "rdtsc",
                "lfence",
                out("eax") low,
                out("edx") high,
                options(nostack, preserves_flags)
            );
        }
        ((high as u64) << 32) | (low as u64)
    }
    #[cfg(target_arch = "riscv64")]
    {
        let val: u64;
        unsafe {
            asm!(
                "fence rw, rw",
                "rdcycle {}",
                "fence rw, rw",
                out(reg) val,
                options(nostack)
            );
        }
        val
    }
}

/// 在 Ring 3 读取串行化硬件时间戳结束边界（x86_64 `rdtsc` / RV64 `rdcycle`，无 `nomem`，零 FP/SIMD）。
#[inline(always)]
pub fn rdtsc_end() -> u64 {
    rdtsc_start()
}

/// 在 Ring 3 读取串行化硬件时间戳计数器（兼容入口，等价于 [`rdtsc_start`]）。
#[inline(always)]
#[allow(dead_code)]
pub fn rdtsc_ordered() -> u64 {
    rdtsc_start()
}

/// 在 Ring 3 读取跨核同步单调硬件时钟（x86_64 为 invariant `rdtsc`，RV64 为全核统一 `rdtime`），
/// 供多核并发区间重叠判定使用，避免 RV64 每核非同步 `rdcycle` 偏移。
#[inline(always)]
pub fn read_sync_time() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        rdtsc_start()
    }
    #[cfg(target_arch = "riscv64")]
    {
        let val: u64;
        unsafe {
            asm!(
                "fence rw, rw",
                "rdtime {}",
                "fence rw, rw",
                out(reg) val,
                options(nostack)
            );
        }
        val
    }
}

/// 向标准输出 (`fd 1`) 打印字符串。
pub fn print(s: &str) {
    let _ = sys_write(1, s.as_bytes());
}

/// 向标准输出打印无符号十进制整数。
pub fn print_u64(mut v: u64) {
    let mut buf = [0u8; 20];
    let mut idx = buf.len();
    if v == 0 {
        print("0");
        return;
    }
    while v > 0 {
        idx -= 1;
        buf[idx] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    let _ = sys_write(1, &buf[idx..]);
}

/// 向标准输出打印有符号十进制整数。
pub fn print_i64(v: i64) {
    if v < 0 {
        print("-");
        print_u64(v.unsigned_abs());
    } else {
        print_u64(v as u64);
    }
}

/// 向标准输出打印 16 位十六进制数（`0x...`）。
pub fn print_hex64(v: u64) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 18];
    buf[0] = b'0';
    buf[1] = b'x';
    for i in 0..16 {
        let shift = (15 - i) * 4;
        buf[2 + i] = HEX[((v >> shift) & 0xF) as usize];
    }
    let _ = sys_write(1, &buf);
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    print("[user] PANIC!\n");
    sys_exit(127);
}
