//! Ring 3 系统调用分发器（38 个精炼操作系统原理系统调用：POSIX 基础 + Capsicum 能力 + CoW `fork()`/`execve()` + 管道/IPC/EventPoll + 密码学随机源 + 文件 `mmap` + AI-Native Checkout/沙箱/执行域契约 + `CAP_NET` 隔离网络）。
//!
//! 系统调用号约定（x86_64 Linux 风格寄存器 ABI：`rax=nr, rdi=a1, rsi=a2, rdx=a3, r10=a4, r8=a5, r9=a6`）：
//! - `0`   `SYS_READ(fd, buf, len)`
//! - `1`   `SYS_WRITE(fd, buf, len)`
//! - `2`   `SYS_OPEN(path_ptr, flags, mode)`
//! - `3`   `SYS_CLOSE(fd)`
//! - `4`   `SYS_STAT(fd, stat_buf_ptr)`
//! - `9`   `SYS_MMAP_ANON(hint, len, prot)`
//! - `11`  `SYS_MUNMAP(addr, len)`
//! - `22`  `SYS_PIPE(fds_out_ptr)`
//! - `24`  `SYS_YIELD()`
//! - `26`  `SYS_MSYNC(addr, len, flags)`
//! - `33`  `SYS_DUP2(old_fd, new_fd)`
//! - `35`  `SYS_SLEEP(ticks)`
//! - `39`  `SYS_GETPID()`
//! - `57`  `SYS_FORK()`
//! - `59`  `SYS_EXECVE(path_ptr, argv_ptr, envp_ptr)`
//! - `60`  `SYS_EXIT(status)`
//! - `61`  `SYS_WAITPID(pid, status_ptr)`
//! - `87`  `SYS_UNLINK(path_ptr, expected_ino)`（支持可选 inode-bound 清理；能力模式下被 `ECAPMODE` 拒绝）
//! - `200` `SYS_CAP_DERIVE(fd, rights_mask)`
//! - `201` `SYS_CAP_REVOKE(fd)`
//! - `202` `SYS_CAP_RIGHTS(fd)`
//! - `203` `SYS_CAP_ENTER()`（不可逆进入 Capsicum 能力模式，禁止全局路径访问）
//! - `204` `SYS_SANDBOX_CTL(op, arg1, arg2)`（三级 Agent QoS 降权、硬内存配额、2M 共享模板、Zero-on-Free、绑定 Checkout、网络白名单端点、读取任务 Prompt、前台交互 TTY 绑定）
//! - `205` `SYS_FEXECVE(fd, argv_ptr, envp_ptr)`（能力安全 FD 执行，支持 `cap_mode`）
//! - `206` `SYS_MMAP_FILE(fd, offset, len, prot, flags)`（受 Capsicum 与 W^X 约束的文件映射，同帧融合 PageCache）
//! - `210` `SYS_WT_CREATE(name_ptr, base_path_ptr, flags)`（创建内核原生 AI-Native Checkout，返回 `wt_id`）
//! - `211` `SYS_WT_CTL(wt_id, op, arg1, arg2, arg3)`（单入口复用 `OPEN`/`COMMIT(SNAP)`/`FORK`/`DIFF`/`APPLY`/`DISCARD`/`STAT`/`FENCE_BUMP`/`RENAME`/`UNLINK`/`GC_DRAIN`/`LIST`/`REWIND`/`LOG`）
//! - `212` `SYS_AGENT_DOMAIN(op, arg1, arg2, arg3, arg4)`（四大执行隔离契约：子域生命周期、两级层级配额、原子进程树收割、`ExecutionReceipt` 回执、`First-Commit-Wins` 兄弟组与 OCC 代数护栏）
//! - `220` `SYS_NET_CONNECT(ipv4_be, port, timeout_ms)`（受 Capsicum 白名单约束的原生 TCP 外连，返回能力 FD）
//! - `221` `SYS_NET_RESOLVE(hostname_ptr, out_ipv4_ptr, timeout_ms)`（DNS A 记录解析；`cap_mode` 下无条件 `ECAPMODE` + `NET_DENY` 防外泄）
//! - `222` `SYS_NET_INFO(out_info_ptr)`（查询 48 字节 `UserNetInfo` 网卡/IP/统计快照）
//! - `223` `SYS_GETRANDOM(buf_ptr, buf_len, flags)`（内核 ChaCha20 CSPRNG 随机字节接口）
//! - `230` `SYS_IPC_PAIR(fds_out_ptr)`（创建双向能力传递 IPC 信道对）
//! - `231` `SYS_IPC_SEND(fd, buf_ptr, len, cap_fd, flags)`（带 Capsicum 能力传递的 IPC 发送）
//! - `232` `SYS_IPC_RECV(fd, buf_ptr, len, cap_fd_out_ptr, flags)`（带 Capsicum 能力接收的 IPC 接收）
//! - `233` `SYS_EPOLL_CREATE(flags)`（创建 `EventPoll` 多路复用 FD）
//! - `234` `SYS_EPOLL_CTL(epfd, op, target_fd, events, user_data)`（管理 `EventPoll` 监听集合）
//! - `235` `SYS_EPOLL_WAIT(epfd, events_out_ptr, max_events, timeout_ticks)`（等待就绪事件）

mod agent;
mod domain;
mod fs;
mod linux;
mod mm;
mod net;
mod proc_ipc;

#[cfg(feature = "qemu-test")]
pub use agent::{test_sandbox_allow_net, test_sandbox_bind_wt, test_sandbox_tty_fg, test_wt_ctl};
#[cfg(feature = "qemu-test")]
pub use domain::test_agent_domain;
#[cfg(feature = "qemu-test")]
pub use fs::{test_sys_close, test_sys_open, test_sys_read, test_sys_write};
#[cfg(all(feature = "qemu-test", target_arch = "x86_64"))]
pub use linux::test_linux_readlink_capmode;
#[cfg(feature = "qemu-test")]
pub use mm::{test_sys_mmap_file, test_sys_munmap};
#[cfg(feature = "qemu-test")]
pub use net::test_tcp_read_write_in_domain;
#[cfg(feature = "qemu-test")]
pub use proc_ipc::{
    test_epoll_ctl_in_domain, test_sys_cap_derive, test_sys_cap_enter, test_sys_cap_revoke,
};

use core::sync::atomic::{AtomicU64, Ordering};

use crate::agent::checkout::CheckoutError;
use crate::arch::syscall::SyscallFrame;
use crate::fs::vfs::VfsError;
use crate::net::NetError;
use crate::sched;
use crate::user::cap::{self, AuditEventKind, CapError, CapRights, FdTarget};
use crate::user::{self, UserProcess};

// 系统调用号常量（共 38 个：M3b/M7/M8a 23 个 + M12 10 个 + M13b 1 个 + M14 3 个 + Stage2A 1 个）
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
pub const SYS_MKDIR: u64 = 83;
pub const SYS_RMDIR: u64 = 84;
pub const SYS_UNLINK: u64 = 87;
pub const SYS_CAP_DERIVE: u64 = 200;
pub const SYS_CAP_REVOKE: u64 = 201;
pub const SYS_CAP_RIGHTS: u64 = 202;
pub const SYS_CAP_ENTER: u64 = 203;
pub const SYS_SANDBOX_CTL: u64 = 204;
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

// `SYS_WT_CTL` 子操作码
pub const WT_OP_OPEN: u64 = 1;
#[allow(dead_code)]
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

/// `WT_OP_COMMIT` 标志位：历史达上限时自动裁剪最早非根提交。
pub const WT_COMMIT_TRIM_OLDEST: u64 = 1 << 0;

// 统一负值错误码（与 user/src/lib.rs 逐字节严格对齐）
pub const EPERM: i64 = -1;
pub const ENOENT: i64 = -2;
pub const EINTR: i64 = -4;
pub const EIO: i64 = -5;
pub const E2BIG: i64 = -7;
pub const EBADF: i64 = -9;
pub const ECHILD: i64 = -10;
pub const EAGAIN: i64 = -11;
pub const ENOMEM: i64 = -12;
pub const EACCES: i64 = -13;
pub const EFAULT: i64 = -14;
pub const EBUSY: i64 = -16;
pub const EEXIST: i64 = -17;
pub const ENODEV: i64 = -19;
pub const ENOTDIR: i64 = -20;
pub const EISDIR: i64 = -21;
pub const EINVAL: i64 = -22;
pub const EMFILE: i64 = -24;
pub const ENOSPC: i64 = -28;
pub const EROFS: i64 = -30;
pub const EPIPE: i64 = -32;
pub const ENOSYS: i64 = -38;
#[allow(dead_code)]
pub const ELOOP: i64 = -40;
pub const EMSGSIZE: i64 = -90;
/// FreeBSD Capsicum 能力模式拒绝错误码（禁止全局路径与未授权出境网络访问）。
pub const ECAPMODE: i64 = -94;
pub const ENETUNREACH: i64 = -101;
pub const ECONNRESET: i64 = -104;
pub const ETIMEDOUT: i64 = -110;
pub const ECONNREFUSED: i64 = -111;
/// Checkout 槽位句柄已失效或代际过期。
pub const ESTALE: i64 = -116;
/// 三路哈希合并冲突或乐观 `if_touched` 删除冲突。
pub const ECONFLICT: i64 = -117;
pub const EREVOKED: i64 = -128;

// `SYS_OPEN` 打开标志
const O_ACCMODE: u32 = 0x3;
const O_RDONLY: u32 = 0;
const O_WRONLY: u32 = 1;
const O_RDWR: u32 = 2;
const O_CREAT: u32 = 0x40;
const O_EXCL: u32 = 0x80;
const O_TRUNC: u32 = 0x200;
const O_EXEC: u32 = 0x10000;

/// M12 `SYS_EXECVE` / `SYS_FEXECVE` 严格用户参数边界。
const MAX_EXEC_ARGS: usize = 32;
const MAX_EXEC_ENVS: usize = 16;
const MAX_EXEC_BYTES: usize = 4096;
/// M12 允许加载的单静态 ELF 镜像最大文件字节数（4 MiB）。
const MAX_EXEC_ELF_BYTES: usize = 4 * 1024 * 1024;

// `SYS_MMAP_ANON` / `SYS_MMAP_FILE` 权限位与映射标志
const PROT_READ: u64 = 1 << 0;
const PROT_WRITE: u64 = 1 << 1;
const PROT_EXEC: u64 = 1 << 2;
const PROT_ALLOWED: u64 = PROT_READ | PROT_WRITE | PROT_EXEC;
const MAP_SHARED: u64 = 1;
const MAP_PRIVATE: u64 = 2;
const MS_ASYNC: u64 = 1;
const MS_SYNC: u64 = 4;

/// 单次 `SYS_READ`/`SYS_WRITE` 最大字节数上限（按固定 4 KiB 栈上分块缓冲流式执行，零 SLUB 堆分配）。
const MAX_IO_CHUNK: usize = 64 * 1024;
/// `SYS_READ`/`SYS_WRITE` 固定 4 KiB 分块中转缓冲大小。
const IO_BOUNCE_SIZE: usize = 4096;
/// M13b `SYS_GETRANDOM` 单次调用返回字节上限（4 KiB）及栈上中转分块大小（512 B，返回前强制清零）。
const MAX_GETRANDOM_BYTES: usize = 4096;
const GETRANDOM_SCRATCH_SIZE: usize = 512;

/// 暴露给用户态 `SYS_STAT` 的固定 `#[repr(C)]` 元数据结构（24 字节）。
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct UserStat {
    pub ino: u64,
    pub size: u64,
    pub mode: u32,
    pub file_type: u32,
}

/// 暴露给用户态 `SYS_SANDBOX_CTL(SANDBOX_OP_GET_MEM_STAT)` 的统一内存配额统计（48 字节）。
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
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

/// 暴露给用户态 `SYS_WT_CTL(WT_OP_STAT)` 的 Checkout 状态摘要（64 字节）。
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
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

/// 暴露给用户态 `SYS_WT_CTL(WT_OP_COMMIT / WT_OP_LOG)` 的 64 字节工作空间提交日志条目（零填充、与 `user/src/lib.rs` 逐字节对齐）。
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
#[allow(dead_code)]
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

/// 暴露给用户态 `SYS_NET_INFO` 的网络接口与统计快照（严格 48 字节，与 `user/src/lib.rs` 逐字节对齐）。
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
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

/// 暴露给用户态 `SYS_AGENT_DOMAIN(DOMAIN_OP_WRITE_IF_GEN)` 的 OCC 条件写请求结构（严格 32 字节）。
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct GenWriteReq {
    pub path_ptr: u64,
    pub data_ptr: u64,
    pub data_len: u64,
    pub expected_gen: u64,
}

const _: () = assert!(core::mem::size_of::<GenWriteReq>() == 32);

/// 暴露给用户态 `SYS_SANDBOX_CTL(SANDBOX_OP_GET_MM_ACCT)` 的逻辑/物理内存与缓存遥测快照（严格 128 字节）。
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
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

static TOTAL_SYSCALLS: AtomicU64 = AtomicU64::new(0);
static READ_SYSCALL_COUNT: AtomicU64 = AtomicU64::new(0);

/// 返回累计完成的 Ring 3 系统调用总数。
#[inline]
#[allow(dead_code)]
pub fn total_syscalls() -> u64 {
    TOTAL_SYSCALLS.load(Ordering::Acquire)
}

/// 返回累计 Ring 3 `SYS_READ` 系统调用次数（供 Exp A 精确核验读块扩容后系统调用降幅）。
#[inline]
pub fn read_syscall_count() -> u64 {
    READ_SYSCALL_COUNT.load(Ordering::Acquire)
}

#[inline]
fn vfs_err_to_errno(e: VfsError) -> i64 {
    match e {
        VfsError::NotFound => ENOENT,
        VfsError::AlreadyExists => EEXIST,
        VfsError::NotDir => ENOTDIR,
        VfsError::IsDir => EISDIR,
        VfsError::InvalidPath => EINVAL,
        VfsError::ReadOnly => EROFS,
        VfsError::NoSpace => ENOSPC,
        VfsError::QuotaExceeded => ENOMEM,
        VfsError::PermissionDenied => EACCES,
        VfsError::Stale => ESTALE,
        VfsError::Busy => EBUSY,
        VfsError::IoError | VfsError::Corrupt(_) => EIO,
        VfsError::NotEmpty | VfsError::Unsupported => EINVAL,
    }
}

#[inline]
fn checkout_err_to_errno(e: CheckoutError) -> i64 {
    match e {
        CheckoutError::NotFound => ENOENT,
        CheckoutError::AlreadyExists => EEXIST,
        CheckoutError::InvalidPath | CheckoutError::NotEmpty => EINVAL,
        CheckoutError::IsDir => EISDIR,
        CheckoutError::AccessDenied => EACCES,
        CheckoutError::QuotaExceeded | CheckoutError::SlotsFull => ENOMEM,
        CheckoutError::LimitExceeded => ENOSPC,
        CheckoutError::TooManyChanges => E2BIG,
        CheckoutError::Stale => ESTALE,
        CheckoutError::Conflict => ECONFLICT,
        CheckoutError::Busy => EBUSY,
        CheckoutError::ReadOnly => EROFS,
        CheckoutError::IoError => EIO,
    }
}

#[inline]
fn cap_err_to_errno(e: CapError) -> i64 {
    match e {
        CapError::BadFd => EBADF,
        CapError::Denied => EACCES,
        CapError::Revoked => EREVOKED,
        CapError::TableFull => EMFILE,
        CapError::QuotaExceeded => ENOMEM,
        CapError::MaxDepth => EINVAL,
    }
}

#[inline]
pub(crate) fn cap_err_to_errno_pub(e: CapError) -> i64 {
    cap_err_to_errno(e)
}

#[inline]
fn net_err_to_errno(e: NetError) -> i64 {
    match e {
        NetError::InvalidArg => EINVAL,
        NetError::NetUnreach => ENETUNREACH,
        NetError::ConnReset => ECONNRESET,
        NetError::TimedOut => ETIMEDOUT,
        NetError::ConnRefused => ECONNREFUSED,
        NetError::NoSlots => EAGAIN,
        NetError::Interrupted => EINTR,
    }
}

/// Rust 系统调用统一分发入口（由 `arch/syscall.rs` `syscall_entry` 调用）。
pub extern "C" fn syscall_dispatch(frame: &mut SyscallFrame) {
    TOTAL_SYSCALLS.fetch_add(1, Ordering::AcqRel);
    let Some(proc) = sched::current_user_proc() else {
        frame.set_ret(ENOSYS);
        return;
    };
    if proc.is_killed() {
        let code = proc.kill_exit_code();
        drop(proc);
        user::terminate_current_user_task(code);
    }

    // 按 AbiPersonality 零锁分流：Linux 进程走独立 Linux x86_64 分发器，绝不暴露 VexelOS 200..=235 特权号
    // 注意：按值传入 `proc` 并在内部决定是否写回 `frame.set_ret(ret)`，防止 `execve` 成功后覆写新入口帧寄存器！
    if proc.personality() == crate::user::AbiPersonality::Linux {
        linux::dispatch_linux(proc, frame);
        return;
    }

    let nr = frame.nr();
    let a1 = frame.arg1();
    let a2 = frame.arg2();
    let a3 = frame.arg3();
    let a4 = frame.arg4();
    let a5 = frame.arg5();
    let _a6 = frame.arg6();

    let ret: i64 = match nr {
        SYS_READ => {
            READ_SYSCALL_COUNT.fetch_add(1, Ordering::Relaxed);
            fs::sys_read(&proc, a1, a2, a3)
        }
        SYS_WRITE => fs::sys_write(&proc, a1, a2, a3),
        SYS_OPEN => {
            let Ok(flags) = u32::try_from(a2) else {
                frame.set_ret(EINVAL);
                return;
            };
            let Ok(mode) = u16::try_from(a3) else {
                frame.set_ret(EINVAL);
                return;
            };
            fs::sys_open(&proc, a1, flags, mode)
        }
        SYS_CLOSE => fs::sys_close(&proc, a1),
        SYS_STAT => fs::sys_stat(&proc, a1, a2),
        SYS_MMAP_ANON => mm::sys_mmap_anon(&proc, a1, a2, a3),
        SYS_MUNMAP => mm::sys_munmap(&proc, a1, a2),
        SYS_PIPE => proc_ipc::sys_pipe(&proc, a1),
        SYS_YIELD => {
            sched::yield_now();
            0
        }
        SYS_MSYNC => mm::sys_msync(&proc, a1, a2, a3),
        SYS_DUP2 => proc_ipc::sys_dup2(&proc, a1, a2),
        SYS_SLEEP => {
            let ticks = a1.min(1000);
            if crate::arch::pit::is_calibrated() {
                sched::sleep_ticks(ticks);
            } else {
                // PIT 不可用时退化为有界礼让，防止用户进程永久挂死
                for _ in 0..ticks.min(64) {
                    sched::yield_now();
                }
            }
            0
        }
        SYS_GETPID => proc.pid() as i64,
        SYS_FORK => proc_ipc::sys_fork(&proc, frame),
        SYS_EXECVE => {
            let rc = proc_ipc::sys_execve(&proc, frame, a1, a2, a3);
            if rc == 0 {
                // execve 已将新映像入口帧完整写入 frame（含 RV64 a0=argc），绝不可再用 set_ret(0) 覆写！
                return;
            }
            rc
        }
        SYS_EXIT => {
            let status = a1 as i32;
            // 必须在永不返回的 terminate_current_user_task 之前显式释放栈上的 Arc<UserProcess> 引用，
            // 否则 strong_count 残留为 1 导致 AddressSpace 永不析构！
            drop(proc);
            user::terminate_current_user_task(status);
        }
        SYS_WAITPID => proc_ipc::sys_waitpid(&proc, a1 as i64, a2),
        SYS_MKDIR => {
            let Ok(mode) = u16::try_from(a2) else {
                frame.set_ret(EINVAL);
                return;
            };
            fs::sys_mkdir(&proc, a1, mode)
        }
        SYS_RMDIR => fs::sys_rmdir(&proc, a1),
        SYS_UNLINK => fs::sys_unlink(&proc, a1, a2),
        SYS_CAP_DERIVE => {
            let Ok(mask_bits) = u32::try_from(a2) else {
                frame.set_ret(EINVAL);
                return;
            };
            proc_ipc::sys_cap_derive(&proc, a1, mask_bits)
        }
        SYS_CAP_REVOKE => proc_ipc::sys_cap_revoke(&proc, a1),
        SYS_CAP_RIGHTS => proc_ipc::sys_cap_rights(&proc, a1),
        SYS_CAP_ENTER => proc_ipc::sys_cap_enter(&proc),
        SYS_SANDBOX_CTL if a1 == SANDBOX_OP_WAITPID_NOHANG => {
            proc_ipc::sys_waitpid_nohang(&proc, a2 as i64, a3)
        }
        SYS_SANDBOX_CTL => agent::sys_sandbox_ctl(&proc, a1, a2, a3),
        SYS_FEXECVE => {
            let rc = proc_ipc::sys_fexecve(&proc, frame, a1, a2, a3);
            if rc == 0 {
                return;
            }
            rc
        }
        SYS_MMAP_FILE => mm::sys_mmap_file(&proc, a1, a2, a3, a4, a5),
        SYS_WT_CREATE => agent::sys_wt_create(&proc, a1, a2, a3),
        SYS_WT_CTL => agent::sys_wt_ctl(&proc, a1, a2, a3, a4, a5),
        SYS_AGENT_DOMAIN => domain::sys_agent_domain(&proc, a1, a2, a3, a4, a5),
        SYS_NET_CONNECT => net::sys_net_connect(&proc, a1, a2, a3),
        SYS_NET_RESOLVE => net::sys_net_resolve(&proc, a1, a2, a3),
        SYS_NET_INFO => net::sys_net_info(&proc, a1),
        SYS_GETRANDOM => net::sys_getrandom(&proc, a1, a2, a3),
        SYS_IPC_PAIR => proc_ipc::sys_ipc_pair(&proc, a1, 0),
        SYS_IPC_PAIR_EX => proc_ipc::sys_ipc_pair(&proc, a1, a2),
        SYS_IPC_SEND => proc_ipc::sys_ipc_send(&proc, a1, a2, a3, a4 as i64, a5),
        SYS_IPC_RECV => proc_ipc::sys_ipc_recv(&proc, a1, a2, a3, a4, a5),
        SYS_EPOLL_CREATE => proc_ipc::sys_epoll_create(&proc, a1),
        SYS_EPOLL_CTL => proc_ipc::sys_epoll_ctl(&proc, a1, a2, a3, a4, a5),
        SYS_EPOLL_WAIT => proc_ipc::sys_epoll_wait(&proc, a1, a2, a3, a4),
        _ => ENOSYS,
    };

    if proc.is_killed() {
        let code = proc.kill_exit_code();
        drop(proc);
        user::terminate_current_user_task(code);
    }
    frame.set_ret(ret);
}

/// 校验 FD 能力并在被拒绝/已吊销时记录结构化 Capsicum 安全审计事件。
fn lookup_and_check_fd(
    proc: &UserProcess,
    fd_raw: u64,
    req: CapRights,
    op_name: &'static str,
) -> Result<(u64, FdTarget), i64> {
    let fd = usize::try_from(fd_raw).map_err(|_| EBADF)?;
    let (token_id, target) = {
        let tbl = proc.cap_table.lock();
        let entry = tbl.get(fd).ok_or(EBADF)?;
        (entry.token_id, entry.target.clone())
    };

    match cap::check_rights(token_id, req) {
        Ok(_) => Ok((token_id, target)),
        Err((CapError::Revoked, cur_rights)) => {
            cap::record_cap_event(
                proc.pid(),
                AuditEventKind::CapRevokedDenied,
                fd as i32,
                token_id,
                cur_rights,
                req,
                op_name,
            );
            Err(EREVOKED)
        }
        Err((CapError::Denied, cur_rights)) => {
            cap::record_cap_event(
                proc.pid(),
                AuditEventKind::CapDenied,
                fd as i32,
                token_id,
                cur_rights,
                req,
                op_name,
            );
            Err(EACCES)
        }
        Err((other, _)) => Err(cap_err_to_errno(other)),
    }
}
