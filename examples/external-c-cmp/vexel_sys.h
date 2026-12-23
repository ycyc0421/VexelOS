/* VexelOS native Ring 3 / U-mode syscall ABI wrappers (x86_64 & riscv64imac).
 * Syscall numbers and negative errno values match kernel/src/user/syscall/mod.rs verbatim.
 */
#ifndef VEXEL_SYS_H
#define VEXEL_SYS_H

#include <stddef.h>
#include <stdint.h>

/* Verified VexelOS syscall numbers (identical on x86_64 and riscv64) */
#define VEXEL_SYS_READ          0UL
#define VEXEL_SYS_WRITE         1UL
#define VEXEL_SYS_OPEN          2UL
#define VEXEL_SYS_CLOSE         3UL
#define VEXEL_SYS_FORK          57UL
#define VEXEL_SYS_EXECVE        59UL
#define VEXEL_SYS_EXIT          60UL
#define VEXEL_SYS_WAITPID       61UL
#define VEXEL_SYS_SANDBOX_CTL   204UL
#define VEXEL_SYS_FEXECVE       205UL
#define VEXEL_SYS_WT_CREATE     210UL
#define VEXEL_SYS_WT_CTL        211UL
#define VEXEL_SYS_AGENT_DOMAIN  212UL

/* SYS_OPEN flags (kernel/src/user/syscall/mod.rs) */
#define VEXEL_O_RDONLY          0x00000U
#define VEXEL_O_WRONLY          0x00001U
#define VEXEL_O_RDWR            0x00002U
#define VEXEL_O_CREAT           0x00040U
#define VEXEL_O_EXCL            0x00080U
#define VEXEL_O_TRUNC           0x00200U
#define VEXEL_O_EXEC            0x10000U

/* SYS_SANDBOX_CTL sub-ops */
#define VEXEL_SANDBOX_OP_GET_MM_ACCT 12UL

/* SYS_WT_CTL sub-ops and flags */
#define VEXEL_WT_OP_DISCARD         6UL
#define VEXEL_WT_OP_GC_DRAIN        11UL
#define VEXEL_WT_DISCARD_SYNC_FREE  (1UL << 1)

/* SYS_AGENT_DOMAIN sub-ops */
#define VEXEL_DOMAIN_OP_CREATE      1UL
#define VEXEL_DOMAIN_OP_ENTER       2UL
#define VEXEL_DOMAIN_OP_CLOSE       3UL
#define VEXEL_DOMAIN_OP_DESTROY     5UL

/* ExecutionReceipt flags */
#define VEXEL_RECEIPT_FLAG_OOM_HIT  (1U << 0)

/* Positive errno values (kernel returns negated -errno) */
#define VEXEL_EPERM      1
#define VEXEL_ENOENT     2
#define VEXEL_EINTR      4
#define VEXEL_EIO        5
#define VEXEL_E2BIG      7
#define VEXEL_EBADF      9
#define VEXEL_ECHILD     10
#define VEXEL_EAGAIN     11
#define VEXEL_ENOMEM     12
#define VEXEL_EACCES     13
#define VEXEL_EFAULT     14
#define VEXEL_EBUSY      16
#define VEXEL_EEXIST     17
#define VEXEL_ENODEV     19
#define VEXEL_ENOTDIR    20
#define VEXEL_EISDIR     21
#define VEXEL_EINVAL     22
#define VEXEL_EMFILE     24
#define VEXEL_ENOSPC     28
#define VEXEL_EROFS      30
#define VEXEL_EPIPE      32
#define VEXEL_ENOSYS     38
#define VEXEL_ECAPMODE   94
#define VEXEL_EREVOKED   128

/* 72-byte ExecutionReceipt matching kernel/src/agent/receipt.rs & user/src/lib.rs */
struct vexel_execution_receipt {
    uint64_t domain_id;
    uint64_t branch_id;
    int64_t  exit_code;
    uint32_t flags;
    uint32_t files_created;
    uint32_t files_modified;
    uint32_t files_deleted;
    uint64_t peak_pages;
    uint64_t cpu_cycles;
    uint32_t sec_denies;
    uint32_t orphans_reaped;
    uint64_t branch_gen;
};
_Static_assert(sizeof(struct vexel_execution_receipt) == 72, "ExecutionReceipt ABI mismatch");

/* 128-byte UserMmAccountingStat matching kernel/src/user/syscall/mod.rs */
struct vexel_mm_acct {
    uint64_t logical_charged_pages;
    uint64_t logical_vm_pages;
    uint64_t logical_wt_pages;
    uint64_t buddy_used_frames;
    uint64_t buddy_free_frames;
    uint64_t buddy_slab_frames;
    uint64_t slub_active_objs;
    uint64_t elf_cache_entries;
    uint64_t elf_cache_active_mappings;
    uint64_t elf_cache_saved_frames;
    uint64_t elf_cache_hits;
    uint64_t elf_cache_misses;
    uint64_t elf_cache_meta_bytes;
    uint64_t elf_cache_meta_pages;
    uint64_t history_full_scans;
    uint64_t flags;
};
_Static_assert(sizeof(struct vexel_mm_acct) == 128, "UserMmAccountingStat ABI mismatch");

#if defined(__x86_64__)

static inline int64_t vexel_syscall0(uint64_t nr) {
    int64_t ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr)
                     : "rcx", "r11", "memory");
    return ret;
}

static inline int64_t vexel_syscall1(uint64_t nr, uint64_t a1) {
    int64_t ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a1)
                     : "rcx", "r11", "memory");
    return ret;
}

static inline int64_t vexel_syscall2(uint64_t nr, uint64_t a1, uint64_t a2) {
    int64_t ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a1), "S"(a2)
                     : "rcx", "r11", "memory");
    return ret;
}

static inline int64_t vexel_syscall3(uint64_t nr, uint64_t a1, uint64_t a2, uint64_t a3) {
    int64_t ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a1), "S"(a2), "d"(a3)
                     : "rcx", "r11", "memory");
    return ret;
}

static inline int64_t vexel_syscall5(uint64_t nr, uint64_t a1, uint64_t a2,
                                     uint64_t a3, uint64_t a4, uint64_t a5) {
    int64_t ret;
    register uint64_t r10 __asm__("r10") = a4;
    register uint64_t r8  __asm__("r8")  = a5;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8)
                     : "rcx", "r11", "memory");
    return ret;
}

#elif defined(__riscv) && (__riscv_xlen == 64)

static inline int64_t vexel_syscall0(uint64_t nr) {
    register uint64_t a7 __asm__("a7") = nr;
    register int64_t  a0 __asm__("a0");
    __asm__ volatile("ecall"
                     : "=r"(a0)
                     : "r"(a7)
                     : "memory");
    return a0;
}

static inline int64_t vexel_syscall1(uint64_t nr, uint64_t a1) {
    register uint64_t a7 __asm__("a7") = nr;
    register int64_t  a0 __asm__("a0") = (int64_t)a1;
    __asm__ volatile("ecall"
                     : "+r"(a0)
                     : "r"(a7)
                     : "memory");
    return a0;
}

static inline int64_t vexel_syscall2(uint64_t nr, uint64_t a1, uint64_t a2) {
    register uint64_t a7 __asm__("a7") = nr;
    register int64_t  a0 __asm__("a0") = (int64_t)a1;
    register uint64_t r1 __asm__("a1") = a2;
    __asm__ volatile("ecall"
                     : "+r"(a0)
                     : "r"(r1), "r"(a7)
                     : "memory");
    return a0;
}

static inline int64_t vexel_syscall3(uint64_t nr, uint64_t a1, uint64_t a2, uint64_t a3) {
    register uint64_t a7 __asm__("a7") = nr;
    register int64_t  a0 __asm__("a0") = (int64_t)a1;
    register uint64_t r1 __asm__("a1") = a2;
    register uint64_t r2 __asm__("a2") = a3;
    __asm__ volatile("ecall"
                     : "+r"(a0)
                     : "r"(r1), "r"(r2), "r"(a7)
                     : "memory");
    return a0;
}

static inline int64_t vexel_syscall5(uint64_t nr, uint64_t a1, uint64_t a2,
                                     uint64_t a3, uint64_t a4, uint64_t a5) {
    register uint64_t a7 __asm__("a7") = nr;
    register int64_t  a0 __asm__("a0") = (int64_t)a1;
    register uint64_t r1 __asm__("a1") = a2;
    register uint64_t r2 __asm__("a2") = a3;
    register uint64_t r3 __asm__("a3") = a4;
    register uint64_t r4 __asm__("a4") = a5;
    __asm__ volatile("ecall"
                     : "+r"(a0)
                     : "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(a7)
                     : "memory");
    return a0;
}

#else
#error "Unsupported target architecture: expected x86_64 or riscv64"
#endif

static inline int64_t vexel_read(int fd, void *buf, size_t len) {
    return vexel_syscall3(VEXEL_SYS_READ, (uint64_t)(unsigned int)fd,
                          (uint64_t)(uintptr_t)buf, (uint64_t)len);
}

static inline int64_t vexel_write(int fd, const void *buf, size_t len) {
    return vexel_syscall3(VEXEL_SYS_WRITE, (uint64_t)(unsigned int)fd,
                          (uint64_t)(uintptr_t)buf, (uint64_t)len);
}

static inline int64_t vexel_open(const char *path, uint32_t flags, uint16_t mode) {
    return vexel_syscall3(VEXEL_SYS_OPEN, (uint64_t)(uintptr_t)path,
                          (uint64_t)flags, (uint64_t)mode);
}

static inline int64_t vexel_close(int fd) {
    return vexel_syscall1(VEXEL_SYS_CLOSE, (uint64_t)(unsigned int)fd);
}

static inline _Noreturn void vexel_exit(int status) {
    (void)vexel_syscall1(VEXEL_SYS_EXIT, (uint64_t)(int64_t)status);
    for (;;) {
    }
}

#endif /* VEXEL_SYS_H */
