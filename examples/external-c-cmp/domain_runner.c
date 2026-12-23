/* Minimal C AgentDomain runner for verifying external C cmp.elf inside a
 * confined VexelOS AgentDomain (Workspace branch + ToolCall memory quota +
 * capability-delegated SYS_FEXECVE + ExecutionReceipt + zero-leak teardown).
 *
 * Usage:
 *   domain_runner.elf <base_dir> <elf_path> <arg0> [args...]
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "vexel_sys.h"

#define MAX_CHILD_ARGS 16U

static int run_one_domain(const char *base_dir, const char *elf_path,
                          const char *const *child_argv, int print_tag) {
    struct vexel_mm_acct           mm_before;
    struct vexel_mm_acct           mm_after;
    struct vexel_execution_receipt rcpt;
    const char                    *empty_envp[1] = { NULL };
    int64_t                        elf_fd, wt_id, dom_id, pid, wrc, crc, drc;
    int32_t                        status = -1;
    int                            has_mm_before, has_mm_after;

    has_mm_before = (vexel_syscall3(VEXEL_SYS_SANDBOX_CTL,
                                    VEXEL_SANDBOX_OP_GET_MM_ACCT,
                                    (uint64_t)(uintptr_t)&mm_before, 0) == 0);

    /* 1. Open external C ELF with O_RDONLY | O_EXEC before entering domain */
    elf_fd = vexel_open(elf_path, VEXEL_O_RDONLY | VEXEL_O_EXEC, 0);
    if (elf_fd < 0) {
        fprintf(stderr, "[DOMRUN_C] open(%s, O_RDONLY|O_EXEC) failed rc=%ld\n", elf_path, elf_fd);
        return 126;
    }

    /* 2. Create Workspace checkout rooted at <base_dir> */
    wt_id = vexel_syscall3(VEXEL_SYS_WT_CREATE,
                           (uint64_t)(uintptr_t)"ext_cmp_wt",
                           (uint64_t)(uintptr_t)base_dir,
                           0);
    if (wt_id <= 0) {
        fprintf(stderr, "[DOMRUN_C] wt_create(%s) failed rc=%ld\n", base_dir, wt_id);
        (void)vexel_close((int)elf_fd);
        return 126;
    }

    /* 3. Create AgentDomain bound to wt_id with 64-page (256 KiB) ToolCall quota */
    dom_id = vexel_syscall5(VEXEL_SYS_AGENT_DOMAIN,
                            VEXEL_DOMAIN_OP_CREATE,
                            (uint64_t)wt_id,
                            64UL,
                            0UL,
                            0UL);
    if (dom_id <= 0) {
        fprintf(stderr, "[DOMRUN_C] domain_create failed rc=%ld\n", dom_id);
        (void)vexel_syscall5(VEXEL_SYS_WT_CTL, (uint64_t)wt_id,
                             VEXEL_WT_OP_DISCARD, VEXEL_WT_DISCARD_SYNC_FREE, 0, 0);
        (void)vexel_syscall5(VEXEL_SYS_WT_CTL, 0, VEXEL_WT_OP_GC_DRAIN, 0, 0, 0);
        (void)vexel_close((int)elf_fd);
        return 126;
    }

    /* 4. Fork child, enter AgentDomain irreversibly, and fexecve external C ELF */
    pid = vexel_syscall0(VEXEL_SYS_FORK);
    if (pid < 0) {
        fprintf(stderr, "[DOMRUN_C] fork failed rc=%ld\n", pid);
        (void)vexel_syscall5(VEXEL_SYS_AGENT_DOMAIN, VEXEL_DOMAIN_OP_CLOSE, (uint64_t)dom_id, 0, 0, 0);
        (void)vexel_syscall5(VEXEL_SYS_AGENT_DOMAIN, VEXEL_DOMAIN_OP_DESTROY, (uint64_t)dom_id, 0, 0, 0);
        (void)vexel_syscall5(VEXEL_SYS_WT_CTL, (uint64_t)wt_id,
                             VEXEL_WT_OP_DISCARD, VEXEL_WT_DISCARD_SYNC_FREE, 0, 0);
        (void)vexel_syscall5(VEXEL_SYS_WT_CTL, 0, VEXEL_WT_OP_GC_DRAIN, 0, 0, 0);
        (void)vexel_close((int)elf_fd);
        return 126;
    }
    if (pid == 0) {
        int64_t erc = vexel_syscall5(VEXEL_SYS_AGENT_DOMAIN,
                                     VEXEL_DOMAIN_OP_ENTER,
                                     (uint64_t)dom_id,
                                     0, 0, 0);
        if (erc != 0) {
            fprintf(stderr, "[DOMRUN_C] domain_enter failed rc=%ld\n", erc);
            vexel_exit(126);
        }
        erc = vexel_syscall3(VEXEL_SYS_FEXECVE,
                             (uint64_t)elf_fd,
                             (uint64_t)(uintptr_t)child_argv,
                             (uint64_t)(uintptr_t)empty_envp);
        fprintf(stderr, "[DOMRUN_C] fexecve failed rc=%ld\n", erc);
        vexel_exit(127);
    }

    wrc = vexel_syscall2(VEXEL_SYS_WAITPID, (uint64_t)pid, (uint64_t)(uintptr_t)&status);
    crc = vexel_syscall5(VEXEL_SYS_AGENT_DOMAIN,
                         VEXEL_DOMAIN_OP_CLOSE,
                         (uint64_t)dom_id,
                         0UL,
                         (uint64_t)(uintptr_t)&rcpt,
                         0UL);
    drc = vexel_syscall5(VEXEL_SYS_AGENT_DOMAIN,
                         VEXEL_DOMAIN_OP_DESTROY,
                         (uint64_t)dom_id,
                         0, 0, 0);
    (void)vexel_close((int)elf_fd);
    (void)vexel_syscall5(VEXEL_SYS_WT_CTL, (uint64_t)wt_id,
                         VEXEL_WT_OP_DISCARD, VEXEL_WT_DISCARD_SYNC_FREE, 0, 0);
    (void)vexel_syscall5(VEXEL_SYS_WT_CTL, 0, VEXEL_WT_OP_GC_DRAIN, 0, 0, 0);

    has_mm_after = (vexel_syscall3(VEXEL_SYS_SANDBOX_CTL,
                                   VEXEL_SANDBOX_OP_GET_MM_ACCT,
                                   (uint64_t)(uintptr_t)&mm_after, 0) == 0);

    if (wrc < 0 || crc != 0 || drc != 0) {
        fprintf(stderr, "[DOMRUN_C] cleanup error wrc=%ld crc=%ld drc=%ld\n", wrc, crc, drc);
        return 126;
    }

    if (print_tag) {
        int64_t free_delta = 0;
        int64_t slub_delta = 0;
        int64_t log_delta  = 0;
        if (has_mm_before && has_mm_after) {
            free_delta = (int64_t)mm_after.buddy_free_frames - (int64_t)mm_before.buddy_free_frames;
            slub_delta = (int64_t)mm_after.slub_active_objs - (int64_t)mm_before.slub_active_objs;
            log_delta  = (int64_t)mm_after.logical_charged_pages - (int64_t)mm_before.logical_charged_pages;
        }
        printf("[DOMRUN_C] dom=%lu exit=%d receipt_exit=%ld oom=%u reaped=%u peak_pages=%lu sec_denies=%u cycles=%lu free_delta=%ld slub_delta=%ld log_delta=%ld\n",
               rcpt.domain_id,
               (int)status,
               rcpt.exit_code,
               (unsigned)((rcpt.flags & VEXEL_RECEIPT_FLAG_OOM_HIT) != 0),
               rcpt.orphans_reaped,
               rcpt.peak_pages,
               rcpt.sec_denies,
               rcpt.cpu_cycles,
               free_delta,
               slub_delta,
               log_delta);
        (void)fflush(stdout);
    }
    return (int)status;
}

int main(int argc, char *argv[]) {
    const char *child_argv[MAX_CHILD_ARGS + 1U];
    int         arg_off = 1;
    int         repeat  = 1;
    int         i, n, rc = 0;

    if (argc > 1 && strcmp(argv[1], "--verify-leak") == 0) {
        repeat  = 2;
        arg_off = 2;
    }
    if (argc < arg_off + 3) {
        fprintf(stderr, "usage: %s [--verify-leak] <base_dir> <elf_path> <arg0> [args...]\n",
                argc > 0 ? argv[0] : "domain_runner");
        return 2;
    }

    n = argc - (arg_off + 2);
    if ((unsigned)n > MAX_CHILD_ARGS)
        n = (int)MAX_CHILD_ARGS;
    for (i = 0; i < n; i++)
        child_argv[i] = argv[arg_off + 2 + i];
    child_argv[n] = NULL;

    for (i = 0; i < repeat; i++) {
        rc = run_one_domain(argv[arg_off], argv[arg_off + 1], child_argv, i == repeat - 1);
    }
    return rc;
}
