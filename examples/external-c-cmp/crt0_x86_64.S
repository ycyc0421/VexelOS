/* VexelOS Ring 3 x86_64 freestanding CRT0 entry point.
 * Stack layout at entry (setup_sysv_stack in kernel/src/user/elf.rs):
 *   0(%rsp) = argc (u64)
 *   8(%rsp) = argv[0], 16(%rsp) = argv[1], ..., NULL
 * Kernel also passes argc/argv/envp in rdi/rsi/rdx.
 */
.section .text._start, "ax", @progbits
.global _start
.type _start, @function
_start:
    xorl %ebp, %ebp
    movq (%rsp), %rdi        /* argc */
    leaq 8(%rsp), %rsi       /* argv */
    andq $-16, %rsp          /* 16-byte stack alignment prior to call */
    call main
    movq %rax, %rdi          /* exit status */
    movq $60, %rax           /* SYS_EXIT = 60 */
    syscall
1:
    jmp 1b
.size _start, . - _start
