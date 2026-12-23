/* VexelOS U-mode riscv64imac freestanding CRT0 entry point.
 * Stack layout at entry (setup_sysv_stack in kernel/src/user/elf.rs):
 *   0(sp) = argc (u64)
 *   8(sp) = argv[0], 16(sp) = argv[1], ..., NULL
 * Kernel also passes argc/argv/envp in a0/a1/a2.
 */
.section .text._start, "ax", @progbits
.balign 4
.global _start
.type _start, @function
_start:
    mv s0, zero
    ld a0, 0(sp)             /* argc */
    addi a1, sp, 8           /* argv */
    andi sp, sp, -16         /* 16-byte stack alignment prior to call */
    call main
    /* a0 already holds main() return value */
    li a7, 60                /* SYS_EXIT = 60 */
    ecall
1:
    j 1b
.size _start, . - _start
