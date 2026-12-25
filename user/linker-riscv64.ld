/* VexelOS riscv64 Ring 3 静态 ELF64 用户态链接脚本（严格 W^X 分段，加载基址 0x00400000） */

OUTPUT_FORMAT(elf64-littleriscv)
ENTRY(_start)

PHDRS
{
    text   PT_LOAD FLAGS((1 << 0) | (1 << 2)); /* PF_X | PF_R */
    rodata PT_LOAD FLAGS((1 << 2));            /* PF_R        */
    note   PT_NOTE FLAGS((1 << 2));            /* PF_R        */
    data   PT_LOAD FLAGS((1 << 1) | (1 << 2)); /* PF_W | PF_R */
}

SECTIONS
{
    . = 0x00400000;

    .text : {
        *(.text._start)
        *(.text .text.*)
    } :text

    . = ALIGN(4096);

    .rodata : {
        *(.rodata .rodata.*)
    } :rodata

    .note.vexelos ALIGN(4) : {
        KEEP(*(.note.vexelos))
    } :rodata :note

    . = ALIGN(4096);

    .data : {
        *(.data .data.*)
    } :data

    .bss : {
        *(.bss .bss.*)
        *(COMMON)
    } :data

    /DISCARD/ : {
        *(.eh_frame*)
        *(.comment)
        *(.note .note.*)
    }
}
