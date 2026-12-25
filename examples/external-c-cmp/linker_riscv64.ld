/* Standalone static W^X ELF64 linker script for VexelOS riscv64imac external C binaries */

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
        *(.text.startup .text.startup.*)
        *(.text .text.*)
    } :text

    . = ALIGN(4096);

    .rodata : {
        *(.rodata .rodata.*)
        *(.srodata .srodata.*)
    } :rodata

    .note.vexelos ALIGN(4) : {
        KEEP(*(.note.vexelos))
    } :rodata :note

    . = ALIGN(4096);

    .data : {
        *(.data .data.*)
        *(.sdata .sdata.*)
    } :data

    .bss : {
        *(.bss .bss.*)
        *(.sbss .sbss.*)
        *(COMMON)
    } :data

    /DISCARD/ : {
        *(.eh_frame*)
        *(.comment)
        *(.note .note.*)
    }
}
