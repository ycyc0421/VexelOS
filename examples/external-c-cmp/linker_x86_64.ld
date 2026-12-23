/* Standalone static W^X ELF64 linker script for VexelOS x86_64 external C binaries */

OUTPUT_FORMAT(elf64-x86-64)
ENTRY(_start)

PHDRS
{
    text   PT_LOAD FLAGS((1 << 0) | (1 << 2)); /* PF_X | PF_R */
    rodata PT_LOAD FLAGS((1 << 2));            /* PF_R        */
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
    } :rodata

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
