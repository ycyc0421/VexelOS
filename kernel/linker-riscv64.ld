/* VexelOS riscv64 Higher-Half 内核链接脚本（适配 Limine v9 协议 / Sv39） */

OUTPUT_FORMAT(elf64-littleriscv)
ENTRY(_start)

/* 按页权限划分独立段，确保 W^X 安全并向 Limine 暴露读写请求段 */
PHDRS
{
    text            PT_LOAD FLAGS((1 << 0) | (1 << 2)); /* RX */
    rodata          PT_LOAD FLAGS((1 << 2));            /* R  */
    limine_requests PT_LOAD FLAGS((1 << 1) | (1 << 2)); /* RW */
    data            PT_LOAD FLAGS((1 << 1) | (1 << 2)); /* RW */
}

SECTIONS
{
    /* Higher-Half 内核基址：Sv39 顶部 2 GiB 起始处（满足 -C code-model=medium） */
    . = 0xffffffff80000000;

    __text_start = .;
    .text : {
        *(.text .text.*)
    } :text
    __text_end = .;

    . = ALIGN(CONSTANT(MAXPAGESIZE));

    __rodata_start = .;
    .rodata : {
        *(.rodata .rodata.*)
    } :rodata
    __rodata_end = .;

    . = ALIGN(CONSTANT(MAXPAGESIZE));

    __data_start = .;
    /* 显式保留 .limine_requests 及起止标记段，防止链接器 GC 丢弃 */
    .limine_requests : {
        KEEP(*(.limine_requests_start_marker))
        KEEP(*(.limine_requests))
        KEEP(*(.limine_requests_end_marker))
    } :limine_requests

    . = ALIGN(CONSTANT(MAXPAGESIZE));

    .data : {
        *(.data .data.*)
    } :data

    .bss : {
        *(.bss .bss.*)
        *(COMMON)
    } :data

    . = ALIGN(CONSTANT(MAXPAGESIZE));
    __kernel_end = .;

    /DISCARD/ : {
        *(.eh_frame*)
        *(.note .note.*)
    }
}
