//! `/bin/fault_demo.elf`: 触发非法 Ring 3 访存（读取高半核地址 `0xffff_8000_0000_0000`），
//! 验证内核安全捕获并仅终止本违规进程（退出码 `-11` `SIGSEGV`），绝不崩溃内核。

#![no_std]
#![no_main]

use vexel_user::{print, sys_exit};

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start() -> ! {
    print("[fault_demo.elf] triggering illegal Ring 3 read @ 0xffff800000000000...\n");
    // 使用单条显式内联汇编访存探测高半核地址，杜绝编译器优化或重排掉故障 containment 验证
    unsafe {
        core::arch::asm!(
            "mov rax, [rax]",
            inout("rax") 0xffff_8000_0000_0000u64 => _,
            options(nostack)
        );
    }
    // 绝不可到达此处
    print("[fault_demo.elf] UNEXPECTED: illegal read survived!\n");
    sys_exit(99);
}
