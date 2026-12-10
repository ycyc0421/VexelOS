# VexelOS 开发日志 (DEVLOG)

本日志按里程碑记录 **VexelOS**（`26OS_HDK`，队伍 ID：`T2026102699913644`）的关键架构决策、实现进展、排障记录与验证结果。

---

## M0：合规立项、可复现 Docker 构建环境与最小可启动 Limine+Rust ISO

- **日期**：2026-12-08
- **目标**：建立赛事 Day-1 合规基线、离线稳定的 Docker 构建与测试环境，以及可在 BIOS 与 UEFI 双模式（兼容 QEMU 与 VMware）启动并点亮 GOP 帧缓冲的最小 `no_std` Rust `x86_64` 内核。

### 关键技术决策

1. **工具链与协议锁定**：
   - Rust 工具链固定为 `nightly-2026-12-08`（内置 `rust-src`、`llvm-tools-preview` 与 `x86_64-unknown-none` target），杜绝不同开发机因工具链漂移导致的构建差异。
   - 引导器在 `Dockerfile` 中精确锁定 Limine 标签 `v9.6.7-binary` 并校验 commit `ee5d29cd0a8034612dcd1df3f00052480db785c5`，与 Rust `limine = "0.5.0"` crate（协议 `BaseRevision 3`，`Cargo.lock` + `--locked` 锁定）配合离线打包。
2. **VMware 兼容性与测试隔离**：
   - 内核零 VirtIO 依赖；显示完全走 Limine GOP Framebuffer（严格校验地址、分辨率、pitch、16/24/32bpp、对齐写模式与 RGB 通道掩码范围，动态线性缩放像素，兼容 RGB/BGR/RGB565/10-bit），日志走标准 COM1 (`0x3F8`) 并集成浮空总线检测、Scratch 寄存器校验、16550 Loopback 自检及发送超时优雅丢弃。
   - QEMU 专属 `isa-debug-exit`（`0xf4` 端口）严格通过 `#[cfg(feature = "qemu-test")]` 与独立构建目录（`target/prod` vs `target/smoke`、`build/staging-prod` vs `build/staging-smoke`）双重隔离，默认 `build/vexel-os.iso` 采用临时文件 + 原子 `mv -f` 生成，启动完成即保持信息看板并进入 `hlt` 循环。
3. **容器文件权限治理**：
   - Docker 构建容器采用宿主 `UID:GID` 运行（`-u $(id -u):$(id -g)`），配合 `/cargo-cache` 命名卷缓存 Cargo 依赖，既加速增量构建又避免在宿主机留下 `root` 属主产物。
4. **点阵字库与镜像随附合规**：
   - 选用 BSD-2-Clause 开源协议的 **Spleen 8x16 v2.3.0** ASCII 点阵字库（95 个可打印字符），规避 GPL 字库许可证传染风险；并在 ISO `/notices/` 目录打包 `LICENSE`、`LICENSE-DOCS.md` 与含完整 BSD-2-Clause 条款的 `THIRD_PARTY.md`。

---

### M0 交叉审查（Astra）与加固决策记录

在 M0 初版验证通过（`425091d`）后，团队引入 `Astra` 对 M0 代码、构建脚本与合规文档执行了只读交叉审查，并逐项评估形成了**采纳落地**与**延后至 M5**两类决策：

- **已在本轮 M0 加固中采纳并落地**：
  1. **GOP Framebuffer P0/P1 安全加固（`kernel/src/fb.rs`）**：校验非空地址、`MemoryModel::RGB`、非零尺寸、16/24/32 bpp、`width * bytes_per_pixel <= pitch`、`pitch * height <= isize::MAX` 与 RGB 掩码合法性；按 64-bit 精确线性公式缩放任意 `mask_size`；仅在地址与 pitch 严格满足 4B/2B 对齐时使用 `u32`/`u16` `write_volatile`，其余情况安全退回逐字节 `u8` `write_volatile`；异常格式记录串口警告后跳过绘屏。
  2. **COM1 缺失 UART / 浮空总线防护（`kernel/src/serial.rs`）**：初始化检测 `LSR == 0xFF`、Scratch 寄存器 (`0x3FF`) `0xA5`/`0x5A` 读写与 16550 Loopback (`MCR = 0x1E`, `0xAE` 回环)，不可用时置 `SERIAL_AVAILABLE = false` 零延迟跳过写入；发送轮询上限收敛为 `10,000` 次并在超时或 `0xFF` 浮空总线时丢弃字节。
  3. **M1 PMM/VMM 完整内存映射表保留（`kernel/src/boot.rs`）**：引入 `MAX_MEMORY_REGIONS = 256` 定长表与完整 `MemoryRegionKind` 枚举（覆盖 Limine 全部 8 种内存类型），记录 `total_entries` 与 `truncated`，暴露 `memory_regions()` / `usable_regions()` / `usable_bytes()` / `usable_region_count()` 供 M1 直接消费。
  4. **构建隔离、原子 ISO 与清洁检出体验（`scripts/build-iso.sh`、`Makefile`、`Dockerfile`）**：隔离 `target/prod` 与 `target/smoke`、启用 `cargo build --locked`、临时 ISO 原子 `mv -f`、打包 `/notices/`、`Makefile` 为 `build/vexel-os.iso` 提供显式构建规则并新增 `build`/`run` 入口、`Dockerfile` 锁定 Limine `v9.6.7-binary` (`ee5d29cd0a8034612dcd1df3f00052480db785c5`)。
  5. **合规文档与提交护栏**：`docs/THIRD_PARTY.md` 补全 Limine 与 Spleen 完整 BSD-2-Clause 原文及 `Cargo.lock` 摘要，`kernel/src/font.rs` 补齐 BSD-2-Clause 文件头，`docs/LICENSE-DOCS.md` 与 `README.md` 明确 MIT 与 CC-BY-SA 4.0 范围，`.gitmessage` 改为 `<REQUIRED: ...>` 占位符提醒（配合逐提交人工/脚本核验）。
- **经评估显式延后至 M5（终版冻结与赛前归档）**：
  - Cargo 依赖全量 `vendor/` 离线入库与 `Dockerfile` 内每个 Ubuntu `apt` 软件包精确版本号锁定（M0-M4 迭代期维持 `Cargo.lock` + `--locked` 与命名卷缓存以兼顾复现性与迭代效率，M5 终版封板时统一冻结离线归档包）。

---

### M1 就绪核验：`x86_64-unknown-none` Target Spec 检查

在 `vexelos-builder:latest` 容器中执行：

```bash
rustc --print target-spec-json -Z unstable-options --target x86_64-unknown-none
```

核验得到以下关键编译目标属性（直接决定 M1 中断/异常处理与内核态寄存器安全）：

- **`"disable-redzone": true`**：已默认禁用 System V AMD64 ABI 128-byte Red Zone。这意味着 M1 建立 IDT 并发生异步硬件中断/CPU 异常时，硬件自动压栈不会破坏内核函数在 `RSP - 128..RSP` 区域暂存的局部变量，无需额外自定义 JSON target 即可安全编写内核中断上下文。
- **`"features": "-mmx,-sse,-sse2,-sse3,-ssse3,-sse4.1,-sse4.2,-avx,-avx2,+soft-float"` 与 `"rustc-abi": "softfloat"`**：已默认禁用全部 MMX/SSE/AVX 向量与硬件浮点指令并采用软浮点 ABI。内核代码与早期中断处理程序不会隐式发射 `xmm` 寄存器指令（避免在 M1 未启用 CR0/CR4 SSE 或 M2/M3 尚未实现 FXSAVE/XSAVE 上下文保存时触发 `#UD`/`#NM` 异常或污染用户态 SIMD 状态）。
- **其他关键属性**：`"code-model": "kernel"`、`"panic-strategy": "abort"`、`"stack-probes": { "kind": "inline" }`、`"max-atomic-width": 64`，与 `.cargo/config.toml` 和 `kernel/linker.ld` 的 Higher-Half 静态链接配置完全匹配。

---

### 交付与验证摘要

- [x] 完成 MIT / CC-BY-SA 4.0 许可声明、`AI_USAGE.md`、`THIRD_PARTY.md`、`.gitmessage` 及本地 `commit.template` 配置（`4389c10`）。
- [x] 完成可复现 `Dockerfile`（`vexelos-builder:latest`）、Limine v9.x 配置、`Makefile` 与自动化脚本（`a46a850`）。
- [x] 完成最小 `no_std` x86_64 内核（`serial.rs`、`boot.rs`、`font.rs`、`fb.rs`、`main.rs`、`linker.ld`），release 构建零警告（`0319e69`）。
- [x] 完成 M0 加固与合规收口：重编锁定 `v9.6.7-binary` (`ee5d29cd0a80`) 的 Docker 镜像，生产/冒烟隔离编译零警告，验证 `build/vexel-os.iso` 同时包含 BIOS+UEFI El Torito 引导项及 `/notices/` 合规文档、生产 ELF 不含 `0xf4` 冒烟退出路径、BIOS+UEFI 冒烟 9/9 标记全量通过（UEFI 无损保留 8 usable / 32 total regions，`truncated=false`），且冒烟测试后生产 ISO 完好无损。
- [x] 默认镜像 UEFI GOP 启动画面截图已核验清晰无花屏：[`docs/assets/m0-boot-preview.png`](./assets/m0-boot-preview.png)。

---

## M1：中断体系、时钟标定、Linux Buddy/SLUB、4K/2M 混合分页 + PCID 与双缓冲交互控制台

- **日期**：2026-12-08
- **目标**：在不引入任何额外第三方依赖 crate 的前提下（仅 `core` + `alloc` + 既有 `limine`），完成遵循 Linux 经典内存架构设计的 x86_64 中断与异常基础、100 Hz 时钟与 TSC 标定、Linux Buddy 物理页分配器、Linux SLUB 内核堆、4 级混合分页（4 KiB / 2 MiB + 在线分裂 + PCID）、Linux 风格 VMA 区间管理与按需调页 `#PF`、i8042 PS/2 键盘驱动、双缓冲 GOP 图形控制台及 `vexel> ` 交互式 Shell。

### 关键架构设计与实现

1. **同步原语与硬件架构层（`kernel/src/sync.rs`、`kernel/src/arch/`）**：
   - `sync.rs`：实现 IRQ-Saving 自旋锁 `IrqSpinLock<T>`（加锁前保存 `RFLAGS` 并 `cli`，解锁时精确恢复 `RFLAGS.IF`），覆盖 Buddy、SLUB、VMM、VMA、COM1、GOP 控制台与 PS/2 环形缓冲区，且严格保持 `SLUB -> BUDDY` 与 `CONSOLE` 叶锁的单向锁序，彻底杜绝中断重入死锁。
   - `arch/gdt.rs`：按 `SYSCALL`/`SYSRET` 硬件规范排布 64-bit GDT（`0x00` Null、`0x08` KCode64、`0x10` KData、`0x18` UData DPL3、`0x20` UCode64 DPL3、`0x28` 16-byte TSS），通过 `retfq` 重载 `CS`、加载 `0x10` 数据段、清零 `FS/GS` 并 `ltr 0x28`；为 `IST1 (#DF)`、`IST2 (#NMI)`、`IST3 (#MC)` 独立配置 16 KiB 异常栈，并在 VMM 就绪后将 `IST1` 迁移至带底端未映射 Guard Page 的 20 KiB 保护区（`0xfffff00000000000..+20K`）。
   - `arch/cpu.rs`：通过 CPUID 完整探测 `nx/wp/pge/pcid/invpcid/smep/smap/pdpe1gb/apic/tsc/invariant_tsc`，按序启用 `EFER.NXE`、`CR0.WP`、`CR4.PGE`、`CR4.SMEP` 与 `CR4.PCIDE`（置位 `CR4.PCIDE` 前显式清零 `CR3[11:0]` 防止 `#GP`），提供 `rdtsc()` 与 `lfence` 串行化 `rdtsc_ordered()`。
   - `arch/idt.rs`：256 项 64-bit IDT，利用 `#[unsafe(naked)]` + `core::arch::naked_asm!` 统一压入 16 字节对齐的 `TrapFrame`（直接兼容 M2 抢占式上下文切换）；`#DF`/`#NMI`/`#MC` 绑定 `IST1`/`IST2`/`IST3`；`#BP` 干净计数返回；`#PF` 读取 `CR2`、解码 `P/W/U/R/I` 并查询 `VmaMap`，对合法的未映射 `Anonymous + DEMAND` 区间自动分配清零 4 KiB 帧并补页恢复，非法访问输出完整 4 级 `walk_va` 与寄存器诊断转储。
   - `arch/pic.rs` & `arch/pit.rs`：双 8259A PIC 重映射至 `0x20..0x2F`，识别并安全过滤 IRQ7/IRQ15 伪中断，仅解除 IRQ0/IRQ1 屏蔽；PIT Channel 0 固定 100 Hz（除数 `11932`），原子递增 `TICKS` 并在 `sti` 下标定 `tsc_per_tick`。
2. **Linux 风格内存管理全栈（`kernel/src/mm/`）**：
   - `mm/buddy.rs`：Linux Buddy 物理页分配器（Order `0..=10`，`4 KiB..=4 MiB`），从 `BootInfo::memory_regions()` 初始化并避开 PFN 0 与自身元数据；每物理帧维护 20 字节 `PageMeta`（含 `state`、`order`、面向 M3 CoW 的 `refcount: u32`、复用侵入式双向链指针与 SLUB 元数据叠加），实现 O(1) 摘链与精确 `pfn ^ (1 << order)` 分裂/合并，暴露 `BuddyStats` 与面向 M4 HUD 的粗粒度帧图快照接口。
   - `mm/slub.rs`：直接构建于 Buddy 之上的 Linux SLUB `#[global_allocator]`（零外部堆 crate），提供 `kmalloc-16..=2048` 8 档缓存，元数据叠加于 `PageMeta`（Slab 页内零头部开销、天然 2 的幂次对齐），页内嵌入式 `u16` 偏移空闲链，空 Slab 立即归还 Buddy；`> 2048 B` 或对齐 `> 2048 B` 直通 Buddy 阶分配器；暴露 `/proc/slabinfo` 风格 `SlubSnapshot`。
   - `mm/vmm.rs`：4 级页表管理器，支持 `map_4k`/`unmap_4k`/`protect_4k`/`map_2m`/`unmap_2m`、在线 2 MiB 大页分裂 `split_2m_page`（分配 4 KiB PT，完整保留物理地址、权限、`NX` 与 `PAT` 位转换并刷新 TLB）、空 PT 安全回收 `reclaim_empty_pt`（仅回收 Buddy 分配帧，绝不触碰 Limine 引导页表）、4 级/3 级/2 级 `walk_va` 与 PCID 感知 `switch_cr3(pml4_phys, pcid, noflush)`。
   - `mm/vma.rs`：基于 `alloc::collections::BTreeMap` 的非重叠 VMA 区间管理器（`insert`/`find`/`split`/`remove`/`snapshot`），启动期自动登记内核 `.text`/`.rodata`/`.data+.bss`（源自 `kernel/linker.ld` 导出边界符号）、GOP 帧缓冲与 `IST1` Guard/Stack 区间。
3. **输入、双缓冲控制台与交互式 Shell（`drivers/ps2.rs`、`console.rs`、`shell.rs`）**：
   - `drivers/ps2.rs`：标准 `i8042` PS/2 键盘驱动（IRQ1 / 向量 33），初始化有界清空输出缓冲（无头/VMware 永不卡死），支持 Scancode Set 1（含 `0xE0` 扩展码、`Shift`/`CapsLock`/`Ctrl`/`Backspace`/`Enter`/方向键/`F1..F4`）及 IRQ 安全环形缓冲。
   - `console.rs`：在 Buddy/SLUB 就绪后分配 RAM 后备缓冲，脏扫描行区间对齐提交 GOP MMIO，实现零闪烁滚动、ANSI SGR 彩色解析与顶部实时遥测状态栏（Ticks、Buddy 空闲 MiB、SLUB 活跃对象、NX/PCID/SMEP、2xBUF）；GOP 缺失或畸形时自动退化为纯 COM1 模式。
   - `shell.rs`：交互式 `vexel> ` 控制台，支持 PS/2 IRQ1 与非阻塞 COM1 双路输入，提供 `help`、`sysinfo`、`buddyinfo`、`slabinfo`、`vma`、`walk <hex_va>`、`test-hugepage`、`test-demand`、`bench-mem`、`clear` 全部 10 条命令。

### 关键排障记录

- **GDT `retfq` 内联汇编寄存器别名导致 `#GP`**：初版 `gdt::init()` 在 `retfq` 内联汇编中将 `tmp` 声明为 `lateout(reg)`，导致 LLVM 将 `tmp` 与输入操作数 `kdata` (`0x10`) 分配到同一寄存器 `rax`，`lea rax, [rip + 2f]` 覆盖了 `0x10`，随后 `mov ds, ax` 触发 `#GP(0xfeb4)` 与三重故障。通过 `qemu-system-x86_64 -d int` 立即定位 `RAX=0xffffffff8000feb5`，将 `tmp` / `zero` 修正为 `out(reg)` 并将 `KERNEL_CS` 改为 `const` 后一次通过全部测试。

### M1 实测验证摘要

- [x] **生产 ISO 与隔离合规**：`make verify-iso` 零警告产出 `build/vexel-os.iso`（`4,345,856` 字节，SHA-256 `355817ef3e8b6b27e9a8959ec41c28f613c198ac26cab00b66dda6d314ea7bf7`），El Torito 同时包含 BIOS 与 UEFI 引导项，ISO `/notices/` 包含完整许可文件，生产 ELF 无任何 `qemu_exit` / `[SMOKE]` / `0xf4` 路径；执行 `make test-smoke` 后生产 ISO SHA-256 保持完全一致。
- [x] **BIOS + UEFI 双模式冒烟全量通过**：`make test-smoke` 零警告编译，BIOS (`X86BIOS`) 与 UEFI (`UEFI64`) 均以退出码 `33` 通过全部 18/18 串口标记（含 GDT/TSS/IST1 Guard 未映射核验、`#BP` 自检、CPU 特性、PIT 100 Hz >= 5 ticks + TSC 标定、Buddy Order 0 + Order 9 精确分裂合并、SLUB + `alloc` 容器、2 MiB 大页在线分裂 + `protect_4k` + 数据无损 + 全量回收、`#PF` 按需调页、`bench-mem` RDTSC、PS/2 + 双缓冲 GOP 控制台）。
- [x] **无串口 `-serial none` 与 KVM/交互式命令核验**：BIOS 与 UEFI 在 `-serial none` 下均以退出码 `33` 通过；KVM `-cpu host` 下 `SMEP=true`/`invpcid=true`/`1G=true` 全部通过且 `bench-mem` 实测 2 MiB 大页较 4 KiB 分页显著降低访存周期（`47` vs `80 cyc/pg`）；交互式 `vexel> ` 全部命令均经串口自动化端到端实测通过。
- [x] **GOP 控制台视觉核验**：[`docs/assets/m1-console-preview.png`](./assets/m1-console-preview.png)（`1280x800`）已于 QEMU + OVMF 虚拟机截图并人工核验顶部实时状态栏、彩色自检输出与 `vexel> ` 提示符清晰无花屏。

---

### M1 交叉审查（Astra）与 VMware 实机 PS/2 加固记录

在 M1 初版合入（`7484918`）后，团队引入 `Astra` 对 M1 全量代码与合规产物执行只读交叉审查，同时结合真机 VMware 启动实测反馈（进入图形控制台后键盘无法输入），形成了**采纳落地**与**显式延后**决策并完成收口加固：

- **采纳并落地的安全、兼容性与合规修复**：
  1. **3 项 P0 级修复**：
     - `mm/buddy.rs`：在形成任何 `&mut PageMeta` 引用前，先经 `core::ptr::write` 初始化全部 `PageMeta` 槽位，消除未初始化枚举字段 `PageState` UB。
     - `arch/idt.rs`：移除 `int3` 自检内联汇编的非法 `nomem`/`nostack` 选项。
     - `arch/pit.rs` & `selftest.rs`：为 `calibrate_tsc` 与 `wait_ticks` 引入 `RDTSC` + 迭代双重有界预算；IRQ0 缺失/错路由时生产启动打印告警并回退默认标定，`qemu-test` 模式继续严格断言。
  2. **内存管理与中断安全加固（P1/P2）**：
     - `mm/buddy.rs`：限制平坦 `PageMeta` 上限在 `PFN < u32::MAX` 范围内并自动规避极端物理空洞（最大化净可用内存）；`page_refcount`/`inc_page_refcount`/`dec_page_refcount` 与 `free_order` 强制执行运行时边界、归属与生命周期校验，拒绝释放 `refcount > 1` 或非托管帧。
     - `sync.rs`：`IrqSpinLockGuard` 增加 `PhantomData<*mut ()>` 确保 `!Send + !Sync`，通过 `IRQ_DISABLE_DEPTH` 与 `OUTERMOST_IRQ_ENABLED` 支持嵌套与非 LIFO 释放安全。
     - `arch/idt.rs`、`mm/mod.rs`、`mm/vma.rs`、`mm/vmm.rs`：新增 `#PF` 递归守卫 `PF_DEPTH` 且 `#PF` 路径全程非阻塞 `try_lock()`（含只读 `try_walk_va`）；严格校验 `#PF` VMA 权限与 SMEP；`walk_va` 按 4K/2M/1G 粒度屏蔽物理地址位；`protect_4k` 保留 `PWT/PCD/PAT` 并校验祖先有效权限；映射 OOM/冲突回滚新建空祖先表；`unmap_4k`/`unmap_2m`/`reclaim_empty_pt` 严格先刷 TLB 再归还帧至 Buddy；`switch_cr3` 引入 PCID 代际追踪与复用强制 `NOFLUSH=0`，限制 `GLOBAL` 仅用于高半核共享映射；`IST1` Guard 栈在核验完全未映射的高半核槽位分配且严禁忽略错误。
     - `arch/gdt.rs` & `mm/slub.rs`：GDTR limit 精确设为 `7 * 8 - 1 = 55`（无填充空槽）；SLUB `align > 4096` 校验 HHDM 虚拟对齐并补齐 `align > size`、`align > 4096` 冒烟覆盖；生产启动对碎片化内存（如 Order-9 不可用）非致命告警，保障必达 `vexel> `。
  3. **VMware 实机 PS/2 (`i8042`) 键盘修复（`drivers/ps2.rs`、`main.rs`、`shell.rs`、`selftest.rs`）**：
     - 仅在 `status == 0xFF` 浮空总线时判定控制器缺失，采用 `100,000` 次有界循环 + `inb(0x80)` 延迟；显式发送 `0xAD` / `0xA7` 禁口并清缓冲，配置并回读核验控制字节（置位 bit 0 IRQ1、bit 5 禁辅口时钟、bit 6 开启 Set 2->Set 1 转换；清零 bit 1 禁 IRQ12、bit 4 开主口时钟），重开 Port 1 (`0xAE`) 并发送 `0xF4` Enable Scanning；在 PIC 解屏蔽 IRQ1 后执行最终排空避免 8259A 边沿锁死；IRQ1 与 `shell.rs` 100 Hz `ps2::poll()` 兜底共享有界排空逻辑并自动丢弃 `status & 0x20` 辅口鼠标包；冒烟测试诚实校验 PS/2 就绪与配置回读位。
  4. **第三方许可证合规完善（`docs/THIRD_PARTY.md`）**：
     - 补全 `Cargo.lock` 全部依赖 Crate（`limine 0.5.0`、`bitflags 2.13.2`）的精确上游版权声明与完整 MIT 许可证原文并随 ISO 打包至 `/notices/THIRD_PARTY.md`。
- **显式延后事项**：
  - 多核 SMP 每 CPU GS-base 关中断嵌套变量与多核 IPI TLB Shootdown 延后至 M2/M5；离线 `vendor/` 与 `apt` 精确锁包继续留待 M5 赛事终版归档统一执行。
- **M1 加固后复验结果**：
  - `make iso` / `make verify-iso`：零警告产出 `build/vexel-os.iso`（`4,446,208` 字节，SHA-256 `a2c5d328695c5bf8cb0ee762cf6068a11c4e215e4b7e11cfb8820451efbebb8c`），BIOS+UEFI El Torito 齐全，`/notices/THIRD_PARTY.md` 含 `limine` 与 `bitflags` 完整 MIT 原文，生产 ELF 零 `qemu_exit` / `[SMOKE]` / `0xf4` 端口退出路径。
  - `make test-smoke`（BIOS + UEFI）：零警告编译，双模式均以退出码 `33` 通过 18/18 标记（含 `align>size + align>4K (8K/16K)` 与 `PS/2=ready(cfg=0x61/0x65)`），冒烟后生产 ISO SHA-256 保持完全一致。
  - `-serial none`（BIOS + UEFI）：双模式均以退出码 `33` 通过；UEFI 生产 ISO 经 QEMU `sendkey` 实测 PS/2 键入 `help`/`sysinfo` 正常响应（`PS/2_irqs=27`）。

---

## M2：抢占式多任务调度（Linux EEVDF / MLFQ / RR）与 RT-Mutex 优先级继承（PIP）

- **日期**：2026-12-08
- **目标**：在不引入任何新增外部 Cargo Crate（继续零新增依赖，仅 `core` + `alloc` + 既有 `limine`）并完整保留 M0/M1 全部安全、构建隔离与 VMware PS/2 不变量的前提下，构建抢占式内核多任务调度器（Linux 6.6+ EEVDF / Unix MLFQ / Round-Robin 运行时无损热切换）、受保护任务内核栈与延迟安全回收、定长零堆分配调度跟踪环、阻塞式 `Semaphore` 与支持传递性优先级继承协议（PIP）的 `RtMutex<T>`，以及火星探路者教学演示与对比评测命令集。

### 关键架构设计与实现

1. **TCB、受保护内核栈与 `finish_task_switch` 裸汇编切换（`kernel/src/sched/task.rs`、`switch.rs`、`mod.rs`、`arch/idt.rs`）**：
   - **TCB（`Task`）**：包含 `tid`、`name`、`state`（`Ready | Running | Blocked(WaitReason) | Sleeping { wake_tick } | Exited`）、`base_prio` / `effective_prio`、EEVDF 字段（`nice`、`weight`、`slice_ticks`、`vruntime`、`eligible_time`、`vdeadline`）、MLFQ 字段（`mlfq_level: 0..4`、`quantum_remaining`）、运行统计（`ticks_run`、`switches`）、PI 追踪（`owned_mutexes`、`waiting_on`）以及 `#[repr(C)]` 偏移经编译期断言锁定的 `CpuContext`（`rbx, rbp, r12..r15, rsp, rip`）。
   - **受保护每任务内核栈（`GuardedStack`）**：位于独立高半核虚拟池 `TASK_STACK_REGION_BASE = 0xffff_f000_1000_0000`（32 KiB 槽位步长、256 位图槽位），每个任务分配 1 页原生未映射 Guard Page + 4 页 Buddy `RW+NX` 栈页（16 KiB 可用栈）并同步登记 `"task.guard"` / `"task.stack"` VMA；任务退出时先将控制权经 `finish_task_switch` 在切入任务侧移入 `reap_queue`，再于开中断无锁安全上下文中完成解除映射、空 PT 自动回收、归还 Buddy 帧与移除 VMA，杜绝在自身栈上释放栈页。
   - **严格中断与锁守恒纪律**：`switch_context` / `enter_first_task` 采用 `#[unsafe(naked)]` + `naked_asm!`；切出任务在自身栈帧保存进入 `SCHED.lock_raw()` 前的 `OUTERMOST_IRQ_ENABLED` 状态并交接 `SCHED` 锁，切入任务（或新任务入口 `task_entry_trampoline`）执行 `finish_task_switch_locked`、恢复自身中断开关并对称 `SCHED.unlock_raw()`，确保 `IRQ_DISABLE_DEPTH` 跨自愿切换与 IRQ0 抢占切换精确守恒。
   - **PIT IRQ0 EOI 顺序与系统任务**：`arch/idt.rs` 在 IRQ0 中严格先 `pit::on_tick()` + `pic::send_eoi(0)`，随后再进入 `sched::on_timer_tick()`；系统启动后创建受保护栈的 TID 0 `idle`（采用原子 `sti; hlt` 防止唤醒丢失）与 TID 1 `shell`（保留 PS/2 IRQ1 立即唤醒 + 100 Hz `ps2::poll()` VMware 兜底）。
2. **三种可运行时热切换调度策略与零堆分配跟踪环（`eevdf.rs`、`mlfq.rs`、`rr.rs`、`trace.rs`）**：
   - **Linux 6.6+ EEVDF**：全 `u64`/`u128` 整数定点数学（`VTIME_SCALE = 1024`，零 FP/SSE 指令），内置完整 40 项 Linux `SCHED_PRIO_TO_WEIGHT` 表（`nice 0 => 1024`）、加权平均虚拟时钟 $V = \text{avg\_vruntime}$、资格判定 $ve_i \le V$、在具备资格任务中选择最早虚拟截止时间 $vd_i = ve_i + \text{slice} \cdot 1024 / w_i$（舍入边界安全回退最小 $ve_i$），并实现 Linux `yield_task_fair` 主动让出放弃当前虚拟切片语义（`eevdf::on_yield`）。
   - **Unix MLFQ**：4 级队列 `Q0..Q3`（时间片 `2/4/8/16` ticks），时间片耗尽逐级降权、自愿阻塞保留级数，每 `100` ticks 执行全局 Priority Boost 并记录 `SchedReason::Boost`。
   - **Round-Robin (RR)**：FIFO 就绪队列配固定 `4` ticks 时间片。
   - **无损热切换与跟踪环**：`sched::set_policy(Eevdf | Mlfq | Rr)` 原子导出并无损迁移全部就绪任务；`trace.rs` 提供 1024 条定长零堆分配 `SchedEvent` 环形缓冲区（覆盖 `TickPreempt | Yield | Block | Wake | Boost | PipInherit | PipRestore`），面向 `sched trace` 与 M4 HUD 甘特图。
3. **同步原语与 RT-Mutex 优先级继承（`kernel/src/sync/`）**：
   - 将原 `sync.rs` 重构为 `kernel/src/sync/{mod.rs, spinlock.rs, semaphore.rs, rt_mutex.rs}`，完整保留 `IrqSpinLock` `!Send + !Sync` 与嵌套关中断纪律。
   - **`Semaphore`**：基于 `sched::block_current_if` 与直接令牌移交语义的阻塞计数信号量，彻底消除丢失唤醒竞态。
   - **`RtMutex<T>`（PIP）**：提供运行时开关 `pip_enabled`（默认 `true`），在调度器内统一维护 `MutexId` 所有权图、优先级排序等待队列与最大 16 跳传递性继承链，支持 `PipInherit` 实时提权重排与解锁时跨剩余持锁精确重算 `effective_prio` + `PipRestore` + 最高优先级等待者立即抢占；独立 RT/PIP 调度带（`effective_prio > PRIO_NORMAL`）确保优先级反转与 PIP 恢复在全部三种常规策略下均 100% 确定。
4. **教学演示、交互命令与状态栏升级（`sched/demo.rs`、`shell.rs`、`console.rs`）**：
   - 新增 `ps`、`sched [status|rr|mlfq|eevdf|trace]`、`demo pip [off|on|compare]`、`demo lock`、`bench-sched` 全部 M2 命令，保留全部 10 条 M1 命令；顶部状态栏升级显示 `VexelOS v0.3.0-m2`、当前活跃调度策略与任务数。

### 关键排障与优化记录

- **任务栈零泄漏检验中发现 1 帧 SLUB 初次扩容噪声**：首次运行 `test_guarded_task_stacks_no_leak` 时 24 个任务栈帧全部回收，但 `buddy_free` 出现 1 帧差异（`63579 -> 63578`），定位为 `sched.eevdf.ready` `Vec` 在 6 任务并发入队时由 `cap=4` 首次扩容至 `cap=8`，触发 `kmalloc-32` 分配首个常驻 Slab 页。通过在 `start_multitasking()` 中对 `rt_queue`/`eevdf`/`mlfq`/`rr`/`sleepers`/`reap_queue` 统一预分配容量（`reserve(32)`），既彻底消除了调度热路径堆扩容抖动，又实现任务栈回收后 Buddy 空闲帧精确守恒（BIOS `63575==63575`、UEFI `51765==51765`）。
- **EEVDF 主动让出 (`yield_now`) 与 `bench-sched` 乒乓切换行为修正**：初版 EEVDF 仅在 PIT 滴答推进 `vruntime`，导致同级任务在单 tick 内反复调用 `yield_now()` 时因 `vdeadline` 未变且按小 TID 打破平局而仅记录 2 次切换。对照 Linux 6.6 `yield_task_fair` 实现 `eevdf::on_yield`（主动让出放弃当前虚拟切片并刷新下一轮 `vdeadline`）后，`bench-sched` 在 `RR` / `MLFQ` / `EEVDF` 三策略下均精确完成 `202` 次乒乓切换（切换开销 `1,624 ~ 5,122 cyc/sw`），同时在 CPU 背景满载下清晰展现出 `EEVDF`（`16.6M cyc / 2 ticks`）与 `MLFQ`（`23.8K cyc / 0 ticks`）相比 `RR`（`199.6M cyc / 24 ticks`）的显著交互响应优势。

### M2 实测验证摘要

- [x] **零警告构建、ISO 合规与 ELF 隔离**：`make verify-iso` 零警告产出生产镜像 `build/vexel-os.iso`（`4,589,568` 字节，SHA-256 `04031b08ebecc2f5a3c6db81ac155cd6748f8f78a6d979aa2cd45a3f00ab29e8`），El Torito 同时含 BIOS 与 UEFI 引导项，ISO `/notices/` 完整包含 `LICENSE`、`LICENSE-DOCS.md`、`THIRD_PARTY.md`；生产 ELF 经 `strings` 与 `objdump -d` 核验零 `qemu_exit` / `[SMOKE]` / `0xf4` 与零 `xmm` SSE/FP 指令；`make test-smoke` 前后生产 ISO SHA-256 严格一致。
- [x] **BIOS + UEFI 双模式全量冒烟通过（23/23 标记，退出码 33）**：保留全部 18 项 M1 标记（含 `PS/2=ready(cfg=0x61/0x65)`），并全部通过 M2 新增断言：
  - `[PASS] Scheduler Preempt (RR/MLFQ/EEVDF): 9/9 workers ok, hot-switch lossless, preempts=7 trace_events=37`
  - `[PASS] Sync Producer-Consumer: 128/128 items exact sum+xor checksum ok (locks=256, contentions=112)`
  - `[PASS] Mars Pathfinder PIP: off_wait=22t vs on_wait=4t (PipInherit=1, PipRestore=1)`
  - `[PASS] Guarded Task Stacks: 6x(1Guard+4RW/NX) verified & reclaimed (buddy_free 63575==63575 / 51765==51765, 0 leaked)`
  - `[SMOKE] PASS: M2 assertions verified (policy=EEVDF, tasks=2, switches=307, trace_events=506, pip_inherits=1, pip_restores=1)`
- [x] **无串口 `-serial none` 与实时 UEFI `sendkey` 全命令核验**：BIOS 与 UEFI 在 `-serial none` 下均以退出码 `33` 通过；生产 ISO 在 UEFI 下经 QEMU `sendkey` 实时键入 `ps`、`sched status/rr/mlfq/eevdf/trace`、`demo pip compare`、`demo lock`、`bench-sched`、`sysinfo` 全部正常响应（`PS/2_irqs=215` / `40`）。
- [x] **双缓冲 GOP 控制台视觉核验**：[`docs/assets/m2-sched-preview.png`](./assets/m2-sched-preview.png)（`1280x800`）已于 QEMU + OVMF 虚拟机截图并人工目检，顶部实时遥测栏、M1+M2 全量自检、`demo pip compare` 彩色对比表（`PIP OFF 22t` vs `PIP ON 4t` / `~5.5x` 降延）及 `ps` 实时任务表清晰无花屏。

---

### M2 交叉审查（Astra）与深度安全/调度加固记录

在 M2 初版完成验证（`5f6659f`）后，团队引入 `Astra` 对 M2 同步原语、调度核心、受保护栈管理、EEVDF/MLFQ 精度及基准测试进行了独立只读交叉审查，并逐项采纳落地全部 **5 项 P0 + 6 项 P1 + 3 项高价值 P2** 加固修复：

- **采纳并落地的核心修复**：
  1. **`RtMutex` / `Semaphore` 并发与死锁安全（P0 #1, #2, #4 + P1 #7；`sync/rt_mutex.rs`、`sync/semaphore.rs`、`sched/mod.rs`）**：
     - `RtMutexGuard<'a, T>` 新增 `PhantomData<*mut ()>` 显式 `!Send + !Sync`，`RtMutex<T>: Sync` 严格要求 `T: Send`，解锁前校验 `current_tid == mutex.owner` 方可变更持有集与 PI 状态。
     - 取消无约束公开 `wake_task`，改为基于对象与原因的精确 `WakeTarget`（`Sleeping` / `Blocked(WaitReason)`）；`RtMutex::lock` 与 `Semaphore::down` 在循环中校验 `SCHED` 锁下完成的显式所有权移交 / 令牌授信记录（`SemInner::granted`），任何非授信伪唤醒均安全重阻塞。
     - `RtMutex::lock` 在插入等待边前遍历 `owner -> waiting_on -> owner` 等待图（上界受 `MAX_TASKS` 约束）检测死锁环路，遇自锁或双任务 AB-BA 环路以 `Err(RtMutexError::Deadlock)` 干净拒绝而不挂死，并修正 `sched/mod.rs` 模块文档描述。
     - `set_pip_enabled` 运行时切换时在 `SCHED` 锁内对全部已持有 `RtMutex` 执行零分配不动点重算，立即提权/恢复并重排受影响就绪任务。
  2. **受保护栈独占所有权、保证回收与失败隔离（P0 #3 + P1 #10；`sched/task.rs`、`sched/mod.rs`）**：
     - 移除 `GuardedStack` 的 `Copy`/`Clone`，字段私有化并提供只读访问器，将写初始栈帧的 `Task::new` 标记为 `unsafe fn`。
     - 除 `idle`/`spawn`/`yield`/`join`/`exit` 回收点外，在 PIT IRQ0 尾端确认 `entry_depth == 0 && irq_disable_depth() == 0` 时按有界配额回收 `reap_queue`，避免退出至纯 CPU 密集任务时栈槽位滞留；若 `unmap_4k` 失败则高声日志告警并永久隔离该 VA 槽位（拒绝放回空闲位图复用）。
  3. **生产缺失 PIT 韧性、确定性 `demo pip` 与真实 `bench-sched`（P0 #5 + P2 #14；`main.rs`、`selftest.rs`、`sched/demo.rs`、`shell.rs`）**：
     - 将强制依赖 PIT 滴答的启动试炼门控于 `#[cfg(feature = "qemu-test")]` 与显式交互命令（`demo pip` / `bench-sched`）；生产启动遇 PIT 缺失时输出清晰 `[WARN]` 且 Shell 自动退化为协作轮询而不阻塞等待滴答，保证必达 `vexel> `。
     - `demo pip` 移除脆弱的 2-tick `sleep_ticks` 对齐，改为确定性原子相位屏障（`low_locked` / `high_waiting` / `contenders_ready` + `low_release_gate` 信号量），在任意虚拟化宿主机上稳定复现 `PIP OFF 22t (220ms)` vs `PIP ON 2t (20ms)`（`~11.0x` 降延）。
     - `bench-sched` 拆分为两部分真实指标：（a）仅包裹预热后乒乓 `yield_now()` 循环的**稳态上下文切换延迟**（彻底排除任务 spawn/join/reap 栈分配释放开销）；（b）基于 `TRACE_RING` `Wake (!is_switch)` -> `Dispatch (is_switch)` 时间戳配对的**真实 runnable-to-dispatch 唤醒延迟**。实测 UEFI 生产镜像结果：
       - `RR`：稳态切换 `1,313 cyc/sw`（`200 sw`），真实唤醒延迟 `149,699,016 cyc`（`18 ticks` / `3 samples`）；
       - `MLFQ`：稳态切换 `1,357 cyc/sw`（`200 sw`），真实唤醒延迟 `2,058 cyc`（`0 ticks` / `3 samples`）；
       - `EEVDF`：稳态切换 `1,445 cyc/sw`（`200 sw`），真实唤醒延迟 `18,775 cyc`（`0 ticks` / `3 samples`）。
  4. **EEVDF 数学与资格精度、零分配热切换、TID 防碰撞与嵌套延迟重调度（P1 #6, #9 + P2 #12, #13；`sched/eevdf.rs`、`mlfq.rs`、`rr.rs`、`mod.rs`）**：
     - `compute_avg_vruntime` 严格过滤仅纳入公平（非 RT/PIP、非 idle）可运行实体；新增每任务 `vlag: i64` 跨休眠/唤醒保留有界符号 lag（`[-vslice, +vslice]`）；当前公平任务失去资格（`ve > V`）时立即被任意具备资格公平对端抢占（即使后者 `vdeadline` 更晚）；`calc_delta_vruntime` 饱和防护 `u128 -> u64` 防截断回绕、钳位时间片上限 `MAX_SLICE_TICKS = 100`，并经 `vtime_rem` 跨 tick 进位余数消除混合权重切片漂移。
     - 热切换改用原地 `.drain(..)` 导出至栈上定长数组，保留全部队列按 `MAX_TASKS (256)` 满额预分配的容量（零堆分配热切换及满载 MLFQ Boost）。
     - TID 分配器引入碰撞检测环绕查找（避开 `0`/`1`/`u32::MAX` 哨兵且耗尽时干净返回错误，绝不覆盖活跃 TCB）；全部唤醒/抢占路径在获取 `SCHED` 前读取入口 `IRQ_DISABLE_DEPTH`，若外层已持有其他 `IrqSpinLock`（`entry_depth > 0`）则置位 `NEED_RESCHED` 延迟重调度而不 Panic。
  5. **Shell 输入休眠竞态消除与 `TSS.RSP0` 追踪（P1 #8, #11；`sched/mod.rs`、`shell.rs`、`arch/gdt.rs`）**：
     - 新增 `sleep_for_input_if(ticks, ps2::has_pending_event)`，在 `SCHED` 锁（关中断）内原子复核 PS/2 输入队列为空后再发布 `INPUT_WAITER_TID` 并置位 `Sleeping`，彻底消除休眠前与 PS/2 IRQ1 的丢失唤醒竞态。
     - 在 `start_multitasking` 首次切入前与 `switch_locked` 每次上下文切换前调用 `arch::gdt::set_kernel_stack(next.stack_top_va)`，确保 `TSS.RSP0` 始终追踪当前活跃任务的受保护内核栈顶，为 M3 Ring 3 中断/系统调用做好硬件准备。

- **M2 加固后复验结果**：
  - **零警告构建、ISO 合规与 ELF 隔离**：`prod` 与 `smoke` 均 `--locked` 零警告编译（零新增外部 crate）；`make verify-iso` 产出 `build/vexel-os.iso`（`4,648,960` 字节，SHA-256 `ee0be5aaa6978e7bbb903fb47e531db0010bd1a53f293df64fe2c20f9b01b518`），BIOS+UEFI El Torito 与 `/notices/`（`LICENSE`、`LICENSE-DOCS.md`、`THIRD_PARTY.md`）齐全，生产 ELF 经 `strings` 与 `objdump -d` 核验零 `qemu_exit`/`[SMOKE]`/`out %eax,(%dx)`/`xmm` 指令；`make test-smoke` 前后生产 ISO SHA-256 严格一致。
  - **BIOS + UEFI 双模式全量冒烟通过（28/28 标记，退出码 33）**：保留全部 18 项 M1 与 4 项既有 M2 标记，并全量通过 5 项新增 M2 加固断言（RT-Mutex 自锁+AB-BA 环路拒绝与 Sem/RtMutex 伪唤醒重阻塞、动态 PIP 开关 `25->60->25->60` 重建 + 嵌套锁 `NEED_RESCHED` + TID 环绕防碰撞、EEVDF 混合权重余数零漂移 + 非 RT `V` + 失格抢占 + `+/-vlag`、跨切换 `TSS.RSP0` 精确追踪、稳态 `bench-sched` + 跟踪环唤醒派发延迟）。
  - **无串口 `-serial none` 与实时 UEFI `sendkey` 复验**：BIOS 与 UEFI 在 `-serial none` 下均以退出码 `33` 通过；生产 ISO 在 UEFI 下经 QEMU `sendkey` 实时键入 `help`、`demo pip compare`、`bench-sched`、`ps`、`sysinfo` 全部正常响应（`PS/2_irqs=91`）。

---

## M3a 里程碑记录：存储驱动、统一 VFS、页缓存（LRU/Clock）、`/proc`、标准 `ext4` (JBD2) 与原生只读 `Btrfs` 检查器

**日期**：`2026-12-08`  
**分支**：`ycyc/m3-storage-fs`（自 `ycyc/m2-scheduler` `0ab8d92` 切出）  
**版本**：`VexelOS v0.4.0-m3a`

### 核心实现架构

1. **构建镜像升级与可复现磁盘镜像流水线（`Dockerfile`、`scripts/gen-disk-images.sh`、`scripts/build-iso.sh`）**：
   - 在 `Dockerfile` 中新增 `e2fsprogs`（`mkfs.ext4`、`e2fsck`、`debugfs`）与 `btrfs-progs`（`mkfs.btrfs v6.6.3`、`btrfs check`），重建 `vexelos-builder:latest`；全部内核代码保持**零新增外部 Cargo crate**（继续 `--locked` 沿用既有 `Cargo.lock`）。
   - `scripts/gen-disk-images.sh` 在无特权 Docker 容器内（无需 `mount -o loop` 或 `CAP_SYS_ADMIN`）确定性构建并预检三类标准磁盘镜像，并由 `boot/limine.conf` 与 `boot/limine-smoke.conf` 经 Limine `ModuleRequest` 随 ISO 一同加载：
     - `/boot/initrd.tar`（`10 KiB`，POSIX USTAR 归档，含 `/README.txt`、`/etc/*`、`/bin/` M3b Ring 3 占位）；
     - `/boot/ext4.img`（`8 MiB`，`mkfs.ext4 -b 4096 -I 256 -O extent,has_journal,filetype,sparse_super,^metadata_csum,^64bit,^dir_index,^orphan_file,^flex_bg -E lazy_itable_init=0,lazy_journal_init=0 -L VEXEL_EXT4 -d ...`，构建期即通过 `e2fsck -fn`）；
     - `/boot/btrfs.img`（`16 MiB`，`mkfs.btrfs --mixed --nodesize 4096 --sectorsize 4096 --checksum crc32c -L VEXEL_BTRFS --rootdir ...`，通过预置 16 个样本文件使 4 KiB 节点 `FS_TREE` 自然分裂至深度 2 `level 1 -> level 0`，构建期即通过 `btrfs check --readonly`）。
2. **块设备层、VMware 友好 ATA PIO 与零配置单 ISO 回退（`arch/mod.rs`、`boot.rs`、`drivers/block.rs`、`drivers/ata.rs`）**：
   - 新增 16-bit 端口原语 `inw`/`outw` 与 `BootInfo::modules()` Limine 启动模块解析。
   - `ata.rs` 实现 Primary (`0x1F0`/`0x3F6`) 与 Secondary (`0x170`/`0x376`) 主从 4 槽位 ATA PIO 驱动（LBA28/LBA48 读写、`IDENTIFY` 与 `CACHE FLUSH`），强制执行浮空总线（`0xFF`）快速跳过、`nIEN=1` 屏蔽 IRQ14/15、ATAPI/SATA 签名跳过与全路径有界超时轮询，确保在 VMware 无 IDE 硬盘环境下绝不挂死。
   - `block.rs` 启动时优先探测物理 ATA 硬盘的超级块魔数（`ext4` `0xEF53` @ `1024+56`、`btrfs` `_BHRfS_M` @ `0x10040`），无物理硬盘时无缝回退至 4 KiB 页叠加型 `RamDisk`（零拷贝读取 Limine 模块切片 + 按 4 KiB 页懒分配写叠加，绝不触发 Buddy >4 MiB 连续分配上限），并提供无损隔离的 `OverlayBlockDevice` 供 JBD2 崩溃恢复演示使用。
3. **Linux 风格 4 KiB 页缓存（`kernel/src/fs/page_cache.rs`）**：
   - 每个缓存槽位由 Buddy 分配器真实分配 4 KiB 物理帧（经 HHDM 访问），默认上限 128 页（512 KiB，可配置 4..=512 页），淘汰时原地复用页帧、设备注销时精确归还 Buddy 零泄漏。
   - 支持运行时热切换 `LRU` 与 `Clock (Second-Chance)` 淘汰策略（`cache lru` / `cache clock`），完整追踪脏页、淘汰自动写回与显式 `sync` 刷盘，暴露 `hits`/`misses`/`evictions`/`dirty_pages`/`cached_pages`/`writebacks` 实时遥测与隔离对比基准 `cache bench`。
4. **统一 VFS、USTAR InitRD 与动态 `/proc`（`vfs.rs`、`initrd.rs`、`procfs.rs`、`fs/mod.rs`）**：
   - 实现统一 `Filesystem` trait、最长前缀挂载表（`/`、`/proc`、`/mnt/ext4`、`/mnt/btrfs`）、POSIX 路径规范化（`.`/`..`/多余 `/` 折叠）及挂载点虚拟目录合成。
   - `initrd.rs` 零拷贝解析标准 USTAR 魔数、头部校验和、八进制长度与 `prefix+name` 路径；`procfs.rs` 实时渲染 `/proc/meminfo`、`/proc/buddyinfo`、`/proc/slabinfo`、`/proc/schedstat`、`/proc/mounts` 与 `/proc/cacheinfo`。
5. **标准 `ext4` 读写驱动 + Extent Tree + JBD2 日志（`kernel/src/fs/ext4.rs`）**：
   - 全路径经由页缓存读写 Superblock、BGDT、Block/Inode Bitmaps、256B Inode Table 与数据块，严格维护 `bg_free_*` / `bg_used_dirs_count` / `bg_itable_unused` / `i_blocks_lo` / `i_links_count` 与目录 `rec_len` 4096 守恒。
   - 完整支持 inode flag `EXT4_EXTENTS_FL` (`0x0008_0000`) 与 extent header magic `EXT4_EXT_MAGIC` (`0xF30A`) 深度 0 内联叶子与深度 >= 1 外部索引/叶子树，实现相邻 Extent 自动合并、满 4 项自动分裂升级为 depth 1 外部叶子块及截断/删除递归释放。
   - 完整解析并写入大端 JBD2 日志（`inode 8`，魔数 `0xC03B3998`），支持 `JBD2_DESCRIPTOR_BLOCK` + 数据块（含 `JBD2_FLAG_ESCAPE`）+ `JBD2_COMMIT_BLOCK` 事务提交，挂载时自动重放已提交事务并回滚忽略未提交撕裂事务；`ext4-journal-demo` 在 `OverlayBlockDevice` 沙箱上端到端演练已提交重放 vs 未提交回滚。
6. **原生真实 Linux `Btrfs` 只读检查器与纯标量 CRC32C（`crc32c.rs`、`btrfs.rs`）**：
   - `crc32c.rs` 采用编译期 256 项查表实现纯标量 Castagnoli CRC32C（零 SSE4.2 / 零 XMM 指令）。
   - `btrfs.rs` 校验 `0x10000` Superblock 魔数与 CRC32C、解析 `sys_chunk_array` 与完整 Chunk Tree 建立 `logical -> physical` 映射、遍历 Root Tree 枚举 `FS_TREE (5)` 与子卷/快照（`ROOT_ITEM`/`ROOT_REF`）、按区间剪枝遍历任意深度 FS Tree B-Tree（每节点强制校验 CRC32C 与 `bytenr`），完整读取 `INODE_ITEM`、`DIR_INDEX`/`DIR_ITEM` 与内联/常规 `EXTENT_DATA`，并支持 `btrfs info`、`btrfs subvols` 与 `btrfs inspect <path>` 深度剖析。

### 关键排障与架构加固记录

- **M2 受保护 16 KiB 任务栈实时捕获 4 KiB 栈缓冲区溢出**：首次运行 M3a 自检时，IST1 `#DF` 立即在 `rsp=0xfffff00010008f98`（精准落入 TID 1 栈底未映射 Guard Page）捕获栈溢出，定位为 `ext4.rs`/`vfs.rs`/`selftest.rs` 中多层调用链叠加 `[0u8; 4096]` 栈数组超过 16 KiB。将全部 4 KiB 块缓冲区与 `RamDisk`/`OverlayBlockDevice` 页存储改为堆分配 `Vec<u8>`（`vec![0u8; 4096]`）后，所有文件系统深层路径栈开销降至数百字节级，彻底根除内核栈溢出隐患。
- **Btrfs `csum_type` 字段偏移修正**：初版将 `btrfs_super_block::csum_type` 误读为 `0xC8`，实际 Linux 规范偏移为 `0xC4`（`0xC6` 为 `root_level`，`0xC7` 为 `chunk_root_level`），经 `mkfs.btrfs` 镜像字节核验修正后，Superblock 与全部 95 个已访问 B-Tree 节点 CRC32C 一次性 100% 匹配通过。
- **QEMU `-M q35` 遗留 ATA PIO 硬盘挂载方式**：QEMU q35 默认主板控制器为 ICH9 AHCI，冒烟脚本通过 `-device isa-ide,id=ide0` + `bus=ide0.0,unit=0`（可写 `ext4.img`）与 `unit=1`（`snapshot=on` 只读 `btrfs.img`）提供标准 `0x1F0` ATA PIO 通道，使 VexelOS 同时在真实物理 ATA 通道与零硬盘 ISO-Only（模拟零配置 VMware）双路径下均获得完整验证。

### M3a 实测验证摘要

- [x] **零警告构建、ISO 合规与 ELF 隔离**：`prod` 与 `smoke` 均 `--locked` 零警告编译（零新增外部 crate）；`make verify-iso` 产出 `build/vexel-os.iso`（`30,107,648` 字节，SHA-256 `d5f63bb5325af7795e7cc0b0851f838c1579bcfb693be84c930b04c0dfa4e3b6`），BIOS+UEFI El Torito、`/notices/`（`LICENSE`、`LICENSE-DOCS.md`、`THIRD_PARTY.md`）与 `/boot/{vexel-os,initrd.tar,ext4.img,btrfs.img}` 齐全；生产 ELF 经 `objdump -d` 与 `strings` 核验零 `xmm`/`ymm`/`zmm`/`crc32` 指令、零 `qemu_exit`/`[SMOKE]`/`0xf4`；`make test-smoke` 前后生产 ISO SHA-256 严格一致。
- [x] **全量冒烟测试通过（35/35 标记，退出码 33）**：
  - **BIOS + ATA PIO (`ata0`/`ata1`)**：全部 M1 + M2 + M3a 35/35 标记通过，退出后对 VexelOS 写入并刷盘的真实 ATA `ext4` 磁盘执行 **`e2fsck -fn` 退出码 0（零错误、零警告，`20/2048 files, 1187/2048 blocks`）**，`debugfs` 确认持久化文件与 24 KiB depth-1 Extent 树文件完整落盘。
  - **UEFI/OVMF + ATA PIO (`ata0`/`ata1`)**：全部 35/35 标记通过，退出后 **`e2fsck -fn` 退出码 0（零错误、零警告）**，`btrfs check --readonly` 退出码 0。
  - **UEFI ISO-Only（零外挂 ATA 硬盘，模拟 VMware 零配置单 ISO）**：无挂起快速跳过浮空 ATA 总线，无缝回退 `limine-ramdisk`，256 MiB QEMU 内存剩余 Buddy 可用内存 `177 MiB`，全部 35/35 标记退出码 33 通过。
  - **无串口 `-serial none`（BIOS + UEFI）**：双模式均以退出码 `33` 干净通过。
- [x] **双缓冲 GOP 控制台视觉核验**：[`docs/assets/m3a-fs-preview.png`](./assets/m3a-fs-preview.png)（`1280x800`）已抓取并人工目检，清晰展示 `VexelOS v0.4.0-m3a` 顶部状态栏、`cache bench`、`/proc/mounts`、`ls /mnt/ext4`、`ext4-journal-demo`、`btrfs inspect /docs/large-extent.txt`（Depth=2、3 个已校验 CRC32C 节点与物理 Extent 映射）及实时 `/proc/cacheinfo`。

### Astra M3a 跨模型只读交叉审查与全面安全加固（10 P0 + 6 P1 + 3 P2）

在 M3a 主体提交（`80fcc3c`）后，引入独立跨模型只读审查（`Astra`）覆盖启动安全、`ext4` 特性/算术/Extent/JBD2 WAL 与重放、`Btrfs` 节点/Chunk/子卷、多任务锁纪律、ATA PIO 规范、页缓存边界/刷盘、`boot.rs`/`vfs.rs`/`initrd.rs` 与冒烟覆盖。全部 **10 项 P0 + 6 项 P1 + 3 项 P2** 发现均已完成架构级整改并通过全量实测：

- **支持的文件系统子集声明（明确边界）**：
  - **`ext4` RW 支持子集**：`block_size == 4096`、`first_data_block == 0`、`inode_size ∈ {128, 256}`、32-bit BGDT (`desc_size == 32`)、必选 `EXT4_INCOMPAT_EXTENTS` + `EXT4_INCOMPAT_FILETYPE`、允许 `ro_compat ⊆ {SPARSE_SUPER, LARGE_FILE, HUGE_FILE, DIR_NLINK, EXTRA_ISIZE}`、线性目录（非 `DIR_INDEX`/HTree）、已初始化位图（无 `BG_INODE_UNINIT`/`BG_BLOCK_UNINIT`）、标准 JBD2（`incompat ⊆ {REVOKE, 64BIT}`，无 JBD2 校验和）。超出 RW 白名单但无未支持 `incompat` 且日志干净的卷自动只读挂载；含未支持 `incompat`（如 `64bit`/`inline_data`/`encrypt`）或只读/不支持卷上的脏日志直接拒绝挂载（绝不修改 `s_start`），启动路径自动回退至 Limine 模块 RAMDisk。
  - **`Btrfs` RO 支持子集**：单设备本地卷（`num_devices == 1`）、`csum_type == 0`（Castagnoli CRC32C）、`nodesize/sectorsize ∈ {4096..=65536}` 2 次幂、仅允许 `SINGLE`（1 stripe）与 `DUP`（2 stripes）Chunk Profile（明确拒绝条带/RAID/多盘）、未压缩 `INLINE`/`REG`/`PREALLOC` Extent、真实子卷（`objectid == 5 || objectid ∈ [256..=u64::MAX-255]`，如实解码 `BTRFS_ROOT_SUBVOL_RDONLY`）。

- **核心加固落地清单**：
  1. **生产启动磁盘零误改与 ATA 挂载失败优雅回退（P0 #1，`main.rs`、`selftest.rs`、`drivers/block.rs`、`fs/mod.rs`）**：
     - 将全部破坏性/测试样本依赖的 M3a FS 自检严格门控于 `#[cfg(feature = "qemu-test")]`，生产启动绝不向任意真实用户磁盘写入、截断或删除文件。
     - `block.rs` 保留全部 ATA 候选设备与 Limine 回退切片；`fs::init()` 按序尝试物理 ATA 挂载，遇损坏或未支持特性（如带 `64bit,metadata_csum` 的宿主盘）时清理缓存并无缝回退至 `ram-ext4`/`ram-btrfs`，实测未支持 ATA 镜像 SHA-256 前后 100% 一致且平稳抵达 `vexel>`。
  2. **`ext4` RW 白名单、几何受检、Extent 加固、未写入区间、满叶内部空洞分裂、原地截断与类型安全（P0 #2/#5/#6/#7/#8/#9，`fs/ext4.rs`、`shell.rs`）**：
     - 完整实现特性白名单、设备容量/位图/BGDT/Inode 表受检几何校验及 64 位物理块释放范围+受保护元数据区校验（杜绝 48-bit -> 32-bit 截断误释放）。
     - `parse_extent_header` / `validate_extent_node` 强制约束 `eh_max <= phys_max`（Inode 4 / 外部块 340）、`child.depth == parent.depth - 1`、键有序无重叠、物理区间合法与 `1024` 节点访问预算。
     - 完整支持未写入区间（`ee_len > 32768`）：读路径严格返全零绝不泄露旧盘字节，写路径先填零再局部写入并切分/转为已初始化；修复满叶（340 条）内部逻辑空洞分裂，改为按排序中点切分为互不相交的两段键域并支持 depth `0 -> 1 -> 2` 升级。
     - 拒绝超出 `u32::MAX` 逻辑块的不可表示写/截断偏移；`write_at` 两阶段预检/分配并预留树分裂块余量，遇 `ENOSPC` 干净回滚零块泄漏；`truncate` 改为原地树修剪释放（零全文件前缀缓冲）；`shell.rs` `cmd_cat` 改为固定 4 KiB 流式分块输出（规避 16 MiB 缓冲撞 4 MiB SLUB 上限）。
     - 目录空性检查（`dir_validate_and_is_empty`）直接基于校验过的原始字节（绝不跳过非 UTF-8 或畸形项）；`unlink` 在删目录项前完整预检目标布局与 Extent 树（同时兼容快速符号链接）；常规文件 I/O 严格限定 `S_IFREG`（杜绝将快速符号链接内联字节误解为块地址）。
  3. **JBD2 严格 WAL 持久化顺序与双阶段硬化重放（P0 #3/#4，`fs/ext4.rs`、`fs/page_cache.rs`）**：
     - 事务内所有脏元数据页均经 `page_cache::write_block_pinned` / `write_bytes_pinned` 钉扎，杜绝缓存淘汰或 `sync_all` 在日志提交前写回主页；提交严格按 `data=ordered 刷盘 -> 多描述符/日志数据直写+flush -> 提交块直写+flush -> 发布 s_start+flush -> 解钉写回主页+flush -> 推进 s_sequence/清零 s_start+flush` 执行。
     - `replay_journal` 校验 `s_first`/`s_start`/`s_maxlen` 与环边界，拒绝未支持日志特性（如 `CSUM_V2/V3`/`ASYNC_COMMIT`）且绝不修改 `s_start`；采用双阶段先全量预检（支持多描述符块、`REVOKE` 撤销块与 `ESCAPE` 转义块、目标块范围校验）再安装重放。
  4. **`Btrfs` B-Tree/Chunk 白名单与真实 RW/RO 子卷镜像（P0 #10、P1 #4、P2 #1，`fs/btrfs.rs`、`scripts/gen-disk-images.sh`）**：
     - 严格先验 `header + nritems * item_size <= nodesize` 再做任何分配，校验叶子载荷严格位于 item table 之外、`child_level == parent_level - 1`、环路唯一性、`fsid` 与 `512` 节点预算；Chunk 白名单仅允许本地单盘 `SINGLE`/`DUP` 并校验全部 stripe 记录与 `[logical, logical+len)` 全区间边界。
     - `scripts/gen-disk-images.sh` 升级生成包含真实 `ROOT_ITEM` + `ROOT_REF` + `ROOT_BACKREF` + 跨子卷 `DIR_ITEM/DIR_INDEX` 的 `/subvol_rw`（RW, id=256）与 `/snap_ro`（RDONLY, id=257）两颗真实子卷（兼容 Ubuntu 24.04 `btrfs-progs v6.6.3` 并自动适配支持 `--subvol` 的新版），且即时通过 `btrfs check --readonly`；`btrfs.rs` 排除全部内部元数据树（含 `DATA_RELOC_TREE`）并如实解码 `BTRFS_ROOT_SUBVOL_RDONLY`。
  5. **任务上下文开中断锁、ATA PIO 规范合规与页缓存边界/刷盘追踪（P1 #1/#2/#3，`sync/rt_mutex.rs`、`drivers/ata.rs`、`drivers/block.rs`、`fs/page_cache.rs`）**：
     - 新增 `TaskMutex<T>`（多任务启动后使用支持 PIP 的开中断 `RtMutex<T>`，早期单线程引导安全回退），替换 ATA 通道锁、`RamDisk`/`OverlayBlockDevice`、`Ext4Fs` 与页缓存外层 I/O 锁；`PAGE_CACHE` 自旋锁仅用于纳秒级内存查表与拷贝，所有磁盘读写/刷盘均在锁外开中断并钉扎帧执行，确保 PIT 时钟与 PS/2 中断永不被慢速磁盘阻塞。
     - `ata.rs` 校验 `IDENTIFY` word 0/49/106/117..118（LBA 能力与 512B 逻辑扇区）、按 LBA28/LBA48 任务寄存器上限钳位容量、发命令前严格等待 `DRDY` 并在超时时直接失败、且在 `BSY=1` 期间绝不检查 `ERR`/`DF`。
     - `page_cache.rs` 先验字节/扇区范围与尾页有效字节边界，持久追踪跨淘汰的每设备 `pending_flush` 直至 `dev.flush()` 成功，明确分离 `invalidate_clean_device` 与 `discard_device`。
  6. **`boot.rs`、`vfs.rs`、`initrd.rs` 与扩展冒烟验证（P1 #5/#6、P2 #2/#3）**：
     - `boot.rs` 私有化原始模块地址与长度，仅在可信 Limine 协议边界经非空/HHDM/无回绕校验后构造 `&'static [u8]`；`vfs.rs` 逐分量校验中间目录、拒绝 `.`/`..` 作为 `unlink`/`rmdir` 目标、释放 `MOUNTS` 锁后再调用文件系统回调、提供 `resolve_from` 显式隔离根解析器；`initrd.rs` 在原始 `&[u8]` 上解析八进制、校验 512B 对齐/填充/EOF 并拒绝 `..` 路径穿越。

- **M3a 加固后全量复验结果**：
  - **零警告构建、ISO 合规与 ELF 隔离**：`prod` 与 `smoke` 均 `--locked` **0 warnings** 编译（零新增外部 crate）；`make verify-iso` 产出 `build/vexel-os.iso`（`30,154,752` 字节，SHA-256 `d2b8a8e9a1aa10a644d880dd6739fb8329ecce7ab58d72789eb7f84159067f6b`），BIOS+UEFI El Torito 与 `/notices/` 齐全；生产 ELF 经 `objdump -d` / `strings` 确认 `xmm=0, crc32=0, out_f4=0, mov_f4=0, smoke=0`；`make test-smoke` 前后生产 ISO SHA-256 完全一致。
  - **全量冒烟测试通过（38/38 标记，退出码 33）**：BIOS+ATA、UEFI+ATA、UEFI ISO-Only、BIOS `-serial none` 与 UEFI `-serial none` 五模式全过；一次性临时 ATA `ext4` 盘退出后 **`e2fsck -fn` 退出码 0（`22/2048 files, 1533/2048 blocks`）**，且 `debugfs` 验证 `verified.txt`、`extent_depth1_a.bin` (`24576B`)、`unwritten.bin` (`12288B`)、`interior_split.bin` (`2777096B`，340->341 满叶内部空洞对称分裂) 完整落盘，干净基线夹具毫发无损；**`btrfs check --readonly` 退出码 0（`found 81920 bytes used, no error found`）**，验证 `subvols=3 (root_refs=2, rw+ro verified)` 与 231 个已校验 B-Tree 节点。
  - **生产启动防误改与回退实测**：挂载带未支持 `64bit,metadata_csum` 特性的 ATA `ext4` 盘启动生产 ISO，内核干净告警回退至 `ram-ext4(limine-ramdisk)` 并直接进入 `vexel>`，原 ATA 镜像 SHA-256 前后 100% 保持不变。

---

## M3b：Ring 3 `SYSCALL/SYSRET`、每进程 PML4/PCID/VMA、静态 ELF64、CoW `fork()` 与 Capsicum 能力描述符

- **日期**：2026-12-08
- **目标**：在不引入任何新增外部 Cargo crate（仅 `core` + `alloc` + 既有 `limine`/`bitflags`）的前提下，完整实现硬件隔离的 Ring 3 用户态执行环境、每进程独立地址空间与 Copy-on-Write `fork()`、FreeBSD Capsicum 风格能力文件描述符与安全审计环形缓冲、4 个真实 `no_std` Rust Ring 3 ELF64 用户程序及交互式 Shell 演示命令。

### 关键架构设计与实现

1. **每进程隔离 `AddressSpace`、VMM 多 PML4 与 Buddy 引用计数（`mm/address_space.rs`、`mm/vmm.rs`、`mm/buddy.rs`、`mm/vma.rs`、`mm/addr.rs`）**：
   - `vmm.rs` 在 `mm::init()` 锁定主内核 PML4（含 `IST1` 所在 `PML4[480]`），新增显式 PML4 参数化接口（`map_4k_in`、`try_map_4k_in_from_pf`、`try_remap_cow_4k_in_from_pf`、`remap_cow_4k_in`、`walk_va_in`、`clone_higher_half_into`、`clone_user_pages_cow`、`destroy_user_address_space`）。
   - `address_space.rs` 为每个用户进程分配独立低半区 PML4（`0..256` 完全隔离、`256..512` 克隆内核高半区）、独立 12-bit PCID（`1..=4095`，分配/释放均经 `invalidate_pcid` 强制 `NOFLUSH=0` 刷新，PCID `0` 保留给内核线程）与私有 `VmaMap`；`Drop` 仅遍历用户半区 `0..256`，经 `buddy::dec_page_refcount_and_free` 递减叶帧引用计数（归零方回收至 Buddy，确保 CoW 共享页为存续进程保留），先失效 PCID 与 TLB 再归还用户 PT/PD/PDPT/PML4 帧。
   - `Task` 直接持有 `pml4_phys`、`pcid` 与 `Option<Arc<UserProcess>>`；调度器 `switch_locked` 在上下文切换时无锁同步 `CR3`（`vmm::switch_cr3`）、`TSS.RSP0`、每 CPU `SYSCALL` 内核栈顶与无锁 `#PF` 进程镜像 `CURRENT_USER_PROC_PTR`。
2. **`SYSCALL/SYSRET`、对称 `swapgs` 与 Ring 3 异常隔离（`arch/syscall.rs`、`arch/idt.rs`、`user/syscall.rs`）**：
   - 启用 `IA32_EFER.SCE`，按 M1 `SYSRET` 序 GDT 配置 `IA32_STAR`（`0x08`/`0x10` -> `0x18|3`/`0x20|3`）、`IA32_LSTAR` 与 `IA32_FMASK`；严格维护 Ring 0 (`GS_BASE=&PER_CPU`) / Ring 3 (`KERNEL_GS_BASE=&PER_CPU`) 对称 `swapgs` 不变式（覆盖 `SYSCALL` 入口、`SYSRET`/`iretq` 出口与 `trap_common_stub` 中 `(cs & 3) == 3` 的全部硬件中断与异常）。
   - `syscall_entry` 在受保护内核栈上保存 128 字节完整 `SyscallFrame` 并在 `sysretq` 前强制执行 **CVE-2012-0217 规范地址（`rcx < 0x0000_8000_0000_0000`）与 `RFLAGS`（`IF=1, IOPL=0`）校验**，异常帧拦截审计或经 `return_to_usermode_iretq` 安全降级返回。
   - 升级 `#PF` 与 `0..=31` 异常处理：Ring 3 `P=1 && W=1` 命中 `COW|WRITE` VMA 时按 `refcount==1` 就地晋升或 `refcount>1` 拷贝新 4 KiB 帧并重映射 + `invlpg`；`P=0` 命中 `DEMAND` VMA 时懒分配零页；非法用户态内存访问（含越界读内核地址 `0xffff_8000_0000_0000`）绝不停机内核，释放 `PfDepthGuard` 后记录结构化 `USER_FAULT` 审计事件并仅终止违规进程（退出码 `-11` `SIGSEGV`）。
   - 提供安全跨特权级拷贝 `uaccess`（`copy_from_user` / `copy_to_user` / `copy_user_str`），逐页验证用户边界与 VMA/页表权限（自动透明触发 Demand Paging 与 CoW）并经内核 HHDM 完成拷贝。
   - 实现 15 个精炼系统调用：`SYS_READ (0)`、`SYS_WRITE (1)`、`SYS_OPEN (2)`、`SYS_CLOSE (3)`、`SYS_STAT (4)`、`SYS_MMAP_ANON (9)`、`SYS_YIELD (24)`、`SYS_SLEEP (35)`、`SYS_GETPID (39)`、`SYS_FORK (57)`、`SYS_EXIT (60)`、`SYS_WAITPID (61)`、`SYS_CAP_DERIVE (200)`、`SYS_CAP_REVOKE (201)`、`SYS_CAP_RIGHTS (202)`。
3. **FreeBSD Capsicum 风格能力描述符与安全审计环形缓冲（`user/cap.rs`）**：
   - 实现 `CapRights`（`READ | WRITE | EXEC | STAT | DERIVE | REVOKE`）与全局能力派生树 `CAP_TREE`：`CAP_DERIVE` 强制单调衰减（`parent.rights & mask`）；`CAP_REVOKE` 迭代 DFS 级联吊销目标句柄及其全部传递派生后代（跨同进程与 `fork()` 子进程生效）；进程退出/关闭 FD 时自动剪枝死亡节点实现零泄露。
   - 实现 64 项定长静态安全审计环形缓冲区（零堆分配、`#PF` 非阻塞安全写入），记录派生、吊销、`EACCES`、`EREVOKED`、`USER_FAULT` 与 `SYSRET_BLK` 事件。
4. **静态 ELF64 加载器与 4 个真实 `no_std` Rust Ring 3 二进制（`user/elf.rs`、`user/`、`scripts/`）**：
   - `elf.rs` 严格校验 ELF64 头、检查算术边界、强制 **`W^X`**（拒绝 `PF_W|PF_X`，非可执行段置 `NX`）、校验 `e_entry` 落于可执行段、自动零填充 `.bss` 并映射带 4 KiB 未映射 Guard Page 的 16 KiB 用户栈。
   - 新增工作区成员 `user/`（零外部依赖、`user/linker.ld` 链接于 `0x0040_0000`、严格 `W^X` 分段、零 XMM/x87 指令），构建 4 个真实 ELF64 打包入 `/boot/initrd.tar` `/bin/`：`/bin/hello.elf`、`/bin/cow_demo.elf`、`/bin/cap_demo.elf`、`/bin/fault_demo.elf`。
   - `shell.rs` 新增 `exec <path>`、`demo cow`、`demo cap`、`demo fault` 与 `audit` 命令。

### 关键排障记录

- **工作区 `user/` Thin LTO `Code Model` 冲突**：`x86_64-unknown-none` 预编译 `core` 使用 `code-model=kernel`，而用户态程序位于低半地址 `0x0040_0000`（`code-model=small`），开启 Thin LTO 时 LLVM 报模块标志冲突。在 `scripts/build-iso.sh` 仅针对 `user/` 构建设置 `CARGO_PROFILE_RELEASE_LTO=false` + `-C code-model=small` 后零警告编译通过，且全部 4 个用户 ELF 均验证 `xmm=0, x87=0`。
- **`SYS_EXIT` 发散路径 (`-> !`) 栈上 `Arc<UserProcess>` 未析构导致的 32 帧泄露**：M3b `cow_demo` 零帧泄露自检首次运行即精准捕获 `before=57025, after=56993 (leaked=32)`；定位为 `syscall_dispatch` 局部变量 `proc: Arc<UserProcess>` 在调用 `-> !` 的 `terminate_current_user_task` 时不会展开栈帧，导致 `Arc` 引用计数恒残留为 1、`AddressSpace::drop` 未触发。在 `SYS_EXIT` 分支显式调用 `drop(proc)` 后，父子进程全部 32 帧（PML4 + 页表 + ELF + 栈 + Demand/CoW 帧）100% 回收，`leaked_frames=0` 精确通过。

### M3b 实测验证摘要

- [x] **零警告构建、ISO 合规与 ELF 洁净核验**：`vexel-user`、`vexel-kernel` prod 与 smoke 均 `--locked` **0 warnings** 编译（零新增外部 crate）；`make verify-iso` 产出 `build/vexel-os.iso`（`30,306,304` 字节，SHA-256 `f23a40e379b79fcf398d1b4beefa2881cf1d8a198698b1cd115ad5cbfeb77867`），BIOS+UEFI El Torito 与 `/notices/` 完整；生产内核 ELF 确认 `xmm=0, crc32=0, out_f4=0, smoke=0`，4 个用户 ELF 均确认 `xmm=0, x87=0`；`make test-smoke` 前后生产 ISO SHA-256 严格一致。
- [x] **全量冒烟测试通过（46/46 标记，退出码 33）**：BIOS+ATA、UEFI+ATA、UEFI ISO-Only、BIOS `-serial none` 与 UEFI `-serial none` 五模式全过：
  - `ELF64 Loader Hardening` 拒绝 `W^X` 与内核越界段且零帧泄露；
  - `/bin/hello.elf` Ring 3 执行 18 次系统调用（`getpid` + `/README.txt` + `/proc/meminfo`）退出码 `0`；
  - `/bin/cow_demo.elf` 实测 `demand_pf=+2, cow_pf=+3`，父子值严格隔离（`0x564558454c5f434f` vs `0x4348494c445f4f4b`），退出码 `0` 且 **`leaked_frames=0`**；
  - `/bin/cap_demo.elf` 验证 `/mnt/ext4/cap_test.txt` 写入、`CAP_DERIVE(READ|STAT)` 拒绝写入 (`EACCES=-13`) 与 `CAP_REVOKE` 级联拒绝读写/属性查询 (`EREVOKED=-128`)，退出码 `0` 且审计记录匹配；
  - `/bin/fault_demo.elf` 非法读取 `0xffff_8000_0000_0000` 被安全捕获并终止为 `-11` (`SIGSEGV`)，内核健康且 **`leaked_frames=0`**；
  - Post-QEMU `e2fsck -fn` 退出码 `0`（含 `/cap_test.txt` 18B 持久化核验），`btrfs check --readonly` 退出码 `0`。
- [x] **实时 UEFI `sendkey` 交互与 GOP 控制台视觉核验**：[`docs/assets/m3b-ring3-preview.png`](./assets/m3b-ring3-preview.png)（`1280x800`）已抓取并人工目检，清晰展示 `VexelOS v0.5.0-m3b` 顶部状态栏及经 PS/2 `sendkey` 实时执行的 `exec /bin/hello.elf`、`demo cow`、`demo cap`、`demo fault` 与 `audit`（6 条结构化安全审计日志）完整输出。

### Astra M3b 跨模型只读交叉审查与全面安全加固（4 P0 + 9 P1 + 5 P2）

在 M3b 主体提交（`99e17e7`）后，引入独立跨模型只读审查（`Astra`）覆盖 Ring 3 返回帧/特权切换、每进程资源配额、Capsicum 派生树与文件句柄模型、硬件 FP/SIMD 隔离、IST 异常安全、TCB 堆闭包生命周期、`waitpid` 语义、ELF64 解析边界、`AddressSpace` 销毁与 `uaccess` 锁纪律及产物自动化洁净检查。全部 **4 项 P0 + 9 项 P1 + 5 项 P2** 发现均已完成整改并通过全量实测：

1. **统一用户态返回帧校验与清洗（P0 #1 + P2 #1，`arch/syscall.rs`、`user/syscall.rs`、`arch/idt.rs`）**：
   - 在 `arch/syscall.rs` 建立唯一权威校验原语 `sanitize_user_frame(rip, rsp, rflags)`，统一覆盖 `sysretq`、`fork()`/ELF `iretq` 与全部 Ring 3 IDT 返回路径：严格要求规范低半用户 `RIP < USER_LIMIT` 与 `RSP < USER_LIMIT`，按显式白名单掩码 `USER_RFLAGS_ALLOW_MASK`（`CF|PF|AF|ZF|SF|DF|OF|ID`）清洗 `RFLAGS` 并强制置位 `bit1 | IF`（剥离 `IOPL`/`TF`/`NT`/`RF`/`VM`/`AC`/高位保留位）。
   - 所有校验均在受信任内核栈、执行 `swapgs`/`sysretq`/`iretq` **之前**完成；非法返回地址或非法用户 `RSP` 仅干净终止违规 Ring 3 任务（`-11`）并记入 `SYSRET_BLK` 审计，绝不在 CPL0 故障或破坏 `GS_BASE`。
2. **每进程配额、零快照 `fork()` 与固定 4 KiB 分块 I/O（P0 #2 + P2 #2，`mm/address_space.rs`、`mm/vma.rs`、`mm/buddy.rs`、`mm/vmm.rs`、`user/syscall.rs`）**：
   - 强制每进程资源配额：`MAX_USER_VMAS = 64`、`MAX_USER_RESIDENT_PAGES = 2048`（8 MiB），并在用户页帧及用户页表分配中通过 `KERNEL_BUDDY_HEADROOM_FRAMES = 256`（1 MiB）保留 Buddy 内核安全余量，超限优雅返回 `ENOMEM` 而绝不触发 OOM Panic。
   - `VmaMap::iter()` 供 `AddressSpace::clone_cow()` 直接零快照遍历 VMA，消除 `fork()` 期间构造临时 `Vec<VmaArea>` 快照。
   - `SYS_READ`/`SYS_WRITE` 改为栈上固定 `4 KiB` 分块中转缓冲（`IO_BOUNCE_SIZE = 4096`），消除每次系统调用的 `64 KiB` SLUB 堆分配；`SYS_MMAP_ANON` 严格拒绝 `PROT_NONE (0)` 及未知保护位返回 `EINVAL`。
3. **Capsicum 树配额、有界遍历、稳定 `OpenFile` 描述与无副作用 `SYS_OPEN`（P0 #3 + P1 #7/#8，`user/cap.rs`、`user/syscall.rs`、`fs/vfs.rs`、`fs/ext4.rs`）**：
   - 强制全局节点上限 `MAX_CAP_NODES = 512` 与最大派生深度 `MAX_CAP_DEPTH = 16`（先验后发布）；`revoke_cascade`/`prune_dead_bounded`/`release` 全部改为固定栈数组有界迭代遍历与剪枝（零堆分配、无递归、无长关中断垄断）。
   - 每个打开 FD 绑定稳定 `OpenFile = Arc<TaskMutex<OpenFileInner>>`（持有不可变挂载实例 `Arc<dyn Filesystem>`、`rel_path`、`ino` 及受可休眠 `RtMutex` 串行化的游标偏移），跨 `fork()` 安全共享并经 `stat_bound`/`read_bound`/`write_bound` 校验稳定 Inode 身份，彻底消除路径替换重定向与并发偏移竞态。
   - `SYS_OPEN` 直接对原始用户路径执行 `vfs::resolve_from` 逐分量校验（保留中间目录与末尾 `/` 检查），在任何变更前先拒绝只读挂载点写/创建/截断（`EROFS`），并先预留 FD 槽位与能力令牌再创建/截断文件，确保 `EMFILE` / 配额满零副作用。
4. **硬件 Ring 3 FP/SIMD 陷阱策略（P0 #4，`arch/cpu.rs`、`arch/idt.rs`、`sched/switch.rs`、`sched/mod.rs`）**：
   - 在 `arch/cpu.rs` 永久强制置位 `CR0.TS=1, CR0.EM=1, CR0.MP=1` 并清零 `CR4.OSFXSR=0, CR4.OSXMMEXCPT=0, CR4.OSXSAVE=0`，调度上下文切换全程保持（零 `clts`）。任何 Ring 3 任务执行 x87（`#NM` vector 7）或 SSE/SIMD（`#UD` vector 6）均确定性被内核捕获并仅终止违规进程（`-4 SIGILL`），杜绝跨进程浮点状态泄露。
5. **独立 `#NMI` / `#MC` / `#DF` 非调度 IST 诊断桩（P1 #1，`arch/idt.rs`、`serial.rs`）**：
   - 为 `#NMI`（vector 2, IST2）、`#DF`（vector 8, IST1）与 `#MC`（vector 18, IST3）提供独立无 `swapgs` 的 `ist_diag_stub` 与无锁串口输出 `serial::write_diag_raw`，绝不在 IST 栈上调用调度/任务退出，亦绝不因打断 `swapgs` 切换窗口而破坏 `GS_BASE`。
6. **消除每次 Spawn/`fork()` 128 字节堆闭包泄露（P1 #2，`sched/task.rs`、`sched/mod.rs`、`user/mod.rs`、`user/syscall.rs`）**：
   - 在 `Task` TCB 中内联存储 `initial_user_frame: Option<UserEntryFrame>`，`task_entry_trampoline` 在跳入 `return_to_usermode_iretq` 前将其 `.take()` 至受保护内核栈，彻底消除发散路径遗弃的 128B `Box<dyn FnOnce()>` 闭包泄露。
7. **`waitpid` 归属、全宽 PID、僵尸保留与通配子进程唤醒（P1 #3，`user/mod.rs`、`user/syscall.rs`、`sched/mod.rs`、`sched/task.rs`）**：
   - 正 `waitpid(pid)` 经 `Tid::try_from` 严拒 64 位高位截断并强校验直系父子归属；引入 `WaitReason::ChildExit(parent_tid)` 使通配 `waitpid(-1)` 在任意直系子进程退出时即刻唤醒（不阻塞于最老子进程）；拆分 `waitpid_peek_for_parent` 与 `consume_zombie` 确保 `copy_to_user` 返回 `EFAULT` 时保留僵尸退出码；父进程退出时清理名下僵尸并孤儿化尚存子进程。
8. **硬化 ELF64 加载器与显式内联汇编故障探针（P1 #4 + P2 #3/#4，`user/elf.rs`、`user/src/bin/fault_demo.rs`）**：
   - 在跳过 `p_memsz == 0` 之前校验 `p_filesz <= p_memsz`；拒绝 `PT_INTERP`/`PT_DYNAMIC`；要求 `e_entry` 严格落于某可执行 `PT_LOAD` 字节区间 `[p_vaddr, p_vaddr + p_memsz)`（排除页对齐填充区）；强制累计段页预算 `MAX_ELF_TOTAL_PAGES = 512`（2 MiB）。
   - `fault_demo.rs` 改用单条显式内联汇编 `mov rax, [rax]`（`inout("rax") 0xffff_8000_0000_0000u64 => _`），反汇编确认位于 `0x400020` 不可被编译器优化。
9. **任务上下文零堆分配 `AddressSpace` 销毁、严格 `uaccess` 页钉扎与 Fail-Closed NX（P1 #5/#6/#9，`mm/vmm.rs`、`mm/address_space.rs`、`user/uaccess.rs`、`sched/mod.rs`）**：
   - 分离 `user_reap_queue`，确保用户 `AddressSpace` 仅在开中断任务上下文 `reap_exited()` 中销毁（绝不在 PIT IRQ0 内运行）；`destroy_user_half_locked` 先失效 PCID 与 TLB 再释放叶帧与页表帧，全程零堆分配（移除全部临时 `Vec`）并显式检测/处理任何用户 2M 大页叶项；`map_2m` 拒绝 `PageFlags::USER`。
   - `uaccess` 每 4 KiB 拷贝步全程持有 `AddressSpace` 锁钉扎物理页（`copy_user_str` 改用 256B 栈缓冲零持锁堆分配）；CoW 仅当 `refcount == 1` 时就地晋升（`refcount == 0` 报错拒绝），`#PF` 遇锁争用延迟归还引用经无锁队列在任务上下文排空；无 `EFER.NXE` 时 fail-closed 拒绝创建 Ring 3 进程。
10. **自动化 ISO/ELF/指令集与合规产物检查（P2 #5，`scripts/verify-iso.sh`、`Makefile`）**：
    - `make verify-iso` 升级调用只读脚本 `scripts/verify-iso.sh`，自动化核验 BIOS+UEFI El Torito、`/notices/` 字节级一致性、生产内核 ELF（`xmm=0 crc32=0 out_f4=0 mov_f4=0 smoke=0`）与全部用户 ELF（静态 `W^X`、`xmm=0 x87=0`）。

- **M3b 安全加固后全量复验结果**：
  - **零警告构建与自动化产物洁净**：`vexel-user`、`vexel-kernel` prod 与 smoke 均 `--locked` **0 warnings** 编译（零新增外部 crate）；`make verify-iso` 全部自动断言通过，产出 `build/vexel-os.iso`（`30,326,784` 字节，SHA-256 `a3d215f512b4ae0bc634b1e7673c726465e8e0a272e26bac29a14ea937f73ce2`），`make test-smoke` 前后生产 ISO SHA-256 严格一致。
  - **全量冒烟测试通过（50/50 标记，退出码 33）**：BIOS+ATA、UEFI+ATA、UEFI ISO-Only、BIOS/UEFI `-serial none` 五模式全过，新增 4 项安全加固回归全绿：
    - `Ring 3 Spawn/Fork Zero-Leak (4x hello+cow)`：重复派生与 `fork()` 后 **SLUB 活跃对象 (`86==86`/`144==144`) 与 Buddy 空闲帧 (`57005==57005`/`44776==44776`) 双零泄露**；
    - `waitpid & Syscall Hardening`：非子进程/64位截断拒绝 (`ECHILD`)、通配 `waitpid(-1)` 快子进程先唤醒、`EFAULT` 僵尸保留重取退出码 `42`、`PROT_NONE`/未知位拒绝 (`EINVAL`) 全通过；
    - `Capsicum Quotas`：`max_depth=16` 与 `max_nodes=512` 精确拦截，有界吊销与剪枝零泄露；
    - `Ring 3 FP/SIMD Trap & Return-Frame Containment`：`CR0.TS=1` 下 x87 `#NM (-4)`、SSE `#UD (-4)`、内核态非法 `RSP` 系统调用返回 (`-11`) 与非规范 `RIP` `iretq` 返回 (`-11`) 均安全隔离零泄露；
    - Post-QEMU `e2fsck -fn` 退出码 `0`，`btrfs check --readonly` 退出码 `0`。
  - **实时 UEFI `sendkey` 交互与 GOP 目检**：`make screenshot` 实时 UEFI `sendkey` 驱动 `exec /bin/hello.elf`、`demo cow`、`demo cap`、`demo fault`（精确在 `rip=0x400020` 内联汇编处捕获 `-11`）与 `audit` 全部通过并已目检 [`docs/assets/m3b-ring3-preview.png`](./assets/m3b-ring3-preview.png)。

---

## 2026-12-09 · M4 克制式 4 面板 GOP 遥测 HUD 与可复现定量微基准套件

### 目标与收敛原则
- 保持 **克制、清晰、零臃肿、100% 面向操作系统原理**：无复杂窗口系统、无花哨动画、不改变 M1–M3 内核语义，所有 HUD 视图直接只读消费既有 M1–M3 遥测快照与零堆分配环形缓冲区。
- 重点打造 **可复现 `RDTSC` 全栈微基准套件（`bench-all` + `make bench` + [`docs/BENCHMARKS.md`](./BENCHMARKS.md)）** 与 **4 张 1280×800 高对比度 GOP HUD 截图**，直接支撑 M5 设计文档。

### 核心实现与工程要点
1. **开中断 (`IF=1`) 双缓冲帧缓冲渲染与 `TaskMutex` 序列化（`kernel/src/console.rs`, `kernel/src/drivers/ps2.rs`, `kernel/src/mm/vmm.rs`）**：
   - 将全局 `CONSOLE` 锁由 `IrqSpinLock` 升级为任务态阻塞锁 `TaskMutex`（早期单核引导自动回退），确保全屏 1280×800 GOP MMIO 刷屏全程保持 `IF=1`，**绝不持关中断锁刷屏**，彻底避免 PIT 100 Hz 与 PS/2 IRQ1 丢中断。
   - HUD 激活时按需分配独立 4 MiB RAM 后备缓冲（`hud_backbuf`）实现零闪烁渲染，同时完整保留 `vexel>` 控制台滚动历史；退出 HUD（`Esc` / `F5` / `q`）时立即释放 `hud_backbuf` 并零闪烁还原控制台画面。
   - `ps2.rs` 补充 `0x3F -> KeyEvent::Function(5)` 解码；`vmm.rs` 新增无锁原子计数 `split_2m_count()` 记录 2 MiB 大页在线分裂次数。
2. **4 面板 GOP 遥测 HUD（`kernel/src/hud.rs`, `kernel/src/shell.rs`）**：
   - 默认启动保持干净的 `vexel>` 交互式控制台，按 **`F1`–`F4`** 或命令 **`hud <1|2|3|4|off>`** 即刻切换，按 **`Esc` / `F5` / `q`** 瞬时返回；按 ~5 Hz 周期与按键即时刷新，支持 1280×800 默认及 1024×768 / 800×600 安全边界裁剪：
     - **`F1` Memory**：Linux Buddy Order `0..10` 空闲块水平柱状图 + 总量/已用/空闲 MiB + `split/coalesce` 计数 + Linux SLUB `kmalloc-16..2048` 缓存利用率表；
     - **`F2` VMM & Page Table**：可视化 4 级 / 3 级 `walk_va` 硬件页表流水框图（`PML4 -> PDPT -> PD -> PT -> PhysAddr`）与精确解码架构标志徽章（`P/W/U/NX/PS/PAT/G/A/D`），`[Space]/[Tab]` 轮换 5 个预设 VA（Kernel `.text`、`2M HugeDemo`、HHDM、IST1 Stack、IST1 Guard），下方附 VMA 区间表及 Demand/CoW `#PF` 与 2M 分裂计数；
     - **`F3` Scheduler & Sync**：直接消费 1024 项零堆分配跟踪环绘制多泳道横向甘特图（含 `PipInherit`/`PipRestore`/`Boost` 竖线标注）+ 实时任务表 + `[1] RR / [2] MLFQ / [3] EEVDF` 热切换 + `[P]` 现场触发 Mars Pathfinder PIP 对比；
     - **`F4` Storage & Security Audit**：4 KiB Page Cache 命中/失效率与容量条（`[C]` 热切 `LRU`/`Clock`）+ VFS 挂载点与原生 Btrfs `ROOT_REF` 子卷摘要 + 64 项 Capsicum 能力描述符与 Ring 3 故障安全审计环。
3. **可复现 4 大定量微基准套件与自动化报告流水线（`kernel/src/bench.rs`, `user/src/bin/bench_syscall.rs`, `scripts/run-bench.sh`, `Makefile`, `docs/BENCHMARKS.md`）**：
   - 新增 Ring 3 `no_std` ELF64 微基准程序 `/bin/bench_syscall.elf`（`lfence; rdtsc` 纯整数计时，`xmm=0 x87=0 static=ok W^X=ok`），实测 1000 次 `SYS_GETPID` 往返与 4 页 CoW `fork()` 写缺页延迟。
   - `bench-all` 与 `make bench` 顺序执行 4 大套件（Memory 冷 TLB 4K vs 2M + Buddy O0/O9 + SLUB 64B/512B；Scheduler RR/MLFQ/EEVDF + Mars Pathfinder PIP；Storage LRU vs Clock + ext4 128 KiB 顺序读写并彻底清理临时文件；Ring 3 `bench_syscall.elf` + Buddy/SLUB 零泄露核验），由 `scripts/run-bench.sh` 自动驱动生产 ISO（UEFI/OVMF + KVM `-cpu host`）解析真实实测数据写入 [`docs/BENCHMARKS.md`](./BENCHMARKS.md) 并复核 `e2fsck -fn == 0`。

### 关键排障记录
- **`ext4` 删除时间戳 `i_dtime = 1` 被 `e2fsck -fn` 误判为损坏孤儿链表**：M4 `bench-all` 在临时测试文件顺序读写后执行 `unlink + sync_all`，成为退出前最后一个被释放且未被复用的 inode，`e2fsck -fn` 立即捕获 `Inode 24 was part of the orphaned inode list`。根因为原 `ext4.rs::unlink` 写入 `target.dtime = 1`，而 `e2fsck` 将满足 `0 < i_dtime <= s_inodes_count` 的小非零值视作孤儿链表 next-inode 指针。在尚无 CMOS/RTC 墙钟驱动前，现使用固定合成非零删除时间戳（`EXT4_SYNTHETIC_DELETE_DTIME = 1_765_200_000`，适用于当前教学/实验镜像几何的 `s_inodes_count` 范围）合法标记已删除 inode，当前测试镜像下 `unlink` 后的 `e2fsck -fn` 均稳定退出码 `0`。
- **AMD Zen 4 3072-entry L2 STLB 掩盖单次刷新下的 4K vs 2M 差异**：将 `bench.rs` 中 Suite 1 4K vs 2M 对比改为 16 轮交替配对冷 TLB 刷新 + 全周期 512 页指针追逐（Hull-Dobell `next = (cur * 21 + 37) mod 512`），在 KVM `-cpu host` 下以极窄四分位距（IQR=25 ticks）稳定复现硬件大页 TLB 优势。
- **KVM 下 ATA PIO 逐字 VM-Exit 导致 `smoke-test.sh` 341 块测试触及 60s 阈值**：分离 `DOCKER_RUN`（保持 M3b 同款 TCG 使五模式冒烟总耗时约 43s 且提高 `SMOKE_TIMEOUT` 默认至 120s）与 `DOCKER_RUN_KVM`（面向 `make bench` 与 `make screenshot` 自动透传 `/dev/kvm` 测得真实硬件 TSC 与 `SMEP=ON`）。

### Astra M4 跨模型只读交叉审查与全面收口加固（1 P0 + 9 P1 + 4 P2）

在 M4 主体提交（`29105f7` / `2bca46d`）后，引入独立跨模型只读审查（`Astra`）覆盖 `bench-all` 文件安全与门禁、RDTSC 串行化与 TLB 评测方法、Page Cache 公平隔离、HUD 模态/并发/防抖/时间轴/窄屏布局以及 `verify-iso.sh` 字节码扫描器。全部 **1 项 P0 + 9 项 P1 + 4 项 P2** 发现均已完成整改并通过全量实测：

1. **P0-1（消除 `bench-all` 生产数据误删风险，`kernel/src/bench.rs`、`kernel/src/selftest.rs`、`kernel/src/fs/ext4.rs`、`kernel/src/fs/vfs.rs`）**：`bench-all` 移除固定路径 `/mnt/ext4/m4_bench.tmp` 及测试前无条件 `unlink`，改为基于 `TID + 递增序号 + TSC` 独占创建唯一临时文件（依赖 `ext4::create` 对 `AlreadyExists` 的原子排他保护），并在二审收口中将所有 scratch I/O 与清理全部升级为单锁内原子 inode 绑定原语（`write_bound` / `stat_bound` / `read_bound` / `unlink_bound`）；`selftest.rs` 哨兵回归彻底移除前置 `unlink`：先只读 `stat` 检查 `/mnt/ext4/m4_bench.tmp`，若路径已存在（无论文件或目录）绝不删除/覆写并在 `bench-all` 后核验其完整 `stat` 元信息（`ino`/`file_type`/`size`/`mode`/`nlink`/`fs_type`）与前 32 字节内容原样无损，仅当原本 `NotFound` 时才排他自建唯一哨兵并在验证无损后以原子 `unlink_bound(..., created_ino)` 精准清理（`sentinel-safe=ok`）。
2. **P1-1（错误传播统一清理、严格 `NotFound` 校验与 Fail-Closed 门禁，`kernel/src/bench.rs`、`scripts/run-bench.sh`）**：创建 scratch 后的所有 I/O 正常/错误路径统一汇聚到 `unlink + sync_all` 清理并以精确 `Err(VfsError::NotFound)` 核验删除；仅当 4 套件全通过、关键不变量满足且真实 Buddy/SLUB 泄露（含受控 Page Cache 增量净核算 `pc_delta`）严格为 `0` 时才输出 `[BENCH][END] status=ok`；`run-bench.sh` 在任何检查失败时非零退出并拒绝覆写 `docs/BENCHMARKS.md`。
3. **P1-2（严格独立解析存储后端，`scripts/run-bench.sh`、`docs/BENCHMARKS.md`）**：移除缺省 `ata-pio` 回退值，显式分别解析启动日志中的 `ext4=RW(ata-pio)` 与 `btrfs=RO(ata-pio)`（缺失或不匹配直接 fail-closed）；将基准后 `btrfs check --readonly` 精确标注为 base-fixture 只读夹具一致性检查。
4. **P1-3（`Cached VFS/ext4 Read (incl. verify)` 命名、128 位直接 TSC 吞吐核算与 PIT 标定门控，`kernel/src/bench.rs`、`scripts/run-bench.sh`）**：采用 128 位纯整数由 `(total_bytes, cycles, tsc_hz)` 直接计算 `KiB/s`（消除先向下取整微秒导致的 `1,000,000 KiB/s` 量化失真），同步新增 `Unlink + sync_all` 延迟指标；PIT 未标定时省略 `us`/`KiB/s` 仅输出 cycles。
5. **P1-4（Page Cache `LRU` vs `Clock` 严格公平隔离对比，`kernel/src/fs/page_cache.rs`）**：每次对比在独立空白 `PageCache` 实例（`cap=16`、零外部挂载设备占用、复用完全相同的 `pick_unpinned_victim`/`remove_slot_swap` 算法与真实 Buddy 页帧并在结束后全量归还）上执行“8 页热工作集 + 8 页顺序冷扫描”160-op 确定性负载，实测 **LRU 60.0% (`96 hits, 64 misses, 48 evict`)** vs **Clock 45.0% (`72 hits, 88 misses, 72 evict`)**，精确满足 `evictions == misses - capacity` 且零污染全局缓存。
6. **P1-5（4K vs 2M 交替配对指针追逐与完整 RDTSC 串行化屏障，`kernel/src/bench.rs`、`kernel/src/arch/cpu.rs`、`user/src/lib.rs`、`user/src/bin/bench_syscall.rs`、`kernel/src/sched/trace.rs`）**：4K vs 2M 改为 16 轮交替配对 + 全周期 512 页指针追逐（短关中断单轮窗口，输出中位数与 min/max/IQR）；内核与用户态统一采用 `lfence; rdtsc; lfence` 且移除错误遮蔽内存副作用的 `nomem`，`sched/trace.rs` 同步切至 `cpu::rdtsc_ordered()`。
7. **P1-6（无 GOP / 无 backbuffer 显式拒绝进入隐形 HUD 与退出状态恢复，`kernel/src/console.rs`、`kernel/src/hud.rs`、`kernel/src/shell.rs`）**：无 GOP、无控制台 RAM 后备缓冲或视口小于 `640x400` 时显式拒绝进入模态 HUD 并打印清晰提示返回 Shell（保留未提交输入行）；新增 `CONSOLE_WRITE_SEQ` 追踪 HUD 期间后台写入，退出时完整还原控制台画面、提示符与当前输入行；`-vga none` 实测确认拒绝进入且 Shell 持续可交互。
8. **P1-7（消除任务创建 `.expect` Panic 与按键长按防抖，`kernel/src/sched/demo.rs`、`kernel/src/drivers/ps2.rs`、`kernel/src/hud.rs`、`kernel/src/shell.rs`）**：`run_pip_trial` / `bench_one_policy` 改为返回 `Result`，部分派生失败时安全中止/回收已创建子任务并恢复原调度策略与 PIP 开关；PS/2 驱动追踪按下状态表识别 typematic 自动重复，HUD 模态下忽略长按重复并在 `[P]` 试验间隙轮询退出键、实施冷却与重复键清理确保 `Esc` 即时响应。
9. **P1-8 & P2-2（Scheduler HUD 统一单调 TSC 时间轴与锁外预采集/持锁 IF 断言，`kernel/src/hud.rs`、`kernel/src/console.rs`）**：在获取 `CONSOLE` 锁前完成 `GanttPrep`（切片过滤、泳道归并与 `[t_min, t_max]` 单调时间戳整理），实现持锁渲染零堆分配；CPU 切片与 `PipInherit`/`PipRestore`/`Boost` 竖线严格映射到同一单调线性 TSC 坐标轴；`console::render_hud` 改为在持有 `TaskMutex` 提交 MMIO 前后采样 `IF` 位并验证 `IF=1`。
10. **P1-9（`scripts/verify-iso.sh` `awk` 反汇编解析器与内置正例自测）**：替换单引号 `grep -E '\t'`，改用 `awk -F'\t'` 精确提取指令列助记词与操作数（覆盖 XMM/YMM/ZMM、SSE/AVX、全量带后缀 x87 如 `fstp`/`fldz`/`faddp`/`fninit`/`fclex`、`crc32` 与 `0xf4`），同时校验 prod 与 smoke 内核 ELF 及全部 5 个用户 ELF，并内置正例/反例单元测试夹具（`clean=0, xmm=2/2, x87=5/5, crc32=1/1, f4=2/2`）。
11. **P2-1 / P2-3 / P2-4（最小视口与窄屏安全、合成 `i_dtime` 与文档脚本精确化）**：强制 `640x400` 最小视口与全量 `saturating_sub` 防下溢，新增窄屏紧凑顶栏/底栏（实机抓取 `640x480` 截图目检确认 4 Tab 与 `[Esc/q] Exit` 完整可见）；`ext4.rs` 与文档明确注明确定性合成 `i_dtime=1765200000`；`BENCHMARKS.md`/`run-bench.sh`/`smoke-test.sh` 精确展示 `CPUID.PCID`/`CR4.PCIDE` 实际状态、Bounded 20-tick PIP 试验口径，并准确区分 3 组全串口 65/65 标记校验与 2 组 `-serial none` 退出码/无卡死校验。

### M4 最终实测验证摘要（加固收口后）
- [x] **零警告构建与 ISO/ELF 洁净核验**：`vexel-user`、`vexel-kernel` prod 与 smoke 均 `--locked` **0 warnings** 编译（零新增外部 crate）；`make verify-iso` 通过（内置 `awk` 扫描器自测 `clean=0, xmm=2/2, x87=5/5, crc32=1/1, f4=2/2`，`build/vexel-os.iso` `30,427,136` 字节，SHA-256 `3d42bbd4cea09bfd72bfb8c8c47fc01cefcdb009fc60743ea73e3e23e3b08e04`，prod 内核 ELF `xmm=0 x87=0 crc32=0 out_f4=0 mov_f4=0 smoke=0`，smoke 内核 ELF `xmm=0 x87=0 crc32=0`，全部 5 个用户 ELF `xmm=0 x87=0 crc32=0 static=ok W^X=ok`）；`make test-smoke` 前后生产 ISO SHA-256 严格一致。
- [x] **全量冒烟测试通过（3 组全串口 65/65 标记 + 2 组 `-serial none` 退出码 33）**：BIOS+ATA、UEFI+ATA、UEFI ISO-Only 均通过全部 65/65 串口标记（含 P0-1 哨兵文件无损 `sentinel-safe=ok`、隔离缓存对比、零泄露与 HUD `IF=1` 双缓冲切换），post-QEMU 变更 ATA `ext4` `e2fsck -fn` 退出码 `0`、只读 base-fixture `btrfs check --readonly` 退出码 `0`；BIOS/UEFI `-serial none` 双模式均以退出码 `33` 无卡死通过。
- [x] **自动化基准报告（`make bench` -> [`docs/BENCHMARKS.md`](./BENCHMARKS.md)）**：UEFI/OVMF + KVM (`-cpu host`, `2494 MHz`, `CPUID.PCID=false / CR4.PCIDE=false`, `ext4=RW(ata-pio)`, `btrfs=RO(ata-pio)`) 实测关键指标：
  - 4 KiB vs 2 MiB 交替指针追逐冷 TLB（16×512 页）：中位数 `17,975` (`35 cyc/op`, IQR `25`) vs `15,462` (`30 cyc/op`, IQR `25`, **1.16x**)；Buddy O0 `87 cyc/op`、O9 `64 cyc/op`、SLUB `kmalloc-64/512` `123/123 cyc/op`（`buddy_leaked=0`）；
  - 调度器稳态切换与唤醒延迟：`RR 351 cyc/sw (wake 18t)`、`MLFQ 242 cyc/sw (wake 766 cyc / 0t)`、`EEVDF 286 cyc/sw (wake 1975 cyc / 0t)`；有界 20-tick Mars Pathfinder PIP：`22t -> 2t`（**11.0x** ticks / **11.01x** cycles 加速）；
  - 隔离 Page Cache (`cap=16, 160 ops`)：**LRU 60.0% (`96/64, 48 evict`)** vs **Clock 45.0% (`72/88, 72 evict`)**；`ext4` 128 KiB 顺序写+`sync_all` `25 KiB/s`、`Cached VFS/ext4 Read (incl. verify)` `1,275,632 KiB/s`（128 位直接 TSC 核算）、`Unlink + sync_all` `268,439 us`，`verified=true, cleaned=true` 且 post-bench `e2fsck -fn` = `0`；
  - Ring 3 隔离：`1000x SYS_GETPID` **`103 cyc/call`**，`fork()` `17,125 cyc`，4 页 CoW `#PF` **`1,725 cyc/page`**，Buddy (`net=0, pc_delta=0`) / SLUB 全量零泄露。
- [x] **HUD 截图、无 GOP 拒绝与 640×480 窄屏视觉核验**：`make screenshot` 重抓并人工目检 4 张最新 1280×800 PNG（[`m4-hud-mem.png`](./assets/m4-hud-mem.png)、[`m4-hud-vmm.png`](./assets/m4-hud-vmm.png)、[`m4-hud-sched.png`](./assets/m4-hud-sched.png) 确认 CPU 切片与 `PipInherit`/`PipRestore` 竖线严格对齐于统一单调 TSC 坐标轴、[`m4-hud-fs-sec.png`](./assets/m4-hud-fs-sec.png)）；额外实测 `-vga none` 拒绝进入隐形 HUD 并维持 Shell 交互，及 `640x480` 窄屏下 4 个 Tab 与 `[Esc/q] Exit` 完整可见无溢出。

### Astra Review 2 二审阻断项精准收口（2 P0 + 5 P1 + 4 P2 全量闭环）

在首轮加固提交（`6de46c5`）之后，独立二审（`Astra Review 2`）继续定位出 **2 项 P0 + 5 项 P1 + 4 项 P2** 残余边界问题。本轮全部完成精准修复并全量重跑复验：

1. **P0-1a & P0-1b（锁内原子 `unlink_bound` 与全程 inode 绑定，`kernel/src/fs/ext4.rs`、`kernel/src/fs/vfs.rs`、`kernel/src/bench.rs`、`kernel/src/selftest.rs`）**：
   - 在 `Ext4Fs` 实现同一把 `Ext4Inner` 锁内原子的 `unlink_bound(rel_path, expected_ino)`（先锁内校验 `target_ino == expected_ino && target.is_reg()` 再删除，消除 `stat -> unlink` TOCTOU），并通过 `Filesystem` trait 与 `vfs::{stat_bound, read_bound, write_bound, unlink_bound}` 暴露；
   - `bench.rs` 全程使用 `write_bound` / `stat_bound` / `read_bound` / `unlink_bound`，清理前/期间遇 `NotFound` 或 inode/类型不匹配直接报错令 `[BENCH][END]` 失败（绝不伪报 `(1 tick, cleaned=true)`），清理后额外 `stat` 确认 `Err(VfsError::NotFound)`；
   - `selftest.rs` 彻底删除提前 `vfs::unlink("/mnt/ext4/m4_bench.tmp")`，改为只读 `stat` 保护已存在对象不删不改、仅在 `NotFound` 时排他自建并通过 `unlink_bound(..., created_ino)` 清理自建哨兵，并同步更正上方 `DEVLOG.md` 表述。
2. **P1-1（SLUB 空指针中止、调度样本与 `run-bench.sh` 全不变量门控，`kernel/src/bench.rs`、`kernel/src/sched/demo.rs`、`scripts/run-bench.sh`）**：
   - `bench.rs` SLUB 64B/512B 基准遇到 `alloc` 返回空指针立即中止判失败；`demo.rs` 移除 `steady_switches.max(1)` 静默兜底并在 `steady_switches == 0` 或 `wake_samples == 0` 时直接返回 `Err`；`bench.rs` `sched_ok` 与 `selftest.rs` 同步校验 `RR`/`MLFQ`/`EEVDF` 三者 `wake_samples > 0 && steady_switches > 0`；
   - `run-bench.sh` 显式要求 `[BENCH][RING3]` 包含合法 `pc_delta`（移除默认 `'0'` 回退）、校验全部 3 策略 `wake_samples > 0 && steady_sw > 0`，并严格校核 `[BENCH][CACHE]` 全部数学不变量（`hits + misses == ops`、`evict == misses - cap`、`pm == (hits * 1000) // ops`）。
3. **P1-2（真实检验 `ext4=RW` / `btrfs=RO` 挂载能力，`kernel/src/fs/mod.rs`、`kernel/src/main.rs`）**：`FsInitSummary` 记录底层文件系统的实际 `read_only()` 标志，`main.rs` 同步核对 `vfs::list_mounts()` 挂载项后如实打印 `RW` / `RO` / `NO` 与实际后端类型，不再假定已挂载即为 `RW`。
4. **P1-3（`scripts/verify-iso.sh` AWK 解析器补全与正例自检）**：剥离 `(287 only)` 等括注后缀、拦截所有以 `f` 开头的 x87 助记词（含 `frstpm(287 only)`、`fnsetpm(287 only)`）、无操作数 AVX 向量指令（`vzeroupper`/`vzeroall`）及全部 `0xf4` 端口指令（`out`/`in`/`mov`，含 `in al,0xf4`），并在内置正例自检夹具中逐项验证（`clean=0, xmm/avx+vzeroupper=4/4, x87+frstpm/fnsetpm(287 only)=7/7, crc32=1/1, f4(out+in+mov)=3/3`）。
5. **P1-4（HUD 双缓冲强约束、退出键真正消费与原子退出恢复，`kernel/src/console.rs`、`kernel/src/drivers/ps2.rs`、`kernel/src/hud.rs`、`kernel/src/shell.rs`）**：`console::enter_hud()` 强制要求控制台与 HUD 独立 RAM 双缓冲均就绪（缺失直接拒入）并在 `CONSOLE` 锁内原子快照 `hud_enter_seq` 与置位 `HUD_ACTIVE`；`console::exit_hud()` 在 `CONSOLE` 锁内原子清除活跃标志、计算后台写入脏标记并还原控制台画面；`ps2::consume_hud_exit_pending()` 在 PIP 试验间隙真正消费 `Esc`/`F5`/`q` 退出键（绝不留给 Shell 回流输入行）；`hud::HudKeyOutcome` + `shell::restore_shell_after_hud` 统一原子交接提示符与输入行恢复。
6. **P1-5（消除任务创建堆 OOM Panic，`kernel/src/sched/task.rs`、`kernel/src/sched/mod.rs`、`kernel/src/sched/{rr,mlfq,eevdf}.rs`）**：引入可失败预分配 `TaskTable`（替代 `BTreeMap`）、`try_box` 与 RAII `RawTaskSlot` 及运行队列 `try_reserve(1)`，使 `spawn_with_config` 与 `spawn_user_task` 全程采用可失败分配并在 OOM 时清理栈/槽位返回 `Err(VmmError::OutOfMemory)`。
7. **P2-1 ~ P2-4（时间轴统一归一、640×480 任务表全列可见、紧贴 MMIO `IF` 采样与注释/报告精度）**：
   - `hud.rs` `GanttPrep` 对统一窗口内的 CPU switch 切片与 PIP/Boost 标记执行单趟单调 TSC 归一并提取唯一 `(t_min, t_max)`；
   - `hud.rs` 窄屏（`cw < 840`，含 `640x480`）启用紧凑 69 列 Live Task Table（`552px <= 584px`），确保 `TICKS` 与 `SWITCHES` 两列完整显示无截断；
   - `console.rs` `render_hud` 将 `IF` 采样移至 `draw_fn` 之后、紧贴 `surface.commit()` 前后；
   - 修正 `ext4.rs` `EXT4_SYNTHETIC_DELETE_DTIME` 注释仅假设高于典型实验盘 `s_inodes_count`（并说明尚无 RTC），并在 `docs/BENCHMARKS.md`（经 `run-bench.sh` 生成）明确标注约 `16.4 us` 最大追逐窗口不含 `CR3` TLB flush 且取决于宿主机/负载而非通用硬件上界。

#### 二审收口全量复验结果
- **零警告构建与 `verify-iso`**：`vexel-user`、`vexel-kernel` prod/smoke 均 `--locked` **0 warnings**（零新增外部 crate）；`make verify-iso` 自检通过（`clean=0, xmm/avx+vzeroupper=4/4, x87+frstpm/fnsetpm(287 only)=7/7, crc32=1/1, f4(out+in+mov)=3/3`），prod ISO `build/vexel-os.iso` (`30,423,040` bytes, SHA-256 `92f64bef00e56cac83029826a9a36e9a5a1b384892090a566ca2b55d66080266`) 与 smoke ISO `build/vexel-os-smoke.iso` (`30,478,336` bytes, SHA-256 `0300f00bbe9ad35e041040c3f0bbca097907e38563679f65135869c96d4a4c4b`) 全部洁净（prod ELF `xmm=0 x87=0 crc32=0 out_f4=0 in_f4=0 mov_f4=0 smoke=0`，smoke ELF `xmm=0 x87=0 crc32=0`，5 用户 ELF 全部 `xmm=0 x87=0 crc32=0 static=ok W^X=ok`）。
- **`make test-smoke`**：全部 5 模式通过（3 组全串口 65/65 标记 + 2 组 `-serial none` 退出码 `33`，post-smoke 变更 ATA `ext4` `e2fsck -fn=0`，base-fixture RO `btrfs check --readonly=0`，`test-smoke` 前后 prod ISO SHA-256 严格一致）。
- **`make bench` -> [`docs/BENCHMARKS.md`](./BENCHMARKS.md)**：匹配最新 prod ISO SHA-256，全量 fail-closed 门控通过（`2495 MHz`；4K vs 2M 中位数 `17,975` vs `15,475` **1.16x**，最长追逐窗 `~16.4 us` 已注明不含 `CR3` flush 且依赖宿主机/负载；Buddy O0/O9 `59/62 cyc/op`、SLUB 64B/512B `123/122 cyc/op`；RR/MLFQ/EEVDF `357/263/326 cyc/sw`，`wake_samples=3/3/3`，PIP `22t -> 2t` **11.0x**；隔离 Page Cache LRU `60.0%` vs Clock `45.0%`；ext4 Write `25 KiB/s`、Cached Read `1,314,955 KiB/s`、Unlink `271,773 us`、`e2fsck -fn=0`；Ring 3 `SYS_GETPID` `106 cyc/call`、4-page CoW `#PF` `2,656 cyc/page`、`buddy_leaked=0, pc_delta=0, slub_leaked=0`）。
- **HUD 视觉复核与实机边界测试**：人工目检最新 4 张 `1280×800` PNG 及 `640×480` 窄屏 F3 截图，确认 `640px` 下 `TICKS` 与 `SWITCHES` 两列完整显示无截断、TSC 切片与 `PipInherit`/`PipRestore` 竖线同轴精确对齐；实测 PIP 试验中途按 `'q'` 退出 HUD 后 `'q'` 被干净消费不回流 Shell（紧接 `sysinfo` 正常执行），且 `-vga none` 拒入 HUD 并保持 Shell 可交互。

### M4 终版微调收口与工程边界归档

在二审提交（`5aa2fbf`）后完成最后 4 项精准微调（不改动底层 VMM/ext4 架构）：

1. **`scripts/verify-iso.sh` 段覆盖前缀修复**：在 `scan_objdump_asm` 前缀跳过列表中补充 x86 段覆盖前缀 `cs`/`ds`/`es`/`fs`/`gs`/`ss`，避免 `fs nop` / `gs mov` 等合法指令被误判为 `f*` 开头的 x87 指令；在清白负例自测夹具中新增 `fs nop` 与 `gs mov rax,QWORD PTR gs:0x0` 显式验证 `clean[incl. fs nop/gs mov]=0`。
2. **`kernel/src/hud.rs` & `kernel/src/drivers/ps2.rs` 退出清队与 640px F3 数值封顶**：
   - 新增 `ps2::drain_pending_events()` 与 `hud::HudController::exit_interactive()`，不论常规按 `Esc`/`F5`/`q` 还是在 Mars Pathfinder PIP 试验（第一/二轮间隙或结束后）触发退出，均在退出收敛点原子排空 i8042 缓冲并清空截至退出时刻已入队的全部残留 PS/2 事件，防止历史按键或同批 HUD 快捷键回流进 `shell::run()` 主循环输入行。
   - 为窄屏（`cw < 840`，含 `640×480`）F3 Live Task Table 引入零堆分配定宽 `CompactU64`（SI 千进位 `k`/`M`/`G`/`T`/`P`/`E` 自动缩放）与 `NarrowTaskRow`，将表头与全部数据行严格定宽于 `72` 字符（`<= 74` 字符上限），并在 `selftest.rs` 中以 `u32::MAX`/`u64::MAX`/`u8::MAX` 极值与实机快照双向校验最右侧 `SWITCHES` 列绝不截断。
3. **`kernel/src/selftest.rs` 前置哨兵 `stat` 字段全核对**：在 `/mnt/ext4/m4_bench.tmp` 已存在对象的前后对比断言中补全 `nlink`、`fs_type` 及完整 `Metadata` 结构体等值校验。
4. **日志口径修正与已接受的 M4 收敛工程边界（交由 M5 设计文档说明）**：
   - 修正上方 `ext4` 合成 `i_dtime` 口径为“适用于当前教学/实验镜像几何”及哨兵比对涵盖 `ino/file_type/size/mode/nlink/fs_type` 与前 32 字节；
   - 显式归档三项已接受的 M4 收敛工程边界：
     1. 单核命令行/顺序基准环境下的 `ext4` 唯一路径 + `O_CREAT|O_EXCL` + 锁内原子 `unlink_bound` 模型（未引入磁盘 `i_generation`）；
     2. 沿用 M1 `VmaMap`（`KERNEL_VMAS`）`BTreeMap` 结构（极端派生 OOM 下 `BTreeMap::insert` 不可恢复边界归属 M1 既定设计，M4 不扩改核心 VMM 数据结构）；
     3. HUD 退出瞬间已清排在退出键前的所有积压事件，退出后物理长按触发的硬件 typematic 键码由正常 Shell 接收。

#### 终版微调全量复验结果
- **零警告构建与 `make verify-iso`**：`vexel-user`、`vexel-kernel` prod/smoke 均 `--locked` **0 warnings** 编译（零新增外部 crate）；`make verify-iso` 全通（自检 `clean[incl. fs nop/gs mov]=0, xmm/avx+vzeroupper=4/4, x87+frstpm/fnsetpm(287 only)=7/7, crc32=1/1, f4(out+in+mov)=3/3`），prod ISO `build/vexel-os.iso` (`30,423,040` bytes, SHA-256 `1ed6816c9b10bd7066466bf353b61b2d188d82c9f4b0dbfc940e0d64e7dab2d4`) 与 smoke ISO `build/vexel-os-smoke.iso` (`30,484,480` bytes, SHA-256 `0aa44a7273cdd3f3fbf3d0878e3c2c8dbb608e62f2951d194b9f4c8d42825668`) 均洁净通过。
- **`make test-smoke`**：5 模式全通过（3 组全串口 65/65 标记 + 2 组 `-serial none` 退出码 `33`，含 `verify_narrow_task_row_bounds` 极值校验与前置哨兵 `nlink`/`fs_type` 全字段校验，`e2fsck -fn=0`，base-fixture RO `btrfs check --readonly=0`，`test-smoke` 前后 prod ISO SHA-256 严格不变）。
- **`make bench` -> [`docs/BENCHMARKS.md`](./BENCHMARKS.md)**：自动匹配最新 prod ISO SHA-256 `1ed6816c9b10bd7066466bf353b61b2d188d82c9f4b0dbfc940e0d64e7dab2d4`，15/15 结构化标记与 fail-closed 门控全通（`2495 MHz`；4K vs 2M `20,362` vs `17,850` **1.14x**；Buddy O0/O9 `59/61`、SLUB 64B/512B `123/122`；RR/MLFQ/EEVDF `353/269/302 cyc/sw`，PIP `22t -> 2t` **11.0x**；隔离 Page Cache LRU `60.0%` vs Clock `45.0%`；ext4 Write `26 KiB/s`、Cached Read `1,142,534 KiB/s`、Unlink `261,574 us`、`e2fsck -fn=0`；Ring 3 `SYS_GETPID` `106 cyc/call`、4-page CoW `#PF` `1,693 cyc/page`、`buddy_leaked=0, pc_delta=0, slub_leaked=0`）。
- **`make screenshot` & `640×480`/PIP 退出实测**：重新生成并目检 4 张 `1280×800` PNG；额外抓取 `640×480` QEMU F3 截图确认定宽 72 列任务表与最右侧 `SWITCHES` 无截断，并实测 PIP 试验中途先后注入 `a`/`b`/`q`/`x` 触发退出后无任何历史键或残留键回流至 Shell（紧接 `sysinfo` 正常执行）。

---

## M5 阶段一：系统设计文档（Markdown + PDF）、教学实验指导书、VMware 验收清单与全仓合规整理

- **日期**：`2026-12-09`
- **分支**：`ycyc/m5-docs-release`（基于冻结内核基线 `main` `eda2213`）
- **核心纪律**：内核与用户态源码（`kernel/`、`user/`）、工程清单（`Cargo.*`、`Dockerfile`、`Makefile`）及全部原有构建/冒烟/跑分脚本保持**零修改完全冻结**；本阶段仅交付文档、`README.md` 与离线 PDF 编译脚本 `scripts/build-docs-pdf.sh`。

### 关键交付物

1. **《VexelOS 系统设计文档》（[`docs/DESIGN.md`](./DESIGN.md) 与 [`docs/VexelOS-系统设计文档.pdf`](./VexelOS-系统设计文档.pdf)）**：
   - 严格基于 `eda2213` 实际源码（59 个 Rust 源文件、34,702 行）与 [`docs/BENCHMARKS.md`](./BENCHMARKS.md) 撰写完整 10 章参赛设计文档（CC-BY-SA 4.0）：涵盖四层总体架构、Boot & HAL、Buddy/SLUB/VMM/VMA、EEVDF/MLFQ/RR 与传递性 PIP、ATA/VFS/PageCache/`ext4`(JBD2)/`Btrfs`、Ring 3 `SYSCALL`/CoW `fork()`/Capsicum、4 面板 GOP HUD、全栈验证与三轮 Astra 审计工程收敛边界、Docker/VMware 复现教学应用，以及赛事章程第八条 AI 合规与开源协议专章。
   - 全部架构图采用离线内联矢量 SVG 与等宽 ASCII 图（零外网/JS 依赖 Mermaid），完整嵌入 4 张最新 `1280×800` QEMU + OVMF/KVM M4 HUD 虚拟机实测截图。
2. **离线 PDF 构建脚本与逐页视觉核验（`scripts/build-docs-pdf.sh`）**：
   - 使用 `pandoc --from=gfm+raw_html` + 内嵌打印 CSS + headless `chromium --print-to-pdf` 离线生成 16 页排版文档 `docs/VexelOS-系统设计文档.pdf`（首版 `2,756,946` 字节；注：Chromium/Skia PDF 含渲染器/时间元数据，不承诺跨环境字节级确定性全等）。
   - 使用 `pdftoppm -png` 渲染全部关键页面逐页人工/视觉核验，在复检中定位并彻底修复了 4 处版式细节（消除 Pandoc 重复标题、去除 HTML 块内空行保证 4 张 SVG 100% 矢量渲染完整、优化深色表头与代码块高亮对比度及数字列防折行、微调第 5/8 页 SVG 文本边距），最终全 16 页中文清晰、图例完整、表格不溢出版心。
3. **《VexelOS 操作系统原理教学实验指导书》（[`docs/TEACHING_MANUAL.md`](./TEACHING_MANUAL.md)）**：
   - 编写 6 个可直接用于本科 OS 课程的独立实验单元（Buddy/SLUB 与大页拆分、TLB 与 `RDTSC` 微基准、EEVDF/MLFQ/RR 与火星探路者 PIP、Page Cache `LRU` vs `Clock`、`ext4` JBD2 与 `Btrfs` 宿主机互操作、Ring 3 `SYSCALL`/CoW `fork()`/Capsicum），全部命令与快捷键经 `shell.rs` / `hud.rs` 逐一核实。
4. **《VMware 实机验收与希冀 GitLab 交付手册》（[`docs/VMWARE_CHECKLIST.md`](./VMWARE_CHECKLIST.md)）**：
   - 整理 VMware Workstation / Intel x86_64 宿主 Fusion 标准配置参数、8 项实机逐条验收表、3~5 分钟演示录屏动线，以及希冀 GitLab 正式提交核查清单（仓库名 `内核实现-VexelOS`、保留原始 URL slug、纯 HTTPS 推送前零凭据自检命令）。
5. **根目录主页焕新（[`README.md`](../README.md)）与全仓合规核验**：
   - 将原 M0 `README.md` 全面升级为正式参赛展示主页（架构特性矩阵、4 张 QEMU + OVMF/KVM M4 HUD 虚拟机实测截图、最新基准摘要、一键 Docker/QEMU/VMware 指令与完整文档导航）。
   - 全仓校验全部 Markdown 相对链接与图片路径 100% 存在、零未闭合链接、零敏感凭据，且 `git diff --name-only main` 确认冻结内核与原有构建测试脚本零改动。

---

## M5 阶段二：全面修复 Astra 终审 P1/P2 发现、纯开源字体重排与 PDF 安全加固

- **日期**：`2026-12-09`
- **分支**：`ycyc/m5-docs-release`（基于 `eda2213` 冻结内核与 `5b007a8` 阶段一提交）
- **核心纪律**：继续严格保持内核/用户态源码、工程清单与原有构建/冒烟/跑分脚本 **100% 冻结**，全部 18 项修订均先核验实际源码/工具输出后精确落笔。

### 关键修复项

1. **《教学实验指导书》（`docs/TEACHING_MANUAL.md`）**：
   - 补齐首次容器构建 `make docker-image` 步骤，明确说明无图形窗口 / Docker 无头串口回退（`-display none -serial stdio`）或无 `-vga std` 串口模式下无法渲染 GOP HUD；
   - 将 `RR` `wake_ticks=18` 精确标注为 `3` 次唤醒样本合计 `18 ticks`（单次均值 `6 ticks`）；
   - 对照 `kernel/src/fs/ext4.rs`（`write_at`/`write_bound` -> `commit_tx()`），修正实验四关于 `write` 返回时即已完成同步刷盘（`Writebacks` 递增、`Dirty == 0`）的准确预期；
   - 明确区分 inode flag `EXT4_EXTENTS_FL` (`0x0008_0000`) 与 extent header magic `EXT4_EXT_MAGIC` (`0xF30A`)。
2. **《系统设计文档》（`docs/DESIGN.md`）**：
   - 全面修正 VMware 验收口径：准确表述为围绕 VMware Workstation 与 Intel x86_64 宿主 VMware Fusion（明确排除 Apple Silicon / ARM 宿主）完成兼容设计与 QEMU 全模式验证，待车主按《VMWARE_CHECKLIST.md》完成 8 项实机点验；
   - 替换不存在的 `VmaRegistry` 为真实 `VmaMap`（全局 `KERNEL_VMAS: IrqSpinLock<VmaMap>`），并在 4.1 节与 8.4 节如实披露 M1 `BTreeMap::insert` 在极端堆 OOM 下的既有不可恢复边界；
   - 将 PIP 链式传播最大深度修正为源码常量 `MAX_PI_CHAIN_DEPTH = MAX_TASKS = 256`；替换不存在的 `shell::readline` 为真实 `shell::run()`（`dispatch_key_event()` / `handle_key_event()`）；
   - 同步更正 `RR` 3 样本合计 `18 ticks`（均值 `6 ticks`），并将 `1,142,534 KiB/s` 精确换算为 **`1.09 GiB/s`**（`1,142,534 / (1024 × 1024)`）；
   - 第 10.2 节逐一披露 `pdffonts` 实测嵌入的全部纯开源字体（`Source Han Sans SC`、`Noto Sans` / `Noto Sans Math`、`DejaVu Sans Mono`，零 `TimesNewRomanPSMT` 等专有字体），并移除跨构建字节级确定性 PDF SHA-256 承诺。
3. **《VMware 验收手册》（`docs/VMWARE_CHECKLIST.md`）与 `README.md`**：
   - 统一诚实的 VMware 兼容设计/待实机 8 项点验状态及 Intel x86_64 宿主 Fusion 限定；
   - 按 `docs/BENCHMARKS.md` 真实输出修正 `bench-all` 打印顺序（`[BENCH][EXT4]` 在 `[BENCH][CACHE]` 之前）与零泄漏字段（`buddy_leaked=0 pc_delta=0 slub_leaked=0 slub_large_leaked=0`），并如实标注 F4 审计看板按视口高度显示最新可见条数（`1280×800` 最新 `20` 条、`640×480` 最新 `6` 条，不分页）；
   - 将第 4.3 节改标为“发布前构建与静态卫生检查”，修复 `grep`/`git grep` 退出码判别逻辑，严格区分 `exit 0`（命中异常）、`exit 1`（无匹配=通过）与 `exit >= 2`（命令报错）。
4. **PDF 构建流水线安全加固与重出（`scripts/build-docs-pdf.sh`、`docs/VexelOS-系统设计文档.pdf`）**：
   - 全部中间 HTML/CSS/Profile/PDF 移入私有 `TMP_DIR="$(mktemp -d)"` 并绑定 `trap 'rm -rf "$TMP_DIR"' EXIT`；
   - 内嵌全部本地截图为 `data:image/png;base64,...`、将全部 14 处仓内相对链接改写为纯样式文本 `<span class="doc-ref">`（保留 PDF 内部 `#` 锚点与 `https://` 参考文献链接），彻底消除 PDF 中全部 `file://` URI（实测 `0` 个）；
   - 移除 `--allow-file-access-from-files` 与默认 `--no-sandbox`（在宿主机启用完整 Chromium 沙箱），通过构建前 HTML/SVG 链接与外链过滤叠加 Chromium DNS sinkhole（阶段二初始使用 `--host-resolver-rules="MAP * ~NOTFOUND, EXCLUDE localhost"`，注：属应用层过滤 + DNS sinkhole，而非 OS 级网络命名空间隔离）抑制外部资源加载；
   - 全面切换为纯开源字体栈并在脚本内置 `pdffonts` 字体白名单与 `0 file://` 原始字节检查（均于阶段三进一步收紧为强 fail-closed 门禁），重出 16 页 PDF（`2,834,862` 字节，单次参考 SHA-256 `8ffc6ef61518c7654fc246f0bc71561378d13979d710838c135a0d0d9ca53359`）并经 `pdftoppm -png` 逐页视觉核验通过。

---

## M5 阶段三：最终收口脚本 fail-closed 门禁、Poppler 短锚与细节口径

- **日期**：`2026-12-09`
- **分支**：`ycyc/m5-docs-release`（基于 `628f065`，冻结内核基线 `eda2213` 继续 **100% 零改动**）

### 关键收口项

1. **`scripts/build-docs-pdf.sh` fail-closed 门禁与零 Poppler 告警**：
   - 强制要求 `pdffonts` 存在于 `PATH`，缺失、返回非零、输出任意 Poppler 告警或出现 `SourceHanSansSC*`/`NotoSans*`/`DejaVuSansMono*` 之外字体时立即报错退出且绝不覆盖目标 PDF；
   - 升级 PDF `file://` 扫描为双层 fail-closed 核验（原始字节 + 全部 `FlateDecode` 流 `zlib` 解压与未压缩流全扫）；
   - 将 Chromium `--host-resolver-rules` 严格收紧为 `"MAP * ~NOTFOUND"`（移除 `EXCLUDE localhost`），并收紧构建前 HTML/SVG 外链、单引号 `src`/`href`、`@import` 与 `srcset` 拦截；
   - 在临时 HTML 预处理阶段将 54 个中文标题 ID 及 10 个目录跳转链接一对一改写为短 ASCII ID（`sec-01`..`sec-54`，保持 `docs/DESIGN.md` 原生 GFM 中文锚点 100% 不动以保证 GitLab 跳转），重出 16 页 PDF（`2,839,700` 字节，单次参考 SHA-256 `60d6658f2692e49b3726a9de733ff29757664e01e6068d56591d49949100c013`），实测 `pdffonts` 与 `pdfinfo` 均 **0 条 Poppler 告警**、**0 专有字体**、**0 `file://` URI**（`objects=8094, streams=2502, zlib_decoded=2485, raw_streams=17`），全部 10 个目录短锚点在 PDF 中有效解析，封面/目录与 F4 章节页经 `pdftoppm` 目检无误。
2. **`docs/VMWARE_CHECKLIST.md` 推送前凭据检查脚本修正**：
   - 开启 `set -eo pipefail` 并用无管道上游风险的 `git ls-files -- build target` 替代管道 `grep`，杜绝吞掉上游退出码；
   - 移除 `:!docs/VMWARE_CHECKLIST.md` 整文件跳过，改用字符类拆分正则（`[p]assword`/`private[_]token`/`glp[a]t-`/`gh[p]_`/`[K]EY`）覆盖全仓全部被追踪文本文件（含本手册自身）且不误报示例行。
3. **`docs/TEACHING_MANUAL.md` 无头容器与后台 VGA 渲染区分**：
   - 明确区分 `-display none` 无头模式（虚机内仍保留 `-vga std` 后台帧缓冲供 `scripts/capture-screenshot.sh` 抓取，仅缺少宿主机图形交互窗口供学生实时按键观察 HUD）与 `-vga none` 无显卡拒绝进入 HUD。
4. **`docs/DESIGN.md`、`docs/TEACHING_MANUAL.md`、`docs/VMWARE_CHECKLIST.md` F4 审计条目上限与 640px 摘要口径统一**：
   - 对照 `kernel/src/hud.rs`（`draw_card` 宽度保护 `w > title_px + 48` 与 `max_rows = aud_h.saturating_sub(58) / 20`），统一写明 F4 底部按视口动态展示最近**最多 `20` 条**（`1280×800`）或**最多 `6` 条**（`640×480`）上限，并明确 `640px` 窄视口下摘要区切换为紧凑/精简展示（省略宽屏右侧完整全量汇总行）。

---

## M5 阶段四：VMware 实机专项修复（MEM 口径、分片 `ScanlineBuffer`、批处理与 64-bit MMIO、COM1 熔断）与 AI 命名规范清理

- **日期**：`2026-12-09`
- **分支**：`ycyc/m5-vmware-fix`（基于 `main` `a1bdc0e`；严格保持 `ext4 RW + Btrfs RO` 稳健存储设计、零新增外部 Crate、`Cargo.lock` 不变）

### 根因定位与修复落地

1. **顶部状态栏与 HUD 头部“疑似 512MB 满内存”误导显示修复（`mm/buddy.rs`、`console.rs`、`hud.rs`、`shell.rs`、`main.rs`）**：
   - **根因**：旧状态栏打印 `BUDDY:{}/{}M` 与 HUD 顶栏打印 `MEM {}/{}M` 传入的分子为 `free_mib`，导致 512 MiB 虚拟机实际仅使用 ~9 MiB 时显示 `460/472M`，容易直观误判为内存爆满。
   - **修复**：在 `BuddyStats` 上统一定义 `total_mib()`、`free_mib()` 与向上取整且钳位不超过总量的 `used_mib() = used_frames.div_ceil(256).min(total_mib)`；在 `StatusTelemetry` 与 `HeaderSnap` 显式携带 `used_mib`；顶栏改为 `MEM:<used>/<total>M`，HUD 宽屏改为 `MEM <used>/<total>M`、640px 窄屏改为 `<policy>|<used>M|<secs>s`；同步在 F1 面板 KPI 卡与 Buddy 卡片右侧及 `sysinfo`/`buddyinfo`/启动横幅中统一展示精确 `Used / Free / Total` 帧数与 MiB。
2. **彻底消除 VMware `ls` 卡顿与多行输出 GOP MMIO 刷新风暴（`console.rs`、`fb.rs`、`shell.rs`、`boot/limine.conf`、`serial.rs`）**：
   - **`_kprint` 栈上聚合 + RAII `console::with_batch`**：以 512 字节栈上 `BufferedDualWriter` 合并单次格式化调用的全部片段；新增支持任意嵌套深度与提前返回安全的 `BatchGuard` / `console::with_batch`，批处理期间持续向 RAM 后备缓冲光栅化并直出串口（不阻塞日志），仅在最外层守卫 `Drop` 时执行单次脏区 MMIO 提交；覆盖 `ls`/`help`/`sysinfo`/`buddyinfo`/`slabinfo`/`vma`/`walk`/`ps`/`sched`/`cat`/`stat`/`mount`/`cache`/`btrfs`/`ext4-journal-demo`/`audit`/`demo *`/`bench-mem`/`bench-sched` 及启动横幅。
   - **标量 64-bit 对齐 MMIO 拷贝加速（零 SIMD）**：在 `fb.rs` 的 `blit_scanline_slice` 中，对 32bpp 且扫描行 `dst`/`src` 均满足 8 字节对齐的路径采用纯标量 `*mut u64` `write_volatile` 每次写入 2 个像素（奇数宽度尾部回落单个 `u32` `write_volatile`），MMIO 事务数减半且经 `verify-iso` 确认 `xmm=0 x87=0`。
   - **突破 4 MiB Buddy 连续上限的按扫描行分片 `ScanlineBuffer` + `limine.conf` 分辨率提示**：`boot/limine.conf` 增加 `resolution: 1280x800x32`；将 `backbuf` 与 `hud_backbuf` 升级为 `Vec<u64>` 8 字节对齐的按扫描行分片 `ScanlineBuffer`（单分片 `<= 1 MiB` 对应 Buddy Order `<= 8`、全路径 `try_reserve_exact` 可失败分配、总上限提升至 `16 MiB`，完整覆盖 `1280×1024`/`1920×1080`/`2560×1440` @ 32bpp 且 OOM 优雅退化不 Panic），完整实现跨分片零闪烁 `scroll_rows_up` 与 `HudSurface` 适配。
   - **COM1 虚拟串口 TX 卡死熔断器**：在 `serial.rs` 引入连续超时计数 `TX_CONSECUTIVE_TIMEOUTS` 与纯状态机 `advance_tx_breaker_state`（任意成功发送立即归零，连续 `8` 次超时或浮空总线 `0xFF` 立即将 `SERIAL_AVAILABLE` 置 `false` 熔断，`write_str_plain`/`SerialWriterUnlocked` 立即中止剩余字符遍历），防止 VMware 未接后端/阻塞的虚拟 COM1 引发百万次 VM-Exit 假死，同时 100% 保持正常 QEMU 串口与 `-serial none` 行为。
   - **只读核查结论（PAT/WC 页表属性 & `ls`/`ata`/`fs` 慢路径）**：
     - 核查 `kernel/src/mm/mod.rs` 与 `kernel/src/mm/vmm.rs` 确认：内核仅在软件 `VmaMap` 中登记 `gop.framebuffer` 区间，**从未覆写 Limine 建立的帧缓冲页表项或 PAT/WC 缓存属性**，且 `protect_4k` / `split_2m_page` 均完整保留 `PWT | PCD | PAT` 位。
     - 核查 `shell.rs` `cmd_ls`、`drivers/ata.rs` 与 `fs/{vfs,initrd,procfs,ext4,btrfs}.rs` 确认：`ata::probe_all()` 仅在启动期执行一次，`ext4`/`btrfs` 块读取均命中页缓存，不存在 `ls` 期间重复磁盘探测或忙等锁争用；实机卡顿根因确为前述碎片化 `_kprint` + 逐行整屏 MMIO 刷新风暴 + 虚拟串口未熔断自旋。
3. **`.gitmessage` 与文档 AI 命名去网关前缀**：
   - 更新 `.gitmessage` 注释明确要求 `AI-Tool` 填写干净的工具/模型简称（严禁本地代理/中转网关前缀）；清理 `docs/DESIGN.md`、`docs/AI_USAGE.md`、`docs/DEVLOG.md` 中所有历史代理前缀为干净的 `Astra`，全仓检索确认 **0 命中**。
4. **新增自检与全链路同步验证**：
   - 在 `kernel/src/selftest.rs` 新增 `test_m5_vmware_console_and_serial`（覆盖 `1920×1080` >4 MiB 分片 `ScanlineBuffer` 跨分片读写/滚动/零泄漏、嵌套 `with_batch` 单次 MMIO 提交、`StatusTelemetry` `MEM used/total` 口径与隔离本地 COM1 TX 熔断器状态机）并接入 `scripts/smoke-test.sh`（66/66 标记）。
   - `make iso && make iso-smoke` 全部 `--locked` **0 warnings**；`make verify-iso` 全通（生产 ISO `30,433,280` 字节，`sha256=327d2117015e48ad5a523a09c8b751d5abcdd5ec5e5bbfdb6ce34ffff8b7d85c`，生产内核 `xmm=0 x87=0 crc32=0 out_f4=0 in_f4=0 mov_f4=0 smoke=0`，5 用户 ELF 洁净）；`make test-smoke` 5 模式全绿且冒烟前后生产 ISO SHA-256 严格一致。
   - 额外完成 **`1920×1080 @ 32bpp`（7.91 MiB > 4 MiB）** QEMU UEFI 实测：确认启动进入 `| 2xBUF`、`MEM:9/439M`、`ls /` 与 `ls /mnt/ext4` 流畅响应，并完整切换 `F1–F4` HUD（F1 显示 `MEM 17/439M` 与 `~5Hz | 2xBUF (IF=1)`）后 `Esc` 无损返回 Shell。
   - 重跑 `make bench` 刷新 [`docs/BENCHMARKS.md`](./BENCHMARKS.md)、重跑 `make screenshot` 刷新并目检全部 4 张 `1280×800` HUD PNG，并重出 [`docs/VexelOS-系统设计文档.pdf`](./VexelOS-系统设计文档.pdf) 通过全部 fail-closed 门禁。

---

## M6：内核定位收束、Carbon/Astra 双审高危缺陷修复与旗舰端到端闭环（`VexelOS v0.7.0`）

- **日期**：`2026-12-09`
- **分支**：`ycyc/m6-thesis-closure`（基于 `ycyc/m5-vmware-fix` @ `35d529f`；严格保持零新增第三方 Crate、`Cargo.lock` 不变、`ext4 RW + Btrfs RO` 磁盘格式不变）

### 第一部分：Carbon & Astra 双独立审查高危内核与 VMware 遗留缺陷修复（Commit `774026e`）

1. **`[P0]` Capsicum 不可逆能力模式 `SYS_CAP_ENTER (203)`（`user/mod.rs`、`user/cap.rs`、`user/syscall.rs`、`user/src/lib.rs`、`hud.rs`）**：
   - 在 `UserProcess` 增加 `cap_mode: AtomicBool`（默认 `false`，`sys_fork` 强制继承父进程当前 `cap_mode`），新增系统调用 `SYS_CAP_ENTER = 203` 单向原子进入不可逆能力模式。
   - 处于能力模式时，`sys_open` 与 `sys_unlink` 立即拒绝并返回 `ECAPMODE (-94)`，同时写入 `AUDIT_RING`（`AuditEventKind::CapModeDenied` / 操作标记 `CAPMODE_OPEN`、`CAPMODE_UNLINK`），`F4` HUD 与 `audit` 命令即时可见；已有合法 Capability FD 的 `read`/`write`/`fstat`/`close`/`cap_derive`/`cap_revoke`/`fork`/`waitpid`/`getpid`/`exit` 均正常放行。
2. **`[P1]` 修复 `cap_demo.elf` 固定路径 `O_TRUNC` 隐患（`user/src/bin/cap_demo.rs`、`user/syscall.rs`、`selftest.rs`、`scripts/smoke-test.sh`）**：
   - 新增 `SYS_UNLINK = 87`（支持 `expected_ino` 原子 inode-bound 删除）与 `O_EXCL = 0x80`；将 `cap_demo.rs` 改为 `/mnt/ext4/.cap_demo_<pid>_<seq>.tmp` + `O_CREAT | O_EXCL | O_RDWR` 排他创建，完整演练 `EEXIST` 防覆写、`CAP_DERIVE` 降权、`fork()` 后子进程 `SYS_CAP_ENTER()` 拦截 `open("/etc/hostname") == ECAPMODE` 与孙进程继承、父进程跨进程 `CAP_REVOKE` 级联吊销及 inode-bound 清理。
   - 在 `selftest.rs` 与 `smoke-test.sh` 中移除对 `/mnt/ext4/cap_test.txt` 残留文件的硬编码校验，改为验证零 `.cap_demo_*` 残留、Buddy/SLUB/CapTree 零泄漏与 `e2fsck -fn == 0`。
3. **`[P1]` 修复 `ext4` JBD2 事务早退泄漏 `wal_pinned` 与 Checkpoint 失败安全性（`fs/ext4.rs`、`fs/page_cache.rs`）**：
   - 在 `ext4.rs` 引入 RAII `Ext4TxGuard` 覆盖全部 7 处写/建/删/截断事务：任何 `begin_tx()` 之后的 `?` 错误早退自动调用 `abort_tx()` 完整解钉 `wal_pinned` 并清理 `tx_meta_blocks`。
   - `free_block` 释放块时同步调用 `page_cache::discard_block` 清除页缓存中的 `dirty`/`wal_pinned` 状态并从 `tx_meta_blocks` 剔除，防止回滚或释放块被后续写回污染盘面。
   - `commit_tx` 在日志提交块与 `s_start` 持久化落盘后，若 Checkpoint `writeback_blocks_and_flush` 或后置 `s_start` 归零失败，强制将卷冻结为 `self.read_only = true`，阻止后续事务复用相同 sequence 覆写尚未完成 Checkpoint 的已提交日志；新增 `verify_tx_guard_and_checkpoint_safety` 故障注入自检（`abort_unpin=0, free_block_clean=ok, ckp_fail_ro=true`）。
4. **`[P1]` 修复 `EEVDF/MLFQ` 唤醒抢占缺失与新增跨任务 `SemWake2Dispatch` 基准（`sched/mod.rs`、`sched/demo.rs`、`bench.rs`）**：
   - 抽象统一的策略感知抢占判定 `should_preempt_for_wakeup(woken_tid)`（RT/PIP 高优抢占、`MLFQ` 更高级别队列抢占、`EEVDF` 具备资格且 `vdeadline` 更早抢占），接入 `on_input_irq`、`wake_for_semaphore`、`rt_mutex_unlock`、`wake_parent_for_child_exit`、`spawn_with_config` 与 `spawn_user_task`。
   - 新增真实跨任务 **`Semaphore` 同步唤醒派发延迟（`SemWake2Dispatch`）**：在后台 CPU 竞争任务运行期间于 `IRQ0` 之外经 `Semaphore::up()` 触发交互任务唤醒，定量对比 `RR`（`64,865,220 cyc / 13t`）vs `MLFQ`（`2,485 cyc / 0t`）vs `EEVDF`（`4,995,090 cyc / 1t`）。
5. **`[P1/P2]` VMware 硬件兼容性与细节加固（`arch/cpu.rs`、`mm/vmm.rs`、`mm/mod.rs`、`shell.rs`、`serial.rs`、`drivers/ps2.rs`、`scripts/gen-disk-images.sh`）**：
   - 启动时探测 `CPUID.01H:EDX.PAT[16]` 并读取 `IA32_PAT`，复用已有 `WC (0x01)` 槽位或安全配置 `PA4 = WC`（不改动 `PA0..PA3`），将 Limine GOP 帧缓冲对应 4K（`PTE.PAT bit 7`）与 2M（`PDE.PAT bit 12`，边界按需分裂）页表项重设为 `WC` 并 `invlpg`；启动日志与 `sysinfo` 实测报告 **`FB cache: WC (PAT PA5, 4K=488 2M=1)`**。
   - PIT 未标定时打印一次性 `[WARN] PIT IRQ0 inactive`，空闲循环安全允许 `hlt` / 协作轮询避免死烤 CPU；`serial.rs::write_str_plain` 改用阻塞 `SERIAL_LOCK.lock()`（紧急路径独立走 `write_diag_raw`）；`ps2.rs` 读取 i8042 配置字节时跳过 `STATUS_AUX_DATA (0x20)` 避免吞入在途鼠标字节；统一全仓版本号与 `/etc/motd`、InitRD `/README.txt` 至 **`VexelOS v0.7.0`**。

### 第二部分：旗舰端到端闭环 `demo workload` 与 `/bin/sandbox_pipeline.elf`（Commit `ea2d812`）

- 新增第 6 个零依赖静态 `W^X` Ring 3 ELF **`user/src/bin/sandbox_pipeline.rs`**（打包至 `/bin/sandbox_pipeline.elf`，纳入 `verify-iso.sh` 全量静态与反汇编扫描）：
  - 父进程读取 `/mnt/btrfs/docs/welcome.txt`（84B，CRC32C 校验 B-Tree + PageCache），在 `/mnt/ext4` 上以 `O_CREAT | O_EXCL | O_RDWR` 创建唯一 scratch 文件 `/mnt/ext4/.wl_<pid>.tmp`；
  - 经 `SYS_CAP_DERIVE` 分别为输入/输出句柄降权，调用 `fork()` 派生 CoW 子进程；
  - 子进程调用 `SYS_CAP_ENTER()` 进入不可逆能力模式，现场验证 `open("/etc/hostname") == ECAPMODE` 与写只读输入 FD `== EACCES`（双双记入 F4 `AUDIT_RING`），随后计算 FNV-1a 64-bit 摘要并写入降权输出 FD 后正常退出；
  - 父进程 `waitpid()` 后经 `SYS_CAP_REVOKE` 级联吊销（`revokes=+2`），回读逐字节校验 128B 摘要记录，最后执行 inode-bound `SYS_UNLINK` 彻底清理。
- 内核实现 Shell 命令 **`demo workload`** 与 `bench-all` Suite 5（`[BENCH][WORKLOAD]`）：同场叠加低优持锁干扰 + 交互唤醒对照组（`RR + PIP OFF` vs `EEVDF + PIP ON`），运行 `/bin/sandbox_pipeline.elf` 并单屏汇总调度/隔离/存储/零泄漏指标（实测 `buddy_leaked=0 slub_leaked=0 slub_large_leaked=0 scratch_clean=true`，输出 `WORKLOAD PASS`），运行后可直接按 `F1–F4` 钻取实时遥测。
- 关键排障：在 `selftest.rs` 与 `bench.rs` 中分别定位出 `entries: Vec<DirEntry>` 与 `stop_bg: Arc<AtomicBool>` 仍在栈作用域内导致 `slub::snapshot()` 计入活跃对象的问题，显式提前 `drop` 后均达成精确 `slub_leaked=0`。

### 第三部分：内核命题收束、文档去噱头化、实验七与全链路重验

- **统一命题与去噱头化**：以“面向资源受限（256–512 MiB）单核虚拟机的可审计混合工作负载白盒教学内核”重写 `README.md` 与 `docs/DESIGN.md` 第 1 章，在全部文档中清洗过度表述、明确区分 QEMU + OVMF/KVM 虚拟机实测截图与待执行 VMware 实机 8 项点验、精确标注 `Warm-Cache VFS/ext4 Read+Verify` 含义与 `.gitmessage` 模板提醒 + 人工/脚本核验口径，并在 `docs/TEACHING_MANUAL.md` 增补**实验七（`demo workload` 跨子系统端到端综合实验）**。
- **全链路实测验证摘要**：
  - `make all && make verify-iso`（`--locked` **0 warnings**，60 个 Rust 文件 / 37,166 行）：生产 ISO `build/vexel-os.iso`（`30,490,624` 字节，`sha256=f2d994aaafc433829eb56b3db04fe94663cce90c9b5fb4c5e03fbbd337a9c233`），生产内核 `xmm=0 x87=0 crc32=0 out_f4=0 in_f4=0 mov_f4=0 smoke=0`，6/6 用户 ELF `static=ok W^X=ok xmm=0 x87=0 crc32=0`。
  - `make test-smoke` 5 模式全通：BIOS+ATA、UEFI+ATA、UEFI ISO-Only 均通过 **70/70** 串口标记（含 `FB cache: WC (PAT PA5, 4K=488 2M=1)`、`ext4 TxGuard & Checkpoint Safety`、`ECAPMODE`、`WORKLOAD PASS`、零 `.cap_demo_*`/`.wl_*` 残留、`e2fsck -fn == 0`、`btrfs check --readonly == 0`），BIOS/UEFI `-serial none` 均退出码 `33`，冒烟前后生产 ISO SHA-256 完全一致。
  - `make bench` 刷新 [`docs/BENCHMARKS.md`](./BENCHMARKS.md)（严格匹配 `f2d994aa...`），`make screenshot` 刷新并目检 4 张 `1280×800` QEMU + OVMF/KVM HUD 截图，重出 [`docs/VexelOS-系统设计文档.pdf`](./VexelOS-系统设计文档.pdf) 通过全量 fail-closed 门禁，全仓本地代理/网关前缀检索 **0 命中**。


---

## M7：面向 AI Agent 并发执行的白盒内核重构（M7a 内核冻结 `43e160d` + M7b 文档体系重塑）

- **日期**：`2026-12-09 ~ 2026-12-10`
- **分支**：`ycyc/m7-ai-native`（基于 `ycyc/m6-thesis-closure` @ `3fd6b54`；保持 1 个直接外部 Crate `limine 0.5.0` 与零 XMM/x87/`crc32` 红线不变）

### M7a：AI-Native 内核子系统实现与 Carbon + Astra 三轮对抗审查零 P0/P1 放行（Commits `f592f95` .. `43e160d`）

1. **底座加固与 AI-Native 内存/QoS 原语（Commit `f592f95`）**：
   - 修复 M6 审查遗留的 `ext4` WAL 失败路径：`abort_tx()` 经 `page_cache::abort_wal_blocks` 丢弃未提交脏页并重载前像（或冻结 `read_only=true`）；`commit_tx()` 在 `s_start`/flush/Checkpoint 失败时同样丢弃脏元数据并冻结只读；将 `PageCache` 索引重构为无堆开放寻址 `PageIndex`、`RamDisk::overrides` 改用 Buddy 页帧记账，并为 ATA `CMD_CACHE_FLUSH` 配置独立 15s / 30M 轮询预算。
   - 新增统一 `SandboxMemAccount` 硬配额（跨 VM 与 `/wt MemTier`、`fork()` 共享、单调收紧、超额 `-12 ENOMEM` + `MEM_QUOTA` 审计）、`2 MiB` 共享只读模板与在线 `2M→4K` CoW 裂变、`PG_ZERO_ON_FREE` 确定性 4 KiB 擦除与 `RDTSC` 成本统计，以及三级单调 `AgentRole` QoS（`Coordinator / Worker / IdleGc`，自提权返 `EPERM` + `ROLE_DENY`）。
2. **内核原生 `/wt` Checkout 引擎与 20 受控系统调用（Commit `4db280f`）**：
   - 在 `kernel/src/fs/checkout.rs` 独立以 `no_std` Rust 实现挂载于 `/wt` 的 `WorktreeFs`（架构理念致谢 `stencil-hq/ovnfs` 启发，零代码复制）：四类 `PathClass`（`Source`、`Cache`、`Local { is_secret }`、`Hidden`）、单调 `Change-Time Fence`、53-bit `Slot+Gen` `file_id`、Whiteout + $O(1)$ 目录 `Redirect`、$O(1)$ `snap`/`fork`、三路哈希冲突 `wt_apply`（`ECONFLICT=-117` + `ext4` JBD2 WAL 落盘回读）、乐观 `wt_discard(if_touched)` 与异步 `wt-trash-gc`（`IDLE_GC`）；新增 `SYS_SANDBOX_CTL (204)`、`SYS_WT_CREATE (210)`、`SYS_WT_CTL (211)`（系统调用总计 20 个）。
3. **Ring 3 旗舰闭环 `/bin/agent_demo.elf`、`bench-agent` (B1–B4) 与 F1/F4 HUD 扩展（Commits `a304e7e`、`c5accfa`）**：
   - 新增第 7 个静态 `W^X` Ring 3 ELF `/bin/agent_demo.elf`（`demo agent` 6 步闭环输出 `AGENT DEMO PASS`）、`kernel/src/agent_bench.rs`（B1–B4 定量基准），并在 F1 接入 `Quota / Zero-on-Free / 2M->4K Splits / WT-MemTier`、F4 接入 `/wt` 挂载点与 `Checkouts / Denials` 遥测。
4. **Carbon（`PASS`）+ Astra（三轮终审 `PASS`）双模型独立对抗审查缺陷全量闭环（Commits `034a279`、`b4369c7`、`43e160d`）**：
   - **`[P0-1]` `cap_mode` 绑定顺序与血缘授权**：进入 `cap_mode` 后对任意 `bound_wt_id != arg1`（含 `0`）无条件拒绝 `ECAPMODE`，强验 Checkout `owner_pid` + `fork()` 血缘链，并在 `checkout::bind_account` 中原子迁移既有 Upper 与 `frozen_layers` 页帧配额（超额先拒不改状态）。
   - **`[P0-2]` `/` 重入自锁根除**：`capture_base_sources` 拒绝 `"/"`、`"/wt"`、`"/wt/*"`、`"/wt"` 祖先及 `"/proc"`，防范全部基线回退路径重入 `/wt` 引发同线程 `REGISTRY TaskMutex` 自死锁。
   - **`[P0-3]` `PageIndex` 满桶死循环与 `IF=0` 堆分配根除**：扩容至 1024 桶并在 `PAGE_CACHE_IO (IF=1)` 预分配，强制 `>=1` 空槽哨兵与有界后移删除循环。
   - **`[P1-1..P1-4]` 存储、一致性与内存安全闭环**：`ext4` Step 1 数据写回失败调用 `abort_wal_blocks`；53-bit `file_id` 嵌入 14-bit 代际 + `ESTALE (-116)` + 单 `REGISTRY` 锁覆写 `*_bound` 根除 TOCTOU；新增 `opaque` 目录防复活、禁止目录自嵌套并重写嵌套 `Redirect`、`APPLY_LOCK` + before-image 回滚、祖先目录 `host_path_epoch` 传播、`enable_zero_on_free()` 回溯标记既有私有页及 `refcount==1` 就地 CoW 晋升页。
   - **`[P1-5]` 公平带 `AgentRole` PIP/MLFQ 贯通与 B1–B3 评测严谨性升级**：确立单调优先级 `PRIO_IDLE_GC(8) < PRIO_NORMAL(10) < PRIO_COORDINATOR(12) < PRIO_RT_LOW(25)`，实现公平带 PIP 临时传播 EEVDF 权重/`vdeadline` 与 MLFQ 提升并在解锁恢复、`IdleGc` 跨 Boost 钳位 `Q3`；B1 补齐 `Source-Only` WAL 对照、`wt_apply`（31 wb）与 `gc_drain`（`5,850 cyc`）；B2 升级严格奇偶 `(r & 1)` 交替与真实 Buddy/Account 物理增量对比（`4 KiB` vs `2048 KiB`）；B3 升级为**严格四组单因子消融**（`1.20B → 50.1K/25.0M → 49.4K/61.2K (408× P95 压平, pip=16) → 50.0K/56.7K`）。
- **冻结内核验证基线（`43e160d`）**：65 个 `.rs` 文件 / 45,408 行代码，`build/vexel-os.iso`（`30,799,872` 字节，SHA-256 `825232afd1bda2e65aaf2f5c3e240c1d3ac18abcfe86d91227bc1dc0da395feb`），`make verify-iso`（7/7 ELF 洁净）全绿，`make test-smoke`（5 模式、78/78 标记 + `e2fsck -fn == 0` + `btrfs check == 0`）全绿，`make bench` 刷新 [`docs/BENCHMARKS.md`](./BENCHMARKS.md)。

### M7b：内核 100% 冻结下的 AI-Native 文档体系、HUD 截图与离线全开源 PDF 重塑

- **零内核改动约束**：严格冻结 `kernel/`、`user/`、`boot/`、`Makefile`、`Dockerfile`、`Cargo.*` 及构建/冒烟/校验脚本，全程保持 `build/vexel-os.iso` SHA-256 逐位等于 `825232afd1bda2e65aaf2f5c3e240c1d3ac18abcfe86d91227bc1dc0da395feb`。
- **最新 HUD 截图与离线矢量图**：微调 `scripts/capture-screenshot.sh` 增跑 `demo agent` 并以冻结 ISO 重采 4 张 `1280×800` QEMU+OVMF/KVM HUD 截图至 `docs/images/hud-f{1-memory,2-vmm,3-sched-pip,4-fs-audit}.png`（同步更新 `docs/assets/m4-hud-*.png`），新建纯开源字体离线矢量图 `docs/images/vexelos-arch.svg` 与 `docs/images/ai-native-checkout-arch.svg` 并逐张视觉核验。
- **全套参赛文档重构与 PDF 门禁**：以「VexelOS：面向 AI Agent 并发执行的白盒教学操作系统内核」全面重塑 `README.md` 与 `docs/DESIGN.md`，增补 `docs/TEACHING_MANUAL.md` 实验八、更新 `docs/THIRD_PARTY.md`（正式致谢 `stencil-hq/ovnfs` 启发）、`docs/VMWARE_CHECKLIST.md`（`35d529f` 已实机确认、`43e160d` 待最终 8 项点验，远端项目名统一为 `VexelOS`）、`docs/DEVLOG.md` 与 `docs/AI_USAGE.md`，并经 `scripts/build-docs-pdf.sh` 重新导出 `docs/VexelOS-系统设计文档.pdf` 通过全套字体、Poppler、URI、链接、零代理前缀与视觉抽检门禁。

---

## M8：裸机 Intel `e1000` 网络协议栈、`CAP_NET` 能力化隔离与独立仓 `mini-pi` 实战闭环（内核冻结 `7c3f3e7`）

- **日期**：`2026-12-10`
- **分支**：`ycyc/m8-net-stack`（基于 `main` @ `d20d97a`；根仓严格维持仅 1 个直接外部 Crate `limine 0.5.0`，伴生独立仓 `ycyc0421/mini-pi` 0 外部 Crate，全链路零 XMM/x87/`crc32` 红线不变）

### M8a：裸机 PCI Intel `e1000`、原生 L2–L4 TCP/IP 与 Capsicum `CAP_NET`（Commits `62d4345`、`7147f90`、`bbbc4f7`）

1. **PCI 总线枚举与 Intel `e1000` 裸机网卡驱动（`drivers/{pci,e1000}.rs`）**：
   - 新增 PCI Mechanism #1 (`0xCF8`/`0xCFC`) 枚举与 PCI-to-PCI 桥接二级总线递归扫描，原生支持 Intel `82540EM` (`0x100E`, QEMU)、`82545EM` (`0x100F`, VMware)、`82574L` (`0x10D3`) 与 `82543GC` (`0x1004`)；BAR0 映射为不可缓存 `UC` MMIO（可见于 F2 HUD `pci.e1000.mmio` `128 KiB`），维护 `32 × 2048B` Buddy DMA 收发环，无网卡时静默安全降级。
2. **零第三方 Crate 原生 L2–L4 TCP/IP 协议栈（`kernel/src/net/`，9 文件 2,845 行）**：
   - 从零以 `no_std` Rust 实现 Ethernet II、ARP、IPv4、ICMP Echo、UDP、DHCPv4、DNS A 记录查询与 16 槽静态缓冲 RFC 9293 TCP 客户端，启动自动完成 DHCP（QEMU SLIRP `10.0.2.15/24`, `gw=10.0.2.2`, `dns=10.0.2.3`）。
3. **23 项受控系统调用、`CAP_NET` 单端点防外泄与 `/bin/net_demo.elf`**：
   - 新增 `SYS_NET_CONNECT (220)`、`SYS_NET_RESOLVE (221)`、`SYS_NET_INFO (222)`、`SANDBOX_OP_ALLOW_NET_ENDPOINT (8)`、`SANDBOX_OP_GET_PROMPT (9)` 与 `WT_OP_LIST (12)`；实现 `cap_mode` 下永久封禁 DNS 外泄、单端点白名单防篡改、`TcpSocket` 跨 `fork()` `CAP_REVOKE` 即时熔断（`EREVOKED=-128`）、F4 `NET_DENY` 审计与 Shell `net`/`ping`/`demo net`；新增第 8 个静态 `W^X` Ring 3 ELF `/bin/net_demo.elf` 与 `smoke-test.sh` Mode 6（UEFI + ATA + Intel `e1000` SLIRP）。

### M8b & M8c：伴生独立仓 [`ycyc0421/mini-pi`](https://github.com/ycyc0421/mini-pi) 与 Shell `pi` / Mode 6 端到端闭环（Commits `c319c89`、`f9990ab`、`6a3d449`、`36994e5`）

- 独立研发并开源伴生仓库 `https://github.com/ycyc0421/mini-pi`（MIT License，0 外部 Crate，最终锁定 commit `1be4f3c3f7e9753dc45505cecf6de748b3eba6b2`），镜像快照至 `third_party/mini-pi/` 并完整登记于 [`docs/THIRD_PARTY.md`](./THIRD_PARTY.md)，确保评审环境 100% 离线编译与复现：
  - `mini-pi-core`（5 文件 2,331 行，`cargo test --offline` **20/20 PASS**）：纯 `no_std + alloc` 手写 HTTP/1.1（含 `chunked` 防溢出解码）、JSON 解析器与 ReAct 工具引擎；
  - `mini-pi-vexel`（4 文件 1,404 行 → 第 9 个 Ring 3 ELF `/bin/mini_pi.elf`）：严格 fail-closed 绑定 `/mnt/ext4/.pi_workspace` 创建 `/wt/pi-agent`，先序锁定 `gw:18080` 后立即 `SYS_CAP_ENTER()`；
  - `bridge/llm_bridge.py`（1,235 行纯 Python 3 标准库，`--self-test` PASS）：支持 `--mode mock` / `--mode ollama` / `--mode proxy`（HTTPS TLS 上游终结与宿主机凭据隔离）。
- 接入 Shell **`pi [prompt]`** / **`pi diff`** / **`pi apply`** / **`pi discard`** / **`pi --force`**，并在 Mode 6 自动化冒烟中跑通 `llm_bridge.py --mode mock` → `/bin/mini_pi.elf` 4 轮 ReAct（`.env` `SECRET_DENY` + `1.1.1.1:80` `NET_DENY`）→ 协调者 `wt_apply` → 宿主机 `debugfs` 验证 `/.pi_workspace/src/app.rs` 含 `pub fn add(a: i32, b: i32) -> i32` + `e2fsck -fn == 0` + `btrfs check == 0` + `active_tcp=0 buddy_leaked=0 slub_leaked=0`。

### 五轮 Carbon + Astra 独立双审缺陷全量闭环（Commits `af6bdb1`、`e06d8d3`、`a60935c`、`c710406`、`7c3f3e7`）

M8 代码冻结前累计经历 **5 轮 Carbon + Astra 独立只读双审**，逐轮抓出并彻底闭环多类深层内核与伴生程序缺陷：

1. **Round 1–2（`af6bdb1` & 上游 `mini-pi` `8286cd6`）**：
   - **`[P0-1]` `SYS_CLOSE` `IF=0` 死锁**：`CapTable::close` 改为仅在 `IrqSpinLock` 内摘除 `CapFdEntry`，释放锁恢复 `IF=1` 后再于锁外析构执行 `tcp::close`（配 PIT 停滞安全 `NetDeadline` <=10 ticks）；
   - **`[P0-2]` `net::poll()` 16 KiB 栈递归重入**：新增 `IN_NET_POLL` RAII 守卫与非阻塞 `ipv4::try_send_parts`，全部 RX 回包/重传/窗口更新/FIN 走非阻塞路径，`arp::resolve` 拒绝在 `IF=0`/持锁/`poll` 内阻塞；
   - **`mini-pi` `chunked` `end+2` 整数回绕**：`mini-pi-core/src/http.rs` 使用 `end.checked_add(2)` 防回绕切片越界；
   - **网络栈与 `CAP_NET` / Checkout / CI 全量加固**：TCP 四元组 + RFC 9293 RST 窗口 + `snd_wnd - in_flight` 流控 + `last_adv_wnd` 窗口重开 + `peek_recv/consume_recv` 防 `EFAULT` 丢字节；PCI 16-bit Command 写防破坏 Status W1C + `CTRL.RST` 失败释放 DMA 帧；每进程 `UserProcess` 私有 Prompt（`fork` 不继承、退出 `write_volatile` 擦除）；`verify-iso.sh` 升级至 4 KiB 跨 `PT_LOAD` 页级 `W^X` 审计；`llm_bridge.py` 引入零体读取 `NoRedirectHandler` 禁 3xx 重定向与线程创建前 `MAX_CONCURRENT_REQUESTS=16` 信号量限流（`1be4f3c`）。
2. **Round 3（`e06d8d3`）**：
   - **全 Limine 物理内存图 BAR 校验与失败显式关 MEM/BME**：`buddy::init` 登记全部非 PCI-MMIO 物理区间，`pci::probe_mmio_bar0` 与 `e1000::init` 失败时显式 16-bit 写清零 `MEM_SPACE|BUS_MASTER`；
   - **DNS 逐 Wire Label 防 `'.'` 注入与 DHCP 强制非零 Option 54**：逐标签 `Vec<Vec<u8>>` 比对阻断伪造单标签欺骗，强制校验 `OFFER`/`ACK` Option 54 非零且一致；
   - **Checkout 512 项统一有界上限与 `sync_all` 回滚**：`readdir_bounded_by_id` + `MAX_REVIEWABLE_DIFFS=512`（超限返 `TooManyChanges`/`E2BIG`），`apply_checkout` 将 `vfs::sync_all()` 纳入失败 before-image 回滚；
   - **`fork()` 共享 TCP 套接字读互斥**：`TcpSocketFd` 新增 `read_busy` + `IF=1` `lock_read()` 串行化 `peek→copy_to_user→consume`。
3. **Round 4–5 终审收口（`a60935c`、`c710406`、`7c3f3e7`）**：
   - **`memmap_truncated` 强拒绝**：启动期若 Limine 内存图溢出截断，`buddy::overlaps_ram_or_reserved` 强制 fail-closed 拒映任何 PCI BAR；
   - **`apply` 提交后清层与 `b.size` 冲突校验**：补齐 `apply_checkout` 三路冲突检测中的 `b.size != live_len`（与 `diff` 的 `size/mode/fnv64/crc32c` 完全对齐）及提交后清理已合并 Upper/frozen 层。
- **冻结内核验证基线（`7c3f3e7`）**：核心仓 `kernel/` + `user/` 共 **77 `.rs` / 52,617 行**（+ 伴生 `third_party/mini-pi/` **9 `.rs` / 3,735 行**），`build/vexel-os.iso`（`31,377,408` 字节，SHA-256 `23aca531d005e43c6e16ad97c5bbc30a3cb2bbfe9b8eb2ce1e6c313ca1ea20a0`），`make verify-iso`（9/9 页级 `W^X` ELF 洁净）全绿，`make test-smoke`（**6/6 模式全绿**）全绿。

### M8d：冻结内核下的文档体系升级、实测 M8 HUD 截图、实验九与全开源 PDF 重建

- 严格冻结 `kernel/`、`user/`、`boot/`、`third_party/`、`Dockerfile`、`Makefile`、`Cargo.*` 及构建/冒烟/校验脚本，全程保持 `build/vexel-os.iso` SHA-256 严格为 `23aca531d005e43c6e16ad97c5bbc30a3cb2bbfe9b8eb2ce1e6c313ca1ea20a0`。
- 直接基于冻结 ISO 在 KVM 下执行 `scripts/run-bench.sh` 刷新 [`docs/BENCHMARKS.md`](./BENCHMARKS.md)（`7c3f3e7` / `23aca531...`）；扩展 `scripts/capture-screenshot.sh` 挂载 Intel `e1000` SLIRP 与 `llm_bridge.py --mode mock` 运行 `demo agent` + `net info` + `demo net` + `pi` 并重采目检全部 4 张 `1280×800` HUD 截图（F1 呈现活跃 `WT-MemTier=1p`、F2 呈现 `pci.e1000.mmio` VMA、F4 呈现 `active=1` `/wt/pi-agent` 及 `NET_DENY`/`SECRET_DENY` 审计链）。
- 新增离线纯开源字体架构图 `docs/images/m8-net-minipi-arch.svg` 并刷新 `docs/images/vexelos-arch.svg`；全面更新 `README.md`、`docs/DESIGN.md`（新增第 7 章 M8 专章并逐字对齐 Suite 1–6 / B1–B4）、`docs/TEACHING_MANUAL.md`（修复实验六计数表述并增补**实验九**）、`docs/VMWARE_CHECKLIST.md`（扩展至 10 项含 Intel `e1000` `82545EM` `0x100F` NAT 验收）、`docs/DEVLOG.md` 与 `docs/AI_USAGE.md`，并经 `scripts/build-docs-pdf.sh` 重建且全量目检 `docs/VexelOS-系统设计文档.pdf`。
