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

在 M0 初版验证通过（`425091d`）后，团队引入 `opencodex/MDKJ/gpt-6.2-astra` 对 M0 代码、构建脚本与合规文档执行了只读交叉审查，并逐项评估形成了**采纳落地**与**延后至 M5**两类决策：

- **已在本轮 M0 加固中采纳并落地**：
  1. **GOP Framebuffer P0/P1 安全加固（`kernel/src/fb.rs`）**：校验非空地址、`MemoryModel::RGB`、非零尺寸、16/24/32 bpp、`width * bytes_per_pixel <= pitch`、`pitch * height <= isize::MAX` 与 RGB 掩码合法性；按 64-bit 精确线性公式缩放任意 `mask_size`；仅在地址与 pitch 严格满足 4B/2B 对齐时使用 `u32`/`u16` `write_volatile`，其余情况安全退回逐字节 `u8` `write_volatile`；异常格式记录串口警告后跳过绘屏。
  2. **COM1 缺失 UART / 浮空总线防护（`kernel/src/serial.rs`）**：初始化检测 `LSR == 0xFF`、Scratch 寄存器 (`0x3FF`) `0xA5`/`0x5A` 读写与 16550 Loopback (`MCR = 0x1E`, `0xAE` 回环)，不可用时置 `SERIAL_AVAILABLE = false` 零延迟跳过写入；发送轮询上限收敛为 `10,000` 次并在超时或 `0xFF` 浮空总线时丢弃字节。
  3. **M1 PMM/VMM 完整内存映射表保留（`kernel/src/boot.rs`）**：引入 `MAX_MEMORY_REGIONS = 256` 定长表与完整 `MemoryRegionKind` 枚举（覆盖 Limine 全部 8 种内存类型），记录 `total_entries` 与 `truncated`，暴露 `memory_regions()` / `usable_regions()` / `usable_bytes()` / `usable_region_count()` 供 M1 直接消费。
  4. **构建隔离、原子 ISO 与清洁检出体验（`scripts/build-iso.sh`、`Makefile`、`Dockerfile`）**：隔离 `target/prod` 与 `target/smoke`、启用 `cargo build --locked`、临时 ISO 原子 `mv -f`、打包 `/notices/`、`Makefile` 为 `build/vexel-os.iso` 提供显式构建规则并新增 `build`/`run` 入口、`Dockerfile` 锁定 Limine `v9.6.7-binary` (`ee5d29cd0a8034612dcd1df3f00052480db785c5`)。
  5. **合规文档与提交护栏**：`docs/THIRD_PARTY.md` 补全 Limine 与 Spleen 完整 BSD-2-Clause 原文及 `Cargo.lock` 摘要，`kernel/src/font.rs` 补齐 BSD-2-Clause 文件头，`docs/LICENSE-DOCS.md` 与 `README.md` 明确 MIT 与 CC-BY-SA 4.0 范围，`.gitmessage` 改为 `<REQUIRED: ...>` 强制占位符。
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
- **目标**：在不引入任何额外第三方依赖 crate 的前提下（仅 `core` + `alloc` + 既有 `limine`），完成 100% 工业级架构的 x86_64 中断与异常基础、100 Hz 时钟与 TSC 标定、Linux Buddy 物理页分配器、Linux SLUB 内核堆、4 级混合分页（4 KiB / 2 MiB + 在线分裂 + PCID）、Linux 风格 VMA 区间管理与按需调页 `#PF`、i8042 PS/2 键盘驱动、双缓冲 GOP 图形控制台及 `vexel> ` 交互式 Shell。

### 关键架构设计与实现

1. **同步原语与硬件架构层（`kernel/src/sync.rs`、`kernel/src/arch/`）**：
   - `sync.rs`：实现 IRQ-Saving 自旋锁 `IrqSpinLock<T>`（加锁前保存 `RFLAGS` 并 `cli`，解锁时精确恢复 `RFLAGS.IF`），覆盖 Buddy、SLUB、VMM、VMA、COM1、GOP 控制台与 PS/2 环形缓冲区，且严格保持 `SLUB -> BUDDY` 与 `CONSOLE` 叶锁的单向锁序，彻底杜绝中断重入死锁。
   - `arch/gdt.rs`：按 `SYSCALL`/`SYSRET` 硬件规范排布 64-bit GDT（`0x00` Null、`0x08` KCode64、`0x10` KData、`0x18` UData DPL3、`0x20` UCode64 DPL3、`0x28` 16-byte TSS），通过 `retfq` 重载 `CS`、加载 `0x10` 数据段、清零 `FS/GS` 并 `ltr 0x28`；为 `IST1 (#DF)`、`IST2 (#NMI)`、`IST3 (#MC)` 独立配置 16 KiB 异常栈，并在 VMM 就绪后将 `IST1` 迁移至带底端未映射 Guard Page 的 20 KiB 保护区（`0xfffff00000000000..+20K`）。
   - `arch/cpu.rs`：通过 CPUID 完整探测 `nx/wp/pge/pcid/invpcid/smep/smap/pdpe1gb/apic/tsc/invariant_tsc`，按序启用 `EFER.NXE`、`CR0.WP`、`CR4.PGE`、`CR4.SMEP` 与 `CR4.PCIDE`（置位 `CR4.PCIDE` 前显式清零 `CR3[11:0]` 防止 `#GP`），提供 `rdtsc()` 与 `lfence` 串行化 `rdtsc_ordered()`。
   - `arch/idt.rs`：256 项 64-bit IDT，利用 `#[unsafe(naked)]` + `core::arch::naked_asm!` 统一压入 16 字节对齐的 `TrapFrame`（直接兼容 M2 抢占式上下文切换）；`#DF`/`#NMI`/`#MC` 绑定 `IST1`/`IST2`/`IST3`；`#BP` 干净计数返回；`#PF` 读取 `CR2`、解码 `P/W/U/R/I` 并查询 `VmaMap`，对合法的未映射 `Anonymous + DEMAND` 区间自动分配清零 4 KiB 帧并补页恢复，非法访问输出完整 4 级 `walk_va` 与寄存器诊断转储。
   - `arch/pic.rs` & `arch/pit.rs`：双 8259A PIC 重映射至 `0x20..0x2F`，识别并安全过滤 IRQ7/IRQ15 伪中断，仅解除 IRQ0/IRQ1 屏蔽；PIT Channel 0 固定 100 Hz（除数 `11932`），原子递增 `TICKS` 并在 `sti` 下标定 `tsc_per_tick`。
2. **工业级内存管理全栈（`kernel/src/mm/`）**：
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
- [x] **GOP 控制台视觉核验**：[`docs/assets/m1-console-preview.png`](./assets/m1-console-preview.png)（`1280x800`）已实机截图并人工核验顶部实时状态栏、彩色自检输出与 `vexel> ` 提示符清晰无花屏。
