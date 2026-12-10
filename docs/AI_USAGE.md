# AI 辅助开发披露台账 (AI Usage Disclosure Ledger)

本台账依据 **2026 全国大学生计算机系统能力大赛 · 操作系统设计赛** 章程第八条建立，持续、如实记录 **VexelOS**（队伍 ID：`T2026102699913644`，赛道：`26OS_HDK`）在研发过程中使用生成式 AI 辅助工具的全部场景、产出范围、人工审查与实测验证记录。

## 记录规范

1. 每次借助 AI 完成设计、脚手架、代码、构建脚本、交叉审查或文档时，均需在本台账追加条目，并与 Git Commit 保持对应。
2. 仓库已配置提交模板 [`.gitmessage`](../.gitmessage)，主要特性开发与交叉审查提交均显式标注 `AI-Assisted`、`AI-Tool` 与 `AI-Scope` 三项标准 Trailer（通过 `<REQUIRED: ...>` 占位符提醒，并结合人工/脚本核验）；少量单行微修提交（`43e160d`、`a60935c`、`c710406`）为保留冻结提交历史未改写，均已在本台账对应里程碑条目中完整交叉登记。
3. 所有 AI 辅助产出均须经过人工代码审查、协议与许可证合规核查，并在真实构建环境与模拟器/虚拟机测试通过后方可合入。

---

## 披露记录

### [M0-01] 项目合规脚手架、Docker 构建流水线与最小 Limine+Rust 内核引导

- **阶段 / 里程碑**：`M0`（合规立项、构建环境与最小可启动 ISO）
- **日期**：`2026-12-08`
- **工具与模型**：Antigravity Agent（Gemini 大语言模型）
- **使用场景**：
  1. 生成 Day-1 合规文档骨架（MIT/CC-BY-SA 许可、`AI_USAGE.md`、`DEVLOG.md`、`THIRD_PARTY.md`、`.gitmessage`、`.gitignore`、`README.md`）。
  2. 编写可复现 `Dockerfile`（封装固定 Rust Nightly、Limine `v9.x-binary`、`xorriso`、QEMU 与 OVMF）、`Makefile` 与 ISO 打包/冒烟测试脚本。
  3. 编写最小 `no_std` Rust `x86_64` 内核原型（`serial.rs` COM1 驱动、`boot.rs` Limine 请求解析、`font.rs` 8x16 字库封装、`fb.rs` 像素格式自适应 GOP 绘屏驱动、`main.rs` 看板渲染与 `qemu-test` 冒烟自检、`linker.ld` Higher-Half 链接脚本）。
- **第三方来源核验**：
  - Limine 引导协议与 `limine.conf` 语法核验自官方 `limine-bootloader/limine`（`v9.x-binary`）与 `limine-rust-template`。
  - 8x16 ASCII 点阵字库选用 BSD-2-Clause 协议的 Spleen 8x16 v2.3.0（避开 GPL 字体以保障与 MIT 协议兼容），已登记至 [THIRD_PARTY.md](./THIRD_PARTY.md)。
- **人工审查与实测验证**：
  - 完成全量代码与链接脚本审查，确认默认构建零 VirtIO 依赖且不触碰 QEMU 专属 `0xf4` 退出端口。
  - 在 Docker 中执行 `make docker-image`、`make iso`（产出 `4,161,536` 字节 `build/vexel-os.iso`）、`make verify-iso`（El Torito 确认同时含 BIOS `/boot/limine/limine-bios-cd.bin` 与 UEFI `/boot/limine/limine-uefi-cd.bin` 引导项）与 `make test-smoke`（BIOS `X86BIOS` 与 UEFI `UEFI64` 双模式退出码 `33`、9/9 串口标记全量通过）。
  - 使用 `make screenshot` 抓取默认镜像 UEFI GOP 启动画面 [`docs/assets/m0-boot-preview.png`](./assets/m0-boot-preview.png)（`1280x800`）并人工核验色彩、布局与字符渲染无花屏。
- **对应 Commit**：`4389c10`（合规基线）、`a46a850`（Docker/Makefile 流水线）、`0319e69`（最小内核）、`425091d`（验证归档）。

---

### [M0-02] Astra M0 跨模型只读审查与安全/构建/合规加固

- **阶段 / 里程碑**：`M0`（M0 加固收口，为 M1 PMM/VMM/IDT 奠定安全基线）
- **日期**：`2026-12-08`
- **工具与模型**：
  - 独立交叉审查：`Astra`（只读代码/构建/合规审查）
  - 加固实现与验证：Antigravity Agent（Gemini 大语言模型）
- **使用场景与采纳决策**：
  1. **采纳并落地的 P0/P1 安全与兼容性加固**：
     - `kernel/src/fb.rs`：增加帧缓冲空指针、非 RGB 模型、分辨率/bpp（16/24/32）、`width * bpp/8 <= pitch`、`pitch * height <= isize::MAX` 与 RGB 掩码范围校验；修正任意位宽通道线性缩放（兼容 RGB565 及 >8-bit 通道无移位 UB）；按对齐严格分派 `u32`/`u16`/`u8` `write_volatile`，畸形格式输出串口警告并优雅跳过绘屏。
     - `kernel/src/serial.rs`：增加 COM1 浮空总线 (`LSR == 0xFF`) 检测、Scratch 寄存器 (`0x3FF`) 读写验证与 16550 Loopback 自检；引入 `SERIAL_AVAILABLE` 状态位，无串口 VMware 环境下零延迟返回；发送超时或浮空总线时优雅丢弃字节。
     - `kernel/src/boot.rs`：移除 6 条可用区截断，改为 `MAX_MEMORY_REGIONS = 256` 定长全量存储全部 8 种 Limine 内存类型，记录 `total_entries` 与 `truncated`，提供 `memory_regions()` / `usable_regions()` / `usable_bytes()` / `usable_region_count()` 接口供 M1 PMM/VMM 直接复用。
  2. **采纳并落地的构建隔离与可复现加固**：
     - `scripts/build-iso.sh`：生产与冒烟构建严格隔离 `CARGO_TARGET_DIR`（`target/prod` vs `target/smoke`）与 staging 目录（`build/staging-prod` vs `build/staging-smoke`）；强制 `cargo build --locked`；临时 ISO + `limine bios-install` + 原子 `mv -f` 替换；向 ISO `/notices/` 打包 `LICENSE`、`docs/LICENSE-DOCS.md`、`docs/THIRD_PARTY.md`。
     - `Makefile`：为 `build/vexel-os.iso` 增加显式构建规则与依赖追踪，保证全新检出目录执行 `make verify-iso` / `make run` / `make run-uefi` / `make screenshot` 均可自动产出 ISO。
     - `Dockerfile`：将 Limine 锁定到精确验证标签与 Commit（`v9.6.7-binary` / `ee5d29cd0a8034612dcd1df3f00052480db785c5`）。
  3. **采纳并落地的合规与文档完善**：
     - `docs/THIRD_PARTY.md` 补齐 Limine 与 Spleen 8x16 完整 BSD-2-Clause 原文及免责声明，并补充 `Cargo.lock` 依赖摘要；`kernel/src/font.rs` 增加 BSD-2-Clause 归属头；`docs/LICENSE-DOCS.md` 与 `README.md` 明确 MIT 代码与 CC-BY-SA 4.0 文档边界；`.gitmessage` 改为 `<REQUIRED: ...>` 占位符提醒（辅以逐提交人工/脚本核验）；`docs/DEVLOG.md` 记录 `x86_64-unknown-none` target spec 检查结果（`disable-redzone`、SIMD/soft-float）。
  4. **经评估延后至 M5（终版冻结打包）的建议**：
     - 离线 Cargo Crate `vendor/` 目录打包与 Ubuntu `apt` 全量包版本精确锁定延后至 M5 赛事终版归档阶段实施，避免在 M0-M4 频繁迭代期引入过大仓库体积与基础镜像维护负担。
- **人工审查与实测验证**：
  - 重建 `vexelos-builder:latest` 镜像并验证 Limine tag/commit 断言通过。
  - 在干净工作区执行生产构建与 `make verify-iso`、`make test-smoke`，核验 BIOS+UEFI El Torito、ISO `/notices/` 完整包含、生产 ELF 不含 `0xf4` 冒烟退出路径、UEFI 冒烟无损保留 `8` 条可用区 / `32` 条总区域（`truncated=false`），且冒烟测试后生产 `build/vexel-os.iso` 完好无损。
- **对应 Commit**：`049c426`（`fix(m0)` 加固收口提交）。

---

### [M1-01] 中断体系、100 Hz 时钟、Linux Buddy/SLUB、4K/2M 混合分页 + PCID 与双缓冲控制台

- **阶段 / 里程碑**：`M1`（中断、时钟、Linux 风格内存管理全栈、PS/2 输入与交互式控制台）
- **日期**：`2026-12-08`
- **工具与模型**：Antigravity Agent（Gemini 大语言模型）
- **使用场景**：
  1. 编写中断安全同步原语 `kernel/src/sync.rs`（`IrqSpinLock`）与 `kernel/src/arch/` 全套底层模块（`cpu.rs` CPUID 与 NXE/WP/PGE/SMEP/PCIDE 激活、`gdt.rs` `SYSRET` 序 64-bit GDT 与 IST1/2/3 TSS、`idt.rs` 256 项 `naked_asm!` 统一 `TrapFrame` 入口与 `#BP`/`#PF` 分发、`pic.rs` 双 8259A 重映射与伪中断处理、`pit.rs` 100 Hz 时钟与 TSC 标定）。
  2. 编写 `kernel/src/mm/` 零外部依赖 Linux 风格内存管理栈：`addr.rs`、`buddy.rs`（Linux Buddy Order `0..=10` 与 `PageMeta`）、`slub.rs`（Linux SLUB `#[global_allocator]` `kmalloc-16..2048` + 大块直通 Buddy）、`vmm.rs`（4 级页表、`map_2m`、`split_2m_page`、`walk_va`、PCID 感知 `switch_cr3` 与 IST1 Guard Page 保护栈）、`vma.rs`（`BTreeMap` 区间管理器与 `#PF` 按需调页）。
  3. 编写 `kernel/src/drivers/ps2.rs`（有界初始化 i8042 Scancode Set 1 键盘驱动）、`kernel/src/console.rs`（RAM 双缓冲 GOP 图形控制台、ANSI SGR 彩色、顶部实时状态栏与纯串口优雅降级）、`kernel/src/selftest.rs` 与 `kernel/src/shell.rs`（10 条 M1 交互式内核命令）。
  4. 更新 `kernel/linker.ld`（导出内核段边界符号供 VMA 登记）、`Makefile`、`boot/limine*.conf`、`scripts/smoke-test.sh`、`scripts/capture-screenshot.sh` 与 `docs/DEVLOG.md`。
- **第三方来源与依赖核验**：
  - 本里程碑零新增外部 Cargo crate（继续沿用锁定 `Cargo.lock` 的 `limine = "0.5.0"` 与 Rust 内置 `core`/`alloc`），无需修改 `Cargo.lock` 或 `docs/THIRD_PARTY.md`。
- **人工审查与实测验证**：
  - 排查并修复了 `gdt::init()` 中 `retfq` 内联汇编 `lateout(reg)` 寄存器别名导致的 `#GP`（改为 `out(reg)` 与 `const` 选择子），使 `prod` 与 `smoke` 均达到 release 零警告编译。
  - 在 Docker (`vexelos-builder:latest`) 中完整通过 `make verify-iso`（BIOS+UEFI El Torito、`/notices/` 完整、生产 ELF 无 `0xf4`/`qemu_exit`/`[SMOKE]`）、`make test-smoke`（BIOS + UEFI 双模式退出码 `33`，18/18 串口自检标记通过）、`-serial none` 无串口 BIOS+UEFI 双模式退出码 `33`、KVM `-cpu host` 实测、交互式 `vexel> ` 全部命令端到端实测，且冒烟测试前后 `build/vexel-os.iso` SHA-256（`355817ef3e8b6b27e9a8959ec41c28f613c198ac26cab00b66dda6d314ea7bf7`）完全一致。
  - 抓取并人工目检 [`docs/assets/m1-console-preview.png`](./assets/m1-console-preview.png)（`1280x800`），确认双缓冲 GOP 控制台、顶部状态栏、9 项 `[PASS]` 自检输出与 `vexel> ` 提示符渲染清晰无异常。
- **对应 Commit**：`2e234e2`（`feat(m1)`）、`7484918`（`docs(m1)`）。

---

### [M1-02] Astra M1 跨模型只读审查加固与 VMware 实机 PS/2 输入修复

- **阶段 / 里程碑**：`M1`（M1 安全/合规收口与 VMware 实机键盘兼容性加固）
- **日期**：`2026-12-08`
- **工具与模型**：
  - 独立交叉审查：`Astra`（M1 只读代码/内存安全/中断安全/合规审查）
  - 加固实现、VMware 实机反馈修复与验证：Antigravity Agent（Gemini 大语言模型）
- **使用场景与采纳决策**：
  1. **采纳并落地的 3 项 P0 级关键安全修复**：
     - `kernel/src/mm/buddy.rs`：在构造任何 `&PageMeta` / `&mut PageMeta` 引用前，改用 `core::ptr::write` 逐项初始化全部 `PageMeta` 槽位，彻底消除未初始化内存上枚举类型 `PageState` 引发的 Rust UB。
     - `kernel/src/arch/idt.rs`：移除 `trigger_breakpoint()` 中 `int3` 内联汇编的非法 `nomem`/`nostack` 约束（硬件压入中断帧且处理程序修改全局原子计数）。
     - `kernel/src/arch/pit.rs`、`selftest.rs`：为 PIT/TSC 标定与滴答等待增加 `RDTSC` 周期与迭代双重有界预算，杜绝 IRQ0 缺失或错路由导致永久挂死；生产模式记录告警并回退默认标定，`qemu-test` 模式维持严格断言。
  2. **采纳并落地的 P1/P2 内存安全、中断安全与合规加固**：
     - `kernel/src/mm/buddy.rs`：增加 `PFN < u32::MAX` 边界防截断与极端物理空洞净可用内存最大化选址，强制运行时校验 `refcount` 公共 API 的对齐/范围/归属/状态，显式拒绝释放 `refcount > 1` 或非托管帧。
     - `kernel/src/sync.rs`：`IrqSpinLockGuard<'a, T>` 引入 `PhantomData<*mut ()>` 显式 `!Send + !Sync`，通过 `IRQ_DISABLE_DEPTH` 与 `OUTERMOST_IRQ_ENABLED` 追踪关中断嵌套深度，防止嵌套或非 LIFO 释放提前开中断。
     - `kernel/src/arch/idt.rs`、`mm/mod.rs`、`mm/vma.rs`、`mm/vmm.rs`：增加 `#PF` 递归深度守卫 `PF_DEPTH`，`#PF` 路径全程非阻塞 `try_lock()` 且 `try_walk_va` 仅在持锁时构造只读 `&PageTable`；严格校验 `#PF` VMA 权限与 SMEP；VMM 按叶粒度（4K/2M/1G）屏蔽 `walk_va` 标志中的物理地址位，`protect_4k` 保留 `PWT/PCD/PAT` 并核验祖先权限，映射失败回滚新建空祖先页表，`unmap_4k`/`unmap_2m`/`reclaim_empty_pt` 严格先刷 TLB 再归还页表帧至 Buddy，PCID 切换引入代际追踪并在复用/失效时强制 `NOFLUSH=0`，`GLOBAL` 严禁用于用户/低半空间；`IST1` Guard 栈在经核验完全未映射的专用高半核槽位分配且不忽略任何错误。
     - `kernel/src/arch/gdt.rs`、`mm/slub.rs`、`selftest.rs`：GDTR limit 严格按精确 7 个 `u64`（56 字节，limit `55`）定界；SLUB `align > 4096` 路径校验 HHDM 虚拟地址对齐并补充 `align > size`、`align > 4096` 冒烟覆盖；生产启动对碎片化内存非致命降级，确保必达 `vexel> `。
     - `docs/THIRD_PARTY.md`：补全 `limine 0.5.0` 与 `bitflags 2.13.2` 完整上游版权声明与 MIT 许可证全文，自动打包入 ISO `/notices/THIRD_PARTY.md`。
  3. **采纳并落地的 VMware 实机 PS/2 (`i8042`) 键盘输入修复（`drivers/ps2.rs`、`main.rs`、`shell.rs`、`selftest.rs`）**：
     - 仅在 `0x64 == 0xFF` 浮空总线时判定缺失，采用 `100,000` 次有界等待 + `inb(0x80)` 延迟；显式禁用 Port 1 (`0xAD`) 与 Port 2 辅口鼠标 (`0xA7`)、更新并回读核验配置字节（置位 bit 0/5/6、清零 bit 1/4）、启用 Port 1 (`0xAE`) 与键盘扫描 (`0xF4`)、在 PIC 解屏蔽 IRQ1 后执行最终排空防止边沿锁死；IRQ1 与新增的 100 Hz `ps2::poll()` 兜底共享有界排空逻辑并丢弃 `status & 0x20` 辅口鼠标字节；冒烟测试诚实校验并报告 PS/2 就绪与配置回读（BIOS `0x61` / UEFI `0x65`）。
  4. **经评估延后的建议**：
     - 多核 SMP 每 CPU GS-base 锁深度与跨核 IPI TLB Shootdown 延后至 M2/M5 多核阶段；全量离线 Cargo `vendor/` 与 `apt` 逐包版本冻结继续按计划于 M5 终版封板实施。
- **人工审查与实测验证**：
  - `prod` 与 `smoke` 均 `--locked` 零警告编译（零新增外部 crate），`build/vexel-os.iso`（`4,446,208` 字节，SHA-256 `a2c5d328695c5bf8cb0ee762cf6068a11c4e215e4b7e11cfb8820451efbebb8c`）通过 `make verify-iso`、`/notices/THIRD_PARTY.md` 完整性核验与生产 ELF 隔离核验。
  - `make test-smoke`（BIOS + UEFI）全部 18/18 标记（含 `align>size + align>4K` 与 `PS/2=ready(cfg=0x61/0x65)`）退出码 `33`；`-serial none`（BIOS + UEFI）退出码 `33`；UEFI 生产 ISO 经 QEMU `sendkey` 实测 PS/2 键入 `help`/`sysinfo` 正常响应（`PS/2_irqs=27`）；冒烟测试后生产 ISO SHA-256 保持完全一致。
- **对应 Commit**：`4e52bdd`（`fix(m1)` 加固收口提交）。

---

### [M2-01] 抢占式多任务调度（EEVDF / MLFQ / RR 热切换）、受保护任务栈与 RT-Mutex 优先级继承（PIP）

- **阶段 / 里程碑**：`M2`（抢占式多任务调度、同步原语与火星探路者优先级继承演示）
- **日期**：`2026-12-08`
- **工具与模型**：Antigravity Agent（Gemini 大语言模型）
- **使用场景**：
  1. 将原 `kernel/src/sync.rs` 重构为 `kernel/src/sync/{mod.rs, spinlock.rs, semaphore.rs, rt_mutex.rs}`，在完整保留 `IrqSpinLock` 嵌套关中断纪律与 `!Send + !Sync` 守卫的基础上，新增调度器 `lock_raw`/`unlock_raw` 跨栈交接原语、阻塞计数信号量 `Semaphore` 与支持运行时 `pip_enabled` 开关和有界传递性继承链的 `RtMutex<T>`。
  2. 实现 `kernel/src/sched/` 完整多任务调度子系统：`task.rs`（TCB、`CpuContext` 编译期偏移校验、20 KiB 受保护内核栈 `GuardedStack` 分配与延迟安全回收）、`switch.rs`（`naked_asm!` `switch_context` 与 `enter_first_task`）、`eevdf.rs`（全整数定点 Linux 6.6+ EEVDF、`SCHED_PRIO_TO_WEIGHT`、`avg_vruntime`、资格判定、`vdeadline` 与 `on_yield`）、`mlfq.rs`（4 级队列 `Q0..Q3`、`2/4/8/16` ticks 时间片与 100-tick Priority Boost）、`rr.rs`（固定 4-tick FIFO 轮转）、`trace.rs`（1024 项零堆分配调度跟踪环）、`mod.rs`（Linux `finish_task_switch` 锁交接、RT/PIP 优先调度带、无损策略热切换、TID 0 `idle` 与 TID 1 `shell` 引导）与 `demo.rs`（火星探路者 `demo pip`、Producer-Consumer `demo lock` 与 `bench-sched`）。
  3. 更新 `arch/idt.rs`（PIT IRQ0 先发 EOI 再抢占、IRQ1 唤醒输入等待任务）、`mm/addr.rs`（任务受保护栈高半核虚地址池）、`console.rs`（M2 顶部状态栏）、`selftest.rs`（4 项 M2 全量自检断言）、`shell.rs`（新增 `ps`/`sched`/`demo pip`/`demo lock`/`bench-sched` 并使用 `sleep_for_input` 保留 100 Hz `ps2::poll()` 兜底）、`main.rs`、`boot/limine*.conf`、`Makefile`、`scripts/smoke-test.sh`、`scripts/capture-screenshot.sh` 与 `docs/DEVLOG.md`。
- **第三方来源与依赖核验**：
  - 本里程碑零新增外部 Cargo crate（继续沿用 `Cargo.lock` + `--locked` 锁定的 `limine = "0.5.0"` 与 Rust 内置 `core`/`alloc`），无需修改 `Cargo.lock` 或 `docs/THIRD_PARTY.md`。
- **人工审查与实测验证**：
  - 诊断并修复了任务栈零泄漏检测中 `sched.eevdf.ready` 首次扩容导致的 1 帧常驻 Slab 噪声（在 `start_multitasking` 预分配全部调度队列容量），以及 EEVDF 同级任务 `yield_now()` 乒乓切换行为（引入 Linux 6.6 `eevdf::on_yield` 放弃剩余虚拟切片语义）。
  - 在隔离 worktree（`ycyc/m2-scheduler`）的 Docker (`vexelos-builder:latest`) 环境中完成全量验证：`prod` 与 `smoke` 均 `--locked` 零警告编译，`make verify-iso` 产出 `4,589,568` 字节生产 ISO（SHA-256 `04031b08ebecc2f5a3c6db81ac155cd6748f8f78a6d979aa2cd45a3f00ab29e8`），El Torito BIOS+UEFI 与 `/notices/` 齐全，生产 ELF 零 `0xf4`/`qemu_exit`/`[SMOKE]` 且零 `xmm` SSE/FP 指令，`make test-smoke` 前后生产 ISO SHA-256 完全一致。
  - `make test-smoke` 在 BIOS 与 UEFI 下均以退出码 `33` 通过 23/23 串口标记（含 RR/MLFQ/EEVDF 抢占热切换、`128/128` Producer-Consumer 精确校验和、火星探路者 `off_wait=22t` vs `on_wait=4t` 及 `PipInherit=1/PipRestore=1`、6x 受保护任务栈 Buddy 零泄漏 `63575==63575` / `51765==51765`）；`-serial none`（BIOS + UEFI）双模式退出码 `33`；UEFI 生产镜像经 QEMU `sendkey` 端到端实测全部新增 M2 命令正常响应。
  - 抓取并人工目检 [`docs/assets/m2-sched-preview.png`](./assets/m2-sched-preview.png)（`1280x800`），确认双缓冲 GOP 控制台、顶部 M2 状态栏、火星探路者对比表与 `ps` 任务表显示清晰准确。
- **对应 Commit**：`6099cd5`（`feat(m2)`）、`5f6659f`（`docs(m2)`）。

---

### [M2-02] Astra M2 跨模型只读审查与调度/同步/栈安全加固

- **阶段 / 里程碑**：`M2`（M2 调度与同步子系统加固收口及 M3 Ring 3 `TSS.RSP0` 就绪）
- **日期**：`2026-12-08`
- **工具与模型**：
  - 独立交叉审查：`Astra`（M2 只读代码/并发安全/调度算法/基准评测审查）
  - 加固实现、新增冒烟验证与文档更新：Antigravity Agent（Gemini 大语言模型）
- **使用场景与采纳决策**：
  1. **采纳并落地的 5 项 P0 级修复**：
     - `RtMutexGuard<'a, T>` 显式标记 `!Send + !Sync`（`PhantomData<*mut ()>`），`RtMutex<T>: Sync` 严格约束 `T: Send`，解锁前强制核验 `current_tid == owner`。
     - 取消无约束公开 `wake_task`，改为基于 `WakeTarget` 的精确唤醒；`RtMutex::lock` 与 `Semaphore::down` 在循环中校验 `SCHED` 锁下的显式所有权移交与令牌授信（`SemInner::granted`），免疫非授信伪唤醒。
     - `RtMutex::lock` 在插入等待边前遍历 `owner -> waiting_on -> owner` 等待图（有界上限 `MAX_TASKS`）检测自锁与 AB-BA 死锁环路，以 `Err(RtMutexError::Deadlock)` 干净拒绝并修正 `sched/mod.rs` 文档注释。
     - `GuardedStack` 移除 `Copy`/`Clone` 并私有化地址字段提供只读访问器，`Task::new` 标记为 `unsafe fn`。
     - 生产启动对缺失 PIT 优雅降级：强制 tick 依赖试炼门控于 `qemu-test` 与显式交互命令（`demo pip` / `bench-sched`），PIT 不可用时清晰告警且 Shell 自动切入协作轮询不挂死。
  2. **采纳并落地的 6 项 P1 与 3 项高价值 P2 修复**：
     - 动态 `set_pip_enabled` 在 `SCHED` 锁内零分配不动点重算全部已持有互斥锁的活跃 PI 捐赠并重排受影响就绪任务。
     - EEVDF 严格仅由公平（非 RT/PIP）可运行实体计算 `avg_vruntime`，跨休眠/唤醒保留有界符号 `vlag`，当前任务失格（`ve > V`）即触发抢占（即使对端 `vdeadline` 更晚），饱和防护 `u128 -> u64` 转换、钳位 `MAX_SLICE_TICKS = 100` 并通过 `vtime_rem` 跨 tick 进位余数消除混合权重漂移。
     - 热切换改用原地 `.drain(..)` 导出至栈数组保留预分配容量，全部调度队列按 `MAX_TASKS (256)` 满额预留；TID 分配器改为碰撞检测环绕分配且耗尽干净报错；唤醒/抢占路径在获取 `SCHED` 前检查 `IRQ_DISABLE_DEPTH`，外层持锁（`> 0`）时经 `NEED_RESCHED` 延迟重调度而不 Panic。
     - Shell 输入休眠改为 `sleep_for_input_if` 在 `SCHED` 锁（关中断）内原子复核 PS/2 队列为空后再发布 waiter 并休眠；IRQ0 尾部无锁安全点按配额回收 `reap_queue` 防止纯 CPU 负载滞留栈槽位，`unmap_4k` 失败时高声日志并永久隔离 VA 槽位；首次任务入口与每次切换前同步调用 `gdt::set_kernel_stack` 追踪 `TSS.RSP0`。
     - `demo pip` 改用确定性原子相位屏障替代 2-tick 休眠对齐；`bench-sched` 拆分为稳态上下文切换延迟与基于 `TRACE_RING` 时间戳的真实 runnable-to-dispatch 唤醒延迟。
- **第三方来源与依赖核验**：
  - 零新增外部 Cargo crate（继续 `--locked` 沿用既有 `Cargo.lock`）。
- **人工审查与实测验证**：
  - `prod` 与 `smoke` 均 `--locked` 零警告编译；`make verify-iso` 产出 `build/vexel-os.iso`（`4,648,960` 字节，SHA-256 `ee0be5aaa6978e7bbb903fb47e531db0010bd1a53f293df64fe2c20f9b01b518`），BIOS+UEFI El Torito 与 `/notices/` 齐全，生产 ELF 零 `0xf4`/`qemu_exit`/`[SMOKE]`/`xmm`，冒烟测试前后生产 ISO SHA-256 保持完全一致。
  - `make test-smoke`（BIOS + UEFI）以退出码 `33` 全部通过 `28/28` 串口标记（含 5 项新增 M2 加固测试）；`-serial none`（BIOS + UEFI）退出码 `33`；实时 UEFI `sendkey` 端到端实测 `help`、`demo pip compare`（`22t` vs `2t` / `~11.0x`）、`bench-sched`（稳态 `1,313~1,445 cyc/sw`，`Wake2Dispatch` `RR 149.7M` vs `MLFQ 2,058` vs `EEVDF 18,775 cyc`）、`ps`、`sysinfo`（`PS/2_irqs=91`）全部正常响应。
- **对应 Commit**：见 `ycyc/m2-scheduler` 分支 M2 加固收口提交记录（`0ab8d92`）。

---

### [M3a-01] 块设备层、ATA PIO、统一 VFS、页缓存（LRU/Clock）、`/proc`、标准 `ext4` (JBD2) 与原生 `Btrfs` 检查器

- **阶段 / 里程碑**：`M3a`（存储子系统、统一 VFS、页缓存、`/proc`、POSIX USTAR InitRD、标准 `ext4` 读写与 JBD2、原生只读 `Btrfs` 检查器）
- **日期**：`2026-12-08`
- **工具与模型**：Antigravity Agent（Gemini 大语言模型）
- **使用场景**：
  1. 升级 `Dockerfile`（新增 `e2fsprogs` 与 `btrfs-progs`）与 `Makefile`，编写无特权确定性镜像生成脚本 `scripts/gen-disk-images.sh`（生成并预检 USTAR `initrd.tar`、带 JBD2 日志的 `ext4.img` 与多级 B-Tree `btrfs.img`），更新 `boot/limine*.conf` 与 `scripts/build-iso.sh` 实现 VMware 零配置单 ISO 模块打包。
  2. 实现 `kernel/src/arch/mod.rs`（`inw`/`outw`）、`kernel/src/boot.rs`（Limine `ModuleRequest`）、`kernel/src/drivers/ata.rs`（带浮空总线检测与有界超时保护的 Primary/Secondary ATA PIO LBA28/LBA48 驱动）与 `kernel/src/drivers/block.rs`（`BlockDevice`、4 KiB 页叠加 `RamDisk`、`OverlayBlockDevice` 及 ATA 优先/RAMDisk 回退探测表）。
  3. 实现完整 `kernel/src/fs/` 文件系统子系统：`crc32c.rs`（纯标量查表 Castagnoli CRC32C）、`page_cache.rs`（Buddy 页帧后备的 4 KiB 页缓存，支持运行时热切换 `LRU`/`Clock`、脏页回写与对比基准）、`vfs.rs`（统一 `Filesystem` trait、最长前缀挂载表与 POSIX 路径规范化）、`initrd.rs`（POSIX USTAR 解析器）、`procfs.rs`（6 个实时动态 `/proc` 遥测文件）、`ext4.rs`（标准 `ext4` 读写、depth 0 / depth >= 1 Extent Tree 分裂、线性目录项与 `inode 8` JBD2 日志提交/崩溃重放）、`btrfs.rs`（Superblock/B-Tree 逐节点 CRC32C 校验、Chunk Tree、Root Tree 子卷枚举、Inline/Regular `EXTENT_DATA` 与 `inspect` 轨迹剖析）及 `fs/mod.rs`。
  4. 更新 `main.rs`、`console.rs`（`VexelOS v0.4.0-m3a` 状态栏）、`shell.rs`（新增 `ls`/`cat`/`write`/`rm`/`mkdir`/`stat`/`mount`/`sync`/`cache`/`btrfs`/`ext4-journal-demo` 11 组交互命令）、`selftest.rs`（4 大 M3a 全栈自检与 depth 0->1 Extent 分裂及 JBD2 恢复校验）、`scripts/smoke-test.sh`（BIOS/UEFI+ATA+`e2fsck -fn`+`btrfs check`+UEFI ISO-Only）、`scripts/capture-screenshot.sh` 及 `docs/{DEVLOG.md,THIRD_PARTY.md,AI_USAGE.md}`。
- **第三方来源与依赖核验**：
  - 本里程碑零新增外部 Cargo crate（继续 `--locked` 锁定 `Cargo.lock`），仅在 `Dockerfile` 构建/测试工具镜像中新增 `e2fsprogs` 与 `btrfs-progs` 并已在 `docs/THIRD_PARTY.md` 工具说明节登记。
- **人工审查与实测验证**：
  - 在 16 KiB 受保护任务栈下通过 IST1 `#DF` 实战捕获 4 KiB 栈缓冲区溢出，将全部 4 KiB 块缓冲区重构为堆分配 `Vec<u8>` 消除栈压；修正 Btrfs `csum_type` 偏移（`0xC4`）并实测通过全部 95 个 B-Tree 节点 CRC32C 校验。
  - 全量验证通过：`prod` 与 `smoke` 均 `--locked` 零警告编译，`make verify-iso` 产出 `30,107,648` 字节生产 ISO（SHA-256 `d5f63bb5325af7795e7cc0b0851f838c1579bcfb693be84c930b04c0dfa4e3b6`），生产 ELF 零 `xmm`/`crc32` 指令且零 `0xf4`/`qemu_exit`/`[SMOKE]`，`make test-smoke` 前后生产 ISO SHA-256 严格一致；BIOS+ATA、UEFI+ATA 与 UEFI ISO-Only 三模式均以退出码 `33` 通过 35/35 标记，且 QEMU 退出后对被 VexelOS 写入的 ATA `ext4` 磁盘执行 `e2fsck -fn` 退出码 `0`、`btrfs check --readonly` 退出码 `0`，`-serial none`（BIOS + UEFI）均退出码 `33`。
  - 抓取并目检 [`docs/assets/m3a-fs-preview.png`](./assets/m3a-fs-preview.png)（`1280x800`）。
- **对应 Commit**：`4f00fa3`（`feat(m3a)`）、`80fcc3c`（`docs(m3a)`）。

---

### [M3a-02] Astra M3a 跨模型只读审查与存储/文件系统全面安全加固（10 P0 + 6 P1 + 3 P2）

- **阶段 / 里程碑**：`M3a`（存储驱动、页缓存、VFS、`ext4`/JBD2 与 `Btrfs` 安全加固收口，为 M3b Ring 3 命名空间铺路）
- **日期**：`2026-12-08`
- **工具与模型**：
  - 独立交叉审查：`Astra`（M3a 只读代码/存储安全/文件系统崩溃一致性/锁纪律审查）
  - 加固实现、真实子卷生成与全量验证：Antigravity Agent（Gemini 大语言模型）
- **使用场景与采纳决策**：
  1. **采纳并落地的 10 项 P0 级修复**：
     - **P0 #1（生产启动防误改与 ATA 回退）**：`selftest.rs`/`main.rs` 将全部破坏性/样本依赖 FS 自检严格门控于 `qemu-test`；`drivers/block.rs` 与 `fs/mod.rs` 在物理 ATA 挂载失败（损坏或未支持特性）时自动回退至 Limine 模块 RAMDisk 而绝不中止启动或篡改宿主盘。
     - **P0 #2/#5/#6/#7/#8/#9（`ext4` 与流式 `cat` 全面加固）**：实施严格 RW 特性白名单（拒绝未支持 `incompat`，对 `metadata_csum`/`dir_index`/未初始化位图拒绝 RW 与脏日志重放）；受检几何与 64 位物理块释放/元数据区保护；约束 Extent `eh_max`、深度递减、有序无重叠与访问预算；完整支持未写入区间（读零/写零转已初始化）与满叶（340 条）内部逻辑空洞对称分裂（支持 depth 0->1->2）；拒绝不可表示偏移、预检回滚防 `ENOSPC` 泄漏、原地 `truncate` 与固定 4 KiB 流式 `cmd_cat`；原始字节空目录验证、`unlink` 布局预检（含快速符号链接）与常规文件 `S_IFREG` 强约束。
     - **P0 #3/#4（JBD2 严格 WAL 顺序与双阶段重放）**：页缓存新增 `wal_pinned` 元数据钉扎防止淘汰提前写回主页，按 `data=ordered -> 多描述符/日志数据+flush -> commit+flush -> s_start+flush -> checkpoint 主页+flush -> 清零 s_start/推进 seq+flush` 严格落盘；`replay_journal` 先校验日志环边界与特性白名单（绝不触碰不支持卷的 `s_start`），再双阶段全量校验多描述符与 `REVOKE` 块后安装重放。
     - **P0 #10（`Btrfs` 节点与遍历加固）**：先验 `header + nritems * item_size <= nodesize` 与叶子载荷严格位于 item table 之外，强制 `child_level == parent_level - 1`、环路唯一性、`fsid` 与 512 节点访问预算。
  2. **采纳并落地的 6 项 P1 与 3 项 P2 修复**：
     - **P1 #1/#2/#3**：引入支持早期引导回退的开中断阻塞锁 `TaskMutex<T>` 替换 ATA/块设备/页缓存 I/O/`ext4` 锁，页缓存解锁开中断执行底层磁盘读写并钉扎目标帧；`ata.rs` 校验 `IDENTIFY` 能力与 512B 逻辑扇区、按 LBA28/LBA48 上限钳位、严格等待 `DRDY` 并在 `BSY=1` 期间绝不检 `ERR`/`DF`；`page_cache.rs` 先验范围边界、跨淘汰持久追踪 `pending_flush` 并分离 `invalidate_clean_device` 与 `discard_device`。
     - **P1 #4/#5/#6**：`btrfs.rs` 仅白名单本地单盘 `SINGLE`/`DUP` Chunk 并校验全部 stripe 与全区间边界；`boot.rs` 私有化原始模块地址/长度仅在 Limine 边界构造校验切片；`vfs.rs` 逐分量校验中间目录、拒绝 `.`/`..` 删除目标、快照挂载表释放锁后再调回调、新增 `resolve_from` 隔离根解析器。
     - **P2 #1/#2/#3**：`scripts/gen-disk-images.sh` 生成通过 `btrfs check --readonly` 的真实 `ROOT_ITEM` + `ROOT_REF` + `ROOT_BACKREF` RW/RO 双子卷（`subvol_rw` / `snap_ro`），`btrfs.rs` 排除内部树并如实解码 `BTRFS_ROOT_SUBVOL_RDONLY`；`initrd.rs` 原始字节解析八进制、校验 512B 填充/EOF 并拒绝 `..`；扩展 `selftest.rs` 与 `scripts/smoke-test.sh` 全量覆盖。
- **第三方来源与依赖核验**：
  - 本次加固零新增外部 Cargo crate（继续 `--locked` 沿用既有 `Cargo.lock`）。
- **人工审查与实测验证**：
  - `prod` 与 `smoke` 均 `--locked` **0 warnings** 编译；`make verify-iso` 产出 `build/vexel-os.iso`（`30,154,752` 字节，SHA-256 `d2b8a8e9a1aa10a644d880dd6739fb8329ecce7ab58d72789eb7f84159067f6b`），BIOS+UEFI El Torito 与 `/notices/` 完整，生产 ELF 确认 `xmm=0, crc32=0, out_f4=0, mov_f4=0, smoke=0`，`make test-smoke` 前后生产 ISO SHA-256 严格一致。
  - `make test-smoke` 五模式（BIOS+ATA、UEFI+ATA、UEFI ISO-Only、BIOS/UEFI `-serial none`）全部以退出码 `33` 通过 38/38 标记，一次性 ATA `ext4` 退出后 `e2fsck -fn` 退出码 `0`（含 340->341 满叶内部空洞分裂与未写入区间），`btrfs check --readonly` 退出码 `0`（真实 `ROOT_REF` RW+RO 子卷验证）；生产 ISO 挂载未支持 `64bit,metadata_csum` ATA 盘实测原盘哈希零变化并干净回退 RAMDisk 启动至 `vexel>`。
- **对应 Commit**：`ea3f8b8`（`fix(m3a)` M3a 加固收口提交）。

---

### [M3b-01] Ring 3 `SYSCALL/SYSRET`、每进程 PML4/PCID/CoW、静态 ELF64、Capsicum 能力描述符与 4 个用户态二进制

- **阶段 / 里程碑**：`M3b`（Ring 3 用户态隔离、CoW `fork()`、ELF64 加载器、Capsicum Capability FD 与安全审计环）
- **日期**：`2026-12-08`
- **工具与模型**：Antigravity Agent（Gemini 大语言模型）
- **使用场景**：
  1. 扩展内存管理层：`mm/addr.rs`（用户空间/栈/mmap 边界常量）、`mm/buddy.rs`（原子/非阻塞 `refcount` 递减回收原语）、`mm/vma.rs`（用户态 VMA 分类与 CoW 批量标记）、`mm/vmm.rs`（多 PML4 参数化映射、CoW 页表克隆与先刷 TLB/失效 PCID 的安全低半区销毁）、新增 `mm/address_space.rs`（独立 PML4 + 12-bit PCID 分配器 + 私有 `VmaMap` + `#PF` 非阻塞 Demand/CoW 处理器）。
  2. 实现硬件特权切换与调度器集成：新增 `arch/syscall.rs`（`EFER.SCE`/`STAR`/`LSTAR`/`FMASK`、对称 `swapgs`、128B `SyscallFrame`、CVE-2012-0217 规范地址与 `RFLAGS` 核验及 `return_to_usermode_iretq`），升级 `arch/idt.rs`（Ring 3 `swapgs` 对称桩、`#PF` CoW/Demand 分发与 `-11` `SIGSEGV` 进程级隔离），更新 `sched/task.rs` 与 `sched/mod.rs`（任务级 `CR3`/PCID/`TSS.RSP0`/`SYSCALL` 栈顶同步与无锁 `#PF` 地址空间访问）。
  3. 新增 `kernel/src/user/` 全套子系统：`cap.rs`（FreeBSD Capsicum 能力派生树、`CAP_DERIVE` 单调衰减、`CAP_REVOKE` 级联吊销与 64 项定长零分配安全审计环形缓冲）、`uaccess.rs`（经 VMA/HHDM 的安全跨态拷贝）、`elf.rs`（严格 `W^X` 与溢出检查的静态 ELF64 加载器）、`syscall.rs`（15 个精炼系统调用与 CoW `fork()`）及 `mod.rs`（进程控制块与 `exec`/`waitpid` 生命周期）。
  4. 新增零外部依赖工作区子包 `user/`（`linker.ld` @ `0x0040_0000`、`src/lib.rs` 及 `hello`/`cow_demo`/`cap_demo`/`fault_demo` 4 个 `no_std` ELF64 二进制），更新 `scripts/build-iso.sh`、`scripts/gen-disk-images.sh`、`Makefile`、`shell.rs`（`exec`/`demo cow`/`demo cap`/`demo fault`/`audit`）、`console.rs`、`selftest.rs`、`scripts/smoke-test.sh`、`scripts/capture-screenshot.sh` 与 `docs/DEVLOG.md`。
- **第三方来源与依赖核验**：
  - 零新增外部 Cargo crate（仅在 `Cargo.lock` 中登记本地零依赖工作区成员 `vexel-user 0.1.0`，全部外部依赖维持既有 `limine 0.5.0` 与 `bitflags 2.13.2`）。
- **人工审查与实测验证**：
  - 通过 M3b 零帧泄露自检发现并修复了 `SYS_EXIT` 发散调用前未 `drop(proc: Arc<UserProcess>)` 导致的 32 帧地址空间残留问题，实现 `leaked_frames=0` 精确守恒。
  - `vexel-user`、`vexel-kernel` prod 与 smoke 均 `--locked` **0 warnings** 编译；`make verify-iso` 产出 `build/vexel-os.iso`（`30,306,304` 字节，SHA-256 `f23a40e379b79fcf398d1b4beefa2881cf1d8a198698b1cd115ad5cbfeb77867`），BIOS+UEFI El Torito 与 `/notices/` 齐全；生产内核 ELF 确认 `xmm=0, crc32=0, out_f4=0, smoke=0`，4 个用户 ELF 均确认 `xmm=0, x87=0`；`make test-smoke` 前后生产 ISO SHA-256 严格一致。
  - `make test-smoke` 五模式（BIOS+ATA、UEFI+ATA、UEFI ISO-Only、BIOS/UEFI `-serial none`）全部以退出码 `33` 通过 46/46 串口标记（含 `hello.elf`、`cow_demo.elf` `cow_pf=+3 leaked_frames=0`、`cap_demo.elf` `EACCES=1 EREVOKED=2`、`fault_demo.elf` `exit=-11 leaked_frames=0`、post-QEMU `e2fsck -fn` 退出码 `0` 与 `btrfs check --readonly` 退出码 `0`）。
  - 实时 UEFI `sendkey` 驱动 `exec /bin/hello.elf`、`demo cow`、`demo cap`、`demo fault` 与 `audit` 并抓取目检 [`docs/assets/m3b-ring3-preview.png`](./assets/m3b-ring3-preview.png)（`1280x800`）。
- **对应 Commit**：`4fcc95b`（`feat(m3b)`）、`99e17e7`（`docs(m3b)`）。

---

### [M3b-02] Astra M3b 跨模型只读审查与 Ring 3 / VMM / Capsicum / ELF64 全面安全加固（4 P0 + 9 P1 + 5 P2）

- **阶段 / 里程碑**：`M3b`（Ring 3 安全加固收口与自动化产物洁净门禁）
- **日期**：`2026-12-09`
- **工具与模型**：
  - 独立交叉审查：`Astra`（M3b 只读代码/特权切换/内存配额/Capsicum/ELF64/产物合规审查）
  - 加固实现、安全回归测试与全量实测验证：Antigravity Agent（Gemini 大语言模型）
- **使用场景与采纳决策**：
  1. **采纳并落地的 4 项 P0 级修复**：
     - **P0 #1（统一用户态返回帧校验与清洗）**：在 `arch/syscall.rs` 实现集中式 `sanitize_user_frame(rip, rsp, rflags)`，覆盖 `sysretq`、`fork()`/ELF `iretq` 与全部 Ring 3 IDT 返回路径；在受信任内核栈、`swapgs`/`sysretq`/`iretq` 前验证低半规范 `RIP < USER_LIMIT` 与 `RSP < USER_LIMIT`，并通过显式白名单掩码清洗 `RFLAGS`（强制 `bit1|IF`，清除 `IOPL`/`TF`/`NT`/`RF`/`VM`/`AC` 及高位）。
     - **P0 #2（每进程内存配额、零快照 `fork()` 与固定 4 KiB 分块 I/O）**：实施 `MAX_USER_VMAS=64`、`MAX_USER_RESIDENT_PAGES=2048`（8 MiB）与 `KERNEL_BUDDY_HEADROOM_FRAMES=256`（1 MiB 内核余量）；`VmaMap::iter()` 支持 `clone_cow()` 零快照迭代；`SYS_READ`/`SYS_WRITE` 改为固定 4 KiB 栈上分块中转缓冲，消除每次调用 64 KiB SLUB 堆分配。
     - **P0 #3（Capsicum 配额、有界迭代遍历与稳定 `OpenFile`）**：实施 `MAX_CAP_NODES=512` 与 `MAX_CAP_DEPTH=16` 先验配额；`revoke`/`prune`/`release` 改为固定栈数组有界迭代；每个 FD 绑定 `OpenFile = Arc<TaskMutex<OpenFileInner>>`（挂载实例 + `rel_path` + `ino` + `RtMutex` 串行游标偏移），跨 `fork()` 安全共享并经 `*_bound` 接口校验稳定 Inode。
     - **P0 #4（硬件 Ring 3 FP/SIMD 陷阱策略）**：在 `arch/cpu.rs` 永久强制 `CR0.TS=1, CR0.EM=1, CR0.MP=1, CR4.OSFXSR=0, CR4.OSXMMEXCPT=0, CR4.OSXSAVE=0`（零 `clts`），Ring 3 x87 (`#NM`) 与 SSE (`#UD`) 确定性终止违规任务 (`-4 SIGILL`)。
  2. **采纳并落地的 9 项 P1 与 5 项 P2 修复**：
     - **P1 #1**：为 `#NMI` (IST2)、`#DF` (IST1)、`#MC` (IST3) 建立独立无 `swapgs` 非调度诊断桩 `ist_diag_stub` 与无锁串口输出 `serial::write_diag_raw`。
     - **P1 #2**：`Task` TCB 内联 `initial_user_frame: Option<UserEntryFrame>` 并在跳入 `iretq` 前 `.take()`，彻底消除每次用户启动/`fork()` 的 128B 堆闭包泄露。
     - **P1 #3**：`waitpid` 严拒 64 位 PID 截断与非直系子进程；新增 `WaitReason::ChildExit` 支持通配 `waitpid(-1)` 任意快子进程唤醒；拆分 `peek`/`consume` 使 `EFAULT` 保留僵尸退出码；父进程退出时清理名下僵尸并孤儿化子进程。
     - **P1 #4 + P2 #3/#4**：`elf.rs` 先验 `p_filesz <= p_memsz` 再跳过 `p_memsz == 0`，拒绝 `PT_INTERP`/`PT_DYNAMIC`，核验 `e_entry` 严格落于可执行段字节区间并强制 `MAX_ELF_TOTAL_PAGES=512`；`fault_demo.rs` 改用单条内联汇编 `mov rax, [rax]` 探针。
     - **P1 #5/#6/#9**：`user_reap_queue` 确保用户 `AddressSpace` 仅在开中断任务上下文释放（绝不在 PIT IRQ0 运行）；`destroy_user_half_locked` 先失效 PCID/TLB 再释放页帧、全程零堆分配并显式处理 2M 叶项；`uaccess` 每页拷贝全程持锁钉扎物理页；CoW 仅 `refcount == 1` 就地晋升（`0` 报错）且延迟归还失败引用；无 `EFER.NXE` 时 fail-closed 拒绝创建 Ring 3 进程。
     - **P1 #7/#8 + P2 #1/#2/#5**：`SYS_OPEN` 直走 `vfs::resolve_from`、先拒只读写/创/截并先预留 FD/令牌防 `EMFILE` 副作用；`SYS_MMAP_ANON` 拒绝 `PROT_NONE` 与未知位返 `EINVAL`；新增 `scripts/verify-iso.sh` 在 `make verify-iso` 中自动化执行 ELF/指令集/`/notices/`/El Torito 全量只读核验。
- **第三方来源与依赖核验**：
  - 本次加固零新增外部 Cargo crate（继续 `--locked` 沿用既有 `Cargo.lock`）。
- **人工审查与实测验证**：
  - `vexel-user`、`vexel-kernel` prod 与 smoke 均 `--locked` **0 warnings** 编译；`make verify-iso` 全部自动化检查通过（`build/vexel-os.iso` `30,326,784` 字节，SHA-256 `a3d215f512b4ae0bc634b1e7673c726465e8e0a272e26bac29a14ea937f73ce2`，`xmm=0 crc32=0 out_f4=0 mov_f4=0 smoke=0`，4 用户 ELF `xmm=0 x87=0`），`make test-smoke` 前后生产 ISO SHA-256 严格一致。
  - `make test-smoke` 五模式（BIOS+ATA、UEFI+ATA、UEFI ISO-Only、BIOS/UEFI `-serial none`）全部以退出码 `33` 通过 50/50 标记（含重复 spawn/fork SLUB+Buddy 双零泄露、`waitpid` 通配/`EFAULT` 保留、`Capsicum` 配额、FP `#NM`/`#UD` 与非法 `RIP`/`RSP` 隔离、post-QEMU `e2fsck -fn` 与 `btrfs check --readonly` 退出码 `0`）。
  - 实时 UEFI `sendkey`（`make screenshot`）端到端运行并人工目检更新后的 [`docs/assets/m3b-ring3-preview.png`](./assets/m3b-ring3-preview.png)。
- **对应 Commit**：见 `ycyc/m3-storage-fs` 分支 M3b 安全加固收口提交记录。

### 记录 11：M4 克制式 4 面板 GOP 遥测 HUD、可复现定量微基准套件与 4 视图截图验证
- **日期**：`2026-12-09`
- **工具与模型**：Antigravity Agent（Gemini 大语言模型）
- **使用场景与采纳决策**：
  1. **开中断双缓冲帧缓冲基础设施（`kernel/src/console.rs`, `kernel/src/drivers/ps2.rs`, `kernel/src/mm/vmm.rs`）**：将控制台与 HUD 渲染序列化迁移至开中断 (`IF=1`) 任务态 `TaskMutex`，新增独立可释放的 `hud_backbuf` 与裁剪绘图原语 `HudSurface`，补充 PS/2 `F5` 解码与 `vmm::split_2m_count()` 只读原子计数。
  2. **4 面板克制式 GOP 遥测 HUD（`kernel/src/hud.rs`, `kernel/src/shell.rs`）**：完整实现 `F1`（Buddy Order `0..10` 柱状图 + SLUB `kmalloc-16..2048`）、`F2`（4 级/3 级 `walk_va` 框图 + 架构标志徽章 + 5 预设 VA 轮换 + VMA 表）、`F3`（1024-entry 跟踪环多泳道甘特图 + 任务表 + `[1/2/3]` 策略热切换 + `[P]` Mars Pathfinder PIP 实测）、`F4`（Page Cache `[C]` 切换 + VFS/Btrfs `ROOT_REF` 子卷 + 64-entry Capsicum 安全审计环）。
  3. **全栈定量微基准与自动化报告流水线（`kernel/src/bench.rs`, `user/src/bin/bench_syscall.rs`, `scripts/run-bench.sh`, `scripts/capture-screenshot.sh`, `Makefile`, `docs/BENCHMARKS.md`）**：新增 Ring 3 `RDTSC` 用户态基准 ELF（`1000x SYS_GETPID` + 4 页 CoW `fork()`）及内核 4 大基准套件，自动化生成含完整环境元数据与实测表格的 `docs/BENCHMARKS.md` 与 4 张 1280×800 HUD PNG 截图。
  4. **顺带修复 `ext4` 删除时间戳 `e2fsck` 兼容性缺陷（`kernel/src/fs/ext4.rs`）**：根据 `make test-smoke` 后置 `e2fsck -fn` 实测报错，将 `unlink` 释放 inode 的 `dtime` 由 `1` 修正为合法 Unix 纪元秒 `1_765_200_000`，消除 `e2fsck` 将末位释放 inode 误判为损坏孤儿链表的问题。
- **第三方来源与依赖核验**：
  - 零新增外部 Cargo crate（继续 `--locked` 沿用既有 `Cargo.lock`）。
- **人工审查与实测验证**：
  - `vexel-user`、`vexel-kernel` prod 与 smoke 均 `--locked` **0 warnings** 编译；`make verify-iso` 通过（`build/vexel-os.iso` `30,414,848` 字节，SHA-256 `1a641b3bca5675d6d593df9f6c3192e2d5aae8887b8364d1f97117eaff3a2299`，`xmm=0 crc32=0 out_f4=0 mov_f4=0 smoke=0`，全部 5 个用户 ELF `xmm=0 x87=0`），`make test-smoke` 前后生产 ISO SHA-256 严格一致。
  - `make test-smoke` 3 组全串口模式（BIOS+ATA、UEFI+ATA、UEFI ISO-Only）通过 65/65 串口标记并退出码 `33`（变更 ATA `ext4` `e2fsck -fn` 退出码 `0`、只读 base-fixture `btrfs check --readonly` 退出码 `0`），另 2 组 `-serial none` 模式（BIOS、UEFI）通过退出码 `33`/无卡死校验。
  - `make bench` 在 UEFI/OVMF + KVM (`-cpu host`) 下完整跑通并生成 [`docs/BENCHMARKS.md`](./BENCHMARKS.md)；`make screenshot` 验证实时 `F1`/`F2`/`F3`/`F4`/`Esc` 切换并人工目检 4 张 1280×800 HUD 截图（首轮目检发现 F1 `Ord 10` 右端 `)` 轻微裁剪与 F3 甘特窗偏短，修正后复抓复检确认 4 图零重叠零裁剪）。
- **对应 Commit**：`29105f7`（`feat(m4)`）、`2bca46d`（`docs(m4)`）。

---

### [M4-02] Astra M4 跨模型只读严审与全面收口加固（1 P0 + 9 P1 + 4 P2）

- **阶段 / 里程碑**：`M4`（HUD 安全性/布局/统一时间轴、微基准统计严谨性与 Fail-Closed 自动化门禁收口）
- **日期**：`2026-12-09`
- **工具与模型**：
  - 独立交叉审查：`Astra`（M4 只读代码/安全/统计方法/HUD 并发与布局/产物脚本审查）
  - 加固实现、回归测试、全量基准重跑与截图视觉复核：Antigravity Agent（Gemini 大语言模型）
- **使用场景与采纳决策**：
  1. **P0-1（独占安全临时文件防生产误删，`kernel/src/bench.rs`、`kernel/src/selftest.rs`）**：移除固定 `/mnt/ext4/m4_bench.tmp` 预先 `unlink`；改为唯一文件名 `O_CREAT | O_EXCL` 排他创建与 inode 校验后清理，并在冒烟中增加前置哨兵保护断言（`sentinel-safe=ok`）。
  2. **P1-1 ~ P1-5（基准正确性与 Fail-Closed 门禁，`kernel/src/bench.rs`、`kernel/src/fs/page_cache.rs`、`kernel/src/arch/cpu.rs`、`user/src/lib.rs`、`user/src/bin/bench_syscall.rs`、`kernel/src/sched/trace.rs`、`scripts/run-bench.sh`）**：统一错误收敛清理与精确 `Err(NotFound)` 核验、受控 Page Cache 增量净核算零泄露与 Fail-Closed `[BENCH][END]` / `run-bench.sh` 门禁；严格独立校验 `ext4=RW(ata-pio)` 与 `btrfs=RO(ata-pio)` 并准确标注 base-fixture `btrfs check --readonly`；将缓存读精确命名为 `Cached VFS/ext4 Read (incl. verify)` 并采用 128 位直接 TSC 吞吐计算与 PIT 标定门控；Page Cache `LRU` vs `Clock` 改为独立空白实例严格隔离对比（`60.0%` vs `45.0%`）；4K vs 2M 改为 16 轮交替配对指针追逐（中位数 + min/max/IQR），全栈补齐无 `nomem` 的 `lfence; rdtsc; lfence` 串行化屏障并同步对齐 `sched/trace.rs`。
  3. **P1-6 ~ P1-8 & P2-1 ~ P2-2（HUD 安全、防抖、统一时间轴与锁纪律，`kernel/src/console.rs`、`kernel/src/hud.rs`、`kernel/src/shell.rs`、`kernel/src/sched/demo.rs`、`kernel/src/drivers/ps2.rs`）**：无 GOP / 无控制台 backbuffer / `< 640x400` 显式拒绝进入隐形 HUD 并完整恢复 Shell 提示符与输入行；调度演示移除 `.expect` Panic 改为 `Result` 并清理半成品任务/恢复策略；PS/2 增加按下态重复检测与 HUD 防抖冷却确保 `Esc` 即时响应；Scheduler HUD 预采集 `GanttPrep` 实现锁内零堆分配并将 CPU 切片与 PIP/Boost 竖线统一映射至单调 TSC 坐标轴；`console::render_hud` 改为持锁提交 MMIO 前后采样 `IF` 位；全量 `saturating_sub` 与 `640x480` 窄屏紧凑排布。
  4. **P1-9 & P2-3 ~ P2-4（`scripts/verify-iso.sh`、`kernel/src/fs/ext4.rs`、`scripts/smoke-test.sh`、`docs/`）**：重写 `verify-iso.sh` 为 `awk -F'\t'` 指令助记词解析器并内置正/反例自测夹具（覆盖 XMM/AVX/带后缀 x87/`crc32`/`0xf4` 及 prod/smoke/user ELF）；明确文档化 `ext4` 确定性合成 `i_dtime=1765200000`、实际 `CPUID.PCID`/`CR4.PCIDE` 状态、有界 20-tick PIP 试验以及冒烟 3 组全串口 vs 2 组 `-serial none` 校验口径。
- **第三方来源与依赖核验**：
  - 本次加固零新增外部 Cargo crate（继续 `--locked` 沿用既有 `Cargo.lock`）。
- **人工审查与实测验证**：
  - `vexel-user`、`vexel-kernel` prod 与 smoke 均 `--locked` **0 warnings** 编译；`make verify-iso` 全部通过（含 `awk` 扫描器自测 `clean=0, xmm=2/2, x87=5/5, crc32=1/1, f4=2/2`，prod ISO `30,427,136` 字节，SHA-256 `3d42bbd4cea09bfd72bfb8c8c47fc01cefcdb009fc60743ea73e3e23e3b08e04`，prod/smoke/5 用户 ELF 零 XMM/x87/crc32），`make test-smoke` 前后生产 ISO SHA-256 严格一致。
  - `make test-smoke` 全通过：3 组全串口模式（BIOS+ATA、UEFI+ATA、UEFI ISO-Only）65/65 标记 + 退出码 `33` + 变更 ATA `ext4` `e2fsck -fn=0` + 只读 base-fixture `btrfs check --readonly=0`，2 组 `-serial none` 模式（BIOS、UEFI）退出码 `33`/无卡死。
  - `make bench` 重跑通过并生成最新 [`docs/BENCHMARKS.md`](./BENCHMARKS.md)；`make screenshot` 重抓并人工目检 4 张 1280×800 HUD 截图，额外实测 `-vga none` 拒绝进入隐形 HUD 与 `640x480` 窄屏 4 Tab / `[Esc/q] Exit` 完整可见。
- **对应 Commit**：`6de46c5`。

---

### [M4-03] Astra Review 2 二审阻断项精准收口（2 P0 + 5 P1 + 4 P2）

- **阶段 / 里程碑**：`M4`（原子 inode-bound 删除、可失败任务分配、HUD 原子交接与退出键消费、扫描器与基准门控全闭环）
- **日期**：`2026-12-09`
- **工具与模型**：
  - 独立二审：`Astra`（Review 2 只读复审）
  - 精准修复、构建测试、全量基准与视觉复核：Antigravity Agent（Gemini 大语言模型）
- **使用场景与采纳决策**：
  1. **P0-1a & P0-1b（`kernel/src/fs/ext4.rs`、`kernel/src/fs/vfs.rs`、`kernel/src/bench.rs`、`kernel/src/selftest.rs`、`docs/DEVLOG.md`）**：在 `Ext4Fs` 单锁内实现原子 `unlink_bound` 并经 `Filesystem`/`vfs` 暴露，`bench.rs` 全程绑定 `created_ino`（`write_bound`/`stat_bound`/`read_bound`/`unlink_bound`）且清理遇 `NotFound` 严判失败；`selftest.rs` 移除前置 `unlink`，保护已存在对象不删不改、仅对自建哨兵执行原子 `unlink_bound` 清理并同步更正 `DEVLOG.md`。
  2. **P1-1 ~ P1-3（`kernel/src/bench.rs`、`kernel/src/sched/demo.rs`、`scripts/run-bench.sh`、`kernel/src/fs/mod.rs`、`kernel/src/main.rs`、`scripts/verify-iso.sh`）**：SLUB 空指针即刻判失败、移除 `steady_switches.max(1)` 静默钳位、强制 `wake_samples > 0` 与 `pc_delta` 显式匹配及 Page Cache 全数学不变量门控；基于实际 `read_only()` 与 `vfs::list_mounts()` 如实输出 `ext4=RW/RO`；补齐 `verify-iso.sh` AWK 解析器对 `in al,0xf4`、`frstpm(287 only)`/`fnsetpm(287 only)`、`vzeroupper`/`vzeroall` 的拦截与正例自测夹具。
  3. **P1-4 ~ P1-5（`kernel/src/console.rs`、`kernel/src/drivers/ps2.rs`、`kernel/src/hud.rs`、`kernel/src/shell.rs`、`kernel/src/sched/{task,mod,rr,mlfq,eevdf}.rs`）**：强制 HUD 双缓冲就绪并在 `CONSOLE` 锁内原子快照/交接退出脏标记、`ps2::consume_hud_exit_pending()` 消费退出键防 `'q'` 回流 Shell；引入预分配可失败 `TaskTable`、`try_box`、`RawTaskSlot` 与队列 `try_reserve`，消除任务创建中的不可恢复堆 OOM Panic。
  4. **P2-1 ~ P2-4（`kernel/src/hud.rs`、`kernel/src/console.rs`、`kernel/src/fs/ext4.rs`、`scripts/run-bench.sh`、`docs/BENCHMARKS.md`）**：统一单趟单调 TSC 窗归一 CPU 切片与 PIP 标记；`640x480` 窄屏压缩 F3 Live Task Table 确保 `TICKS`/`SWITCHES` 完整可见；将 `IF` 采样移至 `draw_fn` 后紧贴 `surface.commit()`；修正 `ext4.rs` 合成 `i_dtime` 注释并在 `docs/BENCHMARKS.md` 标注约 `16.4 us` 最大追逐窗口不含 `CR3` flush 且取决于宿主机/负载。
- **第三方来源与依赖核验**：
  - 零新增外部 Cargo crate（继续 `--locked` 沿用既有 `Cargo.lock`）。
- **人工审查与实测验证**：
  - `vexel-user`、`vexel-kernel` prod/smoke `--locked` **0 warnings** 编译；`make verify-iso` 全通（自检 `clean=0, xmm/avx+vzeroupper=4/4, x87+frstpm/fnsetpm(287 only)=7/7, crc32=1/1, f4(out+in+mov)=3/3`，prod ISO SHA-256 `92f64bef00e56cac83029826a9a36e9a5a1b384892090a566ca2b55d66080266`，smoke ISO SHA-256 `0300f00bbe9ad35e041040c3f0bbca097907e38563679f65135869c96d4a4c4b`）。
  - `make test-smoke` 全部 5 模式通过（`e2fsck -fn=0`、`btrfs check --readonly=0`、prod ISO SHA-256 前后一致）；`make bench` 重新生成 [`docs/BENCHMARKS.md`](./BENCHMARKS.md)；`make screenshot` 重抓并人工目检 4 张 `1280×800` PNG 及 `640×480` F3 截图，额外实测 PIP 试验中 `'q'` 消费无回流与 `-vga none` 拒入 HUD。
- **对应 Commit**：`5aa2fbf`。

---

### [M4-04] M4 终版微调收口（AWK 段前缀、HUD 退出清队、640px F3 数值封顶与哨兵全字段校验）

- **阶段 / 里程碑**：`M4`（终版精准微调与收敛工程边界归档，不改动底层 VMM/ext4 架构）
- **日期**：`2026-12-09`
- **工具与模型**：Antigravity Agent（Gemini 大语言模型）
- **使用场景与采纳决策**：
  1. **`scripts/verify-iso.sh`**：在 `scan_objdump_asm` 指令前缀跳过列表中补充 x86 段覆盖前缀 `cs`/`ds`/`es`/`fs`/`gs`/`ss`，并在清白负例自测夹具中添加 `fs nop` 与 `gs mov rax,QWORD PTR gs:0x0` 验证 `clean[incl. fs nop/gs mov]=0`。
  2. **`kernel/src/drivers/ps2.rs` & `kernel/src/hud.rs`**：新增 `ps2::drain_pending_events()` 与 `HudController::exit_interactive()`，确保无论常规 `Esc`/`F5`/`q` 还是 PIP 试验中途退出 HUD，均在退出收敛点同步清排截至退出时刻已入队的全部残留 PS/2 事件；为 640px 窄屏 F3 Live Task Table 引入定宽紧凑 `CompactU64`（`k`/`M`/`G`/`T`/`P`/`E` 自动缩放）与 `NarrowTaskRow`，保证数据行宽严格定长 `72 <= 74` 字符且 `SWITCHES` 列绝不截断。
  3. **`kernel/src/selftest.rs`**：为 `/mnt/ext4/m4_bench.tmp` 已存在前置哨兵补全 `nlink`、`fs_type` 及完整 `Metadata` 等值校验，并增加 `hud::verify_narrow_task_row_bounds()` 极值（`u32::MAX`/`u64::MAX`/`u8::MAX`）与实机行宽断言。
  4. **`docs/DEVLOG.md` & `docs/AI_USAGE.md`**：修正 `ext4` 合成 `i_dtime` 与前置哨兵描述口径，客观归档 3 项已接受的 M4 收敛工程边界（单核唯一路径 + 锁内 `unlink_bound` 不改盘面 `i_generation`、沿用 M1 `VmaMap`（`KERNEL_VMAS`）`BTreeMap`、HUD 退出清排积压事件而退出后物理长按 typematic 归属正常 Shell）。
- **第三方来源与依赖核验**：
  - 零新增外部 Cargo crate（继续 `--locked` 沿用既有 `Cargo.lock`）。
- **人工审查与实测验证**：
  - `vexel-user`、`vexel-kernel` prod/smoke 均 `--locked` **0 warnings** 编译；`make verify-iso` 全通（自检 `clean[incl. fs nop/gs mov]=0, xmm/avx+vzeroupper=4/4, x87+frstpm/fnsetpm(287 only)=7/7, crc32=1/1, f4(out+in+mov)=3/3`，prod ISO SHA-256 `1ed6816c9b10bd7066466bf353b61b2d188d82c9f4b0dbfc940e0d64e7dab2d4`，smoke ISO SHA-256 `0aa44a7273cdd3f3fbf3d0878e3c2c8dbb608e62f2951d194b9f4c8d42825668`）。
  - `make test-smoke` 5 模式全通（`e2fsck -fn=0`、`btrfs check --readonly=0`、prod ISO SHA-256 前后一致）；`make bench` 重新生成并匹配最新 prod ISO SHA-256 的 [`docs/BENCHMARKS.md`](./BENCHMARKS.md)；`make screenshot` 重抓并目检 4 张 `1280×800` PNG，额外实测 `640×480` F3 行宽与 PIP 中途注入 `a/b/q/x` 退出零回流。
- **对应 Commit**：见 `ycyc/m4-hud-bench` 分支 M4 终版微调收口提交记录（`eda2213`）。

---

### [M5-01] 系统设计文档（Markdown + 离线 PDF）、教学实验指导书、VMware 验收清单与全仓合规整理

- **阶段 / 里程碑**：`M5`（阶段一：正式参赛设计文档、教学指导书、VMware/希冀交付手册与主页焕新，内核代码完全冻结）
- **日期**：`2026-12-09`
- **工具与模型**：Antigravity Agent（Gemini 大语言模型）
- **使用场景与采纳决策**：
  1. **事实核验先行**：逐一读取冻结基线 `eda2213` 的核心源码（`shell.rs`、`hud.rs`、`main.rs`、`mm/*`、`sched/*`、`sync/*`、`fs/*`、`user/*`、`arch/*`、`scripts/*`）、`docs/BENCHMARKS.md`、`docs/DEVLOG.md`、`docs/THIRD_PARTY.md`、`docs/LICENSE-DOCS.md` 及 4 张 QEMU + OVMF/KVM M4 HUD 虚拟机实测截图，确保全部符号、命令、快捷键、配额常量与基准数值均源自源码与实测输出。
  2. **文档与离线 PDF 流水线编写**：撰写 10 章参赛设计文档 `docs/DESIGN.md`（含 4 张离线内联矢量 SVG 与 4 张 M4 HUD 截图）、6 单元本科教学实验指导书 `docs/TEACHING_MANUAL.md`、VMware 实机验收与希冀 GitLab 提交核查手册 `docs/VMWARE_CHECKLIST.md`，升级根目录 `README.md`，并编写离线 PDF 构建脚本 `scripts/build-docs-pdf.sh` 生成 `docs/VexelOS-系统设计文档.pdf`（注：单次产出 SHA-256 仅作参考，不承诺跨环境字节级确定性全等）。
  3. **多轮 PDF 视觉检视与版式精修**：经 `pdftoppm -png` 逐页渲染目检，发现并修复 CommonMark HTML 块内空行导致 SVG 截断、Pandoc 重复标题、窄列数字折行、深色表头内联代码底色、暗色代码块命令低对比度及两处 SVG 边框贴边问题，最终确认 16 页 PDF 中文/代码/矢量图/表格/截图全部渲染精准。
- **第三方来源与依赖核验**：
  - 零代码与零 Cargo 依赖变更（`kernel/`、`user/`、`Cargo.*`、`Dockerfile`、`Makefile` 及原有脚本严格零改动）；新增 PDF 生成脚本仅调用宿主机本地 `pandoc` 与 `chromium` 及本地中文字体（思源黑体 + JetBrainsMono），零外网请求。
- **人工审查与实测验证**：
  - 全仓自动化校验 `README.md` 与 `docs/*.md` 全部相对 Markdown 链接与图片路径 100% 有效、无未闭合链接、无硬编码密码/Token；
  - 逐页目检 `docs/VexelOS-系统设计文档.pdf`（16 页，`2,756,946` 字节）封面/目录、4 张矢量架构图、4 张 HUD 截图、全部基准表与第 10 章 AI 合规声明，并验证 `git diff --name-only main` 严格限定于 `README.md`、`docs/*` 与 `scripts/build-docs-pdf.sh`。
- **对应 Commit**：`5b007a8`（`ycyc/m5-docs-release` 分支 M5 阶段一文档交付提交）。

---

### [M5-02] Astra M5 终审 P1/P2 全量修复、PDF 安全加固与纯开源字体重排

- **阶段 / 里程碑**：`M5`（阶段二：依据独立终审全面修订文档精确性、PDF 安全性与纯开源字体合规，内核基线继续 100% 冻结）
- **日期**：`2026-12-09`
- **工具与模型**：
  - 独立交叉审查：`Astra`（M5 阶段一文档与 PDF 流水线只读终审）
  - 源码核验、全量修复、PDF 重出与视觉核验：Antigravity Agent（Gemini 大语言模型）
- **使用场景与采纳决策**：
  1. **逐项源码核验后修复文档精确性（`docs/TEACHING_MANUAL.md`、`docs/DESIGN.md`、`docs/VMWARE_CHECKLIST.md`、`README.md`、`docs/DEVLOG.md`）**：
     - 补充 `make docker-image` 首次构建前置步骤与无图形窗口/串口模式下无法渲染 GOP HUD 说明；更正 `RR` `wake_ticks=18` 为 3 次唤醒样本合计（均值 `6 ticks`）；更正 `ext4` 写入在接口返回前已完成同步 JBD2 `commit_tx()` 刷盘；明确区分 `EXT4_EXTENTS_FL` (`0x0008_0000`) 与 `EXT4_EXT_MAGIC` (`0xF30A`)；
     - 统一 VMware 诚实状态表述（兼容设计与 QEMU 全模式验证完成，限定 VMware Workstation 与 Intel x86_64 宿主 Fusion，待车主按 `VMWARE_CHECKLIST.md` 完成 8 项实机点验）；
     - 将不存在的 `VmaRegistry` 替换为真实 `VmaMap`（`KERNEL_VMAS`）并明确披露 M1 `BTreeMap::insert` 极端 OOM 不可恢复边界；将 PIP 传播上限修正为源码常量 `MAX_PI_CHAIN_DEPTH = MAX_TASKS = 256`；将不存在的 `shell::readline` 替换为真实 `shell::run()`（`dispatch_key_event()` / `handle_key_event()`）；将 `1,142,534 KiB/s` 精确换算为 `1.09 GiB/s`；
     - 修正 `VMWARE_CHECKLIST.md` `bench-all` 输出顺序（`[BENCH][EXT4]` 先于 `[BENCH][CACHE]`）与零泄漏字段（`buddy_leaked=0 pc_delta=0 slub_leaked=0 slub_large_leaked=0`），如实描述 F4 审计看板按视口高度显示最新可见条数（`1280×800` 最新 20 条、`640×480` 最新 6 条，不分页），并将第 4.3 节改标为发布前构建与静态卫生检查同时修复 `grep`/`git grep` 退出码判别（区分 `exit 0/1/>=2`）。
  2. **PDF 安全加固与纯开源字体合规（`scripts/build-docs-pdf.sh`、`docs/VexelOS-系统设计文档.pdf`、`docs/DESIGN.md`）**：
     - 临时文件全部迁入私有 `TMP_DIR="$(mktemp -d)"` + `trap` 自动清理；本地截图内嵌为 `data:image/png;base64,...`、14 处仓内相对链接改为无跳转样式文本，彻底清除 PDF 内全部 `file://` URI（实测 `0` 个）；
     - 去除 `--allow-file-access-from-files` 与默认 `--no-sandbox`（沙箱模式实测通过），增加 `--host-resolver-rules="MAP * ~NOTFOUND, EXCLUDE localhost"` 与 `raw_html`/SVG 外部资源拦截；
     - CSS/SVG/MathML 全面指定纯开源字体栈（`Source Han Sans SC`、`Noto Sans` / `Noto Sans Math`、`DejaVu Sans Mono`）并在脚本内置 `pdffonts` 白名单门禁，彻底消除 `TimesNewRomanPSMT` 等专有字体，于 `docs/DESIGN.md` 第 10.2 节精确披露全部嵌入字体与非跨构建确定性 SHA-256 说明。
- **第三方来源与依赖核验**：
  - 内核、用户态、`Cargo.*`、`Dockerfile`、`Makefile` 与原有构建/冒烟/跑分脚本及 `docs/THIRD_PARTY.md`（冻结 ISO `/notices/` 成员）严格零改动；PDF 离线排版嵌入字体 100% 为 SIL OFL 1.1 / Bitstream Vera 开源字体。
- **人工审查与实测验证**：
  - `pdffonts` 实测确认 0 专有/未披露字体（仅 `SourceHanSansSC`、`NotoSans`/`NotoSansMath`、`DejaVuSansMono`）；Python 字节与解压流全扫确认 `0` 个 `file://` URI（仅保留 2 条合法 `https://` 参考文献链接）；
  - `pdftoppm -png` 渲染关键页人工目检通过并清理 `/tmp` 预览图；全仓 Markdown 相对链接/图片/锚点、零凭据检查及 `git diff --name-only main` 全部通过。
- **对应 Commit**：`628f065`（`ycyc/m5-docs-release` 分支 M5 阶段二 Astra 终审修复提交）。

---

### [M5-03] M5 阶段三最终收口：PDF fail-closed 门禁、Poppler 短锚与细节口径统一

- **阶段 / 里程碑**：`M5`（阶段三：PDF 脚本 fail-closed 加固与零 Poppler 告警、凭据检查全仓覆盖、无头 VGA 与 F4 640px 口径精准收口；冻结内核基线继续 100% 零改动）
- **日期**：`2026-12-09`
- **工具与模型**：Antigravity Agent（Gemini 大语言模型）
- **使用场景与采纳决策**：
  1. **`scripts/build-docs-pdf.sh` & `docs/VexelOS-系统设计文档.pdf`**：强制要求 `pdffonts` 存在并严格白名单校验 `SourceHanSansSC*`/`NotoSans*`/`DejaVuSansMono*` 与零 Poppler 告警；升级 PDF 扫描为原始字节 + 全部 `FlateDecode` 流 `zlib` 解压双层 `0 file://` fail-closed 门禁；将 Chromium `--host-resolver-rules` 收紧为 `"MAP * ~NOTFOUND"`（去掉 `EXCLUDE localhost`）并加固 HTML/SVG 外链过滤；在临时 HTML 中将 54 个中文标题 ID 与 10 个目录链接映射为短 ASCII ID（`sec-01`..`sec-54`，`docs/DESIGN.md` 保持原生 GFM 中文锚点不变），消除全部 Poppler `name token is longer` 告警并保持 PDF 内目录准确跳转。
  2. **`docs/VMWARE_CHECKLIST.md`**：将推送前构建产物与凭据检查修正为 `set -eo pipefail` + 无管道 `git ls-files -- build target`，并去掉 `:!docs/VMWARE_CHECKLIST.md` 整文件跳过，改用正则字符类拆分实现覆盖全仓被追踪文本文件（含本手册自身）的无误报真实检查。
  3. **`docs/TEACHING_MANUAL.md`、`docs/DESIGN.md`、`docs/VMWARE_CHECKLIST.md`、`docs/DEVLOG.md`**：准确区分 `-display none` 无头模式（仍有 `-vga std` 后台帧缓冲可供 `capture-screenshot.sh` 抓取，仅缺宿主机实时交互窗口）与 `-vga none`；对照 `kernel/src/hud.rs` 统一三处文档关于 F4 最多 `20`/`6` 条上限与 `640px` 窄屏紧凑摘要（省略右侧完整汇总行）的精确表述；将 `DEVLOG.md` PDF 隔离表述写实为构建前 HTML/SVG 过滤 + Chromium DNS sinkhole。
- **第三方来源与依赖核验**：
  - 冻结源码（`kernel/`、`user/`、`Cargo.*`、`Dockerfile`、`Makefile` 及原有脚本）严格零改动；PDF 仍 100% 仅嵌入 9 个纯开源字体变体。
- **人工审查与实测验证**：
  - `bash scripts/build-docs-pdf.sh` 重出 16 页 PDF（`2,839,700` 字节，单次参考 SHA-256 `60d6658f2692e49b3726a9de733ff29757664e01e6068d56591d49949100c013`），`pdffonts`/`pdfinfo` 均 **0 Poppler warnings**、**0 专有字体**，双层扫描 **0 `file://` URI**（`objects=8094, streams=2502, zlib_decoded=2485, raw_streams=17`），10/10 目录短锚点有效，`pdftoppm` 渲染封面/目录与 F4 章节页目检通过并清理 `/tmp` 临时图；
  - 全仓 9 个 Markdown 文件 71 条相对链接 / 8 张图片 / 10 个 TOC 锚点 100% 通过；`VMWARE_CHECKLIST.md` 凭据检查命令实测 `git_grep_rc=1`（洁净）且正例 5/5 命中；模拟缺失 `pdffonts` 时脚本 fail-closed 报错退出且未生成目标文件；`git diff --name-only main` 严格限定在 8 个允许文件内。
- **对应 Commit**：`a1bdc0e`（`ycyc/m5-docs-release` 分支 M5 阶段三最终收口提交）。

---

### [M5-04] VMware 实机体验专项修复（MEM 口径、分片 `ScanlineBuffer`、批处理与 64-bit MMIO、COM1 熔断）与 AI 命名规范清理

- **阶段 / 里程碑**：`M5`（阶段四：VMware 实机问题专项修复、高分辨率 `2xBUF`+HUD 适配、全仓 AI 命名去网关前缀及文档/基准/截图/PDF 全链路同步）
- **日期**：`2026-12-09`
- **工具与模型**：Antigravity Agent（Gemini 大语言模型）
- **使用场景与采纳决策**：
  1. **状态栏与 HUD 内存口径统一（`mm/buddy.rs`、`console.rs`、`hud.rs`、`shell.rs`、`main.rs`）**：引入统一的 `BuddyStats::{used_mib,free_mib,total_mib}`（向上取整且钳位 `<= total_mib`），将控制台顶栏改为 `MEM:<used>/<total>M`、HUD 宽/窄顶栏同步改为已用内存口径，并在 F1 面板与 `sysinfo`/`buddyinfo` 完整展示精确 `Used / Free / Total` 帧数与 MiB。
  2. **VMware `ls` 流畅度、>4 MiB 分片双缓冲与串口防假死加固（`console.rs`、`fb.rs`、`shell.rs`、`serial.rs`、`boot/limine.conf`）**：实现 512B 栈上 `_kprint` 聚合与可嵌套 RAII `console::with_batch`（覆盖多行 Shell 命令与启动横幅）、标量 64-bit 对齐 `blit_scanline_slice`（零 SIMD）、按扫描行分片且单片 `<= 1 MiB`/总上限 `16 MiB` 的 `ScanlineBuffer`（适配控制台与 `HudSurface`，配合 `limine.conf` `resolution: 1280x800x32`）、COM1 8 次连续超时自动熔断器；只读核查确认内核未覆写 Limine 帧缓冲 PAT/WC PTE 且 `ata`/`fs` 在 `ls` 路径无多余全盘探测或锁争用。
  3. **`.gitmessage` 与文档 AI 命名去网关前缀**：更新 `.gitmessage` 注释规范并清理 `docs/{DESIGN,AI_USAGE,DEVLOG}.md` 中的历史本地代理/网关前缀为干净的 `Astra`，全仓检索确认 0 命中。
  4. **新增自检与全链路同步**：在 `selftest.rs` 新增 `test_m5_vmware_console_and_serial`（接入 `scripts/smoke-test.sh` 66/66 标记），完成零警告构建、`verify-iso`、5 模式冒烟、`1920×1080` (>4 MiB) QEMU `2xBUF`+HUD 实测、`make bench`、`make screenshot` 与 `scripts/build-docs-pdf.sh` 离线 PDF 重出。
- **第三方来源与依赖核验**：
  - 零新增外部 Cargo Crate（`Cargo.lock` 保持不变，生产与冒烟构建全部 `--locked` 零警告）；保留 `ext4 RW + Btrfs RO` 既定存储设计。
- **人工审查与实测验证**：
  - `make verify-iso` 通过（生产 ISO `30,433,280` 字节，`sha256=327d2117015e48ad5a523a09c8b751d5abcdd5ec5e5bbfdb6ce34ffff8b7d85c`，生产内核 `xmm=0 x87=0 crc32=0 out_f4=0 in_f4=0 mov_f4=0 smoke=0`，5 用户 ELF 洁净）；`make test-smoke` 5 模式全绿（66/66 标记、`e2fsck -fn=0`、`btrfs check --readonly=0`、冒烟前后生产 ISO SHA-256 一致）；`1920×1080 @ 32bpp` 实测确认 `2xBUF` 与 `F1–F4` HUD 正常切换；4 张刷新 HUD PNG 与重出 PDF 关键页均经目检确认无误。
- **对应 Commit**：见 `ycyc/m5-vmware-fix` 分支本次专项修复提交记录（`35d529f`）。

---

### [M6-01] Carbon & Astra 双独立审查缺陷修复、旗舰端到端 `demo workload` 闭环与内核定位收束（`v0.7.0`）

- **阶段 / 里程碑**：`M6`（12-24 封板前架构收口：高危内核/VMware 缺陷清理、端到端混合负载沙箱闭环、实验七与全文档去噱头化同步）
- **日期**：`2026-12-09`
- **工具与模型**：
  - 独立交叉审查：`Carbon`、`Astra`（两份独立全栈只读审查）
  - 缺陷修复、旗舰工作负载实现、文档重写与全链路验证：`Antigravity Agent (Gemini)`
- **使用场景与采纳决策**：
  1. **双审 5 大高危/兼容性缺陷落地（Commit `774026e`）**：
     - **`[P0]` Capsicum 不可逆能力模式 `SYS_CAP_ENTER (203)`**：在 `UserProcess` 新增 `cap_mode: AtomicBool`（`fork()` 强制继承），进入能力模式后 `sys_open`/`sys_unlink` 立即返回 `ECAPMODE (-94)` 并写入 `AUDIT_RING`（`CAPMODE_OPEN`/`CAPMODE_UNLINK`），F4 HUD 实时展示 `CAP_ENTER`/`CAPMODE_DENY`。
     - **`[P1]` `cap_demo` 独占安全临时文件与全流程演示**：新增 `SYS_UNLINK (87)`（inode-bound）与 `O_EXCL (0x80)`，将 `cap_demo.rs` 改为 `/mnt/ext4/.cap_demo_<pid>_<seq>.tmp` `O_CREAT|O_EXCL` 排他创建，完整演练 `CAP_DERIVE`、`fork()`、`SYS_CAP_ENTER`、`ECAPMODE` 拦截、跨进程 `CAP_REVOKE` 与 inode-bound 清理，冒烟复核零残留与 Buddy/SLUB 零泄漏。
     - **`[P1]` `ext4` JBD2 `Ext4TxGuard` 与 Checkpoint 失败冻结**：为 `ext4.rs` 全部 7 处事务引入 RAII `Ext4TxGuard` 杜绝早退泄漏 `wal_pinned`；`free_block` 同步清理页缓存 `dirty`/`wal_pinned` 槽位；`commit_tx` 在 `s_start` 持久化后若 Checkpoint I/O 失败则将卷置为 `read_only = true` 防止覆写未落盘日志，并在 `qemu-test` 下以故障注入块设备端到端自检通过。
     - **`[P1]` `EEVDF/MLFQ` 唤醒抢占判定与 `SemWake2Dispatch` 真实基准**：抽象 `should_preempt_for_wakeup(woken_tid)` 接入全部 6 条唤醒/派生路径（`on_input_irq`、`wake_for_semaphore`、`rt_mutex_unlock`、`wake_parent_for_child_exit`、`spawn_with_config`、`spawn_user_task`），并在 `sched/demo.rs` 与 `bench.rs` 新增 IRQ0 之外的跨任务 `Semaphore::up()` 唤醒派发延迟基准（`SemWake2Dispatch`）。
     - **`[P1/P2]` VMware 硬件兼容性与细节加固**：探测 `CPUID.PAT` / `IA32_PAT` 并安全重映射 GOP 帧缓冲 4K/2M 页表项为 `WC`（启动日志实测 `FB cache: WC (PAT PA5, 4K=488 2M=1)`，`sysinfo` 可见）；PIT 失灵时输出一次性 `[WARN]` 与安全空闲回退；`serial.rs::write_str_plain` 改用阻塞 `SERIAL_LOCK.lock()`；`ps2.rs` 读取 i8042 配置字节时过滤 `STATUS_AUX_DATA (0x20)`；全仓版本号统一升级至 `VexelOS v0.7.0`。
  2. **旗舰端到端闭环 `demo workload` 与 `/bin/sandbox_pipeline.elf`（Commit `ea2d812`）**：
     - 新增第 6 个零依赖静态 `W^X` Ring 3 ELF `/bin/sandbox_pipeline.elf`，将 `Btrfs RO CRC32C 快照读取 -> SYS_CAP_DERIVE 降权 -> CoW fork() -> SYS_CAP_ENTER() (ECAPMODE + EACCES 审计) -> ext4 JBD2 WAL 校验写 -> SYS_CAP_REVOKE -> inode-bound 清理` 焊为单一因果链。
     - 在 `bench.rs` 与 `shell.rs` 实现 `demo workload` 与 `bench-all` Suite 5，同场对比 `RR + PIP OFF` 与 `EEVDF + PIP ON` 并验证 `buddy_leaked=0` / `slub_leaked=0` / `scratch_clean=true` / `WORKLOAD PASS`，同时留存现场遥测供 `F1–F4` HUD 即时钻取；同步接入 `smoke-test.sh`、`run-bench.sh`、`capture-screenshot.sh` 与 `verify-iso.sh`。
  3. **内核命题收束、文档去噱头化、实验七与产物重验（M6 文档提交）**：
     - 以“面向资源受限单核虚拟机的可审计混合工作负载白盒教学内核”收束 `README.md` 与 `docs/DESIGN.md` 第 1 章，在全部文档中清洗过度表述、区分 QEMU 虚拟机实测截图与待执行 VMware 实机 8 项点验、精确标注 `Warm-Cache Read+Verify` 与 `.gitmessage` 模板提醒 + 人工/脚本核验口径；在 `docs/TEACHING_MANUAL.md` 增补实验七（`demo workload`）；刷新 `docs/BENCHMARKS.md`、4 张 `1280×800` HUD 截图与 `docs/VexelOS-系统设计文档.pdf`。
- **第三方来源与依赖核验**：
  - 零新增第三方 Crate（`Cargo.lock` 与 `35d529f` 相比无变化，`--locked` 零警告编译），严格保持 `ext4 RW + Btrfs RO` 磁盘格式不变。
- **人工审查与实测验证**：
  - `make all && make verify-iso` 零警告通过：生产 ISO `build/vexel-os.iso`（`30,490,624` 字节，`sha256=f2d994aaafc433829eb56b3db04fe94663cce90c9b5fb4c5e03fbbd337a9c233`），生产内核 `xmm=0 x87=0 crc32=0 out_f4=0 in_f4=0 mov_f4=0 smoke=0`，全部 6 个用户态 ELF `static=ok W^X=ok xmm=0 x87=0 crc32=0`。
  - `make test-smoke` 5 模式全绿（3 组全串口 70/70 标记 + 2 组 `-serial none` 退出码 `33`，`e2fsck -fn == 0`，`btrfs check --readonly == 0`，零 `.cap_demo_*`/`.wl_*` 残留，冒烟前后生产 ISO SHA-256 一致）。
  - `make bench` 刷新 [`docs/BENCHMARKS.md`](./BENCHMARKS.md)（匹配 `f2d994aa...`，`SemWake2Dispatch` `RR 13t` vs `MLFQ 0t (2,485 cyc)` vs `EEVDF 1t (4,995,090 cyc)`，`WORKLOAD PASS`，零泄漏）；`make screenshot` 刷新并目检 4 张 `1280×800` HUD 截图；`scripts/build-docs-pdf.sh` 重出离线 PDF 并通过零 Poppler 告警、零专有字体、零 `file://` URI、零死链与全仓代理前缀 `0` 命中校验。
- **对应 Commit**：`774026e`（`feat(kernel)`）、`ea2d812`（`feat(workload)`）及 `ycyc/m6-thesis-closure` 分支 M6 文档收口提交。


---

### [M7a-01] AI-Native 执行内核底座、`/wt` 原生 Checkout 引擎、`/bin/agent_demo.elf` 与 `bench-agent` (B1–B4)

- **时间**：`2026-12-09 ~ 2026-12-10`
- **参与工具 / 模型**：`Antigravity Agent (Gemini)`
- **使用场景与产出范围**：
  1. **存储/缓存底座加固与 AI-Native 内存/QoS 原语（`f592f95`）**：修复 M6 审查遗留 `ext4` WAL 失败路径（`abort_wal_blocks` + 冻结只读）、开放寻址 `PageIndex`、Buddy `RamDisk` 记账与 ATA flush 预算；实现统一 `SandboxMemAccount` 硬配额、`2M→4K` 共享只读模板 CoW 裂变、`PG_ZERO_ON_FREE` 确定性擦除与三级单调 `AgentRole` QoS。
  2. **内核原生 `/wt` Checkout 引擎与 3 个新系统调用（`4db280f`）**：实现 `kernel/src/fs/checkout.rs`（四类 `PathClass`、`Change-Time Fence`、53-bit `file_id`、Whiteout + $O(1)$ `Redirect`、$O(1)$ `snap`/`fork`、三路合并 `wt_apply`、乐观 `wt_discard` 与 `wt-trash-gc`）及 `SYS_SANDBOX_CTL (204)`、`SYS_WT_CREATE (210)`、`SYS_WT_CTL (211)`。
  3. **用户态闭环、量化基准与 HUD 遥测（`a304e7e`、`c5accfa`）**：实现第 7 个静态 `W^X` Ring 3 ELF `user/src/bin/agent_demo.rs`、`kernel/src/agent_bench.rs`（B1–B4）及 F1/F4 AI-Native HUD 遥测扩展。
- **第三方来源与依赖核验**：
  - 零新增第三方 Crate（`Cargo.lock` 与 M0–M6 一致，`--locked` 零警告）；`/wt` 引擎隔离语义在理念上受 `stencil-hq/ovnfs`（MIT）启发，全部代码为 100% 独立原创 `no_std` Rust 实现（零代码复制，已在 `docs/THIRD_PARTY.md` 正式致谢）。
- **人工审查与实测验证**：
  - 参赛团队主导 AI-Native 内核命题定型与配额/安全边界设计；验证 `make all`、`make verify-iso`（7/7 ELF 零 XMM/x87/`crc32`）、`make test-smoke` 与 `make bench` 全部通过。
- **对应 Commit**：`f592f95`、`4db280f`、`a304e7e`、`c5accfa`。

---

### [M7a-02] Carbon + Astra 多轮独立对抗复审与 M7a 冻结放行（`43e160d`）

- **时间**：`2026-12-10`
- **参与工具 / 模型**：
  - 独立只读对抗审查：`Carbon`（全栈独立复审并出具 `PASS`）、`Astra`（三轮连续独立对抗复审并出具终审 `PASS`）
  - 缺陷闭环修复与回归验证：`Antigravity Agent (Gemini)`
- **使用场景与产出范围**：
  1. **第一/二轮高危安全与并发缺陷闭环（`034a279`、`b4369c7`）**：
     - 封堵 `cap_mode` 下 `SANDBOX_OP_BIND_WT` 改绑绕过并增加 Checkout `owner_pid` + `fork()` 血缘授权；原子迁移既有 Upper 页配额；
     - 拒绝 `"/"`、`"/wt*"`、`"/proc"` 基线源根除同线程 `REGISTRY` 自死锁；
     - 扩容 `PageIndex` 至 1024 桶并在 `IF=1` 预分配，根除 `IF=0` 堆分配与满桶探测死循环；
     - 完善 `ext4` Step 1 数据写回失败 `abort_wal_blocks`、53-bit `file_id` 14-bit 代际 + `ESTALE` + 单锁 `*_bound`、目录 `opaque` 与 `Redirect` 嵌套重写、`APPLY_LOCK` + before-image 回滚、祖先 `host_path_epoch` 传播及 `enable_zero_on_free()` 回溯标记；
     - 贯通公平带 `AgentRole` 优先级（`8 < 10 < 12 < 25`）与 EEVDF/MLFQ 临时 PIP 继承，升级 B1（`Source-Only` 对照、`wt_apply`、`gc_drain`）、B2（严格奇偶交替与真实 Buddy/Account 增量）与 B3 消融。
  2. **第三轮终审细节收口（`43e160d`）**：
     - 闭环修复 `cap_mode` `bind_wt` 顺序约束、`frozen_layers` 跨账号配额迁移、将 B3 升级为**严格四组单因子消融**（`1.20B → 50.1K/25.0M → 49.4K/61.2K (408× P95 压平, pip=16) → 50.0K/56.7K`），并完成 HUD/ps 展示微调与内核/Ring 3 回归断言。
- **第三方来源与依赖核验**：
  - 零新增第三方依赖；全部修复严格在既有 `no_std` 代码库内完成。
- **人工审查与实测验证**：
  - 经人工裁决全部审查项并冻结内核基线 `43e160d`：生产 ISO `build/vexel-os.iso`（`30,799,872` 字节，SHA-256 `825232afd1bda2e65aaf2f5c3e240c1d3ac18abcfe86d91227bc1dc0da395feb`），`make verify-iso`（7/7 ELF 洁净）、`make test-smoke`（5 模式、78/78 标记 + `e2fsck -fn == 0` + `btrfs check == 0`）与 `make bench`（Suite 1–6 全绿）全部实测通过；VMware 实机 `35d529f` 修复版已由车主确认，`43e160d` 终版纳入最终 8 项实机点验。
- **对应 Commit**：`034a279`、`b4369c7`、`43e160d`。

---

### [M7b-01] 冻结内核下的 AI-Native 文档体系重塑、HUD 实测截图与全开源 PDF 交付

- **时间**：`2026-12-10`
- **参与工具 / 模型**：`Antigravity Agent (Gemini)`
- **使用场景与产出范围**：
  - 在 **100% 冻结内核代码与 `build/vexel-os.iso`（SHA-256 `825232af...` 不变）**的前提下：
    1. 温和更新 `scripts/capture-screenshot.sh` 以覆盖 `demo agent` 并重新采集 4 张 `1280×800` QEMU+OVMF/KVM HUD 截图（`docs/images/hud-f{1-memory,2-vmm,3-sched-pip,4-fs-audit}.png` 及同步 `docs/assets/m4-hud-*.png`）；
    2. 新增离线纯开源字体架构图 `docs/images/vexelos-arch.svg` 与 `docs/images/ai-native-checkout-arch.svg`；
    3. 全面重塑 `README.md` 与 `docs/DESIGN.md`，增补 `docs/TEACHING_MANUAL.md` 实验八，更新 `docs/THIRD_PARTY.md`、`docs/VMWARE_CHECKLIST.md`、`docs/DEVLOG.md` 与本台账 `docs/AI_USAGE.md`；
    4. 重新生成并严检离线纯开源字体 A4 PDF `docs/VexelOS-系统设计文档.pdf`。
- **第三方来源与依赖核验**：
  - 零源码/依赖改动；PDF 仅嵌入开源允许列表字体（`Source Han Sans SC`、`Noto Sans`、`DejaVu Sans Mono`），SVG 零外网依赖。
- **人工审查与实测验证**：
  - 全量验证 `build/vexel-os.iso` SHA-256 逐位不变、`git diff --stat 43e160d` 零内核/用户态源码改动、全部 4 张截图与 2 张 SVG 逐张视觉检查、PDF 通过 `pdfinfo` / `pdffonts`（0 Poppler 告警、0 专有字体、100% `emb=yes`）、`pdftotext` 零代理前缀与零 `file://`、Markdown 0 死链及 `pdftoppm` 关键页视觉核验。
- **对应 Commit**：`ycyc/m7-ai-native` 分支 M7b 文档体系重塑提交（紧接 `43e160d`）。

---

### [M8a–M8c-01] 裸机 Intel `e1000`、原生 L2–L4 TCP/IP、`CAP_NET` 与独立仓 `mini-pi` 实战闭环

- **时间**：`2026-12-10`
- **参与工具 / 模型**：`Antigravity Agent (Gemini)`
- **使用场景与产出范围**：
  - 协助完成 M8a 裸机 PCI 枚举与 Intel `e1000` 网卡驱动（`kernel/src/drivers/{pci,e1000}.rs`）、零第三方 Crate 原生 L2–L4 TCP/IP 协议栈（`kernel/src/net/*.rs`，9 模块 2,845 行）、23 项受控系统调用扩展与 Capsicum `CAP_NET` 单端点防外泄机制、`F4` `NET_DENY` 审计与第 8 个 Ring 3 ELF `/bin/net_demo.elf`。
  - 协助开发独立伴生开源仓库 [`ycyc0421/mini-pi`](https://github.com/ycyc0421/mini-pi)（MIT License，0 外部 Crate：`mini-pi-core` 20/20 单测、`mini-pi-vexel` 第 9 个 Ring 3 ELF `/bin/mini_pi.elf` 与纯 Python 3 标准库 `bridge/llm_bridge.py`），并将锁定快照（`1be4f3c3f7e9753dc45505cecf6de748b3eba6b2`）同步至 `third_party/mini-pi/`、接入 Shell `pi` / `pi diff` / `pi apply` / `pi discard` 与 Mode 6 端到端冒烟验证。
- **第三方来源与依赖核验**：
  - VexelOS 根仓 `Cargo.lock` 零变更（仍仅 1 个直接外部 Crate `limine 0.5.0`）；伴生仓 `third_party/mini-pi/` 零外部 Crate 依赖，已在 `docs/THIRD_PARTY.md` 完整登记锁定提交哈希与 MIT 许可证全文，100% 支持离线复现。
- **人工审查与实测验证**：
  - 参赛团队主导架构解耦决策（独立仓 `mini-pi` + 宿主机桥接器隔离 TLS 与上游 API 密钥）、协议边界与单端点安全红线设计，并验证 `make all`、`make verify-iso`（9/9 静态 `ET_EXEC` 页级 `W^X` ELF 洁净）、`mini-pi-core` 20/20 单测、`llm_bridge.py --self-test` 及 `make test-smoke` 6 模式全绿。
- **对应 Commit**：`62d4345`、`7147f90`、`bbbc4f7`、`c319c89`、`f9990ab`、`6a3d449`、`36994e5`。

---

### [M8-Review-02] 五轮 Carbon + Astra 独立只读双审缺陷闭环与内核冻结（`7c3f3e7`）

- **时间**：`2026-12-10`
- **参与工具 / 模型**：
  - 独立只读对抗审查：`Carbon`、`Astra`（连续 5 轮交叉独立只读深度审查直至终审零 P0/P1 放行）
  - 缺陷闭环修复与回归验证：`Antigravity Agent (Gemini)`
- **使用场景与产出范围**：
  - 逐轮响应并彻底修复 5 轮双审捕获的高危内核与伴生程序缺陷：
    1. **`SYS_CLOSE` `IF=0` 死锁（`af6bdb1`）**：`CapTable::close` 改为锁内摘除 `CapFdEntry`、释放 `IrqSpinLock` 恢复 `IF=1` 后再析构并执行有界 `tcp::close`；
    2. **`net::poll()` 16 KiB 栈递归重入（`af6bdb1`）**：引入 `IN_NET_POLL` RAII 守卫与非阻塞 `ipv4::try_send_parts`，杜绝 RX 回包/重传重入爆栈；
    3. **`mini-pi` `chunked` `end+2` 整数回绕与 `llm_bridge.py` 安全加固（`36994e5` / 上游 `1be4f3c`）**：`http.rs` 使用 `checked_add(2)` 防回绕；`llm_bridge.py` 实现零体读取 `NoRedirectHandler` 禁 3xx 重定向与线程创建前 `MAX_CONCURRENT_REQUESTS=16` 信号量限流；
    4. **PCI BAR 全内存图校验、`memmap_truncated` 强拒绝与 16-bit Command（`af6bdb1`、`e06d8d3`、`a60935c`）**：登记 Limine 全部非 MMIO 物理区间并在内存图截断时 fail-closed 拒映 BAR，初始化失败先 16-bit 写清零 `MEM|BME` 再释 DMA 帧；
    5. **DNS 逐 Wire Label 防 `'.'` 注入、DHCP 强制 Option 54 与 `fork()` 共享套接字读互斥（`e06d8d3`）**：逐标签解码比对阻断畸形单标签欺骗，强验 `OFFER`/`ACK` Option 54，新增 `TcpSocketFd::read_busy` 串行化 `peek→copy_to_user→consume`；
    6. **Checkout 512 项有界上限、`apply` 提交后清层与 `b.size` 冲突校验（`e06d8d3`、`a60935c`、`c710406`、`7c3f3e7`）**：统一 `MAX_REVIEWABLE_DIFFS=512`（`E2BIG`）、`sync_all` 失败 before-image 回滚、提交后清层及 `b.size != live_len` 冲突比对。
- **第三方来源与依赖核验**：
  - 零新增第三方依赖；全部审查修复在既有 `no_std` 内核与伴生仓内完成并补充了对应内核自检与 Mode 6 动态回归断言。
- **人工审查与实测验证**：
  - 经人工逐项核验并冻结 M8 最终内核基线 `7c3f3e7`：生产 ISO `build/vexel-os.iso`（`31,377,408` 字节，SHA-256 `23aca531d005e43c6e16ad97c5bbc30a3cb2bbfe9b8eb2ce1e6c313ca1ea20a0`），`make verify-iso`（9/9 页级 `W^X` ELF 洁净）与 `make test-smoke`（6/6 模式全绿，含 Mode 6 `e1000` SLIRP + `mini-pi` 4 轮 ReAct + `debugfs` + `e2fsck -fn == 0` + `btrfs check == 0` + 零泄漏）全部实测通过；VMware 实机方面 `35d529f` 修复版已由项目所有者实机确认，`7c3f3e7` 终版纳入最终含 `e1000` `82545EM` NAT 的实机点验。
- **对应 Commit**：`af6bdb1`、`e06d8d3`、`a60935c`、`c710406`、`7c3f3e7`。

---

### [M8d-03] 冻结内核 `7c3f3e7` 下的基准对齐、M8 HUD 实测截图、实验九与全开源 PDF 交付

- **时间**：`2026-12-10`
- **参与工具 / 模型**：`Antigravity Agent (Gemini)`
- **使用场景与产出范围**：
  - 在 **100% 冻结内核代码与 `build/vexel-os.iso`（SHA-256 `23aca531...` 严格不变）**的前提下：
    1. 直接驱动冻结 ISO 运行 KVM `scripts/run-bench.sh` 刷新 `docs/BENCHMARKS.md`（Suite 1–6 与 B1–B4）；
    2. 扩展 `scripts/capture-screenshot.sh` 接入 Intel `e1000` SLIRP 与 `llm_bridge.py --mode mock`，实跑 `demo agent`、`net info`、`demo net` 与 `pi` 重采并目检 4 张 `1280×800` M8 HUD PNG；
    3. 更新 `docs/images/vexelos-arch.svg` 并新建离线纯开源字体矢量图 `docs/images/m8-net-minipi-arch.svg`；
    4. 全面更新 `README.md`、`docs/DESIGN.md`（新增第 7 章 M8 专章并逐字对齐最新基准）、`docs/TEACHING_MANUAL.md`（修复实验六并新增**实验九**）、`docs/VMWARE_CHECKLIST.md`（扩展至 10 项含 `e1000` `82545EM` NAT）、`docs/DEVLOG.md` 与本台账 `docs/AI_USAGE.md`；
    5. 通过 `scripts/build-docs-pdf.sh` 重建并全量目检离线纯开源字体 A4 PDF `docs/VexelOS-系统设计文档.pdf`。
- **第三方来源与依赖核验**：
  - 零内核/用户态/伴生源码与 `Cargo.lock` 改动；PDF 仅嵌入开源允许列表字体（`Source Han Sans SC`、`Noto Sans`、`DejaVu Sans Mono`），SVG 零外部资源引用。
- **人工审查与实测验证**：
  - 全量通过冻结源码 `git diff 7c3f3e7` 空差异校验、`build/vexel-os.iso` SHA-256 `23aca531...` 逐位一致校验、4 张 HUD PNG 与 PDF 关键页 `pdftoppm` 视觉核验、`pdfinfo` / `pdffonts` / `pdftotext` 零 Poppler 告警与 100% 开源字体嵌入校验、全仓 Markdown 0 死链核验，以及全仓/PDF/提交历史零代理网关前缀核验。
- **对应 Commit**：`ycyc/m8-net-stack` 分支 M8d 文档与 PDF 交付提交（紧接 `7c3f3e7`）。
