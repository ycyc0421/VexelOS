# AI 辅助开发披露台账 (AI Usage Disclosure Ledger)

本台账依据 **2026 全国大学生计算机系统能力大赛 · 操作系统设计赛** 章程第八条建立，持续、如实记录 **VexelOS**（队伍 ID：`T2026102699913644`，赛道：`26OS_HDK`）在研发过程中使用生成式 AI 辅助工具的全部场景、产出范围、人工审查与实测验证记录。

## 记录规范

1. 每次借助 AI 完成设计、脚手架、代码、构建脚本、交叉审查或文档时，均需在本台账追加条目，并与 Git Commit 保持对应。
2. 仓库已配置提交模板 [`.gitmessage`](../.gitmessage)，所有提交均显式标注 `AI-Assisted`、`AI-Tool` 与 `AI-Scope` 字段（模板强制使用 `<REQUIRED: ...>` 占位符防止漏填）。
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
  - 独立交叉审查：`opencodex/MDKJ/gpt-6.2-astra`（只读代码/构建/合规审查）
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
     - `docs/THIRD_PARTY.md` 补齐 Limine 与 Spleen 8x16 完整 BSD-2-Clause 原文及免责声明，并补充 `Cargo.lock` 依赖摘要；`kernel/src/font.rs` 增加 BSD-2-Clause 归属头；`docs/LICENSE-DOCS.md` 与 `README.md` 明确 MIT 代码与 CC-BY-SA 4.0 文档边界；`.gitmessage` 改为 `<REQUIRED: ...>` 强制占位符；`docs/DEVLOG.md` 记录 `x86_64-unknown-none` target spec 检查结果（`disable-redzone`、SIMD/soft-float）。
  4. **经评估延后至 M5（终版冻结打包）的建议**：
     - 离线 Cargo Crate `vendor/` 目录打包与 Ubuntu `apt` 全量包版本精确锁定延后至 M5 赛事终版归档阶段实施，避免在 M0-M4 频繁迭代期引入过大仓库体积与基础镜像维护负担。
- **人工审查与实测验证**：
  - 重建 `vexelos-builder:latest` 镜像并验证 Limine tag/commit 断言通过。
  - 在干净工作区执行生产构建与 `make verify-iso`、`make test-smoke`，核验 BIOS+UEFI El Torito、ISO `/notices/` 完整包含、生产 ELF 不含 `0xf4` 冒烟退出路径、UEFI 冒烟无损保留 `8` 条可用区 / `32` 条总区域（`truncated=false`），且冒烟测试后生产 `build/vexel-os.iso` 完好无损。
- **对应 Commit**：`049c426`（`fix(m0)` 加固收口提交）。

---

### [M1-01] 中断体系、100 Hz 时钟、Linux Buddy/SLUB、4K/2M 混合分页 + PCID 与双缓冲控制台

- **阶段 / 里程碑**：`M1`（中断、时钟、工业级内存管理全栈、PS/2 输入与交互式控制台）
- **日期**：`2026-12-08`
- **工具与模型**：Antigravity Agent（Gemini 大语言模型）
- **使用场景**：
  1. 编写中断安全同步原语 `kernel/src/sync.rs`（`IrqSpinLock`）与 `kernel/src/arch/` 全套底层模块（`cpu.rs` CPUID 与 NXE/WP/PGE/SMEP/PCIDE 激活、`gdt.rs` `SYSRET` 序 64-bit GDT 与 IST1/2/3 TSS、`idt.rs` 256 项 `naked_asm!` 统一 `TrapFrame` 入口与 `#BP`/`#PF` 分发、`pic.rs` 双 8259A 重映射与伪中断处理、`pit.rs` 100 Hz 时钟与 TSC 标定）。
  2. 编写 `kernel/src/mm/` 零外部依赖工业级内存管理栈：`addr.rs`、`buddy.rs`（Linux Buddy Order `0..=10` 与 `PageMeta`）、`slub.rs`（Linux SLUB `#[global_allocator]` `kmalloc-16..2048` + 大块直通 Buddy）、`vmm.rs`（4 级页表、`map_2m`、`split_2m_page`、`walk_va`、PCID 感知 `switch_cr3` 与 IST1 Guard Page 保护栈）、`vma.rs`（`BTreeMap` 区间管理器与 `#PF` 按需调页）。
  3. 编写 `kernel/src/drivers/ps2.rs`（有界初始化 i8042 Scancode Set 1 键盘驱动）、`kernel/src/console.rs`（RAM 双缓冲 GOP 图形控制台、ANSI SGR 彩色、顶部实时状态栏与纯串口优雅降级）、`kernel/src/selftest.rs` 与 `kernel/src/shell.rs`（10 条 M1 交互式内核命令）。
  4. 更新 `kernel/linker.ld`（导出内核段边界符号供 VMA 登记）、`Makefile`、`boot/limine*.conf`、`scripts/smoke-test.sh`、`scripts/capture-screenshot.sh` 与 `docs/DEVLOG.md`。
- **第三方来源与依赖核验**：
  - 本里程碑零新增外部 Cargo crate（继续沿用锁定 `Cargo.lock` 的 `limine = "0.5.0"` 与 Rust 内置 `core`/`alloc`），无需修改 `Cargo.lock` 或 `docs/THIRD_PARTY.md`。
- **人工审查与实测验证**：
  - 排查并修复了 `gdt::init()` 中 `retfq` 内联汇编 `lateout(reg)` 寄存器别名导致的 `#GP`（改为 `out(reg)` 与 `const` 选择子），使 `prod` 与 `smoke` 均达到 release 零警告编译。
  - 在 Docker (`vexelos-builder:latest`) 中完整通过 `make verify-iso`（BIOS+UEFI El Torito、`/notices/` 完整、生产 ELF 无 `0xf4`/`qemu_exit`/`[SMOKE]`）、`make test-smoke`（BIOS + UEFI 双模式退出码 `33`，18/18 串口自检标记通过）、`-serial none` 无串口 BIOS+UEFI 双模式退出码 `33`、KVM `-cpu host` 实测、交互式 `vexel> ` 全部命令端到端实测，且冒烟测试前后 `build/vexel-os.iso` SHA-256（`355817ef3e8b6b27e9a8959ec41c28f613c198ac26cab00b66dda6d314ea7bf7`）完全一致。
  - 抓取并人工目检 [`docs/assets/m1-console-preview.png`](./assets/m1-console-preview.png)（`1280x800`），确认双缓冲 GOP 控制台、顶部状态栏、9 项 `[PASS]` 自检输出与 `vexel> ` 提示符渲染清晰无异常。
- **对应 Commit**：见本次 M1 提交记录（`git log` 对应 `feat(m1)` 与 `docs(m1)` 提交）。
