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
