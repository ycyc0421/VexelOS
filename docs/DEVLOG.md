# VexelOS 开发日志 (DEVLOG)

本日志按里程碑记录 **VexelOS**（`26OS_HDK`，队伍 ID：`T2026102699913644`）的关键架构决策、实现进展、排障记录与验证结果。

---

## M0：合规立项、可复现 Docker 构建环境与最小可启动 Limine+Rust ISO

- **日期**：2026-12-08
- **目标**：建立赛事 Day-1 合规基线、离线稳定的 Docker 构建与测试环境，以及可在 BIOS 与 UEFI 双模式（兼容 QEMU 与 VMware）启动并点亮 GOP 帧缓冲的最小 `no_std` Rust `x86_64` 内核。

### 关键技术决策

1. **工具链与协议锁定**：
   - Rust 工具链固定为 `nightly-2026-12-08`（内置 `rust-src`、`llvm-tools-preview` 与 `x86_64-unknown-none` target），杜绝不同开发机因工具链漂移导致的构建差异。
   - 引导器锁定 Limine `v9.x-binary`（`v9.6.7`）与 Rust `limine = "0.5.0"` crate（协议 `BaseRevision 3`），两者在 `Dockerfile` 内预置并离线打包，避免每次构建拉取外网。
2. **VMware 兼容性与测试隔离**：
   - 内核零 VirtIO 依赖；显示完全走 Limine GOP Framebuffer（按 `red_mask_shift` / `green_mask_shift` / `blue_mask_shift` 动态打包像素，同时兼容 RGB/BGR 帧缓冲），日志走标准 COM1 (`0x3F8`) 并带 LSR 发送超时保护（防止无串口虚拟机死等）。
   - QEMU 专属 `isa-debug-exit`（`0xf4` 端口）严格通过 `#[cfg(feature = "qemu-test")]` 隔离，默认 `build/vexel-os.iso` 启动完成即保持信息看板并进入 `hlt` 循环。
3. **容器文件权限治理**：
   - Docker 构建容器采用宿主 `UID:GID` 运行（`-u $(id -u):$(id -g)`），配合 `/cargo-cache` 命名卷缓存 Cargo 依赖，既加速增量构建又避免在宿主机留下 `root` 属主产物。
4. **点阵字库许可证合规**：
   - 选用 BSD-2-Clause 开源协议的 **Spleen 8x16 v2.3.0** ASCII 点阵字库（95 个可打印字符），规避 GPL 字库许可证传染风险。

### 交付与验证摘要

- [x] 完成 MIT / CC-BY-SA 4.0 许可声明、`AI_USAGE.md`、`THIRD_PARTY.md`、`.gitmessage` 及本地 `commit.template` 配置。
- [ ] 待完成 `Dockerfile`、`Makefile` 与 `kernel/` 构建及 BIOS/UEFI 双模式冒烟测试与截图核验（完成后更新实测数据）。
