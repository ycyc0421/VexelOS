# AI 辅助开发披露台账 (AI Usage Disclosure Ledger)

本台账依据 **2026 全国大学生计算机系统能力大赛 · 操作系统设计赛** 章程第八条建立，持续、如实记录 **VexelOS**（队伍 ID：`T2026102699913644`，赛道：`26OS_HDK`）在研发过程中使用生成式 AI 辅助工具的全部场景、产出范围、人工审查与实测验证记录。

## 记录规范

1. 每次借助 AI 完成设计、脚手架、代码、构建脚本或文档时，均需在本台账追加条目，并与 Git Commit 保持对应。
2. 仓库已配置提交模板 [`.gitmessage`](../.gitmessage)，所有提交均显式标注 `AI-Assisted`、`AI-Tool` 与 `AI-Scope` 字段。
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
- **对应 Commit**：`4389c10`（合规基线）、`a46a850`（Docker/Makefile 流水线）、`0319e69`（最小内核）及本验证归档提交。
