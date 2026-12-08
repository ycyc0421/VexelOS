# VexelOS

**VexelOS** 是面向 **2026 全国大学生计算机系统能力大赛 · 操作系统设计赛 · 华东区域赛 · OS 原理赛道（`26OS_HDK`）** 的 `x86_64` 教学与原型操作系统内核实现。

- **参赛队伍 ID**：`T2026102699913644`
- **目标架构**：`x86_64`（Higher-Half 内核，`0xffffffff80000000`）
- **开发语言**：Rust (`no_std`, Edition 2024, 固定 Nightly 工具链)
- **引导方式**：[Limine v9.x](https://limine-bootloader.org/) 混合 ISO（同时支持 **UEFI** 与 **Legacy BIOS**）
- **硬件兼容原则**：不依赖 QEMU 专属 VirtIO 设备；图形输出走标准 Limine GOP Framebuffer（严格校验边界/对齐与 RGB 掩码位宽），串口日志走标准 16550 COM1 (`0x3F8`，带浮空总线/Scratch/Loopback 探测与超时安全丢弃），默认 ISO 面向 **VMware Workstation / ESXi / Player** 与 **QEMU** 开箱即用。

---

## 目录结构

```text
vexel-os/
├── boot/
│   ├── limine.conf            # 默认 Limine 引导配置（带 3 秒菜单）
│   └── limine-smoke.conf      # 冒烟测试专用配置（0 秒直启）
├── docs/
│   ├── AI_USAGE.md            # AI 辅助开发结构化披露台账
│   ├── DEVLOG.md              # 分阶段里程碑开发日志
│   ├── LICENSE-DOCS.md        # 文档 CC-BY-SA 4.0 许可声明
│   ├── THIRD_PARTY.md         # 第三方组件与借鉴来源台账
│   └── assets/                # 运行截图与架构图示
├── kernel/
│   ├── Cargo.toml             # 内核 crate 配置（vexel-kernel）
│   ├── linker.ld              # x86_64 Higher-Half 链接脚本
│   └── src/
│       ├── main.rs            # 内核入口 _start、看板绘制与冒烟自检
│       ├── boot.rs            # Limine 协议请求定义与启动信息解析
│       ├── serial.rs          # 标准 COM1 (0x3F8) 串口驱动
│       ├── font.rs            # 内置 Spleen 8x16 ASCII 点阵字库
│       └── fb.rs              # GOP Framebuffer 像素格式自适应绘屏驱动
├── scripts/
│   ├── build-iso.sh           # 容器内内核编译与混合 ISO 打包脚本
│   └── smoke-test.sh          # BIOS / UEFI 双模式无头串口冒烟测试脚本
├── .cargo/config.toml         # x86_64-unknown-none 目标与链接参数
├── Dockerfile                 # 可复现构建与 QEMU/OVMF 测试镜像
├── Makefile                   # 一键构建、运行与测试入口
├── rust-toolchain.toml        # 固定 Rust Nightly 版本与组件
└── LICENSE                    # MIT License
```

---

## 快速开始（Docker 可复现构建）

宿主机仅需安装 `docker` 与 `make`，无需在宿主机安装 Rust 工具链、`xorriso` 或 QEMU：

```bash
# 1. 构建可复现构建与测试镜像（首次需拉取依赖，约 2-5 分钟）
make docker-image

# 2. 编译 x86_64 内核并生成 UEFI + BIOS 混合可引导 ISO（产出 build/vexel-os.iso，内置 /notices/ 合规声明）
make build   # 等价于 make iso

# 3. 校验 ISO 混合引导表（若尚未构建 ISO 将自动触发构建，确认同时包含 BIOS 与 EFI 引导项）
make verify-iso

# 4. 运行 BIOS + UEFI (OVMF) 双模式自动化无头串口冒烟测试（使用独立 target/smoke，不覆盖生产 ISO）
make test-smoke
```

### 在 QEMU 中交互运行

`Makefile` 会优先调用宿主机已安装的 `qemu-system-x86_64`（若 `/dev/kvm` 可用将自动启用 KVM），未安装时自动回退到 Docker 镜像内的 QEMU；若在全新检出目录直接执行下列命令，将自动构建 `build/vexel-os.iso`：

```bash
# 默认以 UEFI (OVMF) 模式启动
make run      # 等价于 make run-uefi

# Legacy BIOS 模式启动
make run-bios

# UEFI (OVMF) 模式启动
make run-uefi
```

---

## 在 VMware 中实机启动指引

默认构建产物 `build/vexel-os.iso` **不会**写入 QEMU 专属调试端口（仅在 `qemu-test` Cargo feature 下启用 `0xf4` 退出），启动完成后将在 GOP 帧缓冲上保持 VexelOS M0 系统信息看板并进入低功耗 `hlt` 循环：

1. 在 VMware Workstation / Fusion 中新建虚拟机 -> **稍后安装操作系统** -> 客户机操作系统选择 **Other / Other 64-bit**（或 Linux 64-bit）。
2. 内存建议分配 **256 MB ~ 1024 MB**，固件类型选择 **UEFI**（推荐，亦兼容 **BIOS**）。
3. 在虚拟机 CD/DVD 设置中选择使用 ISO 映像文件，指向 `build/vexel-os.iso` 并勾选“启动时连接”。
4. （可选）如需查看 COM1 串口启动日志，可添加一个 **Serial Port**（默认 COM1 `0x3F8`），输出到文件或命名管道。
5. 开机后 Limine 菜单等待 3 秒（或按回车立即进入），随后屏幕将呈现 VexelOS M0 信息看板。

### M0 启动画面实测预览（UEFI GOP `1280x800 @ 32bpp`）

![VexelOS M0 GOP Boot Preview](./docs/assets/m0-boot-preview.png)

---

## 开源协议与合规披露

本仓库采用**源代码与文档分协议许可**，同时在生产 ISO 镜像的 `/notices/` 目录随镜像打包完整许可与第三方声明文件：

- **源代码与构建工程协议**：[MIT License](./LICENSE)（适用于 `kernel/`、`boot/`、`scripts/`、`Makefile`、`Dockerfile`、`Cargo.toml` 等全部源码与构建脚本）
- **文档与图示协议**：[CC-BY-SA 4.0](./docs/LICENSE-DOCS.md)（适用于 `docs/` 全部设计/日志/合规文档、配图及 `README.md` 说明正文）
- **第三方组件台账与完整 BSD-2-Clause 条款**：[docs/THIRD_PARTY.md](./docs/THIRD_PARTY.md)（含 Limine `v9.6.7-binary`、Spleen 8x16 `v2.3.0` 与 `Cargo.lock` Crate 汇总）
- **AI 辅助开发披露台账**：[docs/AI_USAGE.md](./docs/AI_USAGE.md)（严格遵循赛事章程第八条）
- **开发日志**：[docs/DEVLOG.md](./docs/DEVLOG.md)
