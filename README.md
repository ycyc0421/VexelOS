# VexelOS

> **VexelOS：面向 AI Agent 并发执行的白盒教学操作系统内核（x86_64 Rust `no_std`）**  
> **A Whitebox Teaching OS Kernel for Concurrent AI Agent Execution (`x86_64`, Rust `no_std + alloc`, Frozen Kernel `43e160d`)**

传统方案使用用户态 `git worktree`、`fuse-overlayfs` 或仅负责文件隔离的用户态虚拟文件系统（如 `stencil-hq/ovnfs`），无法在单一内核边界内统一解决**不可逆进程沙箱隔离、VM 与工作树内存硬配额防 OOM 连坐、以及多 Agent 并发下的低尾延迟混合调度**。**VexelOS `v0.7.0`** 面向 **2026 全国大学生计算机系统能力大赛 · 操作系统设计赛 · 华东区域赛 · OS 原理赛道（`26OS_HDK` · 方向 1：操作系统内核实现，队伍 ID：`T2026102699913644`）**，在 **65 个 Rust 源文件 / 45,408 行**零第三方算法依赖的 `no_std + alloc` 内核中，将原生 **`/wt` Checkout 文件系统引擎**、**统一 `SandboxMemAccount` 硬配额与 `2M→4K` 在线模板裂变**、**不可逆 Capsicum 能力隔离**、**三级单调 `AgentRole` QoS + 公平带 `PIP`**、**双标准存储底座（`ext4 RW JBD2 WAL` & `Btrfs RO CRC32C`）** 与 **开中断 (`IF=1`) 4 面板白盒 HUD** 融合为完整可审计的执行闭环。

![VexelOS AI-Native 并发执行闭环架构](./docs/images/ai-native-checkout-arch.svg)

---

## 首屏可复现核心证据（`bench-agent` B1–B4）

> **测试环境与口径声明**：以下全部数据由 `make bench` 驱动冻结生产镜像 `build/vexel-os.iso`（`30,799,872` 字节，SHA-256 `825232afd1bda2e65aaf2f5c3e240c1d3ac18abcfe86d91227bc1dc0da395feb`，内核基线 `43e160d`）在 **QEMU 8.2.2 + UEFI/OVMF + KVM (`-cpu host`, `AuthenticAMD 2494 MHz`, `256 MiB RAM`, `ata-pio`)** 下通过全序列化 `lfence; rdtsc; lfence` 实测采集，与 [`docs/BENCHMARKS.md`](./docs/BENCHMARKS.md) 逐字一致。B1 中 `Copy-All`/`Source-Only` 为每次事务均经 `ext4 JBD2 WAL + 硬件刷盘` 落盘的持久化对照，而 `VexelOS Checkout` 将探索期暂态编辑驻留于易失性 Buddy `MemTier`（零盘回写），仅在显式 `wt_apply` 采纳补丁时执行 `ext4 JBD2 WAL` 持久化；B4 如实公布全部内核安全原语的实测 CPU 周期成本。

| 基准维度 | 对比组 / 实验设计 | 冻结 ISO (`825232af...`) 实测结果 | 关键结论与工程边界 |
| :--- | :--- | :--- | :--- |
| **B1 · 工作树隔离效率** (`3` 轮，4 Source 8 KiB + 8 Cache 32 KiB) | `Copy-All (WAL)` vs `Source-Only (WAL 对照)` vs **`VexelOS Checkout`** | Create：`9,366,217 us` (`797` wb) vs `3,976,241 us` (`154` wb) vs **`229 us`** (`0` wb)；Snap+Fork：`24.66B` vs **`3,550 cyc`**；Discard：`33.71B` vs **`22,600 cyc`**（`1` 额外页） | 采纳提交 `wt_apply`（1 文件 `ext4` JBD2 WAL + 回读校验）耗时 `824,264 us`（`31` wb）；后台 `IDLE_GC` 回收 `gc_drain` 仅 `5,850 cyc` |
| **B2 · 2M 共享模板与硬配额** (`9` 轮奇偶 `(r & 1)` 交替) | `4K` 映射 / 整块 `2 MiB` 私有拷贝 vs **`2M` 共享模板 + `2M→4K` CoW 裂变** | 512 页只读指针追逐（med / p95）：`68,800 / 68,825` vs **`29,300 / 64,675 cyc`**；单页写物理增量：`2048 KiB (512p)` vs **`4 KiB (1p)`**（**512×** 物理页节省，`cow_2m_splits=+1`） | 同一 `SandboxMemAccount` 跨 VM 与 `/wt MemTier` 强制硬墙（`quota_blocked=true`），失控 Worker 被 `-12 ENOMEM` 截断，兄弟沙箱零连坐 |
| **B3 · 四组严格单因子调度消融** (`16` 次工具调用，2 CPU Workers + `Worker` Trash 负载) | 1. `RR + PIP OFF + SyncGC` → 2. `EEVDF + PIP OFF + SyncGC` → 3. `EEVDF + PIP ON + SyncGC` → 4. **`EEVDF + PIP ON + IDLE_GC`** | Med / P95：`1.20B / 3.29B` → **`50.1K / 25.0M`** → **`49.4K / 61.2K`**（**408×** P95 压平，`pip=16`）→ **`50.0K / 56.7K cyc`**（均值 `49.9K`，`pip=16`） | 相邻每组严格只翻转 1 个变量：Δ1 纯 EEVDF 唤醒抢占压缩中位数；Δ2 公平带 PIP 压平锁反转 P95 尾延迟；Δ3 异步 `IDLE_GC` 进一步收敛尾部抖动 |
| **B4 · 安全隔离诚实开销** (`32` 轮，无修饰实测成本) | 直读基线 / 普通释放 vs **Checkout Overlay + Fence / Secret 检查 / `Zero-on-Free`** | Overlay+PathClass+Fence 查表：**`+59,900 cyc`**（`43,025` → `102,925 cyc`）；`Secret` + Capsicum 校验：**`775 cyc`**；`Zero-on-Free` 4 KiB 擦除：**`+375 cyc/page`**（`175` → `550 cyc`） | 全套 M7 基准结束后 `buddy_leaked=0`、`slub_leaked=0`、`slub_large_leaked=0`、`e2fsck -fn == 0` |

> **基础内核全栈基准（Suite 1–5 速览）**：Suite 1（16 轮 4K vs 2M 指针追逐 `41,037` vs `35,550 cyc` = **1.15×**，Buddy O0 `103` / O9 `134 cyc/op`，SLUB 64B `222` / 512B `221 cyc/op`）；Suite 2（`SemWake2Dispatch` 非 IRQ0 同步唤醒 `RR 64.87M (13t)` vs `MLFQ 4,200 (0t)` vs `EEVDF 4.99M (1t)`；20-tick 火星探路者 PIP `22t → 2t` = **11.0×**）；Suite 3（隔离 Page Cache `LRU 60.0%` vs `Clock 45.0%`；`ext4` 128 KiB WAL+刷盘写 `8 KiB/s`，**warm-cache read+verify 内存页缓存全命中（非磁盘介质吞吐）** `555,311 KiB/s`）；Suite 4（Ring 3 `SYS_GETPID` `235 cyc/call`，`fork()` `43,425 cyc`，4 页 CoW `#PF` `2,912 cyc/page`）；Suite 5（`demo workload` 输出 **`WORKLOAD PASS`**，零泄漏）。

---

## 30 秒评委现场体验清单

在宿主机通过 `make run`（UEFI/OVMF）或 VMware（单 ISO、无 VirtIO）进入 `vexel> ` 提示符后，仅需执行以下 4 步即可现场验证全栈 AI-Native 执行闭环与白盒遥测：

1. **`demo agent`** — 一键跑完 6 步 AI-Native 闭环（`/bin/agent_demo.elf`）：验证 `Change-Time Fence` 屏蔽宿主机缓存更新（`fence_masks=+1`）、`Capsicum cap_enter` + `Secret` 防外泄 + `AgentRole` 禁提权（`secret_deny=+1 capmode_deny=+3 role_deny=+2`）、三路哈希合并冲突与 `if-touched` 乐观丢弃（`conflict_deny=+2`）、`2M→4K` CoW 裂变 + 统一硬配额截断失控 Worker（`cow_2m_splits=+1 quota_deny=+1 zero_on_free=+13p`），并断言零泄漏与 **`AGENT DEMO PASS`**。
2. **`bench-agent`** — 现场复现 B1–B4 定量评测（含 B1 三对照、`wt_apply` 与 `gc_drain`、B2 奇偶交替与 4 KiB vs 2048 KiB 物理增量、B3 四组严格单因子消融、B4 诚实安全成本）。
3. **`demo workload`** — 跑通跨子系统经典闭环（`Btrfs RO CRC32C` 快照 → `Capsicum cap_enter` + CoW `fork()` → `EEVDF/PIP` 对照 → `ext4 JBD2 WAL` 校验写与 inode-bound 清理 → **`WORKLOAD PASS`**）。
4. **按 `F1`–`F4` 实时钻取白盒遥测 HUD**（**`Esc`/`F5`/`q`** 返回 Shell，渲染期间保持开中断 `IF=1`）：
   - **`F1:Memory`**：Linux Buddy Order `0..10`、SLUB `kmalloc-16..2048`，以及绿字 **AI-Native MM 状态条（`Quota` / `Zero-on-Free` / `2M->4K Splits` / `WT-MemTier`）**；
   - **`F2:VMM/PT`**：按 `[Space]` 切换 5 个预设 VA（含 3 级 `2M HugeDemo PS=1` 与 `IST1 Guard`）、`Demand/CoW #PF` 与 VMA 表；
   - **`F3:Sched/PIP`**：`[1/2/3]` 热切 `RR/MLFQ/EEVDF`、`[P]` 现场触发 20-tick PIP（`22t → 2t`）、统一单调 TSC 甘特图与含 `wt-trash-gc (8/8, Q3)` 的实时任务表；
   - **`F4:FS/Audit`**：`[C]` 热切 `LRU/Clock`、5 大 VFS 挂载点（含 **`/wt checkout RW`**）、3 个 Btrfs 子卷、**`Checkouts / Denials` 实时汇总栏**及 64 条结构化安全审计环（`CAP_ENTER` / `SECRET_DENY` / `ROLE_DENY` / `MEM_QUOTA` / `WT_CONFLICT`）。

---

## 4 面板 GOP 实时遥测 HUD 截图（QEMU + OVMF/KVM 虚拟机实测）

以下 4 张截图均由 `scripts/capture-screenshot.sh` 驱动冻结生产镜像 `build/vexel-os.iso`（`sha256=825232afd1bda2e65aaf2f5c3e240c1d3ac18abcfe86d91227bc1dc0da395feb`）在 **QEMU + UEFI/OVMF + KVM (`1280×800 @ 32bpp`)** 中依次执行 `test-hugepage`、`demo fault`、`demo workload` 与 **`demo agent`** 后自动采集：

| `F1:Memory` — Buddy / SLUB 与 AI-Native MM 配额/清零/裂变 | `F2:VMM/PT` — 3 级 2 MiB `walk_va` 流水图与 VMA 表 |
| :---: | :---: |
| ![F1 Memory HUD](./docs/images/hud-f1-memory.png) | ![F2 VMM/PT HUD](./docs/images/hud-f2-vmm.png) |
| **`F3:Sched/PIP` — TSC 甘特图、20t PIP 与 `wt-trash-gc (Q3)`** | **`F4:FS/Audit` — Page Cache、`/wt` 挂载与 AI-Native 安全审计环** |
| ![F3 Sched/PIP HUD](./docs/images/hud-f3-sched-pip.png) | ![F4 FS/Audit HUD](./docs/images/hud-f4-fs-audit.png) |

---

## 工程约束、依赖洁净度与跨平台验证状态

- **代码规模与极简依赖**：工作区共 **65 个 `.rs` 文件 / 45,408 行代码**（`kernel/src/` + `user/src/` 共 63 个源文件 45,392 行 + 2 个 `build.rs` 16 行），Edition 2024，`nightly-2026-12-08`，强制 `cargo build --locked`；全仓仅 **1 个直接外部 Crate（`limine 0.5.0` 及其传递依赖 `bitflags 2.13.2`）**，零第三方堆/FS/ELF/算法库。
- **硬件级洁净门禁**：生产内核、冒烟内核及全部 **7 个**静态 `W^X` Ring 3 ELF（`hello`、`cow_demo`、`cap_demo`、`fault_demo`、`bench_syscall`、`sandbox_pipeline`、`agent_demo`）均通过自动化 AWK 反汇编门禁与 `CR0.TS/EM` 硬件陷阱核验，确认 **零 XMM/AVX、零 x87、零硬件 `crc32`、生产核零 `0xf4` 调试退出指令**。
- **双模混合引导与 VMware 实机状态**：Limine `v9.6.7-binary` 单一 UEFI+BIOS 混合 ISO，零 VirtIO 依赖，具备 `IA32_PAT WC` 帧缓冲探测、最高 `16 MiB` 分片双缓冲（`1920×1080` / `2560×1440` 与 `640×480` 窄屏适配）、COM1 TX 8 次超时熔断、i8042 辅口鼠标包过滤与 ATA PIO / Buddy RAMDisk 回退。已完成 **QEMU 5 模式自动化冒烟（3 组全串口 78/78 标记 + 2 组 `-serial none` + `e2fsck -fn == 0` + `btrfs check --readonly == 0`）**；VMware 实机方面，**`35d529f` 修复版已由车主在 VMware 实机确认**，**`43e160d` 终版待按 [`docs/VMWARE_CHECKLIST.md`](./docs/VMWARE_CHECKLIST.md) 完成最终 8 项实机点验**。

---

## 快速构建与复现命令

```bash
make docker-image               # 首次构建锁定工具链 (nightly-2026-12-08 / Limine v9.6.7) 与 QEMU/OVMF 容器
make all                        # 编译 7 个 Ring 3 ELF 与生产内核 -> build/vexel-os.iso
make verify-iso                 # 校验双 El Torito、/notices/ 及全部内核与 7 个用户 ELF 指令洁净度
make test-smoke                 # 5 模式全栈冒烟（78/78 串口标记 + 双 -serial none + e2fsck/btrfs check）
make bench                      # 驱动生产 ISO 运行 Suite 1–6 (含 B1–B4) 并刷新 docs/BENCHMARKS.md
make run                        # 默认 UEFI/OVMF 交互启动（或 make run-bios 使用 Legacy BIOS）
bash scripts/build-docs-pdf.sh  # 离线生成纯开源字体设计文档 PDF -> docs/VexelOS-系统设计文档.pdf
```

---

## 文档导航与合规索引

| 文档 Document | 说明 Description |
| :--- | :--- |
| [docs/DESIGN.md](./docs/DESIGN.md) | **《VexelOS 系统设计文档》**（完整 10 章参赛主文档：AI-Native 核心命题、内核底座、`/wt` Checkout、统一配额/QoS、Suite 1–6 实证分析与 AI 合规专章） |
| [docs/VexelOS-系统设计文档.pdf](./docs/VexelOS-系统设计文档.pdf) | **《VexelOS 系统设计文档》正式排版 A4 PDF 版**（离线纯开源字体嵌入、零 Poppler 告警、零 `file://` URI） |
| [docs/BENCHMARKS.md](./docs/BENCHMARKS.md) | **Suite 1–6 与 `bench-agent` (B1–B4) 定量评测报告**（含冻结 ISO SHA-256 `825232af...` 与原始串口数据） |
| [docs/TEACHING_MANUAL.md](./docs/TEACHING_MANUAL.md) | **《VexelOS 操作系统原理教学实验指导书》**（完整 8 个实验单元，含**实验八：AI-Native 多 Agent 并发 Checkout、硬配额与四组单因子消融**） |
| [docs/VMWARE_CHECKLIST.md](./docs/VMWARE_CHECKLIST.md) | **VMware 实机验收与希冀 GitLab（`VexelOS`）交付手册**（`35d529f` 已确认、`43e160d` 终版 8 项点验清单与演示动线） |
| [docs/DEVLOG.md](./docs/DEVLOG.md) | **全周期里程碑开发日志（M0–M7）**（架构演进、排障实录与 Carbon / Astra 多轮独立交叉审查缺陷修复闭环） |
| [docs/AI_USAGE.md](./docs/AI_USAGE.md) | **AI 辅助开发合规披露台账**（严格依据章程第八条与六字段规范记录 `Antigravity Agent (Gemini)`、`Carbon`、`Astra` 协作全过程） |
| [docs/THIRD_PARTY.md](./docs/THIRD_PARTY.md) | **第三方组件台账与完整许可证全文**（Limine v9.6.7、Spleen 8×16、`Cargo.lock` 校验和及对 `stencil-hq/ovnfs` 的工程理念启发致谢） |

- **源代码与构建工程**：[MIT License](./LICENSE)（覆盖 `kernel/`、`user/`、`boot/`、`scripts/`、`Makefile`、`Dockerfile`、`Cargo.toml` 等）
- **文档与配图**：[CC BY-SA 4.0](./docs/LICENSE-DOCS.md)（覆盖 `docs/` 全部 Markdown、SVG、PNG、PDF 及 `README.md` 正文）
- **AI 辅助开发合规披露**：全过程记录于 [docs/AI_USAGE.md](./docs/AI_USAGE.md)，配合 [`.gitmessage`](./.gitmessage) 提交模板与逐提交 `AI-Assisted` / `AI-Tool` / `AI-Scope` 三项标准 Trailer 核验。
