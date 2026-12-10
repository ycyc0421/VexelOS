# VexelOS

> **VexelOS：面向 AI Agent 并发联网执行的白盒教学操作系统内核（`x86_64` · Rust `no_std + alloc`）**  
> **A Whitebox Teaching OS Kernel for Concurrent, Networked AI Agent Execution (`M0–M8`, Frozen Kernel `7c3f3e7`)**

传统方案使用用户态 `git worktree`、`fuse-overlayfs` 或仅负责文件视图隔离的用户态虚拟文件系统（如 `stencil-hq/ovnfs`），无法在单一内核边界内统一解决**不可逆进程与网络端点沙箱隔离、VM 与工作树内存硬配额防 OOM 连坐、多 Agent 并发下的低尾延迟混合调度，以及真实 Coding Agent 联网读写后的显式审阅落盘**。**VexelOS `v0.7.0`（M0–M8 全栈闭环）** 面向 **2026 全国大学生计算机系统能力大赛 · 操作系统设计赛 · 华东区域赛 · OS 原理赛道（`26OS_HDK` · 方向 1：操作系统内核实现，队伍 ID：`T2026102699913644`）**，在 **77 个核心 Rust 源文件 / 52,617 行**零第三方算法依赖的 `no_std + alloc` 内核与用户态代码（另含伴生独立开源仓库 [`ycyc0421/mini-pi`](https://github.com/ycyc0421/mini-pi) 锁定快照 **9 个 `.rs` / 3,735 行**，零外部 Crate）中，完整融合：

- **内核原生 `/wt` Checkout 文件系统引擎**（4 类 `PathClass`、`Change-Time Fence`、53-bit `Slot+Gen` ID、512 项有界 `diff`/`apply` 三路哈希 + `b.size` 冲突检测与异步 `IDLE_GC`）；
- **统一 `SandboxMemAccount` 硬配额与 `2M→4K` 在线模板裂变**（VM + `/wt MemTier` + `frozen_layers` 同账本硬墙、`PG_ZERO_ON_FREE` 回溯擦除）；
- **裸机 PCI Intel `e1000` 网卡驱动 + 原生 L2–L4 TCP/IP 协议栈 + Capsicum `CAP_NET` 单端点隔离**（全内存图 BAR 校验 + `UC` MMIO + DMA、RFC 9293 16 槽静态缓冲 TCP、防 DNS 外泄与未授权 IP 拦截、`CAP_REVOKE` 跨进程即时熔断）；
- **真实 Ring 3 Coding Agent 实战闭环（`/bin/mini_pi.elf`）**：在 `/wt/pi-agent` 隔离 Checkout 与单端点 `CAP_NET` 沙箱中直连 LLM 完成多轮代码审阅/修改（自动拦截 `.env` `SECRET_DENY` 与 `1.1.1.1:80` `NET_DENY`），由协调者经 `pi diff` → `pi apply` 原子落盘至 `ext4` JBD2 WAL；
- **三级单调 `AgentRole` QoS + 公平带 `PIP`、双标准存储底座（`ext4 RW JBD2 WAL` & `Btrfs RO CRC32C`）与开中断 (`IF=1`) 4 面板白盒 HUD**。

![VexelOS M8 裸机网络、CAP_NET 边界与 mini-pi 端到端闭环架构](./docs/images/m8-net-minipi-arch.svg)

---

## 首屏可复现核心证据（Suite 1–6 & `bench-agent` B1–B4）

> **测试环境与口径声明**：以下全部数据由 `scripts/run-bench.sh` 驱动冻结生产镜像 `build/vexel-os.iso`（`31,377,408` 字节，SHA-256 `23aca531d005e43c6e16ad97c5bbc30a3cb2bbfe9b8eb2ce1e6c313ca1ea20a0`，冻结内核基线 `7c3f3e7`）在 **QEMU 8.2.2 + UEFI/OVMF + KVM (`-cpu host`, `AuthenticAMD 2494 MHz`, `256 MiB RAM`, `ata-pio`)** 下通过全序列化 `lfence; rdtsc; lfence` 实测采集，与 [`docs/BENCHMARKS.md`](./docs/BENCHMARKS.md) 逐字一致。B1 中 `Copy-All`/`Source-Only` 为每次事务均经 `ext4 JBD2 WAL + 硬件刷盘` 落盘的持久化对照，而 `VexelOS Checkout` 将探索期暂态编辑驻留于易失性 Buddy `MemTier`（零盘回写），仅在显式 `wt_apply` 采纳补丁时执行 `ext4 JBD2 WAL` 持久化；B4 如实公布全部内核安全原语的实测 CPU 周期成本。

| 基准维度 | 对比组 / 实验设计 | 冻结 ISO (`23aca531...`) 实测结果 | 关键结论与工程边界 |
| :--- | :--- | :--- | :--- |
| **B1 · 工作树隔离效率** (`3` 轮，4 Source 8 KiB + 8 Cache 32 KiB) | `Copy-All (WAL)` vs `Source-Only (WAL 对照)` vs **`VexelOS Checkout`** | Create：`9,346,448 us` (`791` wb) vs `3,697,397 us` (`152` wb) vs **`222 us`** (`0` wb)；Snap+Fork：`25.33B` vs **`4,750 cyc`**；Discard：`29.81B` vs **`20,900 cyc`**（`1` 额外页） | 采纳提交 `wt_apply`（1 文件 `ext4` JBD2 WAL + 回读校验）耗时 `787,268 us`（`31` wb）；后台 `IDLE_GC` 回收 `gc_drain` 仅 `2,150 cyc` |
| **B2 · 2M 共享模板与硬配额** (`9` 轮奇偶 `(r & 1)` 交替) | `4K` 映射 / 整块 `2 MiB` 私有拷贝 vs **`2M` 共享模板 + `2M→4K` CoW 裂变** | 512 页只读指针追逐（med / p95）：`66,200 / 74,975` vs **`26,650 / 44,950 cyc`**；单页写物理增量：`2048 KiB (512p)` vs **`4 KiB (1p)`**（**512×** 物理页节省，`cow_2m_splits=+1`） | 同一 `SandboxMemAccount` 跨 VM 与 `/wt MemTier` 强制硬墙（`quota_blocked=true`），失控 Worker 被 `-12 ENOMEM` 截断，兄弟沙箱零连坐 |
| **B3 · 四组严格单因子调度消融** (`16` 次工具调用，2 CPU Workers + `Worker` Trash 负载) | 1. `RR + PIP OFF + SyncGC` → 2. `EEVDF + PIP OFF + SyncGC` → 3. `EEVDF + PIP ON + SyncGC` → 4. **`EEVDF + PIP ON + IDLE_GC`** | Med / P95 / Mean：`1.20B / 3.29B / 1.27B` → **`48.8K / 25.0M / 4.72M`** → **`49.1K / 55.8K / 49.2K`**（**448×** P95 压平，`pip=16`）→ **`48.1K / 58.9K / 48.4K cyc`**（`pip=16`） | 相邻每组严格只翻转 1 个变量：Δ1 纯 EEVDF 唤醒抢占压缩中位数；Δ2 公平带 PIP 压平锁反转 P95 尾延迟；Δ3 异步 `IDLE_GC` 进一步压低中位数与均值 |
| **B4 · 安全隔离诚实开销** (`32` 轮，无修饰实测成本) | 直读基线 / 普通释放 vs **Checkout Overlay + Fence / Secret 检查 / `Zero-on-Free`** | Overlay+PathClass+Fence 查表：**`+53,700 cyc`**（`30,725` → `84,425 cyc`）；`Secret` + Capsicum 校验：**`725 cyc`**；`Zero-on-Free` 4 KiB 擦除：**`+400 cyc/page`**（`150` → `550 cyc`） | 全套 M7 基准结束后 `buddy_leaked=0`、`slub_leaked=0`、`slub_large_leaked=0`、`e2fsck -fn == 0` |

> **基础内核全栈基准（Suite 1–5 速览）**：Suite 1（16 轮 4K vs 2M 指针追逐 `38,250` vs `33,125 cyc` = **1.15×**，Buddy O0 `218` / O9 `108 cyc/op`，SLUB 64B `223` / 512B `221 cyc/op`）；Suite 2（`SemWake2Dispatch` 非 IRQ0 同步唤醒 `RR 64.85M (13t)` vs `MLFQ 1,510 (0t)` vs `EEVDF 4.99M (1t)`；20-tick 火星探路者 PIP `22t → 2t` = **11.0×**）；Suite 3（隔离 Page Cache `LRU 60.0%` vs `Clock 45.0%`；`ext4` 128 KiB WAL+刷盘写 `12 KiB/s`，**warm-cache read+verify 内存页缓存全命中（非磁盘介质吞吐）** `722,939 KiB/s`）；Suite 4（Ring 3 `SYS_GETPID` `235 cyc/call`，`fork()` `102,375 cyc`，4 页 CoW `#PF` `2,406 cyc/page`）；Suite 5（`demo workload` 输出 **`WORKLOAD PASS`**，零泄漏）。

---

## 现场体验清单与实时 `mini-pi` Coding Agent 快速上手

### 方式 A：QEMU SLIRP 联网实测 `mini-pi`（支持 `mock` / 本地 `ollama` / 真实 HTTPS `proxy`）

在宿主机任选一种模式启动零外部依赖桥接器（源码来自独立伴生仓库 [`ycyc0421/mini-pi`](https://github.com/ycyc0421/mini-pi) 锁定快照 `third_party/mini-pi/bridge/llm_bridge.py`）：

```bash
# 1. 离线确定性 4 轮 ReAct（无需外网/API Key，自动演练 .env / 1.1.1.1 越权拦截与代码修复）
python3 third_party/mini-pi/bridge/llm_bridge.py --mode mock --host 127.0.0.1 --port 18080

# 2. 接入宿主机本地 Ollama 模型（如 qwen2.5-coder:7b）
python3 third_party/mini-pi/bridge/llm_bridge.py --mode ollama --upstream http://127.0.0.1:11434 --model qwen2.5-coder:7b --port 18080

# 3. 接入真实 OpenAI 兼容 HTTPS LLM（密钥仅留宿主机环境变量，VexelOS 沙箱零接触）
OPENAI_API_KEY="sk-..." python3 third_party/mini-pi/bridge/llm_bridge.py --mode proxy --upstream https://api.openai.com/v1 --model gpt-4o-mini --port 18080
```

随后在另一终端执行 `make run`（默认挂载 `-netdev user,id=n0 -device e1000,netdev=n0`，关闭网络可加 `NET=0`），进入 `vexel> ` 后依次运行：

1. **`net info` / `demo net`** — 查看 Intel `e1000` DHCP 自动获取的 `10.0.2.15/24`（网关 `10.0.2.2`）并执行 `/bin/net_demo.elf`，实时验证 `cap_mode` 下 DNS 外泄拦截、未授权外连 `1.1.1.1:80` 拦截、白名单篡改拒绝、授权 `HTTP/1.1 200 OK`、`CAP_REVOKE` 即时熔断与 `fork()+SIGSEGV` 零泄漏清理。
2. **`pi` → `pi diff` → `pi apply`** — 启动 `/bin/mini_pi.elf`（或 `pi 修复 app.rs 中的减法 bug`），观察 Agent 自动锁定 `/wt/pi-agent` 与单一允许端点 `10.0.2.2:18080`、触发 `.env` `SECRET_DENY` 与 `1.1.1.1:80` `NET_DENY`、完成多轮代码修改后挂起；协调者通过 `pi diff` 审阅变更并经 `pi apply` 原子落盘至 `ext4` JBD2 WAL（或 `pi discard` 一键回滚）。
3. **`demo agent` / `bench-agent` / `demo workload`** — 现场复现 6 步 AI-Native 闭环（`AGENT DEMO PASS`）、B1–B4 定量评测与跨子系统经典闭环（`WORKLOAD PASS`）。
4. **按 `F1`–`F4` 实时钻取白盒遥测 HUD**（**`Esc`/`F5`/`q`** 返回 Shell，渲染期间保持开中断 `IF=1`）：
   - **`F1:Memory`**：Linux Buddy Order `0..10`、SLUB `kmalloc-16..2048` 及绿字 **AI-Native MM 状态条（`Quota` / `Zero-on-Free` / `2M->4K Splits` / `WT-MemTier`）**；
   - **`F2:VMM/PT`**：`[Space]` 切换 5 组预设 VA（含 3 级 `2M HugeDemo PS=1`）与 VMA 表（含 **`pci.e1000.mmio` `128 KiB UC`**）；
   - **`F3:Sched/PIP`**：`[1/2/3]` 热切 `RR/MLFQ/EEVDF`、`[P]` 现场触发 20-tick PIP（`22t → 2t`）、统一单调 TSC 甘特图与 `wt-trash-gc (8/8, Q3)`；
   - **`F4:FS/Audit`**：`[C]` 热切 `LRU/Clock`、5 大 VFS 挂载点（含 **`/wt checkout RW`**）、3 个 Btrfs 子卷、**`Checkouts / Denials`（含 `active=1` 与 `net=` / `secret=`）** 及 64 条安全审计环（实时显示 **`NET_DENY`、`SECRET_DENY`、`CAPMODE_DENY`、`CAP_REVOKE`、`MEM_QUOTA`、`WT_CONFLICT`**）。

---

## 4 面板 GOP 实时遥测 HUD 截图（QEMU + OVMF/KVM + `e1000` SLIRP 实测）

以下 4 张 `1280×800 @ 32bpp` 截图由 `scripts/capture-screenshot.sh` 驱动冻结生产镜像 `build/vexel-os.iso`（`sha256=23aca531d005e43c6e16ad97c5bbc30a3cb2bbfe9b8eb2ce1e6c313ca1ea20a0`）在 **QEMU + UEFI/OVMF + KVM + Intel `e1000` SLIRP + `llm_bridge.py --mode mock`** 环境中依次执行 `test-hugepage`、`demo fault`、`demo workload`、`demo agent`、`net info`、`demo net` 与 **`pi`** 后自动采集：

| `F1:Memory` — Buddy / SLUB 与活跃 `WT-MemTier=1p` 配额遥测 | `F2:VMM/PT` — 3 级 2 MiB `walk_va` 与 `pci.e1000.mmio` VMA |
| :---: | :---: |
| ![F1 Memory HUD](./docs/images/hud-f1-memory.png) | ![F2 VMM/PT HUD](./docs/images/hud-f2-vmm.png) |
| **`F3:Sched/PIP` — TSC 甘特图、20t PIP 与 `wt-trash-gc (Q3)`** | **`F4:FS/Audit` — 活跃 `/wt/pi-agent` 与 `NET_DENY`/`SECRET_DENY` 审计环** |
| ![F3 Sched/PIP HUD](./docs/images/hud-f3-sched-pip.png) | ![F4 FS/Audit HUD](./docs/images/hud-f4-fs-audit.png) |

---

## 工程约束、依赖洁净度与跨平台验证状态

- **精确代码规模与极简依赖**：
  - **核心仓库（`kernel/` + `user/`）**：**77 个 `.rs` 文件 / 52,617 行**（`kernel/` 67 文件 50,170 行 + `user/` 10 文件 2,447 行，Edition 2024，`nightly-2026-12-08`，强制 `cargo build --locked`），全仓仅 **1 个直接外部 Crate（`limine 0.5.0` 及其传递依赖 `bitflags 2.13.2`）**，零第三方堆/FS/ELF/网络/算法库；
  - **伴生独立仓库快照（`third_party/mini-pi/` → [`ycyc0421/mini-pi`](https://github.com/ycyc0421/mini-pi) @ `1be4f3c`，MIT License）**：**9 个 `.rs` 文件 / 3,735 行**（`mini-pi-core` 5 文件 2,331 行 + `mini-pi-vexel` 4 文件 1,404 行，**0 外部 Crate**，**`20/20` 单元测试通过**）+ `bridge/llm_bridge.py`（1,235 行纯 Python 3 标准库，`--self-test` 全通）。
- **系统调用与页级 `W^X` ELF 洁净门禁**：共 **23 个受控系统调用**（含 M8 `SYS_NET_CONNECT=220`、`SYS_NET_RESOLVE=221`、`SYS_NET_INFO=222`）与 **9 个静态 `ET_EXEC` 页级 `W^X` Ring 3 ELF**（`hello`、`cow_demo`、`cap_demo`、`fault_demo`、`bench_syscall`、`sandbox_pipeline`、`agent_demo`、`net_demo`、`mini_pi`）。全部生产内核、冒烟内核与 9/9 用户 ELF 均通过 `make verify-iso` 自动化反汇编与 `PT_LOAD` 跨段 4 KiB 页级 `W^X` 审计（**零 XMM/AVX、零 x87、零硬件 `crc32`、生产核零 `0xf4` 调试退出指令**）。
- **QEMU 6 模式冒烟与 VMware 实机状态**：
  - **QEMU 已实测验证**：**6 模式自动化冒烟全绿**（3 组无网卡全串口 78/78 标记 + 2 组 `-serial none` 无卡死降级 + **Mode 6：UEFI + ATA + Intel `e1000` SLIRP + `llm_bridge.py --mode mock` 实跑 `net_demo.elf` + `mini_pi.elf` 4 轮 ReAct + `wt_apply` + 宿主机 `debugfs` 校验 + `e2fsck -fn == 0` + `btrfs check --readonly == 0` + `active_tcp=0 buddy_leaked=0 slub_leaked=0`**），以及 KVM `run-bench.sh` 全套 Suite 1–6；
  - **VMware 实机状态**：`35d529f` 修复版已由项目所有者在 VMware 实机确认；**当前冻结终版 `7c3f3e7` 待项目所有者按 [`docs/VMWARE_CHECKLIST.md`](./docs/VMWARE_CHECKLIST.md) 完成最终实机点验（含 Intel `e1000` `82545EM` `0x100F` NAT DHCP 与 `pi` 联网链路）**。

---

## 快速构建与复现命令

```bash
make docker-image               # 首次构建锁定工具链 (nightly-2026-12-08 / Limine v9.6.7) 与 QEMU/OVMF 容器
make all                        # 100% 离线编译 9 个 Ring 3 ELF (含 mini_pi.elf) 与生产内核 -> build/vexel-os.iso
make verify-iso                 # 校验双 El Torito、/notices/ 及全部内核与 9/9 用户 ELF 页级 W^X / 指令洁净度
make test-smoke                 # 6 模式全栈冒烟（含 Mode 6 e1000 SLIRP + mini-pi 端到端 + debugfs/e2fsck/btrfs）
make bench                      # 驱动生产 ISO 运行 Suite 1–6 (含 B1–B4) 并刷新 docs/BENCHMARKS.md
make run                        # 默认 UEFI/OVMF + e1000 SLIRP 启动（NET=0 关闭网卡，make run-bios 走 BIOS）
bash scripts/build-docs-pdf.sh  # 离线生成纯开源字体设计文档 PDF -> docs/VexelOS-系统设计文档.pdf
```

---

## 文档导航与合规索引

| 文档 Document | 说明 Description |
| :--- | :--- |
| [docs/DESIGN.md](./docs/DESIGN.md) | **《VexelOS 系统设计文档》**（完整 11 章参赛主文档：M0–M8 全栈架构、`/wt` Checkout、统一配额/QoS、**第 7 章 M8 裸机网络/`CAP_NET`/`mini-pi` 实战闭环**、Suite 1–6 实证与 AI 合规专章） |
| [docs/VexelOS-系统设计文档.pdf](./docs/VexelOS-系统设计文档.pdf) | **《VexelOS 系统设计文档》正式排版 A4 PDF 版**（离线纯开源字体嵌入、零 Poppler 告警、零 `file://` URI） |
| [docs/BENCHMARKS.md](./docs/BENCHMARKS.md) | **Suite 1–6 与 `bench-agent` (B1–B4) 定量评测报告**（冻结内核 `7c3f3e7` / ISO SHA-256 `23aca531...` 实测原样） |
| [docs/TEACHING_MANUAL.md](./docs/TEACHING_MANUAL.md) | **《VexelOS 操作系统原理教学实验指导书》**（完整 9 个实验单元，含**实验九：裸机 Intel `e1000` 网络、`CAP_NET` 单端点防外泄与 `mini-pi` 联网 Coding Agent 沙箱实验**） |
| [docs/VMWARE_CHECKLIST.md](./docs/VMWARE_CHECKLIST.md) | **VMware 实机验收与希冀 GitLab（`VexelOS`）交付手册**（`35d529f` 已确认，`7c3f3e7` 含 M7+M8 `e1000` `82545EM` NAT 终版实机点验清单） |
| [docs/DEVLOG.md](./docs/DEVLOG.md) | **全周期里程碑开发日志（M0–M8）**（架构演进、排障实录与 5 轮 Carbon / Astra 独立双审缺陷闭环） |
| [docs/AI_USAGE.md](./docs/AI_USAGE.md) | **AI 辅助开发合规披露台账**（严格依据章程第八条六字段记录 `Antigravity Agent (Gemini)`、`Carbon`、`Astra` 协作与 5 轮 M8 双审捕虫实录） |
| [docs/THIRD_PARTY.md](./docs/THIRD_PARTY.md) | **第三方组件台账与完整许可证全文**（Limine v9.6.7、Spleen 8×16、`Cargo.lock` 校验和、伴生仓库 `ycyc0421/mini-pi@1be4f3c` 与对 `stencil-hq/ovnfs` 的理念启发致谢） |

- **源代码与构建工程**：[MIT License](./LICENSE)（覆盖 `kernel/`、`user/`、`boot/`、`scripts/`、`Makefile`、`Dockerfile`、`Cargo.toml` 等）
- **文档与配图**：[CC BY-SA 4.0](./docs/LICENSE-DOCS.md)（覆盖 `docs/` 全部 Markdown、SVG、PNG、PDF 及 `README.md` 正文）
- **AI 辅助开发合规披露**：全过程记录于 [docs/AI_USAGE.md](./docs/AI_USAGE.md)，主要特性与审查提交遵循 [`.gitmessage`](./.gitmessage) 模板携带 `AI-Assisted` / `AI-Tool` / `AI-Scope` 三项标准 Trailer，少量历史单行微修提交（`43e160d`、`a60935c`、`c710406`）均已在 `docs/AI_USAGE.md` 完整交叉登记。
