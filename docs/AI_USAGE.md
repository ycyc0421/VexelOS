# AI 辅助开发合规披露台账 (AI Usage Disclosure Ledger)

本台账依据 **2026 全国大学生计算机系统能力大赛 · 操作系统设计赛** 章程第八条建立，按照**内核子系统架构维度与工程交付维度**，如实、透明地披露 **VexelOS**（队伍 ID：`T2026102699913644`，赛道：`26OS_HDK`）研发过程中生成式 AI 辅助工具的协作范围、人工主导的核心架构决策、跨模型独立交叉审计机制以及自动化门禁验证闭环。

---

## 一、披露原则、模型命名与提交 Trailer 规范

1. **纯净模型与工具标识**：全仓文档、台账与 Git 提交历史仅使用规范简洁的 AI 工具与模型简称——**`Antigravity Agent (Gemini)`**（主要编码实现、文档编排与验证执行辅助）、**`Carbon`** 与 **`Astra`**（独立只读跨模型代码审查、并发安全分析与缺陷对抗审计）。
2. **人工主导架构边界**：所有系统核心命题定义、模块分层边界、最小完备系统调用集取舍、安全威胁模型、锁序不变量审定与最终合入决策均由参赛团队成员人工主导并承担全部责任。
3. **强制提交 Trailer 规范**：仓库配置标准提交模板 [`.gitmessage`](../.gitmessage)，所有特性开发、审查修复与文档定稿提交均显式携带三行标准合规 Trailer：
   ```text
   AI-Assisted: yes
   AI-Tool: Antigravity Agent (Gemini)
   AI-Scope: <具体子系统实现 / 独立代码审查 / 文档排版与门禁核验>
   ```
   （历史提交中，43e160d、a60935c、c710406 三笔早期审查修复提交未附带 Trailer，另有 0f92dae、80e4bc2、d62fbc1、cba1536、b2b3311 五笔提交采用 Co-authored-by: Antigravity Agent (Gemini) 标记；为保留原始只读提交历史未做 rebase 改写，特在此统一补充登记，上述提交均由 Antigravity Agent (Gemini) 辅助实现并经团队人工审查与门禁验证。）

---

## 二、人工主导的关键架构决策清单

在整个系统研发周期中，以下决定性架构设计均由团队人工定型，AI 仅在既定约束下辅助展开原型编码、静态扫描、边界用例构造与回归验证：

1. **唯一核心命题与高内聚代码边界**：将系统聚焦于「面向 AI Agent 并发沙箱执行的多核 `no_std` Rust 白盒教学内核」，坚持全仓仅保留 **1 个直接外部 Crate（`limine 0.5.0` 及其传递依赖 `bitflags 2.13.2`）**，所有内存分配器、多核调度、存储文件系统、加密哈希/CSPRNG、网络协议栈与用户态工具均实现为 100% 自主可控的 `no_std` Rust 原创代码。
2. **4 层无环内核 `LayerFS` 架构定型**：人工审定 `kernel/src/fs/layerfs/` 严格向下的 4 层无环边界（`cas`/`policy` → `history` → `overlay`/`fence` → `merge`/`vfs_adapter`），以纯 32 位整型 FIPS 180-4 SHA-256 CAS、不可变扁平 `Manifest` 与单一 `WorkspaceQuotaLedger` 总账消除多层叠加爬链与多账本漂移。
3. **精确 38 项最小完备受控系统调用与 8 个静态 `W^X` ELF 生态**：人工划定从基础 POSIX I/O、进程生命周期、统一文件 `mmap`、能力描述符 IPC/`epoll`、纯整数 `SYS_GETRANDOM` 到 `SYS_WT_CTL` / `SYS_AGENT_DOMAIN` / `CAP_NET` 的 38 项系统调用契约，并构建包含交互式 `/bin/sh.elf` 在内的 8 个页级 `W^X` 静态 ELF。
4. **零核心侵入四实验教学体系**：设计外置 `labs/lab{1..4}_*/exercise.patch` 补丁式教学实验与 4 核无头 100 分制自动判分器 `scripts/grade-labs.py`，确保教学插桩与内核生产代码 100% 解耦。
5. **零 VirtIO 硬件兼容与全开源离线交付**：拒绝依赖 QEMU 专有 VirtIO 设备与专有 PDF 字体，坚持 Limine BIOS/UEFI 混合单 ISO、PCI AHCI SATA DMA、Intel `e1000` 硬件中断、PAT WC 分片双缓冲 GOP 以及纯开源字体嵌入 PDF 流水线。

---

## 三、按内核子系统与交付维度的 AI 协作与审查披露明细

下表严格对应章程第八条六项核查要素（子系统范围、参与工具/模型、协作内容、第三方来源核验、跨模型对抗审计与人工实测验证）：

| 子系统 / 交付维度 | 参与工具与模型 | AI 辅助产出范围 | 第三方来源与依赖核验 | 跨模型审计与人工实测验证结论 |
| :--- | :--- | :--- | :--- | :--- |
| **1. 双模引导、4 核 SMP 与硬件抽象层**（`boot.rs`、`arch/`、`drivers/`、`fb.rs`、`console.rs`） | 实现：`Antigravity Agent (Gemini)`；独立审查：`Astra`、`Carbon` | Limine Base Revision 3 解析、Per-CPU `GS_BASE`、ACPI MADT/xAPIC/IOAPIC、LAPIC 100 Hz Timer、IPI TLB Shootdown、GDT/TSS/IST1-3 Guard、256 项 `naked_asm!` IDT、PCI AHCI SATA DMA、Intel `e1000` 硬件中断、PAT WC 与 16 MiB 分片 `ScanlineBuffer` 控制台 | 仅依赖 `limine 0.5.0` Crate、Limine `v9.6.7-binary`（BSD-2-Clause）与 Spleen `8×16` 点阵字库（BSD-2-Clause），均在 [THIRD_PARTY.md](./THIRD_PARTY.md) 登记全文 | 人工核验 AP 启动无空窗 `SeqCst` TLB Shootdown 握手、全物理内存图 BAR 校验、`e1000` 1536B `.bss` 租借栈帧控制、i8042 键鼠缓冲排空与 GOP 2D 脏矩形刷屏独立审查闭环及 COM1 8 次超时熔断；通过 BIOS/UEFI 双启、4 核 SMP、无串口降级及 `verify-iso` 零 XMM/x87/CRC32 审计 |
| **2. 物理/虚拟内存管理、统一 `mmap` 与层次配额**（`mm/`、`agent/quota.rs`） | 实现：`Antigravity Agent (Gemini)`；独立审查：`Astra`、`Carbon` | Linux Buddy（Order `0..10`）+ `PG_ZERO_ON_FREE`、Linux SLUB（`kmalloc-16..2048`）、4K/2M 混合分页 + PCID、VMA、`2M→4K` 在线 CoW 裂变、`Session→ToolCall` 层次 `SandboxMemAccount`、两级延迟退费队列以及 `VMM↔PageCache` 统一文件映射 `mmap` 与可睡眠 `#PF` | 100% 原创 `no_std` Rust 实现，零第三方内存分配器或页表库 | 人工与跨模型审查闭环 `PageMeta` 显式初始化、Inode 单锁预钉扎防 UAF、同 Inode 跨 VMA `W^X` 反别名、`fork()` CoW 页释放清零覆盖与延迟退费零断档不变量；通过 4 核 `demo mmap`、消融组 3 及全栈 `buddy_leaked=0 / slub_leaked=0` 门禁 |
| **3. 4 核 SMP 抢占调度与传递性实时同步**（`sched/`、`sync/`） | 实现：`Antigravity Agent (Gemini)`；独立审查：`Astra`、`Carbon` | 两阶段跨核上下文切换（`TaskState::Switching`）、`IPI_RESCHED`、EEVDF / MLFQ / RR 在线热切换、三级单调 `AgentRole` QoS（Coordinator / Worker / IdleGc）、Ticket `IrqSpinLock`、阻塞 `Semaphore`、传递性 `RtMutex` 优先级继承（PIP）与 1024 槽零堆调度轨迹环 | 100% 原创实现，算法原理依据标准操作系统教科书与 Linux EEVDF 公开论文 | 人工审定全内核 14 级无环单向锁序，锁外预建多核 `idle` 任务消除 `SCHED` 锁内堆分配，闭环死锁环检测与动态 PIP 优先级重算；通过 20-tick 火星探路者试验（`22t → 2t`）与 4 核消融组 4 实测 |
| **4. 持久化存储底座：`ext4` JBD2 WAL 与零堆 `PageCache`**（`fs/{vfs,page_cache,initrd,procfs}.rs`、`fs/ext4/`） | 实现：`Antigravity Agent (Gemini)`；独立审查：`Astra`、`Carbon` | 统一 VFS、1024 桶开放寻址零堆 `PageCache`（`LRU`/`Clock` 热切）、`ext4` Extent 读写与目录操作、RAII `Ext4TxGuard` + 两趟 JBD2 WAL 崩溃恢复（含 `REVOKE` 与 `ESCAPE`）以及 `FaultInjectBlockDevice` 65 点整块/4K 跨扇区撕裂故障注入引擎 | 100% 原创实现；测试基准使用标准 Linux `e2fsprogs` (`mkfs.ext4` / `e2fsck` / `debugfs`) 进行外部客观互验 | 人工与跨模型审查闭环 WAL 回滚堆中转防全零落盘、事务前单锁原子刷脏、`JBD2_FLAG_DELETED` 撤销跳过与无环延迟解钉；通过 65 点 `bench-crash`（`corruptions=0`）与宿主机 `e2fsck -fn == 0` 强制门禁 |
| **5. 4 层内核原生 `LayerFS` 与四大 AI Agent 执行契约**（`fs/layerfs/`、`agent/`） | 实现：`Antigravity Agent (Gemini)`；独立审查：`Carbon`、`Astra` | 严格 4 层无环 `LayerFS`（纯整型 SHA-256 CAS、四类 `PathClass`、扁平 `Manifest`、`commit`/`branch`/`rewind`/`log`、`WorkspaceQuotaLedger`、`Change-Time Fence`、53-bit `Slot+Gen` `ESTALE`、SHA-256 三路合并与 `IDLE_GC`）；`BranchContext` 透明路径路由、`AgentDomain` 4 核孤儿收割、72B `ExecutionReceipt` 与 `Concord` 单调版本代数 | 架构理念受开源项目 `stencil-hq/ovnfs`（MIT）启发，全部内核实现 100% 原创零代码复制，已在 [THIRD_PARTY.md](./THIRD_PARTY.md) 诚实致谢 | 人工与跨模型审查闭环五级单调路径分类防凭据绕过、`ECAPMODE` 下域接口封闭、锁外哈希计算与 Buddy 释放、256 槽 `reaping_pids` 防竞态与 `First-Commit-Wins` 裁决；通过 `demo contracts`、`demo agent` 与消融组 1/2/5 零泄漏验证 |
| **6. Ring 3 系统调用、能力沙箱、裸机网络与 `/bin/sh.elf`**（`user/`、`net/`、`user/src/`） | 实现：`Antigravity Agent (Gemini)`；独立审查：`Carbon`、`Astra` | 38 项受控系统调用、静态 `W^X` ELF64 加载器、Capsicum `SYS_CAP_ENTER` 不可逆能力模式、64 条安全审计环、能力传递 IPC、`EventPoll(epoll)`、纯整数 ChaCha20 CSPRNG (`SYS_GETRANDOM`)、原生 L2–L4 TCP/IP 与 `CAP_NET` 单端点白名单、以及 8 个 Ring 3 静态 ELF（含交互式 `/bin/sh.elf`） | 100% 原创零外部 Crate 实现，遵循 RFC 9293 / RFC 6528 / RFC 8439 / FIPS 180-4 公开标准规范 | 人工与跨模型审查闭环 `NET_POLL_LOCK` 叶级 PIP 串行化、`CAP_REVOKE` `< 20 ticks` 阻塞连接熔断、入域自动剥离前台 TTY、`SYS_READ`/`WRITE` 栈帧压缩与 8/8 ELF 页级 `W^X` 核验；通过 `demo swarm`、`demo net` 与 8 模式冒烟 |
| **7. 白盒教学 HUD、四实验自动判分、文档与纯开源 PDF 流水线**（`hud/`、`labs/`、`scripts/`、`docs/`） | 实现：`Antigravity Agent (Gemini)`；人工主导定稿与视觉终审 | `IF=1` 4 面板 GOP HUD（`F1–F4`）、4 套零核心侵入补丁实验与 100 分制自动判分器 `grade-labs.py`、全栈自动化基准/截图/冒烟脚本、终版系统设计文档、教学指导书、VMware 验收清单及 Pandoc + 无头 Chromium 纯开源字体 PDF 流水线 | PDF 仅嵌入开源字体 `Source Han Sans SC` / `Noto Sans` / `DejaVu Sans Mono`，脚本内置 `pdffonts` 白名单与双层 `file://` 零泄漏强拦截 | 人工逐张核验 4 张 4 核 `1280×800` HUD 实机截图、逐页抽检 PDF 排版渲染、运行 `make verify-iso` / `make bench` / `grade-labs.py --verify-exercises` 及全仓死链与合规零泄漏扫描 |

---

## 四、独立交叉审计与自动化验证门禁体系

为杜绝生成式 AI 可能引入的隐蔽并发竞态、锁序死锁、内存泄漏或未定义行为，团队建立了**「跨模型只读对抗审查 + fail-closed 自动化硬件/镜像门禁 + 人工逐项复核」**的三重质量防线：

1. **跨模型独立只读对抗审查**：在存储崩溃恢复、能力沙箱与工作区、内存管理与文件 `mmap`、4 核 SMP 调度同步、系统调用与裸机网络五大核心边界上，均引入独立只读视角（`Carbon`、`Astra`）开展多轮对抗审计与回归复审，所有发现的高危与中危并发/安全缺陷均在对应内核模块中完成代码闭环并固化为内核自检回归用例。
2. **Fail-Closed 静态与指令洁净门禁（`make verify-iso`）**：自动校验双模 El Torito 引导项、ISO `/notices/` 与仓库许可文本逐字节一致、生产与冒烟内核 ELF 以及全部 8/8 Ring 3 用户 ELF 满足 **`xmm=0`、`x87=0`、`crc32=0`、生产核 `out_f4=0`** 与 **4 KiB 页级 `W^X`**。
3. **全栈动态与教学验证门禁**：
   - `make test-smoke`：覆盖 BIOS/UEFI 双启、4 核 SMP、双口 PCI AHCI SATA DMA、Intel `e1000` 硬件中断、无串口安全降级、65 点 `bench-crash`、`e2fsck -fn == 0` 与零泄漏校验；
   - `make bench`：在 4 核 KVM + AHCI DMA 环境下采集序列化 `RDTSC` 微基准与 5 组单因素消融实测报告（`docs/BENCHMARKS.md`），任一不变量或零泄漏断言失败即 fail-closed 拒绝输出；
   - `make grade` & `scripts/grade-labs.py --verify-exercises`：验证 4 份零侵入补丁干净应用并在 4 核无头 QEMU 下达到 `100/100 PASS`；
   - `scripts/build-docs-pdf.sh`：离线编译 PDF 并强制执行原始字节 + 全部 zlib 解压流 `0 file://` 扫描、Poppler `0` 告警校验与纯开源字体白名单审计。

---

*本台账依据 [CC BY-SA 4.0](./LICENSE-DOCS.md) 协议发布 · Copyright © 2026 VexelOS Team (`T2026102699913644`).*
