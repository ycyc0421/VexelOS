# AI 辅助开发合规披露台账

本台账依据 **2026 全国大学生计算机系统能力大赛 · 操作系统设计赛** 章程第八条建立，面向 **VexelOS v0.7.0**（队伍 ID：`T2026102699913644`，赛道：`26OS_HDK`），如实披露研发过程中生成式 AI 工具的协作边界、团队人工主导的核心架构与否决决策、跨模型独立只读对抗审查机制以及自动化门禁验证记录。

## 一、协作角色与提交规范

1. **工具与分工披露**：
   - `Antigravity Agent (Gemini)`：在团队既定架构约束下辅助原型编码、双架构 HAL 适配、测试与判分脚本编写以及文档编排。
   - `Carbon`、`Astra`：承担独立只读跨模型代码审查与红队口径核查，针对多核并发竞态、锁序死锁、配额回滚边界、能力沙箱以及文档技术表述准确性开展对抗审计。
2. **人工主导责任边界**：系统命题确立、双架构演进路线、执行域资源治理模型、模块分层边界、核心跨子系统 14 级人工约定锁序、38 项最小正交系统调用集、安全威胁模型、5 套教学实验命题以及全部代码合入与最终发布决策，均由参赛团队成员人工主导并承担全部责任。
3. **Git 提交溯源规范**：项目配置标准提交模板 [`.gitmessage`](../.gitmessage)，所有特性开发、审查修复与文档更新均在提交末尾携带标准合规 Trailer：

```text
AI-Assisted: yes
AI-Tool: Antigravity Agent (Gemini)
AI-Scope: <子系统实现 / 独立代码审查 / 文档修缮与门禁核验>
```

> **历史提交补充登记**：早期提交 `43e160d`、`a60935c`、`c710406` 未附带 Trailer，另有 `0f92dae`、`80e4bc2`、`d62fbc1`、`cba1536`、`b2b3311` 五笔提交使用 `Co-authored-by: Antigravity Agent (Gemini)` 标记。为保持原始提交历史完整未做改写，特此统一登记：上述提交均由 `Antigravity Agent (Gemini)` 辅助实现并经团队人工复核与全套门禁验证。

## 二、人工架构主导与否决纠偏 AI 方案决策表

在研发过程中，团队对 AI 生成的若干初期建议执行了明确否决与架构重构，以确保系统原创性、确定性、口径诚实与多核并发安全：

| 决策议题 | AI 初期建议或常见套路 | 团队人工否决与最终定型方案 | 工程与安全收益 |
| :--- | :--- | :--- | :--- |
| 文件系统与沙箱集成 | 引入第三方算法库或通过用户态 FUSE/容器胶水拼接工作空间 | 拒绝任何第三方算法 Crate（仅保留 `limine 0.5.0`），原生下沉 4 层内存态工作空间引擎（`fs/workspace`）与 38 项精简正交 ABI | 路径访问较内核服务线程队列对照提速 3.03×，核心内核与用户态完全自主可控 |
| 双架构支持路线 | 放弃 `x86_64` 全面迁移，或为 `RISC-V 64` 复制一套独立代码分支 | 否决分叉，确立“一套源树、双架构窄 HAL、PCIe ECAM 共享零 VirtIO 驱动栈”，同时保留 `x86_64` 实机/KVM 优势与 `RISC-V 64` 教学语境 | `x86_64` 与 `riscv64` 共享 86%+ 内核代码与 9 个同源静态 `W^X` ELF |
| CPU 公平与真实记账 | 沿用首尾墙钟差值或仅靠进程级平铺 EEVDF 调权 | 否决墙钟失真与 `fork` 抢占漏洞，保留 72B 回执兼容并新增 56B `DomainCpuStats`，确立外层确定性 Stride + 内层 EEVDF + 跨域 PIP 两层模型 | `A1/B8` 等权单核从平铺 11.0% 纠偏至 49.9%，真实记账中位开销仅 +0.6%～+0.8% |
| 多核配额与域归属事务 | 在 `#PF` 锁内直接退费，或建域中途先改绑工作空间再申请域槽 | 否决反向加锁与部分失败残留，建立两级延迟退费零断档不变量 $I_{\text{pending}}$、父拒原子回滚及 `DomainCreateTx` 逆序回滚守卫 + 分支独占写租约 | 严守 14 级单向锁序，根治紧配额幻象 `ENOMEM` 与槽满/并发竞写污染 |
| 历史快照与映像优化 | 链式 Delta 叠加或每次写入重扫全部历史；仅用显式大页模板演示共享 | 否决深链与全量重扫，建立整文件 SHA-256 CAS + 不可变扁平 Manifest + 历史唯一页数缓存（稳态全量重扫归零），并增加 `mm::elf_cache` 只读页共享与逻辑/物理双口径分账 | 历史连续写中位提速 4.8×，多并发域实测净省 $(N-1)H$ 物理帧且配额拒绝点完全一致 |
| 教学实验与口径治理 | 维护独立作业分支或仅靠单一总分断言；沿用笼统行号与口语化性能宣传 | 否决主干污染与口径夸大，设计 5 套 100 分（500 分制）外置可逆补丁、双架构判分与 `make check-solutions` 正反双向校验，并逐项对齐红队实测边界 | 5 题参考解 500/500 PASS + 5 份挖空反例 5/5 FAIL，文档数据与源码 100% 实证对齐 |

## 三、分子系统 AI 协作与验证总览

按当前代码基线 `f19300c9` 透明分层统计：全仓受跟踪 Rust 源文件 **166 个、103,055 Raw 行 / 88,660 净 SLOC**（13 项严格互斥明细见 `docs/DESIGN.md` §1.4），其中非验证内核源码 **119 文件、69,844 Raw / 59,650 SLOC**，内核验证套件 `verify/` **27 文件、20,809 Raw / 18,031 SLOC**，Ring 3 用户态 `user/src/` **18 文件、12,370 Raw / 10,951 SLOC**（含 `user/src/exp_e/` 5 文件 4,240 Raw / 3,719 SLOC），以及 2 份宿主构建脚本 `build.rs`（32 Raw / 28 SLOC）；另独立维护仓外标准 C 验证工程 `examples/external-c-cmp/`（16 个 C/H/Asm/LD 文件，1,224 Raw / 1,080 SLOC，含 0 行改动 MIT `suckless sbase 0.1 cmp.c`/`arg.h`）。

| 子系统范围 | 参与工具 | AI 辅助范围 | 第三方依赖核验 | 核心验证门禁 |
| :--- | :--- | :--- | :--- | :--- |
| 1. 双架构引导、4 核 SMP 与零 VirtIO HAL（`arch/`、`drivers/`、`fb.rs`、`console.rs`） | 实现：`Antigravity Agent (Gemini)`；审查：`Astra`、`Carbon` | `x86_64`（Limine BIOS/UEFI、xAPIC/IOAPIC、IST1-3）与 `riscv64`（UEFI、OpenSBI/PLIC、PCIe ECAM）、Ticket 自旋锁、AHCI DMA、e1000、PAT WC 2D 脏矩形双缓冲与 i8042 加固 | 仅 Limine v9.6.7（BSD-2-Clause）、Spleen 8×16（BSD-2-Clause）与 `limine 0.5.0` | 双架构 ISO 引导、4 核 SMP、无串口降级、`verify-iso` / `verify-iso-rv64` 零 FP/SIMD |
| 2. 内存管理、双架构 VMM、配额与 ELF 缓存（`mm/`、`agent/quota.rs`） | 实现：`Antigravity Agent (Gemini)`；审查：`Astra`、`Carbon` | Buddy + SLUB、`PG_ZERO_ON_FREE`、x86_64 PML4+PCID 与 RV64 Sv39+ASID+软 A/D、`2M→4K` 裂变、父拒原子回滚、两级延迟退费、`mm::elf_cache` 只读共享与文件 `mmap` | 100% 原创 `no_std` Rust，零第三方分配器 | `demo mmap`、Exp D、消融组 3、全栈 `buddy_leaked=0 / slub_leaked=0` |
| 3. 多核两层调度与传递性同步（`sched/`、`sync/`） | 实现：`Antigravity Agent (Gemini)`；审查：`Astra`、`Carbon` | 两阶段栈交接、真实 on-CPU 域记账、外层 Stride（多核预留）+ 内层 EEVDF + 跨域 PIP、MLFQ/RR 热切与 Dekker 输入等待 | 100% 原创实现，算法依据公开论文与经典教材 | 20-tick 火星探路者、Exp C1–C3 30 对 ABBA KVM、消融组 4 |
| 4. 持久化存储底座（`fs/{vfs,page_cache,ext4}/`） | 实现：`Antigravity Agent (Gemini)`；审查：`Astra`、`Carbon` | 1024 桶零堆 Page Cache（LRU/Clock）、ext4 Extent 树、`Ext4TxGuard`、JBD2 两趟恢复与 65 场景 RAM 覆盖盘故障注入 | 100% 原创实现；测试侧使用 Linux `e2fsprogs` 客观互验 | 65 场景 `bench-crash` 零损坏、外层工作盘宿主机 `e2fsck -fn == 0` |
| 5. 工作空间引擎与执行域治理（`fs/workspace/`、`agent/`） | 实现：`Antigravity Agent (Gemini)`；审查：`Carbon`、`Astra` | 整文件 SHA-256 CAS、五级路径策略、扁平 Manifest + 历史唯一页数缓存、53-bit 句柄、文件级三路预检、事务化执行域状态机、写租约、72B 回执 + 56B CPU 统计与 OCC | 理念受 `stencil-hq/ovnfs`（MIT）与 `Ephemeral-AI-Lab/layerfs` 启发，100% 原创实现零代码复制 | `demo contracts`、`demo agent`、Exp B、消融组 1/2/5、零泄漏 |
| 6. Ring 3 ABI、能力沙箱、裸机网络与外部 C 验证（`user/`、`net/`、`user/src/`、`examples/external-c-cmp/`） | 实现：`Antigravity Agent (Gemini)`；审查：`Carbon`、`Astra` | 38 项系统调用、静态 W^X ELF64 加载器、Capsicum 风格能力模式、Cap-FD IPC/epoll、纯整数 ChaCha20、L2–L4 TCP/IP、4 KiB/SLUB 自适应读缓冲、9 个同源用户 ELF（含 `exp_e/` 真实分布干扰/100 轮回收/E4 教学 Harness）及仓外 `sbase 0.1 cmp` 双架构适配层 | 仓外集成 0 行改动 MIT `suckless sbase 0.1` (`cmp.c`/`arg.h`)，Exp E2 采用 UW SyFi TraceLab v0.0.2（CC BY 4.0）聚合分布，其余 100% 原创实现 | Exp A/D/E2/E3/E4、`demo swarm/net`、外部 C 14/14 PASS、9/9 ELF 页级 W^X |
| 7. 白盒 HUD、5 套双架构实验与离线专著排版（`hud/`、`labs/`、`scripts/`、`docs/`） | 实现：`Antigravity Agent (Gemini)`；人工终审定稿 | `IF=1` 四面板 HUD（F1 逻辑/物理分账 + F3 域份额）、5 套 100 分双架构实验与 `check-solutions`、演进记录、13 张牛津蓝白底学术 SVG 与 100% 离线 `XeLaTeX` 纯开源字体 PDF 流水线 | PDF 仅嵌入纯开源白名单字体（0 Type 3 对象、0 专有字体依赖） | 4 张实机 HUD 逐张核验、5 题 500/500 + 5/5 反例 FAIL、PDF 逐页视觉质检 |

## 四、跨模型独立审查与四重自动化门禁闭环

为防止生成式 AI 引入隐蔽并发竞态、锁序环路、资源泄漏或文档口径偏差，每一轮改动均须通过“跨模型只读对抗审查 + 四重 fail-closed 自动化门禁 + 人工复核”闭环：

1. **跨模型只读对抗审查与红队口径校准**：在存储崩溃恢复、内存配额与文件 `mmap`、4 核 SMP 调度同步、工作空间并发合并、双架构 HAL 与文档实证口径六大边界上，由 `Carbon` 与 `Astra` 独立执行只读代码审计，闭环了延迟退费 $I_{\text{pending}}$、慢核上线 TLB 握手、同 Inode `W^X` 反别名、JBD2 撤销支配、`reaping_pids` 防逃逸以及 6 项文档技术表述校准，全部技术缺陷均固化为内核自检回归用例。
2. **双架构静态与二进制洁净门禁（`make verify-iso` / `make verify-iso-rv64`）**：强制校验引导结构、ISO `/notices/` 与仓库许可文本逐字节一致、双架构生产/冒烟内核及全部 9/9 用户 ELF 满足 4 KiB 页级 `W^X` 与零浮点/向量指令（x86_64 零 XMM/x87/CRC32；RV64 零 F/D/Q/V）。
3. **动态全栈与定量评测门禁（`make test-smoke`、`make test-smoke-rv64`、`make bench`、`bench-exp-c`、`bench_concurrent`、`scripts/run-exp-e.sh`、`examples/external-c-cmp/test_dual_arch.sh`）**：覆盖 x86_64 8 模式冒烟、RV64 1/4 核 PCIe AHCI/e1000/ramfb 冒烟、空载 KVM 实验（Exp A/B/C/D/E2/E3/E4）、仓外 C 工具验证、5 组消融、65 场景掉电恢复、`e2fsck -fn == 0` 与五项零泄漏校验。
4. **教学实验与文档门禁（`make grade`、`make check-solutions`、`build-docs-pdf.sh`）**：验证 5 套实验达成 500/500 PASS 且挖空补丁 5/5 FAIL；验证全仓 Markdown 零死链、离线 PDF 零本地文件 URI、零 Poppler 告警、零 Type 3 字体对象且 100% 嵌入纯开源字体。
