# AI 辅助开发合规披露台账

本台账依据 **2026 全国大学生计算机系统能力大赛 · 操作系统设计赛** 章程第八条建立，面向 **VexelOS v0.7.0**（队伍 ID：`T2026102699913644`，赛道：`26OS_HDK`），如实披露研发过程中生成式 AI 工具的协作边界、团队人工主导的核心架构与否决决策、跨模型独立只读对抗审查机制以及自动化门禁验证记录。

## 一、协作角色与提交规范

1. **工具与分工披露**：
   - `Antigravity Agent (Gemini)`：在团队既定架构约束下辅助原型编码、测试脚本编写与文档编排。
   - `Carbon`、`Astra`：承担独立只读跨模型代码审查，针对多核并发竞态、锁序死锁与能力沙箱边界开展对抗审计。
2. **人工主导责任边界**：系统命题确立、模块分层边界、14 级无环锁序、38 项最小正交系统调用集、安全威胁模型以及全部代码合入与最终发布决策，均由参赛团队成员人工主导并承担全部责任。
3. **Git 提交溯源规范**：项目配置标准提交模板 [`.gitmessage`](../.gitmessage)，所有特性开发、审查修复与文档更新均在提交末尾携带三行合规 Trailer：

```text
AI-Assisted: yes
AI-Tool: Antigravity Agent (Gemini)
AI-Scope: <子系统实现 / 独立代码审查 / 文档修缮与门禁核验>
```

> **历史提交补充登记**：早期提交 `43e160d`、`a60935c`、`c710406` 未附带 Trailer，另有 `0f92dae`、`80e4bc2`、`d62fbc1`、`cba1536`、`b2b3311` 五笔提交使用 `Co-authored-by: Antigravity Agent (Gemini)` 标记。为保持原始提交历史完整未做改写，特此统一登记：上述提交均由 `Antigravity Agent (Gemini)` 辅助实现并经团队人工复核与全套门禁验证。

## 二、人工架构主导与否决纠偏 AI 方案决策表

在研发过程中，团队对 AI 生成的若干初期建议执行了明确否决与架构重构，以确保系统原创性、确定性与多核并发安全：

| 决策议题 | AI 初期建议或常见套路 | 团队人工否决与最终定型方案 | 工程与安全收益 |
| :--- | :--- | :--- | :--- |
| 文件系统与沙箱集成 | 引入第三方算法库或通过用户态 FUSE/容器胶水拼接工作区 | 拒绝任何第三方算法 Crate（仅保留 `limine 0.5.0`），原生下沉 4 层内核 LayerFS 与 38 项精简正交 ABI | 路径访问较跨任务 IPC 提速 3.03×，全仓 84,268 行自主可控 |
| 历史快照组织方式 | 按链式 Delta 叠加多达 64 层只读下层目录 | 否决深链爬升，改用纯整型 SHA-256 CAS + 不可变扁平 Manifest + 单层复合目录重定向 | 查找复杂度与提交深度解耦，32 层物理页压缩 21×，回滚快 2.7× |
| 多核紧配额退费机制 | 在 `#PF` 锁内直接退费或忽略跨核释放延迟窗口 | 否决反向加锁与假阳性妥协，建立两级延迟退费队列并形式化强制 $I_{\text{pending}}$ 零断档不变量 | 严守 14 级单向锁序，根治 4 核紧配额下幻象 ENOMEM |
| 硬件外设与平台兼容 | 依赖 QEMU 专属 VirtIO 块/网卡设备与单核假设 | 强制零 VirtIO 硬件栈，原生实现 PCI AHCI SATA DMA、Intel e1000、PAT WC 2D 脏矩形双缓冲与 4 核 SMP | 兼具 QEMU 自动化验证与 VMware / 标准 x86_64 PC 实机兼容 |
| 课程教学实验形态 | 维护独立的“作业阉割分支”或向主线硬编码教学宏开关 | 否决主干污染，设计外置可逆 `labs/lab{1..4}_*/exercise.patch` 与源码新鲜度防假绿判分器 | 主干代码零教学侵入，4 套实验 100 分制一键可复现 |

## 三、分子系统 AI 协作与验证总览

| 子系统范围 | 参与工具 | AI 辅助范围 | 第三方依赖核验 | 核心验证门禁 |
| :--- | :--- | :--- | :--- | :--- |
| 1. 引导、4 核 SMP 与零 VirtIO HAL（`arch/`、`drivers/`、`fb.rs`、`console.rs`） | 实现：`Antigravity Agent (Gemini)`；审查：`Astra`、`Carbon` | Limine 引导、Per-CPU、xAPIC/IOAPIC、IPI Shootdown、Ticket 自旋锁、AHCI DMA、e1000、PAT WC 脏矩形双缓冲与 i8042 加固 | 仅 Limine v9.6.7（BSD-2-Clause）、Spleen 8×16（BSD-2-Clause）与 `limine 0.5.0` | BIOS/UEFI 双启、4 核 SMP、无串口降级、`verify-iso` 零 SIMD |
| 2. 内存管理、大页裂变与统一配额（`mm/`、`agent/quota.rs`） | 实现：`Antigravity Agent (Gemini)`；审查：`Astra`、`Carbon` | Buddy + SLUB、`PG_ZERO_ON_FREE`、4K/2M 分页、2M→4K 裂变、统一 `SandboxMemAccount`、两级延迟退费与文件 `mmap` | 100% 原创 `no_std` Rust，零第三方分配器 | `demo mmap`、消融组 3、全栈 `buddy_leaked=0 / slub_leaked=0` |
| 3. 多核调度与传递性同步（`sched/`、`sync/`） | 实现：`Antigravity Agent (Gemini)`；审查：`Astra`、`Carbon` | `TaskState::Switching` 两阶段交接、EEVDF/MLFQ/RR 热切、`AgentRole` QoS、`RtMutex` 传递性 PIP 与 Dekker 输入等待 | 100% 原创实现，算法依据公开论文与经典教材 | 20-tick 火星探路者（22t→2t）、4 核消融组 4（8,158× 中位降延） |
| 4. 持久化存储底座（`fs/{vfs,page_cache,ext4}/`） | 实现：`Antigravity Agent (Gemini)`；审查：`Astra`、`Carbon` | 1024 桶零堆 Page Cache（LRU/Clock）、ext4 Extent 树、`Ext4TxGuard`、JBD2 两趟恢复与 65 点掉电注入 | 100% 原创实现；测试侧使用 Linux `e2fsprogs` 客观互验 | 65 点 `bench-crash` 零损坏、宿主机 `e2fsck -fn == 0` |
| 5. 4 层 LayerFS 与四大 Agent 契约（`fs/layerfs/`、`agent/`） | 实现：`Antigravity Agent (Gemini)`；审查：`Carbon`、`Astra` | 4 层 LayerFS（纯整型 SHA-256 CAS、五级路径策略、扁平 Manifest、53-bit 句柄、三路合并）、`BranchContext`、`AgentDomain` 孤儿收割与 72B 回执 | 理念受 `stencil-hq/ovnfs`（MIT）与 `Ephemeral-AI-Lab/layerfs` 启发，100% 原创实现零代码复制 | `demo contracts`、`demo agent`、消融组 1/2/5、零泄漏 |
| 6. Ring 3 ABI、能力沙箱与裸机网络（`user/`、`net/`、`user/src/`） | 实现：`Antigravity Agent (Gemini)`；审查：`Carbon`、`Astra` | 38 项系统调用、静态 W^X ELF64 加载器、Capsicum、Cap-FD IPC/epoll、纯整数 ChaCha20、L2–L4 TCP/IP 与 8 个用户态 ELF | 100% 原创实现，遵循公开 RFC 与 FIPS 标准 | `demo swarm`、`demo net`、8 模式冒烟、8/8 ELF 页级 W^X |
| 7. 白盒 HUD、四实验与离线文档（`hud/`、`labs/`、`scripts/`、`docs/`） | 实现：`Antigravity Agent (Gemini)`；人工终审定稿 | `IF=1` 四面板 HUD、四实验补丁与 `grade-labs.py`、基准与截图脚本、全套文档、白底学术 SVG 与纯开源字体 PDF 流水线 | PDF 仅嵌入开源白名单字体，无专有字体依赖 | 4 张实机 HUD 逐张核验、四实验 100/100、PDF 逐页视觉质检 |

## 四、跨模型独立审查与四重自动化门禁闭环

为防止生成式 AI 引入隐蔽并发竞态、锁序环路或资源泄漏，每一轮改动均须通过“跨模型只读对抗审查 + 四重 fail-closed 自动化门禁 + 人工复核”闭环：

1. **跨模型只读对抗审查**：在存储崩溃恢复、内存配额与文件 `mmap`、4 核 SMP 调度同步、LayerFS 并发合并与网络能力隔离五大边界上，由 `Carbon` 与 `Astra` 执行只读审查，共闭环包括两级延迟退费 $I_{\text{pending}}$、AP 启动无空窗 TLB 握手、同 Inode 跨 VMA `W^X` 反别名、JBD2 撤销支配与 `reaping_pids` 防逃逸在内的多项高危并发问题，并全部固化为内核自检回归用例。
2. **静态与二进制洁净门禁（`make verify-iso`）**：强制校验双模 El Torito 引导项、ISO `/notices/` 与仓库许可文本一致、生产与冒烟内核及 8/8 用户 ELF 满足零 XMM/AVX、零 x87、零硬件 `crc32`、生产核零调试退出指令与 4 KiB 页级 `W^X`。
3. **动态全栈与定量门禁（`make test-smoke`、`make bench`）**：覆盖 8 模式自动化冒烟、4 核 KVM 序列化 `RDTSC` 消融、65 点掉电恢复、`e2fsck -fn == 0` 与五项零泄漏校验。
4. **教学实验与文档门禁（`make grade`、`build-docs-pdf.sh`）**：验证 4 份实验补丁干净应用并达成 100/100 判分；验证离线 PDF 零本地文件协议 URI、零 Poppler 告警且 100% 嵌入开源字体。
