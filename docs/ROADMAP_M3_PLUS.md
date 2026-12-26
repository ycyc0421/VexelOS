# VexelOS M3 及后续阶段架构演进路线图

> **主干基线** `main@50c16a4`（M1） · **开发分支** `ycyc/m2-linux-abi-pilot@a1fdd20`（M2，PR #4）
> **跨仓契约** ContestReplay RFC #13 与 Phase 2（`docs/vexelos-executor.md`）。已核对会话内存配额、输入文件上限（16 个）、相对路径上限（90 个 UTF-8 字节）及 COM2 收发序号连续性 · **文档许可** [CC BY-SA 4.0](./LICENSE-DOCS.md)

M3 的验收从一份源码开始。执行域要能自己运行编译器、汇编器和链接器，再执行刚生成的程序。M4 把发起这些操作的 Harness 也放入域内。M5 在同一批题目上测量共用内核节约的资源，以及一次传输故障牵连的会话数。下文第一节记录已有实现，后续各节为设计与验收条件。阶段编号与源码中早期子系统的里程碑编号各自独立。

## 一、现状与容量边界

### 1.1 从静态程序到多线程进程

M1 的 x86_64 Linux ABI 在 `kernel/src/user/elf.rs` 接受静态 ELF 和无 `PT_INTERP` 的 static-PIE，后者允许带 `PT_DYNAMIC`。初始栈已有 `auxv`，其中 `AT_BASE` 为零。线程局部存储通过 `IA32_FS_BASE` 设置，见 `kernel/src/arch/x86_64/cpu.rs`。会话由 `kernel/src/agent/branch.rs` 的 `BranchContext` 将 `/workspace` 路由到自己的 Checkout，`/inputs` 指向冻结输入，`/tmp` 落在分支的 `.tmp`。

`/bin/vexel_brokerd.elf` 经 COM2 收发 VXCR v1，建立会话与工具两级内存账本，用 `fexecve` 启动程序，交付收窄权限的 FD 3 和独立输出管道。宿主从 196 字节快照中读取 72 字节回执，结合 CPU 统计和配额快照区分两级 OOM。实现见 `user/src/bin/vexel_brokerd.rs`。

ContestReplay Phase 1 真 QEMU 离线联调的项目报告结果为 **8/8**。对应 `test/vexelos-m1-e2e.test.js` 的顶层测试与七个子测试，覆盖双向分片和 v4 导出、原生 FD 契约、启动前取消、异常 IPC 与健康兄弟域、推理期间取消进程树、两级 OOM 后恢复、关机验盘。复核时须确认传入生产 ISO 且测试未跳过。Phase 2 的 `test/vexelos-executor-phase2.test.js` 用 UDS 模拟 Guest，验证队列和 Supervisor 行为，两套结果分开记录。

| M2 变更 | 已落地接口与范围 | 复核入口（相对 M2 工作树） |
| :--- | :--- | :--- |
| M2-A · `426e07f` | Linux 任务切换时按任务保存、恢复 x87/SSE 状态（`FXSAVE64` / `FXRSTOR64`），区分 fork 继承和新映像初始化 | `kernel/src/sched/smp.rs`、`kernel/src/sched/lifecycle.rs` |
| M2-A · 管道与进程 | `pipe2`、`dup` / `dup2` / `dup3`、`fork`、`vfork`、`execve`、`wait4`。vfork 用 CoW，父进程等子进程成功换映像或退出 | `kernel/src/user/syscall/linux.rs`、`kernel/src/user/syscall/proc_ipc.rs` |
| M2-B · `d3d8402` | `rt_sigaction`、`rt_sigprocmask`、`rt_sigreturn`、进程组与域内信号投递。覆盖整数除零 `SIGFPE`、`SIGCHLD`、管道读和等待的 `EINTR` 与可重启路径 `SA_RESTART` | `kernel/src/user/linux/signal.rs`、`tests/m2-linux.c` |
| M2-B · 线程 | `clone` 线程共享地址空间，独立 TLS、内核栈和浮点状态。进程内 `futex` 等待与唤醒，退出清理 `clear_child_tid` | `kernel/src/user/linux.rs`、`kernel/src/user/mod.rs` |

`a1fdd20` 修正了线程派生失败时的回滚锁序，先释放地址空间锁再回收内核栈。`rt_sigreturn` 恢复上下文后立即投递新解封的待处理信号。`tkill` 和 `tgkill` 对非正 TID 返回 `EINVAL`，`tgkill` 对非正 TGID 同样返回 `EINVAL`。

M2 的四核实测入口为 `make test-m2-linux`。`kernel/src/verify/selftest/linux_abi.rs` 用原版静态 BusyBox `ash` 将管道输出重定向到 `/workspace/m2.out`，读回后再取子 shell 退出码，逐行断言 `m2-data`、`status=37`。复跑时应保留含 CPU 数的 M2 PASS 行。主干的协议回归入口为 `make test-m1-broker`。

### 1.2 先碰到哪一道上限

下表路径相对 `kernel/src/`。页容量按 4 KiB 换算。默认缓存容量、单次操作限额和全局共享池分别计量。

| 位置 | M1 与 M2 的取值 | 达到边界时要检查的对象 |
| :--- | :--- | :--- |
| `mm/address_space.rs` | `MAX_USER_VMAS = 128`、`MAX_USER_RESIDENT_PAGES = 4096`（16 MiB）、`MAX_FILE_MMAP_BYTES = 2 MiB` | 每地址空间的映射数、常驻页与单次文件映射长度。提高会话额度仍会碰到进程限额 |
| `user/cap.rs` | `MAX_FDS = 64` | 每进程能力表，含管道两端和待提交槽位 |
| `fs/page_cache.rs` | `DEFAULT_CACHE_CAPACITY = 512`（2 MiB）、`MAX_MMAP_PINNED_ENTRIES = 256` | 默认页缓存与 mmap 固定的不同条目数 |
| `fs/workspace/policy.rs` | `MEM_TIER_MAX_PAGES = 2048`（8 MiB）、`MAX_APPLY_SNAPSHOT_BYTES = 4 MiB` | `fs/workspace/cas.rs` 与 `fs/workspace/fence.rs` 校验全局内存层页数，`fs/workspace/merge.rs` 校验 apply 快照预算 |
| `fs/workspace/mod.rs` | `MAX_BASE_CAPTURE_ENTRIES = 512` | 基线 Source 条目数，超限须显式失败 |
| `user/epoll.rs` | `MAX_EPOLL_TARGETS = 32`、`EPOLL_WAITER_SLOTS = 8` | 每实例目标数，另有全局 `EPOLL_WAITERS`，按 TID 取模共用等待槽 |
| `drivers/com2.rs` | `COM2_RING_CAP = 128 KiB` | 16550A PIO 中断收发，RX、TX 各一环，接收溢出锁存后读返回 `-EIO` |

ContestReplay 的 `session_memory` 默认 `128m`，范围为 64 KiB 至 128 MiB，按 4096 字节整页对齐。若请求超过 `HELLO_ACK` 声明的 `max_session_quota_pages`，宿主在分配域前拒绝任务。

`problems.pdf` 与 `attachments/` 下的文件合计最多 16 个。相对路径含目录前缀，最多 90 个 UTF-8 字节。M1 单文件上传受 `user/src/bin/vexel_brokerd.rs` 的 `VXCR_MAX_REASM_BYTES = 524_292` 约束。**文件正文最多为 524,292 B 减去 38 B 头，再减相对路径的 UTF-8 字节数**。多帧 ACK 已经存在，收齐后仍须在一条消息中容纳整份文件。另有 `MAX_SESSIONS = 4`，单 VM 八域实验须先扩容 broker。

还有几处会在容量用尽前中断执行。

- `user/elf.rs` 遇到 `PT_INTERP` 返回 `ElfError::DynamicNotSupported`。`mm/elf_cache.rs` 只共享不可变 InitRD 内对齐、完整的 R 或 RX 页。
- M2 的 `user/syscall/linux.rs` 在 Linux worker 计数非零时让 `execve`（x86_64 号 59）返回 `EBUSY`。`mremap`（号 25）固定返回 `-ENOMEM`，让 musl 尝试复制回退。
- `fs/vfs.rs` 的 `resolve_from` 和 `agent/branch.rs` 的 `route_posix_path` 已处理挂载与路径边界。`readlinkat` 对 `/proc/self/exe` 有特判。通用符号链接展开及展开后的逐跳重验仍缺失。
- Linux 私有文件映射只在部分 `/mnt/ext4` 请求上走按需缺页路径，通用回退要复制快照，`/wt` 文件的可执行映射受限。另见 `user/syscall/mm.rs` 和 `fs/ext4/mod.rs` 对挂载点、映射长度的检查。

## 二、M3 · 在执行域内编译和运行

### 2.1 M3-A · 将控制权交给动态解释器

先锁定一套 Alpine x86_64 工具链及其依赖摘要。musl 的动态链接器和 libc 可由同一份 `libc.so` 提供，首个样例只需跟踪主程序和 `/lib/ld-musl-x86_64.so.1` 两个映像。用 `readelf -l -d` 核查整个依赖闭包，并用启动跟踪选取对 `rseq` 注册成功和 `DT_RELR` 均无强依赖的基线。后者是用户态重定位格式，须按实际构建检查。参见 [musl FAQ](https://wiki.musl-libc.org/faq.html)。

1. 在候选地址空间验证主程序段界限、对齐和权限。只接受一个有界、以 NUL 结尾的解释器路径。先用固定只读样例验证装载，接入工具链盘时通过 M3-B 解析并固定文件身份。拒绝递归解释器、段溢出及映像重叠。
2. 为 `ET_DYN` 解释器单独选择装载偏移。初始 PC 指向解释器入口。`AT_BASE` 为解释器偏移，`AT_PHDR` 为主程序映射中的程序头地址，`AT_PHENT`、`AT_PHNUM` 取主程序表项大小和数量，`AT_ENTRY` 指向主程序重定位后的入口，`AT_EXECFN` 指向栈中会话可见的执行名。检查 argv、envp、随机字节、终止项与栈对齐，覆盖 FD 启动和静态回归。
3. 由解释器加载依赖、重定位和初始化 TLS。内核在装载、固定映射替换、`mprotect` 和同一文件别名之间统一执行 `W^X`。可写重定位页私有化，RELRO 收权后再检查写故障。保留 `mm::elf_cache` 的只读约束，失败释放候选映像，原程序仍能继续。

glibc 跟随同一套探针。先配对验证其解释器与 libc，再测版本化符号、TLS、线程和 `rseq` 失败回退，随后加入带 `DT_RELR` 的 DSO、`dlopen` 和名称服务配置。每次仅改变一项，记录首次失败的调用、参数、errno 和映像摘要。

### 2.2 M3-B · 链接展开后的权限

**每次展开符号链接后，下一次目录查找前，必须在原调用者的 BranchContext 中重新验证路径、挂载和操作权限。** 一次合法前缀检查只授权当前这一步。

- 从会话根、当前目录或已验证的 dirfd 逐组件走查。相对目标以链接所在目录为基点，绝对目标回到会话根。将剩余分量接到目标后继续走查，保留 `..` 到边界检查完成。拟设 `MAX_SYMLINK_DEPTH = 40`，整次解析累计，超限返回 `ELOOP`。参见 [path_resolution(7)](https://man7.org/linux/man-pages/man7/path_resolution.7.html)。
- `symlinkat` 校验创建位置。`O_NOFOLLOW` 按 open 语义拒绝跟随末项，`AT_SYMLINK_NOFOLLOW` 让相应查询读取链接本身。中间分量一律重验。`linkat` 分别验证源对象和目标父目录，拒绝跨域、跨挂载或跨工作区路径类别建立硬链接。
- 固定父目录和对象引用，校验目录版本后提交，遇并发 rename 则重走或失败。打开、创建、删除、换名、执行、解释器查找与产物导出共用此路径。Capsicum 模式继续先检查能力，dirfd 无权扩大根范围。
- 构造 `/workspace` 内多跳链接，分别指向 `/mnt/ext4`、`/wt/<other>`、只读输入与合法域内文件。并发交换链接时核对目标摘要、`sec_denies` 和审计记录，检查被拒绝的写入连空文件也未留下。

### 2.3 M3-C · 双盘、缺页和临时产物

复用 `kernel/src/drivers/ahci.rs` 的多口 SATA 支持（`MAX_AHCI_PORTS = 4`）。保留工作盘，第二块 ext4 工具链盘按镜像身份绑定到拟设的 `/mnt/toolchain`，向会话只读投影 `/usr`、`/lib`，规定现有 `/usr/bin` 与投影的查找顺序。宿主块设备和 Guest 文件系统均限只读，拒挂需要日志回放的脏盘。工具链、依赖清单与许可随盘独立交付，MIT 生产 ISO 与 InitRD 继续独立构建和验收。

| 资源 | 改动顺序 | 白盒检查 |
| :--- | :--- | :--- |
| VMA、FD、常驻页 | 先记录编译各子进程峰值，再按域预算分段扩表。保留 FD 预占与失败撤销，将虚拟长度、缺页实收、CoW 和页表开销分账 | 跨过旧上限后逐项触发新限额，检查子进程退出、取消、关域三处退费 |
| Lazy file mmap | 将挂载点字符串特判改为经授权的文件对象和设备身份。同步更新 syscall、ext4 和地址空间长度检查，按页读入，缺页放锁读盘后重验 VMA 与文件版本 | 稀疏访问大文件只增加触及页，验证末页补零、越界故障、并发卸载与固定地址替换 |
| PageCache | 以 Buddy 保留水位、活跃工作集和域占用调整容量，分别限制可淘汰页与固定页。缓存键区分设备和映像代次 | 两盘同 inode 号读回各自内容，压力下检查命中率、回收量与兄弟域延迟 |
| 工作区 | 持久源码走 CAS 和基线捕获，按预算分批暂存、整体提交。将 `/tmp`、构建目录的 `.o` 与可执行产物放在域私有临时层，单独限额，关闭时回收 | 对比编译前后 Source 差异，注入空间不足验证 apply 原子性。执行前冻结产物版本，拒绝可写别名，显式导出才保留 |

### 2.4 M3-D · 运行库所见的进程与文件

- `mremap` 先支持原地缩放和允许移动时的搬迁。预留目标区和账本后迁移，刷新跨核 TLB，失败核对旧地址、内容和配额。对不支持的标志给出可区分的错误。
- `statx`、`fstatfs` 只报告可见属性和域可用容量。`flock` 与 `fcntl(F_GETLK/F_SETLK)` 分测复制 FD、fork、关闭和锁冲突。`copy_file_range`、`sendfile` 校验两端权利、偏移、短传输及写入配额。
- 扩展 `kernel/src/fs/procfs.rs`，按调用者生成 `/proc/self/{exe,fd,maps,status,cmdline}` 和 `/proc/cpuinfo`。只显示本进程对象、虚拟路径与获准 CPU。目录枚举、猜测 PID、沿 fd 重开及继承目录句柄都须阻断兄弟域信息和权限泄漏。
- 多线程 `execve` 先准备新映像，再串行化提交，封住新 clone，唤醒并终止兄弟线程，等待各核离开旧地址空间，处理 `clear_child_tid`、CLOEXEC、信号和 TLS。提交前失败保留旧线程组，越过不可逆点后失败则终止整组。覆盖非主线程发起和并发取消。
- 以调用跟踪确定 `sigaltstack`、`getrusage`、`sched_getaffinity`、`prctl` 的首批操作。分别检查备用栈信号返回、进程与子进程用量、获准 CPU 掩码、进程属性读写及未知选项错误。

### 2.5 M3-E · RV64 跟随与共同门禁

RV64 先并行核对 Linux 调用号、参数寄存器、结构体布局、TLS、信号帧与返回路径，再接入共用的 VFS、映射和账本。按目标 ELF 浮点 ABI 核对硬件扩展、上下文保存及跨核迁移，单测弱内存序下的 futex 唤醒与 TLB 失效。分别记录两种架构的执行结果。

固定 musl libc-test 子集与精选 LTP 用例清单，覆盖加载、路径、映射、进程、信号和线程，列出跳过理由。每种架构均须在域内用原版 GCC、G++ 完成预处理、编译、汇编、链接和运行，用 CPython 3.x 导入扩展并执行脚本。整数、浮点、线程同步与文件 I/O 各有确定输入、期望输出和退出状态。保留执行树、映像摘要、峰值及回收快照，宿主只供给输入、收集与核对结果，零宿主代算。

## 三、M4 · 原版 Harness 与 VXCR v2

### 3.1 M4-A · Tokio 和 Node.js 的事件循环

将 `kernel/src/user/epoll.rs` 的等待队列移入每个 EventPoll。目标状态改变只通知订阅实例，登记等待后重查就绪条件，关闭时解除订阅并唤醒等待者。按打开文件对象和注册代次识别事件，测试 FD 号复用、dup 后关闭、边沿触发、单次触发及超时与信号同时到达。注册表按域计费，避免随扩容增大内核栈上的就绪数组。

保留原生接口，新增 Linux `epoll_create1`、`epoll_ctl`、`epoll_wait`、`epoll_pwait`，核对事件布局及等待期间原子替换信号掩码。用 `eventfd2` 唤醒、`timerfd_create` / `timerfd_settime` / `timerfd_gettime` 到期计数、`socketpair(AF_UNIX)` 双向半关闭驱动 Rust Tokio 和 Node.js 探针。Unix Domain Socket 名称按域隔离，跨域连接和越权传 FD 均拒绝。先测非交互 CLI，若跟踪确认必须有终端，再实现域内 `/dev/ptmx`、从端、窗口大小与前台进程组，关域撤销两端。

### 3.2 M4-B · 无密钥的本地代理

Phase 2 要求 Guest 程序先在 Broker FD v1 发 `session.init`，宿主模型适配器要求上游支持 `/chat/completions`。原版 Codex CLI 的验收要锁定版本和 provider，逐项核对 Responses 请求、流式事件、工具调用、取消及用量字段。宿主需增设匹配的适配器，无法表达的请求在启动前拒绝。配置依据见 [Codex 配置参考](https://developers.openai.com/codex/config-reference/)。

1. `vexel_brokerd` 启动会话代理，代理持有 `CR_BROKER_FD=3` 并完成初始化。Harness 只继承所需 stdio 与域内端点。给支持该变量的程序设置 `OPENAI_BASE_URL=http://127.0.0.1:<port>/v1`，其余通过原版 provider 配置指向同一地址。用无密钥配置完成冷启动。
2. 内核只把预授权的本域回环地址和端口接到代理的本地字节流。按域和端点能力匹配，禁止任意 bind、外连、转发、重定向及跨域复用。Capsicum 权限单调收窄，域内继续禁用 raw TCP。代理限制方法、路径、消息大小与在途请求，拒绝客户端指定上游。
3. 宿主用会话和请求标识核算预算、去重、注入认证、访问模型与 OJ。API 凭据只存在于宿主，过滤上游响应头、错误体和日志，检查 Guest 内存、环境、文件与协议抓包。以宿主单调时钟裁决期限和计费，断流后按已确认用量对账。
4. 用未改源码的 Codex CLI 跑通读题、修改源码、调用编译器、读回诊断、修正并交卷。对照 FD 记录、域内子进程树和宿主账单，核实重复请求只结算一次，拒绝未授权端点后兄弟域仍可完成。

### 3.3 M4-C · 把分配和回收变成可对账的操作

Phase 2 由外部提供 VM，宿主通过本地 UDS 核对 ABI、boot ID 与能力。队列持有工作区 flock，分配前原子写入 `<run_id>/execution-lease.json`，收到域 ID 后更新租约再上传。共享模式在同一队列内按端点共用连接，FD 3、输出、回执按域分派。COM2 收发序号贯穿 broker 生命周期。同一进程对相同端点和锁定配置复用连接，断开后须重启 broker 才能从序号 1 重新握手。下表为 v2 提案，字段布局和消息号留待两仓共同锁定。

| Phase 2 边界 | v2 改动 | 故障注入与判据 |
| :--- | :--- | :--- |
| 计划记录镜像摘要，M1 HELLO 缺少测量证明 | `HELLO v2` 绑定宿主挑战、boot ID、ABI、能力、内核与 rootfs 的 SHA-256 测量值，另核工具链盘摘要。由可信启动方对实际加载对象出具可验证证据，宿主与计划比对 | 替换任一镜像、重放旧握手或只有 Guest 自报摘要时拒绝要求证明的任务 |
| 分配应答或本地租约丢失时只能按已知域查询 | 宿主先持久化分配请求标识，Guest 原子登记归属、请求标识和域。`SESSION_LIST` 仅向授权管理端枚举同一 boot 全域，含准备中、运行中、待回收项。按一致快照分页，代次改变则重扫 | 删除租约并丢弃分配应答，按队列归属和请求标识找回孤儿。重复分配返回原结果，回收后复查清单和剩余页。归属不明、换 boot 或枚举不完整时停派 |
| 整文件重组限制上传和产物导出 | `INPUT_UPLOAD` / `ARTIFACT_PULL` 以域、传输标识、冻结文件版本、偏移、总长和摘要分片。窗口限流，按已确认偏移续传，临时写入校验后原子发布 | 双向传输超过 524,292 B 的文件。重复片幂等，冲突片、缺口、摘要错误拒绝发布，取消退还临时空间 |
| M1 已传 `cpu_weight`，broker 忽略设置返回值。进程与工作区限制依赖外部落实 | `SESSION_ALLOC` 将 `cpu_weight`、`max_procs`、`workspace_max_bytes` 与两级页额一起准入并回读实际值。进程、线程成员和临时写入分别记账，vCPU 仍由 VM 提供方配置 | 拒绝部分生效，失败撤销整个分配。对照调度统计、并发创建峰值和实际写入量，确认超限归因 |

仅在计划允许且能力匹配时使用 v1。v2 回收要持久化终态，重试返回同一结果。`DESTROY_CONFIRMED` 证明域回收及剩余页数，整机销毁另由 VM 提供方确认。共享连接断开时冻结该端点所有在途任务，逐域对账后恢复派发。

### 3.4 M4-D · 四至八路流式传输

先将 broker 固定会话槽、每槽缓冲、FD 和 epoll 目标改为按协商容量准入。保留 COM2 作为通用兜底，用同一份 VXCR 事件流比较 PCIe VirtIO-serial 与 IVSHMEM 共享环。前者先验证驱动与部署成本，后者需明确描述符所有权、内存屏障、长度检查和复位代次。共享环只映射给受信传输端，消费前复制并验证控制字段。

每域独立窗口，轮转发送，给取消和回收预留控制带宽。对 4、8 个 Agent 同时注入慢读、大附件和短控制消息，记录有效吞吐、首事件与取消 P95、CPU 时间、缓冲峰值和受影响域数。只在新握手或确认续传位置后切换通道，禁止重放已结算请求。

## 四、M5 · ContestReplay 生产接入与受控对照

### 4.1 M5-A · 两种部署方式，四组实验

Phase 2 默认 `vm_1to1` 并发为 1，`shared_vm_multi_domain` 是实验参数。生产准入按拓扑分别验收。每组均跑 1、2、4、8 并发，锁定宿主 CPU 集合、总内存、存储介质、工具链与 Harness 版本、输入摘要及每任务预算。记录各 VM 的固定开销，资源不足的组合报告准入失败。

| 组别 | 并发 N 的布置 | 配对比较 |
| :--- | :--- | :--- |
| A · Linux Docker 多容器 | 同一宿主 N 个容器 | 容器基线 |
| B · Linux VM + Docker | 同一 KVM Guest 内 N 个相同容器 | B 与 A 的差值估计引入 VM 的成本，单列 Guest 内核和虚拟 I/O 差异 |
| C · VexelOS `vm_1to1` | N 台独占 VM，各自一个端点、一个域 | 测量独占启动、内存重复占用和故障范围 |
| D · VexelOS `shared_vm_multi_domain` | 一台 VM、一个端点、N 个域 | D 与 C 比较共享收益和故障扩散，D 与 B 比较同拓扑下两套执行环境 |

固定合成 OI/ICPC 题面、附件、判题数据和模型离线回放序列，按请求摘要匹配响应与到达间隔。分歧时保留首个不匹配请求。冷启动、热缓存分组，轮换运行次序，逐次保存原始样本、失败和环境指纹，沿用 v4 分榜规则。

- **结果**核对编译退出码、答案、判题结果、得分、工具调用序列与计费用量。
- **时延**从宿主记录排队、建域、首事件、编译、执行、交卷和回收，报告中位数、P95 与单位时间完赛数。
- **资源**记录宿主总 CPU 时间、峰值内存及每增一域的增量、磁盘与通道字节、Guest 缺页、缓存命中与配额峰值。共享帧按物理占用去重。
- **隔离与恢复**记录拒绝次数、兄弟任务时延变化、故障影响域数、恢复时长、残留页及重复结算数。

宿主单调时钟决定计时、预算和判分。`guest_elapsed_tsc_cycles` 保留原始 wall TSC。诊断时在阶段边界配对采样宿主时间、各 vCPU 运行区间、KVM steal 和 Guest TSC，校准频率与偏移。按 vCPU 以稳定的偶数版本读取 steal 增量，结合宿主调度轨迹定位失调度区间。将明确的 VM 暂停与失调度区间取并集，只扣除与对应 vCPU 采样窗口重叠的部分，TSC 已停止的区间避免重复扣除。多核墙钟仅扣全机共同暂停，单列原值和校正值。缺少轨迹、计数器跳变或无法对时时标记不可校正。参见 [KVM-specific MSRs](https://docs.kernel.org/virt/kvm/x86/msr.html)。

### 4.2 M5-B · 安全与混沌验收

| 注入点 | 预期结果 | 核验记录 |
| :--- | :--- | :--- |
| Fork 炸弹与并发 clone | 在准入处拒绝超额创建，已启动的兄弟任务继续前进 | 进程数、线程成员、调度份额与回收差额 |
| 工具 OOM / 会话 OOM | 分别先耗尽工具额度、先耗尽父账本剩余额度，核对命中层级和终止范围 | 两级快照、`oom_scope`、退出原因及下一次健康执行 |
| 链接逃逸与跨域 kill | 交换路径、猜测 PID、向进程组发信号均不能改动兄弟域 | 哨兵文件摘要、目标存活、拒绝记录 |
| Supervisor 被 `SIGKILL` | 在分配应答前、上传中、交卷后、回收确认前分别杀死并重启。重新取得锁，恢复租约并与全域清单对账 | 每次分配只有一个终态，交卷与计费可去重，核对 interrupted / cancelled 分类 |
| VM 硬死或共享端点永久失联 | 停派并隔离端点，无法确认执行结果时按拟议的 fail-closed `void` 处理。保留已获权威确认的交卷记录 | 列出同连接受影响任务，取得提供方旧实例处置证据后再启用新 boot，禁止伪造回收确认 |

## 五、M6+ · 面向 Agent 执行内核的研究问题

| 方向 | 最小实验与收益判据 | 代价与停止条件 |
| :--- | :--- | :--- |
| 预热域快照与 2M CoW 模板克隆 | 分别预热 Python、GCC、Harness，在无会话输入的静止点捕获。不可变代码走扩展后的 `elf_cache`，对齐数据用 2 MiB 共享模板，首次写入按小页私有化。以宿主从发出批量分配到最后一个域可接收任务的 P95 < 10 ms 为研究目标 | 重建随机状态、TLS、时钟、FD 与配额。测首写放大、页表和 TLB 成本，出现状态残留即放弃该快照 |
| 跨会话 Kernel CAS Store | 只纳入获准发布的只读工具和依赖，按内容摘要、页偏移、权限和版本复用页帧。比较冷读、普通缓存与零拷贝映射下的唯一物理页及增量内存 | 核算摘要、固定页和失效成本。禁止私有源码跨租户去重，验证撤销后旧引用可回收 |
| 确定性虚拟时钟与全链路回放 | 从 VXCR 顺序、单调虚拟时间、随机输入和定时器开始，逐步记录信号、唤醒和调度次序。按首个事件分歧定位偶发缺陷 | 外部日志无法覆盖共享内存竞争时缩至单核复现，量化日志量与运行扰动。宿主计费时钟保持独立 |
| 硬件隔离与系统调用加速 | 分别测 Intel MPK/PKU 域内数据分区、带版本校验的 vDSO 时钟页、`seccomp-bpf` 调用过滤。比较切换开销、读时延、过滤成本及误拒率 | 验证用户可写 PKRU、迁核和信号恢复的影响。时钟读失败回退 syscall，过滤器只缩小调用集，Capsicum 继续裁决对象权利 |

## 六、依赖、交付与风险

实线表示验收前置，虚线表示并行复用。M3-A 可用固定解释器样例先行，真实磁盘上的解释器必须经过 M3-B。RV64 独立出具对等结果。

```mermaid
flowchart TD
    M2[M2 进程与线程] --> A[M3-A 动态加载]
    M2 --> B[M3-B 路径重验]
    B --> C[M3-C 双盘与容量]
    M2 --> D[M3-D 运行库接口]
    B --> D
    A --> T[M3 域内工具链]
    C --> T
    D --> T
    M2 --> E[M3-E RV64]
    T -.-> E
    T --> R[M4-A 事件循环]
    M2 --> V[M4-C VXCR v2]
    C --> V
    R --> H[M4-B 原版 Harness]
    V --> H
    V --> X[M4-D 并发传输]
    R --> X
    H --> P[M5-A 四组对照]
    X --> P
    P --> F[M5-B 故障验收]
    F --> L[M6+ 分项研究]
```

### 6.1 里程碑验收表

| 里程碑 | 前置 | 完成条件（DoD） | 硬红线 |
| :--- | :--- | :--- | :--- |
| M3-A | M2 | 栈探针逐项核对 auxv，动态样例和静态回归通过 | 拒绝 W+X、递归解释器和地址重叠 |
| M3-B | M2 | 合法链接、循环、并发换名及逃逸负例均符合预期 | 每跳重验，禁止跨域别名 |
| M3-C | M3-B | 双盘只读验证，跨旧限额负载完成，取消后账本复原 | 工具链独立交付，禁止静默截断 |
| M3-D | M2、M3-B | 映射迁移、锁、复制、线程换映像及 proc 探针通过 | 旧线程不得访问新映像，兄弟域信息不可见 |
| M3 工具链 | M3-A、C、D | x86_64 三套工具实跑及 libc-test、LTP 选集通过 | 零宿主代算 |
| M3-E | M2，复用 M3 用例 | RV64 同输入、同判据，另附架构差异记录 | 禁止以交叉构建代替实跑 |
| M4-A | M3 工具链 | 超过八个等待者并发，Tokio、Node.js 无丢唤醒 | 禁止跨域 IPC |
| M4-B | M4-A、C | 原版 CLI 完成离线交卷，调用与账单逐笔匹配 | 密钥不得进入 Guest，禁止域内 raw TCP |
| M4-C | M2、M3-C | 双端协议负例、失租约对账、大文件续传、配额回读通过 | 证明或归属不明即停派 |
| M4-D | M4-A、C | 四域和八域压力下完成限流、取消、复位与通道回退 | 禁止串域、丢片和重复结算 |
| M5-A | M4-B、D | 四组各并发档原始样本、配对差值和环境指纹齐全 | 宿主裁决时间，分榜可追溯 |
| M5-B | M5-A | 双拓扑逐项注入故障并核销资源与账单 | 未确认结果不得计分 |
| M6+ | M5-B | 四项各自提交对照、开销、失败样本及取舍 | 性能目标须有实测，禁止弱化权限边界 |

### 6.2 风险矩阵

| 风险 | 可观测信号 | 阻断范围与处置 |
| :--- | :--- | :--- |
| DSO 与运行库版本漂移 | 同一输入首次失败位置随镜像变化 | 暂停该镜像准入，按锁定摘要复现最小加载样例 |
| 扩容把压力转给全局缓存 | 单域未超额，兄弟域缺页延迟和固定页同步上升 | 限制新域准入，缩减固定页预算，复测冷缓存 |
| 路径或共享页身份混淆 | 越界访问成功、同 inode 异盘读回不符 | 阻断相关挂载和共享发布，检查对象代次与失效顺序 |
| 共享链路阻塞或重连失序 | 控制 ACK 延迟上升、终态缺口或重复账单 | 冻结端点，按 boot 和清单对账，必要时退回独占拓扑重新验收 |
| 虚拟化噪声掩盖差异 | steal、暂停或时钟漂移与长尾重合 | 保存原样本和异常原因，固定宿主资源重跑配对组 |
