# VexelOS 标准 PC 硬件（VMware）配置与验证指南

> **锁定生产镜像（内核与用户态锁定 `@ 3e2eccbd`，`x86_64`）**：`build/vexel-os.iso`（`17,041,408` 字节，SHA-256 `0870fbb502eb93ed83554cb800533e098639754ec0de3b25973e07f4f474f03d`）  
> **配套跨架构镜像（内核与用户态锁定 `@ 3e2eccbd`，`RISC-V 64`）**：`build/vexel-os-riscv64.iso`（`16,041,984` 字节，SHA-256 `359403c72b1fa85e835682a0ede2c4380c6b2d902cb7112ea2872860048cc787`，供宿主机 QEMU `virt` 跨架构演示对照）  
> **冒烟镜像**　`build/vexel-os-smoke.iso`（`17,883,136` 字节，SHA-256 `e06b989490b937b968cd27a15d7c1179279013cccdd0335b31adeb37f167a63e`）<br>
> **RISC-V 64 冒烟镜像**　`build/vexel-os-smoke-riscv64.iso`（`18,096,128` 字节，SHA-256 `0306c01bd39fa8d08a1361aa7e39e56bd62f774880819ab539e82b89485c6302`）<br>
> **验证范围。** 当前版本的 VMware 验收尚待执行。使用 VMware Workstation 或 Intel `x86_64` 宿主机上的 VMware Fusion 时，请按下文配置虚拟机并逐项核对验证清单。文末附演示流程与观察要点。  
> 已有自动化结果来自 QEMU。`x86_64` 已完成 8 种模式的冒烟测试，覆盖 BIOS/UEFI 引导、4 核 SMP、PCI AHCI SATA DMA、Intel e1000 硬件中断、无串口启动和 65 种掉电情形，测后 `e2fsck -fn` 退出码为 0。`RISC-V 64` 已完成两种配置的冒烟测试。  
> **开源协议**：[CC BY-SA 4.0](./LICENSE-DOCS.md)

---

## 一、推荐 VMware 虚拟机配置

VexelOS `x86_64` 生产镜像不依赖 VirtIO，不含调试退出指令，面向标准 PC 硬件规范与 VMware 平台（Apple Silicon 宿主无法直接硬件虚拟化 `x86_64` 客户机）。

| 配置项 | 推荐值 | 预期行为（QEMU 已验证，VMware 待确认） |
| :--- | :--- | :--- |
| 创建向导 | Custom（自定义）→ 稍后安装操作系统 | 避免 Easy Install 自动注入软盘脚本 |
| 客户机类型 | Other → Other 64-bit（或 Other Linux 6.x kernel 64-bit） | 启用 64 位长模式 |
| 固件类型 | **UEFI（主验，关闭 Secure Boot）** 与 **Legacy BIOS（双启验证）** | 单一混合 ISO 同时内置 BIOS 与 UEFI El Torito 引导项 |
| CPU 核心数 | **4 vCPU**（1 Socket × 4 Cores） | 验证 4 核 SMP、LAPIC Timer、跨核 IPI 与两层域调度 |
| 内存大小 | **512 MiB**（最低支持 256 MiB，可配至 1024 MiB） | 保障 4 核栈、双缓冲 GOP、512 页缓存与工作空间裕度 |
| 显示分辨率 | 1280×800（默认首选），兼容 1920×1080 与 640×480 | 自动适配 32/24/16-bit RGB，PAT WC + 2D 脏矩形双缓冲 |
| 光驱（CD/DVD） | 挂载 `build/vexel-os.iso` 并勾选开机连接 | 内置内核、含 9 个静态 `W^X` ELF 的 `initrd.tar`、`ext4.img` 与 `/notices/` |
| 磁盘控制器 | 默认不挂盘回退 RAMDisk；持久化验证挂 **SATA AHCI** 接入 `ext4.img` | 原生 PCI AHCI SATA DMA（MSI 优先，IOAPIC 自动回退） |
| 键盘与串口 | 标准 i8042 PS/2 键盘；默认不加串口 | 100 Hz 轮询 + IRQ12 辅口排空；无串口静默跳过，阻塞串口 8 次超时跳过 |
| 网卡 | NAT 模式，网卡型号 **`e1000`**（`.vmx` 中 `ethernet0.virtualDev = "e1000"`） | 支持 Intel 82545EM（`0x100F`）与 82540EM（`0x100E`），勿选 `vmxnet3` |

> **提示**：若 UEFI 启动时默认优先从空硬盘或网络启动，开机按 `Esc` 或 `F2` 进入 VMware Boot Manager 选择光驱引导。

---

## 二、8 项实机验证清单与预期结果

| 序号 | 验证项目 | 操作步骤 | 预期通过标准 |
| :---: | :--- | :--- | :--- |
| 1 | 双模引导、4 核 SMP 与双缓冲 | 分别以 UEFI（关 Secure Boot）与 Legacy BIOS 引导开机，执行 `sysinfo`、`smp` | Limine 进入 GOP 控制台，顶栏显示 `MEM:<used>/<total>M` 与 `2xBUF`；`sysinfo` 显示 CPU 型号与 WC 帧缓冲；`smp` 显示 `online=4/4` |
| 2 | PS/2 输入、存储与四个挂载点 | 在 `vexel>` 执行 `help`、`disk`、`mem`、`ls /`、`ls /mnt/ext4`、`cat /etc/motd`，测试方向键历史与鼠标晃动 | 按键正常响应，晃动鼠标不卡死输入；`disk` 列出 `/`、`/mnt/ext4`、`/proc`、`/wt`（挂 SATA 盘时显示 `Active /mnt/ext4 backend: ahci-dma`） |
| 3 | 用户态 `/bin/sh.elf`、工作空间与 `domrun` | 输入 `sh` 进入 `vexel-sh>`，执行下方第 3 项命令序列 | 重定向与管道正确；Shell 将 72 字节回执和 56 字节 CPU 统计合成一行 `[receipt]`，其中可见 `on_cpu_cyc=`、`ctx_sw=` 和 `weight=`；读取 `.env` 返回 `rc=-13` 与 `sec_denies=1`；`exit` 返回 `vexel>` |
| 4 | `F1`–`F4` 实时观测面板 | 依次按 `F1`、`F2`（空格切 2M 大页）、`F3`（`1/2/3` 切策略、`P` 运行 PIP）、`F4`（`C` 切 LRU/Clock） | 显示 `~5Hz \| 2xBUF (IF=1)`；`F1` 显示逻辑/物理分账与 `ELF-ROCache`；`F3` 显示 4 核负载、执行域份额与 `22t -> 2t` PIP；`F4` 能显示缓存占用量和审计环。记录现场读到的已用页数与容量，示例截图为 `9/512 pages`。 |
| 5 | 隔离原语与并发基准工具 | 按 `Esc` 返回后依次运行 `demo contracts`、`demo agent`、`demo mmap`、`demo swarm`、`audit`。再输入 `sh`，在 `vexel-sh>` 运行 `/bin/bench_concurrent.elf smoke`，用 `exit` 返回 | 输出 `CONTRACT_DEMO PASS`、`AGENT DEMO PASS`、`MMAP_DEMO PASS`、`SWARM_DEMO PASS` 与 `[BENCH_CONCURRENT] SMOKE PASS`；`audit` 记录拦截事件 |
| 6 | 域调度、微基准与 65 场景掉电 | 依次运行 `bench-exp-c`、`bench-all` 与 `bench-crash` | `bench-exp-c` 输出 `[EXP_C][END] status=ok`；`bench-all` 输出 `ABLATION_G1..G5`；`bench-crash` 报告 `crash_points=65`、`corruptions=0`、`zero_leak=ok` |
| 7 | Intel e1000 NAT 网络连通性 | 在 `e1000` NAT 模式下运行 `net info`（必要时运行 `net dhcp`） | 识别 `Intel e1000 (dev=0x100f)` 链路 UP 并获取 VMware NAT IPv4/网关/DNS；`F2` VMA 可见 `pci.e1000.mmio` |
| 8 | 无串口降级与面板退出回收 | 确认未挂串口开机；在 `F1`–`F4` 切换后按 `Esc`/`q` 退出并执行 `mem buddy` 与 `sysinfo` | 无串口正常响应；退出面板后临时双缓冲与演示页归还 Buddy，640×480 下无溢出 |

### 第 3 项 `/bin/sh.elf` 实操命令序列

记下第一次 `wt commit demo` 返回的提交号。示例中它是 `1`，执行 `wt rewind demo 1` 时请填入现场读到的编号。回退前后，`cat a.rs` 应分别输出 `fn_v2` 和 `fn_v1`。

```text
echo hello > /mnt/ext4/var/t.txt
echo world >> /mnt/ext4/var/t.txt
cat /mnt/ext4/var/t.txt | grep world | wc
wt create demo /mnt/ext4/var
wt write demo a.rs fn_v1
wt commit demo
wt write demo a.rs fn_v2
wt commit demo
wt log demo
wt branch demo alt
domrun demo 256 cat a.rs
domrun demo 256 cat .env
wt rewind demo 1
domrun demo 256 cat a.rs
wt discard alt
wt discard demo
rm /mnt/ext4/var/t.txt
exit
```

---

## 三、演示流程与观察要点

- **录制规格建议**：1920×1080 @ 30 fps（OBS Studio 窗口采集 VMware 1280×800 客户机画面 + 宿主机终端分屏），总时长约 **4 分 30 秒**，全程实时录制，不加速。

| 镜号与时间 | 镜头画面 | 现场命令 / 按键 | 观察要点 |
| :---: | :--- | :--- | :--- |
| **Scene 1** `0:00–0:45` | VMware Workstation UEFI 4 核 512 MiB 开机 → `vexel>` 控制台 | 开机进入 Limine → 敲 `sysinfo`、`smp`、`disk`、`net info` | 核对标准 PC 设备的枚举结果（SATA AHCI、Intel `e1000`、UEFI GOP 帧缓冲）；`smp` 显示 `online=4/4`；`disk` 列出四个挂载点；`net info` 显示 `e1000` 链路状态以及 DHCP 获取的 IPv4 地址、网关与 DNS。 |
| **Scene 2** `0:45–1:45` | 全屏 `F1`–`F4` 实时观测面板交互 | 先敲 `demo contracts` 与 `demo agent` → 依次按 `F1` → `F2`（空格切 2M 大页）→ `F3`（`1/2/3` 切策略，`P` 运行 PIP）→ `F4`（`C` 切 LRU/Clock）→ `Esc` 返回 | 顶栏显示 `IF=1`，表示绘图期间允许中断。`F1` 对照各域的逻辑记账页数与实际占用的物理帧；`F2` 显示 2 MiB 大页切换；`F3` 显示四核负载、各域 CPU 份额，以及开启优先级继承前后等待时间（22 tick 与 2 tick）的对照；`F4` 显示 512 页缓存的占用量与审计环事件。 |
| **Scene 3** `1:45–2:45` | `/bin/sh.elf` 工作空间回退与 `domrun` 执行回执 | 敲 `sh` → 依次敲：<br>`wt create fix /mnt/ext4/var`<br>`wt write fix a.rs v1`<br>`wt commit fix`<br>`wt write fix a.rs v2`<br>`domrun fix 256 cat a.rs`<br>`wt rewind fix 1`<br>`domrun fix 256 cat a.rs`<br>`domrun fix 256 cat .env`<br>`wt discard fix` → `exit` | 第一次读取应看到 `v2`。用 `wt commit fix` 返回的提交号替换示例中的 `1`，回退后应读到 `v1`。每条 `domrun` 结束时输出执行回执，其中 `on_cpu_cyc` 为实际占用 CPU 的周期数、`weight` 为执行域权重。读取 `.env` 时路径策略拒绝访问，返回 `rc=-13`，回执中的 `sec_denies` 为 `1`。 |
| **Scene 4** `2:45–3:40` | 并发执行域自检与 65 场景掉电恢复 | 在 `vexel>` 输入 `sh`<br>`/bin/bench_concurrent.elf smoke`<br>`exit`<br>`bench-crash` | 自检输出显示历史页数缓存使稳态全量扫描为 0，只读程序页在物理层共享时各域运行成功所需的最低配额不变；掉电测试中所有故障点都收敛到三个合法状态之一，损坏计数与资源泄漏均为 0。 |
| **Scene 5** `3:40–4:30` | 宿主机判分与双候选裁决 | 在 Linux 宿主机展示第 4 节的校验与判分结果，再运行<br>`bash scripts/run-exp-e.sh --exp e4` | 两种架构各有五题，参考解各得 500 分。Exp E4 单独运行。观察默认合并 B、交换后合并 A、双错时拒合，以及跳过检查后报告 `fault_detected=1`。 |

---

## 四、宿主机验证命令速查

```bash
# 1. 验证双架构生产 ISO 引导结构、许可文本与 9/9 页级 W^X 洁净度
make verify-iso && make verify-iso-rv64

# 2. 运行 x86_64 8 模式冒烟与 RISC-V 64 1/4 核 PCIe AHCI/e1000/ramfb 冒烟
make test-smoke && make test-smoke-rv64

# 3. 运行五套配套实验判分及正反例验证
make grade
python3 scripts/grade-labs.py --arch riscv64
make check-solutions
python3 scripts/grade-labs.py --arch riscv64 --check-solutions

# 另行运行双候选综合实验
bash scripts/run-exp-e.sh --arch x86_64 --exp e4
bash scripts/run-exp-e.sh --arch riscv64 --exp e4

# 4. 重新采集 4 核 256 MiB KVM 微基准与 G1–G5 消融（默认输出 build/bench-report.md）
make bench
```
