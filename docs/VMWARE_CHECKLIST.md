# VexelOS VMware 实机验收与录屏演示手册

> **适用生产镜像（`x86_64`）**：`build/vexel-os.iso`（`17,031,168` 字节，SHA-256 `8240639e8c6b4362ab8c94e52cc51f5e7111b354cf50ddae0728742d08a17f6f`）  
> **配套跨架构镜像（`RISC-V 64`）**：`build/vexel-os-riscv64.iso`（`16,033,792` 字节，SHA-256 `7f419e60be8700beff4317a4c201bf1a55f2550acfc04cc87e4dc4a64fc7dc63`，供宿主机 QEMU `virt` 跨架构演示对照）  
> **硬件兼容性**：零 VirtIO 依赖，生产内核不含调试退出指令；已完成 QEMU 8 模式自动化冒烟（BIOS/UEFI 双启、4 核 SMP、PCI AHCI SATA DMA、Intel e1000 硬件中断、无串口降级、65 场景掉电与 `e2fsck -fn == 0`）。本手册提供面向 VMware Workstation（及 Intel x86_64 宿主 VMware Fusion）的标准配置、8 项实机复验清单、空白实录登记表与可直接照拍的 4–5 分钟 1080p 演示分镜脚本。  
> **开源协议**：[CC BY-SA 4.0](./LICENSE-DOCS.md)

---

## 一、推荐 VMware 虚拟机配置

VexelOS `x86_64` 生产镜像面向标准 PC 硬件规范与 VMware 平台（VMware Workstation Pro/Player、Intel x86_64 宿主 VMware Fusion 与 VMware ESXi；Apple Silicon 宿主无法直接硬件虚拟化 `x86_64` 客户机）。

| 配置项 | 推荐值 | 兼容说明 |
| :--- | :--- | :--- |
| 创建向导 | Custom（自定义）→ 稍后安装操作系统 | 避免 Easy Install 自动注入软盘脚本 |
| 客户机类型 | Other → Other 64-bit（或 Other Linux 6.x kernel 64-bit） | 启用 64 位长模式 |
| 固件类型 | **UEFI（主验，关闭 Secure Boot）** 与 **Legacy BIOS（双启复验）** | 单一混合 ISO 同时内置 BIOS 与 UEFI El Torito 引导项 |
| CPU 核心数 | **4 vCPU**（1 Socket × 4 Cores） | 完整验证 4 核 SMP、LAPIC Timer、跨核 IPI 与两层域调度 |
| 内存大小 | **512 MiB**（最低支持 256 MiB，可配至 1024 MiB） | 保障 4 核栈、分片双缓冲 GOP、工作空间 CAS 与并发域裕度 |
| 显示分辨率 | 1280×800（默认首选），兼容 1920×1080 与 640×480 | 自动适配 32/24/16-bit RGB，PAT WC + 2D 脏矩形双缓冲零闪烁 |
| 光驱（CD/DVD） | 挂载 `build/vexel-os.iso` 并勾选开机连接 | 内置内核、含 9 个静态 `W^X` ELF 的 `initrd.tar`、`ext4.img` 与 `/notices/` |
| 磁盘控制器 | 默认不挂盘自动回退 RAMDisk；持久化复验挂 **SATA AHCI** 接入 `ext4.img` | 原生 PCI AHCI SATA DMA（MSI 优先，IOAPIC 自动回退） |
| 键盘与串口 | 标准 i8042 PS/2 键盘；默认不加串口 | 100 Hz 轮询 + IRQ12 辅口排空；无串口静默跳过，阻塞串口 8 次超时熔断 |
| 网卡 | NAT 模式，网卡型号 **`e1000`**（`.vmx` 中 `ethernet0.virtualDev = "e1000"`） | 原生支持 Intel 82545EM（`0x100F`）与 82540EM（`0x100E`），勿选 `vmxnet3` |

> **提示**：若 UEFI 启动时默认优先从空硬盘或网络启动，开机按 `Esc` 或 `F2` 进入 VMware Boot Manager 选择光驱引导。

---

## 二、8 项实机复验清单与通过标准

| 序号 | 复验项目 | 操作步骤 | 预期通过标准 |
| :---: | :--- | :--- | :--- |
| 1 | 双模引导、4 核 SMP 与双缓冲 | 分别以 UEFI（关 Secure Boot）与 Legacy BIOS 引导开机，执行 `sysinfo`、`smp` | Limine 顺利进入深石板 GOP 控制台，顶栏显示 `MEM:<used>/<total>M` 与 `2xBUF`；`sysinfo` 显示真实 CPU 型号与 WC 帧缓冲；`smp` 显示 `online=4/4` |
| 2 | PS/2 输入、存储与四大挂载点 | 在 `vexel>` 执行 `help`、`disk`、`mem`、`ls /`、`ls /mnt/ext4`、`cat /etc/motd`，测试方向键历史与鼠标晃动 | 按键即时响应无丢键，晃动鼠标不卡死输入；`disk` 列出 `/`、`/mnt/ext4`、`/proc`、`/wt` 四大挂载点（挂 SATA 盘时显示 `ext4=ahci-dma`） |
| 3 | Ring 3 `/bin/sh.elf`、工作空间与 `domrun` | 输入 `sh` 进入 `vexel-sh>`，执行下方第 3 项命令序列（含 `wt` 时间线、`domrun` 与 `.env` 拦截） | 重定向与管道精确；`domrun` 输出 72B `[receipt]` 与真实 `on_cpu_cyc=`/`ctx_sw=`/`weight=`；读取 `.env` 触发 `rc=-13` 与 `sec_denies=1`；`exit` 平滑返回 `vexel>` |
| 4 | `F1`–`F4` 实时白盒教学 HUD | 依次按 `F1`、`F2`（空格切 2M 大页）、`F3`（`1/2/3` 切策略、`P` 触发 PIP）、`F4`（`C` 切 LRU/Clock） | 全屏零闪烁显示 `~5Hz \| 2xBUF (IF=1)`；`F1` 展示逻辑/物理分账与 `ELF-ROCache`；`F3` 展示 4 核负载、执行域 CPU 份额表与 `22t -> 2t` PIP；`F4` 展示工作空间与审计环 |
| 5 | 隔离原语与并发评测工具 | 按 `Esc` 返回后依次运行 `demo contracts`、`demo agent`、`demo mmap`、`demo swarm`、`exec /bin/bench_concurrent.elf smoke`、`audit` | 输出 `CONTRACT_DEMO PASS`、`AGENT DEMO PASS`、`MMAP_DEMO PASS`、`SWARM_DEMO PASS` 与 `[BENCH_CONCURRENT] SMOKE PASS`；`audit` 记录完整拦截事件 |
| 6 | 域调度、全套基准与 65 场景掉电 | 依次运行 `bench-exp-c`、`bench-all` 与 `bench-crash` | `bench-exp-c` 输出 `[EXP_C][END] status=ok` 且零泄漏；`bench-all` 输出完整 `ABLATION_G1..G5`；`bench-crash` 报告 `crash_points=65`、`corruptions=0`、`zero_leak=ok` |
| 7 | Intel e1000 NAT 网络连通性 | 在 `e1000` NAT 模式下运行 `net info`（必要时运行 `net dhcp`） | 识别 `Intel e1000 (dev=0x100f)` 链路 UP 并自动获取 VMware NAT 网段 IPv4/网关/DNS；`F2` VMA 可见 `pci.e1000.mmio` |
| 8 | 无串口降级与 HUD 退出零泄漏 | 确认未挂串口开机；在 `F1`–`F4` 切换后按 `Esc`/`q` 退出并执行 `mem buddy` 与 `sysinfo` | 无串口全程零卡顿；退出 HUD 后临时双缓冲与演示页 100% 归还 Buddy，命令行无残留按键回流，640×480 下无重叠溢出 |

### 第 3 项 `/bin/sh.elf` 实操命令序列（可直接逐行输入）

```text
echo hello > /mnt/ext4/var/t.txt
echo world >> /mnt/ext4/var/t.txt
cat /mnt/ext4/var/t.txt | grep world | wc
wt create demo /mnt/ext4/var
echo fn_v1 > /wt/demo/a.rs
wt commit demo
echo fn_v2 > /wt/demo/a.rs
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

## 三、VMware 实机验收空白实录登记表

> 使用说明：实机复验时按实际测试环境逐项填写下表，并同步留存对应截屏或录屏时间戳作为答辩佐证材料。

### 3.1 实测宿主与虚拟机环境登记

| 登记项 | 实测填写栏 |
| :--- | :--- |
| 测试日期与复验人 | `____-__-__` / `____________` |
| 宿主机 CPU / OS / 内存 | `____________________________` |
| VMware 产品与版本号 | `____________________________`（如 Workstation Pro 17.x） |
| 验收 ISO 文件与校验和核对 | `build/vexel-os.iso` · SHA-256 核对：`[ ] 一致` |
| 固件与硬件配置确认 | `[ ] UEFI(无SecureBoot)` `[ ] Legacy BIOS` `[ ] 4 vCPU` `[ ] 512 MiB` `[ ] SATA AHCI` `[ ] e1000 NAT` `[ ] 无串口` |

### 3.2 8 项复验结果实录表

| 序号 | 复验项 | UEFI 结论 | BIOS 结论 | 关键实测数值 / 现象摘录 | 截屏或录屏编号 |
| :---: | :--- | :---: | :---: | :--- | :--- |
| 1 | 双模引导、4 核 SMP 与双缓冲 | `[ ] PASS / [ ] FAIL` | `[ ] PASS / [ ] FAIL` | `online=___/4`, `WC=___`, `2xBUF=___` | |
| 2 | PS/2 输入、存储与四大挂载点 | `[ ] PASS / [ ] FAIL` | `[ ] PASS / [ ] FAIL` | `ext4=_________`, 鼠标晃动无卡顿：`___` | |
| 3 | `/bin/sh.elf`、`wt` 与 `domrun` | `[ ] PASS / [ ] FAIL` | `[ ] PASS / [ ] FAIL` | `on_cpu_cyc=______`, `.env rc=___` | |
| 4 | `F1`–`F4` 实时白盒教学 HUD | `[ ] PASS / [ ] FAIL` | `[ ] PASS / [ ] FAIL` | `IF=1`, F1 分账/F3 域份额显示正常：`___` | |
| 5 | 隔离原语与 `bench_concurrent` | `[ ] PASS / [ ] FAIL` | `[ ] PASS / [ ] FAIL` | 4 Demo + `BENCH_CONCURRENT SMOKE`：`___` | |
| 6 | `bench-exp-c` / `bench-all` / `bench-crash` | `[ ] PASS / [ ] FAIL` | `[ ] PASS / [ ] FAIL` | `crash_points=___`, `corruptions=___` | |
| 7 | Intel e1000 NAT 网络连通性 | `[ ] PASS / [ ] FAIL` | `[ ] PASS / [ ] FAIL` | `dev=0x____`, IPv4=`___________` | |
| 8 | 无串口降级与 HUD 退出零泄漏 | `[ ] PASS / [ ] FAIL` | `[ ] PASS / [ ] FAIL` | 退出后 `buddy_leaked=___` | |

---

## 四、4–5 分钟 1080p 演示分镜脚本（可直接照拍）

- **录制规格建议**：1920×1080 @ 30 fps（OBS Studio 窗口采集 VMware 1280×800 客户机画面 + 宿主机终端分屏），总时长 **4 分 30 秒**，全程实机实录无快进造假。

| 镜号与时间 | 镜头画面 | 现场敲击命令 / 按键 | 口播要点与预期画面亮点 |
| :---: | :--- | :--- | :--- |
| **Scene 1** `0:00–0:45` | VMware Workstation UEFI 4 核 512 MiB 开机全过程 → `vexel>` 控制台 | 开机自动进入 Limine → 敲 `sysinfo`、`smp`、`disk`、`net info` | 强调零 VirtIO 真实硬件栈：Limine BIOS/UEFI 单镜像启动、4 核 SMP `online=4/4`、PCI AHCI SATA DMA `ext4`、Intel e1000 自动 DHCP 获取 NAT IPv4、PAT WC 2D 脏矩形双缓冲零闪烁。 |
| **Scene 2** `0:45–1:45` | 全屏 `F1`–`F4` 开中断白盒教学 HUD 现场交互 | 先敲 `demo contracts` 与 `demo agent` 填充实时数据 → 依次按 `F1` → `F2`（按空格切 2M 大页）→ `F3`（按 `1/2/3` 切策略，按 `P` 跑 PIP）→ `F4`（按 `C` 切 LRU/Clock）→ 按 `Esc` 返回 | 重点指向 3 处亮点：① 顶栏 `~5Hz \| 2xBUF (IF=1)` 锁外采样开中断零丢键；② `F1` 展示逻辑配额 vs 物理唯一帧分账与 `ELF-ROCache` 共享省页；③ `F3` 展示 4 核负载、执行域 CPU 份额表与 `22t -> 2t` 火星探路者 PIP 甘特图。 |
| **Scene 3** `1:45–2:45` | Ring 3 `/bin/sh.elf` 内存态工作空间回退与 `domrun` 真实 `on_cpu_cyc` 回执 | 敲 `sh` → 依次敲：<br>`wt create fix /mnt/ext4/var`<br>`echo v1 > /wt/fix/a.rs`<br>`wt commit fix`<br>`echo v2 > /wt/fix/a.rs`<br>`wt commit fix`<br>`domrun fix 256 cat a.rs`<br>`domrun fix 256 cat .env`<br>`wt rewind fix 1`<br>`domrun fix 256 cat a.rs`<br>`wt discard fix` → `exit` | 展示整文件 SHA-256 去重工作空间、扁平历史瞬时回退（`v2` 回到 `v1`）、72B 内核执行回执叠加 56B `DomainCpuStats` 真实 `on_cpu_cyc` 与 `weight`，以及沙箱读取 `.env` 被硬件级路径策略拦截返回 `rc=-13`、`sec_denies=1`。 |
| **Scene 4** `2:45–3:40` | 并发执行域实测与 65 场景掉电恢复 | 在 `vexel>` 依次敲：<br>`exec /bin/bench_concurrent.elf smoke`<br>`bench-crash` | 展示同源 Ring 3 协调器验证普通文件 4 KiB 读缓冲、历史页数缓存（稳态全量重扫 `= 0`）与 `mm::elf_cache` 只读页共享（配额拒绝点一致、净省物理帧）；随后 `bench-crash` 现场输出 `crash_points=65`、`S0/S1/S2` 收敛、`corruptions=0`、`zero_leak=ok`。 |
| **Scene 5** `3:40–4:30` | 切至宿主机终端：5 题 500 分自动判分与 `RISC-V 64` 跨架构对照 | 在 Linux 宿主机终端依次执行：<br>`make verify-iso && make verify-iso-rv64`<br>`make grade`<br>`make test-smoke-rv64` | 展示双架构 9/9 静态 `W^X` ELF 与零 FP/SIMD 洁净审计；5 套 100 分细粒度教学实验 `500/500 PASS`（含外层 `e2fsck -fn == 0`）；以及同一套内核源码在 `RISC-V 64` 4 核 Sv39 + OpenSBI + PCIe AHCI/e1000/ramfb 下功能对等全绿通过。 |

---

## 五、宿主机一键复验命令速查

```bash
# 1. 验证双架构生产 ISO 引导结构、/notices/ 逐字节一致、9/9 页级 W^X 与零 FP/SIMD 洁净度
make verify-iso && make verify-iso-rv64

# 2. 运行 x86_64 8 模式全栈冒烟与 RISC-V 64 1/4 核 PCIe AHCI/e1000/ramfb 冒烟
make test-smoke && make test-smoke-rv64

# 3. 运行 5 套 100 分细粒度教学实验自动判分（500 分制）及正反双向验证
make grade
make check-solutions

# 4. 驱动生产 ISO 重新采集 4 核 KVM 基准报告（默认输出 build/bench-report.md）
make bench
```
