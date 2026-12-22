# VexelOS VMware 实机配置与复验手册

> **适用镜像**：VexelOS v0.7.0 生产混合 ISO `build/vexel-os.iso`（15,165,440 字节，SHA-256 `e97b163074741b857525011a85ba1405f875f50072cb1ce4a656d30c3945ddb0`）  
> **硬件兼容性**：零 VirtIO 依赖，生产内核不含调试退出指令；已完成 QEMU 8 模式自动化冒烟（BIOS/UEFI 双启、4 核 SMP、PCI AHCI SATA DMA、Intel e1000 硬件中断、无串口降级、65 点掉电与 `e2fsck -fn == 0`），本手册提供面向 VMware Workstation 与 Intel x86_64 宿主 VMware Fusion 的标准配置与 8 项实机复验流程。  
> **开源协议**：[CC BY-SA 4.0](./LICENSE-DOCS.md)

## 一、推荐虚拟机配置

VexelOS 生产镜像直接面向标准 x86_64 硬件规范与 VMware 平台（VMware Workstation Pro/Player、Intel x86_64 宿主 VMware Fusion 与 VMware ESXi；Apple Silicon 宿主无法直接虚拟化 x86_64 客户机）。

| 配置项 | 推荐值 | 兼容说明 |
| :--- | :--- | :--- |
| 创建向导 | Custom（自定义）→ 稍后安装操作系统 | 避免 Easy Install 自动注入软盘脚本 |
| 客户机类型 | Other → Other 64-bit（或 Other Linux 6.x kernel 64-bit） | 启用 64 位长模式 |
| 固件类型 | UEFI（主验，**关闭 Secure Boot**）与 Legacy BIOS（双启复验） | 单一混合 ISO 同时包含 BIOS 与 UEFI 引导项 |
| CPU 核心数 | 4 vCPU（1 Socket × 4 Cores） | 完整验证 4 核 SMP、LAPIC Timer 与 IPI；向下兼容 1–2 核 |
| 内存大小 | 512 MiB（最低支持 256 MiB，可配至 1024 MiB） | 保障 4 核内核栈、分片双缓冲 GOP 与 LayerFS CAS 裕度 |
| 显示分辨率 | 1280×800（默认首选），兼容 1920×1080 与 640×480 | 自动适配 32/24/16-bit RGB，PAT WC + 分片双缓冲维持零闪烁 |
| 光驱（CD/DVD） | 挂载 `build/vexel-os.iso` 并勾选开机连接 | 内置内核、`initrd.tar`、`ext4.img` 与 `/notices/` 许可文件 |
| 磁盘控制器（可选） | 默认可不加硬盘（自动回退 RAMDisk）；持久化测试请挂 SATA AHCI 接入 `ext4.img` | 原生 PCI AHCI SATA DMA（MSI 优先，IOAPIC 自动回退） |
| 键盘与串口 | 标准 i8042 PS/2 键盘；默认不加串口 | 100 Hz 轮询加 IRQ12 辅口排空；无串口静默跳过，阻塞串口 8 次超时熔断 |
| 网卡 | NAT 模式，网卡型号 **`e1000`**（`.vmx` 中 `ethernet0.virtualDev = "e1000"`） | 原生支持 Intel 82545EM（`0x100F`）与 82540EM（`0x100E`），勿选 `vmxnet3` |

> **提示**：若 UEFI 启动时默认优先从空硬盘或网络启动，开机按 `Esc` 或 `F2` 进入 VMware Boot Manager 选择光驱启动。

## 二、8 项实机复验步骤与通过标准

| 序号 | 复验项目 | 操作步骤 | 预期通过标准 |
| :---: | :--- | :--- | :--- |
| 1 | 双模引导、4 核 SMP 与双缓冲 | 分别以 UEFI（关 Secure Boot）与 Legacy BIOS 引导开机，运行 `sysinfo` 与 `smp` | Limine 正常引导进入深石板 GOP 控制台，顶栏显示 `MEM:<used>/<total>M` 与 `2xBUF`；`sysinfo` 显示真实 CPU 型号与 WC 帧缓冲属性；`smp` 显示 `4/4` 核心在线 |
| 2 | PS/2 输入、存储与四大挂载点 | 在 `vexel>` 依次输入 `help`、`disk`、`mem`、`ls /`、`ls /mnt/ext4`、`cat /etc/motd`，测试方向键历史与退格 | 按键即时响应无丢键，晃动鼠标不卡死输入；`disk` 列出 `/`、`/mnt/ext4`、`/proc`、`/wt` 四大挂载点 |
| 3 | Ring 3 `/bin/sh.elf` 管道、`wt` 与 `domrun` | 输入 `sh` 进入 `vexel-sh>` 后按下方“第 3 项终端命令序列”逐行执行 | 重定向与管道结果精确；`wt` 完整输出创建、提交、日志与分支摘要；`domrun demo 256 cat a.rs` 返回 `exit=0` 与 72 字节 `[receipt]`，`domrun demo 256 cat .env` 触发 `rc=-13` 与 `sec_denies=1`；退出后平滑返回 `vexel>` |
| 4 | F1–F4 实时白盒教学 HUD | 依次按 `F1`、`F2`（空格切 2M 大页）、`F3`（`1/2/3` 切调度策略、`P` 触发 PIP）、`F4`（`C` 切 LRU/Clock） | 全屏零闪烁显示 `~5Hz | 2xBUF (IF=1)`；F3 展示 4 核负载条、TSC 甘特图与 `22t -> 2t` PIP 对比；F4 展示 LayerFS CAS 与审计环 |
| 5 | 四大 Agent 契约与多进程沙箱 | 按 `Esc` 返回后依次运行 `demo contracts`、`demo agent`、`demo mmap`、`demo swarm`、`audit` | 输出 `CONTRACT_DEMO PASS` 与 `AGENT DEMO PASS`；`mmap` 与 `swarm` 零错误通过；`audit` 记录完整拦截事件 |
| 6 | 全套基准、5 组消融与掉电恢复 | 依次运行 `bench-all` 与 `bench-crash` | 输出完整 `ABLATION_G1..G5` 与 `[BENCH][END] status=ok`；`bench-crash` 报告 `crash_points=65`、`corruptions=0`、`zero_leak=ok` |
| 7 | Intel e1000 NAT 网络连通性 | 在 e1000 NAT 模式下运行 `net info`（必要时运行 `net dhcp`） | 识别 `Intel e1000 (dev=0x100f)` 链路 UP 并自动获取 VMware NAT 网段 IPv4/网关/DNS；F2 VMA 可见 `pci.e1000.mmio` |
| 8 | 无串口降级与 HUD 退出零泄漏 | 确认未挂串口开机；在 F1–F4 切换后按 `Esc`/`q` 退出并执行 `mem buddy` 与 `sysinfo` | 无串口全程零卡顿；退出 HUD 后临时双缓冲与演示页 100% 归还 Buddy，命令行无残留按键回流，640×480 下无重叠溢出 |

### 第 3 项 `/bin/sh.elf` 实操命令序列（可直接逐行复制）

```text
echo hello > /mnt/ext4/var/t.txt
echo world >> /mnt/ext4/var/t.txt
cat /mnt/ext4/var/t.txt | grep world | wc
wt create demo /mnt/ext4/var
echo v1 > /wt/demo/a.rs
wt commit demo
wt log demo
wt branch demo alt
domrun demo 256 cat a.rs
domrun demo 256 cat .env
wt discard alt
wt discard demo
rm /mnt/ext4/var/t.txt
exit
```

## 三、镜像与实验一键复验命令速查

评审或复验者在 Linux 宿主机上可通过以下命令独立重编镜像、验证二进制洁净度、复现 4 核评测与四实验自动判分：

```bash
# 1. 验证生产镜像引导结构、许可文件与内核/8 个 ELF 页级 W^X 及零 SIMD 洁净度
make verify-iso

# 2. 运行 8 模式全栈自动化冒烟（含 4 核 SMP、AHCI DMA、e1000、65 点掉电与 e2fsck）
make test-smoke

# 3. 校验四套教学实验补丁干净可用并运行 4 核无头 100 分制自动判分
python3 scripts/grade-labs.py --verify-exercises
make grade

# 4. 驱动生产 ISO 重新采集 4 核量化评测与 5 组单因素消融报告
make bench
```
