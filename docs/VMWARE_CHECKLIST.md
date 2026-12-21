# VexelOS VMware 实机验收与希冀 GitLab 交付手册

> **适用镜像**：VexelOS `v0.7.0` 生产混合 ISO `build/vexel-os.iso`（`15,161,344` 字节，~14.46 MiB，SHA-256 `d61429f3b6db497023cc5aa841e279f8987f8e9721c3c23817d4f75edc92edf1`）  
> **硬件验证状态**：已完成面向 VMware 硬件规范的零 VirtIO 兼容设计与 QEMU 全模式自动化验证（含 4 核 SMP、UEFI/BIOS 双启、PCI AHCI SATA DMA、Intel `e1000` 硬件中断、无串口安全降级、65 点 `bench-crash` 与 `e2fsck -fn == 0`）；本手册提供 **8 项标准实机点验清单**，供项目所有者在 VMware Workstation / Intel x86_64 宿主 Fusion 环境完成最终实机确认  
> **文档许可协议**：[Creative Commons Attribution-ShareAlike 4.0 International (CC BY-SA 4.0)](./LICENSE-DOCS.md)

---

## 一、VMware Workstation / Intel x86_64 宿主 Fusion 推荐虚拟机配置

VexelOS 生产镜像 `build/vexel-os.iso` **不依赖任何 QEMU 专属 VirtIO 设备，亦不含 `0xf4` 调试退出指令**，直接面向标准 x86_64 PC 与 VMware 硬件平台（VMware Workstation Pro / Player、Intel x86_64 宿主 VMware Fusion 及 VMware ESXi；注：Apple Silicon / ARM 宿主 Fusion 不适用于直接运行 x86_64 客户机）。

| 配置项 | 推荐值（标准验收） | 兼容边界与说明 |
| :--- | :--- | :--- |
| **新建向导类型** | Custom（自定义），选择「稍后安装操作系统」 | 避免 VMware Easy Install 自动注入软盘脚本 |
| **客户机操作系统** | **Other -> Other 64-bit**（或 Linux -> Other Linux 6.x kernel 64-bit） | 64 位长模式运行必需 |
| **固件类型（Firmware）** | **UEFI（主验收）** / **BIOS（双启复验）** | 单一混合 ISO 内置 BIOS + UEFI El Torito 引导项；UEFI 模式下请**关闭 Secure Boot** |
| **CPU 核心数** | **4 vCPU**（1 Socket × 4 Cores） | 完整验证 4 核 SMP（ACPI MADT、xAPIC/IOAPIC、IPI TLB Shootdown 与多核调度）；亦向下兼容 1–2 vCPU |
| **内存大小（RAM）** | **512 MiB**（最低支持 256 MiB，可配至 1024 MiB） | 保障 4 核内核栈、最高 16 MiB 分片双缓冲 GOP 控制台/HUD 与 LayerFS CAS 内存裕度；顶栏实时显示 `MEM:<used>/<total>M` |
| **显示分辨率（GOP）** | **1280×800**（`limine.conf` 默认首选），兼容 `1920×1080` 及 `640×480` 窄屏 | 32/24/16-bit RGB 自适应；分片 `ScanlineBuffer`（单片 `<= 1 MiB`、上限 `16 MiB`）与 PAT WC 确保高分下仍维持 `2xBUF` |
| **光驱（CD/DVD）** | 指向 `build/vexel-os.iso`，勾选「启动时连接」 | 单 ISO 内置 `/boot/{vexel-os,initrd.tar,ext4.img}` 与 `/notices/{LICENSE,LICENSE-DOCS.md,THIRD_PARTY.md}` |
| **存储控制器（可选磁盘）** | 默认无需添加硬盘（自动回退 Limine 模块 RAMDisk）；如需实测磁盘持久化，挂载 **SATA AHCI** 控制器接入 `ext4.img` | 原生 PCI AHCI SATA DMA（MSI 优先 + IOAPIC 回退），兼容 ATA PIO 与 RAMDisk 自动回退 |
| **键盘与串口** | 标准 **i8042 PS/2 键盘**；默认**不添加串口**（验证无串口零卡死降级） | 内置 100 Hz `ps2::poll()` 兜底与 AUX 鼠标包过滤；若挂载 COM1 (`0x3F8`) 阻塞端口，连续 8 次 TX 超时自动熔断 |
| **网卡（Intel `e1000`）** | **NAT 模式**，网卡型号为 **`e1000`**（`82545EM`, PCI `8086:100F`；`.vmx` 中 `ethernet0.virtualDev = "e1000"`，切勿选 `vmxnet3`） | 原生支持 `82545EM` (`0x100F`) 与 `82540EM` (`0x100E`) 硬件中断；未挂载网卡时静默安全降级 |

> **提示（VMware UEFI 启动菜单）**：若 UEFI 默认优先从空硬盘或 PXE 启动，开机时按 **`Esc`** 或 **`F2`** 进入 VMware Boot Manager 选择虚拟光驱启动。

---

## 二、VMware 8 项实机逐条验收清单

请按以下顺序在 VMware 实机环境逐项验证，全部通过标准均与内核真实行为严格对应：

| 序号 | 验收项目 | 实机操作步骤 | 预期现象与通过标准 | 状态 |
| :---: | :--- | :--- | :--- | :---: |
| **1** | **双模引导、4 核 SMP 与双缓冲顶栏** | 分别以 **UEFI（关闭 Secure Boot）** 与 **Legacy BIOS** 挂载 `build/vexel-os.iso` 开机，进入后运行 `sysinfo` 与 `smp` | 出现 Limine 引导菜单，点亮深石板 GOP 控制台无花屏；顶栏清晰显示 `MEM:<used>/<total>M` 与 `\| 2xBUF`；`sysinfo` 显示真实 CPU 型号、`FB Cache: WC (PAT ...)`（或硬件无 PAT 时的 `inherited`）；`smp` 显示 `4/4` 核心在线与 LAPIC/IPI 计数 | `[ ]` |
| **2** | **PS/2 键盘、存储与 4 大 VFS 挂载点** | 在 `vexel>` 依次输入 `help`、`disk`、`mem`、`ls /`、`ls /mnt/ext4`、`cat /etc/motd`，并测试 `↑`/`↓` 历史与 `Backspace` | 键盘即时响应无丢键、晃动鼠标不卡死输入；多行输出经批处理瞬间提交不卡顿；`disk` 列出 4 大 VFS 挂载点（`/`、`initrd`；`/mnt/ext4`、`ext4 RW`；`/proc`、`procfs`；`/wt`、`checkout RW layerfs`） | `[ ]` |
| **3** | **Ring 3 `/bin/sh.elf` 重定向、管道与 `wt` / `domrun` 闭环** | 运行 `sh` 进入 `vexel-sh>`，依次执行：`echo hello > /mnt/ext4/var/t.txt`、`echo world >> /mnt/ext4/var/t.txt`、`cat /mnt/ext4/var/t.txt \| grep world \| wc`、`wt create demo /mnt/ext4/var`、`wt write demo a.rs v1`、`wt commit demo`、`wt log demo`、`wt branch demo alt`、`domrun demo 256 /bin/hello.elf`、`wt discard alt`、`wt discard demo`、`rm /mnt/ext4/var/t.txt`、`exit` | `<`/`>`/`>>` 重定向与多级管道输出精确无误；`wt` 时间线完整展示创建、提交、日志、分支与清理；`domrun` 输出 72 字节 `[receipt] branch=demo ...` `ExecutionReceipt` 回执摘要且清理后工作区零残留；`exit` 平滑返回 `vexel>` 且无键码错乱 | `[ ]` |
| **4** | **F1–F4 实时白盒 HUD 与 4 核遥测** | 在 `vexel>` 依次按 **`F1`** -> **`F2`**（按 `[Space]` 切换至 `2M HugeDemo`） -> **`F3`**（按 `[1/2/3]` 热切调度策略并按 `[P]` 触发 PIP） -> **`F4`**（按 `[C]` 切换 `LRU`/`Clock`） | 全屏零闪烁切换，右下角显示 `~5Hz \| 2xBUF (IF=1)`；F1 展示 Buddy/SLUB 与配额/裂变/清零指标；F2 展示 `PS=1 (2 MiB LEAF)` 三级遍历与 APIC/AHCI/`e1000` VMA；F3 展示 **4 核 SMP 负载条**、统一 TSC 甘特图与 **`22t → 2t (~11.0x)`** PIP 对比；F4 展示 4 挂载点、`LayerFS` 分支/CAS 去重计数与安全审计环 | `[ ]` |
| **5** | **四大 AI Agent 契约、统一 `mmap` 与多进程 `swarm`** | 按 `Esc` 返回 Shell，先后运行 `demo contracts`、`demo agent`、`demo mmap`、`demo swarm`、`audit` | `demo contracts` 输出 **`CONTRACT_DEMO PASS`**；`demo agent` 输出 **`AGENT DEMO PASS`**；`demo mmap` 与 `demo swarm` 均零错误通过；`audit` 显示完整 Capsicum/Secret/Quota/Conflict 审计事件且无内存泄漏 | `[ ]` |
| **6** | **全套量化基准、5 组消融与 65 点掉电恢复** | 在 Shell 依次执行 `bench-all`（含 `ABLATION_G1..G5` 与 `AGENT_B1..B4`）与 `bench-crash` | `bench-all` 输出完整 `[BENCH][ABLATION_G1..G5]` 与 `[BENCH][END] status=ok`；`bench-crash` 报告 **`crash_points=65`**、**`corruptions=0`** 与 **`zero_leak=ok`** | `[ ]` |
| **7** | **Intel `e1000` (`82545EM`) NAT DHCP 与连通性** | 在 `e1000` + NAT 模式下运行 `net info`（必要时运行 `net dhcp`） | 探测到 `Intel e1000 (dev=0x100f)` 链路 `UP` 并通过 DHCP 自动获取 VMware NAT 网段 IPv4/Mask/GW/DNS；`F2` VMA 列表可见 `pci.e1000.mmio (128 KiB)` | `[ ]` |
| **8** | **无串口降级、窄屏适配与 HUD 退出零泄漏** | 确认未挂载 Serial Port 开机；在 `F1`–`F4` 间切换后按 **`Esc`/`q`** 退出并执行 `mem buddy` 与 `sysinfo` | `sysinfo` 提示无串口安全跳过且全程零卡顿；HUD 退出后 `hud_backbuf` 与临时 2 MiB 演示页全部归还 Buddy，命令行无残留 `'q'` 按键回流，640×480 窄屏下 4 个 Tab 与任务表无重叠溢出 | `[ ]` |

---

## 三、希冀 GitLab 正式提交前核查与只读安全自检

### 3.1 仓库元数据与交付文件核查

- [ ] 希冀 GitLab 仓库 **`Settings -> General -> Naming, visibility`**：**Project name** 保持为 `VexelOS`，**严禁修改 `Advanced -> Change path (URL slug)`**。
- [ ] 根目录文件完整：`README.md`、`LICENSE`（MIT）、`Makefile`、`Dockerfile`、`Cargo.toml`、`Cargo.lock`、`rust-toolchain.toml`、`.gitmessage`。
- [ ] `docs/` 核心文档与图表完整无死链：`DESIGN.md`、`VexelOS-系统设计文档.pdf`、`BENCHMARKS.md`、`TEACHING_MANUAL.md`、`VMWARE_CHECKLIST.md`、`AI_USAGE.md`、`THIRD_PARTY.md`、`LICENSE-DOCS.md`，以及 `docs/images/{vexelos-arch,ai-native-checkout-arch,layerfs-contracts-arch}.svg` 与 4 张 `1280×800` `docs/images/hud-f*.png`。
- [ ] 四套零核心侵入教学实验完好：`labs/lab{1..4}_*/{README.md,exercise.patch}` 经 `python3 scripts/grade-labs.py --verify-exercises` 全绿通过。
- [ ] 仓库无构建产物污染（`build/`、`target/` 不在 Git 追踪中）。

### 3.2 推送前只读安全自检命令（零凭据）

切勿在任何命令、脚本或 `.git/config` URL 中硬编码明文密码或私人 Access Token。推送前请在主仓根目录运行以下只读安全与交付核验命令：

```bash
# 1. 确认工作树干净且分支正确
git status --short
git branch --show-current

# 2. 复核近期提交均携带三行标准 AI 合规 Trailer
git log -n 10 --format="%h %s%n%(trailers:only)"

# 3. 确认 build/ 与 target/ 未被追踪
set -eo pipefail
tracked="$(git ls-files -- build target)"
if [ -n "$tracked" ]; then
  echo "FAIL: build/target artifacts are tracked:" >&2
  printf '%s\n' "$tracked" >&2
  exit 1
else
  echo "OK: clean tree (no build/target tracked)"
fi

# 4. 只读扫描明文密钥或 Token 泄漏（利用字符类拆分防止命令本身误报）
rc=0
git grep -nEIi '([p]assword[[:space:]]*[:=]|private[_]token|glp[a]t-|gh[p]_|BEGIN (RSA|OPENSSH) PRIVATE [K]EY)' || rc=$?
if [ "$rc" -eq 0 ]; then
  echo "FAIL: potential secret matched above!" >&2
  exit 1
elif [ "$rc" -eq 1 ]; then
  echo "OK: no secrets found"
else
  echo "ERROR: git grep failed with exit code $rc" >&2
  exit "$rc"
fi

# 5. 确认远程地址为纯 HTTPS 且不含内嵌凭据
git remote -v

# 6. 执行交付前只读门禁验证
make verify-iso
python3 scripts/grade-labs.py --verify-exercises
```

---

*本手册依据 [CC BY-SA 4.0](./LICENSE-DOCS.md) 协议发布 · Copyright © 2026 VexelOS Team (`T2026102699913644`).*
