# VexelOS VMware 实机验收与希冀 GitLab 交付手册

> **适用镜像**：VexelOS `v0.7.0` 生产混合 ISO `build/vexel-os.iso`（M0–M8 全栈闭环 · 冻结内核基线 `7c3f3e7`，`31,377,408` 字节，`sha256=23aca531d005e43c6e16ad97c5bbc30a3cb2bbfe9b8eb2ce1e6c313ca1ea20a0`）  
> **实机验收状态**：`35d529f` 修复版已由项目所有者在 VMware 实机确认（双模引导、分片双缓冲、PS/2 键盘与 COM1 熔断等）；**`7c3f3e7` 终版待由项目所有者按本文第二节完成包含 M7 闭环与 M8 Intel `e1000` (`82545EM`, `0x100F`) NAT 联网在内的最终实机点验**  
> **文档许可协议**：[Creative Commons Attribution-ShareAlike 4.0 International (CC BY-SA 4.0)](./LICENSE-DOCS.md)

---

## 一、VMware Workstation / Intel x86_64 宿主 Fusion 标准虚拟机推荐配置

VexelOS 默认构建产物 `build/vexel-os.iso` **不依赖任何 QEMU 专属 VirtIO 设备，亦不含 `0xf4` 调试退出指令**，围绕 **VMware Workstation Pro / Player、Intel x86_64 宿主 VMware Fusion（注：Apple Silicon / ARM 宿主 Fusion 不适用于直接运行 x86_64 客户机）与 VMware ESXi** 硬件规范完成兼容设计，并已在 QEMU（6 模式全栈自动化冒烟：3 组无网卡全串口 78/78 标记 + 2 组 `-serial none` 无串口降级 + **Mode 6 UEFI + ATA + Intel `e1000` SLIRP + `llm_bridge.py --mode mock` 实跑 `net_demo.elf` + `mini_pi.elf` + `wt_apply` + `debugfs` + `e2fsck=0`**）完成验证；其中 **`35d529f` 修复版已由项目所有者在 VMware 实机确认**，**`7c3f3e7` 终版待按本文第二节完成包含 M7 与 M8 Intel `e1000` NAT 在内的最终实机逐条点验**。

### 1.1 虚拟机硬件参数表

| 配置项 | 推荐值（标准验收） | 兼容边界与说明 |
| :--- | :--- | :--- |
| **新建向导类型** | Custom（自定义） / Typical，选择「稍后安装操作系统」 | 避免 VMware Easy Install 自动挂载软盘或注入脚本 |
| **客户机操作系统** | **Other -> Other 64-bit**（或 Linux -> Other Linux 6.x kernel 64-bit） | 64 位长模式必需 |
| **固件类型（Firmware）** | **UEFI（推荐主验收）** / **BIOS（双启兼容性复验）** | `build/vexel-os.iso` 同时包含 BIOS 与 UEFI El Torito 引导项；UEFI 模式下请**关闭 Secure Boot**（Limine 引导器未做微软第三方签名） |
| **CPU 核心数** | **1 vCPU**（1 Socket × 1 Core） | 当前内核为单核 BSP 设计；多 vCPU 亦可启动（AP 保持停机） |
| **内存大小（RAM）** | **256 MB ~ 1024 MB**（推荐 **512 MB**） | 最低建议 256 MB（保障分片双缓冲 GOP 控制台 + 独立 HUD 分片后备缓冲 + InitRD/ext4/Btrfs RAMDisk 裕度）；顶栏显示 `MEM:<used>/<total>M`（已用/总物理内存） |
| **显示分辨率（GOP）** | **1280×800**（`limine.conf` 默认首选），支持高达 **1920×1080 / 2560×1440** 及 **640×480** 窄屏边界 | 32/24/16-bit RGB 自适应；分片 `ScanlineBuffer`（单片 `<= 1 MiB`、上限 `16 MiB`）彻底突破 4 MiB 连续上限，高分辨率仍保持 `2xBUF` 与完整 `F1–F4` HUD；窄屏最小 `640×400` |
| **光驱（CD/DVD）** | 使用 ISO 映像文件 -> 指向 `build/vexel-os.iso`，勾选「启动时连接」 | 单 ISO 内置 `/boot/{vexel-os,initrd.tar,ext4.img,btrfs.img}` 与 `/notices/` |
| **键盘输入** | 标准 **PS/2 键盘（i8042）**（VMware 默认启用） | 内核内置 100 Hz `ps2::poll()` 兜底 + IRQ1 排空 + 辅口鼠标包过滤，无需 USB 驱动 |
| **串口（COM1，可选）** | 默认不挂载（验证无串口降级）；需采集日志时添加 **Serial Port (COM1 `0x3F8`)** 输出到文件或命名管道 | 无串口时浮空总线检测零延迟跳过；若挂载未接后端/阻塞的虚拟串口，连续 8 次 TX 超时自动触发熔断器，绝不拖慢 `ls`/Shell 响应 |
| **硬盘（ATA PIO，可选）** | 默认无需添加硬盘（自动回退 Limine 模块 RAMDisk）；如需验证物理 ATA PIO 持久化，添加 **IDE 控制器** 虚拟盘（如 `IDE 0:0` 挂载原始 `ext4.img`） | 仅识别标准 IDE/ATA PIO (`0x1F0`/`0x170`)；若挂载含未支持特性的宿主盘，内核自动保护原盘不写入并回退 RAMDisk |
| **网卡（Intel `e1000`，M8 验收）** | **NAT 模式**，虚拟网卡类型保持 VMware 默认 **Intel `e1000` (`82545EM`, PCI `8086:100F`)**（`.vmx` 中 `ethernet0.virtualDev = "e1000"`，切勿选 `vmxnet3`） | M8 裸机驱动原生支持 `82545EM` (`0x100F`) 与 `82540EM` (`0x100E`)；不挂载网卡或选非 `e1000` 时静默安全降级，不影响其余子系统 |

> **提示（VMware UEFI 启动菜单）**：若 VMware UEFI 默认优先从空硬盘或网络 PXE 启动，可在开机画面按 **`Esc`** 或 **`F2`** 进入 VMware Boot Manager 选择 `EFI VMware Virtual SATA CDROM Drive` / `EFI VMware Virtual IDE CDROM Drive`。

---

## 二、VMware 10 项实机逐条验收清单（覆盖 M0–M7 与 M8 `e1000` NAT）

请按以下顺序在 VMware 实机中逐条核验 `7c3f3e7` 冻结终版，每项均给出明确的通过判定标准：

| 序号 | 验收项目 | 实机操作步骤 | 预期现象与通过标准 | 状态 |
| :---: | :--- | :--- | :--- | :---: |
| **1** | **双模引导、PAT WC 与启动自检** | 分别以 **UEFI（关闭 Secure Boot）** 与 **Legacy BIOS** 挂载 `build/vexel-os.iso` 开机 | 出现 Limine 3 秒引导菜单（回车立即进入）；点亮深石板 GOP 控制台，无花屏无重启；顶栏清晰显示 `MEM:<small_used>/<total>M` 与 `\| 2xBUF`（含高分辨率 `1280×1024`/`1920×1080`）；输出横幅 `VexelOS v0.7.0`、`FB cache: WC (PAT PA...)`（或不支持 PAT 时的 `inherited`）、`Storage : InitRD=... ext4=RW(...) btrfs=RO(...)` 与 `vexel> ` 提示符 | `[ ]` |
| **2** | **PS/2 键盘输入与基础 Shell** | 在 `vexel> ` 下依次键入 `ls /`、`ls /mnt/ext4`、`help`、`sysinfo`、`buddyinfo`、`slabinfo`、`mount`、`btrfs subvols`、`ext4-journal-demo`，并测试 `↑`/`↓` 历史与 `Backspace` | 键盘即时响应无丢键无连击，`ls`/`help` 等多行命令经批处理单次提交瞬时输出不卡顿，鼠标晃动不卡死键盘；`sysinfo` 显示真实 CPU 厂商、`FB Cache: WC (PAT ...)`、已用/空闲/总内存与 `PS/2_irqs > 0`；`btrfs subvols` 列出 3 项（含 `subvol_rw [rw]` 与 `snap_ro [ro]`）；`ext4-journal-demo` 全绿通过 | `[ ]` |
| **3** | **4 个 GOP HUD 面板切换与 AI-Native 遥测** | 依次按 **`F1`** -> **`F2`**（按 4 次 `[Space]` 轮换 5 个预设 VA） -> **`F3`** -> **`F4`**（按 `[C]` 切换 `LRU`/`Clock`） | 全屏零闪烁切换，右下角显示 `~5Hz \| 2xBUF (IF=1)`；F1 显示 Buddy Order 0..10、SLUB 表与 `AI-Native MM (Quota / Zero-on-Free / 2M->4K Splits / WT-MemTier)`；F2 显示 3 级 `2M HugeDemo` (`PS=1`)、`IST1 Guard` 与（挂载 e1000 时）`pci.e1000.mmio`；F3 实时任务表含 `wt-trash-gc (8/8, Q3)`；F4 显示 5 大挂载点（含 `/wt`）、Page Cache、Btrfs 子卷、`Checkouts / Denials`（含 `net=`）与审计环 | `[ ]` |
| **4** | **F3 策略热切换 `[1/2/3]` 与 PIP `[P]`** | 在 `F3:Sched/PIP` 面板依次按 **`1`**（RR）、**`2`**（MLFQ）、**`3`**（EEVDF），再按 **`P`** 触发 Mars Pathfinder PIP 对比 | 顶部 `Active Policy` 实时切换；按 `P` 后右上角卡片显示 `PIP OFF: wait=22 ticks (220ms)` vs `PIP ON: wait=2 ticks (20ms) \| ~11.0x faster`，中部甘特图同步出现琥珀色 `PipInherit` 与绿色 `PipRestore` 竖线 | `[ ]` |
| **5** | **AI-Native 旗舰闭环 `demo agent`、`bench-agent` 与 `demo workload`** | 按 `Esc` 返回 Shell，先后运行 `demo agent`、`bench-agent`、`demo workload`（可选再跑 `bench-all`） | `demo agent` 输出 `fence_masks=+1 secret_deny=+1 capmode_deny=+4 role_deny=+2 conflict_deny=+2 cow_2m_splits=+1 quota_deny=+1 zero_on_free=+13p`、零泄漏与 **`AGENT DEMO PASS`**；`bench-agent` 完整输出 `[BENCH][AGENT_B1..B4]`（B2 `4 KiB` vs `2048 KiB`，B3 四组单因子消融 `pip=16`，B4 诚实开销）且零泄漏；`demo workload` 输出 **`WORKLOAD PASS`** | `[ ]` |
| **6** | **Ring 3 CoW / Capsicum (`cap_enter`) / 故障隔离** | 在 Shell 依次输入 `exec /bin/hello.elf`、`demo cow`、`demo cap`、`demo fault`、`audit`，再按 **`F4`** 查看审计环 | `hello.elf` 返回 `0`；`demo cow` 显示父子值隔离与 `cow_pf=+3`；`demo cap` 使用唯一 `O_EXCL` scratch 验证 `EACCES`、`SYS_CAP_ENTER` (`ECAPMODE=-94` + `fork` 继承)、跨进程 `EREVOKED` 及零残留清理；`demo fault` 以 `-11 (SIGSEGV)` 终止违规进程且内核健康；Shell `audit` 与 `F4` 面板清晰显示 `CAP_ENTER`、`CAPMODE_DENY (CAPMODE_OPEN)`、`CAP_DENIED`、`CAP_REVOKE`、`CAP_REVOKED` 与 `USER_FAULT` | `[ ]` |
| **7** | **无串口 (`COM1` 缺失) 与窄屏降级** | 在虚拟机设置中确认**不添加 Serial Port** 开机启动；可选在启动/显示设置切至 `640×480` 后按 `F1`–`F4` 检查界面 | 无串口时 `sysinfo` / 横幅显示 `COM1: Absent (Safe)`，全程零卡死无延迟；`640×480` 下 4 个 Tab、`[Esc/q] Exit` 与 F3 定宽 72 列任务表（含 `TICKS`/`SWITCHES`）无重叠无溢出 | `[ ]` |
| **8** | **HUD 退出零泄漏与无键码回流** | 在 `F1`–`F4` 面板或 `F3` 按 `[P]` 试验过程中按 **`Esc`** 或 **`q`** 退出，随即检查 `buddyinfo` 并输入 `sysinfo` | 退出后 `hud_backbuf` 与临时 2 MiB 演示页全部释放回 Buddy；`vexel> ` 提示符完整恢复且**无残留 `'q'` 或历史按键回流**进命令行；`sysinfo` 正常执行 | `[ ]` |
| **9** | **M8 Intel `e1000` (`82545EM`, `0x100F`) NAT DHCP 与连通性** | 确认 VMware 虚拟网卡为 `e1000` + `NAT` 模式开机；在 Shell 执行 `net info` 与 `ping <NAT_GW>`（或 `net ping <NAT_GW>`，如 `192.168.x.2`）；按 `F2` 检查 VMA | 启动探测到 `Intel e1000 (dev=0x100f) Link: UP` 且通过 DHCP 自动获得 VMware NAT 网段 IPv4/Mask/GW/DNS；`net info` 准确显示 MAC/IP/GW/Link；`ping` 收到网关 ICMP Echo Reply 且零丢包；`F2` HUD 底部 VMA 列表出现 `pci.e1000.mmio (128 KiB, mmio)` | `[ ]` |
| **10** | **M8 `CAP_NET` 与宿主机 `llm_bridge.py` + `mini-pi`（可选联调）** | 在宿主机面向 VMware NAT 网卡地址启动 `python3 third_party/mini-pi/bridge/llm_bridge.py --mode mock --host 0.0.0.0 --port 18080`（确保宿主机防火墙放行 NAT 子网入站 18080）；若网关转发至宿主 18080 或端口映射就绪，在 VexelOS 内执行 `demo net`、`pi`、`pi diff`、`pi apply` 并按 `F4` 观察审计环 | `demo net` 验证 DNS/非法 IP/篡改白名单全拦截与 HTTP 200 OK；`pi` 完成多轮 ReAct 并拦截 `.env` (`SECRET_DENY`) 与 `1.1.1.1:80` (`NET_DENY`)；`pi diff` 显示 `M src/app.rs`；`pi apply` 原子落盘并归零 `active_tcp=0` 与 `WT-MemTier=0p` | `[ ]` |

---

## 三、3~5 分钟评审录屏演示动线建议

建议采用 `1280×800`（或宿主机 1080p 录制 VMware 窗口）按以下围绕 **AI-Native 执行闭环（`demo agent` & `bench-agent`）** 主线的紧凑节奏录制实机演示视频：

1. **0:00 – 0:30 · 引导、PAT WC 与 5 大 VFS 挂载点**：展示 VMware UEFI（无 VirtIO、单 ISO）开机 -> Limine 菜单 -> VexelOS `v0.7.0` 控制台 -> `sysinfo` 与 `mount`（说明双模混合 ISO、`FB Cache: WC (PAT)` 与包含 `/wt` 的 5 大挂载点）。
2. **0:30 – 1:40 · AI-Native 6 步旗舰闭环（`demo agent`）**：运行 **`demo agent`**，一屏展示 `Change-Time Fence` 屏蔽、Capsicum `cap_enter` + `Secret` 防外泄 + `AgentRole` 禁提权、三路哈希冲突 + `if-touched`、`2M→4K` 裂变 + 统一硬配额拦截（失控 Worker `-12`，兄弟 `0`）与 **`AGENT DEMO PASS`**。
3. **1:40 – 3:00 · 立即按 `F1`–`F4` 钻取本次闭环的白盒遥测证据**：按 **`F1`** 展示 Buddy/SLUB 与绿字 `AI-Native MM (Quota / Zero-on-Free / 2M->4K Splits / WT-MemTier)`；切 **`F2`** 展示 `2M HugeDemo` 3 级遍历；切 **`F3`** 展示 `[1/2/3]` 热切换、`[P]` `22t -> 2t` PIP 与底部 `wt-trash-gc (8/8, Q3)`；切 **`F4`** 展示 `/wt` 挂载、`Checkouts / Denials` 摘要与刚刚产生的 `SECRET_DENY` / `ROLE_DENY` / `MEM_QUOTA` / `WT_CONFLICT` 完整审计链。
4. **3:00 – 4:20 · 定量消融实测与跨子系统复核**：返回 Shell 执行 **`bench-agent`**（展示 B1 工作树加速与 `wt_apply`/`gc_drain`、B2 `4 KiB` vs `2048 KiB`、B3 四组单因子消融 `pip=16` 与 B4 诚实安全开销）与 **`demo workload`**（`WORKLOAD PASS`），收尾展示 `docs/BENCHMARKS.md` 及宿主机 `e2fsck -fn == 0` / `btrfs check --readonly == 0` 互验。

---

## 四、希冀 GitLab 正式提交核查清单

在最终封板并将代码推送至赛事指定希冀（CG / GitLab）仓库前，**必须逐项核对**以下全部条目：

### 4.1 仓库元数据规范（Web UI 核查）
- [ ] 进入希冀 GitLab 仓库 **`Settings -> General -> Naming, visibility`**：
  - **Project name** 统一展示为：**`VexelOS`**；
  - **Project description** 按赛事要求填写规范格式（包含赛道、队伍 ID `T2026102699913644`、项目简介及主要技术栈）；
  - **`Advanced -> Change path (URL slug)`**：**严禁修改**系统自动生成的原始 URL slug，以免导致赛事评测平台索引断链。
- [ ] 默认分支为 `main`，包含完整提交历史（主要特性与审查提交均遵循 `.gitmessage` 携带 `AI-Assisted` / `AI-Tool` / `AI-Scope` 三项标准合规 Trailer，少量历史单行微修提交 `43e160d`、`a60935c`、`c710406` 已在 `docs/AI_USAGE.md` 完整交叉登记）。

### 4.2 仓库文件与合规交付核查
- [ ] 根目录文件完整：`README.md`、`LICENSE`（MIT）、`Makefile`、`Dockerfile`、`Cargo.toml`、`Cargo.lock`、`rust-toolchain.toml`、`.gitmessage`；
- [ ] `docs/` 核心文档齐全且零断链：
  - `docs/DESIGN.md` 与排版核验通过的 `docs/VexelOS-系统设计文档.pdf`；
  - `docs/TEACHING_MANUAL.md`；
  - `docs/VMWARE_CHECKLIST.md`；
  - `docs/BENCHMARKS.md`（与最新冻结生产 ISO SHA-256 严格一致）；
  - `docs/DEVLOG.md`、`docs/AI_USAGE.md`、`docs/THIRD_PARTY.md`、`docs/LICENSE-DOCS.md`；
  - `docs/images/hud-f1-memory.png`、`hud-f2-vmm.png`、`hud-f3-sched-pip.png`、`hud-f4-fs-audit.png` 与 `docs/images/{vexelos-arch,ai-native-checkout-arch,m8-net-minipi-arch}.svg`（及同步的 `docs/assets/m4-hud-*.png`）全部清晰完整。
  - `third_party/mini-pi/` 离线伴生快照完整（对应 `ycyc0421/mini-pi@1be4f3c3f7e9753dc45505cecf6de748b3eba6b2`，已在 `docs/THIRD_PARTY.md` 完整登记）。
- [ ] 仓库无大体积临时构建残留（`build/`、`target/` 已在 `.gitignore` 中排除，不在版本追踪中）。

### 4.3 推送前发布构建与静态卫生检查命令（纯 HTTPS，严禁写入密码或 Token）

在准备推送的本地主仓目录运行以下**发布前构建与静态卫生检查命令**（其中第 5 步 `make verify-iso` / `make test-smoke` 会按需构建或覆盖 `build/` 下的 ISO 与冒烟产物，切勿在任何命令、脚本或 `.git/config` URL 中硬编码明文密码或私人 Access Token）：

```bash
# 1. 确认工作区干净且处于 main 分支
git status
git branch --show-current

# 2. 复核近期主要特性与审查提交均携带 3 个标准 AI 合规 Trailer（少量历史单行微修提交 43e160d / a60935c / c710406 已在 docs/AI_USAGE.md 完整交叉登记）
git log -n 10 --format="%h %s%n%(trailers:only)"

# 3. 检查工作区与追踪文件不含大体积构建产物或敏感凭据字样
#    开启 set -eo pipefail 且避免管道吞掉上游退出码；同时覆盖全仓所有被追踪文本文件（含本手册本身），
#    利用字符类拆分使命令示例自身不误报、但能捕获文档任意其他段落的真实泄漏。
set -eo pipefail
tracked="$(git ls-files -- build target)"
if [ -n "$tracked" ]; then
  echo "FAIL: build/target artifacts are tracked:" >&2
  printf '%s\n' "$tracked" >&2
  exit 1
else
  echo "OK: clean tree (no build/target tracked)"
fi

#    严格区分 git grep exit 0（命中异常）、exit 1（无匹配=通过）与 exit >= 2（命令/路径错误）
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

# 4. 确认远程地址为纯 HTTPS 且不包含内嵌凭据（推送时由交互提示或本地 credential helper 提供认证）
git remote -v

# 5. 发布前构建与全量验证（会按需构建/刷新 build/ 产物，确认冻结内核零警告且全检通过）
make verify-iso
make test-smoke
```

确认全部通过后，使用交互式 HTTPS 凭据管理执行 `git push origin main` 完成正式提交，并在希冀 GitLab 网页端抽检 `README.md`、`docs/DESIGN.md`、`docs/VexelOS-系统设计文档.pdf` 与 4 张 HUD 截图在线渲染正常。

---

*本手册依据 [CC BY-SA 4.0](./LICENSE-DOCS.md) 协议发布 · Copyright © 2026 VexelOS Team (`T2026102699913644`).*
