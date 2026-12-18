# 把中兴 FTTR 旗舰光猫变成真正的全开源 iStoreOS Wi-Fi 7 主路由：ZX279133 / MT7993 / ZX279201 五大芯片级工程突破全公开

> **开源仓库**：[Heroicus/ZWRT-G100S-17N3](https://github.com/Heroicus/ZWRT-G100S-17N3)（基于 `fxfall/ZWRT` 与 OpenWrt / iStoreOS 25.12，Linux 7.3.8 平台）
> **适配机型**：中兴 ZXEN **G100S-17N3**（512 MiB 闪存 / 464 MiB UBI）与 **G100P-17N3**（256 MiB 闪存 / 213 MiB UBI）
> **开源范围**：全部内核补丁、设备树、驱动修复、用户态工具、LuCI 前端、离线自动化测试集与本文配套的 6 份芯片级架构文档

中兴 G100S-17N3 / G100P-17N3 这类运营商 FTTR 旗舰主光猫的硬件规格极具吸引力：四核 ARM64 **ZX279133** NPU/PON SoC + 联发科 **MT7993/MT7996** Wi-Fi 7 无线方案 + **ZX279201** 伴生芯片（2.5G 电口 + 下联 FTTR 光口）+ **UX3326S** 1490nm 下联光模块。

但长期以来，「能刷进 OpenWrt」和「能作为全家主力光猫 + Wi-Fi 7 路由器 7×24 小时稳定服役」之间隔着五道硬骨头：

1. **Wi-Fi 硬件卸载（WOE）遇上手机省电休眠就丢包乱序**，Wi-Fi 7 MLO 在 2.4 GHz 休眠时甚至会拖垮到 `6 Mbps`；
2. **光猫主控 CPU 长期锁在 `500–1000 MHz`**（空闲反复跌回 `500 MHz` 拉高抖动，而盲目照搬其他机型解锁 `1300/1400 MHz` 极易触发固定供电轨掉压复位或踩到光口 `i2c-1`）；
3. **下联 FTTR 光口在开源固件里一直处于「哑巴」状态**，而直接操作 1490nm Class B+ 激光发射器又有烧模块与人眼安全红线；
4. **多 AP / FTTR 环境下终端粘连**，原厂 802.11k/v 无缝漫游能力在开源驱动里缺失关键拼图；
5. **10G-EPON 对称线路认证后无法拨号**，同时传统光猫插件页面杂乱、首页卡片劫持 DOM、缺少离线应用识别可视化。

在过去多个版本迭代（直至 `v1.4.3`）中，我们把这五块硬骨头逐一拆解到寄存器、DMA 环、协议帧和前端 ABI 层面，并把全部工程设计与补丁索引开源进仓库 `docs/architecture/`。下面按系统全景与五大突破做一次完整技术复盘。

---

## 系统全景：四颗芯片如何协同工作

```mermaid
flowchart LR
    OLT["运营商 OLT (XG-PON / GPON / 10G-EPON)"] <-->|"1270/1577nm · i2c-1 p0-8/p0-9"| SOC

    subgraph SOC["ZX279133 SoC (ARM64 + NPU PPU/TM/WOE)"]
        PON["上联 PON MAC + 硬件流表 + 8 级队列 SQM v5 / OAF"]
        CPU["4x CPU 调频 (688-1200 MHz · 固定供电轨原厂上限)"]
        WOE["WOE 硬件无线卸载引擎 (TCF Gate + PS 排空屏障)"]
        PON <--> WOE
        PON <--> CPU
    end

    SOC <-->|"PCIe + WOE D-16"| WIFI["MT7993 / MT7996 Wi-Fi 7 (160MHz / MRU / MLO · hostapd + usteer)"]
    SOC <-->|"10G USXGMII 主干 · Tag 0x0703/0x0702"| COMP["ZX279201 伴生芯片"]
    COMP <-->|"2500BASE-X"| LAN1["LAN1 2.5G 电口"]
    COMP <-->|"SPI + 双寄存器安全互锁"| MINI["UX3326S 下联光模块 · FTTR Mini-OLT (1490nm / fttr0)"]
    SOC <-->|"千兆交换"| LAN25["LAN2-LAN5 千兆口"]
```

---

## 突破一：ZX279133 NPU 硬件流控 v5、RTC-less 历史与 `688–1200 MHz` 原厂对齐变频

> 深度架构文档：[01-zx279133-npu-sqm-cpufreq.md](architecture/01-zx279133-npu-sqm-cpufreq.md)

### 1.1 实机摸底与原厂 DTB 证伪：为什么最终锁定 `688–1200 MHz` 而不是盲目超频 `1400 MHz`？

ZX279133 SoC 本身提供高达 `1400 MHz` 的 PLL 档位，但必须依赖 `PWM1`（`p0-9`）动态升压才能在 `1300/1400 MHz` 稳定工作。而在 G100S-17N3 光猫主板上，`p0-8`/`p0-9` 已分配给下联光口 `i2c-1`（`UX3326S` DDM），原厂 ZX279133 ONU 设备树也显式禁用了 `regulator@cpu`（`status = "disabled"`），核心运行在固定供电轨上——且原厂固件 `/etc/init.d/rcS` 与 `/etc/wifi_script.sh` 均把 `# cpu 1300` 注释掉并固定封顶在 `1200000 kHz`。

我们在 `v1.4.3-rc` 实机上使用「防变砖逐级升频」策略验证了这一硬件边界：

| 实机双核拷机档位（临时 sysfs） | 运行频率 | 峰值温度 (`soc-thermal`) | 光口 `i2c-0`/`i2c-1` DDM & PON O5 | 实测结论 |
| --- | ---: | ---: | --- | --- |
| `1000 MHz` 基线 | `1000000 kHz` | `49.5 °C` | 正常 / `O5` 零闪断 | PASS |
| **`1100 MHz`**（15s 双核 SHA-256） | `1100000 kHz` | `50.0 °C` | 正常 / `O5` 零闪断 | PASS |
| **`1200 MHz`**（60s 双核 SHA-256 + 16 MiB 内存拷机） | `1200000 kHz` | **`51.0 °C`**（`+1.5 °C`） | `GN28L95` & `UX3326S` 正常 / `dmesg` 0 错误 | **100% 稳过** |
| **`1300 MHz`** | — | — | `< 3 s` 瞬时掉压复位，防变砖默认配置自动恢复 | **确认硬件上限为 1200 MHz** |

基于实机与原厂 DTB 的双重证据，`v1.4.3` 正式版在设备树（`target/linux/zte/files/arch/arm64/boot/dts/zte/zx279133-zte-g100s-17n3.dts`）干净禁用 `opp-1300000000`/`opp-1400000000` 并移除虚假的 `cpu-supply`/`cpu_regulator`/`pwm`（零干扰 `p0-8`/`p0-9` 光口 `i2c-1`、零虚假电压读数），同时全链路打通 **`688–1200 MHz`**（`schedutil` 默认 `minfreq=688128`, `maxfreq=1200000`）：

- 消除空闲反复跌回 `500 MHz` 引起的延迟毛刺（实测 5s 空闲稳定保持在 `688 MHz` / `49.5 °C`）；
- 启动服务 `tools/g100s-17n3/cpufreq.init` 与 LuCI 助手 `package/zte/luci-app-zte-sqm/root/usr/sbin/zte-npu-status` 统一封顶 `1200000 kHz`，写入 sysfs 严格遵循**升频先写 `max` 后写 `min`、降频先写 `min` 后写 `max`**，防止跨区间修改被内核拒绝。

### 1.2 硬件 SQM v5、上游 `#152/#155` Autorate 实机验证与无 RTC 历史修复

- **8 级硬件优先级队列 + 103 款具名应用 OAF 特征库**（`package/zte/sqm-npu-policy/`、`package/zte/zte-core/`）：配合内核 `732` 补丁修复 PON USCH 整形时钟因子（去除仅适用于以太网 SSCH 的 `768/1000` 系数）、BDP 级队列深度限制与 Q0 控制面快通道，实机确认 `oaf.db` 生效（`301` 域名规则 / `53` 特征签名）；
- **Autorate 动态调速全面加固与实机实测**（同步上游 `fxfall/ZWRT` `#152` / `#155`）：
  - 引入每探测节点独立基线 `refl_base_rtt_us[]`、`alarm_score >= 2` 防抖、降速后 `2.5s` 排空冷却窗口，默认反射节点全面替换为国内高可用地址 `223.5.5.5 119.29.29.29 114.114.114.114`（零海外 `1.1.1.1`），`autorate_max_pct` 对齐为默认 `105%` / 上限 `120%`；
  - **实机 G100S-17N3 实测**（`48M/350M` 限速 + `seddr=true`）：15s 空闲期间 **0 误报、0 跌底**（`rtt=5.80 ms, base=5.80 ms, delta=0.00 ms`）；空闲 RTT：`G100S → 119.29.29.29` `0/50` 丢包、`p50=7.42 ms` / `p95=7.51 ms`，`G100S → Wi-Fi 7 终端` `p50=3.04 ms`；晚高峰 8 线程上行打满期间，`PPPoE 网关` 保持 **`0/40` 丢包、`p50=9.07 ms` / `p95=32.59 ms`**，Autorate 动态收敛并在负载结束后自动回满至 `idle`；
- **无 RTC 主板应用历史不落盘修复**（同步上游 `6fb6198382`）：G100S 无硬件电池 RTC，内核 `adjtimex` 长期保持 `STA_UNSYNC` 导致每日应用统计从不落盘。现新增 `/etc/hotplug.d/ntp/30-sqm-npu-time-synced` 标记回退，实机开机 NTP 同步后已自动生成标记并恢复低磨损历史落盘；
- **内核稳定性加固**：集成 `761`（避免 flowtable 销毁触发 0 延迟 `gc_work` 自旋风暴）、`767`（IDM RX `page_pool` 签名隔离防悬空页崩溃）、`768`（上游 `#183` 微码对齐越界与锁保护）及 `230`/`231`（USB xHCI 非一致性 DMA 与 `r8152` 网卡复位加固）。

---

## 突破二：MT7993 / MT7996 Wi-Fi 7 WOE 省电零丢包与 MLO 非对称省电根治

> 深度架构文档：[02-mt7993-woe-ps-and-wifi7-mlo.md](architecture/02-mt7993-woe-ps-and-wifi7-mlo.md)

### 2.1 WOE 硬件转发的 CPU 收益与「手机休眠」痛点

在 ZX279133 上启用 WOE（Wi-Fi Offload Engine，D-16 硬件发送模式）后，NPU 直接通过硬件环把下行以太网帧推给 MT7993/MT7996，无需经过主控 CPU 协议栈。我们在同版驱动、5 GHz 160 MHz 下实测 LAN1 → 无线终端 400 Mbps UDP（每轮 250,000 包，每包 1,400 B，每组 6 轮）：

| 实测指标（6 轮中位数） | WOE 关闭 | WOE 开启 | 变化 |
| --- | ---: | ---: | --- |
| 应用层实收速率 | `382.67 Mbps` | **`399.86 Mbps`** | 贴近线速打满 |
| 整机 CPU 忙碌率 | `40.76%` | **`6.72%`** | **CPU 占用骤降 83.5%** |
| 实收包数 / 发送包数 | `1,228,074 / 1,500,000` | **`1,499,922 / 1,500,000`** | 丢包率从 `18.1%` 降至 `0.005%` |

*（注：双流 HE 终端在 160 MHz 下双向 PHY 速率显示 `2401.9 Mbps`；上表为局域网无线下行实测，并非宽带或 2.5G 电口上限。）*

但早期 WOE 有一个极隐蔽的致命缺陷：当手机/平板进入 802.11 省电（Power Save）休眠，或刚唤醒正在回放主机缓存在 mac80211 的数据帧时，NPU 硬件快路径仍在源源不断地把新包直接灌进无线环——轻则导致 TCP 严重乱序重传、微信/视频卡顿，重则直接被固件丢弃。

### 2.2 根治方案：TCF 门控 + 按站点 `ps_hold` 排空屏障 + MLO 链路选择

我们跨越 NPU 驱动（`target/linux/zte/patches-7.3/763-net-zx279133-g100s-tcf-queues.patch`、`target/linux/zte/patches-7.3/764-net-zx279133-ps-handoff-barrier-and-idm-headroom.patch`）、mac80211 子系统（`package/kernel/mac80211/patches/subsys/382-mac80211-snapshot-station-aqm-on-open.patch` 至 `385-mac80211-decouple-ps-wake-probe-and-pressure.patch`）与 `mt76` WOE 补丁链（`package/kernel/mt76/woe/patches/219-mt76-throttle-hardware-buffered-ps-queues.patch` 至 `232-mt76-mt7996-mlo-asymmetric-ps-and-link-select.patch`），建立了一套完整的按站点省电状态机：

1. **按站点独立 TCF 门控与排空屏障**：站点进入 PS 时立即关闭其硬件快路径门控并切换至主机省电缓冲；站点唤醒时，通过 `ps_hold` + 排空屏障确保主机队列中更早到达的帧先发完，再重新打开 WOE 硬件快路径，彻底消除唤醒瞬间的丢包与乱序；
2. **Wi-Fi 7 MLO 非对称省电 `6 Mbps` 塌陷根治（`232` 补丁）**：双频 MLO 手机常出现「5 GHz 活跃、2.4 GHz 休眠」的非对称状态。旧逻辑会把 MLO 站点误绑到 2.4 GHz WOE 或继续向休眠的 2.4 GHz 链路发包，导致速率暴跌至 `6 Mbps`。现已严格禁止双链 MLO 站点绑定 2.4 GHz WOE，并在非对称省电时自动将主机队列导向唤醒中的 5 GHz 链路；
3. **苹果设备 AWDL 实测建议**：苹果生态设备（iPhone / Mac）在 5 GHz **信道 149** 容易因 AWDL 周期性跨信道扫描引发高抖动，推荐 5 GHz 优先使用 **信道 44 / 160 MHz**。

---

## 突破三：ZX279201 下联 FTTR Mini-OLT 点亮与 10G-EPON Sym 完整协议栈

> 深度架构文档：[03-zx279201-miniolt-and-10gepon.md](architecture/03-zx279201-miniolt-and-10gepon.md)

### 3.1 FTTR 下联 1490nm Mini-OLT：安全第一的干净开源接入

G100S-17N3 机身上的下联 FTTR 光口由 **ZX279201** 伴生芯片驱动 **UX3326S** 1490nm Class B+ 激光模块。为了让开发者能安全实验下联 FTTR 而不引入任何闭源二进制到仓库，我们构建了三层隔离架构：

1. **双寄存器激光安全互锁（`target/linux/zte/patches-7.3/765-mfd-zx279201-fttr-laser-reset-and-ioctl-allowlist.patch`）**：内核同时受控 `0x030400` 与 `0x004400` 激光控制寄存器，默认保持 `tx_disable=1`（上电不发光）；校准（读取只读 `mtd3` 原厂 LUT）全程强制关光；实测发光 `+3.52 dBm`、异常进程 `kill -9` 后 `< 2 s` 硬件关断；LuCI 诊断页内置二次确认弹窗与「紧急关激光（Laser-OFF）」按钮；
2. **独立 `0x0702` `fttr0` 数据通路（`target/linux/zte/patches-7.3/766-net-zx279133-companion-fttr-0702-datapath.patch`）**：在不影响 `0x0703` LAN1 2.5G 桥接的前提下，为下联 FTTR 建立独立的 `fttr0` 网络设备并动态接入 `br-lan`；
3. **零闭源污染的用户态桥接（`package/zte/zte-miniolt/`）**：通过开源独立编译的 ARM32 `libctsgw` 适配层与 `procd` 隔离环境变量，仅在用户本机通过 `zte-miniolt-ctl import-oem` 显式导入自有设备原厂库后才允许启用；仓库与发布镜像 100% 不含任何闭源二进制。

*(诚实边界说明：1490nm 发光、双寄存器互锁关断、`mtd3` 校准与 `fttr0` 桥接均已在 G100S 实机完成验证；由于实验台暂无物理 FTTR 从光猫，从光猫实际注册与下联业务转发待后续有实体从机复测。)*

### 3.2 根治 10G-EPON 对称线路认证后无法拨号（社区 Issue #7）

针对社区用户反馈的 `G100P-17N6`（`10gepon_sym`）在 CTC 3.0 LOID 认证通过后仍出现 `Applied 0 flow(s)` 且 PPPoE PADI 无 PADO 响应的问题，我们定位到内核已具备完整 7.3.8 10G-EPON Sym 驱动能力，但用户态 `zte-pon-tools` 缺少 4 项关键 CTC 3.0 协议实现：

- 补齐完整上游 CTC 3.0 EPON OAM 状态机（`package/zte/zte-pon-tools/src/epon_oam.c`、`main.c`、`uci_cfg.c`）：包含 `/dev/zte-pon` Ring 0 Q8 原生收发、被动 IEEE 802.3ah 发现、`0xfe` 两阶段 7 字节确认、**10G-EPON Sym 9 字节 Triple Churning 加密（`ExtOpcode 0x09` → `ZTE_PON_IOC_SET_EPON_CHURNING`）**、`ZTE_PON_IOC_SET_EPON_CTRL`（认证成功开 `WAN_EN` / 失败静默 60s）、完整 CTC 3.0 扩展变量（54B `ONU-SN`、`Cap-1/2/3`、DDM、IEEE FEC、Port VLAN `c7/0021` 与 `0x36/0x37` 上下文回显）；
- 同步补齐 `G100P-17N6` 校准文件名 `bob_GN28L96_epons.bin` 与可选 `pon.main.symmetric_10g='1'` 开关，并编写线级 `socketpair` 离线协议单测 `tests/pon/epon_oam_test.c` 全量通过（macOS + Linux 跨平台）。

*(诚实边界说明：本机测试环境为 XG-PON，该 10G-EPON Sym 修复已通过完整线级协议单测与 ARM64 musl 编译验证，最终实网 PADO 验证有待 `10gepon_sym` 社区机主测试反馈。)*

---

## 突破四：OEM 级 FTTR 802.11k/v 无缝漫游

> 深度架构文档：[04-fttr-roaming.md](architecture/04-fttr-roaming.md)

为了在多 AP / FTTR 组网中实现平滑不掉线的全屋漫游，我们在 `hostapd`（`r9`）、`usteer`（`r4`）与专属前端 `luci-app-zte-roam`（`r3`）中构建了完整闭环：

- **`hostapd` 侧**：补全 RRM 802.11k 信道报告与 `804-mld-legacy-roam.patch` / `805-mld-assoc-vht-noninherit.patch`（防止 5 GHz VHT 能力泄漏污染 2.4 GHz MLO 伙伴链路）；
- **`usteer` 侧（`package/zte/usteer/patches/100-mld-steering.patch`、`101-fttr-intelligent-roaming.patch`）**：实现 `Active → Passive → Table` 阶梯式 11k 信道测量、802.11v BTM 引导、连续拒绝退避（`btm_reject_streak`）防乒乓、以及基于网桥 FDB 校验的精准驱逐，避免误踢静止弱信号设备；
- **独立管理看板（`光猫模块 → 全光无缝漫游`）**：以 KPI 卡片呈现 11k/11v/防乒乓统计，提供节点拓扑、可搜索客户端信号列表、场景预设卡片与可折叠高级阈值。

---

## 突破五：单一入口光猫控制中心 + iStoreOS 原生首页卡片

> 深度架构文档：[05-luci-single-entry-and-quickstart-card.md](architecture/05-luci-single-entry-and-quickstart-card.md)

我们将散落在各处的光猫能力重整为统一的「**光猫模块**」（概览状态 / 光猫配置 / 硬件加速 / 全光无缝漫游 / 诊断维护），并在 iStoreOS 上实现了真正的原生体验：

- **iStoreOS 原生 `quickstart-card-v1` 首页卡片（`plugin.zte-apps`）**：放弃脆弱的 `preload/` DOM 注入，编写符合官方 ABI 的 Vue 3 ESM 只读组件 + `< 7.4 KiB` Lua 聚合后端（严格守住 `8,192 B` 响应上限）+ 幂等保留布局信封的 `99-zte-apps-card-layout`；
- **本地 99 应用 Retina 图标集**：打包为单张 `95 KiB` WebP 雪碧图（`10×10` 网格、`64×64` 单格）+ `5.1 KiB` 索引，100% 离线零 CDN、零 `innerHTML`；
- **零队列 `状态 → 应用流量` 独立视图**：剔除所有 Q0–Q7 队列噪音，用双环形图/柱状图 + 按终端抽屉直观展示全屋应用流量分布；
- **MLO 安全「编辑射频」补丁（`tools/g100s-17n3/luci-wireless-radio-edit.patch`）**：在 **网络 → 无线** 新增独立射频编辑入口，仅修改信道/频宽/功率而不误伤 MLO 托管接口，同时拦截 2.4 GHz 非法 >40 MHz 频宽；
- **LuCI 25.12 全面合规**：所有页面支持 Argon 浅色/深色主题防护、后台标签页暂停轮询（`document.hidden`）、统一 `type="button"` 与 `'cbi-modal'` 弹窗生命周期，并配套完整离线 Node.js / Python 回归套件。

---

## 完整技术文档与补丁索引

所有架构细节与可移植补丁清单均已整理在仓库 `docs/architecture/` 目录，方便其他 ZX279133 / MT7993 / ZX279201 机型开发者直接复用或移植：

| 文档 | 内容摘要 |
| --- | --- |
| [01-zx279133-npu-sqm-cpufreq.md](architecture/01-zx279133-npu-sqm-cpufreq.md) | ZX279133 NPU 数据面、SQM v5 + Autorate + RTC-less 历史、`761/767/768` 内核加固、固定供电轨 `688–1200 MHz` 变频 |
| [02-mt7993-woe-ps-and-wifi7-mlo.md](architecture/02-mt7993-woe-ps-and-wifi7-mlo.md) | MT7993/MT7996 WOE 省电休眠丢包/乱序根治（TCF Gate + `ps_hold`）、MLO 非对称省电与 AWDL 调优 |
| [03-zx279201-miniolt-and-10gepon.md](architecture/03-zx279201-miniolt-and-10gepon.md) | ZX279201 + UX3326S FTTR Mini-OLT 1490nm 双寄存器激光互锁与 10G-EPON Sym CTC 3.0 OAM 协议栈 |
| [04-fttr-roaming.md](architecture/04-fttr-roaming.md) | `hostapd` + `usteer` 802.11k/v 阶梯测量、BTM、防乒乓、FDB 驱逐与漫游看板架构 |
| [05-luci-single-entry-and-quickstart-card.md](architecture/05-luci-single-entry-and-quickstart-card.md) | 单一入口光猫控制中心、iStoreOS `quickstart-card-v1` 原生卡片、99 应用离线图标集与无线射频编辑补丁 |
| [PATCH-INDEX.md](architecture/PATCH-INDEX.md) | 按芯片与子系统分类的完整补丁与软件包总表（移植速查手册） |

---

## 快速选型、从源码构建与参与贡献

### 1. 选对固件（严禁跨板型混刷）

| 机身型号 | 闪存 / UBI | 板型标识 (`board_name`) | 兼容版本 | 迁移与刷机指南 |
| --- | --- | --- | --- | --- |
| **G100S-17N3**（含 512M 布局同款） | 512 / 464 MiB | `zte,g100s-17n3` | `2.0` | [INSTALL_GUIDE_ZH.md](INSTALL_GUIDE_ZH.md) |
| **G100P-17N3**（256M 闪存版） | 256 / 213 MiB | `zte,g100p-17n3-256m` | `1.0` | [G100P_256M_PORT_ZH.md](G100P_256M_PORT_ZH.md) |

> **切记**：首次迁移前务必完整备份原厂分区（尤其是参数分区与 BOSA/无线校准分区）到电脑并核验可读性；同布局升级请使用[对应型号](../README.md#选择固件)的 `*-sysupgrade.bin`，并通过网线操作、核对 `SHA256SUMS.txt`。

### 2. 从源码构建（双板型共用内核）

```bash
git clone https://github.com/Heroicus/ZWRT-G100S-17N3.git
cd ZWRT-G100S-17N3
set -euo pipefail
./scripts/feeds update -a
./scripts/feeds install -a
tools/g100s-17n3/prepare-cpufreq.sh
tools/g100s-17n3/prepare-luci-wireless.sh

# G100S 464M 配置示例（G100P 256M 替换为 configs/g100p-17n3-256m-istoreos-25.12.defconfig）
cp configs/g100s-17n3-istoreos-25.12.defconfig .config
make defconfig
make -j"$(nproc)"
```

本地修改后可直接运行内置离线回归套件：

```bash
python3 -B -m unittest discover -s tests/release -v
python3 -B -m unittest discover -s tests/accel -v
python3 -B tests/pon/verify.py
node tests/accel/test_home_apps.js && node tests/accel/test_view.js
node tests/pon/pages.cjs && node tests/wifi7/ui.js && node tests/wifi7/roam_ui.js
```

### 3. 致谢与欢迎反馈

本项目站在 [fxfall/ZWRT](https://github.com/fxfall/ZWRT)、OpenWrt、iStoreOS 与 `mt76` 开源社区的肩膀上构建，特别感谢所有在 Issues 中提供抓包日志、实机反馈和补丁思路的机主与开发者。

如果你正在折腾 G100S-17N3、G100P-17N3 或其他 ZX279133 / MT7993 / ZX279201 光猫，欢迎点 Star、复现构建、提交 PR，或在 [GitHub Issues](https://github.com/Heroicus/ZWRT-G100S-17N3/issues) 分享你的实机日志与测试数据！
