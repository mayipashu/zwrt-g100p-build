# 按芯片与子系统划分的补丁与软件包索引（Patch & Package Index）

本索引按**硬件芯片 / 子系统**整理本仓库（`Heroicus/ZWRT-G100S-17N3`，内核 `LINUX_RELEASE:=10`）中全部核心设备树、内核补丁、无线驱动补丁、用户态软件包、构建发布工具与离线测试入口，方便开发者查阅、审计或移植到其他 `ZX279133` / `ZX279132` + `MT7993` + `ZX279201` 单板。

---

## 芯片与源码模块全景图

```mermaid
flowchart TD
    SOC["ZTE ZX279133 SoC (Cortex-A53 x2 / NPU / PON / PCIe / USB / BTTL SEC)"]
    WIFI["MediaTek MT7993-BE3600 (PCIe0 x2 Gen2 Wi-Fi 7 2.4G+5G MLO)"]
    SW["ZTE ZX279201 + UX3326S (10GBASE-R 伴生交换机 / 2.5G UNI57 / FTTR 1490nm Mini-OLT)"]
    UI["OpenWrt / iStoreOS 用户态与 LuCI (Single-Entry 控制中心 + QuickStart)"]

    SOC -->|"target/linux/zte/patches-7.3/100..436, 720..768, 984"| NPU_M["npu.ko / zte-pon / xhci / ipsec / DTS"]
    WIFI -->|"package/kernel/mac80211 + mt76/woe + hostapd + usteer"| WIFI_M["WOE PS/MLO + 802.11k/v/r 漫游"]
    SW -->|"patches 431, 433, 730, 735, 736, 747, 762, 765, 766 + zte-miniolt"| SW_M["lan1 (UNI57) + fttr0 (0x0702) + 激光安全互锁"]
    UI -->|"package/zte/* + base-files + wifi-scripts + tools/g100s-17n3/*"| UI_M["zte-core / sqm-npu / zte-pon-tools / luci-app-zte-*"]
```

---

## 1. ZTE `ZX279133` / `ZX279132` SoC 平台、外设与设备树

### 1.1 设备树与镜像定义（`target/linux/zte/`）
| 路径 | 职责说明 |
| :--- | :--- |
| `target/linux/zte/Makefile` | `KERNEL_PATCHVER:=7.3`、`LINUX_RELEASE:=10`、PPU 微码 `mcode_intel.bin` 安装入口。 |
| `target/linux/zte/files/arch/arm64/boot/dts/zte/zx279133.dtsi` | ZX279133 公共 SoC 节点、8 档 CPU OPP 表（`500..1400 MHz`）、非一致 USB2/USB3、一致 PCIe0/PCIe1、WOE、I2C/PWM/SPIFC。 |
| `target/linux/zte/files/arch/arm64/boot/dts/zte/zx279132.dtsi` | ZX279132 公共 SoC 节点（含非一致 USB2/USB3 对齐）。 |
| `target/linux/zte/files/arch/arm64/boot/dts/zte/zx279133-xgpon-onu.dtsi` | 10G XG-PON 光猫公共节点与 USB3 默认使能。 |
| `target/linux/zte/files/arch/arm64/boot/dts/zte/zx279133-zte-g100s-17n3.dts` | `G100S-17N3`（512 MiB SPI-NAND，464 MiB 单系统 UBI）主设备树：32 MiB `woe_ddr` + 18 MiB `woe_tcf`、固定轨纯时钟 `500..1200 MHz` CPUFreq（删除 `cpu-supply`、禁用 `opp-1300`/`opp-1400`/`cpu_regulator`/`pwm` 以保护 `i2c1`）、PCA9535 LED、MT7993 PCIe0 x2。 |
| `target/linux/zte/files/arch/arm64/boot/dts/zte/zx279133-zte-g100p-17n3-256m.dts` | `G100P-17N3`（256 MiB SPI-NAND）设备树，复用 `g100s-17n3.dts`（宏 `G100_FLASH_256M`）并定义 256M 专属闪存分区。 |
| `target/linux/zte/files/arch/arm64/boot/dts/zte/zx279133-zte-g100{s,p}-17n3*-migrate.dts` | 迁移过渡态 initramfs（transit）专用设备树。 |
| `target/linux/zte/image/pon-onus.mk` | 光猫机型 profile 与预装包清单（G100S/G100P 对称配置）。 |
| `target/linux/zte/zx279133/base-files/etc/uci-defaults/95-g100s-17n3-defaults` | 首启默认策略（含 `schedutil` `688128..1200000` kHz 实机烤机安全基线、网口/无线初始化）。 |

### 1.2 SoC 基础驱动与安全加速（`target/linux/zte/patches-7.3/`）
| 补丁编号 | 文件名 | 作用 |
| :--- | :--- | :--- |
| `100`–`195` | `100-clk`、`105-arm64-dts`、`110-pinctrl`、`120-gpio`、`130-pwm`、`140-watchdog`、`150-hwmon-pvt`、`160-efuse`、`170-nvmem`、`180-sfc`、`181-ssp`、`190-spinand`、`195-jffs2` | 时钟/复位、PinCtrl、GPIO、PWM DVFS、看门狗、PVT 温度、SPI-NAND 与原厂分区支持。 |
| `200`–`220` | `200-kobject`、`210-boot-slots`、`220-serial-pl011` | 双槽位 / `kernel1` 通用 rootfs 挂载与串口。 |
| `230`–`231` | `230-usb-xhci-zx279133.patch`、`231-net-usb-r8152-fix-inaccessible-urb-cleanup-and-lpm.patch` | xHCI EL1 非一致 DMA 回退、切 AXI 前 quiesce、`XHCI_SG_TRB_CACHE_SIZE_QUIRK`、`resume_quirk`；`r8152` 断连 URB 清理、`lpm_capable` LIP 门控与幂等 EP0 读重试（`#167`）。 |
| `240`–`270` | `240-serdes`、`242-pcie`、`250-mdio`、`255-i2c`、`257/258-ipsec`、`260/266/267-phy`、`262/264/265-mtd/ubi`、`270-xpcs` | PON/UNI SerDes、PCIe RC+MSI、MDIO、I2C、BTTL SEC IPsec/kTLS 硬件加密、RTL8221B/ZX279051 PHY、UBI 自动挂载。 |

---

## 2. `ZX279133` NPU 硬件转发、SQM v5 与 Netfilter

| 补丁路径 | 作用 |
| :--- | :--- |
| `target/linux/zte/patches-7.3/280-net-macvlan-offload-path.patch`、`285-net-tunnel-forward-path.patch`、`286-net-tun-npu-direct-fastpath.patch` | 扩展 macvlan、跨族隧道（4in6/SIT/GRE/WG）与 `IFF_TUN` 零拷贝 XDP 快路径。 |
| `target/linux/zte/patches-7.3/300..319-*`（`netfilter-flowtable-*`） | Flowtable 硬件流生命周期、客户端统计与配额、**`317-netfilter-flowtable-sqm-learn.patch`**（L7 DPI / ZOAF v2 / SQM 队列学习）、小包流门槛与隧道卸载。 |
| `target/linux/zte/patches-7.3/320..410-*`（`net-zx279133-npu-*`） | NPPT 接口、SE-DDR 遥测、IDM DMA、PPU 微码与表项（PLCR/NAT66）、Host L2 表、TM 8 队列 SSCH/RED、规则 API、Flowtable 卸载前端、直连 GE/多口 WAN 与 Kconfig。 |
| `target/linux/zte/patches-7.3/{425,434,435}-*.patch` | `/dev/zx279133-ctl` ioctl 接口、D-14 v2 L3 MAC 上行限速、USB WAN D-22 卸载。 |
| `target/linux/zte/patches-7.3/{721,725,727,728,732,733,734,760}-*.patch` | TX 完成批量回收、SQM 队列统计、RTL8221B SerDes/XMAC0 链路恢复、PON 整形器 RED 控制与能力对齐。 |
| `target/linux/zte/patches-7.3/761-netfilter-avoid-per-destroy-gc-rescan.patch` | 硬件流删除时跳过逐条即时 `gc_work` 全表重扫，消除高并发连接拆建 CPU 风暴。 |
| `target/linux/zte/patches-7.3/767-net-zx279133-idm-rx-page-quarantine.patch` | IDM RX `page_pool` 归属与引用计数校验（`zx279133_rx_page_is_ours()`），隔离异常陈旧页防 `vmemmap` 破坏（`#188/#189`）。 |
| `target/linux/zte/patches-7.3/768-net-zx279133-issue183-safety-fixes.patch` | Issue `#183` 精选安全修复：HTTP Host 计入 `dpi_web`、PPU 微码先对齐再校边界、`ppu_sqm_ext_active` 撤防保活与卸载撤防、`zte_nppt_{qos,tun}_op` 锁保护、`ZTE_NPU_FLOW_F_STAT_SHARED`。 |
| `target/linux/zte/patches-7.3/984-netfilter-flowtable-allow-bcm-fullcone-offload.patch` | 允许已建立永久通配 expectation 的 IPv4 UDP `"BCM-NAT"` Fullcone 流进入流表软/硬件卸载并在 GC 周期无锁续期 expectation，同时保持所有真实 ALG（FTP/SIP/PPTP 等）隔离。 |
| `target/linux/zte/zx279133/base-files/etc/hotplug.d/net/99-zte-wifi-fw4` | 动态 Wi-Fi 接口（含 MLO `zte-mld[0-9]*`）上线时触发 `fw4 reload` 流表纳管并将 PCIe/WOE IRQ 绑核至 CPU1+。 |

---

## 3. MediaTek `MT7993` Wi-Fi 7、WOE/TCF 与 MLO

### 3.1 NPU 侧 WOE / TCF 补丁（`target/linux/zte/patches-7.3/`）
| 补丁 | 作用 |
| :--- | :--- |
| `321-net-wifi-npu-direct-fastpath.patch`、`428-net-zx279133-wifi-woe-offload.patch` | Wi-Fi 入向静态钩子与 133/132 统一 `mtwifi` / WOE 硬件卸载基础框架。 |
| `740`–`746`、`748`、`750`–`753` | D-15/D-15a Wi-Fi 元数据标记、防重复发送、WCID 退役屏障、MLD 单播隔离、双频 AP MLD 绑定与回读校验。 |
| `754-net-zx279133-mld-ps-idm.patch` | 休眠终端逐 STA 精准上送至 CPU IDM Q11。 |
| `763-net-zx279133-g100s-tcf-queues.patch` | G100S 私有 18 MiB TCF 描述符池与逐 STA TCF 队列路由校验。 |
| `764-net-zx279133-ps-handoff-barrier-and-idm-headroom.patch` | 导出 IDM Q11 与 WOE `CPU_DMAD` 单调 epoch 屏障、`eth->napi` 绑定 CPU0 与 `mt7996e` 分核、IDM RED 共享阈值放宽至 `0x0c00`。 |

### 3.2 `mac80211` 补丁（`package/kernel/mac80211/patches/subsys/`）
| 补丁 | 作用 |
| :--- | :--- |
| `320-mac80211-add-AQL-support-for-broadcast-packets.patch` | 广播帧 AQL 支持。 |
| `380`–`382` | 非 MLD 站点 `assoc_link_id` 上报、AQL/PS 队列状态导出与 debugfs 原子快照。 |
| `383-mac80211-isolate-driver-ps-bursts.patch` | `ieee80211_sta_ps_hold()`：将驱动缓冲休眠突发迁出共享 FQ，避免 CoDel 误杀与跨 STA 挤占。 |
| `384-mac80211-track-ps-handoff-and-sample-slow-tx.patch` | 暴露 per-STA 排空窗口并触发低速帧 TXS 反馈。 |
| `385-mac80211-decouple-ps-wake-probe-and-pressure.patch` | `ieee80211_sta_ps_wake_state()` 解耦唤醒 TXS 探测与 `ps_aql_limit`，并暴露 `critical_pressure` 水印。 |

### 3.3 `mt76` / `mt7996e` 与 WOE 补丁（`package/kernel/mt76/`）
| 补丁 | 作用 |
| :--- | :--- |
| `package/kernel/mt76/patches/0063..0201`、`110-wifi-mt76-support-of-eeprom-file.patch`、`0172-wifi-mt7996-zte-npu-wltbl-glue.patch` | 上游 `mt76` 稳定化补丁、OF EEPROM 固件加载与 ZTE NPU WLTBL 绑定。 |
| `package/kernel/mt76/woe/patches/210..218-*.patch` | ZTE WOE 核心适配、MRU、旧版 5G 终端兼容、重关联 WCID 恢复、PTK0 后 MLD 复核、`STA_REC` 准入确认、切换信道双频退役。 |
| `package/kernel/mt76/woe/patches/219..230-*.patch` | PS 突发节流、`UNI PS_SYNC` 逐链路同步、跨链路非 AQL 计数、有界主机 TX 批次、v7 `TX_FREE` 原因码解析与 `ALL_STA` WOE 速率刷新。 |
| `package/kernel/mt76/woe/patches/231-mt76-per-sta-ps-drain-inflight-window.patch` | `def_wcid` 上每 STA 完成驱动的 `host_inflight` 排空窗口（`ps_inflight_limit` + 32 帧迟滞、`woe_budget=64`）。 |
| `package/kernel/mt76/woe/patches/232-mt76-mt7996-mlo-asymmetric-ps-and-link-select.patch` | `MT_WCID_FLAG_MLO_AWAKE` 修复非对称 MLO PS 6 Mbps 塌陷、休眠链路绕行与 5 GHz 优先选路。 |

### 3.4 `hostapd` 与 `usteer`（MLO + FTTR 802.11k/v/r 漫游）
| 路径 | 版本 / 补丁 | 作用 |
| :--- | :--- | :--- |
| `package/network/services/hostapd/` | `PKG_RELEASE:=9`；`803-hostapd-fix-80211be-build.patch`、`804-mld-legacy-roam.patch`、`805-mld-assoc-vht-noninherit.patch` | Wi-Fi 7 802.11be 编译、MLD 旧终端漫游兼容、阻断 2.4 GHz MLO 继承 5 GHz VHT 能力及 802.11k ID 51 信道报告支持。 |
| `package/zte/usteer/` | `PKG_RELEASE:=4`；`100-mld-steering.patch`、`101-fttr-intelligent-roaming.patch` | MLD 频段引导、FTTR 802.11k/v 智能漫游状态机、防乒乓与 FDB 门控驱逐。 |

---

## 4. `ZX279201` 伴生交换机、10G PON（XG-PON / 10G-EPON）与 FTTR Mini-OLT

| 补丁 / 软件包路径 | 作用 |
| :--- | :--- |
| `target/linux/zte/patches-7.3/420-net-zx279133-pon.patch`、`722-net-zx279133-l2br-epon-untagged.patch` | 原生 XG-PON / GPON / 10G-EPON Sym 内核驱动、`/dev/zte-pon` UAPI（含 9B Triple Churning、Ring 0 Q8 OAM）与无标签 EPON 硬件桥接。 |
| `target/linux/zte/patches-7.3/431-net-zx279133-10gbaser-qmg32b-companion.patch`、`433-mfd-zx279201.patch`、`{726,730,735,736,747,762}-*.patch` | `ZX279201` 伴生芯片管理、10GBASE-R D-19/D-20 卸载、`UNI57 -> lan1` 暴露、硬件校验和、SDT0 VLAN 准入、QoS/WAN 归属与 `XMAC3` PCS 重协商自愈。 |
| `target/linux/zte/patches-7.3/765-mfd-zx279201-fttr-laser-reset-and-ioctl-allowlist.patch` | 运行时 FTTR 1490nm 激光器双寄存器安全互锁（`0x030400` + `0x004400`）、复位控制与 Mini-OLT ioctl 白名单。 |
| `target/linux/zte/patches-7.3/766-net-zx279133-companion-fttr-0702-datapath.patch` | 伴生芯片 `0x0702` FTTR 下挂子光猫数据面（`fttr0`）与运行时 Mini-OLT 触发入口。 |
| `package/zte/zte-pon-tools/` (`2.1-r11`) | 上行 PON 守护进程（`zte-pond`）：v4 SeqLock SHM、XG-PON/GPON OMCI 引擎、完整 10G-EPON Sym CTC 3.0 OAM / 9B Triple Churning / 扩展变量（`c7/0001..0021`）引擎、UX3326S 状态融合。 |
| `package/zte/zte-miniolt/` (`1.0.0-r3`) | 下行 FTTR Mini-OLT 服务管理脚本、独立 ARM32 `libctsgw` Event 3 适配层与 `zte-miniolt-ctl`。 |

---

## 5. 用户态核心服务、系统加固与 LuCI 套件

| 路径 | 当前版本 | 职责说明 |
| :--- | :--- | :--- |
| `package/zte/zte-core/` | `1.3-r16` | C11 多合一控制二进制（`/usr/sbin/zte-core`）：`sqm-npu-ctl`、`sqm-npu-autorate`（含 `10000000 kbit/s` 硬件上限钳位）、`cpupin`（多线程 CPU 亲和性 + `nice` 隔离）、`npu-qos`、`pon-calibrate`（含 `bob_GN28L96_epons.bin` / `bob_GN28L96_gpons.bin`）、`sqm_hist`（无 RTC 标记兜底）、`oaf_db`（`#180` 防冲突）、`stat_scope` 共享统计标记。 |
| `package/zte/sqm-npu-policy/` | `r27` | ZOAF v2 特征源码（`signatures.src`，103 项独立应用）、编译脚本 `compile-oaf-db.py`、`sqm-npu.init`（`rc_procd`）、默认国内反射器配置及 `/etc/hotplug.d/ntp/30-sqm-npu-time-synced`。 |
| `package/zte/npu-qos/` | `r3` | NPU USCH/SSCH 整形器辅助配置。 |
| `package/zte/zx-sec-ctl/` | `1.1-r3` | BTTL SEC 队列 1 零拷贝 / `/dev/crypto` / kTLS 验证工具（含 `#155` 边界检查）。 |
| `package/zte/zte-iptv-msd/`、`zte-iptv-omcproxy/` | `1.0.0-r4` / `1.0.0-r3` | 轻量级 IPTV 组播转单播（MSD/FCC/RTSP）与纯 fw4 IGMPv2/v3 & MLDv2 代理。 |
| `package/zte/zte-fwslot/`、`zte-wlan-caldata/` | `r5` / `1.0.0-r1` | 槽位刷写工具与出厂无线校准 EEPROM 提取热插拔脚本。 |
| `package/zte/luci-app-zte-sqm/` | `2.1.0-r10` | 硬件加速与 SQM 控制页、`zte-npu-status`（688–1200 MHz CPUFreq `minfreq`/`maxfreq`、#152 区域态、`host_sync` 硬件流/ZCAM 精准解析）、`autorate` 阈值校验与待机提示、原生 iStoreOS QuickStart 应用流量卡片与 `状态 -> 应用流量`。 |
| `package/zte/luci-app-zte-pon/` | `4.0.0-r6` | 光猫管理与诊断界面、`zte-pon-mgr`（含 `symmetric_10g='1'` 覆写）。 |
| `package/zte/luci-app-zte-iptv/` | `2.0.0-r11` | IPTV 控制界面（含标签页懒加载、后台轮询暂停与 `cbi-modal`）。 |
| `package/zte/luci-app-zte-roam/` | `1.0.0-r3` | FTTR 无缝漫游可视化配置与实时客户端状态页。 |
| `package/zte/luci-app-zte-fwslot/` | `r2` | 固件槽位管理界面。 |
| `target/linux/zte/zx279133/base-files/` | — | `95-g100s-17n3-defaults`、`99-zte-wifi-fw4`（含 `zte-mld*`、`zx279133-pon` IRQ 绑核与 `g100s-lowlat reload`）、`etc/init.d/g100s-lowlat`（CPU0 控制面隔离 + MT7993 低时延 AQL，可 `stop` 零重启回退）。 |
| `package/base-files/` + `package/network/config/wifi-scripts/` | — | `/etc/board.json` 并发锁 + `fsync` + `@.model`/`@.network` 校验自愈 + preinit `jshn` 环境变量清理（`#199/#213/#218`）。 |

---

## 6. 构建、双机型迁移与离线验证体系

| 目录 / 工具 | 说明 |
| :--- | :--- |
| `tools/g100s-17n3/prepare-dual-profile.sh`、`prepare-cpufreq.sh`、`prepare-luci-wireless.sh` | 准备 `G100S-17N3`（464M）与 `G100P-17N3`（256M）双机型配置、CPUFreq init 脚本（`500–1200 MHz` + `minfreq`/`maxfreq`）及无线 MLO 安全单射频编辑补丁。 |
| `tools/g100s-17n3/g100s-migrate-464m.sh`、`g100p-migrate-256m.sh`、`mtd_{erase,write}_strict.c` | 原厂分区到单系统 UBI 的严格坏块感知迁移工具。 |
| `tools/g100s-17n3/stage-dual-release.sh`、`verify-dual-images.py` | 双机型镜像归档、签名校验、SquashFS 权限审计、FIT DTB 节点审计与离线 `migrate --check` 门禁。 |
| `tests/release/` | 发布流水线、CPUFreq 策略、LAN 默认值与无线 LuCI 补丁单测。 |
| `tests/accel/` | NPU 状态助手、前端视图、伴生口迁移、FTTR Mini-OLT 激光安全互锁、USB xHCI C 代码实跑测试、BCM-NAT/热插拔回归（`test_fullcone_offload_and_hotplug.py`）、低时延隔离与 AQL 回归（`test_lowlat_bundle.py`）、GC/IPTV 上游回归测试。 |
| `tests/pon/` | 上行 PON 协议与 `epon_oam_test.c`（socketpair 线级 CTC 3.0 + 9B Triple Churning + Port VLAN 实测）。 |
| `tests/wifi7/`、`tests/woe/` | Wi-Fi 7 MLO / 漫游前端测试与 WOE 回归测试。 |
