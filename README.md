# FerroOS v3.0.2（铁核）· 中兴 G100 系列社区固件

[![Release v3.0.2](https://img.shields.io/badge/release-v3.0.2-2563eb)][release] [![iStoreOS 25.12.6](https://img.shields.io/badge/iStoreOS-25.12.6-0f766e)](https://github.com/istoreos/istoreos) [![Linux 7.3.8](https://img.shields.io/badge/Linux-7.3.8-334155)][kmods]

**FerroOS（铁核）** 是面向中兴 ZX279133 平台 G100 系列光猫的 Rust 驱动 Wi-Fi 7 & FTTR 光路由社区固件（前身为 ZWRT G100 系列），在 LuCI 中统一管理光纤接入、ZFP V4.0 硬件转发、自适应低延迟无线、无线漫游和下联光口。

**[下载 v3.0.2][release]** · [SHA-256 校验清单][sums] · [安装与迁移](docs/INSTALL_GUIDE_ZH.md) · [OTA 更新清单][ota] · [问题反馈](https://github.com/Heroicus/ZWRT-G100S-17N3/issues)

## 选择固件

**先分 17N3 / 17N6，再用 `cat /proc/mtd` 看闪存。** 原厂看 `whole flash`：`20000000` 为 512M，`10000000` 为 256M；已迁移看 `ubi`：`1d000000` 选 512M，`0d500000` 选 256M。原厂双系统、有 `rescue` 分区或布局不符的设备不要直接升级。

### 已实机验证可刷型号

| 版本 | 适用机型与布局 | 同布局升级 | 首次迁移 |
| --- | --- | --- | --- |
| **G100S/P-17N3 512M 版本**<br>`zte,g100s-17n3` | G100S-17N3 及 512M 版 G100P-17N3<br>464M 可用单区 · compat 2.0 | [G100SP-17N3-512M-sysupgrade.bin][n3-512-bin] | [RAM 过渡包][n3-512-ram] · [指南](docs/INSTALL_GUIDE_ZH.md) |
| **G100S/P-17N3 256M 版本**<br>`zte,g100p-17n3-256m` | 256M 闪存版 G100P-17N3<br>213M 可用单区 · compat 1.0 | [G100SP-17N3-256M-sysupgrade.bin][n3-256-bin] | [RAM 过渡包][n3-256-ram] · [指南](docs/G100P_256M_PORT_ZH.md) |

### 已适配待实机反馈 / 类似芯片型号（仅建议先跑 RAM 过渡包测试）

| 版本 | 识别与布局 | 验证步骤 |
| --- | --- | --- |
| **G100S/P-17N6 512M 版本**<br>`zte,g100p-17n6` | G100P-17N6，`vid=11`，512M 闪存 / 464M 可用单区，compat 2.0。GN28L96 按对称 10G-EPON、XGS-PON、XG-PON 分别校准。 | 先按 [RAM 验证指南](docs/INSTALL_GUIDE_ZH.md#n6-transit)启动 [G100SP-17N6-512M-transit.itb][n6-ram]，核对网口 PHY、LED 与光口并验证备份，再考虑迁移至 [G100SP-17N6-512M-sysupgrade.bin][n6-bin]。 |
| 其他 ZX279133 机型 | 同一主控不代表分区、网口和光模块相同。 | 仅用本机专用的 RAM 镜像验证，不要套用上表固件。 |

**17N6 尚未完成实机验收，只建议从 RAM 启动，不写入闪存。** 17N6 和 17N3 即使容量相同也不能互刷。过渡包 `.itb` 只用于启动内存系统，不要上传到日常升级页面。

本固件专注于光路由/Wi-Fi 7/硬件转发与下联光口，**不支持也不计划适配模拟电话口（FXS/VoIP/RJ11）**。

### v3.0.2 更新（FerroOS 铁核）

- **ZFP V4.0 硬件转发引擎与原生组播卸载**：升级至 4 区 PPU IRAM 布局，保留 MT7993 Wi-Fi 7 MLO/MRU WOE 硬件卸载与 FullCone NAT 协同，新增原生 L2 桥接组播 NPU 卸载、O(1) 硬件流表容量遥测及 MT76 WCID/BA 加固。
- **纯 Rust 低延迟引擎与全链路体检**：新增 `zte-lowlat`（自适应低延迟空口 AQL `auto`/`gaming`/`throughput`、CPU0/CPU1 线程与 IRQ 隔离、MLO 单链路自动自愈）、按 DHCP 主机名自动追随 VIP（兼容 Apple 私有无线局域网地址轮换）以及 5 秒一键「全链路延迟体检」(`zte-diag`)。
- **[下联 Mini-OLT 1.244G 标准 GPON 接收修复](https://github.com/Heroicus/ZWRT-G100S-17N3/issues/12)**：对照原厂 `plat_132.ko` 补齐 `ZX279201` 标准 1.244G 上行 GPON 与 2.488G GPON-SYM 双 SerDes 配置切换。
- **FerroOS 3.0 品牌与向后兼容**：全面焕新 LuCI 界面、徽标与终端横幅，同时 100% 保留既有 UCI 键名、OTA 更新地址与签名公钥，v2.2.x / v2.3.x 设备可无感一键升级。

### 同布局升级

v2.2.0 / v2.2.1 / v2.3.0 / v2.3.1 的 17N3 设备可继续从首页发起 OTA。手动升级请先备份配置，再核对同板型 `.bin` 的 [SHA-256][sums]。

## 开源源码核心目录与文档索引

| 主题 | 源码与文档 |
| --- | --- |
| 平台与硬件 | [设备树与内核](target/linux/zte/) · [硬件档案](docs/HARDWARE_ROADMAP_ZH.md) · [01 NPU、流控与调频](docs/architecture/01-zx279133-npu-sqm-cpufreq.md) |
| 无线与漫游 | [mt76 驱动](package/kernel/mt76/) · [Wi-Fi 7 开关](docs/WIFI7_SWITCHES_ZH.md) · [MLO 与 Mesh](docs/WIFI7_MLO_MESH_GUIDE_ZH.md) · [无线实测](docs/G100_WIFI_VALIDATION_ZH.md) · [02 无线卸载](docs/architecture/02-mt7993-woe-ps-and-wifi7-mlo.md) · [04 FTTR 漫游](docs/architecture/04-fttr-roaming.md) |
| 光口与管理 | [Rust 核心](package/zte/zte-rs/) · [光猫功能验证](docs/PON_VALIDATION_ZH.md) · [03 Mini-OLT 与 10G-EPON](docs/architecture/03-zx279201-miniolt-and-10gepon.md) · [05 LuCI 界面](docs/architecture/05-luci-single-entry-and-quickstart-card.md) |
| 安装与升级 | [512M 安装指南](docs/INSTALL_GUIDE_ZH.md) · [256M 移植指南](docs/G100P_256M_PORT_ZH.md) · [07 OTA 接口](docs/architecture/07-zte-ota-api.md) · [08 升级、签名与遥测](docs/architecture/08-upgrade-and-telemetry-contracts.md) |
| 开发与验证 | [构建与迁移工具](tools/g100s-17n3/) · [自动化测试](tests/) · [补丁与软件包索引](docs/architecture/PATCH-INDEX.md) · [社区技术文章](docs/COMMUNITY-POST.md) |

## 软件源与构建

- **内核模块**：[v3.0.2 签名软件源][kmods] 仅用于匹配的固件构建。旧版设备请保留原软件源，不要混装内核模块。
- **OTA**：[更新清单][ota]与[签名][ota-sig]沿用固定地址。三种板型共用[构建流程](.github/workflows/build-istoreos-g100s.yml)，分别提供软件包清单：[17N3 512M][n3-512-pkgs] · [17N3 256M][n3-256-pkgs] · [17N6 512M][n6-pkgs]。

项目基于 [iStoreOS](https://github.com/istoreos/istoreos)、[OpenWrt](https://openwrt.org/) 和 [ZWRT](https://github.com/fxfall/ZWRT)。感谢 [Allen-1002](https://github.com/Allen-1002) 对平台、G100P 和 Wi-Fi 转发的贡献。项目按 [GPL-2.0-only](COPYING) 发布，各组件遵循各自许可。

[release]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/tag/v3.0.2
[sums]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v3.0.2/SHA256SUMS.txt
[n3-512-bin]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v3.0.2/G100SP-17N3-512M-sysupgrade.bin
[n3-512-ram]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v3.0.2/G100SP-17N3-512M-transit.itb
[n3-512-pkgs]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v3.0.2/G100SP-17N3-512M.manifest
[n3-256-bin]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v3.0.2/G100SP-17N3-256M-sysupgrade.bin
[n3-256-ram]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v3.0.2/G100SP-17N3-256M-transit.itb
[n3-256-pkgs]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v3.0.2/G100SP-17N3-256M.manifest
[n6-ram]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v3.0.2/G100SP-17N6-512M-transit.itb
[n6-bin]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v3.0.2/G100SP-17N6-512M-sysupgrade.bin
[n6-pkgs]: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v3.0.2/G100SP-17N6-512M.manifest
[kmods]: https://heroicus.github.io/ZWRT-G100S-17N3/kmods/v3.0.2/packages.adb
[ota]: https://heroicus.github.io/ZWRT-G100S-17N3/ota/latest.json
[ota-sig]: https://heroicus.github.io/ZWRT-G100S-17N3/ota/latest.json.sig
