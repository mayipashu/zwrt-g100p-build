# ZTE ZXEN G100S-17N3 硬件逆向档案、`v1.0.0` 架构特性与后续路线图

本文档记录基于 G100S-17N3（`HW V3.0`, `vid=14`, `ZX279133` + `ZX279201` + `MT7993` + `GN28L95` + `UX3326S` + `Si32192`）真机与原厂固件逆向实测得到的硬件事实、`v1.0.0` 已落地能力，以及 FTTR 下行光口与 VoIP 语音口的后续路线图。

> **G100S-17N3 与 G100P-17N3 硬件对照**：两机型主控（`ZX279133`）、512M 内存、Wi-Fi 7（`MT7993`）、双光口（上行 `GN28L95` + 下行 `ZX279201`/`UX3326S`）及 2.5G + 千兆网口完全相同，仅板载闪存容量（512M 闪存选 `zte_g100s-17n3`，256M 闪存选 `zte_g100p-17n3-256m`，既有 OTA 文件名维持不变）与 **RJ11 语音口数量**（G100P 为 4 口、G100S 为 1 口；开源固件当前均维持 SLIC 安全复位不启用 VoIP，专项逆向评估中）不同。

---

## 一、`v1.0.0` 已落地的 5 项核心硬件与生态增强

### 1. 一机一码 MT7993 Wi-Fi 7 射频校准与原厂 MAC 提取
- **硬件实测事实**：原厂 `/dev/mtd4`（`wlan`，4 MiB）在偏移 `0x280000`（EB #10）存放只读 JFFS2 文件系统，包含每台机器产线校准的 `/caldata`（前 `7680` 字节为 MT7993 EEPROM，与通用 `mt7990_eeprom_2i5i.bin` 存在 `329` 字节差异；芯片 eFuse 仅覆盖 `8` 字节）及 `/paramtag`（`TAGH0201` 格式，tag `0x0101` / `0x0102` 为原厂 Wi-Fi MAC）。
- **实现**：[`11-mt76-caldata`](../target/linux/zte/zx279133/base-files/etc/hotplug.d/firmware/11-mt76-caldata) 在 `mt7996e` 请求 `mediatek/mt7996/g100s-17n3-eeprom.bin` 时，以只读方式挂载 `mtd:wlan`，提取 `/caldata[0:7680]` 并回填本机原厂 Wi-Fi MAC（校验非广播/非组播/非全零），原子缓存至 `/lib/firmware/mediatek/mt7996/g100s-17n3-eeprom.bin`；若读取失败则安全回退至 ROM 内置 `mt7990_eeprom_2i5i.bin`。
- **真机验证命令**：
  ```sh
  logread | grep mt76-caldata
  ls -l /lib/firmware/mediatek/mt7996/g100s-17n3-eeprom.bin
  cat /sys/class/ieee80211/phy0/macaddress
  ```

### 2. 完整 `PCA9535 @ 0x21` 指示灯映射与物理按键防抖
- **实测 GPIO 表（`vid=14`）**：
  - 按键：`KEY_RESTART`（`&gpio4 2`，低有效，60 ms 防抖）与 `KEY_RFKILL`（`&gpio4 3`，WLAN 开关，低有效，60 ms 防抖）。
  - `PCA9535 @ 0x21`（低有效）：`0=green:power`（常亮）、`1=green:pon`、`2=red:los`、`3=green:olt`（FTTR 下行光口，默认关闭）、`4=green:vpn`、`5=green:wlan`（改为 `phy0radio` 触发器，同时反映 2.4G + 5G 任一频段开启状态）、`6=green:status`、`7=red:alarm`、`10=green:lan1`、`11=green:usb`、`12=green:lan5`、`13=green:lan2`、`14=green:lan3`。
  - **严格保护项**：
    - `PCA9535 @ 0x21` Pin 15（`GPU_VERNUM` 硬件版本输入引脚）严禁驱动。
    - **`PCA9535 @ 0x22` 必须保持 `status = "disabled"`**——其承载了 U-Boot 上电锁存的 MT7993 供电轨（`WIFI_3DOT3V` / `WIFI_1DOT8V` / `WIFI_1V` / `WLAN_RESET`），Linux 探测会导致无线掉电。

### 3. 零 ABI 漂移签名在线 `kmod` 源 + 512 MiB 内存固化调优
- **为何不可开启 `CONFIG_ALL_KMODS=y`**：在 Linux `7.3.6` 上开启 `CONFIG_ALL_KMODS=y` 会连带打开 `NETFILTER_EGRESS` / `NETPOLL` / `6LOWPAN` / `MPLS`，导致内核 `sizeof(struct net_device)` 从 `2624` 膨胀至 `2688` 字节、`offsetof(struct net_device, ieee80211_ptr)` 从 `1096` 漂移至 `1112` 字节；而树外 `cfg80211.ko`/`mt7996e.ko` 若未同步单次重建会产生静默内存破坏。
- **方案**：在 `defconfig` 中关闭 `CONFIG_ALL_KMODS` 并显式禁用 5 个会改变 `struct net_device` 布局的模块与冲突的 `kmod-tun`（由 `kmod-npu-tun` 独占），精选编译 ~100 个常用 `=m` 模块（Docker `veth`/`br-netfilter`/`ipvs`/`cgroup_freezer`/`cgroup_device`、iptables/nftables/ebtables、CAKE SQM、USB 4G/5G 网卡与串口、NFSv3/v4、XFS、L2TP/PPTP 等），连同内置 `=y` 模块全部使用 ECDSA P-256 密钥签名并发布至 `gh-pages/kmods/<version>/packages.adb`。
- **5 道零漂移自动化门禁**：（1）100% `kmod-*` 依赖锁定同一 `kernel=<vermagic>`；（2）核心 `.ko` ELF `.modinfo` 校验；（3）反汇编 `cfg80211.ko:cfg80211_get_drvinfo` 验证机器指令偏移与内核头文件 `offsetof(struct net_device, ieee80211_ptr)` 逐字节一致；（4）仅用固件内置 `/etc/apk/keys/public-key.pem` 执行 `apk verify` 与离线 `apk search`（不带 `--allow-untrusted`）；（5）`SHA256SUMS.txt` 与私钥零泄露扫描。
- **512 MiB 内存固化优化**：`95-g100s-opt.conf` 固化 `nf_conntrack_max=32768`、`nf_conntrack_expect_max=2048`、`vm.vfs_cache_pressure=120`；`95-g100s-17n3-defaults` 为 `quickstart` 注入 `GOGC=35 GOMEMLIMIT=18MiB`，并在全新未配置安装时可逆关闭空闲 `samba4`/`wsdd2`/`avahi-daemon`/`dbus`/`ttyd`（用户随时可在 LuCI 一键重新开启，已自定义配置不会被覆盖）。

### 4. Wi-Fi 7 MLO 缺陷修复 + 802.11r/k/v + `usteer` + 原生 802.11s Mesh
- 修复 `wifi-scripts` 两处上游缺陷（`hostapd.uc` 扩展特性掩码 `|`→`&`、`common.uc` 丢失 `return wdev_create(...)` 错误返回）。
- 内置 `usteer` + `luci-app-usteer`（中文）+ `hostapd-utils`，保留 `wpad-openssl` 全功能超集（含 802.11s/SAE/OWE/DPP/11be/11r/k/v）。详见 [Wi-Fi 7 MLO 与 Mesh 指南](WIFI7_MLO_MESH_GUIDE_ZH.md)。

### 5. FTTR 下行光口 Phase 1 安全遥测与光功率可见性
详见下方第二章。

---

## 二、FTTR 下行光口（`ZX279201` Mini-OLT + `UX3326S`）硬件真相与路线图

### 2.1 已验证硬件架构（实机探测 + 原厂驱动逆向）
G100S-17N3 的下行光口**不是普通点对点（P2P）以太网光口**，而是一颗完整的 **P2MP GPON-SYM（2.5G 下行 / 2.5G 上行）Mini-OLT**：

1. **`ZX279201` 协处理器（`chip_id = 0x201d0000`，"HOL V2 mini-olt"）**：
   - 通过 `ZX279133 XMAC0 ↔ 10GBASE-R` 骨干与主芯片互联，控制面走 `SSP0 @ 0x14f05000`（25 位字地址 SPI，已由 `npu.ko` 的 `eth->zx279201_lock` 独占保护）。
   - 内部 `BRIDGE (0x050000)` 通过 **4 个私有 TPID** 复用 10G 骨干：
     - `0x0701`：`mini-olt`（G.988 OMCI 控制通道）
     - `0x0702`：`fttr0`（从光猫以太网数据 + 16 位 GEM Port ID）
     - `0x0703`：`lan1`（2.5G 电口 RTL8221B，**现已稳定工作**）
     - `0x0704`：`lcbus`（片间控制/环回）
   - 下行 PON SerDes（`0x060000`）后级为完整硬件 P2MP PON OLT MAC（`0x030000..0x030d57`：`GREG`/`GPON_URX_SYM`/`GPON_DTX`/`TDBA`/`ODBA`）与 `PUB`/`URSM`（`0x040000`）；内部不含第三个 XMAC（无 P2P 光以太网 MAC）。
   - 内部 SPI GPIO（`0x000038`/`0x00003c`）：Pin 2 = `PON_ABS_SFP`（输入），Pin 6 = `BOB_CHIP_RESET`（低有效复位）；激光总控 `TXDisable` 位于 `0x004400` bit 0（`1` = 关闭 1490 nm 激光，`0` = 开启）。
2. **`UX3326S` 下行 OLT BOSA 光模块（`/dev/i2c-1`，7 位地址 `0x60`）**：
   - 真机实测 `i2c-1` 仅 `0x60` 应答（`0x50`/`0x51` 物理不存在）。
   - 每台机器的一机一码出厂校准文件 `/bob_ux3326s.bin`（`5744` 字节，末尾 4 字节为 IEEE 802.3 CRC32 LE）已存于原厂 `mtd3`（`parameter tags`）分区中，固件无需分发任何闭源固件块。

### 2.2 `v1.0.0` Phase 1 已交付内容（激光安全默认关闭）
- **内核补丁 `431-net-zx279133-zx279201-fttr-telemetry.patch`**：在 `npu.ko` 新增 `zx279201_fttr` 只读 sysfs 与受门禁保护的 `zx279201_fttr_ctrl`；默认模块参数 `npu.zx279201_fttr_ctrl_en=0`，内核层面拒绝打开 1490 nm 激光（`tx_disable=0` 返回 `-EPERM`），仅允许紧急关光（`tx_disable=1`）。
- **用户态 `ux3326s_fttr` 模块**：集成进 `zte-ponctl`（`zte-ponctl status-json` 新增 `fttr` 对象；新增 `zte-ponctl fttr-status` 与按需手动校准 `zte-ponctl fttr-calibrate <bob_ux3326s.bin>`）；未校准 POR 状态自动屏蔽原始 ADC 噪声为 JSON `null`，杜绝虚假光功率读数；校准前后双次强制锁定 `tx_disable=1`。
- **LuCI 界面**：在 **光猫模块 → 概览状态** 新增 RewampUI 风格「FTTR 下行光口与 Mini-OLT 遥测」卡片（非 FTTR 机型自动隐藏）。

### 2.3 FTTR 后续路线图（Phase 2 & Phase 3）
- **Phase 1.1（后续小版本）**：在 `110-pinctrl-zx279133.patch` 补齐显式 `i2c1` pinmux（`p0-8`/`p0-9`），并通过光功率计实测校验 `bob_ux3326s.bin` 校准期间激光保持暗态与 `ZX279201` 芯片温度转换公式。
- **Phase 2 — 内核 Mini-OLT 数据面（3–5 周）**：在 `npu.ko` 移植 `mode_gpon_syn_cfg_201`（86 次 SPI 写初始化 PON SerDes）、启用 4-TPID 骨干复用、暴露 `mini-olt`（`0x0701`）与 `fttr0`（`0x0702` + 按 MAC 学习 GEM 映射 + P2MP 广播复制 + NPU `SDT_NO_MINIOLT` 硬件卸载）及突发 RSSI 触发器（`0x03022d`）。
- **Phase 2 — 控制面双路线**：
  - **路线 A（`v1.2.x` 混合兼容层，4–6 周）**：利用内核已启用的 `CONFIG_COMPAT=y` + `/dev/peripheral` ioctl 兼容垫片 + 用户自行从本机原厂 `kernel2` 提取的隔离 ARM32 运行时（`/opt/fttr-compat/`，不随开源固件分发），快速拉起中兴 FTTR 从光猫。
  - **路线 B（`v2.x` 全开源 `zte-minioltd`，3–6 个月）**：基于已逆向的 2,699 个寄存器映射表，纯开源实现 GPON-SYM OLT PLOAM 测距/DBA 与 G.988 OLT OMCI 主控，内存占用 <8 MiB。
- **Phase 3**：从光猫二层桥接上线后，通过 `usteer` / 802.11r/k/v 或逆向 VLAN 4090 配置同步协议实现主从 Wi-Fi 统一漫游。

---

## 三、VoIP / RJ11 语音口（FXS / SLIC）逆向档案与暂缓说明

### 3.1 已验证硬件事实
- **G100S-17N3 与 G100P-17N3 语音口数量差异**：G100S-17N3（`vid=14`）物理具备 **1 路 RJ11 FXS 电话口**，核心芯片为 **Silicon Labs / Skyworks `Si32192` Rev C**（单通道 LCQC 电容升压 ProSLIC，Direct Reg 0 实测回读 `0xaa`）；同系列 **G100P-17N3 物理具备 4 路 RJ11 语音口**（两机型主控、512M 内存、Wi-Fi 7、双光口及 2.5G + 千兆网口完全相同，仅板载闪存 512M/256M 与 RJ11 语音口数量不同）。
- 通过 Silicon Labs 3 线 **ISI** 接口（`p0-1`/`p0-3`/`p0-4`）连接至 SoC 的 **`tdm@0x14f08000`（`tdm1`，200 Hz / 5 ms 中断）** 与 **`ssp@0x14f06000`（`ssp1`，`spi->mode = 0x2000` ISI 帧格式）**；硬件复位脚 **`SLIC_RST = &gpio4 4`（raw GPIO 68）**，无独立中断脚。
- **ZX279133 无内置 VoIP 硬件 DSP 核**；原厂语音编解码与 RTP 媒体面（`voip_codec.ko` / `dsp_dev.ko` / `kudp.ko`）全部运行在 ARM Cortex-A53 CPU 软件层。

### 3.2 为何不在 `v1.0.0` 中强行启用 VoIP（两大硬性阻断）
1. **SoC TDM/ISI 控制寄存器未公开且内置于加密原厂内核**：`zx27913x-tdm`（`0x14f08000`）DMA/ISI 帧引擎与 `zx27913x-ssp` 的 `0x2000` ISI 私有模式均静态编译在加密原厂 `vmlinux` 内，尚无 Linux 7.3.6 开源驱动。
2. **高压升压硬件损坏风险**：`Si32192` 无 Linux 主线或 DAHDI 开源驱动，其内部 LCQC DC-DC 升压电路需产生 **`-70 V` ~ `-106 V`** 馈电/振铃高压，依赖 Skyworks NDA ProSLIC API v9.0.0 专用 RAM 补丁（`si3219xPatchRevALCQC`）与校准时序；错误写入升压寄存器存在永久烧毁 SLIC/MOSFET 的硬件风险。

### 3.3 当前建议与安全策略
- 开源固件当前在 G100S-17N3 与 G100P-17N3 上均维持 `SLIC_RST`（`&gpio4 4`）安全复位低电平、不启用 VoIP（专项逆向评估中），绝不无文档盲写高压外设。
- 如确需使用运营商固话/IMS 语音，推荐使用外置标准 SIP 语音网关（如 Grandstream HT801 / HT802 接 LAN 口），配合主路由原生 VoIP/IMS VLAN 路由即可零风险稳定使用。
