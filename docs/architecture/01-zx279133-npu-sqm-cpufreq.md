# ZX279133 NPU 数据面、硬件 SQM v5 与固定供电轨 CPUFreq 架构

本文档面向参与中兴 `ZX279133`（含 `G100S-17N3` 512 MiB / `G100P-17N3` 256 MiB 及同平台单板）OpenWrt/iStoreOS 移植与调优的开发者，系统梳理 SoC 硬件转发面（NPU/PPU/SE-DDR/TM/IDM/WOE）、硬件 SQM v5 与 OAF v2 DPI 架构、`v1.4.x` 关键稳定性修复，以及与原厂硬件供电轨对齐的 `688–1200 MHz` CPUFreq 与光口 `I2C1` 引脚保护设计。

---

## 1. ZX279133 NPU 硬件数据面总览

`ZX279133` 是一颗面向 10G PON + Wi-Fi 7 FTTR 主网关的高集成度双核 ARM Cortex-A53 SoC，内部集成了可编程包处理引擎 **PPU**、硬件查表/限速引擎 **SE/ZCAM/SE-DDR/PLCR**、8 队列硬件调度与缓存管理引擎 **TM（USCH/SSCH + BMU/RED）**、CPU 收发 DMA 引擎 **IDM**，以及面向 PCIe Wi-Fi 芯片的硬件无线卸载引擎 **WOE/TCF**。

```mermaid
flowchart LR
    subgraph Ingress["物理入向端口"]
        PON["10G PON MAC (XG-PON / 10G-EPON)"]
        XMAC["XMAC0/XPCS0 (2.5G RTL8221B / ZX279201 Conduit)"]
        SMAC["SMAC0..3 (4x 1GbE / USB-WAN D-22)"]
        WIFI_RX["MT7993 PCIe RX (WOE / D-15 Uplink)"]
    end

    subgraph NPU["ZX279133 硬件转发流水线"]
        PPU["PPU 微码引擎 (SRAM 扩展指令槽 D-04..D-22)"]
        SE["SE 查表引擎 (ZCAM + SE-DDR 4K 流表 + 2028-bucket PLCR)"]
        TM["TM 队列与调度 (USCH/SSCH 8 队列 SP/DWRR + BMU/RED)"]
    end

    subgraph Host["Linux 内核与控制面 (Cortex-A53 x2)"]
        IDM["IDM DMA 引擎 (CPU0 eth->napi + Page Pool 隔离)"]
        NF["Netfilter Flowtable + nf_flow_table_sqm (L7 DPI)"]
        CTL["/dev/zx279133-ctl + /dev/zx279133-seddr (zte-core)"]
    end

    subgraph Egress["硬件直通出向"]
        WOE_TX["WOE / TCF (32 MiB DDR + 18 MiB 私有 TCF 描述符池)"]
        WIRE_TX["PON T-CONT / XMAC0 (ZX279201 UNI57/FTTR) / SMAC"]
    end

    PON --> PPU
    XMAC --> PPU
    SMAC --> PPU
    WIFI_RX --> PPU
    PPU <--> SE
    PPU -->|"首包/慢路径/DPI 探测/PS 上送 (Q11)"| IDM
    IDM <--> NF
    NF -->|"硬件流表下发 & 队列标记"| CTL
    CTL --> SE
    CTL --> TM
    PPU -->|"快路径硬件卸载"| TM
    TM --> WOE_TX
    TM --> WIRE_TX
```

### 核心内核模块与职责边界

| 层次 | 源码补丁（`target/linux/zte/patches-7.3/`） | 核心职责 |
| :--- | :--- | :--- |
| **核心接口与 SE-DDR** | `320-net-zx279133-npu-interfaces.patch`、`325-net-zx279133-npu-seddr.patch` | 定义 NPPT 硬件抽象边界与 SE-DDR 共享遥测页（`/dev/zx279133-seddr`，魔数 `ZSQM`）。 |
| **IDM DMA 与端口** | `330-net-zx279133-npu-datapath.patch`、`405/406`、`725/730/735/736` | 管理 IDM RX/TX 环、Page Pool、XMAC/SMAC 以及 `ZX279201` 伴生交换机 `UNI57`（对外暴露为 `lan1`，底层 conduit 隐藏为 `eth0`）。 |
| **PPU 微码与表项** | `340-net-zx279133-npu-tables.patch`、`350`、`370`、`431`、`434` | 加载 `mcode_intel.bin`，动态挂载 PPU SRAM 扩展程序（如 SQM D-07、L2BR D-13/D-13u、MAC 限速 D-14、Wi-Fi D-15/D-15a、伴生 10GBASE-R D-19/D-20、USB WAN D-22）。 |
| **TM 硬件 QoS** | `360-net-zx279133-npu-qos.patch`、`727`、`732` | 控制 SSCH/USCH 8 队列（Q0..Q7）Strict Priority / DWRR 权重、端口整形器及 RED 缓存阈值。 |
| **Flowtable 卸载前端** | `300/310/316/317/318/319`、`380-net-zx279133-fnoffload.patch`、`425` | 衔接 Linux `nf_flow_table`、`nf_flow_table_sqm` DPI 分类器、硬件 ZCAM/DDR 流生命周期与 `/dev/zx279133-ctl` ioctl 接口。 |
| **Wi-Fi WOE / TCF** | `428`、`740..754`、`763`、`764` | 实现 `MT7993` 双频 / MLO 硬件直通、私有 TCF 描述符池与 PS 交接屏障（详见 [02-mt7993-woe-ps-and-wifi7-mlo.md](./02-mt7993-woe-ps-and-wifi7-mlo.md)）。 |

### 伴生交换机 `ZX279201` 与 `lan1` 端口抽象

在 `G100S-17N3` / `G100P-17N3` 上，`ZX279133` 的 `XMAC0/XPCS0`（10GBASE-R）连接至伴生芯片 `ZX279201`，而面板上的 2.5GbE RJ45 口挂接在 `ZX279201` 的 `UNI57`（经 `RTL8221B` PHY）。
- `431` + `730` + `736` + `747` 将 `UNI57` 抽象为标准用户网口 `lan1`，把原始 `XMAC0` conduit 收口为内部口 `eth0`，并保证 SDT0 VLAN 出向位图与 QoS/WAN 状态统计均锚定在 `lan1`。
- `762-mfd-zx279201-recover-g100-rj45-pcs-on-reconnect.patch` 解决了 `RTL8221B` 拔插重协商后 `ZX279201 XMAC3` PCS 失锁导致 `lan1` 假在线的问题。

---

## 2. 硬件 SQM v5、ZOAF v2 DPI 与 C11 Autorate

与传统在 CPU 上运行 `fq_codel` / `cake`（在双核 A53 上千兆转发即打满 CPU）不同，本固件采用 **“首包 CPU 轻量识别 + 稳态全硬件 8 队列调度/限速 + 零 fork C11 闭环调速”** 架构：

```mermaid
flowchart TD
    PKT["新连接前 1..4 个数据包"] --> DPI["nf_flow_table_sqm.c (内核 L7 DPI)"]
    OAF_DB["/usr/share/sqm-npu/oaf.db (ZOAF v2 二进制特征库: 129 应用 / 301 域名 / 53 签名)"] -->|"sqm-npu-ctl 加载"| DPI
    CUSTOM["/etc/sqm-npu/custom_oaf.cfg (用户自定义规则)"] -->|"高优先级 Pass 1"| DPI

    DPI -->|"TLS SNI / HTTP Host / L7 签名匹配"| MARK["写入 ct->mark (Queue Q0..Q7 + PINNED/FAST + AppID/CatID)"]
    MARK --> OFFLOAD["zx279133-offload.c 下发硬件流表 (ZCAM/SE-DDR + PLCR 限速桶)"]
    OFFLOAD --> HWQ["TM 8 队列硬件调度 (高优交互/游戏 vs 常规 vs 批量下载)"]

    subgraph Auto["zte-core 多合一 C11 守护进程 (sqm-npu-autorate)"]
        SEDDR["零拷贝 mmap /dev/zx279133-seddr (硬件实时吞吐遥测)"]
        PING["多反射器并发 IPv4/IPv6 ICMP (默认 223.5.5.5 / 119.29.29.29 / 114.114.114.114)"]
        CTRL["逐反射器基线 RTT + alarm_score>=2 + 2.5s 排空冷却"]
        SHAPER["ioctl ZTE_NPU_CTL_IOC_QOS_OP 动态调整硬件整形器"]
    end

    SEDDR --> CTRL
    PING --> CTRL
    CTRL --> SHAPER
    SHAPER --> HWQ
```

### 2.1 ZOAF v2 特征库与 103 项细分应用识别
- 编译工具链：`package/zte/sqm-npu-policy/scripts/compile-oaf-db.py` 在构建期将 `package/zte/sqm-npu-policy/src/signatures.src` 编译为紧凑二进制 `/usr/share/sqm-npu/oaf.db`（当前 8,876 字节，包含 129 项内置应用条目——其中 103 项独立精细应用、301 条域名后缀与 53 条载荷签名）。
- 加载与映射：`package/zte/zte-core/src/oaf_db.c` 解析 `oaf.db` 与 `/etc/sqm-npu/custom_oaf.cfg`，通过 `ZTE_NPU_CTL_IOC_SQM_CMD` 批量下发至内核，同时生成 tmpfs 目录映射 `/tmp/run/sqm-npu-apps.json` 供 LuCI 展示。
- `#180` 自定义 AppID 防冲突：`oaf_db.c` 引入 `catalog_has_appid()` 并在 `50000..65534` 区间安全分配自定义 ID，同时过滤 `aid == 0U` 的无效条目，防止自定义规则覆盖内置应用元数据。
- 服务热重载：`package/zte/sqm-npu-policy/files/sqm-npu.init` 使用 `rc_procd` 正确接管 `reload_service`，避免 UCI 变更后配置未生效或残留旧策略。

### 2.2 `#152` / `#155` Autorate 抗抖动与防误降速机制
源码位于 `package/zte/sqm-npu-policy/src/sqm-npu-autorate.c`（以 multicall 形式编译进 `package/zte/zte-core` `/usr/sbin/zte-core`）：
- **去除海外默认反射器**：全面替换 `1.1.1.1`，默认使用国内低延迟双线反射器 `223.5.5.5 119.29.29.29 114.114.114.114`，防止国内线路偶发绕路导致上行/下行带宽误压低。
- **逐反射器独立基线 RTT（`refl_base_rtt_us[]`）**：不再把所有反射器混算单一基线，避免某一 DNS 节点路由抖动拖累整体判断。
- **多点共识降速（`alarm_score >= 2`）与排空冷却（`last_cut_ns` 2.5 s）**：要求至少 2 个独立反射器同时出现 OWD/RTT 飙升或连续超时（`consec_timeouts`）才触发降速，并在降速后施加 2.5 秒排空冷却窗口，彻底消除连续雪崩式砍带宽。
- **动态上探余量（`autorate_max_pct`）**：`package/zte/zte-core/src/sqm_ctl.c` 与 LuCI 统一默认 `105%`、范围 `10..120%`，允许宽带运营商存在小幅冗余余量时充分跑满。
- **原子历史刷新（`hist-flush --if-active`）**：`sqm-npu-autorate` 触发强制落盘时委托给 `sqm-npu-ctl hist-flush --force --if-active`，按规范锁顺序（`ctl.lock -> hist.lock`）执行，避免 multicall 与独立模式下的 AB-BA 死锁。

### 2.3 无 RTC 单板的 SQM 日报历史持久化（`6fb6198382`）
- **根因**：`ZX279133` 光猫板卡无独立硬件 RTC 电池，系统启动依赖 `sysfixtime` 粗调时间后由 BusyBox `sysntpd` 通过 `settimeofday()` 步进校时，但 Linux 内核 `adjtimex().status` 中的 `STA_UNSYNC` 标志位可能长期不清除，导致 `sqm_hist_clock_synced()` 与 `hist_clock_is_synced()` 永远拒绝写入 `/etc/sqm-npu/history/*.zbh`。
- **修复**：
  - 新增 `package/zte/sqm-npu-policy/files/etc/hotplug.d/ntp/30-sqm-npu-time-synced`，在 `sysntpd` 完成校时回调时在 tmpfs 写入 `/var/run/sqm-npu-time-synced`（`SQM_HIST_NTP_MARKER`）。
  - `package/zte/zte-core/src/sqm_hist.c` 与 `sqm-npu-autorate.c` 保持 `adjtimex()` 为首要信源，并在时间处于 `2024-01-01..2100-01-01` 合理窗口且 tmpfs 标记存在时允许落盘；重启后标记自动清空，未联网校时绝不会污染或误删历史 `.zbh` 文件。

---

## 3. 关键内核与系统级稳定性加固

| 补丁 / 模块 | 解决的根因问题 | 技术实现要点 |
| :--- | :--- | :--- |
| **`761-netfilter-avoid-per-destroy-gc-rescan.patch`** | 硬件流删除时触发 `nf_flow_table` GC 立即全表重扫，高并发连接拆建时引发 CPU 软中断/workqueue 风暴。 | 硬件流 offload 删除后跳过每条一次的即时 `gc_work` 立即重调度，由周期 GC 批量回收并保持 teardown 竞态安全。 |
| **`767-net-zx279133-idm-rx-page-quarantine.patch`** | IDM RX 页面映射表出现陈旧/异常 DMA 条目时，直接调用 `page_pool_put_full_page()` 会破坏非本池页面或 buddy 页的 `vmemmap`。 | 新增 `zx279133_rx_page_is_ours()` 校验 `page_pool_page_is_pp()`、归属池（`eth->rx_page_pool` / `eth->lan_rx_page_pool`）及 `pp_ref_count >= 1`，在 RX 取出与拆卸路径中隔离异常页并限频告警。 |
| **`768-net-zx279133-issue183-safety-fixes.patch`** | 综合修复 5 类内核安全与统计缺陷（上游 `#183` 精选适配）：<br>1. HTTP Host 命中误计入 `dpi_sni`；<br>2. PPU 微码头部 `first` 未对齐即校边界可能越界读最多 24 B；<br>3. PC 2334 SQM 钩子撤防失败后错误清零 `ppu_sqm_ext_active`，且 `hardware_unprepare`/`mcode_restore` 未先撤防；<br>4. `zte_nppt_qos_op`（`QUEUE_SPLIT`）与 `zte_nppt_tun_op`（`SET_CMD`）释放 `np->access` 后解引用 `eth`；<br>5. 共享 `stat_group` 流统计在连接表重复累加。 | 1. `nf_flow_table_sqm.c` 区分 `dpi_web` 与 `dpi_sni`；<br>2. `zx279133-np.c` 先 `ALIGN(first, 4)` 再校验 `first * 8 + 16 <= fw->size`；<br>3. `zx279133_ppu_sqm_hooks_set()` 失败保活并在卸载/恢复前撤防；<br>4. 全程持 `np->access`，严格遵守 `rtnl_lock -> np->access -> datapath_lock` 锁序；<br>5. UAPI 新增 ABI 兼容标志 `ZTE_NPU_FLOW_F_STAT_SHARED`（`BIT(5)`），`sqm_ctl.c` 输出 `"stat_scope": "group"\|"flow"`。 |
| **`230-usb-xhci-zx279133.patch` + `231-net-usb-r8152-...patch` + `zx279132.dtsi`** | 在 EL1 安全启动锁定 `CCI-400 S2`（`0x01903000` RAZ/WI）的 `ZX279133s` 上，xHCI 若使用 `dma-coherent` + `0x20022002` 会导致 USB3 SuperSpeed Bulk-IN 挂死（`HC died`）。 | 1. USB2/USB3 DT 统一采用软件非一致 DMA（`0x00020002`，绝不动 `pcie0`/`pcie1` 的 `dma-coherent;`）；<br>2. 若外部 DTB 声明 `dma-coherent` 但 CCI S2 不可验证，强制回退 non-coherent 并在切换 AXI 前 quiesce xHCI 控制器；<br>3. `xhci_plat_zx279133/132` 启用 `XHCI_SG_TRB_CACHE_SIZE_QUIRK` 与 `resume_quirk`；<br>4. `r8152` 按 `lpm_capable` 门控 `EN_XG_LIP\|EN_G_LIP`，并在瞬态总线错误时对幂等 `USB_DIR_IN` 控制读重试一次。 |
| **`base-files` + `wifi-scripts` 掉电加固** | UBIFS 异常断电可能回放 rename 却丢失未刷盘页，导致 `/etc/board.json` 变成 0 字节或截断；此外 preinit `10_indicate_preinit` 泄露未清理的 `jshn` 环境变量，使首启 `board_detect` 写出 6 字节 `{}`。 | 引入 `/var/lock/board_json.lock` 并发锁、`@.model` + `@.network` 结构校验、`fsync` 临时文件与父目录、`10_indicate_preinit` 退出前 `json_cleanup()`、`board_detect` 清理继承的 `J_*/JSON_*` 环境变量，以及 `wifi-detect.uc`/`utils.uc`/`mac80211.uc`/`iwinfo.uc` 自愈逻辑（同时保留 iStoreOS `/lib/board/init.sh` 与 G100S 无线默认策略）。 |
| **`984-netfilter-flowtable-allow-bcm-fullcone-offload.patch`** | 开启 Broadcom 风格 Fullcone NAT（`fullcone=2`，`982` 补丁）后，所有 IPv4 UDP 伪装流都会挂载一次性 `"BCM-NAT"` helper 扩展（`NF_CT_EXT_HELPER`），被 `nft_flow_offload_eval()` 无条件拦截，导致游戏/QUIC/音视频等 100% IPv4 UDP 流量无法进入硬件与软件流表卸载。 | 1. 在 `nft_flow_offload.c` 新增 `nft_flow_offload_helper_allowed()`，仅对已确认且存在有效永久通配 expectation（本流或同 LAN 套接字兄弟流）的 IPv4 UDP `"BCM-NAT"` 流放行流表卸载，所有真实 ALG（FTP/SIP/PPTP/H323/TFTP 等）保持严格禁止；<br>2. 在 `nf_flow_table_core.c` GC 周期中为在途卸载的 `"BCM-NAT"` 流无锁续期未过期的永久 expectation（防长会话 240s 后失效），零结构体 ABI 变更。 |
| **`99-zte-wifi-fw4` MLO 热插拔与 `sqm-npu-autorate` 10G 封顶** | 1. `99-zte-wifi-fw4` 仅匹配 `phy*-ap*/phy*-sta*/wlan*`，漏匹配 Wi-Fi 7 MLO 接口 `zte-mld0`，导致纯 MLO 重载或冷启时跳过 `fw4 reload` 与 PCIe/WOE IRQ 绑核；<br>2. `sqm-npu-autorate` 上浮 `base * max_pct / 100` 时未封顶至内核硬上限 `10000000 kbit/s`，满 10G 配置配合 `max_pct > 100` 会触发 `-EINVAL`。 | 1. `99-zte-wifi-fw4` 新增匹配 `zte-mld[0-9]*`；<br>2. `sqm-npu-autorate.c` 增加 `NPU_QOS_MAX_RATE_KBPS`（`10000000U`）边界钳位（`base`/`max`/ioctl 写路径同步封顶）。 |
| **`package/zte/zx-sec-ctl/` (`r3`)** | 硬件 BTTL SEC 压测未校验 `max_batch`/`max_op_len`/`slot_size`/`arena_size`。 | 增加完整参数与槽位边界校验，避免越界访问 WC 共享内存区。 |

---

## 4. 固定供电轨 `688–1200 MHz` CPUFreq 与光口 `I2C1` 引脚保护

### 4.1 原厂 DTB 剖析与 `1300 MHz` 掉电根因（实机验证）

在公共 SoC 设备树 `target/linux/zte/files/arch/arm64/boot/dts/zte/zx279133.dtsi` 中，继承自路由器平台的 `cpu_opp_table` 共有 8 档频率（`500..1400 MHz`），并关联了 `cpu_regulator`（`pwms = <&pwm 1 1600 0>`，即 `PWM1`）。但在 **光猫 / FTTR 硬件（`G100S-17N3` / `G100P-17N3`）** 上，我们结合未加密的原厂 `ZX279133` ONU DTB、pinctrl 寄存器映射、原厂启动脚本与实机逐档压测，确认了完整的物理真相：

1. **引脚与 PWM 通道映射（`110-pinctrl-zx279133.patch`）**：
   - `ZX279133` 的 4 路 PWM 引脚为 `p0-8`（`PWM0`，mux=1）、**`p0-9`（`PWM1`，mux=1）**、`p0-12`（`PWM2`，mux=2）、`p0-13`（`PWM3`，mux=2）。
   - 在 `G100S-17N3` 上，`p0-8` / `p0-9` 物理连接至下行 FTTR 光模块 `UX3326S` 的硬件 `I2C1`（`14f04000.i2c`，`0x60`），**并非 `PWM1` 调压反馈**。
2. **原厂 ONU 设备树与固件实证**：
   - 原厂 `ZX279133` ONU DTB 中 `regulator@cpu` 显式设为 `status = "disabled"`，且 `cpu@0` / `cpu@1` **不挂载 `cpu-supply`**——CPU 核心轨由板载固定分压 Buck 供电；
   - 原厂 `G100S-17N3` 固件的 `/etc/init.d/rcS` 与 `/etc/wifi_script.sh` 均开启 `cpufreq/boost=1` 并显式锁定上限为 **`1200000` kHz（1.2 GHz）**，且原厂脚本中明确将 `# cpu 1300` 注释禁用；
   - 实机逐档双核 SHA-256 压测与 `/sys/kernel/debug/pwm` 读回证实：`1000 MHz`（`49.5°C`）、`1100 MHz`（`50.0°C`）、`1200 MHz`（60 秒双核 + 16 MiB 内存烤机峰值 `51.0°C`，`+1.5°C` 温升，0 报错）均 100% 稳定，而 **`1300 MHz` 在 `<3s` 内立即触发固定轨欠压复位**（`100-clk-zx279133.patch` PLL 寄存器表与原厂 `pll_2000m_clk` 完全一致，排除时钟驱动缺陷）。

| 频率（MHz） | `G100S-17N3` 状态 | 实机结论与依据 |
| :--- | :--- | :--- |
| `500.000` | 启用（可选） | 最低节能档；默认不设为下限，避免空载频繁在 `500/688/900 MHz` 间跳频。 |
| `688.128` | **默认下限（`minfreq`）** | 原厂标称空闲基频（`1376.256 MHz / 2`），空载零掉档，消除唤醒抖动。 |
| `900.000` | 启用 | 中频档。 |
| `1000.000` | 启用 | 常规满载档。 |
| `1100.000` | 启用 | 原厂 turbo 档 1（实机双核烤机通过，峰值 `50.0°C`）。 |
| **`1200.000`** | **默认上限（`maxfreq`）** | 与原厂 `rcS`/`wifi_script.sh` 一致；实机 60 秒双核 SHA-256 + 内存烤机 0 报错，峰值 `51.0°C`。 |
| `1300.000` / `1400.000` | **DTS 强制禁用** | 固定供电轨超出时序裕量，实机 `1300 MHz` `<3s` 即复位，已从 DTS 与用户态封顶移除。 |

```mermaid
flowchart LR
    subgraph Pins["ZX279133 GPIO0 引脚保护 (G100S/G100P)"]
        P89["p0-8 / p0-9 (pad 0x58 = 0x228628a2)"]
        P13["p0-13 (保持未占用，不挂无效 PWM)"]
    end

    P89 -->|"独占分配"| I2C1["硬件 I2C1 (14f04000.i2c, 100 kHz)"]
    I2C1 --> UX["下行 FTTR 光模块 UX3326S (0x60) DDM 与校准"]

    subgraph Clock["纯时钟 CPUFreq (cpufreq-dt, 无虚假 cpu-supply)"]
        PLL["TOPCRM a53_mclk + pll-cpu (FPP/6 416 MHz 安全父时钟切换)"]
        OPP["cpu_opp_table (500..1200 MHz 启用; 1300/1400 禁用)"]
    end

    OPP --> PLL
    PLL --> A53["Cortex-A53 x2 (固定核心供电轨, 默认 schedutil 688..1200 MHz)"]
```

### 4.2 DTS 净空与防倒挂 sysfs 写入序
- **纯净固定轨 DTS（`target/linux/zte/files/arch/arm64/boot/dts/zte/zx279133-zte-g100s-17n3.dts`，自动被 `g100p-17n3-256m.dts` 继承）**：
  1. 在 `/cpus/cpu@0` 与 `/cpus/cpu@1` 中 `/delete-property/ cpu-supply;`，并禁用 `&cpu_regulator` 与 `&pwm`，与原厂 ZTE ONU DTB 保持一致；Linux 6.12 `cpufreq-dt` + OPP 核心自动走纯时钟调频路径（零报错、零虚假电压读数、绝不触碰 `p0-8`/`p0-9`/`p0-13`）；
  2. 禁用 `&cpu_opp_table` 中的 `opp-1300000000` 与 `opp-1400000000`，仅暴露已实机烤机通过的 `500..1200 MHz` 6 档频率。
- **首启默认（`target/linux/zte/zx279133/base-files/etc/uci-defaults/95-g100s-17n3-defaults`）**：默认 `governor='schedutil'`、`minfreq='688128'`、`maxfreq='1200000'`，兼顾空载零跳频与原厂满载算力。
- **防倒挂内核 sysfs 写入顺序（`tools/g100s-17n3/cpufreq.init` 与 `package/zte/luci-app-zte-sqm/root/usr/sbin/zte-npu-status`）**：
  - 校验 `500000 <= eff_min <= eff_max <= 1200000`；
  - 当目标 `maxfreq` 高于当前 `scaling_max_freq` 时，先写 `scaling_max_freq` 再写 `scaling_min_freq`；反之先降 `scaling_min_freq` 再写 `scaling_max_freq`，避免内核返回 `-EINVAL`。

### 4.3 游戏低时延双核隔离、PON/WOE IRQ 与 MT7993 AQL 调优（`v1.4.4`）
- **CPU0 控制面 / CPU1 Wi-Fi 数据面硬隔离（`zte-core cpupin` + `/etc/init.d/g100s-lowlat`）**：
  - `package/zte/zte-core/src/cpupin.c`（`zte-core 1.3-r16`）单次扫描 `/proc/<pid>`，同时匹配 `/proc/<pid>/comm`（兼容 Linux 15 字节截断，如 `sqm-npu-autorat`）与 `/proc/<pid>/cmdline` `argv[0]` 基名，并对 `/proc/<pid>/task/<tid>` **全部线程**施加 `sched_setaffinity()` + `setpriority()`（覆盖多线程 Go `quickstart` 等）；
  - `/etc/init.d/g100s-lowlat`（`START=99`，由 `95-g100s-17n3-defaults` 首启与升级自动启用）将控制面守护进程（`uhttpd`、`rpcd`、`quickstart`、`dnsmasq`、`usteerd`、`sqm-npu-autorate`、`zte-pond`）绑定至 **CPU0、`nice +5`**，并将 `zx279133-pon` 与 `zx-woe-tx`（双核）IRQ 固定至 CPU0，保持 `mt7996e` 与 `zx-woe-rx` 独占 **CPU1**；
  - `99-zte-wifi-fw4` 热插拔脚本同步固定 `zx279133-pon` IRQ，并在无线接口重建后自动执行 `g100s-lowlat reload`（仅在服务处于启用态时）；`stop` 动作可零重启完整回退（恢复默认 AQL 与 `--cpu all --nice 0`）。
- **MT7993 低时延 AQL 队列边界（`phy0` 2.4G/5G 共享）**：
  - 收紧 `aql_txq_limit` 为 `VO 2000/5000`、`VI 2000/6000`、`BE 2000/5000`、`BK 1500/3000`（原厂默认全 AC `5000/12000`）与 `aql_threshold=12000`（原 `24000`），保留 `>=5000 us` 上限以兼容 EHT160 256-MPDU 聚合与 WOE PS 唤醒排空（`385`/`231`），同时将重负载空口排队抖动压半；
  - **经核验保留默认不盲改项**：① **Wi-Fi 下行 WMM QoS** 已由 NPU PPU 微码 `D-17b`（`428` `wifi_wmm_qos=true`）在硬件全卸载路径零 CPU 完成 `Q0/Q1->AC_VO, Q2->AC_VI, Q3/Q4->AC_BE, Q5..7->AC_BK` 映射，不叠会被硬卸载绕过且误提 QUIC ACK 的 nftables 规则；② **5G `basic_rate`** 保持 `6/12/24M` OFDM 默认，避免在弱信号（`-78 dBm`）下损失管理帧/信标解调裕量；③ **`flowtable ft` `counter;`** 经 `linux-7.3.8` 内核源码审计在硬卸载包路径零开销（仅每 ~15s GC 统计同步执行 2 次 `atomic64_add`），且为 `sqm-npu-ctl connections` 与 LuCI 活动连接页提供 SW 卸载字节统计，保持启用不移除。

---

## 5. 实机验证结果与已知边界

| 验证项 | 状态 | 实测数据与说明 |
| :--- | :--- | :--- |
| 硬件 NPU SQM v5 + 103 项内置 `oaf.db` + `rc_procd` 重载 | **实机已验证 PASS** | 去除重复自定义规则后内置 `oaf.db` 生效（301 域名 / 53 签名）；`/etc/init.d/sqm-npu reload` 一次生效，完整拉起 `sqm-npu-autorate` 与硬件整形器。 |
| `#152` Autorate + 无 RTC 历史标记 + 晚高峰满载时延 | **实机已验证 PASS** | 15 秒空载 **0 误报 / 0 误降至 35%**（稳态 `rtt=5.80 ms`）；`/var/run/sqm-npu-time-synced` 开机自动生成；8 并发上行打满（~40 Mbps）下网关 `0/40` 丢包、`p50=9.07 ms`、`223.5.5.5` `0/40` 丢包、`p50=23.44 ms`，空闲 `119.29.29.29` `7.42 ms` / Wi-Fi 终端 `3.04 ms`。 |
| `688–1200 MHz` 固定轨调频 + `I2C0`/`I2C1` 双光口 DDM | **实机已验证 PASS** | `1200 MHz` 60 秒双核 SHA-256 + 16 MiB 内存烤机峰值 `51.0°C`（`+1.5°C`）、0 报错、`PON O5` 零闪断、`GN28L95` 与 `UX3326S` DDM 读数全程正常；`1300 MHz` 实测 `<3s` 复位并已从 DTS 禁用。 |
| `761` GC 节流 / `767` IDM 页隔离 / `768` `#183` 修复 / `230+231` USB | **零 fuzz + 离线与实机通过** | `767`/`768` 经 38 个前置补丁重建后 `patch -F 0` 零偏移通过；`tests/accel/test_upstream_usb.py` 直接编译执行 `230` 中的 C 代码通过；实机 `dmesg` 0 错误。 |
