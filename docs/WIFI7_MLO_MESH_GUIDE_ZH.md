# ZTE ZXEN G100S-17N3 Wi-Fi 7 MLO、802.11r/k/v 漫游与原生 Mesh 配置指南

> v1.3.0 可在「光猫模块 → 硬件加速」使用[独立的 MRU 和 MLO 开关](WIFI7_SWITCHES_ZH.md)。下面的命令保留给手工配置用户。已有自建 MLD 时管理页不会覆盖它。

> **安全与默认策略说明**
> - 本固件内置的 `/etc/uci-defaults/96-g100s-wifi-mesh` 会检查首次初始化标记和无线配置，仅对仍为出厂默认且禁用的热点补齐地区及漫游参数。硬件能力和信道均满足时，5 GHz 预设为 EHT160。已有自定义热点、口令和带宽选择保留。
> - 下文所有高级无线拓扑（Wi-Fi 7 MLO、802.11r、原生 802.11s Mesh、WFA Multi-AP）均为**按需手动启用**；文中的 SSID、密钥、移动域均为示例占位符，应用前请替换为自己的强口令。

---

## 一、底层支持现状与架构选型

在 G100S-17N3（MediaTek **MT7993** `14c3:7993`，2.4 GHz `radio0` + 5 GHz `radio1`，无 6 GHz）+ iStoreOS `25.12.6` 实测确认：

| 能力 | 使用方式 | 说明 |
| --- | --- | --- |
| **Wi-Fi 7 MLO（2.4G + 5G）** | **光猫模块开关或手工配置** | `mt7996e` + `backports-6.18.55` + `wpad-openssl`（`hostapd v2.12-devel`）+ 已修复 2 处 `wifi-scripts` 缺陷；因 LuCI 暂不支持 `list device` 数组且 MLO 强制 WPA3，不作为默认配置 |
| **802.11k / 802.11v / 802.11r 漫游** | **原生支持 + `usteer` 协同** | 内置 `usteer` + `luci-app-usteer`（中文界面）+ `hostapd-utils`（`hostapd_cli`）；支持多 AP 有线回程无缝漫游 |
| **原生二层 802.11s Mesh / Multi-AP** | **原生开箱支持（0 额外包）** | 内置 `wpad-openssl` 已编译 `-DCONFIG_MESH`（`hostapd -vmesh=YES`）及 SAE/Multi-AP/WDS，无需更换 `wpad-mesh-openssl` |
| **为何不包含 `dawn` / `mesh11sd` / EasyMesh** | **明确排除** | `dawn` 依赖 `umdns` 与现有 `avahi` 冲突（UDP 5353）；`mesh11sd` 即使 `auto_config=0` 也会强停 `odhcpd` 破坏 LAN IPv6；`prplMesh` / EasyMesh 未在 25.12 源中提供且内存开销不适合 512 MiB 机型 |

### 动手前备份当前无线配置

```sh
cp /etc/config/wireless /etc/config/wireless.bak
[ -f /etc/config/usteer ] && cp /etc/config/usteer /etc/config/usteer.bak
```

---

## 二、手工配置 MLO 和可选的独立 IoT 网络

下文是手工配置额外网络的示例。只需要同名双频热点时请用[光猫模块中的 MLO 开关](WIFI7_SWITCHES_ZH.md)，无需复制下面的模板，开关不会新建任何带后缀的 SSID。

### 启用前必读 4 条规则（代码实测验证）
1. **切勿在 MLO `wifi-iface` 中单独设置 `option macaddr`**：在 `wifi-scripts` 的 `wireless.uc` 中，单独设置 `option macaddr` 会导致 MLD 地址与 `radio0` 链路 BSSID 冲突。**正确做法**：完全省略 `option macaddr`，让 `hostapd` 自动分配 3 个独立 MAC（或同时提供 `option macaddr` 与 `list radio_macaddr`）。
2. **LuCI 限制**：iStoreOS 25.12 LuCI `network.js` 要求 `option device` 为单字符串；MLO 使用 `list device` 数组，因此启用 MLO 后请通过 **SSH/UCI** 管理该接口，不要在 LuCI 无线页面直接保存 MLO 接口。
3. **关闭 802.11r**：当前 `hostapd`（`2025.08.26`）的 `wpa_auth_ft.c` 尚未支持 MLO 链路上的 802.11r，MLO 接口必须保持 `option ieee80211r '0'`。
4. **WPA2 智能家居兼容**：MLO 强制 WPA3-SAE + PMF（`ieee80211w='2'`），会拒绝老旧 WPA2 IoT 设备，务必保留一个独立的 2.4 GHz `psk2` SSID。另外如混合接入非 Wi-Fi 7 的 WPA3 终端，请保持 `sae_ext_key '0'`。

### `/etc/config/wireless` 参考片段

> 保留原有 `radio0` / `radio1` 下的 `option path` 和 `option radio` 字段不要删除。

```uci
config wifi-device 'radio0'
	option type 'mac80211'
	option band '2g'
	option channel 'auto'
	option htmode 'EHT20'
	option country 'CN'
	option disabled '0'

config wifi-device 'radio1'
	option type 'mac80211'
	option band '5g'
	option channel '149'
	option htmode 'EHT80'
	option country 'CN'
	option disabled '0'

# Wi-Fi 7 MLO 主网络（2.4G + 5G，严禁单独写 option macaddr）
config wifi-iface 'mlo_main'
	list device 'radio0'
	list device 'radio1'
	option network 'lan'
	option mode 'ap'
	option mlo '1'
	option ssid 'ExampleMLO'
	option encryption 'sae'
	option key 'CHANGE_ME_STRONG_MLO_KEY'
	option ieee80211w '2'
	option gcmp256 '1'
	option sae_ext_key '0'
	option ieee80211r '0'
	option ieee80211k '1'
	option bss_transition '1'
	option disabled '0'

# 独立 2.4 GHz WPA2-PSK 网络（供智能家居/老设备使用）
config wifi-iface 'iot_2g'
	option device 'radio0'
	option network 'lan'
	option mode 'ap'
	option ssid 'ExampleIoT'
	option encryption 'psk2'
	option key 'CHANGE_ME_STRONG_IOT_KEY'
	option ieee80211w '0'
	option ieee80211r '0'
	option disabled '0'
```

应用与检查：
```sh
uci commit wireless
wifi reload
iw dev
hostapd_cli -i ap-mld0 status 2>/dev/null || logread | grep -iE 'hostapd|mld|mt7996' | tail -n 30
```

> **提示**：由于 MT7993 无 6 GHz 频段（2.4G + 5G 双频），MLO 在家用场景的核心价值是 **EMLSR / 5G↔2.4G 无感抗断流切换**，而非翻倍峰值吞吐；如同时启用 MLO，不建议再对 MLO SSID 叠加激进的 `usteer` 频段引导。

---

## 三、模板 2：多 AP 有线回程 802.11r/k/v + `usteer` 无缝漫游（最稳定推荐）

最适合 G100S-17N3 与其他 OpenWrt / iStoreOS 路由器/AP 通过网线组网，完全兼容 LuCI 图形界面。

- 所有参与漫游的 AP 必须配置完全一致的 `ssid`、`encryption`、`key` 和 4 位十六进制 `mobility_domain`。
- 使用 `sae-mixed` 或 `sae` 时，设 `ft_psk_generate_local='0'`，OpenWrt 25.12 的 `ap.uc` 会自动根据 `mobility_domain` 和 `key` 派生一致的 `r0kh`/`r1kh` 密钥；纯 `psk2` 可设 `ft_psk_generate_local='1'`。
- 保持 `ft_over_ds='0'`（FT-over-Air），兼容性最佳。

```sh
for iface in default_radio0 default_radio1; do
	uci set wireless.${iface}.ssid='ExampleHome'
	uci set wireless.${iface}.encryption='sae-mixed'
	uci set wireless.${iface}.key='CHANGE_ME_STRONG_HOME_KEY'
	uci set wireless.${iface}.ieee80211w='1'
	uci set wireless.${iface}.ieee80211k='1'
	uci set wireless.${iface}.bss_transition='1'
	uci set wireless.${iface}.ieee80211r='1'
	uci set wireless.${iface}.mobility_domain='4f57'
	uci set wireless.${iface}.ft_over_ds='0'
	uci set wireless.${iface}.ft_psk_generate_local='0'
	uci set wireless.${iface}.disabled='0'
done
uci commit wireless
wifi reload
```

### 多 AP 场景温和漫游建议（仅在 2 台及以上 AP 时调整）
默认 `usteer` 为零踢人被动同步模式（仅交换 802.11k 邻区报告与温和频段建议）。若有多台运行 `usteer` 的 OpenWrt AP 接入同一 `br-lan`，可开启温和的信号引导：

```sh
uci set usteer.@usteer[0].enabled='1'
uci set usteer.@usteer[0].network='lan'
uci set usteer.@usteer[0].local_mode='0'
uci set usteer.@usteer[0].debug_level='1'
uci set usteer.@usteer[0].roam_scan_snr='-68'
uci set usteer.@usteer[0].roam_trigger_snr='-75'
uci set usteer.@usteer[0].signal_diff_threshold='10'
uci set usteer.@usteer[0].min_snr='0'
uci set usteer.@usteer[0].assoc_steering='0'
uci commit usteer
/etc/init.d/usteer restart
```

验证多 AP 邻区同步（或在 LuCI **网络 → Usteer** 查看）：
```sh
ubus call usteer remote_hosts
ubus call usteer local_info
```

---

## 四、模板 3：原生二层 802.11s 无线 Mesh / WFA Multi-AP（WDS）回程

### 方案 A：5 GHz 原生 802.11s Mesh（非 DFS 固定信道 149 + SAE 加密）
- **信道要求**：所有 Mesh 节点的 `radio1` 必须固定在同一**非 DFS 信道**（如 `149`，`EHT80`，`country 'CN'`），切勿使用 `auto` 或 DFS 信道。
- **子节点设置**：子节点同样将 `mesh_5g` 加入 `lan` 桥接，并在子节点关闭 `lan` 口 DHCPv4/DHCPv6/RA、设置同网段静态 IP。

```sh
uci set wireless.radio1.country='CN'
uci set wireless.radio1.channel='149'
uci set wireless.radio1.htmode='EHT80'
uci set wireless.radio1.disabled='0'

uci set wireless.mesh_5g='wifi-iface'
uci set wireless.mesh_5g.device='radio1'
uci set wireless.mesh_5g.network='lan'
uci set wireless.mesh_5g.mode='mesh'
uci set wireless.mesh_5g.mesh_id='ExampleMeshBackhaul'
uci set wireless.mesh_5g.encryption='sae'
uci set wireless.mesh_5g.key='CHANGE_ME_STRONG_MESH_KEY'
uci set wireless.mesh_5g.mesh_fwding='1'
uci set wireless.mesh_5g.mesh_rssi_threshold='-78'
uci set wireless.mesh_5g.disabled='0'

uci commit wireless
wifi reload
```

检查 Mesh 邻居与转发路径：
```sh
iw dev
iw dev phy0-mesh0 station dump   # 按 iw dev 实际接口名替换
iw dev phy0-mesh0 mpath dump
```

### 方案 B：WFA Multi-AP + 4 地址 WDS 点对点无线回程（星型双节点更省 CPU）
主节点（AP）：
```sh
uci set wireless.bh_ap='wifi-iface'
uci set wireless.bh_ap.device='radio1'
uci set wireless.bh_ap.network='lan'
uci set wireless.bh_ap.mode='ap'
uci set wireless.bh_ap.ssid='ExampleBackhaul'
uci set wireless.bh_ap.hidden='1'
uci set wireless.bh_ap.encryption='sae'
uci set wireless.bh_ap.key='CHANGE_ME_STRONG_BH_KEY'
uci set wireless.bh_ap.multi_ap='1'
uci set wireless.bh_ap.wds='1'
uci set wireless.bh_ap.disabled='0'
uci commit wireless && wifi reload
```

子节点（STA，关闭子节点 LAN DHCP）：
```sh
uci set wireless.bh_sta='wifi-iface'
uci set wireless.bh_sta.device='radio1'
uci set wireless.bh_sta.network='lan'
uci set wireless.bh_sta.mode='sta'
uci set wireless.bh_sta.ssid='ExampleBackhaul'
uci set wireless.bh_sta.encryption='sae'
uci set wireless.bh_sta.key='CHANGE_ME_STRONG_BH_KEY'
uci set wireless.bh_sta.multi_ap='1'
uci set wireless.bh_sta.wds='1'
uci set wireless.bh_sta.disabled='0'
uci commit wireless && wifi reload
```

---

## 五、一键回滚与停用命令

```sh
# 1. 恢复实验前备份
cp /etc/config/wireless.bak /etc/config/wireless
[ -f /etc/config/usteer.bak ] && cp /etc/config/usteer.bak /etc/config/usteer
wifi reload
[ -x /etc/init.d/usteer ] && /etc/init.d/usteer restart

# 2. 彻底关闭 usteer
uci set usteer.@usteer[0].enabled='0' && uci commit usteer && /etc/init.d/usteer stop && /etc/init.d/usteer disable

# 3. 单独删除 MLO 或 Mesh/WDS 接口
uci -q delete wireless.mlo_main
uci -q delete wireless.iot_2g
uci -q delete wireless.mesh_5g
uci -q delete wireless.bh_ap
uci -q delete wireless.bh_sta
uci commit wireless && wifi reload
```
