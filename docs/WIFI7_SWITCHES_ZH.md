# G100S / G100P 的 Wi-Fi 7 开关

在 LuCI 的「光猫模块 → 硬件加速」中查看 Wi-Fi 7 设置。两个开关独立保存。**切换 MLO 会重载无线，请使用有线连接操作。** 正在编辑无线、网络或防火墙时，先应用或撤销暂存变更。

## MRU

原厂 5 GHz 页面中的 MRU 开关控制 MT7993 的自动前导码打孔策略。驱动通过 `PP_EN_CTRL` 请求固件设置策略，适用于运行中的 5 GHz EHT AP。可参阅[驱动实现](../package/kernel/mt76/woe/zte_mru.c)和 [MediaTek 的 PP 命令实现](https://github.com/mediatek/softmac_mt76/blob/f1ea401a7bed712db2d08286f9c6a030fde2fae7/mt7996/mcu.c#L8008-L8054)。

`/usr/sbin/zte-mru status` 查询策略，`set 1` 请求开启，`set 0` 请求关闭。启动设置保存在系统已有的 `/etc/modules.d/mt7996e` 模块参数 `zte_mru` 中。没有指定时沿用固件默认策略。状态接口 `/sys/kernel/debug/ieee80211/phy*/mt76/zte_mru` 的值有以下含义。

| 值 | 含义 |
| --- | --- |
| 0 | 固件最近确认关闭 |
| 1 | 固件最近确认自动策略 |
| 2 | 尚无固件确认 |
| 3 | 没有活跃的 5 GHz EHT AP |

确认策略不代表特定终端或数据帧实际采用打孔，也不能证明空口资源单元的分配结果。

## MLO

**使用原来的网络名称和共享口令。** 开启时，原 2.4 GHz 与 5 GHz 两份 AP 配置合并为一个双频 MLD，不创建额外热点。关闭时恢复两份原配置。如果设备上还有旧版工具创建的独立热点，界面只允许先关闭并移除它，不会再创建旧式热点。

**兼容性影响**　合并后只使用 WPA3-SAE 并强制 PMF。仅支持 WPA2 的终端将断开。使用 WPA2/WPA3 混合模式的终端可能需要重新选择网络。若需继续接入旧终端，请通过有线管理界面关闭 MLO，恢复原来的认证设置。

### 启用前检查

- 两个活动 AP 分别使用同一无线设备的 2.4 GHz 和 5 GHz EHT 射频，radio 序号分别为 0 和 1，可按实际频段反向排列。两个 AP 均接入 LAN，网络名称完全相同，使用同一份 8–63 字节共享口令。
- 接受 WPA3-SAE 或 WPA2/WPA3 混合模式。存在自建 MLD、同一频段多个热点、启用 802.11r、无线 VLAN、访问控制、单站策略或不兼容的选项时拒绝自动合并。两路相同的漫游、隔离和可见性等受支持选项随新配置保留。两路都显式配置 OCV 为 0 时保留该设置，两路都未指定时沿用默认值。任一路启用了 OCV，或两路设置不一致时，助手会拒绝合并以避免降低信道验证要求。
- 需要 hostapd 的 `mld_set` 接口和 `hostapd_cli`。使用 DFS 信道或 EHT160 时，信道可用性检查可能耗时较长。操作中不要切换信道、修改 UCI 或重启设备。

### 如何保留原配置

原配置保存在路由器 `/etc/config/.zte-wifi7-original/`，目录权限 0700、文件权限 0600。**快照包含无线口令，不要上传或分享。** 活动配置中仅使用一个 `wireless.zte_wifi7_mlo`，接口名为 `zte-mld0`。原有两个 AP 不会同时广播。原设置没有发生其他变动时，关闭将逐字节恢复原文件。若仅有无关配置发生变化，助手会保留它们，并恢复原来两份 AP 的 UCI 参数。

[无线配置脚本](../package/network/config/wifi-scripts/files/lib/netifd/wireless.uc) 先在 MLD 上使用 `option macaddr`，再按 `list device` 顺序应用两条 `list radio_macaddr`。助手显式预留三个独立的本地单播地址，避开原 AP、本机网卡、PHY 地址表以及当前无线链路。合并后使用普通 SAE 和 SAE-EXT-KEY，允许支持 GCMP-256 的设备同时提供 CCMP。MLD 和多链路终端跳过单链路 WOE 绑定，见[驱动补丁](../package/kernel/mt76/woe/patches/211-mt7996-zte-woe-mru.patch)。

写入合并配置前先校验并同步快照，关闭后先同步已恢复的配置再清理快照。若突然断电导致目录残留，助手不会自动覆盖已有快照。若快照校验失败、托管配置被手动更改或原配置名已被占用，自动恢复会停止并保留快照。请通过有线管理先备份当前配置，再核对原有设置，避免覆盖后续变更。快照用于同一设备的正常重启恢复，不能代替刷机前备份。

### 操作和状态

| 命令 | 行为 |
| --- | --- |
| `/usr/sbin/zte-wifi7 status` | 查询配置、运行链路数、忙碌状态、限制原因及上次操作错误 |
| `/usr/sbin/zte-wifi7 set-mlo 1` | 将符合条件的两份原 AP 合并，不生成新 SSID |
| `/usr/sbin/zte-wifi7 set-mlo 0` | 恢复两份原 AP，或仅移除旧版工具创建的独立热点 |

命令返回单个 JSON 对象。`ok=true` 表示已接受当前请求。若 `mlo.pending=true`，每两秒读取一次 `status`，等待 `pending=false`。不要重复写入。随后核对 `mlo.last_error` 和以下字段。

- `supported` 与 `reason` 表示操作条件及限制。`managed` 表示找到本工具管理的配置，`legacy` 表示旧版独立热点，`configured` 表示托管配置已启用。
- `links` 反映 `iw dev zte-mld0 info` 在 AP 类型的 MLD 上报告的频段链路数。`active=true` 还要求两个不同的链路 ID、2.4 GHz 与 5 GHz 各自的信道，以及 `hostapd_cli -i zte-mld0 -l 0 status` 和 `-l 1 status` 均为 `ENABLED`。**这只能确认接入点状态，不能证明客户端已完成认证、建立多链路或获得 IP 地址。**
- 关闭及开启失败回退时，会按原配置分别核对两个 AP 的工作频段、接口名、SSID 和显式配置的 BSSID。两边的 hostapd 都必须返回 `state=ENABLED`，且 MLD 已消失、无线文件仍与恢复目标一致。若仅有 `iw` 信道信息，或一侧还在 ACS / DFS 检查，页面仍显示处理中。
- 每个重载阶段最多检查 150 次，间隔一秒。启用失败时，若没有并发写入，则恢复原文件并再次检查。关闭后 MLD 已消失而原热点尚未完全恢复时，超时只报告未确认，保留原热点配置和快照，不再次切换为 MLD。若发生并发修改，助手不覆盖其他人的配置。请通过有线管理核查提示。

助手使用独立 UCI 工作目录，不提交其他会话的暂存变更。[wifi reload](../package/network/config/wifi-scripts/files/sbin/wifi) 在该固件中通过 netifd 执行 network reload。助手不修改 LAN、桥接、防火墙或 DHCP 配置。

## 离线验证

在仓库根目录执行 `python3 tests/wifi7/mlo.py --uci /path/to/uci`。若没有本机 UCI，可使用 `python3 tests/wifi7/mlo.py --build-uci` 下载与仓库版本相同的 OpenWrt UCI，校验 SHA-256 后在临时目录构建 CLI。构建需要 curl、可解压 zstd 的 tar 和 C 编译器。

测试运行实际助手和 UCI 解析器，用临时配置和模拟 iw、ubus、hostapd_cli、wifi 代替设备。覆盖同名同口令校验、OCV 保留与拒绝降级、原位合并、私有快照、清除运行时目录后恢复、旧版配置移除、三地址避让、关闭与失败回退时延迟 93 次检查才完成 DFS 的模拟场景、错误 SSID 或频段或 BSSID、并发保护与回滚。离线测试无法确认真实重启、客户端协商和有线网络连续性。
