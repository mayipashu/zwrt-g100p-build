# 04 · 全光组网无缝漫游架构（802.11k/11v + Wi-Fi 7 MLD + FDB 零黑洞）

本文档说明 ZTE ZXEN G100S-17N3 / G100P-17N3 iStoreOS 固件中**全光组网无缝漫游系统**的设计动机、原厂逆向对照、核心组件实现（`hostapd r9`、`usteer r4`、`luci-app-zte-roam r3`）以及已验证项与待扩展边界，方便开发者理解和移植到其他 ZX279133 / MT799x / OpenWrt Wi-Fi 7 平台。

---

## 1. 背景与架构目标

在 Wi-Fi 7 MLO（单网口 `zte-mld0` + 双链路 `link0` 2.4 GHz / `link1` 5 GHz）与 NPU WOE 硬件直写同时启用的光猫平台上，直接套用上游 OpenWrt `usteer` 或照搬原厂闭源程序会遇到四类工程问题：

1. **上游 `usteer` 在 MLD 上几乎处于盲飞状态**：`usteer_shared_ap()` 屏蔽了 MLD 的 802.11k 测量、BTM 查询与跨 AP 漫游；`policy.c` 虽收集了 802.11k Beacon Report，但选站评分从未调用 `usteer_measurement_get_rssi()`；同时 `policy.c` 存在负载比较逻辑恒假且方向反转的缺陷。
2. **缺少 5G→2.4G 降频保护与防乒乓状态机**：缺乏原厂的双向频段偏置、2.4G 稳定死区、温和优先 BTM 升级及防乒乓冷却，容易在临界信号区产生扫描风暴或反复切频。
3. **跨 AP 漫游后的硬件快路径黑洞风险**：终端未发 Deauth 直接漫游到从路由或下联 FTTR 光口（`fttr0`）时，主路由 `hostapd` / WLTBL / WOE 可能残留陈旧 STA 至 `ap_max_inactivity`（300 秒），造成下行短暂丢包；但若仅凭未认证的局域网 UDP 广播踢站，又会引入局域网伪造 DoS 漏洞。
4. **不能引入原厂闭源二进制或安全隐患**：原厂 `multiapd`/`fttr` 依赖私有 IPC 与证书体系，且其 802.11r 配置硬编码了公开静态示例密钥；同时固件升级时绝不能在启动脚本中改写用户原有的 `/etc/config/wireless` 与 `/etc/config/usteer`。

为此，我们在保留 MLO、MRU、WOE/TCF 与原生 `schedutil` 零侵入的前提下，构建了一套 100% 开源、轻量级（常驻内存 < 2 MiB）、与原厂门限对齐的全光无缝漫游架构。

---

## 2. 端到端系统架构

```mermaid
flowchart TB
    subgraph UI["LuCI 光猫控制中心（admin/ont/roam）"]
        RoamUI["luci-app-zte-roam r3 (zte-roam.js + 最小权限 ACL)"]
        Cfg["独立配置 /etc/config/zte_roam (默认 enabled=0)"]
    end

    subgraph Runtime["内存叠加注入（不改写 /etc/config/usteer）"]
        Init["/etc/init.d/usteer (set_config + 按需 update_config)"]
    end

    subgraph Engine["漫游决策引擎（usteer r4 / Patch 100 + 101）"]
        Policy["OEM 门限评分与状态机 (11k RCPI · 2.4G 死区 · 温和 BTM · 防乒乓)"]
        Sync["局域网状态同步 (br-lan UDP / APMSG_STA_CONNECTED_AGE)"]
        FDBGate["3 因子内核真相核验 (远端更新 + FDB 迁出 + inactive_ms)"]
    end

    subgraph Control["无线与内核底层"]
        Hostapd["hostapd r9 (ubus ID 51 channel_reports / BTM / del_client)"]
        NL80211["nl80211 / mac80211 (非 MLO link_id + MLO 只读遥测)"]
        RTNL["NETLINK_ROUTE RTM_GETNEIGH (br-lan: lan1..lan5 / fttr0)"]
        WOE["mt7996e / NPU WLTBL / WOE (静默 del_client 即时清旧表)"]
    end

    RoamUI -->|UCI 仅读写 zte_roam| Cfg
    RoamUI -.->|只读 ubus: roam_stats / local_info / clients| Engine
    Cfg -->|ucitrack 触发重载| Init
    Init -->|ubus set_config + update_config| Engine
    Policy -->|Active -> Passive -> Table 11k| Hostapd
    Policy -->|BTM Request / Query 应答| Hostapd
    Hostapd -->|beacon-report / btm-response| Policy
    Sync --> FDBGate
    FDBGate --> RTNL
    FDBGate --> NL80211
    FDBGate -->|静默 del_client deauth=0| Hostapd
    Hostapd --> WOE
    NL80211 --> Policy
```

---

## 3. 原厂 G100S-17N3 漫游基准与关键差异

通过离线分析原厂 G100S-17N3 固件的控制逻辑与默认参数，原厂「全光组网无缝漫游」分为无线空口协议层与四层多 AP 控制面：

### 3.1 原厂核心门限基准（已对齐至开源实现）

| 维度 | 原厂默认行为与数值 | 本固件开源实现对应项 |
|---|---|---|
| **802.11k (RRM)** | 默认全开；主动发 `req_beacon`（`duration=100 TU`），无 11k 能力时回退到 Probe/观测 RSSI | `hostapd r9` 支持 ID `51` 多信道报告；`usteer r4` 按 `Active → Passive → Table` 自适应探测并闭环 `usteer_measurement_get_rssi()` |
| **802.11v (WNM/BTM)** | 默认全开；`Abridged=1`，失败/持续弱信号自动翻转 `DisAssocImminent=1`（`DisAssocTimer=30` TBTT ≈ 3 s） | 默认温和 BTM（`abridged=1, disassoc_imminent=0`）；仅持续临界弱信号且连续 2 次无响应升级强切（`disassoc_timer=30`），恢复即清零 |
| **802.11r (FT)** | 默认关闭（`En11rSteer=0`，Web 提示兼容性风险）；使用硬编码静态示例密钥 | **保持默认关闭**（避免 `hostapd-2025.08.26` 非 MLD FT 路径影响 Wi-Fi 7 双链 MLO 终端，且绝不照抄静态示例密钥，详见第 5 节） |
| **漫游与频段引导门限** | 2.4G 阈值 `-60 dBm`、5G 阈值 `-70 dBm`、2.4G→5G 偏置 `+20 dB`、5G→2.4G 差值 `+10 dB`、同频跨 AP 增益 `+10 dB`、负载上限 `80%` | 均衡预设（`balanced`）1:1 对齐上述物理门限，并新增 2.4G 死区 `[-75, -60) dBm` 与积极/温和两套可选预设 |
| **防乒乓保护** | 60 秒内漫游达 3 次，冷却 1200 秒（20 分钟） | 滑动窗口 `bounce_window_ms=60000`、`bounce_limit=3`、`bounce_dwell_ms=1200000` |
| **特殊终端门控** | `EnMLOStaRoam=0`（MLO 漫游默认关）、`EnLegacyStaRoam=0`（无 11v 强制踢站默认关） | `mld_sta_roam=0`、`legacy_sta_roam=0`（均默认关闭，LuCI 可按需开启） |
| **快路径旧站清理** | 终端漫游时驱动调用 `del_ppe_entry_by_roaming_detected` 清硬件转发项 | 3 因子内核 FDB + `inactive_ms` 核验后触发静默 `del_client(deauth=0)` 联动释放 `mt7996e` / WLTBL / WOE 表项 |

### 3.2 原厂多 AP 控制面分层与本固件边界

原厂多 AP 控制面包含四层：（1）下联 Mini-OLT 光回程（ZX279201 + UX3326S，对应本固件 `03-zx279201-miniolt-and-10gepon.md` 提供的 `fttr0` 桥接进 `br-lan`）；（2）`/bin/multiapd`（IEEE 1905.1 `0x893a` EasyMesh + ZTE 私有 TLV）；（3）`/bin/fttr`（mTLS + OMCC 隧道管理从光猫）；（4）运营商 SAF 容器（云端 D-Bus 桥接，本地漫游不需要）。

本固件在 `br-lan` L2/L3 上实现完全开源的 OpenWrt/iStoreOS 多 AP 协同（同时透明覆盖 `lan1..lan5` 有线回程与 `fttr0` 下联光回程），不引入任何闭源二进制或私有云组件。

---

## 4. 核心代码与补丁详解

本子系统共涉及 3 个软件包与 5 组离线测试，全部严格隔离在用户态（零内核/DTB 侵入）：

| 组件 | 版本 | 仓库相对路径 | 核心职责 |
|---|---|---|---|
| **hostapd** | `r9` | `package/network/services/hostapd/src/src/ap/ubus.c` | 实现边界受控的 `rrm_beacon_req` `channel_reports`（ID `51`）编码 |
| **usteer** | `r4` | `package/zte/usteer/patches/101-fttr-intelligent-roaming.patch` + `package/zte/usteer/files/usteer.init` | 智能 11k/11v/MLD 漫游策略、3 模式 11k 回退、FDB 3 因子清旧站、`roam_stats` 遥测、内存配置叠加 |
| **luci-app-zte-roam** | `1.0.0-r3` | `package/zte/luci-app-zte-roam/` | 独立 `/etc/config/zte_roam`、光猫控制中心漫游看板与终端/节点/事件列表、最小权限 ACL |
| **离线测试** | — | `tests/wifi7/{roam_usteer_policy.py,roam_uci_safety.py,roam_ubus.py,roam_guards.py,roam_ui.js}` | C 编译级策略与边界测试、Shell 沙箱 `stagefp` 守护、LuCI DOM 回归 |

### 4.1 `hostapd r9`：边界受控的 802.11k 多信道报告（ID `51`）

在 `package/network/services/hostapd/src/src/ap/ubus.c` 中，上游原本在 `beacon_req_policy` 声明了 `"channel_reports"` 字段，但 `hostapd_rrm_beacon_req()` 并未将其编码进 Beacon Request 报文。我们在 `r9` 中补齐了 IEEE 802.11 Table 9-106 AP Channel Report 子元素（ID `51`）编码，并在调用 `wpabuf_alloc()` 之前执行两遍严格边界检查：

- **输入合法性**：外层必须为数组，每个元素必须为 `[op_class, ch1, ...]` 的 `int32` 数组，数值 `<= 255`，长度满足 `2 <= elem_len <= 255`（至少 1 个 operating class + 1 个信道），`SSID <= SSID_MAX_LEN (32)`。
- **防止 Measurement Request IE 1 字节长度溢出**：`hostapd` 内部 `src/ap/rrm.c` 发送报文时写入 `wpabuf_put_u8(buf, 3 + wpabuf_len(req))`，因此强制要求总净荷 `buf_len <= 252`，任一超界均立即返回 `UBUS_STATUS_INVALID_ARGUMENT`，不分配缓冲区也不发送畸形空口帧。
- 完整保留 `tests/wifi7/roam_ubus.py` 对 `"mld_sta"` 与 `"mld_link_id"` 发射数量的精确断言。

### 4.2 `usteer r4`：智能漫游引擎（`101-fttr-intelligent-roaming.patch`）

`101-fttr-intelligent-roaming.patch` 零 fuzz 叠在 `100-mld-steering.patch` 之上，保持 `fttr_roam_enabled` 默认为 `false`（关闭时与既有行为 100% 一致），启用后提供六大能力：

1. **修复上游负载比较缺陷（`policy.c`）**：
   - 上游 `has_better_load()` 不仅逻辑方向写反，调用处还写了 `has_better_load(cur, new) && !has_better_load(cur, new)` 导致负载选站恒假。补丁修正为 `below_load_threshold(node_cur) && !below_load_threshold(node_new)` 并在调用处对称比较 `current_node` 与 `new_node`。
2. **802.11k 三模式自适应探测与多信道聚合（`sta.c` / `ubus.c` / `policy.c`）**：
   - 实机验证发现，macOS 等部分 Apple 终端（`rrm[0] = 0x43`）仅通告 `BEACON_MEASUREMENT_TABLE`（`0x40`）而不通告 `ACTIVE`（`0x20`）。我们在 `sta.c` 新增 `usteer_sta_select_beacon_measurement_mode()`，按 **`Active (1) → Passive (0) → Table (2)`** 依次回退，避免向仅支持 Table 的终端硬发 `mode=1` 导致 `hostapd` 拒发。
   - `usteer_ubus_trigger_client_scan()` 不再硬编码美规 `op_class 1/12`，而是动态收集本机与远端所有同 SSID 节点的真实 `(op_class, channel)`，单信道直扫、多信道通过 `channel=255` + ID `51` `channel_reports`（`duration=100 TU`, `reporting_detail=0`）一次批量探测。
   - `usteer_node_effective_rssi()` 优先读取有效期内的 802.11k `usteer_measurement_get_rssi()`（保留 Apple `rsni == 0` 的 `rcpi - 255` 换算），超时或无 11k 能力时平滑回退到观测 RSSI。
3. **2.4G 稳定死区 + 指数退避防扫描风暴（`policy.c`）**：
   - 为避免 2.4G 终端在正常信号区间被频繁扫描或误升级强切，划分出清晰的三段区间：
     - **`>= roam_rssi_2g`（默认 `-60 dBm`）**：仅当存在至少一个可用的同 SSID 5G 节点（`usteer_fttr_has_usable_5g_peer()`）且终端为非 MLO 单链时评估 2.4G→5G 升频；若连续探测无合格 5G 候选（如 2.4G 单频 IoT 或隔墙 5G 过弱），通过 `fttr_scan_pending` + `fttr_scan_empty_streak` 将扫描间隔按 `10s → 20s → 40s → 80s → 160s → 300s` 指数退避，杜绝扫描风暴。
     - **`[weak_2g, roam_rssi_2g)`（默认 `[-75, -60) dBm`）**：2.4G 稳定死区，`needs_eval = false`，自动清零 `btm_gentle_tries` 与扫描退避计数，零扫描、零引导。
     - **`< weak_2g`（默认 `-75 dBm`，即 `roam_rssi_5g - 5`）**：触发 2.4G 跨 AP 漫游评估；临界强切门限为 `weak_2g - 8 = -83 dBm`（5G 为 `-78 dBm`），绝不会在可用 2.4G 信号上误强切。
4. **MLO 双链安全边界（`nl80211.c` / `local_node.c` / `policy.c`）**：
   - 严格保持 `100-mld-steering.patch` 的非 MLO 链路确认守卫（`legacy_authorized && link_confirmed`），绝不对真 MLO 终端（`mld_sta=true`）做同机 2.4G↔5G 拆分。
   - 在 `nl80211.c` 为真 MLO 终端增加独立的只读遥测解析（校验 `NL80211_ATTR_MLD_ADDR`、`IFINDEX`、`MAC`），提取聚合 `SIGNAL_AVG`、`CONNECTED_TIME` 与 `INACTIVE_TIME` 供看板展示、FDB 清理及可选跨 AP 漫游（`mld_sta_roam=0` 默认关闭）使用，但不置位 `legacy_authorized`/`link_confirmed`。
5. **温和优先 BTM 升级与防乒乓（`policy.c` / `local_node.c` / `ubus.c`）**：
   - 首次引导发送温和 BTM（`abridged=1, disassoc_imminent=0`）；只有持续处于临界弱信号且连续 2 次温和 BTM 未迁走时，若 `auto_disassoc_imminent=true`，才升级为 `disassoc_imminent=1, disassoc_timer=30`；终端回到健康信号后自动重置计数。
   - 终端返回非零 BTM 状态码时，按 `60s → 120s → 240s → 300s` 指数退避；60 秒内引导/漫游达 3 次进入 20 分钟静默冷却。
6. **跨 AP 零黑洞 3 因子内核 FDB 核验清旧站（`remote.c` / `parse.c` / `nl80211.c` / `policy.c`）**：

```mermaid
sequenceDiagram
    participant STA as "无线终端"
    participant MainAP as "主光猫 (usteerd + hostapd + NPU)"
    participant Kernel as "主光猫内核 (br-lan FDB + nl80211)"
    participant SubAP as "从路由 / FTTR 从光猫 (lan* 或 fttr0)"

    STA->>SubAP: "快速漫游关联（无旧 AP Deauth）"
    SubAP-->>MainAP: "br-lan 上行数据/ARP 更新网桥 FDB 端口 -> fttr0/lan*"
    SubAP->>MainAP: "usteer UDP 广播: connected=1 + APMSG_STA_CONNECTED_AGE"
    Note over MainAP: "因子 1: remote_age + 500ms < local_age (防延迟广播竞态)"
    MainAP->>Kernel: "NETLINK_ROUTE RTM_GETNEIGH (AF_BRIDGE)"
    Kernel-->>MainAP: "因子 2: MAC 已迁离本地 AP ifindex（抗局域网伪造 UDP DoS）"
    MainAP->>Kernel: "NL80211_CMD_GET_STATION (实时查询)"
    Kernel-->>MainAP: "因子 3: inactive_ms >= 200ms (确认本地空口已静默)"
    MainAP->>MainAP: "ubus del_client(reason=3, deauth=0, ban_time=0)"
    Note over MainAP: "静默撤销 hostapd STA + mt7996e WCID + NPU WLTBL/WOE 旧表项"
```

   - **线协议向后兼容**：`remote.c` 新增可选字段 `APMSG_STA_CONNECTED_AGE`（相对已关联毫秒数，无需跨 AP 时钟同步；老版本 `usteer` 自动忽略）。
   - **安全保障**：任何单凭局域网明文 UDP 伪造的报文都会在因子 2（内核网桥 FDB 仍指向本地无线口）被直接拒绝并计入 `fdb_evict_denied_fdb`；刚回切本地的活跃终端会在因子 3（`inactive_ms < 200 ms`）被拒绝并计入 `fdb_evict_denied_active`。
   - **自动兼容下联光口**：`is_local_ap_ifindex()` 动态排除所有本地注册的无线 AP 网口，因此终端迁往 `lan1..lan5` 有线口或下联 Mini-OLT 桥接的 `fttr0` 光口时均可无耦合识别。

### 4.3 独立配置与 `stagefp()` 零侵入机制（`usteer.init` + `luci-app-zte-roam r3`）

- **不触碰受保护配置**：固件升级（`sysupgrade -k`）时绝不在 `/etc/uci-defaults/*` 中改写 `/etc/config/wireless` 或 `/etc/config/usteer`。默认 `/etc/config/zte_roam` 仅包含 6 个非预设项（`enabled '0'`、`profile 'balanced'`、`fdb_evict_enabled '1'`、`mld_sta_roam '0'`、`legacy_sta_roam '0'`、`local_mode '0'`），留空所有由策略预设控制的门限，避免遮蔽预设切换。
- **内存叠加与无损回滚**：`package/zte/usteer/files/usteer.init` 在启动/重载时先执行原版 `ubus call usteer set_config`（加载未改动的 `/etc/config/usteer` 并重置内部默认值）；仅当 `zte_roam.global.enabled == '1'` 时，再通过 `ubus call usteer update_config` 在内存中叠加所选预设与用户显式覆写项。关闭 `enabled='0'` 并重载服务即可瞬时恢复原生 `usteer` 默认行为。
- **LuCI 光猫控制中心页面（`admin/ont/roam`）**：`package/zte/luci-app-zte-roam`（`1.0.0-r3`）复用统一 `.zont-page` 明/暗色设计系统（`zte-pon.css` + `zte-roam.css`），提供：
  - 6 项核心 KPI 看板（本地/远程节点数、2.4G↔5G 引导数、跨 AP/强切数、11k 请求/回包、FDB 清理/拦截、防乒乓/拒切）与 `fttr0` 下联光口回程状态徽标；
  - 射频拓扑表（信道负载条、`link_usable` 状态）、可搜索/筛选的已关联终端表（RSSI 信号条、`MLO`/`11k`/`11v`/`MBO` 能力徽标、静默时长、11k 邻居实测值）及最近 32 条漫游事件时间轴；
  - 3 张无遮蔽交互式策略预设卡（均衡/积极/温和，点击仅同步 `profile` 与输入框 `placeholder`，绝不往 UCI 写入遮蔽默认值）与 3 标签渐进式参数表单；
  - 最小权限 `rpcd` ACL（仅允许读写 `uci: zte_roam` 与只读调用 `usteer` / `network.device` ubus 接口，**零 shell `exec` 权限**）。

---

## 5. 为何当前默认保持 802.11r (FT) 关闭

固件中 `wpad-openssl` 已编译 802.11r 支持，但在 `zte-mld0`（Wi-Fi 7 MLO）上仍刻意保持 **802.11r 默认关闭**，主要基于两项源码级实证风险：

1. **当前 `hostapd-2025.08.26` 的 `wpa_auth_ft.c` 尚无 MLD 支持**：其仍使用链路地址 `sm->wpa_auth->addr`（而非 `mld_addr`）派生密钥，且每条链路独立分配 `ft_pmk_cache`（不像 `ml_pmksa` 跨链路共享）。若在 `zte-mld0` 上广播 `FT-SAE` / `FT-SAE-EXT-KEY`，现代 Wi-Fi 7 MLO 终端可能在首次关联时优先选用 FT AKM 而触发异常。
2. **FT 时序与 `mt7996e` WOE 绑定冲突**：在当前 `hostapd` 流程中，FT Auth 阶段会提前调用 `wpa_ft_install_ptk(sm, 0)`，在共享 `zte-mld0` 上可能覆盖旧链路的在用 PTK；而 FT Reassoc 阶段又先触发 `MT76_STA_EVENT_AUTHORIZE` 再调用 `SET_KEY`，导致 `mt7996e` 判定 `woe_ptk_ready == false` 而使 FT 漫游后的终端永久回退 CPU 转发。

因此，当前版本默认采用兼容性最佳、与原厂一致的 **802.11k + 802.11v + 智能双向引导 + FDB 零黑洞清理**；未来若开放 MLD 下的 802.11r，需补齐 MLD 感知的 `wpa_auth_ft.c` 与 `SET_KEY`-before-`AUTHORIZE` 时序补丁，并在 QEMU `mac80211_hwsim` 中同时通过「双链 MLO 终端」与「非 MLO 跨频 FT-SAE 漫游」门禁后再以可选开关释放。

---

## 6. 验证结果与边界说明

### 6.1 离线自动化验证（全部通过）

- `tests/wifi7/roam_usteer_policy.py`：直接提取并编译 `101-fttr-intelligent-roaming.patch` 中的真实 C 逻辑（`-std=gnu99 -Wall -Werror`），覆盖 `has_better_load` 修复、IEEE/Apple `rsni=0` 11k RCPI 换算、`Active → Passive → Table` 三模式回退（含 macOS `0x43` 场景）、2.4G 死区与指数退避防扫描风暴、双向 MLD 引导、负载门限、温和→强切 BTM 升级与恢复清零、3 次/60s 防乒乓冷却、MLO 保护、旧终端踢站门控，以及 3 因子 FDB 清理的全部 4 类正反用例（伪造 UDP 拦截、本地活跃拦截、过期广播拦截、合法迁移静默清理）。
- `tests/wifi7/roam_uci_safety.py`：直接编译 `hostapd/src/src/ap/ubus.c` 的 `hostapd_rrm_beacon_req()`，验证 ID `51` 编码与 `elem_len < 2` / `> 255` / `buf_len > 252` / `SSID > 32` 边界拦截；沙箱执行 `usteer.init` 证明开启/关闭及 3 套预设切换均保持 `/etc/config/{usteer,wireless}` SHA-256 逐字节不变。
- `tests/wifi7/roam_ubus.py`、`tests/wifi7/roam_guards.py`、`tests/wifi7/roam_ui.js`：验证 MLD ubus 契约、旧补丁守卫、LuCI 最小权限 ACL、无遮蔽预设卡与 DOM 渲染全部通过。

### 6.2 实机验收（G100S-17N3 实测已通过）

- **配置零侵入与预设热切换**：实机连续切换 `balanced` / `conservative` / `aggressive` 预设并验证 `enabled='0'` 回滚，`ubus call usteer get_config` 实时生效，全过程 `/etc/config/usteer` 与 `/etc/config/wireless` 磁盘 SHA-256 100% 字节一致。
- **802.11k ID `51` 边界与发包**：实机发送非法 `channel_reports: [[81]]` 被立即拒绝（`UBUS_STATUS_INVALID_ARGUMENT`）；发送合法多信道 `[[81,1,6,11],[128,36,44]]` 正常下发（`rc=0`），零掉线。
- **多终端共存与稳定性**：8 台真实终端（2.4G 5 台 + 5G 3 台，含双链 Wi-Fi 7 MLO 与 macOS `rrm=0x43`）共存运行下，零扫描风暴、零误踢、所有 WCID `no_try=0`、`rx_crc_errors=0`、`kernel_alerts=0`，WOE/TCF 与上联 XG-PON `O5` 均无任何退化。
- **LuCI 页面**：`/luci-static/resources/view/network/zte-roam.js` HTTP 200 正常加载，看板、拓扑、终端与事件表在 iStoreOS 明/暗主题下渲染正常。

### 6.3 尚未实机验证的边界（诚实标注）

以下两项受限于单台设备现场条件，已在离线单元测试覆盖逻辑，但尚未在多台物理设备实机联调：
1. **双机物理跨 AP 空口切换耗时与跨机 FDB 实测**：需要第二台运行 `usteer` 的 OpenWrt/iStoreOS 从路由（经有线 LAN 或 `fttr0` 光回程组网）实测终端物理移动切换毫秒数及 `fdb_evict_ok` 触发时延。
2. **原厂中兴 FTTR 从光猫直接纳管**：本固件不内置闭源 `multiapd`/`fttr`；若需直接纳管运行原厂固件的中兴 EasyMesh 从光猫，未来可在 `br-lan` 上叠加轻量级开源 IEEE 1905.1/EasyMesh Controller（无需改动底层 `hostapd` / `usteer` / `fttr0` 接口）。

---

## 7. 向其他 OpenWrt / Wi-Fi 7 板型移植清单

若希望将该无缝漫游能力移植到其他 OpenWrt 25.12 / iStoreOS（含非 ZTE 平台）设备上，仅需引入以下用户态文件：

1. `package/network/services/hostapd/src/src/ap/ubus.c`：同步 `hostapd_rrm_beacon_req()` 的 ID `51` `channel_reports` 边界编码改动。
2. `package/zte/usteer/`：完整复用 `Makefile`、`patches/100-mld-steering.patch`、`patches/101-fttr-intelligent-roaming.patch` 与 `files/usteer.init`（若目标设备非 MLD，单链路 AP 同样原生兼容）。
3. `package/zte/luci-app-zte-roam/`：完整复用（纯 `PKGARCH:=all` 前端包，仅依赖 `luci-base` 与 `usteer`；若目标机无 `luci-app-zte-pon`，`zte-roam.css` 亦自带基础样式降级）。
4. `tests/wifi7/{roam_usteer_policy.py,roam_uci_safety.py,roam_ui.js}`：加入 CI 即可在无真机条件下回归校验全部策略、FDB 门控与安全边界。
