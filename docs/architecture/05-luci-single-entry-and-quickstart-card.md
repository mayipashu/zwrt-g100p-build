# LuCI 单一入口光猫控制中心与 iStoreOS 原生首页卡片架构

本文档记录 `Heroicus/ZWRT-G100S-17N3` 在 OpenWrt / iStoreOS 25.12 LuCI 之上构建「**光猫模块**」统一前端架构、**iStoreOS QuickStart 原生首页卡片（`quickstart-card-v1`）**、**离线 99 应用 Retina 图标集**、**零队列应用流量视图**以及 **MLO 安全射频编辑补丁**的完整设计、契约边界与验证体系。

---

## 1. 设计原则与演进背景

在传统光猫 OpenWrt 固件中，PON、NPU 加速、SQM 流控、FTTR 漫游、IPTV 与应用识别往往各自挂载零散的 LuCI 菜单与重复看板，导致以下典型问题：

1. **多入口重复与信息割裂**：同一套硬件遥测（光功率、网口速率、NPU 流表、队列统计）在多个页面重复渲染，且配置与实时状态混杂；
2. **首页注入与缓存破坏**：通过全局 `preload/` 劫持 DOM 注入首页卡片，容易与 iStoreOS QuickStart 的布局拖拽、明暗主题和浏览器 `sessionStorage` 模块缓存冲突；
3. **明暗主题失配与外部 CDN 依赖**：未受控的 `@media (prefers-color-scheme: dark)` 会破坏 Argon 主题的手动浅色模式，外链图标在离线/光猫管理网段下全部失效；
4. **MLO 无线射频编辑误伤**：原生 LuCI `wireless.js` 仅允许在接口编辑弹窗中修改射频参数，容易误改已合并的 Wi-Fi 7 MLO 托管接口快照，或在 2.4 GHz 频段放行非法的 80/160 MHz 频宽。

为此，本固件在 `v1.4.0`–`v1.4.3` 确立了五项核心前端架构原则：

- **Single-Entry（单一入口，零重复展示）**：每个域只在唯一权威入口展示和配置；
- **100% 离线原生（Zero CDN / Zero `innerHTML`）**：所有 SVG、WebP 图标集与样式全部随固件本地打包，严禁外链和字符串 HTML 拼接；
- **严格协议适配**：首页卡片走 iStoreOS 官方 `quickstart-card-v1` ABI，遵循 `< 8 KiB` JSON 预算与声明式清单校验；
- **明暗双主题安全**：所有样式限定在命名空间作用域内，严格区分 Argon 的 `body[theme="light"|"dark"|"normal"]` 与 QuickStart 的 `--qs-card-*` CSS 变量；
- **前后端读写边界与离线单测**：所有视图均配套 Node.js / Python 离线自动化回归套件，保障最小权限 ACL 与 LuCI 25.12 合规。

---

## 2. 单一入口菜单拓扑与职责划分

```mermaid
flowchart TD
    Root["iStoreOS / LuCI 管理后台"]
    QS["首页 QuickStart - plugin.zte-apps 原生只读卡片"]
    Apps["状态 - 应用流量 (admin/status/apps · 零队列)"]
    IPTV["网络 - IPTV 专网 (admin/network/zte-iptv)"]
    Wifi["网络 - 无线 (wireless.js 独立编辑射频)"]
    ONT["光猫模块 (admin/ont · order=75)"]

    ONT --> S1["概览状态 (order=10) - PON / Mini-OLT / SoC / 物理口"]
    ONT --> S2["光猫配置 (order=20) - 认证 / 拨号 / 克隆 / 协议微调"]
    ONT --> S3["硬件加速 (order=30) - NPU / FullCone / CPUFreq / Wi-Fi 7 / SQM"]
    ONT --> S4["全光无缝漫游 (order=35) - usteer 11k/11v / 防乒乓 / 客户端表"]
    ONT --> S5["诊断维护 (order=40) - 光路控制 / Mini-OLT / MTD 备份 / 抓包"]

    Root --> QS
    Root --> Apps
    Root --> IPTV
    Root --> Wifi
    Root --> ONT
```

### 各入口与所属软件包对照

| 菜单路径 | 页面名称 | 所属软件包（v1.4.3） | 视图源码 | 职责边界 |
| --- | --- | --- | --- | --- |
| QuickStart 首页 | 活跃应用（只读卡片） | `luci-app-zte-sqm 2.1.0-r10` | `htdocs/luci-static/zte-apps/card.c1779186c099.js` | 仅展示具名活跃应用图标、在线绿点与终端名；纯只读、无跳转按钮、无 Q0–Q7 队列噪音 |
| `admin/status/apps` | 状态 → 应用流量 | `luci-app-zte-sqm 2.1.0-r10` | `htdocs/luci-static/resources/view/status/apps.js` | 全屋具名应用流量占比（双环形图/柱状图 + 按终端抽屉）；严格禁止展示 SQM 队列或流控策略 |
| `admin/ont/status` | 光猫模块 → 概览状态 | `luci-app-zte-pon 4.0.0-r6` | `htdocs/luci-static/resources/view/zte-pon/status.js` | 基于 C 原生 `zte.pon` SeqLock 共享内存的零抖动 DOM 局部刷新：光功率仪表、Mini-OLT 激光状态、SoC 温度/内存、全端口矩阵 |
| `admin/ont/config` | 光猫模块 → 光猫配置 | `luci-app-zte-pon 4.0.0-r6` | `htdocs/luci-static/resources/view/zte-pon/config.js` | 按硬件光模块能力动态过滤可选 PON 模式、认证参数、WAN/NAT 绑定、设备克隆 |
| `admin/ont/npu` | 光猫模块 → 硬件加速 | `luci-app-zte-sqm 2.1.0-r10` | `htdocs/luci-static/resources/view/network/zte-sqm.js` | NPU 硬件流表、ZX279201 2.5G 桥接、WOE Wi-Fi 7 (MRU/MLO)、CPUFreq `688–1200 MHz`、8 级硬件队列 SQM 与 Autorate |
| `admin/ont/roam` | 光猫模块 → 全光无缝漫游 | `luci-app-zte-roam 1.0.0-r3` | `htdocs/luci-static/resources/view/network/zte-roam.js` | `usteer` 多节点拓扑、11k/11v/防乒乓 KPI 看板、可筛选客户端表、预设策略卡与可折叠高级阈值 |
| `admin/ont/diagnostics` | 光猫模块 → 诊断维护 | `luci-app-zte-pon 4.0.0-r6` | `htdocs/luci-static/resources/view/zte-pon/diagnostics.js` | 光路重注册/校准、Mini-OLT 1490nm 激光安全控制、MTD 原厂备份、结构化 OMCI/事件抓包分析 |
| `admin/network/zte-iptv` | 网络 → IPTV 专网 | `luci-app-zte-iptv 2.0.0-r11` | `htdocs/luci-static/resources/view/zte-iptv/main.js` | 专网桥连、纯 fw4 OMCProxy 组播代理、MSD+FCC 单播转换与 M3U 转换工具 |

> **注**：`luci-app-zte-fwslot` 在 Makefile 中仅面向 `zte_zxslc-sr1010` 构建，不安装在 G100S-17N3 / G100P-17N3 固件中。

---

## 3. 共享设计系统与明暗主题安全规范

统一视觉规范位于 `package/zte/luci-app-zte-pon/htdocs/luci-static/resources/zte-pon/zte-pon.css`（约 34 KiB），所有自定义样式均严格收敛在 `.zont-page` 作用域下，避免污染 LuCI 原生表单与 iStoreOS 顶栏：

- **Token 化颜色与数值排版**：定义 `--zp-canvas`、`--zp-card`、`--zp-ink`、`--zp-ok/warn/err` 等语义 CSS 变量；所有遥测数字启用 `font-variant-numeric: tabular-nums`，杜绝刷新跳动；
- **Argon 浅色模式保护**：在 iStoreOS 上，Argon 主题通过 `body[theme="light"]` / `body[theme="dark"]` / `body[theme="normal"]` 控制外观，而操作系统可能处于深色模式。若 CSS 裸写 `@media (prefers-color-scheme: dark)`，会导致用户在 Argon 设为浅色时局部变黑。本固件所有样式表均采用显式深色选择器或排除 `body[theme="light"]` 守卫（并在离线单测中自动扫描拦截）；
- **LuCI 25.12 交互合规（v1.4.3）**：
  - 全量 4 个已安装 ZTE LuCI 插件中所有 `E('button', ...)` 显式声明 `'type': 'button'`，防止浏览器默认 `submit` 触发表单误提交；
  - 所有 `ui.showModal(...)` 统一传入 `'cbi-modal'` 类名及 `button-row right` 底部按钮组，确保 Escape 关闭与焦点生命周期正常；
  - 所有后台轮询（`zte-pon/status.js`、`zte-sqm.js`、`status/apps.js`、`card.c1779186c099.js`、`zte-roam.js`、`zte-iptv/main.js`）均检查 `document.hidden`，页面切至后台时暂停 RPC 轮询以降低路由器 CPU 唤醒；
  - `luci-app-zte-iptv` 在 `v1.4.3` 引入惰性标签页挂载（`ensureTabMounted`）与当前标签页局部状态刷新，避免打开页面时一次性构建并重绘三个无关 `form.Map`。

---

## 4. iStoreOS 原生首页卡片（`quickstart-card-v1`）深度解析

早期的 `preload/` 注入脚本虽然能把卡片插进首页，但会绕过 QuickStart 的网格排版系统、导致卡片高度冲突，且在升级移除旧脚本后容易因浏览器 `sessionStorage` 缓存引发 `404`。自 `v1.4.1` 起，本固件全面切换为 iStoreOS 原生插件卡片 ABI。

### 4.1 端到端数据流与字节预算

```mermaid
sequenceDiagram
    participant QS as "iStoreOS QuickStart (Vue 3 宿主)"
    participant Card as "card.c1779186c099.js (ESM)"
    participant Lua as "zte_apps_card.lua (LuCI 控制器)"
    participant Ctl as "sqm-npu-ctl mac-snap"
    participant Icons as "zte-app-icons/{apps.json,sprite.webp}"

    QS->>Card: 加载 cards.d/zte-apps.json 清单并挂载组件
    loop 每周期轮询 (document.hidden 时暂停)
        Card->>Lua: context.request('/cgi-bin/luci/admin/services/zte-apps/card')
        Lua->>Ctl: 执行只读 mac-snap (读取 NPU 内存快照)
        Ctl-->>Lua: 全终端应用字节与命中计数 JSON
        Lua->>Icons: 缓存读取 apps.json (仅首次读盘)
        Lua->>Lua: 丢弃 app_id<=0 与泛化桶 · 规范化别名 · 合并 Top 14
        Lua-->>Card: 紧凑 JSON (< 7,400 B，严格 <= 8,192 B 上限)
        Card->>Card: 计算帧间 Δbytes/Δhits 判定在线绿点并渲染 WebP 雪碧图
    end
```

### 4.2 关键实现约束（已在实机与离线测试中固化）

| 组件 | 路径 | 必须遵守的硬性约束 |
| --- | --- | --- |
| 卡片声明清单 | `package/zte/luci-app-zte-sqm/root/usr/share/quickstart/cards.d/zte-apps.json` | 文件名主干**禁止包含点号**（如 `plugin.zte-apps.json` 会被 QuickStart `pi()` 校验器以 `invalid_filename` 拒绝）；必须包含精确 10 个顶层键，`id` 匹配 `^plugin\.[a-z][a-z0-9-]{0,47}$`，`entry` 携带 8–64 位十六进制内容哈希 |
| Vue 3 ESM 模块 | `package/zte/luci-app-zte-sqm/htdocs/luci-static/zte-apps/card.c1779186c099.js` | 从 `/luci-static/quickstart/card-runtime-v1.js` 导入 `defineComponent`/`h`/`ref`；导出 `apiVersion = 1`；样式复用宿主 `--qs-card-*` 变量自动跟随 QuickStart 明暗主题；**纯只读展示**（零 `<a>` / `<button>` / 页面跳转） |
| Lua 聚合接口 | `package/zte/luci-app-zte-sqm/root/usr/lib/lua/luci/controller/zte_apps_card.lua` | QuickStart 的 `context.request()` 强制限制响应体 `<= 8,192` 字节 UTF-8 JSON；后端丢弃 `app_id <= 0` 的兜底桶与 36 个泛化分类名（如「社交通讯服务」「常规未归类流量」），完成中英文别名归并（如「在线高清视频」→ `YouTube`、「飞书协作」→ `飞书`），取前 14 个具名应用并附带图标雪碧图坐标 `[col, row]`，稳控在 `< 7,400 B` |
| 布局注入钩子 | `package/zte/luci-app-zte-sqm/root/etc/uci-defaults/99-zte-apps-card-layout` | 幂等修改 `/etc/quickstart/home-layout.json`，将 `plugin.zte-apps` 置于首行；**完整保留** `{format, generation, revision, value, migration}` 外层信封、`schemaVersion: 4`、空数组 `"diableDisplay":[]`（修正 Lua 空表序列化为 `{}` 的坑）及 `0600` 文件权限 |
| 升级会话兼容空壳 | `package/zte/luci-app-zte-sqm/htdocs/luci-static/resources/preload/zte_home_apps.js` | 仅 64 字节（`return baseclass.extend({});`），零 DOM/网络副作用；用于防止老版本用户升级后浏览器旧标签页 `sessionStorage` 预加载缓存报 `404` |
| 最小权限 ACL | `package/zte/luci-app-zte-sqm/root/usr/share/rpcd/acl.d/luci-app-zte-sqm.json` | 拆分为独立的只读组 `luci-zte-home-apps`（仅允许 `cgi-io: exec` 与 `/usr/sbin/sqm-npu-ctl mac-snap`，无任何 `write` 权限），避免污染 `luci-app-zte-sqm` 主组「读命令必须全部以 `status` 结尾」的安全不变量 |

---

## 5. 离线 99 应用 Retina 图标集与零队列「应用流量」页

### 5.1 为什么不放在 `/www/luci-static/resources/zte-sqm-icons`？

`package/zte/luci-app-zte-sqm/root/etc/uci-defaults/99-zte-sqm-icons` 会在首次启动时执行 `rm -rf /www/luci-static/resources/zte-sqm-icons` 并将其软链到 `/tmp/run/sqm-npu-icons`（用于兼容外置 `oaf.db` 内的动态图标）。因此，本固件随镜像内置的 99 款官方应用 Retina 图标集独立存放在：

- `package/zte/luci-app-zte-sqm/htdocs/luci-static/resources/zte-app-icons/sprite.webp`（`10 × 10` 网格、单格 `64×64 px`、总计约 `95 KiB`）
- `package/zte/luci-app-zte-sqm/htdocs/luci-static/resources/zte-app-icons/apps.json`（约 `5.1 KiB`，支持 `by_name` 126 条映射 + `by_id` 99 条 ID 映射 + 版本指纹 `ver` 用于缓存刷新）
- 生成脚本：`package/zte/luci-app-zte-sqm/tools/gen-app-icons.py`

前端通过单张 CSS `background-image` + `background-size: 1000% 1000%` + `background-position` 渲染全部应用图标，零外网请求、单次 HTTP 缓存即可覆盖 99 款主流应用（微信、抖音、B站、YouTube、Netflix、Steam、英雄联盟手游、飞书等），对未收录应用自动回退到按分类着色（`CAT_COLOR`）的首字徽章。

### 5.2 零队列 `状态 → 应用流量`（`view/status/apps.js`）

- 仅服务于「**全屋谁在用什么应用、流量分布如何**」这一单一问题；
- 与 Lua 卡片共享同一套具名应用归并表与泛化桶过滤规则，确保首页卡片与详情页数据口径 100% 一致；
- 提供双视图图表（应用流量占比环形图 + 排行柱状图）与按终端下钻抽屉；
- **严格隔离 SQM 队列**：离线测试 `tests/accel/test_home_apps.js` 显式断言源码中不得出现 `Q0..Q7` 队列标签、策略列或流控配置入口，彻底消除页面职责重叠。

---

## 6. `v1.4.3`–`v1.4.4` CPUFreq `688–1200 MHz`、NPU ZCAM 遥测与 Autorate UI 校验对齐

在 `v1.4.3` 经实机拷机与原厂 DTB 核验确认 G100S-17N3 固定供电轨的真实安全上限为 `688–1200 MHz`（`opp-1300`/`opp-1400` 禁用）并同步上游 `#152/#155` SQM Autorate 后，前端与状态助手完成了全链路对齐，并在 `v1.4.4` 补齐了 NPU 硬件流遥测解析与 Autorate 参数边界防护：

1. **将上限由 `1000000 kHz` 提升至 `1200000 kHz` 并补全下限控制**：
   - `package/zte/luci-app-zte-sqm/root/usr/sbin/zte-npu-status`：
     - `cpu_config()` 增加 `min_key`（`cpufreq.@cpufreq[0].minfreq` / `cpufreq.global.minfreq0`），`status` 新增 `cpu_saved_min` 字段；
     - `set-cpufreq <gov|-> [max_khz|-] [min_khz|-]` 将上限由 `1000000` 放宽至实机验证安全的 `1200000` kHz（仍严格校验 `scaling_available_frequencies` 与 `eff_min <= eff_max`，拒绝 `> 1200000` 越界值），完全兼容旧的 2 参数调用；
     - 写入 sysfs 时严格遵守**升频先写 `scaling_max_freq` 后写 `scaling_min_freq`、降频先写 `scaling_min_freq` 后写 `scaling_max_freq`**，防止跨区间切换时被内核 cpufreq 子系统拒绝；
     - **NPU `zcam_used` / `hw_flows` 解析修复（`v1.4.4`）**：`/sys/kernel/debug/zx279133-flows-19000000.ethernet` 将 `host_sync pending <P> error <E> zcam_used <Z>` 输出在全部活跃硬件流条目之后（此前 `head -n 1` 在有流卸载时始终错读第 1 条流并报 `0`）。现通过单次 `awk` 扫描精准匹配 `^host_sync ` 行并统计活跃硬件流条目数 `hw_flows`，不泄露任何私有流键或 MAC。
   - `package/zte/luci-app-zte-sqm/htdocs/luci-static/resources/view/network/zte-sqm.js`：
     - 将 `CPU_FREQ_CAP_KHZ` 放宽至 `1200000`（原代码在 `cpu_max_khz > 1000000` 时会直接隐藏整个频率下拉框）；
     - 新增「**CPU 最低频率下限**」（`_npu_cpu_min`），与「**CPU 最高频率上限**」（`_npu_cpu_max`）互相校验 `min <= max`，提交后逐项回读验证实时 sysfs 与持久 UCI 一致。
2. **Autorate `#152/#155` 对齐与参数防呆（`v1.4.4`）**：
   - 延迟探测节点占位符由 `1.1.1.1` 替换为国内高可用反射节点 `223.5.5.5 119.29.29.29 114.114.114.114`（静态测试断言整个 `luci-app-zte-sqm` 中零 `1.1.1.1`）；
   - `autorate_inc_ms` / `autorate_dec_ms` 强制校验 `range(1,500)` / `range(1,1000)` 且跨字段要求 `dec_ms >= inc_ms`，消除填 `0` 触发 1 ms 抖动暴降到 `35%` 的误配风险；
   - `autorate_max_pct` 范围与默认值同步为 `range(10,120)` / 默认 `105`（与 `sqm_ctl.c` 和 `sqm-npu-autorate.c` 一致）；
   - 当 `autorate='1'` 且上下行带宽上限均为 `0`（或流控未启用/处于均分模式）时，在「动态调速」页签、实时状态 KPI 及保存并应用后显式给出待机提示；
   - 实时状态看板为 `#152` 新增状态区（`idle`/`hold`/`safe`/`alarm`/`alarm_ul`/`alarm_dl`/`alarm_loss`）提供语义中文标签、告警着色与实时动态限速（`↑/↓ Mbps`）展示。

---

## 7. MLO 安全射频编辑补丁（`wireless.js`）

原生 LuCI `modules/luci-mod-network/htdocs/luci-static/resources/view/network/wireless.js` 缺少独立的射频（`wifi-device`）编辑入口；在 Wi-Fi 7 MLO 合并双频主热点后，用户若进入接口编辑页修改信道/频宽，不仅容易误改 MLO 托管接口配置，还可能在 2.4 GHz 频段因未过滤频宽列表而误选非法的 80/160 MHz。

本固件通过构建期指纹校验脚本与精确补丁解决该问题：

- 补丁文件：`tools/g100s-17n3/luci-wireless-radio-edit.patch`
- 安装脚本：`tools/g100s-17n3/prepare-luci-wireless.sh`（先校验上游 `wireless.js` SHA-256，零 fuzz 应用补丁，再校验目标 SHA-256）
- 核心改动：
  1. 在 **网络 → 无线** 的每个射频行新增独立「**编辑射频**」弹窗，仅编辑 `wifi-device`（信道、频宽、发射功率、国家码等），不触碰 MLO 托管 `wifi-iface`；
  2. 新增 `filterHTModesForBand()`，确保 2.4 GHz 射频不允许选择超过 40 MHz 的非法频宽；
  3. 当检测到射频上存在活跃 MLO 接口（`has_active_mlo_on_radio()`）时给出清晰提示并保护托管配置。

---

## 8. 离线自动化验证体系

所有 LuCI 前端与辅助脚本改动均可在 macOS / Linux 开发机上不依赖实机完成离线回归测试：

| 测试套件 | 命令 | 覆盖范围 |
| --- | --- | --- |
| 原生 QuickStart 卡片与零队列应用页 | `node tests/accel/test_home_apps.js` | 清单 10 键格式与文件名校验、Vue 3 最小运行时渲染、`< 8 KiB` Lua 契约、`99-zte-apps-card-layout` 幂等性、64B preload 空壳、零 `innerHTML`/零 CDN/零队列 |
| NPU/CPUFreq 助手离线测试 | `python3 -B -m unittest tests/accel/test_helper.py` | 14 项用例：`status` JSON、ACL 边界、`set-cpufreq` `688128..1200000` 跨界写序与越界拦截、ZX279201 SPI 桥接、WOE 终端采样 |
| 硬件加速与流控视图测试 | `node tests/accel/test_view.js` | `zte-sqm.js` 全量表单校验、`minfreq`/`maxfreq` 联动与回读、Autorate `#152` 状态与 `range(10,120)`、零 `1.1.1.1`、Wi-Fi 7 开关 |
| PON 概览/配置/诊断视图测试 | `node tests/pon/pages.cjs` | `zte.pon` SeqLock SHM 渲染、Mini-OLT 控制、诊断弹窗与 Single-Entry 约束 |
| Wi-Fi 7 与 FTTR 漫游视图测试 | `node tests/wifi7/ui.js` / `node tests/wifi7/roam_ui.js` | MRU/MLO 开关状态机、漫游拓扑/客户端筛选、预设防遮蔽与 XSS 安全 |
| 无线射频编辑补丁测试 | `python3 -B -m unittest tests/release/test_luci_wireless.py` | 上游指纹验证、补丁精确应用、2.4 GHz 频宽过滤与 MLO 射频编辑行为 |
