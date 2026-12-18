# ZWRT 2.0 一键 OTA 升级引擎与前端接口契约（`luci.zte-ota`）

本文档定义 ZWRT 2.0 固件内置 OTA 升级引擎（`/usr/sbin/zte-ota` → `zte-core` 多调用 Rust 小程序）对外暴露的 **`luci.zte-ota` ubus/rpcd 接口契约**、**状态机与轮询时序**、**前端可直接复用的 LuCI `rpc.declare` 封装片段**，以及 **Release Manifest（`ota/latest.json`）发布流程**，供前端界面独立设计与接入使用。

---

## 1. 架构概览与五层防变砖保护

OTA 引擎采用 **零常驻内存（0 Idle RAM）** 设计：平时不运行后台守护进程，运行时缓存完全落在内存文件系统 `/var/run/zte-ota/` 与 `/tmp/zte-ota/`，对 SPI-NAND 零写入磨损；仅在 WAN 上线（`99-zte-ota-check` 热插拔）或用户主动操作时按需拉起短生命周期进程。

| 组件 | 路径 | 职责 |
| --- | --- | --- |
| Rust 核心引擎 | `/usr/sbin/zte-ota`（指向 `zte-core`） | 硬件探测、清单解析、流式 SHA-256、`curl` 直连/镜像下载、`sysupgrade` 校验与刷写 |
| rpcd 桥接插件 | `/usr/libexec/rpcd/luci.zte-ota` | 严格白名单校验 8 个 ubus 方法，透传 stdin JSON 至 `zte-ota rpc <method>`，异常兜底返回合法 JSON |
| 最小权限 ACL | `/usr/share/rpcd/acl.d/luci-zte-ota.json` | 权限组 `luci-zte-ota`：只读组含 `status`/`check`/`config_get`；写组含 `download`/`verify`/`apply`/`cancel`/`config_set` |
| UCI 持久配置 | `/etc/config/zte_ota`（`config ota 'main'`） | 开关、通道（`stable`/`beta`）、镜像模式（`auto`/`direct`/`proxy`/`custom`）、检测周期（1–168 小时） |
| 被动检测热插拔 | `/etc/hotplug.d/iface/99-zte-ota-check` | 仅在 `ACTION=ifup` 且 `INTERFACE=wan*` 时后台触发缓存感知检测；**永不自动下载或自动刷写** |
| 定时检测任务 | `/etc/uci-defaults/99-zte-ota-cron`（写入 `/etc/crontabs/root`） | 按设备分散分钟每小时触发一次缓存感知检测（受 `enabled` 与 `check_interval_hours` 约束），覆盖长在线不重拨与旁路由场景 |
| 运行态缓存 | `/var/run/zte-ota/{check.json,state.json}` | 原子写入（临时文件 + `rename`），供 `status` 在 `< 2 ms` 内无网络返回 |
| 镜像暂存区 | `/tmp/zte-ota/firmware.bin{.part,}` | 下载中写 `.part`，校验全部通过后原子改名为 `firmware.bin` |

### 五层防变砖闸门

1. **HTTPS 强校验与板型匹配**：仅放行安全 `https://` 地址；从 `/proc/device-tree/compatible`（回退 `/tmp/sysinfo/board_name`）识别当前机型并归一化别名（如 `zte,zxen-g100s-17n3` → `zte,g100s-17n3`），拒绝跨板型镜像。
2. **MTD 分区布局精确匹配（`compat_version`）**：解析 `/proc/mtd` 与镜像清单的 `compat_version` 强制一致（G100S 464M UBI = `2.0`、G100S 448M+Rescue = `3.0`、G100P/F7715TV3 256M = `1.0`），杜绝跨分区表刷写。
3. **内存余量闸门（RAM Guard）**：下载前与刷写前均读取 `/proc/meminfo`，要求 `MemAvailable >= image_size + 48 MiB`（为 `/tmp` tmpfs 与 OpenWrt `sysupgrade` stage2 内存根留足安全余量）。
4. **流式完整性与系统干跑验证**：下载完成后自动流式校验精确字节数、FIPS 180-4 SHA-256 以及 `/sbin/sysupgrade -T [-n]`；任一失败立即删除 `.part` 并进入 `error`。
5. **刷写前即时二次复核与分离执行**：`apply` 仅在 `phase == "ready"` 且 `ready_to_flash == true` 时放行，刷写前立即再次校验 `firmware.bin` 大小、SHA-256 与 48 MiB 内存余量，随后以分离进程延迟 2 秒执行 `/sbin/sysupgrade`（默认保留配置，仅当 `keep_config: false` 时传 `-n`），保证 RPC 响应先完整送达浏览器。

---

## 2. `luci.zte-ota` ubus 方法契约（共 8 个）

所有方法均通过 OpenWrt `ubus` 对象 `luci.zte-ota` 调用，且**统一返回单个 JSON 对象**：

- 成功时：`"ok": true` + 业务字段。
- 业务/校验/网络失败时：依然以 exit 0 返回结构化错误，前端无需捕获底层 RPC 崩溃：

```json
{
  "ok": false,
  "error": "Firmware SHA-256 checksum mismatch. Corrupted download has been deleted."
}
```

### 方法总览与 ACL 权限

| 方法 | ACL 权限 | 网络 I/O | 典型耗时 | 用途 |
| --- | --- | --- | --- | --- |
| `status` | `read` | 无 | `< 2 ms` | 读取本机信息、配置、最近一次检测缓存与当前实时状态 |
| `check` | `read` | 仅缓存过期或 `force=true` | 缓存命中 `< 5 ms`；联网 1–5 s | 检测远端 `latest.json`，计算可升级性与内存闸门（不下载） |
| `download` | `write` | 有（支持直连→代理回退） | 异步 `< 10 ms` 返回 | 后台下载固件并在完成后自动完成校验进入 `ready` |
| `verify` | `write` | 无 | 1–3 s | 对 `/tmp/zte-ota/firmware.bin` 重新执行大小 + SHA-256 + `sysupgrade -T` |
| `apply` | `write` | 无 | `< 300 ms` 返回，2 s 后刷机重启 | 二次复核 SHA-256 并触发分离式 `sysupgrade` 刷写 |
| `cancel` | `write` | 无 | `< 100 ms` | 终止下载进程、清理 `/tmp/zte-ota/firmware.bin*` 并重置为 `idle` |
| `config_get` | `read` | 无 | `< 2 ms` | 读取 `/etc/config/zte_ota` 当前生效配置 |
| `config_set` | `write` | 无 | `< 5 ms` | 局部更新并严格校验 `/etc/config/zte_ota` |

---

### 2.1 `status` — 即时状态快照（首页 / 轮询主入口）

**请求参数**：`{}`

**响应示例**（`check` 在从未检测过时为 `null`）：

```json
{
  "ok": true,
  "device": {
    "board": "zte,g100s-17n3",
    "board_label": "ZTE G100S-17N3",
    "compat_version": "2.0",
    "layout": "464 MiB UBI layout (compat 2.0)",
    "current_version": "2.0.0",
    "mem_total_bytes": 486539264,
    "mem_available_bytes": 307200000
  },
  "config": {
    "enabled": true,
    "channel": "stable",
    "manifest_url": "https://heroicus.github.io/ZWRT-G100S-17N3/ota/latest.json",
    "mirror_mode": "auto",
    "mirror_prefix": "https://ghfast.top/",
    "custom_manifest_url": "",
    "check_interval_hours": 12
  },
  "check": {
    "checked_at": 1765771200,
    "channel": "stable",
    "source": "direct",
    "manifest_url": "https://heroicus.github.io/ZWRT-G100S-17N3/ota/latest.json",
    "manifest_generated_at": "2026-12-15T04:00:00Z",
    "board": "zte,g100s-17n3",
    "compat_version": "2.0",
    "current_version": "2.0.0",
    "update_available": true,
    "latest_version": "2.0.1",
    "published_at": "2026-12-15T04:00:00Z",
    "notes": "ZWRT 2.0.1：提升长时间转发稳定性并优化系统响应。",
    "min_version": "1.0.0",
    "filename": "istoreos-zte-zx279133-zte_g100s-17n3-squashfs-sysupgrade.bin",
    "size": 34970271,
    "sha256": "ecd8f092bf374ca957f7582943ce5b4209b8caded08d08955f2684f21a9106e1",
    "artifact_compat_version": "2.0",
    "download_url": "https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v2.0.1/istoreos-zte-zx279133-zte_g100s-17n3-squashfs-sysupgrade.bin",
    "board_supported": true,
    "compat_matched": true,
    "min_version_ok": true,
    "ram_guard": {
      "enough_ram": true,
      "mem_available_bytes": 307200000,
      "required_bytes": 85301919,
      "headroom_bytes": 50331648,
      "image_size_bytes": 34970271,
      "message": "Memory check passed (292 MiB available, 81 MiB required)."
    },
    "error": null
  },
  "state": {
    "phase": "idle",
    "updated_at": 1765771200,
    "version": null,
    "filename": null,
    "expected_sha256": null,
    "actual_sha256": null,
    "bytes_done": 0,
    "bytes_total": 0,
    "percent": 0,
    "speed_bps": 0,
    "eta_sec": null,
    "active_source": null,
    "active_url": null,
    "keep_config": true,
    "ready_to_flash": false,
    "sysupgrade_tested": false,
    "worker_pid": null,
    "curl_pid": null,
    "error": null,
    "message": null
  },
  "phase": "idle",
  "current_version": "2.0.0",
  "latest_version": "2.0.1",
  "update_available": true,
  "ready_to_flash": false
}
```

> **前端提示**：`status` 在返回前会自动通过 `/proc/<pid>` 校验后台 worker 存活状态；若 worker 意外退出或 `/tmp/zte-ota/firmware.bin` 丢失，状态会自动收敛，无需前端额外容错。

---

### 2.2 `check` — 检查新版本

**请求参数**（均可选）：

```json
{
  "force": true,
  "background": false,
  "channel": "stable"
}
```

- `force`（boolean，默认 `false`）：`false` 时若 `check.json` 未超过 `check_interval_hours` 且通道/机型一致，直接返回缓存（`cached: true`）。
- `background`（boolean，默认 `false`）：`true` 时后台拉起 `_check-worker` 并立即返回。
- `channel`（`"stable" | "beta"`，可选）：临时覆盖本次检测通道，不修改 UCI 配置。

**同步 / 缓存命中响应**：

```json
{
  "ok": true,
  "cached": false,
  "update_available": true,
  "current_version": "2.0.0",
  "latest_version": "2.0.1",
  "device": { "...": "同 status.device" },
  "check": { "...": "同 status.check" }
}
```

**后台启动响应**（`background: true` 且未命中缓存）：

```json
{
  "ok": true,
  "started": true,
  "background": true,
  "channel": "stable",
  "worker_pid": 14820
}
```

---

### 2.3 `download` — 下载并自动校验固件

**请求参数**（均可选）：

```json
{
  "background": true,
  "source": "auto",
  "keep_config": true
}
```

- `background`（boolean，默认 `false`；**前端强烈建议传 `true`**）：避免 HTTP/rpcd 超时，随后通过 `status` 以 `500 ms` 间隔轮询进度。
- `source`（`"auto" | "direct" | "proxy" | "custom"`，可选）：临时覆盖本次下载镜像策略。
- `keep_config`（boolean，默认 `true`）：传递给自动触发的 `sysupgrade -T` 预检。

**后台启动响应**（`background: true`）：

```json
{
  "ok": true,
  "started": true,
  "background": true,
  "phase": "downloading",
  "worker_pid": 15204,
  "keep_config": true
}
```

**同步完成响应**（`background: false`）：

```json
{
  "ok": true,
  "phase": "ready",
  "ready_to_flash": true,
  "state": { "...": "同 status.state，phase='ready'，percent=100" }
}
```

---

### 2.4 `verify` — 手动复检已下载固件

对 `/tmp/zte-ota/firmware.bin` 重新执行精确字节数、流式 SHA-256 与 `sysupgrade -T [-n]`。若用户在准备刷写前切换了「保留配置 / 恢复出厂」开关，可在 `apply` 前重新调用一次 `verify`。

**请求参数**：

```json
{
  "keep_config": true
}
```

**响应示例**：

```json
{
  "ok": true,
  "phase": "ready",
  "ready_to_flash": true,
  "keep_config": true,
  "size": 34970271,
  "sha256": "ecd8f092bf374ca957f7582943ce5b4209b8caded08d08955f2684f21a9106e1",
  "state": { "...": "同 status.state" }
}
```

---

### 2.5 `apply` — 触发正式刷写与自动重启

仅当 `phase == "ready"` 且 `ready_to_flash == true` 时允许调用。引擎立即再次核对大小、SHA-256 与内存余量后，启动分离式刷机进程并在 2 秒后执行 `/sbin/sysupgrade`。

**请求参数**：

```json
{
  "keep_config": true
}
```

- `keep_config: true`（默认）：保留全部网络、无线与插件配置。
- `keep_config: false`：传入 `sysupgrade -n`，刷写后恢复默认出厂配置（UI 应要求用户二次确认）。

**响应示例**：

```json
{
  "ok": true,
  "phase": "flashing",
  "keep_config": true,
  "message": "Firmware flashing started (preserving current settings). The device will reboot automatically."
}
```

---

### 2.6 `cancel` — 取消下载并清理临时镜像

终止正在运行的下载/校验进程（`SIGTERM` → `SIGKILL`），删除 `/tmp/zte-ota/firmware.bin*`，并将 `state.json` 重置为 `idle`。

**请求参数**：`{}`

**响应示例**：

```json
{
  "ok": true,
  "phase": "idle",
  "message": "Upgrade cancelled.",
  "state": { "...": "phase='idle' 的空状态对象" }
}
```

---

### 2.7 `config_get` — 读取 OTA 配置

**请求参数**：`{}`

**响应示例**：

```json
{
  "ok": true,
  "config": {
    "enabled": true,
    "channel": "stable",
    "manifest_url": "https://heroicus.github.io/ZWRT-G100S-17N3/ota/latest.json",
    "mirror_mode": "auto",
    "mirror_prefix": "https://ghfast.top/",
    "custom_manifest_url": "",
    "check_interval_hours": 12
  }
}
```

---

### 2.8 `config_set` — 更新 OTA 配置

支持局部字段更新（仅传需要修改的字段即可），全部字段校验通过后原子写入 `/etc/config/zte_ota`。

**请求参数**（`luci.zte-ota` ubus 声明的可编辑字段）：

```json
{
  "enabled": true,
  "channel": "stable",
  "mirror_mode": "auto",
  "mirror_prefix": "https://ghfast.top/",
  "custom_manifest_url": "",
  "check_interval_hours": 12
}
```

- `mirror_mode` 取值说明：
  - `auto`（默认）：优先直连 GitHub / GitHub Pages，失败时自动回退至 `mirror_prefix` 代理加速（GitHub Pages 清单走代理时自动映射为 `raw.githubusercontent.com/.../gh-pages/...`，避免代理站对 `*.github.io` 返回 HTTP 403）。
  - `direct`：始终直连，不经代理。
  - `proxy`：对 `https://github.com/`、`https://raw.githubusercontent.com/` 与 `https://heroicus.github.io/ZWRT-G100S-17N3/` 强制走 `mirror_prefix`（要求 `mirror_prefix` 非空且为合法 `https://` URL，GitHub Pages 自动映射至 `raw.githubusercontent.com/.../gh-pages/...`）。
  - `custom`：清单使用 `custom_manifest_url`（要求非空且为合法 `https://` URL），镜像下载地址按清单中的 `url` 直连。
- `check_interval_hours`：自动钳位到 `1..168`（小时）。

**响应示例**：

```json
{
  "ok": true,
  "config": {
    "enabled": true,
    "channel": "stable",
    "manifest_url": "https://heroicus.github.io/ZWRT-G100S-17N3/ota/latest.json",
    "mirror_mode": "auto",
    "mirror_prefix": "https://ghfast.top/",
    "custom_manifest_url": "",
    "check_interval_hours": 12
  }
}
```

---

## 3. 状态机与前端推荐轮询策略

```mermaid
stateDiagram-v2
    [*] --> idle
    idle --> downloading : "download(background=true)"
    downloading --> verifying : "curl 完成"
    downloading --> idle : "cancel()"
    downloading --> error : "网络/源失败"
    verifying --> ready : "大小 + SHA-256 + sysupgrade -T 全部通过"
    verifying --> error : "校验或兼容性失败（自动删 .part）"
    ready --> verifying : "verify(keep_config)"
    ready --> flashing : "apply(keep_config)"
    ready --> idle : "cancel()"
    error --> downloading : "重新 download()"
    error --> idle : "cancel()"
    flashing --> [*] : "设备约 2s 后开始刷写并自动重启"
```

### 推荐 UI 交互与轮询节拍

| 场景 | 调用方法 | 轮询间隔 | 说明 |
| --- | --- | --- | --- |
| 打开首页 / 侧边栏红点 | `status` | 仅打开时 1 次（`< 2 ms`） | 读取 `update_available`、`latest_version`、`phase`；零网络阻塞 |
| 点击「检查更新」 | `check({ force: true, background: false })` | 单次请求 | 直接拿最新 `check` 结果并渲染版本号、更新说明与 `ram_guard` 提示 |
| `phase` 为 `downloading` 或 `verifying` | `status` | **`500 ms`** | 渲染 `state.percent`、`state.bytes_done / state.bytes_total`、`state.speed_bps`、`state.eta_sec`、`state.active_source`；**`document.hidden === true` 时暂停轮询** |
| `phase` 进入 `ready` 或 `error` | 停止高频轮询 | — | `ready` 解锁「立即安装」按钮；`error` 展示 `state.error` 并提供「重试 / 取消」 |
| 点击「立即安装」后 `phase === "flashing"` | 停止 `ubus` 轮询 | 延迟 15 s 后每 3 s 探测首页 | 展示「正在写入固件，请勿断电」，等待路由器重启恢复后刷新页面 |

---

## 4. LuCI 前端即拿即用封装片段（`rpc.declare`）

可直接放入 LuCI 资源文件（例如 `htdocs/luci-static/resources/zte-ota/api.js`），依赖 OpenWrt / iStoreOS 25.12 原生 `rpc` 模块（确保页面 ACL 引用 `luci-zte-ota`）：

```javascript
'use strict';
'require baseclass';
'require rpc';

var callOtaStatus = rpc.declare({
	object: 'luci.zte-ota',
	method: 'status',
	expect: { '': {} }
});

var callOtaCheck = rpc.declare({
	object: 'luci.zte-ota',
	method: 'check',
	params: [ 'force', 'background', 'channel' ],
	expect: { '': {} }
});

var callOtaDownload = rpc.declare({
	object: 'luci.zte-ota',
	method: 'download',
	params: [ 'background', 'source', 'keep_config' ],
	expect: { '': {} }
});

var callOtaVerify = rpc.declare({
	object: 'luci.zte-ota',
	method: 'verify',
	params: [ 'keep_config' ],
	expect: { '': {} }
});

var callOtaApply = rpc.declare({
	object: 'luci.zte-ota',
	method: 'apply',
	params: [ 'keep_config' ],
	expect: { '': {} }
});

var callOtaCancel = rpc.declare({
	object: 'luci.zte-ota',
	method: 'cancel',
	expect: { '': {} }
});

var callOtaConfigGet = rpc.declare({
	object: 'luci.zte-ota',
	method: 'config_get',
	expect: { '': {} }
});

var callOtaConfigSet = rpc.declare({
	object: 'luci.zte-ota',
	method: 'config_set',
	params: [
		'enabled',
		'channel',
		'mirror_mode',
		'mirror_prefix',
		'custom_manifest_url',
		'check_interval_hours'
	],
	expect: { '': {} }
});

function unwrap(res) {
	if (!res || typeof res !== 'object')
		return Promise.reject(new Error('Invalid OTA RPC response'));
	if (res.ok === false)
		return Promise.reject(new Error(res.error || 'OTA operation failed'));
	return res;
}

return baseclass.extend({
	status: function() {
		return callOtaStatus().then(unwrap);
	},

	check: function(opts) {
		var o = opts || {};
		return callOtaCheck(
			o.force === true,
			o.background === true,
			o.channel || null
		).then(unwrap);
	},

	download: function(opts) {
		var o = opts || {};
		return callOtaDownload(
			o.background !== false,
			o.source || null,
			o.keep_config !== false
		).then(unwrap);
	},

	verify: function(keepConfig) {
		return callOtaVerify(keepConfig !== false).then(unwrap);
	},

	apply: function(keepConfig) {
		return callOtaApply(keepConfig !== false).then(unwrap);
	},

	cancel: function() {
		return callOtaCancel().then(unwrap);
	},

	configGet: function() {
		return callOtaConfigGet().then(unwrap);
	},

	configSet: function(patch) {
		var p = patch || {};
		return callOtaConfigSet(
			p.enabled !== undefined ? !!p.enabled : null,
			p.channel !== undefined ? String(p.channel) : null,
			p.mirror_mode !== undefined ? String(p.mirror_mode) : null,
			p.mirror_prefix !== undefined ? String(p.mirror_prefix) : null,
			p.custom_manifest_url !== undefined ? String(p.custom_manifest_url) : null,
			p.check_interval_hours !== undefined ? Number(p.check_interval_hours) : null
		).then(unwrap);
	},

	/**
	 * 500ms 高频轮询器：仅在 downloading / verifying 阶段活跃，页面切后台自动暂停。
	 */
	createPoller: function(onUpdate, onError) {
		var timer = null;
		var stopped = false;

		function schedule(delayMs) {
			if (stopped)
				return;
			clearTimeout(timer);
			timer = setTimeout(tick, delayMs);
		}

		function tick() {
			if (stopped)
				return;
			if (typeof document !== 'undefined' && document.hidden) {
				schedule(1000);
				return;
			}
			callOtaStatus().then(unwrap).then(function(data) {
				if (stopped)
					return;
				onUpdate(data);
				if (data.phase === 'downloading' || data.phase === 'verifying')
					schedule(500);
			}).catch(function(err) {
				if (!stopped && onError)
					onError(err);
				schedule(1500);
			});
		}

		return {
			start: function() { stopped = false; tick(); },
			stop: function() { stopped = true; clearTimeout(timer); timer = null; }
		};
	}
});
```

---

## 5. `ota/latest.json` 清单规范与发布命令

### 5.1 `zwrt-ota-manifest/v1` Schema

```json
{
  "schema": "zwrt-ota-manifest/v1",
  "generated_at": "2026-12-15T04:00:00Z",
  "channels": {
    "stable": {
      "version": "2.0.0",
      "published_at": "2026-12-15T04:00:00Z",
      "notes": "ZWRT 2.0.0 iStoreOS Edition",
      "min_version": "1.0.0",
      "boards": {
        "zte,g100p-17n3-256m": {
          "filename": "istoreos-zte-zx279133-zte_g100p-17n3-256m-squashfs-sysupgrade.bin",
          "size": 34970005,
          "sha256": "e060cc121fe45e2b61054253742b81b40f2fb9f0e463ab0eb68a31d5d2e2e215",
          "compat_version": "1.0",
          "url": "https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v2.0.0/istoreos-zte-zx279133-zte_g100p-17n3-256m-squashfs-sysupgrade.bin"
        },
        "zte,g100s-17n3": {
          "filename": "istoreos-zte-zx279133-zte_g100s-17n3-squashfs-sysupgrade.bin",
          "size": 34970271,
          "sha256": "ecd8f092bf374ca957f7582943ce5b4209b8caded08d08955f2684f21a9106e1",
          "compat_version": "2.0",
          "url": "https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v2.0.0/istoreos-zte-zx279133-zte_g100s-17n3-squashfs-sysupgrade.bin"
        }
      }
    },
    "beta": null
  }
}
```

### 5.2 使用 `tools/g100s-17n3/gen-ota-manifest.py` 生成与校验

从 v2.3.0 起，发布目录使用 [三种板型的短文件名](../../README.md#选择固件)。生成器解析每个 `*-sysupgrade.bin` 的 `fwtool` 元数据，提取板型和 `compat_version`，有 `SHA256SUMS.txt` 时核对摘要。短文件名只用于下载，不能代替板型校验。签名清单还须核对每个板型对应的文件名与 URL；旧版示例保留原发布文件名。

以下前两条命令仅演示历史格式。正式发布使用步骤 3 和 4，需预先签署三份升级镜像并重新生成校验清单。

```bash
# 1. 发布稳定版（stable）清单
tools/g100s-17n3/gen-ota-manifest.py \
  --release-dir /Users/heroicus/Desktop/ZWRT-2.0-iStoreOS \
  --tag v2.0.0 \
  --channel stable \
  --min-version 1.0.0 \
  --notes "ZWRT 2.0.0 iStoreOS Edition：性能优化与系统稳定性提升" \
  --output ota/latest.json

# 2. 追加测试版（beta）且完整保留现有 stable 通道
tools/g100s-17n3/gen-ota-manifest.py \
  --release-dir /path/to/ZWRT-2.1.0-rc1 \
  --tag v2.1.0-rc1 \
  --channel beta \
  --notes-file release-notes-beta.txt \
  --merge-existing ota/latest.json \
  --output ota/latest.json

# 3. 正式签名发布：校验签名镜像、生成带防回退字段的清单与分离签名（推荐）
tools/g100s-17n3/gen-ota-manifest.py \
  --signed \
  --release-dir /path/to/signed-release \
  --tag v2.3.0 \
  --channel stable \
  --public /path/to/release-current.pub \
  --secret /path/to/offline-release.sec \
  --build-id <40-hex-commit> \
  --sequence 230 \
  --expires-at <unix-timestamp> \
  --output ota/latest.json

# 4. 发布前独立校验（正式签名发布需附带 --signed --public）
tools/g100s-17n3/gen-ota-manifest.py --verify ota/latest.json --signed --public /path/to/release-current.pub
```

> **签名与防回退契约**：完整签名校验、`ota/latest.json.sig`、防回退序号与重启后确认契约见 [`08-upgrade-and-telemetry-contracts.md`](08-upgrade-and-telemetry-contracts.md)。
>
> **更新说明编写规范**：`--notes` / `--notes-file` 将直接展示给终端用户，请使用简洁明了的功能与体验描述，避免写入内部补丁编号或底层构建标识。
