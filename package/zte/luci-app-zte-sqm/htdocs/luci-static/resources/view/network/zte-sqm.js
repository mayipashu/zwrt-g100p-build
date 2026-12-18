'use strict';
'require view';
'require dom';
'require fs';
'require ui';
'require uci';
'require rpc';
'require form';
'require tools.widgets as widgets';

var CSS_ID = 'zont-stylesheet-v52';
var CSS_HREF = L.resource('zte-pon/zte-pon.css') + '?v=52';

function ensureCss() {
	if (typeof document === 'undefined' || !document.getElementById || !document.head || document.getElementById(CSS_ID))
		return;
	var link = document.createElement('link');
	link.id = CSS_ID;
	link.rel = 'stylesheet';
	link.href = CSS_HREF;
	document.head.appendChild(link);
}

function makeIcon(name, size) {
	if (typeof document === 'undefined' || typeof document.createElementNS !== 'function')
		return '';
	var ns = 'http://www.w3.org/2000/svg';
	var px = size || 18;
	var svg = document.createElementNS(ns, 'svg');
	svg.setAttribute('viewBox', '0 0 24 24');
	svg.setAttribute('width', String(px));
	svg.setAttribute('height', String(px));
	svg.setAttribute('fill', 'none');
	svg.setAttribute('stroke', 'currentColor');
	svg.setAttribute('stroke-width', '1.8');
	svg.setAttribute('stroke-linecap', 'round');
	svg.setAttribute('stroke-linejoin', 'round');
	svg.setAttribute('aria-hidden', 'true');
	var shapes = [];
	if (name === 'bolt') {
		shapes = [
			['path', { d: 'M14 2 4 13h7l-1 9 10-12h-7z' }]
		];
	} else if (name === 'wifi') {
		shapes = [
			['path', { d: 'M2 8a16 16 0 0 1 20 0' }],
			['path', { d: 'M5.4 12a10.4 10.4 0 0 1 13.2 0' }],
			['path', { d: 'M9 16a5 5 0 0 1 6 0' }],
			['circle', { cx: 12, cy: 19.5, r: 0.9, fill: 'currentColor', stroke: 'none' }]
		];
	} else if (name === 'activity') {
		shapes = [
			['path', { d: 'M2 12.5h4.5L10 3.5l4.5 17 3.2-8H22' }]
		];
	}
	shapes.forEach(function(item) {
		var el = document.createElementNS(ns, item[0]);
		Object.keys(item[1]).forEach(function(k) { el.setAttribute(k, String(item[1][k])); });
		svg.appendChild(el);
	});
	return svg;
}

var WEIGHT_PRESETS = {
	smart:   '245760 65536 65536 16384 16384 16384 4096 1536',
	esports: '262143 131072 65536 16384 16384 8192 3072 1536',
	stream:  '196608 65536 49152 32768 32768 24576 4096 1536',
	equal:   '16384 16384 16384 16384 16384 16384 16384 16384'
};

// sqm_ctl.c limits a scheduler to 8 nonzero 18-bit weights.
function validWeights(section, value) {
	if (!value) return true;
	var weights = value.trim().split(/[ ,\t]+/);
	return (value.length < 256 && weights.length === 8 && weights.every(function(w) {
		return /^\d+$/.test(w) && Number(w) >= 1 && Number(w) <= 262143;
	})) || '请按 Q0 到 Q7 输入 8 个 1 至 262143 的整数。';
}

function bandwidth(section, value) {
	return !value || value === '0' || (/^\d+$/.test(value) && Number(value) >= 64 && Number(value) <= 10000000)
		|| '带宽应为 0 或 64 至 10000000 kbit/s。';
}

// Normalise obsolete UI aliases for display without rewriting the UCI value on unrelated saves.
function policyChoice(option, choices, fallback) {
	Object.keys(choices).forEach(function(key) { option.value(key, choices[key]); });
	option.default = fallback;
	option.rmempty = false;
	option.cfgvalue = function(sid) {
		var key = String(uci.get('sqm-npu', sid, option.option) || fallback).toLowerCase();
		return Object.prototype.hasOwnProperty.call(choices, key) ? key : fallback;
	};
}

function autorateStandbyReason() {
	if (uci.get('sqm-npu', 'wan', 'autorate') !== '1')
		return '';
	if (uci.get('sqm-npu', 'wan', 'enabled') !== '1')
		return '动态调速已开启，但智能流控尚未启用，当前处于待机状态。';
	if (String(uci.get('sqm-npu', 'wan', 'profile') || '').toLowerCase() === 'balanced')
		return '动态调速已开启，但当前为「八队列均分」模式，动态调速已暂停；切换为「智能调度」后生效。';
	var up = Number(uci.get('sqm-npu', 'wan', 'upload') || 0);
	var dn = Number(uci.get('sqm-npu', 'wan', 'download') || 0);
	if (!(up > 0 || dn > 0))
		return '当前上行与下行带宽上限均为 0（不限速），动态调速 (Autorate) 已自动进入待机；请在「智能流控 (SQM)」页签至少为一个方向填写大于 0 的带宽上限（建议为实测带宽的 90–95%）后再保存并应用。';
	return '';
}

function checkSqmBandwidth(sqm, smart) {
	var cfg = sqm.config;
	var auto = smart && uci.get('sqm-npu', 'wan', 'autorate') === '1' &&
		sqm.autorate && sqm.autorate.running === true;
	if (!Array.isArray(sqm.shapers))
		throw new Error('未能读取智能流控的端口限速状态。');

	function matches(direction, dynamicRate) {
		var limit = Number(uci.get('sqm-npu', 'wan', direction) || 0);
		var effective = cfg['effective_' + direction];
		if (effective != null && effective !== limit) return false;
		// Q0 has its own safety cap; only port shapers carry the WAN/LAN limits.
		var ports = sqm.shapers.filter(function(sh) {
			return sh.queue === 'port' && (sh.iface === cfg.wan_phys) === (direction === 'upload');
		});
		if (limit === 0) return ports.length === 0;
		if (!cfg.wan_phys || !ports.length) return false;
		return ports.every(function(sh) {
			// A dynamic rate is valid only for the last verified base limit.
			return sh.iface && sh.iface !== 'detached' && sh.applied !== false && sh.uncertain !== true &&
				(sh.rate_kbps === limit || (auto && effective === limit && dynamicRate > 0 && sh.rate_kbps === dynamicRate));
		});
	}

	if (!matches('upload', auto && sqm.autorate.ul_kbps) || !matches('download', auto && sqm.autorate.dl_kbps))
		throw new Error('智能流控的实际带宽上限与已保存的设置不一致。');
}

function checkSqm(sqm) {
	var enabled = uci.get('sqm-npu', 'wan', 'enabled') === '1';
	var smart = String(uci.get('sqm-npu', 'wan', 'profile') || '').toLowerCase() !== 'balanced';
	if (!sqm || sqm.available !== true || sqm.qos_available === false || sqm.classifier_available === false ||
	    !sqm.config || sqm.experimental_sqm !== (enabled ? 'Y' : 'N') ||
	    sqm.config.enabled !== (enabled && smart ? 1 : 0))
		throw new Error('智能流控启用状态未能确认。');
	var domRules = sqm.config.domain_rules;
	var sigRules = sqm.config.sig_rules;
	if (typeof sqm.queue_split !== 'boolean' ||
	    typeof domRules !== 'number' || !Number.isInteger(domRules) || domRules < 0 ||
	    typeof sigRules !== 'number' || !Number.isInteger(sigRules) || sigRules < 0)
		throw new Error('智能流控分流状态未能确认。');
	var expectedSplit = enabled && smart && (domRules + sigRules > 0);
	if (sqm.queue_split !== expectedSplit)
		throw new Error('智能流控分流状态与当前模式或规则不一致。');
	if (enabled) checkSqmBandwidth(sqm, smart);
}

function parseJsonSafe(raw, fallback) {
	if (raw && typeof raw === 'object')
		return raw;
	if (typeof raw !== 'string')
		return fallback;
	var text = raw.trim();
	if (!text)
		return fallback;
	try {
		return JSON.parse(text);
	} catch (e) {
		return fallback;
	}
}

function notify(type, msg) {
	ui.addNotification(null, E('p', {}, msg), type || 'info');
}

var NPU = '/usr/sbin/zte-npu-status';
var SQM = '/usr/sbin/sqm-npu-ctl';
var LOWLAT = '/usr/sbin/zte-lowlat';
var DIAG = '/usr/sbin/zte-diag';
var WIFI7_BIN = '/usr/sbin/zte-wifi7';
var commitConfig = rpc.declare({ object: 'uci', method: 'commit', params: ['config'], reject: true });
var callHostHints = rpc.declare({ object: 'luci-rpc', method: 'getHostHints', expect: { '': {} } });

var AQL_MODES = {
	auto: '自动切换（推荐 · 检测游戏流自动切低延迟）',
	gaming: '始终低延迟（最低空口排队抖动）',
	throughput: '始终高吞吐（适合大文件下载与测速）'
};

var AQL_SHORT_LABELS = {
	auto: '自动',
	gaming: '低延迟',
	throughput: '高吞吐'
};

var VERDICT_META = {
	optimal:               { tone: 'ok',   label: '状态良好' },
	local_wifi_2g:         { tone: 'warn', label: '终端位于 2.4GHz' },
	awdl_channel_mismatch: { tone: 'warn', label: '5G 信道未对齐' },
	evening_congestion:    { tone: 'warn', label: '晚高峰拥塞' },
	sqm_standby:           { tone: 'warn', label: '流控待机' },
	vip_mac_mismatch:      { tone: 'err',  label: 'VIP MAC 未命中' },
	isp_cross_province:    { tone: 'warn', label: '跨省绕路' }
};

var DIAG_ACTIONS = {
	set_aql_auto:   { label: '切换 AQL 为自动',   cmd: LOWLAT,    args: ['set-aql', 'auto'] },
	set_aql_gaming: { label: '切换 AQL 为低延迟', cmd: LOWLAT,    args: ['set-aql', 'gaming'] },
	heal_mlo:       { label: '一键自愈 MLO',      cmd: WIFI7_BIN, args: ['heal'], confirm: '确认触发 MLO 链路自愈？无线连接可能短暂闪断，建议有线环境操作。' },
	sqm_apply:      { label: '重新应用智能流控',   cmd: SQM,       args: ['apply'] }
};

function runChecked(command, args) {
	return fs.exec(command, args).then(function(result) {
		var isJsonHelper = command === NPU || command === LOWLAT || command === WIFI7_BIN;
		var parsed = isJsonHelper ? parseJsonSafe(result && result.stdout, null) : null;
		if (!result || result.code !== 0) {
			if (parsed && typeof parsed.error === 'string' && parsed.error)
				throw new Error(parsed.error);
			throw new Error(args[0] + ' 执行失败，请检查权限和系统日志。');
		}
		if (isJsonHelper) {
			if (!parsed || parsed.ok !== true)
				throw new Error((parsed && typeof parsed.error === 'string' && parsed.error) || (args[0] + ' 未返回成功确认。'));
			return parsed;
		}
		return result;
	});
}

function fetchNpuStatus() {
	return fs.exec_direct(NPU, ['status'], 'json').then(function(res) {
		var data = parseJsonSafe(res, null);
		return data && data.offload && data.system ? data : {};
	}).catch(function() { return {}; });
}

function fetchSqmStatus() {
	return fs.exec_direct(SQM, ['status'], 'json').then(function(res) {
		var data = parseJsonSafe(res, null);
		return data && data.available === true &&
			data.qos_available !== false && data.classifier_available !== false &&
			data.config && Array.isArray(data.queues) ? data : {};
	}).catch(function() { return {}; });
}

function fetchLowlatStatus() {
	return fs.exec(LOWLAT, ['status']).then(function(result) {
		if (!result || result.code !== 0)
			return {};
		var data = parseJsonSafe(result.stdout, null);
		return data && data.ok === true && typeof data.aql_mode === 'string' ? data : {};
	}).catch(function() { return {}; });
}

function fetchDiagStatus() {
	return fs.exec(DIAG, ['status']).then(function(result) {
		if (!result || result.code !== 0)
			return null;
		var data = parseJsonSafe(result.stdout, null);
		return data && data.ok === true ? data : null;
	}).catch(function() { return null; });
}

function fetchHostHintsSafe() {
	if (typeof callHostHints !== 'function')
		return Promise.resolve({});
	return Promise.resolve().then(function() {
		return callHostHints();
	}).then(function(res) {
		return (res && typeof res === 'object') ? res : {};
	}).catch(function() { return {}; });
}

function fmtNum(val, digits) {
	if (val == null || !isFinite(Number(val)))
		return '--';
	return Number(val).toFixed(digits != null ? digits : 1);
}

function fmtProbeLine(probe) {
	if (!probe || typeof probe !== 'object' || probe.ok !== true)
		return '未探测 / 不可达';
	var parts = [];
	if (probe.p50_ms != null && isFinite(Number(probe.p50_ms)))
		parts.push('P50 ' + Number(probe.p50_ms).toFixed(1) + ' ms');
	if (probe.p95_ms != null && isFinite(Number(probe.p95_ms)))
		parts.push('P95 ' + Number(probe.p95_ms).toFixed(1) + ' ms');
	if (probe.loss_pct != null && isFinite(Number(probe.loss_pct)))
		parts.push('丢包 ' + Number(probe.loss_pct).toFixed(1) + '%');
	return parts.length ? parts.join(' · ') : '正常';
}

function findMacPolicyRule(sqmData, sid, hostname, mac) {
	var mp = sqmData && sqmData.mac_policy;
	var rules = (mp && Array.isArray(mp.rules)) ? mp.rules : [];
	var i, r;
	for (i = 0; i < rules.length; i++) {
		r = rules[i];
		if (r && r.uci_id && sid && r.uci_id === sid)
			return r;
	}
	var hostLo = String(hostname || '').trim().toLowerCase();
	var macLo = String(mac || '').trim().toLowerCase();
	for (i = 0; i < rules.length; i++) {
		r = rules[i];
		if (!r) continue;
		if (hostLo && r.hostname && String(r.hostname).trim().toLowerCase() === hostLo)
			return r;
		if (macLo && r.mac && String(r.mac).trim().toLowerCase() === macLo)
			return r;
	}
	return null;
}

function shortenMac(mac) {
	var s = String(mac || '').trim();
	if (!s) return '';
	var parts = s.split(':');
	if (parts.length === 6)
		return parts[0] + ':' + parts[1] + ':..:' + parts[4] + ':' + parts[5];
	return s;
}

var WIFI7 = {
	mru: {
		title: 'MRU 多资源单元', path: '/usr/sbin/zte-mru', command: 'set',
		hint: '采用原厂 5 GHz MRU 开关对应的前导码打孔策略。固件确认只表示策略已下发，实际空口分配取决于终端和流量。'
	},
	mlo: {
		title: 'MLO 多链路', path: '/usr/sbin/zte-wifi7', command: 'set-mlo',
		hint: '同一设备的 2.4 GHz 和 5 GHz 热点须已启用 802.11be，名称和口令相同。开启后原位合并为一个双频 MLO 热点，沿用原名称，不新增 SSID。仅使用 WPA3-SAE 并强制启用 PMF，只支持 WPA2 的终端将无法连接。保留原配置，关闭后恢复。'
	}
};

function wifi7Request(key, enabled) {
	var spec = WIFI7[key];
	var args = enabled == null ? ['status'] : [spec.command, enabled ? '1' : '0'];
	return fs.exec(spec.path, args).then(function(result) {
		var data = parseJsonSafe(result && result.stdout, null);
		if (!result || result.code !== 0 || !data || data.ok !== true)
			throw new Error(data && typeof data.error === 'string' && data.error || '助手执行失败或未返回有效状态。');
		// A successful setter only acknowledges the request. Always read status separately.
		if (enabled != null) return;
		var state = data[key];
		if (!state || typeof state.supported !== 'boolean' || typeof state.configured !== 'boolean' ||
		    (state.active !== null && typeof state.active !== 'boolean') ||
		    (key === 'mlo' && typeof state.managed !== 'boolean') ||
		    (key === 'mru' && typeof state.pending !== 'boolean'))
			throw new Error('助手返回的状态不完整。');
		return state;
	}, function() {
		throw new Error('无法连接状态助手，请检查连接和访问权限。');
	});
}

function fetchWifi7() {
	function read(key) {
		return wifi7Request(key).catch(function(err) { return { reason: err.message }; });
	}
	return Promise.all([read('mru'), read('mlo')]).then(function(states) {
		return { mru: states[0], mlo: states[1] };
	});
}

function wifi7Label(key, state) {
	if (typeof state.configured !== 'boolean') return '状态不可用';
	if (key === 'mlo' && state.pending) return '无线重载中';
	var active = state.active === true ? '已启用' : state.active === false ? '未启用' : '未知';
	if (key === 'mlo') {
		if (!state.managed) return state.supported === false ? '无法安全合并' : '本页未启用 MLO';
		active = state.active === true ? '已运行' : state.active === false ? '未运行' : '未知';
		if (Number.isInteger(state.links) && state.links >= 0) active += ' · ' + state.links + ' 条链路';
	}
	if (state.pending) return '当前策略' + active + ' · 配置尚未生效';
	var label = (key === 'mru' ? '当前策略' : 'MLO 接入点') + active;
	if (typeof state.active === 'boolean' && state.active !== state.configured) label += ' · 配置尚未生效';
	return label;
}

return view.extend({
	npuData: null,
	sqmData: null,
	wifi7Data: null,
	lowlatData: null,
	diagData: null,
	hostHints: null,
	formMap: null,
	formStatus: null,
	formLowlat: null,
	pendingSys: null,
	sqmNeedsApply: false,
	sqmRetryContainer: null,
	diagContainer: null,
	diagRunning: false,
	diagActionBusy: '',
	diagError: '',

	load: function() {
		ensureCss();
		return Promise.all([
			uci.load('sqm-npu'),
			fetchNpuStatus(),
			fetchWifi7(),
			fetchSqmStatus(),
			fetchLowlatStatus(),
			fetchDiagStatus(),
			fetchHostHintsSafe()
		]).then(function(res) {
			if (!uci.get('sqm-npu', 'wan'))
				uci.add('sqm-npu', 'wan', 'wan');
			return {
				npu: res[1] || {},
				wifi7: res[2],
				sqm: res[3] || {},
				lowlat: res[4] || {},
				diag: res[5] || null,
				hostHints: res[6] || {}
			};
		});
	},

	buildSqmRetryBanner: function() {
		if (!this.sqmNeedsApply)
			return '';
		return E('div', {
			'class': 'alert-message warning',
			'style': 'display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:12px;border-radius:12px;'
		}, [
			E('span', {}, '智能流控配置已保存，但尚未确认生效，请重新应用。'),
			E('button', {
				'type': 'button',
				'class': 'zont-btn-outline',
				'disabled': (this.applying || this.wifi7Busy) ? 'disabled' : null,
				'click': ui.createHandlerFn(this, 'retrySqmApply')
			}, '重试应用智能流控')
		]);
	},

	renderSqmRetryBanner: function() {
		if (this.sqmRetryContainer)
			dom.content(this.sqmRetryContainer, this.buildSqmRetryBanner());
	},

	retrySqmApply: function() {
		if (this.applying || this.wifi7Busy || this.diagRunning || this.diagActionBusy) {
			notify('warning', '另一项设置正在应用，请稍后再试。');
			return Promise.resolve();
		}
		var self = this;
		self.applying = true;
		self.renderSqmRetryBanner();
		self.renderDiagCard();
		return Promise.resolve().then(function() {
			return runChecked(SQM, ['apply']);
		}).then(function() {
			return self.refreshStatus();
		}).then(function() {
			checkSqm(self.sqmData);
			self.sqmNeedsApply = false;
			notify('info', '已重新应用并核对运行状态：智能流控。');
			var standbyReason = autorateStandbyReason();
			if (standbyReason) notify('warning', standbyReason);
		}).catch(function(err) {
			self.sqmNeedsApply = true;
			notify('error', '重试应用智能流控未完成。' + (err.message || String(err)));
			return Promise.resolve().then(function() {
				return self.refreshStatus();
			}).catch(function() {});
		}).finally(function() {
			self.applying = false;
			self.renderSqmRetryBanner();
			self.renderDiagCard();
			if (ui.changes && typeof ui.changes.init === 'function')
				return ui.changes.init();
		});
	},

	canSwitchWifi7: function(key) {
		var state = this.wifi7Data[key] || {};
		if (this.wifi7Busy || this.applying || this.diagRunning || this.diagActionBusy || this.formMap.readonly || !L.hasViewPermission() ||
		    typeof state.configured !== 'boolean') return false;
		if (key === 'mlo') {
			if (state.pending) return false;
			// Older helpers created another SSID. Never send an enable request to one.
			if (state.managed === true) return state.supported === true || state.legacy == null;
			if (state.configured || state.legacy !== false) return false;
		}
		return state.supported === true;
	},

	buildWifi7: function() {
		var self = this;
		var cards = ['mru', 'mlo'].map(function(key) {
			var spec = WIFI7[key], state = self.wifi7Data[key] || {};
			var known = typeof state.configured === 'boolean', on = state.configured === true;
			var available = self.canSwitchWifi7(key);
			var label = known ? (on ? '已保存为开启' : '已保存为关闭') : '配置未知';
			if (key === 'mru' && state.policy === 'default') label = '固件默认';
			if (key === 'mru' && state.policy === 'invalid') label = '配置冲突';
			var legacy = key === 'mlo' && state.legacy !== false;
			var switchText = known ? (on ? '开' : '关') : '—';
			if (key === 'mru' && state.policy === 'default' && !on) switchText = '默认';
			if (key === 'mlo' && state.managed && !on) {
				label = '存在未恢复的配置';
				switchText = '恢复';
			}
			var statusColor = !known ? 'var(--zp-muted)'
				: (state.pending ? 'var(--zp-warn)'
				: (state.active === true ? 'var(--zp-ok)' : 'var(--zp-muted)'));
			var parts = [
				E('div', {
					'style': 'display:flex;align-items:flex-start;justify-content:space-between;gap:12px;margin-bottom:6px;'
				}, [
					E('div', { 'style': 'min-width:0;' }, [
						E('div', {
							'style': 'font-size:14.5px;font-weight:650;color:var(--zp-ink);line-height:1.35;'
						}, spec.title),
						E('div', {
							'style': 'display:inline-flex;align-items:center;gap:6px;margin-top:4px;font-size:12px;font-weight:500;color:' + statusColor + ';'
						}, [
							E('span', {
								'aria-hidden': 'true',
								'style': 'width:6px;height:6px;border-radius:50%;background:currentColor;flex:none;'
							}),
							E('span', {}, label + ' · ' + wifi7Label(key, state))
						])
					]),
					E('button', {
						'type': 'button', 'role': 'switch', 'aria-checked': String(on),
						'aria-label': spec.title + '，' + label, 'disabled': available ? null : 'disabled',
						'class': 'zont-switch-btn',
						'style': 'flex:none;',
						'click': function() { return self.changeWifi7(key); }
					}, [
						E('span', { 'aria-hidden': 'true', 'class': 'zont-switch-track' }, [
							E('span', { 'class': 'zont-switch-thumb' })
						]),
						E('span', {}, switchText)
					])
				]),
				E('p', { 'class': 'cbi-section-descr' }, spec.hint)
			];
			if (key === 'mlo' && typeof state.last_error === 'string' && state.last_error)
				parts.push(E('p', { 'class': 'alert-message warning' }, [document.createTextNode(state.last_error)]));
			if (key === 'mlo' && known) {
				if (legacy)
					parts.push(E('p', { 'class': 'alert-message warning' }, state.managed
						? '检测到旧版配置，仅可关闭。' : '请先升级无线助手，当前版本不能原位合并。'));
				else if (state.ssid)
					parts.push(E('p', {
						'class': 'zont-mono',
						'style': 'font-size:12px;color:var(--zp-ink-2);'
					}, [document.createTextNode('原热点名称 ' + state.ssid)]));
				if (state.active === true)
					parts.push(E('p', { 'class': 'zont-muted' }, '链路数来自接入点，尚未确认有终端同时接入两条链路。'));
			}
			if (typeof state.reason === 'string' && state.reason)
				parts.push(E('p', { 'class': 'zont-muted' }, [document.createTextNode(state.reason)]));
			else if (state.supported === false)
				parts.push(E('p', { 'class': 'zont-muted' }, '当前设备或无线配置不支持此功能。'));
			return E('div', { 'class': 'zont-fact' }, parts);
		});
		return E('div', { 'class': 'zont-card' }, [
			E('div', { 'class': 'zont-card-head' }, [
				E('div', { 'class': 'zont-card-head-left' }, [
					E('h3', { 'class': 'zont-card-title' }, [
						makeIcon('wifi', 18),
						E('span', {}, 'Wi-Fi 7 特性开关')
					])
				]),
				E('button', {
					'type': 'button',
					'class': 'zont-btn-outline',
					'disabled': self.wifi7Busy ? 'disabled' : null,
					'click': ui.createHandlerFn(self, 'refreshWifi7')
				}, '刷新状态')
			]),
			E('p', { 'class': 'zont-card-sub' },
				self.wifi7Busy || '即时生效，切换 MLO 会重载无线。'),
			E('div', { 'class': 'zont-grid-2', 'style': 'margin-bottom:0;' }, cards)
		]);
	},

	refreshWifi7: function() {
		var self = this;
		if (self.wifi7Busy) return Promise.resolve();
		var seq = self.wifi7Seq = (self.wifi7Seq || 0) + 1;
		return fetchWifi7().then(function(data) {
			if (seq !== self.wifi7Seq) return;
			self.wifi7Data = data;
			dom.content(self.wifi7Container, self.buildWifi7());
		});
	},

	changeWifi7: function(key) {
		if (!this.canSwitchWifi7(key)) return Promise.resolve();
		var self = this, spec = WIFI7[key], current = self.wifi7Data[key];
		var enable = key === 'mlo' ? !current.managed : !current.configured;
		var impact = key === 'mru' ? '会立即向 5 GHz 固件下发策略，确认后保存，不会自动重启。'
			: (enable ? spec.hint : current.legacy !== false
				? '只移除旧版本创建的额外热点，不改动原有热点。'
				: '将恢复合并前的 2.4 GHz 和 5 GHz 两份热点配置。') +
			  '无线将重载，连接可能短暂中断。建议通过网线操作。';
		if (!window.confirm('确认' + (enable ? '开启' : '关闭') + spec.title + '？' + impact))
			return Promise.resolve();
		self.wifi7Seq = (self.wifi7Seq || 0) + 1;
		self.wifi7Busy = key === 'mlo' ? '正在重载无线并检查接入点状态…' : '正在保存 MRU 配置…';
		dom.content(self.wifi7Container, self.buildWifi7());

		// A radio reload can disconnect the browser. Never replay a write.
		// Allow a complete ACS/DFS cycle on both apply and rollback.
		var deadline = Date.now() + 330000;
		function pollAgain() {
			if (Date.now() >= deadline) throw new Error('无线重载尚未确认，DFS 信道检查可能需要更长时间，请稍后刷新状态。');
			return new Promise(function(resolve) { window.setTimeout(resolve, 2000); }).then(readBack);
		}
		function readBack() {
			if (key === 'mlo' && typeof document !== 'undefined' && document.hidden)
				return pollAgain();
			return wifi7Request(key).then(function(state) {
				if (key === 'mlo' && state.pending) return pollAgain();
				if (key === 'mlo' && state.last_error) throw new Error(state.last_error);
				if (state.configured !== enable)
					throw new Error('配置回读与请求不符，请刷新后检查。');
				if (key === 'mlo' && enable && state.legacy !== false)
					throw new Error('未能确认原位合并，请检查无线助手版本。');
				if (key === 'mlo' && (state.active !== enable || state.managed !== enable))
					throw new Error('MLO 接入点运行状态尚未确认。');
				return state;
			}, function(err) {
				if (key === 'mlo') return pollAgain();
				throw err;
			});
		}
		return wifi7Request(key, enable).then(readBack).then(function(state) {
			notify('info', spec.title + ' 配置已保存。' + wifi7Label(key, state));
		}).catch(function(err) {
			notify('error', spec.title + ' 操作未确认。' + err.message);
		}).then(function() {
			self.wifi7Busy = '';
			return self.refreshWifi7();
		});
	},

	refreshStatus: function() {
		var self = this;
		var seq = self.statusSeq = (self.statusSeq || 0) + 1;
		return Promise.all([fetchNpuStatus(), fetchSqmStatus(), fetchLowlatStatus()]).then(function(r) {
			if (seq !== self.statusSeq) return;
			self.npuData = r[0];
			self.sqmData = r[1];
			self.lowlatData = r[2] || {};
			if (self.autorateStandbyEl) self.updateAutorateStandbyBanner();
		});
	},

	renderDiagCard: function() {
		if (this.diagContainer)
			dom.content(this.diagContainer, this.buildDiagCard());
	},

	runLatencyDiag: function() {
		if (!L.hasViewPermission()) {
			notify('warning', '当前账号无权执行全链路延迟体检。');
			return Promise.resolve();
		}
		if (this.diagRunning || this.diagActionBusy || this.applying || this.wifi7Busy) {
			notify('warning', '另一项诊断或配置操作正在进行，请稍后再试。');
			return Promise.resolve();
		}
		var self = this;
		self.diagRunning = true;
		self.diagError = '';
		self.renderDiagCard();
		return fs.exec(DIAG, ['run']).then(function(result) {
			var parsed = parseJsonSafe(result && result.stdout, null);
			if (!result || result.code !== 0 || !parsed || parsed.ok !== true)
				throw new Error((parsed && typeof parsed.error === 'string' && parsed.error) || '全链路延迟体检执行失败，请检查助手权限或系统日志。');
			self.diagData = parsed;
			self.diagError = '';
		}).catch(function(err) {
			self.diagError = (err && err.message) ? err.message : String(err);
		}).finally(function() {
			self.diagRunning = false;
			self.renderDiagCard();
		});
	},

	runDiagAction: function(actionId) {
		var spec = Object.prototype.hasOwnProperty.call(DIAG_ACTIONS, actionId) ? DIAG_ACTIONS[actionId] : null;
		if (!spec)
			return Promise.resolve();
		if (!L.hasViewPermission() || (this.formMap && this.formMap.readonly)) {
			notify('warning', '当前账号仅具备只读权限，无法执行快捷修复。');
			return Promise.resolve();
		}
		if (this.diagRunning || this.diagActionBusy || this.applying || this.wifi7Busy) {
			notify('warning', '另一项操作正在进行，请稍后再试。');
			return Promise.resolve();
		}
		if (spec.confirm && typeof window !== 'undefined' && typeof window.confirm === 'function' && !window.confirm(spec.confirm))
			return Promise.resolve();

		var self = this;
		self.diagActionBusy = actionId;
		self.renderDiagCard();
		return runChecked(spec.cmd, spec.args).then(function() {
			var refreshes = [self.refreshStatus()];
			if (actionId === 'heal_mlo')
				refreshes.push(self.refreshWifi7());
			return Promise.all(refreshes);
		}).then(function() {
			if (actionId === 'set_aql_auto' || actionId === 'set_aql_gaming') {
				var expectedMode = spec.args[1];
				if (!self.lowlatData || self.lowlatData.ok !== true || self.lowlatData.aql_mode !== expectedMode)
					throw new Error('空口低延迟模式回读与请求不符，请刷新后检查。');
				self.formLowlat = self.lowlatData;
			} else if (actionId === 'sqm_apply') {
				try {
					checkSqm(self.sqmData);
					self.sqmNeedsApply = false;
				} catch (e) {
					self.sqmNeedsApply = true;
					self.renderSqmRetryBanner();
					throw e;
				}
				self.renderSqmRetryBanner();
			} else if (actionId === 'heal_mlo') {
				var mloState = (self.wifi7Data && self.wifi7Data.mlo) || {};
				if (mloState.last_error)
					throw new Error(mloState.last_error);
				if (mloState.active !== true)
					throw new Error('MLO 链路状态尚未确认就绪，请稍后刷新检查。');
			}
			notify('info', '已执行「' + spec.label + '」并核对状态，建议再次点击体检复核链路指标。');
		}).catch(function(err) {
			notify('error', spec.label + ' 未完成：' + ((err && err.message) ? err.message : String(err)));
		}).finally(function() {
			self.diagActionBusy = '';
			self.renderDiagCard();
		});
	},

	buildDiagCard: function() {
		var self = this;
		var d = this.diagData;
		var hasResult = !!(d && d.ok === true && d.has_result === true);
		var canRun = L.hasViewPermission() && !this.diagRunning && !this.diagActionBusy && !this.applying && !this.wifi7Busy;
		var verdictInfo = hasResult && d.verdict && VERDICT_META[d.verdict]
			? VERDICT_META[d.verdict]
			: { tone: 'info', label: '已完成' };

		var headLeft = [
			E('h3', { 'class': 'zont-card-title' }, [
				makeIcon('activity', 18),
				E('span', {}, '全链路延迟体检')
			])
		];
		if (hasResult) {
			headLeft.push(E('span', {
				'class': 'zont-pill is-sm is-' + verdictInfo.tone,
				'style': 'align-self:flex-start;margin-top:4px;'
			}, [
				E('span', { 'class': 'zont-dot', 'aria-hidden': 'true' }),
				E('span', {}, [document.createTextNode(d.verdict_zh || verdictInfo.label)])
			]));
		}

		var body = [
			E('div', { 'class': 'zont-card-head' }, [
				E('div', { 'class': 'zont-card-head-left' }, headLeft),
				E('div', { 'class': 'zont-card-head-right' }, [
					E('button', {
						'type': 'button',
						'class': 'zont-pill-cta is-dark',
						'disabled': canRun ? null : 'disabled',
						'click': ui.createHandlerFn(self, 'runLatencyDiag')
					}, this.diagRunning ? '体检中（约 5 秒）…' : (hasResult ? '重新 5 秒体检' : '开始 5 秒体检'))
				])
			])
		];

		if (this.diagRunning) {
			body.push(E('div', {
				'class': 'alert-message',
				'style': 'margin-bottom:12px;border-radius:12px;'
			}, '正在探测本地无线、光猫光路与运营商骨干延迟（约 5 秒），请稍候…'));
		} else if (this.diagError) {
			body.push(E('div', {
				'class': 'alert-message error',
				'style': 'margin-bottom:12px;border-radius:12px;'
			}, [document.createTextNode(this.diagError)]));
		}

		if (!hasResult) {
			body.push(E('p', { 'class': 'zont-card-sub', 'style': 'margin-bottom:0;' },
				'点击右侧按钮即可在 5 秒内完成「本地无线 → 光猫光路 → 运营商骨干」三段定位，快速排查 2.4G 误连、5G 信道冲突、晚高峰拥塞或随机 MAC 导致 VIP 未命中等问题。'));
			return E('div', { 'class': 'zont-card' }, body);
		}

		var elapsedStr = (d.elapsed_ms != null && isFinite(Number(d.elapsed_ms)))
			? ('耗时 ' + (Number(d.elapsed_ms) / 1000).toFixed(2) + ' 秒')
			: '';
		var tsStr = '';
		if (d.timestamp != null && isFinite(Number(d.timestamp)) && Number(d.timestamp) > 0) {
			try {
				tsStr = new Date(Number(d.timestamp) * 1000).toLocaleTimeString();
			} catch (e) {}
		}
		var metaParts = [];
		if (elapsedStr) metaParts.push(elapsedStr);
		if (tsStr) metaParts.push('采样于 ' + tsStr);

		var summaryClass = verdictInfo.tone === 'err' ? 'alert-message error'
			: (verdictInfo.tone === 'warn' ? 'alert-message warning' : 'zont-context-bar');
		body.push(E('div', {
			'class': summaryClass,
			'style': 'display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px 14px;margin-bottom:14px;'
		}, [
			E('div', { 'style': 'min-width:0;' }, [
				E('strong', {}, [document.createTextNode(d.verdict_zh || verdictInfo.label)]),
				d.summary_zh ? E('span', { 'style': 'margin-left:8px;' }, [document.createTextNode(d.summary_zh)]) : ''
			]),
			metaParts.length ? E('span', { 'class': 'zont-mono zont-muted', 'style': 'font-size:12px;' }, [document.createTextNode(metaParts.join(' · '))]) : ''
		]));

		function kvRow(k, v) {
			return E('div', { 'class': 'zont-kv-row' }, [
				E('span', { 'class': 'zont-kv-k' }, k),
				E('span', { 'class': 'zont-kv-v zont-mono' }, [document.createTextNode(String(v))])
			]);
		}

		var wf = d.wifi || {};
		var pon = d.pon || null;
		var ns = d.npu_sqm || {};
		var pr = d.probes || {};

		var chText = wf.radio5g_channel != null
			? ('CH ' + wf.radio5g_channel + (wf.radio5g_width_mhz ? (' · ' + wf.radio5g_width_mhz + ' MHz') : ''))
			: '--';
		var awdlText = wf.awdl_aligned === true ? '已对齐 (推荐)' : (wf.awdl_aligned === false ? '未对齐 (建议 CH 149)' : '--');
		var rfBusyText = (wf.radio5g_busy_pct != null ? (fmtNum(wf.radio5g_busy_pct, 1) + '%') : '--') +
			' / ' + (wf.radio5g_noise_dbm != null ? (wf.radio5g_noise_dbm + ' dBm') : '--');
		var mloDiagText = wf.mlo_configured === true
			? (wf.mlo_active === true ? ('运行中 · ' + (wf.mlo_links != null ? wf.mlo_links : 2) + ' 链路') : '已配置 · 链路异常')
			: (wf.mlo_configured === false ? '未启用' : '--');
		var aqlDiagText = (AQL_SHORT_LABELS[wf.aql_mode] || wf.aql_mode || '--') +
			(wf.aql_effective ? ('（当前：' + (AQL_SHORT_LABELS[wf.aql_effective] || wf.aql_effective) + '）') : '');

		var wifiRows = [
			kvRow('5G 信道 / 频宽', chText),
			kvRow('苹果 AWDL 对齐', awdlText),
			kvRow('信道繁忙 / 底噪', rfBusyText),
			kvRow('MLO 多链路', mloDiagText),
			kvRow('空口 AQL 模式', aqlDiagText)
		];

		var gwRows = [];
		if (pon && typeof pon === 'object') {
			var ponStateStr = pon.state ? String(pon.state) : (pon.online === true ? '在线' : '离线');
			var ponRxStr = pon.rx_dbm != null && isFinite(Number(pon.rx_dbm)) ? (Number(pon.rx_dbm).toFixed(2) + ' dBm') : '--';
			gwRows.push(kvRow('光路状态 / 收光', (pon.mode ? (String(pon.mode) + ' · ') : '') + ponStateStr + ' · ' + ponRxStr));
		}
		gwRows.push(kvRow('网关首跳 RTT', fmtProbeLine(pr.pppoe_gw)));
		var sqmDiagText = ns.sqm_enabled === true
			? (ns.sqm_active === true ? ('已激活' + (ns.autorate_active === true ? ' · 动态调速运行' : '')) : '已启用 · 待机')
			: (ns.sqm_enabled === false ? '未启用' : '--');
		gwRows.push(kvRow('智能流控 (SQM)', sqmDiagText));
		var natDiagText = (Number(ns.fullcone) === 2 ? 'FullCone v2' : (Number(ns.fullcone) >= 1 ? 'FullCone' : '标准 NAT')) +
			(ns.udp_hw_offload_pct != null ? (' · UDP 硬件 ' + fmtNum(ns.udp_hw_offload_pct, 1) + '%') : '');
		gwRows.push(kvRow('NAT / UDP 卸载', natDiagText));
		var vipDiagText = (ns.vip_rules != null ? (ns.vip_rules + ' 条规则') : '--') +
			(ns.vip_hits != null ? (' · 命中 ' + ns.vip_hits) : '') +
			(Number(ns.vip_mac_mismatch) > 0 ? (' · ' + ns.vip_mac_mismatch + ' 条未匹配') : '');
		gwRows.push(kvRow('VIP 追随与命中', vipDiagText));

		var ispRows = [
			kvRow('阿里 DNS (223.5.5.5)', fmtProbeLine(pr.dns_ali)),
			kvRow('腾讯 DNS (119.29.29.29)', fmtProbeLine(pr.dns_dnspod)),
			kvRow('游戏 UDP 探针', (pr.game_udp && pr.game_udp.ok === true)
				? ((pr.game_udp.target ? (String(pr.game_udp.target) + ' · ') : '') + fmtProbeLine(pr.game_udp))
				: '当前无活跃游戏流，已跳过')
		];

		body.push(E('div', { 'class': 'zont-grid-3', 'style': 'margin-bottom:14px;' }, [
			E('div', { 'class': 'zont-fact' }, [
				E('div', { 'class': 'zont-fact-label', 'style': 'margin-bottom:8px;' }, '① 本地无线'),
				E('div', { 'class': 'zont-kv-list' }, wifiRows)
			]),
			E('div', { 'class': 'zont-fact' }, [
				E('div', { 'class': 'zont-fact-label', 'style': 'margin-bottom:8px;' }, '② 光猫光路与加速'),
				E('div', { 'class': 'zont-kv-list' }, gwRows)
			]),
			E('div', { 'class': 'zont-fact' }, [
				E('div', { 'class': 'zont-fact-label', 'style': 'margin-bottom:8px;' }, '③ 运营商骨干'),
				E('div', { 'class': 'zont-kv-list' }, ispRows)
			])
		]));

		var suggestions = Array.isArray(d.suggestions) ? d.suggestions : [];
		if (suggestions.length > 0) {
			var canAct = L.hasViewPermission() && !(this.formMap && this.formMap.readonly) &&
				!this.diagRunning && !this.diagActionBusy && !this.applying && !this.wifi7Busy;
			body.push(E('div', { 'class': 'zont-action-list', 'style': 'margin-bottom:12px;' }, suggestions.map(function(sg) {
				var sev = sg && sg.severity === 'err' ? 'err' : (sg && sg.severity === 'warn' ? 'warn' : 'info');
				var actId = sg && typeof sg.action === 'string' ? sg.action : 'manual';
				var actSpec = Object.prototype.hasOwnProperty.call(DIAG_ACTIONS, actId) ? DIAG_ACTIONS[actId] : null;
				var rightEl;
				if (actSpec) {
					rightEl = E('button', {
						'type': 'button',
						'class': 'zont-btn-outline',
						'disabled': canAct ? null : 'disabled',
						'click': function() { return self.runDiagAction(actId); }
					}, self.diagActionBusy === actId ? '执行中…' : actSpec.label);
				} else {
					rightEl = E('span', { 'class': 'zont-pill is-sm' }, '建议手动调整');
				}
				return E('div', { 'class': 'zont-action-item' }, [
					E('div', {}, [
						E('div', { 'class': 'zont-action-title', 'style': 'display:flex;align-items:center;gap:8px;flex-wrap:wrap;' }, [
							E('span', { 'class': 'zont-pill is-sm is-' + sev }, sev === 'err' ? '异常' : (sev === 'warn' ? '建议' : '提示')),
							E('span', {}, [document.createTextNode((sg && sg.title_zh) || '优化建议')])
						]),
						sg && sg.detail_zh ? E('div', { 'class': 'zont-action-desc' }, [document.createTextNode(sg.detail_zh)]) : ''
					]),
					rightEl
				]);
			})));
		}

		var clients = Array.isArray(wf.clients) ? wf.clients : [];
		if (clients.length > 0) {
			var rows = clients.map(function(c) {
				var band = String((c && c.band) || '').toLowerCase();
				var bandCls = band === '5g' ? 'is-ok' : (band === 'mlo' ? 'is-info' : (band === '2g' || band === '2.4g' ? 'is-warn' : ''));
				var bandLabel = band === '5g' ? '5 GHz' : (band === 'mlo' ? 'MLO' : (band === '2g' || band === '2.4g' ? '2.4 GHz' : (band || '--')));
				var name = (c && c.hostname) ? String(c.hostname) : ((c && c.ip) ? String(c.ip) : '未知终端');
				var subMeta = [(c && c.ip) || '', (c && c.mac_suffix) || ''].filter(Boolean).join(' · ');
				return E('tr', {}, [
					E('td', {}, [
						E('div', { 'style': 'font-weight:560;' }, [document.createTextNode(name)]),
						subMeta ? E('div', { 'class': 'zont-mono zont-muted', 'style': 'font-size:11.5px;' }, [document.createTextNode(subMeta)]) : ''
					]),
					E('td', {}, [E('span', { 'class': 'zont-pill is-sm ' + bandCls }, bandLabel)]),
					E('td', { 'class': 'zont-mono' }, (c && c.rssi_dbm != null) ? (c.rssi_dbm + ' dBm') : '--'),
					E('td', { 'class': 'zont-mono' }, fmtNum(c && c.tx_mbps, 0) + ' / ' + fmtNum(c && c.rx_mbps, 0) + ' Mbps'),
					E('td', { 'class': 'zont-mono' }, (c && c.pm_rate_per_s != null) ? (fmtNum(c.pm_rate_per_s, 1) + ' /s') : '--'),
					E('td', { 'class': 'zont-mono' }, (c && c.hw_offload_pct != null) ? (fmtNum(c.hw_offload_pct, 1) + '%') : '--')
				]);
			});
			body.push(E('details', { 'class': 'zont-drawer' }, [
				E('summary', {}, '无线终端链路明细（' + clients.length + ' 台）'),
				E('div', { 'class': 'zont-drawer-body', 'style': 'padding:12px 16px;' }, [
					E('div', { 'class': 'zont-table-wrap' }, [
						E('table', { 'class': 'zont-table' }, [
							E('thead', {}, [
								E('tr', {}, [
									E('th', {}, '终端'),
									E('th', {}, '频段'),
									E('th', {}, '信号'),
									E('th', {}, '协商速率 (TX/RX)'),
									E('th', {}, '节能切换'),
									E('th', {}, '硬件卸载')
								])
							]),
							E('tbody', {}, rows)
						])
					])
				])
			]));
		}

		return E('div', { 'class': 'zont-card' }, body);
	},

	render: function(data) {
		var self = this;
		this.npuData = (data && data.npu) || {};
		this.sqmData = (data && data.sqm) || {};
		this.wifi7Data = (data && data.wifi7) || {};
		this.lowlatData = (data && data.lowlat) || {};
		this.diagData = (data && data.diag) || null;
		this.hostHints = (data && data.hostHints) || {};
		this.pendingSys = {};
		this.sqmNeedsApply = false;
		if (this.sqmData && this.sqmData.available === true) {
			try {
				checkSqm(this.sqmData);
			} catch (e) {
				this.sqmNeedsApply = true;
			}
		}
		// Keep a clean baseline of loaded system settings for unsaved edit diffs.
		this.formStatus = this.npuData;
		this.formLowlat = this.lowlatData;

		var off = this.npuData.offload || {};
		var sys = this.npuData.system || {};
		var lowlat = this.lowlatData || {};

		var m = new form.Map('sqm-npu', '硬件加速', '');
		this.formMap = m;

		var s = m.section(form.NamedSection, 'wan', 'wan');
		s.anonymous = true;
		s.addremove = false;

		s.tab('accel', '硬件加速与调频');
		s.tab('basic', '智能流控 (SQM)');
		s.tab('autorate', '动态调速');
		s.tab('advanced', '高级参数');

		var o;

		/* =====================================================================
		 * Tab 1: 硬件加速与调频 (流卸载 / 全锥型 NAT / TCP 拥塞控制 / CPU 调频)
		 * ===================================================================== */
		if (typeof off.flow_offloading === 'boolean' && typeof off.flow_offloading_hw === 'boolean' && Number.isInteger(off.fullcone)) {
			o = s.taboption('accel', form.Flag, '_npu_offload', '启用硬件流量卸载',
				'开启后允许符合条件的连接使用硬件流表加速转发；关闭时同时关闭软件流卸载。');
			o.default = '1';
			o.rmempty = false;
			o.cfgvalue = function() {
				var curOff = (self.formStatus && self.formStatus.offload) || {};
				return (curOff.flow_offloading && curOff.flow_offloading_hw) ? '1' : '0';
			};
			o.write = function(sid, value) {
				if (value !== this.cfgvalue(sid)) self.pendingSys.offload = value;
			};
			o.remove = function() {};

			o = s.taboption('accel', form.ListValue, '_npu_fullcone', '全锥型 NAT (FullCone NAT)',
				'开启高性能全锥型 NAT（masquerade fullcone）可提升联机游戏 NAT 类型与 P2P 穿透率，更改后会重载防火墙，现有连接可能受影响。');
			o.value('0', '关闭');
			o.value('2', '高性能全锥型 NAT（推荐）');
			o.default = '2';
			o.rmempty = false;
			o.cfgvalue = function() {
				var curOff = (self.formStatus && self.formStatus.offload) || {};
				return (Number(curOff.fullcone) > 0) ? '2' : '0';
			};
			o.write = function(sid, value) {
				self.pendingSys.fullcone = value === '2' ? '2' : '0';
			};
			o.remove = function() {
				self.pendingSys.fullcone = '0';
			};
		}

		var algorithms = String(off.tcp_available || '').split(/\s+/).filter(Boolean);
		if (off.tcp_cc && algorithms.indexOf(off.tcp_cc) !== -1) {
			o = s.taboption('accel', form.ListValue, '_npu_tcp_cc', 'TCP 拥塞控制算法',
				'仅列出内核当前支持的算法，影响设备本机建立的 TCP 连接。');
			algorithms.forEach(function(cc) { o.value(cc, cc.toUpperCase()); });
			o.rmempty = false;
			o.cfgvalue = function() { return self.formStatus.offload.tcp_cc; };
			o.write = function(sid, value) { self.pendingSys.tcp_cc = value; };
			o.remove = function() {};
		}

		if (sys.cpu_configurable && sys.cpu_gov && sys.cpu_avail_govs) {
			var availGovs = String(sys.cpu_avail_govs || '').trim().split(/\s+/).filter(Boolean);
			var govLabels = {
				schedutil: 'schedutil — 按需变频（推荐）',
				performance: 'performance — 电竞定频（锁定 1200 MHz）',
				ondemand: 'ondemand — 按负载变频',
				powersave: 'powersave — 最低功耗',
				userspace: 'userspace — 手动频率'
			};
			o = s.taboption('accel', form.ListValue, '_npu_cpu_gov', 'CPU 调频策略',
				'显示已保存的 CPU 调频策略，保存并应用后即时生效。');
			availGovs.forEach(function(g) {
				o.value(g, govLabels[g] || g);
			});
			var curGov = String(sys.cpu_saved_gov || sys.cpu_gov).trim();
			if (curGov && availGovs.indexOf(curGov) === -1)
				o.value(curGov, curGov);
			o.rmempty = false;
			o.cfgvalue = function() {
				var curSys = (self.formStatus && self.formStatus.system) || {};
				return String(curSys.cpu_saved_gov || curSys.cpu_gov).trim();
			};
			o.write = function(sid, value) { self.pendingSys.cpu_gov = value; };
			o.remove = function() {};
		}

		var CPU_FREQ_CAP_KHZ = 1200000;
		if (sys.cpu_configurable && sys.cpu_gov && sys.cpu_avail_govs && sys.cpu_avail_freqs &&
		    sys.cpu_max_khz > 0 && sys.cpu_max_khz <= CPU_FREQ_CAP_KHZ &&
		    Number(sys.cpu_saved_max || 0) <= CPU_FREQ_CAP_KHZ &&
		    Number(sys.cpu_saved_min || 0) <= CPU_FREQ_CAP_KHZ) {
			var availFreqs = String(sys.cpu_avail_freqs || '').trim().split(/\s+/).filter(function(f) {
				var khz = Number(f);
				return khz > 0 && khz <= CPU_FREQ_CAP_KHZ;
			});
			var curMinFreq = String(sys.cpu_saved_min || sys.cpu_min_khz || '');
			var curMaxFreq = String(sys.cpu_saved_max || sys.cpu_max_khz || '');
			var cpuMinOpt, cpuMaxOpt;

			if (curMinFreq && Number(curMinFreq) > 0) {
				cpuMinOpt = s.taboption('accel', form.ListValue, '_npu_cpu_min', 'CPU 最低频率下限',
					'限制空闲时的最低降频挡位（推荐 688 MHz 兼顾响应与低温）。仅修改此项不会改变调频策略。');
				availFreqs.forEach(function(f) {
					cpuMinOpt.value(f, Math.round(Number(f) / 1000) + ' MHz');
				});
				if (availFreqs.indexOf(curMinFreq) === -1)
					cpuMinOpt.value(curMinFreq, Math.round(Number(curMinFreq) / 1000) + ' MHz');
				cpuMinOpt.rmempty = false;
				cpuMinOpt.cfgvalue = function() {
					var curSys = (self.formStatus && self.formStatus.system) || {};
					return String(curSys.cpu_saved_min || curSys.cpu_min_khz || '');
				};
				cpuMinOpt.validate = function(sid, value) {
					var maxV = (cpuMaxOpt && cpuMaxOpt.formvalue(sid)) || curMaxFreq;
					return !value || !maxV || Number(value) <= Number(maxV) || '最低频率不得高于最高频率上限。';
				};
				cpuMinOpt.write = function(sid, value) { self.pendingSys.cpu_min = value; };
				cpuMinOpt.remove = function() {};
			}

			cpuMaxOpt = s.taboption('accel', form.ListValue, '_npu_cpu_max', 'CPU 最高频率上限',
				'设置保存的最高频率上限（最高支持 1200 MHz）。仅修改此项不会改变调频策略。');
			availFreqs.forEach(function(f) {
				cpuMaxOpt.value(f, Math.round(Number(f) / 1000) + ' MHz');
			});
			if (curMaxFreq && availFreqs.indexOf(curMaxFreq) === -1)
				cpuMaxOpt.value(curMaxFreq, Math.round(Number(curMaxFreq) / 1000) + ' MHz');
			cpuMaxOpt.rmempty = false;
			cpuMaxOpt.cfgvalue = function() {
				var curSys = (self.formStatus && self.formStatus.system) || {};
				return String(curSys.cpu_saved_max || curSys.cpu_max_khz);
			};
			cpuMaxOpt.validate = function(sid, value) {
				var minV = (cpuMinOpt && cpuMinOpt.formvalue(sid)) || curMinFreq;
				return !value || !minV || Number(value) >= Number(minV) || '最高频率上限不得低于最低频率。';
			};
			cpuMaxOpt.write = function(sid, value) { self.pendingSys.cpu_max = value; };
			cpuMaxOpt.remove = function() {};
		}

		if (lowlat.ok === true && Object.prototype.hasOwnProperty.call(AQL_MODES, lowlat.aql_mode)) {
			var aqlDescParts = ['自动模式可在检测到游戏低延迟流时收紧空口排队上限，空闲或大流量下载时切回高吞吐（2 秒进入 / 20 秒退出防抖）。'];
			if (lowlat.aql_effective) {
				aqlDescParts.push('当前生效：' + (AQL_SHORT_LABELS[lowlat.aql_effective] || lowlat.aql_effective) +
					(lowlat.active_game_flows != null ? (' · 活跃游戏流 ' + lowlat.active_game_flows + ' 条') : '') + '。');
			}
			o = s.taboption('accel', form.ListValue, '_lowlat_aql_mode', '无线空口低延迟模式 (AQL)', aqlDescParts.join(' '));
			Object.keys(AQL_MODES).forEach(function(k) { o.value(k, AQL_MODES[k]); });
			o.default = 'auto';
			o.rmempty = false;
			o.cfgvalue = function() {
				var cur = self.formLowlat || {};
				return Object.prototype.hasOwnProperty.call(AQL_MODES, cur.aql_mode) ? cur.aql_mode : 'auto';
			};
			o.write = function(sid, value) {
				if (value !== this.cfgvalue(sid))
					self.pendingSys.aql_mode = value;
			};
			o.remove = function() {};
		}

		if (off.zcam_capacity != null || off.mcast_offload != null) {
			o = s.taboption('accel', form.DummyValue, '_npu_zfp4_info', '硬件数据面引擎');
			o.renderWidget = function() {
				var curOff = (self.npuData && self.npuData.offload) || off;
				var chips = [];
				if (curOff.zcam_capacity != null && Number(curOff.zcam_capacity) > 0) {
					var used = (curOff.zcam_used != null && Number(curOff.zcam_used) >= 0) ? String(curOff.zcam_used) : '--';
					chips.push(E('span', { 'class': 'zont-pill is-sm is-info' }, '硬件流表容量 ' + used + ' / ' + curOff.zcam_capacity));
				}
				if (typeof curOff.mcast_offload === 'boolean') {
					var mText = curOff.mcast_offload
						? ('原生组播卸载 已开启' + (curOff.mcast_active_groups != null ? (' · ' + curOff.mcast_active_groups + ' 组') : ''))
						: '原生组播卸载 未开启';
					chips.push(E('span', { 'class': 'zont-pill is-sm ' + (curOff.mcast_offload ? 'is-ok' : '') }, mText));
				}
				return E('div', { 'style': 'display:flex;flex-wrap:wrap;gap:8px;padding:6px 0;' }, chips);
			};
		}

		/* =====================================================================
		 * Tab 2: 智能流控 (SQM)
		 * ===================================================================== */
		o = s.taboption('basic', form.Flag, 'enabled', '启用硬件智能流控 (SQM)',
			'使用八级硬件队列管理带宽分配和流量优先级。');
		o.default = '0';
		o.rmempty = false;

		o = s.taboption('basic', widgets.DeviceSelect, 'wan_ifname', 'WAN 物理接口',
			'留空自动检测当前宽带 WAN 出口设备（如 pon）。');
		o.noaliases = true;
		o.rmempty = true;

		o = s.taboption('basic', form.Value, 'download', '下行带宽上限 (kbit/s)',
			'填 0 不限制总下行带宽，也无法按带宽比例计算下行共享限额。');
		o.validate = bandwidth;
		o.placeholder = '0';

		o = s.taboption('basic', form.Value, 'upload', '上行带宽上限 (kbit/s)',
			'填写实际测速的 90–95%（例如 100M 上行填 95000）；填 0 表示不限制总上行，仅按优先级调度。');
		o.validate = bandwidth;
		o.placeholder = '0';

		o = s.taboption('basic', form.ListValue, 'profile', '队列调度模式',
			'均分模式固定每队列权重为 4096，暂停智能分类、动态调速和行为历史。已保存的自定义权重会保留。');
		policyChoice(o, { smart: '智能调度', balanced: '八队列均分' }, 'smart');

		o = s.taboption('basic', form.Value, 'wan_weights', '智能调度权重',
			'选择场景或输入 Q0 至 Q7 的 8 个整数权重（1–262143），仅智能调度模式生效。');
		o.value(WEIGHT_PRESETS.smart, '智能均衡');
		o.value(WEIGHT_PRESETS.esports, '电竞与通话优先');
		o.value(WEIGHT_PRESETS.stream, '直播与影音优先');
		o.value(WEIGHT_PRESETS.equal, '等权重，保留智能分类');
		o.placeholder = WEIGHT_PRESETS.smart;
		o.validate = validWeights;

		o = s.taboption('basic', form.ListValue, 'ds_bt_mode', '下行 BT / P2P 抑制模式',
			'按比例限速需要设置下行带宽。软件模式会让 BT 下行流量退出硬件卸载。');
		policyChoice(o, {
			auto: '自动（依据前台流量调节）', police: '持续限制 Q7',
			software: 'BT 下行使用软件转发', off: '关闭下行抑制'
		}, 'auto');

		/* =====================================================================
		 * Tab 3: 动态调速 (Autorate)
		 * ===================================================================== */
		o = s.taboption('autorate', form.Flag, 'autorate', '启用负载自适应动态调速 (Autorate)',
			'仅智能调度模式可用，需启用流控且至少一个方向的带宽上限大于 0。');
		o.default = '0';
		o.rmempty = false;

		o = s.taboption('autorate', form.DummyValue, '_autorate_standby_note', '运行前置提示');
		self.updateAutorateStandbyBanner = function() {
			if (!self.autorateStandbyEl) return;
			var reason = autorateStandbyReason();
			if (reason) {
				self.autorateStandbyEl.className = 'alert-message warning';
				self.autorateStandbyEl.textContent = reason;
			} else {
				self.autorateStandbyEl.className = 'zont-muted';
				self.autorateStandbyEl.textContent = uci.get('sqm-npu', 'wan', 'autorate') === '1'
					? '当前配置已满足动态调速运行条件，保存并应用后生效。'
					: '启用动态调速并设定至少一个方向的带宽上限后自动生效。';
			}
		};
		o.renderWidget = function() {
			self.autorateStandbyEl = E('div', { 'style': 'margin:2px 0;font-size:12.5px;' }, '');
			self.updateAutorateStandbyBanner();
			return self.autorateStandbyEl;
		};

		o = s.taboption('autorate', form.Value, 'autorate_reflectors', '延迟探测目标节点',
			'以空格分隔的稳定公网 DNS/IP 地址。');
		o.placeholder = '223.5.5.5 119.29.29.29 114.114.114.114';

		var decMsOpt;
		o = s.taboption('autorate', form.Value, 'autorate_inc_ms', '安全延迟增量上限 (ms)',
			'当延迟增量低于此值时允许逐步恢复/提升速率（1–500 ms，默认 5）。');
		o.datatype = 'range(1,500)';
		o.placeholder = '5';
		var incMsOpt = o;
		incMsOpt.validate = function(sid, value) {
			if (!value) return true;
			var dec = Number((decMsOpt && decMsOpt.formvalue(sid)) || uci.get('sqm-npu', sid, 'autorate_dec_ms') || 12);
			return Number(value) <= dec || '安全延迟增量上限不得高于拥塞延迟增量阈值。';
		};

		o = s.taboption('autorate', form.Value, 'autorate_dec_ms', '拥塞延迟增量阈值 (ms)',
			'当延迟增量超过此值时触发降速缓冲保护（1–1000 ms，须不小于安全延迟增量上限，默认 12）。');
		o.datatype = 'range(1,1000)';
		o.placeholder = '12';
		decMsOpt = o;
		decMsOpt.validate = function(sid, value) {
			if (!value) return true;
			var inc = Number(incMsOpt.formvalue(sid) || uci.get('sqm-npu', sid, 'autorate_inc_ms') || 5);
			return Number(value) >= inc || '拥塞延迟增量阈值不得低于安全延迟增量上限。';
		};

		o = s.taboption('autorate', form.Value, 'autorate_min_pct', '最低限速比例 (%)',
			'拥塞降速时允许压低的最低百分比。');
		o.datatype = 'range(10,100)';
		o.placeholder = '35';
		var minPercent = o;

		o = s.taboption('autorate', form.Value, 'autorate_max_pct', '最高限速比例 (%)',
			'网络空闲或持续低延迟时允许自动上浮的最高百分比（默认 105%，上限 120%）。');
		o.datatype = 'range(10,120)';
		o.placeholder = '105';
		o.cfgvalue = function(sid) {
			var value = uci.get('sqm-npu', sid, 'autorate_max_pct');
			return Number(value) > 120 ? '120' : value;
		};
		o.validate = function(sid, value) {
			var minimum = minPercent.formvalue(sid) || 35;
			return !value || Number(value) >= Number(minimum) || '最高比例不得低于最低比例。';
		};

		/* =====================================================================
		 * Tab 4: 高级参数 (完整保留全部 sqm-npu 调优参数)
		 * ===================================================================== */
		o = s.taboption('advanced', form.Flag, 'strict_q0', '启用 Q0 严格优先级 (Strict Priority)',
			'让 Q0 最高优先级队列绝对优先发送；建议配合下方 Q0 带宽上限防止饿死低优先级队列。');
		o.default = '0';

		o = s.taboption('advanced', form.Value, 'q0_cap_percent', 'Q0 队列安全带宽上限 (%)');
		o.datatype = 'range(5,90)';
		o.placeholder = '25';

		o = s.taboption('advanced', form.Value, 'ds_bt_percent', '下行 Q7 (BT/P2P) 共享限额 (%)');
		o.datatype = 'range(5,100)';
		o.placeholder = '65';

		o = s.taboption('advanced', form.Value, 'ds_bulk_percent', '下行 Q6 (云盘/CDN 大流量) 共享限额 (%)');
		o.datatype = 'range(10,100)';
		o.placeholder = '85';

		o = s.taboption('advanced', form.Flag, 'enable_oaf_sigs', '启用 OAF TLS SNI 与 L7 特征库识别');
		o.default = '1';

		o = s.taboption('advanced', form.Flag, 'enable_custom_oaf', '启用扩展自定义 OAF 规则文件 (/etc/sqm-npu/custom_oaf.cfg)');
		o.default = '1';

		o = s.taboption('advanced', form.Flag, 'enable_dns_sets', '启用 dnsmasq 动态 nftset 加速识别');
		o.default = '1';

		o = s.taboption('advanced', form.Flag, 'preset_wifi_calling', '优先保障 WiFi Calling (IPSec UDP 500/4500 → Q0)');
		o.default = '1';

		o = s.taboption('advanced', form.Flag, 'preset_cloud_gaming', '优先保障云游戏串流 (Moonlight / Parsec / GeForce NOW → Q1)');
		o.default = '1';

		o = s.taboption('advanced', form.ListValue, 'sensitivity', 'P2P / BT 自动学习敏感度');
		policyChoice(o, { conservative: '低（保守识别）', medium: '中', high: '高' }, 'medium');

		o = s.taboption('advanced', form.Value, 'obs_pkts', '慢路径观测窗口 (数据包数)');
		o.datatype = 'range(3,63)';
		o.placeholder = '12';

		o = s.taboption('advanced', form.Value, 'udp_game_max_pps', 'UDP 游戏流 PPS 判定上限 (包/秒)');
		o.datatype = 'range(0,20000)';
		o.placeholder = '450';

		o = s.taboption('advanced', form.Value, 'ack_demote_ratio', '非对称下行纯 ACK 降级比例');
		o.datatype = 'range(0,500)';
		o.placeholder = '20';

		o = s.taboption('advanced', form.Value, 'elephant_mb', '未分类大象流降级阈值 (MiB)');
		o.datatype = 'range(2,1024)';
		o.placeholder = '24';

		o = s.taboption('advanced', form.Value, 'port_ttl', '已学习 BT 端口记忆时长 (秒)');
		o.datatype = 'range(30,86400)';
		o.placeholder = '300';

		o = s.taboption('advanced', form.Value, 'p2p_ttl', '客户端 P2P 惩罚记忆时长 (秒)');
		o.datatype = 'range(30,86400)';
		o.placeholder = '180';

		o = s.taboption('advanced', form.ListValue, 'trust_dscp', '内网 DSCP 信任策略');
		o.value('0', '忽略内网 DSCP');
		o.value('1', '仅信任白名单设备 DSCP');
		o.value('2', '信任所有内网设备 DSCP');
		o.default = '1';

		o = s.taboption('advanced', form.Flag, 'wash_dscp_up', 'WAN 上行出口清洗 DSCP (置为 CS0)');
		o.default = '1';

		o = s.taboption('advanced', form.Flag, 'wash_dscp_down', 'WAN 下行入口清洗 DSCP (置为 CS0)');
		o.default = '0';

		o = s.taboption('advanced', form.DynamicList, 'whitelist_ip', '免限速白名单 IP / CIDR');
		o.datatype = 'ipmask';

		o = s.taboption('advanced', form.Flag, 'history_enabled', '启用低磨损每日行为历史统计');
		o.default = '1';

		o = s.taboption('advanced', form.ListValue, 'history_flush_min', '历史统计落盘周期（保护闪存）');
		o.value('0', '仅跨日或关机时落盘');
		o.value('60', '每 1 小时');
		o.value('180', '每 3 小时');
		o.value('360', '每 6 小时（推荐）');
		o.value('720', '每 12 小时');
		o.default = '360';

		o = s.taboption('advanced', form.Value, 'history_retain_days', '历史统计保留天数');
		o.datatype = 'range(1,365)';
		o.placeholder = '30';

		/* =====================================================================
		 * Section 2: 终端 VIP 优先策略（支持按 DHCP 主机名自动追随随机 MAC）
		 * ===================================================================== */
		if (form.TableSection) {
			var vipSec = m.section(form.TableSection, 'mac_policy', '终端 VIP 优先策略（支持主机名自动追随）',
				'填写 DHCP 主机名（如 iPad、iPhone）后，系统每 2 秒自动同步最新租约 MAC，开启私有无线地址也能持续命中 VIP 硬件队列；也可填写静态 MAC 作为兜底。');
			vipSec.anonymous = true;
			vipSec.addremove = true;
			vipSec.addbtntitle = '新增终端策略';

			var vo = vipSec.option(form.Flag, 'enabled', '启用');
			vo.default = '1';
			vo.rmempty = false;

			vo = vipSec.option(form.Value, 'name', '备注');
			vo.placeholder = '如：游戏 iPad';
			vo.rmempty = true;

			var hostOpt, macOpt;
			hostOpt = vipSec.option(form.Value, 'hostname', '主机名（自动追随）');
			hostOpt.placeholder = '如：iPad';
			hostOpt.rmempty = true;

			macOpt = vipSec.option(form.Value, 'mac', '静态 MAC（兜底）');
			macOpt.placeholder = '留空则仅按主机名';
			macOpt.rmempty = true;

			var seenHosts = Object.create(null);
			var hints = this.hostHints || {};
			Object.keys(hints).forEach(function(macKey) {
				var info = hints[macKey] || {};
				var hname = String(info.name || '').trim();
				var ip = (Array.isArray(info.ipaddrs) && info.ipaddrs[0]) ? String(info.ipaddrs[0]) : '';
				if (hname && !seenHosts[hname.toLowerCase()]) {
					seenHosts[hname.toLowerCase()] = true;
					hostOpt.value(hname, ip ? (hname + ' (' + ip + ')') : hname);
				}
				if (/^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$/.test(macKey)) {
					var macLower = macKey.toLowerCase();
					macOpt.value(macLower, hname ? (macLower + ' (' + hname + ')') : macLower);
				}
			});

			hostOpt.validate = function(sid, value) {
				var h = String(value || '').trim();
				var mVal = String((macOpt && typeof macOpt.formvalue === 'function' ? macOpt.formvalue(sid) : '') || uci.get('sqm-npu', sid, 'mac') || '').trim();
				if (!h && !mVal)
					return '请至少填写主机名或静态 MAC 其中一项。';
				if (h && !/^[A-Za-z0-9._-]{1,63}$/.test(h))
					return '主机名仅支持 1–63 位字母、数字、点、横线或下划线。';
				return true;
			};

			macOpt.validate = function(sid, value) {
				var mVal = String(value || '').trim();
				var h = String((hostOpt && typeof hostOpt.formvalue === 'function' ? hostOpt.formvalue(sid) : '') || uci.get('sqm-npu', sid, 'hostname') || '').trim();
				if (!mVal && !h)
					return '请至少填写主机名或静态 MAC 其中一项。';
				if (mVal && !/^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$/.test(mVal))
					return '请输入标准 MAC 地址（如 aa:bb:cc:dd:ee:ff），或留空仅按主机名追随。';
				return true;
			};

			vo = vipSec.option(form.ListValue, 'mode', '策略模式');
			vo.value('vip', 'VIP 低延迟优先');
			vo.value('queue', '指定硬件队列');
			vo.value('low', '限速降级');
			vo.value('block', '暂停联网');
			vo.default = 'vip';
			vo.rmempty = false;

			vo = vipSec.option(form.ListValue, 'target_queue', '优先队列');
			vo.value('0', 'Q0 最高（游戏/语音）');
			vo.value('1', 'Q1 高优先（VIP 推荐）');
			vo.value('2', 'Q2 实时互动');
			vo.value('3', 'Q3 流媒体');
			vo.default = '1';
			vo.rmempty = true;
			if (typeof vo.depends === 'function') {
				vo.depends('mode', 'vip');
				vo.depends('mode', 'queue');
			}

			vo = vipSec.option(form.DummyValue, '_resolved_status', '追随状态');
			vo.cfgvalue = function(sid) {
				var h = uci.get('sqm-npu', sid, 'hostname') || '';
				var mc = uci.get('sqm-npu', sid, 'mac') || '';
				var live = findMacPolicyRule(self.sqmData, sid, h, mc);
				if (!live)
					return '待应用';
				var src = String(live.mac_source || '');
				var rmac = shortenMac(live.resolved_mac || live.mac || '');
				if (src === 'hostname')
					return '主机名追随 · ' + (rmac || '已匹配');
				if (src === 'static')
					return '静态 MAC · ' + (rmac || '已生效');
				if (src === 'unmatched')
					return '等待 DHCP 租约匹配';
				return rmac || '已生效';
			};
			vo.renderWidget = function(sid) {
				var h = uci.get('sqm-npu', sid, 'hostname') || '';
				var mc = uci.get('sqm-npu', sid, 'mac') || '';
				var live = findMacPolicyRule(self.sqmData, sid, h, mc);
				var cls = 'zont-pill is-sm';
				var label = '待应用';
				if (live) {
					var src = String(live.mac_source || '');
					var rmac = shortenMac(live.resolved_mac || live.mac || '');
					if (src === 'hostname') {
						cls += ' is-ok';
						label = '主机名追随' + (rmac ? (' · ' + rmac) : '');
					} else if (src === 'static') {
						cls += ' is-info';
						label = '静态 MAC' + (rmac ? (' · ' + rmac) : '');
					} else if (src === 'unmatched') {
						cls += ' is-warn';
						label = '等待租约匹配';
					} else {
						label = rmac || '已生效';
					}
				}
				return E('span', { 'class': cls }, [document.createTextNode(label)]);
			};
		}

		var headerEl = E('div', { 'class': 'zont-header' }, [
			E('div', { 'class': 'zont-header-left' }, [
				E('div', { 'class': 'zont-header-icon' }, [makeIcon('bolt', 20)]),
				E('div', {}, [
					E('h2', { 'class': 'zont-header-title' }, '硬件加速')
				])
			])
		]);

		var unavailableNotice = (typeof off.flow_offloading !== 'boolean')
			? E('div', {
				'class': 'alert-message warning',
				'style': 'margin-bottom:12px;border-radius:12px;'
			}, '未能读取硬件转发与系统配置接口，请检查助手执行权限或刷新页面后重试。')
			: null;

		return m.render().then(function(mapNode) {
			self.wifi7Container = E('div', {}, [self.buildWifi7()]);
			self.diagContainer = E('div', {}, [self.buildDiagCard()]);
			self.sqmRetryContainer = E('div', {}, [self.buildSqmRetryBanner()]);
			var nodes = [headerEl, self.wifi7Container, self.diagContainer, self.sqmRetryContainer];
			if (unavailableNotice)
				nodes.push(unavailableNotice);
			nodes.push(mapNode);
			return E('div', { 'class': 'zont-page' }, nodes);
		});
	},

	handleSave: function() {
		var self = this;
		this.pendingSys = {};
		return this.formMap.save(function() {
			if (Object.keys(self.pendingSys).length)
				throw new Error('系统设置不能暂存，请点击「保存并应用」。');
		});
	},

	handleSaveApply: function() {
		if (this.applying || this.wifi7Busy || this.diagRunning || this.diagActionBusy) {
			notify('warning', '另一项设置正在应用，请稍后再试。');
			return Promise.resolve();
		}
		var self = this;
		this.pendingSys = {};
		self.applying = true;
		self.renderSqmRetryBanner();
		self.renderDiagCard();
		var applied = [];
		var checks = [];
		var changedSqm = false;

		function submit(label, args, matches) {
			return runChecked(NPU, args).then(function() {
				applied.push(label);
				checks.push({ label: label, matches: matches });
			});
		}

		// Commit only this map. A global apply would include unrelated pending changes.
		return Promise.resolve().then(function() {
			return self.formMap.save();
		}).then(function() {
			return uci.changes();
		}).then(function(changes) {
			var ps = self.pendingSys;
			if (changes && changes.firewall && changes.firewall.length &&
			    (ps.offload !== undefined || ps.fullcone !== undefined))
				throw new Error('防火墙另有待应用的修改，请先应用或撤销后再更改卸载和 NAT。');
			var hasPendingSqm = !!(changes && changes['sqm-npu'] && changes['sqm-npu'].length);
			changedSqm = hasPendingSqm || !!self.sqmNeedsApply;
			if (hasPendingSqm) {
				return commitConfig('sqm-npu').then(function() {
					self.sqmNeedsApply = true;
					return runChecked(SQM, ['apply']);
				}).then(function() {
					applied.push('智能流控');
				});
			}
			if (self.sqmNeedsApply) {
				return runChecked(SQM, ['apply']).then(function() {
					applied.push('智能流控');
				});
			}
		}).then(function() {
			// The firewall setters share a UCI package and must run serially.
			var ps = self.pendingSys;
			if (ps.offload !== undefined)
				return submit('流卸载', ['set-offload', ps.offload], function(off) {
					return off.flow_offloading === (ps.offload === '1') && off.flow_offloading_hw === (ps.offload === '1') &&
						(ps.offload === '1' ? off.ready === true && off.flowtable_hw === true : off.flowtable_hw === false);
				});
		}).then(function() {
			var ps = self.pendingSys;
			if (ps.fullcone !== undefined)
				return submit('全锥型 NAT', ['set-fullcone', ps.fullcone], function(off) {
					return off.fullcone === Number(ps.fullcone) && off.fullcone_active === (ps.fullcone === '2');
				});
		}).then(function() {
			var ps = self.pendingSys;
			if (ps.tcp_cc !== undefined)
				return submit('TCP 拥塞控制', ['set-tcp-cc', ps.tcp_cc], function(off) {
					return off.tcp_cc === ps.tcp_cc;
				});
		}).then(function() {
			var ps = self.pendingSys;
			if (ps.cpu_gov !== undefined || ps.cpu_max !== undefined || ps.cpu_min !== undefined) {
				var args = ['set-cpufreq', ps.cpu_gov || '-'];
				if (ps.cpu_min !== undefined) {
					args.push(ps.cpu_max !== undefined ? ps.cpu_max : '-');
					args.push(ps.cpu_min);
				} else if (ps.cpu_max !== undefined) {
					args.push(ps.cpu_max);
				}
				return submit('CPU 调频', args, function(off, sys) {
					return (ps.cpu_gov === undefined || (sys.cpu_gov === ps.cpu_gov && sys.cpu_saved_gov === ps.cpu_gov)) &&
						(ps.cpu_max === undefined || (String(sys.cpu_max_khz) === ps.cpu_max && sys.cpu_saved_max === ps.cpu_max)) &&
						(ps.cpu_min === undefined || (String(sys.cpu_min_khz) === ps.cpu_min && sys.cpu_saved_min === ps.cpu_min));
				});
			}
		}).then(function() {
			var ps = self.pendingSys;
			if (ps.aql_mode !== undefined) {
				return runChecked(LOWLAT, ['set-aql', ps.aql_mode]).then(function() {
					applied.push('空口低延迟 (AQL)');
					checks.push({
						label: '空口低延迟 (AQL)',
						matches: function(off, sys, lowlat) {
							return lowlat && lowlat.ok === true && lowlat.aql_mode === ps.aql_mode;
						}
					});
				});
			}
		}).then(function() {
			return self.refreshStatus();
		}).then(function() {
			checks.forEach(function(check) {
				if (!check.matches(self.npuData.offload || {}, self.npuData.system || {}, self.lowlatData || {}))
					throw new Error(check.label + ' 回读与请求不符或状态不可用。');
			});
			if (changedSqm) {
				checkSqm(self.sqmData);
				self.sqmNeedsApply = false;
			}
			if (typeof (self.npuData.offload || {}).flow_offloading === 'boolean') self.formStatus = self.npuData;
			if (self.lowlatData && self.lowlatData.ok === true) self.formLowlat = self.lowlatData;
			return self.formMap.reset();
		}).then(function() {
			notify('info', applied.length ? '已提交并核对运行状态：' + applied.join('、') + '。' : '配置未发生变化。');
			if (changedSqm) {
				var standbyReason = autorateStandbyReason();
				if (standbyReason) notify('warning', standbyReason);
			}
		}).catch(function(err) {
			notify('error', '保存或应用未完成，部分设置可能已写入。' + (err.message || String(err)));
			return Promise.resolve().then(function() {
				return self.refreshStatus();
			}).catch(function() {});
		}).finally(function() {
			self.applying = false;
			self.renderSqmRetryBanner();
			self.renderDiagCard();
			if (ui.changes && typeof ui.changes.init === 'function')
				return ui.changes.init();
		});
	}
});
