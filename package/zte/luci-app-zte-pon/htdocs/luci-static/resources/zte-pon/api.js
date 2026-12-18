'use strict';
'require baseclass';
'require fs';
'require rpc';
'require ui';

var CSS_ID = 'zont-stylesheet-v52';
var CSS_HREF = L.resource('zte-pon/zte-pon.css') + '?v=52';


var callPonTick = rpc.declare({
	object: 'zte.pon',
	method: 'tick',
	params: [ 'gen' ],
	expect: { '': {} }
});

var callPonSnapshot = rpc.declare({
	object: 'zte.pon',
	method: 'snapshot',
	expect: { '': {} }
});

function ensureCss() {
	if (typeof document === 'undefined' || document.getElementById(CSS_ID))
		return;
	var link = document.createElement('link');
	link.id = CSS_ID;
	link.rel = 'stylesheet';
	link.href = CSS_HREF;
	document.head.appendChild(link);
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

function execMgr(cmd) {
	return fs.exec('/usr/sbin/zte-pon-mgr', [cmd]).then(function(res) {
		var code = (res && typeof res.code === 'number') ? res.code : -1;
		var stdout = (res && typeof res.stdout === 'string') ? res.stdout : '';
		var stderr = (res && typeof res.stderr === 'string') ? res.stderr.trim() : '';

		if (code !== 0) {
			var msg = stderr || stdout.trim() || ('zte-pon-mgr ' + cmd + ' exited with code ' + code);
			throw new Error(msg);
		}
		return stdout;
	});
}

function execMgrJson(cmd, fallback) {
	var hasFallback = arguments.length >= 2;
	return execMgr(cmd).then(function(out) {
		var parsed = parseJsonSafe(out, null);
		if (parsed === null) {
			if (hasFallback)
				return fallback;
			throw new Error(_('Invalid JSON response from zte-pon-mgr %s').format(cmd));
		}
		return parsed;
	}).catch(function(err) {
		if (hasFallback)
			return fallback;
		throw err;
	});
}

function execNpuStatus() {
	return L.resolveDefault(fs.exec_direct('/usr/sbin/zte-npu-status', ['status'], 'json'), null)
		.then(function(res) { return parseJsonSafe(res, null); })
		.catch(function() { return null; });
}

function execMiniOltStatus() {
	return L.resolveDefault(fs.exec_direct('/usr/sbin/zte-miniolt-ctl', ['status', '--json'], 'json'), null)
		.then(function(res) {
			var d = parseJsonSafe(res, null);
			if (!d || typeof d !== 'object')
				return null;
			return {
				sysfs: typeof d.sysfs === 'string' ? d.sysfs : '',
				oem_imported: d.oem_imported === true,
				netdev: (d.netdev && typeof d.netdev === 'object') ? d.netdev : null,
				fttr0: (d.fttr0 && typeof d.fttr0 === 'object') ? d.fttr0 : null,
				runtime: (d.runtime && typeof d.runtime === 'object') ? d.runtime : null
			};
		})
		.catch(function() { return null; });
}

function execMiniOltCounters() {
	return fs.exec('/usr/sbin/zte-miniolt-ctl', ['counters']).then(function(res) {
		var code = (res && typeof res.code === 'number') ? res.code : -1;
		var stdout = (res && typeof res.stdout === 'string') ? res.stdout : '';
		var stderr = (res && typeof res.stderr === 'string') ? res.stderr.trim() : '';
		if (code !== 0)
			throw new Error(stderr || stdout.trim() || ('zte-miniolt-ctl counters exited with code ' + code));
		return stdout;
	});
}

function runMiniOltAction(subcmd) {
	if (['calibrate', 'enable', 'disable', 'laser-off'].indexOf(subcmd) === -1)
		return Promise.reject(new Error('不支持的 Mini-OLT 操作'));
	return fs.exec('/usr/sbin/zte-miniolt-ctl', [subcmd]).then(function(res) {
		var code = (res && typeof res.code === 'number') ? res.code : -1;
		var stdout = (res && typeof res.stdout === 'string') ? res.stdout.trim() : '';
		var stderr = (res && typeof res.stderr === 'string') ? res.stderr.trim() : '';
		if (code !== 0)
			throw new Error(stderr || stdout || ('zte-miniolt-ctl ' + subcmd + ' 失败 (exit ' + code + ')'));
		return { ok: true, output: stdout };
	});
}

function mergeTelemetryState(prev, incoming) {
	// The daemon omits identity and topology on steady ticks only.
	var delta = prev && incoming.static_gen && incoming.static_gen === prev.static_gen &&
		incoming.engine === prev.engine && flagOn(incoming.delta);
	var base = Object.assign({}, delta ? prev : {}, incoming);
	base.driver = Object.assign({}, delta ? prev.driver : {}, incoming.driver);
	// A failed optional ioctl omits both fields, including on delta ticks.
	base.driver.fec_rx_en = incoming.driver.fec_rx_en;
	base.driver.fec_tx_en = incoming.driver.fec_tx_en;
	base.optical = Object.assign({}, incoming.optical);
	base.fttr = incoming.fttr || null;

	var opt = base.optical;
	var hist = prev && prev.engine === incoming.engine ? (prev.rx_history_dbm || []).slice() : [];
	if (!flagOn(base.driver.present) || flagOn(base.driver.rx_los) || flagOn(opt.calib_busy)) {
		opt.rx_power_dbm = opt.tx_power_dbm = null;
		hist = [];
	} else if (opt.rx_power_dbm == null || opt.rx_power_dbm === '' || !isFinite(Number(opt.rx_power_dbm))) {
		hist = [];
	} else if (Array.isArray(opt.rx_history_dbm)) {
		hist = opt.rx_history_dbm.filter(function(v) { return typeof v === 'number' && isFinite(v); });
	} else if (!prev || incoming.seq == null || incoming.seq !== prev.seq) {
		hist.push(Number(opt.rx_power_dbm));
	}
	base.rx_history_dbm = hist.slice(-60);
	return base;
}

function pollTelemetry(prevState, forceFull) {
	var gen = (!forceFull && prevState && prevState.static_gen) ? Number(prevState.static_gen) : 0;
	var rpcPromise = forceFull ? callPonSnapshot() : callPonTick(gen);
	return rpcPromise.then(function(res) {
		if (!res || res.ok !== true || !res.driver || res.driver.present == null)
			throw new Error('shm_unavailable');
		return mergeTelemetryState(forceFull ? null : prevState, res);
	}).catch(function() {
		// Calibration state is a boot-time snapshot, never a live DDM source.
		return Promise.all([execMgrJson('status-json'), execNpuStatus()]).then(function(arr) {
			var st = arr[0];
			if (!st.driver || st.driver.present == null)
				throw new Error('未收到光猫驱动状态');
			return mergeTelemetryState(prevState, Object.assign({}, st, {
				engine: 'compat-cli', npu: arr[1]
			}));
		});
	});
}

function runAction(cmd) {
	return execMgr(cmd).then(function(out) {
		// Some CLI operations print progress before the manager's final acknowledgement.
		var ack = parseJsonSafe(out.trim().split(/\r?\n/).pop(), null);
		if (!ack || ack.ok !== true)
			throw new Error('未收到操作成功回执');
		return ack;
	});
}

function downloadTmpFile(tmpPath, filename) {
	return fs.read_direct(tmpPath, 'blob').then(function(blob) {
		var url = window.URL.createObjectURL(blob);
		var a = document.createElement('a');
		a.style.display = 'none';
		a.href = url;
		a.download = filename;
		document.body.appendChild(a);
		a.click();
		window.setTimeout(function() {
			document.body.removeChild(a);
			window.URL.revokeObjectURL(url);
		}, 1500);
		return fs.remove(tmpPath).catch(function() {});
	});
}

function notify(type, message) {
	ui.addNotification(null, E('p', {}, message), type || 'info');
}

function flagOn(v) {
	return v === true || v === 1 || v === '1' || v === 'true';
}

function fmtBytes(n) {
	var num = n == null ? NaN : Number(n);
	if (!isFinite(num) || num < 0)
		return '-';
	var units = ['B', 'KB', 'MB', 'GB', 'TB'];
	var idx = 0;
	while (num >= 1024 && idx < units.length - 1) {
		num /= 1024;
		idx++;
	}
	return (idx === 0 ? num.toFixed(0) : num.toFixed(2)) + ' ' + units[idx];
}

function fmtBps(bps) {
	var num = bps == null ? NaN : Number(bps);
	if (!isFinite(num) || num < 0)
		return '-';
	if (num === 0)
		return '0 bps';
	if (num >= 1e9)
		return (num / 1e9).toFixed(2) + ' Gbps';
	if (num >= 1e6)
		return (num / 1e6).toFixed(1) + ' Mbps';
	if (num >= 1e3)
		return (num / 1e3).toFixed(0) + ' Kbps';
	return Math.round(num) + ' bps';
}

function fmtNum(n) {
	var num = n == null ? NaN : Number(n);
	if (!isFinite(num))
		return '-';
	return num.toLocaleString();
}

function fmtUptime(sec) {
	var s = Math.floor(Number(sec) || 0);
	if (s <= 0)
		return '-';
	var d = Math.floor(s / 86400);
	var h = Math.floor((s % 86400) / 3600);
	var m = Math.floor((s % 3600) / 60);
	if (d > 0)
		return d + '天 ' + h + '小时 ' + m + '分';
	if (h > 0)
		return h + '小时 ' + m + '分';
	return m + '分钟';
}

function modeLabel(mode) {
	var key = mode ? String(mode).toLowerCase() : '';
	var map = {
		xgpon: 'XG-PON (10G / 2.5G)',
		gpon: 'GPON (2.5G / 1.25G)',
		xgspon: 'XGS-PON (10G 对称)',
		epon: '1G-EPON (1.25G)',
		'10gepon': '10G-EPON (10G / 1G)',
		'10gepon_asym': '10G-EPON (10G / 1G)',
		'10gepon_sym': '10G-EPON (10G 对称)'
	};
	return map[key] || (mode ? String(mode).toUpperCase() : '-');
}

function oltVendorLabel(vendorId) {
	var v = String(vendorId || '').trim().toUpperCase();
	if (!v)
		return '等待局端响应';
	var map = {
		HWTC: '华为 (HWTC)',
		ZTEG: '中兴 (ZTEG)',
		FHTT: '烽火 (FHTT)',
		ALCL: '诺基亚贝尔 (ALCL)',
		BDCM: '博通 (BDCM)'
	};
	return map[v] || (v + ' OLT');
}

function isEpon(drv) {
	return /epon/i.test(drv.mode || '') || /^EPON_/.test(drv.onu_state || '');
}

function authStatus(drv, pond) {
	var v = pond && pond.authentication_status != null ? pond.authentication_status : drv.loid_auth_status;
	return /^[0-4]$/.test(String(v)) ? Number(v) : -1;
}

function linkUp(drv, pond) {
	if (!flagOn(drv.present) || flagOn(drv.rx_los) || !flagOn(drv.tx_enabled))
		return false;
	if (isEpon(drv))
		return drv.onu_state === 'EPON_LINK_UP' && authStatus(drv, pond) === 1;
	return drv.onu_state_num != null ? Number(drv.onu_state_num) === 5 : /^O5\b/i.test(drv.onu_state || '');
}

function humanState(drv, pond) {
	if (!drv || drv.present == null)
		return { tone: 'muted', title: '状态暂不可用', subtitle: '等待光猫驱动遥测' };
	if (!flagOn(drv.present))
		return { tone: 'err', title: '光猫驱动未就绪', subtitle: '未检测到 /dev/zte-pon' };
	if (flagOn(drv.rx_los)) {
		return {
			tone: 'err',
			title: '无光信号 (LOS)',
			subtitle: '请检查入户光纤插头是否到位或尾纤弯曲半径'
		};
	}
	if (!flagOn(drv.tx_enabled)) {
		return {
			tone: 'warn',
			title: drv.tx_enabled == null ? '发射状态未知' : '驱动未启用发射',
			subtitle: '光口处于停用状态，可在配置页启用或触发重新注册'
		};
	}
	var s = String(drv.onu_state || '');
	var ready = flagOn(drv.service_ready) || (pond && pond.backend_state === 'ready');
	if (isEpon(drv)) {
		if (!linkUp(drv, pond))
			return { tone: 'warn', title: drv.onu_state === 'EPON_LINK_UP' ? 'EPON 链路已建立 · 认证未通过或未上报' : 'EPON 等待链路', subtitle: '请查看 OAM 认证状态' };
		return { tone: 'ok', title: 'EPON 认证通过', subtitle: ready ? '业务已就绪' : '等待业务下发' };
	}
	if (linkUp(drv, pond))
		return { tone: 'ok', title: ready ? 'O5 正常在线' : 'O5 已注册 · 等待业务下发', subtitle: ready ? '业务已就绪' : '等待局端下发业务' };
	if (/^O[2346]\b/i.test(s) || /WAIT_LINK|RANGING|STANDBY|SERIAL|DISCOVERY/i.test(s)) {
		return {
			tone: 'warn',
			title: '正在测距注册 (' + s + ')',
			subtitle: '正在与局端 OLT 进行物理测距与身份握手'
		};
	}
	if (/^O7\b/i.test(s)) {
		return {
			tone: 'err',
			title: 'O7 紧急停止',
			subtitle: '请核对局端状态及注册日志'
		};
	}
	return {
		tone: 'warn',
		title: '等待连接 (' + (s || '未启动') + ')',
		subtitle: '光口尚未进入 O5 在线状态'
	};
}

function rxScalePct(dbm) {
	var n = dbm == null ? NaN : Number(dbm);
	if (!isFinite(n))
		return 0;
	var pct = ((n - (-32)) / ((-5) - (-32))) * 100;
	if (pct < 1) pct = 1;
	if (pct > 99) pct = 99;
	return pct;
}

function ddmSpec(kind) {
	var specs = {
		rx: { title: '接收光功率 (RX)', unit: 'dBm', digits: 1, safeMin: -27, safeMax: -8, warnMin: -30, warnMax: -6, scaleMin: -32, scaleMax: -5, rangeText: '-27.0 ~ -8.0 dBm (ITU-T G.987.2)' },
		tx: { title: '发射光功率 (TX)', unit: 'dBm', digits: 1, safeMin: 0.5, safeMax: 5.5, warnMin: -2.5, warnMax: 6.5, scaleMin: -3, scaleMax: 7, rangeText: '+0.5 ~ +5.5 dBm' },
		temp: { title: 'BOSA 模块温度', unit: '°C', digits: 1, safeMin: 5, safeMax: 65, warnMin: 0, warnMax: 75, scaleMin: 0, scaleMax: 85, rangeText: '5 ~ 65 °C' },
		bias: { title: '激光偏置电流', unit: 'mA', digits: 2, safeMin: 0, safeMax: 65, warnMin: 0, warnMax: 75, scaleMin: 0, scaleMax: 75, rangeText: '0 ~ 65 mA' },
		vcc: { title: '模块供电电压', unit: 'mV', digits: 0, safeMin: 3.13, safeMax: 3.47, warnMin: 3.05, warnMax: 3.55, scaleMin: 2.95, scaleMax: 3.65, rangeText: '3130 ~ 3470 mV' }
	};
	return specs[kind];
}

function evalDdm(kind, rawVal) {
	var spec = ddmSpec(kind);
	var num = (rawVal === null || rawVal === undefined || rawVal === '') ? NaN : Number(rawVal);
	var hasVal = isFinite(num);
	var tone = 'muted';
	var label = '无读数';
	var pct = 0;

	if (hasVal) {
		pct = Math.round(((num - spec.scaleMin) / (spec.scaleMax - spec.scaleMin)) * 100);
		if (pct < 4) pct = 4;
		if (pct > 100) pct = 100;
		if (num >= spec.safeMin && num <= spec.safeMax) {
			tone = 'ok';
			label = '正常良好';
		} else if (num >= spec.warnMin && num <= spec.warnMax) {
			tone = 'warn';
			label = (kind === 'rx' && num < spec.safeMin) ? '临界弱光' : '接近阈值';
		} else {
			tone = 'err';
			label = '超出参考范围';
		}
	}

	return {
		title: spec.title,
		num: hasVal ? num : null,
		hasVal: hasVal,
		pct: pct,
		valueText: hasVal ? ((kind === 'vcc' ? num * 1000 : num).toFixed(spec.digits) + ' ' + spec.unit) : '-- ' + spec.unit,
		tone: tone,
		assessment: label,
		rangeText: spec.rangeText
	};
}

function fttrModeLabel(mode) {
	var key = mode ? String(mode).toLowerCase() : '';
	var map = {
		gpon_sym_2g5: 'GPON-SYM 2.5G 对称',
		gpon: 'GPON 2.5G/1.25G',
		xgpon: 'XG-PON 10G/2.5G'
	};
	return map[key] || (mode ? String(mode).toUpperCase() : 'GPON-SYM 2.5G');
}

function fttrState(fttr) {
	if (!fttr || !flagOn(fttr.present))
		return { tone: 'muted', title: '未检测到', online: null };
	var optic = fttr.zx279201 || {};
	/* Older telemetry-only daemons sent zero for both unmeasured counters. */
	var measured = fttr.onu_counts_valid == null ? fttr.miniolt_phase !== 'telemetry_only'
		: flagOn(fttr.onu_counts_valid);
	var online = fttr.onu_online;
	if (!measured || !Number.isInteger(online) || online < 0 ||
	    (fttr.onu_total != null && (!Number.isInteger(fttr.onu_total) || online > fttr.onu_total)))
		online = null;
	var state = { tone: 'muted', title: '光口状态未知', online: online };
	if (flagOn(optic.ready) && flagOn(optic.tx_disable))
		return { tone: 'info', title: 'TX 禁用', online: null, standby: true };
	if (optic.serdes_enabled === false || optic.serdes_enabled === 0) {
		state.title = 'SerDes 未启用';
		state.online = null;
	} else if (flagOn(optic.serdes_enabled) && flagOn(optic.rx_los)) {
		state.title = '接收信号丢失';
		state.online = null;
	} else if (flagOn(optic.ready) && [false, 0, '0', 'false'].indexOf(optic.tx_disable) !== -1) {
		state.title = online == null ? '未采集从光猫状态' : online > 0 ? '从光猫在线' : '无在线从光猫';
		if (online > 0)
			state.tone = 'ok';
	}
	return state;
}

function badge(tone, text, showDot) {
	var cls = 'zont-pill' + (tone && tone !== 'muted' ? (' is-' + tone) : '');
	var children = [];
	if (showDot !== false)
		children.push(E('span', { 'class': 'zont-dot' }));
	children.push(E('span', {}, String(text || '-')));
	return E('span', { 'class': cls }, children);
}

var SVG_NS = 'http://www.w3.org/2000/svg';

function svgIcon(name, size) {
	var px = size || 17;
	var svg = document.createElementNS(SVG_NS, 'svg');
	svg.setAttribute('viewBox', '0 0 24 24');
	svg.setAttribute('width', String(px));
	svg.setAttribute('height', String(px));
	svg.setAttribute('fill', 'none');
	svg.setAttribute('stroke', 'currentColor');
	svg.setAttribute('stroke-width', '1.75');
	svg.setAttribute('stroke-linecap', 'round');
	svg.setAttribute('stroke-linejoin', 'round');
	svg.setAttribute('aria-hidden', 'true');

	var add = function(tag, attrs) {
		var el = document.createElementNS(SVG_NS, tag);
		Object.keys(attrs).forEach(function(k) { el.setAttribute(k, String(attrs[k])); });
		svg.appendChild(el);
	};

	if (name === 'fiber') {
		add('circle', { cx: 12, cy: 12, r: 9 });
		add('circle', { cx: 12, cy: 12, r: 3 });
		add('path', { d: 'M12 3v3M12 18v3M3 12h3M18 12h3' });
	} else if (name === 'cpu') {
		add('rect', { x: 6, y: 6, width: 12, height: 12, rx: 2 });
		add('rect', { x: 9.5, y: 9.5, width: 5, height: 5, rx: 0.8 });
		add('path', { d: 'M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4' });
	} else if (name === 'port-eth') {
		add('rect', { x: 3, y: 5, width: 18, height: 14, rx: 2 });
		add('path', { d: 'M7 5v4M10.3 5v4M13.7 5v4M17 5v4M8 15h8' });
	} else if (name === 'port-opt') {
		add('rect', { x: 3, y: 6, width: 18, height: 12, rx: 2 });
		add('circle', { cx: 12, cy: 12, r: 2.8 });
		add('path', { d: 'M6 12h1.8M16.2 12H18' });
	} else if (name === 'laser') {
		add('path', { d: 'M12 3v3M12 18v3M4.9 4.9l2.1 2.1M17 17l2.1 2.1M3 12h3M18 12h3M4.9 19.1L7 17M17 7l2.1-2.1' });
		add('circle', { cx: 12, cy: 12, r: 3.2 });
	} else if (name === 'activity') {
		add('polyline', { points: '3 12 7.5 12 10.5 5 13.5 19 16.5 12 21 12' });
	} else if (name === 'sliders') {
		add('line', { x1: 4, y1: 6, x2: 20, y2: 6 });
		add('line', { x1: 4, y1: 12, x2: 20, y2: 12 });
		add('line', { x1: 4, y1: 18, x2: 20, y2: 18 });
		add('circle', { cx: 9, cy: 6, r: 2 });
		add('circle', { cx: 15, cy: 12, r: 2 });
		add('circle', { cx: 10, cy: 18, r: 2 });
	} else if (name === 'wrench') {
		add('path', { d: 'M14.7 6.3a4 4 0 0 0-5.4 5.4l-5.6 5.6a1.6 1.6 0 0 0 2.3 2.3l5.6-5.6a4 4 0 0 0 5.4-5.4l-2.3 2.3-2.3-2.3 2.3-2.3z' });
	} else if (name === 'shield') {
		add('path', { d: 'M12 3l7 3v5c0 4.5-3 8.2-7 10-4-1.8-7-5.5-7-10V6l7-3z' });
		add('polyline', { points: '9 12 11.2 14.2 15.5 9.8' });
	} else if (name === 'terminal') {
		add('rect', { x: 3, y: 4, width: 18, height: 16, rx: 2 });
		add('polyline', { points: '7 9.5 10.5 12.5 7 15.5' });
		add('line', { x1: 12.5, y1: 15.5, x2: 17, y2: 15.5 });
	} else if (name === 'network') {
		add('rect', { x: 2.5, y: 4, width: 19, height: 12, rx: 2 });
		add('path', { d: 'M8 20h8M12 16v4' });
	} else if (name === 'arrow-right') {
		add('line', { x1: 5, y1: 12, x2: 19, y2: 12 });
		add('polyline', { points: '13 6 19 12 13 18' });
	} else if (name === 'wifi') {
		add('path', { d: 'M5 12.55a11 11 0 0 1 14.08 0' });
		add('path', { d: 'M1.42 9a16 16 0 0 1 21.16 0' });
		add('path', { d: 'M8.53 16.11a6 6 0 0 1 6.95 0' });
		add('circle', { cx: 12, cy: 20, r: 0.8 });
	} else if (name === 'layers') {
		add('polygon', { points: '12 2 2 7 12 12 22 7 12 2' });
		add('polyline', { points: '2 17 12 22 22 17' });
		add('polyline', { points: '2 12 12 17 22 12' });
	}

	return svg;
}

function pillCta(label, href, variant) {
	var cls = 'zont-pill-cta' + (variant === 'dark' ? ' is-dark' : '');
	return E('a', { 'class': cls, 'href': href }, [
		E('span', {}, label),
		svgIcon('arrow-right', 13)
	]);
}

return baseclass.extend({
	ensureCss: ensureCss,
	parseJsonSafe: parseJsonSafe,
	pollTelemetry: pollTelemetry,
	execMgr: execMgr,
	runAction: runAction,
	execMgrJson: execMgrJson,
	execNpuStatus: execNpuStatus,
	execMiniOltStatus: execMiniOltStatus,
	execMiniOltCounters: execMiniOltCounters,
	runMiniOltAction: runMiniOltAction,
	downloadTmpFile: downloadTmpFile,
	notify: notify,
	flagOn: flagOn,
	fmtBytes: fmtBytes,
	fmtBps: fmtBps,
	fmtNum: fmtNum,
	fmtUptime: fmtUptime,
	modeLabel: modeLabel,
	oltVendorLabel: oltVendorLabel,
	humanState: humanState,
	authStatus: authStatus,
	isEpon: isEpon,
	linkUp: linkUp,
	rxScalePct: rxScalePct,
	evalDdm: evalDdm,
	fttrModeLabel: fttrModeLabel,
	fttrState: fttrState,
	badge: badge,
	svgIcon: svgIcon,
	pillCta: pillCta
});
