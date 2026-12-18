'use strict';
'require view';
'require dom';
'require rpc';
'require zte-pon.api as api';

var callOltOverview = rpc.declare({
	object: 'luci.zte-pon',
	method: 'olt_overview',
	expect: { '': {} }
});

var callOltApply = rpc.declare({
	object: 'luci.zte-pon',
	method: 'olt_apply',
	params: [ 'enabled', 'mode', 'policy_mode', 'auth_mode', 'auth_me', 'auth_profile',
		'loid', 'loid_password', 'clear_loid_password' ],
	expect: { '': {} }
});

var callOltDiscover = rpc.declare({
	object: 'luci.zte-pon',
	method: 'olt_discover',
	params: [ 'mode' ],
	expect: { '': {} }
});

var OLT_MODE_OPTIONS = [
	{ value: 'gpon', label: 'GPON 2.5G/1.25G' },
	{ value: 'gpon-sym', label: 'GPON-SYM 2.5G 对称（中兴 FTTR 从机）' },
	{ value: 'xgpon', label: 'XG-PON 10G/2.5G' },
	{ value: 'xgspon', label: 'XGS-PON 对称 10G' },
	{ value: 'epon-1g', label: '1G-EPON' },
	{ value: 'epon-10g', label: '10G-EPON' }
];

var OLT_MODE_LABELS = {
	'gpon': 'GPON 2.5G/1.25G',
	'gpon-sym': 'GPON-SYM 2.5G 对称（中兴 FTTR 从机）',
	'xgpon': 'XG-PON 10G/2.5G',
	'xgspon': 'XGS-PON 对称 10G',
	'epon-1g': '1G-EPON',
	'epon-10g': '10G-EPON'
};

var OLT_POLICIES = [
	{
		value: 'transparent',
		title: '透明桥接',
		desc: '下挂设备可互访'
	},
	{
		value: 'surveillance',
		title: '客户端隔离',
		desc: '仅通主路由，防横向互访'
	}
];

var AUTH_MODES = [
	[ 'legacy', '原有接入方式（不认证）' ],
	[ 'loid', '仅校验 LOID' ],
	[ 'loid_pw', '校验 LOID 和密码' ],
	[ 'accept_any', '允许所有光猫接入' ]
];
var AUTH_MES = [
	[ 'auto', '自动（优先电信，再试国际标准）' ],
	[ 'ctc_65530', '电信 CTC 65530' ],
	[ 'itu_256', '国际标准 ONU-G 256' ]
];
var AUTH_PROFILES = [
	[ 'ct_fttr', '电信 FTTR（subGateway，10 位全零密码）' ],
	[ 'custom', '自定义' ]
];

function authSelect(field, label, options, onChange) {
	return E('select', {
		'class': 'ont_olt_select', 'data-field': field, 'aria-label': label, 'change': onChange
	}, options.map(function(item) {
		return E('option', { 'value': item[0] }, item[1]);
	}));
}

function authRow(label, control, hint) {
	return E('div', { 'class': 'ont_olt_form_row' }, [
		E('div', { 'class': 'ont_olt_field_label' }, label),
		E('div', {}, hint ? [ control, hint ] : [ control ])
	]);
}

function authBadge(item) {
	switch (item && item.auth_state) {
	case 'legacy': return api.badge('muted', '未启用', false);
	case 'pending': return api.badge('warn', '认证中', false);
	case 'authenticated': return api.badge('ok', '认证通过', false);
	case 'rejected':
		var errors = { 2: 'LOID 不符', 3: '密码不符', 4: 'LOID 重复' };
		return api.badge('err', errors[Number(item.auth_status)] || '认证失败', false);
	default: return api.badge('muted', '未认证', false);
	}
}

function pad2(n) {
	return n < 10 ? ('0' + n) : String(n);
}

function setText(el, txt) {
	var s = (txt !== null && txt !== undefined && txt !== '') ? String(txt) : '-';
	if (el && el.textContent !== s)
		el.textContent = s;
}

function makeBadgeRef(tone, text, showDot) {
	var cls = 'zont-pill' + (tone && tone !== 'muted' ? (' is-' + tone) : '');
	var children = [];
	if (showDot !== false)
		children.push(E('span', { 'class': 'zont-dot' }));
	children.push(E('span', { 'class': 'zont-pill-txt' }, String(text || '-')));
	return E('span', { 'class': cls }, children);
}

function setBadge(el, tone, text) {
	if (!el)
		return;
	var cls = 'zont-pill' + (tone && tone !== 'muted' ? (' is-' + tone) : '');
	if (el.className !== cls)
		el.className = cls;
	var span = el.querySelector ? el.querySelector('.zont-pill-txt') : null;
	if (span)
		setText(span, text);
	else
		setText(el, text);
}

function fmtMetric(val, digits, unit, signed) {
	var num = (val === null || val === undefined || val === '') ? NaN : Number(val);
	if (!isFinite(num))
		return '-- ' + unit;
	var prefix = (signed && num > 0) ? '+' : '';
	return prefix + num.toFixed(digits) + ' ' + unit;
}

function fmtAlarmTime(tsSec) {
	var n = (tsSec === null || tsSec === undefined || tsSec === '') ? NaN : Number(tsSec);
	if (!isFinite(n) || n <= 0)
		return '-';
	if (n >= 1000000000) {
		var d = new Date(n * 1000);
		return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate()) + ' ' +
			pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds());
	}
	var sec = Math.floor(n);
	if (sec >= 3600)
		return Math.floor(sec / 3600) + '小时 ' + Math.floor((sec % 3600) / 60) + '分';
	if (sec >= 60)
		return Math.floor(sec / 60) + '分 ' + (sec % 60) + '秒';
	return sec + ' 秒';
}

function modeText(code) {
	return OLT_MODE_LABELS[code] || (code ? String(code) : 'GPON 2.5G/1.25G');
}

function policyShortText(code) {
	return code === 'surveillance' ? '客户端隔离' : '透明桥接';
}

function alarmLevelTone(level) {
	var s = String(level || '');
	if (s.indexOf('告警') >= 0 || s.indexOf('严重') >= 0 || s.indexOf('紧急') >= 0 || s.indexOf('异常') >= 0)
		return 'err';
	if (s.indexOf('预警') >= 0 || s.indexOf('警告') >= 0 || s.indexOf('偏弱') >= 0 || s.indexOf('注意') >= 0)
		return 'warn';
	if (s.indexOf('正常') >= 0 || s.indexOf('良好') >= 0)
		return 'ok';
	if (s.indexOf('提示') >= 0 || s.indexOf('信息') >= 0)
		return 'info';
	return 'muted';
}

function attenBadgeMeta(level, hwReady) {
	if (!hwReady)
		return null;
	var s = String(level || '');
	if (s.indexOf('正常') >= 0 || s.indexOf('良好') >= 0)
		return { tone: 'ok', text: '光衰正常' };
	if (s.indexOf('预警') >= 0 || s.indexOf('警告') >= 0 || s.indexOf('偏弱') >= 0)
		return { tone: 'warn', text: '光衰预警' };
	if (s.indexOf('告警') >= 0 || s.indexOf('严重') >= 0 || s.indexOf('紧急') >= 0 || s.indexOf('异常') >= 0)
		return { tone: 'err', text: '光衰告警' };
	return null;
}

function onuStateTone(stateText) {
	var s = String(stateText || '');
	if (s.indexOf('在线') >= 0 || s.indexOf('已下发') >= 0 || s.indexOf('就绪') >= 0 || s.indexOf('正常') >= 0)
		return 'ok';
	if (s.indexOf('断纤') >= 0 || s.indexOf('掉电') >= 0 || s.indexOf('离线') >= 0 || s.indexOf('异常') >= 0)
		return 'err';
	if (s.indexOf('测距') >= 0 || s.indexOf('发现') >= 0 || s.indexOf('注册') >= 0 || s.indexOf('激活') >= 0)
		return 'warn';
	return 'muted';
}

var VALID_SERVICE_STATES = {
	'running': true,
	'starting': true,
	'configured': true,
	'stopped': true,
	'failed': true,
	'unknown': true
};

function serviceStateMeta(state) {
	if (state === 'running')
		return { tone: 'ok', text: '运行中' };
	if (state === 'starting')
		return { tone: 'warn', text: '启动中' };
	if (state === 'configured')
		return { tone: 'warn', text: '已配置未启动' };
	if (state === 'failed')
		return { tone: 'err', text: '运行异常' };
	if (state === 'unknown')
		return { tone: 'warn', text: '状态未知' };
	return { tone: 'muted', text: '已停止' };
}

function laserStateMeta(state) {
	if (state === 'on')
		return { tone: 'ok', text: '激光开启' };
	if (state === 'off')
		return { tone: 'muted', text: '激光关闭' };
	return { tone: 'warn', text: '激光未知' };
}

function resolveLaserState(ok, source, status, diag) {
	if (!ok)
		return 'unknown';
	if (status && typeof status['激光状态'] === 'string') {
		if (status['激光状态'] === 'on')
			return 'on';
		if (status['激光状态'] === 'off')
			return 'off';
		return 'unknown';
	}
	if (status && status['激光状态已知'] === false)
		return 'unknown';
	if (diag && diag['激光已开启'] != null) {
		if (api.flagOn(diag['激光已开启']))
			return 'on';
		if (api.flagOn(diag['硬件就绪']))
			return 'off';
		return 'unknown';
	}
	if (status && status['下行激光已开启'] != null) {
		if (api.flagOn(status['下行激光已开启']))
			return 'on';
		if (diag && api.flagOn(diag['硬件就绪']))
			return 'off';
		return 'unknown';
	}
	if (source === 'unavailable')
		return 'unknown';
	return 'unknown';
}

function normalizeOverview(raw, lastConfig) {
	if (raw && typeof raw === 'object' && raw._normalized === true)
		return raw;
	var hasObj = !!(raw && typeof raw === 'object');
	var data = hasObj ? raw : {};
	var ok = hasObj && data.ok !== false;
	var cfg = (data.config && data.config.enabled != null) ? data.config : (lastConfig || {});
	var sysfs = (data.sysfs && typeof data.sysfs === 'object') ? data.sysfs : {};
	var snap = (data.snapshot && typeof data.snapshot === 'object') ? data.snapshot : null;

	var enabled = api.flagOn(cfg.enabled) ? 1 : 0;
	var mode = (typeof cfg.mode === 'string' && OLT_MODE_LABELS[cfg.mode]) ? cfg.mode : 'gpon';
	var policyMode = cfg.policy_mode === 'surveillance' ? 'surveillance' : 'transparent';

	var running = (data.running !== undefined && data.running !== null)
		? api.flagOn(data.running)
		: !!(snap && api.flagOn(snap.running));
	var activeSnap = running ? snap : null;
	var status = (activeSnap && activeSnap.status && typeof activeSnap.status === 'object')
		? activeSnap.status
		: ((data.status && typeof data.status === 'object') ? data.status : null);
	var diag = (activeSnap && activeSnap.diag && typeof activeSnap.diag === 'object')
		? activeSnap.diag
		: ((data.diag && typeof data.diag === 'object')
			? data.diag
			: ((status && status['光模块'] && typeof status['光模块'] === 'object') ? status['光模块'] : null));
	var onusObj = (activeSnap && activeSnap.onus && typeof activeSnap.onus === 'object')
		? activeSnap.onus
		: ((data.onus && typeof data.onus === 'object') ? data.onus : null);
	var alarmsObj = (activeSnap && activeSnap.alarms && typeof activeSnap.alarms === 'object')
		? activeSnap.alarms
		: ((data.alarms && typeof data.alarms === 'object') ? data.alarms : null);

	var onuList = (onusObj && Array.isArray(onusObj['从光猫列表'])) ? onusObj['从光猫列表'] : [];
	var alarmList = (alarmsObj && Array.isArray(alarmsObj['告警列表'])) ? alarmsObj['告警列表'] : [];

	var faultError = '';
	if (typeof data.fault_error === 'string' && data.fault_error)
		faultError = data.fault_error;
	else if (status && typeof status['故障原因'] === 'string' && status['故障原因'])
		faultError = status['故障原因'];

	var serviceState;
	if (!ok) {
		serviceState = 'unknown';
	} else if (typeof data.service_state === 'string' && VALID_SERVICE_STATES[data.service_state]) {
		serviceState = data.service_state;
	} else if ((status && (api.flagOn(status['故障状态']) || status['运行状态'] === 'failed')) || faultError) {
		serviceState = 'failed';
	} else if (data.init_available === false) {
		serviceState = 'unknown';
	} else if (running) {
		serviceState = (snap && api.flagOn(snap.running)) ? 'running' : 'starting';
	} else if (enabled === 1) {
		serviceState = 'configured';
	} else {
		serviceState = 'stopped';
	}

	var source = typeof data.source === 'string' ? data.source : 'unavailable';
	var laserState = resolveLaserState(ok, source, status, diag);

	var isolateDrops = null;
	if (status && status['已拦截横向帧数'] != null && isFinite(Number(status['已拦截横向帧数'])))
		isolateDrops = Number(status['已拦截横向帧数']);
	else if (sysfs.isolate_drops != null && isFinite(Number(sysfs.isolate_drops)))
		isolateDrops = Number(sysfs.isolate_drops);

	var kernelIsolate = null;
	if (sysfs.client_isolate === 0 || sysfs.client_isolate === 1 || sysfs.client_isolate === '0' || sysfs.client_isolate === '1')
		kernelIsolate = Number(sysfs.client_isolate) === 1;
	else if (status && typeof status['客户端横向隔离'] === 'boolean')
		kernelIsolate = status['客户端横向隔离'];

	return {
		_normalized: true,
		ok: ok,
		configLoaded: !!(data.config && data.config.enabled != null) || !!lastConfig,
		running: serviceState === 'running',
		canStop: enabled === 1 || serviceState === 'running' || serviceState === 'starting',
		serviceState: serviceState,
		laserState: laserState,
		initAvailable: data.init_available !== false,
		source: source,
		binaryAvailable: data.binary_available !== false,
		config: {
			enabled: enabled,
			mode: mode,
			policy_mode: policyMode,
			auth_mode: cfg.auth_mode || 'legacy',
			auth_me: cfg.auth_me || 'auto',
			auth_profile: cfg.auth_profile || 'ct_fttr',
			loid: typeof cfg.loid === 'string' ? cfg.loid : '',
			loid_password_set: cfg.loid_password_set === true
		},
		sysfs: {
			present: api.flagOn(sysfs.present),
			clientIsolate: kernelIsolate,
			isolateDrops: isolateDrops != null ? isolateDrops : 0,
			txDrops: isFinite(Number(sysfs.tx_drops)) ? Number(sysfs.tx_drops) : 0,
			rxDrops: isFinite(Number(sysfs.rx_drops)) ? Number(sysfs.rx_drops) : 0
		},
		status: status,
		diag: diag,
		onuList: onuList,
		alarmList: alarmList,
		updatedAt: snap && snap.updated_at != null ? snap.updated_at : null,
		faultError: faultError,
		hwError: typeof data.error === 'string' ? data.error : ''
	};
}

function renderOnusTable(list) {
	if (!Array.isArray(list) || !list.length)
		return E('div', { 'class': 'zont-empty' }, '暂无在线光猫');

	return E('div', { 'class': 'zont-table-wrap' }, [
		E('table', { 'class': 'zont-table' }, [
			E('thead', {}, [
				E('tr', {}, [
					E('th', {}, '编号'),
					E('th', {}, '序列号'),
					E('th', {}, '厂商'),
					E('th', {}, '状态'),
					E('th', {}, '认证'),
					E('th', {}, '认证协议'),
					E('th', {}, '上报的 LOID'),
					E('th', {}, '收光'),
					E('th', {}, '发光'),
					E('th', {}, '链路'),
					E('th', {}, '桥接口')
				])
			]),
			E('tbody', {}, list.map(function(item) {
				var idTxt = item && item['编号'] != null ? ('#' + item['编号']) : '-';
				var snTxt = (item && item['序列号']) ? String(item['序列号']) : '-';
				var vendorTxt = (item && item['厂商识别码']) ? String(item['厂商识别码']) : '-';
				var stateTxt = (item && item['状态']) ? String(item['状态']) : '未知';
				var authMe = item && item.auth_me === 'ctc_65530' ? 'CTC 65530'
					: (item && item.auth_me === 'itu_256' ? 'ONU-G 256' : '-');
				var loidCell = E('td', { 'class': 'zont-mono', 'style': 'white-space:pre;' });
				setText(loidCell, item && item.loid);
				var rxTxt = fmtMetric(item ? item['接收光功率dBm'] : null, 2, 'dBm', true);
				var txTxt = fmtMetric(item ? item['发射光功率dBm'] : null, 2, 'dBm', true);
				var healthTxt = (item && item['光链路健康']) ? String(item['光链路健康']) : '未知';
				var uniCnt = (item && item['已桥接网口数'] != null && isFinite(Number(item['已桥接网口数'])))
					? (String(item['已桥接网口数']) + ' 口') : '-';

				return E('tr', {}, [
					E('td', { 'class': 'zont-mono' }, idTxt),
					E('td', { 'class': 'zont-mono' }, snTxt),
					E('td', { 'class': 'zont-mono' }, vendorTxt),
					E('td', {}, api.badge(onuStateTone(stateTxt), stateTxt, false)),
					E('td', {}, authBadge(item)),
					E('td', {}, authMe),
					loidCell,
					E('td', { 'class': 'zont-mono' }, rxTxt),
					E('td', { 'class': 'zont-mono' }, txTxt),
					E('td', {}, api.badge(alarmLevelTone(healthTxt), healthTxt, false)),
					E('td', { 'class': 'zont-mono' }, uniCnt)
				]);
			}))
		])
	]);
}

function renderAlarmsTable(list) {
	if (!Array.isArray(list) || !list.length)
		return E('div', { 'class': 'zont-empty' }, '当前无异常告警');

	return E('div', { 'class': 'zont-table-wrap' }, [
		E('table', { 'class': 'zont-table' }, [
			E('thead', {}, [
				E('tr', {}, [
					E('th', {}, '时间'),
					E('th', {}, '光猫'),
					E('th', {}, '类型'),
					E('th', {}, '级别'),
					E('th', {}, '状态'),
					E('th', {}, '说明')
				])
			]),
			E('tbody', {}, list.map(function(item) {
				var timeTxt = fmtAlarmTime(item ? item['时间戳秒'] : null);
				var onuId = (item && item['从光猫编号'] != null) ? ('#' + item['从光猫编号']) : '';
				var sn = (item && item['序列号']) ? String(item['序列号']) : '';
				var targetTxt = (onuId && sn) ? (onuId + ' · ' + sn) : (onuId || sn || '-');
				var kindTxt = (item && item['类型']) ? String(item['类型']) : '链路告警';
				var levelTxt = (item && item['级别']) ? String(item['级别']) : '提示';
				var active = item ? api.flagOn(item['当前活跃']) : false;
				var descTxt = (item && item['描述']) ? String(item['描述']) : '-';

				return E('tr', {}, [
					E('td', { 'class': 'zont-mono' }, timeTxt),
					E('td', { 'class': 'zont-mono' }, targetTxt),
					E('td', {}, kindTxt),
					E('td', {}, api.badge(alarmLevelTone(levelTxt), levelTxt, false)),
					E('td', {}, api.badge(active ? 'err' : 'muted', active ? '活跃中' : '已恢复', false)),
					E('td', { 'style': 'white-space:normal; word-break:break-word;' }, descTxt)
				]);
			}))
		])
	]);
}

return view.extend({
	overview: null,
	loadError: null,
	busy: false,
	formState: null,
	refs: null,

	load: function() {
		var self = this;
		api.ensureCss();
		return callOltOverview().then(function(res) {
			self.loadError = null;
			return normalizeOverview(res);
		}).catch(function(err) {
			self.loadError = err && err.message ? err.message : String(err);
			return normalizeOverview(null);
		});
	},

	setBusy: function(flag) {
		this.busy = !!flag;
		var r = this.refs;
		if (!r)
			return;
		if (r.toggleBtn)
			r.toggleBtn.disabled = this.busy;
		if (r.applyBtn)
			r.applyBtn.disabled = this.busy;
		if (r.refreshBtn)
			r.refreshBtn.disabled = this.busy;
		if (r.discoverBtn)
			r.discoverBtn.disabled = this.busy || !(this.overview && this.overview.serviceState === 'running');
	},

	refreshOverview: function(syncForm, savedConfig) {
		var self = this;
		var lastConfig = savedConfig || (this.overview.configLoaded ? this.overview.config : null);
		this.setBusy(true);
		return callOltOverview().then(function(res) {
			self.loadError = null;
			self.overview = normalizeOverview(res, lastConfig);
			if (syncForm !== false) {
				self.formState = Object.assign({}, self.overview.config);
				self.syncAuthControls(true);
			}
			self.patchDom();
		}).catch(function(err) {
			self.loadError = err && err.message ? err.message : String(err);
			self.overview = normalizeOverview(null, lastConfig);
			self.patchDom();
			api.notify('error', '刷新状态失败：' + self.loadError);
		}).then(function() {
			self.setBusy(false);
		});
	},

	applySettings: function(enabledOverride) {
		var self = this;
		/* Ignore unsaved drafts on stop, including invalid credentials. */
		var stop = enabledOverride === 0;
		var cfg = stop ? this.overview.config : this.formState;
		var nextEnabled = (enabledOverride === 0 || enabledOverride === 1)
			? enabledOverride
			: this.overview.config.enabled;
		var nextMode = cfg.mode;
		var nextPolicy = cfg.policy_mode;
		var r = this.refs;
		var requireId = cfg.auth_profile === 'custom' && (cfg.auth_mode === 'loid' || cfg.auth_mode === 'loid_pw');
		var requirePassword = requireId && cfg.auth_mode === 'loid_pw';
		var loid = !stop && requireId ? r.loid.value : this.overview.config.loid;
		var password = !stop && requirePassword ? r.loidPassword.value : '';
		var clear = !stop && !requirePassword && r.clearPassword.checked ? 1 : 0;
		if (!stop && (!this.overview.configLoaded || cfg.auth_mode === 'invalid')) {
			api.notify('warning', '请刷新状态并确认下挂认证方式。');
			return Promise.resolve();
		}
		if (!stop && nextMode.indexOf('epon-') === 0 && cfg.auth_mode !== 'legacy') {
			api.notify('warning', 'EPON 不使用 OMCI，请选择原有接入方式。');
			return Promise.resolve();
		}
		if (!stop && requireId && (!loid || loid.length > 24 || /[^ -~]/.test(loid))) {
			api.notify('warning', 'LOID 请输入 1 至 24 个可打印的 ASCII 字符。');
			return Promise.resolve();
		}
		if (!stop && requirePassword && ((!password && !cfg.loid_password_set) || password.length > 12 || /[^ -~]/.test(password))) {
			api.notify('warning', '密码请输入 1 至 12 个可打印的 ASCII 字符。');
			return Promise.resolve();
		}
		this.setBusy(true);
		r.loidPassword.value = '';
		var request = stop ? callOltApply(0, nextMode, nextPolicy)
			: callOltApply(nextEnabled, nextMode, nextPolicy, cfg.auth_mode, cfg.auth_me,
				cfg.auth_profile, loid, password, clear);
		return request.then(function(res) {
			/* A failed start can still save the switch, even if the next status read fails. */
			var savedConfig = res && res.config_saved === true
				? Object.assign({}, cfg, { enabled: nextEnabled, loid: loid }) : null;
			/* Always verify runtime state via refreshOverview before announcing completion. */
			return self.refreshOverview(true, savedConfig).then(function() {
				if (!res || res.ok !== true) {
					api.notify('error', (res && res.error) ? String(res.error) : '保存配置失败');
					return;
				}
				var ov = self.overview || normalizeOverview(null);
				if (self.loadError) {
					api.notify('warning', '配置已提交，但刷新运行状态失败，请点击“刷新状态”确认。');
					return;
				}
				var st = ov.serviceState;
				if (nextEnabled === 0) {
					if (st === 'stopped') {
						api.notify('info', '下联光口已停止。');
					} else if (st === 'failed') {
						api.notify('error', '停用配置已保存，但服务停止异常：' + (ov.faultError || ov.hwError || '请检查系统日志'));
					} else {
						api.notify('warning', '停用配置已保存，但当前状态为“' + serviceStateMeta(st).text + '”，请稍后刷新确认。');
					}
					return;
				}
				if (st === 'running') {
					var msg = (enabledOverride === 1)
						? ('下联光口已开启（' + modeText(ov.config.mode) + ' · ' + policyShortText(ov.config.policy_mode) + '）。')
						: ('配置已保存并应用（' + modeText(ov.config.mode) + ' · ' + policyShortText(ov.config.policy_mode) + '）。');
					api.notify('info', msg);
				} else if (st === 'starting') {
					api.notify('warning', '配置已保存，下联光口正在启动中，请稍后点击“刷新状态”确认是否就绪。');
				} else if (st === 'configured') {
					api.notify('warning', '配置已保存（已配置未启动），下联光口尚未激活。');
				} else if (st === 'failed') {
					api.notify('error', '配置已保存，但下联光口启动异常：' + (ov.faultError || ov.hwError || '请检查硬件连接与系统日志'));
				} else {
					api.notify('warning', '配置已保存，当前服务状态为“' + serviceStateMeta(st).text + '”，尚未确认激活。');
				}
			});
		}).catch(function() {
			api.notify('error', '提交下联光口配置失败，请刷新状态后重试。');
			self.setBusy(false);
		});
	},

	runDiscover: function() {
		var self = this;
		if (!this.overview || this.overview.serviceState !== 'running') {
			api.notify('warning', '请先开启并等待下联光口进入运行态后再扫描。');
			return Promise.resolve();
		}
		var mode = (this.formState && this.formState.mode) ? this.formState.mode : this.overview.config.mode;
		this.setBusy(true);
		return callOltDiscover(mode).then(function(res) {
			if (!res || res.ok !== true)
				throw new Error((res && res.error) ? String(res.error) : '扫描失败');
			var detail = (res.result && typeof res.result === 'object') ? res.result : {};
			var found = detail['新发现从光猫数'] != null ? Number(detail['新发现从光猫数']) : null;
			var online = detail['当前在线从光猫数'] != null ? Number(detail['当前在线从光猫数']) : null;
			var note = '扫描完成';
			if (found !== null && isFinite(found))
				note += '，新发现 ' + found + ' 台';
			if (online !== null && isFinite(online))
				note += '，在线 ' + online + ' 台';
			api.notify('info', note + '。');
			return self.refreshOverview(false);
		}).catch(function(err) {
			api.notify('error', '扫描失败：' + ((err && err.message) ? err.message : String(err)));
			self.setBusy(false);
		});
	},

	syncPolicyCards: function() {
		var r = this.refs;
		if (!r || !r.policyCards)
			return;
		var activePolicy = (this.formState && this.formState.policy_mode) ? this.formState.policy_mode : 'transparent';
		for (var i = 0; i < r.policyCards.length; i++) {
			var card = r.policyCards[i];
			var isAct = card.policyValue === activePolicy;
			card.el.className = 'zont-mode-card ont_olt_policy_card' + (isAct ? ' is-active' : '');
			card.el.setAttribute('aria-checked', isAct ? 'true' : 'false');
		}
	},

	syncAuthControls: function(reset) {
		var r = this.refs;
		var cfg = this.formState;
		if (reset) {
			r.authMode.value = cfg.auth_mode;
			r.authMe.value = cfg.auth_me;
			r.authProfile.value = cfg.auth_profile;
			r.loid.value = cfg.loid;
			r.loidPassword.value = '';
			r.loidPassword.placeholder = cfg.loid_password_set ? '••••••••（留空保留）' : '最多 12 个字符';
			r.clearPassword.checked = false;
		}
		var check = cfg.auth_mode === 'loid' || cfg.auth_mode === 'loid_pw';
		var custom = check && cfg.auth_profile === 'custom';
		var usePassword = custom && cfg.auth_mode === 'loid_pw';
		r.authMeRow.style.display = cfg.auth_mode === 'legacy' ? 'none' : '';
		r.authProfileRow.style.display = check ? '' : 'none';
		r.loidRow.style.display = custom ? '' : 'none';
		r.passwordRow.style.display = usePassword ? '' : 'none';
		r.clearPasswordRow.style.display = cfg.loid_password_set && !usePassword ? '' : 'none';
		if (!usePassword)
			r.loidPassword.value = '';
		else
			r.clearPassword.checked = false;
		r.authHint.style.display = cfg.auth_mode === 'accept_any' ? '' : 'none';
	},

	patchDom: function() {
		var r = this.refs;
		if (!r)
			return;

		var ov = this.overview || normalizeOverview(null);
		var diag = ov.diag;
		var st = ov.status;
		var svcState = ov.serviceState;
		var running = svcState === 'running';
		var svcMeta = serviceStateMeta(svcState);
		var laserMeta = laserStateMeta(ov.laserState);

		if (r.errBanner) {
			if (this.loadError) {
				r.errBanner.style.display = '';
				setText(r.errBanner, '状态读取失败：' + this.loadError);
			} else if (svcState === 'failed' && ov.faultError) {
				r.errBanner.style.display = '';
				setText(r.errBanner, '下联光口运行异常：' + ov.faultError);
			} else {
				r.errBanner.style.display = 'none';
			}
		}

		/* Header pills (max 2) */
		setBadge(r.hdrRunBadge, svcMeta.tone, svcMeta.text);
		setBadge(r.hdrLaserBadge, laserMeta.tone, laserMeta.text);

		/* Card 1: Control & Mode */
		if (r.statusBar)
			r.statusBar.className = 'ont_olt_status_bar' + (running ? ' is-running' : '');

		if (svcState === 'running') {
			setText(r.statusText, '运行中 · ' + modeText(ov.config.mode) + ' · ' + policyShortText(ov.config.policy_mode));
		} else if (svcState === 'starting') {
			setText(r.statusText, '启动中 · ' + modeText(ov.config.mode) + ' · ' + policyShortText(ov.config.policy_mode));
		} else if (svcState === 'configured') {
			setText(r.statusText, '已配置未启动 · ' + modeText(ov.config.mode) + ' · ' + policyShortText(ov.config.policy_mode));
		} else if (svcState === 'failed') {
			setText(r.statusText, '运行异常' + (ov.faultError ? (' · ' + ov.faultError) : ''));
		} else if (svcState === 'unknown') {
			setText(r.statusText, '状态未知');
		} else {
			setText(r.statusText, '已停止');
		}

		if (ov.canStop) {
			setText(r.toggleBtn, '停止并禁用下联光口');
			r.toggleBtn.className = 'cbi-button cbi-button-negative';
			r.toggleBtn.setAttribute('data-action', 'stop');
		} else {
			setText(r.toggleBtn, '开启');
			r.toggleBtn.className = 'cbi-button cbi-button-action';
			r.toggleBtn.setAttribute('data-action', 'start');
		}
		setText(r.applyBtn, ov.config.enabled && !running && svcState !== 'starting' ? '保存并重试' : '保存并应用');

		if (r.modeSelect && this.formState)
			r.modeSelect.value = this.formState.mode;
		this.syncPolicyCards();

		if (r.discoverBtn)
			r.discoverBtn.disabled = this.busy || !running;

		/* Card 2: Optical Module Status */
		var hwReady = !!(diag && api.flagOn(diag['硬件就绪']));
		var powerResetAlarm = !!(diag && api.flagOn(diag['掉电复位告警']));
		var attenMeta = attenBadgeMeta(diag ? diag['光衰告警级别'] : '', hwReady);
		var moduleModel = (diag && diag['光模块型号']) ? String(diag['光模块型号']) : 'UX3326S';

		if (r.optModelTag) {
			r.optModelTag.style.display = hwReady ? '' : 'none';
			setText(r.optModelTag, moduleModel);
		}
		if (r.optAlarmBadge) {
			if (attenMeta) {
				r.optAlarmBadge.style.display = '';
				setBadge(r.optAlarmBadge, attenMeta.tone, attenMeta.text);
			} else {
				r.optAlarmBadge.style.display = 'none';
			}
		}
		if (r.optResetBadge)
			r.optResetBadge.style.display = powerResetAlarm ? '' : 'none';

		if (r.optNotice) {
			if (!diag || !hwReady) {
				r.optNotice.style.display = '';
				r.optNotice.className = 'ont_olt_notice' + (ov.hwError ? ' is-warn' : '');
				setText(r.optNotice, ov.hwError
					? ('未检测到下联光口硬件（' + ov.hwError + '）')
					: '未检测到下联光口硬件或当前未启用');
			} else if (powerResetAlarm) {
				r.optNotice.style.display = '';
				r.optNotice.className = 'ont_olt_notice is-err';
				setText(r.optNotice, '光模块发生掉电复位，请检查供电并重新应用配置');
			} else {
				r.optNotice.style.display = 'none';
			}
		}

		setText(r.kpiTxVal, fmtMetric(diag ? diag['发射光功率dBm'] : null, 2, 'dBm', true));
		setText(r.kpiBiasVal, fmtMetric(diag ? diag['偏置电流mA'] : null, 1, 'mA', false));
		setText(r.kpiVccVal, fmtMetric(diag ? diag['供电电压V'] : null, 2, 'V', false));
		setText(r.kpiTempVal, fmtMetric(diag ? diag['模块温度C'] : null, 1, '°C', false));

		/* Card 3: Online ONUs */
		var onlineCount = (st && st['在线从光猫数'] != null && isFinite(Number(st['在线从光猫数'])))
			? Number(st['在线从光猫数']) : ov.onuList.length;
		var totalCount = (st && st['已登记从光猫总数'] != null && isFinite(Number(st['已登记从光猫总数'])))
			? Number(st['已登记从光猫总数']) : ov.onuList.length;
		setBadge(r.onuCountBadge, onlineCount > 0 ? 'ok' : 'muted',
			onlineCount > 0 ? ('在线 ' + onlineCount + ' / ' + totalCount) : '0 台在线');
		if (r.onuTableWrap)
			dom.content(r.onuTableWrap, renderOnusTable(ov.onuList));

		/* Card 4: Link Alarms */
		var activeAlarms = 0;
		for (var a = 0; a < ov.alarmList.length; a++) {
			if (ov.alarmList[a] && api.flagOn(ov.alarmList[a]['当前活跃']))
				activeAlarms++;
		}
		if (!ov.alarmList.length && st && st['当前活跃告警数'] != null && isFinite(Number(st['当前活跃告警数'])))
			activeAlarms = Number(st['当前活跃告警数']);

		var dropCount = ov.sysfs.isolateDrops;
		setBadge(r.alarmCountBadge, activeAlarms > 0 ? 'err' : 'ok',
			activeAlarms > 0 ? (activeAlarms + ' 条告警') : '正常');
		if (r.isolateDropsBadge) {
			var showDrops = ov.sysfs.clientIsolate === true || dropCount > 0;
			r.isolateDropsBadge.style.display = showDrops ? '' : 'none';
			setBadge(r.isolateDropsBadge, showDrops ? 'info' : 'muted', '拦截横向帧 ' + api.fmtNum(dropCount));
		}

		if (r.alarmTableWrap)
			dom.content(r.alarmTableWrap, renderAlarmsTable(ov.alarmList));
	},

	render: function(initialData) {
		var self = this;
		this.overview = normalizeOverview(initialData);
		this.formState = Object.assign({}, this.overview.config);

		var r = { policyCards: [] };
		this.refs = r;

		r.hdrRunBadge = makeBadgeRef('warn', '状态未知');
		r.hdrLaserBadge = makeBadgeRef('warn', '激光未知');
		r.errBanner = E('div', { 'class': 'alert-message error', 'style': 'display:none;' }, '');

		var headerEl = E('div', { 'class': 'zont-header' }, [
			E('div', { 'class': 'zont-header-left' }, [
				E('div', { 'class': 'zont-header-icon' }, [ api.svgIcon('layers', 20) ]),
				E('div', {}, [
					E('h2', { 'class': 'zont-header-title' }, '下联光口'),
					E('div', { 'class': 'zont-header-sub' }, '连接旧光猫或监控光终端')
				])
			]),
			E('div', { 'class': 'zont-header-right' }, [
				r.hdrRunBadge,
				r.hdrLaserBadge
			])
		]);

		/* Card 1: 开关与模式 */
		r.statusText = E('span', {}, '已停止');
		r.toggleBtn = E('button', {
			'type': 'button',
			'class': 'cbi-button cbi-button-action',
			'data-action': 'start',
			'click': function() {
				return self.applySettings(self.overview.canStop ? 0 : 1);
			}
		}, '开启');

		r.statusBar = E('div', { 'class': 'ont_olt_status_bar' }, [
			E('div', { 'class': 'ont_olt_status_text' }, [
				E('span', { 'class': 'zont-dot' }),
				r.statusText
			]),
			r.toggleBtn
		]);

		r.modeSelect = E('select', {
			'class': 'ont_olt_select',
			'data-field': 'mode',
			'aria-label': '下联 PON 制式',
			'change': function(ev) {
				self.formState.mode = ev.currentTarget.value || 'gpon';
			}
		}, OLT_MODE_OPTIONS.map(function(opt) {
			return E('option', { 'value': opt.value }, opt.label);
		}));

		function onAuthChange(ev) {
			self.formState[ev.currentTarget.getAttribute('data-field')] = ev.currentTarget.value;
			self.syncAuthControls(false);
		}
		r.authMode = authSelect('auth_mode', '下挂认证', AUTH_MODES, onAuthChange);
		r.authMe = authSelect('auth_me', '认证协议', AUTH_MES, onAuthChange);
		r.authProfile = authSelect('auth_profile', '认证资料', AUTH_PROFILES, onAuthChange);
		r.loid = E('input', {
			'type': 'text', 'class': 'ont_olt_select', 'data-field': 'loid', 'aria-label': '逻辑标识',
			'maxlength': 24, 'autocomplete': 'off', 'placeholder': '最多 24 个字符', 'spellcheck': 'false'
		});
		r.loidPassword = E('input', {
			'type': 'password', 'class': 'ont_olt_select', 'data-field': 'loid_password', 'aria-label': '认证密码',
			'maxlength': 12, 'autocomplete': 'new-password'
		});
		r.clearPassword = E('input', { 'type': 'checkbox', 'data-field': 'clear_loid_password' });
		r.clearPasswordRow = authRow('已保存的密码', E('label', {}, [ r.clearPassword, ' 清除自定义密码' ]));
		r.authHint = E('div', { 'class': 'ont_olt_field_hint' }, '尝试读取 LOID，但不核对。自动模式下也允许不支持 LOID 的光猫接入。');
		r.authMeRow = authRow('认证协议', r.authMe);
		r.authProfileRow = authRow('认证资料', r.authProfile);
		r.loidRow = authRow('逻辑标识（LOID）', r.loid);
		r.passwordRow = authRow('认证密码', r.loidPassword);
		this.syncAuthControls(true);

		var policyCardEls = OLT_POLICIES.map(function(item) {
			var cardEl = E('button', {
				'type': 'button',
				'role': 'radio',
				'aria-checked': 'false',
				'class': 'zont-mode-card ont_olt_policy_card',
				'data-policy': item.value,
				'click': function() {
					self.formState.policy_mode = item.value;
					self.syncPolicyCards();
				}
			}, [
				E('div', { 'class': 'zont-mode-title' }, [
					E('span', { 'class': 'ont_olt_policy_head' }, [
						E('span', { 'class': 'ont_olt_radio' }),
						E('span', {}, item.title)
					])
				]),
				E('div', { 'class': 'zont-mode-desc' }, item.desc)
			]);
			r.policyCards.push({ policyValue: item.value, el: cardEl });
			return cardEl;
		});

		r.applyBtn = E('button', {
			'type': 'button',
			'class': 'cbi-button cbi-button-apply',
			'data-action': 'apply',
			'click': function() {
				return self.applySettings(null);
			}
		}, '保存并应用');

		r.refreshBtn = E('button', {
			'type': 'button',
			'class': 'cbi-button cbi-button-neutral',
			'data-action': 'refresh',
			'click': function() {
				self.refreshOverview(true);
			}
		}, '刷新状态');

		r.discoverBtn = E('button', {
			'type': 'button',
			'class': 'cbi-button cbi-button-neutral',
			'data-action': 'discover',
			'click': function() {
				self.runDiscover();
			}
		}, '扫描光猫');

		var controlCard = E('div', { 'class': 'zont-card ont_olt_card_control' }, [
			E('div', { 'class': 'zont-card-head' }, [
				E('div', { 'class': 'zont-card-head-left' }, [
					E('h3', { 'class': 'zont-card-title' }, [
						api.svgIcon('sliders', 18),
						E('span', {}, '开关与模式')
					])
				])
			]),
			r.statusBar,
			E('div', { 'class': 'ont_olt_form_row' }, [
				E('div', { 'class': 'ont_olt_field_label' }, '下联 PON 制式'),
				E('div', {}, [ r.modeSelect ])
			]),
			authRow('下挂认证', r.authMode, r.authHint),
			r.authMeRow, r.authProfileRow, r.loidRow, r.passwordRow, r.clearPasswordRow,
			E('div', { 'class': 'ont_olt_section_label' }, '组网模式'),
			E('div', { 'class': 'ont_olt_policy_grid', 'role': 'radiogroup', 'aria-label': '组网模式' }, policyCardEls),
			E('div', { 'class': 'ont_olt_actions' }, [
				r.applyBtn,
				r.refreshBtn,
				r.discoverBtn
			])
		]);

		/* Card 2: 光模块状态 */
		r.optModelTag = E('span', { 'class': 'ont_olt_model_tag', 'style': 'display:none;' }, 'UX3326S');
		r.optAlarmBadge = makeBadgeRef('ok', '光衰正常');
		r.optAlarmBadge.style.display = 'none';
		r.optResetBadge = makeBadgeRef('err', '掉电告警');
		r.optResetBadge.style.display = 'none';
		r.optNotice = E('div', { 'class': 'ont_olt_notice', 'style': 'display:none;' }, '');

		r.kpiTxVal = E('div', { 'class': 'zont-kpi-val' }, '-- dBm');
		r.kpiBiasVal = E('div', { 'class': 'zont-kpi-val' }, '-- mA');
		r.kpiVccVal = E('div', { 'class': 'zont-kpi-val' }, '-- V');
		r.kpiTempVal = E('div', { 'class': 'zont-kpi-val' }, '-- °C');

		var opticCard = E('div', { 'class': 'zont-card ont_olt_card_optic' }, [
			E('div', { 'class': 'zont-card-head' }, [
				E('div', { 'class': 'zont-card-head-left' }, [
					E('h3', { 'class': 'zont-card-title' }, [
						api.svgIcon('laser', 18),
						E('span', {}, '光模块状态')
					])
				]),
				E('div', { 'class': 'zont-card-head-right' }, [
					r.optModelTag,
					r.optAlarmBadge,
					r.optResetBadge
				])
			]),
			r.optNotice,
			E('div', { 'class': 'zont-kpi-grid' }, [
				E('div', { 'class': 'zont-kpi' }, [
					E('div', { 'class': 'zont-kpi-label' }, '发射光功率'),
					r.kpiTxVal
				]),
				E('div', { 'class': 'zont-kpi' }, [
					E('div', { 'class': 'zont-kpi-label' }, '偏置电流'),
					r.kpiBiasVal
				]),
				E('div', { 'class': 'zont-kpi' }, [
					E('div', { 'class': 'zont-kpi-label' }, '模块电压'),
					r.kpiVccVal
				]),
				E('div', { 'class': 'zont-kpi' }, [
					E('div', { 'class': 'zont-kpi-label' }, '模块温度'),
					r.kpiTempVal
				])
			])
		]);

		/* Card 3: 下挂光猫 */
		r.onuCountBadge = makeBadgeRef('muted', '0 台在线');
		r.onuTableWrap = E('div', {});

		var onusCard = E('div', { 'class': 'zont-card ont_olt_card_onus' }, [
			E('div', { 'class': 'zont-card-head' }, [
				E('div', { 'class': 'zont-card-head-left' }, [
					E('h3', { 'class': 'zont-card-title' }, [
						api.svgIcon('network', 18),
						E('span', {}, '下挂光猫')
					])
				]),
				E('div', { 'class': 'zont-card-head-right' }, [ r.onuCountBadge ])
			]),
			r.onuTableWrap
		]);

		/* Card 4: 链路告警 */
		r.alarmCountBadge = makeBadgeRef('ok', '正常');
		r.isolateDropsBadge = makeBadgeRef('muted', '拦截横向帧 0', false);
		r.isolateDropsBadge.style.display = 'none';
		r.alarmTableWrap = E('div', {});

		var alarmsCard = E('div', { 'class': 'zont-card ont_olt_card_alarms' }, [
			E('div', { 'class': 'zont-card-head' }, [
				E('div', { 'class': 'zont-card-head-left' }, [
					E('h3', { 'class': 'zont-card-title' }, [
						api.svgIcon('shield', 18),
						E('span', {}, '链路告警')
					])
				]),
				E('div', { 'class': 'zont-card-head-right' }, [
					r.alarmCountBadge,
					r.isolateDropsBadge
				])
			]),
			r.alarmTableWrap
		]);

		this.patchDom();

		return E('div', { 'class': 'zont-page ont_olt_page' }, [
			headerEl,
			r.errBanner,
			controlCard,
			opticCard,
			onusCard,
			alarmsCard
		]);
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
