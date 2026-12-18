'use strict';
'require view';
'require uci';
'require form';

var CSS_SHARED_ID = 'zont-stylesheet-v52';
var CSS_SHARED_HREF = L.resource('zte-pon/zte-pon.css') + '?v=52';
var CSS_ROAM_ID = 'zont-roam-stylesheet-v50';
var CSS_ROAM_HREF = L.resource('zte-roam/zte-roam.css') + '?v=51';

function ensureCss() {
	if (typeof document === 'undefined' || !document.getElementById || !document.head)
		return;
	[
		[CSS_SHARED_ID, CSS_SHARED_HREF],
		[CSS_ROAM_ID, CSS_ROAM_HREF]
	].forEach(function(pair) {
		if (document.getElementById(pair[0]))
			return;
		var link = document.createElement('link');
		link.id = pair[0];
		link.rel = 'stylesheet';
		link.href = pair[1];
		document.head.appendChild(link);
	});
}

function makeIcon(name, size) {
	if (typeof document === 'undefined' || typeof document.createElementNS !== 'function')
		return '';
	var ns = 'http://www.w3.org/2000/svg';
	var px = size || 20;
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
	if (name === 'mesh') {
		shapes = [
			['circle', { cx: 12, cy: 12, r: 2.4 }],
			['path', { d: 'M7.5 7.5a6.4 6.4 0 0 0 0 9m9-9a6.4 6.4 0 0 1 0 9' }],
			['path', { d: 'M4.8 4.8a10.2 10.2 0 0 0 0 14.4M19.2 4.8a10.2 10.2 0 0 1 0 14.4' }]
		];
	} else if (name === 'sliders') {
		shapes = [
			['line', { x1: 4, y1: 6, x2: 20, y2: 6 }],
			['line', { x1: 4, y1: 12, x2: 20, y2: 12 }],
			['line', { x1: 4, y1: 18, x2: 20, y2: 18 }],
			['circle', { cx: 9, cy: 6, r: 2 }],
			['circle', { cx: 15, cy: 12, r: 2 }],
			['circle', { cx: 10, cy: 18, r: 2 }]
		];
	}
	shapes.forEach(function(item) {
		var el = document.createElementNS(ns, item[0]);
		Object.keys(item[1]).forEach(function(k) { el.setAttribute(k, String(item[1][k])); });
		svg.appendChild(el);
	});
	return svg;
}

/* Must match S/package/zte/usteer/files/usteer.init load_zte_roam_overlay() */
var PRESETS = {
	balanced: {
		key: 'balanced',
		title: '均衡模式',
		recommended: true,
		desc: '平衡 5G 优先接入与连接稳定，仅在持续临界弱信号时自动升级 3 秒强切，适合大多数家庭环境。',
		roam_rssi_5g: -70,
		roam_rssi_2g: -60,
		band_steer_5g_bonus: 20,
		band_steer_2g_margin: 10,
		roam_rssi_delta: 10,
		roam_load_limit: 80,
		bounce_limit: 3,
		bounce_dwell_ms: 1200000,
		auto_disassoc_imminent: true
	},
	aggressive: {
		key: 'aggressive',
		title: '积极切频',
		recommended: false,
		desc: '更早触发 5G 升频与跨节点漫游，缩短防乒乓冷却时长，适合多节点高密度全光覆盖。',
		roam_rssi_5g: -65,
		roam_rssi_2g: -58,
		band_steer_5g_bonus: 20,
		band_steer_2g_margin: 8,
		roam_rssi_delta: 8,
		roam_load_limit: 75,
		bounce_limit: 3,
		bounce_dwell_ms: 900000,
		auto_disassoc_imminent: true
	},
	conservative: {
		key: 'conservative',
		title: '温和优先',
		recommended: false,
		desc: '放宽触发门限并默认关闭自动强切，仅发送温和 802.11v 切换建议，适合老旧或敏感终端。',
		roam_rssi_5g: -75,
		roam_rssi_2g: -55,
		band_steer_5g_bonus: 15,
		band_steer_2g_margin: 12,
		roam_rssi_delta: 12,
		roam_load_limit: 85,
		bounce_limit: 3,
		bounce_dwell_ms: 1200000,
		auto_disassoc_imminent: false
	}
};

var PRESET_PLACEHOLDER_FIELDS = [
	['roam_rssi_5g', 'dBm'],
	['roam_rssi_2g', 'dBm'],
	['band_steer_5g_bonus', 'dB'],
	['band_steer_2g_margin', 'dB'],
	['roam_rssi_delta', 'dB'],
	['roam_load_limit', '%'],
	['bounce_limit', '次'],
	['bounce_dwell_ms', 'ms']
];

function intRange(min, max, label) {
	return function(section_id, value) {
		if (!value && value !== 0)
			return true;
		if (!/^-?\d+$/.test(String(value).trim()))
			return label + ' 必须为整数';
		var n = parseInt(value, 10);
		if (n < min || n > max)
			return label + ' 范围应为 ' + min + ' ~ ' + max;
		return true;
	};
}

function buildPresetSummary(p) {
	var items = [
		'5G ' + p.roam_rssi_5g + ' dBm',
		'2.4G ' + p.roam_rssi_2g + ' dBm',
		'增益 +' + p.roam_rssi_delta + ' dB',
		'负载 ≤' + p.roam_load_limit + '%',
		'自动强切' + (p.auto_disassoc_imminent ? '开' : '关')
	];
	return E('div', { 'class': 'zont-roam-preset-meta' }, items.map(function(txt) {
		return E('span', { 'class': 'zont-roam-preset-kv' }, txt);
	}));
}

return view.extend({
	refs: null,
	formMap: null,
	activeProfile: 'balanced',

	load: function() {
		ensureCss();
		return uci.load('zte_roam').catch(function() { return null; });
	},

	/* Strictly sync profile highlight & placeholder hints — NEVER write shadow defaults to rmempty=true fields! */
	applyPresetPreview: function(profileKey, syncFormSelect) {
		var p = PRESETS[profileKey] || PRESETS.balanced;
		this.activeProfile = p.key;

		if (this.refs && this.refs.presetCards) {
			Object.keys(this.refs.presetCards).forEach(function(k) {
				var el = this.refs.presetCards[k];
				if (el) {
					el.className = 'zont-preset-card' + (k === p.key ? ' is-active' : '');
					if (typeof el.setAttribute === 'function')
						el.setAttribute('aria-pressed', k === p.key ? 'true' : 'false');
				}
			}, this);
		}

		if (syncFormSelect && this.formMap) {
			var opt = this.formMap.lookupOption('profile', 'global');
			var widget = opt && opt[0] && opt[0].getUIElement ? opt[0].getUIElement('global') : null;
			if (widget && typeof widget.setValue === 'function' && widget.getValue() !== p.key) {
				widget.setValue(p.key);
				if (typeof widget.triggerValidation === 'function')
					widget.triggerValidation();
			}
		}

		if (this.formMap) {
			PRESET_PLACEHOLDER_FIELDS.forEach(function(pair) {
				var name = pair[0], unit = pair[1];
				var opt = this.formMap.lookupOption(name, 'global');
				if (!opt || !opt[0]) return;
				var hint = '跟随预设 (' + p.title + ' ' + p[name] + ' ' + unit + ')';
				opt[0].placeholder = hint;
				var widget = opt[0].getUIElement ? opt[0].getUIElement('global') : null;
				var input = widget && widget.node
					? (String(widget.node.tagName || '').toUpperCase() === 'INPUT'
						? widget.node
						: (widget.node.querySelector ? widget.node.querySelector('input') : null))
					: null;
				if (input) input.placeholder = hint;
			}, this);
		}
	},

	render: function() {
		var self = this;
		var curProfile = uci.get('zte_roam', 'global', 'profile') || 'balanced';
		if (!PRESETS[curProfile]) curProfile = 'balanced';
		this.activeProfile = curProfile;

		var r = { presetCards: {} };
		this.refs = r;

		var headerEl = E('div', { 'class': 'zont-header', role: 'banner' }, [
			E('div', { 'class': 'zont-header-left' }, [
				E('div', { 'class': 'zont-header-icon' }, [ makeIcon('mesh', 20) ]),
				E('div', {}, [
					E('h2', { 'class': 'zont-header-title' }, '全光无缝漫游')
				])
			])
		]);

		var presetGridEl = E('div', { 'class': 'zont-preset-grid' }, ['balanced', 'aggressive', 'conservative'].map(function(key) {
			var p = PRESETS[key];
			var card = E('div', {
				'class': 'zont-preset-card' + (self.activeProfile === key ? ' is-active' : ''),
				'role': 'button',
				'tabindex': '0',
				'aria-pressed': self.activeProfile === key ? 'true' : 'false',
				'click': function() {
					self.applyPresetPreview(key, true);
				},
				'keydown': function(ev) {
					if (ev.key === 'Enter' || ev.key === ' ') {
						ev.preventDefault();
						self.applyPresetPreview(key, true);
					}
				}
			}, [
				E('div', { 'class': 'zont-roam-preset-top' }, [
					E('div', { 'class': 'zont-roam-preset-name' }, [
						E('span', {}, p.title),
						p.recommended ? E('span', { 'class': 'zont-roam-preset-rec' }, '推荐') : ''
					]),
					E('span', { 'class': 'zont-roam-preset-radio', 'aria-hidden': 'true' })
				]),
				E('div', { 'class': 'zont-mode-desc' }, p.desc),
				buildPresetSummary(p)
			]);
			r.presetCards[key] = card;
			return card;
		}));

		var presetsCard = E('section', { 'class': 'zont-card zont-roam-presets-card' }, [
			E('div', { 'class': 'zont-card-head zont-roam-card-head' }, [
				E('div', { 'class': 'zont-card-head-left' }, [
					E('h3', { 'class': 'zont-card-title' }, [
						makeIcon('sliders', 18),
						E('span', {}, '漫游策略预设')
					])
				])
			]),
			presetGridEl,
			E('div', { 'class': 'zont-roam-safety-note' },
				'默认关闭 802.11r 以兼容 Wi-Fi 7 MLO 终端。')
		]);

		/* 3-Tab Pure Configuration UCI Form (strictly /etc/config/zte_roam, zero shadowing of rmempty=true fields) */
		var m = new form.Map('zte_roam', '全光无缝漫游', '');
		this.formMap = m;

		var s = m.section(form.NamedSection, 'global', 'roam');
		s.anonymous = true;
		s.addremove = false;

		s.tab('basic', '基础开关与策略预设');
		s.tab('thresholds', '高级门限微调');
		s.tab('compat', '防乒乓与终端兼容');

		var pCur = PRESETS[this.activeProfile] || PRESETS.balanced;
		var o;

		/* Tab 1: 基础开关与策略预设 */
		o = s.taboption('basic', form.Flag, 'enabled', '启用全光无缝漫游',
			'开启 802.11k/v 频段引导与跨节点漫游');
		o.rmempty = false;

		o = s.taboption('basic', form.ListValue, 'profile', '漫游策略预设',
			'留空高级门限时自动跟随所选预设');
		o.value('balanced', '均衡模式（推荐）');
		o.value('aggressive', '积极切频');
		o.value('conservative', '温和优先');
		o.default = 'balanced';
		o.onchange = function(ev, section_id, value) {
			self.applyPresetPreview(value, false);
		};

		o = s.taboption('basic', form.Flag, 'fdb_evict_enabled', '跨节点转发表清理',
			'终端漫游后清理本地旧转发表项');
		o.default = '1';
		o.rmempty = false;

		o = s.taboption('basic', form.ListValue, 'auto_disassoc_imminent', '弱信号自动升级 BTM 强切',
			'持续弱信号且无响应时触发 3 秒强切');
		o.value('', '跟随预设（均衡/积极开 · 温和关）');
		o.value('1', '强制开启');
		o.value('0', '强制关闭');
		o.rmempty = true;

		o = s.taboption('basic', form.Flag, 'local_mode', '仅本机频段引导',
			'单机模式开启，多节点组网保持关闭');
		o.default = '0';
		o.rmempty = false;

		/* Tab 2: 高级门限微调（全部 rmempty=true，避免覆盖预设） */
		o = s.taboption('thresholds', form.Value, 'roam_rssi_5g', '5G 漫游触发阈值 (dBm)',
			'留空则跟随上方策略预设（均衡 -70 / 积极 -65 / 温和 -75）。');
		o.placeholder = '跟随预设 (' + pCur.title + ' ' + pCur.roam_rssi_5g + ' dBm)';
		o.rmempty = true;
		o.validate = intRange(-95, -50, '5G 漫游触发阈值');

		o = s.taboption('thresholds', form.Value, 'roam_rssi_2g', '2.4G 升频门限 (dBm)',
			'2.4G 信号高于该值且存在可用 5G 节点时评估升频至 5G；留空则跟随预设（均衡 -60 / 积极 -58 / 温和 -55）。');
		o.placeholder = '跟随预设 (' + pCur.title + ' ' + pCur.roam_rssi_2g + ' dBm)';
		o.rmempty = true;
		o.validate = intRange(-90, -40, '2.4G 升频门限');

		o = s.taboption('thresholds', form.Value, 'band_steer_5g_bonus', '5G 频段优先偏置 (dB)',
			'评估候选 5G 节点时给予的信号加权；留空则跟随预设（均衡 +20 / 积极 +20 / 温和 +15）。');
		o.placeholder = '跟随预设 (' + pCur.title + ' ' + pCur.band_steer_5g_bonus + ' dB)';
		o.rmempty = true;
		o.validate = intRange(0, 35, '5G 优先偏置');

		o = s.taboption('thresholds', form.Value, 'band_steer_2g_margin', '5G→2.4G 降频保护差值 (dB)',
			'5G 弱信号时，2.4G 必须领先至少该差值才降频；留空则跟随预设（均衡 +10 / 积极 +8 / 温和 +12）。');
		o.placeholder = '跟随预设 (' + pCur.title + ' ' + pCur.band_steer_2g_margin + ' dB)';
		o.rmempty = true;
		o.validate = intRange(0, 25, '5G→2.4G 保护差值');

		o = s.taboption('thresholds', form.Value, 'roam_rssi_delta', '跨节点切换增益门限 (dB)',
			'同频跨节点漫游要求目标节点信号领先当前节点至少该值；留空则跟随预设（均衡 10 / 积极 8 / 温和 12）。');
		o.placeholder = '跟随预设 (' + pCur.title + ' ' + pCur.roam_rssi_delta + ' dB)';
		o.rmempty = true;
		o.validate = intRange(0, 30, '跨节点增益门限');

		o = s.taboption('thresholds', form.Value, 'roam_load_limit', '目标信道负载上限 (%)',
			'超过该信道占用率的目标节点不作为漫游候选；留空则跟随预设（均衡 80 / 积极 75 / 温和 85）。');
		o.placeholder = '跟随预设 (' + pCur.title + ' ' + pCur.roam_load_limit + ' %)';
		o.rmempty = true;
		o.validate = intRange(20, 100, '目标负载上限');

		/* Tab 3: 防乒乓与终端兼容 */
		o = s.taboption('compat', form.Value, 'bounce_limit', '防乒乓触发次数',
			'在防乒乓窗口（默认 60 秒）内切换达到该次数后进入冷却期；留空则跟随预设（默认 3 次）。');
		o.placeholder = '跟随预设 (' + pCur.title + ' ' + pCur.bounce_limit + ' 次)';
		o.rmempty = true;
		o.validate = intRange(1, 8, '防乒乓次数');

		o = s.taboption('compat', form.Value, 'bounce_dwell_ms', '防乒乓冷却时长 (ms)',
			'触发防乒乓保护后的静默时长；留空则跟随预设（均衡/温和 1200000 ms，积极 900000 ms）。');
		o.placeholder = '跟随预设 (' + pCur.title + ' ' + pCur.bounce_dwell_ms + ' ms)';
		o.rmempty = true;
		o.validate = intRange(30000, 7200000, '防乒乓冷却时长');

		o = s.taboption('compat', form.Flag, 'mld_sta_roam', '允许 Wi-Fi 7 MLO 终端跨节点漫游',
			'默认关闭以保持多链路稳定；同机内永不对 MLO 终端做 2.4G/5G 频段拆分，802.11r 默认关闭。');
		o.default = '0';
		o.rmempty = false;

		o = s.taboption('compat', form.Flag, 'legacy_sta_roam', '无 11v 旧终端强制漫游（谨慎开启）',
			'默认关闭；仅在明确需要强制拉走不支持 802.11v 的粘滞旧终端时开启。');
		o.default = '0';
		o.rmempty = false;

		return m.render().then(function(mapEl) {
			return E('div', { 'class': 'zont-page zont-roam-page' }, [
				headerEl,
				presetsCard,
				mapEl
			]);
		});
	}
});
