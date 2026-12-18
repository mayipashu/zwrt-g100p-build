'use strict';
'require view';
'require dom';
'require poll';
'require zte-pon.api as api';

var SVG_NS = 'http://www.w3.org/2000/svg';

function clamp(n, lo, hi) {
	var v = Number(n);
	if (!isFinite(v)) return lo;
	return v < lo ? lo : (v > hi ? hi : v);
}

function fmtPortRate(p) {
	if (!p || p.up == null) return '未上报';
	if (!api.flagOn(p.up))
		return '未接入';
	var spd = Number(p.speed);
	if (spd >= 10000)
		return (spd / 1000).toFixed(0) + ' Gbps';
	if (spd >= 2500)
		return (spd / 1000).toFixed(1) + ' Gbps';
	if (spd > 0)
		return spd + ' Mbps';
	return '已连接';
}

function setText(el, txt) {
	var s = (txt !== null && txt !== undefined && txt !== '') ? String(txt) : '-';
	if (el && el.textContent !== s)
		el.textContent = s;
}

function setBadge(el, tone, text) {
	if (!el) return;
	var cls = 'zont-pill' + (tone && tone !== 'muted' ? (' is-' + tone) : '');
	if (el.className !== cls)
		el.className = cls;
	var span = el.querySelector('.zont-pill-txt');
	if (span)
		setText(span, text);
}

function makeBadgeRef(tone, text, showDot) {
	var cls = 'zont-pill' + (tone && tone !== 'muted' ? (' is-' + tone) : '');
	var children = [];
	if (showDot !== false)
		children.push(E('span', { 'class': 'zont-dot' }));
	children.push(E('span', { 'class': 'zont-pill-txt' }, String(text || '-')));
	return E('span', { 'class': cls }, children);
}

function makeMeterRefs(label) {
	var valEl = E('span', { 'class': 'zont-meter-val' }, '-');
	var fillEl = E('div', { 'class': 'zont-meter-fill', 'style': 'width:0%;' });
	var leftEl = E('span', {}, '');
	var rightEl = E('span', {}, '');
	var root = E('div', { 'class': 'zont-meter-row' }, [
		E('div', { 'class': 'zont-meter-head' }, [
			E('span', { 'class': 'zont-meter-label' }, label),
			valEl
		]),
		E('div', { 'class': 'zont-meter-track' }, [ fillEl ]),
		E('div', { 'class': 'zont-meter-hint' }, [ leftEl, rightEl ])
	]);
	return { root: root, val: valEl, fill: fillEl, left: leftEl, right: rightEl };
}

function patchMeter(ref, valText, pct, tone, leftHint, rightHint) {
	if (!ref) return;
	setText(ref.val, valText);
	var w = clamp(Math.round(pct || 0), 0, 100) + '%';
	if (ref.fill.style.width !== w)
		ref.fill.style.width = w;
	var cls = 'zont-meter-fill' + (tone ? (' is-' + tone) : '');
	if (ref.fill.className !== cls)
		ref.fill.className = cls;
	setText(ref.left, leftHint || '');
	setText(ref.right, rightHint || '');
}

function vlanActionLabel(act) {
	var map = { pass: '透传 (Pass)', translate: '转换 (Translate)', push_ani: '加标签 (Push)' };
	return map[act] || String(act || '-');
}

function renderFlowsTable(dp) {
	var list = (dp && Array.isArray(dp.candidates)) ? dp.candidates : [];
	if (!list.length)
		return E('div', { 'class': 'zont-empty' }, '当前尚未下发 OMCI 业务流 / GEM 映射（等待 OLT 下发或处于 EPON 模式）。');
	return E('div', { 'class': 'zont-table-wrap' }, [
		E('table', { 'class': 'zont-table' }, [
			E('thead', {}, [
				E('tr', {}, [
					E('th', {}, 'Alloc-ID'),
					E('th', {}, 'GEM-ID'),
					E('th', {}, 'UNI VLAN'),
					E('th', {}, 'ANI VLAN'),
					E('th', {}, 'VLAN 动作'),
					E('th', {}, 'P-bit 掩码'),
					E('th', {}, '通道类型'),
					E('th', {}, 'AES 加密')
				])
			]),
			E('tbody', {}, list.map(function(f) {
				return E('tr', {}, [
					E('td', { 'class': 'zont-mono' }, String(f.alloc_id != null ? f.alloc_id : '-')),
					E('td', { 'class': 'zont-mono' }, String(f.gem_id != null ? f.gem_id : '-')),
					E('td', { 'class': 'zont-mono' }, String(f.uni_vid != null ? f.uni_vid : '-')),
					E('td', { 'class': 'zont-mono' }, String(f.ani_vid != null ? f.ani_vid : '-')),
					E('td', {}, vlanActionLabel(f.vlan_act_str)),
					E('td', { 'class': 'zont-mono' }, f.pbit_mask != null ? ('0x' + Number(f.pbit_mask).toString(16)) : '-'),
					E('td', {}, api.badge(api.flagOn(f.multicast) ? 'info' : 'muted', api.flagOn(f.multicast) ? '组播' : '单播', false)),
					E('td', {}, api.badge(api.flagOn(f.aes_enable) ? 'ok' : 'muted', api.flagOn(f.aes_enable) ? '加密' : '明文', false))
				]);
			}))
		])
	]);
}

function renderVlansTable(netdevs) {
	var vlans = (netdevs && Array.isArray(netdevs.vlans)) ? netdevs.vlans : [];
	if (!vlans.length)
		return E('div', { 'class': 'zont-empty' }, '暂无光口 VLAN 子接口（当前直接使用基础接口 ' + ((netdevs && netdevs.pon && netdevs.pon.name) || 'pon') + '）。');
	return E('div', { 'class': 'zont-table-wrap' }, [
		E('table', { 'class': 'zont-table' }, [
			E('thead', {}, [
				E('tr', {}, [
					E('th', {}, 'VLAN 子接口'),
					E('th', {}, '载波与状态'),
					E('th', {}, '接收包数 (RX)'),
					E('th', {}, '接收流量'),
					E('th', {}, '发送包数 (TX)'),
					E('th', {}, '发送流量')
				])
			]),
			E('tbody', {}, vlans.map(function(v) {
				var up = api.flagOn(v.carrier);
				return E('tr', {}, [
					E('td', { 'class': 'zont-mono' }, v.name || '-'),
					E('td', {}, api.badge(up ? 'ok' : 'muted', (up ? 'UP' : 'DOWN') + (v.operstate ? (' · ' + v.operstate) : ''))),
					E('td', { 'class': 'zont-mono' }, api.fmtNum(v.rx_packets)),
					E('td', { 'class': 'zont-mono' }, api.fmtBytes(v.rx_bytes)),
					E('td', { 'class': 'zont-mono' }, api.fmtNum(v.tx_packets)),
					E('td', { 'class': 'zont-mono' }, api.fmtBytes(v.tx_bytes))
				]);
			}))
		])
	]);
}

function renderL2brTable(l2br) {
	var slots = (l2br && Array.isArray(l2br.slots)) ? l2br.slots : [];
	if (!slots.length)
		return E('div', { 'class': 'zont-empty' }, '当前未启用硬件桥接。设备自行拨号时无需启用。');
	return E('div', { 'class': 'zont-table-wrap' }, [
		E('table', { 'class': 'zont-table' }, [
			E('thead', {}, [
				E('tr', {}, [
					E('th', {}, '网桥'),
					E('th', {}, 'PON 接口'),
					E('th', {}, '绑定 LAN 口'),
					E('th', {}, 'UNI / Wire VLAN'),
					E('th', {}, 'GEM / 队列'),
					E('th', {}, '硬件 FDB'),
					E('th', {}, '收 / 发包')
				])
			]),
			E('tbody', {}, slots.map(function(s) {
				return E('tr', {}, [
					E('td', { 'class': 'zont-mono' }, s.bridge || '-'),
					E('td', { 'class': 'zont-mono' }, s.pon_ifname || '-'),
					E('td', { 'class': 'zont-mono' }, s.lan_ports || '-'),
					E('td', { 'class': 'zont-mono' }, (s.uni_vid != null ? s.uni_vid : '-') + ' / ' + (s.wire_vid != null ? s.wire_vid : '-')),
					E('td', { 'class': 'zont-mono' }, (s.gem_id != null ? s.gem_id : '-') + ' / Q' + (s.usch_qid != null ? s.usch_qid : '-')),
					E('td', { 'class': 'zont-mono' }, api.fmtNum(s.fdb_hw_active) + ' / ' + api.fmtNum(s.fdb_learned)),
					E('td', { 'class': 'zont-mono' }, api.fmtNum(s.rx_pkts) + ' / ' + api.fmtNum(s.tx_pkts))
				]);
			}))
		])
	]);
}

return view.extend({
	state: null,
	refs: null,
	selectedPort: 'pon',
	drawerTab: 'summary',
	hoverIdx: null,
	inFlight: false,
	visHandler: null,
	minioltInfo: null,
	nextRuntimeRead: 0,
	lastTableSig: '',

	// Read optional Mini-OLT CLI metadata (15s-throttled) only while overview is visible.
	refreshRuntime: function(snapshot, force) {
		var self = this;
		if (!snapshot || !snapshot.fttr || !api.flagOn(snapshot.fttr.present)) {
			this.minioltInfo = null;
			return Promise.resolve();
		}
		if (typeof api.execMiniOltStatus !== 'function') {
			this.minioltInfo = null;
			return Promise.resolve();
		}
		if (!force && Date.now() < this.nextRuntimeRead) return Promise.resolve();
		this.nextRuntimeRead = Date.now() + 15000;
		return api.execMiniOltStatus().then(function(info) {
			self.minioltInfo = info || null;
		}).catch(function() {
			self.minioltInfo = null;
		});
	},

	load: function() {
		api.ensureCss();
		return api.pollTelemetry(null, true).catch(function() { return {}; });
	},

	pollOnce: function(forceFull) {
		var self = this;
		if (this.inFlight)
			return Promise.resolve();
		if (!forceFull && typeof document !== 'undefined' && document.hidden) {
			if (this.refs && this.refs.engineTag)
				setText(this.refs.engineTag, '已暂停');
			return Promise.resolve();
		}
		this.inFlight = true;
		return api.pollTelemetry(this.state, !!forceFull).then(function(next) {
			self.state = next || {};
			return self.refreshRuntime(self.state, forceFull);
		}).then(function() {
			self.patchDom();
		}).catch(function(err) {
			self.state = {};
			self.minioltInfo = null;
			self.nextRuntimeRead = 0;
			self.patchDom();
			if (self.refs && self.refs.errBanner) {
				self.refs.errBanner.style.display = '';
				setText(self.refs.errBanner, '遥测更新异常：' + (err && err.message ? err.message : String(err)));
			}
		}).then(function() {
			self.inFlight = false;
		});
	},

	getPortSlots: function() {
		var st = this.state || {};
		var drv = st.driver || {};
		var fttr = st.fttr || {};
		var npu = st.npu || {};
		var bridge = npu.offload || {};
		var rawPorts = Array.isArray(npu.ports) ? npu.ports : [];
		var byName = {};
		rawPorts.forEach(function(p) {
			if (p && p.name)
				byName[p.name] = p;
		});

		var ponName = (st.pond && st.pond.pon_netdev) || (st.netdevs && st.netdevs.pon && st.netdevs.pon.name) || 'pon';
		var ponP = byName[ponName] || {};
		var ponUp = api.linkUp(drv, st.pond);
		var fttrPresent = api.flagOn(fttr.present);
		var fttrState = api.fttrState(fttr);
		var bosa = fttr.bosa || {};

		var slots = [
			{
				key: 'pon',
				tag: 'OPT-WAN',
				name: drv.mode ? api.modeLabel(drv.mode).split(' ')[0] : 'PON',
				role: '上联主光口',
				isOpt: true,
				is2g5: false,
				up: ponUp,
				standby: false,
				rateText: ponUp ? '已注册' : api.humanState(drv, st.pond).title,
				rx_bps: ponP.rx_bps,
				tx_bps: ponP.tx_bps,
				rx_bytes: ponP.rx_bytes,
				tx_bytes: ponP.tx_bytes,
				detail: '上联主光口 (' + (ponName) + ') · 状态 ' + (drv.onu_state || '-') + ' · I2C BOSA ' + ((st.optical && st.optical.chip) || '-')
			},
			{
				key: 'fttr',
				tag: 'OPT-LAN',
				name: 'FTTR',
				role: '下行从光口 (Mini-OLT)',
				isOpt: true,
				is2g5: false,
				up: fttrState.tone === 'ok',
				standby: !!fttrState.standby,
				rateText: fttrState.title,
				detail: fttrPresent
					? ('FTTR' + (api.flagOn(bosa.present) && bosa.chip ? ' · ' + bosa.chip : '') +
						' · ' + fttrState.title + ' · ' +
						(fttrState.online == null ? '在线数量未采集' : '在线 ' + fttrState.online + ' 台'))
					: '未收到 FTTR 模块状态'
			}
		];

		['lan1', 'lan2', 'lan3', 'lan4', 'lan5'].forEach(function(lname, idx) {
			var lp = byName[lname] || { name: lname };
			var is25 = (idx === 0);
			var path = 'ZX279133 内置千兆交换';
			if (is25) {
				path = 'ZX279201';
				if (bridge.zx279201_2500basex_link != null)
					path += api.flagOn(bridge.zx279201_2500basex_link) ? ' · 2500BASE-X 已连接' : ' · 2500BASE-X 未连接';
				// Netdev carrier and speed may describe the internal fixed link.
				if ('zx279201_phy_link' in bridge) {
					lp = Object.assign({}, lp, {
						up: bridge.zx279201_phy_link,
						speed: bridge.zx279201_speed_mbps,
						duplex: bridge.zx279201_duplex
					});
				}
			}
			slots.push({
				key: lname,
				tag: is25 ? '2.5GbE' : '1GbE',
				name: lname.toUpperCase(),
				role: is25 ? '2.5G 高速电口 (ZX279201)' : ('千兆交换电口 LAN' + (idx + 1)),
				isOpt: false,
				is2g5: is25,
				up: api.flagOn(lp.up),
				standby: false,
				rateText: fmtPortRate(lp),
				rx_bps: lp.rx_bps,
				tx_bps: lp.tx_bps,
				rx_bytes: lp.rx_bytes,
				tx_bytes: lp.tx_bytes,
				detail: lname.toUpperCase() + ' (' + path + ') · ' +
					(api.flagOn(lp.up) ? (fmtPortRate(lp) + ' ' + (lp.duplex || '')) : fmtPortRate(lp))
			});
		});

		return slots;
	},

	patchSparkline: function(hist) {
		var r = this.refs;
		if (!r || !r.sparkLine) return;
		var pts = Array.isArray(hist) ? hist.filter(function(v) { return isFinite(Number(v)); }) : [];
		if (!pts.length) {
			r.sparkDot.style.display = 'none';
			r.sparkLine.setAttribute('points', '');
			r.sparkArea.setAttribute('d', '');
			setText(r.sparkMeta, '等待光功率采样...');
			return;
		}

		var w = 360, h = 54, padY = 5;
		var minV = Math.min.apply(null, pts);
		var maxV = Math.max.apply(null, pts);
		var span = maxV - minV;
		var lo = span < 0.8 ? (minV - 0.4) : (minV - span * 0.15);
		var hi = span < 0.8 ? (maxV + 0.4) : (maxV + span * 0.15);
		if (hi <= lo) hi = lo + 1;

		var coords = pts.map(function(v, i) {
			var x = pts.length === 1 ? (w / 2) : ((i / (pts.length - 1)) * w);
			var y = padY + (1 - ((v - lo) / (hi - lo))) * (h - padY * 2);
			return [ Number(x.toFixed(1)), Number(clamp(y, 2, h - 2).toFixed(1)) ];
		});

		var poly = coords.map(function(c) { return c[0] + ',' + c[1]; }).join(' ');
		var area = 'M ' + coords[0][0] + ' ' + h + ' L ' +
			coords.map(function(c) { return c[0] + ' ' + c[1]; }).join(' L ') +
			' L ' + coords[coords.length - 1][0] + ' ' + h + ' Z';

		r.sparkLine.setAttribute('points', poly);
		r.sparkArea.setAttribute('d', area);

		if (this.hoverIdx !== null && this.hoverIdx >= 0 && this.hoverIdx < pts.length) {
			var hiIdx = this.hoverIdx;
			var hc = coords[hiIdx];
			r.sparkDot.style.display = '';
			r.sparkDot.setAttribute('cx', String(hc[0]));
			r.sparkDot.setAttribute('cy', String(hc[1]));
			setText(r.sparkMeta, '采样 ' + (hiIdx + 1) + ' / ' + pts.length + '：' + Number(pts[hiIdx]).toFixed(1) + ' dBm');
		} else {
			r.sparkDot.style.display = 'none';
			setText(r.sparkMeta, '最近 ' + pts.length + ' 次采样 · 波动 ' + minV.toFixed(2) + ' ~ ' + maxV.toFixed(2) + ' dBm');
		}
	},

	patchMiniOltBoard: function() {
		var r = this.refs;
		if (!r || !r.miniOltCard) return;
		var st = this.state || {};
		var fttr = st.fttr || {};
		if (!api.flagOn(fttr.present)) {
			r.miniOltCard.style.display = 'none';
			return;
		}
		r.miniOltCard.style.display = '';

		var zx = fttr.zx279201 || {};
		var bosa = fttr.bosa || {};
		var fs = api.fttrState(fttr);
		var cli = this.minioltInfo || null;

		/* Laser interlock badge strictly from SHM st.fttr.zx279201.tx_disable */
		if (zx.tx_disable === true || zx.tx_disable === 1) {
			setBadge(r.moLaserBadge, 'info', '1490nm 激光锁定关闭 (tx_disable=1)');
		} else if (zx.tx_disable === false || zx.tx_disable === 0) {
			setBadge(r.moLaserBadge, 'ok', '1490nm 激光发射中 (tx_disable=0)');
		} else {
			setBadge(r.moLaserBadge, 'muted', '1490nm 激光状态未上报');
		}

		var phase = String(fttr.miniolt_phase || '');
		var phaseTone = phase === 'active' ? 'ok' : (phase === 'calibrated' ? 'info' : 'muted');
		var phaseLabel = phase === 'active' ? 'Mini-OLT 运行中' : (phase === 'calibrated' ? '已校准待机' : '仅遥测待机');
		setBadge(r.moPhaseBadge, phaseTone, phaseLabel);

		/* 5 KPI tiles */
		var onuText = fs.online == null ? '未采集' : (fs.online + (fttr.onu_total != null ? (' / ' + fttr.onu_total) : ' 台'));
		setText(r.moOnuVal, onuText);
		r.moOnuVal.className = 'zont-kpi-val ' + (fs.online > 0 ? 'zont-ok' : 'zont-muted');
		setText(r.moOnuSub, fs.title + ' · ' + api.fttrModeLabel(fttr.mode));

		var ddmOk = api.flagOn(bosa.valid_ddm);
		var dTx = api.evalDdm('tx', ddmOk ? bosa.tx_power_dbm : null);
		var dRx = api.evalDdm('rx', ddmOk ? bosa.rx_power_dbm : null);
		var dTemp = api.evalDdm('temp', ddmOk ? bosa.temp_c : null);
		var dVcc = api.evalDdm('vcc', ddmOk ? bosa.vcc_v : null);
		var dBias = api.evalDdm('bias', ddmOk ? bosa.tx_bias_ma : null);

		setText(r.moTxVal, dTx.valueText);
		r.moTxVal.className = 'zont-kpi-val ' + (ddmOk ? ('zont-' + dTx.tone) : 'zont-muted');
		setText(r.moTxSub, ddmOk ? dTx.assessment : '需完成校准后读数');

		setText(r.moRxVal, dRx.valueText);
		r.moRxVal.className = 'zont-kpi-val ' + (ddmOk ? ('zont-' + dRx.tone) : 'zont-muted');
		setText(r.moRxSub, zx.pon_abs === true ? '下联无光插纤 (ABS=1)' : (zx.pon_abs === false ? '下联插纤在位' : '突发接收光功率'));

		var calOn = api.flagOn(bosa.calibrated);
		setText(r.moCalVal, calOn ? '已校准' : '未校准');
		r.moCalVal.className = 'zont-kpi-val is-md ' + (calOn ? 'zont-ok' : 'zont-warn');
		setText(r.moCalSub, (bosa.chip || 'UX3326S') + ' · ' + (bosa.calib_partition || 'mtd3'));

		var gemsStr = (cli && cli.fttr0 && typeof cli.fttr0.gems === 'string') ? cli.fttr0.gems.trim() : '';
		var gemList = gemsStr ? gemsStr.split(/\s+/).filter(Boolean) : [];
		if (cli) {
			setText(r.moOemVal, cli.oem_imported ? ('已就绪 · ' + gemList.length + ' GEM') : '未导入 OEM 库');
			r.moOemVal.className = 'zont-kpi-val is-md ' + (cli.oem_imported ? 'zont-ok' : 'zont-warn');
			var ftRx = cli.fttr0 && cli.fttr0.rx_packets != null ? api.fmtNum(cli.fttr0.rx_packets) : '0';
			var ftTx = cli.fttr0 && cli.fttr0.tx_packets != null ? api.fmtNum(cli.fttr0.tx_packets) : '0';
			setText(r.moOemSub, 'fttr0 ↓ ' + ftRx + ' / ↑ ' + ftTx + ' 包');
		} else {
			setText(r.moOemVal, 'SHM 遥测模式');
			r.moOemVal.className = 'zont-kpi-val is-md zont-muted';
			setText(r.moOemSub, '芯片 ' + (zx.chip_id || '-'));
		}

		/* Hardware interlock chips */
		setBadge(r.moChipSerdes, zx.serdes_enabled === true ? 'ok' : (zx.serdes_enabled === false ? 'muted' : 'muted'),
			'SerDes ' + (zx.serdes_enabled === true ? '启用' : (zx.serdes_enabled === false ? '关闭' : '未知')));
		setBadge(r.moChipPll, zx.pll_locked === true ? 'ok' : (zx.pll_locked === false ? 'warn' : 'muted'),
			'PLL ' + (zx.pll_locked === true ? '已锁' : (zx.pll_locked === false ? '未锁' : '未知')));
		setBadge(r.moChipCdr, zx.cdr_locked === true ? 'ok' : (zx.cdr_locked === false ? 'warn' : 'muted'),
			'CDR ' + (zx.cdr_locked === true ? '已锁' : (zx.cdr_locked === false ? '未锁' : '未知')));
		setBadge(r.moChipUrxr, zx.urxr_init_done === true ? 'ok' : 'muted',
			'URXR ' + (zx.urxr_init_done === true ? '就绪' : (zx.urxr_init_done === false ? '未就绪' : '未知')));
		setBadge(r.moChipUdbr, zx.udbr_init_done === true ? 'ok' : 'muted',
			'UDBR ' + (zx.udbr_init_done === true ? '就绪' : (zx.udbr_init_done === false ? '未就绪' : '未知')));
		setBadge(r.moChipAbs, zx.pon_abs === false ? 'ok' : (zx.pon_abs === true ? 'warn' : 'muted'),
			zx.pon_abs === false ? '尾纤在位' : (zx.pon_abs === true ? '无光/未插纤' : 'ABS 未知'));

		patchMeter(r.mFttrTemp, dTemp.valueText + ' · ' + dVcc.valueText, dTemp.pct,
			dTemp.tone === 'muted' ? 'blue' : dTemp.tone,
			'下联 UX3326S 温度与供电 (I2C-' + (bosa.i2c_bus != null ? bosa.i2c_bus : '1') + ' ' + (bosa.i2c_addr || '0x60') + ')',
			'偏置电流 ' + dBias.valueText);

		setText(r.moFootLeft, 'ZX279201 芯片：' + (zx.chip_id || '-') + ' · 硬件控制使能 ' + (zx.fttr_ctrl_en === true ? 'ON' : (zx.fttr_ctrl_en === false ? 'OFF' : '-')) +
			(gemList.length ? (' · 活跃 GEM: ' + gemList.join(', ')) : ''));
	},

	patchDrawerTables: function() {
		var r = this.refs;
		if (!r || !r.panelFlows || typeof dom === 'undefined' || !dom.content) return;
		var st = this.state || {};
		var dp = st.datapath || {};
		var netdevs = st.netdevs || {};
		var l2br = st.l2br || {};
		var sig = JSON.stringify({ f: dp.candidates || [], v: netdevs.vlans || [], l: l2br.slots || [] });
		if (sig === this.lastTableSig) return;
		this.lastTableSig = sig;
		dom.content(r.panelFlows, renderFlowsTable(dp));
		dom.content(r.panelVlans, renderVlansTable(netdevs));
		dom.content(r.panelL2br, renderL2brTable(l2br));
	},

	patchDom: function() {
		var r = this.refs;
		if (!r) return;

		var st = this.state || {};
		var drv = st.driver || {};
		var pond = st.pond || {};
		var opt = st.optical || {};
		var fac = st.factory || {};
		var npu = st.npu || {};
		var off = npu.offload || {};
		var sys = npu.system || {};
		var dp = st.datapath || {};
		var l2br = st.l2br || {};
		var netdevs = st.netdevs || {};

		if (r.errBanner && st.driver)
			r.errBanner.style.display = 'none';

		var hs = api.humanState(drv, pond);
		setText(r.kicker, (fac.model ? String(fac.model).toUpperCase() : 'ZTE ZXEN G100S-17N3') + ' · ONT CONTROL CENTER');
		setBadge(r.hdrStateBadge, hs.tone, hs.title);

		var engLabel = st.engine === 'shm-seqlock-v4'
			? ('实时' + (st.sample_interval_ms ? ' · ' + (st.sample_interval_ms / 1000) + 's' : ''))
			: (st.engine ? '兼容模式' : '等待数据');
		setText(r.engineTag, engLabel);

		/* 1. Patch 7-Port Chassis Matrix in-place */
		var slots = this.getPortSlots();
		var selectedObj = slots[0];
		var zx = (st.fttr && st.fttr.zx279201) || {};
		var bosa = (st.fttr && st.fttr.bosa) || {};
		for (var i = 0; i < slots.length; i++) {
			var sl = slots[i];
			var pr = r.ports[i];
			if (!pr) continue;
			if (sl.key === this.selectedPort)
				selectedObj = sl;

			var pCls = 'zont-port' +
				(sl.is2g5 ? ' is-2g5' : '') +
				(sl.up ? ' is-up' : '') +
				(sl.standby ? ' is-standby' : '') +
				(sl.key === this.selectedPort ? ' is-selected' : '');
			if (pr.root.className !== pCls)
				pr.root.className = pCls;
			setText(pr.name, sl.name);
			setText(pr.rate, sl.rateText);
			if (sl.key === 'fttr') {
				setText(pr.rxBps, zx.pll_locked == null ? 'PLL 未上报' : (api.flagOn(zx.pll_locked) ? 'PLL 已锁定' : 'PLL 未锁定'));
				setText(pr.txBps, zx.cdr_locked == null ? 'CDR 未上报' : (api.flagOn(zx.cdr_locked) ? 'CDR 已锁定' : 'CDR 未锁定'));
			} else {
				setText(pr.rxBps, '↓ ' + (sl.rx_bps != null ? api.fmtBps(sl.rx_bps) : api.fmtBytes(sl.rx_bytes)));
				setText(pr.txBps, '↑ ' + (sl.tx_bps != null ? api.fmtBps(sl.tx_bps) : api.fmtBytes(sl.tx_bytes)));
			}
		}

		setText(r.inspTitle, selectedObj.detail);
		setText(r.inspStats, selectedObj.key === 'fttr'
			? ((api.flagOn(bosa.present) && bosa.calib_partition ? '校准分区 ' + bosa.calib_partition + ' · ' : '') +
				(zx.urxr_init_done == null || zx.udbr_init_done == null ? 'GPON 初始化状态未上报'
				: ('GPON 接收初始化' + (api.flagOn(zx.urxr_init_done) ? '完成' : '未完成') +
				   ' · UDBR 初始化' + (api.flagOn(zx.udbr_init_done) ? '完成' : '未完成'))))
			: ('实时吞吐 ↓ ' + api.fmtBps(selectedObj.rx_bps) + ' / ↑ ' + api.fmtBps(selectedObj.tx_bps) +
			   ' · 累计 ↓ ' + api.fmtBytes(selectedObj.rx_bytes) + ' / ↑ ' + api.fmtBytes(selectedObj.tx_bytes)));

		var brReady = api.flagOn(off.zx279201_ready);
		var br10g = api.flagOn(off.zx279201_10g_link);
		setBadge(r.bridgeBadge, (brReady && br10g) ? 'ok' : (brReady ? 'warn' : 'muted'),
			brReady ? ('ZX279201 已就绪 · 10G 主干' + (off.zx279201_10g_link == null ? '未上报' : br10g ? '已锁定' : '未锁定'))
				: off.zx279201_ready == null ? 'ZX279201 状态未上报' : 'ZX279201 待检测');

		/* 2. Patch Optical Horizon Card */
		var rxEval = api.evalDdm('rx', opt.rx_power_dbm);
		var txEval = api.evalDdm('tx', opt.tx_power_dbm);
		var biasEval = api.evalDdm('bias', opt.tx_bias_ma);
		var tempEval = api.evalDdm('temp', opt.temp_c);
		var vccEval = api.evalDdm('vcc', opt.vcc_v);

		var auth = api.authStatus(drv, pond);
		var online = api.linkUp(drv, pond);
		var labels = ['等待认证', 'LOID 认证通过', 'LOID 不存在', 'LOID 密码不匹配', 'LOID 冲突'];
		setBadge(r.authBadge, auth === 1 && online ? 'ok' : (auth >= 2 ? 'err' : 'muted'),
			auth === 1 && !online ? '当前链路未注册' : labels[auth] || (api.flagOn(pond.loid_configured) ? '等待认证' : '认证状态未上报'));

		setText(r.statRx, rxEval.valueText);
		r.statRx.title = rxEval.valueText;
		r.statRx.className = 'zont-stat-v zont-' + rxEval.tone;
		setText(r.statTx, txEval.valueText);
		r.statTx.title = txEval.valueText;
		var onuText = (drv.onu_id != null && drv.onu_id !== '' ? drv.onu_id : '-') + ' / ' + (drv.eqd !== undefined ? drv.eqd : '-');
		setText(r.statOnu, onuText);
		r.statOnu.title = onuText;
		var vlans = Array.isArray(pond.vlan_ids) && pond.vlan_ids.length ? pond.vlan_ids.join(', ') : '-';
		setText(r.statVlan, vlans);
		r.statVlan.title = vlans;

		setText(r.rulerStatus, hs.title + ' · ' + api.modeLabel(drv.mode) + ' · ' + api.oltVendorLabel(pond.olt_vendor_id));
		setText(r.rulerAssess, rxEval.assessment + ' (' + rxEval.valueText + ')');

		r.rulerNeedle.style.display = rxEval.hasVal ? '' : 'none';
		var pct = api.rxScalePct(rxEval.num);
		var barW = r.rulerBar.clientWidth || 0;
		if (barW > 0) {
			var px = ((pct / 100) * barW).toFixed(1);
			r.rulerNeedle.style.left = '0px';
			r.rulerNeedle.style.transform = 'translate3d(' + px + 'px, 0, 0)';
		} else {
			r.rulerNeedle.style.left = pct.toFixed(1) + '%';
			r.rulerNeedle.style.transform = 'translate3d(0, 0, 0)';
		}

		this.patchSparkline(st.rx_history_dbm || []);

		patchMeter(r.mOptTemp, tempEval.valueText + ' · ' + vccEval.valueText, tempEval.pct,
			tempEval.tone === 'muted' ? 'blue' : tempEval.tone,
			'BOSA 温度与供电电压', '偏置电流 ' + biasEval.valueText);

		setText(r.optFootLeft, 'BOSA 芯片：' + (opt.chip || '-') + ' (I2C-' + (opt.i2c_bus !== undefined ? opt.i2c_bus : '-') + ')');
		setText(r.optFootRight, '校准：' + (opt.calib_status || '-') + ' (' + (opt.calib_partition || '-') + ')');

		/* 3. Patch SoC & Device Health Card (NPU offload/FullCone/SQM lives solely in admin/ont/npu) */
		var curMhz = sys.cpu_cur_khz ? Math.round(sys.cpu_cur_khz / 1000) : 0;
		var maxMhz = sys.cpu_max_khz ? Math.round(sys.cpu_max_khz / 1000) : 0;
		var cpuPct = maxMhz > 0 ? Math.round((curMhz / maxMhz) * 100) : 0;
		var memTotMb = sys.mem_total_kb ? Math.round(sys.mem_total_kb / 1024) : 0;
		var memUsedMb = sys.mem_used_kb ? Math.round(sys.mem_used_kb / 1024) : 0;
		var memAvailMb = sys.mem_avail_kb ? Math.round(sys.mem_avail_kb / 1024) : 0;
		var memPct = memTotMb > 0 ? Math.round((memUsedMb / memTotMb) * 100) : 0;
		var zUsedMb = sys.zram_used_kb ? Math.round(sys.zram_used_kb / 1024) : 0;
		var zTotMb = sys.zram_total_kb ? Math.round(sys.zram_total_kb / 1024) : 0;
		var cpuTemp = (sys.temp_cpu_c != null && isFinite(Number(sys.temp_cpu_c))) ? Number(sys.temp_cpu_c) : null;

		var socTone = 'ok', socLabel = '运行健康';
		if ((cpuTemp !== null && cpuTemp >= 75) || memPct >= 88) {
			socTone = 'err';
			socLabel = (cpuTemp !== null && cpuTemp >= 75) ? '温度偏高告警' : '内存吃紧';
		} else if ((cpuTemp !== null && cpuTemp >= 65) || memPct >= 75) {
			socTone = 'warn';
			socLabel = (cpuTemp !== null && cpuTemp >= 65) ? '核心温升注意' : '内存占用偏高';
		} else if (cpuTemp === null && !memTotMb && !sys.uptime_sec) {
			socTone = 'muted';
			socLabel = '等待遥测';
		}
		setBadge(r.socHealthBadge, socTone, socLabel);

		setText(r.statUptime, api.fmtUptime(sys.uptime_sec));
		setText(r.statCpuTemp, cpuTemp !== null ? (cpuTemp.toFixed(1) + ' °C') : '-');
		r.statCpuTemp.className = 'zont-stat-v ' + (cpuTemp === null ? 'zont-muted' : (cpuTemp >= 75 ? 'zont-err' : (cpuTemp >= 65 ? 'zont-warn' : 'zont-ok')));
		setText(r.statLoad, sys.load1 != null && sys.load1 !== '' ? String(sys.load1) : '-');
		setText(r.statMemAvail, memTotMb ? (memAvailMb + ' MB') : '-');

		patchMeter(r.mCpu, curMhz ? (curMhz + ' / ' + (maxMhz || '—') + ' MHz') : '-', cpuPct, 'blue',
			'调频器：' + (sys.cpu_gov || '-') + (sys.load1 ? (' · 负载 ' + sys.load1) : ''),
			'ZX279133 双核 Cortex-A53');

		patchMeter(r.mMem, memTotMb ? (memUsedMb + ' / ' + memTotMb + ' MB (' + memPct + '%)') : '-',
			memPct, memPct >= 85 ? 'err' : (memPct >= 70 ? 'warn' : 'ok'),
			'可用内存 ' + memAvailMb + ' MB',
			'ZRAM ' + zUsedMb + ' / ' + zTotMb + ' MB');

		var wTemps = [];
		if (sys.temp_wifi24_c != null && isFinite(Number(sys.temp_wifi24_c)))
			wTemps.push('2.4G ' + Number(sys.temp_wifi24_c).toFixed(1) + '°C');
		if (sys.temp_wifi5_c != null && isFinite(Number(sys.temp_wifi5_c)))
			wTemps.push('5G ' + Number(sys.temp_wifi5_c).toFixed(1) + '°C');
		patchMeter(r.mTemp, cpuTemp !== null ? (cpuTemp.toFixed(1) + ' °C') : '-',
			cpuTemp !== null ? Math.round((cpuTemp / 85) * 100) : 0,
			cpuTemp === null ? 'blue' : (cpuTemp >= 75 ? 'err' : (cpuTemp >= 62 ? 'warn' : 'ok')),
			wTemps.length ? ('射频温度：' + wTemps.join(' · ')) : '射频温度未上报',
			'阈值 85 °C');
		setText(r.socFootLeft, '设备型号：' + (fac.model || 'ZXEN G100S-17N3') + (fac.hw_ver ? (' · 硬件 ' + fac.hw_ver) : ''));

		/* 4. Patch Downstream FTTR Mini-OLT Board */
		this.patchMiniOltBoard();

		/* 5. Patch Collapsible Protocol & Structured Lists Drawer */
		var epon = api.isEpon(drv);
		[r.kvOmci, r.kvPloam, r.kvGem].forEach(function(el) {
			el.parentNode.style.display = epon ? 'none' : '';
		});
		r.statOnu.parentNode.style.display = epon ? 'none' : '';
		var fecKnown = epon && api.flagOn(drv.present) &&
			typeof drv.fec_rx_en === 'boolean' && typeof drv.fec_tx_en === 'boolean';
		setText(r.kvFec, fecKnown ? ('接收 ' + (drv.fec_rx_en ? '开启' : '关闭') +
			' / 发送 ' + (drv.fec_tx_en ? '开启' : '关闭')) : '未上报');
		var locks = [];
		if (api.flagOn(drv.pll_locked)) locks.push('PLL');
		if (api.flagOn(drv.cdr_locked)) locks.push('CDR');
		if (api.flagOn(drv.ds_synced)) locks.push('SYNC');
		if (api.flagOn(drv.omci_mic_verified)) locks.push('MIC');

		setText(r.drawerSummaryMeta,
			epon ? 'EPON · OAM' : api.fmtNum(dp.count) + ' 条业务流 · OMCI 收 ' + api.fmtNum(drv.omci_rx_cnt || 0) +
			' / 发 ' + api.fmtNum(drv.omci_tx_cnt || 0) +
			(api.flagOn(l2br.ppu_armed) ? (' · L2BR 硬件桥接已激活 (' + (l2br.fdb_hw_programmed || 0) + ' FDB)') : ''));

		setText(r.kvLocks, api.flagOn(drv.rx_los) ? 'LOS=1 无光告警' : (locks.join(' / ') || '未检测到锁定'));
		setText(r.kvSn, (drv.sn || fac.sn || '-') + (drv.loid ? (' · LOID ' + drv.loid) : ''));
		setText(r.kvOmci, 'RX ' + api.fmtNum(drv.omci_rx_cnt || 0) + ' / TX ' + api.fmtNum(drv.omci_tx_cnt || 0) + ' · 解析错误 ' + api.fmtNum(pond.parse_errors || 0));
		setText(r.kvPloam, 'RX ' + api.fmtNum(drv.ploam_rx_cnt || 0) + ' / TX ' + api.fmtNum(drv.ploam_tx_cnt || 0) + ' · O5 恢复 ' + api.fmtNum(drv.o5_stall_recoveries || 0));
		setText(r.kvGem, 'Alloc-ID ' + (pond.active_alloc_id || '-') + ' / GEM-ID ' + (pond.active_gem_id || '-') + ' · MIB ' + api.fmtNum(pond.mib_count || 0) + ' 项');
		var subifs = (netdevs.vlans && netdevs.vlans.length)
			? netdevs.vlans.map(function(v) { return v.name + (api.flagOn(v.carrier) ? '(UP)' : '(DOWN)'); }).join(', ')
			: ((netdevs.pon && netdevs.pon.name) || 'pon');
		setText(r.kvSubifs, subifs);
		var l2Slots = Array.isArray(l2br.slots) ? l2br.slots : [];
		setText(r.kvL2br, api.flagOn(l2br.ppu_armed)
			? ('已启用 · 硬件 FDB ' + (l2br.fdb_hw_programmed || 0) + ' 条 · ' +
			   l2Slots.map(function(s) { return (s.bridge || 'br') + '(' + (s.pon_ifname || '-') + ' GEM ' + (s.gem_id || '-') + ')'; }).join(', '))
			: '未激活（当前为三层路由 WAN 或等待网桥绑定）');
		setText(r.kvDaemon, pond.version ? ('zte-pond v' + pond.version + ' (' + String(pond.protocol || 'omci').toUpperCase() + ' · ' + (pond.backend_state || '-') + ')') : '-');

		this.patchDrawerTables();
	},

	render: function(initialData) {
		var self = this;
		this.state = initialData || {};
		this.lastTableSig = '';

		var r = { ports: [] };
		this.refs = r;

		r.kicker = E('div', { 'class': 'zont-kicker' }, 'ZTE ZXEN G100S-17N3');
		r.engineTag = E('span', { 'class': 'zont-pill zont-mono' }, '实时 · 2s');
		r.hdrStateBadge = makeBadgeRef('muted', '读取中...');
		r.errBanner = E('div', { 'class': 'alert-message error', 'style': 'display:none;' }, '');

		var headerEl = E('div', { 'class': 'zont-header' }, [
			E('div', { 'class': 'zont-header-left' }, [
				E('div', { 'class': 'zont-header-icon' }, [ api.svgIcon('fiber', 20) ]),
				E('div', {}, [
					r.kicker,
					E('h2', { 'class': 'zont-header-title' }, '光猫概览')
				])
			]),
			E('div', { 'class': 'zont-header-right' }, [
				r.engineTag,
				r.hdrStateBadge
			])
		]);

		/* 1:1 7-Port Chassis Card */
		r.bridgeBadge = makeBadgeRef('muted', 'ZX279201 检测中');
		var portDefs = [
			{ key: 'pon', tag: 'OPT-WAN', name: 'PON', isOpt: true, is2g5: false },
			{ key: 'fttr', tag: 'OPT-LAN', name: 'FTTR', isOpt: true, is2g5: false },
			{ key: 'lan1', tag: '2.5GbE', name: 'LAN1', isOpt: false, is2g5: true },
			{ key: 'lan2', tag: '1GbE', name: 'LAN2', isOpt: false, is2g5: false },
			{ key: 'lan3', tag: '1GbE', name: 'LAN3', isOpt: false, is2g5: false },
			{ key: 'lan4', tag: '1GbE', name: 'LAN4', isOpt: false, is2g5: false },
			{ key: 'lan5', tag: '1GbE', name: 'LAN5', isOpt: false, is2g5: false }
		];

		var portEls = portDefs.map(function(pd) {
			var nameEl = E('div', { 'class': 'zont-port-name' }, pd.name);
			var rateEl = E('div', { 'class': 'zont-port-rate' }, '-');
			var rxEl = E('div', {}, '↓ 0 bps');
			var txEl = E('div', {}, '↑ 0 bps');
			var tile = E('div', {
				'class': 'zont-port' + (pd.is2g5 ? ' is-2g5' : ''),
				'click': function() {
					self.selectedPort = pd.key;
					self.patchDom();
				}
			}, [
				E('div', { 'class': 'zont-port-top' }, [
					E('span', { 'class': 'zont-port-tag' }, pd.tag),
					E('span', { 'class': 'zont-port-led' })
				]),
				E('div', { 'class': 'zont-port-socket' }, [
					api.svgIcon(pd.isOpt ? 'port-opt' : 'port-eth', 18)
				]),
				nameEl,
				rateEl,
				E('div', { 'class': 'zont-port-bps' }, [ rxEl, txEl ])
			]);
			r.ports.push({ root: tile, name: nameEl, rate: rateEl, rxBps: rxEl, txBps: txEl });
			return tile;
		});

		r.inspTitle = E('span', { 'style': 'font-weight:600;' }, '-');
		r.inspStats = E('span', { 'class': 'zont-mono zont-muted' }, '-');

		var chassisCard = E('div', { 'class': 'zont-card' }, [
			E('div', { 'class': 'zont-card-head' }, [
				E('div', { 'class': 'zont-card-head-left' }, [
					E('div', { 'class': 'zont-kicker' }, 'CHASSIS PORT MATRIX · G100S-17N3'),
					E('h3', { 'class': 'zont-card-title' }, [
						api.svgIcon('network', 16),
						E('span', {}, '机身物理接口与实时吞吐（点击端口查看链路详情）')
					])
				]),
				r.bridgeBadge
			]),
			E('div', { 'class': 'zont-chassis' }, portEls),
			E('div', { 'class': 'zont-port-inspector' }, [ r.inspTitle, r.inspStats ])
		]);

		/* Upstream Optical Horizon & 60s Sparkline Card */
		r.authBadge = makeBadgeRef('muted', '等待认证');
		r.statRx = E('div', { 'class': 'zont-stat-v' }, '-- dBm');
		r.statTx = E('div', { 'class': 'zont-stat-v' }, '-- dBm');
		r.statOnu = E('div', { 'class': 'zont-stat-v' }, '- / -');
		r.statVlan = E('div', { 'class': 'zont-stat-v' }, '-');

		r.rulerStatus = E('span', { 'style': 'font-weight:600;' }, '-');
		r.rulerAssess = E('span', { 'class': 'zont-mono zont-muted' }, '-');
		r.rulerNeedle = E('div', { 'class': 'zont-ruler-needle' });
		r.rulerBar = E('div', { 'class': 'zont-ruler-bar' }, [ r.rulerNeedle ]);

		r.sparkMeta = E('span', { 'class': 'zont-mono' }, '最近 60 次采样');
		var svg = document.createElementNS(SVG_NS, 'svg');
		svg.setAttribute('viewBox', '0 0 360 56');
		svg.setAttribute('preserveAspectRatio', 'none');
		svg.setAttribute('class', 'zont-spark-svg');

		r.sparkArea = document.createElementNS(SVG_NS, 'path');
		r.sparkArea.setAttribute('fill', 'rgba(16, 185, 129, 0.12)');
		r.sparkLine = document.createElementNS(SVG_NS, 'polyline');
		r.sparkLine.setAttribute('fill', 'none');
		r.sparkLine.setAttribute('stroke', '#10b981');
		r.sparkLine.setAttribute('stroke-width', '1.9');
		r.sparkLine.setAttribute('stroke-linejoin', 'round');
		r.sparkLine.setAttribute('stroke-linecap', 'round');
		r.sparkDot = document.createElementNS(SVG_NS, 'circle');
		r.sparkDot.setAttribute('r', '3.4');
		r.sparkDot.setAttribute('fill', '#10b981');
		r.sparkDot.style.display = 'none';

		svg.appendChild(r.sparkArea);
		svg.appendChild(r.sparkLine);
		svg.appendChild(r.sparkDot);

		svg.addEventListener('mousemove', function(ev) {
			var hist = (self.state && self.state.rx_history_dbm) || [];
			if (!hist.length) return;
			var rect = svg.getBoundingClientRect();
			if (!rect.width) return;
			var ratio = clamp((ev.clientX - rect.left) / rect.width, 0, 1);
			self.hoverIdx = Math.round(ratio * (hist.length - 1));
			self.patchSparkline(hist);
		});
		svg.addEventListener('mouseleave', function() {
			self.hoverIdx = null;
			self.patchSparkline((self.state && self.state.rx_history_dbm) || []);
		});

		r.mOptTemp = makeMeterRefs('BOSA 温度与模块供电');
		r.optFootLeft = E('span', { 'class': 'zont-mono' }, '-');
		r.optFootRight = E('span', { 'class': 'zont-mono' }, '-');

		var opticalCard = E('div', { 'class': 'zont-card' }, [
			E('div', { 'class': 'zont-card-head' }, [
				E('div', { 'class': 'zont-card-head-left' }, [
					E('div', { 'class': 'zont-kicker' }, 'UPSTREAM PON OPTICAL POWER'),
					E('h3', { 'class': 'zont-card-title' }, [
						api.svgIcon('laser', 16),
						E('span', {}, '上联光路物理标尺与 60 点收光趋势')
					])
				]),
				r.authBadge
			]),
			E('div', { 'class': 'zont-opt-hero' }, [
				E('div', { 'class': 'zont-stat-box' }, [ E('div', { 'class': 'zont-stat-k' }, 'RX 接收光功率'), r.statRx ]),
				E('div', { 'class': 'zont-stat-box' }, [ E('div', { 'class': 'zont-stat-k' }, 'TX 发射光功率'), r.statTx ]),
				E('div', { 'class': 'zont-stat-box' }, [ E('div', { 'class': 'zont-stat-k' }, 'ONU-ID / EqD'), r.statOnu ]),
				E('div', { 'class': 'zont-stat-box' }, [ E('div', { 'class': 'zont-stat-k' }, '业务 VLAN'), r.statVlan ])
			]),
			E('div', { 'class': 'zont-ruler-wrap' }, [
				E('div', { 'class': 'zont-ruler-head' }, [ r.rulerStatus, r.rulerAssess ]),
				r.rulerBar,
				E('div', { 'class': 'zont-ruler-ticks' }, [
					E('span', {}, '-32'),
					E('span', {}, '-28'),
					E('span', {}, '-18'),
					E('span', {}, '-8'),
					E('span', {}, '-5 dBm')
				])
			]),
			E('div', { 'class': 'zont-spark-box', 'style': 'margin-bottom: 12px;' }, [
				E('div', { 'class': 'zont-spark-head' }, [
					E('span', {}, 'RX 接收光功率连续采样曲线（悬停查看精确点）'),
					r.sparkMeta
				]),
				svg
			]),
			r.mOptTemp.root,
			E('div', { 'class': 'zont-card-foot' }, [ r.optFootLeft, r.optFootRight ])
		]);

		/* SoC & System Health Card (NPU offload & SQM lives exclusively on admin/ont/npu) */
		r.socHealthBadge = makeBadgeRef('muted', '读取中');
		r.statUptime = E('div', { 'class': 'zont-stat-v' }, '-');
		r.statCpuTemp = E('div', { 'class': 'zont-stat-v' }, '-');
		r.statLoad = E('div', { 'class': 'zont-stat-v' }, '-');
		r.statMemAvail = E('div', { 'class': 'zont-stat-v' }, '-');
		r.mCpu = makeMeterRefs('CPU 主频与调频策略');
		r.mMem = makeMeterRefs('系统内存与 ZRAM 压缩交换');
		r.mTemp = makeMeterRefs('SoC 核心与 Wi-Fi 射频温度');
		r.socFootLeft = E('span', { 'class': 'zont-mono' }, 'ZX279133 双核 Cortex-A53');

		var socCard = E('div', { 'class': 'zont-card' }, [
			E('div', { 'class': 'zont-card-head' }, [
				E('div', { 'class': 'zont-card-head-left' }, [
					E('div', { 'class': 'zont-kicker' }, 'SYSTEM & SOC HEALTH · ZX279133'),
					E('h3', { 'class': 'zont-card-title' }, [
						api.svgIcon('cpu', 16),
						E('span', {}, '设备运行与 SoC 健康度')
					])
				]),
				r.socHealthBadge
			]),
			E('div', { 'class': 'zont-opt-hero' }, [
				E('div', { 'class': 'zont-stat-box' }, [ E('div', { 'class': 'zont-stat-k' }, '连续运行时间'), r.statUptime ]),
				E('div', { 'class': 'zont-stat-box' }, [ E('div', { 'class': 'zont-stat-k' }, 'SoC 核心温度'), r.statCpuTemp ]),
				E('div', { 'class': 'zont-stat-box' }, [ E('div', { 'class': 'zont-stat-k' }, '系统负载 (1m)'), r.statLoad ]),
				E('div', { 'class': 'zont-stat-box' }, [ E('div', { 'class': 'zont-stat-k' }, '可用内存'), r.statMemAvail ])
			]),
			E('div', { 'class': 'zont-meters', 'style': 'margin-top: 8px;' }, [
				r.mCpu.root,
				r.mMem.root,
				r.mTemp.root
			]),
			E('div', { 'class': 'zont-card-foot' }, [
				r.socFootLeft,
				E('a', { 'href': L.url('admin', 'ont', 'npu'), 'class': 'zont-mono', 'style': 'text-decoration:none;' }, '前往硬件加速与流控 →')
			])
		]);

		/* Downstream FTTR Mini-OLT Dedicated Board (shown when fttr.present is true) */
		r.moLaserBadge = makeBadgeRef('muted', '1490nm 激光检测中');
		r.moPhaseBadge = makeBadgeRef('muted', '仅遥测待机');
		r.moOnuVal = E('div', { 'class': 'zont-kpi-val' }, '-');
		r.moOnuSub = E('div', { 'class': 'zont-kpi-sub' }, '-');
		r.moTxVal = E('div', { 'class': 'zont-kpi-val' }, '-- dBm');
		r.moTxSub = E('div', { 'class': 'zont-kpi-sub' }, '-');
		r.moRxVal = E('div', { 'class': 'zont-kpi-val' }, '-- dBm');
		r.moRxSub = E('div', { 'class': 'zont-kpi-sub' }, '-');
		r.moCalVal = E('div', { 'class': 'zont-kpi-val is-md' }, '-');
		r.moCalSub = E('div', { 'class': 'zont-kpi-sub' }, '-');
		r.moOemVal = E('div', { 'class': 'zont-kpi-val is-md' }, '-');
		r.moOemSub = E('div', { 'class': 'zont-kpi-sub' }, '-');
		r.moChipSerdes = makeBadgeRef('muted', 'SerDes 未知');
		r.moChipPll = makeBadgeRef('muted', 'PLL 未知');
		r.moChipCdr = makeBadgeRef('muted', 'CDR 未知');
		r.moChipUrxr = makeBadgeRef('muted', 'URXR 未知');
		r.moChipUdbr = makeBadgeRef('muted', 'UDBR 未知');
		r.moChipAbs = makeBadgeRef('muted', 'ABS 未知');
		r.mFttrTemp = makeMeterRefs('下联 UX3326S 光模块温度与供电');
		r.moFootLeft = E('span', { 'class': 'zont-mono' }, '-');

		r.miniOltCard = E('div', { 'class': 'zont-card', 'style': 'display:none;' }, [
			E('div', { 'class': 'zont-card-head' }, [
				E('div', { 'class': 'zont-card-head-left' }, [
					E('div', { 'class': 'zont-kicker' }, 'DOWNSTREAM FTTR MINI-OLT · ZX279201 + UX3326S'),
					E('h3', { 'class': 'zont-card-title' }, [
						api.svgIcon('layers', 16),
						E('span', {}, '下联全光 FTTR (Mini-OLT) 光路与激光安全看板')
					])
				]),
				E('div', { 'class': 'zont-card-head-right' }, [
					r.moLaserBadge,
					r.moPhaseBadge
				])
			]),
			E('div', { 'class': 'zont-kpi-grid cols-5' }, [
				E('div', { 'class': 'zont-kpi' }, [ E('div', { 'class': 'zont-kpi-label' }, '在线从光猫 (ONU)'), r.moOnuVal, r.moOnuSub ]),
				E('div', { 'class': 'zont-kpi' }, [ E('div', { 'class': 'zont-kpi-label' }, '下联 TX 发射光功率'), r.moTxVal, r.moTxSub ]),
				E('div', { 'class': 'zont-kpi' }, [ E('div', { 'class': 'zont-kpi-label' }, '下联 RX 突发收光'), r.moRxVal, r.moRxSub ]),
				E('div', { 'class': 'zont-kpi' }, [ E('div', { 'class': 'zont-kpi-label' }, 'UX3326S 校准表'), r.moCalVal, r.moCalSub ]),
				E('div', { 'class': 'zont-kpi' }, [ E('div', { 'class': 'zont-kpi-label' }, 'OEM 运行库 / fttr0'), r.moOemVal, r.moOemSub ])
			]),
			E('div', { 'class': 'zont-chip-row' }, [
				r.moChipSerdes, r.moChipPll, r.moChipCdr, r.moChipUrxr, r.moChipUdbr, r.moChipAbs
			]),
			r.mFttrTemp.root,
			E('div', { 'class': 'zont-card-foot' }, [
				r.moFootLeft,
				E('a', { 'href': L.url('admin', 'ont', 'diagnostics'), 'class': 'zont-mono', 'style': 'text-decoration:none;' }, '前往 Mini-OLT 校准与安全控制 →')
			])
		]);

		/* Default-Collapsed Tabbed Protocol, GEM Flows, VLAN Subifs & bridge drawer */
		r.drawerSummaryMeta = E('span', { 'class': 'zont-mono zont-muted', 'style': 'font-size:12px; font-weight:500;' }, '-');
		var mkKv = function(k) {
			var vEl = E('span', { 'class': 'zont-kv-v zont-mono' }, '-');
			return { row: E('div', { 'class': 'zont-kv-row' }, [ E('span', { 'class': 'zont-kv-k' }, k), vEl ]), val: vEl };
		};
		var kv1 = mkKv('光信号与时钟锁定 (SERDES)'),
		    kv2 = mkKv('当前激活 SN / LOID'),
		    kv3 = mkKv('OMCI 控制报文统计'),
		    kv4 = mkKv('PLOAM 物理层消息统计'),
		    kv5 = mkKv('活跃 T-CONT / GEM / MIB 实体'),
		    kv6 = mkKv('光口 VLAN 子接口状态'),
		    kv7 = mkKv('二层硬件桥接'),
		    kv8 = mkKv('控制面守护进程'),
		    fec = mkKv('前向纠错 (FEC) · 驱动状态');
		r.kvFec = fec.val;
		r.kvLocks = kv1.val; r.kvSn = kv2.val; r.kvOmci = kv3.val; r.kvPloam = kv4.val;
		r.kvGem = kv5.val; r.kvSubifs = kv6.val; r.kvL2br = kv7.val; r.kvDaemon = kv8.val;

		r.panelSummary = E('div', { 'class': 'zont-kv-grid' }, [
			E('div', { 'class': 'zont-kv-list' }, [ kv1.row, fec.row, kv2.row, kv3.row, kv4.row ]),
			E('div', { 'class': 'zont-kv-list' }, [ kv5.row, kv6.row, kv7.row, kv8.row ])
		]);
		r.panelFlows = E('div', { 'style': 'display:none;' }, []);
		r.panelVlans = E('div', { 'style': 'display:none;' }, []);
		r.panelL2br = E('div', { 'style': 'display:none;' }, []);

		var drawerTabs = [
			{ key: 'summary', label: '协议栈摘要', panel: r.panelSummary },
			{ key: 'flows', label: '业务流 / GEM 映射列表', panel: r.panelFlows },
			{ key: 'vlans', label: 'VLAN 子接口列表', panel: r.panelVlans },
			{ key: 'l2br', label: '硬件桥接列表', panel: r.panelL2br }
		];
		var tabBtnEls = [];
		var drawerTabBar = E('div', { 'class': 'zont-inner-tabs' }, drawerTabs.map(function(t) {
			var btn = E('button', {
				'type': 'button',
				'class': 'zont-inner-tab' + (self.drawerTab === t.key ? ' is-active' : ''),
				'click': function() {
					self.drawerTab = t.key;
					drawerTabs.forEach(function(item, idx) {
						var active = item.key === t.key;
						tabBtnEls[idx].className = 'zont-inner-tab' + (active ? ' is-active' : '');
						item.panel.style.display = active ? '' : 'none';
					});
				}
			}, t.label);
			tabBtnEls.push(btn);
			return btn;
		}));

		var protoDrawer = E('details', { 'class': 'zont-drawer' }, [
			E('summary', {}, [
				E('span', { 'style': 'display:inline-flex; align-items:center; gap:7px;' }, [
					api.svgIcon('activity', 16),
					E('span', {}, '协议状态、业务流与硬件桥接详情（点击展开）')
				]),
				r.drawerSummaryMeta
			]),
			E('div', { 'class': 'zont-drawer-body' }, [
				drawerTabBar,
				r.panelSummary,
				r.panelFlows,
				r.panelVlans,
				r.panelL2br
			])
		]);

		var pageEl = E('div', { 'class': 'zont-page' }, [
			headerEl,
			r.errBanner,
			chassisCard,
			E('div', { 'class': 'zont-grid-2' }, [ opticalCard, socCard ]),
			r.miniOltCard,
			protoDrawer
		]);

		window.setTimeout(function() { self.patchDom(); }, 0);
		this.pollOnce(false);

		if (typeof document !== 'undefined' && !this.visHandler) {
			this.visHandler = function() {
				if (!document.hidden)
					self.pollOnce(false);
			};
			document.addEventListener('visibilitychange', this.visHandler);
		}

		poll.add(function() {
			return self.pollOnce(false);
		}, 2);

		return pageEl;
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
