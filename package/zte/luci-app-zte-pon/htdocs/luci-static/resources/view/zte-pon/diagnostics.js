'use strict';
'require view';
'require dom';
'require ui';
'require zte-pon.api as api';

function parseEvents(raw) {
	var parsed = api.parseJsonSafe(raw, null);
	if (Array.isArray(parsed))
		return parsed;
	if (parsed && Array.isArray(parsed.events))
		return parsed.events;
	var lines = String(raw || '').split(/\r?\n/).filter(function(l) { return l.trim().length > 0; });
	return lines.map(function(l, idx) {
		return { sequence: idx + 1, kind: 'log', message: l };
	});
}

function fmtEventTime(ev) {
	var tsMs = (ev.timestamp_ms !== undefined) ? Number(ev.timestamp_ms) : Number(ev.ts_ms || ev.ts);
	if (!isFinite(tsMs) || tsMs <= 0)
		return '-';
	if (tsMs >= 1e12) {
		var d = new Date(tsMs);
		return String(d.getHours()).padStart(2, '0') + ':' +
			String(d.getMinutes()).padStart(2, '0') + ':' +
			String(d.getSeconds()).padStart(2, '0');
	}
	return (tsMs / 1000).toFixed(1) + 's';
}

function formatEventsText(list) {
	if (!Array.isArray(list) || !list.length)
		return '暂无运行事件记录。';
	return list.slice(-80).reverse().map(function(ev) {
		var seq = (ev.sequence !== undefined) ? ('#' + ev.sequence) : (ev.seq !== undefined ? ('#' + ev.seq) : '');
		var ts = fmtEventTime(ev);
		if (ts === '-') ts = '';
		var kind = ev.kind || ev.type || ev.event || 'event';
		var detail = ev.message || ev.detail || ev.msg || '';
		return [seq, ts, '[' + kind + ']', detail].filter(Boolean).join(' ');
	}).join('\n');
}

function eventTone(kind) {
	var k = String(kind || '').toLowerCase();
	if (/err|fail|alarm|los|stop|crash|warn/.test(k)) return 'err';
	if (/auth|sec|mic|key|mib|flow|vlan|ready/.test(k)) return 'ok';
	if (/link|state|o5|pon|rang/.test(k)) return 'info';
	return 'muted';
}

function matchEventFilter(ev, filterKey, query) {
	var kind = String(ev.kind || ev.type || ev.event || '').toLowerCase();
	var detail = String(ev.message || ev.detail || ev.msg || '').toLowerCase();
	if (filterKey === 'link' && !/link|state|o5|pon|rang|los/.test(kind + ' ' + detail))
		return false;
	if (filterKey === 'proto' && !/omci|oam|auth|loid|mib|vlan|gem|sec/.test(kind + ' ' + detail))
		return false;
	if (filterKey === 'err' && !/err|fail|warn|alarm|los|stall|drop/.test(kind + ' ' + detail))
		return false;
	if (query) {
		var hay = ('#' + (ev.sequence != null ? ev.sequence : (ev.seq || '')) + ' ' + kind + ' ' + detail);
		if (hay.indexOf(query) === -1)
			return false;
	}
	return true;
}

function copyText(text) {
	if (navigator.clipboard && navigator.clipboard.writeText)
		return navigator.clipboard.writeText(text);
	return new Promise(function(resolve, reject) {
		var ta = document.createElement('textarea');
		ta.value = text;
		ta.setAttribute('readonly', 'readonly');
		ta.style.position = 'fixed';
		ta.style.opacity = '0';
		document.body.appendChild(ta);
		ta.select();
		try {
			var ok = document.execCommand('copy');
			document.body.removeChild(ta);
			if (ok) resolve(); else reject(new Error('复制失败'));
		} catch (e) {
			document.body.removeChild(ta);
			reject(e);
		}
	});
}

function actionRow(title, desc, btnEl) {
	return E('div', { 'class': 'zont-action-item' }, [
		E('div', {}, [
			E('div', { 'class': 'zont-action-title' }, title),
			E('div', { 'class': 'zont-action-desc' }, desc)
		]),
		btnEl
	]);
}

function isEponOamFrame(frame) {
	return !!(frame && frame.protocol === 'epon_oam');
}

function isEponOamError(frame) {
	var flagsNum = Number(frame.flags_num);
	if (isFinite(flagsNum) && (flagsNum & 0x0007) !== 0)
		return true;
	if (Array.isArray(frame.variables)) {
		for (var i = 0; i < frame.variables.length; i++) {
			var ind = frame.variables[i] && frame.variables[i].indication;
			if (ind && String(ind).toLowerCase() !== '0x80')
				return true;
		}
	}
	return /Failure|BadParameters|NoResources|TooLong|NotSupported|err=/i.test(String(frame.summary || ''));
}

function formatOamFlags(f) {
	if (f.flags)
		return String(f.flags);
	return isFinite(Number(f.flags_num))
		? ('0x' + Number(f.flags_num).toString(16).padStart(4, '0'))
		: '-';
}

function formatOamCode(f) {
	if (f.ext_opcode_name)
		return (f.vendor ? f.vendor + ' ' : '') + f.ext_opcode_name;
	return f.oam_code_name || String(f.oam_code || '-');
}

function formatOamSummary(f) {
	return f.summary || (f.oam_code_name || 'EPON OAM 0x8809');
}

function matchOmciFilter(frame, filterKey, query, protoFilter) {
	var isOam = isEponOamFrame(frame);
	var cid = Number(frame.class_id);
	if (protoFilter === 'epon_oam' && !isOam)
		return false;
	if (protoFilter === 'omci' && isOam)
		return false;
	if (filterKey === 'oam' && !isOam)
		return false;
	if (filterKey === 'omci' && isOam)
		return false;
	if (filterKey === 'err') {
		if (isOam) {
			if (!isEponOamError(frame))
				return false;
		} else if (!(frame.mic_ok === false || Number(frame.result) > 0)) {
			return false;
		}
	}
	if (filterKey === 'sec') {
		if (isOam) {
			var extOp = Number(frame.ext_opcode_num);
			var extName = String(frame.ext_opcode_name || '');
			if (!(extOp === 5 || extOp === 9 || /auth|churn/i.test(extName)))
				return false;
		} else if (!(cid === 332 || cid === 131)) {
			return false;
		}
	}
	if (filterKey === 'flow') {
		if (isOam) {
			if (!/vlan|mcast|multicast|fastleave|sla/i.test(String(frame.summary || '')))
				return false;
		} else if ([84, 171, 262, 266, 268, 272, 277, 281, 309].indexOf(cid) === -1) {
			return false;
		}
	}
	if (query) {
		var hay = [
			frame.protocol,
			frame.me_name,
			frame.class_id != null ? frame.class_id : '',
			frame.entity_id != null ? frame.entity_id : '',
			frame.action_name || frame.action,
			frame.tci != null ? frame.tci : '',
			frame.oam_code_name,
			frame.oam_code,
			frame.ext_opcode_name,
			frame.vendor,
			frame.oui,
			frame.flags,
			frame.summary,
			frame.hex,
			frame.dir
		].join(' ').toLowerCase();
		if (hay.indexOf(query) === -1)
			return false;
	}
	return true;
}

return view.extend({
	outputEl: null,
	omciWrapEl: null,
	omciHexEl: null,
	eventsWrapEl: null,
	consoleWrapEl: null,
	omciData: null,
	omciFilter: 'all',
	omciProto: 'all',
	omciQuery: '',
	selectedOmciIdx: null,
	eventsList: null,
	eventFilter: 'all',
	eventQuery: '',
	eventRawMode: false,
	activeMode: 'events',
	filterChipEls: null,
	eventChipEls: null,
	loadError: null,

	load: function() {
		var self = this;
		api.ensureCss();
		return Promise.all([
			api.pollTelemetry(null, true).then(function(st) {
				self.loadError = null;
				return st || {};
			}).catch(function(err) {
				self.loadError = err && err.message ? err.message : String(err);
				return {};
			}),
			api.execMgr('events').catch(function() { return '运行事件读取失败，服务可能未启动。'; }),
			(typeof api.execMiniOltStatus === 'function')
				? api.execMiniOltStatus().catch(function() { return null; })
				: Promise.resolve(null)
		]);
	},

	runAction: function(btn, cmd, label) {
		btn.disabled = true;
		return api.runAction(cmd).then(function() {
			api.notify('info', cmd === 'stop' ? '驱动已接受停用请求，物理发光状态未确认。' : label + ' 请求已处理，请返回网络总览核对运行状态。');
		}).catch(function(err) {
			api.notify('error', label + ' 失败：' + (err && err.message ? err.message : String(err)));
		}).then(function() {
			btn.disabled = false;
		});
	},

	runMiniOltAction: function(btn, subcmd, label) {
		btn.disabled = true;
		return api.runMiniOltAction(subcmd).then(function() {
			api.notify('info', label + ' 已执行完成，请刷新页面核对 1490nm 激光与 Mini-OLT 运行状态。');
		}).catch(function(err) {
			api.notify('error', label + ' 失败：' + (err && err.message ? err.message : String(err)));
		}).then(function() {
			btn.disabled = false;
		});
	},

	runBackupDownload: function(btn, cmd, filename, label) {
		btn.disabled = true;
		return api.execMgrJson(cmd).then(function(res) {
			if (!res || res.ok !== true || res.path !== '/tmp/' + filename)
				throw new Error('备份回执或文件路径异常');
			var dlName = (res.filename && String(res.filename).trim()) ? String(res.filename).trim() : filename;
			return api.downloadTmpFile(res.path, dlName).then(function() {
				api.notify('info', label + ' 已生成并开始下载。');
			});
		}).catch(function(err) {
			api.notify('error', label + ' 失败：' + (err && err.message ? err.message : String(err)));
		}).then(function() {
			btn.disabled = false;
		});
	},

	renderEventsTable: function() {
		if (!this.eventsWrapEl) return;
		var list = Array.isArray(this.eventsList) ? this.eventsList.slice(-80).reverse() : [];
		var q = String(this.eventQuery || '').trim().toLowerCase();
		var filtered = list.filter(function(ev) {
			return matchEventFilter(ev, this.eventFilter, q);
		}, this);

		if (!filtered.length) {
			dom.content(this.eventsWrapEl, E('div', { 'class': 'zont-empty' },
				list.length ? '当前筛选条件下无匹配运行事件。' : '暂无运行事件记录。'));
			return;
		}

		dom.content(this.eventsWrapEl, E('table', { 'class': 'zont-table' }, [
			E('thead', {}, [
				E('tr', {}, [
					E('th', {}, '序号'),
					E('th', {}, '时间'),
					E('th', {}, '类型'),
					E('th', {}, '详情')
				])
			]),
			E('tbody', {}, filtered.map(function(ev, idx) {
				var seq = (ev.sequence !== undefined) ? ('#' + ev.sequence) : (ev.seq !== undefined ? ('#' + ev.seq) : ('#' + (idx + 1)));
				var kind = ev.kind || ev.type || ev.event || 'event';
				var detail = ev.message || ev.detail || ev.msg || '-';
				return E('tr', {}, [
					E('td', { 'class': 'zont-mono' }, seq),
					E('td', { 'class': 'zont-mono' }, fmtEventTime(ev)),
					E('td', {}, api.badge(eventTone(kind), kind, false)),
					E('td', { 'class': 'zont-mono', 'style': 'white-space:normal; word-break:break-word;' }, String(detail))
				]);
			}))
		]));
	},

	renderOmciTable: function() {
		var self = this;
		if (!this.omciWrapEl) return;
		var d = this.omciData || {};
		var frames = Array.isArray(d.frames) ? d.frames : [];
		var q = String(this.omciQuery || '').trim().toLowerCase();
		var filtered = frames.filter(function(f) { return matchOmciFilter(f, self.omciFilter, q, self.omciProto); });

		if (this.omciHexEl)
			this.omciHexEl.style.display = 'none';

		if (!filtered.length) {
			dom.content(this.omciWrapEl, E('div', { 'class': 'zont-empty' },
				frames.length ? '当前筛选条件下无匹配报文。' : '抓包缓冲区暂无报文记录。'));
			return;
		}

		var hasOam = false;
		var hasOmci = false;
		for (var fi = 0; fi < filtered.length; fi++) {
			if (isEponOamFrame(filtered[fi]))
				hasOam = true;
			else
				hasOmci = true;
		}
		var colProto = hasOam ? (hasOmci ? '协议 / 校验' : '协议') : '校验';
		var colTci = hasOam ? (hasOmci ? 'TCI / 标志' : '标志') : 'TCI';
		var colAct = hasOam ? (hasOmci ? '动作 / 指令' : '指令') : '动作';
		var colEntity = hasOam ? (hasOmci ? '管理实体 / 摘要' : '摘要') : '管理实体';
		var colHex = hasOam ? '原始报文（点击行展开）' : '报文摘要（点击行展开详情）';

		var rows = filtered.map(function(f, idx) {
			var isOam = isEponOamFrame(f);
			var ts = isFinite(Number(f.mono_ns)) ? (Number(f.mono_ns) / 1e9).toFixed(3) + 's' : '-';
			var dir = String(f.dir || '-').toUpperCase();
			var tci = isFinite(Number(f.tci)) ? ('0x' + Number(f.tci).toString(16).padStart(4, '0')) : '-';
			var eid = isFinite(Number(f.entity_id)) ? ('0x' + Number(f.entity_id).toString(16).padStart(4, '0')) : '-';
			var act = (f.action_name || String(f.action || '-')) + (f.ak ? ' Resp' : '');
			var me = (f.me_name || 'ME') + ' (' + f.class_id + ')';
			var micOrProto = isOam
				? api.badge('info', 'OAM', false)
				: api.badge(f.mic_ok === false ? 'err' : 'muted', f.mic_ok === false ? '校验失败' : (dir === 'RX' && f.mic_ok === true ? '正常' : '-'), false);
			var tciOrFlags = isOam ? formatOamFlags(f) : tci;
			var actionOrCode = isOam ? formatOamCode(f) : act;
			var entityOrSummary = isOam ? formatOamSummary(f) : (me + ' : ' + eid);
			var hexFull = String(f.hex || '');
			var hexShort = hexFull.length > 40 ? (hexFull.slice(0, 40) + '…') : (hexFull || '-');
			var selected = self.selectedOmciIdx === idx;

			return E('tr', {
				'class': 'is-clickable' + (selected ? ' is-selected' : ''),
				'click': function() {
					self.selectedOmciIdx = (self.selectedOmciIdx === idx) ? null : idx;
					self.renderOmciTable();
				}
			}, [
				E('td', {}, String(idx + 1)),
				E('td', {}, ts),
				E('td', {}, api.badge(dir === 'RX' ? 'info' : 'muted', dir, false)),
				E('td', {}, micOrProto),
				E('td', {}, tciOrFlags),
				E('td', {}, actionOrCode),
				E('td', {}, entityOrSummary),
				E('td', { 'title': hexFull }, hexShort)
			]);
		});

		dom.content(this.omciWrapEl, E('table', { 'class': 'zont-pkt-table' }, [
			E('thead', {}, [
				E('tr', {}, [
					E('th', {}, '#'),
					E('th', {}, '时间'),
					E('th', {}, '方向'),
					E('th', {}, colProto),
					E('th', {}, colTci),
					E('th', {}, colAct),
					E('th', {}, colEntity),
					E('th', {}, colHex)
				])
			]),
			E('tbody', {}, rows)
		]));

		if (this.omciHexEl && this.selectedOmciIdx !== null && filtered[this.selectedOmciIdx]) {
			var sel = filtered[this.selectedOmciIdx];
			var selIsOam = isEponOamFrame(sel);
			var selHeader = selIsOam
				? ('帧 #' + (this.selectedOmciIdx + 1) + ' · OAM · ' + formatOamCode(sel) + ' · ' + formatOamSummary(sel))
				: ('帧 #' + (this.selectedOmciIdx + 1) + ' · ' + (sel.me_name || 'ME') + ' (' + sel.class_id + ') · ' + (sel.action_name || sel.action || '-'));
			this.omciHexEl.style.display = '';
			dom.content(this.omciHexEl, [
				E('div', { 'style': 'margin-bottom:4px; font-weight:620;' }, selHeader),
				E('div', {}, String(sel.hex || '(空载荷)'))
			]);
		}
	},

	renderMiniOltControlCard: function(fttr, cli) {
		var self = this;
		if (!fttr || !api.flagOn(fttr.present))
			return '';

		var oemReady = !!(cli && cli.oem_imported === true);

		var confirmModal = function(title, body, confirmLabel, btnCls, btn, subcmd) {
			ui.showModal(title, [
				E('p', {}, body),
				E('div', { 'class': 'button-row right' }, [
					E('button', { 'type': 'button', 'class': 'cbi-button cbi-button-neutral', 'click': ui.hideModal }, '取消'),
					' ',
					E('button', {
						'type': 'button',
						'class': 'cbi-button ' + btnCls,
						'click': function() { ui.hideModal(); self.runMiniOltAction(btn, subcmd, title); }
					}, confirmLabel)
				])
			], 'cbi-modal');
		};

		return E('div', { 'class': 'zont-card' }, [
			E('div', { 'class': 'zont-card-head' }, [
				E('div', { 'class': 'zont-card-head-left' }, [
					E('h3', { 'class': 'zont-card-title' }, [
						api.svgIcon('layers', 18),
						E('span', {}, '下联 FTTR (Mini-OLT) 安全控制')
					])
				])
			]),
			E('div', { 'class': 'zont-grid-2', 'style': 'margin-bottom:0;' }, [
				E('div', { 'class': 'zont-action-list' }, [
					actionRow('校准下联光模块',
						'从原厂分区加载下联校准表，全过程保持 1490nm 激光关闭。',
						E('button', {
							'type': 'button',
							'class': 'cbi-button cbi-button-neutral',
							'click': function(ev) { self.runMiniOltAction(ev.currentTarget, 'calibrate', '下联光模块校准'); }
						}, '执行下联校准')),
					actionRow('启用下联 Mini-OLT 服务',
						oemReady
							? '启用下联服务并将 fttr0 桥接至 br-lan，同时开启 1490nm 下联激光。'
							: '需先通过命令行导入原厂运行库（zte-miniolt-ctl import-oem <目录>）。',
						E('button', {
							'type': 'button',
							'class': 'cbi-button cbi-button-action',
							'disabled': oemReady ? null : 'disabled',
							'click': function(ev) {
								confirmModal('启用下联 Mini-OLT 服务',
									'确认开启下联 FTTR Mini-OLT？该操作将开启 1490nm 下联激光并将 fttr0 加入 br-lan 网桥，请确认已接好光纤或防尘帽。',
									'确认启用', 'cbi-button-action', ev.currentTarget, 'enable');
							}
						}, '启用 Mini-OLT'))
				]),
				E('div', { 'class': 'zont-action-list' }, [
					actionRow('停用下联 Mini-OLT 服务',
						'停用下联服务、清空通道映射并强制关闭 1490nm 激光。',
						E('button', {
							'type': 'button',
							'class': 'cbi-button cbi-button-neutral',
							'click': function(ev) {
								confirmModal('停用下联 Mini-OLT 服务',
									'停用后将断开所有下联从光猫并关闭 1490nm 下联激光，确认继续？',
									'确认停用', 'cbi-button-negative', ev.currentTarget, 'disable');
							}
						}, '停用 Mini-OLT')),
					actionRow('紧急关闭下联激光',
						'立即通过硬件寄存器切断 1490nm 下联激光发射。',
						E('button', {
							'type': 'button',
							'class': 'cbi-button cbi-button-negative',
							'click': function(ev) {
								confirmModal('紧急关闭下联 1490nm 激光',
									'立即硬件关闭下联 1490nm 激光发射器，确认继续？',
									'立即关激光', 'cbi-button-negative', ev.currentTarget, 'laser-off');
							}
						}, '紧急关激光'))
				])
			])
		]);
	},

	render: function(res) {
		var self = this;
		var status = (res && res[0]) || {};
		var drv = status.driver || {};
		var fac = status.factory || {};
		var fttr = status.fttr || {};
		var minioltCli = (res && res[2]) || null;
		this.eventsList = parseEvents(res && res[1]);
		var epon = api.isEpon(drv);
		var hasFttr = api.flagOn(fttr.present);

		var headerEl = E('div', { 'class': 'zont-header' }, [
			E('div', { 'class': 'zont-header-left' }, [
				E('div', { 'class': 'zont-header-icon' }, [ api.svgIcon('wrench', 20) ]),
				E('div', {}, [
					E('h2', { 'class': 'zont-header-title' }, '诊断维护')
				])
			])
		]);

		var actionCard = E('div', { 'class': 'zont-card' }, [
			E('div', { 'class': 'zont-card-head' }, [
				E('div', { 'class': 'zont-card-head-left' }, [
					E('h3', { 'class': 'zont-card-title' }, [
						api.svgIcon('fiber', 18),
						E('span', {}, '光路控制与校准')
					])
				])
			]),
			E('div', { 'class': 'zont-action-list' }, [
				actionRow('重新注册光猫', '向局端重新发起光口注册，期间会短暂中断宽带连接。',
					E('button', {
						'type': 'button',
						'class': 'cbi-button cbi-button-action',
						'click': function(ev) { self.runAction(ev.currentTarget, 'register', '重新注册光猫'); }
					}, '重新注册')),
				actionRow('重载配置', '将当前光猫配置重新同步至底层驱动与管理服务。',
					E('button', {
						'type': 'button',
						'class': 'cbi-button cbi-button-neutral',
						'click': function(ev) { self.runAction(ev.currentTarget, 'apply', '重载光猫配置'); }
					}, '重载配置')),
				actionRow('重新校准光模块', '从原厂校准分区重新加载光功率校准参数。',
					E('button', {
						'type': 'button',
						'class': 'cbi-button cbi-button-neutral',
						'click': function(ev) { self.runAction(ev.currentTarget, 'calibrate', '光模块校准'); }
					}, '执行校准')),
				actionRow('临时停用光口', '临时停止光口与拨号服务（不修改开机配置，可能断网）。',
					E('button', {
						'type': 'button',
						'class': 'cbi-button cbi-button-negative',
						'click': function(ev) {
							var btn = ev.currentTarget;
							ui.showModal('确认停用光口', [
								E('p', {}, '请求停用光口可能中断宽带。驱动回执不能证明激光器已停止发光，确定继续？'),
								E('div', { 'class': 'button-row right' }, [
									E('button', { 'type': 'button', 'class': 'cbi-button cbi-button-neutral', 'click': ui.hideModal }, '取消'),
									' ',
									E('button', {
										'type': 'button',
										'class': 'cbi-button cbi-button-negative',
										'click': function() { ui.hideModal(); self.runAction(btn, 'stop', '停用光口'); }
									}, '确认停用')
								])
							], 'cbi-modal');
						}
					}, '停用光口'))
			])
		]);

		var backupCard = E('div', { 'class': 'zont-card' }, [
			E('div', { 'class': 'zont-card-head' }, [
				E('div', { 'class': 'zont-card-head-left' }, [
					E('h3', { 'class': 'zont-card-title' }, [
						api.svgIcon('shield', 18),
						E('span', {}, '原厂分区备份与诊断导出')
					])
				])
			]),
			E('div', { 'class': 'zont-context-bar' }, [
				E('span', {}, [ '出厂 SN ', E('strong', { 'class': 'zont-mono' }, fac.sn || '-') ]),
				E('span', {}, [ '出厂 MAC ', E('strong', { 'class': 'zont-mono' }, fac.mac || '-') ])
			]),
			E('div', { 'class': 'zont-action-list' }, [
				actionRow('备份参数分区', '下载设备原始参数分区镜像，刷机或迁移前建议妥善留存。',
					E('button', {
						'type': 'button',
						'class': 'cbi-button cbi-button-neutral',
						'click': function(ev) { self.runBackupDownload(ev.currentTarget, 'backup-param', 'zte-pon-mtd-param.bin', '参数分区备份'); }
					}, '参数分区 (.bin)')),
				actionRow('备份校准分区', '下载光模块出厂光功率校准镜像，用于异常恢复。',
					E('button', {
						'type': 'button',
						'class': 'cbi-button cbi-button-neutral',
						'click': function(ev) { self.runBackupDownload(ev.currentTarget, 'backup-calib', 'zte-pon-mtd-calib.bin', '校准分区备份'); }
					}, '校准分区 (.bin)')),
				actionRow('导出诊断压缩包', '打包光路快照、运行事件与报文供排障分析（含身份信息，请妥善保管）。',
					E('button', {
						'type': 'button',
						'class': 'cbi-button cbi-button-action',
						'click': function(ev) { self.runBackupDownload(ev.currentTarget, 'collect-debug', 'zte-pon-debug.tar.gz', '诊断包'); }
					}, '导出 .tar.gz'))
			])
		]);

		var consoleTagEl = E('span', {}, '运行事件');
		this.outputEl = E('textarea', {
			'class': 'zont-textarea',
			'readonly': 'readonly',
			'wrap': 'off',
			'rows': '16'
		}, formatEventsText(this.eventsList));

		this.consoleWrapEl = E('div', { 'class': 'zont-console-tray', 'style': 'display:none;' }, [
			E('div', { 'class': 'zont-console-bar' }, [ consoleTagEl, E('span', {}, '只读输出') ]),
			this.outputEl
		]);

		/* Event Timeline Filter & Search Bar */
		var evFilters = [
			{ key: 'all', label: '全部事件' },
			{ key: 'link', label: '链路与状态' },
			{ key: 'proto', label: '协议与认证' },
			{ key: 'err', label: '告警与错误' }
		];
		this.eventChipEls = [];
		var evSearchInput = E('input', {
			'type': 'search',
			'class': 'zont-search-input',
			'placeholder': '搜索事件关键字…',
			'input': function(ev) {
				self.eventQuery = ev.currentTarget.value || '';
				self.renderEventsTable();
			}
		});
		var evRawBtn = E('button', {
			'type': 'button',
			'class': 'zont-btn-outline',
			'click': function() {
				self.eventRawMode = !self.eventRawMode;
				evRawBtn.textContent = self.eventRawMode ? '切换列表视图' : '切换原始文本';
				self.eventsWrapEl.style.display = self.eventRawMode ? 'none' : '';
				self.consoleWrapEl.style.display = self.eventRawMode ? '' : 'none';
			}
		}, '切换原始文本');

		var eventBarEl = E('div', { 'class': 'zont-toolbar' }, evFilters.map(function(fl) {
			var chip = E('button', {
				'type': 'button',
				'class': 'zont-filter-chip' + (self.eventFilter === fl.key ? ' is-active' : ''),
				'click': function() {
					self.eventFilter = fl.key;
					self.eventChipEls.forEach(function(c, idx) {
						c.className = 'zont-filter-chip' + (evFilters[idx].key === fl.key ? ' is-active' : '');
					});
					self.renderEventsTable();
				}
			}, fl.label);
			self.eventChipEls.push(chip);
			return chip;
		}).concat([
			E('span', { 'class': 'zont-toolbar-spacer' }),
			evSearchInput,
			evRawBtn
		]));

		this.eventsWrapEl = E('div', { 'class': 'zont-table-wrap' });
		this.renderEventsTable();

		/* OMCI / EPON OAM Packet Filter & Search Bar */
		var filters = [
			{ key: 'all', label: '全部报文' },
			{ key: 'err', label: '仅异常帧' },
			{ key: 'sec', label: '安全认证' },
			{ key: 'flow', label: '业务流映射' }
		];
		this.filterChipEls = [];
		var omciProtoSelect = E('select', {
			'class': 'zont-search-input',
			'style': 'width:auto;min-width:108px;',
			'change': function(ev) {
				self.omciProto = ev.currentTarget.value || 'all';
				self.selectedOmciIdx = null;
				self.renderOmciTable();
			}
		}, [
			E('option', { 'value': 'all' }, '全部协议'),
			E('option', { 'value': 'omci' }, 'OMCI'),
			E('option', { 'value': 'epon_oam' }, 'EPON OAM')
		]);
		var omciSearchInput = E('input', {
			'type': 'search',
			'class': 'zont-search-input',
			'placeholder': '按协议、管理实体、指令或载荷筛选…',
			'input': function(ev) {
				self.omciQuery = ev.currentTarget.value || '';
				self.selectedOmciIdx = null;
				self.renderOmciTable();
			}
		});
		var filterBarEl = E('div', { 'class': 'zont-toolbar', 'style': 'display:none;' },
			filters.map(function(fl) {
				var chip = E('button', {
					'type': 'button',
					'class': 'zont-filter-chip' + (self.omciFilter === fl.key ? ' is-active' : ''),
					'click': function() {
						self.omciFilter = fl.key;
						self.selectedOmciIdx = null;
						self.filterChipEls.forEach(function(c, idx) {
							c.className = 'zont-filter-chip' + (filters[idx].key === fl.key ? ' is-active' : '');
						});
						self.renderOmciTable();
					}
				}, fl.label);
				self.filterChipEls.push(chip);
				return chip;
			}).concat([
				E('span', { 'class': 'zont-toolbar-spacer' }),
				omciProtoSelect,
				omciSearchInput
			])
		);

		this.omciWrapEl = E('div', { 'class': 'zont-table-wrap', 'style': 'display:none;' });
		this.omciHexEl = E('div', { 'class': 'zont-hex-detail', 'style': 'display:none;' });

		var switchInspectorMode = function(mode) {
			self.activeMode = mode;
			var isOmci = mode === 'omci';
			var isEvents = mode === 'events';
			filterBarEl.style.display = isOmci ? '' : 'none';
			self.omciWrapEl.style.display = isOmci ? '' : 'none';
			if (!isOmci) self.omciHexEl.style.display = 'none';
			eventBarEl.style.display = isEvents ? '' : 'none';
			self.eventsWrapEl.style.display = (isEvents && !self.eventRawMode) ? '' : 'none';
			self.consoleWrapEl.style.display = (!isOmci && (!isEvents || self.eventRawMode)) ? '' : 'none';
		};

		var diagCard = E('div', { 'class': 'zont-card' }, [
			E('div', { 'class': 'zont-card-head' }, [
				E('div', { 'class': 'zont-card-head-left' }, [
					E('h3', { 'class': 'zont-card-title' }, [
						api.svgIcon('terminal', 18),
						E('span', {}, '抓包与运行事件')
					])
				])
			]),
			E('div', { 'class': 'zont-toolbar' }, [
				E('button', {
					'type': 'button',
					'class': 'cbi-button cbi-button-action',
					'click': function(ev) {
						var b = ev.currentTarget;
						b.disabled = true;
						self.omciData = null;
						self.selectedOmciIdx = null;
						switchInspectorMode('omci');
						dom.content(self.omciWrapEl, E('div', { 'class': 'zont-empty' }, '正在读取抓包缓冲区…'));
						api.execMgrJson('capture-omci-json').then(function(d) {
							if (!d || !Array.isArray(d.frames)) throw new Error('报文格式异常');
							self.omciData = d;
							self.renderOmciTable();
						}).catch(function(err) {
							dom.content(self.omciWrapEl, E('div', { 'class': 'zont-empty zont-err' },
								'抓取失败：' + (err && err.message ? err.message : String(err))));
						}).then(function() { b.disabled = false; });
					}
				}, epon ? 'OAM 抓包分析' : 'OMCI 抓包分析'),
				E('button', {
					'type': 'button',
					'class': 'cbi-button cbi-button-neutral',
					'click': function(ev) {
						var b = ev.currentTarget;
						b.disabled = true;
						switchInspectorMode('events');
						consoleTagEl.textContent = '运行事件';
						api.execMgr('events').then(function(raw) {
							self.eventsList = parseEvents(raw);
							self.outputEl.value = formatEventsText(self.eventsList);
							self.renderEventsTable();
						}).catch(function(err) {
							self.eventsList = [];
							self.outputEl.value = '读取失败：' + (err && err.message ? err.message : String(err));
							self.renderEventsTable();
						}).then(function() { b.disabled = false; });
					}
				}, '运行事件'),
				E('button', {
					'type': 'button',
					'class': 'cbi-button cbi-button-neutral',
					'click': function(ev) {
						var b = ev.currentTarget;
						b.disabled = true;
						switchInspectorMode('console');
						consoleTagEl.textContent = '底层快照';
						self.outputEl.value = '正在读取光口与网络底层快照…';
						api.execMgr('hw-regs').then(function(txt) {
							self.outputEl.value = txt || '(无输出)';
						}).catch(function(err) {
							self.outputEl.value = '读取失败：' + (err && err.message ? err.message : String(err));
						}).then(function() { b.disabled = false; });
					}
				}, '底层快照'),
				hasFttr ? E('button', {
					'type': 'button',
					'class': 'cbi-button cbi-button-neutral',
					'click': function(ev) {
						var b = ev.currentTarget;
						b.disabled = true;
						switchInspectorMode('console');
						consoleTagEl.textContent = '下联计数器';
						self.outputEl.value = '正在读取下联光口计数器快照…';
						api.execMiniOltCounters().then(function(txt) {
							self.outputEl.value = txt || '(无输出)';
						}).catch(function(err) {
							self.outputEl.value = '计数器读取失败：' + (err && err.message ? err.message : String(err));
						}).then(function() { b.disabled = false; });
					}
				}, '下联计数器') : '',
				E('span', { 'class': 'zont-toolbar-spacer' }),
				E('button', {
					'type': 'button',
					'class': 'zont-btn-outline',
					'click': function() {
						var txt = self.activeMode === 'omci'
							? (self.omciWrapEl.innerText || '')
							: (self.outputEl.value || '');
						copyText(txt).then(function() {
							api.notify('info', '诊断内容已复制到剪贴板。');
						}).catch(function(err) {
							api.notify('error', '复制失败：' + (err && err.message ? err.message : String(err)));
						});
					}
				}, '复制输出')
			]),
			filterBarEl,
			eventBarEl,
			this.omciWrapEl,
			this.omciHexEl,
			this.eventsWrapEl,
			this.consoleWrapEl
		]);

		return E('div', { 'class': 'zont-page' }, [
			headerEl,
			this.loadError ? E('div', { 'class': 'alert-message error' }, '设备信息读取异常：' + this.loadError) : '',
			E('div', { 'class': 'zont-grid-2' }, [ actionCard, backupCard ]),
			this.renderMiniOltControlCard(fttr, minioltCli),
			diagCard
		]);
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
