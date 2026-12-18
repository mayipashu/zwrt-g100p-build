'use strict';
'require baseclass';
'require rpc';

var SNOOZE_KEY = 'ferroos_ota_snooze_until';
var IGNORED_VER_KEY = 'ferroos_ota_ignored_ver';
var SNOOZE_MS = 6 * 3600 * 1000;
var STALE_CHECK_SEC = 15 * 60;
var MODAL_ID = 'ferroosOtaNotifyDialog';
var BADGE_ID = 'ferroosOtaTopBadge';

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

function luciUrl(path) {
	if (typeof L !== 'undefined' && typeof L.url === 'function')
		return L.url(path);
	return '/cgi-bin/luci/' + String(path || '').replace(/^\/+/, '');
}

function normalizeVer(raw) {
	var s = String(raw || '').trim().replace(/^v/i, '');
	return s && s !== '--' ? s : '';
}

function el(tag, attrs, children) {
	var node = document.createElement(tag);
	if (attrs) {
		var keys = Object.keys(attrs);
		for (var i = 0; i < keys.length; i++) {
			var k = keys[i];
			var v = attrs[k];
			if (v == null || v === false)
				continue;
			if (k === 'className' || k === 'class')
				node.className = String(v);
			else if (k === 'text')
				node.textContent = String(v);
			else if (k === 'style' && typeof v === 'object') {
				var sk = Object.keys(v);
				for (var s = 0; s < sk.length; s++)
					node.style[sk[s]] = v[sk[s]];
			} else if (k.indexOf('on') === 0 && typeof v === 'function')
				node.addEventListener(k.slice(2).toLowerCase(), v);
			else
				node.setAttribute(k, v === true ? '' : String(v));
		}
	}
	if (children != null) {
		var list = Array.isArray(children) ? children : [ children ];
		for (var c = 0; c < list.length; c++) {
			var item = list[c];
			if (item == null || item === false)
				continue;
			if (typeof item === 'string' || typeof item === 'number')
				node.appendChild(document.createTextNode(String(item)));
			else
				node.appendChild(item);
		}
	}
	return node;
}

function readStorage(key) {
	try {
		if (typeof window !== 'undefined' && window.localStorage)
			return window.localStorage.getItem(key);
	} catch (e) {}
	return null;
}

function writeStorage(key, val) {
	try {
		if (typeof window !== 'undefined' && window.localStorage)
			window.localStorage.setItem(key, String(val));
	} catch (e) {}
}

function isLoginOrUnauth() {
	if (typeof document === 'undefined' || !document.body)
		return true;
	if (document.getElementById('zwrtLoginForm'))
		return true;
	if (document.querySelector && document.querySelector('input[name="luci_password"]'))
		return true;
	if (typeof L !== 'undefined' && L.env && L.env.sessionid === '')
		return true;
	return false;
}

function isOtaDialogOpen() {
	if (typeof document === 'undefined')
		return false;
	var homeDlg = document.getElementById('otaDialog');
	if (homeDlg && (homeDlg.open || homeDlg.hasAttribute('open')))
		return true;
	var notifyDlg = document.getElementById(MODAL_ID);
	if (notifyDlg && (notifyDlg.open || notifyDlg.hasAttribute('open')))
		return true;
	return false;
}

function getOtaPhase(o) {
	return String((o && (o.phase || (o.state && o.state.phase))) || 'idle');
}

function isCheckStale(o) {
	if (!o || o.ok === false || o.available === false)
		return false;
	if (o.config && o.config.enabled === false)
		return false;
	var ph = getOtaPhase(o);
	if (ph === 'downloading' || ph === 'verifying' || ph === 'flashing')
		return false;
	var chk = o.check;
	if (!chk || !chk.checked_at)
		return true;
	var nowSec = Math.floor(Date.now() / 1000);
	var checkedAt = Number(chk.checked_at) || 0;
	if (nowSec > 1735689600 && (checkedAt > nowSec || (nowSec - checkedAt) >= STALE_CHECK_SEC))
		return true;
	return false;
}

function isEligibleUpdate(o) {
	if (!o || o.ok === false || o.available === false)
		return false;
	if (o.config && o.config.enabled === false)
		return false;
	var ph = getOtaPhase(o);
	if (ph === 'downloading' || ph === 'verifying' || ph === 'flashing')
		return false;
	var chk = (o.check && typeof o.check === 'object') ? o.check : {};
	var hasUpdate = o.update_available === true || chk.update_available === true;
	var latestVer = normalizeVer(o.latest_version || chk.latest_version);
	if (!hasUpdate || !latestVer)
		return false;
	if (chk.board_supported === false || chk.compat_matched === false || chk.min_version_ok === false)
		return false;
	if (chk.ram_guard && chk.ram_guard.enough_ram === false)
		return false;
	return true;
}

function isSuppressedFor(latestVer) {
	var ignored = normalizeVer(readStorage(IGNORED_VER_KEY));
	if (ignored && ignored === latestVer)
		return true;
	var snoozeUntil = Number(readStorage(SNOOZE_KEY) || 0);
	if (isFinite(snoozeUntil) && snoozeUntil > Date.now())
		return true;
	return false;
}

function openUpgradePage() {
	if (typeof window !== 'undefined' && typeof window.__zwrtOpenOta === 'function') {
		window.__zwrtOpenOta();
		return;
	}
	if (typeof window !== 'undefined' && window.location)
		window.location.href = luciUrl('admin/zwrt-home') + '#ota';
}

function closeModal(dlg) {
	if (!dlg)
		return;
	if (typeof dlg.close === 'function' && dlg.open)
		dlg.close();
	else {
		dlg.removeAttribute('open');
		dlg.open = false;
	}
	if (dlg.parentNode)
		dlg.parentNode.removeChild(dlg);
}

function ensureTopBadge(latestVer) {
	if (typeof document === 'undefined' || !document.getElementById)
		return;
	if (document.getElementById('zwrt-home-root') || document.getElementById('otaPill'))
		return;
	var host = document.getElementById('indicators');
	if (!host)
		return;
	var existing = document.getElementById(BADGE_ID);
	var label = '新版 v' + latestVer;
	if (existing) {
		existing.textContent = label;
		return;
	}
	var btn = el('button', {
		type: 'button',
		id: BADGE_ID,
		'aria-label': '发现新版本 ' + label + '，前往固件升级',
		style: {
			display: 'inline-flex',
			alignItems: 'center',
			gap: '6px',
			padding: '4px 10px',
			marginRight: '6px',
			borderRadius: '9999px',
			border: '1px solid #c2d7ff',
			background: '#e9f1ff',
			color: '#1464f7',
			fontSize: '12px',
			fontWeight: '600',
			cursor: 'pointer',
			lineHeight: '1.3'
		},
		text: label,
		onClick: openUpgradePage
	});
	host.appendChild(btn);
}

function showUpdateModal(o) {
	if (typeof document === 'undefined' || !document.body || isOtaDialogOpen())
		return;
	var chk = (o && o.check && typeof o.check === 'object') ? o.check : {};
	var curVer = normalizeVer(o.current_version || (o.device && o.device.current_version)) || '--';
	var latestVer = normalizeVer(o.latest_version || chk.latest_version);
	if (!latestVer)
		return;
	var notes = String(chk.notes || chk.release_notes || chk.summary || '检测到新版本固件，包含稳定性与性能优化，建议前往固件升级页面查看详情。');

	var dlg = el('dialog', {
		id: MODAL_ID,
		'aria-labelledby': 'ferroosOtaNotifyTitle',
		style: {
			padding: '0',
			border: '1px solid #e3e9f2',
			borderRadius: '18px',
			maxWidth: '460px',
			width: 'calc(100vw - 32px)',
			background: '#ffffff',
			color: '#141d31',
			boxShadow: '0 20px 50px rgba(20, 29, 49, 0.18)',
			fontFamily: '-apple-system, BlinkMacSystemFont, "SF Pro Text", "PingFang SC", "Microsoft YaHei", sans-serif'
		}
	});

	var topBar = el('div', {
		style: {
			display: 'flex',
			alignItems: 'center',
			justifyContent: 'space-between',
			padding: '18px 20px 12px',
			borderBottom: '1px solid #e9eef4'
		}
	}, [
		el('h2', {
			id: 'ferroosOtaNotifyTitle',
			text: '发现 FerroOS 新版本',
			style: { margin: '0', fontSize: '17px', fontWeight: '680', color: '#141d31' }
		}),
		el('button', {
			type: 'button',
			'aria-label': '关闭',
			text: '×',
			style: {
				border: '0',
				background: 'transparent',
				fontSize: '20px',
				lineHeight: '1',
				color: '#586880',
				cursor: 'pointer',
				padding: '2px 6px'
			},
			onClick: function() { closeModal(dlg); }
		})
	]);

	var verRow = el('div', {
		style: {
			display: 'flex',
			alignItems: 'center',
			gap: '10px',
			padding: '12px 14px',
			borderRadius: '12px',
			background: '#f4f7fb',
			border: '1px solid #e3e9f2',
			marginBottom: '12px',
			fontVariantNumeric: 'tabular-nums'
		}
	}, [
		el('span', { text: curVer === '--' ? '--' : ('v' + curVer), style: { fontSize: '15px', fontWeight: '600', color: '#43516a' } }),
		el('span', { text: '\u2192', style: { color: '#5b6b82', fontWeight: '600' } }),
		el('span', { text: 'v' + latestVer, style: { fontSize: '16px', fontWeight: '700', color: '#1464f7' } })
	]);

	var notesBox = el('div', {
		text: notes,
		style: {
			fontSize: '13px',
			lineHeight: '1.6',
			color: '#43516a',
			whiteSpace: 'pre-wrap',
			wordBreak: 'break-word',
			maxHeight: '180px',
			overflowY: 'auto',
			marginBottom: '18px'
		}
	});

	var actions = el('div', {
		style: {
			display: 'flex',
			flexWrap: 'wrap',
			justifyContent: 'flex-end',
			gap: '8px'
		}
	}, [
		el('button', {
			type: 'button',
			text: '忽略此版本',
			style: {
				padding: '8px 12px',
				borderRadius: '10px',
				border: '1px solid #e3e9f2',
				background: '#ffffff',
				color: '#586880',
				fontSize: '13px',
				fontWeight: '550',
				cursor: 'pointer'
			},
			onClick: function() {
				writeStorage(IGNORED_VER_KEY, latestVer);
				closeModal(dlg);
			}
		}),
		el('button', {
			type: 'button',
			text: '稍后提醒',
			style: {
				padding: '8px 14px',
				borderRadius: '10px',
				border: '1px solid #ced8e6',
				background: '#f4f7fb',
				color: '#141d31',
				fontSize: '13px',
				fontWeight: '560',
				cursor: 'pointer'
			},
			onClick: function() {
				writeStorage(SNOOZE_KEY, Date.now() + SNOOZE_MS);
				closeModal(dlg);
			}
		}),
		el('button', {
			type: 'button',
			text: '立即前往升级',
			style: {
				padding: '8px 16px',
				borderRadius: '10px',
				border: '1px solid #1464f7',
				background: '#1464f7',
				color: '#ffffff',
				fontSize: '13px',
				fontWeight: '600',
				cursor: 'pointer'
			},
			onClick: function() {
				closeModal(dlg);
				openUpgradePage();
			}
		})
	]);

	dlg.appendChild(topBar);
	dlg.appendChild(el('div', { style: { padding: '16px 20px 20px' } }, [ verRow, notesBox, actions ]));
	document.body.appendChild(dlg);

	if (typeof dlg.showModal === 'function') {
		try {
			dlg.showModal();
		} catch (e) {
			dlg.setAttribute('open', '');
			dlg.open = true;
		}
	} else {
		dlg.setAttribute('open', '');
		dlg.open = true;
	}
}

return baseclass.extend({
	__init__: function() {
		this._checked = false;
		this._bgTriggered = false;
		this._recheckTimer = null;

		if (isLoginOrUnauth())
			return;

		var self = this;
		if (typeof document !== 'undefined' && document.hidden) {
			var onVis = function() {
				if (!document.hidden && !self._checked) {
					document.removeEventListener('visibilitychange', onVis);
					self.checkAndNotify();
				}
			};
			document.addEventListener('visibilitychange', onVis);
			return;
		}
		this.checkAndNotify();
	},

	handleStatus: function(res) {
		if (!res || typeof res !== 'object')
			return;
		if (isEligibleUpdate(res)) {
			var chk = (res.check && typeof res.check === 'object') ? res.check : {};
			var latestVer = normalizeVer(res.latest_version || chk.latest_version);
			if (latestVer) {
				ensureTopBadge(latestVer);
				if (!isSuppressedFor(latestVer) && !(typeof document !== 'undefined' && document.hidden))
					showUpdateModal(res);
			}
			return;
		}
		if (!this._bgTriggered && isCheckStale(res)) {
			this._bgTriggered = true;
			var self = this;
			Promise.resolve().then(function() {
				return callOtaCheck(false, true, null);
			}).catch(function() { return null; }).then(function() {
				if (typeof setTimeout === 'function') {
					self._recheckTimer = setTimeout(function() {
						if (typeof document !== 'undefined' && document.hidden)
							return;
						Promise.resolve(callOtaStatus()).then(function(fresh) {
							self.handleStatus(fresh);
						}).catch(function() {});
					}, 4500);
				}
			});
		}
	},

	checkAndNotify: function() {
		if (this._checked || isLoginOrUnauth())
			return Promise.resolve();
		this._checked = true;
		var self = this;
		return Promise.resolve().then(function() {
			return callOtaStatus();
		}).then(function(res) {
			self.handleStatus(res);
		}).catch(function() {});
	}
});
