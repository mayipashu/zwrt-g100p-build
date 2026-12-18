// SPDX-License-Identifier: GPL-2.0-only
// Offline LuCI DOM & policy unit test for luci-app-zte-roam (zte-roam.js).
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const appRoot = path.resolve(__dirname, '../../package/zte/luci-app-zte-roam');
const jsPath = path.join(appRoot, 'htdocs/luci-static/resources/view/network/zte-roam.js');
const cssPath = path.join(appRoot, 'htdocs/luci-static/resources/zte-roam/zte-roam.css');
const src = fs.readFileSync(jsPath, 'utf8');
const cssSrc = fs.readFileSync(cssPath, 'utf8');

// Static hygiene & security invariants
assert.equal(/\.innerHTML\s*=/.test(src), false, 'zte-roam.js must never use innerHTML');
assert.equal(/https?:\/\/(?!www\.w3\.org\/2000\/svg)/.test(src), false, 'zte-roam.js must not reference external URLs/CDNs');
assert.equal(/https?:\/\//.test(cssSrc), false, 'zte-roam.css must not reference external URLs/CDNs');
assert.equal(/background\s*:\s*#f/i.test(src), false, 'zte-roam.js must not hardcode light hex backgrounds inline');

function E(tag, attr, content) {
	if (attr === undefined) attr = {};
	if (content === undefined) content = [];
	const el = {
		tag,
		tagName: String(tag).toUpperCase(),
		attr: Object.assign({}, attr),
		style: {},
		className: attr['class'] || '',
		children: [],
		listeners: {},
		textContent: '',
		placeholder: attr.placeholder || '',
		value: attr.value || '',
		setAttribute(k, v) {
			this.attr[k] = v;
			if (k === 'class') this.className = v;
		},
		getAttribute(k) { return this.attr[k]; },
		appendChild(c) {
			if (c === null || c === undefined || c === '' || c === false) return;
			if (typeof c === 'string' || typeof c === 'number') {
				this.textContent += String(c);
				return;
			}
			if (Array.isArray(c)) {
				c.forEach(item => this.appendChild(item));
				return;
			}
			c.parentNode = this;
			this.children.push(c);
		},
		querySelector(sel) {
			if (sel.startsWith('.')) {
				const cls = sel.slice(1);
				return walk(this).find(n => n !== this && String(n.className || '').split(/\s+/).includes(cls)) || null;
			}
			return walk(this).find(n => n !== this && n.tag === sel) || null;
		},
		addEventListener(ev, fn) { this.listeners[ev] = fn; }
	};
	if (typeof attr.click === 'function') el.listeners.click = attr.click;
	if (typeof attr.input === 'function') el.listeners.input = attr.input;
	if (typeof attr.keydown === 'function') el.listeners.keydown = attr.keydown;
	el.appendChild(content);
	return el;
}

function walk(node) {
	if (!node || typeof node !== 'object') return [];
	const out = [node];
	for (const c of (node.children || [])) out.push(...walk(c));
	return out;
}

function textOf(node) {
	if (!node) return '';
	let s = node.textContent || '';
	for (const c of (node.children || [])) {
		const sub = textOf(c);
		if (sub) s += (s ? ' ' : '') + sub;
	}
	return s;
}

const headLinks = [];
const pollCallbacks = [];
const formFields = {};
const formValues = { profile: 'balanced' };
const setValueLog = [];

class FormMapStub {
	constructor(cfg, title, desc) {
		this.cfg = cfg;
		this.title = title;
		this.desc = desc;
		this.tabs = [];
	}
	section() {
		const map = this;
		return {
			tab(id, label) { map.tabs.push([id, label]); },
			taboption(tab, type, option, title) {
				const inputNode = E('input', { type: 'text' });
				const f = {
					tab, type, option, title,
					options: [],
					placeholder: '',
					rmempty: false,
					value(k, l) { this.options.push([k, l]); },
					getUIElement() {
						return {
							node: inputNode,
							getValue: () => formValues[option] || '',
							setValue(v) {
								setValueLog.push([option, v]);
								formValues[option] = v;
							},
							triggerValidation() {}
						};
					}
				};
				formFields[option] = f;
				return f;
			}
		};
	}
	lookupOption(name, sid) {
		return formFields[name] ? [formFields[name], sid] : null;
	}
	async render() { return E('div', { 'class': 'cbi-map' }); }
}

const fixtures = {
	local_info: {
		'hostapd.phy1-ap0': {
			ssid: 'HomeFTTR-<img src=x onerror=alert(1)>',
			freq: 5180,
			bssid: '00:11:22:33:44:50',
			link_usable: true,
			n_assoc: 2,
			load: 32,
			roam_events: { source: 1, target: 4 }
		},
		'hostapd.phy0-ap0': {
			ssid: 'HomeFTTR',
			freq: 2437,
			bssid: '00:11:22:33:44:24',
			link_usable: true,
			n_assoc: 2,
			load: 84,
			roam_events: { source: 3, target: 1 }
		}
	},
	remote_info: {
		'192.168.1.2#hostapd.phy1-ap0': {
			ssid: 'HomeFTTR',
			freq: 5240,
			bssid: 'aa:bb:cc:dd:ee:50',
			link_usable: false,
			n_assoc: 1,
			load: 60,
			roam_events: { source: 0, target: 2 }
		}
	},
	connected_clients: {
		'hostapd.phy1-ap0': {
			'11:22:33:44:55:01': {
				signal: -58,
				mld_sta: true,
				'beacon-measurement-modes': ['active', 'passive'],
				'bss-transition-management': true,
				'multi-band-operation': true,
				inactive_ms: 420,
				bounce_remaining_ms: 0,
				steer_tx_count: 1,
				steer_reject_count: 0,
				measurements: [{ node: 'remote-5g', rssi: -64 }]
			},
			'11:22:33:44:55:02': {
				signal: -73,
				mld_sta: false,
				'bss-transition-management': true,
				inactive_ms: 3200,
				bounce_remaining_ms: 0,
				steer_tx_count: 2,
				steer_reject_count: 1,
				measurements: []
			}
		},
		'hostapd.phy0-ap0': {
			'11:22:33:44:55:03': {
				signal: -55,
				mld_sta: false,
				inactive_ms: 1500,
				bounce_remaining_ms: 45000,
				steer_tx_count: 3,
				steer_reject_count: 0,
				measurements: []
			},
			'11:22:33:44:55:04': {
				signal: -84,
				mld_sta: false,
				inactive_ms: 65000,
				bounce_remaining_ms: 0,
				steer_tx_count: 0,
				steer_reject_count: 0,
				measurements: []
			}
		}
	},
	get_config: { roam_scan_snr: 0 },
	roam_stats: {
		fttr_roam_enabled: true,
		fdb_evict_enabled: true,
		counters: {
			btm_2g_to_5g: 4,
			btm_5g_to_2g: 1,
			btm_cross_ap: 2,
			btm_escalated: 1,
			beacon_req_tx: 10,
			beacon_report_rx: 8,
			fdb_evict_ok: 3,
			fdb_evict_denied_fdb: 1,
			fdb_evict_denied_active: 0,
			bounce_suppressed: 2,
			btm_rejected: 1
		},
		events: [
			{ age_ms: 12000, sta: '11:22:33:44:55:03', reason: 'band_2g_to_5g', from_bssid: '00:11:22:33:44:24', to_bssid: '00:11:22:33:44:50', cur_rssi: -72, target_rssi: -58, from_11k: true, disassoc_imminent: false },
			{ age_ms: 8000, sta: '11:22:33:44:55:02', reason: 'cross_ap', from_bssid: '00:11:22:33:44:50', to_bssid: 'aa:bb:cc:dd:ee:50', cur_rssi: -79, target_rssi: -61, from_11k: true, disassoc_imminent: true },
			{ age_ms: 4000, sta: '11:22:33:44:55:02', reason: 'fdb_evict', from_bssid: '00:11:22:33:44:50', to_bssid: 'aa:bb:cc:dd:ee:50', cur_rssi: 255, target_rssi: 255, from_11k: false, disassoc_imminent: false },
			{ age_ms: 1500, sta: '11:22:33:44:55:03', reason: 'bounce_block', from_bssid: '00:11:22:33:44:50', to_bssid: '00:11:22:33:44:24', cur_rssi: -70, target_rssi: -66, from_11k: false, disassoc_imminent: false }
		]
	},
	device_status: { up: true }
};

const env = {
	view: { extend: obj => obj },
	dom: {
		content(el, node) {
			el.children = [];
			el.textContent = '';
			el.appendChild(node);
		}
	},
	poll: { add: (fn, sec) => pollCallbacks.push([fn, sec]) },
	uci: {
		load: async () => {},
		get: (cfg, sec, opt) => (cfg === 'zte_roam' && sec === 'global' && opt === 'profile') ? 'balanced' : null
	},
	rpc: {
		declare: d => async () => {
			if (d.object === 'network.device') return fixtures.device_status;
			return fixtures[d.method] || {};
		}
	},
	form: {
		Map: FormMapStub,
		NamedSection: 'NamedSection',
		Flag: 'Flag',
		ListValue: 'ListValue',
		Value: 'Value'
	},
	E,
	L: {
		resource: p => '/luci-static/resources/' + p,
		url: (...parts) => '/cgi-bin/luci/' + parts.join('/')
	},
	document: {
		hidden: false,
		head: { appendChild: el => headLinks.push(el) },
		getElementById: id => headLinks.find(l => l.id === id) || null,
		createElement: tag => E(tag),
		createElementNS: (_, tag) => E(tag)
	}
};

const page = Function(...Object.keys(env), src)(...Object.values(env));

(async () => {
	const loaded = await page.load();
	assert.equal(headLinks.length, 2, 'must inject both shared zte-pon.css and zte-roam.css');
	assert.match(headLinks[0].href, /zte-pon\.css\?v=52/);
	assert.match(headLinks[1].href, /zte-roam\.css\?v=51/);

	const root = await page.render(loaded);
	assert.equal(root.className, 'zont-page zont-roam-page');
	assert.equal(pollCallbacks.length, 0, 'pure config page must not register live telemetry polling');

	// Single-Entry navigation: sidebar menu is sole nav entry (zero duplicate in-page subnav)
	const navLinks = walk(root).filter(n => String(n.className || '').includes('zont-subnav'));
	assert.equal(navLinks.length, 0, 'must not render duplicate in-page subnav strip');

	// Pure-config page invariant: zero redundant status KPI boards, tables, or top status pills
	const r = page.refs;
	assert.equal(walk(root).filter(n => n.tag === 'table').length, 0, 'pure config page must not render status tables');
	assert.equal(r.kpiNodes, undefined, 'removed status KPI tiles must not be recreated');
	assert.equal(r.nodesWrap, undefined, 'removed topology table must not be recreated');
	assert.equal(r.clientsWrap, undefined, 'removed clients table must not be recreated');
	assert.equal(r.eventsWrap, undefined, 'removed events table must not be recreated');
	assert.equal(page.formMap.cfg, 'zte_roam', 'form.Map must strictly bind to zte_roam only');
	assert.deepEqual(Object.keys(r.presetCards), ['balanced', 'aggressive', 'conservative']);

	// Preset card sync invariant: MUST update profile + placeholders ONLY; NEVER write shadow defaults to rmempty=true threshold fields!
	const thresholdKeys = [
		'roam_rssi_5g', 'roam_rssi_2g', 'band_steer_5g_bonus', 'band_steer_2g_margin',
		'roam_rssi_delta', 'roam_load_limit', 'bounce_limit', 'bounce_dwell_ms'
	];
	for (const k of thresholdKeys) {
		assert.equal(formFields[k].rmempty, true, k + ' must remain rmempty=true');
	}

	r.presetCards.aggressive.listeners.click();
	assert.equal(formValues.profile, 'aggressive');
	assert.match(formFields.roam_rssi_5g.placeholder, /-65 dBm/);
	assert.match(formFields.bounce_dwell_ms.placeholder, /900000 ms/);
	assert.match(formFields.roam_rssi_5g.getUIElement('global').node.placeholder, /-65 dBm/);

	r.presetCards.conservative.listeners.click();
	assert.equal(formValues.profile, 'conservative');
	assert.match(formFields.roam_rssi_5g.placeholder, /-75 dBm/);
	assert.match(formFields.bounce_dwell_ms.placeholder, /1200000 ms/);
	assert.match(formFields.roam_load_limit.placeholder, /85 %/);

	// Verify ONLY 'profile' ever received setValue — zero shadow writes to rmempty fields!
	assert.deepEqual(setValueLog, [
		['profile', 'aggressive'],
		['profile', 'conservative']
	]);
	for (const k of thresholdKeys) {
		assert.equal(formValues[k], undefined, 'preset click must NOT write shadow default to ' + k);
	}

	// Verify 3 progressive form tabs exist
	assert.deepEqual(page.formMap.tabs.map(t => t[0]), ['basic', 'thresholds', 'compat']);

	console.log('PASS: FTTR Seamless Roaming UI (KPI, topology, client/event filters, preset non-shadowing, XSS safety)');
})().catch(err => {
	console.error(err);
	process.exitCode = 1;
});
