'use strict';
// LuCI view with offline RPC and form fixtures, run with node tests/accel/test_view.js.
const assert = require('node:assert/strict');
const path = require('node:path');
const fs = require('node:fs');
const src = fs.readFileSync(path.resolve(__dirname,
	'../../package/zte/luci-app-zte-sqm/htdocs/luci-static/resources/view/network/zte-sqm.js'), 'utf8');
const acl = JSON.parse(fs.readFileSync(path.resolve(__dirname,
	'../../package/zte/luci-app-zte-sqm/root/usr/share/rpcd/acl.d/luci-app-zte-sqm.json'), 'utf8'))['luci-app-zte-sqm'];
const calls = [], notices = [], confirms = [];
let config = { enabled: '1' }, sqm = { available: false };
let data = {}, lowlat = null, diagStatus = null, diagRunResult = null, hostHints = {};
let edits = {}, results = [], changes = {}, fields, vipFields, inFlight = false;
let writable = true, confirmAccept = true;
let macSections = {};
const api = {
	async exec_direct(cmd) { return cmd.endsWith('status') ? data : sqm; },
	async exec(cmd, args) {
		const fullCmd = [cmd, ...args].join(' ');
		if (args[0] === 'status') {
			if (cmd === '/usr/sbin/zte-lowlat') {
				assert.deepEqual(acl.read.file[fullCmd], ['exec']);
				return lowlat ? { code: 0, stdout: JSON.stringify(lowlat) } : { code: 1 };
			}
			if (cmd === '/usr/sbin/zte-diag') {
				assert.deepEqual(acl.read.file[fullCmd], ['exec']);
				return diagStatus ? { code: 0, stdout: JSON.stringify(diagStatus) } : { code: 1 };
			}
			return { code: 1 };
		}
		assert.equal(inFlight, false, 'parallel setters');
		if (cmd === '/usr/sbin/zte-lowlat' || cmd === '/usr/sbin/zte-diag' || cmd === '/usr/sbin/zte-wifi7') {
			assert.deepEqual(acl.write.file[fullCmd], ['exec'], 'missing write ACL for ' + fullCmd);
			assert.equal(acl.read.file[fullCmd], undefined, 'mutating/active cmd must not be in read ACL: ' + fullCmd);
		}
		inFlight = true;
		calls.push(args.join(' '));
		await Promise.resolve();
		inFlight = false;
		if (cmd === '/usr/sbin/zte-diag' && args[0] === 'run')
			return diagRunResult || { code: 1, stdout: '' };
		return results.shift() || { code: 0, stdout: '{"ok":true}' };
	}
};
const form = {
	NamedSection: 'NamedSection',
	TableSection: 'TableSection',
	Flag: 'Flag',
	Value: 'Value',
	ListValue: 'ListValue',
	DummyValue: 'DummyValue',
	DynamicList: 'DynamicList',
	Map: class {
		constructor() { fields = {}; vipFields = {}; }
		section(cls, stype) {
			if (cls === form.TableSection && stype === 'mac_policy') {
				return {
					option(type, name) {
						return vipFields[name] = {
							option: name,
							choices: {},
							deps: [],
							value(k, v) { this.choices[k] = v; },
							depends(k, v) { this.deps.push([k, v]); },
							formvalue(sid) { return (macSections[sid] || {})[name]; }
						};
					}
				};
			}
			return {
				tab() {},
				taboption(tab, type, name) {
					return fields[name] = {
						option: name,
						choices: {},
						value(k, v) { this.choices[k] = v; },
						formvalue() { return config[name]; }
					};
				}
			};
		}
		async render() { return { tag: 'div', children: [] }; }
		async save(cb) {
			for (const key in edits) fields[key].write('wan', edits[key]);
			if (cb) cb();
		}
		reset() {}
	}
};
const stubs = {
	E: (tag, props, children) => ({ tag, props, children }),
	view: { extend: obj => obj }, L: { resource: s => s, hasViewPermission: () => writable },
	window: { confirm: msg => { confirms.push(msg); return confirmAccept; } },
	document: { createTextNode: s => ({ textNode: s }), createElementNS: () => ({ appendChild() {}, setAttribute() {} }) },
	fs: api, dom: { content() {} }, form, widgets: {},
	rpc: {
		declare: spec => {
			if (spec && spec.object === 'uci' && spec.method === 'commit')
				return async cfg => calls.push('commit ' + cfg);
			if (spec && spec.object === 'luci-rpc' && spec.method === 'getHostHints')
				return async () => hostHints;
			return async () => ({});
		}
	},
	uci: {
		load: async () => {},
		changes: async () => changes,
		get: (_, sid, name) => {
			if (sid !== 'wan' && macSections[sid])
				return name ? macSections[sid][name] : macSections[sid];
			return name ? config[name] : config;
		}
	},
	ui: { createHandlerFn() {}, changes: { init() {} },
		addNotification: (_, el, type) => notices.push([type, el.children]) }
};
const newPage = () => Function(...Object.keys(stubs), src)(...Object.values(stubs));
const page = newPage();
const text = node => JSON.stringify(node);
(async () => {
	await page.render({ npu: {}, sqm: {} });
	// Pure-config page: removed status display boards must not be present
	assert.equal(page.buildHeaderBadges, undefined);
	assert.equal(page.buildLiveStatusNode, undefined);
	assert.equal(page.buildLinkStatus, undefined);
	assert.equal(page.buildWifiStatus, undefined);
	assert.equal(fields._live_queues, undefined);
	assert.equal(fields._hw_summary, undefined);
	assert.equal(fields._npu_offload, undefined);
	assert.equal(fields.enabled.default, '0');
	assert.equal(fields.autorate.default, '0');
	assert.equal(fields.enable_custom_oaf.default, '1');
	assert.match(fields.trust_dscp.choices['1'], /仅信任白名单/);
	assert.match(fields.trust_dscp.choices['2'], /所有内网/);
	assert.deepEqual(Object.keys(fields.profile.choices), ['smart', 'balanced']);
	assert.deepEqual(Object.keys(fields.ds_bt_mode.choices), ['auto', 'police', 'software', 'off']);
	assert.deepEqual(Object.keys(fields.sensitivity.choices), ['conservative', 'medium', 'high']);
	assert.equal(Object.keys(fields.wan_weights.choices).length, 4);
	for (const weights of Object.keys(fields.wan_weights.choices))
		assert.equal(fields.wan_weights.validate('wan', weights), true);
	for (const weights of ['1 2 3', '0 1 2 3 4 5 6 7', '1 2 3 4 5 6 7 262144'])
		assert.notEqual(fields.wan_weights.validate('wan', weights), true);
	assert.notEqual(fields.upload.validate('wan', '63'), true);
	assert.equal(fields.upload.validate('wan', '0'), true);
	assert.equal(fields.autorate_reflectors.placeholder, '223.5.5.5 119.29.29.29 114.114.114.114');
	assert.equal(src.includes('1.1.1.1'), false, 'zte-sqm.js must not contain hardcoded 1.1.1.1');
	assert.equal(fields.autorate_inc_ms.datatype, 'range(1,500)');
	assert.equal(fields.autorate_dec_ms.datatype, 'range(1,1000)');
	config = { enabled: '1', autorate: '1', upload: '0', download: '0',
		autorate_inc_ms: '10', autorate_dec_ms: '12',
		autorate_max_pct: '105', autorate_min_pct: '80',
		ds_bt_mode: 'strict', profile: 'esports', sensitivity: 'low' };
	assert.equal(fields.autorate_inc_ms.validate('wan', '10'), true);
	assert.notEqual(fields.autorate_inc_ms.validate('wan', '15'), true);
	assert.equal(fields.autorate_dec_ms.validate('wan', '12'), true);
	assert.notEqual(fields.autorate_dec_ms.validate('wan', '8'), true);
	const standbyBanner = fields._autorate_standby_note.renderWidget();
	assert.match(standbyBanner.textContent, /带宽上限均为 0.*待机/);
	delete config.autorate;
	assert.equal(fields.profile.cfgvalue('wan'), 'smart');
	assert.equal(fields.ds_bt_mode.cfgvalue('wan'), 'auto');
	assert.equal(fields.sensitivity.cfgvalue('wan'), 'medium');
	assert.equal(fields.autorate_max_pct.cfgvalue('wan'), '105');
	assert.equal(fields.autorate_max_pct.placeholder, '105');
	assert.equal(fields.autorate_max_pct.datatype, 'range(10,120)');
	assert.notEqual(fields.autorate_max_pct.validate('wan', '70'), true);
	config.autorate_max_pct = '130';
	assert.equal(fields.autorate_max_pct.cfgvalue('wan'), '120');
	await page.render({ npu: { system: {}, offload: {
		flow_offloading: true, flow_offloading_hw: false, fullcone: 0
	} } });
	edits = { _npu_offload: '0' };
	await page.handleSaveApply();
	assert.deepEqual(calls, [], 'unchanged checkbox must not disable software offload');
	edits = { _npu_offload: '1', _npu_fullcone: '2' };
	await assert.rejects(page.handleSave(), /不能暂存/);
	changes = { firewall: [{}] };
	await page.handleSaveApply();
	assert.match(notices.at(-1)[1], /防火墙另有待应用/);
	assert.deepEqual(calls, []);
	changes = {};
	for (const result of [{ code: 1 }, { code: 0, stdout: '{"ok":false}' }, { code: 0, stdout: '' }]) {
		results = [result];
		await page.handleSaveApply();
		assert.deepEqual(calls.splice(0), ['set-offload 1']);
		assert.equal(notices.at(-1)[0], 'error');
	}
	await page.handleSaveApply();
	assert.match(notices.at(-1)[1], /回读/);
	calls.length = 0;
	data = { system: {}, offload: {
		flow_offloading: true, flow_offloading_hw: true, ready: true, flowtable_hw: true, fullcone: 2, fullcone_active: true
	} };
	await page.handleSaveApply();
	assert.deepEqual(calls.splice(0), ['set-offload 1', 'set-fullcone 2']);
	assert.equal(notices.at(-1)[0], 'info');
	data.offload.flowtable_hw = null;
	await page.render({ npu: { system: {}, offload: {
		flow_offloading: false, flow_offloading_hw: false, fullcone: 0
	} } });
	edits = { _npu_offload: '1' };
	await page.handleSaveApply();
	assert.match(notices.at(-1)[1], /回读/);
	assert.deepEqual(calls.splice(0), ['set-offload 1']);
	data.system = { cpu_gov: 'performance', cpu_saved_gov: 'schedutil', cpu_configurable: true,
		cpu_avail_govs: 'performance schedutil', cpu_avail_freqs: '500000 688128 1000000 1100000 1200000 1300000',
		cpu_min_khz: 688128, cpu_saved_min: '688128', cpu_max_khz: 1200000, cpu_saved_max: '1200000' };
	data.offload.tcp_cc = 'reno';
	data.offload.tcp_available = 'reno cubic';
	await page.render({ npu: data });
	assert.deepEqual(Object.keys(fields._npu_tcp_cc.choices), ['reno', 'cubic']);
	assert.equal(fields._npu_cpu_gov.cfgvalue(), 'schedutil');
	assert.match(fields._npu_cpu_gov.choices.performance, /电竞定频.*1200 MHz/);
	assert.equal(fields._npu_cpu_min.cfgvalue(), '688128');
	assert.equal(fields._npu_cpu_max.cfgvalue(), '1200000');
	assert.deepEqual(Object.keys(fields._npu_cpu_max.choices), ['500000', '688128', '1000000', '1100000', '1200000']);
	assert.deepEqual(Object.keys(fields._npu_cpu_min.choices), ['500000', '688128', '1000000', '1100000', '1200000']);
	assert.notEqual(fields._npu_cpu_min.validate('wan', '1200000'), '最低频率不得高于最高频率上限。');
	config._npu_cpu_max = '1000000';
	config._npu_cpu_min = '688128';
	assert.notEqual(fields._npu_cpu_min.validate('wan', '1200000'), true);
	assert.notEqual(fields._npu_cpu_max.validate('wan', '500000'), true);
	edits = { _npu_cpu_max: '1000000' };
	data.system.cpu_max_khz = 1000000;
	await page.handleSaveApply();
	assert.deepEqual(calls.splice(0), ['set-cpufreq - 1000000']);
	assert.match(notices.at(-1)[1], /回读/);
	data.system.cpu_saved_max = '1000000';
	await page.handleSaveApply();
	assert.deepEqual(calls.splice(0), ['set-cpufreq - 1000000']);
	assert.equal(notices.at(-1)[0], 'info');
	edits = { _npu_cpu_min: '500000' };
	data.system.cpu_min_khz = 500000;
	data.system.cpu_saved_min = '500000';
	await page.handleSaveApply();
	assert.deepEqual(calls.splice(0), ['set-cpufreq - - 500000']);
	assert.equal(notices.at(-1)[0], 'info');
	edits = { _npu_cpu_gov: 'schedutil', _npu_cpu_max: '1200000', _npu_cpu_min: '688128' };
	data.system.cpu_gov = 'schedutil';
	data.system.cpu_saved_gov = 'schedutil';
	data.system.cpu_max_khz = 1200000;
	data.system.cpu_saved_max = '1200000';
	data.system.cpu_min_khz = 688128;
	data.system.cpu_saved_min = '688128';
	await page.handleSaveApply();
	assert.deepEqual(calls.splice(0), ['set-cpufreq schedutil 1200000 688128']);
	assert.equal(notices.at(-1)[0], 'info');
	edits = {};
	changes = { firewall: [{}], 'sqm-npu': [{}] };
	await page.handleSaveApply();
	assert.deepEqual(calls, ['commit sqm-npu', 'apply']);
	assert.match(notices.at(-1)[1], /智能流控启用状态未能确认/);
	assert.equal(page.sqmNeedsApply, true, 'failed apply after commit must mark retry needed');
	assert.match(text(page.buildSqmRetryBanner()), /重试应用智能流控/);
	// Subsequent handleSaveApply with zero pending UCI changes must still retry SQM apply
	calls.length = 0;
	changes = {};
	sqm = {
		available: true,
		qos_available: true,
		classifier_available: true,
		experimental_sqm: 'Y',
		queue_split: false,
		config: { enabled: 0, domain_rules: 0, sig_rules: 0 },
		shapers: [],
		queues: []
	};
	config.profile = 'balanced';
	await page.handleSaveApply();
	assert.deepEqual(calls, ['apply'], 'retry must re-run apply without re-committing UCI');
	assert.equal(notices.at(-1)[0], 'info');
	assert.equal(page.sqmNeedsApply, false);
	assert.equal(page.buildSqmRetryBanner(), '');

	// Balanced mode with stale queue_split=true must be rejected
	calls.length = 0;
	changes = { 'sqm-npu': [{}] };
	sqm.queue_split = true;
	await page.handleSaveApply();
	assert.equal(notices.at(-1)[0], 'error');
	assert.match(notices.at(-1)[1], /分流状态与当前模式或规则不一致/);
	assert.equal(page.sqmNeedsApply, true);

	// Explicit retrySqmApply succeeds once queue_split matches balanced mode (false)
	calls.length = 0;
	changes = {};
	sqm.queue_split = false;
	await page.retrySqmApply();
	assert.deepEqual(calls, ['apply']);
	assert.equal(notices.at(-1)[0], 'info');
	assert.equal(page.sqmNeedsApply, false);

	// Smart mode with active rules requires queue_split=true; mismatch fails and sets retry
	changes = { 'sqm-npu': [{}] };
	config.profile = 'smart';
	sqm = {
		available: true,
		qos_available: true,
		classifier_available: true,
		experimental_sqm: 'Y',
		queue_split: false,
		config: { enabled: 1, domain_rules: 12, sig_rules: 3 },
		shapers: [],
		queues: []
	};
	await page.handleSaveApply();
	assert.equal(notices.at(-1)[0], 'error');
	assert.match(notices.at(-1)[1], /分流状态与当前模式或规则不一致/);
	assert.equal(page.sqmNeedsApply, true);

	// Smart mode with 0 rules requires queue_split=false; stale queue_split=true rejected
	sqm.config.domain_rules = 0;
	sqm.config.sig_rules = 0;
	sqm.queue_split = true;
	await page.retrySqmApply();
	assert.equal(notices.at(-1)[0], 'error');
	assert.match(notices.at(-1)[1], /分流状态与当前模式或规则不一致/);

	// Failed classifier snapshot rejected even if available=true
	sqm.classifier_available = false;
	sqm.queue_split = false;
	await page.retrySqmApply();
	assert.equal(notices.at(-1)[0], 'error');
	assert.match(notices.at(-1)[1], /智能流控启用状态未能确认/);

	// Smart mode with active rules + queue_split=true + both snapshots succeeds
	sqm = {
		available: true,
		qos_available: true,
		classifier_available: true,
		experimental_sqm: 'Y',
		queue_split: true,
		config: { enabled: 1, domain_rules: 12, sig_rules: 3 },
		shapers: [],
		queues: []
	};
	await page.retrySqmApply();
	assert.equal(notices.at(-1)[0], 'info');
	assert.equal(page.sqmNeedsApply, false);

	// Build a new LuCI view on every load: no old retry flag or pending UCI edits.
	async function freshPage(needsApply) {
		const fresh = newPage();
		const rendered = await fresh.render(await fresh.load());
		assert.equal(fresh.sqmNeedsApply, needsApply);
		assert.equal(text(rendered).includes('重试应用智能流控'), needsApply);
		return fresh;
	}
	changes = {};
	calls.length = 0;
	config.upload = '60000';
	config.download = '800000';
	sqm.config.wan_phys = 'pon';
	const wan = { iface: 'pon', queue: 'port', rate_kbps: 50000 };
	const lan = { iface: 'lan-cpu0', queue: 'port', rate_kbps: 800000 };
	const q0 = { iface: 'pon', queue: 0, rate_kbps: 15000 };
	sqm.shapers = [wan, q0, lan];
	const reloaded = await freshPage(true);
	await reloaded.handleSaveApply();
	assert.deepEqual(calls.splice(0), ['apply'], 'reload must retry without another commit');
	assert.match(notices.at(-1)[1], /实际带宽上限/);
	assert.equal(reloaded.sqmNeedsApply, true);
	wan.rate_kbps = 60000;
	await reloaded.retrySqmApply();
	assert.equal(reloaded.sqmNeedsApply, false);
	await freshPage(false);
	lan.rate_kbps = 750000;
	await freshPage(true);
	sqm.shapers = [wan, q0];
	await freshPage(true);
	config.download = '0';
	await freshPage(false);
	sqm.shapers.push(lan);
	await freshPage(true); // A zero limit should have removed the LAN shaper.
	config.download = '750000';
	lan.applied = false;
	await freshPage(true);
	lan.applied = true;
	lan.uncertain = true;
	await freshPage(true);
	lan.uncertain = false;
	config.autorate = '1';
	sqm.autorate = { running: true, ul_kbps: 45000, dl_kbps: 700000 };
	wan.rate_kbps = 45000;
	lan.rate_kbps = 700000;
	sqm.config.effective_upload = 60000;
	sqm.config.effective_download = 750000;
	await freshPage(false); // Autorate legitimately adjusted both port limits.
	config.upload = '65000';
	await freshPage(true); // Autorate is still running on the previous base.
	delete sqm.config.effective_upload;
	delete sqm.config.effective_download;
	delete sqm.autorate;
	sqm.shapers = [];

	// Autorate standby warning still emitted on successful SQM apply
	changes = { 'sqm-npu': [{}] };
	config.autorate = '1';
	config.upload = '0';
	config.download = '0';
	await page.handleSaveApply();
	assert.equal(notices.at(-1)[0], 'warning');
	assert.match(notices.at(-1)[1], /带宽上限均为 0.*待机/);

	// applying flag MUST clear in finally even when refreshStatus() rejects during error handling
	const origRefresh = page.refreshStatus;
	page.refreshStatus = () => Promise.reject(new Error('status refresh boom'));
	changes = { 'sqm-npu': [{}] };
	results = [{ code: 1 }];
	await page.handleSaveApply();
	assert.equal(page.applying, false, 'handleSaveApply must clear applying even when refreshStatus rejects');
	results = [{ code: 1 }];
	await page.retrySqmApply();
	assert.equal(page.applying, false, 'retrySqmApply must clear applying even when refreshStatus rejects');
	page.refreshStatus = origRefresh;

	// ── FerroOS 3.0 Pillar 2 & ZFP V4.0 UI Verification ───────────────────
	// Static hygiene: zero background polling, zero backticks, zero innerHTML, zero <header>
	assert.equal(src.includes("'require poll'"), false, 'zte-sqm.js must remain zero-polling');
	assert.equal(/`/.test(src), false, 'zte-sqm.js must avoid template literals for jsmin compatibility');
	assert.equal(/\.(?:inner|outer)HTML\s*=|insertAdjacentHTML/.test(src), false, 'zte-sqm.js must never use raw HTML sinks');
	assert.equal(/\bE\(\s*['"]header['"]/.test(src), false, 'zte-sqm.js must never emit <header>');

	// 1) Adaptive AQL (_lowlat_aql_mode) + ZFP V4.0 hardware data-plane chips
	calls.length = 0;
	changes = {};
	edits = {};
	lowlat = {
		ok: true, running: true, aql_mode: 'auto', aql_effective: 'throughput',
		active_game_flows: 0, hysteresis_enter_sec: 2, hysteresis_exit_sec: 20,
		cpu_isolated: true, irq_isolated: true, mlo_heals: 0, updated_at: 1765890000
	};
	data = {
		system: {},
		offload: {
			flow_offloading: true, flow_offloading_hw: true, ready: true, flowtable_hw: true,
			fullcone: 2, fullcone_active: true, zcam_used: 142, zcam_capacity: 5120,
			mcast_offload: true, mcast_active_groups: 3, mcast_active_acls: 6
		}
	};
	hostHints = {
		'aa:bb:cc:dd:ee:ff': { name: 'iPad', ipaddrs: ['192.168.1.50'] },
		'11:22:33:44:55:66': { name: 'MacBook', ipaddrs: ['192.168.1.51'] }
	};
	sqm = {
		available: true, qos_available: true, classifier_available: true,
		experimental_sqm: 'Y', queue_split: true,
		config: { enabled: 1, domain_rules: 12, sig_rules: 3 },
		shapers: [], queues: [],
		mac_policy: {
			rules: [
				{ uci_id: 'ipad_vip', name: '游戏 iPad', hostname: 'iPad', mac: '', resolved_mac: 'aa:bb:cc:dd:ee:ff', mac_source: 'hostname', mode: 'vip', target_queue: 1, active: true },
				{ uci_id: 'pc_vip', name: '台式机', hostname: '', mac: '11:22:33:44:55:66', resolved_mac: '11:22:33:44:55:66', mac_source: 'static', mode: 'vip', target_queue: 1, active: true },
				{ uci_id: 'offline_vip', name: '离线手机', hostname: 'iPhone', mac: '', resolved_mac: '', mac_source: 'unmatched', mode: 'vip', target_queue: 1, active: false }
			]
		}
	};
	macSections = {
		ipad_vip: { enabled: '1', name: '游戏 iPad', hostname: 'iPad', mac: '', mode: 'vip', target_queue: '1' },
		pc_vip: { enabled: '1', name: '台式机', hostname: '', mac: '11:22:33:44:55:66', mode: 'vip', target_queue: '1' },
		offline_vip: { enabled: '1', name: '离线手机', hostname: 'iPhone', mac: '', mode: 'vip', target_queue: '1' },
		new_empty: { enabled: '1', hostname: '', mac: '', mode: 'vip', target_queue: '1' }
	};
	const v3Page = newPage();
	await v3Page.render(await v3Page.load());
	assert.deepEqual(Object.keys(fields._lowlat_aql_mode.choices), ['auto', 'gaming', 'throughput']);
	assert.equal(fields._lowlat_aql_mode.cfgvalue(), 'auto');
	const zfp4Text = text(fields._npu_zfp4_info.renderWidget());
	assert.match(zfp4Text, /硬件流表容量 142 \/ 5120/);
	assert.match(zfp4Text, /原生组播卸载 已开启 · 3 组/);

	// Unchanged AQL selection does not invoke set-aql
	edits = { _lowlat_aql_mode: 'auto' };
	await v3Page.handleSaveApply();
	assert.deepEqual(calls, []);

	// Changing AQL to gaming stages error on handleSave and requires readback on handleSaveApply
	edits = { _lowlat_aql_mode: 'gaming' };
	await assert.rejects(v3Page.handleSave(), /不能暂存/);
	await v3Page.handleSaveApply();
	assert.deepEqual(calls.splice(0), ['set-aql gaming']);
	assert.match(notices.at(-1)[1], /回读/);
	lowlat.aql_mode = 'gaming';
	lowlat.aql_effective = 'gaming';
	await v3Page.handleSaveApply();
	assert.deepEqual(calls.splice(0), ['set-aql gaming']);
	assert.equal(notices.at(-1)[0], 'info');
	edits = {};

	// 2) Hostname-Based Auto-VIP (mac_policy TableSection)
	assert.ok(vipFields.hostname.choices.iPad, 'hostname dropdown must include DHCP host hints');
	assert.ok(vipFields.mac.choices['aa:bb:cc:dd:ee:ff'], 'mac dropdown must include host hint MACs');
	assert.notEqual(vipFields.hostname.validate('new_empty', ''), true, 'empty hostname + empty mac must fail');
	assert.notEqual(vipFields.mac.validate('new_empty', ''), true, 'empty mac + empty hostname must fail');
	assert.equal(vipFields.hostname.validate('ipad_vip', 'iPad'), true);
	assert.equal(vipFields.mac.validate('ipad_vip', ''), true, 'hostname-only rule must allow empty static mac');
	assert.equal(vipFields.mac.validate('pc_vip', '11:22:33:44:55:66'), true);
	assert.equal(vipFields.hostname.validate('pc_vip', ''), true, 'static-mac rule must allow empty hostname');
	assert.notEqual(vipFields.hostname.validate('ipad_vip', 'bad host!'), true);
	assert.notEqual(vipFields.mac.validate('pc_vip', 'not-a-mac'), true);
	assert.match(text(vipFields._resolved_status.renderWidget('ipad_vip')), /主机名追随 · aa:bb:\.\.:ee:ff/);
	assert.match(text(vipFields._resolved_status.renderWidget('pc_vip')), /静态 MAC · 11:22:\.\.:55:66/);
	assert.match(text(vipFields._resolved_status.renderWidget('offline_vip')), /等待租约匹配/);
	assert.match(text(vipFields._resolved_status.renderWidget('new_empty')), /待应用/);

	// 3) 5-Second One-Click Latency Self-Diagnostic Card & Safe Actions
	assert.match(text(v3Page.buildDiagCard()), /开始 5 秒体检/);
	const xssPayload = '<img src=x onerror=alert(1)>';
	diagRunResult = {
		code: 0,
		stdout: JSON.stringify({
			ok: true, has_result: true, elapsed_ms: 2450, timestamp: 1765890000,
			verdict: 'vip_mac_mismatch',
			verdict_zh: 'VIP 终端 MAC 未命中 ' + xssPayload,
			summary_zh: '检测到 iPad 开启随机无线地址导致旧静态 MAC 失效。',
			suggestions: [
				{ id: 'aql', severity: 'warn', title_zh: '开启自适应低延迟 AQL', detail_zh: '检测游戏流自动切低延迟', action: 'set_aql_auto' },
				{ id: 'mlo', severity: 'err', title_zh: 'MLO 链路异常', detail_zh: '触发一键自愈', action: 'heal_mlo' },
				{ id: 'sqm', severity: 'warn', title_zh: '同步智能流控', detail_zh: '重新应用队列与 VIP 表', action: 'sqm_apply' },
				{ id: 'manual', severity: 'info', title_zh: '固定 5G 信道 149', detail_zh: '对齐苹果 AWDL', action: 'manual' }
			],
			pon: { online: true, mode: 'XG-PON', state: 'O5', rx_dbm: -18.5, tx_dbm: 2.3 },
			wifi: {
				radio5g_channel: 149, radio5g_width_mhz: 80, radio5g_busy_pct: 10.5, radio5g_noise_dbm: -92,
				awdl_aligned: true, mlo_configured: true, mlo_active: true, mlo_links: 2,
				aql_mode: 'gaming', aql_effective: 'gaming',
				clients: [
					{ hostname: 'iPad ' + xssPayload, ip: '192.168.1.50', mac_suffix: '..:ee:ff', band: '5g', rssi_dbm: -62, tx_mbps: 1200.9, rx_mbps: 1200.9, pm_rate_per_s: 0.2, hw_offload_pct: 99.6 }
				]
			},
			npu_sqm: {
				sqm_enabled: true, sqm_active: true, autorate_active: true,
				vip_rules: 1, vip_mac_mismatch: 1, vip_hits: 45,
				fullcone: 2, fullcone_active: true, udp_hw_offload_pct: 98.4
			},
			probes: {
				pppoe_gw: { target: '100.64.0.1', p50_ms: 1.9, p95_ms: 2.3, loss_pct: 0.0, ok: true },
				dns_ali: { target: '223.5.5.5', p50_ms: 5.6, p95_ms: 6.1, loss_pct: 0.0, ok: true },
				dns_dnspod: { target: '119.29.29.29', p50_ms: 7.8, p95_ms: 8.2, loss_pct: 0.0, ok: true },
				game_udp: { target: null, p50_ms: null, p95_ms: null, loss_pct: null, ok: false }
			}
		})
	};
	await v3Page.runLatencyDiag();
	assert.deepEqual(calls.splice(0), ['run']);
	assert.equal(v3Page.diagRunning, false);
	const diagRendered = text(v3Page.buildDiagCard());
	assert.match(diagRendered, /① 本地无线/);
	assert.match(diagRendered, /② 光猫光路与加速/);
	assert.match(diagRendered, /③ 运营商骨干/);
	assert.match(diagRendered, /XG-PON · O5 · -18\.50 dBm/);
	assert.match(diagRendered, /P50 1\.9 ms · P95 2\.3 ms/);
	assert.match(diagRendered, /P50 5\.6 ms · P95 6\.1 ms/);
	assert.match(diagRendered, /当前无活跃游戏流，已跳过/);
	assert.match(diagRendered, /无线终端链路明细（1 台）/);
	assert.match(diagRendered, /"textNode":"VIP 终端 MAC 未命中 <img src=x onerror=alert\(1\)>"/);
	assert.match(diagRendered, /"textNode":"iPad <img src=x onerror=alert\(1\)>"/);

	// Safe one-click diag actions, structured error surfacing, readback verification & unknown action rejection
	let resetCalls = 0;
	const origReset = v3Page.formMap.reset;
	v3Page.formMap.reset = () => { resetCalls++; };
	// Unverified AQL readback must fail instead of claiming success
	lowlat.aql_mode = 'gaming';
	await v3Page.runDiagAction('set_aql_auto');
	assert.deepEqual(calls.splice(0), ['set-aql auto']);
	assert.equal(notices.at(-1)[0], 'error');
	assert.match(notices.at(-1)[1], /回读与请求不符/);
	assert.equal(resetCalls, 0, 'quick-fix must never reset unsaved form edits');

	// Verified AQL readback succeeds without resetting form
	lowlat.aql_mode = 'auto';
	await v3Page.runDiagAction('set_aql_auto');
	assert.deepEqual(calls.splice(0), ['set-aql auto']);
	assert.equal(notices.at(-1)[0], 'info');
	assert.equal(resetCalls, 0, 'quick-fix must preserve unsaved form edits');
	v3Page.formMap.reset = origReset;

	// Structured JSON error on non-zero exit must be surfaced
	confirmAccept = true;
	results = [{ code: 1, stdout: '{"ok":false,"error":"DFS CAC active"}' }];
	await v3Page.runDiagAction('heal_mlo');
	assert.deepEqual(calls.splice(0), ['heal']);
	assert.equal(notices.at(-1)[0], 'error');
	assert.match(notices.at(-1)[1], /DFS CAC active/);

	confirmAccept = false;
	await v3Page.runDiagAction('heal_mlo');
	assert.deepEqual(calls, [], 'declined MLO heal confirmation must not run');
	confirmAccept = true;
	const origRefreshWifi7 = v3Page.refreshWifi7;
	v3Page.refreshWifi7 = async () => { v3Page.wifi7Data = { mlo: { active: true } }; };
	await v3Page.runDiagAction('heal_mlo');
	assert.deepEqual(calls.splice(0), ['heal']);
	assert.equal(notices.at(-1)[0], 'info');
	v3Page.refreshWifi7 = origRefreshWifi7;

	await v3Page.runDiagAction('sqm_apply');
	assert.deepEqual(calls.splice(0), ['apply']);
	assert.equal(notices.at(-1)[0], 'info');

	await v3Page.runDiagAction('rm -rf /');
	assert.deepEqual(calls, [], 'unknown action ID must be rejected');

	// Read-only permission blocks diag run & actions
	writable = false;
	await v3Page.runLatencyDiag();
	await v3Page.runDiagAction('set_aql_gaming');
	assert.deepEqual(calls, [], 'read-only user must not execute diag run or quick fixes');
	writable = true;

	// Failed diag run records error and clears diagRunning
	diagRunResult = { code: 1, stdout: '{"ok":false,"error":"probe timeout"}' };
	await v3Page.runLatencyDiag();
	assert.equal(v3Page.diagRunning, false);
	assert.match(v3Page.diagError, /probe timeout/);

	console.log('LuCI status, save, error, AQL, Auto-VIP, 5s diag and readback fixtures passed');
})().catch(err => { console.error(err); process.exitCode = 1; });
