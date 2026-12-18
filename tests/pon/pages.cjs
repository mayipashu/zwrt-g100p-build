// SPDX-License-Identifier: GPL-2.0-only
// Production LuCI modules with simulated DOM, forms and RPC.
'use strict';
const assert = require('node:assert/strict');
const app = require('node:path').resolve(__dirname, '../../package/zte/luci-app-zte-pon/');
const read = path => require('node:fs').readFileSync(app + '/' + path, 'utf8');
const acl = JSON.parse(read('root/usr/share/rpcd/acl.d/luci-app-zte-pon.json'))['luci-app-zte-pon'];
const fields = {}, notices = [], applies = [], writes = [], values = {};
let snapshot, command, changes = {}, fail = false;
function E(tag, attr = {}, content = []) {
	const el = {
		tag, attr, style: {}, className: attr.class, children: [],
		textContent: typeof content === 'string' ? content : '',
		setAttribute(k,v) { attr[k] = v; },
		appendChild(c) { if (c && typeof c === 'object') { c.parentNode = this; this.children.push(c); } },
		querySelector(q) { return this.children.find(e => e.className === q.slice(1)); },
		addEventListener() {}
	};
	[].concat(content).forEach(c => el.appendChild(c));
	return el;
}
const all = el => [el].concat(...el.children.map(all));
class MapStub {
	chain() {}
	lookupOption(k,sid) { return fields[k] ? [fields[k], sid] : null; }
	section() {
		return { tab() {}, children: [], taboption(tab, type, option) {
			const f = {option, options: [], modes: [],
				formvalue() { return values[option]; },
				getUIElement() { return {getValue:()=>values[option], setValue:v=>{values[option]=v;}, triggerValidation() {}}; },
				value(k) { this.options.push(k); },
				depends(k,v) { if (k === 'mode') this.modes.push(v); } };
			this.children.push(f);
			return (fields[option] = f);
		} };
	}
	async render() { return E('div'); }
}
const extend = x => x;
const env = {
	baseclass: {extend}, view: {extend}, E, form: {Map: MapStub},
	poll: { add() {} }, dom: { content(el, node) { el.children = [].concat(node); } },
	document: { hidden: true, createElement: E, head: E("head"), createElementNS: (_,tag) => E(tag), addEventListener() {},
		getElementById: () => null, querySelector: () => null },
	window: { confirm: () => false, setTimeout: f => f(), location: {hash: ''} },
	L: { resource: x => x, url: (...parts) => parts.join('/'), resolveDefault: (p,d) => p.catch(() => d) },
	rpc: { declare: d => async arg => {
		if (d.method === 'changes') {
			assert.equal(d.reject, true);
			if (fail) throw Error('changes failed');
			return {changes};
		}
		assert(['tick','snapshot'].includes(d.method));
		return snapshot;
	} },
	fs: { read: async () => '', exec: async (path, args) => command(args[0], path, args), exec_direct: async () => null },
	uci: { sections: () => [], set: (...args) => writes.push(args), get: (c,s,k) => k === 'mode' ? 'xgpon' : null, add() {},
		changes: async () => changes, load: async () => {} },
	ui: { changes: {renderChangeIndicator() {}, apply: checked => applies.push(checked)}, addNotification: (_,el,type) => notices.push([type,el.textContent]) }
};
function load(name) {
	const code = read('htdocs/luci-static/resources/' + name + '.js');
	return Function(...Object.keys(env), code)(...Object.values(env));
}
const api = env.api = load('zte-pon/api');
const status = load('view/zte-pon/status');
const config = load('view/zte-pon/config');
const diag = load('view/zte-pon/diagnostics');
const reply = obj => ({code: 0, stdout: JSON.stringify(obj)});
const driver = {present:true, mode:'xgpon', onu_state:'O5 (Operation)', tx_enabled:'1', rx_los:'0'};
const data = {ok:true, engine:'shm-seqlock-v4', seq:2, static_gen:1, driver,
	factory:{model:'fixture'}, optical:{rx_power_dbm:-18.42, tx_power_dbm:2.46, vcc_v:3.31},
	pond:{authentication_status:1, backend_state:'ready'}, npu:{ports:[{name:'pon', up:true}]}};
async function test() {
	assert(!acl.write.ubus.uci?.includes('commit'));
	assert(!acl.write.file['/usr/sbin/zte-pon-mgr sync-factory']);
	assert(!acl.write.file['/usr/sbin/zte-npu-status']);
	assert(!acl.write.file['/usr/sbin/zte-npu-status *']);
	assert(!acl.read['cgi-io'].includes('download'));
	assert(acl.write['cgi-io'].includes('download'));
	assert(acl.read.file['/usr/sbin/zte-pon-mgr capabilities'].includes('exec'));
	snapshot = data;
	const initial = await api.pollTelemetry(null,true);
	const statusPage = status.render(initial);
	const r = status.refs;
	assert.equal(all(statusPage).some(n => String(n.className || '').includes('zont-subnav')), false);
	assert.equal(r.statFc, undefined);
	assert.equal(r.statFlows, undefined);
	assert.equal(r.npuBadge, undefined);
	assert(r.socHealthBadge && r.statUptime && r.statCpuTemp && r.statLoad && r.statMemAvail);
	assert.equal(r.statRx.textContent,'-18.4 dBm');
	assert.equal(r.kvFec.textContent,'未上报');
	const bridge = {zx279201_ready:true, zx279201_10g_link:true, zx279201_2500basex_link:true,
		zx279201_phy_link:true, zx279201_speed_mbps:1000, zx279201_duplex:'full'};
	status.state = {...data,npu:{offload:bridge,ports:[{name:'lan1',up:false,speed:2500,rx_bytes:42}]}};
	status.patchDom();
	assert.match(r.bridgeBadge.children.at(-1).textContent,/10G 主干已锁定/);
	assert.equal(r.ports[2].rate.textContent,'1000 Mbps');
	assert.equal(status.getPortSlots()[2].rx_bytes,42);
	assert.match(status.getPortSlots()[2].detail,/1000 Mbps full/);
	assert(!status.getPortSlots()[1].up);
	bridge.zx279201_phy_link = null;
	status.patchDom();
	assert.equal(r.ports[2].rate.textContent,'未上报');
	bridge.zx279201_phy_link = false;
	status.patchDom();
	assert.equal(r.ports[2].rate.textContent,'未接入');
	bridge.zx279201_phy_link = true;
	bridge.zx279201_speed_mbps = 2500;
	bridge.zx279201_10g_link = false;
	status.patchDom();
	assert.equal(r.ports[2].rate.textContent,'2.5 Gbps');
	assert.match(r.bridgeBadge.children.at(-1).textContent,/已就绪.*未锁定/);
	status.state.npu.offload = {zx279201_ready:null, zx279201_phy_link:null};
	status.patchDom();
	assert.equal(r.ports[2].rate.textContent,'未上报');
	assert.match(r.bridgeBadge.children.at(-1).textContent,/状态未上报/);
	assert.equal(api.fttrState({present:true,zx279201:{ready:false}}).title,'光口状态未知');
	assert.equal(r.statTx.textContent,'2.5 dBm');
	assert.equal(api.evalDdm('vcc',3.31).valueText,'3310 mV');
	assert.equal(api.evalDdm('bias',0).valueText,'0.00 mA');
	assert(!api.linkUp({...driver,onu_state:'UNREGISTERED'},{}));
	assert(!api.linkUp({...driver,onu_state_num:6},{}));
	for (const n of [1,2,3,4,5,6,7])
		assert.equal(api.linkUp({...driver,onu_state_num:n},{}),n === 5);
	assert(!api.linkUp({...driver,tx_enabled:'0'},{}));
	assert(!api.linkUp({...driver,present:false},{}));
	status.state = {...data,fttr:{present:true,zx279201:{ready:true,tx_disable:false},onu_online:0}};
	assert(!status.getPortSlots()[1].up);
	assert.match(status.getPortSlots()[1].detail,/在线 0 台/);
	status.state.fttr.onu_online = 1;
	assert(status.getPortSlots()[1].up);
	status.state.fttr.zx279201.tx_disable = true;
	assert(!status.getPortSlots()[1].up);
	status.selectedPort = 'fttr';
	status.state.fttr = {present:true,miniolt_phase:'telemetry_only',onu_online:0,onu_total:0,
		zx279201:{ready:true,tx_disable:false}};
	status.patchDom();
	assert.match(r.inspTitle.textContent,/在线数量未采集/);
	assert.doesNotMatch(r.inspTitle.textContent,/0 台/);
	status.state.fttr.onu_counts_valid = true;
	status.state.fttr.onu_total = 2;
	status.patchDom();
	assert.match(r.inspTitle.textContent,/无在线从光猫.*在线 0 台/);
	for (const value of [null,undefined,-1,1.5,3,'',true]) {
		status.state.fttr.onu_online = value;
		assert(!status.getPortSlots()[1].up);
		assert.match(status.getPortSlots()[1].detail,/在线数量未采集/);
	}
	status.state.fttr.onu_online = 2;
	status.state.fttr.onu_counts_valid = false;
	assert(!status.getPortSlots()[1].up);
	status.state.fttr = {present:true,onu_counts_valid:false,onu_online:null,onu_total:null,
		zx279201:{ready:null,tx_disable:null,serdes_enabled:false,rx_los:true,pll_locked:false,
			cdr_locked:false,urxr_init_done:true,udbr_init_done:false}};
	status.patchDom();
	assert.match(r.inspTitle.textContent,/SerDes 未启用/);
	assert.match(r.inspStats.textContent,/接收初始化完成.*UDBR 初始化未完成/);
	assert.equal(r.ports[1].rxBps.textContent,'PLL 未锁定');
	assert(!status.getPortSlots()[1].standby);
	Object.assign(status.state.fttr.zx279201,{serdes_enabled:true,pll_locked:true,cdr_locked:true});
	status.patchDom();
	assert.match(r.inspTitle.textContent,/接收信号丢失/);
	status.state.fttr.zx279201.rx_los = false;
	status.patchDom();
	assert.match(r.inspTitle.textContent,/光口状态未知/);
	assert.equal(r.ports[1].txBps.textContent,'CDR 已锁定');
	assert(!status.getPortSlots()[1].up);
	status.selectedPort = 'pon';
	snapshot = {...data, delta:true};
	delete snapshot.factory;
	const tick = await api.pollTelemetry(initial,false);
	assert.equal(tick.factory.model,'fixture');
	assert.deepEqual(tick.rx_history_dbm,[-18.42]);
	snapshot = {...data,driver:{...driver,rx_los:'1'}};
	status.state = await api.pollTelemetry(tick,false);
	status.patchDom();
	assert.equal(r.statRx.textContent,'-- dBm');
	assert.equal(r.statTx.textContent,'-- dBm');
	assert.equal(r.rulerNeedle.style.display,'none');
	assert.deepEqual(status.state.rx_history_dbm,[]);
	assert(!status.getPortSlots()[0].up);
	const ep = {...driver,mode:'10gepon',onu_state:'EPON_LINK_UP',loid_auth_status:'1'};
	assert(!api.linkUp(ep,{authentication_status:2}));
	assert(api.linkUp(ep,{authentication_status:1}));
	snapshot = {...data,driver:{...ep,fec_rx_en:true,fec_tx_en:false}};
	status.state = await api.pollTelemetry(null,true);
	status.patchDom();
	assert.equal(r.kvFec.textContent,'接收 开启 / 发送 关闭');
	snapshot = {...data,delta:true,driver:ep};
	status.state = await api.pollTelemetry(status.state,false);
	status.patchDom();
	assert.equal(r.kvFec.textContent,'未上报');
	snapshot = {...data,driver:{...ep,fec_rx_en:false,fec_tx_en:false}};
	status.state = await api.pollTelemetry(null,true);
	status.patchDom();
	assert.equal(r.kvFec.textContent,'接收 关闭 / 发送 关闭');
	status.state = {...data,driver:ep};
	status.patchDom();
	assert.equal(r.kvOmci.parentNode.style.display,'none');
	assert.match(r.ports[0].name.textContent,/EPON/);
	assert.doesNotMatch(api.humanState(ep,data.pond).title,/O5/);
	snapshot = {ok:false};
	command = () => reply({driver,optical:{rx_power_dbm:null}});
	const compat = await api.pollTelemetry(initial,false);
	assert.equal(compat.engine,'compat-cli');
	assert.equal(compat.factory,undefined);
	assert.equal(compat.optical.rx_power_dbm,null);
	command = () => reply({capabilities:{}});
	await assert.rejects(api.pollTelemetry(compat,false));
	snapshot = data;
	command = () => reply({supported_modes:['xgpon','10gepon_asym']});
	const configPage = await config.render(await config.load());
	assert.equal(all(configPage).some(n => String(n.className || '').includes('zont-subnav')), false);
	assert.equal(all(configPage).some(n => String(n.className || '').includes('zont-kpi-grid')), false);
	assert.deepEqual(fields.mode.options,['xgpon','10gepon_asym']);
	assert.notEqual(fields.mode.validate('main','xgspon'),true);
	assert(fields.gemport.readonly && fields.oam_operator.retain);
	assert(fields.oam_operator.modes.includes('10gepon_asym'));
	assert(!fields.omci_tx_mode.modes.includes('epon'));
	assert.equal(fields.loid.validate('main','测'.repeat(8)),true);
	assert.notEqual(fields.loid.validate('main','测'.repeat(9)),true);
	assert.notEqual(fields.loid_password.validate('main','x'.repeat(13)),true);
	assert.equal(fields.registration_id.validate('main','a'.repeat(72)),true);
	assert.notEqual(fields.registration_id.validate('main','a'.repeat(71)),true);
	fields._fw_offload.write('main','2');
	assert.deepEqual(writes.map(w => w.slice(-2)),[['flow_offloading','1'],['flow_offloading_hw','1']]);
	fields._net_wan_proto.write('main','none');
	assert.deepEqual(writes.at(-1),['network','wan','proto','none']);
	command = () => ({code:1});
	await config.render(await config.load());
	assert(fields.mode.readonly);
	assert.deepEqual(fields.mode.options,['xgpon']);
	const preFillWrites = writes.length;
	values.serial_number = 'DEMO00000001';
	values.hardware_version = 'edited';
	values.loid = 'unsaved';
	command = () => { throw Error('unexpected manager command'); };
	fields._sync_factory.onclick({},'main');
	assert.equal(values.vendor_id,'DEMO');
	assert.equal(values.equipment_id,'fixture');
	assert.equal(values.hardware_version,'edited');
	assert.equal(values.loid,'unsaved');
	assert.equal(writes.length,preFillWrites);
	let saves = 0;
	let pending = {pon:[['set','main','mode','xgpon']]};
	config.handleSave = async () => { saves++; changes = pending; };
	for (const name of ['network','firewall','pon','other']) {
		changes = {[name]:[['set','other','option','1']]};
		await config.handleSaveApply();
		assert.equal(notices.at(-1)[0],'error');
	}
	assert.equal(saves,0);
	changes = {};
	fail = true;
	await config.handleSaveApply();
	assert.equal(saves,0);
	assert.match(notices.at(-1)[1],/changes failed/);
	fail = false;
	values.enabled = '0';
	await config.handleSaveApply();
	assert.equal(saves,0); // cancelled
	values.enabled = '1';
	await config.handleSaveApply({},'1');
	assert.equal(saves,0);
	await config.handleSaveApply({},'0');
	assert.equal(saves,1);
	assert.deepEqual(applies,[true]);
	changes = {};
	pending = {network:[['set','lan','ipaddr','fixture']]};
	await config.handleSaveApply();
	assert.deepEqual(applies,[true]);
	assert.equal(notices.at(-1)[0],'error');
	changes = {};
	pending = {network:[['set','wan','proto','dhcp']]};
	await config.handleSaveApply();
	assert.deepEqual(applies,[true,true]);
	changes = null;
	await config.handleSaveApply();
	assert.deepEqual(applies,[true,true]);
	const events = JSON.stringify([{sequence:4,timestamp_ms:1200,kind:'link',message:'sample'}]);
	const page = diag.render([data,events]);
	assert.match(diag.outputEl.textContent,/#4 1.2s .*sample/);
	const buttons = el => all(el).filter(e=>e.tag==='button' && /OMCI/.test(e.textContent));
	assert.equal(buttons(page).length,1);
	const eponDiagPage = diag.render([{...data,driver:ep},events]);
	assert.equal(buttons(eponDiagPage).length,0);
	assert.equal(all(eponDiagPage).filter(e=>e.tag==='button' && /OAM 抓包分析/.test(e.textContent)).length,1);
	diag.omciData = {frames:[{mic_ok:true,class_id:332},{mic_ok:false,class_id:84}]};
	for (const [filter,n] of Object.entries({all:2,sec:1,flow:1,err:1})) {
		diag.omciFilter = filter;
		diag.renderOmciTable();
		assert.equal(all(diag.omciWrapEl).filter(e=>e.tag==='tbody')[0].children.length,n);
	}
	// EPON OAM (protocol==='epon_oam') rendering, detail expand, protocol filter & search
	diag.omciData = {
		frames: [
			{
				mono_ns: 1000000000, dir: 'RX', len: 64, protocol: 'epon_oam',
				flags: '0x0050', flags_num: 0x0050, oam_code: '0x00', oam_code_name: 'Information',
				summary: 'Info Local Remote CTC-ExtTLV(ver=0x30)', hex: '0180c2000002'
			},
			{
				mono_ns: 1500000000, dir: 'TX', len: 64, protocol: 'epon_oam',
				flags: '0x0050', flags_num: 0x0050, oam_code: '0xfe', oam_code_name: 'OrgSpecific',
				oui: '11:11:11', vendor: 'CTC', ext_opcode: '0x05', ext_opcode_num: 5,
				ext_opcode_name: 'OnuAuth', summary: 'CTC OnuAuth Failure(0x04)', hex: '0180c2000002ff'
			},
			{
				mono_ns: 2000000000, dir: 'RX', len: 64, protocol: 'epon_oam',
				flags: '0x0050', flags_num: 0x0050, oam_code: '0xfe', oam_code_name: 'OrgSpecific',
				oui: '11:11:11', vendor: 'CTC', ext_opcode: '0x03', ext_opcode_num: 3,
				ext_opcode_name: 'ExtSetRequest', summary: 'CTC ExtSetRequest 0xc7/0x0021(PortVLAN)', hex: '0180c2000002aa'
			},
			{
				mono_ns: 2500000000, dir: 'RX', len: 44, protocol: 'omci',
				mic_ok: true, tci: 1, class_id: 332, me_name: 'EnhSec', entity_id: 1,
				action: 9, action_name: 'Get', hex: '0001490a'
			}
		]
	};
	diag.omciQuery = '';
	diag.omciProto = 'all';
	for (const [filter, n] of Object.entries({ all: 4, oam: 3, omci: 1, sec: 2, flow: 1, err: 1 })) {
		diag.omciFilter = filter;
		diag.renderOmciTable();
		assert.equal(all(diag.omciWrapEl).filter(e => e.tag === 'tbody')[0].children.length, n);
	}
	diag.omciFilter = 'sec';
	diag.omciProto = 'epon_oam';
	diag.renderOmciTable();
	assert.equal(all(diag.omciWrapEl).filter(e => e.tag === 'tbody')[0].children.length, 1);
	diag.omciFilter = 'all';
	diag.omciProto = 'epon_oam';
	diag.omciQuery = '11:11:11';
	diag.selectedOmciIdx = 0;
	diag.renderOmciTable();
	const oamRows = all(diag.omciWrapEl).filter(e => e.tag === 'tbody')[0].children;
	assert.equal(oamRows.length, 2);
	const oamText = all(diag.omciWrapEl).map(n => n.textContent || '').join(' ');
	assert.match(oamText, /\bOAM\b/);
	assert.match(oamText, /0x0050/);
	assert.match(oamText, /CTC OnuAuth/);
	assert.match(oamText, /PortVLAN/);
	assert.doesNotMatch(oamText, /ME \(undefined\)|undefined/);
	const hexText = all(diag.omciHexEl).map(n => n.textContent || '').join(' ');
	assert.match(hexText, /OAM · CTC OnuAuth/);
	assert.doesNotMatch(hexText, /ME \(undefined\)|undefined/);
	diag.omciQuery = 'ctc-exttlv';
	diag.selectedOmciIdx = null;
	diag.renderOmciTable();
	assert.equal(all(diag.omciWrapEl).filter(e => e.tag === 'tbody')[0].children.length, 1);
	diag.omciFilter = 'all';
	diag.omciProto = 'all';
	diag.omciQuery = '';
	diag.selectedOmciIdx = null;
	for (const action of ['apply','register','calibrate','stop']) {
		assert(acl.write.file['/usr/sbin/zte-pon-mgr ' + action].includes('exec'));
		command = cmd => {
			assert.equal(cmd,action);
			return {code:0,stdout:'progress\n{"ok":true}\n'};
		};
		await diag.runAction({},action,action);
		assert.equal(notices.at(-1)[0],'info');
	}
	for (const [cmd,name] of [['backup-param','zte-pon-mtd-param.bin'], ['backup-calib','zte-pon-mtd-calib.bin'], ['collect-debug','zte-pon-debug.tar.gz']]) {
		const path = '/tmp/' + name;
		assert(!acl.read.file[path]);
		assert(acl.write.file[path].includes('read') && acl.write.file[path].includes('remove'));
		let downloaded;
		api.downloadTmpFile = async (p,n) => { downloaded = [p,n]; };
		command = () => reply({ok:true,path});
		await diag.runBackupDownload({},cmd,name,cmd);
		assert.deepEqual(downloaded,[path,name]);
	}
	command = () => reply({ok:false,path:'/tmp/other'});
	await diag.runAction({},'register','test');
	assert.equal(notices.at(-1)[0],'error');
	await diag.runBackupDownload({},'backup-param','zte-pon-mtd-param.bin','test');
	assert.equal(notices.at(-1)[0],'error');

	// Mini-OLT ACL exact non-wildcard contract + overview/diagnostics UI verification
	for (const cmd of ['/usr/sbin/zte-miniolt-ctl status --json', '/usr/sbin/zte-miniolt-ctl counters'])
		assert.deepEqual(acl.read.file[cmd], ['exec']);
	for (const cmd of ['calibrate', 'enable', 'disable', 'laser-off']) {
		const full = '/usr/sbin/zte-miniolt-ctl ' + cmd;
		assert.deepEqual(acl.write.file[full], ['exec']);
		assert.equal(acl.read.file[full], undefined);
	}
	for (const sec of ['read', 'write']) {
		assert.equal(Object.keys(acl[sec].file).some(k => /zte-miniolt-ctl.*(\*|import-oem)/.test(k)), false);
	}

	// Status Mini-OLT board show/hide, 1490nm laser interlock, GEM count & structured drawer tabs
	status.state = {...data, fttr: {present: false}};
	status.minioltInfo = null;
	status.patchDom();
	assert.equal(r.miniOltCard.style.display, 'none');

	status.state = {
		...data,
		fttr: {
			present: true, mode: 'gpon_miniolt', miniolt_phase: 'calibrated',
			onu_counts_valid: true, onu_online: 1, onu_total: 2,
			zx279201: { ready: true, tx_disable: true, pon_abs: false, serdes_enabled: true, pll_locked: true, cdr_locked: true, urxr_init_done: true, udbr_init_done: true, chip_id: '0x279201' },
			bosa: { present: true, calibrated: true, valid_ddm: true, chip: 'UX3326S', tx_power_dbm: 2.3, rx_power_dbm: -19.2, temp_c: 44.5, vcc_v: 3.31, tx_bias_ma: 14.2 }
		},
		datapath: { candidates: [{ slot: 0, gem_id: 256, uni_vid: 41, wire_vid: 41, state: 'active', active: true }] },
		netdevs: { vlans: [{ name: 'pon.41', vlan_id: 41, up: true, rx_bytes: 1024, tx_bytes: 2048 }] },
		l2br: { slots: [{ slot: 0, bridge: 'br-lan', pon_ifname: 'pon.41', lan_ports: 'lan1', uni_vid: 41, wire_vid: 41, gem_id: 256, usch_qid: 0, fdb_hw_active: 2, fdb_learned: 3, rx_pkts: 10, tx_pkts: 20 }] }
	};
	status.minioltInfo = { oem_imported: true, fttr0: { gems: '256 257', rx_packets: 120, tx_packets: 88 } };
	status.patchDom();
	assert.equal(r.miniOltCard.style.display, '');
	assert.match(r.moLaserBadge.children.at(-1).textContent, /tx_disable=1/);
	assert.match(r.moOemVal.textContent, /2 GEM/);
	status.state.fttr.zx279201.tx_disable = false;
	status.patchDom();
	assert.match(r.moLaserBadge.children.at(-1).textContent, /tx_disable=0/);
	for (const panelKey of ['panelFlows', 'panelVlans', 'panelL2br']) {
		assert(all(r[panelKey]).some(n => n.tag === 'table'), 'drawer ' + panelKey + ' must render structured table');
	}

	// Diagnostics Mini-OLT control card gating (oem_imported), Single-Entry hygiene & safe actions
	const diagNoFttr = diag.render([{...data, fttr: {present: false}}, events, null]);
	assert.equal(all(diagNoFttr).some(n => String(n.className || '').includes('zont-subnav')), false);
	assert.equal(all(diagNoFttr).some(n => n.tag === 'button' && /启用 Mini-OLT/.test(n.textContent)), false);
	const diagNoOem = diag.render([status.state, events, {oem_imported: false}]);
	const enBtnLocked = all(diagNoOem).find(n => n.tag === 'button' && /启用 Mini-OLT/.test(n.textContent));
	assert(enBtnLocked && enBtnLocked.attr.disabled === 'disabled');
	assert.equal(all(diagNoOem).some(n => /1490nm 激光已锁定关闭|UX3326S 已校准/.test(n.textContent || '')), false);
	const diagWithOem = diag.render([status.state, events, {oem_imported: true, fttr0: {gems: '256'}}]);
	const enBtnReady = all(diagWithOem).find(n => n.tag === 'button' && /启用 Mini-OLT/.test(n.textContent));
	assert(enBtnReady && !enBtnReady.attr.disabled);
	assert(all(diag.eventsWrapEl).some(n => n.tag === 'table'), 'diagnostics events must render structured table');
	for (const sub of ['calibrate', 'laser-off']) {
		command = (arg0, execPath) => {
			assert.equal(execPath, '/usr/sbin/zte-miniolt-ctl');
			assert.equal(arg0, sub);
			return { code: 0, stdout: 'ok\n' };
		};
		await diag.runMiniOltAction({}, sub, sub);
		assert.equal(notices.at(-1)[0], 'info');
	}

	// Status SoC health card updates accurately without NPU offload clutter
	status.state = {...status.state, npu: {...status.state.npu, system: {uptime_sec: 90000, temp_cpu_c: 51.4, load1: '0.28', mem_total_kb: 524288, mem_used_kb: 131072, mem_avail_kb: 393216}}};
	status.patchDom();
	assert.equal(r.statCpuTemp.textContent, '51.4 °C');
	assert.equal(r.statLoad.textContent, '0.28');
	assert.equal(r.statMemAvail.textContent, '384 MB');

	console.log('PASS: PON overview, configuration, diagnostics, Mini-OLT, Single-Entry & structured tables (mock transport and DOM)');
}
test().catch(e => {console.error(e); process.exitCode = 1;});
