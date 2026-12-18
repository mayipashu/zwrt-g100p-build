'use strict';
'require view';
'require form';
'require fs';
'require rpc';
'require uci';
'require ui';
'require zte-pon.api as api';

var callChanges = rpc.declare({
	object: 'uci',
	method: 'changes',
	reject: true
});

function readPending() {
	return callChanges().then(function(reply) {
		var changes = reply && reply.changes;
		if (!changes || typeof changes !== 'object' || Array.isArray(changes) ||
		    !Object.keys(changes).every(function(pkg) { return Array.isArray(changes[pkg]); }))
			throw new Error('无法核对 LuCI 暂存区，已停止应用。');
		return changes;
	});
}

function isFormChange(pkg, change, map) {
	if (!Array.isArray(change))
		return false;
	var action = change[0], sid = change[1], key = change[2];
	var create = (action === 'add' || action === 'set') && change.length === 3;
	if (!create && !((action === 'set' && change.length === 4) ||
			    (action === 'remove' && change.length === 3)))
		return false;
	if (pkg === 'pon' && sid === 'main')
		return create ? key === 'pon' : (typeof key === 'string' && /^[a-z][a-z0-9_]*$/.test(key) &&
			!!map.lookupOption(key, sid));
	if (pkg === 'network' && sid === 'wan')
		return create ? key === 'interface' :
			['device', 'proto', 'username', 'password', 'ipv6', 'keepalive'].indexOf(key) >= 0;
	if (pkg !== 'firewall' || !sid)
		return false;
	if (sid === getFirewallDefaultsSid())
		return create ? key === 'defaults' :
			['fullcone', 'flow_offloading', 'flow_offloading_hw', 'synflood_protect', 'syn_flood'].indexOf(key) >= 0;
	return !create && sid === getFirewallWanZoneSid() && key === 'mtu_fix';
}

function byteLimit(limit) {
	return function(section, value) {
		return !value || new TextEncoder().encode(value).length <= limit || '最多允许 ' + limit + ' 字节。';
	};
}

function validSn(section_id, value) {
	if (!value)
		return true;
	var s = String(value).trim();
	if (!s)
		return true;
	if (/^[A-Za-z0-9]{4}[0-9A-Fa-f]{8}$/.test(s) || /^[0-9A-Fa-f]{16}$/.test(s))
		return true;
	return '请输入 12 位光猫 SN（例如 ZTEG12345678）或 16 位十六进制 SN。';
}

function validMac(section_id, value) {
	if (!value)
		return true;
	var s = String(value).trim();
	if (!s)
		return true;
	var hex = '';
	if (/^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$/.test(s) ||
	    /^([0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}$/.test(s)) {
		hex = s.replace(/[:-]/g, '');
	} else if (/^[0-9A-Fa-f]{12}$/.test(s)) {
		hex = s;
	} else {
		return '请输入有效的单播 MAC 地址（例如 AA:BB:CC:DD:EE:FF）。';
	}
	if (/^0{12}$/.test(hex) || (parseInt(hex.slice(0, 2), 16) & 1) !== 0)
		return 'MAC 地址必须为非零单播地址。';
	return true;
}

function validIfname(section_id, value) {
	if (!value)
		return true;
	if (/^[a-zA-Z0-9_.-]{1,15}$/.test(value))
		return true;
	return '无效的网络接口名（仅允许 1–15 位字母、数字、_、.、-）。';
}

function validKeepalive(section_id, value) {
	if (!value)
		return true;
	var s = String(value).trim();
	if (!s || /^\d+(\s+\d+)?$/.test(s))
		return true;
	return '请输入有效的保活参数（例如 "6 30" 或 "0"）。';
}

function validHex6(section_id, value) {
	if (!value || /^[0-9A-Fa-f]{6}$/.test(value))
		return true;
	return '请输入 6 位十六进制字符（例如电信 111111）。';
}

function validPsk(section_id, value) {
	if (!value)
		return true;
	var s = String(value).trim();
	if (!s)
		return true;
	var lc = s.toLowerCase();
	if (lc === 'sn_sn' || lc === 'auto' || lc === 'zero' || lc === 'zeros' || /^[0-9A-Fa-f]{32}$/.test(s))
		return true;
	return '请输入 "sn_sn"、"zero" 或 32 位十六进制密钥。';
}

function validOmcc(section_id, value) {
	if (!value)
		return true;
	var trimmed = String(value).trim();
	if (!trimmed)
		return true;
	var num = Number(trimmed);
	if (isFinite(num) && Math.floor(num) === num && num >= 0x80 && num <= 0xff)
		return true;
	return 'OMCC 版本需在 0x80 到 0xff 之间（例如 0xa0 或 0xb4）。';
}

function validRegId(section_id, value) {
	if (!value)
		return true;
	if (byteLimit(36)(section_id, value) === true || (/^[0-9A-Fa-f]{2,72}$/.test(value) && value.length % 2 === 0))
		return true;
	return '注册密码最多 36 字节，或偶数位十六进制（最长 72 位）。';
}

function shortEquipId(model) {
	if (!model)
		return '';
	var parts = String(model).trim().split(/\s+/);
	var last = parts[parts.length - 1] || String(model);
	return last.slice(0, 20);
}

function getFirewallDefaultsSid() {
	var secs = uci.sections('firewall', 'defaults') || [];
	return secs.length ? secs[0]['.name'] : null;
}

function ensureFirewallDefaultsSid() {
	var sid = getFirewallDefaultsSid();
	return sid ? sid : uci.add('firewall', 'defaults');
}

function getFirewallWanZoneSid() {
	var zones = uci.sections('firewall', 'zone') || [];
	for (var i = 0; i < zones.length; i++) {
		if (zones[i].name === 'wan')
			return zones[i]['.name'];
	}
	for (var j = 0; j < zones.length; j++) {
		var nets = zones[j].network;
		if (nets === 'wan' || (Array.isArray(nets) && nets.indexOf('wan') !== -1))
			return zones[j]['.name'];
	}
	return null;
}

function ensureNetworkWanSection() {
	if (!uci.get('network', 'wan'))
		uci.add('network', 'interface', 'wan');
	return 'wan';
}

return view.extend({
	statusData: null,
	loadError: null,
	formMap: null,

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
			uci.load('pon'),
			uci.load('firewall'),
			uci.load('network'),
			api.execMgrJson('capabilities', null),
			fs.read('/var/run/zte-pon-apply.state').catch(function() { return ''; })
		]).then(function(res) {
			if (!uci.get('pon', 'main'))
				uci.add('pon', 'pon', 'main');
			self.applyState = String(res[5] || '').trim();
			self.supportedModes = (res[4] && Array.isArray(res[4].supported_modes)) ? res[4].supported_modes : [];
			return res[0] || {};
		});
	},

	render: function(data) {
		var self = this;
		this.statusData = data || {};
		var fac = this.statusData.factory || {};
		var netdevs = this.statusData.netdevs || {};
		var ponName = (netdevs.pon && netdevs.pon.name) || uci.get('pon', 'main', 'device') || 'pon';

		var m = new form.Map('pon', '光猫配置', '');
		this.formMap = m;
		m.chain('network');
		m.chain('firewall');

		var s = m.section(form.NamedSection, 'main', 'pon');
		s.anonymous = true;
		s.addremove = false;

		s.tab('auth', '基础接入与认证');
		s.tab('wan_nat', '宽带拨号与全锥型 NAT');
		s.tab('identity', '设备克隆与出厂标识');
		s.tab('advanced', '光模块与协议微调');

		var o;

		/* Tab 1: 基础接入与认证 */
		o = s.taboption('auth', form.Flag, 'enabled', '启用内置光猫',
			'取消勾选可能中断宽带');
		o.default = '1';
		o.rmempty = false;
		o.cfgvalue = function(section_id) {
			return uci.get('pon', section_id, 'enabled') === '0' ? '0' : '1';
		};

		o = s.taboption('auth', form.ListValue, 'mode', '光猫工作制式',
			'需与入户光纤局端制式一致');
		var available = this.supportedModes || [];
		var current = uci.get('pon', 'main', 'mode') || 'xgpon';
		if (current === '10gepon') current = '10gepon_asym';
		available.forEach(function(mode) { o.value(mode, api.modeLabel(mode)); });
		if (available.indexOf(current) < 0) {
			o.value(current, api.modeLabel(current) + (available.length ? '（当前配置，硬件不支持）' : '（当前配置，能力未知）'));
			o.readonly = !available.length;
		}
		o.validate = function(section, mode) {
			return !available.length || available.indexOf(mode) >= 0 || '请选择当前光模块支持的工作制式。';
		};
		o.default = 'xgpon';
		o.rmempty = false;
		o.cfgvalue = function(section_id) {
			var v = uci.get('pon', section_id, 'mode');
			return v === '10gepon' ? '10gepon_asym' : (v || 'xgpon');
		};

		o = s.taboption('auth', form.Value, 'gemport', 'GEM 通道绑定 (GEM Port)',
			'由局端自动下发');
		o.value('auto', 'auto — 自动协商（推荐）');
		o.default = 'auto';
		o.placeholder = 'auto';
		o.readonly = true;
		o.rmempty = false;
		o.cfgvalue = function(section_id) {
			var v = uci.get('pon', section_id, 'gemport');
			return (v !== null && v !== undefined && String(v).trim() !== '') ? String(v).trim() : 'auto';
		};

		o = s.taboption('auth', form.Value, 'serial_number', '光猫序列号 (PON SN)',
			'12 位字符或 16 位 Hex，留空用出厂 SN（' + (fac.sn || '-') + '）');
		o.placeholder = fac.sn || 'ZTEG12345678';
		o.validate = validSn;
		o.rmempty = true;

		o = s.taboption('auth', form.Value, 'loid', '宽带逻辑标识 (LOID)',
			'电信/联通注册账号，最多 24 字节');
		o.validate = byteLimit(24);
		o.placeholder = fac.loid || '';
		o.rmempty = true;

		o = s.taboption('auth', form.Value, 'loid_password', 'LOID 认证密码',
			'最多 12 字节，无要求可留空');
		o.password = true;
		o.validate = byteLimit(12);
		o.rmempty = true;

		o = s.taboption('auth', form.Value, 'registration_id', 'Registration ID / Password',
			'最多 36 字节或 72 位 Hex');
		o.password = true;
		o.validate = validRegId;
		o.rmempty = true;

		o = s.taboption('auth', form.Value, 'operator_id', '运营商代码 (Operator ID)',
			'电信 CTC、移动 CMCC、联通 CUCC');
		o.datatype = 'maxlength(4)';
		o.placeholder = 'CTC';
		o.rmempty = true;

		/* Tab 2: 宽带拨号与全锥型 NAT */
		o = s.taboption('wan_nat', form.ListValue, '_fw_fullcone', '全锥型 NAT (FullCone NAT)',
			'改善联机游戏与 P2P 连通性');
		o.value('0', '关闭全锥型 NAT');
		o.value('2', '高性能全锥型 NAT（推荐）');
		o.default = '0';
		o.rmempty = false;
		o.cfgvalue = function() {
			var sid = getFirewallDefaultsSid();
			var v = sid ? uci.get('firewall', sid, 'fullcone') : null;
			return (String(v) === '2' || String(v) === '1') ? '2' : '0';
		};
		o.write = function(section_id, value) {
			var sid = ensureFirewallDefaultsSid();
			uci.set('firewall', sid, 'fullcone', value === '2' ? '2' : '0');
		};
		o.remove = function() {
			var sid = getFirewallDefaultsSid();
			if (sid) uci.set('firewall', sid, 'fullcone', '0');
		};

		o = s.taboption('wan_nat', form.ListValue, '_fw_offload', 'NPU 硬件流表卸载',
			'降低高带宽转发 CPU 占用');
		o.value('0', '关闭（纯 CPU 转发）');
		o.value('1', '软件流卸载');
		o.value('2', 'NPU 硬件流卸载（推荐）');
		o.default = '2';
		o.rmempty = false;
		o.cfgvalue = function() {
			var sid = getFirewallDefaultsSid();
			if (!sid) return '0';
			var sw = api.flagOn(uci.get('firewall', sid, 'flow_offloading'));
			var hw = api.flagOn(uci.get('firewall', sid, 'flow_offloading_hw'));
			return (sw && hw) ? '2' : (sw ? '1' : '0');
		};
		o.write = function(section_id, value) {
			var sid = ensureFirewallDefaultsSid();
			uci.set('firewall', sid, 'flow_offloading', value === '0' ? '0' : '1');
			uci.set('firewall', sid, 'flow_offloading_hw', value === '2' ? '1' : '0');
		};
		o.remove = function() {
			var sid = getFirewallDefaultsSid();
			if (sid) {
				uci.set('firewall', sid, 'flow_offloading', '0');
				uci.set('firewall', sid, 'flow_offloading_hw', '0');
			}
		};

		o = s.taboption('wan_nat', form.Flag, '_fw_mtu_fix', 'WAN 口 MSS 钳制 (MTU Fix)',
			'PPPoE 拨号建议开启');
		o.default = '1';
		o.rmempty = false;
		o.cfgvalue = function() {
			var sid = getFirewallWanZoneSid();
			return (sid && api.flagOn(uci.get('firewall', sid, 'mtu_fix'))) ? '1' : '0';
		};
		o.write = function(section_id, value) {
			var sid = getFirewallWanZoneSid();
			if (sid) uci.set('firewall', sid, 'mtu_fix', value === '1' ? '1' : '0');
		};
		o.remove = function() {
			var sid = getFirewallWanZoneSid();
			if (sid) uci.set('firewall', sid, 'mtu_fix', '0');
		};

		o = s.taboption('wan_nat', form.Flag, '_fw_synflood', 'SYN Flood 泛洪防护');
		o.default = '1';
		o.rmempty = false;
		o.cfgvalue = function() {
			var sid = getFirewallDefaultsSid();
			if (!sid) return '1';
			var v = uci.get('firewall', sid, 'synflood_protect');
			if (v == null) v = uci.get('firewall', sid, 'syn_flood');
			return v == null ? '1' : (api.flagOn(v) ? '1' : '0');
		};
		o.write = function(section_id, value) {
			var sid = ensureFirewallDefaultsSid();
			uci.set('firewall', sid, 'synflood_protect', value === '1' ? '1' : '0');
			if (uci.get('firewall', sid, 'syn_flood') != null)
				uci.unset('firewall', sid, 'syn_flood');
		};
		o.remove = function() {
			var sid = getFirewallDefaultsSid();
			if (sid) uci.set('firewall', sid, 'synflood_protect', '0');
		};

		o = s.taboption('wan_nat', form.Value, '_net_wan_dev', 'WAN 绑定光口子接口 / VLAN',
			'例：' + ponName + '.41，无 VLAN 填 ' + ponName);
		o.placeholder = ponName + '.41';
		o.validate = validIfname;
		o.rmempty = true;
		o.cfgvalue = function() {
			var dev = uci.get('network', 'wan', 'device');
			if (dev == null) dev = uci.get('network', 'wan', 'ifname');
			return dev || '';
		};
		o.write = function(section_id, value) {
			ensureNetworkWanSection();
			uci.set('network', 'wan', 'device', String(value).trim());
		};
		o.remove = function() {
			if (uci.get('network', 'wan', 'device') != null)
				uci.unset('network', 'wan', 'device');
		};

		var curWanProto = uci.get('network', 'wan', 'proto') || 'pppoe';
		o = s.taboption('wan_nat', form.ListValue, '_net_wan_proto', 'WAN 接入协议',
			'拨号选 PPPoE，专线选 DHCP');
		o.value('pppoe', 'PPPoE 宽带拨号');
		o.value('dhcp', 'DHCP 自动获取');
		o.value('static', '静态 IP');
		o.value('none', '不拨号（不创建网桥）');
		if (['pppoe', 'dhcp', 'static', 'none'].indexOf(curWanProto) === -1)
			o.value(curWanProto, curWanProto + '（当前）');
		o.default = 'pppoe';
		o.rmempty = false;
		o.cfgvalue = function() {
			return uci.get('network', 'wan', 'proto') || 'pppoe';
		};
		o.write = function(section_id, value) {
			ensureNetworkWanSection();
			uci.set('network', 'wan', 'proto', value);
		};
		o.remove = function() {};

		o = s.taboption('wan_nat', form.Value, '_net_wan_user', 'PPPoE 宽带账号');
		o.depends('_net_wan_proto', 'pppoe');
		o.rmempty = true;
		o.cfgvalue = function() { return uci.get('network', 'wan', 'username') || ''; };
		o.write = function(section_id, value) {
			ensureNetworkWanSection();
			uci.set('network', 'wan', 'username', value);
		};
		o.remove = function(section_id) {
			if (this.isActive(section_id) && uci.get('network', 'wan', 'username') != null)
				uci.unset('network', 'wan', 'username');
		};

		o = s.taboption('wan_nat', form.Value, '_net_wan_pass', 'PPPoE 宽带密码');
		o.password = true;
		o.depends('_net_wan_proto', 'pppoe');
		o.rmempty = true;
		o.cfgvalue = function() { return uci.get('network', 'wan', 'password') || ''; };
		o.write = function(section_id, value) {
			ensureNetworkWanSection();
			uci.set('network', 'wan', 'password', value);
		};
		o.remove = function(section_id) {
			if (this.isActive(section_id) && uci.get('network', 'wan', 'password') != null)
				uci.unset('network', 'wan', 'password');
		};

		o = s.taboption('wan_nat', form.ListValue, '_net_wan_ipv6', 'IPv6 前缀获取');
		o.value('1', '自动开启（推荐）');
		o.value('auto', '自动 (wan6)');
		o.value('0', '关闭');
		o.default = 'auto';
		o.rmempty = false;
		o.cfgvalue = function() {
			var v = uci.get('network', 'wan', 'ipv6');
			return (v === '0' || v === 0) ? '0' : ((v === '1' || v === 1) ? '1' : 'auto');
		};
		o.write = function(section_id, value) {
			ensureNetworkWanSection();
			uci.set('network', 'wan', 'ipv6', value);
		};
		o.remove = function() {};

		o = s.taboption('wan_nat', form.Value, '_net_wan_keepalive', 'PPPoE LCP 保活检测',
			'格式「失败次数 间隔秒数」，如 "6 30"。');
		o.placeholder = '6 30';
		o.depends('_net_wan_proto', 'pppoe');
		o.validate = validKeepalive;
		o.rmempty = true;
		o.cfgvalue = function() { return uci.get('network', 'wan', 'keepalive') || ''; };
		o.write = function(section_id, value) {
			ensureNetworkWanSection();
			uci.set('network', 'wan', 'keepalive', String(value).trim());
		};
		o.remove = function(section_id) {
			if (this.isActive(section_id) && uci.get('network', 'wan', 'keepalive') != null)
				uci.unset('network', 'wan', 'keepalive');
		};

		/* Tab 3: 设备克隆与出厂标识 */
		o = s.taboption('identity', form.Value, 'macaddr', '光口克隆 MAC 地址',
			'留空使用出厂 MAC（' + (fac.mac || '-') + '）');
		o.placeholder = fac.mac || 'AA:BB:CC:DD:EE:FF';
		o.validate = validMac;
		o.rmempty = true;

		o = s.taboption('identity', form.Value, 'vendor_id', '厂商代码 (Vendor ID)',
			'4 位大写字母，留空按 SN 派生');
		o.datatype = 'rangelength(4,4)';
		o.placeholder = fac.vendor_id || 'ZTEG';
		o.rmempty = true;

		o = s.taboption('identity', form.Value, 'equipment_id', '设备型号 (Equipment ID)',
			'最多 20 字符');
		o.datatype = 'maxlength(20)';
		o.placeholder = shortEquipId(fac.model) || 'G100S-17N3';
		o.rmempty = true;

		o = s.taboption('identity', form.Value, 'hardware_version', '硬件版本号',
			'最多 14 字符');
		o.datatype = 'maxlength(14)';
		o.placeholder = fac.hw_ver || 'V1.0';
		o.rmempty = true;

		o = s.taboption('identity', form.Value, 'software_version_a', '固件版本（主槽 A）');
		o.datatype = 'maxlength(14)';
		o.placeholder = 'V6.0.10P1N1';
		o.rmempty = true;

		o = s.taboption('identity', form.Value, 'software_version_b', '固件版本（备槽 B）');
		o.datatype = 'maxlength(14)';
		o.placeholder = 'V6.0.10P1N1';
		o.rmempty = true;

		o = s.taboption('identity', form.Value, 'omcc_version', 'OMCC 协议版本',
			'华为老局端可指定 0xa0');
		o.value('', '自动匹配制式（推荐）');
		o.value('0x86', '0x86 (ITU-T G.984/G.988 基础版)');
		o.value('0xa0', '0xa0 (ITU-T G.988 标准版 / 华为兼容)');
		o.value('0xb0', '0xb0 (G.988 扩展版)');
		o.value('0xb4', '0xb4 (G.988 XG-PON / XGS-PON)');
		o.value('0xc0', '0xc0 (G.988 扩展 v2)');
		o.validate = validOmcc;
		o.rmempty = true;

		o = s.taboption('identity', form.Value, 'ge_ports', '上报虚拟 UNI 千兆口数 (1–8)');
		o.datatype = 'and(uinteger,range(1,8))';
		o.placeholder = '4';
		o.rmempty = true;

		o = s.taboption('identity', form.Button, '_sync_factory', '补全出厂标识',
			'仅补全当前表单空白项，不自动保存');
		o.inputtitle = '补全表单空白项';
		o.inputstyle = 'neutral';
		o.onclick = function(ev, sid) {
			var count = 0;
			function fill(name, value) {
				var field = m.lookupOption(name, sid);
				var widget = field && field[0].getUIElement(sid);
				if (!widget) return '';
				var current = widget.getValue();
				if (current != null && current !== '') return current;
				if (!value) return '';
				widget.setValue(value);
				widget.triggerValidation();
				count++;
				return value;
			}
			var sn = String(fill('serial_number', fac.sn) || '');
			var prefix = sn.slice(0, 4);
			if (/^[0-9a-f]{16}$/i.test(sn))
				prefix = sn.slice(0, 8).replace(/../g, function(hex) {
					return String.fromCharCode(parseInt(hex, 16));
				});
			fill('vendor_id', /^[A-Za-z0-9]{4}$/.test(prefix) ? prefix : fac.vendor_id);
			fill('equipment_id', shortEquipId(fac.model));
			fill('hardware_version', String(fac.hw_ver || '').slice(0, 14));
			api.notify('info', count ? '已补全 ' + count + ' 个表单项，请核对后保存。' : '没有可补全的空白项。');
		};

		/* Tab 4: 光模块与协议微调 */
		o = s.taboption('advanced', form.Flag, 'auto_calibrate', '开机自动加载 BOSA 校准表',
			'建议保持开启');
		o.default = '1';
		o.rmempty = false;
		o.cfgvalue = function(section_id) {
			return uci.get('pon', section_id, 'auto_calibrate') === '0' ? '0' : '1';
		};

		o = s.taboption('advanced', form.Value, 'device', '光口网络接口名');
		o.placeholder = ponName;
		o.validate = validIfname;
		o.rmempty = true;

		o = s.taboption('advanced', form.Value, 'i2c_bus', 'BOSA I2C 总线号（留空自动探测）');
		o.datatype = 'and(uinteger,range(0,15))';
		o.placeholder = '自动探测';
		o.rmempty = true;

		o = s.taboption('advanced', form.Flag, 'disable_enhanced_security', '关闭增强安全握手 (ME 332)',
			'仅老旧局端排障时开启');
		o.default = '0';
		o.rmempty = false;
		o.cfgvalue = function(section_id) {
			return api.flagOn(uci.get('pon', section_id, 'disable_enhanced_security')) ? '1' : '0';
		};

		o = s.taboption('advanced', form.ListValue, 'enh_sec_mode', 'ME 332 增强安全协商模式');
		o.value('auto', '自动协商（兼容 AES-CMAC / 华为 HMAC-SHA256 / 中兴 17B）');
		o.value('itu-hmac-sha256', 'ITU-HMAC-SHA256（华为 MA5800）');
		o.value('itu', 'ITU-T G.988 标准 16B AES-CMAC');
		o.value('zte', '中兴局端 17B AES-CMAC');
		o.default = 'auto';
		o.rmempty = false;
		o.cfgvalue = function(section_id) {
			return uci.get('pon', section_id, 'enh_sec_mode') || 'auto';
		};

		o = s.taboption('advanced', form.Value, 'enh_sec_psk', 'ME 332 预共享密钥 (PSK)');
		o.password = true;
		o.placeholder = 'sn_sn';
		o.validate = validPsk;
		o.rmempty = true;

		o = s.taboption('advanced', form.ListValue, 'omci_tx_mode', '内核 OMCI 发送通道');
		o.value('5', '5 — 双通道自动（推荐）');
		o.value('0', '0 — 原生硬件 FIFO');
		o.value('1', '1 — UGEM DMA 环形队列');
		o.value('2', '2 — 双路镜像');
		o.default = '5';
		o.rmempty = false;
		o.cfgvalue = function(section_id) {
			var v = uci.get('pon', section_id, 'omci_tx_mode');
			return (v != null && String(v) !== '') ? String(v) : '5';
		};

		o = s.taboption('advanced', form.ListValue, 'omci_ik_mode', 'OMCI 完整性密钥激活时机');
		o.value('1', '1 — SetResp 下一帧激活（推荐）');
		o.value('0', '0 — 立即激活');
		o.value('2', '2 — SetResp+AVC 后激活');
		o.default = '1';
		o.rmempty = false;
		o.cfgvalue = function(section_id) {
			var v = uci.get('pon', section_id, 'omci_ik_mode');
			return (v != null && String(v) !== '') ? String(v) : '1';
		};

		o = s.taboption('advanced', form.ListValue, 'oam_operator', 'EPON 扩展 OAM 运营商规范');
		o.value('ctc', '中国电信 (CTC)');
		o.value('cmcc', '中国移动 (CMCC)');
		o.value('cucc', '中国联通 (CUCC)');
		o.value('standard', 'IEEE 802.3ah 标准');
		o.default = 'ctc';
		o.rmempty = false;
		o.cfgvalue = function(section_id) {
			return uci.get('pon', section_id, 'oam_operator') || 'ctc';
		};

		o = s.taboption('advanced', form.Value, 'ctc_oui', 'EPON 扩展 OAM OUI');
		o.placeholder = '111111';
		o.validate = validHex6;
		o.rmempty = true;

		// Preserve inactive protocol settings when changing the access mode.
		s.children.forEach(function(field) {
			var epon = ['oam_operator', 'ctc_oui'].indexOf(field.option) >= 0;
			if (!epon && ['gemport', 'registration_id', 'omcc_version', 'ge_ports', 'omci_tx_mode',
				'omci_ik_mode', 'disable_enhanced_security', 'enh_sec_mode', 'enh_sec_psk'].indexOf(field.option) < 0)
				return;
			field.retain = true;
			(epon ? ['epon', '10gepon_asym', '10gepon_sym'] : ['gpon', 'xgpon', 'xgspon']).forEach(function(mode) {
				field.depends('mode', mode);
			});
		});

		var headerEl = E('div', { 'class': 'zont-header' }, [
			E('div', { 'class': 'zont-header-left' }, [
				E('div', { 'class': 'zont-header-icon' }, [ api.svgIcon('sliders', 20) ]),
				E('div', {}, [
					E('h2', { 'class': 'zont-header-title' }, '光猫配置')
				])
			])
		]);

		return m.render().then(function(mapNode) {
			var switchTab = function(tabId) {
				var tabLink = mapNode.querySelector('.cbi-tabmenu li[data-tab="' + tabId + '"] a');
				if (tabLink) tabLink.click();
			};

			var hashTab = String(window.location.hash || '').replace(/^#/, '');
			if (hashTab && /^(auth|wan_nat|identity|advanced)$/.test(hashTab))
				window.setTimeout(function() { switchTab(hashTab); }, 0);

			return E('div', { 'class': 'zont-page' }, [
				headerEl,
				self.applyState === 'failed' ? E('div', { 'class': 'alert-message error' },
					'上次光猫配置应用失败，请核对运行状态和系统日志。') :
					self.applyState === 'pending' ? E('div', { 'class': 'alert-message warning' }, '光猫配置尚未收到应用结果。') : '',
				self.loadError ? E('div', { 'class': 'alert-message error' }, '设备信息读取异常：' + self.loadError) : '',
				mapNode
			]);
		});
	},

	// A checked LuCI apply covers the whole session. Never silently include
	// another page's staged edits or bypass rollback with direct commits.
	handleSaveApply: function(ev, mode) {
		var self = this;
		if (mode === '1') {
			api.notify('warning', '此页仅支持带回滚保护的保存并应用。');
			return Promise.resolve();
		}
		var enabled = self.formMap.lookupOption('enabled', 'main');
		if (enabled && enabled[0].formvalue('main') === '0' &&
		    uci.get('pon', 'main', 'enabled') !== '0' &&
		    !window.confirm('应用后将请求停用光口，可能中断宽带。配置不能证明激光器已停止发光。确认继续？'))
			return Promise.resolve();

		return readPending().then(function(before) {
			if (Object.keys(before).length)
				throw new Error('当前会话已有待应用的更改。请先通过 LuCI 的更改列表核对并处理，本页未提交。');
			return self.handleSave(ev);
		}).then(readPending).then(function(after) {
			var packages = Object.keys(after);
			if (!packages.length) {
				api.notify('info', '配置未发生变更。');
				return;
			}
			ui.changes.renderChangeIndicator(after);
			if (!packages.every(function(pkg) {
				return after[pkg].every(function(change) {
					return isFormChange(pkg, change, self.formMap);
				});
			}))
				throw new Error('暂存区包含本页范围外的更改，已停止应用。请从 LuCI 更改列表核对。');
			// LuCI owns connectivity checks, confirmation and rollback. Its
			// result is a configuration outcome, not physical PON readback.
			return ui.changes.apply(true);
		}).catch(function(err) {
			api.notify('error', err.message || '无法安全应用配置，请检查待处理的更改。');
		});
	}
});
