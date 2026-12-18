'use strict';
// Offline LuCI + rpcd fixtures. No device connections, real credentials or shell calls.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const root = require('node:path').resolve(__dirname, '../../package/zte/luci-app-zte-sqm');
const src = fs.readFileSync(root + '/htdocs/luci-static/resources/view/network/zte-sqm.js', 'utf8');
const acl = JSON.parse(fs.readFileSync(root + '/root/usr/share/rpcd/acl.d/luci-app-zte-sqm.json'))['luci-app-zte-sqm'];
const writes = [], prompts = [], notices = [];
let accept = false, writable = true, clock = 0;
let setResponse, polls = [], broken = '';
const states = {
	mru: { supported: true, configured: false, active: null, pending: false, reason: '策略无法回读' },
	mlo: { supported: true, legacy: false, configured: false, managed: false, pending: false, active: false, links: 0 }
};
const result = data => ({ code: 0, stdout: JSON.stringify(data) });
const api = {
	async exec(cmd, args) {
		const key = cmd === '/usr/sbin/zte-mru' ? 'mru' : 'mlo';
		const command = [cmd, ...args].join(' ');
		if (args[0] === 'status') {
			assert.deepEqual(acl.read.file[command], ['exec']);
			if (key === broken) return { code: 0, stdout: '' };
			if (key === 'mlo' && polls.length) {
				const update = polls.shift();
				if (!update) throw new Error('link lost');
				Object.assign(states.mlo, update);
			}
			return result({ ok: true, [key]: states[key] });
		}
		assert.deepEqual(acl.write.file[command], ['exec']);
		assert.equal(acl.read.file[command], undefined);
		writes.push(command);
		return setResponse || result({ ok: true });
	}
};
const stubs = {
	view: { extend: obj => obj }, rpc: { declare() {} }, fs: api,
	L: { resource: s => s, hasViewPermission: () => writable },
	window: {
		confirm(msg) { prompts.push(msg); return accept; },
		setTimeout(fn, ms) { clock += ms; fn(); }
	},
	Date: { now: () => clock },
	document: { createTextNode: text => ({ text }) },
	E: (tag, attrs, children) => ({ tag, attrs, children }),
	dom: { content() {} },
	ui: {
		createHandlerFn() {},
		addNotification: (_, msg, type) => notices.push([type, msg.children])
	}
};
const page = Function(...Object.keys(stubs), src)(...Object.values(stubs));
page.formMap = { readonly: false };
const text = () => JSON.stringify(page.buildWifi7());
(async () => {
	await page.refreshWifi7();
	assert.equal(text().match(/"role":"switch"/g).length, 2);
	assert.match(text(), /当前策略未知/);
	assert.match(text(), /策略无法回读/);
	assert.match(text(), /前导码打孔策略/);
	assert.match(text(), /同一设备.*名称和口令相同.*不新增 SSID/);
	assert.doesNotMatch(text(), /专用热点|新建的 WPA3/);
	assert.doesNotMatch(text(), /cbi-button-positive/);
	writable = false;
	await page.changeWifi7('mlo');
	assert.equal(prompts.length, 0);
	writable = true;
	await page.changeWifi7('mru');
	assert.match(prompts.at(-1), /不会自动重启/);
	assert.deepEqual(writes, []);
	accept = true;
	states.mru.configured = true;
	states.mru.pending = true;
	await page.changeWifi7('mru');
	assert.deepEqual(writes.splice(0), ['/usr/sbin/zte-mru set 1']);
	assert.match(text(), /已保存为开启 · 当前策略未知 · 配置尚未生效/);
	states.mru.configured = false;
	states.mru.pending = false;
	await page.changeWifi7('mru');
	assert.deepEqual(writes.splice(0), ['/usr/sbin/zte-mru set 0']);
	polls = [{ pending: true }, null, { pending: false, configured: true, managed: true, active: true,
		links: 2, ssid: '<fixture>' }];
	const write = page.changeWifi7('mlo');
	assert.equal(page.canSwitchWifi7('mlo'), false);
	await write;
	assert.match(prompts.at(-1), /原位合并.*不新增 SSID.*WPA3-SAE.*PMF.*WPA2.*无法连接.*关闭后恢复.*重载/);
	assert.deepEqual(writes.splice(0), ['/usr/sbin/zte-wifi7 set-mlo 1']);
	assert.match(text(), /MLO 接入点已运行 · 2 条链路/);
	assert.match(text(), /尚未确认有终端同时接入/);
	assert.match(text(), /"text":"原热点名称 <fixture>"/);
	assert.equal(clock, 4000);
	for (const [active, reason] of [
		[true, '托管热点已被手动修改；关闭将恢复开启 MLO 前的原双频配置'],
		[false, '5G 信道设为 auto 会导致 MLO 5G 链路无法就绪，请改用固定信道（如 149）或关闭 MLO']
	]) {
		Object.assign(states.mlo, { active, links: active ? 2 : 1, reason });
		await page.refreshWifi7();
		assert.ok(text().includes(reason));
		assert.equal(page.canSwitchWifi7('mlo'), true);
	}
	polls = [{ pending: false, configured: false, managed: false, active: false, links: 0, reason: '' }];
	await page.changeWifi7('mlo');
	assert.deepEqual(writes.splice(0), ['/usr/sbin/zte-wifi7 set-mlo 0']);
	assert.match(prompts.at(-1), /恢复合并前.*两份热点配置/);
	// Legacy or missing capability fields must never invoke an old enable path.
	for (const legacy of [true, undefined]) {
		states.mlo.legacy = legacy;
		await page.refreshWifi7();
		await page.changeWifi7('mlo');
		assert.deepEqual(writes, []);
	}
	Object.assign(states.mlo, { legacy: true, configured: true, managed: true, active: true });
	await page.refreshWifi7();
	assert.match(text(), /旧版配置，仅可关闭/);
	polls = [{ legacy: false, configured: false, managed: false, active: false }];
	await page.changeWifi7('mlo');
	assert.match(prompts.at(-1), /只移除旧版本/);
	assert.deepEqual(writes.splice(0), ['/usr/sbin/zte-wifi7 set-mlo 0']);
	states.mlo.supported = false;
	states.mlo.reason = '双频热点口令不同，无法安全转换';
	await page.refreshWifi7();
	assert.match(text(), /双频热点口令不同，无法安全转换/);
	await page.changeWifi7('mlo');
	assert.deepEqual(writes, []);
	Object.assign(states.mlo, { managed: true, configured: true });
	await page.refreshWifi7();
	assert.equal(page.canSwitchWifi7('mlo'), false);
	Object.assign(states.mlo, { managed: false, configured: false, supported: true, reason: '' });
	broken = 'mru';
	await page.refreshWifi7();
	assert.equal(page.canSwitchWifi7('mru'), false);
	assert.equal(page.canSwitchWifi7('mlo'), true);
	for (setResponse of [{ code: 7 }, result({ ok: false, error: '验证失败' }), { code: 0, stdout: 'bad json' }]) {
		await page.changeWifi7('mlo');
		assert.equal(notices.at(-1)[0], 'error');
	}
	setResponse = null;
	polls = [{ last_error: '回滚完成' }];
	await page.changeWifi7('mlo');
	assert.match(notices.at(-1)[1], /回滚完成/);
	polls = [{ pending: true, last_error: '' }];
	await page.changeWifi7('mlo');
	assert.match(notices.at(-1)[1], /尚未确认.*DFS/);
	assert.equal(clock, 334000);
	assert.equal(page.canSwitchWifi7('mlo'), false);
	assert.equal(writes.length, 5, 'never replay a setter');
	for (const section of ['read', 'write'])
		assert.ok(!Object.keys(acl[section].file).some(c => /zte-(mru|wifi7).*\*/.test(c)));
	console.log('Wi-Fi 7 UI fixtures passed');
})().catch(err => { console.error(err); process.exitCode = 1; });
