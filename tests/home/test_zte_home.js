// SPDX-License-Identifier: GPL-2.0-only
// Comprehensive offline verification for ZWRT 2.0 Flagship Homepage:
// 1. Static packaging, LuCI menu/ACL, defconfig symmetry, C<->JS & OTA contract parity, security/hygiene audit
// 2. Full mocked DOM live-render test covering zte.pon.home, luci.zte-ota full upgrade lifecycle,
//    shared snapshot active apps + sprite, Cmd+K command finder, theme toggle, null handling, and XSS safety.
'use strict';

const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const repoRoot = path.resolve(__dirname, '../..');
const homePkgDir = path.join(repoRoot, 'package/zte/luci-app-zte-home');
const makefilePath = path.join(homePkgDir, 'Makefile');
const menuPath = path.join(homePkgDir, 'root/usr/share/luci/menu.d/luci-app-zte-home.json');
const aclPath = path.join(homePkgDir, 'root/usr/share/rpcd/acl.d/luci-app-zte-home.json');
const cssPath = path.join(homePkgDir, 'htdocs/luci-static/zte-home/home.css');
const jsPath = path.join(homePkgDir, 'htdocs/luci-static/resources/view/zte-home/index.js');
const ponAclPath = path.join(repoRoot, 'package/zte/luci-app-zte-pon/root/usr/share/rpcd/acl.d/luci-app-zte-pon.json');
const rpcdCPath = path.join(repoRoot, 'package/zte/zte-pon-tools/rpcd/rpcd_zte_pon.c');
const otaRpcdPath = path.join(repoRoot, 'package/zte/zte-core/files/usr/libexec/rpcd/luci.zte-ota');
const g100sCfgPath = path.join(repoRoot, 'configs/g100s-17n3-istoreos-25.12.defconfig');
const g100pCfgPath = path.join(repoRoot, 'configs/g100p-17n3-256m-istoreos-25.12.defconfig');

// ── 1. Syntax, Packaging, ACL, Defconfig & Static Security/Hygiene Audit ───

for (const p of [makefilePath, menuPath, aclPath, cssPath, jsPath, ponAclPath, rpcdCPath, otaRpcdPath]) {
	assert.equal(fs.existsSync(p), true, `Required file missing: ${p}`);
}

execFileSync(process.execPath, ['--check', jsPath], { stdio: 'pipe' });

const makefile = fs.readFileSync(makefilePath, 'utf8');
const menuJson = JSON.parse(fs.readFileSync(menuPath, 'utf8'));
const aclJson = JSON.parse(fs.readFileSync(aclPath, 'utf8'));
const ponAclJson = JSON.parse(fs.readFileSync(ponAclPath, 'utf8'));
const cssSrc = fs.readFileSync(cssPath, 'utf8');
const jsSrc = fs.readFileSync(jsPath, 'utf8');
const rpcdCSrc = fs.readdirSync(path.dirname(rpcdCPath))
	.filter(f => /\.(c|h|inc)$/.test(f))
	.map(f => fs.readFileSync(path.join(path.dirname(rpcdCPath), f), 'utf8')).join('\n');
const otaRpcdSrc = fs.readFileSync(otaRpcdPath, 'utf8');
const g100sCfg = fs.readFileSync(g100sCfgPath, 'utf8');
const g100pCfg = fs.readFileSync(g100pCfgPath, 'utf8');

// Makefile invariants
assert.match(makefile, /^PKG_NAME:=luci-app-zte-home$/m);
assert.match(makefile, /^LUCI_PKGARCH:=all$/m);
assert.match(makefile, /LUCI_DEPENDS:=.*\+luci-base/);
assert.match(makefile, /LUCI_DEPENDS:=.*\+rpcd/);
assert.match(makefile, /LUCI_DEPENDS:=.*\+zte-pon-tools/);
assert.match(makefile, /LUCI_DEPENDS:=.*\+zte-core/);
assert.match(makefile, /include \$\(TOPDIR\)\/feeds\/luci\/luci\.mk/);
assert.match(makefile, /luci-indexcache/);
assert.match(makefile, /\/etc\/init\.d\/rpcd reload/);

// LuCI menu.d invariants (order: 1 makes admin/zwrt-home default landing page)
assert.ok(menuJson['admin/zwrt-home'], 'menu.d must define admin/zwrt-home');
assert.equal(menuJson['admin/zwrt-home'].title, '网络总览');
assert.equal(menuJson['admin/zwrt-home'].order, 1);
assert.deepEqual(menuJson['admin/zwrt-home'].action, { type: 'view', path: 'zte-home/index' });
assert.deepEqual(menuJson['admin/zwrt-home'].depends, { acl: ['luci-app-zte-home'] });

// rpcd acl.d invariants
const homeAcl = aclJson['luci-app-zte-home'];
assert.ok(homeAcl, 'acl.d must define luci-app-zte-home');
assert.deepEqual(homeAcl.read, { ubus: { 'zte.pon': ['home'] } });
assert.equal(homeAcl.write, undefined, 'home readers must not inherit firmware write access');
assert.doesNotMatch(jsSrc, /zte-apps\/card|callOtaStatus|\.exec(_direct)?\(|pollAppsOnce|poll\.stop\(/);
assert.ok(ponAclJson['luci-app-zte-pon'].read.ubus['zte.pon'].includes('home'), 'luci-app-zte-pon ACL must also include zte.pon.home');

// Both defconfigs must disable quickstart bloat and enable luci-app-zte-home while preserving iStore & ksmbd
for (const [label, cfg] of [['G100S', g100sCfg], ['G100P', g100pCfg]]) {
	assert.match(cfg, /^CONFIG_PACKAGE_luci-app-zte-home=y$/m, `${label}: luci-app-zte-home must be enabled`);
	assert.match(cfg, /^# CONFIG_PACKAGE_quickstart is not set$/m, `${label}: quickstart must be disabled`);
	assert.match(cfg, /^# CONFIG_PACKAGE_luci-app-quickstart is not set$/m, `${label}: luci-app-quickstart must be disabled`);
	assert.match(cfg, /^# CONFIG_PACKAGE_luci-i18n-quickstart-zh-cn is not set$/m, `${label}: luci-i18n-quickstart-zh-cn must be disabled`);
	assert.match(cfg, /^CONFIG_PACKAGE_luci-app-store=y$/m, `${label}: iStore must remain enabled`);
	assert.match(cfg, /^CONFIG_PACKAGE_luci-app-ksmbd=y$/m, `${label}: ksmbd must remain enabled`);
}

// rpcd_zte_pon.c zero-fork & schema parity
assert.match(rpcdCSrc, /UBUS_METHOD_NOARG\("home",\s*rpc_zte_pon_home\)/);
assert.equal(/\b(popen|system|fork|vfork|execve|execvp|execl|posix_spawn)\s*\(/.test(rpcdCSrc), false, 'rpcd_zte_pon.c must contain zero fork/exec/popen/system calls');
for (const field of [
	'"device"', '"compatible"', '"model"', '"os"', '"kernel"', '"uptime_sec"', '"overlay_free_kb"', '"overlay_total_kb"',
	'"cpu"', '"cpu0_khz"', '"cpu1_khz"', '"min_khz"', '"max_khz"', '"governor"', '"cpu0_pct"', '"cpu1_pct"', '"total_pct"', '"sirq_pct"', '"irq_pct"', '"usr_pct"', '"sys_pct"', '"load1"', '"load5"', '"load15"',
	'"memory"', '"total_kb"', '"avail_kb"', '"used_kb"', '"free_kb"', '"buffers_kb"', '"cached_kb"', '"slab_kb"', '"used_pct"', '"zram_total_kb"', '"zram_used_kb"',
	'"thermal"', '"soc_c"', '"wifi5_c"', '"wifi24_c"', '"optical_c"',
	'"pon"', '"present"', '"mode"', '"state"', '"state_num"', '"rx_dbm"', '"tx_dbm"', '"bias_ma"', '"olt_vendor"', '"vendor"', '"onu_id"', '"eqd"', '"service_ready"', '"loid_auth_status"',
	'"npu"', '"offload_enabled"', '"hw_offload_enabled"', '"fullcone"', '"conntrack_hw"', '"conntrack_total"', '"zcam_used"', '"hw_flow_pct"', '"conntrack_sw"', '"apps"', '"update_summary"', '"zram_physical_bytes"', '"zx279201_ready"', '"zx279201_speed_mbps"',
	'"wifi"', '"woe_enabled"', '"stas"', '"ap5_up"', '"ap24_up"',
	'"wan"', '"ifname"', '"up"', '"rx_bytes"', '"tx_bytes"', '"rx_bps"', '"tx_bps"', '"rtt_ms"',
	'"ports"', '"usb"', '"mounted"', '"mountpoint"',
	'"clients"', '"total"', '"wired"', '"wireless"', '"list"'
]) {
	assert.ok(rpcdCSrc.includes(field), `rpcd_zte_pon.c missing JSON field ${field}`);
}

// OTA rpcd contract parity
for (const method of ['status', 'check', 'download', 'verify', 'apply', 'cancel', 'config_get', 'config_set']) {
	assert.ok(otaRpcdSrc.includes(`"${method}"`), `luci.zte-ota rpcd missing method ${method}`);
}

// Strict security, jsmin safety & visible-copy hygiene checks
assert.equal(/\.innerHTML\s*=/.test(jsSrc), false, 'index.js must NEVER assign innerHTML');
assert.equal(/\.outerHTML\s*=/.test(jsSrc), false, 'index.js must NEVER assign outerHTML');
assert.equal(/insertAdjacentHTML|document\.write|\beval\s*\(|new\s+Function\b/.test(jsSrc), false, 'index.js must contain zero unsafe DOM/eval sinks');
assert.equal(/`/.test(jsSrc), false, 'index.js must avoid template literals for OpenWrt jsmin compatibility');
assert.equal(/https?:\/\/(?!www\.w3\.org\/2000\/svg)/.test(jsSrc), false, 'index.js must contain zero external CDN URLs');
assert.equal(/https?:\/\//.test(cssSrc), false, 'home.css must contain zero external CDN URLs');
for (const forbidden of ['769', '770', 'PD0', 'D-13', 'woe-hw-d16', 'SHM 0.6ms']) {
	assert.equal(jsSrc.includes(forbidden), false, `index.js must not contain internal identifier "${forbidden}"`);
	assert.equal(cssSrc.includes(forbidden), false, `home.css must not contain internal identifier "${forbidden}"`);
}
const openBraces = (cssSrc.match(/\{/g) || []).length;
const closeBraces = (cssSrc.match(/\}/g) || []).length;
assert.equal(openBraces, closeBraces, 'home.css braces must be balanced');
assert.doesNotMatch(cssSrc, /:root\.dark|body\[theme="dark"\]|\[data-darkmode="true"\]/i, 'home.css must enforce clean light-only theme without dark overrides');
assert.match(cssSrc, /\.zwrt-home \.apps\s*\{[\s\S]*grid-template-columns:\s*repeat\(3,\s*minmax\(0,\s*1fr\)\)/);
assert.match(cssSrc, /body\.zwrt-home-active/);

// ── 2. Lightweight In-Process DOM + LuCI Runtime Harness ───────────────────

class FakeClassList {
	constructor(el) {
		this._el = el;
		this._set = new Set();
	}
	_syncFromAttr(val) {
		this._set = new Set(String(val || '').trim().split(/\s+/).filter(Boolean));
	}
	_syncToAttr() {
		this._el._attrs.class = Array.from(this._set).join(' ');
	}
	add(...cls) { cls.filter(Boolean).forEach(c => this._set.add(c)); this._syncToAttr(); }
	remove(...cls) { cls.filter(Boolean).forEach(c => this._set.delete(c)); this._syncToAttr(); }
	toggle(c, force) {
		const next = force !== undefined ? !!force : !this._set.has(c);
		if (next) this._set.add(c); else this._set.delete(c);
		this._syncToAttr();
		return next;
	}
	contains(c) { return this._set.has(c); }
}

class FakeText {
	constructor(text) {
		this.nodeType = 3;
		this.nodeValue = String(text);
		this.parentNode = null;
	}
	get textContent() { return this.nodeValue; }
	set textContent(v) { this.nodeValue = String(v); }
}

function matchesSimple(el, selector) {
	if (!el || el.nodeType !== 1) return false;
	const parts = selector.split(',').map(s => s.trim()).filter(Boolean);
	for (const part of parts) {
		const tokens = part.split(/\s+/).filter(Boolean);
		if (!tokens.length) continue;
		if (!matchesCompound(el, tokens[tokens.length - 1])) continue;
		if (tokens.length === 1) return true;
		let cur = el.parentNode;
		let ti = tokens.length - 2;
		while (cur && cur.nodeType === 1 && ti >= 0) {
			if (matchesCompound(cur, tokens[ti])) ti--;
			cur = cur.parentNode;
		}
		if (ti < 0) return true;
	}
	return false;
}

function matchesCompound(el, sel) {
	let rest = sel.trim();
	if (!rest) return false;
	// Tag prefix
	const tagMatch = rest.match(/^[a-zA-Z0-9_-]+/);
	if (tagMatch) {
		if (el.tagName !== tagMatch[0].toUpperCase()) return false;
		rest = rest.slice(tagMatch[0].length);
	}
	// Remaining #id, .class, [attr], [attr="val"]
	while (rest.length > 0) {
		if (rest[0] === '#') {
			const m = rest.match(/^#([a-zA-Z0-9_-]+)/);
			if (!m || el.id !== m[1]) return false;
			rest = rest.slice(m[0].length);
		} else if (rest[0] === '.') {
			const m = rest.match(/^\.([a-zA-Z0-9_-]+)/);
			if (!m || !el.classList.contains(m[1])) return false;
			rest = rest.slice(m[0].length);
		} else if (rest[0] === '[') {
			const m = rest.match(/^\[([a-zA-Z0-9_-]+)(?:=["']?([^\]"']*)["']?)?\]/);
			if (!m) return false;
			const has = el.hasAttribute(m[1]);
			if (!has) return false;
			if (m[2] !== undefined && el.getAttribute(m[1]) !== m[2]) return false;
			rest = rest.slice(m[0].length);
		} else {
			return false;
		}
	}
	return true;
}

class FakeElement {
	constructor(tag, ns) {
		this.nodeType = 1;
		this.tagName = String(tag).toUpperCase();
		this.namespaceURI = ns || null;
		this.parentNode = null;
		this.childNodes = [];
		this._attrs = Object.create(null);
		this._listeners = Object.create(null);
		this.style = Object.create(null);
		this.classList = new FakeClassList(this);
		this.hidden = false;
		this.disabled = false;
		this.checked = false;
		this.open = false;
		this.value = '';
		this.title = '';
		this.scrollTop = 0;
		this.inert = false;
	}
	get id() { return this._attrs.id || ''; }
	set id(v) { this._attrs.id = String(v); }
	get className() { return this._attrs.class || ''; }
	set className(v) {
		this._attrs.class = String(v || '');
		this.classList._syncFromAttr(this._attrs.class);
	}
	get firstChild() { return this.childNodes[0] || null; }
	get lastElementChild() {
		for (let i = this.childNodes.length - 1; i >= 0; i--) {
			if (this.childNodes[i].nodeType === 1) return this.childNodes[i];
		}
		return null;
	}
	get children() { return this.childNodes.filter(c => c.nodeType === 1); }
	get textContent() { return this.childNodes.map(c => c.textContent).join(''); }
	set textContent(v) {
		this.childNodes.forEach(c => { c.parentNode = null; });
		this.childNodes = [];
		if (v !== '' && v != null) this.appendChild(new FakeText(String(v)));
	}
	setAttribute(k, v) {
		const val = String(v);
		this._attrs[k] = val;
		if (k === 'class') this.classList._syncFromAttr(val);
		if (k === 'open') this.open = true;
	}
	getAttribute(k) { return Object.prototype.hasOwnProperty.call(this._attrs, k) ? this._attrs[k] : null; }
	hasAttribute(k) { return Object.prototype.hasOwnProperty.call(this._attrs, k); }
	removeAttribute(k) {
		delete this._attrs[k];
		if (k === 'open') this.open = false;
	}
	appendChild(child) {
		if (child.parentNode) child.parentNode.removeChild(child);
		child.parentNode = this;
		this.childNodes.push(child);
		return child;
	}
	removeChild(child) {
		const idx = this.childNodes.indexOf(child);
		if (idx >= 0) {
			this.childNodes.splice(idx, 1);
			child.parentNode = null;
		}
		return child;
	}
	contains(other) {
		let cur = other;
		while (cur) {
			if (cur === this) return true;
			cur = cur.parentNode;
		}
		return false;
	}
	closest(selector) {
		let cur = this;
		while (cur && cur.nodeType === 1) {
			if (matchesSimple(cur, selector)) return cur;
			cur = cur.parentNode;
		}
		return null;
	}
	querySelectorAll(selector) {
		const out = [];
		const walk = node => {
			for (const c of node.childNodes) {
				if (c.nodeType === 1) {
					if (matchesSimple(c, selector)) out.push(c);
					walk(c);
				}
			}
		};
		walk(this);
		return out;
	}
	querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
	addEventListener(type, fn) {
		if (!this._listeners[type]) this._listeners[type] = [];
		this._listeners[type].push(fn);
	}
	removeEventListener(type, fn) {
		if (!this._listeners[type]) return;
		this._listeners[type] = this._listeners[type].filter(f => f !== fn);
	}
	dispatchEvent(ev) {
		const event = Object.assign({
			target: this,
			currentTarget: this,
			defaultPrevented: false,
			preventDefault() { this.defaultPrevented = true; }
		}, ev);
		let cur = this;
		while (cur) {
			event.currentTarget = cur;
			const list = (cur._listeners && cur._listeners[event.type]) ? cur._listeners[event.type].slice() : [];
			for (const fn of list) fn.call(cur, event);
			cur = cur.parentNode;
		}
		return !event.defaultPrevented;
	}
	click() {
		if (this.disabled) return;
		if (this.tagName === 'INPUT' && this._attrs.type === 'checkbox') {
			this.checked = !this.checked;
			this.dispatchEvent({ type: 'change' });
			return;
		}
		this.dispatchEvent({ type: 'click' });
	}
	focus() { this._doc && (this._doc.activeElement = this); }
	showModal() { this.open = true; this.setAttribute('open', ''); }
	close() { this.open = false; this.removeAttribute('open'); }
	getBoundingClientRect() { return { left: 0, top: 0, right: 600, bottom: 140, width: 600, height: 140 }; }
	scrollIntoView() {}
}

function createFakeDom() {
	const storage = new Map();
	const docListeners = Object.create(null);
	const winListeners = Object.create(null);

	const documentElement = new FakeElement('html');
	const head = new FakeElement('head');
	const body = new FakeElement('body');
	documentElement.appendChild(head);
	documentElement.appendChild(body);

	const document = {
		documentElement,
		head,
		body,
		hidden: false,
		fullscreenEnabled: true,
		fullscreenElement: null,
		activeElement: null,
		createElement(tag) {
			const e = new FakeElement(tag);
			e._doc = document;
			return e;
		},
		createElementNS(ns, tag) {
			const e = new FakeElement(tag, ns);
			e._doc = document;
			return e;
		},
		createTextNode(t) { return new FakeText(t); },
		getElementById(id) { return documentElement.querySelector('#' + id); },
		querySelector(sel) { return documentElement.querySelector(sel); },
		querySelectorAll(sel) { return documentElement.querySelectorAll(sel); },
		addEventListener(type, fn) {
			if (!docListeners[type]) docListeners[type] = [];
			docListeners[type].push(fn);
		},
		removeEventListener(type, fn) {
			if (!docListeners[type]) return;
			docListeners[type] = docListeners[type].filter(f => f !== fn);
		},
		dispatchEvent(ev) {
			const list = (docListeners[ev.type] || []).slice();
			for (const fn of list) fn(ev);
		}
	};

	const window = {
		innerWidth: 1520,
		location: { href: 'http://192.168.1.1/cgi-bin/luci/admin/zwrt-home', reload() { window._reloaded = true; } },
		localStorage: {
			getItem: k => (storage.has(k) ? storage.get(k) : null),
			setItem: (k, v) => { storage.set(k, String(v)); },
			removeItem: k => { storage.delete(k); }
		},
		matchMedia: () => ({ matches: false }),
		confirm: () => true,
		scrollTo() {},
		addEventListener(type, fn) {
			if (!winListeners[type]) winListeners[type] = [];
			winListeners[type].push(fn);
		},
		removeEventListener(type, fn) {
			if (!winListeners[type]) return;
			winListeners[type] = winListeners[type].filter(f => f !== fn);
		}
	};
	return { document, window, docListeners, winListeners };
}

function loadLuciView(jsCode, env) {
	const transformed = jsCode
		.replace(/^\s*'require\s+view';\s*$/m, '')
		.replace(/^\s*'require\s+rpc';\s*$/m, '')
		.replace(/^\s*'require\s+poll';\s*$/m, '');
	const wrapped = `(function(view, rpc, poll, L, window, document, fetch, setTimeout, clearTimeout) {\n${transformed}\n})`;
	const fn = vm.runInNewContext(wrapped, {
		Object, Array, String, Number, Boolean, Math, Date, Promise, Error, RegExp, isFinite, encodeURIComponent, console
	}, { filename: jsPath });
	return fn(env.view, env.rpc, env.poll, env.L, env.window, env.document, env.fetch, env.setTimeout, env.clearTimeout);
}

function flushMicrotasks() {
	return new Promise(resolve => setImmediate(() => setImmediate(resolve)));
}

// ── 3. Realistic Live Payloads (including real hardware strings & XSS vectors) ──

const XSS_PAYLOAD = '<img src=x onerror=alert(1)>';
const XSS_NOTES = 'ZWRT 2.3.1：优化长时间转发稳定性。 ' + XSS_PAYLOAD + ' <script>window.__pwned=1</script>';

function makeHomePayload(overrides) {
	return Object.assign({
		ok: true,
		ts_ms: 123456789,
		rpc_us: 82,
		device: {
			compatible: 'zte,g100p-17n3-256m',
			model: 'G100P-17N3',
			os: 'iStoreOS 25.12',
			kernel: '6.6.86',
			uptime_sec: 6 * 86400 + 14 * 3600 + 120,
			overlay_free_kb: 184320,
			overlay_total_kb: 225280
		},
		cpu: {
			cpu0_khz: 1200000,
			cpu1_khz: 1200000,
			min_khz: 400000,
			max_khz: 1200000,
			governor: 'schedutil',
			cpu0_pct: 4,
			cpu1_pct: 3,
			total_pct: 4,
			sirq_pct: 1,
			irq_pct: 0,
			usr_pct: 2,
			sys_pct: 1,
			load1: '0.18',
			load5: '0.15',
			load15: '0.12'
		},
		memory: {
			total_kb: 391168,
			avail_kb: 246784,
			used_kb: 144384,
			free_kb: 92160,
			buffers_kb: 18432,
			cached_kb: 136192,
			slab_kb: 28672,
			used_pct: 37,
			zram_total_kb: 195584,
			zram_used_kb: 4096
		},
		thermal: {
			soc_c: 48.5,
			wifi5_c: 51.2,
			wifi24_c: 46.8,
			optical_c: 42.8
		},
		pon: {
			present: true,
			mode: 'XG-PON',
			state: 'O5 (Operation)',
			state_num: 5,
			rx_dbm: -19.14,
			tx_dbm: 3.12,
			bias_ma: 14.5,
			olt_vendor: 'HWTC',
			vendor: 'ZTEG',
			onu_id: '12',
			eqd: 45210,
			service_ready: true,
			loid_auth_status: 1
		},
		npu: {
			offload_enabled: true,
			hw_offload_enabled: true,
			fullcone: 2,
			conntrack_hw: 332,
			conntrack_total: 334,
			zcam_used: 418,
			hit_pct: 12.3,
			hw_flow_pct: 99.4,
			conntrack_sw: 1,
			zx279201_ready: true,
			zx279201_speed_mbps: 2500
		},
		wifi: {
			woe_enabled: true,
			mode: 'woe-hw-d16',
			stas: 7,
			ap5_up: true,
			ap24_up: true
		},
		wan: {
			ifname: 'pppoe-wan',
			up: true,
			rx_bytes: 45741404979,
			tx_bytes: 7301444403,
			rx_bps: 684200000,
			tx_bps: 112800000,
			rtt_ms: 6.1
		},
		ports: [
			{ name: 'pon',  cap: '10G/2.5G', up: true,  speed: 10000, duplex: 'full', rx_bps: 684200000, tx_bps: 112800000, rx_bytes: 45741404979, tx_bytes: 7301444403 },
			{ name: 'lan1', cap: '2.5G',     up: true,  speed: 2500,  duplex: 'full', rx_bps: 420000000, tx_bps: 52000000,  rx_bytes: 21000000000, tx_bytes: 3100000000 },
			{ name: 'lan2', cap: '1G',       up: true,  speed: 1000,  duplex: 'full', rx_bps: 80000000,  tx_bps: 12000000,  rx_bytes: 8200000000,  tx_bytes: 1200000000 },
			{ name: 'lan3', cap: '1G',       up: false, speed: 0,     duplex: '',     rx_bps: 0,         tx_bps: 0,         rx_bytes: 0,           tx_bytes: 0 },
			{ name: 'lan4', cap: '1G',       up: false, speed: 0,     duplex: '',     rx_bps: 0,         tx_bps: 0,         rx_bytes: 0,           tx_bytes: 0 },
			{ name: 'lan5', cap: '1G',       up: false, speed: 0,     duplex: '',     rx_bps: 0,         tx_bps: 0,         rx_bytes: 0,           tx_bytes: 0 }
		],
		usb: { mounted: true, device: 'sda1', mountpoint: '/mnt/sda1' },
		clients: {
			total: 9,
			wired: 2,
			wireless: 7,
			list: [
				{ ip: '192.168.1.10', mac: 'aa:bb:cc:dd:ee:01', hostname: 'Mac-mini', kind: 'wired' },
				{ ip: '192.168.1.20', mac: 'aa:bb:cc:dd:ee:02', hostname: 'Evil-' + XSS_PAYLOAD, kind: 'wireless' }
			]
		}
	}, overrides || {});
}

function makeOtaStatus(phase, extraState) {
	return {
		ok: true,
		device: {
			board: 'zte,g100p-17n3-256m',
			board_label: 'ZTE G100P-17N3',
			compat_version: '1.0',
			layout: '256 MiB UBI layout (compat 1.0)',
			current_version: '2.2.1',
			mem_total_bytes: 400556032,
			mem_available_bytes: 252706816
		},
		config: {
			enabled: true,
			channel: 'stable',
			manifest_url: 'https://heroicus.github.io/ZWRT-G100S-17N3/ota/latest.json',
			mirror_mode: 'auto',
			mirror_prefix: 'https://ghfast.top/',
			custom_manifest_url: '',
			check_interval_hours: 12
		},
		check: {
			checked_at: Math.floor(Date.now() / 1000) - 60,
			channel: 'stable',
			source: 'direct',
			board: 'zte,g100p-17n3-256m',
			compat_version: '1.0',
			current_version: '2.2.1',
			update_available: true,
			latest_version: '2.3.1',
			published_at: '2026-12-15T04:00:00Z',
			notes: XSS_NOTES,
			min_version: '1.0.0',
			filename: 'G100SP-17N3-256M-sysupgrade.bin',
			size: 34970005,
			sha256: 'e060cc121fe45e2b61054253742b81b40f2fb9f0e463ab0eb68a31d5d2e2e215',
			artifact_compat_version: '1.0',
			download_url: 'https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v2.3.1/G100SP-17N3-256M-sysupgrade.bin',
			board_supported: true,
			compat_matched: true,
			min_version_ok: true,
			ram_guard: {
				enough_ram: true,
				mem_available_bytes: 252706816,
				required_bytes: 85301653,
				headroom_bytes: 50331648,
				image_size_bytes: 34970005,
				message: 'Memory check passed.'
			},
			error: null
		},
		state: Object.assign({
			phase: phase || 'idle',
			updated_at: 1765771200,
			version: phase === 'idle' ? null : '2.3.1',
			filename: phase === 'idle' ? null : 'G100SP-17N3-256M-sysupgrade.bin',
			expected_sha256: 'e060cc121fe45e2b61054253742b81b40f2fb9f0e463ab0eb68a31d5d2e2e215',
			actual_sha256: phase === 'ready' ? 'e060cc121fe45e2b61054253742b81b40f2fb9f0e463ab0eb68a31d5d2e2e215' : null,
			bytes_done: phase === 'ready' ? 34970005 : 0,
			bytes_total: 34970005,
			percent: phase === 'ready' ? 100 : 0,
			speed_bps: 0,
			eta_sec: null,
			active_source: phase === 'idle' ? null : 'proxy',
			active_url: null,
			keep_config: true,
			ready_to_flash: phase === 'ready',
			sysupgrade_tested: phase === 'ready',
			worker_pid: null,
			curl_pid: null,
			error: null,
			message: null
		}, extraState || {}),
		phase: phase || 'idle',
		current_version: '2.2.1',
		latest_version: '2.3.1',
		update_available: true,
		ready_to_flash: phase === 'ready'
	};
}

const APPS_PAYLOAD = {
	available: true,
	total_apps: 5,
	clients: 9,
	icon_ver: '0df90f2429',
	cols: 10,
	rows: 10,
	apps: [
		{ id: 5101, cat_id: 2, name: '微信', pos: [8, 3], bytes: 185000000, hits: 420, active_sec: 1200, dev_count: 1, devs: ['iPhone 16'] },
		{ id: 5203, cat_id: 1, name: '哔哩哔哩', pos: [4, 5], bytes: 980000000, hits: 860, active_sec: 2400, dev_count: 1, devs: ['Mac mini'] },
		{ id: 5021, cat_id: 3, name: 'Steam游戏', pos: [9, 1], bytes: 1420000000, hits: 310, active_sec: 1800, dev_count: 1, devs: ['Mac mini'] },
		{ id: 5601, cat_id: 6, name: 'iCloud云同步', pos: [8, 8], bytes: 320000000, hits: 140, active_sec: 900, dev_count: 1, devs: ['iPad Pro ' + XSS_PAYLOAD] },
		{ id: 5201, cat_id: 1, name: '抖音', pos: [2, 5], bytes: 640000000, hits: 510, active_sec: 1500, dev_count: 1, devs: ['客厅 TV'] }
	]
};

async function runLiveRenderSuite() {
	const { document, window } = createFakeDom();
	const rpcCalls = [];
	const pollTasks = [];
	let pollStopped = false;
	const timers = [];

	let curHome = makeHomePayload();
	let curOta = makeOtaStatus('idle');
	let curApps = APPS_PAYLOAD;

	const rpc = {
		declare(spec) {
			return function() {
				const params = {};
				if (Array.isArray(spec.params)) {
					for (let i = 0; i < spec.params.length; i++) {
						if (arguments[i] !== undefined) params[spec.params[i]] = arguments[i];
					}
				}
				rpcCalls.push({ object: spec.object, method: spec.method, params });
				if (spec.object === 'zte.pon' && spec.method === 'home')
					return Promise.resolve(Object.assign({}, curHome, { apps: curApps, update_summary: curOta }));
				if (spec.object === 'luci.zte-ota') {
					if (spec.method === 'status') return Promise.resolve(curOta);
					if (spec.method === 'check') return Promise.resolve({ ok: true, cached: false, update_available: true, current_version: '2.2.1', latest_version: '2.3.1', check: curOta.check });
					if (spec.method === 'config_set') {
						if (params.mirror_mode) curOta.config.mirror_mode = params.mirror_mode;
						return Promise.resolve({ ok: true, config: curOta.config });
					}
					if (spec.method === 'download') {
						curOta = makeOtaStatus('downloading', { percent: 45, bytes_done: 15736500, speed_bps: 6291456, eta_sec: 3, active_source: params.source || 'auto', keep_config: params.keep_config !== false });
						return Promise.resolve({ ok: true, started: true, background: true, phase: 'downloading', worker_pid: 4321, keep_config: params.keep_config !== false });
					}
					if (spec.method === 'verify') {
						curOta = makeOtaStatus('ready', { keep_config: params.keep_config !== false });
						return Promise.resolve({ ok: true, phase: 'ready', ready_to_flash: true, keep_config: params.keep_config !== false, state: curOta.state });
					}
					if (spec.method === 'apply') {
						curOta = makeOtaStatus('flashing', { keep_config: params.keep_config !== false });
						return Promise.resolve({ ok: true, phase: 'flashing', keep_config: params.keep_config !== false,
							transaction_id: 'tx-a', boot_id_before: 'old', target_version: '2.3.1', target_build_id: 'abc' });
					}
					if (spec.method === 'cancel') {
						curOta = makeOtaStatus('idle');
						return Promise.resolve({ ok: true, phase: 'idle', state: curOta.state });
					}
				}
				return Promise.resolve({ ok: true });
			};
		}
	};

	const poll = {
		add(fn, sec) { pollTasks.push({ fn, sec }); },
		stop() { pollStopped = true; }
	};

	const L = {
		env: { resource: '/luci-static/resources' },
		url: p => '/cgi-bin/luci/' + String(p || '').replace(/^\/+/, ''),
		resource: p => '/luci-static/resources/' + String(p || '').replace(/^\/+/, ''),
		resolveDefault: (p, fb) => Promise.resolve(p).catch(() => fb)
	};

	const view = { extend: obj => obj };

	const fakeSetTimeout = (fn, ms) => {
		const rec = { id: timers.length + 1, fn, ms, cleared: false };
		timers.push(rec);
		return rec.id;
	};
	const fakeClearTimeout = id => {
		const rec = timers.find(t => t.id === id);
		if (rec) rec.cleared = true;
	};

	const fetchCalls = [];
	const fakeFetch = url => {
		fetchCalls.push(url);
		return Promise.resolve({ ok: true, json: () => Promise.resolve(JSON.parse(fs.readFileSync(
			path.join(repoRoot, 'package/zte/luci-app-zte-sqm/htdocs/luci-static/resources/zte-app-icons/apps.json'), 'utf8'))) });
	};

	const viewDef = loadLuciView(jsSrc, {
		view, rpc, poll, L, window, document, fetch: fakeFetch,
		setTimeout: fakeSetTimeout, clearTimeout: fakeClearTimeout
	});

	assert.equal(viewDef.handleSave, null);
	assert.equal(viewDef.handleSaveApply, null);
	assert.equal(viewDef.handleReset, null);

	const initial = await viewDef.load();
	const root = viewDef.render(initial);
	document.body.appendChild(root);
	await flushMicrotasks();

	// Assert stylesheet injected & body isolation class active
	assert.ok(document.getElementById('zwrt-home-stylesheet-v200'), 'home.css link tag must be injected');
	assert.equal(document.body.classList.contains('zwrt-home-active'), true);
	assert.equal(pollTasks.length, 1, 'only the native home poller is allowed');
	assert.deepEqual(pollTasks.map(t => t.sec), [2]);

	// Assert Header & Sidebar live hydration
	assert.equal(root.querySelector('.status').textContent, '运行正常');
	assert.equal(root.querySelector('.runtime').textContent, '已运行 6 天 14 小时');
	assert.equal(root.querySelector('.device b').textContent, 'G100P-17N3');
	assert.equal(root.querySelector('.device small').textContent, 'iStoreOS 25.12');
	assert.equal(root.querySelector('[data-nav="clients"] small').textContent, '9');

	// Assert Topology live hydration (including real hardware "O5 (Operation)" -> "O5 在线")
	const nodes = root.querySelectorAll('.node');
	assert.equal(nodes[0].querySelector('.k').textContent, 'XG-PON 10G');
	assert.equal(nodes[0].querySelector('.v b').textContent, '\u221219.14');
	assert.equal(nodes[0].querySelector('.way em').textContent, 'O5 在线');
	assert.equal(nodes[1].querySelector('.v b').textContent, '99.4%');
	assert.equal(nodes[1].querySelector('.way em').textContent, '硬件直通');
	assert.equal(nodes[2].querySelector('.k').textContent, 'G100P-17N3');
	assert.equal(nodes[2].querySelector('.v b').textContent, '9');
	const endpoints = root.querySelectorAll('.endpoint');
	assert.equal(endpoints[0].querySelector('.amount b').textContent, '2');
	assert.equal(endpoints[1].querySelector('.amount b').textContent, '7');

	// Assert Traffic card & null-RTT truth check
	const speeds = root.querySelectorAll('.speed');
	assert.equal(speeds[0].querySelector('strong').textContent, '684.2');
	assert.match(speeds[0].querySelector('.total').textContent, /^累计 42\.6 GB$/);
	assert.equal(speeds[1].querySelector('strong').textContent, '112.8');
	assert.match(speeds[1].querySelector('.total').textContent, /^累计 6\.8 GB$/);
	assert.equal(speeds[2].querySelector('strong').textContent, '6.1');
	assert.ok(root.querySelector('#plot').querySelectorAll('path').length >= 6, 'plot must render gridlines + DL/UL curves');

	// Range switcher 60s -> 15s
	root.querySelector('#period').click();
	assert.equal(root.querySelector('#options').hidden, false);
	root.querySelector('[data-count="15"]').click();
	assert.equal(root.querySelector('#period span').textContent, '近 15 秒');
	assert.equal(root.querySelector('[data-count="15"]').getAttribute('aria-pressed'), 'true');
	assert.equal(root.querySelector('.xticks').children[0].textContent, '15s');

	// Assert Hardware card (CPU0/CPU1 MHz & %, sparklines, memory ticks, 4 temps)
	const srows = root.querySelectorAll('.srow');
	assert.equal(srows[0].querySelector('span').textContent, '1200 MHz');
	assert.equal(srows[0].querySelector('strong').textContent, '4%');
	assert.equal(srows[1].querySelector('span').textContent, '1200 MHz');
	assert.equal(srows[1].querySelector('strong').textContent, '3%');
	assert.equal(srows[2].querySelector('span').textContent, '141 / 382 MiB');
	assert.equal(srows[2].querySelector('strong').textContent, '37%');
	assert.match(root.querySelector('#memTicks').style.background, /37%/);
	const thermStrongs = root.querySelectorAll('.thermal strong');
	assert.deepEqual(thermStrongs.map(n => n.textContent), ['48.5°C', '51.2°C', '46.8°C', '42.8°C']);

	// Assert 7 Physical Ports (compact "10G · O5" even when raw cap is "10G/2.5G" & state is "O5 (Operation)")
	assert.match(root.querySelector('.chassis .more').textContent, /3 个网络口已连接/);
	const portBtns = root.querySelectorAll('#ports .port');
	assert.equal(portBtns.length, 7);
	assert.equal(portBtns[0].querySelector('b').textContent, 'PON');
	assert.equal(portBtns[0].querySelector('small').textContent, '10G · O5');
	assert.equal(portBtns[0].classList.contains('pon-up'), true);
	assert.equal(portBtns[1].querySelector('b').textContent, 'LAN 1');
	assert.equal(portBtns[1].querySelector('small').textContent, '2.5 Gbps');
	assert.equal(portBtns[1].classList.contains('gold'), true);
	assert.equal(portBtns[2].querySelector('small').textContent, '1 Gbps');
	assert.equal(portBtns[3].classList.contains('off'), true);
	assert.equal(portBtns[3].querySelector('small').textContent, '未连接');
	assert.equal(portBtns[6].querySelector('b').textContent, 'USB 3.0');
	assert.equal(portBtns[6].querySelector('small').textContent, '已挂载');

	// Assert Active Apps card (real sprite.webp + XSS-safe textContent)
	assert.deepEqual(fetchCalls, ['/luci-static/resources/zte-app-icons/apps.json']);
	assert.ok(rpcCalls.every(c => c.object === 'zte.pon' && c.method === 'home'));
	const appBtns = root.querySelectorAll('#apps .app');
	assert.equal(appBtns.length, 5);
	assert.ok(appBtns[0].querySelector('.app-ico-sprite').style.backgroundImage.includes('/luci-static/resources/zte-app-icons/sprite.webp'));
	assert.equal(root.querySelectorAll('img').length, 0, 'XSS in active apps device name must NOT inject <img>');
	assert.equal(root.querySelectorAll('script').length, 0, 'XSS must NOT inject <script>');

	// Assert Wi-Fi detail modal NEVER leaks raw "woe-hw-d16"
	endpoints[1].click();
	const detailDlg = root.querySelector('#detail');
	assert.equal(detailDlg.open, true);
	assert.equal(detailDlg.textContent.includes('woe-hw-d16'), false, 'visible modal must NEVER leak woe-hw-d16');
	assert.ok(detailDlg.textContent.includes('Wi-Fi 7 · 硬件直通'));
	detailDlg.querySelector('[data-dismiss]').click();
	assert.equal(detailDlg.open, false);

	// Assert Clients detail modal XSS safety
	root.querySelector('[data-nav="clients"]').click();
	assert.equal(detailDlg.open, true);
	assert.ok(detailDlg.textContent.includes('Evil-' + XSS_PAYLOAD), 'hostname should appear as escaped literal text');
	assert.equal(detailDlg.querySelectorAll('img').length, 0, 'hostname XSS must NOT create <img> element');
	detailDlg.querySelector('[data-dismiss]').click();

	// Assert second telemetry poll with rtt_ms: null & optical_c: null renders '--' (zero fabrication)
	curHome = makeHomePayload({
		wan: { ifname: 'pppoe-wan', up: true, rx_bytes: 45900000000, tx_bytes: 7350000000, rx_bps: 710000000, tx_bps: 95000000, rtt_ms: null },
		thermal: { soc_c: 49.0, wifi5_c: 52.0, wifi24_c: 47.0, optical_c: null }
	});
	await pollTasks[0].fn();
	await flushMicrotasks();
	assert.equal(speeds[2].querySelector('strong').textContent, '--');
	assert.equal(thermStrongs[3].textContent, '--°C');

	// Assert OTA pill visibility & complete OTA modal upgrade lifecycle
	const otaPill = root.querySelector('#otaPill');
	assert.equal(otaPill.classList.contains('hide'), false, 'OTA pill must be visible when update_available === true');
	assert.equal(otaPill.textContent, '新版 v2.3.1');

	otaPill.click();
	await flushMicrotasks();
	const otaDlg = root.querySelector('#otaDialog');
	assert.equal(otaDlg.open, true);
	assert.ok(otaDlg.textContent.includes('v2.2.1'));
	assert.ok(otaDlg.textContent.includes('v2.3.1'));
	assert.ok(otaDlg.textContent.includes(XSS_PAYLOAD), 'release notes must render literal text');
	assert.equal(otaDlg.querySelectorAll('img').length, 0, 'OTA release notes XSS must NOT inject <img>');
	assert.equal(otaDlg.querySelectorAll('script').length, 0, 'OTA release notes XSS must NOT inject <script>');

	// Mirror selector calls config_set with ONLY { mirror_mode: 'proxy' } (no null fields!)
	const segBtns = otaDlg.querySelectorAll('.ota-seg button');
	assert.equal(segBtns.length, 3);
	segBtns[2].click(); // 国内镜像
	await flushMicrotasks();
	const cfgSetCall = rpcCalls.find(c => c.object === 'luci.zte-ota' && c.method === 'config_set');
	assert.ok(cfgSetCall, 'clicking mirror segment must invoke luci.zte-ota.config_set');
	assert.deepEqual(cfgSetCall.params, { mirror_mode: 'proxy' }, 'config_set must only pass mirror_mode without null keys');

	// Click 下载并校验 -> native progress snapshot
	const dlBtn = otaDlg.querySelector('.ota-btn-primary');
	assert.equal(dlBtn.textContent, '下载并校验');
	dlBtn.click();
	await flushMicrotasks();
	assert.ok(otaDlg.textContent.includes('45%'), 'downloading modal must display live percent');
	assert.ok(otaDlg.textContent.includes('6.00 MB/s'), 'downloading modal must format byte speed');
	assert.equal(otaPill.textContent, '固件下载 45%');

	// Progress polling never spawns the shell RPC adapter.
	curOta = makeOtaStatus('ready', { keep_config: true });
	await pollTasks[0].fn();
	await flushMicrotasks();
	assert.ok(!rpcCalls.some(c => c.object === 'luci.zte-ota' && c.method === 'status'));
	assert.ok(!timers.some(t => t.ms === 500));
	const steps = otaDlg.querySelectorAll('.ota-step');
	assert.equal(steps.length, 3);
	assert.ok(steps.every(s => s.classList.contains('is-pass')), 'all 3 verification steps must show is-pass when ready');
	assert.equal(otaDlg.querySelector('.ota-btn-primary').textContent, '立即升级');

	// Uncheck keep_config while ready -> triggers luci.zte-ota.verify(false)
	const keepCb = otaDlg.querySelector('input[type="checkbox"]');
	assert.equal(keepCb.checked, true);
	keepCb.click();
	await flushMicrotasks();
	const verifyCall = rpcCalls.find(c => c.object === 'luci.zte-ota' && c.method === 'verify');
	assert.ok(verifyCall, 'toggling keep_config in ready phase must re-run verify');
	assert.deepEqual(verifyCall.params, { keep_config: false });

	// Click 立即升级 -> calls apply(false), suspends ordinary poll, enters flashing state
	otaDlg.querySelector('.ota-btn-primary').click();
	await flushMicrotasks();
	const applyCall = rpcCalls.find(c => c.object === 'luci.zte-ota' && c.method === 'apply');
	assert.ok(applyCall);
	assert.deepEqual(applyCall.params, { keep_config: false });
	assert.equal(pollStopped, false, 'must not stop unrelated LuCI pollers');
	assert.ok(otaDlg.textContent.includes('请勿断电'));
	// An HTTP response, stale boot, wrong transaction, wrong build or version must not finish the upgrade.
	const confirmed = { available: true, phase: 'confirmed', transaction_id: 'tx-a',
		boot_id: 'new', current_version: '2.3.1', build_id: 'abc' };
	for (const overrides of [{ phase: 'flashing' }, { boot_id: 'old' }, { transaction_id: 'tx-b' },
			{ build_id: 'def' }, { current_version: '2.2.1' }, { available: false }, {}]) {
		curOta = Object.assign({}, confirmed, overrides);
		const probe = timers.filter(t => !t.cleared && [3000, 15000].includes(t.ms)).pop();
		assert.ok(probe, 'must keep waiting for authenticated boot receipt');
		probe.cleared = true;
		probe.fn();
		await flushMicrotasks();
		assert.equal(!!window._reloaded, Object.keys(overrides).length === 0);
	}
	otaDlg.close();

	// Assert Cmd+K Command Finder opens, filters, and navigates cleanly
	document.dispatchEvent({ type: 'keydown', key: 'k', metaKey: true, preventDefault() {} });
	const finderDlg = root.querySelector('#finder');
	assert.equal(finderDlg.open, true);
	const queryInput = root.querySelector('#query');
	queryInput.value = '光猫配置';
	queryInput.dispatchEvent({ type: 'input' });
	const hitBtns = root.querySelectorAll('#hits button');
	assert.equal(hitBtns.length, 1);
	assert.ok(hitBtns[0].textContent.includes('光猫配置'));
	document.dispatchEvent({ type: 'keydown', key: 'Enter', target: queryInput, preventDefault() {} });
	assert.equal(window.location.href, '/cgi-bin/luci/admin/ont/config');

	// Assert clean light-only enforcement (no dark-mode toggle button; stale dark state cleared)
	assert.equal(root.querySelector('#theme'), null, 'homepage must not render dark-mode toggle button');
	assert.equal(document.documentElement.classList.contains('dark'), false);
	assert.equal(document.documentElement.classList.contains('light'), true);
	assert.equal(document.documentElement.getAttribute('data-darkmode'), 'false');
	assert.equal(document.body.getAttribute('theme'), 'light');

	// Assert empty active-apps fallback state
	curApps = { available: false, total_apps: 0, clients: 0, apps: [] };
	// Re-enable polling state via fresh render for empty apps check
	viewDef._zwrtCleanup();
	assert.equal(document.body.classList.contains('zwrt-home-active'), false, 'cleanup must remove zwrt-home-active');
	assert.equal(document.documentElement.classList.contains('zwrt-home-active'), false);

	// Fresh render with empty apps & stale dark localStorage -> light mode enforced, no shell, no unsolicited check
	const dom2 = createFakeDom();
	dom2.document.documentElement.classList.add('dark');
	dom2.document.body.setAttribute('theme', 'dark');
	dom2.window.localStorage.setItem('zwrt_theme', 'dark');
	let bgCheckCalled = false;
	const viewDef2 = loadLuciView(jsSrc, {
		view,
		rpc: {
			declare(spec) {
				return function() {
					if (spec.object === 'zte.pon' && spec.method === 'home') return Promise.resolve(makeHomePayload());
					if (spec.object === 'luci.zte-ota' && spec.method === 'status') {
						return Promise.resolve({ ok: true, phase: 'idle', update_available: false, check: null, config: { enabled: true }, state: { phase: 'idle' } });
					}
					if (spec.object === 'luci.zte-ota' && spec.method === 'check') {
						if (arguments[0] === false && arguments[1] === true) bgCheckCalled = true;
						return Promise.resolve({ ok: true, started: true, background: true });
					}
					return Promise.resolve({ ok: true });
				};
			}
		},
		poll: { add() {}, stop() {} },
		L,
		window: dom2.window,
		document: dom2.document,
		fetch: () => Promise.resolve({ ok: true, json: () => Promise.resolve({ available: false, apps: [] }) }),
		setTimeout: fakeSetTimeout,
		clearTimeout: fakeClearTimeout
	});
	const init2 = await viewDef2.load();
	const root2 = viewDef2.render(init2);
	dom2.document.body.appendChild(root2);
	await flushMicrotasks();
	assert.equal(bgCheckCalled, false, 'missing update_summary must not start a background check');
	assert.equal(dom2.document.documentElement.classList.contains('dark'), false, 'stale dark class must be cleared');
	assert.equal(dom2.document.body.getAttribute('theme'), 'light', 'stale dark theme attr must be reset to light');
	assert.equal(dom2.window.localStorage.getItem('zwrt_theme'), null, 'stale dark localStorage key must be cleared');
	assert.equal(root2.querySelector('#otaPill').classList.contains('hide'), true, 'OTA pill must stay hidden when no update available');
	assert.equal(root2.querySelector('#apps .apps-empty').textContent, '暂无活跃应用');
	viewDef2._zwrtCleanup();

	// Stale/missing check cache with available update_summary triggers ONE passive background check,
	// never repeated by 2s polls; disabled OTA config triggers zero checks.
	for (const tc of [
		{ name: 'missing-cache', enabled: true, check: null, expectedCalls: 1 },
		{ name: 'stale-cache', enabled: true, check: { checked_at: Math.floor(Date.now() / 1000) - 7 * 3600, current_version: '2.3.1', update_available: false, error: null }, expectedCalls: 1 },
		{ name: 'error-cache', enabled: true, check: { checked_at: Math.floor(Date.now() / 1000) - 30, current_version: '2.3.1', update_available: false, error: 'timeout' }, expectedCalls: 1 },
		{ name: 'disabled-ota', enabled: false, check: null, expectedCalls: 0 }
	]) {
		const domOta = createFakeDom();
		const pollOta = [];
		const otaCheckCalls = [];
		const summary = {
			available: true,
			current_version: '2.3.1',
			phase: 'idle',
			update_available: false,
			config: { enabled: tc.enabled, check_interval_hours: 6 },
			state: { phase: 'idle' },
			check: tc.check
		};
		const viewDefOta = loadLuciView(jsSrc, {
			view,
			rpc: {
				declare(spec) {
					return function() {
						if (spec.object === 'zte.pon' && spec.method === 'home')
							return Promise.resolve(makeHomePayload({ update_summary: summary }));
						if (spec.object === 'luci.zte-ota' && spec.method === 'check') {
							otaCheckCalls.push({ force: arguments[0], background: arguments[1], channel: arguments[2] });
							return Promise.resolve({ ok: true, started: true, background: true });
						}
						return Promise.resolve({ ok: true });
					};
				}
			},
			poll: { add(fn, sec) { pollOta.push({ fn, sec }); }, stop() {} },
			L,
			window: domOta.window,
			document: domOta.document,
			fetch: () => Promise.resolve({ ok: true, json: () => Promise.resolve({ available: false, apps: [] }) }),
			setTimeout: fakeSetTimeout,
			clearTimeout: fakeClearTimeout
		});
		const initOta = await viewDefOta.load();
		const rootOta = viewDefOta.render(initOta);
		domOta.document.body.appendChild(rootOta);
		await flushMicrotasks();
		await pollOta[0].fn();
		await pollOta[0].fn();
		await flushMicrotasks();
		assert.equal(otaCheckCalls.length, tc.expectedCalls, `${tc.name}: expected ${tc.expectedCalls} passive background check(s)`);
		if (tc.expectedCalls === 1) {
			assert.deepEqual(otaCheckCalls[0], { force: false, background: true, channel: null });
		}
		viewDefOta._zwrtCleanup();
	}

	// Assert trafficRing cadence dedup (< 1000ms bursts do not shift X-axis) & RTT edge values
	const dom3 = createFakeDom();
	const poll3 = [];
	let curHome3 = makeHomePayload({
		ts_ms: 10000,
		wan: { ifname: 'pppoe-wan', up: true, rx_bytes: 1000000, tx_bytes: 200000, rx_bps: 371000000, tx_bps: 35000000, rtt_ms: 6.4 }
	});
	const viewDef3 = loadLuciView(jsSrc, {
		view,
		rpc: {
			declare(spec) {
				return function() {
					if (spec.object === 'zte.pon' && spec.method === 'home') return Promise.resolve(curHome3);
					return Promise.resolve({ ok: true });
				};
			}
		},
		poll: { add(fn, sec) { poll3.push({ fn, sec }); }, stop() {} },
		L,
		window: dom3.window,
		document: dom3.document,
		fetch: () => Promise.resolve({ ok: true, json: () => Promise.resolve({ available: false, apps: [] }) }),
		setTimeout: fakeSetTimeout,
		clearTimeout: fakeClearTimeout
	});
	const init3 = await viewDef3.load();
	const root3 = viewDef3.render(init3);
	dom3.document.body.appendChild(root3);
	await flushMicrotasks();
	const speeds3 = root3.querySelectorAll('.speed');
	const dlCurveSegments = () => {
		const strokePath = root3.querySelectorAll('#plot path').find(p => p.getAttribute('stroke') === 'var(--chart)');
		assert.ok(strokePath, 'download curve path must exist');
		return (strokePath.getAttribute('d').match(/ C/g) || []).length;
	};
	assert.equal(speeds3[0].querySelector('strong').textContent, '371.0');
	assert.equal(speeds3[1].querySelector('strong').textContent, '35.0');
	assert.equal(speeds3[2].querySelector('strong').textContent, '6.4');
	assert.equal(dlCurveSegments(), 0);

	// Normal +2000 ms poll -> appends slot (1 Bezier segment)
	curHome3 = makeHomePayload({
		ts_ms: 12000,
		wan: { ifname: 'pppoe-wan', up: true, rx_bytes: 93750000, tx_bytes: 8950000, rx_bps: 371000000, tx_bps: 35000000, rtt_ms: 6.8 }
	});
	await poll3[0].fn();
	await flushMicrotasks();
	assert.equal(dlCurveSegments(), 1);
	assert.equal(speeds3[2].querySelector('strong').textContent, '6.8');

	// Off-cadence +250 ms burst (e.g. OTA refresh / visibilitychange) -> updates head in place without shifting slots
	curHome3 = makeHomePayload({
		ts_ms: 12250,
		wan: { ifname: 'pppoe-wan', up: true, rx_bytes: 93750000, tx_bytes: 8950000, rx_bps: 371000000, tx_bps: 35000000, rtt_ms: 0 }
	});
	await poll3[0].fn();
	await flushMicrotasks();
	assert.equal(dlCurveSegments(), 1, 'off-cadence <1000ms poll must not inject extra trafficRing slot');
	assert.equal(speeds3[2].querySelector('strong').textContent, '--', 'non-positive rtt_ms must render --');

	// Next +2000 ms poll -> advances cleanly to 2 Bezier segments
	curHome3 = makeHomePayload({
		ts_ms: 14000,
		wan: { ifname: 'pppoe-wan', up: true, rx_bytes: 186500000, tx_bytes: 17700000, rx_bps: 371000000, tx_bps: 35000000, rtt_ms: 6.2 }
	});
	await poll3[0].fn();
	await flushMicrotasks();
	assert.equal(dlCurveSegments(), 2);
	assert.equal(speeds3[0].querySelector('strong').textContent, '371.0');
	assert.equal(speeds3[2].querySelector('strong').textContent, '6.2');

	// Verify FerroOS brand wordmark & optional ZFP V4.0 O(1) ZCAM capacity + native multicast display in accel modal
	assert.match(root3.textContent, /FerroOS/, 'Homepage must render FerroOS branding');
	curHome3 = makeHomePayload({
		ts_ms: 16000,
		npu: {
			offload_enabled: true, hw_offload_enabled: true, fullcone: 2,
			conntrack_hw: 300, conntrack_sw: 10, conntrack_total: 310,
			zcam_used: 142, zcam_capacity: 5120, hw_flow_pct: 96.8,
			mcast_offload: true, mcast_active_groups: 4,
			zx279201_ready: true, zx279201_speed_mbps: 2500
		}
	});
	await poll3[0].fn();
	await flushMicrotasks();
	const accelBtn = root3.querySelector('[data-detail="accel"]');
	assert.ok(accelBtn, 'accel topology node must exist');
	accelBtn.click();
	await flushMicrotasks();
	const detailText = root3.querySelector('#detail').textContent;
	assert.match(detailText, /142 \/ 5120/, 'accel detail modal must show ZFP V4.0 zcam_used / zcam_capacity when present');
	assert.match(detailText, /原生组播卸载/, 'accel detail modal must show native multicast offload row when present');
	assert.match(detailText, /已开启 · 4 个活跃组/);
	assert.equal(typeof dom3.window.__zwrtOpenOta, 'function', 'homepage must expose window.__zwrtOpenOta');
	viewDef3._zwrtCleanup();
	assert.equal(dom3.window.__zwrtOpenOta, undefined, 'cleanup must remove window.__zwrtOpenOta');

	// ── Preload Global Auto-Popup OTA Modal (preload/zte_ota_notify.js) ───
	const notifyPath = path.join(homePkgDir, 'htdocs/luci-static/resources/preload/zte_ota_notify.js');
	assert.equal(fs.existsSync(notifyPath), true, 'preload/zte_ota_notify.js must exist');
	execFileSync(process.execPath, ['--check', notifyPath], { stdio: 'pipe' });
	const notifySrc = fs.readFileSync(notifyPath, 'utf8');
	assert.equal(/`/.test(notifySrc), false, 'zte_ota_notify.js must avoid template literals');
	assert.equal(/\.(?:inner|outer)HTML\s*=|insertAdjacentHTML|document\.write|\beval\s*\(/.test(notifySrc), false, 'zte_ota_notify.js must never use unsafe DOM sinks');
	assert.equal(/poll\.add\s*\(/.test(notifySrc), false, 'zte_ota_notify.js must not register background poll.add');
	assert.equal(/\bel\(\s*['"]header['"]/.test(notifySrc), false, 'zte_ota_notify.js must not emit <header>');

	function runNotifyScenario(opts) {
		const domN = createFakeDom();
		const ind = domN.document.createElement('div');
		ind.setAttribute('id', 'indicators');
		domN.document.body.appendChild(ind);
		if (opts.hidden) domN.document.hidden = true;
		if (opts.loginPage) {
			const lf = domN.document.createElement('form');
			lf.setAttribute('id', 'zwrtLoginForm');
			domN.document.body.appendChild(lf);
		}
		const storage = Object.assign({}, opts.storage || {});
		domN.window.localStorage = {
			getItem: k => (Object.prototype.hasOwnProperty.call(storage, k) ? storage[k] : null),
			setItem: (k, v) => { storage[k] = String(v); },
			removeItem: k => { delete storage[k]; }
		};
		const rpcCalls = [];
		const baseclass = { extend: obj => obj };
		const ctx = vm.createContext({
			baseclass,
			rpc: {
				declare(spec) {
					return function(...args) {
						rpcCalls.push(spec.method);
						if (spec.method === 'status') return Promise.resolve(opts.status);
						if (spec.method === 'check') return opts.checkReject ? Promise.reject(new Error('403')) : Promise.resolve({ ok: true });
						return Promise.resolve({});
					};
				}
			},
			L: { url: p => '/cgi-bin/luci/' + p, env: { sessionid: opts.unauth ? '' : 'sess123' } },
			window: domN.window,
			document: domN.document,
			Date,
			setTimeout: () => 1,
			clearTimeout: () => {}
		});
		const cleaned = notifySrc.replace(/^'require [^']+';\s*$/gm, '');
		const mod = vm.runInContext('(function(){\n' + cleaned + '\n})()', ctx);
		const inst = Object.create(mod);
		inst.__init__();
		return { domN, storage, rpcCalls, inst };
	}

	// 1) Auto-pops modal + top badge on eligible update (and sanitizes XSS notes)
	const updPayload = {
		ok: true, available: true, phase: 'idle',
		current_version: '3.0.1', latest_version: '3.0.2', update_available: true,
		config: { enabled: true },
		check: {
			checked_at: Math.floor(Date.now() / 1000),
			update_available: true, latest_version: '3.0.2',
			board_supported: true, compat_matched: true, min_version_ok: true,
			notes: '多镜像自动容灾 <img src=x onerror=alert(1)>'
		}
	};
	const s1 = runNotifyScenario({ status: updPayload });
	await flushMicrotasks();
	assert.deepEqual(s1.rpcCalls, ['status']);
	const modal1 = s1.domN.document.getElementById('ferroosOtaNotifyDialog');
	assert.ok(modal1, 'eligible update must auto-open modal');
	assert.match(modal1.textContent, /v3\.0\.1/);
	assert.match(modal1.textContent, /v3\.0\.2/);
	assert.match(modal1.textContent, /多镜像自动容灾/);
	assert.ok(s1.domN.document.getElementById('ferroosOtaTopBadge'), 'non-home page must render top OTA badge');

	// Clicking 稍后提醒 sets 6h snooze and closes modal
	const snoozeBtn = modal1.querySelectorAll('button').find(b => b.textContent === '稍后提醒');
	assert.ok(snoozeBtn);
	snoozeBtn.click();
	assert.equal(s1.domN.document.getElementById('ferroosOtaNotifyDialog'), null);
	assert.ok(Number(s1.storage.ferroos_ota_snooze_until) > Date.now() + 5 * 3600 * 1000);

	// 2) Snoozed or ignored same version suppresses modal but keeps top badge
	const s2 = runNotifyScenario({ status: updPayload, storage: { ferroos_ota_ignored_ver: '3.0.2' } });
	await flushMicrotasks();
	assert.equal(s2.domN.document.getElementById('ferroosOtaNotifyDialog'), null, 'ignored version must suppress auto-popup');
	assert.ok(s2.domN.document.getElementById('ferroosOtaTopBadge'), 'ignored version must still keep top badge');

	// Next version (3.0.3) re-enables auto-popup automatically
	const s3 = runNotifyScenario({
		status: Object.assign({}, updPayload, { latest_version: '3.0.3', check: Object.assign({}, updPayload.check, { latest_version: '3.0.3' }) }),
		storage: { ferroos_ota_ignored_ver: '3.0.2' }
	});
	await flushMicrotasks();
	assert.ok(s3.domN.document.getElementById('ferroosOtaNotifyDialog'), 'newer version must override old ignored version');

	// 3) Hidden tab, login page, or active download suppresses auto-popup
	const sHidden = runNotifyScenario({ status: updPayload, hidden: true });
	await flushMicrotasks();
	assert.deepEqual(sHidden.rpcCalls, [], 'hidden tab must defer OTA status check');

	const sLogin = runNotifyScenario({ status: updPayload, loginPage: true });
	await flushMicrotasks();
	assert.deepEqual(sLogin.rpcCalls, [], 'login page must never call OTA RPC');

	const sDownloading = runNotifyScenario({ status: Object.assign({}, updPayload, { phase: 'downloading' }) });
	await flushMicrotasks();
	assert.equal(sDownloading.domN.document.getElementById('ferroosOtaNotifyDialog'), null, 'active download must not auto-popup');

	// 4) Stale check triggers non-blocking check and swallows read-only rejection
	const sStale = runNotifyScenario({
		status: { ok: true, available: true, phase: 'idle', update_available: false, config: { enabled: true }, check: { checked_at: 0 } },
		checkReject: true
	});
	await flushMicrotasks();
	assert.deepEqual(sStale.rpcCalls, ['status', 'check']);

	console.log('ALL FerroOS 3.0.2 HOMEPAGE & AUTO-POPUP OTA CHECKS PASSED');
}

runLiveRenderSuite().catch(err => {
	console.error(err);
	process.exit(1);
});
