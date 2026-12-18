// SPDX-License-Identifier: GPL-2.0-only
// Offline verification for ZWRT Unified Global LuCI 25.12 Theme (luci-theme-zwrt):
// 1. Packaging, ucode template syntax/interface alignment, CSS/JS hygiene & jsmin safety
// 2. Dynamic menu discovery (including third-party iStore plugins), breadcrumb, tabs, Cmd+K, theme toggle & drawer
// 3. Seamless homepage integration (zero duplicate sidebar, dynamic version, merged plugin search)
// 4. Real POSIX sh execution tests for uci-defaults migration & stale-theme pruning (incl. post-99_theme guard)
'use strict';

const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');

const repoRoot = path.resolve(__dirname, '../..');
const themeDir = path.join(repoRoot, 'package/zte/luci-theme-zwrt');
const homeDir = path.join(repoRoot, 'package/zte/luci-app-zte-home');

const files = {
	makefile: path.join(themeDir, 'Makefile'),
	headerUt: path.join(themeDir, 'ucode/template/themes/zwrt/header.ut'),
	footerUt: path.join(themeDir, 'ucode/template/themes/zwrt/footer.ut'),
	sysauthUt: path.join(themeDir, 'ucode/template/themes/zwrt/sysauth.ut'),
	cascadeCss: path.join(themeDir, 'htdocs/luci-static/zwrt/cascade.css'),
	logoSvg: path.join(themeDir, 'htdocs/luci-static/zwrt/logo.svg'),
	menuJs: path.join(themeDir, 'htdocs/luci-static/resources/menu-zwrt.js'),
	uci30: path.join(themeDir, 'root/etc/uci-defaults/30_luci-theme-zwrt'),
	uci99Zwrt: path.join(themeDir, 'root/etc/uci-defaults/99_zwrt-theme'),
	uci99Board: path.join(repoRoot, 'target/linux/zte/zx279133/base-files/etc/uci-defaults/99-zx279133-theme'),
	homeJs: path.join(homeDir, 'htdocs/luci-static/resources/view/zte-home/index.js'),
	homeCss: path.join(homeDir, 'htdocs/luci-static/zte-home/home.css')
};

for (const [key, p] of Object.entries(files)) {
	assert.equal(fs.existsSync(p), true, `Missing required file (${key}): ${p}`);
}

// ── 1. Syntax, Packaging, ucode Templates & Hygiene Audit ──────────────────

execFileSync(process.execPath, ['--check', files.menuJs], { stdio: 'pipe' });
execFileSync(process.execPath, ['--check', files.homeJs], { stdio: 'pipe' });
for (const shFile of [files.uci30, files.uci99Zwrt, files.uci99Board]) {
	execFileSync('/bin/sh', ['-n', shFile], { stdio: 'pipe' });
}

const makefileSrc = fs.readFileSync(files.makefile, 'utf8');
const headerSrc = fs.readFileSync(files.headerUt, 'utf8');
const footerSrc = fs.readFileSync(files.footerUt, 'utf8');
const sysauthSrc = fs.readFileSync(files.sysauthUt, 'utf8');
const cascadeSrc = fs.readFileSync(files.cascadeCss, 'utf8');
const menuSrc = fs.readFileSync(files.menuJs, 'utf8');
const homeJsSrc = fs.readFileSync(files.homeJs, 'utf8');
const homeCssSrc = fs.readFileSync(files.homeCss, 'utf8');

assert.match(makefileSrc, /^PKG_NAME:=luci-theme-zwrt$/m);
assert.match(makefileSrc, /^LUCI_PKGARCH:=all$/m);
assert.match(makefileSrc, /^LUCI_DEPENDS:=.*\+luci-base/m);
assert.match(makefileSrc, /include \$\(TOPDIR\)\/feeds\/luci\/luci\.mk/);

// Validate ucode template delimiters & control-block balance
for (const [label, tpl] of [['header.ut', headerSrc], ['footer.ut', footerSrc], ['sysauth.ut', sysauthSrc]]) {
	assert.equal((tpl.match(/\{%/g) || []).length, (tpl.match(/%\}/g) || []).length, `${label}: unbalanced {% %}`);
	assert.equal((tpl.match(/\{\{/g) || []).length, (tpl.match(/\}\}/g) || []).length, `${label}: unbalanced {{ }}`);
	assert.equal((tpl.match(/\{#/g) || []).length, (tpl.match(/#\}/g) || []).length, `${label}: unbalanced {# #}`);
	const ifCount = (tpl.match(/\{%\s*if\s*\(/g) || []).length;
	const endifCount = (tpl.match(/\{%\s*endif\s*-?%\}/g) || []).length;
	assert.equal(ifCount, endifCount, `${label}: unbalanced if/endif (${ifCount} vs ${endifCount})`);
	assert.doesNotMatch(tpl, /<\s*header\b/i, `${label} must never emit <header>`);
	assert.doesNotMatch(tpl, /quickstart/i, `${label} must not reference quickstart`);
	for (const forbidden of ['769', '770', '771', '772', '773', 'PD0', 'D-13', 'woe-hw-d16']) {
		assert.equal(tpl.includes(forbidden), false, `${label} must not contain "${forbidden}"`);
	}
}

// Header contract alignment with LuCI 25.12 & dynamic version + iStore easeicon.css
assert.match(headerSrc, /import\s*\{\s*open\s*\}\s*from\s*'fs'/);
assert.match(headerSrc, /import\s*\{\s*getuid,\s*getspnam\s*\}\s*from\s*'luci\.core'/);
assert.match(headerSrc, /open\('\/etc\/zwrt_version'/);
assert.match(headerSrc, /class="zwrt-theme\b/);
assert.match(headerSrc, /data-zwrt-version=/);
assert.match(headerSrc, /\{\{\s*resource\s*\}\}\/easepi\/easeicon\.css/);
assert.match(headerSrc, /\{\{\s*media\s*\}\}\/cascade\.css/);
assert.match(headerSrc, /id="zwrtSidebar"/);
assert.match(headerSrc, /id="zwrtMainMenu"/);
assert.match(headerSrc, /id="zwrtTopbar"/);
assert.match(headerSrc, /id="zwrtBreadcrumb"/);
assert.match(headerSrc, /id="indicators"/);
assert.match(headerSrc, /id="zwrtQuickSearch"/);
assert.doesNotMatch(headerSrc, /id="zwrtThemeToggle"/, 'light-only ZWRT theme must not render dark-mode toggle');
assert.match(headerSrc, /id="maincontent"/);
assert.match(headerSrc, /id="tabmenu"/);
assert.doesNotMatch(headerSrc, />2\.0</, 'header.ut must never hardcode version 2.0');
assert.match(headerSrc, /<strong>FerroOS<\/strong>/, 'header.ut must display FerroOS brand wordmark');
assert.match(sysauthSrc, /<strong>FerroOS<\/strong>/, 'sysauth.ut must display FerroOS brand wordmark');
assert.match(footerSrc, /\bFerroOS\{%/, 'footer.ut must display FerroOS brand in footer');
assert.match(homeJsSrc, /text:\s*'FerroOS'/, 'luci-app-zte-home index.js must display FerroOS brand');

// Footer self-contained contract
assert.match(footerSrc, /L\.require\('menu-zwrt'\)/);
assert.match(footerSrc, /id="modemenu"/);
assert.match(footerSrc, /import\s*\{\s*open\s*\}\s*from\s*'fs'/);
assert.equal(footerSrc.includes('zwrt_ver_label'), false, 'footer.ut must not reference header.ut-local variables');

// Login page contract
assert.match(sysauthSrc, /include\('header',\s*\{\s*blank_page:\s*true\s*\}\)/);
assert.match(sysauthSrc, /include\('footer',\s*\{\s*blank_page:\s*true\s*\}\)/);
assert.match(sysauthSrc, /name="luci_username"/);
assert.match(sysauthSrc, /name="luci_password"/);
assert.match(sysauthSrc, /if\s*\(fuser\)/);

// CSS integrity (balanced braces, clean light-only tokens, zero Argon purple, zero external URLs)
assert.equal((cascadeSrc.match(/\{/g) || []).length, (cascadeSrc.match(/\}/g) || []).length, 'cascade.css braces must balance');
assert.doesNotMatch(cascadeSrc, /https?:\/\/(?!www\.w3\.org\/2000\/svg)/i, 'cascade.css must contain zero external URLs');
assert.doesNotMatch(cascadeSrc, /#5e72e4|#313961|#6777ef|argon/i, 'cascade.css must contain zero Argon purple remnants');
assert.doesNotMatch(cascadeSrc, /:root\.dark|data-darkmode="true"|body\[theme="dark"\]/i, 'cascade.css must enforce clean light-only theme without dark overrides');
assert.match(cascadeSrc, /--zwrt-bg:\s*#f3f6fa/i);
assert.match(cascadeSrc, /--zwrt-blue:\s*#1464f7/i);
assert.match(cascadeSrc, /--zwrt-hl:\s*#e9f1ff/i);
assert.match(cascadeSrc, /--zwrt-aside:\s*222px/i);
assert.match(homeCssSrc, /\.zwrt-home\.zwrt-home-embedded/);
assert.match(homeCssSrc, /body\.zwrt-home-active:not\(\.zwrt-theme\)/);

// JS security & jsmin hygiene
for (const [label, src] of [['menu-zwrt.js', menuSrc], ['index.js', homeJsSrc]]) {
	assert.equal(/`/.test(src), false, `${label}: must not use backtick template literals (jsmin safety)`);
	assert.equal(/\.(?:inner|outer)HTML\s*=|insertAdjacentHTML|document\.write|\beval\s*\(|new\s+Function\b/.test(src), false, `${label}: unsafe DOM/eval sink`);
	assert.equal(/\b(?:E|el)\(\s*['"]header['"]/.test(src), false, `${label}: must not emit <header>`);
	assert.equal(/https?:\/\/(?!www\.w3\.org\/2000\/svg)/.test(src), false, `${label}: must not reference external CDN`);
	assert.equal(/quickstart/i.test(src), false, `${label}: must not reference quickstart`);
}
assert.doesNotMatch(homeJsSrc, /el\('b',\s*\{\s*text:\s*'2\.0'\s*\}\)/, 'index.js must not hardcode brand version 2.0');

// ── 2. Lightweight DOM Harness ─────────────────────────────────────────────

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

function matchesCompound(el, sel) {
	let rest = sel.trim();
	if (!rest) return false;
	const tagMatch = rest.match(/^[a-zA-Z0-9_-]+/);
	if (tagMatch) {
		if (el.tagName !== tagMatch[0].toUpperCase()) return false;
		rest = rest.slice(tagMatch[0].length);
	}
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
			if (!el.hasAttribute(m[1])) return false;
			if (m[2] !== undefined && el.getAttribute(m[1]) !== m[2]) return false;
			rest = rest.slice(m[0].length);
		} else {
			return false;
		}
	}
	return true;
}

function matchesSimple(el, selector) {
	if (!el || el.nodeType !== 1) return false;
	for (const part of selector.split(',').map(s => s.trim()).filter(Boolean)) {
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
		this.open = false;
		this.value = '';
		this.title = '';
		this.scrollTop = 0;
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
	removeAttribute(k) { delete this._attrs[k]; if (k === 'open') this.open = false; }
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
		while (cur) { if (cur === this) return true; cur = cur.parentNode; }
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
	click() { if (!this.disabled) this.dispatchEvent({ type: 'click' }); }
	focus() {}
	showModal() { this.open = true; this.setAttribute('open', ''); }
	close() { this.open = false; this.removeAttribute('open'); }
	getBoundingClientRect() { return { left: 0, top: 0, right: 600, bottom: 140, width: 600, height: 140 }; }
	scrollIntoView() {}
}

function createShellDom(version) {
	const storage = new Map();
	const docListeners = Object.create(null);
	const winListeners = Object.create(null);

	const html = new FakeElement('html');
	html.className = 'zwrt-theme light';
	html.setAttribute('data-zwrt-theme', '1');
	html.setAttribute('data-darkmode', 'false');
	html.setAttribute('data-zwrt-version', version || '2.1.1');

	const head = new FakeElement('head');
	const body = new FakeElement('body');
	body.className = 'zwrt-theme lang_zh-cn';
	body.setAttribute('theme', 'light');
	body.setAttribute('data-zwrt-version', version || '2.1.1');
	html.appendChild(head);
	html.appendChild(body);

	const makeId = (tag, id, cls) => {
		const n = new FakeElement(tag);
		if (id) n.id = id;
		if (cls) n.className = cls;
		return n;
	};

	const sidebar = makeId('aside', 'zwrtSidebar', 'zwrt-sidebar');
	sidebar.appendChild(makeId('button', 'zwrtNavClose', 'zwrt-icon-btn zwrt-nav-close'));
	sidebar.appendChild(makeId('nav', 'zwrtMainMenu', 'zwrt-nav'));

	const veil = makeId('div', 'zwrtVeil', 'zwrt-veil');
	const topbar = makeId('div', 'zwrtTopbar', 'zwrt-topbar');
	topbar.appendChild(makeId('button', 'zwrtMenuToggle', 'zwrt-icon-btn zwrt-menu-btn'));
	topbar.appendChild(makeId('div', 'zwrtBreadcrumb', 'zwrt-breadcrumb'));
	topbar.appendChild(makeId('div', 'indicators', 'zwrt-indicators'));
	topbar.appendChild(makeId('button', 'zwrtQuickSearch', 'zwrt-search-btn'));

	const maincontent = makeId('div', 'maincontent', 'zwrt-content');
	const tabmenu = makeId('div', 'tabmenu', 'zwrt-tabmenu');
	tabmenu.style.display = 'none';
	const viewDiv = makeId('div', 'view', '');
	maincontent.appendChild(tabmenu);
	maincontent.appendChild(viewDiv);

	const footer = makeId('div', 'zwrtFooter', 'zwrt-footer');
	const modemenu = makeId('ul', 'modemenu', 'zwrt-modemenu');
	modemenu.style.display = 'none';
	footer.appendChild(modemenu);

	const main = makeId('div', 'zwrtMain', 'zwrt-main');
	main.appendChild(topbar);
	main.appendChild(maincontent);
	main.appendChild(footer);

	const shell = makeId('div', 'zwrtShell', 'zwrt-shell');
	shell.appendChild(sidebar);
	shell.appendChild(veil);
	shell.appendChild(main);
	body.appendChild(shell);

	const document = {
		documentElement: html,
		head,
		body,
		hidden: false,
		fullscreenEnabled: true,
		fullscreenElement: null,
		activeElement: null,
		createElement(tag) { return new FakeElement(tag); },
		createElementNS(ns, tag) { return new FakeElement(tag, ns); },
		createTextNode(t) { return new FakeText(t); },
		getElementById(id) { return html.querySelector('#' + id); },
		querySelector(sel) { return html.querySelector(sel); },
		querySelectorAll(sel) { return html.querySelectorAll(sel); },
		addEventListener(type, fn) {
			if (!docListeners[type]) docListeners[type] = [];
			docListeners[type].push(fn);
		},
		removeEventListener(type, fn) {
			if (!docListeners[type]) return;
			docListeners[type] = docListeners[type].filter(f => f !== fn);
		},
		dispatchEvent(ev) {
			for (const fn of (docListeners[ev.type] || []).slice()) fn(ev);
		}
	};

	const window = {
		innerWidth: 1440,
		location: { href: 'http://192.168.1.1/cgi-bin/luci/admin/zwrt-home', reload() {} },
		localStorage: {
			getItem: k => (storage.has(k) ? storage.get(k) : null),
			setItem: (k, v) => { storage.set(k, String(v)); },
			removeItem: k => { storage.delete(k); }
		},
		matchMedia: () => ({ matches: false }),
		addEventListener(type, fn) {
			if (!winListeners[type]) winListeners[type] = [];
			winListeners[type].push(fn);
		},
		removeEventListener(type, fn) {
			if (!winListeners[type]) return;
			winListeners[type] = winListeners[type].filter(f => f !== fn);
		},
		dispatchEvent(ev) {
			for (const fn of (winListeners[ev.type] || []).slice()) fn(ev);
		}
	};

	class FakeCustomEvent {
		constructor(type, init) {
			this.type = type;
			this.detail = init ? init.detail : null;
		}
	}

	return { document, window, CustomEvent: FakeCustomEvent, viewDiv };
}

function makeMenuTree() {
	return {
		children: {
			admin: {
				name: 'admin',
				title: '管理',
				order: 1,
				children: {
					'zwrt-home': { name: 'zwrt-home', title: '网络总览', order: 1 },
					ont: {
						name: 'ont',
						title: '光猫管理',
						order: 15,
						children: {
							config: { name: 'config', title: '光猫配置', order: 10 },
							npu: { name: 'npu', title: '硬件加速', order: 20 },
							olt: { name: 'olt', title: '下联光口（Mini-OLT）', order: 25 },
							roam: { name: 'roam', title: '全光无缝漫游', order: 30 },
							diagnostics: { name: 'diagnostics', title: '诊断维护', order: 40 }
						}
					},
					status: {
						name: 'status',
						title: '状态',
						order: 20,
						children: {
							overview: { name: 'overview', title: '系统概览', order: 1 },
							apps: { name: 'apps', title: '应用流量', order: 5 }
						}
					},
					network: {
						name: 'network',
						title: '网络',
						order: 30,
						children: {
							network: { name: 'network', title: '接口', order: 10 },
							wireless: { name: 'wireless', title: '无线', order: 20 },
							firewall: {
								name: 'firewall',
								title: '防火墙',
								order: 30,
								children: {
									zones: { name: 'zones', title: '常规设置', order: 10 },
									forwards: { name: 'forwards', title: '端口转发', order: 20 }
								}
							}
						}
					},
					services: {
						name: 'services',
						title: '服务',
						order: 40,
						children: {
							ksmbd: { name: 'ksmbd', title: '网络共享', order: 10 },
							ttyd: { name: 'ttyd', title: '终端', order: 20 },
							openclash: { name: 'openclash', title: 'OpenClash 代理', order: 50 },
							adguardhome: { name: 'adguardhome', title: 'AdGuard Home', order: 60 }
						}
					},
					store: { name: 'store', title: 'iStore', order: 50 },
					docker: {
						name: 'docker',
						title: 'Docker 容器',
						order: 55,
						children: {
							overview: { name: 'overview', title: '概览', order: 10 },
							containers: { name: 'containers', title: '容器列表', order: 20 }
						}
					},
					tailscale: { name: 'tailscale', title: 'Tailscale 组网', order: 58 },
					system: {
						name: 'system',
						title: '系统',
						order: 60,
						children: {
							system: { name: 'system', title: '系统属性', order: 10 },
							admin: { name: 'admin', title: '管理权', order: 20 },
							flash: { name: 'flash', title: '备份与升级', order: 30 }
						}
					}
				}
			}
		}
	};
}

function getChildrenSorted(node) {
	if (!node || !node.children) return [];
	return Object.keys(node.children)
		.map(k => Object.assign({ name: k }, node.children[k]))
		.sort((a, b) => (a.order || 999) - (b.order || 999));
}

function runMenuModule(domEnv, dispatchpath, loadImpl) {
	const tree = makeMenuTree();
	const ui = {
		menu: {
			load: loadImpl || (() => Promise.resolve(tree)),
			getChildren: getChildrenSorted
		}
	};
	const L = {
		env: { dispatchpath, requestpath: dispatchpath.slice() },
		url: (...parts) => '/cgi-bin/luci/' + parts.filter(Boolean).map(p => String(p).replace(/^\/+|\/+$/g, '')).join('/')
	};
	const baseclass = {
		extend(proto) {
			const inst = Object.create(proto);
			if (typeof inst.__init__ === 'function') inst.__init__();
			return inst;
		}
	};
	const transformed = menuSrc
		.replace(/^\s*'require\s+baseclass';\s*$/m, '')
		.replace(/^\s*'require\s+ui';\s*$/m, '');
	const wrapped = `(function(baseclass, ui, L, _, window, document, CustomEvent) {\n${transformed}\n})`;
	const fn = vm.runInNewContext(wrapped, {
		Object, Array, String, Number, Boolean, Math, Promise, RegExp, console
	}, { filename: files.menuJs });
	return fn(baseclass, ui, L, s => s, domEnv.window, domEnv.document, domEnv.CustomEvent);
}

function flush() {
	return new Promise(resolve => setImmediate(() => setImmediate(resolve)));
}

async function testDynamicMenuAndThirdPartyPlugins() {
	// Case A: Third-party iStore plugin under Services + firewall sub-tabs
	const dom = createShellDom('2.1.1');
	runMenuModule(dom, ['admin', 'network', 'firewall', 'forwards']);
	await flush();

	const nav = dom.document.getElementById('zwrtMainMenu');
	assert.ok(nav.querySelector('[data-menu-slug="zwrt-home"]'), 'must render 网络总览');
	assert.ok(nav.querySelector('[data-menu-slug="store"]'), 'must render iStore');
	assert.ok(nav.querySelector('[data-menu-slug="tailscale"]'), 'must auto-discover top-level third-party plugin Tailscale');
	assert.ok(nav.querySelector('[data-menu-group="docker"]'), 'must auto-discover top-level third-party plugin group Docker');
	assert.ok(nav.querySelector('[data-menu-slug="services/openclash"]'), 'must auto-discover third-party plugin OpenClash under 服务');
	assert.ok(nav.querySelector('[data-menu-slug="services/adguardhome"]'), 'must auto-discover AdGuard Home under 服务');

	// Verify active group auto-expanded & breadcrumb populated
	const netGroup = nav.querySelector('[data-menu-group="network"]');
	assert.equal(netGroup.classList.contains('is-open'), true, 'active parent group must auto-expand');
	assert.equal(nav.querySelector('[data-menu-slug="network/firewall"]').classList.contains('is-active'), true);
	assert.equal(dom.document.getElementById('zwrtBreadcrumb').textContent, '网络/防火墙/端口转发');

	// Verify 3rd-level tabmenu rendered
	const tabmenu = dom.document.getElementById('tabmenu');
	assert.equal(tabmenu.style.display, '', 'tabmenu must be visible when 3rd-level tabs exist');
	assert.equal(tabmenu.querySelectorAll('li').length, 2);
	assert.equal(tabmenu.querySelector('.tabmenu-item-forwards').classList.contains('active'), true);

	// Verify group accordion click toggles open/close
	const svcGroup = nav.querySelector('[data-menu-group="services"]');
	assert.equal(svcGroup.classList.contains('is-open'), false);
	nav.querySelector('[data-group-trigger="services"]').click();
	assert.equal(svcGroup.classList.contains('is-open'), true);
	nav.querySelector('[data-group-trigger="services"]').click();
	assert.equal(svcGroup.classList.contains('is-open'), false);

	// Verify Cmd+K global quick search finds third-party plugin AND deeper 3rd-level routes recursively
	dom.document.getElementById('zwrtQuickSearch').click();
	const searchModal = dom.document.getElementById('zwrtSearchModal');
	assert.ok(searchModal && searchModal.classList.contains('is-open'), 'quick search modal must open');
	const input = dom.document.getElementById('zwrtSearchInput');
	input.value = 'OpenClash';
	input.dispatchEvent({ type: 'input' });
	const rows = dom.document.querySelectorAll('.zwrt-cmd-row');
	assert.equal(rows.length, 1);
	assert.equal(rows[0].getAttribute('href'), '/cgi-bin/luci/admin/services/openclash');

	input.value = '端口转发';
	input.dispatchEvent({ type: 'input' });
	const deepRows = dom.document.querySelectorAll('.zwrt-cmd-row');
	assert.equal(deepRows.length, 1, 'recursive search index must discover 3rd-level menu routes');
	assert.equal(deepRows[0].getAttribute('href'), '/cgi-bin/luci/admin/network/firewall/forwards');
	assert.equal(deepRows[0].querySelector('.zwrt-cmd-group').textContent, '网络 / 防火墙');

	// Verify light-only theme enforcement clears stale dark-mode state from previous versions
	const darkDom = createShellDom('2.1.3');
	darkDom.document.documentElement.classList.add('dark');
	darkDom.document.documentElement.classList.remove('light');
	darkDom.document.documentElement.setAttribute('data-darkmode', 'true');
	darkDom.document.body.setAttribute('theme', 'dark');
	darkDom.window.localStorage.setItem('zwrt_theme', 'dark');
	runMenuModule(darkDom, ['admin', 'zwrt-home']);
	await flush();
	assert.equal(darkDom.document.documentElement.classList.contains('dark'), false);
	assert.equal(darkDom.document.documentElement.classList.contains('light'), true);
	assert.equal(darkDom.document.documentElement.getAttribute('data-darkmode'), 'false');
	assert.equal(darkDom.document.body.getAttribute('theme'), 'light');
	assert.equal(darkDom.window.localStorage.getItem('zwrt_theme'), null);

	// Verify menu load failure renders retryable Chinese error and recovers on retry
	const errDom = createShellDom('2.1.3');
	let loadAttempt = 0;
	runMenuModule(errDom, ['admin', 'zwrt-home'], () => {
		loadAttempt++;
		if (loadAttempt === 1)
			return Promise.reject(new Error('rpc timeout'));
		return Promise.resolve(makeMenuTree());
	});
	await flush();
	const errBox = errDom.document.querySelector('.zwrt-nav-error');
	assert.ok(errBox, 'failed ui.menu.load() must render .zwrt-nav-error instead of blank sidebar');
	assert.match(errBox.textContent, /菜单加载失败/);
	const retryBtn = errDom.document.querySelector('.zwrt-nav-retry');
	assert.ok(retryBtn, 'failed menu load must provide retry button');
	retryBtn.click();
	await flush();
	assert.equal(errDom.document.querySelector('.zwrt-nav-error'), null, 'retry must clear error box once menu loads');
	assert.ok(errDom.document.querySelector('[data-menu-slug="zwrt-home"]'), 'retry must render full sidebar menu');

	// Verify mobile drawer toggle
	dom.document.getElementById('zwrtMenuToggle').click();
	assert.equal(dom.document.body.classList.contains('zwrt-drawer-open'), true);
	dom.document.getElementById('zwrtVeil').click();
	assert.equal(dom.document.body.classList.contains('zwrt-drawer-open'), false);
}

async function testHomepageEmbeddedIntegration() {
	const dom = createShellDom('2.1.1');
	runMenuModule(dom, ['admin', 'zwrt-home']);
	await flush();

	// On homepage, 光猫管理 group auto-expands for 1-click access
	assert.equal(dom.document.querySelector('[data-menu-group="ont"]').classList.contains('is-open'), true);

	const transformed = homeJsSrc
		.replace(/^\s*'require\s+view';\s*$/m, '')
		.replace(/^\s*'require\s+rpc';\s*$/m, '')
		.replace(/^\s*'require\s+poll';\s*$/m, '');
	const wrapped = `(function(view, rpc, poll, L, window, document, fetch, setTimeout, clearTimeout, CustomEvent) {\n${transformed}\n})`;
	const fn = vm.runInNewContext(wrapped, {
		Object, Array, String, Number, Boolean, Math, Date, Promise, Error, RegExp, isFinite, encodeURIComponent, console
	}, { filename: files.homeJs });

	const homePayload = {
		ok: true, ts_ms: 1000,
		device: { model: 'G100S-17N3', os: 'iStoreOS 25.12', kernel: '7.3.8', uptime_sec: 90000 },
		cpu: { cpu0_khz: 1200000, cpu1_khz: 1200000, cpu0_pct: 5, cpu1_pct: 4 },
		memory: { total_kb: 400000, used_kb: 140000, used_pct: 35 },
		thermal: { soc_c: 47.5, wifi5_c: 49.0, wifi24_c: 45.2, optical_c: 41.3 },
		pon: { present: true, mode: 'XG-PON', state: 'O5 (Operation)', state_num: 5, rx_dbm: -18.8, tx_dbm: 3.1, service_ready: true },
		npu: { hw_offload_enabled: true, offload_enabled: true, hw_flow_pct: 99.2 },
		wifi: { woe_enabled: true, stas: 4, ap5_up: true, ap24_up: true },
		wan: { ifname: 'pppoe-wan', up: true, rx_bytes: 10737418240, tx_bytes: 2147483648, rx_bps: 500000000, tx_bps: 80000000, rtt_ms: 5.2 },
		ports: [{ name: 'pon', up: true, speed: 10000, cap: '10G' }],
		usb: { mounted: false },
		clients: { total: 6, wired: 2, wireless: 4, list: [] },
		apps: { available: false, apps: [] },
		update_summary: { available: true, phase: 'idle', current_version: '2.1.1', latest_version: '2.1.1', update_available: false }
	};

	const viewDef = fn(
		{ extend: o => o },
		{ declare: () => () => Promise.resolve(homePayload) },
		{ add() {}, stop() {} },
		{
			env: { resource: '/luci-static/resources' },
			url: p => '/cgi-bin/luci/' + String(p || '').replace(/^\/+/, ''),
			resource: p => '/luci-static/resources/' + String(p || '').replace(/^\/+/, ''),
			resolveDefault: (p, fb) => Promise.resolve(p).catch(() => fb)
		},
		dom.window,
		dom.document,
		() => Promise.resolve({ ok: true, json: () => Promise.resolve({}) }),
		() => 1,
		() => {},
		dom.CustomEvent
	);

	const initial = await viewDef.load();
	const root = viewDef.render(initial);
	dom.viewDiv.appendChild(root);
	await flush();

	// Zero duplicate sidebar!
	assert.equal(root.classList.contains('zwrt-home-embedded'), true);
	assert.equal(root.querySelector('#sidebar'), null, 'must NOT render a second #sidebar when luci-theme-zwrt is active');
	assert.equal(dom.document.querySelectorAll('aside').length, 1, 'document must contain exactly ONE sidebar');
	assert.equal(typeof dom.window.__zwrtOpenFinder, 'function', 'homepage must bind global topbar search to Finder');

	// Clicking global topbar search opens homepage Finder, which includes dynamically discovered third-party plugins!
	dom.document.getElementById('zwrtQuickSearch').click();
	const finderDlg = root.querySelector('#finder');
	assert.equal(finderDlg.open, true);
	const q = root.querySelector('#query');
	q.value = 'Tailscale';
	q.dispatchEvent({ type: 'input' });
	const hits = root.querySelectorAll('#hits button');
	assert.equal(hits.length, 1, 'homepage Finder must include dynamically installed iStore plugins');
	hits[0].click();
	assert.equal(dom.window.location.href, '/cgi-bin/luci/admin/tailscale');

	viewDef._zwrtCleanup();
	assert.equal(dom.window.__zwrtOpenFinder, undefined, 'cleanup must unbind __zwrtOpenFinder');
	assert.equal(dom.document.body.classList.contains('zwrt-home-embedded'), false);
}

// ── 3. Real Shell Execution Tests for UCI Theme Migration & Pruning ────────

function testUciMigrationScripts() {
	const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'zwrt-theme-uci-'));
	try {
		const binDir = path.join(tmp, 'bin');
		const wwwRoot = path.join(tmp, 'www');
		const stateFile = path.join(tmp, 'theme-target');
		const dbFile = path.join(tmp, 'uci.json');
		fs.mkdirSync(binDir, { recursive: true });
		fs.mkdirSync(path.join(wwwRoot, 'luci-static/zwrt'), { recursive: true });

		// Minimal accurate mock uci CLI backed by JSON file
		const mockUci = path.join(binDir, 'uci');
		fs.writeFileSync(mockUci, `#!/usr/bin/env python3
import json, os, sys
db_path = os.environ['MOCK_UCI_DB']
args = [a for a in sys.argv[1:] if a != '-q']
data = json.load(open(db_path)) if os.path.exists(db_path) else {}
cmd = args[0] if args else ''
if cmd == 'get':
    k = args[1]
    if k == 'luci.themes':
        print('internal')
        sys.exit(0)
    if k in data:
        print(data[k])
        sys.exit(0)
    sys.exit(1)
elif cmd == 'set':
    k, v = args[1].split('=', 1)
    if k != 'luci.themes':
        data[k] = v
    json.dump(data, open(db_path, 'w'))
elif cmd == 'delete':
    data.pop(args[1], None)
    json.dump(data, open(db_path, 'w'))
elif cmd == 'show':
    prefix = args[1]
    if prefix == 'luci.themes':
        print('luci.themes=internal')
    for k in sorted(data):
        if k.startswith(prefix + '.'):
            print(f"{k}='{data[k]}'")
elif cmd == 'commit':
    pass
`, { mode: 0o755 });

		// Simulate iStoreOS 99_theme trying to clobber back to argon (if argon existed, or noop if absent)
		const runScript = (scriptPath, envExtra) => {
			execFileSync('/bin/sh', [scriptPath], {
				env: Object.assign({}, process.env, {
					PATH: `${binDir}:${process.env.PATH}`,
					MOCK_UCI_DB: dbFile,
					ZWRT_WWW_ROOT: wwwRoot,
					ZWRT_THEME_STATE: stateFile
				}, envExtra || {}),
				stdio: 'pipe'
			});
		};

		// Scenario 1: Keep-config upgrade from v2.1.0 (had Argon/Bootstrap/Design in UCI, removed from rootfs)
		fs.writeFileSync(dbFile, JSON.stringify({
			'luci.main.mediaurlbase': '/luci-static/argon',
			'luci.main.zx279133_theme': 'design-v1',
			'luci.themes.Argon': '/luci-static/argon',
			'luci.themes.Bootstrap': '/luci-static/bootstrap',
			'luci.themes.BootstrapDark': '/luci-static/bootstrap-dark',
			'luci.themes.BootstrapLight': '/luci-static/bootstrap-light',
			'luci.themes.Design': '/luci-static/design'
		}));

		runScript(files.uci30, { PKG_UPGRADE: '1' });
		runScript(files.uci99Board);
		// Simulate an old 99_theme clobbering mediaurlbase to argon mid-boot
		const mid = JSON.parse(fs.readFileSync(dbFile, 'utf8'));
		mid['luci.main.mediaurlbase'] = '/luci-static/argon';
		fs.writeFileSync(dbFile, JSON.stringify(mid));
		runScript(files.uci99Zwrt);

		const afterUpgrade = JSON.parse(fs.readFileSync(dbFile, 'utf8'));
		assert.equal(afterUpgrade['luci.main.mediaurlbase'], '/luci-static/zwrt');
		assert.equal(afterUpgrade['luci.main.zx279133_theme'], 'zwrt-v1');
		assert.equal(afterUpgrade['luci.themes.ZWRT'], '/luci-static/zwrt');
		for (const stale of ['Argon', 'Bootstrap', 'BootstrapDark', 'BootstrapLight', 'Design']) {
			assert.equal(afterUpgrade['luci.themes.' + stale], undefined, `stale theme ${stale} must be pruned`);
		}

		// Scenario 2: Idempotent second run keeps identical clean state
		runScript(files.uci99Board);
		runScript(files.uci99Zwrt);
		const afterSecond = JSON.parse(fs.readFileSync(dbFile, 'utf8'));
		assert.deepEqual(afterSecond, afterUpgrade);

		// Scenario 3: Fresh install with empty UCI
		fs.writeFileSync(dbFile, JSON.stringify({}));
		runScript(files.uci30);
		runScript(files.uci99Board);
		runScript(files.uci99Zwrt);
		const afterFresh = JSON.parse(fs.readFileSync(dbFile, 'utf8'));
		assert.equal(afterFresh['luci.main.mediaurlbase'], '/luci-static/zwrt');
		assert.equal(afterFresh['luci.main.zx279133_theme'], 'zwrt-v1');
		assert.equal(afterFresh['luci.themes.ZWRT'], '/luci-static/zwrt');

		// Scenario 4: User manually installs and picks an existing custom theme after zwrt-v1 -> preserved
		fs.mkdirSync(path.join(wwwRoot, 'luci-static/custom'), { recursive: true });
		fs.writeFileSync(dbFile, JSON.stringify({
			'luci.main.mediaurlbase': '/luci-static/custom',
			'luci.main.zx279133_theme': 'zwrt-v1',
			'luci.themes.ZWRT': '/luci-static/zwrt',
			'luci.themes.Custom': '/luci-static/custom'
		}));
		runScript(files.uci30);
		runScript(files.uci99Board);
		runScript(files.uci99Zwrt);
		const afterCustom = JSON.parse(fs.readFileSync(dbFile, 'utf8'));
		assert.equal(afterCustom['luci.main.mediaurlbase'], '/luci-static/custom');
		assert.equal(afterCustom['luci.themes.Custom'], '/luci-static/custom');
	} finally {
		fs.rmSync(tmp, { recursive: true, force: true });
	}
}

async function main() {
	await testDynamicMenuAndThirdPartyPlugins();
	await testHomepageEmbeddedIntegration();
	testUciMigrationScripts();
	console.log('ALL ZWRT GLOBAL THEME CHECKS PASSED (ucode + dynamic menu/plugins + homepage shell reuse + UCI migration/pruning)');
}

main().catch(err => {
	console.error(err);
	process.exit(1);
});
