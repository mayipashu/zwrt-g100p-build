'use strict';
'require view';
'require rpc';
'require poll';

var SVG_NS = 'http://www.w3.org/2000/svg';
var CSS_ID = 'zwrt-home-stylesheet-v200';
var THEME_STORAGE_KEY = 'zwrt_theme';

/* ── RPC Declarations ───────────────────────────────────────────────── */

var callPonHome = rpc.declare({
	object: 'zte.pon',
	method: 'home',
	expect: { '': {} }
});

var callOtaCheck = rpc.declare({
	object: 'luci.zte-ota',
	method: 'check',
	params: [ 'force', 'background', 'channel' ],
	expect: { '': {} }
});

var callOtaDownload = rpc.declare({
	object: 'luci.zte-ota',
	method: 'download',
	params: [ 'background', 'source', 'keep_config' ],
	expect: { '': {} }
});

var callOtaVerify = rpc.declare({
	object: 'luci.zte-ota',
	method: 'verify',
	params: [ 'keep_config' ],
	expect: { '': {} }
});

var callOtaApply = rpc.declare({
	object: 'luci.zte-ota',
	method: 'apply',
	params: [ 'keep_config' ],
	expect: { '': {} }
});

var callOtaCancel = rpc.declare({
	object: 'luci.zte-ota',
	method: 'cancel',
	expect: { '': {} }
});

var callOtaSetMirror = rpc.declare({
	object: 'luci.zte-ota',
	method: 'config_set',
	params: [ 'mirror_mode' ],
	expect: { '': {} }
});

/* ── URL & Safe DOM Helpers (Safe DOM only) ─────────────────────────── */

function luciUrl(path) {
	if (typeof L !== 'undefined' && typeof L.url === 'function')
		return L.url(path);
	return '/cgi-bin/luci/' + String(path || '').replace(/^\/+/, '');
}

function staticResource(subpath) {
	if (typeof L !== 'undefined' && typeof L.resource === 'function')
		return L.resource(subpath);
	return '/luci-static/resources/' + String(subpath || '').replace(/^\/+/, '');
}

function homeCssUrl() {
	if (typeof L !== 'undefined' && L.env && typeof L.env.resource === 'string' && L.env.resource)
		return L.env.resource.replace(/\/resources\/?$/, '') + '/zte-home/home.css?v=201';
	return '/luci-static/zte-home/home.css?v=201';
}

function resolveDefault(promise, fallback) {
	if (typeof L !== 'undefined' && typeof L.resolveDefault === 'function')
		return L.resolveDefault(promise, fallback);
	return Promise.resolve(promise).catch(function() { return fallback; });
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
			else if (k === 'hidden')
				node.hidden = !!v;
			else if (k === 'disabled')
				node.disabled = !!v;
			else if (k === 'checked')
				node.checked = !!v;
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
	appendChildren(node, children);
	return node;
}

function svgEl(tag, attrs, children) {
	var node = document.createElementNS(SVG_NS, tag);
	if (attrs) {
		var keys = Object.keys(attrs);
		for (var i = 0; i < keys.length; i++) {
			var k = keys[i];
			var v = attrs[k];
			if (v == null || v === false)
				continue;
			if (k === 'text')
				node.textContent = String(v);
			else
				node.setAttribute(k, String(v));
		}
	}
	appendChildren(node, children);
	return node;
}

function appendChildren(parent, children) {
	if (children == null)
		return;
	if (!Array.isArray(children))
		children = [ children ];
	for (var i = 0; i < children.length; i++) {
		var c = children[i];
		if (c == null || c === false)
			continue;
		if (typeof c === 'string' || typeof c === 'number')
			parent.appendChild(document.createTextNode(String(c)));
		else
			parent.appendChild(c);
	}
}

function clearNode(node) {
	if (!node)
		return;
	while (node.firstChild)
		node.removeChild(node.firstChild);
}

function openDialog(dlg) {
	if (!dlg)
		return;
	if (typeof dlg.showModal === 'function') {
		if (!dlg.open) {
			try {
				dlg.showModal();
			} catch (e) {
				dlg.setAttribute('open', '');
				dlg.open = true;
			}
		}
	} else {
		dlg.setAttribute('open', '');
		dlg.open = true;
	}
}

function closeDialog(dlg) {
	if (!dlg)
		return;
	if (typeof dlg.close === 'function') {
		if (dlg.open)
			dlg.close();
	} else {
		dlg.removeAttribute('open');
		dlg.open = false;
	}
}

/* ── Static Vector Icons (1:1 from GPT ZWRT 2.0 Spec) ───────────────── */

var ICON_SPEC = {
	grid: [
		['rect', { x: 3, y: 3, width: 7, height: 7, rx: 1.7 }],
		['rect', { x: 14, y: 3, width: 7, height: 7, rx: 1.7 }],
		['rect', { x: 3, y: 14, width: 7, height: 7, rx: 1.7 }],
		['rect', { x: 14, y: 14, width: 7, height: 7, rx: 1.7 }]
	],
	clients: [
		['rect', { x: 2, y: 4, width: 14, height: 12, rx: 2 }],
		['rect', { x: 15, y: 9, width: 7, height: 12, rx: 1.5, fill: 'var(--paper)' }],
		['path', { d: 'M6 20h6m-3-4v4m9.5-2h.1' }]
	],
	pon: [
		['rect', { x: 2, y: 12, width: 20, height: 8, rx: 2.5 }],
		['path', { d: 'M6 12 4 3m14 9 2-9M6 16h.1m3.5 0h.1m5.5 0h3' }]
	],
	onu: [
		['rect', { x: 2, y: 13.5, width: 20, height: 7, rx: 2 }],
		['path', { d: 'M5.6 17h.1m3.4 0h.1m5.8 0h3.2M5 5.8q7-6 14 0M8.2 9q3.8-3.4 7.6 0' }],
		['circle', { cx: 12, cy: 11, r: '.7', fill: 'currentColor', stroke: 'none' }]
	],
	bolt: [
		['path', { d: 'M14 2 4 13h7l-1 9 10-12h-7z' }]
	],
	mesh: [
		['circle', { cx: 12, cy: 12, r: 2.4 }],
		['path', { d: 'M7.5 7.5a6.4 6.4 0 0 0 0 9m9-9a6.4 6.4 0 0 1 0 9M4.8 4.8a10.2 10.2 0 0 0 0 14.4M19.2 4.8a10.2 10.2 0 0 1 0 14.4' }]
	],
	diag: [
		['path', { d: 'M20.5 7a6 6 0 0 1-7.4 7.6L6.6 21a2.6 2.6 0 0 1-3.7-3.6l6.5-6.5A6 6 0 0 1 17 3l-4 4 4 4z' }]
	],
	wifi: [
		['path', { d: 'M2 8a16 16 0 0 1 20 0M5.4 12a10.4 10.4 0 0 1 13.2 0M9 16a5 5 0 0 1 6 0' }],
		['circle', { cx: 12, cy: 19.5, r: '.8', fill: 'currentColor' }]
	],
	world: [
		['circle', { cx: 12, cy: 12, r: 9.5 }],
		['ellipse', { cx: 12, cy: 12, rx: 4.2, ry: 9.5 }],
		['path', { d: 'M3 12h18' }]
	],
	shield: [
		['path', { d: 'm12 2 8.5 3.5V11Q20 18 12 22 4 18 3.5 11V5.5Z' }]
	],
	store: [
		['path', { d: 'M4 11v8.5q0 1.5 1.5 1.5h13q1.5 0 1.5-1.5V11M2 9l3-6h14l3 6a3.4 3.4 0 0 1-6.7.5 3.4 3.4 0 0 1-6.6 0A3.4 3.4 0 0 1 2 9Z' }],
		['path', { d: 'M10 21v-5h4v5' }]
	],
	folder: [
		['path', { d: 'M2.3 6a2 2 0 0 1 2-2h5l2.8 3h7.6a2 2 0 0 1 2 2v9.3a2 2 0 0 1-2 2H4.3a2 2 0 0 1-2-2Z' }]
	],
	stats: [
		['path', { d: 'M4 20v-7m8 7V4m8 16V9', 'stroke-width': 2.3 }]
	],
	settings: [
		['circle', { cx: 12, cy: 12, r: 3.2 }],
		['path', { d: 'm9.6 4 .6-2h3.6l.6 2 2.3 1.3 2-.5 1.9 3.1-1.5 1.7v4.8l1.5 1.7-1.9 3.1-2-.5-2.3 1.3-.6 2h-3.6l-.6-2-2.3-1.3-2 .5-1.9-3.1 1.5-1.7V9.6L3.4 7.9l1.9-3.1 2 .5Z' }]
	],
	search: [
		['circle', { cx: 10.5, cy: 10.5, r: 7.4 }],
		['path', { d: 'm16 16 5 5' }]
	],
	moon: [
		['path', { d: 'M21 13A9.3 9.3 0 0 1 11 3a9.3 9.3 0 1 0 10 10Z' }]
	],
	sun: [
		['circle', { cx: 12, cy: 12, r: 4 }],
		['path', { d: 'M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.4 1.4M19 19l-1.4-1.4M5 19l1.4-1.4M19 5l-1.4 1.4' }]
	],
	maximize: [
		['path', { d: 'M3.5 9V3.5H9m6 0h5.5V9m0 6v5.5H15m-6 0H3.5V15' }]
	],
	minimize: [
		['path', { d: 'M3 9h6V3m6 0v6h6m0 6h-6v6m-6 0v-6H3' }]
	],
	menu: [
		['path', { d: 'M3 5h18M3 12h18M3 19h18' }]
	],
	right: [
		['path', { d: 'm9 5 7 7-7 7' }]
	],
	down: [
		['path', { d: 'm5 9 7 7 7-7' }]
	],
	x: [
		['path', { d: 'M5 5l14 14M19 5 5 19' }]
	],
	activity: [
		['path', { d: 'M1.5 12.5H6L10 3l4.5 18 3.5-8.5h4.5' }]
	],
	clock: [
		['circle', { cx: 12, cy: 12, r: 9 }],
		['path', { d: 'M12 7v5l3 2' }]
	],
	network: [
		['rect', { x: 8, y: 2, width: 8, height: 6, rx: 1.5 }],
		['rect', { x: 2, y: 15, width: 7, height: 6, rx: 1.5 }],
		['rect', { x: 15, y: 15, width: 7, height: 6, rx: 1.5 }],
		['path', { d: 'M12 8v3.5m-6.5 3V13q0-1.5 1.5-1.5h10q1.5 0 1.5 1.5v1.5' }]
	],
	cpu: [
		['rect', { x: 5, y: 5, width: 14, height: 14, rx: 2.5 }],
		['rect', { x: 9, y: 9, width: 6, height: 6, rx: 1 }],
		['path', { d: 'M9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3' }]
	],
	jack: [
		['path', { d: 'M2 5h20v13h-6v3H8v-3H2zM6 5v5m4-5v5m4-5v5m4-5v5' }]
	],
	dl: [
		['path', { d: 'M12 3v17m-7-7 7 7 7-7' }]
	],
	ul: [
		['path', { d: 'M12 21V4m-7 7 7-7 7 7' }]
	],
	download: [
		['path', { d: 'M12 3v12m-5-5 5 5 5-5M4 19h16' }]
	]
};

function makeIcon(key) {
	var spec = ICON_SPEC[key] || ICON_SPEC.grid;
	var svg = svgEl('svg', { 'class': 'ic', viewBox: '0 0 24 24', 'aria-hidden': 'true' });
	for (var i = 0; i < spec.length; i++)
		svg.appendChild(svgEl(spec[i][0], spec[i][1]));
	return svg;
}

/* ── Shared SVG Defs (ZWRT Logo + 3D Gateway Router + Metallic Gradients) ─ */

function makeLinearGrad(id, attrs, stops) {
	var g = svgEl('linearGradient', Object.assign({ id: id }, attrs || {}));
	for (var i = 0; i < stops.length; i++) {
		var st = { 'stop-color': stops[i][1] };
		if (stops[i][0] != null)
			st.offset = stops[i][0];
		if (stops[i][2] != null)
			st['stop-opacity'] = stops[i][2];
		g.appendChild(svgEl('stop', st));
	}
	return g;
}

function makeRadialGrad(id, stops) {
	var g = svgEl('radialGradient', { id: id });
	for (var i = 0; i < stops.length; i++) {
		var st = { 'stop-color': stops[i][1] };
		if (stops[i][0] != null)
			st.offset = stops[i][0];
		if (stops[i][2] != null)
			st['stop-opacity'] = stops[i][2];
		g.appendChild(svgEl('stop', st));
	}
	return g;
}

function buildSvgDefs() {
	var vents = svgEl('g', { id: 'zwrt-vents', fill: '#74869c' });
	for (var i = 0; i < 19; i++) {
		vents.appendChild(svgEl('rect', {
			x: (170 + 2.4 * i).toFixed(1),
			y: (89 - 1.4 * i).toFixed(1),
			width: '1.35',
			height: '7',
			rx: '.7',
			fill: '#607791'
		}));
	}
	for (var j = 0; j < 24; j++) {
		vents.appendChild(svgEl('path', {
			d: 'M' + (83 + j * 5) + ' ' + (31 + 0.87 * j).toFixed(2) + 'l-7 3.5',
			stroke: '#96a6bb',
			'stroke-width': '1',
			opacity: '.64'
		}));
	}

	var leds = svgEl('g', { id: 'zwrt-leds', transform: 'matrix(1 .21 0 1 45 86)' });
	for (var k = 0; k < 6; k++) {
		leds.appendChild(svgEl('circle', { cx: k * 11, cy: 0, r: '3.2', fill: '#00ffc0', opacity: '.14' }));
		leds.appendChild(svgEl('circle', { cx: k * 11, cy: 0, r: '1.32', fill: '#6fffd4' }));
	}

	var defs = svgEl('defs', {}, [
		makeLinearGrad('zwrt-z1', { x2: '.9', y2: '.7' }, [
			[null, '#05b7ff'], ['.74', '#0065ff'], ['1', '#123ad6']
		]),
		makeLinearGrad('zwrt-z2', { x2: '.9', y2: '.2' }, [
			[null, '#1a4ddc'], ['1', '#009fff']
		]),
		svgEl('symbol', { id: 'zwrt-logo', viewBox: '0 0 38 38' }, [
			svgEl('path', { fill: 'url(#zwrt-z1)', d: 'M6 8Q6 4 10 4H33L29.5 11.5H14.5V16.5H27.5L24.2 23.5H14.5V34H8.5Q6 34 6 31.5Z' }),
			svgEl('path', { fill: 'url(#zwrt-z2)', d: 'M21.5 26.5H32.5L29.2 34H18.2Z' }),
			svgEl('path', { fill: '#defbff', opacity: '.28', d: 'M14.5 4H33L29.5 11.5H14.5Z' })
		]),
		makeRadialGrad('zwrt-sh', [
			[null, '#1a477f', '.45'], ['.65', '#467abb', '.18'], ['1', '#638cc9', '0']
		]),
		makeRadialGrad('zwrt-aura', [
			[null, '#168bff', '.6'], ['1', '#3099ff', '0']
		]),
		makeLinearGrad('zwrt-chrome', {}, [
			[null, '#8799b6'], ['.04', '#becbdc'], ['.13', '#edf3fa'], ['.33', '#bacadc'],
			['.53', '#fafcff'], ['.69', '#c0cbdb'], ['.9', '#eff2fa'], ['1', '#8fa1bb']
		]),
		makeLinearGrad('zwrt-pearl', { x1: '.1', y1: '0', x2: '.65', y2: '1' }, [
			[null, '#f8fdff'], ['.56', '#fff'], ['.95', '#e3ebf6'], ['1', '#c5d3e5']
		]),
		makeLinearGrad('zwrt-side', { x2: '.1', y2: '1' }, [
			[null, '#70819a'], ['.15', '#c4d0e2'], ['.35', '#a2b6d2'], ['1', '#7187ab']
		]),
		makeLinearGrad('zwrt-case', {}, [
			[null, '#a3b5cb'], ['.06', '#f7faff'], ['.62', '#d3dfee'], ['.68', '#fff'],
			['.72', '#c0cdde'], ['.96', '#8798b0'], ['1', '#c0cbda']
		]),
		makeLinearGrad('zwrt-ledFace', {}, [
			[null, '#546678'], ['.06', '#1a242f'], ['.55', '#253444'], ['.68', '#667b90'],
			['.72', '#1b2b3f'], ['1', '#293a53']
		]),
		makeLinearGrad('zwrt-lid', { x2: '.3', y2: '1' }, [
			[null, '#f2f6fb'], ['.64', '#fff'], ['1', '#e5edf8']
		]),
		svgEl('path', { id: 'zwrt-base', d: 'M21 66V54l66-26 132 23v15q0 4-8 9l-43 25q-9 5-25 2.4L29 78q-8-2-8-12Z' }),
		svgEl('path', { id: 'zwrt-topPlate', d: 'M27 51 79 27q7-3 18-1.5l113 19.8c10 1.8 12 6.5 4 11l-48 27q-8 4.5-22 2l-115-24c-10-2-10.5-6.5-2-10.3Z' }),
		svgEl('symbol', { id: 'zwrt-gateway', viewBox: '0 0 240 150' }, [
			svgEl('ellipse', { fill: 'url(#zwrt-sh)', cx: 120, cy: 99, rx: 118, ry: 39, opacity: '.83' }),
			svgEl('path', { fill: '#395673', opacity: '.38', d: 'm25 95 65-37 121 27v6l-50 33q-9 4-26 0Z' }),
			svgEl('use', { href: '#zwrt-base', transform: 'translate(0 21)', fill: 'url(#zwrt-side)', stroke: '#8393ae', 'stroke-width': '.5' }),
			svgEl('use', { href: '#zwrt-base', transform: 'translate(0 19)', fill: 'url(#zwrt-case)' }),
			svgEl('use', { href: '#zwrt-base', transform: 'translate(0 11)', fill: 'url(#zwrt-ledFace)' }),
			svgEl('use', { href: '#zwrt-base', transform: 'translate(0 10)', fill: '#13263d', opacity: '.36' }),
			svgEl('use', { href: '#zwrt-base', fill: 'url(#zwrt-case)', stroke: '#b5c4d9', 'stroke-width': '.75' }),
			svgEl('use', { href: '#zwrt-topPlate', fill: 'url(#zwrt-lid)', stroke: '#c7d5e7', 'stroke-width': '.95' }),
			svgEl('use', { href: '#zwrt-topPlate', transform: 'translate(3 1) scale(.975 .97)', fill: 'none', stroke: '#fff', 'stroke-width': '1.4' }),
			svgEl('g', { transform: 'matrix(1 .202 -1 .51 118 55)' }, [
				svgEl('text', {
					'text-anchor': 'middle',
					'font-family': 'Arial,sans-serif',
					'font-size': '11.5',
					'font-weight': '800',
					fill: '#8c9bb0',
					'letter-spacing': '.2',
					text: 'FerroOS'
				})
			]),
			vents,
			svgEl('path', { d: 'm28 77.5 116 24.6q13 3 23-2l47-28', fill: 'none', stroke: 'white', opacity: '.7', 'stroke-width': '.75' }),
			leds,
			svgEl('path', { d: 'm135 105 6 1.4', stroke: '#b0ebff', 'stroke-width': '1.6', 'stroke-linecap': 'round' }),
			svgEl('path', { d: 'M31 92 144 116q12 2 23-2l45-27', fill: 'none', stroke: '#fff', 'stroke-width': '1', opacity: '.7' })
		])
	]);

	return svgEl('svg', {
		'aria-hidden': 'true',
		width: '0',
		height: '0',
		style: 'position:absolute;overflow:hidden'
	}, [ defs ]);
}

/* ── Realistic Metallic Port SVGs (SC / 2.5G Gold / Chrome RJ45 / USB 3.0) ─ */

function buildPortSvg(kind, isUp, isGold) {
	var svg = svgEl('svg', { viewBox: '0 0 64 48', 'aria-hidden': 'true' });
	svg.appendChild(svgEl('ellipse', {
		fill: 'url(#zwrt-sh)',
		cx: 32,
		cy: kind === 'usb' ? 38 : 42,
		rx: 32,
		ry: 5
	}));

	if (kind === 'pon') {
		appendChildren(svg, [
			svgEl('rect', { x: 11, y: 4, width: 42, height: 40, rx: 4, fill: '#00805f' }),
			svgEl('rect', { x: 13, y: 5, width: 38, height: 37, rx: 3, fill: '#0ec28c' }),
			svgEl('path', { d: 'M18 11H46V37H18Z', fill: '#05654f', stroke: '#76e9b5' }),
			svgEl('rect', { x: 22, y: 14, width: 20, height: 20, rx: 3, fill: '#063d37' }),
			svgEl('circle', { cx: 32, cy: 24, r: '7.5', fill: '#edf3fa', stroke: '#849da6' }),
			svgEl('circle', { cx: 32, cy: 24, r: '3.7', fill: '#172833' }),
			svgEl('circle', { cx: 32, cy: 24, r: '1.5', fill: '#8a9eae' })
		]);
		return svg;
	}

	if (kind === 'usb') {
		appendChildren(svg, [
			svgEl('rect', { x: 5, y: 10, width: 54, height: 28, rx: 4, fill: 'url(#zwrt-chrome)', stroke: '#929fb3' }),
			svgEl('rect', { x: 8, y: 13, width: 48, height: 22, rx: 2, fill: '#101d35' }),
			svgEl('rect', { x: 10, y: 16, width: 44, height: 9, rx: 1, fill: '#1479ee' }),
			svgEl('path', { d: 'M10 17h44', stroke: '#71c5ff', 'stroke-width': '1.8' })
		]);
		for (var u = 0; u < 4; u++) {
			svg.appendChild(svgEl('path', {
				d: 'M' + (17 + u * 9) + ' 24v-3',
				stroke: '#b0ddff',
				'stroke-width': '3'
			}));
		}
		return svg;
	}

	var frame = isGold ? '#efad3b' : 'url(#zwrt-chrome)';
	var frameStroke = isGold ? '#c9871a' : '#919eb2';
	var innerFill = isGold ? '#ffce6c' : '#e3e8ee';
	var ledLeft = isUp ? '#15df8b' : '#96a3b4';
	var ledRight = isUp ? (isGold ? '#ff9000' : '#15df8b') : '#96a3b4';

	appendChildren(svg, [
		svgEl('rect', { x: 4, y: 6, width: 56, height: 36, rx: 4, fill: frame, stroke: frameStroke }),
		svgEl('rect', { x: 6, y: 8, width: 52, height: 32, rx: '2.2', fill: innerFill }),
		svgEl('path', { d: 'M13 12h38v18h-8v5h-5v3H26v-3h-5v-5h-8Z', fill: '#1c2736', stroke: '#5f6c7f', 'stroke-width': '1.6' }),
		svgEl('path', { d: 'M15 14h34v12H15Z', fill: '#0c1422' })
	]);
	for (var p = 0; p < 8; p++) {
		svg.appendChild(svgEl('rect', {
			x: 17 + p * 4,
			y: 14,
			width: 2,
			height: '7.5',
			rx: '.6',
			fill: '#deb777'
		}));
	}
	svg.appendChild(svgEl('rect', { x: 8, y: 34, width: 8, height: 4, rx: 1, fill: ledLeft, stroke: '#728774', 'stroke-width': '.65' }));
	svg.appendChild(svgEl('rect', { x: 48, y: 34, width: 8, height: 4, rx: 1, fill: ledRight }));
	return svg;
}

/* ── Smooth SVG Curves (Catmull-Rom Cubic Bezier, Safe DOM only) ────── */

function buildCurveGroup(values, maxVal, gradId, color, mini, totalSlots) {
	var g = svgEl('g');
	if (!values || !values.length)
		return g;

	var safeMax = maxVal > 0 ? maxVal : 10;
	var slots = totalSlots && totalSlots >= values.length ? totalSlots : Math.max(values.length, 2);
	var stepX = 600 / (slots - 1);
	var startSlot = slots - values.length;

	var defs = svgEl('defs', {}, [
		makeLinearGrad(gradId, { x1: '0', y1: '0', x2: '0', y2: '1' }, [
			[null, color, '.27'],
			['1', color, '.015']
		])
	]);
	g.appendChild(defs);

	if (values.length === 1) {
		var y0 = Math.max(0, Math.min(140, 140 - 140 * Math.max(0, values[0]) / safeMax));
		if (!mini) {
			g.appendChild(svgEl('path', {
				d: 'M0 ' + y0.toFixed(2) + ' H600',
				stroke: color,
				'stroke-opacity': '.35',
				'stroke-dasharray': '5 5',
				fill: 'none',
				'stroke-width': '1.6',
				'vector-effect': 'non-scaling-stroke'
			}));
			g.appendChild(svgEl('circle', {
				cx: '596',
				cy: y0.toFixed(2),
				r: '3.5',
				fill: color
			}));
		} else {
			g.appendChild(svgEl('path', {
				d: 'M0 ' + y0.toFixed(2) + ' H600 V140 H0Z',
				fill: 'url(#' + gradId + ')'
			}));
			g.appendChild(svgEl('path', {
				d: 'M0 ' + y0.toFixed(2) + ' H600',
				stroke: color,
				fill: 'none',
				'stroke-width': '1.7',
				'vector-effect': 'non-scaling-stroke'
			}));
		}
		return g;
	}

	var xs = [];
	var ys = [];
	for (var i = 0; i < values.length; i++) {
		xs.push((startSlot + i) * stepX);
		var clamped = Math.max(0, Math.min(safeMax, Number(values[i]) || 0));
		ys.push(140 - 140 * clamped / safeMax);
	}

	var line = 'M' + xs[0].toFixed(2) + ' ' + ys[0].toFixed(2);
	for (var idx = 1; idx < ys.length; idx++) {
		var prev = (ys[idx] - ys[Math.max(0, idx - 2)]) / 6;
		var next = (ys[Math.min(idx + 1, ys.length - 1)] - ys[idx - 1]) / 6;
		var cx1 = xs[idx - 1] + stepX / 3;
		var cy1 = Math.max(0, Math.min(140, ys[idx - 1] + prev));
		var cx2 = xs[idx] - stepX / 3;
		var cy2 = Math.max(0, Math.min(140, ys[idx] - next));
		line += ' C' + cx1.toFixed(2) + ' ' + cy1.toFixed(2) + ' ' +
			cx2.toFixed(2) + ' ' + cy2.toFixed(2) + ' ' +
			xs[idx].toFixed(2) + ' ' + ys[idx].toFixed(2);
	}

	g.appendChild(svgEl('path', {
		d: line + ' V140 H' + xs[0].toFixed(2) + 'Z',
		fill: 'url(#' + gradId + ')'
	}));
	g.appendChild(svgEl('path', {
		d: line,
		stroke: color,
		fill: 'none',
		'stroke-width': mini ? '1.7' : '2.3',
		'vector-effect': 'non-scaling-stroke',
		'stroke-linecap': 'round',
		'stroke-linejoin': 'round'
	}));
	return g;
}

/* ── Formatting Helpers ─────────────────────────────────────────────── */

function fmtSigned(num, digits) {
	if (num == null || !isFinite(Number(num)))
		return '--';
	var n = Number(num);
	var s = Math.abs(n).toFixed(digits);
	if (n < 0)
		return '\u2212' + s;
	if (n > 0)
		return '+' + s;
	return s;
}

function fmtBytes(bytes) {
	if (bytes == null || !isFinite(Number(bytes)))
		return '--';
	var v = Math.max(0, Number(bytes));
	if (v >= 1099511627776)
		return (v / 1099511627776).toFixed(2) + ' TB';
	if (v >= 1073741824)
		return (v / 1073741824).toFixed(1) + ' GB';
	if (v >= 1048576)
		return (v / 1048576).toFixed(1) + ' MB';
	if (v >= 1024)
		return (v / 1024).toFixed(1) + ' KB';
	return Math.round(v) + ' B';
}

function fmtSpeedBps(bps) {
	if (bps == null || !isFinite(Number(bps)))
		return '--';
	var v = Math.max(0, Number(bps));
	if (v >= 1e9)
		return (v / 1e9).toFixed(2) + ' Gbps';
	if (v >= 1e6)
		return (v / 1e6).toFixed(1) + ' Mbps';
	if (v >= 1e3)
		return (v / 1e3).toFixed(1) + ' Kbps';
	return Math.round(v) + ' bps';
}

function fmtByteRate(bytesPerSec) {
	if (bytesPerSec == null || !isFinite(Number(bytesPerSec)) || Number(bytesPerSec) <= 0)
		return '--';
	var v = Number(bytesPerSec);
	if (v >= 1048576)
		return (v / 1048576).toFixed(2) + ' MB/s';
	if (v >= 1024)
		return (v / 1024).toFixed(1) + ' KB/s';
	return Math.round(v) + ' B/s';
}

function fmtEta(sec) {
	if (sec == null || !isFinite(Number(sec)) || Number(sec) < 0)
		return '--';
	var s = Math.round(Number(sec));
	if (s < 60)
		return s + ' 秒';
	var m = Math.floor(s / 60);
	var rem = s % 60;
	return m + ' 分 ' + rem + ' 秒';
}

function fmtUptime(sec) {
	if (sec == null || !isFinite(Number(sec)) || Number(sec) < 0)
		return '--';
	var s = Math.floor(Number(sec));
	var days = Math.floor(s / 86400);
	var hours = Math.floor((s % 86400) / 3600);
	var mins = Math.floor((s % 3600) / 60);
	if (days > 0)
		return '已运行 ' + days + ' 天 ' + hours + ' 小时';
	if (hours > 0)
		return '已运行 ' + hours + ' 小时 ' + mins + ' 分钟';
	return '已运行 ' + mins + ' 分钟';
}

function fmtPortSpeed(speedMbps, up) {
	if (!up)
		return '未连接';
	var sp = Number(speedMbps) || 0;
	if (sp >= 10000)
		return '10 Gbps';
	if (sp >= 2500)
		return '2.5 Gbps';
	if (sp >= 1000)
		return '1 Gbps';
	if (sp >= 100)
		return '100 Mbps';
	if (sp > 0)
		return sp + ' Mbps';
	return '已连接';
}

function fmtPonModeLabel(mode) {
	var m = String(mode || '').trim();
	if (!m)
		return '光口接入';
	var u = m.toUpperCase();
	if (u === 'XG-PON' || u === 'XGPON')
		return 'XG-PON 10G';
	if (u === 'XGS-PON' || u === 'XGSPON')
		return 'XGS-PON 10G';
	if (u === '10G-EPON' || u === '10GEPON')
		return '10G-EPON';
	return m;
}

function isPonStateOnline(pon) {
	if (!pon)
		return false;
	var st = String(pon.state || '').trim();
	return /^O5\b/i.test(st) || st === 'EPON_LINK_UP' || Number(pon.state_num) === 5 || pon.service_ready === true;
}

function shortPonState(pon) {
	var st = String((pon && pon.state) || '').trim();
	var m = st.match(/^(O[0-7])\b/i);
	if (m)
		return m[1].toUpperCase();
	if (st === 'EPON_LINK_UP')
		return '在线';
	if (st === 'EPON_WAIT_LINK')
		return '等待注册';
	if (pon && pon.state_num != null && Number(pon.state_num) >= 1 && Number(pon.state_num) <= 7)
		return 'O' + Number(pon.state_num);
	return st;
}

function shortPonCap(pon, ponRec) {
	var mode = String((pon && pon.mode) || '').toUpperCase();
	if (mode.indexOf('XG') >= 0 || mode.indexOf('10G') >= 0)
		return '10G';
	if (mode.indexOf('GPON') >= 0)
		return '2.5G';
	if (mode.indexOf('EPON') >= 0)
		return '1G';
	var rawCap = String((ponRec && ponRec.cap) || '10G').trim();
	return rawCap.split('/')[0] || '10G';
}

function fmtWifiMode(wifi) {
	var m = String((wifi && wifi.mode) || '').trim().toLowerCase();
	if ((wifi && wifi.woe_enabled === true) || m.indexOf('woe') >= 0 || m.indexOf('hw') >= 0)
		return 'Wi-Fi 7 · 硬件直通';
	if (m.indexOf('sw') >= 0 || m.indexOf('linux') >= 0)
		return 'Wi-Fi 7 · 标准转发';
	return 'Wi-Fi 7';
}

function niceYMax(peakMbps) {
	var target = Math.max(Number(peakMbps) || 0, 1) * 1.15;
	var steps = [ 10, 20, 40, 80, 100, 200, 400, 800, 1000, 1600, 2000, 2400, 4000, 10000 ];
	for (var i = 0; i < steps.length; i++) {
		if (steps[i] >= target)
			return steps[i];
	}
	return Math.ceil(target / 1000) * 1000;
}

function formatAxisVal(v) {
	if (v >= 1000 && v % 1000 === 0)
		return (v / 1000) + 'k';
	return String(Math.round(v));
}

function fmtDateShort(iso) {
	if (!iso)
		return '--';
	var s = String(iso);
	var m = s.match(/^(\d{4}-\d{2}-\d{2})/);
	return m ? m[1] : s;
}

var CAT_COLOR = {
	0: '#94a3b8', 1: '#8b5cf6', 2: '#0ea5e9', 3: '#ec4899',
	4: '#f97316', 5: '#10b981', 6: '#3b82f6', 7: '#6366f1',
	8: '#14b8a6', 9: '#eab308', 10: '#a855f7', 11: '#ef4444', 12: '#64748b'
};

/* ── Navigation & Route Registry ────────────────────────────────────── */

var NAV_GROUPS = [
	{ title: '', items: [ 'home', 'clients' ] },
	{ title: '光猫管理', items: [ 'pon', 'accel', 'mesh', 'diag' ] },
	{ title: '网络设置', items: [ 'wifi', 'wan', 'firewall' ] },
	{ title: '应用与系统', items: [ 'store', 'share', 'apps', 'os' ] }
];

var ROUTE_META = {
	home:     { title: '网络总览',     icon: 'grid',     route: null,                      words: '首页 概览 总览' },
	clients:  { title: '终端设备',     icon: 'clients',  route: null,                      modal: true, words: '在线 客户端 设备 DHCP 租约' },
	pon:      { title: '光猫配置',     icon: 'pon',      route: 'admin/ont/config',        words: 'SN LOID 认证 光口 XG-PON GPON EPON' },
	accel:    { title: '硬件加速',     icon: 'bolt',     route: 'admin/ont/npu',           words: 'NPU SQM ZCAM PPU 加速 队列' },
	mesh:     { title: '全光无缝漫游', icon: 'mesh',     route: 'admin/ont/roam',          words: '11k 11v usteer 漫游 MLD FTTR' },
	diag:     { title: '诊断维护',     icon: 'diag',     route: 'admin/ont/diagnostics',   words: 'OMCI 抓包 诊断 校准 备份' },
	wifi:     { title: 'Wi-Fi 7 无线', icon: 'wifi',     route: 'admin/network/wireless',  words: 'wifi MLO 无线设置 5G 2.4G' },
	wan:      { title: '接口与拨号',   icon: 'world',    route: 'admin/network/network',   words: 'WAN 网口 上网 PPPoE LAN' },
	firewall: { title: '防火墙与 IPTV',icon: 'shield',   route: 'admin/network/firewall',  words: 'NAT 防火墙 端口转发 IPTV' },
	iptv:     { title: 'IPTV 专网',    icon: 'network',  route: 'admin/network/zte-iptv',  words: '组播 机顶盒 专网 IPTV' },
	store:    { title: 'iStore 商店',  icon: 'store',    route: 'admin/store',             words: '插件 生态 软件中心 商店' },
	share:    { title: 'ksmbd 文件共享',icon: 'folder',  route: 'admin/services/ksmbd',    words: 'SMB NAS 文件夹 USB 共享' },
	apps:     { title: '应用流量统计', icon: 'stats',    route: 'admin/status/apps',       words: '活跃应用 流量统计 DPI' },
	os:       { title: '系统与固件',   icon: 'settings', route: null,                      modal: true, words: '系统升级 版本 OTA 固件 刷机' },
	ota:      { title: '固件在线升级', icon: 'download', route: null,                      ota: true, words: 'OTA 在线升级 更新 检查版本' }
};

var DETAIL_FINDER_KEYS = [
	{ key: 'chain',    title: '全光链路详情', icon: 'network',  words: '光路 网络拓扑 链路' },
	{ key: 'hardware', title: '硬件状态',     icon: 'cpu',      words: 'CPU 处理器 性能 调频 负载' },
	{ key: 'memory',   title: '内存状态',     icon: 'cpu',      words: '内存 压缩 缓存 物理内存' },
	{ key: 'temp',     title: '设备温度',     icon: 'activity', words: '温控 散热 传感器 温度' },
	{ key: 'ports',    title: '物理接口',     icon: 'jack',     words: 'LAN USB PON 网口 速率' }
];

/* ── CSS & Theme Management ─────────────────────────────────────────── */

function ensureCss() {
	if (typeof document === 'undefined' || !document.head)
		return;
	if (!document.getElementById(CSS_ID)) {
		var link = document.createElement('link');
		link.id = CSS_ID;
		link.rel = 'stylesheet';
		link.href = homeCssUrl();
		document.head.appendChild(link);
	}
}

function enforceLightTheme() {
	if (typeof document !== 'undefined') {
		if (document.documentElement) {
			document.documentElement.classList.remove('dark');
			document.documentElement.classList.add('light');
			document.documentElement.setAttribute('data-darkmode', 'false');
		}
		if (document.body)
			document.body.setAttribute('theme', 'light');
	}
	try {
		if (typeof window !== 'undefined' && window.localStorage && window.localStorage.getItem(THEME_STORAGE_KEY) === 'dark')
			window.localStorage.removeItem(THEME_STORAGE_KEY);
	} catch (e) {}
}

function hasGlobalZwrtTheme() {
	if (typeof document === 'undefined')
		return false;
	return !!((document.documentElement && document.documentElement.classList.contains('zwrt-theme')) ||
		(document.body && document.body.classList.contains('zwrt-theme')));
}

function normalizeVerBadge(raw) {
	var s = String(raw || '').trim().replace(/^v/i, '');
	if (!s || s === '--')
		return '';
	return 'v' + s;
}

function detectBrandVersion(homeData) {
	var otaVer = homeData && homeData.update_summary &&
		(homeData.update_summary.current_version ||
		 (homeData.update_summary.device && homeData.update_summary.device.current_version));
	if (otaVer)
		return normalizeVerBadge(otaVer);
	var devVer = homeData && homeData.device && homeData.device.version;
	if (devVer)
		return normalizeVerBadge(devVer);
	if (typeof document !== 'undefined') {
		var attr = (document.documentElement && document.documentElement.getAttribute('data-zwrt-version')) ||
			(document.body && document.body.getAttribute('data-zwrt-version')) || '';
		if (attr)
			return normalizeVerBadge(attr);
	}
	return '';
}

function readIconPack() {
	if (typeof fetch !== 'function')
		return Promise.resolve(null);
	return fetch(staticResource('zte-app-icons/apps.json'), { credentials: 'same-origin' })
		.then(function(r) { return r.ok ? r.json() : null; })
		.catch(function() { return null; });
}

function confirmedUpgrade(plan, snapshot) {
	return !!(plan && snapshot && snapshot.available === true && snapshot.phase === 'confirmed' &&
		plan.transaction_id && snapshot.transaction_id === plan.transaction_id &&
		plan.boot_id_before && snapshot.boot_id && snapshot.boot_id !== plan.boot_id_before &&
		plan.target_version && snapshot.current_version === plan.target_version &&
		plan.target_build_id && snapshot.build_id === plan.target_build_id);
}

return view.extend({
	load: function() {
		ensureCss();
		return Promise.all([
			resolveDefault(callPonHome(), null),
			readIconPack()
		]);
	},

	render: function(initial) {
		var self = this;
		ensureCss();

		var initHome = Array.isArray(initial) ? initial[0] : null;
		var icons = (Array.isArray(initial) && initial[1]) || {};
		var embeddedShell = hasGlobalZwrtTheme();

		if (typeof document !== 'undefined') {
			if (document.body) {
				document.body.classList.add('zwrt-home-active');
				if (embeddedShell)
					document.body.classList.add('zwrt-home-embedded');
			}
			if (document.documentElement) {
				document.documentElement.classList.add('zwrt-home-active');
				if (embeddedShell)
					document.documentElement.classList.add('zwrt-home-embedded');
			}
		}

		var state = {
			disposed: false,
			rangeSec: 60,
			probeIdx: 0,
			chartMax: 10,
			chartSlice: [],
			trafficRing: [],
			lastTrafficTsMs: null,
			cpu0Ring: [],
			cpu1Ring: [],
			home: null,
			homeOk: false,
			homeErr: '',
			lastPollTs: 0,
			appsData: null,
			appsList: [],
			appsPrevMap: null,
			appsPrevTs: 0,
			lastAppsSig: '',
			lastPortsSig: '',
			ota: null,
			otaAutoChecked: false,
			otaBusy: false,
			otaError: '',
			otaSource: 'auto',
			otaKeepConfig: true,
			otaFlashTimer: null,
			otaFlashing: false,
			finderSelected: 0,
			finderKeys: []
		};

		enforceLightTheme();

		/* ── Build Static Shell (1:1 GPT Layout, Safe DOM only) ───────── */

		var refs = {};

		/* Sidebar */
		refs.navClose = el('button', {
			type: 'button',
			'class': 'btn icon',
			id: 'navClose',
			'aria-label': '收起导航'
		}, [ makeIcon('x') ]);

		var initBrandVer = detectBrandVersion(initHome);
		refs.brandVer = el('b', { 'class': initBrandVer ? '' : 'hide', text: initBrandVer });

		var brand = el('div', { 'class': 'brand row' }, [
			svgEl('svg', { 'class': 'logo', 'aria-hidden': 'true' }, [
				svgEl('use', { href: '#zwrt-logo' })
			]),
			el('strong', { text: 'FerroOS' }),
			refs.brandVer,
			refs.navClose
		]);

		refs.nav = el('nav', { id: 'nav' });
		refs.navClientsCount = el('small', { text: '--' });

		for (var gi = 0; gi < NAV_GROUPS.length; gi++) {
			var grp = NAV_GROUPS[gi];
			if (grp.title)
				refs.nav.appendChild(el('div', { 'class': 'group', text: grp.title }));
			for (var ii = 0; ii < grp.items.length; ii++) {
				var navKey = grp.items[ii];
				var meta = ROUTE_META[navKey];
				var navBtn = el('button', {
					type: 'button',
					'class': 'side-link' + (navKey === 'home' ? ' active' : ''),
					'aria-current': navKey === 'home' ? 'page' : null,
					'data-nav': navKey
				}, [
					makeIcon(meta.icon),
					meta.title,
					navKey === 'clients' ? refs.navClientsCount : null
				]);
				refs.nav.appendChild(navBtn);
			}
		}

		refs.devModelSide = el('b', { text: '--' });
		refs.devOsSide = el('small', { text: 'iStoreOS 25.12' });
		var deviceBtn = el('button', {
			type: 'button',
			'class': 'device row',
			'data-nav': 'os'
		}, [
			el('span', { 'class': 'mini-router' }, [
				svgEl('svg', { viewBox: '0 0 240 150', 'aria-hidden': 'true' }, [
					svgEl('use', { href: '#zwrt-gateway' })
				])
			]),
			el('span', {}, [ refs.devModelSide, refs.devOsSide ]),
			makeIcon('right')
		]);

		refs.sidebar = el('aside', { id: 'sidebar', 'aria-label': '主导航' }, [
			brand,
			refs.nav,
			el('div', { 'class': 'device-wrap' }, [ deviceBtn ])
		]);

		refs.veil = el('div', { id: 'veil' });

		/* Header Topbar */
		refs.menuBtn = el('button', {
			type: 'button',
			id: 'menu',
			'class': 'btn icon',
			'aria-label': '展开导航',
			'aria-expanded': 'false',
			'aria-controls': 'sidebar'
		}, [ makeIcon('menu') ]);

		refs.statusText = el('span', { text: '连接中…' });
		refs.statusWrap = el('span', { 'class': 'status' }, [
			el('i', { 'class': 'dot' }),
			refs.statusText
		]);
		refs.runtime = el('span', { 'class': 'runtime', text: '--' });

		refs.otaPillText = el('span', { text: '' });
		refs.otaPill = el('button', {
			type: 'button',
			id: 'otaPill',
			'class': 'btn ota-pill hide',
			'aria-label': '查看固件更新'
		}, [
			el('i', { 'class': 'ota-pill-dot' }),
			refs.otaPillText
		]);

		refs.searchBtn = el('button', {
			type: 'button',
			'class': 'search row',
			id: 'search',
			'aria-label': '搜索功能或设置'
		}, [
			makeIcon('search'),
			el('span', { text: '搜索功能或设置' }),
			el('kbd', { text: '\u2318 K' })
		]);

		refs.fullBtn = el('button', {
			type: 'button',
			'class': 'btn icon',
			id: 'full',
			'aria-label': '全屏',
			title: '全屏'
		}, [ makeIcon('maximize') ]);
		if (typeof document !== 'undefined' && !document.fullscreenEnabled)
			refs.fullBtn.classList.add('hide');

		var topHeader = el('div', { 'class': 'top row', role: 'banner' }, [
			refs.menuBtn,
			el('h1', { text: '网络总览' }),
			refs.statusWrap,
			refs.runtime,
			el('div', { 'class': 'tools row' }, [
				refs.otaPill,
				refs.searchBtn,
				refs.fullBtn
			])
		]);

		/* Card 1: Full-Optical Topology */
		refs.topoPonMode = el('span', { 'class': 'k', text: 'XG-PON 10G' });
		refs.topoPonRx = el('b', { text: '--' });
		refs.topoPonWay = el('em', { text: '--' });

		refs.topoNpuHit = el('b', { text: '--' });
		refs.topoNpuWay = el('em', { text: '硬件直通' });

		refs.topoModel = el('span', { 'class': 'k', text: '--' });
		refs.topoClientsTotal = el('b', { text: '--' });

		refs.topoWired = el('b', { text: '--' });
		refs.topoWifiSub = el('span', { 'class': 'v', text: 'Wi-Fi 7' });
		refs.topoWireless = el('b', { text: '--' });

		var topologyCard = el('section', { 'class': 'card topology', 'aria-labelledby': 'topo-h' }, [
			el('div', { 'class': 'cap' }, [
				el('h2', { 'class': 'title', id: 'topo-h' }, [ makeIcon('network'), '全光链路' ]),
				el('div', { 'class': 'row' }, [
					el('button', { type: 'button', 'class': 'btn snapshot', 'data-detail': 'snapshot' }, [
						makeIcon('clock'), '数据快照'
					]),
					el('span', { 'class': 'sep' }),
					el('button', { type: 'button', 'class': 'btn more', 'data-detail': 'chain' }, [
						'链路详情', makeIcon('right')
					])
				])
			]),
			el('div', { 'class': 'network' }, [
				el('button', { type: 'button', 'class': 'node', 'data-detail': 'pon' }, [
					el('span', { 'class': 'tile' }, [ makeIcon('world') ]),
					refs.topoPonMode,
					el('span', { 'class': 'v' }, [ '收光 ', refs.topoPonRx, ' dBm' ]),
					el('span', { 'class': 'way', 'aria-hidden': 'true' }, [ refs.topoPonWay ])
				]),
				el('button', { type: 'button', 'class': 'node', 'data-detail': 'accel' }, [
					el('span', { 'class': 'tile' }, [ makeIcon('cpu') ]),
					el('span', { 'class': 'k', text: '硬件加速' }),
					el('span', { 'class': 'v' }, [ '硬件连接占比 ', refs.topoNpuHit ]),
					el('span', { 'class': 'way', 'aria-hidden': 'true' }, [ refs.topoNpuWay ])
				]),
				el('button', { type: 'button', 'class': 'node gateway', 'data-detail': 'gateway' }, [
					el('span', { 'class': 'tile' }, [ makeIcon('onu') ]),
					refs.topoModel,
					el('span', { 'class': 'v' }, [ '在线终端 ', refs.topoClientsTotal, ' 台' ])
				]),
				el('div', { 'class': 'exits' }, [
					svgEl('svg', {
						'class': 'fork',
						viewBox: '0 0 160 120',
						preserveAspectRatio: 'none',
						'aria-hidden': 'true'
					}, [
						svgEl('path', { d: 'M0 26H160 M51 26C91 26 78 94 117 94H160' })
					]),
					el('button', { type: 'button', 'class': 'endpoint', 'data-detail': 'ports' }, [
						el('span', { 'class': 'tile' }, [ makeIcon('jack') ]),
						el('span', {}, [
							el('span', { 'class': 'k', text: '有线终端' }),
							el('span', { 'class': 'v', text: '2.5G / 1G LAN' })
						]),
						el('span', { 'class': 'amount' }, [ refs.topoWired, ' 台' ])
					]),
					el('button', { type: 'button', 'class': 'endpoint', 'data-detail': 'wifi' }, [
						el('span', { 'class': 'tile' }, [ makeIcon('wifi') ]),
						el('span', {}, [
							el('span', { 'class': 'k', text: '无线终端' }),
							refs.topoWifiSub
						]),
						el('span', { 'class': 'amount' }, [ refs.topoWireless, ' 台' ])
					])
				])
			])
		]);

		/* Card 2: Network Traffic */
		refs.periodLabel = el('span', { text: '近 60 秒' });
		refs.periodBtn = el('button', {
			type: 'button',
			'class': 'btn hours',
			id: 'period',
			'aria-expanded': 'false',
			'aria-controls': 'options'
		}, [ refs.periodLabel, makeIcon('down') ]);

		refs.rangeOptionBtns = [ 15, 30, 60 ].map(function(sec) {
			return el('button', {
				type: 'button',
				'data-count': String(sec),
				'aria-pressed': sec === 60 ? 'true' : 'false',
				text: '近 ' + sec + ' 秒'
			});
		});
		refs.optionsMenu = el('div', { id: 'options', 'class': 'range-options', hidden: true }, refs.rangeOptionBtns);

		refs.dlTotal = el('span', { 'class': 'total', text: '累计 --' });
		refs.dlRate = el('strong', { text: '0.0' });
		refs.ulTotal = el('span', { 'class': 'total', text: '累计 --' });
		refs.ulRate = el('strong', { text: '0.0' });
		refs.rttVal = el('strong', { text: '--' });

		refs.yticks = el('div', { 'class': 'yticks' });
		refs.xticks = el('div', { 'class': 'xticks' });
		refs.plot = svgEl('svg', {
			id: 'plot',
			viewBox: '0 0 600 140',
			preserveAspectRatio: 'none',
			'aria-hidden': 'true'
		});
		refs.probeDotDl = el('i', { style: { background: 'var(--chart)' } });
		refs.probeDotUl = el('i', { style: { background: 'var(--chart-up)' } });
		refs.probeTime = el('div', { text: '' });
		refs.probeDl = el('div', { text: '' });
		refs.probeUl = el('div', { text: '' });
		refs.probeBox = el('div', { 'aria-live': 'polite' }, [ refs.probeTime, refs.probeDl, refs.probeUl ]);
		refs.probe = el('div', { id: 'probe', hidden: true }, [
			refs.probeDotDl,
			refs.probeDotUl,
			refs.probeBox
		]);
		refs.fig = el('div', {
			'class': 'fig',
			tabindex: '0',
			role: 'group',
			'aria-label': '实时网络速率曲线，使用左右方向键查看采样点，单位 Mbps'
		}, [
			refs.yticks,
			refs.xticks,
			refs.plot,
			refs.probe
		]);

		var trafficCard = el('section', { 'class': 'card traffic', 'aria-labelledby': 'traffic-h' }, [
			el('div', { 'class': 'cap' }, [
				el('h2', { 'class': 'title', id: 'traffic-h' }, [ makeIcon('activity'), '网络流量' ]),
				el('div', { 'class': 'range' }, [ refs.periodBtn, refs.optionsMenu ])
			]),
			el('div', { 'class': 'summary' }, [
				el('div', { 'class': 'speed' }, [
					el('div', { 'class': 'row' }, [
						el('span', { 'class': 'arrow' }, [ makeIcon('dl') ]),
						'下行速率',
						refs.dlTotal
					]),
					refs.dlRate,
					el('span', { 'class': 'unit', text: 'Mbps' })
				]),
				el('div', { 'class': 'speed up' }, [
					el('div', { 'class': 'row' }, [
						el('span', { 'class': 'arrow' }, [ makeIcon('ul') ]),
						'上行速率',
						refs.ulTotal
					]),
					refs.ulRate,
					el('span', { 'class': 'unit', text: 'Mbps' })
				]),
				el('div', { 'class': 'speed ping' }, [
					el('div', { 'class': 'row' }, [
						el('span', { 'class': 'arrow' }, [ makeIcon('clock') ]),
						'链路延迟'
					]),
					refs.rttVal,
					el('span', { 'class': 'unit', text: 'ms' })
				])
			]),
			refs.fig
		]);

		/* Card 3: Hardware Status */
		refs.cpu0Mhz = el('span', { text: '-- MHz' });
		refs.spark0 = svgEl('svg', { id: 'spark0', viewBox: '0 0 600 140', preserveAspectRatio: 'none', 'aria-hidden': 'true' });
		refs.cpu0Pct = el('strong', { text: '--' });
		refs.cpu0Row = el('button', { type: 'button', 'class': 'srow', 'data-detail': 'hardware' }, [
			el('b', { text: 'CPU 0' }),
			refs.cpu0Mhz,
			refs.spark0,
			refs.cpu0Pct
		]);

		refs.cpu1Mhz = el('span', { text: '-- MHz' });
		refs.spark1 = svgEl('svg', { id: 'spark1', viewBox: '0 0 600 140', preserveAspectRatio: 'none', 'aria-hidden': 'true' });
		refs.cpu1Pct = el('strong', { text: '--' });
		refs.cpu1Row = el('button', { type: 'button', 'class': 'srow', 'data-detail': 'hardware' }, [
			el('b', { text: 'CPU 1' }),
			refs.cpu1Mhz,
			refs.spark1,
			refs.cpu1Pct
		]);

		refs.memSpan = el('span', { text: '-- / -- MiB' });
		refs.memTicks = el('i', { 'class': 'ticks', id: 'memTicks' });
		refs.memPct = el('strong', { text: '--' });
		refs.memRow = el('button', { type: 'button', 'class': 'srow memory', 'data-detail': 'memory' }, [
			el('b', { text: '内存' }),
			refs.memSpan,
			refs.memTicks,
			refs.memPct
		]);

		function makeTempCell(label) {
			var numNode = document.createTextNode('--');
			var strong = el('strong', {}, [ numNode, el('small', { text: '°C' }) ]);
			var wrap = el('span', {}, [ strong, label ]);
			return { wrap: wrap, num: numNode };
		}
		var tSoc = makeTempCell('SoC 主控');
		var tW5 = makeTempCell('5 GHz');
		var tW24 = makeTempCell('2.4 GHz');
		var tOpt = makeTempCell('光模块');
		refs.tempSoc = tSoc.num;
		refs.tempW5 = tW5.num;
		refs.tempW24 = tW24.num;
		refs.tempOpt = tOpt.num;

		var systemCard = el('section', { 'class': 'card system', 'aria-labelledby': 'cpu-h' }, [
			el('div', { 'class': 'cap' }, [
				el('h2', { 'class': 'title', id: 'cpu-h' }, [ makeIcon('cpu'), '硬件状态' ]),
				el('button', { type: 'button', 'class': 'btn more', 'data-detail': 'hardware' }, [
					'查看详情', makeIcon('right')
				])
			]),
			refs.cpu0Row,
			refs.cpu1Row,
			refs.memRow,
			el('button', { type: 'button', 'class': 'thermal', 'data-detail': 'temp' }, [
				tSoc.wrap,
				tW5.wrap,
				tW24.wrap,
				tOpt.wrap
			])
		]);

		/* Card 4: Physical Ports */
		refs.portsCountText = document.createTextNode('-- 个网络口已连接');
		refs.portsGrid = el('div', { 'class': 'ports', id: 'ports' });
		var chassisCard = el('section', { 'class': 'card chassis', 'aria-labelledby': 'jacks-h' }, [
			el('div', { 'class': 'cap' }, [
				el('h2', { 'class': 'title', id: 'jacks-h' }, [ makeIcon('jack'), '物理接口' ]),
				el('button', { type: 'button', 'class': 'btn more', 'data-detail': 'ports' }, [
					refs.portsCountText, makeIcon('right')
				])
			]),
			refs.portsGrid
		]);

		/* Card 5: Active Apps */
		refs.appsGrid = el('div', { 'class': 'apps', id: 'apps' }, [
			el('div', { 'class': 'apps-empty', text: '正在读取活跃应用…' })
		]);
		var servicesCard = el('section', { 'class': 'card services', 'aria-labelledby': 'apps-h' }, [
			el('div', { 'class': 'cap' }, [
				el('h2', { 'class': 'title', id: 'apps-h' }, [ makeIcon('grid'), '活跃应用' ]),
				el('button', { type: 'button', 'class': 'btn more', 'data-nav': 'apps' }, [
					'全部应用', makeIcon('right')
				])
			]),
			refs.appsGrid
		]);

		refs.mainEl = el('main', {}, [
			el('div', { 'class': 'wrap' }, [
				topHeader,
				el('div', { 'class': 'grid' }, [
					topologyCard,
					trafficCard,
					systemCard,
					chassisCard,
					servicesCard
				])
			])
		]);

		/* Dialog 1: Detail Modal */
		refs.detailIcon = el('span', { 'class': 'dialog-ico', id: 'detailIcon' });
		refs.detailTitle = el('h2', { id: 'detail-h', text: '' });
		refs.detailBody = el('div', { 'class': 'dialog-body' });
		refs.detailDialog = el('dialog', { id: 'detail', 'aria-labelledby': 'detail-h' }, [
			el('div', { 'class': 'row dialog-top' }, [
				refs.detailIcon,
				refs.detailTitle,
				el('button', {
					type: 'button',
					'class': 'icon btn',
					'aria-label': '关闭',
					'data-dismiss': '1'
				}, [ makeIcon('x') ])
			]),
			refs.detailBody
		]);

		/* Dialog 2: Command Finder (Cmd/Ctrl + K) */
		refs.queryInput = el('input', {
			type: 'search',
			id: 'query',
			placeholder: '搜索功能、接口或应用…',
			'aria-label': '搜索',
			autocomplete: 'off'
		});
		refs.hits = el('div', { id: 'hits' });
		refs.finderDialog = el('dialog', { id: 'finder', 'aria-label': '功能搜索' }, [
			el('div', { 'class': 'row dialog-top' }, [
				makeIcon('search'),
				refs.queryInput,
				el('button', {
					type: 'button',
					'class': 'icon btn',
					'aria-label': '关闭搜索',
					'data-dismiss': '1'
				}, [ makeIcon('x') ])
			]),
			refs.hits
		]);

		/* Dialog 3: One-Click OTA Upgrade Modal */
		refs.otaBody = el('div', { 'class': 'dialog-body' });
		refs.otaCloseBtn = el('button', {
			type: 'button',
			'class': 'icon btn',
			'aria-label': '关闭固件更新',
			'data-dismiss': '1'
		}, [ makeIcon('x') ]);
		refs.otaDialog = el('dialog', { id: 'otaDialog', 'aria-labelledby': 'ota-h' }, [
			el('div', { 'class': 'row dialog-top' }, [
				el('span', { 'class': 'dialog-ico' }, [ makeIcon('download') ]),
				el('h2', { id: 'ota-h', text: '系统固件更新' }),
				refs.otaCloseBtn
			]),
			refs.otaBody
		]);

		var rootChildren = [ buildSvgDefs() ];
		if (!embeddedShell) {
			rootChildren.push(refs.sidebar);
			rootChildren.push(refs.veil);
		}
		rootChildren.push(refs.mainEl);
		rootChildren.push(refs.detailDialog);
		rootChildren.push(refs.finderDialog);
		rootChildren.push(refs.otaDialog);

		var root = el('div', {
			id: 'zwrt-home-root',
			'class': embeddedShell ? 'zwrt-home zwrt-home-embedded' : 'zwrt-home'
		}, rootChildren);

		/* ── Chart Rendering & Interactive Pointer Probe ────────────── */

		function getRangeSlots(sec) {
			return Math.max(2, Math.round(sec / 2) + 1);
		}

		function renderTrafficChart() {
			var sec = state.rangeSec;
			var slots = getRangeSlots(sec);
			var slice = state.trafficRing.slice(-slots);
			state.chartSlice = slice;

			var peak = 0;
			for (var i = 0; i < slice.length; i++) {
				if (slice[i].dl > peak)
					peak = slice[i].dl;
				if (slice[i].ul > peak)
					peak = slice[i].ul;
			}
			var maxVal = niceYMax(peak);
			state.chartMax = maxVal;

			/* Y ticks */
			clearNode(refs.yticks);
			for (var yi = 0; yi < 5; yi++) {
				var yv = maxVal - yi * (maxVal / 4);
				refs.yticks.appendChild(el('span', {
					style: { top: (yi * 25) + '%' },
					text: formatAxisVal(yv)
				}));
			}

			/* X ticks */
			clearNode(refs.xticks);
			var xSteps = sec === 15 ? 5 : 6;
			for (var xi = 0; xi <= xSteps; xi++) {
				var xLabel = xi === xSteps ? '现在' : Math.round(sec - xi * (sec / xSteps)) + 's';
				refs.xticks.appendChild(el('span', {
					style: { left: (xi * 100 / xSteps).toFixed(4) + '%' },
					text: xLabel
				}));
			}

			/* Gridlines + Curves */
			clearNode(refs.plot);
			for (var gi = 0; gi < 5; gi++) {
				refs.plot.appendChild(svgEl('path', {
					d: 'M0 ' + (gi * 35) + 'H600',
					stroke: 'var(--border)',
					'stroke-dasharray': gi === 4 ? 'none' : '4 4',
					'vector-effect': 'non-scaling-stroke'
				}));
			}

			if (slice.length > 0) {
				var dlVals = slice.map(function(p) { return p.dl; });
				var ulVals = slice.map(function(p) { return p.ul; });
				refs.plot.appendChild(buildCurveGroup(dlVals, maxVal, 'zwrt-grad-dl', 'var(--chart)', false, slots));
				refs.plot.appendChild(buildCurveGroup(ulVals, maxVal, 'zwrt-grad-ul', 'var(--chart-up)', false, slots));
			}
		}

		function showProbeAtSlot(slotIdx) {
			var slots = getRangeSlots(state.rangeSec);
			var slice = state.chartSlice;
			if (!slice.length) {
				refs.probe.hidden = true;
				return;
			}
			var startSlot = slots - slice.length;
			var clampedSlot = Math.max(startSlot, Math.min(slots - 1, slotIdx));
			state.probeIdx = clampedSlot;

			var pt = slice[clampedSlot - startSlot];
			if (!pt) {
				refs.probe.hidden = true;
				return;
			}

			var frac = slots > 1 ? (clampedSlot / (slots - 1)) : 1;
			var secAgo = Math.round((slots - 1 - clampedSlot) * 2);

			refs.probe.hidden = false;
			refs.probe.style.left = (frac * 100).toFixed(3) + '%';
			refs.probe.classList.toggle('reverse', frac > 0.5);

			var dlPct = Math.max(0, Math.min(100, 100 - (pt.dl / state.chartMax) * 100));
			var ulPct = Math.max(0, Math.min(100, 100 - (pt.ul / state.chartMax) * 100));
			refs.probeDotDl.style.top = dlPct.toFixed(2) + '%';
			refs.probeDotUl.style.top = ulPct.toFixed(2) + '%';

			refs.probeTime.textContent = secAgo === 0 ? '现在' : (secAgo + ' 秒前');
			refs.probeDl.textContent = '\u2193 ' + pt.dl.toFixed(1) + ' Mbps';
			refs.probeUl.textContent = '\u2191 ' + pt.ul.toFixed(1) + ' Mbps';
		}

		function renderCpuSparklines() {
			var c0 = state.cpu0Ring;
			var c1 = state.cpu1Ring;
			var max0 = 12;
			var max1 = 12;
			for (var i = 0; i < c0.length; i++)
				if (c0[i] * 1.25 > max0) max0 = Math.min(100, c0[i] * 1.25);
			for (var j = 0; j < c1.length; j++)
				if (c1[j] * 1.25 > max1) max1 = Math.min(100, c1[j] * 1.25);

			clearNode(refs.spark0);
			if (c0.length)
				refs.spark0.appendChild(buildCurveGroup(c0, max0, 'zwrt-spark0', 'var(--chart)', true, c0.length));
			clearNode(refs.spark1);
			if (c1.length)
				refs.spark1.appendChild(buildCurveGroup(c1, max1, 'zwrt-spark1', 'var(--chart-up)', true, c1.length));
		}

		/* ── Normalize & Render Ports (7 Physical Slots) ────────────── */

		function getNormalizedPorts(d) {
			var rawPorts = Array.isArray(d && d.ports) ? d.ports : [];
			var byName = {};
			for (var i = 0; i < rawPorts.length; i++) {
				var p = rawPorts[i];
				if (p && p.name)
					byName[String(p.name).toLowerCase()] = p;
			}
			var pon = (d && d.pon) || {};
			var usb = (d && d.usb) || (d && d.ports && !Array.isArray(d.ports) ? d.ports.usb : null) || {};

			var ponRec = byName.pon || rawPorts[0] || {};
			var ponUp = ponRec.up === true || isPonStateOnline(pon);
			var ponCap = shortPonCap(pon, ponRec);
			var ponStateShort = shortPonState(pon) || (ponUp ? '在线' : '离线');
			var ponSub = ponUp ? (ponCap + ' \u00b7 ' + ponStateShort) : '未连接';

			var list = [
				{
					idx: 0,
					key: 'pon',
					label: 'PON',
					kind: 'pon',
					up: ponUp,
					isGold: false,
					sub: ponSub,
					cap: ponCap,
					speed: ponRec.speed || (ponUp ? 10000 : 0),
					duplex: ponRec.duplex || (ponUp ? 'full' : ''),
					rx_bps: ponRec.rx_bps,
					tx_bps: ponRec.tx_bps,
					rx_bytes: ponRec.rx_bytes,
					tx_bytes: ponRec.tx_bytes,
					route: 'pon'
				}
			];

			for (var n = 1; n <= 5; n++) {
				var nm = 'lan' + n;
				var rec = byName[nm] || rawPorts[n] || {};
				var isUp = rec.up === true;
				var sp = Number(rec.speed) || 0;
				var cap = rec.cap || (n === 1 ? '2.5G' : '1G');
				var isGold = n === 1 && (String(cap).indexOf('2.5') >= 0 || sp >= 2500);
				list.push({
					idx: n,
					key: nm,
					label: 'LAN ' + n,
					kind: 'rj45',
					up: isUp,
					isGold: isGold,
					sub: fmtPortSpeed(sp, isUp),
					cap: cap,
					speed: sp,
					duplex: rec.duplex || '',
					rx_bps: rec.rx_bps,
					tx_bps: rec.tx_bps,
					rx_bytes: rec.rx_bytes,
					tx_bytes: rec.tx_bytes,
					route: 'wan'
				});
			}

			var usbMounted = usb.mounted === true;
			list.push({
				idx: 6,
				key: 'usb',
				label: 'USB 3.0',
				kind: 'usb',
				up: usbMounted,
				isGold: false,
				sub: usbMounted ? '已挂载' : '未接入',
				device: usb.device ? String(usb.device) : '',
				mountpoint: usb.mountpoint ? String(usb.mountpoint) : '',
				route: 'share'
			});

			return list;
		}

		function renderPorts(d) {
			var list = getNormalizedPorts(d);
			var netUpCount = 0;
			var sigParts = [];
			for (var i = 0; i < list.length; i++) {
				if (i < 6 && list[i].up)
					netUpCount++;
				sigParts.push(list[i].key + ':' + (list[i].up ? '1' : '0') + ':' + (list[i].isGold ? 'g' : '') + ':' + list[i].sub);
			}
			refs.portsCountText.nodeValue = netUpCount + ' 个网络口已连接';

			var sig = sigParts.join('|');
			if (sig === state.lastPortsSig)
				return;
			state.lastPortsSig = sig;

			clearNode(refs.portsGrid);
			for (var j = 0; j < list.length; j++) {
				var pt = list[j];
				var cls = 'port';
				if (!pt.up)
					cls += ' off';
				else if (pt.kind === 'pon')
					cls += ' pon-up';
				else if (pt.isGold)
					cls += ' gold';

				var btn = el('button', {
					type: 'button',
					'class': cls,
					'data-detail': 'port' + pt.idx
				}, [
					buildPortSvg(pt.kind, pt.up, pt.isGold),
					el('b', { text: pt.label }),
					el('small', { text: pt.sub })
				]);
				refs.portsGrid.appendChild(btn);
			}
		}

		/* ── Apply Live Telemetry from zte.pon.home ─────────────────── */

		function applyHomeData(d) {
			if (!d || typeof d !== 'object' || d.ok !== true) {
				state.homeOk = false;
				state.homeErr = (d && d.error) ? String(d.error) : '无法读取设备实时状态';
				refs.statusWrap.className = 'status is-err';
				refs.statusText.textContent = '采集异常';
				return;
			}

			state.home = d;
			state.homeOk = true;
			state.homeErr = '';
			state.lastPollTs = Date.now();
			applyAppsData(d.apps);
			if (!state.otaFlashing)
				applyOtaStatus(d.update_summary || { available: false });

			var dev = d.device || {};
			var cpu = d.cpu || {};
			var mem = d.memory || {};
			var therm = d.thermal || {};
			var pon = d.pon || {};
			var npu = d.npu || {};
			var wifi = d.wifi || {};
			var wan = d.wan || {};
			var clients = d.clients || {};

			/* Device identity & uptime */
			var model = dev.model ? String(dev.model) : 'FerroOS';
			var osName = dev.os ? String(dev.os) : 'iStoreOS 25.12';
			refs.devModelSide.textContent = model;
			refs.devOsSide.textContent = osName;
			refs.topoModel.textContent = model;
			refs.topoModel.title = model;
			refs.runtime.textContent = fmtUptime(dev.uptime_sec);

			/* Header status pill */
			var ponOnline = pon.present === true && isPonStateOnline(pon);
			if (ponOnline || wan.up === true) {
				refs.statusWrap.className = 'status';
				refs.statusText.textContent = '运行正常';
			} else {
				refs.statusWrap.className = 'status is-warn';
				refs.statusText.textContent = '光口离线';
			}

			/* Topology Card */
			var ponModeText = fmtPonModeLabel(pon.mode);
			refs.topoPonMode.textContent = ponModeText;
			refs.topoPonMode.title = ponModeText;
			refs.topoPonRx.textContent = pon.rx_dbm != null ? fmtSigned(pon.rx_dbm, 2) : '--';
			var ponWayState = shortPonState(pon);
			if (ponOnline)
				refs.topoPonWay.textContent = (ponWayState && ponWayState !== '在线') ? (ponWayState + ' 在线') : '在线';
			else if (ponWayState)
				refs.topoPonWay.textContent = ponWayState + ' 离线';
			else
				refs.topoPonWay.textContent = '未注册';

			refs.topoNpuHit.textContent = (npu.hw_flow_pct != null && isFinite(Number(npu.hw_flow_pct)))
				? Number(npu.hw_flow_pct).toFixed(1) + '%'
				: '--';
			refs.topoNpuWay.textContent = npu.hw_offload_enabled === true
				? '硬件直通'
				: (npu.offload_enabled === true ? '软件加速' : '常规转发');

			var cTotal = clients.total != null ? Number(clients.total) : null;
			var cWired = clients.wired != null ? Number(clients.wired) : null;
			var cWireless = clients.wireless != null ? Number(clients.wireless) : null;
			refs.topoClientsTotal.textContent = cTotal != null ? String(cTotal) : '--';
			refs.navClientsCount.textContent = cTotal != null ? String(cTotal) : '--';
			refs.topoWired.textContent = cWired != null ? String(cWired) : '--';
			refs.topoWireless.textContent = cWireless != null ? String(cWireless) : '--';
			refs.topoWifiSub.textContent = 'Wi-Fi 7';

			/* Traffic Card */
			var rxMbps = wan.rx_bps != null && isFinite(Number(wan.rx_bps)) ? Math.max(0, Number(wan.rx_bps) / 1e6) : 0;
			var txMbps = wan.tx_bps != null && isFinite(Number(wan.tx_bps)) ? Math.max(0, Number(wan.tx_bps) / 1e6) : 0;
			var sampleTsMs = (d.ts_ms != null && isFinite(Number(d.ts_ms))) ? Number(d.ts_ms) : null;
			refs.dlRate.textContent = rxMbps.toFixed(1);
			refs.ulRate.textContent = txMbps.toFixed(1);
			refs.dlTotal.textContent = '累计 ' + fmtBytes(wan.rx_bytes);
			refs.dlTotal.title = refs.dlTotal.textContent;
			refs.ulTotal.textContent = '累计 ' + fmtBytes(wan.tx_bytes);
			refs.ulTotal.title = refs.ulTotal.textContent;
			refs.rttVal.textContent = (wan.rtt_ms != null && isFinite(Number(wan.rtt_ms)) && Number(wan.rtt_ms) > 0)
				? Number(wan.rtt_ms).toFixed(1)
				: '--';

			if (state.trafficRing.length === 0) {
				state.trafficRing.push({ dl: rxMbps, ul: txMbps, ts: sampleTsMs != null ? sampleTsMs : Date.now() });
				if (sampleTsMs != null)
					state.lastTrafficTsMs = sampleTsMs;
			} else if (sampleTsMs != null && state.lastTrafficTsMs != null) {
				var dtTraffic = sampleTsMs - state.lastTrafficTsMs;
				if (dtTraffic >= 1000) {
					state.trafficRing.push({ dl: rxMbps, ul: txMbps, ts: sampleTsMs });
					if (state.trafficRing.length > 61)
						state.trafficRing.shift();
					state.lastTrafficTsMs = sampleTsMs;
				} else if (dtTraffic < 0) {
					state.trafficRing[state.trafficRing.length - 1] = { dl: rxMbps, ul: txMbps, ts: sampleTsMs };
					state.lastTrafficTsMs = sampleTsMs;
				} else {
					state.trafficRing[state.trafficRing.length - 1] = { dl: rxMbps, ul: txMbps, ts: sampleTsMs };
				}
			} else {
				state.trafficRing.push({ dl: rxMbps, ul: txMbps, ts: sampleTsMs != null ? sampleTsMs : Date.now() });
				if (state.trafficRing.length > 61)
					state.trafficRing.shift();
				if (sampleTsMs != null)
					state.lastTrafficTsMs = sampleTsMs;
			}
			renderTrafficChart();

			/* Hardware Card: CPU 0 / CPU 1 / Memory / Thermal */
			var mhz0 = cpu.cpu0_khz ? Math.round(Number(cpu.cpu0_khz) / 1000) : null;
			var mhz1 = cpu.cpu1_khz ? Math.round(Number(cpu.cpu1_khz) / 1000) : mhz0;
			var pct0 = cpu.cpu0_pct != null && isFinite(Number(cpu.cpu0_pct)) ? Math.max(0, Math.min(100, Math.round(Number(cpu.cpu0_pct)))) : null;
			var pct1 = cpu.cpu1_pct != null && isFinite(Number(cpu.cpu1_pct)) ? Math.max(0, Math.min(100, Math.round(Number(cpu.cpu1_pct)))) : null;

			refs.cpu0Mhz.textContent = mhz0 != null ? (mhz0 + ' MHz') : '-- MHz';
			refs.cpu1Mhz.textContent = mhz1 != null ? (mhz1 + ' MHz') : '-- MHz';
			refs.cpu0Pct.textContent = pct0 != null ? (pct0 + '%') : '--';
			refs.cpu1Pct.textContent = pct1 != null ? (pct1 + '%') : '--';
			refs.cpu0Row.setAttribute('aria-label', 'CPU 0，' + refs.cpu0Mhz.textContent + '，负载 ' + refs.cpu0Pct.textContent);
			refs.cpu1Row.setAttribute('aria-label', 'CPU 1，' + refs.cpu1Mhz.textContent + '，负载 ' + refs.cpu1Pct.textContent);

			if (pct0 != null) {
				state.cpu0Ring.push(pct0);
				if (state.cpu0Ring.length > 26)
					state.cpu0Ring.shift();
			}
			if (pct1 != null) {
				state.cpu1Ring.push(pct1);
				if (state.cpu1Ring.length > 26)
					state.cpu1Ring.shift();
			}
			renderCpuSparklines();

			var memTotalMib = mem.total_kb != null ? Math.round(Number(mem.total_kb) / 1024) : null;
			var memUsedMib = mem.used_kb != null ? Math.round(Number(mem.used_kb) / 1024) : null;
			var memPct = mem.used_pct != null && isFinite(Number(mem.used_pct))
				? Math.max(0, Math.min(100, Math.round(Number(mem.used_pct))))
				: (memTotalMib ? Math.round(memUsedMib * 100 / memTotalMib) : 0);

			refs.memSpan.textContent = (memUsedMib != null && memTotalMib != null)
				? (memUsedMib + ' / ' + memTotalMib + ' MiB')
				: '-- / -- MiB';
			refs.memPct.textContent = (memTotalMib != null) ? (memPct + '%') : '--';
			refs.memTicks.style.background = 'linear-gradient(to right,var(--chart) ' + memPct + '%,var(--border) ' + memPct + '%)';

			refs.tempSoc.nodeValue = therm.soc_c != null && isFinite(Number(therm.soc_c)) ? Number(therm.soc_c).toFixed(1) : '--';
			refs.tempW5.nodeValue = therm.wifi5_c != null && isFinite(Number(therm.wifi5_c)) ? Number(therm.wifi5_c).toFixed(1) : '--';
			refs.tempW24.nodeValue = therm.wifi24_c != null && isFinite(Number(therm.wifi24_c)) ? Number(therm.wifi24_c).toFixed(1) : '--';
			refs.tempOpt.nodeValue = therm.optical_c != null && isFinite(Number(therm.optical_c)) ? Number(therm.optical_c).toFixed(1) : '--';

			/* Physical Ports Card */
			renderPorts(d);
		}

		/* ── Active applications from the same bounded home snapshot ─ */

		function applyAppsData(data) {
			if (!data || typeof data !== 'object' || !data.available || !Array.isArray(data.apps) || !data.apps.length) {
				state.appsData = data || null;
				state.appsList = [];
				if (state.lastAppsSig !== 'empty') {
					state.lastAppsSig = 'empty';
					clearNode(refs.appsGrid);
					refs.appsGrid.appendChild(el('div', { 'class': 'apps-empty', text: '暂无活跃应用' }));
				}
				return;
			}

			state.appsData = data;
			var now = Date.now();
			var dt = state.appsPrevTs > 0 ? (now - state.appsPrevTs) / 1000 : 0;
			var validDt = dt >= 0.5 && dt <= 60;
			var nextMap = Object.create(null);

			var cols = Math.max(1, Number(icons.cols) || 10);
			var rows = Math.max(1, Number(icons.rows) || 10);
			var iconVer = icons.ver ? String(icons.ver) : '';
			var spriteUrl = staticResource('zte-app-icons/sprite.webp') + (iconVer ? ('?v=' + encodeURIComponent(iconVer)) : '');

			var enriched = data.apps.map(function(ap) {
				var name = String(ap.name || '应用');
				var pos = (icons.by_name && icons.by_name[name]) || (icons.by_id && icons.by_id[ap.id]);
				var bytes = Math.max(0, Number(ap.bytes) || 0);
				var hits = Math.max(0, Number(ap.hits) || 0);
				var prev = state.appsPrevMap ? state.appsPrevMap[name] : null;
				var dBytes = (validDt && prev && bytes >= prev.bytes) ? (bytes - prev.bytes) : 0;
				var dHits = (validDt && prev && hits >= prev.hits) ? (hits - prev.hits) : 0;
				var live = dBytes > 0 || dHits > 0;
				nextMap[name] = { bytes: bytes, hits: hits };

				var devs = Array.isArray(ap.devs) ? ap.devs.map(String) : [];
				var devCount = Number(ap.dev_count) || devs.length;
				var devLabel = devCount > 1
					? ((devs[0] || '终端') + ' +' + (devCount - 1))
					: (devs[0] || '在线终端');

				return {
					id: Number(ap.id) || 0,
					cat_id: Number(ap.cat_id) || 0,
					name: name,
					pos: (Array.isArray(pos) && pos.length >= 2) ? [ Number(pos[0]), Number(pos[1]) ] : null,
					bytes: bytes,
					hits: hits,
					active_sec: Number(ap.active_sec) || 0,
					delta_bytes: dBytes,
					live: live,
					devs: devs,
					devLabel: devLabel
				};
			});

			enriched.sort(function(a, b) {
				if (a.live !== b.live)
					return a.live ? -1 : 1;
				if (b.delta_bytes !== a.delta_bytes)
					return b.delta_bytes - a.delta_bytes;
				return b.bytes - a.bytes;
			});

			state.appsPrevMap = nextMap;
			state.appsPrevTs = now;
			var top5 = enriched.slice(0, 5);
			state.appsList = top5;

			var sig = top5.map(function(a) {
				return a.name + ':' + a.devLabel + ':' + (a.pos ? a.pos.join(',') : 'fb');
			}).join('|');
			if (sig === state.lastAppsSig)
				return;
			state.lastAppsSig = sig;

			clearNode(refs.appsGrid);
			for (var i = 0; i < top5.length; i++) {
				var item = top5[i];
				var icoInner;
				if (item.pos) {
					var posX = cols > 1 ? (item.pos[0] / (cols - 1) * 100) : 0;
					var posY = rows > 1 ? (item.pos[1] / (rows - 1) * 100) : 0;
					icoInner = el('span', {
						'class': 'app-ico-sprite',
						style: {
							backgroundImage: 'url("' + spriteUrl + '")',
							backgroundSize: (cols * 100) + '% ' + (rows * 100) + '%',
							backgroundPosition: posX.toFixed(4) + '% ' + posY.toFixed(4) + '%'
						}
					});
				} else {
					icoInner = el('span', {
						'class': 'app-ico-fb',
						style: { background: CAT_COLOR[item.cat_id] || '#3b82f6' },
						text: item.name.slice(0, 2)
					});
				}

				var btn = el('button', {
					type: 'button',
					'class': 'app',
					'data-detail': 'app' + i,
					title: item.name + ' · ' + item.devLabel,
					'aria-label': item.name + '，' + item.devLabel
				}, [
					el('span', { 'class': 'app-ico-box' }, [ icoInner ]),
					el('b', { title: item.name, text: item.name }),
					el('small', { title: item.devLabel, text: item.devLabel })
				]);
				refs.appsGrid.appendChild(btn);
			}
		}

		// Actions are explicit writes. A single native read supplies all progress and app data.
		function refreshUpgrade() {
			return callPonHome().then(function(res) {
				if (!state.disposed && res)
					applyHomeData(res);
			});
		}

		function updateOtaPill() {
			var o = state.ota;
			if (!o || o.ok === false || o.available === false) {
				refs.otaPill.classList.add('hide');
				return;
			}
			var ph = o.phase || (o.state && o.state.phase) || 'idle';
			var pct = (o.state && o.state.percent != null) ? Math.round(Number(o.state.percent)) : 0;
			var hasUpdate = o.update_available === true || (o.check && o.check.update_available === true);
			var latestVer = o.latest_version || (o.check && o.check.latest_version) || '';

			if (ph === 'downloading') {
				refs.otaPillText.textContent = '固件下载 ' + pct + '%';
				refs.otaPill.classList.remove('hide');
			} else if (ph === 'verifying') {
				refs.otaPillText.textContent = '正在校验固件…';
				refs.otaPill.classList.remove('hide');
			} else if (ph === 'ready') {
				refs.otaPillText.textContent = '固件就绪 · 可升级';
				refs.otaPill.classList.remove('hide');
			} else if (hasUpdate && latestVer) {
				refs.otaPillText.textContent = '新版 v' + String(latestVer).replace(/^v/i, '');
				refs.otaPill.classList.remove('hide');
			} else {
				refs.otaPill.classList.add('hide');
			}
		}

		function shouldAutoCheckOta(o) {
			if (!o || o.ok === false || o.available === false)
				return false;
			if (o.config && o.config.enabled === false)
				return false;
			var curVer = o.current_version || (o.device && o.device.current_version) || '';
			if (!curVer)
				return false;
			var ph = o.phase || (o.state && o.state.phase) || 'idle';
			if (ph === 'downloading' || ph === 'verifying' || ph === 'ready' || ph === 'flashing')
				return false;
			var chk = o.check;
			if (!chk || !chk.checked_at)
				return true;
			if (chk.error)
				return true;
			if (chk.current_version && chk.current_version !== curVer)
				return true;
			var intervalHours = (o.config && Number(o.config.check_interval_hours) >= 1)
				? Number(o.config.check_interval_hours)
				: 6;
			var nowSec = Math.floor(Date.now() / 1000);
			if (nowSec > 1735689600) {
				var checkedAt = Number(chk.checked_at) || 0;
				if (checkedAt > nowSec || (nowSec - checkedAt) >= intervalHours * 3600)
					return true;
			}
			return false;
		}

		function applyOtaStatus(res) {
			if (!res || typeof res !== 'object')
				return;
			state.ota = res;
			if (res.config && res.config.mirror_mode && !state.otaBusy) {
				var mm = String(res.config.mirror_mode);
				if (mm === 'auto' || mm === 'direct' || mm === 'proxy')
					state.otaSource = mm;
			}
			if (res.state && typeof res.state.keep_config === 'boolean' &&
				(res.phase === 'downloading' || res.phase === 'verifying' || res.phase === 'ready')) {
				state.otaKeepConfig = res.state.keep_config;
			}
			updateOtaPill();
			if (refs.brandVer) {
				var liveVer = detectBrandVersion(state.home) ||
					normalizeVerBadge(res.current_version || (res.device && res.device.current_version));
				if (liveVer) {
					refs.brandVer.textContent = liveVer;
					refs.brandVer.classList.remove('hide');
				}
			}
			if (refs.otaDialog.open)
				renderOtaDialog();
			if (!state.otaAutoChecked && !state.otaFlashing && !state.otaBusy && shouldAutoCheckOta(res)) {
				state.otaAutoChecked = true;
				resolveDefault(callOtaCheck(false, true, null), null);
			}
		}

		function startRebootProbe(plan) {
			var attempts = 0;
			if (state.otaFlashTimer)
				clearTimeout(state.otaFlashTimer);
			function waitForBoot() {
				if (state.disposed)
					return;
				if (++attempts > 80) {
					state.otaFlashing = false;
					state.otaError = '尚未确认升级结果，请重新登录查看固件版本和配置恢复状态。';
					renderOtaDialog();
					return;
				}
				state.otaFlashTimer = setTimeout(probe, 3000);
			}
			function probe() {
				if (state.disposed)
					return;
				if (typeof document !== 'undefined' && document.hidden) {
					state.otaFlashTimer = setTimeout(probe, 3000);
					return;
				}
				callPonHome().then(function(data) {
					if (state.disposed)
						return;
					var result = data && data.update_summary;
					if (confirmedUpgrade(plan, result)) {
						window.location.reload();
						return;
					}
					if (result && result.transaction_id === plan.transaction_id && result.phase === 'error') {
						state.otaFlashing = false;
						state.otaError = '升级未获确认，请检查设备版本和配置恢复状态。';
						applyOtaStatus(result);
						return;
					}
					waitForBoot();
				}).catch(waitForBoot);
			}
			state.otaFlashTimer = setTimeout(probe, 15000);
		}

		function renderOtaDialog() {
			clearNode(refs.otaBody);
			var o = state.ota || {};
			var dev = o.device || {};
			var chk = o.check && o.check.checked_at ? o.check : null;
			var st = o.state || {};
			var phase = state.otaFlashing ? 'flashing' : (o.phase || st.phase || 'idle');
			var curVer = o.current_version || dev.current_version || '--';
			var latestVer = o.latest_version || (chk && chk.latest_version) || '';
			var hasUpdate = o.update_available === true || (chk && chk.update_available === true);
			var readyToFlash = phase === 'ready' && (o.ready_to_flash === true || st.ready_to_flash === true);
			var inFlight = phase === 'downloading' || phase === 'verifying' || phase === 'flashing';

			refs.otaCloseBtn.disabled = phase === 'flashing';

			/* Version Summary Header */
			var badgeText = '已是最新';
			var badgeClass = 'ota-badge is-ok';
			if (phase === 'flashing') {
				badgeText = '正在刷写';
				badgeClass = 'ota-badge';
			} else if (phase === 'downloading') {
				badgeText = '下载中 ' + (Number(st.percent) || 0) + '%';
				badgeClass = 'ota-badge';
			} else if (phase === 'verifying') {
				badgeText = '校验中';
				badgeClass = 'ota-badge';
			} else if (readyToFlash) {
				badgeText = '校验通过 · 可升级';
				badgeClass = 'ota-badge is-ok';
			} else if (phase === 'error') {
				badgeText = '操作失败';
				badgeClass = 'ota-badge is-err';
			} else if (hasUpdate) {
				badgeText = '发现新版本';
				badgeClass = 'ota-badge';
			} else if (!chk) {
				badgeText = '未检查';
				badgeClass = 'ota-badge';
			}

			var verChildren = [
				el('span', { 'class': 'ota-ver', text: 'v' + String(curVer).replace(/^v/i, '') })
			];
			if (hasUpdate && latestVer) {
				verChildren.push(el('span', { 'class': 'ota-arrow', text: '\u2192' }));
				verChildren.push(el('span', { 'class': 'ota-ver ota-ver-new', text: 'v' + String(latestVer).replace(/^v/i, '') }));
			}

			refs.otaBody.appendChild(el('div', { 'class': 'ota-head-card' }, [
				el('div', {}, [
					el('div', { 'class': 'ota-ver-pair' }, verChildren),
					el('div', {
						'class': 'ota-meta',
						style: { marginTop: '4px' },
						text: (dev.board_label ? String(dev.board_label) : (state.home && state.home.device ? String(state.home.device.model) : '')) +
							(dev.layout ? (' \u00b7 ' + String(dev.layout)) : '')
					})
				]),
				el('span', { 'class': badgeClass, text: badgeText })
			]));

			/* Release Notes & Artifact Meta */
			if (chk && chk.notes) {
				refs.otaBody.appendChild(el('div', { 'class': 'ota-notes', text: String(chk.notes) }));
			} else if (!chk) {
				refs.otaBody.appendChild(el('div', { 'class': 'ota-notes', text: '尚未获取远端版本清单，点击下方「重新检查」获取最新版本信息。' }));
			} else if (!hasUpdate) {
				refs.otaBody.appendChild(el('div', { 'class': 'ota-notes', text: '当前已运行最新稳定版本，无需更新。' }));
			}

			if (chk && (chk.size || chk.published_at || chk.filename)) {
				var metaItems = [];
				if (chk.published_at)
					metaItems.push('发布日期：' + fmtDateShort(chk.published_at));
				if (chk.size)
					metaItems.push('固件大小：' + fmtBytes(chk.size));
				if (chk.source)
					metaItems.push('清单来源：' + (chk.source === 'direct' ? '直连' : '镜像'));
				refs.otaBody.appendChild(el('div', { 'class': 'ota-meta', text: metaItems.join('  \u00b7  ') }));
			}

			/* Safety Guards (Board / Compat / Min Version / RAM Guard) */
			var guardBlocked = false;
			var guardMsg = '';
			if (chk && hasUpdate) {
				if (chk.board_supported === false) {
					guardBlocked = true;
					guardMsg = '当前发布清单不包含本机型固件，已阻止下载。';
				} else if (chk.compat_matched === false) {
					guardBlocked = true;
					guardMsg = '分区布局不兼容，请使用对应分区版本的手动刷写包。';
				} else if (chk.min_version_ok === false) {
					guardBlocked = true;
					guardMsg = '当前版本过低，不满足跨版本直接升级条件。';
				} else if (chk.ram_guard && chk.ram_guard.enough_ram === false) {
					guardBlocked = true;
					guardMsg = '可用内存不足：' + (chk.ram_guard.message ? String(chk.ram_guard.message) : '请释放内存后重试。');
				}
			}
			if (guardMsg)
				refs.otaBody.appendChild(el('div', { 'class': 'ota-alert is-warn', text: guardMsg }));

			/* Mirror Source Selector & Keep Config Checkbox */
			var sources = [
				{ id: 'auto', label: '自动加速（多镜像）' },
				{ id: 'direct', label: 'GitHub 直连' },
				{ id: 'proxy', label: '国内镜像' }
			];
			var segGroup = el('div', { 'class': 'ota-seg', role: 'group', 'aria-label': '下载源选择' }, sources.map(function(src) {
				return el('button', {
					type: 'button',
					'class': state.otaSource === src.id ? 'is-active' : '',
					disabled: inFlight || readyToFlash || state.otaBusy,
					text: src.label,
					onClick: function() {
						if (src.id === state.otaSource)
							return;
						state.otaBusy = true;
						state.otaError = '';
						renderOtaDialog();
						callOtaSetMirror(src.id).then(function(res) {
							if (!res || !res.ok)
								throw new Error('无法保存下载线路');
							state.otaSource = src.id;
							return callOtaCheck(true, true, null);
						}).then(function(res) {
							if (!res || !res.ok)
								throw new Error('无法检查更新');
							state.otaBusy = false;
							return refreshUpgrade();
						}).catch(function() {
							state.otaBusy = false;
							state.otaError = '无法切换线路或检查更新，请稍后重试。';
							renderOtaDialog();
						});
					}
				});
			}));

			var keepCb = el('input', {
				type: 'checkbox',
				checked: state.otaKeepConfig,
				disabled: inFlight || state.otaBusy,
				onChange: function(ev) {
					state.otaKeepConfig = !!ev.target.checked;
					if (readyToFlash) {
						state.otaBusy = true;
						state.otaError = '';
						renderOtaDialog();
						callOtaVerify(state.otaKeepConfig).then(function(res) {
							state.otaBusy = false;
							if (res && res.ok === false)
								state.otaError = res.error || '重新校验失败';
							return refreshUpgrade();
						}).catch(function(err) {
							state.otaBusy = false;
							state.otaError = (err && err.message) ? String(err.message) : '重新校验失败';
							renderOtaDialog();
						});
					} else {
						renderOtaDialog();
					}
				}
			});

			refs.otaBody.appendChild(el('div', { 'class': 'ota-controls' }, [
				el('div', { 'class': 'ota-field' }, [
					el('span', { text: '下载线路' }),
					segGroup
				]),
				el('label', { 'class': 'ota-check-label' }, [
					keepCb,
					el('span', { text: '保留当前网络、无线与插件配置（推荐）' })
				])
			]));

			/* Progress Bar (Downloading / Verifying / Ready / Flashing) */
			if (phase === 'downloading' || phase === 'verifying' || readyToFlash || phase === 'flashing') {
				var pct = phase === 'ready' || phase === 'flashing' ? 100 : Math.max(0, Math.min(100, Number(st.percent) || 0));
				var progTitle = phase === 'downloading'
					? '正在下载固件…'
					: (phase === 'verifying' ? '正在校验完整性与兼容性…' : (phase === 'flashing' ? '正在写入固件并重启…' : '固件已就绪'));
				var srcLabel = st.active_source === 'proxy'
					? '国内镜像'
					: (st.active_source === 'direct' ? 'GitHub 直连' : (st.active_source === 'custom' ? '自定义源' : ''));
				var doneStr = fmtBytes(st.bytes_done) + ' / ' + fmtBytes(st.bytes_total || (chk && chk.size) || 0);
				var speedEta = phase === 'downloading'
					? (fmtByteRate(st.speed_bps) + '  \u00b7  剩余 ' + fmtEta(st.eta_sec) + (srcLabel ? ('  \u00b7  ' + srcLabel) : ''))
					: (srcLabel ? ('来源：' + srcLabel) : '');

				refs.otaBody.appendChild(el('div', { 'class': 'ota-progress' }, [
					el('div', { 'class': 'ota-prog-top' }, [
						el('span', { text: progTitle }),
						el('span', { text: pct + '%' })
					]),
					el('div', { 'class': 'ota-bar' }, [
						el('div', { 'class': 'ota-bar-fill', style: { width: pct + '%' } })
					]),
					el('div', { 'class': 'ota-prog-meta' }, [
						el('span', { text: doneStr }),
						el('span', { text: speedEta })
					])
				]));

				/* 3-Step Verification Checklist (Size / SHA-256 / Sysupgrade Pre-check) */
				var sizeDone = readyToFlash || phase === 'flashing' || phase === 'verifying' ||
					(st.bytes_total > 0 && st.bytes_done >= st.bytes_total);
				var shaDone = readyToFlash || phase === 'flashing' ||
					(!!st.actual_sha256 && !!st.expected_sha256 && st.actual_sha256 === st.expected_sha256);
				var sysDone = readyToFlash || phase === 'flashing' || st.sysupgrade_tested === true;

				var steps = [
					{
						label: '大小校验',
						cls: sizeDone ? 'is-pass' : (phase === 'downloading' ? 'is-active' : '')
					},
					{
						label: 'SHA-256 校验',
						cls: shaDone ? 'is-pass' : (phase === 'verifying' ? 'is-active' : '')
					},
					{
						label: '固件预检',
						cls: sysDone ? 'is-pass' : (phase === 'verifying' && shaDone ? 'is-active' : '')
					}
				];
				refs.otaBody.appendChild(el('div', { 'class': 'ota-checks' }, steps.map(function(s) {
					return el('div', { 'class': 'ota-step' + (s.cls ? (' ' + s.cls) : '') }, [
						el('i', { 'class': 'ota-step-dot' }),
						el('span', { text: s.label })
					]);
				})));
			}

			/* Alerts / Errors / Flashing Notice */
			var errText = state.otaError || (phase === 'error' && st.error ? String(st.error) : '') || (chk && chk.error ? String(chk.error) : '');
			if (phase === 'flashing') {
				refs.otaBody.appendChild(el('div', {
					'class': 'ota-alert is-info',
					text: '正在写入固件，请勿断电或刷新页面。设备将在刷写完成后自动重启并恢复连接…'
				}));
			} else if (errText) {
				refs.otaBody.appendChild(el('div', { 'class': 'ota-alert', text: errText }));
			}

			/* Action Buttons */
			var actions = el('div', { 'class': 'ota-actions' });
			actions.appendChild(el('button', {
				type: 'button',
				'class': 'ota-btn ota-btn-ghost',
				disabled: phase === 'flashing',
				text: '手动刷写',
				onClick: function() {
					window.location.href = luciUrl('admin/system/flash');
				}
			}));

			if (!inFlight) {
				actions.appendChild(el('button', {
					type: 'button',
					'class': 'ota-btn ota-btn-secondary',
					disabled: state.otaBusy,
					text: state.otaBusy ? '处理中…' : '重新检查',
					onClick: function() {
						state.otaBusy = true;
						state.otaError = '';
						renderOtaDialog();
						callOtaCheck(true, false, null).then(function(res) {
							state.otaBusy = false;
							if (res && res.ok === false)
								state.otaError = res.error || '检查更新失败';
							return refreshUpgrade();
						}).catch(function(err) {
							state.otaBusy = false;
							state.otaError = (err && err.message) ? String(err.message) : '检查更新失败';
							renderOtaDialog();
						});
					}
				}));
			}

			if (phase === 'downloading' || phase === 'verifying' || readyToFlash || phase === 'error') {
				actions.appendChild(el('button', {
					type: 'button',
					'class': 'ota-btn ota-btn-secondary',
					disabled: state.otaBusy || phase === 'flashing',
					text: '取消',
					onClick: function() {

						state.otaBusy = true;
						state.otaError = '';
						renderOtaDialog();
						callOtaCancel().then(function() {
							state.otaBusy = false;
							return refreshUpgrade();
						}).catch(function(err) {
							state.otaBusy = false;
							state.otaError = (err && err.message) ? String(err.message) : '取消失败';
							renderOtaDialog();
						});
					}
				}));
			}

			if (readyToFlash) {
				actions.appendChild(el('button', {
					type: 'button',
					'class': 'ota-btn ota-btn-primary',
					disabled: state.otaBusy || guardBlocked,
					text: '立即升级',
					onClick: function() {
						if (!state.otaKeepConfig) {
							if (typeof window.confirm === 'function' &&
								!window.confirm('已取消勾选保留配置，升级后设备将恢复出厂默认设置。确定继续？'))
								return;
						}

						state.otaBusy = true;
						state.otaError = '';
						renderOtaDialog();
						callOtaApply(state.otaKeepConfig).then(function(res) {
							state.otaBusy = false;
							if (!res || res.ok === false) {
								state.otaError = (res && res.error) ? String(res.error) : '启动刷写失败';
								renderOtaDialog();
								return;
							}
							state.otaFlashing = true;

							renderOtaDialog();
							startRebootProbe(res);
						}).catch(function(err) {
							state.otaBusy = false;
							state.otaError = (err && err.message) ? String(err.message) : '启动刷写失败';
							renderOtaDialog();
						});
					}
				}));
			} else if (hasUpdate && (phase === 'idle' || phase === 'confirmed' || phase === 'error')) {
				actions.appendChild(el('button', {
					type: 'button',
					'class': 'ota-btn ota-btn-primary',
					disabled: state.otaBusy || guardBlocked,
					text: '下载并校验',
					onClick: function() {
						state.otaBusy = true;
						state.otaError = '';
						renderOtaDialog();
						callOtaDownload(true, state.otaSource, state.otaKeepConfig).then(function(res) {
							state.otaBusy = false;
							if (!res || res.ok === false) {
								state.otaError = (res && res.error) ? String(res.error) : '无法开始下载';
								renderOtaDialog();
								return;
							}

							return refreshUpgrade();
						}).catch(function(err) {
							state.otaBusy = false;
							state.otaError = (err && err.message) ? String(err.message) : '无法开始下载';
							renderOtaDialog();
						});
					}
				}));
			}

			refs.otaBody.appendChild(actions);
		}

		function openOtaDialog() {
			setMobileMenu(false);
			closeDialog(refs.finderDialog);
			closeDialog(refs.detailDialog);
			renderOtaDialog();
			openDialog(refs.otaDialog);
			if (!state.otaBusy && !state.otaFlashing && shouldAutoCheckOta(state.ota)) {
				state.otaAutoChecked = true;
				resolveDefault(callOtaCheck(false, true, null), null);
			}
			refreshUpgrade().catch(function() {});
		}

		/* ── Detail Modal Builders (100% Live Data, Safe DOM only) ───── */

		function appendSection(parent, heading, pairs) {
			parent.appendChild(el('h3', { text: heading }));
			var dl = el('dl');
			for (var i = 0; i < pairs.length; i++) {
				dl.appendChild(el('div', {}, [
					el('dt', { text: String(pairs[i][0]) }),
					el('dd', { text: String(pairs[i][1]) })
				]));
			}
			parent.appendChild(dl);
		}

		function appendJumpButton(parent, iconKey, label, onClick) {
			parent.appendChild(el('button', {
				type: 'button',
				'class': 'jump',
				onClick: onClick
			}, [
				makeIcon(iconKey),
				label,
				makeIcon('right')
			]));
		}

		function appendRouteJump(parent, routeKey, customLabel) {
			var meta = ROUTE_META[routeKey];
			if (!meta)
				return;
			appendJumpButton(parent, meta.icon, customLabel || ('打开' + meta.title), function() {
				navigateToKey(routeKey);
			});
		}

		function openDetailModal(key) {
			setMobileMenu(false);
			closeDialog(refs.finderDialog);

			var d = state.home || {};
			var dev = d.device || {};
			var cpu = d.cpu || {};
			var mem = d.memory || {};
			var therm = d.thermal || {};
			var pon = d.pon || {};
			var npu = d.npu || {};
			var wifi = d.wifi || {};
			var wan = d.wan || {};
			var clients = d.clients || {};

			clearNode(refs.detailIcon);
			clearNode(refs.detailBody);

			var title = '实时详情';
			var ico = 'network';

			if (key === 'clients') {
				title = '终端设备';
				ico = 'clients';
				appendSection(refs.detailBody, '在线终端概览', [
					[ '设备总数', (clients.total != null ? clients.total : 0) + ' 台' ],
					[ '有线接入', (clients.wired != null ? clients.wired : 0) + ' 台' ],
					[ '无线接入', (clients.wireless != null ? clients.wireless : 0) + ' 台' ]
				]);

				var clist = Array.isArray(clients.list) ? clients.list : [];
				refs.detailBody.appendChild(el('h3', { text: '在线设备列表' }));
				if (!clist.length) {
					refs.detailBody.appendChild(el('p', { text: '当前暂未检测到活跃终端。' }));
				} else {
					var listWrap = el('div', { 'class': 'client-list' });
					for (var ci = 0; ci < clist.length; ci++) {
						var c = clist[ci] || {};
						var cname = (c.hostname && String(c.hostname).trim() && c.hostname !== '*')
							? String(c.hostname)
							: (c.ip ? String(c.ip) : '未知终端');
						var isWifi = String(c.kind || '') === 'wireless';
						listWrap.appendChild(el('div', { 'class': 'client-row' }, [
							el('div', { 'class': 'client-main' }, [
								el('div', { 'class': 'client-name', text: cname }),
								el('div', { 'class': 'client-meta', text: (c.ip || '--') + '  \u00b7  ' + (c.mac || '--') })
							]),
							el('span', {
								'class': 'client-tag' + (isWifi ? ' is-wifi' : ''),
								text: isWifi ? '无线' : '有线'
							})
						]));
					}
					refs.detailBody.appendChild(listWrap);
				}

				appendJumpButton(refs.detailBody, 'clients', '打开 DHCP 与租约管理', function() {
					window.location.href = luciUrl('admin/network/dhcp');
				});
				appendRouteJump(refs.detailBody, 'apps', '查看应用流量统计');
			} else if (key === 'os') {
				title = '系统与固件';
				ico = 'settings';
				var otaVer = (state.ota && state.ota.current_version) || '--';
				var otaLatest = (state.ota && state.ota.latest_version) || '';
				var otaHasUp = state.ota && state.ota.update_available === true;
				var ovFree = dev.overlay_free_kb != null ? (Number(dev.overlay_free_kb) / 1024).toFixed(1) + ' MiB' : '--';
				var ovTotal = dev.overlay_total_kb != null ? (Number(dev.overlay_total_kb) / 1024).toFixed(1) + ' MiB' : '--';

				appendSection(refs.detailBody, dev.model ? String(dev.model) : '设备信息', [
					[ '系统版本', 'FerroOS ' + String(otaVer).replace(/^v/i, '') + ' \u00b7 ' + (dev.os || 'iStoreOS 25.12') ],
					[ '运行时间', fmtUptime(dev.uptime_sec) ],
					[ '内核版本', dev.kernel ? ('Linux ' + String(dev.kernel)) : '--' ],
					[ '可用存储空间', ovFree + ' / ' + ovTotal ],
					[ '固件更新状态', otaHasUp && otaLatest ? ('可升级至 v' + String(otaLatest).replace(/^v/i, '')) : '已是最新版本' ]
				]);

				appendJumpButton(refs.detailBody, 'download', otaHasUp ? ('立即升级至 v' + String(otaLatest).replace(/^v/i, '')) : '检查固件在线更新 (OTA)', function() {
					openOtaDialog();
				});
				appendJumpButton(refs.detailBody, 'settings', '打开备份与手动刷写', function() {
					window.location.href = luciUrl('admin/system/flash');
				});
			} else if (key === 'pon') {
				title = fmtPonModeLabel(pon.mode);
				ico = 'pon';
				appendSection(refs.detailBody, '光路与注册状态', [
					[ '注册状态', pon.state ? (String(pon.state) + (pon.service_ready ? ' 在线' : '')) : '未注册' ],
					[ '接收光功率', pon.rx_dbm != null ? (fmtSigned(pon.rx_dbm, 2) + ' dBm') : '--' ],
					[ '发射光功率', pon.tx_dbm != null ? (fmtSigned(pon.tx_dbm, 2) + ' dBm') : '--' ],
					[ '偏置电流', pon.bias_ma != null ? (Number(pon.bias_ma).toFixed(1) + ' mA') : '--' ],
					[ '光模块温度', therm.optical_c != null ? (Number(therm.optical_c).toFixed(1) + ' °C') : '--' ],
					[ '光模块型号', pon.vendor ? String(pon.vendor) : '--' ],
					[ 'OLT 厂商', pon.olt_vendor ? String(pon.olt_vendor) : '--' ],
					[ 'ONU ID / EqD', (pon.onu_id || '--') + ' / ' + (pon.eqd != null ? String(pon.eqd) : '--') ],
					[ '认证状态', pon.loid_auth_status != null ? (Number(pon.loid_auth_status) === 1 ? '认证通过' : ('状态 ' + pon.loid_auth_status)) : '--' ],
					[ '广域网接口', wan.ifname ? String(wan.ifname) : '--' ]
				]);
				appendRouteJump(refs.detailBody, 'pon');
				appendRouteJump(refs.detailBody, 'diag');
			} else if (key === 'accel') {
				title = '硬件加速';
				ico = 'bolt';
				var zcamLabel = npu.zcam_used != null
					? (npu.zcam_capacity != null && Number(npu.zcam_capacity) > 0
						? (String(npu.zcam_used) + ' / ' + String(npu.zcam_capacity))
						: String(npu.zcam_used))
					: '--';
				var accelPairs = [
					[ '硬件加速连接占比', npu.hw_flow_pct != null ? (Number(npu.hw_flow_pct).toFixed(1) + '%') : '--' ],
					[ '硬件加速连接', npu.conntrack_hw != null ? npu.conntrack_hw : '--' ],
					[ '软件加速连接', npu.conntrack_sw != null ? npu.conntrack_sw : '--' ],
					[ '全部连接', npu.conntrack_total != null ? npu.conntrack_total : '--' ],
					[ '硬件流表占用', zcamLabel ],
					[ '硬件流表加速', npu.hw_offload_enabled === true ? '已开启' : '未开启' ],
					[ 'NAT 转发模式', Number(npu.fullcone) === 2 ? 'FullCone v2' : (Number(npu.fullcone) >= 1 ? 'FullCone NAT' : '标准 NAT') ],
					[ '2.5G 桥接链路', npu.zx279201_ready === true ? ((npu.zx279201_speed_mbps || 2500) + ' Mbps 就绪') : (npu.zx279201_ready === false ? '未就绪' : '--') ],
					[ '无线硬件卸载', wifi.woe_enabled === true ? '已激活' : '未激活' ]
				];
				if (typeof npu.mcast_offload === 'boolean') {
					accelPairs.push([
						'原生组播卸载',
						npu.mcast_offload
							? ('已开启' + (npu.mcast_active_groups != null ? (' · ' + npu.mcast_active_groups + ' 个活跃组') : ''))
							: '未开启'
					]);
				}
				appendSection(refs.detailBody, '硬件转发引擎', accelPairs);
				appendRouteJump(refs.detailBody, 'accel');
			} else if (key === 'gateway') {
				title = dev.model ? String(dev.model) : '网关概览';
				ico = 'onu';
				appendSection(refs.detailBody, '网关转发概览', [
					[ '设备型号', dev.model ? String(dev.model) : '--' ],
					[ '系统版本', dev.os ? String(dev.os) : 'iStoreOS 25.12' ],
					[ '在线终端总数', (clients.total != null ? clients.total : 0) + ' 台' ],
					[ '有线终端', (clients.wired != null ? clients.wired : 0) + ' 台' ],
					[ '无线终端', (clients.wireless != null ? clients.wireless : 0) + ' 台' ],
					[ '广域网状态', wan.up ? ((wan.ifname || 'WAN') + ' 已连接') : '未连接' ]
				]);
				appendJumpButton(refs.detailBody, 'clients', '查看终端设备列表', function() { openDetailModal('clients'); });
				appendRouteJump(refs.detailBody, 'wan');
				appendRouteJump(refs.detailBody, 'wifi');
			} else if (key === 'wifi') {
				title = 'Wi-Fi 7 无线';
				ico = 'wifi';
				appendSection(refs.detailBody, '无线射频状态', [
					[ '无线在线终端', (clients.wireless != null ? clients.wireless : (wifi.stas != null ? wifi.stas : 0)) + ' 台' ],
					[ '无线硬件卸载', wifi.woe_enabled === true ? '已激活' : '未激活' ],
					[ '工作模式', fmtWifiMode(wifi) ],
					[ '5 GHz 射频', wifi.ap5_up === true ? '运行中' : (wifi.ap5_up === false ? '未启用' : '--') ],
					[ '2.4 GHz 射频', wifi.ap24_up === true ? '运行中' : (wifi.ap24_up === false ? '未启用' : '--') ],
					[ '5 GHz 温度', therm.wifi5_c != null ? (Number(therm.wifi5_c).toFixed(1) + ' °C') : '--' ],
					[ '2.4 GHz 温度', therm.wifi24_c != null ? (Number(therm.wifi24_c).toFixed(1) + ' °C') : '--' ]
				]);
				appendRouteJump(refs.detailBody, 'wifi');
				appendRouteJump(refs.detailBody, 'mesh');
			} else if (key === 'chain') {
				title = '全光链路详情';
				ico = 'network';
				appendSection(refs.detailBody, '接入与加速链路', [
					[ '接入制式', fmtPonModeLabel(pon.mode) ],
					[ '注册状态', pon.state ? String(pon.state) : '--' ],
					[ '接收光功率', pon.rx_dbm != null ? (fmtSigned(pon.rx_dbm, 2) + ' dBm') : '--' ],
					[ '硬件加速连接占比', npu.hw_flow_pct != null ? (Number(npu.hw_flow_pct).toFixed(1) + '%') : '--' ],
					[ '链路延迟', (wan.rtt_ms != null && isFinite(Number(wan.rtt_ms)) && Number(wan.rtt_ms) > 0) ? (Number(wan.rtt_ms).toFixed(1) + ' ms') : '--' ]
				]);
				appendSection(refs.detailBody, '本地局域网出口', [
					[ '在线终端总数', (clients.total != null ? clients.total : 0) + ' 台' ],
					[ '有线终端', (clients.wired != null ? clients.wired : 0) + ' 台' ],
					[ '无线终端', (clients.wireless != null ? clients.wireless : 0) + ' 台' ],
					[ '无线硬件卸载', wifi.woe_enabled === true ? '已激活' : '未激活' ]
				]);
				appendRouteJump(refs.detailBody, 'pon');
				appendRouteJump(refs.detailBody, 'accel');
				appendRouteJump(refs.detailBody, 'wifi');
			} else if (key === 'snapshot') {
				title = '数据快照';
				ico = 'clock';
				var tsText = state.lastPollTs ? new Date(state.lastPollTs).toLocaleTimeString() : '--';
				appendSection(refs.detailBody, '实时采样信息', [
					[ '设备型号', dev.model ? String(dev.model) : '--' ],
					[ '连接状态', state.homeOk ? '实时在线采集' : ('异常：' + state.homeErr) ],
					[ '最近更新', tsText ],
					[ '刷新频率', '每 2 秒' ],
					[ '广域网接口', wan.ifname ? String(wan.ifname) : '--' ]
				]);
				appendJumpButton(refs.detailBody, 'settings', '查看系统与固件信息', function() { openDetailModal('os'); });
			} else if (key === 'hardware') {
				title = '硬件状态';
				ico = 'cpu';
				var minMhz = cpu.min_khz ? Math.round(Number(cpu.min_khz) / 1000) : null;
				var maxMhz = cpu.max_khz ? Math.round(Number(cpu.max_khz) / 1000) : null;
				var c0Mhz = cpu.cpu0_khz ? Math.round(Number(cpu.cpu0_khz) / 1000) : null;
				var c1Mhz = cpu.cpu1_khz ? Math.round(Number(cpu.cpu1_khz) / 1000) : c0Mhz;

				appendSection(refs.detailBody, '处理器与调度', [
					[ '调速策略', cpu.governor ? String(cpu.governor) : '--' ],
					[ '频率范围', (minMhz != null && maxMhz != null) ? (minMhz + ' – ' + maxMhz + ' MHz') : '--' ],
					[ 'CPU 0 频率 / 负载', (c0Mhz != null ? c0Mhz + ' MHz' : '--') + ' / ' + (cpu.cpu0_pct != null ? cpu.cpu0_pct + '%' : '--') ],
					[ 'CPU 1 频率 / 负载', (c1Mhz != null ? c1Mhz + ' MHz' : '--') + ' / ' + (cpu.cpu1_pct != null ? cpu.cpu1_pct + '%' : '--') ],
					[ '软中断 / 硬中断', (cpu.sirq_pct != null ? cpu.sirq_pct + '%' : '--') + ' / ' + (cpu.irq_pct != null ? cpu.irq_pct + '%' : '--') ],
					[ '用户态 / 内核态', (cpu.usr_pct != null ? cpu.usr_pct + '%' : '--') + ' / ' + (cpu.sys_pct != null ? cpu.sys_pct + '%' : '--') ],
					[ '平均负载 (1 / 5 / 15m)', (cpu.load1 || '--') + ' / ' + (cpu.load5 || '--') + ' / ' + (cpu.load15 || '--') ]
				]);
				appendJumpButton(refs.detailBody, 'cpu', '查看内存详情', function() { openDetailModal('memory'); });
				appendJumpButton(refs.detailBody, 'activity', '查看温度传感器', function() { openDetailModal('temp'); });
				appendRouteJump(refs.detailBody, 'accel');
			} else if (key === 'memory') {
				title = '内存状态';
				ico = 'cpu';
				var mib = function(kb) { return kb != null ? (Math.round(Number(kb) / 1024) + ' MiB') : '--'; };
				appendSection(refs.detailBody, '物理内存分配', [
					[ '物理内存总量', mib(mem.total_kb) ],
					[ '已用内存', mib(mem.used_kb) + (mem.used_pct != null ? (' · ' + mem.used_pct + '%') : '') ],
					[ '可用内存', mib(mem.avail_kb) ],
					[ '空闲内存', mib(mem.free_kb) ],
					[ '缓冲区 / 缓存', mib(mem.buffers_kb) + ' / ' + mib(mem.cached_kb) ],
					[ '内核 Slab', mib(mem.slab_kb) ],
					[ '交换空间已用 / 总量', mib(mem.zram_used_kb) + ' / ' + mib(mem.zram_total_kb) ],
					[ '压缩前数据', mem.zram_original_bytes == null ? '--' : fmtBytes(mem.zram_original_bytes) ],
					[ '压缩实际占用', mem.zram_physical_bytes == null ? '--' : fmtBytes(mem.zram_physical_bytes) ],
					[ '节省物理内存', mem.zram_saved_bytes == null ? '--' : fmtBytes(mem.zram_saved_bytes) ]
				]);
				appendJumpButton(refs.detailBody, 'cpu', '查看处理器状态', function() { openDetailModal('hardware'); });
			} else if (key === 'temp') {
				title = '设备温度';
				ico = 'activity';
				var tc = function(v) { return v != null && isFinite(Number(v)) ? (Number(v).toFixed(1) + ' °C') : '--'; };
				appendSection(refs.detailBody, '实时温度读数', [
					[ 'SoC 主控', tc(therm.soc_c) ],
					[ '5 GHz 射频', tc(therm.wifi5_c) ],
					[ '2.4 GHz 射频', tc(therm.wifi24_c) ],
					[ '光模块', tc(therm.optical_c) ]
				]);
				appendJumpButton(refs.detailBody, 'cpu', '查看硬件状态', function() { openDetailModal('hardware'); });
				appendRouteJump(refs.detailBody, 'wifi');
			} else if (key === 'ports') {
				title = '物理接口';
				ico = 'jack';
				var plist = getNormalizedPorts(d);
				var netPairs = [];
				for (var pi = 0; pi < 6; pi++)
					netPairs.push([ plist[pi].label, plist[pi].sub ]);
				appendSection(refs.detailBody, '网络接口状态', netPairs);
				var usbItem = plist[6];
				appendSection(refs.detailBody, '外部存储接口', [
					[ 'USB 3.0', usbItem.up ? ((usbItem.device || '已挂载') + (usbItem.mountpoint ? (' · ' + usbItem.mountpoint) : '')) : '未接入' ]
				]);
				appendRouteJump(refs.detailBody, 'wan');
				appendRouteJump(refs.detailBody, 'share');
			} else if (key.indexOf('port') === 0) {
				var pidx = Number(key.slice(4));
				var pAll = getNormalizedPorts(d);
				var pObj = pAll[pidx] || pAll[0];
				title = pObj.label;
				ico = pObj.kind === 'usb' ? 'folder' : 'jack';
				if (pObj.kind === 'usb') {
					appendSection(refs.detailBody, 'USB 存储状态', [
						[ '接口', 'USB 3.0' ],
						[ '挂载状态', pObj.up ? '已挂载' : '未接入' ],
						[ '设备分区', pObj.device || '--' ],
						[ '挂载路径', pObj.mountpoint || '--' ]
					]);
					appendRouteJump(refs.detailBody, 'share');
				} else {
					appendSection(refs.detailBody, '物理接口详情', [
						[ '接口名称', pObj.label ],
						[ '接口规格', pObj.cap || '--' ],
						[ '连接状态', pObj.up ? '已连接' : '未连接' ],
						[ '协商速率', pObj.sub ],
						[ '双工模式', pObj.duplex ? (pObj.duplex === 'full' ? '全双工' : String(pObj.duplex)) : '--' ],
						[ '实时下行 / 上行', fmtSpeedBps(pObj.rx_bps) + ' / ' + fmtSpeedBps(pObj.tx_bps) ],
						[ '累计下行 / 上行', fmtBytes(pObj.rx_bytes) + ' / ' + fmtBytes(pObj.tx_bytes) ]
					]);
					appendRouteJump(refs.detailBody, pObj.route);
				}
			} else if (key.indexOf('app') === 0) {
				var aidx = Number(key.slice(3));
				var appObj = state.appsList[aidx];
				title = appObj ? appObj.name : '活跃应用';
				ico = 'stats';
				if (appObj) {
					appendSection(refs.detailBody, '实时应用活动', [
						[ '应用名称', appObj.name ],
						[ '活跃终端', appObj.devs.length ? appObj.devs.join('、') : appObj.devLabel ],
						[ '累计识别流量', fmtBytes(appObj.bytes) ],
						[ '会话命中次数', String(appObj.hits) ]
					]);
				} else {
					refs.detailBody.appendChild(el('p', { text: '该应用当前暂无活跃数据。' }));
				}
				appendRouteJump(refs.detailBody, 'apps', '前往应用流量统计');
			}

			refs.detailTitle.textContent = title;
			refs.detailIcon.appendChild(makeIcon(ico));
			openDialog(refs.detailDialog);
			refs.detailDialog.scrollTop = 0;
		}

		/* ── Navigation & Command Finder (Cmd/Ctrl + K) ─────────────── */

		function navigateToKey(key) {
			setMobileMenu(false);
			closeDialog(refs.finderDialog);
			if (key === 'home') {
				closeDialog(refs.detailDialog);
				closeDialog(refs.otaDialog);
				if (typeof window.scrollTo === 'function')
					window.scrollTo(0, 0);
				return;
			}
			var meta = ROUTE_META[key];
			if (meta) {
				if (meta.ota) {
					openOtaDialog();
					return;
				}
				if (meta.modal) {
					openDetailModal(key);
					return;
				}
				if (meta.route) {
					window.location.href = luciUrl(meta.route);
					return;
				}
			}
			openDetailModal(key);
		}

		function buildFinderEntries() {
			var entries = [];
			var seenUrls = Object.create(null);
			var rKeys = Object.keys(ROUTE_META);
			for (var i = 0; i < rKeys.length; i++) {
				var rk = rKeys[i];
				var m = ROUTE_META[rk];
				if (m.route)
					seenUrls[luciUrl(m.route)] = true;
				entries.push({
					key: rk,
					title: m.title,
					icon: m.icon,
					searchText: (m.title + ' ' + (m.words || '')).toLowerCase(),
					isNav: true
				});
			}
			var dynMenu = (typeof window !== 'undefined' && Array.isArray(window.__zwrtMenuItems)) ? window.__zwrtMenuItems : [];
			for (var mi = 0; mi < dynMenu.length; mi++) {
				var dm = dynMenu[mi];
				if (!dm || !dm.url || !dm.title || seenUrls[dm.url] || dm.path === 'admin/zwrt-home')
					continue;
				seenUrls[dm.url] = true;
				entries.push({
					key: dm.path || ('menu-' + mi),
					title: dm.group ? (dm.title + ' · ' + dm.group) : dm.title,
					icon: ICON_SPEC[dm.icon] ? dm.icon : 'grid',
					url: dm.url,
					searchText: String(dm.searchText || dm.title).toLowerCase(),
					isNav: false
				});
			}
			for (var j = 0; j < DETAIL_FINDER_KEYS.length; j++) {
				var dk = DETAIL_FINDER_KEYS[j];
				entries.push({
					key: dk.key,
					title: dk.title,
					icon: dk.icon,
					searchText: (dk.title + ' ' + dk.words).toLowerCase(),
					isNav: false
				});
			}
			for (var a = 0; a < state.appsList.length; a++) {
				var ap = state.appsList[a];
				entries.push({
					key: 'app' + a,
					title: ap.name + ' · ' + ap.devLabel,
					icon: 'stats',
					searchText: (ap.name + ' ' + ap.devs.join(' ')).toLowerCase(),
					isNav: false
				});
			}
			return entries;
		}

		function renderFinderHits() {
			var q = String(refs.queryInput.value || '').toLowerCase().replace(/[\s-]/g, '');
			var all = buildFinderEntries();
			var matched = all.filter(function(item) {
				return item.searchText.replace(/[\s-]/g, '').indexOf(q) >= 0;
			});
			state.finderKeys = matched;
			state.finderSelected = 0;
			clearNode(refs.hits);

			if (!matched.length) {
				refs.hits.appendChild(el('p', { text: '没有找到匹配项' }));
				return;
			}
			for (var i = 0; i < matched.length; i++) {
				(function(item, idx) {
					var btn = el('button', {
						type: 'button',
						'class': 'row' + (idx === 0 ? ' selected' : ''),
						onClick: function() {
							if (item.url) {
								closeDialog(refs.finderDialog);
								window.location.href = item.url;
							} else if (item.isNav) {
								navigateToKey(item.key);
							} else {
								openDetailModal(item.key);
							}
						}
					}, [
						makeIcon(item.icon),
						item.title,
						el('small', { text: idx === 0 ? '\u21b5' : '' })
					]);
					refs.hits.appendChild(btn);
				})(matched[i], i);
			}
			refs.hits.scrollTop = 0;
		}

		function openFinder() {
			setMobileMenu(false);
			closeDialog(refs.detailDialog);
			closeDialog(refs.otaDialog);
			refs.queryInput.value = '';
			renderFinderHits();
			openDialog(refs.finderDialog);
			refs.queryInput.focus();
		}

		/* ── Mobile Drawer, Range Menu, Theme & Fullscreen ──────────── */

		function setMobileMenu(on) {
			if (embeddedShell)
				return;
			if (typeof document !== 'undefined' && document.body)
				document.body.classList.toggle('menu-open', !!on);
			refs.menuBtn.setAttribute('aria-expanded', String(!!on));
			if ('inert' in refs.mainEl)
				refs.mainEl.inert = !!on;
			if (on)
				refs.navClose.focus();
			else if (refs.sidebar && refs.sidebar.contains(document.activeElement) && window.innerWidth <= 1160)
				refs.menuBtn.focus();
		}

		function setPeriodMenu(open) {
			refs.optionsMenu.hidden = !open;
			refs.periodBtn.setAttribute('aria-expanded', String(!!open));
		}

		function setBtnIcon(btn, iconName, label) {
			btn.title = label;
			btn.setAttribute('aria-label', label);
			clearNode(btn);
			btn.appendChild(makeIcon(iconName));
		}

		/* ── Wire Event Listeners ───────────────────────────────────── */

		refs.menuBtn.addEventListener('click', function() { setMobileMenu(true); });
		refs.veil.addEventListener('click', function() { setMobileMenu(false); });
		refs.navClose.addEventListener('click', function() { setMobileMenu(false); });
		refs.otaPill.addEventListener('click', openOtaDialog);
		refs.searchBtn.addEventListener('click', openFinder);
		refs.queryInput.addEventListener('input', renderFinderHits);

		refs.periodBtn.addEventListener('click', function() {
			setPeriodMenu(refs.optionsMenu.hidden);
		});
		refs.rangeOptionBtns.forEach(function(optBtn) {
			optBtn.addEventListener('click', function() {
				var sec = Number(optBtn.getAttribute('data-count')) || 60;
				state.rangeSec = sec;
				refs.rangeOptionBtns.forEach(function(b) {
					b.setAttribute('aria-pressed', String(b === optBtn));
				});
				refs.periodLabel.textContent = optBtn.textContent;
				refs.probe.hidden = true;
				renderTrafficChart();
				setPeriodMenu(false);
				refs.periodBtn.focus();
			});
		});

		function inspectPointer(ev) {
			var r = refs.fig.getBoundingClientRect();
			if (!r.width)
				return;
			var slots = getRangeSlots(state.rangeSec);
			var frac = Math.max(0, Math.min(1, (ev.clientX - r.left) / r.width));
			showProbeAtSlot(Math.round(frac * (slots - 1)));
		}
		refs.fig.addEventListener('pointermove', inspectPointer);
		refs.fig.addEventListener('pointerdown', inspectPointer);
		refs.fig.addEventListener('pointerleave', function() { refs.probe.hidden = true; });
		refs.fig.addEventListener('blur', function() { refs.probe.hidden = true; });
		refs.fig.addEventListener('keydown', function(ev) {
			if (ev.key === 'ArrowLeft' || ev.key === 'ArrowRight') {
				ev.preventDefault();
				var slots = getRangeSlots(state.rangeSec);
				var cur = refs.probe.hidden ? (slots - 1) : state.probeIdx;
				showProbeAtSlot(cur + (ev.key === 'ArrowLeft' ? -1 : 1));
			}
		});

		refs.fullBtn.addEventListener('click', function() {
			if (document.fullscreenElement) {
				if (document.exitFullscreen)
					document.exitFullscreen().catch(function() {});
			} else if (document.documentElement && document.documentElement.requestFullscreen) {
				document.documentElement.requestFullscreen().catch(function() {
					refs.fullBtn.classList.add('hide');
				});
			}
		});

		/* Delegated Click Handler on Root */
		root.addEventListener('click', function(ev) {
			var navTarget = ev.target.closest('[data-nav]');
			if (navTarget) {
				navigateToKey(navTarget.getAttribute('data-nav'));
				return;
			}
			var detailTarget = ev.target.closest('[data-detail]');
			if (detailTarget) {
				openDetailModal(detailTarget.getAttribute('data-detail'));
				return;
			}
			var dismissTarget = ev.target.closest('[data-dismiss]');
			if (dismissTarget) {
				var dlg = dismissTarget.closest('dialog');
				if (dlg && !(dlg === refs.otaDialog && state.otaFlashing))
					closeDialog(dlg);
				return;
			}
			if (!ev.target.closest('.range'))
				setPeriodMenu(false);
		});

		[ refs.detailDialog, refs.finderDialog, refs.otaDialog ].forEach(function(dlg) {
			dlg.addEventListener('click', function(ev) {
				if (ev.target !== dlg)
					return;
				if (dlg === refs.otaDialog && state.otaFlashing)
					return;
				var r = dlg.getBoundingClientRect();
				if (ev.clientX < r.left || ev.clientX > r.right || ev.clientY < r.top || ev.clientY > r.bottom)
					closeDialog(dlg);
			});
		});

		/* Global Keyboard, Resize, Visibility, Fullscreen, Cleanup */
		function onResize() {
			if (window.innerWidth > 1160)
				setMobileMenu(false);
		}

		function onFullscreenChange() {
			var full = !!document.fullscreenElement;
			setBtnIcon(refs.fullBtn, full ? 'minimize' : 'maximize', full ? '退出全屏' : '全屏');
		}

		function onKeyDown(ev) {
			if ((ev.metaKey || ev.ctrlKey) && String(ev.key || '').toLowerCase() === 'k') {
				ev.preventDefault();
				if (refs.finderDialog.open)
					closeDialog(refs.finderDialog);
				else
					openFinder();
				return;
			}
			if (ev.key === 'Escape') {
				if (refs.finderDialog.open) {
					ev.preventDefault();
					closeDialog(refs.finderDialog);
					return;
				}
				if (refs.detailDialog.open) {
					ev.preventDefault();
					closeDialog(refs.detailDialog);
					return;
				}
				if (refs.otaDialog.open && !state.otaFlashing) {
					ev.preventDefault();
					closeDialog(refs.otaDialog);
					return;
				}
				setMobileMenu(false);
				setPeriodMenu(false);
				refs.probe.hidden = true;
			}
			if (!refs.finderDialog.open || ev.isComposing)
				return;
			var hitBtns = refs.hits.querySelectorAll('button');
			if (!hitBtns.length)
				return;
			if (ev.key === 'Enter' && ev.target === refs.queryInput) {
				ev.preventDefault();
				hitBtns[state.finderSelected].click();
			} else if (ev.key === 'ArrowUp' || ev.key === 'ArrowDown') {
				ev.preventDefault();
				state.finderSelected = (state.finderSelected + (ev.key === 'ArrowUp' ? -1 : 1) + hitBtns.length) % hitBtns.length;
				for (var i = 0; i < hitBtns.length; i++) {
					hitBtns[i].classList.toggle('selected', i === state.finderSelected);
					if (hitBtns[i].lastElementChild)
						hitBtns[i].lastElementChild.textContent = i === state.finderSelected ? '\u21b5' : '';
				}
				if (typeof hitBtns[state.finderSelected].scrollIntoView === 'function')
					hitBtns[state.finderSelected].scrollIntoView({ block: 'nearest' });
			}
		}

		function pollHomeOnce() {
			if (state.disposed || state.otaFlashing)
				return Promise.resolve();
			if (typeof document !== 'undefined' && document.hidden)
				return Promise.resolve();
			return callPonHome().then(function(res) {
				if (!state.disposed && !state.otaFlashing)
					applyHomeData(res);
			}).catch(function(err) {
				if (!state.disposed)
					applyHomeData({ ok: false, error: (err && err.message) ? String(err.message) : 'RPC 通信异常' });
			});
		}

		function onVisibilityChange() {
			if (typeof document !== 'undefined' && !document.hidden && !state.disposed && !state.otaFlashing) {
				pollHomeOnce();
			}
		}

		function cleanup() {
			state.disposed = true;

			if (state.otaFlashTimer) {
				clearTimeout(state.otaFlashTimer);
				state.otaFlashTimer = null;
			}
			if (typeof window !== 'undefined') {
				if (window.__zwrtOpenFinder === openFinder)
					delete window.__zwrtOpenFinder;
				if (window.__zwrtOpenOta === openOtaDialog)
					delete window.__zwrtOpenOta;
				window.removeEventListener('resize', onResize);
				window.removeEventListener('pagehide', cleanup);
				window.removeEventListener('beforeunload', cleanup);
			}
			if (typeof document !== 'undefined') {
				document.removeEventListener('keydown', onKeyDown);
				document.removeEventListener('visibilitychange', onVisibilityChange);
				document.removeEventListener('fullscreenchange', onFullscreenChange);
				if (document.body) {
					document.body.classList.remove('zwrt-home-active');
					document.body.classList.remove('zwrt-home-embedded');
					document.body.classList.remove('menu-open');
				}
				if (document.documentElement) {
					document.documentElement.classList.remove('zwrt-home-active');
					document.documentElement.classList.remove('zwrt-home-embedded');
				}
			}
		}

		if (typeof window !== 'undefined') {
			window.__zwrtOpenOta = openOtaDialog;
			if (embeddedShell)
				window.__zwrtOpenFinder = openFinder;
			window.addEventListener('resize', onResize);
			window.addEventListener('pagehide', cleanup);
			window.addEventListener('beforeunload', cleanup);
		}
		if (typeof document !== 'undefined') {
			document.addEventListener('keydown', onKeyDown);
			document.addEventListener('visibilitychange', onVisibilityChange);
			document.addEventListener('fullscreenchange', onFullscreenChange);
		}

		/* ── Hydrate Initial Data & Start Live Pollers ──────────────── */

		renderTrafficChart();
		renderPorts({});

		if (initHome)
			applyHomeData(initHome);
		else
			pollHomeOnce();

		if (typeof window !== 'undefined' && window.location && window.location.hash === '#ota') {
			try {
				if (window.history && typeof window.history.replaceState === 'function')
					window.history.replaceState(null, '', (window.location.pathname || '') + (window.location.search || ''));
			} catch (e) {}
			setTimeout(function() {
				if (!state.disposed)
					openOtaDialog();
			}, 0);
		}

		if (typeof poll !== 'undefined' && typeof poll.add === 'function')
			poll.add(pollHomeOnce, 2);

		self._zwrtCleanup = cleanup;
		return root;
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
