'use strict';
'require view';
'require rpc';
'require uci';
'require ui';

var callTtydStatus = rpc.declare({
	object: 'luci.zwrt-ttyd',
	method: 'status',
	expect: {}
});

var callTtydAction = rpc.declare({
	object: 'luci.zwrt-ttyd',
	method: 'apply_action',
	params: ['action'],
	expect: {}
});

function formatHost(hostname) {
	if (!hostname)
		return '';
	if (hostname.indexOf(':') !== -1 && hostname.charAt(0) !== '[')
		return '[' + hostname + ']';
	return hostname;
}

function resolveTargetUrl(st, loc) {
	var override = (st.url_override || '').trim();
	var proto = (loc && loc.protocol) ? loc.protocol : 'http:';
	var host = formatHost((loc && loc.hostname) ? loc.hostname : '127.0.0.1');
	var hostPort = (loc && loc.host) ? loc.host : host;
	var port = String(st.port || '7681');

	if (override) {
		if (override.charAt(0) === '/') {
			return {
				ok: true,
				url: proto + '//' + hostPort + override,
				scheme: proto,
				sameOrigin: true,
				isOverride: true
			};
		}
		if (/^https?:\/\/[^\s]+$/i.test(override)) {
			var scheme = override.slice(0, 6).toLowerCase() === 'https:' ? 'https:' : 'http:';
			return {
				ok: true,
				url: override,
				scheme: scheme,
				sameOrigin: false,
				isOverride: true
			};
		}
		return { ok: false, reason: 'invalid_override', url: override };
	}

	if (st.unix_sock)
		return { ok: false, reason: 'unix_sock_no_proxy', url: '' };

	if (port === '0')
		return { ok: false, reason: 'random_port', url: '' };

	var targetScheme = st.ssl ? 'https:' : 'http:';
	return {
		ok: true,
		url: targetScheme + '//' + host + ':' + port + '/',
		scheme: targetScheme,
		sameOrigin: false,
		isOverride: false
	};
}

function hasRuntimeStatus(st) {
	return st && typeof st.config_present === 'boolean' && typeof st.service_enabled === 'boolean' &&
		typeof st.process_running === 'boolean' && typeof st.listener_available === 'boolean';
}

function fallbackStatusFromUci() {
	var sections = uci.sections('ttyd', 'ttyd') || [];
	var enabled = sections.some(function(sec) {
		return !/^(0|false|no|off)$/.test(sec.enable);
	});

	return {
		degraded: true,
		config_present: sections.length > 0,
		config_enabled: enabled,
		service_enabled: null,
		process_running: null,
		listen_ipv4: null,
		listen_ipv6: null,
		listener_available: null
	};
}

function probeBrowserUrl(url, timeoutMs) {
	if (typeof fetch !== 'function')
		return Promise.resolve({ ok: false, reason: 'unknown' });

	return new Promise(function(resolve) {
		var settled = false;
		var ctrl = (typeof AbortController === 'function') ? new AbortController() : null;
		var timer = setTimeout(function() {
			if (settled)
				return;
			settled = true;
			if (ctrl) {
				try { ctrl.abort(); } catch (e) {}
			}
			resolve({ ok: false, reason: 'timeout' });
		}, timeoutMs || 4500);

		var opts = { mode: 'cors', cache: 'no-store' };
		if (ctrl)
			opts.signal = ctrl.signal;

		fetch(url, opts).then(function(response) {
			if (settled)
				return;
			settled = true;
			clearTimeout(timer);
			// Only a readable HTTP success verifies reachability. A cross-origin
			// iframe may still work when the browser denies access to the response.
			if (!response || /^(opaque|opaqueredirect|error)$/.test(response.type) || !response.status)
				resolve({ ok: false, reason: 'unknown' });
			else if (response.ok === true && response.status >= 200 && response.status < 300)
				resolve({ ok: true });
			else
				resolve({ ok: false, reason: 'http', status: response.status });
		}, function() {
			if (settled)
				return;
			settled = true;
			clearTimeout(timer);
			resolve({ ok: false, reason: 'unknown' });
		});
	});
}

function makeBadge(label, text, tone) {
	var bg = '#eef2f7';
	var fg = '#334155';
	var bd = '#cbd5e1';

	if (tone === 'ok') {
		bg = '#ecfdf3';
		fg = '#067647';
		bd = '#abefc6';
	} else if (tone === 'warn') {
		bg = '#fffaeb';
		fg = '#b54708';
		bd = '#fedf89';
	} else if (tone === 'err') {
		bg = '#fef3f2';
		fg = '#b42318';
		bd = '#fecdca';
	}

	return E('div', {
		'style': 'display:inline-flex;align-items:center;gap:6px;padding:4px 10px;' +
			'border-radius:999px;font-size:12px;line-height:1.4;max-width:100%;' +
			'border:1px solid ' + bd + ';background:' + bg + ';color:' + fg + ';'
	}, [
		E('span', { 'style': 'opacity:0.8;' }, label + '：'),
		E('strong', { 'style': 'font-weight:600;' }, text)
	]);
}

function buildStageStrip(st, browserState) {
	var cfgTone = st.config_enabled ? 'ok' : 'warn';
	var cfgText = st.config_enabled ? '已启用' : '未启用';
	if (st.has_pending_changes) {
		cfgTone = 'warn';
		cfgText = cfgText + '（有未应用修改）';
	}

	var svcTone = st.service_enabled ? 'ok' : 'err';
	var svcText = st.service_enabled ? '已启用' : '已禁用';

	var procTone = st.process_running ? 'ok' : (st.config_enabled ? 'err' : 'neutral');
	var procText = st.process_running ? ('运行中' + (st.pid ? ' (PID ' + st.pid + ')' : '')) : '未运行';

	var listenTone = 'neutral';
	var listenText = '未监听';
	if (st.port_conflict) {
		listenTone = 'err';
		listenText = '端口冲突 (' + st.port + ')';
	} else if (st.lan_device_missing || st.interface_missing) {
		listenTone = 'err';
		listenText = '接口未就绪';
	} else if (st.listener_available) {
		listenTone = 'ok';
		if (st.unix_sock) {
			listenText = 'UNIX 套接字就绪';
		} else if (st.listen_ipv4 && st.listen_ipv6) {
			listenText = 'IPv4 / IPv6 (' + st.port + ')';
		} else if (st.listen_ipv6) {
			listenText = 'IPv6 (' + st.port + ')';
		} else {
			listenText = 'IPv4 (' + st.port + ')';
		}
	} else if (st.config_enabled) {
		listenTone = 'err';
	}

	if (st.degraded) {
		if (st.config_enabled == null) {
			cfgText = '未知';
			cfgTone = 'neutral';
		}
		svcTone = procTone = listenTone = 'neutral';
		svcText = procText = listenText = '未知';
	}

	var connTone = 'neutral';
	var connText = '未检测';
	if (browserState) {
		connTone = browserState.tone || 'neutral';
		connText = browserState.text || '未检测';
	}

	return E('div', {
		'class': 'zwrt-ttyd-stages',
		'style': 'display:flex;flex-wrap:wrap;gap:8px;margin-bottom:12px;min-width:0;max-width:100%;'
	}, [
		makeBadge('1. 配置', cfgText, cfgTone),
		makeBadge('2. 自启', svcText, svcTone),
		makeBadge('3. 进程', procText, procTone),
		makeBadge('4. 监听', listenText, listenTone),
		makeBadge('5. 浏览器', connText, connTone)
	]);
}

function classifyFailure(st, target, loc) {
	var pageProto = (loc && loc.protocol) ? loc.protocol : 'http:';

	if (st.degraded) {
		return {
			kind: 'runtime_unknown',
			title: '终端运行状态未知',
			detail: '无法确认终端是否正在运行或监听端口，请稍后重新检测。'
		};
	}

	if (!st.binary_present) {
		return {
			kind: 'missing_binary',
			title: '终端组件未安装',
			detail: '当前系统缺少 ttyd 主程序，无法启动网页终端。'
		};
	}

	if (!st.config_enabled) {
		return {
			kind: 'disabled',
			title: '网页终端尚未启用',
			detail: '网页终端默认处于关闭状态。点击下方按钮即可立即启用并启动终端，或在配置页自定义端口、接口与登录方式。'
		};
	}

	if (st.command_missing) {
		return {
			kind: 'missing_command',
			title: '终端启动命令为空',
			detail: '当前实例的「命令」字段为空（通常应为 /bin/login），请前往终端配置补全后保存并应用。'
		};
	}

	if (st.ssl && st.ssl_cert_missing) {
		return {
			kind: 'ssl_cert_missing',
			title: '终端 HTTPS 证书文件缺失',
			detail: '已勾选终端 SSL，但指定的证书或私钥不存在或无法读取，导致终端进程无法启动。请前往配置页检查证书路径或关闭 SSL。'
		};
	}

	if (st.lan_device_missing || st.interface_missing) {
		return {
			kind: 'interface_missing',
			title: '终端绑定的网络接口不可用',
			detail: '当前绑定接口「' + (st.interface || '@lan') + '」不存在或尚未就绪，请检查 LAN 网络状态或前往终端配置调整接口绑定。'
		};
	}

	if (st.port_conflict) {
		return {
			kind: 'port_conflict',
			title: '终端端口 ' + st.port + ' 已被占用',
			detail: '端口 ' + st.port + ' 当前被其他服务监听，导致终端无法绑定。请前往终端配置更换一个空闲端口并点击「保存并应用」。'
		};
	}

	if (!st.service_enabled && (!st.process_running || st.runtime_matches === false)) {
		return {
			kind: 'service_disabled',
			title: '系统启动项中的终端服务已禁用',
			detail: '虽然终端配置已勾选启用，但系统启动项（/etc/init.d/ttyd）处于禁用状态，系统未自动拉起进程。点击下方按钮即可恢复自启并立即启动。'
		};
	}

	if (!st.process_running) {
		return {
			kind: 'process_stopped',
			title: '终端后台进程未运行',
			detail: '终端配置已启用，但后台进程当前未运行。点击下方按钮重新启动，或前往配置页确认参数后点击「保存并应用」。'
		};
	}

	if (!target.ok) {
		if (target.reason === 'random_port') {
			return {
				kind: 'random_port',
				title: '随机端口无法嵌入终端页面',
				detail: '当前终端端口为 0（随机端口），浏览器无法确定连接地址。请前往终端配置改为固定端口（例如 7681）。'
			};
		}
		if (target.reason === 'unix_sock_no_proxy') {
			return {
				kind: 'unix_sock_no_proxy',
				title: 'UNIX 套接字模式缺少访问地址',
				detail: '当前终端绑定在本地 UNIX 套接字，浏览器无法直连。请在终端配置填写反向代理对应的「URL 覆盖」，或取消勾选 UNIX 套接字改用网络端口。'
			};
		}
		return {
			kind: 'invalid_override',
			title: '自定义终端地址（URL 覆盖）格式无效',
			detail: '「URL 覆盖」仅支持以 http://、https:// 或 / 开头的地址，请前往终端配置修正。'
		};
	}

	if (st.listener_available && st.runtime_matches === false) {
		return { kind: 'listener_unavailable', title: '终端配置尚未生效', detail: '当前监听的接口或加密设置与保存的配置不一致，请重新启动终端。' };
	}

	if (!st.listener_available) {
		return {
			kind: 'listener_unavailable',
			title: '终端进程正在启动或尚未开始监听',
			detail: '后台进程已存在，但尚未检测到端口 ' + st.port + ' 处于监听状态。请稍候片刻后点击「重新检测」或重启终端。'
		};
	}

	if (pageProto === 'https:' && target.scheme === 'http:') {
		return {
			kind: 'mixed_content',
			title: '当前管理页为 HTTPS，浏览器已拦截 HTTP 终端页面',
			detail: '您正在通过 HTTPS 访问路由器管理页，而终端服务运行在 HTTP（' + target.url + '）。浏览器安全策略会直接拦截混合内容，导致内嵌终端显示空白。'
		};
	}

	return null;
}

function actionErrorText(err) {
	switch (err) {
		case 'uhttpd_cert_missing':
			return '未找到路由器 HTTPS 证书（/etc/uhttpd.crt 或 /etc/uhttpd.key），请在终端配置手动指定证书或使用 HTTP 打开。';
		case 'non_root_uid_tls':
			return '当前终端配置了非 root 用户 ID，无法直接读取路由器私钥。请清空「用户 ID」或手动配置可读证书。';
		case 'daemon_not_listening':
			return '已提交启动请求，但终端进程仍未成功监听端口。请检查下方状态栏排查端口冲突、接口绑定或证书问题。';
		case 'pending_changes':
			return '请先保存并应用或撤销待处理的终端配置。';
		case 'config_write_failed':
		case 'config_mismatch':
		case 'config_unreadable':
			return '无法保存或核实终端配置，请检查设置后重试。';
		case 'interface_unavailable':
		case 'reload_failed':
			return '重载终端服务失败，请检查所绑定接口是否在线以及配置参数是否有效。';
		case 'config_disabled':
			return '终端配置当前处于关闭状态，请先启用终端。';
		case 'ttyd_not_installed':
			return '系统中缺少 ttyd 服务文件，无法启动。';
		default:
			return '操作未能完成，请刷新状态后重试。';
	}
}

return view.extend({
	load: function() {
		function fallback() {
			return uci.load('ttyd').then(fallbackStatusFromUci, function() {
				return { degraded: true, config_enabled: null };
			});
		}
		return callTtydStatus().then(function(res) {
			return hasRuntimeStatus(res) ? res : fallback();
		}, fallback);
	},

	runAction: function(actionName, btn) {
		var self = this;
		if (btn)
			btn.disabled = true;

		return callTtydAction(actionName).then(function(res) {
			if (btn)
				btn.disabled = false;
			if (!res || !res.ok) {
				ui.addNotification(null, E('p', actionErrorText(res ? res.error : '')), 'warning');
			}
			var nextStatus = (res && hasRuntimeStatus(res.status))
				? res.status : null;
			if (nextStatus) {
				self.updateContainer(nextStatus);
				return;
			}
			return self.refreshView();
		}, function(err) {
			if (btn)
				btn.disabled = false;
			ui.addNotification(null, E('p', '执行终端操作失败：' + (err && err.message ? err.message : String(err))), 'danger');
		});
	},

	refreshView: function() {
		var self = this;
		return this.load().then(function(st) {
			self.updateContainer(st);
		});
	},

	buildCard: function(title, detail, actions, extraNode) {
		var children = [
			E('div', { 'style': 'font-size:15px;font-weight:600;margin-bottom:6px;color:#0f172a;' }, title),
			E('p', { 'style': 'margin:0 0 12px 0;color:#475569;line-height:1.6;word-break:break-word;' }, detail)
		];
		if (extraNode)
			children.push(extraNode);
		if (actions && actions.length > 0) {
			children.push(E('div', {
				'style': 'display:flex;flex-wrap:wrap;gap:8px;align-items:center;'
			}, actions));
		}
		return E('div', {
			'class': 'cbi-section',
			'style': 'padding:16px;border-radius:10px;border:1px solid #dbe4ee;background:#ffffff;max-width:100%;box-sizing:border-box;'
		}, children);
	},

	updateContainer: function(st) {
		var self = this;
		var root = this._root;
		if (!root)
			return;

		var loc = window.location;
		var target = resolveTargetUrl(st, loc);
		var failure = classifyFailure(st, target, loc);
		var configUrl = L.url('admin/services/ttyd/config');
		var nodes = [];

		if (st.has_pending_changes) {
			nodes.push(E('div', {
				'class': 'alert-message warning',
				'style': 'margin-bottom:12px;display:flex;flex-wrap:wrap;gap:8px;align-items:center;justify-content:space-between;'
			}, [
				E('span', {}, '检测到尚未应用的终端配置修改，请前往配置页点击「保存并应用」使修改生效。'),
				E('a', { 'class': 'btn cbi-button cbi-button-action', 'href': configUrl }, '前往应用配置')
			]));
		}

		if (failure) {
			var browserState = { tone: 'neutral', text: '未检测' };
			if (failure.kind === 'mixed_content')
				browserState = { tone: 'err', text: 'HTTPS 混合内容被拦截' };
			else if (failure.kind === 'invalid_override' || failure.kind === 'unix_sock_no_proxy' || failure.kind === 'random_port')
				browserState = { tone: 'err', text: '地址不可直连' };

			nodes.push(buildStageStrip(st, browserState));

			var btns = [];
			if (failure.kind === 'disabled' || failure.kind === 'service_disabled') {
				var enableLabel = (failure.kind === 'disabled') ? '立即启用并启动终端' : '启用并启动终端';
				btns.push(E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-apply',
					'click': function(ev) { self.runAction('enable_and_start', ev.currentTarget); }
				}, enableLabel));
			} else if (failure.kind === 'process_stopped' || failure.kind === 'listener_unavailable') {
				btns.push(E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-apply',
					'click': function(ev) { self.runAction(st.process_running ? 'restart' : 'start', ev.currentTarget); }
				}, '立即启动终端'));
				btns.push(E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-neutral',
					'click': function() { self.refreshView(); }
				}, '重新检测'));
			} else if (failure.kind === 'mixed_content') {
				if (st.uhttpd_tls_available && (!st.uid || st.uid === '0')) {
					btns.push(E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-apply',
						'click': function(ev) { self.runAction('enable_https_tls', ev.currentTarget); }
					}, '一键开启终端 HTTPS'));
				}
				btns.push(E('a', {
					'class': 'btn cbi-button cbi-button-action',
					'href': target.url,
					'target': '_blank',
					'rel': 'noopener noreferrer'
				}, '新窗口以 HTTP 打开终端'));
				var httpAdminUrl = 'http://' + formatHost(loc.hostname) + (loc.pathname || '/') + (loc.search || '');
				btns.push(E('a', {
					'class': 'btn cbi-button cbi-button-neutral',
					'href': httpAdminUrl
				}, '改用 HTTP 访问管理页'));
			} else {
				btns.push(E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-neutral',
					'click': function() { self.refreshView(); }
				}, '重新检测'));
			}

			btns.push(E('a', {
				'class': 'btn cbi-button cbi-button-neutral',
				'href': configUrl
			}, '前往终端配置'));

			nodes.push(this.buildCard(failure.title, failure.detail, btns));
			L.dom.content(root, nodes);
			return;
		}

		// Service is running and transport scheme is compatible: render stage strip,
		// toolbar, live Stage-5 browser reachability banner, and the terminal iframe.
		var stageSlot = E('div', {});
		var probeSlot = E('div', {});
		L.dom.content(stageSlot, buildStageStrip(st, { tone: 'warn', text: '正在检测连通性…' }));

		var toolbar = E('div', {
			'style': 'display:flex;flex-wrap:wrap;gap:8px;align-items:center;justify-content:space-between;' +
				'margin-bottom:10px;min-width:0;max-width:100%;'
		}, [
			E('div', {
				'style': 'font-size:12px;color:#475569;word-break:break-all;min-width:0;'
			}, '终端地址：' + target.url),
			E('div', { 'style': 'display:flex;flex-wrap:wrap;gap:8px;' }, [
				E('a', {
					'class': 'btn cbi-button cbi-button-action',
					'href': target.url,
					'target': '_blank',
					'rel': 'noopener noreferrer'
				}, '新窗口打开'),
				E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-neutral',
					'click': function() { self.refreshView(); }
				}, '重新检测'),
				E('a', {
					'class': 'btn cbi-button cbi-button-neutral',
					'href': configUrl
				}, '终端配置')
			])
		]);

		var iframe = E('iframe', {
			'src': target.url,
			'title': '网页终端',
			'style': 'width:100%;min-height:500px;height:68vh;border:1px solid #dbe4ee;border-radius:8px;background:#0f172a;resize:vertical;display:block;'
		});

		var finalNodes = [];
		if (st.has_pending_changes)
			finalNodes.push(nodes[0]);
		finalNodes.push(stageSlot, probeSlot, toolbar, iframe);
		L.dom.content(root, finalNodes);

		probeBrowserUrl(target.url, 4500).then(function(probe) {
			if (self._root !== root)
				return;
			if (probe.ok) {
				L.dom.content(stageSlot, buildStageStrip(st, { tone: 'ok', text: '连接正常' }));
				L.dom.content(probeSlot, []);
				return;
			}

			var msg = '浏览器无法核实终端响应，可能是跨域限制或网络问题。可在新窗口中打开确认。';
			var label = '无法确认';
			if (probe.reason === 'http') {
				label = 'HTTP ' + probe.status;
				msg = '终端地址返回 ' + label + '，请检查终端服务或代理设置。';
			} else if (probe.reason === 'timeout') {
				label = '检测超时';
				msg = '终端地址未在规定时间内响应，请稍后重新检测。';
			}

			L.dom.content(stageSlot, buildStageStrip(st, { tone: 'warn', text: label }));
			L.dom.content(probeSlot, E('div', {
				'class': 'alert-message warning',
				'style': 'margin-bottom:10px;display:flex;flex-wrap:wrap;gap:8px;align-items:center;justify-content:space-between;'
			}, [
				E('span', { 'style': 'word-break:break-word;line-height:1.5;' }, msg),
				E('div', { 'style': 'display:flex;flex-wrap:wrap;gap:8px;' }, [
					E('a', {
						'class': 'btn cbi-button cbi-button-apply',
						'href': target.url,
						'target': '_blank',
						'rel': 'noopener noreferrer'
					}, '新窗口尝试打开'),
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-neutral',
						'click': function() { self.refreshView(); }
					}, '重新检测')
				])
			]));
		});
	},

	render: function(st) {
		this._root = E('div', {
			'class': 'zwrt-ttyd-term-wrap',
			'style': 'width:100%;min-width:0;max-width:100%;box-sizing:border-box;'
		});
		this.updateContainer(st || fallbackStatusFromUci());
		return this._root;
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
