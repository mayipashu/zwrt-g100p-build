'use strict';
'require view';
'require form';
'require rpc';
'require ui';
'require tools.widgets as widgets';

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
				sameOrigin: true
			};
		}
		if (/^https?:\/\/[^\s]+$/i.test(override)) {
			return {
				ok: true,
				url: override,
				scheme: override.slice(0, 6).toLowerCase() === 'https:' ? 'https:' : 'http:',
				sameOrigin: false
			};
		}
		return { ok: false, reason: 'invalid_override', url: override };
	}
	if (st.unix_sock)
		return { ok: false, reason: 'unix_sock_no_proxy', url: '' };
	if (port === '0')
		return { ok: false, reason: 'random_port', url: '' };

	var scheme = st.ssl ? 'https:' : 'http:';
	return {
		ok: true,
		url: scheme + '//' + host + ':' + port + '/',
		scheme: scheme,
		sameOrigin: false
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
		}, timeoutMs || 4000);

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

function makeStagePill(label, value, tone) {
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
		E('strong', { 'style': 'font-weight:600;' }, value)
	]);
}

function diagnoseRuntime(st, target, probeResult, loc) {
	var pageProto = (loc && loc.protocol) ? loc.protocol : 'http:';

	if (!st || typeof st.config_present !== 'boolean')
		return { tone: 'warn', text: '暂无法读取运行状态，请点击刷新重试。', connTone: 'neutral', connText: '未检测' };

	if (!st.config_enabled)
		return { tone: 'neutral', text: '终端配置当前处于关闭状态。勾选下方「启用」并点击「保存并应用」即可立即启动。', connTone: 'neutral', connText: '未启用' };

	if (st.port_conflict)
		return { tone: 'err', text: '端口 ' + st.port + ' 已被其他程序占用，请更换空闲端口后保存并应用。', connTone: 'err', connText: '端口冲突' };

	if (st.lan_device_missing || st.interface_missing)
		return { tone: 'err', text: '绑定的接口（' + (st.interface || '@lan') + '）不存在或尚未就绪，终端无法监听。', connTone: 'err', connText: '接口未就绪' };

	if (st.ssl && st.ssl_cert_missing)
		return { tone: 'err', text: '已开启 SSL，但证书或私钥缺失，终端未能启动。', connTone: 'err', connText: '证书缺失' };

	if (!st.service_enabled && !st.process_running)
		return { tone: 'err', text: '配置已启用，但开机自启服务（/etc/init.d/ttyd）处于禁用状态，进程未启动。', connTone: 'err', connText: '服务未启用' };

	if (!st.process_running)
		return { tone: 'err', text: '配置已启用，但 ttyd 进程当前未运行，请点击「立即启动」或重新「保存并应用」。', connTone: 'err', connText: '进程未运行' };

	if (!st.listener_available)
		return { tone: 'err', text: '进程已运行，但尚未检测到监听端口 ' + st.port + '，请检查接口绑定与日志。', connTone: 'err', connText: '端口未监听' };

	if (st.runtime_matches === false)
		return { tone: 'warn', text: '终端监听的接口或加密设置与保存的配置不一致，请重新启动终端。', connTone: 'warn', connText: '配置未生效' };

	if (!target.ok) {
		if (target.reason === 'unix_sock_no_proxy')
			return { tone: 'warn', text: 'UNIX 套接字已就绪，但未填写「URL 覆盖」，浏览器无法直接打开。', connTone: 'warn', connText: '缺少代理地址' };
		if (target.reason === 'random_port')
			return { tone: 'warn', text: '随机端口（0）无法嵌入浏览器页面，请改为固定端口。', connTone: 'warn', connText: '随机端口不支持' };
		return { tone: 'err', text: '「URL 覆盖」格式无效，仅支持 http://、https:// 或 / 开头。', connTone: 'err', connText: '地址格式错误' };
	}

	if (pageProto === 'https:' && target.scheme === 'http:')
		return { tone: 'warn', text: '当前管理页为 HTTPS，而终端使用 HTTP（' + target.url + '），浏览器会拦截内嵌显示。可开启终端 SSL 或切换 HTTP 管理页。', connTone: 'err', connText: 'HTTPS 混传拦截' };

	if (!probeResult)
		return { tone: 'neutral', text: '正在检测浏览器到终端地址的连通性…', connTone: 'warn', connText: '检测中…' };

	if (!probeResult.ok) {
		if (probeResult.reason === 'http')
			return { tone: 'err', text: '终端地址返回 HTTP ' + probeResult.status + '，请检查终端服务或代理设置。', connTone: 'err', connText: 'HTTP ' + probeResult.status };
		if (probeResult.reason === 'timeout')
			return { tone: 'warn', text: '终端地址未在规定时间内响应，请稍后重新检测。', connTone: 'warn', connText: '检测超时' };
		return { tone: 'warn', text: '浏览器无法核实终端响应，可能是跨域限制或网络问题。', connTone: 'warn', connText: '无法确认' };
	}

	return { tone: 'ok', text: '终端运行与浏览器连通全部正常，可直接切换到「终端」标签页使用。', connTone: 'ok', connText: '连通正常' };
}

return view.extend({
	load: function() {
		return callTtydStatus().catch(function() {
			return null;
		});
	},

	runQuickAction: function(actionName, btn) {
		var self = this;
		if (btn)
			btn.disabled = true;
		return callTtydAction(actionName).then(function(res) {
			if (btn)
				btn.disabled = false;
			if (!res || !res.ok) {
				ui.addNotification(null, E('p', '操作未能让终端成功就绪，请根据下方五项运行状态排查原因。'), 'warning');
			}
			self.renderStatusCard((res && res.status) ? res.status : null);
		}, function(err) {
			if (btn)
				btn.disabled = false;
			ui.addNotification(null, E('p', '执行终端操作失败：' + (err && err.message ? err.message : String(err))), 'danger');
		});
	},

	refreshStatus: function() {
		var self = this;
		return callTtydStatus().then(function(st) {
			return self.renderStatusCard(st);
		}, function() {
			return self.renderStatusCard(null);
		});
	},

	renderStatusCard: function(st) {
		var self = this;
		var slot = this._statusSlot;
		if (!slot)
			return Promise.resolve(st);

		if (st && (typeof st.config_present !== 'boolean' || typeof st.service_enabled !== 'boolean' ||
		    typeof st.process_running !== 'boolean' || typeof st.listener_available !== 'boolean'))
			st = null;
		var request = this._statusRequest = {};
		var loc = window.location;
		var target = st ? resolveTargetUrl(st, loc) : { ok: false };
		var canProbe = !!(st && st.config_enabled && st.process_running && st.listener_available && st.runtime_matches !== false &&
			target.ok && !(loc.protocol === 'https:' && target.scheme === 'http:'));

		var draw = function(probeRes) {
			if (self._statusRequest !== request)
				return;
			var diag = diagnoseRuntime(st, target, probeRes, loc);
			var pills = [];
			if (st && typeof st.config_present === 'boolean') {
				var cfgText = st.config_enabled ? '已启用' : '已停用';
				if (st.has_pending_changes)
					cfgText = cfgText + '（未应用）';
				var listenText = '未监听';
				var listenTone = st.config_enabled ? 'err' : 'neutral';
				if (st.port_conflict) {
					listenText = '端口冲突';
					listenTone = 'err';
				} else if (st.lan_device_missing || st.interface_missing) {
					listenText = '接口未就绪';
					listenTone = 'err';
				} else if (st.listener_available) {
					listenTone = 'ok';
					listenText = st.unix_sock ? 'UNIX 套接字' :
						((st.listen_ipv4 && st.listen_ipv6) ? ('IPv4/IPv6 :' + st.port) :
							(st.listen_ipv6 ? ('IPv6 :' + st.port) : ('IPv4 :' + st.port)));
				}

				pills = [
					makeStagePill('1. 配置', cfgText, st.config_enabled ? (st.has_pending_changes ? 'warn' : 'ok') : 'warn'),
					makeStagePill('2. 开机自启', st.service_enabled ? '已启用' : '已禁用', st.service_enabled ? 'ok' : 'err'),
					makeStagePill('3. 进程', st.process_running ? ('运行中' + (st.pid ? ' PID ' + st.pid : '')) : '未运行',
						st.process_running ? 'ok' : (st.config_enabled ? 'err' : 'neutral')),
					makeStagePill('4. 监听', listenText, listenTone),
					makeStagePill('5. 浏览器', diag.connText, diag.connTone)
				];
			}

			var actions = [];
			if (st && st.config_enabled && (!st.service_enabled || !st.process_running || st.runtime_matches === false)) {
				actions.push(E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-apply',
					'click': function(ev) {
						self.runQuickAction(!st.service_enabled ? 'enable_and_start' : (st.process_running ? 'restart' : 'start'), ev.currentTarget);
					}
				}, !st.service_enabled ? '启用并启动终端' : (st.process_running ? '重新启动终端' : '立即启动进程')));
			} else if (st && st.config_enabled && st.process_running && st.listener_available) {
				actions.push(E('a', {
					'class': 'btn cbi-button cbi-button-action',
					'href': L.url('admin/services/ttyd/ttyd')
				}, '打开终端'));
			}
			actions.push(E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-neutral',
				'click': function() { self.refreshStatus(); }
			}, '刷新状态'));

			var msgColor = '#334155';
			if (diag.tone === 'ok')
				msgColor = '#067647';
			else if (diag.tone === 'warn')
				msgColor = '#b54708';
			else if (diag.tone === 'err')
				msgColor = '#b42318';

			L.dom.content(slot, E('div', {
				'class': 'cbi-section',
				'style': 'padding:14px 16px;margin-bottom:14px;border-radius:10px;border:1px solid #dbe4ee;background:#ffffff;max-width:100%;box-sizing:border-box;'
			}, [
				E('div', { 'style': 'font-size:14px;font-weight:600;color:#0f172a;margin-bottom:10px;' }, '终端运行状态检查'),
				E('div', { 'style': 'display:flex;flex-wrap:wrap;gap:8px;margin-bottom:10px;min-width:0;' }, pills),
				E('div', { 'style': 'font-size:13px;line-height:1.5;color:' + msgColor + ';margin-bottom:10px;word-break:break-word;' }, diag.text),
				E('div', { 'style': 'display:flex;flex-wrap:wrap;gap:8px;align-items:center;' }, actions)
			]));
		};

		draw(canProbe ? null : { ok: false, skipped: true });
		if (!canProbe)
			return Promise.resolve(st);

		return probeBrowserUrl(target.url, 4000).then(function(probeRes) {
			draw(probeRes);
			return st;
		});
	},

	handleSaveApply: function(ev, mode) {
		var self = this;
		return this.super('handleSaveApply', [ev, mode]).then(function(res) {
			return new Promise(function(resolve) {
				setTimeout(function() {
					self.refreshStatus().then(function(st) {
						if (st && st.config_enabled && (!st.process_running || !st.listener_available)) {
							ui.addNotification(null, E('p',
								'配置已保存，但终端尚未就绪（进程未运行或端口未监听）。请查看上方「终端运行状态检查」定位具体原因。'),
								'warning');
						}
						resolve(res);
					}, function() {
						resolve(res);
					});
				}, 1500);
			});
		});
	},

	render: function(initialStatus) {
		var m, s, o;

		this._statusSlot = E('div', { 'style': 'width:100%;min-width:0;max-width:100%;' });
		this.renderStatusCard(initialStatus);

		m = new form.Map('ttyd');

		s = m.section(form.TypedSection, 'ttyd', _('ttyd Instance'));
		s.anonymous = true;
		s.addremove = true;
		s.addbtntitle = _('Add instance');

		o = s.option(form.Flag, 'enable', _('Enable'));
		o.default = true;

		s.option(form.Flag, 'unix_sock', _('UNIX socket'), _('Bind to UNIX domain socket instead of IP port'));

		o = s.option(form.Value, 'port', _('Port'), _('Port to listen (default: 7681, use `0` for random port)'));
		o.depends('unix_sock', '0');
		o.datatype = 'port';
		o.placeholder = 7681;

		o = s.option(widgets.DeviceSelect, 'interface', _('Interface'), _('Network interface to bind (eg: eth0)'));
		o.depends('unix_sock', '0');
		o.nocreate = true;
		o.includeips = true;

		o = s.option(form.Value, '_unix_sock_path', _('UNIX socket path'), _('UNIX domain socket path (eg: /var/run/ttyd.sock)'));
		o.depends('unix_sock', '1');
		o.ucioption = 'interface';
		o.retain = true;

		o = s.option(form.Value, 'credential', _('Credential'), _('Credential for Basic Authentication'));
		o.placeholder = 'username:password';

		o = s.option(form.Value, 'uid', _('User ID'), _('User id to run with'));
		o.datatype = 'uinteger';

		o = s.option(form.Value, 'gid', _('Group ID'), _('Group id to run with'));
		o.datatype = 'uinteger';

		o = s.option(form.Value, 'signal', _('Signal'), _('Signal to send to the command when exit it (default: 1, SIGHUP)'));
		o.datatype = 'uinteger';

		s.option(form.Flag, 'url_arg', _('Allow URL args'), _('Allow client to send command line arguments in URL (eg: %s)').format('http://localhost:7681?arg=foo&arg=bar'));

		s.option(form.Flag, 'readonly', _('Read-only'), _('Do not allow clients to write to the TTY'));

		o = s.option(form.DynamicList, 'client_option', _('Client option'), _('Send option to client'));
		o.placeholder = 'key=value';

		o = s.option(form.Value, 'terminal_type', _('Terminal type'), _('Terminal type to report (default: xterm-256color)'));
		o.placeholder = 'xterm-256color';

		s.option(form.Flag, 'check_origin', _('Check origin'), _('Do not allow websocket connection from different origin'));

		o = s.option(form.Value, 'max_clients', _('Max clients'), _('Maximum clients to support (default: 0, no limit)'));
		o.datatype = 'uinteger';
		o.placeholder = '0';

		s.option(form.Flag, 'once', _('Once'), _('Accept only one client and exit on disconnection'));

		s.option(form.Value, 'index', _('Index'), _('Custom index.html path'));

		s.option(form.Flag, 'ipv6', _('IPv6'), _('Enable IPv6 support'));

		s.option(form.Flag, 'ssl', _('SSL'), _('Enable SSL'));

		o = s.option(form.Value, 'ssl_cert', _('SSL cert'), _('SSL certificate file path'));
		o.depends('ssl', '1');

		o = s.option(form.Value, 'ssl_key', _('SSL key'), _('SSL key file path'));
		o.depends('ssl', '1');

		o = s.option(form.Value, 'ssl_ca', _('SSL ca'), _('SSL CA file path for client certificate verification'));
		o.depends('ssl', '1');

		o = s.option(form.ListValue, 'debug', _('Debug'), _('Set log level (default: 7)'));
		o.value('1', _('Error'));
		o.value('3', _('Warning'));
		o.value('7', _('Notice'));
		o.value('15', _('Info'));
		o.default = '7';

		s.option(form.Value, 'command', _('Command'));

		s.option(form.Value, 'url_override', _('URL override'),
			_('Override URL in Terminal tab. For use with reverse proxy.') + '<br />' +
			_('Note that reverse proxied pages is NOT protected by password like LuCI.') + '<br />' +
			_('Make sure to set up another authorization method.'));

		var self = this;
		return m.render().then(function(mapEl) {
			return E('div', { 'class': 'zwrt-ttyd-config-wrap', 'style': 'width:100%;min-width:0;max-width:100%;' }, [
				self._statusSlot,
				mapEl
			]);
		});
	}
});
