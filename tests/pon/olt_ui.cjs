// SPDX-License-Identifier: GPL-2.0-only
// Regression tests for Mini-OLT LuCI UI, rpcd/ubus backend, ACL, init script & XSS/injection safety.
'use strict';

const assert = require('node:assert/strict');
const { execFileSync, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const repoRoot = path.resolve(__dirname, '../..');
const appDir = path.join(repoRoot, 'package/zte/luci-app-zte-pon');
const oltJsPath = path.join(appDir, 'htdocs/luci-static/resources/view/zte-pon/olt.js');
const apiJsPath = path.join(appDir, 'htdocs/luci-static/resources/zte-pon/api.js');
const cssPath = path.join(appDir, 'htdocs/luci-static/resources/zte-pon/zte-pon.css');
const menuPath = path.join(appDir, 'root/usr/share/luci/menu.d/luci-app-zte-pon.json');
const aclPath = path.join(appDir, 'root/usr/share/rpcd/acl.d/luci-app-zte-pon.json');
const rpcdPath = path.join(appDir, 'root/usr/libexec/rpcd/luci.zte-pon');
const initPath = path.join(appDir, 'root/etc/init.d/zwrt-olt');
const uciCfgPath = path.join(appDir, 'root/etc/config/zwrt-olt');
const makefilePath = path.join(appDir, 'Makefile');

// ── 1. Static Hygiene, Syntax, ACL, Menu & Zero-Resident Defaults ──────────

for (const p of [oltJsPath, apiJsPath, cssPath, menuPath, aclPath, rpcdPath, initPath, uciCfgPath, makefilePath]) {
	assert.equal(fs.existsSync(p), true, 'Missing expected file: ' + p);
}

execFileSync(process.execPath, ['--check', oltJsPath], { stdio: 'pipe' });
execFileSync(process.execPath, ['--check', apiJsPath], { stdio: 'pipe' });
execFileSync('/bin/sh', ['-n', rpcdPath], { stdio: 'pipe' });
execFileSync('/bin/sh', ['-n', initPath], { stdio: 'pipe' });

assert.ok((fs.statSync(rpcdPath).mode & 0o111) !== 0, 'rpcd script must be executable');
assert.ok((fs.statSync(initPath).mode & 0o111) !== 0, 'init script must be executable');

const oltSrc = fs.readFileSync(oltJsPath, 'utf8');
const cssSrc = fs.readFileSync(cssPath, 'utf8');
const menuJson = JSON.parse(fs.readFileSync(menuPath, 'utf8'));
const aclRaw = fs.readFileSync(aclPath, 'utf8');
const aclJson = JSON.parse(aclRaw)['luci-app-zte-pon'];
const uciCfgRaw = fs.readFileSync(uciCfgPath, 'utf8');
const mkRaw = fs.readFileSync(makefilePath, 'utf8');

// jsmin & Argon & XSS & zero-polling invariants
assert.equal(oltSrc.includes('`'), false, 'olt.js must avoid ES6 template literals for jsmin');
assert.equal(/\b(?:E|el)\(\s*['"]header['"]/.test(oltSrc), false, 'olt.js must never emit <header>');
assert.equal(/\.(?:inner|outer)HTML\s*=|insertAdjacentHTML|document\.write|\beval\s*\(|new\s+Function\b/.test(oltSrc), false, 'olt.js must have no unsafe HTML/eval sinks');
assert.equal(/'require\s+poll'|poll\.add\s*\(/.test(oltSrc), false, 'olt.js must not run background polling');
assert.equal(/quickstart/i.test(oltSrc), false, 'olt.js must not reference quickstart');
assert.equal((cssSrc.match(/\{/g) || []).length, (cssSrc.match(/\}/g) || []).length, 'zte-pon.css braces must be balanced');

// Menu registration
assert.deepEqual(menuJson['admin/ont/olt'], {
	title: '下联光口（Mini-OLT）',
	order: 25,
	action: { type: 'view', path: 'zte-pon/olt' },
	depends: { acl: ['luci-app-zte-pon'] }
});

// ACL strict non-wildcard boundary
assert.equal(aclRaw.includes('*'), false, 'ACL must never contain wildcard *');
assert.deepEqual(aclJson.read.ubus['luci.zte-pon'], ['olt_overview']);
assert.deepEqual(aclJson.write.ubus['luci.zte-pon'], ['olt_apply', 'olt_set', 'olt_discover']);
assert.equal(aclJson.read.ubus['luci.zte-pon'].includes('olt_apply'), false);
assert.equal(aclJson.read.ubus['luci.zte-pon'].includes('olt_discover'), false);
assert.equal(Object.keys(aclJson.read.file || {}).some(k => /zwrt-olt/.test(k)), false, 'zwrt-olt must stay behind scoped rpcd plugin');
assert.equal(Object.keys(aclJson.write.file || {}).some(k => /zwrt-olt/.test(k)), false, 'zwrt-olt must stay behind scoped rpcd plugin');

// Default disabled UCI config & Makefile
assert.match(uciCfgRaw, /^\s*option\s+enabled\s+'0'$/m);
assert.match(uciCfgRaw, /^\s*option\s+mode\s+'gpon'$/m);
assert.match(uciCfgRaw, /^\s*option\s+policy_mode\s+'transparent'$/m);
assert.match(uciCfgRaw, /^\s*option\s+auth_mode\s+'legacy'$/m);
assert.match(uciCfgRaw, /^\s*option\s+auth_me\s+'auto'$/m);
assert.match(uciCfgRaw, /^\s*option\s+auth_profile\s+'ct_fttr'$/m);
assert.match(mkRaw, /\/etc\/config\/zwrt-olt/);
assert.doesNotMatch(mkRaw, /zwrt-olt\s+(?:enable|start)/);

// ── 2. Real Execution Tests for rpcd Plugin & Init Script ──────────────────

function makeExecutable(filePath, content) {
	fs.writeFileSync(filePath, content, { mode: 0o755 });
}

function runRpcdAndInitTests() {
	const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'zwrt-olt-rpcd-test-'));
	try {
		const binDir = path.join(tmp, 'bin');
		const sysfsDir = path.join(tmp, 'fttr0');
		const runDir = path.join(tmp, 'run');
		const uciFile = path.join(tmp, 'uci.kv');
		const logFile = path.join(tmp, 'actions.log');
		const stateFile = path.join(runDir, 'state.json');
		const faultFile = path.join(runDir, 'fault.json');
		const runningFlag = path.join(tmp, 'is_running');
		const initFailStartFlag = path.join(tmp, 'init_fail_start');
		const initFailStopFlag = path.join(tmp, 'init_fail_stop');
		const initStayRunningFlag = path.join(tmp, 'init_stay_running');
		const initWriteSnapFlag = path.join(tmp, 'init_write_snap');
		const laserOffFailFlag = path.join(tmp, 'laser_off_fail');
		const freshSnapshot = (mode) => ({
			running: true, pid: process.pid, updated_at: Math.floor(Date.now() / 1000),
			status: { '制式编码': mode, '已初始化': true, '运行状态': 'running', '故障状态': false }
		});

		fs.mkdirSync(binDir, { recursive: true });
		fs.mkdirSync(sysfsDir, { recursive: true });
		fs.mkdirSync(runDir, { recursive: true });

		fs.writeFileSync(uciFile, 'zwrt-olt.main.enabled=0\nzwrt-olt.main.mode=gpon\nzwrt-olt.main.policy_mode=transparent\n');
		fs.writeFileSync(path.join(sysfsDir, 'fttr_client_isolate'), '0\n');
		fs.writeFileSync(path.join(sysfsDir, 'fttr_isolate_stats'), 'enabled=0 tx_drops=4 rx_drops=2 total_drops=6\n');

		const mockUci = path.join(binDir, 'uci');
		makeExecutable(mockUci, [
			'#!/bin/sh',
			'DB="' + uciFile + '"',
			'[ "$1" = "-q" ] && shift',
			'case "$*" in *loid_password=*) touch "$DB.argv-leak"; exit 2 ;; esac',
			'case "$1" in',
			'get)',
			'  awk -F= -v k="$2" \'$1 == k { v = substr($0, length($1)+2) } END { if (v != "") print v }\' "$DB"',
			'  ;;',
			'set)',
			'  k="${2%%=*}"; v="${2#*=}"',
			'  grep -v "^${k}=" "$DB" > "$DB.tmp" 2>/dev/null || true',
			'  printf "%s=%s\\n" "$k" "$v" >> "$DB.tmp"',
			'  mv "$DB.tmp" "$DB"',
			'  ;;',
			'delete)',
			'  grep -v "^$2=" "$DB" > "$DB.tmp" || true',
			'  mv "$DB.tmp" "$DB"',
			'  ;;',
			'batch)',
			'  python3 -B -c \'import pathlib, shlex, sys',
			'db = pathlib.Path(sys.argv[1])',
			'cmd, assignment = shlex.split(sys.stdin.read())',
			'assert cmd == "set" and assignment.startswith("zwrt-olt.main.loid_password=")',
			'lines = [line for line in db.read_text().splitlines() if not line.startswith("zwrt-olt.main.loid_password=")]',
			'db.write_text("\\n".join(lines + [assignment, ""]))\' "$DB"',
			'  ;;',
			'commit)',
			'  printf "uci commit %s\\n" "$2" >> "' + logFile + '"',
			'  ;;',
			'esac'
		].join('\n') + '\n');

		const mockOlt = path.join(binDir, 'zwrt-olt');
		makeExecutable(mockOlt, [
			'#!/bin/sh',
			'printf "zwrt-olt %s\\n" "$*" >> "' + logFile + '"',
			'[ -f "' + tmp + '/hw_fail" ] && { echo "未检测到 /dev/peripheral 设备" >&2; exit 1; }',
			'mode="gpon"',
			'if [ "$1" = "--mode" ]; then mode="$2"; shift 2; fi',
			'case "$1" in',
			'serve)',
			'  [ "$ZWRT_OLT_SUPERVISED" = 1 ] && [ "$(head -n 1 "$ZWRT_OLT_STATE_DIR/supervisor")" = "$PPID" ] || exit 11',
			'  case "$TEST_OWNER_EXIT" in',
			'    RESTART_CHECK)',
			'      echo "{\\"running\\":true,\\"pid\\":$$,\\"updated_at\\":$(date +%s)}" > "$ZWRT_OLT_STATE_FILE"',
			'      TEST_SUPERVISOR="$PPID" /bin/sh "$TEST_INIT" start_service || exit 9',
			'      cp "$ZWRT_OLT_NET_ROOT/fttr0/fttr_gem_list" "$ZWRT_OLT_STATE_DIR/gems.live"',
			'      cp "$ZWRT_OLT_SPI_ROOT/spi0.0/fttr_ctrl" "$ZWRT_OLT_STATE_DIR/ctrl.live"',
			'      cp "$ZWRT_OLT_ISOLATE_SYSFS" "$ZWRT_OLT_STATE_DIR/isolate.live"',
			'      cp "$ZWRT_OLT_ETH_SYSFS/companion_miniolt_enable" "$ZWRT_OLT_STATE_DIR/eth.live"',
			'      cp "' + path.join(tmp, 'ip.log') + '" "$ZWRT_OLT_STATE_DIR/ip.live"',
			'      cp "$ZWRT_OLT_STATE_FILE" "$ZWRT_OLT_STATE_FILE.live" || exit 10',
			'      exit 7 ;;',
			'    KILL) kill -KILL "$$" ;;',
			'    TERM|INT) trap "exit 0" TERM; kill -"$TEST_OWNER_EXIT" "$PPID"; while :; do sleep 1; done ;;',
			'    *) exit 7 ;;',
			'  esac',
			'  ;;',
			'diag)',
			'  printf \'{"光模块型号":"UX3326S","硬件就绪":true,"gpio6已释放":false,"初始化校验通过":true,"掉电复位告警":false,"激光已开启":false,"标定已加载":true,"发射光功率dBm":null,"偏置电流mA":0.0,"供电电压V":3.31,"模块温度C":41.2,"光衰告警级别":"正常"}\\n\'',
			'  ;;',
			'status)',
			'  printf \'{"制式编码":"%s","制式名称":"GPON 2.5G/1.25G","已初始化":false,"运行状态":"stopped","故障状态":false,"下行激光已开启":false,"激光状态":"off","激光状态已知":true,"业务模式编码":"transparent","业务模式":"通用透明桥接","客户端横向隔离":false,"已拦截横向帧数":6,"已登记从光猫总数":0,"在线从光猫数":0,"当前活跃告警数":0,"光模块":{"光模块型号":"UX3326S","硬件就绪":true,"激光已开启":false}}\\n\' "$mode"',
			'  ;;',
			'discover)',
			'  printf \'{"操作":"触发光猫发现","结果":"已完成","当前制式":"%s","已处理控制报文数":2,"新发现从光猫数":1,"新完成下发数":1,"当前在线从光猫数":1}\\n\' "$mode"',
			'  ;;',
			'laser-off)',
			'  [ -f "' + laserOffFailFlag + '" ] && { echo "关光回读失败" >&2; exit 1; }',
			'  printf \'{"ok":true,"action":"laser-off"}\\n\'',
			'  ;;',
			'*) exit 2 ;;',
			'esac'
		].join('\n') + '\n');

		const mockInit = path.join(binDir, 'zwrt-olt.init');
		makeExecutable(mockInit, [
			'#!/bin/sh',
			'case "$1" in',
			'running)',
			'  [ -f "' + runningFlag + '" ] && exit 0 || exit 1',
			'  ;;',
			'start|restart)',
			'  printf "init %s\\n" "$1" >> "' + logFile + '"',
			'  if [ -f "' + initFailStartFlag + '" ]; then',
			'    printf \'{"failed":true,"error":"缺少 fttr0 伴生接口"}\\n\' > "' + faultFile + '"',
			'    rm -f "' + runningFlag + '"',
			'    exit 1',
			'  fi',
			'  : > "' + runningFlag + '"',
			'  iso=0; [ "$("$UCI_BIN" -q get zwrt-olt.main.policy_mode)" = surveillance ] && iso=1',
			'  echo "$iso" > "$ZWRT_OLT_SYSFS_DIR/fttr_client_isolate"',
			'  if [ -f "' + initWriteSnapFlag + '" ]; then',
			'    printf \'{"running":true,"pid":' + process.pid + ',"updated_at":%s,"status":{"制式编码":"gpon","已初始化":true,"运行状态":"running","故障状态":false,"激光状态":"on","激光状态已知":true}}\\n\' "$(date +%s)" > "' + stateFile + '"',
			'  fi',
			'  ;;',
			'stop)',
			'  printf "init stop\\n" >> "' + logFile + '"',
			'  [ -f "' + initFailStopFlag + '" ] && exit 1',
			'  [ -f "' + initStayRunningFlag + '" ] || rm -f "' + runningFlag + '"',
			'  ;;',
			'esac'
		].join('\n') + '\n');

		const rpcdEnv = Object.assign({}, process.env, {
			PATH: binDir + ':' + (process.env.PATH || '/usr/bin:/bin'),
			UCI_BIN: mockUci,
			ZWRT_OLT_CONFIG_FILE: uciFile,
			ZWRT_OLT_BIN: mockOlt,
			ZWRT_OLT_INIT: mockInit,
			ZWRT_OLT_STATE_FILE: stateFile,
			ZWRT_OLT_FAULT_FILE: faultFile,
			ZWRT_OLT_SYSFS_DIR: sysfsDir
		});

		const callRpcd = (method, payloadObj, envOverride) => {
			const input = payloadObj === undefined ? '' : (typeof payloadObj === 'string' ? payloadObj : JSON.stringify(payloadObj));
			const out = execFileSync('/bin/sh', [rpcdPath, 'call', method], {
				env: envOverride ? Object.assign({}, rpcdEnv, envOverride) : rpcdEnv,
				input,
				encoding: 'utf8'
			});
			return JSON.parse(out);
		};

		// 2a. list includes all OLT & legacy methods
		const listJson = JSON.parse(execFileSync('/bin/sh', [rpcdPath, 'list'], { env: rpcdEnv, encoding: 'utf8' }));
		assert.ok(listJson.olt_overview && listJson.olt_apply && listJson.olt_discover);
		assert.deepEqual(listJson.olt_apply, listJson.olt_set);
		for (const key of ['auth_mode', 'auth_me', 'auth_profile', 'loid', 'loid_password'])
			assert.equal(listJson.olt_set[key], 'string');
		assert.equal(listJson.olt_set.clear_loid_password, 0);
		assert.ok(listJson.status_json && listJson.cleanup_download);

		// 2b. olt_overview when stopped -> single lightweight passive `status` call (never spawns duplicate `diag`!)
		fs.writeFileSync(logFile, '');
		const ovStopped = callRpcd('olt_overview');
		assert.equal(ovStopped.ok, true);
		assert.equal(ovStopped.running, false);
		assert.equal(ovStopped.service_state, 'stopped');
		assert.equal(ovStopped.source, 'on-demand');
		assert.deepEqual(ovStopped.config, {
			enabled: 0, mode: 'gpon', policy_mode: 'transparent',
			auth_mode: 'legacy', auth_me: 'auto', auth_profile: 'ct_fttr', loid: '', loid_password_set: false
		});
		assert.equal(ovStopped.sysfs.present, true);
		assert.equal(ovStopped.sysfs.client_isolate, 0);
		assert.equal(ovStopped.sysfs.isolate_drops, 6);
		assert.equal(ovStopped.sysfs.tx_drops, 4);
		assert.equal(ovStopped.sysfs.rx_drops, 2);
		assert.equal(ovStopped.diag['光模块型号'], 'UX3326S');
		assert.equal(ovStopped.status['制式编码'], 'gpon');
		const passiveCalls = fs.readFileSync(logFile, 'utf8').trim().split('\n').filter(Boolean);
		assert.equal(passiveCalls.length, 1, 'Passive overview must spawn only ONE lightweight zwrt-olt status call');
		assert.match(passiveCalls[0], /^zwrt-olt --mode gpon status$/);

		// 2b-bis. Missing init script -> service_state='unknown' and olt_apply MUST NOT return ok:true!
		const ovNoInit = callRpcd('olt_overview', undefined, { ZWRT_OLT_INIT: path.join(tmp, 'missing-init') });
		assert.equal(ovNoInit.ok, true);
		assert.equal(ovNoInit.service_state, 'unknown');
		assert.equal(ovNoInit.init_available, false);
		const applyNoInit = callRpcd('olt_apply', { enabled: 1, mode: 'gpon', policy_mode: 'transparent' }, { ZWRT_OLT_INIT: path.join(tmp, 'missing-init') });
		assert.equal(applyNoInit.ok, false);
		assert.equal(applyNoInit.config_saved, true);
		assert.equal(applyNoInit.service_state, 'unknown');
		assert.equal(applyNoInit.runtime_verified, false);
		// Reset UCI enabled back to 0
		fs.writeFileSync(uciFile, 'zwrt-olt.main.enabled=0\nzwrt-olt.main.mode=gpon\nzwrt-olt.main.policy_mode=transparent\n');

		// 2c. olt_overview when running with state.json -> reads snapshot directly without spawning zwrt-olt
		fs.writeFileSync(logFile, '');
		fs.writeFileSync(runningFlag, '1');
		fs.writeFileSync(stateFile, JSON.stringify({
			...freshSnapshot('xgpon'),
			status: { ...freshSnapshot('xgpon').status, '在线从光猫数': 2, '已登记从光猫总数': 2, '已拦截横向帧数': 19, '当前活跃告警数': 1 },
			onus: { '从光猫列表': [{ '编号': 1, '序列号': 'ZTEG11223344', '厂商识别码': 'ZTEG', '状态': '业务已下发', '已桥接网口数': 4, '光链路健康': '正常', '接收光功率dBm': -17.2, '发射光功率dBm': 2.1,
				auth_state: 'authenticated', auth_status: 1, auth_me: 'ctc_65530', loid: 'subGateway' }] },
			alarms: { '告警列表': [{ '序号': 1, '时间戳秒': 120, '从光猫编号': 2, '序列号': 'HWTC55667788', '类型': '接收光衰预警', '级别': '预警', '当前活跃': true, '描述': '接收光功率偏弱' }] },
			diag: { '光模块型号': 'UX3326S', '硬件就绪': true, '激光已开启': true, '发射光功率dBm': 2.5, '模块温度C': 45.2, '偏置电流mA': 14.1, '供电电压V': 3.31, '光衰告警级别': '正常', '掉电复位告警': false },
		}));
		const ovSnap = callRpcd('olt_overview');
		assert.equal(ovSnap.ok, true);
		assert.equal(ovSnap.running, true);
		assert.equal(ovSnap.service_state, 'running');
		assert.equal(ovSnap.source, 'snapshot');
		assert.equal(ovSnap.snapshot.status['在线从光猫数'], 2);
		const authOnu = ovSnap.snapshot.onus['从光猫列表'][0];
		assert.deepEqual([authOnu.auth_state, authOnu.auth_status, authOnu.auth_me, authOnu.loid],
			['authenticated', 1, 'ctc_65530', 'subGateway']);
		authOnu.loid_password = 'not-public';
		fs.writeFileSync(stateFile, JSON.stringify(ovSnap.snapshot));
		const unexpected = callRpcd('olt_overview');
		assert.equal(unexpected.snapshot, null);
		assert.doesNotMatch(JSON.stringify(unexpected), /not-public|"loid_password":/);
		assert.equal(fs.readFileSync(logFile, 'utf8'), '', 'Snapshot mode must not spawn zwrt-olt');

		const snapshot = freshSnapshot('gpon');
		for (const bad of [
			{ pid: 9999999 }, { pid: 0 }, { pid: undefined },
			{ updated_at: snapshot.updated_at - 60 }, { updated_at: snapshot.updated_at + 60 },
			{ updated_at: undefined }, { status: undefined }, { running: false },
			{ status: { ...snapshot.status, '已初始化': false } },
			{ status: { ...snapshot.status, '运行状态': 'stopped' } },
			{ status: { ...snapshot.status, '故障状态': true } }
		]) {
			fs.writeFileSync(stateFile, JSON.stringify({ ...snapshot, ...bad }));
			const overview = callRpcd('olt_overview');
			assert.equal(overview.running, false, JSON.stringify(bad));
			assert.notEqual(overview.service_state, 'running');
			assert.equal(overview.snapshot, null);
			assert.equal(callRpcd('olt_discover', { mode: 'gpon' }).ok, false);
		}
		assert.equal(fs.readFileSync(logFile, 'utf8'), '', 'Never probe or discover through a stale owner');
		fs.writeFileSync(stateFile, JSON.stringify({ ...snapshot, pid: 9999999 }));
		const staleApply = callRpcd('olt_apply', { enabled: 1, mode: 'gpon', policy_mode: 'transparent' });
		assert.equal(staleApply.runtime_verified, false);
		assert.equal(staleApply.service_state, 'starting');
		fs.writeFileSync(logFile, '');

		// 2c-bis. Running without state.json yet -> service_state='starting' & zero zwrt-olt spawn!
		fs.unlinkSync(stateFile);
		const ovStarting = callRpcd('olt_overview');
		assert.equal(ovStarting.ok, true);
		assert.equal(ovStarting.running, false);
		assert.equal(ovStarting.service_state, 'starting');
		assert.equal(fs.readFileSync(logFile, 'utf8'), '', 'Starting state must not spawn a second zwrt-olt');

		// 2c-ter. Stopped with fault.json -> service_state='failed' + fault_error surfaced
		fs.unlinkSync(runningFlag);
		fs.writeFileSync(faultFile, JSON.stringify({ failed: true, error: 'UX3326S 掉电复位已安全关光' }));
		const ovFaulted = callRpcd('olt_overview');
		assert.equal(ovFaulted.service_state, 'failed');
		assert.match(ovFaulted.fault_error, /掉电复位/);
		fs.unlinkSync(faultFile);

		// 2c-quater. Stopped with UCI enabled=1 and no fault -> service_state='configured'
		fs.writeFileSync(uciFile, 'zwrt-olt.main.enabled=1\nzwrt-olt.main.mode=gpon\nzwrt-olt.main.policy_mode=transparent\n');
		const ovConfigured = callRpcd('olt_overview');
		assert.equal(ovConfigured.running, false);
		assert.equal(ovConfigured.service_state, 'configured');
		fs.writeFileSync(uciFile, 'zwrt-olt.main.enabled=0\nzwrt-olt.main.mode=gpon\nzwrt-olt.main.policy_mode=transparent\n');

		// 2d. olt_overview hardware-absent graceful degradation
		fs.writeFileSync(path.join(tmp, 'hw_fail'), '1');
		const ovNoHw = callRpcd('olt_overview');
		assert.equal(ovNoHw.ok, true);
		assert.equal(ovNoHw.source, 'unavailable');
		assert.equal(ovNoHw.diag, null);
		assert.equal(ovNoHw.status, null);
		assert.match(ovNoHw.error, /\/dev\/peripheral/);
		fs.unlinkSync(path.join(tmp, 'hw_fail'));

		// 2d-bis. Single-owner olt_discover MUST reject offline & starting scans with ZERO zwrt-olt spawn!
		fs.writeFileSync(logFile, '');
		const discOffline = callRpcd('olt_discover', { mode: 'gpon' });
		assert.equal(discOffline.ok, false);
		assert.match(discOffline.error, /未运行|离线/);
		assert.equal(fs.readFileSync(logFile, 'utf8'), '', 'Offline discover must NOT spawn zwrt-olt');

		fs.writeFileSync(runningFlag, '1');
		const discStarting = callRpcd('olt_discover', { mode: 'gpon' });
		assert.equal(discStarting.ok, false);
		assert.match(discStarting.error, /启动中|就绪/);
		assert.equal(fs.readFileSync(logFile, 'utf8'), '', 'Starting discover must NOT spawn zwrt-olt');

		fs.writeFileSync(stateFile, JSON.stringify({ running: true, status: { '制式编码': 'gpon', '故障状态': true, '运行状态': 'failed' } }));
		const discFaulted = callRpcd('olt_discover', { mode: 'gpon' });
		assert.equal(discFaulted.ok, false);
		assert.equal(fs.readFileSync(logFile, 'utf8'), '', 'Faulted discover must NOT spawn zwrt-olt');
		fs.unlinkSync(stateFile);
		fs.unlinkSync(runningFlag);

		// 2e. olt_apply strict allowlist & injection rejection (must not mutate UCI/sysfs/init)
		fs.writeFileSync(logFile, '');
		const badPayloads = [
			{ enabled: 1, mode: 'gpon;id', policy_mode: 'transparent' },
			{ enabled: 1, mode: '$(whoami)', policy_mode: 'transparent' },
			{ enabled: 1, mode: 'gpon\n', policy_mode: 'transparent' },
			{ enabled: 1, mode: 'auto', policy_mode: 'transparent' },
			{ enabled: 1, mode: '', policy_mode: 'transparent' },
			{ enabled: 1, mode: 'gpon', policy_mode: 'surveillance;reboot' },
			{ enabled: 1, mode: 'gpon', policy_mode: 'bridge' },
			{ enabled: 2, mode: 'gpon', policy_mode: 'transparent' },
			{ enabled: '1;id', mode: 'gpon', policy_mode: 'transparent' },
			{ enabled: true, mode: 'gpon', policy_mode: 'transparent' },
			{ enabled: [1], mode: 'gpon', policy_mode: 'transparent' },
			'not-json-at-all'
		];
		for (const bad of badPayloads) {
			const res = callRpcd('olt_apply', bad);
			assert.equal(res.ok, false, 'Expected rejection for payload: ' + JSON.stringify(bad));
		}
		assert.equal(fs.readFileSync(logFile, 'utf8'), '', 'Rejected olt_apply inputs must never execute commands');
		assert.equal(fs.readFileSync(path.join(sysfsDir, 'fttr_client_isolate'), 'utf8').trim(), '0');

		// 2f-bis. olt_apply (starting vs verified running), olt_overview & online olt_discover for gpon-sym
		fs.writeFileSync(logFile, '');
		const applyGponSym = callRpcd('olt_apply', { enabled: 1, mode: 'gpon-sym', policy_mode: 'transparent' });
		assert.equal(applyGponSym.ok, true);
		assert.equal(applyGponSym.config_saved, true);
		assert.equal(applyGponSym.enabled, 1);
		assert.equal(applyGponSym.mode, 'gpon-sym');
		assert.equal(applyGponSym.policy_mode, 'transparent');
		assert.equal(applyGponSym.client_isolate, 0);
		assert.equal(applyGponSym.sysfs_applied, true);
		assert.equal(applyGponSym.service_state, 'starting', 'Before state.json exists, apply reports starting');
		assert.equal(applyGponSym.runtime_verified, false);
		assert.match(fs.readFileSync(logFile, 'utf8'), /init start/);

		// Once running owner publishes state.json, olt_discover forwards with --state-file!
		fs.writeFileSync(stateFile, JSON.stringify(freshSnapshot('gpon-sym')));
		fs.writeFileSync(logFile, '');
		const discGponSym = callRpcd('olt_discover', { mode: 'gpon-sym' });
		assert.equal(discGponSym.ok, true);
		assert.equal(discGponSym.mode, 'gpon-sym');
		assert.equal(discGponSym.result['当前制式'], 'gpon-sym');
		assert.match(fs.readFileSync(logFile, 'utf8'), /zwrt-olt --mode gpon-sym discover --state-file /);

		fs.unlinkSync(runningFlag);
		fs.unlinkSync(stateFile);
		const ovGponSym = callRpcd('olt_overview');
		assert.equal(ovGponSym.ok, true);
		assert.equal(ovGponSym.service_state, 'configured');
		assert.equal(ovGponSym.config.mode, 'gpon-sym');
		assert.equal(ovGponSym.status['制式编码'], 'gpon-sym');

		// 2f. olt_apply start in surveillance mode with published snapshot -> runtime_verified=true, service_state='running'
		fs.writeFileSync(initWriteSnapFlag, '1');
		fs.writeFileSync(logFile, '');
		const applyStart = callRpcd('olt_apply', { enabled: 1, mode: 'xgpon', policy_mode: 'surveillance' });
		assert.equal(applyStart.ok, true);
		assert.equal(applyStart.enabled, 1);
		assert.equal(applyStart.mode, 'xgpon');
		assert.equal(applyStart.policy_mode, 'surveillance');
		assert.equal(applyStart.client_isolate, 1);
		assert.equal(applyStart.sysfs_applied, true);
		assert.equal(applyStart.service_state, 'running');
		assert.equal(applyStart.runtime_verified, true);
		assert.equal(fs.readFileSync(path.join(sysfsDir, 'fttr_client_isolate'), 'utf8').trim(), '1');
		assert.match(fs.readFileSync(logFile, 'utf8'), /init start/);
		fs.unlinkSync(initWriteSnapFlag);

		// 2f-ter. olt_apply start failure surfaces fault.json and returns ok:false, service_state='failed'
		fs.writeFileSync(initFailStartFlag, '1');
		const applyStartFail = callRpcd('olt_apply', { enabled: 1, mode: 'xgpon', policy_mode: 'surveillance' });
		assert.equal(applyStartFail.ok, false);
		assert.equal(applyStartFail.config_saved, true);
		assert.equal(applyStartFail.service_state, 'failed');
		assert.equal(applyStartFail.runtime_verified, false);
		assert.match(applyStartFail.error, /fttr0/);
		fs.unlinkSync(initFailStartFlag);
		fs.unlinkSync(faultFile);

		// Re-establish running state for online discover test
		fs.writeFileSync(runningFlag, '1');
		fs.writeFileSync(stateFile, JSON.stringify(freshSnapshot('xgspon')));

		// 2g. olt_discover with valid mode & injection rejection
		const discOk = callRpcd('olt_discover', { mode: 'xgspon' });
		assert.equal(discOk.ok, true);
		assert.equal(discOk.mode, 'xgspon');
		assert.equal(discOk.result['新发现从光猫数'], 1);

		const discBad = callRpcd('olt_discover', { mode: 'gpon;touch /tmp/should-not-exist' });
		assert.equal(discBad.ok, false);

		// 2h-neg. olt_apply stop MUST NOT suppress init stop failure, laser-off failure, or still-running process!
		fs.writeFileSync(initFailStopFlag, '1');
		const stopFailInit = callRpcd('olt_apply', { enabled: 0, mode: 'xgpon', policy_mode: 'transparent' });
		assert.equal(stopFailInit.ok, false);
		assert.equal(stopFailInit.service_state, 'failed');
		fs.unlinkSync(initFailStopFlag);

		fs.writeFileSync(laserOffFailFlag, '1');
		const stopFailLaser = callRpcd('olt_apply', { enabled: 0, mode: 'xgpon', policy_mode: 'transparent' });
		assert.equal(stopFailLaser.ok, false);
		assert.equal(stopFailLaser.service_state, 'failed');
		assert.match(stopFailLaser.error, /安全关光/);
		fs.unlinkSync(laserOffFailFlag);

		fs.writeFileSync(runningFlag, '1');
		fs.writeFileSync(initStayRunningFlag, '1');
		const stopStillRunning = callRpcd('olt_apply', { enabled: 0, mode: 'xgpon', policy_mode: 'transparent' });
		assert.equal(stopStillRunning.ok, false);
		assert.equal(stopStillRunning.service_state, 'failed');
		assert.match(stopStillRunning.error, /仍在运行/);
		fs.unlinkSync(initStayRunningFlag);

		// 2h. olt_apply stop -> fttr_client_isolate=0 + init stop + zwrt-olt laser-off + state.json cleaned
		fs.writeFileSync(stateFile, '{"running":true}');
		fs.writeFileSync(logFile, '');
		const applyStop = callRpcd('olt_apply', { enabled: 0, mode: 'xgpon', policy_mode: 'transparent' });
		assert.equal(applyStop.ok, true);
		assert.equal(applyStop.enabled, 0);
		assert.equal(applyStop.client_isolate, 0);
		assert.equal(applyStop.laser_off_called, true);
		assert.equal(applyStop.service_state, 'stopped');
		assert.equal(applyStop.runtime_verified, true);
		assert.equal(fs.readFileSync(path.join(sysfsDir, 'fttr_client_isolate'), 'utf8').trim(), '0');
		assert.equal(fs.existsSync(stateFile), false, 'state.json must be removed on stop');
		const stopLog = fs.readFileSync(logFile, 'utf8');
		assert.match(stopLog, /init stop/);
		assert.match(stopLog, /zwrt-olt laser-off/);

		// Strict ASCII, presence vs. empty, and stdin-only protected persistence.
		const base = { enabled: 0, mode: 'gpon', policy_mode: 'transparent' };
		const custom = { ...base, auth_mode: 'loid_pw', auth_me: 'itu_256', auth_profile: 'custom', loid: 'a'.repeat(24) };
		const secret = " a'\\#;\"$=x! ";
		assert.equal(secret.length, 12);
		const beforeAuth = fs.readFileSync(uciFile, 'utf8');
		fs.writeFileSync(logFile, '');
		for (const bad of [
			{ auth_mode: '' }, { auth_mode: 'bogus' }, { auth_me: 'auto\n' }, { auth_profile: 'unknown' },
			{ loid: 'a'.repeat(25) }, { loid: '试' }, { loid: 'a\n' }, { loid: 'a\u0000' }, { loid: {} },
			{ loid_password: 'a'.repeat(13) }, { loid_password: 'a\t' }, { loid_password: 'a\n' },
			{ loid_password: '\u007f' }, { loid_password: '非' }, { loid_password: [] }, { loid_password: null },
			{ clear_loid_password: 2 }, { clear_loid_password: 1, loid_password: 'abc' },
			{ auth_mode: 'loid', auth_profile: 'custom', loid: '' }, { auth_mode: 'loid', mode: 'epon-1g' }, custom
		]) {
			const response = callRpcd('olt_set', { ...base, ...bad });
			assert.equal(response.config_saved, false);
		}
		for (const encoded of ['\\u0000', '\\u001f', '\\u007f', '\\u4e00']) {
			const payload = JSON.stringify(base).slice(0, -1) + ',"loid_password":"x' + encoded + '"}';
			assert.equal(callRpcd('olt_set', payload).config_saved, false);
		}
		assert.equal(fs.readFileSync(uciFile, 'utf8'), beforeAuth);
		assert.equal(fs.readFileSync(logFile, 'utf8'), '');
		assert.equal(callRpcd('olt_set', { ...custom, loid_password: secret }).ok, true);
		assert.equal(fs.statSync(uciFile).mode & 0o777, 0o600);
		for (const patch of [{}, { loid_password: '' }]) {
			assert.equal(callRpcd('olt_apply', { ...base, ...patch }).ok, true);
			const ov = callRpcd('olt_overview');
			assert.deepEqual(ov.config, { ...custom, loid_password_set: true });
			assert.equal(JSON.stringify(ov).includes(JSON.stringify(secret)), false);
			assert.equal(fs.readFileSync(uciFile, 'utf8').includes('zwrt-olt.main.loid_password=' + secret + '\n'), true);
		}
		assert.equal(callRpcd('olt_set', { ...base, clear_loid_password: 1 }).config_saved, false);
		const loidText = ' ID="A"\\$;# ';
		assert.equal(callRpcd('olt_set', { ...base, auth_mode: 'loid', auth_me: 'ctc_65530', loid: loidText, clear_loid_password: 1 }).ok, true);
		const cleared = callRpcd('olt_overview').config;
		assert.equal(cleared.loid, loidText);
		assert.equal(cleared.loid_password_set, false);
		assert.equal(fs.readFileSync(uciFile, 'utf8').includes('loid_password='), false);
		assert.equal(fs.existsSync(uciFile + '.argv-leak'), false);
		assert.equal(fs.readFileSync(logFile, 'utf8').includes(secret), false);
		// An invalid persisted policy blocks enabling but must not prevent a stop.
		fs.writeFileSync(uciFile, beforeAuth + 'zwrt-olt.main.enabled=1\nzwrt-olt.main.auth_mode=invalid\n');
		const badConfig = callRpcd('olt_overview');
		assert.equal(badConfig.ok, false);
		assert.equal(badConfig.config.enabled, 1);
		assert.equal(callRpcd('olt_apply', { ...base, enabled: 1 }).config_saved, false);
		assert.equal(callRpcd('olt_apply', base).ok, true);
		assert.match(fs.readFileSync(uciFile, 'utf8'), /auth_mode=invalid/);

		// 2i. Test real /etc/init.d/zwrt-olt start_service & stop_service:
		//     enabled=0 -> zero process & zero sysfs touches;
		//     enabled=1 -> full cold-start provisioning, SerDes/netdev/bridge verify, conflict guard & rollback!
		const procdLog = path.join(tmp, 'procd.log');
		const procdArgv = path.join(tmp, 'procd.argv');
		const ipLog = path.join(tmp, 'ip.log');
		const spiRoot = path.join(tmp, 'spi_driver');
		const spiDevDir = path.join(spiRoot, 'spi0.0');
		const ethSysfs = path.join(tmp, 'eth_sysfs');
		const netRoot = path.join(tmp, 'sys_net');
		const fttrNetDir = path.join(netRoot, 'fttr0');
		const miniOltNetDir = path.join(netRoot, 'mini-olt');
		const bridgeDir = path.join(netRoot, 'br-lan');
		const periphDev = path.join(tmp, 'dev_peripheral');
		const lockDir = path.join(tmp, 'zwrt-olt.lock');
		const minioltInit = path.join(binDir, 'zte-miniolt.init');
		const minioltRunningFlag = path.join(tmp, 'miniolt_running');

		fs.mkdirSync(spiDevDir, { recursive: true });
		fs.mkdirSync(ethSysfs, { recursive: true });
		fs.mkdirSync(fttrNetDir, { recursive: true });
		fs.mkdirSync(miniOltNetDir, { recursive: true });
		fs.mkdirSync(bridgeDir, { recursive: true });
		fs.writeFileSync(path.join(spiDevDir, 'fttr_ctrl'), 'tx_disable=1\n');
		fs.writeFileSync(path.join(spiDevDir, 'fttr_status'), 'ready=1 pon_abs=0 bob_reset_n=0 tx_disable=1 fttr_ctrl_en=1 pon_configured=1 compat_active=1 laser_allowed=0\n');
		fs.writeFileSync(path.join(spiDevDir, 'miniolt_serdes'), 'enabled=1 pll_locked=1 cdr_locked=0\n');
		fs.writeFileSync(path.join(ethSysfs, 'companion_miniolt_enable'), '0\n');
		fs.writeFileSync(path.join(fttrNetDir, 'fttr_gem_list'), '256 257\n');
		fs.writeFileSync(path.join(fttrNetDir, 'fttr_client_isolate'), '0\n');
		fs.writeFileSync(periphDev, 'mock-char-dev');

		const mockIp = path.join(binDir, 'ip');
		makeExecutable(mockIp, [
			'#!/bin/sh',
			'printf "ip %s\\n" "$*" >> "' + ipLog + '"',
			'exit 0'
		].join('\n') + '\n');

		makeExecutable(minioltInit, [
			'#!/bin/sh',
			'[ "$1" = "running" ] && [ -f "' + minioltRunningFlag + '" ] && exit 0',
			'exit 1'
		].join('\n') + '\n');

		const initEnv = Object.assign({}, rpcdEnv, {
			ZWRT_OLT_STATE_DIR: runDir,
			ZWRT_OLT_STATE_FILE: stateFile,
			ZWRT_OLT_FAULT_FILE: faultFile,
			ZWRT_OLT_SPI_ROOT: spiRoot,
			ZWRT_OLT_SPI_DEVICES: path.join(tmp, 'spi_devices_empty'),
			ZWRT_OLT_ETH_SYSFS: ethSysfs,
			ZWRT_OLT_NET_ROOT: netRoot,
			ZWRT_OLT_ISOLATE_SYSFS: path.join(fttrNetDir, 'fttr_client_isolate'),
			ZWRT_OLT_PERIPHERAL_DEV: periphDev,
			ZWRT_OLT_BRIDGE: 'br-lan',
			ZTE_MINIOLT_INIT: minioltInit,
			ZWRT_OLT_LOCK_DIR: lockDir,
			ZWRT_OLT_IP_BIN: mockIp
		});

		const initHarness = path.join(tmp, 'run-init.sh');
		makeExecutable(initHarness, [
			'#!/bin/sh',
			'procd_open_instance() { printf "PROCD_OPEN\\n" >> "' + procdLog + '"; }',
			'procd_set_param() {',
			'  printf "PROCD_PARAM %s\\n" "$*" >> "' + procdLog + '"',
			'  if [ "$1" = command ]; then shift; printf "%s\\n" "$@" > "' + procdArgv + '"; fi',
			'}',
			'procd_close_instance() { printf "PROCD_CLOSE\\n" >> "' + procdLog + '"; }',
			'procd_add_reload_trigger() { :; }',
			'service_running() { [ -n "$TEST_SUPERVISOR" ] && kill -0 "$TEST_SUPERVISOR"; }',
			'initscript="' + initPath + '"',
			'. "$initscript"',
			'"$1"'
		].join('\n') + '\n');

		// With enabled=0, start_service must spawn ZERO procd instances & touch ZERO sysfs/netdevs
		fs.writeFileSync(uciFile, 'zwrt-olt.main.enabled=0\nzwrt-olt.main.mode=gpon\nzwrt-olt.main.policy_mode=transparent\n');
		fs.writeFileSync(procdLog, '');
		fs.writeFileSync(ipLog, '');
		execFileSync('/bin/sh', [initHarness, 'start_service'], { env: initEnv, stdio: 'pipe' });
		assert.equal(fs.readFileSync(procdLog, 'utf8'), '', 'init start_service must return 0 without spawning procd when enabled=0');
		assert.equal(fs.readFileSync(ipLog, 'utf8'), '', 'init start_service must not touch ip when enabled=0');
		assert.equal(fs.readFileSync(path.join(ethSysfs, 'companion_miniolt_enable'), 'utf8').trim(), '0');

		// Shared exclusive lifecycle conflict: if zte-miniolt is running, start_service MUST fail closed!
		fs.writeFileSync(uciFile, 'zwrt-olt.main.enabled=1\nzwrt-olt.main.mode=gpon\nzwrt-olt.main.policy_mode=transparent\n');
		fs.writeFileSync(minioltRunningFlag, '1');
		fs.writeFileSync(procdLog, '');
		fs.writeFileSync(logFile, '');
		const oemConfig = fs.readFileSync(uciFile, 'utf8');
		fs.writeFileSync(path.join(spiDevDir, 'fttr_ctrl'), 'owned-by-oem\n');
		const rejected = callRpcd('olt_apply', { enabled: 1, mode: 'xgpon', policy_mode: 'surveillance' }, {
			ZTE_MINIOLT_INIT: minioltInit, ZWRT_OLT_SYSFS_DIR: fttrNetDir
		});
		assert.equal(rejected.ok, false);
		assert.equal(rejected.config_saved, false);
		assert.equal(fs.readFileSync(uciFile, 'utf8'), oemConfig);
		assert.equal(fs.readFileSync(path.join(fttrNetDir, 'fttr_client_isolate'), 'utf8'), '0\n');
		assert.throws(() => {
			execFileSync('/bin/sh', [initHarness, 'start_service'], { env: initEnv, stdio: 'pipe' });
		}, 'start_service must fail closed when zte-miniolt is running');
		assert.equal(fs.readFileSync(procdLog, 'utf8'), '');
		assert.match(fs.readFileSync(faultFile, 'utf8'), /原厂服务/);
		execFileSync('/bin/sh', [initHarness, 'stop_service'], { env: initEnv, stdio: 'pipe' });
		assert.equal(fs.existsSync(lockDir), false);
		assert.equal(fs.readFileSync(logFile, 'utf8'), '');
		assert.equal(fs.readFileSync(ipLog, 'utf8'), '');
		assert.equal(fs.readFileSync(path.join(spiDevDir, 'fttr_ctrl'), 'utf8'), 'owned-by-oem\n');
		assert.equal(fs.readFileSync(path.join(fttrNetDir, 'fttr_gem_list'), 'utf8'), '256 257\n');
		assert.equal(fs.readFileSync(path.join(ethSysfs, 'companion_miniolt_enable'), 'utf8'), '0\n');
		fs.unlinkSync(minioltRunningFlag);

		// Missing mini-olt netdev -> start_service MUST fail closed, roll back disable=1 & write fault.json!
		fs.rmSync(miniOltNetDir, { recursive: true, force: true });
		fs.writeFileSync(procdLog, '');
		assert.throws(() => {
			execFileSync('/bin/sh', [initHarness, 'start_service'], { env: initEnv, stdio: 'pipe' });
		}, 'start_service must fail closed when mini-olt netdev is missing');
		assert.equal(fs.readFileSync(procdLog, 'utf8'), '');
		assert.equal(fs.readFileSync(path.join(spiDevDir, 'fttr_ctrl'), 'utf8').trim(), 'disable=1');
		assert.match(fs.readFileSync(faultFile, 'utf8'), /mini-olt/);
		fs.mkdirSync(miniOltNetDir, { recursive: true });

		// Unlocked SerDes PLL -> start_service MUST fail closed!
		fs.writeFileSync(path.join(spiDevDir, 'miniolt_serdes'), 'enabled=1 pll_locked=0\n');
		assert.throws(() => {
			execFileSync('/bin/sh', [initHarness, 'start_service'], { env: initEnv, stdio: 'pipe' });
		}, 'start_service must fail closed when SerDes PLL is unlocked');
		assert.match(fs.readFileSync(faultFile, 'utf8'), /SerDes/);
		fs.writeFileSync(path.join(spiDevDir, 'miniolt_serdes'), 'enabled=1 pll_locked=1 cdr_locked=0\n');

		// With enabled=1 + gpon-sym, start_service provisions companion netdevs, brings up mini-olt & fttr0, clears GEMs & launches procd
		fs.writeFileSync(uciFile, 'zwrt-olt.main.enabled=1\nzwrt-olt.main.mode=gpon-sym\nzwrt-olt.main.policy_mode=transparent\n');
		fs.writeFileSync(procdLog, '');
		fs.writeFileSync(ipLog, '');
		execFileSync('/bin/sh', [initHarness, 'start_service'], { env: initEnv, stdio: 'pipe' });
		const pOutSym = fs.readFileSync(procdLog, 'utf8');
		const ipOutSym = fs.readFileSync(ipLog, 'utf8');
		assert.match(pOutSym, /PROCD_OPEN/);
		assert.match(pOutSym, /--mode gpon-sym serve --state-file .* --policy transparent --isolate off --enable-laser/);
		assert.ok(pOutSym.includes('--auth-config ' + path.join(runDir, 'auth.conf')));
		assert.doesNotMatch(pOutSym, /--loid-password/);
		assert.equal(fs.statSync(path.join(runDir, 'auth.conf')).mode & 0o777, 0o600);
		assert.equal(fs.readFileSync(path.join(ethSysfs, 'companion_miniolt_enable'), 'utf8').trim(), '1');
		assert.equal(fs.readFileSync(path.join(spiDevDir, 'fttr_ctrl'), 'utf8').trim(), 'tx_disable=1');
		assert.equal(fs.readFileSync(path.join(fttrNetDir, 'fttr_gem_list'), 'utf8'), '\n');
		assert.equal(fs.readFileSync(path.join(fttrNetDir, 'fttr_client_isolate'), 'utf8').trim(), '0');
		assert.match(ipOutSym, /ip link set dev mini-olt up/);
		assert.match(ipOutSym, /ip link set dev fttr0 master br-lan up/);
		assert.equal(fs.existsSync(faultFile), false, 'Successful start clears previous fault.json');
		assert.equal(fs.existsSync(lockDir), false, 'Lifecycle lock must be released');

		// With enabled=1 + surveillance, start_service spawns serve with --enable-laser & writes isolate=1
		fs.writeFileSync(uciFile, 'zwrt-olt.main.enabled=1\nzwrt-olt.main.mode=epon-10g\nzwrt-olt.main.policy_mode=surveillance\n');
		fs.writeFileSync(procdLog, '');
		execFileSync('/bin/sh', [initHarness, 'start_service'], { env: initEnv, stdio: 'pipe' });
		const pOut = fs.readFileSync(procdLog, 'utf8');
		assert.match(pOut, /PROCD_OPEN/);
		assert.match(pOut, /--mode epon-10g serve --state-file .* --policy surveillance --isolate on --enable-laser/);
		assert.equal(fs.readFileSync(path.join(fttrNetDir, 'fttr_client_isolate'), 'utf8').trim(), '1');
		assert.doesNotMatch(pOut, /PROCD_PARAM respawn/);

		// Execute the actual procd argv, including its waiting shell, not just the cleanup helper.
		const [program, ...args] = fs.readFileSync(procdArgv, 'utf8').trimEnd().split('\n');
		assert.equal(program, '/bin/sh');
		// While the real waiting supervisor and its child are both live, issue
		// a second start. Capture the hardware before normal fault cleanup runs.
		fs.writeFileSync(procdLog, '');
		fs.writeFileSync(ipLog, '');
		fs.writeFileSync(logFile, '');
		fs.writeFileSync(path.join(fttrNetDir, 'fttr_gem_list'), '256 257\n');
		fs.writeFileSync(path.join(spiDevDir, 'fttr_ctrl'), 'tx_disable=0\n');
		fs.writeFileSync(path.join(fttrNetDir, 'fttr_client_isolate'), 'live\n');
		fs.writeFileSync(path.join(ethSysfs, 'companion_miniolt_enable'), 'live\n');
		const repeated = spawnSync(program, args, {
			env: { ...initEnv, TEST_OWNER_EXIT: 'RESTART_CHECK', TEST_INIT: initHarness },
			timeout: 8000, encoding: 'utf8'
		});
		assert.ifError(repeated.error);
		assert.equal(repeated.status, 1, repeated.stderr); // mock exits 7 after recording the live state
		assert.equal(fs.readFileSync(procdLog, 'utf8'), pOut, 'must re-register the identical instance');
		const live = name => fs.readFileSync(path.join(runDir, name + '.live'), 'utf8');
		assert.equal(live('gems'), '256 257\n');
		assert.equal(live('ctrl'), 'tx_disable=0\n');
		assert.equal(live('isolate'), 'live\n');
		assert.equal(live('eth'), 'live\n');
		assert.equal(live('ip'), '');
		assert.equal(JSON.parse(live('state.json')).running, true);
		assert.equal(fs.existsSync(path.join(runDir, 'supervisor')), false, 'reaped owner must be removed');
		assert.equal(fs.existsSync(lockDir), false);

		const runOwner = (exit) => {
			fs.rmSync(faultFile, { force: true });
			fs.writeFileSync(logFile, '');
			fs.writeFileSync(stateFile, JSON.stringify(freshSnapshot('epon-10g')));
			fs.writeFileSync(path.join(spiDevDir, 'fttr_ctrl'), 'tx_disable=0\n');
			fs.writeFileSync(path.join(fttrNetDir, 'fttr_gem_list'), '256 257\n');
			const result = spawnSync(program, ['-x', ...args], {
				env: { ...initEnv, TEST_OWNER_EXIT: exit }, timeout: 8000, encoding: 'utf8'
			});
			assert.ifError(result.error);
			assert.equal(result.signal, null);
			assert.match(result.stderr, /echo tx_disable=1[\s\S]*echo disable=1/);
			assert.match(fs.readFileSync(logFile, 'utf8'), /serve .*--enable-laser\nzwrt-olt laser-off\n/);
			assert.equal(fs.readFileSync(path.join(spiDevDir, 'fttr_ctrl'), 'utf8'), 'disable=1\n');
			assert.equal(fs.readFileSync(path.join(fttrNetDir, 'fttr_gem_list'), 'utf8'), '\n');
			assert.equal(fs.existsSync(stateFile), false);
			return result.status;
		};
		for (const exit of ['KILL', 'nonzero']) {
			assert.notEqual(runOwner(exit), 0);
			assert.match(JSON.parse(fs.readFileSync(faultFile)).error, /异常退出.*已确认关光/);
		}
		for (const signal of ['TERM', 'INT']) {
			assert.equal(runOwner(signal), 0);
			assert.equal(fs.existsSync(faultFile), false);
		}
		const statusFile = path.join(spiDevDir, 'fttr_status');
		fs.rmSync(statusFile);
		assert.notEqual(runOwner('KILL'), 0);
		assert.match(JSON.parse(fs.readFileSync(faultFile)).error, /未能确认/);
		fs.writeFileSync(statusFile, 'tx_disable=1 laser_allowed=0\n');
		fs.writeFileSync(laserOffFailFlag, '1');
		assert.notEqual(runOwner('nonzero'), 0);
		assert.match(JSON.parse(fs.readFileSync(faultFile)).error, /未能确认/);
		fs.unlinkSync(laserOffFailFlag);

		// stop_service calls laser-off, deactivates fttr_ctrl, verifies fttr_status, clears GEM list & tears down netdevs
		fs.writeFileSync(stateFile, '{"running":true}');
		fs.writeFileSync(path.join(fttrNetDir, 'fttr_gem_list'), '256\n');
		fs.writeFileSync(logFile, '');
		fs.writeFileSync(ipLog, '');
		execFileSync('/bin/sh', [initHarness, 'stop_service'], { env: initEnv, stdio: 'pipe' });
		assert.match(fs.readFileSync(logFile, 'utf8'), /zwrt-olt laser-off/);
		assert.equal(fs.readFileSync(path.join(spiDevDir, 'fttr_ctrl'), 'utf8').trim(), 'disable=1');
		assert.equal(fs.readFileSync(path.join(fttrNetDir, 'fttr_gem_list'), 'utf8'), '\n');
		assert.match(fs.readFileSync(ipLog, 'utf8'), /ip link set dev fttr0 nomaster down/);
		assert.match(fs.readFileSync(ipLog, 'utf8'), /ip link set dev mini-olt down/);
		assert.equal(fs.existsSync(stateFile), false);

		// stop_service MUST fail non-zero if fttr_status still claims laser_allowed=1!
		fs.writeFileSync(path.join(spiDevDir, 'fttr_status'), 'ready=1 pon_abs=0 bob_reset_n=1 tx_disable=0 fttr_ctrl_en=1 pon_configured=1 compat_active=1 laser_allowed=1\n');
		assert.throws(() => {
			execFileSync('/bin/sh', [initHarness, 'stop_service'], { env: initEnv, stdio: 'pipe' });
		}, 'stop_service must propagate error when fttr_status fails to confirm laser off');
		fs.writeFileSync(path.join(spiDevDir, 'fttr_status'), 'ready=1 pon_abs=0 bob_reset_n=0 tx_disable=1 fttr_ctrl_en=1 pon_configured=1 compat_active=1 laser_allowed=0\n');
	} finally {
		fs.rmSync(tmp, { recursive: true, force: true });
	}
}

// ── 3. Mocked DOM & Interactive Frontend Tests for olt.js ──────────────────

function makeDomEnv(rpcHandler, notices) {
	function E(tag, attr = {}, content = []) {
		const listeners = {};
		const el = {
			tag,
			attr: Object.assign({}, attr),
			style: {},
			className: attr.class || '',
			value: attr.value != null ? String(attr.value) : '',
			disabled: !!attr.disabled,
			title: attr.title || '',
			children: [],
			_text: null,
			get textContent() {
				if (this.children.length)
					return this.children.map(c => (typeof c === 'string' ? c : c.textContent)).join('');
				return this._text != null ? this._text : '';
			},
			set textContent(v) {
				this.children = [];
				this._text = String(v == null ? '' : v);
			},
			setAttribute(k, v) {
				this.attr[k] = String(v);
				if (k === 'class') this.className = String(v);
			},
			getAttribute(k) {
				return Object.prototype.hasOwnProperty.call(this.attr, k) ? this.attr[k] : null;
			},
			appendChild(c) {
				if (c === null || c === undefined || c === false || c === '')
					return;
				if (typeof c === 'string' || typeof c === 'number') {
					this.children.push(String(c));
				} else if (typeof c === 'object') {
					c.parentNode = this;
					this.children.push(c);
				}
			},
			querySelector(sel) {
				if (!sel || sel[0] !== '.')
					return null;
				const cls = sel.slice(1);
				const walk = node => {
					for (const ch of node.children) {
						if (typeof ch !== 'object') continue;
						const list = String(ch.className || '').split(/\s+/);
						if (list.includes(cls)) return ch;
						const nested = walk(ch);
						if (nested) return nested;
					}
					return null;
				};
				return walk(this);
			},
			addEventListener(type, fn) {
				listeners[type] = listeners[type] || [];
				listeners[type].push(fn);
			},
			trigger(type) {
				if (this.disabled) return;
				const fns = (listeners[type] || []).slice();
				if (typeof this.attr[type] === 'function') fns.unshift(this.attr[type]);
				for (const fn of fns) fn({ currentTarget: this, target: this });
			},
			click() { this.trigger('click'); }
		};
		[].concat(content).forEach(c => el.appendChild(c));
		return el;
	}

	const allNodes = el => {
		if (!el || typeof el !== 'object') return [];
		const out = [el];
		for (const c of el.children) {
			if (typeof c === 'object') out.push(...allNodes(c));
		}
		return out;
	};

	const head = E('head');
	const env = {
		baseclass: { extend: x => x },
		view: { extend: x => x },
		E,
		dom: {
			content(el, node) {
				el.children = [];
				el._text = null;
				[].concat(node).forEach(c => el.appendChild(c));
			}
		},
		document: {
			head,
			createElement: tag => E(tag),
			createElementNS: (_, tag) => E(tag),
			getElementById: id => head.children.find(c => c && c.id === id) || null
		},
		L: {
			resource: x => '/luci-static/resources/' + x,
			resolveDefault: (p, fb) => Promise.resolve(p).catch(() => fb)
		},
		rpc: {
			declare(spec) {
				return function() {
					const args = Array.prototype.slice.call(arguments);
					return Promise.resolve(rpcHandler(spec, args));
				};
			}
		},
		fs: { exec: async () => ({ code: 0, stdout: '' }), exec_direct: async () => null },
		ui: {
			addNotification(_, el, type) {
				notices.push([type || 'info', el.textContent]);
			}
		}
	};

	const loadModule = filePath => {
		const code = fs.readFileSync(filePath, 'utf8');
		return Function(...Object.keys(env), code)(...Object.values(env));
	};

	env.api = loadModule(apiJsPath);
	const oltView = loadModule(oltJsPath);
	return { oltView, allNodes, head };
}

async function runFrontendTests() {
	const rpcCalls = [];
	const notices = [];
	let currentOverview = {
		ok: true,
		running: false,
		source: 'unavailable',
		binary_available: true,
		config: { enabled: 0, mode: 'gpon', policy_mode: 'transparent' },
		sysfs: { present: false, client_isolate: null, isolate_drops: 0, tx_drops: 0, rx_drops: 0 },
		snapshot: null,
		diag: null,
		status: null,
		error: ''
	};

	const { oltView, allNodes, head } = makeDomEnv((spec, args) => {
		rpcCalls.push({ object: spec.object, method: spec.method, args });
		if (spec.object === 'luci.zte-pon' && spec.method === 'olt_overview')
			return currentOverview;
		if (spec.object === 'luci.zte-pon' && spec.method === 'olt_apply') {
			const [enabled, mode, policy] = args;
			currentOverview = Object.assign({}, currentOverview, {
				running: enabled === 1,
				service_state: enabled === 1 ? 'running' : 'stopped',
				source: enabled === 1 ? 'snapshot' : 'on-demand',
				config: { enabled, mode, policy_mode: policy },
				snapshot: enabled === 1 ? currentOverview.snapshot : null,
				sysfs: Object.assign({}, currentOverview.sysfs, {
					present: true,
					client_isolate: policy === 'surveillance' ? 1 : 0
				})
			});
			return {
				ok: true,
				config_saved: true,
				enabled,
				mode,
				policy_mode: policy,
				client_isolate: policy === 'surveillance' ? 1 : 0,
				service_state: enabled === 1 ? 'running' : 'stopped',
				runtime_verified: true
			};
		}
		if (spec.object === 'luci.zte-pon' && spec.method === 'olt_discover') {
			return {
				ok: true,
				mode: args[0],
				result: { '新发现从光猫数': 1, '当前在线从光猫数': 2 }
			};
		}
		throw new Error('Unexpected RPC call: ' + spec.object + '.' + spec.method);
	}, notices);

	// 3a. Hardware offline / stopped default state
	const initial = await oltView.load();
	assert.equal(head.children.length, 1, 'ensureCss must inject zte-pon.css');
	const root = oltView.render(initial);
	const nodes = allNodes(root);

	assert.equal(nodes.some(n => n.tag === 'header'), false, 'Must never render <header> element');
	assert.equal(nodes.filter(n => String(n.className || '').split(/\s+/).includes('zont-card')).length, 4, 'Must render exactly 4 light cards');
	assert.match(root.textContent, /已停止/);
	assert.match(oltView.refs.hdrLaserBadge.textContent, /激光未知/, 'Unknown optical state must NEVER render as closed');
	assert.match(root.textContent, /未检测到下联光口硬件或当前未启用/);
	assert.doesNotMatch(root.textContent, /零后台进程占用|按需读取|复位引脚|初始化校验|出厂标定|当前已存制式|数据来源/, 'Decluttered OLT UI must not show internal bring-up chips or boast copy');
	assert.equal(oltView.refs.discoverBtn.disabled, true, 'Discover button must be disabled while stopped');
	assert.equal(oltView.refs.toggleBtn.textContent, '开启');
	assert.equal(oltView.refs.optModelTag.style.display, 'none', 'Model tag stays hidden until hardware is ready');
	assert.equal(oltView.refs.optAlarmBadge.style.display, 'none', 'Attenuation badge stays hidden until hardware is ready');

	const modeValues = oltView.refs.modeSelect.children.map(o => o.attr.value);
	assert.deepEqual(modeValues, ['gpon', 'gpon-sym', 'xgpon', 'xgspon', 'epon-1g', 'epon-10g']);
	const gponSymOption = oltView.refs.modeSelect.children.find(o => o.attr.value === 'gpon-sym');
	assert.equal(gponSymOption.textContent, 'GPON-SYM 2.5G 对称（中兴 FTTR 从机）');
	assert.deepEqual(oltView.refs.authMode.children.map(o => o.attr.value), ['legacy', 'loid', 'loid_pw', 'accept_any']);
	assert.deepEqual(oltView.refs.authMe.children.map(o => o.attr.value), ['auto', 'ctc_65530', 'itu_256']);
	assert.deepEqual(oltView.refs.authProfile.children.map(o => o.attr.value), ['ct_fttr', 'custom']);
	assert.equal(oltView.refs.authMeRow.style.display, 'none');
	assert.equal(oltView.refs.loid.attr.maxlength, 24);
	assert.equal(oltView.refs.loidPassword.attr.maxlength, 12);
	assert.equal(oltView.refs.loidPassword.attr.type, 'password');
	const authDefaults = ['legacy', 'auto', 'ct_fttr', '', '', 0];

	// 3b. Running state with UX3326 DDM, power-reset alarm, ONUs, alarms, isolation drops & XSS payload
	const xss = '<img src=x onerror=alert(1)>';
	currentOverview = {
		ok: true,
		running: true,
		source: 'snapshot',
		binary_available: true,
		config: { enabled: 1, mode: 'gpon', policy_mode: 'surveillance' },
		sysfs: { present: true, client_isolate: 1, isolate_drops: 15, tx_drops: 12, rx_drops: 3 },
		snapshot: {
			running: true,
			updated_at: 1765771234,
			diag: {
				'光模块型号': 'UX3326S',
				'硬件就绪': true,
				'gpio6已释放': true,
				'初始化校验通过': true,
				'掉电复位告警': true,
				'激光已开启': true,
				'标定已加载': true,
				'发射光功率dBm': 2.35,
				'偏置电流mA': 15.4,
				'供电电压V': 3.31,
				'模块温度C': 46.5,
				'光衰告警级别': '预警'
			},
			status: {
				'制式编码': 'gpon',
				'制式名称': 'GPON 2.5G/1.25G',
				'已初始化': true,
				'下行激光已开启': true,
				'业务模式编码': 'surveillance',
				'业务模式': '监控客户端隔离',
				'客户端横向隔离': true,
				'已拦截横向帧数': 15,
				'已登记从光猫总数': 2,
				'在线从光猫数': 2,
				'当前活跃告警数': 2
			},
			onus: {
				'从光猫列表': [
					{
						'编号': 1, '序列号': 'ZTEG12345678', '厂商识别码': 'ZTEG', '状态': '业务已下发',
						auth_state: 'authenticated', auth_status: 1, auth_me: 'ctc_65530', loid: 'subGateway',
						'已桥接网口数': 4, '光链路健康': '正常', '接收光功率dBm': -18.25, '发射光功率dBm': 2.10
					},
					{
						'编号': 2, '序列号': 'HWTC' + xss, '厂商识别码': 'HWTC', '状态': '已上线',
						auth_state: 'rejected', auth_status: 4, auth_me: 'itu_256', loid: xss,
						'已桥接网口数': 1, '光链路健康': '预警', '接收光功率dBm': -28.40, '发射光功率dBm': 1.80
					}
				]
			},
			alarms: {
				'告警列表': [
					{
						'序号': 1, '时间戳秒': 1765771200, '从光猫编号': 2, '序列号': 'HWTC00000002',
						'类型': '接收光衰预警', '级别': '预警', '当前活跃': true, '描述': '光功率偏弱 ' + xss
					},
					{
						'序号': 2, '时间戳秒': 95, '从光猫编号': 3, '序列号': 'FHTT00000003',
						'类型': '断纤告警', '级别': '严重', '当前活跃': true, '描述': '下挂光猫信号丢失'
					}
				]
			}
		}
	};

	await oltView.refreshOverview(true);
	const r = oltView.refs;
	assert.equal(r.toggleBtn.textContent, '停止并禁用下联光口');
	assert.equal(r.discoverBtn.disabled, false);
	assert.equal(r.optModelTag.style.display, '', 'Model tag must show when hardware is ready');
	assert.equal(r.optModelTag.textContent, 'UX3326S');
	assert.equal(r.optAlarmBadge.style.display, '', 'Attenuation badge must show when hardware is ready');
	assert.match(r.optAlarmBadge.textContent, /光衰预警/);
	assert.equal(r.kpiTxVal.textContent, '+2.35 dBm');
	assert.equal(r.kpiTempVal.textContent, '46.5 °C');
	assert.equal(r.kpiBiasVal.textContent, '15.4 mA');
	assert.equal(r.kpiVccVal.textContent, '3.31 V');
	assert.equal(r.optResetBadge.style.display, '', 'Power-reset alarm badge must be visible');
	assert.match(r.onuCountBadge.textContent, /在线 2 \/ 2/);
	assert.match(r.alarmCountBadge.textContent, /2 条告警/);
	assert.match(r.isolateDropsBadge.textContent, /拦截横向帧 15/);

	const onuRows = allNodes(r.onuTableWrap).filter(n => n.tag === 'tbody')[0].children;
	assert.equal(onuRows.length, 2);
	assert.match(onuRows[0].textContent, /认证通过CTC 65530subGateway/);
	assert.match(onuRows[1].textContent, /LOID 重复ONU-G 256/);
	assert.ok(onuRows[1].textContent.includes(xss));
	assert.equal(allNodes(r.onuTableWrap).some(n => n.tag === 'img'), false, 'XSS payload in SN must never create DOM elements');
	const alarmRows = allNodes(r.alarmTableWrap).filter(n => n.tag === 'tbody')[0].children;
	assert.equal(alarmRows.length, 2);
	assert.equal(allNodes(r.alarmTableWrap).some(n => n.tag === 'img'), false, 'XSS payload in alarm description must never create DOM elements');

	// 3c. Mode dropdown + isolation card switching + Save & Apply
	r.modeSelect.value = 'xgpon';
	r.modeSelect.trigger('change');
	const transpCard = r.policyCards.find(c => c.policyValue === 'transparent').el;
	const survCard = r.policyCards.find(c => c.policyValue === 'surveillance').el;
	transpCard.click();
	assert.equal(transpCard.getAttribute('aria-checked'), 'true');
	assert.equal(survCard.getAttribute('aria-checked'), 'false');

	rpcCalls.length = 0;
	await oltView.applySettings(null);
	const applyCall = rpcCalls.find(c => c.method === 'olt_apply');
	assert.deepEqual(applyCall.args, [1, 'xgpon', 'transparent', ...authDefaults]);

	// Switch back to surveillance and run discover
	survCard.click();
	await oltView.applySettings(null);
	rpcCalls.length = 0;
	await oltView.runDiscover();
	const discCall = rpcCalls.find(c => c.method === 'olt_discover');
	assert.deepEqual(discCall.args, ['xgpon']);
	assert.match(notices.at(-1)[1], /新发现 1 台/);

	// 3c-bis. Select gpon-sym -> start/apply/discover preserve label without duplicating <option>
	r.modeSelect.value = 'gpon-sym';
	r.modeSelect.trigger('change');
	rpcCalls.length = 0;
	await oltView.applySettings(1);
	const symApplyCall = rpcCalls.find(c => c.method === 'olt_apply');
	assert.deepEqual(symApplyCall.args, [1, 'gpon-sym', 'surveillance', ...authDefaults]);
	assert.match(notices.at(-1)[1], /GPON-SYM 2\.5G 对称（中兴 FTTR 从机）/);
	assert.match(r.statusText.textContent, /GPON-SYM 2\.5G 对称（中兴 FTTR 从机）/);
	assert.equal(r.modeSelect.value, 'gpon-sym');
	assert.equal(
		r.modeSelect.children.filter(o => o.attr.value === 'gpon-sym').length,
		1,
		'Selecting gpon-sym must not duplicate its <option> element'
	);

	rpcCalls.length = 0;
	await oltView.runDiscover();
	const symDiscCall = rpcCalls.find(c => c.method === 'olt_discover');
	assert.deepEqual(symDiscCall.args, ['gpon-sym']);

	// 3d. One-click Stop button calls olt_apply(0, ...) and clears running state
	rpcCalls.length = 0;
	await r.toggleBtn.attr.click();
	const stopCall = rpcCalls.find(c => c.method === 'olt_apply');
	assert.deepEqual(stopCall.args, [0, 'gpon-sym', 'surveillance']);
	assert.equal(r.toggleBtn.textContent, '开启');
	assert.equal(r.discoverBtn.disabled, true);
	assert.match(notices.at(-1)[1], /下联光口已停止/);

	// 3e. Initial load() -> render() when OLT is already running must preserve ONUs & alarms (no double-normalization loss)
	currentOverview = {
		ok: true,
		running: true,
		source: 'snapshot',
		binary_available: true,
		config: { enabled: 1, mode: 'gpon', policy_mode: 'surveillance' },
		sysfs: { present: true, client_isolate: 1, isolate_drops: 7, tx_drops: 5, rx_drops: 2 },
		snapshot: {
			running: true,
			diag: { '光模块型号': 'UX3326S', '硬件就绪': true, '激光已开启': true, '发射光功率dBm': 2.4, '偏置电流mA': 14.2, '供电电压V': 3.31, '模块温度C': 41.5, '光衰告警级别': '正常' },
			status: { '制式编码': 'gpon', '在线从光猫数': 1, '已登记从光猫总数': 1, '当前活跃告警数': 1 },
			onus: {
				'从光猫列表': [
					{ '编号': 1, '序列号': 'ZTEG12345678', '厂商识别码': 'ZTEG', '状态': '业务已下发', '已桥接网口数': 4, '光链路健康': '正常', '接收光功率dBm': -18.1, '发射光功率dBm': 2.1 }
				]
			},
			alarms: {
				'告警列表': [
					{ '序号': 1, '时间戳秒': 120, '从光猫编号': 1, '序列号': 'ZTEG12345678', '类型': '温度偏高', '级别': '预警', '当前活跃': true, '描述': '光模块温度偏高' }
				]
			}
		}
	};
	const freshLoaded = await oltView.load();
	oltView.render(freshLoaded);
	assert.equal(allNodes(oltView.refs.onuTableWrap).filter(n => n.tag === 'tbody')[0].children.length, 1, 'Initial load->render must preserve ONU rows');
	assert.equal(allNodes(oltView.refs.alarmTableWrap).filter(n => n.tag === 'tbody')[0].children.length, 1, 'Initial load->render must preserve alarm rows');

	// 3f. All 6 explicit service states, 3 optical laser states, and post-verify notification truthfulness
	const stateCases = [
		{ svc: 'configured', running: false, cfgEn: 1, label: '已配置未启动', discDisabled: true },
		{ svc: 'starting', running: false, cfgEn: 1, label: '启动中', discDisabled: true },
		{ svc: 'running', running: true, cfgEn: 1, label: '运行中', discDisabled: false },
		{ svc: 'stopped', running: false, cfgEn: 0, label: '已停止', discDisabled: true },
		{ svc: 'stopped', running: false, cfgEn: 1, label: '已停止', discDisabled: true },
		{ svc: 'failed', running: false, cfgEn: 1, label: '运行异常', discDisabled: true, fault: '标定校验失败已关光' },
		{ svc: 'unknown', running: false, cfgEn: 1, label: '状态未知', discDisabled: true },
		{ svc: 'unknown', running: false, cfgEn: 0, label: '状态未知', discDisabled: true }
	];
	for (const c of stateCases) {
		currentOverview = {
			ok: c.svc !== 'unknown',
			running: c.running,
			service_state: c.svc,
			source: c.svc === 'running' ? 'snapshot' : 'unavailable',
			binary_available: true,
			config: { enabled: c.cfgEn, mode: 'gpon', policy_mode: 'transparent' },
			sysfs: { present: false, client_isolate: null, isolate_drops: 0, tx_drops: 0, rx_drops: 0 },
			snapshot: c.svc === 'running'
				? { running: true, diag: { '硬件就绪': true, '激光已开启': true }, status: { '制式编码': 'gpon', '激光状态': 'on', '激光状态已知': true } }
				: null,
			diag: c.svc === 'stopped' ? { '硬件就绪': true, '激光已开启': false } : null,
			status: c.svc === 'stopped' ? { '激光状态': 'off', '激光状态已知': true } : null,
			fault_error: c.fault || '',
			error: ''
		};
		await oltView.refreshOverview(true);
		assert.match(oltView.refs.hdrRunBadge.textContent, new RegExp(c.label), 'Header run badge must show ' + c.label);
		assert.equal(oltView.refs.discoverBtn.disabled, c.discDisabled, 'Discover button state for ' + c.svc);
		const { toggleBtn, applyBtn } = oltView.refs;
		assert.equal(toggleBtn.textContent, c.cfgEn ? '停止并禁用下联光口' : '开启', 'Toggle button label for ' + c.svc);
		if (c.svc === 'running') {
			assert.match(oltView.refs.hdrLaserBadge.textContent, /激光开启/);
		} else if (c.svc === 'stopped') {
			assert.match(oltView.refs.hdrLaserBadge.textContent, /激光关闭/);
		} else {
			assert.match(oltView.refs.hdrLaserBadge.textContent, /激光未知/);
		}
		if (c.fault) {
			assert.equal(oltView.refs.errBanner.style.display, '');
			assert.match(oltView.refs.errBanner.textContent, /标定校验失败已关光/);
		}
		if (c.cfgEn) {
			const savedOverview = currentOverview;
			assert.match(applyBtn.textContent, /保存并(应用|重试)/);
			assert.equal(toggleBtn.disabled, false);
			rpcCalls.length = 0;
			await toggleBtn.attr.click();
			assert.deepEqual(rpcCalls[0].args, [0, 'gpon', 'transparent'], 'Disable from ' + c.svc);
			assert.equal(toggleBtn.textContent, '开启');
			currentOverview = savedOverview;
			await oltView.refreshOverview(true);
			rpcCalls.length = 0;
			await applyBtn.attr.click();
			assert.deepEqual(rpcCalls[0].args, [1, 'gpon', 'transparent', ...authDefaults], 'Retry/apply from ' + c.svc);
		}
	}

	// Auth fields are conditional. Only the password input holds an unsaved secret.
	const auth = oltView.refs;
	const change = (el, value) => { el.value = value; el.trigger('change'); };
	change(auth.authMode, 'accept_any');
	assert.equal(auth.authMeRow.style.display, '');
	assert.equal(auth.authProfileRow.style.display, 'none');
	assert.equal(auth.authHint.style.display, '');
	change(auth.authMode, 'loid');
	change(auth.authMe, 'itu_256');
	change(auth.authProfile, 'custom');
	assert.equal(auth.loidRow.style.display, '');
	assert.equal(auth.passwordRow.style.display, 'none');
	change(auth.authMode, 'loid_pw');
	assert.equal(auth.passwordRow.style.display, '');
	rpcCalls.length = 0;
	auth.loid.value = 'x'.repeat(25);
	await oltView.applySettings(1);
	auth.loid.value = 'x'.repeat(24);
	auth.loidPassword.value = 'a\r';
	await oltView.applySettings(1);
	assert.equal(rpcCalls.length, 0);
	auth.loidPassword.value = 'q'.repeat(12);
	assert.equal('loid_password' in oltView.formState, false);
	await oltView.applySettings(1);
	assert.deepEqual(rpcCalls[0].args, [1, 'gpon', 'transparent', 'loid_pw', 'itu_256', 'custom',
		'x'.repeat(24), 'q'.repeat(12), 0]);
	assert.equal(auth.loidPassword.value, '');
	assert.equal(JSON.stringify(notices).includes('q'.repeat(12)), false);
	currentOverview.config = { ...currentOverview.config, auth_mode: 'loid_pw', auth_profile: 'custom',
		auth_me: 'auto', loid: 'saved-device', loid_password_set: true };
	await oltView.refreshOverview(true);
	assert.equal(auth.loid.value, 'saved-device');
	assert.equal(auth.loidPassword.value, '');
	assert.match(auth.loidPassword.placeholder, /••••/);
	change(auth.authMode, 'loid');
	assert.equal(auth.clearPasswordRow.style.display, '');
	auth.clearPassword.checked = true;
	rpcCalls.length = 0;
	await oltView.applySettings(1);
	assert.deepEqual(rpcCalls[0].args.slice(3), ['loid', 'auto', 'custom', 'saved-device', '', 1]);
	change(auth.authMode, 'loid_pw');
	change(auth.authProfile, 'custom');
	auth.loid.value = '';
	rpcCalls.length = 0;
	await auth.toggleBtn.attr.click();
	assert.deepEqual(rpcCalls[0].args, [0, 'gpon', 'transparent'], 'Invalid auth draft must not prevent stop');

	// A saved but unsuccessful start must remain reversible if the status read also fails.
	const submitted = [];
	const { oltView: offlineView } = makeDomEnv((spec, args) => {
		if (spec.method === 'olt_overview')
			return Promise.reject(new Error('暂时无法读取状态'));
		assert.equal(spec.method, 'olt_apply');
		submitted.push(args[0]);
		return { ok: false, config_saved: true, error: '无法确认运行状态' };
	}, []);
	offlineView.render(initial);
	await offlineView.refs.toggleBtn.attr.click();
	assert.equal(offlineView.refs.toggleBtn.textContent, '停止并禁用下联光口');
	await offlineView.refs.toggleBtn.attr.click();
	assert.deepEqual(submitted, [1, 0]);

	// Truthful post-submit reporting: when backend returns ok:true but refreshed overview is still 'starting'
	// (or 'configured'/'failed'), UI MUST NOT falsely announce '下联光口已开启' BEFORE runtime verification!
	const verifyNotices = [];
	const callOrder = [];
	let verifyOverview = {
		ok: true,
		running: true,
		service_state: 'starting',
		source: 'unavailable',
		binary_available: true,
		config: { enabled: 1, mode: 'gpon', policy_mode: 'transparent' },
		sysfs: { present: false, client_isolate: null, isolate_drops: 0, tx_drops: 0, rx_drops: 0 },
		snapshot: null,
		diag: null,
		status: null,
		fault_error: '',
		error: ''
	};
	const { oltView: verifyView } = makeDomEnv((spec) => {
		callOrder.push(spec.method);
		if (spec.method === 'olt_overview')
			return verifyOverview;
		if (spec.method === 'olt_apply')
			return { ok: true, config_saved: true, service_state: 'starting', runtime_verified: false };
		throw new Error('Unexpected call: ' + spec.method);
	}, verifyNotices);

	verifyView.render(await verifyView.load());
	callOrder.length = 0;
	verifyNotices.length = 0;
	await verifyView.applySettings(1);
	assert.deepEqual(callOrder, ['olt_apply', 'olt_overview'], 'applySettings must refresh overview before announcing result');
	assert.equal(verifyNotices.at(-1)[0], 'warning');
	assert.match(verifyNotices.at(-1)[1], /启动中/);
	assert.doesNotMatch(verifyNotices.at(-1)[1], /已开启/);

	// When refreshed state is 'configured' (not actually started), UI warns instead of claiming activation
	verifyOverview = Object.assign({}, verifyOverview, { running: false, service_state: 'configured' });
	verifyNotices.length = 0;
	await verifyView.applySettings(1);
	assert.equal(verifyNotices.at(-1)[0], 'warning');
	assert.match(verifyNotices.at(-1)[1], /已配置未启动/);
	assert.doesNotMatch(verifyNotices.at(-1)[1], /已开启/);

	// When refreshed state is 'failed', UI alerts error instead of claiming activation
	verifyOverview = Object.assign({}, verifyOverview, { running: false, service_state: 'failed', fault_error: '缺少标定文件' });
	verifyNotices.length = 0;
	await verifyView.applySettings(1);
	assert.equal(verifyNotices.at(-1)[0], 'error');
	assert.match(verifyNotices.at(-1)[1], /缺少标定文件/);
	assert.doesNotMatch(verifyNotices.at(-1)[1], /已开启/);
}

async function main() {
	runRpcdAndInitTests();
	await runFrontendTests();
	console.log('PASS: Mini-OLT UI rendering, rpcd/ubus allowlist, fttr_client_isolate sync, init zero-resident guard & XSS safety');
}

main().catch(err => {
	console.error(err);
	process.exitCode = 1;
});
