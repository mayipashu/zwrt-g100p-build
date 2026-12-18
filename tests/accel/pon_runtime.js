'use strict';
// Run real overview view methods with a fake clock and telemetry transport.
const assert = require('node:assert/strict');
const src = require('node:fs').readFileSync(require('node:path').resolve(__dirname,
	'../../package/zte/luci-app-zte-pon/htdocs/luci-static/resources/view/zte-pon/status.js'), 'utf8');
let now = 1, minioltCalls = 0, npuCalls = 0, fail = false, fttrPresent = true;
const minioltPayload = { oem_imported: true, fttr0: { gems: '256 257', rx_packets: 10, tx_packets: 20 } };
const api = {
	fmtNum: String,
	flagOn: v => v === true || v === 1 || v === '1' || v === 'true',
	async execNpuStatus() {
		npuCalls++;
		throw Error('overview status.js must not duplicate NPU offload polling');
	},
	async execMiniOltStatus() {
		minioltCalls++;
		if (fail) throw Error('denied');
		return minioltPayload;
	},
	async pollTelemetry() {
		return { engine: 'shm-seqlock-v4', fttr: { present: fttrPresent } };
	}
};
const document = { hidden: true };
const view = Function('view', 'api', 'document', 'Date', src)(
	{ extend: obj => obj }, api, document, { now: () => now });
view.patchDom = () => {};
(async () => {
	// Hidden tab must not poll runtime helpers.
	await view.pollOnce(false);
	assert.equal(minioltCalls, 0);
	assert.equal(npuCalls, 0);

	// Visible tab with fttr.present polls Mini-OLT status once, throttled to 15s.
	document.hidden = false;
	await view.pollOnce(false);
	assert.equal(minioltCalls, 1);
	assert.equal(npuCalls, 0);
	assert.deepEqual(view.minioltInfo, minioltPayload);

	now += 14000;
	await view.pollOnce(false);
	assert.equal(minioltCalls, 1);

	// After 15s, errors must clear cached minioltInfo cleanly.
	now += 1000;
	fail = true;
	await view.pollOnce(false);
	assert.equal(minioltCalls, 2);
	assert.equal(view.minioltInfo, null);

	// When fttr.present is false, Mini-OLT CLI helper must not be invoked.
	fail = false;
	fttrPresent = false;
	now += 20000;
	await view.pollOnce(false);
	assert.equal(minioltCalls, 2);
	assert.equal(view.minioltInfo, null);
	assert.equal(npuCalls, 0);

	console.log('PASS: PON overview runtime throttling, hidden-tab gating, Mini-OLT lifecycle and Single-Entry NPU isolation');
})().catch(err => { console.error(err); process.exitCode = 1; });
