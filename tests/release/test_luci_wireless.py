# SPDX-License-Identifier: GPL-2.0-only
"""Verify LuCI wireless radio-only edit patch, prepare script safety and per-band/MLO guards."""
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "tools/g100s-17n3"
SCRIPT = TOOLS / "prepare-luci-wireless.sh"
PATCH = TOOLS / "luci-wireless-radio-edit.patch"
FEED_TARGET = ROOT / "feeds/luci/modules/luci-mod-network/htdocs/luci-static/resources/view/network/wireless.js"


def added_lines(patch_text):
    out = []
    for line in patch_text.splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            out.append(line[1:])
    return "\n".join(out)


def post_patch_hunks(patch_text):
    out = []
    for line in patch_text.splitlines():
        if line.startswith(("+++", "---", "@@")):
            continue
        if line.startswith(("+", " ")):
            out.append(line[1:])
    return "\n".join(out)


class LuciWirelessRadioEditTests(unittest.TestCase):
    def test_script_syntax_and_permissions(self):
        self.assertTrue(SCRIPT.is_file() and not SCRIPT.is_symlink())
        self.assertTrue(SCRIPT.stat().st_mode & stat.S_IXUSR, "prepare-luci-wireless.sh must be executable")
        res = subprocess.run(["sh", "-n", str(SCRIPT)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_script_refuses_missing_symlink_and_drifted_upstream(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            missing = tmp_path / "wireless.js"
            r_miss = subprocess.run([str(SCRIPT), str(missing)], capture_output=True, text=True)
            self.assertNotEqual(r_miss.returncode, 0)

            real = tmp_path / "real.js"
            real.write_text("/* drifted upstream */\n")
            sym = tmp_path / "sym.js"
            sym.symlink_to(real)
            r_sym = subprocess.run([str(SCRIPT), str(sym)], capture_output=True, text=True)
            self.assertNotEqual(r_sym.returncode, 0)

            r_drift = subprocess.run([str(SCRIPT), str(real)], capture_output=True, text=True)
            self.assertNotEqual(r_drift.returncode, 0)
            self.assertEqual(real.read_text(), "/* drifted upstream */\n")

    def test_patch_static_invariants_and_wifi_iface_isolation(self):
        patch_text = PATCH.read_text(encoding="utf-8")
        added = added_lines(patch_text)

        for marker in (
            "function has_active_mlo_on_radio(",
            "filterHTModesForBand:",
            "validateFreqValue:",
            "isValid:",
            "getValidationError:",
            "Edit radio settings",
            "Edit Radio",
            "编辑射频",
            "form.NamedSection, radioName, 'wifi-device'",
            "form.Flag, 'noscan'",
            "Array.from(btns).some(",
            "btns.forEach((btn, idx) => {",
        ):
            self.assertIn(marker, added, f"missing expected marker: {marker}")

        for forbidden in ("innerHTML", "outerHTML", "document.write", "http://", "https://"):
            self.assertNotIn(forbidden, added, f"forbidden token in patch: {forbidden}")

        # Radio-only modal branch must NEVER instantiate a wifi-iface SectionValue.
        hunks = post_patch_hunks(patch_text)
        branch_match = re.search(
            r"if \(uciSec && uciSec\['\.type'\] === 'wifi-device'\)(.*?)return network\.getWifiNetwork",
            hunks,
            re.S,
        )
        self.assertIsNotNone(branch_match, "wifi-device modal branch missing from patch")
        self.assertNotIn("'wifi-iface'", branch_match.group(1), "radio-only modal must never touch wifi-iface")

    def test_band_filter_and_mlo_validator_behavior_via_node(self):
        if not shutil.which("node"):
            self.skipTest("node is not installed")
        hunks = post_patch_hunks(PATCH.read_text(encoding="utf-8"))

        fn_mlo = re.search(r"function has_active_mlo_on_radio\(radioName\)\s*\{.*?\n\}", hunks, re.S)
        fn_filter = re.search(r"filterHTModesForBand:\s*function\(modeVal, bandVal\)\s*\{.*?\n\t\},", hunks, re.S)
        fn_val = re.search(r"validateFreqValue:\s*function\(section_id\)\s*\{.*?\n\t\},", hunks, re.S)
        self.assertIsNotNone(fn_mlo)
        self.assertIsNotNone(fn_filter)
        self.assertIsNotNone(fn_val)

        harness = f"""
'use strict';
const assert = require('node:assert/strict');
const L = {{
  env: {{ lang: 'zh_cn' }},
  toArray: v => Array.isArray(v) ? v : (v == null || v === '' ? [] : [v])
}};
const _ = s => s;
let ifaces = [
  {{ '.name': 'zte_wifi7_mlo', '.type': 'wifi-iface', device: ['radio0', 'radio1'], mlo: '1', disabled: '0' }}
];
const uci = {{ sections: (cfg, type) => (cfg === 'wireless' && type === 'wifi-iface') ? ifaces : [] }};

{fn_mlo.group(0)}

const obj = {{
  htmodes: {{
    n: ['HT20', '20 MHz', {{available:true}}, 'HT40', '40 MHz', {{available:true}}],
    ac: ['VHT20', '20 MHz', {{available:true}}, 'VHT80', '80 MHz', {{available:true}}],
    ax: ['HE20', '20 MHz', {{available:true}}, 'HE40', '40 MHz', {{available:true}}, 'HE80', '80 MHz', {{available:true}}, 'HE160', '160 MHz', {{available:true}}],
    be: ['EHT20', '20 MHz', {{available:true}}, 'EHT40', '40 MHz', {{available:true}}, 'EHT80', '80 MHz', {{available:true}}, 'EHT160', '160 MHz', {{available:true}}, 'EHT320', '320 MHz', {{available:true}}]
  }},
  curForm: ['EHT40', '2g', '6'],
  map: {{ findElement: () => ({{}}) }},
  cbid: sid => 'cbid.wireless.' + sid + '._freq',
  formvalue: function() {{ return this.curForm; }},
  {fn_filter.group(0)}
  {fn_val.group(0)}
}};

// 1. MLO detection handles UCI Array device lists cleanly
assert.equal(has_active_mlo_on_radio('radio0'), true);
assert.equal(has_active_mlo_on_radio('radio1'), true);
assert.equal(has_active_mlo_on_radio('radio2'), false);

// 2. Per-band width filtering blocks invalid 2.4G wide modes while keeping 5G intact
const be2g = obj.filterHTModesForBand('be', '2g').filter((_, i) => i % 3 === 0);
assert.deepEqual(be2g, ['EHT20', 'EHT40']);
const ax2g = obj.filterHTModesForBand('ax', '2g').filter((_, i) => i % 3 === 0);
assert.deepEqual(ax2g, ['HE20', 'HE40']);
const ac2g = obj.filterHTModesForBand('ac', '2g').filter((_, i) => i % 3 === 0);
assert.deepEqual(ac2g, []);
const be5g = obj.filterHTModesForBand('be', '5g').filter((_, i) => i % 3 === 0);
assert.deepEqual(be5g, ['EHT20', 'EHT40', 'EHT80', 'EHT160', 'EHT320']);

// 3. Validator blocks 2g EHT160 and non-EHT while MLO is active, accepts EHT20/EHT40
obj.curForm = ['EHT160', '2g', '6'];
assert.notEqual(obj.validateFreqValue('radio0'), '');
obj.curForm = ['HE40', '2g', '6'];
assert.notEqual(obj.validateFreqValue('radio0'), '');
obj.curForm = ['HT40', '2g', '6'];
assert.notEqual(obj.validateFreqValue('radio0'), '');
obj.curForm = ['EHT40', '2g', '6'];
assert.equal(obj.validateFreqValue('radio0'), '');
obj.curForm = ['EHT20', '2g', '6'];
assert.equal(obj.validateFreqValue('radio0'), '');
obj.curForm = ['EHT160', '5g', '44'];
assert.equal(obj.validateFreqValue('radio1'), '');

// 4. When MLO is disabled, non-EHT on 2g (e.g., HE40) is permitted
ifaces = [{{ '.name': 'zte_wifi7_mlo', '.type': 'wifi-iface', device: ['radio0', 'radio1'], mlo: '1', disabled: '1' }}];
assert.equal(has_active_mlo_on_radio('radio0'), false);
obj.curForm = ['HE40', '2g', '6'];
assert.equal(obj.validateFreqValue('radio0'), '');
obj.curForm = ['HE80', '2g', '6'];
assert.notEqual(obj.validateFreqValue('radio0'), '');
console.log('LUCI_WIRELESS_LOGIC_OK');
"""
        res = subprocess.run(["node", "-e", harness], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("LUCI_WIRELESS_LOGIC_OK", res.stdout)

    def test_real_feed_apply_and_idempotency_when_present(self):
        if not FEED_TARGET.is_file():
            return
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp) / "wireless.js"
            shutil.copy2(FEED_TARGET, copy)
            r1 = subprocess.run([str(SCRIPT), str(copy)], capture_output=True, text=True)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            r2 = subprocess.run([str(SCRIPT), str(copy)], capture_output=True, text=True)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            if shutil.which("node"):
                r3 = subprocess.run(["node", "--check", str(copy)], capture_output=True, text=True)
                self.assertEqual(r3.returncode, 0, r3.stderr)


if __name__ == "__main__":
    unittest.main()
