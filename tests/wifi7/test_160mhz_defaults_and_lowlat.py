#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Always-on host unit tests for EHT160 background_radar safety guard, G100S/G100P Wi-Fi lowlat parity migration, hotplug guards, and SoC defaults."""
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
WIFI_MESH_96 = ROOT / "target/linux/zte/zx279133/base-files/etc/uci-defaults/96-g100s-wifi-mesh"
SR1010_DEFAULTS_98 = ROOT / "target/linux/zte/zx279133/base-files/etc/uci-defaults/98-sr1010-defaults"
LOWLAT_INIT = ROOT / "target/linux/zte/zx279133/base-files/etc/init.d/g100s-lowlat"
HOTPLUG_FW4 = ROOT / "target/linux/zte/zx279133/base-files/etc/hotplug.d/net/99-zte-wifi-fw4"
HOTPLUG_IEEE80211 = ROOT / "target/linux/zte/zx279133/base-files/etc/hotplug.d/ieee80211/99-g100s-lowlat"

MU_EDCA_V213 = {
    "he_mu_edca_ac_vo_aifsn": "2",
    "he_mu_edca_ac_vo_ecwmin": "3",
    "he_mu_edca_ac_vo_ecwmax": "4",
    "he_mu_edca_ac_vo_timer": "2",
    "he_mu_edca_ac_vi_aifsn": "3",
    "he_mu_edca_ac_vi_ecwmin": "4",
    "he_mu_edca_ac_vi_ecwmax": "5",
    "he_mu_edca_ac_vi_timer": "2",
    "he_mu_edca_ac_be_aifsn": "3",
    "he_mu_edca_ac_be_ecwmin": "4",
    "he_mu_edca_ac_be_ecwmax": "7",
    "he_mu_edca_ac_be_timer": "2",
    "he_mu_edca_ac_bk_aifsn": "15",
    "he_mu_edca_ac_bk_ecwmin": "6",
    "he_mu_edca_ac_bk_ecwmax": "9",
    "he_mu_edca_ac_bk_timer": "8",
}

MU_EDCA_V212 = {
    "he_mu_edca_ac_vo_aifsn": "2",
    "he_mu_edca_ac_vo_ecwmin": "3",
    "he_mu_edca_ac_vo_ecwmax": "4",
    "he_mu_edca_ac_vo_timer": "4",
    "he_mu_edca_ac_vi_aifsn": "3",
    "he_mu_edca_ac_vi_ecwmin": "4",
    "he_mu_edca_ac_vi_ecwmax": "5",
    "he_mu_edca_ac_vi_timer": "4",
    "he_mu_edca_ac_be_aifsn": "6",
    "he_mu_edca_ac_be_ecwmin": "5",
    "he_mu_edca_ac_be_ecwmax": "7",
    "he_mu_edca_ac_be_timer": "8",
    "he_mu_edca_ac_bk_aifsn": "15",
    "he_mu_edca_ac_bk_ecwmin": "6",
    "he_mu_edca_ac_bk_ecwmax": "9",
    "he_mu_edca_ac_bk_timer": "8",
}

MU_EDCA_V20 = {
    "he_mu_edca_ac_vo_aifsn": "5",
    "he_mu_edca_ac_vo_ecwmin": "5",
    "he_mu_edca_ac_vo_ecwmax": "7",
    "he_mu_edca_ac_vo_timer": "8",
    "he_mu_edca_ac_vi_aifsn": "5",
    "he_mu_edca_ac_vi_ecwmin": "5",
    "he_mu_edca_ac_vi_ecwmax": "7",
    "he_mu_edca_ac_vi_timer": "8",
    "he_mu_edca_ac_be_aifsn": "8",
    "he_mu_edca_ac_be_ecwmin": "4",
    "he_mu_edca_ac_be_ecwmax": "10",
    "he_mu_edca_ac_be_timer": "8",
    "he_mu_edca_ac_bk_aifsn": "15",
    "he_mu_edca_ac_bk_ecwmin": "5",
    "he_mu_edca_ac_bk_ecwmax": "10",
    "he_mu_edca_ac_bk_timer": "8",
}


def mu_edca_for(radio: str, profile: dict) -> dict:
    return {f"wireless.{radio}.{k}": v for k, v in profile.items()}


class Wifi160DefaultsAndLowlatTests(unittest.TestCase):
    def make_mock_uci_env(self, initial_kv: dict, prefix: str = "uci-mock-"):
        tmp = tempfile.TemporaryDirectory(prefix=prefix)
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        (root / "bin").mkdir(parents=True, exist_ok=True)

        state = root / "uci_state.txt"
        commit_log = root / "uci_commits.log"
        commit_log.write_text("", encoding="utf-8")

        def write_state(kv: dict):
            state.write_text("".join(f"{k}={v}\n" for k, v in kv.items()), encoding="utf-8")

        def read_state() -> dict:
            out = {}
            for line in state.read_text(encoding="utf-8").splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    out[k] = v
            return out

        write_state(initial_kv)

        uci_bin = root / "bin/uci"
        uci_bin.write_text(
            f"""#!/bin/sh
STATE="{state}"
CLOG="{commit_log}"
CFG_DIR=""
while [ $# -gt 0 ]; do
    case "$1" in
    -q|-s|-X) shift ;;
    -c) CFG_DIR="$2"; shift 2 ;;
    -C|-t) shift 2 ;;
    *) break ;;
    esac
done
# Keep usteer edits staged until commit changes the file compared with ROM.
STAGE="{root}/tmp/.uci/usteer"
case "$1:$2" in
    set:usteer.*)
        [ -e "$STAGE" ] || cp "$STATE" "$STAGE" || exit 1
        STATE="$STAGE"
        ;;
    get:usteer.*)
        [ ! -s "$STAGE" ] || STATE="$STAGE"
        ;;
esac
case "$1" in
    show)
        case "$2" in
        snapshot.*)
            sec="${{2#snapshot.}}"
            awk -F= -v p="wireless.$sec" '
                $1 == p {{ print "snapshot." substr($0, 10) }}
                index($1, p ".") == 1 {{
                    k = substr($1, 10)
                    v = substr($0, length($1) + 2)
                    gsub(/\\x27/, "\\x27\\\\\\x27\\x27", v)
                    print "snapshot." k "=\\x27" v "\\x27"
                }}
            ' "$STATE"
            ;;
        *)
            grep "^$2\\." "$STATE" 2>/dev/null || true
            ;;
        esac
        ;;
    get)
        [ "$2" = "${{UCI_FAIL_GET:-}}" ] && exit 1
        awk -F= -v k="$2" '$1==k {{val=substr($0, length(k)+2)}} END {{if (val!="") print val}}' "$STATE"
        ;;
    set)
        key="${{2%%=*}}"
        val="${{2#*=}}"
        [ "$key" = "${{UCI_FAIL_SET:-}}" ] && exit 1
        [ "$key" = "${{UCI_DROP_SET:-}}" ] && exit 0
        awk -F= -v k="$key" '$1!=k' "$STATE" > "$STATE.tmp"
        printf '%s=%s\\n' "$key" "$val" >> "$STATE.tmp"
        mv "$STATE.tmp" "$STATE"
        ;;
    add_list)
        key="${{2%%=*}}"
        val="${{2#*=}}"
        cur="$(awk -F= -v k="$key" '$1==k {{val=substr($0, length(k)+2)}} END {{if (val!="") print val}}' "$STATE")"
        awk -F= -v k="$key" '$1!=k' "$STATE" > "$STATE.tmp"
        if [ -n "$cur" ]; then
            printf '%s=%s %s\\n' "$key" "$cur" "$val" >> "$STATE.tmp"
        else
            printf '%s=%s\\n' "$key" "$val" >> "$STATE.tmp"
        fi
        mv "$STATE.tmp" "$STATE"
        ;;
    commit)
        if [ -n "${{UCI_FAIL_COMMIT:-}}" ] && [ "${{2:-all}}" = "$UCI_FAIL_COMMIT" ]; then
            exit 1
        fi
        if [ "$2" = usteer ]; then
            grep '^usteer\\.' "$STAGE" > "{root}/etc/config/usteer" || exit 1
            mv "$STAGE" "$STATE" || exit 1
        fi
        printf '%s\\n' "${{2:-all}}" >> "$CLOG"
        exit 0
        ;;
    revert)
        [ "$2" != usteer ] || rm -f "$STAGE"
        printf '%s\\n' "$2" >> "$CLOG.reverts"
        exit 0
        ;;
esac
""",
            encoding="utf-8",
        )
        uci_bin.chmod(0o755)
        env = dict(os.environ, PATH=f"{root / 'bin'}:{os.environ['PATH']}")
        return root, env, read_state, write_state, commit_log

    def make_96_mesh_env(
        self,
        wireless_kv: dict,
        modes: str = "EHT160",
        board: str = "g100s-17n3",
        staged: bool = False,
        create_wireless_file: bool = True,
    ):
        root, env, read_state, write_state, commit_log = self.make_mock_uci_env(
            wireless_kv, prefix="mesh96-"
        )
        for sub in ("etc/config", "proc/device-tree", "tmp/.uci"):
            (root / sub).mkdir(parents=True, exist_ok=True)
        (root / "proc/device-tree/compatible").write_bytes(
            f"zte,{board}\0zte,zx279133\0".encode("utf-8")
        )
        if create_wireless_file:
            (root / "etc/config/wireless").write_text("config wifi-device 'radio0'\n", encoding="utf-8")
        if staged:
            (root / "tmp/.uci/wireless").write_text("pending\n", encoding="utf-8")
        (root / "etc/board.json").write_text("{}\n", encoding="utf-8")
        (root / "phy").write_text("test/phy\n", encoding="utf-8")
        (root / "modes").write_text(modes + "\n", encoding="utf-8")

        jf_bin = root / "bin/jsonfilter"
        jf_bin.write_text(
            '#!/bin/sh\ncase "$4" in *.path) cat ./phy;; *) cat ./modes;; esac\n',
            encoding="utf-8",
        )
        jf_bin.chmod(0o755)

        jshn = root / "usr/share/libubox/jshn.sh"
        jshn.parent.mkdir(parents=True)
        jshn.write_text(
            """json_load() {
    result=$(printf '%s' "$1" | python3 -c '
import json, sys
obj = json.load(sys.stdin)
print(json.dumps(obj.get("ok")))
' 2>/dev/null)
}
json_get_type() {
    [ "$2" = ok ] || return 1
    case "$result" in true|false) export "$1=boolean";; *) export "$1=string";; esac
}
json_get_var() {
    [ "$2" = ok ] || return 1
    case "$result" in true) export "$1=1";; *) export "$1=0";; esac
}
""", encoding="utf-8",
        )

        # Rust owns all AP + digest writes. This boundary stub only records dispatch.
        helper = root / "bin/zte-wifi7"
        helper.write_text(
            '#!/bin/sh\nprintf "%s\\n" "$*" >> ./wifi7.calls\n'
            'printf "%s\\n" "$MIGRATE_REPLY"\nexit "${MIGRATE_RC:-0}"\n',
            encoding="utf-8",
        )
        helper.chmod(0o755)
        env["MIGRATE_REPLY"] = '{"ok":true,"error":""}'

        script = WIFI_MESH_96.read_text(encoding="utf-8")
        script = script.replace("/usr/share/libubox/jshn.sh", "./usr/share/libubox/jshn.sh")
        # Rewrite /rom/etc/... once, not as /rom./etc/...
        script = re.sub(r"/(?:etc|rom|sys|proc|sbin|tmp|var/run)/", r".\g<0>", script)

        def run_with_rc(extra_env=None):
            run_env = dict(env)
            if extra_env:
                run_env.update(extra_env)
            proc = subprocess.run(["sh", "-c", script], cwd=root, env=run_env, check=False, timeout=8)
            return proc.returncode, read_state()

        def run_once():
            rc, st = run_with_rc()
            self.assertEqual(rc, 0, f"96-g100s-wifi-mesh exited with rc={rc}")
            return st

        return run_once, read_state, write_state, commit_log, root, run_with_rc

    def install_mlo_backup(self, root: Path, kv: dict, owner_override: str = None, tamper_manifest: bool = False):
        shown_lines = []
        prefix = "wireless.zte_wifi7_mlo"
        for k, v in kv.items():
            if k == prefix:
                shown_lines.append(f"snapshot.zte_wifi7_mlo={v}")
            elif k.startswith(prefix + "."):
                shown_lines.append(f"snapshot.{k[len('wireless.'):]}='{v}'")
        shown_bytes = ("\n".join(shown_lines) + "\n").encode("utf-8")
        owner_hex = owner_override or hashlib.sha256(shown_bytes).hexdigest()
        bdir = root / "etc/config/.zte-wifi7-original"
        bdir.mkdir(parents=True, exist_ok=True)
        files = {
            "original": b"config wifi-device 'radio0'\n",
            "aps": b"config wifi-iface 'default_radio0'\nconfig wifi-iface 'default_radio1'\n",
            "enabled": (hashlib.sha256(b"enabled-wireless").hexdigest() + "\n").encode("utf-8"),
            "owner": (owner_hex + "\n").encode("utf-8"),
        }
        for name, data in files.items():
            (bdir / name).write_bytes(data)
        manifest = "".join(
            f"{hashlib.sha256(files[name]).hexdigest()}  {name}\n"
            for name in ("original", "aps", "enabled", "owner")
        )
        if tamper_manifest:
            manifest = "0" * 64 + "  original\n"
        (bdir / "manifest").write_text(manifest, encoding="utf-8")
        return bdir, owner_hex

    def run_96_mesh(self, wireless_kv: dict, modes: str = "EHT160", board: str = "g100s-17n3"):
        run_once, _, _, _, _, _ = self.make_96_mesh_env(wireless_kv, modes=modes, board=board)
        return run_once()

    def factory_wireless(self):
        return {
            "wireless.radio0": "wifi-device",
            "wireless.radio0.type": "mac80211",
            "wireless.radio0.band": "2g",
            "wireless.radio0.channel": "1",
            "wireless.radio0.path": "test/phy",
            "wireless.radio0.htmode": "EHT20",
            "wireless.default_radio0": "wifi-iface",
            "wireless.default_radio0.device": "radio0",
            "wireless.default_radio0.mode": "ap",
            "wireless.default_radio0.ssid": "OpenWrt",
            "wireless.default_radio0.encryption": "none",
            "wireless.default_radio0.disabled": "1",
            "wireless.radio1": "wifi-device",
            "wireless.radio1.type": "mac80211",
            "wireless.radio1.band": "5g",
            "wireless.radio1.channel": "36",
            "wireless.radio1.path": "test/phy",
            "wireless.radio1.htmode": "EHT80",
            "wireless.default_radio1": "wifi-iface",
            "wireless.default_radio1.device": "radio1",
            "wireless.default_radio1.mode": "ap",
            "wireless.default_radio1.ssid": "OpenWrt",
            "wireless.default_radio1.encryption": "none",
            "wireless.default_radio1.disabled": "1",
        }

    def assert_mu_edca_monotonic_and_legal(self, out: dict, radio: str, label: str = ""):
        for ac in ("vo", "vi", "be", "bk"):
            aifsn = int(out[f"wireless.{radio}.he_mu_edca_ac_{ac}_aifsn"])
            ecwmin = int(out[f"wireless.{radio}.he_mu_edca_ac_{ac}_ecwmin"])
            ecwmax = int(out[f"wireless.{radio}.he_mu_edca_ac_{ac}_ecwmax"])
            timer = int(out[f"wireless.{radio}.he_mu_edca_ac_{ac}_timer"])
            self.assertTrue(2 <= aifsn <= 15, f"{label} {radio} {ac} aifsn={aifsn}")
            self.assertTrue(0 <= ecwmin <= ecwmax <= 15, f"{label} {radio} {ac} ecw={ecwmin}/{ecwmax}")
            self.assertTrue(1 <= timer <= 255, f"{label} {radio} {ac} timer={timer}")

        for field in ("aifsn", "ecwmin", "timer"):
            vals = [int(out[f"wireless.{radio}.he_mu_edca_ac_{ac}_{field}"]) for ac in ("vo", "vi", "be", "bk")]
            self.assertEqual(vals, sorted(vals), f"{label} {radio} non-monotonic {field}: {vals}")
        for field in ("aifsn", "ecwmin"):
            vals = [int(out[f"wireless.{radio}.he_mu_edca_ac_{ac}_{field}"]) for ac in ("vo", "vi", "be", "bk")]
            self.assertTrue(vals[0] < vals[1] <= vals[2] < vals[3], f"{label} {radio} {field}: {vals}")
        ecwmax_vals = [int(out[f"wireless.{radio}.he_mu_edca_ac_{ac}_ecwmax"]) for ac in ("vo", "vi", "be", "bk")]
        self.assertTrue(
            ecwmax_vals[0] < ecwmax_vals[1] < ecwmax_vals[2] < ecwmax_vals[3],
            f"{label} {radio} ecwmax: {ecwmax_vals}",
        )

    def test_eht160_keeps_background_radar_unset_for_cn_dfs_boot_safety(self):
        # CN has zero non-DFS 160 MHz channels; enabling background_radar on ch36 EHT160
        # hits hostapd dfs.c:960 (dfs_set_valid_channel skip_radar=1 -> NULL) and
        # mt7996/main.c:2664-2671 (primary ch36 lacks IEEE80211_CHAN_RADAR), aborting 5 GHz AP startup.
        out = self.run_96_mesh(self.factory_wireless())
        self.assertEqual(out.get("wireless.radio1.htmode"), "EHT160")
        self.assertNotIn("wireless.radio1.background_radar", out)
        self.assertNotIn("wireless.radio0.background_radar", out)
        self.assertEqual(out.get("system.@system[0].g100s_wifi_mesh_init"), "1")

    def test_non_eht160_does_not_enable_background_radar(self):
        out = self.run_96_mesh(self.factory_wireless(), modes="EHT80")
        self.assertEqual(out.get("wireless.radio1.htmode"), "EHT80")
        self.assertNotIn("wireless.radio1.background_radar", out)

    def test_scripts_mode_0755_and_sh_syntax(self):
        for script in (WIFI_MESH_96, SR1010_DEFAULTS_98, HOTPLUG_IEEE80211, LOWLAT_INIT, HOTPLUG_FW4):
            self.assertEqual(stat.S_IMODE(script.stat().st_mode), 0o755, str(script))
            subprocess.run(["sh", "-n", str(script)], check=True)

    def test_fresh_install_applies_lowlat_parity_defaults_on_both_g100_boards(self):
        for board in ("g100s-17n3", "g100p-17n3-256m", "g100p-17n6"):
            out = self.run_96_mesh(self.factory_wireless(), board=board)
            self.assertEqual(out.get("wireless.radio1.htmode"), "EHT160", board)
            self.assertEqual(out.get("wireless.radio1.country"), "CN", board)
            self.assertEqual(out.get("wireless.radio0.country"), "CN", board)
            self.assertNotIn("wireless.radio1.background_radar", out)
            self.assertNotIn("wireless.radio0.background_radar", out)
            for idx in (0, 1):
                self.assertEqual(out.get(f"wireless.default_radio{idx}.ssid"), "ZWRT", board)
                self.assertEqual(out.get(f"wireless.default_radio{idx}.encryption"), "none", board)
                self.assertEqual(out.get(f"wireless.default_radio{idx}.disabled"), "0", board)
                self.assertEqual(out.get(f"wireless.default_radio{idx}.ieee80211k"), "1", board)
                self.assertEqual(out.get(f"wireless.default_radio{idx}.bss_transition"), "1", board)
            self.assertEqual(out.get("system.@system[0].g100s_wifi_mesh_init"), "1", board)
            self.assertEqual(out.get("system.@system[0].g100s_wifi_lowlat_v213"), "1", board)

            # Both 5G (radio1) and 2.4G (radio0) receive v2.1.3 MU-EDCA & he_twt_responder=0
            for radio in ("radio0", "radio1"):
                for key, expected in mu_edca_for(radio, MU_EDCA_V213).items():
                    self.assertEqual(out.get(key), expected, f"{board}: {key}")
                self.assertIn("he_twt_responder=0", out.get(f"wireless.{radio}.hostapd_options", "").split())
                self.assert_mu_edca_monotonic_and_legal(out, radio, board)

            # Only 5G radio1 receives tx_burst=0 and vht_txop_ps=0
            self.assertEqual(out.get("wireless.radio1.tx_burst"), "0", board)
            self.assertEqual(out.get("wireless.radio1.vht_txop_ps"), "0", board)
            self.assertNotIn("wireless.radio0.tx_burst", out)
            self.assertNotIn("wireless.radio0.vht_txop_ps", out)

            # 5G AP default_radio1 gets dtim_period=1 & uapsd=0; 2.4G default_radio0 remains unset
            self.assertEqual(out.get("wireless.default_radio1.dtim_period"), "1", board)
            self.assertEqual(out.get("wireless.default_radio1.uapsd"), "0", board)
            self.assertNotIn("wireless.default_radio0.dtim_period", out)
            self.assertNotIn("wireless.default_radio0.uapsd", out)

        # Fresh G100P-17N6 where 09-zte-mt76-mac pre-seeded country=CN + disabled=0 on radios
        kv_17n6 = self.factory_wireless()
        kv_17n6.update(
            {
                "wireless.radio0.zte_defaults_seeded": "1",
                "wireless.radio0.country": "CN",
                "wireless.radio0.disabled": "0",
                "wireless.radio0.htmode": "HE40",
                "wireless.radio1.zte_defaults_seeded": "1",
                "wireless.radio1.country": "CN",
                "wireless.radio1.disabled": "0",
                "wireless.radio1.htmode": "HE160",
            }
        )
        out_17n6 = self.run_96_mesh(kv_17n6, board="g100p-17n6")
        for idx in (0, 1):
            self.assertEqual(out_17n6.get(f"wireless.default_radio{idx}.ssid"), "ZWRT")
            self.assertEqual(out_17n6.get(f"wireless.default_radio{idx}.encryption"), "none")
            self.assertEqual(out_17n6.get(f"wireless.default_radio{idx}.disabled"), "0")

        # Preserved sysupgrade where user explicitly kept Wi-Fi disabled must NEVER be auto-enabled
        kv_disabled = self.factory_wireless()
        kv_disabled.update(
            {
                "system.@system[0].g100s_wifi_mesh_init": "1",
                "wireless.radio0.disabled": "1",
                "wireless.radio1.disabled": "1",
                "wireless.default_radio0.ssid": "OpenWrt",
                "wireless.default_radio0.disabled": "1",
                "wireless.default_radio1.ssid": "OpenWrt",
                "wireless.default_radio1.disabled": "1",
            }
        )
        out_disabled = self.run_96_mesh(kv_disabled)
        for idx in (0, 1):
            self.assertEqual(out_disabled.get(f"wireless.radio{idx}.disabled"), "1")
            self.assertEqual(out_disabled.get(f"wireless.default_radio{idx}.disabled"), "1")
            self.assertEqual(out_disabled.get(f"wireless.default_radio{idx}.ssid"), "OpenWrt")

    def test_managed_mlo_stamp_requires_success_and_is_independent_of_old_stamps(self):
        kv = {
            "system.@system[0].g100s_wifi_mesh_init": "1",
            "system.@system[0].g100s_wifi_lowlat_v213": "1",
            "wireless.zte_wifi7_mlo.zte_owner": "zte-wifi7-v2",
        }
        stamp = "system.@system[0].g100s_wifi_mlo_lowlat_v221"
        run, _, _, _, root, run_with_rc = self.make_96_mesh_env(kv)
        calls = root / "wifi7.calls"
        failures = [
            {"MIGRATE_RC": "1"},
            {"MIGRATE_REPLY": '{"ok":false,"error":"unknown command"}'},
            {"MIGRATE_REPLY": '{"ok":"true"}'},
            {"MIGRATE_REPLY": '{"nested":{"ok":true}}'},
            {"MIGRATE_REPLY": "invalid"},
            {"MIGRATE_REPLY": ""},
        ]
        for case in failures:
            with self.subTest(case=case):
                rc, failed = run_with_rc(case)
                self.assertNotEqual(rc, 0)
                self.assertNotIn(stamp, failed)
        self.assertEqual(run()[stamp], "1")
        self.assertEqual(run()[stamp], "1")
        self.assertEqual(calls.read_text().splitlines(), ["migrate-lowlat"] * (len(failures) + 1))

    def test_smooth_upgrade_from_v212_and_legacy_v20_profiles(self):
        # 1. Config-preserving upgrade from v2.1.2 (radio1 had 6/5/7/8 & VO/VI timer=4; radio0 unset;
        #    secondary 5G AP and existing zte_wifi7_mlo lacked dtim_period/uapsd; radio1 had existing hostapd_options).
        kv = self.factory_wireless()
        kv.update(mu_edca_for("radio1", MU_EDCA_V212))
        kv.update(
            {
                "system.@system[0].g100s_wifi_mesh_init": "1",
                "system.@system[0].g100s_wifi_lowlat_v212": "1",
                "wireless.radio1.hostapd_options": "foo=1",
                "wireless.default_radio1.dtim_period": "1",
                "wireless.default_radio1.uapsd": "0",
                "wireless.guest_5g": "wifi-iface",
                "wireless.guest_5g.device": "radio1",
                "wireless.guest_5g.mode": "ap",
                "wireless.guest_5g.ssid": "Guest5G",
                "wireless.zte_wifi7_mlo": "wifi-iface",
                "wireless.zte_wifi7_mlo.zte_owner": "zte-wifi7-v2",
                "wireless.zte_wifi7_mlo.ifname": "zte-mld0",
                "wireless.zte_wifi7_mlo.device": "radio0 radio1",
                "wireless.zte_wifi7_mlo.mode": "ap",
                "wireless.zte_wifi7_mlo.mlo": "1",
                "wireless.zte_wifi7_mlo.ssid": "HomeMLO",
            }
        )
        run_once, _, _, _, root, _ = self.make_96_mesh_env(kv)
        bdir, _ = self.install_mlo_backup(root, kv)
        backup = {p.name: p.read_bytes() for p in bdir.iterdir()}
        out = run_once()
        self.assertEqual(out.get("system.@system[0].g100s_wifi_lowlat_v213"), "1")
        for radio in ("radio0", "radio1"):
            for key, expected in mu_edca_for(radio, MU_EDCA_V213).items():
                self.assertEqual(out.get(key), expected, key)
            self.assert_mu_edca_monotonic_and_legal(out, radio, "v212-upgrade")
        self.assertEqual(out.get("wireless.radio1.hostapd_options"), "foo=1 he_twt_responder=0")
        self.assertEqual(out.get("wireless.radio0.hostapd_options"), "he_twt_responder=0")
        self.assertEqual(out.get("wireless.radio1.tx_burst"), "0")
        self.assertEqual(out.get("wireless.radio1.vht_txop_ps"), "0")
        self.assertEqual(out.get("wireless.guest_5g.dtim_period"), "1")
        self.assertEqual(out.get("wireless.guest_5g.uapsd"), "0")
        # Even a verified, managed section belongs to the Wi-Fi 7 engine.
        for state in (out, run_once()):
            self.assertEqual(
                {k: v for k, v in state.items() if k.startswith("wireless.zte_wifi7_mlo")},
                {k: v for k, v in kv.items() if k.startswith("wireless.zte_wifi7_mlo")},
            )
            self.assertEqual({p.name: p.read_bytes() for p in bdir.iterdir()}, backup)

        # 2. Config-preserving upgrade from v1.5.0 (g100s_wifi_mesh_init=1, no v212 sentinel,
        #    no he_mu_edca/hostapd_options/dtim_period/uapsd, active user SSID/key/channel/country)
        kv_v150 = self.factory_wireless()
        kv_v150.update(
            {
                "system.@system[0].g100s_wifi_mesh_init": "1",
                "wireless.radio0.country": "CN",
                "wireless.radio0.channel": "6",
                "wireless.radio1.country": "CN",
                "wireless.radio1.channel": "149",
                "wireless.radio1.htmode": "EHT160",
                "wireless.default_radio0.ssid": "HomeV150",
                "wireless.default_radio0.key": "secret1234",
                "wireless.default_radio0.encryption": "sae-mixed",
                "wireless.default_radio0.disabled": "0",
                "wireless.default_radio1.ssid": "HomeV150",
                "wireless.default_radio1.key": "secret1234",
                "wireless.default_radio1.encryption": "sae-mixed",
                "wireless.default_radio1.disabled": "0",
            }
        )
        out_v150 = self.run_96_mesh(kv_v150)
        self.assertEqual(out_v150.get("system.@system[0].g100s_wifi_lowlat_v213"), "1")
        self.assertEqual(out_v150.get("wireless.default_radio1.ssid"), "HomeV150")
        self.assertEqual(out_v150.get("wireless.default_radio1.key"), "secret1234")
        self.assertEqual(out_v150.get("wireless.radio1.channel"), "149")
        for radio in ("radio0", "radio1"):
            for key, expected in mu_edca_for(radio, MU_EDCA_V213).items():
                self.assertEqual(out_v150.get(key), expected, f"v150-upgrade {key}")
            self.assertEqual(out_v150.get(f"wireless.{radio}.hostapd_options"), "he_twt_responder=0")
        self.assertEqual(out_v150.get("wireless.radio1.tx_burst"), "0")
        self.assertEqual(out_v150.get("wireless.radio1.vht_txop_ps"), "0")
        self.assertEqual(out_v150.get("wireless.default_radio1.dtim_period"), "1")
        self.assertEqual(out_v150.get("wireless.default_radio1.uapsd"), "0")
        self.assertNotIn("wireless.default_radio0.dtim_period", out_v150)
        self.assertNotIn("wireless.default_radio0.uapsd", out_v150)

        # 3. Materialized full v2.0/v2.1 legacy MU-EDCA profile smoothly upgrades to v2.1.3
        kv_v20 = self.factory_wireless()
        kv_v20.update(mu_edca_for("radio0", MU_EDCA_V20))
        kv_v20.update(mu_edca_for("radio1", MU_EDCA_V20))
        kv_v20["system.@system[0].g100s_wifi_mesh_init"] = "1"
        out_v20 = self.run_96_mesh(kv_v20)
        for radio in ("radio0", "radio1"):
            for key, expected in mu_edca_for(radio, MU_EDCA_V213).items():
                self.assertEqual(out_v20.get(key), expected, f"v20-upgrade {key}")

    def test_sysupgrade_preserves_every_explicit_user_override(self):
        # User customized MU-EDCA, he_twt_responder=1, existing he_twt_responder=0, tx_burst,
        # vht_txop_ps, dtim_period, uapsd, uapsd_advertisement_enabled, country, htmode, txpower.
        kv = self.factory_wireless()
        kv.update(mu_edca_for("radio1", MU_EDCA_V212))
        kv.update(
            {
                "system.@system[0].g100s_wifi_mesh_init": "1",
                "system.@system[0].g100s_wifi_lowlat_v212": "1",
                "wireless.radio1.country": "US",
                "wireless.radio1.htmode": "EHT80",
                "wireless.radio1.txpower": "20",
                "wireless.radio1.hostapd_options": "foo=1 he_twt_responder=1",
                "wireless.radio0.hostapd_options": "he_twt_responder=0",
                "wireless.radio1.tx_burst": "1.5",
                "wireless.radio1.vht_txop_ps": "1",
                "wireless.radio1.he_mu_edca_ac_vo_timer": "16",
                "wireless.radio1.he_mu_edca_ac_be_aifsn": "8",
                "wireless.radio1.he_mu_edca_ac_be_timer": "32",
                "wireless.radio0.he_mu_edca_ac_be_ecwmax": "10",
                "wireless.default_radio1.ssid": "MyHome5G",
                "wireless.default_radio1.disabled": "0",
                "wireless.default_radio1.dtim_period": "3",
                "wireless.default_radio1.uapsd": "1",
            }
        )
        out = self.run_96_mesh(kv)

        # Every user override must be preserved verbatim
        self.assertEqual(out["wireless.radio1.country"], "US")
        self.assertEqual(out["wireless.radio1.htmode"], "EHT80")
        self.assertEqual(out["wireless.radio1.txpower"], "20")
        self.assertEqual(out["wireless.radio1.hostapd_options"], "foo=1 he_twt_responder=1")
        self.assertEqual(out["wireless.radio0.hostapd_options"], "he_twt_responder=0")
        self.assertEqual(out["wireless.radio1.tx_burst"], "1.5")
        self.assertEqual(out["wireless.radio1.vht_txop_ps"], "1")
        self.assertEqual(out["wireless.radio1.he_mu_edca_ac_vo_timer"], "16")
        self.assertEqual(out["wireless.radio1.he_mu_edca_ac_be_aifsn"], "8")
        self.assertEqual(out["wireless.radio1.he_mu_edca_ac_be_timer"], "32")
        self.assertEqual(out["wireless.radio0.he_mu_edca_ac_be_ecwmax"], "10")
        self.assertEqual(out["wireless.default_radio1.ssid"], "MyHome5G")
        self.assertEqual(out["wireless.default_radio1.disabled"], "0")
        self.assertEqual(out["wireless.default_radio1.dtim_period"], "3")
        self.assertEqual(out["wireless.default_radio1.uapsd"], "1")
        self.assertNotIn("wireless.radio1.background_radar", out)
        self.assertEqual(out.get("system.@system[0].g100s_wifi_lowlat_v213"), "1")

        # Partial/custom MU-EDCA profile on radio1 must NOT rewrite ANY explicit option
        # (even fields like vi_timer=4 / be_ecwmin=5 that happen to match v2.1.2); unset keys on radio0 filled.
        self.assertEqual(out["wireless.radio1.he_mu_edca_ac_vi_timer"], "4")
        self.assertEqual(out["wireless.radio1.he_mu_edca_ac_be_ecwmin"], "5")
        for key, expected in mu_edca_for("radio0", MU_EDCA_V213).items():
            if key == "wireless.radio0.he_mu_edca_ac_be_ecwmax":
                continue
            self.assertEqual(out.get(key), expected, key)

        # Manually tuned MU-EDCA containing values that appeared in legacy profiles (BE AIFSN=6,
        # VO timer=4, VI timer=4, BE timer=8) must NEVER be rewritten; only absent fields are filled.
        kv_manual = self.factory_wireless()
        kv_manual.update(
            {
                "system.@system[0].g100s_wifi_mesh_init": "1",
                "wireless.radio1.he_mu_edca_ac_be_aifsn": "6",
                "wireless.radio1.he_mu_edca_ac_vo_timer": "4",
                "wireless.radio1.he_mu_edca_ac_vi_timer": "4",
                "wireless.radio1.he_mu_edca_ac_be_timer": "8",
            }
        )
        out_manual = self.run_96_mesh(kv_manual)
        self.assertEqual(out_manual["wireless.radio1.he_mu_edca_ac_be_aifsn"], "6")
        self.assertEqual(out_manual["wireless.radio1.he_mu_edca_ac_vo_timer"], "4")
        self.assertEqual(out_manual["wireless.radio1.he_mu_edca_ac_vi_timer"], "4")
        self.assertEqual(out_manual["wireless.radio1.he_mu_edca_ac_be_timer"], "8")
        # Absent fields on radio1 are still populated
        self.assertEqual(out_manual["wireless.radio1.he_mu_edca_ac_vo_aifsn"], "2")
        self.assertEqual(out_manual["wireless.radio1.he_mu_edca_ac_bk_timer"], "8")

        # Canonical aliases uapsd_advertisement_enabled='1' and tx_queue_data2_burst='2.5' respected
        kv_alias = self.factory_wireless()
        kv_alias.update(
            {
                "system.@system[0].g100s_wifi_mesh_init": "1",
                "wireless.radio1.tx_queue_data2_burst": "2.5",
                "wireless.default_radio1.uapsd_advertisement_enabled": "1",
            }
        )
        out_alias = self.run_96_mesh(kv_alias)
        self.assertEqual(out_alias.get("wireless.radio1.tx_queue_data2_burst"), "2.5")
        self.assertNotIn("wireless.radio1.tx_burst", out_alias)
        self.assertEqual(out_alias.get("wireless.default_radio1.uapsd_advertisement_enabled"), "1")
        self.assertNotIn("wireless.default_radio1.uapsd", out_alias)
        self.assertEqual(out_alias.get("wireless.default_radio1.dtim_period"), "1")

    def test_dynamic_radio_discovery_handles_non_radio1_names_hwmode_channel_and_6g(self):
        # None of the radios are named radio0/radio1:
        # - wifi24 identified via hwmode='11g'
        # - wifi5a identified via band='5g'
        # - wifi5b identified via channel='149' (no band/hwmode)
        # - wifi6g identified via band='6g' (must be skipped)
        kv = {
            "system.@system[0].g100s_wifi_mesh_init": "1",
            "wireless.wifi24": "wifi-device",
            "wireless.wifi24.type": "mac80211",
            "wireless.wifi24.hwmode": "11g",
            "wireless.wifi5a": "wifi-device",
            "wireless.wifi5a.type": "mac80211",
            "wireless.wifi5a.band": "5g",
            "wireless.wifi5b": "wifi-device",
            "wireless.wifi5b.type": "mac80211",
            "wireless.wifi5b.channel": "149",
            "wireless.wifi6g": "wifi-device",
            "wireless.wifi6g.type": "mac80211",
            "wireless.wifi6g.band": "6g",
            "wireless.wifi6g.channel": "37",
            "wireless.ap24": "wifi-iface",
            "wireless.ap24.device": "wifi24",
            "wireless.ap24.mode": "ap",
            "wireless.ap5a": "wifi-iface",
            "wireless.ap5a.device": "wifi5a",
            "wireless.ap5a.mode": "ap",
            "wireless.sta5a": "wifi-iface",
            "wireless.sta5a.device": "wifi5a",
            "wireless.sta5a.mode": "sta",
            "wireless.@wifi-iface[3]": "wifi-iface",
            "wireless.@wifi-iface[3].device": "wifi5b",
            "wireless.ap6g": "wifi-iface",
            "wireless.ap6g.device": "wifi6g",
            "wireless.ap6g.mode": "ap",
        }
        out = self.run_96_mesh(kv)
        self.assertEqual(out.get("system.@system[0].g100s_wifi_lowlat_v213"), "1")

        for radio in ("wifi24", "wifi5a", "wifi5b"):
            for key, expected in mu_edca_for(radio, MU_EDCA_V213).items():
                self.assertEqual(out.get(key), expected, key)
            self.assertEqual(out.get(f"wireless.{radio}.hostapd_options"), "he_twt_responder=0")
            self.assert_mu_edca_monotonic_and_legal(out, radio, "dynamic")

        for radio5 in ("wifi5a", "wifi5b"):
            self.assertEqual(out.get(f"wireless.{radio5}.tx_burst"), "0")
            self.assertEqual(out.get(f"wireless.{radio5}.vht_txop_ps"), "0")
        self.assertNotIn("wireless.wifi24.tx_burst", out)
        self.assertNotIn("wireless.wifi24.vht_txop_ps", out)

        # 5G APs (named and anonymous with empty mode) get dtim_period=1 & uapsd=0; STA and 2.4G AP skipped
        for ap5 in ("ap5a", "@wifi-iface[3]"):
            self.assertEqual(out.get(f"wireless.{ap5}.dtim_period"), "1", ap5)
            self.assertEqual(out.get(f"wireless.{ap5}.uapsd"), "0", ap5)
        for untouched_if in ("ap24", "sta5a", "ap6g"):
            self.assertNotIn(f"wireless.{untouched_if}.dtim_period", out)
            self.assertNotIn(f"wireless.{untouched_if}.uapsd", out)

        # 6G radio completely untouched
        for k in out:
            self.assertFalse(k.startswith("wireless.wifi6g.he_mu_edca_"), k)
        self.assertNotIn("wireless.wifi6g.hostapd_options", out)
        self.assertNotIn("wireless.wifi6g.tx_burst", out)
        self.assertNotIn("wireless.wifi6g.vht_txop_ps", out)

    def test_second_run_is_strictly_idempotent_with_no_wireless_commit(self):
        run_once, _, write_state, commit_log, _, _ = self.make_96_mesh_env(self.factory_wireless())
        first = run_once()
        self.assertEqual(first.get("system.@system[0].g100s_wifi_lowlat_v213"), "1")
        self.assertEqual(first.get("wireless.default_radio1.dtim_period"), "1")
        self.assertEqual(first.get("wireless.radio1.hostapd_options"), "he_twt_responder=0")

        # User later deletes/edits lowlat options and reverts htmode
        mutated = dict(first)
        mutated.pop("wireless.default_radio1.dtim_period")
        mutated.pop("wireless.radio1.he_mu_edca_ac_be_timer")
        mutated.pop("wireless.radio1.hostapd_options")
        mutated.pop("wireless.radio1.tx_burst")
        mutated["wireless.default_radio1.uapsd"] = "1"
        mutated["wireless.radio1.vht_txop_ps"] = "1"
        mutated["wireless.radio1.htmode"] = "EHT80"
        write_state(mutated)
        commit_log.write_text("", encoding="utf-8")

        second = run_once()
        self.assertEqual(second, mutated)
        self.assertEqual(commit_log.read_text(encoding="utf-8").splitlines(), [])

    def test_usteer_failed_first_boot_preserves_rom_and_retries_before_mesh_marker(self):
        section = "usteer.@usteer[0]"
        marker = "system.@system[0].g100s_wifi_mesh_init"
        base = {**self.factory_wireless(), section: "usteer", "system.@system[0].g100s_wifi_lowlat_v213": "1"}
        for fault in ({"UCI_FAIL_SET": section + ".min_snr"}, {"UCI_FAIL_COMMIT": "usteer"},
                      {"UCI_DROP_SET": section + ".band_steering_interval"},
                      {"UCI_FAIL_GET": section + ".band_steering_min_snr"}, {"staged": True}):
            with self.subTest(fault=fault):
                run_once, _, _, commits, root, run_rc = self.make_96_mesh_env(base)
                for d in ("etc/config", "rom/etc/config"):
                    (root / d).mkdir(parents=True, exist_ok=True)
                    (root / d / "usteer").write_text("config usteer\n")
                staged = root / "tmp/.uci/usteer"
                if "staged" in fault:
                    staged.write_text("pending\n")
                rc, out = run_rc({} if staged.exists() else fault)
                self.assertEqual(rc, 1)
                self.assertNotIn(marker, out)
                self.assertNotIn("usteer", commits.read_text().splitlines())
                config = root / "etc/config/usteer"
                rom = root / "rom/etc/config/usteer"
                self.assertEqual(config.read_bytes(), rom.read_bytes())
                reverts = Path(str(commits) + ".reverts")
                if "staged" in fault:
                    self.assertEqual(staged.read_text(), "pending\n")
                    self.assertFalse(reverts.exists())
                    staged.unlink()
                else:
                    self.assertIn("usteer", reverts.read_text().splitlines())
                self.assertFalse(staged.exists())
                self.assertNotIn(section + ".enabled", out)
                retried = run_once()
                self.assertNotEqual(config.read_bytes(), rom.read_bytes())
                self.assertEqual(retried.get(marker), "1")
                self.assertEqual(retried.get(section + ".min_snr"), "0")
                self.assertEqual(retried.get(section + ".band_steering_interval"), "120000")
                self.assertEqual(retried.get(section + ".band_steering_min_snr"), "-60")
                self.assertEqual(commits.read_text().splitlines().count("usteer"), 1)

    def test_lowlat_migration_guards_board_staged_and_iface_mode(self):
        # 1. Non-G100 board leaves everything untouched
        base = self.factory_wireless()
        out_other = self.run_96_mesh(base, board="other-board")
        self.assertEqual(out_other, base)

        # 2. Staged uncommitted /tmp/.uci/wireless defers with non-zero exit (retaining script for retry)
        _, _, _, clog, root_staged, run_staged_rc = self.make_96_mesh_env(
            {**base, "system.@system[0].g100s_wifi_mesh_init": "1"},
            staged=True,
        )
        rc_staged, out_staged = run_staged_rc()
        self.assertNotEqual(rc_staged, 0, "staged wireless must exit non-zero so uci-defaults retains script")
        self.assertNotIn("system.@system[0].g100s_wifi_lowlat_v213", out_staged)
        self.assertNotIn("wireless.default_radio1.dtim_period", out_staged)
        self.assertNotIn("wireless.radio1.hostapd_options", out_staged)
        self.assertEqual(clog.read_text(encoding="utf-8").splitlines(), [])

        # Clearing staged file allows retry to complete cleanly with exit 0
        (root_staged / "tmp/.uci/wireless").unlink()
        rc_retry, out_retry = run_staged_rc()
        self.assertEqual(rc_retry, 0)
        self.assertEqual(out_retry.get("system.@system[0].g100s_wifi_lowlat_v213"), "1")
        self.assertEqual(out_retry.get("wireless.default_radio1.dtim_period"), "1")

        # 2b. Missing wireless config on first boot defers BOTH mesh_init and lowlat_v213 with non-zero exit
        _, _, write_missing, _, root_missing, run_missing_rc = self.make_96_mesh_env(
            {}, create_wireless_file=False
        )
        rc_miss, out_miss = run_missing_rc()
        self.assertNotEqual(rc_miss, 0, "missing wireless must exit non-zero to retain migration")
        self.assertNotIn("system.@system[0].g100s_wifi_mesh_init", out_miss)
        self.assertNotIn("system.@system[0].g100s_wifi_lowlat_v213", out_miss)
        # Once wireless appears, retry finishes both Part B and Part C cleanly
        (root_missing / "etc/config/wireless").write_text("config wifi-device 'radio0'\n", encoding="utf-8")
        write_missing(self.factory_wireless())
        rc_miss_retry, out_miss_retry = run_missing_rc()
        self.assertEqual(rc_miss_retry, 0)
        self.assertEqual(out_miss_retry.get("system.@system[0].g100s_wifi_mesh_init"), "1")
        self.assertEqual(out_miss_retry.get("system.@system[0].g100s_wifi_lowlat_v213"), "1")

        # 2c. Failed `uci commit wireless` defers with non-zero exit and does not set sentinels
        _, _, _, _, _, run_fail_commit = self.make_96_mesh_env(self.factory_wireless())
        rc_fc, out_fc = run_fail_commit({"UCI_FAIL_COMMIT": "wireless"})
        self.assertNotEqual(rc_fc, 0, "failed wireless commit must exit non-zero")
        self.assertNotIn("system.@system[0].g100s_wifi_mesh_init", out_fc)
        self.assertNotIn("system.@system[0].g100s_wifi_lowlat_v213", out_fc)
        rc_fc_ok, out_fc_ok = run_fail_commit()
        self.assertEqual(rc_fc_ok, 0)
        self.assertEqual(out_fc_ok.get("system.@system[0].g100s_wifi_mesh_init"), "1")
        self.assertEqual(out_fc_ok.get("system.@system[0].g100s_wifi_lowlat_v213"), "1")

        # 3. default_radio1 in sta mode skips AP-only dtim_period/uapsd, still tunes radio1 lowlat options
        kv_sta = {**base, "system.@system[0].g100s_wifi_mesh_init": "1", "wireless.default_radio1.mode": "sta"}
        out_sta = self.run_96_mesh(kv_sta)
        self.assertEqual(out_sta.get("wireless.radio1.he_mu_edca_ac_vo_aifsn"), "2")
        self.assertEqual(out_sta.get("wireless.radio1.hostapd_options"), "he_twt_responder=0")
        self.assertEqual(out_sta.get("wireless.radio1.tx_burst"), "0")
        self.assertEqual(out_sta.get("wireless.radio1.vht_txop_ps"), "0")
        self.assertNotIn("wireless.default_radio1.dtim_period", out_sta)
        self.assertNotIn("wireless.default_radio1.uapsd", out_sta)
        self.assertEqual(out_sta.get("system.@system[0].g100s_wifi_lowlat_v213"), "1")

        # A custom MLO AP can have an ordinary single-radio section name.
        out_mlo = self.run_96_mesh({**base, "wireless.default_radio1.mlo": "1"})
        self.assertEqual(out_mlo.get("wireless.default_radio1.mlo"), "1")
        self.assertNotIn("wireless.default_radio1.dtim_period", out_mlo)
        self.assertNotIn("wireless.default_radio1.uapsd", out_mlo)
        self.assertEqual(out_mlo.get("wireless.radio1.tx_burst"), "0")

    def test_lowlat_pins_mt76_tx_threads_to_cpu1_and_skips_cleanly(self):
        subprocess.run(["sh", "-n", str(LOWLAT_INIT)], check=True)
        init_src = LOWLAT_INIT.read_text(encoding="utf-8")
        self.assertIn("USE_PROCD=1", init_src)
        self.assertIn('procd_set_param command "$LOWLAT_BIN" daemon', init_src)
        self.assertNotIn("taskset", init_src)

        lowlat_rs = (ROOT / "package/zte/zte-rs/crates/zte-npu-ctl/src/lowlat.rs").read_text(encoding="utf-8")
        self.assertIn('pub const WIFI_KTHREAD_COMMS: &str = "mt76-tx*";', lowlat_rs)
        self.assertIn('"--kthread-only"', lowlat_rs)
        self.assertIn("run_cpupin(", lowlat_rs)
        self.assertIn("restore_defaults(", lowlat_rs)

    def test_ieee80211_and_net_hotplug_trigger_lowlat_reload_and_respect_stopped_guard(self):
        for script in (HOTPLUG_IEEE80211, HOTPLUG_FW4):
            subprocess.run(["sh", "-n", str(script)], check=True)

        with tempfile.TemporaryDirectory(prefix="lowlat-hp-") as tmp:
            root = Path(tmp)
            call_log = root / "lowlat.log"
            stopped = root / "g100s-lowlat.stopped"
            mock_init = root / "g100s-lowlat"
            mock_init.write_text(
                '#!/bin/sh\n[ "$1" = "enabled" ] && exit "${LOWLAT_ENABLED:-0}"\nexit 0\n',
                encoding="utf-8",
            )
            mock_init.chmod(0o755)
            mock_bin = root / "zte-lowlat"
            mock_bin.write_text(
                f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{call_log}"\nexit 0\n',
                encoding="utf-8",
            )
            mock_bin.chmod(0o755)

            base_env = dict(
                os.environ,
                LOWLAT_BIN=str(mock_bin),
                LOWLAT_INIT=str(mock_init),
                LOWLAT_STOPPED=str(stopped),
            )

            # 1) Enabled + add/change -> ieee80211 triggers single non-blocking zte-lowlat reload
            for action in ("add", "change"):
                call_log.write_text("", encoding="utf-8")
                subprocess.run(
                    ["sh", str(HOTPLUG_IEEE80211)],
                    env=dict(base_env, ACTION=action, LOWLAT_ENABLED="0"),
                    check=True,
                    timeout=5,
                )
                self.assertEqual(call_log.read_text(encoding="utf-8").splitlines(), ["reload"])

            # 2) Stopped sentinel present -> zero reloads on ieee80211 add/change; net hotplug falls back to --fw4-only
            stopped.write_text("", encoding="utf-8")
            for action in ("add", "change"):
                call_log.write_text("", encoding="utf-8")
                subprocess.run(
                    ["sh", str(HOTPLUG_IEEE80211)],
                    env=dict(base_env, ACTION=action, LOWLAT_ENABLED="0"),
                    check=True,
                    timeout=5,
                )
                self.assertEqual(call_log.read_text(encoding="utf-8"), "", f"stopped guard failed on {action}")

            subprocess.run(
                ["sh", str(HOTPLUG_FW4)],
                env=dict(base_env, ACTION="add", INTERFACE="phy0-ap0", LOWLAT_ENABLED="0"),
                check=True,
                timeout=5,
            )
            self.assertEqual(call_log.read_text(encoding="utf-8").splitlines(), ["notify-wifi-add --fw4-only"])
            stopped.unlink()

            # 3) Disabled -> ieee80211 skips; net hotplug uses --fw4-only
            call_log.write_text("", encoding="utf-8")
            subprocess.run(
                ["sh", str(HOTPLUG_IEEE80211)],
                env=dict(base_env, ACTION="add", LOWLAT_ENABLED="1"),
                check=True,
                timeout=5,
            )
            self.assertEqual(call_log.read_text(encoding="utf-8"), "")
            subprocess.run(
                ["sh", str(HOTPLUG_FW4)],
                env=dict(base_env, ACTION="add", INTERFACE="zte-mld0", LOWLAT_ENABLED="1"),
                check=True,
                timeout=5,
            )
            self.assertEqual(call_log.read_text(encoding="utf-8").splitlines(), ["notify-wifi-add --fw4-only"])

            # 4) Action=remove -> ignored on both hooks
            call_log.write_text("", encoding="utf-8")
            subprocess.run(
                ["sh", str(HOTPLUG_IEEE80211)],
                env=dict(base_env, ACTION="remove", LOWLAT_ENABLED="0"),
                check=True,
                timeout=5,
            )
            subprocess.run(
                ["sh", str(HOTPLUG_FW4)],
                env=dict(base_env, ACTION="remove", INTERFACE="phy0-ap0", LOWLAT_ENABLED="0"),
                check=True,
                timeout=5,
            )
            self.assertEqual(call_log.read_text(encoding="utf-8"), "")

    def test_mlo_ownership_rejects_unverified_sections_and_preserves_2g_peer_compatibility(self):
        # 1. Foreign / legacy / tampered zte_wifi7_mlo MUST NOT be touched by 96-g100s-wifi-mesh
        for case_name, extra, install_bk, bad_owner, bad_manifest in (
            ("missing_owner", {}, False, None, False),
            ("wrong_ifname", {"wireless.zte_wifi7_mlo.zte_owner": "zte-wifi7-v2", "wireless.zte_wifi7_mlo.ifname": "wlan9"}, True, None, False),
            ("legacy_owner", {"wireless.zte_wifi7_mlo.zte_owner": "zte-wifi7-v1", "wireless.zte_wifi7_mlo.ifname": "zte-mld0"}, True, None, False),
            ("no_backup", {"wireless.zte_wifi7_mlo.zte_owner": "zte-wifi7-v2", "wireless.zte_wifi7_mlo.ifname": "zte-mld0"}, False, None, False),
            ("owner_mismatch", {"wireless.zte_wifi7_mlo.zte_owner": "zte-wifi7-v2", "wireless.zte_wifi7_mlo.ifname": "zte-mld0"}, True, "a" * 64, False),
            ("tampered_manifest", {"wireless.zte_wifi7_mlo.zte_owner": "zte-wifi7-v2", "wireless.zte_wifi7_mlo.ifname": "zte-mld0"}, True, None, True),
        ):
            kv = self.factory_wireless()
            kv.update(
                {
                    "system.@system[0].g100s_wifi_mesh_init": "1",
                    "wireless.zte_wifi7_mlo": "wifi-iface",
                    "wireless.zte_wifi7_mlo.device": "radio0 radio1",
                    "wireless.zte_wifi7_mlo.mode": "ap",
                    "wireless.zte_wifi7_mlo.mlo": "1",
                    "wireless.zte_wifi7_mlo.ssid": "UserMLO",
                }
            )
            kv.update(extra)
            _, _, _, _, root, run_with_rc = self.make_96_mesh_env(kv)
            if install_bk:
                self.install_mlo_backup(root, kv, owner_override=bad_owner, tamper_manifest=bad_manifest)
            rc, out = run_with_rc({"MIGRATE_RC": "1"})
            managed = extra.get("wireless.zte_wifi7_mlo.zte_owner") == "zte-wifi7-v2"
            self.assertEqual(rc, int(managed), case_name)
            self.assertEqual((root / "wifi7.calls").exists(), managed, case_name)
            self.assertNotIn("system.@system[0].g100s_wifi_mlo_lowlat_v221", out)
            self.assertNotIn("wireless.zte_wifi7_mlo.dtim_period", out, case_name)
            self.assertNotIn("wireless.zte_wifi7_mlo.uapsd", out, case_name)

        # 2. Matching 2.4 GHz peer AP with explicit dtim_period=3 and uapsd=1 must prevent
        #    96-g100s-wifi-mesh from injecting conflicting dtim_period=1/uapsd=0 on 5 GHz peer AP,
        #    while unrelated 5 GHz guest AP still gets lowlat defaults.
        kv_peer = self.factory_wireless()
        kv_peer.update(
            {
                "system.@system[0].g100s_wifi_mesh_init": "1",
                "wireless.default_radio0.ssid": "DualHome",
                "wireless.default_radio0.network": "lan",
                "wireless.default_radio0.dtim_period": "3",
                "wireless.default_radio0.uapsd": "1",
                "wireless.default_radio1.ssid": "DualHome",
                "wireless.default_radio1.network": "lan",
                "wireless.guest_5g": "wifi-iface",
                "wireless.guest_5g.device": "radio1",
                "wireless.guest_5g.mode": "ap",
                "wireless.guest_5g.network": "lan",
                "wireless.guest_5g.ssid": "Guest5G",
            }
        )
        out_peer = self.run_96_mesh(kv_peer)
        self.assertNotIn("wireless.default_radio1.dtim_period", out_peer)
        self.assertNotIn("wireless.default_radio1.uapsd", out_peer)
        self.assertEqual(out_peer.get("wireless.default_radio0.dtim_period"), "3")
        self.assertEqual(out_peer.get("wireless.default_radio0.uapsd"), "1")
        self.assertEqual(out_peer.get("wireless.guest_5g.dtim_period"), "1")
        self.assertEqual(out_peer.get("wireless.guest_5g.uapsd"), "0")

        # 2b. 2.4 GHz peer with uapsd_advertisement_enabled=on only -> 5 GHz skips uapsd=0, fills dtim_period=1
        kv_peer_u = self.factory_wireless()
        kv_peer_u.update(
            {
                "system.@system[0].g100s_wifi_mesh_init": "1",
                "wireless.default_radio0.ssid": "DualHome",
                "wireless.default_radio0.uapsd_advertisement_enabled": "on",
                "wireless.default_radio1.ssid": "DualHome",
            }
        )
        out_peer_u = self.run_96_mesh(kv_peer_u)
        self.assertEqual(out_peer_u.get("wireless.default_radio1.dtim_period"), "1")
        self.assertNotIn("wireless.default_radio1.uapsd", out_peer_u)

    def test_lowlat_stop_reload_serialization_and_stopped_marker(self):
        with tempfile.TemporaryDirectory(prefix="lowlat-race-") as tmp:
            root = Path(tmp)
            stopped = root / "g100s-lowlat.stopped"
            call_log = root / "lowlat.log"
            mock_bin = root / "zte-lowlat"
            mock_bin.write_text(
                f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{call_log}"\nexit 0\n',
                encoding="utf-8",
            )
            mock_bin.chmod(0o755)
            base_snippet = (
                f'LOWLAT_BIN="{mock_bin}"\n'
                f'LOWLAT_STOPPED="{stopped}"\n'
                'procd_open_instance() { :; }\n'
                'procd_set_param() { :; }\n'
                'procd_close_instance() { :; }\n'
                f'. "{LOWLAT_INIT}"\n'
                'is_ram_rescue() { return 1; }\n'
            )

            # 1. stop_service() sets stopped marker and delegates restore to zte-lowlat stop
            subprocess.run(["sh", "-c", base_snippet + "stop_service\n"], check=True, timeout=5)
            self.assertTrue(stopped.exists())
            self.assertEqual(call_log.read_text(encoding="utf-8").splitlines(), ["stop"])

            # 2. reload_service() while stopped MUST NOT remove stopped marker or call zte-lowlat reload
            call_log.write_text("", encoding="utf-8")
            subprocess.run(["sh", "-c", base_snippet + "reload_service\n"], check=True, timeout=5)
            self.assertTrue(stopped.exists(), "reload_service() must never remove stopped marker")
            self.assertEqual(call_log.read_text(encoding="utf-8"), "")

            # 3. Explicit start_service() clears stopped marker; subsequent reload_service() calls zte-lowlat reload
            subprocess.run(["sh", "-c", base_snippet + "start_service\nreload_service\n"], check=True, timeout=5)
            self.assertFalse(stopped.exists(), "start_service() must clear stopped marker")
            self.assertEqual(call_log.read_text(encoding="utf-8").splitlines(), ["reload"])

    def test_98_sr1010_defaults_preserves_explicit_accel_config(self):
        script = SR1010_DEFAULTS_98.read_text(encoding="utf-8")

        def run_98(initial_kv: dict):
            root, env, read_state, _, commit_log = self.make_mock_uci_env(initial_kv, prefix="sr1010-")
            subprocess.run(["sh", "-c", script], cwd=root, env=env, check=True, timeout=8)
            return read_state(), commit_log.read_text(encoding="utf-8").splitlines()

        # 1) Fresh install sets defaults
        out, commits = run_98({})
        self.assertEqual(out.get("firewall.@defaults[0].flow_offloading"), "1")
        self.assertEqual(out.get("firewall.@defaults[0].flow_offloading_hw"), "1")
        self.assertEqual(out.get("network.@globals[0].packet_steering"), "0")
        self.assertEqual(out.get("system.@system[0].sr1010_defaults"), "1")
        self.assertTrue(commits)

        # 2) Explicit user acceleration settings preserved even before sr1010_defaults sentinel is set
        explicit = {
            "firewall.@defaults[0].flow_offloading": "0",
            "firewall.@defaults[0].flow_offloading_hw": "0",
            "network.@globals[0].packet_steering": "1",
        }
        out_exp, _ = run_98(explicit)
        self.assertEqual(out_exp.get("firewall.@defaults[0].flow_offloading"), "0")
        self.assertEqual(out_exp.get("firewall.@defaults[0].flow_offloading_hw"), "0")
        self.assertEqual(out_exp.get("network.@globals[0].packet_steering"), "1")
        self.assertEqual(out_exp.get("system.@system[0].sr1010_defaults"), "1")

        # 3) Explicit software-only offloading (flow_offloading='1', flow_offloading_hw unset or '0')
        #    and explicit flow_offloading='0' alone must NOT inject flow_offloading_hw='1'
        for fw_kv in (
            {"firewall.@defaults[0].flow_offloading": "1", "firewall.@defaults[0].flow_offloading_hw": "0"},
            {"firewall.@defaults[0].flow_offloading": "1"},
            {"firewall.@defaults[0].flow_offloading": "0"},
        ):
            out_fw, _ = run_98(fw_kv)
            self.assertEqual(out_fw.get("firewall.@defaults[0].flow_offloading"), fw_kv["firewall.@defaults[0].flow_offloading"])
            self.assertEqual(out_fw.get("firewall.@defaults[0].flow_offloading_hw"), fw_kv.get("firewall.@defaults[0].flow_offloading_hw"))
            self.assertEqual(out_fw.get("network.@globals[0].packet_steering"), "0")

        # 4) Explicit packet_steering='2' preserved while unset offload gets default 1/1
        out_ps, _ = run_98({"network.@globals[0].packet_steering": "2"})
        self.assertEqual(out_ps.get("firewall.@defaults[0].flow_offloading"), "1")
        self.assertEqual(out_ps.get("firewall.@defaults[0].flow_offloading_hw"), "1")
        self.assertEqual(out_ps.get("network.@globals[0].packet_steering"), "2")

        # 5) Already initialized (sr1010_defaults='1') exits immediately with zero commits
        already = {
            "system.@system[0].sr1010_defaults": "1",
            "firewall.@defaults[0].flow_offloading": "0",
            "network.@globals[0].packet_steering": "1",
        }
        out_again, commits_again = run_98(already)
        self.assertEqual(out_again, already)
        self.assertEqual(commits_again, [])


if __name__ == "__main__":
    unittest.main()
