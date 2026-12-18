# SPDX-License-Identifier: GPL-2.0-only
"""Run the board's first-boot scripts on a private UCI database."""
import os
from pathlib import Path
import re
import subprocess
import tempfile

SCRIPTS = Path(__file__).resolve().parents[2] / "target/linux/zte/zx279133/base-files/etc/uci-defaults"


def verify_defaults(cli):
    with tempfile.TemporaryDirectory(prefix="wifi-defaults-") as tmp:
        root = Path(tmp)
        for sub in ("etc/config", "proc/device-tree", "tmp/.uci", "delta", "overrides"):
            (root / sub).mkdir(parents=True, exist_ok=True)
        cfg = root / "etc/config"
        shim = root / "uci"
        shim.write_text(f'#!/bin/sh\nexec "{cli}" -c "{cfg}" -t "{root}/delta" -C "{root}/overrides" "$@"\n')
        shim.chmod(0o755)
        (root / "etc/board.json").touch()
        filt = root / "jsonfilter"
        filt.write_text('#!/bin/sh\ncase "$4" in *.path) cat phy;; *) cat modes;; esac\n')
        filt.chmod(0o755)
        env = dict(os.environ, PATH=tmp + ":" + os.environ["PATH"])
        script = (SCRIPTS / "96-g100s-wifi-mesh").read_text()
        script = re.sub(r"/(?:etc|rom|sys|proc|sbin|tmp|var/run)/", r".\g<0>", script)
        # Use relative paths inside the isolated tree. No real boot scripts run.
        def run(code=script, check=True):
            return subprocess.run(["sh", "-c", code], cwd=root, env=env, check=check, timeout=8)
        def get(key):
            return subprocess.check_output([shim, "-q", "get", key], cwd=root, env=env, text=True).strip()
        def assert_missing(key):
            result = subprocess.run([shim, "-q", "get", key], cwd=root, env=env, capture_output=True)
            assert result.returncode == 1 and not result.stdout, (key, result)
        def initial(board="g100s-17n3", mode="EHT160"):
            (root / "proc/device-tree/compatible").write_bytes(f"zte,{board}\0zte,zx279133\0".encode())
            (cfg / "system").write_text("config system\n")
            (root / "phy").write_text("test/phy\n")
            (root / "modes").write_text(mode + "\n")
            text = ""
            for i, (band, channel, width) in enumerate((("2g", 1, 20), ("5g", 36, 80))):
                text += f"""config wifi-device 'radio{i}'
 option type 'mac80211'
 option band '{band}'
 option channel '{channel}'
 option path 'test/phy'
 option radio '{i}'
 option htmode 'EHT{width}'
config wifi-iface 'default_radio{i}'
 option device 'radio{i}'
 option mode 'ap'
 option ssid 'OpenWrt'
 option encryption 'none'
 option disabled '1'
"""
            (cfg / "wireless").write_text(text)
            return text

        expected_lowlat = {
            "wireless.radio0.he_mu_edca_ac_vo_aifsn": "2",
            "wireless.radio0.he_mu_edca_ac_vo_ecwmin": "3",
            "wireless.radio0.he_mu_edca_ac_vo_ecwmax": "4",
            "wireless.radio0.he_mu_edca_ac_vo_timer": "2",
            "wireless.radio0.he_mu_edca_ac_vi_aifsn": "3",
            "wireless.radio0.he_mu_edca_ac_vi_ecwmin": "4",
            "wireless.radio0.he_mu_edca_ac_vi_ecwmax": "5",
            "wireless.radio0.he_mu_edca_ac_vi_timer": "2",
            "wireless.radio0.he_mu_edca_ac_be_aifsn": "3",
            "wireless.radio0.he_mu_edca_ac_be_ecwmin": "4",
            "wireless.radio0.he_mu_edca_ac_be_ecwmax": "7",
            "wireless.radio0.he_mu_edca_ac_be_timer": "2",
            "wireless.radio0.he_mu_edca_ac_bk_aifsn": "15",
            "wireless.radio0.he_mu_edca_ac_bk_ecwmin": "6",
            "wireless.radio0.he_mu_edca_ac_bk_ecwmax": "9",
            "wireless.radio0.he_mu_edca_ac_bk_timer": "8",
            "wireless.radio0.hostapd_options": "he_twt_responder=0",
            "wireless.radio1.he_mu_edca_ac_vo_aifsn": "2",
            "wireless.radio1.he_mu_edca_ac_vo_ecwmin": "3",
            "wireless.radio1.he_mu_edca_ac_vo_ecwmax": "4",
            "wireless.radio1.he_mu_edca_ac_vo_timer": "2",
            "wireless.radio1.he_mu_edca_ac_vi_aifsn": "3",
            "wireless.radio1.he_mu_edca_ac_vi_ecwmin": "4",
            "wireless.radio1.he_mu_edca_ac_vi_ecwmax": "5",
            "wireless.radio1.he_mu_edca_ac_vi_timer": "2",
            "wireless.radio1.he_mu_edca_ac_be_aifsn": "3",
            "wireless.radio1.he_mu_edca_ac_be_ecwmin": "4",
            "wireless.radio1.he_mu_edca_ac_be_ecwmax": "7",
            "wireless.radio1.he_mu_edca_ac_be_timer": "2",
            "wireless.radio1.he_mu_edca_ac_bk_aifsn": "15",
            "wireless.radio1.he_mu_edca_ac_bk_ecwmin": "6",
            "wireless.radio1.he_mu_edca_ac_bk_ecwmax": "9",
            "wireless.radio1.he_mu_edca_ac_bk_timer": "8",
            "wireless.radio1.hostapd_options": "he_twt_responder=0",
            "wireless.radio1.tx_burst": "0",
            "wireless.radio1.vht_txop_ps": "0",
        }
        expected_ap = {
            "wireless.default_radio1.dtim_period": "1",
            "wireless.default_radio1.uapsd": "0",
        }

        for board in ("g100s-17n3", "g100p-17n3-256m", "g100p-17n6"):
            initial(board)
            run()
            assert get("wireless.radio1.htmode") == "EHT160"
            assert get("wireless.radio0.htmode") == "EHT20"
            assert "background_radar" not in (cfg / "wireless").read_text()
            for idx in (0, 1):
                assert get(f"wireless.default_radio{idx}.disabled") == "0"
                assert get(f"wireless.default_radio{idx}.ssid") == "ZWRT"
                assert get(f"wireless.default_radio{idx}.encryption") == "none"
            for key, val in {**expected_lowlat, **expected_ap}.items():
                assert get(key) == val, f"{board}: {key}"
            assert get("system.@system[0].g100s_wifi_lowlat_v213") == "1"
            saved = (cfg / "wireless").read_text().replace("EHT160", "EHT80")
            (cfg / "wireless").write_text(saved)
            run()
            assert (cfg / "wireless").read_text() == saved

        for field, value in (("ssid 'OpenWrt'", "ssid 'Home'"), ("disabled '1'", "disabled '0'"),
                             ("encryption 'none'", "encryption 'sae'"), ("type 'mac80211'", "country 'CN'\n option type 'mac80211'"),
                             ("mode 'ap'", "mlo '1'\n option mode 'ap'")):
            modified = initial().replace(field, value)
            (cfg / "wireless").write_text(modified)
            run()
            # Part B fresh-flash baseline stays untouched on user-modified configs;
            # Part C gently populates unset lowlat defaults once across 2.4 GHz & 5 GHz.
            assert get("wireless.radio1.htmode") == "EHT80", field
            assert get("wireless.default_radio1.ssid") != "ZWRT", field
            for key, val in expected_lowlat.items():
                assert get(key) == val, f"{field}: {key}"
            if "option mlo '1'" in modified:
                for idx in (0, 1):
                    assert get(f"wireless.default_radio{idx}.mlo") == "1"
                    assert_missing(f"wireless.default_radio{idx}.dtim_period")
                    assert_missing(f"wireless.default_radio{idx}.uapsd")
            else:
                for key, val in expected_ap.items():
                    assert get(key) == val, f"{field}: {key}"
            assert get("system.@system[0].g100s_wifi_lowlat_v213") == "1", field
            migrated = (cfg / "wireless").read_text()
            run()
            assert (cfg / "wireless").read_text() == migrated, field

        # Sysupgrade with user-customized lowlat/txpower preserves every custom setting
        custom = (
            initial()
            .replace("option htmode 'EHT80'", "option htmode 'EHT80'\n option txpower '20'\n option he_mu_edca_ac_be_timer '32'")
            .replace("option disabled '1'\n", "option disabled '0'\n option dtim_period '3'\n option uapsd '1'\n")
        )
        (cfg / "system").write_text("config system\n option g100s_wifi_mesh_init '1'\n")
        (cfg / "wireless").write_text(custom)
        run()
        assert get("wireless.radio1.txpower") == "20"
        assert get("wireless.radio1.he_mu_edca_ac_be_timer") == "32"
        assert get("wireless.default_radio1.dtim_period") == "3"
        assert get("wireless.default_radio1.uapsd") == "1"
        assert get("wireless.radio1.he_mu_edca_ac_vo_aifsn") == "2"
        assert get("system.@system[0].g100s_wifi_lowlat_v213") == "1"
        after_custom = (cfg / "wireless").read_text()
        run()
        assert (cfg / "wireless").read_text() == after_custom
        for case in ("unsupported", "multiple", "out-of-band", "legacy", "staged", "other-board"):
            text = initial("other" if case == "other-board" else "g100s-17n3",
                           "EHT80" if case == "unsupported" else "EHT160")
            if case == "multiple":
                (root / "phy").write_text("test/phy\ntest/phy2\n")
            if case == "out-of-band":
                text = text.replace("'36'", "'149'")
            if case == "legacy":
                text = text.replace("EHT80", "HE80")
            if case == "staged":
                (root / "tmp/.uci/wireless").write_text("pending\n")
            (cfg / "wireless").write_text(text)
            proc = run(check=(case != "staged"))
            if case == "staged":
                assert proc.returncode != 0, "staged wireless must defer with non-zero exit"
                assert get("system.@system[0]") == "system"
                assert_missing("system.@system[0].g100s_wifi_mesh_init")
                assert_missing("system.@system[0].g100s_wifi_lowlat_v213")
            assert get("wireless.radio1.htmode") == ("HE80" if case == "legacy" else "EHT80"), case
            if case in ("staged", "other-board"):
                assert (cfg / "wireless").read_text() == text
            (root / "tmp/.uci/wireless").unlink(missing_ok=True)
            if case == "staged":
                run(check=True)
                assert get("wireless.radio1.htmode") == "EHT160"
                assert get("system.@system[0].g100s_wifi_mesh_init") == "1"
                assert get("system.@system[0].g100s_wifi_lowlat_v213") == "1"

        defaults = (SCRIPTS / "95-g100s-17n3-defaults").read_text()
        block = defaults[defaults.index("# Never undo an explicit offload"):defaults.index('if [ "$(uci -q get dhcp.')]
        for flags in (None, ("0", "0"), ("1", "0"), ("1", "1")):
            text = "config defaults\n"
            if flags:
                text += f" option flow_offloading '{flags[0]}'\n option flow_offloading_hw '{flags[1]}'\n"
            (cfg / "firewall").write_text(text)
            run(block)
            assert tuple(get("firewall.@defaults[0]." + k) for k in
                         ("flow_offloading", "flow_offloading_hw")) == (flags or ("1", "1"))
    print("PASS: fresh G100 defaults, hardware capability, existing Wi-Fi and firewall settings")
