# SPDX-License-Identifier: GPL-2.0-only
"""End-to-end offline tests for TTYD stock fixes, ucitrack, RPCD, LuCI views, and Part A defaults."""
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
BASE_FILES = ROOT / "target/linux/zte/zx279133/base-files"
SCRIPT_09 = ROOT / "package/istoreos-files/files/etc/uci-defaults/09_istoreos"
SCRIPT_95 = BASE_FILES / "etc/uci-defaults/95-g100s-17n3-defaults"
TTYD_RELOAD = BASE_FILES / "usr/libexec/zwrt-ttyd-reload"
TTYD_RPCD = BASE_FILES / "usr/libexec/rpcd/luci.zwrt-ttyd"
TTYD_UCITRACK = BASE_FILES / "usr/share/ucitrack/zwrt-ttyd.json"
TTYD_MENU = BASE_FILES / "usr/share/luci/menu.d/zwrt-ttyd.json"
TTYD_ACL = BASE_FILES / "usr/share/rpcd/acl.d/zwrt-ttyd.json"
TTYD_TERM_JS = BASE_FILES / "www/luci-static/resources/view/ttyd/zwrt-term.js"
TTYD_CONFIG_JS = BASE_FILES / "www/luci-static/resources/view/ttyd/zwrt-config.js"


# Logical-interface lookup from the iStoreOS 25.12 packages feed.
TTYD_INIT = """#!/bin/sh /etc/rc.common
enabled() { [ "$STARTUP" = 1 ]; }
ttyd_instance() {
	interface=@lan
	[ "${interface::1}" = @ ] && {
		interface=$(
			. /lib/functions/network.sh
			network_get_device device "${interface:1}"
			echo -n "$device"
		)
	}
	printf 'started:%s' "$interface"
}
"""


UCI_SHIM = r'''#!/bin/sh
# Minimal deterministic key-value UCI shim supporting get/set/delete/add/add_list/del_list/commit/changes/batch.
STATE="${UCI_STATE:?}"
CHANGES="${UCI_CHANGES:-}"
touch "$STATE"

norm_key() {
    case "$1" in
        system.@system\[-1\].*)
            printf 'system.@system[0].%s\n' "${1#system.@system\[-1\].}"
            ;;
        system.@system\[-1\])
            printf 'system.@system[0]\n'
            ;;
        ucitrack.@ttyd\[-1\].*)
            printf 'ucitrack.@ttyd[0].%s\n' "${1#ucitrack.@ttyd\[-1\].}"
            ;;
        *)
            printf '%s\n' "$1"
            ;;
    esac
}

run_cmd() {
    [ "$1" = "-q" ] && shift
    if [ "$1" = "-t" ]; then
        STATE="$2/ttyd"
        [ -f "$STATE" ] || cp "$UCI_STATE" "$STATE" || return 1
        shift 2
    fi
    local cmd="$1"
    shift || return 0
    [ "$cmd" != "$UCI_FAIL" ] || return 1
    [ "$cmd $1" != "$UCI_FAIL" ] || return 1
    case "$cmd" in
        get)
            local k
            k="$(norm_key "$1")"
            if awk -F= -v k="$k" '$1==k {found=1; val=substr($0, length(k)+2)} END {if (found) {print val; exit 0} exit 1}' "$STATE"; then
                return 0
            fi
            return 1
            ;;
        set)
            local k v
            k="$(norm_key "${1%%=*}")"
            v="${1#*=}"
            v="${v#\'}"
            v="${v%\'}"
            awk -F= -v k="$k" '$1!=k' "$STATE" > "$STATE.tmp"
            printf '%s=%s\n' "$k" "$v" >> "$STATE.tmp"
            mv "$STATE.tmp" "$STATE"
            ;;
        delete)
            local k
            k="$(norm_key "$1")"
            awk -F= -v k="$k" '$1!=k && index($1, k ".") != 1' "$STATE" > "$STATE.tmp"
            mv "$STATE.tmp" "$STATE"
            ;;
        add)
            local pkg="$1" stype="$2" idx=0
            while awk -F= -v k="$pkg.@$stype[$idx]" '$1==k {found=1} END {exit !found}' "$STATE"; do
                idx=$((idx + 1))
            done
            printf '%s.@%s[%d]=%s\n' "$pkg" "$stype" "$idx" "$stype" >> "$STATE"
            printf 'cfg%d\n' "$idx"
            ;;
        commit)
            if [ "$STATE" != "$UCI_STATE" ] && [ "$UCI_IGNORE_COMMIT" != 1 ]; then
                cp "$STATE" "$UCI_STATE" || return 1
            fi
            return 0
            ;;
        add_list|del_list|show)
            return 0
            ;;
        changes)
            [ -n "$CHANGES" ] && [ -f "$CHANGES" ] && cat "$CHANGES"
            return 0
            ;;
        batch)
            while IFS= read -r line; do
                line="${line#"${line%%[![:space:]]*}"}"
                [ -z "$line" ] && continue
                eval "set -- $line"
                run_cmd "$@"
            done
            ;;
    esac
}

run_cmd "$@"
'''


def _write_uci_state(path: Path, data: dict):
    lines = [f"{k}={v}" for k, v in data.items()]
    path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


def _read_uci_state(path: Path) -> dict:
    out = {}
    if not path.exists():
        return out
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
    return out


def _make_init_stub(path: Path, enabled_flag: Path, log_path: Path, svc_name: str):
    path.write_text(
        "#!/bin/sh\n"
        f'FLAG="{enabled_flag}"\n'
        f'LOG="{log_path}"\n'
        f'SVC="{svc_name}"\n'
        'case "$1" in\n'
        '  enabled) [ -f "$FLAG" ] && exit 0 || exit 1 ;;\n'
        '  enable) touch "$FLAG"; printf "%s:enable\\n" "$SVC" >> "$LOG" ;;\n'
        '  disable) rm -f "$FLAG"; printf "%s:disable\\n" "$SVC" >> "$LOG" ;;\n'
        '  start|reload|restart|stop) printf "%s:%s\\n" "$SVC" "$1" >> "$LOG" ;;\n'
        'esac\n'
        'exit 0\n',
        encoding="utf-8",
    )
    path.chmod(0o755)


class TtydAndDefaultsTests(unittest.TestCase):
    def test_scripts_permissions_syntax_and_zero_apk_conflicts(self):
        for script in (SCRIPT_95, TTYD_RELOAD, TTYD_RPCD):
            self.assertTrue(script.is_file(), f"Missing {script}")
            self.assertEqual(stat.S_IMODE(script.stat().st_mode), 0o755, f"Expected 0755 on {script}")
            subprocess.run(["sh", "-n", str(script)], check=True)
        subprocess.run(["sh", "-n", str(SCRIPT_09)], check=True)

        # Zero APK file collisions with upstream ttyd and luci-app-ttyd packages
        forbidden_base_paths = (
            "usr/bin/ttyd",
            "etc/config/ttyd",
            "etc/init.d/ttyd",
            "www/luci-static/resources/view/ttyd/term.js",
            "www/luci-static/resources/view/ttyd/config.js",
            "usr/share/luci/menu.d/luci-app-ttyd.json",
            "usr/share/rpcd/acl.d/luci-app-ttyd.json",
        )
        for rel in forbidden_base_paths:
            self.assertFalse((BASE_FILES / rel).exists(), f"APK conflict path must not exist in base-files: {rel}")

        # Validate JSON metadata & least-privilege ACL
        ucitrack = json.loads(TTYD_UCITRACK.read_text(encoding="utf-8"))
        self.assertEqual(ucitrack, {"config": "ttyd", "exec": "/usr/libexec/zwrt-ttyd-reload"})

        menu = json.loads(TTYD_MENU.read_text(encoding="utf-8"))
        self.assertGreater("zwrt-ttyd.json", "luci-app-ttyd.json")
        self.assertEqual(menu["admin/services/ttyd/ttyd"]["action"], {"type": "view", "path": "ttyd/zwrt-term"})
        self.assertEqual(menu["admin/services/ttyd/config"]["action"], {"type": "view", "path": "ttyd/zwrt-config"})

        acl_raw = TTYD_ACL.read_text(encoding="utf-8")
        self.assertNotIn("*", acl_raw)
        acl = json.loads(acl_raw)["zwrt-ttyd"]
        self.assertEqual(acl["read"]["ubus"], {"luci.zwrt-ttyd": ["status"]})
        self.assertEqual(acl["write"]["ubus"], {"luci.zwrt-ttyd": ["apply_action"]})

    def _run_09(self, board_compat: str, initial_uci: dict, *, has_docker=False, has_ttyd=True, has_samba4=False):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            etc_cfg = root / "etc/config"
            etc_init = root / "etc/init.d"
            bin_dir.mkdir(parents=True)
            etc_cfg.mkdir(parents=True)
            etc_init.mkdir(parents=True)

            uci_bin = bin_dir / "uci"
            uci_bin.write_text(UCI_SHIM, encoding="utf-8")
            uci_bin.chmod(0o755)

            jf = bin_dir / "jsonfilter"
            jf.write_text("#!/bin/sh\necho wan\n", encoding="utf-8")
            jf.chmod(0o755)

            state = root / "uci.state"
            _write_uci_state(state, initial_uci)

            (etc_cfg / "fstab").write_text("# mock\n", encoding="utf-8")
            if has_ttyd:
                (etc_cfg / "ttyd").write_text("config ttyd\n", encoding="utf-8")
            if has_docker:
                (etc_cfg / "dockerd").write_text("config globals\n", encoding="utf-8")
            if has_samba4:
                (etc_cfg / "samba4").write_text("config samba\n", encoding="utf-8")

            dt_compat = root / "compat"
            dt_compat.write_text(board_compat, encoding="utf-8")
            dt_fw = root / "default-firewall"

            src = SCRIPT_09.read_text(encoding="utf-8")
            src = src.replace("/etc/config/", str(etc_cfg) + "/")
            src = src.replace("/etc/init.d/", str(etc_init) + "/")
            src = src.replace("/etc/board.json", str(root / "board.json"))
            src = src.replace("/bin/rescan_nic", str(root / "no-rescan"))
            script = root / "09_istoreos"
            script.write_text(src, encoding="utf-8")
            script.chmod(0o755)

            env = {
                "PATH": f"{bin_dir}:/usr/bin:/bin",
                "UCI_STATE": str(state),
                "ZWRT_DT_COMPAT": str(dt_compat),
                "ZWRT_BOARD_NAME": str(root / "no-board-name"),
                "ZWRT_DT_FW": str(dt_fw),
            }
            subprocess.run(["sh", str(script)], env=env, check=True)
            return _read_uci_state(state)

    def test_09_istoreos_exempts_g100_and_preserves_upgrade_settings(self):
        # G100S and G100P must preserve explicit TTYD bindings (device, IP, Unix socket)
        for compat in ("zte,g100s-17n3\0", "zte,g100p-17n3-256m\0", "zte,g100p-17n6\0"):
            for iface in ("@lan", "br-lan", "192.168.100.1", "/var/run/ttyd.sock"):
                with self.subTest(compat=compat, iface=iface):
                    out = self._run_09(
                        compat,
                        {
                            "system.@system[0].zonename": "UTC",
                            "ttyd.@ttyd[0].interface": iface,
                            "samba4.@samba[0].interface": "lan",
                        },
                        has_ttyd=True,
                        has_samba4=True,
                    )
                    self.assertEqual(out.get("ttyd.@ttyd[0].interface"), iface)
                    self.assertEqual(out.get("samba4.@samba[0].interface"), "lan")
                    # Fresh install still initializes timezone and LuCI apply defaults
                    self.assertEqual(out.get("system.@system[0].zonename"), "Asia/Shanghai")
                    self.assertEqual(out.get("luci.apply.rollback"), "30")
                    self.assertEqual(out.get("luci.apply.holdoff"), "2")
                    self.assertEqual(out.get("system.@system[0].istoreos_defaults_init"), "1")

        # Keep-config upgrade preserves custom timezone, Docker data_root, and LuCI apply timers
        upgraded = self._run_09(
            "zte,g100s-17n3\0",
            {
                "system.@system[0].g100s_idle_svc_init": "1",
                "system.@system[0].zonename": "America/Los_Angeles",
                "dockerd.globals.data_root": "/mnt/usb/docker",
                "luci.apply.rollback": "60",
                "luci.apply.holdoff": "5",
                "ttyd.@ttyd[0].interface": "192.168.100.1",
            },
            has_docker=True,
        )
        self.assertEqual(upgraded.get("system.@system[0].zonename"), "America/Los_Angeles")
        self.assertEqual(upgraded.get("dockerd.globals.data_root"), "/mnt/usb/docker")
        self.assertEqual(upgraded.get("luci.apply.rollback"), "60")
        self.assertEqual(upgraded.get("luci.apply.holdoff"), "5")
        self.assertEqual(upgraded.get("ttyd.@ttyd[0].interface"), "192.168.100.1")

        # Non-G100 non-router board retains upstream behavior
        other = self._run_09("x86,generic\0", {"ttyd.@ttyd[0].interface": "@lan"}, has_ttyd=True)
        self.assertNotIn("ttyd.@ttyd[0].interface", other)

    def _run_95(self, initial_uci: dict, *, disabled_services=(), smartd_conf="/dev/hdb -H\n",
                mdadm_conf="", rc_local=None, avahi_services=(), ksmbd_conf=None,
                ttyd_source=TTYD_INIT, expect_guard_failure=False):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            etc_dir = root / "etc"
            cfg_dir = etc_dir / "config"
            init_dir = etc_dir / "init.d"
            flags_dir = root / "flags"
            proc_dt = root / "proc/device-tree"
            libexec = root / "usr/libexec"
            for d in (bin_dir, cfg_dir, init_dir, flags_dir, proc_dt, libexec,
                      etc_dir / "apk/repositories.d", etc_dir / "avahi/services",
                      etc_dir / "ksmbd"):
                d.mkdir(parents=True, exist_ok=True)

            uci_bin = bin_dir / "uci"
            uci_bin.write_text(UCI_SHIM, encoding="utf-8")
            uci_bin.chmod(0o755)
            logger_bin = bin_dir / "logger"
            logger_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            logger_bin.chmod(0o755)

            state = root / "uci.state"
            _write_uci_state(state, initial_uci)
            log_path = root / "init.log"
            log_path.write_text("", encoding="utf-8")

            (proc_dt / "compatible").write_text("zte,g100s-17n3\0", encoding="utf-8")
            (root / "proc/mtd").write_text('mtd1: 1d000000 00020000 "ubi"\n', encoding="utf-8")
            (etc_dir / "openwrt_release").write_text("DISTRIB_REVISION='r12345'\n", encoding="utf-8")
            (cfg_dir / "ttyd").write_text("config ttyd\n", encoding="utf-8")
            (cfg_dir / "cpufreq").write_text("config cpufreq\n", encoding="utf-8")
            (cfg_dir / "ucitrack").write_text("", encoding="utf-8")
            (libexec / "zwrt-ttyd-reload").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            (libexec / "zwrt-ttyd-reload").chmod(0o755)

            if smartd_conf is not None:
                (etc_dir / "smartd.conf").write_text(smartd_conf, encoding="utf-8")
            if mdadm_conf:
                (etc_dir / "mdadm.conf").write_text(mdadm_conf, encoding="utf-8")
            if rc_local is not None:
                (etc_dir / "rc.local").write_text(rc_local, encoding="utf-8")
                (etc_dir / "rc.local").chmod(0o755)
            for name in avahi_services:
                (etc_dir / "avahi/services" / name).write_text("<service-group/>\n", encoding="utf-8")
            if ksmbd_conf is not None:
                (etc_dir / "ksmbd/ksmbd.conf").write_text(ksmbd_conf, encoding="utf-8")

            services = ("zram", "cpufreq", "g100s-lowlat", "ttyd", "ksmbd",
                        "wsdd2", "avahi-daemon", "dbus", "mdadm", "smartd")
            for svc in services:
                flag = flags_dir / svc
                if svc not in disabled_services:
                    flag.write_text("1", encoding="utf-8")
                _make_init_stub(init_dir / svc, flag, log_path, svc)
            ttyd = init_dir / "ttyd"
            ttyd_source = ttyd.read_text().removesuffix("exit 0\n") + ttyd_source
            ttyd.write_text(ttyd_source)

            src = SCRIPT_95.read_text(encoding="utf-8")
            src = src.replace("/proc/device-tree/compatible", str(proc_dt / "compatible"))
            src = src.replace("/proc/mtd", str(root / "proc/mtd"))
            src = src.replace("/etc/", str(etc_dir) + "/")
            src = src.replace("[ -x /usr/libexec/zwrt-ttyd-reload ]", f"[ -x {libexec / 'zwrt-ttyd-reload'} ]")
            src = src.replace("/usr/libexec/rpcd/netports", str(root / "no-netports"))
            src = src.replace("/lib/functions/zwrt-ksmbd.sh", str(root / "no-ksmbd-helper"))
            script = root / "95-defaults"
            script.write_text(src, encoding="utf-8")
            script.chmod(0o755)

            env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "UCI_STATE": str(state)}
            result = subprocess.run(["sh", str(script)], env=env)
            self.assertEqual(result.returncode, int(expect_guard_failure))
            if expect_guard_failure:
                self.assertFalse((init_dir / "ttyd").exists())
                self.assertEqual((init_dir / "ttyd.pending").read_text(), ttyd_source)

            enabled_after = {svc: (flags_dir / svc).exists() for svc in services}
            actions = [ln for ln in log_path.read_text(encoding="utf-8").splitlines() if ln]
            rc_after = (etc_dir / "rc.local").read_text(encoding="utf-8") if (etc_dir / "rc.local").exists() else None
            return _read_uci_state(state), enabled_after, actions, rc_after

    def test_95_fresh_install_ttyd_lan_zero_idle_and_ucitrack(self):
        uci_out, enabled, actions, rc_after = self._run_95(
            {
                "dhcp.@dnsmasq[0].filter_aaaa": "1",
                "ttyd.@ttyd[0]": "ttyd",
                "ttyd.@ttyd[0].interface": "@lan",
                "ttyd.@ttyd[0].command": "/bin/login",
            },
            rc_local="# Put custom commands here\nexit 0\n",
        )
        # TTYD stays bound to @lan, disabled in UCI (0 idle RAM), NEVER disables init script
        self.assertEqual(uci_out["ttyd.@ttyd[0].interface"], "@lan")
        self.assertEqual(uci_out["ttyd.@ttyd[0].enable"], "0")
        self.assertTrue(enabled["ttyd"])
        self.assertNotIn("ttyd:disable", actions)
        # ucitrack registered for ttyd
        self.assertEqual(uci_out["ucitrack.@ttyd[0].exec"], "/usr/libexec/zwrt-ttyd-reload")
        # DNS filter_aaaa cleared once on fresh install + sentinel set
        self.assertEqual(uci_out["dhcp.@dnsmasq[0].filter_aaaa"], "0")
        self.assertEqual(uci_out["system.@system[0].g100s_dns_init"], "1")
        # Idle discovery/storage disabled once; ksmbd on-demand init never disabled
        self.assertTrue(enabled["ksmbd"])
        for idle_svc in ("wsdd2", "avahi-daemon", "dbus", "mdadm", "smartd"):
            self.assertFalse(enabled[idle_svc], f"{idle_svc} should be disabled on clean unconfigured install")
        # No rc.local IRQ injection
        self.assertNotIn("mt7996e", rc_after)
        self.assertIn("g100s-lowlat:start", actions)

    def test_95_unmatched_ttyd_init_defers_migration_and_blocks_boot(self):
        for changed in (TTYD_INIT.replace("interface::1", "interface:0:1"),
                        TTYD_INIT.replace("network_get_device", "network_get_physdev"),
                        "#!/bin/sh\n# /usr/libexec/zwrt-ttyd-reload check\n"):
            with self.subTest(source=changed):
                state, enabled, actions, _ = self._run_95(
                    {"ttyd.@ttyd[0].enable": "1"}, ttyd_source=changed, expect_guard_failure=True)
                self.assertNotIn("system.@system[0].g100s_idle_svc_init", state)
                self.assertNotIn("ucitrack.@ttyd[0].exec", state)
                self.assertTrue(enabled["ttyd"])
                self.assertFalse(any(a.startswith("ttyd:") for a in actions))

    def test_95_upgrade_preserves_user_dns_ttyd_disabled_services_and_migrates_rc_local(self):
        legacy_rc = (
            "# User header\n"
            "echo custom-user-cmd\n"
            "MT_IRQ=$(awk -F: '/mt7996e/{gsub(/ /,\"\",$1); print $1; exit}' /proc/interrupts)\n"
            '[ -n "$MT_IRQ" ] && [ -w "/proc/irq/$MT_IRQ/smp_affinity" ] && echo 2 > "/proc/irq/$MT_IRQ/smp_affinity" 2>/dev/null || true\n'
            "exit 0\n"
        )
        uci_out, enabled, actions, rc_after = self._run_95(
            {
                "system.@system[0].g100s_idle_svc_init": "1",
                "dhcp.@dnsmasq[0].filter_aaaa": "1",
                "ttyd.@ttyd[0]": "ttyd",
                "ttyd.@ttyd[0].interface": "192.168.100.1",
                "ttyd.@ttyd[0].enable": "1",
            },
            disabled_services=("zram", "cpufreq", "g100s-lowlat", "ttyd"),
            rc_local=legacy_rc,
        )
        # Explicit filter_aaaa=1 preserved across upgrade
        self.assertEqual(uci_out["dhcp.@dnsmasq[0].filter_aaaa"], "1")
        # Explicit ttyd interface & enable preserved
        self.assertEqual(uci_out["ttyd.@ttyd[0].interface"], "192.168.100.1")
        self.assertEqual(uci_out["ttyd.@ttyd[0].enable"], "1")
        # User-disabled zram, cpufreq, g100s-lowlat respected (not re-enabled or started)
        for svc in ("zram", "cpufreq", "g100s-lowlat"):
            self.assertFalse(enabled[svc], f"User-disabled {svc} must stay disabled on upgrade")
            self.assertNotIn(f"{svc}:enable", actions)
            self.assertNotIn(f"{svc}:start", actions)
        # A missing startup link is a disable, even with an enabled UCI section.
        self.assertFalse(enabled["ttyd"])
        self.assertFalse(any(a.startswith("ttyd:") for a in actions))
        self.assertNotIn("system.@system[0].g100s_ttyd_svc_migrated", uci_out)
        # Exact legacy 2-line IRQ stanza migrated out of rc.local while user line kept
        self.assertIn("echo custom-user-cmd", rc_after)
        self.assertNotIn("MT_IRQ=", rc_after)
        self.assertNotIn("smp_affinity", rc_after)

        # Subsequent upgrade after sentinel: user explicitly disables ttyd -> stays disabled!
        _, enabled2, actions2, _ = self._run_95(
            {
                "system.@system[0].g100s_idle_svc_init": "1",
                "system.@system[0].g100s_ttyd_svc_migrated": "1",
                "ttyd.@ttyd[0]": "ttyd",
                "ttyd.@ttyd[0].enable": "0",
            },
            disabled_services=("ttyd",),
        )
        self.assertFalse(enabled2["ttyd"])
        self.assertNotIn("ttyd:enable", actions2)

    def test_95_ksmbd_and_standalone_smartd_evaluated_independently(self):
        # Active ksmbd share preserves wsdd2, avahi-daemon, dbus
        _, enabled_smb, _, _ = self._run_95(
            {"ksmbd.@share[0]": "share", "ksmbd.@share[0].path": "/mnt/sda1"}
        )
        for svc in ("ksmbd", "wsdd2", "avahi-daemon", "dbus"):
            self.assertTrue(enabled_smb[svc], f"Active ksmbd share must keep {svc} enabled")

        # Standalone disk smartd.conf preserves smartd even when mdadm has zero RAID arrays
        _, enabled_smart, _, _ = self._run_95(
            {},
            smartd_conf="DEVICESCAN -a -o on -S on\n",
        )
        self.assertTrue(enabled_smart["smartd"], "Standalone smartd config must stay enabled without RAID")
        self.assertFalse(enabled_smart["mdadm"], "mdadm without arrays should still be disabled")

        # Custom Avahi service preserves avahi-daemon & dbus while wsdd2 stays disabled without SMB
        _, enabled_avahi, _, _ = self._run_95(
            {},
            avahi_services=("timemachine.service",),
        )
        self.assertTrue(enabled_avahi["avahi-daemon"])
        self.assertTrue(enabled_avahi["dbus"])
        self.assertFalse(enabled_avahi["wsdd2"])

    def test_zwrt_ttyd_reload_preserves_startup_and_guards_logical_interface(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            uci_bin = bin_dir / "uci"
            uci_bin.write_text(UCI_SHIM, encoding="utf-8")
            uci_bin.chmod(0o755)
            logger_bin = bin_dir / "logger"
            logger_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            logger_bin.chmod(0o755)

            state = root / "uci.state"
            conf = root / "ttyd.conf"
            conf.write_text("config ttyd\n", encoding="utf-8")
            flag = root / "ttyd.enabled"
            log_path = root / "ttyd.log"
            log_path.write_text("", encoding="utf-8")
            init_stub = root / "ttyd.init"
            _make_init_stub(init_stub, flag, log_path, "ttyd")

            resolver = root / "resolve.sh"
            resolver.write_text('#!/bin/sh\nprintf "%s" "$MOCK_LAN_DEV"\n', encoding="utf-8")
            resolver.chmod(0o755)

            base_env = {
                "PATH": f"{bin_dir}:/usr/bin:/bin",
                "UCI_STATE": str(state),
                "UCI_BIN": str(uci_bin),
                "TTYD_INIT": str(init_stub),
                "TTYD_CONF": str(conf),
                "TTYD_NET_RESOLVER": str(resolver),
            }

            # Save & Apply cannot restore a missing S99ttyd; only explicit recovery can.
            _write_uci_state(state, {
                "ttyd.@ttyd[0]": "ttyd",
                "ttyd.@ttyd[0].enable": "1",
                "ttyd.@ttyd[0].interface": "@lan",
            })
            res = subprocess.run(["sh", str(TTYD_RELOAD)], env={**base_env, "MOCK_LAN_DEV": "br-lan"}, check=False)
            self.assertEqual(res.returncode, 0)
            self.assertFalse(flag.exists())
            self.assertEqual(log_path.read_text(), "")
            subprocess.run(["sh", str(TTYD_RELOAD), "enable_and_start"],
                           env={**base_env, "MOCK_LAN_DEV": "br-lan"}, check=True)
            self.assertTrue(flag.exists())
            self.assertEqual(log_path.read_text(encoding="utf-8").splitlines(), ["ttyd:enable", "ttyd:reload"])

            # 2) Unresolved @lan must refuse silent all-interface WAN exposure
            log_path.write_text("", encoding="utf-8")
            res2 = subprocess.run(["sh", str(TTYD_RELOAD)], env={**base_env, "MOCK_LAN_DEV": ""}, check=False)
            self.assertNotEqual(res2.returncode, 0)
            self.assertEqual(log_path.read_text(encoding="utf-8"), "")

            # 3) Disabled ttyd reloads cleanly so procd stops idle daemon
            _write_uci_state(state, {
                "ttyd.@ttyd[0]": "ttyd",
                "ttyd.@ttyd[0].enable": "0",
                "ttyd.@ttyd[0].interface": "@lan",
            })
            res3 = subprocess.run(["sh", str(TTYD_RELOAD)], env={**base_env, "MOCK_LAN_DEV": "br-lan"}, check=False)
            self.assertEqual(res3.returncode, 0)
            self.assertEqual(log_path.read_text(encoding="utf-8").splitlines(), ["ttyd:reload"])

    def test_ttyd_boot_and_direct_init_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            init, state, conf = root / "ttyd.init", root / "state", root / "ttyd"
            resolver, uci = root / "resolver", root / "uci"
            uci.write_text(UCI_SHIM)
            resolver.write_text('#!/bin/sh\nprintf %s "$DEVICE"\n')
            uci.chmod(0o755)
            resolver.chmod(0o755)
            conf.touch()
            _write_uci_state(state, {"ttyd.@ttyd[0]": "ttyd", "ttyd.@ttyd[0].interface": "@lan"})
            # The feed performs its own lookup after the preflight. A second
            # empty result must not reach procd_open_instance either.
            init.write_text(TTYD_INIT)
            init.chmod(0o755)
            env = dict(os.environ, UCI_BIN=str(uci), UCI_STATE=str(state), TTYD_INIT=str(init),
                       TTYD_CONF=str(conf), TTYD_NET_RESOLVER=str(resolver), STARTUP="1",
                       DEVICE="br-lan", SECOND_DEVICE="br-lan")
            code = SCRIPT_95.read_text().split("guard_ttyd_init() {", 1)[1].split('if [ "$_idle_svc_init"', 1)[0]
            code = ("guard_ttyd_init() {" + code).replace("/etc/init.d/ttyd", str(init))
            code = code.replace("/usr/libexec/zwrt-ttyd-reload", str(TTYD_RELOAD))
            # A failed or silently ignored rename must block startup until a good retry.
            for status in (0, 1):
                # A feed upgrade may supply a new init after a failed previous boot.
                (root / "ttyd.init.pending").write_text("# older failed migration\n")
                init.write_text(TTYD_INIT)
                failed_mv = f"mv() {{ return {status}; }}; logger() {{ :; }}; "
                self.assertNotEqual(subprocess.run(["sh", "-c", failed_mv + code], env=env).returncode, 0)
                self.assertFalse(init.exists())
                self.assertEqual((root / "ttyd.init.pending").read_text(), TTYD_INIT)
                subprocess.run(["sh", "-c", code], env=env, check=True)
                self.assertFalse((root / "ttyd.init.pending").exists())
            subprocess.run(["sh", "-c", code], env=env, check=True)
            self.assertEqual(init.read_text().count("zwrt-ttyd-reload check"), 1)
            network = root / "network.sh"
            network.write_text('network_get_device() { device="$SECOND_DEVICE"; }\n')
            init.write_text(init.read_text().replace("/lib/functions/network.sh", str(network)))

            def invoke(action, **overrides):
                return subprocess.run(["bash", "-c", '. "$TTYD_INIT"; ttyd_instance'],
                                      env={**env, "action": action, **overrides}, capture_output=True)
            for action in ("boot", "start", "restart", "reload", "trace"):
                with self.subTest(action=action):
                    for override in ({"DEVICE": ""}, {"SECOND_DEVICE": ""}):
                        result = invoke(action, **override)
                        self.assertNotEqual(result.returncode, 0)
                        self.assertEqual(result.stdout, b"")
                    self.assertEqual(invoke(action).stdout, b"started:br-lan")
            for action in ("boot", "reload"):
                self.assertNotEqual(invoke(action, STARTUP="0").returncode, 0)

    def test_rpcd_status_and_actions(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            sys_net = root / "sys_net"
            (sys_net / "br-lan").mkdir(parents=True)
            bin_dir.mkdir()

            uci_bin = bin_dir / "uci"
            uci_bin.write_text(UCI_SHIM, encoding="utf-8")
            uci_bin.chmod(0o755)
            ubus_bin = bin_dir / "ubus"
            ubus_bin.write_text('#!/bin/sh\necho \'{"ttyd":{"instances":{}}}\'\n', encoding="utf-8")
            ubus_bin.chmod(0o755)

            state = root / "uci.state"
            changes = root / "uci.changes"
            conf = root / "ttyd.conf"
            conf.write_text("config ttyd\n", encoding="utf-8")
            fake_bin = root / "ttyd.bin"
            fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            fake_bin.chmod(0o755)
            flag = root / "ttyd.enabled"
            flag.write_text("1", encoding="utf-8")
            log_path = root / "ttyd.log"
            log_path.write_text("", encoding="utf-8")
            init_stub = root / "ttyd.init"
            _make_init_stub(init_stub, flag, log_path, "ttyd")
            resolver = root / "resolve.sh"
            resolver.write_text('#!/bin/sh\nprintf "%s" "${MOCK_LAN_DEV-br-lan}"\n', encoding="utf-8")
            resolver.chmod(0o755)
            tcp4 = root / "tcp"
            tcp6 = root / "tcp6"
            crt = root / "uhttpd.crt"
            key = root / "uhttpd.key"
            crt.write_text("CERT\n", encoding="utf-8")
            key.write_text("KEY\n", encoding="utf-8")

            env_base = {
                "PATH": f"{bin_dir}:/usr/bin:/bin",
                "UCI_STATE": str(state),
                "UCI_CHANGES": str(changes),
                "UCI_BIN": str(uci_bin),
                "UBUS_BIN": str(ubus_bin),
                "TTYD_BIN": str(fake_bin),
                "TTYD_INIT": str(init_stub),
                "TTYD_CONF": str(conf),
                "TTYD_RELOAD": str(TTYD_RELOAD),
                "TTYD_UCITRACK_JSON": str(TTYD_UCITRACK),
                "TTYD_PROC_NET_TCP": str(tcp4),
                "TTYD_PROC_NET_TCP6": str(tcp6),
                "TTYD_PROC_ROOT": str(root / "proc"),
                "TTYD_PIDOF_OVERRIDE": "",
                "TMPDIR": str(root),
                "TTYD_SYS_NET": str(sys_net),
                "TTYD_UHTTPD_CRT": str(crt),
                "TTYD_UHTTPD_KEY": str(key),
                "TTYD_NET_RESOLVER": str(resolver),
                "TTYD_WAIT_STEPS": "1",
            }

            def call(method, payload=None, extra_env=None):
                env = {**env_base, **(extra_env or {})}
                out = subprocess.check_output(
                    ["sh", str(TTYD_RPCD), "call", method],
                    input=json.dumps(payload) if payload is not None else "",
                    env=env,
                    text=True,
                )
                return json.loads(out)

            def listener(pid, *args):
                proc = root / "proc" / str(pid)
                (proc / "fd").mkdir(parents=True, exist_ok=True)
                fd = proc / "fd/3"
                fd.unlink(missing_ok=True)
                fd.symlink_to("socket:[12345]")
                argv = ["/usr/bin/ttyd", "-i", "br-lan", *args, "/bin/login"]
                (proc / "cmdline").write_bytes(("\0".join(argv) + "\0").encode())

            listener(4242)
            listener(5001, "-S", "-C", str(crt), "-K", str(key))

            # list schema
            listed = json.loads(subprocess.check_output(["sh", str(TTYD_RPCD), "list"], env=env_base, text=True))
            self.assertEqual(listed, {"status": {}, "apply_action": {"action": "str"}})

            # 1) Multi-section: section 0 disabled, section 1 enabled on port 7681 + TCP listen
            _write_uci_state(state, {
                "ttyd.@ttyd[0]": "ttyd",
                "ttyd.@ttyd[0].enable": "0",
                "ttyd.@ttyd[0].port": "7680",
                "ttyd.@ttyd[1]": "ttyd",
                "ttyd.@ttyd[1].enable": "1",
                "ttyd.@ttyd[1].port": "7681",
                "ttyd.@ttyd[1].interface": "@lan",
                "ttyd.@ttyd[1].command": "/bin/login",
            })
            # 7681 = 0x1E01
            tcp4.write_text(
                "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
                "   0: 00000000:1E01 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345\n",
                encoding="utf-8",
            )
            tcp6.write_text("", encoding="utf-8")
            changes.write_text("ttyd.@ttyd[1].port='7681'\n", encoding="utf-8")
            st = call("status", extra_env={"TTYD_PIDOF_OVERRIDE": "4242"})
            self.assertTrue(st["config_enabled"])
            self.assertEqual(st["active_index"], 1)
            self.assertEqual(st["port"], "7681")
            self.assertEqual(st["resolved_interface"], "br-lan")
            self.assertTrue(st["process_running"])
            self.assertEqual(st["pid"], 4242)
            self.assertTrue(st["listen_ipv4"])
            self.assertFalse(st["listen_ipv6"])
            self.assertTrue(st["listener_available"])
            self.assertFalse(st["port_conflict"])
            self.assertTrue(st["has_pending_changes"])

            # 2) Port conflict: port 7681 listening while ttyd process is NOT running
            changes.write_text("", encoding="utf-8")
            st_conflict = call("status", extra_env={"TTYD_PIDOF_OVERRIDE": ""})
            self.assertFalse(st_conflict["process_running"])
            self.assertFalse(st_conflict["listener_available"])
            self.assertTrue(st_conflict["port_conflict"])

            # 3) enable_https_tls configures uhttpd cert+key and verifies actual readiness
            _write_uci_state(state, {
                "ttyd.@ttyd[0]": "ttyd",
                "ttyd.@ttyd[0].enable": "1",
                "ttyd.@ttyd[0].interface": "@lan",
                "ttyd.@ttyd[0].command": "/bin/login",
            })
            res_tls = call("apply_action", {"action": "enable_https_tls"}, extra_env={"TTYD_PIDOF_OVERRIDE": "5001"})
            self.assertTrue(res_tls["ok"])
            self.assertTrue(res_tls["status"]["ssl"])
            saved = _read_uci_state(state)
            self.assertEqual(saved["ttyd.@ttyd[0].ssl"], "1")
            self.assertEqual(saved["ttyd.@ttyd[0].ssl_cert"], str(crt))
            self.assertEqual(saved["ttyd.@ttyd[0].ssl_key"], str(key))

            original = {"ttyd.@ttyd[0]": "ttyd", "ttyd.@ttyd[0].enable": "1",
                        "ttyd.@ttyd[0].interface": "@lan", "ttyd.@ttyd[0].command": "/bin/login"}
            def apply(action, **overrides):
                return call("apply_action", {"action": action}, overrides)

            # Saved TLS alone cannot turn a stale HTTP listener into a success.
            _write_uci_state(state, original)
            stale = apply("enable_https_tls", TTYD_PIDOF_OVERRIDE="4242")
            self.assertFalse(stale["ok"])
            self.assertFalse(stale["status"]["runtime_matches"])
            self.assertFalse(apply("restart", TTYD_PIDOF_OVERRIDE="9999")["ok"])

            for action in ("enable_https_tls", "start", "restart", "enable_and_start"):
                with self.subTest(unresolved=action):
                    log_path.write_text("")
                    _write_uci_state(state, original)
                    result = apply(action, MOCK_LAN_DEV="", TTYD_PIDOF_OVERRIDE="5001")
                    self.assertFalse(result["ok"])
                    self.assertEqual(log_path.read_text(), "")
                    self.assertEqual(_read_uci_state(state), original)
            _write_uci_state(state, {**original, "ttyd.@ttyd[1]": "ttyd",
                                     "ttyd.@ttyd[1].interface": "@"})
            self.assertFalse(apply("restart", TTYD_PIDOF_OVERRIDE="4242")["ok"])
            self.assertEqual(log_path.read_text(), "")

            for action, fail, initial in (
                ("enable_https_tls", "set ttyd.@ttyd[0].ssl_key=" + str(key), original),
                ("enable_https_tls", "commit", original),
                ("enable_and_start", "add", {}),
                ("enable_and_start", "set ttyd.@ttyd[0].command=/bin/login", {}),
                ("enable_and_start", "commit", {}),
                ("stop", "set ttyd.@ttyd[1].enable=0", {**original, "ttyd.@ttyd[1]": "ttyd"}),
                ("stop", "commit", original),
            ):
                with self.subTest(action=action, failed_write=fail):
                    _write_uci_state(state, initial)
                    result = apply(action, UCI_FAIL=fail, TTYD_PIDOF_OVERRIDE="" if action == "stop" else "5001")
                    self.assertFalse(result["ok"])
                    self.assertEqual(result["error"], "config_write_failed")
                    self.assertEqual(_read_uci_state(state), initial)
                    self.assertEqual(log_path.read_text(), "")
            for action in ("enable_https_tls", "stop"):
                _write_uci_state(state, original)
                result = apply(action, UCI_IGNORE_COMMIT="1", TTYD_PIDOF_OVERRIDE="5001")
                self.assertEqual(result["error"], "config_mismatch")
                self.assertEqual(log_path.read_text(), "")

            # Failed creation must not leave a new empty config or any private deltas.
            conf.unlink()
            _write_uci_state(state, {})
            self.assertFalse(apply("enable_and_start", UCI_FAIL="add")["ok"])
            self.assertFalse(conf.exists())
            conf.write_text("config ttyd\n")
            _write_uci_state(state, original)
            changes.write_text("ttyd.@ttyd[0].port='9999'\n")
            self.assertEqual(apply("stop")["error"], "pending_changes")
            self.assertEqual(_read_uci_state(state), original)
            self.assertEqual(log_path.read_text(), "")
            changes.write_text("")

            flag.unlink()
            for action in ("start", "restart", "enable_https_tls"):
                self.assertFalse(apply(action, TTYD_PIDOF_OVERRIDE="4242")["ok"])
                self.assertFalse(flag.exists())
            _write_uci_state(state, {})
            self.assertTrue(apply("enable_and_start", TTYD_PIDOF_OVERRIDE="4242")["ok"])
            self.assertTrue(flag.exists())
            self.assertTrue(apply("restart", TTYD_PIDOF_OVERRIDE="4242")["ok"])
            self.assertFalse(apply("stop", TTYD_PIDOF_OVERRIDE="4242")["ok"])
            stopped = apply("stop")
            self.assertTrue(stopped["ok"])
            self.assertFalse(stopped["status"]["config_enabled"])

            # 4) Non-root uid refuses enable_https_tls cleanly
            _write_uci_state(state, {
                "ttyd.@ttyd[0]": "ttyd",
                "ttyd.@ttyd[0].enable": "1",
                "ttyd.@ttyd[0].uid": "1000",
                "ttyd.@ttyd[0].interface": "@lan",
                "ttyd.@ttyd[0].command": "/bin/login",
            })
            res_uid = call("apply_action", {"action": "enable_https_tls"}, extra_env={"TTYD_PIDOF_OVERRIDE": "5001"})
            self.assertFalse(res_uid["ok"])
            self.assertEqual(res_uid["error"], "non_root_uid_tls")

            # 5) Invalid action rejected
            res_bad = call("apply_action", {"action": "rm_rf"})
            self.assertFalse(res_bad["ok"])
            self.assertEqual(res_bad["error"], "invalid_action")

    def test_frontend_views_hygiene_and_behavior(self):
        dev_boast = re.compile(
            r"零常驻进程|零常驻|默认零后台进程|零后台进程|按需读取|运行态快照|免厂商白名单|"
            r"彻底消除|不占空闲内存|已修复|升级后不再|零黑洞"
        )
        for js in (TTYD_TERM_JS, TTYD_CONFIG_JS):
            subprocess.run(["node", "--check", str(js)], check=True)
            src = js.read_text(encoding="utf-8")
            self.assertNotRegex(src, r"\b(?:E|el)\(\s*['\"]header['\"]")
            self.assertNotRegex(src, r"\.(?:inner|outer)HTML\s*=|insertAdjacentHTML|document\.write|\beval\s*\(|new\s+Function\b")
            self.assertNotRegex(src, r"'require\s+poll'|poll\.add\s*\(")
            self.assertIsNone(dev_boast.search(src), f"Avoid dev-boast copy in {js.name}")

        # Run real behavioral checks in Node against zwrt-term.js and zwrt-config.js
        harness = r'''
const fs = require('fs');
const assert = require('assert');
if (!String.prototype.format) {
    String.prototype.format = function(...args) {
        let i = 0;
        return this.replace(/%s/g, () => String(args[i++] ?? ''));
    };
}

function loadLuciView(filePath, mocks) {
    let code = fs.readFileSync(filePath, 'utf8');
    const deps = [];
    code = code.replace(/^'require\s+([^']+)';\s*$/gm, (_, spec) => {
        const parts = spec.split(/\s+as\s+/);
        const mod = parts[0].trim();
        const varName = (parts[1] || mod.split('.').pop()).trim();
        deps.push([mod, varName]);
        return '';
    });
    const argNames = ['E', '_', 'L', 'window', 'fetch', 'AbortController', ...deps.map(d => d[1])];
    const fn = new Function(...argNames, code);
    const argVals = [
        mocks.E, mocks._, mocks.L, mocks.window, mocks.fetch, mocks.AbortController,
        ...deps.map(d => mocks.modules[d[0]])
    ];
    return fn(...argVals);
}

function makeNode(tag, attrs, children) {
    if (typeof attrs === 'string' || Array.isArray(attrs)) {
        children = attrs;
        attrs = {};
    }
    const ch = Array.isArray(children) ? children : (children != null ? [children] : []);
    return { tag, attrs: attrs || {}, children: ch };
}
function flattenText(node) {
    if (node == null) return '';
    if (typeof node === 'string' || typeof node === 'number') return String(node);
    if (Array.isArray(node)) return node.map(flattenText).join(' ');
    return (node.children || []).map(flattenText).join(' ');
}
function findNodes(node, pred, out = []) {
    if (!node || typeof node !== 'object') return out;
    if (Array.isArray(node)) { node.forEach(n => findNodes(n, pred, out)); return out; }
    if (pred(node)) out.push(node);
    (node.children || []).forEach(c => findNodes(c, pred, out));
    return out;
}

function makeMocks(statusObj, protocol, hostname, fetchOk) {
    let appliedCalls = [];
    return {
        appliedCalls,
        E: makeNode,
        _: s => s,
        L: {
            url: p => '/cgi-bin/luci/' + p,
            dom: { content: (el, kids) => { el.children = Array.isArray(kids) ? kids : [kids]; } }
        },
        window: { location: { protocol, hostname, host: hostname, pathname: '/cgi-bin/luci/admin/services/ttyd', search: '' } },
        fetch: () => fetchOk ? Promise.resolve({ type: 'basic', status: 200, ok: true }) : Promise.reject(new Error('net::ERR_CERT_AUTHORITY_INVALID')),
        AbortController: class { abort() {} },
        modules: {
            view: { extend: obj => obj },
            rpc: {
                declare: spec => (...args) => {
                    if (spec.method === 'status') return Promise.resolve(statusObj);
                    appliedCalls.push([spec.method, args]);
                    return Promise.resolve({ ok: true, status: statusObj });
                }
            },
            uci: { load: () => Promise.resolve(), sections: () => [] },
            ui: { addNotification: () => {} },
            form: {
                Map: class {
                    section() { return { option: () => ({ depends() {}, value() {} }) }; }
                    render() { return Promise.resolve(makeNode('div', { class: 'mock-map' }, 'FORM')); }
                },
                TypedSection: 'TypedSection', Flag: 'Flag', Value: 'Value', DynamicList: 'DynamicList', ListValue: 'ListValue'
            },
            'tools.widgets': { DeviceSelect: 'DeviceSelect' }
        }
    };
}

(async () => {
    const termPath = process.argv[1];
    const cfgPath = process.argv[2];

    // Case 1: Disabled config -> actionable Chinese card, ZERO blank iframe
    {
        const st = { binary_present: true, config_present: true, config_enabled: false, service_enabled: true, process_running: false, listener_available: false, port: '7681' };
        const m = makeMocks(st, 'http:', '192.168.100.1', true);
        const v = loadLuciView(termPath, m);
        const dom = v.render(st);
        assert.strictEqual(findNodes(dom, n => n.tag === 'iframe').length, 0);
        assert.ok(flattenText(dom).includes('立即启用并启动终端'));
    }

    // Case 2: HTTPS LuCI + HTTP TTYD -> mixed-content detected BEFORE iframe!
    {
        const st = { binary_present: true, config_present: true, config_enabled: true, service_enabled: true, process_running: true, listener_available: true, listen_ipv4: true, ssl: false, uhttpd_tls_available: true, port: '7681', command: '/bin/login' };
        const m = makeMocks(st, 'https:', '192.168.100.1', true);
        const v = loadLuciView(termPath, m);
        const dom = v.render(st);
        assert.strictEqual(findNodes(dom, n => n.tag === 'iframe').length, 0, 'Must never render blocked mixed-content iframe');
        const txt = flattenText(dom);
        assert.ok(txt.includes('混合内容'));
        assert.ok(txt.includes('一键开启终端 HTTPS'));
        assert.ok(txt.includes('新窗口以 HTTP 打开终端'));
    }

    // Case 3: HTTP LuCI + running HTTP TTYD on IPv6 literal -> proper bracketed iframe URL
    {
        const st = { binary_present: true, config_present: true, config_enabled: true, service_enabled: true, process_running: true, listener_available: true, listen_ipv6: true, ssl: false, port: '7681', command: '/bin/login' };
        const m = makeMocks(st, 'http:', 'fd00::1', true);
        const v = loadLuciView(termPath, m);
        const dom = v.render(st);
        const iframes = findNodes(dom, n => n.tag === 'iframe');
        assert.strictEqual(iframes.length, 1);
        assert.strictEqual(iframes[0].attrs.src, 'http://[fd00::1]:7681/');
    }

    // Case 4: Malicious javascript: url_override rejected, relative /ttyd/ accepted under HTTPS
    {
        const stBad = { binary_present: true, config_present: true, config_enabled: true, service_enabled: true, process_running: true, listener_available: true, url_override: 'javascript:alert(1)', port: '7681', command: '/bin/login' };
        const vBad = loadLuciView(termPath, makeMocks(stBad, 'https:', '192.168.100.1', true));
        assert.strictEqual(findNodes(vBad.render(stBad), n => n.tag === 'iframe').length, 0);

        const stRel = { ...stBad, url_override: '/ttyd/' };
        const vRel = loadLuciView(termPath, makeMocks(stRel, 'https:', '192.168.100.1', true));
        const iframes = findNodes(vRel.render(stRel), n => n.tag === 'iframe');
        assert.strictEqual(iframes.length, 1);
        assert.strictEqual(iframes[0].attrs.src, 'https://192.168.100.1/ttyd/');
    }

    // Case 5: zwrt-config.js renders 5-stage runtime card + stock CBI form
    {
        const st = { binary_present: true, config_present: true, config_enabled: true, service_enabled: false, process_running: false, listener_available: false, port: '7681', command: '/bin/login' };
        const m = makeMocks(st, 'http:', '192.168.100.1', false);
        const v = loadLuciView(cfgPath, m);
        const dom = await v.render(st);
        const txt = flattenText(dom);
        assert.ok(txt.includes('终端运行状态检查'));
        assert.ok(txt.includes('启用并启动终端'));
        assert.ok(txt.includes('FORM'));
    }

    // Config intent is not evidence of an installed, running, listening process.
    {
        const m = makeMocks(null, 'http:', 'router', true);
        m.modules.uci.sections = () => [{ enable: '1', interface: '@lan', port: '7681' }];
        m.modules.rpc.declare = () => () => Promise.reject(new Error('rpc unavailable'));
        m.fetch = () => { throw new Error('unexpected probe'); };
        const v = loadLuciView(termPath, m);
        const st = await v.load();
        assert.strictEqual(st.config_enabled, true);
        for (const key of ['service_enabled', 'process_running', 'listener_available', 'listen_ipv4', 'listen_ipv6'])
            assert.strictEqual(st[key], null);
        const dom = v.render(st);
        assert.ok(flattenText(dom).includes('运行状态未知'));
        assert.ok(!/未运行|未监听|运行中|连接正常/.test(flattenText(dom)));
        assert.strictEqual(findNodes(dom, n => n.tag === 'iframe').length, 0);
        const config = loadLuciView(cfgPath, m);
        assert.ok(flattenText(await config.render(await config.load())).includes('暂无法读取运行状态'));
        m.modules.uci.load = () => Promise.reject(new Error('no UCI either'));
        assert.ok(flattenText(v.render(await v.load())).includes('运行状态未知'));
        const partial = { config_present: true, config_enabled: true };
        const incomplete = await config.render(partial);
        assert.ok(flattenText(incomplete).includes('暂无法读取运行状态'));
        assert.ok(!/未运行|未监听|启用并启动/.test(flattenText(incomplete)));
    }

    // Both real views must distinguish readable HTTP failures from unobservable responses.
    for (const path of [termPath, cfgPath]) {
        for (const [response, expected] of [
            [{ type: 'basic', status: 502, ok: false }, 'HTTP 502'],
            [{ type: 'cors', status: 503, ok: true }, 'HTTP 503'],
            [{ type: 'opaque', status: 0, ok: false }, '无法确认'],
            [{ type: 'opaqueredirect', status: 0, ok: false }, '无法确认'],
            [{ type: 'error', status: 0, ok: false }, '无法确认'],
            [null, '无法确认'],
            ['unsupported', '无法确认'],
            [{ type: 'cors', status: 200, ok: true }, path === termPath ? '连接正常' : '连通正常'],
        ]) {
            const st = { binary_present: true, config_present: true, config_enabled: true, service_enabled: true,
                         process_running: true, listener_available: true, port: '7681', listen_ipv4: true };
            const m = makeMocks(st, 'http:', 'router', true);
            m.fetch = response === 'unsupported' ? undefined : (url, opts) => {
                assert.strictEqual(opts.mode, 'cors');
                return response ? Promise.resolve(response) : Promise.reject(new TypeError('CORS'));
            };
            const view = loadLuciView(path, m);
            const dom = await view.render(st);
            await new Promise(resolve => setImmediate(resolve));
            const text = flattenText(dom);
            assert.ok(text.includes(expected), path + ': ' + text);
            if (expected.includes('正常')) continue;
            assert.ok(!/连接正常|连通正常|全部正常/.test(text));
        }
    }

    console.log('NODE_VIEW_CHECKS_OK');
})();
'''
        res = subprocess.run(
            ["node", "-e", harness, str(TTYD_TERM_JS), str(TTYD_CONFIG_JS)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, f"node harness failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
        self.assertIn("NODE_VIEW_CHECKS_OK", res.stdout)


if __name__ == "__main__":
    unittest.main()
