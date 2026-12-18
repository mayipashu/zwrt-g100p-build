"""Feed integration tests: no devices, host modules or real services involved."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
POLICY = Path("target/linux/zte/zx279133/base-files/lib/functions/zwrt-ksmbd.sh")
PREP = ROOT / "scripts/zwrt/prepare-ksmbd.py"
FEED = Path("feeds/packages/net/ksmbd-tools/files/ksmbd.init")

# Minimal implementation exercising the same hook boundaries as the feed.
INIT = r'''#!/bin/sh /etc/rc.common
USE_PROCD=1
smb_add_share()
{
    config_get_sane name "$1" name
    config_get_sane path "$1" path
    printf '[%s]\npath = %s\n' "$name" "$path" >>"$CONF"
}
init_config()
{
    printf '[global]\n' >"$CONF"
    config_foreach smb_add_share share
}
service_triggers()
{
    procd_add_reload_trigger "dhcp" "system" "ksmbd"
}
start_service()
{
    init_config
    modprobe ksmbd
    procd_set_param command /usr/sbin/ksmbd.mountd --n
}
stop_service()
{
    echo stop
}
'''


class Ksmbd(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.d = Path(tmp.name).resolve()
        self.init = self.d / FEED
        self.init.parent.mkdir(parents=True)
        self.init.write_text(INIT)
        policy = self.d / POLICY
        policy.parent.mkdir(parents=True)
        text = (ROOT / POLICY).read_text()
        text = re.sub(r"/(?:mnt|media|tmp|proc|etc)(?=/|\||\))", lambda m: str(self.d) + m[0], text)
        policy.write_text(text)
        self.board = self.d / "tmp/sysinfo/board_name"
        self.board.parent.mkdir(parents=True)
        self.board.write_text("zte,g100s-17n3\n")
        self.mounts = self.d / "proc/self/mounts"
        self.mounts.parent.mkdir(parents=True)
        self.mounts.write_text("")
        self.share = self.d / "mnt/disk/my files"
        self.share.mkdir(parents=True)

    def prepare(self, *args, ok=True):
        p = subprocess.run([sys.executable, PREP, "--root", self.d, *args], text=True, capture_output=True)
        self.assertEqual(p.returncode == 0, ok, p.stderr)
        return self.init.read_text()

    def sh(self, script, **env):
        p = subprocess.run(["sh", "-c", script], check=True, text=True, capture_output=True,
                           cwd=self.d, env=dict(os.environ, CONF=str(self.d / "conf"), **env))
        return p.stdout.splitlines()

    def service(self, path, disabled=False, active=False):
        source = self.prepare().replace("/lib/functions/zwrt-ksmbd.sh", str(self.d / POLICY))
        source = source.replace("/etc/ksmbd/ksmbd.conf", str(self.d / "conf"))
        source = source.replace("/sys/module/ksmbd", str(self.d / "module"))
        return self.sh(source + r'''
config_get_sane() { case "$1" in name) name=shared;; path) path="$SHARE";; esac; }
config_get_bool() { case "$1" in enabled) enabled=1;; disabled) disabled="$DISABLED";; esac; }
config_foreach() { "$1" one; }
modprobe() { echo load; }
procd_set_param() { echo start; }
pidof() { [ "$ACTIVE" = 1 ]; }
start_service
''', SHARE=str(path), DISABLED=str(int(disabled)), ACTIVE=str(int(active)))

    def test_hook_idempotence_and_feed_drift_fail_closed(self):
        self.prepare("--check", ok=False)
        once = self.prepare()
        self.assertEqual(self.prepare(), once)
        self.assertEqual(self.prepare("--check"), once)
        self.init.write_text(INIT.replace("modprobe ksmbd", "another_tool ksmbd"))
        before = self.init.read_bytes()
        self.prepare(ok=False)
        self.assertEqual(self.init.read_bytes(), before)
        self.init.write_text(once.replace("zwrt_ksmbd_share", "partial"))
        self.prepare(ok=False)

    def test_idle_unmounted_enabled_disabled_and_detach(self):
        self.assertEqual(self.service(""), [])
        self.assertEqual(self.service(self.share), [])
        self.mounts.write_text(f"/dev/fixture {self.d}/mnt/disk ext4 rw 0 0\n")
        self.assertEqual(self.service(self.share), ["load", "start"])
        self.assertEqual(self.service(self.share, disabled=True, active=True), ["stop"])
        self.mounts.write_text("")
        self.assertEqual(self.service(self.share, active=True), ["stop"])

    def test_custom_config_and_internal_share(self):
        internal = self.d / "srv/share"
        internal.mkdir(parents=True)
        self.assertEqual(self.service(internal), ["load", "start"])
        conf = self.d / "manual.conf"
        for available, expected in (("no", "off"), ("yes", "on")):
            conf.write_text(f"[global]\nworkgroup=HOME\n[docs]\npath={internal}\navailable={available}\n")
            out = self.sh('. "$POLICY"; zwrt_ksmbd_active "$MANUAL" && echo on || echo off',
                          POLICY=str(self.d / POLICY), MANUAL=str(conf))
            self.assertEqual(out, [expected])

    def test_mount_event_only_for_enabled_g100(self):
        stub = self.d / "etc/init.d/ksmbd"
        stub.parent.mkdir(parents=True)
        stub.write_text('#!/bin/sh\ncase "$1" in enabled) test "$ENABLED" = 1;; reload) echo reload;; esac\n')
        stub.chmod(0o700)
        for name, enabled, action, expected in (("zte,g100p-17n3-256m", "1", "add", ["reload"]),
                                               ("zte,g100s-17n3", "1", "remove", ["reload"]),
                                               ("zte,g100p-17n6", "1", "add", ["reload"]),
                                               ("zte,g100s-17n3", "0", "add", []),
                                               ("zte,g7615", "1", "add", [])):
            self.board.write_text(name + "\n")
            result = self.sh('. "$POLICY"; zwrt_ksmbd_event', POLICY=str(self.d / POLICY),
                             ACTION=action, ENABLED=enabled)
            self.assertEqual(result, expected)

    @unittest.skipUnless(shutil.which("make"), "host make required")
    def test_no_kernel_autoload_on_any_g100(self):
        fs = (ROOT / "package/kernel/linux/modules/fs.mk").read_text()
        line = next(line.strip() for line in fs.splitlines() if "AutoLoad,41,ksmbd" in line)
        for board, expected in (("g100s-17n3", ""), ("g100p-17n3-256m", ""), ("g100p-17n6", ""), ("g7615", "ksmbd")):
            script = f'CONFIG_TARGET_zte_zx279133_DEVICE_zte_{board}=y\nAutoLoad=$(2)\n{line}\nall:\n\t@echo "$(AUTOLOAD)"\n'
            out = subprocess.run(["make", "-f", "-"], input=script, text=True,
                                 capture_output=True, cwd=self.d, check=True)
            self.assertEqual(out.stdout.strip(), expected)


if __name__ == "__main__":
    unittest.main()
