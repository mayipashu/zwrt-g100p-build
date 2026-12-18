"""Exercise the PID 1 sentinel decision and the preinit restore marker offline."""
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "package/base-files/files"
PATCH = ROOT / "package/system/procd/patches/900-zwrt-guarded-upgrade-handoff.patch"


class RecoveryGuard(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d = Path(self.tmp.name)

    @unittest.skipUnless(shutil.which("clang"), "host clang required")
    def test_guard_compiles_and_requires_both_board_and_owned_marker(self):
        patch = PATCH.read_text()
        self.assertLess(sum(line.startswith("+") for line in patch.splitlines()), 81)
        self.assertIn("if (ret && g100_recovery_armed())", patch)
        self.assertIn("} while (hold_for_recovery);", patch)
        part = patch[patch.index("+static bool g100_recovery_armed"):patch.index(" static void upgrade_proc_cb")]
        guard = "\n".join(line[1:] for line in part.splitlines() if line.startswith("+"))
        # The fixture owner replaces uid 0; do not run the suite as root.
        guard = guard.replace("/proc/device-tree/compatible", "compatible").replace(
            "/tmp/zwrt-upgrade-recovery", "sentinel").replace("!st.st_uid", "st.st_uid == getuid()")
        source = """
#include <stdbool.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
""" + guard + "\nint main(void) { return g100_recovery_armed() ? 0 : 1; }\n"
        subprocess.run(["clang", "-std=gnu11", "-Werror", "-Wall", "-x", "c", "-", "-o", "guard"],
                       cwd=self.d, input=source, text=True, check=True)

        def check(expect):
            self.assertEqual(subprocess.run(["./guard"], cwd=self.d).returncode, int(not expect))

        b = self.d / "compatible"
        m = self.d / "sentinel"
        b.write_bytes(b"zte,g100s-17n3\0zte,zx279133\0")
        check(False)
        m.write_text("g100-writing-v1\n")
        check(True)
        b.write_bytes(b"zte,g100p-17n3-256m\0zte,zx279133\0")
        check(True)
        b.write_bytes(b"zte,g100p-17n6\0zte,zx279133\0")
        check(True)
        m.chmod(0o666)
        check(False)
        m.chmod(0o600)
        b.write_bytes(b"zte,g7615\0zte,zx279133\0")
        check(False)
        b.write_bytes(b"zte,g100p-17n3-256m\0")
        m.write_text("g100-writing-v1\nextra")
        check(False)
        m.rename(self.d / "old")
        m.symlink_to("old")
        (self.d / "old").write_text("g100-writing-v1\n")
        check(False)

    def test_preinit_requires_actual_restore_success(self):
        src = (BASE / "lib/preinit/80_mount_root").read_text()
        src = re.sub(r"/(?:etc|dev|proc|tmp)(?=/|\s)|/sysupgrade\.tgz",
                     lambda m: str(self.d) + m[0], src)
        src = src.replace("cd /\n", 'cd "$D"\n')
        for name in ("tmp/sysinfo", "etc", "dev", "proc"):
            (self.d / name).mkdir(parents=True)
        for name in ("etc/passwd", "etc/group", "etc/shadow", "proc/cmdline", "tmp/sysupgrade.tar"):
            (self.d / name).touch()
        marker = self.d / "tmp/zwrt-config-restored"
        harness = """
mount_root() { :; }
sync() { :; }
boot_run_hook() { :; }
tar() { return "$RC"; }
do_mount_root
"""
        for board, status, expected in (("zte,g100s-17n3", 0, "ok"), ("zte,g100p-17n3-256m", 1, "failed"),
                                        ("zte,g100p-17n6", 0, "ok"), ("zte,g100p-17n6", 1, "failed"),
                                        ("zte,g7615", 1, None)):
            marker.unlink(missing_ok=True)
            (self.d / "tmp/sysinfo/board_name").write_text(board + "\n")
            cmd = f'INITRAMFS=1; D="{self.d}"; RC={status}\n' + src + "\n" + harness
            subprocess.run(["sh", "-c", cmd], cwd=self.d, check=True, capture_output=True)
            self.assertEqual(marker.read_text().strip() if marker.exists() else None, expected)

if __name__ == "__main__":
    unittest.main()
