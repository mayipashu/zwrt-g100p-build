# SPDX-License-Identifier: GPL-2.0-only
"""Compare the documented first-boot addresses with the production UCI script."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / 'tools/g100s-17n3'
SCRIPT = ROOT / 'package/zte/zte-pon-tools/files/99-zte-onu-network'


class LanDefaults(unittest.TestCase):
    def run_defaults(self, board, saved):
        stub = """
board_name() { printf '%s\\n' "$BOARD"; }
uci() {
    if [ "$1" = -q ]; then shift; fi
    case "$1" in
        get) printf '%s\\n' "$INITIALIZED";;
        show) return 0;;
        set) printf '%s\\n' "$2";;
        commit) :;;
        *) exit 2;;
    esac
}
"""
        code = SCRIPT.read_text().replace('. /lib/functions/system.sh', stub)
        self.assertNotIn('. /lib/', code)
        with tempfile.TemporaryDirectory() as tmp:
            return subprocess.check_output(["sh", "-c", code], cwd=tmp, text=True,
                    env=dict(os.environ, BOARD=board, INITIALIZED='1' if saved else '0'))

    def test_install_and_upgrade(self):
        for board, ip, script in (
            ("zte,g100s-17n3", "192.168.100.1", "g100s-migrate-464m.sh"),
            ("zte,g100p-17n3-256m", "192.168.1.1", "g100p-migrate-256m.sh"),
            ("zte,g100p-17n6", "192.168.1.1", "g100p-17n6-migrate.sh"),
        ):
            with self.subTest(board=board):
                lines = self.run_defaults(board, False).splitlines()
                self.assertEqual([v for v in lines if v.startswith("network.lan.ipaddr=")],
                                 ["network.lan.ipaddr=" + ip])
                self.assertIn("clean-install default: http://" + ip + "/", (TOOLS / script).read_text())
                self.assertEqual(self.run_defaults(board, True), "")


if __name__ == "__main__":
    unittest.main()
