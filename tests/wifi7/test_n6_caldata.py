# SPDX-License-Identifier: GPL-2.0-only
"""Run hotplug at its requested filename with synthetic per-unit caldata."""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
HOTPLUG = ROOT / "target/linux/zte/zx279133/base-files/etc/hotplug.d/firmware/11-mt76-caldata"
CALDATA = ROOT / "package/base-files/files/lib/functions/caldata.sh"
REQUEST = "mediatek/mt7996/g100s-17n3-eeprom.bin"


class Caldata(unittest.TestCase):
    def test_readonly_file_prefix_and_magic(self):
        lib = CALDATA.read_text()
        valid = lib[lib.index("caldata_valid()"):lib.index("caldata_patch_data()")]
        code = re.sub(r"(?m)^\. /lib/.*$", "", HOTPLUG.read_text())
        code = re.sub(r"/(?:lib|tmp|sys|tagparam)/", r".\g<0>", code)
        harness = """
board_name() { echo "$BOARD"; }
find_mtd_part() { echo "$1"; }
mount() {
    [ "$*" = "-t jffs2 -o ro wlan $mnt" ] || return 1
    cp caldata "$mnt/caldata"
}
umount() { :; }
logger() { echo "$*"; }
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dst = root / "lib/firmware" / REQUEST
            for board in ("zte,g100s-17n3", "zte,g100p-17n3-256m", "zte,g100p-17n6", "zte,unknown"):
                for prefix, size in ((b"\x93\x79", 8000), (b"\x93\x79", 7679), (b"\x00\x00", 7680)):
                    with self.subTest(board=board, size=size):
                        payload = prefix.ljust(size, b"X")
                        (root / "caldata").write_bytes(payload)
                        dst.unlink(missing_ok=True)
                        result = subprocess.check_output(["sh", "-c", harness + valid + code], cwd=root,
                            env=dict(os.environ, BOARD=board, FIRMWARE=REQUEST), text=True)
                        if board == "zte,unknown":
                            self.assertEqual(result, "")
                            self.assertFalse(dst.exists())
                        elif size == 8000:
                            self.assertEqual(dst.read_bytes(), payload[:7680])
                            self.assertIn("loaded MT7993", result)
                        else:
                            self.assertFalse(dst.exists())
                            self.assertIn("falling back to ROM", result)


if __name__ == "__main__":
    unittest.main()
