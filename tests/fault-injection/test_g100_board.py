# SPDX-License-Identifier: GPL-2.0-only
"""Execute production layout, board selection and no-format paths without real MTD."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ZTE = Path(__file__).resolve().parents[2] / "target/linux/zte"
BASE = ZTE / "zx279133/base-files"
PLATFORM = (ZTE / "base-files/lib/upgrade/platform.sh").read_text()
IMAGE = (BASE / "lib/upgrade/zte-g100-image.sh").read_text()
BOARDS = ("zte,g100s-17n3", "zte,g100p-17n3-256m", "zte,g100p-17n6")


class BoardTests(unittest.TestCase):
    def test_layout_checks_and_refuses_unknown_g100(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            program = PLATFORM + "\n" + IMAGE.replace("/sys/class/mtd/", "./").replace("/proc/", "./proc/") + r"""
zte_board_name() { echo "$BOARD"; }
find_mtd_index() { case "$1" in kernel) echo 7;; ubi) echo 8;; esac; }
g100_layout && platform_ram_only_upgrade && echo "$(zte_g100s_device) $compat"
"""
            for i in (7, 8):
                (root / f"mtd{i}").mkdir()
            for small in (True, False):
                for i, size, offset in ((7, 16, 23 if small else 28), (8, 213 if small else 464, 39 if small else 44)):
                    (root / f"mtd{i}/size").write_text(str(size << 20))
                    (root / f"mtd{i}/offset").write_text(str(offset << 20))
                for board in (*BOARDS, "zte,zxen-g100s-17n3", "zte,g100p-17n6-other", "generic"):
                    env = dict(os.environ, BOARD=board)
                    proc = subprocess.run(["sh", "-c", program], cwd=root, env=env, capture_output=True, text=True)
                    supported = board in (*BOARDS, "zte,zxen-g100s-17n3")
                    self.assertEqual(proc.returncode == 0, supported and small == (board == BOARDS[1]), board)
                    if not proc.returncode:
                        canonical = board.replace("zte,zxen-", "zte,").replace(",", "_")
                        self.assertEqual(proc.stdout.strip(), canonical + (" 1.0" if small else " 2.0"))
                    if not supported:
                        for cmd, status in (("zte_g100s_device", 1), ("platform_check_image x", 74),
                                            ("platform_do_upgrade x", 74)):
                            self.assertEqual(subprocess.run(["sh", "-c", program + cmd], cwd=root,
                                                            env=env, capture_output=True).returncode, status)

    def test_missing_shared_root_never_formats(self):
        src = (BASE / "lib/preinit/05_zte_ubi_overlay_prepare").read_text()
        src = src.replace("/proc/", "./proc/").replace("/tmp/", "./tmp/").replace(
            "/sys/", "./sys/").replace("/dev/", "./dev/")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for sub in ("proc", "tmp/sysinfo", "sys/class/ubi/ubi0", "dev"):
                (root / sub).mkdir(parents=True)
            (root / "proc/mounts").write_text("/dev/root / squashfs ro 0 0\n")
            (root / "proc/mtd").write_text('mtd8: 1d000000 00040000 "ubi"\n')
            harness = """
boot_hook_add() { :; }
ubiattach() { exit 9; }
ubidetach() { exit 10; }
ubiformat() { exit 11; }
flash_erase() { exit 12; }
ubirmvol() { exit 13; }
"""
            for board in BOARDS:
                (root / "tmp/sysinfo/board_name").write_text(board)
                subprocess.run(["sh", "-c", harness + src + "\ndo_zte_ubi_overlay_prepare"], cwd=root, check=True)
                self.assertIn("refusing destructive recovery", (root / "dev/kmsg").read_text())
                (root / "dev/kmsg").unlink()

    def test_companion_is_not_bridged(self):
        code = (BASE / "etc/board.d/02_network").read_text()
        funcs = code[code.index("dt_node_enabled()"):code.index("\nboard_config_update")]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "label").write_bytes(b"eth0\0")
            (root / "zte,companion-lan").touch()
            for n, port in enumerate(("lan5", "lan2", "lan3", "lan4")):
                node = root / f"ge-ports/port@{n}"
                node.mkdir(parents=True)
                (node / "label").write_bytes(port.encode() + b"\0")
            result = subprocess.check_output(["sh", "-c", funcs + "\nNPPT_DT=.; discover_direct_ports"],
                                             cwd=root, text=True)
            self.assertEqual(result, "|lan1 lan2 lan3 lan4 lan5")


if __name__ == "__main__":
    unittest.main()
