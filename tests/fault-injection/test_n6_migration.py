# SPDX-License-Identifier: GPL-2.0-only
"""No networking or MTD devices: exercise the production N6 guards on synthetic data."""
import contextlib
import importlib.util
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[2] / "tools/g100s-17n3"
SCRIPT = TOOLS / "g100p-17n6-migrate.sh"
spec = importlib.util.spec_from_file_location("n6", TOOLS / "g100p_17n6_migrate.py")
n6 = importlib.util.module_from_spec(spec)
with patch.object(sys, "path", [str(TOOLS), *sys.path]):
    spec.loader.exec_module(n6)


def factory(slot=1):
    data = n6.env.build_env([], {"bootcmd": "zxboot", "vid": "11"})[1]
    proof = f"N6 vid=11 slot={slot} {n6.sha(data)} {n6.sha(b'tags')}"
    return data, proof


def block_maps():
    return ["0" * (size // n6.PEB) for _, _, size in n6.LAYOUT]


class Migration(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def test_offline_check_and_mandatory_files(self):
        result = subprocess.run([SCRIPT, "--check"], capture_output=True, check=True)
        self.assertIn(b"offline checks passed", result.stdout)
        result = subprocess.run([SCRIPT, "--check", "--dir", self.dir], capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(n6.LAYOUT[1][1], 0x300000)
        self.assertEqual(n6.LAYOUT[7][1:], (0x1c00000, 16 << 20))
        self.assertEqual(n6.LAYOUT[8][1:], (0x2c00000, 464 << 20))
        self.assertEqual(sum(s for _, _, s in n6.LAYOUT), 512 << 20)

    def test_proof_binds_slot_device_and_crc(self):
        data, proof = factory(2)
        self.assertEqual(n6.check_factory(proof, data, n6.sha(b"tags")), "2")
        for bad in (proof.replace("slot=2", "slot=0"), proof.replace("11 ", "14 "),
                    proof + " extra", proof + "\n" + proof):
            with self.assertRaises(ValueError):
                n6.stock_proof(bad)
        for bad in (data[:-1], data[:4] + b"x" + data[5:],
                    n6.env.build_env([], {"bootcmd": "other"})[1],
                    n6.env.build_env([], {"bootcmd": "zxboot", "vid": "10"})[1]):
            with self.assertRaises(ValueError):
                n6.check_factory(proof.replace(n6.sha(data), n6.sha(bad)), bad, n6.sha(b"tags"))
        with self.assertRaises(ValueError):
            n6.check_factory(proof, data, n6.sha(b"other"))

    def test_stock_read_only_proof_requires_live_slot_and_geometry(self):
        d = self.dir
        # Rewrite only this test copy's OS paths. The stock script must not
        # transfer its entire command line or invoke any writing helper.
        script = SCRIPT.read_text()
        for base in ("/tmp/", "/proc/", "/sys/"):
            script = script.replace(base, str(d) + base)
        (d / "stock.sh").write_text(script)
        (d / "proc").mkdir()
        (d / "tmp").mkdir()
        (d / "proc/mtd").write_text('mtd0: 20000000 00040000 "whole flash"\n')
        debug = d / "mtd_debug"
        debug.write_text('#!/bin/sh\n[ "$1" = read ] || exit 1\ndd if=/dev/zero of="$5" bs="$4" count=1 2>/dev/null\n')
        debug.chmod(0o700)
        for index, name, off, size in (
            (1, "u-boot", 0, 0x380000), (3, "parameter tags", 0x600000, 0x400000),
            (7, "kernel1", 0x1c00000, 64 << 20), (8, "kernel2", 0x5c00000, 64 << 20),
            (11, "plugin_data", 0xdc00000, 288 << 20),
            (12, "rootfs1", 0x21c0000, 1), (13, "rootfs2", 0x61c0000, 1),
        ):
            mtd = d / f"sys/class/mtd/mtd{index}"
            mtd.mkdir(parents=True)
            for field, value in (("name", name), ("offset", off), ("size", size),
                                 ("erasesize", n6.PEB), ("writesize", 4096)):
                (mtd / field).write_text(str(value) + "\n")

        def run(cmdline):
            (d / "proc/cmdline").write_text(cmdline + " unrelated=never-print\n")
            return subprocess.run(["sh", d / "stock.sh", "--stock-proof"], capture_output=True,
                                  text=True, env=dict(os.environ, PATH=f'{d}:{os.environ["PATH"]}'))

        for slot in (1, 2):
            out = run(f"vid=11 root=/dev/mtdblock{11 + slot}")
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertEqual(n6.stock_proof(out.stdout)[0], str(slot))
            self.assertNotIn("never-print", out.stdout + out.stderr)
        for cmd in ("vid=11 vid=14 root=/dev/mtdblock12", "vid=11 root=/dev/mtdblock7",
                    "vid=10 root=/dev/mtdblock12", "root=/dev/mtdblock13"):
            self.assertNotEqual(run(cmd).returncode, 0)
        (d / "sys/class/mtd/mtd8/erasesize").write_text("131072")
        self.assertNotEqual(run("vid=11 root=/dev/mtdblock12").returncode, 0)
        self.assertFalse(list((d / "tmp").iterdir()))

    def test_kernel_and_ubi_holes_count_independently(self):
        maps = block_maps()
        maps[7] = "1001" * 2 + maps[7][8:]
        maps[8] = "1" * 36 + maps[8][36:]
        n6.check_capacity(maps)
        for index in (1, 7, 8):
            bad = maps.copy()
            bad[index] = bad[index][:-1] + "1"
            with self.assertRaises(ValueError):
                n6.check_capacity(bad)
        for invalid in (maps[:-1], maps + ["0"], ["x" * len(maps[0])] + maps[1:]):
            with self.assertRaises(ValueError):
                n6.check_maps(invalid)

    def test_ram_guard_rejects_cross_board_flash_boot_and_unsafe_layout(self):
        for i, (name, off, size) in enumerate(n6.LAYOUT):
            mtd = self.dir / f"sys/class/mtd/mtd{i}"
            mtd.mkdir(parents=True)
            for field, value in (("name", name), ("offset", off), ("size", size),
                                 ("erasesize", n6.PEB), ("writesize", 4096),
                                 ("flags", "0x400" if i in (1, 7, 8) else "0x0")):
                (mtd / field).write_text(str(value) + "\n")
        for path, content in (("proc/device-tree/compatible", b"zte,g100p-17n6\0zte,zx279133\0"),
                              ("proc/device-tree/chosen/linux,initrd-start", b"1"),
                              ("tmp/sysinfo/board_name", b"zte,g100p-17n6\n"),
                              ("proc/mounts", b"tmpfs / tmpfs rw 0 0\n")):
            file = self.dir / path
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(content)
        script = n6.geometry_guard()
        for base in ("/tmp/", "/proc/", "/sys/"):
            script = script.replace(base, str(self.dir) + base)
        script = script.replace("-c /dev/mtd", "-d " + str(self.dir) + "/sys/class/mtd/mtd")
        subprocess.run(["sh", "-c", script], check=True)
        for name, wrong in (("proc/device-tree/compatible", "zte,g100s-17n3\0"),
                            ("proc/mounts", "tmpfs / tmpfs rw 0 0\nubi0:rootfs /overlay ubifs rw 0 0\n"),
                            ("sys/class/mtd/mtd0/flags", "0x400"),
                            ("sys/class/mtd/mtd7/offset", "24117248"),
                            ("sys/class/mtd/mtd8/erasesize", "131072")):
            file = self.dir / name
            original = file.read_bytes()
            file.write_text(wrong)
            self.assertNotEqual(subprocess.run(["sh", "-c", script]).returncode, 0, name)
            file.write_bytes(original)
        (self.dir / "sys/class/ubi/ubi0").mkdir(parents=True)
        self.assertNotEqual(subprocess.run(["sh", "-c", script]).returncode, 0)
        post = n6.geometry_guard(installed=True)
        for base in ("/tmp/", "/proc/", "/sys/"):
            post = post.replace(base, str(self.dir) + base)
        post = post.replace("-c /dev/mtd", "-d " + str(self.dir) + "/sys/class/mtd/mtd")
        ubi = self.dir / "sys/class/ubi/ubi0"
        (ubi / "ro_mode").write_text("0")
        for n in (7, 8):
            (ubi / "mtd_num").write_text(str(n))
            rc = subprocess.run(["sh", "-c", post]).returncode
            self.assertEqual(rc == 0, n == 8)
        (ubi / "ro_mode").write_text("1")
        self.assertNotEqual(subprocess.run(["sh", "-c", post]).returncode, 0)

    def test_reader_maps_physical_pebs_and_fails_on_short_read(self):
        # Replace Linux MTD ioctls, not the production scanner or read loop.
        # The stub rejects both erase calls and writable file descriptors.
        (self.dir / "mtd").mkdir()
        (self.dir / "mtd/mtd-user.h").write_text(r"""
#define loff_t off_t
#define MTD_NANDFLASH 4
#define MTD_MLCNANDFLASH 8
#define MEMGETINFO 1
#define MEMGETBADBLOCK 2
#define MEMERASE 3
struct mtd_info_user { unsigned type, size, erasesize, writesize; };
struct erase_info_user { unsigned start, length; };
static int fake_ioctl(int fd, unsigned cmd, void *arg) {
    if ((fcntl(fd, F_GETFL) & O_ACCMODE) != O_RDONLY) return -1;
    if (cmd == MEMGETINFO) {
        struct mtd_info_user *m = arg;
        *m = (struct mtd_info_user){4, 3 * 0x40000, 0x40000, 0x1000};
        return 0;
    }
    if (cmd == MEMGETBADBLOCK) return *(loff_t *)arg == 0x40000;
    return -1;
}
#define ioctl fake_ioctl
""")
        tool, data = self.dir / "reader", self.dir / "nand"
        subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                        "-I", self.dir, TOOLS / "mtd_write_strict.c", "-o", tool], check=True)
        payload = b"".join(bytes([i]) * n6.PEB for i in range(3))
        data.write_bytes(payload)
        self.assertEqual(subprocess.check_output([tool, "--scan", data]), b"010")
        self.assertEqual(subprocess.check_output([tool, "--dump", data]),
                         payload[:n6.PEB] + b"\xff" * n6.PEB + payload[2*n6.PEB:])
        self.assertEqual(data.read_bytes(), payload)
        data.write_bytes(payload[:-1])
        self.assertNotEqual(subprocess.run([tool, "--dump", data], capture_output=True).returncode, 0)

    def test_backup_requires_every_partition_and_preserves_physical_positions(self):
        data, _ = factory()
        parts = [bytes([i]) * n6.PEB for i in range(10)]
        parts[1] = data + b"\xff" * (n6.PEB - len(data))
        parts[8] = b"\xff" * n6.PEB
        proof = f"N6 vid=11 slot=1 {n6.sha(data)} {n6.sha(parts[3])}"

        class Reader:
            work = "/tmp/synthetic"

            def run(self, command, stdout):
                stdout.write(parts[int(command[-1])])

            def scan(self):
                return ["0"] * 8 + ["1", "0"]

            def digest(self, i):
                return n6.sha(parts[i])

        folder = self.dir / "backup"
        small = [(name, i * n6.PEB, n6.PEB) for i, (name, _, _) in enumerate(n6.LAYOUT)]
        with patch.object(n6, "LAYOUT", small), contextlib.redirect_stdout(io.StringIO()):
            n6.backup(Reader(), folder, proof)
            self.assertEqual(n6.verify_backup(folder)["maps"][8], "1")
            (folder / "mtd8.bin").write_bytes(b"\xff" * (n6.PEB - 1))
            with self.assertRaises(ValueError):
                n6.verify_backup(folder)
            (folder / "mtd8.bin").write_bytes(parts[8])
            (folder / "mtd0.bin").unlink()
            with self.assertRaises(ValueError):
                n6.verify_backup(folder)

    def test_env_activation_only_after_verified_transaction(self):
        original, proof = factory()
        backup = original + b"\xff" * (2 * n6.PEB - len(original))
        (self.dir / "mtd1.bin").write_bytes(backup)
        updated = n6.env.build_env(n6.parse_env(original).items(), n6.UPDATES)[1] + backup[len(original):]
        manifest = dict(proof=proof, maps=block_maps(), sha256=["0" * 64] * 10)

        class Synthetic:
            work = "/tmp/synthetic"

            def __init__(self, fail):
                self.events = []
                self.fail = fail

            def run(self, script):
                subprocess.run(["sh", "-n"], input=script, text=True, check=True)
                if "ubiformat /dev/mtd8" in script:
                    self.events.append("write")
                    if self.fail == "readback":
                        raise subprocess.CalledProcessError(1, "write")
                elif "fw_setenv -c" in script:
                    self.events.append("env")
                elif "--dump /dev/mtd1" in script:
                    self.events.append("verify")
                    return backup if self.fail == "env" else updated
                else:
                    self.events.append("check")
                    if self.fail == "signature":
                        raise subprocess.CalledProcessError(1, "check")

            def scan(self):
                return block_maps()

            def digest(self, i):
                return "1" * 64 if self.fail == "identity" and i == 3 else "0" * 64

            def upload(self, *args):
                pass

        for failure, expected in (("identity", []), ("signature", ["check"]),
                                  ("readback", ["check", "write"]),
                                  ("env", ["check", "write", "env", "verify"]),
                                  (None, ["check", "write", "env", "verify"])):
            device = Synthetic(failure)
            error = self.assertRaises((ValueError, subprocess.CalledProcessError)) if failure else contextlib.nullcontext()
            with self.subTest(failure=failure), patch.object(n6, "verify_backup", return_value=manifest), \
                    patch("builtins.input", return_value="G100P-17N6"), contextlib.redirect_stdout(io.StringIO()), error:
                n6.install(device, self.dir, (None, "0" * 64))
            self.assertEqual(device.events, expected)


if __name__ == "__main__":
    unittest.main()
