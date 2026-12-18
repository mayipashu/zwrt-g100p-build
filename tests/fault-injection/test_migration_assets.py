# SPDX-License-Identifier: GPL-2.0-only
"""Exercise each migration CLI offline with real board DTBs and synthetic payloads."""
import gzip
import hashlib
import io
from pathlib import Path
import runpy
import shutil
import subprocess
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "tools/g100s-17n3"
THERMAL = runpy.run_path(str(ROOT / "tests/dataplane/test_thermal.py"))
fwtool = runpy.run_path(str(ROOT / "tests/ota/test_ota_manifest.py"))["make_fwtool_image"]
PROFILES = (
    ("G100SP-17N3-512M", "zte_g100s-17n3", "2.0", "g100s-migrate-464m.sh"),
    ("G100SP-17N3-256M", "zte_g100p-17n3-256m", "1.0", "g100p-migrate-256m.sh"),
    ("G100SP-17N6-512M", "zte_g100p-17n6", "2.0", "g100p-17n6-migrate.sh"),
)


def dtc(source):
    return subprocess.check_output(["dtc", "-q", "-I", "dts", "-O", "dtb", "-"], input=source)


def fit(include, device, transit):
    stem = "zx279133-" + device.replace("_", "-") + ("-migrate" if transit else "")
    source = subprocess.check_output(["clang", "-E", "-x", "assembler-with-cpp", "-nostdinc",
        "-undef", "-P", "-D__DTS__", "-I", include, THERMAL["DTS"] / (stem + ".dts")])
    parts = {"kernel-1": ("kernel", gzip.compress(b"test kernel")), "fdt-1": ("flat_dt", dtc(source))}
    if transit:
        parts["initrd-1"] = ("ramdisk", b"test initrd")
    nodes = "".join(
        f'{name} {{ arch = "arm64"; type = "{kind}"; data = [{data.hex(" ")}]; '
        f'hash-1 {{ algo = "sha256"; value = [{hashlib.sha256(data).digest().hex(" ")}]; }}; }};'
        for name, (kind, data) in parts.items())
    ramdisk = 'ramdisk = "initrd-1";' if transit else ""
    return dtc((f'/dts-v1/; / {{ images {{ {nodes} }}; configurations {{ default = "config-1"; '
                f'config-1 {{ kernel = "kernel-1"; fdt = "fdt-1"; {ramdisk} }}; }}; }};').encode())


def sysupgrade(device, compat, kernel):
    tar = io.BytesIO()
    with tarfile.open(fileobj=tar, mode="w:") as archive:
        for name, data in (("CONTROL", f"BOARD={device}\n".encode()), ("kernel", kernel), ("root", b"hsqs")):
            entry = tarfile.TarInfo(f"sysupgrade-{device}/{name}")
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
    field = "new_supported_devices" if compat == "2.0" else "supported_devices"
    return fwtool(tar.getvalue(), {field: [device.replace("_", ",")], "compat_version": compat})


def checksums(*paths):
    return "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in paths)


class MigrationAssets(unittest.TestCase):
    @unittest.skipUnless(shutil.which("clang") and shutil.which("dtc"), "Requires clang and dtc")
    def test_short_names_require_matching_board_and_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            include = THERMAL["bindings"](folder)
            helper = folder / "mtd_write_strict"
            helper.write_bytes(b"offline placeholder")
            (folder / "SHA256SUMS.tools.txt").write_text(checksums(helper))
            transits = [fit(include, device, True) for _, device, _, _ in PROFILES]
            for i, (stem, device, compat, script) in enumerate(PROFILES):
                with self.subTest(script=script):
                    cmd = [TOOLS / script, "--check", "--dir", folder]
                    transit = folder / (stem + "-transit.itb")
                    image = folder / (stem + "-sysupgrade.bin")
                    image.write_bytes(sysupgrade(device, compat, fit(include, device, False)))
                    sums = folder / ("SHA256SUMS-17n6.txt" if "17N6" in stem else "SHA256SUMS.txt")
                    transit.write_bytes(transits[i])
                    sums.write_text(checksums(transit, image))
                    result = subprocess.run(cmd, capture_output=True, text=True)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    for bad in (checksums(image, image), f"{'0' * 64}  {image.name}\n"):
                        sums.write_text(checksums(transit) + bad)
                        rejected = subprocess.run(cmd, capture_output=True, text=True)
                        self.assertNotEqual(rejected.returncode, 0)
                        self.assertIn(image.name, rejected.stderr)
                    transit.write_bytes(transits[i - 1])
                    sums.write_text(checksums(transit, image))
                    wrong = subprocess.run(cmd, capture_output=True, text=True)
                    self.assertNotEqual(wrong.returncode, 0)
                    self.assertIn("DTB", wrong.stderr)


if __name__ == "__main__":
    unittest.main()
