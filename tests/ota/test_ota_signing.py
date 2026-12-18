# SPDX-License-Identifier: GPL-2.0-only
"""Dynamic, local-only release fixtures. No test keys are checked in."""
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
import zlib

try:
    from nacl.signing import SigningKey
except ModuleNotFoundError as exc:
    if exc.name != "nacl" or os.environ.get("CI"):
        raise
    SigningKey = None

TOOLS = Path(__file__).resolve().parents[2] / "tools/g100s-17n3"
SIGN = TOOLS / "sign-ota-release.py"
GEN = TOOLS / "gen-ota-manifest.py"
OTA = runpy.run_path(str(TOOLS / "ota_signing.py"))
BUILD = hashlib.sha1(b"test source only").hexdigest()


def wire(payload):
    return b"untrusted comment: disposable fixture\n" + base64.b64encode(payload) + b"\n"


def fwtool(payload, metadata):
    body = bytes(8) + json.dumps(metadata).encode()
    result = payload + body
    return result + struct.pack(">4I", 0x46577830, zlib.crc32(result) ^ 0xffffffff, 0x01000000, len(body)+16)


def image(board, *, duplicate=False, kernel=b"\xd0\x0d\xfe\xed" + b"K" * 2200):
    label = board.replace(",", "_")
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:") as archive:
        for name, content in [("CONTROL", f"BOARD={label}\n".encode()), ("kernel", kernel),
                              ("root", b"hsqs" + b"R" * 8192)] + ([("root", b"hsqs")] if duplicate else []):
            entry = tarfile.TarInfo(f"sysupgrade-{label}/{name}")
            entry.size = len(content)
            archive.addfile(entry, io.BytesIO(content))
    compat = OTA["LAYOUTS"][board]
    key = "new_supported_devices" if compat == "2.0" else "supported_devices"
    return fwtool(data.getvalue(), {key: [board], "compat_version": compat})


@unittest.skipIf(SigningKey is None, "Offline release signing requires PyNaCl")
class SignedRelease(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)
        self.release = self.tmp / "images"
        self.release.mkdir()
        self.secret, self.pub = self.tmp / "secret", self.tmp / "public"
        self.key = SigningKey.generate()
        fp = os.urandom(8)
        key = bytes(self.key) + bytes(self.key.verify_key)
        self.secret.write_bytes(wire(b"EdBK" + bytes(4) + os.urandom(16) +
                                     hashlib.sha512(key).digest()[:8] + fp + key))
        self.pub.write_bytes(wire(b"Ed" + fp + bytes(self.key.verify_key)))
        self.args = ["--public", self.pub, "--secret", self.secret, "--backend", "pynacl"]
        self.build = ["--build-id", BUILD, "--sequence", "302"]

    def cli(self, *args, success=True):
        res = subprocess.run([sys.executable, *map(str, args)], capture_output=True, text=True)
        self.assertEqual(res.returncode == 0, success, res.stderr or res.stdout)
        return res

    def stage(self):
        for board in OTA["LAYOUTS"]:
            source = self.tmp / "raw"
            source.write_bytes(image(board))
            signed = self.release / (OTA["ASSET_STEMS"][board] + "-sysupgrade.bin")
            self.cli(SIGN, "image", source, signed, "--version", "3.0.2", *self.build, *self.args)
            desc = OTA["verify_image"](signed, self.pub.read_bytes())
            self.assertEqual(desc["board"], board)
            self.assertEqual(desc["build_id"], BUILD)
            self.assertEqual(desc["root_size"], 8196)
        return signed

    def test_final_release_binds_all_files_and_source_id(self):
        verifier = runpy.run_path(str(SIGN.with_name("verify-dual-images.py")))
        self.stage()
        latest = self.tmp / "latest.json"
        self.cli(GEN, "--signed", "--release-dir", self.release, "--tag", "v3.0.2",
                 "--public", self.pub, "--output", latest, "--expires-at", int(time.time()) + 3600,
                 *self.build)
        self.cli(SIGN, "sign", latest, str(latest) + ".sig", *self.args)
        check = verifier["check_signed_channel"]
        check(latest, self.release, self.pub.read_bytes(), BUILD)
        with self.assertRaises(ValueError):
            check(latest, self.release, self.pub.read_bytes(), "e" * 40)
        first = next(self.release.glob("*.bin"))
        first.write_bytes(first.read_bytes() + b"X")
        with self.assertRaises(ValueError):
            check(latest, self.release, self.pub.read_bytes(), BUILD)

    def test_three_images_signed_manifest_and_sig(self):
        self.stage()
        latest = self.tmp / "latest.json"
        expires = int(time.time()) + 3600
        common = ["--release-dir", self.release, "--tag", "v3.0.2", "--public", self.pub,
                  "--output", latest, *self.build]
        self.cli(GEN, "--signed", *common, "--expires-at", "100", success=False)
        self.cli(GEN, "--signed", *common, success=False)
        self.cli(GEN, "--signed", *common, "--expires-at", expires)
        parsed = json.loads(latest.read_bytes())
        self.assertEqual(parsed["schema"], "zwrt-ota-manifest/v1")
        stable = parsed["channels"]["stable"]
        self.assertEqual({k: v["compat_version"] for k, v in stable["boards"].items()}, {
            "zte,g100s-17n3": "2.0", "zte,g100p-17n3-256m": "1.0", "zte,g100p-17n6": "2.0",
        })
        self.assertEqual(stable["release_sequence"], 302)
        self.assertEqual(stable["build_id"], BUILD)
        self.assertEqual(stable["expires_at"], expires)
        self.cli(GEN, "--verify", latest, success=False)
        self.cli(GEN, "--verify", latest, "--signed", "--public", self.pub, success=False)
        self.cli(SIGN, "sign", latest, str(latest) + ".sig", *self.args)
        self.cli(GEN, "--verify", latest, "--signed", "--public", self.pub)

        # Direct one-step --signed --secret writes both manifest and detached .sig.
        direct = self.tmp / "direct-latest.json"
        self.cli(GEN, "--signed", "--release-dir", self.release, "--tag", "v3.0.2",
                 "--channel", "beta", "--merge-existing", latest,
                 "--output", direct, "--expires-at", expires, *self.build, *self.args)
        self.assertTrue(Path(str(direct) + ".sig").is_file())
        self.cli(GEN, "--verify", direct, "--signed", "--public", self.pub)
        merged = json.loads(direct.read_bytes())
        self.assertEqual(merged["schema"], "zwrt-ota-manifest/v1")
        self.assertEqual(merged["channels"]["stable"]["release_sequence"], 302)
        self.assertEqual(merged["channels"]["beta"]["release_sequence"], 302)

        # Merging an unsigned manifest into --signed must fail.
        unsigned = self.tmp / "unsigned.json"
        self.cli(GEN, "--release-dir", self.release, "--tag", "v3.0.2", "--output", unsigned)
        self.cli(GEN, "--signed", "--release-dir", self.release, "--tag", "v3.0.2",
                 "--channel", "beta", "--merge-existing", unsigned, "--public", self.pub,
                 "--output", self.tmp / "bad-merge.json", "--expires-at", expires,
                 *self.build, success=False)

        latest.write_bytes(latest.read_bytes() + b" ")
        self.cli(GEN, "--verify", latest, "--signed", "--public", self.pub, success=False)

    def test_signed_channel_rejects_missing_or_swapped_n6(self):
        self.stage()
        n6 = self.release / "G100SP-17N6-512M-sysupgrade.bin"
        missing = self.tmp / n6.name
        n6.rename(missing)
        args = [GEN, "--signed", "--release-dir", self.release, "--tag", "v3.0.2",
                "--public", self.pub, "--output", self.tmp / "latest.json",
                "--expires-at", int(time.time()) + 3600, *self.build]
        self.assertIn("three production boards", self.cli(*args, success=False).stderr)
        s = self.release / "G100SP-17N3-512M-sysupgrade.bin"
        s.rename(n6)
        missing.rename(s)
        self.assertIn("Wrong signed artifact", self.cli(*args, success=False).stderr)

    def test_reject_relabelled_same_layout_tar(self):
        raw = image("zte,g100s-17n3")
        length = struct.unpack(">I", raw[-4:])[0]
        source = self.tmp / "bad"
        for devices in (["zte,g100p-17n6"], ["zte,g100s-17n3", "zte,g100p-17n6"]):
            source.write_bytes(fwtool(raw[:-length], {"new_supported_devices": devices,
                                                      "compat_version": "2.0"}))
            self.cli(SIGN, "image", source, self.tmp / "out", "--version", "3.0.2",
                     *self.build, *self.args, success=False)
            self.assertFalse((self.tmp / "out").exists())

    def test_recomputed_crc_cannot_hide_tampered_payload(self):
        signed = self.stage()
        raw = signed.read_bytes()
        for token in [b"R" * 64, b"K" * 64, BUILD.encode()]:
            mutated = raw.replace(token, b"x" * len(token), 1)
            self.assertNotEqual(mutated, raw)
            crc = zlib.crc32(mutated[:-16]) ^ 0xffffffff
            signed.write_bytes(mutated[:-12] + struct.pack(">I", crc) + mutated[-8:])
            with self.assertRaises(ValueError):
                OTA["verify_image"](signed, self.pub.read_bytes())

    def test_reject_duplicate_and_invalid_fit(self):
        source = self.tmp / "bad"
        for bad in [image("zte,g100s-17n3", duplicate=True), image("zte,g100s-17n3", kernel=b"bad")]:
            source.write_bytes(bad)
            self.cli(SIGN, "image", source, self.tmp / "out", "--version", "3.0.2",
                     *self.build, *self.args, success=False)
            self.assertFalse((self.tmp / "out").exists())

    def test_invalid_keys_wrong_id_and_wrong_message(self):
        pub = self.pub.read_bytes()
        for data in (b"", b"placeholder", wire(b"Ed" + b"a" * 40), wire(b"Ed" + bytes(40))):
            with self.assertRaises(ValueError):
                OTA["validate_public_key"](data)
        sign = OTA["sign_bytes"]
        verify = OTA["verify_bytes"]
        sig = sign(b"firmware", self.secret, pub, "pynacl")
        self.assertEqual(base64.b64decode(sig.splitlines()[1])[10:], self.key.sign(b"firmware").signature)
        bad_key = wire(b"Ed" + os.urandom(8) + bytes(self.key.verify_key))
        with self.assertRaises(ValueError):
            verify(b"firmware", sig, bad_key)
        with self.assertRaises(ValueError):
            verify(b"other", sig, pub)
        self.secret.write_bytes(bytes(SigningKey.generate()))
        with self.assertRaises(ValueError):
            sign(b"firmware", self.secret, pub, "pynacl")

    @unittest.skipUnless(shutil.which("usign"), "OpenWrt host usign not installed")
    def test_real_usign_interoperability(self):
        subprocess.run(["usign", "-G", "-s", self.secret, "-p", self.pub], check=True)
        msg, sig = self.tmp / "msg", self.tmp / "sig"
        msg.write_bytes(b"raw bytes, preserve newline\n")
        for backend in ("pynacl", "usign"):
            sig.write_bytes(OTA["sign_bytes"](msg.read_bytes(), self.secret, self.pub.read_bytes(), backend))
            subprocess.run(["usign", "-V", "-p", self.pub, "-m", msg, "-x", sig], check=True)
            OTA["verify_bytes"](msg.read_bytes(), sig.read_bytes(), self.pub.read_bytes())
