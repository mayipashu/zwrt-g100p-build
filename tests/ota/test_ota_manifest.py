# SPDX-License-Identifier: GPL-2.0-only
"""OTA manifest generator, schema validator, and rpcd/ACL tests.

Run with: python3 -m unittest discover -s tests/ota -v
"""

import copy
import hashlib
import json
import os
from pathlib import Path
import runpy
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

REPO_ROOT = Path(__file__).resolve().parents[2]
GEN_SCRIPT = REPO_ROOT / "tools/g100s-17n3/gen-ota-manifest.py"
RPCD_SCRIPT = REPO_ROOT / "package/zte/zte-core/files/usr/libexec/rpcd/luci.zte-ota"
ACL_JSON = REPO_ROOT / "package/zte/zte-core/files/usr/share/rpcd/acl.d/luci-zte-ota.json"
UCI_CONFIG = REPO_ROOT / "package/zte/zte-core/files/etc/config/zte_ota"
HOTPLUG_SCRIPT = REPO_ROOT / "package/zte/zte-core/files/etc/hotplug.d/iface/99-zte-ota-check"
CRON_DEFAULTS_SCRIPT = REPO_ROOT / "package/zte/zte-core/files/etc/uci-defaults/99-zte-ota-cron"
ZTE_CORE_MAKEFILE = REPO_ROOT / "package/zte/zte-core/Makefile"
REAL_RELEASE_DIR = Path(os.environ["ZWRT_OTA_TEST_RELEASE"]) if os.environ.get("ZWRT_OTA_TEST_RELEASE") else None

FWTOOL_MAGIC = 0x46577830
FWTOOL_TYPE_SIGNATURE = 0x00000000
FWTOOL_TYPE_INFO = 0x01000000

EXPECTED_UBUS_METHODS = (
    "status",
    "check",
    "download",
    "verify",
    "apply",
    "cancel",
    "config_get",
    "config_set",
)


def make_fwtool_image(
    payload: bytes,
    metadata: dict,
    trailing_signature: bytes | None = None,
) -> bytes:
    """Build a synthetic sysupgrade binary with a valid OpenWrt FWx0 trailer."""
    meta_bytes = (json.dumps(metadata, separators=(", ", ": ")) + "\n").encode("utf-8")
    info_body = payload + struct.pack(">2I", 0, 0) + meta_bytes
    info_len = len(meta_bytes) + 24
    info_crc = zlib.crc32(info_body) ^ 0xFFFFFFFF
    image = info_body + struct.pack(">4I", FWTOOL_MAGIC, info_crc, FWTOOL_TYPE_INFO, info_len)

    if trailing_signature is not None:
        sig_body = image + struct.pack(">2I", 0, 0) + trailing_signature
        sig_len = len(trailing_signature) + 24
        sig_crc = zlib.crc32(sig_body) ^ 0xFFFFFFFF
        image = sig_body + struct.pack(">4I", FWTOOL_MAGIC, sig_crc, FWTOOL_TYPE_SIGNATURE, sig_len)

    return image


def run_gen(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(GEN_SCRIPT), *args],
        capture_output=True,
        text=True,
    )


class TestGenOtaManifest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def _stage_synthetic_release(
        self,
        subdir: str = "release",
        include_sums: bool = True,
        g100s_alias: bool = True,
        payload_suffix: bytes = b"v2.0.0",
    ) -> tuple[Path, dict[str, dict]]:
        release_dir = self.tmp / subdir
        release_dir.mkdir(parents=True, exist_ok=True)

        g100s_name = "G100SP-17N3-512M-sysupgrade.bin"
        g100s_dev = "zte,zxen-g100s-17n3" if g100s_alias else "zte,g100s-17n3"
        g100s_meta = {
            "metadata_version": "1.1",
            "compat_version": "2.0",
            "compat_message": "464 MiB single-system UBI layout",
            "new_supported_devices": [g100s_dev, "zte,g100s-17n3"],
            "supported_devices": [
                f"{g100s_dev} - Image version mismatch: image 2.0, device 1.0."
            ],
            "version": {
                "dist": "iStoreOS",
                "version": "25.12.6",
                "target": "zte/zx279133",
                "board": "zte_g100s-17n3",
            },
        }
        g100s_bytes = make_fwtool_image(b"G100S-SYSUPGRADE-" + payload_suffix, g100s_meta)
        (release_dir / g100s_name).write_bytes(g100s_bytes)

        g100p_name = "G100SP-17N3-256M-sysupgrade.bin"
        g100p_meta = {
            "metadata_version": "1.1",
            "compat_version": "1.0",
            "compat_message": "256 MiB NAND single-system UBI layout",
            "supported_devices": ["zte,g100p-17n3-256m"],
            "version": {
                "dist": "iStoreOS",
                "version": "25.12.6",
                "target": "zte/zx279133",
                "board": "zte_g100p-17n3-256m",
            },
        }
        g100p_bytes = make_fwtool_image(b"G100P-SYSUPGRADE-" + payload_suffix, g100p_meta)
        (release_dir / g100p_name).write_bytes(g100p_bytes)

        n6_name = "G100SP-17N6-512M-sysupgrade.bin"
        n6_bytes = make_fwtool_image(b"N6-SYSUPGRADE-" + payload_suffix, {
            "metadata_version": "1.1",
            "compat_version": "2.0",
            "new_supported_devices": ["zte_g100p-17n6", "zte,g100p-17n6"],
            "version": {"target": "zte/zx279133", "board": "zte_g100p-17n6"},
        })
        (release_dir / n6_name).write_bytes(n6_bytes)

        expected = {
            "zte,g100p-17n6": {
                "filename": n6_name,
                "size": len(n6_bytes),
                "sha256": hashlib.sha256(n6_bytes).hexdigest(),
                "compat_version": "2.0",
            },
            "zte,g100s-17n3": {
                "filename": g100s_name,
                "size": len(g100s_bytes),
                "sha256": hashlib.sha256(g100s_bytes).hexdigest(),
                "compat_version": "2.0",
            },
            "zte,g100p-17n3-256m": {
                "filename": g100p_name,
                "size": len(g100p_bytes),
                "sha256": hashlib.sha256(g100p_bytes).hexdigest(),
                "compat_version": "1.0",
            },
        }

        if include_sums:
            lines = [
                f"{info['sha256']}  {info['filename']}"
                for info in sorted(expected.values(), key=lambda row: row["filename"])
            ]
            (release_dir / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")

        return release_dir, expected

    def test_script_is_executable(self):
        self.assertTrue(GEN_SCRIPT.is_file(), f"Missing {GEN_SCRIPT}")
        self.assertTrue(os.access(GEN_SCRIPT, os.X_OK), f"{GEN_SCRIPT} must be executable (0755)")

    def test_synthetic_three_board_generation_and_verify(self):
        release_dir, expected = self._stage_synthetic_release(g100s_alias=True)
        out_path = self.tmp / "ota/latest.json"

        res = run_gen(
            "--release-dir", str(release_dir),
            "--tag", "v2.3.0",
            "--notes", "ZWRT 2.3.0 iStoreOS Edition: 性能优化与稳定性提升",
            "--output", str(out_path),
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue(out_path.is_file())

        manifest = json.loads(out_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema"], "zwrt-ota-manifest/v1")
        self.assertIn("generated_at", manifest)
        self.assertIsNone(manifest["channels"]["beta"])

        stable = manifest["channels"]["stable"]
        self.assertEqual(stable["version"], "2.3.0")
        self.assertEqual(stable["min_version"], "1.0.0")
        self.assertEqual(stable["notes"], "ZWRT 2.3.0 iStoreOS Edition: 性能优化与稳定性提升")
        self.assertEqual(sorted(stable["boards"]), ["zte,g100p-17n3-256m", "zte,g100p-17n6", "zte,g100s-17n3"])

        for board, exp in expected.items():
            got = stable["boards"][board]
            self.assertEqual(got["filename"], exp["filename"])
            self.assertEqual(got["size"], exp["size"])
            self.assertEqual(got["sha256"], exp["sha256"])
            self.assertEqual(got["compat_version"], exp["compat_version"])
            self.assertEqual(
                got["url"],
                f"https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v2.3.0/{exp['filename']}",
            )

        verify_res = run_gen("--verify", str(out_path))
        self.assertEqual(verify_res.returncode, 0, verify_res.stderr)
        self.assertIn("OK:", verify_res.stdout)

    def test_n6_rejects_same_layout_g100s_identity(self):
        release = self.tmp / "mixed"
        release.mkdir()
        path = release / "G100SP-17N6-512M-sysupgrade.bin"
        for changes in ({"new_supported_devices": ["zte,g100p-17n6", "zte,g100s-17n3"]},
                        {"new_supported_devices": ["zte,g100s-17n3"]},
                        {"compat_version": "1.0"},
                        {"version": {"board": "zte_g100s-17n3"}}):
            meta = {"new_supported_devices": ["zte,g100p-17n6"], "compat_version": "2.0", **changes}
            path.write_bytes(make_fwtool_image(b"test", meta))
            result = run_gen("--release-dir", str(release), "--tag", "v2.3.0", "--output", "-")
            self.assertNotEqual(result.returncode, 0, result.stdout)

    def test_signed_channel_naming_and_legacy_compatibility(self):
        gen = runpy.run_path(str(GEN_SCRIPT))
        release, _ = self._stage_synthetic_release()
        data = gen["build_manifest"](release, "v2.3.0", now_iso="2026-01-01T00:00:00Z")
        stable = data["channels"]["stable"]
        stable.update(build_id="a" * 40, release_sequence=230, expires_at=1900000000)
        validate = gen["validate_manifest"]
        validate(data, signed=True)
        for version, sequence in (("2.2.0", 220), ("2.2.1", 221)):
            old = copy.deepcopy(stable)
            old.update(version=version, release_sequence=sequence)
            old["boards"].pop("zte,g100p-17n6")
            for board, row in old["boards"].items():
                name = "istoreos-zte-zx279133-" + board.replace(",", "_") + "-squashfs-sysupgrade.bin"
                row.update(filename=name, url=f"https://example.org/v{version}/{name}")
            data["channels"]["beta"] = old
            validate(data, signed=True)
            old.update(version="2.3.0", release_sequence=230)
            with self.assertRaisesRegex(ValueError, "three production boards"):
                validate(data, signed=True)
        data["channels"]["beta"] = None
        s = stable["boards"]["zte,g100s-17n3"]
        n6 = stable["boards"]["zte,g100p-17n6"]
        s["url"] = n6["url"]
        with self.assertRaisesRegex(ValueError, "Wrong signed artifact"):
            validate(data, signed=True)
        s["filename"] = n6["filename"]
        with self.assertRaisesRegex(ValueError, "Wrong signed artifact"):
            validate(data, signed=True)

    def test_chained_fwtool_signature_trailer(self):
        release_dir = self.tmp / "signed-rel"
        release_dir.mkdir()
        meta = {
            "metadata_version": "1.1",
            "compat_version": "1.0",
            "supported_devices": ["zte,f7715tv3"],
        }
        img = make_fwtool_image(
            b"F7715TV3-PAYLOAD",
            meta,
            trailing_signature=b"untrusted comment: test\nRWQtestsignature\n",
        )
        name = "istoreos-zte-zx279133-zte_f7715tv3-squashfs-sysupgrade.bin"
        (release_dir / name).write_bytes(img)

        res = run_gen("--release-dir", str(release_dir), "--tag", "v2.0.1", "--output", "-")
        self.assertEqual(res.returncode, 0, res.stderr)
        manifest = json.loads(res.stdout)
        board = manifest["channels"]["stable"]["boards"]["zte,f7715tv3"]
        self.assertEqual(board["compat_version"], "1.0")
        self.assertEqual(board["size"], len(img))
        self.assertEqual(board["sha256"], hashlib.sha256(img).hexdigest())

    def test_notes_file_and_custom_base_url_and_min_version(self):
        release_dir, _ = self._stage_synthetic_release(include_sums=False)
        notes_file = self.tmp / "notes.txt"
        notes_file.write_text("维护更新：修复已知问题并提升转发稳定性。\n", encoding="utf-8")

        res = run_gen(
            "--release-dir", str(release_dir),
            "--tag", "v2.0.2",
            "--min-version", "v1.5.0",
            "--base-url", "https://mirror.example.org/zwrt/v2.0.2/",
            "--notes-file", str(notes_file),
            "--output", "-",
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        manifest = json.loads(res.stdout)
        stable = manifest["channels"]["stable"]
        self.assertEqual(stable["version"], "2.0.2")
        self.assertEqual(stable["min_version"], "1.5.0")
        self.assertEqual(stable["notes"], "维护更新：修复已知问题并提升转发稳定性。")
        self.assertTrue(
            stable["boards"]["zte,g100s-17n3"]["url"].startswith("https://mirror.example.org/zwrt/v2.0.2/")
        )

    def test_merge_existing_preserves_other_channel(self):
        stable_dir, _ = self._stage_synthetic_release(subdir="stable-2.0.0", payload_suffix=b"stable-2.0.0")
        beta_dir, beta_exp = self._stage_synthetic_release(subdir="beta-2.1.0-rc1", payload_suffix=b"beta-2.1.0-rc1")
        stable_v2_dir, _ = self._stage_synthetic_release(subdir="stable-2.0.1", payload_suffix=b"stable-2.0.1")

        latest_v1 = self.tmp / "latest-1.json"
        res1 = run_gen(
            "--release-dir", str(stable_dir),
            "--tag", "v2.0.0",
            "--channel", "stable",
            "--notes", "Stable 2.0.0",
            "--output", str(latest_v1),
        )
        self.assertEqual(res1.returncode, 0, res1.stderr)
        before_stable = json.loads(latest_v1.read_text(encoding="utf-8"))["channels"]["stable"]

        latest_v2 = self.tmp / "latest-2.json"
        res2 = run_gen(
            "--release-dir", str(beta_dir),
            "--tag", "v2.1.0-rc1",
            "--channel", "beta",
            "--notes", "Beta 2.1.0-rc1",
            "--merge-existing", str(latest_v1),
            "--output", str(latest_v2),
        )
        self.assertEqual(res2.returncode, 0, res2.stderr)
        merged = json.loads(latest_v2.read_text(encoding="utf-8"))
        self.assertEqual(merged["channels"]["stable"], before_stable)
        self.assertEqual(merged["channels"]["beta"]["version"], "2.1.0-rc1")
        self.assertEqual(merged["channels"]["beta"]["notes"], "Beta 2.1.0-rc1")
        self.assertEqual(
            merged["channels"]["beta"]["boards"]["zte,g100s-17n3"]["sha256"],
            beta_exp["zte,g100s-17n3"]["sha256"],
        )

        # In-place update (--merge-existing == --output) must atomically update stable while keeping beta.
        res3 = run_gen(
            "--release-dir", str(stable_v2_dir),
            "--tag", "v2.0.1",
            "--channel", "stable",
            "--notes", "Stable 2.0.1",
            "--merge-existing", str(latest_v2),
            "--output", str(latest_v2),
        )
        self.assertEqual(res3.returncode, 0, res3.stderr)
        merged2 = json.loads(latest_v2.read_text(encoding="utf-8"))
        self.assertEqual(merged2["channels"]["stable"]["version"], "2.0.1")
        self.assertEqual(merged2["channels"]["beta"], merged["channels"]["beta"])

        verify_res = run_gen("--verify", str(latest_v2))
        self.assertEqual(verify_res.returncode, 0, verify_res.stderr)

    def test_sha256sums_mismatch_fails_loudly(self):
        release_dir, _ = self._stage_synthetic_release()
        sums_path = release_dir / "SHA256SUMS.txt"
        bad_lines = []
        for line in sums_path.read_text(encoding="utf-8").splitlines():
            if "G100SP-17N3-512M" in line:
                bad_lines.append("0" * 64 + line[64:])
            else:
                bad_lines.append(line)
        sums_path.write_text("\n".join(bad_lines) + "\n", encoding="utf-8")

        out_path = self.tmp / "should-not-exist.json"
        res = run_gen(
            "--release-dir", str(release_dir),
            "--tag", "v2.0.0",
            "--output", str(out_path),
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("SHA-256 mismatch", res.stderr)
        self.assertFalse(out_path.exists())

        # Also fail if SHA256SUMS.txt exists but omits one of the sysupgrade images.
        sums_path.write_text(
            "\n".join(line for line in bad_lines if "G100SP-17N3-512M" not in line) + "\n",
            encoding="utf-8",
        )
        res_missing = run_gen(
            "--release-dir", str(release_dir),
            "--tag", "v2.0.0",
            "--output", str(out_path),
        )
        self.assertNotEqual(res_missing.returncode, 0)
        self.assertIn("missing from SHA256SUMS.txt", res_missing.stderr)

    def test_duplicate_board_and_corrupt_fwtool_fail_loudly(self):
        # Duplicate normalized board (alias + canonical)
        dup_dir = self.tmp / "dup-board"
        dup_dir.mkdir()
        img1 = make_fwtool_image(b"A", {"compat_version": "2.0", "supported_devices": ["zte,g100s-17n3"]})
        img2 = make_fwtool_image(b"B", {"compat_version": "2.0", "supported_devices": ["zte,zxen-g100s-17n3"]})
        (dup_dir / "a-squashfs-sysupgrade.bin").write_bytes(img1)
        (dup_dir / "b-squashfs-sysupgrade.bin").write_bytes(img2)
        res_dup = run_gen("--release-dir", str(dup_dir), "--tag", "v2.0.0", "--output", "-")
        self.assertNotEqual(res_dup.returncode, 0)
        self.assertIn("Duplicate", res_dup.stderr)

        # Corrupt fwtool CRC
        crc_dir = self.tmp / "bad-crc"
        crc_dir.mkdir()
        corrupt = bytearray(img1)
        corrupt[0] ^= 0xFF
        (crc_dir / "a-squashfs-sysupgrade.bin").write_bytes(bytes(corrupt))
        res_crc = run_gen("--release-dir", str(crc_dir), "--tag", "v2.0.0", "--output", "-")
        self.assertNotEqual(res_crc.returncode, 0)
        self.assertIn("CRC", res_crc.stderr)

    def test_verify_rejects_malformed_manifests(self):
        release_dir, _ = self._stage_synthetic_release()
        good_path = self.tmp / "good.json"
        res = run_gen("--release-dir", str(release_dir), "--tag", "v2.0.0", "--output", str(good_path))
        self.assertEqual(res.returncode, 0, res.stderr)
        base_manifest = json.loads(good_path.read_text(encoding="utf-8"))

        def assert_rejected(label: str, mutator):
            with self.subTest(case=label):
                mutated = copy.deepcopy(base_manifest)
                mutator(mutated)
                bad_file = self.tmp / f"bad-{label}.json"
                bad_file.write_text(json.dumps(mutated), encoding="utf-8")
                v = run_gen("--verify", str(bad_file))
                self.assertNotEqual(v.returncode, 0, f"Expected --verify to reject {label}")

        assert_rejected("short-sha256", lambda m: m["channels"]["stable"]["boards"]["zte,g100s-17n3"].__setitem__("sha256", "deadbeef"))
        assert_rejected("upper-sha256", lambda m: m["channels"]["stable"]["boards"]["zte,g100s-17n3"].__setitem__("sha256", "A" * 64))
        assert_rejected("http-url", lambda m: m["channels"]["stable"]["boards"]["zte,g100s-17n3"].__setitem__("url", "http://example.com/fw.bin"))
        assert_rejected("upper-https-url", lambda m: m["channels"]["stable"]["boards"]["zte,g100s-17n3"].__setitem__("url", "HTTPS://example.com/fw.bin"))
        assert_rejected("file-url", lambda m: m["channels"]["stable"]["boards"]["zte,g100s-17n3"].__setitem__("url", "file:///tmp/fw.bin"))
        assert_rejected("shell-metachar-url", lambda m: m["channels"]["stable"]["boards"]["zte,g100s-17n3"].__setitem__("url", "https://example.com/fw.bin;id"))
        assert_rejected("zero-size", lambda m: m["channels"]["stable"]["boards"]["zte,g100s-17n3"].__setitem__("size", 0))
        assert_rejected("bool-size", lambda m: m["channels"]["stable"]["boards"]["zte,g100s-17n3"].__setitem__("size", True))
        assert_rejected("wrong-schema", lambda m: m.__setitem__("schema", "zwrt-ota-manifest/v0"))
        assert_rejected("all-channels-null", lambda m: m["channels"].__setitem__("stable", None))
        assert_rejected("unknown-channel", lambda m: m["channels"].__setitem__("nightly", None))
        assert_rejected("v-prefix-version", lambda m: m["channels"]["stable"].__setitem__("version", "v2.0.0"))
        assert_rejected(
            "alias-board-key",
            lambda m: m["channels"]["stable"]["boards"].__setitem__(
                "zte,zxen-g100s-17n3",
                m["channels"]["stable"]["boards"].pop("zte,g100s-17n3"),
            ),
        )
        for missing_field in ("filename", "size", "sha256", "compat_version", "url"):
            assert_rejected(
                f"missing-{missing_field}",
                lambda m, f=missing_field: m["channels"]["stable"]["boards"]["zte,g100s-17n3"].pop(f),
            )

    @unittest.skipUnless(REAL_RELEASE_DIR and REAL_RELEASE_DIR.is_dir(), "Set ZWRT_OTA_TEST_RELEASE to test a staged v2.3.0 release")
    def test_real_staged_release_dry_run(self):
        out_path = self.tmp / "real-latest.json"
        res = run_gen(
            "--release-dir", str(REAL_RELEASE_DIR),
            "--tag", "v2.3.0",
            "--notes", "ZWRT 2.3.0 iStoreOS Edition",
            "--output", str(out_path),
        )
        self.assertEqual(res.returncode, 0, res.stderr)

        manifest = json.loads(out_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema"], "zwrt-ota-manifest/v1")
        boards = manifest["channels"]["stable"]["boards"]
        expected = {
            "zte,g100s-17n3": ("G100SP-17N3-512M-sysupgrade.bin", "2.0"),
            "zte,g100p-17n3-256m": ("G100SP-17N3-256M-sysupgrade.bin", "1.0"),
            "zte,g100p-17n6": ("G100SP-17N6-512M-sysupgrade.bin", "2.0"),
        }
        self.assertEqual(boards.keys(), expected.keys())
        for board, (name, compat) in expected.items():
            with self.subTest(board=board):
                row = boards[board]
                self.assertEqual(row["filename"], name)
                self.assertEqual(row["compat_version"], compat)
                self.assertEqual(row["size"], (REAL_RELEASE_DIR / name).stat().st_size)
                self.assertEqual(row["url"], f"https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v2.3.0/{name}")

        verify_res = run_gen("--verify", str(out_path))
        self.assertEqual(verify_res.returncode, 0, verify_res.stderr)


class TestRpcdAndAcl(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def _make_mock_zte_ota(self, name: str, body: str) -> Path:
        script = self.tmp / name
        script.write_text("#!/bin/sh\n" + body, encoding="utf-8")
        script.chmod(stat.S_IRWXU)
        return script

    def test_rpcd_script_permissions_and_syntax(self):
        self.assertTrue(RPCD_SCRIPT.is_file(), f"Missing rpcd script: {RPCD_SCRIPT}")
        self.assertTrue(os.access(RPCD_SCRIPT, os.X_OK), f"{RPCD_SCRIPT} must be executable (0755)")
        first_line = RPCD_SCRIPT.read_text(encoding="utf-8").splitlines()[0]
        self.assertEqual(first_line, "#!/bin/sh")
        syntax = subprocess.run(["sh", "-n", str(RPCD_SCRIPT)], capture_output=True, text=True)
        self.assertEqual(syntax.returncode, 0, syntax.stderr)

    def test_rpcd_list_returns_exact_eight_methods(self):
        res = subprocess.run([str(RPCD_SCRIPT), "list"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        methods = json.loads(res.stdout)
        self.assertEqual(set(methods.keys()), set(EXPECTED_UBUS_METHODS))
        self.assertEqual(methods["status"], {})
        self.assertEqual(methods["cancel"], {})
        self.assertEqual(methods["config_get"], {})
        for key in ("force", "background", "channel"):
            self.assertIn(key, methods["check"])
        for key in ("background", "source", "keep_config"):
            self.assertIn(key, methods["download"])
        self.assertIn("keep_config", methods["verify"])
        self.assertIn("keep_config", methods["apply"])
        for key in ("enabled", "channel", "mirror_mode", "mirror_prefix", "custom_manifest_url", "check_interval_hours"):
            self.assertIn(key, methods["config_set"])

    def test_rpcd_call_allowlisted_methods_forward_to_zte_ota(self):
        mock_bin = self._make_mock_zte_ota(
            "mock-zte-ota.sh",
            'if [ "$1" != "rpc" ]; then echo \'{"ok":false,"error":"expected rpc subcommand"}\'; exit 0; fi\n'
            'method="$2"\n'
            'body="$(cat)"\n'
            '[ -n "$body" ] || body="{}"\n'
            'printf \'{"ok":true,"method":"%s","payload":%s}\\n\' "$method" "$body"\n',
        )
        env = dict(os.environ, ZTE_OTA=str(mock_bin))
        sample_inputs = {
            "status": "{}",
            "check": '{"force":true,"background":false,"channel":"stable"}',
            "download": '{"background":true,"source":"auto","keep_config":true}',
            "verify": '{"keep_config":true}',
            "apply": '{"keep_config":true}',
            "cancel": "{}",
            "config_get": "{}",
            "config_set": '{"enabled":true,"channel":"beta","mirror_mode":"auto","check_interval_hours":12}',
        }
        for method, payload in sample_inputs.items():
            with self.subTest(method=method):
                res = subprocess.run(
                    [str(RPCD_SCRIPT), "call", method],
                    input=payload,
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                parsed = json.loads(res.stdout)
                self.assertTrue(parsed["ok"])
                self.assertEqual(parsed["method"], method)
                self.assertEqual(parsed["payload"], json.loads(payload))

    def test_rpcd_call_rejects_unknown_and_unsafe_methods(self):
        marker = self.tmp / "must-not-run"
        mock_bin = self._make_mock_zte_ota(
            "trap-zte-ota.sh",
            f'touch "{marker}"\n'
            'echo \'{"ok":true}\'\n',
        )
        env = dict(os.environ, ZTE_OTA=str(mock_bin))
        for bad_method in ("", "unknown", "_download-worker", ";id", "../bin/sh", "status extra"):
            with self.subTest(method=bad_method):
                res = subprocess.run(
                    [str(RPCD_SCRIPT), "call", bad_method],
                    input="{}",
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertFalse(marker.exists(), f"Mock binary must NOT be called for {bad_method!r}")
                parsed = json.loads(res.stdout)
                self.assertFalse(parsed.get("ok", True))
                self.assertIn("error", parsed)

    def test_rpcd_handles_missing_binary_and_non_json_output(self):
        env_missing = dict(os.environ, ZTE_OTA=str(self.tmp / "does-not-exist"))
        res_missing = subprocess.run(
            [str(RPCD_SCRIPT), "call", "status"],
            input="{}",
            env=env_missing,
            capture_output=True,
            text=True,
        )
        parsed_missing = json.loads(res_missing.stdout)
        self.assertFalse(parsed_missing.get("ok", True))
        self.assertTrue(parsed_missing.get("error"))

        for label, body in (
            ("empty-output", "exit 0\n"),
            ("json-array-not-object", 'echo "[1, 2, 3]"\nexit 0\n'),
            ("plain-text-error", 'echo "panic: broken pipe \\"quoted\\""\nexit 1\n'),
        ):
            with self.subTest(case=label):
                bad_bin = self._make_mock_zte_ota(f"bad-{label}.sh", body)
                res = subprocess.run(
                    [str(RPCD_SCRIPT), "call", "status"],
                    input="{}",
                    env=dict(os.environ, ZTE_OTA=str(bad_bin)),
                    capture_output=True,
                    text=True,
                )
                parsed = json.loads(res.stdout)
                self.assertFalse(parsed.get("ok", True))
                self.assertTrue(parsed.get("error"))

        # Stderr noise must not corrupt clean JSON stdout from zte-ota.
        noisy_bin = self._make_mock_zte_ota(
            "noisy-zte-ota.sh",
            'echo "diagnostic stderr line" >&2\n'
            'echo \'{"ok":true,"phase":"idle"}\'\n',
        )
        res_noisy = subprocess.run(
            [str(RPCD_SCRIPT), "call", "status"],
            input="{}",
            env=dict(os.environ, ZTE_OTA=str(noisy_bin)),
            capture_output=True,
            text=True,
        )
        self.assertEqual(res_noisy.returncode, 0, res_noisy.stderr)
        self.assertEqual(json.loads(res_noisy.stdout), {"ok": True, "phase": "idle"})

    def test_acl_json_schema_and_least_privilege(self):
        self.assertTrue(ACL_JSON.is_file(), f"Missing ACL file: {ACL_JSON}")
        acl = json.loads(ACL_JSON.read_text(encoding="utf-8"))
        self.assertIn("luci-zte-ota", acl)
        entry = acl["luci-zte-ota"]
        self.assertIsInstance(entry.get("description"), str)
        self.assertTrue(entry["description"].strip())

        read_ubus = entry["read"]["ubus"]["luci.zte-ota"]
        write_ubus = entry["write"]["ubus"]["luci.zte-ota"]
        self.assertEqual(set(read_ubus), {"status", "config_get"})
        self.assertEqual(set(write_ubus), {"check", "download", "verify", "apply", "cancel", "config_set"})
        self.assertTrue(set(read_ubus).isdisjoint(set(write_ubus)))
        self.assertEqual(set(read_ubus) | set(write_ubus), set(EXPECTED_UBUS_METHODS))

        self.assertNotIn("uci", entry["read"])
        self.assertNotIn("uci", entry["write"])

    def test_uci_and_hotplug_runtime_files_valid(self):
        self.assertTrue(UCI_CONFIG.is_file(), f"Missing UCI config: {UCI_CONFIG}")
        uci_text = UCI_CONFIG.read_text(encoding="utf-8")
        self.assertIn("config ota 'main'", uci_text)
        self.assertIn("option channel 'stable'", uci_text)
        self.assertIn("option manifest_url 'https://heroicus.github.io/ZWRT-G100S-17N3/ota/latest.json'", uci_text)
        self.assertIn("option mirror_mode 'auto'", uci_text)
        self.assertIn("option mirror_prefix 'https://gh-proxy.com/'", uci_text)
        self.assertIn("option check_interval_hours '4'", uci_text)

        self.assertTrue(HOTPLUG_SCRIPT.is_file(), f"Missing hotplug script: {HOTPLUG_SCRIPT}")
        syntax = subprocess.run(["sh", "-n", str(HOTPLUG_SCRIPT)], capture_output=True, text=True)
        self.assertEqual(syntax.returncode, 0, syntax.stderr)

        migrate_script = CRON_DEFAULTS_SCRIPT.parent / "98-zte-ota-mirror-migrate"
        self.assertTrue(migrate_script.is_file(), f"Missing mirror migrate script: {migrate_script}")
        self.assertTrue(os.access(migrate_script, os.X_OK), f"{migrate_script} must be executable (0755)")
        mig_syntax = subprocess.run(["sh", "-n", str(migrate_script)], capture_output=True, text=True)
        self.assertEqual(mig_syntax.returncode, 0, mig_syntax.stderr)
        mig_text = migrate_script.read_text(encoding="utf-8")
        self.assertIn("https://ghfast.top/", mig_text)
        self.assertIn("https://gh-proxy.com/", mig_text)
        self.assertIn("98-zte-ota-mirror-migrate", ZTE_CORE_MAKEFILE.read_text(encoding="utf-8"))

        self.assertTrue(CRON_DEFAULTS_SCRIPT.is_file(), f"Missing cron uci-defaults script: {CRON_DEFAULTS_SCRIPT}")
        cron_syntax = subprocess.run(["sh", "-n", str(CRON_DEFAULTS_SCRIPT)], capture_output=True, text=True)
        self.assertEqual(cron_syntax.returncode, 0, cron_syntax.stderr)
        cron_text = CRON_DEFAULTS_SCRIPT.read_text(encoding="utf-8")
        self.assertIn("/usr/sbin/zte-ota check --background", cron_text)
        self.assertIn("zte_ota.main.enabled", cron_text)
        self.assertIn("99-zte-ota-cron", ZTE_CORE_MAKEFILE.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
