#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Generate a config seed only. No make, feed update, key generation or replacement.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
if (( $# < 1 || $# > 2 )) || [[ -z "$1" ]]; then
    echo "Usage: $0 NEW_OUTPUT [EXISTING_CONFIG (default: repository .config)]" >&2
    exit 2
fi
python3 -B - "$root" "$1" "${2:-$root/.config}" <<'PY'
import re
import sys
from pathlib import Path

root, output, existing = map(Path, sys.argv[1:])
devices = ("zte_g100s-17n3", "zte_g100p-17n3-256m", "zte_g100p-17n6")
prefix = "zte_zx279133_DEVICE_"
seeds = []
for device in devices:
    name = device[4:] + "-istoreos-25.12.defconfig"
    lines = (root / "configs" / name).read_text().splitlines()
    lines.remove("CONFIG_TARGET_" + prefix + device + "=y")
    # The LAN1 companion must be in the image even when profile defaults change.
    companion = "CONFIG_PACKAGE_kmod-zte-zx279201"
    lines = [s for s in lines if s != "# " + companion + " is not set"
             and not s.startswith(companion + "=")]
    lines.append(companion + "=y")
    seeds.append(lines)
if any(seed != seeds[0] for seed in seeds[1:]):
    sys.exit("Board defconfigs differ beyond the device selector. Review package choices.")
lines = seeds[0]
for required in ("CONFIG_SIGNED_PACKAGES=y", "# CONFIG_BUILDBOT is not set",
                 "# CONFIG_ALL_KMODS is not set", "# CONFIG_PACKAGE_kmod-tun is not set"):
    if required not in lines:
        sys.exit("Missing release constraint: " + required)
if existing.name != ".config" and existing.suffix.lower() in (".pem", ".key"):
    sys.exit("Expected a Kconfig file.")
if not existing.is_file():
    sys.exit(f"Missing existing Kconfig file: {existing}")
old = existing.read_text().splitlines()
for bad in ("CONFIG_BUILDBOT=y", "# CONFIG_SIGNED_PACKAGES is not set",
            "# CONFIG_USE_APK is not set", "# CONFIG_SIGNATURE_CHECK is not set"):
    if bad in old:
        sys.exit("Existing configuration conflicts with signed release: " + bad)
go = [s for s in old if re.fullmatch(r'CONFIG_GOLANG_EXTERNAL_BOOTSTRAP_ROOT="/[^"]+"', s)]
if len(go) != 1:
    sys.exit("Expected one absolute CONFIG_GOLANG_EXTERNAL_BOOTSTRAP_ROOT in existing config.")
for setting in [
    go[0], "CONFIG_USE_APK=y", "CONFIG_SIGNATURE_CHECK=y",
    "CONFIG_TARGET_MULTI_PROFILE=y", "# CONFIG_TARGET_ALL_PROFILES is not set",
    "# CONFIG_TARGET_PER_DEVICE_ROOTFS is not set",
    "CONFIG_TARGET_ROOTFS_INITRAMFS=y", "CONFIG_TARGET_ROOTFS_INITRAMFS_SEPARATE=y",
    "CONFIG_TARGET_INITRAMFS_COMPRESSION_XZ=y",
    *("CONFIG_TARGET_DEVICE_" + prefix + dev + "=y" for dev in devices),
]:
    if setting not in lines:
        lines.append(setting)
try:
    with output.open("x") as stream:
        stream.write("\n".join(lines) + "\n")
except OSError as exc:
    sys.exit(str(exc))
print(f"Created {output}. Run make defconfig separately after installing the seed.")
PY
