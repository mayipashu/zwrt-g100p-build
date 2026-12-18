#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Install the G100 version of the existing service in the build checkout only.
# A changed feed needs review. Do not replace local work or a different version.
set -eu
cd "$(dirname "$0")/../.."
src=tools/g100s-17n3/cpufreq.init
target=feeds/jjm2473_apps/luci-app-cpufreq/root/etc/init.d/cpufreq
test -f "$target" && test ! -L "$target" || { echo 'Install jjm2473_apps first.' >&2; exit 1; }
sh -n "$src"
if cmp -s "$src" "$target"; then
	test -x "$target"
	exit
fi
cur_sha="$(sha256sum "$target" | awk '{print $1}')"
case "$cur_sha" in
	9d4db16a0801cc3389b1ec4f5f0545b20a1d1d30922fd6eb2e23e0f06fc82871|\
	2ff46c316b74d8f5acd8ec2c489e4b7ba7252aeadcf26208a2b6fd0b9442e21b|\
	0438dea456bf3a74151d0691c6946268ed566d42aeda3a41b1a3314a5786c796|\
	3a0d7e1e4b9e089cac5d584b49d2f21d2c9589c8a7c201be4bc9938301878128)
		;;
	*)
		echo "Unexpected upstream cpufreq service ($cur_sha), refusing to overwrite it." >&2
		exit 1
		;;
esac
tmp="$(mktemp "$target.XXXXXX")"
trap 'rm -f "$tmp"' EXIT
install -m 0755 "$src" "$tmp"
mv -f "$tmp" "$target"
