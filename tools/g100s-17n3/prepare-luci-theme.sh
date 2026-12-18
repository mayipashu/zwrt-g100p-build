#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Switch luci-light's default theme dependency from luci-theme-bootstrap to
# luci-theme-zwrt so ZWRT images ship exactly one unified LuCI theme with zero
# legacy Bootstrap/Argon bloat. Idempotent; refuses unexpected upstream layout.
set -eu
repo="$(cd "$(dirname "$0")/../.." && pwd)"
target="${1:-$repo/feeds/luci/collections/luci-light/Makefile}"

test -f "$target" && test ! -L "$target" || {
	echo "Install luci feed first ($target missing or symlink)." >&2
	exit 1
}

if grep -Fq '+luci-theme-zwrt' "$target" && ! grep -Fq '+luci-theme-bootstrap' "$target"; then
	exit 0
fi

if ! grep -Fq '+luci-theme-bootstrap' "$target"; then
	echo "Unexpected upstream $target (no +luci-theme-bootstrap token), refusing to patch." >&2
	exit 1
fi

tmpd="$(mktemp -d "${target%/*}/.luci-light.patch.XXXXXX")"
trap 'rm -rf "$tmpd"' EXIT
sed 's/+luci-theme-bootstrap/+luci-theme-zwrt/g' "$target" > "$tmpd/Makefile"

if ! grep -Fq '+luci-theme-zwrt' "$tmpd/Makefile" || grep -Fq '+luci-theme-bootstrap' "$tmpd/Makefile"; then
	echo "Failed to substitute +luci-theme-bootstrap -> +luci-theme-zwrt in $target." >&2
	exit 1
fi
chmod 0644 "$tmpd/Makefile"
mv -f "$tmpd/Makefile" "$target"
