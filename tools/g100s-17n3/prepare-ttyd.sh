#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Bake fail-closed logical-interface resolution and zwrt-ttyd-reload guard into
# feeds/packages/utils/ttyd/files/ttyd.init at build time so the squashfs ROM
# /etc/init.d/ttyd is fail-closed even on a read-only overlay with zero APK
# file ownership conflicts. Idempotent; refuses unexpected upstream layout.
set -eu
repo="$(cd "$(dirname "$0")/../.." && pwd)"
target="${1:-$repo/feeds/packages/utils/ttyd/files/ttyd.init}"

test -f "$target" && test ! -L "$target" || {
	echo "Install packages feed first ($target missing or symlink)." >&2
	exit 1
}

ttyd_lookup() {
	awk -v verify="$2" '
		function expect(line) {
			if ((getline) != 1 || $0 != line) exit 1
			print
		}
		{ print }
		$0 == "\t[ \"${interface::1}\" = @ ] && {" {
			expect("\t\tinterface=$(")
			expect("\t\t\t. /lib/functions/network.sh")
			expect("\t\t\tnetwork_get_device device \"${interface:1}\"")
			expect("\t\t\techo -n \"$device\"")
			expect("\t\t)")
			guard = "\t\t[ -n \"$interface\" ] || return 1"
			if (verify) expect(guard)
			else print guard
			expect("\t}")
			matched++
		}
		$0 == "\tboot|start|restart|reload|trace) /usr/libexec/zwrt-ttyd-reload check || exit 1 ;;" { checks++ }
		END { if (matched != 1 || checks + 0 != verify) exit 1 }
	' "$1"
}

if ttyd_lookup "$target" 1 >/dev/null 2>&1; then
	exit 0
fi

tmpd="$(mktemp -d "${target%/*}/.ttyd.init.patch.XXXXXX")"
trap 'rm -rf "$tmpd"' EXIT
tmp="$tmpd/ttyd.init"

if ! ttyd_lookup "$target" 0 > "$tmp"; then
	echo "Unexpected upstream $target (logical-interface block mismatch), refusing to patch." >&2
	exit 1
fi

cat >> "$tmp" <<'TTYD_GUARD'

case "$action" in
	boot|reload) enabled || exit 1 ;;
esac
case "$action" in
	boot|start|restart|reload|trace) /usr/libexec/zwrt-ttyd-reload check || exit 1 ;;
esac
TTYD_GUARD

if ! sh -n "$tmp" || ! ttyd_lookup "$tmp" 1 >/dev/null 2>&1; then
	echo "Failed post-patch verification of $target." >&2
	exit 1
fi

chmod 0755 "$tmp"
mv -f "$tmp" "$target"
