#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Stock: sh g100p-17n6-migrate.sh --stock-proof > /tmp/n6.proof
# PC:    ./g100p-17n6-migrate.sh --help
# Boot G100SP-17N6-512M-transit.itb externally in RAM; never install it in an OEM slot.
# G100P-17N6 clean-install default: http://192.168.1.1/
set -eu
umask 077

die() { echo "$*" >&2; exit 1; }

if [ "${1:-}" = --stock-proof ]; then
	[ "$#" = 1 ] || die "仅接受 --stock-proof"
	# The transit kernel forces its own cmdline. Collect only the two required
	# OEM fields before leaving stock; never export the full command line.
	vid=$(awk '{for (i=1;i<=NF;i++) if ($i ~ /^vid=/) print $i}' /proc/cmdline)
	[ "$vid" = vid=11 ] || die "原厂 VID 未确认或不是 11"
	root=$(awk '{for (i=1;i<=NF;i++) if ($i ~ /^root=/) print $i}' /proc/cmdline)
	case "$root" in
		root=/dev/mtdblock12) slot=1; idx=12; base=29360128 ;;
		root=/dev/mtdblock13) slot=2; idx=13; base=96468992 ;;
		*) die "原厂启动槽不明确" ;;
	esac
	[ "$(cat "/sys/class/mtd/mtd$idx/name")" = "rootfs$slot" ] || die "根分区与启动槽不符"
	off=$(cat "/sys/class/mtd/mtd$idx/offset")
	[ "$off" -gt "$base" ] && [ "$off" -lt "$((base + 67108864))" ] || die "根分区越界"
	grep -qx 'mtd0: 20000000 00040000 "whole flash"' /proc/mtd || die "非 512 MiB / 256 KiB NAND"
	check_part() {
		d="/sys/class/mtd/mtd$1"
		[ "$(cat "$d/name")" = "$2" ] && [ "$(cat "$d/offset")" = "$3" ] &&
			[ "$(cat "$d/size")" = "$4" ] && [ "$(cat "$d/erasesize")" = 262144 ] &&
			[ "$(cat "$d/writesize")" = 4096 ] || die "原厂 mtd$1 布局不匹配"
	}
	check_part 1 u-boot 0 3670016
	check_part 3 'parameter tags' 6291456 4194304
	check_part 7 kernel1 29360128 67108864
	check_part 8 kernel2 96468992 67108864
	check_part 11 plugin_data 230686720 301989888

	work=/tmp/n6-proof.$$
	mkdir "$work" || die "无法创建临时目录"
	trap 'rm -f "$work/data"; rmdir "$work"' EXIT
	trap 'exit 1' HUP INT TERM
	digest() {
		mtd_debug read "/dev/mtd$1" "$2" "$3" "$work/data" >/dev/null || return 1
		[ "$(wc -c < "$work/data")" -eq "$3" ] || return 1
		sum=$(sha256sum "$work/data") || return 1
		rm -f "$work/data"
		printf '%s' "${sum%% *}"
	}
	env_sha=$(digest 1 3145728 131072)
	tag_sha=$(digest 3 0 4194304)
	printf 'N6 vid=11 slot=%s %s %s\n' "$slot" "$env_sha" "$tag_sha"
	exit 0
fi

export PYTHONDONTWRITEBYTECODE=1
exec python3 -B "$(dirname "$0")/g100p_17n6_migrate.py" "$@"
