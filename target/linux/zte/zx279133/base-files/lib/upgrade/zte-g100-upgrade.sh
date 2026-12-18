# SPDX-License-Identifier: GPL-2.0-only
# One UBI, no rollback partition. Before arming, no volume is removed.
# After arming every failing path must return to PID 1, never reboot here.

g100_recovery_policy() {
	local enabled rootlogin password rootpass iface direct forced port
	[ -z "$recovery_port" ] || return 0
	config_get_bool enabled "$1" enable 1
	config_get_bool rootlogin "$1" RootLogin 1
	config_get iface "$1" Interface
	config_get direct "$1" DirectInterface
	config_get forced "$1" ForceCommand
	[ "$enabled:$rootlogin" = 1:1 ] && [ -z "$forced" ] || return 0
	[ -z "$direct" ] || [ "$direct" = br-lan ] || return 0
	[ -z "$iface" ] || [ "$iface" = lan ] || return 0
	config_get port "$1" Port 22
	case "$port" in ''|*[!0-9]*) return 0 ;; esac
	[ "$port" -gt 0 ] && [ "$port" -le 65535 ] || return 0
	config_get_bool password "$1" PasswordAuth 1
	config_get_bool rootpass "$1" RootPasswordAuth 1
	recovery_port="$port"
	[ "$password:$rootpass" != 1:1 ] || recovery_password=1
}

g100_lan_ip() {
	local addrs
	addrs="$(ip -4 -o addr show dev br-lan scope global)" || return 1
	printf '%s\n' "$addrs" | awk '$3 == "inet" {split($4,a,"/"); print a[1]; exit}'
}

g100_stage_auth() (
	local etc="$RAM_ROOT/etc" lan ip recovery_port recovery_password=0
	umask 077
	[ "$RAM_ROOT" = /tmp/root ] && [ ! -L "$RAM_ROOT" ] || return 1
	mkdir -p "$etc" "$RAM_ROOT/root" || return 1
	rm -f "$etc/zwrt-recovery-lan"
	config_load network || return 1
	config_get lan lan device
	[ "$lan" = br-lan ] || return 1
	ip="$(g100_lan_ip)" || return 1
	case "$ip" in ''|0.*|127.*|*[!0-9.]*) return 1 ;; esac
	config_load dropbear && config_foreach g100_recovery_policy dropbear
	[ -n "$recovery_port" ] || return 1

	# Stage only root, retaining the actual password hash and login shell.
	# OpenWrt permits empty root passwords by default: always use -s unless
	# a configured, non-locked hash AND the existing login policy allow it.
	awk -F: '$1 == "root" && $2 == "x" && $3 == 0 && ($7 == "/bin/ash" || $7 == "/bin/sh")' \
		/etc/passwd >"$etc/passwd" || return 1
	[ -s "$etc/passwd" ] || return 1
	awk -F: '$1 == "root"' /etc/shadow >"$etc/shadow" || return 1
	chmod 600 "$etc/shadow" || return 1
	grep -Eq '^root:\$[^:]+:' "$etc/shadow" || recovery_password=0
	[ "$recovery_password" = 1 ] || [ -s /etc/dropbear/authorized_keys ] || return 1
	printf '%s %s %s\n' "$ip" "$recovery_port" "$recovery_password" >"$etc/zwrt-recovery-lan"
)

g100_prepare_ramfs() {
	rm -f /tmp/zwrt-upgrade-recovery
	RAMFS_COPY_BIN="$RAMFS_COPY_BIN mktemp cmp head sha256sum fwtool jsonfilter usign
		nanddump ubinfo ip nft dropbear dmesg df free ps tr gunzip"
	RAMFS_COPY_DATA="$RAMFS_COPY_DATA /rom/usr/share/zte-ota/keys/release-current.pub
		/etc/group /etc/shells /etc/dropbear/authorized_keys /etc/dropbear/dropbear_*_host_key"
	g100_stage_auth || v "未找到可安全沿用的局域网登录配置，故障时仅保留本机控制台。"
}

g100_recovery_ssh() {
	local ip port password key
	[ -f /tmp/zwrt-upgrade-recovery ] && [ -s /etc/zwrt-recovery-lan ] || return 1
	read -r ip port password </etc/zwrt-recovery-lan || return 1
	[ -n "$ip" ] && [ "$ip" = "$(g100_lan_ip)" ] || return 1
	case "$ip:$port" in *[!0-9.:]*|*:|0.*|127.*) return 1 ;; esac
	set -- -j -k -l br-lan -p "$ip:$port" -P /tmp/zwrt-recovery.pid
	if [ "$password" != 1 ] || ! grep -Eq '^root:\$[^:]+:' /etc/shadow; then
		[ -s /etc/dropbear/authorized_keys ] || return 1
		set -- "$@" -s
	fi
	for key in /etc/dropbear/dropbear_*_host_key; do
		[ -s "$key" ] || continue
		# SO_BINDTODEVICE plus a fail-closed local input rule, even if the
		# previous firewall service has already been stopped by stage2.
		nft -f - <<EOF || return 1
table inet zwrt_recovery {
	chain local_only {
		type filter hook input priority -100; policy accept;
		iifname != "br-lan" ip daddr $ip tcp dport $port drop
	}
}
EOF
		dropbear "$@" -r "$key"
		return $?
	done
	return 1
}

g100_preflight() {
	local cmd backup_size=0 free leb vol count root name part bad
	# Never delete the current root or a still-mounted data volume.
	awk '
		$2 == "/" && $3 ~ /^(rootfs|tmpfs|ramfs)$/ { in_ram=1 }
		$2 ~ /^\/(overlay|ext_overlay|rom)$/ { mounted=1 }
		END { exit (!in_ram || mounted) }
	' /proc/mounts || return 1
	for cmd in ubiattach ubirmvol ubimkvol ubiblock ubiupdatevol flash_erase \
			nandwrite nanddump head sha256sum cmp mount umount sync; do
		command -v "$cmd" >/dev/null || return 1
	done
	[ -c "/dev/mtd$kmtd" ] && [ -c "/dev/mtd$umtd" ] &&
		zte_mtd_is_writeable "$kmtd" && zte_mtd_is_writeable "$umtd" || return 1
	# N6 boots a fixed 15 MiB NAND read: all of it must fit, not just the
	# payload. Check before removing either live UBI volume.
	if [ "$board" = zte,g100p-17n6 ]; then
		for part in "$kmtd" "$umtd"; do
			[ "$(cat "/sys/class/mtd/mtd$part/erasesize")" = 262144 ] &&
				[ "$(cat "/sys/class/mtd/mtd$part/writesize")" = 4096 ] || return 1
		done
		bad="$(cat "/sys/class/mtd/mtd$kmtd/bad_blocks")" || return 1
		case "$bad" in 0|1|2|3|4) ;; *) return 1 ;; esac
	fi
	if [ -n "$UPGRADE_BACKUP" ]; then
		[ "$UPGRADE_BACKUP" = /tmp/sysupgrade.tgz ] && [ -s "$UPGRADE_BACKUP" ] &&
			gunzip -t "$UPGRADE_BACKUP" && tar tzf "$UPGRADE_BACKUP" >/dev/null || return 1
		backup_size="$(wc -c <"$UPGRADE_BACKUP")" || return 1
	fi
	ubidev="$(zte_find_ubi "$umtd")"
	if [ -z "$ubidev" ]; then
		ubiattach -m "$umtd" || return 1
		ubidev="$(zte_find_ubi "$umtd")" || return 1
	fi
	[ -n "$ubidev" ] && [ -c "/dev/$ubidev" ] || return 1
	[ "$(cat "/sys/class/ubi/$ubidev/ro_mode")" = 0 ] || return 1
	leb="$(cat "/sys/class/ubi/$ubidev/eraseblock_size")" &&
		free="$(cat "/sys/class/ubi/$ubidev/avail_eraseblocks")" || return 1
	[ "$leb" -gt 0 ] && [ "$free" -ge 0 ] || return 1
	for name in rootfs rootfs_data; do
		vol="$(zte_find_ubi_vol "$ubidev" "$name")"
		[ -n "$vol" ] || continue
		count="$(cat "/sys/class/ubi/$vol/reserved_ebs")" || return 1
		[ "$count" -gt 0 ] || return 1
		free=$((free + count))
		[ "$name" != rootfs ] || root="$vol"
	done
	# Account for UBIFS overhead and the copied backup before erasing.
	[ "$((free * leb))" -ge "$((rsz + backup_size + 24 * leb))" ] || return 1
	if [ -n "$root" ] && [ -e "/dev/ubiblock${root#ubi}" ]; then
		ubiblock -r "/dev/$root" || return 1
	fi
	mkdir "$work/data"
}

g100_readback() {
	local source="$1" len="$2" expected="$3" actual
	head -c "$len" "$source" >"$work/verify" || return 1
	[ "$(wc -c <"$work/verify")" -eq "$len" ] || return 1
	actual="$(g100_sha256 "$work/verify")" || return 1
	rm -f "$work/verify"
	[ "$actual" = "$expected" ]
}

g100_persist() {
	local dev="$1" source="$2" dest="$work/data/$3" rc=0
	mount -t ubifs "$dev" "$work/data" || return 1
	mkdir -p "$work/data/.zwrt" && cp "$source" "$dest.tmp" &&
		mv "$dest.tmp" "$dest" && sync || rc=1
	umount "$work/data" || return 1
	[ "$rc" = 0 ] && mount -t ubifs -o ro "$dev" "$work/data" || return 1
	cmp "$source" "$dest" >/dev/null || rc=1
	umount "$work/data" || return 1
	return "$rc"
}

g100_write_volumes() {
	local vol root data name
	for name in rootfs_data rootfs; do
		vol="$(zte_find_ubi_vol "$ubidev" "$name")"
		[ -z "$vol" ] || ubirmvol "/dev/$ubidev" -N "$name" || return 1
	done
	ubimkvol "/dev/$ubidev" -N rootfs -s "$rsz" &&
		ubimkvol "/dev/$ubidev" -N rootfs_data -m || return 1
	root="$(zte_find_ubi_vol "$ubidev" rootfs)" &&
		data="$(zte_find_ubi_vol "$ubidev" rootfs_data)" || return 1
	[ -n "$root" ] && [ -n "$data" ] || return 1
	ubiupdatevol "/dev/$root" "$work/root" && sync || return 1
	rm -f "$work/root"
	g100_readback "/dev/$root" "$rsz" "$rsha" || {
		v "系统文件回读校验失败，未改写启动内核。"
		return 1
	}
	if [ -n "$UPGRADE_BACKUP" ] && ! g100_persist "/dev/$data" "$UPGRADE_BACKUP" sysupgrade.tgz; then
		printf 'failed\n' >/tmp/zwrt-config-restored
		v "配置备份写入或回读失败，已暂停升级。"
		return 1
	fi
	[ "$online" = 0 ] || g100_persist "/dev/$data" "$work/receipt" .zwrt/upgrade-receipt.json
}

g100_write_kernel() {
	local dev="/dev/mtd$kmtd"
	flash_erase "$dev" 0 0 && nandwrite -p "$dev" "$work/kernel" && sync || return 1
	# nanddump may pad to a page boundary. Check its own exit status first,
	# then require exactly the expected payload bytes, excluding padding.
	nanddump -q --bb=skipbad -l "$ksz" -f "$work/dump" "$dev" || return 1
	g100_readback "$work/dump" "$ksz" "$ksha"
}

g100_write_transaction() {
	local ubidev
	g100_preflight || { v "升级预检未通过，未擦除存储。"; return 1; }
	# Pre-arm so that a killed writer cannot accidentally enter reboot().
	(umask 077; printf 'g100-writing-v1\n' >"$work/armed") &&
		[ ! -e /tmp/zwrt-upgrade-recovery ] && [ ! -L /tmp/zwrt-upgrade-recovery ] &&
		mv "$work/armed" /tmp/zwrt-upgrade-recovery &&
		[ -f /tmp/zwrt-upgrade-recovery ] || return 1
	if g100_write_volumes && g100_write_kernel && sync && rm -f /tmp/zwrt-upgrade-recovery; then
		v "系统和启动内核已完成回读校验。"
		return 0
	fi
	v "写入未完成，已暂停重启。请勿断电，请通过原局域网地址或控制台恢复。"
	g100_recovery_ssh || v "局域网安全登录不可用，请保留供电并使用控制台恢复。"
	return 1
}
