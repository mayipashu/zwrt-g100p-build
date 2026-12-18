# SPDX-License-Identifier: GPL-2.0-only
# All mutable state belongs to g100_transaction's local scope. Never extract
# untrusted filenames into the filesystem, never pipe tar into a flash writer.

g100_sha256() {
	local sum
	sum="$(sha256sum "$1")" || return 1
	sum="${sum%% *}"
	[ "${#sum}" = 64 ] || return 1
	printf '%s\n' "$sum"
}

g100_field() {
	jsonfilter -i "$1" -e "@.$2" 2>/dev/null
}

g100_layout() {
	local kbase ubase usize dt_board
	board="$(zte_board_name)"
	[ "$board" != zte,zxen-g100s-17n3 ] || board=zte,g100s-17n3
	case "$board" in
		zte,g100p-17n3-256m)
			compat=1.0; kbase=0x01700000; ubase=0x02700000; usize=0x0d500000 ;;
		zte,g100s-17n3|zte,g100p-17n6)
			compat=2.0; kbase=0x01c00000; ubase=0x02c00000; usize=0x1d000000 ;;
		*) return 1 ;;
	esac
	if [ -r /proc/device-tree/compatible ]; then
		dt_board="$(tr '\000' '\n' </proc/device-tree/compatible | head -n 1)"
		[ "$dt_board" != zte,zxen-g100s-17n3 ] || dt_board=zte,g100s-17n3
		[ "$board" = "$dt_board" ] || return 1
	fi
	kmtd="$(find_mtd_index kernel)"
	umtd="$(find_mtd_index ubi)"
	[ -n "$kmtd" ] && [ -n "$umtd" ] && [ -z "$(find_mtd_index rescue)" ] &&
		[ "$(cat "/sys/class/mtd/mtd$kmtd/size")" = 16777216 ] &&
		[ "$(cat "/sys/class/mtd/mtd$kmtd/offset")" = "$((kbase))" ] &&
		[ "$(cat "/sys/class/mtd/mtd$umtd/size")" = "$((usize))" ] &&
		[ "$(cat "/sys/class/mtd/mtd$umtd/offset")" = "$((ubase))" ]
}

g100_archive() {
	local prefix devices=supported_devices name
	prefix="$(zte_g100s_device)" || return 1
	prefix="sysupgrade-$prefix"
	[ "$compat" = 1.0 ] || devices=new_supported_devices
	fwtool -q -i "$work/metadata" "$img" || return 1
	[ "$(g100_field "$work/metadata" compat_version)" = "$compat" ] || return 1
	g100_field "$work/metadata" "$devices[*]" >"$work/boards" || return 1
	# One identity only. The S and N6 layouts have the same compat_version.
	awk -v board="$board" '
		$0 == board { found=1; next }
		{ sub(/^zte_/, "zte,") }
		$0 == board || (board == "zte,g100s-17n3" && $0 == "zte,zxen-g100s-17n3") { next }
		{ bad=1 }
		END { exit (!found || bad) }
	' "$work/boards" || return 1

	tar tf "$img" >"$work/entries" || return 1
	awk -v p="$prefix/" '
		index($0,p) != 1 || seen[$0]++ { exit 1 }
		$0 != p && substr($0,length(p)+1) !~ /^(CONTROL|root|kernel|dtb|ZWRT\.release(\.sig)?)$/ { exit 1 }
		END { if (!seen[p "root"] || !seen[p "kernel"]) exit 1 }
	' "$work/entries" || return 1
	if grep -Fxq "$prefix/CONTROL" "$work/entries"; then
		tar xOf "$img" "$prefix/CONTROL" >"$work/control" || return 1
		[ "$(cat "$work/control")" = "BOARD=${prefix#sysupgrade-}" ] || return 1
	elif [ "$board" = zte,g100p-17n6 ]; then
		return 1
	fi
	for name in kernel root; do
		tar xOf "$img" "$prefix/$name" >"$work/$name" || return 1
	done
	ksz="$(wc -c <"$work/kernel")" && rsz="$(wc -c <"$work/root")" || return 1
	ksz=$((ksz)); rsz=$((rsz))
	[ "$ksz" -gt 0 ] && [ "$ksz" -le 15728640 ] && [ "$rsz" -gt 0 ] || return 1
	[ "$(hexdump -v -n 4 -e '1/1 "%02x"' "$work/kernel")" = d00dfeed ] &&
		[ "$(hexdump -v -n 4 -e '1/1 "%02x"' "$work/root")" = 68737173 ] || return 1
	ksha="$(g100_sha256 "$work/kernel")" && rsha="$(g100_sha256 "$work/root")" || return 1
	if grep -Fxq "$prefix/ZWRT.release.sig" "$work/entries"; then
		signed=1
		tar xOf "$img" "$prefix/ZWRT.release" >"$work/release" &&
			tar xOf "$img" "$prefix/ZWRT.release.sig" >"$work/sig" || return 1
	else
		[ "$?" = 1 ] || return 1
	fi
	return 0
}

g100_verify_signature() {
	local rel="$work/release" key=/rom/usr/share/zte-ota/keys/release-current.pub
	# Preserve this exact read-only firmware path across pivot_root. Never
	# fall back to a mutable overlay key or a key supplied by the archive.
	[ -s "$key" ] && [ -s "$rel" ] && [ -s "$work/sig" ] &&
		[ "$(wc -c <"$rel")" -le 16384 ] && [ "$(wc -c <"$work/sig")" -le 4096 ] &&
		/usr/bin/usign -V -p "$key" -m "$rel" -x "$work/sig" >/dev/null 2>&1 || return 1
	[ "$(g100_field "$rel" schema)" = zwrt-release/v1 ] &&
		[ "$(g100_field "$rel" board)" = "$board" ] &&
		[ "$(g100_field "$rel" compat_version)" = "$compat" ] &&
		[ "$(g100_field "$rel" kernel_size)" = "$ksz" ] &&
		[ "$(g100_field "$rel" root_size)" = "$rsz" ] &&
		[ "$(g100_field "$rel" kernel_sha256)" = "$ksha" ] &&
		[ "$(g100_field "$rel" root_sha256)" = "$rsha" ] || return 1
	version="$(g100_field "$rel" version)" &&
		build="$(g100_field "$rel" build_id)" &&
		sequence="$(g100_field "$rel" release_sequence)" || return 1
	case "$version" in ''|*[!0-9A-Za-z.+-]*) return 1 ;; esac
	case "$build" in *[!0-9a-f]*) return 1 ;; esac
	case "$sequence" in ''|0*|*[!0-9]*) return 1 ;; esac
	[ "${#build}" = 40 ]
}

g100_validate() {
	g100_layout || { v "设备型号或存储布局不匹配，已拒绝升级。"; return 74; }
	g100_archive || { v "固件损坏、型号不符或超过启动容量，已拒绝升级。"; return 74; }
	if [ "$signed" = 1 ]; then
		g100_verify_signature || { v "固件签名或内容校验失败，请重新获取官方固件。"; return 74; }
	elif [ "$online" = 1 ]; then
		v "在线升级必须使用签名固件，已拒绝升级。"
		return 74
	else
		v "此固件没有发行签名，无法确认来源。仅在确认可信并已备份时手动强制刷入。"
		return 1
	fi
	return 0
}

g100_bind_handoff() {
	local plan=/tmp/zte-ota/handoff.json sha tx boot keep=false
	[ "$img" = /tmp/zte-ota/firmware.bin ] && [ "$signed" = 1 ] &&
		[ -f "$plan" ] && [ ! -L "$plan" ] && [ "$(wc -c <"$plan")" -le 4096 ] || return 1
	[ -z "$UPGRADE_BACKUP" ] || keep=true
	sha="$(g100_sha256 "$img")" && tx="$(g100_field "$plan" transaction_id)" &&
		boot="$(cat /proc/sys/kernel/random/boot_id)" || return 1
	case "$tx$boot" in *[!0-9a-f-]*) return 1 ;; esac
	[ "$tx" != "$boot" ] && [ "${#tx}" = 36 ] && [ "${#boot}" = 36 ] &&
		printf '%s\n' "$tx" | grep -Eq '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' &&
		[ "$(g100_field "$plan" boot_id_before)" = "$boot" ] &&
		[ "$(g100_field "$plan" image_sha256)" = "$sha" ] &&
		[ "$(g100_field "$plan" target_version)" = "$version" ] &&
		[ "$(g100_field "$plan" target_build_id)" = "$build" ] &&
		[ "$(g100_field "$plan" release_sequence)" = "$sequence" ] &&
		[ "$(g100_field "$plan" keep_config)" = "$keep" ] || return 1
	# Re-encode validated scalars, do not splice raw JSON into a receipt.
	printf '{"transaction_id":"%s","boot_id_before":"%s","target_version":"%s","target_build_id":"%s","release_sequence":%s,"image_sha256":"%s","keep_config":%s,"backup_verified":%s}\n' \
		"$tx" "$boot" "$version" "$build" "$sequence" "$sha" "$keep" "$keep" >"$work/receipt"
}

g100_transaction() {
	local img="$1" action="$2" work rc signed=0 online=0
	local board compat kmtd umtd ksz rsz ksha rsha version build sequence
	case "$img" in /tmp/zte-ota/*) online=1 ;; esac
	[ "$UPGRADE_OPT_ZWRT_ONLINE" != 1 ] || online=1
	work="$(mktemp -d /tmp/zwrt-flash.XXXXXX)" || return 74
	g100_validate
	rc=$?
	if [ "$action" = write ]; then
		if [ "$rc" = 1 ] && [ "$online" = 0 ] && [ "$UPGRADE_OPT_ZWRT_ALLOW_UNSIGNED" = 1 ]; then
			rc=0
		fi
		if [ "$rc" = 0 ] && [ "$online" = 1 ] && ! g100_bind_handoff; then
			v "升级计划与固件或本次启动不一致，未写入。"
			rc=74
		fi
		if [ "$rc" = 0 ]; then
			g100_write_transaction
			rc=$?
		fi
	fi
	# On failure a recovery shell may still need the verified payload and
	# an unmount may have failed. Never recurse into a mounted data volume.
	if [ "$action" = check ] || [ ! -f /tmp/zwrt-upgrade-recovery ]; then
		rm -rf "$work"
	fi
	return "$rc"
}
