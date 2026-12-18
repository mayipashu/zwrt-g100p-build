# SPDX-License-Identifier: GPL-2.0-only
# Sourced by the existing packages feed init script and hotplug dispatcher.

zwrt_ksmbd_board() {
	local board
	read -r board </tmp/sysinfo/board_name || return 1
	case "$board" in
		zte,g100s-17n3|zte,zxen-g100s-17n3|zte,g100p-17n3-256m|zte,g100p-17n6) return 0 ;;
	esac
	return 1
}

zwrt_ksmbd_path() {
	local path="$1" real src mount rest
	case "$path" in /*) ;; *) return 1 ;; esac
	[ -d "$path" ] && real="$(readlink -f "$path")" || return 1
	case "$real" in
		/mnt/*|/media/*|/tmp/mounts/*)
			# An empty mountpoint is still a directory after unplug. Do
			# not accidentally publish the flash directory underneath it.
			while read -r src mount rest; do
				case "$mount" in /mnt/*|/media/*|/tmp/mounts/*) ;; *) continue ;; esac
				mount="$(printf '%b' "$mount")"
				case "$real" in "$mount"|"$mount"/*) return 0 ;; esac
			done </proc/self/mounts
			return 1 ;;
		/|/mnt|/media|/tmp/mounts) return 1 ;;
	esac
	case "$path" in /mnt/*|/media/*|/tmp/mounts/*) return 1 ;; esac
	# Explicitly configured, existing internal directories remain supported.
	return 0
}

zwrt_ksmbd_share() {
	local enabled disabled
	config_get_bool enabled "$1" enabled 1
	config_get_bool disabled "$1" disabled 0
	[ "$enabled:$disabled" = 1:0 ] && [ -n "$2" ] || return 1
	case "$2" in [Gg][Ll][Oo][Bb][Aa][Ll]|*'['*|*']'*) return 1 ;; esac
	zwrt_ksmbd_path "$3"
}

zwrt_ksmbd_active() {
	local paths path
	[ -s "$1" ] || return 1
	# Inspect the effective file, including hand-written non-symlink configs.
	paths="$(awk '
		function emit() { if (share && enabled && length(path)) print path }
		{ sub(/^[ \t]+/,""); sub(/[ \t\r]+$/,"") }
		/^\[.+\]$/ {
			emit(); share=(tolower($0) != "[global]"); enabled=1; path=""; next
		}
		share && tolower($0) ~ /^path[ \t]*=/ {
			sub(/^[^=]*=[ \t]*/,""); path=$0
		}
		share && tolower($0) ~ /^available[ \t]*=/ {
			sub(/^[^=]*=[ \t]*/,""); enabled=(tolower($0) !~ /^(no|0|false)$/)
		}
		END { emit() }
	' "$1")" || return 1
	while IFS= read -r path; do
		zwrt_ksmbd_path "$path" && return 0
	done <<EOF
$paths
EOF
	return 1
}

zwrt_ksmbd_event() {
	case "$ACTION" in add|remove|change) ;; *) return 0 ;; esac
	zwrt_ksmbd_board && [ -x /etc/init.d/ksmbd ] &&
		/etc/init.d/ksmbd enabled || return 0
	/etc/init.d/ksmbd reload
}
