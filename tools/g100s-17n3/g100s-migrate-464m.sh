#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# ZTE ZXEN G100S-17N3 Zero-TTL Guided Migration Helper (v2.4.0)
# Safely migrates a running 48 MiB dual-boot OpenWrt G100S-17N3 to the
# 464 MiB single-system full-flash + iStoreOS UI firmware while backing up
# and restoring existing OpenWrt configuration (PON / PPPoE / IPv6 / Wi-Fi 7).
#
# Usage:
#   ./g100s-migrate-464m.sh --check  [--dir <firmware-dir>] [--allow-no-sums]
#   ./g100s-migrate-464m.sh --stage1 [--host 192.168.1.1] [--dir <firmware-dir>] [--yes]
#   ./g100s-migrate-464m.sh --stage2 [--host 192.168.1.1] [--dir <firmware-dir>] [--backup <file>|--clean] [--yes]

set -eu

MODE=""
HOST="192.168.1.1"
USER="root"
FW_DIR="."
BACKUP_FILE=""
CLEAN_INSTALL=0
ASSUME_YES=0
ALLOW_NO_SUMS=0
FORCE_BACKUP_MATCH=0
SKIP_MTD7_BACKUP=0

MIGRATE_NAME="G100SP-17N3-512M-transit.itb"
SYSUPGRADE_NAME="G100SP-17N3-512M-sysupgrade.bin"
SUMS_NAME="SHA256SUMS.txt"

# Unified 15 MiB (0xf00000) ceiling across U-Boot zwrt_load_k, KERNEL_SIZE (15360k),
# platform_check_image, and this script — leaving >= 1 MiB bad-block margin in 16 MiB mtd7.
MAX_MIGRATE_BYTES=15728640
MAX_KERNEL_BYTES=15728640

SSH_TMPDIR=""
SSH_KNOWN=""
SSH_CTL=""

cleanup() {
	if [ -n "${SSH_CTL:-}" ] && [ -S "$SSH_CTL" ]; then
		ssh -o ControlPath="$SSH_CTL" -O exit "${USER}@${HOST}" >/dev/null 2>&1 || true
	fi
	if [ -n "${SSH_TMPDIR:-}" ] && [ -d "$SSH_TMPDIR" ]; then
		rm -rf "$SSH_TMPDIR"
	fi
}
trap cleanup EXIT INT TERM

usage() {
	cat <<EOF
ZTE ZXEN G100S-17N3 48MiB -> 464MiB Single-System Migration Tool (v2.4.0)

Modes (choose one):
  --check             Offline integrity & format check of local firmware images & SHA256SUMS.txt
  --stage1            Step 1 on running 48MiB OpenWrt: backup config/env/mtd7 (0600, MAC-bound),
                      arm one-shot self-disarming U-Boot transition boot (0xf00000), flash
                      no-auto-UBI 464MiB migrate initramfs to mtd7 with strict nanddump SHA-256
                      readback verification, and reboot into RAM initramfs
  --stage2            Step 2 on booted 464MiB RAM initramfs: verify RAM root + 464MiB mtd8 +
                      mtd8 NOT auto-attached, run sysupgrade -T BEFORE any erase/env change,
                      ubiformat mtd8, atomically set single-system 15MiB U-Boot env (clearing
                      legacy dual-boot vars), and run sysupgrade

Options:
  --dir <path>           Directory containing firmware images (default: current directory)
  --host <ip>            Target ONU IP address (default: 192.168.1.1)
  --user <name>          SSH username (default: root)
  --backup <file>        Specific backup .tar.gz to restore in --stage2
  --clean                In --stage2, flash without restoring old config (sysupgrade -n)
  --yes                  Skip interactive YES confirmation prompts
  --allow-no-sums        Allow running without SHA256SUMS.txt (local test builds only)
  --force-backup-match   Override MAC binding check on backup .meta in --stage2
  --skip-mtd7-backup     Skip backing up previous mtd7 kernel image in --stage1
  -h, --help             Show this help
EOF
}

die() {
	echo "[ERROR] $*" >&2
	exit 1
}

warn() {
	echo "[WARN]  $*" >&2
}

info() {
	echo "[INFO]  $*"
}

ok() {
	echo "[OK]    $*"
}

file_size() {
	if stat -f%z "$1" >/dev/null 2>&1; then
		stat -f%z "$1"
	else
		stat -c%s "$1"
	fi
}

file_sha256() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | awk '{print $1}'
	elif command -v shasum >/dev/null 2>&1; then
		shasum -a 256 "$1" | awk '{print $1}'
	else
		die "Neither sha256sum nor shasum is installed on this host."
	fi
}

magic4_hex() {
	od -An -tx1 -N4 "$1" 2>/dev/null | tr -d ' \t\n\r'
}

confirm_action() {
	prompt="$1"
	if [ "$ASSUME_YES" -eq 1 ]; then
		return 0
	fi
	printf "\n%s\nType YES to continue: " "$prompt"
	read -r ans || die "Aborted (no input)."
	[ "$ans" = "YES" ] || die "Aborted by user."
}

init_ssh_session() {
	if [ -z "$SSH_TMPDIR" ]; then
		SSH_TMPDIR="$(mktemp -d "${TMPDIR:-/tmp}/g100s-migrate.XXXXXX")"
		chmod 700 "$SSH_TMPDIR"
		SSH_KNOWN="$SSH_TMPDIR/known_hosts"
		SSH_CTL="$SSH_TMPDIR/ctrl.sock"
	fi
}

ssh_run() {
	init_ssh_session
	ssh -o ConnectTimeout=10 \
		-o ServerAliveInterval=5 -o ServerAliveCountMax=2 \
		-o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$SSH_KNOWN" \
		-o ControlMaster=auto -o ControlPath="$SSH_CTL" -o ControlPersist=120 \
		-o LogLevel=ERROR \
		"${USER}@${HOST}" "$@"
}

scp_put() {
	init_ssh_session
	scp -o ConnectTimeout=10 \
		-o ServerAliveInterval=5 -o ServerAliveCountMax=2 \
		-o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$SSH_KNOWN" \
		-o ControlMaster=auto -o ControlPath="$SSH_CTL" -o ControlPersist=120 \
		-o LogLevel=ERROR \
		"$1" "${USER}@${HOST}:$2"
}

scp_get() {
	init_ssh_session
	scp -o ConnectTimeout=10 \
		-o ServerAliveInterval=5 -o ServerAliveCountMax=2 \
		-o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$SSH_KNOWN" \
		-o ControlMaster=auto -o ControlPath="$SSH_CTL" -o ControlPersist=120 \
		-o LogLevel=ERROR \
		"${USER}@${HOST}:$1" "$2"
}

verify_sum_entry() {
	sums_file="$1"
	target_name="$2"
	actual_sha="$3"

	matches="$(awk -v name="$target_name" '
		/^[ \t]*#/ || /^[ \t]*$/ { next }
		{
			h = tolower($1)
			f = $2
			sub(/^\*/, "", f)
			sub(/^\.\//, "", f)
			if (f == name) print h
		}
	' "$sums_file")"

	match_count="$(printf "%s\n" "$matches" | awk 'NF{c++} END{print c+0}')"
	if [ "$match_count" -eq 0 ]; then
		die "${SUMS_NAME} is missing a checksum entry for ${target_name}!"
	fi
	if [ "$match_count" -gt 1 ]; then
		die "${SUMS_NAME} has duplicate (${match_count}) checksum entries for ${target_name}!"
	fi

	expected_sha="$(printf "%s" "$matches" | tr -d '\r\n')"
	case "$expected_sha" in
		*[!0-9a-f]*|"" )
			die "Invalid SHA-256 format in ${SUMS_NAME} for ${target_name}: ${expected_sha}"
			;;
	esac
	[ "${#expected_sha}" -eq 64 ] || die "Invalid SHA-256 length in ${SUMS_NAME} for ${target_name}: ${expected_sha}"

	if [ "$expected_sha" != "$actual_sha" ]; then
		die "SHA-256 MISMATCH for ${target_name}! (expected=${expected_sha}, actual=${actual_sha})"
	fi
}

while [ $# -gt 0 ]; do
	case "$1" in
		--check) MODE="check" ;;
		--stage1) MODE="stage1" ;;
		--stage2) MODE="stage2" ;;
		--dir)
			shift
			[ $# -gt 0 ] || die "--dir requires a path"
			FW_DIR="$1"
			;;
		--host)
			shift
			[ $# -gt 0 ] || die "--host requires an IP/hostname"
			HOST="$1"
			;;
		--user)
			shift
			[ $# -gt 0 ] || die "--user requires a username"
			USER="$1"
			;;
		--backup)
			shift
			[ $# -gt 0 ] || die "--backup requires a file path"
			BACKUP_FILE="$1"
			;;
		--clean) CLEAN_INSTALL=1 ;;
		--yes) ASSUME_YES=1 ;;
		--allow-no-sums) ALLOW_NO_SUMS=1 ;;
		--force-backup-match) FORCE_BACKUP_MATCH=1 ;;
		--skip-mtd7-backup) SKIP_MTD7_BACKUP=1 ;;
		-h|--help) usage; exit 0 ;;
		*) die "Unknown option: $1 (use --help)" ;;
	esac
	shift
done

[ -n "$MODE" ] || { usage; exit 1; }
[ -d "$FW_DIR" ] || die "Firmware directory does not exist: $FW_DIR"

MIGRATE_PATH="${FW_DIR}/${MIGRATE_NAME}"
SYSUPGRADE_PATH="${FW_DIR}/${SYSUPGRADE_NAME}"
SUMS_PATH="${FW_DIR}/${SUMS_NAME}"

check_local_images() {
	info "Checking local firmware artifacts in: ${FW_DIR}"
	[ -f "$MIGRATE_PATH" ] || die "Missing transition initramfs: ${MIGRATE_PATH}"
	[ -f "$SYSUPGRADE_PATH" ] || die "Missing final sysupgrade image: ${SYSUPGRADE_PATH}"

	MIGRATE_SIZE="$(file_size "$MIGRATE_PATH")"
	SYSUPGRADE_SIZE="$(file_size "$SYSUPGRADE_PATH")"
	[ "$MIGRATE_SIZE" -gt 0 ] || die "Transition initramfs is empty!"
	[ "$SYSUPGRADE_SIZE" -gt 0 ] || die "Sysupgrade image is empty!"

	if [ "$MIGRATE_SIZE" -gt "$MAX_MIGRATE_BYTES" ]; then
		die "Transition initramfs (${MIGRATE_SIZE} bytes) exceeds 15 MiB mtd7 ceiling (${MAX_MIGRATE_BYTES} bytes)!"
	fi

	# Validate migrate initramfs is a real FIT image with config-1, initrd-1, G100S DTB, and NO auto-UBI
	MIGRATE_MAGIC="$(magic4_hex "$MIGRATE_PATH")"
	[ "$MIGRATE_MAGIC" = "d00dfeed" ] || die "Transition image is not a valid FIT/FDT image (magic=${MIGRATE_MAGIC:-none}, expected d00dfeed)!"
	LC_ALL=C grep -qa "config-1" "$MIGRATE_PATH" || die "Transition FIT is missing U-Boot configuration node 'config-1'!"
	LC_ALL=C grep -qa "initrd-1" "$MIGRATE_PATH" || die "Transition FIT is missing RAM initrd node 'initrd-1'!"
	LC_ALL=C grep -qa "zte,g100s-17n3" "$MIGRATE_PATH" || die "Transition FIT DTB does not match board 'zte,g100s-17n3'!"
	if LC_ALL=C grep -qa "linux,ubi" "$MIGRATE_PATH"; then
		die "UNSAFE transition FIT: embedded DTB still contains 'linux,ubi'! Download v2.2.0+ no-auto-UBI migrate initramfs."
	fi

	# Validate sysupgrade tar structure, board CONTROL, FIT kernel (<= 15 MiB), and SquashFS root
	init_ssh_session
	CHECK_TMP="${SSH_TMPDIR}/check"
	mkdir -p "$CHECK_TMP"
	TAR_LIST="$(tar -tf "$SYSUPGRADE_PATH" 2>/dev/null)" || die "Sysupgrade file is not a valid tar archive!"
	for req in "sysupgrade-zte_g100s-17n3/CONTROL" "sysupgrade-zte_g100s-17n3/kernel" "sysupgrade-zte_g100s-17n3/root"; do
		printf "%s\n" "$TAR_LIST" | grep -Fxq "$req" || die "Sysupgrade tar is missing required member: ${req}"
	done

	tar -xOf "$SYSUPGRADE_PATH" "sysupgrade-zte_g100s-17n3/CONTROL" > "${CHECK_TMP}/CONTROL" || die "Failed to extract CONTROL from sysupgrade tar"
	grep -Eq "^BOARD=zte_g100s-17n3$" "${CHECK_TMP}/CONTROL" || die "Sysupgrade CONTROL does not match BOARD=zte_g100s-17n3!"

	tar -xOf "$SYSUPGRADE_PATH" "sysupgrade-zte_g100s-17n3/kernel" > "${CHECK_TMP}/kernel" || die "Failed to extract kernel from sysupgrade tar"
	EMBED_KERNEL_SIZE="$(file_size "${CHECK_TMP}/kernel")"
	[ "$EMBED_KERNEL_SIZE" -gt 0 ] || die "Embedded sysupgrade kernel is empty!"
	if [ "$EMBED_KERNEL_SIZE" -gt "$MAX_KERNEL_BYTES" ]; then
		die "Embedded sysupgrade kernel (${EMBED_KERNEL_SIZE} bytes) exceeds 15 MiB U-Boot read window (${MAX_KERNEL_BYTES} bytes)!"
	fi
	KERN_MAGIC="$(magic4_hex "${CHECK_TMP}/kernel")"
	[ "$KERN_MAGIC" = "d00dfeed" ] || die "Embedded sysupgrade kernel is not a valid FIT image (magic=${KERN_MAGIC:-none})!"

	(tar -xOf "$SYSUPGRADE_PATH" "sysupgrade-zte_g100s-17n3/root" 2>/dev/null || true) | dd bs=4 count=1 2>/dev/null > "${CHECK_TMP}/root.hdr"
	ROOT_MAGIC="$(magic4_hex "${CHECK_TMP}/root.hdr")"
	[ "$ROOT_MAGIC" = "68737173" ] || die "Embedded sysupgrade root is not a valid SquashFS image (magic=${ROOT_MAGIC:-none}, expected 68737173/hsqs)!"

	rm -rf "$CHECK_TMP"

	MIGRATE_SHA="$(file_sha256 "$MIGRATE_PATH")"
	SYSUPGRADE_SHA="$(file_sha256 "$SYSUPGRADE_PATH")"

	ok "Transition initramfs : ${MIGRATE_SIZE} bytes (<= 15 MiB, FIT/no-auto-UBI verified, sha256=${MIGRATE_SHA})"
	ok "Final sysupgrade.bin : ${SYSUPGRADE_SIZE} bytes (kernel=${EMBED_KERNEL_SIZE}B FIT + SquashFS root verified, sha256=${SYSUPGRADE_SHA})"

	if [ -f "$SUMS_PATH" ]; then
		verify_sum_entry "$SUMS_PATH" "$MIGRATE_NAME" "$MIGRATE_SHA"
		verify_sum_entry "$SUMS_PATH" "$SYSUPGRADE_NAME" "$SYSUPGRADE_SHA"
		ok "${SUMS_NAME} strictly verified both images (exact single match each)."
	elif [ "$ALLOW_NO_SUMS" -eq 1 ]; then
		warn "${SUMS_NAME} not present (allowed via --allow-no-sums)."
	else
		die "Missing ${SUMS_PATH}! Download ${SUMS_NAME} alongside the firmware images, or pass --allow-no-sums for local test builds."
	fi
}

get_remote_mac() {
	ssh_run 'for p in /sys/class/net/br-lan/address /sys/class/net/eth0/address; do [ -r "$p" ] && tr -d ":\n\r" < "$p" | tr "A-F" "a-f" && exit 0; done; echo unknown'
}

do_stage1() {
	check_local_images

	info "Connecting to ${USER}@${HOST} (48 MiB source OpenWrt)..."
	REMOTE_INFO="$(ssh_run "cat /proc/device-tree/compatible 2>/dev/null | tr '\0' ' '; echo; cat /proc/mtd")" \
		|| die "SSH connection to ${USER}@${HOST} failed."

	echo "$REMOTE_INFO" | grep -q "zte,g100s-17n3" \
		|| die "Target device is NOT a ZTE G100S-17N3! Aborting for safety."
	echo "$REMOTE_INFO" | grep -q '^mtd7: 01000000 .* "kernel"' \
		|| die "Unexpected mtd7 layout (expected 16 MiB kernel). Aborting."

	if echo "$REMOTE_INFO" | grep -q '^mtd8: 1d000000 .* "ubi"'; then
		die "Device is ALREADY running 464 MiB mtd8 layout! Use --stage2 (if in RAM initramfs) or normal Web sysupgrade."
	fi
	echo "$REMOTE_INFO" | grep -q '^mtd8: 03000000 .* "ubi"' \
		|| die "Unexpected mtd8 layout (expected 48 MiB 0x03000000 ubi on v1.0.0). Aborting."
	ok "Verified target is ZTE G100S-17N3 running 48 MiB dual-boot layout."

	DEV_MAC="$(get_remote_mac)"
	TS="$(date +%Y%m%d-%H%M%S)"
	info "Detected device MAC identity: ${DEV_MAC}"

	# Restrict permissions on all exported backups (backups include /etc/shadow & PPPoE credentials)
	umask 077

	# 1. Export current U-Boot environment
	ENV_LOCAL="${FW_DIR}/g100s-uboot-env-${DEV_MAC}-${TS}.txt"
	info "Backing up current U-Boot environment to ${ENV_LOCAL} (0600)..."
	ssh_run "/usr/sbin/zwrt-env-init-cfg /tmp/fw_env.config && fw_printenv -c /tmp/fw_env.config" > "$ENV_LOCAL" \
		|| die "Failed to read U-Boot environment!"
	chmod 600 "$ENV_LOCAL"
	CUR_BOOTCMD="$(awk -F= '$1=="bootcmd"{sub(/^bootcmd=/,""); print; exit}' "$ENV_LOCAL")"
	ok "U-Boot env backed up (current bootcmd=${CUR_BOOTCMD:-<unset>})."

	# 2. Export previous mtd7 kernel image
	if [ "$SKIP_MTD7_BACKUP" -eq 0 ]; then
		MTD7_LOCAL="${FW_DIR}/g100s-mtd7-prev-${DEV_MAC}-${TS}.bin"
		info "Backing up current 16 MiB /dev/mtd7 kernel to ${MTD7_LOCAL} (0600)..."
		if ssh_run "nanddump -q --bb=skipbad /dev/mtd7" > "$MTD7_LOCAL"; then
			chmod 600 "$MTD7_LOCAL"
			ok "Previous mtd7 backed up ($(file_size "$MTD7_LOCAL") bytes)."
		else
			rm -f "$MTD7_LOCAL"
			die "Failed to back up /dev/mtd7 via nanddump! Aborting before any flash write."
		fi
	fi

	# 3. Export OpenWrt configuration backup (bound to device MAC + SHA-256 sidecar)
	BKP_LOCAL="${FW_DIR}/g100s-config-backup-${DEV_MAC}-${TS}.tar.gz"
	META_LOCAL="${BKP_LOCAL}.meta"
	info "Creating OpenWrt configuration backup on device (sysupgrade -b)..."
	ssh_run "rm -f /tmp/g100s-backup.tar.gz && sysupgrade -b /tmp/g100s-backup.tar.gz && ls -lh /tmp/g100s-backup.tar.gz" \
		|| die "sysupgrade -b failed on device!"
	scp_get "/tmp/g100s-backup.tar.gz" "$BKP_LOCAL" || die "Failed to download config backup!"
	chmod 600 "$BKP_LOCAL"
	gzip -t "$BKP_LOCAL" || die "Downloaded config backup failed gzip integrity check!"
	BKP_SHA="$(file_sha256 "$BKP_LOCAL")"
	cat <<EOF > "$META_LOCAL"
BOARD=zte,g100s-17n3
MAC=${DEV_MAC}
TIMESTAMP=${TS}
SHA256=${BKP_SHA}
SOURCE_BOOTCMD=${CUR_BOOTCMD}
EOF
	chmod 600 "$META_LOCAL"
	ok "Config backup saved (0600): ${BKP_LOCAL} ($(file_size "$BKP_LOCAL") bytes, sha256=${BKP_SHA})"

	confirm_action "STAGE 1 CONFIRMATION: This will arm a ONE-SHOT self-disarming transition U-Boot bootcmd (auto-falls back to stock zxboot if aborted), flash ${MIGRATE_NAME} (${MIGRATE_SIZE} bytes, no-auto-UBI) to /dev/mtd7, verify byte-for-byte via nanddump SHA-256, and reboot into the 464 MiB RAM environment. Your 416 MiB stock OEM partitions will NOT be modified in Stage 1."

	info "Uploading transition initramfs to /tmp/migrate.itb..."
	scp_put "$MIGRATE_PATH" "/tmp/migrate.itb" || die "Failed to upload transition initramfs!"
	REMOTE_SHA="$(ssh_run "sha256sum /tmp/migrate.itb | awk '{print \$1}'")"
	[ "$REMOTE_SHA" = "$MIGRATE_SHA" ] || die "Uploaded /tmp/migrate.itb SHA-256 mismatch! (${REMOTE_SHA} != ${MIGRATE_SHA})"
	ok "Uploaded /tmp/migrate.itb verified on device."

	info "Atomically arming one-shot self-disarming transition boot in U-Boot env (0xf00000)..."
	ssh_run "/usr/sbin/zwrt-env-init-cfg /tmp/fw_env.config && fw_setenv -c /tmp/fw_env.config -s - <<'ENVEOF'
zwrt_load_k nand read 0x88000000 0x1c00000 0xf00000
zwrt_boot bootm 0x88000000#config-1
zwrt_save saveenv
zwrt_mig_disarm setenv bootcmd zxboot
bootcmd run zwrt_mig_disarm zwrt_save zwrt_load_k zwrt_boot; zxboot
ENVEOF
[ \"\$(fw_printenv -c /tmp/fw_env.config -n zwrt_load_k)\" = 'nand read 0x88000000 0x1c00000 0xf00000' ] && \
[ \"\$(fw_printenv -c /tmp/fw_env.config -n zwrt_boot)\" = 'bootm 0x88000000#config-1' ] && \
[ \"\$(fw_printenv -c /tmp/fw_env.config -n zwrt_save)\" = 'saveenv' ] && \
[ \"\$(fw_printenv -c /tmp/fw_env.config -n zwrt_mig_disarm)\" = 'setenv bootcmd zxboot' ] && \
[ \"\$(fw_printenv -c /tmp/fw_env.config -n bootcmd)\" = 'run zwrt_mig_disarm zwrt_save zwrt_load_k zwrt_boot; zxboot' ]" \
		|| die "Failed to set/verify one-shot transition U-Boot env! mtd7 has NOT been touched."
	ok "One-shot transition U-Boot env written and verified across all 5 variables."

	info "Flashing transition initramfs to /dev/mtd7 and running strict nanddump SHA-256 readback..."
	READBACK_OUT="$(ssh_run "set -e
flash_erase /dev/mtd7 0 0
nandwrite -p /dev/mtd7 /tmp/migrate.itb
sync
rm -f /tmp/mtd7.rb /tmp/nanddump.err
if ! nanddump -q --bb=skipbad -l ${MIGRATE_SIZE} -f /tmp/mtd7.rb /dev/mtd7 2>/tmp/nanddump.err; then
	echo NANDDUMP_FAILED >&2
	cat /tmp/nanddump.err >&2
	exit 1
fi
RB_SZ=\$(wc -c < /tmp/mtd7.rb)
if [ \"\$RB_SZ\" != \"${MIGRATE_SIZE}\" ]; then
	echo \"READBACK_SIZE_MISMATCH: \$RB_SZ != ${MIGRATE_SIZE}\" >&2
	exit 1
fi
RB_SHA=\$(sha256sum /tmp/mtd7.rb | awk '{print \$1}')
rm -f /tmp/mtd7.rb /tmp/nanddump.err
echo \"\$RB_SHA\"")" || {
		warn "mtd7 flash or nanddump readback FAILED! Disarming bootcmd back to zxboot before aborting..."
		ssh_run "/usr/sbin/zwrt-env-init-cfg /tmp/fw_env.config && fw_setenv -c /tmp/fw_env.config bootcmd zxboot" || true
		die "Aborted WITHOUT rebooting due to mtd7 flash/readback error."
	}

	if [ "$READBACK_OUT" != "$MIGRATE_SHA" ]; then
		warn "mtd7 SHA-256 readback MISMATCH (${READBACK_OUT} != ${MIGRATE_SHA})! Disarming bootcmd to zxboot..."
		ssh_run "/usr/sbin/zwrt-env-init-cfg /tmp/fw_env.config && fw_setenv -c /tmp/fw_env.config bootcmd zxboot" || true
		die "Aborted WITHOUT rebooting due to mtd7 verification mismatch."
	fi
	ok "mtd7 nanddump readback matched SHA-256 byte-for-byte (${MIGRATE_SIZE} bytes)!"

	info "Rebooting device into 464 MiB RAM transition environment..."
	ssh_run "sync && reboot" || true
	cat <<EOF

====================================================================
STAGE 1 COMPLETE!
1. Wait ~35-45 seconds for G100S-17N3 to boot the RAM initramfs.
   (Note: transition boot is one-shot; if you power off before Stage 2,
   the next boot automatically returns to stock zxboot with OEM intact.)
2. Verify your PC gets a 192.168.1.x IP and can ping 192.168.1.1.
3. Run Stage 2 (RAM initramfs always boots on 192.168.1.1):
   $0 --stage2 --dir "${FW_DIR}" --host 192.168.1.1 --backup "${BKP_LOCAL}"
   (Or add --clean instead of --backup for a fresh factory install.)
====================================================================
EOF
}

resolve_backup_for_stage2() {
	dev_mac="$1"
	if [ -n "$BACKUP_FILE" ]; then
		[ -f "$BACKUP_FILE" ] || die "Specified backup file does not exist: ${BACKUP_FILE}"
		return 0
	fi

	# Prefer backups bound to this exact device MAC
	count=0
	found=""
	for f in "${FW_DIR}"/g100s-config-backup-"${dev_mac}"-*.tar.gz; do
		[ -f "$f" ] || continue
		count=$((count + 1))
		found="$f"
	done

	if [ "$count" -eq 1 ]; then
		BACKUP_FILE="$found"
		return 0
	elif [ "$count" -gt 1 ]; then
		die "Multiple backups match MAC ${dev_mac} in ${FW_DIR}; pass --backup <file> explicitly (or --clean)."
	fi

	# Fallback to legacy naming only if there is an unambiguous single candidate
	count=0
	found=""
	for f in "${FW_DIR}"/g100s-config-backup-*.tar.gz; do
		[ -f "$f" ] || continue
		count=$((count + 1))
		found="$f"
	done
	if [ "$count" -eq 1 ]; then
		BACKUP_FILE="$found"
		return 0
	elif [ "$count" -gt 1 ]; then
		die "Multiple backup files found in ${FW_DIR}; pass --backup <file> explicitly (or --clean)."
	fi

	die "No backup .tar.gz found in ${FW_DIR}. Pass --backup <file> or --clean."
}

do_stage2() {
	check_local_images

	info "Connecting to ${USER}@${HOST} (464 MiB RAM transition initramfs)..."
	REMOTE_CHECK="$(ssh_run "cat /proc/device-tree/compatible 2>/dev/null | tr '\0' ' '; echo '---MTD---'; cat /proc/mtd; echo '---MOUNTS---'; cat /proc/mounts; echo '---UBI---'; ls -d /sys/class/ubi/ubi[0-9]* 2>/dev/null || true")" \
		|| die "SSH connection to ${USER}@${HOST} failed. Wait ~40s after Stage 1 reboot and check LAN link (RAM initramfs IP is 192.168.1.1)."

	echo "$REMOTE_CHECK" | grep -q "zte,g100s-17n3" \
		|| die "Target device is NOT a ZTE G100S-17N3!"
	echo "$REMOTE_CHECK" | grep -q '^mtd7: 01000000 .* "kernel"' \
		|| die "Expected 16 MiB mtd7 kernel partition not found."
	echo "$REMOTE_CHECK" | grep -q '^mtd8: 1d000000 .* "ubi"' \
		|| die "Device does NOT have 464 MiB mtd8 (0x1d000000)! Did Stage 1 transition initramfs boot?"

	if echo "$REMOTE_CHECK" | grep -qE ' (/overlay|ubi0:rootfs) '; then
		die "Target appears to be a flash-mounted rootfs/overlay, NOT RAM initramfs! Use Web sysupgrade instead of --stage2."
	fi

	# Critical P0-1 safety invariant: transition initramfs MUST NOT have auto-attached mtd8
	# (Note: /sys/class/ubi/version always exists when CONFIG_MTD_UBI=y; check attached ubi[0-9]* devices only.)
	UBI_ENTRIES="$(printf "%s\n" "$REMOTE_CHECK" | awk '/^---UBI---$/{f=1; next} f && NF{print}')"
	if [ -n "$UBI_ENTRIES" ]; then
		die "SAFETY ABORT: UBI device(s) already attached (${UBI_ENTRIES}) in RAM transition mode! Refusing to proceed; verify you booted v2.2.0+ no-auto-UBI migrate initramfs."
	fi
	ok "Verified RAM initramfs with 464 MiB mtd8 (0x1d000000) and mtd8 cleanly UNATTACHED."

	DEV_MAC="$(get_remote_mac)"
	info "Detected target MAC identity: ${DEV_MAC}"

	if [ "$CLEAN_INSTALL" -eq 0 ]; then
		resolve_backup_for_stage2 "$DEV_MAC"
		gzip -t "$BACKUP_FILE" || die "Backup file failed gzip integrity check: ${BACKUP_FILE}"
		BKP_SHA="$(file_sha256 "$BACKUP_FILE")"

		META_FILE="${BACKUP_FILE}.meta"
		if [ -f "$META_FILE" ]; then
			META_MAC="$(awk -F= '$1=="MAC"{print $2; exit}' "$META_FILE")"
			META_SHA="$(awk -F= '$1=="SHA256"{print $2; exit}' "$META_FILE")"
			if [ -n "$META_SHA" ] && [ "$META_SHA" != "$BKP_SHA" ]; then
				die "Backup SHA-256 does not match ${META_FILE}!"
			fi
			if [ -n "$META_MAC" ] && [ "$DEV_MAC" != "unknown" ] && [ "$META_MAC" != "$DEV_MAC" ] && [ "$FORCE_BACKUP_MATCH" -eq 0 ]; then
				die "Backup MAC mismatch (backup=${META_MAC}, target=${DEV_MAC})! Refusing cross-device config restore (pass --force-backup-match to override)."
			fi
			ok "Backup metadata verified (MAC=${META_MAC:-n/a}, sha256=${BKP_SHA})."
		else
			warn "No .meta sidecar for ${BACKUP_FILE}; skipping MAC binding check."
		fi
		info "Will restore config backup: ${BACKUP_FILE}"
	else
		info "Clean install mode (--clean): old config will NOT be restored."
	fi

	info "Uploading final sysupgrade image to /tmp/sysupgrade.bin..."
	scp_put "$SYSUPGRADE_PATH" "/tmp/sysupgrade.bin" || die "Failed to upload sysupgrade.bin!"
	REMOTE_SYS_SHA="$(ssh_run "sha256sum /tmp/sysupgrade.bin | awk '{print \$1}'")"
	[ "$REMOTE_SYS_SHA" = "$SYSUPGRADE_SHA" ] || die "Uploaded /tmp/sysupgrade.bin SHA-256 mismatch!"
	ok "Uploaded /tmp/sysupgrade.bin verified on device."

	if [ "$CLEAN_INSTALL" -eq 0 ]; then
		info "Uploading config backup to /tmp/g100s-backup.tar.gz..."
		scp_put "$BACKUP_FILE" "/tmp/g100s-backup.tar.gz" || die "Failed to upload config backup!"
		REMOTE_BKP_SHA="$(ssh_run "sha256sum /tmp/g100s-backup.tar.gz | awk '{print \$1}'")"
		[ "$REMOTE_BKP_SHA" = "$BKP_SHA" ] || die "Uploaded config backup SHA-256 mismatch!"

		# Strip legacy v1.0.0 dual-boot g100s-boot-confirm watchdog from restored backup on router tmpfs (uid=0)
		if ssh_run 'set -e
if tar -tzf /tmp/g100s-backup.tar.gz | grep -q "g100s-boot-confirm"; then
	rm -rf /tmp/g100s-bkp-strip
	mkdir -p /tmp/g100s-bkp-strip
	tar -xzf /tmp/g100s-backup.tar.gz -C /tmp/g100s-bkp-strip
	rm -f /tmp/g100s-bkp-strip/etc/init.d/g100s-boot-confirm /tmp/g100s-bkp-strip/etc/rc.d/*g100s-boot-confirm
	if [ -f /tmp/g100s-bkp-strip/etc/sysupgrade.conf ]; then
		sed -i "/g100s-boot-confirm/d" /tmp/g100s-bkp-strip/etc/sysupgrade.conf
	fi
	tar -czf /tmp/g100s-backup.tar.gz -C /tmp/g100s-bkp-strip .
	rm -rf /tmp/g100s-bkp-strip
	echo STRIPPED_LEGACY_WATCHDOG
fi' | grep -q "STRIPPED_LEGACY_WATCHDOG"; then
			info "Stripped legacy v1.0.0 g100s-boot-confirm watchdog from restored backup."
		fi
		ok "Uploaded config backup verified and prepared."
	fi

	# Critical P0-4 preflight: run sysupgrade -T BEFORE touching U-Boot env or ubiformat mtd8!
	info "Running pre-flash sysupgrade -T validation on device (before any destructive erase)..."
	if [ "$CLEAN_INSTALL" -eq 0 ]; then
		ssh_run "sysupgrade -T -f /tmp/g100s-backup.tar.gz /tmp/sysupgrade.bin" \
			|| die "sysupgrade -T FAILED! mtd8 and U-Boot env are UNTOUCHED; safe to inspect error or reboot back to stock."
	else
		ssh_run "sysupgrade -T -n /tmp/sysupgrade.bin" \
			|| die "sysupgrade -T FAILED! mtd8 and U-Boot env are UNTOUCHED; safe to inspect error or reboot back to stock."
	fi
	ok "sysupgrade -T passed cleanly on device."

	confirm_action "STAGE 2 IRREVERSIBLE WARNING: This will ubiformat the entire 464 MiB mtd8 (merging stock oem_kernel2/oem_framework/oem_plugin_data while preserving first 28 MiB bootloader/calibration and last 4 MiB BBT; note u-boot-env will be updated for single-system boot), configure single-system 15 MiB U-Boot bootcmd, and flash the final firmware. Ensure you have saved off-device stock partition backups if you ever wish to restore stock ZTE OS."

	info "Formatting 464 MiB /dev/mtd8 with ubiformat (takes ~20-40 seconds)..."
	ssh_run "ubiformat /dev/mtd8 -y" || die "ubiformat /dev/mtd8 failed! Do NOT power off; inspect dmesg/mtd8."
	ok "464 MiB /dev/mtd8 formatted cleanly."

	# Keep zwrt_load_k at 0xf00000 (15 MiB) so both the transition image still in mtd7 and
	# the final kernel (<= 15 MiB) are covered without truncation (fixes P0-2 & P0-6).
	info "Atomically writing single-system 15 MiB U-Boot env & clearing legacy dual-boot vars..."
	ssh_run "/usr/sbin/zwrt-env-init-cfg /tmp/fw_env.config && fw_setenv -c /tmp/fw_env.config -s - <<'ENVEOF'
zwrt_load_k nand read 0x88000000 0x1c00000 0xf00000
zwrt_boot bootm 0x88000000#config-1
bootcmd run zwrt_load_k zwrt_boot
zwrt_perm
zwrt_arm1
zwrt_arm2
zwrt_try1
zwrt_try2
zwrt_save
zwrt_disarm
zwrt_load
zwrt_mig_disarm
ENVEOF
[ \"\$(fw_printenv -c /tmp/fw_env.config -n zwrt_load_k)\" = 'nand read 0x88000000 0x1c00000 0xf00000' ] && \
[ \"\$(fw_printenv -c /tmp/fw_env.config -n zwrt_boot)\" = 'bootm 0x88000000#config-1' ] && \
[ \"\$(fw_printenv -c /tmp/fw_env.config -n bootcmd)\" = 'run zwrt_load_k zwrt_boot' ] && \
! fw_printenv -c /tmp/fw_env.config -n zwrt_perm >/dev/null 2>&1" \
		|| die "Failed to set/verify single-system U-Boot env! Device is still in RAM SSH; inspect /tmp/fw_env.config."
	ok "Single-system 15 MiB U-Boot env verified and legacy dual-boot variables cleared."

	info "Starting sysupgrade (device will flash kernel+UBI and reboot automatically)..."
	SYSUP_LOG="${SSH_TMPDIR}/sysupgrade.log"
	rc=0
	if [ "$CLEAN_INSTALL" -eq 0 ]; then
		ssh_run "sysupgrade -f /tmp/g100s-backup.tar.gz /tmp/sysupgrade.bin" >"$SYSUP_LOG" 2>&1 || rc=$?
	else
		ssh_run "sysupgrade -n /tmp/sysupgrade.bin" >"$SYSUP_LOG" 2>&1 || rc=$?
	fi
	[ -s "$SYSUP_LOG" ] && cat "$SYSUP_LOG"

	# Expected exit codes once procd starts stage2 upgrade & tears down ubus/dropbear:
	#   0       : clean exit before socket close
	#   255     : SSH transport dropped when dropbear is killed
	#   246     : ubus CLI (-10 UBUS_STATUS_CONNECTION_FAILED) right after "Commencing upgrade"
	#   129/143 : SIGHUP/SIGTERM when procd closes all shell sessions
	case "$rc" in
		0|255) ;;
		246|129|143)
			if ! grep -qi "Commencing upgrade" "$SYSUP_LOG" 2>/dev/null; then
				die "sysupgrade exited with error code ${rc} BEFORE commencing upgrade! Check the output above; do NOT power off yet."
			fi
			info "procd closed shell/ubus after commencing upgrade (exit=${rc}, expected)."
			;;
		*)
			die "sysupgrade exited with error code ${rc} BEFORE rebooting! Check the error output above; do NOT power off yet."
			;;
	esac

	cat <<EOF

====================================================================
STAGE 2 LAUNCHED (ssh exit=${rc})!
1. Wait ~60-90 seconds for G100S-17N3 to finish flashing and reboot.
2. Renew the wired DHCP lease and open its gateway in your browser.
   G100S clean-install default: http://192.168.100.1/
   If you restored a configuration, check the restored LAN address.
3. Verify via SSH after reboot:
   - df -h /rom /overlay /      (expect /overlay ~385 MiB free)
   - cat /proc/mtd              (expect mtd8: 1d000000 "ubi")
   - cat /sys/class/ubi/ubi0/mtd_num   (expect 8)
   - uci get system.@system[0].compat_version   (expect 2.0)
4. Future 464 MiB updates can be flashed directly via Web UI
   (System -> Backup / Flash Firmware) using ${SYSUPGRADE_NAME}.
====================================================================
EOF
}

case "$MODE" in
	check) check_local_images ;;
	stage1) do_stage1 ;;
	stage2) do_stage2 ;;
	*) die "Invalid mode: $MODE" ;;
esac
