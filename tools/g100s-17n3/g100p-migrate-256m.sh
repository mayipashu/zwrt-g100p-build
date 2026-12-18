#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# ZTE ZXEN G100P-17N3 (256 MiB SPI-NAND, vid=10) stock -> single-system
# iStoreOS migration helper.
#
# Differences vs. the 512 MiB G100S-17N3 flow (g100s-migrate-464m.sh):
#   - Starts from the STOCK ZTE firmware over Telnet (BusyBox 1.17: no dd,
#     head, nandwrite, nanddump, fw_setenv; `mtd_debug` can only read).
#     Stage 1 therefore runs generated shell scripts on the ONU, downloads
#     files with `wget`, uploads backups with `tftp -p`, and writes flash
#     with the static `mtd_write_strict` helper (erase + write + verify).
#   - 128 KiB PEB; U-Boot env is a single 128 KiB copy at mtd1 +0x280000.
#   - Stock runs kernel1 (0x1700000); the RAM transit FIT is written to the
#     idle kernel2 slot (0x4700000) and booted ONCE via a self-disarming env.
#   - Final layout: kernel 16 MiB @ 0x1700000 + ubi 213 MiB @ 0x2700000.
#
# Workflow (PC = machine on the ONU LAN, e.g. 192.168.1.100):
#   1. ./g100p-migrate-256m.sh --check --dir <fw-dir>
#   2. ./g100p-migrate-256m.sh --backup-script --pc-ip <PC> --dir <fw-dir>
#        python3 tftp_recv.py <fw-dir>/backup 6969       (on PC)
#        python3 -m http.server 8000 -d <fw-dir>/stock   (on PC)
#        Telnet ONU: cd /tmp && wget http://<PC>:8000/backup.sh && sh backup.sh
#      -> verify: ./g100p-migrate-256m.sh --verify-backup --dir <fw-dir>
#   3. ./g100p-migrate-256m.sh --prepare --pc-ip <PC> --dir <fw-dir>
#        Telnet ONU: cd /tmp && wget http://<PC>:8000/stage1.sh && sh stage1.sh
#        (must print STAGE1_OK) then: reboot
#   4. ./g100p-migrate-256m.sh --stage2 --dir <fw-dir>   (SSH root@192.168.1.1)

set -eu

MODE=""
HOST="192.168.1.1"
USER="root"
FW_DIR="."
PC_IP=""
HTTP_PORT=8000
TFTP_PORT=6969
ASSUME_YES=0
ALLOW_NO_SUMS=0

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

DEVICE="zte_g100p-17n3-256m"
BOARD_COMPAT="zte,g100p-17n3-256m"
MIGRATE_NAME="G100SP-17N3-256M-transit.itb"
SYSUPGRADE_NAME="G100SP-17N3-256M-sysupgrade.bin"
SUMS_NAME="SHA256SUMS.txt"

MAX_MIGRATE_BYTES=15728640
MAX_KERNEL_BYTES=15728640

# Stock 256 MiB geometry (verified on stock U-Boot V2.0.5P1N1 / kernel 5.4.196)
ENV_ABS_OFF=2621440      # 0x280000 inside stock mtd1 "u-boot"
ENV_LEN=131072           # 0x20000
KERNEL2_OFF_HEX=0x4700000
FINAL_KERNEL_OFF_HEX=0x1700000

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
	sed -n '2,32p' "$0" | sed 's/^# \{0,1\}//'
	cat <<EOF

Modes:
  --check            Offline check of firmware images (+ ${SUMS_NAME})
  --backup-script    Generate <dir>/stock/backup.sh (full stock flash dump via tftp)
  --verify-backup    Verify <dir>/backup against its SHA256SUMS.backup and completeness
  --prepare          Generate <dir>/stock/{stage1.sh,transit.itb,env_stage1.bin,mtd_write_strict}
                     (requires a verified backup containing env_stock.bin)
  --stage2           On booted RAM transit initramfs: ubiformat mtd8, set final env, sysupgrade -n

Options:
  --dir <path>       Firmware directory (default .)
  --pc-ip <ip>       PC address reachable from the ONU (for wget/tftp)
  --http-port <n>    HTTP port serving <dir>/stock (default 8000)
  --tftp-port <n>    TFTP upload port on PC (default 6969)
  --host <ip>        Transit initramfs SSH address for --stage2 (default 192.168.1.1)
  --yes              Skip confirmation prompts
  --allow-no-sums    Allow missing ${SUMS_NAME} (local builds)
EOF
}

die() { echo "[ERROR] $*" >&2; exit 1; }
warn() { echo "[WARN]  $*" >&2; }
info() { echo "[INFO]  $*"; }
ok() { echo "[OK]    $*"; }

file_size() {
	if stat -f%z "$1" >/dev/null 2>&1; then stat -f%z "$1"; else stat -c%s "$1"; fi
}

file_sha256() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | awk '{print $1}'
	else
		shasum -a 256 "$1" | awk '{print $1}'
	fi
}

magic4_hex() { od -An -tx1 -N4 "$1" 2>/dev/null | tr -d ' \t\n\r'; }

confirm_action() {
	[ "$ASSUME_YES" -eq 1 ] && return 0
	printf "\n%s\nType YES to continue: " "$1"
	read -r ans || die "Aborted (no input)."
	[ "$ans" = "YES" ] || die "Aborted by user."
}

init_ssh_session() {
	if [ -z "$SSH_TMPDIR" ]; then
		SSH_TMPDIR="$(mktemp -d "${TMPDIR:-/tmp}/g100p-migrate.XXXXXX")"
		chmod 700 "$SSH_TMPDIR"
		SSH_KNOWN="$SSH_TMPDIR/known_hosts"
		SSH_CTL="$SSH_TMPDIR/ctrl.sock"
	fi
}

ssh_opts() {
	echo "-o ConnectTimeout=10 -o ServerAliveInterval=5 -o ServerAliveCountMax=2 \
-o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=$SSH_KNOWN \
-o ControlMaster=auto -o ControlPath=$SSH_CTL -o ControlPersist=120 -o LogLevel=ERROR"
}

ssh_run() {
	init_ssh_session
	# shellcheck disable=SC2046
	ssh $(ssh_opts) "${USER}@${HOST}" "$@"
}

scp_put() {
	init_ssh_session
	# shellcheck disable=SC2046
	scp -O $(ssh_opts) "$1" "${USER}@${HOST}:$2"
}

verify_sum_entry() {
	sums_file="$1"; target_name="$2"; actual_sha="$3"
	matches="$(awk -v name="$target_name" '
		/^[ \t]*#/ || /^[ \t]*$/ { next }
		{ h = tolower($1); f = $2; sub(/^\*/, "", f); sub(/^\.\//, "", f); if (f == name) print h }
	' "$sums_file")"
	cnt="$(printf "%s\n" "$matches" | awk 'NF{c++} END{print c+0}')"
	[ "$cnt" -eq 1 ] || die "${SUMS_NAME}: expected exactly one entry for ${target_name}, found ${cnt}"
	[ "$matches" = "$actual_sha" ] || die "SHA-256 MISMATCH for ${target_name}! (expected=${matches}, actual=${actual_sha})"
}

while [ $# -gt 0 ]; do
	case "$1" in
		--check) MODE="check" ;;
		--backup-script) MODE="backup-script" ;;
		--verify-backup) MODE="verify-backup" ;;
		--prepare) MODE="prepare" ;;
		--stage2) MODE="stage2" ;;
		--dir) shift; FW_DIR="${1:?--dir requires a path}" ;;
		--pc-ip) shift; PC_IP="${1:?--pc-ip requires an address}" ;;
		--http-port) shift; HTTP_PORT="${1:?}" ;;
		--tftp-port) shift; TFTP_PORT="${1:?}" ;;
		--host) shift; HOST="${1:?}" ;;
		--yes) ASSUME_YES=1 ;;
		--allow-no-sums) ALLOW_NO_SUMS=1 ;;
		-h|--help) usage; exit 0 ;;
		*) die "Unknown option: $1 (use --help)" ;;
	esac
	shift
done

[ -n "$MODE" ] || { usage; exit 1; }
[ -d "$FW_DIR" ] || die "Firmware directory does not exist: $FW_DIR"
FW_DIR="$(cd "$FW_DIR" && pwd)"
MIGRATE_PATH="${FW_DIR}/${MIGRATE_NAME}"
SYSUPGRADE_PATH="${FW_DIR}/${SYSUPGRADE_NAME}"
SUMS_PATH="${FW_DIR}/${SUMS_NAME}"
STOCK_DIR="${FW_DIR}/stock"
BACKUP_DIR="${FW_DIR}/backup"

valid_ipv4() {
	echo "$1" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$'
}

# ---------------------------------------------------------------------------
check_local_images() {
	info "Checking local firmware artifacts in: ${FW_DIR}"
	[ -f "$MIGRATE_PATH" ] || die "Missing transition initramfs: ${MIGRATE_PATH}"
	[ -f "$SYSUPGRADE_PATH" ] || die "Missing sysupgrade image: ${SYSUPGRADE_PATH}"

	MIGRATE_SIZE="$(file_size "$MIGRATE_PATH")"
	[ "$MIGRATE_SIZE" -gt 0 ] && [ "$MIGRATE_SIZE" -le "$MAX_MIGRATE_BYTES" ] \
		|| die "Transition initramfs size ${MIGRATE_SIZE} not in (0, ${MAX_MIGRATE_BYTES}]"
	[ "$(magic4_hex "$MIGRATE_PATH")" = "d00dfeed" ] || die "Transition image is not a FIT image"
	LC_ALL=C grep -qa "config-1" "$MIGRATE_PATH" || die "Transition FIT missing config-1"
	LC_ALL=C grep -qa "initrd-1" "$MIGRATE_PATH" || die "Transition FIT missing initrd-1"
	LC_ALL=C grep -qa "$BOARD_COMPAT" "$MIGRATE_PATH" || die "Transition FIT DTB is not ${BOARD_COMPAT}!"
	if LC_ALL=C grep -qa "linux,ubi" "$MIGRATE_PATH"; then
		die "UNSAFE transition FIT: DTB still contains 'linux,ubi'"
	fi

	init_ssh_session
	ck="${SSH_TMPDIR}/check"
	mkdir -p "$ck"
	list="$(tar -tf "$SYSUPGRADE_PATH" 2>/dev/null)" || die "Sysupgrade is not a tar archive"
	for req in CONTROL kernel root; do
		printf "%s\n" "$list" | grep -Fxq "sysupgrade-${DEVICE}/${req}" \
			|| die "Sysupgrade tar missing sysupgrade-${DEVICE}/${req}"
	done
	tar -xOf "$SYSUPGRADE_PATH" "sysupgrade-${DEVICE}/CONTROL" > "$ck/CONTROL"
	grep -Eq "^BOARD=${DEVICE}$" "$ck/CONTROL" || die "CONTROL BOARD != ${DEVICE}"
	tar -xOf "$SYSUPGRADE_PATH" "sysupgrade-${DEVICE}/kernel" > "$ck/kernel"
	ksz="$(file_size "$ck/kernel")"
	[ "$ksz" -gt 0 ] && [ "$ksz" -le "$MAX_KERNEL_BYTES" ] || die "Embedded kernel size ${ksz} out of range"
	[ "$(magic4_hex "$ck/kernel")" = "d00dfeed" ] || die "Embedded kernel is not FIT"
	LC_ALL=C grep -qa "$BOARD_COMPAT" "$ck/kernel" || die "Embedded kernel DTB is not ${BOARD_COMPAT}!"
	(tar -xOf "$SYSUPGRADE_PATH" "sysupgrade-${DEVICE}/root" 2>/dev/null || true) | dd bs=4 count=1 2>/dev/null > "$ck/root.hdr"
	[ "$(magic4_hex "$ck/root.hdr")" = "68737173" ] || die "Embedded root is not SquashFS"
	rm -rf "$ck"

	MIGRATE_SHA="$(file_sha256 "$MIGRATE_PATH")"
	SYSUPGRADE_SHA="$(file_sha256 "$SYSUPGRADE_PATH")"
	ok "Transit initramfs: ${MIGRATE_SIZE} B, sha256=${MIGRATE_SHA}"
	ok "Sysupgrade image : $(file_size "$SYSUPGRADE_PATH") B (kernel ${ksz} B), sha256=${SYSUPGRADE_SHA}"

	if [ -f "$SUMS_PATH" ]; then
		verify_sum_entry "$SUMS_PATH" "$MIGRATE_NAME" "$MIGRATE_SHA"
		verify_sum_entry "$SUMS_PATH" "$SYSUPGRADE_NAME" "$SYSUPGRADE_SHA"
		ok "${SUMS_NAME} verified."
	elif [ "$ALLOW_NO_SUMS" -eq 1 ]; then
		warn "${SUMS_NAME} not present (--allow-no-sums)."
	else
		die "Missing ${SUMS_PATH} (or pass --allow-no-sums for local builds)"
	fi
}

# ---------------------------------------------------------------------------
# Stock partition dump plan: "<name> <mtd> <offset> <len>" (decimal), each piece
# <= 16 MiB so it fits stock /tmp (60 MiB tmpfs) and stays far below the
# 32 MiB BusyBox TFTP 16-bit block counter limit.
backup_plan() {
	M=16777216
	echo "env_stock.bin mtd1 ${ENV_ABS_OFF} ${ENV_LEN}"
	echo "mtd1_u-boot.bin mtd1 0 3145728"
	echo "mtd2_others.bin mtd2 0 2097152"
	echo "mtd3_parameter_tags.bin mtd3 0 2097152"
	echo "mtd4_wlan.bin mtd4 0 2097152"
	echo "mtd5_usercfg.bin mtd5 0 8388608"
	echo "mtd6_preplugin.bin mtd6 0 6291456"
	for i in 0 1 2; do echo "mtd7_kernel1.part$i mtd7 $((i * M)) $M"; done
	for i in 0 1 2; do echo "mtd8_kernel2.part$i mtd8 $((i * M)) $M"; done
	echo "mtd9_framework.bin mtd9 0 $M"
	echo "mtd10_framework1.bin mtd10 0 $M"
	for i in 0 1 2 3 4 5; do echo "mtd11_plugin_data.part$i mtd11 $((i * M)) $M"; done
	echo "mtd11_plugin_data.part6 mtd11 $((6 * M)) 8388608"
}

do_backup_script() {
	[ -n "$PC_IP" ] && valid_ipv4 "$PC_IP" || die "--pc-ip <ipv4> is required"
	mkdir -p "$STOCK_DIR" "$BACKUP_DIR"
	out="$STOCK_DIR/backup.sh"
	{
		cat <<EOF
#!/bin/sh
# Generated by g100p-migrate-256m.sh: READ-ONLY full stock flash dump of
# ZTE G100P-17N3 (256 MiB) uploaded to ${PC_IP}:${TFTP_PORT} via tftp.
PC=${PC_IP}
PORT=${TFTP_PORT}
EOF
		cat <<'EOF'
W=/tmp/g100p-bk
die() { echo "[BACKUP-ERROR] $*"; rm -rf "$W"; exit 1; }
grep -q 'flashid: ef,aa,22' /proc/capability/flashid 2>/dev/null || die "flash ID is not ef,aa,22 (W25N02)"
grep -q '^mtd0: 10000000 00020000 "whole flash"$' /proc/mtd || die "not a 256 MiB stock layout"
rm -rf "$W"; mkdir -p "$W" || die "mkdir"
: > "$W/SHA256SUMS.backup"
dump() {
	name=$1; dev=$2; off=$3; len=$4
	echo "[DUMP] $name ($dev off=$off len=$len)"
	mtd_debug read /dev/$dev $off $len "$W/$name" >/dev/null || die "mtd_debug read $name"
	sz=$(wc -c < "$W/$name")
	[ "$sz" -eq "$len" ] || die "$name short read ($sz != $len)"
	(cd "$W" && sha256sum "$name") >> "$W/SHA256SUMS.backup" || die "sha256 $name"
	put "$W/$name" "$name"
	rm -f "$W/$name"
}
put() {
	n=0
	until tftp -p -l "$1" -r "$2" $PC $PORT; do
		n=$((n + 1))
		[ $n -ge 3 ] && die "tftp upload $2 failed 3 times"
		echo "[RETRY] $2 ($n)"
		sleep 3
	done
}
EOF
		backup_plan | while read -r n d o l; do echo "dump $n $d $o $l"; done
		cat <<'EOF'
{
	echo "== /proc/mtd"; cat /proc/mtd
	echo "== /proc/cmdline"; cat /proc/cmdline
	for f in /proc/capability/*; do echo "== $f"; cat "$f"; echo; done
	for i in 0 1 2 3 4 5 6 7 8 9 10 11 12 13; do
		echo "mtd$i offset=$(cat /sys/class/mtd/mtd$i/offset) bad=$(cat /sys/class/mtd/mtd$i/bad_blocks)"
	done
} > "$W/stock-info.txt" 2>&1
put "$W/stock-info.txt" stock-info.txt
put "$W/SHA256SUMS.backup" SHA256SUMS.backup
rm -rf "$W"
echo BACKUP_OK
EOF
	} > "$out"
	chmod 0644 "$out"
	ok "Wrote ${out}"
	cat <<EOF

Next steps:
  PC terminal 1:  python3 "${SCRIPT_DIR}/tftp_recv.py" "${BACKUP_DIR}" ${TFTP_PORT}
  PC terminal 2:  python3 -m http.server ${HTTP_PORT} -d "${STOCK_DIR}"
  ONU telnet:     cd /tmp && wget http://${PC_IP}:${HTTP_PORT}/backup.sh -O backup.sh && sh backup.sh
  Expect BACKUP_OK (takes a few minutes, ~256 MiB), then run:
                  $0 --verify-backup --dir "${FW_DIR}"
EOF
}

do_verify_backup() {
	[ -d "$BACKUP_DIR" ] || die "No backup dir: $BACKUP_DIR"
	sums="$BACKUP_DIR/SHA256SUMS.backup"
	[ -f "$sums" ] || die "Missing $sums"
	backup_plan | while read -r n d o l; do
		f="$BACKUP_DIR/$n"
		[ -f "$f" ] || die "Missing backup piece: $n"
		[ "$(file_size "$f")" -eq "$l" ] || die "Wrong size for $n"
		exp="$(awk -v n="$n" '$2==n{print $1}' "$sums")"
		[ -n "$exp" ] || die "No checksum for $n"
		[ "$(file_sha256 "$f")" = "$exp" ] || die "Checksum mismatch: $n"
	done
	python3 "${SCRIPT_DIR}/g100s_mk_env.py" show "$BACKUP_DIR/env_stock.bin" >/dev/null \
		|| die "env_stock.bin is not a valid CRC32 U-Boot env"
	python3 "${SCRIPT_DIR}/g100s_mk_env.py" show "$BACKUP_DIR/env_stock.bin" | grep -q '^  bootcmd=zxboot$' \
		|| die "env_stock.bin bootcmd is not 'zxboot' (unexpected stock env)"
	ok "All $(backup_plan | wc -l | tr -d ' ') backup pieces verified; env_stock.bin CRC OK (bootcmd=zxboot)."
	warn "Copy ${BACKUP_DIR} somewhere safe (off this PC too). It is the ONLY way back to stock."
}

do_prepare() {
	[ -n "$PC_IP" ] && valid_ipv4 "$PC_IP" || die "--pc-ip <ipv4> is required"
	check_local_images
	do_verify_backup
	tool="${FW_DIR}/mtd_write_strict"
	[ -f "$tool" ] || die "Missing static aarch64 helper: ${tool}"
	[ "$(magic4_hex "$tool")" = "7f454c46" ] || die "mtd_write_strict is not an ELF binary"

	mkdir -p "$STOCK_DIR"
	cp -f "$MIGRATE_PATH" "$STOCK_DIR/transit.itb"
	cp -f "$tool" "$STOCK_DIR/mtd_write_strict"
	python3 "${SCRIPT_DIR}/g100s_mk_env.py" make "$BACKUP_DIR/env_stock.bin" "$STOCK_DIR/env_stage1.bin" \
		'zwrt_disarm=setenv bootcmd zxboot' \
		'zwrt_save=saveenv' \
		"zwrt_load_k=nand read 0x88000000 ${KERNEL2_OFF_HEX} 0xf00000" \
		'zwrt_boot=bootm 0x88000000#config-1' \
		'bootcmd=run zwrt_disarm zwrt_save zwrt_load_k zwrt_boot; zxboot' >/dev/null
	python3 "${SCRIPT_DIR}/g100s_mk_env.py" show "$STOCK_DIR/env_stage1.bin" | grep -q "zwrt_load_k=nand read 0x88000000 ${KERNEL2_OFF_HEX} 0xf00000" \
		|| die "env_stage1.bin self-check failed"

	ITB_SHA="$(file_sha256 "$STOCK_DIR/transit.itb")"
	ITB_SZ="$(file_size "$STOCK_DIR/transit.itb")"
	ENV1_SHA="$(file_sha256 "$STOCK_DIR/env_stage1.bin")"
	ENV0_SHA="$(file_sha256 "$BACKUP_DIR/env_stock.bin")"
	TOOL_SHA="$(file_sha256 "$STOCK_DIR/mtd_write_strict")"

	out="$STOCK_DIR/stage1.sh"
	{
		cat <<EOF
#!/bin/sh
# Generated by g100p-migrate-256m.sh: Stage 1 on STOCK ZTE G100P-17N3 (256 MiB).
# Writes the RAM transit FIT into the idle stock kernel2 slot (0x4700000) and a
# one-shot self-disarming U-Boot env into mtd1 +0x280000. Nothing else is touched.
PC=${PC_IP}
HPORT=${HTTP_PORT}
ITB_SHA=${ITB_SHA}
ITB_SZ=${ITB_SZ}
ENV1_SHA=${ENV1_SHA}
ENV0_SHA=${ENV0_SHA}
TOOL_SHA=${TOOL_SHA}
ENV_OFF=${ENV_ABS_OFF}
ENV_LEN=${ENV_LEN}
EOF
		cat <<'EOF'
W=/tmp/g100p-s1
die() { echo "[STAGE1-ERROR] $*"; exit 1; }
sha() { sha256sum "$1" | cut -d' ' -f1; }

echo "[CHECK] board / flash / slot preconditions"
grep -q 'flashid: ef,aa,22' /proc/capability/flashid 2>/dev/null || die "flash ID is not ef,aa,22"
grep -q '^mtd0: 10000000 00020000 "whole flash"$' /proc/mtd || die "not 256 MiB / 128 KiB PEB"
grep -q '^mtd1: 00300000 00020000 "u-boot"$' /proc/mtd || die "unexpected mtd1"
grep -q '^mtd7: 03000000 00020000 "kernel1"$' /proc/mtd || die "unexpected mtd7"
grep -q '^mtd8: 03000000 00020000 "kernel2"$' /proc/mtd || die "unexpected mtd8"
[ "$(cat /sys/class/mtd/mtd1/offset)" = 0 ] || die "mtd1 offset"
[ "$(cat /sys/class/mtd/mtd8/offset)" = 74448896 ] || die "mtd8 offset != 0x4700000"
grep -q 'root=/dev/mtdblock12 ' /proc/cmdline || die "stock is NOT running kernel1/rootfs1; kernel2 slot is live, refusing"
[ "$(cat /sys/class/mtd/mtd1/bad_blocks)" = 0 ] || die "mtd1 has bad blocks"
[ "$(cat /sys/class/mtd/mtd8/bad_blocks)" = 0 ] || die "mtd8 has bad blocks"

rm -rf "$W"; mkdir -p "$W" || die mkdir
mtd_debug read /dev/mtd1 $ENV_OFF $ENV_LEN "$W/env_now.bin" >/dev/null || die "read env"
[ "$(sha "$W/env_now.bin")" = "$ENV0_SHA" ] || die "current env differs from backed-up env_stock.bin; redo backup + prepare"

echo "[FETCH] files from http://$PC:$HPORT/"
for f in mtd_write_strict transit.itb env_stage1.bin; do
	wget -q -O "$W/$f" "http://$PC:$HPORT/$f" || die "wget $f"
done
[ "$(sha "$W/mtd_write_strict")" = "$TOOL_SHA" ] || die "mtd_write_strict sha mismatch"
[ "$(sha "$W/transit.itb")" = "$ITB_SHA" ] || die "transit.itb sha mismatch"
[ "$(sha "$W/env_stage1.bin")" = "$ENV1_SHA" ] || die "env_stage1.bin sha mismatch"
chmod 0755 "$W/mtd_write_strict"

echo "[WRITE] transit FIT -> mtd8 (kernel2 slot) +0x0, limit 0x1000000"
"$W/mtd_write_strict" /dev/mtd8 0x0 0x1000000 "$W/transit.itb" || die "transit write failed (env untouched, stock boot unaffected)"
mtd_debug read /dev/mtd8 0 $ITB_SZ "$W/rb.itb" >/dev/null || die "readback itb"
[ "$(sha "$W/rb.itb")" = "$ITB_SHA" ] || die "transit readback sha mismatch (env untouched)"
rm -f "$W/rb.itb"
echo "ITB_VERIFY_OK"

echo "[WRITE] one-shot env -> mtd1 +0x280000"
"$W/mtd_write_strict" /dev/mtd1 0x280000 0x20000 "$W/env_stage1.bin" || die "env write failed: DO NOT REBOOT, re-run stage1.sh or restore env_stock.bin"
mtd_debug read /dev/mtd1 $ENV_OFF $ENV_LEN "$W/rb_env.bin" >/dev/null || die "readback env"
[ "$(sha "$W/rb_env.bin")" = "$ENV1_SHA" ] || die "env readback mismatch: DO NOT REBOOT"
echo "ENV_VERIFY_OK"
sync
echo "STAGE1_OK  -> run 'reboot'. Transit system comes up in ~40 s at 192.168.1.1 (SSH root, no password)."
echo "            If it does not, power-cycle: the env already self-disarmed back to stock zxboot."
EOF
	} > "$out"
	chmod 0644 "$out"
	ok "Wrote stage 1 bundle in ${STOCK_DIR}"
	cat <<EOF

Next steps:
  PC:          python3 -m http.server ${HTTP_PORT} -d "${STOCK_DIR}"
  ONU telnet:  cd /tmp && wget http://${PC_IP}:${HTTP_PORT}/stage1.sh -O stage1.sh && sh stage1.sh
  Only after it prints STAGE1_OK:  reboot
  Then:        $0 --stage2 --dir "${FW_DIR}"
EOF
}

do_stage2() {
	check_local_images

	info "Connecting to ${USER}@${HOST} (RAM transit initramfs)..."
	rc="$(ssh_run "cat /proc/device-tree/compatible 2>/dev/null | tr '\0' ' '; echo '---MTD---'; cat /proc/mtd; echo '---MOUNTS---'; cat /proc/mounts; echo '---UBI---'; ls -d /sys/class/ubi/ubi[0-9]* 2>/dev/null || true")" \
		|| die "SSH to ${USER}@${HOST} failed (wait ~40 s after stage 1 reboot)."

	echo "$rc" | grep -q "$BOARD_COMPAT" || die "Target is not ${BOARD_COMPAT}"
	echo "$rc" | grep -q '^mtd1: 00080000 00020000 "u-boot-env"' || die "u-boot-env partition not at expected geometry"
	echo "$rc" | grep -q '^mtd7: 01000000 00020000 "kernel"' || die "16 MiB mtd7 kernel not found"
	echo "$rc" | grep -q '^mtd8: 0d500000 00020000 "ubi"' || die "213 MiB mtd8 ubi not found"
	if echo "$rc" | grep -qE ' (/overlay|ubi0:rootfs) '; then
		die "Target is flash-booted, not RAM transit; use Web sysupgrade instead"
	fi
	ubi="$(printf "%s\n" "$rc" | awk '/^---UBI---$/{f=1; next} f && NF{print}')"
	[ -z "$ubi" ] || die "UBI already attached (${ubi}) in RAM transit mode; refusing"
	ok "RAM transit verified: mtd7 16 MiB kernel, mtd8 213 MiB ubi, UBI unattached."

	info "Uploading sysupgrade image..."
	scp_put "$SYSUPGRADE_PATH" /tmp/sysupgrade.bin || die "scp failed"
	[ "$(ssh_run "sha256sum /tmp/sysupgrade.bin | cut -d' ' -f1")" = "$SYSUPGRADE_SHA" ] || die "Uploaded image sha mismatch"

	ssh_run "sysupgrade -T -n /tmp/sysupgrade.bin" || die "sysupgrade -T failed; flash untouched. Env is already disarmed (bootcmd=zxboot), so a reboot returns to stock kernel1."
	ok "sysupgrade -T passed."

	confirm_action "STAGE 2 IRREVERSIBLE: ubiformat 213 MiB mtd8 (stock kernel2/framework/framework1/plugin_data), overwrite stock kernel1 head with the new kernel, and set bootcmd to boot ${FINAL_KERNEL_OFF_HEX}. The first 23 MiB (u-boot, env, calibration, usercfg) stay untouched. Returning to stock requires restoring your backup."

	ssh_run "ubiformat /dev/mtd8 -y" || die "ubiformat failed; do NOT power off"
	ok "mtd8 formatted."

	ssh_run "/usr/sbin/zwrt-env-init-cfg /tmp/fw_env.config && cat /tmp/fw_env.config && fw_setenv -c /tmp/fw_env.config -s - <<'ENVEOF'
zwrt_load_k nand read 0x88000000 ${FINAL_KERNEL_OFF_HEX} 0xf00000
zwrt_boot bootm 0x88000000#config-1
bootcmd run zwrt_load_k zwrt_boot
zwrt_disarm
zwrt_save
zwrt_perm
zwrt_arm1
zwrt_arm2
zwrt_try1
zwrt_try2
zwrt_rescue
zwrt_mig_disarm
ENVEOF
[ \"\$(fw_printenv -c /tmp/fw_env.config -n zwrt_load_k)\" = 'nand read 0x88000000 ${FINAL_KERNEL_OFF_HEX} 0xf00000' ] && \
[ \"\$(fw_printenv -c /tmp/fw_env.config -n bootcmd)\" = 'run zwrt_load_k zwrt_boot' ]" \
		|| die "Failed to set/verify final env; device still in RAM SSH, do NOT power off"
	ok "Final U-Boot env verified."

	info "Starting sysupgrade -n (device flashes and reboots)..."
	ret=0
	ssh_run "sysupgrade -n /tmp/sysupgrade.bin" || ret=$?
	case "$ret" in
		0|255|246|129|143) ;;
		*) die "sysupgrade returned ${ret} before reboot; do NOT power off, inspect via SSH" ;;
	esac

	cat <<EOF

====================================================================
STAGE 2 LAUNCHED. Wait for a new wired DHCP lease and use its gateway.
  G100P clean-install default: http://192.168.1.1/
  ssh root@192.168.1.1 and check:
    cat /proc/mtd                 -> mtd8: 0d500000 ... "ubi"
    df -h /overlay                -> ~170 MiB
    uci get system.@system[0].compat_version   -> 1.0
====================================================================
EOF
}

case "$MODE" in
	check) check_local_images ;;
	backup-script) do_backup_script ;;
	verify-backup) do_verify_backup ;;
	prepare) do_prepare ;;
	stage2) do_stage2 ;;
esac
