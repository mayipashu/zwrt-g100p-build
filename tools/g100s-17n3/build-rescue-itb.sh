#!/usr/bin/env bash
# Build a <= 15 MiB RAM transit & recovery FIT from the shared kernel,
# existing APKs and the board-specific no-auto-UBI DTB.
set -euo pipefail

TOPDIR="$(cd "$(dirname "$0")/../.." && pwd)"

# G100_VARIANT selects a board, not just its flash size:
#   464m (default): G100S-17N3 512 MiB NAND, ubi @ 0x2c00000 size 0x1d000000
#   256m          : G100P-17N3 256 MiB NAND, ubi @ 0x2700000 size 0xd500000
#   17n6          : G100P-17N6 512 MiB NAND, no G100S TCF pool
G100_VARIANT="${G100_VARIANT:-464m}"
case "$G100_VARIANT" in
	464m)
		MIG_DEVICE="zte_g100s-17n3-migrate"
		MIG_DTB_NAME="zx279133-zte-g100s-17n3-migrate.dtb"
		DEF_OUT_NAME="istoreos-zte-zx279133-zte_g100s-17n3-transit-464m-initramfs.itb"
		;;
	256m)
		MIG_DEVICE="zte_g100p-17n3-256m-migrate"
		MIG_DTB_NAME="zx279133-zte-g100p-17n3-256m-migrate.dtb"
		DEF_OUT_NAME="istoreos-zte-zx279133-zte_g100p-17n3-256m-transit-initramfs.itb"
		;;
	17n6)
		MIG_DEVICE="zte_g100p-17n6-migrate"
		MIG_DTB_NAME="zx279133-zte-g100p-17n6-migrate.dtb"
		DEF_OUT_NAME="istoreos-zte-zx279133-zte_g100p-17n6-transit-initramfs.itb"
		;;
	*)
		echo "Unknown G100_VARIANT=$G100_VARIANT (expected 464m, 256m or 17n6)" >&2
		exit 1
		;;
esac
OUT="${1:-${TOPDIR}/bin/targets/zte/zx279133/${DEF_OUT_NAME}}"
KDIR="${TOPDIR}/build_dir/target-aarch64_cortex-a53_musl/linux-zte_zx279133"
HOST_BIN="${TOPDIR}/staging_dir/host/bin"
PKG_DIR="${TOPDIR}/staging_dir/packages/zte"
STAGING_TARGET="${TOPDIR}/staging_dir/target-aarch64_cortex-a53_musl"

KERNEL_IMG="${KDIR}/Image"
dtbs=("${KDIR}"/linux-*/arch/arm64/boot/dts/zte/"$MIG_DTB_NAME")
(( ${#dtbs[@]} == 1 )) || { echo "Ambiguous migrate DTB: $MIG_DTB_NAME" >&2; exit 1; }
DTB_MIGRATE=${dtbs[0]}
LINUX_VER=${DTB_MIGRATE#"$KDIR"/linux-}
LINUX_VER=${LINUX_VER%%/*}

[ -f "$KERNEL_IMG" ] || { echo "Missing kernel Image: $KERNEL_IMG" >&2; exit 1; }
[ -f "$DTB_MIGRATE" ] || { echo "Missing migrate DTB: $DTB_MIGRATE" >&2; exit 1; }
[ -f "${PKG_DIR}/packages.adb" ] || { echo "Missing merged packages.adb: ${PKG_DIR}/packages.adb" >&2; exit 1; }

# An N3 DTB can have exactly the N6 partition offsets. Validate identity and
# hardware gates against the same binary DTB reader as the final FIT verifier.
python3 -B - "$TOPDIR/tools/g100s-17n3/verify-dual-images.py" "$DTB_MIGRATE" "${MIG_DEVICE%-migrate}" <<'PY'
from pathlib import Path
import runpy
import sys

verify = runpy.run_path(sys.argv[1])
nodes = verify["tree"](Path(sys.argv[2]).read_bytes())
verify["check_dtb"](nodes, sys.argv[3], True)
PY

WORK="$(mktemp -d)"
trap "rm -rf \"$WORK\"" EXIT

ROOT="$WORK/rootfs"
mkdir -p "$ROOT/tmp"

BASE_VER="$(cat "${STAGING_TARGET}/base-files.version")"
LIBC_VER="$(cat "${STAGING_TARGET}/libc.version")"
KERN_VER="$(cat "${STAGING_TARGET}/kernel.version")"

RESCUE_PKGS=(
	"base-files=${BASE_VER}"
	"libc=${LIBC_VER}"
	"kernel=${KERN_VER}"
	busybox
	libgcc
	netifd
	procd
	procd-seccomp
	procd-ujail
	ubus
	ubusd
	uci
	ubox
	logd
	fstools
	fwtool
	jshn
	jsonfilter
	getrandom
	urandom-seed
	urngd
	dropbear
	openssh-sftp-server
	dnsmasq
	mtd
	ubi-utils
	nand-utils
	uboot-envtools
	kmod-zte-npu
	kmod-zte-direct-ge
	kmod-zte-zx279201
)
if [[ $G100_VARIANT == 17n6 ]]; then
	RESCUE_PKGS+=(usign)
fi

echo "[INFO] Installing ${#RESCUE_PKGS[@]} minimal rescue packages into $ROOT..."
IPKG_INSTROOT="$ROOT" "${HOST_BIN}/fakeroot" "${HOST_BIN}/apk" \
	--root "$ROOT" \
	--keys-dir "$TOPDIR" \
	--no-logfile \
	--preserve-env \
	add --no-cache --initdb --no-scripts --arch aarch64_cortex-a53 \
	--repositories-file /dev/null \
	--repository "file://${PKG_DIR}/packages.adb" \
	--allow-untrusted \
	"${RESCUE_PKGS[@]}"

rm -rf "$ROOT/run"
mkdir -p "$ROOT/etc/rc.d" "$ROOT/var/lock"

echo "[INFO] Running OpenWrt prepare_rootfs post-install & rc.d enable..."
(
	cd "$ROOT"
	if [ -f ./lib/apk/db/scripts.tar.gz ]; then
		"${HOST_BIN}/gzip" -d ./lib/apk/db/scripts.tar.gz
		"${HOST_BIN}/tar" -C ./lib/apk/db/ -xf ./lib/apk/db/scripts.tar --wildcards "*.post-install" 2>/dev/null || true
		for script in ./lib/apk/db/*.post-install; do
			[ -e "$script" ] || continue
			IPKG_INSTROOT="$ROOT" bash "$script"
			"${HOST_BIN}/tar" --delete -f ./lib/apk/db/scripts.tar "$(basename "$script")" || true
		done
		"${HOST_BIN}/gzip" -f -9n -S ".gz" ./lib/apk/db/scripts.tar
	fi
	for script in ./etc/init.d/*; do
		[ -f "$script" ] || continue
		grep -q "#!/bin/sh /etc/rc.common" "$script" || continue
		IPKG_INSTROOT="$ROOT" bash ./etc/rc.common "$script" enable
	done
)

# Install /init for initramfs switch_root (exact OpenWrt target/linux/generic/other-files/init)
cp -a "${TOPDIR}/target/linux/generic/other-files/init" "$ROOT/init"
chmod 0755 "$ROOT/init"

# RAM transit has no squashfs mount. Pin the same public key at the path
# consumed by g100_verify_signature; never take a key from the upgrade tar.
if [[ $G100_VARIANT == 17n6 ]]; then
	key=usr/share/zte-ota/keys/release-current.pub
	install -Dm0644 "$TOPDIR/package/zte/zte-core/files/$key" "$ROOT/rom/$key"
	test -x "$ROOT/usr/bin/usign"
fi

# Clean transient build artifacts from rootfs
rm -rf "$ROOT/boot" "$ROOT/tmp"/* "$ROOT/lib/apk/db"/*.post-install* "$ROOT/var/lock"/*.lock

# Verify critical rescue tools, drivers, and rc.d services exist
for req in \
	init sbin/init bin/sh \
	usr/sbin/dropbear usr/lib/sftp-server usr/sbin/dnsmasq \
	sbin/sysupgrade sbin/mtd usr/sbin/flash_erase usr/sbin/nandwrite usr/sbin/nanddump \
	usr/sbin/ubiformat usr/sbin/fw_setenv usr/sbin/fw_printenv \
	usr/sbin/zwrt-env-init-cfg usr/sbin/zwrt-boot-main usr/sbin/zwrt-boot-rescue \
	etc/board.d/02_network \
	etc/modules.d/29-zte-zx279201 etc/modules-boot.d/29-zte-zx279201 \
	"lib/modules/${LINUX_VER}/spi-zx279133-ssp.ko" \
	"lib/modules/${LINUX_VER}/zx279201.ko" \
	"lib/modules/${LINUX_VER}/npu.ko"; do
	[ -e "$ROOT/$req" ] || { echo "[ERROR] Missing required rescue file: /$req" >&2; exit 1; }
done
ls "$ROOT/etc/rc.d"/S*dropbear* "$ROOT/etc/rc.d"/S*network* "$ROOT/etc/rc.d"/S*dnsmasq* >/dev/null

echo "[INFO] Rescue rootfs uncompressed size: $(du -sh "$ROOT" | awk "{print \$1}")"

# Pack reproducible cpio + xz initrd for the ZX279133 kernel.
(cd "$ROOT" && find . | LC_ALL=C sort | "${HOST_BIN}/cpio" --reproducible -o -H newc -R 0:0 > "$WORK/initrd.cpio")
"${HOST_BIN}/xz" --check=crc32 --lzma2=dict=1MiB -T0 -f -c "$WORK/initrd.cpio" > "$WORK/initrd.cpio.xz"

# Compress kernel Image with gzip -12 (libdeflate)
"${HOST_BIN}/libdeflate-gzip" -12 -c "$KERNEL_IMG" > "$WORK/kernel.gz"

# Generate FIT .its and build final .itb with OpenWrt mkits.sh + mkimage
"${TOPDIR}/scripts/mkits.sh" \
	-D "$MIG_DEVICE" \
	-o "$WORK/rescue.its" \
	-k "$WORK/kernel.gz" \
	-C gzip \
	-d "$DTB_MIGRATE" \
	-i "$WORK/initrd.cpio.xz" \
	-a 0x80200000 -e 0x80200000 \
	-c config-1 \
	-A arm64 -v "$LINUX_VER"

PATH="${KDIR}/linux-${LINUX_VER}/scripts/dtc:${HOST_BIN}:${PATH}" \
	"${HOST_BIN}/mkimage" -f "$WORK/rescue.its" "$WORK/rescue.itb" >/dev/null

RESCUE_SZ=$(stat -c%s "$WORK/rescue.itb")
echo "[INFO] Built $OUT: ${RESCUE_SZ} bytes (limit 15728640)"
if [ "$RESCUE_SZ" -gt 15728640 ]; then
	echo "[ERROR] Rescue FIT exceeds 15 MiB ceiling!" >&2
	exit 1
fi

mkdir -p "$(dirname "$OUT")"
cp -f "$WORK/rescue.itb" "$OUT"
"${HOST_BIN}/mkimage" -l "$OUT"
