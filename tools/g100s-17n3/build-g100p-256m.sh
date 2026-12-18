#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Local (non-CI) build of iStoreOS for ZTE ZXEN G100P-17N3 256 MiB NAND.
# Mirrors the build part of github-workflow-build-istoreos-g100s.yml for the
# zte_g100p-17n3-256m device. Run on Ubuntu 24.04 / Debian 12 from repo root:
#
#   ./tools/g100s-17n3/build-g100p-256m.sh [--deps] [-j N]
#
#   --deps   apt-get install the OpenWrt build dependencies + Go bootstrap (sudo)
#
# Output: out-g100p-256m/ with sysupgrade.bin, transit initramfs ITB,
#         mtd_write_strict, mtd_erase_strict, migration scripts, SHA256SUMS.txt
set -euo pipefail

TOPDIR="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$TOPDIR"

JOBS="$(nproc)"
DO_DEPS=0
FEEDS_UPDATE=1
while [ $# -gt 0 ]; do
	case "$1" in
		--deps) DO_DEPS=1 ;;
		--no-feeds-update) FEEDS_UPDATE=0 ;;
		-j) shift; JOBS="$1" ;;
		*) echo "unknown arg $1" >&2; exit 2 ;;
	esac
	shift
done

DEV="zte_g100p-17n3-256m"
OUT="$TOPDIR/out-g100p-256m"
GO_BOOT="/opt/go-bootstrap"

if [ "$DO_DEPS" -eq 1 ]; then
	sudo apt-get update
	sudo apt-get install -y \
		ack antlr3 asciidoc autoconf automake autopoint binutils bison build-essential \
		bzip2 ccache clang cmake cpio curl device-tree-compiler flex gawk gettext \
		git gnutls-dev gperf haveged help2man intltool kmod libelf-dev libglib2.0-dev \
		libgmp3-dev libltdl-dev libmpc-dev libmpfr-dev libncurses-dev libpython3-dev \
		libreadline-dev libssl-dev libtool libyaml-dev libz-dev lld llvm mkisofs \
		ninja-build p7zip p7zip-full patch pkgconf python3 python3-pip python3-ply \
		python3-docutils python3-pyelftools qemu-utils re2c rsync scons squashfs-tools \
		subversion swig texinfo uglifyjs upx-ucl unzip wget xmlto xxd zlib1g-dev zstd
	if [ ! -x "$GO_BOOT/bin/go" ]; then
		GO_VER=1.24.6
		ARCH=$(dpkg --print-architecture)
		curl -fsSL "https://go.dev/dl/go${GO_VER}.linux-${ARCH}.tar.gz" -o /tmp/go.tar.gz
		sudo mkdir -p "$GO_BOOT"
		sudo tar -C "$GO_BOOT" --strip-components=1 -xzf /tmp/go.tar.gz
		rm -f /tmp/go.tar.gz
	fi
fi
[ -x "$GO_BOOT/bin/go" ] || { echo "Missing Go bootstrap at $GO_BOOT (run with --deps)" >&2; exit 1; }

# Persistent APK signing key (never commit private-key.pem)
if [ ! -f private-key.pem ]; then
	( umask 077; openssl ecparam -name prime256v1 -genkey -noout -out private-key.pem )
	openssl ec -in private-key.pem -pubout -out public-key.pem 2>/dev/null
fi
[ -f public-key.pem ] || openssl ec -in private-key.pem -pubout -out public-key.pem 2>/dev/null

[ "$FEEDS_UPDATE" -eq 1 ] && ./scripts/feeds update -a
./scripts/feeds install -a

cp configs/g100p-17n3-256m-istoreos-25.12.defconfig .config
{
	echo "CONFIG_GOLANG_EXTERNAL_BOOTSTRAP_ROOT=\"$GO_BOOT\""
	echo 'CONFIG_SIGNED_PACKAGES=y'
	echo '# CONFIG_BUILDBOT is not set'
	echo '# CONFIG_PACKAGE_kmod-tun is not set'
} >> .config
make defconfig

grep -q "^CONFIG_TARGET_zte_zx279133_DEVICE_${DEV}=y$" .config
grep -q '^CONFIG_USE_APK=y$' .config
grep -q '^CONFIG_SIGNED_PACKAGES=y$' .config
! grep -q '^CONFIG_PACKAGE_kmod-tun=[ym]$' .config
grep -q '^CONFIG_PACKAGE_kmod-npu-tun=y$' .config

make download -j"$JOBS"
make -j"$JOBS" || make -j1 V=s

BIN="$TOPDIR/bin/targets/zte/zx279133"
BUILD="istoreos-zte-zx279133-${DEV}"
ASSET="G100SP-17N3-256M"
SYSUP="$ASSET-sysupgrade.bin"
TRANSIT="$ASSET-transit.itb"
[ -f "$BIN/$BUILD-squashfs-sysupgrade.bin" ] || { echo "Missing $BUILD-squashfs-sysupgrade.bin" >&2; ls "$BIN" >&2; exit 1; }

rm -rf "$OUT"
mkdir -p "$OUT"
cp -a "$BIN/$BUILD-squashfs-sysupgrade.bin" "$OUT/$SYSUP"
cp -a "$BIN/$BUILD.manifest" "$OUT/$ASSET.manifest"
G100_VARIANT=256m ./tools/g100s-17n3/build-rescue-itb.sh "$OUT/$TRANSIT"

# DTB sanity: final DTB must carry the 256M partitions, migrate DTB must not auto-attach UBI
KDIR="$TOPDIR/build_dir/target-aarch64_cortex-a53_musl/linux-zte_zx279133"
LDIR="$(ls -d "$KDIR"/linux-* | head -n 1)"
DTC="$LDIR/scripts/dtc/dtc"
"$DTC" -I dtb -O dts "$LDIR/arch/arm64/boot/dts/zte/zx279133-zte-g100p-17n3-256m.dtb" 2>/dev/null > "$OUT/.final.dts"
grep -q 'compatible = "zte,g100p-17n3-256m", "zte,zx279133";' "$OUT/.final.dts"
grep -q 'reg = <0x1700000 0x1000000>;' "$OUT/.final.dts"
grep -q 'reg = <0x2700000 0xd500000>;' "$OUT/.final.dts"
grep -q 'reg = <0x280000 0x80000>;' "$OUT/.final.dts"
# MTD numbering follows DT child order: enforce mtd0..mtd8 in offset order
ORDER="$(sed -n '/partitions {/,/^\t\t\t};/p' "$OUT/.final.dts" | sed -n 's/.*label = "\(.*\)";/\1/p' | tr '\n' ',')"
[ "$ORDER" = "u-boot,u-boot-env,others,parameter tags,wlan,usercfg,dbus,kernel,ubi," ] || {
	echo "[ERROR] unexpected partition order: $ORDER" >&2
	exit 1
}
rm -f "$OUT/.final.dts"

# Static aarch64 stock-side helpers
CC_BIN="$(ls "$TOPDIR"/staging_dir/toolchain-aarch64_*/bin/aarch64-openwrt-linux-musl-gcc | head -n 1)"
for t in mtd_write_strict mtd_erase_strict; do
	STAGING_DIR="$TOPDIR/staging_dir" "$CC_BIN" -O2 -static -s "tools/g100s-17n3/$t.c" -o "$OUT/$t"
done

cp -a tools/g100s-17n3/g100p-migrate-256m.sh tools/g100s-17n3/g100s_mk_env.py tools/g100s-17n3/tftp_recv.py "$OUT/"
chmod +x "$OUT/g100p-migrate-256m.sh" "$OUT/g100s_mk_env.py" "$OUT/tftp_recv.py"

TRANSIT_SZ=$(stat -c%s "$OUT/$TRANSIT")
test "$TRANSIT_SZ" -le 15728640
./staging_dir/host/bin/fwtool -i /tmp/g100p-fw.meta "$OUT/$SYSUP"
python3 -c 'import json,sys; m=json.load(open("/tmp/g100p-fw.meta")); assert m.get("compat_version")=="1.0", m; print("fwtool compat_version", m["compat_version"], "supported", m.get("supported_devices"))'
rm -f /tmp/g100p-fw.meta

if grep -rqa "PRIVATE KEY" "$OUT"; then
	echo "Private key material in $OUT!" >&2
	exit 1
fi

(cd "$OUT" && find . -maxdepth 1 -type f ! -name SHA256SUMS.txt -printf '%P\n' | LC_ALL=C sort | xargs sha256sum > SHA256SUMS.txt)
"$OUT/g100p-migrate-256m.sh" --check --dir "$OUT"
echo
echo "Build OK -> $OUT"
ls -l "$OUT"
