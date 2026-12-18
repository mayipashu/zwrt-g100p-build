#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# ZWRT-OS 2.0 Standalone Pure-Rust RootFS Assembler (< 16 MiB SquashFS)
# Runs inside Lima VM `zwrt-build` against compiled OpenWrt/Linux 7.3.8 artifacts.
set -euo pipefail
umask 022
export LC_ALL=C

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE_TOOLS="${SCRIPT_DIR}/image_tools.py"

BUILD_ROOT="${BUILD_ROOT:-/home/heroicus.guest/build/iStoreOS-G100S-17N3}"
ZWRT_CORE_BIN="${ZWRT_CORE_BIN:-}"
OUTPUT_SQFS=""
STAGING_DIR=""
MANIFEST_OUT=""
KERNEL_RELEASE=""
MAX_SIZE_MIB=16
DO_STRIP=1
KSMBD_BIN=""
ALLOW_LEGACY_CORE=0

die() { echo "ERROR: $*" >&2; exit 1; }
log() { echo "[build-rootfs] $*"; }

usage() {
    cat <<EOF
Usage: $0 [options]

Options:
  --build-root <dir>       OpenWrt/iStoreOS build root (default: ${BUILD_ROOT})
  --zwrt-core <path>       Path to compiled aarch64-unknown-linux-musl zwrt-core ELF
  --output <path>          Output SquashFS path (default: /tmp/zwrt-os-2.0-root.squashfs)
  --staging-dir <dir>      Keep assembled rootfs tree at <dir> instead of deleting temp dir
  --manifest <path>        Write component/size manifest to <path>
  --kernel-release <ver>   Kernel release under /lib/modules (default: auto-detect, e.g. 7.3.8)
  --max-size-mib <n>       Maximum allowed SquashFS size in MiB (default: ${MAX_SIZE_MIB})
  --ksmbd-bin <path>       Optional explicit path to ksmbd.mountd
  --no-strip               Do not run sstrip on the staged copy of zwrt-core
  --allow-legacy-core      Allow smoke-testing with legacy v1.5.0 zte-core binary
  -h, --help               Show this help
EOF
}

while (( $# > 0 )); do
    case "$1" in
        --build-root) BUILD_ROOT="$2"; shift 2 ;;
        --zwrt-core) ZWRT_CORE_BIN="$2"; shift 2 ;;
        --output) OUTPUT_SQFS="$2"; shift 2 ;;
        --staging-dir) STAGING_DIR="$2"; shift 2 ;;
        --manifest) MANIFEST_OUT="$2"; shift 2 ;;
        --kernel-release) KERNEL_RELEASE="$2"; shift 2 ;;
        --max-size-mib) MAX_SIZE_MIB="$2"; shift 2 ;;
        --ksmbd-bin) KSMBD_BIN="$2"; shift 2 ;;
        --no-strip) DO_STRIP=0; shift ;;
        --allow-legacy-core) ALLOW_LEGACY_CORE=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "Unknown option: $1" ;;
    esac
done

[[ -n "$OUTPUT_SQFS" ]] || OUTPUT_SQFS="/tmp/zwrt-os-2.0-root.squashfs"
[[ -f "$IMAGE_TOOLS" ]] || die "Missing helper: $IMAGE_TOOLS"

TARGET_ARCH="target-aarch64_cortex-a53_musl"
ROOT_SRC="${BUILD_ROOT}/build_dir/${TARGET_ARCH}/root-zte"
STAGING_TARGET="${BUILD_ROOT}/staging_dir/${TARGET_ARCH}"
HOST_BIN="${BUILD_ROOT}/staging_dir/host/bin"

[[ -d "$ROOT_SRC" ]] || die "Compiled target rootfs not found: $ROOT_SRC"

# Locate host tools
MKSQUASHFS=""
for cand in "${HOST_BIN}/mksquashfs4" "$(command -v mksquashfs4 2>/dev/null || true)" "$(command -v mksquashfs 2>/dev/null || true)"; do
    if [[ -n "$cand" && -x "$cand" ]]; then
        MKSQUASHFS="$cand"
        break
    fi
done
[[ -n "$MKSQUASHFS" ]] || die "mksquashfs4 / mksquashfs not found"

READELF="$(command -v readelf 2>/dev/null || command -v aarch64-linux-gnu-readelf 2>/dev/null || echo readelf)"
MODINFO="$(command -v modinfo 2>/dev/null || echo /sbin/modinfo)"
SSTRIP="${HOST_BIN}/sstrip"

# Auto-detect kernel release (ignore non-kernel directories such as '!ventoy')
if [[ -z "$KERNEL_RELEASE" ]]; then
    mapfile -t kdirs < <(find "${ROOT_SRC}/lib/modules" -mindepth 1 -maxdepth 1 -type d -name '[0-9]*.[0-9]*' | sort)
    if (( ${#kdirs[@]} == 1 )); then
        KERNEL_RELEASE="$(basename "${kdirs[0]}")"
    elif [[ -d "${ROOT_SRC}/lib/modules/7.3.8" ]]; then
        KERNEL_RELEASE="7.3.8"
    else
        die "Cannot auto-detect unique kernel release under ${ROOT_SRC}/lib/modules (pass --kernel-release)"
    fi
fi
KMOD_SRC="${ROOT_SRC}/lib/modules/${KERNEL_RELEASE}"
[[ -d "$KMOD_SRC" ]] || die "Kernel module directory not found: $KMOD_SRC"

# Auto-discover zwrt-core binary if not passed explicitly
if [[ -z "$ZWRT_CORE_BIN" ]]; then
    for cand in \
        "${BUILD_ROOT}/package/zte/zte-rs/target/aarch64-unknown-linux-musl/release/zwrt-core" \
        "${BUILD_ROOT}/package/zte/zte-rs/target/aarch64-unknown-linux-musl/release/zte-core" \
        "${ROOT_SRC}/sbin/zwrt-core" \
        "${ROOT_SRC}/usr/sbin/zte-core"; do
        if [[ -f "$cand" && ! -L "$cand" ]]; then
            ZWRT_CORE_BIN="$cand"
            break
        fi
    done
fi
[[ -n "$ZWRT_CORE_BIN" && -f "$ZWRT_CORE_BIN" ]] || die "zwrt-core binary not found (pass --zwrt-core <path>)"

# Validate zwrt-core is an AArch64 ELF64 binary
python3 -B - "$ZWRT_CORE_BIN" "$ALLOW_LEGACY_CORE" <<'PY'
import struct, sys
from pathlib import Path
p = Path(sys.argv[1])
allow_legacy = sys.argv[2] == "1"
data = p.read_bytes()
if len(data) < 64 or data[:6] != b"\x7fELF\x02\x01":
    sys.exit(f"Not an ELF64 LSB binary: {p}")
e_machine = struct.unpack_from("<H", data, 18)[0]
if e_machine != 183:
    sys.exit(f"Not an AArch64 ELF binary (e_machine={e_machine}): {p}")
if not allow_legacy and b"zwrt-init" not in data:
    print(f"WARNING: {p} does not contain 'zwrt-init' marker (pass --allow-legacy-core to suppress)", file=sys.stderr)
PY

# Prepare staging workspace
CLEANUP_STAGE=0
if [[ -n "$STAGING_DIR" ]]; then
    rm -rf -- "$STAGING_DIR"
    mkdir -p -- "$STAGING_DIR"
    STAGE="$(realpath "$STAGING_DIR")"
else
    STAGE="$(mktemp -d -t zwrt2-rootfs.XXXXXX)"
    CLEANUP_STAGE=1
fi
cleanup() {
    if (( CLEANUP_STAGE == 1 )); then
        rm -rf -- "$STAGE"
    fi
}
trap cleanup EXIT

log "Assembling ZWRT-OS 2.0 pure-Rust rootfs (kernel ${KERNEL_RELEASE})"
log "  zwrt-core : ${ZWRT_CORE_BIN} ($(stat -c%s "$ZWRT_CORE_BIN" 2>/dev/null || stat -f%z "$ZWRT_CORE_BIN") B)"
log "  source    : ${ROOT_SRC}"

# 1. Create clean FHS directory layout (0755 root:root)
# Note: /dev and /dev/console are injected via mksquashfs4 -p pseudo-files (no root needed)
for d in \
    bin sbin usr usr/bin usr/sbin usr/lib usr/libexec usr/share usr/share/sqm-npu \
    lib "lib/modules/${KERNEL_RELEASE}" lib/firmware lib/firmware/mediatek \
    etc etc/zwrt etc/dropbear etc/ppp etc/board.d etc/modules.d etc/modules-boot.d \
    proc sys run tmp overlay rom mnt root var; do
    mkdir -p -m 0755 "${STAGE}/${d}"
done
chmod 0700 "${STAGE}/root" "${STAGE}/etc/dropbear"
chmod 1777 "${STAGE}/tmp"

ln -sfn lib "${STAGE}/lib64"
ln -sfn /run "${STAGE}/var/run"
ln -sfn /run/lock "${STAGE}/var/lock"
ln -sfn /tmp "${STAGE}/var/tmp"
ln -sfn /tmp "${STAGE}/var/log"

# 2. Install /sbin/zwrt-core + /sbin/init + /usr/sbin/zte-core + ALL 2.0 & legacy symlinks
install -m 0755 "$ZWRT_CORE_BIN" "${STAGE}/sbin/zwrt-core"
if (( DO_STRIP == 1 )) && [[ -x "$SSTRIP" ]]; then
    "$SSTRIP" "${STAGE}/sbin/zwrt-core" 2>/dev/null || true
    chmod 0755 "${STAGE}/sbin/zwrt-core"
fi

ln -sfn zwrt-core "${STAGE}/sbin/init"
ln -sfn /sbin/zwrt-core "${STAGE}/usr/sbin/zte-core"

# ZWRT-OS 2.0 multi-call applets
ZWRT_20_APPLETS=(
    zwrt-init
    zte-agentd
    zwrt-netd
    zwrt-dnsdhcp
    zwrt-fw
    zwrt-wifid
    zte-mesh
    zte-miniolt
    zte-mcp
    zwrt-cfg
    zwrt-flight
    zwrt-sandbox
    zwrt-sysupgrade
    zwrt-hal
    zwrt-cockpit
)
for app in "${ZWRT_20_APPLETS[@]}"; do
    ln -sfn zwrt-core "${STAGE}/sbin/${app}"
done

# Convenience /sbin/sysupgrade wrapper preserving argv[0]=zwrt-sysupgrade
cat > "${STAGE}/sbin/sysupgrade" <<'SH'
#!/bin/sh
exec /sbin/zwrt-sysupgrade "$@"
SH
chmod 0755 "${STAGE}/sbin/sysupgrade"

# Legacy v1.5.0 symlinks (zero broken scripts/tools during transition)
LEGACY_USR_SBIN=(
    npu-qos
    client-limits
    cpupin
    sqm-npu-ctl
    sqm-npu-autorate
    zte-pon-calibrate
    zte-pond
    zte-ponctl
    zte-pon-mgr
    zte-npu-status
    zte-mru
    zte-wifi7
    zte-fwslot
    zte-wlan-caldata
    zte-iptv-omcproxy
    zte-iptv-msd
    zte-iptv-ctl
    zte-pon-omci
    zte-sqm-ctl
    omcproxy
    msd
)
for leg in "${LEGACY_USR_SBIN[@]}"; do
    ln -sfn zte-core "${STAGE}/usr/sbin/${leg}"
done

for leg in zte-pondctl pondctl zx-sec-ctl; do
    ln -sfn ../sbin/zte-core "${STAGE}/usr/bin/${leg}"
done
ln -sfn ../sbin/zte-core "${STAGE}/usr/libexec/zx279133-wan-ports"

# 3. Install ONLY the minimal native binaries kept by architecture
install_from_root() {
    local rel="$1"
    local req="${2:-1}"
    local src="${ROOT_SRC}/${rel}"
    if [[ ! -f "$src" ]]; then
        if (( req == 1 )); then
            die "Required native binary missing in ${ROOT_SRC}: /${rel}"
        fi
        return 0
    fi
    mkdir -p -m 0755 "$(dirname "${STAGE}/${rel}")"
    install -m 0755 "$src" "${STAGE}/${rel}"
}

# 5 Core Native Binaries: wpad (hostapd), dropbear, nft, pppd, iw
install_from_root "usr/sbin/wpad" 1
ln -sfn wpad "${STAGE}/usr/sbin/hostapd"
ln -sfn wpad "${STAGE}/usr/sbin/wpa_supplicant"

install_from_root "usr/sbin/dropbear" 1
ln -sfn ../sbin/dropbear "${STAGE}/usr/bin/dropbearkey"
ln -sfn ../sbin/dropbear "${STAGE}/usr/bin/dbclient"
ln -sfn ../sbin/dropbear "${STAGE}/usr/bin/ssh"
ln -sfn ../sbin/dropbear "${STAGE}/usr/bin/scp"

install_from_root "usr/sbin/nft" 1
install_from_root "usr/sbin/pppd" 1
install_from_root "usr/sbin/iw" 1

# PPPoE plugin (.so) for pppd
if [[ -d "${ROOT_SRC}/usr/lib/pppd" ]]; then
    while IFS= read -r -d '' plugin; do
        rel="${plugin#"${ROOT_SRC}/"}"
        mkdir -p -m 0755 "$(dirname "${STAGE}/${rel}")"
        install -m 0755 "$plugin" "${STAGE}/${rel}"
    done < <(find "${ROOT_SRC}/usr/lib/pppd" -type f -name 'pppoe.so' -print0)
fi

# MTD / UBI / NAND flash & U-Boot env tools for brick-proof sysupgrade
install_from_root "sbin/mtd" 1
install_from_root "usr/sbin/ubiupdatevol" 1
for ubin in ubimkvol ubirmvol ubiattach ubidetach ubiformat ubiblock flash_erase nandwrite nanddump fw_printenv; do
    install_from_root "usr/sbin/${ubin}" 0
done
if [[ -f "${STAGE}/usr/sbin/fw_printenv" ]]; then
    ln -sfn fw_printenv "${STAGE}/usr/sbin/fw_setenv"
fi
for boothelper in zwrt-boot-main zwrt-boot-rescue zwrt-boot-stock zwrt-env-init-cfg; do
    if [[ -f "${ROOT_SRC}/usr/sbin/${boothelper}" ]]; then
        install -m 0755 "${ROOT_SRC}/usr/sbin/${boothelper}" "${STAGE}/usr/sbin/${boothelper}"
    fi
done

# Minimal busybox rescue shell
install_from_root "bin/busybox" 1
BUSYBOX_BIN_APPLETS=(
    sh ash ls cat ps free mount umount dmesg top tar gzip gunzip zcat
    cp mv rm mkdir rmdir ln chmod chown dd df du echo env find grep
    head hexdump id kill killall mktemp mknod netstat passwd pidof
    ping ping6 pwd readlink sed sha256sum sleep sort sync tail tee
    touch tr true false uname uptime vi wc which xargs awk cut
    basename dirname date
)
for a in "${BUSYBOX_BIN_APPLETS[@]}"; do
    ln -sfn busybox "${STAGE}/bin/${a}"
done
for a in '[' 'test'; do
    ln -sfn ../../bin/busybox "${STAGE}/usr/bin/${a}"
done
for a in ip reboot poweroff halt sysctl ifconfig route swapon swapoff mkswap pivot_root switch_root; do
    ln -sfn ../bin/busybox "${STAGE}/sbin/${a}"
done

# Optional ksmbd userspace (zero RAM when idle; launched on USB hotplug by zwrt-sandbox)
if [[ -n "$KSMBD_BIN" && -f "$KSMBD_BIN" ]]; then
    install -m 0755 "$KSMBD_BIN" "${STAGE}/usr/sbin/ksmbd.mountd"
    log "  ksmbd     : installed from ${KSMBD_BIN}"
else
    for kb in ksmbd.mountd ksmbd.control ksmbd.adduser ksmbd.addshare; do
        for cand in "${ROOT_SRC}/usr/sbin/${kb}" "${STAGING_TARGET}/root-zte/usr/sbin/${kb}"; do
            if [[ -f "$cand" ]]; then
                install -m 0755 "$cand" "${STAGE}/usr/sbin/${kb}"
                log "  ksmbd     : installed /usr/sbin/${kb}"
                break
            fi
        done
    done
fi

# Tiny hardware helper assets (ZOAF v2 DB + ZX279201 mini-OLT shim)
if [[ -f "${ROOT_SRC}/usr/share/sqm-npu/oaf.db" ]]; then
    install -m 0644 "${ROOT_SRC}/usr/share/sqm-npu/oaf.db" "${STAGE}/usr/share/sqm-npu/oaf.db"
fi
if [[ -f "${ROOT_SRC}/usr/libexec/zte-miniolt/lib/libctsgw.so" ]]; then
    mkdir -p -m 0755 "${STAGE}/usr/libexec/zte-miniolt/lib"
    install -m 0755 "${ROOT_SRC}/usr/libexec/zte-miniolt/lib/libctsgw.so" "${STAGE}/usr/libexec/zte-miniolt/lib/libctsgw.so"
fi

# 4. Dynamic DT_NEEDED musl shared library closure (ZERO missing .so files!)
SEARCH_DIRS="${ROOT_SRC}/lib:${ROOT_SRC}/usr/lib:${STAGING_TARGET}/root-zte/lib:${STAGING_TARGET}/root-zte/usr/lib:${STAGING_TARGET}/usr/lib"
for tc_lib in "${BUILD_ROOT}"/staging_dir/toolchain-aarch64_*/lib; do
    [[ -d "$tc_lib" ]] && SEARCH_DIRS="${SEARCH_DIRS}:${tc_lib}"
done

python3 -B "$IMAGE_TOOLS" resolve-libs "$STAGE" "$SEARCH_DIRS" --readelf "$READELF"

# 5. Required kernel modules (transitive modinfo closure; excludes NAS/iptables bloat)
# Mandatory list matches zwrt-init PHASE1_EARLY_MODULES + PHASE2_MODULES + zwrt-sandbox ksmbd
MANDATORY_KMODS="zsmalloc,lz4_compress,lz4_decompress,lz4,zram,tcp_bbr,npu,npu-pon,fnoffload,zx279133-ge,spi-zx279133-ssp,zx279201,mt7996e,mt76,mt76-connac-lib,mac80211,cfg80211,compat,nf_defrag_ipv4,nf_defrag_ipv6,nf_reject_ipv4,nf_reject_ipv6,nf_log_syslog,nf_tables,nf_conntrack,nf_conntrack_netlink,nf_nat,nf_flow_table,nf_flow_table_inet,nft_flow_offload,nft_ct,nft_nat,nft_masq,nft_redir,nft_chain_nat,nft_reject,nft_reject_ipv4,nft_reject_ipv6,nft_reject_inet,nft_fib,nft_fib_ipv4,nft_fib_ipv6,nft_fib_inet,nft_limit,nft_log,tun,crc-ccitt,slhc,ppp_generic,pppox,pppoe,ksmbd"
OPTIONAL_KMODS="gpio-button-hotplug,mdio-netlink,wireguard,ppp_async,nft_hash,nft_quota,nft_numgen,nft_socket,nft_tproxy,nft_xfrm,nf_tproxy_ipv4,nf_tproxy_ipv6,nf_socket_ipv4,nf_socket_ipv6,nf_conncount,esp4,esp4_offload,esp6,esp6_offload,ah4,ah6,xfrm_user,xfrm_interface,xfrm_algo,xfrm4_tunnel,xfrm6_tunnel,af_key,af_alg,algif_aead,algif_hash,algif_skcipher,algif_rng,authenc,authencesn,cbc,cmac,echainiv,hmac,seqiv,crypto_user,sit,ipip,gre,ip_gre,ip6_gre,ip6_tunnel,tunnel4,tunnel6,vxlan,inet_diag,tcp_diag,udp_diag,raw_diag,uas,exfat,fat,vfat,nls_utf8,nls_cp437,nls_iso8859-1,nls_ucs2_utils,smb_compress"
EXCLUDED_KMODS="btrfs,cifs,cifs_md4,ntfs3,md-mod,raid0,raid1,raid10,raid6_pq,xor,dm-crypt,dm-log,dm-mirror,dm-region-hash,netfs,fuse,tpm,trusted,encrypted-keys,ip_tables,ipt_ECN,ipt_REJECT,iptable_filter,iptable_mangle,x_tables,nft_compat,ip_set,ip_set_bitmap_ip,ip_set_bitmap_ipmac,ip_set_bitmap_port,ip_set_hash_ip,ip_set_hash_ipmac,ip_set_hash_ipmark,ip_set_hash_ipport,ip_set_hash_ipportip,ip_set_hash_ipportnet,ip_set_hash_mac,ip_set_hash_net,ip_set_hash_netiface,ip_set_hash_netnet,ip_set_hash_netport,ip_set_hash_netportnet,ip_set_list_set,xt_CLASSIFY,xt_CT,xt_DSCP,xt_HL,xt_LOG,xt_TCPMSS,xt_comment,xt_connbytes,xt_connlimit,xt_connmark,xt_conntrack,xt_dscp,xt_ecn,xt_helper,xt_hl,xt_length,xt_limit,xt_mac,xt_mark,xt_multiport,xt_recent,xt_set,xt_state,xt_statistic,xt_tcpmss,xt_tcpudp,xt_time,ums-alauda,ums-cypress,ums-datafab,ums-freecom,ums-isd200,ums-jumpshot,ums-karma,ums-sddr09,ums-sddr55,ums-usbat"

python3 -B "$IMAGE_TOOLS" resolve-kmods \
    "$KMOD_SRC" \
    "${STAGE}/lib/modules/${KERNEL_RELEASE}" \
    --mandatory "$MANDATORY_KMODS" \
    --optional "$OPTIONAL_KMODS" \
    --exclude "$EXCLUDED_KMODS" \
    --kver "$KERNEL_RELEASE" \
    --modinfo "$MODINFO"

# Module boot parameters (exact WOE & ZX279201 companion order)
cat > "${STAGE}/etc/modules.d/mt7996e" <<'EOF'
mt7996e zte_woe_en=1 zte_mld5_direct=1 zte_mld5_all=1 zte_mld5_mlo=1 zte_mld2=1
EOF
cat > "${STAGE}/etc/modules.d/29-zte-zx279201" <<'EOF'
spi-zx279133-ssp
zx279201
EOF
ln -sfn ../modules.d/29-zte-zx279201 "${STAGE}/etc/modules-boot.d/29-zte-zx279201"
chmod 0644 "${STAGE}/etc/modules.d/mt7996e" "${STAGE}/etc/modules.d/29-zte-zx279201"

# 6. MT7990/MT7993 Wi-Fi firmware + regulatory DB
[[ -d "${ROOT_SRC}/lib/firmware/mediatek" ]] || die "Missing MT7990/MT7993 firmware under ${ROOT_SRC}/lib/firmware/mediatek"
cp -a "${ROOT_SRC}/lib/firmware/mediatek/." "${STAGE}/lib/firmware/mediatek/"
if [[ -f "${ROOT_SRC}/lib/firmware/regulatory.db" ]]; then
    install -m 0644 "${ROOT_SRC}/lib/firmware/regulatory.db" "${STAGE}/lib/firmware/regulatory.db"
fi
find "${STAGE}/lib/firmware" -type d -exec chmod 0755 {} +
find "${STAGE}/lib/firmware" -type f -exec chmod 0644 {} +

# 7. Default ZWRT-OS 2.0 system configuration & metadata
cat > "${STAGE}/etc/os-release" <<'EOF'
NAME="ZWRT-OS"
VERSION="2.0.0"
ID="zwrt-os"
ID_LIKE="linux"
VERSION_ID="2.0.0"
PRETTY_NAME="ZWRT-OS 2.0.0 (Pure-Rust ZX279133)"
HOME_URL="https://github.com/heroicus/ZWRT-G100S-17N3"
ANSI_COLOR="1;36"
EOF

cat > "${STAGE}/etc/passwd" <<'EOF'
root:x:0:0:root:/root:/bin/sh
daemon:*:1:1:daemon:/var:/bin/false
network:*:101:101:network:/var:/bin/false
nobody:*:65534:65534:nobody:/var:/bin/false
EOF

cat > "${STAGE}/etc/shadow" <<'EOF'
root::0:0:99999:7:::
daemon:*:0:0:99999:7:::
network:*:0:0:99999:7:::
nobody:*:0:0:99999:7:::
EOF

cat > "${STAGE}/etc/group" <<'EOF'
root:x:0:
daemon:x:1:
network:x:101:
nogroup:x:65534:
EOF

cat > "${STAGE}/etc/shells" <<'EOF'
/bin/sh
/bin/ash
EOF

cat > "${STAGE}/etc/hosts" <<'EOF'
127.0.0.1 localhost
::1 localhost ip6-localhost ip6-loopback
192.168.1.1 zwrt zwrt.lan
EOF

cat > "${STAGE}/etc/profile" <<'EOF'
export PATH="/usr/sbin:/usr/bin:/sbin:/bin"
export HOME="${HOME:-/root}"
export PS1='[\u@zwrt-os \W]# '
EOF

cat > "${STAGE}/etc/ppp/options" <<'EOF'
noipdefault
noaccomp
nopcomp
nocrtscts
lock
maxfail 0
lcp-echo-failure 5
lcp-echo-interval 1
EOF

cat > "${STAGE}/etc/board.d/00-zwrt-boards.json" <<'EOF'
{
  "schema": "zwrt-board-catalog-v2",
  "boards": [
    {
      "compatible": "zte,g100s-17n3",
      "board": "zte_g100s-17n3",
      "model": "ZTE ZXEN G100S-17N3",
      "compat_version": "2.0",
      "flash_layout": "464m-ubi",
      "ram_mib": 512,
      "max_cpu_mhz": 1200,
      "wifi_chip": "mt7993",
      "woe_tcf": true,
      "fttr_miniolt": "zx279201"
    },
    {
      "compatible": "zte,g100p-17n3-256m",
      "board": "zte_g100p-17n3-256m",
      "model": "ZTE ZXEN G100P-17N3 (256M)",
      "compat_version": "1.0",
      "flash_layout": "256m-ubi",
      "ram_mib": 512,
      "max_cpu_mhz": 1200,
      "wifi_chip": "mt7993",
      "woe_tcf": false,
      "fttr_miniolt": "zx279201"
    },
    {
      "compatible": "zte,f7715tv3",
      "board": "zte_f7715tv3",
      "model": "ZTE ZXHN F7715TV3",
      "compat_version": "1.0",
      "flash_layout": "256m-ubi",
      "ram_mib": 512,
      "max_cpu_mhz": 1200,
      "wifi_chip": "mt7993",
      "woe_tcf": false,
      "fttr_miniolt": "none"
    }
  ]
}
EOF

cat > "${STAGE}/etc/zwrt/config.toml" <<'EOF'
# ZWRT-OS 2.0 Declarative Single-File System Configuration
# Schema aligned 1:1 with zwrt-txcfg (60s commit confirmed + automatic rollback).

[system]
hostname = "ZWRT-G100S"
timezone = "CST-8"
board = "zte,g100s-17n3"
cpu_governor = "schedutil"
cpu_min_mhz = 500
cpu_max_mhz = 1200
tcp_cc = "bbr"
ssh_enabled = true
ssh_port = 22
http_port = 80
https_enabled = false
admin_allow_lan = true
watchdog_sec = 60
zram_enabled = true

[lan]
bridge = "br-lan"
ipaddr = "192.168.1.1"
netmask = "255.255.255.0"
cidr = "192.168.1.1/24"
ipv6_ula = "fd00:2791:3300::/48"
ports = ["lan1", "lan2", "lan3", "lan4", "lan5"]
dhcp_enabled = true
dhcp_start = 100
dhcp_limit = 150
dhcp_leasetime = "12h"
dns_cache_size = 2048
local_domain = "lan"

[wan.wan0]
enabled = true
device = "pon"
proto = "dhcp"
dns = ["223.5.5.5", "119.29.29.29"]
mtu = 1500
metric = 10
weight = 10
hw_offload = true
wanid = 0
failover_mode = "failover"
probe_targets = ["223.5.5.5", "119.29.29.29"]
probe_interval_ms = 250
failover_threshold = 2

[wifi.radio0]
enabled = true
band = "2g"
channel = "auto"
width_mhz = 40
country = "CN"
txpower_dbm = 20
ssid = "ZWRT-WiFi7"
encryption = "sae-mixed"
key = "zwrt2026pass"
hidden = false
mlo_enabled = true
mld_group = "mld0"
woe_enabled = true
aql_enabled = true
aql_threshold = 12000
aql_vo_low = 2000
aql_vo_high = 5000
aql_be_low = 2000
aql_be_high = 5000
ft_enabled = true
mobility_domain = "4f57"

[wifi.radio1]
enabled = true
band = "5g"
channel = "36"
width_mhz = 160
country = "CN"
txpower_dbm = 23
ssid = "ZWRT-WiFi7"
encryption = "sae-mixed"
key = "zwrt2026pass"
hidden = false
mlo_enabled = true
mld_group = "mld0"
woe_enabled = true
aql_enabled = true
aql_threshold = 12000
aql_vo_low = 2000
aql_vo_high = 5000
aql_be_low = 2000
aql_be_high = 5000
ft_enabled = true
mobility_domain = "4f57"

[pon]
enabled = true
device = "pon"
mode = "xgpon"
gemport = "auto"
auto_calibrate = true
i2c_bus = "/dev/i2c-0"
operator_id = "CTC"
software_version_a = "V6.0.10P1N1"
software_version_b = "V6.0.10P1N1"
enh_sec_mode = "auto"

[fttr]
enabled = false
bridge = "br-lan"
auto_calibrate = true
laser_interlock_required = true
max_slaves = 16

[sqm]
enabled = false
wan_ifname = "pon"
upload_kbps = 0
download_kbps = 0
profile = "smart"
strict_q0 = false
sensitivity = "medium"
trust_dscp = true
wash_dscp_up = true
wash_dscp_down = false
q0_cap_percent = 25
udp_game_max_pps = 450
enable_oaf_sigs = true
preset_wifi_calling = true
preset_cloud_gaming = true
autorate = false
autorate_reflectors = ["223.5.5.5", "119.29.29.29", "114.114.114.114"]
autorate_min_pct = 35
autorate_max_pct = 105
iptv_enabled = false
iptv_mode = "ipoe_wan_only"
iptv_vlan_id = 45

[firewall]
flow_offloading = true
flow_offloading_hw = true
fullcone = 2
syn_flood = true
drop_invalid = true
lan_input = "accept"
wan_input = "reject"
wan_forward = "reject"
mss_clamping = true
allow_wan_ssh = false
allow_wan_http = false
guest_isolated = true

[mesh]
enabled = false
role = "master"
profile = "balanced"
fdb_evict_enabled = true
mld_sta_roam = true
legacy_sta_roam = false
sync_port = 19415
backhaul = "auto"

[mcp]
enabled = true
bind = "127.0.0.1"
port = 80
allow_writes = false
require_confirm_secs = 60
allow_loopback_noauth = true

[storage]
usb_automount = true
ksmbd_enabled = true
ksmbd_idle_unload = true
share_name = "zwrt-usb"
share_path = "/mnt/usb"
read_only = false
overlay_fallback_tmpfs = true
EOF

# 8. Enforce strict root-owned 0755/0644/0600 permissions (ZERO go-w in /etc /sbin /usr /bin /lib!)
chmod 0644 \
    "${STAGE}/etc/os-release" \
    "${STAGE}/etc/passwd" \
    "${STAGE}/etc/group" \
    "${STAGE}/etc/shells" \
    "${STAGE}/etc/hosts" \
    "${STAGE}/etc/profile" \
    "${STAGE}/etc/ppp/options" \
    "${STAGE}/etc/board.d/00-zwrt-boards.json" \
    "${STAGE}/etc/zwrt/config.toml"
chmod 0600 "${STAGE}/etc/shadow"

# Strip any accidental group/other write bits across system trees
for tree in bin sbin usr lib etc; do
    find "${STAGE}/${tree}" -not -type l -exec chmod go-w {} +
done

# Self-check: verify ZERO go-w files/dirs and ZERO forbidden bloat before packing
BAD_WRITABLE="$(find "${STAGE}/etc" "${STAGE}/sbin" "${STAGE}/usr" "${STAGE}/bin" "${STAGE}/lib" -not -type l -perm /022 -print)"
[[ -z "$BAD_WRITABLE" ]] || die "Group/world-writable paths detected:\n${BAD_WRITABLE}"

FORBIDDEN_HITS="$(find "${STAGE}" \( -name procd -o -name ubus -o -name ubusd -o -name rpcd -o -name netifd -o -name uhttpd -o -name smbd -o -name nmbd -o -name samba_multicall -o -name quickstart -o -name unishare -o -name usteer -o -name usteerd -o -name dnsmasq -o -name smartd -o -name mdadm -o -name uci \) -not -path "${STAGE}/lib/*" -not -path "${STAGE}/usr/lib/*" -print)"
[[ -z "$FORBIDDEN_HITS" ]] || die "Forbidden bloat binaries detected in staging tree:\n${FORBIDDEN_HITS}"

# 9. Assemble XZ SquashFS 4.0 (256 KiB block size — matches Linux 7.3.8 CONFIG_SQUASHFS_XZ=y)
mkdir -p -- "$(dirname "$OUTPUT_SQFS")"
rm -f -- "$OUTPUT_SQFS"

SQFS_ARGS=(
    "$STAGE" "$OUTPUT_SQFS"
    -nopad -noappend -root-owned
    -comp xz -Xpreset 9 -Xe -Xlc 0 -Xlp 2 -Xpb 2
    -b 256k
    -p '/dev d 755 0 0'
    -p '/dev/console c 600 0 0 5 1'
    -no-xattrs
)
"$MKSQUASHFS" "${SQFS_ARGS[@]}" >/dev/null

# Verify size budget
SQFS_BYTES="$(stat -c%s "$OUTPUT_SQFS" 2>/dev/null || stat -f%z "$OUTPUT_SQFS")"
MAX_BYTES="$(( MAX_SIZE_MIB * 1024 * 1024 ))"
SQFS_MIB="$(awk -v b="$SQFS_BYTES" 'BEGIN { printf "%.2f", b / (1024 * 1024) }')"

if (( SQFS_BYTES > MAX_BYTES )); then
    die "SquashFS rootfs ${SQFS_BYTES} B (${SQFS_MIB} MiB) exceeds ${MAX_SIZE_MIB} MiB budget!"
fi

# Optional manifest generation
if [[ -n "$MANIFEST_OUT" ]]; then
    mkdir -p -- "$(dirname "$MANIFEST_OUT")"
    {
        echo "# ZWRT-OS 2.0 RootFS Manifest"
        echo "kernel_release=${KERNEL_RELEASE}"
        echo "squashfs_bytes=${SQFS_BYTES}"
        echo "squashfs_mib=${SQFS_MIB}"
        echo "squashfs_sha256=$(sha256sum "$OUTPUT_SQFS" | awk '{print $1}')"
        echo ""
        echo "[uncompressed_breakdown]"
        du -sh "${STAGE}/sbin" "${STAGE}/usr/sbin" "${STAGE}/bin" "${STAGE}/lib/modules" "${STAGE}/lib/firmware" "${STAGE}/lib" "${STAGE}/usr/lib" "${STAGE}/etc" 2>/dev/null || true
        echo ""
        echo "[applets_2_0]"
        printf '%s\n' "${ZWRT_20_APPLETS[@]}"
        echo ""
        echo "[kernel_modules]"
        ls -1 "${STAGE}/lib/modules/${KERNEL_RELEASE}" | sort
        echo ""
        echo "[shared_libraries]"
        find "${STAGE}/lib" "${STAGE}/usr/lib" -maxdepth 2 \( -name '*.so*' \) -printf '%P\n' 2>/dev/null | sort || true
    } > "$MANIFEST_OUT"
fi

log "SUCCESS: ${OUTPUT_SQFS} (${SQFS_BYTES} B / ${SQFS_MIB} MiB <= ${MAX_SIZE_MIB} MiB)"
du -sh "${STAGE}" 2>/dev/null | sed 's/^/[build-rootfs]   total raw: /'
du -sh "${STAGE}/sbin" "${STAGE}/usr/sbin" "${STAGE}/bin" "${STAGE}/lib/modules" "${STAGE}/lib/firmware" "${STAGE}/lib" "${STAGE}/usr/lib" "${STAGE}/etc" 2>/dev/null | sed 's/^/[build-rootfs]   /'
