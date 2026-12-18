#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# ZWRT-OS 2.0 Dual-Board Sysupgrade Image Packager
# Builds OpenWrt v1.5.0-compatible sysupgrade.bin tarballs + fwtool trailers for:
#   - G100S-17N3 (464M UBI, BOARD=zte_g100s-17n3,      dt=zte,g100s-17n3,      compat_version=2.0)
#   - G100P-17N3 (256M Flash, BOARD=zte_g100p-17n3-256m, dt=zte,g100p-17n3-256m, compat_version=1.0)
set -euo pipefail
umask 022
export LC_ALL=C

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE_TOOLS="${SCRIPT_DIR}/image_tools.py"
ROOTFS_BUILDER="${SCRIPT_DIR}/build-rootfs.sh"

BUILD_ROOT="${BUILD_ROOT:-/home/heroicus.guest/build/iStoreOS-G100S-17N3}"
ROOTFS_SQFS=""
ZWRT_CORE_BIN=""
OUTPUT_DIR=""
KERNEL_G100S=""
KERNEL_G100P=""
VERSION="2.0.0"
REVISION=""
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-}"
ALLOW_LEGACY_CORE=0
MAX_ROOT_MIB=16
MAX_BIN_MIB=26

die() { echo "ERROR: $*" >&2; exit 1; }
log() { echo "[build-dual-images] $*"; }

usage() {
    cat <<EOF
Usage: $0 [options]

Options:
  --build-root <dir>       OpenWrt/iStoreOS build root (default: ${BUILD_ROOT})
  --rootfs <path>          Pre-built ZWRT-OS 2.0 SquashFS rootfs (if omitted, runs build-rootfs.sh)
  --zwrt-core <path>       Path to compiled zwrt-core ELF (passed to build-rootfs.sh when --rootfs omitted)
  --output-dir <dir>       Output directory for .bin images, SHA256SUMS.txt, manifest.txt
  --kernel-g100s <path>    FIT kernel for zte_g100s-17n3 (default: KDIR/zte_g100s-17n3.itb)
  --kernel-g100p <path>    FIT kernel for zte_g100p-17n3-256m (default: KDIR/zte_g100p-17n3-256m.itb)
  --version <ver>          ZWRT-OS version string (default: ${VERSION})
  --revision <rev>         Build revision string (default: git short hash or 2.0.0-pure-rust)
  --source-date-epoch <s>  Deterministic tar mtime epoch (default: SOURCE_DATE_EPOCH or now)
  --max-root-mib <n>       RootFS size cap in MiB (default: ${MAX_ROOT_MIB})
  --allow-legacy-core      Allow smoke-testing with legacy v1.5.0 zte-core binary
  -h, --help               Show this help
EOF
}

while (( $# > 0 )); do
    case "$1" in
        --build-root) BUILD_ROOT="$2"; shift 2 ;;
        --rootfs) ROOTFS_SQFS="$2"; shift 2 ;;
        --zwrt-core) ZWRT_CORE_BIN="$2"; shift 2 ;;
        --output-dir) OUTPUT_DIR="$2"; shift 2 ;;
        --kernel-g100s) KERNEL_G100S="$2"; shift 2 ;;
        --kernel-g100p) KERNEL_G100P="$2"; shift 2 ;;
        --version) VERSION="$2"; shift 2 ;;
        --revision) REVISION="$2"; shift 2 ;;
        --source-date-epoch) SOURCE_DATE_EPOCH="$2"; shift 2 ;;
        --max-root-mib) MAX_ROOT_MIB="$2"; shift 2 ;;
        --allow-legacy-core) ALLOW_LEGACY_CORE=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "Unknown option: $1" ;;
    esac
done

[[ -n "$OUTPUT_DIR" ]] || OUTPUT_DIR="/tmp/zwrt-os-2.0-release"
[[ -f "$IMAGE_TOOLS" ]] || die "Missing helper: $IMAGE_TOOLS"

TARGET_ARCH="target-aarch64_cortex-a53_musl"
KDIR="${BUILD_ROOT}/build_dir/${TARGET_ARCH}/linux-zte_zx279133"
HOST_BIN="${BUILD_ROOT}/staging_dir/host/bin"

[[ -n "$KERNEL_G100S" ]] || KERNEL_G100S="${KDIR}/zte_g100s-17n3.itb"
[[ -n "$KERNEL_G100P" ]] || KERNEL_G100P="${KDIR}/zte_g100p-17n3-256m.itb"

[[ -f "$KERNEL_G100S" ]] || die "G100S-17N3 FIT kernel not found: $KERNEL_G100S"
[[ -f "$KERNEL_G100P" ]] || die "G100P-17N3 FIT kernel not found: $KERNEL_G100P"

# Locate host tar, fwtool, unsquashfs4
TAR_BIN=""
for cand in "${HOST_BIN}/tar" "$(command -v gtar 2>/dev/null || true)" "$(command -v tar 2>/dev/null || true)"; do
    if [[ -n "$cand" && -x "$cand" ]]; then
        TAR_BIN="$cand"
        break
    fi
done
[[ -n "$TAR_BIN" ]] || die "GNU tar not found"

FWTOOL_BIN=""
for cand in "${HOST_BIN}/fwtool" "$(command -v fwtool 2>/dev/null || true)"; do
    if [[ -n "$cand" && -x "$cand" ]]; then
        FWTOOL_BIN="$cand"
        break
    fi
done

UNSQUASHFS_BIN=""
for cand in "${HOST_BIN}/unsquashfs4" "$(command -v unsquashfs4 2>/dev/null || true)" "$(command -v unsquashfs 2>/dev/null || true)"; do
    if [[ -n "$cand" && -x "$cand" ]]; then
        UNSQUASHFS_BIN="$cand"
        break
    fi
done

# Revision & deterministic timestamp
if [[ -z "$REVISION" ]]; then
    REPO_TOP="$(cd "${SCRIPT_DIR}/../.." && pwd)"
    if git -C "$REPO_TOP" rev-parse --short=10 HEAD >/dev/null 2>&1; then
        REVISION="r2.0-$(git -C "$REPO_TOP" rev-parse --short=10 HEAD)"
    else
        REVISION="2.0.0-pure-rust"
    fi
fi
if [[ -z "$SOURCE_DATE_EPOCH" ]]; then
    SOURCE_DATE_EPOCH="$(date -u +%s)"
fi

WORK="$(mktemp -d -t zwrt2-dual.XXXXXX)"
trap 'rm -rf -- "$WORK"' EXIT

mkdir -p -- "$OUTPUT_DIR"
OUTPUT_DIR="$(realpath "$OUTPUT_DIR")"

# Build rootfs on the fly if --rootfs was not supplied
ROOTFS_MANIFEST="${WORK}/rootfs.manifest"
if [[ -z "$ROOTFS_SQFS" ]]; then
    ROOTFS_SQFS="${WORK}/zwrt-os-2.0-root.squashfs"
    log "Building ZWRT-OS 2.0 SquashFS rootfs..."
    rootfs_args=(
        --build-root "$BUILD_ROOT"
        --output "$ROOTFS_SQFS"
        --manifest "$ROOTFS_MANIFEST"
        --max-size-mib "$MAX_ROOT_MIB"
    )
    [[ -n "$ZWRT_CORE_BIN" ]] && rootfs_args+=(--zwrt-core "$ZWRT_CORE_BIN")
    (( ALLOW_LEGACY_CORE == 1 )) && rootfs_args+=(--allow-legacy-core)
    bash "$ROOTFS_BUILDER" "${rootfs_args[@]}"
fi

[[ -f "$ROOTFS_SQFS" ]] || die "RootFS SquashFS not found: $ROOTFS_SQFS"

# Verify SquashFS magic
SQFS_MAGIC="$(dd if="$ROOTFS_SQFS" bs=4 count=1 2>/dev/null | od -An -tx1 | tr -d ' \n')"
[[ "$SQFS_MAGIC" == "68737173" ]] || die "Invalid SquashFS magic (${SQFS_MAGIC}) in ${ROOTFS_SQFS}"

# Verify BOTH FIT kernels + embedded board DTBs BEFORE packaging
log "Verifying Linux 7.3.8 FIT kernels and embedded DTBs..."
FIT_G100S_JSON="${WORK}/fit-g100s.json"
FIT_G100P_JSON="${WORK}/fit-g100p.json"
python3 -B "$IMAGE_TOOLS" verify-fit "$KERNEL_G100S" "zte_g100s-17n3" > "$FIT_G100S_JSON"
python3 -B "$IMAGE_TOOLS" verify-fit "$KERNEL_G100P" "zte_g100p-17n3-256m" > "$FIT_G100P_JSON"

# Pad SquashFS root to 1024-byte boundary (matches OpenWrt scripts/sysupgrade-tar.sh)
ROOT_PADDED="${WORK}/root.padded"
dd if="$ROOTFS_SQFS" of="$ROOT_PADDED" bs=1024 conv=sync 2>/dev/null

package_board() {
    local board="$1"
    local kernel_itb="$2"
    local out_bin="${OUTPUT_DIR}/zwrt-os-2.0-zte-zx279133-${board}-squashfs-sysupgrade.bin"
    local pkg_dir="${WORK}/pkg-${board}"
    local board_dir="sysupgrade-${board}"
    local raw_tar="${WORK}/${board}.tar"
    local meta_json="${WORK}/${board}.meta.json"

    log "Packaging ${board} -> $(basename "$out_bin")"
    rm -rf -- "$pkg_dir" "$raw_tar" "$out_bin"
    mkdir -p -m 0755 "${pkg_dir}/${board_dir}"

    # CONTROL matches exact OpenWrt sysupgrade-tar.sh format
    printf 'BOARD=%s\n' "$board" > "${pkg_dir}/${board_dir}/CONTROL"
    cp "$kernel_itb" "${pkg_dir}/${board_dir}/kernel"
    cp "$ROOT_PADDED" "${pkg_dir}/${board_dir}/root"
    chmod 0644 "${pkg_dir}/${board_dir}/CONTROL" "${pkg_dir}/${board_dir}/kernel" "${pkg_dir}/${board_dir}/root"

    # Build POSIX/GNU sysupgrade tar with trailing slash on board_dir/ (matches platform.sh grep)
    (
        cd "$pkg_dir"
        "$TAR_BIN" --format=gnu --sort=name --owner=0 --group=0 --numeric-owner \
            --mtime="@${SOURCE_DATE_EPOCH}" -cf "$raw_tar" "$board_dir"
    )

    # Generate OpenWrt-compatible fwtool metadata JSON
    python3 -B "$IMAGE_TOOLS" fwtool-metadata \
        --board "$board" \
        --version "$VERSION" \
        --revision "$REVISION" \
        --dist "ZWRT-OS" > "$meta_json"

    # Append fwtool FWIMAGE_INFO trailer (prefer host fwtool binary; byte-identical Python fallback)
    if [[ -n "$FWTOOL_BIN" ]]; then
        cp "$raw_tar" "$out_bin"
        "$FWTOOL_BIN" -I "$meta_json" "$out_bin"
    else
        python3 -B "$IMAGE_TOOLS" fwtool-append "$raw_tar" "$meta_json" "$out_bin" >/dev/null
    fi
    chmod 0644 "$out_bin"

    # Immediate Gate 1 offline verification of generated .bin
    local ver_args=(verify-image "$out_bin" "$board" --max-bin-mib "$MAX_BIN_MIB" --max-root-mib 18)
    [[ -n "$UNSQUASHFS_BIN" ]] && ver_args+=(--unsquashfs "$UNSQUASHFS_BIN")
    [[ -n "$FWTOOL_BIN" ]] && ver_args+=(--fwtool "$FWTOOL_BIN")
    python3 -B "$IMAGE_TOOLS" "${ver_args[@]}" > "${WORK}/verify-${board}.json"
}

package_board "zte_g100s-17n3" "$KERNEL_G100S"
package_board "zte_g100p-17n3-256m" "$KERNEL_G100P"

IMG_G100S="zwrt-os-2.0-zte-zx279133-zte_g100s-17n3-squashfs-sysupgrade.bin"
IMG_G100P="zwrt-os-2.0-zte-zx279133-zte_g100p-17n3-256m-squashfs-sysupgrade.bin"

# Generate manifest.txt
VERMAGIC="unknown"
if [[ -s "${KDIR}/linux-7.3.8/.vermagic" ]]; then
    VERMAGIC="$(tr -d '[:space:]' < "${KDIR}/linux-7.3.8/.vermagic")"
fi

MANIFEST_FILE="${OUTPUT_DIR}/manifest.txt"
python3 -B - "$OUTPUT_DIR" "$MANIFEST_FILE" "$VERSION" "$REVISION" "$VERMAGIC" \
    "${WORK}/verify-zte_g100s-17n3.json" "${WORK}/verify-zte_g100p-17n3-256m.json" \
    "$ROOTFS_MANIFEST" <<'PY'
import hashlib, json, sys
from datetime import datetime, timezone
from pathlib import Path

out_dir = Path(sys.argv[1])
manifest_path = Path(sys.argv[2])
version, revision, vermagic = sys.argv[3:6]
v_s = json.loads(Path(sys.argv[6]).read_text())
v_p = json.loads(Path(sys.argv[7]).read_text())
rootfs_manifest = Path(sys.argv[8])

lines = [
    "# ZWRT-OS 2.0 Dual-Board Release Manifest",
    f"dist=ZWRT-OS",
    f"version={version}",
    f"revision={revision}",
    f"built_utc={datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}",
    f"target=zte/zx279133",
    f"kernel_release={v_s.get('kernel_release', '7.3.8')}",
    f"kernel_vermagic={vermagic}",
    "",
    "[images]",
]
for v in (v_s, v_p):
    p = Path(v["image"])
    sha = hashlib.sha256(p.read_bytes()).hexdigest()
    lines.append(
        f"{p.name} | board={v['board']} | compat={v['compat_version']} "
        f"| total={v['sysupgrade_bytes']} B ({v['sysupgrade_bytes']/1048576:.2f} MiB) "
        f"| kernel={v['kernel_fit_bytes']} B | root={v['root_squashfs_bytes']} B "
        f"({v['root_squashfs_bytes']/1048576:.2f} MiB) | elfs={v['elf_verified_count']} "
        f"| kmods={v['kmod_count']} | sha256={sha}"
    )

if rootfs_manifest.is_file():
    lines.append("")
    lines.append(rootfs_manifest.read_text().strip())

manifest_path.write_text("\n".join(lines) + "\n")
PY
chmod 0644 "$MANIFEST_FILE"

# Generate and self-verify SHA256SUMS.txt
(
    cd "$OUTPUT_DIR"
    rm -f SHA256SUMS.txt
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$IMG_G100S" "$IMG_G100P" "manifest.txt" > SHA256SUMS.txt
        sha256sum -c SHA256SUMS.txt >/dev/null
    else
        shasum -a 256 "$IMG_G100S" "$IMG_G100P" "manifest.txt" > SHA256SUMS.txt
        shasum -a 256 -c SHA256SUMS.txt >/dev/null
    fi
)
chmod 0644 "${OUTPUT_DIR}/SHA256SUMS.txt"

log "SUCCESS! Staged ZWRT-OS 2.0 dual-board release in: ${OUTPUT_DIR}"
ls -lh "${OUTPUT_DIR}/${IMG_G100S}" "${OUTPUT_DIR}/${IMG_G100P}" "${OUTPUT_DIR}/SHA256SUMS.txt" "${OUTPUT_DIR}/manifest.txt"
