#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# ZWRT-OS 2.0 Native ARM64 Verification & Live Simulation Harness
# Runs inside Lima VM `zwrt-build` (aarch64 Linux):
#   Gate 1: Unpacks both dual-board .bin images, verifies CONTROL, fwtool trailer/CRC,
#           FIT kernel/DTB, SquashFS magic, size budgets (<=26 MiB bin / <=18 MiB root),
#           permissions (0 go-w), 0 forbidden bloat binaries, and 100% DT_NEEDED closure.
#   Gate 2: Executes the real compiled aarch64-unknown-linux-musl /sbin/zwrt-core natively
#           via its unpacked ld-musl-aarch64.so.1 dynamic loader:
#           - zwrt-init --sim-root <tmp> --dry-run (boot plan + timing JSON + UBIFS fallback)
#           - live zte-agentd on 127.0.0.1:18080 (Cockpit / <150 KiB gz, /api/v2/xray,
#             /api/v2/memory, SSE /api/v2/stream, MCP initialize/tools/list/tools/call,
#             transactional commit confirmed + rollback, actual ARM64 PSS/RSS KiB & ms)
#           - zwrt-dnsdhcp self-test, zwrt-fw render, zwrt-sysupgrade --inspect <both .bin>
set -euo pipefail
umask 022
export LC_ALL=C

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE_TOOLS="${SCRIPT_DIR}/image_tools.py"

BUILD_ROOT="${BUILD_ROOT:-/home/heroicus.guest/build/iStoreOS-G100S-17N3}"
RELEASE_DIR=""
IMG_G100S=""
IMG_G100P=""
PORT=18080
GATE1_ONLY=0
JSON_REPORT=""
AGENTD_TOKEN=""

die() { echo "ERROR: $*" >&2; exit 1; }
log() { echo "[test-boot-arm64] $*"; }
pass() { echo "[PASS] $*"; }

usage() {
    cat <<EOF
Usage: $0 [options]

Options:
  --release-dir <dir>   Directory containing both zwrt-os-2.0-*-squashfs-sysupgrade.bin images
  --g100s <path>        Explicit path to G100S-17N3 sysupgrade.bin
  --g100p <path>        Explicit path to G100P-17N3-256m sysupgrade.bin
  --build-root <dir>    OpenWrt build root for host unsquashfs4/fwtool (default: ${BUILD_ROOT})
  --port <port>         Loopback HTTP port for live zte-agentd Gate 2 test (default: ${PORT})
  --token <bearer>      Optional Bearer token for zte-agentd requests
  --gate1-only          Run Gate 1 offline binary/rootfs verification only
  --json-report <path>  Write combined Gate 1 + Gate 2 JSON summary report
  -h, --help            Show this help
EOF
}

while (( $# > 0 )); do
    case "$1" in
        --release-dir) RELEASE_DIR="$2"; shift 2 ;;
        --g100s) IMG_G100S="$2"; shift 2 ;;
        --g100p) IMG_G100P="$2"; shift 2 ;;
        --build-root) BUILD_ROOT="$2"; shift 2 ;;
        --port) PORT="$2"; shift 2 ;;
        --token) AGENTD_TOKEN="$2"; shift 2 ;;
        --gate1-only) GATE1_ONLY=1; shift ;;
        --json-report) JSON_REPORT="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) die "Unknown option: $1" ;;
    esac
done

[[ -f "$IMAGE_TOOLS" ]] || die "Missing helper: $IMAGE_TOOLS"

if [[ -n "$RELEASE_DIR" ]]; then
    [[ -n "$IMG_G100S" ]] || IMG_G100S="${RELEASE_DIR}/zwrt-os-2.0-zte-zx279133-zte_g100s-17n3-squashfs-sysupgrade.bin"
    [[ -n "$IMG_G100P" ]] || IMG_G100P="${RELEASE_DIR}/zwrt-os-2.0-zte-zx279133-zte_g100p-17n3-256m-squashfs-sysupgrade.bin"
fi
[[ -n "$IMG_G100S" && -f "$IMG_G100S" ]] || die "Missing G100S-17N3 image (pass --release-dir or --g100s)"
[[ -n "$IMG_G100P" && -f "$IMG_G100P" ]] || die "Missing G100P-17N3 image (pass --release-dir or --g100p)"

HOST_BIN="${BUILD_ROOT}/staging_dir/host/bin"
UNSQUASHFS=""
for cand in "${HOST_BIN}/unsquashfs4" "$(command -v unsquashfs4 2>/dev/null || true)" "$(command -v unsquashfs 2>/dev/null || true)"; do
    if [[ -n "$cand" && -x "$cand" ]]; then
        UNSQUASHFS="$cand"
        break
    fi
done
[[ -n "$UNSQUASHFS" ]] || die "unsquashfs4 / unsquashfs not found"

FWTOOL=""
for cand in "${HOST_BIN}/fwtool" "$(command -v fwtool 2>/dev/null || true)"; do
    if [[ -n "$cand" && -x "$cand" ]]; then
        FWTOOL="$cand"
        break
    fi
done

READELF="$(command -v readelf 2>/dev/null || echo readelf)"

WORK="$(mktemp -d -t zwrt2-qa.XXXXXX)"
AGENTD_PID=""
cleanup() {
    if [[ -n "$AGENTD_PID" ]] && kill -0 "$AGENTD_PID" 2>/dev/null; then
        kill -TERM "$AGENTD_PID" 2>/dev/null || true
        for _ in $(seq 1 20); do
            kill -0 "$AGENTD_PID" 2>/dev/null || break
            sleep 0.05
        done
        kill -KILL "$AGENTD_PID" 2>/dev/null || true
    fi
    rm -rf -- "$WORK"
}
trap cleanup EXIT

# =============================================================================
# GATE 1: Offline Dual-Image Format, Size, Permissions, Zero-Bloat & DT_NEEDED
# =============================================================================
log "=== GATE 1: Dual-Image Unpack, Format, Permissions, Bloat & DT_NEEDED Verification ==="

ROOTFS_G100S="${WORK}/rootfs-g100s"
ROOTFS_G100P="${WORK}/rootfs-g100p"
G1_S_JSON="${WORK}/gate1-g100s.json"
G1_P_JSON="${WORK}/gate1-g100p.json"

g1_common=(--unsquashfs "$UNSQUASHFS" --readelf "$READELF" --max-bin-mib 26 --max-root-mib 18)
[[ -n "$FWTOOL" ]] && g1_common+=(--fwtool "$FWTOOL")

python3 -B "$IMAGE_TOOLS" verify-image "$IMG_G100S" "zte_g100s-17n3" \
    "${g1_common[@]}" --extract-root "$ROOTFS_G100S" > "$G1_S_JSON"
pass "Gate 1 (G100S-17N3 464M UBI, compat_version=2.0)"

python3 -B "$IMAGE_TOOLS" verify-image "$IMG_G100P" "zte_g100p-17n3-256m" \
    "${g1_common[@]}" --extract-root "$ROOTFS_G100P" > "$G1_P_JSON"
pass "Gate 1 (G100P-17N3 256M Flash, compat_version=1.0)"

# Verify SHA256SUMS.txt if release-dir has it
if [[ -n "$RELEASE_DIR" && -f "${RELEASE_DIR}/SHA256SUMS.txt" ]]; then
    (cd "$RELEASE_DIR" && sha256sum -c SHA256SUMS.txt >/dev/null)
    pass "Gate 1 (SHA256SUMS.txt checksum integrity)"
fi

if (( GATE1_ONLY == 1 )); then
    log "Gate 1 complete (--gate1-only requested)."
    cat "$G1_S_JSON" "$G1_P_JSON"
    exit 0
fi

# =============================================================================
# GATE 2: Native ARM64 Execution under Unpacked Musl Dynamic Loader
# =============================================================================
log "=== GATE 2: Native ARM64 Musl Live Execution & Simulation ==="

UNAME_S="$(uname -s)"
UNAME_M="$(uname -m)"
if [[ "$UNAME_S" != "Linux" || "$UNAME_M" != "aarch64" ]]; then
    die "Gate 2 requires native ARM64 Linux (detected ${UNAME_S}/${UNAME_M}); run inside Lima VM 'zwrt-build' or pass --gate1-only"
fi

LD_MUSL="${ROOTFS_G100S}/lib/ld-musl-aarch64.so.1"
LIB_PATH="${ROOTFS_G100S}/lib:${ROOTFS_G100S}/usr/lib"
ZWRT_CORE="${ROOTFS_G100S}/sbin/zwrt-core"
[[ -e "$LD_MUSL" ]] || die "Unpacked musl loader missing: $LD_MUSL"
[[ -x "$ZWRT_CORE" ]] || die "Unpacked zwrt-core missing: $ZWRT_CORE"

run_applet() {
    local applet="$1"
    shift
    "$LD_MUSL" --library-path "$LIB_PATH" --argv0 "$applet" "$ZWRT_CORE" "$@"
}

# 2.1 Binary banner & applet dispatch table check
log "2.1 Checking zwrt-core native ARM64 musl execution (--version / --list)..."
CORE_VER="$(run_applet zwrt-core --version)"
CORE_LIST="$(run_applet zwrt-core --list)"
[[ -n "$CORE_VER" ]] || die "zwrt-core --version returned empty output"
for req_app in zwrt-init zte-agentd zwrt-netd zwrt-dnsdhcp zwrt-fw zwrt-sysupgrade zwrt-hal zwrt-cfg zwrt-flight zwrt-cockpit zte-mcp; do
    echo "$CORE_LIST" | grep -qw "$req_app" || die "zwrt-core --list missing 2.0 applet: ${req_app}"
done
pass "Gate 2.1 (zwrt-core native musl banner: ${CORE_VER})"

# 2.2 zwrt-init --sim-root <tmp> --dry-run (boot plan + timing JSON + UBIFS rescue fallback)
log "2.2 Testing zwrt-init --check-plan & --sim-root --dry-run..."
SIM_ROOT="${WORK}/sim-root"
mkdir -p "${SIM_ROOT}/etc/zwrt" "${SIM_ROOT}/etc/modules.d" "${SIM_ROOT}/run/zwrt" "${SIM_ROOT}/tmp"
cp "${ROOTFS_G100S}/etc/zwrt/config.toml" "${SIM_ROOT}/etc/zwrt/config.toml"
cp -a "${ROOTFS_G100S}/etc/modules.d/." "${SIM_ROOT}/etc/modules.d/"

PLAN_JSON="${WORK}/init-plan.json"
TIMING_OUT="${WORK}/init-timing.json"
run_applet zwrt-init --check-plan --json > "$PLAN_JSON"
python3 -B -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d, "empty boot plan"' "$PLAN_JSON"

run_applet zwrt-init --sim-root "$SIM_ROOT" --dry-run --json > "$TIMING_OUT"
[[ -s "${SIM_ROOT}/run/zwrt/boot-timing.json" ]] || die "zwrt-init did not create ${SIM_ROOT}/run/zwrt/boot-timing.json"
python3 -B - "${SIM_ROOT}/run/zwrt/boot-timing.json" <<'PY'
import json, sys
from pathlib import Path
data = json.loads(Path(sys.argv[1]).read_text())
assert isinstance(data, dict) and data, "boot-timing.json empty"
PY

# Verify brick-proof UBIFS failure -> tmpfs rescue fallback
SIM_FAIL="${WORK}/sim-ubifs-fail"
mkdir -p "${SIM_FAIL}/etc/zwrt" "${SIM_FAIL}/run/zwrt"
cp "${ROOTFS_G100S}/etc/zwrt/config.toml" "${SIM_FAIL}/etc/zwrt/config.toml"
run_applet zwrt-init --sim-root "$SIM_FAIL" --dry-run --simulate-ubifs-fail --json > "${WORK}/init-fallback.json"
[[ -s "${SIM_FAIL}/run/zwrt/boot-timing.json" ]] || die "zwrt-init UBIFS fallback did not emit boot-timing.json"
pass "Gate 2.2 (zwrt-init boot plan + timing JSON + tmpfs UBIFS fallback)"

# 2.3 Live zte-agentd on 127.0.0.1:${PORT} (Cockpit /, xray, memory, SSE, MCP, tx commit+rollback, PSS/RSS)
log "2.3 Starting live zte-agentd on 127.0.0.1:${PORT}..."
AGENT_WORK="${WORK}/agent-sim"
mkdir -p "${AGENT_WORK}/etc/zwrt" "${AGENT_WORK}/run/zwrt/tx"
cp "${ROOTFS_G100S}/etc/zwrt/config.toml" "${AGENT_WORK}/etc/zwrt/config.toml"
cp "${SIM_ROOT}/run/zwrt/boot-timing.json" "${AGENT_WORK}/run/zwrt/boot-timing.json"

# Auto-detect supported CLI flags from `zte-agentd --help`
AGENT_HELP="$(run_applet zte-agentd --help 2>&1 || true)"
AGENT_ARGS=()
if echo "$AGENT_HELP" | grep -q -- '--listen'; then
    AGENT_ARGS+=(--listen "127.0.0.1:${PORT}")
elif echo "$AGENT_HELP" | grep -q -- '--bind'; then
    AGENT_ARGS+=(--bind "127.0.0.1:${PORT}")
elif echo "$AGENT_HELP" | grep -q -- '--addr'; then
    AGENT_ARGS+=(--addr "127.0.0.1:${PORT}")
else
    AGENT_ARGS+=(--listen "127.0.0.1:${PORT}")
fi

if echo "$AGENT_HELP" | grep -q -- '--config'; then
    AGENT_ARGS+=(--config "${AGENT_WORK}/etc/zwrt/config.toml")
fi
if echo "$AGENT_HELP" | grep -q -- '--state-dir'; then
    AGENT_ARGS+=(--state-dir "${AGENT_WORK}/run/zwrt")
elif echo "$AGENT_HELP" | grep -q -- '--run-dir'; then
    AGENT_ARGS+=(--run-dir "${AGENT_WORK}/run/zwrt")
fi
if echo "$AGENT_HELP" | grep -q -- '--sock'; then
    AGENT_ARGS+=(--sock "${AGENT_WORK}/run/zwrt/agentd.sock")
elif echo "$AGENT_HELP" | grep -q -- '--socket'; then
    AGENT_ARGS+=(--socket "${AGENT_WORK}/run/zwrt/agentd.sock")
fi
if echo "$AGENT_HELP" | grep -q -- '--no-auth'; then
    AGENT_ARGS+=(--no-auth)
elif echo "$AGENT_HELP" | grep -q -- '--allow-loopback-noauth'; then
    AGENT_ARGS+=(--allow-loopback-noauth)
elif echo "$AGENT_HELP" | grep -q -- '--insecure-no-auth'; then
    AGENT_ARGS+=(--insecure-no-auth)
fi

START_NS="$(python3 -c 'import time; print(time.monotonic_ns())')"
ZWRT_CONFIG="${AGENT_WORK}/etc/zwrt/config.toml" \
ZWRT_RUN_DIR="${AGENT_WORK}/run/zwrt" \
ZWRT_STATE_DIR="${AGENT_WORK}/run/zwrt" \
ZWRT_NO_AUTH=1 \
    "$LD_MUSL" --library-path "$LIB_PATH" --argv0 zte-agentd "$ZWRT_CORE" "${AGENT_ARGS[@]}" \
    > "${WORK}/agentd.log" 2>&1 &
AGENTD_PID=$!

G2_HTTP_JSON="${WORK}/gate2-http-mcp.json"
g2_args=(
    gate2-http-mcp
    --base-url "http://127.0.0.1:${PORT}"
    --pid "$AGENTD_PID"
    --start-ns "$START_NS"
    --ready-timeout 6.0
    --json-out "$G2_HTTP_JSON"
)
[[ -n "$AGENTD_TOKEN" ]] && g2_args+=(--token "$AGENTD_TOKEN")

if ! python3 -B "$IMAGE_TOOLS" "${g2_args[@]}"; then
    echo "--- zte-agentd stderr/stdout ---" >&2
    cat "${WORK}/agentd.log" >&2 || true
    die "Gate 2.3 live zte-agentd HTTP/SSE/MCP/tx check failed"
fi

# Cleanly stop zte-agentd now that live metrics are collected
kill -TERM "$AGENTD_PID" 2>/dev/null || true
wait "$AGENTD_PID" 2>/dev/null || true
AGENTD_PID=""
pass "Gate 2.3 (live zte-agentd Cockpit / + xray + memory + SSE + MCP + commit/rollback + PSS/RSS)"

# 2.4 zwrt-dnsdhcp self-test
log "2.4 Running zwrt-dnsdhcp self-test..."
run_applet zwrt-dnsdhcp self-test > "${WORK}/dnsdhcp.out"
pass "Gate 2.4 (zwrt-dnsdhcp self-test)"

# 2.5 zwrt-fw render
log "2.5 Running zwrt-fw render..."
FW_OUT="${WORK}/fw-ruleset.nft"
run_applet zwrt-fw render --config "${ROOTFS_G100S}/etc/zwrt/config.toml" > "$FW_OUT"
grep -q 'table inet zwrt' "$FW_OUT" || die "zwrt-fw render missing 'table inet zwrt'"
grep -q 'flowtable' "$FW_OUT" || die "zwrt-fw render missing hardware offload flowtable"
pass "Gate 2.5 (zwrt-fw render -> valid table inet zwrt + hardware flowtable)"

# 2.6 zwrt-sysupgrade --inspect <both .bin files>
log "2.6 Running zwrt-sysupgrade --inspect on both dual-board .bin images..."
run_applet zwrt-sysupgrade --inspect "$IMG_G100S" > "${WORK}/inspect-g100s.out"
run_applet zwrt-sysupgrade --inspect "$IMG_G100P" > "${WORK}/inspect-g100p.out"
pass "Gate 2.6 (zwrt-sysupgrade --inspect PASS on both G100S & G100P .bin)"

# 2.7 Auxiliary 2.0 applets native smoke check
log "2.7 Running auxiliary 2.0 applets (zwrt-hal, zwrt-cockpit, zwrt-flight, zwrt-cfg)..."
run_applet zwrt-hal boards --json > "${WORK}/hal-boards.json"
run_applet zwrt-cockpit verify > "${WORK}/cockpit-verify.out"
run_applet zwrt-flight status > "${WORK}/flight-status.out" || true
run_applet zwrt-cfg validate --config "${ROOTFS_G100S}/etc/zwrt/config.toml" > "${WORK}/cfg-validate.out" 2>/dev/null \
    || run_applet zwrt-cfg validate "${ROOTFS_G100S}/etc/zwrt/config.toml" > "${WORK}/cfg-validate.out"
pass "Gate 2.7 (zwrt-hal, zwrt-cockpit, zwrt-cfg native ARM64 checks)"

# Emit combined JSON report if requested
if [[ -n "$JSON_REPORT" ]]; then
    python3 -B - "$G1_S_JSON" "$G1_P_JSON" "$G2_HTTP_JSON" "$JSON_REPORT" <<'PY'
import json, sys
from pathlib import Path
combined = {
    "gate1": {
        "g100s_17n3": json.loads(Path(sys.argv[1]).read_text()),
        "g100p_17n3_256m": json.loads(Path(sys.argv[2]).read_text()),
    },
    "gate2": json.loads(Path(sys.argv[3]).read_text()),
    "status": "PASS",
}
Path(sys.argv[4]).write_text(json.dumps(combined, indent=2) + "\n")
PY
    log "Wrote JSON QA report: ${JSON_REPORT}"
fi

log "=== ALL GATE 1 + GATE 2 CHECKS PASSED 100% ==="
