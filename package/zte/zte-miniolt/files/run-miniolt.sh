#!/bin/sh
# Laser-safe supervisor for ZTE ZX279201 companion mini-OLT (Route A).
# Unconditionally re-asserts 1490nm tx_disable=1 and clears fttr0 active GEM
# list on ANY exit, signal, prerequisite failure, or child crash.

# Guard against 64-bit procd/libsetlbf.so LD_PRELOAD breaking sysfs writes or
# warning under the isolated 32-bit ARMhf loader.
unset LD_PRELOAD

OEM_DIR="${ZTE_MINIOLT_OEM_DIR:-/etc/zte-miniolt}"
OEM_BIN="$OEM_DIR/xpondrvARM32.bin"
OEM_LIBDIR="$OEM_DIR/lib"
OEM_LOADER="$OEM_LIBDIR/ld-linux-armhf.so.3"
SHIM_LIBDIR="${ZTE_MINIOLT_SHIM_LIBDIR:-/usr/libexec/zte-miniolt/lib}"
WORKDIR="${ZTE_MINIOLT_WORKDIR:-/var/run/zte-miniolt}"
STATE_JSON="$WORKDIR/state.json"
OSSTMP="${ZTE_MINIOLT_OSSTMP:-/var/osstmp}"
ETH_SYSFS="${ZTE_MINIOLT_ETH_SYSFS:-/sys/devices/platform/soc/19000000.ethernet}"
SPI_ROOT="${ZTE_MINIOLT_SPI_ROOT:-/sys/bus/spi/drivers/zx279201}"
NET_ROOT="${ZTE_MINIOLT_NET_ROOT:-/sys/class/net}"

CHILD_PID=""
SPI_DIR=""
CLEANED=0

log_msg() {
	if command -v logger >/dev/null 2>&1; then
		logger -t zte-miniolt "$*"
	else
		echo "zte-miniolt: $*" >&2
	fi
}

find_miniolt_sysfs() {
	local d
	for d in "$SPI_ROOT"/*; do
		if [ -w "$d/fttr_ctrl" ] || [ -r "$d/miniolt_serdes" ]; then
			printf '%s' "$d"
			return 0
		fi
	done
	return 1
}

assert_laser_off() {
	local dir="${SPI_DIR:-$(find_miniolt_sysfs 2>/dev/null || true)}"
	if [ -n "$dir" ] && [ -w "$dir/fttr_ctrl" ]; then
		echo 'tx_disable=1' > "$dir/fttr_ctrl" 2>/dev/null || true
	fi
}

clear_fttr_runtime() {
	if [ -w "$NET_ROOT/fttr0/fttr_gem_list" ]; then
		echo '' > "$NET_ROOT/fttr0/fttr_gem_list" 2>/dev/null || true
	fi
	rm -f "$STATE_JSON" "$STATE_JSON.tmp" 2>/dev/null || true
}

cleanup() {
	[ "$CLEANED" -eq 1 ] && return
	CLEANED=1

	assert_laser_off
	clear_fttr_runtime

	if [ -n "$CHILD_PID" ] && kill -0 "$CHILD_PID" 2>/dev/null; then
		kill -TERM "$CHILD_PID" 2>/dev/null || true
		local i=0
		while [ "$i" -lt 20 ] && kill -0 "$CHILD_PID" 2>/dev/null; do
			sleep 1 2>/dev/null || break
			i=$((i + 1))
			[ "$i" -ge 3 ] && break
		done
		if kill -0 "$CHILD_PID" 2>/dev/null; then
			kill -KILL "$CHILD_PID" 2>/dev/null || true
		fi
		wait "$CHILD_PID" 2>/dev/null || true
	fi

	# Re-assert laser OFF after child exits so no in-flight register write can undo it.
	assert_laser_off
	clear_fttr_runtime
}

trap cleanup EXIT INT TERM HUP

SPI_DIR="$(find_miniolt_sysfs)" || {
	log_msg "no zx279201 companion hardware found"
	exit 1
}

# Hard laser-off guard before touching any register or optics.
assert_laser_off

if [ ! -f "$OEM_BIN" ] || [ -L "$OEM_BIN" ] || [ ! -x "$OEM_BIN" ]; then
	log_msg "missing executable $OEM_BIN (run: zte-miniolt-ctl import-oem <oem_dir>)"
	exit 1
fi
if [ ! -f "$OEM_LOADER" ] || [ -L "$OEM_LOADER" ] || [ ! -x "$OEM_LOADER" ]; then
	log_msg "missing executable $OEM_LOADER (run: zte-miniolt-ctl import-oem <oem_dir>)"
	exit 1
fi
if [ ! -f "$SHIM_LIBDIR/libctsgw.so" ]; then
	log_msg "missing $SHIM_LIBDIR/libctsgw.so"
	exit 1
fi

# Runtime 0600 sysfs activation (no /etc/modules.d/ edits).
if [ -w "$SPI_DIR/fttr_ctrl" ]; then
	echo 'enable=1' > "$SPI_DIR/fttr_ctrl" || {
		log_msg "failed to enable zx279201 mini-OLT subsystem"
		exit 1
	}
fi
assert_laser_off

if [ -w "$ETH_SYSFS/companion_miniolt_enable" ]; then
	echo '1' > "$ETH_SYSFS/companion_miniolt_enable" || {
		log_msg "failed to enable companion mini-OLT netdevs"
		exit 1
	}
fi

if [ ! -c /dev/peripheral ]; then
	log_msg "/dev/peripheral unavailable after fttr_ctrl enable=1"
	exit 1
fi
if [ ! -d "$NET_ROOT/mini-olt" ] || [ ! -d "$NET_ROOT/fttr0" ]; then
	log_msg "mini-olt or fttr0 netdev missing after companion_miniolt_enable"
	exit 1
fi

serdes_state="$(cat "$SPI_DIR/miniolt_serdes" 2>/dev/null || true)"
case "$serdes_state" in
	*enabled=1*pll_locked=1*) ;;
	*)
		log_msg "downstream PON SerDes not locked ($serdes_state)"
		exit 1
		;;
esac

# UX3326S downstream optical BOSA calibration gate (laser stays OFF).
auto_cal="$(uci -q get zte-miniolt.main.auto_calibrate 2>/dev/null || echo 1)"
is_calibrated() {
	zte-ponctl fttr-status 2>/dev/null | grep -q '"calibrated":true'
}

if ! is_calibrated; then
	if [ "$auto_cal" != "0" ]; then
		log_msg "UX3326S uncalibrated; running auto-calibration from mtd3 (laser OFF)"
		zte-ponctl fttr-calibrate --auto-mtd3 || {
			log_msg "UX3326S auto-calibration failed; refusing to enable 1490nm laser"
			exit 1
		}
	fi
	if ! is_calibrated; then
		log_msg "UX3326S still uncalibrated; refusing to enable 1490nm laser"
		exit 1
	fi
fi
assert_laser_off

# Bring up mini-olt and dynamically enslave fttr0 into br-lan (zero UCI network edit).
bridge="$(uci -q get zte-miniolt.main.bridge 2>/dev/null || echo br-lan)"
mkdir -p "$WORKDIR" "$OSSTMP"
chmod 0700 "$WORKDIR" 2>/dev/null || true
clear_fttr_runtime

ip link set dev mini-olt up || {
	log_msg "failed to bring mini-olt up"
	exit 1
}

if [ -n "$bridge" ] && [ -d "$NET_ROOT/$bridge" ]; then
	ip link set dev fttr0 master "$bridge" up || {
		log_msg "failed to bridge fttr0 into $bridge"
		exit 1
	}
else
	ip link set dev fttr0 up || {
		log_msg "failed to bring fttr0 up"
		exit 1
	}
fi

log_msg "starting mini-OLT control plane via isolated ARM32hf loader"
env -u LD_PRELOAD "$OEM_LOADER" --library-path "$SHIM_LIBDIR:$OEM_LIBDIR" "$OEM_BIN" &
CHILD_PID=$!

# Wait for libctsgw.so Event 7 initialization (state.json created) before enabling laser.
ready=0
ticks=0
while [ "$ticks" -lt 15 ]; do
	if ! kill -0 "$CHILD_PID" 2>/dev/null; then
		log_msg "xpondrvARM32.bin exited prematurely before OLT init; laser remains OFF"
		wait "$CHILD_PID"
		exit 1
	fi
	if [ -f "$STATE_JSON" ]; then
		ready=1
		break
	fi
	sleep 1
	ticks=$((ticks + 1))
done

if [ "$ready" -ne 1 ]; then
	log_msg "timed out waiting for mini-OLT control plane init; laser remains OFF"
	exit 1
fi

# Allow OLT MAC / OMCI socket init to settle before clearing tx_disable.
sleep 2
if ! kill -0 "$CHILD_PID" 2>/dev/null; then
	log_msg "xpondrvARM32.bin exited during OLT init settle; laser remains OFF"
	wait "$CHILD_PID"
	exit 1
fi

echo 'tx_disable=0' > "$SPI_DIR/fttr_ctrl" || {
	log_msg "failed to clear tx_disable=0"
	exit 1
}
log_msg "mini-OLT active (bridge=${bridge:-none}); 1490nm downstream laser enabled"

wait "$CHILD_PID"
rc=$?
log_msg "mini-OLT control plane exited with status $rc; laser disabled"
exit "$rc"
