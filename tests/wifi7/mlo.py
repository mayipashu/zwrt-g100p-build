#!/usr/bin/env python3
"""Real UCI parser and reference shell with isolated wireless files and mocked iw/wifi."""
from pathlib import Path
import argparse
import hashlib
import fcntl
import json
import os
import shutil
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "package/zte/luci-app-zte-sqm/root/usr/sbin/zte-wifi7"
UCI_URL = "https://sources.openwrt.org/uci-2025.12.02~66127cd7.tar.zst"
UCI_SHA = "ff23a9825aeac8da14a7142e985d598043c0287a463279f24863c580622bf18d"

BASE = r"""# Original user AP configuration
config wifi-device 'lowradio'
 option type 'mac80211'
 option path 'test/phy'
 option band '2g'
 option radio '0'
 option htmode 'EHT20'

config wifi-device 'highradio'
 option type 'mac80211'
 option path 'test/phy'
 option band '5g'
 option radio '1'
 option htmode 'EHT80'

config wifi-iface
 option mode 'ap'
 option device 'lowradio'
 option network 'lan'
 option encryption 'sae-mixed'
 option ssid 'Home'\''s "test"'
 option key 'fixture'\''$home\test!#&'
 option ieee80211r '0'
 option ieee80211w '1'
 option ieee80211k '1'
 option ocv '0'
 option disabled '0'
 option bss_transition '1'

config wifi-iface
 option mode 'ap'
 option device 'highradio'
 option network 'lan'
 option encryption 'sae-mixed'
 option ssid 'Home'\''s "test"'
 option key 'fixture'\''$home\test!#&'
 option ieee80211r '0'
 option ieee80211w '1'
 option ieee80211k '1'
 option ocv '0'
 option disabled '0'
 option bss_transition '1'
"""

def fixture_addr(value):
    return ":".join(f"{b:02x}" for b in bytes([2,0,0,0,0,value]))


SEED = fixture_addr(77)
PREFIX = hashlib.sha256(("zte-wifi7-v2:" + SEED).encode()).hexdigest()[:8]
def candidate(value):
    return ":".join(f"{b:02x}" for b in bytes.fromhex("02" + PREFIX) + bytes([value]))


BASE = BASE.replace(" option device 'highradio'", f" option device 'highradio'\n option macaddr '{SEED}'")
BASE = BASE.replace(" option device 'lowradio'", f" option device 'lowradio'\n option macaddr '{candidate(0)}'")


IW = """#!/bin/sh
if [ "$#" = 1 ] && [ "$1" = dev ]; then
    [ ! -e live ] || [ -e legacy ] || exit 0
    echo 'phy#0
 Interface phy0-ap0
  type AP
  channel 1 (2412 MHz), width: 20 MHz
 Interface phy0-ap1
  type AP
  channel 149 (5745 MHz), width: 80 MHz'
    exit 0
fi
[ "$*" = "dev zte-mld0 info" ] && [ -e live ] || exit 1
echo 'Interface zte-mld0
    type AP
    MLD with links:
     - link ID  0 link addr omitted
       channel 1 (2412 MHz), width: 20 MHz'
[ -e partial ] || echo ' - link ID  1 link addr omitted
       channel 149 (5745 MHz), width: 80 MHz'
exit 0
"""

WIFI = """#!/bin/sh
[ "$*" = reload ] || exit 2
echo reload >> calls
if [ -e fail ]; then rm fail; exit 1; fi
if [ -e conflict ]; then echo '# concurrent edit' >> etc/config/wireless; exit 1; fi
if grep -q 'zte_wifi7_mlo' etc/config/wireless; then touch live; else rm -f live; fi
exit 0
"""

LOCK = """#!/usr/bin/env python3
import fcntl,sys
try:
    fcntl.flock(int(sys.argv[2]),fcntl.LOCK_EX|fcntl.LOCK_NB)
except BlockingIOError:
    sys.exit(1)
"""


def build_uci(directory):
    src = directory / "src"
    src.mkdir()
    archive = directory / "source.tar.zst"
    subprocess.run(["curl", "-fsSL", "--max-time", "30", UCI_URL, "-o", archive], check=True)
    assert hashlib.sha256(archive.read_bytes()).hexdigest() == UCI_SHA
    subprocess.run(["tar", "-xf", archive, "--strip-components=1", "-C", src], check=True)
    (src / "uci_config.h").touch()
    subprocess.run(["cc", "-std=gnu99", "-I.", "-o", directory / "uci", "libuci.c", "file.c",
                    "util.c", "delta.c", "parse.c", "cli.c"], check=True, cwd=src)


def test(base, cli):
    if cli:
        (base / "uci").symlink_to(cli)
    else:
        build_uci(base)
    for d in ["etc/config", "tmp/.uci", "var/run/rpcd/uci-session", "sys/class/net"]:
        (base / d).mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, PATH=str(base) + ":" + os.environ["PATH"])
    program = SCRIPT.read_text()
    for root in ["/tmp/", "/etc/config", "/var/run/", "/sys/class/"]:
        program = program.replace(root, str(base) + root)
    (base / "sys/class/net/ethernet").mkdir()
    (base / "sys/class/net/ethernet/address").write_text(candidate(1).upper() + "\n")
    (base / "sys/class/ieee80211/phy0").mkdir(parents=True)
    (base / "sys/class/ieee80211/phy0/addresses").write_text(candidate(2) + "\n")
    hostapd = r"""#!/bin/sh
if [ "$1 $2 $3 $5" = "-i zte-mld0 -l status" ]; then
    if [ "$4" = 1 ] && [ -f dfs ]; then echo state=DFS; else echo state=ENABLED; fi
    exit 0
fi
[ "$1 $3" = "-i status" ] || exit 1
case "$2" in
    phy0-ap0) freq=2412; addr=LOW_ADDRESS ;;
    phy0-ap1) freq=5745; addr=HIGH_ADDRESS ;;
    *) exit 1 ;;
esac
state=ENABLED
if [ "$2" = phy0-ap1 ] && [ -f wait-cac ]; then
    echo checking >> checks
    state=DFS
    # Hold the worker while the test polls status during DFS.
    if [ ! -e allow-cac ]; then /bin/sleep 0.1; fi
    if [ -e allow-cac ] && [ "$(wc -l < checks)" -ge 93 ]; then state=ENABLED; fi
fi
if [ "$2" = phy0-ap0 ] && [ -e wrong-ap ]; then addr=unrelated; fi
if [ "$2" = phy0-ap1 ] && [ -e wrong-band ]; then freq=2412; fi
echo "state=$state"
echo "freq=$freq"
echo "bss[0]=$2"
echo "bssid[0]=$addr"
if [ "$2" = phy0-ap0 ] && [ -e wrong-name ]; then
    echo 'ssid[0]=different'
else
    printf '%s\n' 'ssid[0]=Home'\''s \"test\"'
fi
""".replace("LOW_ADDRESS",candidate(0)).replace("HIGH_ADDRESS",SEED)
    for name, text in {"sync":"#!/bin/sh\necho sync >> sync.calls\n", "hostapd_cli":hostapd, "iw":IW, "wifi":WIFI, "flock":LOCK,
                       "ubus":"""#!/bin/sh\necho '"mld_set": {}'\n""", "sleep":"#!/bin/sh\nexit 0\n", "run":program}.items():
        (base / name).write_text(text)
        (base / name).chmod(0o700)
    cfg = base / "etc/config/wireless"
    cfg.write_text(BASE)

    def call(*args):
        proc = subprocess.run([base / "run", *args], cwd=base, env=env, text=True,
                              capture_output=True, check=True, timeout=12)
        assert not proc.stderr and "fixture" not in proc.stdout
        assert SEED not in proc.stdout and candidate(0)[:14] not in proc.stdout.lower()
        return json.loads(proc.stdout)

    def wait():
        for _ in range(80):
            m = call("status")["mlo"]
            if not m["pending"]:
                return m
            time.sleep(.04)
        raise AssertionError("worker did not finish")

    def switch(value):
        result = call("set-mlo", str(value))
        assert result["ok"] and result["mlo"]["pending"], result
        return wait()

    def get(option):
        return subprocess.check_output([base / "uci", "-q", "-c", cfg.parent, "get",
                                        "wireless." + option], text=True).rstrip("\n")

    first = wait()
    assert first["supported"] and not first["legacy"] and first["ssid"] == get("@wifi-iface[1].ssid"), first
    with (base / "var/run/zte-wifi7/lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        assert call("status")["mlo"]["pending"]
        assert not call("set-mlo", "1")["ok"]
        assert cfg.read_text() == BASE
    assert not call("set-mlo", "invalid")["ok"]
    assert not call("set-mlo", "1", "ignored")["ok"]
    original_key = get("@wifi-iface[1].key")
    original_ssid = get("@wifi-iface[1].ssid")
    enabled = switch(1)
    assert enabled["managed"] and enabled["active"] and enabled["links"] == 2, enabled
    backup = base / "etc/config/.zte-wifi7-original"
    assert cfg.read_text().count("config wifi-iface") == 1 and "-MLO" not in cfg.read_text()
    assert (backup / "original").read_text() == BASE
    assert all(not p.stat().st_mode & 0o077 for p in [backup, *backup.iterdir()])
    assert enabled["ssid"] == original_ssid and not enabled["legacy"]
    shutil.rmtree(base / "var/run/zte-wifi7")
    assert wait()["active"]
    (base / "dfs").touch()
    assert not wait()["active"]
    (base / "dfs").unlink()
    def addresses():
        return [get("zte_wifi7_mlo.macaddr"), *get("zte_wifi7_mlo.radio_macaddr").split()]

    chosen = addresses()
    assert chosen == [candidate(i) for i in [3, 4, 5]]
    assert len(set(chosen)) == 3 and all(int(v[:2], 16) & 3 == 2 for v in chosen)
    assert get("zte_wifi7_mlo.key") == original_key
    assert get("zte_wifi7_mlo.ssid") == original_ssid
    assert get("zte_wifi7_mlo.ieee80211k") == "1"
    assert get("zte_wifi7_mlo.bss_transition") == "1"
    assert get("zte_wifi7_mlo.ocv") == "0"
    assert (base / "sync.calls").exists()
    for name, value in {"encryption":"sae", "ieee80211w":"2", "ieee80211r":"0",
                        "device":"lowradio highradio", "mlo":"1", "sae_ext_key":"1",
                        "gcmp256":"1", "network":"lan"}.items():
        assert get("zte_wifi7_mlo." + name) == value

    assert not call("set-mlo","1")["mlo"]["pending"]
    iw = base / "iw"
    for bad in [IW.replace("ID  1", "ID  0"), IW.replace("5745 MHz", "2417 MHz"),
                IW.replace("type AP", "type managed")]:
        iw.write_text(bad)
        assert not wait()["active"]
    iw.write_text(IW)
    def verify_cac(enable):
        (base / "wait-cac").touch()
        if enable:
            (base / "fail").touch()
        assert call("set-mlo", str(int(enable)))["mlo"]["pending"]
        for _ in range(120):
            if (base / "checks").exists():
                break
            time.sleep(.05)
        assert (base / "checks").exists()
        assert call("status")["mlo"]["pending"]
        assert cfg.read_text() == BASE
        assert backup.exists()
        (base / "allow-cac").touch()
        restored = wait()
        assert not restored["managed"] and bool(restored["last_error"]) == enable
        assert (base / "checks").read_text().count("checking") >= 93
        for f in ["wait-cac","checks","allow-cac"]:
            (base / f).unlink()

    verify_cac(False)
    assert cfg.read_text() == BASE
    assert not backup.exists()
    assert get("@wifi-iface[0].macaddr") == candidate(0)
    assert get("@wifi-iface[1].macaddr") == SEED
    assert get("@wifi-iface[0].ssid") == original_ssid
    assert get("@wifi-iface[1].ieee80211w") == "1"
    assert (base / "calls").read_text().count("reload") == 2
    verify_cac(True)
    assert not backup.exists() and cfg.read_text() == BASE
    assert switch(1)["active"]
    assert addresses() == chosen
    assert not switch(0)["managed"]
    cfg.write_text(BASE + """
config wifi-iface 'zte_wifi7_mlo'
 option ifname 'zte-mld0'
 option zte_owner 'zte-wifi7-v1'
 option mode 'ap'
 option mlo '1'
 option ssid 'old-MLO'
""")
    (base / "legacy").touch()
    assert wait()["legacy"]
    assert not call("set-mlo", "1")["ok"]
    assert not switch(0)["managed"]
    assert get("@wifi-iface[0].ssid") == original_ssid
    (base / "legacy").unlink()
    cfg.write_text(BASE)
    named = BASE.replace("config wifi-iface\n", "config wifi-iface 'default_radio0'\n", 1)
    named = named.replace("config wifi-iface\n", "config wifi-iface 'default_radio1'\n", 1)
    cfg.write_text(named)
    assert switch(1)["active"]
    contents = (backup / "aps").read_text()
    (backup / "aps").write_text(contents + "# integrity failure\n")
    assert not wait()["supported"]
    assert not call("set-mlo", "0")["ok"]
    (backup / "aps").write_text(contents)
    current = cfg.read_text()
    # A changed interface identity is not a harmless edit to the managed AP.
    cfg.write_text(current.replace("zte-mld0", "wlan9"))
    assert not wait()["supported"]
    assert not call("set-mlo", "0")["ok"]
    assert (backup / "original").read_text() == named
    cfg.write_text(current + "\nconfig wifi-iface 'extra'\n option disabled '1'\n")
    assert not switch(0)["managed"]
    assert get("default_radio0.ssid") == get("default_radio1.ssid") == original_ssid
    assert get("extra.disabled") == "1"
    cfg.write_text(BASE)
    # Do not allocate a live wireless link address, even when absent in /sys/class/net.
    iw.write_text(IW.replace("phy#0", "phy#0\n - link ID  3 link addr " + candidate(3)))
    assert switch(1)["active"]
    assert addresses() == [candidate(i) for i in [4, 5, 6]]
    assert not switch(0)["managed"]
    iw.write_text(IW)
    for sample in [
        BASE.replace("EHT20","HE20"), BASE.replace("radio '1'","radio '0'"),
        BASE.replace("sae-mixed","none"), BASE.replace("sae-mixed","psk2"),
        BASE + "\nconfig wifi-iface 'user_mld'\n option mlo '1'\n",
        BASE + "\nconfig wifi-iface 'zte_wifi7_mlo'\n option mlo '1'\n",
        BASE + "\nconfig wifi-iface 'other'\n option ifname 'zte-mld0'\n",
        BASE.replace("disabled '0'", "disabled '1'", 1),
        BASE.replace("Home", "Different", 1), BASE.replace("fixture", "diff", 1),
        BASE.replace("ieee80211r '0'", "ieee80211r '1'", 1),
        BASE + " option macfilter 'allow'\n", BASE + " option vlan_file 'keep'\n",
        BASE + " option isolate '1'\n",
        BASE + "\nconfig wifi-vlan 'custom'\n option iface 'test'\n",
    ]:
        cfg.write_text(sample)
        assert not call("set-mlo", "1")["ok"]
        assert cfg.read_text() == sample
    cfg.write_text(BASE)
    for blocked in [BASE.replace("ocv '0'", "ocv '1'", 1), BASE.replace("ocv '0'", "ocv '1'"),
                    BASE.replace("ocv '0'", "ocv '2'"), BASE.replace(" option ocv '0'\n", "", 1)]:
        cfg.write_text(blocked)
        result = call("set-mlo", "1")
        assert not result["ok"] and "OCV" in result["error"] and not backup.exists()
        assert cfg.read_text() == blocked
    cfg.write_text(BASE)
    backup.mkdir()
    occupied = backup / "unrelated"
    occupied.write_text("preserve")
    assert not call("set-mlo", "1")["ok"] and occupied.read_text() == "preserve"
    assert cfg.read_text() == BASE
    occupied.unlink()
    backup.rmdir()
    for name in ["tmp/.uci/wireless","var/run/rpcd/uci-session/network"]:
        delta=base / name
        delta.write_text("pending")
        assert not call("set-mlo","1")["ok"]
        assert cfg.read_text() == BASE and delta.read_text() == "pending"
        delta.unlink()
    for name in ["fail", "partial", "dfs"]:
        (base/name).touch()
        result=switch(1)
        assert result["last_error"] and not result["managed"],result
        assert cfg.read_text() == BASE
        (base/name).unlink(missing_ok=True)
    assert switch(1)["active"]
    # Simulate a separate LuCI commit that reformats the file and adds a new BSS.
    cfg.write_text(cfg.read_text().replace("\toption", "  option") +
                   "\nconfig wifi-iface 'custom'\n option ssid 'unrelated'\n")
    (base/"fail").touch()
    failed=switch(0)
    assert failed["last_error"] and failed["active"]
    assert not switch(0)["managed"]
    assert get("custom.ssid") == "unrelated"
    assert cfg.read_text().count("config wifi-iface") == 3
    assert get("@wifi-iface[1].ssid") == original_ssid and get("@wifi-iface[2].key") == original_key
    # Wrong BSS, channel or SSID cannot attest restoration even if
    # iw already shows two channels and hostapd says ENABLED.
    for marker in ["wrong-ap","wrong-band","wrong-name"]:
        cfg.write_text(BASE)
        assert switch(1)["active"]
        (base / marker).touch()
        calls = (base / "calls").read_text().count("reload")
        timed_out = switch(0)
        assert timed_out["last_error"] and not timed_out["managed"]
        assert cfg.read_text() == BASE and backup.exists()
        assert (base / "calls").read_text().count("reload") == calls + 1
        (base / marker).unlink()
        shutil.rmtree(backup)
    (base/"conflict").touch()
    failed = switch(1)
    assert failed["last_error"] and "# concurrent edit" in cfg.read_text()
    assert (backup / "original").is_file() and wait()["managed"]
    assert not list((base / "tmp").glob("zte-wifi7.*"))
    print("PASS: MLO UCI, credentials, ownership, conflicts, async readback and rollback")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--uci", type=Path, help="path to host UCI CLI")
    parser.add_argument("--build-uci", action="store_true", help="download and build pinned OpenWrt UCI for tests")
    options = parser.parse_args()
    cli = options.uci or shutil.which("uci")
    if not options.build_uci and not cli:
        parser.error("use --uci PATH or --build-uci")
    with tempfile.TemporaryDirectory(prefix="mlo-test-") as work:
        from defaults import verify_defaults
        test(Path(work), None if options.build_uci else Path(cli).resolve())
        verify_defaults(Path(work) / "uci")
