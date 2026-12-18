"""Run the PON manager and init handlers against fake services in a private directory."""
from pathlib import Path
import json
import os
import subprocess


def verify_manager(work: Path, manager: Path, init: Path):
    subprocess.run(["sh", "-n", init], check=True)
    # All service/driver paths in the tested branches refer to temporary stubs.
    command = manager.read_text()
    for original, replacement in [
        ("/etc/init.d/zte-pond", "./daemon"), ("/usr/sbin/zte-ponctl", "./driver"),
        ("/dev/zte-pon", "/dev/null"), ("/var/run/zte-pon-apply.state", "./result"),
        ("/tmp/zte-pon-factory", "./factory"),
    ]:
        command = command.replace(original, replacement)
    overrides = """
acquire_mgr_lock() { :; }
find_pon_netdev() { echo pon; }
has_pon_hardware() { return 0; }
migrate_legacy_pon_mac() { return 1; }
sync() { :; }
logger() { :; }
uci() { echo 0; }
ip() { [ "$FAIL" != netdev ]; }
"""
    invocation = 'cmd="${1:-status}"'
    assert command.count(invocation) == 1
    (work / "manager").write_text(command.replace(invocation, overrides + invocation))
    (work / "factory").write_text("fixture")
    (work / "daemon").write_text("""#!/bin/sh
case "$1" in
 running) test -f running ;;
 stop) test "$2" = instance1 && test "$FAIL" != daemon && rm running ;;
 *) exit 3 ;;
esac
""")
    (work / "driver").write_text("""#!/bin/sh
test "$1" = stop || exit 3
echo stop >> trace
test "$FAIL" != driver
""")
    for stub in ["daemon", "driver"]:
        (work / stub).chmod(0o700)
    for cmd in ["stop", "apply"]:
        for fail in ["daemon", "netdev", "driver", ""]:
            (work / "trace").write_text("")
            (work / "running").touch()
            proc = subprocess.run(["sh", "manager", cmd], cwd=work, capture_output=True,
                                  env=dict(os.environ, FAIL=fail), text=True, timeout=5)
            assert (work / "trace").read_text() == "stop\n"
            if fail:
                assert proc.returncode and not proc.stdout and proc.stderr
                if cmd == "apply":
                    assert (work / "result").read_text().strip() == "failed"
            else:
                assert not proc.returncode and json.loads(proc.stdout)["ok"]
                assert not (work / "result").exists()

    # rc.common opens triggers during service registration, not during reload().
    source = init.read_text().replace("/usr/sbin/zte-pon-mgr", "./helper")
    source = source.replace("/usr/sbin/zte-ponctl", "./bootctl").replace("/dev/zte-pon", "/dev/null")
    source = source.replace("/var/run", "./run").replace("/sys/class/net/", "./net/")
    source = source.replace("/tmp/sysinfo/board_name", "./board").replace("/usr/sbin/zte-pon-calibrate", "./calibrate")
    source += """
procd_add_config_trigger() { echo "trigger $*"; }
procd_add_reload_trigger() { echo "fallback $*"; }
procd_open_instance() { :; }
procd_set_param() { :; }
procd_close_instance() { :; }
has_pon_hardware() { return 0; }
migrate_legacy_pon_uci() { :; }
find_pon_netdev() { echo pon; }
uci() { echo 1; }
service_triggers
start_service
"""
    (work / "init").write_text(source)
    (work / "bootctl").write_text("#!/bin/sh\necho \"$*\" >> bootcalls\n")
    (work / "bootctl").chmod(0o700)
    (work / "bootcalls").write_text("")
    for installed in [False, True]:
        if installed:
            (work / "helper").write_text("#!/bin/sh\nexit 8\n")
            (work / "helper").chmod(0o700)
        result = subprocess.check_output(["sh", "init"], cwd=work, text=True,
                                         env=dict(os.environ, ZTE_PON_ALREADY_APPLIED=str(int(installed))))
        assert result.strip() == ("trigger config.change pon ./helper apply" if installed else "fallback pon")
        assert (work / "bootcalls").read_text() == "apply\n"
    # On N6, a stale or failed state cannot authorize starting the daemon.
    (work / "board").write_text("zte,g100p-17n6\n")
    (work / "run/zte-pon-calib.state").write_text("calib_status=failed\n")
    (work / "calibrate").write_text("#!/bin/sh\nexit 1\n")
    (work / "calibrate").chmod(0o700)
    (work / "init").write_text(source.replace("service_triggers\nstart_service", "logger() { :; }\nstart_service"))
    failure = subprocess.run(["sh", "init"], cwd=work, capture_output=True)
    assert failure.returncode == 1 and (work / "bootcalls").read_text() == "apply\nstop\n"
    print("PASS: N6 initial calibration failure prevents daemon startup")
    print("PASS: failed PON stop/apply results, single procd trigger, normal and already-applied startup")
