"""Offline checks. No PON driver, live ubus or device credentials required."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import sys

sys.dont_write_bytecode = True
from manager import verify_manager

ROOT = Path(__file__).resolve().parents[2]
MGR = ROOT / "package/zte/luci-app-zte-pon/root/usr/sbin/zte-pon-mgr"
TOOLS = ROOT / "package/zte/zte-pon-tools"


def run(*args, **kwargs):
    subprocess.run(args, check=True, **kwargs)


def verify_driver_fields(work):
    # Extract the project's UAPI only. No kernel or device access.
    patch = ROOT / "target/linux/zte/patches-7.3/420-net-zx279133-pon.patch"
    block = patch.read_text().split("+++ b/include/uapi/linux/zte_pon.h\n", 1)[1]
    header = "\n".join(line[1:] for line in block.split("--- /dev/null", 1)[0].splitlines()
                       if line.startswith("+"))
    inc = work / "linux"
    inc.mkdir()
    (inc / "zte_pon.h").write_text(header + "\n")
    if sys.platform == "darwin":
        (inc / "ioctl.h").write_text("#include <sys/ioctl.h>\n")
        (inc / "types.h").write_text(
            "#include <stdint.h>\ntypedef uint8_t __u8; typedef uint16_t __u16; "
            "typedef int16_t __s16; typedef uint32_t __u32; typedef uint64_t __u64;\n")
    run("cc", "-std=c11", "-D_GNU_SOURCE", "-D_DARWIN_C_SOURCE", "-I", work,
        "-fsyntax-only", TOOLS / "src/ponctl.c", TOOLS / "src/pon_shm.c",
        TOOLS / "src/epon_oam.c", TOOLS / "src/main.c",
        TOOLS / "src/uci_cfg.c", TOOLS / "src/omci_flow.c")
    run("cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wshadow", "-Wformat=2",
        "-D_GNU_SOURCE", "-D_DARWIN_C_SOURCE", "-I", work, "-I", TOOLS / "src",
        "-fsyntax-only", TOOLS / "src/epon_oam.c", TOOLS / "src/ponctl.c")
    binary = work / "epon_oam_test"
    run("cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-D_GNU_SOURCE",
        "-D_DARWIN_C_SOURCE", "-I", work, "-I", TOOLS / "src",
        ROOT / "tests/pon/epon_oam_test.c", TOOLS / "src/epon_oam.c",
        "-lm", "-o", binary)
    run(binary)
    print("PASS: CTC 3.0 10G-EPON Sym OAM discovery, 7B confirm, LOID 0x05, 9B churning, Cap-1/2/3 & Port VLAN")
    binary = work / "fec"
    run("cc", "-std=c11", "-Wall", "-Wextra", "-I", work, "-I", TOOLS / "src",
        ROOT / "tests/pon/fec.c", "-o", binary)
    run(binary)
    print("PASS: EPON directional FEC flags, missing and inconsistent ioctl snapshots")
    binary = work / "links"
    linker = "-Wl,-dead_strip" if sys.platform == "darwin" else "-Wl,--gc-sections"
    run("cc", "-std=c11", "-D_GNU_SOURCE", "-D_DARWIN_C_SOURCE", "-ffunction-sections",
        "-I", work, "-I", TOOLS / "src", ROOT / "tests/pon/links.c",
        TOOLS / "src/ux3326s_fttr.c", linker, "-lm", "-o", binary)
    samples = subprocess.check_output([binary], cwd=work, text=True)
    disabled, locked, legacy, zero, invalid = [json.loads(line) for line in samples.splitlines()]
    for sample in (disabled, locked, legacy, invalid):
        assert not sample["onu_counts_valid"] and sample["onu_online"] is None and sample["onu_total"] is None
    for sample in (disabled, locked):
        assert sample["zx279201"]["ready"] is None and sample["zx279201"]["tx_disable"] is None
    assert disabled["zx279201"]["serdes_enabled"] is False and disabled["zx279201"]["rx_los"] is True
    assert all(locked["zx279201"][key] is True for key in
               ("serdes_enabled", "pll_locked", "cdr_locked", "urxr_init_done", "udbr_init_done"))
    assert legacy["zx279201"]["ready"] is True and legacy["zx279201"]["tx_disable"] is None
    assert zero["onu_counts_valid"] and zero["onu_online"] == 0 and zero["onu_total"] == 2
    assert zero["zx279201"]["tx_disable"] is False
    print("PASS: FTTR SPI status, independent TX and ONU validity, missing or malformed snapshots")
    print("PASS: ZX279201 SPI compatibility, backbone, 2500BASE-X, RJ45 and legacy fallback")


def verify():
    run("node", ROOT / "tests/pon/pages.cjs")
    run("node", ROOT / "tests/pon/olt_ui.cjs")
    run("sh", "-n", MGR)
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        binary = work / "shm"
        run("cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-I", TOOLS / "src",
            TOOLS / "tests/test_pon_shm.c", "-o", binary)
        run(binary)
        verify_driver_fields(work)
        verify_manager(work, MGR, TOOLS / "files/zte-pond.init")
        env = dict(os.environ, ZTE_PON_DT_DIR=directory)
        modes = work / "zte,supported-pon-modes"
        for raw, expected in [
            (b"xgpon\0" b"10gepon\0", ["xgpon", "10gepon_asym"]),
            (b"gpon,xgpon,invalid,gpon,xgspon", ["gpon", "xgpon", "xgspon"]),
            (b"epon,10gepon_sym", ["epon", "10gepon_sym"]),
            (b"xgpon\0xgspon\0" b"10g-epon\0", ["xgpon", "xgspon", "10gepon_sym"]),
        ]:
            modes.write_bytes(raw)
            result = subprocess.check_output(["sh", MGR, "capabilities"], env=env)
            assert json.loads(result)["supported_modes"] == expected
        modes.unlink()
        state = work / "calibration"
        state.write_text("calib_chip=GN28L96\ncalib_requested_mode=10gepon_sym\n")
        manager = MGR.read_text().replace("/var/run/zte-pon-calib.state", str(state))
        caps = json.loads(subprocess.check_output(["sh", "-c", manager, "mgr", "capabilities"], env=env))
        assert caps["symmetric_10g"] and {"xgspon", "10gepon_sym"} <= set(caps["supported_modes"])
        print("PASS: GN28L96 symmetric capabilities and distinct mode names")
        uci_bin = work / "uci-bin"
        uci_bin.mkdir()
        fake_uci = uci_bin / "uci"
        fake_uci.write_text('#!/bin/sh\n[ "$*" = "-q get pon.main.symmetric_10g" ] && echo 1\n')
        fake_uci.chmod(0o755)
        sym_env = dict(env, PATH=f"{uci_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}")
        sym_cap = json.loads(subprocess.check_output(["sh", MGR, "capabilities"], env=sym_env))
        assert sym_cap["symmetric_10g"] is True and "10gepon_sym" in sym_cap["supported_modes"]
        print("PASS: PON mode selection from synthetic device trees and symmetric_10g UCI override")


if __name__ == "__main__":
    verify()
