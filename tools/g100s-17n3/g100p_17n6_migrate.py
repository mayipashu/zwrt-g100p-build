#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""N6 factory migration from an externally booted, trusted RAM transit FIT.

Never boots, writes an OEM slot for staging, or issues a raw bootloader write.
The SHA manifests check transfer integrity, not trust: authenticate the bundle
and pin the transit SSH host key out of band before using this tool.
"""
import argparse
from contextlib import contextmanager
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import runpy
import struct
import subprocess
import sys
import tarfile

import g100s_mk_env as env
import ota_signing as signing

BOARD = "zte,g100p-17n6"
DEVICE = "zte_g100p-17n6"
PREFIX = signing.ASSET_STEMS[BOARD]
PEB = 0x40000
FIT_LIMIT = 15 << 20
# The last row is a read-only, transit-only view of the reserved tail.
LAYOUT = (
    ("u-boot", 0, 0x300000),
    ("u-boot-env", 0x300000, 0x80000),
    ("others", 0x380000, 0x280000),
    ("parameter tags", 0x600000, 0x400000),
    ("wlan", 0xa00000, 0x400000),
    ("usercfg", 0xe00000, 0x800000),
    ("dbus", 0x1600000, 0x600000),
    ("kernel", 0x1c00000, 0x1000000),
    ("ubi", 0x2c00000, 0x1d000000),
    ("reserved", 0x1fc00000, 0x400000),
)
UPDATES = {
    "zwrt_load_k": "nand read 0x88000000 0x1c00000 0xf00000",
    "zwrt_boot": "bootm 0x88000000#config-1",
    "bootcmd": "run zwrt_load_k zwrt_boot",
}
SHA = r"[0-9a-f]{64}"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def file_sha(path):
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def stock_proof(text):
    match = re.fullmatch(rf"N6 vid=11 slot=([12]) ({SHA}) ({SHA})\n?", text)
    require(match, "原厂 VID 或启动槽证据无效")
    return match.groups()


def parse_env(data):
    try:
        _, items = env.parse_env(data)
    except ValueError:
        raise ValueError("U-Boot 环境长度、CRC32 或内容异常") from None
    values = dict(items)
    require(len(values) == len(items) and all(values), "U-Boot 环境变量重复或为空")
    return values


def check_factory(text, data, tag_digest):
    slot, expected, tags = stock_proof(text)
    require(sha(data) == expected and tag_digest == tags, "原厂证据与备份不符")
    values = parse_env(data)
    require(values.get("bootcmd") == "zxboot" and
            all(values.get(k, "11") == "11" for k in ("vid", "product_vid")),
            "非预期原厂启动方式或 VID 冲突")
    # Check room for the complete update *before* any flash operation.
    env.build_env(values.items(), UPDATES)
    return slot


def check_maps(maps):
    require(isinstance(maps, list) and len(maps) == len(LAYOUT), "缺少分区坏块图")
    for bits, (_, _, size) in zip(maps, LAYOUT):
        require(isinstance(bits, str) and len(bits) == size // PEB and
                not set(bits).difference("01"), "物理坏块图不完整")


def check_capacity(maps):
    check_maps(maps)
    require("1" not in maps[1], "环境区存在坏块，停止迁移")
    # U-Boot reads a full 15 MiB, even for smaller FITs. Do not let a skip
    # carry its read into the UBI region. Match CONFIG_MTD_UBI_BEB_LIMIT=20.
    require(maps[7].count("0") * PEB >= FIT_LIMIT, "内核区有效块不足 15 MiB")
    require(maps[8].count("1") * 1024 <= 20 * len(maps[8]), "UBI 坏块超出保守上限")


def check_file(directory, name, sums):
    path = directory / name
    require(path.is_file() and not path.is_symlink(), "缺少文件或文件为链接: " + name)
    entries = [line.split() for line in (directory / sums).read_text().splitlines()]
    found = [row[0] for row in entries if len(row) == 2 and row[1].lstrip("*") == name]
    require(found == [file_sha(path)], "文件校验失败: " + name)
    return path, found[0]


def check_release(directory, installing=False):
    verify = runpy.run_path(str(Path(__file__).with_name("verify-dual-images.py")))
    sums = "SHA256SUMS-17n6.txt"
    transit, _ = check_file(directory, PREFIX + "-transit.itb", sums)
    image, digest = check_file(directory, PREFIX + "-sysupgrade.bin", sums)
    require(transit.stat().st_size <= FIT_LIMIT, "中转镜像过大")
    rescue = verify["fit"](transit.read_bytes(), DEVICE, True)
    # Release staging also checks the unsigned candidate before signing.
    # Installation only accepts a signed archive; the RAM image verifies
    # its actual usign signature using the key embedded in transit.
    try:
        board, _, entries, _ = signing._parts(image, signed=True)
    except ValueError:
        if installing:
            raise
        board, _, entries, _ = signing._parts(image, signed=False, replace_fwtool=True)
    require(board == BOARD, "非 G100P-17N6 固件")
    kernel = entries["kernel"]
    production = verify["fit"](kernel, DEVICE, False)
    require(verify["tree"](kernel)["/configurations"]["default"] == b"config-1\0" and
            rescue["kernel_digest"] == production["kernel_digest"], "启动配置或共享内核不匹配")
    return image, digest


# These checks run in the *same shell* as the destructive operation. A board
# string alone is not evidence of factory VID: transit uses CONFIG_CMDLINE_FORCE.
RAM_GUARD = r"""
set -e
[ "$(tr '\000' '\n' </proc/device-tree/compatible | head -n1)" = zte,g100p-17n6 ]
[ "$(cat /tmp/sysinfo/board_name)" = zte,g100p-17n6 ]
[ -e /proc/device-tree/chosen/linux,initrd-start ]
[ ! -e /tmp/zwrt-upgrade-recovery ]
awk '$2 == "/" && $3 ~ /^(rootfs|tmpfs|ramfs)$/ { ram=1 }
     $2 ~ /^\/(overlay|rom|ext_overlay)$/ || $1 ~ /^(ubi|\/dev\/(mtd|ubi))/ { bad=1 }
     END { exit !ram || bad }' /proc/mounts
"""


def geometry_guard(*, installed=False):
    checks = [RAM_GUARD]
    if installed:
        # A fresh SSH connection must still be in the same transit system,
        # with exactly the newly provisioned UBI attached and no flash mounts.
        checks.append("""
[ "$(cat /sys/class/ubi/ubi0/mtd_num)" = 8 ]
[ "$(cat /sys/class/ubi/ubi0/ro_mode)" = 0 ]
for u in /sys/class/ubi/ubi[0-9]*/mtd_num; do
    [ "$u" = /sys/class/ubi/ubi0/mtd_num ]
done
""")
    else:
        checks.append('for u in /sys/class/ubi/ubi[0-9]*; do [ ! -e "$u" ]; done\n')
    for i, (name, offset, size) in enumerate(LAYOUT):
        checks.append(f"""
d=/sys/class/mtd/mtd{i}
[ -c /dev/mtd{i} ]
[ "$(cat "$d/name")" = '{name}' ]
[ "$(cat "$d/offset")" = {offset} ]
[ "$(cat "$d/size")" = {size} ]
[ "$(cat "$d/erasesize")" = {PEB} ]
[ "$(cat "$d/writesize")" = 4096 ]
flags=$(cat "$d/flags")
[ "$((flags & 1024))" = {1024 if i in (1, 7, 8) else 0} ]
""")
    return "".join(checks)


class Transit:
    def __init__(self, host):
        self.target = "root@" + str(ipaddress.IPv4Address(host))

    def run(self, script, *, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE):
        result = subprocess.run(["ssh", "-T", "-o", "StrictHostKeyChecking=yes",
                                 "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
                                 "-o", "ServerAliveInterval=10", self.target, script],
                                stdin=stdin, stdout=stdout, check=True)
        return result.stdout

    def upload(self, path, digest, name):
        with path.open("rb") as data:
            self.run(f'set -e; umask 077; cd {self.work}; cat >{name}; '
                     f'echo "{digest}  {name}" | sha256sum -c -', stdin=data)

    @contextmanager
    def session(self, directory):
        helper, digest = check_file(directory, "mtd_write_strict", "SHA256SUMS.tools.txt")
        self.work = self.run(geometry_guard() + "umask 077; mktemp -d /tmp/n6.XXXXXX").decode().strip()
        require(re.fullmatch(r"/tmp/n6\.[A-Za-z0-9]{6}", self.work), "中转临时目录异常")
        try:
            self.upload(helper, digest, "reader")
            self.run(f"chmod 700 {self.work}/reader")
            yield self
        finally:
            self.run(f"rm -f {self.work}/reader {self.work}/image {self.work}/env.cfg; rmdir {self.work}")

    def scan(self):
        data = self.run("set -e; for n in 0 1 2 3 4 5 6 7 8 9; do "
                        f"{self.work}/reader --scan /dev/mtd$n; echo; done")
        maps = data.decode("ascii").splitlines()
        check_maps(maps)
        return maps

    def digest(self, index):
        # Never trust a pipeline that only checked sha256sum's exit status.
        result = self.run(f"set -o pipefail || exit 1; {self.work}/reader --dump /dev/mtd{index} | sha256sum")
        return result.decode().split()[0]


def verify_backup(folder):
    manifest = json.loads((folder / "backup.json").read_text(), object_pairs_hook=signing.unique)
    check_maps(manifest["maps"])
    hashes = manifest["sha256"]
    require(isinstance(hashes, list) and len(hashes) == len(LAYOUT), "缺少备份摘要")
    for i, (_, _, size) in enumerate(LAYOUT):
        path = folder / f"mtd{i}.bin"
        require(path.is_file() and not path.is_symlink() and path.stat().st_size == size and
                file_sha(path) == hashes[i], f"mtd{i} 备份缺失或损坏")
        with path.open("rb") as data:
            for block, bad in enumerate(manifest["maps"][i]):
                if bad == "1":
                    data.seek(block * PEB)
                    require(data.read(PEB) == b"\xff" * PEB, "坏块位置未保留")
    stock = (folder / "mtd1.bin").read_bytes()[:env.ENV_SIZE]
    check_factory(manifest["proof"], stock, hashes[3])
    return manifest


def backup(device, folder, proof):
    stock_proof(proof)
    require(not any((p / ".git").exists() for p in folder.resolve().parents),
            "请在代码仓库外单独保存原厂备份")
    folder.mkdir(mode=0o700)
    maps = device.scan()
    hashes = []
    for i in range(len(LAYOUT)):
        path = folder / f"mtd{i}.bin"
        with path.open("xb") as out:
            device.run(f"{device.work}/reader --dump /dev/mtd{i}", stdout=out)
            os.fsync(out.fileno())
        hashes.append(device.digest(i))
        require(file_sha(path) == hashes[-1], f"mtd{i} 两次读取不一致")
    require(device.scan() == maps, "备份期间坏块图改变")
    manifest = dict(proof=proof, maps=maps, sha256=hashes)
    with (folder / "backup.json").open("x") as out:
        json.dump(manifest, out)
        out.flush()
        os.fsync(out.fileno())
    verify_backup(folder)
    print(f"备份校验通过：512 MiB；内核坏块 {maps[7].count('1')}，UBI 坏块 {maps[8].count('1')}")


def install(device, folder, release):
    manifest = verify_backup(folder)
    original = (folder / "mtd1.bin").read_bytes()
    require(original[env.ENV_SIZE:PEB] == b"\xff" * (PEB - env.ENV_SIZE),
            "环境擦除块剩余区域含未知数据")
    maps, hashes = manifest["maps"], manifest["sha256"]
    check_capacity(maps)
    require(device.scan() == maps, "备份后坏块图已变化")
    for i, expected in enumerate(hashes):
        require(device.digest(i) == expected, f"mtd{i} 与原厂备份不符")
    image, digest = release
    device.upload(image, digest, "image")
    work = device.work
    guard = geometry_guard() + f"""
cd {work}
echo "{digest}  image" | sha256sum -c -
/usr/sbin/zwrt-env-init-cfg env.cfg
[ "$(cat env.cfg)" = '/dev/mtd1 0x0 0x20000 0x40000 2' ]
[ "$(fw_printenv -c env.cfg -n bootcmd)" = zxboot ]
. /lib/functions.sh
. /lib/functions/system.sh
. /lib/upgrade/common.sh
. /lib/upgrade/platform.sh
. /lib/upgrade/zte-g100-image.sh
. /lib/upgrade/zte-g100-upgrade.sh
VERBOSE=1
UPGRADE_BACKUP=
UPGRADE_OPT_ZWRT_ALLOW_UNSIGNED=0
[ "$(cat /sys/class/mtd/mtd7/bad_blocks)" = "{maps[7].count('1')}" ]
for cmd in ubiformat ubiattach ubimkvol ubirmvol ubiupdatevol ubiblock nandwrite nanddump flash_erase fw_setenv cmp head mount umount sync; do
    command -v "$cmd" >/dev/null
done
# Use explicit status checks: upgrade library internals are not set -e safe.
set +e
g100_transaction {work}/image check || exit 1
"""
    device.run(guard)
    slot = stock_proof(manifest["proof"])[0]
    answer = input(f"已核对原厂槽 {slot}、备份及签名。将擦除原厂系统；确认已完成 RAM 硬件验证后输入 G100P-17N6：")
    require(answer == "G100P-17N6", "取消迁移")
    require(device.scan() == maps, "确认期间坏块图已变化")
    # Existing platform writer checks rootfs SHA-256 before kernel erase,
    # then verifies nanddump --bb=skipbad. Never run rebooting sysupgrade.
    device.run(guard + f"""
ubiformat /dev/mtd8 -y || exit 1
g100_transaction {work}/image write || exit 1
sync || exit 1
""")
    check_capacity(device.scan())
    require(device.digest(1) == hashes[1], "写入期间原厂环境发生变化")
    # Limit fw_setenv to the first environment PEB; never fall through to a
    # second sector or any boot code. Activate only after successful readback.
    updates = "\n".join(f"{k} {v}" for k, v in UPDATES.items())
    device.run(geometry_guard(installed=True) + f"""
cd {work}
set -o pipefail
env_sum=$(./reader --dump /dev/mtd1 | sha256sum)
[ "${{env_sum%% *}}" = "{hashes[1]}" ]
echo '/dev/mtd1 0x0 0x20000 0x40000 1' >env.cfg
fw_setenv -c env.cfg -s - <<'ENV'
{updates}
ENV
sync
""")
    current = device.run(f"{work}/reader --dump /dev/mtd1")
    require(current[env.ENV_SIZE:] == original[env.ENV_SIZE:] and
            parse_env(current[:env.ENV_SIZE]) == dict(parse_env(original[:env.ENV_SIZE]), **UPDATES),
            "启动环境回读不一致")
    print("系统、内核及启动环境回读通过；设备仍在 RAM 中，未自动重启。")


def self_test():
    end = 0
    for _, offset, size in LAYOUT:
        require(end == offset and size % PEB == 0, "布局不连续")
        end += size
    require(end == 512 << 20, "闪存容量异常")
    maps = ["0" * (size // PEB) for _, _, size in LAYOUT]
    maps[7] = "1111" + maps[7][4:]
    check_capacity(maps)
    data = env.build_env([], {"bootcmd": "zxboot"})[1]
    proof = f"N6 vid=11 slot=1 {sha(data)} {sha(b'')}"
    check_factory(proof, data, sha(b""))
    for test in (lambda: stock_proof(proof.replace("vid=11", "vid=14")),
                 lambda: stock_proof(proof.replace("slot=1", "slot=0")),
                 lambda: parse_env(data[:-1] + b"x"),
                 lambda: check_capacity(maps[:7] + ["1" * 64] + maps[8:])):
        try:
            test()
        except ValueError:
            continue
        raise ValueError("故障注入未能阻止迁移")


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="离线自检；指定 --dir 时同时校验 N6 镜像")
    mode.add_argument("--backup", action="store_true", help="从 RAM 中转系统备份原厂闪存")
    mode.add_argument("--verify-backup", action="store_true", help="离线复核完整备份")
    mode.add_argument("--install", action="store_true", help="需完整备份、签名固件、RAM 实机验证和手动确认")
    parser.add_argument("--dir", type=Path, help="已认证的发行文件目录")
    parser.add_argument("--backup-dir", type=Path, help="仓库外私有目录；备份时必须尚不存在")
    parser.add_argument("--proof", type=Path, help="原厂系统执行 sh g100p-17n6-migrate.sh --stock-proof 的输出")
    parser.add_argument("--host", help="已核对 SSH 主机密钥的 RAM 中转系统 IPv4 地址")
    args = parser.parse_args()
    if args.check:
        self_test()
        if args.dir:
            check_release(args.dir)
            check_file(args.dir, "mtd_write_strict", "SHA256SUMS.tools.txt")
        print("G100P-17N6: offline checks passed")
        return
    if not args.backup_dir:
        parser.error("缺少 --backup-dir")
    if args.verify_backup:
        verify_backup(args.backup_dir)
        print("原厂备份校验通过")
        return
    if not args.dir or not args.host or (args.backup and not args.proof):
        parser.error("需要 --dir、--host，备份时还需要 --proof")
    if args.backup and args.backup_dir.resolve().is_relative_to(args.dir.resolve()):
        parser.error("原厂备份必须独立于发行文件目录")
    release = check_release(args.dir, args.install)
    with Transit(args.host).session(args.dir) as device:
        if args.backup:
            backup(device, args.backup_dir, args.proof.read_text())
        else:
            print("写入中断时请保持供电，保留 RAM 中转控制台。", file=sys.stderr)
            install(device, args.backup_dir, release)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as exc:
        sys.exit(f"中转操作失败（退出码 {exc.returncode}），请勿断电或重启。")
    except (OSError, ValueError, EOFError, KeyError, tarfile.TarError, struct.error) as exc:
        sys.exit(f"迁移已停止：{exc}")
