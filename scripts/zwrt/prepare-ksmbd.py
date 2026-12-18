#!/usr/bin/env python3
"""Integrate G100 on-demand startup into the checked-out packages feed.

Called after feeds install. Preserve upstream configuration generation, ACLs,
custom config support, procd triggers and the service's existing stop policy.
"""
import argparse
from pathlib import Path
import re
import subprocess
import sys

FEED = Path("feeds/packages/net/ksmbd-tools/files/ksmbd.init")
POLICY = Path("target/linux/zte/zx279133/base-files/lib/functions/zwrt-ksmbd.sh")
LOAD = """
# ZWRT: ksmbd on demand
zwrt_ondemand=0
if [ -r /lib/functions/zwrt-ksmbd.sh ]; then
	. /lib/functions/zwrt-ksmbd.sh
	zwrt_ksmbd_board && zwrt_ondemand=1
fi
"""
FILTER = """
	if [ "$zwrt_ondemand" = 1 ]; then
		zwrt_ksmbd_share "$1" "$name" "$path" || return 0
	fi
"""
GATE = """
	if [ "$zwrt_ondemand" = 1 ] && ! zwrt_ksmbd_active /etc/ksmbd/ksmbd.conf; then
		if [ -e /sys/module/ksmbd ] || pidof ksmbd.mountd >/dev/null 2>&1; then
			stop_service
		fi
		# rc.common sends a service with triggers but no running instance.
		return 0
	fi
"""


def integrate(text: str) -> str:
    pieces = (LOAD, FILTER, GATE)
    if "zwrt_ondemand" in text or "zwrt_ksmbd_" in text:
        if any(text.count(part) != 1 for part in pieces):
            raise ValueError("ksmbd integration has drifted or is incomplete")
        clean = text
        for part in pieces:
            clean = clean.replace(part, "")
        if integrate(clean) != text:
            raise ValueError("ksmbd integration placed outside expected hooks")
        return text

    def anchor(pattern):
        matches = list(re.finditer(pattern, text, flags=re.M))
        if len(matches) != 1:
            raise ValueError(f"expected one feed hook: {pattern!r}, found {len(matches)}")
        return matches[0]

    use = anchor(r"^USE_PROCD=1[ \t]*$")
    share = anchor(r"^smb_add_share\(\)[ \t]*\n?[ \t]*\{")
    name = anchor(r'^[ \t]+config_get(?:_sane)?[ \t]+name[ \t]+"\$1"[ \t]+name[ \t]*$')
    path = anchor(r'^[ \t]+config_get(?:_sane)?[ \t]+path[ \t]+"\$1"[ \t]+path[ \t]*$')
    init = anchor(r"^[ \t]+config_foreach[ \t]+smb_add_share[ \t]+share[ \t]*$")
    start = anchor(r"^start_service\(\)[ \t]*\n?[ \t]*\{[ \t]*\n[ \t]+init_config[ \t]*$")
    module = anchor(r"^[^#\n]*\bmodprobe[ \t]+ksmbd\b.*$")
    mountd = anchor(r"^[ \t]+procd_set_param[ \t]+command[ \t]+/usr/sbin/ksmbd\.mountd\b.*$")
    anchor(r'^stop_service\(\)[ \t]*\n?[ \t]*\{')
    anchor(r'^[ \t]+procd_add_reload_trigger\b[^\n]*\bksmbd\b.*$')
    if sorted([use.start(), share.start(), name.start(), path.start(), init.start(),
               start.start(), module.start(), mountd.start()]) != [
                   m.start() for m in (use, share, name, path, init, start, module, mountd)]:
        raise ValueError("ksmbd feed hook order has changed")
    for match, addition in ((start, GATE), (path, FILTER), (use, LOAD)):
        text = text[:match.end()] + addition + text[match.end():]
    return text


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".", type=Path)
    parser.add_argument("--check", action="store_true", help="check hooks without modifying the feed")
    args = parser.parse_args()
    root = args.root.resolve()
    feed = root / FEED
    if not (root / POLICY).is_file() or not feed.is_file() or not feed.resolve().is_relative_to(root):
        raise ValueError("missing target policy or local ksmbd-tools feed; install feeds first")
    before = feed.read_text(encoding="utf-8")
    after = integrate(before)
    subprocess.run(["sh", "-n"], input=after, text=True, check=True)
    if after != before:
        if args.check:
            raise ValueError("ksmbd on-demand integration not applied")
        feed.write_text(after, encoding="utf-8")
        if feed.read_text(encoding="utf-8") != after:
            raise OSError("could not verify ksmbd feed write")
    print(f"Verified G100 on-demand service hooks: {feed}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        sys.exit(str(exc))
