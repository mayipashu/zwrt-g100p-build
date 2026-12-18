#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Recreate the vendor files from the series and check new patches without fuzz."""
import re
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[2]
PATCHES = ROOT / 'target/linux/zte/patches-7.3'
NET = 'drivers/net/ethernet/zte/'
SEC = 'drivers/crypto/zte/zx279133-ipsec.c'
FILES = {NET + name for name in (
    'zx279133-host.c', 'zx279133-host.h', 'zx279133-offload.c',
    'zx279133-offload-api.c', 'zx279133-np.c', 'zx279133-main.c', 'zx279133.h',
    'zx279133-tables.c',
)} | {SEC, 'include/uapi/linux/zte_npu_ctl.h', 'include/linux/zte_nppt_offload.h'}


def replay(work, stop=749):
    for file in FILES:
        (work / file).parent.mkdir(parents=True, exist_ok=True)
    checked = []
    for patch in sorted(PATCHES.glob('*.patch')):
        n = int(patch.name.split('-')[0])
        if n > stop:
            break
        blocks = re.split(rb'(?m)(?=^--- (?:a/|/dev/null))', patch.read_bytes())
        selected = [b for b in blocks if any(('+++ b/' + f + '\n').encode() in b for f in FILES)]
        if n in (259, 749):
            assert selected and len(selected) == len(blocks) - 1, patch
            data = patch.read_bytes()
            p = subprocess.run(['patch', '--dry-run', '-p1', '-f', '-F0'],
                               cwd=work, input=data, capture_output=True)
            if p.returncode or b'offset' in p.stdout or b'fuzz' in p.stdout:
                raise AssertionError((patch.name, p.stdout, p.stderr))
            checked.append(patch.name)
        for block in selected:
            p = subprocess.run(['patch', '-p1', '-f', '-F0'], cwd=work, input=block,
                               capture_output=True)
            if p.returncode:
                raise AssertionError((patch.name, p.stdout, p.stderr))
    return checked


if __name__ == '__main__':
    with TemporaryDirectory() as tmp:
        done = replay(Path(tmp))
        assert len(done) == 2
        for name in done:
            print('dry-run, no fuzz or offset:', name)
