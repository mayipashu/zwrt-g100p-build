# SPDX-License-Identifier: GPL-2.0-only
"""Compile the two production TCF headers against a memory-only device model."""
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
ZTE = HERE.parents[1] / 'target/linux/zte'
HEADERS = ZTE / 'files/drivers/net/ethernet/zte'


class TcfTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Keep the slot and virtual-port bounds tied to the kernel sources;
        # neither a patched kernel tree nor private firmware is required.
        constants = []
        for pattern, names in (
            ('428-*.patch', ('MAX_STA_SLOTS', 'MC_TID_SLOT', 'VPORT_BASE')),
            ('435-*.patch', ('DYN_VPORT_MAX',)),
        ):
            patch, = (ZTE / 'patches-7.3').glob(pattern)
            src = patch.read_text()
            for name in names:
                line, = re.findall(r'^\+(#define ZX279133_WIFI_' + name +
                                   r'\b[^\n]*)$', src, re.MULTILINE)
                constants.append(line)
        scratch = tempfile.TemporaryDirectory()
        cls.addClassCleanup(scratch.cleanup)
        work = Path(scratch.name)
        (work / 'tcf_test_constants.h').write_text('\n'.join(constants) + '\n')
        cls.exe = work / 'tcf_registers'
        cls.env = dict(os.environ, TMPDIR=str(work))
        subprocess.run([
            *shlex.split(os.environ.get('HOSTCC', 'cc')),
            '-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror', '-UNDEBUG',
            '-Wframe-larger-than=2048', '-I', str(work), '-I', str(HEADERS),
            str(HERE / 'tcf_registers.c'), '-o', str(cls.exe),
        ], cwd=work, env=cls.env, check=True, timeout=60)

    def case(self, name):
        proc = subprocess.run([str(self.exe), name], text=True, capture_output=True,
                              cwd=self.exe.parent, env=self.env, timeout=20)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn('PASS:', proc.stdout)

    def test_registers_and_fault_rollback(self):
        self.case('registers')

    def test_exact_layout_and_unchanged_fields(self):
        self.case('layout')

    def test_bad_reads_and_cleanup(self):
        self.case('read-errors')

    def test_unicast_exhaustion_and_multicast(self):
        self.case('capacity')

    def test_stale_owner_and_invalid_tids(self):
        self.case('owner')

    def test_retirement_after_drain(self):
        self.case('retire')


if __name__ == '__main__':
    unittest.main()
