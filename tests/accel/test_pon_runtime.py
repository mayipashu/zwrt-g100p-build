"""Exercise the RPC guards; full conntrack reader cases live with the production Rust sampler."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / 'package/zte/zte-pon-tools'
APP = ROOT / 'package/zte/luci-app-zte-pon'


class OverviewTest(unittest.TestCase):
    def test_read_access(self):
        acl = json.loads((APP / 'root/usr/share/rpcd/acl.d/luci-app-zte-pon.json').read_text())
        read = acl['luci-app-zte-pon']['read']
        self.assertIn('exec', read['cgi-io'])
        self.assertEqual([cmd for cmd in read['file'] if 'zte-npu-status' in cmd],
                         ['/usr/sbin/zte-npu-status status'])
        self.assertEqual(read['file']['/usr/sbin/zte-npu-status status'], ['exec'])

    def test_conntrack(self):
        shm = (TOOLS / 'src/pon_shm.c').read_text()
        rpc = (TOOLS / 'rpcd/rpcd_zte_pon.c').read_text()
        self.assertNotIn('nft_fullcone/refcnt', shm)
        self.assertNotIn('"fullcone_active"', rpc)
        self.assertNotIn('zx279133-flows-', shm)
        self.assertNotIn('/proc/net/nf_conntrack', shm)
        self.assertIn('/offload_summary', shm)
        emit = rpc[rpc.index('if (snap.npu_conntrack_total'):rpc.index('blobmsg_add_u8(&g_rbuf, "qos_enabled"')]
        source = '''#include <stdio.h>
#include "zte_pon_shm.h"
#define blobmsg_add_u32(buf, name, value) printf("%s=%u ", name, (unsigned)value)
int main(void) {
    struct zte_pon_shm snap = {0};
    if (scanf("%u %u", &snap.npu_conntrack_total, &snap.npu_conntrack_offload) != 2)
        return 1;
''' + emit + '''
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / 'counter'
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-I', TOOLS / 'src',
                            '-x', 'c', '-', '-o', exe], input=source, text=True, check=True)
            def read(total, offload):
                return subprocess.check_output([exe], input=f'{total} {offload}', text=True).strip()
            self.assertEqual(read(4294967295, 4294967295), '')
            self.assertEqual(read(0, 0), 'conntrack_total=0 conntrack_offload=0')
            self.assertEqual(read(32768, 32767), 'conntrack_total=32768 conntrack_offload=32767')


if __name__ == '__main__':
    unittest.main()
