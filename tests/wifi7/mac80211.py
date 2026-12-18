#!/usr/bin/env python3
"""Run the backport's queue accounting and link reporting branches with host stubs."""
from pathlib import Path
import subprocess
import tempfile
import unittest

SUBSYS = Path(__file__).resolve().parents[2] / 'package/kernel/mac80211/patches/subsys'


def hunk(number, file, marker):
    """Select a post-image hunk by filename and context, including unchanged lines."""
    patch, = SUBSYS.glob(f'{number}-*.patch')
    part = patch.read_text().split(f'+++ b/net/mac80211/{file}\n', 1)[1].split('\n--- ', 1)[0]
    match, = (h for h in part.split('\n@@ ') if marker in h)
    return '\n'.join(line[1:] for line in match.splitlines()[1:] if line[:1] in (' ', '+'))


def compile_run(program):
    with tempfile.TemporaryDirectory() as tmp:
        binary = Path(tmp) / 'check'
        subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-o', binary, '-x', 'c', '-'],
                       input=program, text=True, check=True, cwd=tmp)
        subprocess.run([binary], check=True, cwd=tmp)


class Mac80211(unittest.TestCase):
    def test_airtime_follows_txq_on_both_completion_paths(self):
        tx = hunk(320, 'tx.c', 'encap_out:')
        charge = tx[tx.index('info->tx_time_mc ='):tx.index('info->tx_time_mc);') + len('info->tx_time_mc);')]
        returns = []
        for marker in ('static void ieee80211_report_used_skb', 'void ieee80211_tx_status_ext'):
            status = hunk(320, 'status.c', marker)
            start = status.index('bool mcast') if 'bool mcast' in status else status.index('ieee80211_sta_update')
            returns.append(status[start:status.index(');', status.index('ieee80211_sta_update')) + 2])
        compile_run(r'''
#include <stdbool.h>
#include <assert.h>
#define IEEE80211_SKB_CB(s) (info)
#define skb_get_queue_mapping(s) ((s)->ac)
#define skb_set_queue_mapping(s,n) ((s)->ac = (n))
static int pending[5];
static void ieee80211_sta_update_pending_airtime(int local, int sta, int ac, int t, bool done, bool mc) {
    (void)local;
    (void)sta;
    assert(ac >= 0 && ac < 4);
    pending[mc ? 4 : ac] += done ? -t : t;
}
static void cycle(int q, int prior, int peer, int resolved, int path) {
    struct { int sta, ac; } tx = {resolved, 0}, queue = {peer, q}, *txq = &queue;
    struct { bool tx_time_mc; } cb = {peer != 0}, *info = &cb;
    struct { int ac; } packet = {prior}, *skb = &packet;
    int local = 0, sta = peer, airtime = 16, tx_time_est = 16;
    @CHARGE@
    assert(pending[peer ? q : 4] == 16);
    if (path) { @RETURN0@ } else { @RETURN1@ }
    for (int i = 0; i < 5; i++) assert(pending[i] == 0);
}
int main(void) {
    for (int q = 0; q < 4; q++)
        for (int prior = 0; prior < 4; prior++)
            for (int flags = 0; flags < 8; flags++)
                cycle(q, prior, flags & 1, flags & 2, flags & 4);
}
'''.replace('@CHARGE@', charge).replace('@RETURN0@', returns[0]).replace('@RETURN1@', returns[1]))

    def test_non_mld_station_reports_link_without_mld_address(self):
        info = hunk(380, 'sta_info.c', 'sta_set_sinfo')
        branch = info.split('int link_id;', 1)[1].split('/* assign valid links', 1)[0]
        compile_run(r'''
#include <assert.h>
#include <stdbool.h>
#define ether_addr_copy(d,s) ((d) = (s))
static void check(int link, bool mlo) {
    struct { struct { bool mlo; } sta; struct { int link_id; } deflink; int addr; }
        station = {{mlo}, {link}, 42}, *sta = &station;
    struct { bool mlo_params_valid; int assoc_link_id, mld_addr; } out = {0}, *sinfo = &out;
    @REPORT@
    assert(out.mlo_params_valid && out.assoc_link_id == link);
    assert(out.mld_addr == (mlo ? 42 : 0));
}
int main(void) {
    check(0, false);
    check(1, false);
    check(1, true);
}
'''.replace('@REPORT@', branch))


if __name__ == '__main__':
    unittest.main()
